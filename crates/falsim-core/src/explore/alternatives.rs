//! Explicit guest continuations. Only the owning worker can resume a parked
//! request. Portable lineages replay the same replies at the requests instead.
use super::{
    BranchOutcome, Cluster, ClusterCheckpointId, InMemoryJudgeObserver, Job, LineageStep,
    Operation, Sampler,
};
use crate::guest_control::GuestControlResponse;
use anyhow::{Context, Result, ensure};
use falsim_vmm::control::ControlSignal;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};

const MAX_DEPTH: usize = 16;
const MAX_CHOICES: usize = 256;

/// A request in execution order. Indices distinguish equal serialized values.
/// The menu digest also catches changed or reordered unselected entries.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Choice {
    pub node: usize,
    pub at_ns: u64,
    pub index: usize,
    pub value: Operation,
    pub menu_hash: String,
    pub checkpoint: String,
}

pub(super) fn path(lineage: &[LineageStep]) -> &[Choice] {
    lineage.first().map_or(&[], |s| &s.alternatives)
}

pub(super) fn continuation_start(lineage: &[LineageStep]) -> u64 {
    path(lineage)
        .last()
        .map_or(0, |c| c.at_ns.saturating_add(1))
}

pub(super) fn validate(lineage: &[LineageStep]) -> Result<()> {
    let choices = path(lineage);
    ensure!(
        choices.len() <= MAX_DEPTH
            && lineage.iter().skip(1).all(|s| s.alternatives.is_empty())
            && choices.windows(2).all(|w| w[0].at_ns <= w[1].at_ns)
            && choices.iter().all(|c| c.index < MAX_CHOICES
                && blake3::Hash::from_hex(&c.menu_hash).is_ok()
                && blake3::Hash::from_hex(&c.checkpoint).is_ok()),
        "invalid exploration alternative path"
    );
    Ok(())
}

pub(super) fn identity(
    lineage: &[LineageStep],
) -> impl Iterator<Item = (usize, &str, usize, &Operation)> {
    path(lineage)
        .iter()
        .map(|c| (c.node, c.menu_hash.as_str(), c.index, &c.value))
}

#[derive(Deserialize)]
struct Request {
    choices: Vec<Operation>,
}

fn menu(sig: &ControlSignal) -> Result<(Vec<Operation>, String)> {
    let request: Request = serde_json::from_str(&sig.payload).context("decoding alternatives")?;
    ensure!(
        (1..=MAX_CHOICES).contains(&request.choices.len()),
        "expected 1 to 256 alternatives"
    );
    let hash = blake3::hash(&serde_json::to_vec(&request.choices)?);
    Ok((request.choices, hash.to_hex().to_string()))
}

fn reply(index: usize) -> GuestControlResponse {
    GuestControlResponse::json(200, json!({"index": index}))
}

impl Choice {
    fn matches(&self, sig: &ControlSignal, values: &[Operation], hash: &str) -> bool {
        self.node == sig.node
            && self.menu_hash == hash
            && values.get(self.index) == Some(&self.value)
    }

    pub(crate) fn recorded_reply(
        &self,
        sig: &ControlSignal,
        now: u64,
    ) -> Result<GuestControlResponse> {
        let (values, hash) = menu(sig)?;
        ensure!(
            self.matches(sig, &values, &hash) && self.at_ns == now,
            "recording diverged at exploration alternative"
        );
        Ok(reply(self.index))
    }
}

#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize)]
pub(super) enum Mode {
    #[default]
    Off,
    Guided,
    // Imported selections have no live owner in this campaign. Rediscover
    // their menus and re-enumerate siblings from the current checkpoint.
    Seed,
    Resume,
    Replay,
    Reduce,
}

#[derive(Default, Debug, Serialize, Deserialize)]
pub(super) struct Plan {
    pub recovery_prefix: Option<crate::recovery::Prefix>,
    pub audits: Option<Vec<super::audit::Audit>>,
    pub mode: Mode,
    pub choices: Vec<Choice>,
}

impl Plan {
    pub(super) fn new(mode: Mode, lineage: &[LineageStep]) -> Self {
        Self {
            audits: matches!(mode, Mode::Reduce | Mode::Replay)
                .then(|| super::audit::path(lineage).to_vec()),
            mode,
            recovery_prefix: None,
            choices: path(lineage).to_vec(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Observed {
    pub recovery_prefix: Option<crate::recovery::Prefix>,
    pub interrupted_audit: Option<super::audit::Interrupted>,
    pub audits: Vec<super::audit::Audit>,
    pub choices: Vec<Choice>,
    // Only newly encountered calls need to transmit the other possible values.
    pub menus: Vec<(usize, Vec<Operation>)>,
    pub mismatch: bool,
    pub virtual_endpoint: bool,
}

impl Observed {
    pub(super) fn reusable_prefix(&self) -> bool {
        self.choices.is_empty() && !self.mismatch
    }

    pub(super) fn trigger_window(&self, (start, end): (u64, u64)) -> (u64, u64) {
        let after = self.choices.last().map_or(0, |c| c.at_ns.saturating_add(1));
        (start.max(after), end)
    }
}

/// The observer still contains the blocked request and any later requests
/// from this round. No release has been delivered to the virtual switch.
pub(super) struct Parked {
    pub checkpoint: ClusterCheckpointId,
    pub observer: InMemoryJudgeObserver,
    pub sampler: Sampler,
    pub applied: usize,
    pub depth: usize,
    pub key: String,
}

pub(super) struct Trial<'a> {
    pub bounded_by_budget: bool,
    pub deadline: Option<std::time::Instant>,
    pub plan: Plan,
    pub observed: &'a mut Observed,
    pub stack: &'a mut Vec<Parked>,
    pub steps: &'a [(u64, String)],
    pub applied: usize,
}

impl Trial<'_> {
    pub(super) fn respond(
        &mut self,
        cluster: &mut Cluster,
        observer: &InMemoryJudgeObserver,
        sampler: &Sampler,
        sig: &ControlSignal,
    ) -> Result<GuestControlResponse> {
        let depth = self.observed.choices.len();
        ensure!(
            depth < MAX_DEPTH,
            "more than {MAX_DEPTH} exploration alternatives calls in one branch"
        );
        let (values, menu_hash) = menu(sig)?;
        let at_ns = cluster.cluster_ns();
        let prefix = (
            &self.steps[..self.applied],
            &self.observed.choices,
            sig.node,
            at_ns,
            &menu_hash,
        );
        let key = blake3::hash(&serde_json::to_vec(&prefix)?)
            .to_hex()
            .to_string();
        let expected = self.plan.choices.get(depth);
        let imported = matches!(self.plan.mode, Mode::Seed);
        let enumerate = imported || expected.is_none();
        let index = if let Some(c) = expected.filter(|_| !imported) {
            if !c.matches(sig, &values, &menu_hash)
                || (!matches!(self.plan.mode, Mode::Reduce)
                    && (c.at_ns != at_ns || c.checkpoint != key))
            {
                return self.mismatch();
            }
            c.index
        } else {
            if !matches!(self.plan.mode, Mode::Guided | Mode::Resume | Mode::Seed) {
                return self.mismatch();
            }
            if values.len() > 1 {
                let checkpoint = cluster.continuation_checkpoint()?;
                self.stack.push(Parked {
                    checkpoint,
                    observer: observer.clone(),
                    sampler: sampler.clone(),
                    applied: self.applied,
                    depth,
                    key: key.clone(),
                });
            }
            // Stale seed coordinates are advisory. Only use its preferred
            // index when the live request still denotes the same menu.
            expected
                .filter(|c| c.matches(sig, &values, &menu_hash))
                .map_or(0, |c| c.index)
        };
        self.observed.choices.push(Choice {
            node: sig.node,
            at_ns,
            index,
            value: values[index].clone(),
            menu_hash,
            checkpoint: key,
        });
        if enumerate {
            self.observed.menus.push((depth, values));
        }
        Ok(reply(index))
    }

    fn mismatch(&mut self) -> Result<GuestControlResponse> {
        // Changing operations can remove or change a call. This is a rejected
        // shrink candidate, not an infrastructure error or a new failure.
        ensure!(
            matches!(self.plan.mode, Mode::Reduce),
            "exploration alternative request diverged from lineage"
        );
        self.observed.mismatch = true;
        Ok(GuestControlResponse::json(
            409,
            json!({"error":"alternative path changed"}),
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlternativeResult {
    pub value: Operation,
    pub passed: usize,
    pub failed: usize,
}

/// Counts include guided descendants. A budget cutoff alone is never a visit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlternativeReport {
    pub checkpoint: String,
    pub node: usize,
    pub at_ns: u64,
    pub seed: u64,
    pub path: Vec<usize>,
    pub choices: Vec<AlternativeResult>,
    pub missing: Vec<usize>,
}

struct Pending {
    lineage: Vec<LineageStep>,
    report: usize,
    remaining: std::ops::Range<usize>,
    first: usize,
}

#[derive(Default)]
pub(super) struct Frontier {
    pub reports: Vec<AlternativeReport>,
    by_key: HashMap<String, usize>,
    pending: HashMap<usize, Vec<Pending>>,
    pub parents: VecDeque<usize>,
}

impl Frontier {
    pub(super) fn reserved(&self) -> usize {
        self.pending
            .values()
            .flatten()
            .map(|p| p.remaining.len())
            .sum()
    }

    pub(super) fn has_pending_for(&self, wid: usize) -> bool {
        self.pending.get(&wid).is_some_and(|s| !s.is_empty())
    }

    /// Drops any pending alternatives owned by a worker that is leaving the
    /// search loop so sibling workers waiting on `stop_on_failure` alternatives
    /// cannot deadlock when an owner exits early.
    pub(super) fn abandon_worker(&mut self, wid: usize) {
        self.pending.remove(&wid);
    }

    pub(super) fn observe(
        &mut self,
        wid: usize,
        lineage: &[LineageStep],
        obs: &Observed,
        passed: Option<bool>,
    ) {
        for (depth, values) in &obs.menus {
            let c = &obs.choices[*depth];
            // A different worker can rediscover the exact same prefix.
            // Only the first owner schedules its siblings.
            if self.by_key.contains_key(&c.checkpoint) {
                continue;
            }
            let report = self.reports.len();
            self.by_key.insert(c.checkpoint.clone(), report);
            self.reports.push(AlternativeReport {
                checkpoint: c.checkpoint.clone(),
                node: c.node,
                at_ns: c.at_ns,
                seed: lineage[0].seed,
                path: obs.choices[..*depth].iter().map(|c| c.index).collect(),
                choices: values
                    .iter()
                    .map(|v| AlternativeResult {
                        value: v.clone(),
                        passed: 0,
                        failed: 0,
                    })
                    .collect(),
                missing: (0..values.len()).collect(),
            });
            if values.len() > 1 {
                let mut lineage = lineage.to_vec();
                lineage[0].alternatives = obs.choices[..=*depth].to_vec();
                self.pending.entry(wid).or_default().push(Pending {
                    lineage,
                    report,
                    first: c.index,
                    remaining: 0..values.len() - 1,
                });
            }
        }
        if let Some(passed) = passed {
            for c in &obs.choices {
                if let Some(&id) = self.by_key.get(&c.checkpoint) {
                    let report = &mut self.reports[id];
                    report.missing.retain(|&i| i != c.index);
                    let counts = &mut report.choices[c.index];
                    if passed {
                        counts.passed += 1
                    } else {
                        counts.failed += 1
                    }
                }
            }
        }
    }

    pub(super) fn next(&mut self, wid: usize) -> Option<Job> {
        let stack = self.pending.get_mut(&wid)?;
        let pending = stack.last_mut()?;
        let report = &self.reports[pending.report];
        let mut lineage = pending.lineage.clone();
        let choice = lineage[0].alternatives.last_mut().expect("pending choice");
        let next = pending.remaining.next().expect("pending sibling");
        choice.index = next + usize::from(next >= pending.first);
        choice.value = report.choices[choice.index].value.clone();
        if pending.remaining.is_empty() {
            stack.pop();
        }
        Some(Job {
            lineage,
            parent: None,
            target: None,
            op: None,
            is_seed: false,
            resume: true,
        })
    }
}

#[test]
fn a_rejected_reply_cannot_seed_a_later_reduction() {
    let mut observed = Observed::default();
    assert!(observed.reusable_prefix());
    let mut trial = Trial {
        bounded_by_budget: false,
        deadline: None,
        plan: Plan::new(Mode::Reduce, &[]),
        observed: &mut observed,
        stack: &mut Vec::new(),
        steps: &[],
        applied: 0,
    };
    assert_eq!(trial.mismatch().unwrap().status, 409);
    assert!(!observed.reusable_prefix());
}

pub(super) fn apply(outcome: &mut BranchOutcome, observed: Observed) {
    if let Some(first) = outcome.lineage.first_mut() {
        first.audits = observed.audits;
        first.alternatives = observed.choices;
    }
}
