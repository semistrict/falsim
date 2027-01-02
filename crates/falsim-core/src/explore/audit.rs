//! Disposable, result-returning computations inside a guided branch.
//! Only the parent response is recorded on the parent machine timeline.
//! Reproduction executes every child again and verifies its evidence.
use super::{
    Cluster, ClusterStop, FaultKind, InMemoryJudgeObserver, LineageStep, NodeRole, Operation,
    service_warm_guest_control,
};
use crate::guest_control::{self, GuestControlResponse};
use anyhow::{Context, Result, ensure};
use falsim_vmm::control::ControlSignal;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::{Duration, Instant};

const MAX_VARIANTS: usize = 8;
const MAX_CHILDREN: usize = 32;
const MAX_OPS: usize = 64;
const MAX_REQUEST: usize = 16384;
const MAX_VALUE: usize = 4096;
const MAX_NAME: usize = 128;
const MAX_MS: u64 = 60_000;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub evidence: String,
    pub value: Operation,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Variant {
    pub name: String,
    pub operations: Vec<Operation>,
    pub timeout_ms: u64,
    pub elapsed_ns: u64,
    pub steps: u64,
    pub result: Option<Observation>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Audit {
    #[serde(default)]
    pub rejection: Option<String>,
    pub observation: String,
    pub node: usize,
    pub at_ns: u64,
    pub request_hash: String,
    pub variants: Vec<Variant>,
}

impl std::fmt::Display for Variant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} ({} steps, {}ns) ",
            self.name, self.steps, self.elapsed_ns
        )?;
        if let Some(result) = &self.result {
            write!(f, "{:?} = {}", result.evidence, result.value.as_json())
        } else {
            write!(f, "{:?}", self.error.as_deref().unwrap_or("not run"))
        }
    }
}

pub(super) fn path(lineage: &[LineageStep]) -> &[Audit] {
    lineage.first().map_or(&[], |s| &s.audits)
}

fn named(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_NAME
}

fn valid_result(result: &Observation) -> bool {
    named(&result.evidence) && result.value.as_json().len() <= MAX_VALUE
}

impl Audit {
    // Variant programs, times and step counts may shrink. A reduction must
    // retain every named path and the complete driver-selected observation.
    pub(super) fn identity(&self) -> String {
        let results: Vec<_> = self
            .variants
            .iter()
            .map(|v| (&v.name, &v.result, &v.error))
            .collect();
        serde_json::to_string(&(
            self.node,
            &self.observation,
            &self.request_hash,
            &self.rejection,
            results,
        ))
        .expect("serializable observations")
    }

    // Plan mismatches must never become recorded guest rejections.
    fn with_plan(mut self, saved: &Self) -> Result<Self> {
        ensure!(
            saved.rejection.is_none(),
            "valid audit cannot replay a rejection"
        );
        ensure!(
            self.node == saved.node
                && self.observation == saved.observation
                && self.request_hash == saved.request_hash
                && self.variants.len() == saved.variants.len(),
            "audit request diverged"
        );
        for (program, reduced) in self.variants.iter_mut().zip(&saved.variants) {
            ensure!(
                program.name == reduced.name
                    && program.timeout_ms == reduced.timeout_ms
                    && subsequence(&reduced.operations, &program.operations),
                "invalid reduced audit program"
            );
            program.operations.clone_from(&reduced.operations);
        }
        Ok(self)
    }

    fn failure(&self) -> Option<String> {
        if let Some(reason) = &self.rejection {
            return Some(reason.clone());
        }
        let v = self.variants.iter().find(|v| v.result.is_none())?;
        Some(format!(
            "audit {} variant {}: {}",
            self.observation,
            v.name,
            v.error.as_deref().unwrap_or("missing result")
        ))
    }

    fn response(&self) -> GuestControlResponse {
        if let Some(reason) = &self.rejection {
            return GuestControlResponse::json(400, json!({"error":reason}));
        }
        if let Some(error) = self.failure() {
            return GuestControlResponse::json(409, json!({"error":error}));
        }
        let results: Vec<_> = self.variants.iter().map(|v| &v.result).collect();
        GuestControlResponse::json(200, json!({"results": results}))
    }
}

pub(super) fn validate(lineage: &[LineageStep]) -> Result<()> {
    let calls = path(lineage);
    // A restarted driver can issue a request behind its previous boot's
    // clock. Replay compares the exact ordered calls, including timestamps.
    ensure!(
        lineage.iter().skip(1).all(|s| s.audits.is_empty())
            && calls.iter().map(|c| c.variants.len()).sum::<usize>() <= MAX_CHILDREN,
        "invalid audit path"
    );
    for (idx, call) in calls.iter().enumerate() {
        ensure!(
            named(&call.observation)
                && blake3::Hash::from_hex(&call.request_hash).is_ok()
                && match &call.rejection {
                    None => (1..=MAX_VARIANTS).contains(&call.variants.len()),
                    Some(reason) =>
                        call.variants.is_empty()
                            && idx + 1 == calls.len()
                            && reason.starts_with("invalid audit: ")
                            && reason.len() <= MAX_VALUE,
                },
            "invalid audit batch"
        );
        let mut failed = false;
        for (i, v) in call.variants.iter().enumerate() {
            ensure!(
                named(&v.name)
                    && !call.variants[..i].iter().any(|p| p.name == v.name)
                    && (1..=MAX_MS).contains(&v.timeout_ms)
                    && v.operations.len() <= MAX_OPS
                    && serde_json::to_vec(&v.operations)?.len() <= MAX_REQUEST
                    && if failed {
                        v.result.is_none() && v.error.is_none() && v.steps == 0 && v.elapsed_ns == 0
                    } else {
                        matches!((&v.result, &v.error), (Some(r), None) if valid_result(r))
                            || matches!((&v.result, &v.error), (None, Some(e)) if !e.is_empty() && e.len() <= MAX_VALUE)
                    },
                "invalid audit variant"
            );
            failed |= v.error.is_some();
        }
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    observation: String,
    variants: Vec<Program>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Program {
    name: String,
    operations: Vec<Operation>,
    timeout_ms: u64,
}

fn subsequence(selected: &[Operation], original: &[Operation]) -> bool {
    let mut rest = original.iter();
    selected.iter().all(|op| rest.any(|o| o == op))
}

fn prepare(sig: &ControlSignal, used: usize) -> Result<Audit> {
    ensure!(
        sig.payload.len() <= MAX_REQUEST,
        "audit request exceeds 16384 bytes"
    );
    let req: Request = serde_json::from_str(&sig.payload)?;
    ensure!(
        named(&req.observation) && (1..=MAX_VARIANTS).contains(&req.variants.len()),
        "expected a named observation and 1 to 8 variants"
    );
    ensure!(
        used + req.variants.len() <= MAX_CHILDREN,
        "more than 32 audit children in one branch"
    );
    let canonical = serde_json::to_vec(&req)?;
    ensure!(
        canonical.len() <= MAX_REQUEST,
        "normalized audit request exceeds 16384 bytes"
    );
    let request_hash = blake3::hash(&canonical).to_hex().to_string();
    let mut variants: Vec<Variant> = Vec::new();
    for p in req.variants {
        ensure!(
            named(&p.name) && !variants.iter().any(|v| v.name == p.name),
            "audit variant names must be nonempty and distinct"
        );
        ensure!(
            p.operations.len() <= MAX_OPS && (1..=MAX_MS).contains(&p.timeout_ms),
            "expected at most 64 operations and a 1 to 60000 ms timeout"
        );
        variants.push(Variant {
            name: p.name,
            operations: p.operations,
            timeout_ms: p.timeout_ms,
            elapsed_ns: 0,
            steps: 0,
            result: None,
            error: None,
        });
    }
    Ok(Audit {
        rejection: None,
        observation: req.observation,
        node: sig.node,
        at_ns: sig.ns,
        request_hash,
        variants,
    })
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Return {
    Success(Observation),
    Failed { error: String },
}

fn finish(sig: &ControlSignal, node: usize, until: u64) -> Result<Observation> {
    ensure!(sig.ns < until, "virtual timeout");
    ensure!(sig.node == node, "wrong audit return node");
    let result: Return = serde_json::from_str(&sig.payload)?;
    match result {
        Return::Success(result) => {
            ensure!(
                valid_result(&result),
                "missing path evidence or oversized audit observation"
            );
            Ok(result)
        }
        Return::Failed { error } => anyhow::bail!("callback failed: {error}"),
    }
}

/// The switch can have other parked requests from the same round. Each copy
/// must service them, with its own copy of the parent's response gates.
pub(crate) struct Parent<'a> {
    pub names: &'a [String],
    pub meta: &'a [(String, NodeRole)],
    pub observer: InMemoryJudgeObserver,
    pub deadline: Option<Instant>,
    pub bounded_by_budget: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Interrupted {
    pub node: usize,
    pub at_ns: u64,
    pub observation: String,
    pub variant: String,
    pub request_hash: String,
}

// Preserve typed causes across rewind. A failed rewind or release invalidates
// the worker, whereas an ordinary engine error only invalidates the job.
#[derive(Debug)]
pub(super) struct Cleanup;
impl std::fmt::Display for Cleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("could not restore the audit parent")
    }
}

#[derive(Debug)]
struct Engine;
impl std::fmt::Display for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("running audit child")
    }
}

fn check_wall(parent: &Parent<'_>, wall: Instant) -> Result<bool> {
    let now = Instant::now();
    if parent.deadline.is_some_and(|d| d <= wall && d <= now) && parent.bounded_by_budget {
        return Ok(false);
    }
    ensure!(
        now < wall && parent.deadline.is_none_or(|d| now < d),
        "wall timeout"
    );
    Ok(true)
}

// The switch may commit a return and assertion marks in the last round
// before the watchdog fires. Collect all their evidence before checking time.
fn check_child(
    observer: &mut InMemoryJudgeObserver,
    parent: &Parent<'_>,
    request: &ControlSignal,
    until: u64,
) -> Result<Option<(Observation, u64)>> {
    let returned = child_return(observer, request, until);
    let mut failures = Vec::new();
    for (idx, assertions) in observer.failed_assertions.iter().enumerate() {
        for failure in assertions {
            let reason = super::canonicalize_failure_reason(&failure.text);
            failures.push(format!(
                "child assertion failed on node {}: {reason}",
                parent.names[idx]
            ));
        }
    }
    for &(idx, code) in observer.audits.exits.iter().flatten() {
        let exit = falsim_trace::ending::ExitStatus::from_wait(code);
        failures.push(format!(
            "child exited unsuccessfully on node {} ({exit})",
            parent.names[idx]
        ));
    }
    // Violation times move while shrinking, so keep only what identifies one.
    let done = matches!(returned, Ok(Some(_)));
    for failure in observer.monitor_failures(&parent.observer, done) {
        let reason = super::canonicalize_failure_reason(&failure);
        failures.push(format!("child property failed: {reason}"));
    }
    match &returned {
        Ok(Some(_)) => observer
            .interventions
            .check_since(&parent.observer.interventions, &mut failures),
        Err(error) if !failures.is_empty() => failures.push(error.to_string()),
        _ => {}
    }
    if !failures.is_empty() {
        // Retain boundaries, order and multiplicity. The bounded error
        // writer hashes the entire list if it exceeds MAX_VALUE.
        anyhow::bail!("{}", serde_json::to_string(&failures)?);
    }
    returned
}

// A timeout can accompany a round whose signals were already committed.
// Inspect negative evidence before treating the child as interrupted.
fn child_return(
    observer: &mut InMemoryJudgeObserver,
    request: &ControlSignal,
    until: u64,
) -> Result<Option<(Observation, u64)>> {
    ensure!(
        observer.drain_pending_guest_fork().is_empty(),
        "nested fork in audit"
    );
    let mut returned = None;
    for pending in &observer.pending_guest_control {
        ensure!(
            !guest_control::is_audit(pending) && !guest_control::is_alternatives(pending),
            "nested exploration in audit"
        );
        if guest_control::is_audit_return(pending) {
            ensure!(returned.is_none(), "duplicate audit result");
            let result = finish(pending, request.node, until)?;
            let elapsed = pending
                .ns
                .checked_sub(request.ns)
                .context("audit return before request")?;
            returned = Some((result, elapsed));
        }
    }
    Ok(returned)
}

/// A private judge receives child marks and signals. No parent sampler,
/// observer, corpus, or coverage frontier participates in a child run.
fn child(
    cluster: &mut Cluster,
    parent: &Parent<'_>,
    sig: &ControlSignal,
    index: usize,
    program: &Variant,
) -> Result<Option<(Observation, u64)>> {
    let mut observer = parent.observer.clone();
    let until = sig.ns.saturating_add(program.timeout_ms * 1_000_000);
    ensure!(
        child_return(&mut observer, sig, until)?.is_none(),
        "premature audit result"
    );
    let wall = Instant::now() + Duration::from_secs(30);
    let deadline = parent.deadline.map_or(wall, |d| d.min(wall));
    if !check_wall(parent, wall)? {
        return Ok(None);
    }
    cluster
        .apply_fault_now(
            &FaultKind::ControlRelease {
                name: sig.name.clone(),
                node: Some(sig.node),
                status: 200,
                content_type: Some("application/json".into()),
                body: serde_json::to_vec(&json!({"index":index,"operations":program.operations}))?,
            },
            &mut observer,
        )
        .context(Engine)?;
    let boot = cluster.node_boot_count(sig.node);
    loop {
        service_warm_guest_control(
            cluster,
            &mut observer,
            parent.names,
            parent.meta,
            None,
            Some(deadline),
        )
        .context(Engine)?;
        if !check_wall(parent, wall)? {
            return Ok(None);
        }
        let out = cluster
            .run(&mut observer, Some(until), Some(deadline))
            .context(Engine)?;
        let returned = check_child(&mut observer, parent, sig, until)?;
        if !check_wall(parent, wall)? {
            return Ok(None);
        }
        ensure!(out.stop != ClusterStop::TimedOut, "wall timeout");
        ensure!(
            boot == cluster.node_boot_count(sig.node)
                && !cluster.node_is_crashed(sig.node)
                && !cluster.node_exited(sig.node),
            "driver stopped without returning"
        );
        if let Some(result) = returned {
            return Ok(Some(result));
        }
        ensure!(
            cluster.cluster_ns() < until && out.stop != ClusterStop::MaxVirtualTime,
            "virtual timeout"
        );
        ensure!(
            out.stop == ClusterStop::Paused,
            "missing audit result ({:?})",
            out.stop
        );
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Log {
    // Only exits observed in the disposable copy, even across restarts.
    pub(crate) exits: Option<Vec<(usize, i32)>>,
    pub calls: Vec<Audit>,
    pub interrupted: Option<Interrupted>,
}

impl Log {
    pub(crate) fn check(&self, reasons: &mut Vec<String>) {
        reasons.extend(self.calls.iter().filter_map(Audit::failure));
    }

    pub(crate) fn run(
        &mut self,
        cluster: &mut Cluster,
        parent: Parent<'_>,
        sig: &ControlSignal,
        expected: Option<&[Audit]>,
    ) -> Result<GuestControlResponse> {
        // A rejected request terminates this log. Repeating it cannot
        // accumulate unbounded records or execute additional children.
        if let Some(previous) = self.calls.last().filter(|c| c.rejection.is_some()) {
            return Ok(previous.response());
        }
        let used = self.calls.iter().map(|c| c.variants.len()).sum();
        let call = (|| {
            ensure!(
                parent.meta[sig.node].1 == NodeRole::Driver,
                "only drivers may run audits"
            );
            // Only live validation failures may become rejection evidence.
            prepare(sig, used)
        })();
        let mut call = match call {
            Ok(call) => call,
            Err(error) => {
                let rejected = Audit {
                    observation: "rejected".into(),
                    node: sig.node,
                    at_ns: sig.ns,
                    request_hash: blake3::hash(sig.payload.as_bytes()).to_hex().to_string(),
                    variants: Vec::new(),
                    rejection: Some(
                        format!("invalid audit: {error}")
                            .chars()
                            .take(512)
                            .collect(),
                    ),
                };
                let reply = rejected.response();
                self.calls.push(rejected);
                return Ok(reply);
            }
        };
        if let Some(plan) = expected {
            let saved = plan
                .get(self.calls.len())
                .context("unexpected audit during replay")?;
            call = call.with_plan(saved)?;
        }
        let start = cluster.cluster_step();
        let encoders = cluster.node_encoders();
        let checkpoint = cluster.continuation_checkpoint()?;
        let trace = cluster.take_nemesis_trace();
        let mut execution_error = None;
        for (index, variant) in call.variants.iter_mut().enumerate() {
            let result = child(cluster, &parent, sig, index, variant);
            variant.elapsed_ns = cluster.cluster_ns().saturating_sub(call.at_ns);
            variant.steps = cluster.cluster_step().saturating_sub(start);
            cluster.rewind(checkpoint).context(Cleanup)?;
            cluster.set_node_encoders(&encoders);
            match result {
                Ok(Some((value, elapsed))) => {
                    variant.elapsed_ns = elapsed;
                    variant.result = Some(value);
                }
                Ok(None) => {
                    self.interrupted = Some(Interrupted {
                        node: sig.node,
                        at_ns: sig.ns,
                        observation: call.observation.clone(),
                        variant: variant.name.clone(),
                        request_hash: call.request_hash.clone(),
                    });
                    break;
                }
                Err(error) if error.is::<Engine>() => {
                    execution_error = Some(error);
                    break;
                }
                Err(error) => {
                    let message = error.to_string();
                    variant.error = Some(if message.len() <= MAX_VALUE {
                        message
                    } else {
                        format!(
                            "{} [{}]",
                            message.chars().take(512).collect::<String>(),
                            blake3::hash(message.as_bytes())
                        )
                    });
                    break;
                }
            }
        }
        cluster.restore_nemesis_trace(trace);
        cluster
            .discard_leaf_checkpoint(checkpoint)
            .context(Cleanup)?;
        if let Some(error) = execution_error {
            return Err(error);
        }
        if self.interrupted.is_some() {
            // The caller stops without sending this response to the guest.
            return Ok(GuestControlResponse::json(
                409,
                json!({"error":"campaign cutoff"}),
            ));
        }
        let reply = call.response();
        self.calls.push(call);
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn signal(payload: Value) -> ControlSignal {
        ControlSignal {
            seq: 2,
            ns: 9,
            node: 0,
            name: "audit".into(),
            payload: payload.to_string(),
            barrier: true,
            conn_id: Some(1),
        }
    }

    fn batch(programs: Vec<Value>) -> ControlSignal {
        signal(json!({"observation":"live","variants":programs}))
    }

    #[test]
    fn deadline_source_and_child_failure_identity() {
        let mut parent = Parent {
            names: &["writer".into(), "backup".into()],
            meta: &[],
            observer: InMemoryJudgeObserver::new(2),
            deadline: Some(Instant::now()),
            bounded_by_budget: true,
        };
        let wall = Instant::now() + Duration::from_secs(10);
        assert!(!check_wall(&parent, wall).unwrap());
        parent.bounded_by_budget = false;
        assert!(check_wall(&parent, wall).is_err());
        let request = signal(json!({}));
        let mut observer = parent.observer.clone();
        parent.observer.statuses[1] = Some(7 << 8);
        observer.statuses[1] = Some(7 << 8);
        check_child(&mut observer, &parent, &request, 14).unwrap();
        observer.audits.exits = Some(vec![(1, 7 << 8)]);
        let exit = check_child(&mut observer, &parent, &request, 14)
            .unwrap_err()
            .to_string();
        assert!(exit.contains("backup") && exit.contains("exited:7"));
        observer.failed_assertions[0].push(falsim_trace::verdict::FailedAssertion {
            step: 12,
            pid: 10,
            tid: 11,
            text: r#"always "lost value" failed: input=5"#.into(),
        });
        let error = check_child(&mut observer, &parent, &request, 14)
            .unwrap_err()
            .to_string();
        assert!(error.contains("writer") && error.contains("lost value"));
        assert!(!error.contains("input=5"));
        assert!(error.contains("exited:7"));
        let second = observer.failed_assertions[0][0].clone();
        observer.failed_assertions[0].push(second);
        assert_ne!(
            check_child(&mut observer, &parent, &request, 14)
                .unwrap_err()
                .to_string(),
            error
        );
    }

    #[test]
    fn completed_child_evidence_precedes_cutoff() {
        let mut parent = Parent {
            names: &["writer".into(), "backup".into()],
            meta: &[],
            observer: InMemoryJudgeObserver::new(2),
            deadline: Some(Instant::now()),
            bounded_by_budget: true,
        };
        let request = signal(json!({}));
        let mut reply = signal(json!({"evidence":"read","value":42}));
        reply.name = format!(
            "{}1:audit-return",
            falsim_vmm::control::GUEST_CONTROL_BARRIER_PREFIX
        );
        reply.ns = 12;
        let mut observer = parent.observer.clone();
        observer.interventions = crate::intervention::Controller::with_unmatched_arm();
        assert!(!check_wall(&parent, Instant::now() + Duration::from_secs(1)).unwrap());
        // An unfinished child can still resolve its own arm.
        assert!(
            check_child(&mut observer, &parent, &request, 14)
                .unwrap()
                .is_none()
        );
        observer.pending_guest_control.push_back(reply);
        assert!(
            check_child(&mut observer, &parent, &request, 14)
                .unwrap_err()
                .to_string()
                .contains("never matched")
        );
        parent.observer.interventions = observer.interventions.clone();
        assert!(
            check_child(&mut observer, &parent, &request, 14)
                .unwrap()
                .is_some()
        );

        observer.failed_assertions[0].push(falsim_trace::verdict::FailedAssertion {
            step: 12,
            pid: 10,
            tid: 11,
            text: r#"always "sanity" failed"#.into(),
        });
        for error in ["lost committed value", "missing fixture"] {
            observer.pending_guest_control[0].payload = json!({"error":error}).to_string();
            let reason = check_child(&mut observer, &parent, &request, 14)
                .unwrap_err()
                .to_string();
            assert!(
                reason.contains("sanity") && reason.contains(error),
                "{reason}"
            );
        }
    }

    #[test]
    fn queued_errors_survive_cutoff_and_elapsed_uses_the_driver_clock() {
        let request = signal(json!({}));
        let mut reply = signal(json!({"error":"lost committed value"}));
        reply.name = format!(
            "{}1:audit-return",
            falsim_vmm::control::GUEST_CONTROL_BARRIER_PREFIX
        );
        reply.ns = 12;
        let mut observer = InMemoryJudgeObserver::new(2);
        observer.pending_guest_control.push_back(reply.clone());
        assert!(
            child_return(&mut observer, &request, 14)
                .unwrap_err()
                .to_string()
                .contains("lost committed value")
        );
        reply.payload = json!({"evidence":"read","value":42}).to_string();
        observer.pending_guest_control[0] = reply;
        assert_eq!(
            child_return(&mut observer, &request, 14)
                .unwrap()
                .unwrap()
                .1,
            3
        );
        observer.pending_guest_control[0].ns = 8;
        assert!(child_return(&mut observer, &request, 14).is_err());
    }

    #[test]
    fn restarted_driver_can_rejoin_at_an_earlier_cluster_time() {
        let mut lineage: Vec<LineageStep> =
            serde_json::from_value(json!([{"from_ns":0,"seed":1,"schedule":1}])).unwrap();
        let mut call = prepare(
            &batch(vec![json!({"name":"now","timeout_ms":17,"operations":[]})]),
            0,
        )
        .unwrap();
        call.variants[0].error = Some("reader failed".into());
        lineage[0].audits.push(call.clone());
        call.at_ns -= 1;
        call.node = 1;
        lineage[0].audits.push(call);
        validate(&lineage).unwrap();
        lineage[0].audits[1].node = 0;
        validate(&lineage).unwrap();
        let saved = path(&lineage).to_vec();
        lineage[0].audits[1].at_ns += 1;
        assert_ne!(path(&lineage), saved);
    }

    #[test]
    fn enforce_both_batch_and_branch_limits() {
        let mut p = json!({"name":"now","timeout_ms":MAX_MS,"operations":vec![0; MAX_OPS]});
        let valid = batch(vec![p.clone()]);
        assert!(prepare(&valid, MAX_CHILDREN - 1).is_ok());
        assert!(prepare(&valid, MAX_CHILDREN).is_err());
        for programs in [
            vec![],
            vec![p.clone(); 2],
            vec![p.clone(); MAX_VARIANTS + 1],
        ] {
            assert!(prepare(&batch(programs), 0).is_err());
        }
        for ms in [0, MAX_MS + 1] {
            p["timeout_ms"] = json!(ms);
            assert!(prepare(&batch(vec![p.clone()]), 0).is_err());
        }
        p["timeout_ms"] = json!(1);
        for ops in [
            json!(vec![0; MAX_OPS + 1]),
            json!(["x".repeat(MAX_REQUEST)]),
        ] {
            p["operations"] = ops;
            assert!(prepare(&batch(vec![p.clone()]), 0).is_err());
        }
    }

    #[test]
    fn only_ordered_deletions_preserve_the_original_menu() {
        let input = batch(vec![
            json!({"name":"now","timeout_ms":17,"operations":[1,2,1]}),
        ]);
        let original = prepare(&input, 0).unwrap();
        let mut reduced = original.clone();
        reduced.variants[0].operations.remove(1);
        assert_eq!(original.clone().with_plan(&reduced).unwrap(), reduced);
        assert_eq!(original.identity(), reduced.identity());
        for invalid in [json!([2, 1, 2]), json!([1, 1, 1]), json!([true])] {
            reduced.variants[0].operations = serde_json::from_value(invalid).unwrap();
            assert!(original.clone().with_plan(&reduced).is_err());
        }
        reduced = original.clone();
        reduced.variants[0].name = "different".into();
        assert!(original.clone().with_plan(&reduced).is_err());
    }

    #[test]
    fn require_one_bounded_observation_from_the_driver() {
        let payload = json!({"evidence":"read","value":null});
        let read = finish(&signal(payload.clone()), 0, 10).unwrap();
        assert_eq!(read.value.as_json(), "null");
        assert!(finish(&signal(payload.clone()), 0, 9).is_err());
        assert!(finish(&signal(payload.clone()), 0, 8).is_err());
        assert!(finish(&signal(payload), 1, 10).is_err());
        for invalid in [
            json!({"evidence":"","value":5}),
            json!({"evidence":"read","value":"x".repeat(MAX_VALUE)}),
            json!({"evidence":"read","error":"failed","value":null}),
            json!({"evidence":"read"}),
            json!({"error":"failed"}),
        ] {
            assert!(finish(&signal(invalid), 0, 10).is_err());
        }
    }

    #[test]
    fn comparison_identity_requires_all_paths_and_values() {
        let input = batch(vec![
            json!({"name":"now","timeout_ms":17,"operations":[]}),
            json!({"name":"later","timeout_ms":17,"operations":[0]}),
        ]);
        let mut call = prepare(&input, 0).unwrap();
        for (i, v) in call.variants.iter_mut().enumerate() {
            v.result = Some(Observation {
                evidence: format!("read-{i}"),
                value: json!(i).into(),
            });
        }
        let bytes = bincode::serialize(&call).unwrap();
        assert_eq!(bincode::deserialize::<Audit>(&bytes).unwrap(), call);
        let key = call.identity();
        call.at_ns += 1;
        call.variants[0].steps += 1;
        assert_eq!(key, call.identity());
        let mut changed = call.clone();
        changed.variants[1].result.as_mut().unwrap().value = json!(0).into();
        assert_ne!(key, changed.identity());
        let mut changed = call.clone();
        changed.variants[1].result.as_mut().unwrap().evidence = "skipped".into();
        assert_ne!(key, changed.identity());
        call.variants[1].result = None;
        assert_ne!(key, call.identity());
        assert!(call.failure().unwrap().contains("missing result"));
        call.variants[1].error = Some("timeout".into());
        assert_ne!(key, call.identity());
        call.variants.pop();
        assert_ne!(key, call.identity());
    }
}
