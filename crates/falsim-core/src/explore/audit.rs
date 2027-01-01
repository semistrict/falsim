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
        serde_json::to_string(&(self.node, &self.observation, &self.request_hash, results))
            .expect("serializable observations")
    }

    fn failure(&self) -> Option<String> {
        let v = self.variants.iter().find(|v| v.result.is_none())?;
        Some(format!(
            "audit {} variant {}: {}",
            self.observation,
            v.name,
            v.error.as_deref().unwrap_or("missing result")
        ))
    }

    fn response(&self) -> GuestControlResponse {
        if let Some(error) = self.failure() {
            return GuestControlResponse::json(409, json!({"error":error}));
        }
        let results: Vec<_> = self.variants.iter().map(|v| &v.result).collect();
        GuestControlResponse::json(200, json!({"results": results}))
    }
}

pub(super) fn validate(lineage: &[LineageStep]) -> Result<()> {
    let calls = path(lineage);
    ensure!(
        lineage.iter().skip(1).all(|s| s.audits.is_empty())
            && calls.iter().map(|c| c.variants.len()).sum::<usize>() <= MAX_CHILDREN
            && calls.windows(2).all(|pair| pair[0].at_ns <= pair[1].at_ns),
        "invalid audit path"
    );
    for call in calls {
        ensure!(
            named(&call.observation)
                && blake3::Hash::from_hex(&call.request_hash).is_ok()
                && (1..=MAX_VARIANTS).contains(&call.variants.len()),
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

fn prepare(
    sig: &ControlSignal,
    used: usize,
    expected: Option<&Audit>,
    at_ns: u64,
) -> Result<Audit> {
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
    if let Some(e) = expected {
        ensure!(
            e.node == sig.node
                && e.observation == req.observation
                && e.request_hash == request_hash
                && e.variants.len() == req.variants.len(),
            "audit request diverged"
        );
    }
    let mut variants: Vec<Variant> = Vec::new();
    for (i, p) in req.variants.into_iter().enumerate() {
        ensure!(
            named(&p.name) && !variants.iter().any(|v| v.name == p.name),
            "audit variant names must be nonempty and distinct"
        );
        ensure!(
            p.operations.len() <= MAX_OPS && (1..=MAX_MS).contains(&p.timeout_ms),
            "expected at most 64 operations and a 1 to 60000 ms timeout"
        );
        let operations = if let Some(e) = expected {
            let v = &e.variants[i];
            ensure!(
                p.name == v.name
                    && p.timeout_ms == v.timeout_ms
                    && subsequence(&v.operations, &p.operations),
                "invalid reduced audit program"
            );
            v.operations.clone()
        } else {
            p.operations
        };
        variants.push(Variant {
            name: p.name,
            operations,
            timeout_ms: p.timeout_ms,
            elapsed_ns: 0,
            steps: 0,
            result: None,
            error: None,
        });
    }
    Ok(Audit {
        observation: req.observation,
        node: sig.node,
        at_ns,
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

fn finish(sig: &ControlSignal, node: usize) -> Result<Observation> {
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
        Return::Failed { error } => anyhow::bail!(
            "callback failed: {}",
            error.chars().take(256).collect::<String>()
        ),
    }
}

/// The switch can have other parked requests from the same round. Each copy
/// must service them, with its own copy of the parent's response gates.
pub(crate) struct Parent<'a> {
    pub names: &'a [String],
    pub meta: &'a [(String, NodeRole)],
    pub observer: InMemoryJudgeObserver,
    pub deadline: Option<Instant>,
}

/// A private judge receives child marks and signals. No parent sampler,
/// observer, corpus, or coverage frontier participates in a child run.
fn child(
    cluster: &mut Cluster,
    parent: &Parent<'_>,
    sig: &ControlSignal,
    index: usize,
    program: &Variant,
) -> Result<Observation> {
    let mut observer = parent.observer.clone();
    ensure!(
        !observer
            .pending_guest_control
            .iter()
            .any(guest_control::is_audit_return),
        "premature audit result"
    );
    let until = cluster
        .cluster_ns()
        .saturating_add(program.timeout_ms * 1_000_000);
    let wall = Instant::now() + Duration::from_secs(30);
    let deadline = parent.deadline.map_or(wall, |d| d.min(wall));
    cluster.apply_fault_now(
        &FaultKind::ControlRelease {
            name: sig.name.clone(),
            node: Some(sig.node),
            status: 200,
            content_type: Some("application/json".into()),
            body: serde_json::to_vec(&json!({"index":index,"operations":program.operations}))?,
        },
        &mut observer,
    )?;
    let boot = cluster.node_boot_count(sig.node);
    loop {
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
                returned = Some(finish(pending, sig.node)?);
            }
        }
        if let Some(result) = returned {
            return Ok(result);
        }
        service_warm_guest_control(
            cluster,
            &mut observer,
            parent.names,
            parent.meta,
            None,
            true,
        )?;
        let out = cluster.run(&mut observer, Some(until), Some(deadline))?;
        ensure!(
            out.stop != ClusterStop::TimedOut && Instant::now() < deadline,
            "wall timeout"
        );
        ensure!(
            cluster.cluster_ns() < until && out.stop != ClusterStop::MaxVirtualTime,
            "virtual timeout"
        );
        ensure!(
            observer.failed_assertions.iter().all(Vec::is_empty),
            "child assertion failed"
        );
        ensure!(
            observer
                .statuses
                .iter()
                .zip(&parent.observer.statuses)
                .all(|(now, before)| now == before || now.is_none_or(|s| s == 0)),
            "child exited unsuccessfully"
        );
        ensure!(
            boot == cluster.node_boot_count(sig.node)
                && !cluster.node_is_crashed(sig.node)
                && !cluster.node_exited(sig.node),
            "driver stopped without returning"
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
    pub calls: Vec<Audit>,
    pub rejected: Option<String>,
}

impl Log {
    pub(crate) fn check(&self, reasons: &mut Vec<String>) {
        reasons.extend(self.calls.iter().filter_map(Audit::failure));
        reasons.extend(self.rejected.iter().cloned());
    }

    pub(crate) fn run(
        &mut self,
        cluster: &mut Cluster,
        parent: Parent<'_>,
        sig: &ControlSignal,
        expected: Option<&[Audit]>,
    ) -> Result<GuestControlResponse> {
        let call = (|| {
            ensure!(
                parent.meta[sig.node].1 == NodeRole::Driver,
                "only drivers may run audits"
            );
            let plan = expected
                .map(|calls| calls.get(self.calls.len()).context("unexpected audit"))
                .transpose()?;
            prepare(
                sig,
                self.calls.iter().map(|c| c.variants.len()).sum(),
                plan,
                cluster.cluster_ns(),
            )
        })();
        let mut call = match call {
            Ok(call) => call,
            Err(error) => {
                let reason = format!("invalid audit: {error}");
                self.rejected.get_or_insert_with(|| reason.clone());
                return Ok(GuestControlResponse::json(400, json!({"error":reason})));
            }
        };
        let start = cluster.cluster_step();
        let encoders = cluster.node_encoders();
        let checkpoint = cluster.checkpoint()?;
        for (index, variant) in call.variants.iter_mut().enumerate() {
            let result = child(cluster, &parent, sig, index, variant);
            variant.elapsed_ns = cluster.cluster_ns().saturating_sub(call.at_ns);
            variant.steps = cluster.cluster_step().saturating_sub(start);
            // Even a failed callback must leave the parent at the original
            // request. Never continue with a partially restored machine.
            cluster.rewind(checkpoint)?;
            cluster.set_node_encoders(&encoders);
            match result {
                Ok(value) => variant.result = Some(value),
                Err(error) => {
                    variant.error = Some(error.to_string().chars().take(512).collect());
                    break;
                }
            }
        }
        cluster.discard_leaf_checkpoint(checkpoint)?;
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
    fn enforce_both_batch_and_branch_limits() {
        let mut p = json!({"name":"now","timeout_ms":MAX_MS,"operations":vec![0; MAX_OPS]});
        let valid = batch(vec![p.clone()]);
        assert!(prepare(&valid, MAX_CHILDREN - 1, None, 12).is_ok());
        assert!(prepare(&valid, MAX_CHILDREN, None, 12).is_err());
        for programs in [
            vec![],
            vec![p.clone(); 2],
            vec![p.clone(); MAX_VARIANTS + 1],
        ] {
            assert!(prepare(&batch(programs), 0, None, 12).is_err());
        }
        for ms in [0, MAX_MS + 1] {
            p["timeout_ms"] = json!(ms);
            assert!(prepare(&batch(vec![p.clone()]), 0, None, 12).is_err());
        }
        p["timeout_ms"] = json!(1);
        for ops in [
            json!(vec![0; MAX_OPS + 1]),
            json!(["x".repeat(MAX_REQUEST)]),
        ] {
            p["operations"] = ops;
            assert!(prepare(&batch(vec![p.clone()]), 0, None, 12).is_err());
        }
    }

    #[test]
    fn only_ordered_deletions_preserve_the_original_menu() {
        let input = batch(vec![
            json!({"name":"now","timeout_ms":17,"operations":[1,2,1]}),
        ]);
        let original = prepare(&input, 0, None, 2).unwrap();
        let mut reduced = original.clone();
        reduced.variants[0].operations.remove(1);
        assert_eq!(prepare(&input, 0, Some(&reduced), 2).unwrap(), reduced);
        assert_eq!(original.identity(), reduced.identity());
        for invalid in [json!([2, 1, 2]), json!([1, 1, 1]), json!([true])] {
            reduced.variants[0].operations = serde_json::from_value(invalid).unwrap();
            assert!(prepare(&input, 0, Some(&reduced), 3).is_err());
        }
        reduced = original;
        reduced.variants[0].name = "different".into();
        assert!(prepare(&input, 0, Some(&reduced), 3).is_err());
    }

    #[test]
    fn require_one_bounded_observation_from_the_driver() {
        let payload = json!({"evidence":"read","value":null});
        let read = finish(&signal(payload.clone()), 0).unwrap();
        assert_eq!(read.value.as_json(), "null");
        assert!(finish(&signal(payload), 1).is_err());
        for invalid in [
            json!({"evidence":"","value":5}),
            json!({"evidence":"read","value":"x".repeat(MAX_VALUE)}),
            json!({"evidence":"read","error":"failed","value":null}),
            json!({"evidence":"read"}),
            json!({"error":"failed"}),
        ] {
            assert!(finish(&signal(invalid), 0).is_err());
        }
    }

    #[test]
    fn comparison_identity_requires_all_paths_and_values() {
        let input = batch(vec![
            json!({"name":"now","timeout_ms":17,"operations":[]}),
            json!({"name":"later","timeout_ms":17,"operations":[0]}),
        ]);
        let mut call = prepare(&input, 0, None, 2).unwrap();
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
