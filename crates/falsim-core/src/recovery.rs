//! Branch-local recovery contracts. Use the switch's request sequence as the
//! operation ID. A guest process can restart and reuse its own counters.
use anyhow::{Context, Result, bail, ensure};
use falsim_vmm::cluster::{ClusterOutcome, NodeRole};
use falsim_vmm::control::ControlSignal;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
struct Stamp {
    boot_count: u32,
    incarnation: u32,
    payload: String,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Op {
    Read,
    Write,
    Delete,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invocation {
    key: String,
    op: Op,
    value: Option<String>,
    deadline_ms: Option<u64>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Ok,
    Rejected,
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Return {
    id: u64,
    status: Status,
    value: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    key: String,
    value: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    key: String,
    owner: String,
    epoch: u64,
}

struct Call {
    start: u64,
    end: u64,
    op: Op,
    value: Option<String>,
    optional: bool,
}

// Each resource is an independent register, initially absent. Enumerate
// legal serial orders inside overlapping groups only. A timed-out update
// may still take effect until the workload declares the resource settled.
fn check_register(key: &str, calls: &mut [Call], expected: Option<Option<&str>>) -> Result<()> {
    calls.sort_by_key(|c| c.start);
    let mut values = BTreeSet::from([None]);
    let mut rest = calls;
    let mut fuel = 100_000usize;
    while !rest.is_empty() {
        let mut cutoff = rest[0].end;
        let mut n = 1;
        while n < rest.len() && rest[n].start <= cutoff {
            cutoff = cutoff.max(rest[n].end);
            n += 1;
        }
        ensure!(
            n <= 63,
            "{key}: more than 63 connected operations, verification inconclusive"
        );
        let (group, tail) = rest.split_at_mut(n);
        let mut work: Vec<_> = values.iter().map(|v| (0u64, *v)).collect();
        values.clear();
        let mut seen = BTreeSet::new();
        while let Some((mask, value)) = work.pop() {
            ensure!(fuel > 0, "{key}: linearizability search exhausted");
            fuel -= 1;
            if !seen.insert((mask, value)) {
                continue;
            }
            let pending = || {
                group
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) == 0)
            };
            let Some(first_end) = pending().map(|(_, c)| c.end).min() else {
                values.insert(value);
                continue;
            };
            for (i, call) in pending().filter(|(_, c)| c.start <= first_end) {
                let next = mask | (1 << i);
                let wanted = call.value.as_deref();
                if call.optional || (call.op == Op::Read && wanted == value) {
                    work.push((next, value));
                }
                if call.op != Op::Read {
                    work.push((next, wanted));
                }
            }
        }
        ensure!(
            !values.is_empty(),
            "{key}: no linearizable register history at {} ns",
            group[0].start
        );
        rest = tail;
    }
    ensure!(
        expected.is_none_or(|v| values.contains(&v)),
        "{key}: recovered state violates acknowledged history"
    );
    Ok(())
}

pub(crate) fn check(
    at: Option<u64>,
    outcome: &ClusterOutcome,
    signals: &[ControlSignal],
    reasons: &mut Vec<String>,
) {
    let Some(at) = at else { return };
    check_prefix(at, outcome, signals, true, reasons);
}

// The first member of an overlapping group can change when a pending
// update is later rejected. Confirm the exact switch history before
// accepting a changed diagnostic during cutoff completion.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct Prefix {
    count: usize,
    digest: [u8; 32],
}

fn recovery_events(signals: &[ControlSignal]) -> impl Iterator<Item = &ControlSignal> {
    signals
        .iter()
        .filter(|s| s.seq < crate::guest_control::SYNTHETIC_MARK_SEQ_BASE && s.is_recovery_event())
}

impl Prefix {
    pub(crate) fn capture(signals: &[ControlSignal], limit: usize) -> Self {
        let mut hash = blake3::Hasher::new();
        let mut count = 0;
        for signal in recovery_events(signals).take(limit) {
            hash.update(&signal.seq.to_le_bytes());
            hash.update(&signal.ns.to_le_bytes());
            hash.update(&(signal.node as u64).to_le_bytes());
            for field in [&signal.name, &signal.payload] {
                hash.update(&(field.len() as u64).to_le_bytes());
                hash.update(field.as_bytes());
            }
            count += 1;
        }
        Self {
            count,
            digest: *hash.finalize().as_bytes(),
        }
    }

    pub(crate) fn confirm(self, signals: &[ControlSignal]) -> Result<()> {
        let actual = Self::capture(signals, self.count);
        ensure!(
            actual.count == self.count && actual.digest == self.digest,
            "recovery history differs before campaign cutoff"
        );
        Ok(())
    }
}

pub(crate) fn conflict_key(reason: &str) -> Option<&str> {
    let (key, time) = reason
        .strip_prefix("recovery: ")?
        .rsplit_once(": no linearizable register history at ")?;
    time.strip_suffix(" ns")?.parse::<u64>().ok()?;
    Some(key)
}

pub(crate) fn check_prefix(
    at: u64,
    outcome: &ClusterOutcome,
    signals: &[ControlSignal],
    complete: bool,
    reasons: &mut Vec<String>,
) -> Option<Prefix> {
    if let Err(e) = verify(at, outcome, signals, complete) {
        let reason = format!("recovery: {e:#}");
        let prefix = (!complete && conflict_key(&reason).is_some())
            .then(|| Prefix::capture(signals, usize::MAX));
        reasons.push(reason);
        return prefix;
    }
    None
}

fn verify(
    at: u64,
    outcome: &ClusterOutcome,
    signals: &[ControlSignal],
    complete: bool,
) -> Result<()> {
    let mut verified = BTreeSet::new();
    let mut starts = BTreeMap::new();
    let mut owners = BTreeMap::<String, (u64, String)>::new();
    let mut observed = BTreeMap::new();
    let mut logs = BTreeMap::<String, Vec<Call>>::new();
    // Only the switch assigns operation IDs and stamps the issuing boot.
    let mut events: Vec<_> = recovery_events(signals).collect();
    events.sort_by_key(|s| (s.ns, s.seq));
    for s in events {
        let stamp: Stamp = serde_json::from_str(&s.payload).context("invalid recovery stamp")?;
        let boot = (stamp.boot_count, stamp.incarnation);
        let node = outcome.nodes.get(s.node).context("unknown signal source")?;
        ensure!(
            node.role == NodeRole::Driver,
            "{}: expected a driver",
            s.name
        );
        ensure!(
            !verified.contains(&s.node),
            "{}: event after verification",
            node.name
        );
        match s.name.as_str() {
            "falsim.invoke" => {
                let req: Invocation = serde_json::from_str(&stamp.payload)?;
                ensure!(
                    !req.key.is_empty() && (req.op == Op::Write) == req.value.is_some(),
                    "invalid invocation {}",
                    s.seq
                );
                ensure!(
                    !observed.contains_key(&req.key),
                    "{}: operation after observation",
                    req.key
                );
                logs.entry(req.key.clone()).or_default();
                ensure!(
                    starts.insert(s.seq, (s, boot, req)).is_none(),
                    "duplicate invocation"
                );
            }
            "falsim.return" => {
                let reply: Return = serde_json::from_str(&stamp.payload)?;
                let (start, origin, req) = starts
                    .remove(&reply.id)
                    .context("unknown or already completed operation")?;
                ensure!(
                    s.node == start.node,
                    "operation {} completed by another driver",
                    reply.id
                );
                ensure!(
                    origin == boot,
                    "operation {} completed after reboot",
                    reply.id
                );
                ensure!(
                    reply.value.is_none() || (req.op == Op::Read && reply.status == Status::Ok),
                    "unexpected result for operation {}",
                    reply.id
                );
                ensure!(
                    req.deadline_ms
                        .is_none_or(|d| s.ns - start.ns <= d.saturating_mul(1_000_000)),
                    "{}: response deadline exceeded",
                    req.key
                );
                ensure!(
                    !observed.contains_key(&req.key),
                    "{}: completion after observation",
                    req.key
                );
                if reply.status == Status::Rejected
                    || (req.op == Op::Read && reply.status == Status::Unknown)
                {
                    continue;
                }
                let optional = reply.status == Status::Unknown;
                let value = if req.op == Op::Read {
                    reply.value
                } else {
                    req.value
                };
                logs.entry(req.key).or_default().push(Call {
                    start: start.ns,
                    end: if optional { u64::MAX } else { s.ns },
                    optional,
                    op: req.op,
                    value,
                });
            }
            "falsim.owner" => {
                let claim: Ownership = serde_json::from_str(&stamp.payload)?;
                ensure!(
                    !claim.key.is_empty() && !claim.owner.is_empty(),
                    "invalid owner claim"
                );
                if let Some((epoch, owner)) = owners.get(&claim.key) {
                    ensure!(
                        claim.epoch > *epoch || (claim.epoch == *epoch && *owner == claim.owner),
                        "{}: stale or conflicting ownership at epoch {}",
                        claim.key,
                        claim.epoch
                    );
                }
                owners.insert(claim.key, (claim.epoch, claim.owner));
            }
            "falsim.observe" => {
                let obs: Observation = serde_json::from_str(&stamp.payload)?;
                ensure!(!obs.key.is_empty(), "invalid observation");
                ensure!(s.ns >= at, "{}: observation before recovery", obs.key);
                logs.entry(obs.key.clone()).or_default();
                ensure!(
                    observed.insert(obs.key.clone(), obs.value).is_none(),
                    "{}: duplicate final observation",
                    obs.key
                );
            }
            "falsim.verified" => {
                ensure!(s.ns >= at, "{}: verified before recovery", node.name);
                ensure!(
                    boot == (node.boot_count, node.incarnation) && !node.crashed,
                    "{}: verification invalidated by reboot or crash",
                    node.name
                );
                verified.insert(s.node);
            }
            _ => unreachable!(),
        }
    }
    // A driver cannot report another return once it has verified, nor
    // can any driver complete an operation after the key was observed.
    let unverified = outcome
        .nodes
        .iter()
        .enumerate()
        .find(|(idx, node)| node.role == NodeRole::Driver && !verified.contains(idx));
    let closed = complete || unverified.is_none();
    for (id, (start, _, req)) in &starts {
        if closed || verified.contains(&start.node) || observed.contains_key(&req.key) {
            bail!("{}: invocation {id} never completed", req.key);
        }
    }
    if !closed {
        // Reads that already returned must be feasible. A pending update
        // could have taken effect at any point since its invocation.
        for (_, (start, _, req)) in starts {
            if req.op != Op::Read {
                logs.entry(req.key).or_default().push(Call {
                    start: start.ns,
                    end: u64::MAX,
                    op: req.op,
                    value: req.value,
                    optional: true,
                });
            }
        }
        for (key, calls) in &mut logs {
            if observed.contains_key(key) || calls.iter().any(|c| c.op == Op::Read) {
                check_register(key, calls, observed.get(key).map(Option::as_deref))?;
            }
        }
        return Ok(());
    }
    if let Some((_, node)) = unverified {
        bail!("{}: missing falsim.verified after {at} ns", node.name);
    }
    for (key, calls) in &mut logs {
        let final_value = observed
            .get(key)
            .with_context(|| format!("{key}: missing final observation"))?;
        check_register(key, calls, Some(final_value.as_deref()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use falsim_vmm::cluster::{ClusterNodeOutcome, ClusterStop};
    use serde_json::{Value, json};

    fn event(seq: u64, name: &str, value: Value) -> ControlSignal {
        let mut s = ControlSignal {
            seq,
            ns: seq * 1_000_000,
            node: 0,
            name: format!("falsim.{name}"),
            payload: value.to_string(),
            barrier: false,
            conn_id: None,
        };
        s.stamp_recovery(1, 0);
        s
    }

    fn judge(events: &[ControlSignal]) -> Result<()> {
        judge_prefix(events, true)
    }

    fn judge_prefix(events: &[ControlSignal], complete: bool) -> Result<()> {
        verify(5_000_000, &outcome(), events, complete)
    }

    fn outcome() -> ClusterOutcome {
        ClusterOutcome {
            stop: ClusterStop::Completed,
            cluster_ns: 20_000_000,
            cluster_step: 10,
            nodes: vec![ClusterNodeOutcome {
                name: "driver".into(),
                role: NodeRole::Driver,
                steps: 10,
                local_ns: 20_000_000,
                boot_count: 1,
                incarnation: 0,
                crashed: false,
                stop: None,
            }],
            net_stats: Default::default(),
            replacements: 0,
        }
    }

    fn history(status: &str, value: Option<&str>) -> Vec<ControlSignal> {
        vec![
            event(
                1,
                "invoke",
                json!({"key":"k","op":"write","value":"a","deadline_ms":1}),
            ),
            event(2, "return", json!({"id":1,"status":status})),
            event(5, "observe", json!({"key":"k","value":value})),
            event(6, "verified", Value::Null),
        ]
    }

    #[test]
    fn synthetic_marks_cannot_supply_or_invalidate_switch_verification() {
        let mut events = history("ok", Some("a"));
        let mut mark = events.pop().unwrap();
        mark.seq = crate::guest_control::SYNTHETIC_MARK_SEQ_BASE;
        events.push(mark.clone());
        assert!(
            judge(&events)
                .unwrap_err()
                .to_string()
                .contains("missing falsim.verified")
        );
        mark.payload.clear();
        events.push(mark);
        events.push(event(7, "verified", Value::Null));
        judge(&events).unwrap();
    }

    #[test]
    fn acknowledged_rejected_and_ambiguous_updates() {
        for (status, present, absent) in [
            ("ok", true, false),
            ("rejected", false, true),
            ("unknown", true, true),
        ] {
            assert_eq!(judge(&history(status, Some("a"))).is_ok(), present);
            assert_eq!(judge(&history(status, None)).is_ok(), absent);
            assert!(judge(&history(status, Some("other"))).is_err());
        }
        let mut events = history("ok", Some("a"));
        events.push(event(3, "invoke", json!({"op":"delete","key":"k"})));
        events.push(event(4, "return", json!({"id":3,"status":"ok"})));
        assert!(judge(&events).is_err());
        events[2] = event(5, "observe", json!({"key":"k","value":null}));
        judge(&events).unwrap();
    }

    #[test]
    fn cutoff_checks_completed_reads_and_allows_overlapping_writes() {
        let mut events = history("ok", Some("a"))[..2].to_vec();
        events.push(event(4, "invoke", json!({"key":"k","op":"read"})));
        events.push(event(
            5,
            "return",
            json!({"id":4,"status":"ok","value":"b"}),
        ));
        assert!(
            judge_prefix(&events, false)
                .unwrap_err()
                .to_string()
                .contains("no linearizable")
        );
        events.push(event(
            3,
            "invoke",
            json!({"key":"k","op":"write","value":"b"}),
        ));
        judge_prefix(&events, false).unwrap();
        events.last_mut().unwrap().ns = 6_000_000;
        assert!(judge_prefix(&events, false).is_err());
    }

    #[test]
    fn verified_drivers_cannot_repair_incomplete_histories_at_cutoff() {
        let mut events = history("ok", Some("a"));
        events.remove(2);
        judge_prefix(&events[..2], false).unwrap();
        for complete in [false, true] {
            let err = judge_prefix(&events, complete).unwrap_err();
            assert_eq!(err.to_string(), "k: missing final observation");
        }
        let mut two = outcome();
        let mut second = outcome().nodes.pop().unwrap();
        second.name = "second".into();
        two.nodes.push(second);
        verify(5_000_000, &two, &events, false).unwrap();
        let mut observation = event(7, "observe", json!({"key":"k","value":"a"}));
        observation.node = 1;
        let mut verified = event(8, "verified", Value::Null);
        verified.node = 1;
        events.extend([observation, verified]);
        verify(5_000_000, &two, &events, true).unwrap();

        let mut pending = history("ok", Some("a"));
        pending.remove(1);
        judge_prefix(&pending[..1], false).unwrap();
        for closed_by in [1, 2] {
            let mut events = pending.clone();
            events.remove(closed_by);
            let err = verify(5_000_000, &two, &events, false).unwrap_err();
            assert_eq!(err.to_string(), "k: invocation 1 never completed");
        }
    }

    #[test]
    fn rejected_write_changes_diagnostic_but_preserves_impossible_read_prefix() {
        let mut events = vec![
            event(1, "invoke", json!({"key":"k","op":"write","value":"a"})),
            event(2, "invoke", json!({"key":"k","op":"read"})),
            event(3, "return", json!({"id":2,"status":"ok","value":"b"})),
        ];
        let mut reasons = Vec::new();
        let prefix = check_prefix(5_000_000, &outcome(), &events, false, &mut reasons).unwrap();
        assert_eq!(
            reasons,
            ["recovery: k: no linearizable register history at 1000000 ns"]
        );
        assert!(prefix.confirm(&events[..2]).is_err());

        events.extend([
            event(4, "return", json!({"id":1,"status":"rejected"})),
            event(5, "observe", json!({"key":"k","value":null})),
            event(6, "verified", Value::Null),
        ]);
        prefix.confirm(&events).unwrap();
        reasons.clear();
        check(Some(5_000_000), &outcome(), &events, &mut reasons);
        assert_eq!(
            reasons,
            ["recovery: k: no linearizable register history at 2000000 ns"]
        );
        events[2] = event(3, "return", json!({"id":2,"status":"ok","value":"c"}));
        assert!(prefix.confirm(&events).is_err());
    }

    #[test]
    fn interrupted_recovery_checks_only_observed_evidence() {
        let events = history("ok", Some("wrong"));
        assert!(judge_prefix(&events[..1], false).is_ok());
        assert!(judge_prefix(&events[..2], false).is_ok());
        assert!(judge_prefix(&events[..3], false).is_err());
        assert!(judge_prefix(&events[..2], true).is_err());
    }

    #[test]
    fn incomplete_duplicate_and_stale_events_fail_closed() {
        let events = history("ok", Some("a"));
        for i in 0..events.len() {
            let mut missing = events.clone();
            missing.remove(i);
            assert!(judge(&missing).is_err());
            let mut repeated = events.clone();
            repeated.push(events[i].clone());
            assert!(judge(&repeated).is_err());
        }
        let mut early = events.clone();
        early[3].ns = 4_000_000;
        assert!(
            judge(&early)
                .unwrap_err()
                .to_string()
                .contains("before recovery")
        );
        let mut late = events.clone();
        late[1].ns += 1;
        assert!(judge(&late).unwrap_err().to_string().contains("deadline"));
        for i in [0, 3] {
            let mut stale = events.clone();
            stale[i].payload = serde_json::from_str::<Stamp>(&stale[i].payload)
                .unwrap()
                .payload;
            stale[i].stamp_recovery(0, 0);
            assert!(judge(&stale).is_err());
        }
    }

    #[test]
    fn ownership_requires_monotone_epochs_and_one_owner_per_epoch() {
        let mut events = history("ok", Some("a"));
        events.push(event(3, "owner", json!({"key":"k","owner":"a","epoch":2})));
        for (epoch, owner, valid) in [
            (1, "a", false),
            (2, "b", false),
            (2, "a", true),
            (3, "b", true),
        ] {
            events.push(event(
                4,
                "owner",
                json!({"key":"k","owner":owner,"epoch":epoch}),
            ));
            assert_eq!(judge(&events).is_ok(), valid);
            events.pop();
        }
    }

    #[test]
    fn concurrent_reads_and_bounded_search() {
        let mut calls = [
            Call {
                start: 1,
                end: 4,
                op: Op::Write,
                value: Some("new".into()),
                optional: false,
            },
            Call {
                start: 2,
                end: 5,
                op: Op::Read,
                value: None,
                optional: false,
            },
        ];
        check_register("k", &mut calls, Some(Some("new"))).unwrap();
        calls[0].end = 1;
        assert!(check_register("k", &mut calls, Some(Some("new"))).is_err());
        let mut flood: Vec<_> = (0..64)
            .map(|_| Call {
                start: 1,
                end: 2,
                op: Op::Read,
                value: None,
                optional: false,
            })
            .collect();
        assert!(
            check_register("k", &mut flood, None)
                .unwrap_err()
                .to_string()
                .contains("inconclusive")
        );
    }
}
