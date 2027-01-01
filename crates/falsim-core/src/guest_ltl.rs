//! Host-side deterministic event feed (`POST /sim/events`, `POST /sim/observe`)
//! and guest-driven LTL reporting (`POST /sim/ltl`) shared across both
//! `ClusterSession` (`falsim run` / `falsim test` / `falsim serve`) and
//! `WarmCluster` (`falsim explore` / local and Hotbed workers).
//!
//! All state here is `Clone` so warm-root checkpoints, `sim::fork`, and
//! `ExplorePool` branch rewinds inherit exact event sequence cursors, parked
//! deadline waiters, registered LTL drivers, and open obligations with strict
//! sibling isolation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{Hash, Hasher};

use falsim_trace::ltl::{
    LtlFact, LtlPropertyResult, LtlPropertyStatus, LtlViolation, ObligationFrontier,
};
use falsim_trace::net_log::NetEvent;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Maximum retained events per branch before oldest entries roll off and
/// advance `first_available_seq` (triggering explicit gap detection instead of
/// silently dropping events).
pub(crate) const MAX_SIM_EVENTS: usize = 65_536;

/// Default maximum events returned in a single `POST /sim/events` response.
pub(crate) const DEFAULT_MAX_EVENTS_BATCH: usize = 256;

/// Hard upper bound on a single `POST /sim/events` batch to keep HTTP responses
/// bounded.
pub(crate) const MAX_EVENTS_BATCH: usize = 2048;

/// One deterministically ordered cluster infrastructure or guest observation
/// event delivered to an in-guest driver via `POST http://falsim/sim/events`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SimEvent {
    /// Strictly monotonic 1-based sequence number. Repeated events always
    /// receive distinct sequence numbers.
    pub seq: u64,
    /// Canonical cluster virtual timestamp in nanoseconds.
    pub cluster_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u64>,
    pub kind: String,
    pub payload: Value,
}

/// Explicit delivery gap reported when a consumer's `since_seq` predates the
/// oldest event still retained in [`SimEventLog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SimEventGap {
    pub expected_seq: u64,
    pub first_available_seq: u64,
}

/// A parked `POST http://falsim/sim/events` long-poll waiting for either a new
/// event (`seq > since_seq`) or canonical virtual time `wait_until_ns`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ParkedEventWaiter {
    pub(crate) barrier_name: String,
    pub(crate) node: usize,
    pub(crate) since_seq: u64,
    pub(crate) wait_until_ns: Option<u64>,
    pub(crate) max_events: usize,
}

/// Ready response for a previously parked [`ParkedEventWaiter`].
#[derive(Clone, Debug)]
pub(crate) struct ReadyEventWaiter {
    pub(crate) barrier_name: String,
    pub(crate) node: usize,
    pub(crate) body: Value,
}

/// Sequenced deterministic cluster event feed shared by `SessionRecorder` and
/// `InMemoryJudgeObserver`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SimEventLog {
    next_seq: u64,
    first_available_seq: u64,
    max_retained: usize,
    events: VecDeque<SimEvent>,
    #[serde(default)]
    waiters: Vec<ParkedEventWaiter>,
    #[serde(default)]
    last_clock_ns: u64,
}

impl Default for SimEventLog {
    fn default() -> Self {
        Self::with_capacity(MAX_SIM_EVENTS)
    }
}

impl SimEventLog {
    pub(crate) fn with_capacity(max_retained: usize) -> Self {
        Self {
            next_seq: 1,
            first_available_seq: 1,
            max_retained: max_retained.max(1),
            events: VecDeque::new(),
            waiters: Vec::new(),
            last_clock_ns: 0,
        }
    }

    pub(crate) fn note_clock(&mut self, cluster_ns: u64) {
        self.last_clock_ns = self.last_clock_ns.max(cluster_ns);
    }

    pub(crate) fn latest_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    /// Appends one event, preserving repeated occurrences with unique monotonic
    /// sequence numbers and updating `first_available_seq` if the cap is hit.
    pub(crate) fn push(
        &mut self,
        cluster_ns: u64,
        node: Option<String>,
        step: Option<u64>,
        kind: impl Into<String>,
        payload: Value,
    ) -> u64 {
        self.last_clock_ns = self.last_clock_ns.max(cluster_ns);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.events.len() >= self.max_retained {
            self.events.pop_front();
            if let Some(front) = self.events.front() {
                self.first_available_seq = front.seq;
            } else {
                self.first_available_seq = seq;
            }
        }
        self.events.push_back(SimEvent {
            seq,
            cluster_ns,
            node,
            step,
            kind: kind.into(),
            payload,
        });
        seq
    }

    /// Appends infrastructure fault/lifecycle events from a [`NetEvent`].
    /// High-volume packet frame events (`Tx`, `Deliver`, `Drop`, `Duplicate`,
    /// `Clog`, `Unclog`) are excluded from the control feed.
    pub(crate) fn push_net_event(&mut self, event: &NetEvent, node_names: &[String]) {
        let name = |idx: usize| {
            node_names
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("node{idx}"))
        };
        match event {
            NetEvent::NodeCrash { ns, node } => {
                self.push(*ns, Some(name(*node)), None, "node_crash", json!({}));
            }
            NetEvent::NodeRestart {
                ns,
                node,
                boot_count,
            } => {
                self.push(
                    *ns,
                    Some(name(*node)),
                    None,
                    "node_restart",
                    json!({ "boot_count": boot_count }),
                );
            }
            NetEvent::NodeReplace {
                ns,
                node,
                incarnation,
                boot_count,
            } => {
                self.push(
                    *ns,
                    Some(name(*node)),
                    None,
                    "node_replace",
                    json!({
                        "incarnation": incarnation,
                        "boot_count": boot_count,
                    }),
                );
            }
            NetEvent::NodePause { ns, node } => {
                self.push(*ns, Some(name(*node)), None, "node_pause", json!({}));
            }
            NetEvent::NodeResume { ns, node } => {
                self.push(*ns, Some(name(*node)), None, "node_resume", json!({}));
            }
            NetEvent::Partition {
                ns,
                blocked_pairs,
                asymmetric,
            } => {
                self.push(
                    *ns,
                    None,
                    None,
                    "partition",
                    json!({
                        "blocked_pairs": blocked_pairs,
                        "asymmetric": asymmetric,
                    }),
                );
            }
            NetEvent::Heal { ns } => {
                self.push(*ns, None, None, "heal", json!({}));
            }
            NetEvent::DiskStall { ns, node, until_ns } => {
                self.push(
                    *ns,
                    Some(name(*node)),
                    None,
                    "disk_stall",
                    json!({ "until_ns": until_ns }),
                );
            }
            NetEvent::DiskUnstall { ns, node } => {
                self.push(*ns, Some(name(*node)), None, "disk_unstall", json!({}));
            }
            NetEvent::DiskError {
                ns,
                node,
                io_error_ppm,
                until_ns,
            } => {
                self.push(
                    *ns,
                    Some(name(*node)),
                    None,
                    "disk_error",
                    json!({
                        "io_error_ppm": io_error_ppm,
                        "until_ns": until_ns,
                    }),
                );
            }
            NetEvent::DiskPowerLoss {
                ns,
                node,
                dirty_dropped,
                partial_flushed,
                torn_sectors,
            } => {
                self.push(
                    *ns,
                    Some(name(*node)),
                    None,
                    "disk_power_loss",
                    json!({
                        "dirty_dropped": dirty_dropped,
                        "partial_flushed": partial_flushed,
                        "torn_sectors": torn_sectors,
                    }),
                );
            }
            NetEvent::ClockStep { ns, node, delta_ns } => {
                self.push(
                    *ns,
                    Some(name(*node)),
                    None,
                    "clock_step",
                    json!({ "delta_ns": delta_ns }),
                );
            }
            NetEvent::ClockDrift {
                ns,
                node,
                drift_ppm,
            } => {
                self.push(
                    *ns,
                    Some(name(*node)),
                    None,
                    "clock_drift",
                    json!({ "drift_ppm": drift_ppm }),
                );
            }
            NetEvent::Tx { .. }
            | NetEvent::Deliver { .. }
            | NetEvent::Drop { .. }
            | NetEvent::Duplicate { .. }
            | NetEvent::Clog { .. }
            | NetEvent::Unclog { .. }
            | NetEvent::LinkUpdated { .. }
            | NetEvent::NemesisToggled { .. }
            | NetEvent::BuggifyToggled { .. } => {
                self.note_clock(event.ns());
            }
        }
    }

    /// Appends a guest/driver control signal into the ordered event feed.
    pub(crate) fn push_signal(
        &mut self,
        cluster_ns: u64,
        node: String,
        step: Option<u64>,
        name: &str,
        raw_payload: &str,
    ) {
        let parsed = serde_json::from_str::<Value>(raw_payload)
            .unwrap_or_else(|_| Value::String(raw_payload.to_string()));
        self.push(
            cluster_ns,
            Some(node),
            step,
            "signal",
            json!({
                "name": name,
                "payload": parsed,
            }),
        );
    }

    /// Appends a single structured observation `(node, step, cluster_ns, key, value)`.
    pub(crate) fn push_observation(
        &mut self,
        cluster_ns: u64,
        node: String,
        step: Option<u64>,
        key: String,
        value: Value,
    ) -> u64 {
        self.push(
            cluster_ns,
            Some(node),
            step,
            "observe",
            json!({
                "key": key,
                "value": value,
            }),
        )
    }

    /// Earliest armed `wait_until_ns` deadline across all parked event waiters.
    pub(crate) fn next_wake_ns(&self) -> Option<u64> {
        self.waiters.iter().filter_map(|w| w.wait_until_ns).min()
    }

    /// True if any parked waiter can now be woken (new events, delivery gap, or
    /// its `wait_until_ns` deadline has been reached).
    pub(crate) fn has_ready_waiter(&self, cluster_ns: u64) -> bool {
        let now = cluster_ns.max(self.last_clock_ns);
        self.waiters.iter().any(|w| self.waiter_ready(w, now))
    }

    fn waiter_ready(&self, w: &ParkedEventWaiter, cluster_ns: u64) -> bool {
        self.gap_for(w.since_seq).is_some()
            || self.latest_seq() > w.since_seq
            || w.wait_until_ns.is_none_or(|dl| cluster_ns >= dl)
    }

    fn gap_for(&self, since_seq: u64) -> Option<SimEventGap> {
        let expected_seq = since_seq.saturating_add(1);
        if expected_seq < self.first_available_seq {
            Some(SimEventGap {
                expected_seq,
                first_available_seq: self.first_available_seq,
            })
        } else {
            None
        }
    }

    /// Builds a `POST /sim/events` response immediately if events/gap/deadline
    /// are already ready; otherwise returns `None` (caller should park the
    /// waiter).
    pub(crate) fn try_poll_now(
        &self,
        since_seq: u64,
        wait_until_ns: Option<u64>,
        max_events: usize,
        cluster_ns: u64,
    ) -> Option<Value> {
        let now = cluster_ns.max(self.last_clock_ns);
        let gap = self.gap_for(since_seq);
        let has_events = self.latest_seq() > since_seq;
        let deadline_hit = wait_until_ns.is_none_or(|dl| now >= dl);
        if gap.is_none() && !has_events && !deadline_hit {
            return None;
        }
        Some(self.build_response(since_seq, max_events, now, gap, has_events))
    }

    pub(crate) fn park_waiter(&mut self, waiter: ParkedEventWaiter) {
        self.waiters.push(waiter);
    }

    /// Drains all waiters that are ready at `cluster_ns`.
    pub(crate) fn drain_ready_waiters(&mut self, cluster_ns: u64) -> Vec<ReadyEventWaiter> {
        let now = cluster_ns.max(self.last_clock_ns);
        let mut ready = Vec::new();
        let mut still_waiting = Vec::new();
        for w in std::mem::take(&mut self.waiters) {
            if self.waiter_ready(&w, now) {
                let gap = self.gap_for(w.since_seq);
                let has_events = self.latest_seq() > w.since_seq;
                let body = self.build_response(w.since_seq, w.max_events, now, gap, has_events);
                ready.push(ReadyEventWaiter {
                    barrier_name: w.barrier_name,
                    node: w.node,
                    body,
                });
            } else {
                still_waiting.push(w);
            }
        }
        self.waiters = still_waiting;
        ready
    }

    fn build_response(
        &self,
        since_seq: u64,
        max_events: usize,
        cluster_ns: u64,
        gap: Option<SimEventGap>,
        has_events: bool,
    ) -> Value {
        let cap = max_events.clamp(1, MAX_EVENTS_BATCH);
        let mut batch = Vec::new();
        for ev in &self.events {
            if ev.seq > since_seq {
                batch.push(ev.clone());
                if batch.len() >= cap {
                    break;
                }
            }
        }
        let next_seq = batch
            .last()
            .map(|e| e.seq)
            .unwrap_or_else(|| since_seq.max(self.first_available_seq.saturating_sub(1)));
        let woke_reason = if gap.is_some() {
            "gap"
        } else if has_events {
            "events"
        } else {
            "deadline"
        };
        let mut out = json!({
            "ok": true,
            "cluster_ns": cluster_ns,
            "next_seq": next_seq,
            "latest_seq": self.latest_seq(),
            "woke_reason": woke_reason,
            "events": batch,
        });
        if let Some(g) = gap {
            out["gap"] = json!(g);
        }
        out
    }
}

/// Active obligation reported by an in-guest LTL driver so the host can:
/// 1. emit `Point::LtlObligation` coverage feedback,
/// 2. schedule high-priority targeted fault forks while recovery is pending, and
/// 3. detect budget cutoffs (`Inconclusive`) or expired deadlines if the branch
///    stops before the guest finalizes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OpenGuestObligation {
    pub(crate) node: usize,
    pub(crate) property_id: String,
    pub(crate) obligation_hash: u64,
    pub(crate) onset_ns: u64,
    pub(crate) deadline_ns: Option<u64>,
    pub(crate) scenario: Option<String>,
}

/// High-priority targeted fork trigger emitted whenever a guest driver opens a
/// new temporal obligation (e.g. a recovery window after writer loss).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ObligationTrigger {
    pub(crate) property_id: String,
    pub(crate) scenario: Option<String>,
    pub(crate) at_ns: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RegisteredPropMeta {
    description: Option<String>,
    scenario: Option<String>,
    has_implication: bool,
}

/// Host-side tracker for guest-owned live LTL properties reported over
/// `POST http://falsim/sim/ltl`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct GuestLtlTracker {
    #[serde(default)]
    registered_nodes: BTreeSet<usize>,
    #[serde(default)]
    finalized_nodes: BTreeSet<usize>,
    #[serde(default)]
    registered_props: BTreeMap<String, RegisteredPropMeta>,
    #[serde(default)]
    open_obligations: BTreeMap<String, OpenGuestObligation>,
    #[serde(default)]
    seen_obligations: BTreeSet<(u64, u64)>,
    #[serde(default)]
    new_obligations: Vec<ObligationFrontier>,
    #[serde(default)]
    obligation_triggers: Vec<ObligationTrigger>,
    #[serde(default)]
    results: BTreeMap<String, LtlPropertyResult>,
    #[serde(default)]
    fail_fast_triggered: bool,
}

fn open_obligation_key(node: usize, property_id: &str, obligation_hash: u64) -> String {
    format!("{node}:{property_id}:{obligation_hash}")
}

impl GuestLtlTracker {
    pub(crate) fn clone_for_branch(&self) -> Self {
        let mut out = self.clone();
        out.new_obligations.clear();
        out.obligation_triggers.clear();
        out
    }

    pub(crate) fn should_stop_fail_fast(&self) -> bool {
        self.fail_fast_triggered
    }

    pub(crate) fn drain_new_obligations(&mut self) -> Vec<ObligationFrontier> {
        std::mem::take(&mut self.new_obligations)
    }

    pub(crate) fn drain_obligation_triggers(&mut self) -> Vec<ObligationTrigger> {
        std::mem::take(&mut self.obligation_triggers)
    }

    pub(crate) fn is_active(&self) -> bool {
        !self.registered_nodes.is_empty()
            || !self.results.is_empty()
            || !self.open_obligations.is_empty()
    }

    /// Handles one `POST http://falsim/sim/ltl` payload from `src_node`.
    pub(crate) fn handle_action(
        &mut self,
        src_node: usize,
        cluster_ns: u64,
        body: &Value,
    ) -> Result<Value, String> {
        let action = body
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| "sim/ltl requires string field \"action\"".to_string())?;
        match action {
            "register" => {
                self.registered_nodes.insert(src_node);
                if let Some(props) = body.get("properties").and_then(Value::as_array) {
                    for item in props {
                        if let Some(id) = item.get("id").and_then(Value::as_str) {
                            let meta = self.registered_props.entry(id.to_string()).or_default();
                            if let Some(d) = item.get("description").and_then(Value::as_str) {
                                meta.description = Some(d.to_string());
                            }
                            if let Some(sc) = item.get("scenario").and_then(Value::as_str) {
                                meta.scenario = Some(sc.to_string());
                            }
                            if let Some(imp) = item.get("has_implication").and_then(Value::as_bool)
                            {
                                meta.has_implication = imp;
                            }
                        }
                    }
                }
                Ok(json!({ "ok": true, "cluster_ns": cluster_ns }))
            }
            "obligation_open" => {
                let property_id = body
                    .get("property_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "obligation_open requires \"property_id\"".to_string())?
                    .to_string();
                let obligation_hash = body
                    .get("obligation_hash")
                    .and_then(Value::as_u64)
                    .unwrap_or_else(|| hash_str(&property_id));
                let onset_ns = body
                    .get("onset_ns")
                    .and_then(Value::as_u64)
                    .unwrap_or(cluster_ns);
                let deadline_ns = body.get("deadline_ns").and_then(Value::as_u64);
                let scenario = body
                    .get("scenario")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let property_hash = hash_str(&property_id);
                if self
                    .seen_obligations
                    .insert((property_hash, obligation_hash))
                {
                    self.new_obligations.push(ObligationFrontier {
                        property_hash,
                        obligation_hash,
                        at_ns: onset_ns,
                    });
                }
                self.obligation_triggers.push(ObligationTrigger {
                    property_id: property_id.clone(),
                    scenario: scenario.clone(),
                    at_ns: onset_ns,
                });
                self.open_obligations.insert(
                    open_obligation_key(src_node, &property_id, obligation_hash),
                    OpenGuestObligation {
                        node: src_node,
                        property_id,
                        obligation_hash,
                        onset_ns,
                        deadline_ns,
                        scenario,
                    },
                );
                Ok(json!({ "ok": true, "cluster_ns": cluster_ns }))
            }
            "obligation_close" => {
                let property_id = body
                    .get("property_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "obligation_close requires \"property_id\"".to_string())?
                    .to_string();
                let obligation_hash = body
                    .get("obligation_hash")
                    .and_then(Value::as_u64)
                    .unwrap_or_else(|| hash_str(&property_id));
                self.open_obligations
                    .remove(&open_obligation_key(src_node, &property_id, obligation_hash));
                Ok(json!({ "ok": true, "cluster_ns": cluster_ns }))
            }
            "violation" => {
                let v_val = body
                    .get("violation")
                    .ok_or_else(|| "violation requires \"violation\" object".to_string())?;
                let violation: LtlViolation = serde_json::from_value(v_val.clone())
                    .map_err(|e| format!("invalid LtlViolation payload: {e}"))?;
                let fail_fast = body
                    .get("fail_fast")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let entry = self
                    .results
                    .entry(violation.property_id.clone())
                    .or_insert_with(|| LtlPropertyResult {
                        id: violation.property_id.clone(),
                        description: violation.description.clone(),
                        status: LtlPropertyStatus::Fail,
                        has_implication: self
                            .registered_props
                            .get(&violation.property_id)
                            .is_some_and(|m| m.has_implication),
                        antecedent_hits: 0,
                        steps_evaluated: 0,
                        end_ns: cluster_ns,
                        violations: Vec::new(),
                    });
                entry.status = LtlPropertyStatus::Fail;
                entry.end_ns = entry.end_ns.max(violation.violation_ns).max(cluster_ns);
                if !entry.violations.contains(&violation) {
                    entry.violations.push(violation);
                }
                if fail_fast {
                    self.fail_fast_triggered = true;
                }
                Ok(json!({ "ok": true, "cluster_ns": cluster_ns }))
            }
            "finish" => {
                self.finalized_nodes.insert(src_node);
                // Clear open obligations owned by this node now that it reported final verdicts.
                self.open_obligations.retain(|_, ob| ob.node != src_node);
                let res_val = body
                    .get("results")
                    .ok_or_else(|| "finish requires \"results\" array".to_string())?;
                let incoming: Vec<LtlPropertyResult> = serde_json::from_value(res_val.clone())
                    .map_err(|e| format!("invalid LtlPropertyResult array: {e}"))?;
                for res in incoming {
                    self.merge_result(res);
                }
                Ok(json!({ "ok": true, "cluster_ns": cluster_ns }))
            }
            other => Err(format!("unknown sim/ltl action {other:?}")),
        }
    }

    fn merge_result(&mut self, incoming: LtlPropertyResult) {
        match self.results.get_mut(&incoming.id) {
            Some(existing) => {
                if existing.description.is_none() {
                    existing.description = incoming.description;
                }
                existing.has_implication |= incoming.has_implication;
                existing.antecedent_hits = existing.antecedent_hits.max(incoming.antecedent_hits);
                existing.steps_evaluated = existing.steps_evaluated.max(incoming.steps_evaluated);
                existing.end_ns = existing.end_ns.max(incoming.end_ns);
                for v in incoming.violations {
                    if !existing.violations.contains(&v) {
                        existing.violations.push(v);
                    }
                }
                // Preserve Fail above everything else; never let Pass/Inconclusive mask Fail.
                if !existing.violations.is_empty()
                    || existing.status == LtlPropertyStatus::Fail
                    || incoming.status == LtlPropertyStatus::Fail
                {
                    existing.status = LtlPropertyStatus::Fail;
                } else if incoming.status == LtlPropertyStatus::Inconclusive
                    || existing.status == LtlPropertyStatus::Inconclusive
                {
                    existing.status = LtlPropertyStatus::Inconclusive;
                } else if incoming.status == LtlPropertyStatus::Unmet {
                    existing.status = LtlPropertyStatus::Unmet;
                } else {
                    existing.status = LtlPropertyStatus::Pass;
                }
            }
            None => {
                self.results.insert(incoming.id.clone(), incoming);
            }
        }
    }

    /// Finalizes guest-reported LTL outcomes at the end of a run or branch,
    /// performing independent host-side driver-liveness detection and
    /// budget-cutoff `Inconclusive` classification while preserving all real
    /// failures.
    pub(crate) fn finalize(
        &mut self,
        end_ns: u64,
        budget_cutoff: bool,
        node_names: &[String],
    ) -> Vec<LtlPropertyResult> {
        if !self.is_active() {
            return Vec::new();
        }
        // Any still-open obligation whose deadline already passed is a real failure;
        // any still-open obligation cut off before its deadline is Inconclusive.
        let remaining_open: Vec<OpenGuestObligation> =
            self.open_obligations.values().cloned().collect();
        for ob in &remaining_open {
            if let Some(deadline) = ob.deadline_ns
                && end_ns > deadline
            {
                let v = LtlViolation {
                    property_id: ob.property_id.clone(),
                    description: self
                        .registered_props
                        .get(&ob.property_id)
                        .and_then(|m| m.description.clone()),
                    scenario: ob.scenario.clone(),
                    onset_ns: ob.onset_ns,
                    violation_ns: end_ns,
                    node: node_names.get(ob.node).cloned(),
                    step: None,
                    summary: format!(
                        "pending obligation opened at {:.3}ms exceeded deadline {:.3}ms (run ended at {:.3}ms)",
                        ob.onset_ns as f64 / 1_000_000.0,
                        deadline as f64 / 1_000_000.0,
                        end_ns as f64 / 1_000_000.0,
                    ),
                    proof: vec![LtlFact {
                        node: node_names
                            .get(ob.node)
                            .cloned()
                            .unwrap_or_else(|| format!("node{}", ob.node)),
                        step: None,
                        ns: ob.onset_ns,
                        key: "ltl.obligation_deadline_ns".to_string(),
                        value: json!(deadline),
                    }],
                };
                self.merge_result(LtlPropertyResult {
                    id: ob.property_id.clone(),
                    description: v.description.clone(),
                    status: LtlPropertyStatus::Fail,
                    has_implication: self
                        .registered_props
                        .get(&ob.property_id)
                        .is_some_and(|m| m.has_implication),
                    antecedent_hits: 1,
                    steps_evaluated: 1,
                    end_ns,
                    violations: vec![v],
                });
            } else if budget_cutoff {
                self.merge_result(LtlPropertyResult {
                    id: ob.property_id.clone(),
                    description: self
                        .registered_props
                        .get(&ob.property_id)
                        .and_then(|m| m.description.clone()),
                    status: LtlPropertyStatus::Inconclusive,
                    has_implication: self
                        .registered_props
                        .get(&ob.property_id)
                        .is_some_and(|m| m.has_implication),
                    antecedent_hits: 1,
                    steps_evaluated: 1,
                    end_ns,
                    violations: Vec::new(),
                });
            }
        }

        // Independent host driver-liveness check: if a registered driver node
        // died, exited, or stalled without calling `finish` (and we were NOT
        // interrupted solely by a budget cutoff or an already-confirmed fail-fast
        // violation), fail the branch explicitly so a dead driver can never mask
        // a violation as Pass.
        let has_real_failure = self
            .results
            .values()
            .any(|r| r.status == LtlPropertyStatus::Fail || !r.violations.is_empty());
        for &node_idx in &self.registered_nodes.clone() {
            if self.finalized_nodes.contains(&node_idx) {
                continue;
            }
            let node_name = node_names
                .get(node_idx)
                .cloned()
                .unwrap_or_else(|| format!("node{node_idx}"));
            if budget_cutoff {
                // Ensure any registered property without a verdict yet is
                // marked Inconclusive rather than silently omitted.
                for (id, meta) in self.registered_props.clone() {
                    if !self.results.contains_key(&id) {
                        self.results.insert(
                            id.clone(),
                            LtlPropertyResult {
                                id,
                                description: meta.description,
                                status: LtlPropertyStatus::Inconclusive,
                                has_implication: meta.has_implication,
                                antecedent_hits: 0,
                                steps_evaluated: 0,
                                end_ns,
                                violations: Vec::new(),
                            },
                        );
                    }
                }
            } else if !has_real_failure {
                let v = LtlViolation {
                    property_id: "driver_liveness".to_string(),
                    description: Some("registered LTL driver must finalize before stop".into()),
                    scenario: Some("driver_not_finalized".to_string()),
                    onset_ns: 0,
                    violation_ns: end_ns,
                    node: Some(node_name.clone()),
                    step: None,
                    summary: format!(
                        "LTL driver node {node_name:?} stopped at {:.3}ms without finalizing registered properties",
                        end_ns as f64 / 1_000_000.0
                    ),
                    proof: vec![LtlFact {
                        node: node_name,
                        step: None,
                        ns: end_ns,
                        key: "ltl.driver_finalized".to_string(),
                        value: json!(false),
                    }],
                };
                self.merge_result(LtlPropertyResult {
                    id: "driver_liveness".to_string(),
                    description: v.description.clone(),
                    status: LtlPropertyStatus::Fail,
                    has_implication: false,
                    antecedent_hits: 0,
                    steps_evaluated: 1,
                    end_ns,
                    violations: vec![v],
                });
            }
        }

        self.results.values().cloned().collect()
    }
}

fn hash_str(s: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_event_log_preserves_repeated_events_and_detects_gaps() {
        let mut log = SimEventLog::with_capacity(3);
        let s1 = log.push_observation(10, "n0".into(), Some(1), "k".into(), json!("same"));
        let s2 = log.push_observation(20, "n0".into(), Some(2), "k".into(), json!("same"));
        assert_eq!((s1, s2), (1, 2));

        let resp = log
            .try_poll_now(0, None, 10, 20)
            .expect("events available");
        assert_eq!(resp["events"].as_array().unwrap().len(), 2);
        assert_eq!(resp["next_seq"], 2);
        assert!(resp.get("gap").is_none());

        // Overflow ring (capacity 3): pushes seq 3, 4, 5 -> seq 1 and 2 evicted.
        log.push_observation(30, "n0".into(), Some(3), "k".into(), json!(3));
        log.push_observation(40, "n0".into(), Some(4), "k".into(), json!(4));
        log.push_observation(50, "n0".into(), Some(5), "k".into(), json!(5));

        let gap_resp = log
            .try_poll_now(0, None, 10, 50)
            .expect("gap reported immediately");
        assert_eq!(gap_resp["woke_reason"], "gap");
        assert_eq!(gap_resp["gap"]["expected_seq"], 1);
        assert_eq!(gap_resp["gap"]["first_available_seq"], 3);
    }

    #[test]
    fn sim_event_log_parks_and_wakes_on_deadline_or_event() {
        let mut log = SimEventLog::default();
        assert!(log.try_poll_now(0, Some(500), 10, 100).is_none());
        log.park_waiter(ParkedEventWaiter {
            barrier_name: "ctl:1:events".into(),
            node: 0,
            since_seq: 0,
            wait_until_ns: Some(500),
            max_events: 10,
        });
        assert_eq!(log.next_wake_ns(), Some(500));
        assert!(!log.has_ready_waiter(400));
        assert!(log.has_ready_waiter(500));

        let woke = log.drain_ready_waiters(500);
        assert_eq!(woke.len(), 1);
        assert_eq!(woke[0].body["woke_reason"], "deadline");
        assert_eq!(woke[0].body["cluster_ns"], 500);
        assert!(woke[0].body["events"].as_array().unwrap().is_empty());
    }

    #[test]
    fn guest_ltl_tracker_detects_dead_driver_and_preserves_same_tick_fail() {
        let nodes = vec!["driver".to_string(), "store".to_string()];

        // Case 1: driver registers and stops without finalizing (no budget cutoff) -> driver_liveness FAIL.
        let mut dead = GuestLtlTracker::default();
        dead.handle_action(
            0,
            10,
            &json!({ "action": "register", "properties": [{ "id": "recovery" }] }),
        )
        .unwrap();
        let res_dead = dead.finalize(100, false, &nodes);
        assert_eq!(res_dead.len(), 1);
        assert_eq!(res_dead[0].id, "driver_liveness");
        assert_eq!(res_dead[0].status, LtlPropertyStatus::Fail);

        // Case 2: budget cutoff while obligation pending before deadline -> Inconclusive,
        // while a real confirmed failure on another property is preserved as Fail.
        let mut cutoff = GuestLtlTracker::default();
        cutoff
            .handle_action(
                0,
                10,
                &json!({ "action": "register", "properties": [{ "id": "recovery" }, { "id": "safety" }] }),
            )
            .unwrap();
        cutoff
            .handle_action(
                0,
                100,
                &json!({
                    "action": "obligation_open",
                    "property_id": "recovery",
                    "obligation_hash": 42,
                    "onset_ns": 100,
                    "deadline_ns": 800,
                    "scenario": "writer_loss",
                }),
            )
            .unwrap();
        cutoff
            .handle_action(
                0,
                400,
                &json!({
                    "action": "violation",
                    "violation": {
                        "property_id": "safety",
                        "scenario": "lost_ack_write",
                        "onset_ns": 100,
                        "violation_ns": 400,
                        "summary": "acknowledged write missing after heal",
                        "proof": []
                    }
                }),
            )
            .unwrap();
        let res_cut = cutoff.finalize(400, true, &nodes);
        let rec = res_cut.iter().find(|r| r.id == "recovery").unwrap();
        let saf = res_cut.iter().find(|r| r.id == "safety").unwrap();
        assert_eq!(rec.status, LtlPropertyStatus::Inconclusive);
        assert_eq!(saf.status, LtlPropertyStatus::Fail);
    }
}
