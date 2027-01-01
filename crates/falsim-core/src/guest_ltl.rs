//! Host-side deterministic event feed (`POST /sim/feed`, `POST /sim/observe`)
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

/// Default maximum events returned in a single `POST /sim/feed` response.
pub(crate) const DEFAULT_MAX_EVENTS_BATCH: usize = 256;

/// Hard upper bound on a single `POST /sim/feed` batch to keep HTTP responses
/// bounded.
pub(crate) const MAX_EVENTS_BATCH: usize = 2048;

/// Deepest nesting the feed stores in one value. JSON readers stop at 128
/// levels, and a snapshot, a feed page and a report each wrap values further.
pub(crate) const MAX_VALUE_DEPTH: usize = 64;
/// Deepest nesting accepted in a whole `/sim/ltl` request.
const MAX_REPORT_DEPTH: usize = MAX_VALUE_DEPTH + 16;

/// Whether `value` nests at most `limit` containers.
pub(crate) fn fits_depth(value: &Value, limit: usize) -> bool {
    match value {
        Value::Array(items) => limit > 0 && items.iter().all(|v| fits_depth(v, limit - 1)),
        Value::Object(map) => limit > 0 && map.values().all(|v| fits_depth(v, limit - 1)),
        _ => true,
    }
}

/// Keeps a value too deep to read back as its JSON text.
fn storable(value: Value) -> Value {
    if fits_depth(&value, MAX_VALUE_DEPTH) {
        value
    } else {
        Value::String(value.to_string())
    }
}

/// One deterministically ordered cluster infrastructure or guest observation
/// event delivered to an in-guest driver via `POST http://falsim/sim/feed`.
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

/// A parked `POST http://falsim/sim/feed` long-poll waiting for either a new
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
    waiters: Vec<ParkedEventWaiter>,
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

    /// Rejects restored state that could not have come from a live log.
    pub(crate) fn validate(&self, node_count: usize) -> Result<(), String> {
        let first = self.events.front().map_or(self.next_seq, |e| e.seq);
        let contiguous = self.events.iter().zip(first..).all(|(e, seq)| e.seq == seq);
        if self.max_retained == 0
            || self.events.len() > self.max_retained
            || first != self.first_available_seq
            || !contiguous
            || first.checked_add(self.events.len() as u64) != Some(self.next_seq)
        {
            return Err("event feed sequence numbers are inconsistent".to_string());
        }
        match self.waiters.iter().find(|w| w.node >= node_count) {
            Some(w) => Err(format!("event feed waiter references node {}", w.node)),
            None => Ok(()),
        }
    }

    /// True once a consumer that acknowledged `acked_seq` has seen every event
    /// stamped at or before `cluster_ns`.
    fn consumed_through(&self, acked_seq: u64, cluster_ns: u64) -> bool {
        self.gap_for(acked_seq).is_none()
            && self
                .events
                .iter()
                .all(|e| e.seq <= acked_seq || e.cluster_ns > cluster_ns)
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
                "payload": storable(parsed),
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
                "value": storable(value),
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

    /// Builds a `POST /sim/feed` response immediately if events/gap/deadline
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
/// 3. classify the property if the branch stops before the guest finalizes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OpenGuestObligation {
    property_id: String,
    obligation_hash: u64,
    onset_ns: u64,
    deadline_ns: Option<u64>,
    /// Whether missing the deadline alone fails the property. False for one
    /// alternative of an `or`, where another can still hold.
    definitive_on_expiry: bool,
    scenario: Option<String>,
}

/// High-priority targeted fork trigger emitted whenever a guest driver opens a
/// new temporal obligation (e.g. a recovery window after writer loss).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ObligationTrigger {
    pub(crate) property_id: String,
    pub(crate) scenario: Option<String>,
    pub(crate) at_ns: u64,
}

fn required_antecedent() -> bool {
    true
}

/// One property declared by `action: "register"`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct RegisteredProperty {
    id: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    scenario: Option<String>,
    #[serde(default)]
    has_implication: bool,
    #[serde(default = "required_antecedent")]
    require_antecedent: bool,
}

impl RegisteredProperty {
    fn result(
        &self,
        status: LtlPropertyStatus,
        end_ns: u64,
        violations: Vec<LtlViolation>,
    ) -> LtlPropertyResult {
        LtlPropertyResult {
            id: self.id.clone(),
            description: self.description.clone(),
            status,
            has_implication: self.has_implication,
            require_antecedent: self.require_antecedent,
            antecedent_hits: 0,
            steps_evaluated: 0,
            end_ns,
            violations,
        }
    }
}

/// A registered monitor that has not finished. A finished one is removed, so
/// a later monitor on the same node is checked for liveness in its own right.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct LiveMonitor {
    node: usize,
    /// Caller's name for this registration, so a retry finds it again.
    registration: Option<String>,
    properties: BTreeMap<String, RegisteredProperty>,
    /// Properties this monitor has reported a violation for.
    violated: BTreeSet<String>,
    /// Keyed by `(property_id, obligation_hash)`.
    open: Vec<OpenGuestObligation>,
    /// Last feed event whose verdicts this monitor has already reported.
    acked_seq: u64,
}

/// What an accepted `finish` said, so a caller that lost the reply can repeat
/// it and a different one is refused.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct FinishedMonitor {
    node: usize,
    registration: Option<String>,
    results: Vec<LtlPropertyResult>,
}

/// Host-side tracker for guest-owned live LTL properties reported over
/// `POST http://falsim/sim/ltl`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct GuestLtlTracker {
    last_monitor: u64,
    live: BTreeMap<u64, LiveMonitor>,
    finished: BTreeMap<u64, FinishedMonitor>,
    seen_obligations: BTreeSet<(u64, u64)>,
    new_obligations: Vec<ObligationFrontier>,
    obligation_triggers: Vec<ObligationTrigger>,
    results: BTreeMap<String, LtlPropertyResult>,
    fail_fast_triggered: bool,
}

fn required_str<'a>(body: &'a Value, action: &str, key: &str) -> Result<&'a str, String> {
    body.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{action} requires string field {key:?}"))
}

fn required_u64(body: &Value, action: &str, key: &str) -> Result<u64, String> {
    body.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{action} requires unsigned integer field {key:?}"))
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

    /// Rejects restored state that could not have come from a live tracker.
    pub(crate) fn validate(&self, node_count: usize, feed: &SimEventLog) -> Result<(), String> {
        let nodes = self.live.iter().map(|(id, m)| (id, m.node));
        for (id, node) in nodes.chain(self.finished.iter().map(|(id, m)| (id, m.node))) {
            if *id > self.last_monitor || node >= node_count {
                return Err(format!("LTL monitor {id} on node {node} is invalid"));
            }
        }
        for res in self.results.values() {
            if (res.status == LtlPropertyStatus::Fail) == res.violations.is_empty() {
                return Err(format!("LTL result {:?} contradicts its violations", res.id));
            }
        }
        for (id, monitor) in &self.live {
            if self.finished.contains_key(id) || monitor.acked_seq > feed.latest_seq() {
                return Err(format!("LTL monitor {id} has inconsistent progress"));
            }
            if let Some(ob) = monitor
                .open
                .iter()
                .find(|ob| !monitor.properties.contains_key(&ob.property_id))
            {
                return Err(format!(
                    "LTL monitor {id} has an obligation for unregistered property {:?}",
                    ob.property_id
                ));
            }
        }
        Ok(())
    }

    /// Resolves the live monitor a message belongs to. A caller that runs one
    /// monitor per node can omit `monitor`.
    fn monitor_id(&self, src_node: usize, action: &str, body: &Value) -> Result<u64, String> {
        let on_node = |id: &u64| self.live.get(id).is_some_and(|m| m.node == src_node);
        if body.get("monitor").is_some_and(|m| !m.is_null()) {
            let id = required_u64(body, action, "monitor")?;
            return if on_node(&id) {
                Ok(id)
            } else {
                Err(format!("{action}: monitor {id} is not live on this node"))
            };
        }
        let mut ids = self.live.keys().copied().filter(|id| on_node(id));
        match (ids.next(), ids.next()) {
            (Some(id), None) => Ok(id),
            (None, _) => Err(format!("{action} requires a registered monitor")),
            (Some(_), Some(_)) => Err(format!(
                "{action} requires \"monitor\" when a node has several live monitors"
            )),
        }
    }

    /// Handles one `POST http://falsim/sim/ltl` payload from `src_node`. An
    /// error leaves the tracker unchanged.
    pub(crate) fn handle_action(
        &mut self,
        src_node: usize,
        cluster_ns: u64,
        feed: &SimEventLog,
        body: &Value,
    ) -> Result<Value, String> {
        if !fits_depth(body, MAX_REPORT_DEPTH) {
            return Err(format!("sim/ltl body nests deeper than {MAX_REPORT_DEPTH} levels"));
        }
        let action = body
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| "sim/ltl requires string field \"action\"".to_string())?;
        if action == "register" {
            let declared = body
                .get("properties")
                .ok_or_else(|| "register requires \"properties\" array".to_string())?;
            let declared: Vec<RegisteredProperty> = serde_json::from_value(declared.clone())
                .map_err(|e| format!("invalid register properties: {e}"))?;
            let mut properties = BTreeMap::new();
            for prop in declared {
                if let Some(dup) = properties.insert(prop.id.clone(), prop) {
                    return Err(format!("register repeats property {:?}", dup.id));
                }
            }
            let registration = body
                .get("registration")
                .and_then(Value::as_str)
                .map(str::to_string);
            let reply = |id: u64| json!({ "ok": true, "cluster_ns": cluster_ns, "monitor": id });
            if registration.is_some() {
                if self
                    .finished
                    .values()
                    .any(|m| m.node == src_node && m.registration == registration)
                {
                    return Err("register: this registration already finished".to_string());
                }
                if let Some((id, live)) = self
                    .live
                    .iter()
                    .find(|(_, m)| m.node == src_node && m.registration == registration)
                {
                    return if live.properties == properties {
                        Ok(reply(*id))
                    } else {
                        Err("register: retry declares different properties".to_string())
                    };
                }
            }
            self.last_monitor += 1;
            self.live.insert(
                self.last_monitor,
                LiveMonitor {
                    node: src_node,
                    registration,
                    properties,
                    violated: BTreeSet::new(),
                    open: Vec::new(),
                    acked_seq: 0,
                },
            );
            return Ok(reply(self.last_monitor));
        }

        if action == "finish"
            && let Some(done) = body
                .get("monitor")
                .and_then(Value::as_u64)
                .and_then(|id| self.finished.get(&id))
                .filter(|m| m.node == src_node)
        {
            return if finish_results(body)? == done.results {
                Ok(json!({ "ok": true, "cluster_ns": cluster_ns }))
            } else {
                Err("finish: monitor already reported different results".to_string())
            };
        }

        let id = self.monitor_id(src_node, action, body)?;
        let monitor = self.live.get_mut(&id).expect("live monitor");
        match action {
            "ack" => {
                let seq = required_u64(body, action, "seq")?;
                if seq > feed.latest_seq() {
                    return Err(format!(
                        "ack: seq {seq} is past the last event {}",
                        feed.latest_seq()
                    ));
                }
                monitor.acked_seq = monitor.acked_seq.max(seq);
            }
            "obligation_open" => {
                let property_id = required_str(body, action, "property_id")?;
                if !monitor.properties.contains_key(property_id) {
                    return Err(format!("{action}: unregistered property {property_id:?}"));
                }
                let property_hash = hash_str(property_id);
                let obligation = OpenGuestObligation {
                    property_id: property_id.to_string(),
                    obligation_hash: required_u64(body, action, "obligation_hash")?,
                    onset_ns: body
                        .get("onset_ns")
                        .and_then(Value::as_u64)
                        .unwrap_or(cluster_ns),
                    deadline_ns: body.get("deadline_ns").and_then(Value::as_u64),
                    definitive_on_expiry: body
                        .get("definitive_on_expiry")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    scenario: body
                        .get("scenario")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                };
                let hash = obligation.obligation_hash;
                if let Some(live) = monitor
                    .open
                    .iter_mut()
                    .find(|o| o.property_id == property_id && o.obligation_hash == hash)
                {
                    // A later deadline for the same obligation is an update,
                    // not a new window to branch from.
                    *live = obligation;
                } else {
                    if self.seen_obligations.insert((property_hash, hash)) {
                        self.new_obligations.push(ObligationFrontier {
                            property_hash,
                            obligation_hash: hash,
                            at_ns: obligation.onset_ns,
                        });
                    }
                    self.obligation_triggers.push(ObligationTrigger {
                        property_id: property_id.to_string(),
                        scenario: obligation.scenario.clone(),
                        at_ns: obligation.onset_ns,
                    });
                    monitor.open.push(obligation);
                }
            }
            "obligation_close" => {
                let property_id = required_str(body, action, "property_id")?;
                let hash = required_u64(body, action, "obligation_hash")?;
                monitor
                    .open
                    .retain(|o| o.property_id != property_id || o.obligation_hash != hash);
            }
            "violation" => {
                let violation = body
                    .get("violation")
                    .ok_or_else(|| "violation requires \"violation\" object".to_string())?;
                let violation: LtlViolation = serde_json::from_value(violation.clone())
                    .map_err(|e| format!("invalid LtlViolation payload: {e}"))?;
                let prop = monitor
                    .properties
                    .get(&violation.property_id)
                    .ok_or_else(|| {
                        format!("{action}: unregistered property {:?}", violation.property_id)
                    })?;
                monitor.violated.insert(violation.property_id.clone());
                let end_ns = violation.violation_ns.max(cluster_ns);
                let result = prop.result(LtlPropertyStatus::Fail, end_ns, vec![violation]);
                self.merge_result(result);
                if body
                    .get("fail_fast")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
                {
                    self.fail_fast_triggered = true;
                }
            }
            "finish" => {
                let results = finish_results(body)?;
                let reported: BTreeSet<&String> = results.iter().map(|r| &r.id).collect();
                if reported.len() != results.len()
                    || !reported.iter().copied().eq(monitor.properties.keys())
                {
                    return Err(format!(
                        "finish must report each registered property once: expected {:?}, got {:?}",
                        monitor.properties.keys().collect::<Vec<_>>(),
                        results.iter().map(|r| &r.id).collect::<Vec<_>>(),
                    ));
                }
                // Runs fail on recorded violations, so a verdict without one, or
                // one that denies it, would be lost.
                for res in &results {
                    let violated =
                        !res.violations.is_empty() || monitor.violated.contains(&res.id);
                    if violated != (res.status == LtlPropertyStatus::Fail)
                        || res.violations.iter().any(|v| v.property_id != res.id)
                    {
                        return Err(format!(
                            "finish: status {:?} of {:?} contradicts its violations",
                            res.status, res.id
                        ));
                    }
                }
                let done = FinishedMonitor {
                    node: src_node,
                    registration: monitor.registration.clone(),
                    results: results.clone(),
                };
                self.live.remove(&id);
                self.finished.insert(id, done);
                for res in results {
                    self.merge_result(res);
                }
            }
            other => return Err(format!("unknown sim/ltl action {other:?}")),
        }
        Ok(json!({ "ok": true, "cluster_ns": cluster_ns }))
    }

    fn merge_result(&mut self, incoming: LtlPropertyResult) {
        use LtlPropertyStatus::{Fail, Inconclusive, Pass, Unmet};
        let Some(existing) = self.results.get_mut(&incoming.id) else {
            self.results.insert(incoming.id.clone(), incoming);
            return;
        };
        if existing.description.is_none() {
            existing.description = incoming.description;
        }
        existing.has_implication |= incoming.has_implication;
        existing.require_antecedent &= incoming.require_antecedent;
        existing.antecedent_hits = existing.antecedent_hits.max(incoming.antecedent_hits);
        existing.steps_evaluated = existing.steps_evaluated.max(incoming.steps_evaluated);
        existing.end_ns = existing.end_ns.max(incoming.end_ns);
        for v in incoming.violations {
            if !existing.violations.contains(&v) {
                existing.violations.push(v);
            }
        }
        // One monitor that saw the antecedent is enough to meet the property.
        existing.status = match (existing.status, incoming.status) {
            (Fail, _) | (_, Fail) => Fail,
            (Inconclusive, _) | (_, Inconclusive) => Inconclusive,
            (Unmet, Unmet) => Unmet,
            _ => Pass,
        };
    }

    /// Finalizes guest-reported LTL outcomes at the end of a run or branch.
    /// An unfinished monitor fails only for what it has itself observed: an
    /// obligation is overdue once the monitor has acknowledged every event up
    /// to the deadline and still holds it open. Otherwise a budget cutoff
    /// leaves its properties inconclusive, and any other stop means the driver
    /// died or stalled, unless a fail-fast violation stopped the run first.
    /// `host_fail_fast` says an in-process property did that.
    pub(crate) fn finalize(
        &mut self,
        end_ns: u64,
        budget_cutoff: bool,
        host_fail_fast: bool,
        feed: &SimEventLog,
        node_names: &[String],
    ) -> Vec<LtlPropertyResult> {
        let unfinished = std::mem::take(&mut self.live);
        let node_name = |node: usize| {
            node_names
                .get(node)
                .cloned()
                .unwrap_or_else(|| format!("node{node}"))
        };
        for monitor in unfinished.values() {
            for ob in &monitor.open {
                let Some(deadline) = ob.deadline_ns.filter(|d| {
                    ob.definitive_on_expiry
                        && !monitor.violated.contains(&ob.property_id)
                        && end_ns > *d
                        && feed.consumed_through(monitor.acked_seq, *d)
                }) else {
                    continue;
                };
                let prop = &monitor.properties[&ob.property_id];
                let node = node_name(monitor.node);
                let violation = LtlViolation {
                    property_id: ob.property_id.clone(),
                    description: prop.description.clone(),
                    scenario: ob.scenario.clone(),
                    onset_ns: ob.onset_ns,
                    violation_ns: end_ns,
                    node: Some(node.clone()),
                    step: None,
                    summary: format!(
                        "pending obligation opened at {:.3}ms exceeded deadline {:.3}ms (run ended at {:.3}ms)",
                        ob.onset_ns as f64 / 1_000_000.0,
                        deadline as f64 / 1_000_000.0,
                        end_ns as f64 / 1_000_000.0,
                    ),
                    proof: vec![LtlFact {
                        node,
                        step: None,
                        ns: ob.onset_ns,
                        key: "ltl.obligation_deadline_ns".to_string(),
                        value: json!(deadline),
                    }],
                };
                let mut result = prop.result(LtlPropertyStatus::Fail, end_ns, vec![violation]);
                result.antecedent_hits = 1;
                self.merge_result(result);
            }
            if budget_cutoff {
                for prop in monitor.properties.values() {
                    self.merge_result(prop.result(
                        LtlPropertyStatus::Inconclusive,
                        end_ns,
                        Vec::new(),
                    ));
                }
            }
        }

        if !budget_cutoff && !host_fail_fast && !self.fail_fast_triggered {
            let nodes: BTreeSet<usize> = unfinished.values().map(|m| m.node).collect();
            for node in nodes.into_iter().map(node_name) {
                let description = "registered LTL driver must finalize before stop";
                let violation = LtlViolation {
                    property_id: "driver_liveness".to_string(),
                    description: Some(description.to_string()),
                    scenario: Some("driver_not_finalized".to_string()),
                    onset_ns: 0,
                    violation_ns: end_ns,
                    node: Some(node.clone()),
                    step: None,
                    summary: format!(
                        "LTL driver node {node:?} stopped at {:.3}ms without finalizing registered properties",
                        end_ns as f64 / 1_000_000.0
                    ),
                    proof: vec![LtlFact {
                        node,
                        step: None,
                        ns: end_ns,
                        key: "ltl.driver_finalized".to_string(),
                        value: json!(false),
                    }],
                };
                self.merge_result(LtlPropertyResult {
                    id: "driver_liveness".to_string(),
                    description: Some(description.to_string()),
                    status: LtlPropertyStatus::Fail,
                    has_implication: false,
                    require_antecedent: false,
                    antecedent_hits: 0,
                    steps_evaluated: 1,
                    end_ns,
                    violations: vec![violation],
                });
            }
        }

        self.results.values().cloned().collect()
    }
}

fn finish_results(body: &Value) -> Result<Vec<LtlPropertyResult>, String> {
    let results = body
        .get("results")
        .ok_or_else(|| "finish requires \"results\" array".to_string())?;
    serde_json::from_value(results.clone())
        .map_err(|e| format!("invalid LtlPropertyResult array: {e}"))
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

    fn nodes() -> Vec<String> {
        vec!["driver".to_string(), "store".to_string()]
    }

    /// Sends one report against a feed holding a single event.
    fn send(t: &mut GuestLtlTracker, node: usize, ns: u64, body: &Value) -> Result<Value, String> {
        let mut feed = SimEventLog::default();
        feed.push_observation(1, "store".into(), None, "k".into(), json!(1));
        t.handle_action(node, ns, &feed, body)
    }

    fn register(t: &mut GuestLtlTracker, node: usize, ids: &[&str]) -> u64 {
        let props: Vec<Value> = ids.iter().map(|id| json!({ "id": id })).collect();
        let body = json!({ "action": "register", "properties": props });
        send(t, node, 10, &body).unwrap()["monitor"]
            .as_u64()
            .unwrap()
    }

    fn violation(id: &str) -> Value {
        json!({
            "property_id": id, "onset_ns": 100, "violation_ns": 400,
            "summary": "lost", "proof": [],
        })
    }

    fn open(t: &mut GuestLtlTracker, id: &str, hash: u64, deadline: u64, definitive: bool) {
        send(
            t,
            0,
            100,
            &json!({
                "action": "obligation_open",
                "property_id": id,
                "obligation_hash": hash,
                "onset_ns": 100,
                "deadline_ns": deadline,
                "definitive_on_expiry": definitive,
                "scenario": "writer_loss",
            }),
        )
        .unwrap();
    }

    fn passed(id: &str) -> Value {
        json!({
            "id": id, "status": "pass", "has_implication": false,
            "antecedent_hits": 0, "steps_evaluated": 1, "end_ns": 1, "violations": [],
        })
    }

    fn status(results: &[LtlPropertyResult], id: &str) -> LtlPropertyStatus {
        results.iter().find(|r| r.id == id).unwrap().status
    }

    #[test]
    fn dead_driver_fails_and_cutoff_preserves_a_confirmed_failure() {
        let feed = SimEventLog::default();
        let mut dead = GuestLtlTracker::default();
        register(&mut dead, 0, &["recovery"]);
        let res = dead.finalize(100, false, false, &feed, &nodes());
        assert_eq!(res.len(), 1);
        assert_eq!(status(&res, "driver_liveness"), LtlPropertyStatus::Fail);

        let mut cutoff = GuestLtlTracker::default();
        register(&mut cutoff, 0, &["recovery", "safety"]);
        open(&mut cutoff, "recovery", 42, 800, true);
        send(
            &mut cutoff,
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
        let res = cutoff.finalize(400, true, false, &feed, &nodes());
        assert_eq!(status(&res, "recovery"), LtlPropertyStatus::Inconclusive);
        assert_eq!(status(&res, "safety"), LtlPropertyStatus::Fail);
    }

    #[test]
    fn rejected_finish_keeps_the_driver_live() {
        let mut t = GuestLtlTracker::default();
        register(&mut t, 0, &["a", "b"]);
        open(&mut t, "a", 1, 50, true);
        for body in [
            json!({ "action": "finish" }),
            json!({ "action": "finish", "results": "nope" }),
            json!({ "action": "finish", "results": [passed("a")] }),
            json!({ "action": "finish", "results": [passed("a"), passed("a")] }),
            json!({ "action": "finish", "results": [passed("a"), passed("other")] }),
        ] {
            let before = serde_json::to_value(&t).unwrap();
            assert!(send(&mut t, 0, 20, &body).is_err(), "{body}");
            assert_eq!(serde_json::to_value(&t).unwrap(), before, "{body}");
        }
        let finish = json!({ "action": "finish", "results": [passed("a"), passed("b")] });
        send(&mut t, 0, 30, &finish).unwrap();
        let res = t.finalize(100, false, false, &SimEventLog::default(), &nodes());
        assert!(res.iter().all(|r| r.status == LtlPropertyStatus::Pass));
    }

    #[test]
    fn an_earlier_finish_does_not_exempt_the_next_driver() {
        let mut t = GuestLtlTracker::default();
        let first = register(&mut t, 0, &["a"]);
        let second = register(&mut t, 0, &["b"]);
        let finish = |id: u64, prop: &str| {
            json!({ "action": "finish", "monitor": id, "results": [passed(prop)] })
        };
        // With two live monitors the sender has to say which one it means.
        let unnamed = json!({ "action": "finish", "results": [passed("a")] });
        assert!(send(&mut t, 0, 20, &unnamed).is_err());
        // Another node cannot finish this one's monitor.
        assert!(send(&mut t, 1, 20, &finish(first, "a")).is_err());
        send(&mut t, 0, 20, &finish(first, "a")).unwrap();
        let late = json!({ "action": "ack", "monitor": first, "seq": 1 });
        assert!(send(&mut t, 0, 20, &late).is_err());

        let res = t.clone().finalize(100, false, false, &SimEventLog::default(), &nodes());
        assert_eq!(status(&res, "driver_liveness"), LtlPropertyStatus::Fail);
        send(&mut t, 0, 20, &finish(second, "b")).unwrap();
        let res = t.finalize(100, false, false, &SimEventLog::default(), &nodes());
        assert!(res.iter().all(|r| r.status == LtlPropertyStatus::Pass));
    }

    #[test]
    fn overdue_obligation_fails_only_when_expiry_decides_it_and_the_feed_was_read() {
        let mut feed = SimEventLog::default();
        feed.push_observation(400, "store".into(), None, "recovered".into(), json!(true));
        feed.push_observation(900, "store".into(), None, "later".into(), json!(true));
        let run = |definitive: bool, acked: u64| {
            let mut t = GuestLtlTracker::default();
            register(&mut t, 0, &["recovery"]);
            open(&mut t, "recovery", 1, 500, definitive);
            send(&mut t, 0, 0, &json!({ "action": "ack", "seq": acked }))
                .unwrap();
            status(&t.finalize(1_000, true, false, &feed, &nodes()), "recovery")
        };
        // The driver never read the event at 400 that might satisfy it.
        assert_eq!(run(true, 0), LtlPropertyStatus::Inconclusive);
        assert_eq!(run(true, 1), LtlPropertyStatus::Fail);
        // One expired alternative of an `or` decides nothing.
        assert_eq!(run(false, 1), LtlPropertyStatus::Inconclusive);
    }

    #[test]
    fn a_moved_deadline_updates_the_obligation_without_a_new_trigger() {
        let mut feed = SimEventLog::default();
        feed.note_clock(1_000);
        let mut t = GuestLtlTracker::default();
        register(&mut t, 0, &["both"]);
        open(&mut t, "both", 7, 500, true);
        assert_eq!(t.drain_obligation_triggers().len(), 1);
        open(&mut t, "both", 7, 2_000, true);
        assert!(t.drain_obligation_triggers().is_empty());
        let res = t.finalize(1_000, true, false, &feed, &nodes());
        assert_eq!(status(&res, "both"), LtlPropertyStatus::Inconclusive);
    }

    #[test]
    fn restored_state_is_validated() {
        let mut log = SimEventLog::with_capacity(2);
        for i in 0..3 {
            log.push_observation(i, "n".into(), None, "k".into(), json!(i));
        }
        assert!(log.validate(1).is_ok());
        assert!(SimEventLog::default().validate(1).is_ok());
        let mut skipped = log.clone();
        skipped.next_seq += 1;
        assert!(skipped.validate(1).is_err());
        log.park_waiter(ParkedEventWaiter {
            barrier_name: "b".into(),
            node: 1,
            since_seq: 3,
            wait_until_ns: Some(9),
            max_events: 1,
        });
        assert!(log.validate(1).is_err());
        assert!(log.validate(2).is_ok());

        let mut t = GuestLtlTracker::default();
        register(&mut t, 1, &["a"]);
        assert!(t.validate(1, &log).is_err());
        assert!(t.validate(2, &log).is_ok());
    }

    #[test]
    fn a_verdict_must_agree_with_its_violations() {
        let fail = |violations: Value| {
            let mut res = passed("p");
            res["status"] = json!("fail");
            res["violations"] = violations;
            json!({ "action": "finish", "results": [res] })
        };
        let mut t = GuestLtlTracker::default();
        register(&mut t, 0, &["p"]);
        assert!(send(&mut t, 0, 20, &fail(json!([]))).is_err());
        assert!(send(&mut t, 0, 20, &fail(json!([violation("other")]))).is_err());
        let mut inline = t.clone();
        send(&mut inline, 0, 20, &fail(json!([violation("p")]))).unwrap();

        // A violation sent earlier backs the verdict, and cannot be retracted.
        let report = json!({ "action": "violation", "violation": violation("p") });
        send(&mut t, 0, 20, &report).unwrap();
        let pass = json!({ "action": "finish", "results": [passed("p")] });
        assert!(send(&mut t, 0, 20, &pass).is_err());
        send(&mut t, 0, 20, &fail(json!([]))).unwrap();
        for mut t in [inline, t] {
            let res = t.finalize(100, false, false, &SimEventLog::default(), &nodes());
            assert_eq!(res.len(), 1);
            assert_eq!(res[0].violations.len(), 1);
        }
    }

    #[test]
    fn repeating_a_request_whose_reply_was_lost_changes_nothing() {
        let mut t = GuestLtlTracker::default();
        let named = |name: &str, id: &str| {
            json!({ "action": "register", "registration": name, "properties": [{ "id": id }] })
        };
        let first = send(&mut t, 0, 10, &named("a", "p")).unwrap()["monitor"].clone();
        assert_eq!(send(&mut t, 0, 11, &named("a", "p")).unwrap()["monitor"], first);
        assert!(send(&mut t, 0, 11, &named("a", "q")).is_err());
        // The name is per node, and another name is another monitor.
        let peer = send(&mut t, 1, 11, &named("a", "p")).unwrap()["monitor"].clone();
        assert_ne!(peer, first);

        let finish = |id: &Value, status: &str| {
            let mut res = passed("p");
            res["status"] = json!(status);
            json!({ "action": "finish", "monitor": id, "results": [res] })
        };
        send(&mut t, 0, 20, &finish(&first, "pass")).unwrap();
        send(&mut t, 0, 21, &finish(&first, "pass")).unwrap();
        assert!(send(&mut t, 0, 21, &finish(&first, "unmet")).is_err());
        assert!(send(&mut t, 1, 21, &finish(&first, "pass")).is_err());
        assert!(send(&mut t, 0, 21, &named("a", "p")).is_err());
        send(&mut t, 1, 22, &finish(&peer, "pass")).unwrap();
        let res = t.finalize(100, false, false, &SimEventLog::default(), &nodes());
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, LtlPropertyStatus::Pass);
    }

    #[test]
    fn only_a_violation_that_stopped_the_run_excuses_a_missing_driver() {
        let run = |fail_fast: bool, host_fail_fast: bool| {
            let mut t = GuestLtlTracker::default();
            register(&mut t, 0, &["p"]);
            let report = json!({
                "action": "violation", "violation": violation("p"), "fail_fast": fail_fast,
            });
            send(&mut t, 0, 20, &report).unwrap();
            t.finalize(900, false, host_fail_fast, &SimEventLog::default(), &nodes())
                .iter()
                .any(|r| r.id == "driver_liveness")
        };
        assert!(run(false, false));
        assert!(!run(true, false));
        assert!(!run(false, true));
    }

    #[test]
    fn an_acknowledgement_cannot_outrun_the_feed() {
        let mut t = GuestLtlTracker::default();
        register(&mut t, 0, &["p"]);
        send(&mut t, 0, 20, &json!({ "action": "ack", "seq": 1 })).unwrap();
        assert!(send(&mut t, 0, 20, &json!({ "action": "ack", "seq": 2 })).is_err());
        let mut feed = SimEventLog::default();
        assert!(t.validate(1, &feed).is_err());
        feed.push_observation(1, "n".into(), None, "k".into(), json!(1));
        assert!(t.validate(1, &feed).is_ok());
    }

    #[test]
    fn deeply_nested_values_still_read_back() {
        let nest = |depth: usize| (0..depth).fold(json!(0), |v, _| json!([v]));
        assert!(fits_depth(&nest(MAX_VALUE_DEPTH), MAX_VALUE_DEPTH));
        assert!(!fits_depth(&nest(MAX_VALUE_DEPTH + 1), MAX_VALUE_DEPTH));
        let mut log = SimEventLog::default();
        for depth in [MAX_VALUE_DEPTH, 125] {
            log.push_observation(1, "n".into(), None, "k".into(), nest(depth));
            log.push_signal(1, "n".into(), None, "s", &nest(depth).to_string());
        }
        let saved = serde_json::to_string(&log).unwrap();
        let restored: SimEventLog = serde_json::from_str(&saved).unwrap();
        assert_eq!(restored.events, log.events);

        let mut t = GuestLtlTracker::default();
        let deep = json!({ "action": "register", "properties": [], "extra": nest(120) });
        assert!(send(&mut t, 0, 1, &deep).is_err());
    }
}
