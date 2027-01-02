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

use falsim_trace::ltl::snapshot::decode_guest_event;
use falsim_trace::ltl::{
    SnapshotEvent,
    LtlFact, LtlPropertyResult, LtlPropertyStatus, LtlViolation, ObligationFrontier,
};
use falsim_trace::net_log::NetEvent;
use falsim_trace::{SymbolId, SymbolTable};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Built-in [`SimEvent`] kinds pre-seeded up-front into every [`SimEventLog`]
/// symbol table so infrastructure and observation events never allocate kind
/// strings on the hot path.
const KNOWN_EVENT_KINDS: &[&str] = &[
    "observe",
    "signal",
    "node_crash",
    "node_restart",
    "node_replace",
    "node_pause",
    "node_resume",
    "partition",
    "heal",
    "disk_stall",
    "disk_unstall",
    "disk_error",
    "disk_power_loss",
    "clock_step",
    "clock_drift",
];

/// Maximum retained events per branch before oldest entries roll off and
/// advance `first_available_seq` (triggering explicit gap detection instead of
/// silently dropping events).
pub(crate) const MAX_SIM_EVENTS: usize = 65_536;

/// Default maximum events returned in a single `POST /sim/feed` response.
pub(crate) const DEFAULT_MAX_EVENTS_BATCH: usize = 256;

/// Hard upper bound on a single `POST /sim/feed` batch to keep HTTP responses
/// bounded.
pub(crate) const MAX_EVENTS_BATCH: usize = 2048;

/// Encoded event bytes after which a page ends. Guest clients read at most
/// 32 MiB, and one event is limited by the 64 KiB request that carried it.
const MAX_BATCH_BYTES: usize = 4 << 20;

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
    pub node: Option<SymbolId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u64>,
    pub kind: SymbolId,
    pub payload: Value,
}

/// Explicit delivery gap reported when a consumer's `since_seq` predates the
/// oldest event still retained in [`SimEventLog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SimEventGap {
    pub expected_seq: u64,
    pub first_available_seq: u64,
}

/// A `POST http://falsim/sim/feed` request. It is answered once the feed has
/// caught up with `asked_ns`, so a guest always sees what it did before asking,
/// and then as soon as there is an event after `since_seq` or the clock reaches
/// `wait_until_ns`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ParkedEventWaiter {
    pub(crate) barrier_name: String,
    pub(crate) node: usize,
    pub(crate) asked_ns: u64,
    pub(crate) since_seq: u64,
    pub(crate) wait_until_ns: Option<u64>,
    pub(crate) max_events: usize,
}

/// One `POST http://falsim/sim/observe` request.
#[derive(Clone, Debug)]
pub(crate) struct Observation {
    pub(crate) barrier_name: String,
    /// Node that sent the request.
    pub(crate) src_node: usize,
    /// Node the observation is about.
    pub(crate) node: String,
    pub(crate) asked_ns: u64,
    pub(crate) step: Option<u64>,
    pub(crate) key: String,
    pub(crate) value: Value,
    /// Caller's name for it. Repeating a recent one adds nothing.
    pub(crate) id: Option<String>,
}

/// Connection that gets the sequence number of an observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Observer {
    barrier_name: String,
    node: usize,
}

/// An event some node may still precede.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StagedEvent {
    event: SimEvent,
    observers: Vec<Observer>,
    source: Option<(usize, String)>,
}

/// A named observation already in the feed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RecentObservation {
    source: (usize, String),
    seq: u64,
    cluster_ns: u64,
}

/// Named observations remembered for a caller that lost the reply. A retry
/// after this many others counts as new.
const MAX_RECENT_OBSERVATIONS: usize = 256;

/// Response for a parked feed or observe request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReadyEventWaiter {
    pub(crate) barrier_name: String,
    pub(crate) node: usize,
    pub(crate) body: Value,
}

/// Sequenced deterministic cluster event feed shared by `SessionRecorder` and
/// `InMemoryJudgeObserver`.
///
/// Nodes run ahead of each other within a round, so events arrive out of time
/// order. Each waits in `staged` until every node has reached its time. The feed
/// is therefore sorted by time, and a page's clock promises that no earlier
/// event is still to come.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SimEventLog {
    symbols: SymbolTable,
    next_seq: u64,
    first_available_seq: u64,
    max_retained: usize,
    events: VecDeque<SimEvent>,
    waiters: Vec<ParkedEventWaiter>,
    staged: Vec<StagedEvent>,
    replies: Vec<ReadyEventWaiter>,
    recent: VecDeque<RecentObservation>,
    /// Time every node has reached.
    clock_ns: u64,
}

impl Default for SimEventLog {
    fn default() -> Self {
        Self::with_capacity(MAX_SIM_EVENTS)
    }
}

impl SimEventLog {
    pub(crate) fn with_capacity(max_retained: usize) -> Self {
        Self {
            symbols: SymbolTable::from_known(KNOWN_EVENT_KINDS),
            next_seq: 1,
            first_available_seq: 1,
            max_retained: max_retained.max(1),
            events: VecDeque::new(),
            waiters: Vec::new(),
            staged: Vec::new(),
            replies: Vec::new(),
            recent: VecDeque::new(),
            clock_ns: 0,
        }
    }

    /// Publishes staged events up to a time that every node has reached.
    pub(crate) fn note_clock(&mut self, cluster_ns: u64) {
        self.clock_ns = self.clock_ns.max(cluster_ns);
        let due = self
            .staged
            .partition_point(|s| s.event.cluster_ns <= self.clock_ns);
        let due: Vec<StagedEvent> = self.staged.drain(..due).collect();
        for staged in due {
            self.publish(staged);
        }
    }

    fn publish(&mut self, staged: StagedEvent) {
        let StagedEvent {
            mut event,
            observers,
            source,
        } = staged;
        event.seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let (seq, cluster_ns) = (event.seq, event.cluster_ns);
        if self.events.len() >= self.max_retained {
            self.events.pop_front();
        }
        self.events.push_back(event);
        self.first_available_seq = self.events.front().map_or(seq, |e| e.seq);
        for observer in observers {
            self.reply_observed(observer, seq, cluster_ns);
        }
        if let Some(source) = source {
            if self.recent.len() >= MAX_RECENT_OBSERVATIONS {
                self.recent.pop_front();
            }
            self.recent.push_back(RecentObservation {
                source,
                seq,
                cluster_ns,
            });
        }
    }

    fn reply_observed(&mut self, observer: Observer, seq: u64, cluster_ns: u64) {
        self.replies.push(ReadyEventWaiter {
            barrier_name: observer.barrier_name,
            node: observer.node,
            body: json!({ "ok": true, "seq": seq, "cluster_ns": cluster_ns }),
        });
    }

    fn stage(&mut self, staged: StagedEvent) {
        let ns = staged.event.cluster_ns;
        let at = self.staged.partition_point(|s| s.event.cluster_ns <= ns);
        self.staged.insert(at, staged);
        self.note_clock(self.clock_ns);
    }

    /// Accepts an observation and returns whether it is new. The reply comes
    /// from [`Self::drain_ready_waiters`] once it has its place in the feed.
    pub(crate) fn observe(&mut self, obs: Observation) -> bool {
        let observer = Observer {
            barrier_name: obs.barrier_name,
            node: obs.src_node,
        };
        let source = obs.id.map(|id| (obs.src_node, id));
        if source.is_some() {
            if let Some(done) = self.recent.iter().find(|r| Some(&r.source) == source.as_ref()) {
                let (seq, cluster_ns) = (done.seq, done.cluster_ns);
                self.reply_observed(observer, seq, cluster_ns);
                return false;
            }
            if let Some(staged) = self.staged.iter_mut().find(|s| s.source == source) {
                staged.observers.push(observer);
                return false;
            }
        }
        let payload = json!({ "key": obs.key, "value": storable(obs.value) });
        let node = Some(self.symbols.intern_owned(obs.node));
        let kind = self.symbols.intern("observe");
        self.stage(StagedEvent {
            event: SimEvent {
                seq: 0,
                cluster_ns: obs.asked_ns.max(self.clock_ns),
                node,
                step: obs.step,
                kind,
                payload,
            },
            observers: vec![observer],
            source,
        });
        true
    }

    pub(crate) fn latest_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    /// Rejects restored state that could not have come from a live log.
    pub(crate) fn validate(&self, node_count: usize) -> Result<(), String> {
        for ev in self.events.iter().chain(self.staged.iter().map(|s| &s.event)) {
            if !self.symbols.contains_id(ev.kind) {
                return Err(format!("event feed references unknown kind symbol {}", ev.kind));
            }
            if let Some(node) = ev.node
                && !self.symbols.contains_id(node)
            {
                return Err(format!("event feed references unknown node symbol {node}"));
            }
        }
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
        let published = self.events.iter().map(|e| e.cluster_ns);
        let staged = self.staged.iter().map(|s| s.event.cluster_ns);
        if !published.clone().chain(staged.clone()).is_sorted()
            || published.clone().any(|ns| ns > self.clock_ns)
            || staged.clone().any(|ns| ns <= self.clock_ns)
        {
            return Err("event feed times are out of order".to_string());
        }
        let waiting = self.waiters.iter().map(|w| w.node);
        let replying = self.replies.iter().map(|r| r.node);
        let observing = self.staged.iter().flat_map(|s| &s.observers).map(|o| o.node);
        match waiting.chain(replying).chain(observing).find(|n| *n >= node_count) {
            Some(node) => Err(format!("event feed waiter references node {node}")),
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
            && self
                .staged
                .first()
                .is_none_or(|s| s.event.cluster_ns > cluster_ns)
    }

    /// Adds one event. Repeated ones are all kept. It gets its sequence number
    /// when it is published.
    pub(crate) fn push(
        &mut self,
        cluster_ns: u64,
        node: Option<String>,
        step: Option<u64>,
        kind: impl AsRef<str>,
        payload: Value,
    ) {
        let node = node.map(|n| self.symbols.intern_owned(n));
        let kind = self.symbols.intern(kind.as_ref());
        self.stage(StagedEvent {
            event: SimEvent {
                seq: 0,
                cluster_ns: cluster_ns.max(self.clock_ns),
                node,
                step,
                kind,
                payload,
            },
            observers: Vec::new(),
            source: None,
        });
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
            | NetEvent::BuggifyToggled { .. } => {}
        }
    }

    /// Adds the signal or observations in a guest mark, decoded exactly as
    /// in-process properties see them.
    pub(crate) fn push_mark(&mut self, cluster_ns: u64, node: &str, event: &falsim_trace::Event) {
        for decoded in decode_guest_event(event, false) {
            let (node, step) = (node.to_string(), Some(event.step));
            match decoded {
                SnapshotEvent::Signal { name, payload } => {
                    self.push_signal(cluster_ns, node, step, &name, &payload);
                }
                SnapshotEvent::ObsUpdate { key, value } => {
                    self.push_observation(cluster_ns, node, step, key, value);
                }
                _ => {}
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
    ) {
        self.push(
            cluster_ns,
            Some(node),
            step,
            "observe",
            json!({
                "key": key,
                "value": storable(value),
            }),
        );
    }

    /// Next time an idle cluster has to reach for some request to be answered.
    pub(crate) fn next_wake_ns(&self) -> Option<u64> {
        let waiters = self.waiters.iter().map(|w| {
            let until = w.wait_until_ns.filter(|_| self.latest_seq() <= w.since_seq);
            until.unwrap_or(0).max(w.asked_ns)
        });
        let staged = self
            .staged
            .iter()
            .filter(|s| !self.waiters.is_empty() || !s.observers.is_empty())
            .map(|s| s.event.cluster_ns);
        waiters.chain(staged).min()
    }

    /// True if any request can now be answered.
    pub(crate) fn has_ready_waiter(&self) -> bool {
        !self.replies.is_empty() || self.waiters.iter().any(|w| self.waiter_ready(w))
    }

    fn waiter_ready(&self, w: &ParkedEventWaiter) -> bool {
        self.clock_ns >= w.asked_ns
            && (self.gap_for(w.since_seq).is_some()
                || self.latest_seq() > w.since_seq
                || w.wait_until_ns.is_none_or(|dl| self.clock_ns >= dl))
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

    pub(crate) fn park_waiter(&mut self, waiter: ParkedEventWaiter) {
        self.waiters.push(waiter);
    }

    /// Advances to a time every node has reached and takes the responses that
    /// are ready there.
    pub(crate) fn drain_ready_waiters(&mut self, cluster_ns: u64) -> Vec<ReadyEventWaiter> {
        self.note_clock(cluster_ns);
        let mut ready = std::mem::take(&mut self.replies);
        for w in std::mem::take(&mut self.waiters) {
            if self.waiter_ready(&w) {
                ready.push(ReadyEventWaiter {
                    body: self.build_response(w.since_seq, w.max_events),
                    barrier_name: w.barrier_name,
                    node: w.node,
                });
            } else {
                self.waiters.push(w);
            }
        }
        ready
    }

    fn build_response(
        &self,
        since_seq: u64,
        max_events: usize,
    ) -> Value {
        let gap = self.gap_for(since_seq);
        let has_events = self.latest_seq() > since_seq;
        let cap = max_events.clamp(1, MAX_EVENTS_BATCH);
        let mut batch = Vec::new();
        let mut bytes = 0;
        for ev in &self.events {
            if ev.seq > since_seq {
                let mut obj = serde_json::Map::with_capacity(6);
                obj.insert("seq".to_string(), json!(ev.seq));
                obj.insert("cluster_ns".to_string(), json!(ev.cluster_ns));
                if let Some(node) = ev.node.and_then(|id| self.symbols.resolve(id)) {
                    obj.insert("node".to_string(), json!(node));
                }
                if let Some(step) = ev.step {
                    obj.insert("step".to_string(), json!(step));
                }
                obj.insert(
                    "kind".to_string(),
                    json!(self.symbols.resolve(ev.kind).unwrap_or("")),
                );
                obj.insert("payload".to_string(), ev.payload.clone());
                let event = Value::Object(obj);
                bytes += event.to_string().len();
                batch.push((ev.seq, event));
                if batch.len() >= cap || bytes >= MAX_BATCH_BYTES {
                    break;
                }
            }
        }
        let next_seq = batch
            .last()
            .map(|(seq, _)| *seq)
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
            "cluster_ns": self.clock_ns,
            "next_seq": next_seq,
            "latest_seq": self.latest_seq(),
            "woke_reason": woke_reason,
            "events": batch.into_iter().map(|(_, event)| event).collect::<Vec<_>>(),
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OpenGuestObligation {
    property_id: SymbolId,
    obligation_hash: u64,
    onset_ns: u64,
    deadline_ns: Option<u64>,
    /// Whether missing the deadline alone fails the property. False for one
    /// alternative of an `or`, where another can still hold.
    definitive_on_expiry: bool,
    scenario: Option<SymbolId>,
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
    properties: BTreeMap<SymbolId, RegisteredProperty>,
    /// Properties this monitor has reported a violation for.
    violated: BTreeSet<SymbolId>,
    /// Verdicts sent ahead of `finish`.
    verdicts: BTreeMap<SymbolId, LtlPropertyResult>,
    /// Keyed by `(property_id, obligation_hash)`.
    open: Vec<OpenGuestObligation>,
    /// Last feed event whose verdicts this monitor has already reported.
    acked_seq: u64,
}

impl LiveMonitor {
    /// Runs fail on recorded violations, so a verdict without one, or one that
    /// denies it, would be lost.
    fn check_verdict(&self, symbols: &SymbolTable, res: &LtlPropertyResult) -> Result<SymbolId, String> {
        let Some(prop_sym) = symbols
            .get(&res.id)
            .filter(|sym| self.properties.contains_key(sym))
        else {
            return Err(format!("verdict for unregistered property {:?}", res.id));
        };
        let violated = !res.violations.is_empty() || self.violated.contains(&prop_sym);
        if violated != (res.status == LtlPropertyStatus::Fail)
            || res.violations.iter().any(|v| v.property_id != res.id)
        {
            return Err(format!(
                "status {:?} of {:?} contradicts its violations",
                res.status, res.id
            ));
        }
        Ok(prop_sym)
    }
}

/// What a finished monitor reported, so a caller that lost the reply can repeat
/// the request and a different one is refused.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct FinishedMonitor {
    node: usize,
    registration: Option<String>,
    verdicts: BTreeMap<SymbolId, LtlPropertyResult>,
}

/// State that a disposable audit copies from its parent branch. The guests in
/// the copy hold cursors into this feed, connections parked on it and monitors
/// registered with this tracker. The copy is dropped with the audit, so nothing
/// it adds reaches the parent.
#[derive(Clone, Debug, Default)]
pub(crate) struct Monitors {
    pub(crate) node_names: Vec<String>,
    pub(crate) sim_events: SimEventLog,
    pub(crate) guest_ltl: GuestLtlTracker,
    pub(crate) ltl: Option<falsim_trace::ltl::LiveMonitor>,
}

/// Host-side tracker for guest-owned live LTL properties reported over
/// `POST http://falsim/sim/ltl`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct GuestLtlTracker {
    symbols: SymbolTable,
    last_monitor: u64,
    live: BTreeMap<u64, LiveMonitor>,
    finished: BTreeMap<u64, FinishedMonitor>,
    seen_obligations: BTreeSet<(u64, u64)>,
    new_obligations: Vec<ObligationFrontier>,
    obligation_triggers: Vec<ObligationTrigger>,
    results: BTreeMap<SymbolId, LtlPropertyResult>,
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

    /// Starts an explored alternative at `at_ns`. Forks taken for it must come
    /// later, so obligations opened before the choice and still pending are
    /// offered again from there. Each alternative gets its own recovery window.
    pub(crate) fn begin_continuation(&mut self, at_ns: u64) {
        let symbols = &self.symbols;
        self.obligation_triggers = self
            .live
            .values()
            .flat_map(|m| &m.open)
            .map(|ob| ObligationTrigger {
                property_id: symbols.resolve(ob.property_id).unwrap_or("").to_string(),
                scenario: ob
                    .scenario
                    .and_then(|s| symbols.resolve(s))
                    .map(str::to_string),
                at_ns: at_ns.saturating_add(1),
            })
            .collect();
    }

    /// Violations recorded here and not in `parent`, and with `returned` also
    /// monitors registered here that were left unfinished.
    pub(crate) fn failures_since(&self, parent: &Self, returned: bool) -> Vec<String> {
        let mut failures: Vec<String> = self
            .results
            .values()
            .flat_map(|r| &r.violations)
            .filter(|v| {
                let before = parent
                    .symbols
                    .get(&v.property_id)
                    .and_then(|sym| parent.results.get(&sym));
                before.is_none_or(|r| !r.violations.contains(v))
            })
            .map(ToString::to_string)
            .collect();
        if returned {
            let started = self.live.range(parent.last_monitor.saturating_add(1)..);
            failures.extend(started.map(|(_, m)| {
                let mut ids: Vec<&str> = m
                    .properties
                    .keys()
                    .filter_map(|&sym| self.symbols.resolve(sym))
                    .collect();
                ids.sort_unstable();
                format!("monitor for {ids:?} started but never finished")
            }));
        }
        failures
    }

    /// Rejects restored state that could not have come from a live tracker.
    pub(crate) fn validate(&self, node_count: usize, feed: &SimEventLog) -> Result<(), String> {
        let nodes = self.live.iter().map(|(id, m)| (id, m.node));
        for (id, node) in nodes.chain(self.finished.iter().map(|(id, m)| (id, m.node))) {
            if *id > self.last_monitor || node >= node_count {
                return Err(format!("LTL monitor {id} on node {node} is invalid"));
            }
        }
        for (&sym, res) in &self.results {
            if self.symbols.resolve(sym) != Some(res.id.as_str()) {
                return Err(format!("LTL result symbol {sym} does not match {:?}", res.id));
            }
            if (res.status == LtlPropertyStatus::Fail) == res.violations.is_empty() {
                return Err(format!("LTL result {:?} contradicts its violations", res.id));
            }
        }
        for (id, done) in &self.finished {
            for (&sym, res) in &done.verdicts {
                if self.symbols.resolve(sym) != Some(res.id.as_str()) {
                    return Err(format!(
                        "finished LTL monitor {id} verdict symbol {sym} does not match {:?}",
                        res.id
                    ));
                }
            }
        }
        for (id, monitor) in &self.live {
            for (&sym, prop) in &monitor.properties {
                if self.symbols.resolve(sym) != Some(prop.id.as_str()) {
                    return Err(format!(
                        "LTL monitor {id} property symbol {sym} does not match {:?}",
                        prop.id
                    ));
                }
            }
            for &sym in &monitor.violated {
                if !self.symbols.contains_id(sym) {
                    return Err(format!(
                        "LTL monitor {id} violated symbol {sym} is out of range"
                    ));
                }
            }
            for (&sym, res) in &monitor.verdicts {
                let checked = monitor.check_verdict(&self.symbols, res)?;
                if checked != sym {
                    return Err(format!(
                        "LTL monitor {id} verdict symbol {sym} does not match {:?}",
                        res.id
                    ));
                }
            }
            if self.finished.contains_key(id) || monitor.acked_seq > feed.latest_seq() {
                return Err(format!("LTL monitor {id} has inconsistent progress"));
            }
            if let Some(ob) = monitor.open.iter().find(|ob| {
                !monitor.properties.contains_key(&ob.property_id)
                    || ob
                        .scenario
                        .is_some_and(|sc| !self.symbols.contains_id(sc))
            }) {
                return Err(format!(
                    "LTL monitor {id} has an obligation for unregistered property {}",
                    ob.property_id
                ));
            }
        }
        Ok(())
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
            let mut seen_ids = BTreeSet::new();
            for prop in &declared {
                if !seen_ids.insert(prop.id.as_str()) {
                    return Err(format!("register repeats property {:?}", prop.id));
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
                    .iter_mut()
                    .find(|(_, m)| m.node == src_node && m.registration == registration)
                {
                    let matches = live.properties.len() == declared.len()
                        && declared.iter().all(|prop| {
                            self.symbols
                                .get(&prop.id)
                                .and_then(|sym| live.properties.get(&sym))
                                == Some(prop)
                        });
                    if !matches {
                        return Err("register: retry declares different properties".to_string());
                    }
                    // The caller starts over and reads the feed from the top.
                    live.open.clear();
                    live.verdicts.clear();
                    live.acked_seq = 0;
                    return Ok(reply(*id));
                }
            }
            let mut properties = BTreeMap::new();
            for prop in declared {
                let sym = self.symbols.intern(&prop.id);
                properties.insert(sym, prop);
            }
            self.last_monitor += 1;
            self.live.insert(
                self.last_monitor,
                LiveMonitor {
                    node: src_node,
                    registration,
                    properties,
                    violated: BTreeSet::new(),
                    verdicts: BTreeMap::new(),
                    open: Vec::new(),
                    acked_seq: 0,
                },
            );
            return Ok(reply(self.last_monitor));
        }

        let id = required_u64(body, action, "monitor")?;
        if matches!(action, "verdicts" | "finish")
            && let Some(done) = self.finished.get(&id).filter(|m| m.node == src_node)
        {
            let repeated = finish_results(body)?;
            return if repeated.iter().all(|r| {
                self.symbols
                    .get(&r.id)
                    .and_then(|sym| done.verdicts.get(&sym))
                    == Some(r)
            }) {
                Ok(json!({ "ok": true, "cluster_ns": cluster_ns }))
            } else {
                Err("finish: monitor already reported different results".to_string())
            };
        }

        if !self.live.get(&id).is_some_and(|m| m.node == src_node) {
            return Err(format!("{action}: monitor {id} is not live on this node"));
        }
        match action {
            "ack" => {
                let seq = required_u64(body, action, "seq")?;
                if seq > feed.latest_seq() {
                    return Err(format!(
                        "ack: seq {seq} is past the last event {}",
                        feed.latest_seq()
                    ));
                }
                let monitor = self.live.get_mut(&id).expect("checked live monitor");
                monitor.acked_seq = monitor.acked_seq.max(seq);
            }
            "obligation_open" => {
                let property_id = required_str(body, action, "property_id")?;
                let Some(prop_sym) = self
                    .symbols
                    .get(property_id)
                    .filter(|sym| self.live[&id].properties.contains_key(sym))
                else {
                    return Err(format!("{action}: unregistered property {property_id:?}"));
                };
                let obligation_hash = required_u64(body, action, "obligation_hash")?;
                let onset_ns = body
                    .get("onset_ns")
                    .and_then(Value::as_u64)
                    .unwrap_or(cluster_ns);
                let deadline_ns = body.get("deadline_ns").and_then(Value::as_u64);
                let definitive_on_expiry = body
                    .get("definitive_on_expiry")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let scenario_str = body.get("scenario").and_then(Value::as_str);
                let scenario_sym = scenario_str.map(|s| self.symbols.intern(s));
                let property_hash = hash_str(property_id);
                let obligation = OpenGuestObligation {
                    property_id: prop_sym,
                    obligation_hash,
                    onset_ns,
                    deadline_ns,
                    definitive_on_expiry,
                    scenario: scenario_sym,
                };
                let monitor = self.live.get_mut(&id).expect("checked live monitor");
                if let Some(live) = monitor
                    .open
                    .iter_mut()
                    .find(|o| o.property_id == prop_sym && o.obligation_hash == obligation_hash)
                {
                    // A later deadline for the same obligation is an update,
                    // not a new window to branch from.
                    *live = obligation;
                } else {
                    if self.seen_obligations.insert((property_hash, obligation_hash)) {
                        self.new_obligations.push(ObligationFrontier {
                            property_hash,
                            obligation_hash,
                            at_ns: obligation.onset_ns,
                        });
                    }
                    self.obligation_triggers.push(ObligationTrigger {
                        property_id: property_id.to_string(),
                        scenario: scenario_str.map(str::to_string),
                        at_ns: obligation.onset_ns,
                    });
                    monitor.open.push(obligation);
                }
            }
            "obligation_close" => {
                let property_id = required_str(body, action, "property_id")?;
                let hash = required_u64(body, action, "obligation_hash")?;
                if let Some(prop_sym) = self.symbols.get(property_id) {
                    let monitor = self.live.get_mut(&id).expect("checked live monitor");
                    monitor
                        .open
                        .retain(|o| o.property_id != prop_sym || o.obligation_hash != hash);
                }
            }
            "violation" => {
                let violation = body
                    .get("violation")
                    .ok_or_else(|| "violation requires \"violation\" object".to_string())?;
                let violation: LtlViolation = serde_json::from_value(violation.clone())
                    .map_err(|e| format!("invalid LtlViolation payload: {e}"))?;
                let Some(prop_sym) = self
                    .symbols
                    .get(&violation.property_id)
                    .filter(|sym| self.live[&id].properties.contains_key(sym))
                else {
                    return Err(format!(
                        "{action}: unregistered property {:?}",
                        violation.property_id
                    ));
                };
                let monitor = self.live.get_mut(&id).expect("checked live monitor");
                if let Some(sent) = monitor.verdicts.get(&prop_sym)
                    && sent.status != LtlPropertyStatus::Fail
                {
                    return Err(format!(
                        "violation: {:?} was already reported as {:?}",
                        sent.id, sent.status
                    ));
                }
                monitor.violated.insert(prop_sym);
                let end_ns = violation.violation_ns.max(cluster_ns);
                let result = monitor.properties[&prop_sym].result(
                    LtlPropertyStatus::Fail,
                    end_ns,
                    vec![violation],
                );
                self.merge_result(result);
                if body
                    .get("fail_fast")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
                {
                    self.fail_fast_triggered = true;
                }
            }
            "verdicts" => {
                let results = finish_results(body)?;
                let mut checked = Vec::with_capacity(results.len());
                {
                    let monitor = &self.live[&id];
                    for res in results {
                        let sym = monitor.check_verdict(&self.symbols, &res)?;
                        checked.push((sym, res));
                    }
                }
                let monitor = self.live.get_mut(&id).expect("checked live monitor");
                monitor.verdicts.extend(checked);
            }
            "finish" => {
                let results = finish_results(body)?;
                let (verdicts, done) = {
                    let monitor = &self.live[&id];
                    let mut verdicts = monitor.verdicts.clone();
                    for res in &results {
                        let sym = monitor.check_verdict(&self.symbols, res)?;
                        if verdicts.insert(sym, res.clone()).is_some() {
                            return Err(format!("finish: {:?} has two verdicts", res.id));
                        }
                    }
                    if !verdicts.keys().eq(monitor.properties.keys()) {
                        let expected: Vec<&str> = monitor
                            .properties
                            .keys()
                            .filter_map(|&s| self.symbols.resolve(s))
                            .collect();
                        let got: Vec<&str> = verdicts
                            .keys()
                            .filter_map(|&s| self.symbols.resolve(s))
                            .collect();
                        return Err(format!(
                            "finish: missing verdicts, expected {expected:?}, got {got:?}",
                        ));
                    }
                    let done = FinishedMonitor {
                        node: src_node,
                        registration: monitor.registration.clone(),
                        verdicts: verdicts.clone(),
                    };
                    for (&sym, res) in &mut verdicts {
                        if res.description.is_none() {
                            res.description = monitor.properties[&sym].description.clone();
                        }
                    }
                    (verdicts, done)
                };
                self.live.remove(&id);
                self.finished.insert(id, done);
                for res in verdicts.into_values() {
                    self.merge_result(res);
                }
            }
            other => return Err(format!("unknown sim/ltl action {other:?}")),
        }
        Ok(json!({ "ok": true, "cluster_ns": cluster_ns }))
    }

    fn merge_result(&mut self, incoming: LtlPropertyResult) {
        use LtlPropertyStatus::{Fail, Inconclusive, Pass, Unmet};
        let sym = self.symbols.intern(&incoming.id);
        let Some(existing) = self.results.get_mut(&sym) else {
            self.results.insert(sym, incoming);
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
                let prop_id = self
                    .symbols
                    .resolve(ob.property_id)
                    .unwrap_or(prop.id.as_str())
                    .to_string();
                let scenario = ob
                    .scenario
                    .and_then(|s| self.symbols.resolve(s))
                    .map(str::to_string);
                let violation = LtlViolation {
                    property_id: prop_id,
                    description: prop.description.clone(),
                    scenario,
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

        let mut results: Vec<LtlPropertyResult> = self.results.values().cloned().collect();
        results.sort_by(|a, b| a.id.cmp(&b.id));
        results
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

    fn waiter(name: &str, asked_ns: u64, since_seq: u64, until: Option<u64>) -> ParkedEventWaiter {
        ParkedEventWaiter {
            barrier_name: name.into(),
            node: 0,
            asked_ns,
            since_seq,
            wait_until_ns: until,
            max_events: 10,
        }
    }

    fn observation(name: &str, asked_ns: u64, id: Option<&str>) -> Observation {
        Observation {
            barrier_name: name.into(),
            src_node: 0,
            node: "n0".into(),
            asked_ns,
            step: None,
            key: "k".into(),
            value: json!(name),
            id: id.map(str::to_string),
        }
    }

    fn ask(log: &mut SimEventLog, since_seq: u64, now: u64) -> Value {
        log.park_waiter(waiter("ask", now, since_seq, None));
        let mut ready = log.drain_ready_waiters(now);
        assert_eq!(ready.len(), 1);
        ready.remove(0).body
    }

    #[test]
    fn repeated_events_are_kept_and_gaps_are_reported() {
        let mut log = SimEventLog::with_capacity(3);
        log.push_observation(10, "n0".into(), Some(1), "k".into(), json!("same"));
        log.push_observation(20, "n0".into(), Some(2), "k".into(), json!("same"));
        let resp = ask(&mut log, 0, 20);
        assert_eq!(resp["events"].as_array().unwrap().len(), 2);
        assert_eq!(resp["next_seq"], 2);
        assert!(resp.get("gap").is_none());

        // Three more push the first two out of a log that keeps three.
        for ns in [30, 40, 50] {
            log.push_observation(ns, "n0".into(), Some(ns), "k".into(), json!(ns));
        }
        let resp = ask(&mut log, 0, 50);
        assert_eq!(resp["woke_reason"], "gap");
        assert_eq!(resp["gap"]["expected_seq"], 1);
        assert_eq!(resp["gap"]["first_available_seq"], 3);
    }

    #[test]
    fn a_waiter_wakes_at_its_deadline() {
        let mut log = SimEventLog::default();
        log.park_waiter(waiter("w", 100, 0, Some(500)));
        assert_eq!(log.next_wake_ns(), Some(500));
        assert!(log.drain_ready_waiters(400).is_empty());
        let woke = log.drain_ready_waiters(500);
        assert_eq!(woke.len(), 1);
        assert_eq!(woke[0].body["woke_reason"], "deadline");
        assert_eq!(woke[0].body["cluster_ns"], 500);
        assert!(woke[0].body["events"].as_array().unwrap().is_empty());
    }

    #[test]
    fn a_slow_nodes_event_is_published_before_a_fast_nodes_later_one() {
        let mut log = SimEventLog::default();
        log.park_waiter(waiter("w", 0, 0, Some(5_000)));
        // The fast node is at 5_001. The slow one ended its slice at 4_900 and
        // signals at 4_950 in the next round.
        log.push_signal(5_001, "fast".into(), None, "tick", "{}");
        assert!(log.drain_ready_waiters(4_900).is_empty());
        log.push_signal(4_950, "slow".into(), None, "recovered", "{}");
        let woke = log.drain_ready_waiters(4_960);
        assert_eq!(woke[0].body["cluster_ns"], 4_960);
        assert_eq!(woke[0].body["events"][0]["node"], "slow");
        assert_eq!(woke[0].body["latest_seq"], 1);
        let rest = ask(&mut log, 1, 5_001);
        assert_eq!(rest["events"][0]["node"], "fast");
        assert!(log.validate(1).is_ok());
    }

    #[test]
    fn a_poll_includes_what_the_guest_did_before_asking() {
        let mut log = SimEventLog::default();
        // The guest is ahead of another node when it signals and then polls.
        log.push_signal(900, "n0".into(), None, "mine", "{}");
        log.park_waiter(waiter("w", 950, 0, None));
        assert_eq!(log.next_wake_ns(), Some(900));
        assert!(log.drain_ready_waiters(900).is_empty());
        assert_eq!(log.next_wake_ns(), Some(950));
        let woke = log.drain_ready_waiters(950);
        assert_eq!(woke[0].body["events"][0]["payload"]["name"], "mine");
    }

    #[test]
    fn repeating_a_named_observation_adds_nothing() {
        let mut log = SimEventLog::default();
        assert!(log.observe(observation("first", 100, Some("a"))));
        // Retried before the first one is published, and again after.
        assert!(!log.observe(observation("retry", 120, Some("a"))));
        let replies = log.drain_ready_waiters(100);
        assert_eq!(replies.len(), 2);
        assert!(!log.observe(observation("late", 300, Some("a"))));
        let late = log.drain_ready_waiters(300);
        for reply in replies.iter().chain(&late) {
            assert_eq!(reply.body["seq"], 1);
            assert_eq!(reply.body["cluster_ns"], 100);
        }
        // Another name, or none, is another observation.
        assert!(log.observe(observation("b", 310, Some("b"))));
        assert!(log.observe(observation("c", 320, None)));
        assert!(log.observe(observation("d", 330, None)));
        assert_eq!(log.drain_ready_waiters(330).len(), 3);
        assert_eq!(log.latest_seq(), 4);
    }

    fn nodes() -> Vec<String> {
        vec!["driver".to_string(), "store".to_string()]
    }

    /// Sends one report against a feed holding a single event.
    fn send(t: &mut GuestLtlTracker, node: usize, ns: u64, body: &Value) -> Result<Value, String> {
        let mut feed = SimEventLog::default();
        feed.note_clock(1);
        feed.push_observation(1, "store".into(), None, "k".into(), json!(1));
        let mut body = body.clone();
        if body["action"] != "register" && body.get("monitor").is_none() {
            let live = t.live.iter().rfind(|(_, m)| m.node == node).map(|(id, _)| *id);
            body["monitor"] = json!(live.or(t.finished.keys().last().copied()));
        }
        t.handle_action(node, ns, &feed, &body)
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
        // The sender always has to say which monitor it means. Guessing could
        // finish a newer one.
        let unnamed = json!({ "action": "finish", "results": [passed("a")] });
        let feed = SimEventLog::default();
        assert!(t.handle_action(0, 20, &feed, &unnamed).is_err());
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
        feed.note_clock(1_000);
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
        log.note_clock(2);
        for i in 0..3 {
            log.push_observation(i, "n".into(), None, "k".into(), json!(i));
        }
        log.push_observation(5, "n".into(), None, "k".into(), json!("staged"));
        assert!(log.validate(1).is_ok());
        assert!(SimEventLog::default().validate(1).is_ok());
        let mut skipped = log.clone();
        skipped.next_seq += 1;
        assert!(skipped.validate(1).is_err());
        let mut late = log.clone();
        late.clock_ns = 9;
        assert!(late.validate(1).is_err());
        log.park_waiter(ParkedEventWaiter {
            node: 1,
            ..waiter("b", 2, 3, Some(9))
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
        feed.note_clock(1);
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

    #[test]
    fn verdicts_can_arrive_in_parts() {
        let mut t = GuestLtlTracker::default();
        register(&mut t, 0, &["a", "b"]);
        let part = json!({ "action": "verdicts", "results": [passed("a")] });
        let unknown = json!({ "action": "verdicts", "results": [passed("c")] });
        let finish = json!({ "action": "finish", "results": [passed("b")] });
        assert!(send(&mut t, 0, 20, &finish).is_err());
        assert!(send(&mut t, 0, 20, &unknown).is_err());
        // The whole sequence can be repeated, before and after it is accepted.
        for body in [&part, &part, &finish, &part, &finish] {
            send(&mut t, 0, 20, body).unwrap();
        }
        let res = t.finalize(100, false, false, &SimEventLog::default(), &nodes());
        assert_eq!(res.len(), 2);
        assert!(res.iter().all(|r| r.status == LtlPropertyStatus::Pass));
    }

    #[test]
    fn taking_over_a_registration_starts_its_reports_again() {
        let mut t = GuestLtlTracker::default();
        let named = json!({
            "action": "register", "registration": "m", "properties": [{ "id": "p" }],
        });
        let id = send(&mut t, 0, 10, &named).unwrap()["monitor"].clone();
        open(&mut t, "p", 1, 50, true);
        send(&mut t, 0, 10, &json!({ "action": "ack", "seq": 1 })).unwrap();
        assert_eq!(send(&mut t, 0, 20, &named).unwrap()["monitor"], id);
        let mut feed = SimEventLog::default();
        feed.note_clock(900);
        // The old obligation is gone, and nothing has finished the monitor yet.
        let res = t.finalize(900, false, false, &feed, &nodes());
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].id, "driver_liveness");
    }

    #[test]
    fn marks_reach_the_feed_as_properties_see_them() {
        let mark = |step: u64, text: &str| falsim_trace::Event {
            step,
            ns: 1,
            pid: 1,
            tid: 1,
            kind: falsim_trace::EventKind::Mark { text: text.into() },
        };
        let mut log = SimEventLog::default();
        log.note_clock(10);
        for (step, text) in [
            r#"{"falsim_obs":{"key":"term","value":7}}"#,
            r#"{"falsim_obs":{"a":1,"b":2}}"#,
            r#"{"ready":{"n":1}}"#,
            "plain text",
        ]
        .iter()
        .enumerate()
        {
            log.push_mark(10, "n", &mark(step as u64, text));
        }
        let seen: Vec<(&str, &Value)> = log
            .events
            .iter()
            .map(|e| (log.symbols.resolve(e.kind).unwrap_or(""), &e.payload))
            .collect();
        assert_eq!(
            seen,
            [
                ("observe", &json!({ "key": "term", "value": 7 })),
                ("observe", &json!({ "key": "a", "value": 1 })),
                ("observe", &json!({ "key": "b", "value": 2 })),
                ("signal", &json!({ "name": "ready", "payload": { "n": 1 } })),
            ]
        );
    }

    #[test]
    fn a_page_ends_before_it_outgrows_a_client() {
        let mut log = SimEventLog::default();
        log.note_clock(1);
        for _ in 0..1_280 {
            let value = json!("x".repeat(32 * 1024));
            log.push_observation(1, "n".into(), None, "k".into(), value);
        }
        let (mut since, mut pages) = (0, 0);
        while since < log.latest_seq() {
            let page = log.build_response(since, MAX_EVENTS_BATCH);
            assert!(page.to_string().len() < 2 * MAX_BATCH_BYTES);
            assert!(page["next_seq"].as_u64().unwrap() > since);
            since = page["next_seq"].as_u64().unwrap();
            pages += 1;
        }
        assert!(pages > 1);
    }

    #[test]
    fn a_violation_cannot_contradict_a_verdict_already_sent() {
        let mut t = GuestLtlTracker::default();
        register(&mut t, 0, &["p", "q"]);
        let part = json!({ "action": "verdicts", "results": [passed("p")] });
        send(&mut t, 0, 20, &part).unwrap();
        let report = json!({ "action": "violation", "violation": violation("p") });
        assert!(send(&mut t, 0, 20, &report).is_err());
        assert!(t.validate(1, &SimEventLog::default()).is_ok());
        let other = json!({ "action": "violation", "violation": violation("q") });
        send(&mut t, 0, 20, &other).unwrap();
        assert!(t.validate(1, &SimEventLog::default()).is_ok());
    }

    #[test]
    fn an_alternative_reopens_only_what_is_still_pending() {
        let mut t = GuestLtlTracker::default();
        register(&mut t, 0, &["open", "closed"]);
        open(&mut t, "open", 1, 900, true);
        open(&mut t, "closed", 2, 900, true);
        let close = json!({
            "action": "obligation_close", "property_id": "closed", "obligation_hash": 2,
        });
        send(&mut t, 0, 200, &close).unwrap();
        t.begin_continuation(300);
        let triggers = t.drain_obligation_triggers();
        assert_eq!(triggers.len(), 1);
        assert_eq!((triggers[0].property_id.as_str(), triggers[0].at_ns), ("open", 301));
    }

    #[test]
    fn a_disposable_copy_reports_only_what_it_added() {
        let report = |id: &str| json!({ "action": "violation", "violation": violation(id) });
        let mut parent = GuestLtlTracker::default();
        register(&mut parent, 0, &["old", "new"]);
        send(&mut parent, 0, 20, &report("old")).unwrap();
        let mut copy = parent.clone();
        // The parent's own unfinished monitor is the parent's business.
        assert!(copy.failures_since(&parent, true).is_empty());
        send(&mut copy, 0, 30, &report("new")).unwrap();
        register(&mut copy, 0, &["started"]);
        let running = copy.failures_since(&parent, false);
        assert_eq!(running.len(), 1);
        assert!(running[0].contains("new"));
        let returned = copy.failures_since(&parent, true);
        assert_eq!(returned.len(), 2);
        assert!(returned[1].contains("started") && returned[1].contains("never finished"));
        assert!(parent.failures_since(&parent, true).is_empty());
    }

    #[test]
    fn symbol_table_validation_rejects_out_of_range_ids_in_feed_and_tracker() {
        let mut log = SimEventLog::default();
        log.note_clock(10);
        log.push_observation(10, "n0".into(), None, "k".into(), json!(1));
        assert!(log.validate(1).is_ok());

        let mut bad_log = log.clone();
        bad_log.events[0].kind = SymbolId::from_u32(999);
        assert!(bad_log.validate(1).is_err());

        let mut bad_node_log = log;
        bad_node_log.events[0].node = Some(SymbolId::from_u32(999));
        assert!(bad_node_log.validate(1).is_err());

        let mut tracker = GuestLtlTracker::default();
        register(&mut tracker, 0, &["p"]);
        open(&mut tracker, "p", 1, 100, true);
        assert!(tracker.validate(1, &SimEventLog::default()).is_ok());

        let mut bad_tracker = tracker;
        bad_tracker.live.get_mut(&1).unwrap().open[0].scenario = Some(SymbolId::from_u32(999));
        assert!(bad_tracker.validate(1, &SimEventLog::default()).is_err());
    }
}
