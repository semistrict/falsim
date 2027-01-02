//! Strictly streaming [`ClusterSnapshot`] and tracked [`SnapshotView`]
//! updated incrementally from every Falsim event source:
//!
//! - guest `Event`s (process, file, signal, console/output, mark),
//! - `NetEvent`s (partition, heal, drop, crash/restart, pause/resume, disk
//!   power-loss/stall/unstall/error, clock step/drift),
//! - existing SDK/Antithesis marks & `ControlSignal`s,
//! - structured guest key-value observations (`{"falsim_obs": {...}}`),
//! - eBPF counters (`{"falsim_ebpf": {...}}` / `falsim-ebpf 1 counter ...` / live
//!   counter updates), and
//! - cluster quiescence boundaries.
//!
//! Every getter on [`SnapshotView`] automatically records only the accessed
//! `(node, step, ns, key, value)` [`LtlFact`] so violations carry minimal causal
//! proof trees with zero boilerplate in user closures.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Add;
use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};

use crate::ending::ExitStatus;
use crate::net_log::{DropReason, NetEvent};
use crate::properties::Glob;
use crate::sdk::{SdkMark, parse_antithesis_signal};
use crate::symbol::{SymbolId, SymbolTable};
use crate::{Event, EventKind};

use super::engine::State;
use super::spec::LtlFact;

/// Signals whose default disposition dumps core (process crash).
const CRASH_SIGNALS: [u32; 7] = [4, 5, 6, 7, 8, 11, 31];
const O_ACCMODE: u32 = 0o3;
const O_RDONLY: u32 = 0;

/// Canonical cluster virtual time in nanoseconds since boot.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct VirtualTime(pub u64);

/// Virtual-time duration bound in nanoseconds.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct VirtualDuration(pub u64);

impl From<Duration> for VirtualDuration {
    fn from(d: Duration) -> Self {
        Self(u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
    }
}

impl Add<VirtualDuration> for VirtualTime {
    type Output = VirtualTime;

    fn add(self, rhs: VirtualDuration) -> VirtualTime {
        VirtualTime(self.0.saturating_add(rhs.0))
    }
}

impl fmt::Display for VirtualTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.3}ms", self.0 as f64 / 1_000_000.0)
    }
}

impl fmt::Display for VirtualDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 >= 1_000_000_000 && self.0.is_multiple_of(1_000_000_000) {
            write!(f, "{}s", self.0 / 1_000_000_000)
        } else if self.0 >= 1_000_000 && self.0.is_multiple_of(1_000_000) {
            write!(f, "{}ms", self.0 / 1_000_000)
        } else if self.0 >= 1_000 && self.0.is_multiple_of(1_000) {
            write!(f, "{}us", self.0 / 1_000)
        } else {
            write!(f, "{}ns", self.0)
        }
    }
}

/// Minimal set of accessed `(node, step, ns, key, value)` facts carried as
/// `Domain::State` so violations report exact causal proof trees.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AccessedFacts {
    pub facts: Vec<LtlFact>,
}

impl AccessedFacts {
    pub fn from_vec(facts: Vec<LtlFact>) -> Self {
        Self { facts }
    }

    pub fn single(fact: LtlFact) -> Self {
        Self { facts: vec![fact] }
    }
}

/// Maximum accessed proof facts retained in a single merged [`AccessedFacts`]
/// snapshot so long-running `Eventually` obligations stay bounded while keeping
/// both earliest trigger facts and latest mismatching facts.
const MAX_PROOF_FACTS: usize = 32;

impl State for AccessedFacts {
    fn merge(&self, other: &Self) -> Self {
        let mut facts = self.facts.clone();
        for f in &other.facts {
            if !facts.contains(f) {
                facts.push(f.clone());
            }
        }
        if facts.len() > MAX_PROOF_FACTS {
            // Preserve the earliest trigger facts (first half) and most recent
            // failure evidence (second half).
            let keep_head = MAX_PROOF_FACTS / 2;
            let drop_count = facts.len().saturating_sub(MAX_PROOF_FACTS);
            facts.drain(keep_head..keep_head + drop_count);
        }
        Self { facts }
    }

    fn is_empty(&self) -> bool {
        self.facts.is_empty()
    }
}

/// Normalized instantaneous transition entering [`ClusterSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotEvent {
    TimeTick,
    Quiescent,
    Signal { name: String, payload: String },
    Mark { text: String },
    Output { text: String },
    Console { text: String },
    Assert { id: String, held: bool, message: String },
    Exec { path: String },
    ProcCrash { pid: u32, signo: u32 },
    FileWrite { path: String },
    FileUnlink { path: String },
    FileRename { from: String, to: String },
    NetPartition { blocked_pairs: usize, asymmetric: bool },
    NetHeal,
    NetDrop { src: String, dst: String, reason: DropReason },
    NodeCrash { node: String },
    NodeRestart { node: String },
    NodeReplace { node: String, incarnation: u32 },
    NodePause { node: String },
    NodeResume { node: String },
    DiskPowerLoss { node: String },
    DiskStall { node: String },
    DiskUnstall { node: String },
    DiskError { node: String, io_error_ppm: u32 },
    ClockStep { node: String, delta_ns: u64 },
    ClockDrift { node: String, drift_ppm: i32 },
    ObsUpdate { key: String, value: Value },
    EbpfUpdate { key: String, value: i64 },
}

/// One stamped entry in the streaming snapshot state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampedValue<T> {
    pub value: T,
    pub ns: u64,
    pub step: Option<u64>,
}

/// Strictly streaming cluster state maintained incrementally as guest events,
/// network/fault events, control signals, structured observations, and eBPF
/// counters arrive.
#[derive(Clone, Debug)]
pub struct ClusterSnapshot {
    pub symbols: SymbolTable,
    clock_sym: SymbolId,
    pub now_ns: u64,
    pub current_node: SymbolId,
    pub current_step: Option<u64>,
    pub current_event: Option<SnapshotEvent>,

    // Sticky cluster/fault state
    pub partitioned: bool,
    pub quiescent: bool,
    pub down_nodes: BTreeSet<SymbolId>,
    pub paused_nodes: BTreeSet<SymbolId>,
    pub stalled_disks: BTreeSet<SymbolId>,

    // Structured key-value observations `(node, key) -> StampedValue<Value>`
    pub obs: BTreeMap<(SymbolId, SymbolId), StampedValue<Value>>,
    // eBPF counters `(node, key) -> StampedValue<i64>`
    pub ebpf_counters: BTreeMap<(SymbolId, SymbolId), StampedValue<i64>>,
    // Latest assertion outcome `(node, id) -> StampedValue<bool>`
    pub latest_asserts: BTreeMap<(SymbolId, SymbolId), StampedValue<bool>>,
}

impl Default for ClusterSnapshot {
    fn default() -> Self {
        Self::with_nodes(&[])
    }
}

impl ClusterSnapshot {
    /// Creates a snapshot whose canonical [`SymbolTable`] is pre-seeded with
    /// up-front known `upfront_symbols` (starting at `SymbolId(0)`), node names,
    /// and built-in actor labels.
    pub fn with_nodes_and_symbols(node_names: &[String], upfront_symbols: &[String]) -> Self {
        let mut symbols = SymbolTable::with_capacity(upfront_symbols.len() + node_names.len() + 4);
        for name in upfront_symbols {
            let _ = symbols.intern(name);
        }
        let empty_sym = symbols.intern("");
        let clock_sym = symbols.intern("clock");
        let _ = symbols.intern("network");
        let _ = symbols.intern("cluster");
        for name in node_names {
            let _ = symbols.intern(name);
        }
        Self {
            symbols,
            clock_sym,
            now_ns: 0,
            current_node: empty_sym,
            current_step: None,
            current_event: None,
            partitioned: false,
            quiescent: false,
            down_nodes: BTreeSet::new(),
            paused_nodes: BTreeSet::new(),
            stalled_disks: BTreeSet::new(),
            obs: BTreeMap::new(),
            ebpf_counters: BTreeMap::new(),
            latest_asserts: BTreeMap::new(),
        }
    }

    /// Creates a snapshot whose canonical [`SymbolTable`] is pre-seeded with
    /// up-front known node names and built-in actor labels.
    pub fn with_nodes(node_names: &[String]) -> Self {
        Self::with_nodes_and_symbols(node_names, &[])
    }

    /// Name of the actor (`node`, `"network"`, `"cluster"`, `"clock"`) that
    /// produced the current transition.
    #[inline]
    pub fn current_node_name(&self) -> &str {
        self.symbols.resolve(self.current_node).unwrap_or("")
    }

    /// Create a tracked read-only [`SnapshotView`] for evaluating one thunk.
    pub fn view(&self) -> SnapshotView<'_> {
        SnapshotView {
            snapshot: self,
            accessed: RefCell::new(Vec::new()),
        }
    }

    /// Advance to a pure time tick (used when a bounded `within` deadline
    /// expires without any new event arriving).
    pub fn apply_time_tick(&mut self, ns: u64) {
        self.now_ns = self.now_ns.max(ns);
        self.current_node = self.clock_sym;
        self.current_step = None;
        self.current_event = Some(SnapshotEvent::TimeTick);
        self.quiescent = false;
    }

    /// Apply one normalized event to the streaming snapshot, interning `node`
    /// into [`Self::symbols`].
    pub fn apply_event(
        &mut self,
        ns: u64,
        node: impl AsRef<str>,
        step: Option<u64>,
        event: SnapshotEvent,
    ) {
        let node_sym = self.symbols.intern(node.as_ref());
        self.apply_event_sym(ns, node_sym, step, event);
    }

    /// Apply one normalized event with an already-interned `node` [`SymbolId`].
    pub fn apply_event_sym(
        &mut self,
        ns: u64,
        node: SymbolId,
        step: Option<u64>,
        event: SnapshotEvent,
    ) {
        self.now_ns = self.now_ns.max(ns);
        self.current_node = node;
        self.current_step = step;
        self.quiescent = matches!(event, SnapshotEvent::Quiescent);

        match &event {
            SnapshotEvent::NetPartition { .. } => self.partitioned = true,
            SnapshotEvent::NetHeal => self.partitioned = false,
            SnapshotEvent::NodeCrash { node: n } => {
                let sym = self.symbols.intern(n);
                self.down_nodes.insert(sym);
            }
            SnapshotEvent::NodeRestart { node: n } => {
                if let Some(sym) = self.symbols.get(n) {
                    self.down_nodes.remove(&sym);
                    self.paused_nodes.remove(&sym);
                }
            }
            SnapshotEvent::NodeReplace { node: n, .. } => {
                if let Some(sym) = self.symbols.get(n) {
                    self.down_nodes.remove(&sym);
                    self.paused_nodes.remove(&sym);
                    self.stalled_disks.remove(&sym);
                }
            }
            SnapshotEvent::NodePause { node: n } => {
                let sym = self.symbols.intern(n);
                self.paused_nodes.insert(sym);
            }
            SnapshotEvent::NodeResume { node: n } => {
                if let Some(sym) = self.symbols.get(n) {
                    self.paused_nodes.remove(&sym);
                }
            }
            SnapshotEvent::DiskStall { node: n } => {
                let sym = self.symbols.intern(n);
                self.stalled_disks.insert(sym);
            }
            SnapshotEvent::DiskUnstall { node: n } => {
                if let Some(sym) = self.symbols.get(n) {
                    self.stalled_disks.remove(&sym);
                }
            }
            SnapshotEvent::ObsUpdate { key, value } => {
                let key_sym = self.symbols.intern(key);
                self.obs.insert(
                    (node, key_sym),
                    StampedValue {
                        value: value.clone(),
                        ns: self.now_ns,
                        step,
                    },
                );
            }
            SnapshotEvent::EbpfUpdate { key, value } => {
                let key_sym = self.symbols.intern(key);
                self.ebpf_counters.insert(
                    (node, key_sym),
                    StampedValue {
                        value: *value,
                        ns: self.now_ns,
                        step,
                    },
                );
            }
            SnapshotEvent::Assert { id, held, .. } => {
                let id_sym = self.symbols.intern(id);
                self.latest_asserts.insert(
                    (node, id_sym),
                    StampedValue {
                        value: *held,
                        ns: self.now_ns,
                        step,
                    },
                );
            }
            _ => {}
        }

        self.current_event = Some(event);
    }
}

/// Read-only view over [`ClusterSnapshot`] passed into Rust LTL thunk closures.
///
/// Every accessor automatically records the accessed `(node, step, ns, key,
/// value)` [`LtlFact`] into an internal buffer so violations carry minimal
/// causal proof trees without manual bookkeeping.
#[derive(Debug)]
pub struct SnapshotView<'a> {
    snapshot: &'a ClusterSnapshot,
    accessed: RefCell<Vec<LtlFact>>,
}

impl<'a> SnapshotView<'a> {
    /// Drain all facts accessed while evaluating this thunk.
    pub fn into_facts(self) -> AccessedFacts {
        AccessedFacts::from_vec(self.accessed.into_inner())
    }

    /// Record a custom fact manually when inspecting raw fields.
    pub fn record_fact(&self, node: impl Into<String>, key: impl Into<String>, value: Value) {
        self.push_fact(LtlFact {
            node: node.into(),
            step: self.snapshot.current_step,
            ns: self.snapshot.now_ns,
            key: key.into(),
            value,
        });
    }

    fn push_fact(&self, fact: LtlFact) {
        let mut facts = self.accessed.borrow_mut();
        if !facts.contains(&fact) {
            facts.push(fact);
        }
    }

    fn record_current(&self, key: &str, value: Value) {
        self.push_fact(LtlFact {
            node: self.snapshot.current_node_name().to_string(),
            step: self.snapshot.current_step,
            ns: self.snapshot.now_ns,
            key: key.to_string(),
            value,
        });
    }

    /// Canonical cluster virtual timestamp in nanoseconds.
    pub fn now_ns(&self) -> u64 {
        self.snapshot.now_ns
    }

    /// Node name (or `"network"` / `"cluster"` / `"clock"`) that produced the
    /// current transition.
    pub fn current_node(&self) -> &'a str {
        self.snapshot.current_node_name()
    }

    /// Canonical [`SymbolId`] of the actor that produced the current transition.
    pub fn current_node_id(&self) -> SymbolId {
        self.snapshot.current_node
    }

    /// Resolves a string into its canonical [`SymbolId`] in this snapshot's
    /// symbol table, if present.
    pub fn symbol(&self, name: &str) -> Option<SymbolId> {
        self.snapshot.symbols.get(name)
    }

    /// Resolves a canonical [`SymbolId`] back to its string in this snapshot's
    /// symbol table, if present.
    pub fn resolve(&self, id: SymbolId) -> Option<&'a str> {
        self.snapshot.symbols.resolve(id)
    }

    /// Structured observation lookup by canonical `(node, key)` [`SymbolId`]s
    /// with zero string hashing on the hot path.
    pub fn obs_id(&self, node: SymbolId, key: SymbolId) -> Option<&'a Value> {
        let node_name = self.snapshot.symbols.resolve(node).unwrap_or("");
        let key_name = self.snapshot.symbols.resolve(key).unwrap_or("");
        match self.snapshot.obs.get(&(node, key)) {
            Some(sv) => {
                self.push_fact(LtlFact {
                    node: node_name.to_string(),
                    step: sv.step,
                    ns: sv.ns,
                    key: format!("obs.{key_name}"),
                    value: sv.value.clone(),
                });
                Some(&sv.value)
            }
            None => {
                self.push_fact(LtlFact {
                    node: node_name.to_string(),
                    step: self.snapshot.current_step,
                    ns: self.snapshot.now_ns,
                    key: format!("obs.{key_name}"),
                    value: Value::Null,
                });
                None
            }
        }
    }

    pub fn obs_i64_id(&self, node: SymbolId, key: SymbolId) -> Option<i64> {
        self.obs_id(node, key).and_then(Value::as_i64)
    }

    pub fn obs_u64_id(&self, node: SymbolId, key: SymbolId) -> Option<u64> {
        self.obs_id(node, key).and_then(Value::as_u64)
    }

    pub fn obs_bool_id(&self, node: SymbolId, key: SymbolId) -> Option<bool> {
        self.obs_id(node, key).and_then(Value::as_bool)
    }

    pub fn obs_str_id(&self, node: SymbolId, key: SymbolId) -> Option<&'a str> {
        self.obs_id(node, key).and_then(Value::as_str)
    }

    /// Guest step number for the current transition, when originating from a node.
    pub fn current_step(&self) -> Option<u64> {
        self.snapshot.current_step
    }

    /// Raw current transition event.
    pub fn current_event(&self) -> Option<&'a SnapshotEvent> {
        self.snapshot.current_event.as_ref()
    }

    // -- Structured guest observations (`{"falsim_obs": {...}}`) --

    pub fn obs(&self, node: &str, key: &str) -> Option<&'a Value> {
        let hit = self
            .snapshot
            .symbols
            .get(node)
            .zip(self.snapshot.symbols.get(key))
            .and_then(|pair| self.snapshot.obs.get(&pair));
        match hit {
            Some(sv) => {
                self.push_fact(LtlFact {
                    node: node.to_string(),
                    step: sv.step,
                    ns: sv.ns,
                    key: format!("obs.{key}"),
                    value: sv.value.clone(),
                });
                Some(&sv.value)
            }
            None => {
                self.push_fact(LtlFact {
                    node: node.to_string(),
                    step: self.snapshot.current_step,
                    ns: self.snapshot.now_ns,
                    key: format!("obs.{key}"),
                    value: Value::Null,
                });
                None
            }
        }
    }

    pub fn obs_i64(&self, node: &str, key: &str) -> Option<i64> {
        self.obs(node, key).and_then(Value::as_i64)
    }

    pub fn obs_u64(&self, node: &str, key: &str) -> Option<u64> {
        self.obs(node, key).and_then(Value::as_u64)
    }

    pub fn obs_bool(&self, node: &str, key: &str) -> Option<bool> {
        self.obs(node, key).and_then(Value::as_bool)
    }

    pub fn obs_str(&self, node: &str, key: &str) -> Option<&'a str> {
        self.obs(node, key).and_then(Value::as_str)
    }

    // -- eBPF counters --

    pub fn ebpf(&self, node: &str, key: &str) -> Option<i64> {
        let hit = self
            .snapshot
            .symbols
            .get(node)
            .zip(self.snapshot.symbols.get(key))
            .and_then(|pair| self.snapshot.ebpf_counters.get(&pair));
        match hit {
            Some(sv) => {
                self.push_fact(LtlFact {
                    node: node.to_string(),
                    step: sv.step,
                    ns: sv.ns,
                    key: format!("ebpf.{key}"),
                    value: json!(sv.value),
                });
                Some(sv.value)
            }
            None => {
                self.push_fact(LtlFact {
                    node: node.to_string(),
                    step: self.snapshot.current_step,
                    ns: self.snapshot.now_ns,
                    key: format!("ebpf.{key}"),
                    value: Value::Null,
                });
                None
            }
        }
    }

    // -- Signals, marks, assertions, output --

    pub fn signal(&self, node: &str, name: &str) -> bool {
        let matched = self.snapshot.current_node_name() == node
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::Signal { name: got, .. }) if got == name
            );
        if matched {
            self.record_current("signal", json!(name));
        }
        matched
    }

    pub fn any_signal(&self, name: &str) -> bool {
        let matched = matches!(
            &self.snapshot.current_event,
            Some(SnapshotEvent::Signal { name: got, .. }) if got == name
        );
        if matched {
            self.record_current("signal", json!(name));
        }
        matched
    }

    pub fn mark(&self, node: Option<&str>, substr: &str) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::Mark { text }) if text.contains(substr)
            );
        if let Some(SnapshotEvent::Mark { text }) = &self.snapshot.current_event
            && matched
        {
            self.record_current("mark", json!(truncate(text, 120)));
        }
        matched
    }

    pub fn output(&self, node: Option<&str>, substr: &str) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::Output { text }) if text.contains(substr)
            );
        if let Some(SnapshotEvent::Output { text }) = &self.snapshot.current_event
            && matched
        {
            self.record_current("output", json!(truncate(text, 120)));
        }
        matched
    }

    pub fn console(&self, node: Option<&str>, substr: &str) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::Console { text }) if text.contains(substr)
            );
        if let Some(SnapshotEvent::Console { text }) = &self.snapshot.current_event
            && matched
        {
            self.record_current("console", json!(truncate(text, 120)));
        }
        matched
    }

    pub fn assert_pass(&self, node: Option<&str>, id: &str) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::Assert { id: got, held: true, .. }) if got == id
            );
        if matched {
            self.record_current(&format!("assert.{id}"), json!(true));
        }
        matched
    }

    pub fn assert_fail(&self, node: Option<&str>, id: &str) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::Assert { id: got, held: false, .. }) if got == id
            );
        if let Some(SnapshotEvent::Assert { message, .. }) = &self.snapshot.current_event
            && matched
        {
            self.record_current(
                &format!("assert.{id}"),
                json!(if message.is_empty() {
                    "failed".to_string()
                } else {
                    truncate(message, 120)
                }),
            );
        }
        matched
    }

    pub fn any_assert_fail(&self, node: Option<&str>) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::Assert { held: false, .. })
            );
        if let Some(SnapshotEvent::Assert { id, message, .. }) = &self.snapshot.current_event
            && matched
        {
            self.record_current(
                &format!("assert.{id}"),
                json!(if message.is_empty() {
                    "failed".to_string()
                } else {
                    truncate(message, 120)
                }),
            );
        }
        matched
    }

    // -- Process & filesystem events --

    pub fn exec(&self, node: Option<&str>, pattern: &str) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::Exec { path }) if path.contains(pattern) || Glob::new(pattern).matches(path)
            );
        if let Some(SnapshotEvent::Exec { path }) = &self.snapshot.current_event
            && matched
        {
            self.record_current("exec", json!(path));
        }
        matched
    }

    pub fn proc_crash(&self, node: Option<&str>) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::ProcCrash { .. })
            );
        if let Some(SnapshotEvent::ProcCrash { pid, signo }) = &self.snapshot.current_event
            && matched
        {
            self.record_current("proc_crash", json!({"pid": pid, "signal": signo}));
        }
        matched
    }

    pub fn file_write(&self, node: Option<&str>, glob: &str) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::FileWrite { path }) if Glob::new(glob).matches(path)
            );
        if let Some(SnapshotEvent::FileWrite { path }) = &self.snapshot.current_event
            && matched
        {
            self.record_current("file_write", json!(path));
        }
        matched
    }

    pub fn file_unlink(&self, node: Option<&str>, glob: &str) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::FileUnlink { path }) if Glob::new(glob).matches(path)
            );
        if let Some(SnapshotEvent::FileUnlink { path }) = &self.snapshot.current_event
            && matched
        {
            self.record_current("file_unlink", json!(path));
        }
        matched
    }

    pub fn file_rename(&self, node: Option<&str>, glob: &str) -> bool {
        let matched = node.is_none_or(|n| self.snapshot.current_node_name() == n)
            && matches!(
                &self.snapshot.current_event,
                Some(SnapshotEvent::FileRename { from, to })
                    if Glob::new(glob).matches(from) || Glob::new(glob).matches(to)
            );
        if let Some(SnapshotEvent::FileRename { from, to }) = &self.snapshot.current_event
            && matched
        {
            self.record_current("file_rename", json!({"from": from, "to": to}));
        }
        matched
    }

    // -- Network, fault, lifecycle, disk, clock, quiescence --

    pub fn net_partition(&self) -> bool {
        if let Some(SnapshotEvent::NetPartition {
            blocked_pairs,
            asymmetric,
        }) = &self.snapshot.current_event
        {
            self.record_current(
                "net.partition",
                json!({"blocked_pairs": blocked_pairs, "asymmetric": asymmetric}),
            );
            true
        } else {
            false
        }
    }

    pub fn net_heal(&self) -> bool {
        let matched = matches!(&self.snapshot.current_event, Some(SnapshotEvent::NetHeal));
        if matched {
            self.record_current("net.heal", json!(true));
        }
        matched
    }

    pub fn net_drop(&self, src: Option<&str>, dst: Option<&str>) -> bool {
        if let Some(SnapshotEvent::NetDrop {
            src: gs,
            dst: gd,
            reason,
        }) = &self.snapshot.current_event
            && src.is_none_or(|s| s == gs)
            && dst.is_none_or(|d| d == gd)
        {
            self.record_current(
                "net.drop",
                json!({"src": gs, "dst": gd, "reason": format!("{reason:?}")}),
            );
            true
        } else {
            false
        }
    }

    pub fn partitioned(&self) -> bool {
        self.push_fact(LtlFact {
            node: "network".into(),
            step: None,
            ns: self.snapshot.now_ns,
            key: "net.partitioned".into(),
            value: json!(self.snapshot.partitioned),
        });
        self.snapshot.partitioned
    }

    pub fn quiescent(&self) -> bool {
        self.push_fact(LtlFact {
            node: "cluster".into(),
            step: None,
            ns: self.snapshot.now_ns,
            key: "cluster.quiescent".into(),
            value: json!(self.snapshot.quiescent),
        });
        self.snapshot.quiescent
    }

    pub fn node_crashed(&self, node: Option<&str>) -> bool {
        if let Some(SnapshotEvent::NodeCrash { node: got }) = &self.snapshot.current_event
            && node.is_none_or(|want| want == got)
        {
            self.record_current("node.crash", json!(got));
            true
        } else {
            false
        }
    }

    pub fn node_restarted(&self, node: Option<&str>) -> bool {
        if let Some(SnapshotEvent::NodeRestart { node: got }) = &self.snapshot.current_event
            && node.is_none_or(|want| want == got)
        {
            self.record_current("node.restart", json!(got));
            true
        } else {
            false
        }
    }

    pub fn node_replaced(&self, node: Option<&str>) -> bool {
        if let Some(SnapshotEvent::NodeReplace {
            node: got,
            incarnation,
        }) = &self.snapshot.current_event
            && node.is_none_or(|want| want == got)
        {
            self.record_current(
                "node.replace",
                json!({ "node": got, "incarnation": incarnation }),
            );
            true
        } else {
            false
        }
    }

    pub fn node_down(&self, node: &str) -> bool {
        let down = self
            .snapshot
            .symbols
            .get(node)
            .is_some_and(|sym| self.snapshot.down_nodes.contains(&sym));
        self.push_fact(LtlFact {
            node: node.to_string(),
            step: None,
            ns: self.snapshot.now_ns,
            key: "node.down".into(),
            value: json!(down),
        });
        down
    }

    pub fn node_paused(&self, node: &str) -> bool {
        let paused = self
            .snapshot
            .symbols
            .get(node)
            .is_some_and(|sym| self.snapshot.paused_nodes.contains(&sym));
        self.push_fact(LtlFact {
            node: node.to_string(),
            step: None,
            ns: self.snapshot.now_ns,
            key: "node.paused".into(),
            value: json!(paused),
        });
        paused
    }

    pub fn disk_power_loss(&self, node: Option<&str>) -> bool {
        if let Some(SnapshotEvent::DiskPowerLoss { node: got }) = &self.snapshot.current_event
            && node.is_none_or(|want| want == got)
        {
            self.record_current("disk.power_loss", json!(got));
            true
        } else {
            false
        }
    }

    pub fn disk_stall(&self, node: Option<&str>) -> bool {
        if let Some(SnapshotEvent::DiskStall { node: got }) = &self.snapshot.current_event
            && node.is_none_or(|want| want == got)
        {
            self.record_current("disk.stall", json!(got));
            true
        } else {
            false
        }
    }

    pub fn disk_unstall(&self, node: Option<&str>) -> bool {
        if let Some(SnapshotEvent::DiskUnstall { node: got }) = &self.snapshot.current_event
            && node.is_none_or(|want| want == got)
        {
            self.record_current("disk.unstall", json!(got));
            true
        } else {
            false
        }
    }

    pub fn disk_error(&self, node: Option<&str>) -> bool {
        if let Some(SnapshotEvent::DiskError {
            node: got,
            io_error_ppm,
        }) = &self.snapshot.current_event
            && node.is_none_or(|want| want == got)
        {
            self.record_current(
                "disk.error",
                json!({"node": got, "ppm": io_error_ppm}),
            );
            true
        } else {
            false
        }
    }

    pub fn disk_stalled(&self, node: &str) -> bool {
        let stalled = self
            .snapshot
            .symbols
            .get(node)
            .is_some_and(|sym| self.snapshot.stalled_disks.contains(&sym));
        self.push_fact(LtlFact {
            node: node.to_string(),
            step: None,
            ns: self.snapshot.now_ns,
            key: "disk.stalled".into(),
            value: json!(stalled),
        });
        stalled
    }

    pub fn clock_step(&self, node: Option<&str>) -> bool {
        if let Some(SnapshotEvent::ClockStep {
            node: got,
            delta_ns,
        }) = &self.snapshot.current_event
            && node.is_none_or(|want| want == got)
        {
            self.record_current(
                "clock.step",
                json!({"node": got, "delta_ns": delta_ns}),
            );
            true
        } else {
            false
        }
    }
}

/// Decode one guest [`Event`] into zero or more LTL-relevant [`SnapshotEvent`]s
/// (skipping noisy low-level syscalls like `Close`/`ReadOpen`/`Fork`).
pub fn decode_guest_event(ev: &Event, include_full: bool) -> Vec<SnapshotEvent> {
    let mut out = Vec::new();
    match &ev.kind {
        EventKind::Mark { text } => {
            if let Some((name, payload)) = extract_signal(text) {
                out.push(SnapshotEvent::Signal { name, payload });
            }
            if let Some(mark) = SdkMark::parse(text) {
                match mark {
                    SdkMark::Always { id, held, message } => {
                        out.push(SnapshotEvent::Assert { id, held, message });
                    }
                    SdkMark::Sometimes { id, hit } => {
                        out.push(SnapshotEvent::Assert {
                            id,
                            held: hit,
                            message: String::new(),
                        });
                    }
                    SdkMark::Unreachable { id, message } => {
                        out.push(SnapshotEvent::Assert {
                            id,
                            held: false,
                            message,
                        });
                    }
                    SdkMark::TestBegin { .. } | SdkMark::TestEnd { .. } => {}
                }
            }
            extract_structured_observations(text, &mut out);
            out.push(SnapshotEvent::Mark { text: text.clone() });
        }
        EventKind::Output { bytes, .. } if include_full => {
            let text = String::from_utf8_lossy(bytes);
            for line in text.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    out.push(SnapshotEvent::Output {
                        text: trimmed.to_string(),
                    });
                }
            }
        }
        EventKind::Console { text } if include_full => {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                out.push(SnapshotEvent::Console {
                    text: trimmed.to_string(),
                });
            }
        }
        EventKind::Exec { filename, .. } if include_full => {
            out.push(SnapshotEvent::Exec {
                path: filename.clone(),
            });
        }
        EventKind::Exit { status, .. } if include_full => {
            if let ExitStatus::Signal { signo, .. } = ExitStatus::from_raw(*status)
                && CRASH_SIGNALS.contains(&signo)
            {
                out.push(SnapshotEvent::ProcCrash { pid: ev.pid, signo });
            }
        }
        EventKind::Open { path, flags } if include_full => {
            if (*flags & O_ACCMODE) != O_RDONLY {
                out.push(SnapshotEvent::FileWrite { path: path.clone() });
            }
        }
        EventKind::Unlink { path } if include_full => {
            out.push(SnapshotEvent::FileUnlink { path: path.clone() });
        }
        EventKind::Rename { from, to } if include_full => {
            out.push(SnapshotEvent::FileRename {
                from: from.clone(),
                to: to.clone(),
            });
        }
        _ => {}
    }
    out
}

/// Decode one cluster [`NetEvent`] into an LTL-relevant [`SnapshotEvent`]
/// (skipping high-volume `Tx`/`Deliver` packet frames).
pub fn decode_net_event(event: &NetEvent, node_names: &[String]) -> Option<(u64, SnapshotEvent)> {
    let resolve = |idx: usize| -> String {
        node_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("node{idx}"))
    };
    match event {
        NetEvent::Partition {
            ns,
            blocked_pairs,
            asymmetric,
        } => Some((
            *ns,
            SnapshotEvent::NetPartition {
                blocked_pairs: *blocked_pairs,
                asymmetric: *asymmetric,
            },
        )),
        NetEvent::Heal { ns } => Some((*ns, SnapshotEvent::NetHeal)),
        NetEvent::Drop {
            ns,
            src,
            dst,
            reason,
            ..
        } => Some((
            *ns,
            SnapshotEvent::NetDrop {
                src: resolve(*src),
                dst: resolve(*dst),
                reason: *reason,
            },
        )),
        NetEvent::NodeCrash { ns, node } => Some((
            *ns,
            SnapshotEvent::NodeCrash {
                node: resolve(*node),
            },
        )),
        NetEvent::NodeRestart { ns, node, .. } => Some((
            *ns,
            SnapshotEvent::NodeRestart {
                node: resolve(*node),
            },
        )),
        NetEvent::NodePause { ns, node } => Some((
            *ns,
            SnapshotEvent::NodePause {
                node: resolve(*node),
            },
        )),
        NetEvent::NodeResume { ns, node } => Some((
            *ns,
            SnapshotEvent::NodeResume {
                node: resolve(*node),
            },
        )),
        NetEvent::DiskPowerLoss { ns, node, .. } => Some((
            *ns,
            SnapshotEvent::DiskPowerLoss {
                node: resolve(*node),
            },
        )),
        NetEvent::DiskStall { ns, node, .. } => Some((
            *ns,
            SnapshotEvent::DiskStall {
                node: resolve(*node),
            },
        )),
        NetEvent::DiskUnstall { ns, node } => Some((
            *ns,
            SnapshotEvent::DiskUnstall {
                node: resolve(*node),
            },
        )),
        NetEvent::DiskError {
            ns,
            node,
            io_error_ppm,
            ..
        } => Some((
            *ns,
            SnapshotEvent::DiskError {
                node: resolve(*node),
                io_error_ppm: *io_error_ppm,
            },
        )),
        NetEvent::ClockStep { ns, node, delta_ns } => Some((
            *ns,
            SnapshotEvent::ClockStep {
                node: resolve(*node),
                delta_ns: *delta_ns,
            },
        )),
        NetEvent::ClockDrift {
            ns,
            node,
            drift_ppm,
        } => Some((
            *ns,
            SnapshotEvent::ClockDrift {
                node: resolve(*node),
                drift_ppm: *drift_ppm,
            },
        )),
        NetEvent::NodeReplace {
            ns,
            node,
            incarnation,
            ..
        } => Some((
            *ns,
            SnapshotEvent::NodeReplace {
                node: resolve(*node),
                incarnation: *incarnation,
            },
        )),
        _ => None,
    }
}

fn extract_signal(text: &str) -> Option<(String, String)> {
    let trimmed = text.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(map) = val.as_object()
    {
        if let Some(sig) = map.get("falsim_signal").and_then(Value::as_str) {
            return Some((sig.to_string(), String::new()));
        }
        if map.contains_key("falsim_obs") || map.contains_key("falsim_ebpf") {
            return None;
        }
    }
    parse_antithesis_signal(text)
}

/// Extract structured guest observations (`{"falsim_obs": {"k": v, ...}}` or
/// `{"falsim_obs": {"key": "k", "value": v}}`) and eBPF counter marks
/// (`{"falsim_ebpf": {"k": 123}}` / `falsim-ebpf 1 counter <k> <v>`).
fn extract_structured_observations(text: &str, out: &mut Vec<SnapshotEvent>) {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("falsim-ebpf ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 4
            && parts[1] == "counter"
            && let Ok(val) = parts[3].parse::<i64>()
        {
            out.push(SnapshotEvent::EbpfUpdate {
                key: parts[2].to_string(),
                value: val,
            });
        }
        return;
    }
    if !trimmed.starts_with('{') {
        return;
    }
    let Ok(root) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    let Some(obj) = root.as_object() else {
        return;
    };
    if let Some(obs_val) = obj.get("falsim_obs").and_then(Value::as_object) {
        if let (Some(k), Some(v)) = (
            obs_val.get("key").and_then(Value::as_str),
            obs_val.get("value"),
        ) && obs_val.len() == 2
        {
            out.push(SnapshotEvent::ObsUpdate {
                key: k.to_string(),
                value: v.clone(),
            });
        } else {
            for (k, v) in obs_val {
                out.push(SnapshotEvent::ObsUpdate {
                    key: k.clone(),
                    value: v.clone(),
                });
            }
        }
    }
    if let Some(ebpf_val) = obj.get("falsim_ebpf").and_then(Value::as_object) {
        for (k, v) in ebpf_val {
            if let Some(n) = v.as_i64() {
                out.push(SnapshotEvent::EbpfUpdate {
                    key: k.clone(),
                    value: n,
                });
            }
        }
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}
