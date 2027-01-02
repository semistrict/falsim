//! Coverage-guided warm cluster exploration over a pool of worker processes.
//!
//! Each worker runs in its own OS process (`falsim _explore-worker`),
//! away from the others' Linux `mmap_lock` and KVM MMU notifier traffic. It
//! boots the cluster once up to `root_until_ns`, takes one in-RAM
//! [`Cluster::checkpoint`] there, and then runs lineages: rewind to the root,
//! and for each [`LineageStep`] run to its virtual time and branch there in
//! place ([`Cluster::branch_in_place`]). A lineage is the whole of a run's
//! reproduction. A guest may park a request for several explicit alternatives.
//! Its worker retains the live checkpoint until it runs the last sibling.
//!
//! As a lineage runs, the worker reads the nodes' coverage regions straight
//! from guest memory at every sample, so the host learns which (node, point,
//! bucket) features the run set and when each first appeared, at no cost to
//! the guest. The pool keeps a virgin map of the features all its workers'
//! runs have set, and a corpus of the runs that set new ones:
//!
//! - **Flat**: every run is a branch of the root with a new seed and
//!   schedule, a seed sweep.
//! - **Guided**: after a first wave like flat's, every run forks a corpus
//!   entry at a virtual time along it, chosen near where the entry found its
//!   new features or anywhere after its own fork, with a new seed and
//!   schedule and sometimes BUGGIFY, nemesis or one BUGGIFY site flipped.
//!   Entries holding features few runs reach, and entries picked less, are
//!   picked more. Explicit guest alternatives also enter the corpus.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use falsim_trace::cluster::{ClusterSpecFile, ClusterVerdict};
use falsim_trace::verdict::Verdict;
use falsim_vmm::cluster::{
    BranchConfig, Cluster, ClusterCheckpointId, ClusterConfig, ClusterNodeConfig, ClusterOutcome,
    ClusterStop, NodeRole, StopWhen,
};
use falsim_vmm::coverage::{
    Coverage, KIND_BUGGIFY, KIND_MAX, KIND_PROBE, RegionStats, STATE_ACTIVE, STATE_SLOTS,
};
use falsim_vmm::disk::DiskFaultConfig;
use falsim_vmm::net::{ClogMode, FaultKind, LinkOverride, NemesisConfig, NetSwitchConfig};
use falsim_vmm::{ClockSource, CpuModel, DirtyLog};
use serde::{Deserialize, Serialize};

use crate::cluster::{
    ClusterRun, ClusterRunOptions, GuidanceBranchObs, InMemoryJudgeObserver, LifecycleResetKind,
    PreparedClusterTemplate, PropertyBranchObs, TracedLogLine, TracedNetEvent,
    append_cluster_stop_failure, format_reason, judge_cluster_node_with_assertions,
};
pub use crate::coverage::EdgeBuckets;
use crate::coverage::{
    Feature, FxHashMap, Point, Virgin, has_afl_delta, has_new_presence, scan_afl_delta,
    scan_presence_delta,
};
use crate::home::{Guest, Home};
use crate::run::Keyframes;
use crate::session_db::{SessionDb, cluster_chunks_dir, cluster_db_path};

mod alternatives;
pub mod audit;
pub use alternatives::{AlternativeReport, AlternativeResult, Choice};
use alternatives::{Mode as ChoiceMode, Plan as ChoicePlan};
mod operations;
use falsim_trace::cluster::RUST_OPERATIONS_BARRIER;
pub use operations::Operation;
pub(crate) use operations::matches_warm_signal;

const FRAME_MAGIC: [u8; 4] = *b"FA11";
const WORKER_ACTIVE_ENV: &str = "FALSIM_EXPLORE_WORKER_ACTIVE";

/// An immediate cluster fault applied at a [`LineageStep`]'s branch moment.
/// Externally tagged so it round-trips cleanly through both bincode (worker
/// IPC) and JSON (`ExploreReport`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchFault {
    Partition { groups: Vec<Vec<usize>> },
    AsymmetricPartition { blocked: Vec<(usize, usize)> },
    Heal,
    Pause { node: usize },
    Resume { node: usize },
    ClogLink { from: usize, to: usize, until_ns: u64 },
    ClogNode { node: usize, until_ns: u64 },
    UnclogAll,
    Crash { node: usize },
    Restart { node: usize },
    ReplaceNode { node: usize },
    StepClock { node: usize, delta_ns: u64 },
    SetClockDrift { node: usize, drift_ppm: i32 },
    SetEdgePause { ppm: u32, adaptive: bool },
    SetProbePoints { hashes: Vec<u64> },
    StallDisk { node: usize, until_ns: u64 },
    UnstallDisk { node: usize },
    SetDiskError {
        node: usize,
        io_error_ppm: u32,
        until_ns: u64,
    },
}

impl BranchFault {
    pub fn to_fault_kind(&self) -> FaultKind {
        match self {
            BranchFault::Partition { groups } => FaultKind::Partition {
                groups: groups.clone(),
            },
            BranchFault::AsymmetricPartition { blocked } => FaultKind::AsymmetricPartition {
                blocked: blocked.clone(),
            },
            BranchFault::Heal => FaultKind::Heal,
            BranchFault::Pause { node } => FaultKind::Pause { node: *node },
            BranchFault::Resume { node } => FaultKind::Resume { node: *node },
            BranchFault::ClogLink { from, to, until_ns } => FaultKind::ClogLink {
                from: *from,
                to: *to,
                until_ns: *until_ns,
            },
            BranchFault::ClogNode { node, until_ns } => FaultKind::ClogNode {
                node: *node,
                until_ns: *until_ns,
                mode: ClogMode::All,
            },
            BranchFault::UnclogAll => FaultKind::UnclogAll,
            BranchFault::Crash { node } => FaultKind::Crash { node: *node },
            BranchFault::Restart { node } => FaultKind::Restart { node: *node },
            BranchFault::ReplaceNode { node } => FaultKind::ReplaceNode { node: *node },
            BranchFault::StepClock { node, delta_ns } => FaultKind::StepClock {
                node: *node,
                delta_ns: *delta_ns,
            },
            BranchFault::SetClockDrift { node, drift_ppm } => FaultKind::SetClockDrift {
                node: *node,
                drift_ppm: *drift_ppm,
            },
            BranchFault::SetEdgePause { ppm, adaptive } => FaultKind::SetEdgePause {
                ppm: *ppm,
                adaptive: *adaptive,
            },
            BranchFault::SetProbePoints { hashes } => FaultKind::SetProbePoints {
                hashes: hashes.clone(),
            },
            BranchFault::StallDisk { node, until_ns } => FaultKind::StallDisk {
                node: *node,
                until_ns: *until_ns,
            },
            BranchFault::UnstallDisk { node } => FaultKind::UnstallDisk { node: *node },
            BranchFault::SetDiskError {
                node,
                io_error_ppm,
                until_ns,
            } => FaultKind::SetDiskError {
                node: *node,
                io_error_ppm: *io_error_ppm,
                until_ns: *until_ns,
            },
        }
    }

    pub fn from_fault_kind(kind: &FaultKind) -> Option<Self> {
        match kind {
            FaultKind::Partition { groups } => Some(BranchFault::Partition {
                groups: groups.clone(),
            }),
            FaultKind::AsymmetricPartition { blocked } => Some(BranchFault::AsymmetricPartition {
                blocked: blocked.clone(),
            }),
            FaultKind::Heal => Some(BranchFault::Heal),
            FaultKind::Pause { node } => Some(BranchFault::Pause { node: *node }),
            FaultKind::Resume { node } => Some(BranchFault::Resume { node: *node }),
            FaultKind::ClogLink { from, to, until_ns } => Some(BranchFault::ClogLink {
                from: *from,
                to: *to,
                until_ns: *until_ns,
            }),
            FaultKind::ClogNode {
                node,
                until_ns,
                mode: ClogMode::All,
            } => Some(BranchFault::ClogNode {
                node: *node,
                until_ns: *until_ns,
            }),
            FaultKind::UnclogAll => Some(BranchFault::UnclogAll),
            FaultKind::Crash { node } => Some(BranchFault::Crash { node: *node }),
            FaultKind::Restart { node } => Some(BranchFault::Restart { node: *node }),
            FaultKind::ReplaceNode { node } => Some(BranchFault::ReplaceNode { node: *node }),
            FaultKind::StepClock { node, delta_ns } => Some(BranchFault::StepClock {
                node: *node,
                delta_ns: *delta_ns,
            }),
            FaultKind::SetClockDrift { node, drift_ppm } => Some(BranchFault::SetClockDrift {
                node: *node,
                drift_ppm: *drift_ppm,
            }),
            FaultKind::SetEdgePause { ppm, adaptive } => Some(BranchFault::SetEdgePause {
                ppm: *ppm,
                adaptive: *adaptive,
            }),
            FaultKind::SetProbePoints { hashes } => Some(BranchFault::SetProbePoints {
                hashes: hashes.clone(),
            }),
            FaultKind::StallDisk { node, until_ns } => Some(BranchFault::StallDisk {
                node: *node,
                until_ns: *until_ns,
            }),
            FaultKind::UnstallDisk { node } => Some(BranchFault::UnstallDisk { node: *node }),
            FaultKind::SetDiskError {
                node,
                io_error_ppm,
                until_ns,
            } => Some(BranchFault::SetDiskError {
                node: *node,
                io_error_ppm: *io_error_ppm,
                until_ns: *until_ns,
            }),
            _ => None,
        }
    }
}

/// One step of a run's lineage: from cluster virtual time `from_ns` on, the
/// cluster runs under this seed and schedule, with BUGGIFY and the nemesis
/// on or off, these BUGGIFY sites forced, and these immediate or delayed faults
/// applied. The first step is at the root.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LineageStep {
    /// Disposable child programs and observations, in parent request order.
    #[serde(default)]
    pub audits: Vec<audit::Audit>,
    /// Ordered guest replies, carried on the root even when a later step moves.
    #[serde(default)]
    pub alternatives: Vec<Choice>,
    /// Exact guest input on the first step. Some([]) still releases the driver.
    #[serde(default)]
    pub operations: Option<Vec<Operation>>,
    pub from_ns: u64,
    pub seed: u64,
    pub schedule: u64,
    #[serde(default)]
    pub buggify: bool,
    #[serde(default)]
    pub nemesis: bool,
    /// BUGGIFY sites, by name hash, forced on or off. (Every field is
    /// always written: the worker IPC is bincode, which a skipped field
    /// would misalign.)
    #[serde(default)]
    pub force_buggify: Vec<(u64, bool)>,
    /// Structured fault actions applied immediately at `from_ns`.
    #[serde(default)]
    pub faults: Vec<BranchFault>,
    /// Follow-up fault actions scheduled relative to `from_ns` as `(delay_ns, fault)`.
    #[serde(default)]
    pub delayed_faults: Vec<(u64, BranchFault)>,
}

/// How one run ended.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BranchOutcome {
    /// Guest response interventions in arming order.
    #[serde(default)]
    pub interventions: Vec<crate::intervention::Intervention>,
    /// The last step's seed and schedule.
    pub seed: u64,
    pub schedule: u64,
    pub passed: bool,
    pub stop: ClusterStop,
    pub cluster_ns: u64,
    pub cluster_step: u64,
    pub wall_ms: u64,
    pub rewind_us: u64,
    pub pages_rewritten: usize,
    pub failure_reasons: Vec<String>,
    /// Steps after the first: 0 for a branch of the root.
    pub depth: usize,
    /// The run's whole reproduction, from the root checkpoint.
    pub lineage: Vec<LineageStep>,
    /// (node, point, bucket) features the run set.
    #[serde(default)]
    pub features: usize,
    /// Of those, the ones no earlier run had set.
    #[serde(default)]
    pub new_features: usize,
    /// The corpus entry the run became, if it reached something new.
    #[serde(default)]
    pub corpus_entry: Option<usize>,
    /// Milliseconds into the exploration the run ended.
    #[serde(default)]
    pub at_ms: u64,
    /// True when the run was cut short by the search's global `time_budget`
    /// after already observing an independent guest failure (e.g. a failed
    /// assertion), so reproduction/minimization matches the guest failures
    /// without requiring the artificial budget timeout stop. Every field is
    /// always serialized because worker IPC uses positional bincode framing.
    #[serde(default)]
    pub budget_cutoff: bool,
    /// Why the run could not be run to its end, if Falsim itself failed
    /// (the guest neither passed nor failed); its lineage reproduces it.
    #[serde(default)]
    pub error: Option<String>,
    /// Per-branch peak values of continuous progress probes (`probe_max`),
    /// keyed by probe name (or `#hash` when nameless). Always serialized
    /// because worker IPC uses positional bincode framing.
    #[serde(default)]
    pub max_probes: BTreeMap<String, u64>,
}

impl BranchOutcome {
    /// A run Falsim failed to make, `error` saying why.
    fn errored(mut lineage: Vec<LineageStep>, error: String) -> BranchOutcome {
        if let Some(root) = lineage.first_mut() {
            root.audits.clear();
        }
        let last = lineage.last();
        BranchOutcome {
            interventions: Vec::new(),
            seed: last.map_or(0, |s| s.seed),
            schedule: last.map_or(0, |s| s.schedule),
            passed: false,
            stop: ClusterStop::Stalled,
            cluster_ns: 0,
            cluster_step: 0,
            wall_ms: 0,
            rewind_us: 0,
            pages_rewritten: 0,
            failure_reasons: vec![format!("falsim: {error}")],
            depth: lineage.len().saturating_sub(1),
            lineage,
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 0,
            budget_cutoff: false,
            error: Some(error),
            max_probes: BTreeMap::new(),
        }
    }

    /// Whether the guest failed the run, as opposed to passing it or Falsim
    /// failing to make it.
    pub fn failed(&self) -> bool {
        !self.passed && self.error.is_none()
    }
}

/// A BUGGIFY site live in some node's coverage region over the half-open
/// cluster-time interval `[first_ns, until_ns)`. Sites still live at run end
/// have `until_ns == u64::MAX`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DrawnSite {
    hash: u64,
    active: bool,
    first_ns: u64,
    until_ns: u64,
}

/// Node-scoped probe identifier `(node, probe_hash)`.
type NodeProbe = (u16, u64);
/// Observed concurrent cross-node probe pair:
/// `(lo_node, lo_hash, hi_node, hi_hash, first_ns, focus_node)`.
type CrossNodePairObs = (u16, u64, u16, u64, u64, u16);

/// Encodes a `u32` as unsigned LEB128 varint into `out`.
#[inline]
fn push_varint_u32(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Decodes an unsigned LEB128 `u32` from `bytes` starting at `*pos`, failing
/// closed on truncated or overflowing encodings.
#[inline]
fn read_varint_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut val = 0u32;
    let mut shift = 0u32;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        if shift == 28 && b > 0x0f {
            return None;
        }
        val |= u32::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    None
}

/// Strictly ascending SanCov edge indices first seen at cluster timestamp
/// `at_ns`, delta-varint encoded for compact worker-to-coordinator IPC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RunPresenceBatch {
    at_ns: u64,
    /// Number of edge indices encoded in `delta_indices`.
    count: u32,
    /// Unsigned LEB128 stream: first value is `idx_0`, subsequent values are
    /// `idx_k - idx_{k - 1}` (`>= 1`).
    delta_indices: Vec<u8>,
}

/// Compact AFL-bucketed SanCov edge stream for one `(node, module)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RunAflEdges {
    /// Distinct cluster timestamps referenced by index in `records`.
    timestamps: Vec<u64>,
    /// Number of edges encoded in `records`.
    count: u32,
    /// Per edge (sorted by ascending `idx`):
    /// `delta_idx: varint`, `bucket: u8`, `ft_ts_idx: varint`, `pt_first_ts_idx: varint`.
    records: Vec<u8>,
}

/// Compact per-`(node, module)` SanCov edge coverage sent from worker to
/// coordinator without repeating `(node, module)` or `Feature`/`Point` tags.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RunModuleEdges {
    node: u16,
    module: u64,
    /// Maximum edge index present in this batch for upfront table sizing.
    max_index: u32,
    /// Presence-mode batches (`bucket == 1`).
    presence: Vec<RunPresenceBatch>,
    /// AFL-mode encoded edges (`bucket` in `1, 2, 4, ..., 128`).
    afl: Option<RunAflEdges>,
}

impl RunModuleEdges {
    fn total_edges(&self) -> usize {
        let pres: usize = self.presence.iter().map(|b| b.count as usize).sum();
        let afl = self.afl.as_ref().map_or(0, |a| a.count as usize);
        pres + afl
    }

    fn is_empty(&self) -> bool {
        self.total_edges() == 0
    }

    /// Validates the entire encoded stream before any table allocation or
    /// `Virgin` / run-counter mutation: bounds `max_index` against the
    /// configured SanCov counter arena (`COUNTERS_LEN`), verifies every
    /// decoded index is `<= max_index` and strictly increasing within each
    /// stream, checks exact counts and full byte consumption, and enforces
    /// one-hot AFL bucket masks and valid timestamp references.
    fn validate(&self) -> Result<()> {
        let max_allowed = falsim_vmm::coverage::COUNTERS_LEN;
        let has_pres = !self.presence.is_empty();
        let has_afl = self.afl.is_some();
        if has_pres && has_afl {
            bail!(
                "module ({}, {:#x}) mixes presence and AFL edge encodings",
                self.node,
                self.module
            );
        }
        if self.is_empty() {
            if self.max_index != 0 {
                bail!(
                    "empty module ({}, {:#x}) declares non-zero max_index {}",
                    self.node,
                    self.module,
                    self.max_index
                );
            }
            for batch in &self.presence {
                if !batch.delta_indices.is_empty() {
                    bail!(
                        "empty presence batch for module ({}, {:#x}) has trailing bytes",
                        self.node,
                        self.module
                    );
                }
            }
            if let Some(afl) = &self.afl
                && !afl.records.is_empty()
            {
                bail!(
                    "empty AFL edge stream for module ({}, {:#x}) has trailing bytes",
                    self.node,
                    self.module
                );
            }
            return Ok(());
        }
        if (self.max_index as usize) >= max_allowed {
            bail!(
                "module ({}, {:#x}) max_index {} exceeds SanCov arena ({max_allowed})",
                self.node,
                self.module,
                self.max_index
            );
        }
        let mut observed_max = 0u32;
        let mut multi_batch_seen: Vec<u64> = if self.presence.len() > 1 {
            vec![0u64; ((self.max_index as usize) >> 6) + 1]
        } else {
            Vec::new()
        };
        for batch in &self.presence {
            let mut pos = 0usize;
            let mut cur = 0u32;
            for i in 0..batch.count {
                let delta = read_varint_u32(&batch.delta_indices, &mut pos).ok_or_else(|| {
                    anyhow!(
                        "truncated or overflowing presence varint in module ({}, {:#x})",
                        self.node,
                        self.module
                    )
                })?;
                if i == 0 {
                    cur = delta;
                } else {
                    if delta == 0 {
                        bail!(
                            "zero presence index delta in module ({}, {:#x})",
                            self.node,
                            self.module
                        );
                    }
                    cur = cur.checked_add(delta).ok_or_else(|| {
                        anyhow!(
                            "presence index overflow in module ({}, {:#x})",
                            self.node,
                            self.module
                        )
                    })?;
                }
                if cur > self.max_index {
                    bail!(
                        "presence edge index {cur} exceeds declared max_index {} in module ({}, {:#x})",
                        self.max_index,
                        self.node,
                        self.module
                    );
                }
                if !multi_batch_seen.is_empty() {
                    let word = (cur as usize) >> 6;
                    let mask = 1u64 << (cur & 63);
                    if multi_batch_seen[word] & mask != 0 {
                        bail!(
                            "duplicate presence edge index {cur} across batches in module ({}, {:#x})",
                            self.node,
                            self.module
                        );
                    }
                    multi_batch_seen[word] |= mask;
                }
                observed_max = observed_max.max(cur);
            }
            if pos != batch.delta_indices.len() {
                bail!(
                    "presence batch for module ({}, {:#x}) has {} trailing bytes",
                    self.node,
                    self.module,
                    batch.delta_indices.len() - pos
                );
            }
        }
        if let Some(afl) = &self.afl {
            let mut pos = 0usize;
            let mut cur = 0u32;
            for i in 0..afl.count {
                let delta = read_varint_u32(&afl.records, &mut pos).ok_or_else(|| {
                    anyhow!(
                        "truncated or overflowing AFL index varint in module ({}, {:#x})",
                        self.node,
                        self.module
                    )
                })?;
                if pos >= afl.records.len() {
                    bail!(
                        "truncated AFL bucket byte in module ({}, {:#x})",
                        self.node,
                        self.module
                    );
                }
                let bucket = afl.records[pos];
                pos += 1;
                if bucket.count_ones() != 1 {
                    bail!(
                        "invalid AFL bucket mask {bucket:#x} in module ({}, {:#x})",
                        self.node,
                        self.module
                    );
                }
                let ft_idx = read_varint_u32(&afl.records, &mut pos).ok_or_else(|| {
                    anyhow!(
                        "truncated AFL timestamp index in module ({}, {:#x})",
                        self.node,
                        self.module
                    )
                })?;
                let pt_idx = read_varint_u32(&afl.records, &mut pos).ok_or_else(|| {
                    anyhow!(
                        "truncated AFL first-hit timestamp index in module ({}, {:#x})",
                        self.node,
                        self.module
                    )
                })?;
                if (ft_idx as usize) >= afl.timestamps.len()
                    || (pt_idx as usize) >= afl.timestamps.len()
                {
                    bail!(
                        "AFL timestamp index out of bounds in module ({}, {:#x})",
                        self.node,
                        self.module
                    );
                }
                if i == 0 {
                    cur = delta;
                } else {
                    if delta == 0 {
                        bail!(
                            "zero AFL index delta in module ({}, {:#x})",
                            self.node,
                            self.module
                        );
                    }
                    cur = cur.checked_add(delta).ok_or_else(|| {
                        anyhow!(
                            "AFL index overflow in module ({}, {:#x})",
                            self.node,
                            self.module
                        )
                    })?;
                }
                if cur > self.max_index {
                    bail!(
                        "AFL edge index {cur} exceeds declared max_index {} in module ({}, {:#x})",
                        self.max_index,
                        self.node,
                        self.module
                    );
                }
                observed_max = observed_max.max(cur);
            }
            if pos != afl.records.len() {
                bail!(
                    "AFL stream for module ({}, {:#x}) has {} trailing bytes",
                    self.node,
                    self.module,
                    afl.records.len() - pos
                );
            }
        }
        if observed_max != self.max_index {
            bail!(
                "module ({}, {:#x}) declared max_index {} does not match largest decoded index {observed_max}",
                self.node,
                self.module,
                self.max_index
            );
        }
        Ok(())
    }

    fn for_each_presence(&self, mut f: impl FnMut(u32, u64)) {
        for batch in &self.presence {
            let mut pos = 0usize;
            let mut cur = 0u32;
            for i in 0..batch.count {
                let Some(delta) = read_varint_u32(&batch.delta_indices, &mut pos) else {
                    break;
                };
                if i == 0 {
                    cur = delta;
                } else {
                    let Some(next) = cur.checked_add(delta) else {
                        break;
                    };
                    cur = next;
                }
                f(cur, batch.at_ns);
            }
        }
    }

    fn for_each_afl(&self, mut f: impl FnMut(u32, u8, u64, u64)) {
        let Some(afl) = &self.afl else {
            return;
        };
        let mut pos = 0usize;
        let mut cur = 0u32;
        for i in 0..afl.count {
            let Some(delta) = read_varint_u32(&afl.records, &mut pos) else {
                break;
            };
            if pos >= afl.records.len() {
                break;
            }
            let bucket = afl.records[pos];
            pos += 1;
            let Some(ft_idx) = read_varint_u32(&afl.records, &mut pos) else {
                break;
            };
            let Some(pt_idx) = read_varint_u32(&afl.records, &mut pos) else {
                break;
            };
            let Some(&ft) = afl.timestamps.get(ft_idx as usize) else {
                break;
            };
            let Some(&pt_first) = afl.timestamps.get(pt_idx as usize) else {
                break;
            };
            if i == 0 {
                cur = delta;
            } else {
                let Some(next) = cur.checked_add(delta) else {
                    break;
                };
                cur = next;
            }
            f(cur, bucket, ft, pt_first);
        }
    }
}

/// What a worker reports of one run besides how it ended.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RunCoverage {
    /// Non-edge features (probes, syscalls, semantic states) set by the run
    /// with the virtual time each final bucket was reached. Synthetic unit
    /// tests may also place `Point::Edge` items here.
    features: Vec<(Feature, u64)>,
    /// Compact delta-varint SanCov edge coverage grouped by `(node, module)`.
    #[serde(default)]
    module_edges: Vec<RunModuleEdges>,
    /// Earliest virtual time each reached `(node, point)` was first hit
    /// (bucket-0 / earliest crossing for probes; earliest sampled time across
    /// all buckets for edges and syscalls).
    point_first_ns: Vec<((u16, Point), u64)>,
    /// Continuous progress probes recorded: `(node, hash, peak_value, at_ns)`.
    max_values: Vec<(u16, u64, u64, u64)>,
    /// Concurrent cross-node probe pairs observed within [`CONCURRENT_PAIR_WINDOW_NS`]:
    /// canonical `(lo_node, lo_hash, hi_node, hi_hash, first_ns, focus_node)`
    /// ordered by `(lo_node, lo_hash) <= (hi_node, hi_hash)`.
    #[serde(default)]
    cross_node_pairs: Vec<CrossNodePairObs>,
    probe_pairs: Vec<order::Pair>,
    /// Black-box [`NetSwitch`] exchange/topology signatures: `(sig_hash, first_ns, focus_node)`.
    #[serde(default)]
    switch_sigs: Vec<(u64, u64, u16)>,
    /// Site names by hash.
    names: Vec<(u64, String)>,
    buggify_sites: Vec<DrawnSite>,
    /// Guest architecture tags per node (`(node, arch)`) for formatting syscall names.
    #[serde(default)]
    syscall_arches: Vec<(u16, u32)>,
    /// Total L1 + L2 guest syscall insertions dropped when a node's table filled.
    #[serde(default)]
    syscalls_dropped: u64,
    /// Best live Antithesis guidance observations recorded during this branch.
    #[serde(default)]
    guidance: Vec<GuidanceBranchObs>,
    /// Per-property catalog declarations and live evaluations observed in this branch.
    #[serde(default)]
    properties: Vec<(String, PropertyBranchObs)>,
    /// Deterministic `libvoidstar.so` edge pauses injected during this branch.
    #[serde(default)]
    edge_pauses: u64,
    /// Deterministic guest kernel scheduler perturbations applied during this branch.
    #[serde(default)]
    sched_fuzz_events: u64,
    /// True when any node wrote a zero-exit semantic state slot in this branch
    /// so workers keep periodic mid-run sampling active for state transitions.
    #[serde(default)]
    saw_state_slots: bool,
    /// Watched probe / syscall transitions matching `trigger_probes` recorded
    /// at exact cluster virtual timestamps: `(node, probe_hash, bucket, cluster_ns)`.
    #[serde(default)]
    trigger_hits: Vec<(u16, u64, u8, u64)>,
    /// The region stats, summed over nodes.
    stats: RegionStats,
}

impl RunCoverage {
    fn total_features(&self) -> usize {
        self.features.len()
            + self
                .module_edges
                .iter()
                .map(RunModuleEdges::total_edges)
                .sum::<usize>()
    }

    /// Validates every encoded edge stream and any inline `Point::Edge`
    /// features before coordinator ingestion or allocation.
    fn validate(&self) -> Result<()> {
        let max_allowed = falsim_vmm::coverage::COUNTERS_LEN;
        let mut seen_mods: HashSet<(u16, u64)> = HashSet::with_capacity(self.module_edges.len());
        for mod_edges in &self.module_edges {
            if !seen_mods.insert((mod_edges.node, mod_edges.module)) {
                bail!(
                    "duplicate module_edges record for module ({}, {:#x})",
                    mod_edges.node,
                    mod_edges.module
                );
            }
            mod_edges.validate()?;
        }
        for &(f, _) in &self.features {
            if let Point::Edge { module, index } = f.point {
                if (index as usize) >= max_allowed {
                    bail!(
                        "inline edge index {index} exceeds SanCov arena ({max_allowed}) in module ({}, {module:#x})",
                        f.node
                    );
                }
                if f.bucket.count_ones() != 1 {
                    bail!(
                        "invalid inline edge bucket mask {:#x} in module ({}, {module:#x})",
                        f.bucket,
                        f.node
                    );
                }
            }
        }
        Ok(())
    }
}

/// Extracts per-branch peak `probe_max` values keyed by probe name (or `#hex`
/// when nameless) from `coverage.max_values` BEFORE Antithesis guidance scores
/// are appended to `max_values`.
fn extract_branch_max_probes(
    max_values: &[(u16, u64, u64, u64)],
    names: &[(u64, String)],
) -> BTreeMap<String, u64> {
    if max_values.is_empty() {
        return BTreeMap::new();
    }
    let name_map: FxHashMap<u64, &str> = names.iter().map(|(h, n)| (*h, n.as_str())).collect();
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for &(_node, hash, value, _at_ns) in max_values {
        let label = name_map
            .get(&hash)
            .map(|s| (*s).to_string())
            .unwrap_or_else(|| format!("#{hash:016x}"));
        out.entry(label)
            .and_modify(|cur| *cur = (*cur).max(value))
            .or_insert(value);
    }
    out
}

/// Simple `*` wildcard matcher for `trigger_probes` names and `syscall:` patterns.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == text;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if idx == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            let Some(pos) = rest.find(part) else {
                return false;
            };
            rest = &rest[pos + part.len()..];
        }
    }
    true
}

/// Maximum trigger transitions extracted per branch to bound worker IPC.
const MAX_TRIGGER_HITS_PER_RUN: usize = 256;

/// Filters matched probe and syscall trigger transitions to `[window.0, window.1)`,
/// deduplicates by `(node, hash, bucket)` keeping the earliest crossing timestamp,
/// and selects at most `max_hits` deterministically ordered by `(at_ns, node, hash, bucket)`.
fn select_bounded_trigger_hits(
    candidates: impl IntoIterator<Item = (u16, u64, u8, u64)>,
    window: (u64, u64),
    max_hits: usize,
) -> Vec<(u16, u64, u8, u64)> {
    let (min_ns, max_ns) = window;
    let mut dedup: BTreeMap<(u16, u64, u8), u64> = BTreeMap::new();
    for (node, hash, bucket, at_ns) in candidates {
        if at_ns < min_ns || at_ns >= max_ns {
            continue;
        }
        dedup
            .entry((node, hash, bucket))
            .and_modify(|prev| *prev = (*prev).min(at_ns))
            .or_insert(at_ns);
    }
    let mut ordered: Vec<(u16, u64, u8, u64)> = dedup
        .into_iter()
        .map(|((node, hash, bucket), at_ns)| (node, hash, bucket, at_ns))
        .collect();
    ordered.sort_unstable_by_key(|&(node, hash, bucket, at_ns)| (at_ns, node, hash, bucket));
    ordered.truncate(max_hits);
    ordered
}

/// Returns `true` when `node` has a writable virtual data disk attached.
fn node_has_disk(node: &ClusterNodeConfig) -> bool {
    node.config.disk_mib.is_some() || node.config.disk_image.is_some()
}

/// Prepends `at_ns = 0` policy-only `SetDiskFaults` (`arm_after_mount` /
/// `fail_writes_only`) for every disk-backed node onto `cfg.network.faults`
/// whenever `has_warm_prefix` is true and at least one policy flag is enabled.
/// This ensures scripted `SetDiskError` faults firing during the warm prefix
/// respect `--disk-arm-after-mount` / `--disk-fail-writes-only` (and hashes
/// those flags into the warm-root cache key) without altering warm-boot I/O
/// error rates or legacy configs where both flags are `false`.
fn apply_warm_disk_fault_policy(
    cfg: &mut ClusterConfig,
    disk_faults: Option<DiskFaultConfig>,
    has_warm_prefix: bool,
) -> bool {
    let Some(df) = disk_faults else {
        return false;
    };
    if !has_warm_prefix || (!df.arm_after_mount && !df.fail_writes_only) {
        return false;
    }
    let policy = DiskFaultConfig {
        arm_after_mount: df.arm_after_mount,
        fail_writes_only: df.fail_writes_only,
        ..DiskFaultConfig::default()
    };
    let mut prefix: Vec<falsim_vmm::net::ScheduledFault> = cfg
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| node_has_disk(n))
        .map(|(idx, _)| falsim_vmm::net::ScheduledFault {
            at_ns: 0,
            at_step: None,
            kind: FaultKind::SetDiskFaults {
                node: idx,
                faults: policy,
            },
        })
        .collect();
    if prefix.is_empty() {
        return false;
    }
    prefix.extend(std::mem::take(&mut cfg.network.faults));
    cfg.network.faults = prefix;
    true
}

/// Domain separation salt XORed onto [`falsim_vmm::coverage::name_hash`] so
/// Antithesis guidance frontier keys never collide with `probe_max` hashes.
const GUIDANCE_HASH_SALT: u64 = 0x414e_5449_4755_4944;

fn guidance_hash(id: &str) -> u64 {
    let h = falsim_vmm::coverage::name_hash(id.as_bytes()) ^ GUIDANCE_HASH_SALT;
    if h == 0 { 1 } else { h }
}

/// Virtual-time window within which probe crossings on two different nodes
/// count as a concurrent cross-node state pair (50 ms).
const CONCURRENT_PAIR_WINDOW_NS: u64 = 50_000_000;
/// Cap on distinct cross-node pairs extracted per run to bound IPC and memory.
const MAX_CROSS_NODE_PAIRS_PER_RUN: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PairTimelineEvent {
    /// Node restart starting a new boot epoch before probes at the same ns (#1574).
    Restart,
    /// Probe crossing preserving original per-node emission ordinal (#1559).
    Probe { ord: usize, hash: u64 },
    /// Node crash invalidating the node's phase after probes at the same ns (#1560, #1574).
    Crash,
}

/// Merges probe-crossing events and node crash/restart boundaries across nodes
/// and pairs each live node's latest probe with every other live node's probe
/// active within `window_ns`, returning node-scoped canonical unordered
/// `(lo_node, lo_hash, hi_node, hi_hash, first_ns, focus_node)` tuples at zero
/// extra VM exit cost. Preserves per-node emission order on equal timestamps
/// (#1559), orders equal-time crashes after pre-crash probes and restarts
/// before post-restart probes, and merges fresh current-boot `live_coverage`
/// events after restarts so repeated probes in a new boot still pair (#1560, #1574).
fn extract_cross_node_pairs(
    coverage: &[Option<Coverage>],
    live_coverage: &[Option<Coverage>],
    lifecycle_resets: &[(u64, usize, LifecycleResetKind)],
    window_ns: u64,
) -> Vec<CrossNodePairObs> {
    if coverage.len() < 2 {
        return Vec::new();
    }
    let node_count = coverage.len();
    let mut restart_times: Vec<Vec<u64>> = vec![Vec::new(); node_count];
    let mut crash_times: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); node_count];
    let mut same_ts_restart: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); node_count];
    for &(ns, node, kind) in lifecycle_resets {
        if node >= node_count {
            continue;
        }
        match kind {
            LifecycleResetKind::Crash => {
                crash_times[node].insert(ns);
            }
            LifecycleResetKind::Restart => {
                restart_times[node].push(ns);
                if crash_times[node].contains(&ns) {
                    same_ts_restart[node].insert(ns);
                }
            }
        }
    }
    // Use per-timestamp `same_ts_phase` (0 normally; 1 only for the rare case
    // where the SAME node both crashed and restarted at the exact same ns) so
    // equal-time ordering across peers is completely independent of peer reboot
    // counts (#1590).
    let mut timeline: Vec<(u64, u8, usize, PairTimelineEvent)> = Vec::new();
    for &(ns, node, kind) in lifecycle_resets {
        if node >= node_count {
            continue;
        }
        match kind {
            LifecycleResetKind::Crash => {
                timeline.push((ns, 0, node, PairTimelineEvent::Crash));
            }
            LifecycleResetKind::Restart => {
                let phase = u8::from(same_ts_restart[node].contains(&ns));
                timeline.push((ns, phase, node, PairTimelineEvent::Restart));
            }
        }
    }
    let mut probe_count = 0usize;
    for (node, cov) in coverage.iter().enumerate() {
        let last_restart = restart_times[node].last().copied();
        let has_live = live_coverage.get(node).and_then(|o| o.as_ref()).is_some();

        if let Some(cov) = cov {
            for (ord, ev) in cov.events.iter().enumerate() {
                if !cov
                    .sites
                    .get(&ev.hash)
                    .is_none_or(|s| s.kind & KIND_PROBE != 0)
                {
                    continue;
                }
                if let Some(lr) = last_restart
                    && has_live
                    && ev.time_ns >= lr
                {
                    continue;
                }
                probe_count += 1;
                timeline.push((
                    ev.time_ns,
                    0,
                    node,
                    PairTimelineEvent::Probe {
                        ord,
                        hash: ev.hash,
                    },
                ));
            }
        }
        if last_restart.is_some()
            && let Some(live) = live_coverage.get(node).and_then(|o| o.as_ref())
        {
            for (ord, ev) in live.events.iter().enumerate() {
                if !live
                    .sites
                    .get(&ev.hash)
                    .is_none_or(|s| s.kind & KIND_PROBE != 0)
                {
                    continue;
                }
                let phase = u8::from(same_ts_restart[node].contains(&ev.time_ns));
                probe_count += 1;
                timeline.push((
                    ev.time_ns,
                    phase,
                    node,
                    PairTimelineEvent::Probe {
                        ord,
                        hash: ev.hash,
                    },
                ));
            }
        }
    }
    if probe_count < 2 {
        return Vec::new();
    }
    // Sort chronologically; on equal timestamps order Restart(0) < Probe(1) < Crash(2),
    // with `same_ts_phase = 1` only for a node's post-restart events at the exact
    // same ns as its own crash, keeping peer ordering independent of reboot counts (#1590).
    timeline.sort_unstable_by_key(|&(t, phase, node, ev)| match ev {
        PairTimelineEvent::Restart => (t, phase, 0u8, node, 0usize),
        PairTimelineEvent::Probe { ord, .. } => (t, phase, 1u8, node, ord),
        PairTimelineEvent::Crash => (t, phase, 2u8, node, usize::MAX),
    });
    let mut last_on_node: Vec<Option<(u64, u64)>> = vec![None; node_count];
    let mut pairs: BTreeMap<(NodeProbe, NodeProbe), (u64, u16)> = BTreeMap::new();
    for (t, _epoch, node, ev) in timeline {
        let PairTimelineEvent::Probe { hash, .. } = ev else {
            last_on_node[node] = None;
            continue;
        };
        let a = (node as u16, hash);
        for (other, prev) in last_on_node.iter().enumerate() {
            if other == node {
                continue;
            }
            let Some((other_hash, other_t)) = *prev else {
                continue;
            };
            if t.saturating_sub(other_t) <= window_ns {
                let b = (other as u16, other_hash);
                let key = if a <= b { (a, b) } else { (b, a) };
                if let Some((first_ns, _)) = pairs.get_mut(&key) {
                    if t < *first_ns {
                        *first_ns = t;
                    }
                } else if pairs.len() < MAX_CROSS_NODE_PAIRS_PER_RUN {
                    pairs.insert(key, (t, node as u16));
                }
            }
        }
        last_on_node[node] = Some((hash, t));
    }
    pairs
        .into_iter()
        .map(|(((lo_node, lo_hash), (hi_node, hi_hash)), (t, focus))| {
            (lo_node, lo_hash, hi_node, hi_hash, t, focus)
        })
        .collect()
}

/// Post-fork execution streams captured for passing-vs-failing divergence diff.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RunTrace {
    /// Whether this run actually reached the requested fork boundary before
    /// stopping (#1557).
    reached_fork_boundary: bool,
    /// Actual cluster virtual timestamp at which tracing began.
    actual_fork_ns: u64,
    /// Probe crossings at `time_ns >= actual_fork_ns`: `(time_ns, node, label, bucket)`,
    /// stably ordered by `(time_ns, node)` to preserve per-node emission order (#1575).
    probes: Vec<(u64, u16, String, u8)>,
    /// Sanitizer edges executed AFTER `actual_fork_ns` against zeroed post-fork
    /// counters: `(node, module, index)` (#1557, #1573).
    edges: Vec<(u16, u64, u32)>,
    /// Network and fault events observed at `ns >= actual_fork_ns`.
    net_events: Vec<TracedNetEvent>,
    /// Concrete faults fired by stochastic nemesis ticks at `ns >= actual_fork_ns`.
    #[serde(default)]
    nemesis_faults: Vec<(u64, BranchFault)>,
    /// Console/serial lines emitted after `actual_fork_ns`.
    console_lines: Vec<TracedLogLine>,
    /// Whether any node reported dropped probe events or full site tables (#1576).
    probes_truncated: bool,
    /// Whether any node reported lost sanitizer counters or full module tables (#1573).
    edges_truncated: bool,
    /// Whether post-fork network or console event capture hit its cap (#1565).
    net_truncated: bool,
    log_truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RunResult {
    alternatives: alternatives::Observed,
    outcome: BranchOutcome,
    coverage: RunCoverage,
    #[serde(default)]
    trace: Option<RunTrace>,
    /// Number of lineage steps actually applied by the worker before the run
    /// ended (`None` for synthetic unit-test results; `Some(n)` for real
    /// worker executions so unexecuted suffixes are never kept or forked).
    #[serde(default)]
    executed_steps: Option<usize>,
    /// Sealed per-node VirtioFS input roots captured for failing branches so
    /// reproducer export can verify directory mounts even when `record_limit`
    /// is 0 or recording fails.
    #[serde(default)]
    source_inputs: Vec<Option<falsim_store::Hash>>,
}

/// Applies the worker's actually-executed prefix of `requested` onto `outcome`
/// (`outcome.lineage` and `outcome.depth`), returning the kept prefix.
fn apply_executed_lineage(
    outcome: &mut BranchOutcome,
    requested: &[LineageStep],
    executed_steps: Option<usize>,
) -> Vec<LineageStep> {
    let executed = match executed_steps {
        Some(n) if n < requested.len() => requested[..n].to_vec(),
        _ => requested.to_vec(),
    };
    outcome.lineage = executed.clone();
    outcome.depth = executed.len().saturating_sub(1);
    executed
}

#[derive(Serialize, Deserialize)]
enum ExploreReq {
    Init {
        nodes: Vec<ClusterNodeConfig>,
        network_json: String,
        stop_when: StopWhen,
        max_virtual_ns: Option<u64>,
        stop_at_step: Option<u64>,
        slice_ns: u64,
        root_until_ns: u64,
        /// Optional guest control signal (`http://falsim/signal/<name>`) that
        /// marks cluster readiness and triggers the warm-root snapshot instead
        /// of a fixed `--warm-ms` timestamp.
        #[serde(default)]
        warm_until_signal: Option<String>,
        /// How SanCov (`Point::Edge`) hit counts are bucketed inside the worker.
        edge_buckets: EdgeBuckets,
        /// Per-node mask enabling SanCov edge scoring (`empty` = all nodes).
        edge_node_mask: Vec<bool>,
        /// Optional `(entry_dir, expected_cache_key)` for a pre-warmed root
        /// snapshot to restore directly instead of cold-booting
        /// through `[0, root_until_ns]`.
        #[serde(default)]
        warm_root: Option<(PathBuf, String)>,
        /// Optional `(entry_dir, cache_key)` where a cold-booting worker
        /// should atomically stage and publish its warm-root snapshot for
        /// sibling workers and future exploration runs.
        #[serde(default)]
        save_warm_root: Option<(PathBuf, String)>,
        /// Optional host CPU to pin this worker thread to after warm boot or
        /// warm-root restore finishes, so startup compression and
        /// decompression can use all available CPUs while steady-state branch
        /// execution keeps per-worker core locality.
        #[serde(default)]
        pin_cpu: Option<usize>,
    },
    /// Rewinds to the root and runs `steps`, each a branch (JSON) applied at
    /// its virtual time, reading coverage every `sample_ns`.
    Run {
        plan: ChoicePlan,
        steps: Vec<(u64, String)>,
        sample_ns: Option<u64>,
        sancov_seen: bool,
        wall_timeout_ms: Option<u64>,
        /// Optional host `CLOCK_MONOTONIC` nanosecond cutoff for the search's
        /// global `time_budget`, enforced directly inside the worker so IPC or
        /// descheduling latency cannot extend the budget.
        #[serde(default)]
        budget_deadline_mono_ns: Option<u64>,
        /// When set, captures post-fork probe, edge, network, and console
        /// traces starting at this cluster virtual timestamp.
        #[serde(default)]
        capture_trace_from_ns: Option<u64>,
        /// Optional probe/syscall trigger patterns (`"wal_recover"`, `"wal_*"`,
        /// `"syscall:rename"`) whose exact crossing timestamps are returned in
        /// `RunCoverage::trigger_hits`.
        #[serde(default)]
        trigger_probes: Vec<String>,
        /// Optional eligible virtual-time window `[start, end)` for filtering
        /// `trigger_hits` before deterministic bounded truncation.
        #[serde(default)]
        trigger_window: Option<(u64, u64)>,
    },
    Shutdown,
}

#[derive(Serialize, Deserialize)]
enum ExploreResp {
    Ready {
        operation_seeds: Option<String>,
        root_ns: u64,
        root_step: u64,
        boot_ms: u64,
        root_guidance: Vec<GuidanceBranchObs>,
        root_properties: Vec<(String, PropertyBranchObs)>,
        root_edge_pauses: u64,
        root_sched_fuzz_events: u64,
    },
    Run(Box<std::result::Result<RunResult, String>>),
    /// Warm-root cache restoration failed (missing, corrupt, mismatched key/digest,
    /// or incompatible snapshot), distinct from fatal spawn/KVM errors so the
    /// coordinator only invalidates damaged cache entries (#3003).
    WarmRootError(String),
    Error(String),
}

fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> Result<()> {
    let bytes = bincode::serialize(msg).context("serializing explore worker IPC message")?;
    let len = u32::try_from(bytes.len()).context("explore worker IPC message exceeds 4 GiB")?;
    w.write_all(&FRAME_MAGIC)?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&bytes)?;
    w.flush()?;
    Ok(())
}

fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(r: &mut R) -> Result<Option<T>> {
    let mut hdr = [0u8; 8];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("reading explore worker IPC header"),
    }
    if hdr[..4] != FRAME_MAGIC {
        bail!(
            "invalid explore worker IPC magic {:?} (worker binary did not run `falsim _explore-worker`)",
            &hdr[..4]
        );
    }
    let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .context("reading explore worker IPC payload")?;
    let msg = bincode::deserialize(&buf).context("deserializing explore worker IPC message")?;
    Ok(Some(msg))
}

/// Active lifetime of one BUGGIFY site inside one live node boot (`vm_gen`).
#[derive(Clone, Copy, Debug)]
struct LiveBuggifySite {
    vm_gen: u64,
    active: bool,
    first_ns: u64,
    last_confirmed_ns: u64,
}

/// Maximum distinct per-node semantic state values recorded per run so a guest
/// accidentally writing a monotonic counter to `state_tag` cannot OOM a worker.
const MAX_STATE_FEATURES_PER_NODE: usize = 1024;
/// Maximum distinct cross-node semantic state pairs recorded per run.
const MAX_CROSS_NODE_STATE_PAIRS_PER_RUN: usize = 2048;

/// Copy-on-write per-`(node, module)` SanCov edge tracking state.
///
/// Wrapping each module's dense byte table in an `Arc` makes `Sampler::clone()`
/// on fork checkpoint capture and rewind O(num_modules) (zero heap copies of
/// multi-megabyte SanCov arrays) while keeping contiguous 64-byte SIMD scanning
/// in `sample()` and avoiding `HashMap<Feature, u64>` lookups for edges.
#[derive(Clone, Debug, Default)]
struct ModuleEdgeState {
    /// Presence mode: `0x00` = unseen, `0xff` = seen.
    /// AFL mode: 8-bit AFL bucket mask already recorded for this edge index.
    seen: Vec<u8>,
    /// AFL mode: last raw live counter byte seen under `last_vm_gen` so
    /// unchanged 64-byte cachelines skip via XOR.
    last_counter: Vec<u8>,
    /// VM generation for which `last_counter` is valid.
    last_vm_gen: u64,
    /// Presence mode: sparse `(edge_index, first_seen_ns)` (at most 1 per edge).
    presence_hits: Vec<(u32, u64)>,
    /// AFL mode: sparse `(edge_index, bucket_bit, first_seen_ns)` (at most 8 per edge).
    afl_hits: Vec<(u32, u8, u64)>,
}

/// The features a run has set so far, each with when it was first seen, plus
/// per-boot live lifetimes of drawn BUGGIFY sites so forks never target a site
/// that only existed on a dead boot (#1359).
#[derive(Clone, Default)]
struct Sampler {
    /// Non-edge features (probes, syscalls, semantic states, and cross-node
    /// state pairs) with their earliest sampled virtual time.
    first_seen: FxHashMap<Feature, u64>,
    /// Currently live BUGGIFY sites keyed by `(node_idx, hash)`.
    live_buggify: FxHashMap<(usize, u64), LiveBuggifySite>,
    /// Closed live intervals from earlier boots that crashed or rebooted.
    closed_buggify: Vec<DrawnSite>,
    edge_buckets: EdgeBuckets,
    /// Per-node mask enabling SanCov edge scoring (`empty` = all nodes).
    edge_node_mask: Vec<bool>,
    /// Per-(node, module) flat CoW SanCov edge state, avoiding per-edge
    /// `HashMap` hashing during `sample()`, `finish()`, and `fork.sampler.clone()`.
    edge_modules: BTreeMap<(usize, u64), Arc<ModuleEdgeState>>,
    /// Per-(node, probe_hash) bitmask of probe buckets already in `first_seen`.
    seen_probes: FxHashMap<(usize, u64), u8>,
    /// Per-node syscall slot bitset already recorded in `first_seen` for the
    /// node's current `(vm_gen, syscall_clear_gen)` (cleared whenever `vm_gen`
    /// changes on reboot OR when `clear_syscall_coverage` clears the table in
    /// place, e.g. on trace capture activation #3025).
    seen_sc: Vec<((u64, u64), Vec<u64>)>,
    /// Per-node `carry_gen` at which pre-crash `coverage_carry` was already
    /// folded into `first_seen` / `edge_modules`. Keyed directly by
    /// `LiveNode::carry_gen` so crash replacements on syscall-only nodes
    /// without a coverage region are always detected (#3026).
    folded_carry_gen: Vec<u64>,
    /// Per-node count of distinct `Point::State` features recorded so far.
    state_count_by_node: Vec<usize>,
    /// Distinct `Point::CrossNodeState` features recorded so far in this run.
    cross_node_state_count: usize,
    /// True once any node has advertised a nonzero semantic state mask.
    saw_state_slots: bool,
}

impl Sampler {
    fn new(edge_buckets: EdgeBuckets, edge_node_mask: Vec<bool>) -> Self {
        Self {
            first_seen: FxHashMap::default(),
            live_buggify: FxHashMap::default(),
            closed_buggify: Vec::new(),
            edge_buckets,
            edge_node_mask,
            edge_modules: BTreeMap::new(),
            seen_probes: FxHashMap::default(),
            seen_sc: Vec::new(),
            folded_carry_gen: Vec::new(),
            state_count_by_node: Vec::new(),
            cross_node_state_count: 0,
            saw_state_slots: false,
        }
    }

    fn edge_node_enabled(&self, node: usize) -> bool {
        self.edge_node_mask
            .is_empty()
            || self.edge_node_mask.get(node).copied().unwrap_or(true)
    }

    fn fold_carry(&mut self, node: usize, carry: &Coverage, now: u64) {
        let node16 = node as u16;
        for site in carry.sites.values() {
            if site.kind & KIND_PROBE != 0 && site.hits > 0 {
                let b = crate::coverage::bucket(site.hits);
                let seen = self.seen_probes.entry((node, site.hash)).or_insert(0);
                if *seen & b == 0 {
                    *seen |= b;
                    self.first_seen
                        .entry(Feature {
                            node: node16,
                            point: Point::Probe(site.hash),
                            bucket: b,
                        })
                        .or_insert(now);
                }
            }
        }
        if self.edge_node_enabled(node) {
            for (&mod_key, counters) in &carry.edges {
                let arc = self
                    .edge_modules
                    .entry((node, mod_key))
                    .or_insert_with(|| Arc::new(ModuleEdgeState::default()));
                match self.edge_buckets {
                    EdgeBuckets::Presence => {
                        if Arc::strong_count(arc) > 1 && !has_new_presence(counters, &arc.seen) {
                            continue;
                        }
                        let st = Arc::make_mut(arc);
                        if st.seen.len() < counters.len() {
                            st.seen.resize(counters.len(), 0);
                        }
                        scan_presence_delta(counters, &mut st.seen, |idx| {
                            st.presence_hits.push((idx as u32, now));
                        });
                    }
                    EdgeBuckets::Afl => {
                        if Arc::strong_count(arc) > 1 {
                            let has_new = counters.iter().enumerate().any(|(idx, &c)| {
                                if c == 0 {
                                    return false;
                                }
                                let b = crate::coverage::bucket(u64::from(c));
                                arc.seen.get(idx).copied().unwrap_or(0) & b == 0
                            });
                            if !has_new {
                                continue;
                            }
                        }
                        let st = Arc::make_mut(arc);
                        if st.seen.len() < counters.len() {
                            st.seen.resize(counters.len(), 0);
                        }
                        for (idx, &c) in counters.iter().enumerate() {
                            if c == 0 {
                                continue;
                            }
                            let b = crate::coverage::bucket(u64::from(c));
                            if st.seen[idx] & b == 0 {
                                st.seen[idx] |= b;
                                st.afl_hits.push((idx as u32, b, now));
                            }
                        }
                    }
                }
            }
        }
        for entry in &carry.syscalls.entries {
            self.first_seen
                .entry(Feature {
                    node: node16,
                    point: Point::Syscall {
                        nr: entry.nr,
                        outcome: entry.outcome,
                        kind: entry.kind,
                        val: entry.val,
                    },
                    bucket: 1,
                })
                .or_insert(now);
        }
    }

    fn record_live_buggify(&mut self, now: u64, vm_gens: &[u64], live: &[Option<Coverage>]) {
        let mut ended = Vec::new();
        for (&(node_idx, hash), state) in &mut self.live_buggify {
            let still_live = vm_gens.get(node_idx) == Some(&state.vm_gen)
                && live
                    .get(node_idx)
                    .and_then(Option::as_ref)
                    .and_then(|c| c.sites.get(&hash))
                    .is_some_and(|s| s.kind & KIND_BUGGIFY != 0);
            if still_live {
                let site = &live[node_idx].as_ref().expect("checked").sites[&hash];
                state.active = site.state == STATE_ACTIVE;
                state.last_confirmed_ns = now;
            } else {
                ended.push((node_idx, hash));
            }
        }
        for key in ended {
            if let Some(state) = self.live_buggify.remove(&key) {
                self.closed_buggify.push(DrawnSite {
                    hash: key.1,
                    active: state.active,
                    first_ns: state.first_ns,
                    until_ns: state.last_confirmed_ns.saturating_add(1),
                });
            }
        }
        for (node_idx, cov) in live.iter().enumerate() {
            let Some(cov) = cov else {
                continue;
            };
            let vm_gen = vm_gens.get(node_idx).copied().unwrap_or(0);
            for site in cov.sites.values() {
                if site.kind & KIND_BUGGIFY != 0 {
                    self.live_buggify
                        .entry((node_idx, site.hash))
                        .or_insert(LiveBuggifySite {
                            vm_gen,
                            active: site.state == STATE_ACTIVE,
                            first_ns: now,
                            last_confirmed_ns: now,
                        });
                }
            }
        }
    }

    fn finish_live_buggify(
        mut self,
        now: u64,
        vm_gens: &[u64],
        live: &[Option<Coverage>],
    ) -> Vec<DrawnSite> {
        self.record_live_buggify(now, vm_gens, live);
        let mut out = self.closed_buggify;
        for ((_, hash), state) in self.live_buggify {
            out.push(DrawnSite {
                hash,
                active: state.active,
                first_ns: state.first_ns,
                until_ns: u64::MAX,
            });
        }
        out.sort_unstable_by_key(|s| (s.hash, s.first_ns, s.until_ns, s.active));
        out
    }

    fn sample_module_edges(
        &mut self,
        node_idx: usize,
        vm_gen: u64,
        mod_key: u64,
        counters: &[u8],
        carry_edges: Option<&[u8]>,
        now: u64,
    ) {
        let arc = self
            .edge_modules
            .entry((node_idx, mod_key))
            .or_insert_with(|| Arc::new(ModuleEdgeState::default()));
        match self.edge_buckets {
            EdgeBuckets::Presence => {
                if Arc::strong_count(arc) > 1 && !has_new_presence(counters, &arc.seen) {
                    return;
                }
                let st = Arc::make_mut(arc);
                if st.seen.len() < counters.len() {
                    st.seen.resize(counters.len(), 0);
                }
                scan_presence_delta(counters, &mut st.seen, |idx| {
                    st.presence_hits.push((idx as u32, now));
                });
            }
            EdgeBuckets::Afl => {
                let same_gen = arc.last_vm_gen == vm_gen && !arc.last_counter.is_empty();
                if Arc::strong_count(arc) > 1 {
                    let needs_work = if same_gen {
                        has_afl_delta(counters, &arc.last_counter)
                    } else {
                        counters.iter().any(|&c| c != 0)
                    };
                    if !needs_work {
                        return;
                    }
                }
                let st = Arc::make_mut(arc);
                if st.seen.len() < counters.len() {
                    st.seen.resize(counters.len(), 0);
                }
                if st.last_vm_gen != vm_gen {
                    st.last_vm_gen = vm_gen;
                    st.last_counter.fill(0);
                }
                if st.last_counter.len() < counters.len() {
                    st.last_counter.resize(counters.len(), 0);
                }
                let seen = &mut st.seen;
                let afl_hits = &mut st.afl_hits;
                scan_afl_delta(counters, &mut st.last_counter, |idx, c| {
                    let total = carry_edges
                        .and_then(|v| v.get(idx))
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(c);
                    let b = crate::coverage::bucket(u64::from(total));
                    if seen[idx] & b == 0 {
                        seen[idx] |= b;
                        afl_hits.push((idx as u32, b, now));
                    }
                });
            }
        }
    }

    fn record_semantic_states(
        &mut self,
        active_states: &[(usize, u64, [u64; STATE_SLOTS])],
        now: u64,
    ) {
        if active_states.is_empty() {
            return;
        }
        self.saw_state_slots = true;
        for &(node_idx, mask, ref vals) in active_states {
            if self.state_count_by_node.len() <= node_idx {
                self.state_count_by_node.resize(node_idx + 1, 0);
            }
            let node16 = node_idx as u16;
            let mut rem = mask;
            while rem != 0 {
                let slot = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                let feat = Feature {
                    node: node16,
                    point: Point::State {
                        slot: slot as u8,
                        value: vals[slot],
                    },
                    bucket: 1,
                };
                if !self.first_seen.contains_key(&feat)
                    && self.state_count_by_node[node_idx] < MAX_STATE_FEATURES_PER_NODE
                {
                    self.first_seen.insert(feat, now);
                    self.state_count_by_node[node_idx] += 1;
                }
            }
        }
        for (a, &(ni, mask_i, ref vals_i)) in active_states.iter().enumerate() {
            for &(nj, mask_j, ref vals_j) in &active_states[a + 1..] {
                let mut shared = mask_i & mask_j;
                while shared != 0 {
                    let slot = shared.trailing_zeros() as usize;
                    shared &= shared - 1;
                    let (lo_n, lo_v, hi_n, hi_v) = if ni < nj {
                        (ni as u16, vals_i[slot], nj as u16, vals_j[slot])
                    } else {
                        (nj as u16, vals_j[slot], ni as u16, vals_i[slot])
                    };
                    let feat = Feature {
                        node: lo_n,
                        point: Point::CrossNodeState {
                            peer_node: hi_n,
                            slot: slot as u8,
                            value: lo_v,
                            peer_value: hi_v,
                        },
                        bucket: 1,
                    };
                    if !self.first_seen.contains_key(&feat)
                        && self.cross_node_state_count < MAX_CROSS_NODE_STATE_PAIRS_PER_RUN
                    {
                        self.first_seen.insert(feat, now);
                        self.cross_node_state_count += 1;
                    }
                }
            }
        }
    }

    fn sample_inner(&mut self, cluster: &Cluster, now: u64) -> Result<()> {
        let edge_buckets = self.edge_buckets;
        // Track BUGGIFY sites seen live in this sample so any previously live
        // site that disappeared (e.g. due to a crash/reboot) closes cleanly.
        let mut live_buggify_now: Vec<(usize, u64, u64, bool)> = Vec::new();
        // Track active per-node semantic state slots so simultaneous cross-node
        // pairs can be hashed at this exact virtual timestamp.
        let mut active_states: Vec<(usize, u64, [u64; STATE_SLOTS])> = Vec::new();

        cluster.visit_node_coverage_raw(|meta, region, syscalls, carry| {
            let node_idx = meta.node_idx;
            let vm_gen = meta.vm_gen;
            let node16 = node_idx as u16;
            let include_edges = self.edge_node_enabled(node_idx);

            if self.folded_carry_gen.len() <= node_idx {
                self.folded_carry_gen.resize(node_idx + 1, u64::MAX);
            }
            if let Some(c) = carry
                && self.folded_carry_gen[node_idx] != meta.carry_gen
            {
                self.folded_carry_gen[node_idx] = meta.carry_gen;
                self.fold_carry(node_idx, c, now);
            }

            if let Some(region_bytes) = region {
                if let Some((mask, vals)) = Coverage::read_raw_state_slots(region_bytes) {
                    active_states.push((node_idx, mask, vals));
                }
                let valid = Coverage::scan_raw_sites(
                    region_bytes,
                    |hash, live_hits| {
                        let total_hits = carry
                            .and_then(|c| c.sites.get(&hash))
                            .map_or(live_hits, |s| s.hits.saturating_add(live_hits));
                        let b = crate::coverage::bucket(total_hits);
                        let seen = self.seen_probes.entry((node_idx, hash)).or_insert(0);
                        if *seen & b == 0 {
                            *seen |= b;
                            self.first_seen
                                .entry(Feature {
                                    node: node16,
                                    point: Point::Probe(hash),
                                    bucket: b,
                                })
                                .or_insert(now);
                        }
                    },
                    |hash, active| {
                        live_buggify_now.push((node_idx, vm_gen, hash, active));
                    },
                );
                if valid && include_edges {
                    Coverage::scan_raw_modules(region_bytes, |mod_key, counters| {
                        let carry_edges = match edge_buckets {
                            EdgeBuckets::Presence => None,
                            EdgeBuckets::Afl => {
                                carry.and_then(|c| c.edges.get(&mod_key)).map(Vec::as_slice)
                            }
                        };
                        self.sample_module_edges(
                            node_idx,
                            vm_gen,
                            mod_key,
                            counters,
                            carry_edges,
                            now,
                        );
                    });
                }
            }

            if let Some(sc_bytes) = syscalls {
                if self.seen_sc.len() <= node_idx {
                    self.seen_sc
                        .resize_with(node_idx + 1, || ((u64::MAX, u64::MAX), Vec::new()));
                }
                let sc_key = (vm_gen, meta.syscall_clear_gen);
                let (prev_key, bits) = &mut self.seen_sc[node_idx];
                if *prev_key != sc_key {
                    *prev_key = sc_key;
                    bits.fill(0);
                }
                Coverage::scan_raw_syscalls(sc_bytes, |slot_idx, entry| {
                    let word = slot_idx >> 6;
                    let mask = 1u64 << (slot_idx & 63);
                    if word >= bits.len() {
                        bits.resize(word + 1, 0);
                    }
                    if bits[word] & mask == 0 {
                        bits[word] |= mask;
                        self.first_seen
                            .entry(Feature {
                                node: node16,
                                point: Point::Syscall {
                                    nr: entry.nr,
                                    outcome: entry.outcome,
                                    kind: entry.kind,
                                    val: entry.val,
                                },
                                bucket: 1,
                            })
                            .or_insert(now);
                    }
                });
            }
        })?;

        self.record_semantic_states(&active_states, now);

        // Update live BUGGIFY site intervals from `live_buggify_now`.
        if !self.live_buggify.is_empty() || !live_buggify_now.is_empty() {
            let mut present: FxHashMap<(usize, u64), (u64, bool)> =
                FxHashMap::with_capacity_and_hasher(live_buggify_now.len(), Default::default());
            for (node_idx, vm_gen, hash, active) in live_buggify_now {
                present.insert((node_idx, hash), (vm_gen, active));
            }
            let mut ended = Vec::new();
            for (&key, state) in &mut self.live_buggify {
                if let Some(&(vm_gen, active)) = present.get(&key)
                    && vm_gen == state.vm_gen
                {
                    state.active = active;
                    state.last_confirmed_ns = now;
                } else {
                    ended.push(key);
                }
            }
            for key in ended {
                if let Some(state) = self.live_buggify.remove(&key) {
                    self.closed_buggify.push(DrawnSite {
                        hash: key.1,
                        active: state.active,
                        first_ns: state.first_ns,
                        until_ns: state.last_confirmed_ns.saturating_add(1),
                    });
                }
            }
            for ((node_idx, hash), (vm_gen, active)) in present {
                self.live_buggify
                    .entry((node_idx, hash))
                    .or_insert(LiveBuggifySite {
                        vm_gen,
                        active,
                        first_ns: now,
                        last_confirmed_ns: now,
                    });
            }
        }
        Ok(())
    }

    fn sample(&mut self, cluster: &Cluster) -> Result<()> {
        let t0 = falsim_vmm::profile_stats::enabled().then(Instant::now);
        let now = cluster.cluster_ns();
        self.sample_inner(cluster, now)?;
        if let Some(t) = t0 {
            falsim_vmm::profile_stats::add(&falsim_vmm::profile_stats::STATS.sample_calls, 1);
            falsim_vmm::profile_stats::add(
                &falsim_vmm::profile_stats::STATS.sample_ns,
                t.elapsed().as_nanos() as u64,
            );
        }
        Ok(())
    }

    /// Lightweight semantic-state-only scan reading just the 32 per-slot
    /// active bytes in each node's coverage header so transient state tags
    /// (which may be cleared before run exit) are captured at `sample_ns`
    /// cadence even while expensive SanCov edge sampling is backed off.
    fn sample_states_only(&mut self, cluster: &Cluster) -> Result<()> {
        let now = cluster.cluster_ns();
        let mut active_states: Vec<(usize, u64, [u64; STATE_SLOTS])> = Vec::new();
        cluster.visit_node_coverage_raw(|meta, region, _syscalls, _carry| {
            if let Some(region_bytes) = region
                && let Some((mask, vals)) = Coverage::read_raw_state_slots(region_bytes)
            {
                active_states.push((meta.node_idx, mask, vals));
            }
        })?;
        self.record_semantic_states(&active_states, now);
        Ok(())
    }

    /// The run's features, its final buckets, each with the first time
    /// its bucket was reached: for a probe, when the event log says its
    /// count entered the bucket; for an edge, the first sample that saw it;
    /// for semantic states, the first sample that observed the state or pair.
    /// Also returns `point_first_ns` for any point whose earliest hit time
    /// preceded its final-bucket timestamp so organic rarity tracks first-hit
    /// inheritance without duplicating single-bucket edges.
    fn finish(
        mut self,
        cluster: &Cluster,
        lifecycle_resets: &[(u64, usize, LifecycleResetKind)],
        trigger_probes: &[String],
        trigger_window: (u64, u64),
        watched_syscall_hits: &[(u16, u64, u8, u64)],
        probe_trace: Option<&order::Trace>,
    ) -> Result<RunCoverage> {
        let now = cluster.cluster_ns();
        // Final zero-alloc scan captures any edges, probes, syscalls, carries,
        // or semantic state slots written since the last periodic sample.
        self.sample_inner(cluster, now)?;

        // Read control-only coverage (sites, events, stats, syscalls) without
        // allocating or copying multi-megabyte SanCov edge counter arrays.
        let coverage = cluster.coverage_control()?;
        let live_owned = if cluster.has_crashed_coverage() {
            Some(cluster.live_coverage_control()?)
        } else {
            None
        };
        let live: &[Option<Coverage>] = live_owned.as_deref().unwrap_or(&coverage);
        let vm_gens = cluster.node_vm_gens();
        let crossings: Vec<BTreeMap<(u64, u8), u64>> = coverage
            .iter()
            .map(|c| c.as_ref().map(|c| c.first_crossings()).unwrap_or_default())
            .collect();

        // Earliest sampled time for non-edge points (`self.first_seen` holds
        // only probes, syscalls, and semantic states, never SanCov edges).
        let mut earliest_sampled_by_point: FxHashMap<(u16, Point), u64> = FxHashMap::default();
        for (&f, &t) in &self.first_seen {
            let e = earliest_sampled_by_point.entry((f.node, f.point)).or_insert(t);
            *e = (*e).min(t);
        }
        let mut earliest_logged_probe: FxHashMap<(u16, u64), u64> = FxHashMap::default();
        for (node_idx, node_crossings) in crossings.iter().enumerate() {
            let node16 = node_idx as u16;
            for (&(hash, _bucket), &t) in node_crossings {
                let e = earliest_logged_probe.entry((node16, hash)).or_insert(t);
                *e = (*e).min(t);
            }
        }

        let mut features: Vec<(Feature, u64)> = Vec::with_capacity(self.first_seen.len());
        let mut module_edges: Vec<RunModuleEdges> = Vec::with_capacity(self.edge_modules.len());
        let mut point_first_ns: Vec<((u16, Point), u64)> = Vec::new();

        // 1. Probes and syscalls from control coverage.
        for (node_idx, cov) in coverage.iter().enumerate() {
            let Some(cov) = cov else {
                continue;
            };
            let node16 = node_idx as u16;
            for site in cov.sites.values() {
                if site.kind & KIND_PROBE != 0 && site.hits > 0 {
                    let b = crate::coverage::bucket(site.hits);
                    let f = Feature {
                        node: node16,
                        point: Point::Probe(site.hash),
                        bucket: b,
                    };
                    let sampled = self.first_seen.get(&f).copied().unwrap_or(now);
                    let logged = crossings
                        .get(node_idx)
                        .and_then(|c| c.get(&(site.hash, b)).copied());
                    let ft = logged.map_or(sampled, |t| t.min(sampled));
                    let mut pt_t = ft;
                    if let Some(&st) = earliest_sampled_by_point.get(&(node16, f.point)) {
                        pt_t = pt_t.min(st);
                    }
                    if let Some(&lt) = earliest_logged_probe.get(&(node16, site.hash)) {
                        pt_t = pt_t.min(lt);
                    }
                    features.push((f, ft));
                    if pt_t < ft {
                        point_first_ns.push(((node16, f.point), pt_t));
                    }
                }
            }
            for entry in &cov.syscalls.entries {
                let f = Feature {
                    node: node16,
                    point: Point::Syscall {
                        nr: entry.nr,
                        outcome: entry.outcome,
                        kind: entry.kind,
                        val: entry.val,
                    },
                    bucket: 1,
                };
                let ft = self.first_seen.get(&f).copied().unwrap_or(now);
                features.push((f, ft));
            }
        }

        // 2. Semantic state values and simultaneous cross-node state pairs.
        for (&f, &ft) in &self.first_seen {
            if matches!(f.point, Point::State { .. } | Point::CrossNodeState { .. }) {
                features.push((f, ft));
            }
        }

        // 3. SanCov edges directly from flat per-module tables, verified
        // against live guest RAM and pre-crash carry without copying arrays,
        // and delta-varint encoded per `(node, module)` for compact IPC.
        if !self.edge_modules.is_empty() {
            let edge_buckets = self.edge_buckets;
            let emit_module = |node16: u16,
                               mod_key: u64,
                               state_arc: &Arc<ModuleEdgeState>,
                               live_slice: Option<&[u8]>,
                               carry_slice: Option<&[u8]>,
                               module_edges: &mut Vec<RunModuleEdges>| {
                match edge_buckets {
                    EdgeBuckets::Presence => {
                        if state_arc.presence_hits.is_empty() {
                            return;
                        }
                        let mut batches: Vec<RunPresenceBatch> = Vec::new();
                        let mut cur_at_ns = 0u64;
                        let mut prev_idx: Option<u32> = None;
                        let mut max_index = 0u32;
                        for &(idx, first_ns) in &state_arc.presence_hits {
                            let i = idx as usize;
                            let live_c =
                                live_slice.and_then(|s| s.get(i)).copied().unwrap_or(0);
                            let carry_c =
                                carry_slice.and_then(|s| s.get(i)).copied().unwrap_or(0);
                            if live_c == 0 && carry_c == 0 {
                                continue;
                            }
                            max_index = max_index.max(idx);
                            let need_new = match prev_idx {
                                None => true,
                                Some(prev) => first_ns != cur_at_ns || idx <= prev,
                            };
                            if need_new {
                                batches.push(RunPresenceBatch {
                                    at_ns: first_ns,
                                    count: 0,
                                    delta_indices: Vec::new(),
                                });
                                cur_at_ns = first_ns;
                                prev_idx = None;
                            }
                            let batch = batches.last_mut().expect("batch pushed");
                            let delta = match prev_idx {
                                None => idx,
                                Some(prev) => idx - prev,
                            };
                            push_varint_u32(&mut batch.delta_indices, delta);
                            batch.count += 1;
                            prev_idx = Some(idx);
                        }
                        if !batches.is_empty() {
                            module_edges.push(RunModuleEdges {
                                node: node16,
                                module: mod_key,
                                max_index,
                                presence: batches,
                                afl: None,
                            });
                        }
                    }
                    EdgeBuckets::Afl => {
                        if state_arc.afl_hits.is_empty() {
                            return;
                        }
                        let mut hits = state_arc.afl_hits.clone();
                        hits.sort_unstable_by_key(|&(idx, b, _)| (idx, b));
                        let mut timestamps: Vec<u64> = Vec::new();
                        let mut ts_map: FxHashMap<u64, u32> = FxHashMap::default();
                        let mut intern_ts = |t: u64| -> u32 {
                            if let Some(&id) = ts_map.get(&t) {
                                return id;
                            }
                            let id = timestamps.len() as u32;
                            timestamps.push(t);
                            ts_map.insert(t, id);
                            id
                        };
                        let mut records: Vec<u8> = Vec::new();
                        let mut count = 0u32;
                        let mut prev_idx: Option<u32> = None;
                        let mut max_index = 0u32;
                        let mut pos = 0usize;
                        while pos < hits.len() {
                            let idx = hits[pos].0;
                            let mut end = pos + 1;
                            while end < hits.len() && hits[end].0 == idx {
                                end += 1;
                            }
                            let i = idx as usize;
                            let live_c =
                                live_slice.and_then(|s| s.get(i)).copied().unwrap_or(0);
                            let carry_c =
                                carry_slice.and_then(|s| s.get(i)).copied().unwrap_or(0);
                            let final_total = live_c.saturating_add(carry_c);
                            if final_total != 0 {
                                let b_final = crate::coverage::bucket(u64::from(final_total));
                                let mut pt_first = now;
                                let mut ft = now;
                                for &(_, b, t) in &hits[pos..end] {
                                    pt_first = pt_first.min(t);
                                    if b == b_final {
                                        ft = ft.min(t);
                                    }
                                }
                                max_index = max_index.max(idx);
                                let delta = match prev_idx {
                                    None => idx,
                                    Some(prev) => idx - prev,
                                };
                                prev_idx = Some(idx);
                                let ft_id = intern_ts(ft);
                                let pt_id = intern_ts(pt_first);
                                push_varint_u32(&mut records, delta);
                                records.push(b_final);
                                push_varint_u32(&mut records, ft_id);
                                push_varint_u32(&mut records, pt_id);
                                count += 1;
                            }
                            pos = end;
                        }
                        if count > 0 {
                            module_edges.push(RunModuleEdges {
                                node: node16,
                                module: mod_key,
                                max_index,
                                presence: Vec::new(),
                                afl: Some(RunAflEdges {
                                    timestamps,
                                    count,
                                    records,
                                }),
                            });
                        }
                    }
                }
            };
            cluster.visit_node_coverage_raw(|meta, region, _syscalls, carry| {
                let node_idx = meta.node_idx;
                if !self.edge_node_enabled(node_idx) {
                    return;
                }
                let node16 = node_idx as u16;
                let mut visited_mods: Vec<u64> = Vec::new();
                if let Some(region_bytes) = region {
                    Coverage::scan_raw_modules(region_bytes, |mod_key, counters| {
                        visited_mods.push(mod_key);
                        if let Some(state_arc) = self.edge_modules.get(&(node_idx, mod_key)) {
                            let carry_slice = carry
                                .and_then(|c| c.edges.get(&mod_key))
                                .map(Vec::as_slice);
                            emit_module(
                                node16,
                                mod_key,
                                state_arc,
                                Some(counters),
                                carry_slice,
                                &mut module_edges,
                            );
                        }
                    });
                }
                for (&(_, mod_key), state_arc) in
                    self.edge_modules.range((node_idx, 0)..=(node_idx, u64::MAX))
                {
                    if visited_mods.contains(&mod_key) {
                        continue;
                    }
                    let carry_slice = carry
                        .and_then(|c| c.edges.get(&mod_key))
                        .map(Vec::as_slice);
                    emit_module(
                        node16,
                        mod_key,
                        state_arc,
                        None,
                        carry_slice,
                        &mut module_edges,
                    );
                }
            })?;
        }

        features.sort_unstable();
        module_edges.sort_unstable_by_key(|m| (m.node, m.module));
        point_first_ns.sort_unstable();
        let mut names = BTreeMap::new();
        let mut max_values = Vec::new();
        let mut syscall_arches = Vec::new();
        let mut syscalls_dropped = 0u64;
        let mut stats = RegionStats::default();
        let mut exact_trigger_hashes: HashSet<u64> = HashSet::new();
        let mut glob_trigger_patterns: Vec<&str> = Vec::new();
        for pat in trigger_probes {
            let trimmed = pat.trim();
            if trimmed.is_empty() || trimmed.starts_with("syscall:") {
                continue;
            }
            if trimmed.contains('*') {
                glob_trigger_patterns.push(trimmed);
            } else {
                exact_trigger_hashes.insert(falsim_vmm::coverage::name_hash(trimmed.as_bytes()));
            }
        }
        let want_probe_triggers =
            !exact_trigger_hashes.is_empty() || !glob_trigger_patterns.is_empty();
        let mut trigger_candidates: Vec<(u16, u64, u8, u64)> =
            Vec::with_capacity(watched_syscall_hits.len());
        trigger_candidates.extend_from_slice(watched_syscall_hits);
        for (node, cov) in coverage.iter().enumerate() {
            let Some(cov) = cov else {
                continue;
            };
            if cov.syscalls.arch != 0 {
                syscall_arches.push((node as u16, cov.syscalls.arch));
            }
            syscalls_dropped = syscalls_dropped.saturating_add(cov.syscalls.total_dropped());
            for site in cov.sites.values() {
                if site.kind & (KIND_PROBE | KIND_MAX) != 0
                    && let Some(name) = &site.name
                {
                    names.entry(site.hash).or_insert_with(|| name.clone());
                }
                if site.kind & KIND_MAX != 0 && site.state != 0 {
                    max_values.push((node as u16, site.hash, site.hits, site.calls.min(now)));
                }
            }
            if want_probe_triggers {
                let node16 = node as u16;
                for ev in &cov.events {
                    let matched = exact_trigger_hashes.contains(&ev.hash)
                        || cov
                            .sites
                            .get(&ev.hash)
                            .and_then(|s| s.name.as_deref())
                            .is_some_and(|name| {
                                glob_trigger_patterns.iter().any(|p| glob_match(p, name))
                            });
                    if matched {
                        let Some(at_ns) = probe_trace.map_or(Some(ev.time_ns), |t| {
                            t.trigger_time(node16, ev.hash, ev.time_ns)
                        }) else {
                            continue;
                        };
                        trigger_candidates.push((node16, ev.hash, ev.bucket, at_ns));
                    }
                }
            }
            let mut node_stats = cov.stats;
            if !self.edge_node_enabled(node) {
                node_stats.sancov_modules = 0;
                node_stats.sancov_partial = 0;
                node_stats.sancov_lost = 0;
                node_stats.modules_full = 0;
            }
            stats.add(&node_stats);
        }
        let saw_state_slots = self.saw_state_slots;
        let trigger_hits = select_bounded_trigger_hits(
            trigger_candidates,
            trigger_window,
            MAX_TRIGGER_HITS_PER_RUN,
        );
        let buggify_sites = self.finish_live_buggify(now, &vm_gens, live);
        let cross_node_pairs = extract_cross_node_pairs(
            &coverage,
            live,
            lifecycle_resets,
            CONCURRENT_PAIR_WINDOW_NS,
        );
        let switch_sigs = cluster
            .switch_coverage()
            .map(|sc| sc.entries().collect())
            .unwrap_or_default();
        let edge_pauses = cluster.total_edge_pauses().unwrap_or(0);
        let sched_fuzz_events = cluster.total_sched_fuzz_events().unwrap_or(0);
        Ok(RunCoverage {
            features,
            module_edges,
            point_first_ns,
            max_values,
            cross_node_pairs,
            probe_pairs: Vec::new(),
            switch_sigs,
            names: names.into_iter().collect(),
            buggify_sites,
            syscall_arches,
            syscalls_dropped,
            guidance: Vec::new(),
            properties: Vec::new(),
            edge_pauses,
            sched_fuzz_events,
            saw_state_slots,
            trigger_hits,
            stats,
        })
    }
}

/// Decides whether a worker should perform periodic mid-run coverage sampling.
/// Probes log their own crossing times in the coverage region, so when no run
/// has observed sancov modules yet we sample periodically (run 0 and every
/// `RECHECK_INTERVAL` runs) and immediately latch sampling ON permanently for
/// the whole search once any run reports `sancov_modules > 0`. Never latches
/// sampling permanently off after a probe-only branch.
#[derive(Clone, Debug, Default)]
struct SancovSampling {
    observed: bool,
    runs_since_check: u32,
}

impl SancovSampling {
    const RECHECK_INTERVAL: u32 = 8;

    fn effective_sample_ns(
        &mut self,
        sample_ns: Option<u64>,
        cluster_observed: bool,
    ) -> Option<u64> {
        if cluster_observed {
            self.observed = true;
        }
        if self.observed || self.runs_since_check == 0 {
            sample_ns
        } else {
            None
        }
    }

    #[cfg(test)]
    fn record_run(&mut self, stats: &RegionStats) {
        self.record_run_signals(stats, false);
    }

    fn record_run_signals(&mut self, stats: &RegionStats, saw_state_slots: bool) {
        if stats.sancov_modules > 0 || saw_state_slots {
            self.observed = true;
            self.runs_since_check = 0;
        } else if !self.observed {
            self.runs_since_check = (self.runs_since_check + 1) % Self::RECHECK_INTERVAL;
        }
    }
}

/// Decides once at warm-root boot whether periodic mid-run sampling must stay
/// unconditionally enabled for every branch on this worker. True when the root
/// checkpoint precedes guest setup (`root_until_ns == 0` or any node lacks a
/// parsed coverage snapshot yet) or when any node already exposes guest kernel
/// syscall coverage (`syscalls.arch != 0`).
fn should_always_sample(root_until_ns: u64, root_coverage: &[Option<Coverage>]) -> bool {
    root_until_ns == 0
        || root_coverage
            .iter()
            .any(|cov| cov.is_none() || cov.as_ref().is_some_and(|c| c.syscalls.arch != 0))
}

fn effective_branch_sample_ns(
    always_sample: bool,
    any_edge_enabled: bool,
    sancov_sampling: &mut SancovSampling,
    sample_ns: Option<u64>,
    sancov_seen: bool,
) -> Option<u64> {
    if always_sample {
        sample_ns
    } else if any_edge_enabled || sancov_seen || sancov_sampling.observed {
        sancov_sampling.effective_sample_ns(sample_ns, sancov_seen)
    } else if sancov_sampling.runs_since_check == 0 {
        sample_ns
    } else {
        None
    }
}

/// Lightweight [`crate::guest_control::GuestControlTarget`] adapter over a
/// [`WarmCluster`]'s `Cluster` + `InMemoryJudgeObserver` so
/// `http://falsim/sim/<op>` guest control calls execute identically under
/// `falsim explore` and `falsim run`.
struct WarmGuestControl<'a> {
    control: ControlDispatch,
    cluster: &'a mut Cluster,
    observer: &'a mut InMemoryJudgeObserver,
    node_names: &'a [String],
    node_meta: &'a [(String, NodeRole)],
}

// The dispatcher turns guest errors into HTTP responses. In a disposable
// run, keep infrastructure failures for the worker even if the guest would
// ignore that response. The child loop owns deadline classification.
#[derive(Default)]
struct ControlDispatch {
    deadline: Option<Instant>,
    error: std::cell::Cell<Option<anyhow::Error>>,
}

impl ControlDispatch {
    fn engine_result<T>(&self, result: Result<T>) -> Result<T> {
        result.map_err(|error| {
            if self.deadline.is_none()
                || deadline_expired(self.deadline)
                || error.is::<falsim_vmm::cluster::FaultRejection>()
            {
                return error;
            }
            self.error.set(Some(error));
            anyhow!("audit control failed")
        })
    }
}

impl WarmGuestControl<'_> {
    fn apply_fault(&mut self, kind: FaultKind) -> Result<()> {
        let applied =
            self.cluster
                .apply_fault_now_until(&kind, self.observer, self.control.deadline);
        self.control.engine_result(applied)
    }

    fn resolve_node(&self, name: &str) -> Result<usize> {
        self.node_names
            .iter()
            .position(|n| n == name)
            .with_context(|| {
                format!(
                    "unknown node {name:?} (nodes: {})",
                    self.node_names.join(", ")
                )
            })
    }
}

impl crate::guest_control::GuestControlTarget for WarmGuestControl<'_> {
    fn node_zones(&self) -> Result<Vec<(String, Option<String>)>> {
        let ctrl = &self.cluster.switch_config().control_nodes;
        Ok(self
            .node_names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let zone = ctrl.get(i).and_then(|c| c.zone.clone());
                (name.clone(), zone)
            })
            .collect())
    }

    fn partition(&mut self, a: &[String], b: Option<&[String]>, symmetric: bool) -> Result<usize> {
        let a_idx: Vec<usize> = a
            .iter()
            .map(|n| self.resolve_node(n))
            .collect::<Result<_>>()?;
        let b_idx: Vec<usize> = match b {
            Some(bs) => bs
                .iter()
                .map(|n| self.resolve_node(n))
                .collect::<Result<_>>()?,
            None => (0..self.node_names.len())
                .filter(|i| !a_idx.contains(i))
                .collect(),
        };
        let kind = if symmetric {
            FaultKind::Partition {
                groups: vec![a_idx, b_idx],
            }
        } else {
            let mut blocked = Vec::new();
            for &x in &a_idx {
                for &y in &b_idx {
                    if x != y {
                        blocked.push((x, y));
                    }
                }
            }
            FaultKind::AsymmetricPartition { blocked }
        };
        self.apply_fault(kind)?;
        Ok(self.cluster.active_partitions().len())
    }

    fn heal(&mut self, a: Option<&[String]>, b: Option<&[String]>) -> Result<()> {
        let kind = match a {
            None => FaultKind::Heal,
            Some(a_names) => {
                let a_idx: Vec<usize> = a_names
                    .iter()
                    .map(|n| self.resolve_node(n))
                    .collect::<Result<_>>()?;
                let b_idx: Vec<usize> = match b {
                    Some(b_names) => b_names
                        .iter()
                        .map(|n| self.resolve_node(n))
                        .collect::<Result<_>>()?,
                    None => (0..self.node_names.len())
                        .filter(|i| !a_idx.contains(i))
                        .collect(),
                };
                let mut links = Vec::new();
                for &x in &a_idx {
                    for &y in &b_idx {
                        links.push((x, y));
                        links.push((y, x));
                    }
                }
                FaultKind::HealLinks { links }
            }
        };
        self.apply_fault(kind)
    }

    fn set_link(
        &mut self,
        from: &str,
        to: &str,
        latency_ns: Option<u64>,
        jitter_ns: Option<u64>,
        drop_ppm: Option<u32>,
        duplicate_ppm: Option<u32>,
        bidirectional: bool,
    ) -> Result<()> {
        let from_idx = self.resolve_node(from)?;
        let to_idx = self.resolve_node(to)?;
        self.apply_fault(FaultKind::SetLink {
            from: from_idx,
            to: to_idx,
            latency_ns,
            jitter_ns,
            drop_ppm,
            duplicate_ppm,
        })?;
        if bidirectional {
            self.apply_fault(FaultKind::SetLink {
                from: to_idx,
                to: from_idx,
                latency_ns,
                jitter_ns,
                drop_ppm,
                duplicate_ppm,
            })?;
        }
        Ok(())
    }

    fn clog_link(
        &mut self,
        from: &str,
        to: &str,
        duration_ns: u64,
        bidirectional: bool,
    ) -> Result<u64> {
        let from_idx = self.resolve_node(from)?;
        let to_idx = self.resolve_node(to)?;
        let until_ns = self.cluster.cluster_ns().saturating_add(duration_ns);
        self.apply_fault(FaultKind::ClogLink {
            from: from_idx,
            to: to_idx,
            until_ns,
        })?;
        if bidirectional {
            self.apply_fault(FaultKind::ClogLink {
                from: to_idx,
                to: from_idx,
                until_ns,
            })?;
        }
        Ok(until_ns)
    }

    fn unclog_link(&mut self, from: &str, to: &str, bidirectional: bool) -> Result<()> {
        let from_idx = self.resolve_node(from)?;
        let to_idx = self.resolve_node(to)?;
        self.apply_fault(FaultKind::UnclogLink {
            from: from_idx,
            to: to_idx,
        })?;
        if bidirectional {
            self.apply_fault(FaultKind::UnclogLink {
                from: to_idx,
                to: from_idx,
            })?;
        }
        Ok(())
    }

    fn clog_node(&mut self, node: &str, duration_ns: u64, mode: ClogMode) -> Result<u64> {
        let idx = self.resolve_node(node)?;
        let until_ns = self.cluster.cluster_ns().saturating_add(duration_ns);
        self.apply_fault(FaultKind::ClogNode {
            node: idx,
            until_ns,
            mode,
        })?;
        Ok(until_ns)
    }

    fn unclog(&mut self, node: Option<&str>) -> Result<()> {
        match node {
            Some(n) => {
                let idx = self.resolve_node(n)?;
                self.apply_fault(FaultKind::UnclogNode { node: idx })
            }
            None => self.apply_fault(FaultKind::UnclogAll),
        }
    }

    fn crash(&mut self, node: &str) -> Result<u32> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::Crash { node: idx })?;
        Ok(self.cluster.node_boot_count(idx))
    }

    fn restart(&mut self, node: &str) -> Result<u32> {
        let idx = self.resolve_node(node)?;
        let restarted = self.cluster.restart_node_transactional_until(
            idx,
            self.observer,
            self.control.deadline,
        );
        self.control.engine_result(restarted)?;
        self.observer.clear_status(idx);
        Ok(self.cluster.node_boot_count(idx))
    }

    fn replace_node(&mut self, node: &str) -> Result<(u32, u32)> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::ReplaceNode { node: idx })?;
        self.observer.clear_status(idx);
        Ok((
            self.cluster.node_boot_count(idx),
            self.cluster.node_incarnation(idx),
        ))
    }

    fn pause(&mut self, node: &str) -> Result<()> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::Pause { node: idx })
    }

    fn resume(&mut self, node: &str) -> Result<()> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::Resume { node: idx })
    }

    fn step_clock(&mut self, node: &str, delta_ns: u64) -> Result<()> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::StepClock {
            node: idx,
            delta_ns,
        })
    }

    fn set_clock_drift(&mut self, node: &str, drift_ppm: i32) -> Result<()> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::SetClockDrift {
            node: idx,
            drift_ppm,
        })
    }

    fn set_disk_faults(&mut self, node: &str, cfg: DiskFaultConfig) -> Result<()> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::SetDiskFaults {
            node: idx,
            faults: cfg,
        })
    }

    fn stall_disk(&mut self, node: &str, duration_ns: u64) -> Result<u64> {
        let idx = self.resolve_node(node)?;
        let until_ns = self.cluster.cluster_ns().saturating_add(duration_ns);
        self.apply_fault(FaultKind::StallDisk {
            node: idx,
            until_ns,
        })?;
        Ok(until_ns)
    }

    fn unstall_disk(&mut self, node: &str) -> Result<()> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::UnstallDisk { node: idx })
    }

    fn set_disk_error(
        &mut self,
        node: &str,
        io_error_ppm: u32,
        duration_ns: u64,
    ) -> Result<u64> {
        let idx = self.resolve_node(node)?;
        let until_ns = if io_error_ppm == 0 {
            self.cluster.cluster_ns()
        } else {
            self.cluster.cluster_ns().saturating_add(duration_ns)
        };
        self.apply_fault(FaultKind::SetDiskError {
            node: idx,
            io_error_ppm,
            until_ns,
        })?;
        Ok(until_ns)
    }

    fn send_hid(&mut self, node: &str, events: Vec<falsim_vmm::net::HidEvent>) -> Result<()> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::HidEvents { node: idx, events })
    }

    fn send_input(&mut self, node: &str, data: Vec<u8>) -> Result<()> {
        let idx = self.resolve_node(node)?;
        self.apply_fault(FaultKind::SendInput { node: idx, data })
    }

    fn set_nemesis(&mut self, enabled: bool) -> Result<()> {
        self.apply_fault(FaultKind::SetNemesis { enabled })
    }

    fn set_buggify(&mut self, enabled: bool) -> Result<()> {
        self.apply_fault(FaultKind::SetBuggify { enabled })
    }

    fn status_json(&self) -> Result<serde_json::Value> {
        let roles: Vec<NodeRole> = self.node_meta.iter().map(|(_, r)| *r).collect();
        self.control
            .engine_result(crate::guest_control::explore_status_json(
                self.cluster,
                self.node_names,
                &roles,
                &self.observer.statuses,
            ))
    }

    fn probes(&self) -> Result<BTreeMap<String, u64>> {
        self.control.engine_result(self.cluster.probes())
    }

    fn buggify_sites(&self) -> Result<BTreeMap<String, bool>> {
        self.control.engine_result(self.cluster.buggify_sites())
    }

    fn disk_stats(&self, node: &str) -> Result<Option<falsim_vmm::disk::DiskStats>> {
        let idx = self.resolve_node(node)?;
        self.control
            .engine_result(self.cluster.node_disk_stats(idx))
    }

    fn signals_json(&self, since_seq: u64) -> serde_json::Value {
        crate::guest_control::format_signals_json(
            self.observer.signals(),
            self.node_names,
            since_seq,
        )
    }

    fn sim_feed_poll(
        &mut self,
        sig: &falsim_vmm::control::ControlSignal,
        since_seq: u64,
        wait_until_ns: Option<u64>,
        max_events: usize,
    ) {
        self.observer
            .sim_feed_poll(sig, since_seq, wait_until_ns, max_events);
    }

    fn sim_observe(
        &mut self,
        sig: &falsim_vmm::control::ControlSignal,
        node: Option<&str>,
        key: String,
        value: serde_json::Value,
        id: Option<String>,
    ) -> Result<()> {
        let idx = match node {
            Some(name) => self.resolve_node(name)?,
            None => sig.node,
        };
        let node_name = self
            .node_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("node{idx}"));
        let step = self
            .cluster
            .current_outcome(ClusterStop::Paused)
            .nodes
            .get(idx)
            .map(|n| n.steps);
        self.observer.sim_observe(crate::guest_ltl::Observation {
            barrier_name: sig.name.clone(),
            src_node: sig.node,
            node: node_name,
            asked_ns: sig.ns,
            step,
            key,
            value,
            id,
        });
        Ok(())
    }

    fn sim_ltl(
        &mut self,
        src_node: usize,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.observer
            .sim_ltl(src_node, self.cluster.cluster_ns(), body)
    }
}

/// Services all pending `http://falsim/sim/<op>` guest control calls and
/// rejects any `POST /fork` calls cleanly with HTTP `409 Conflict` inside
/// `WarmCluster`.
fn service_warm_guest_control(
    cluster: &mut Cluster,
    observer: &mut InMemoryJudgeObserver,
    node_names: &[String],
    node_meta: &[(String, NodeRole)],
    mut trial: Option<(&mut alternatives::Trial<'_>, &Sampler)>,
    audit_deadline: Option<Instant>,
) -> Result<bool> {
    let mut serviced = false;
    while let Some(sig) = observer.pending_guest_control.front().cloned() {
        if deadline_expired(audit_deadline) {
            return Ok(true);
        }
        serviced = true;
        if crate::guest_control::is_intervention(&sig)
            && (audit_deadline.is_some()
                || trial
                    .as_ref()
                    .is_some_and(|(trial, _)| !matches!(trial.plan.mode, ChoiceMode::Off)))
        {
            let update = observer
                .interventions
                .stage(&sig, cluster, node_names, |i| {
                    node_meta[i].1 == NodeRole::Driver
                });
            for reply in update.replies {
                cluster.apply_fault_now(&reply, observer)?;
            }
            observer.interventions = update.state;
            observer.pending_guest_control.pop_front();
            continue;
        }
        let resp = if crate::guest_control::is_audit(&sig)
            && let Some((trial, _)) = trial.as_mut()
            && !matches!(trial.plan.mode, ChoiceMode::Off)
        {
            let prefix = InMemoryJudgeObserver::for_audit(
                &observer.statuses,
                observer.signals(),
                observer.node_slice_ns(),
                &observer.interventions,
                observer.pending_guest_control.iter().skip(1).cloned(),
                observer.monitors(),
            );
            let response = observer.audits.run(
                cluster,
                audit::Parent {
                    names: node_names,
                    meta: node_meta,
                    observer: prefix,
                    deadline: trial.deadline,
                    bounded_by_budget: trial.bounded_by_budget,
                },
                &sig,
                trial.plan.audits.as_deref(),
            )?;
            if let Some(call) = observer.audits.calls.get(trial.observed.audits.len()) {
                trial.observed.audits.push(call.clone());
            }
            response
        } else if crate::guest_control::is_alternatives(&sig)
            && let Some((trial, sampler)) = trial.as_mut()
            && !matches!(trial.plan.mode, ChoiceMode::Off)
        {
            let response = trial.respond(cluster, observer, sampler, &sig)?;
            if let Some(choice) = trial.observed.choices.last() {
                observer.begin_continuation(choice.at_ns);
            }
            response
        } else {
            let mut target = WarmGuestControl {
                control: ControlDispatch {
                    deadline: audit_deadline,
                    ..Default::default()
                },
                cluster,
                observer,
                node_names,
                node_meta,
            };
            let response = crate::guest_control::dispatch_guest_control_on(&mut target, &sig);
            if let Some(error) = target.control.error.take() {
                return Err(error);
            }
            let Some(response) = response else {
                // Feed and observe requests are answered from the feed below.
                observer.pending_guest_control.pop_front();
                continue;
            };
            response
        };
        if observer.audits.interrupted.is_some() || deadline_expired(audit_deadline) {
            return Ok(true);
        }
        let release = FaultKind::ControlRelease {
            name: sig.name,
            node: Some(sig.node),
            status: resp.status,
            content_type: Some(resp.content_type.into()),
            body: resp.body,
        };
        cluster.apply_fault_now(&release, observer)?;
        observer.pending_guest_control.pop_front();
    }
    let ready_waiters = observer.drain_ready_event_waiters(cluster.cluster_ns());
    for waiter in ready_waiters {
        serviced = true;
        let body = serde_json::to_vec(&waiter.body).unwrap_or_else(|_| b"{}".to_vec());
        let release = FaultKind::ControlRelease {
            name: waiter.barrier_name,
            node: Some(waiter.node),
            status: 200,
            content_type: Some("application/json".into()),
            body,
        };
        cluster.apply_fault_now(&release, observer)?;
    }
    let pending_forks = observer.drain_pending_guest_fork();
    if !pending_forks.is_empty() {
        for sig in pending_forks {
            serviced = true;
            let release = FaultKind::ControlRelease {
                name: sig.name,
                node: Some(sig.node),
                status: 409,
                content_type: Some("application/json".into()),
                body: crate::guest_control::REJECT_EXPLORE_FORK_BODY
                    .as_bytes()
                    .to_vec(),
            };
            cluster.apply_fault_now(&release, observer)?;
        }
    }
    Ok(serviced)
}

pub(crate) fn run_warm_with_guest_control(
    cluster: &mut Cluster,
    observer: &mut InMemoryJudgeObserver,
    node_names: &[String],
    node_meta: &[(String, NodeRole)],
    target_ns: Option<u64>,
    deadline: Option<Instant>,
) -> Result<ClusterOutcome> {
    drive_warm(
        cluster, observer, node_names, node_meta, target_ns, deadline, None,
    )
}

fn drive_warm(
    cluster: &mut Cluster,
    observer: &mut InMemoryJudgeObserver,
    node_names: &[String],
    node_meta: &[(String, NodeRole)],
    target_ns: Option<u64>,
    deadline: Option<Instant>,
    mut trial: Option<(&mut alternatives::Trial<'_>, &Sampler)>,
) -> Result<ClusterOutcome> {
    loop {
        let mut out = cluster.run(observer, target_ns, deadline)?;
        let serviced = service_warm_guest_control(
            cluster,
            observer,
            node_names,
            node_meta,
            trial.as_mut().map(|(t, s)| (&mut **t, *s)),
            None,
        )?;
        if observer.audits.interrupted.is_some() {
            out.stop = ClusterStop::TimedOut;
            return Ok(out);
        }
        if observer.signal_matched() || observer.should_stop_ltl_fail_fast() {
            return Ok(out);
        }
        if out.stop != ClusterStop::Paused {
            return Ok(out);
        }
        if target_ns.is_some_and(|t| cluster.cluster_ns() >= t) {
            return Ok(out);
        }
        if serviced {
            continue;
        }
        // When running without a virtual pause target, an unserviced `Paused`
        // outcome comes from a transient slice interruption rather than normal
        // completion; resume unless the wall deadline has expired.
        if target_ns.is_none() {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                out.stop = ClusterStop::TimedOut;
                return Ok(out);
            }
            continue;
        }
        return Ok(out);
    }
}

/// Runs `cluster` until `until_ns` (or its end), pausing at every multiple
/// of `sample_ns` to sample its coverage while servicing any in-guest
/// `http://falsim/sim/<op>` control requests. Pausing changes nothing about
/// the run: a cluster run in pieces is the same run.
#[allow(
    clippy::too_many_arguments,
    reason = "internal warm exploration loop takes cluster, observer, node metadata, sampler, and deadlines"
)]
fn run_sampled(
    cluster: &mut Cluster,
    observer: &mut InMemoryJudgeObserver,
    node_names: &[String],
    node_meta: &[(String, NodeRole)],
    sampler: &mut Sampler,
    trial: &mut alternatives::Trial<'_>,
    sample_ns: Option<u64>,
    full_sample: bool,
    until_ns: Option<u64>,
    deadline: Option<Instant>,
) -> Result<ClusterOutcome> {
    loop {
        let next_sample = sample_ns.map(|s| (cluster.cluster_ns() / s + 1).saturating_mul(s));
        let target = match (next_sample, until_ns) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let out = drive_warm(
            cluster,
            observer,
            node_names,
            node_meta,
            target,
            deadline,
            Some((trial, sampler)),
        )?;
        if out.stop != ClusterStop::Paused || observer.should_stop_ltl_fail_fast() {
            return Ok(out);
        }
        if sample_ns.is_some() {
            if full_sample || sampler.saw_state_slots {
                sampler.sample(cluster)?;
            } else {
                sampler.sample_states_only(cluster)?;
            }
        }
        if until_ns.is_some_and(|u| cluster.cluster_ns() >= u) {
            return Ok(out);
        }
    }
}

/// A worker's cluster, warm at its root checkpoint.
struct WarmCluster {
    parked: Vec<alternatives::Parked>,
    unfinished: alternatives::Observed,
    cluster: Cluster,
    root: Option<ClusterCheckpointId>,
    /// True before the first branch mutates `self.cluster`, allowing the first
    /// run to start directly at the root state without a redundant rewind.
    at_root: bool,
    root_ns: u64,
    /// Monotonic VM generation per node at `self.root` so `keep_fork` skips
    /// fork-checkpoint caching whenever any node has rebooted since the root.
    root_vm_gens: Vec<u64>,
    /// Pre-root exit statuses and failed SDK assertions recorded while warming
    /// up to `self.root`, cloned into every root rewind so warm-up failures
    /// stay visible in branch verdicts (#1365).
    root_observer: InMemoryJudgeObserver,
    /// Cumulative `libvoidstar.so` edge pauses injected before `self.root`,
    /// subtracted per branch so warm-up pauses are counted once per campaign.
    root_edge_pauses: u64,
    /// Cumulative guest kernel scheduler perturbations applied before `self.root`
    /// across all warm-up boots (published to `Search::seed_warm_root`).
    root_sched_fuzz_events: u64,
    /// Live `cluster.total_sched_fuzz_events()` value of THIS cluster at
    /// `self.root`, subtracted per branch so warm-up events on live boots are
    /// counted once while cache hits (whose restored carry starts at 0) do not
    /// under-count branch deltas.
    root_sched_fuzz_baseline: u64,
    node_names: Vec<String>,
    node_meta: Vec<(String, NodeRole)>,
    stop_when: StopWhen,
    /// Checkpoints at the moments runs forked their parents, the most
    /// recently used last: a run forking a parent where an earlier run on
    /// this worker forked it starts from there instead of replaying the
    /// parent from the root.
    forks: ForkCache<ClusterCheckpointId>,
    /// Tracks whether any guest has registered sancov edge counters.
    sancov_sampling: SancovSampling,
    /// Immutable boot-time flag keeping periodic sampling unconditionally
    /// enabled whenever the root precedes guest setup (e.g. `--warm-ms 0`) or
    /// any node advertises guest kernel syscall coverage. Because syscall
    /// entries carry no guest-logged timestamps, sampling cadence must never
    /// depend on prior runs executed on this worker.
    always_sample: bool,
    /// How SanCov (`Point::Edge`) hit counts are bucketed inside this worker.
    edge_buckets: EdgeBuckets,
    /// Per-node mask enabling SanCov edge scoring (`empty` = all nodes).
    edge_node_mask: Vec<bool>,
}

/// How many fork moments a worker keeps checkpoints of. Each holds only the
/// dirty-page delta over its parent checkpoint in the worker's prefix tree.
const KEPT_FORKS: usize = 48;

/// A run's state right before a branch step forks its parent: the cluster's
/// checkpoint, the exact step prefix applied before it, and the observer and
/// sampler state at that moment.
struct Fork<C> {
    /// Branch steps applied before this checkpoint (`raw_steps[..prefix.len()]`).
    prefix: Vec<(u64, String)>,
    /// The target timestamp passed to `run_sampled` when reaching this fork.
    requested_at_ns: u64,
    /// Actual `cluster.cluster_ns()` at the moment the checkpoint was taken.
    cluster_ns: u64,
    checkpoint: C,
    observer: InMemoryJudgeObserver,
    sampler: Sampler,
    /// True once eviction release has started for this entry; prevents
    /// cache hits from rewinding to a half-released checkpoint while keeping
    /// the entry tracked so eviction release can be retried.
    releasing: bool,
}

/// LRU cache of fork checkpoints that preserves transactional ownership:
/// cache-hit rewind and eviction release run BEFORE mutating the cache list
/// so a failure never orphans a live checkpoint (#1353).
struct ForkCache<C> {
    entries: Vec<Fork<C>>,
}

impl<C> Default for ForkCache<C> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<C: Copy> ForkCache<C> {
    fn has_exact(&self, prefix: &[(u64, String)], requested_at_ns: u64) -> bool {
        self.entries
            .iter()
            .any(|f| !f.releasing && f.requested_at_ns == requested_at_ns && f.prefix.as_slice() == prefix)
    }

    fn best_fork(&self, raw_steps: &[(u64, String)]) -> Option<(usize, usize)> {
        let mut live_indices = Vec::with_capacity(self.entries.len());
        let mut metas = Vec::with_capacity(self.entries.len());
        for (idx, f) in self.entries.iter().enumerate() {
            if f.releasing {
                continue;
            }
            live_indices.push(idx);
            metas.push(ForkMeta {
                prefix: &f.prefix,
                requested_at_ns: f.requested_at_ns,
                cluster_ns: f.cluster_ns,
            });
        }
        select_best_fork(&metas, raw_steps).map(|(meta_idx, resume_idx)| (live_indices[meta_idx], resume_idx))
    }

    /// Rewinds to `entries[idx]` BEFORE moving it to the MRU position so a
    /// failed rewind never removes or orphans the entry (#1353).
    fn rewind_hit<T>(
        &mut self,
        idx: usize,
        rewind: impl FnOnce(C) -> Result<T>,
    ) -> Result<(T, InMemoryJudgeObserver, Sampler)> {
        let cp = self.entries[idx].checkpoint;
        let out = rewind(cp)?;
        let fork = self.entries.remove(idx);
        let (observer, sampler) = (fork.observer.clone(), fork.sampler.clone());
        self.entries.push(fork);
        Ok((out, observer, sampler))
    }

    /// Inserts `fork` as MRU and, while above `max_kept`, releases the oldest
    /// releasable leaf checkpoint BEFORE removing it so a failed release never
    /// orphans the evicted entry (#1353). `try_release(cp, force)` returns
    /// `None` if `cp` is currently non-releasable (and `!force`), or
    /// `Some(result)` after attempting release. On release failure, marks the
    /// entry `releasing = true` so lookups never rewind to it while future
    /// evictions retry releasing it and drain back down to `max_kept`.
    fn insert_and_evict(
        &mut self,
        fork: Fork<C>,
        max_kept: usize,
        mut try_release: impl FnMut(C, bool) -> Option<Result<()>>,
    ) -> Result<()> {
        self.entries.push(fork);
        while self.entries.len() > max_kept {
            let mut released_idx = None;
            // Retry any previously failed eviction first.
            if let Some(evict_idx) = self.entries.iter().position(|f| f.releasing) {
                let old_cp = self.entries[evict_idx].checkpoint;
                match try_release(old_cp, true) {
                    Some(Ok(())) => released_idx = Some(evict_idx),
                    Some(Err(err)) => {
                        self.entries[evict_idx].releasing = true;
                        return Err(err);
                    }
                    None => break,
                }
            } else {
                for evict_idx in 0..self.entries.len() {
                    let old_cp = self.entries[evict_idx].checkpoint;
                    if let Some(res) = try_release(old_cp, false) {
                        match res {
                            Ok(()) => {
                                released_idx = Some(evict_idx);
                                break;
                            }
                            Err(err) => {
                                self.entries[evict_idx].releasing = true;
                                return Err(err);
                            }
                        }
                    }
                }
            }
            let Some(evict_idx) = released_idx else {
                break;
            };
            self.entries.remove(evict_idx);
        }
        Ok(())
    }
}

struct ForkMeta<'a> {
    prefix: &'a [(u64, String)],
    requested_at_ns: u64,
    cluster_ns: u64,
}

/// Picks the cached fork covering the deepest reusable prefix of `raw_steps`.
/// A fork is reusable when `1 <= m < raw_steps.len()`,
/// `raw_steps[..m] == fork.prefix`, and either `fork.requested_at_ns == raw_steps[m].0`
/// (exact step boundary) or `fork.cluster_ns <= raw_steps[m].0` (earlier point
/// along the same prefix). Among reusable forks, prefers the one furthest along
/// in virtual time, breaking ties by prefix length then exact boundary match.
fn select_best_fork(
    forks: &[ForkMeta<'_>],
    raw_steps: &[(u64, String)],
) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize, (u64, usize, bool))> = None;
    for (idx, fork) in forks.iter().enumerate() {
        let m = fork.prefix.len();
        if m == 0 || m >= raw_steps.len() {
            continue;
        }
        if raw_steps[..m] != fork.prefix[..] {
            continue;
        }
        let target_ns = raw_steps[m].0;
        let exact = fork.requested_at_ns == target_ns;
        if !exact && fork.cluster_ns > target_ns {
            continue;
        }
        let rank = (fork.cluster_ns, m, exact);
        if best.is_none_or(|(_, _, b)| rank > b) {
            best = Some((idx, m, rank));
        }
    }
    best.map(|(idx, m, _)| (idx, m))
}

fn build_run_trace(
    cluster: &mut Cluster,
    reached_fork_boundary: bool,
    actual_fork_ns: u64,
    baseline_probe_counts: &[usize],
    observer: &mut InMemoryJudgeObserver,
) -> Result<RunTrace> {
    let captured = observer.take_trace().unwrap_or_default();
    let raw_nemesis = cluster.take_recorded_nemesis_faults();
    cluster.set_record_nemesis_faults(false);
    if !reached_fork_boundary {
        return Ok(RunTrace {
            reached_fork_boundary: false,
            actual_fork_ns,
            probes: Vec::new(),
            edges: Vec::new(),
            net_events: Vec::new(),
            nemesis_faults: Vec::new(),
            console_lines: Vec::new(),
            probes_truncated: false,
            edges_truncated: false,
            net_truncated: false,
            log_truncated: false,
        });
    }
    let nemesis_faults: Vec<(u64, BranchFault)> = raw_nemesis
        .into_iter()
        .filter(|(ns, _)| *ns >= actual_fork_ns)
        .filter_map(|(ns, kind)| BranchFault::from_fault_kind(&kind).map(|bf| (ns, bf)))
        .collect();
    let coverage = cluster.coverage()?;
    let mut probes: Vec<(u64, u16, String, u8)> = Vec::new();
    let mut edges: Vec<(u16, u64, u32)> = Vec::new();
    let mut probes_truncated = false;
    let mut edges_truncated = false;
    for (node, cov) in coverage.iter().enumerate() {
        let Some(cov) = cov else {
            continue;
        };
        if cov.stats.events_dropped > 0 || cov.stats.sites_full > 0 {
            probes_truncated = true;
        }
        if cov.stats.sancov_lost > 0 || cov.stats.modules_full > 0 {
            edges_truncated = true;
        }
        let node16 = node as u16;
        // Skip events already present in the probe log at trace activation so
        // pre-fork crossings stamped at `actual_fork_ns` are excluded (#1594).
        let skip_events = baseline_probe_counts.get(node).copied().unwrap_or(0);
        for ev in cov.events.iter().skip(skip_events) {
            if ev.time_ns < actual_fork_ns {
                continue;
            }
            let label = cov
                .sites
                .get(&ev.hash)
                .map(|s| s.label())
                .unwrap_or_else(|| format!("#{:016x}", ev.hash));
            probes.push((ev.time_ns, node16, label, ev.bucket));
        }
        // Active edge counters (and carried pre-fork edges) were zeroed at
        // `actual_fork_ns` (#1573), so every non-zero counter is a post-fork
        // hit, including wrapped 8-bit and previously-set Boolean counters.
        for (&module, counters) in &cov.edges {
            for (idx, &c) in counters.iter().enumerate() {
                if c != 0 {
                    edges.push((node16, module, idx as u32));
                }
            }
        }
    }
    // Stable sort by (time_ns, node) so per-node emission order on tied
    // timestamps is preserved for divergence diffing (#1575).
    probes.sort_by_key(|&(t, node, _, _)| (t, node));
    edges.sort_unstable();
    Ok(RunTrace {
        reached_fork_boundary: true,
        actual_fork_ns,
        probes,
        edges,
        net_events: captured.net_events,
        nemesis_faults,
        console_lines: captured.console_lines,
        probes_truncated,
        edges_truncated,
        net_truncated: captured.net_truncated,
        log_truncated: captured.log_truncated,
    })
}

impl WarmCluster {
    fn best_fork(&self, raw_steps: &[(u64, String)]) -> Option<(usize, usize)> {
        self.forks.best_fork(raw_steps)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "branch execution takes lineage, sampling, budget, trace, and trigger parameters"
    )]
    fn run(
        &mut self,
        raw_steps: &[(u64, String)],
        plan: ChoicePlan,
        sample_ns: Option<u64>,
        sancov_seen: bool,
        wall_timeout_ms: Option<u64>,
        budget_deadline_mono_ns: Option<u64>,
        capture_trace_from_ns: Option<u64>,
        trigger_probes: &[String],
        trigger_window: Option<(u64, u64)>,
    ) -> Result<RunResult> {
        let started = Instant::now();
        let now_mono = falsim_vmm::monotonic_now_ns();
        let (deadline, bounded_by_budget) = match effective_worker_deadline(
            wall_timeout_ms,
            budget_deadline_mono_ns,
            now_mono,
            started,
        ) {
            Some(v) => v,
            None => {
                // Global search `time_budget` already elapsed before this
                // worker began running the trial; return immediately without
                // starting guest execution.
                let (seed, schedule) = raw_steps
                    .last()
                    .and_then(|(_, j)| serde_json::from_str::<BranchConfig>(j).ok())
                    .map_or((0, 0), |b| (b.seed, b.schedule));
                return Ok(RunResult {
                    alternatives: Default::default(),
                    outcome: BranchOutcome {
                        interventions: Vec::new(),
                        seed,
                        schedule,
                        passed: false,
                        stop: ClusterStop::TimedOut,
                        cluster_ns: self.cluster.cluster_ns(),
                        cluster_step: self.cluster.cluster_step(),
                        wall_ms: 0,
                        rewind_us: 0,
                        pages_rewritten: 0,
                        failure_reasons: vec![crate::cluster::CLUSTER_WALL_TIMEOUT_REASON.into()],
                        depth: raw_steps.len().saturating_sub(1),
                        lineage: Vec::new(),
                        features: 0,
                        new_features: 0,
                        corpus_entry: None,
                        at_ms: 0,
                        budget_cutoff: true,
                        error: None,
                        max_probes: BTreeMap::new(),
                    },
                    coverage: RunCoverage::default(),
                    trace: None,
                    executed_steps: Some(0),
                    source_inputs: Vec::new(),
                });
            }
        };
        let steps: Vec<(u64, BranchConfig)> = raw_steps
            .iter()
            .map(|(at, json)| Ok((*at, serde_json::from_str(json)?)))
            .collect::<Result<_>>()
            .context("decoding explore branch config")?;
        let eff_trigger_window = trigger_window.unwrap_or((self.root_ns, u64::MAX));
        let syscall_trigger_patterns: Vec<String> = trigger_probes
            .iter()
            .filter_map(|p| p.trim().strip_prefix("syscall:"))
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect();
        let resume = if matches!(plan.mode, ChoiceMode::Resume) {
            let selected = plan.choices.last().context("missing sibling selection")?;
            Some(
                self.parked
                    .iter()
                    .rposition(|p| {
                        p.key == selected.checkpoint && p.depth + 1 == plan.choices.len()
                    })
                    .context("missing live alternative checkpoint on owning worker")?,
            )
        } else {
            None
        };
        let kept = (resume.is_none() && steps.len() > 1)
            .then(|| self.best_fork(raw_steps))
            .flatten()
            .filter(|&(i, _)| {
                capture_trace_from_ns.is_none_or(|t| self.forks.entries[i].cluster_ns <= t)
                    && self.forks.entries[i].observer.has_compatible_syscall_watch(
                        &syscall_trigger_patterns,
                        eff_trigger_window,
                    )
            });

        let t_rewind = Instant::now();
        let observed = &mut self.unfinished;
        let (stats, mut observer, mut sampler, start_idx) = if let Some(idx) = resume {
            let parked = &self.parked[idx];
            let stats = self.cluster.rewind(parked.checkpoint)?;
            observed
                .choices
                .extend_from_slice(&plan.choices[..parked.depth]);
            (
                stats,
                parked.observer.clone(),
                parked.sampler.clone(),
                parked.applied,
            )
        } else {
            match kept {
                Some((i, resume_idx)) => {
                    // Start from the deepest cached prefix checkpoint on this
                    // worker and promote it to most recently used.
                    let cluster = &mut self.cluster;
                    let (stats, observer, sampler) =
                        self.forks.rewind_hit(i, |cp| cluster.rewind(cp))?;
                    (stats, observer, sampler, resume_idx)
                }
                None => {
                    let stats = if self.at_root {
                        self.at_root = false;
                        falsim_vmm::cluster::RewindStats::default()
                    } else {
                        let root = self
                            .root
                            .context("cannot rewind one-shot WarmCluster without a root checkpoint")?;
                        self.cluster.rewind(root)?
                    };
                    (
                        stats,
                        self.root_observer.clone_for_branch(),
                        Sampler::new(self.edge_buckets, self.edge_node_mask.clone()),
                        0,
                    )
                }
            }
        };
        // Rewind off the old leaf before releasing it. Keep the handle until
        // release succeeds so a failed release can be retried.
        while self.parked.len() > resume.map_or(0, |i| i + 1) {
            let old = self.parked.last().expect("parked leaf");
            self.cluster.release_checkpoint(old.checkpoint)?;
            self.parked.pop();
        }
        // Keep just the executed prefix for a recoverable worker error.
        observed.audits.clone_from(&observer.audits.calls);
        let mut trial = alternatives::Trial {
            bounded_by_budget,
            deadline,
            plan,
            observed,
            stack: &mut self.parked,
            steps: raw_steps,
            applied: start_idx,
        };
        if resume.is_some() {
            service_warm_guest_control(
                &mut self.cluster,
                &mut observer,
                &self.node_names,
                &self.node_meta,
                Some((&mut trial, &sampler)),
                None,
            )?;
        }
        let any_edge_enabled =
            self.edge_node_mask.is_empty() || self.edge_node_mask.iter().any(|&on| on);
        let full_sample = effective_branch_sample_ns(
            self.always_sample,
            any_edge_enabled,
            &mut self.sancov_sampling,
            sample_ns,
            sancov_seen,
        )
        .is_some();
        let rewind_us = t_rewind.elapsed().as_micros() as u64;
        self.cluster.set_record_nemesis_faults(false);
        if trigger_window.is_some() {
            observer.probe_trace.get_or_insert_default();
        }
        observer.configure_syscall_trigger_watch(
            &syscall_trigger_patterns,
            eff_trigger_window,
            &self.cluster,
        )?;
        let mut trace_enabled = false;
        let mut actual_fork_ns = capture_trace_from_ns.unwrap_or(0);
        let mut baseline_probe_counts: Vec<usize> = Vec::new();
        let activate_trace = |cluster: &mut Cluster,
                              observer: &mut InMemoryJudgeObserver,
                              trace_enabled: &mut bool,
                              actual_fork_ns: &mut u64,
                              baseline_probe_counts: &mut Vec<usize>|
         -> Result<()> {
            let now_ns = cluster.cluster_ns();
            *actual_fork_ns = now_ns;
            *baseline_probe_counts = cluster
                .coverage()?
                .into_iter()
                .map(|c| c.map_or(0, |cov| cov.events.len()))
                .collect();
            cluster.clear_edge_counters_for_trace()?;
            cluster.set_record_nemesis_faults(true);
            observer.enable_trace(now_ns);
            *trace_enabled = true;
            Ok(())
        };
        let mut outcome = None;
        let mut executed_steps = start_idx;
        for (step_idx, (at_ns, branch)) in steps.iter().enumerate().skip(start_idx) {
            if let Some(trace_ns) = capture_trace_from_ns
                && !trace_enabled
                && self.cluster.cluster_ns() >= trace_ns
            {
                activate_trace(
                    &mut self.cluster,
                    &mut observer,
                    &mut trace_enabled,
                    &mut actual_fork_ns,
                    &mut baseline_probe_counts,
                )?;
            }
            if *at_ns > self.cluster.cluster_ns() {
                if let Some(trace_ns) = capture_trace_from_ns
                    && !trace_enabled
                    && trace_ns < *at_ns
                {
                    let pre = run_sampled(
                        &mut self.cluster,
                        &mut observer,
                        &self.node_names,
                        &self.node_meta,
                        &mut sampler,
                        &mut trial,
                        sample_ns,
                        full_sample,
                        Some(trace_ns),
                        deadline,
                    )?;
                    if pre.stop != ClusterStop::Paused {
                        outcome = Some(pre);
                        break;
                    }
                    activate_trace(
                        &mut self.cluster,
                        &mut observer,
                        &mut trace_enabled,
                        &mut actual_fork_ns,
                        &mut baseline_probe_counts,
                    )?;
                }
                let out = run_sampled(
                    &mut self.cluster,
                    &mut observer,
                    &self.node_names,
                    &self.node_meta,
                    &mut sampler,
                    &mut trial,
                    sample_ns,
                    full_sample,
                    Some(*at_ns),
                    deadline,
                )?;
                if out.stop != ClusterStop::Paused {
                    outcome = Some(out);
                    break;
                }
            }
            if self.root.is_some()
                && capture_trace_from_ns.is_none()
                && step_idx >= 1
                && trial.observed.reusable_prefix()
                && observer.audits.calls.is_empty()
                && !self.forks.has_exact(&raw_steps[..step_idx], *at_ns)
            {
                Self::keep_fork(
                    &mut self.cluster,
                    &mut self.forks,
                    &self.root_vm_gens,
                    raw_steps[..step_idx].to_vec(),
                    *at_ns,
                    &observer,
                    &sampler,
                )?;
            }
            if let Some(trace_ns) = capture_trace_from_ns
                && !trace_enabled
                && self.cluster.cluster_ns() >= trace_ns
            {
                activate_trace(
                    &mut self.cluster,
                    &mut observer,
                    &mut trace_enabled,
                    &mut actual_fork_ns,
                    &mut baseline_probe_counts,
                )?;
            }
            // Deliver committed immediate and zero-delay branch fault events to
            // `observer` so both lifecycle tracking (#1560) and divergence
            // diffing (#1552) observe the exact branching fault, enforcing the
            // effective trial/budget wall deadline on any lazy restart template
            // boot before mutating cluster state. Filter faults against
            // `branch.fault_window.end` at the actual cluster virtual time here
            // (and identically in `record_failing_lineage`) so legacy recorded
            // `ApplyBranch` replays stay bit-for-bit unchanged (#8281, #8288).
            let effective_branch = filter_branch_for_quiesce(branch, self.cluster.cluster_ns());
            if let Some(timed_out) = self
                .cluster
                .branch_in_place_observed_with_deadline(&effective_branch, &mut observer, deadline)?
            {
                outcome = Some(timed_out);
                break;
            }
            executed_steps = step_idx + 1;
            trial.applied = executed_steps;
        }
        let outcome = match outcome {
            Some(o) => o,
            None => {
                if let Some(trace_ns) = capture_trace_from_ns
                    && !trace_enabled
                {
                    if trace_ns > self.cluster.cluster_ns() {
                        let pre = run_sampled(
                            &mut self.cluster,
                            &mut observer,
                            &self.node_names,
                            &self.node_meta,
                            &mut sampler,
                            &mut trial,
                            sample_ns,
                            full_sample,
                            Some(trace_ns),
                            deadline,
                        )?;
                        if pre.stop != ClusterStop::Paused {
                            outcome = Some(pre);
                        }
                    }
                    if outcome.is_none() {
                        activate_trace(
                            &mut self.cluster,
                            &mut observer,
                            &mut trace_enabled,
                            &mut actual_fork_ns,
                            &mut baseline_probe_counts,
                        )?;
                    }
                }
                match outcome {
                    Some(o) => o,
                    None => run_sampled(
                        &mut self.cluster,
                        &mut observer,
                        &self.node_names,
                        &self.node_meta,
                        &mut sampler,
                        &mut trial,
                        sample_ns,
                        full_sample,
                        None,
                        deadline,
                    )?,
                }
            }
        };
        let wall_ms = started.elapsed().as_millis() as u64;

        let mut failure_reasons = Vec::new();
        for (idx, (name, role)) in self.node_meta.iter().enumerate() {
            let assertions = std::mem::take(&mut observer.failed_assertions[idx]);
            let verdict = judge_cluster_node_with_assertions(
                *role,
                self.stop_when,
                outcome.stop,
                observer.statuses[idx],
                outcome.nodes[idx].crashed,
                assertions,
            );
            if let Verdict::Failed { reasons } = &verdict {
                for r in reasons {
                    failure_reasons.push(format!("node {name}: {}", format_reason(r)));
                }
            }
        }
        append_cluster_stop_failure(outcome.stop, self.stop_when, &mut failure_reasons);
        if let Some(prefix) = trial.plan.recovery_prefix {
            prefix.confirm(observer.signals())?;
        }
        if let Some(at) = self.cluster.switch_config().recovery_at_ns {
            trial.observed.recovery_prefix = crate::recovery::check_prefix(
                at,
                &outcome,
                observer.signals(),
                !(bounded_by_budget && outcome.stop == ClusterStop::TimedOut),
                &mut failure_reasons,
            );
        }
        // A campaign cutoff can interrupt a healthy operation. Report
        // outstanding gates separately from reproducible guest failures. A
        // fail-fast violation also stops the run before its driver can resolve
        // what it armed, and is the failure to report.
        if !(bounded_by_budget && outcome.stop == ClusterStop::TimedOut)
            && !observer.should_stop_ltl_fail_fast()
        {
            observer.interventions.check(&mut failure_reasons);
        }
        observer.audits.check(&mut failure_reasons);
        if let Some(expected) = &trial.plan.audits {
            if matches!(trial.plan.mode, ChoiceMode::Replay) {
                anyhow::ensure!(
                    observer.audits.calls == *expected,
                    "replayed audit evidence differs from the reproducer"
                );
            } else if observer.audits.calls.len() != expected.len() {
                trial.observed.mismatch = true;
            }
        }
        trial.observed.interrupted_audit = observer.audits.interrupted.take();
        trial.observed.audits = std::mem::take(&mut observer.audits.calls);
        let budget_cutoff = matches!(
            outcome.stop,
            ClusterStop::MaxVirtualTime | ClusterStop::TimedOut
        );
        let ltl_results = observer.finalize_ltl_with_cutoff(outcome.cluster_ns, budget_cutoff);
        for res in &ltl_results {
            let entry = observer
                .properties
                .entry(res.id.clone())
                .or_insert(PropertyBranchObs {
                    kind: falsim_trace::sdk::PropertyKind::Ltl,
                    must_hit: res.has_implication && res.require_antecedent,
                    registered: true,
                    hits: 0,
                    true_hits: 0,
                    false_hits: 0,
                    inconclusive_hits: 0,
                });
            // Hits always mean antecedent hits. A branch whose formula never
            // produced the implication must not make up for one that did.
            entry.hits = entry.hits.saturating_add(res.antecedent_hits);
            if res.status == falsim_trace::ltl::LtlPropertyStatus::Pass {
                entry.true_hits = entry.true_hits.saturating_add(1);
            } else if res.status == falsim_trace::ltl::LtlPropertyStatus::Inconclusive {
                entry.inconclusive_hits = entry.inconclusive_hits.saturating_add(1);
            }
            if !res.violations.is_empty() {
                entry.false_hits = entry.false_hits.saturating_add(res.violations.len() as u64);
                for v in &res.violations {
                    failure_reasons.push(v.to_string());
                }
            }
        }
        let ltl_obligations = observer.drain_ltl_obligations();
        let ltl_triggers = observer.drain_ltl_triggers();
        let trace = match capture_trace_from_ns {
            Some(_) => Some(build_run_trace(
                &mut self.cluster,
                trace_enabled,
                actual_fork_ns,
                &baseline_probe_counts,
                &mut observer,
            )?),
            None => None,
        };
        let t_finish = falsim_vmm::profile_stats::enabled().then(Instant::now);
        let watched_syscall_hits = observer.syscall_trigger_hits();
        let mut coverage = sampler.finish(
            &self.cluster,
            &observer.lifecycle_resets,
            trigger_probes,
            trial.observed.trigger_window(eff_trigger_window),
            &watched_syscall_hits,
            observer.probe_trace.as_ref(),
        )?;
        if let Some(trace) = observer.probe_trace.take() {
            coverage.probe_pairs = trace.pairs(&observer.lifecycle_resets);
        }
        coverage.edge_pauses = coverage.edge_pauses.saturating_sub(self.root_edge_pauses);
        coverage.sched_fuzz_events = coverage
            .sched_fuzz_events
            .saturating_sub(self.root_sched_fuzz_baseline);
        let branch_max_probes = extract_branch_max_probes(&coverage.max_values, &coverage.names);
        for g in observer.guidance.values() {
            coverage
                .max_values
                .push((g.node, guidance_hash(&g.id), g.best_score, g.at_ns));
            coverage.guidance.push(g.clone());
        }
        coverage
            .properties
            .extend(observer.properties.iter().map(|(k, v)| (k.clone(), v.clone())));
        for ob in ltl_obligations {
            coverage.features.push((
                Feature {
                    node: 0,
                    point: Point::LtlObligation {
                        property_hash: ob.property_hash,
                        obligation_hash: ob.obligation_hash,
                    },
                    bucket: 1,
                },
                ob.at_ns,
            ));
        }
        for trig in ltl_triggers {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            std::hash::Hash::hash("ltl_trigger", &mut h);
            std::hash::Hash::hash(&trig.property_id, &mut h);
            std::hash::Hash::hash(&trig.scenario, &mut h);
            let probe_hash = std::hash::Hasher::finish(&h);
            coverage.trigger_hits.push((0, probe_hash, 1, trig.at_ns));
        }
        if let Some(t) = t_finish {
            falsim_vmm::profile_stats::add(
                &falsim_vmm::profile_stats::STATS.finish_ns,
                t.elapsed().as_nanos() as u64,
            );
        }
        self.sancov_sampling
            .record_run_signals(&coverage.stats, coverage.saw_state_slots);
        let executed_len = executed_steps.min(steps.len());
        let (seed, schedule) = executed_len
            .checked_sub(1)
            .and_then(|i| steps.get(i))
            .or_else(|| steps.first())
            .map_or((0, 0), |(_, b)| (b.seed, b.schedule));
        if !matches!(trial.plan.mode, ChoiceMode::Seed)
            && trial.observed.choices.len() < trial.plan.choices.len()
            && !(bounded_by_budget && outcome.stop == ClusterStop::TimedOut)
        {
            anyhow::ensure!(
                matches!(trial.plan.mode, ChoiceMode::Reduce),
                "run ended before consuming all exploration alternatives"
            );
            trial.observed.mismatch = true;
        }
        trial.observed.virtual_endpoint = self.stop_when == StopWhen::All;
        self.cluster.verify_base_disks()?;
        let source_inputs = if !failure_reasons.is_empty() {
            self.cluster.commit_source_inputs()?;
            self.cluster.source_inputs()?
        } else {
            Vec::new()
        };
        Ok(RunResult {
            alternatives: std::mem::take(trial.observed),
            outcome: BranchOutcome {
                interventions: observer.interventions.records(),
                seed,
                schedule,
                passed: failure_reasons.is_empty(),
                stop: outcome.stop,
                cluster_ns: outcome.cluster_ns,
                cluster_step: outcome.cluster_step,
                wall_ms,
                rewind_us,
                pages_rewritten: stats.pages_rewritten,
                failure_reasons,
                depth: executed_len.saturating_sub(1),
                lineage: Vec::new(),
                features: coverage.total_features(),
                new_features: 0,
                corpus_entry: None,
                at_ms: 0,
                budget_cutoff: bounded_by_budget && outcome.stop == ClusterStop::TimedOut,
                error: None,
                max_probes: branch_max_probes,
            },
            coverage,
            trace,
            executed_steps: Some(executed_len),
            source_inputs,
        })
    }
}

pub(crate) mod order;
mod verification;
pub use verification::{FailureVerification, ShardVerification};
mod warm_cache;
pub(crate) use warm_cache::{has_warm_roots, scan_warm_roots};

const WARM_ROOT_CACHE_VERSION: u32 = 2;
static WARM_ROOT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WarmRootMeta {
    version: u32,
    cache_key: String,
    /// BLAKE3 hex digest of the keyframe, cryptographically binding the persisted
    /// observer metadata and cluster keyframe together (#3001).
    kf_blake3: String,
    root_ns: u64,
    always_sample: bool,
    statuses: Vec<Option<i32>>,
    failed_assertions: Vec<Vec<falsim_trace::verdict::FailedAssertion>>,
    lifecycle_resets: Vec<(u64, usize, LifecycleResetKind)>,
    node_slice_ns: Vec<u64>,
    #[serde(default)]
    node_source_roots: Vec<Option<falsim_store::Hash>>,
    #[serde(default)]
    node_source_inputs: Vec<Option<falsim_store::Hash>>,
    #[serde(default)]
    guidance: Vec<GuidanceBranchObs>,
    #[serde(default)]
    properties: BTreeMap<String, PropertyBranchObs>,
    #[serde(default)]
    edge_pauses: u64,
    #[serde(default)]
    sched_fuzz_events: u64,
    #[serde(default)]
    signals: Vec<falsim_vmm::control::ControlSignal>,
    #[serde(default)]
    sim_events: crate::guest_ltl::SimEventLog,
    #[serde(default)]
    guest_ltl: crate::guest_ltl::GuestLtlTracker,
}

/// Envelope for the observer column, verifying that observer metadata was not
/// truncated or corrupted before trusting verdict/status fields (#3001).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct WarmRootEnvelope {
    payload_json: String,
    payload_blake3: String,
}

impl WarmRootEnvelope {
    fn seal(meta: &WarmRootMeta) -> Result<Vec<u8>> {
        let payload_json =
            serde_json::to_string(meta).context("encoding warm-root metadata payload")?;
        let payload_blake3 = blake3::hash(payload_json.as_bytes()).to_hex().to_string();
        serde_json::to_vec(&Self {
            payload_json,
            payload_blake3,
        })
        .context("encoding warm-root metadata envelope")
    }

    fn open(bytes: &[u8]) -> Result<WarmRootMeta> {
        let env: Self =
            serde_json::from_slice(bytes).context("decoding warm-root metadata envelope")?;
        let actual = blake3::hash(env.payload_json.as_bytes()).to_hex().to_string();
        if actual != env.payload_blake3 {
            bail!("warm-root metadata digest mismatch");
        }
        serde_json::from_str(&env.payload_json).context("decoding warm-root metadata payload")
    }
}

/// Creates a private (`0700` on Unix) directory under `parent`, failing on
/// collisions and retrying with a fresh suffix so we never reuse or adopt an
/// existing directory (#3004).
fn create_private_unique_dir(parent: &Path, prefix: &str) -> Result<PathBuf> {
    ensure_private_dir(parent)?;
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    for _ in 0..64 {
        let seq = WARM_ROOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!("{prefix}-{pid}-{nanos:x}-{seq}"));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("creating private directory {}", candidate.display())
                });
            }
        }
    }
    bail!(
        "exhausted retries creating unique private directory under {}",
        parent.display()
    )
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .with_context(|| format!("creating private directory {}", dir.display()))
}

/// Returns a content digest for `path` without copying it.
///
/// Content-addressed OCI blobs under `blobs/sha256/<64-hex>` are immutable by
/// construction; derive their `[u8; 32]` key directly from the filename once
/// verified present instead of re-reading them on every run.
fn input_digest_cached(
    path: &Path,
    memo: &mut HashMap<PathBuf, [u8; 32]>,
) -> Result<[u8; 32]> {
    if let Some(&h) = memo.get(path) {
        return Ok(h);
    }
    let hash = if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && name.len() == 64
        && name
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && path
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|p| p == "sha256")
        && path
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .is_some_and(|p| p == "blobs")
        && std::fs::metadata(path).is_ok_and(|m| m.is_file())
    {
        blake3::derive_key("falsim-content-addressed-sha256-v1", name.as_bytes())
    } else {
        hash_file_once(path)?
    };
    memo.insert(path.to_path_buf(), hash);
    Ok(hash)
}

type NodeInputDigests = ([u8; 32], Option<[u8; 32]>, Option<[u8; 32]>, Vec<[u8; 32]>);

/// Computes the warm-root cache key directly from the configured input paths
/// without copying external files into temporary directories.
fn prepare_warm_root_cache_key(
    base_config: &ClusterConfig,
    root_until_ns: u64,
    warm_until_signal: Option<&str>,
) -> Result<(ClusterConfig, String)> {
    let mut cfg = base_config.clone();
    let mut input_memo: HashMap<PathBuf, [u8; 32]> = HashMap::new();
    let mut disk_memo: HashMap<PathBuf, [u8; 32]> = HashMap::new();
    let mut node_digests: Vec<NodeInputDigests> = Vec::with_capacity(cfg.nodes.len());

    for node in &mut cfg.nodes {
        let kh = input_digest_cached(&node.config.kernel, &mut input_memo)?;

        let ih = if let Some(img) = node.config.image.as_ref() {
            Some(input_digest_cached(img, &mut input_memo)?)
        } else if let Some(root_blk) = node.config.root_blk.as_ref() {
            // For `root_blk` (e.g. `nbd+unix://` immutable CladeFS snapshot or
            // block device), hash the pinned `root_blk_hash` identity directly
            // so we never scan a lazily-paged snapshot upfront.
            let id_bytes = node
                .config
                .root_blk_hash
                .as_deref()
                .map(str::as_bytes)
                .unwrap_or_else(|| root_blk.as_os_str().as_encoded_bytes());
            let mut h = blake3::Hasher::new();
            h.update(b"falsim-root-blk-digest-v1:");
            h.update(id_bytes);
            Some(*h.finalize().as_bytes())
        } else {
            None
        };

        let dh = if let Some(disk_img) = node.config.disk_image.as_ref() {
            if let Some(pinned) = node.config.disk_image_hash {
                Some(pinned)
            } else {
                let actual = hash_file_cached(disk_img, &mut disk_memo)?;
                node.config.disk_image_hash = Some(actual);
                Some(actual)
            }
        } else {
            None
        };

        let mut layers = Vec::with_capacity(node.config.layers.len());
        for path in &node.config.layers {
            layers.push(input_digest_cached(path, &mut input_memo)?);
        }
        node_digests.push((kh, ih, dh, layers));
    }

    let key = warm_root_cache_key_with_digests(
        &cfg,
        root_until_ns,
        warm_until_signal,
        &node_digests,
    )?;
    Ok((cfg, key))
}

fn hash_file_once(path: &Path) -> Result<[u8; 32]> {
    crate::image::hash_file_bytes(path)
        .with_context(|| format!("hashing {} for warm-root digest check", path.display()))
}

fn hash_file_cached(
    path: &Path,
    memo: &mut HashMap<PathBuf, [u8; 32]>,
) -> Result<[u8; 32]> {
    if let Some(&h) = memo.get(path) {
        return Ok(h);
    }
    let hash = hash_file_once(path)?;
    memo.insert(path.to_path_buf(), hash);
    Ok(hash)
}

fn warm_root_cache_key_with_digests(
    base_config: &ClusterConfig,
    root_until_ns: u64,
    warm_until_signal: Option<&str>,
    node_digests: &[NodeInputDigests],
) -> Result<String> {
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-warm-root-v");
    h.update(&WARM_ROOT_CACHE_VERSION.to_le_bytes());
    h.update(std::env::consts::OS.as_bytes());
    h.update(&[0]);
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(&[0]);
    h.update(&root_until_ns.to_le_bytes());
    if let Some(sig) = warm_until_signal {
        h.update(b"warm-until-signal");
        h.update(&(sig.len() as u64).to_le_bytes());
        h.update(sig.as_bytes());
    }
    h.update(&base_config.slice_ns.to_le_bytes());
    h.update(&bincode::serialize(&base_config.stop_when)?);
    h.update(&bincode::serialize(&base_config.max_virtual_ns)?);
    h.update(&bincode::serialize(&base_config.stop_at_step)?);
    h.update(serde_json::to_string(&base_config.network)?.as_bytes());
    h.update(&falsim_vmm::pv::CLUSTER_EXITS_CLOCK_STRIDE.to_le_bytes());
    h.update(&falsim_vmm::pv::TRACE_FLAG_BUFFER_SWITCH.to_le_bytes());
    h.update(&falsim_vmm::pv::TRACE_FLAG_FAST_VIRTIO.to_le_bytes());
    h.update(&falsim_vmm::pv::TRACE_FLAG_SHARED_TIMER.to_le_bytes());
    h.update(&falsim_vmm::pv::TRACE_FLAG_BUFFER_EVENTS.to_le_bytes());
    if base_config.network.sched_fuzz_ppm > 0 {
        h.update(&falsim_vmm::pv::TRACE_FLAG_SCHED_FUZZ.to_le_bytes());
    }
    #[cfg(target_arch = "aarch64")]
    h.update(&falsim_vmm::pv::TRACE_FLAG_DEFERRED_IRQ.to_le_bytes());
    if base_config
        .nodes
        .iter()
        .any(|n| n.config.cpu == CpuModel::Host)
    {
        h.update(b"host-cpu-fp");
        h.update(&falsim_vmm::host_cpu_fingerprint()?);
    }

    h.update(&(base_config.nodes.len() as u64).to_le_bytes());
    for (node, (kh, ih, dh, layers)) in base_config.nodes.iter().zip(node_digests.iter()) {
        // Normalize host-specific input file paths before serializing `node`
        // because exact content digests (`kh`, `ih`, `dh`) uniquely identify
        // those inputs independently of their host path.
        let mut norm = node.clone();
        if let Some(sources) = &mut norm.config.sources {
            *sources = falsim_vmm::source_fs::SourceConfig::recorded(PathBuf::new(), sources.root);
        }
        norm.config.kernel = PathBuf::new();
        norm.config.image = norm.config.image.as_ref().map(|_| PathBuf::new());
        if !layers.is_empty() {
            norm.config.layers.clear();
            h.update(b"falsim-erofs-layers");
            h.update(&bincode::serialize(layers)?);
        }
        norm.config.root_blk = norm.config.root_blk.as_ref().map(|_| PathBuf::new());
        norm.config.disk_image = norm.config.disk_image.as_ref().map(|_| PathBuf::new());
        norm.config.disk_image_hash = *dh;
        h.update(&bincode::serialize(&norm)?);
        h.update(kh);
        if let Some(img_h) = ih {
            h.update(&[1]);
            h.update(img_h);
        } else {
            h.update(&[0]);
        }
        if let Some(disk_h) = dh {
            h.update(&[1]);
            h.update(disk_h);
        } else {
            h.update(&[0]);
        }
    }
    Ok(h.finalize().to_hex().to_string())
}

/// Computes a content-addressed BLAKE3 key covering every VM, kernel, initrd,
/// image, disk, network, and scheduling input that determines the warm root at
/// `root_until_ns`.
#[cfg(test)]
fn warm_root_cache_key(base_config: &ClusterConfig, root_until_ns: u64) -> Result<String> {
    warm_root_cache_key_with_signal(base_config, root_until_ns, None)
}

#[cfg(test)]
fn warm_root_cache_key_with_signal(
    base_config: &ClusterConfig,
    root_until_ns: u64,
    warm_until_signal: Option<&str>,
) -> Result<String> {
    let (_cfg, key) =
        prepare_warm_root_cache_key(base_config, root_until_ns, warm_until_signal)?;
    Ok(key)
}

/// Publish the observer state and keyframe atomically after flushing all
/// referenced pages and VirtioFS observed input layers to the shared store.
fn save_warm_root(
    cluster: &mut Cluster,
    root_observer: &InMemoryJudgeObserver,
    always_sample: bool,
    node_source_roots: &[Option<falsim_store::Hash>],
    dir: &Path,
    cache_key: &str,
) -> Result<()> {
    cluster
        .commit_source_inputs()
        .context("committing warm-root VirtioFS inputs")?;
    let node_source_inputs = cluster
        .source_inputs()
        .context("reading warm-root VirtioFS inputs")?;
    let mut store = falsim_store::Store::open(&cluster_chunks_dir(dir))
        .context("opening warm-root page store")?;
    let node_parents = vec![None; root_observer.statuses.len()];
    let mut pages = crate::keyframes::StorePages(&mut store);
    let kf = cluster
        .keyframe(&mut pages, None, &node_parents)
        .context("capturing warm-root cluster keyframe")?;
    store.sync().context("syncing warm-root page store")?;
    let keyframe =
        crate::cluster::encode_keyframe(&kf).context("encoding warm-root cluster keyframe")?;
    let meta = WarmRootMeta {
        version: WARM_ROOT_CACHE_VERSION,
        cache_key: cache_key.to_string(),
        kf_blake3: blake3::hash(&keyframe).to_hex().to_string(),
        root_ns: cluster.cluster_ns(),
        always_sample,
        statuses: root_observer.statuses.clone(),
        failed_assertions: root_observer.failed_assertions.clone(),
        lifecycle_resets: root_observer.lifecycle_resets.clone(),
        node_slice_ns: root_observer.node_slice_ns().to_vec(),
        node_source_roots: node_source_roots.to_vec(),
        node_source_inputs,
        guidance: root_observer.guidance.values().cloned().collect(),
        properties: root_observer.properties.clone(),
        edge_pauses: cluster.total_edge_pauses().unwrap_or(0),
        sched_fuzz_events: cluster.total_sched_fuzz_events().unwrap_or(0),
        signals: root_observer.signals().to_vec(),
        sim_events: root_observer.sim_events_snapshot(),
        guest_ltl: root_observer.guest_ltl_snapshot(),
    };
    warm_cache::publish(dir, cache_key, &WarmRootEnvelope::seal(&meta)?, &keyframe)
}

enum WarmRootLoadError {
    /// Verified cache integrity/compatibility failure (metadata, digest, key,
    /// version, keyframe, or page store corrupt/missing); safe to evict.
    Corrupt(anyhow::Error),
    /// Host/hypervisor runtime failure (VM allocation, KVM/HVF error, OOM);
    /// must NOT evict a healthy shared cache entry (#3023).
    Runtime(anyhow::Error),
}

impl WarmRootLoadError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Corrupt(e) | Self::Runtime(e) => e,
        }
    }
}

/// True when an error reflects a transient host OS resource or permission
/// condition (e.g. `EMFILE`, `ENFILE`, `ENOMEM`, `EACCES`) that must NOT cause
/// eviction of a healthy shared warm-root cache entry (#3037).
fn is_transient_host_io_error(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::OutOfMemory
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::Interrupted
            ) {
                return true;
            }
            #[cfg(unix)]
            if matches!(
                io_err.raw_os_error(),
                Some(
                    libc::EMFILE
                        | libc::ENFILE
                        | libc::ENOMEM
                        | libc::EAGAIN
                        | libc::EACCES
                        | libc::EPERM
                )
            ) {
                return true;
            }
        }
    }
    let msg = format!("{err:#}");
    msg.contains("Too many open files")
        || msg.contains("Cannot allocate memory")
        || msg.contains("Permission denied")
}

/// True when an error (including one propagated across an HVF child-worker IPC
/// boundary where the child opened the page store directly) indicates a
/// verified page-store integrity/corruption failure rather than a host runtime
/// failure (#3037).
fn is_store_integrity_error(err: &anyhow::Error) -> bool {
    if is_transient_host_io_error(err) {
        return false;
    }
    let msg = format!("{err:#}");
    msg.contains("in the store is damaged")
        || msg.contains("is not in the store")
        || msg.contains("bytes, expected")
        || msg.contains("zstd")
        || msg.contains("failed to fill whole buffer")
        || msg.contains("unexpected end of file")
}

fn classify_cache_io_err(err: anyhow::Error) -> WarmRootLoadError {
    if is_transient_host_io_error(&err) {
        WarmRootLoadError::Runtime(err)
    } else {
        WarmRootLoadError::Corrupt(err)
    }
}

struct TrackingReadPages<'a> {
    store: &'a falsim_store::Store,
    store_failed: &'a AtomicBool,
    fork_images: Option<&'a falsim_vmm::memory::ForkImages>,
}

impl falsim_vmm::snapshot::Pages for TrackingReadPages<'_> {
    fn put_all(&mut self, _pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
        bail!("warm-root page store is read-only")
    }

    fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()> {
        match self.store.get(hash, out) {
            Ok(()) => Ok(()),
            Err(e) => {
                if !is_transient_host_io_error(&e) {
                    self.store_failed.store(true, Ordering::Relaxed);
                }
                Err(e)
            }
        }
    }

    fn get_many(&self, requests: &mut [(&[u8; 32], &mut [u8])]) -> Result<()> {
        match self.store.get_many(requests) {
            Ok(()) => Ok(()),
            Err(e) => {
                if !is_transient_host_io_error(&e) {
                    self.store_failed.store(true, Ordering::Relaxed);
                }
                Err(e)
            }
        }
    }

    fn store_path(&self) -> Option<&Path> {
        Some(self.store.path())
    }

    fn fork_images(&self) -> Option<&falsim_vmm::memory::ForkImages> {
        self.fork_images
    }
}

/// Restores a [`WarmCluster`] from a previously saved warm-root directory,
/// failing closed on any version, key, metadata, keyframe, or store error, and
/// distinguishing cache integrity failures from host/hypervisor runtime errors
/// (#3023, #3035, #3037).
fn load_warm_root(
    config: ClusterConfig,
    entry_dir: &Path,
    expected_key: &str,
    edge_buckets: EdgeBuckets,
    edge_node_mask: Vec<bool>,
) -> std::result::Result<(WarmCluster, u64), WarmRootLoadError> {
    load_warm_root_with_mode(
        config,
        entry_dir,
        expected_key,
        edge_buckets,
        edge_node_mask,
        DirtyLog::On,
        true,
    )
}

fn load_warm_root_with_mode(
    mut config: ClusterConfig,
    entry_dir: &Path,
    expected_key: &str,
    edge_buckets: EdgeBuckets,
    edge_node_mask: Vec<bool>,
    dirty_log: DirtyLog,
    take_root_checkpoint: bool,
) -> std::result::Result<(WarmCluster, u64), WarmRootLoadError> {
    let boot_started = Instant::now();
    let stop_when = config.stop_when;
    let node_meta: Vec<(String, NodeRole)> = config
        .nodes
        .iter()
        .map(|n| (n.name.clone(), n.role))
        .collect();

    let (observer, keyframe) =
        warm_cache::read(entry_dir, expected_key).map_err(classify_cache_io_err)?;
    let (meta, mut kf) =
        warm_cache::decode(expected_key, &observer, &keyframe, Some(node_meta.len()))
            .map_err(WarmRootLoadError::Corrupt)?;
    // Verify and rebind VirtioFS source inputs before restoring so host edits
    // trigger a clean cache miss and each worker starts on its own branch.
    for (node_cfg, (saved_root, saved_inputs)) in config.nodes.iter_mut().zip(
        meta.node_source_roots
            .iter()
            .zip(meta.node_source_inputs.iter()),
    ) {
        match (
            node_cfg.config.sources.as_mut(),
            saved_root,
            saved_inputs,
        ) {
            (None, None, None) => {}
            (Some(sources), Some(s_root), Some(s_inputs)) => {
                if sources.root != *s_root {
                    return Err(WarmRootLoadError::Corrupt(anyhow!(
                        "warm-root VirtioFS boot root mismatch"
                    )));
                }
                match sources.matches_snapshot(*s_root, *s_inputs) {
                    Ok(true) => {
                        let mut rebound = sources.clone().with_inputs(*s_inputs);
                        rebound.set_ephemeral_inputs(true);
                        rebound
                            .reopen_pinned_files()
                            .map_err(WarmRootLoadError::Runtime)?;
                        rebound
                            .start_branch()
                            .map_err(WarmRootLoadError::Runtime)?;
                        *sources = rebound;
                    }
                    Ok(false) => {
                        return Err(WarmRootLoadError::Corrupt(anyhow!(
                            "warm-root VirtioFS host inputs changed"
                        )));
                    }
                    Err(e) => return Err(classify_cache_io_err(e)),
                }
            }
            _ => {
                return Err(WarmRootLoadError::Corrupt(anyhow!(
                    "warm-root VirtioFS source metadata mismatch"
                )));
            }
        }
    }
    // Rebind cached disk snapshots from the publisher's original path to the
    // caller's current verified base disk path after confirming matching BLAKE3
    // digests (#3035).
    for (node_cfg, nk) in config.nodes.iter().zip(kf.nodes.iter_mut()) {
        if let Some(disk_snap) = nk.disk.as_mut()
            && let Some(snap_hash) = disk_snap.base_image_hash
        {
            match (
                node_cfg.config.disk_image.as_ref(),
                node_cfg.config.disk_image_hash,
            ) {
                (Some(cur_path), Some(cur_hash)) if cur_hash == snap_hash => {
                    disk_snap.base_image = Some(cur_path.clone());
                }
                _ => {
                    return Err(WarmRootLoadError::Corrupt(anyhow!(
                        "warm-root disk snapshot base digest does not match node config"
                    )));
                }
            }
        }
    }
    let store = falsim_store::Store::open(&cluster_chunks_dir(entry_dir))
        .context("opening warm-root page store")
        .map_err(classify_cache_io_err)?;
    let all_present = store
        .contains_all(
            kf.nodes
                .iter()
                .filter_map(|nk| nk.keyframe.as_ref())
                .flat_map(|k| k.pages.iter().map(|(_, hash)| hash)),
        )
        .map_err(classify_cache_io_err)?;
    if !all_present {
        return Err(WarmRootLoadError::Corrupt(anyhow!(
            "warm-root page store missing keyframe page"
        )));
    }

    let store_failed = AtomicBool::new(false);
    let use_fork_images = Cluster::restore_uses_local_fork_images(&config);
    let fork_images = falsim_vmm::memory::ForkImages::default();
    let pages = TrackingReadPages {
        store: &store,
        store_failed: &store_failed,
        fork_images: use_fork_images.then_some(&fork_images),
    };
    // When `Cluster::restore` runs in-process (all Linux clusters and single-node
    // unnetworked macOS clusters), deduplicate shared pages across all live nodes
    // so shared kernel/binary pages are decompressed once across the cluster and
    // each node restores `MAP_PRIVATE` from a sealed backing image without
    // allocating a duplicate `cache_restored_origin_pages` copy. Skip preloading
    // for out-of-process macOS HVF workers that read directly from `store_path`.
    if use_fork_images {
        let mut layouts = Vec::with_capacity(kf.nodes.len());
        for (node_cfg, nk) in config.nodes.iter().zip(&kf.nodes) {
            if let Some(node_kf) = nk.keyframe.as_ref() {
                let ram_pages = falsim_vmm::ram_pages_for_mem_bytes(node_cfg.config.mem_bytes)
                    .map_err(WarmRootLoadError::Runtime)?;
                let restored = falsim_vmm::snapshot::validate_keyframe_chain(&[node_kf], ram_pages)
                    .map_err(WarmRootLoadError::Corrupt)?;
                layouts.push((ram_pages * falsim_vmm::layout::PAGE_SIZE, restored));
            }
        }
        if let Err(e) = fork_images
            .preload_many(&layouts, &pages)
            .context("preloading deduplicated warm-root fork images")
        {
            return Err(
                if !is_transient_host_io_error(&e)
                    && (store_failed.load(Ordering::Relaxed) || is_store_integrity_error(&e))
                {
                    WarmRootLoadError::Corrupt(e)
                } else {
                    WarmRootLoadError::Runtime(e)
                },
            );
        }
    }
    let mut cluster = match Cluster::restore(config, &[kf], &pages, &[], dirty_log)
        .context("restoring cluster from warm-root snapshot")
    {
        Ok(c) => c,
        Err(e) => {
            return Err(
                if !is_transient_host_io_error(&e)
                    && (store_failed.load(Ordering::Relaxed) || is_store_integrity_error(&e))
                {
                    WarmRootLoadError::Corrupt(e)
                } else {
                    WarmRootLoadError::Runtime(e)
                },
            );
        }
    };
    drop(store);

    cluster.enable_switch_coverage();
    let root = if take_root_checkpoint {
        Some(cluster.checkpoint().map_err(WarmRootLoadError::Runtime)?)
    } else {
        None
    };
    let root_ns = cluster.cluster_ns();
    if root_ns != meta.root_ns {
        return Err(WarmRootLoadError::Corrupt(anyhow!(
            "warm-root cluster_ns {root_ns} does not match metadata {}",
            meta.root_ns
        )));
    }
    let root_vm_gens = cluster.node_vm_gens();
    // Subtract per-branch deltas against THIS restored cluster's live counter
    // (whose carry starts at 0 for nodes that crashed before the snapshot),
    // while publishing `meta.sched_fuzz_events` so the campaign total keeps
    // pre-crash warm-up perturbations identical to a cold boot.
    let root_sched_fuzz_baseline = cluster.total_sched_fuzz_events().unwrap_or(0);
    let mut root_observer = InMemoryJudgeObserver::from_warm_root(
        meta.statuses,
        meta.failed_assertions,
        meta.lifecycle_resets,
        meta.node_slice_ns,
        meta.guidance,
        meta.properties,
        meta.signals,
    );
    root_observer.set_node_names(node_meta.iter().map(|(n, _)| n.clone()).collect());
    root_observer.restore_guest_ltl_state(meta.sim_events, meta.guest_ltl, meta.root_ns);
    let boot_ms = boot_started.elapsed().as_millis() as u64;
    if falsim_vmm::profile_stats::enabled() {
        eprintln!(
            "{} wall={}ms",
            falsim_vmm::profile_stats::STATS.format_summary(&format!(
                "worker-pid={} RESTORE_ROOT",
                std::process::id()
            )),
            boot_ms
        );
        falsim_vmm::profile_stats::STATS.reset();
    }
    let node_names: Vec<String> = node_meta.iter().map(|(n, _)| n.clone()).collect();
    Ok((
        WarmCluster {
            cluster,
            root,
            at_root: true,
            root_ns,
            root_vm_gens,
            root_observer,
            root_edge_pauses: meta.edge_pauses,
            root_sched_fuzz_events: meta.sched_fuzz_events,
            root_sched_fuzz_baseline,
            node_names,
            node_meta,
            stop_when,
            parked: Vec::new(),
            unfinished: Default::default(),
            forks: ForkCache::default(),
            sancov_sampling: SancovSampling::default(),
            always_sample: meta.always_sample,
            edge_buckets,
            edge_node_mask,
        },
        boot_ms,
    ))
}

impl WarmCluster {
    /// Boots a cluster up to `root_until_ns` (or restores from `warm_root`),
    /// recording warm-up assertions, exit marks, and optional in-process native
    /// Rust LTL properties in `root_observer`, optionally publishing the warm
    /// root to `save_warm_root_target`, and takes the shared in-RAM root
    /// checkpoint (#1365).
    ///
    /// Out-of-process `_explore-worker` IPC does not serialize Rust closures;
    /// callers pass `ltl` directly when running in-process on `WarmCluster`,
    /// `ClusterSession`, or offline via `ClusterRun::evaluate_ltl`.
    #[allow(
        clippy::too_many_arguments,
        reason = "warm boot accepts cluster config, signal, coverage mask, warm cache, and LTL properties"
    )]
    fn boot(
        config: ClusterConfig,
        root_until_ns: u64,
        warm_until_signal: Option<&str>,
        edge_buckets: EdgeBuckets,
        edge_node_mask: Vec<bool>,
        warm_root: Option<(&Path, &str)>,
        save_warm_root_target: Option<(&Path, &str)>,
        ltl: Vec<falsim_trace::ltl::LtlProperty>,
    ) -> Result<(WarmCluster, u64)> {
        Self::boot_with_mode(
            config,
            root_until_ns,
            warm_until_signal,
            edge_buckets,
            edge_node_mask,
            warm_root,
            save_warm_root_target,
            ltl,
            true,
            true,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal warm boot helper threading dirty-log and root-checkpoint mode"
    )]
    fn boot_with_mode(
        mut config: ClusterConfig,
        root_until_ns: u64,
        warm_until_signal: Option<&str>,
        edge_buckets: EdgeBuckets,
        edge_node_mask: Vec<bool>,
        warm_root: Option<(&Path, &str)>,
        save_warm_root_target: Option<(&Path, &str)>,
        ltl: Vec<falsim_trace::ltl::LtlProperty>,
        enable_dirty_log: bool,
        take_root_checkpoint: bool,
    ) -> Result<(WarmCluster, u64)> {
        if let Some((dir, expected_key)) = warm_root {
            return load_warm_root_with_mode(
                config,
                dir,
                expected_key,
                edge_buckets,
                edge_node_mask,
                if enable_dirty_log {
                    DirtyLog::On
                } else {
                    DirtyLog::Off
                },
                take_root_checkpoint,
            )
            .map_err(WarmRootLoadError::into_anyhow);
        }
        for node in &mut config.nodes {
            if let Some(sources) = node.config.sources.as_mut() {
                sources.set_ephemeral_inputs(true);
                sources.reopen_pinned_files()?;
            }
        }
        crate::cluster_session::branch_sources(&mut config)?;
        let node_source_roots: Vec<Option<falsim_store::Hash>> = config
            .nodes
            .iter()
            .map(|n| n.config.sources.as_ref().map(|s| s.root))
            .collect();
        let stop_when = config.stop_when;
        let node_meta: Vec<(String, NodeRole)> = config
            .nodes
            .iter()
            .map(|n| (n.name.clone(), n.role))
            .collect();
        let node_names: Vec<String> = node_meta.iter().map(|(n, _)| n.clone()).collect();
        let boot_started = Instant::now();
        // On Linux, cold-boot multi-node clusters in parallel across per-node
        // worker threads so kernel + service startup and warm-root keyframe
        // compression run concurrently across cores, then hand the live
        // machines back to inline sequential mode before taking the in-RAM
        // root checkpoint when the caller asked for sequential execution.
        let restore_sequential_after_boot = cfg!(not(target_os = "macos"))
            && !config.parallel
            && config.nodes.len() > 1
            && std::thread::available_parallelism().is_ok_and(|n| n.get() > 1);
        if restore_sequential_after_boot {
            config.parallel = true;
        }
        // Boot in huge-page DirtyLog::Off mode to avoid 4 KiB NPT page-fault
        // storms during kernel + service startup, enabling dirty logging only
        // once the warm root is reached.
        let mut cluster = Cluster::boot(config, DirtyLog::Off)?;
        let mut root_observer = InMemoryJudgeObserver::new(node_meta.len());
        root_observer.set_ltl(node_names.clone(), ltl);
        if let Some(sig) = warm_until_signal {
            root_observer.set_stop_on_signal(Some(sig.to_string()));
            let cap = (root_until_ns > 0).then_some(root_until_ns);
            let out = run_warm_with_guest_control(
                &mut cluster,
                &mut root_observer,
                &node_names,
                &node_meta,
                cap,
                None,
            )?;
            if !root_observer.signal_matched() {
                bail!(
                    "the cluster ended ({:?}) at {:.1} ms of virtual time before guest emitted \
                     warm signal {sig:?}",
                    out.stop,
                    out.cluster_ns as f64 / 1e6,
                );
            }
            root_observer.set_stop_on_signal(None);
        } else if root_until_ns > 0 {
            let out = run_warm_with_guest_control(
                &mut cluster,
                &mut root_observer,
                &node_names,
                &node_meta,
                Some(root_until_ns),
                None,
            )?;
            if out.stop != ClusterStop::Paused {
                bail!(
                    "the cluster ended ({:?}) at {:.1} ms of virtual time, before the warm root \
                     at {} ms: branches would start after the run; give a smaller --warm-ms",
                    out.stop,
                    out.cluster_ns as f64 / 1e6,
                    root_until_ns / 1_000_000
                );
            }
        }
        // Enable black-box NetSwitch coverage, reset guest syscall coverage,
        // and switch from huge-page boot to dirty-page tracking right before
        // taking the warm root snapshot/checkpoint.
        cluster.enable_switch_coverage();
        cluster.clear_syscall_coverage()?;
        let always_sample = should_always_sample(cluster.cluster_ns(), &cluster.coverage()?);
        if enable_dirty_log || save_warm_root_target.is_some() || take_root_checkpoint {
            cluster.enable_dirty_log()?;
        }
        if let Some((parent, key)) = save_warm_root_target {
            // Best-effort cache publication keyed by the configured inputs.
            let _ = save_warm_root(
                &mut cluster,
                &root_observer,
                always_sample,
                &node_source_roots,
                parent,
                key,
            );
        }
        if restore_sequential_after_boot {
            cluster.into_sequential()?;
        }
        let root = if take_root_checkpoint {
            Some(cluster.checkpoint()?)
        } else {
            None
        };
        let root_ns = cluster.cluster_ns();
        let root_vm_gens = cluster.node_vm_gens();
        let root_edge_pauses = cluster.total_edge_pauses().unwrap_or(0);
        let root_sched_fuzz_events = cluster.total_sched_fuzz_events().unwrap_or(0);
        let boot_ms = boot_started.elapsed().as_millis() as u64;
        if falsim_vmm::profile_stats::enabled() {
            eprintln!(
                "{} wall={}ms",
                falsim_vmm::profile_stats::STATS.format_summary(&format!(
                    "worker-pid={} BOOT",
                    std::process::id()
                )),
                boot_ms
            );
            falsim_vmm::profile_stats::STATS.reset();
        }
        Ok((
            WarmCluster {
                cluster,
                root,
                at_root: true,
                root_ns,
                root_vm_gens,
                root_observer,
                root_edge_pauses,
                root_sched_fuzz_events,
                root_sched_fuzz_baseline: root_sched_fuzz_events,
                node_names,
                node_meta,
                stop_when,
                parked: Vec::new(),
                unfinished: Default::default(),
                forks: ForkCache::default(),
                sancov_sampling: SancovSampling::default(),
                always_sample,
                edge_buckets,
                edge_node_mask,
            },
            boot_ms,
        ))
    }

    /// Checkpoints the cluster where it is, right before a branch step forks
    /// `prefix` at `requested_at_ns`, evicting the least recently used
    /// releasable leaf checkpoint once [`KEPT_FORKS`] is reached.
    fn keep_fork(
        cluster: &mut Cluster,
        forks: &mut ForkCache<ClusterCheckpointId>,
        root_vm_gens: &[u64],
        prefix: Vec<(u64, String)>,
        requested_at_ns: u64,
        observer: &InMemoryJudgeObserver,
        sampler: &Sampler,
    ) -> Result<()> {
        // Skip fork-checkpoint caching when any node has rebooted since the
        // warm root so cached forks never pin rebooted VM instances (#1348).
        if cluster.node_vm_gens() != root_vm_gens {
            return Ok(());
        }
        if forks.entries.len() >= KEPT_FORKS
            && !forks
                .entries
                .iter()
                .any(|f| f.releasing || cluster.can_release_checkpoint(f.checkpoint))
        {
            return Ok(());
        }
        let checkpoint = cluster.checkpoint()?;
        let fork = Fork {
            prefix,
            requested_at_ns,
            cluster_ns: cluster.cluster_ns(),
            checkpoint,
            observer: observer.clone(),
            sampler: sampler.clone(),
            releasing: false,
        };
        forks.insert_and_evict(fork, KEPT_FORKS, |old, force| {
            if !force && !cluster.can_release_checkpoint(old) {
                return None;
            }
            Some(cluster.release_checkpoint(old))
        })
    }
}

/// Entrypoint for `falsim _explore-worker`: boots one warm sequential
/// cluster, takes an in-RAM root checkpoint at `root_until_ns`, and serves
/// lineage runs over stdin/stdout until `Shutdown` or EOF.
pub fn run_explore_worker_stdio() -> Result<()> {
    let mut stdin = BufReader::new(std::io::stdin().lock());
    let mut stdout = BufWriter::new(std::io::stdout().lock());

    let Some(ExploreReq::Init {
        nodes,
        network_json,
        stop_when,
        max_virtual_ns,
        stop_at_step,
        slice_ns,
        root_until_ns,
        warm_until_signal,
        edge_buckets,
        edge_node_mask,
        warm_root,
        save_warm_root,
        pin_cpu,
    }) = read_frame::<_, ExploreReq>(&mut stdin)?
    else {
        return Ok(());
    };

    let warm: std::result::Result<(WarmCluster, u64), WarmRootLoadError> = (|| {
        let network: NetSwitchConfig = serde_json::from_str(&network_json)
            .context("decoding explore worker network config")
            .map_err(WarmRootLoadError::Runtime)?;
        let config = ClusterConfig {
            nodes,
            network,
            stop_when,
            max_virtual_ns,
            stop_at_step,
            slice_ns,
            // Always sequential inside a worker process after cold boot, so
            // workers never oversubscribe cores or pay per-slice IPC overhead.
            parallel: false,
        };
        if let Some((dir, expected_key)) = warm_root.as_ref() {
            load_warm_root(
                config,
                dir,
                expected_key.as_str(),
                edge_buckets,
                edge_node_mask,
            )
        } else {
            let save_ref = save_warm_root
                .as_ref()
                .map(|(p, k)| (p.as_path(), k.as_str()));
            WarmCluster::boot(
                config,
                root_until_ns,
                warm_until_signal.as_deref(),
                edge_buckets,
                edge_node_mask,
                None,
                save_ref,
                Vec::new(),
            )
            .map_err(WarmRootLoadError::Runtime)
        }
    })();
    let (mut warm, boot_ms) = match warm {
        Ok(w) => w,
        Err(WarmRootLoadError::Corrupt(e)) => {
            write_frame(&mut stdout, &ExploreResp::WarmRootError(format!("{e:#}")))?;
            return Ok(());
        }
        Err(WarmRootLoadError::Runtime(e)) => {
            write_frame(&mut stdout, &ExploreResp::Error(format!("{e:#}")))?;
            return Ok(());
        }
    };
    if let Some(cpu) = pin_cpu {
        falsim_vmm::affinity::pin_current_thread(cpu);
    }
    write_frame(
        &mut stdout,
        &ExploreResp::Ready {
            operation_seeds: warm
                .root_observer
                .signals()
                .iter()
                .find(|signal| {
                    warm_until_signal.as_deref() == Some(RUST_OPERATIONS_BARRIER)
                        && matches_warm_signal(RUST_OPERATIONS_BARRIER, signal)
                })
                .map(|signal| signal.payload.clone()),
            root_ns: warm.root_ns,
            root_step: warm.cluster.cluster_step(),
            boot_ms,
            root_guidance: warm.root_observer.guidance.values().cloned().collect(),
            root_properties: warm
                .root_observer
                .properties
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            root_edge_pauses: warm.root_edge_pauses,
            root_sched_fuzz_events: warm.root_sched_fuzz_events,
        },
    )?;

    while let Some(req) = read_frame::<_, ExploreReq>(&mut stdin)? {
        match req {
            ExploreReq::Run {
                plan,
                steps,
                sample_ns,
                sancov_seen,
                wall_timeout_ms,
                budget_deadline_mono_ns,
                capture_trace_from_ns,
                trigger_probes,
                trigger_window,
            } => {
                // Keep prior valid menus even when the run ends on a bad
                // nested request or another recoverable execution error.
                warm.unfinished = Default::default();
                let searching = matches!(
                    plan.mode,
                    ChoiceMode::Seed | ChoiceMode::Guided | ChoiceMode::Resume
                );
                let res = warm.run(
                    &steps,
                    plan,
                    sample_ns,
                    sancov_seen,
                    wall_timeout_ms,
                    budget_deadline_mono_ns,
                    capture_trace_from_ns,
                    &trigger_probes,
                    trigger_window,
                );
                if let Err(error) = &res
                    && error.is::<audit::Cleanup>()
                {
                    // Never send more work to a VM with a live, unreachable
                    // descendant of a parked continuation.
                    write_frame(&mut stdout, &ExploreResp::Error(format!("{error:#}")))?;
                    return Ok(());
                }
                let res = res.map_err(|e| format!("{e:#}"));
                let res = match res {
                    Err(error) if searching => Ok(RunResult {
                        alternatives: std::mem::take(&mut warm.unfinished),
                        outcome: BranchOutcome::errored(Vec::new(), error),
                        coverage: RunCoverage::default(),
                        trace: None,
                        executed_steps: None,
                        source_inputs: Vec::new(),
                    }),
                    other => other,
                };
                if falsim_vmm::profile_stats::enabled() {
                    let meta = match &res {
                        Ok(r) => format!(
                            "wall={}ms vns={:.1}ms step={} rew={}us pg={}",
                            r.outcome.wall_ms,
                            r.outcome.cluster_ns as f64 / 1e6,
                            r.outcome.cluster_step,
                            r.outcome.rewind_us,
                            r.outcome.pages_rewritten
                        ),
                        Err(e) => format!("err={e}"),
                    };
                    eprintln!(
                        "{} {meta}",
                        falsim_vmm::profile_stats::STATS.format_summary(&format!(
                            "worker-pid={} BRANCH",
                            std::process::id()
                        )),
                    );
                    falsim_vmm::profile_stats::STATS.reset();
                }
                write_frame(&mut stdout, &ExploreResp::Run(Box::new(res)))?;
            }
            ExploreReq::Shutdown => break,
            ExploreReq::Init { .. } => {
                write_frame(
                    &mut stdout,
                    &ExploreResp::Error("explore worker already initialized".into()),
                )?;
            }
        }
    }
    Ok(())
}

struct WorkerHandle {
    operation_seeds: Option<String>,
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: BufReader<ChildStdout>,
    ready: bool,
    boot_ms: u64,
    root_ns: u64,
    root_guidance: Vec<GuidanceBranchObs>,
    root_properties: Vec<(String, PropertyBranchObs)>,
    root_edge_pauses: u64,
    root_sched_fuzz_events: u64,
}

enum WorkerInitError {
    /// Warm-root cache entry failed validation or restoration; safe to recover
    /// under the per-key exclusive lock.
    WarmRootCorrupt(anyhow::Error),
    /// Fatal spawn, IPC, or cold-boot failure; must never delete a cache entry.
    Fatal(anyhow::Error),
}

impl WorkerInitError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::WarmRootCorrupt(e) | Self::Fatal(e) => e,
        }
    }
}

impl WorkerHandle {
    #[allow(
        clippy::too_many_arguments,
        reason = "worker spawn and warm-root cache parameters"
    )]
    fn spawn_and_init(
        exe: &PathBuf,
        base_config: &ClusterConfig,
        root_until_ns: u64,
        warm_until_signal: Option<String>,
        pin_cpu: Option<usize>,
        edge_buckets: EdgeBuckets,
        edge_node_mask: Vec<bool>,
        warm_root: Option<(PathBuf, String)>,
        save_warm_root: Option<(PathBuf, String)>,
    ) -> std::result::Result<Self, WorkerInitError> {
        if std::env::var_os(WORKER_ACTIVE_ENV).is_some() {
            return Err(WorkerInitError::Fatal(anyhow!(
                "refusing to recursively spawn explore worker process: binary ignored \
                 `falsim _explore-worker` (dispatch `falsim_core::explore::run_explore_worker_stdio()` \
                 or set `FALSIM_EXPLORE_WORKER_BIN`)"
            )));
        }
        let mut child = Command::new(exe)
            .args(["_explore-worker"])
            .env(WORKER_ACTIVE_ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawning explore worker {}", exe.display()))
            .map_err(WorkerInitError::Fatal)?;
        let stdin = child
            .stdin
            .take()
            .context("capturing explore worker stdin")
            .map_err(WorkerInitError::Fatal)?;
        let stdout = child
            .stdout
            .take()
            .context("capturing explore worker stdout")
            .map_err(WorkerInitError::Fatal)?;
        // Wrap `child` in `WorkerHandle` immediately so any init failure
        // (serialization error, broken pipe, ExploreResp::Error, or EOF)
        // tears down and reaps the child in `Drop` instead of leaving zombies
        // (#1426).
        let mut handle = Self {
            child,
            stdin: Some(BufWriter::new(stdin)),
            stdout: BufReader::new(stdout),
            ready: false,
            boot_ms: 0,
            root_ns: 0,
            operation_seeds: None,
            root_guidance: Vec::new(),
            root_properties: Vec::new(),
            root_edge_pauses: 0,
            root_sched_fuzz_events: 0,
        };
        let network_json = serde_json::to_string(&base_config.network)
            .context("encoding explore network config")
            .map_err(WorkerInitError::Fatal)?;
        write_frame(
            handle.stdin.as_mut().expect("worker stdin open"),
            &ExploreReq::Init {
                nodes: base_config.nodes.clone(),
                network_json,
                stop_when: base_config.stop_when,
                max_virtual_ns: base_config.max_virtual_ns,
                stop_at_step: base_config.stop_at_step,
                slice_ns: base_config.slice_ns,
                root_until_ns,
                warm_until_signal,
                edge_buckets,
                edge_node_mask,
                warm_root,
                save_warm_root,
                pin_cpu,
            },
        )
        .map_err(WorkerInitError::Fatal)?;
        match read_frame::<_, ExploreResp>(&mut handle.stdout).map_err(WorkerInitError::Fatal)? {
            Some(ExploreResp::Ready {
                operation_seeds,
                boot_ms,
                root_ns,
                root_guidance,
                root_properties,
                root_edge_pauses,
                root_sched_fuzz_events,
                ..
            }) => {
                handle.ready = true;
                handle.operation_seeds = operation_seeds;
                handle.boot_ms = boot_ms;
                handle.root_ns = root_ns;
                handle.root_guidance = root_guidance;
                handle.root_properties = root_properties;
                handle.root_edge_pauses = root_edge_pauses;
                handle.root_sched_fuzz_events = root_sched_fuzz_events;
                Ok(handle)
            }
            Some(ExploreResp::WarmRootError(e)) => Err(WorkerInitError::WarmRootCorrupt(anyhow!(
                "explore worker warm-root restore failed: {e}"
            ))),
            Some(ExploreResp::Error(e)) => Err(WorkerInitError::Fatal(anyhow!(
                "explore worker init failed: {e}"
            ))),
            Some(_) => Err(WorkerInitError::Fatal(anyhow!(
                "unexpected response from explore worker during init"
            ))),
            None => Err(WorkerInitError::Fatal(anyhow!(
                "explore worker exited unexpectedly during init"
            ))),
        }
    }

    /// Runs a lineage: the outer error is the worker's (it is gone, or
    /// spoke nonsense), the inner one the run's (Falsim failed to make it,
    /// and the worker goes on to the next).
    fn run(
        &mut self,
        steps: &[(u64, BranchConfig)],
        plan: ChoicePlan,
        sample_ns: Option<u64>,
        sancov_seen: bool,
        wall_timeout_ms: Option<u64>,
    ) -> Result<std::result::Result<RunResult, String>> {
        self.run_with_budget(
            steps,
            plan,
            sample_ns,
            sancov_seen,
            wall_timeout_ms,
            None,
            None,
            &[],
            None,
        )
    }

    fn run_with_trace(
        &mut self,
        steps: &[(u64, BranchConfig)],
        plan: ChoicePlan,
        sample_ns: Option<u64>,
        sancov_seen: bool,
        wall_timeout_ms: Option<u64>,
        capture_trace_from_ns: Option<u64>,
    ) -> Result<std::result::Result<RunResult, String>> {
        self.run_with_budget(
            steps,
            plan,
            sample_ns,
            sancov_seen,
            wall_timeout_ms,
            None,
            capture_trace_from_ns,
            &[],
            None,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "worker RPC wrapper forwards lineage, sampling, budget, trace, and trigger parameters"
    )]
    fn run_with_budget(
        &mut self,
        steps: &[(u64, BranchConfig)],
        plan: ChoicePlan,
        sample_ns: Option<u64>,
        sancov_seen: bool,
        wall_timeout_ms: Option<u64>,
        budget_deadline_mono_ns: Option<u64>,
        capture_trace_from_ns: Option<u64>,
        trigger_probes: &[String],
        trigger_window: Option<(u64, u64)>,
    ) -> Result<std::result::Result<RunResult, String>> {
        let steps = steps
            .iter()
            .map(|(at, b)| Ok((*at, serde_json::to_string(b)?)))
            .collect::<Result<Vec<_>>>()
            .context("encoding explore branch config")?;
        write_frame(
            self.stdin
                .as_mut()
                .context("explore worker stdin closed")?,
            &ExploreReq::Run {
                plan,
                steps,
                sample_ns,
                sancov_seen,
                wall_timeout_ms,
                budget_deadline_mono_ns,
                capture_trace_from_ns,
                trigger_probes: trigger_probes.to_vec(),
                trigger_window,
            },
        )?;
        match read_frame::<_, ExploreResp>(&mut self.stdout)? {
            Some(ExploreResp::Run(res)) => {
                if let Ok(run) = res.as_ref() {
                    run.coverage
                        .validate()
                        .context("validating explore worker coverage response")?;
                }
                Ok(*res)
            }
            Some(ExploreResp::Error(e)) => bail!("explore worker error: {e}"),
            Some(_) => bail!("unexpected response from explore worker"),
            None => bail!("explore worker exited unexpectedly"),
        }
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        if self.ready {
            if let Some(mut stdin) = self.stdin.take() {
                if write_frame(&mut stdin, &ExploreReq::Shutdown).is_err() {
                    let _ = self.child.kill();
                }
            } else {
                let _ = self.child.kill();
            }
        } else {
            let _ = self.stdin.take();
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// How a search picks its next run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExploreMode {
    /// Every run a branch of the root with a fresh seed and schedule.
    Flat,
    /// Every run after the first wave a fork of a corpus entry.
    Guided,
}

impl ExploreMode {
    fn guided() -> Self {
        Self::Guided
    }

    fn controls(self, requested: ChoiceMode) -> ChoiceMode {
        if self == Self::Flat {
            ChoiceMode::Off
        } else {
            requested
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ExploreMode::Flat => "flat",
            ExploreMode::Guided => "guided",
        }
    }
}

impl std::str::FromStr for ExploreMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "flat" => Ok(ExploreMode::Flat),
            "guided" => Ok(ExploreMode::Guided),
            other => bail!("unknown explore mode {other:?} (expected `guided` or `flat`)"),
        }
    }
}

/// Controls how EPS-lite deterministic edge-triggered `sched_yield` pausing
/// behaves inside instrumented guests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgePauseMode {
    /// Pause uniformly at the configured `edge_pause_ppm` on every edge visit.
    #[default]
    Uniform,
    /// Decay pause probability on hot edges (`count <= 4`: full ppm, `<= 16`:
    /// `ppm / 4`, `< 255`: `ppm / 32`, `255`: `0`) and allow guided exploration
    /// to mutate `SetEdgePause` dynamically across child forks.
    Adaptive,
}

impl EdgePauseMode {
    pub fn as_str(self) -> &'static str {
        match self {
            EdgePauseMode::Uniform => "uniform",
            EdgePauseMode::Adaptive => "adaptive",
        }
    }

    pub fn is_adaptive(self) -> bool {
        matches!(self, EdgePauseMode::Adaptive)
    }
}

impl std::str::FromStr for EdgePauseMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "uniform" => Ok(EdgePauseMode::Uniform),
            "adaptive" => Ok(EdgePauseMode::Adaptive),
            other => {
                bail!("unknown edge_pause_mode {other:?} (expected `uniform` or `adaptive`)")
            }
        }
    }
}

/// Settings of one search.
#[derive(Clone, Debug)]
pub struct SearchConfig {
    pub mode: ExploreMode,
    /// The most runs to make.
    pub max_branches: usize,
    /// Stop dispatching runs after this much wall time.
    pub time_budget: Option<Duration>,
    pub base_seed: u64,
    /// The branch every step's settings start from; its `buggify_enabled`
    /// and `nemesis` say whether a step may turn either on.
    pub template: BranchConfig,
    /// How often, in cluster virtual time, a run's coverage is sampled to
    /// learn when it found what it found (guided mode).
    pub sample_ns: Option<u64>,
    pub stop_on_failure: bool,
    /// Stop dispatching once this many distinct canonical failure signatures
    /// have been observed (when `Some(n)` with `n > 0`).
    pub max_failure_groups: Option<usize>,
    /// Abort early when a single canonical failure signature dominates the
    /// initial runs (likely a harness or setup bug rather than a rare bug).
    pub abort_on_systematic_failure: bool,
    /// Per-run wall-clock limit.
    pub wall_timeout: Option<Duration>,
    /// Enable the guided MOpt `MutOp::EdgePause` operator to dynamically inject
    /// `BranchFault::SetEdgePause` across child forks.
    pub edge_pause_adaptive: bool,
    /// Baseline `edge_pause_ppm` configured on the cluster switch.
    pub base_edge_pause_ppm: u32,
    /// Optional portable lineages loaded from `--corpus-in` to re-evaluate and
    /// seed the guided corpus before fresh root runs.
    pub seed_lineages: Vec<Vec<LineageStep>>,
    /// Number of loaded corpus entries already dropped during pre-flight
    /// version/schema/bounds validation before worker re-evaluation.
    pub seed_dropped: usize,
    /// Optional watched probe/syscall names (`"wal_recover"`, `"wal_*"`,
    /// `"syscall:rename"`) that trigger high-priority targeted fault forks at
    /// exact crossing timestamps.
    pub trigger_probes: Vec<String>,
}

/// Minimum completed branches before the systematic-failure circuit breaker
/// can abort a search.
const SYSTEMATIC_FAILURE_MIN_BRANCHES: usize = 10;
/// Minimum percentage of completed branches failing with the same canonical
/// failure signature to trigger systematic-failure abort.
const SYSTEMATIC_FAILURE_PERCENT: usize = 80;

/// One point of a search's coverage over time.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrowthPoint {
    pub at_ms: u64,
    pub branches: usize,
    pub features: usize,
    pub points: usize,
    pub corpus: usize,
}

/// A corpus entry as the report shows it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CorpusEntry {
    pub id: usize,
    pub parent: Option<usize>,
    pub lineage: Vec<LineageStep>,
    /// The run it was, by its place among the search's runs.
    pub branch: usize,
    pub found_ms: u64,
    pub new_features: usize,
    /// Probes it was the first run to reach, by name (or `#hash`, for a
    /// probe whose name no run's region held).
    pub new_probes: Vec<String>,
    /// First observed directions of nearby, disjoint cross-node probe slices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_probe_orders: Vec<String>,
    /// Sample of edges it was the first run to take, as `(node, module key,
    /// index in the module's counter section, which is its index in the
    /// pc-table)`, capped at [`MAX_CORPUS_REPORT_NEW_EDGES`] to keep
    /// `report.json` compact.
    #[serde(default)]
    pub new_edges: Vec<(u16, u64, u32)>,
    /// Exact total number of brand-new SanCov edge points discovered by this
    /// entry (may exceed `new_edges.len()` when capped).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub new_edge_count: usize,
    /// Guest syscall targets it was the first run to reach, as `(node, label)`.
    #[serde(default)]
    pub new_syscalls: Vec<(u16, String)>,
    /// Semantic state values and cross-node state pairs it was the first run
    /// to reach (formatted as `n0[slot]=0xval` or `n0[slot]=0xval x n1[slot]=0xval`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_states: Vec<String>,
    pub picks: u32,
}

/// Campaign-level best guidance observation for one Antithesis guided assertion.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GuidanceSummary {
    pub kind: falsim_trace::sdk::GuidanceKind,
    pub maximize: bool,
    pub best_value: f64,
    pub hits: u64,
}

/// Campaign-level property catalog & evaluation summary aggregated across all
/// explored branches (covering both native Falsim SDK and Antithesis SDKs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertySummary {
    pub kind: falsim_trace::sdk::PropertyKind,
    pub must_hit: bool,
    pub registered: bool,
    pub hits: u64,
    pub true_hits: u64,
    pub false_hits: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub inconclusive_hits: u64,
    pub branches_hit: usize,
    pub branches_true: usize,
    pub branches_false: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub branches_inconclusive: usize,
}

/// Returns human-readable descriptions of every campaign-level property whose
/// reachability/sometimes goal was not met across the exploration campaign:
/// - `Sometimes` / `Reachable` properties that were never true (`true_hits == 0`)
/// - `Always` properties (`must_hit == true`) that were never evaluated (`hits == 0`)
fn compute_unmet_properties(properties: &BTreeMap<String, PropertySummary>) -> Vec<String> {
    let mut unmet = Vec::new();
    for (id, p) in properties {
        if crate::scorecard::classify_property(p) != crate::scorecard::PropertyStatus::Unmet {
            continue;
        }
        match p.kind {
            falsim_trace::sdk::PropertyKind::Sometimes => {
                unmet.push(format!(
                    "sometimes \"{id}\" was never true (hits={})",
                    p.hits
                ));
            }
            falsim_trace::sdk::PropertyKind::Reachable => {
                unmet.push(format!(
                    "reachable \"{id}\" was never reached (hits={})",
                    p.hits
                ));
            }
            falsim_trace::sdk::PropertyKind::Always => {
                unmet.push(format!("always \"{id}\" was never reached (0 hits)"));
            }
            falsim_trace::sdk::PropertyKind::Ltl => {
                unmet.push(format!("ltl \"{id}\" was vacuous (antecedent never fired)"));
            }
            falsim_trace::sdk::PropertyKind::AlwaysOrUnreachable
            | falsim_trace::sdk::PropertyKind::Unreachable => {}
        }
    }
    unmet
}

/// What a search found.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchResult {
    // Used only when completing the first witness for a cutoff signature.
    #[serde(skip)]
    recovery_prefixes: HashMap<String, crate::recovery::Prefix>,
    /// Child computations interrupted by the campaign wall budget.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interrupted_audits: Vec<audit::Interrupted>,
    /// Outstanding responses when the campaign wall budget interrupted a trial.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interrupted_interventions: Vec<crate::intervention::Intervention>,
    pub alternatives: Vec<AlternativeReport>,
    pub outcomes: Vec<BranchOutcome>,
    pub corpus: Vec<CorpusEntry>,
    pub growth: Vec<GrowthPoint>,
    pub features: usize,
    pub points: usize,
    /// Every probe name a run reported.
    pub probes: Vec<String>,
    /// Peak value reached for each continuous progress probe (`probe_max`).
    #[serde(default)]
    pub max_probes: BTreeMap<String, u64>,
    /// Sum of per-branch `max_probes` values across all completed branches.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub max_probes_sum: BTreeMap<String, u64>,
    /// Best live Antithesis guidance value observed per guided assertion ID.
    #[serde(default)]
    pub guidance: BTreeMap<String, GuidanceSummary>,
    /// Campaign-level property catalog & evaluation summary across all branches.
    #[serde(default)]
    pub properties: BTreeMap<String, PropertySummary>,
    /// Cumulative deterministic `libvoidstar.so` edge pauses across all branches.
    #[serde(default)]
    pub edge_pauses: u64,
    /// Cumulative deterministic guest kernel scheduler perturbations across all branches.
    #[serde(default)]
    pub sched_fuzz_events: u64,
    /// Distinct BUGGIFY site hashes registered by guests across all branches.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub buggify_sites: usize,
    /// Branches dispatched directly from probe-triggered fault fork points.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub trigger_forks: usize,
    /// Distinct directed probe orders observed across the search.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub probe_orders: usize,
    /// Branches dispatched to explore alternate probe orderings.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub order_forks: usize,
    /// Distinct concurrent cross-node probe pairs observed across the search.
    #[serde(default)]
    pub cross_node_pairs: usize,
    /// Distinct per-node semantic state `(node, slot, value)` features reached.
    #[serde(default)]
    pub state_features: usize,
    /// Distinct simultaneous cross-node semantic state pairs reached.
    #[serde(default)]
    pub cross_node_state_pairs: usize,
    /// Distinct black-box `NetSwitch` exchange/topology signatures observed.
    #[serde(default)]
    pub switch_features: usize,
    /// Distinct node-scoped guest syscall targets observed across the search.
    #[serde(default)]
    pub syscall_features: usize,
    /// Maximum dropped guest syscall coverage insertions observed in any run.
    #[serde(default)]
    pub syscalls_dropped: u64,
    /// Number of lineages revalidated and seeded from `--corpus-in`.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub corpus_loaded: usize,
    /// Number of lineages dropped from `--corpus-in` (version mismatch,
    /// corrupt JSON, node-count mismatch, or re-evaluation failure).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub corpus_dropped: usize,
    /// Portable persisted corpus entries captured for `--corpus-out`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub persisted_entries: Vec<PersistedCorpusEntry>,
    /// Distinct BUGGIFY site hashes captured for `--corpus-out`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub persisted_buggify_sites: Vec<u64>,
    /// The guests' sanitizer stats, from the run with the most modules.
    pub sancov: RegionStats,
    /// Non-empty when the search stopped early due to the systematic-failure
    /// circuit breaker (for example, a broken harness failing on every branch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aborted_reason: Option<String>,
    /// Compact coverage digest capturing exact reached feature/point/syscall/
    /// pair/switch/BUGGIFY hashes for multi-node shard merging.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_digest: Option<ExploreCoverageDigest>,
}

/// Format version of [`ExploreCoverageDigest`] files (`--coverage-out`).
pub const COVERAGE_DIGEST_VERSION: u32 = 1;

/// Compact deterministic coverage digest emitted by one exploration shard so
/// `falsim merge-reports` computes exact cross-shard coverage unions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploreCoverageDigest {
    pub format_version: u32,
    /// Sorted `(point_hash, bucket_mask)` pairs across all reached `(node, point)`
    /// targets; OR-ing `bucket_mask` across shards yields exact merged `points`
    /// and `features`.
    pub point_buckets: Vec<(u64, u8)>,
    /// Sorted point hashes for reached `(node, Point::Syscall { .. })` targets.
    #[serde(default)]
    pub syscall_hashes: Vec<u64>,
    /// Sorted point hashes for reached `(node, Point::State { .. })` targets.
    #[serde(default)]
    pub state_hashes: Vec<u64>,
    /// Sorted point hashes for reached `(node, Point::CrossNodeState { .. })` targets.
    #[serde(default)]
    pub cross_node_state_pair_hashes: Vec<u64>,
    /// Sorted hashes of reached cross-node concurrent probe pairs.
    #[serde(default)]
    pub cross_node_pair_hashes: Vec<u64>,
    /// Sorted hashes of reached directed probe orderings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_order_hashes: Vec<u64>,
    /// Sorted hashes of reached black-box `NetSwitch` topology signatures.
    #[serde(default)]
    pub switch_sig_hashes: Vec<u64>,
    /// Sorted hashes of registered guest BUGGIFY sites.
    #[serde(default)]
    pub buggify_site_hashes: Vec<u64>,
}

impl ExploreCoverageDigest {
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        write_json_atomic(path, self, "exploration coverage digest")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes =
            std::fs::read(path).with_context(|| format!("reading coverage digest {}", path.display()))?;
        let digest: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing coverage digest {}", path.display()))?;
        if digest.format_version != COVERAGE_DIGEST_VERSION {
            bail!(
                "unsupported coverage digest version {} in {} (expected {})",
                digest.format_version,
                path.display(),
                COVERAGE_DIGEST_VERSION
            );
        }
        Ok(digest)
    }
}

fn hash_point_u64(node: u16, point: Point) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-cov-point-v1:");
    h.update(&node.to_le_bytes());
    match point {
        Point::Probe(hash) => {
            h.update(&[0u8]);
            h.update(&hash.to_le_bytes());
        }
        Point::Edge { module, index } => {
            h.update(&[1u8]);
            h.update(&module.to_le_bytes());
            h.update(&index.to_le_bytes());
        }
        Point::Syscall {
            nr,
            outcome,
            kind,
            val,
        } => {
            h.update(&[2u8]);
            h.update(&nr.to_le_bytes());
            h.update(&outcome.to_le_bytes());
            h.update(&[kind]);
            h.update(&val.to_le_bytes());
        }
        Point::State { slot, value } => {
            h.update(&[3u8]);
            h.update(&[slot]);
            h.update(&value.to_le_bytes());
        }
        Point::CrossNodeState {
            peer_node,
            slot,
            value,
            peer_value,
        } => {
            h.update(&[4u8]);
            h.update(&peer_node.to_le_bytes());
            h.update(&[slot]);
            h.update(&value.to_le_bytes());
            h.update(&peer_value.to_le_bytes());
        }
        Point::LtlObligation {
            property_hash,
            obligation_hash,
        } => {
            h.update(&[5u8]);
            h.update(&property_hash.to_le_bytes());
            h.update(&obligation_hash.to_le_bytes());
        }
    }
    let out = h.finalize();
    u64::from_le_bytes(out.as_bytes()[..8].try_into().expect("8 bytes"))
}

fn hash_feature_u64(feature: Feature) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-cov-feature-v1:");
    h.update(&hash_point_u64(feature.node, feature.point).to_le_bytes());
    h.update(&[feature.bucket]);
    let out = h.finalize();
    u64::from_le_bytes(out.as_bytes()[..8].try_into().expect("8 bytes"))
}

/// Format version of [`PersistedCorpus`] files (`--corpus-in` / `--corpus-out`).
pub const PERSISTED_CORPUS_VERSION: u32 = 1;
/// Maximum portable corpus entries persisted or reloaded from one corpus file.
const MAX_PERSISTED_CORPUS_ENTRIES: usize = 512;
/// Maximum per-entry feature hashes saved in a portable corpus entry so
/// SanCov-heavy runs keep `corpus.json` compact.
const MAX_PERSISTED_ENTRY_FEATURE_HASHES: usize = 256;

/// One portable corpus entry persisted by `--corpus-out` and re-evaluated on
/// startup by `--corpus-in`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedCorpusEntry {
    pub lineage: Vec<LineageStep>,
    #[serde(default)]
    pub depth: usize,
    #[serde(default)]
    pub features: usize,
    #[serde(default)]
    pub new_features: usize,
    /// Compact hashes of novel `(node, point, bucket)` features discovered by
    /// this entry (capped at [`MAX_PERSISTED_ENTRY_FEATURE_HASHES`]).
    #[serde(default)]
    pub feature_hashes: Vec<u64>,
    /// Distinct BUGGIFY site hashes discovered along this entry.
    #[serde(default)]
    pub buggify_sites: Vec<u64>,
    #[serde(default)]
    pub end_ns: u64,
}

/// Portable saved exploration corpus (`--corpus-out` / `--corpus-in`) carrying
/// deep lineages, feature hashes, and discovered BUGGIFY sites across runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedCorpus {
    pub format_version: u32,
    pub spec_name: String,
    pub base_cluster_id: String,
    pub root_ns: u64,
    pub node_count: usize,
    #[serde(default)]
    pub buggify_sites: Vec<u64>,
    pub entries: Vec<PersistedCorpusEntry>,
}

/// Result of pre-flight loading and validating a `--corpus-in` file against
/// the current cluster geometry and fault policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LoadedSeedCorpus {
    lineages: Vec<Vec<LineageStep>>,
    dropped: usize,
}

/// Validates and rebases one `BranchFault` against the current cluster's
/// `node_count`, `template.nemesis`, `edge_pause_adaptive`, step/fire timing,
/// and recovery tail (`fault_end`).
#[allow(
    clippy::too_many_arguments,
    reason = "internal validator keeping explicit timing and policy parameters"
)]
fn rebase_and_validate_branch_fault(
    fault: &BranchFault,
    step_nemesis: bool,
    orig_fire_ns: u64,
    new_fire_ns: u64,
    fault_end: u64,
    node_count: usize,
    disk_nodes: &[bool],
    nemesis: Option<&NemesisConfig>,
    edge_pause_adaptive: bool,
) -> Option<BranchFault> {
    let has_disk = |n: usize| disk_nodes.get(n).copied().unwrap_or(true);
    if fault_end < u64::MAX && new_fire_ns >= fault_end {
        return None;
    }
    if let BranchFault::SetEdgePause { ppm, adaptive } = fault {
        if !edge_pause_adaptive || !*adaptive || *ppm > 1_000_000 {
            return None;
        }
        return Some(BranchFault::SetEdgePause {
            ppm: *ppm,
            adaptive: *adaptive,
        });
    }
    if let BranchFault::SetProbePoints { hashes } = fault {
        return Some(BranchFault::SetProbePoints {
            hashes: falsim_vmm::coverage::normalize_point_probes(hashes),
        });
    }
    if !step_nemesis {
        return None;
    }
    let nem = nemesis?;
    let eligible = |n: usize| n < node_count && nem.eligible_nodes.contains(&n);
    match fault {
        BranchFault::Partition { groups } => {
            if nem.partition_prob_ppm == 0 || nem.eligible_nodes.len() < 2 || groups.len() < 2 {
                return None;
            }
            let mut seen = vec![false; node_count];
            let mut groups_with_eligible = 0usize;
            for g in groups {
                if g.is_empty() {
                    return None;
                }
                let mut has_elig = false;
                for &n in g {
                    if n >= node_count || seen[n] {
                        return None;
                    }
                    seen[n] = true;
                    if nem.eligible_nodes.contains(&n) {
                        has_elig = true;
                    }
                }
                if has_elig {
                    groups_with_eligible += 1;
                }
            }
            if groups_with_eligible < 2 {
                return None;
            }
            Some(fault.clone())
        }
        BranchFault::AsymmetricPartition { blocked } => {
            if (nem.partition_prob_ppm == 0 && nem.asymmetric_partition_prob_ppm == 0)
                || nem.eligible_nodes.len() < 2
                || blocked.is_empty()
            {
                return None;
            }
            if !blocked
                .iter()
                .all(|&(a, b)| a != b && eligible(a) && eligible(b))
            {
                return None;
            }
            Some(fault.clone())
        }
        BranchFault::Heal => {
            if nem.heal_prob_ppm == 0
                && nem.partition_prob_ppm == 0
                && nem.asymmetric_partition_prob_ppm == 0
                && nem.pause_prob_ppm == 0
                && nem.clog_prob_ppm == 0
            {
                return None;
            }
            Some(BranchFault::Heal)
        }
        BranchFault::UnclogAll => {
            if nem.clog_prob_ppm == 0 {
                return None;
            }
            Some(BranchFault::UnclogAll)
        }
        BranchFault::Pause { node } => {
            if nem.pause_prob_ppm == 0 || !eligible(*node) {
                return None;
            }
            Some(BranchFault::Pause { node: *node })
        }
        BranchFault::Resume { node } => {
            if nem.pause_prob_ppm == 0 || !eligible(*node) {
                return None;
            }
            Some(BranchFault::Resume { node: *node })
        }
        BranchFault::ClogNode { node, until_ns } => {
            if nem.clog_prob_ppm == 0 || !eligible(*node) {
                return None;
            }
            let dur = until_ns.checked_sub(orig_fire_ns)?;
            if dur == 0 {
                return None;
            }
            let new_until = new_fire_ns.checked_add(dur)?;
            if fault_end < u64::MAX && new_until > fault_end {
                return None;
            }
            Some(BranchFault::ClogNode {
                node: *node,
                until_ns: new_until,
            })
        }
        BranchFault::ClogLink { from, to, until_ns } => {
            if nem.clog_prob_ppm == 0 || *from == *to || !eligible(*from) || !eligible(*to) {
                return None;
            }
            let dur = until_ns.checked_sub(orig_fire_ns)?;
            if dur == 0 {
                return None;
            }
            let new_until = new_fire_ns.checked_add(dur)?;
            if fault_end < u64::MAX && new_until > fault_end {
                return None;
            }
            Some(BranchFault::ClogLink {
                from: *from,
                to: *to,
                until_ns: new_until,
            })
        }
        BranchFault::StallDisk { node, until_ns } => {
            if nem.disk_stall_prob_ppm == 0 || !eligible(*node) || !has_disk(*node) {
                return None;
            }
            let dur = until_ns.checked_sub(orig_fire_ns)?;
            if dur == 0 {
                return None;
            }
            let new_until = new_fire_ns.checked_add(dur)?;
            if fault_end < u64::MAX && new_until > fault_end {
                return None;
            }
            Some(BranchFault::StallDisk {
                node: *node,
                until_ns: new_until,
            })
        }
        BranchFault::UnstallDisk { node } => {
            if nem.disk_stall_prob_ppm == 0 || !eligible(*node) || !has_disk(*node) {
                return None;
            }
            Some(BranchFault::UnstallDisk { node: *node })
        }
        BranchFault::SetDiskError {
            node,
            io_error_ppm,
            until_ns,
        } => {
            if nem.disk_error_prob_ppm == 0
                || !eligible(*node)
                || !has_disk(*node)
                || *io_error_ppm > 1_000_000
            {
                return None;
            }
            if *io_error_ppm == 0 {
                return Some(BranchFault::SetDiskError {
                    node: *node,
                    io_error_ppm: 0,
                    until_ns: new_fire_ns,
                });
            }
            let dur = until_ns.checked_sub(orig_fire_ns)?;
            if dur == 0 {
                return None;
            }
            let new_until = new_fire_ns.checked_add(dur)?;
            if fault_end < u64::MAX && new_until > fault_end {
                return None;
            }
            Some(BranchFault::SetDiskError {
                node: *node,
                io_error_ppm: *io_error_ppm,
                until_ns: new_until,
            })
        }
        BranchFault::Crash { node } => {
            if nem.crash_prob_ppm == 0 || nem.max_crashed == 0 || !eligible(*node) {
                return None;
            }
            Some(BranchFault::Crash { node: *node })
        }
        BranchFault::Restart { node } => {
            if nem.restart_prob_ppm == 0 || !eligible(*node) {
                return None;
            }
            Some(BranchFault::Restart { node: *node })
        }
        BranchFault::ReplaceNode { node } => {
            if nem.replace_prob_ppm == 0 || nem.max_crashed == 0 || !eligible(*node) {
                return None;
            }
            Some(BranchFault::ReplaceNode { node: *node })
        }
        BranchFault::StepClock { node, delta_ns } => {
            if nem.clock_step_prob_ppm == 0 || !eligible(*node) || *delta_ns == 0 {
                return None;
            }
            let max_step = if nem.max_clock_step_ns == 0 {
                falsim_vmm::net::DEFAULT_NEMESIS_MAX_CLOCK_STEP_NS
            } else {
                nem.max_clock_step_ns
            };
            if *delta_ns > max_step {
                return None;
            }
            Some(BranchFault::StepClock {
                node: *node,
                delta_ns: *delta_ns,
            })
        }
        BranchFault::SetClockDrift { node, drift_ppm } => {
            if nem.clock_drift_prob_ppm == 0 || !eligible(*node) {
                return None;
            }
            let max_drift = if nem.max_clock_drift_ppm == 0 {
                falsim_vmm::net::DEFAULT_NEMESIS_MAX_CLOCK_DRIFT_PPM
            } else {
                nem.max_clock_drift_ppm.min(500_000)
            };
            if drift_ppm.unsigned_abs() > max_drift {
                return None;
            }
            Some(BranchFault::SetClockDrift {
                node: *node,
                drift_ppm: *drift_ppm,
            })
        }
        BranchFault::SetEdgePause { .. } | BranchFault::SetProbePoints { .. } => {
            unreachable!("handled above")
        }
    }
}

/// Validates and rebases one persisted lineage onto the current cluster's
/// `(current_root_ns, current_node_count)`, fault policy (`template`,
/// `edge_pause_adaptive`), and recovery window (`template.fault_window.end`).
/// Returns `None` if the lineage is empty, non-monotonic, overflows checked
/// timing, violates the current fault/BUGGIFY/quiescence policy, or references
/// out-of-bounds/ineligible nodes.
#[cfg(test)]
fn normalize_seed_lineage(
    lineage: &[LineageStep],
    saved_root_ns: u64,
    current_root_ns: u64,
    current_node_count: usize,
    template: &BranchConfig,
    edge_pause_adaptive: bool,
) -> Option<Vec<LineageStep>> {
    normalize_seed_lineage_with_disks(
        lineage,
        saved_root_ns,
        current_root_ns,
        current_node_count,
        &[],
        template,
        edge_pause_adaptive,
    )
}

fn normalize_seed_lineage_with_disks(
    lineage: &[LineageStep],
    saved_root_ns: u64,
    current_root_ns: u64,
    current_node_count: usize,
    disk_nodes: &[bool],
    template: &BranchConfig,
    edge_pause_adaptive: bool,
) -> Option<Vec<LineageStep>> {
    if lineage.is_empty() || current_node_count == 0 {
        return None;
    }
    let fault_end = template.fault_window.end;
    let mut prev_raw = 0u64;
    let mut prev_rebased = current_root_ns;
    let mut saw_delayed_crash = false;
    let mut out = Vec::with_capacity(lineage.len());
    for (idx, step) in lineage.iter().enumerate() {
        if idx > 0 && step.from_ns < prev_raw {
            return None;
        }
        prev_raw = step.from_ns;
        if !template.buggify_enabled && (step.buggify || !step.force_buggify.is_empty()) {
            return None;
        }
        if template.nemesis.is_none() && step.nemesis {
            return None;
        }
        // Reject seeds that turn nemesis off after an earlier step queued a
        // delayed Crash, because removing `switch.config.nemesis` would drop
        // `max_crashed` enforcement before the pending crash fires (#8289).
        if saw_delayed_crash && !step.nemesis {
            return None;
        }
        let rebased_from = if idx == 0 {
            current_root_ns
        } else {
            let rel = step.from_ns.checked_sub(saved_root_ns)?;
            let shifted = current_root_ns.checked_add(rel)?;
            if shifted < prev_rebased {
                return None;
            }
            shifted
        };
        if fault_end < u64::MAX && rebased_from >= fault_end {
            return None;
        }
        let mut rebased_faults = Vec::with_capacity(step.faults.len());
        for f in &step.faults {
            rebased_faults.push(rebase_and_validate_branch_fault(
                f,
                step.nemesis,
                step.from_ns,
                rebased_from,
                fault_end,
                current_node_count,
                disk_nodes,
                template.nemesis.as_ref(),
                edge_pause_adaptive,
            )?);
        }
        let mut rebased_delayed = Vec::with_capacity(step.delayed_faults.len());
        for (delay_ns, f) in &step.delayed_faults {
            let orig_fire = step.from_ns.checked_add(*delay_ns)?;
            let new_fire = rebased_from.checked_add(*delay_ns)?;
            let rf = rebase_and_validate_branch_fault(
                f,
                step.nemesis,
                orig_fire,
                new_fire,
                fault_end,
                current_node_count,
                disk_nodes,
                template.nemesis.as_ref(),
                edge_pause_adaptive,
            )?;
            if matches!(rf, BranchFault::Crash { .. }) {
                saw_delayed_crash = true;
            }
            rebased_delayed.push((*delay_ns, rf));
        }
        prev_rebased = rebased_from;
        let mut s = step.clone();
        s.from_ns = rebased_from;
        s.faults = rebased_faults;
        s.delayed_faults = rebased_delayed;
        out.push(s);
    }
    Some(out)
}

/// Distributes validated portable corpus seeds across shards (round-robin by
/// rank so sibling shards never duplicate identical seed replays) and reserves
/// room for fresh mutations when `max_branches` is bounded.
fn select_seeds_for_shard(
    lineages: Vec<Vec<LineageStep>>,
    shard: Option<ExploreShard>,
    max_branches: usize,
) -> Vec<Vec<LineageStep>> {
    let mut selected: Vec<Vec<LineageStep>> = match shard {
        Some(sh) if sh.count > 1 => lineages
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| idx % sh.count == sh.index)
            .map(|(_, lin)| lin)
            .collect(),
        _ => lineages,
    };
    if max_branches < usize::MAX {
        let cap = if max_branches >= 2 {
            max_branches / 2
        } else {
            1
        };
        selected.truncate(cap);
    }
    selected
}

impl PersistedCorpus {
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        write_json_atomic(path, self, "persisted exploration corpus")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading persisted corpus {}", path.display()))?;
        let corpus: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing persisted corpus {}", path.display()))?;
        if corpus.format_version != PERSISTED_CORPUS_VERSION {
            bail!(
                "unsupported persisted corpus version {} in {} (expected {})",
                corpus.format_version,
                path.display(),
                PERSISTED_CORPUS_VERSION
            );
        }
        Ok(corpus)
    }

    /// Loads and validates a `--corpus-in` file gracefully without failing the
    /// exploration run on missing, corrupt, unsupported-version, or stale
    /// cluster-ID/node-count/fault-policy entries. Valid lineages are
    /// prioritized deepest-first for live re-evaluation on the worker pool.
    #[cfg(test)]
    fn load_for_explore(
        path: &Path,
        current_root_ns: u64,
        current_node_count: usize,
        template: &BranchConfig,
        edge_pause_adaptive: bool,
    ) -> LoadedSeedCorpus {
        Self::load_for_explore_with_disks(
            path,
            current_root_ns,
            current_node_count,
            &[],
            template,
            edge_pause_adaptive,
            None,
        )
    }

    fn load_for_explore_with_disks(
        path: &Path,
        current_root_ns: u64,
        current_node_count: usize,
        disk_nodes: &[bool],
        template: &BranchConfig,
        edge_pause_adaptive: bool,
        operations: Option<&operations::Seeds>,
    ) -> LoadedSeedCorpus {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return LoadedSeedCorpus::default();
            }
            Err(_) => {
                return LoadedSeedCorpus {
                    lineages: Vec::new(),
                    dropped: 1,
                };
            }
        };
        let Ok(corpus) = serde_json::from_slice::<Self>(&bytes) else {
            return LoadedSeedCorpus {
                lineages: Vec::new(),
                dropped: 1,
            };
        };
        if corpus.format_version != PERSISTED_CORPUS_VERSION {
            return LoadedSeedCorpus {
                lineages: Vec::new(),
                dropped: corpus.entries.len().max(1),
            };
        }
        let mut ranked = corpus.entries;
        ranked.sort_by(|a, b| {
            b.depth
                .cmp(&a.depth)
                .then_with(|| b.new_features.cmp(&a.new_features))
                .then_with(|| b.features.cmp(&a.features))
        });
        let mut seen: HashSet<Vec<LineageStep>> = HashSet::new();
        let mut lineages = Vec::new();
        let mut dropped = 0usize;
        for entry in ranked {
            let Some(norm) = normalize_seed_lineage_with_disks(
                &entry.lineage,
                corpus.root_ns,
                current_root_ns,
                current_node_count,
                disk_nodes,
                template,
                edge_pause_adaptive,
            ) else {
                dropped += 1;
                continue;
            };
            // Reject stale inputs before the global cap and shard selection.
            if !operations::compatible(&norm, operations) {
                dropped += 1;
                continue;
            }
            if seen.insert(norm.clone()) {
                lineages.push(norm);
                if lineages.len() >= MAX_PERSISTED_CORPUS_ENTRIES {
                    break;
                }
            }
        }
        LoadedSeedCorpus { lineages, dropped }
    }
}

fn hash_cross_node_pair_u64(
    lo_node: u16,
    lo_hash: u64,
    hi_node: u16,
    hi_hash: u64,
) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-cov-pair-v1:");
    h.update(&lo_node.to_le_bytes());
    h.update(&lo_hash.to_le_bytes());
    h.update(&hi_node.to_le_bytes());
    h.update(&hi_hash.to_le_bytes());
    let out = h.finalize();
    u64::from_le_bytes(out.as_bytes()[..8].try_into().expect("8 bytes"))
}

/// Deterministic shard coordinates (`0 <= index < count`) for fanning one
/// exploration campaign across multiple workers or bare-metal Hotbed nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploreShard {
    pub index: usize,
    pub count: usize,
}

impl std::fmt::Display for ExploreShard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.index, self.count)
    }
}

impl ExploreShard {
    pub fn new(index: usize, count: usize) -> Result<Self> {
        if count == 0 {
            bail!("shard count must be at least 1");
        }
        if index >= count {
            bail!("shard index ({index}) must be less than shard count ({count})");
        }
        Ok(Self { index, count })
    }

    /// Derives a domain-separated deterministic RNG seed for this shard.
    /// Returns `base_seed` unchanged for the trivial single-shard case (`0/1`).
    pub fn derive_seed(self, base_seed: u64) -> u64 {
        if self.count <= 1 && self.index == 0 {
            return base_seed;
        }
        let mut h = blake3::Hasher::new();
        h.update(b"falsim-explore-shard-seed-v1:");
        h.update(&base_seed.to_le_bytes());
        h.update(&(self.index as u64).to_le_bytes());
        h.update(&(self.count as u64).to_le_bytes());
        let out = h.finalize();
        u64::from_le_bytes(out.as_bytes()[..8].try_into().expect("8 bytes"))
    }

    /// Partitions a total branch budget evenly across shards while keeping
    /// uncapped (`usize::MAX`) time-budget runs uncapped on every shard.
    pub fn partition_branches(self, total_branches: usize) -> usize {
        if total_branches == usize::MAX || self.count <= 1 {
            return total_branches;
        }
        let base = total_branches / self.count;
        let rem = total_branches % self.count;
        let share = base + usize::from(self.index < rem);
        share.max(1)
    }
}

impl std::str::FromStr for ExploreShard {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let Some((idx_s, cnt_s)) = s.trim().split_once('/') else {
            bail!("invalid --shard {s:?}: expected INDEX/COUNT (e.g. 0/4)");
        };
        let index: usize = idx_s
            .trim()
            .parse()
            .with_context(|| format!("invalid shard index in {s:?}"))?;
        let count: usize = cnt_s
            .trim()
            .parse()
            .with_context(|| format!("invalid shard count in {s:?}"))?;
        Self::new(index, count)
    }
}

/// Maximum `Point::Edge` entries retained in [`EarliestByTier::edge`] so
/// picking an `Edge` target stays bounded even when [`Virgin`] tracks hundreds
/// of thousands of SanCov edges. High-signal tiers (`State`, `Probe`,
/// `Syscall`) are never capped.
const MAX_EDGE_FRONTIER: usize = 2048;

/// Maximum rare or newly discovered `Point::Edge` timestamps stored per corpus
/// [`Entry`] for child inheritance tracking, bounding per-entry RAM to O(1)
/// regardless of total SanCov edge count.
const MAX_ENTRY_RARE_EDGES: usize = 1024;

/// Maximum organic runs an edge can have and still be tracked in per-entry
/// inheritance or `rare_earlier` checks.
const EDGE_RARE_TRACK_CAP: u32 = 16;

/// Maximum sample of newly discovered SanCov edge coordinates retained in
/// [`CorpusEntry::new_edges`] for `report.json` readability; the exact count
/// is preserved in [`CorpusEntry::new_edge_count`].
const MAX_CORPUS_REPORT_NEW_EDGES: usize = 64;

/// Deterministically selects up to `cap` evenly spaced items from `items`
/// while preserving their relative order.
fn stride_sample<T>(items: Vec<T>, cap: usize) -> Vec<T> {
    if items.len() <= cap {
        return items;
    }
    if cap == 0 {
        return Vec::new();
    }
    let len = items.len();
    let mut out = Vec::with_capacity(cap);
    let mut iter = items.into_iter().enumerate();
    for k in 0..cap {
        let target = (k * len) / cap;
        for (i, item) in iter.by_ref() {
            if i == target {
                out.push(item);
                break;
            }
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum PointTier {
    State,
    Probe,
    Syscall,
    Edge,
}

impl PointTier {
    #[inline]
    fn of(point: Point) -> Self {
        match point {
            Point::State { .. }
            | Point::CrossNodeState { .. }
            | Point::LtlObligation { .. } => Self::State,
            Point::Probe(_) => Self::Probe,
            Point::Syscall { .. } => Self::Syscall,
            Point::Edge { .. } => Self::Edge,
        }
    }
}

/// One active entry in [`EarliestByTier::edge`], bundling its corpus stepping
/// stone with its pick and win counters so evicting an edge retires all of its
/// statistics atomically and prevents late results or burst continuations from
/// recreating stale pick or win history.
#[derive(Clone, Copy, Debug)]
struct EdgeFrontierEntry {
    entry: usize,
    at_ns: u64,
    picks: u32,
    wins: f64,
}

/// Earliest-discovery map partitioned by [`PointTier`] so `State`, `Probe`,
/// and `Syscall` target selection never scans hundreds of thousands of
/// `Point::Edge` entries.
#[derive(Default)]
struct EarliestByTier {
    state: BTreeMap<Feature, (usize, u64)>,
    probe: BTreeMap<Feature, (usize, u64)>,
    syscall: BTreeMap<Feature, (usize, u64)>,
    edge: BTreeMap<Feature, EdgeFrontierEntry>,
}

impl EarliestByTier {
    #[inline]
    fn is_empty(&self) -> bool {
        self.state.is_empty()
            && self.probe.is_empty()
            && self.syscall.is_empty()
            && self.edge.is_empty()
    }

    #[inline]
    fn non_edge_tier(&self, tier: PointTier) -> &BTreeMap<Feature, (usize, u64)> {
        match tier {
            PointTier::State => &self.state,
            PointTier::Probe => &self.probe,
            PointTier::Syscall => &self.syscall,
            PointTier::Edge => unreachable!("use earliest.edge directly for PointTier::Edge"),
        }
    }

    #[inline]
    fn non_edge_tier_mut(&mut self, tier: PointTier) -> &mut BTreeMap<Feature, (usize, u64)> {
        match tier {
            PointTier::State => &mut self.state,
            PointTier::Probe => &mut self.probe,
            PointTier::Syscall => &mut self.syscall,
            PointTier::Edge => unreachable!("use earliest.edge directly for PointTier::Edge"),
        }
    }

    #[inline]
    fn get_earliest(&self, f: &Feature) -> Option<(usize, u64)> {
        match PointTier::of(f.point) {
            PointTier::Edge => self.edge.get(f).map(|e| (e.entry, e.at_ns)),
            tier => self.non_edge_tier(tier).get(f).copied(),
        }
    }

    #[inline]
    fn contains_key(&self, f: &Feature) -> bool {
        match PointTier::of(f.point) {
            PointTier::Edge => self.edge.contains_key(f),
            tier => self.non_edge_tier(tier).contains_key(f),
        }
    }

    #[inline]
    fn insert_non_edge(&mut self, f: Feature, val: (usize, u64)) -> Option<(usize, u64)> {
        self.non_edge_tier_mut(PointTier::of(f.point))
            .insert(f, val)
    }
}

impl std::ops::Index<&Feature> for EarliestByTier {
    type Output = (usize, u64);

    fn index(&self, f: &Feature) -> &Self::Output {
        &self.non_edge_tier(PointTier::of(f.point))[f]
    }
}

/// Flat per-`(node, module)` SanCov edge run counters indexed by edge `index`,
/// avoiding per-edge hash lookups and O(N_corpus * N_edges) RAM.
#[derive(Default)]
struct EdgeModuleStats {
    organic_runs: Vec<u32>,
    inherited_runs: Vec<u32>,
    /// Per-bucket hit counts in AFL mode (`bucket != 1`). Stays empty in
    /// Presence mode where `organic_runs + inherited_runs` is exact.
    afl_bucket_runs: Vec<[u32; 8]>,
}

impl EdgeModuleStats {
    #[inline]
    fn ensure_len(&mut self, min_len: usize) {
        if self.organic_runs.len() < min_len {
            self.organic_runs.resize(min_len, 0);
            self.inherited_runs.resize(min_len, 0);
        }
    }

    #[inline]
    fn ensure_afl_len(&mut self, min_len: usize) {
        if self.afl_bucket_runs.len() < min_len {
            self.afl_bucket_runs.resize(min_len, [0u32; 8]);
        }
    }

    #[inline]
    fn organic(&self, idx: u32) -> u64 {
        u64::from(self.organic_runs.get(idx as usize).copied().unwrap_or(0))
    }

    #[inline]
    fn inherited(&self, idx: u32) -> u64 {
        u64::from(self.inherited_runs.get(idx as usize).copied().unwrap_or(0))
    }

    #[inline]
    fn feature_runs(&self, idx: u32, bucket: u8) -> u64 {
        let i = idx as usize;
        let bit = bucket.trailing_zeros() as usize;
        if bit < 8
            && let Some(counts) = self.afl_bucket_runs.get(i)
            && counts[bit] > 0
        {
            return u64::from(counts[bit]);
        }
        u64::from(self.organic_runs.get(i).copied().unwrap_or(0))
            .saturating_add(u64::from(self.inherited_runs.get(i).copied().unwrap_or(0)))
    }
}

struct Entry {
    report: CorpusEntry,
    /// The virtual time its run ended at.
    end_ns: u64,
    /// Earliest virtual time this entry reached each non-edge `(node, point)`
    /// (`State`, `CrossNodeState`, `Probe`, `Syscall`), so children can tell
    /// inherited per-node points from organically discovered ones.
    points: FxHashMap<(u16, Point), u64>,
    /// Bounded earliest virtual times for novel or rare `Point::Edge` points
    /// reached by this entry (at most [`MAX_ENTRY_RARE_EDGES`]), preventing
    /// O(N_corpus * N_edges) RAM bloat while preserving accurate organic-rarity
    /// inheritance for genuinely rare edges.
    rare_edges: FxHashMap<(u16, u64, u32), u64>,
    /// BUGGIFY sites drawn in this entry with their active state and first-seen
    /// timestamp, so children only force or preserve sites already present in
    /// the parent's coverage region table at `fork_at`.
    drawn_buggify: Vec<DrawnSite>,
    /// Total features reached by this entry's run (for persisted corpus export).
    features_count: usize,
    /// Compact hashes of novel features discovered by this entry (capped).
    novel_feature_hashes: Vec<u64>,
    /// Absolute simulated work, including the prefix restored from a checkpoint.
    /// Host elapsed time varies with load and must not affect seeded choices.
    cluster_step: u64,
}

/// Key in the capped secondary frontier pool (cross-node concurrent probe pairs
/// and black-box `NetSwitch` exchange/topology signatures).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
enum SecondaryKey {
    /// Two probes active on different nodes within [`CONCURRENT_PAIR_WINDOW_NS`],
    /// node-scoped and canonicalized with `(lo_node, lo_hash) <= (hi_node, hi_hash)`.
    CrossNodePair {
        lo_node: u16,
        lo_hash: u64,
        hi_node: u16,
        hi_hash: u64,
    },
    /// Black-box `NetSwitch` exchange or 2-gram transition under active fault
    /// topology.
    SwitchSig(u64),
}

/// Earliest corpus stepping stone for one [`SecondaryKey`].
struct SecondaryPoint {
    entry: usize,
    at_ns: u64,
    node: u16,
    picks: u32,
}

/// Maximum entries retained in the secondary frontier pool on instrumented
/// clusters (rare cross-node concurrent probe pairs) and uninstrumented
/// clusters (black-box `NetSwitch` exchange/topology signatures).
const MAX_SECONDARY_FRONTIER_INSTRUMENTED: usize = 64;
const MAX_SECONDARY_FRONTIER_BLACKBOX: usize = 256;

/// Unique key for one probe/syscall transition queued in `Search::trigger_frontier`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct TriggerKey {
    node: u16,
    hash: u64,
    bucket: u8,
}

/// High-priority fork point recorded when a watched trigger probe/syscall fires.
struct TriggerPoint {
    entry: usize,
    at_ns: u64,
    node: u16,
    /// Next targeted fault shot index to dispatch for this transition.
    next_shot: usize,
    picks: u32,
}

/// Which frontier signal a fork job targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Feature(Feature),
    Max { node: u16, hash: u64, value: u64 },
    Secondary(SecondaryKey),
    Trigger(TriggerKey),
    Order,
}

/// One targeted probe-triggered fault shot: `(offset_ns, immediate_faults, delayed_faults)`.
type TriggerShot = (u64, Vec<BranchFault>, Vec<(u64, BranchFault)>);

/// One Pareto-optimal `(value, at_ns)` stepping stone for a `probe_max` site.
struct MaxPoint {
    value: u64,
    entry: usize,
    at_ns: u64,
    node: u16,
    picks: u32,
}

/// Pareto skyline of `(value, at_ns)` for one continuous progress probe
/// (`probe_max`), sorted by strictly increasing `value` and strictly
/// increasing `at_ns`. Earlier points have lower values but more remaining
/// virtual runway, so if the global peak hits a late-run dead end the search
/// falls back to earlier stepping stones automatically.
struct MaxFrontier {
    skyline: Vec<MaxPoint>,
    /// True when `value` holds an IEEE-754 sortable `u64` from
    /// [`falsim_trace::sdk::f64_to_sortable_u64`] (numeric Antithesis guidance).
    is_float: bool,
    /// Number of runs that strictly raised `best_value()`.
    improvements: u64,
    /// Number of fresh root runs that strictly raised `best_value()`: a
    /// trivial always-increasing counter improves on most roots, whereas a
    /// genuine progress gradient improves on forks.
    root_improvements: u64,
    /// Number of runs that reached `best_value()`.
    runs_at_best: u64,
}

const MAX_SKYLINE_LEN: usize = 24;

impl MaxFrontier {
    fn best_value(&self) -> u64 {
        self.skyline.last().map_or(0, |p| p.value)
    }

    fn best_picks(&self) -> u32 {
        self.skyline.last().map_or(0, |p| p.picks)
    }

    /// Returns whether `(value, at_ns)` improves the Pareto skyline without
    /// mutating it: `(admits, strict_new_peak)`.
    fn classifies(&self, value: u64, at_ns: u64) -> (bool, bool) {
        let best = self.best_value();
        if value > best {
            return (true, true);
        }
        // Dominated if any existing point has `p.value >= value` and reached
        // it at least as early (within 5% tolerance to ignore jitter).
        let dominated = self
            .skyline
            .iter()
            .any(|p| p.value >= value && p.at_ns <= at_ns.saturating_add(at_ns / 20));
        if dominated {
            return (false, false);
        }
        // Only admit non-peak skyline points when the peak itself is still
        // rare, so noisy or saturated metrics don't bloat the corpus.
        (self.runs_at_best <= 16, false)
    }

    /// Whether jumping from `old_best` to `new_val` is a major milestone
    /// (every step below 16, or at least +25% above 16 for integer counters;
    /// crossing zero or moving at least 25% of `|old|` / `0.25` for float
    /// guidance scores) that warrants preempting active bursts and resetting
    /// the plateau counter.
    fn is_milestone(&self, old_best: u64, new_val: u64) -> bool {
        if new_val <= old_best {
            return false;
        }
        if self.is_float {
            let old_f = falsim_trace::sdk::sortable_u64_to_f64(old_best);
            let new_f = falsim_trace::sdk::sortable_u64_to_f64(new_val);
            if !old_f.is_finite() || !new_f.is_finite() {
                return true;
            }
            if old_f < 0.0 && new_f >= 0.0 {
                return true;
            }
            (new_f - old_f) >= (old_f.abs() * 0.25).max(0.25)
        } else {
            old_best < 16 || new_val >= old_best.saturating_add(old_best / 4)
        }
    }

    /// Inserts `(value, entry, at_ns, node)` into the skyline and prunes any
    /// points it dominates (`p.value <= value && p.at_ns >= at_ns`).
    fn insert(&mut self, value: u64, entry: usize, at_ns: u64, node: u16, is_root: bool) {
        let old_best = self.best_value();
        let strict = value > old_best;
        let milestone = self.is_milestone(old_best, value);
        // Micro-increments past 16 inherit half the previous peak's picks so
        // +1 ticks (40 -> 41 -> 42) cannot loop the Max pool forever.
        let init_picks = if strict && !milestone {
            self.best_picks() / 2
        } else {
            0
        };
        self.skyline
            .retain(|p| !(p.value <= value && p.at_ns >= at_ns));
        self.skyline.push(MaxPoint {
            value,
            entry,
            at_ns,
            node,
            picks: init_picks,
        });
        self.skyline.sort_unstable_by_key(|p| (p.value, p.at_ns));
        if self.skyline.len() > MAX_SKYLINE_LEN {
            // Drop the interior point with the smallest relative value gap to
            // its upper neighbor, always preserving the peak (`last()`).
            if let Some(drop_idx) = (0..self.skyline.len() - 1).min_by_key(|&i| {
                self.skyline[i + 1]
                    .value
                    .saturating_sub(self.skyline[i].value)
            }) {
                self.skyline.remove(drop_idx);
            }
        }
        if strict {
            self.improvements += 1;
            if is_root {
                self.root_improvements += 1;
            }
            self.runs_at_best = 1;
        }
    }

    fn is_trivial_counter(&self, root_runs: u64) -> bool {
        self.root_improvements >= 6 && self.root_improvements * 2 > root_runs
    }

    fn note_pick(&mut self, value: u64) {
        if let Some(p) = self.skyline.iter_mut().find(|p| p.value == value) {
            p.picks += 1;
        } else if let Some(p) = self.skyline.last_mut() {
            p.picks += 1;
        }
    }
}

/// Mutation operators applied when forking a corpus entry at a frontier point.
/// Only operators permitted by the cluster's `NemesisConfig` and BUGGIFY
/// template are active; MOpt-style adaptive weights shift picks toward the
/// operators discovering new coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum MutOp {
    Reseed,
    Isolate,
    Heal,
    Pause,
    Clog,
    Crash,
    ReplaceNode,
    ClockStep,
    ClockDrift,
    StallDisk,
    DiskError,
    FlipBuggify,
    EdgePause,
}

/// A run to make: its lineage and the entry it forks.
struct Job {
    lineage: Vec<LineageStep>,
    parent: Option<usize>,
    /// The frontier target picked to fork at, which the run's news is credited to.
    target: Option<Target>,
    /// The mutation operator that produced this fork.
    op: Option<MutOp>,
    /// Resume a mandatory sibling on its owning worker.
    resume: bool,
    /// Re-evaluate a portable seed lineage loaded from `--corpus-in`.
    is_seed: bool,
}

/// Default fork burst length at one `(parent, at_ns)` fork moment before
/// picking a new frontier point; adaptive energy scales around this for fresh
/// or deep entries. Runs 2..N hit that worker's in-RAM checkpoint at `at_ns`
/// instead of replaying from the root, unless a brand-new point appears and
/// preempts the burst.
const FORK_BURST: usize = 6;

/// Worker-local state for an in-progress fork burst at one `(parent, at_ns)`.
struct Burst {
    parent: usize,
    at_ns: u64,
    focus_node: u16,
    target: Target,
    remaining: usize,
    epoch: u64,
}

/// The state every worker thread shares: the virgin map, the corpus, and
/// what to run next.
struct Search<'a> {
    recovery_prefixes: HashMap<String, crate::recovery::Prefix>,
    interrupted_audits: Vec<audit::Interrupted>,
    interrupted_interventions: Vec<crate::intervention::Intervention>,
    alternatives: alternatives::Frontier,
    operation_seed: usize,
    operations: Option<&'a operations::Seeds>,
    cfg: &'a SearchConfig,
    root_ns: u64,
    node_count: usize,
    /// Per-node mask indicating whether each node has a writable virtual data
    /// disk attached (`empty` = all nodes treated as disk-backed in tests).
    disk_nodes: Vec<bool>,
    rng: u64,
    salt: u64,
    started: Instant,
    dispatched: usize,
    completed_runs: u64,
    root_runs: u64,
    /// Runs of the first wave, which branch the root.
    first_wave: usize,
    virgin: Virgin,
    corpus: Vec<Entry>,
    /// For each feature, partitioned by [`PointTier`], the corpus entry whose
    /// run reached it earliest, and when: where a child forks to try again
    /// from it.
    earliest: EarliestByTier,
    /// Flat per-`(node, module)` SanCov edge run counters for O(1) rarity
    /// tracking without per-edge hash lookups.
    edge_stats: BTreeMap<(u16, u64), EdgeModuleStats>,
    /// O(1) tier presence flags latched on first organic discovery so `take()`
    /// never scans `organic_point_runs` or `edge_stats`.
    has_semantic_states: bool,
    has_explicit_probes: bool,
    has_edges: bool,
    /// Breakdown of admitted corpus entries between high-signal entries
    /// (states, probes, syscalls, max_probes, secondary, triggers) and pure
    /// `Point::Edge`-only entries so edge-only entries cannot flood the corpus.
    high_signal_corpus_entries: usize,
    edge_only_corpus_entries: usize,
    /// For each `(node, probe_max hash)`, the corpus skyline holding the
    /// highest values observed on that node so far.
    max_frontier: BTreeMap<(u16, u64), MaxFrontier>,
    /// Capped secondary frontier of concurrent cross-node probe pairs and
    /// black-box `NetSwitch` signatures (`<= MAX_SECONDARY_FRONTIER`).
    secondary_frontier: BTreeMap<SecondaryKey, SecondaryPoint>,
    /// High-priority probe/syscall transition fork points populated when
    /// `cfg.trigger_probes` matches an event in a completed branch.
    trigger_frontier: BTreeMap<TriggerKey, TriggerPoint>,
    orders: order::Frontier,
    /// Number of branches dispatched directly from `trigger_frontier`.
    trigger_forks: usize,
    /// Number of branches dispatched directly from `orders`.
    order_forks: usize,
    /// Total runs that observed each secondary key (tracks uniqueness & rarity).
    secondary_runs: HashMap<SecondaryKey, u64>,
    /// Organic discovery counts per `(node, point)` (excluding runs whose
    /// parent already reached that `(node, point)` before the fork) and
    /// inherited run counts, giving an empirical discovery probability
    /// `organic / eligible` that focuses the search on genuinely rare per-node
    /// frontier states without penalising a rare milestone for being forked
    /// repeatedly.
    organic_point_runs: FxHashMap<(u16, Point), u64>,
    inherited_point_runs: FxHashMap<(u16, Point), u64>,
    feature_runs: FxHashMap<Feature, u64>,
    /// Incremented whenever any run reaches a `(node, point)` no run had seen
    /// before, so workers preempt older bursts and jump to the new frontier.
    novel_point_epoch: u64,
    /// Runs completed since the last brand-new per-node point was found:
    /// low while climbing a productive frontier (stay focused on forks),
    /// higher during a plateau (mix in more fresh roots to reach new basins).
    runs_since_new_point: u64,
    /// How often each feature was picked to fork at, and how many children
    /// forked from it reached a probe, edge, or syscall no run had reached before.
    feature_picks: FxHashMap<Feature, u32>,
    feature_wins: FxHashMap<Feature, f64>,
    max_wins: HashMap<(u16, u64), f64>,
    secondary_wins: HashMap<SecondaryKey, f64>,
    /// MOpt-style adaptive mutation operator stats (attempts and wins with
    /// periodic sliding-window decay).
    op_attempts: HashMap<MutOp, f64>,
    op_wins: HashMap<MutOp, f64>,
    /// Per-worker LRU of `(parent, at_ns)` checkpoints hot in each worker's
    /// RAM (`KEPT_FORKS` capacity), used to discount replay cost on cache hits.
    worker_cache: Vec<Vec<(usize, u64)>>,
    names: BTreeMap<u64, String>,
    guidance_hashes: BTreeMap<u64, falsim_trace::sdk::GuidanceKind>,
    guidance: BTreeMap<String, (u64, GuidanceSummary)>,
    properties: BTreeMap<String, PropertySummary>,
    edge_pauses: u64,
    sched_fuzz_events: u64,
    saw_state_slots: bool,
    buggify_site_hashes: BTreeSet<u64>,
    syscall_arches: BTreeMap<u16, u32>,
    syscalls_dropped: u64,
    pending_seeds: VecDeque<Vec<LineageStep>>,
    /// `(seed, schedule)` pairs already reserved by imported seed roots so
    /// fresh root generation never duplicates in-flight or completed seeds.
    reserved_roots: HashSet<(u64, u64)>,
    corpus_loaded: usize,
    corpus_dropped: usize,
    outcomes: Vec<BranchOutcome>,
    growth: Vec<GrowthPoint>,
    sancov: RegionStats,
    failed: bool,
    stop_dispatch: bool,
    failure_sig_counts: HashMap<String, usize>,
    aborted_reason: Option<String>,
    #[cfg(test)]
    last_pick_agg_visits: usize,
    #[cfg(test)]
    last_pick_weight_visits: usize,
}

impl<'a> Search<'a> {
    #[cfg(test)]
    fn new(
        cfg: &'a SearchConfig,
        root_ns: u64,
        first_wave: usize,
        node_count: usize,
    ) -> Search<'a> {
        Self::new_with_disks(cfg, root_ns, first_wave, node_count, Vec::new(), None)
    }

    fn new_with_disks(
        cfg: &'a SearchConfig,
        root_ns: u64,
        first_wave: usize,
        node_count: usize,
        disk_nodes: Vec<bool>,
        operations: Option<&'a operations::Seeds>,
    ) -> Search<'a> {
        // Pool callers may also supply lineages directly without a corpus file.
        let mut pending_seeds = VecDeque::new();
        let mut corpus_dropped = cfg.seed_dropped;
        if cfg.mode == ExploreMode::Guided {
            for lineage in &cfg.seed_lineages {
                if !lineage.is_empty() && operations::compatible(lineage, operations) {
                    pending_seeds.push_back(lineage.clone());
                } else {
                    corpus_dropped += 1;
                }
            }
        }
        let reserved_roots = pending_seeds
            .iter()
            .filter_map(|lin| lin.first().map(|s| (s.seed, s.schedule)))
            .collect();
        Search {
            recovery_prefixes: HashMap::new(),
            interrupted_audits: Vec::new(),
            interrupted_interventions: Vec::new(),
            alternatives: Default::default(),
            operation_seed: 0,
            operations,
            cfg,
            root_ns,
            node_count,
            disk_nodes,
            rng: cfg.base_seed ^ 0x5257_4755_4944_4544,
            salt: 0,
            started: Instant::now(),
            dispatched: 0,
            completed_runs: 0,
            root_runs: 0,
            first_wave,
            virgin: Virgin::default(),
            corpus: Vec::new(),
            earliest: EarliestByTier::default(),
            edge_stats: BTreeMap::new(),
            has_semantic_states: false,
            has_explicit_probes: false,
            has_edges: false,
            high_signal_corpus_entries: 0,
            edge_only_corpus_entries: 0,
            max_frontier: BTreeMap::new(),
            secondary_frontier: BTreeMap::new(),
            trigger_frontier: BTreeMap::new(),
            orders: order::Frontier::default(),
            trigger_forks: 0,
            order_forks: 0,
            secondary_runs: HashMap::new(),
            organic_point_runs: FxHashMap::default(),
            inherited_point_runs: FxHashMap::default(),
            feature_runs: FxHashMap::default(),
            novel_point_epoch: 0,
            runs_since_new_point: 0,
            feature_picks: FxHashMap::default(),
            feature_wins: FxHashMap::default(),
            max_wins: HashMap::new(),
            secondary_wins: HashMap::new(),
            op_attempts: HashMap::new(),
            op_wins: HashMap::new(),
            worker_cache: (0..first_wave.max(1)).map(|_| Vec::new()).collect(),
            names: BTreeMap::new(),
            guidance_hashes: BTreeMap::new(),
            guidance: BTreeMap::new(),
            properties: BTreeMap::new(),
            edge_pauses: 0,
            sched_fuzz_events: 0,
            saw_state_slots: false,
            buggify_site_hashes: BTreeSet::new(),
            syscall_arches: BTreeMap::new(),
            syscalls_dropped: 0,
            pending_seeds,
            reserved_roots,
            corpus_loaded: 0,
            corpus_dropped,
            outcomes: Vec::new(),
            growth: Vec::new(),
            sancov: RegionStats::default(),
            failed: false,
            stop_dispatch: false,
            failure_sig_counts: HashMap::new(),
            aborted_reason: None,
            #[cfg(test)]
            last_pick_agg_visits: 0,
            #[cfg(test)]
            last_pick_weight_visits: 0,
        }
    }

    /// Furthest virtual timestamp (`>= self.root_ns`, `<= at_ns`) already
    /// cached on worker `wid` along `entry`'s lineage prefix. Returns
    /// `self.root_ns` on a cache miss, `at_ns` on an exact hit, and an
    /// intermediate timestamp when a shallower ancestor or earlier point on the
    /// same parent is warm.
    fn worker_cached_ns(&self, wid: usize, entry: usize, at_ns: u64) -> u64 {
        let Some(cache) = self.worker_cache.get(wid) else {
            return self.root_ns;
        };
        let mut best = self.root_ns;
        let target_lineage = &self.corpus[entry].report.lineage;
        let mut cur = Some(entry);
        let mut max_ns = at_ns;
        while let Some(id) = cur {
            let cur_lineage = &self.corpus[id].report.lineage;
            let is_prefix = cur_lineage.len() <= target_lineage.len()
                && target_lineage[..cur_lineage.len()] == cur_lineage[..];
            if is_prefix {
                for &(cached_entry, cached_at) in cache {
                    if cached_entry == id && cached_at <= max_ns && cached_at > best {
                        best = cached_at;
                    }
                }
                if cur_lineage.len() > 1 {
                    max_ns = max_ns.min(cur_lineage.last().map_or(max_ns, |s| s.from_ns));
                }
            }
            cur = self.corpus[id].report.parent;
        }
        best.min(at_ns)
    }

    fn push_worker_cache_entry(&mut self, wid: usize, entry: usize, at_ns: u64) {
        if self.worker_cache.len() <= wid {
            self.worker_cache.resize_with(wid + 1, Vec::new);
        }
        let cache = &mut self.worker_cache[wid];
        if let Some(pos) = cache.iter().position(|&k| k == (entry, at_ns)) {
            cache.remove(pos);
        }
        cache.push((entry, at_ns));
        if cache.len() > KEPT_FORKS {
            cache.remove(0);
        }
    }

    fn note_worker_cache(&mut self, wid: usize, parent: usize, at_ns: u64) {
        // Mirror `WarmCluster::run`, which caches intermediate step boundaries
        // along `parent`'s lineage prefix before caching `(parent, at_ns)`.
        let mut chain = Vec::new();
        let target_lineage = &self.corpus[parent].report.lineage;
        let mut cur = parent;
        while let Some(anc) = self.corpus[cur].report.parent {
            let cur_lineage = &self.corpus[cur].report.lineage;
            let anc_lineage = &self.corpus[anc].report.lineage;
            if anc_lineage.len() < cur_lineage.len()
                && cur_lineage.len() <= target_lineage.len()
                && target_lineage[..anc_lineage.len()] == anc_lineage[..]
            {
                let step_ns = cur_lineage.last().map_or(self.root_ns, |s| s.from_ns);
                chain.push((anc, step_ns));
            }
            cur = anc;
        }
        for (anc, step_ns) in chain.into_iter().rev() {
            self.push_worker_cache_entry(wid, anc, step_ns);
        }
        self.push_worker_cache_entry(wid, parent, at_ns);
    }

    /// Adaptive fork burst size for `(target, parent)`: fresh or deeper
    /// frontier entries earn more in-RAM forks before switching, while heavily
    /// explored entries shrink so stale frontiers clear quickly.
    fn burst_energy(&self, target: Target, parent: usize, base_burst: usize) -> usize {
        if base_burst <= 1 {
            return base_burst;
        }
        let depth = self.corpus[parent].report.lineage.len().saturating_sub(1);
        let picks = match target {
            Target::Feature(f) => match f.point {
                Point::Edge { .. } => self.earliest.edge.get(&f).map_or(0, |e| e.picks),
                _ => self.feature_picks.get(&f).copied().unwrap_or(0),
            },
            Target::Max { node, hash, value } => self
                .max_frontier
                .get(&(node, hash))
                .and_then(|mf| mf.skyline.iter().find(|p| p.value == value))
                .map_or(0, |p| p.picks),
            Target::Secondary(key) => self
                .secondary_frontier
                .get(&key)
                .map_or(0, |p| p.picks),
            Target::Trigger(key) => self
                .trigger_frontier
                .get(&key)
                .map_or(0, |p| p.picks),
            Target::Order => 0,
        };
        let mut energy = base_burst;
        if picks <= 2 {
            energy += 2;
        } else if picks > 12 {
            energy = energy.saturating_sub(2).max(3);
        }
        if depth >= 2 {
            energy += 2;
        }
        energy.clamp(3, 10)
    }

    fn next_u64(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `lo..=hi`.
    fn uniform(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        lo + self.next_u64() % (hi - lo + 1)
    }

    fn chance(&mut self, one_in: u64) -> bool {
        self.next_u64().is_multiple_of(one_in)
    }

    /// A step at `from_ns` with the next seed and schedule, as the flat
    /// sweep numbers them, skipping any `(seed, schedule)` reserved by an
    /// imported corpus root.
    fn fresh_step(&mut self, from_ns: u64) -> LineageStep {
        loop {
            self.salt += 1;
            let seed = self.cfg.base_seed.wrapping_add(self.salt);
            let schedule = self.salt;
            if !self.reserved_roots.contains(&(seed, schedule)) {
                return LineageStep {
                    audits: Vec::new(),
                    alternatives: Vec::new(),
                    operations: None,
                    from_ns,
                    seed,
                    schedule,
                    buggify: self.cfg.template.buggify_enabled,
                    nemesis: self.cfg.template.nemesis.is_some(),
                    force_buggify: Vec::new(),
                    faults: Vec::new(),
                    delayed_faults: Vec::new(),
                };
            }
        }
    }

    fn out_of_budget(&self) -> bool {
        self.dispatched >= self.cfg.max_branches
            || self.stop_dispatch
            || (self.failed && self.cfg.stop_on_failure)
            || self
                .cfg
                .time_budget
                .is_some_and(|b| self.started.elapsed() >= b)
    }

    #[cfg(test)]
    fn next_job(&mut self) -> Option<Job> {
        let mut none = None;
        self.next_job_in_burst(0, &mut none, 1)
    }

    /// Returns the next run for worker `wid`, continuing its active fork burst
    /// (so runs 2..N reuse its cached checkpoint at `at_ns`) unless the burst
    /// finished or a brand-new point preempted it.
    fn next_job_in_burst(
        &mut self,
        wid: usize,
        burst: &mut Option<Burst>,
        burst_len: usize,
    ) -> Option<Job> {
        if self.out_of_budget() {
            return None;
        }
        if let Some(job) = self.alternatives.next(wid) {
            self.dispatched += 1;
            return Some(job);
        }
        if self.cfg.max_branches.saturating_sub(self.dispatched) <= self.alternatives.reserved() {
            return None;
        }
        if let Some(input) = self
            .operations
            .as_ref()
            .and_then(|s| s.sequences.get(self.operation_seed))
        {
            self.operation_seed += 1;
            let operations = Some(input.clone());
            let mut root = self.fresh_step(self.root_ns);
            root.operations = operations;
            self.dispatched += 1;
            return Some(Job {
                lineage: vec![root],
                parent: None,
                target: None,
                op: None,
                resume: false,
                is_seed: false,
            });
        }
        // Guarantee mutation opportunities even to choices with no unique
        // features. Interleave follow-ups with ordinary frontier selection.
        if let Some(&parent) = self.alternatives.parents.front()
            && (self.corpus[parent].report.picks == 0
                || self.dispatched.is_multiple_of(4)
                || (self.earliest.is_empty()
                    && self.max_frontier.is_empty()
                    && self.secondary_frontier.is_empty()))
        {
            self.alternatives.parents.rotate_left(1);
            self.dispatched += 1;
            self.corpus[parent].report.picks += 1;
            let choice = alternatives::path(&self.corpus[parent].report.lineage)
                .last()
                .expect("choice parent");
            return Some(self.fork_from(parent, choice.at_ns, choice.node as u16));
        }
        let mut job = self.schedule_job(wid, burst, burst_len)?;
        if self.operations.is_some() && !job.is_seed && alternatives::path(&job.lineage).is_empty()
        {
            self.choose_operations(&mut job);
        }
        Some(job)
    }

    fn schedule_job(
        &mut self,
        wid: usize,
        burst: &mut Option<Burst>,
        burst_len: usize,
    ) -> Option<Job> {
        if self.cfg.mode == ExploreMode::Guided && !self.pending_seeds.is_empty() {
            if self
                .cfg
                .time_budget
                .is_some_and(|b| self.started.elapsed() >= b / 2)
            {
                // Reserve at least the second half of time-budgeted campaigns
                // strictly for fresh mutations/forks instead of seed replays.
                self.pending_seeds.clear();
            } else if (self.corpus.is_empty() || self.dispatched.is_multiple_of(2))
                && let Some(lineage) = self.pending_seeds.pop_front()
            {
                self.dispatched += 1;
                return Some(Job {
                    lineage,
                    parent: None,
                    target: None,
                    op: None,
                    resume: false,
                    is_seed: true,
                });
            }
        }
        // Leave at least every other slot for the ordinary and explicit
        // trigger frontiers, even with many possibly causal pairs.
        if self.cfg.mode == ExploreMode::Guided
            && self.dispatched >= self.first_wave
            && (self.dispatched - self.first_wave).is_multiple_of(2)
            && let Some(job) = self.next_order_job(wid)
        {
            self.dispatched += 1;
            return Some(job);
        }
        if let Some(b) = burst.as_mut() {
            if b.remaining > 0 && b.epoch == self.novel_point_epoch {
                b.remaining -= 1;
                self.dispatched += 1;
                match b.target {
                    Target::Feature(f) => match f.point {
                        Point::Edge { .. } => {
                            if let Some(ep) = self.earliest.edge.get_mut(&f) {
                                ep.picks += 1;
                            }
                        }
                        _ => {
                            *self.feature_picks.entry(f).or_insert(0) += 1;
                        }
                    },
                    Target::Max { node, hash, value } => {
                        if let Some(mf) = self.max_frontier.get_mut(&(node, hash)) {
                            mf.note_pick(value);
                        }
                    }
                    Target::Secondary(key) => {
                        if let Some(pt) = self.secondary_frontier.get_mut(&key) {
                            pt.picks += 1;
                        }
                    }
                    Target::Trigger(key) => {
                        if let Some(pt) = self.trigger_frontier.get_mut(&key) {
                            pt.picks += 1;
                        }
                    }
                    Target::Order => {}
                }
                let (parent, at_ns, focus_node, target) =
                    (b.parent, b.at_ns, b.focus_node, b.target);
                self.corpus[parent].report.picks += 1;
                self.note_worker_cache(wid, parent, at_ns);
                let mut job = self.fork_from(parent, at_ns, focus_node);
                job.target = Some(target);
                return Some(job);
            }
            *burst = None;
        }
        // High-priority probe-triggered fault/fork queue: whenever a watched
        // probe/syscall transition has pending targeted fault shots, preempt
        // normal exploration and inject them directly at/just after `at_ns`.
        if self.cfg.mode == ExploreMode::Guided
            && self.dispatched >= self.first_wave
            && !self.corpus.is_empty()
            && let Some(job) = self.next_trigger_job(wid)
        {
            self.dispatched += 1;
            *burst = None;
            return Some(job);
        }
        self.dispatched += 1;
        // Adaptive exploration-exploitation: while climbing a productive
        // frontier, spend ~98% of runs forking it; during a coverage plateau,
        // mix in fresh root runs (~25% of runs) to reach new rare basins, then
        // immediately snap back to pure climbing when a new point appears.
        let want_fresh_root = if !self.corpus.is_empty() && burst_len > 1 {
            if self.runs_since_new_point >= 24 {
                !self.chance(3)
            } else if self.runs_since_new_point >= 12 {
                self.chance(2)
            } else {
                self.chance(8)
            }
        } else {
            false
        };
        let fresh_root = self.cfg.mode == ExploreMode::Flat
            || (self.corpus_loaded == 0 && self.dispatched <= self.first_wave)
            || self.corpus.is_empty()
            || (self.earliest.is_empty()
                && self.max_frontier.is_empty()
                && self.secondary_frontier.is_empty())
            || (want_fresh_root && self.alternatives.parents.is_empty());
        if fresh_root {
            let step = self.fresh_step(self.root_ns);
            return Some(Job {
                lineage: vec![step],
                parent: None,
                target: None,
                op: None,
                resume: false,
                is_seed: false,
            });
        }
        let (target, parent, at, focus_node) = self.pick_target(wid);
        let energy = self.burst_energy(target, parent, burst_len);
        if energy > 1 {
            *burst = Some(Burst {
                parent,
                at_ns: at,
                focus_node,
                target,
                remaining: energy - 1,
                epoch: self.novel_point_epoch,
            });
        }
        self.note_worker_cache(wid, parent, at);
        let mut job = self.fork_from(parent, at, focus_node);
        job.target = Some(target);
        Some(job)
    }

    /// Picks a frontier target to fork at for worker `wid`: either a
    /// continuous max-probe frontier (`Target::Max`) or a discrete probe/edge
    /// feature (`Target::Feature`), returning `(target, entry, at_ns,
    /// focus_node)`.
    ///
    /// Entries whose checkpoint at `(entry, t)` is already hot in worker
    /// `wid`'s RAM cache have their cost discounted to the tail fraction
    /// `(end_ns - t) / (end_ns - root_ns)`, naturally raising checkpoint cache
    /// reuse across bursts.
    fn pick_target(&mut self, wid: usize) -> (Target, usize, u64, u16) {
        let root_ns = self.root_ns;
        // A restored worker resumes at the saved step. Its final step already
        // includes the prefix, so only discount the next worker's cached part.
        let full_steps = |e: &Entry| e.cluster_step.max(1) as f64;
        let mean_steps =
            self.corpus.iter().map(full_steps).sum::<f64>() / self.corpus.len().max(1) as f64;
        let completed = self.completed_runs.max(1);
        let root_runs = self.root_runs.max(1);
        let has_features = !self.earliest.is_empty();
        let has_max = !self.max_frontier.is_empty();
        let has_secondary = !self.secondary_frontier.is_empty();
        let has_fresh_max = self.max_frontier.values().any(|mf| {
            !mf.is_trivial_counter(root_runs)
                && mf.best_picks() < 8
                && mf.runs_at_best * 4 <= completed.max(4)
        });
        let has_state = !self.earliest.state.is_empty();
        let has_explicit_probe = !self.earliest.probe.is_empty();
        let has_edge = !self.earliest.edge.is_empty();
        let has_syscall = !self.earliest.syscall.is_empty();
        let is_rare_feature = |f: &Feature| -> bool {
            let (inherited, organic) = match f.point {
                Point::Edge { module, index } => {
                    let st = self.edge_stats.get(&(f.node, module));
                    (
                        st.map_or(0, |s| s.inherited(index)),
                        st.map_or(1, |s| s.organic(index)).max(1),
                    )
                }
                _ => {
                    let key = (f.node, f.point);
                    (
                        self.inherited_point_runs.get(&key).copied().unwrap_or(0),
                        self.organic_point_runs.get(&key).copied().unwrap_or(1),
                    )
                }
            };
            let eligible = completed.saturating_sub(inherited).max(organic);
            organic * 4 <= eligible.max(4)
        };
        let has_rare_feature = if has_state || has_explicit_probe {
            self.earliest
                .state
                .keys()
                .chain(self.earliest.probe.keys())
                .any(is_rare_feature)
        } else if has_edge {
            self.earliest.edge.keys().any(is_rare_feature)
        } else {
            self.earliest.syscall.keys().any(is_rare_feature)
        };
        let has_fresh_secondary = self.secondary_frontier.iter().any(|(k, p)| {
            p.picks < 6 && self.secondary_runs.get(k).copied().unwrap_or(1) * 4 <= completed.max(4)
        });
        let pick_max = match (has_features, has_max) {
            (false, true) => true,
            (true, true) => match (has_fresh_max, has_rare_feature) {
                (true, false) => !self.chance(4),
                (true, true) => self.chance(8),
                (false, true) => self.chance(16),
                (false, false) => self.chance(4),
            },
            _ => false,
        };
        let pick_secondary = if pick_max {
            false
        } else {
            match (has_features, has_secondary) {
                (false, true) => true,
                (true, true) => match (has_rare_feature || has_fresh_max, has_fresh_secondary) {
                    (false, true) => self.chance(4),
                    (false, false) => self.chance(8),
                    (true, true) => self.chance(16),
                    (true, false) => self.chance(32),
                },
                _ => false,
            }
        };
        if pick_secondary {
            let weights: Vec<(SecondaryKey, f64)> = self
                .secondary_frontier
                .iter()
                .map(|(&key, pt)| {
                    let seen = self.secondary_runs.get(&key).copied().unwrap_or(1).max(1) as f64;
                    let rarity = (completed as f64 + 1.0) / (seen + 0.5);
                    let kind_boost = match key {
                        SecondaryKey::CrossNodePair { .. } => 2.0,
                        SecondaryKey::SwitchSig(_) => 1.0,
                    };
                    let wins = self.secondary_wins.get(&key).copied().unwrap_or(0.0);
                    let entry = &self.corpus[pt.entry];
                    let base = full_steps(entry);
                    let span = entry.end_ns.saturating_sub(root_ns).max(1) as f64;
                    let cached_ns = self.worker_cached_ns(wid, pt.entry, pt.at_ns);
                    let expected = if cached_ns > root_ns {
                        let replay = pt.at_ns.saturating_sub(cached_ns);
                        let tail = entry.end_ns.saturating_sub(pt.at_ns);
                        base * (replay.saturating_add(tail) as f64 / span).clamp(0.15, 1.0)
                    } else {
                        base
                    };
                    let cost = (expected / mean_steps).clamp(0.1, 10.0);
                    let runway =
                        (entry.end_ns.saturating_sub(pt.at_ns) as f64 / span).clamp(0.05, 1.0);
                    let picks = f64::from(pt.picks);
                    let decay = (1.0 + picks) * (1.0 + picks);
                    (key, kind_boost * rarity * runway * (1.0 + wins) / decay / cost)
                })
                .collect();
            let total: f64 = weights.iter().map(|(_, w)| w).sum();
            let mut at_w = (self.next_u64() as f64 / u64::MAX as f64) * total;
            let mut chosen_key = weights[weights.len() - 1].0;
            for (k, w) in &weights {
                if at_w < *w {
                    chosen_key = *k;
                    break;
                }
                at_w -= w;
            }
            let (entry, t, focus_node) = {
                let pt = self
                    .secondary_frontier
                    .get_mut(&chosen_key)
                    .expect("chosen secondary");
                pt.picks += 1;
                (pt.entry, pt.at_ns, pt.node)
            };
            self.corpus[entry].report.picks += 1;
            let end = self.corpus[entry].end_ns.max(t);
            let at = if self.chance(4) {
                self.uniform(t, t + (end - t) / 2)
            } else {
                t
            };
            return (Target::Secondary(chosen_key), entry, at, focus_node);
        }
        if pick_max {
            // Stage 1: pick which `(node, max_probe)` to climb (one weight per
            // node-scoped max-probe so a probe with a larger skyline never
            // outvotes one with fewer entries, and productive probes outpace
            // random noise).
            let probe_weights: Vec<((u16, u64), f64)> = self
                .max_frontier
                .iter()
                .map(|(&key, mf)| {
                    let noise_factor = if mf.is_trivial_counter(root_runs) {
                        0.05
                    } else {
                        1.0
                    };
                    let rarity = (completed as f64 + 1.0) / (mf.runs_at_best as f64 + 0.5);
                    let wins = self.max_wins.get(&key).copied().unwrap_or(0.0);
                    let min_picks = mf
                        .skyline
                        .iter()
                        .map(|p| p.picks)
                        .min()
                        .unwrap_or(0) as f64;
                    let decay = (1.0 + min_picks) * (1.0 + min_picks);
                    (
                        key,
                        rarity * noise_factor * (1.0 + wins) * (1.0 + wins) / decay,
                    )
                })
                .collect();
            let total: f64 = probe_weights.iter().map(|(_, w)| w).sum();
            let mut at = (self.next_u64() as f64 / u64::MAX as f64) * total;
            let mut chosen_key = probe_weights[probe_weights.len() - 1].0;
            for (k, w) in &probe_weights {
                if at < *w {
                    chosen_key = *k;
                    break;
                }
                at -= w;
            }
            // Stage 2: pick a Pareto skyline point for `chosen_key`, favoring
            // high values with ample runway and low picks.
            let mf = &self.max_frontier[&chosen_key];
            let best = mf.best_value().max(1) as f64;
            let pt_weights: Vec<(usize, f64)> = mf
                .skyline
                .iter()
                .enumerate()
                .map(|(idx, pt)| {
                    let progress = ((pt.value as f64 + 1.0) / (best + 1.0)).powi(2);
                    let entry = &self.corpus[pt.entry];
                    let base = full_steps(entry);
                    let span = entry.end_ns.saturating_sub(root_ns).max(1) as f64;
                    let cached_ns = self.worker_cached_ns(wid, pt.entry, pt.at_ns);
                    let expected = if cached_ns > root_ns {
                        let replay = pt.at_ns.saturating_sub(cached_ns);
                        let tail = entry.end_ns.saturating_sub(pt.at_ns);
                        base * (replay.saturating_add(tail) as f64 / span).clamp(0.15, 1.0)
                    } else {
                        base
                    };
                    let cost = (expected / mean_steps).clamp(0.1, 10.0);
                    let runway =
                        (entry.end_ns.saturating_sub(pt.at_ns) as f64 / span).clamp(0.05, 1.0);
                    let picks = f64::from(pt.picks);
                    let decay = (1.0 + picks) * (1.0 + picks);
                    (idx, progress * runway / decay / cost)
                })
                .collect();
            let pt_total: f64 = pt_weights.iter().map(|(_, w)| w).sum();
            let mut pt_at = (self.next_u64() as f64 / u64::MAX as f64) * pt_total;
            let mut chosen_idx = pt_weights[pt_weights.len() - 1].0;
            for (idx, w) in &pt_weights {
                if pt_at < *w {
                    chosen_idx = *idx;
                    break;
                }
                pt_at -= w;
            }
            let (entry, t, value, focus_node) = {
                let mf = self.max_frontier.get_mut(&chosen_key).expect("chosen max");
                let pt = &mut mf.skyline[chosen_idx];
                pt.picks += 1;
                (pt.entry, pt.at_ns, pt.value, pt.node)
            };
            self.corpus[entry].report.picks += 1;
            let end = self.corpus[entry].end_ns.max(t);
            let at = if self.chance(4) {
                self.uniform(t, t + (end - t) / 2)
            } else {
                t
            };
            return (
                Target::Max {
                    node: chosen_key.0,
                    hash: chosen_key.1,
                    value,
                },
                entry,
                at,
                focus_node,
            );
        }
        let want_tier = if has_state {
            match (has_explicit_probe, has_edge, has_syscall) {
                (true, true, true) => {
                    let roll = self.next_u64() % 20;
                    if roll < 9 {
                        PointTier::State
                    } else if roll < 16 {
                        PointTier::Probe
                    } else if roll < 19 {
                        PointTier::Edge
                    } else {
                        PointTier::Syscall
                    }
                }
                (true, true, false) => {
                    let roll = self.next_u64() % 20;
                    if roll < 9 {
                        PointTier::State
                    } else if roll < 16 {
                        PointTier::Probe
                    } else {
                        PointTier::Edge
                    }
                }
                (true, false, true) => {
                    let roll = self.next_u64() % 20;
                    if roll < 10 {
                        PointTier::State
                    } else if roll < 18 {
                        PointTier::Probe
                    } else {
                        PointTier::Syscall
                    }
                }
                (true, false, false) => {
                    if self.chance(2) {
                        PointTier::State
                    } else {
                        PointTier::Probe
                    }
                }
                (false, true, true) => {
                    if !self.chance(4) {
                        PointTier::State
                    } else if self.chance(4) {
                        PointTier::Syscall
                    } else {
                        PointTier::Edge
                    }
                }
                (false, true, false) => {
                    if self.chance(4) {
                        PointTier::Edge
                    } else {
                        PointTier::State
                    }
                }
                (false, false, true) => {
                    if self.chance(4) {
                        PointTier::Syscall
                    } else {
                        PointTier::State
                    }
                }
                (false, false, false) => PointTier::State,
            }
        } else {
            match (has_explicit_probe, has_edge, has_syscall) {
                (true, true, true) => {
                    if !self.chance(4) {
                        PointTier::Probe
                    } else if self.chance(4) {
                        PointTier::Syscall
                    } else {
                        PointTier::Edge
                    }
                }
                (true, true, false) => {
                    if self.chance(4) {
                        PointTier::Edge
                    } else {
                        PointTier::Probe
                    }
                }
                (true, false, true) => {
                    if self.chance(4) {
                        PointTier::Syscall
                    } else {
                        PointTier::Probe
                    }
                }
                (true, false, false) => PointTier::Probe,
                (false, true, true) => {
                    if self.chance(4) {
                        PointTier::Syscall
                    } else {
                        PointTier::Edge
                    }
                }
                (false, true, false) => PointTier::Edge,
                (false, false, true) => PointTier::Syscall,
                (false, false, false) => PointTier::Probe,
            }
        };
        #[cfg(test)]
        let mut agg_visits = 0usize;
        #[cfg(test)]
        let mut weight_visits = 0usize;
        let weights: Vec<(Feature, f64)> = if want_tier == PointTier::Edge {
            let mut lowest: FxHashMap<(u16, Point), u8> =
                FxHashMap::with_capacity_and_hasher(self.earliest.edge.len(), Default::default());
            let mut point_picks: FxHashMap<(u16, Point), u32> =
                FxHashMap::with_capacity_and_hasher(self.earliest.edge.len(), Default::default());
            for (f, ep) in &self.earliest.edge {
                #[cfg(test)]
                {
                    agg_visits += 1;
                }
                let key = (f.node, f.point);
                let b = lowest.entry(key).or_insert(f.bucket);
                *b = (*b).min(f.bucket);
                if ep.picks > 0 {
                    *point_picks.entry(key).or_insert(0) += ep.picks;
                }
            }
            self.earliest
                .edge
                .iter()
                .map(|(f, ep)| {
                    #[cfg(test)]
                    {
                        weight_visits += 1;
                    }
                    let key = (f.node, f.point);
                    let is_first = lowest[&key] == f.bucket;
                    let (first, rarity) = match f.point {
                        Point::Edge { module, index } => {
                            let st = self.edge_stats.get(&(f.node, module));
                            if is_first {
                                let inherited = st.map_or(0, |s| s.inherited(index));
                                let organic = st.map_or(1, |s| s.organic(index)).max(1);
                                let eligible = completed.saturating_sub(inherited).max(organic);
                                let p_hat = (organic as f64 + 0.5) / (eligible as f64 + 1.0);
                                (1.0, 1.0 / p_hat)
                            } else {
                                let hits = st
                                    .map_or(1, |s| s.feature_runs(index, f.bucket))
                                    .max(1) as f64;
                                let p_hat = (hits + 0.5) / (completed as f64 + 1.0);
                                (0.01, (1.0 / p_hat).sqrt())
                            }
                        }
                        _ => (1.0, 1.0),
                    };
                    let picks = f64::from(point_picks.get(&key).copied().unwrap_or(0));
                    let entry = &self.corpus[ep.entry];
                    let base = full_steps(entry);
                    let span = entry.end_ns.saturating_sub(root_ns).max(1) as f64;
                    let cached_ns = self.worker_cached_ns(wid, ep.entry, ep.at_ns);
                    let expected = if cached_ns > root_ns {
                        let replay = ep.at_ns.saturating_sub(cached_ns);
                        let tail = entry.end_ns.saturating_sub(ep.at_ns);
                        base * (replay.saturating_add(tail) as f64 / span).clamp(0.15, 1.0)
                    } else {
                        base
                    };
                    let cost = (expected / mean_steps).clamp(0.1, 10.0);
                    let runway =
                        (entry.end_ns.saturating_sub(ep.at_ns) as f64 / span).clamp(0.05, 1.0);
                    let decay = (1.0 + picks) * (1.0 + picks);
                    (*f, first * rarity * runway * (1.0 + ep.wins) / decay / cost)
                })
                .collect()
        } else {
            let tier_map = self.earliest.non_edge_tier(want_tier);
            let mut lowest: FxHashMap<(u16, Point), u8> =
                FxHashMap::with_capacity_and_hasher(tier_map.len(), Default::default());
            let mut point_picks: FxHashMap<(u16, Point), u32> = FxHashMap::default();
            for f in tier_map.keys() {
                #[cfg(test)]
                {
                    agg_visits += 1;
                }
                let key = (f.node, f.point);
                let b = lowest.entry(key).or_insert(f.bucket);
                *b = (*b).min(f.bucket);
                if let Some(&p) = self.feature_picks.get(f)
                    && p > 0
                {
                    *point_picks.entry(key).or_insert(0) += p;
                }
            }
            tier_map
                .iter()
                .map(|(f, &(entry_idx, t))| {
                    #[cfg(test)]
                    {
                        weight_visits += 1;
                    }
                    let key = (f.node, f.point);
                    let is_first = lowest[&key] == f.bucket;
                    let (first, rarity) = if is_first {
                        let inherited =
                            self.inherited_point_runs.get(&key).copied().unwrap_or(0);
                        let organic = self.organic_point_runs.get(&key).copied().unwrap_or(1);
                        let eligible = completed.saturating_sub(inherited).max(organic);
                        let p_hat = (organic as f64 + 0.5) / (eligible as f64 + 1.0);
                        (1.0, 1.0 / p_hat)
                    } else {
                        let hits = self.feature_runs.get(f).copied().unwrap_or(1).max(1) as f64;
                        let p_hat = (hits + 0.5) / (completed as f64 + 1.0);
                        (0.01, (1.0 / p_hat).sqrt())
                    };
                    // Prioritize simultaneous cross-node state combinations and
                    // newly opened LTL recovery/liveness obligation windows.
                    let state_boost = if matches!(
                        f.point,
                        Point::CrossNodeState { .. } | Point::LtlObligation { .. }
                    ) {
                        2.0
                    } else {
                        1.0
                    };
                    // Collapse picks across buckets of the same `(node, point)`
                    // while keeping distinct nodes independent.
                    let picks = f64::from(point_picks.get(&key).copied().unwrap_or(0));
                    let wins = self.feature_wins.get(f).copied().unwrap_or(0.0);
                    let entry = &self.corpus[entry_idx];
                    let base = full_steps(entry);
                    let span = entry.end_ns.saturating_sub(root_ns).max(1) as f64;
                    let cached_ns = self.worker_cached_ns(wid, entry_idx, t);
                    let expected = if cached_ns > root_ns {
                        let replay = t.saturating_sub(cached_ns);
                        let tail = entry.end_ns.saturating_sub(t);
                        base * (replay.saturating_add(tail) as f64 / span).clamp(0.15, 1.0)
                    } else {
                        base
                    };
                    let cost = (expected / mean_steps).clamp(0.1, 10.0);
                    let runway = (entry.end_ns.saturating_sub(t) as f64 / span).clamp(0.05, 1.0);
                    let decay = (1.0 + picks) * (1.0 + picks);
                    (
                        *f,
                        state_boost * first * rarity * runway * (1.0 + wins) / decay / cost,
                    )
                })
                .collect()
        };
        #[cfg(test)]
        {
            self.last_pick_agg_visits = agg_visits;
            self.last_pick_weight_visits = weight_visits;
        }
        let total: f64 = weights.iter().map(|(_, w)| w).sum();
        let mut at = (self.next_u64() as f64 / u64::MAX as f64) * total;
        let mut chosen = weights[weights.len() - 1].0;
        for (f, w) in &weights {
            if at < *w {
                chosen = *f;
                break;
            }
            at -= w;
        }
        let (entry, t) = if want_tier == PointTier::Edge {
            let ep = self
                .earliest
                .edge
                .get_mut(&chosen)
                .expect("chosen edge in frontier");
            ep.picks += 1;
            (ep.entry, ep.at_ns)
        } else {
            *self.feature_picks.entry(chosen).or_insert(0) += 1;
            self.earliest[&chosen]
        };
        self.corpus[entry].report.picks += 1;
        let end = self.corpus[entry].end_ns.max(t);
        let at = if t >= end {
            // Feature was only observed at run end (e.g. a run shorter than
            // `sample_ns` or an exit-time syscall/probe): forking at `end`
            // leaves zero runway for mutations, so back off into the parent's
            // active prefix `[from, midpoint]`.
            let from = self.corpus[entry]
                .report
                .lineage
                .last()
                .map_or(root_ns, |s| s.from_ns);
            if self.chance(2) {
                from
            } else {
                self.uniform(from, from + end.saturating_sub(from) / 2)
            }
        } else if self.chance(4) {
            self.uniform(t, t + (end - t) / 2)
        } else {
            t
        };
        (Target::Feature(chosen), entry, at, chosen.node)
    }

    fn node_has_disk(&self, node: usize) -> bool {
        self.disk_nodes.get(node).copied().unwrap_or(true)
    }

    fn disk_eligible_nodes(&self, eligible: &[usize]) -> Vec<usize> {
        eligible
            .iter()
            .copied()
            .filter(|&n| self.node_has_disk(n))
            .collect()
    }

    /// Eligible mutation operators permitted by this search's fault model.
    fn enabled_ops(&self, nemesis_on: bool, buggify_on: bool) -> Vec<MutOp> {
        let mut ops = vec![MutOp::Reseed];
        if nemesis_on
            && let Some(nem) = &self.cfg.template.nemesis
            && !nem.eligible_nodes.is_empty()
        {
            let has_disk_eligible = !self.disk_eligible_nodes(&nem.eligible_nodes).is_empty();
            if (nem.partition_prob_ppm > 0 || nem.asymmetric_partition_prob_ppm > 0)
                && nem.eligible_nodes.len() >= 2
            {
                ops.push(MutOp::Isolate);
            }
            if nem.heal_prob_ppm > 0 || nem.pause_prob_ppm > 0 || nem.clog_prob_ppm > 0 {
                ops.push(MutOp::Heal);
            }
            if nem.pause_prob_ppm > 0 {
                ops.push(MutOp::Pause);
            }
            if nem.clog_prob_ppm > 0 {
                ops.push(MutOp::Clog);
            }
            if nem.crash_prob_ppm > 0 && nem.max_crashed > 0 {
                ops.push(MutOp::Crash);
            }
            if nem.replace_prob_ppm > 0 && nem.max_crashed > 0 {
                ops.push(MutOp::ReplaceNode);
            }
            if nem.clock_step_prob_ppm > 0 {
                ops.push(MutOp::ClockStep);
            }
            if nem.clock_drift_prob_ppm > 0 {
                ops.push(MutOp::ClockDrift);
            }
            if nem.disk_stall_prob_ppm > 0 && has_disk_eligible {
                ops.push(MutOp::StallDisk);
            }
            if nem.disk_error_prob_ppm > 0 && has_disk_eligible {
                ops.push(MutOp::DiskError);
            }
        }
        if buggify_on {
            ops.push(MutOp::FlipBuggify);
        }
        if self.cfg.edge_pause_adaptive {
            ops.push(MutOp::EdgePause);
        }
        ops
    }

    /// MOpt-style adaptive operator choice: samples among enabled operators by
    /// their smoothed recent win rate, keeping a floor on `Reseed` and every
    /// enabled fault operator so no phase transition is ever starved.
    fn pick_mut_op(&mut self, nemesis_on: bool, buggify_on: bool) -> MutOp {
        let ops = self.enabled_ops(nemesis_on, buggify_on);
        if ops.len() == 1 {
            return ops[0];
        }
        let weights: Vec<(MutOp, f64)> = ops
            .into_iter()
            .map(|op| {
                let attempts = self.op_attempts.get(&op).copied().unwrap_or(0.0);
                let wins = self.op_wins.get(&op).copied().unwrap_or(0.0);
                let rate = (wins + 1.0) / (attempts + 4.0);
                let floor = if op == MutOp::Reseed { 0.30 } else { 0.05 };
                (op, rate.max(floor))
            })
            .collect();
        let total: f64 = weights.iter().map(|(_, w)| w).sum();
        let mut at = (self.next_u64() as f64 / u64::MAX as f64) * total;
        let mut chosen = weights[weights.len() - 1].0;
        for (op, w) in &weights {
            if at < *w {
                chosen = *op;
                break;
            }
            at -= w;
        }
        chosen
    }

    /// Picks a target eligible node for a fault mutation, half the time
    /// targeting `focus_node` (if eligible) and half the time targeting a
    /// different eligible peer (so e.g. isolating the current leader lets the
    /// focus follower win election).
    fn pick_fault_victim(&mut self, eligible: &[usize], focus_node: u16) -> usize {
        let focus = focus_node as usize;
        let focus_eligible = eligible.contains(&focus);
        if focus_eligible && (eligible.len() == 1 || self.chance(2)) {
            return focus;
        }
        if focus_eligible && eligible.len() > 1 {
            let idx = (self.next_u64() % (eligible.len() - 1) as u64) as usize;
            return eligible
                .iter()
                .copied()
                .filter(|&n| n != focus)
                .nth(idx)
                .unwrap_or(eligible[0]);
        }
        eligible[(self.next_u64() % eligible.len() as u64) as usize]
    }

    /// Builds a 2-group symmetric partition isolating `victim` from its
    /// eligible peers, half the time keeping non-eligible nodes (e.g. clients)
    /// on `victim`'s side so clients can exercise a stale leader.
    fn isolate_groups(
        &mut self,
        eligible: &[usize],
        total_nodes: usize,
        victim: usize,
    ) -> Vec<Vec<usize>> {
        let non_eligible: Vec<usize> = (0..total_nodes)
            .filter(|n| !eligible.contains(n))
            .collect();
        let (g1, g2) = if !non_eligible.is_empty() && self.chance(2) {
            let mut with_clients = vec![victim];
            with_clients.extend(non_eligible);
            let peers: Vec<usize> = eligible.iter().copied().filter(|&n| n != victim).collect();
            (with_clients, peers)
        } else {
            let others: Vec<usize> = (0..total_nodes).filter(|&n| n != victim).collect();
            (vec![victim], others)
        };
        vec![g1, g2]
    }

    /// A child of entry `parent` forked at virtual time `at`, with a fresh
    /// seed and schedule (resetting drawn BUGGIFY sites) plus an MOpt-selected
    /// mutation operator: pure reseed, BUGGIFY site toggle, or a structured
    /// cluster fault permitted by the spec's `NemesisConfig`.
    fn fork_from(&mut self, parent: usize, at: u64, focus_node: u16) -> Job {
        let mut lineage = self.corpus[parent].report.lineage.clone();
        let last = lineage
            .last()
            .cloned()
            .expect("a corpus entry has a lineage");
        let fault_end = self.cfg.template.fault_window.end;
        let max_step_at = if fault_end < u64::MAX {
            fault_end.saturating_sub(1).max(last.from_ns)
        } else {
            u64::MAX
        };
        let anchor = alternatives::path(&lineage).last().map(|c| c.at_ns);
        let clamped_at = at.min(max_step_at).max(anchor.unwrap_or(0));
        if clamped_at <= last.from_ns && anchor.is_none_or(|ns| last.from_ns > ns) {
            // A sibling: the parent's last step again, reseeded.
            lineage.pop();
        }
        let step_at = clamped_at.max(last.from_ns);
        let mut step = self.fresh_step(step_at);
        step.buggify = self.cfg.template.buggify_enabled;
        step.nemesis = last.nemesis;
        if self.cfg.template.buggify_enabled && self.chance(10) {
            step.buggify = false;
        }
        if self.cfg.template.nemesis.is_some() && !step.nemesis && self.chance(4) {
            step.nemesis = true;
        }
        let present: Vec<(u64, bool)> = if step.buggify {
            let fork_at = step.from_ns;
            let mut present_map: BTreeMap<u64, bool> = BTreeMap::new();
            for s in &self.corpus[parent].drawn_buggify {
                if s.first_ns <= fork_at && fork_at < s.until_ns {
                    *present_map.entry(s.hash).or_insert(false) |= s.active;
                }
            }
            present_map.into_iter().collect()
        } else {
            Vec::new()
        };
        let op = self.pick_mut_op(step.nemesis, step.buggify && !present.is_empty());
        if step.buggify {
            let active: Vec<u64> = present
                .iter()
                .filter(|(_, is_active)| *is_active)
                .map(|(hash, _)| *hash)
                .collect();
            if op == MutOp::FlipBuggify && !present.is_empty() {
                let idx = (self.next_u64() % present.len() as u64) as usize;
                let (hash, is_active) = present[idx];
                step.force_buggify.push((hash, !is_active));
            } else if !active.is_empty() && self.chance(2) {
                // Keep at most two active sites live in the parent at `fork_at`
                // so a fault chain can continue without ratcheting every site
                // permanently on across deeper lineages.
                let keep = active.len().min(2);
                let start = (self.next_u64() % active.len() as u64) as usize;
                for i in 0..keep {
                    step.force_buggify
                        .push((active[(start + i) % active.len()], true));
                }
            } else if !present.is_empty() && self.chance(4) {
                let idx = (self.next_u64() % present.len() as u64) as usize;
                let (hash, is_active) = present[idx];
                step.force_buggify.push((hash, !is_active));
            }
        }
        if step.nemesis
            && let Some(nem) = self.cfg.template.nemesis.clone()
        {
            let eligible = &nem.eligible_nodes;
            let total_nodes = self
                .node_count
                .max(eligible.iter().copied().max().map_or(0, |m| m + 1));
            const DELAY_TICKS: [u64; 4] = [2, 4, 8, 16];
            match op {
                MutOp::Isolate if eligible.len() >= 2 => {
                    let victim = self.pick_fault_victim(eligible, focus_node);
                    let peers: Vec<usize> =
                        eligible.iter().copied().filter(|&n| n != victim).collect();
                    let asymmetric_only =
                        nem.partition_prob_ppm == 0 && nem.asymmetric_partition_prob_ppm > 0;
                    // Keep the MOpt operator space compact by folding partition
                    // shapes under `Isolate`: 40% symmetric isolate, 30%
                    // asymmetric/bridge partition, 30% timed 2-step sequence
                    // (`Isolate -> Heal` or `Isolate -> Swap`). When only
                    // `asymmetric_partition_prob_ppm` is enabled, emit only
                    // asymmetric/bridge partitions.
                    let shape_roll = if asymmetric_only {
                        5
                    } else {
                        self.next_u64() % 10
                    };
                    match shape_roll {
                        0..=3 => {
                            let groups = self.isolate_groups(eligible, total_nodes, victim);
                            step.faults.push(BranchFault::Partition { groups });
                        }
                        4..=6 => {
                            let blocked = if eligible.len() >= 3 && self.chance(2) {
                                let peer = peers[(self.next_u64() % peers.len() as u64) as usize];
                                vec![(victim, peer), (peer, victim)]
                            } else if self.chance(2) {
                                peers.into_iter().map(|p| (victim, p)).collect()
                            } else {
                                peers.into_iter().map(|p| (p, victim)).collect()
                            };
                            step.faults
                                .push(BranchFault::AsymmetricPartition { blocked });
                        }
                        _ => {
                            let groups = self.isolate_groups(eligible, total_nodes, victim);
                            step.faults.push(BranchFault::Partition { groups });
                            let ticks =
                                DELAY_TICKS[(self.next_u64() % DELAY_TICKS.len() as u64) as usize];
                            let delay_ns = nem.tick_ns.max(1).saturating_mul(ticks);
                            if step_at.saturating_add(delay_ns) < fault_end {
                                if nem.heal_prob_ppm > 0 && self.chance(2) {
                                    step.delayed_faults.push((delay_ns, BranchFault::Heal));
                                    if nem.pause_prob_ppm > 0 {
                                        for &n in eligible {
                                            step.delayed_faults
                                                .push((delay_ns, BranchFault::Resume { node: n }));
                                        }
                                    }
                                } else {
                                    let next_victim =
                                        peers[(self.next_u64() % peers.len() as u64) as usize];
                                    let next_groups =
                                        self.isolate_groups(eligible, total_nodes, next_victim);
                                    step.delayed_faults.push((delay_ns, BranchFault::Heal));
                                    step.delayed_faults.push((
                                        delay_ns,
                                        BranchFault::Partition {
                                            groups: next_groups,
                                        },
                                    ));
                                }
                            }
                        }
                    }
                }
                MutOp::Heal => {
                    let disk_eligible = self.disk_eligible_nodes(eligible);
                    step.faults.push(BranchFault::Heal);
                    if nem.clog_prob_ppm > 0 {
                        step.faults.push(BranchFault::UnclogAll);
                    }
                    if nem.pause_prob_ppm > 0 {
                        for &n in eligible {
                            step.faults.push(BranchFault::Resume { node: n });
                        }
                    }
                    if nem.disk_stall_prob_ppm > 0 {
                        for &n in &disk_eligible {
                            step.faults.push(BranchFault::UnstallDisk { node: n });
                        }
                    }
                    if nem.disk_error_prob_ppm > 0 {
                        for &n in &disk_eligible {
                            step.faults.push(BranchFault::SetDiskError {
                                node: n,
                                io_error_ppm: 0,
                                until_ns: step_at,
                            });
                        }
                    }
                }
                MutOp::Pause if !eligible.is_empty() => {
                    let victim = self.pick_fault_victim(eligible, focus_node);
                    // Resume any other paused eligible node first so we stay
                    // within `max_crashed`.
                    for &n in eligible {
                        if n != victim {
                            step.faults.push(BranchFault::Resume { node: n });
                        }
                    }
                    step.faults.push(BranchFault::Pause { node: victim });
                    // Half the time pair `Pause` with a scheduled `Resume`
                    // (bounded GC / VM stall).
                    if self.chance(2) {
                        let ticks =
                            DELAY_TICKS[(self.next_u64() % DELAY_TICKS.len() as u64) as usize];
                        let delay_ns = nem.tick_ns.max(1).saturating_mul(ticks);
                        if step_at.saturating_add(delay_ns) < fault_end {
                            step.delayed_faults
                                .push((delay_ns, BranchFault::Resume { node: victim }));
                        }
                    }
                }
                MutOp::Clog if !eligible.is_empty() => {
                    let victim = self.pick_fault_victim(eligible, focus_node);
                    let ticks = 1 + (self.next_u64() % 4);
                    let until_ns = step_at
                        .saturating_add(nem.tick_ns.max(1).saturating_mul(ticks))
                        .min(fault_end);
                    step.faults.push(BranchFault::ClogNode {
                        node: victim,
                        until_ns,
                    });
                }
                MutOp::Crash if !eligible.is_empty() => {
                    let victim = self.pick_fault_victim(eligible, focus_node);
                    step.faults.push(BranchFault::Crash { node: victim });
                }
                MutOp::ReplaceNode if !eligible.is_empty() => {
                    let victim = self.pick_fault_victim(eligible, focus_node);
                    step.faults.push(BranchFault::ReplaceNode { node: victim });
                }
                MutOp::ClockStep if !eligible.is_empty() => {
                    let victim = self.pick_fault_victim(eligible, focus_node);
                    let max_step = if nem.max_clock_step_ns == 0 {
                        falsim_vmm::net::DEFAULT_NEMESIS_MAX_CLOCK_STEP_NS
                    } else {
                        nem.max_clock_step_ns
                    };
                    let delta_ns = 1 + (self.next_u64() % max_step);
                    step.faults.push(BranchFault::StepClock {
                        node: victim,
                        delta_ns,
                    });
                }
                MutOp::ClockDrift if !eligible.is_empty() => {
                    let victim = self.pick_fault_victim(eligible, focus_node);
                    let max_drift = if nem.max_clock_drift_ppm == 0 {
                        falsim_vmm::net::DEFAULT_NEMESIS_MAX_CLOCK_DRIFT_PPM
                    } else {
                        nem.max_clock_drift_ppm.min(500_000)
                    };
                    let span = u64::from(max_drift) * 2 + 1;
                    let drift_ppm = ((self.next_u64() % span) as i64 - i64::from(max_drift)) as i32;
                    step.faults.push(BranchFault::SetClockDrift {
                        node: victim,
                        drift_ppm,
                    });
                }
                MutOp::StallDisk => {
                    let disk_eligible = self.disk_eligible_nodes(eligible);
                    if !disk_eligible.is_empty() {
                        let victim = self.pick_fault_victim(&disk_eligible, focus_node);
                        let max_dur = if nem.max_disk_stall_ns == 0 {
                            falsim_vmm::net::DEFAULT_NEMESIS_MAX_DISK_STALL_NS
                        } else {
                            nem.max_disk_stall_ns
                        };
                        let dur = 1 + (self.next_u64() % max_dur);
                        let until_ns = step_at.saturating_add(dur).min(fault_end);
                        if until_ns > step_at {
                            step.faults.push(BranchFault::StallDisk {
                                node: victim,
                                until_ns,
                            });
                        }
                    }
                }
                MutOp::DiskError => {
                    let disk_eligible = self.disk_eligible_nodes(eligible);
                    if !disk_eligible.is_empty() {
                        let victim = self.pick_fault_victim(&disk_eligible, focus_node);
                        let max_dur = if nem.max_disk_error_ns == 0 {
                            falsim_vmm::net::DEFAULT_NEMESIS_MAX_DISK_ERROR_NS
                        } else {
                            nem.max_disk_error_ns
                        };
                        let dur = 1 + (self.next_u64() % max_dur);
                        let until_ns = step_at.saturating_add(dur).min(fault_end);
                        let io_error_ppm = if nem.disk_error_io_ppm == 0 {
                            falsim_vmm::net::DEFAULT_NEMESIS_DISK_ERROR_IO_PPM
                        } else {
                            nem.disk_error_io_ppm.min(1_000_000)
                        };
                        if until_ns > step_at {
                            step.faults.push(BranchFault::SetDiskError {
                                node: victim,
                                io_error_ppm,
                                until_ns,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        if op == MutOp::EdgePause {
            // When base edge pausing is 0, mutated forks sample active rare-edge
            // pause rates; when base is already non-zero, also allow dialing back
            // to 0 to explore fast unpaused interleavings alongside higher rates.
            const FROM_ZERO: [u32; 3] = [25_000, 100_000, 250_000];
            const FROM_ACTIVE: [u32; 4] = [0, 25_000, 100_000, 250_000];
            let ppm = if self.cfg.base_edge_pause_ppm == 0 {
                FROM_ZERO[(self.next_u64() % FROM_ZERO.len() as u64) as usize]
            } else {
                FROM_ACTIVE[(self.next_u64() % FROM_ACTIVE.len() as u64) as usize]
            };
            step.faults.push(BranchFault::SetEdgePause {
                ppm,
                adaptive: true,
            });
        }
        lineage.push(step);
        Job {
            lineage,
            parent: Some(parent),
            target: None,
            op: Some(op),
            resume: false,
            is_seed: false,
        }
    }

    /// Builds the ordered list of targeted immediate fault shots `(offset_ns,
    /// faults, delayed_faults)` for a watched probe/syscall transition at
    /// `(focus_node, at_ns)`, strictly honoring `self.cfg.template.nemesis` and
    /// `self.cfg.template.fault_window`.
    fn build_trigger_shots(&self, focus_node: u16, at_ns: u64) -> Vec<TriggerShot> {
        let fault_end = self.cfg.template.fault_window.end;
        let mut shots: Vec<TriggerShot> = Vec::new();
        if let Some(nem) = &self.cfg.template.nemesis
            && !nem.eligible_nodes.is_empty()
        {
            let eligible = &nem.eligible_nodes;
            let focus = focus_node as usize;
            let victim = if eligible.contains(&focus) {
                focus
            } else {
                eligible[0]
            };
            let peers: Vec<usize> = eligible.iter().copied().filter(|&n| n != victim).collect();
            let tick = nem.tick_ns.max(1);

            if nem.crash_prob_ppm > 0 && nem.max_crashed > 0 {
                let delay = tick.saturating_mul(2).min(200_000_000);
                for offset in [1u64, 0u64] {
                    let step_at = at_ns.saturating_add(offset);
                    let mut delayed = Vec::new();
                    if nem.restart_prob_ppm > 0 && step_at.saturating_add(delay) < fault_end {
                        delayed.push((delay, BranchFault::Restart { node: victim }));
                    }
                    shots.push((offset, vec![BranchFault::Crash { node: victim }], delayed));
                }
            }
            if (nem.asymmetric_partition_prob_ppm > 0 || nem.partition_prob_ppm > 0)
                && !peers.is_empty()
            {
                let delay = tick.saturating_mul(4).min(400_000_000);
                let out_blocked: Vec<(usize, usize)> = peers.iter().map(|&p| (victim, p)).collect();
                let mut delayed0 = Vec::new();
                if nem.heal_prob_ppm > 0 && at_ns.saturating_add(delay) < fault_end {
                    delayed0.push((delay, BranchFault::Heal));
                }
                shots.push((
                    0,
                    vec![BranchFault::AsymmetricPartition {
                        blocked: out_blocked,
                    }],
                    delayed0,
                ));
                let in_blocked: Vec<(usize, usize)> = peers.iter().map(|&p| (p, victim)).collect();
                let mut delayed1 = Vec::new();
                if nem.heal_prob_ppm > 0
                    && at_ns.saturating_add(1).saturating_add(delay) < fault_end
                {
                    delayed1.push((delay, BranchFault::Heal));
                }
                shots.push((
                    1,
                    vec![BranchFault::AsymmetricPartition {
                        blocked: in_blocked,
                    }],
                    delayed1,
                ));
            }
            if nem.clog_prob_ppm > 0 && !peers.is_empty() {
                let dur = tick.saturating_mul(2).min(250_000_000);
                let until_ns = at_ns.saturating_add(dur).min(fault_end);
                if until_ns > at_ns {
                    shots.push((
                        0,
                        vec![BranchFault::ClogLink {
                            from: victim,
                            to: peers[0],
                            until_ns,
                        }],
                        Vec::new(),
                    ));
                }
            }
            let disk_eligible = self.disk_eligible_nodes(eligible);
            let disk_victim = if disk_eligible.contains(&focus) {
                Some(focus)
            } else {
                disk_eligible.first().copied()
            };
            if nem.disk_stall_prob_ppm > 0
                && let Some(dv) = disk_victim
            {
                let max_dur = if nem.max_disk_stall_ns == 0 {
                    falsim_vmm::net::DEFAULT_NEMESIS_MAX_DISK_STALL_NS
                } else {
                    nem.max_disk_stall_ns
                };
                let dur = (max_dur / 2).max(1);
                let until_ns = at_ns.saturating_add(dur).min(fault_end);
                if until_ns > at_ns {
                    shots.push((
                        0,
                        vec![BranchFault::StallDisk {
                            node: dv,
                            until_ns,
                        }],
                        Vec::new(),
                    ));
                }
            }
            if nem.disk_error_prob_ppm > 0
                && let Some(dv) = disk_victim
            {
                let max_dur = if nem.max_disk_error_ns == 0 {
                    falsim_vmm::net::DEFAULT_NEMESIS_MAX_DISK_ERROR_NS
                } else {
                    nem.max_disk_error_ns
                };
                let dur = (max_dur / 2).max(1);
                let until_ns = at_ns.saturating_add(dur).min(fault_end);
                let io_error_ppm = if nem.disk_error_io_ppm == 0 {
                    falsim_vmm::net::DEFAULT_NEMESIS_DISK_ERROR_IO_PPM
                } else {
                    nem.disk_error_io_ppm.min(1_000_000)
                };
                if until_ns > at_ns {
                    shots.push((
                        0,
                        vec![BranchFault::SetDiskError {
                            node: dv,
                            io_error_ppm,
                            until_ns,
                        }],
                        Vec::new(),
                    ));
                }
            }
            if nem.pause_prob_ppm > 0 {
                let delay = tick.saturating_mul(2).min(200_000_000);
                let mut delayed = Vec::new();
                if at_ns.saturating_add(1).saturating_add(delay) < fault_end {
                    delayed.push((delay, BranchFault::Resume { node: victim }));
                }
                shots.push((1, vec![BranchFault::Pause { node: victim }], delayed));
            }
        }
        if shots.is_empty() {
            // Without an active nemesis fault profile, still fork right at and
            // immediately after the watched probe with a fresh schedule/seed.
            shots.push((1, Vec::new(), Vec::new()));
            shots.push((0, Vec::new(), Vec::new()));
        }
        shots
    }

    /// Dispatches the next pending targeted fault fork from `trigger_frontier`,
    /// returning `None` once all currently discovered trigger transitions have
    /// completed their targeted fault sweep.
    fn next_trigger_job(&mut self, wid: usize) -> Option<Job> {
        let mut chosen: Option<(TriggerKey, usize, u64, u16, usize)> = None;
        for (&key, pt) in &self.trigger_frontier {
            let total_shots = self.build_trigger_shots(pt.node, pt.at_ns).len();
            if pt.next_shot < total_shots {
                let rank = (pt.next_shot, pt.at_ns, key);
                if chosen.is_none_or(|(ck, _, cat, _, cs)| rank < (cs, cat, ck)) {
                    chosen = Some((key, pt.entry, pt.at_ns, pt.node, pt.next_shot));
                }
            }
        }
        let (key, parent, at_ns, focus_node, shot_idx) = chosen?;
        let shots = self.build_trigger_shots(focus_node, at_ns);
        let (offset, faults, delayed_faults) = shots.into_iter().nth(shot_idx)?;
        if let Some(pt) = self.trigger_frontier.get_mut(&key) {
            pt.next_shot += 1;
            pt.picks += 1;
        }
        self.trigger_forks += 1;
        self.corpus[parent].report.picks += 1;

        let mut lineage = self.corpus[parent].report.lineage.clone();
        let fault_end = self.cfg.template.fault_window.end;
        let target_at = if fault_end < u64::MAX {
            at_ns
                .saturating_add(offset)
                .min(fault_end.saturating_sub(1))
        } else {
            at_ns.saturating_add(offset)
        };
        // Truncate any suffix steps occurring at or after `target_at` so a
        // trigger observed in a parent's prefix injects at the exact hit time
        // instead of sliding forward to the parent's final step (#8343).
        while lineage.last().is_some_and(|s| s.from_ns >= target_at) {
            lineage.pop();
        }
        let step_at = target_at.max(self.root_ns);
        self.note_worker_cache(wid, parent, step_at);
        let mut step = self.fresh_step(step_at);
        step.buggify = self.cfg.template.buggify_enabled;
        step.nemesis = self.cfg.template.nemesis.is_some();
        step.faults = faults;
        step.delayed_faults = delayed_faults;
        lineage.push(step);
        Some(Job {
            lineage,
            parent: Some(parent),
            target: Some(Target::Trigger(key)),
            op: None,
            resume: false,
            is_seed: false,
        })
    }

    /// The branch a step runs under.
    fn branch(&self, step: &LineageStep) -> BranchConfig {
        lineage_step_branch(&self.cfg.template, step)
    }

    fn steps(&self, lineage: &[LineageStep]) -> Vec<(u64, BranchConfig)> {
        lineage
            .iter()
            .map(|s| (s.from_ns, self.branch(s)))
            .collect()
    }

    fn merge_guidance(&mut self, obs: &[GuidanceBranchObs]) {
        for g in obs {
            self.guidance_hashes.insert(guidance_hash(&g.id), g.kind);
            self.guidance
                .entry(g.id.clone())
                .and_modify(|(best_score, summary)| {
                    summary.hits = summary.hits.saturating_add(g.hits);
                    if g.best_score > *best_score {
                        *best_score = g.best_score;
                        summary.best_value = g.best_value;
                    }
                })
                .or_insert_with(|| {
                    (
                        g.best_score,
                        GuidanceSummary {
                            kind: g.kind,
                            maximize: g.maximize,
                            best_value: g.best_value,
                            hits: g.hits,
                        },
                    )
                });
        }
    }

    /// Keeps the temporal properties that a branch discarded at the campaign
    /// cutoff had left open. Unless another branch decides them, the campaign
    /// has not checked them and must not pass.
    fn note_undecided(&mut self, props: &[(String, PropertyBranchObs)]) {
        let undecided: Vec<_> = props
            .iter()
            .filter(|(_, p)| p.inconclusive_hits > 0)
            .cloned()
            .collect();
        self.merge_properties(&undecided, true);
    }

    fn merge_properties(&mut self, props: &[(String, PropertyBranchObs)], count_branch: bool) {
        for (id, prop) in props {
            let entry = self
                .properties
                .entry(id.clone())
                .or_insert_with(|| PropertySummary {
                    kind: prop.kind,
                    must_hit: prop.must_hit,
                    registered: prop.registered,
                    hits: 0,
                    true_hits: 0,
                    false_hits: 0,
                    inconclusive_hits: 0,
                    branches_hit: 0,
                    branches_true: 0,
                    branches_false: 0,
                    branches_inconclusive: 0,
                });
            if prop.must_hit {
                entry.must_hit = true;
                if entry.kind == falsim_trace::sdk::PropertyKind::AlwaysOrUnreachable
                    && prop.kind == falsim_trace::sdk::PropertyKind::Always
                {
                    entry.kind = falsim_trace::sdk::PropertyKind::Always;
                }
            }
            entry.registered |= prop.registered;
            entry.hits = entry.hits.saturating_add(prop.hits);
            entry.true_hits = entry.true_hits.saturating_add(prop.true_hits);
            entry.false_hits = entry.false_hits.saturating_add(prop.false_hits);
            entry.inconclusive_hits = entry
                .inconclusive_hits
                .saturating_add(prop.inconclusive_hits);
            if count_branch {
                if prop.hits > 0 {
                    entry.branches_hit += 1;
                }
                if prop.true_hits > 0 {
                    entry.branches_true += 1;
                }
                if prop.false_hits > 0 {
                    entry.branches_false += 1;
                }
                if prop.inconclusive_hits > 0 {
                    entry.branches_inconclusive += 1;
                }
            }
        }
    }

    /// Seeds campaign-level warm-root guidance and property observations once
    /// before branches execute, so pre-fork warm-up activity is never counted
    /// again per branch.
    fn seed_warm_root(
        &mut self,
        root_guidance: &[GuidanceBranchObs],
        root_properties: &[(String, PropertyBranchObs)],
        root_edge_pauses: u64,
        root_sched_fuzz_events: u64,
    ) {
        self.merge_guidance(root_guidance);
        self.merge_properties(root_properties, false);
        self.edge_pauses = self.edge_pauses.saturating_add(root_edge_pauses);
        self.sched_fuzz_events = self
            .sched_fuzz_events
            .saturating_add(root_sched_fuzz_events);
    }

    /// Updates the bounded [`EarliestByTier::edge`] frontier for admitted
    /// corpus entry `id`, preserving up to [`MAX_EDGE_FRONTIER`] rarest edges
    /// so `PointTier::Edge` picks remain fast and concentrated on rare paths.
    fn update_earliest_edges(
        &mut self,
        id: usize,
        earlier_existing_edges: Vec<(Feature, u64)>,
        new_edge_candidates: Vec<(Feature, u64, bool)>,
    ) {
        for (f, t) in earlier_existing_edges {
            if let Some(ep) = self.earliest.edge.get_mut(&f) {
                ep.entry = id;
                ep.at_ns = t;
            }
        }
        if new_edge_candidates.is_empty() {
            return;
        }
        let mut primary: Vec<(Feature, u64)> = Vec::new();
        let mut secondary: Vec<(Feature, u64)> = Vec::new();
        for (f, t, is_new_point) in new_edge_candidates {
            if is_new_point {
                primary.push((f, t));
            } else {
                secondary.push((f, t));
            }
        }
        let primary = stride_sample(primary, MAX_EDGE_FRONTIER);
        let secondary = if primary.len() < MAX_EDGE_FRONTIER {
            stride_sample(secondary, MAX_EDGE_FRONTIER - primary.len())
        } else {
            Vec::new()
        };

        let make_entry = |t: u64| EdgeFrontierEntry {
            entry: id,
            at_ns: t,
            picks: 0,
            wins: 0.0,
        };

        if self.earliest.edge.len() + primary.len() <= MAX_EDGE_FRONTIER {
            for (f, t) in primary {
                self.earliest.edge.insert(f, make_entry(t));
            }
        } else {
            let mut lowest: FxHashMap<(u16, Point), u8> =
                FxHashMap::with_capacity_and_hasher(self.earliest.edge.len(), Default::default());
            for f in self.earliest.edge.keys() {
                let b = lowest.entry((f.node, f.point)).or_insert(f.bucket);
                *b = (*b).min(f.bucket);
            }
            // Ascending sort so `.pop()` yields the least valuable entry first:
            // higher AFL buckets, then higher organic run counts (more common),
            // then higher pick counts, then deterministic `Feature` tie-break.
            let mut victims: Vec<(bool, u32, u32, Feature)> = self
                .earliest
                .edge
                .iter()
                .map(|(&f, ep)| {
                    let is_higher = lowest[&(f.node, f.point)] != f.bucket;
                    let runs = match f.point {
                        Point::Edge { module, index } => self
                            .edge_stats
                            .get(&(f.node, module))
                            .map_or(1, |s| s.organic(index).min(u64::from(u32::MAX)) as u32),
                        _ => 1,
                    };
                    (is_higher, runs, ep.picks, f)
                })
                .collect();
            victims.sort_unstable();
            for (f, t) in primary {
                if self.earliest.edge.len() < MAX_EDGE_FRONTIER {
                    self.earliest.edge.insert(f, make_entry(t));
                    continue;
                }
                let cand_runs = match f.point {
                    Point::Edge { module, index } => self
                        .edge_stats
                        .get(&(f.node, module))
                        .map_or(1, |s| s.organic(index).min(u64::from(u32::MAX)) as u32),
                    _ => 1,
                };
                if let Some(&(v_higher, v_runs, v_picks, v_feat)) = victims.last()
                    && (v_higher, v_runs, v_picks) > (false, cand_runs, 0)
                {
                    victims.pop();
                    // Removing `v_feat` from `earliest.edge` retires its
                    // bundled `picks` and `wins` atomically.
                    self.earliest.edge.remove(&v_feat);
                    self.earliest.edge.insert(f, make_entry(t));
                } else {
                    break;
                }
            }
        }
        // Only admit AFL higher-bucket edges when spare slots exist; never
        // evict first-hit edges for bucket jitter.
        for (f, t) in secondary {
            if self.earliest.edge.len() >= MAX_EDGE_FRONTIER {
                break;
            }
            self.earliest.edge.insert(f, make_entry(t));
        }
    }

    /// Takes a finished run in: its features into the virgin map, and the
    /// run into the corpus if it set any new one or reached a rare feature
    /// meaningfully earlier.
    #[cfg(test)]
    fn take(&mut self, job: Job, result: RunResult) -> BranchOutcome {
        self.take_on(0, job, result)
    }

    fn take_on(&mut self, wid: usize, mut job: Job, result: RunResult) -> BranchOutcome {
        let RunResult {
            alternatives,
            mut outcome,
            coverage,
            trace: _,
            executed_steps,
            source_inputs: _,
        } = result;
        if let Some(error) = outcome.error.take() {
            self.alternatives
                .observe(wid, &job.lineage, &alternatives, None);
            return self.take_error_with_observed(job, error, alternatives);
        }
        let at_ms = self.started.elapsed().as_millis() as u64;
        let branch = self.outcomes.len();
        let is_root = job.parent.is_none();
        self.completed_runs += 1;
        let explicit = job.resume || !alternatives.menus.is_empty();
        let completed = outcome.stop != ClusterStop::TimedOut
            && (outcome.stop != ClusterStop::MaxVirtualTime || alternatives.virtual_endpoint);
        self.alternatives.observe(
            wid,
            &job.lineage,
            &alternatives,
            completed.then_some(outcome.passed),
        );
        if let Some(first) = job.lineage.first_mut() {
            first.audits = alternatives.audits;
            first.alternatives = alternatives.choices;
        }
        let executed_lineage = apply_executed_lineage(&mut outcome, &job.lineage, executed_steps);
        if let Some(prefix) = alternatives.recovery_prefix {
            self.recovery_prefixes
                .entry(failure_signature(&outcome))
                .or_insert(prefix);
        }
        if job.is_seed {
            if executed_lineage.is_empty() {
                self.corpus_dropped += 1;
            } else {
                self.corpus_loaded += 1;
            }
        }
        if is_root {
            self.root_runs += 1;
        }
        if coverage.saw_state_slots {
            self.saw_state_slots = true;
        }
        let fork_at = executed_lineage.last().map_or(0, |s| s.from_ns);
        if let Some(p) = job.parent {
            for (&key, &pt_ns) in &self.corpus[p].points {
                if pt_ns <= fork_at {
                    *self.inherited_point_runs.entry(key).or_insert(0) += 1;
                }
            }
            for (&(node, module, idx), &pt_ns) in &self.corpus[p].rare_edges {
                if pt_ns <= fork_at {
                    let i = idx as usize;
                    let st = self.edge_stats.entry((node, module)).or_default();
                    st.ensure_len(i + 1);
                    st.inherited_runs[i] = st.inherited_runs[i].saturating_add(1);
                }
            }
        }
        for &(node, arch) in &coverage.syscall_arches {
            if arch != 0 {
                self.syscall_arches.entry(node).or_insert(arch);
            }
        }
        self.merge_guidance(&coverage.guidance);
        self.merge_properties(&coverage.properties, true);
        self.edge_pauses = self.edge_pauses.saturating_add(coverage.edge_pauses);
        self.sched_fuzz_events = self
            .sched_fuzz_events
            .saturating_add(coverage.sched_fuzz_events);
        for site in &coverage.buggify_sites {
            self.buggify_site_hashes.insert(site.hash);
        }
        self.syscalls_dropped = self.syscalls_dropped.max(coverage.syscalls_dropped);

        // Separate high-signal non-edge points (`State`, `Probe`, `Syscall`)
        // from any synthetic test `Point::Edge` items in `coverage.features`.
        let total_run_features = coverage.total_features();
        let mut run_points: FxHashMap<(u16, Point), u64> = FxHashMap::with_capacity_and_hasher(
            coverage.features.len().min(4096),
            Default::default(),
        );
        let mut test_edge_first_ns: FxHashMap<(u16, u64, u32), u64> = FxHashMap::default();
        for &(key, t) in &coverage.point_first_ns {
            match key.1 {
                Point::Edge { module, index } => {
                    test_edge_first_ns
                        .entry((key.0, module, index))
                        .and_modify(|cur| *cur = (*cur).min(t))
                        .or_insert(t);
                }
                _ => {
                    let entry_t = run_points.entry(key).or_insert(t);
                    *entry_t = (*entry_t).min(t);
                }
            }
        }
        type EdgeHitRecord = (u32, u8, u64, u64);
        let mut non_edge_timed: Vec<(Feature, u64)> = Vec::new();
        let mut non_edge_feats: Vec<Feature> = Vec::new();
        let mut test_edges_by_mod: BTreeMap<(u16, u64), Vec<EdgeHitRecord>> = BTreeMap::new();
        for &(f, t) in &coverage.features {
            match f.point {
                Point::Edge { module, index } => {
                    if (index as usize) >= falsim_vmm::coverage::COUNTERS_LEN
                        || f.bucket.count_ones() != 1
                    {
                        continue;
                    }
                    let pt_t = test_edge_first_ns
                        .get(&(f.node, module, index))
                        .copied()
                        .map_or(t, |pt| pt.min(t));
                    test_edges_by_mod
                        .entry((f.node, module))
                        .or_default()
                        .push((index, f.bucket, t, pt_t));
                }
                _ => {
                    *self.feature_runs.entry(f).or_insert(0) += 1;
                    let entry_t = run_points.entry((f.node, f.point)).or_insert(t);
                    *entry_t = (*entry_t).min(t);
                    non_edge_timed.push((f, t));
                    non_edge_feats.push(f);
                }
            }
        }
        let mut brand_new_state = false;
        let mut brand_new_probe = false;
        let mut brand_new_edge = false;
        let mut brand_new_syscall = false;
        for &key in run_points.keys() {
            let inherited = job.parent.is_some_and(|p| {
                self.corpus[p]
                    .points
                    .get(&key)
                    .is_some_and(|&pt_ns| pt_ns <= fork_at)
            });
            if !inherited {
                let count = self.organic_point_runs.entry(key).or_insert(0);
                if *count == 0 {
                    match key.1 {
                        Point::State { .. }
                        | Point::CrossNodeState { .. }
                        | Point::LtlObligation { .. } => {
                            brand_new_state = true;
                            self.has_semantic_states = true;
                        }
                        Point::Probe(_) => {
                            brand_new_probe = true;
                            self.has_explicit_probes = true;
                        }
                        Point::Syscall { .. } => brand_new_syscall = true,
                        Point::Edge { .. } => {}
                    }
                }
                *count += 1;
            }
        }

        // Ingest all SanCov edges (from compact `coverage.module_edges` on real
        // workers and any synthetic `Point::Edge` items from unit tests) in one
        // flat per-module pass with zero per-edge hash lookups.
        let mut novel_edges = 0usize;
        let mut novel_edge_features = 0usize;
        let mut rare_earlier_edge = false;
        let mut new_edges_sample: Vec<(u16, u64, u32)> = Vec::new();
        let mut earlier_existing_edges: Vec<(Feature, u64)> = Vec::new();
        let mut new_edge_candidates: Vec<(Feature, u64, bool)> = Vec::new();
        let mut entry_new_rare_edges: Vec<((u16, u64, u32), u64)> = Vec::new();
        let mut entry_other_rare_edges: Vec<((u16, u64, u32), u64)> = Vec::new();
        {
            let parent_rare_edges = job.parent.map(|p| &self.corpus[p].rare_edges);
            let earliest_edge = &self.earliest.edge;
            let virgin = &mut self.virgin;
            let edge_stats = &mut self.edge_stats;
            let has_edges_flag = &mut self.has_edges;

            let mut ingest_edge = |node: u16,
                                   module: u64,
                                   seen: &mut Vec<u8>,
                                   virgin_edge_points: &mut usize,
                                   virgin_features: &mut usize,
                                   stats: &mut EdgeModuleStats,
                                   idx: u32,
                                   bucket: u8,
                                   ft: u64,
                                   pt_first_ns: u64,
                                   track_afl: bool,
                                   first_occ_in_run: bool| {
                let i = idx as usize;
                if i >= seen.len() {
                    seen.resize(i + 1, 0);
                }
                if i >= stats.organic_runs.len() {
                    stats.ensure_len(i + 1);
                }
                if track_afl || bucket != 1 {
                    if i >= stats.afl_bucket_runs.len() {
                        stats.ensure_afl_len(i + 1);
                    }
                    let bit = bucket.trailing_zeros() as usize;
                    if bit < 8 {
                        stats.afl_bucket_runs[i][bit] =
                            stats.afl_bucket_runs[i][bit].saturating_add(1);
                    }
                }
                if first_occ_in_run {
                    let inherited = parent_rare_edges.is_some_and(|pre| {
                        stats.inherited_runs[i] > 0
                            && pre
                                .get(&(node, module, idx))
                                .is_some_and(|&pt_ns| pt_ns <= fork_at)
                    });
                    if !inherited {
                        if stats.organic_runs[i] == 0 {
                            brand_new_edge = true;
                            *has_edges_flag = true;
                        }
                        stats.organic_runs[i] = stats.organic_runs[i].saturating_add(1);
                    }
                }
                let cell = &mut seen[i];
                let mut is_new_point = false;
                if *cell & bucket == 0 {
                    is_new_point = *cell == 0;
                    if is_new_point {
                        *virgin_edge_points += 1;
                        novel_edges += 1;
                    }
                    *cell |= bucket;
                    *virgin_features += 1;
                    novel_edge_features += 1;
                    let feat = Feature {
                        node,
                        point: Point::Edge { module, index: idx },
                        bucket,
                    };
                    new_edge_candidates.push((feat, ft, is_new_point));
                    if is_new_point {
                        if new_edges_sample.len() < MAX_CORPUS_REPORT_NEW_EDGES {
                            new_edges_sample.push((node, module, idx));
                        }
                        entry_new_rare_edges.push(((node, module, idx), pt_first_ns));
                    }
                } else if stats.organic_runs[i] <= 8 {
                    let feat = Feature {
                        node,
                        point: Point::Edge { module, index: idx },
                        bucket,
                    };
                    if let Some(ep) = earliest_edge.get(&feat)
                        && ft < ep.at_ns.saturating_sub(ep.at_ns / 20)
                    {
                        earlier_existing_edges.push((feat, ft));
                        rare_earlier_edge = true;
                    }
                }
                if first_occ_in_run
                    && !is_new_point
                    && stats.organic_runs[i] <= EDGE_RARE_TRACK_CAP
                {
                    entry_other_rare_edges.push(((node, module, idx), pt_first_ns));
                }
            };

            let mut seen_mod_edges: HashSet<(u16, u64)> =
                HashSet::with_capacity(coverage.module_edges.len());
            for mod_edges in &coverage.module_edges {
                if mod_edges.is_empty()
                    || !seen_mod_edges.insert((mod_edges.node, mod_edges.module))
                    || mod_edges.validate().is_err()
                {
                    continue;
                }
                let min_len = (mod_edges.max_index as usize).saturating_add(1);
                let stats = edge_stats
                    .entry((mod_edges.node, mod_edges.module))
                    .or_default();
                stats.ensure_len(min_len);
                if mod_edges.afl.is_some() {
                    stats.ensure_afl_len(min_len);
                }
                virgin.with_module_edges(
                    mod_edges.node,
                    mod_edges.module,
                    min_len,
                    |seen, virgin_edge_points, virgin_features| {
                        mod_edges.for_each_presence(|idx, first_ns| {
                            ingest_edge(
                                mod_edges.node,
                                mod_edges.module,
                                seen,
                                virgin_edge_points,
                                virgin_features,
                                stats,
                                idx,
                                1,
                                first_ns,
                                first_ns,
                                false,
                                true,
                            );
                        });
                        mod_edges.for_each_afl(|idx, bucket, ft, pt_first| {
                            ingest_edge(
                                mod_edges.node,
                                mod_edges.module,
                                seen,
                                virgin_edge_points,
                                virgin_features,
                                stats,
                                idx,
                                bucket,
                                ft,
                                pt_first,
                                true,
                                true,
                            );
                        });
                    },
                );
            }

            for ((node, module), mut items) in test_edges_by_mod {
                items.sort_unstable_by_key(|&(idx, b, _, _)| (idx, b));
                let min_len = items
                    .last()
                    .map_or(0, |&(idx, _, _, _)| (idx as usize).saturating_add(1));
                let stats = edge_stats.entry((node, module)).or_default();
                stats.ensure_len(min_len);
                virgin.with_module_edges(
                    node,
                    module,
                    min_len,
                    |seen, virgin_edge_points, virgin_features| {
                        let mut prev_idx: Option<u32> = None;
                        for (idx, bucket, ft, pt_first) in items {
                            let first_occ = prev_idx != Some(idx);
                            prev_idx = Some(idx);
                            ingest_edge(
                                node,
                                module,
                                seen,
                                virgin_edge_points,
                                virgin_features,
                                stats,
                                idx,
                                bucket,
                                ft,
                                pt_first,
                                bucket != 1,
                                first_occ,
                            );
                        }
                    },
                );
            }
        }

        // Priority tiers for burst preemption:
        // 1. Zero-exit semantic state tags & cross-node state pairs ALWAYS
        //    preempt active SanCov edge bursts so ~450k raw edges never drown
        //    out rare distributed state combinations.
        // 2. Explicit `probe!` / `probe_max!` sites (when present, neither
        //    edges nor syscalls preempt active probe fork bursts).
        // 3. SanCov `Point::Edge` (when no explicit probes/states exist, edges
        //    drive burst preemption while syscalls still enrich the corpus).
        // 4. Guest kernel `Point::Syscall` (on uninstrumented binaries with no
        //    explicit probes, states, or SanCov edges, syscalls drive full
        //    burst preemption).
        let has_semantic_states = self.has_semantic_states;
        let has_explicit_probes = self.has_explicit_probes || !self.max_frontier.is_empty();
        let has_high_signal = has_semantic_states || has_explicit_probes;
        let has_edges = self.has_edges;
        let mut brand_new_point = brand_new_state
            || brand_new_probe
            || (!has_high_signal && brand_new_edge)
            || (!has_high_signal && !has_edges && brand_new_syscall);
        // Track continuous max-probes per `(node, hash)` to each node's peak
        // value and earliest timestamp in this run.
        let mut run_max: BTreeMap<(u16, u64), (u64, u64)> = BTreeMap::new();
        for &(node, hash, value, at_ns) in &coverage.max_values {
            run_max
                .entry((node, hash))
                .and_modify(|cur| {
                    if value > cur.0 || (value == cur.0 && at_ns < cur.1) {
                        *cur = (value, at_ns);
                    }
                })
                .or_insert((value, at_ns));
        }
        // (node, hash, value, at_ns, strict_improvement, preempt)
        let mut max_updates: Vec<(u16, u64, u64, u64, bool, bool)> = Vec::new();
        let mut new_max_record = false;
        for ((node, hash), (val, at_ns)) in run_max {
            match self.max_frontier.get_mut(&(node, hash)) {
                None => {
                    max_updates.push((node, hash, val, at_ns, true, true));
                    new_max_record = true;
                }
                Some(mf) => {
                    let old_best = mf.best_value();
                    if val == old_best {
                        mf.runs_at_best += 1;
                    }
                    let (admits, strict) = mf.classifies(val, at_ns);
                    if admits {
                        let trivial = mf.is_trivial_counter(self.root_runs.max(1));
                        let milestone = mf.is_milestone(old_best, val);
                        max_updates.push((node, hash, val, at_ns, strict, milestone && !trivial));
                        if strict {
                            new_max_record = true;
                        }
                    }
                }
            }
        }
        if max_updates.iter().any(|u| u.5) {
            brand_new_point = true;
        }
        // Track concurrent cross-node probe pairs and black-box NetSwitch
        // signatures in the capped secondary frontier pool. On instrumented
        // clusters (explicit probes or SanCov edges present), only cross-node
        // pairs where BOTH node-scoped probes are genuinely rare enter
        // `secondary_frontier`, avoiding corpus bloat from common background
        // probes and noisy packet n-grams. On uninstrumented clusters (no
        // explicit probes or SanCov edges), black-box `SwitchSig` features stay
        // eligible alongside guest syscall coverage.
        let instrumented = has_explicit_probes
            || has_edges
            || !max_updates.is_empty()
            || coverage.module_edges.iter().any(|m| !m.is_empty())
            || non_edge_feats
                .iter()
                .any(|f| matches!(f.point, Point::Probe(_)));
        let primary_absent = self.earliest.is_empty()
            && self.max_frontier.is_empty()
            && total_run_features == 0
            && max_updates.is_empty();
        let completed_for_rarity = self.completed_runs.max(4);
        let min_rarity_denom = if self.completed_runs < 4 { 4 } else { 1 };
        let probe_is_rare = |node: u16,
                             hash: u64,
                             organic_runs: &FxHashMap<(u16, Point), u64>,
                             inherited_runs: &FxHashMap<(u16, Point), u64>|
         -> bool {
            let key = (node, Point::Probe(hash));
            let inherited = inherited_runs.get(&key).copied().unwrap_or(0);
            let organic = organic_runs.get(&key).copied().unwrap_or(1);
            let eligible = completed_for_rarity.saturating_sub(inherited).max(organic);
            organic * 4 <= eligible.max(min_rarity_denom)
        };
        if instrumented {
            // Reevaluate retained pairs as rarity evolves so common first-run
            // pairs never permanently occupy rare-pair slots (#1558).
            let organic_ref = &self.organic_point_runs;
            let inherited_ref = &self.inherited_point_runs;
            self.secondary_frontier.retain(|k, _| match *k {
                SecondaryKey::SwitchSig(_) => false,
                SecondaryKey::CrossNodePair {
                    lo_node,
                    lo_hash,
                    hi_node,
                    hi_hash,
                } => {
                    probe_is_rare(lo_node, lo_hash, organic_ref, inherited_ref)
                        && probe_is_rare(hi_node, hi_hash, organic_ref, inherited_ref)
                }
            });
        }
        let secondary_cap = if !instrumented {
            MAX_SECONDARY_FRONTIER_BLACKBOX
        } else {
            MAX_SECONDARY_FRONTIER_INSTRUMENTED
        };
        let mut secondary_updates: Vec<(SecondaryKey, u64, u16)> = Vec::new();
        let mut new_secondary_count = 0usize;
        let run_secondary = coverage
            .cross_node_pairs
            .iter()
            .map(|&(lo_node, lo_hash, hi_node, hi_hash, at_ns, node)| {
                (
                    SecondaryKey::CrossNodePair {
                        lo_node,
                        lo_hash,
                        hi_node,
                        hi_hash,
                    },
                    at_ns,
                    node,
                )
            })
            .chain(
                coverage
                    .switch_sigs
                    .iter()
                    .map(|&(sig, at_ns, node)| (SecondaryKey::SwitchSig(sig), at_ns, node)),
            );
        for (key, at_ns, node) in run_secondary {
            let count = self.secondary_runs.entry(key).or_insert(0);
            let is_new = *count == 0;
            *count += 1;
            let frontier_eligible = match key {
                SecondaryKey::SwitchSig(_) => !instrumented,
                SecondaryKey::CrossNodePair {
                    lo_node,
                    lo_hash,
                    hi_node,
                    hi_hash,
                } => {
                    !instrumented
                        || (probe_is_rare(
                            lo_node,
                            lo_hash,
                            &self.organic_point_runs,
                            &self.inherited_point_runs,
                        ) && probe_is_rare(
                            hi_node,
                            hi_hash,
                            &self.organic_point_runs,
                            &self.inherited_point_runs,
                        ))
                }
            };
            if !frontier_eligible {
                continue;
            }
            let in_frontier = self.secondary_frontier.contains_key(&key);
            if is_new {
                new_secondary_count += 1;
                secondary_updates.push((key, at_ns, node));
            } else if !in_frontier {
                // Previously seen pair that was evicted or skipped while common
                // is eligible again now that its probes are rare (#1579).
                secondary_updates.push((key, at_ns, node));
            } else if *count <= 8
                && self
                    .secondary_frontier
                    .get(&key)
                    .is_some_and(|p| at_ns < p.at_ns.saturating_sub(p.at_ns / 20))
            {
                secondary_updates.push((key, at_ns, node));
            }
        }
        if primary_absent && new_secondary_count > 0 {
            brand_new_point = true;
        }
        let max_retained_runs = self
            .secondary_frontier
            .keys()
            .map(|k| self.secondary_runs.get(k).copied().unwrap_or(1))
            .max()
            .unwrap_or(0);
        let secondary_admits = secondary_updates.iter().any(|(k, _, _)| {
            !self.secondary_frontier.contains_key(k)
                && (self.secondary_frontier.len() < secondary_cap
                    || self.secondary_runs.get(k).copied().unwrap_or(1) < max_retained_runs)
        });
        for (hash, name) in coverage.names {
            self.names.entry(hash).or_insert(name);
        }
        if outcome.max_probes.is_empty() && !coverage.max_values.is_empty() {
            for &(_node, hash, value, _at_ns) in &coverage.max_values {
                if self.guidance_hashes.contains_key(&hash) {
                    continue;
                }
                let name = self
                    .names
                    .get(&hash)
                    .cloned()
                    .unwrap_or_else(|| format!("#{hash:016x}"));
                outcome
                    .max_probes
                    .entry(name)
                    .and_modify(|cur| *cur = (*cur).max(value))
                    .or_insert(value);
            }
        }
        if coverage.stats.sancov_modules >= self.sancov.sancov_modules {
            self.sancov = coverage.stats;
        }
        let non_edge_novelty = self.virgin.add(&non_edge_feats);
        let novel_non_edge_features = non_edge_novelty.features.len();
        let has_non_edge_novel_point = !non_edge_novelty.points.is_empty();
        let total_new_features = novel_non_edge_features + novel_edge_features;
        let any_novel_point = has_non_edge_novel_point || novel_edges > 0;
        if brand_new_point {
            self.novel_point_epoch += 1;
            self.runs_since_new_point = 0;
        } else {
            self.runs_since_new_point += 1;
        }
        outcome.lineage = executed_lineage.clone();
        outcome.depth = executed_lineage.len().saturating_sub(1);
        outcome.new_features = total_new_features;
        outcome.at_ms = at_ms;
        // Non-edge features unseen before, or reached meaningfully earlier
        // (at least 5% sooner) than any previous run.
        let earlier_non_edge: Vec<(Feature, u64)> = non_edge_timed
            .iter()
            .filter(|&&(f, t)| match self.earliest.get_earliest(&f) {
                None => true,
                Some((_, best)) => t < best.saturating_sub(best / 20),
            })
            .copied()
            .collect();
        // Only admit an `only_earlier` run (zero new features) when it
        // meaningfully speeds up reaching a rare point, avoiding corpus bloat
        // from timing jitter on busy probes.
        let rare_earlier_non_edge = earlier_non_edge.iter().any(|&(f, _)| {
            self.earliest.contains_key(&f)
                && self
                    .organic_point_runs
                    .get(&(f.node, f.point))
                    .copied()
                    .unwrap_or(1)
                    <= 8
        });
        let fault_end = self.cfg.template.fault_window.end;
        let mut trigger_updates: Vec<(TriggerKey, u64)> = Vec::new();
        let continuation = alternatives::continuation_start(&executed_lineage).max(self.root_ns);
        for &(node, hash, bucket, at_ns) in &coverage.trigger_hits {
            if at_ns < continuation || at_ns >= fault_end {
                continue;
            }
            let key = TriggerKey { node, hash, bucket };
            let admit = match self.trigger_frontier.get(&key) {
                None => true,
                Some(existing) => {
                    existing.next_shot == 0
                        && at_ns < existing.at_ns.saturating_sub(existing.at_ns / 20)
                }
            };
            if admit {
                trigger_updates.push((key, at_ns));
            }
        }
        let new_orders = if executed_lineage.is_empty() {
            Vec::new()
        } else {
            self.orders.observe(&coverage.probe_pairs)
        };
        if !trigger_updates.is_empty() || !new_orders.is_empty() {
            self.novel_point_epoch += 1;
        }
        let secondary_win = primary_absent && new_secondary_count > 0;
        let admit_high_signal = novel_non_edge_features > 0
            || rare_earlier_non_edge
            || !max_updates.is_empty()
            || secondary_admits
            || !new_orders.is_empty()
            || !trigger_updates.is_empty();
        // When high-signal instrumentation (semantic states, explicit probes,
        // or max_probes) is active, prevent incidental single-edge hits and
        // AFL bucket churn from flooding the corpus: require a meaningful burst
        // of brand-new edge points AND cap pure edge-only entries relative to
        // high-signal corpus entries. Pure-SanCov targets (`!has_high_signal`)
        // keep full edge-driven admission.
        let edge_only_admitted = if admit_high_signal {
            false
        } else if !has_high_signal {
            novel_edge_features > 0 || rare_earlier_edge
        } else {
            let min_novel_edges = (self.virgin.edge_points() / 1000).clamp(8, 256);
            let edge_only_cap = (self.high_signal_corpus_entries / 2).max(4);
            novel_edges >= min_novel_edges && self.edge_only_corpus_entries < edge_only_cap
        };

        // Gate/downweight `Point::Edge`-only novelty in MOpt (`op_wins`) and
        // target win credits (`feature_wins`/`max_wins`/`secondary_wins`) when
        // `has_high_signal` is true, so MOpt learns which mutation operators
        // discover new states, probes, and syscalls instead of crediting every
        // branch equally for incidental SanCov edge hits.
        let high_signal_mopt_win =
            has_non_edge_novel_point || new_max_record || secondary_win || !new_orders.is_empty();
        match job.target {
            Some(Target::Feature(f)) => {
                let delta = if !has_high_signal {
                    if any_novel_point || new_max_record {
                        1.0
                    } else {
                        0.0
                    }
                } else if has_non_edge_novel_point || new_max_record {
                    1.0
                } else if matches!(f.point, Point::Edge { .. }) && edge_only_admitted {
                    0.1
                } else {
                    0.0
                };
                if delta > 0.0 {
                    match f.point {
                        Point::Edge { .. } => {
                            if let Some(ep) = self.earliest.edge.get_mut(&f) {
                                ep.wins += delta;
                            }
                        }
                        _ => {
                            *self.feature_wins.entry(f).or_insert(0.0) += delta;
                        }
                    }
                }
            }
            Some(Target::Max { node, hash, .. }) => {
                let raised_self = max_updates.iter().any(|u| u.0 == node && u.1 == hash && u.4);
                let won = if has_high_signal {
                    has_non_edge_novel_point || raised_self
                } else {
                    any_novel_point || raised_self
                };
                if won {
                    *self.max_wins.entry((node, hash)).or_insert(0.0) += 1.0;
                }
            }
            Some(Target::Secondary(key)) => {
                let won = if has_high_signal {
                    high_signal_mopt_win
                } else {
                    any_novel_point || new_max_record || secondary_win
                };
                if won {
                    *self.secondary_wins.entry(key).or_insert(0.0) += 1.0;
                }
            }
            Some(Target::Trigger(_) | Target::Order) | None => {}
        }
        if let Some(op) = job.op {
            *self.op_attempts.entry(op).or_insert(0.0) += 1.0;
            let op_won = if has_high_signal {
                high_signal_mopt_win
            } else {
                any_novel_point || new_max_record || secondary_win
            };
            if op_won {
                *self.op_wins.entry(op).or_insert(0.0) += 1.0;
            }
            if self.completed_runs.is_multiple_of(64) {
                for v in self.op_attempts.values_mut() {
                    *v *= 0.85;
                }
                for v in self.op_wins.values_mut() {
                    *v *= 0.85;
                }
            }
        }

        let admitted_to_corpus =
            !executed_lineage.is_empty() && (explicit || admit_high_signal || edge_only_admitted);
        if admitted_to_corpus {
            if admit_high_signal {
                self.high_signal_corpus_entries += 1;
            } else {
                self.edge_only_corpus_entries += 1;
            }
            let mut new_probes = BTreeSet::new();
            let mut new_syscalls = Vec::new();
            let mut new_states = BTreeSet::new();
            for &(node, point) in &non_edge_novelty.points {
                match point {
                    Point::Probe(hash) => {
                        new_probes.insert(
                            self.names
                                .get(&hash)
                                .cloned()
                                .unwrap_or_else(|| format!("#{hash:016x}")),
                        );
                    }
                    Point::Syscall { .. } => {
                        if let Some(entry) = point.syscall_entry() {
                            let arch = self.syscall_arches.get(&node).copied().unwrap_or(0);
                            new_syscalls.push((node, entry.format(arch)));
                        }
                    }
                    Point::State { slot, value } => {
                        new_states.insert(format!("n{node}[{slot}]={value:#x}"));
                    }
                    Point::CrossNodeState {
                        peer_node,
                        slot,
                        value,
                        peer_value,
                    } => {
                        new_states.insert(format!(
                            "n{node}[{slot}]={value:#x} x n{peer_node}[{slot}]={peer_value:#x}"
                        ));
                    }
                    Point::LtlObligation {
                        property_hash,
                        obligation_hash,
                    } => {
                        new_states.insert(format!("ltl:{property_hash:016x}#{obligation_hash:016x}"));
                    }
                    Point::Edge { .. } => {}
                }
            }
            let mut novel_feature_hashes: Vec<u64> = new_orders
                .iter()
                .map(|p| p.hash())
                .chain(non_edge_novelty.features.iter().map(|f| hash_feature_u64(*f)))
                .take(MAX_PERSISTED_ENTRY_FEATURE_HASHES)
                .collect();
            if novel_feature_hashes.len() < MAX_PERSISTED_ENTRY_FEATURE_HASHES {
                for &(f, _, is_new_point) in &new_edge_candidates {
                    if is_new_point {
                        novel_feature_hashes.push(hash_feature_u64(f));
                        if novel_feature_hashes.len() >= MAX_PERSISTED_ENTRY_FEATURE_HASHES {
                            break;
                        }
                    }
                }
                if novel_feature_hashes.len() < MAX_PERSISTED_ENTRY_FEATURE_HASHES {
                    for &(f, _, is_new_point) in &new_edge_candidates {
                        if !is_new_point {
                            novel_feature_hashes.push(hash_feature_u64(f));
                            if novel_feature_hashes.len() >= MAX_PERSISTED_ENTRY_FEATURE_HASHES {
                                break;
                            }
                        }
                    }
                }
            }
            novel_feature_hashes.sort_unstable();
            novel_feature_hashes.dedup();
            let id = self.corpus.len();
            if explicit {
                self.alternatives.parents.push_back(id);
            }
            self.orders.enqueue(id, &coverage.probe_pairs, continuation);
            let new_probe_orders = new_orders
                .iter()
                .map(|p| p.describe(|h| self.names.get(&h).cloned().unwrap_or_else(|| format!("#{h:016x}"))))
                .collect();
            outcome.corpus_entry = Some(id);
            if total_new_features > 0 || rare_earlier_non_edge || rare_earlier_edge {
                for &(f, t) in &earlier_non_edge {
                    self.earliest.insert_non_edge(f, (id, t));
                }
                self.update_earliest_edges(id, earlier_existing_edges, new_edge_candidates);
            }
            for &(node, hash, val, at_ns, _, _) in &max_updates {
                match self.max_frontier.get_mut(&(node, hash)) {
                    Some(mf) => mf.insert(val, id, at_ns, node, is_root),
                    None => {
                        let is_float = self.guidance_hashes.get(&hash)
                            == Some(&falsim_trace::sdk::GuidanceKind::Numeric);
                        self.max_frontier.insert(
                            (node, hash),
                            MaxFrontier {
                                skyline: vec![MaxPoint {
                                    value: val,
                                    entry: id,
                                    at_ns,
                                    node,
                                    picks: 0,
                                }],
                                is_float,
                                improvements: 1,
                                root_improvements: u64::from(is_root),
                                runs_at_best: 1,
                            },
                        );
                    }
                }
            }
            for (key, at_ns, node) in secondary_updates {
                if let Some(existing) = self.secondary_frontier.get_mut(&key) {
                    existing.entry = id;
                    existing.at_ns = at_ns;
                    existing.node = node;
                    continue;
                }
                if self.secondary_frontier.len() >= secondary_cap {
                    let cand_runs = self.secondary_runs.get(&key).copied().unwrap_or(1);
                    let victim = self
                        .secondary_frontier
                        .iter()
                        .max_by_key(|(k, p)| {
                            (
                                self.secondary_runs.get(*k).copied().unwrap_or(1),
                                p.picks,
                            )
                        })
                        .map(|(&k, _)| k);
                    if let Some(v) = victim
                        && self.secondary_runs.get(&v).copied().unwrap_or(1) > cand_runs
                    {
                        self.secondary_frontier.remove(&v);
                    } else {
                        continue;
                    }
                }
                self.secondary_frontier.insert(
                    key,
                    SecondaryPoint {
                        entry: id,
                        at_ns,
                        node,
                        picks: 0,
                    },
                );
            }
            for (key, at_ns) in trigger_updates {
                self.trigger_frontier
                    .entry(key)
                    .and_modify(|existing| {
                        existing.entry = id;
                        existing.at_ns = at_ns;
                    })
                    .or_insert(TriggerPoint {
                        entry: id,
                        at_ns,
                        node: key.node,
                        next_shot: 0,
                        picks: 0,
                    });
            }
            let mut rare_edges: FxHashMap<(u16, u64, u32), u64> = FxHashMap::default();
            for (k, t) in stride_sample(entry_new_rare_edges, MAX_ENTRY_RARE_EDGES) {
                rare_edges
                    .entry(k)
                    .and_modify(|cur| *cur = (*cur).min(t))
                    .or_insert(t);
            }
            if rare_edges.len() < MAX_ENTRY_RARE_EDGES && !entry_other_rare_edges.is_empty() {
                let rem = MAX_ENTRY_RARE_EDGES - rare_edges.len();
                for (k, t) in stride_sample(entry_other_rare_edges, rem) {
                    rare_edges
                        .entry(k)
                        .and_modify(|cur| *cur = (*cur).min(t))
                        .or_insert(t);
                }
            }
            self.corpus.push(Entry {
                report: CorpusEntry {
                    id,
                    parent: job.parent,
                    lineage: executed_lineage,
                    branch,
                    found_ms: at_ms,
                    new_features: total_new_features,
                    new_probes: new_probes.into_iter().collect(),
                    new_probe_orders,
                    new_edges: new_edges_sample,
                    new_edge_count: novel_edges,
                    new_syscalls,
                    new_states: new_states.into_iter().collect(),
                    picks: 0,
                },
                end_ns: outcome.cluster_ns,
                points: run_points,
                rare_edges,
                drawn_buggify: coverage.buggify_sites,
                features_count: total_run_features,
                novel_feature_hashes,
                cluster_step: outcome.cluster_step,
            });
        }
        if admitted_to_corpus || total_new_features > 0 {
            self.growth.push(GrowthPoint {
                at_ms,
                branches: branch + 1,
                features: self.virgin.features(),
                points: self.virgin.points(),
                corpus: self.corpus.len(),
            });
        }
        if outcome.failed() {
            self.failed = true;
            if !outcome.budget_cutoff {
                let sig = failure_signature(&outcome);
                let count = {
                    let entry = self.failure_sig_counts.entry(sig.clone()).or_insert(0);
                    *entry += 1;
                    *entry
                };
                if let Some(max_groups) = self.cfg.max_failure_groups
                    && max_groups > 0
                    && self.failure_sig_counts.len() >= max_groups
                {
                    self.stop_dispatch = true;
                }
                let completed = self.completed_runs as usize;
                if self.cfg.abort_on_systematic_failure
                    && completed >= SYSTEMATIC_FAILURE_MIN_BRANCHES
                    && count.saturating_mul(100)
                        >= completed.saturating_mul(SYSTEMATIC_FAILURE_PERCENT)
                {
                    self.stop_dispatch = true;
                    self.aborted_reason.get_or_insert_with(|| {
                        format!(
                            "systematic failure ({count}/{completed} branches failed with the same \
                             signature: {sig}); pass --no-abort-systematic to disable"
                        )
                    });
                }
            }
        }
        self.outcomes.push(outcome.clone());
        outcome
    }

    /// Takes in a run Falsim failed to make: reported with its lineage, it
    /// stops nothing, since the guest neither passed nor failed it.
    fn take_error(&mut self, job: Job, error: String) -> BranchOutcome {
        self.take_error_with_observed(job, error, Default::default())
    }

    fn take_error_with_observed(
        &mut self,
        job: Job,
        error: String,
        observed: alternatives::Observed,
    ) -> BranchOutcome {
        let mut outcome = BranchOutcome::errored(job.lineage, error);
        alternatives::apply(&mut outcome, observed);
        outcome.at_ms = self.started.elapsed().as_millis() as u64;
        self.outcomes.push(outcome.clone());
        outcome
    }

    fn finish(self) -> SearchResult {
        let mut max_probes: BTreeMap<String, u64> = BTreeMap::new();
        for ((_, hash), mf) in &self.max_frontier {
            if self.guidance_hashes.contains_key(hash) {
                continue;
            }
            let name = self
                .names
                .get(hash)
                .cloned()
                .unwrap_or_else(|| format!("#{hash:016x}"));
            let best = mf.best_value();
            max_probes
                .entry(name)
                .and_modify(|cur| *cur = (*cur).max(best))
                .or_insert(best);
        }
        let mut max_probes_sum: BTreeMap<String, u64> = BTreeMap::new();
        for o in &self.outcomes {
            for (k, &v) in &o.max_probes {
                max_probes_sum
                    .entry(k.clone())
                    .and_modify(|cur| *cur = cur.saturating_add(v))
                    .or_insert(v);
            }
        }
        let guidance: BTreeMap<String, GuidanceSummary> = self
            .guidance
            .into_iter()
            .map(|(k, (_, summary))| (k, summary))
            .collect();
        let properties = self.properties;
        let mut cross_node_pairs = 0usize;
        let mut switch_features = 0usize;
        let mut cross_node_pair_hashes = Vec::new();
        let mut switch_sig_hashes = Vec::new();
        for key in self.secondary_runs.keys() {
            match *key {
                SecondaryKey::CrossNodePair {
                    lo_node,
                    lo_hash,
                    hi_node,
                    hi_hash,
                } => {
                    cross_node_pairs += 1;
                    cross_node_pair_hashes
                        .push(hash_cross_node_pair_u64(lo_node, lo_hash, hi_node, hi_hash));
                }
                SecondaryKey::SwitchSig(sig) => {
                    switch_features += 1;
                    switch_sig_hashes.push(sig);
                }
            }
        }
        cross_node_pair_hashes.sort_unstable();
        cross_node_pair_hashes.dedup();
        switch_sig_hashes.sort_unstable();
        switch_sig_hashes.dedup();

        let mut point_buckets_map: BTreeMap<u64, u8> = BTreeMap::new();
        let mut syscall_hashes = Vec::new();
        let mut state_hashes = Vec::new();
        let mut cross_node_state_pair_hashes = Vec::new();
        let mut state_features = 0usize;
        let mut cross_node_state_pairs = 0usize;
        for ((node, point), mask) in self.virgin.iter() {
            let ph = hash_point_u64(node, point);
            point_buckets_map
                .entry(ph)
                .and_modify(|m| *m |= mask)
                .or_insert(mask);
            match point {
                Point::Syscall { .. } => syscall_hashes.push(ph),
                Point::State { .. } => {
                    state_features += 1;
                    state_hashes.push(ph);
                }
                Point::CrossNodeState { .. } => {
                    cross_node_state_pairs += 1;
                    cross_node_state_pair_hashes.push(ph);
                }
                Point::LtlObligation { .. } => {
                    state_features += 1;
                    state_hashes.push(ph);
                }
                Point::Probe(_) | Point::Edge { .. } => {}
            }
        }
        syscall_hashes.sort_unstable();
        syscall_hashes.dedup();
        state_hashes.sort_unstable();
        state_hashes.dedup();
        cross_node_state_pair_hashes.sort_unstable();
        cross_node_state_pair_hashes.dedup();
        let probe_order_hashes = self.orders.seen_hashes();
        let probe_orders = self.orders.seen_count();
        let buggify_site_hashes: Vec<u64> = self.buggify_site_hashes.iter().copied().collect();
        let coverage_digest = Some(ExploreCoverageDigest {
            format_version: COVERAGE_DIGEST_VERSION,
            point_buckets: point_buckets_map.into_iter().collect(),
            syscall_hashes,
            state_hashes,
            cross_node_state_pair_hashes,
            cross_node_pair_hashes,
            probe_order_hashes,
            switch_sig_hashes,
            buggify_site_hashes: buggify_site_hashes.clone(),
        });

        let syscall_features = self.earliest.syscall.len();

        let mut persisted_entries: Vec<PersistedCorpusEntry> = self
            .corpus
            .iter()
            .map(|e| {
                let mut buggify: Vec<u64> = e.drawn_buggify.iter().map(|s| s.hash).collect();
                buggify.sort_unstable();
                buggify.dedup();
                PersistedCorpusEntry {
                    lineage: e.report.lineage.clone(),
                    depth: e.report.lineage.len().saturating_sub(1),
                    features: e.features_count,
                    new_features: e.report.new_features,
                    feature_hashes: e.novel_feature_hashes.clone(),
                    buggify_sites: buggify,
                    end_ns: e.end_ns,
                }
            })
            .collect();
        persisted_entries.sort_by(|a, b| {
            b.depth
                .cmp(&a.depth)
                .then_with(|| b.new_features.cmp(&a.new_features))
                .then_with(|| b.features.cmp(&a.features))
        });
        let mut seen_lin: HashSet<Vec<LineageStep>> = HashSet::new();
        persisted_entries.retain(|e| seen_lin.insert(e.lineage.clone()));
        persisted_entries.truncate(MAX_PERSISTED_CORPUS_ENTRIES);

        SearchResult {
            recovery_prefixes: self.recovery_prefixes,
            interrupted_audits: self.interrupted_audits,
            interrupted_interventions: self.interrupted_interventions,
            alternatives: self.alternatives.reports,
            outcomes: self.outcomes,
            corpus: self.corpus.into_iter().map(|e| e.report).collect(),
            growth: self.growth,
            features: self.virgin.features(),
            points: self.virgin.points(),
            probes: self
                .names
                .into_values()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            max_probes,
            max_probes_sum,
            guidance,
            properties,
            edge_pauses: self.edge_pauses,
            sched_fuzz_events: self.sched_fuzz_events,
            buggify_sites: self.buggify_site_hashes.len(),
            trigger_forks: self.trigger_forks,
            probe_orders,
            order_forks: self.order_forks,
            cross_node_pairs,
            state_features,
            cross_node_state_pairs,
            switch_features,
            syscall_features,
            syscalls_dropped: self.syscalls_dropped,
            corpus_loaded: self.corpus_loaded,
            corpus_dropped: self.corpus_dropped,
            persisted_entries,
            persisted_buggify_sites: buggify_site_hashes,
            sancov: self.sancov,
            aborted_reason: self.aborted_reason,
            coverage_digest,
        }
    }
}

struct SearchPoolState<'a> {
    search: Search<'a>,
    /// True while the initial guided discovery run (branch 0) is in flight.
    /// Cleared unconditionally as soon as branch 0 finishes (pass, fail,
    /// branch error, budget cutoff, transport error, or worker exit).
    discovery_in_flight: bool,
    /// Count of in-flight `job.resume` alternative continuation runs.
    alternatives_in_flight: usize,
}

struct WorkerGuard<'a, 'b> {
    wid: usize,
    state: &'b Mutex<SearchPoolState<'a>>,
    cvar: &'b std::sync::Condvar,
}

impl Drop for WorkerGuard<'_, '_> {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.search.alternatives.abandon_worker(self.wid);
        if std::thread::panicking() {
            guard.search.failed = true;
            guard.search.dispatched = usize::MAX;
        }
        self.cvar.notify_all();
    }
}

struct JobGuard<'a, 'b> {
    is_discovery: bool,
    is_resume: bool,
    active: bool,
    state: &'b Mutex<SearchPoolState<'a>>,
    cvar: &'b std::sync::Condvar,
}

impl JobGuard<'_, '_> {
    fn finish(&mut self, state: &mut SearchPoolState<'_>) {
        if self.active {
            if self.is_discovery {
                state.discovery_in_flight = false;
            }
            if self.is_resume {
                state.alternatives_in_flight = state.alternatives_in_flight.saturating_sub(1);
            }
            self.active = false;
        }
    }
}

impl Drop for JobGuard<'_, '_> {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.finish(&mut guard);
            self.cvar.notify_all();
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal search coordinator shared by ExplorePool::search and unit tests"
)]
fn run_search_with_workers<W: Send>(
    workers: &mut [W],
    search_state: Search<'_>,
    cfg: &SearchConfig,
    budget_deadline_mono_ns: Option<u64>,
    captured_inputs: &mut HashMap<Vec<LineageStep>, Vec<Option<falsim_store::Hash>>>,
    mut on_outcome: impl FnMut(&BranchOutcome),
    run_one: impl Fn(
        &mut W,
        &[(u64, BranchConfig)],
        ChoicePlan,
        bool,
    ) -> Result<std::result::Result<RunResult, String>>
    + Sync,
) -> Result<SearchResult> {
    let search = Mutex::new(SearchPoolState {
        search: search_state,
        discovery_in_flight: false,
        alternatives_in_flight: 0,
    });
    let search_cvar = std::sync::Condvar::new();
    let (tx, rx) = mpsc::channel::<Result<BranchOutcome>>();
    let mut first_err: Option<anyhow::Error> = None;
    let captured_lock = Mutex::new(captured_inputs);
    let run_one = &run_one;
    std::thread::scope(|s| {
        for (wid, worker) in workers.iter_mut().enumerate() {
            let tx = tx.clone();
            let search = &search;
            let search_cvar = &search_cvar;
            let captured_lock = &captured_lock;
            s.spawn(move || {
                let _worker_guard = WorkerGuard {
                    wid,
                    state: search,
                    cvar: search_cvar,
                };
                let mut burst: Option<Burst> = None;
                loop {
                    let (job, steps, sancov_seen, is_discovery) = {
                        let mut guard = search.lock().expect("explore search lock");
                        loop {
                            if budget_deadline_mono_ns
                                .is_some_and(|dl| falsim_vmm::monotonic_now_ns() >= dl)
                            {
                                break;
                            }
                            if guard.search.out_of_budget() {
                                break;
                            }
                            // In guided mode, let the initial discovery run
                            // finish before sibling workers claim remaining
                            // branch slots so `explore_alternatives` menus
                            // are never starved on small branch budgets, and
                            // pause non-owning siblings while a
                            // stop-on-failure alternative menu is draining.
                            let wait_for_discovery =
                                cfg.mode == ExploreMode::Guided && guard.discovery_in_flight;
                            let wait_for_alternatives = cfg.mode == ExploreMode::Guided
                                && cfg.stop_on_failure
                                && !guard.search.alternatives.has_pending_for(wid)
                                && (guard.search.alternatives.reserved() > 0
                                    || guard.alternatives_in_flight > 0);
                            if !wait_for_discovery && !wait_for_alternatives {
                                break;
                            }
                            if let Some(dl) = budget_deadline_mono_ns {
                                let now = falsim_vmm::monotonic_now_ns();
                                if now >= dl {
                                    break;
                                }
                                let (next_guard, _) = search_cvar
                                    .wait_timeout(guard, Duration::from_nanos(dl - now))
                                    .expect("explore search cvar");
                                guard = next_guard;
                            } else {
                                guard = search_cvar.wait(guard).expect("explore search cvar");
                            }
                        }
                        if budget_deadline_mono_ns
                            .is_some_and(|dl| falsim_vmm::monotonic_now_ns() >= dl)
                        {
                            break;
                        }
                        let is_discovery =
                            cfg.mode == ExploreMode::Guided && guard.search.dispatched == 0;
                        let Some(job) =
                            guard
                                .search
                                .next_job_in_burst(wid, &mut burst, FORK_BURST)
                        else {
                            break;
                        };
                        if is_discovery {
                            guard.discovery_in_flight = true;
                        }
                        if job.resume {
                            guard.alternatives_in_flight += 1;
                        }
                        let steps = guard.search.steps(&job.lineage);
                        let sancov_seen = guard.search.sancov.sancov_modules > 0
                            || guard.search.saw_state_slots;
                        (job, steps, sancov_seen, is_discovery)
                    };
                    let mut job_guard = JobGuard {
                        is_discovery,
                        is_resume: job.resume,
                        active: true,
                        state: search,
                        cvar: search_cvar,
                    };
                    if budget_deadline_mono_ns
                        .is_some_and(|dl| falsim_vmm::monotonic_now_ns() >= dl)
                    {
                        break;
                    }
                    let mode = if job.resume {
                        ChoiceMode::Resume
                    } else if job.is_seed {
                        ChoiceMode::Seed
                    } else if cfg.mode == ExploreMode::Guided {
                        ChoiceMode::Guided
                    } else {
                        ChoiceMode::Off
                    };
                    let mut run_out = run_one(
                        worker,
                        &steps,
                        ChoicePlan::new(mode, &job.lineage),
                        sancov_seen,
                    );
                    // A trial interrupted because the overall `time_budget`
                    // elapsed (not the per-branch `wall_timeout`) should
                    // not record a synthetic `TimedOut` failure, but must
                    // still preserve any independent guest failure (failed
                    // assertion or nonzero exit) observed before the cutoff.
                    let mut stop_after_budget = false;
                    if let Ok(Ok(ref mut r)) = run_out
                        && r.outcome.budget_cutoff
                    {
                        stop_after_budget = true;
                        let mut guard = search.lock().expect("explore search lock");
                        guard
                            .search
                            .interrupted_audits
                            .extend(r.alternatives.interrupted_audit.take());
                        guard.search.interrupted_interventions.extend(
                            r.outcome
                                .interventions
                                .iter()
                                .filter(|g| g.decision.is_none())
                                .cloned(),
                        );
                        if discard_budget_only_timeout(&mut r.outcome) {
                            guard.search.note_undecided(&r.coverage.properties);
                            guard.search.alternatives.observe(
                                wid,
                                &job.lineage,
                                &r.alternatives,
                                None,
                            );
                            job_guard.finish(&mut guard);
                            search_cvar.notify_all();
                            break;
                        }
                    }
                    let res = run_out.map(|r| {
                        let mut guard = search.lock().expect("explore search lock");
                        let outcome = match r {
                            Ok(mut r) => {
                                let inputs = std::mem::take(&mut r.source_inputs);
                                let outcome = guard.search.take_on(wid, job, r);
                                if !outcome.passed
                                    && !inputs.is_empty()
                                    && let Ok(mut map) = captured_lock.lock()
                                {
                                    map.insert(outcome.lineage.clone(), inputs);
                                }
                                outcome
                            }
                            Err(e) => guard.search.take_error(job, e),
                        };
                        job_guard.finish(&mut guard);
                        search_cvar.notify_all();
                        outcome
                    });
                    if res.is_err() {
                        let mut guard = search.lock().expect("explore search lock");
                        guard.search.failed = true;
                        guard.search.dispatched = usize::MAX;
                        job_guard.finish(&mut guard);
                        search_cvar.notify_all();
                    }
                    let failed = res.is_err();
                    if tx.send(res).is_err() || failed || stop_after_budget {
                        break;
                    }
                }
            });
        }
        drop(tx);
        for msg in rx {
            match msg {
                Ok(o) => on_outcome(&o),
                Err(e) => {
                    let mut guard = search.lock().expect("explore search lock");
                    guard.search.failed = true;
                    guard.search.dispatched = usize::MAX;
                    search_cvar.notify_all();
                    first_err.get_or_insert(e);
                }
            }
        }
    });
    if let Some(e) = first_err {
        return Err(e);
    }
    Ok(search
        .into_inner()
        .map_err(|_| anyhow!("explore search lock poisoned"))?
        .search
        .finish())
}

/// Pool of warm, isolated OS worker processes that each boot a cluster root
/// once and run lineages from it.
struct EphemeralWarmDir(PathBuf);

impl Drop for EphemeralWarmDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct ExplorePool {
    mode: ExploreMode,
    operations: Option<operations::Seeds>,
    workers: Vec<WorkerHandle>,
    node_count: usize,
    disk_nodes: Vec<bool>,
    warm_cache_hit: bool,
    /// Sealed per-node VirtioFS input roots captured on failing branches keyed
    /// by executed lineage, so reproducer export verifies directory mounts even
    /// when no cluster recording was written.
    failure_source_inputs: HashMap<Vec<LineageStep>, Vec<Option<falsim_store::Hash>>>,
    /// Keeps an ephemeral sibling-sharing warm-root directory alive until all
    /// workers exit when no persistent warm-cache directory is configured.
    _ephemeral_dir: Option<EphemeralWarmDir>,
}

impl std::fmt::Debug for ExplorePool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExplorePool")
            .field("workers", &self.workers.len())
            .finish()
    }
}

impl ExplorePool {
    /// Spawns `worker_count` isolated worker processes (pinned to distinct
    /// allowed host CPUs on Linux) and boots each to `root_until_ns` in
    /// parallel using default coverage settings (presence-only SanCov edges on
    /// all nodes).
    pub fn spawn(
        base_config: &ClusterConfig,
        root_until_ns: u64,
        worker_count: usize,
    ) -> Result<Self> {
        Self::spawn_with_coverage(
            base_config,
            root_until_ns,
            worker_count,
            EdgeBuckets::default(),
            Vec::new(),
        )
    }

    /// Spawns `worker_count` isolated worker processes with explicit SanCov
    /// edge bucketing (`edge_buckets`) and per-node edge mask
    /// (`edge_node_mask`, empty = all nodes enabled).
    pub fn spawn_with_coverage(
        base_config: &ClusterConfig,
        root_until_ns: u64,
        worker_count: usize,
        edge_buckets: EdgeBuckets,
        edge_node_mask: Vec<bool>,
    ) -> Result<Self> {
        Self::spawn_with_options(
            base_config,
            root_until_ns,
            worker_count,
            edge_buckets,
            edge_node_mask,
            None,
        )
    }

    /// Spawns `worker_count` isolated worker processes, optionally reusing or
    /// populating a persistent content-addressed warm-root snapshot cache at
    /// `warm_cache_dir` (and sharing a single warm boot across sibling workers
    /// even when `warm_cache_dir` is `None` and `worker_count > 1`).
    pub fn spawn_with_options(
        base_config: &ClusterConfig,
        root_until_ns: u64,
        worker_count: usize,
        edge_buckets: EdgeBuckets,
        edge_node_mask: Vec<bool>,
        warm_cache_dir: Option<PathBuf>,
    ) -> Result<Self> {
        Self::spawn_with_signal_and_options(
            base_config,
            root_until_ns,
            None,
            worker_count,
            edge_buckets,
            edge_node_mask,
            warm_cache_dir,
        )
    }

    /// Spawns `worker_count` isolated worker processes, optionally warming until
    /// a guest control signal (`warm_until_signal`) rather than a fixed virtual
    /// timestamp, and optionally reusing or populating a persistent warm-root
    /// snapshot cache at `warm_cache_dir`.
    pub fn spawn_with_signal_and_options(
        base_config: &ClusterConfig,
        root_until_ns: u64,
        warm_until_signal: Option<String>,
        worker_count: usize,
        edge_buckets: EdgeBuckets,
        edge_node_mask: Vec<bool>,
        warm_cache_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let count = worker_count.max(1);
        let exe = match std::env::var_os("FALSIM_EXPLORE_WORKER_BIN") {
            Some(p) if !p.is_empty() => PathBuf::from(p),
            _ => std::env::current_exe().context("locating current rewind executable")?,
        };
        let pin_cpus = if count > 1 && falsim_vmm::affinity::pin_enabled() {
            falsim_vmm::affinity::allowed_cpus()
        } else {
            Vec::new()
        };

        let pin_for = |wid: usize| (!pin_cpus.is_empty()).then(|| pin_cpus[wid % pin_cpus.len()]);

        // When no persistent warm-cache directory is configured, hold the
        // ephemeral sibling-sharing database and packs until every worker exits.
        let mut ephemeral_dir: Option<EphemeralWarmDir> = None;
        let mut effective_config: Option<ClusterConfig> = None;
        let can_key_host_cpu = !base_config
            .nodes
            .iter()
            .any(|n| n.config.cpu == CpuModel::Host)
            || falsim_vmm::host_cpu_fingerprint().is_ok();
        // Source mounts store observed input layers in their entry database;
        // reuse the persistent warm-root cache only when every node's source
        // database matches that entry directory so GC keeps them live.
        let has_sources = base_config
            .nodes
            .iter()
            .any(|n| n.config.sources.is_some());
        let sources_match_cache = !has_sources
            || warm_cache_dir.as_ref().is_some_and(|dir| {
                let expected_db = cluster_db_path(dir);
                base_config
                    .nodes
                    .iter()
                    .filter_map(|n| n.config.sources.as_ref())
                    .all(|s| s.database() == expected_db)
            });
        let cache_plan = if (root_until_ns > 0 || warm_until_signal.is_some())
            && can_key_host_cpu
            && sources_match_cache
            && (warm_cache_dir.is_some() || (!has_sources && count > 1))
        {
            let (keyed_cfg, key) = prepare_warm_root_cache_key(
                base_config,
                root_until_ns,
                warm_until_signal.as_deref(),
            )?;
            let (dir, persistent) = match warm_cache_dir {
                Some(dir) => (dir, true),
                None => {
                    let scratch_parent = base_config
                        .nodes
                        .iter()
                        .find_map(|n| n.config.disk_dir.clone())
                        .unwrap_or_else(std::env::temp_dir);
                    let scratch = EphemeralWarmDir(create_private_unique_dir(
                        &scratch_parent,
                        "falsim-warm-root",
                    )?);
                    let dir = scratch.0.clone();
                    ephemeral_dir = Some(scratch);
                    (dir, false)
                }
            };
            ensure_private_dir(&dir)?;
            SessionDb::create(&cluster_db_path(&dir), "fork_tree")?;
            effective_config = Some(keyed_cfg);
            Some((dir, key, persistent))
        } else {
            None
        };
        let worker_config = effective_config.as_ref().unwrap_or(base_config);
        let warm_sig_ref = warm_until_signal.as_deref();

        // Always launch workers (including worker 0) from short-lived scoped
        // threads so `affinity::pin_current_thread` never mutates the
        // coordinator thread's Linux CPU affinity (#3005).
        let spawn_parallel =
            |wids: std::ops::Range<usize>,
             warm_root: Option<(PathBuf, String)>|
             -> std::result::Result<Vec<WorkerHandle>, WorkerInitError> {
                let results: Vec<std::result::Result<WorkerHandle, WorkerInitError>> =
                    std::thread::scope(|s| {
                        let handles: Vec<_> = wids
                            .map(|wid| {
                                let exe_ref = &exe;
                                let mask = edge_node_mask.clone();
                                let pin = pin_for(wid);
                                let wr = warm_root.clone();
                                let ws = warm_sig_ref.map(str::to_string);
                                s.spawn(move || {
                                    WorkerHandle::spawn_and_init(
                                        exe_ref,
                                        worker_config,
                                        root_until_ns,
                                        ws,
                                        pin,
                                        edge_buckets,
                                        mask,
                                        wr,
                                        None,
                                    )
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|h| h.join().expect("explore pool init thread panicked"))
                            .collect()
                    });
                let mut fatal: Option<anyhow::Error> = None;
                let mut corrupt: Option<anyhow::Error> = None;
                let mut out = Vec::with_capacity(results.len());
                for r in results {
                    match r {
                        Ok(w) => out.push(w),
                        Err(WorkerInitError::Fatal(e)) => {
                            if fatal.is_none() {
                                fatal = Some(e);
                            }
                        }
                        Err(WorkerInitError::WarmRootCorrupt(e)) => {
                            if corrupt.is_none() {
                                corrupt = Some(e);
                            }
                        }
                    }
                }
                if let Some(e) = fatal {
                    return Err(WorkerInitError::Fatal(e));
                }
                if let Some(e) = corrupt {
                    return Err(WorkerInitError::WarmRootCorrupt(e));
                }
                Ok(out)
            };

        let spawn_cold_publisher =
            |cache_parent: PathBuf, cache_key: String| -> Result<WorkerHandle> {
                let exe_ref = &exe;
                let mask = edge_node_mask.clone();
                let pin = pin_for(0);
                let ws = warm_sig_ref.map(str::to_string);
                std::thread::scope(|s| {
                    s.spawn(move || {
                        WorkerHandle::spawn_and_init(
                            exe_ref,
                            worker_config,
                            root_until_ns,
                            ws,
                            pin,
                            edge_buckets,
                            mask,
                            None,
                            Some((cache_parent, cache_key)),
                        )
                    })
                    .join()
                    .expect("explore pool worker-0 init thread panicked")
                })
                .map_err(WorkerInitError::into_anyhow)
            };

        let (workers, warm_cache_hit) = if let Some((dir, key, persistent)) = cache_plan {
            // The entry directory lock serializes competing cold boots. The
            // store locks chunks/ separately, so workers can publish while the
            // coordinator holds this lock. Readers restore in parallel.
            let gate = std::fs::File::open(&dir)?;
            gate.lock_shared()?;
            let try_restore = || -> Result<Option<Vec<WorkerHandle>>> {
                match spawn_parallel(0..count, Some((dir.clone(), key.clone()))) {
                    Ok(ws) => Ok(Some(ws)),
                    Err(WorkerInitError::WarmRootCorrupt(_)) => Ok(None),
                    Err(WorkerInitError::Fatal(e)) => Err(e),
                }
            };
            let observed = warm_cache::generation(&dir, &key)?;
            let hit = if observed.is_some() {
                try_restore()?
            } else {
                None
            };
            if let Some(ws) = hit {
                (ws, persistent)
            } else {
                gate.unlock()?;
                gate.lock()?;
                // Another coordinator may have replaced the row while we
                // waited. Do not evict that repair or disturb other roots.
                let current = warm_cache::generation(&dir, &key)?;
                let repaired = if current.is_some() && current != observed {
                    try_restore()?
                } else {
                    None
                };
                if let Some(ws) = repaired {
                    (ws, persistent)
                } else {
                    let mut workers = vec![spawn_cold_publisher(dir.clone(), key.clone())?];
                    if count > 1 {
                        // A failed best-effort publication leaves the old
                        // generation intact. In that case, or if a mounted host
                        // input changed before siblings restored, boot siblings cold.
                        let published = warm_cache::generation(&dir, &key)?;
                        let warm = if published.is_some() && published != current {
                            Some((dir, key))
                        } else {
                            None
                        };
                        let siblings = match spawn_parallel(1..count, warm) {
                            Ok(ws) => ws,
                            Err(WorkerInitError::WarmRootCorrupt(_)) => {
                                spawn_parallel(1..count, None)
                                    .map_err(WorkerInitError::into_anyhow)?
                            }
                            Err(WorkerInitError::Fatal(e)) => return Err(e),
                        };
                        workers.extend(siblings);
                    }
                    (workers, false)
                }
            }
        } else {
            (
                spawn_parallel(0..count, None).map_err(WorkerInitError::into_anyhow)?,
                false,
            )
        };

        let operations = if warm_until_signal.as_deref() == Some(RUST_OPERATIONS_BARRIER) {
            let seeds = workers[0]
                .operation_seeds
                .as_deref()
                .context("missing operation seeds")?;
            if workers.iter().any(|w| {
                w.operation_seeds.as_deref() != Some(seeds) || w.root_ns != workers[0].root_ns
            }) {
                bail!("workers reached different operation checkpoints");
            }
            Some(operations::Seeds::parse(seeds)?)
        } else {
            None
        };
        Ok(Self {
            mode: ExploreMode::Guided,
            operations,
            workers,
            node_count: base_config.nodes.len(),
            disk_nodes: base_config.nodes.iter().map(node_has_disk).collect(),
            warm_cache_hit,
            failure_source_inputs: HashMap::new(),
            _ephemeral_dir: ephemeral_dir,
        })
    }

    fn source_inputs_for(&self, lineage: &[LineageStep]) -> Option<&[Option<falsim_store::Hash>]> {
        self.failure_source_inputs.get(lineage).map(Vec::as_slice)
    }

    /// True when this pool restored its workers from a pre-existing persistent
    /// warm-root cache entry in the entry point database.
    pub fn warm_cache_hit(&self) -> bool {
        self.warm_cache_hit
    }

    /// Number of live warm worker processes in this pool.
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// Average cold-boot-to-root-checkpoint time across workers (ms).
    pub fn avg_boot_ms(&self) -> f64 {
        if self.workers.is_empty() {
            return 0.0;
        }
        self.workers.iter().map(|w| w.boot_ms).sum::<u64>() as f64 / self.workers.len() as f64
    }

    /// The root checkpoint's cluster virtual time.
    pub fn root_ns(&self) -> u64 {
        self.workers.first().map_or(0, |w| w.root_ns)
    }

    /// Runs `branches`, each a branch of the root, across every worker, and
    /// stops dispatching once one ends with `passed == stop_on_passed`.
    pub fn run_branches(
        &mut self,
        branches: &[BranchConfig],
        wall_timeout: Option<Duration>,
        stop_on_passed: Option<bool>,
        mut on_outcome: impl FnMut(&BranchOutcome),
    ) -> Result<Vec<BranchOutcome>> {
        let root_ns = self.root_ns();
        let next_idx = AtomicUsize::new(0);
        let stop_flag = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel::<Result<BranchOutcome>>();
        let timeout_ms = wall_timeout.map(|d| d.as_millis() as u64);
        let mut outcomes = Vec::with_capacity(branches.len());
        let mut first_err: Option<anyhow::Error> = None;
        std::thread::scope(|s| {
            for worker in &mut self.workers {
                let tx = tx.clone();
                let (next_ref, stop_ref) = (&next_idx, &stop_flag);
                s.spawn(move || {
                    while !stop_ref.load(Ordering::Acquire) {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(b) = branches.get(idx) else {
                            break;
                        };
                        let lineage = vec![LineageStep {
                            audits: Vec::new(),
                            alternatives: Vec::new(),
                            operations: None,
                            from_ns: root_ns,
                            seed: b.seed,
                            schedule: b.schedule,
                            buggify: b.buggify_enabled,
                            nemesis: b.nemesis.is_some(),
                            force_buggify: b.force_buggify.clone(),
                            faults: Vec::new(),
                            delayed_faults: Vec::new(),
                        }];
                        let res = worker
                            .run(
                                &[(root_ns, b.clone())],
                                ChoicePlan::default(),
                                None,
                                false,
                                timeout_ms,
                            )
                            .map(|r| match r {
                                Ok(r) => r.outcome,
                                Err(e) => BranchOutcome::errored(lineage, e),
                            });
                        match &res {
                            Ok(o) if stop_on_passed == Some(o.passed) => {
                                stop_ref.store(true, Ordering::Release)
                            }
                            Err(_) => stop_ref.store(true, Ordering::Release),
                            _ => {}
                        }
                        if tx.send(res).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            for msg in rx {
                match msg {
                    Ok(o) => {
                        on_outcome(&o);
                        outcomes.push(o);
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                        stop_flag.store(true, Ordering::Release);
                    }
                }
            }
        });
        match first_err {
            Some(e) => Err(e),
            None => Ok(outcomes),
        }
    }

    /// Runs a flat or coverage-guided search (see the module's docs) over
    /// every worker, sharing one virgin map and corpus.
    pub fn search(
        &mut self,
        cfg: &SearchConfig,
        on_outcome: impl FnMut(&BranchOutcome),
    ) -> Result<SearchResult> {
        self.mode = cfg.mode;
        let first_wave = self.workers.len();
        let root_ns = self.root_ns();
        let trigger_window = Some((
            root_ns.max(cfg.template.fault_window.start),
            cfg.template.fault_window.end,
        ));
        anyhow::ensure!(
            self.operations.is_none() || cfg.mode == ExploreMode::Guided,
            "operation sequences require guided exploration"
        );
        let mut search_state = Search::new_with_disks(
            cfg,
            root_ns,
            first_wave,
            self.node_count,
            self.disk_nodes.clone(),
            self.operations.as_ref(),
        );
        if let Some(w0) = self.workers.first() {
            search_state.seed_warm_root(
                &w0.root_guidance,
                &w0.root_properties,
                w0.root_edge_pauses,
                w0.root_sched_fuzz_events,
            );
        }
        let budget_deadline_mono_ns = cfg.time_budget.map(|b| {
            falsim_vmm::monotonic_now_ns()
                .saturating_add(b.as_nanos().min(u128::from(u64::MAX)) as u64)
        });
        let wall_timeout_ms = cfg.wall_timeout.map(|d| (d.as_millis() as u64).max(1));
        let sample_ns = match cfg.mode {
            ExploreMode::Guided => cfg.sample_ns,
            ExploreMode::Flat => None,
        };
        let mut captured_inputs = std::mem::take(&mut self.failure_source_inputs);
        let result = run_search_with_workers(
            &mut self.workers,
            search_state,
            cfg,
            budget_deadline_mono_ns,
            &mut captured_inputs,
            on_outcome,
            |worker, steps, plan, sancov_seen| {
                worker.run_with_budget(
                    steps,
                    plan,
                    sample_ns,
                    sancov_seen,
                    wall_timeout_ms,
                    budget_deadline_mono_ns,
                    None,
                    &cfg.trigger_probes,
                    trigger_window,
                )
            },
        );
        self.failure_source_inputs = captured_inputs;
        result
    }

    /// Evaluates a batch of candidate multi-step lineages across the warm worker
    /// pool, returning completed outcomes in input order alongside any worker
    /// transport error so surviving workers' verified reductions are kept (#1593).
    fn run_lineages(
        &mut self,
        lineages: &[Vec<LineageStep>],
        template: &BranchConfig,
        wall_timeout: Option<Duration>,
        deadline: Option<Instant>,
        requested: ChoiceMode,
        recovery_prefix: Option<crate::recovery::Prefix>,
    ) -> BatchEval {
        let mode = self.mode.controls(requested);
        let timeout_ms = wall_timeout.map(|d| d.as_millis().max(1) as u64);
        // Share a single absolute reduction budget across the whole batch.
        // A cutoff cannot stand in for a reproducible per-branch timeout.
        let budget = deadline.map(|until| {
            falsim_vmm::monotonic_now_ns().saturating_add(
                until
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64,
            )
        });
        if lineages.is_empty() {
            return BatchEval {
                outcomes: Vec::new(),
                transport_error: None,
            };
        }
        let next_idx = AtomicUsize::new(0);
        let stop_flag = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel::<
            Result<(usize, BranchOutcome, Vec<Option<falsim_store::Hash>>)>,
        >();
        let mut results: Vec<Option<BranchOutcome>> = vec![None; lineages.len()];
        let mut first_err: Option<anyhow::Error> = None;
        let mut captured_inputs = std::mem::take(&mut self.failure_source_inputs);
        std::thread::scope(|s| {
            for worker in &mut self.workers {
                let tx = tx.clone();
                let (next_ref, stop_ref) = (&next_idx, &stop_flag);
                s.spawn(move || {
                    while !stop_ref.load(Ordering::Acquire) {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if deadline_expired(deadline) {
                            break;
                        }
                        let Some(lineage) = lineages.get(idx) else {
                            break;
                        };
                        let steps: Vec<(u64, BranchConfig)> = lineage
                            .iter()
                            .map(|st| (st.from_ns, lineage_step_branch(template, st)))
                            .collect();
                        let res = worker
                            .run_with_budget(
                                &steps,
                                ChoicePlan {
                                    recovery_prefix,
                                    ..ChoicePlan::new(mode, lineage)
                                },
                                None,
                                false,
                                timeout_ms,
                                budget,
                                None,
                                &[],
                                None,
                            )
                            .map(|r| {
                                let (outcome, inputs) = match r {
                                    Ok(mut r) => {
                                        let inputs = std::mem::take(&mut r.source_inputs);
                                        apply_executed_lineage(
                                            &mut r.outcome,
                                            lineage,
                                            r.executed_steps,
                                        );
                                        if r.alternatives.mismatch {
                                            r.outcome.failure_reasons.clear();
                                        }
                                        alternatives::apply(&mut r.outcome, r.alternatives);
                                        (r.outcome, inputs)
                                    }
                                    Err(e) => (BranchOutcome::errored(lineage.clone(), e), Vec::new()),
                                };
                                (idx, outcome, inputs)
                            });
                        if res.is_err() {
                            stop_ref.store(true, Ordering::Release);
                        }
                        if tx.send(res).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            for msg in rx {
                match msg {
                    Ok((idx, o, inputs)) => {
                        if !o.passed && !inputs.is_empty() {
                            captured_inputs.insert(o.lineage.clone(), inputs);
                        }
                        results[idx] = Some(o);
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                        stop_flag.store(true, Ordering::Release);
                    }
                }
            }
        });
        self.failure_source_inputs = captured_inputs;
        if first_err.is_none()
            && !deadline_expired(deadline)
            && let Some(idx) = results.iter().position(Option::is_none)
        {
            first_err = Some(anyhow!("missing lineage result for candidate {idx}"));
        }
        BatchEval {
            outcomes: results,
            transport_error: first_err.map(|e| e.to_string()),
        }
    }

    /// Replays a single lineage on worker 0 while capturing post-fork probe,
    /// edge, network, and console traces starting at `fork_at_ns`.
    fn run_traced_lineage(
        &mut self,
        lineage: &[LineageStep],
        fork_at_ns: u64,
        template: &BranchConfig,
        wall_timeout: Option<Duration>,
    ) -> Result<std::result::Result<RunResult, String>> {
        let steps: Vec<(u64, BranchConfig)> = lineage
            .iter()
            .map(|st| (st.from_ns, lineage_step_branch(template, st)))
            .collect();
        let timeout_ms = wall_timeout.map(|d| d.as_millis() as u64);
        let worker = self
            .workers
            .first_mut()
            .context("explore pool has no workers")?;
        let mut res = worker.run_with_trace(
            &steps,
            ChoicePlan::new(self.mode.controls(ChoiceMode::Replay), lineage),
            None,
            false,
            timeout_ms,
            Some(fork_at_ns),
        )?;
        if let Ok(run) = &mut res {
            apply_executed_lineage(&mut run.outcome, lineage, run.executed_steps);
        }
        Ok(res)
    }

    /// Minimizes `fail` on the warm worker pool using delta debugging over
    /// `LineageStep`s, immediate/delayed faults, forced BUGGIFY sites, and step
    /// flags while verifying exact failure equivalence. Respects both
    /// `max_trials` and optional wall-clock `deadline`, preserving verified
    /// progress if a worker exits or a budget expires mid-minimization (#1582).
    fn minimize_failure(
        &mut self,
        fail: &BranchOutcome,
        template: &BranchConfig,
        wall_timeout: Option<Duration>,
        max_trials: usize,
        deadline: Option<Instant>,
        on_progress: &mut impl FnMut(MinimizeProgress),
    ) -> MinimizeSummary {
        let root_ns = self.root_ns();
        let started = Instant::now();
        let mut summary = minimize_lineage_with_progress(
            root_ns,
            fail,
            max_trials,
            deadline,
            started,
            0,
            on_progress,
            &mut |batch| {
                self.run_lineages(batch, template, wall_timeout, deadline, ChoiceMode::Reduce, None)
            },
        );
        if summary.error.is_none()
            && summary.trials < max_trials
            && !deadline_expired(deadline)
            && let Some(first_nem_ns) = summary
                .outcome
                .lineage
                .iter()
                .find(|s| s.nemesis)
                .map(|s| s.from_ns)
        {
            let timeout = effective_minimize_timeout(wall_timeout, deadline);
            match self.run_traced_lineage(
                &summary.outcome.lineage,
                first_nem_ns,
                template,
                timeout,
            ) {
                Ok(Ok(traced)) => {
                    let nemesis_faults = traced
                        .trace
                        .map(|t| t.nemesis_faults)
                        .unwrap_or_default();
                    summary = try_materialize_and_minimize_nemesis_with_progress(
                        root_ns,
                        fail,
                        summary,
                        &nemesis_faults,
                        max_trials,
                        deadline,
                        started,
                        on_progress,
                        &mut |batch| {
                            self.run_lineages(
                                batch,
                                template,
                                wall_timeout,
                                deadline,
                                ChoiceMode::Reduce,
                                None,
                            )
                        },
                    );
                }
                Ok(Err(run_err)) => {
                    summary.incomplete = true;
                    if !deadline_expired(deadline) {
                        summary.error_trials += 1;
                        summary.error = Some(run_err);
                    }
                }
                Err(err) => {
                    summary.error_trials += 1;
                    summary.incomplete = true;
                    summary.error = Some(err.to_string());
                }
            }
        } else if deadline_expired(deadline) && summary.outcome.lineage.iter().any(|s| s.nemesis) {
            summary.incomplete = true;
        }
        summary
    }

    /// Finds the closest passing parent/counterfactual/sibling for `fail`,
    /// replays both runs from their shared fork timestamp `fork_at_ns` on the
    /// warm worker pool, and computes their earliest probe/network/log
    /// divergence.
    fn diff_failure_divergence(
        &mut self,
        fail: &BranchOutcome,
        outcomes: &[BranchOutcome],
        node_names: &[String],
        template: &BranchConfig,
        wall_timeout: Option<Duration>,
    ) -> Result<Option<DivergenceDiff>> {
        if fail.lineage.is_empty() {
            return Ok(None);
        }
        let root_ns = self.root_ns();
        let candidates = select_passing_sibling_candidates(&fail.lineage, outcomes, root_ns);
        let timeout_ms = wall_timeout.map(|d| d.as_millis() as u64);
        let replay_mode = self.mode.controls(ChoiceMode::Replay);
        for (passing_lineage, fork_at_ns) in candidates {
            let (pass_res, fail_res) = if self.workers.len() >= 2 {
                let pass_steps: Vec<(u64, BranchConfig)> = passing_lineage
                    .iter()
                    .map(|st| (st.from_ns, lineage_step_branch(template, st)))
                    .collect();
                let fail_steps: Vec<(u64, BranchConfig)> = fail
                    .lineage
                    .iter()
                    .map(|st| (st.from_ns, lineage_step_branch(template, st)))
                    .collect();
                let pass_plan = ChoicePlan::new(replay_mode, &passing_lineage);
                let fail_plan = ChoicePlan::new(replay_mode, &fail.lineage);
                let (w0, rest) = self.workers.split_at_mut(1);
                let w1 = &mut rest[0];
                let (mut p_res, mut f_res) = std::thread::scope(|s| {
                    let h0 = s.spawn(|| {
                        w0[0].run_with_trace(
                            &pass_steps,
                            pass_plan,
                            None,
                            false,
                            timeout_ms,
                            Some(fork_at_ns),
                        )
                    });
                    let h1 = s.spawn(|| {
                        w1.run_with_trace(
                            &fail_steps,
                            fail_plan,
                            None,
                            false,
                            timeout_ms,
                            Some(fork_at_ns),
                        )
                    });
                    (
                        h0.join().expect("divergence pass replay panicked"),
                        h1.join().expect("divergence fail replay panicked"),
                    )
                });
                if let Ok(Ok(run)) = &mut p_res {
                    apply_executed_lineage(&mut run.outcome, &passing_lineage, run.executed_steps);
                }
                if let Ok(Ok(run)) = &mut f_res {
                    apply_executed_lineage(&mut run.outcome, &fail.lineage, run.executed_steps);
                }
                (p_res?, f_res?)
            } else {
                let p = self.run_traced_lineage(
                    &passing_lineage,
                    fork_at_ns,
                    template,
                    wall_timeout,
                )?;
                let Ok(pass_run) = p else {
                    continue;
                };
                if !pass_run.outcome.passed {
                    continue;
                }
                let f = self.run_traced_lineage(&fail.lineage, fork_at_ns, template, wall_timeout)?;
                (Ok(pass_run), f)
            };
            let (Ok(pass_run), Ok(fail_run)) = (pass_res, fail_res) else {
                continue;
            };
            if !pass_run.outcome.passed || !outcome_matches_failure(&fail_run.outcome, fail) {
                continue;
            }
            let (Some(pass_trace), Some(fail_trace)) = (pass_run.trace, fail_run.trace) else {
                continue;
            };
            return Ok(Some(compute_divergence_diff(
                fork_at_ns,
                node_names,
                passing_lineage,
                &pass_trace,
                &fail_trace,
            )));
        }
        Ok(None)
    }
}

/// Default cap on candidate replays during automatic failure minimization.
const MAX_MINIMIZE_TRIALS: usize = 64;

fn deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|dl| Instant::now() >= dl)
}

fn effective_minimize_timeout(
    wall_timeout: Option<Duration>,
    deadline: Option<Instant>,
) -> Option<Duration> {
    let remaining = deadline.map(|dl| dl.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)));
    match (wall_timeout, remaining) {
        (Some(w), Some(r)) => Some(w.min(r)),
        (Some(w), None) => Some(w),
        (None, Some(r)) => Some(r),
        (None, None) => None,
    }
}

/// Current schema version for exported [`MinimizedReproducer`] JSON artifacts.
pub const MINIMIZED_REPRODUCER_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

fn default_reproducer_version() -> u32 {
    MINIMIZED_REPRODUCER_VERSION
}

/// Earliest coverage probe crossing where passing and failing sibling runs
/// diverged after their shared fork checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeDivergence {
    pub at_ns: u64,
    pub node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing: Option<String>,
}

/// Earliest switch network or fault event where passing and failing sibling
/// runs diverged after their shared fork checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetDivergence {
    pub at_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing: Option<String>,
}

/// Earliest console/kmsg log line where passing and failing sibling runs
/// diverged after their shared fork checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogDivergence {
    #[serde(default)]
    pub at_ns: u64,
    pub node: String,
    pub line_index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing: Option<String>,
}

/// Side-by-side divergence summary between the minimized failing run and its
/// closest passing parent/sibling from their shared fork checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergenceDiff {
    pub fork_at_ns: u64,
    pub passing_lineage: Vec<LineageStep>,
    /// Whether both traced runs actually reached `fork_at_ns` before ending.
    #[serde(default = "default_true")]
    pub boundary_reached: bool,
    /// Whether any captured trace stream hit its capacity cap or truncated a
    /// log line, so an empty stream diff may not prove full post-fork identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trace_truncated: bool,
    /// Names of truncated trace streams (e.g. `"network"`, `"log"`, `"log_line"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated_streams: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_probe: Option<ProbeDivergence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failing_only_probes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passing_only_probes: Vec<String>,
    #[serde(default)]
    pub divergent_edges: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_net_event: Option<NetDivergence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_log: Option<LogDivergence>,
}

/// Summary of automatic failure minimization and divergence diffing attached to
/// [`ExploreReport`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MinimizedFailure {
    pub original_steps: usize,
    pub minimized_steps: usize,
    pub original_mutations: usize,
    pub minimized_mutations: usize,
    /// Total lineage mutation count right after nemesis materialization and
    /// before the second delta-debugging pass (`None` when nemesis was not
    /// materialized). Comparing `materialized_mutations -> minimized_mutations`
    /// shows the true reduction over concrete faults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub materialized_mutations: Option<usize>,
    /// Number of concrete nemesis-fired faults materialized into explicit
    /// `faults`/`delayed_faults` before delta-debugging (0 if nemesis was not
    /// materialized).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub nemesis_materialized_faults: usize,
    pub trials: usize,
    /// Candidate replays during minimization that ended with a worker error
    /// rather than a clean pass/fail verdict.
    #[serde(default)]
    pub error_trials: usize,
    /// `true` when minimization did not finish exhaustively because either the
    /// trial budget was exhausted, a trial errored, or the worker pool failed.
    #[serde(default)]
    pub incomplete: bool,
    /// Worker/pool transport error encountered during minimization or
    /// divergence diffing, if any; verified reductions up to that point are
    /// preserved (#1582).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub elapsed_ms: u64,
    pub outcome: BranchOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub divergence: Option<DivergenceDiff>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducer_path: Option<String>,
}

/// Frozen identity and content-addressed fallback copy of a mounted read-only
/// regular file (such as `/.falsim-test`) captured when exporting a
/// [`MinimizedReproducer`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducerSourceMount {
    pub target: String,
    pub canonical_source: String,
    pub blake3_hash: String,
    pub pinned_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub times: Option<[i64; 4]>,
}

/// Immutable per-node input image identities captured from the prepared cluster
/// manifest when exporting a [`MinimizedReproducer`] so replay fails closed if
/// referenced root directories, Nix packages, disk images, or mounted binaries
/// changed (#1570).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducerNodeInput {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_image_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lower_hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_image_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_mounts: Vec<ReproducerSourceMount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_checks: Vec<falsim_vmm::source_fs::ObservedInput>,
}

impl ReproducerNodeInput {
    pub(crate) fn from_manifest(manifest: &falsim_trace::cluster::ClusterManifest) -> Vec<Self> {
        manifest
            .nodes
            .iter()
            .map(|n| Self {
                name: n.name.clone(),
                root_image: n.spec.image.as_ref().map(|p| p.display().to_string()),
                root_image_hash: n.spec.image_hash.clone(),
                lower_hashes: n.spec.layers.iter().map(|l| l.hash.clone()).collect(),
                disk_image: n.disk_image.as_ref().map(|p| p.display().to_string()),
                disk_image_hash: n.disk_image_hash.clone(),
                source_mounts: Vec::new(),
                source_checks: Vec::new(),
            })
            .collect()
    }

    pub(crate) fn from_template_frozen(
        home: &Home,
        template: &PreparedClusterTemplate,
        recorded_source_inputs: Option<&[Option<falsim_store::Hash>]>,
    ) -> Result<Vec<Self>> {
        let mut inputs = Self::from_manifest(template.base_manifest());
        let frozen_per_node = template.freeze_source_mounts(&home.repro_inputs())?;
        let dir = crate::cluster_session::recording_dir(home)?;
        let db = cluster_db_path(&dir);
        for (idx, ((inp, frozen), node)) in inputs
            .iter_mut()
            .zip(frozen_per_node)
            .zip(template.base_manifest().nodes.iter())
            .enumerate()
        {
            let skip_mounts: BTreeSet<u64> = frozen
                .iter()
                .map(|(_, f)| (f.mount_index + 1) as u64)
                .collect();
            inp.source_mounts = frozen
                .into_iter()
                .map(|(target, f)| ReproducerSourceMount {
                    target,
                    canonical_source: f.canonical_source.display().to_string(),
                    blake3_hash: f.blake3_hash,
                    pinned_path: f.pinned_path.display().to_string(),
                    times: Some(f.times),
                })
                .collect();
            if let Some(sources) = &node.spec.job.sources
                && sources.mounts.len() > skip_mounts.len()
            {
                let input_hash = recorded_source_inputs
                    .and_then(|s| s.get(idx))
                    .and_then(|h| *h)
                    .with_context(|| {
                        format!(
                            "missing recorded VirtioFS input root for directory mount on node {:?}",
                            node.name
                        )
                    })?;
                let recorded = falsim_vmm::source_fs::SourceConfig::recorded(
                    db.clone(),
                    sources.root,
                )
                .with_inputs(input_hash);
                inp.source_checks = recorded.export_observed_inputs(&skip_mounts)?;
            }
        }
        Ok(inputs)
    }
}

/// Standalone JSON reproducer artifact exported when `minimize_out` is set.
/// Carries the full parsed [`ClusterSpecFile`], resolved guest `epoch`,
/// pinned input image hashes (`base_cluster_id` and `node_inputs`), effective
/// `wall_timeout_ms`, machine overrides, branch template overrides (jitter,
/// links, nemesis, disk faults), and minimized lineage so
/// [`replay_minimized_reproducer`] can reconstruct and validate the failure
/// from the artifact alone (#1551, #1569, #1570, #1571).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MinimizedReproducer {
    #[serde(default = "ExploreMode::guided")]
    pub mode: ExploreMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interventions: Vec<crate::intervention::Intervention>,
    #[serde(default = "default_reproducer_version")]
    pub format_version: u32,
    pub name: String,
    pub spec: ClusterSpecFile,
    pub spec_dir: String,
    pub spec_source: String,
    pub warm_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_until_signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_cache_entry: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub quiesce_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub edge_pause_ppm: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edge_pause_adaptive: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub sched_fuzz_ppm: u32,
    pub root_ns: u64,
    pub seed: u64,
    /// Exact resolved guest boot epoch (seconds since Unix epoch) used to
    /// prepare the warm root, so replaying on a later UTC day produces the
    /// identical guest clock (#1569).
    pub epoch: u64,
    #[serde(default)]
    pub cpu: CpuModel,
    #[serde(default)]
    pub clock: ClockSource,
    /// Whether fast pre-mount checkpoint restarts were enabled when the
    /// reproducer was exported. Missing in legacy reproducers, which default
    /// to `false` (cold restart) so their `base_cluster_id` still matches.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fast_restart: bool,
    #[serde(default)]
    pub mem_mib_override: Option<u64>,
    #[serde(default)]
    pub cores_override: Option<u32>,
    #[serde(default)]
    pub max_virtual_ms_override: Option<u64>,
    /// Effective per-run host wall timeout (ms) used during exploration so
    /// `TimedOut` failures keep their deadline on replay (#1571).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_timeout_ms: Option<u64>,
    /// Base prepared cluster ID hashing every resolved node spec, image,
    /// kernel, initrd, and network setting (#1570).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_cluster_id: String,
    /// Per-node prepared image paths and BLAKE3 hashes for fail-closed input
    /// verification on replay (#1570).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_inputs: Vec<ReproducerNodeInput>,
    pub branch_template: BranchConfig,
    pub lineage: Vec<LineageStep>,
    pub stop: ClusterStop,
    pub failure_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub divergence: Option<DivergenceDiff>,
}

impl MinimizedReproducer {
    /// Single authority validating schema version and required immutable replay
    /// identity fields on both load and replay (#1584).
    pub fn validate(&self) -> Result<()> {
        let structured = self.warm_until_signal.as_deref() == Some(RUST_OPERATIONS_BARRIER);
        anyhow::ensure!(
            self.mode == ExploreMode::Guided
                || (!structured
                    && self.interventions.is_empty()
                    && alternatives::path(&self.lineage).is_empty()
                    && audit::path(&self.lineage).is_empty()),
            "flat reproducer contains guided guest controls"
        );
        operations::validate_lineage(&self.lineage, structured)?;
        if self.format_version != MINIMIZED_REPRODUCER_VERSION {
            bail!(
                "unsupported minimized reproducer format_version {} (expected {})",
                self.format_version,
                MINIMIZED_REPRODUCER_VERSION
            );
        }
        if self.base_cluster_id.trim().is_empty() {
            bail!("minimized reproducer is missing required base_cluster_id");
        }
        if self.node_inputs.len() != self.spec.nodes.len() {
            bail!(
                "minimized reproducer node_inputs count ({}) does not match spec.nodes ({})",
                self.node_inputs.len(),
                self.spec.nodes.len()
            );
        }
        for (spec_node, inp) in self.spec.nodes.iter().zip(&self.node_inputs) {
            if inp.name != spec_node.name {
                bail!(
                    "minimized reproducer node_inputs name mismatch: expected {:?}, got {:?}",
                    spec_node.name,
                    inp.name
                );
            }
            let needs_root_image = spec_node.root.is_some()
                || spec_node.image.is_some()
                || !spec_node.packages.is_empty()
                || !self.spec.packages.is_empty();
            if needs_root_image && inp.root_image_hash.is_none() {
                bail!(
                    "minimized reproducer missing required root_image_hash for node {:?}",
                    spec_node.name
                );
            }
            if spec_node.disk_image.is_some() && inp.disk_image_hash.is_none() {
                bail!(
                    "minimized reproducer missing required disk_image_hash for node {:?}",
                    spec_node.name
                );
            }
        }
        Ok(())
    }

    /// Loads and validates a [`MinimizedReproducer`] JSON file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading minimized reproducer {}", path.display()))?;
        let repro: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("decoding minimized reproducer {}", path.display()))?;
        repro.validate()?;
        Ok(repro)
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Configures a deterministic final quiet/recovery tail of `quiesce_ms` at the
/// end of `cfg.max_virtual_ns`: returns `Some(quiesce_at_ns)` (to set as
/// `fault_window.end`) and appends explicit heal, unclog, resume, restart, and
/// baseline clock-drift restoration faults at `quiesce_at_ns`.
fn apply_quiesce_faults(
    cfg: &mut ClusterConfig,
    root_until_ns: u64,
    quiesce_ms: u64,
) -> Result<Option<u64>> {
    if let Some(at) = cfg.network.recovery_at_ns {
        if root_until_ns >= at
            || (quiesce_ms > 0
                && cfg.max_virtual_ns != at.checked_add(quiesce_ms.saturating_mul(1_000_000)))
        {
            bail!("recover must follow warmup and agree with quiesce_ms");
        }
        return Ok(Some(at));
    }
    if quiesce_ms == 0 {
        return Ok(None);
    }
    let Some(max_ns) = cfg.max_virtual_ns else {
        bail!("quiesce_ms ({quiesce_ms}ms) requires max_virtual_ms to be set on the cluster");
    };
    let quiesce_ns = quiesce_ms.saturating_mul(1_000_000);
    if max_ns <= root_until_ns.saturating_add(quiesce_ns) {
        bail!(
            "quiesce_ms ({quiesce_ms}ms) + warm_ms ({}ms) must be less than max_virtual_ms ({}ms)",
            root_until_ns / 1_000_000,
            max_ns / 1_000_000
        );
    }
    let quiesce_at_ns = max_ns - quiesce_ns;
    schedule_recovery(cfg, quiesce_at_ns);
    Ok(Some(quiesce_at_ns))
}

pub(crate) fn schedule_recovery(cfg: &mut ClusterConfig, quiesce_at_ns: u64) {
    let strict = cfg.network.recovery_at_ns.is_some();
    let push = |faults: &mut Vec<falsim_vmm::net::ScheduledFault>, kind: FaultKind| {
        faults.push(falsim_vmm::net::ScheduledFault {
            at_ns: quiesce_at_ns,
            at_step: None,
            kind,
        });
    };
    push(
        &mut cfg.network.faults,
        FaultKind::SetNemesis { enabled: false },
    );
    if strict {
        cfg.network.fault_window.end = cfg.network.fault_window.end.min(quiesce_at_ns);
        push(
            &mut cfg.network.faults,
            FaultKind::SetBuggify { enabled: false },
        );
        push(
            &mut cfg.network.faults,
            FaultKind::SetEdgePause {
                ppm: 0,
                adaptive: false,
            },
        );
    }
    push(&mut cfg.network.faults, FaultKind::Heal);
    push(&mut cfg.network.faults, FaultKind::UnclogAll);
    for (idx, node) in cfg.nodes.iter().enumerate() {
        if strict && node_has_disk(node) {
            push(
                &mut cfg.network.faults,
                FaultKind::SetDiskFaults {
                    node: idx,
                    faults: Default::default(),
                },
            );
        }
        if !strict && node.role == NodeRole::Driver {
            continue;
        }
        push(&mut cfg.network.faults, FaultKind::Resume { node: idx });
        if node.role != NodeRole::Driver {
            push(&mut cfg.network.faults, FaultKind::Restart { node: idx });
        }
        if node_has_disk(node) {
            push(
                &mut cfg.network.faults,
                FaultKind::UnstallDisk { node: idx },
            );
            push(
                &mut cfg.network.faults,
                FaultKind::SetDiskError {
                    node: idx,
                    io_error_ppm: 0,
                    until_ns: quiesce_at_ns,
                },
            );
        }
        push(
            &mut cfg.network.faults,
            FaultKind::SetClockDrift {
                node: idx,
                drift_ppm: node.clock_drift_ppm,
            },
        );
    }
    cfg.network.faults.sort_by_key(|f| f.at_ns);
}

/// Result returned by [`replay_minimized_reproducer_with_record`] (shared by
/// CLI `falsim replay-repro` and gRPC `ClusterService.ReplayReproducer`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayReproducerReport {
    pub name: String,
    pub reproduced: bool,
    pub passed: bool,
    pub stop: ClusterStop,
    pub cluster_ns: u64,
    pub wall_ms: u64,
    pub failure_reasons: Vec<String>,
    pub expected_stop: ClusterStop,
    pub expected_failure_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_run_id: Option<String>,
}

/// Result returned by [`minimize_reproducer_artifact`] (shared by CLI
/// `falsim minimize` and gRPC `ClusterService.MinimizeReproducer`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MinimizeReproducerReport {
    pub name: String,
    pub original_steps: usize,
    pub minimized_steps: usize,
    pub original_mutations: usize,
    pub minimized_mutations: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub materialized_mutations: Option<usize>,
    pub nemesis_materialized_faults: usize,
    pub trials: usize,
    pub error_trials: usize,
    pub incomplete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub elapsed_ms: u64,
    pub outcome: BranchOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub divergence: Option<DivergenceDiff>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducer_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_run_id: Option<String>,
}

fn hash_regular_file_blake3(path: &Path) -> Result<Option<String>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if !meta.is_file() {
        return Ok(None);
    }
    Ok(Some(crate::image::hash_file(path)?))
}

/// Validates and prepares a [`MinimizedReproducer`]'s pinned cluster template,
/// failing closed if any referenced input image hash or `base_cluster_id`
/// drifted since export (#1569, #1570, #1571, #1584).
fn prepare_verified_reproducer_template(
    home: &Home,
    guest: &Guest,
    repro: &MinimizedReproducer,
    effective_timeout: Option<Duration>,
) -> Result<(PreparedClusterTemplate, ClusterConfig, u64, Option<u64>, bool)> {
    repro.validate()?;
    let mut used_frozen_override = false;
    let mut run_opts = ClusterRunOptions {
        seed: repro.seed,
        schedule: 0,
        epoch: Some(repro.epoch),
        cpu: repro.cpu,
        clock: repro.clock,
        mem_mib_override: repro.mem_mib_override,
        cores_override: repro.cores_override,
        max_virtual_ms_override: repro.max_virtual_ms_override,
        nemesis_enabled: false,
        buggify_enabled: false,
        keyframes: Keyframes::Skip,
        echo: false,
        wall_timeout: effective_timeout,
        fast_restart: Some(repro.fast_restart),
        sched_fuzz_ppm: Some(repro.sched_fuzz_ppm),
        ..ClusterRunOptions::default()
    };
    let spec_dir = Path::new(&repro.spec_dir);
    let mut spec_to_prepare = repro.spec.clone();
    // If an original source root directory, disk_image, or mounted regular file
    // was rebuilt or removed after export, fall back to its frozen copy and
    // verify its exact BLAKE3 hash before starting (#1570).
    let mut hashed_files: HashMap<PathBuf, Option<String>> = HashMap::new();
    let mut hash_cached = |path: &Path| -> Result<Option<String>> {
        if let Some(existing) = hashed_files.get(path) {
            return Ok(existing.clone());
        }
        let h = hash_regular_file_blake3(path)?;
        hashed_files.insert(path.to_path_buf(), h.clone());
        Ok(h)
    };
    for (node_spec, expected) in spec_to_prepare.nodes.iter_mut().zip(&repro.node_inputs) {
        for exp_mount in &expected.source_mounts {
            let Some(mount_spec) = node_spec
                .mounts
                .iter()
                .find(|m| m.target == exp_mount.target)
            else {
                bail!(
                    "reproducer source mount {:?} missing from node {:?} spec",
                    exp_mount.target,
                    node_spec.name
                );
            };
            let orig_path = if mount_spec.source.is_absolute() {
                mount_spec.source.clone()
            } else {
                spec_dir.join(&mount_spec.source)
            };
            let orig_hash = hash_cached(&orig_path)?;
            let logical = PathBuf::from(&exp_mount.canonical_source);
            if orig_hash.as_deref() == Some(exp_mount.blake3_hash.as_str()) {
                run_opts.source_mount_overrides.insert(
                    (node_spec.name.clone(), exp_mount.target.clone()),
                    crate::cluster::SourceMountOverride {
                        actual_path: orig_path,
                        binding_path: logical,
                        times: exp_mount.times,
                    },
                );
            } else {
                let pinned_path = PathBuf::from(&exp_mount.pinned_path);
                let pinned_hash = hash_cached(&pinned_path)?;
                if pinned_hash.as_deref() == Some(exp_mount.blake3_hash.as_str()) {
                    used_frozen_override = true;
                    run_opts.source_mount_overrides.insert(
                        (node_spec.name.clone(), exp_mount.target.clone()),
                        crate::cluster::SourceMountOverride {
                            actual_path: pinned_path,
                            binding_path: logical,
                            times: exp_mount.times,
                        },
                    );
                } else if let Some(actual) = orig_hash {
                    bail!(
                        "reproducer source mount {:?} ({}) changed since export: expected blake3 {}, got {}, and frozen copy at {} is missing or mismatched",
                        exp_mount.target,
                        orig_path.display(),
                        exp_mount.blake3_hash,
                        actual,
                        exp_mount.pinned_path
                    );
                } else {
                    bail!(
                        "reproducer source mount {:?} ({}) was removed since export and frozen copy at {} is missing or mismatched",
                        exp_mount.target,
                        orig_path.display(),
                        exp_mount.pinned_path
                    );
                }
            }
        }
        // Verify directory mounts (mounts not covered by regular-file BLAKE3
        // hashes above) using the self-contained host checks exported with the
        // reproducer so editing or removing files inside `runtime_dir` fails closed.
        for check in &expected.source_checks {
            check
                .verify()
                .with_context(|| format!("reproducer node {:?}", node_spec.name))?;
        }
        if let Some(raw_root) = &node_spec.root
            && !falsim_vmm::ro_block::is_root_uri(raw_root)
            && node_spec.packages.is_empty()
            && spec_to_prepare.packages.is_empty()
        {
            let resolved = if raw_root.is_absolute() {
                raw_root.clone()
            } else {
                spec_dir.join(raw_root)
            };
            if !resolved.exists()
                && let Some(pinned_img) = &expected.root_image
                && Path::new(pinned_img).is_file()
            {
                node_spec.root = Some(PathBuf::from(pinned_img));
            }
        }
        if let Some(raw_disk) = &node_spec.disk_image {
            let resolved = if raw_disk.is_absolute() {
                raw_disk.clone()
            } else {
                spec_dir.join(raw_disk)
            };
            if !resolved.is_file()
                && let Some(pinned_disk) = &expected.disk_image
                && Path::new(pinned_disk).is_file()
            {
                node_spec.disk_image = Some(PathBuf::from(pinned_disk));
            }
        }
    }
    let template = PreparedClusterTemplate::prepare(
        home,
        guest,
        &spec_to_prepare,
        spec_dir,
        &repro.spec_source,
        &run_opts,
    )?;
    let actual_nodes = &template.base_manifest().nodes;
    for (actual, expected) in actual_nodes.iter().zip(&repro.node_inputs) {
        if actual
            .spec
            .layers
            .iter()
            .map(|layer| &layer.hash)
            .ne(&expected.lower_hashes)
        {
            bail!("reproducer lower layer mismatch for node {:?}", actual.name);
        }
        if actual.spec.image_hash != expected.root_image_hash {
            bail!(
                "reproducer root image hash mismatch for node {:?}: expected {:?}, got {:?}",
                actual.name,
                expected.root_image_hash,
                actual.spec.image_hash
            );
        }
        if actual.disk_image_hash != expected.disk_image_hash {
            bail!(
                "reproducer disk image hash mismatch for node {:?}: expected {:?}, got {:?}",
                actual.name,
                expected.disk_image_hash,
                actual.disk_image_hash
            );
        }
    }
    if template.base_id().as_str() != repro.base_cluster_id {
        bail!(
            "reproducer base_cluster_id mismatch: expected {}, prepared {} (inputs or guest kernel/initrd changed since export)",
            repro.base_cluster_id,
            template.base_id().as_str()
        );
    }
    let parallel = cfg!(not(target_os = "macos")) && template.base_manifest().nodes.len() > 1;
    let mut base_cfg =
        template.materialize_config(repro.seed, 0, 0..u64::MAX, false, false, parallel);
    base_cfg.network.edge_pause_ppm = repro.edge_pause_ppm;
    base_cfg.network.edge_pause_adaptive = repro.edge_pause_adaptive;
    let has_warm_prefix = repro.warm_until_signal.is_some() || repro.warm_ms > 0;
    apply_warm_disk_fault_policy(&mut base_cfg, repro.branch_template.disk_faults, has_warm_prefix);
    let (boot_until_ns, quiesce_at_ns) = if repro.warm_until_signal.is_some() {
        let q = apply_quiesce_faults(&mut base_cfg, 0, repro.quiesce_ms)?;
        (q.unwrap_or(0), q)
    } else {
        let root_until_ns = repro.warm_ms.saturating_mul(1_000_000);
        let q = apply_quiesce_faults(&mut base_cfg, root_until_ns, repro.quiesce_ms)?;
        (root_until_ns, q)
    };
    Ok((
        template,
        base_cfg,
        boot_until_ns,
        quiesce_at_ns,
        used_frozen_override,
    ))
}

fn resolve_repro_home(home: &Home, repro: &MinimizedReproducer) -> Home {
    if let Some(entry) = repro.warm_cache_entry.as_deref()
        && !entry.is_empty()
        && !entry.contains('/')
        && !entry.contains('\\')
        && entry != "."
        && entry != ".."
    {
        let cand = home.clusters().join(entry);
        if let Ok(scoped) = home.for_recording(&cand)
            && scoped.entry_dir().is_some()
        {
            return scoped;
        }
    }
    home.clone()
}

fn boot_or_load_repro_warm(
    home: &Home,
    template: &PreparedClusterTemplate,
    base_cfg: ClusterConfig,
    boot_until_ns: u64,
    repro: &MinimizedReproducer,
    used_frozen_override: bool,
) -> Result<(WarmCluster, u64)> {
    let can_key_host_cpu = !base_cfg
        .nodes
        .iter()
        .any(|n| n.config.cpu == CpuModel::Host)
        || falsim_vmm::host_cpu_fingerprint().is_ok();
    let needs_dirty_log = !audit::path(&repro.lineage).is_empty();
    let dirty_log = if needs_dirty_log {
        DirtyLog::On
    } else {
        DirtyLog::Off
    };
    if !used_frozen_override
        && can_key_host_cpu
        && (boot_until_ns > 0 || repro.warm_until_signal.is_some())
        && let Ok(warm_dir) = warm_cache::prepare(home, template)
    {
        let expected_db = cluster_db_path(&warm_dir);
        let sources_match = base_cfg
            .nodes
            .iter()
            .filter_map(|n| n.config.sources.as_ref())
            .all(|s| s.database() == expected_db);
        if sources_match
            && let Ok((keyed_cfg, key)) = prepare_warm_root_cache_key(
                &base_cfg,
                boot_until_ns,
                repro.warm_until_signal.as_deref(),
            )
            && let Ok(gate) = std::fs::File::open(&warm_dir)
            && gate.lock_shared().is_ok()
            && warm_cache::generation(&warm_dir, &key)
                .ok()
                .flatten()
                .is_some()
            && let Ok((warm, step)) = load_warm_root_with_mode(
                keyed_cfg,
                &warm_dir,
                &key,
                EdgeBuckets::default(),
                Vec::new(),
                dirty_log,
                false,
            )
        {
            return Ok((warm, step));
        }
    }
    WarmCluster::boot_with_mode(
        base_cfg,
        boot_until_ns,
        repro.warm_until_signal.as_deref(),
        EdgeBuckets::default(),
        Vec::new(),
        None,
        None,
        Vec::new(),
        needs_dirty_log,
        false,
    )
}

fn repro_expected_outcome(repro: &MinimizedReproducer) -> BranchOutcome {
    let last = repro.lineage.last();
    BranchOutcome {
        interventions: repro.interventions.clone(),
        seed: last.map_or(repro.seed, |s| s.seed),
        schedule: last.map_or(0, |s| s.schedule),
        depth: repro.lineage.len().saturating_sub(1),
        lineage: repro.lineage.clone(),
        passed: false,
        stop: repro.stop,
        cluster_ns: 0,
        cluster_step: 0,
        rewind_us: 0,
        wall_ms: 0,
        pages_rewritten: 0,
        features: 0,
        new_features: 0,
        at_ms: 0,
        corpus_entry: None,
        failure_reasons: repro.failure_reasons.clone(),
        error: None,
        budget_cutoff: false,
        max_probes: BTreeMap::new(),
    }
}

/// Replays a standalone [`MinimizedReproducer`] from its embedded cluster
/// specification, resolved epoch, pinned input hashes, effective timeout,
/// machine/branch configuration, and lineage steps, returning the observed
/// [`BranchOutcome`]. Fails closed if required identity fields are missing or
/// any referenced input image or cluster identity changed since export
/// (#1569, #1570, #1571, #1584).
pub fn replay_minimized_reproducer(
    home: &Home,
    guest: &Guest,
    repro: &MinimizedReproducer,
    wall_timeout: Option<Duration>,
) -> Result<BranchOutcome> {
    let effective_timeout =
        wall_timeout.or_else(|| repro.wall_timeout_ms.map(Duration::from_millis));
    let effective_home = resolve_repro_home(home, repro);
    let (template, base_cfg, boot_until_ns, quiesce_at_ns, used_frozen_override) =
        prepare_verified_reproducer_template(&effective_home, guest, repro, effective_timeout)?;
    let (mut warm, _root_step) = boot_or_load_repro_warm(
        &effective_home,
        &template,
        base_cfg,
        boot_until_ns,
        repro,
        used_frozen_override,
    )?;
    if let Some(q) = quiesce_at_ns
        && warm.root_ns >= q
    {
        bail!(
            "warm signal {:?} fired at {}ms, at or after quiesce start {}ms",
            repro.warm_until_signal.as_deref().unwrap_or(""),
            warm.root_ns / 1_000_000,
            q / 1_000_000
        );
    }
    let raw_steps: Vec<(u64, String)> = repro
        .lineage
        .iter()
        .map(|st| {
            let b = lineage_step_branch(&repro.branch_template, st);
            Ok((st.from_ns, serde_json::to_string(&b)?))
        })
        .collect::<Result<_>>()?;
    let timeout_ms = effective_timeout.map(|d| d.as_millis() as u64);
    let mut run = warm.run(
        &raw_steps,
        ChoicePlan::new(repro.mode.controls(ChoiceMode::Replay), &repro.lineage),
        None,
        false,
        timeout_ms,
        None,
        None,
        &[],
        None,
    )?;
    anyhow::ensure!(
        run.outcome.interventions == repro.interventions,
        "replayed response interventions differ from the reproducer"
    );
    apply_executed_lineage(&mut run.outcome, &repro.lineage, run.executed_steps);
    Ok(run.outcome)
}

/// Replays a standalone [`MinimizedReproducer`] and optionally records a full
/// keyframe cluster run when the expected failure reproduces.
pub fn replay_minimized_reproducer_with_record(
    home: &Home,
    guest: &Guest,
    repro: &MinimizedReproducer,
    wall_timeout: Option<Duration>,
    record: bool,
) -> Result<ReplayReproducerReport> {
    let effective_timeout =
        wall_timeout.or_else(|| repro.wall_timeout_ms.map(Duration::from_millis));
    let effective_home = resolve_repro_home(home, repro);
    let (template, base_cfg, boot_until_ns, quiesce_at_ns, used_frozen_override) =
        prepare_verified_reproducer_template(&effective_home, guest, repro, effective_timeout)?;
    let (mut warm, _root_step) = boot_or_load_repro_warm(
        &effective_home,
        &template,
        base_cfg,
        boot_until_ns,
        repro,
        used_frozen_override,
    )?;
    let actual_root_ns = warm.root_ns;
    if let Some(q) = quiesce_at_ns
        && actual_root_ns >= q
    {
        bail!(
            "warm signal {:?} fired at {}ms, at or after quiesce start {}ms",
            repro.warm_until_signal.as_deref().unwrap_or(""),
            actual_root_ns / 1_000_000,
            q / 1_000_000
        );
    }
    let raw_steps: Vec<(u64, String)> = repro
        .lineage
        .iter()
        .map(|st| {
            let b = lineage_step_branch(&repro.branch_template, st);
            Ok((st.from_ns, serde_json::to_string(&b)?))
        })
        .collect::<Result<_>>()?;
    let timeout_ms = effective_timeout.map(|d| d.as_millis() as u64);
    let mut run = warm.run(
        &raw_steps,
        ChoicePlan::new(repro.mode.controls(ChoiceMode::Replay), &repro.lineage),
        None,
        false,
        timeout_ms,
        None,
        None,
        &[],
        None,
    )?;
    anyhow::ensure!(
        run.outcome.interventions == repro.interventions,
        "replayed response interventions differ from the reproducer"
    );
    apply_executed_lineage(&mut run.outcome, &repro.lineage, run.executed_steps);
    let outcome = run.outcome;
    drop(warm);

    let expected = repro_expected_outcome(repro);
    let reproduced = outcome_matches_failure(&outcome, &expected);
    let recorded_run_id = if record && reproduced {
        record_failing_lineage(
            &effective_home,
            repro.mode,
            &template,
            &repro.branch_template,
            repro.seed,
            actual_root_ns,
            repro.warm_until_signal.as_deref(),
            repro.quiesce_ms,
            repro.edge_pause_ppm,
            repro.edge_pause_adaptive,
            effective_timeout,
            &outcome,
        )?
        .map(|run| run.manifest.id.as_str().to_owned())
    } else {
        None
    };

    Ok(ReplayReproducerReport {
        name: repro.name.clone(),
        reproduced,
        passed: outcome.passed,
        stop: outcome.stop,
        cluster_ns: outcome.cluster_ns,
        wall_ms: outcome.wall_ms,
        failure_reasons: outcome.failure_reasons,
        expected_stop: repro.stop,
        expected_failure_reasons: repro.failure_reasons.clone(),
        recorded_run_id,
    })
}

/// Live progress snapshot emitted during lineage delta-debugging.
#[derive(Clone, Copy, Debug)]
pub struct MinimizeProgress {
    pub trials: usize,
    pub best_steps: usize,
    pub best_mutations: usize,
    pub elapsed_ms: u64,
}

/// Runs standalone post-hoc delta-debugging minimization on an exported
/// [`MinimizedReproducer`] artifact across a warm OS worker pool, optionally
/// writing the shrunk artifact atomically to `out_path` and/or recording full
/// keyframes for replay/inspection.
#[allow(
    clippy::too_many_arguments,
    reason = "standalone reproducer minimization entry point"
)]
pub fn minimize_reproducer_artifact(
    home: &Home,
    guest: &Guest,
    repro: &MinimizedReproducer,
    jobs: usize,
    max_trials: Option<usize>,
    wall_timeout: Option<Duration>,
    out_path: Option<&Path>,
    record: bool,
) -> Result<MinimizeReproducerReport> {
    minimize_reproducer_artifact_with_progress(
        home,
        guest,
        repro,
        jobs,
        max_trials,
        wall_timeout,
        out_path,
        record,
        |_| {},
    )
}

/// Variant of [`minimize_reproducer_artifact`] that invokes `on_progress`
/// after each completed minimization batch.
#[allow(
    clippy::too_many_arguments,
    reason = "standalone reproducer minimization entry point with progress callback"
)]
pub fn minimize_reproducer_artifact_with_progress(
    home: &Home,
    guest: &Guest,
    repro: &MinimizedReproducer,
    jobs: usize,
    max_trials: Option<usize>,
    wall_timeout: Option<Duration>,
    out_path: Option<&Path>,
    record: bool,
    mut on_progress: impl FnMut(MinimizeProgress),
) -> Result<MinimizeReproducerReport> {
    let min_started = Instant::now();
    let effective_timeout =
        wall_timeout.or_else(|| repro.wall_timeout_ms.map(Duration::from_millis));
    let effective_home = resolve_repro_home(home, repro);
    let (template, base_cfg, boot_until_ns, quiesce_at_ns, used_frozen_override) =
        prepare_verified_reproducer_template(&effective_home, guest, repro, effective_timeout)?;

    let workers = jobs.max(1);
    let _in_use = effective_home.in_use()?;
    let mut pool = ExplorePool::spawn_with_signal_and_options(
        &base_cfg,
        boot_until_ns,
        repro.warm_until_signal.clone(),
        workers,
        EdgeBuckets::default(),
        Vec::new(),
        (!used_frozen_override && (boot_until_ns > 0 || repro.warm_until_signal.is_some()))
            .then(|| warm_cache::prepare(&effective_home, &template))
            .transpose()?,
    )?;
    let actual_root_ns = pool.root_ns();
    if let Some(q) = quiesce_at_ns
        && actual_root_ns >= q
    {
        bail!(
            "warm signal {:?} fired at {}ms, at or after quiesce start {}ms",
            repro.warm_until_signal.as_deref().unwrap_or(""),
            actual_root_ns / 1_000_000,
            q / 1_000_000
        );
    }

    let expected = repro_expected_outcome(repro);
    // Verify the artifact reproduces on this pool before minimizing.
    pool.mode = repro.mode;
    let initial_eval = pool.run_lineages(
        std::slice::from_ref(&repro.lineage),
        &repro.branch_template,
        effective_timeout,
        None,
        ChoiceMode::Replay,
        None,
    );
    if let Some(err) = initial_eval.transport_error {
        bail!("verifying reproducer before minimization: {err}");
    }
    let initial_outcome = initial_eval
        .outcomes
        .into_iter()
        .next()
        .flatten()
        .context("verifying reproducer before minimization: missing outcome")?;
    if initial_outcome.interventions != expected.interventions
        || !outcome_matches_failure(&initial_outcome, &expected)
    {
        bail!(
            "reproducer did not reproduce expected failure before minimization \
             (expected {:?}: {:?}; got {:?}: {:?})",
            repro.stop,
            repro.failure_reasons,
            initial_outcome.stop,
            initial_outcome.failure_reasons
        );
    }

    let orig_steps = initial_outcome.lineage.len();
    let orig_mutations = lineage_mutation_count(&initial_outcome.lineage);
    let budget = max_trials.unwrap_or(MAX_MINIMIZE_TRIALS);
    let mut min_summary = pool.minimize_failure(
        &initial_outcome,
        &repro.branch_template,
        effective_timeout,
        budget,
        None,
        &mut on_progress,
    );
    let min_outcome = min_summary.outcome;
    let node_names: Vec<String> = base_cfg.nodes.iter().map(|n| n.name.clone()).collect();
    let divergence = if min_summary.error.is_none() {
        match pool.diff_failure_divergence(
            &min_outcome,
            &[],
            &node_names,
            &repro.branch_template,
            effective_timeout,
        ) {
            Ok(diff) => diff,
            Err(err) => {
                min_summary.incomplete = true;
                min_summary.error = Some(err.to_string());
                None
            }
        }
    } else {
        None
    };

    let reproducer_path = if let Some(path) = out_path {
        let mut updated = repro.clone();
        updated.root_ns = actual_root_ns;
        updated.lineage = min_outcome.lineage.clone();
        updated.interventions = min_outcome.interventions.clone();
        updated.stop = min_outcome.stop;
        updated.failure_reasons = min_outcome.failure_reasons.clone();
        updated.divergence = divergence.clone();
        write_reproducer_atomic(path, &updated)?;
        Some(path.display().to_string())
    } else {
        None
    };
    drop(pool);

    let recorded_run_id = if record {
        record_failing_lineage(
            &effective_home,
            repro.mode,
            &template,
            &repro.branch_template,
            repro.seed,
            actual_root_ns,
            repro.warm_until_signal.as_deref(),
            repro.quiesce_ms,
            repro.edge_pause_ppm,
            repro.edge_pause_adaptive,
            effective_timeout,
            &min_outcome,
        )?
        .map(|run| run.manifest.id.as_str().to_owned())
    } else {
        None
    };

    Ok(MinimizeReproducerReport {
        name: repro.name.clone(),
        original_steps: orig_steps,
        minimized_steps: min_outcome.lineage.len(),
        original_mutations: orig_mutations,
        minimized_mutations: lineage_mutation_count(&min_outcome.lineage),
        materialized_mutations: min_summary.materialized_mutations,
        nemesis_materialized_faults: min_summary.nemesis_materialized_faults,
        trials: min_summary.trials,
        error_trials: min_summary.error_trials,
        incomplete: min_summary.incomplete,
        error: min_summary.error,
        elapsed_ms: min_started.elapsed().as_millis() as u64,
        outcome: min_outcome,
        divergence,
        reproducer_path,
        recorded_run_id,
    })
}

/// Completed outcomes and optional worker transport error from evaluating one
/// minimization candidate batch (#1593).
struct BatchEval {
    outcomes: Vec<Option<BranchOutcome>>,
    transport_error: Option<String>,
}

/// Internal result of [`minimize_lineage_with`], keeping trial, error, and
/// completeness accounting together.
#[derive(Clone, Debug)]
struct MinimizeSummary {
    outcome: BranchOutcome,
    materialized_mutations: Option<usize>,
    nemesis_materialized_faults: usize,
    trials: usize,
    error_trials: usize,
    incomplete: bool,
    error: Option<String>,
}

/// Replaces every `nemesis: true` step in `lineage` with `nemesis: false` and
/// explicit `faults` / `delayed_faults` drawn from the exact concrete faults
/// that stochastic nemesis ticks fired during the failing run.
fn materialize_nemesis_lineage(
    lineage: &[LineageStep],
    nemesis_faults: &[(u64, BranchFault)],
) -> Option<(Vec<LineageStep>, usize)> {
    if !lineage.iter().any(|s| s.nemesis) || nemesis_faults.is_empty() {
        return None;
    }
    let mut out = lineage.to_vec();
    let mut injected = 0usize;
    for i in 0..out.len() {
        if !out[i].nemesis {
            continue;
        }
        let start_ns = out[i].from_ns;
        let end_ns = out.get(i + 1).map_or(u64::MAX, |s| s.from_ns);
        out[i].nemesis = false;
        for (at_ns, fault) in nemesis_faults {
            if *at_ns < start_ns || *at_ns >= end_ns {
                continue;
            }
            if *at_ns == start_ns {
                out[i].faults.push(fault.clone());
            } else {
                out[i]
                    .delayed_faults
                    .push((*at_ns - start_ns, fault.clone()));
            }
            injected += 1;
        }
        out[i].delayed_faults.sort_by_key(|(delay, _)| *delay);
    }
    if injected == 0 {
        return None;
    }
    Some((out, injected))
}

/// Attempts to replace an opaque `nemesis: true` failing lineage with the exact
/// concrete faults fired by nemesis ticks, verifies reproduction, and runs a
/// second minimization pass (using `ddmin` chunk splitting) over the remaining
/// trial budget to isolate the minimal concrete fault subset.
#[cfg(test)]
fn try_materialize_and_minimize_nemesis(
    root_ns: u64,
    fail: &BranchOutcome,
    summary: MinimizeSummary,
    nemesis_faults: &[(u64, BranchFault)],
    max_trials: usize,
    deadline: Option<Instant>,
    eval_batch: &mut impl FnMut(&[Vec<LineageStep>]) -> BatchEval,
) -> MinimizeSummary {
    try_materialize_and_minimize_nemesis_with_progress(
        root_ns,
        fail,
        summary,
        nemesis_faults,
        max_trials,
        deadline,
        Instant::now(),
        &mut |_| {},
        eval_batch,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal nemesis-materialization minimization helper"
)]
fn try_materialize_and_minimize_nemesis_with_progress(
    root_ns: u64,
    fail: &BranchOutcome,
    mut summary: MinimizeSummary,
    nemesis_faults: &[(u64, BranchFault)],
    max_trials: usize,
    deadline: Option<Instant>,
    started: Instant,
    on_progress: &mut impl FnMut(MinimizeProgress),
    eval_batch: &mut impl FnMut(&[Vec<LineageStep>]) -> BatchEval,
) -> MinimizeSummary {
    let Some((materialized, injected)) =
        materialize_nemesis_lineage(&summary.outcome.lineage, nemesis_faults)
    else {
        return summary;
    };
    if summary.trials >= max_trials || deadline_expired(deadline) {
        summary.incomplete = true;
        return summary;
    }
    let batch = eval_batch(std::slice::from_ref(&materialized));
    if let Some(err) = batch.transport_error {
        summary.error_trials += 1;
        summary.incomplete = true;
        summary.error = Some(err);
        return summary;
    }
    let Some(mat_out) = batch.outcomes.into_iter().next().flatten() else {
        return summary;
    };
    summary.trials += 1;
    if mat_out.budget_cutoff || mat_out.error.is_some() {
        summary.incomplete = true;
        if !deadline_expired(deadline) {
            summary.error_trials += 1;
        }
        return summary;
    }
    if !outcome_matches_failure(&mat_out, fail) {
        // Keep the verified pre-materialization reduction untouched.
        return summary;
    }
    // The worker restamps choice keys and times for the explicit faults.
    let mat_mutations = lineage_mutation_count(&mat_out.lineage);
    let remaining = max_trials.saturating_sub(summary.trials);
    let second = minimize_lineage_with_progress(
        root_ns,
        &mat_out,
        remaining,
        deadline,
        started,
        summary.trials,
        on_progress,
        eval_batch,
    );
    MinimizeSummary {
        outcome: second.outcome,
        materialized_mutations: Some(mat_mutations),
        nemesis_materialized_faults: injected,
        trials: summary.trials + second.trials,
        error_trials: summary.error_trials + second.error_trials,
        incomplete: summary.incomplete || second.incomplete,
        error: second.error.or(summary.error),
    }
}

/// Strips volatile per-run step numbers (`step <N>: `) and dynamic SDK
/// assertion detail suffixes (`always "<id>" failed: <msg>` /
/// `unreachable "<id>" reached: <msg>`) from a formatted failure reason so
/// minimization (`ddmin`) and failure-signature deduplication treat the same
/// violated invariant on the same node as equivalent even when removing
/// irrelevant earlier faults shifts the failing guest step or detail text.
fn canonicalize_failure_reason(reason: &str) -> String {
    let (prefix, body) = if reason.starts_with("node ")
        && let Some(idx) = reason.find(": ")
    {
        (&reason[..idx + 2], &reason[idx + 2..])
    } else {
        ("", reason)
    };
    let normalized_parts: Vec<&str> = body
        .split("; ")
        .map(|part| {
            let without_step = if let Some(rest) = part.strip_prefix("step ")
                && let Some(colon) = rest.find(": ")
                && colon > 0
                && rest[..colon].bytes().all(|b| b.is_ascii_digit())
            {
                &rest[colon + 2..]
            } else {
                part
            };
            if let Some(after_prefix) = without_step.strip_prefix("always \"")
                && let Some(end) = after_prefix.find("\" failed")
            {
                &without_step[.."always \"".len() + end + "\" failed".len()]
            } else if let Some(after_prefix) = without_step.strip_prefix("unreachable \"")
                && let Some(end) = after_prefix.find("\" reached")
            {
                &without_step[.."unreachable \"".len() + end + "\" reached".len()]
            } else if let Some(after_prefix) = without_step.strip_prefix("ltl \"")
                && let Some(end) = after_prefix.find(" failed")
            {
                &without_step[.."ltl \"".len() + end + " failed".len()]
            } else {
                without_step
            }
        })
        .collect();
    format!("{prefix}{}", normalized_parts.join("; "))
}

fn canonicalize_failure_reasons(reasons: &[String]) -> Vec<String> {
    reasons
        .iter()
        .map(|r| canonicalize_failure_reason(r))
        .collect()
}

/// Single authority for failure equivalence during minimization and
/// divergence diffing.
///
/// Compares canonicalized failure reasons (stripping volatile guest `step N:`
/// offsets and dynamic SDK assertion detail suffixes) so removing an irrelevant
/// earlier fault that shifts the failing step number still counts as
/// reproducing the same failure.
///
/// When `target.budget_cutoff` is set, the original trial observed real guest
/// failures (e.g. failed assertions) before the global search `time_budget`
/// interrupted it; an unconstrained rerun matches if it reproduces all of those
/// independent guest failures (ignoring any synthetic host wall-timeout reason
/// and regardless of whether the rerun completes or times out later).
fn outcome_matches_failure(candidate: &BranchOutcome, target: &BranchOutcome) -> bool {
    if candidate.budget_cutoff
        || candidate
            .interventions
            .iter()
            .map(|g| g.identity())
            .ne(target.interventions.iter().map(|g| g.identity()))
        || audit::path(&candidate.lineage)
            .iter()
            .map(audit::Audit::identity)
            .ne(audit::path(&target.lineage)
                .iter()
                .map(audit::Audit::identity))
        || alternatives::identity(&candidate.lineage).ne(alternatives::identity(&target.lineage))
        || !candidate.failed()
        || target.failure_reasons.is_empty()
        || candidate.failure_reasons.is_empty()
    {
        return false;
    }
    if target.budget_cutoff {
        return reasons_match_budget_cutoff(&candidate.failure_reasons, &target.failure_reasons);
    }
    candidate.stop == target.stop
        && canonicalize_failure_reasons(&candidate.failure_reasons)
            == canonicalize_failure_reasons(&target.failure_reasons)
}

// A cutoff is evidence of an observed failure, but not a portable stop.
// Complete the same prefix before asking the reducer or recorder to use it.
fn completes_cutoff(
    candidate: &BranchOutcome,
    prefix: &BranchOutcome,
    confirmed: Option<crate::recovery::Prefix>,
) -> bool {
    let mut reasons = prefix.failure_reasons.clone();
    if confirmed.is_some() {
        // The worker has verified all recovery events through the cutoff.
        // A rejected write may have shifted the conflicting group's start.
        for reason in &mut reasons {
            if let Some(key) = crate::recovery::conflict_key(reason)
                && let Some(full) = candidate
                    .failure_reasons
                    .iter()
                    .find(|r| crate::recovery::conflict_key(r) == Some(key))
            {
                reason.clone_from(full);
            }
        }
    }
    candidate.failed()
        && !candidate.budget_cutoff
        && candidate.stop != ClusterStop::TimedOut
        && reasons_match_budget_cutoff(&candidate.failure_reasons, &reasons)
        && alternatives::path(&candidate.lineage).starts_with(alternatives::path(&prefix.lineage))
        && audit::path(&candidate.lineage).starts_with(audit::path(&prefix.lineage))
        && candidate.interventions.len() >= prefix.interventions.len()
        && candidate
            .interventions
            .iter()
            .zip(&prefix.interventions)
            .all(|(full, seen)| full.extends(seen))
}

fn reasons_match_budget_cutoff(candidate_reasons: &[String], target_reasons: &[String]) -> bool {
    // The judge joins the assertions from one node in emission order.
    // A completed run can append assertions, including repeated failures.
    let mut remaining: Vec<_> = candidate_reasons
        .iter()
        .filter(|r| r.as_str() != crate::cluster::CLUSTER_WALL_TIMEOUT_REASON)
        .map(|r| canonicalize_failure_reason(r))
        .collect();
    !target_reasons.is_empty()
        && target_reasons.iter().all(|reason| {
            let prefix = canonicalize_failure_reason(reason);
            let assertions = reason.starts_with("node ") && reason.contains(": step ");
            let Some(i) = remaining.iter().position(|full| {
                full == &prefix
                    || (assertions
                        && full
                            .strip_prefix(&prefix)
                            .is_some_and(|s| s.starts_with("; ")))
            }) else {
                return false;
            };
            remaining.swap_remove(i);
            true
        })
}

// A structured root and its named audits share one reducer and trial budget.
// The program order stays fixed even when a program shrinks to zero operations.
fn programs_mut(lineage: &mut [LineageStep]) -> impl Iterator<Item = &mut Vec<Operation>> {
    lineage.first_mut().into_iter().flat_map(|root| {
        root.operations.iter_mut().chain(
            root.audits
                .iter_mut()
                .flat_map(|call| &mut call.variants)
                .map(|v| &mut v.operations),
        )
    })
}

fn lineage_mutation_count(lineage: &[LineageStep]) -> usize {
    lineage
        .iter()
        .map(|s| {
            s.faults.len()
                + s.operations.as_ref().map_or(0, Vec::len)
                + s.audits
                    .iter()
                    .flat_map(|a| &a.variants)
                    .map(|v| v.operations.len())
                    .sum::<usize>()
                + s.delayed_faults.len()
                + s.force_buggify.len()
                + usize::from(s.nemesis)
                + usize::from(s.buggify)
        })
        .sum()
}

/// Pure delta-debugging minimizer over a failing lineage. Strips redundant
/// `LineageStep`s (including collapsing to the empty unbranched warm root when
/// the failure reproduces without any branch step, #1581), immediate `faults`,
/// `delayed_faults`, `force_buggify` overrides, unnecessary `nemesis`/`buggify`
/// flags, and redundant pre-step baseline waits in a fixpoint loop until no
/// reduction succeeds (#1595). Preserves verified reductions from completed
/// candidates even if another worker fails in the same batch (#1582, #1593).
#[cfg(test)]
fn minimize_lineage_with(
    root_ns: u64,
    fail: &BranchOutcome,
    max_trials: usize,
    deadline: Option<Instant>,
    eval_batch: &mut impl FnMut(&[Vec<LineageStep>]) -> BatchEval,
) -> MinimizeSummary {
    minimize_lineage_with_progress(
        root_ns,
        fail,
        max_trials,
        deadline,
        Instant::now(),
        0,
        &mut |_| {},
        eval_batch,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal delta-debugging loop helper with progress callback"
)]
fn minimize_lineage_with_progress(
    root_ns: u64,
    fail: &BranchOutcome,
    max_trials: usize,
    deadline: Option<Instant>,
    started: Instant,
    trial_offset: usize,
    on_progress: &mut impl FnMut(MinimizeProgress),
    eval_batch: &mut impl FnMut(&[Vec<LineageStep>]) -> BatchEval,
) -> MinimizeSummary {
    let mut best_outcome = fail.clone();
    let mut best = fail.lineage.clone();
    if best.is_empty() {
        return MinimizeSummary {
            outcome: best_outcome,
            materialized_mutations: None,
            nemesis_materialized_faults: 0,
            trials: 0,
            error_trials: 0,
            incomplete: false,
            error: None,
        };
    }
    if max_trials == 0 || deadline_expired(deadline) {
        return MinimizeSummary {
            outcome: best_outcome,
            materialized_mutations: None,
            nemesis_materialized_faults: 0,
            trials: 0,
            error_trials: 0,
            incomplete: true,
            error: None,
        };
    }
    let mut trials = 0usize;
    let mut error_trials = 0usize;
    let mut budget_exhausted = false;
    let mut transport_error: Option<String> = None;
    let mut tested: HashSet<Vec<LineageStep>> = HashSet::new();
    tested.insert(best.clone());

    let mut eval_winners = |cands: Vec<Vec<LineageStep>>,
                            cur_best: &[LineageStep],
                            trials: &mut usize,
                            error_trials: &mut usize,
                            budget_exhausted: &mut bool,
                            transport_error: &mut Option<String>,
                            tested: &mut HashSet<Vec<LineageStep>>|
     -> Vec<(usize, Vec<LineageStep>, BranchOutcome)> {
        if transport_error.is_some() || cands.is_empty() {
            return Vec::new();
        }
        if deadline_expired(deadline) {
            *budget_exhausted = true;
            return Vec::new();
        }
        let budget = max_trials.saturating_sub(*trials);
        if budget == 0 {
            *budget_exhausted = true;
            return Vec::new();
        }
        let mut to_run = cands;
        if to_run.len() > budget {
            *budget_exhausted = true;
            to_run.truncate(budget);
        }
        let batch = eval_batch(&to_run);
        let expired_after_batch = deadline_expired(deadline);
        let mut completed = 0usize;
        let mut winners = Vec::new();
        for (orig_idx, (cand, maybe_out)) in to_run.into_iter().zip(batch.outcomes).enumerate() {
            let Some(mut out) = maybe_out else {
                continue;
            };
            completed += 1;
            if out.budget_cutoff {
                *budget_exhausted = true;
                continue;
            }
            if out.error.is_some() {
                if expired_after_batch {
                    *budget_exhausted = true;
                } else {
                    *error_trials += 1;
                }
                continue;
            }
            // Only memoize candidates that completed cleanly with a
            // deterministic pass/fail verdict so transient per-trial errors
            // (e.g. wall timeouts) remain retryable in later rounds.
            tested.insert(cand.clone());
            if !outcome_matches_failure(&out, fail) {
                continue;
            }
            let effective = if !out.lineage.is_empty()
                && (out.lineage.len() < cand.len()
                    || !alternatives::path(&cand).is_empty()
                    || !audit::path(&cand).is_empty())
            {
                out.lineage.clone()
            } else {
                cand
            };
            out.lineage = effective.clone();
            out.depth = effective.len().saturating_sub(1);
            winners.push((orig_idx, effective, out));
        }
        *trials += completed;
        if let Some(err) = batch.transport_error {
            *error_trials += 1;
            *transport_error = Some(err);
        }
        if expired_after_batch {
            *budget_exhausted = true;
        }
        let best_after = winners
            .iter()
            .map(|(_, cand, _)| cand.as_slice())
            .min_by_key(|cand| (cand.len(), lineage_mutation_count(cand)))
            .unwrap_or(cur_best);
        on_progress(MinimizeProgress {
            trials: trial_offset + *trials,
            best_steps: best_after.len(),
            best_mutations: lineage_mutation_count(best_after),
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
        winners
    };

    let dedup_cands = |cands: Vec<Vec<LineageStep>>,
                       best: &[LineageStep],
                       tested: &HashSet<Vec<LineageStep>>|
     -> Vec<Vec<LineageStep>> {
        let mut all_unique: Vec<Vec<LineageStep>> = Vec::new();
        for mut c in cands {
            if !audit::path(best).is_empty() {
                let Some(first) = c.first_mut() else { continue };
                if first.audits.is_empty() {
                    first.audits.clone_from(&best[0].audits);
                }
            }
            if !alternatives::path(best).is_empty() {
                let Some(first) = c.first_mut() else { continue };
                first.alternatives.clone_from(&best[0].alternatives);
            }
            if c.as_slice() == best || tested.contains(&c) || all_unique.contains(&c) {
                continue;
            }
            all_unique.push(c);
        }
        all_unique
    };

    let accept_best = |winners: Vec<(usize, Vec<LineageStep>, BranchOutcome)>,
                       best: &mut Vec<LineageStep>,
                       best_outcome: &mut BranchOutcome,
                       transport_error: &Option<String>|
     -> bool {
        let picked = winners.into_iter().min_by_key(|(_, cand, _)| {
            (
                cand.len(),
                lineage_mutation_count(cand),
                cand.first().map_or(root_ns, |s| s.from_ns),
            )
        });
        if let Some((_, cand, out)) = picked {
            *best = cand;
            *best_outcome = out;
            return transport_error.is_none();
        }
        false
    };

    macro_rules! run_candidates {
        ($cands:expr) => {{
            if transport_error.is_some() {
                false
            } else {
                let unique = dedup_cands($cands, &best, &tested);
                let winners = eval_winners(
                    unique,
                    &best,
                    &mut trials,
                    &mut error_trials,
                    &mut budget_exhausted,
                    &mut transport_error,
                    &mut tested,
                );
                accept_best(winners, &mut best, &mut best_outcome, &transport_error)
            }
        }};
    }

    // Fixpoint outer loop so simplifying a surviving step revisits step
    // deletion and earlier passes until convergence or budget cap (#1595).
    loop {
        let round_start = best.clone();

        // Pass 1 (merged coarse wave): combine unbranched warm-root check
        // (#1581), step deletions, coarse vector clears, nemesis/buggify flag
        // disables (#1563), and baseline-wait tightening into one parallel
        // batch per iteration so multi-worker pools stay saturated instead of
        // running 4 sequential micro-batches. `tested` prevents re-evaluating
        // any lineage already tried in an earlier wave.
        while !best.is_empty() && transport_error.is_none() {
            let mut cands = Vec::new();
            // An unbranched root would leave the driver parked indefinitely.
            let input = &best[0].operations;
            if input.is_none() {
                cands.push(Vec::new());
            }
            if best.len() > 1 {
                if let Some(last) = best.last() {
                    if input.is_none() {
                        cands.push(vec![last.clone()]);
                    }
                    if last.from_ns > root_ns || input.is_some() {
                        let mut at_root = last.clone();
                        at_root.from_ns = root_ns;
                        at_root.operations.clone_from(input);
                        cands.push(vec![at_root]);
                    }
                }
                for i in usize::from(input.is_some())..best.len() {
                    let mut reduced = best.clone();
                    reduced.remove(i);
                    cands.push(reduced);
                }
            }
            for i in 0..best.len() {
                let s = &best[i];
                if !s.faults.is_empty() && !s.delayed_faults.is_empty() {
                    let mut c = best.clone();
                    c[i].faults.clear();
                    c[i].delayed_faults.clear();
                    c[i].force_buggify.clear();
                    cands.push(c);
                }
                if !s.faults.is_empty() {
                    let mut c = best.clone();
                    c[i].faults.clear();
                    cands.push(c);
                }
                if !s.delayed_faults.is_empty() {
                    let mut c = best.clone();
                    c[i].delayed_faults.clear();
                    cands.push(c);
                }
                if !s.force_buggify.is_empty() {
                    let mut c = best.clone();
                    c[i].force_buggify.clear();
                    cands.push(c);
                }
                if s.nemesis {
                    let mut c = best.clone();
                    c[i].nemesis = false;
                    cands.push(c);
                }
                if s.buggify {
                    let mut c = best.clone();
                    c[i].buggify = false;
                    c[i].force_buggify.clear();
                    cands.push(c);
                }
            }
            if let Some(first) = best.first()
                && first.from_ns > root_ns
            {
                let mut c = best.clone();
                c[0].from_ns = root_ns;
                cands.push(c);
            }
            let unique = dedup_cands(cands, &best, &tested);
            let winners = eval_winners(
                unique,
                &best,
                &mut trials,
                &mut error_trials,
                &mut budget_exhausted,
                &mut transport_error,
                &mut tested,
            );
            if winners.is_empty() {
                break;
            }
            let min_len = winners.iter().map(|(_, c, _)| c.len()).min().unwrap_or(0);
            let mut union_accepted = false;
            if min_len == best.len() && winners.len() > 1 && transport_error.is_none() {
                let mut union = best.clone();
                for (_, cand, _) in &winners {
                    if cand.len() != best.len() {
                        continue;
                    }
                    for i in 0..best.len() {
                        if cand[i].faults.is_empty() {
                            union[i].faults.clear();
                        }
                        if cand[i].delayed_faults.is_empty() {
                            union[i].delayed_faults.clear();
                        }
                        if cand[i].force_buggify.is_empty() {
                            union[i].force_buggify.clear();
                        }
                        if !cand[i].nemesis {
                            union[i].nemesis = false;
                        }
                        if !cand[i].buggify {
                            union[i].buggify = false;
                            union[i].force_buggify.clear();
                        }
                    }
                    if cand[0].from_ns == root_ns {
                        union[0].from_ns = root_ns;
                    }
                }
                let best_single_key = winners
                    .iter()
                    .map(|(_, c, _)| {
                        (
                            c.len(),
                            lineage_mutation_count(c),
                            c.first().map_or(root_ns, |s| s.from_ns),
                        )
                    })
                    .min();
                let union_key = (
                    union.len(),
                    lineage_mutation_count(&union),
                    union.first().map_or(root_ns, |s| s.from_ns),
                );
                if best_single_key.is_some_and(|k| union_key < k) {
                    union_accepted = run_candidates!(vec![union]);
                }
            }
            if !union_accepted
                && !accept_best(winners, &mut best, &mut best_outcome, &transport_error)
            {
                break;
            }
        }

        // Remove contiguous ranges of whole operations, down to singletons.
        // Revisit shared history after reducing each child in the fixpoint loop.
        for index in 0..programs_mut(&mut best).count() {
            let mut width = programs_mut(&mut best).nth(index).expect("program").len();
            while width > 0 && transport_error.is_none() {
                let len = programs_mut(&mut best).nth(index).expect("program").len();
                if len == 0 {
                    break;
                }
                if trials >= max_trials || deadline_expired(deadline) {
                    budget_exhausted = true;
                    break;
                }
                let candidates = (0..len)
                    .step_by(width)
                    .map(|start| {
                        let mut c = best.clone();
                        programs_mut(&mut c)
                            .nth(index)
                            .expect("program")
                            .drain(start..(start + width).min(len));
                        c
                    })
                    .collect();
                if !run_candidates!(candidates) {
                    width /= 2;
                }
            }
        }

        // Pass 2a-ddmin: Zeller binary chunk delta-debugging for long
        // `delayed_faults` vectors (e.g. materialized nemesis traces with
        // 10..50 faults). Runs chunks first, then complements; when multiple
        // complements pass in one parallel batch, combines their removals in a
        // single union trial so shrinking N faults to a coupled k-fault trigger
        // takes O(k log N) trials.
        for i in 0..best.len() {
            let mut gran = 2usize;
            while transport_error.is_none()
                && i < best.len()
                && best[i].delayed_faults.len() >= 4
                && gran <= best[i].delayed_faults.len()
            {
                let len = best[i].delayed_faults.len();
                let ranges: Vec<(usize, usize)> = (0..gran)
                    .map(|k| (k * len / gran, (k + 1) * len / gran))
                    .filter(|(lo, hi)| hi > lo && hi - lo < len)
                    .collect();
                if ranges.is_empty() {
                    break;
                }
                // 1. Try keeping each chunk alone (fast halving).
                let chunk_cands: Vec<Vec<LineageStep>> = ranges
                    .iter()
                    .map(|&(lo, hi)| {
                        let mut c = best.clone();
                        c[i].delayed_faults = best[i].delayed_faults[lo..hi].to_vec();
                        c
                    })
                    .collect();
                if run_candidates!(chunk_cands) {
                    gran = 2;
                    continue;
                }
                if budget_exhausted || transport_error.is_some() {
                    break;
                }
                // 2. For gran > 2, try deleting each chunk (complements handle
                // coupled multi-fault triggers like Crash + Restart), skipping
                // any complement already evaluated in an earlier wave.
                if gran > 2 {
                    let mut comp_ranges: Vec<(usize, usize)> = Vec::new();
                    let mut comp_cands: Vec<Vec<LineageStep>> = Vec::new();
                    for &(lo, hi) in &ranges {
                        let mut c = best.clone();
                        c[i].delayed_faults.drain(lo..hi);
                        if c.as_slice() == best.as_slice()
                            || tested.contains(&c)
                            || comp_cands.contains(&c)
                        {
                            continue;
                        }
                        comp_ranges.push((lo, hi));
                        comp_cands.push(c);
                    }
                    let winners = eval_winners(
                        comp_cands,
                        &best,
                        &mut trials,
                        &mut error_trials,
                        &mut budget_exhausted,
                        &mut transport_error,
                        &mut tested,
                    );
                    if !winners.is_empty() {
                        let removable: Vec<(usize, usize)> =
                            winners.iter().map(|(idx, _, _)| comp_ranges[*idx]).collect();
                        let single_pick = winners
                            .into_iter()
                            .min_by_key(|(_, cand, _)| cand[i].delayed_faults.len());
                        let mut union_accepted = false;
                        if removable.len() > 1 && transport_error.is_none() {
                            let mut union_cand = best.clone();
                            union_cand[i].delayed_faults = best[i]
                                .delayed_faults
                                .iter()
                                .enumerate()
                                .filter(|(idx, _)| {
                                    !removable.iter().any(|&(lo, hi)| *idx >= lo && *idx < hi)
                                })
                                .map(|(_, item)| item.clone())
                                .collect();
                            union_accepted = run_candidates!(vec![union_cand]);
                        }
                        if !union_accepted && let Some((_, cand, out)) = single_pick {
                            best = cand;
                            best_outcome = out;
                        }
                        gran = gran.saturating_sub(removable.len()).max(2);
                        continue;
                    }
                }
                if gran >= len {
                    break;
                }
                gran = gran.saturating_mul(2).min(len);
            }
        }

        // Pass 2b: fine element-wise removal for any remaining vector with > 1 item.
        while !best.is_empty() && transport_error.is_none() {
            let mut cands = Vec::new();
            for i in 0..best.len() {
                if best[i].faults.len() > 1 {
                    for j in 0..best[i].faults.len() {
                        let mut c = best.clone();
                        c[i].faults.remove(j);
                        cands.push(c);
                    }
                }
                if best[i].delayed_faults.len() > 1 {
                    for j in 0..best[i].delayed_faults.len() {
                        let mut c = best.clone();
                        c[i].delayed_faults.remove(j);
                        cands.push(c);
                    }
                }
                if best[i].force_buggify.len() > 1 {
                    for j in 0..best[i].force_buggify.len() {
                        let mut c = best.clone();
                        c[i].force_buggify.remove(j);
                        cands.push(c);
                    }
                }
            }
            if !run_candidates!(cands) {
                break;
            }
        }

        if best == round_start || best.is_empty() || transport_error.is_some() || trials >= max_trials
        {
            break;
        }
    }

    best_outcome.lineage = best.clone();
    best_outcome.depth = best.len().saturating_sub(1);
    MinimizeSummary {
        outcome: best_outcome,
        materialized_mutations: None,
        nemesis_materialized_faults: 0,
        trials,
        error_trials,
        incomplete: error_trials > 0 || budget_exhausted || transport_error.is_some(),
        error: transport_error,
    }
}

/// Ordered candidate `(passing_lineage, shared_fork_at_ns)` pairs for
/// passing-vs-failing divergence diffing: exact parent prefix first (including
/// the empty unbranched warm-root parent for single-step failures), then
/// fault-stripped counterfactual, then closest passing branch from the search.
fn select_passing_sibling_candidates(
    failing: &[LineageStep],
    outcomes: &[BranchOutcome],
    root_ns: u64,
) -> Vec<(Vec<LineageStep>, u64)> {
    let mut out: Vec<(Vec<LineageStep>, u64)> = Vec::new();
    let Some(last) = failing.last() else {
        return out;
    };
    let last_from = last.from_ns;

    // 1. Exact parent lineage (continuing past the fork without the failing step;
    //    for single-step failures this is the empty unbranched warm-root lineage, #1568).
    if last.operations.is_none() && last.alternatives.is_empty() {
        out.push((failing[..failing.len() - 1].to_vec(), last_from));
    }

    // 2. Same seed/prefix with explicit faults & forced BUGGIFY stripped.
    if !last.faults.is_empty() || !last.delayed_faults.is_empty() || !last.force_buggify.is_empty()
    {
        let mut stripped = failing.to_vec();
        let tail = stripped.last_mut().expect("non-empty");
        tail.faults.clear();
        tail.delayed_faults.clear();
        tail.force_buggify.clear();
        out.push((stripped, last_from));
    }

    // 3. Same seed/prefix with all stochastic fault mechanisms disabled on tail.
    if last.nemesis || last.buggify {
        let mut quiet = failing.to_vec();
        let tail = quiet.last_mut().expect("non-empty");
        tail.faults.clear();
        tail.delayed_faults.clear();
        tail.force_buggify.clear();
        tail.nemesis = false;
        tail.buggify = false;
        if !out.iter().any(|(l, _)| l == &quiet) {
            out.push((quiet, last_from));
        }
    }

    // 4. Closest passing branch recorded during exploration (longest shared prefix).
    //    Use the EARLIER unshared step timestamp so divergence between an
    //    earlier passing step and a later failing step is never missed (#1554).
    let mut best_passing: Option<(usize, Vec<LineageStep>, u64)> = None;
    for o in outcomes {
        if !o.passed || o.lineage.is_empty() {
            continue;
        }
        let shared = failing
            .iter()
            .zip(o.lineage.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let fork_at = if shared > 0 {
            match (
                failing.get(shared).map(|s| s.from_ns),
                o.lineage.get(shared).map(|s| s.from_ns),
            ) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => root_ns,
            }
        } else {
            root_ns
        };
        let replace = match &best_passing {
            None => true,
            Some((best_shared, _, _)) => shared > *best_shared,
        };
        if replace {
            best_passing = Some((shared, o.lineage.clone(), fork_at));
        }
    }
    if let Some((_, lin, fork_at)) = best_passing
        && !out.iter().any(|(l, _)| l == &lin)
    {
        out.push((lin, fork_at));
    }
    out
}

fn node_label(node_names: &[String], idx: usize) -> String {
    node_names
        .get(idx)
        .cloned()
        .unwrap_or_else(|| format!("node{idx}"))
}

/// Compares post-fork probe crossings, sanitizer edges, network events, and
/// console log lines between a passing sibling and a failing run.
fn compute_divergence_diff(
    fork_at_ns: u64,
    node_names: &[String],
    passing_lineage: Vec<LineageStep>,
    passing: &RunTrace,
    failing: &RunTrace,
) -> DivergenceDiff {
    let boundary_reached = passing.reached_fork_boundary && failing.reached_fork_boundary;
    let effective_fork_at_ns = if boundary_reached {
        passing.actual_fork_ns.min(failing.actual_fork_ns)
    } else {
        fork_at_ns
    };

    let mut truncated_streams = Vec::new();
    if passing.probes_truncated || failing.probes_truncated {
        truncated_streams.push("probe".to_string());
    }
    if passing.edges_truncated || failing.edges_truncated {
        truncated_streams.push("edge".to_string());
    }
    if passing.net_truncated || failing.net_truncated {
        truncated_streams.push("network".to_string());
    }
    if passing.log_truncated || failing.log_truncated {
        truncated_streams.push("log".to_string());
    }
    if passing.console_lines.iter().any(|l| l.truncated)
        || failing.console_lines.iter().any(|l| l.truncated)
    {
        truncated_streams.push("log_line".to_string());
    }
    let trace_truncated = !truncated_streams.is_empty();

    if !boundary_reached {
        return DivergenceDiff {
            fork_at_ns: effective_fork_at_ns,
            passing_lineage,
            boundary_reached: false,
            trace_truncated,
            truncated_streams,
            earliest_kind: None,
            earliest_ns: None,
            first_probe: None,
            failing_only_probes: Vec::new(),
            passing_only_probes: Vec::new(),
            divergent_edges: 0,
            first_net_event: None,
            first_log: None,
        };
    }

    // 1. Earliest divergent probe crossing in virtual-time order, compared per
    //    node (preserving emission order on tied timestamps, #1575/#1577).
    let first_probe = {
        let mut pass_by_node: BTreeMap<u16, Vec<&(u64, u16, String, u8)>> = BTreeMap::new();
        let mut fail_by_node: BTreeMap<u16, Vec<&(u64, u16, String, u8)>> = BTreeMap::new();
        let mut nodes: BTreeSet<u16> = BTreeSet::new();
        for ev in &passing.probes {
            nodes.insert(ev.1);
            pass_by_node.entry(ev.1).or_default().push(ev);
        }
        for ev in &failing.probes {
            nodes.insert(ev.1);
            fail_by_node.entry(ev.1).or_default().push(ev);
        }
        for list in pass_by_node.values_mut().chain(fail_by_node.values_mut()) {
            list.sort_by_key(|ev| ev.0);
        }
        let fmt = |(t, n, label, b): &(u64, u16, String, u8), precision: usize| {
            format!(
                "{}:{label} (bucket {b}) @ {:.prec$}ms",
                node_label(node_names, *n as usize),
                *t as f64 / 1e6,
                prec = precision
            )
        };
        let mut best: Option<(u64, u16, ProbeDivergence)> = None;
        for node in nodes {
            let p_list = pass_by_node.get(&node).map(Vec::as_slice).unwrap_or(&[]);
            let f_list = fail_by_node.get(&node).map(Vec::as_slice).unwrap_or(&[]);
            let max_len = p_list.len().max(f_list.len());
            for i in 0..max_len {
                let p = p_list.get(i).copied();
                let f = f_list.get(i).copied();
                if p == f {
                    continue;
                }
                let cand = match (p, f) {
                    (Some(pe), Some(fe)) => {
                        let (ps, mut fs) = format_pair_distinct(
                            pe.0,
                            fe.0,
                            |prec| fmt(pe, prec),
                            |prec| fmt(fe, prec),
                        );
                        if pe.0 != fe.0 && fmt(pe, 1) == fmt(fe, 1) {
                            fs.push_str(&format_ns_delta(pe.0, fe.0));
                        }
                        ProbeDivergence {
                            at_ns: pe.0.min(fe.0),
                            node: node_label(node_names, node as usize),
                            passing: Some(ps),
                            failing: Some(fs),
                        }
                    }
                    (Some(pe), None) => ProbeDivergence {
                        at_ns: pe.0,
                        node: node_label(node_names, node as usize),
                        passing: Some(fmt(pe, 1)),
                        failing: None,
                    },
                    (None, Some(fe)) => ProbeDivergence {
                        at_ns: fe.0,
                        node: node_label(node_names, node as usize),
                        passing: None,
                        failing: Some(fmt(fe, 1)),
                    },
                    (None, None) => unreachable!(),
                };
                if best
                    .as_ref()
                    .is_none_or(|(best_ns, best_node, _)| (cand.at_ns, node) < (*best_ns, *best_node))
                {
                    best = Some((cand.at_ns, node, cand));
                }
                break;
            }
        }
        best.map(|(_, _, d)| d)
    };

    let pass_probe_set: BTreeSet<String> = passing
        .probes
        .iter()
        .map(|(_, n, label, _)| format!("{}:{label}", node_label(node_names, *n as usize)))
        .collect();
    let fail_probe_set: BTreeSet<String> = failing
        .probes
        .iter()
        .map(|(_, n, label, _)| format!("{}:{label}", node_label(node_names, *n as usize)))
        .collect();
    let failing_only_probes: Vec<String> = fail_probe_set
        .difference(&pass_probe_set)
        .cloned()
        .collect();
    let passing_only_probes: Vec<String> = pass_probe_set
        .difference(&fail_probe_set)
        .cloned()
        .collect();

    // 2. Post-fork sanitizer edge symmetric difference count (#1557, #1573).
    let pass_edges: BTreeSet<(u16, u64, u32)> = passing.edges.iter().copied().collect();
    let fail_edges: BTreeSet<(u16, u64, u32)> = failing.edges.iter().copied().collect();
    let divergent_edges = pass_edges.symmetric_difference(&fail_edges).count();

    // 3. Earliest divergent network/fault event in virtual-time order (exact
    //    field fingerprint, stably sorted by `ns` to preserve phase order on
    //    ties, #1567/#1577).
    let first_net_event = {
        let mut pass_net: Vec<&TracedNetEvent> = passing.net_events.iter().collect();
        let mut fail_net: Vec<&TracedNetEvent> = failing.net_events.iter().collect();
        pass_net.sort_by_key(|ev| ev.ns);
        fail_net.sort_by_key(|ev| ev.ns);
        let max_len = pass_net.len().max(fail_net.len());
        let mut found = None;
        for i in 0..max_len {
            let p = pass_net.get(i).copied();
            let f = fail_net.get(i).copied();
            if p == f {
                continue;
            }
            let fmt = |ev: &TracedNetEvent, precision: usize| match ev.frame_hash {
                Some(h) => format!(
                    "{} [hash={h:016x}] @ {:.prec$}ms",
                    ev.summary,
                    ev.ns as f64 / 1e6,
                    prec = precision
                ),
                None => format!(
                    "{} @ {:.prec$}ms",
                    ev.summary,
                    ev.ns as f64 / 1e6,
                    prec = precision
                ),
            };
            found = Some(match (p, f) {
                (Some(pe), Some(fe)) => {
                    let (mut ps, mut fs) = format_pair_distinct(
                        pe.ns,
                        fe.ns,
                        |prec| fmt(pe, prec),
                        |prec| fmt(fe, prec),
                    );
                    if pe.ns != fe.ns && fmt(pe, 1) == fmt(fe, 1) {
                        fs.push_str(&format_ns_delta(pe.ns, fe.ns));
                    }
                    if ps == fs {
                        ps.push_str(&format!(" [fp={:016x}]", pe.fingerprint));
                        fs.push_str(&format!(" [fp={:016x}]", fe.fingerprint));
                    }
                    NetDivergence {
                        at_ns: pe.ns.min(fe.ns),
                        passing: Some(ps),
                        failing: Some(fs),
                    }
                }
                (Some(pe), None) => NetDivergence {
                    at_ns: pe.ns,
                    passing: Some(fmt(pe, 1)),
                    failing: None,
                },
                (None, Some(fe)) => NetDivergence {
                    at_ns: fe.ns,
                    passing: None,
                    failing: Some(fmt(fe, 1)),
                },
                (None, None) => unreachable!(),
            });
            break;
        }
        found
    };

    // 4. Earliest divergent console/kmsg line in virtual-time order, compared
    //    per node (full streaming hash past 512B and virtual timestamps,
    //    #1556/#1565/#1577).
    let first_log = {
        let mut pass_by_node: BTreeMap<usize, Vec<&TracedLogLine>> = BTreeMap::new();
        let mut fail_by_node: BTreeMap<usize, Vec<&TracedLogLine>> = BTreeMap::new();
        let mut nodes: BTreeSet<usize> = BTreeSet::new();
        for l in &passing.console_lines {
            nodes.insert(l.node);
            pass_by_node.entry(l.node).or_default().push(l);
        }
        for l in &failing.console_lines {
            nodes.insert(l.node);
            fail_by_node.entry(l.node).or_default().push(l);
        }
        for list in pass_by_node.values_mut().chain(fail_by_node.values_mut()) {
            list.sort_by_key(|l| l.at_ns);
        }
        let fmt_line = |l: &TracedLogLine, show_hash: bool| {
            let mut s = l.line.clone();
            if show_hash || l.truncated {
                s.push_str(&format!(" [truncated hash={:016x}]", l.line_hash));
            }
            s
        };
        let mut best: Option<(u64, usize, LogDivergence)> = None;
        for node in nodes {
            let p_list = pass_by_node.get(&node).map(Vec::as_slice).unwrap_or(&[]);
            let f_list = fail_by_node.get(&node).map(Vec::as_slice).unwrap_or(&[]);
            let max_len = p_list.len().max(f_list.len());
            for i in 0..max_len {
                let p = p_list.get(i).copied();
                let f = f_list.get(i).copied();
                let same = match (p, f) {
                    (Some(pl), Some(fl)) => pl.line_hash == fl.line_hash && pl.line == fl.line,
                    (None, None) => true,
                    _ => false,
                };
                if same {
                    continue;
                }
                let cand = match (p, f) {
                    (Some(pl), Some(fl)) => {
                        let show_hash = pl.line == fl.line && pl.line_hash != fl.line_hash;
                        LogDivergence {
                            at_ns: pl.at_ns.min(fl.at_ns),
                            node: node_label(node_names, node),
                            line_index: i,
                            passing: Some(fmt_line(pl, show_hash)),
                            failing: Some(fmt_line(fl, show_hash)),
                        }
                    }
                    (Some(pl), None) => LogDivergence {
                        at_ns: pl.at_ns,
                        node: node_label(node_names, node),
                        line_index: i,
                        passing: Some(fmt_line(pl, false)),
                        failing: None,
                    },
                    (None, Some(fl)) => LogDivergence {
                        at_ns: fl.at_ns,
                        node: node_label(node_names, node),
                        line_index: i,
                        passing: None,
                        failing: Some(fmt_line(fl, false)),
                    },
                    (None, None) => unreachable!(),
                };
                if best
                    .as_ref()
                    .is_none_or(|(best_ns, best_node, _)| (cand.at_ns, node) < (*best_ns, *best_node))
                {
                    best = Some((cand.at_ns, node, cand));
                }
                break;
            }
        }
        best.map(|(_, _, d)| d)
    };

    // Rank all three timestamped streams together so an earlier console log
    // divergence outranks a later network event or probe crossing (#1556).
    let mut timed: Vec<(u64, u8, &'static str)> = Vec::new();
    if let Some(p) = &first_probe {
        timed.push((p.at_ns, 0, "probe"));
    }
    if let Some(n) = &first_net_event {
        timed.push((n.at_ns, 1, "network"));
    }
    if let Some(l) = &first_log {
        timed.push((l.at_ns, 2, "log"));
    }
    timed.sort_unstable();
    let (earliest_kind, earliest_ns) = if let Some(&(ns, _, kind)) = timed.first() {
        (Some(kind.to_string()), Some(ns))
    } else if divergent_edges > 0 {
        (Some("edge".into()), None)
    } else {
        (None, None)
    };

    DivergenceDiff {
        fork_at_ns: effective_fork_at_ns,
        passing_lineage,
        boundary_reached: true,
        trace_truncated,
        truncated_streams,
        earliest_kind,
        earliest_ns,
        first_probe,
        failing_only_probes,
        passing_only_probes,
        divergent_edges,
        first_net_event,
        first_log,
    }
}

/// Formats a passing/failing event pair at `0.1ms` precision by default,
/// escalating to microsecond (`3`) or nanosecond (`6`) decimal places whenever
/// `pass_ns != fail_ns` would otherwise round to identical strings.
fn format_pair_distinct(
    pass_ns: u64,
    fail_ns: u64,
    fmt_pass: impl Fn(usize) -> String,
    fmt_fail: impl Fn(usize) -> String,
) -> (String, String) {
    for prec in [1usize, 3, 6] {
        let p = fmt_pass(prec);
        let f = fmt_fail(prec);
        if p != f || pass_ns == fail_ns {
            return (p, f);
        }
    }
    (fmt_pass(6), fmt_fail(6))
}

fn format_ns_delta(pass_ns: u64, fail_ns: u64) -> String {
    let diff = fail_ns as i128 - pass_ns as i128;
    let sign = if diff >= 0 { "+" } else { "-" };
    let abs = diff.unsigned_abs();
    if abs >= 1_000 {
        format!(" ({sign}{:.1}us)", abs as f64 / 1_000.0)
    } else {
        format!(" ({sign}{abs}ns)")
    }
}

/// Monotonic counter ensuring concurrent writers in the same process never
/// collide on the same staged reproducer temp path (#1553).
static REPRODUCER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically writes a standalone [`MinimizedReproducer`] JSON artifact via an
/// exclusively created unique temporary file beside the destination followed
/// by `rename` (#1553).
fn write_reproducer_atomic(path: &Path, repro: &MinimizedReproducer) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    let bytes =
        serde_json::to_vec_pretty(repro).context("serializing minimized reproducer JSON")?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("reproducer.json");

    let mut created: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..64 {
        let seq = REPRODUCER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                created = Some((candidate, f));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("creating temporary reproducer {}", candidate.display())
                });
            }
        }
    }
    let (tmp, mut file) = created.ok_or_else(|| {
        anyhow!(
            "failed to allocate unique temporary reproducer beside {}",
            path.display()
        )
    })?;

    let write_res = (|| -> Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("committing reproducer to {}", path.display()));
    }
    Ok(())
}

/// Which nodes contribute sanitizer-coverage (`Point::Edge`) features during
/// exploration. Explicit `probe!`, `probe_max!`, and `BUGGIFY` sites are
/// always collected on every node regardless of this filter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SancovFilter {
    /// Collect SanCov edges from all nodes (default).
    #[default]
    All,
    /// Collect SanCov edges only from `service` nodes (excluding `driver` noise).
    Services,
    /// Disable SanCov edge scoring on all nodes (explicit probes and BUGGIFY only).
    None,
    /// Collect SanCov edges only from the named nodes.
    Nodes(Vec<String>),
}

impl SancovFilter {
    /// Parses a named scope (`"all"`, `"services"`, `"none"`) and optional
    /// explicit node list into a single validated [`SancovFilter`].
    pub fn from_scope_and_nodes(
        scope: Option<&str>,
        nodes: Option<Vec<String>>,
    ) -> Result<Self> {
        let scope_str = scope.unwrap_or("all");
        if let Some(names) = nodes {
            if scope_str != "all" {
                bail!(
                    "cannot combine sancov scope {scope_str:?} with explicit sancov_nodes"
                );
            }
            if names.is_empty() {
                bail!("sancov_nodes must not be empty (use sancov=\"none\" to disable SanCov edges)");
            }
            return Ok(SancovFilter::Nodes(names));
        }
        match scope_str {
            "all" => Ok(SancovFilter::All),
            "services" | "service" => Ok(SancovFilter::Services),
            "none" => Ok(SancovFilter::None),
            other => bail!(
                "unknown sancov filter {other:?} (expected `all`, `services`, or `none`)"
            ),
        }
    }

    /// Resolves this filter into a per-node boolean mask for `nodes`, failing
    /// closed if any explicitly named node does not exist in the cluster.
    pub fn resolve_node_mask(&self, nodes: &[ClusterNodeConfig]) -> Result<Vec<bool>> {
        let meta: Vec<(&str, NodeRole)> = nodes
            .iter()
            .map(|n| (n.name.as_str(), n.role))
            .collect();
        self.resolve_node_mask_meta(&meta)
    }

    fn resolve_node_mask_meta(&self, nodes: &[(&str, NodeRole)]) -> Result<Vec<bool>> {
        match self {
            SancovFilter::All => Ok(vec![true; nodes.len()]),
            SancovFilter::Services => {
                Ok(nodes.iter().map(|(_, role)| *role == NodeRole::Service).collect())
            }
            SancovFilter::None => Ok(vec![false; nodes.len()]),
            SancovFilter::Nodes(names) => {
                if names.is_empty() {
                    bail!(
                        "sancov_nodes must not be empty (use sancov=\"none\" to disable SanCov edges)"
                    );
                }
                let mut mask = vec![false; nodes.len()];
                for name in names {
                    let idx = nodes
                        .iter()
                        .position(|(n, _)| *n == name.as_str())
                        .with_context(|| {
                            let known: Vec<&str> = nodes.iter().map(|(n, _)| *n).collect();
                            format!(
                                "unknown sancov node {name:?} (cluster nodes: {})",
                                known.join(", ")
                            )
                        })?;
                    mask[idx] = true;
                }
                Ok(mask)
            }
        }
    }
}

/// Default maximum branch count when neither `--branches` nor `--time-budget`
/// is specified.
pub const DEFAULT_EXPLORE_BRANCHES: usize = 32;

/// Resolves the effective branch cap shared across CLI and gRPC callers.
///
/// When `branches` is explicitly specified, it is always honored (clamped to
/// `>= 1`). When `branches` is omitted (`None`) and `time_budget` is set, the
/// branch count is uncapped (`usize::MAX`) so time-budgeted campaigns do not
/// silently stop at 32 branches. When neither is specified, defaults to
/// [`DEFAULT_EXPLORE_BRANCHES`] (32).
pub fn effective_explore_branches(
    branches: Option<usize>,
    time_budget: Option<Duration>,
) -> usize {
    match branches {
        Some(n) => n.max(1),
        None if time_budget.is_some() => usize::MAX,
        None => DEFAULT_EXPLORE_BRANCHES,
    }
}

/// Default number of parallel exploration workers scaled by host CPU count and
/// cluster node count so multi-VM Go/Rust services do not oversubscribe the
/// host and trigger synthetic wall-clock timeouts.
pub fn default_explore_jobs(node_count: usize) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    (cpus / node_count.max(1)).max(1)
}

/// High-level options for [`explore_cluster_spec`] (shared by CLI
/// `falsim explore` and gRPC `ClusterService.Explore`).
#[derive(Clone, Debug)]
pub struct ExploreSpecOptions {
    pub mode: ExploreMode,
    pub warm_ms: u64,
    /// Optional guest control signal (`http://falsim/signal/<name>`) that marks
    /// cluster readiness and triggers the warm-root snapshot instead of a fixed
    /// `warm_ms` timestamp.
    pub warm_until_signal: Option<String>,
    /// Optional final quiet/recovery tail (ms) at the end of `max_virtual_ms`
    /// where nemesis faults stop and partitions/clogs/pauses/crashes heal.
    pub quiesce_ms: u64,
    /// Reuse and populate the persistent warm-root snapshot cache in
    /// the entry point database when `warm_ms > 0` or
    /// `warm_until_signal` is set.
    pub warm_cache: bool,
    pub branches: usize,
    /// Stop starting runs after this much wall time.
    pub time_budget: Option<Duration>,
    /// Coverage sample interval in cluster virtual time (guided mode).
    pub sample_ms: u64,
    /// How SanCov (`Point::Edge`) hit counts are bucketed (defaults to 1-bit
    /// presence; explicit `probe!` sites always keep full 8-bit AFL buckets).
    pub edge_buckets: EdgeBuckets,
    /// Which nodes contribute SanCov (`Point::Edge`) features.
    pub sancov_filter: SancovFilter,
    pub seed: u64,
    pub jobs: usize,
    pub epoch: Option<u64>,
    pub cpu: CpuModel,
    pub clock: ClockSource,
    pub mem_mib_override: Option<u64>,
    pub cores_override: Option<u32>,
    pub max_virtual_ms_override: Option<u64>,
    pub nemesis_enabled: bool,
    pub buggify_enabled: bool,
    pub jitter_ns: Option<u64>,
    pub link_overrides: Vec<LinkOverride>,
    pub disk_faults: Option<DiskFaultConfig>,
    pub run_all: bool,
    /// Stop dispatching once this many distinct canonical failure signatures
    /// have been observed (when `Some(n)` with `n > 0`).
    pub max_failure_groups: Option<usize>,
    /// Abort early when >= 80% of initial branches (after at least 10 runs)
    /// fail with the same canonical failure signature.
    pub abort_on_systematic_failure: bool,
    /// Fail the exploration exit status when any campaign-level `Always`
    /// (`must_hit: true`) property was never reached or any `Sometimes` /
    /// `Reachable` property was never true across all explored branches.
    pub strict_properties: bool,
    /// Deterministic `libvoidstar.so` edge-pause probability in parts per
    /// million (`0..=1_000_000`; `0` disables).
    pub edge_pause_ppm: u32,
    /// Uniform vs adaptive rare-edge decay + MOpt-guided per-fork pausing.
    pub edge_pause_mode: EdgePauseMode,
    /// Deterministic guest kernel scheduler and wakeup-order perturbation rate
    /// in parts per million (`0..=1_000_000`; `0` falls back to
    /// `spec.sched_fuzz_ppm`).
    pub sched_fuzz_ppm: u32,
    pub record_failure: bool,
    /// Maximum number of distinct failure groups to record with full keyframes
    /// (`None` defaults to `1` when `record_failure` is true; `Some(0)` records
    /// all groups up to [`MAX_RECORDED_FAILURE_GROUPS`]; `Some(_)` implies
    /// `record_failure`).
    pub record_max_groups: Option<usize>,
    /// Minimize the first failing lineage on the warm worker pool and compute
    /// its passing-sibling divergence diff.
    pub minimize: bool,
    /// Optional cap on candidate replays during inline minimization (defaults
    /// to [`MAX_MINIMIZE_TRIALS`] = 64).
    pub minimize_max_trials: Option<usize>,
    /// Optional wall-clock budget for inline minimization (caps candidate
    /// trials and divergence diffing so `--time-budget` + `--minimize` stays
    /// bounded).
    pub minimize_budget: Option<Duration>,
    /// Optional host path to atomically export the minimized reproducer JSON
    /// (implies `minimize`).
    pub minimize_out: Option<PathBuf>,
    /// Optional host path to atomically export the first failing branch as a
    /// standalone reproducer JSON without requiring inline minimization (so it
    /// can be replayed or minimized later via `falsim replay-repro` /
    /// `falsim minimize`).
    pub repro_out: Option<PathBuf>,
    /// Optional host path to atomically write a self-contained HTML campaign
    /// property scorecard.
    pub report_html: Option<PathBuf>,
    pub wall_timeout: Option<Duration>,
    /// Guest binaries (host paths) whose `falsim_sites` sections list every
    /// probe they have, so the report can name the ones no run reached.
    pub sites_from: Vec<PathBuf>,
    /// Pre-extracted probe names (for example from `--known-probes-file` or
    /// remote Hotbed submission) merged with `sites_from` without requiring
    /// guest ELF binaries on the L0 worker host.
    pub known_probes: Vec<String>,
    /// Optional deterministic multi-node shard coordinates (`index/count`).
    pub shard: Option<ExploreShard>,
    /// Optional host path to atomically write the JSON [`ExploreReport`].
    pub report_out: Option<PathBuf>,
    /// Optional host path to atomically write a compact [`ExploreCoverageDigest`]
    /// for exact cross-shard coverage merging in `falsim merge-reports`.
    pub coverage_out: Option<PathBuf>,
    /// Optional host path to load a persisted exploration corpus JSON file
    /// (`--corpus-in`) to seed the run's frontier from prior runs. Overrides
    /// `ClusterSpecFile::corpus_in`.
    pub corpus_in: Option<PathBuf>,
    /// Optional host path to atomically save the portable exploration corpus
    /// JSON file (`--corpus-out`) for future runs. Overrides
    /// `ClusterSpecFile::corpus_out`.
    pub corpus_out: Option<PathBuf>,
    /// Optional watched probe/syscall names (`"wal_recover"`, `"wal_*"`,
    /// `"syscall:rename"`) that trigger high-priority targeted fault forks at
    /// exact crossing timestamps.
    pub trigger_probes: Vec<String>,
}

/// Hard upper bound on distinct failure signatures recorded to disk when
/// `--record-max-groups` is specified (defaults to 1 with `--record-failure`,
/// or up to this cap with `--record-max-groups 0`).
const MAX_RECORDED_FAILURE_GROUPS: usize = 16;

/// Canonical failure signature used to deduplicate failing exploration branches.
/// Strips volatile guest step numbers and dynamic SDK assertion detail suffixes
/// so runs violating the same invariant group together.
pub fn failure_signature(outcome: &BranchOutcome) -> String {
    let mut stop = format!("{:?}", outcome.stop);
    for choice in alternatives::path(&outcome.lineage) {
        stop.push_str(&format!(
            " [node {} {} #{} {}]",
            choice.node,
            choice.menu_hash,
            choice.index,
            choice.value.as_json()
        ));
    }
    for call in audit::path(&outcome.lineage) {
        let digest = blake3::hash(call.identity().as_bytes());
        stop.push_str(&format!(" [audit {} {digest}]", call.observation));
    }
    for intervention in &outcome.interventions {
        stop.push_str(&format!(" [intervention {}]", intervention.identity()));
    }
    if outcome.failure_reasons.is_empty() {
        stop
    } else {
        let norm = canonicalize_failure_reasons(&outcome.failure_reasons);
        format!("{stop}: {}", norm.join("; "))
    }
}

/// Summary of one distinct failure signature observed during exploration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureGroup {
    pub signature: String,
    pub count: usize,
    pub first_seed: u64,
    pub first_schedule: u64,
    pub first_depth: usize,
    pub first_cluster_ns: u64,
    pub failure_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_run_id: Option<String>,
    #[serde(default)]
    pub verification: FailureVerification,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_verifications: Vec<ShardVerification>,
}

/// Deduplicates failing outcomes by [`failure_signature`] in first-seen order,
/// returning each group alongside its first representative [`BranchOutcome`].
fn group_failures(outcomes: &[BranchOutcome]) -> Vec<(FailureGroup, BranchOutcome)> {
    let mut index_by_sig: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<(FailureGroup, BranchOutcome)> = Vec::new();
    for o in outcomes {
        if !o.failed() {
            continue;
        }
        let sig = failure_signature(o);
        if let Some(&idx) = index_by_sig.get(&sig) {
            groups[idx].0.count += 1;
        } else {
            let idx = groups.len();
            index_by_sig.insert(sig.clone(), idx);
            groups.push((
                FailureGroup {
                    signature: sig,
                    count: 1,
                    first_seed: o.seed,
                    first_schedule: o.schedule,
                    first_depth: o.depth,
                    first_cluster_ns: o.cluster_ns,
                    failure_reasons: o.failure_reasons.clone(),
                    recorded_run_id: None,
                    verification: FailureVerification::default(),
                    additional_verifications: Vec::new(),
                },
                o.clone(),
            ));
        }
    }
    groups
}

/// Structured result returned by [`explore_cluster_spec`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExploreReport {
    /// Child computations interrupted by the campaign wall budget.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interrupted_audits: Vec<audit::Interrupted>,
    /// Outstanding responses when the campaign wall budget interrupted a trial.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interrupted_interventions: Vec<crate::intervention::Intervention>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<AlternativeReport>,
    pub name: String,
    pub mode: String,
    pub workers: usize,
    pub warm_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_until_signal: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub quiesce_ms: u64,
    /// True when workers restored from a pre-existing persistent warm-root
    /// cache entry in the entry point database.
    #[serde(default)]
    pub warm_cache_hit: bool,
    pub boot_ms: f64,
    pub elapsed_ms: u64,
    /// Wall time (ms) spent in inline minimization + divergence diffing.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub minimize_ms: u64,
    /// Wall time (ms) spent recording and verifying failing lineages.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub record_ms: u64,
    pub branches_per_sec: f64,
    pub total_branches: usize,
    pub passed: usize,
    pub failed: usize,
    /// (node, point, bucket) features reached, and (node, point) pairs: a
    /// point is a probe or an edge.
    pub features: usize,
    pub points: usize,
    pub corpus_size: usize,
    /// Every probe name a run reported reaching.
    pub probes: Vec<String>,
    /// Peak value reached for each continuous progress probe (`probe_max`).
    #[serde(default)]
    pub max_probes: BTreeMap<String, u64>,
    /// Sum of per-branch `max_probes` values across all completed branches.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub max_probes_sum: BTreeMap<String, u64>,
    /// Best live Antithesis guidance value observed per guided assertion ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub guidance: BTreeMap<String, GuidanceSummary>,
    /// Campaign-level property catalog & evaluation summary across all branches.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, PropertySummary>,
    /// Unmet campaign-level properties (unhit `Always` with `must_hit: true`,
    /// or `Sometimes` / `Reachable` that were never true).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmet_properties: Vec<String>,
    /// Whether `--strict-properties` was enabled for this campaign.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_properties: bool,
    /// True when `strict_properties` is enabled and `unmet_properties` is
    /// non-empty; shared authority across CLI and gRPC callers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub properties_failed: bool,
    /// Campaign-level verdict (`"passed"`, `"failed"`, or `"error"`), taking
    /// both branch failures and `properties_failed` into account so CLI and
    /// gRPC callers share one authoritative outcome.
    #[serde(default)]
    pub verdict: String,
    /// Cumulative deterministic `libvoidstar.so` edge pauses injected across
    /// all explored branches.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub edge_pauses: u64,
    /// Cumulative deterministic guest kernel scheduler perturbations applied
    /// across all explored branches.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub sched_fuzz_events: u64,
    /// Distinct BUGGIFY site hashes registered by guests across all branches.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub buggify_sites: usize,
    /// Watched trigger probe/syscall patterns configured for this campaign.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trigger_probes: Vec<String>,
    /// Branches dispatched directly from probe-triggered fault fork points.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub trigger_forks: usize,
    /// Distinct directed probe orders observed across the search.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub probe_orders: usize,
    /// Branches dispatched to explore alternate probe orderings.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub order_forks: usize,
    /// Distinct concurrent cross-node probe pairs observed across the search.
    #[serde(default)]
    pub cross_node_pairs: usize,
    /// Distinct per-node semantic state `(node, slot, value)` features reached.
    #[serde(default)]
    pub state_features: usize,
    /// Distinct simultaneous cross-node semantic state pairs reached.
    #[serde(default)]
    pub cross_node_state_pairs: usize,
    /// Distinct black-box `NetSwitch` exchange/topology signatures observed.
    #[serde(default)]
    pub switch_features: usize,
    /// Distinct node-scoped guest syscall targets observed across the search.
    #[serde(default)]
    pub syscall_features: usize,
    /// Maximum dropped guest syscall coverage insertions observed in any run.
    #[serde(default)]
    pub syscalls_dropped: u64,
    /// The probes the `sites_from` binaries have that no run reached.
    pub unreached_probes: Vec<String>,
    pub sancov: RegionStats,
    pub avg_rewind_ms: f64,
    /// Mean wall execution time per branch in milliseconds.
    #[serde(default)]
    pub avg_branch_ms: f64,
    pub first_failure: Option<BranchOutcome>,
    /// Milliseconds into the search the first failure ended.
    pub first_failure_ms: Option<u64>,
    /// Automatic minimization + passing-sibling divergence diff for the first
    /// failing branch (populated when `--minimize` / `minimize=True` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimized_failure: Option<MinimizedFailure>,
    /// Distinct failure signatures observed across failing branches, in
    /// first-seen order. When `--record-failure` is enabled, the first
    /// signature is recorded and verified by default (configurable
    /// via `--record-max-groups`, up to 16).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failure_groups: Vec<FailureGroup>,
    /// Runs Falsim failed to make, and the first of them, with its lineage.
    pub errors: usize,
    pub first_error: Option<BranchOutcome>,
    /// Non-empty when exploration stopped early due to the systematic-failure
    /// circuit breaker (for example, a broken test harness failing every run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aborted_reason: Option<String>,
    /// Path to an exported standalone reproducer JSON written by `--repro-out`
    /// or `--minimize-out`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducer_path: Option<String>,
    pub recorded_run_id: Option<String>,
    /// Path to a self-contained HTML campaign property scorecard written by
    /// `--report-html` / `report_html`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_html_path: Option<String>,
    /// Non-fatal error writing the optional HTML scorecard after exploration
    /// completed (preserved here so the full `ExploreReport` is never lost).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_html_error: Option<String>,
    /// Zero-based shard index when this report was produced by `--shard`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_index: Option<usize>,
    /// Total shard count when sharded or produced by merging `shard_count` shards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_count: Option<usize>,
    /// Path to an exported compact [`ExploreCoverageDigest`] JSON file (`--coverage-out`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_digest_path: Option<String>,
    /// Number of lineages revalidated and seeded from `--corpus-in`.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub corpus_loaded: usize,
    /// Number of lineages dropped from `--corpus-in` due to version mismatch,
    /// corrupt JSON, node-count mismatch, or re-evaluation error.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub corpus_dropped: usize,
    /// Path to an exported portable [`PersistedCorpus`] JSON file (`--corpus-out`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus_out_path: Option<String>,
    pub growth: Vec<GrowthPoint>,
    pub corpus: Vec<CorpusEntry>,
    pub outcomes: Vec<BranchOutcome>,
}

const NO_BRANCH_COMPLETED: &str = "no branch completed before exploration stopped";

impl ExploreReport {
    /// Temporal properties that no branch decided before it was cut off.
    pub fn undecided_properties(&self) -> Vec<&str> {
        self.ltl_properties(crate::scorecard::PropertyStatus::Inconclusive)
    }

    fn ltl_properties(&self, status: crate::scorecard::PropertyStatus) -> Vec<&str> {
        self.properties
            .iter()
            .filter(|(_, p)| {
                p.kind == falsim_trace::sdk::PropertyKind::Ltl
                    && crate::scorecard::classify_property(p) == status
            })
            .map(|(id, _)| id.as_str())
            .collect()
    }

    // Local and merged results start without a verdict. An older bridge may
    // omit it too. Keep explicit failures even if newer details are absent.
    pub(crate) fn finalize_verdict(&mut self) {
        if self.total_branches == 0 {
            self.aborted_reason.get_or_insert_with(|| NO_BRANCH_COMPLETED.into());
        }
        self.properties_failed |= self.strict_properties && !self.unmet_properties.is_empty();
        self.verdict = if self.verdict == "failed"
            || self.failed > 0
            || self.aborted_reason.is_some()
            || self.properties_failed
            || !self.interrupted_audits.is_empty()
            || !self.interrupted_interventions.is_empty()
            || self.alternatives.iter().any(|a| !a.missing.is_empty())
            || !self.undecided_properties().is_empty()
            || !self
                .ltl_properties(crate::scorecard::PropertyStatus::Fail)
                .is_empty()
        {
            "failed"
        } else if self.errors > 0
            || !matches!(self.verdict.as_str(), "" | "passed")
            || self.passed != self.total_branches
        {
            "error"
        } else {
            "passed"
        }
        .into();
    }
}

/// Builds the exact [`BranchConfig`] for one [`LineageStep`] from `template`,
/// shared by [`SearchState::branch`] and `--record-failure` lineage replay.
fn lineage_step_branch(template: &BranchConfig, step: &LineageStep) -> BranchConfig {
    let mut b = template.clone();
    b.seed = step.seed;
    b.schedule = step.schedule;
    b.buggify_enabled = step.buggify;
    if !step.nemesis {
        b.nemesis = None;
    }
    b.force_buggify = step.force_buggify.clone();
    b.faults = step.faults.iter().map(BranchFault::to_fault_kind).collect();
    if let Some(input) = &step.operations {
        b.faults.insert(
            0,
            FaultKind::ControlRelease {
                name: RUST_OPERATIONS_BARRIER.to_owned(),
                node: None,
                status: 200,
                content_type: Some("application/json".into()),
                body: serde_json::to_vec(input).expect("JSON operations serialize"),
            },
        );
    }
    b.delayed_faults = step
        .delayed_faults
        .iter()
        .map(|(delay_ns, f)| (*delay_ns, f.to_fault_kind()))
        .collect();
    b
}

/// Filters immediate and delayed branch faults against `branch.fault_window.end`
/// at the actual pause timestamp `at_ns` before applying or recording a branch,
/// keeping new exploration runs strictly outside the recovery tail while
/// leaving legacy recorded `ApplyBranch` replays bit-for-bit untouched (#8288).
fn filter_branch_for_quiesce(branch: &BranchConfig, at_ns: u64) -> BranchConfig {
    let fault_end = branch.fault_window.end;
    if fault_end == u64::MAX || (branch.faults.is_empty() && branch.delayed_faults.is_empty()) {
        return branch.clone();
    }
    let mut out = branch.clone();
    if at_ns >= fault_end {
        out.faults.clear();
        out.delayed_faults.clear();
        return out;
    }
    out.faults = branch
        .faults
        .iter()
        .filter_map(|kind| match kind {
            FaultKind::ClogNode {
                node,
                until_ns,
                mode,
            } => {
                let clamped = (*until_ns).min(fault_end);
                (clamped > at_ns).then_some(FaultKind::ClogNode {
                    node: *node,
                    until_ns: clamped,
                    mode: *mode,
                })
            }
            other => Some(other.clone()),
        })
        .collect();
    out.delayed_faults = branch
        .delayed_faults
        .iter()
        .filter_map(|(delay_ns, kind)| {
            let fire_ns = at_ns.saturating_add(*delay_ns);
            if fire_ns >= fault_end {
                return None;
            }
            match kind {
                FaultKind::ClogNode {
                    node,
                    until_ns,
                    mode,
                } => {
                    let clamped = (*until_ns).min(fault_end);
                    (clamped > fire_ns).then_some((
                        *delay_ns,
                        FaultKind::ClogNode {
                            node: *node,
                            until_ns: clamped,
                            mode: *mode,
                        },
                    ))
                }
                other => Some((*delay_ns, other.clone())),
            }
        })
        .collect();
    out
}

/// Returns `true` only when a recorded failure's verdict reproduces the exact
/// failure observed during exploration (matching failing node set, assertions,
/// exit statuses, and stop failure reasons rather than merely checking
/// `verdict.failed()`, #1424).
fn recorded_matches_failure(recorded: &ClusterVerdict, explored: &BranchOutcome) -> bool {
    let ClusterVerdict::Failed { reasons } = recorded else {
        return false;
    };
    if !explored.failed() || reasons.is_empty() || explored.failure_reasons.is_empty() {
        return false;
    }
    if explored.budget_cutoff {
        return reasons_match_budget_cutoff(reasons, &explored.failure_reasons);
    }
    reasons == &explored.failure_reasons
}

fn recorded_matches_failure_with_stop(
    recorded: &ClusterVerdict,
    stop: ClusterStop,
    explored: &BranchOutcome,
) -> bool {
    let stop_matches = explored.budget_cutoff || stop == explored.stop;
    stop_matches && recorded_matches_failure(recorded, explored)
}

/// Replays a failing exploration lineage from the exact baseline warm prefix
/// `[0, root_until_ns]` through every [`LineageStep`] (including multi-step
/// lineages, forced BUGGIFY sites, and disk faults) via [`ClusterSession`],
/// publishing the recorded run ID only when the recorded failure matches the
/// explored failure (#1424).
#[allow(
    clippy::too_many_arguments,
    reason = "internal helper threading explicit replay/quiesce parameters"
)]
fn record_failing_lineage(
    home: &Home,
    mode: ExploreMode,
    template: &PreparedClusterTemplate,
    branch_template: &BranchConfig,
    seed: u64,
    root_until_ns: u64,
    warm_until_signal: Option<&str>,
    quiesce_ms: u64,
    edge_pause_ppm: u32,
    edge_pause_adaptive: bool,
    wall_timeout: Option<Duration>,
    fail: &BranchOutcome,
) -> Result<Option<ClusterRun>> {
    let parallel = cfg!(not(target_os = "macos")) && template.base_manifest().nodes.len() > 1;
    let mut base_prep = template.materialize(seed, 0, 0..u64::MAX, false, false, parallel)?;
    base_prep.manifest.explore_branch = Some(falsim_trace::cluster::ExploreBranchMeta {
        seed: fail.seed,
        schedule: fail.schedule,
        depth: fail.depth,
    });
    let has_warm_prefix = warm_until_signal.is_some() || root_until_ns > 0;
    let applied_warm_disk_policy = apply_warm_disk_fault_policy(
        &mut base_prep.cluster_config,
        branch_template.disk_faults,
        has_warm_prefix,
    );
    let quiesce_at_ns = if warm_until_signal.is_some() {
        apply_quiesce_faults(&mut base_prep.cluster_config, 0, quiesce_ms)?
    } else {
        apply_quiesce_faults(&mut base_prep.cluster_config, root_until_ns, quiesce_ms)?
    };
    if edge_pause_ppm > 0 || edge_pause_adaptive {
        base_prep.cluster_config.network.edge_pause_ppm = edge_pause_ppm;
        base_prep.cluster_config.network.edge_pause_adaptive = edge_pause_adaptive;
    }
    if applied_warm_disk_policy
        || quiesce_at_ns.is_some()
        || edge_pause_ppm > 0
        || edge_pause_adaptive
    {
        base_prep.manifest.network_json = serde_json::to_value(&base_prep.cluster_config.network)?;
    }
    let mut session = if has_warm_prefix {
        crate::cluster_session::ClusterSession::start_prepared_with_dirty_log(
            home.clone(),
            base_prep,
            Keyframes::Skip,
            false,
            DirtyLog::Off,
        )?
    } else {
        crate::cluster_session::ClusterSession::start_prepared(
            home.clone(),
            base_prep,
            Keyframes::Take,
            false,
        )?
    };
    session.set_explore_compat(true);
    let mut stopped = false;
    if let Some(sig) = warm_until_signal {
        if !session.warm_until_signal(sig, quiesce_at_ns)? {
            if !fail.lineage.is_empty() {
                return Ok(None);
            }
            stopped = true;
        } else if session.is_completed() {
            stopped = true;
        }
    } else if root_until_ns > 0 {
        session.advance(None, Some(root_until_ns), None)?;
        if session.last_stop() != ClusterStop::Paused {
            if !fail.lineage.is_empty() {
                return Ok(None);
            }
            stopped = true;
        }
    }
    if has_warm_prefix {
        session.enable_dirty_log_and_keyframes()?;
    }
    let started = Instant::now();
    let deadline = wall_timeout.map(|d| started + d);
    let remaining = |deadline: Option<Instant>| -> Option<Duration> {
        deadline.map(|dl| dl.saturating_duration_since(Instant::now()))
    };
    if mode == ExploreMode::Guided {
        session.expect_guided(alternatives::path(&fail.lineage), audit::path(&fail.lineage));
    }
    if !stopped {
        for step in &fail.lineage {
            if step.from_ns > session.cluster_ns() {
                session.advance(None, Some(step.from_ns), remaining(deadline))?;
                if session.last_stop() != ClusterStop::Paused {
                    stopped = true;
                    break;
                }
            }
            let branch = lineage_step_branch(branch_template, step);
            let effective = filter_branch_for_quiesce(&branch, session.cluster_ns());
            session.branch_in_place(&effective)?;
        }
    }
    if !stopped {
        session.advance(None, None, remaining(deadline))?;
    }
    if !session.exploration_consumed() || session.interventions() != fail.interventions {
        return Ok(None);
    }
    // Validate verdict & stop before publishing so a mismatch never writes or
    // deletes another publisher's recording under `home.clusters()`.
    session.finish_if(None, None, |verdict, stop| {
        recorded_matches_failure_with_stop(verdict, stop, fail)
    })
}

/// Warm multi-process exploration of a [`ClusterSpecFile`], flat or
/// coverage-guided.
pub fn explore_cluster_spec(
    home: &Home,
    guest: &Guest,
    spec: &ClusterSpecFile,
    spec_dir: &Path,
    spec_source: &str,
    opts: &ExploreSpecOptions,
    on_outcome: impl FnMut(&BranchOutcome),
) -> Result<ExploreReport> {
    if let Some(sig) = opts.warm_until_signal.as_deref()
        && sig.trim().is_empty()
    {
        bail!("warm_until_signal must not be empty");
    }
    if opts.edge_pause_ppm > 1_000_000 {
        bail!(
            "edge_pause_ppm ({}) must be in 0..=1_000_000",
            opts.edge_pause_ppm
        );
    }
    if opts.sched_fuzz_ppm > 1_000_000 {
        bail!(
            "sched_fuzz_ppm ({}) must be in 0..=1_000_000",
            opts.sched_fuzz_ppm
        );
    }
    if spec.sched_fuzz_ppm > 1_000_000 {
        bail!(
            "spec.sched_fuzz_ppm ({}) must be in 0..=1_000_000",
            spec.sched_fuzz_ppm
        );
    }
    let effective_sched_fuzz_ppm = if opts.sched_fuzz_ppm > 0 {
        opts.sched_fuzz_ppm
    } else {
        spec.sched_fuzz_ppm
    };
    if opts.mode == ExploreMode::Flat && opts.corpus_in.is_some() {
        bail!("--corpus-in requires --mode guided (flat mode only sweeps fresh root branches)");
    }
    if let Some(ref html_path) = opts.report_html {
        crate::scorecard::preflight_scorecard_path(html_path)?;
    }
    let run_opts = ClusterRunOptions {
        seed: opts.seed,
        schedule: 0,
        epoch: opts.epoch,
        cpu: opts.cpu,
        clock: opts.clock,
        mem_mib_override: opts.mem_mib_override,
        cores_override: opts.cores_override,
        max_virtual_ms_override: opts.max_virtual_ms_override,
        nemesis_enabled: false,
        buggify_enabled: false,
        keyframes: Keyframes::Skip,
        echo: false,
        wall_timeout: opts.wall_timeout,
        sched_fuzz_ppm: Some(effective_sched_fuzz_ppm),
        ..ClusterRunOptions::default()
    };
    let template =
        PreparedClusterTemplate::prepare(home, guest, spec, spec_dir, spec_source, &run_opts)?;
    let mut base_cfg =
        template.materialize_config(opts.seed, 0, 0..u64::MAX, false, false, false);
    base_cfg.network.edge_pause_ppm = opts.edge_pause_ppm;
    base_cfg.network.edge_pause_adaptive = opts.edge_pause_mode.is_adaptive();
    let has_warm_prefix = opts.warm_until_signal.is_some() || opts.warm_ms > 0;
    apply_warm_disk_fault_policy(&mut base_cfg, opts.disk_faults, has_warm_prefix);
    let (boot_until_ns, quiesce_at_ns) = if opts.warm_until_signal.is_some() {
        let q = apply_quiesce_faults(&mut base_cfg, 0, opts.quiesce_ms)?;
        (q.unwrap_or(0), q)
    } else {
        let root_until_ns = opts.warm_ms.saturating_mul(1_000_000);
        let q = apply_quiesce_faults(&mut base_cfg, root_until_ns, opts.quiesce_ms)?;
        (root_until_ns, q)
    };
    let branch_nemesis: Option<NemesisConfig> = if opts.nemesis_enabled {
        let mut nem_cfg = template.materialize_config(
            opts.seed,
            1,
            0..u64::MAX,
            true,
            opts.buggify_enabled,
            false,
        );
        nem_cfg.network.nemesis.take().or_else(|| {
            let eligible_nodes: Vec<usize> = base_cfg
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, n)| n.role != NodeRole::Driver)
                .map(|(i, _)| i)
                .collect();
            Some(NemesisConfig {
                tick_ns: 100_000_000,
                partition_prob_ppm: 150_000,
                heal_prob_ppm: 250_000,
                crash_prob_ppm: 100_000,
                restart_prob_ppm: 300_000,
                max_crashed: 1,
                eligible_nodes,
                ..NemesisConfig::default()
            })
        })
    } else {
        None
    };

    let mut known_probes: BTreeSet<String> = opts.known_probes.iter().cloned().collect();
    for bin in &opts.sites_from {
        let elf = std::fs::read(bin).with_context(|| format!("reading {}", bin.display()))?;
        let sites = crate::coverage::sites_in_elf(&elf)
            .with_context(|| format!("reading the sites of {}", bin.display()))?;
        known_probes.extend(
            sites
                .into_iter()
                .filter(|(kind, _)| *kind & (KIND_PROBE | KIND_MAX) != 0)
                .map(|(_, name)| name),
        );
    }

    let (effective_search_seed, effective_max_branches) = if let Some(shard) = opts.shard {
        (
            shard.derive_seed(opts.seed),
            shard.partition_branches(opts.branches.max(1)),
        )
    } else {
        (opts.seed, opts.branches.max(1))
    };

    let edge_node_mask = opts.sancov_filter.resolve_node_mask(&base_cfg.nodes)?;
    let workers = opts.jobs.max(1).min(effective_max_branches.max(1));
    let _in_use = home.in_use()?;
    let warm_cache_dir = (opts.warm_cache && has_warm_prefix)
        .then(|| warm_cache::prepare(home, &template))
        .transpose()?;
    let mut pool = ExplorePool::spawn_with_signal_and_options(
        &base_cfg,
        boot_until_ns,
        opts.warm_until_signal.clone(),
        workers,
        opts.edge_buckets,
        edge_node_mask,
        warm_cache_dir,
    )?;
    // Keep the project in use while workers read and publish pages.
    let actual_root_ns = pool.root_ns();
    if let Some(q) = quiesce_at_ns
        && actual_root_ns >= q
    {
        bail!(
            "warm signal {:?} fired at {}ms, at or after quiesce start {}ms",
            opts.warm_until_signal.as_deref().unwrap_or(""),
            actual_root_ns / 1_000_000,
            q / 1_000_000
        );
    }
    let effective_warm_ms = if opts.warm_until_signal.is_some() {
        actual_root_ns / 1_000_000
    } else {
        opts.warm_ms
    };
    let branch_template = BranchConfig {
        seed: effective_search_seed,
        schedule: 1,
        fault_window: actual_root_ns..quiesce_at_ns.unwrap_or(u64::MAX),
        jitter_ns: opts.jitter_ns,
        nemesis: branch_nemesis,
        buggify_enabled: opts.buggify_enabled,
        link_overrides: opts.link_overrides.clone(),
        disk_faults: opts.disk_faults,
        force_buggify: Vec::new(),
        faults: Vec::new(),
        delayed_faults: Vec::new(),
    };
    let warm_cache_hit = pool.warm_cache_hit();
    let boot_ms = pool.avg_boot_ms();

    let resolve_spec_path = |p: &Path| -> PathBuf {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            spec_dir.join(p)
        }
    };
    let effective_corpus_in = if opts.mode == ExploreMode::Guided {
        opts.corpus_in
            .clone()
            .or_else(|| spec.corpus_in.as_deref().map(resolve_spec_path))
    } else {
        None
    };
    let effective_corpus_out = opts
        .corpus_out
        .clone()
        .or_else(|| spec.corpus_out.as_deref().map(resolve_spec_path));
    let disk_nodes: Vec<bool> = base_cfg.nodes.iter().map(node_has_disk).collect();
    let loaded_corpus = match effective_corpus_in.as_deref() {
        Some(path) => PersistedCorpus::load_for_explore_with_disks(
            path,
            actual_root_ns,
            base_cfg.nodes.len(),
            &disk_nodes,
            &branch_template,
            opts.edge_pause_mode.is_adaptive(),
            pool.operations.as_ref(),
        ),
        None => LoadedSeedCorpus::default(),
    };
    let shard_seeds = select_seeds_for_shard(
        loaded_corpus.lineages,
        opts.shard,
        effective_max_branches.max(1),
    );
    // Attribute shared pre-flight `--corpus-in` rejections to shard 0 only so
    // `merge_explore_reports` does not multiply the same invalid entry by the
    // shard count.
    let shard_preflight_dropped = match opts.shard {
        Some(sh) if sh.index > 0 => 0,
        _ => loaded_corpus.dropped,
    };

    let mut trigger_probes: Vec<String> = Vec::new();
    for p in spec.trigger_probes.iter().chain(opts.trigger_probes.iter()) {
        let trimmed = p.trim();
        if !trimmed.is_empty() && !trigger_probes.iter().any(|existing| existing == trimmed) {
            trigger_probes.push(trimmed.to_string());
        }
    }
    let cfg = SearchConfig {
        mode: opts.mode,
        max_branches: effective_max_branches.max(1),
        time_budget: opts.time_budget,
        base_seed: effective_search_seed,
        template: branch_template.clone(),
        sample_ns: (opts.sample_ms > 0).then(|| opts.sample_ms.saturating_mul(1_000_000)),
        stop_on_failure: !opts.run_all,
        max_failure_groups: opts.max_failure_groups,
        abort_on_systematic_failure: opts.abort_on_systematic_failure,
        wall_timeout: opts.wall_timeout,
        edge_pause_adaptive: opts.edge_pause_mode.is_adaptive(),
        base_edge_pause_ppm: opts.edge_pause_ppm,
        seed_lineages: shard_seeds,
        seed_dropped: shard_preflight_dropped,
        trigger_probes: trigger_probes.clone(),
    };
    let started = Instant::now();
    let mut found = pool.search(&cfg, on_outcome)?;
    if found.outcomes.is_empty() {
        found
            .aborted_reason
            .get_or_insert_with(|| NO_BRANCH_COMPLETED.into());
    }
    let elapsed = started.elapsed();

    let first_failure = found.outcomes.iter().find(|o| o.failed()).cloned();
    let first_error = found.outcomes.iter().find(|o| o.error.is_some()).cloned();

    let do_minimize = (opts.minimize
        || opts.minimize_out.is_some()
        || opts.minimize_max_trials.is_some()
        || opts.minimize_budget.is_some())
        && found.aborted_reason.is_none();
    // Deduplicate failing outcomes by signature in first-seen order. When
    // `--record-failure` (or `--record-max-groups`) is enabled, record up to
    // `record_limit` representative clusters (with keyframes), defaulting to 1
    // (the first / minimized signature) so multi-group runs stay bounded
    // (#1424).
    let mut grouped = group_failures(&found.outcomes);
    let record_limit = if opts.record_failure || opts.record_max_groups.is_some() {
        match opts.record_max_groups {
            Some(0) => MAX_RECORDED_FAILURE_GROUPS,
            Some(n) => n.min(MAX_RECORDED_FAILURE_GROUPS),
            None => 1,
        }
    } else {
        0
    };
    let minimize_only = do_minimize && record_limit == 0 && opts.repro_out.is_none();
    let completion_started = Instant::now();
    let completion_deadline = opts
        .minimize_budget
        .filter(|_| minimize_only)
        .map(|b| completion_started + b);
    let needs_witness = usize::from(do_minimize || opts.repro_out.is_some()).max(record_limit);
    for (group, representative) in grouped.iter_mut().take(needs_witness) {
        if !representative.budget_cutoff {
            continue;
        }
        let recovery_prefix = found.recovery_prefixes.get(&group.signature).copied();
        let mut replay = pool.run_lineages(
            std::slice::from_ref(&representative.lineage),
            &branch_template,
            opts.wall_timeout,
            completion_deadline,
            ChoiceMode::Guided,
            recovery_prefix,
        );
        if let Some(Some(full)) = replay.outcomes.pop()
            && completes_cutoff(&full, representative, recovery_prefix)
        {
            *representative = full;
        }
    }
    let completion_ms = completion_started.elapsed().as_millis() as u64;
    let witness = grouped
        .first()
        .map(|(_, o)| o.clone())
        .filter(|o| !o.budget_cutoff);
    let mut minimized_failure = if do_minimize {
        if let Some(fail) = witness.as_ref() {
            let min_started = if minimize_only {
                completion_started
            } else {
                Instant::now()
            };
            let orig_steps = fail.lineage.len();
            let orig_mutations = lineage_mutation_count(&fail.lineage);
            let max_trials = opts.minimize_max_trials.unwrap_or(MAX_MINIMIZE_TRIALS);
            let min_deadline = opts.minimize_budget.map(|b| min_started + b);
            let mut min_summary = pool.minimize_failure(
                fail,
                &branch_template,
                opts.wall_timeout,
                max_trials,
                min_deadline,
                &mut |_| {},
            );
            let min_outcome = min_summary.outcome;
            let node_names: Vec<String> = base_cfg.nodes.iter().map(|n| n.name.clone()).collect();
            let divergence = if min_summary.error.is_none() && !deadline_expired(min_deadline) {
                let diff_timeout = effective_minimize_timeout(opts.wall_timeout, min_deadline);
                match pool.diff_failure_divergence(
                    &min_outcome,
                    &found.outcomes,
                    &node_names,
                    &branch_template,
                    diff_timeout,
                ) {
                    Ok(diff) => diff,
                    Err(err) => {
                        min_summary.incomplete = true;
                        if !deadline_expired(min_deadline) {
                            min_summary.error = Some(err.to_string());
                        }
                        None
                    }
                }
            } else {
                if deadline_expired(min_deadline) {
                    min_summary.incomplete = true;
                }
                None
            };
            Some(MinimizedFailure {
                original_steps: orig_steps,
                minimized_steps: min_outcome.lineage.len(),
                original_mutations: orig_mutations,
                minimized_mutations: lineage_mutation_count(&min_outcome.lineage),
                materialized_mutations: min_summary.materialized_mutations,
                nemesis_materialized_faults: min_summary.nemesis_materialized_faults,
                trials: min_summary.trials,
                error_trials: min_summary.error_trials,
                incomplete: min_summary.incomplete,
                error: min_summary.error,
                elapsed_ms: min_started.elapsed().as_millis() as u64,
                outcome: min_outcome,
                divergence,
                reproducer_path: None,
            })
        } else {
            None
        }
    } else {
        None
    };
    let min_root_ns = pool.root_ns();
    let captured_source_inputs: Option<Vec<Option<falsim_store::Hash>>> = minimized_failure
        .as_ref()
        .map(|m| &m.outcome)
        .or(witness.as_ref())
        .and_then(|o| pool.source_inputs_for(&o.lineage))
        .map(|s| s.to_vec());
    drop(pool);

    let total_branches = found.outcomes.len();
    let passed = found.outcomes.iter().filter(|o| o.passed).count();
    let errors = found.outcomes.iter().filter(|o| o.error.is_some()).count();
    let avg_rewind_ms = if total_branches > 0 {
        found.outcomes.iter().map(|o| o.rewind_us).sum::<u64>() as f64
            / total_branches as f64
            / 1000.0
    } else {
        0.0
    };
    let avg_branch_ms = if total_branches > 0 {
        found.outcomes.iter().map(|o| o.wall_ms).sum::<u64>() as f64 / total_branches as f64
    } else {
        0.0
    };
    let branches_per_sec = if elapsed.as_secs_f64() > 0.0 {
        total_branches as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };

    let record_started = Instant::now();
    let mut recorded_source_inputs: Option<Vec<Option<falsim_store::Hash>>> = None;
    verification::record_groups(
        home,
        &mut grouped,
        record_limit,
        minimized_failure.as_ref().map(|m| &m.outcome),
        |target| {
            let run = record_failing_lineage(
                home,
                opts.mode,
                &template,
                &branch_template,
                opts.seed,
                actual_root_ns,
                opts.warm_until_signal.as_deref(),
                opts.quiesce_ms,
                opts.edge_pause_ppm,
                opts.edge_pause_mode.is_adaptive(),
                opts.wall_timeout,
                target,
            )?;
            if recorded_source_inputs.is_none()
                && let Some(r) = &run
            {
                recorded_source_inputs =
                    Some(r.manifest.nodes.iter().map(|n| n.source_inputs).collect());
            }
            Ok(run)
        },
    );
    let record_ms = if record_limit > 0 && !grouped.is_empty() {
        completion_ms + record_started.elapsed().as_millis() as u64
    } else {
        0
    };

    let frozen_node_inputs = if (opts.minimize_out.is_some() && minimized_failure.is_some())
        || (opts.repro_out.is_some()
            && (minimized_failure.is_some() || witness.is_some()))
    {
        let effective_inputs = recorded_source_inputs
            .as_deref()
            .or(captured_source_inputs.as_deref());
        match ReproducerNodeInput::from_template_frozen(home, &template, effective_inputs) {
            Ok(inputs) => Some(inputs),
            Err(err) => {
                eprintln!("falsim: skipping reproducer export: {err:#}");
                None
            }
        }
    } else {
        None
    };

    let warm_cache_entry = home
        .entry_dir()
        .and_then(|d| d.file_name())
        .and_then(|n| n.to_str())
        .map(str::to_owned);
    if let (Some(out_path), Some(min_fail), Some(node_inputs)) = (
        opts.minimize_out.as_ref(),
        minimized_failure.as_mut(),
        frozen_node_inputs.as_ref(),
    ) {
        let canonical_spec_dir =
            std::fs::canonicalize(spec_dir).unwrap_or_else(|_| spec_dir.to_path_buf());
        let repro = MinimizedReproducer {
            mode: opts.mode,
            interventions: min_fail.outcome.interventions.clone(),
            format_version: MINIMIZED_REPRODUCER_VERSION,
            name: spec.name.clone(),
            spec: spec.clone(),
            spec_dir: canonical_spec_dir.display().to_string(),
            spec_source: spec_source.to_string(),
            warm_ms: effective_warm_ms,
            warm_until_signal: opts.warm_until_signal.clone(),
            warm_cache_entry: warm_cache_entry.clone(),
            quiesce_ms: opts.quiesce_ms,
            edge_pause_ppm: opts.edge_pause_ppm,
            edge_pause_adaptive: opts.edge_pause_mode.is_adaptive(),
            sched_fuzz_ppm: effective_sched_fuzz_ppm,
            root_ns: min_root_ns,
            seed: opts.seed,
            epoch: template.base_manifest().epoch,
            cpu: opts.cpu,
            clock: opts.clock,
            fast_restart: template
                .base_manifest()
                .nodes
                .iter()
                .any(|n| n.fast_restart),
            mem_mib_override: opts.mem_mib_override,
            cores_override: opts.cores_override,
            max_virtual_ms_override: opts.max_virtual_ms_override,
            wall_timeout_ms: opts.wall_timeout.map(|d| d.as_millis() as u64),
            base_cluster_id: template.base_id().as_str().to_string(),
            node_inputs: node_inputs.clone(),
            branch_template: branch_template.clone(),
            lineage: min_fail.outcome.lineage.clone(),
            stop: min_fail.outcome.stop,
            failure_reasons: min_fail.outcome.failure_reasons.clone(),
            divergence: min_fail.divergence.clone(),
        };
        write_reproducer_atomic(out_path, &repro)?;
        min_fail.reproducer_path = Some(out_path.display().to_string());
    }
    let exported_reproducer_path = if let Some(out_path) = opts.repro_out.as_ref() {
        let target_outcome = minimized_failure
            .as_ref()
            .map(|m| &m.outcome)
            .or(witness.as_ref());
        if let (Some(target), Some(node_inputs)) = (target_outcome, frozen_node_inputs) {
            let canonical_spec_dir =
                std::fs::canonicalize(spec_dir).unwrap_or_else(|_| spec_dir.to_path_buf());
            let repro = MinimizedReproducer {
                mode: opts.mode,
                interventions: target.interventions.clone(),
                format_version: MINIMIZED_REPRODUCER_VERSION,
                name: spec.name.clone(),
                spec: spec.clone(),
                spec_dir: canonical_spec_dir.display().to_string(),
                spec_source: spec_source.to_string(),
                warm_ms: effective_warm_ms,
                warm_until_signal: opts.warm_until_signal.clone(),
                warm_cache_entry,
                quiesce_ms: opts.quiesce_ms,
                edge_pause_ppm: opts.edge_pause_ppm,
                edge_pause_adaptive: opts.edge_pause_mode.is_adaptive(),
                sched_fuzz_ppm: effective_sched_fuzz_ppm,
                root_ns: actual_root_ns,
                seed: opts.seed,
                epoch: template.base_manifest().epoch,
                cpu: opts.cpu,
                clock: opts.clock,
                fast_restart: template
                    .base_manifest()
                    .nodes
                    .iter()
                    .any(|n| n.fast_restart),
                mem_mib_override: opts.mem_mib_override,
                cores_override: opts.cores_override,
                max_virtual_ms_override: opts.max_virtual_ms_override,
                wall_timeout_ms: opts.wall_timeout.map(|d| d.as_millis() as u64),
                base_cluster_id: template.base_id().as_str().to_string(),
                node_inputs,
                branch_template: branch_template.clone(),
                lineage: target.lineage.clone(),
                stop: target.stop,
                failure_reasons: target.failure_reasons.clone(),
                divergence: minimized_failure.as_ref().and_then(|m| m.divergence.clone()),
            };
            write_reproducer_atomic(out_path, &repro)?;
            Some(out_path.display().to_string())
        } else {
            None
        }
    } else {
        minimized_failure
            .as_ref()
            .and_then(|m| m.reproducer_path.clone())
    };
    let minimize_ms = minimized_failure
        .as_ref()
        .map_or(if minimize_only { completion_ms } else { 0 }, |m| m.elapsed_ms);
    let failure_groups: Vec<FailureGroup> = grouped.into_iter().map(|(g, _)| g).collect();
    let recorded_run_id = failure_groups
        .first()
        .and_then(|g| g.recorded_run_id.clone());

    let failed = total_branches - passed - errors;
    let unmet_properties = compute_unmet_properties(&found.properties);
    let properties_failed = opts.strict_properties && !unmet_properties.is_empty();
    let coverage_digest_path = if let Some(cov_path) = opts.coverage_out.as_ref() {
        let digest = found.coverage_digest.clone().unwrap_or(ExploreCoverageDigest {
            format_version: COVERAGE_DIGEST_VERSION,
            ..ExploreCoverageDigest::default()
        });
        digest.write_atomic(cov_path)?;
        Some(cov_path.display().to_string())
    } else {
        None
    };

    let corpus_out_path = if let Some(corpus_path) = effective_corpus_out.as_ref() {
        let persisted = PersistedCorpus {
            format_version: PERSISTED_CORPUS_VERSION,
            spec_name: spec.name.clone(),
            base_cluster_id: template.base_id().as_str().to_string(),
            root_ns: actual_root_ns,
            node_count: base_cfg.nodes.len(),
            buggify_sites: found.persisted_buggify_sites.clone(),
            entries: found.persisted_entries.clone(),
        };
        persisted.write_atomic(corpus_path)?;
        Some(corpus_path.display().to_string())
    } else {
        None
    };

    let mut report = ExploreReport {
        interrupted_audits: found.interrupted_audits,
        interrupted_interventions: found.interrupted_interventions,
        alternatives: found.alternatives,
        name: spec.name.clone(),
        mode: opts.mode.as_str().to_string(),
        workers,
        warm_ms: effective_warm_ms,
        warm_until_signal: opts.warm_until_signal.clone(),
        quiesce_ms: opts.quiesce_ms,
        warm_cache_hit,
        boot_ms,
        elapsed_ms: elapsed.as_millis() as u64,
        minimize_ms,
        record_ms,
        branches_per_sec,
        total_branches,
        passed,
        failed,
        features: found.features,
        points: found.points,
        corpus_size: found.corpus.len(),
        unreached_probes: known_probes
            .into_iter()
            .filter(|p| !found.probes.contains(p))
            .collect(),
        probes: found.probes,
        max_probes: found.max_probes,
        max_probes_sum: found.max_probes_sum,
        guidance: found.guidance,
        unmet_properties,
        properties: found.properties,
        strict_properties: opts.strict_properties,
        properties_failed,
        verdict: String::new(),
        edge_pauses: found.edge_pauses,
        sched_fuzz_events: found.sched_fuzz_events,
        buggify_sites: found.buggify_sites,
        trigger_probes,
        trigger_forks: found.trigger_forks,
        probe_orders: found.probe_orders,
        order_forks: found.order_forks,
        cross_node_pairs: found.cross_node_pairs,
        state_features: found.state_features,
        cross_node_state_pairs: found.cross_node_state_pairs,
        switch_features: found.switch_features,
        syscall_features: found.syscall_features,
        syscalls_dropped: found.syscalls_dropped,
        sancov: found.sancov,
        avg_rewind_ms,
        avg_branch_ms,
        first_failure_ms: first_failure.as_ref().map(|f| f.at_ms),
        first_failure,
        minimized_failure,
        failure_groups,
        errors,
        first_error,
        aborted_reason: found.aborted_reason,
        reproducer_path: exported_reproducer_path,
        recorded_run_id,
        report_html_path: None,
        report_html_error: None,
        shard_index: opts.shard.map(|s| s.index),
        shard_count: opts.shard.map(|s| s.count),
        coverage_digest_path,
        corpus_loaded: found.corpus_loaded,
        corpus_dropped: found.corpus_dropped,
        corpus_out_path,
        growth: found.growth,
        corpus: found.corpus,
        outcomes: found.outcomes,
    };
    report.finalize_verdict();
    if let Some(ref html_path) = opts.report_html {
        match crate::scorecard::write_campaign_scorecard_html_atomic(html_path, &report) {
            Ok(()) => {
                report.report_html_path = Some(html_path.display().to_string());
            }
            Err(err) => {
                report.report_html_error = Some(err.to_string());
            }
        }
    }
    if let Some(ref report_path) = opts.report_out {
        write_explore_report_atomic(report_path, &report)?;
    }
    Ok(report)
}

/// Atomically writes a pretty-printed JSON payload to `path` via a sibling
/// temporary file and rename.
fn write_json_atomic<T: Serialize>(path: &Path, value: &T, label: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .with_context(|| format!("serializing {label} JSON"))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("artifact.json");
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..64 {
        let seq = REPRODUCER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate =
            path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                created = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("creating temporary {label} file {}", candidate.display())
                });
            }
        }
    }
    let (tmp, mut file) = created.ok_or_else(|| {
        anyhow!(
            "failed to allocate unique temporary {label} file beside {}",
            path.display()
        )
    })?;
    if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("writing {label} {}", tmp.display()));
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("renaming {label} to {}", path.display()));
    }
    Ok(())
}

/// Atomically writes an [`ExploreReport`] JSON file.
pub fn write_explore_report_atomic(path: &Path, report: &ExploreReport) -> Result<()> {
    write_json_atomic(path, report, "explore report")
}

/// Loads an [`ExploreReport`] from a JSON file.
pub fn load_explore_report(path: &Path) -> Result<ExploreReport> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading explore report {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing explore report {}", path.display()))
}

/// Loads a JSON array of probe names (e.g. from `--known-probes-file`).
pub fn load_known_probes_file(path: &Path) -> Result<Vec<String>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading known probes file {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing known probes JSON array from {}", path.display()))
}

/// Loads shard report JSON files and optional coverage digest files from disk
/// and merges them via [`merge_explore_reports`].
pub fn merge_explore_report_files(
    report_paths: &[PathBuf],
    coverage_paths: &[PathBuf],
    report_html: Option<&Path>,
    repro_out: Option<&Path>,
    shard_repro_paths: &[PathBuf],
) -> Result<ExploreReport> {
    let reports: Vec<ExploreReport> = report_paths
        .iter()
        .map(|p| load_explore_report(p))
        .collect::<Result<Vec<_>>>()?;
    let digests: Vec<ExploreCoverageDigest> = coverage_paths
        .iter()
        .map(|p| ExploreCoverageDigest::load(p))
        .collect::<Result<Vec<_>>>()?;
    merge_explore_reports(&reports, &digests, report_html, repro_out, shard_repro_paths)
}

/// Merges multiple shard [`ExploreReport`]s (and optional [`ExploreCoverageDigest`]s)
/// into one authoritative campaign [`ExploreReport`], deduplicating failure groups,
/// unioning probes and coverage sets, merging properties/guidance, and optionally
/// emitting a merged HTML scorecard and reproducer file.
pub fn merge_explore_reports(
    reports: &[ExploreReport],
    coverage_digests: &[ExploreCoverageDigest],
    report_html: Option<&Path>,
    repro_out: Option<&Path>,
    shard_repro_paths: &[PathBuf],
) -> Result<ExploreReport> {
    if reports.is_empty() {
        bail!("merge_explore_reports requires at least one shard report");
    }
    if let Some(html_path) = report_html {
        crate::scorecard::preflight_scorecard_path(html_path)?;
    }

    // Order shards deterministically by `(shard_index, original_position)`.
    let mut order: Vec<usize> = (0..reports.len()).collect();
    order.sort_by_key(|&i| (reports[i].shard_index.unwrap_or(i), i));

    let first = &reports[order[0]];
    let name = first.name.clone();
    let mode = first.mode.clone();
    let warm_ms = first.warm_ms;
    let warm_until_signal = first.warm_until_signal.clone();
    let quiesce_ms = first.quiesce_ms;
    let strict_properties = reports.iter().any(|r| r.strict_properties);
    let warm_cache_hit = reports.iter().any(|r| r.warm_cache_hit);

    let mut workers = 0usize;
    let mut boot_ms_weighted = 0.0f64;
    let mut elapsed_ms = 0u64;
    let mut minimize_ms = 0u64;
    let mut record_ms = 0u64;
    let mut total_branches = 0usize;
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut errors = 0usize;
    let mut rewind_weighted = 0.0f64;
    let mut branch_weighted = 0.0f64;
    let mut edge_pauses = 0u64;
    let mut sched_fuzz_events = 0u64;
    let mut syscalls_dropped = 0u64;
    let mut probes_set: BTreeSet<String> = BTreeSet::new();
    let mut all_known_probes: BTreeSet<String> = BTreeSet::new();
    let mut max_probes: BTreeMap<String, u64> = BTreeMap::new();
    let mut max_probes_sum: BTreeMap<String, u64> = BTreeMap::new();
    let mut guidance: BTreeMap<String, GuidanceSummary> = BTreeMap::new();
    let mut properties: BTreeMap<String, PropertySummary> = BTreeMap::new();
    let mut sancov = RegionStats::default();
    let mut failure_group_index: HashMap<String, usize> = HashMap::new();
    let mut failure_groups: Vec<FailureGroup> = Vec::new();
    let mut first_failure: Option<BranchOutcome> = None;
    let mut first_failure_ms: Option<u64> = None;
    let mut minimized_failure: Option<MinimizedFailure> = None;
    let mut first_error: Option<BranchOutcome> = None;
    let mut recorded_run_id: Option<String> = None;
    let mut aborted_reason: Option<String> = None;
    let mut outcomes: Vec<BranchOutcome> = Vec::new();
    let mut corpus: Vec<CorpusEntry> = Vec::new();
    let mut growth: Vec<GrowthPoint> = Vec::new();

    let mut max_features = 0usize;
    let mut max_points = 0usize;
    let mut max_buggify_sites = 0usize;
    let mut max_cross_node_pairs = 0usize;
    let mut max_probe_orders = 0usize;
    let mut max_state_features = 0usize;
    let mut max_cross_node_state_pairs = 0usize;
    let mut max_switch_features = 0usize;
    let mut max_syscall_features = 0usize;
    let mut corpus_loaded = 0usize;
    let mut corpus_dropped = 0usize;

    for &idx in &order {
        let r = &reports[idx];
        workers = workers.saturating_add(r.workers);
        boot_ms_weighted += r.boot_ms * (r.workers.max(1) as f64);
        elapsed_ms = elapsed_ms.max(r.elapsed_ms);
        minimize_ms = minimize_ms.max(r.minimize_ms);
        record_ms = record_ms.max(r.record_ms);
        total_branches = total_branches.saturating_add(r.total_branches);
        passed = passed.saturating_add(r.passed);
        failed = failed.saturating_add(r.failed);
        errors = errors.saturating_add(r.errors);
        rewind_weighted += r.avg_rewind_ms * (r.total_branches as f64);
        branch_weighted += r.avg_branch_ms * (r.total_branches as f64);
        edge_pauses = edge_pauses.saturating_add(r.edge_pauses);
        sched_fuzz_events = sched_fuzz_events.saturating_add(r.sched_fuzz_events);
        syscalls_dropped = syscalls_dropped.max(r.syscalls_dropped);

        for p in &r.probes {
            probes_set.insert(p.clone());
            all_known_probes.insert(p.clone());
        }
        for p in &r.unreached_probes {
            all_known_probes.insert(p.clone());
        }
        for (k, &v) in &r.max_probes {
            max_probes
                .entry(k.clone())
                .and_modify(|cur| *cur = (*cur).max(v))
                .or_insert(v);
        }
        if !r.max_probes_sum.is_empty() {
            for (k, &v) in &r.max_probes_sum {
                max_probes_sum
                    .entry(k.clone())
                    .and_modify(|cur| *cur = cur.saturating_add(v))
                    .or_insert(v);
            }
        } else {
            for o in &r.outcomes {
                for (k, &v) in &o.max_probes {
                    max_probes_sum
                        .entry(k.clone())
                        .and_modify(|cur| *cur = cur.saturating_add(v))
                        .or_insert(v);
                }
            }
        }
        corpus_loaded = corpus_loaded.saturating_add(r.corpus_loaded);
        corpus_dropped = corpus_dropped.saturating_add(r.corpus_dropped);
        for (k, g) in &r.guidance {
            guidance
                .entry(k.clone())
                .and_modify(|cur| {
                    let better = if g.maximize {
                        g.best_value > cur.best_value
                    } else {
                        g.best_value < cur.best_value
                    };
                    if better {
                        cur.best_value = g.best_value;
                    }
                    cur.hits = cur.hits.saturating_add(g.hits);
                })
                .or_insert_with(|| g.clone());
        }
        for (k, p) in &r.properties {
            properties
                .entry(k.clone())
                .and_modify(|cur| {
                    cur.must_hit |= p.must_hit;
                    cur.registered |= p.registered;
                    cur.hits = cur.hits.saturating_add(p.hits);
                    cur.true_hits = cur.true_hits.saturating_add(p.true_hits);
                    cur.false_hits = cur.false_hits.saturating_add(p.false_hits);
                    cur.inconclusive_hits = cur.inconclusive_hits.saturating_add(p.inconclusive_hits);
                    cur.branches_hit = cur.branches_hit.saturating_add(p.branches_hit);
                    cur.branches_true = cur.branches_true.saturating_add(p.branches_true);
                    cur.branches_false = cur.branches_false.saturating_add(p.branches_false);
                    cur.branches_inconclusive =
                        cur.branches_inconclusive.saturating_add(p.branches_inconclusive);
                })
                .or_insert_with(|| p.clone());
        }

        sancov.sites_full = sancov.sites_full.max(r.sancov.sites_full);
        sancov.names_full = sancov.names_full.max(r.sancov.names_full);
        sancov.sancov_modules = sancov.sancov_modules.max(r.sancov.sancov_modules);
        sancov.sancov_partial = sancov.sancov_partial.max(r.sancov.sancov_partial);
        sancov.sancov_lost = sancov.sancov_lost.max(r.sancov.sancov_lost);
        sancov.modules_full = sancov.modules_full.max(r.sancov.modules_full);
        sancov.events_dropped = sancov.events_dropped.max(r.sancov.events_dropped);

        for fg in &r.failure_groups {
            if let Some(&gidx) = failure_group_index.get(&fg.signature) {
                failure_groups[gidx].merge_shard(fg);
            } else {
                let gidx = failure_groups.len();
                failure_group_index.insert(fg.signature.clone(), gidx);
                failure_groups.push(fg.clone());
            }
        }
        if let Some(ff) = &r.first_failure {
            let replace = match first_failure_ms {
                None => true,
                Some(cur_ms) => r.first_failure_ms.unwrap_or(ff.at_ms) < cur_ms,
            };
            if replace {
                first_failure = Some(ff.clone());
                first_failure_ms = Some(r.first_failure_ms.unwrap_or(ff.at_ms));
            }
        }
        if minimized_failure.is_none() && r.minimized_failure.is_some() {
            minimized_failure = r.minimized_failure.clone();
        }
        if first_error.is_none() && r.first_error.is_some() {
            first_error = r.first_error.clone();
        }
        if recorded_run_id.is_none() && r.recorded_run_id.is_some() {
            recorded_run_id = r.recorded_run_id.clone();
        }
        // Legacy reports may have no explicit abort. Preserve it at the
        // shard boundary before summing counts or re-evaluating properties.
        if aborted_reason.is_none() {
            aborted_reason = r.aborted_reason.clone().or_else(|| {
                (r.total_branches == 0).then(|| NO_BRANCH_COMPLETED.into())
            });
        }

        max_features = max_features.max(r.features);
        max_points = max_points.max(r.points);
        max_buggify_sites = max_buggify_sites.max(r.buggify_sites);
        max_cross_node_pairs = max_cross_node_pairs.max(r.cross_node_pairs);
        max_probe_orders = max_probe_orders.max(r.probe_orders);
        max_state_features = max_state_features.max(r.state_features);
        max_cross_node_state_pairs = max_cross_node_state_pairs.max(r.cross_node_state_pairs);
        max_switch_features = max_switch_features.max(r.switch_features);
        max_syscall_features = max_syscall_features.max(r.syscall_features);

        outcomes.extend(r.outcomes.iter().cloned());
        corpus.extend(r.corpus.iter().cloned().map(|mut entry| {
            entry.new_edge_count = entry.new_edge_count.max(entry.new_edges.len());
            entry
        }));
        growth.extend(r.growth.iter().cloned());
    }

    let (
        features,
        points,
        buggify_sites,
        cross_node_pairs,
        probe_orders,
        state_features,
        cross_node_state_pairs,
        switch_features,
        syscall_features,
    ) = if !coverage_digests.is_empty() {
        let mut merged_points: BTreeMap<u64, u8> = BTreeMap::new();
        let mut merged_syscalls: BTreeSet<u64> = BTreeSet::new();
        let mut merged_states: BTreeSet<u64> = BTreeSet::new();
        let mut merged_state_pairs: BTreeSet<u64> = BTreeSet::new();
        let mut merged_pairs: BTreeSet<u64> = BTreeSet::new();
        let mut merged_probe_orders: BTreeSet<u64> = BTreeSet::new();
        let mut merged_switches: BTreeSet<u64> = BTreeSet::new();
        let mut merged_buggify: BTreeSet<u64> = BTreeSet::new();
        for d in coverage_digests {
            for &(ph, mask) in &d.point_buckets {
                merged_points
                    .entry(ph)
                    .and_modify(|m| *m |= mask)
                    .or_insert(mask);
            }
            merged_syscalls.extend(d.syscall_hashes.iter().copied());
            merged_states.extend(d.state_hashes.iter().copied());
            merged_state_pairs.extend(d.cross_node_state_pair_hashes.iter().copied());
            merged_pairs.extend(d.cross_node_pair_hashes.iter().copied());
            merged_probe_orders.extend(d.probe_order_hashes.iter().copied());
            merged_switches.extend(d.switch_sig_hashes.iter().copied());
            merged_buggify.extend(d.buggify_site_hashes.iter().copied());
        }
        let exact_points = merged_points.len();
        let exact_features: usize = merged_points
            .values()
            .map(|m| m.count_ones() as usize)
            .sum();
        (
            exact_features.max(max_features),
            exact_points.max(max_points),
            merged_buggify.len().max(max_buggify_sites),
            merged_pairs.len().max(max_cross_node_pairs),
            merged_probe_orders.len().max(max_probe_orders),
            merged_states.len().max(max_state_features),
            merged_state_pairs.len().max(max_cross_node_state_pairs),
            merged_switches.len().max(max_switch_features),
            merged_syscalls.len().max(max_syscall_features),
        )
    } else {
        (
            max_features,
            max_points.max(probes_set.len()),
            max_buggify_sites,
            max_cross_node_pairs,
            max_probe_orders,
            max_state_features,
            max_cross_node_state_pairs,
            max_switch_features,
            max_syscall_features,
        )
    };

    growth.sort_by_key(|g| (g.at_ms, g.branches));
    let boot_ms = if workers > 0 {
        boot_ms_weighted / workers as f64
    } else {
        0.0
    };
    let avg_rewind_ms = if total_branches > 0 {
        rewind_weighted / total_branches as f64
    } else {
        0.0
    };
    let avg_branch_ms = if total_branches > 0 {
        branch_weighted / total_branches as f64
    } else {
        0.0
    };
    let branches_per_sec = if elapsed_ms > 0 {
        total_branches as f64 / (elapsed_ms as f64 / 1000.0)
    } else {
        0.0
    };

    let unreached_probes: Vec<String> = all_known_probes
        .into_iter()
        .filter(|p| !probes_set.contains(p))
        .collect();
    let probes: Vec<String> = probes_set.into_iter().collect();
    let unmet_properties = compute_unmet_properties(&properties);
    let properties_failed = strict_properties && !unmet_properties.is_empty();
    let interrupted_audits: Vec<_> = order
        .iter()
        .flat_map(|&i| reports[i].interrupted_audits.clone())
        .collect();
    let interrupted_interventions: Vec<_> = order
        .iter()
        .flat_map(|&i| reports[i].interrupted_interventions.clone())
        .collect();
    let alternatives: Vec<_> = order
        .iter()
        .flat_map(|&i| reports[i].alternatives.clone())
        .collect();
    // Copy the winning shard's reproducer artifact when `--repro-out` is requested.
    let mut reproducer_path: Option<String> = None;
    if let Some(dst) = repro_out {
        let candidate = shard_repro_paths
            .iter()
            .find(|p| p.is_file())
            .cloned()
            .or_else(|| {
                order
                    .iter()
                    .filter_map(|&i| reports[i].reproducer_path.as_deref())
                    .map(PathBuf::from)
                    .find(|p| p.is_file())
            });
        if let Some(src) = candidate {
            let repro = MinimizedReproducer::load(&src)?;
            write_reproducer_atomic(dst, &repro)?;
            reproducer_path = Some(dst.display().to_string());
        }
    } else {
        reproducer_path = order
            .iter()
            .filter_map(|&i| reports[i].reproducer_path.clone())
            .next();
    }

    let mut merged = ExploreReport {
        interrupted_audits,
        interrupted_interventions,
        alternatives,
        name,
        mode,
        workers,
        warm_ms,
        warm_until_signal,
        quiesce_ms,
        warm_cache_hit,
        boot_ms,
        elapsed_ms,
        minimize_ms,
        record_ms,
        branches_per_sec,
        total_branches,
        passed,
        failed,
        features,
        points,
        corpus_size: corpus.len(),
        probes,
        max_probes,
        max_probes_sum,
        guidance,
        properties,
        unmet_properties,
        strict_properties,
        properties_failed,
        verdict: String::new(),
        edge_pauses,
        sched_fuzz_events,
        buggify_sites,
        trigger_probes: reports
            .iter()
            .flat_map(|r| r.trigger_probes.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        trigger_forks: reports.iter().map(|r| r.trigger_forks).sum(),
        probe_orders,
        order_forks: reports.iter().map(|r| r.order_forks).sum(),
        cross_node_pairs,
        state_features,
        cross_node_state_pairs,
        switch_features,
        syscall_features,
        syscalls_dropped,
        unreached_probes,
        sancov,
        avg_rewind_ms,
        avg_branch_ms,
        first_failure,
        first_failure_ms,
        minimized_failure,
        failure_groups,
        errors,
        first_error,
        aborted_reason,
        reproducer_path,
        recorded_run_id,
        report_html_path: None,
        report_html_error: None,
        shard_index: None,
        shard_count: (reports.len() > 1).then_some(reports.len()),
        coverage_digest_path: None,
        corpus_loaded,
        corpus_dropped,
        corpus_out_path: None,
        growth,
        corpus,
        outcomes,
    };
    merged.finalize_verdict();

    if let Some(html_path) = report_html {
        match crate::scorecard::write_campaign_scorecard_html_atomic(html_path, &merged) {
            Ok(()) => {
                merged.report_html_path = Some(html_path.display().to_string());
            }
            Err(err) => {
                merged.report_html_error = Some(err.to_string());
            }
        }
    }
    Ok(merged)
}

/// Computes the worker-side execution deadline from the per-branch
/// `wall_timeout_ms` and the search-wide `CLOCK_MONOTONIC` nanosecond cutoff
/// `budget_deadline_mono_ns`.
///
/// Enforcing the monotonic cutoff directly in the worker process ensures IPC
/// serialization, pipe buffering, and worker descheduling cannot extend the
/// global `time_budget`. Returns `None` once `now_mono_ns >= budget_deadline_mono_ns`,
/// `Some((deadline, true))` when `budget_deadline_mono_ns` caps the branch
/// sooner than `wall_timeout_ms`, and `Some((deadline, false))` when
/// `wall_timeout_ms` (or unbounded execution) governs the branch.
fn effective_worker_deadline(
    wall_timeout_ms: Option<u64>,
    budget_deadline_mono_ns: Option<u64>,
    now_mono_ns: u64,
    started: Instant,
) -> Option<(Option<Instant>, bool)> {
    let wall_dur = wall_timeout_ms.map(Duration::from_millis);
    let Some(dl_mono) = budget_deadline_mono_ns else {
        return Some((wall_dur.map(|d| started + d), false));
    };
    let rem_ns = dl_mono.saturating_sub(now_mono_ns);
    if rem_ns == 0 {
        return None;
    }
    let rem_dur = Duration::from_nanos(rem_ns);
    match wall_dur {
        Some(w) if w <= rem_dur => Some((Some(started + w), false)),
        _ => Some((Some(started + rem_dur), true)),
    }
}

/// Strips the synthetic host wall-timeout reason from a branch interrupted by
/// the global `time_budget`. Returns `true` if no independent guest failures
/// remain (so the incomplete trial should be discarded), or `false` if a real
/// assertion/exit failure was already observed and must be kept (with
/// `budget_cutoff = true` so reproduction and minimization match it cleanly).
fn discard_budget_only_timeout(outcome: &mut BranchOutcome) -> bool {
    outcome
        .failure_reasons
        .retain(|reason| reason != crate::cluster::CLUSTER_WALL_TIMEOUT_REASON);
    if outcome.failure_reasons.is_empty() {
        true
    } else {
        outcome.passed = false;
        outcome.budget_cutoff = true;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_branch_discarded_at_the_cutoff_leaves_its_open_properties() {
        let cfg = config(ExploreMode::Guided);
        let mut search = Search::new(&cfg, 0, 1, 1);
        let property = |kind, open: u64| PropertyBranchObs {
            kind,
            must_hit: true,
            registered: true,
            hits: 1,
            true_hits: 0,
            false_hits: 0,
            inconclusive_hits: open,
        };
        use falsim_trace::sdk::PropertyKind::{Ltl, Sometimes};
        search.note_undecided(&[
            ("open".into(), property(Ltl, 1)),
            ("seen".into(), property(Sometimes, 0)),
        ]);
        assert_eq!(search.properties.len(), 1);
        let open = &search.properties["open"];
        assert_eq!((open.inconclusive_hits, open.branches_inconclusive), (1, 1));
    }

    #[test]
    fn read_frame_rejects_non_protocol_stdout() {
        let mut garbage: &[u8] = b"not an explore frame\n";
        let err = read_frame::<_, ExploreResp>(&mut garbage)
            .err()
            .expect("must reject non-protocol stdout");
        assert!(
            err.to_string().contains("invalid explore worker IPC magic"),
            "{err}"
        );
    }

    #[test]
    fn write_and_read_frame_roundtrip() {
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            &ExploreResp::Ready {
                root_ns: 50_000_000,
                root_step: 42,
                boot_ms: 120,
                operation_seeds: None,
                root_guidance: Vec::new(),
                root_properties: Vec::new(),
                root_edge_pauses: 0,
                root_sched_fuzz_events: 0,
            },
        )
        .expect("writing a frame");
        let mut slice = buf.as_slice();
        assert!(matches!(
            read_frame::<_, ExploreResp>(&mut slice).expect("reading a frame"),
            Some(ExploreResp::Ready {
                root_ns: 50_000_000,
                root_step: 42,
                boot_ms: 120,
                ..
            })
        ));
    }

    /// The worker's results cross the pipe as bincode, which has no field
    /// names: every field must be written, empty or not, for the frame to
    /// read back.
    #[test]
    fn run_results_round_trip_through_the_worker_pipe() {
        let mut errored = BranchOutcome::errored(
            vec![LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 5,
                seed: 1,
                schedule: 2,
                buggify: true,
                nemesis: false,
                force_buggify: Vec::new(),
                faults: Vec::new(),
                delayed_faults: Vec::new(),
            }],
            "cluster scheduler made no progress".into(),
        );
        errored.at_ms = 7;
        let mut forced = result(&[(feature(3), 9)], 10);
        forced.coverage.max_values.push((0, 77, 42, 8));
        forced.outcome.lineage = vec![LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: Some(vec![serde_json::json!({"put": [12, "abc"]}).into()]),
            from_ns: 1,
            seed: 2,
            schedule: 3,
            buggify: true,
            nemesis: true,
            force_buggify: vec![(42, true)],
            faults: vec![
                BranchFault::Partition {
                    groups: vec![vec![0], vec![1, 2]],
                },
                BranchFault::AsymmetricPartition {
                    blocked: vec![(0, 1)],
                },
                BranchFault::Heal,
                BranchFault::Pause { node: 1 },
            ],
            delayed_faults: vec![
                (100_000_000, BranchFault::Heal),
                (100_000_000, BranchFault::Resume { node: 1 }),
            ],
        }];
        forced.trace = Some(RunTrace {
            reached_fork_boundary: true,
            actual_fork_ns: 10_000_000,
            probes: vec![(10_000_000, 0, "p".into(), 1)],
            edges: vec![(0, 1, 2)],
            nemesis_faults: Vec::new(),
            net_events: vec![
                TracedNetEvent {
                    ns: 10_000_000,
                    fingerprint: 0x1111,
                    summary: "partition".into(),
                    frame_hash: None,
                },
                TracedNetEvent {
                    ns: 11_000_000,
                    fingerprint: 0x2222,
                    summary: "tx".into(),
                    frame_hash: Some(0xdeadbeef),
                },
            ],
            console_lines: vec![TracedLogLine {
                at_ns: 10_500_000,
                node: 0,
                line: "hello".into(),
                line_hash: 0x1234,
                truncated: false,
            }],
            probes_truncated: false,
            edges_truncated: false,
            net_truncated: false,
            log_truncated: false,
        });
        let mut budget_cut = forced.clone();
        budget_cut.outcome.passed = false;
        budget_cut.outcome.budget_cutoff = true;
        budget_cut.outcome.failure_reasons = vec!["node n0: failed assertion x".into()];
        for run in [
            RunResult {
                alternatives: Default::default(),
                outcome: errored,
                coverage: RunCoverage::default(),
                trace: None,
                executed_steps: Some(1),
                source_inputs: Vec::new(),
            },
            forced,
            budget_cut,
        ] {
            let mut buf = Vec::new();
            write_frame(&mut buf, &ExploreResp::Run(Box::new(Ok(run.clone()))))
                .expect("writing a frame");
            let Some(ExploreResp::Run(back)) =
                read_frame::<_, ExploreResp>(&mut buf.as_slice()).expect("reading a frame")
            else {
                panic!("not a run frame");
            };
            let back = (*back).expect("a run");
            assert_eq!(back.outcome.lineage, run.outcome.lineage);
            assert_eq!(back.outcome.budget_cutoff, run.outcome.budget_cutoff);
            assert_eq!(back.outcome.error, run.outcome.error);
            assert_eq!(back.coverage.features, run.coverage.features);
            assert_eq!(back.coverage.max_values, run.coverage.max_values);
            assert_eq!(
                back.trace.as_ref().map(|t| &t.net_events),
                run.trace.as_ref().map(|t| &t.net_events)
            );
        }
        for deadline in [None, Some(123_456_789)] {
            let mut buf = Vec::new();
            write_frame(
                &mut buf,
                &ExploreReq::Run {
                    plan: Default::default(),
                    steps: vec![(0, "{}".into())],
                    sample_ns: Some(1_000_000),
                    sancov_seen: true,
                    wall_timeout_ms: Some(5_000),
                    budget_deadline_mono_ns: deadline,
                    capture_trace_from_ns: Some(500),
                    trigger_probes: Vec::new(),
                    trigger_window: None,
                },
            )
            .expect("writing req frame");
            let Some(ExploreReq::Run {
                budget_deadline_mono_ns,
                capture_trace_from_ns,
                ..
            }) = read_frame::<_, ExploreReq>(&mut buf.as_slice()).expect("reading req frame")
            else {
                panic!("not a run req frame");
            };
            assert_eq!(budget_deadline_mono_ns, deadline);
            assert_eq!(capture_trace_from_ns, Some(500));
        }
        for (eb, mask) in [
            (EdgeBuckets::Presence, vec![true, false]),
            (EdgeBuckets::Afl, Vec::new()),
        ] {
            let mut buf = Vec::new();
            write_frame(
                &mut buf,
                &ExploreReq::Init {
                    nodes: Vec::new(),
                    network_json: "{}".into(),
                    stop_when: StopWhen::All,
                    max_virtual_ns: Some(10_000),
                    stop_at_step: None,
                    slice_ns: 1_000,
                    root_until_ns: 500,
                    warm_until_signal: None,
                    edge_buckets: eb,
                    edge_node_mask: mask.clone(),
                    warm_root: None,
                    save_warm_root: None,
                    pin_cpu: None,
                },
            )
            .expect("writing init frame");
            let Some(ExploreReq::Init {
                edge_buckets,
                edge_node_mask,
                ..
            }) = read_frame::<_, ExploreReq>(&mut buf.as_slice()).expect("reading init frame")
            else {
                panic!("not an init req frame");
            };
            assert_eq!(edge_buckets, eb);
            assert_eq!(edge_node_mask, mask);
        }
    }

    fn config(mode: ExploreMode) -> SearchConfig {
        SearchConfig {
            mode,
            max_branches: 100,
            time_budget: None,
            base_seed: 9,
            template: BranchConfig {
                buggify_enabled: true,
                ..BranchConfig::default()
            },
            sample_ns: Some(1_000_000),
            stop_on_failure: true,
            max_failure_groups: None,
            abort_on_systematic_failure: false,
            wall_timeout: None,
            edge_pause_adaptive: false,
            base_edge_pause_ppm: 0,
            seed_lineages: Vec::new(),
            seed_dropped: 0,
            trigger_probes: Vec::new(),
        }
    }

    fn result(features: &[(Feature, u64)], end_ns: u64) -> RunResult {
        RunResult {
            alternatives: Default::default(),
            outcome: BranchOutcome {
                interventions: Vec::new(),
                seed: 0,
                schedule: 0,
                passed: true,
                stop: ClusterStop::Completed,
                cluster_ns: end_ns,
                cluster_step: 0,
                wall_ms: 0,
                rewind_us: 0,
                pages_rewritten: 0,
                failure_reasons: Vec::new(),
                depth: 0,
                lineage: Vec::new(),
                features: features.len(),
                new_features: 0,
                corpus_entry: None,
                at_ms: 0,
                budget_cutoff: false,
                error: None,
                max_probes: BTreeMap::new(),
            },
            coverage: RunCoverage {
                features: features.to_vec(),
                ..RunCoverage::default()
            },
            trace: None,
            executed_steps: None,
            source_inputs: Vec::new(),
        }
    }

    #[test]
    fn shared_choice_reports_keep_one_owner_and_ignore_prefix_triggers() {
        let cfg = config(ExploreMode::Guided);
        let mut search = Search::new(&cfg, 0, 2, 2);
        let job = search.next_job().unwrap();
        let mut run = result(&[(feature(3), 10)], 200);
        run.outcome.stop = ClusterStop::MaxVirtualTime;
        run.alternatives.virtual_endpoint = true;
        run.coverage.trigger_hits.push((0, 3, 1, 10));
        run.alternatives.choices.push(Choice {
            node: 0,
            at_ns: 100,
            index: 1,
            value: serde_json::json!("second").into(),
            menu_hash: "a".repeat(64),
            checkpoint: "b".repeat(64),
        });
        run.alternatives.menus.push((
            0,
            vec![
                serde_json::json!("first").into(),
                serde_json::json!("second").into(),
            ],
        ));
        search
            .alternatives
            .observe(1, &job.lineage, &run.alternatives, None);
        search.take_on(0, job, run);
        assert!(search.trigger_frontier.is_empty());
        assert_eq!(search.alternatives.reports.len(), 1);
        assert_eq!(search.alternatives.reports[0].missing, [0]);
        assert_eq!(search.alternatives.reserved(), 1);
        assert!(search.alternatives.next(0).is_none());
        let sibling = search.alternatives.next(1).unwrap();
        assert_eq!(sibling.lineage[0].alternatives[0].index, 0);
        let mut other = result(&[], 200);
        other.outcome.stop = ClusterStop::MaxVirtualTime;
        other.outcome.passed = false;
        other
            .outcome
            .failure_reasons
            .push("failed assertion".into());
        other.alternatives.virtual_endpoint = true;
        other
            .alternatives
            .choices
            .clone_from(&sibling.lineage[0].alternatives);
        search.take_on(1, sibling, other);
        let report = &search.alternatives.reports[0];
        assert!(report.missing.is_empty());
        assert_eq!(report.choices[0].failed, 1);
        assert_eq!(report.choices[1].passed, 1);
    }

    #[test]
    fn empty_direct_seed_is_dropped_before_scheduling() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.seed_lineages.push(vec![]);
        let mut search = Search::new(&cfg, 0, 1, 1);
        assert_eq!(search.corpus_dropped, 1);
        assert!(!search.next_job().unwrap().lineage.is_empty());
    }

    #[test]
    fn pre_choice_hits_cannot_fill_the_continuation_sample() {
        let mut observed = alternatives::Observed::default();
        observed.choices.push(Choice {
            node: 0,
            at_ns: 1000,
            index: 0,
            value: serde_json::json!(0).into(),
            menu_hash: "a".repeat(64),
            checkpoint: "b".repeat(64),
        });
        let candidates = (0..512).map(|i| (0, i, 1, i)).chain([(0, 42, 1, 1001)]);
        let selected = select_bounded_trigger_hits(
            candidates,
            observed.trigger_window((0, 2000)),
            MAX_TRIGGER_HITS_PER_RUN,
        );
        assert_eq!(selected, [(0, 42, 1, 1001)]);
    }

    fn feature(probe: u16) -> Feature {
        Feature {
            node: 0,
            point: Point::Probe(u64::from(probe)),
            bucket: 1,
        }
    }

    #[test]
    fn explicit_choices_need_no_coverage_and_keep_their_worker_and_inputs() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 4;
        let seeds = operations::Seeds::parse("[[1,2]]").unwrap();
        let mut search = Search::new_with_disks(&cfg, 0, 2, 1, vec![], Some(&seeds));
        let root = search.next_job().unwrap();
        let mut first = result(&[], 100);
        let values = vec![
            Operation::from(serde_json::json!("A")),
            Operation::from(serde_json::json!("B")),
        ];
        first.alternatives.menus.push((0, values.clone()));
        first.alternatives.choices.push(Choice {
            at_ns: 50,
            node: 0,
            index: 0,
            value: values[0].clone(),
            checkpoint: "a".repeat(64),
            menu_hash: "b".repeat(64),
        });
        let mut a = search.take_on(1, root, first);
        assert!(search.alternatives.next(0).is_none());
        let sibling = search.next_job_in_burst(1, &mut None, 1).unwrap();
        assert!(sibling.resume);
        let mut second = result(&[], 100);
        second.alternatives.choices = sibling.lineage[0].alternatives.clone();
        let mut b = search.take_on(1, sibling, second);
        assert_eq!(search.corpus.len(), 2);
        assert_eq!(a.seed, b.seed);
        assert!(search.alternatives.reports[0].missing.is_empty());
        for expected in [&a, &b] {
            let child = search.next_job().unwrap();
            assert_eq!(child.lineage[0], expected.lineage[0]);
            assert!(child.lineage[1].from_ns >= 50);
        }
        for outcome in [&mut a, &mut b] {
            outcome.passed = false;
            outcome.failure_reasons.push("same assertion".into());
        }
        assert!(!outcome_matches_failure(&a, &b));
        assert_eq!(group_failures(&[a, b]).len(), 2);
    }

    #[test]
    fn operation_input_is_part_of_the_cached_prefix() {
        let cfg = config(ExploreMode::Guided);
        let seeds = operations::Seeds::parse("[[1,2]]").unwrap();
        let mut s = Search::new_with_disks(&cfg, 50, 1, 1, vec![], Some(&seeds));
        let mut lineage = s.next_job().unwrap().lineage;
        lineage.push(s.fresh_step(100));
        lineage[0].faults.push(BranchFault::Heal);
        lineage[0].force_buggify.push((42, true));
        let raw = |steps: &[LineageStep]| {
            s.steps(steps)
                .into_iter()
                .map(|(at, b)| (at, serde_json::to_string(&b).unwrap()))
                .collect::<Vec<_>>()
        };
        let original = raw(&lineage);
        let cached = [ForkMeta {
            prefix: &original[..1],
            requested_at_ns: 100,
            cluster_ns: 100,
        }];
        assert_eq!(select_best_fork(&cached, &original), Some((0, 1)));
        lineage[0].operations.as_mut().unwrap().reverse();
        assert_eq!(select_best_fork(&cached, &raw(&lineage)), None);
        let release = &s.steps(&lineage)[0].1;
        assert_eq!(release.force_buggify, [(42, true)]);
        assert!(
            matches!(&release.faults[..], [FaultKind::ControlRelease { body, .. }, FaultKind::Heal]
            if body == b"[2,1]")
        );
        lineage[0].operations = Some(vec![]);
        assert!(matches!(&s.steps(&lineage)[0].1.faults[0],
            FaultKind::ControlRelease { body, .. } if body == b"[]"));
    }

    #[test]
    fn operations_follow_protocol_feedback_and_survive_corpus_reload() {
        let mut cfg = config(ExploreMode::Guided);
        let seeds = operations::Seeds::parse(r#"[[{"Put":42},"Read"]]"#).unwrap();
        let mut s = Search::new_with_disks(&cfg, 50, 1, 1, vec![], Some(&seeds));
        let root = s.next_job().unwrap();
        let state = Feature {
            point: Point::State { slot: 1, value: 7 },
            ..feature(1)
        };
        let input = root.lineage[0].operations.clone();
        s.take(root, result(&[(state, 80)], 100));
        let mut changed = false;
        let mut inherited = false;
        for _ in 0..32 {
            let job = s.next_job().unwrap();
            let lineage = &job.lineage;
            operations::validate_lineage(lineage, true).unwrap();
            assert!(matches!(job.target, Some(Target::Feature(f)) if f == state));
            if lineage[0].operations != input {
                assert!(job.parent.is_none());
                changed = true;
            } else if job.parent == Some(0) {
                inherited = true;
            }
            let steps = s.steps(lineage);
            assert!(
                matches!(&steps[0].1.faults[0], FaultKind::ControlRelease { body, .. }
                if *body == serde_json::to_vec(&lineage[0].operations).unwrap())
            );
        }
        assert!(changed && inherited);
        let entries = s.finish().persisted_entries;
        let mut corpus = PersistedCorpus {
            format_version: PERSISTED_CORPUS_VERSION,
            root_ns: 50,
            node_count: 1,
            base_cluster_id: "cluster".into(),
            spec_name: "case".into(),
            buggify_sites: vec![],
            entries,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("corpus.json");
        // Stale, higher-ranked roots must neither take the two import slots
        // nor reserve the fresh schedule (10, 1).
        let mut stale_entry = corpus.entries[0].clone();
        stale_entry.depth += 1;
        stale_entry.lineage[0].operations = Some(vec![serde_json::json!("Removed").into()]);
        corpus.entries.push(stale_entry.clone());
        stale_entry.lineage[0].operations = None;
        corpus.entries.push(stale_entry);
        corpus.entries[0].lineage[0].seed = 99;
        corpus.write_atomic(&file).unwrap();
        let loaded = PersistedCorpus::load_for_explore_with_disks(
            &file,
            90,
            1,
            &[],
            &cfg.template,
            false,
            Some(&seeds),
        );
        assert_eq!(loaded.dropped, 2);
        let selected = select_seeds_for_shard(loaded.lineages, None, 4);
        assert_eq!(selected.len(), 1);
        let saved = selected[0].clone();
        assert_eq!(saved[0].seed, 99);
        assert_eq!(saved[0].from_ns, 90);
        assert_eq!(saved[0].operations, input);
        let mut missing = saved.clone();
        missing[0].operations = None;
        missing[0].seed = 10;
        cfg.seed_lineages = vec![
            saved.clone(),
            missing,
            vec![saved[0].clone(), saved[0].clone()],
        ];
        let mut resumed = Search::new_with_disks(&cfg, 90, 1, 1, vec![], Some(&seeds));
        assert_eq!(resumed.corpus_dropped, 2);
        let fresh = resumed.next_job().unwrap();
        assert!(!fresh.is_seed);
        assert_eq!((fresh.lineage[0].seed, fresh.lineage[0].schedule), (10, 1));
        let imported = resumed.next_job().unwrap();
        assert!(imported.is_seed);
        assert_eq!(imported.lineage, saved);
        let changed = operations::Seeds::parse("[[42]]").unwrap();
        let stale = Search::new_with_disks(&cfg, 90, 1, 1, vec![], Some(&changed));
        assert_eq!(stale.corpus_dropped, 3);
        assert!(stale.reserved_roots.is_empty());
        let ordinary = Search::new(&cfg, 90, 1, 1);
        assert_eq!(ordinary.corpus_dropped, 2);
        assert_eq!(ordinary.reserved_roots, HashSet::from([(10, 1)]));
    }

    #[test]
    fn trigger_shots_reuse_the_observed_operations_even_at_the_root() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.base_seed = 2;
        cfg.template.nemesis = Some(NemesisConfig {
            crash_prob_ppm: 1,
            max_crashed: 1,
            eligible_nodes: vec![0],
            ..NemesisConfig::default()
        });
        let seeds = operations::Seeds::parse(r#"[["Commit"]]"#).unwrap();
        let mut s = Search::new_with_disks(&cfg, 50, 1, 1, vec![], Some(&seeds));
        let root = s.next_job().unwrap();
        let mut run = result(&[(feature(1), 50)], 100);
        run.coverage.trigger_hits.push((0, 42, 1, 50));
        s.take(root, run);
        for at in [51, 50] {
            let shot = s.next_job().unwrap();
            assert!(matches!(shot.target, Some(Target::Trigger(_))));
            assert_eq!(shot.parent, Some(0));
            assert_eq!(
                shot.lineage[0].operations.as_ref(),
                Some(&seeds.sequences[0])
            );
            let step = shot.lineage.last().unwrap();
            assert_eq!(step.from_ns, at);
            assert_eq!(step.faults, [BranchFault::Crash { node: 0 }]);
            operations::validate_lineage(&shot.lineage, true).unwrap();
        }
    }

    #[test]
    fn order_jobs_reuse_the_observed_operations_even_at_the_root() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.base_seed = 2;
        let seeds = operations::Seeds::parse(r#"[["Write","Read"]]"#).unwrap();
        let mut s = Search::new_with_disks(&cfg, 50, 1, 2, vec![], Some(&seeds));
        let root = s.next_job().unwrap();
        let mut run = result(&[(feature(1), 50)], 100);
        let mut trace = order::Trace::default();
        trace.record(
            0,
            0,
            60,
            &[falsim_vmm::cluster::ObservedSliceProbe {
                event: falsim_vmm::coverage::Event {
                    hash: 11,
                    bucket: 1,
                    time_ns: 60,
                },
                start_ns: 50,
                delayed: false,
            }],
        );
        trace.record(
            1,
            0,
            80,
            &[falsim_vmm::cluster::ObservedSliceProbe {
                event: falsim_vmm::coverage::Event {
                    hash: 22,
                    bucket: 1,
                    time_ns: 80,
                },
                start_ns: 70,
                delayed: false,
            }],
        );
        run.coverage.probe_pairs = trace.pairs(&[]);
        s.take(root, run);

        let shot = s.next_job().unwrap();
        assert!(matches!(shot.target, Some(Target::Order)));
        assert_eq!(shot.parent, Some(0));
        assert_eq!(
            shot.lineage[0].operations.as_ref(),
            Some(&seeds.sequences[0])
        );
        assert_eq!(shot.lineage[0].from_ns, 50);
        operations::validate_lineage(&shot.lineage, true).unwrap();
    }

    /// The first wave branches the root as a flat sweep does; a run joins
    /// the corpus only with a feature no run set, and the next runs fork it
    /// at times along it, after its own fork.
    #[test]
    fn guided_search_keeps_novel_runs_and_forks_them() {
        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 50, 1, 1);
        let first = s.next_job().expect("a first job");
        assert_eq!(first.parent, None);
        assert_eq!(
            first.lineage,
            [LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 50,
                seed: 10,
                schedule: 1,
                buggify: true,
                nemesis: false,
                force_buggify: Vec::new(),
                faults: Vec::new(),
                delayed_faults: Vec::new(),
            }]
        );
        let out = s.take(first, result(&[(feature(1), 60), (feature(2), 900)], 1_000));
        assert_eq!((out.new_features, out.corpus_entry), (2, Some(0)));

        for _ in 0..20 {
            let job = s.next_job().expect("a job");
            assert_eq!(job.parent, Some(0));
            let last = job.lineage.last().expect("a step");
            // At or after where the parent first found something new.
            assert!((60..=1_000).contains(&last.from_ns), "{last:?}");
            assert_ne!(last.seed, 10);
            let again = s.take(job, result(&[(feature(1), 60)], 1_000));
            assert_eq!(again.corpus_entry, None);
        }
        assert_eq!(s.corpus.len(), 1);
        assert_eq!(s.corpus[0].report.picks, 20);
        assert_eq!(s.earliest[&feature(1)], (0, 60));
        assert_eq!(s.earliest[&feature(2)], (0, 900));
    }

    #[test]
    fn guided_targets_ignore_host_timing() {
        let cfg = config(ExploreMode::Guided);
        let choices = |times: [u64; 2]| {
            let mut search = Search::new(&cfg, 0, 2, 1);
            for (probe, wall_ms) in [1u16, 2].into_iter().zip(times) {
                let job = search.next_job().expect("root");
                let mut run = result(&[(feature(probe), 5)], 10);
                run.outcome.wall_ms = wall_ms;
                run.outcome.cluster_step = 100;
                search.take(job, run);
            }
            (0..64)
                .map(|_| search.pick_target(0).1)
                .collect::<Vec<_>>()
        };
        let picks = choices([1, 100]);
        assert!(picks.contains(&0) && picks.contains(&1));
        assert_eq!(picks, choices([100, 1]));
    }

    /// Of two features of the same kind, the one whose run took a tenth
    /// as many simulated steps is picked about ten times as often.
    #[test]
    fn cheap_entries_are_picked_more() {
        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 0, 0, 1);
        for (probe, steps) in [(1u16, 100u64), (2, 1_000)] {
            let job = s.next_job().expect("a job");
            let mut r = result(&[(feature(probe), 5)], 10);
            r.outcome.cluster_step = steps;
            s.take(job, r);
        }
        let mut picks = [0u32; 2];
        for _ in 0..11_000 {
            picks[s.pick_target(0).1] += 1;
            s.feature_picks.clear();
        }
        assert!(picks[0] > picks[1] * 8, "{picks:?}");
    }

    /// Structured fault mutations stay strictly inside `NemesisConfig`'s
    /// enabled fault types and eligible nodes, and MOpt adaptive weights shift
    /// picks toward the operator discovering new coverage.
    #[test]
    fn fault_mutations_respect_nemesis_and_adapt_weights() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 1_000;
        cfg.template.buggify_enabled = false;
        cfg.template.nemesis = Some(NemesisConfig {
            tick_ns: 50_000_000,
            partition_prob_ppm: 30_000,
            heal_prob_ppm: 450_000,
            crash_prob_ppm: 0,
            restart_prob_ppm: 0,
            max_crashed: 1,
            eligible_nodes: vec![0, 1, 2],
            clog_prob_ppm: 0,
            pause_prob_ppm: 20_000,
            ..NemesisConfig::default()
        });
        let mut s = Search::new(&cfg, 50, 1, 4);
        let first = s.next_job().expect("root");
        s.take(first, result(&[(feature(1), 100)], 1_000));

        let mut saw_partition = false;
        let mut saw_asymmetric = false;
        let mut saw_timed = false;
        let mut saw_heal = false;
        let mut saw_pause = false;
        for _ in 0..300 {
            let job = s.next_job().expect("fork");
            let step = job.lineage.last().expect("step");
            if !step.delayed_faults.is_empty() {
                saw_timed = true;
            }
            for f in step
                .faults
                .iter()
                .chain(step.delayed_faults.iter().map(|(delay_ns, f)| {
                    assert!(*delay_ns > 0, "delayed fault must have positive delay");
                    f
                }))
            {
                match f {
                    BranchFault::Partition { groups } => {
                        saw_partition = true;
                        assert_eq!(groups.len(), 2);
                        assert_eq!(groups[0].len() + groups[1].len(), 4);
                    }
                    BranchFault::AsymmetricPartition { blocked } => {
                        saw_asymmetric = true;
                        assert!(!blocked.is_empty());
                        for &(a, b) in blocked {
                            assert!(
                                [0, 1, 2].contains(&a) && [0, 1, 2].contains(&b) && a != b,
                                "asymmetric pair ({a}, {b}) touched protected node"
                            );
                        }
                    }
                    BranchFault::Heal => saw_heal = true,
                    BranchFault::Pause { node } | BranchFault::Resume { node } => {
                        if matches!(f, BranchFault::Pause { .. }) {
                            saw_pause = true;
                        }
                        assert!([0, 1, 2].contains(node), "protected node {node}");
                    }
                    BranchFault::Crash { .. } | BranchFault::Restart { .. } => {
                        panic!("crash_prob_ppm is 0")
                    }
                    BranchFault::ClogNode { .. }
                    | BranchFault::ClogLink { .. }
                    | BranchFault::UnclogAll => {
                        panic!("clog_prob_ppm is 0")
                    }
                    BranchFault::StallDisk { .. } | BranchFault::UnstallDisk { .. } => {
                        panic!("disk_stall_prob_ppm is 0")
                    }
                    BranchFault::SetDiskError { .. } => panic!("disk_error_prob_ppm is 0"),
                    BranchFault::StepClock { .. } => panic!("clock_step_prob_ppm is 0"),
                    BranchFault::SetClockDrift { .. } => panic!("clock_drift_prob_ppm is 0"),
                    BranchFault::SetEdgePause { .. } => panic!("edge_pause_adaptive is false"),
                    BranchFault::SetProbePoints { .. } => {}
                    BranchFault::ReplaceNode { .. } => panic!("replace_prob_ppm is 0"),
                }
            }
            // Credit `MutOp::Isolate` with wins to verify MOpt adaptation.
            let r = if job.op == Some(MutOp::Isolate) {
                let id = (s.completed_runs as u16).saturating_add(10);
                result(&[(feature(id), 200)], 1_000)
            } else {
                result(&[(feature(1), 100)], 1_000)
            };
            s.take(job, r);
        }
        assert!(
            saw_partition && saw_asymmetric && saw_timed && saw_heal && saw_pause,
            "missing op: part={saw_partition} asym={saw_asymmetric} timed={saw_timed} heal={saw_heal} pause={saw_pause}"
        );
        // After Isolate consistently wins, MOpt picks Isolate more often than
        // Heal or Pause.
        let mut counts: HashMap<MutOp, usize> = HashMap::new();
        for _ in 0..600 {
            let op = s.pick_mut_op(true, false);
            *counts.entry(op).or_insert(0) += 1;
        }
        assert!(
            counts.get(&MutOp::Isolate).copied().unwrap_or(0)
                > counts.get(&MutOp::Heal).copied().unwrap_or(0) * 2,
            "{counts:?}"
        );
    }

    /// A worker whose RAM cache already holds `(entry, t)` gets a cost
    /// discount for that entry and picks it more often than an identical cold
    /// entry.
    #[test]
    fn worker_affinity_prefers_cached_checkpoints() {
        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 0, 2, 1);
        for probe in [1u16, 2] {
            let job = s.next_job().expect("root");
            let mut r = result(&[(feature(probe), 800)], 1_000);
            r.outcome.cluster_step = 500;
            s.take(job, r);
        }
        s.note_worker_cache(0, 0, 800);
        let mut w0 = [0u32; 2];
        let mut w1 = [0u32; 2];
        for _ in 0..4_000 {
            w0[s.pick_target(0).1] += 1;
            s.feature_picks.clear();
            w1[s.pick_target(1).1] += 1;
            s.feature_picks.clear();
        }
        assert!(w0[0] > w0[1] * 3, "cached worker 0: {w0:?}");
        assert!(
            (w1[0] as i64 - w1[1] as i64).abs() < 600,
            "cold worker 1 should be balanced: {w1:?}"
        );
    }

    #[test]
    fn best_fork_matches_exact_ancestor_and_earlier_time() {
        let s0 = (0u64, "step0".to_string());
        let s1 = (5_000u64, "step1".to_string());
        let s2 = (9_000u64, "step2".to_string());
        let p_a = vec![s0.clone()];
        let p_b = vec![s0.clone(), s1.clone()];
        let p_other = vec![(0u64, "other0".to_string())];
        let forks = vec![
            // Fork 0: prefix [s0], paused at 3_000 (overshot to 3_005)
            ForkMeta {
                prefix: &p_a,
                requested_at_ns: 3_000,
                cluster_ns: 3_005,
            },
            // Fork 1: prefix [s0], exact boundary at 5_000 (overshot to 5_003)
            ForkMeta {
                prefix: &p_a,
                requested_at_ns: 5_000,
                cluster_ns: 5_003,
            },
            // Fork 2: prefix [s0, s1], exact boundary at 9_000 (overshot to 9_002)
            ForkMeta {
                prefix: &p_b,
                requested_at_ns: 9_000,
                cluster_ns: 9_002,
            },
            // Fork 3: unrelated prefix
            ForkMeta {
                prefix: &p_other,
                requested_at_ns: 5_000,
                cluster_ns: 5_000,
            },
        ];

        // Exact depth-1 match hits Fork 1.
        assert_eq!(
            select_best_fork(&forks, &[s0.clone(), (5_000, "child".into())]),
            Some((1, 1))
        );
        // Jittered later time on [s0] at 6_000 reuses Fork 1 (5_003 <= 6_000).
        assert_eq!(
            select_best_fork(&forks, &[s0.clone(), (6_000, "child".into())]),
            Some((1, 1))
        );
        // Slightly earlier than Fork 1's overshoot (5_002 < 5_003) must NOT
        // reuse Fork 1; falls back to Fork 0 (3_005 <= 5_002).
        assert_eq!(
            select_best_fork(&forks, &[s0.clone(), (5_002, "child".into())]),
            Some((0, 1))
        );
        // Depth-2 child of [s0, s1] at 12_000 reuses Fork 2 (deepest prefix).
        assert_eq!(
            select_best_fork(&forks, &[s0.clone(), s1.clone(), (12_000, "grand".into())]),
            Some((2, 2))
        );
        // Depth-2 child at 7_000 (before Fork 2's 9_002) falls back to ancestor Fork 1.
        assert_eq!(
            select_best_fork(&forks, &[s0.clone(), s1.clone(), (7_000, "grand".into())]),
            Some((1, 1))
        );
        // Depth-3 grandchild [s0, s1, s2, s3] reuses Fork 2 at step index 2.
        assert_eq!(
            select_best_fork(&forks, &[s0, s1, s2, (15_000, "great".into())]),
            Some((2, 2))
        );
        // Root-only run (len 1) never matches a fork.
        assert_eq!(select_best_fork(&forks, &[(0, "step0".into())]), None);
    }

    #[test]
    fn worker_cached_ns_credits_ancestor_and_earlier_time() {
        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 100, 1, 1);
        let root_job = s.next_job().expect("root");
        s.take(root_job, result(&[(feature(1), 5_000)], 10_000));
        // Fork entry 0 at 5_000 to create child entry 1 reaching probe 2 at 8_000.
        let child_job = s.fork_from(0, 5_000, 0);
        s.take(
            child_job,
            result(&[(feature(1), 5_000), (feature(2), 8_000)], 10_000),
        );

        // Cold worker gets root_ns.
        assert_eq!(s.worker_cached_ns(0, 1, 8_000), 100);
        // Caching (parent=0, at=5_000) credits child entry 1 up to 5_000 and
        // jittered forks of entry 0 at 6_500 up to 5_000.
        s.note_worker_cache(0, 0, 5_000);
        assert_eq!(s.worker_cached_ns(0, 0, 6_500), 5_000);
        assert_eq!(s.worker_cached_ns(0, 1, 8_000), 5_000);
        // Caching (parent=1, at=8_000) gives exact hit on entry 1 at 8_000 and
        // preserves ancestor (0, 5_000).
        s.note_worker_cache(1, 1, 8_000);
        assert_eq!(s.worker_cached_ns(1, 1, 8_000), 8_000);
        assert_eq!(s.worker_cached_ns(1, 0, 5_000), 5_000);
    }

    /// A flat sweep numbers seeds and schedules as before, from the root.
    #[test]
    fn flat_search_branches_only_the_root() {
        let cfg = config(ExploreMode::Flat);
        let mut s = Search::new(&cfg, 50, 1, 1);
        for i in 1..=5u64 {
            let job = s.next_job().expect("a job");
            assert_eq!(job.parent, None);
            assert_eq!(
                (
                    job.lineage.len(),
                    job.lineage[0].seed,
                    job.lineage[0].schedule
                ),
                (1, 9 + i, i)
            );
            s.take(job, result(&[(feature(i as u16), 60)], 1_000));
        }
        assert_eq!(s.corpus.len(), 5);
    }

    #[test]
    fn audit_dispatch_keeps_engine_errors_out_of_guest_responses() {
        let mut control = ControlDispatch::default();
        let fail = || Err::<(), _>(anyhow!("restart template I/O failure"));
        assert!(control.engine_result(fail()).is_err());
        assert!(control.error.take().is_none());
        control.deadline = Some(Instant::now() + Duration::from_secs(30));
        let invalid = anyhow!(falsim_vmm::cluster::FaultRejection::DuringRecovery);
        assert!(control.engine_result::<()>(Err(invalid)).is_err());
        assert!(control.error.take().is_none());
        let response = control.engine_result(fail()).unwrap_err();
        assert_eq!(response.to_string(), "audit control failed");
        assert_eq!(
            control.error.take().unwrap().to_string(),
            "restart template I/O failure"
        );
        control.deadline = Some(Instant::now());
        assert!(control.engine_result(fail()).is_err());
        assert!(control.error.take().is_none());
    }

    /// A run Falsim failed to make is reported with its lineage and stops
    /// nothing; the guest's own failure stops the search.
    #[test]
    fn an_errored_run_is_reported_and_the_search_goes_on() {
        let cfg = config(ExploreMode::Flat);
        let mut s = Search::new(&cfg, 0, 1, 1);
        let mut job = s.next_job().expect("a job");
        let lineage = job.lineage.clone();
        let audit = audit::Audit {
            rejection: Some("invalid audit: stale".into()),
            node: 0,
            observation: "prior".into(),
            request_hash: "a".repeat(64),
            at_ns: 50,
            variants: Vec::new(),
        };
        job.lineage[0].audits.push(audit.clone());
        let out = s.take_error(job, "cluster scheduler made no progress".into());
        assert_eq!(out.lineage, lineage);
        assert!(!out.failed());
        let mut job = s.next_job().unwrap();
        job.lineage[0].audits.push(audit.clone());
        let mut observed = alternatives::Observed::default();
        observed.audits.push(audit::Audit { at_ns: 10, ..audit });
        let actual = s.take_error_with_observed(job, "io".into(), observed);
        assert_eq!(actual.lineage[0].audits.len(), 1);
        assert_eq!(actual.lineage[0].audits[0].at_ns, 10);
    }

    /// The search stops at its run budget and at its first failure.
    #[test]
    fn search_stops_at_budget_and_failure() {
        let mut cfg = config(ExploreMode::Flat);
        cfg.max_branches = 3;
        let mut s = Search::new(&cfg, 0, 1, 1);
        let jobs: Vec<Job> = std::iter::from_fn(|| s.next_job()).collect();
        assert_eq!(jobs.len(), 3);

        let cfg = config(ExploreMode::Flat);
        let mut s = Search::new(&cfg, 0, 1, 1);
        let job = s.next_job().expect("a job");
        let mut failing = result(&[], 10);
        failing.outcome.passed = false;
        s.take(job, failing);
        assert!(s.next_job().is_none());
    }

    /// Finding #1293: a probe-only first branch must never permanently disable
    /// edge sampling; once any branch (or sibling worker) observes a sancov
    /// module, periodic edge sampling stays enabled.
    #[test]
    fn sancov_sampling_recovers_after_probe_only_branch() {
        let mut worker1 = SancovSampling::default();
        let mut worker2 = SancovSampling::default();
        let sample_ns = Some(10_000_000);
        let probe_only = RegionStats::default();
        let with_sancov = RegionStats {
            sancov_modules: 1,
            ..RegionStats::default()
        };

        // Run 0 samples to check for sancov, then sees probe-only.
        assert_eq!(worker1.effective_sample_ns(sample_ns, false), sample_ns);
        worker1.record_run(&probe_only);
        assert_eq!(worker1.effective_sample_ns(sample_ns, false), None);

        // Even if run 1 skips mid-run sampling, observing a dynamically loaded
        // sancov module at run completion immediately turns sampling ON.
        worker1.record_run(&with_sancov);
        assert_eq!(worker1.effective_sample_ns(sample_ns, false), sample_ns);

        // Propagating `cluster_observed = true` enables sampling on worker 2
        // even after worker 2 previously saw a probe-only branch.
        assert_eq!(worker2.effective_sample_ns(sample_ns, false), sample_ns);
        worker2.record_run(&probe_only);
        assert_eq!(worker2.effective_sample_ns(sample_ns, true), sample_ns);
        assert_eq!(worker2.effective_sample_ns(sample_ns, false), sample_ns);

        // Cold roots (`--warm-ms 0`), pre-setup warm roots (`None`), and
        // syscall-capable kernels all keep unconditional sampling on.
        assert!(should_always_sample(0, &[None]));
        assert!(should_always_sample(1_000_000, &[None]));
        let mut with_sc = Coverage::default();
        with_sc.syscalls.arch = falsim_vmm::coverage::SYSCALL_ARCH_X86_64;
        assert!(should_always_sample(10_000_000, &[Some(with_sc)]));
        // Only a post-setup legacy kernel (valid region, syscall arch == 0)
        // falls back to SancovSampling backoff.
        assert!(!should_always_sample(
            10_000_000,
            &[Some(Coverage::default())]
        ));

        // With guest syscall coverage active (or cold root), sampling cadence
        // never backs off after a probe-only branch on a worker regardless of
        // prior worker history or edge masks.
        let mut sc_worker = SancovSampling::default();
        assert_eq!(
            effective_branch_sample_ns(true, true, &mut sc_worker, sample_ns, false),
            sample_ns
        );
        sc_worker.record_run(&probe_only);
        assert_eq!(
            effective_branch_sample_ns(true, true, &mut sc_worker, sample_ns, false),
            sample_ns
        );
        assert_eq!(
            effective_branch_sample_ns(true, false, &mut sc_worker, sample_ns, false),
            sample_ns
        );
    }

    /// Finding #1294: organic rarity checks a point's earliest hit time
    /// (`point_first_ns`), not its final bucket's crossing time, so a probe
    /// first hit at 10ms that later reaches bucket 7 at 90ms is treated as
    /// inherited for a child forked at 50ms.
    #[test]
    fn organic_rarity_uses_point_first_hit_not_final_bucket_time() {
        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 0, 1, 1);
        let parent_job = s.next_job().expect("root job");

        let p = Point::Probe(1);
        let final_bucket = Feature {
            node: 0,
            point: p,
            bucket: 1 << 7,
        };
        let mut parent_res = result(&[(final_bucket, 90_000_000)], 100_000_000);
        parent_res.coverage.point_first_ns = vec![((0, p), 10_000_000)];
        let out = s.take(parent_job, parent_res);
        assert_eq!(out.corpus_entry, Some(0));
        assert_eq!(s.organic_point_runs.get(&(0, p)), Some(&1));

        // Child forks parent at 50ms and also finishes with probe `p` in bucket 7.
        let child_job = s.fork_from(0, 50_000_000, 0);
        assert_eq!(child_job.lineage.last().unwrap().from_ns, 50_000_000);
        let mut child_res = result(&[(final_bucket, 90_000_000)], 100_000_000);
        child_res.coverage.point_first_ns = vec![((0, p), 10_000_000)];
        s.take(child_job, child_res);

        // `(0, p)` was already hit at 10ms <= 50ms, so the child inherited it and
        // must NOT increment `organic_point_runs[(0, p)]`.
        assert_eq!(s.inherited_point_runs.get(&(0, p)), Some(&1));
        assert_eq!(s.organic_point_runs.get(&(0, p)), Some(&1));
    }

    /// Finding #1295: forced BUGGIFY sites on a child forked at `fork_at` must
    /// only come from sites already drawn in the parent at or before `fork_at`,
    /// never sites drawn later or only seen in unrelated runs.
    #[test]
    fn fork_only_forces_buggify_sites_present_at_fork_time() {
        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 0, 2, 1);

        // Entry 0: early site at 10ms (active), late site at 80ms (active).
        let j0 = s.next_job().expect("j0");
        let mut r0 = result(&[(feature(1), 20)], 100);
        r0.coverage.buggify_sites = vec![
            DrawnSite {
                hash: 0x1111,
                active: true,
                first_ns: 10,
                until_ns: u64::MAX,
            },
            DrawnSite {
                hash: 0x2222,
                active: true,
                first_ns: 80,
                until_ns: u64::MAX,
            },
        ];
        s.take(j0, r0);

        // Entry 1: unrelated site 0x3333 drawn in another run at 5ms.
        let j1 = s.next_job().expect("j1");
        let mut r1 = result(&[(feature(2), 20)], 100);
        r1.coverage.buggify_sites = vec![DrawnSite {
            hash: 0x3333,
            active: true,
            first_ns: 5,
            until_ns: u64::MAX,
        }];
        s.take(j1, r1);

        // Fork entry 0 at 30ms many times: only 0x1111 may ever be forced;
        // 0x2222 (drawn at 80ms > 30ms) and 0x3333 (never drawn in entry 0)
        // must NEVER appear in `force_buggify`.
        let mut saw_early = false;
        for _ in 0..200 {
            let child = s.fork_from(0, 30, 0);
            let step = child.lineage.last().unwrap();
            for &(hash, _active) in &step.force_buggify {
                assert_eq!(
                    hash, 0x1111,
                    "forced absent BUGGIFY site {hash:#x} at fork_at=30"
                );
                saw_early = true;
            }
        }
        assert!(saw_early, "expected early present site 0x1111 to be forced");
    }

    /// The probe maze (examples/cluster/probe_maze) as the search sees it,
    /// without VMs, so a search's design can be measured in milliseconds.
    ///
    /// Each round the client asks both replicas; they draw their delays when
    /// the request reaches them, 1 ms after it was sent, from the kernel RNG
    /// the lineage step covering that moment seeded; the reply comes 1 ms
    /// after the delay, the client probes "round", and "streak-k" when
    /// replica 2 has now won k rounds running, sleeps 5 ms and goes on. A
    /// run fails at a streak of `depth`. Coverage is sampled every
    /// `sample_ns`, as `run_sampled` does, and a run costs its virtual time
    /// from the root, as replaying its lineage from the root checkpoint does.
    mod sim {
        use super::*;
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        const MS: u64 = 1_000_000;
        const ROOT_NS: u64 = 5 * MS;
        const ROUNDS: u64 = 40;
        /// How long the cluster runs a node before the next slice.
        const SLICE_NS: u64 = MS / 2;

        fn mix(mut z: u64) -> u64 {
            z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        /// The draw the step covering `t` makes for round `round`.
        fn draw(lineage: &[LineageStep], t: u64, round: u64) -> u64 {
            let step = lineage
                .iter()
                .rev()
                .find(|s| s.from_ns <= t)
                .unwrap_or(&lineage[0]);
            mix(mix(step.seed ^ step.schedule.rotate_left(32)) ^ round)
        }

        struct Maze {
            depth: u64,
            /// Probes that have nothing to do with the streak, as a real
            /// program has: noise probe i is hit in a round with chance
            /// 1 / (2 + i), so its count, and the bucket it lands in,
            /// varies from run to run.
            noise: u64,
            /// When true, report streak progress via a single continuous
            /// `probe_max("streak", streak)` instead of separate discrete
            /// `streak-k` probes, alongside a constant max-probe and a noisy
            /// random max-probe to verify neither distracts the climb.
            use_max_probe: bool,
        }

        impl Maze {
            fn features(counts: &BTreeMap<u64, u64>) -> Vec<Feature> {
                counts
                    .iter()
                    .map(|(&k, &c)| Feature {
                        node: 0,
                        point: Point::Probe(k),
                        bucket: crate::coverage::bucket(c),
                    })
                    .collect()
            }

            fn run(&self, lineage: &[LineageStep]) -> RunResult {
                // Probe 0 is "round", probe k "streak-k". A probe's count
                // entering a bucket is logged with the time the slice it
                // happened in began, as the coverage region's event log
                // has it.
                let mut counts: BTreeMap<u64, u64> = BTreeMap::new();
                let mut first_seen: HashMap<Feature, u64> = HashMap::new();
                let sample = |t: u64| t / SLICE_NS * SLICE_NS;
                let mut hit = |counts: &mut BTreeMap<u64, u64>, k: u64, t: u64| {
                    let c = counts.entry(k).or_insert(0);
                    *c += 1;
                    let f = Feature {
                        node: 0,
                        point: Point::Probe(k),
                        bucket: crate::coverage::bucket(*c),
                    };
                    first_seen.entry(f).or_insert(sample(t));
                };
                let mut t = ROOT_NS;
                let mut streak = 0;
                let mut best_streak = 0u64;
                let mut best_streak_at = ROOT_NS;
                let mut noisy_max = 0u64;
                let mut noisy_max_at = ROOT_NS;
                let mut failed = false;
                for round in 0..ROUNDS {
                    let at_server = t + MS;
                    let d = draw(lineage, at_server, round);
                    let probe_at = at_server + (d >> 1) % (2 * MS) + MS;
                    hit(&mut counts, 0, probe_at);
                    for i in 0..self.noise {
                        if mix(d ^ (i + 1)).is_multiple_of(2 + i) {
                            hit(&mut counts, 1000 + i, probe_at);
                        }
                    }
                    if self.use_max_probe {
                        let rv = mix(d ^ 0xbeef);
                        if rv > noisy_max {
                            noisy_max = rv;
                            noisy_max_at = sample(probe_at);
                        }
                    }
                    if d & 1 == 1 {
                        streak += 1;
                        if self.use_max_probe {
                            if streak > best_streak {
                                best_streak = streak;
                                best_streak_at = sample(probe_at);
                            }
                        } else {
                            hit(&mut counts, streak, probe_at);
                        }
                    } else {
                        streak = 0;
                    }
                    t = probe_at;
                    if streak >= self.depth {
                        failed = true;
                        break;
                    }
                    t += 5 * MS;
                }
                let features: Vec<(Feature, u64)> = Self::features(&counts)
                    .into_iter()
                    .map(|f| (f, first_seen.get(&f).copied().unwrap_or(t)))
                    .collect();
                let mut point_first: BTreeMap<(u16, Point), u64> = BTreeMap::new();
                for (f, ft) in &first_seen {
                    let e = point_first.entry((f.node, f.point)).or_insert(*ft);
                    *e = (*e).min(*ft);
                }
                let mut r = result(&features, t);
                r.coverage.point_first_ns = point_first.into_iter().collect();
                if self.use_max_probe {
                    r.coverage.max_values.push((0, 9001, best_streak, best_streak_at));
                    // Constant saturated max-probe (like ops_completed = 40).
                    r.coverage.max_values.push((0, 9002, ROUNDS, sample(t)));
                    // Random high-entropy noise max-probe.
                    r.coverage.max_values.push((0, 9003, noisy_max, noisy_max_at));
                }
                r.outcome.cluster_step = (t - ROOT_NS) / MS;
                r.outcome.wall_ms = r.outcome.cluster_step;
                if failed {
                    r.outcome.passed = false;
                    r.outcome.failure_reasons = vec!["streak".into()];
                }
                r
            }
        }

        /// Runs a search on `workers` simulated workers using the same burst
        /// scheduler as `ExplorePool::search`, until the first failure or
        /// `max_runs`: the runs it took and the virtual milliseconds spent.
        fn search(
            maze: &Maze,
            mode: ExploreMode,
            seed: u64,
            max_runs: usize,
        ) -> (Option<usize>, u64) {
            const WORKERS: usize = 4;
            let cfg = SearchConfig {
                mode,
                max_branches: max_runs,
                time_budget: None,
                base_seed: seed,
                template: BranchConfig::default(),
                sample_ns: Some(20 * MS),
                stop_on_failure: true,
                max_failure_groups: None,
                abort_on_systematic_failure: false,
                wall_timeout: None,
                edge_pause_adaptive: false,
                base_edge_pause_ppm: 0,
                seed_lineages: Vec::new(),
                seed_dropped: 0,
                trigger_probes: Vec::new(),
            };
            let mut s = Search::new(&cfg, ROOT_NS, WORKERS, 1);
            let mut bursts: Vec<Option<Burst>> = (0..WORKERS).map(|_| None).collect();
            // Runs under way: (end_clock, order, worker_id).
            let mut running: BinaryHeap<Reverse<(u64, u64, usize)>> = BinaryHeap::new();
            let mut jobs: HashMap<u64, (Job, RunResult)> = HashMap::new();
            let mut order = 0u64;
            let mut start = |s: &mut Search,
                             bursts: &mut [Option<Burst>],
                             running: &mut BinaryHeap<Reverse<(u64, u64, usize)>>,
                             jobs: &mut HashMap<u64, (Job, RunResult)>,
                             wid: usize,
                             clock: u64| {
                let was_hit = bursts[wid]
                    .as_ref()
                    .is_some_and(|b| b.remaining > 0 && b.epoch == s.novel_point_epoch);
                if let Some(job) = s.next_job_in_burst(wid, &mut bursts[wid], FORK_BURST) {
                    let mut r = maze.run(&job.lineage);
                    if was_hit {
                        let fork_at = job.lineage.last().map_or(ROOT_NS, |st| st.from_ns);
                        r.outcome.wall_ms = r.outcome.cluster_ns.saturating_sub(fork_at) / MS;
                    }
                    order += 1;
                    running.push(Reverse((clock + r.outcome.wall_ms.max(1), order, wid)));
                    jobs.insert(order, (job, r));
                }
            };
            for wid in 0..WORKERS {
                start(&mut s, &mut bursts, &mut running, &mut jobs, wid, 0);
            }
            let mut runs = 0;
            while let Some(Reverse((clock, id, wid))) = running.pop() {
                runs += 1;
                let (job, r) = jobs.remove(&id).expect("a run under way");
                if s.take(job, r).failed() {
                    return (Some(runs), clock);
                }
                start(&mut s, &mut bursts, &mut running, &mut jobs, wid, clock);
            }
            (None, 0)
        }

        /// The runs each of 8 seeds took to fail the maze at `depth`, or
        /// None where it had not in 20,000, sorted.
        fn runs_to_fail(
            depth: u64,
            noise: u64,
            use_max_probe: bool,
            mode: ExploreMode,
        ) -> Vec<Option<usize>> {
            let maze = Maze {
                depth,
                noise,
                use_max_probe,
            };
            let mut runs: Vec<Option<usize>> = (1..=8)
                .map(|seed| search(&maze, mode, seed, 20_000).0)
                .collect();
            runs.sort_unstable_by_key(|r| r.unwrap_or(usize::MAX));
            runs
        }

        /// Guided search climbs the maze a streak level at a time where
        /// flat search needs the whole streak in one run: at depth 16 flat
        /// takes thousands of runs and guided about a hundred, and at
        /// depth 20, where flat would take about 100,000 (one run in
        /// 2^21 / 22), guided takes a few hundred even with 100 noise probes.
        /// `cargo nextest run -E 'test(guided_climbs)' --no-capture` prints
        /// the runs.
        #[test]
        fn guided_climbs_the_maze_flat_cannot() {
            let flat16 = runs_to_fail(16, 0, false, ExploreMode::Flat);
            let guided16 = runs_to_fail(16, 0, false, ExploreMode::Guided);
            let guided20 = runs_to_fail(20, 0, false, ExploreMode::Guided);
            eprintln!("depth 16 flat   {flat16:?}");
            eprintln!("depth 16 guided {guided16:?}");
            eprintln!("depth 20 guided {guided20:?}");
            let noisy20 = runs_to_fail(20, 20, false, ExploreMode::Guided);
            let noisy100 = runs_to_fail(20, 100, false, ExploreMode::Guided);
            eprintln!("depth 20 guided,  20 noise probes {noisy20:?}");
            eprintln!("depth 20 guided, 100 noise probes {noisy100:?}");
            let median = |runs: &[Option<usize>]| runs[runs.len() / 2].expect("most seeds fail it");
            assert!(
                median(&guided16) * 10 < median(&flat16),
                "guided {guided16:?} against flat {flat16:?}"
            );
            assert!(median(&guided20) < 500, "{guided20:?}");
            assert!(median(&noisy100) < 500, "{noisy100:?}");
        }

        /// A single continuous `probe_max("streak", streak)` climbs to depth
        /// 20 with zero per-level discrete probes, even alongside 100 noise
        /// probes, a constant saturated max-probe, and a random noise
        /// max-probe.
        #[test]
        fn guided_climbs_with_single_max_probe() {
            let max20 = runs_to_fail(20, 0, true, ExploreMode::Guided);
            let max20_noisy = runs_to_fail(20, 100, true, ExploreMode::Guided);
            eprintln!("depth 20 max-probe (0 noise)   {max20:?}");
            eprintln!("depth 20 max-probe (100 noise) {max20_noisy:?}");
            let median = |runs: &[Option<usize>]| runs[runs.len() / 2].expect("most seeds fail it");
            assert!(median(&max20) < 600, "{max20:?}");
            assert!(median(&max20_noisy) < 800, "{max20_noisy:?}");
        }
    }

    /// Finding #1353: a failed rewind on a cache hit or a failed release on
    /// eviction must NOT remove or orphan the cached `Fork` entry.
    #[test]
    fn fork_cache_preserves_entries_when_rewind_or_release_fails() {
        let mk_steps = |key: u64| vec![(0u64, format!("step-{key}")), (1_000, "child".into())];
        let mk_fork = |key: u64, cp: u64| Fork {
            prefix: vec![(0u64, format!("step-{key}"))],
            requested_at_ns: 1_000,
            cluster_ns: 1_000,
            checkpoint: cp,
            observer: InMemoryJudgeObserver::new(1),
            sampler: Sampler::default(),
            releasing: false,
        };
        let mut cache: ForkCache<u64> = ForkCache::default();
        cache
            .insert_and_evict(mk_fork(10, 100), 2, |_, _| Some(Ok(())))
            .unwrap();
        cache
            .insert_and_evict(mk_fork(20, 200), 2, |_, _| Some(Ok(())))
            .unwrap();
        assert_eq!(cache.entries.len(), 2);

        // Failed cache-hit rewind must leave entry 0 in place (not removed).
        let (idx, _) = cache.best_fork(&mk_steps(10)).expect("key 10 present");
        let err = cache.rewind_hit(idx, |_| -> Result<u64> { bail!("injected rewind failure") });
        assert!(err.is_err());
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.entries[0].checkpoint, 100);
        assert_eq!(cache.entries[1].checkpoint, 200);

        // Subsequent retry succeeds and promotes key 10 to MRU.
        let (val, _, _) = cache.rewind_hit(0, |cp| Ok(cp + 1)).unwrap();
        assert_eq!(val, 101);
        assert_eq!(cache.entries[0].checkpoint, 200);
        assert_eq!(cache.entries[1].checkpoint, 100);

        // Failed eviction release must NOT remove LRU entry (key 20, cp 200),
        // must mark it releasing so lookups skip it, and subsequent evictions
        // must retry releasing it and drain back down to `max_kept`.
        let mut seen_evict = None;
        let err = cache.insert_and_evict(mk_fork(30, 300), 2, |old, _| {
            seen_evict = Some(old);
            Some(Err(anyhow!("injected release failure")))
        });
        assert!(err.is_err());
        assert_eq!(seen_evict, Some(200));
        assert_eq!(
            cache.entries.iter().map(|f| f.checkpoint).collect::<Vec<_>>(),
            vec![200, 100, 300],
            "LRU checkpoint 200 must remain tracked after failed release"
        );
        assert!(
            cache.best_fork(&mk_steps(20)).is_none(),
            "releasing LRU entry must not be selected for rewind"
        );

        let mut released_order = Vec::new();
        cache
            .insert_and_evict(mk_fork(40, 400), 2, |old, _| {
                released_order.push(old);
                Some(Ok(()))
            })
            .expect("retry eviction drains both 200 and 100");
        assert_eq!(released_order, vec![200, 100]);
        assert_eq!(
            cache.entries.iter().map(|f| f.checkpoint).collect::<Vec<_>>(),
            vec![300, 400]
        );
    }

    /// Finding #1359: a BUGGIFY site drawn on boot 1 before a crash at t=30ms
    /// has its live interval capped before boot 2, so `fork_from` can select it
    /// at t=20ms (boot 1) but never selects it at t=40ms (boot 2).
    #[test]
    fn dead_boot_buggify_site_is_not_selected_after_crash_and_reboot() {
        let site_b1 = 0xaaaa_u64;
        let site_b2 = 0xbbbb_u64;
        let cov_with = |hashes: &[u64]| -> Coverage {
            let mut c = Coverage::default();
            for &h in hashes {
                c.sites.insert(
                    h,
                    falsim_vmm::coverage::Site {
                        hash: h,
                        name: None,
                        kind: KIND_BUGGIFY,
                        state: STATE_ACTIVE,
                        calls: 1,
                        hits: 0,
                    },
                );
            }
            c
        };

        let mut sampler = Sampler::default();
        // Boot 1 (vm_gen = 1): site_b1 live at 10ms and 20ms.
        sampler.record_live_buggify(10_000_000, &[1], &[Some(cov_with(&[site_b1]))]);
        sampler.record_live_buggify(20_000_000, &[1], &[Some(cov_with(&[site_b1]))]);
        // Crash at 30ms: node 0 has no live VM.
        sampler.record_live_buggify(30_000_000, &[1], &[None]);
        // Boot 2 (vm_gen = 2): fresh region at 40ms with no BUGGIFY sites yet.
        sampler.record_live_buggify(40_000_000, &[2], &[Some(cov_with(&[]))]);
        // Boot 2 draws site_b2 at 50ms and stays live through run end at 60ms.
        sampler.record_live_buggify(50_000_000, &[2], &[Some(cov_with(&[site_b2]))]);
        let drawn =
            sampler.finish_live_buggify(60_000_000, &[2], &[Some(cov_with(&[site_b2]))]);

        assert_eq!(
            drawn,
            vec![
                DrawnSite {
                    hash: site_b1,
                    active: true,
                    first_ns: 10_000_000,
                    until_ns: 20_000_001,
                },
                DrawnSite {
                    hash: site_b2,
                    active: true,
                    first_ns: 50_000_000,
                    until_ns: u64::MAX,
                },
            ]
        );

        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 0, 1, 1);
        let j0 = s.next_job().expect("j0");
        let mut r0 = result(&[(feature(1), 20_000_000)], 60_000_000);
        r0.coverage.buggify_sites = drawn;
        s.take(j0, r0);

        // Forking at t=20ms (boot 1) can select site_b1 and never site_b2.
        let mut saw_b1_at_20 = false;
        for _ in 0..200 {
            let child = s.fork_from(0, 20_000_000, 0);
            for &(h, _) in &child.lineage.last().unwrap().force_buggify {
                assert_eq!(h, site_b1);
                saw_b1_at_20 = true;
            }
        }
        assert!(saw_b1_at_20, "expected boot 1 site to be eligible at t=20ms");

        // Forking at t=40ms (boot 2, before site_b2) must NEVER force any site.
        for _ in 0..200 {
            let child = s.fork_from(0, 40_000_000, 0);
            assert!(
                child.lineage.last().unwrap().force_buggify.is_empty(),
                "dead boot 1 site must never be forced at t=40ms: {:?}",
                child.lineage.last().unwrap().force_buggify
            );
        }

        // Forking at t=55ms (boot 2, after site_b2) selects only site_b2.
        let mut saw_b2_at_55 = false;
        for _ in 0..200 {
            let child = s.fork_from(0, 55_000_000, 0);
            for &(h, _) in &child.lineage.last().unwrap().force_buggify {
                assert_eq!(h, site_b2);
                saw_b2_at_55 = true;
            }
        }
        assert!(saw_b2_at_55, "expected boot 2 site to be eligible at t=55ms");
    }

    /// Finding #1362: `--record-failure` skips lineages or branch overrides
    /// that single-run recording cannot represent, propagates the failing
    /// Finding #1424: failure recording must verify exact failure equivalence
    /// (matching failing node, assertion/exit status, and stop failure reason)
    /// rather than accepting any arbitrary failed verdict, and
    /// `lineage_step_branch` must preserve every step override including
    /// `force_buggify`, `jitter_ns`, `link_overrides`, and `disk_faults`.
    #[test]
    fn recorded_matches_failure_requires_exact_failure_equivalence() {
        let mut explored_assert = result(&[], 100_000_000).outcome;
        explored_assert.passed = false;
        explored_assert.failure_reasons =
            vec!["node db: step 120: assertion 'linearizable' failed".into()];

        // Exact same assertion failure matches.
        assert!(recorded_matches_failure(
            &ClusterVerdict::Failed {
                reasons: vec!["node db: step 120: assertion 'linearizable' failed".into()],
            },
            &explored_assert,
        ));

        // Assertion failure vs. wall-clock timeout does NOT match.
        assert!(!recorded_matches_failure(
            &ClusterVerdict::Failed {
                reasons: vec!["cluster timed out on host wall clock".into()],
            },
            &explored_assert,
        ));

        // Different failed assertion name does NOT match.
        assert!(!recorded_matches_failure(
            &ClusterVerdict::Failed {
                reasons: vec!["node db: step 120: assertion 'other-invariant' failed".into()],
            },
            &explored_assert,
        ));

        // Node 0 nonzero exit vs. node 1 nonzero exit does NOT match.
        let mut node0_exit = result(&[], 100_000_000).outcome;
        node0_exit.passed = false;
        node0_exit.failure_reasons = vec!["node n0: exited with code 1".into()];
        assert!(!recorded_matches_failure(
            &ClusterVerdict::Failed {
                reasons: vec!["node n1: exited with code 1".into()],
            },
            &node0_exit,
        ));
        assert!(recorded_matches_failure(
            &ClusterVerdict::Failed {
                reasons: vec!["node n0: exited with code 1".into()],
            },
            &node0_exit,
        ));

        // Passing or unfinished verdicts never match.
        assert!(!recorded_matches_failure(&ClusterVerdict::Passed, &explored_assert));
        assert!(!recorded_matches_failure(&ClusterVerdict::Unfinished, &explored_assert));

        // `lineage_step_branch` preserves forced BUGGIFY sites, disk faults,
        // jitter, link overrides, and toggles nemesis/buggify per step.
        let template = BranchConfig {
            seed: 1,
            schedule: 1,
            fault_window: 50_000_000..u64::MAX,
            jitter_ns: Some(250_000),
            nemesis: Some(NemesisConfig {
                tick_ns: 100_000_000,
                partition_prob_ppm: 150_000,
                heal_prob_ppm: 250_000,
                crash_prob_ppm: 100_000,
                restart_prob_ppm: 300_000,
                max_crashed: 1,
                eligible_nodes: vec![0],
                ..NemesisConfig::default()
            }),
            buggify_enabled: true,
            link_overrides: vec![LinkOverride {
                from: 0,
                to: 1,
                latency_ns: Some(5_000_000),
                jitter_ns: None,
                drop_ppm: Some(10_000),
                duplicate_ppm: None,
            }],
            disk_faults: Some(DiskFaultConfig {
                io_error_ppm: 50_000,
                ..DiskFaultConfig::default()
            }),
            force_buggify: Vec::new(),
            faults: Vec::new(),
            delayed_faults: Vec::new(),
        };
        let step = LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 75_000_000,
            seed: 42,
            schedule: 7,
            buggify: true,
            nemesis: false,
            force_buggify: vec![(0x1234, true)],
            faults: vec![BranchFault::Heal],
            delayed_faults: vec![(50_000_000, BranchFault::Resume { node: 0 })],
        };
        let branch = lineage_step_branch(&template, &step);
        assert_eq!(branch.seed, 42);
        assert_eq!(branch.schedule, 7);
        assert!(branch.buggify_enabled);
        assert!(branch.nemesis.is_none());
        assert_eq!(branch.force_buggify, vec![(0x1234, true)]);
        assert_eq!(branch.faults, vec![FaultKind::Heal]);
        assert_eq!(
            branch.delayed_faults,
            vec![(50_000_000, FaultKind::Resume { node: 0 })]
        );
        assert_eq!(branch.jitter_ns, Some(250_000));
        assert_eq!(branch.link_overrides.len(), 1);
        assert!(branch.disk_faults.as_ref().is_some_and(DiskFaultConfig::is_active));
    }

    /// Finding #1426: failed worker startup (child exits with EOF or stays
    /// alive without speaking `Ready`) must kill and reap the child process
    /// before returning so zero zombies remain.
    #[test]
    fn failed_worker_startup_reaps_child_without_leaving_zombies() {
        // Both from PATH: a Nix build has neither in /bin or /usr/bin.
        let true_bin = PathBuf::from("true");
        let sleep_bin = PathBuf::from("sleep");

        // Case 1: `WorkerHandle::spawn_and_init` against a process that exits
        // immediately with EOF returns Err and leaves no unreaped handle.
        let base_cfg = ClusterConfig {
            nodes: Vec::new(),
            network: NetSwitchConfig::default(),
            stop_when: StopWhen::All,
            max_virtual_ns: None,
            stop_at_step: None,
            slice_ns: 1_000_000,
            parallel: false,
        };
        let err = WorkerHandle::spawn_and_init(
            &true_bin,
            &base_cfg,
            0,
            None,
            None,
            EdgeBuckets::default(),
            Vec::new(),
            None,
            None,
        )
        .map_err(WorkerInitError::into_anyhow)
        .err()
        .expect("EOF worker must fail startup");
        assert!(
            err.to_string().contains("exited unexpectedly during init")
                || err.to_string().contains("Broken pipe"),
            "unexpected error: {err:#}"
        );

        // Case 2: unready WorkerHandle holding a child that already exited
        // (would become a zombie if dropped without `wait()`).
        let mut child_eof = Command::new(&true_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn true");
        let pid_eof = child_eof.id();
        let stdin_eof = child_eof.stdin.take().unwrap();
        let stdout_eof = child_eof.stdout.take().unwrap();
        let mut handle_eof = WorkerHandle {
            child: child_eof,
            stdin: Some(BufWriter::new(stdin_eof)),
            stdout: BufReader::new(stdout_eof),
            ready: false,
            boot_ms: 0,
            root_ns: 0,
            operation_seeds: None,
            root_guidance: Vec::new(),
            root_properties: Vec::new(),
            root_edge_pauses: 0,
            root_sched_fuzz_events: 0,
        };
        assert!(read_frame::<_, ExploreResp>(&mut handle_eof.stdout).unwrap().is_none());
        drop(handle_eof);
        // `process_alive` stays true for unreaped zombies (both `/proc/<pid>` on
        // Linux and `kill(pid, 0)` on macOS) and turns false only once reaped.
        assert!(
            !falsim_vmm::process_alive(pid_eof),
            "exited worker child {pid_eof} was not reaped"
        );

        // Case 3: unready WorkerHandle holding a hung child (`sleep 60`) must
        // kill and reap it promptly on Drop without hanging or leaving a zombie.
        let mut child_hung = Command::new(&sleep_bin)
            .arg("60")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn sleep");
        let pid_hung = child_hung.id();
        let stdin_hung = child_hung.stdin.take().unwrap();
        let stdout_hung = child_hung.stdout.take().unwrap();
        let handle_hung = WorkerHandle {
            child: child_hung,
            stdin: Some(BufWriter::new(stdin_hung)),
            stdout: BufReader::new(stdout_hung),
            ready: false,
            boot_ms: 0,
            root_ns: 0,
            operation_seeds: None,
            root_guidance: Vec::new(),
            root_properties: Vec::new(),
            root_edge_pauses: 0,
            root_sched_fuzz_events: 0,
        };
        let t0 = Instant::now();
        drop(handle_hung);
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "dropping unready WorkerHandle hung waiting for child"
        );
        assert!(
            !falsim_vmm::process_alive(pid_hung),
            "hung worker child {pid_hung} was not killed/reaped"
        );
    }

    /// Finding #1365: warm-up failed assertions and exit marks recorded into
    /// `root_observer` must survive cloning onto every root rewind and fail
    /// the branch verdict even if the branch exits cleanly afterward.
    #[test]
    fn warmup_observer_preserves_pre_root_assertions_and_exits() {
        use falsim_vmm::cluster::ClusterObserver;

        const REC_MARK: u16 = 10;
        let mk_mark_record = |pid: u32, tid: u32, text: &[u8]| -> Vec<u8> {
            let len = (28 + text.len()) as u32;
            let mut rec = Vec::with_capacity(len as usize);
            rec.extend_from_slice(&len.to_le_bytes());
            rec.extend_from_slice(&REC_MARK.to_le_bytes());
            rec.extend_from_slice(&0u16.to_le_bytes()); // flags
            rec.extend_from_slice(&pid.to_le_bytes());
            rec.extend_from_slice(&tid.to_le_bytes());
            rec.extend_from_slice(&0u32.to_le_bytes()); // aux
            rec.extend_from_slice(&1_000u64.to_le_bytes()); // ns
            rec.extend_from_slice(text);
            rec
        };

        let mut root_observer = InMemoryJudgeObserver::new(2);
        // Simulate a failed SDK assertion on service node 0 during warm-up.
        let rec = mk_mark_record(10, 10, b"falsim-sdk 1 always fail warmup-invariant bad=1");
        root_observer.node_record(0, 5, &rec);

        // Simulate service node 0 exiting with non-zero status during warm-up.
        let exit_rec = mk_mark_record(
            falsim_init::INIT_PID,
            falsim_init::INIT_PID,
            b"falsim-exit 7",
        );
        root_observer.node_record(0, 6, &exit_rec);

        // Two independent branches clone `root_observer` and drain assertions
        // with `std::mem::take` just like `WarmCluster::run`.
        for _ in 0..2 {
            let mut branch_obs = root_observer.clone();
            let assertions = std::mem::take(&mut branch_obs.failed_assertions[0]);
            assert_eq!(assertions.len(), 1);
            assert_eq!(branch_obs.statuses[0], Some(7));
            let verdict = judge_cluster_node_with_assertions(
                NodeRole::Service,
                StopWhen::Driver,
                ClusterStop::Completed,
                branch_obs.statuses[0],
                false,
                assertions,
            );
            assert!(
                matches!(verdict, Verdict::Failed { .. }),
                "branch verdict must fail on warm-up assertion: {verdict:?}"
            );
        }
    }

    /// Finding #1365 (real KVM): an assertion failure emitted during warm-up
    /// before `root_until_ns` must stay visible in every branch run by
    /// `WarmCluster`, even when the guest exits 0 after the checkpoint.
    #[cfg(target_os = "linux")]
    #[test]
    fn warm_cluster_preserves_warmup_assertion_in_kvm_branches() {
        let Ok(kvm) = falsim_vmm::kvm::open() else {
            return;
        };
        let Ok(guest) = Guest::from_env() else {
            return;
        };
        let cpu = falsim_vmm::cpu::default_model(&kvm).expect("default cpu model");
        let seq = std::process::id();
        let dir = std::env::temp_dir().join(format!("falsim-warmup-assert-{seq}"));
        let root_dir = dir.join("root");
        let home_dir = dir.join("home");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&root_dir).expect("create root dir");

        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
        let status = Command::new(&cc)
            .args(["-static", "-O2", "-o"])
            .arg(root_dir.join("cov_probes"))
            .arg("-I")
            .arg(repo.join("sdk/c"))
            .arg(repo.join("crates/falsim-core/tests/guest/cov_probes.c"))
            .status()
            .expect("compile cov_probes");
        assert!(status.success(), "{cc} failed compiling cov_probes");

        let home = Home::at(home_dir).expect("create home");
        let spec = ClusterSpecFile {
            name: "warmup-assert-test".into(),
            mem_mib: Some(128),
            cores: Some(1),
            stop_when: Some("driver".into()),
            max_virtual_ms: Some(10_000),
            slice_us: None,
            sched_fuzz_ppm: 0,
            packages: Vec::new(),
            network: falsim_trace::cluster::NetworkSpecFile {
                subnet: Some("10.0.0.0/24".into()),
                latency_ms: None,
                latency_us: Some(1_000),
                jitter_ms: None,
                jitter_us: None,
                drop_ppm: None,
                duplicate_ppm: None,
                links: Vec::new(),
            },
            faults: Vec::new(),
            nemesis: None,
            corpus_in: None,
            corpus_out: None,
            trigger_probes: Vec::new(),
            ebpf: Vec::new(),
            nodes: vec![falsim_trace::cluster::NodeSpecFile {
                name: "n1".into(),
                ip: Some("10.0.0.1".into()),
                root: Some(root_dir.clone()),
                root_hash: None,
                image: None,
                build: None,
                packages: Vec::new(),
                entrypoint: None,
                cwd: None,
                command: vec!["/cov_probes".into(), "warmup-fail".into()],
                env: Vec::new(),
                uid: None,
                gid: None,
                mem_mib: Some(128),
                cores: Some(1),
                clock_skew_ms: 0,
                clock_drift_ppm: 0,
                role: Some("driver".into()),
                zone: None,
                rack: None,
                dc: None,
                display: false,
                display_width: None,
                display_height: None,
                disk_mib: None,
                disk_image: None,
                disk_mount: None,
                nested_kvm: false,
                files: Vec::new(),
                mounts: Vec::new(),
                aliases: Vec::new(),
                extra_hosts: Vec::new(),
                ebpf: Vec::new(),
            }],
        };
        let src = serde_json::to_string(&spec).expect("encode spec");
        let opts = ClusterRunOptions {
            seed: 7,
            epoch: Some(1_700_000_000),
            cpu,
            clock: ClockSource::Exits,
            keyframes: Keyframes::Skip,
            ..ClusterRunOptions::default()
        };
        let mut prep = crate::cluster::prepare_cluster(
            &home,
            &guest,
            &spec,
            Path::new("."),
            &src,
            &opts,
        )
        .expect("prepare");
        prep.cluster_config.parallel = false;

        // Warm up past the assertion (emitted immediately) while the guest is
        // still inside its 120ms sleep.
        let (mut warm, _) = WarmCluster::boot(
            prep.cluster_config,
            50_000_000,
            None,
            EdgeBuckets::default(),
            Vec::new(),
            None,
            None,
            Vec::new(),
        )
            .expect("warm boot");
        assert!(
            !warm.root_observer.failed_assertions[0].is_empty(),
            "root_observer must capture pre-root failed assertion"
        );

        for seed in [11u64, 12] {
            let b = BranchConfig {
                seed,
                schedule: seed,
                ..BranchConfig::default()
            };
            let raw = vec![(warm.root_ns, serde_json::to_string(&b).unwrap())];
            let res = warm
                .run(
                    &raw,
                    ChoicePlan::default(),
                    None,
                    false,
                    Some(30_000),
                    None,
                    None,
                    &[],
                    None,
                )
                .expect("branch run");
            assert!(
                !res.outcome.passed,
                "branch with seed {seed} must fail due to warm-up assertion"
            );
            assert!(
                res.outcome
                    .failure_reasons
                    .iter()
                    .any(|r| r.contains("warmup-invariant")),
                "missing warmup-invariant in {:?}",
                res.outcome.failure_reasons
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_cross_node_pairs_respects_window_and_canonicalizes() {
        use falsim_vmm::coverage::Event;

        let mut c0 = Coverage::default();
        c0.events.push(Event {
            hash: 100,
            bucket: 1,
            time_ns: 10_000_000,
        });
        c0.events.push(Event {
            hash: 200,
            bucket: 1,
            time_ns: 120_000_000,
        });

        let mut c1 = Coverage::default();
        c1.events.push(Event {
            hash: 200,
            bucket: 1,
            time_ns: 40_000_000,
        });
        c1.events.push(Event {
            hash: 100,
            bucket: 1,
            time_ns: 100_000_000,
        });

        // Node 2 fires well outside the 50ms window after 120ms.
        let mut c2 = Coverage::default();
        c2.events.push(Event {
            hash: 300,
            bucket: 1,
            time_ns: 300_000_000,
        });

        let pairs = extract_cross_node_pairs(
            &[Some(c0), Some(c1), Some(c2)],
            &[],
            &[],
            CONCURRENT_PAIR_WINDOW_NS,
        );
        assert_eq!(
            pairs,
            vec![
                (0, 100, 1, 200, 40_000_000, 1),
                (0, 200, 1, 100, 120_000_000, 0),
            ],
            "distinct per-node assignments ((0:100, 1:200) vs (0:200, 1:100)) stay distinct, \
             and out-of-window events do not pair"
        );
    }

    #[test]
    fn extract_cross_node_pairs_preserves_tied_order_and_resets_across_crashes() {
        use falsim_vmm::coverage::Event;

        // Node 0 emits hash 500 then hash 100 at the SAME timestamp 10ms;
        // emission order must keep 100 as node 0's active phase rather than
        // sorting by hash (#1559).
        let mut c0 = Coverage::default();
        c0.events.push(Event {
            hash: 500,
            bucket: 1,
            time_ns: 10_000_000,
        });
        c0.events.push(Event {
            hash: 100,
            bucket: 1,
            time_ns: 10_000_000,
        });

        let mut c1 = Coverage::default();
        c1.events.push(Event {
            hash: 900,
            bucket: 1,
            time_ns: 20_000_000,
        });

        let pairs = extract_cross_node_pairs(
            &[Some(c0.clone()), Some(c1.clone())],
            &[],
            &[],
            50_000_000,
        );
        assert_eq!(
            pairs,
            vec![(0, 100, 1, 900, 20_000_000, 1)],
            "node 0's latest emitted probe at tied timestamp must win over higher hash"
        );

        // If node 0 crashes at the EXACT SAME timestamp 10ms as its pre-crash
        // probes, Crash must sort AFTER the pre-crash probes so the dead node
        // never pairs with node 1 at 20ms (#1560, #1574).
        let after_equal_time_crash = extract_cross_node_pairs(
            &[Some(c0.clone()), Some(c1.clone())],
            &[],
            &[(10_000_000, 0, LifecycleResetKind::Crash)],
            50_000_000,
        );
        assert!(
            after_equal_time_crash.is_empty(),
            "equal-time NodeCrash must clear pre-crash phase: {after_equal_time_crash:?}"
        );

        // If node 0 crashes at 10ms, restarts at 15ms, and re-emits probe 100
        // in its fresh boot (present in live_coverage even if merged coverage
        // suppressed bucket 1), it must pair with node 1 at 20ms (#1574).
        let mut live0 = Coverage::default();
        live0.events.push(Event {
            hash: 100,
            bucket: 1,
            time_ns: 18_000_000,
        });
        let after_restart = extract_cross_node_pairs(
            &[Some(c0), Some(c1.clone())],
            &[Some(live0), Some(c1)],
            &[
                (10_000_000, 0, LifecycleResetKind::Crash),
                (15_000_000, 0, LifecycleResetKind::Restart),
            ],
            50_000_000,
        );
        assert_eq!(
            after_restart,
            vec![(0, 100, 1, 900, 20_000_000, 1)],
            "post-restart repeated probe in live_coverage must pair with live peer"
        );

        // Peer reboot count must NOT reorder equal-time probes vs crashes (#1590):
        // Node 0 rebooted twice before t=50ms; Node 1 never rebooted and both
        // emit at t=50ms right before Node 1 crashes at t=50ms. Node 0 and Node 1
        // must still pair at t=50ms before Node 1's crash takes effect.
        let mut r0 = Coverage::default();
        r0.events.push(Event {
            hash: 111,
            bucket: 1,
            time_ns: 50_000_000,
        });
        let mut r1 = Coverage::default();
        r1.events.push(Event {
            hash: 222,
            bucket: 1,
            time_ns: 50_000_000,
        });
        let peer_reboots = extract_cross_node_pairs(
            &[Some(r0.clone()), Some(r1.clone())],
            &[Some(r0), Some(r1)],
            &[
                (10_000_000, 0, LifecycleResetKind::Crash),
                (12_000_000, 0, LifecycleResetKind::Restart),
                (20_000_000, 0, LifecycleResetKind::Crash),
                (22_000_000, 0, LifecycleResetKind::Restart),
                (50_000_000, 1, LifecycleResetKind::Crash),
            ],
            50_000_000,
        );
        assert_eq!(
            peer_reboots,
            vec![(0, 111, 1, 222, 50_000_000, 1)],
            "peer reboot count must not push node 0's equal-time probe behind node 1's crash (#1590)"
        );
    }

    #[test]
    fn secondary_frontier_evicts_stale_common_pairs_and_readmits_newly_rare_ones() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 400;
        let mut s = Search::new(&cfg, 0, 1, 3);

        // First run populates MAX_SECONDARY_FRONTIER_INSTRUMENTED pairs
        // involving node 0 probe hash 10 (which will become common).
        let j0 = s.next_job().expect("j0");
        let mut r0 = result(&[(feature(1), 10_000_000), (feature(10), 10_000_000)], 100_000_000);
        for i in 0..(MAX_SECONDARY_FRONTIER_INSTRUMENTED as u64) {
            r0.coverage
                .cross_node_pairs
                .push((0, 10, 1, 100 + i, 20_000_000, 0));
        }
        s.take(j0, r0);
        assert_eq!(s.secondary_frontier.len(), MAX_SECONDARY_FRONTIER_INSTRUMENTED);

        // Repeat probe 10 on node 0 across enough runs that it becomes common,
        // evicting all (0:10, 1:100+i) pairs, then emit a brand-new rare pair
        // (0:7777, 1:8888) (#1558).
        for _ in 0..6 {
            let j = s.next_job().expect("job");
            let r = result(&[(feature(10), 10_000_000)], 100_000_000);
            s.take(j, r);
        }
        let j_rare = s.next_job().expect("j_rare");
        let mut r_rare = result(
            &[
                (feature(7777), 12_000_000),
                (
                    Feature {
                        node: 1,
                        point: Point::Probe(8888),
                        bucket: 1,
                    },
                    14_000_000,
                ),
            ],
            100_000_000,
        );
        r_rare
            .coverage
            .cross_node_pairs
            .push((0, 7777, 1, 8888, 14_000_000, 1));
        s.take(j_rare, r_rare);
        assert!(
            s.secondary_frontier
                .contains_key(&SecondaryKey::CrossNodePair {
                    lo_node: 0,
                    lo_hash: 7777,
                    hi_node: 1,
                    hi_hash: 8888,
                }),
            "newly discovered rare pair must not be crowded out by stale common pairs"
        );
        assert!(
            !s.secondary_frontier
                .contains_key(&SecondaryKey::CrossNodePair {
                    lo_node: 0,
                    lo_hash: 10,
                    hi_node: 1,
                    hi_hash: 100,
                }),
            "stale common pair must be evicted"
        );

        // Run many additional branches without probe 10 so probe 10 drops back
        // below the 25% rarity threshold, then emit (0:10, 1:100) again: it
        // must be re-admitted to secondary_frontier even though it was
        // previously seen and evicted (#1579).
        for _ in 0..30 {
            let j = s.next_job().expect("job");
            let r = result(&[(feature(1), 10_000_000)], 100_000_000);
            s.take(j, r);
        }
        let j_readmit = s.next_job().expect("j_readmit");
        let mut r_readmit = result(&[(feature(10), 10_000_000)], 100_000_000);
        r_readmit
            .coverage
            .cross_node_pairs
            .push((0, 10, 1, 100, 20_000_000, 0));
        s.take(j_readmit, r_readmit);
        assert!(
            s.secondary_frontier
                .contains_key(&SecondaryKey::CrossNodePair {
                    lo_node: 0,
                    lo_hash: 10,
                    hi_node: 1,
                    hi_hash: 100,
                }),
            "previously evicted pair must re-enter secondary_frontier when rare again (#1579)"
        );
    }

    #[test]
    fn uninstrumented_switch_coverage_drives_guided_search() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 80;
        let mut s = Search::new(&cfg, 0, 2, 3);

        let mut saw_secondary_fork = false;
        let mut max_depth = 0usize;
        while let Some(job) = s.next_job() {
            let depth = job.lineage.len().saturating_sub(1);
            max_depth = max_depth.max(depth);
            if matches!(job.target, Some(Target::Secondary(SecondaryKey::SwitchSig(_)))) {
                saw_secondary_fork = true;
            }
            let mut r = result(&[], 100_000_000);
            // Every new depth unlocks a distinct switch signature.
            let sig = 0x1000 + (depth as u64) * 100 + (job.lineage.last().unwrap().seed % 3);
            r.coverage.switch_sigs.push((sig, 20_000_000 + depth as u64 * 10_000_000, 0));
            s.take(job, r);
        }
        let finished = s.finish();
        assert!(
            saw_secondary_fork,
            "uninstrumented cluster must fork on black-box NetSwitch signatures"
        );
        assert!(
            max_depth >= 2,
            "black-box switch coverage must climb deeper lineages (got depth {max_depth})"
        );
        assert!(finished.switch_features >= 3);
        assert!(!finished.corpus.is_empty());
    }

    #[test]
    fn secondary_pool_does_not_preempt_or_dilute_rare_primary_probes() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 400;
        let mut s = Search::new(&cfg, 0, 1, 3);

        // Seed 1 rare primary probe + 1 common primary probe + > MAX_SECONDARY_FRONTIER_INSTRUMENTED
        // cross-node pairs + switch sigs (switch sigs must stay out of secondary_frontier
        // once primary probes exist).
        let j0 = s.next_job().expect("j0");
        let mut r0 = result(&[(feature(1), 10_000_000), (feature(2), 15_000_000)], 100_000_000);
        for i in 0..(MAX_SECONDARY_FRONTIER_INSTRUMENTED as u64 + 64) {
            r0.coverage
                .cross_node_pairs
                .push((0, 10, 1, 20 + i, 20_000_000, 0));
            r0.coverage.switch_sigs.push((i + 1, 20_000_000, 0));
        }
        s.take(j0, r0);
        assert_eq!(
            s.secondary_frontier.len(),
            MAX_SECONDARY_FRONTIER_INSTRUMENTED,
            "secondary frontier must respect MAX_SECONDARY_FRONTIER_INSTRUMENTED cap"
        );
        assert!(
            s.secondary_frontier
                .keys()
                .all(|k| matches!(k, SecondaryKey::CrossNodePair { .. })),
            "raw SwitchSig entries must not enter secondary_frontier when primary probes exist"
        );

        // Make feature(1) common across 10 runs while feature(2) stays rare,
        // injecting a brand-new secondary pair each run; novel_point_epoch must NOT bump.
        let epoch_before = s.novel_point_epoch;
        for step in 0..10u64 {
            let j = s.next_job().expect("job");
            let mut r = result(&[(feature(1), 10_000_000)], 100_000_000);
            r.coverage
                .cross_node_pairs
                .push((0, 1000 + step, 1, 2000 + step, 30_000_000, 1));
            s.take(j, r);
        }
        assert_eq!(
            s.novel_point_epoch, epoch_before,
            "secondary pairs/switch sigs must not preempt active primary probe bursts"
        );

        // Sample 160 target picks while rare primary probe exists: primary probes keep >= 75%.
        let mut primary_picks = 0usize;
        let mut secondary_picks = 0usize;
        for _ in 0..160 {
            let (target, _, _, _) = s.pick_target(0);
            match target {
                Target::Feature(_) => primary_picks += 1,
                Target::Secondary(_) => secondary_picks += 1,
                Target::Max { .. } | Target::Trigger(_) | Target::Order => {}
            }
        }
        assert!(
            primary_picks >= 120,
            "rare primary probes must retain >= 75% share (primary={primary_picks}, secondary={secondary_picks})"
        );
    }

    #[test]
    fn minimize_lineage_strips_steps_faults_delayed_buggify_and_flags() {
        let essential_fault = BranchFault::Crash { node: 1 };
        let essential_delayed = (50_000_000u64, BranchFault::Heal);
        let target_reason = "node driver: assertion failed: linearizability".to_string();

        let original = vec![
            LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 50_000_000,
                seed: 1,
                schedule: 1,
                buggify: true,
                nemesis: true,
                force_buggify: vec![(0x1111, true)],
                faults: vec![BranchFault::Pause { node: 0 }],
                delayed_faults: Vec::new(),
            },
            LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 90_000_000,
                seed: 2,
                schedule: 2,
                buggify: true,
                nemesis: true,
                force_buggify: Vec::new(),
                faults: vec![BranchFault::Heal],
                delayed_faults: Vec::new(),
            },
            LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 140_000_000,
                seed: 3,
                schedule: 3,
                buggify: true,
                nemesis: true,
                force_buggify: vec![(0x2222, true), (0x3333, false)],
                faults: vec![BranchFault::Pause { node: 2 }, essential_fault.clone()],
                delayed_faults: vec![
                    (10_000_000, BranchFault::Resume { node: 2 }),
                    essential_delayed.clone(),
                ],
            },
        ];

        let mk_outcome = |lineage: &[LineageStep], failed: bool, reason: &str| BranchOutcome {
            interventions: Vec::new(),
            seed: lineage.last().map_or(0, |s| s.seed),
            schedule: lineage.last().map_or(0, |s| s.schedule),
            passed: !failed,
            stop: ClusterStop::Completed,
            cluster_ns: 300_000_000,
            cluster_step: 100,
            wall_ms: 5,
            rewind_us: 100,
            pages_rewritten: 0,
            failure_reasons: if failed { vec![reason.into()] } else { Vec::new() },
            depth: lineage.len().saturating_sub(1),
            lineage: lineage.to_vec(),
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 0,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };

        let fail = mk_outcome(&original, true, &target_reason);
        let summary = minimize_lineage_with(50_000_000, &fail, 64, None, &mut |batch| BatchEval {
            outcomes: batch
                .iter()
                .map(|lin| {
                    let has_fault = lin
                        .iter()
                        .any(|s| s.faults.contains(&essential_fault));
                    let has_delayed = lin
                        .iter()
                        .any(|s| s.delayed_faults.contains(&essential_delayed));
                    Some(mk_outcome(lin, has_fault && has_delayed, &target_reason))
                })
                .collect(),
            transport_error: None,
        });

        assert!(summary.trials > 0 && summary.trials <= 64);
        assert_eq!(summary.error_trials, 0);
        assert!(!summary.incomplete);
        assert!(summary.error.is_none());
        let min = summary.outcome;
        assert_eq!(min.lineage.len(), 1, "redundant prefix steps must be stripped");
        let step = &min.lineage[0];
        assert_eq!(step.from_ns, 50_000_000, "unused baseline wait collapses to root_ns");
        assert_eq!(step.faults, vec![essential_fault.clone()]);
        assert_eq!(step.delayed_faults, vec![essential_delayed]);
        assert!(step.force_buggify.is_empty());
        assert!(!step.nemesis);
        assert!(!step.buggify);
        assert_eq!(min.failure_reasons, vec![target_reason.clone()]);

        // Warm-up failure reproducible on the unbranched root must collapse to
        // an empty 0-step lineage (#1581).
        let root_fail = minimize_lineage_with(50_000_000, &fail, 64, None, &mut |batch| BatchEval {
            outcomes: batch
                .iter()
                .map(|lin| Some(mk_outcome(lin, true, &target_reason)))
                .collect(),
            transport_error: None,
        });
        assert!(
            root_fail.outcome.lineage.is_empty(),
            "unbranched warm-root failure must minimize to 0 steps"
        );
        assert!(!root_fail.incomplete);

        // Partial batch failure (#1582, #1593): worker 1 completes a verified
        // 1-step reduction in the same batch where worker 2 dies; the verified
        // reduction from the surviving worker must be kept!
        let partial = minimize_lineage_with(50_000_000, &fail, 64, None, &mut |batch| {
            let mut outcomes = vec![None; batch.len()];
            for (i, lin) in batch.iter().enumerate() {
                if lin.len() == 1 && lin[0].faults.contains(&essential_fault) {
                    outcomes[i] = Some(mk_outcome(lin, true, &target_reason));
                }
            }
            BatchEval {
                outcomes,
                transport_error: Some("explore worker pipe broken".into()),
            }
        });
        assert_eq!(
            partial.outcome.lineage.len(),
            1,
            "verified reduction completed by surviving worker in a partially failed batch must be preserved (#1593)"
        );
        assert!(partial.incomplete);
        assert!(partial.error_trials > 0);
        assert!(
            partial
                .error
                .as_deref()
                .is_some_and(|e| e.contains("worker pipe broken"))
        );

        // Fixpoint outer loop (#1595): step 0 cannot be dropped while step 1
        // still has `nemesis = true`, but once Pass 3 clears `nemesis` on step 1,
        // revisiting Pass 1 drops step 0 cleanly.
        let fixpoint_orig = vec![
            LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 50_000_000,
                seed: 1,
                schedule: 1,
                buggify: false,
                nemesis: false,
                force_buggify: Vec::new(),
                faults: Vec::new(),
                delayed_faults: Vec::new(),
            },
            LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 90_000_000,
                seed: 2,
                schedule: 2,
                buggify: false,
                nemesis: true,
                force_buggify: Vec::new(),
                faults: Vec::new(),
                delayed_faults: Vec::new(),
            },
        ];
        let fp_fail = mk_outcome(&fixpoint_orig, true, &target_reason);
        let fp_min = minimize_lineage_with(50_000_000, &fp_fail, 64, None, &mut |batch| BatchEval {
            outcomes: batch
                .iter()
                .map(|lin| {
                    let reproduces = match lin.as_slice() {
                        [a, b] => a.seed == 1 && b.seed == 2,
                        [b] => b.seed == 2 && !b.nemesis,
                        _ => false,
                    };
                    Some(mk_outcome(lin, reproduces, &target_reason))
                })
                .collect(),
            transport_error: None,
        });
        assert_eq!(
            fp_min.outcome.lineage.len(),
            1,
            "fixpoint pass must revisit step deletion after Pass 3 simplifies step 1 (#1595)"
        );
        assert!(!fp_min.outcome.lineage[0].nemesis);
    }

    #[test]
    fn minimize_lineage_removes_coupled_buggify_and_reports_errors_and_budget() {
        let original = vec![LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 50_000_000,
            seed: 7,
            schedule: 7,
            buggify: true,
            nemesis: false,
            force_buggify: vec![(0xdead, false)],
            faults: Vec::new(),
            delayed_faults: Vec::new(),
        }];
        let fail = BranchOutcome {
            interventions: Vec::new(),
            seed: 7,
            schedule: 7,
            passed: false,
            stop: ClusterStop::Completed,
            cluster_ns: 200_000_000,
            cluster_step: 50,
            wall_ms: 1,
            rewind_us: 1,
            pages_rewritten: 0,
            failure_reasons: vec!["node driver: coupled bug".into()],
            depth: 0,
            lineage: original.clone(),
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 0,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };

        // Failure reproduces when `buggify` is false (no overrides), OR when
        // `buggify` is true WITH `(0xdead, false)` pinning the site off; it
        // passes when `buggify` is true without the override, and passes on the
        // empty lineage. Pass 3 must disable `buggify` + clear `force_buggify`
        // together (#1563).
        let coupled = minimize_lineage_with(50_000_000, &fail, 64, None, &mut |batch| BatchEval {
            outcomes: batch
                .iter()
                .map(|lin| {
                    let reproduces = lin.first().is_some_and(|s| {
                        !s.buggify || s.force_buggify.contains(&(0xdead, false))
                    });
                    let mut out = fail.clone();
                    out.lineage = lin.clone();
                    out.passed = !reproduces;
                    if !reproduces {
                        out.failure_reasons.clear();
                    }
                    Some(out)
                })
                .collect(),
            transport_error: None,
        });
        assert_eq!(coupled.outcome.lineage.len(), 1);
        assert!(!coupled.outcome.lineage[0].buggify);
        assert!(coupled.outcome.lineage[0].force_buggify.is_empty());
        assert_eq!(coupled.error_trials, 0);
        assert!(!coupled.incomplete);

        // Worker errors during minimization must be counted and mark the
        // summary incomplete (#1562).
        let errored = minimize_lineage_with(50_000_000, &fail, 64, None, &mut |batch| BatchEval {
            outcomes: batch
                .iter()
                .map(|lin| Some(BranchOutcome::errored(lin.clone(), "worker timed out".into())))
                .collect(),
            transport_error: None,
        });
        assert!(errored.error_trials > 0);
        assert!(errored.incomplete);
    }

    #[test]
    fn minimize_lineage_rejects_different_failure_reason_and_respects_budget() {
        let mk_step = |from_ns: u64, seed: u64| LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns,
            seed,
            schedule: seed,
            buggify: false,
            nemesis: true,
            force_buggify: Vec::new(),
            faults: vec![BranchFault::Heal],
            delayed_faults: Vec::new(),
        };
        let original = vec![mk_step(50_000_000, 1), mk_step(100_000_000, 2)];
        let fail = BranchOutcome {
            interventions: Vec::new(),
            seed: 2,
            schedule: 2,
            passed: false,
            stop: ClusterStop::Completed,
            cluster_ns: 200_000_000,
            cluster_step: 50,
            wall_ms: 1,
            rewind_us: 1,
            pages_rewritten: 0,
            failure_reasons: vec!["node driver: bug A".into()],
            depth: 1,
            lineage: original.clone(),
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 0,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };

        let mut timeout = fail.clone();
        timeout.stop = ClusterStop::TimedOut;
        timeout.failure_reasons = vec![crate::cluster::CLUSTER_WALL_TIMEOUT_REASON.into()];
        let mut limited = timeout.clone();
        limited.budget_cutoff = true;
        assert!(!outcome_matches_failure(&limited, &timeout));
        let interrupted =
            minimize_lineage_with(50_000_000, &timeout, 8, None, &mut |batch| BatchEval {
                outcomes: batch
                    .iter()
                    .map(|lin| {
                        let mut out = limited.clone();
                        out.lineage.clone_from(lin);
                        Some(out)
                    })
                    .collect(),
                transport_error: None,
            });
        assert!(interrupted.incomplete);
        assert_eq!(interrupted.outcome.lineage, original);

        // Any shrunk candidate triggers a different failure ("bug B"), so the
        // minimizer must reject it and keep the original 2-step lineage.
        let kept = minimize_lineage_with(50_000_000, &fail, 64, None, &mut |batch| BatchEval {
            outcomes: batch
                .iter()
                .map(|lin| {
                    let mut out = fail.clone();
                    out.lineage = lin.clone();
                    out.failure_reasons = vec!["node driver: bug B".into()];
                    Some(out)
                })
                .collect(),
            transport_error: None,
        });
        assert_eq!(kept.outcome.lineage, original);
        assert!(!kept.incomplete);

        // Hard trial cap must never be exceeded and must flag `incomplete`.
        let mut evaluated = 0usize;
        let capped = minimize_lineage_with(50_000_000, &fail, 2, None, &mut |batch| {
            evaluated += batch.len();
            BatchEval {
                outcomes: batch
                    .iter()
                    .map(|lin| {
                        let mut out = fail.clone();
                        out.passed = true;
                        out.failure_reasons.clear();
                        out.lineage = lin.clone();
                        Some(out)
                    })
                    .collect(),
                transport_error: None,
            }
        });
        assert!(capped.trials <= 2 && evaluated <= 2);
        assert!(capped.incomplete);

        // An already-expired wall-clock deadline must stop immediately with
        // 0 trials and flag `incomplete`.
        let mut deadline_evals = 0usize;
        let expired = minimize_lineage_with(
            50_000_000,
            &fail,
            64,
            Some(Instant::now()),
            &mut |batch| {
                deadline_evals += batch.len();
                BatchEval {
                    outcomes: Vec::new(),
                    transport_error: None,
                }
            },
        );
        assert_eq!(deadline_evals, 0);
        assert_eq!(expired.trials, 0);
        assert!(expired.incomplete);
    }

    #[test]
    fn compute_divergence_diff_reports_earliest_probe_network_and_log() {
        let node_names = vec!["node0".into(), "node1".into()];
        let passing = RunTrace {
            reached_fork_boundary: true,
            actual_fork_ns: 100_000_000,
            probes: vec![
                (110_000_000, 0, "heartbeat".into(), 1),
                (140_000_000, 0, "commit-ok".into(), 1),
            ],
            edges: vec![(0, 1, 10), (0, 1, 11)],
            nemesis_faults: Vec::new(),
            net_events: vec![
                TracedNetEvent {
                    ns: 105_000_000,
                    fingerprint: 1,
                    summary: "tx node0 (64B): UDP 10.0.0.1:7000 -> 10.0.0.2:7001".into(),
                    frame_hash: Some(0xaaaa),
                },
                TracedNetEvent {
                    ns: 125_000_000,
                    fingerprint: 2,
                    summary: "tx node1 (64B): UDP 10.0.0.2:7001 -> 10.0.0.1:7000".into(),
                    frame_hash: Some(0xbbbb),
                },
            ],
            console_lines: vec![
                TracedLogLine {
                    at_ns: 108_000_000,
                    node: 0,
                    line: "leader steady".into(),
                    line_hash: 10,
                    truncated: false,
                },
                TracedLogLine {
                    at_ns: 135_000_000,
                    node: 0,
                    line: "write committed".into(),
                    line_hash: 11,
                    truncated: false,
                },
            ],
            probes_truncated: false,
            edges_truncated: false,
            net_truncated: false,
            log_truncated: false,
        };
        let failing = RunTrace {
            reached_fork_boundary: true,
            actual_fork_ns: 100_000_000,
            probes: vec![
                (110_000_000, 0, "heartbeat".into(), 1),
                (131_000_000, 1, "election-started".into(), 1),
            ],
            edges: vec![(0, 1, 10), (1, 1, 42)],
            nemesis_faults: Vec::new(),
            net_events: vec![
                TracedNetEvent {
                    ns: 105_000_000,
                    fingerprint: 1,
                    summary: "tx node0 (64B): UDP 10.0.0.1:7000 -> 10.0.0.2:7001".into(),
                    frame_hash: Some(0xaaaa),
                },
                TracedNetEvent {
                    ns: 120_000_000,
                    fingerprint: 3,
                    summary: "partition (blocked=2, asymmetric=false)".into(),
                    frame_hash: None,
                },
            ],
            console_lines: vec![
                TracedLogLine {
                    at_ns: 108_000_000,
                    node: 0,
                    line: "leader steady".into(),
                    line_hash: 10,
                    truncated: false,
                },
                TracedLogLine {
                    at_ns: 136_000_000,
                    node: 1,
                    line: "split-brain elected".into(),
                    line_hash: 12,
                    truncated: false,
                },
            ],
            probes_truncated: false,
            edges_truncated: false,
            net_truncated: false,
            log_truncated: false,
        };

        let diff = compute_divergence_diff(
            100_000_000,
            &node_names,
            Vec::new(),
            &passing,
            &failing,
        );
        assert!(diff.boundary_reached);
        assert!(!diff.trace_truncated);
        assert_eq!(diff.earliest_kind.as_deref(), Some("network"));
        assert_eq!(diff.earliest_ns, Some(120_000_000));
        let p = diff.first_probe.expect("probe divergence");
        assert_eq!(p.at_ns, 131_000_000);
        assert_eq!(p.node, "node1");
        assert_eq!(diff.failing_only_probes, vec!["node1:election-started"]);
        assert_eq!(diff.passing_only_probes, vec!["node0:commit-ok"]);
        assert_eq!(diff.divergent_edges, 2);
        let n = diff.first_net_event.expect("net divergence");
        assert_eq!(n.at_ns, 120_000_000);
        assert!(n.failing.as_deref().unwrap().contains("partition"));
        let l = diff.first_log.expect("log divergence");
        assert_eq!(l.at_ns, 135_000_000);
        assert_eq!(l.line_index, 1);
        assert_eq!(l.node, "node0");

        // Earlier log line must outrank a later network event (#1556),
        // truncated lines sharing a 512B prefix must still diverge by hash (#1565),
        // network events with distinct exact fingerprints must diverge (#1567),
        // probe/edge truncation flags must propagate (#1576),
        // tied-timestamp probe order A,B vs B,A must diverge (#1575), and
        // node1 mismatch at 110ms must beat node0 mismatch at 150ms (#1577).
        let mut earlier_log_pass = passing.clone();
        earlier_log_pass.probes = vec![
            (115_000_000, 0, "alpha".into(), 1),
            (115_000_000, 0, "beta".into(), 1),
        ];
        earlier_log_pass.console_lines = vec![
            TracedLogLine {
                at_ns: 150_000_000,
                node: 0,
                line: "node0-late-pass".into(),
                line_hash: 0x3333,
                truncated: false,
            },
            TracedLogLine {
                at_ns: 110_000_000,
                node: 1,
                line: "long-prefix".into(),
                line_hash: 0x1111,
                truncated: true,
            },
        ];
        earlier_log_pass.net_events[1] = TracedNetEvent {
            ns: 125_000_000,
            fingerprint: 0xaaa1,
            summary: "same-summary".into(),
            frame_hash: None,
        };
        let mut earlier_log_fail = failing.clone();
        earlier_log_fail.probes = vec![
            (115_000_000, 0, "beta".into(), 1),
            (115_000_000, 0, "alpha".into(), 1),
        ];
        earlier_log_fail.console_lines = vec![
            TracedLogLine {
                at_ns: 150_000_000,
                node: 0,
                line: "node0-late-fail".into(),
                line_hash: 0x4444,
                truncated: false,
            },
            TracedLogLine {
                at_ns: 111_000_000,
                node: 1,
                line: "long-prefix".into(),
                line_hash: 0x2222,
                truncated: true,
            },
        ];
        earlier_log_fail.net_events[1] = TracedNetEvent {
            ns: 125_000_000,
            fingerprint: 0xbbb2,
            summary: "same-summary".into(),
            frame_hash: None,
        };
        earlier_log_fail.probes_truncated = true;
        earlier_log_fail.edges_truncated = true;
        earlier_log_fail.net_truncated = true;
        let diff2 = compute_divergence_diff(
            99_000_000,
            &node_names,
            Vec::new(),
            &earlier_log_pass,
            &earlier_log_fail,
        );
        assert_eq!(diff2.fork_at_ns, 100_000_000, "actual paused fork time must be reported");
        assert_eq!(diff2.earliest_kind.as_deref(), Some("log"));
        assert_eq!(diff2.earliest_ns, Some(110_000_000));
        assert_eq!(
            diff2.first_log.as_ref().unwrap().node,
            "node1",
            "node1 110ms mismatch must beat node0 150ms mismatch (#1577)"
        );
        assert_eq!(
            diff2.first_probe.as_ref().unwrap().at_ns,
            115_000_000,
            "tied-timestamp probe reorder A,B vs B,A must diverge (#1575)"
        );
        assert!(diff2.trace_truncated);
        assert!(diff2.truncated_streams.contains(&"probe".to_string()));
        assert!(diff2.truncated_streams.contains(&"edge".to_string()));
        assert!(diff2.truncated_streams.contains(&"network".to_string()));
        assert!(diff2.truncated_streams.contains(&"log_line".to_string()));
        assert!(diff2.first_net_event.is_some());
        assert!(
            diff2
                .first_net_event
                .as_ref()
                .unwrap()
                .failing
                .as_deref()
                .unwrap()
                .contains("fp=")
        );

        // Unreached fork boundary must report boundary_reached = false (#1557).
        let unreached = RunTrace {
            reached_fork_boundary: false,
            actual_fork_ns: 0,
            probes: Vec::new(),
            edges: Vec::new(),
            net_events: Vec::new(),
            nemesis_faults: Vec::new(),
            console_lines: Vec::new(),
            probes_truncated: false,
            edges_truncated: false,
            net_truncated: false,
            log_truncated: false,
        };
        let diff3 = compute_divergence_diff(
            200_000_000,
            &node_names,
            Vec::new(),
            &passing,
            &unreached,
        );
        assert!(!diff3.boundary_reached);
        assert_eq!(diff3.divergent_edges, 0);
        assert!(diff3.earliest_kind.is_none());
    }

    #[test]
    fn observer_captures_console_records_timestamps_and_lifecycle_resets() {
        use falsim_trace::EVENT_HEADER_LEN;
        use falsim_vmm::cluster::ClusterObserver;
        use falsim_vmm::net::NetEvent;

        let mut obs = InMemoryJudgeObserver::new(2);
        obs.enable_trace(100_000_000);
        obs.node_slice_time(0, 105_000_000);
        let msg = b"kernel panic: test\n";
        let total_len = (EVENT_HEADER_LEN + msg.len()) as u32;
        let mut raw_rec = Vec::with_capacity(total_len as usize);
        raw_rec.extend_from_slice(&total_len.to_le_bytes());
        raw_rec.extend_from_slice(&1u16.to_le_bytes()); // kind::CONSOLE
        raw_rec.extend_from_slice(&0u16.to_le_bytes()); // flags
        raw_rec.extend_from_slice(&1u32.to_le_bytes()); // pid
        raw_rec.extend_from_slice(&1u32.to_le_bytes()); // tid
        raw_rec.extend_from_slice(&0u32.to_le_bytes()); // aux
        raw_rec.extend_from_slice(&105_000_000u64.to_le_bytes()); // ns
        raw_rec.extend_from_slice(msg);
        obs.node_record(0, 1, &raw_rec);

        // Unterminated partial line written at 110ms followed by a silent slice
        // at 200ms must retain 110ms when flushed at end-of-run (#1578).
        obs.node_slice_time(1, 110_000_000);
        for &b in b"partial-no-newline" {
            obs.node_serial(1, 2, b);
        }
        obs.node_slice_time(1, 200_000_000);

        obs.net_event(&NetEvent::LinkUpdated {
            ns: 108_000_000,
            from: 0,
            to: 1,
            latency_ns: 1_000_000,
            jitter_ns: 250_000,
            drop_ppm: 0,
            duplicate_ppm: 50_000,
        });
        obs.net_event(&NetEvent::LinkUpdated {
            ns: 108_000_000,
            from: 0,
            to: 1,
            latency_ns: 1_000_000,
            jitter_ns: 500_000,
            drop_ppm: 0,
            duplicate_ppm: 10_000,
        });
        obs.net_event(&NetEvent::NodeCrash {
            ns: 110_000_000,
            node: 1,
        });
        assert_eq!(
            obs.lifecycle_resets,
            vec![(110_000_000, 1, LifecycleResetKind::Crash)]
        );

        let captured = obs.take_trace().expect("trace enabled");
        assert_eq!(captured.console_lines.len(), 2);
        assert_eq!(captured.console_lines[0].at_ns, 105_000_000);
        assert_eq!(captured.console_lines[0].line, "kernel panic: test");
        assert_eq!(captured.console_lines[1].node, 1);
        assert_eq!(captured.console_lines[1].line, "partial-no-newline");
        assert_eq!(
            captured.console_lines[1].at_ns, 110_000_000,
            "unterminated line must keep last-byte timestamp rather than 200ms silent slice (#1578)"
        );
        assert_eq!(captured.net_events.len(), 3);
        assert_ne!(
            captured.net_events[0].fingerprint,
            captured.net_events[1].fingerprint,
            "jitter_ns and duplicate_ppm changes must yield distinct net fingerprints"
        );
    }

    #[test]
    fn select_passing_siblings_and_atomic_reproducer_roundtrip() {
        let s0 = LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 50_000_000,
            seed: 1,
            schedule: 1,
            buggify: false,
            nemesis: true,
            force_buggify: Vec::new(),
            faults: Vec::new(),
            delayed_faults: Vec::new(),
        };
        let s1 = LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 200_000_000,
            seed: 2,
            schedule: 2,
            buggify: true,
            nemesis: true,
            force_buggify: vec![(0x99, true)],
            faults: vec![BranchFault::Crash { node: 0 }],
            delayed_faults: Vec::new(),
        };
        let s1_earlier_pass = LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 120_000_000,
            seed: 9,
            schedule: 9,
            buggify: false,
            nemesis: false,
            force_buggify: Vec::new(),
            faults: Vec::new(),
            delayed_faults: Vec::new(),
        };
        let passing_sibling = BranchOutcome {
            interventions: Vec::new(),
            seed: 9,
            schedule: 9,
            passed: true,
            stop: ClusterStop::Completed,
            cluster_ns: 300_000_000,
            cluster_step: 50,
            wall_ms: 1,
            rewind_us: 1,
            pages_rewritten: 0,
            failure_reasons: Vec::new(),
            depth: 1,
            lineage: vec![s0.clone(), s1_earlier_pass.clone()],
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 0,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };
        let cands = select_passing_sibling_candidates(
            &[s0.clone(), s1.clone()],
            &[passing_sibling],
            50_000_000,
        );
        assert_eq!(cands[0], (vec![s0.clone()], 200_000_000));
        assert_eq!(cands[1].1, 200_000_000);
        assert!(cands[1].0[1].faults.is_empty());
        assert!(cands[1].0[1].force_buggify.is_empty());
        assert!(!cands[2].0[1].nemesis && !cands[2].0[1].buggify);
        // Closest passing sibling with shared prefix s0 stepped earlier at 120ms,
        // so fork_at must be min(200ms, 120ms) = 120ms (#1554).
        assert_eq!(cands[3], (vec![s0.clone(), s1_earlier_pass], 120_000_000));

        // Single-step failure with no faults/nemesis/buggify must still try the
        // empty unbranched warm-root parent (#1568).
        let single_quiet = LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 50_000_000,
            seed: 4,
            schedule: 4,
            buggify: false,
            nemesis: false,
            force_buggify: Vec::new(),
            faults: Vec::new(),
            delayed_faults: Vec::new(),
        };
        let single_cands =
            select_passing_sibling_candidates(&[single_quiet], &[], 50_000_000);
        assert_eq!(single_cands, vec![(Vec::new(), 50_000_000)]);

        let dir = std::env::temp_dir().join(format!(
            "falsim-repro-atomic-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let out_path = dir.join("nested/reproducer.json");
        std::fs::create_dir_all(out_path.parent().unwrap()).expect("mkdir");
        // Pre-create a colliding legacy temp path to verify exclusive unique
        // staging never truncates or deletes another file (#1553).
        let sentinel = out_path.with_file_name(format!(".reproducer.json.{}.tmp", std::process::id()));
        std::fs::write(&sentinel, b"do-not-clobber").expect("write sentinel");

        let spec = ClusterSpecFile {
            name: "demo".into(),
            mem_mib: Some(128),
            cores: Some(1),
            stop_when: Some("all".into()),
            max_virtual_ms: Some(500),
            slice_us: None,
            sched_fuzz_ppm: 0,
            packages: Vec::new(),
            network: Default::default(),
            faults: Vec::new(),
            nemesis: None,
            corpus_in: None,
            corpus_out: None,
            trigger_probes: Vec::new(),
            ebpf: Vec::new(),
            nodes: Vec::new(),
        };
        let branch_template = BranchConfig {
            jitter_ns: Some(250_000),
            ..BranchConfig::default()
        };
        let repro = MinimizedReproducer {
            mode: ExploreMode::Guided,
            interventions: Vec::new(),
            format_version: MINIMIZED_REPRODUCER_VERSION,
            name: "demo".into(),
            spec,
            spec_dir: dir.display().to_string(),
            spec_source: "demo.toml".into(),
            warm_ms: 50,
            warm_until_signal: None,
            warm_cache_entry: None,
            quiesce_ms: 0,
            edge_pause_ppm: 0,
            edge_pause_adaptive: false,
            sched_fuzz_ppm: 0,
            root_ns: 50_000_000,
            seed: 7,
            epoch: 1_700_000_000,
            cpu: CpuModel::V3,
            clock: ClockSource::Exits,
            fast_restart: true,
            mem_mib_override: Some(256),
            cores_override: Some(2),
            max_virtual_ms_override: Some(1_000),
            wall_timeout_ms: Some(15_000),
            base_cluster_id: "0123456789abcdef".into(),
            node_inputs: Vec::new(),
            branch_template,
            lineage: vec![s0, s1],
            stop: ClusterStop::Completed,
            failure_reasons: vec!["node driver: failed".into()],
            divergence: None,
        };
        write_reproducer_atomic(&out_path, &repro).expect("atomic write");
        assert_eq!(
            std::fs::read(&sentinel).expect("sentinel preserved"),
            b"do-not-clobber"
        );
        let decoded = MinimizedReproducer::load(&out_path).expect("load reproducer");
        assert_eq!(decoded.format_version, MINIMIZED_REPRODUCER_VERSION);
        assert_eq!(decoded.name, "demo");
        assert_eq!(decoded.epoch, 1_700_000_000);
        assert_eq!(decoded.wall_timeout_ms, Some(15_000));
        assert_eq!(decoded.base_cluster_id, "0123456789abcdef");
        assert_eq!(decoded.branch_template.jitter_ns, Some(250_000));
        assert_eq!(decoded.mem_mib_override, Some(256));
        assert_eq!(decoded.lineage.len(), 2);

        // Without exact parsing this value alternates between adjacent f64s
        // on each JSON decode. Check both the original and replay releases.
        let mut structured = decoded.clone();
        structured.warm_until_signal = Some(RUST_OPERATIONS_BARRIER.into());
        let seeds = operations::Seeds::parse("[[1.79088e-28]]").unwrap();
        structured.lineage[0].operations = Some(seeds.sequences[0].clone());
        write_reproducer_atomic(&out_path, &structured).unwrap();
        let reloaded = MinimizedReproducer::load(&out_path).unwrap();
        let mut flat = reloaded.clone();
        flat.mode = ExploreMode::Flat;
        assert!(flat.validate().unwrap_err().to_string().contains("flat reproducer"));
        flat.lineage[0].operations = Some(Vec::new());
        assert!(flat.validate().is_err());
        flat.warm_until_signal = None;
        assert!(flat.validate().is_err());
        flat.lineage[0].operations = None;
        flat.validate().unwrap();
        for r in [&structured, &reloaded] {
            let branch = lineage_step_branch(&r.branch_template, &r.lineage[0]);
            let FaultKind::ControlRelease { body, .. } = &branch.faults[0] else {
                panic!("missing operation release");
            };
            assert_eq!(body, b"[1.79088e-28]");
            let input: Vec<f64> = serde_json::from_slice(body).unwrap();
            assert_eq!(input[0].to_bits(), 1.79088e-28_f64.to_bits());
        }

        // Missing base_cluster_id must fail closed on load (#1584).
        let mut missing_id = decoded;
        missing_id.base_cluster_id.clear();
        let bad_path = dir.join("nested/bad_repro.json");
        write_reproducer_atomic(&bad_path, &missing_id).expect("write bad repro");
        assert!(
            MinimizedReproducer::load(&bad_path).is_err(),
            "reproducer without base_cluster_id must fail closed on load (#1584)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn effective_worker_deadline_enforces_monotonic_budget_across_ipc() {
        let started = Instant::now();
        let now_mono = 10_000_000_000u64;
        // Neither wall_timeout nor budget: unbounded.
        assert_eq!(
            effective_worker_deadline(None, None, now_mono, started),
            Some((None, false))
        );
        // Only wall_timeout: governed by wall_timeout.
        assert_eq!(
            effective_worker_deadline(Some(500), None, now_mono, started),
            Some((Some(started + Duration::from_millis(500)), false))
        );
        // Only monotonic budget: bounded by remaining budget.
        assert_eq!(
            effective_worker_deadline(None, Some(now_mono + 1_200_000_000), now_mono, started),
            Some((Some(started + Duration::from_millis(1200)), true))
        );
        // wall_timeout shorter than remaining budget: wall_timeout wins.
        assert_eq!(
            effective_worker_deadline(Some(500), Some(now_mono + 1_200_000_000), now_mono, started),
            Some((Some(started + Duration::from_millis(500)), false))
        );
        // Remaining budget shorter than wall_timeout (e.g. after IPC delay): budget wins.
        assert_eq!(
            effective_worker_deadline(Some(2000), Some(now_mono + 300_000_000), now_mono, started),
            Some((Some(started + Duration::from_millis(300)), true))
        );
        // Expired monotonic cutoff (e.g. worker descheduled past cutoff) returns None.
        assert_eq!(
            effective_worker_deadline(Some(2000), Some(now_mono), now_mono, started),
            None
        );
        assert_eq!(
            effective_worker_deadline(None, Some(now_mono - 10_000_000), now_mono, started),
            None
        );
    }

    #[test]
    fn budget_timeout_preserves_independent_observed_failures_and_matches_reruns() {
        let mut pure_timeout = BranchOutcome {
            interventions: Vec::new(),
            seed: 1,
            schedule: 1,
            passed: false,
            stop: ClusterStop::TimedOut,
            cluster_ns: 10_000,
            cluster_step: 5,
            wall_ms: 100,
            rewind_us: 10,
            pages_rewritten: 0,
            failure_reasons: vec![crate::cluster::CLUSTER_WALL_TIMEOUT_REASON.into()],
            depth: 0,
            lineage: Vec::new(),
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 0,
            budget_cutoff: true,
            error: None,
            max_probes: BTreeMap::new(),
        };
        assert!(
            discard_budget_only_timeout(&mut pure_timeout),
            "budget-only timeout without guest failures must be discarded"
        );

        let mut with_assertion = BranchOutcome {
            interventions: Vec::new(),
            failure_reasons: vec![
                "node n0: failed assertion invariant_x".into(),
                crate::cluster::CLUSTER_WALL_TIMEOUT_REASON.into(),
            ],
            ..pure_timeout
        };
        assert!(
            !discard_budget_only_timeout(&mut with_assertion),
            "budget timeout must preserve already observed guest failures"
        );
        assert!(!with_assertion.passed);
        assert!(with_assertion.budget_cutoff);
        assert_eq!(
            with_assertion.failure_reasons,
            vec!["node n0: failed assertion invariant_x".to_string()]
        );

        // Unconstrained rerun that finishes cleanly with the same assertion must match.
        let completed_rerun = BranchOutcome {
            interventions: Vec::new(),
            stop: ClusterStop::Completed,
            budget_cutoff: false,
            failure_reasons: vec!["node n0: failed assertion invariant_x".into()],
            ..with_assertion.clone()
        };
        assert!(outcome_matches_failure(&completed_rerun, &with_assertion));
        assert!(completes_cutoff(&completed_rerun, &with_assertion, None));
        assert!(!completes_cutoff(&with_assertion, &with_assertion, None));

        // Only cutoff completion can use worker-confirmed prefix evidence.
        let mut partial = with_assertion.clone();
        partial.failure_reasons.push("recovery: k: no linearizable register history at 1 ns".into());
        let mut full = completed_rerun.clone();
        full.failure_reasons.push("recovery: k: no linearizable register history at 2 ns".into());
        let confirmed = Some(crate::recovery::Prefix::capture(&[], 0));
        assert!(!completes_cutoff(&full, &partial, None));
        assert!(completes_cutoff(&full, &partial, confirmed));
        let mut changed = full.clone();
        changed.failure_reasons[1] = "recovery: k: no linearizable register history at 3 ns".into();
        assert!(!outcome_matches_failure(&changed, &full));
        changed.failure_reasons[1] = "recovery: other: no linearizable register history at 2 ns".into();
        assert!(!completes_cutoff(&changed, &partial, confirmed));
        full.failure_reasons.remove(0);
        assert!(!completes_cutoff(&full, &partial, confirmed));
        assert!(matches!(
            ExploreMode::Flat.controls(ChoiceMode::Replay),
            ChoiceMode::Off
        ));
        assert!(matches!(
            ExploreMode::Guided.controls(ChoiceMode::Replay),
            ChoiceMode::Replay
        ));
        assert!(recorded_matches_failure_with_stop(
            &ClusterVerdict::Failed {
                reasons: completed_rerun.failure_reasons.clone(),
            },
            ClusterStop::Completed,
            &with_assertion,
        ));

        let mut partial = with_assertion.clone();
        let mut full = completed_rerun.clone();
        partial
            .interventions
            .push(crate::intervention::Intervention {
                driver: 0,
                driver_boot: 1,
                node: "peer".into(),
                site: "reply".into(),
                filter: serde_json::json!({}).into(),
                armed_at_ns: 1,
                hit: Some(crate::intervention::Hit {
                    boot: 1,
                    seq: 3,
                    at_ns: 5,
                    context: serde_json::json!({"id":7}).into(),
                }),
                decision: None,
                decided_at_ns: None,
            });
        full.interventions.clone_from(&partial.interventions);
        full.interventions[0].decision = Some(falsim_trace::intervention::ResponseAction::Deliver);
        full.interventions[0].decided_at_ns = Some(20);
        assert!(completes_cutoff(&full, &partial, None));
        assert!(!outcome_matches_failure(&full, &partial));
        full.interventions[0].hit.as_mut().unwrap().boot += 1;
        assert!(!completes_cutoff(&full, &partial, None));

        // Unconstrained rerun that hits wall_timeout after emitting the same assertion must also match.
        let timed_out_rerun = BranchOutcome {
            interventions: Vec::new(),
            stop: ClusterStop::TimedOut,
            budget_cutoff: false,
            failure_reasons: vec![
                "node n0: failed assertion invariant_x".into(),
                crate::cluster::CLUSTER_WALL_TIMEOUT_REASON.into(),
            ],
            ..with_assertion.clone()
        };
        assert!(outcome_matches_failure(&timed_out_rerun, &with_assertion));
        assert!(recorded_matches_failure_with_stop(
            &ClusterVerdict::Failed {
                reasons: timed_out_rerun.failure_reasons.clone(),
            },
            ClusterStop::TimedOut,
            &with_assertion,
        ));

        // Timeout-only rerun without the guest assertion must NOT match.
        let timeout_only_rerun = BranchOutcome {
            interventions: Vec::new(),
            stop: ClusterStop::TimedOut,
            budget_cutoff: false,
            failure_reasons: vec![crate::cluster::CLUSTER_WALL_TIMEOUT_REASON.into()],
            ..with_assertion.clone()
        };
        assert!(!outcome_matches_failure(&timeout_only_rerun, &with_assertion));
        assert!(!recorded_matches_failure_with_stop(
            &ClusterVerdict::Failed {
                reasons: timeout_only_rerun.failure_reasons.clone(),
            },
            ClusterStop::TimedOut,
            &with_assertion,
        ));
    }

    #[test]
    fn sancov_filter_resolves_roles_and_rejects_invalid_inputs() {
        let nodes = [
            ("host-a", NodeRole::Service),
            ("host-b", NodeRole::Service),
            ("driver", NodeRole::Driver),
        ];

        assert_eq!(
            SancovFilter::from_scope_and_nodes(None, None)
                .unwrap()
                .resolve_node_mask_meta(&nodes)
                .unwrap(),
            vec![true, true, true]
        );
        assert_eq!(
            SancovFilter::from_scope_and_nodes(Some("services"), None)
                .unwrap()
                .resolve_node_mask_meta(&nodes)
                .unwrap(),
            vec![true, true, false]
        );
        assert_eq!(
            SancovFilter::from_scope_and_nodes(Some("none"), None)
                .unwrap()
                .resolve_node_mask_meta(&nodes)
                .unwrap(),
            vec![false, false, false]
        );
        assert_eq!(
            SancovFilter::from_scope_and_nodes(None, Some(vec!["host-b".into()]))
                .unwrap()
                .resolve_node_mask_meta(&nodes)
                .unwrap(),
            vec![false, true, false]
        );

        assert!(SancovFilter::from_scope_and_nodes(Some("bogus"), None).is_err());
        assert!(
            SancovFilter::from_scope_and_nodes(Some("services"), Some(vec!["host-a".into()]))
                .is_err()
        );
        assert!(SancovFilter::from_scope_and_nodes(None, Some(Vec::new())).is_err());
        assert!(
            SancovFilter::Nodes(vec!["missing".into()])
                .resolve_node_mask_meta(&nodes)
                .is_err()
        );
    }

    #[test]
    fn sancov_edge_noise_does_not_preempt_probe_burst_or_starve_max_frontier() {
        // 1. When explicit probes exist, a brand-new SanCov Point::Edge joins
        //    the corpus without bumping `novel_point_epoch` (preserving active
        //    fork bursts), while a brand-new Point::Probe DOES preempt.
        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 1, 1, 1);
        let j0 = s.next_job().expect("j0");
        s.take(j0, result(&[(feature(10), 10)], 100));
        let epoch_after_probe = s.novel_point_epoch;

        let edge_feat = |idx: u32| Feature {
            node: 0,
            point: Point::Edge {
                module: 1,
                index: idx,
            },
            bucket: 1,
        };
        let j1 = s.next_job().expect("j1");
        s.take(j1, result(&[(feature(10), 10), (edge_feat(1), 20)], 100));
        assert_eq!(
            s.novel_point_epoch, epoch_after_probe,
            "new SanCov edge must not preempt active bursts when explicit probes exist"
        );

        let j2 = s.next_job().expect("j2");
        s.take(j2, result(&[(feature(10), 10), (feature(20), 30)], 100));
        assert_eq!(
            s.novel_point_epoch,
            epoch_after_probe + 1,
            "brand-new explicit probe must still preempt active bursts"
        );

        // 2. Pure-SanCov cluster (zero explicit probes or max_frontier) keeps
        //    full edge-driven burst preemption.
        let mut pure_edge = Search::new(&cfg, 1, 1, 1);
        let pe0 = pure_edge.next_job().expect("pe0");
        pure_edge.take(pe0, result(&[(edge_feat(1), 10)], 100));
        let pe_epoch = pure_edge.novel_point_epoch;
        let pe1 = pure_edge.next_job().expect("pe1");
        pure_edge.take(pe1, result(&[(edge_feat(1), 10), (edge_feat(2), 20)], 100));
        assert_eq!(
            pure_edge.novel_point_epoch,
            pe_epoch + 1,
            "pure-SanCov search without explicit probes must still preempt on new edges"
        );
    }

    #[test]
    fn node_scoped_coverage_keeps_identical_events_distinct_across_nodes() {
        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 0, 1, 2);
        let p = Point::Probe(42);
        let f0 = Feature {
            node: 0,
            point: p,
            bucket: 1,
        };
        let f1 = Feature {
            node: 1,
            point: p,
            bucket: 1,
        };

        // Run 0 hits probe 42 and max_probe 99=100 on node 0 at 10ms.
        let j0 = s.next_job().expect("j0");
        let mut r0 = result(&[(f0, 10_000_000)], 100_000_000);
        r0.coverage.point_first_ns = vec![((0, p), 10_000_000)];
        r0.coverage.max_values.push((0, 99, 100, 10_000_000));
        s.take(j0, r0);
        let epoch_after_n0 = s.novel_point_epoch;
        assert_eq!(s.organic_point_runs.get(&(0, p)), Some(&1));
        assert_eq!(s.organic_point_runs.get(&(1, p)), None);

        // Child forks at 50ms: node 0 inherits (0, p), while node 1 discovers
        // (1, p) and its own max_probe (1, 99)=50 (lower than node 0's 100).
        let child = s.fork_from(0, 50_000_000, 0);
        let mut rc = result(&[(f0, 10_000_000), (f1, 60_000_000)], 100_000_000);
        rc.coverage.point_first_ns = vec![((0, p), 10_000_000), ((1, p), 60_000_000)];
        rc.coverage.max_values.push((0, 99, 100, 10_000_000));
        rc.coverage.max_values.push((1, 99, 50, 60_000_000));
        let out = s.take(child, rc);
        assert!(out.corpus_entry.is_some());
        assert_eq!(
            s.inherited_point_runs.get(&(0, p)),
            Some(&1),
            "node 0 inherited its pre-fork probe"
        );
        assert_eq!(
            s.inherited_point_runs.get(&(1, p)),
            None,
            "node 1 must not inherit node 0's probe"
        );
        assert_eq!(
            s.organic_point_runs.get(&(1, p)),
            Some(&1),
            "node 1 reaching the same probe must count as an organic discovery"
        );
        assert_eq!(
            s.novel_point_epoch,
            epoch_after_n0 + 1,
            "brand-new (node 1, probe) must preempt active bursts"
        );
        assert_eq!(s.max_frontier[&(0, 99)].best_value(), 100);
        assert_eq!(s.max_frontier[&(1, 99)].best_value(), 50);
    }

    #[test]
    fn uninstrumented_syscall_coverage_drives_guided_search_and_respects_probe_priority() {
        use falsim_vmm::coverage::{SC_KIND_BASE, SC_KIND_ENUM0, SYSCALL_ARCH_X86_64};

        let sc_feat = |node: u16, nr: u16, outcome: u16, kind: u8, val: u32| Feature {
            node,
            point: Point::Syscall {
                nr,
                outcome,
                kind,
                val,
            },
            bucket: 1,
        };

        // 1. Uninstrumented cluster (zero probes, zero SanCov): syscall targets
        //    drive guided corpus growth, depth climbing, and burst preemption.
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 40;
        let mut s = Search::new(&cfg, 0, 2, 2);
        let mut max_depth = 0usize;
        while let Some(job) = s.next_job() {
            let depth = job.lineage.len().saturating_sub(1);
            max_depth = max_depth.max(depth);
            let node = (depth % 2) as u16;
            let mut feats = vec![(sc_feat(0, 257, 0, SC_KIND_BASE, 0), 10_000_000)];
            feats.push((
                sc_feat(
                    node,
                    16,
                    if depth % 2 == 0 { 0 } else { 25 },
                    SC_KIND_ENUM0,
                    0x5400 + depth as u32,
                ),
                20_000_000 + depth as u64 * 10_000_000,
            ));
            let mut r = result(&feats, 100_000_000);
            r.coverage.syscall_arches = vec![(0, SYSCALL_ARCH_X86_64), (1, SYSCALL_ARCH_X86_64)];
            s.take(job, r);
        }
        let finished = s.finish();
        assert!(
            max_depth >= 2,
            "syscall-guided search on uninstrumented binary must climb deeper lineages (got {max_depth})"
        );
        assert!(finished.syscall_features >= 3);
        assert!(finished
            .corpus
            .iter()
            .any(|e| !e.new_syscalls.is_empty()));

        // 2. Instrumented cluster with explicit probes: new syscall features
        //    join the corpus without preempting active probe fork bursts.
        let mut probe_search = Search::new(&cfg, 1, 1, 1);
        let j0 = probe_search.next_job().expect("j0");
        probe_search.take(j0, result(&[(feature(10), 10)], 100));
        let epoch_after_probe = probe_search.novel_point_epoch;

        let j1 = probe_search.next_job().expect("j1");
        let out = probe_search.take(
            j1,
            result(
                &[
                    (feature(10), 10),
                    (sc_feat(0, 202, 110, SC_KIND_ENUM0, 0), 20),
                ],
                100,
            ),
        );
        assert!(out.corpus_entry.is_some());
        assert_eq!(
            probe_search.novel_point_epoch, epoch_after_probe,
            "new syscall target must not preempt active bursts when explicit probes exist"
        );
    }

    #[test]
    fn warm_root_cache_key_tracks_all_inputs_and_load_fails_closed() {
        let dir = std::env::temp_dir().join(format!("falsim-warm-root-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kernel = dir.join("vmlinux");
        let image = dir.join("root.erofs");
        let disk = dir.join("disk.img");
        std::fs::write(&kernel, b"kernel-v1").unwrap();
        std::fs::write(&image, b"image-v1").unwrap();
        std::fs::write(&disk, b"disk-v1").unwrap();

        let make_cfg = |seed_byte: u8| {
            let node_cfg = falsim_vmm::Config {
                kernel: kernel.clone(),
                initrd: Vec::new(),
                image: Some(image.clone()),
                layers: Vec::new(),
                mem_bytes: 128 * 1024 * 1024,
                cmdline: String::new(),
                seed: [seed_byte; 32],
                epoch: 1_700_000_000,
                quantum: 5_000,
                schedule: falsim_trace::schedule::Schedule::default(),
                cpu: CpuModel::Host,
                clock: ClockSource::Exits,
                preemption: falsim_vmm::Preemption::AtExits,
                extras: falsim_vmm::Extras::Absent,
                net: None,
                fb: None,
                disk_mib: None,
                disk_image: Some(disk.clone()),
                disk_image_hash: None,
                disk_dir: None,
                disk_attached: false,
                sources: None,
                nested_kvm: false,
                coverage: false,
                fast_restart: true,
                sched_fuzz_ppm: 0,
                sched_fuzz_seed: None,
                root_blk: None,
                root_blk_hash: None,
            };
            ClusterConfig {
                nodes: vec![ClusterNodeConfig {
                    name: "n0".into(),
                    role: NodeRole::Service,
                    config: node_cfg,
                    clock_skew_ns: 0,
                    clock_drift_ppm: 0,
                    base_seed: 0,
                }],
                network: NetSwitchConfig::default(),
                stop_when: StopWhen::All,
                max_virtual_ns: Some(1_000_000_000),
                stop_at_step: None,
                slice_ns: 50_000,
                parallel: false,
            }
        };

        let cfg = make_cfg(1);
        let k0 = warm_root_cache_key(&cfg, 50_000_000).unwrap();
        assert_eq!(k0, warm_root_cache_key(&cfg, 50_000_000).unwrap());
        assert_ne!(k0, warm_root_cache_key(&cfg, 100_000_000).unwrap());
        assert_ne!(k0, warm_root_cache_key(&make_cfg(2), 50_000_000).unwrap());

        let mut layered = cfg.clone();
        let lower = dir.join("lower.erofs");
        std::fs::write(&lower, b"base").unwrap();
        layered.nodes[0].config.layers.push(lower.clone());
        let key = warm_root_cache_key(&layered, 50_000_000).unwrap();
        assert_ne!(key, k0);
        let (keyed, keyed_key) = prepare_warm_root_cache_key(&layered, 50_000_000, None).unwrap();
        assert_eq!(key, keyed_key);
        assert_eq!(keyed.nodes[0].config.layers[0], lower);
        std::fs::write(&lower, b"new base").unwrap();
        assert_ne!(key, warm_root_cache_key(&layered, 50_000_000).unwrap());

        // Content-addressed OCI blobs under `blobs/sha256/<64-hex>` key off
        // their immutable filename digest without copying or re-reading.
        let blobs = dir.join("blobs/sha256");
        std::fs::create_dir_all(&blobs).unwrap();
        let hex_a = "a".repeat(64);
        let hex_b = "b".repeat(64);
        let blob_a = blobs.join(&hex_a);
        let blob_b = blobs.join(&hex_b);
        std::fs::write(&blob_a, b"erofs-a").unwrap();
        std::fs::write(&blob_b, b"erofs-b").unwrap();
        let mut oci_a = cfg.clone();
        oci_a.nodes[0].config.layers.push(blob_a.clone());
        let mut oci_b = cfg.clone();
        oci_b.nodes[0].config.layers.push(blob_b);
        let ka = warm_root_cache_key(&oci_a, 50_000_000).unwrap();
        let kb = warm_root_cache_key(&oci_b, 50_000_000).unwrap();
        assert_ne!(ka, kb);
        assert_eq!(
            prepare_warm_root_cache_key(&oci_a, 50_000_000, None)
                .unwrap()
                .0
                .nodes[0]
                .config
                .layers[0],
            blob_a
        );

        // Modifying kernel, rootfs, or disk bytes in place must invalidate key.
        std::fs::write(&kernel, b"kernel-v2").unwrap();
        let k_kern = warm_root_cache_key(&cfg, 50_000_000).unwrap();
        assert_ne!(k0, k_kern);
        std::fs::write(&image, b"image-v2").unwrap();
        let k_img = warm_root_cache_key(&cfg, 50_000_000).unwrap();
        assert_ne!(k_kern, k_img);
        std::fs::write(&disk, b"disk-v2").unwrap();
        let k_disk = warm_root_cache_key(&cfg, 50_000_000).unwrap();
        assert_ne!(k_img, k_disk);

        // Each case changes one part of the entry and verifies that restore
        // and GC reject it before using any page references.
        let bad = dir.join("bad-entry");
        SessionDb::create(&cluster_db_path(&bad), "fork_tree").unwrap();
        let bad_kf_bytes = b"not-a-ckf";
        let good_meta = WarmRootMeta {
            version: WARM_ROOT_CACHE_VERSION,
            cache_key: k_disk.clone(),
            kf_blake3: blake3::hash(bad_kf_bytes).to_hex().to_string(),
            root_ns: 50_000_000,
            always_sample: false,
            statuses: vec![None],
            failed_assertions: vec![Vec::new()],
            lifecycle_resets: Vec::new(),
            node_slice_ns: vec![0],
            node_source_roots: vec![None],
            node_source_inputs: vec![None],
            guidance: Vec::new(),
            properties: BTreeMap::new(),
            edge_pauses: 0,
            sched_fuzz_events: 0,
            signals: Vec::new(),
            sim_events: crate::guest_ltl::SimEventLog::default(),
            guest_ltl: crate::guest_ltl::GuestLtlTracker::default(),
        };
        let reset_entry = |meta: &WarmRootMeta, kf: &[u8]| {
            warm_cache::publish(&bad, &k_disk, &WarmRootEnvelope::seal(meta).unwrap(), kf).unwrap();
        };
        let expect_corrupt = |expected_substr: &str| {
            let err = match load_warm_root(
                cfg.clone(),
                &bad,
                &k_disk,
                EdgeBuckets::Presence,
                Vec::new(),
            ) {
                Ok(_) => panic!("expected Corrupt error containing {expected_substr:?}"),
                Err(WarmRootLoadError::Corrupt(e)) => format!("{e:#}"),
                Err(WarmRootLoadError::Runtime(e)) => {
                    panic!("expected Corrupt error, got Runtime: {e:#}")
                }
            };
            assert!(
                err.contains(expected_substr),
                "expected error containing {expected_substr:?}, got {err:?}"
            );
        };

        // An absent row is a miss. The empty table contributes no GC roots.
        expect_corrupt("reading warm-root keyframe");
        assert!(!has_warm_roots(&bad).unwrap());
        assert!(scan_warm_roots(&bad).unwrap().hashes.is_empty());

        let reject = |expected: &str| {
            expect_corrupt(expected);
            let err = scan_warm_roots(&bad).unwrap_err();
            assert!(format!("{err:#}").contains(expected));
        };
        let mut tampered_env = WarmRootEnvelope::seal(&good_meta).unwrap();
        let last = tampered_env.len() - 10;
        tampered_env[last] = if tampered_env[last] == b'a' {
            b'b'
        } else {
            b'a'
        };
        warm_cache::publish(&bad, &k_disk, &tampered_env, bad_kf_bytes).unwrap();
        reject("warm-root metadata digest mismatch");

        let mut wrong_ver = good_meta.clone();
        wrong_ver.version = 999;
        reset_entry(&wrong_ver, bad_kf_bytes);
        reject("warm-root cache version");

        let mut wrong_key = good_meta.clone();
        wrong_key.cache_key = "other-key".into();
        reset_entry(&wrong_key, bad_kf_bytes);
        reject("warm-root cache key mismatch");

        let mut wrong_nodes = good_meta.clone();
        wrong_nodes.statuses = vec![None, None];
        reset_entry(&wrong_nodes, bad_kf_bytes);
        reject("warm-root metadata node count mismatch");

        let mut wrong_src_len = good_meta.clone();
        wrong_src_len.node_source_roots = vec![];
        reset_entry(&wrong_src_len, bad_kf_bytes);
        reject("warm-root metadata node count mismatch");

        let mut unpaired_src = good_meta.clone();
        unpaired_src.node_source_roots = vec![Some([7u8; 32])];
        unpaired_src.node_source_inputs = vec![None];
        reset_entry(&unpaired_src, bad_kf_bytes);
        reject("warm-root VirtioFS source metadata mismatch");

        reset_entry(&good_meta, b"other-kf-bytes");
        reject("warm-root keyframe digest mismatch");

        reset_entry(&good_meta, bad_kf_bytes);
        reject("decoding warm-root cluster keyframe");

        // A failed replacement must preserve the previous generation and
        // every other key in the shared database.
        use diesel::connection::SimpleConnection;
        let mut db = falsim_store::connect_sqlite(&cluster_db_path(&bad), "rw").unwrap();
        warm_cache::publish(&bad, "sibling", b"other", b"snapshot").unwrap();
        let previous = warm_cache::generation(&bad, &k_disk).unwrap().unwrap();
        let original = warm_cache::read(&bad, &k_disk).unwrap();
        db.batch_execute("CREATE TRIGGER fail_root BEFORE INSERT ON warm_roots BEGIN SELECT RAISE(ABORT, 'failed publish'); END;").unwrap();
        assert!(warm_cache::publish(&bad, &k_disk, b"new", b"bad").is_err());
        assert_eq!(
            warm_cache::generation(&bad, &k_disk).unwrap(),
            Some(previous)
        );
        assert_eq!(warm_cache::read(&bad, &k_disk).unwrap(), original);
        db.batch_execute("DROP TRIGGER fail_root").unwrap();
        reset_entry(&good_meta, bad_kf_bytes);
        assert!(warm_cache::generation(&bad, &k_disk).unwrap().unwrap() > previous);
        assert_eq!(warm_cache::read(&bad, "sibling").unwrap().1, b"snapshot");
        drop(db);

        // An existing fork_tree DB created before warm_cache::prepare (e.g. by
        // prepare_sources) has a null manifest_json until warm_cache::prepare
        // backfills it.
        let pre_home = Home::at(dir.join("pre-existing-home"))
            .unwrap()
            .with_entry_point(Path::new("backfill.rs"))
            .unwrap();
        let pre_dir = pre_home.entry_dir().unwrap().to_owned();
        std::fs::create_dir_all(&pre_dir).unwrap();
        let pre_db_path = cluster_db_path(&pre_dir);
        let mut pre_db = SessionDb::create(&pre_db_path, "fork_tree").unwrap();
        assert!(!pre_db.has_cluster_manifest().unwrap());
        drop(pre_db);

        let manifest = crate::cluster_session::test_cluster_manifest(&["n0"]);
        let prepared_dir = warm_cache::prepare_manifest(&pre_home, &manifest).unwrap();
        assert_eq!(prepared_dir, pre_dir);
        let mut check_db = SessionDb::open_readonly(&pre_db_path).unwrap();
        assert!(check_db.has_cluster_manifest().unwrap());
        let stored_manifest = check_db
            .read_cluster_manifest()
            .expect("backfilled cluster manifest");
        assert_eq!(stored_manifest.nodes.len(), 1);
        assert_eq!(stored_manifest.nodes[0].name, "n0");
        drop(check_db);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fault_mutations_cover_clock_and_asymmetric_only_and_respect_quiesce_window() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 1_000;
        cfg.template.buggify_enabled = false;
        cfg.template.fault_window = 50..500;
        cfg.template.nemesis = Some(NemesisConfig {
            tick_ns: 40,
            asymmetric_partition_prob_ppm: 50_000,
            clock_step_prob_ppm: 50_000,
            max_clock_step_ns: 25_000_000,
            clock_drift_prob_ppm: 50_000,
            max_clock_drift_ppm: 1_500,
            clog_prob_ppm: 50_000,
            pause_prob_ppm: 50_000,
            eligible_nodes: vec![0, 1, 2],
            ..NemesisConfig::default()
        });
        let mut s = Search::new(&cfg, 50, 1, 4);
        let first = s.next_job().expect("root");
        // Seed a feature inside the quiesce tail (at 700 > fault_window.end=500).
        s.take(first, result(&[(feature(1), 700)], 1_000));

        let mut saw_asym = false;
        let mut saw_step = false;
        let mut saw_drift = false;
        for _ in 0..400 {
            let job = s.next_job().expect("fork");
            // Lineage step timestamps must stay strictly increasing and < fault_window.end.
            for win in job.lineage.windows(2) {
                assert!(
                    win[0].from_ns < win[1].from_ns,
                    "lineage from_ns not strictly increasing: {:?}",
                    job.lineage
                );
            }
            let step = job.lineage.last().expect("step");
            assert!(
                step.from_ns < 500,
                "fork step at {} entered quiesce tail >= 500",
                step.from_ns
            );
            for (delay_ns, _) in &step.delayed_faults {
                assert!(
                    step.from_ns.saturating_add(*delay_ns) < 500,
                    "delayed fault at {}+{} entered quiesce tail >= 500",
                    step.from_ns,
                    delay_ns
                );
            }
            for f in &step.faults {
                match f {
                    BranchFault::Partition { .. } => {
                        panic!("symmetric Partition emitted when partition_prob_ppm == 0")
                    }
                    BranchFault::AsymmetricPartition { blocked } => {
                        saw_asym = true;
                        assert!(!blocked.is_empty());
                    }
                    BranchFault::StepClock { node, delta_ns } => {
                        saw_step = true;
                        assert!([0, 1, 2].contains(node));
                        assert!((1..=25_000_000).contains(delta_ns));
                    }
                    BranchFault::SetClockDrift { node, drift_ppm } => {
                        saw_drift = true;
                        assert!([0, 1, 2].contains(node));
                        assert!((-1_500..=1_500).contains(drift_ppm));
                    }
                    BranchFault::ClogNode { until_ns, .. } => {
                        assert!(*until_ns <= 500, "clog until_ns {until_ns} exceeded 500");
                    }
                    _ => {}
                }
            }
            s.take(job, result(&[(feature(1), 700)], 1_000));
        }
        assert!(
            saw_asym && saw_step && saw_drift,
            "missing ops: asym={saw_asym} step={saw_step} drift={saw_drift}"
        );
    }

    #[test]
    fn apply_quiesce_faults_validates_window_and_restores_cluster_state() {
        let make_node = |name: &str, role: NodeRole, drift_ppm: i32, disk_mib: Option<u64>| ClusterNodeConfig {
            name: name.into(),
            role,
            config: falsim_vmm::Config {
                kernel: PathBuf::from("/dev/null"),
                initrd: Vec::new(),
                image: None,
                layers: Vec::new(),
                mem_bytes: 64 * 1024 * 1024,
                cmdline: String::new(),
                seed: [0u8; 32],
                epoch: 1_700_000_000,
                quantum: 5_000,
                schedule: falsim_trace::schedule::Schedule::default(),
                cpu: CpuModel::Host,
                clock: ClockSource::Exits,
                preemption: falsim_vmm::Preemption::AtExits,
                extras: falsim_vmm::Extras::Absent,
                net: None,
                fb: None,
                disk_mib,
                disk_image: None,
                disk_image_hash: None,
                disk_dir: None,
                disk_attached: disk_mib.is_some(),
                sources: None,
                nested_kvm: false,
                coverage: false,
                fast_restart: true,
                sched_fuzz_ppm: 0,
                sched_fuzz_seed: None,
                root_blk: None,
                root_blk_hash: None,
            },
            clock_skew_ns: 0,
            clock_drift_ppm: drift_ppm,
            base_seed: 0,
        };
        let mut base = ClusterConfig {
            nodes: vec![
                make_node("n0", NodeRole::Service, 150, Some(16)),
                make_node("n1", NodeRole::Service, -200, None),
                make_node("driver", NodeRole::Driver, 0, None),
            ],
            network: NetSwitchConfig::default(),
            stop_when: StopWhen::All,
            max_virtual_ns: Some(5_000_000_000),
            stop_at_step: None,
            slice_ns: 50_000,
            parallel: false,
        };

        // Zero quiesce is a no-op.
        assert_eq!(apply_quiesce_faults(&mut base, 1_000_000_000, 0).unwrap(), None);
        assert!(base.network.faults.is_empty());

        // Missing max_virtual_ns is rejected.
        let mut unbounded = base.clone();
        unbounded.max_virtual_ns = None;
        let err = apply_quiesce_faults(&mut unbounded, 1_000_000_000, 1_000).unwrap_err();
        assert!(err.to_string().contains("max_virtual_ms"), "{err}");

        // warm_ms + quiesce_ms >= max_virtual_ms is rejected.
        let mut too_long = base.clone();
        let err = apply_quiesce_faults(&mut too_long, 1_000_000_000, 4_000).unwrap_err();
        assert!(err.to_string().contains("must be less than max_virtual_ms"), "{err}");

        // Valid quiesce schedules recovery faults at max_virtual_ns - quiesce_ns
        // for all non-driver nodes while preserving baseline clock drift.
        let mut valid = base.clone();
        let quiesce_at = apply_quiesce_faults(&mut valid, 1_000_000_000, 1_500)
            .unwrap()
            .expect("quiesce_at_ns");
        assert_eq!(quiesce_at, 3_500_000_000);
        let faults: Vec<&FaultKind> = valid
            .network
            .faults
            .iter()
            .map(|sf| {
                assert_eq!(sf.at_ns, 3_500_000_000);
                &sf.kind
            })
            .collect();
        assert_eq!(
            faults,
            vec![
                &FaultKind::SetNemesis { enabled: false },
                &FaultKind::Heal,
                &FaultKind::UnclogAll,
                &FaultKind::Resume { node: 0 },
                &FaultKind::Restart { node: 0 },
                &FaultKind::UnstallDisk { node: 0 },
                &FaultKind::SetDiskError {
                    node: 0,
                    io_error_ppm: 0,
                    until_ns: 3_500_000_000,
                },
                &FaultKind::SetClockDrift {
                    node: 0,
                    drift_ppm: 150,
                },
                &FaultKind::Resume { node: 1 },
                &FaultKind::Restart { node: 1 },
                &FaultKind::SetClockDrift {
                    node: 1,
                    drift_ppm: -200,
                },
            ]
        );
    }

    #[test]
    fn nemesis_materialization_and_ddmin_shrinks_large_fault_trace_to_minimal_pair() {
        let root_ns = 100_000_000u64;
        let orig_step = LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: root_ns,
            seed: 5,
            schedule: 7,
            buggify: false,
            nemesis: true,
            force_buggify: Vec::new(),
            faults: Vec::new(),
            delayed_faults: Vec::new(),
        };
        let fail = BranchOutcome {
            interventions: Vec::new(),
            seed: 5,
            schedule: 7,
            passed: false,
            stop: ClusterStop::Completed,
            cluster_ns: 2_000_000_000,
            cluster_step: 100,
            wall_ms: 10,
            rewind_us: 500,
            pages_rewritten: 0,
            failure_reasons: vec!["node drv: exit status 1".into()],
            depth: 0,
            lineage: vec![orig_step.clone()],
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 10,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };

        // 24 nemesis-fired faults; ONLY the coupled pair Crash(0) @ +600ms and
        // Restart(0) @ +900ms reproduces the failure.
        let mut nemesis_faults: Vec<(u64, BranchFault)> = Vec::new();
        for k in 1u64..=24 {
            let at_ns = root_ns + k * 50_000_000;
            let f = match k {
                12 => BranchFault::Crash { node: 0 },
                18 => BranchFault::Restart { node: 0 },
                n if n % 3 == 0 => BranchFault::Heal,
                n if n % 2 == 0 => BranchFault::StepClock {
                    node: 1,
                    delta_ns: 10_000_000,
                },
                _ => BranchFault::Partition {
                    groups: vec![vec![1], vec![0, 2]],
                },
            };
            nemesis_faults.push((at_ns, f));
        }

        let eval = |cand: &[LineageStep]| -> BranchOutcome {
            let has_nem = cand.iter().any(|s| s.nemesis);
            let has_crash = cand.iter().any(|s| {
                s.delayed_faults
                    .iter()
                    .any(|(d, f)| *d == 600_000_000 && *f == BranchFault::Crash { node: 0 })
            });
            let has_restart = cand.iter().any(|s| {
                s.delayed_faults
                    .iter()
                    .any(|(d, f)| *d == 900_000_000 && *f == BranchFault::Restart { node: 0 })
            });
            let failed = has_nem || (has_crash && has_restart);
            BranchOutcome {
                interventions: Vec::new(),
                passed: !failed,
                failure_reasons: if failed {
                    fail.failure_reasons.clone()
                } else {
                    Vec::new()
                },
                lineage: cand.to_vec(),
                ..fail.clone()
            }
        };

        let first =
            minimize_lineage_with(root_ns, &fail, MAX_MINIMIZE_TRIALS, None, &mut |batch| {
                BatchEval {
                    outcomes: batch.iter().map(|c| Some(eval(c))).collect(),
                    transport_error: None,
                }
            });
        assert!(first.outcome.lineage[0].nemesis);

        let final_sum = try_materialize_and_minimize_nemesis(
            root_ns,
            &fail,
            first,
            &nemesis_faults,
            MAX_MINIMIZE_TRIALS,
            None,
            &mut |batch| BatchEval {
                outcomes: batch.iter().map(|c| Some(eval(c))).collect(),
                transport_error: None,
            },
        );
        assert_eq!(final_sum.nemesis_materialized_faults, 24);
        assert_eq!(final_sum.materialized_mutations, Some(24));
        assert!(!final_sum.incomplete, "ddmin must finish within budget: {final_sum:?}");
        assert_eq!(final_sum.outcome.lineage.len(), 1);
        let step = &final_sum.outcome.lineage[0];
        assert!(!step.nemesis, "minimized step must disable nemesis");
        assert!(step.faults.is_empty());
        assert_eq!(
            step.delayed_faults,
            vec![
                (600_000_000, BranchFault::Crash { node: 0 }),
                (900_000_000, BranchFault::Restart { node: 0 }),
            ]
        );
    }

    #[test]
    fn nemesis_materialization_preserves_verified_reduction_on_mismatch() {
        let root_ns = 50_000_000u64;
        let orig = LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: root_ns,
            seed: 1,
            schedule: 2,
            buggify: false,
            nemesis: true,
            force_buggify: Vec::new(),
            faults: Vec::new(),
            delayed_faults: Vec::new(),
        };
        let fail = BranchOutcome {
            interventions: Vec::new(),
            seed: 1,
            schedule: 2,
            passed: false,
            stop: ClusterStop::Completed,
            cluster_ns: 500_000_000,
            cluster_step: 50,
            wall_ms: 5,
            rewind_us: 100,
            pages_rewritten: 0,
            failure_reasons: vec!["node drv: exit status 2".into()],
            depth: 0,
            lineage: vec![orig.clone()],
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 5,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };
        let pre = MinimizeSummary {
            outcome: fail.clone(),
            materialized_mutations: None,
            nemesis_materialized_faults: 0,
            trials: 2,
            error_trials: 0,
            incomplete: false,
            error: None,
        };
        // Materialized replay passes (does not reproduce the failure).
        let after = try_materialize_and_minimize_nemesis(
            root_ns,
            &fail,
            pre,
            &[(100_000_000, BranchFault::Heal)],
            MAX_MINIMIZE_TRIALS,
            None,
            &mut |batch| BatchEval {
                outcomes: batch
                    .iter()
                    .map(|c| {
                        Some(BranchOutcome {
                            interventions: Vec::new(),
                            passed: true,
                            failure_reasons: Vec::new(),
                            lineage: c.clone(),
                            ..fail.clone()
                        })
                    })
                    .collect(),
                transport_error: None,
            },
        );
        assert_eq!(after.nemesis_materialized_faults, 0);
        assert_eq!(after.outcome.lineage, vec![orig]);
        assert_eq!(after.trials, 3);
    }

    #[test]
    fn group_failures_deduplicates_by_signature_in_first_seen_order() {
        let mk = |seed: u64, passed: bool, reasons: Vec<&str>, error: Option<&str>| BranchOutcome {
            interventions: Vec::new(),
            seed,
            schedule: seed,
            passed,
            stop: ClusterStop::Completed,
            cluster_ns: seed * 1_000_000,
            cluster_step: seed,
            wall_ms: 10,
            rewind_us: 100,
            pages_rewritten: 0,
            failure_reasons: reasons.into_iter().map(String::from).collect(),
            depth: 1,
            lineage: Vec::new(),
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 10,
            budget_cutoff: false,
            error: error.map(String::from),
            max_probes: BTreeMap::new(),
        };
        let outcomes = vec![
            mk(1, true, vec![], None),
            mk(2, false, vec!["node drv: exit status 1"], None),
            mk(3, false, vec!["node n0: crash"], None),
            mk(4, false, vec!["node drv: exit status 1"], None),
            mk(5, false, vec![], Some("worker transport error")),
            mk(6, false, vec!["node n0: crash"], None),
            mk(7, false, vec!["node drv: exit status 1"], None),
        ];
        let mut groups = group_failures(&outcomes);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0.count, 3);
        assert_eq!(groups[0].0.first_seed, 2);
        assert_eq!(groups[0].0.signature, "Completed: node drv: exit status 1");
        assert_eq!(groups[1].0.count, 2);
        assert_eq!(groups[1].0.first_seed, 3);
        assert_eq!(groups[1].0.signature, "Completed: node n0: crash");

        let tmp = tempfile::tempdir().unwrap();
        let home = Home::at(tmp.path().to_owned()).unwrap();
        let mut limited = groups.clone();
        verification::record_groups(&home, &mut limited, 1, None, |o| {
            assert_eq!(o.seed, 2);
            Ok(None)
        });
        assert_eq!(limited[0].0.verification, FailureVerification::DidNotReproduce);
        assert!(matches!(limited[1].0.verification, FailureVerification::Unverified { .. }));

        // A recording error must leave the failure intact and allow the next group.
        let mut attempted = Vec::new();
        verification::record_groups(&home, &mut groups, 2, Some(&outcomes[3]), |o| {
            attempted.push(o.seed);
            if o.seed == 4 {
                bail!("disk full");
            }
            Ok(None)
        });
        assert_eq!(attempted, [4, 3]);
        assert!(matches!(
            &groups[0].0.verification,
            FailureVerification::Error { message } if message.contains("disk full")
        ));
        assert_eq!(groups[0].0.failure_reasons, outcomes[1].failure_reasons);
        assert_eq!(groups[1].0.verification, FailureVerification::DidNotReproduce);
        assert!(groups.iter().all(|(g, _)| g.recorded_run_id.is_none()));
    }

    #[test]
    fn cutoff_matches_only_an_ordered_prefix_of_the_same_nodes_assertions() {
        let a = "node d: step 1: always \"A\" failed".to_string();
        let aa = format!("{a}; step 3: always \"A\" failed");
        let ab = format!("{a}; step 3: always \"B\" failed");
        let prefix = std::slice::from_ref(&a);
        assert!(reasons_match_budget_cutoff(
            std::slice::from_ref(&aa),
            prefix
        ));
        assert!(reasons_match_budget_cutoff(
            std::slice::from_ref(&ab),
            prefix
        ));
        assert!(!reasons_match_budget_cutoff(prefix, &[aa]));
        assert!(!reasons_match_budget_cutoff(
            &[ab.replace("node d", "node x")],
            prefix
        ));
        assert!(!reasons_match_budget_cutoff(
            &[ab.replace('A', "B")],
            prefix
        ));
        assert!(!reasons_match_budget_cutoff(
            prefix,
            &[a.clone(), a.clone()]
        ));
    }

    #[test]
    fn canonicalize_failure_reason_allows_ddmin_and_dedup_across_shifted_assertion_steps() {
        let root_ns = 100_000_000u64;
        let mut faults = Vec::new();
        for k in 1u64..=16 {
            let f = if k == 9 {
                BranchFault::Crash { node: 0 }
            } else {
                BranchFault::Heal
            };
            faults.push((k * 50_000_000, f));
        }
        let step = LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: root_ns,
            seed: 47,
            schedule: 5,
            buggify: false,
            nemesis: false,
            force_buggify: Vec::new(),
            faults: Vec::new(),
            delayed_faults: faults,
        };
        let fail = BranchOutcome {
            interventions: Vec::new(),
            seed: 47,
            schedule: 5,
            passed: false,
            stop: ClusterStop::Completed,
            cluster_ns: 2_000_000_000,
            cluster_step: 100,
            wall_ms: 10,
            rewind_us: 100,
            pages_rewritten: 0,
            failure_reasons: vec![
                "node driver: step 23441: always \"post_quiesce_durable_write\" failed: canary via n1: timeout".into(),
                "node driver: exited with code 1".into(),
            ],
            depth: 0,
            lineage: vec![step],
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 10,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };

        // Every time irrelevant faults are deleted, the failing step number and
        // dynamic detail text shift, yet the same assertion still fails as long
        // as Crash(0) @ 450ms remains. If Crash(0) is dropped, a DIFFERENT
        // assertion fails (which ddmin must reject).
        let summary =
            minimize_lineage_with(root_ns, &fail, MAX_MINIMIZE_TRIALS, None, &mut |batch| {
            let outcomes = batch
                .iter()
                .map(|cand| {
                    let count: usize = cand.iter().map(|s| s.delayed_faults.len()).sum();
                    let has_crash = cand.iter().any(|s| {
                        s.delayed_faults
                            .iter()
                            .any(|(_, f)| *f == BranchFault::Crash { node: 0 })
                    });
                    let shifted_step = 20_000 + count * 100;
                    let reasons = if has_crash {
                        vec![
                            format!(
                                "node driver: step {shifted_step}: always \"post_quiesce_durable_write\" failed: canary via n2: count={count}"
                            ),
                            "node driver: exited with code 1".into(),
                        ]
                    } else {
                        vec![
                            format!(
                                "node driver: step {shifted_step}: always \"different_invariant\" failed: unrelated"
                            ),
                            "node driver: exited with code 1".into(),
                        ]
                    };
                    Some(BranchOutcome {
                        interventions: Vec::new(),
                        passed: false,
                        failure_reasons: reasons,
                        lineage: cand.clone(),
                        ..fail.clone()
                    })
                })
                .collect();
            BatchEval {
                outcomes,
                transport_error: None,
            }
        });
        assert!(!summary.incomplete, "{summary:?}");
        assert_eq!(summary.outcome.lineage.len(), 1);
        assert_eq!(
            summary.outcome.lineage[0].delayed_faults,
            vec![(450_000_000, BranchFault::Crash { node: 0 })]
        );

        // Deduplication groups shifted steps & detail text under one signature,
        // while keeping distinct assertion IDs separate.
        let mut other_step = fail.clone();
        other_step.seed = 48;
        other_step.failure_reasons = vec![
            "node driver: step 19812: always \"post_quiesce_durable_write\" failed: canary via n3: no leader".into(),
            "node driver: exited with code 1".into(),
        ];
        let mut other_inv = fail.clone();
        other_inv.seed = 49;
        other_inv.failure_reasons = vec![
            "node driver: step 19812: unreachable \"split_brain\" reached: term=4".into(),
            "node driver: exited with code 1".into(),
        ];
        let groups = group_failures(&[fail, other_step, other_inv]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0.count, 2);
        assert_eq!(
            groups[0].0.signature,
            "Completed: node driver: always \"post_quiesce_durable_write\" failed; node driver: exited with code 1"
        );
        assert_eq!(groups[1].0.count, 1);
        assert_eq!(
            groups[1].0.signature,
            "Completed: node driver: unreachable \"split_brain\" reached; node driver: exited with code 1"
        );
    }

    #[test]
    fn systematic_failure_circuit_breaker_and_max_failure_groups() {
        let make_fail = |sig: &str, budget_cutoff: bool| {
            let mut r = result(&[], 1_000);
            r.outcome.passed = false;
            r.outcome.failure_reasons = vec![sig.to_string()];
            r.outcome.budget_cutoff = budget_cutoff;
            r
        };
        let make_pass = || result(&[], 1_000);

        // 1. Systematic failure triggers after 10 runs with >= 80% on one canonical signature.
        let mut cfg = config(ExploreMode::Flat);
        cfg.max_branches = 100;
        cfg.stop_on_failure = false;
        cfg.abort_on_systematic_failure = true;
        let mut s = Search::new(&cfg, 0, 1, 1);
        for i in 0..9 {
            let job = s.next_job().expect("job before threshold");
            if i == 0 {
                s.take(job, make_pass());
            } else {
                s.take(
                    job,
                    make_fail(
                        &format!("node driver: step {}: always \"init\" failed: err {i}", 100 + i),
                        false,
                    ),
                );
            }
            assert!(s.aborted_reason.is_none(), "must not abort before 10 runs");
        }
        // 10th run makes 9/10 (90%) failing with the same canonical signature -> abort.
        let job = s.next_job().expect("10th job");
        s.take(
            job,
            make_fail("node driver: step 999: always \"init\" failed: err 9", false),
        );
        assert!(
            s.next_job().is_none(),
            "search must stop dispatching once systematic failure aborts"
        );
        let res = s.finish();
        assert!(
            res.aborted_reason
                .as_deref()
                .is_some_and(|r| r.contains("9/10") && r.contains("always \"init\" failed")),
            "unexpected aborted_reason: {:?}",
            res.aborted_reason
        );

        // 2. Diverse failure signatures below 80% do NOT trigger systematic abort.
        let mut s_div = Search::new(&cfg, 0, 1, 1);
        for i in 0..12 {
            let job = s_div.next_job().expect("diverse job");
            let sig = if i % 2 == 0 {
                "node driver: always \"inv_a\" failed"
            } else {
                "node driver: always \"inv_b\" failed"
            };
            s_div.take(job, make_fail(sig, false));
        }
        assert!(s_div.aborted_reason.is_none());
        assert!(s_div.next_job().is_some());

        // 3. Budget-cutoff failures do NOT count toward systematic abort.
        let mut s_cut = Search::new(&cfg, 0, 1, 1);
        for _ in 0..12 {
            let job = s_cut.next_job().expect("cutoff job");
            s_cut.take(job, make_fail("node driver: always \"init\" failed", true));
        }
        assert!(s_cut.aborted_reason.is_none());

        // 4. max_failure_groups stops dispatch as soon as N distinct signatures appear.
        let mut cfg_groups = config(ExploreMode::Flat);
        cfg_groups.max_branches = 100;
        cfg_groups.stop_on_failure = false;
        cfg_groups.max_failure_groups = Some(2);
        let mut s_grp = Search::new(&cfg_groups, 0, 1, 1);
        let j1 = s_grp.next_job().unwrap();
        s_grp.take(j1, make_fail("node driver: step 1: always \"a\" failed: x", false));
        assert!(s_grp.next_job().is_some());
        let j2 = s_grp.next_job().unwrap();
        s_grp.take(j2, make_fail("node driver: step 2: always \"a\" failed: y", false));
        // Still only 1 distinct canonical signature -> keep dispatching.
        assert!(s_grp.next_job().is_some());
        let j3 = s_grp.next_job().unwrap();
        s_grp.take(j3, make_fail("node driver: step 3: always \"b\" failed: z", false));
        // Now 2 distinct canonical signatures -> stop dispatching.
        assert!(s_grp.next_job().is_none());
        assert!(s_grp.finish().aborted_reason.is_none());
    }

    #[test]
    fn default_explore_jobs_scales_with_node_count() {
        let one = default_explore_jobs(1);
        let four = default_explore_jobs(4);
        assert!(one >= 1);
        assert!(four >= 1);
        assert!(four <= one);
        assert_eq!(default_explore_jobs(0), one);
    }

    #[test]
    fn warm_root_cache_key_distinguishes_warm_until_signal() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-warm-signal-key-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kpath = dir.join("vmlinux");
        std::fs::write(&kpath, b"fake-kernel").unwrap();
        let cfg = ClusterConfig {
            nodes: vec![ClusterNodeConfig {
                name: "n0".into(),
                role: NodeRole::Driver,
                clock_skew_ns: 0,
                clock_drift_ppm: 0,
                base_seed: 0,
                config: falsim_vmm::Config {
                    kernel: kpath,
                    initrd: Vec::new(),
                    image: None,
                    layers: Vec::new(),
                    mem_bytes: 64 * 1024 * 1024,
                    cmdline: String::new(),
                    seed: [0u8; 32],
                    epoch: 1_700_000_000,
                    quantum: 5_000,
                    schedule: falsim_trace::schedule::Schedule::default(),
                    cpu: CpuModel::V3,
                    clock: ClockSource::Exits,
                    preemption: falsim_vmm::Preemption::AtExits,
                    extras: falsim_vmm::Extras::Absent,
                    net: None,
                    fb: None,
                    disk_mib: None,
                    disk_image: None,
                    disk_image_hash: None,
                    disk_dir: None,
                    disk_attached: false,
                    sources: None,
                    nested_kvm: false,
                    coverage: false,
                    fast_restart: true,
                    sched_fuzz_ppm: 0,
                    sched_fuzz_seed: None,
                    root_blk: None,
                    root_blk_hash: None,
                },
            }],
            network: NetSwitchConfig::default(),
            stop_when: StopWhen::All,
            max_virtual_ns: Some(1_000_000_000),
            stop_at_step: None,
            slice_ns: 1_000_000,
            parallel: false,
        };
        let k_fixed = warm_root_cache_key(&cfg, 50_000_000).unwrap();
        let k_none = warm_root_cache_key_with_signal(&cfg, 50_000_000, None).unwrap();
        let k_ready = warm_root_cache_key_with_signal(&cfg, 50_000_000, Some("ready")).unwrap();
        let k_init = warm_root_cache_key_with_signal(&cfg, 50_000_000, Some("init")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(k_fixed, k_none);
        assert_ne!(k_fixed, k_ready);
        assert_ne!(k_ready, k_init);
    }

    #[test]
    fn antithesis_guidance_drives_max_frontier_without_polluting_max_probes() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 6;
        cfg.stop_on_failure = false;
        let mut s = Search::new(&cfg, 0, 1, 1);

        let make_run = |diff: f64, bool_true: u64, probe_val: u64, at_ns: u64| -> RunResult {
            let num_score = falsim_trace::sdk::f64_to_sortable_u64(diff).unwrap();
            let mut r = result(&[], 1000);
            r.coverage.names = vec![(42, "raft_term".to_string())];
            r.coverage.max_values = vec![
                (0, 42, probe_val, at_ns),
                (0, guidance_hash("lag"), num_score, at_ns),
                (0, guidance_hash("all_ready"), bool_true, at_ns),
            ];
            r.coverage.guidance = vec![
                GuidanceBranchObs {
                    node: 0,
                    id: "lag".into(),
                    kind: falsim_trace::sdk::GuidanceKind::Numeric,
                    maximize: true,
                    best_score: num_score,
                    best_value: diff,
                    at_ns,
                    hits: 2,
                },
                GuidanceBranchObs {
                    node: 0,
                    id: "all_ready".into(),
                    kind: falsim_trace::sdk::GuidanceKind::Boolean,
                    maximize: true,
                    best_score: bool_true,
                    best_value: bool_true as f64,
                    at_ns,
                    hits: 1,
                },
            ];
            r
        };

        let j1 = s.next_job().unwrap();
        s.take(j1, make_run(-10.0, 1, 5, 100));
        assert_eq!(s.corpus.len(), 1);
        assert!(s.max_frontier[&(0, guidance_hash("lag"))].is_float);
        assert!(!s.max_frontier[&(0, guidance_hash("all_ready"))].is_float);

        // Numeric guidance improves from -10.0 -> +0.5 (crosses zero: float milestone!)
        let j2 = s.next_job().unwrap();
        s.take(j2, make_run(0.5, 1, 5, 100));
        assert_eq!(s.corpus.len(), 2);
        let mf_lag = &s.max_frontier[&(0, guidance_hash("lag"))];
        assert!(mf_lag.is_milestone(
            falsim_trace::sdk::f64_to_sortable_u64(-10.0).unwrap(),
            falsim_trace::sdk::f64_to_sortable_u64(0.5).unwrap(),
        ));
        assert!(!mf_lag.is_milestone(
            falsim_trace::sdk::f64_to_sortable_u64(10.0).unwrap(),
            falsim_trace::sdk::f64_to_sortable_u64(10.5).unwrap(),
        ));
        assert!(mf_lag.is_milestone(
            falsim_trace::sdk::f64_to_sortable_u64(10.0).unwrap(),
            falsim_trace::sdk::f64_to_sortable_u64(13.0).unwrap(),
        ));

        // Boolean guidance improves from 1 -> 3.
        let j3 = s.next_job().unwrap();
        s.take(j3, make_run(-2.0, 3, 5, 100));
        assert_eq!(s.corpus.len(), 3);

        let res = s.finish();
        assert_eq!(res.max_probes.len(), 1);
        assert_eq!(res.max_probes["raft_term"], 5);
        assert_eq!(res.guidance.len(), 2);
        assert_eq!(res.guidance["lag"].best_value, 0.5);
        assert_eq!(res.guidance["lag"].hits, 6);
        assert_eq!(res.guidance["all_ready"].best_value, 3.0);
        assert_eq!(res.guidance["all_ready"].hits, 3);
    }

    #[test]
    fn property_catalog_aggregation_and_unmet_properties() {
        use falsim_trace::sdk::PropertyKind;

        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 2;
        cfg.stop_on_failure = false;
        let mut s = Search::new(&cfg, 0, 1, 1);

        let make_run = |props: Vec<(String, PropertyBranchObs)>| -> RunResult {
            let mut r = result(&[], 1000);
            r.coverage.properties = props;
            r
        };

        // Branch 1: catalog entries + some_hit false, always_hit true.
        let j1 = s.next_job().unwrap();
        s.take(
            j1,
            make_run(vec![
                (
                    "always_unhit".into(),
                    PropertyBranchObs {
                        kind: PropertyKind::Always,
                        must_hit: true,
                        registered: true,
                        hits: 0,
                        true_hits: 0,
                        false_hits: 0,
                        inconclusive_hits: 0,
                    },
                ),
                (
                    "always_optional".into(),
                    PropertyBranchObs {
                        kind: PropertyKind::AlwaysOrUnreachable,
                        must_hit: false,
                        registered: true,
                        hits: 0,
                        true_hits: 0,
                        false_hits: 0,
                        inconclusive_hits: 0,
                    },
                ),
                (
                    "sometimes_never".into(),
                    PropertyBranchObs {
                        kind: PropertyKind::Sometimes,
                        must_hit: true,
                        registered: true,
                        hits: 2,
                        true_hits: 0,
                        false_hits: 2,
                        inconclusive_hits: 0,
                    },
                ),
                (
                    "sometimes_hit".into(),
                    PropertyBranchObs {
                        kind: PropertyKind::Sometimes,
                        must_hit: true,
                        registered: true,
                        hits: 1,
                        true_hits: 0,
                        false_hits: 1,
                        inconclusive_hits: 0,
                    },
                ),
                (
                    "reachable_never".into(),
                    PropertyBranchObs {
                        kind: PropertyKind::Reachable,
                        must_hit: true,
                        registered: true,
                        hits: 0,
                        true_hits: 0,
                        false_hits: 0,
                        inconclusive_hits: 0,
                    },
                ),
                (
                    "unreachable_ok".into(),
                    PropertyBranchObs {
                        kind: PropertyKind::Unreachable,
                        must_hit: false,
                        registered: true,
                        hits: 0,
                        true_hits: 0,
                        false_hits: 0,
                        inconclusive_hits: 0,
                    },
                ),
            ]),
        );

        // Branch 2: sometimes_hit succeeds once!
        let j2 = s.next_job().unwrap();
        s.take(
            j2,
            make_run(vec![(
                "sometimes_hit".into(),
                PropertyBranchObs {
                    kind: PropertyKind::Sometimes,
                    must_hit: true,
                    registered: true,
                    hits: 1,
                    true_hits: 1,
                    false_hits: 0,
                    inconclusive_hits: 0,
                },
            )]),
        );

        let res = s.finish();
        let sh = &res.properties["sometimes_hit"];
        assert_eq!((sh.hits, sh.true_hits, sh.false_hits), (2, 1, 1));
        assert_eq!((sh.branches_hit, sh.branches_true, sh.branches_false), (2, 1, 1));

        let unmet = compute_unmet_properties(&res.properties);
        assert_eq!(unmet.len(), 3, "unmet={unmet:?}");
        assert!(unmet.iter().any(|u| u.contains("always \"always_unhit\"")));
        assert!(unmet.iter().any(|u| u.contains("reachable \"reachable_never\"")));
        assert!(unmet.iter().any(|u| u.contains("sometimes \"sometimes_never\"")));
        assert!(!unmet.iter().any(|u| u.contains("always_optional")));
        assert!(!unmet.iter().any(|u| u.contains("sometimes_hit")));
        assert!(!unmet.iter().any(|u| u.contains("unreachable_ok")));
    }

    #[test]
    fn edge_pause_mode_parses_and_rejects_invalid() {
        assert_eq!(
            "uniform".parse::<EdgePauseMode>().unwrap(),
            EdgePauseMode::Uniform
        );
        assert_eq!(
            "adaptive".parse::<EdgePauseMode>().unwrap(),
            EdgePauseMode::Adaptive
        );
        assert!("invalid".parse::<EdgePauseMode>().is_err());
    }

    #[test]
    fn guided_search_emits_set_edge_pause_only_when_adaptive() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 40;
        cfg.edge_pause_adaptive = true;
        cfg.base_edge_pause_ppm = 0;

        let mut s = Search::new(&cfg, 0, 1, 2);
        let j0 = s.next_job().unwrap();
        s.take(j0, result(&[(feature(1), 100), (feature(2), 500)], 1_000));

        let mut saw_edge_pause_op = false;
        let mut saw_set_edge_pause_fault = false;
        for _ in 0..39 {
            let Some(job) = s.next_job() else { break };
            if job.op == Some(MutOp::EdgePause) {
                saw_edge_pause_op = true;
            }
            for step in &job.lineage {
                for fault in &step.faults {
                    if let BranchFault::SetEdgePause { ppm, adaptive } = fault {
                        saw_set_edge_pause_fault = true;
                        assert!(*adaptive, "adaptive flag should stay enabled");
                        assert!(
                            *ppm <= 1_000_000,
                            "edge pause ppm must stay in valid range: {ppm}"
                        );
                        let fk = fault.to_fault_kind();
                        assert_eq!(BranchFault::from_fault_kind(&fk).as_ref(), Some(fault));
                    }
                }
            }
            s.take(job, result(&[(feature(1), 100)], 1_000));
        }
        assert!(
            saw_edge_pause_op,
            "expected MOpt to select MutOp::EdgePause when edge_pause_adaptive=true"
        );
        assert!(
            saw_set_edge_pause_fault,
            "expected guided fork to emit BranchFault::SetEdgePause"
        );
    }

    #[test]
    fn divergence_diff_escalates_sub_0_1ms_timestamps_and_deltas() {
        let node_names = vec!["n0".to_string(), "n1".to_string()];
        let pass_trace = RunTrace {
            reached_fork_boundary: true,
            actual_fork_ns: 10_000_000_000,
            probes: vec![(10_169_510_000, 0, "p1".into(), 1)],
            edges: Vec::new(),
            net_events: vec![TracedNetEvent {
                ns: 10_169_510_000,
                summary: "tx node0 (66B): TCP 10.0.0.1->10.0.0.2".into(),
                frame_hash: Some(0x1234_5678_9abc_def0),
                fingerprint: 1,
            }],
            console_lines: Vec::new(),
            nemesis_faults: Vec::new(),
            probes_truncated: false,
            edges_truncated: false,
            net_truncated: false,
            log_truncated: false,
        };
        let fail_trace = RunTrace {
            reached_fork_boundary: true,
            actual_fork_ns: 10_000_000_000,
            probes: vec![(10_169_532_400, 0, "p1".into(), 1)],
            edges: Vec::new(),
            net_events: vec![TracedNetEvent {
                ns: 10_169_532_400,
                summary: "tx node0 (66B): TCP 10.0.0.1->10.0.0.2".into(),
                frame_hash: Some(0x1234_5678_9abc_def0),
                fingerprint: 2,
            }],
            console_lines: Vec::new(),
            nemesis_faults: Vec::new(),
            probes_truncated: false,
            edges_truncated: false,
            net_truncated: false,
            log_truncated: false,
        };
        let diff = compute_divergence_diff(
            10_000_000_000,
            &node_names,
            Vec::new(),
            &pass_trace,
            &fail_trace,
        );
        let net = diff.first_net_event.expect("net divergence");
        assert_ne!(net.passing, net.failing, "sub-0.1ms shift must be distinct");
        let f_str = net.failing.as_deref().unwrap();
        assert!(f_str.contains("10169.532ms"), "expected us precision: {f_str}");
        assert!(f_str.contains("(+22.4us)"), "expected signed delta: {f_str}");

        let probe = diff.first_probe.expect("probe divergence");
        assert_ne!(probe.passing, probe.failing, "sub-0.1ms probe shift must be distinct");
        assert!(probe.failing.as_deref().unwrap().contains("(+22.4us)"));

        // Identical ns + summary + frame_hash but different fingerprint must
        // append `[fp=...]` so passing != failing still holds.
        let mut same_ns_fail = fail_trace;
        same_ns_fail.net_events[0].ns = pass_trace.net_events[0].ns;
        let diff2 = compute_divergence_diff(
            10_000_000_000,
            &node_names,
            Vec::new(),
            &pass_trace,
            &same_ns_fail,
        );
        let net2 = diff2.first_net_event.expect("same-ns net divergence");
        assert_ne!(net2.passing, net2.failing);
        assert!(net2.passing.as_deref().unwrap().contains("[fp="));
        assert!(net2.failing.as_deref().unwrap().contains("[fp="));
    }

    #[test]
    fn minimize_lineage_never_retests_duplicates_and_batches_coarse_wave() {
        let root_ns = 50_000_000u64;
        let orig = vec![
            LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 80_000_000,
                seed: 1,
                schedule: 1,
                buggify: true,
                nemesis: true,
                force_buggify: vec![(42, true)],
                faults: vec![BranchFault::Heal],
                delayed_faults: vec![(10_000_000, BranchFault::Pause { node: 0 })],
            },
            LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 120_000_000,
                seed: 2,
                schedule: 2,
                buggify: true,
                nemesis: false,
                force_buggify: Vec::new(),
                faults: vec![BranchFault::Crash { node: 1 }],
                delayed_faults: Vec::new(),
            },
        ];
        let fail = BranchOutcome {
            interventions: Vec::new(),
            seed: 2,
            schedule: 2,
            passed: false,
            stop: ClusterStop::Completed,
            cluster_ns: 200_000_000,
            cluster_step: 50,
            wall_ms: 1,
            rewind_us: 1,
            pages_rewritten: 0,
            failure_reasons: vec!["node driver: target bug".into()],
            depth: 1,
            lineage: orig.clone(),
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 0,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };
        let mut seen: HashSet<Vec<LineageStep>> = HashSet::new();
        let mut first_batch_len = 0usize;
        let summary = minimize_lineage_with(root_ns, &fail, 64, None, &mut |batch| {
            if first_batch_len == 0 {
                first_batch_len = batch.len();
            }
            for cand in batch {
                assert!(
                    seen.insert(cand.clone()),
                    "minimizer re-evaluated duplicate candidate lineage: {cand:?}"
                );
            }
            BatchEval {
                outcomes: batch
                    .iter()
                    .map(|lin| {
                        let reproduces = lin
                            .iter()
                            .any(|s| s.faults.contains(&BranchFault::Crash { node: 1 }));
                        let mut out = fail.clone();
                        out.lineage = lin.clone();
                        out.passed = !reproduces;
                        if !reproduces {
                            out.failure_reasons.clear();
                        }
                        Some(out)
                    })
                    .collect(),
                transport_error: None,
            }
        });
        // Merged coarse wave packs step drops, coarse clears, flag disables,
        // and baseline tightening into the very first parallel batch.
        assert!(
            first_batch_len >= 10,
            "expected merged coarse wave >= 10 candidates, got {first_batch_len}"
        );
        assert_eq!(summary.outcome.lineage.len(), 1);
        assert_eq!(summary.outcome.lineage[0].from_ns, root_ns);
        assert!(!summary.outcome.lineage[0].buggify);
        assert_eq!(
            summary.outcome.lineage[0].faults,
            vec![BranchFault::Crash { node: 1 }]
        );

        // Per-candidate errors (e.g. wall timeouts) must NOT be memoized in
        // `tested` so a subsequent round can retry and accept the reduction.
        let one_step = vec![LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 80_000_000,
            seed: 3,
            schedule: 3,
            buggify: true,
            nemesis: true,
            force_buggify: Vec::new(),
            faults: vec![BranchFault::Crash { node: 1 }],
            delayed_faults: Vec::new(),
        }];
        let mut retry_fail = fail.clone();
        retry_fail.lineage = one_step;
        let mut attempts_without_nemesis = 0usize;
        let retry_sum = minimize_lineage_with(root_ns, &retry_fail, 64, None, &mut |batch| {
            BatchEval {
                outcomes: batch
                    .iter()
                    .map(|lin| {
                        // First time `nemesis=false` (while `buggify=true`) is
                        // tried, simulate a transient per-trial timeout error.
                        if lin.len() == 1 && !lin[0].nemesis && lin[0].buggify {
                            attempts_without_nemesis += 1;
                            if attempts_without_nemesis == 1 {
                                return Some(BranchOutcome::errored(
                                    lin.clone(),
                                    "transient timeout".into(),
                                ));
                            }
                        }
                        let reproduces = lin
                            .iter()
                            .any(|s| s.faults.contains(&BranchFault::Crash { node: 1 }));
                        let mut out = retry_fail.clone();
                        out.lineage = lin.clone();
                        out.passed = !reproduces;
                        if !reproduces {
                            out.failure_reasons.clear();
                        }
                        Some(out)
                    })
                    .collect(),
                transport_error: None,
            }
        });
        assert!(!retry_sum.outcome.lineage[0].nemesis);
        assert!(!retry_sum.outcome.lineage[0].buggify);
        assert_eq!(retry_sum.outcome.lineage[0].from_ns, root_ns);
    }

    #[test]
    fn effective_explore_branches_uncaps_when_time_budget_only() {
        assert_eq!(effective_explore_branches(None, None), DEFAULT_EXPLORE_BRANCHES);
        assert_eq!(
            effective_explore_branches(None, Some(Duration::from_secs(60))),
            usize::MAX
        );
        assert_eq!(
            effective_explore_branches(Some(10), Some(Duration::from_secs(60))),
            10
        );
        assert_eq!(effective_explore_branches(Some(0), None), 1);
    }

    #[test]
    fn search_tracks_distinct_buggify_site_count() {
        let cfg = config(ExploreMode::Guided);
        let mut search = Search::new(&cfg, 0, 1, 1);
        let job = search.next_job().unwrap();
        let mut res = result(&[], 1000);
        res.outcome.lineage = job.lineage.clone();
        res.coverage.buggify_sites = vec![
            DrawnSite {
                hash: 111,
                active: true,
                first_ns: 10,
                until_ns: 100,
            },
            DrawnSite {
                hash: 222,
                active: false,
                first_ns: 20,
                until_ns: 100,
            },
            DrawnSite {
                hash: 111,
                active: false,
                first_ns: 30,
                until_ns: 100,
            },
        ];
        search.take(job, res);
        let finished = search.finish();
        assert_eq!(finished.buggify_sites, 2);
    }

    #[test]
    fn explore_shard_parses_partitions_and_derives_disjoint_seeds() {
        let s0: ExploreShard = "0/4".parse().unwrap();
        let s1: ExploreShard = "1/4".parse().unwrap();
        let s2: ExploreShard = "2/4".parse().unwrap();
        let s3: ExploreShard = "3/4".parse().unwrap();
        assert_eq!(s0.to_string(), "0/4");
        assert!("4/4".parse::<ExploreShard>().is_err());
        assert!("0/0".parse::<ExploreShard>().is_err());
        assert!("abc".parse::<ExploreShard>().is_err());

        // Partitioning preserves exact total branch count once total >= count
        // (and guarantees at least 1 branch per shard when total < count).
        for total in [1, 2, 3, 4, 5, 10, 32, 101] {
            let sum: usize = [s0, s1, s2, s3]
                .iter()
                .map(|s| s.partition_branches(total))
                .sum();
            assert_eq!(sum, total.max(4), "branch sum mismatch for total={total}");
        }
        assert_eq!(s0.partition_branches(usize::MAX), usize::MAX);

        // Single shard keeps the exact base seed; multi-shard seeds are distinct
        // and deterministic.
        let single = ExploreShard::new(0, 1).unwrap();
        assert_eq!(single.derive_seed(42), 42);
        let seeds: BTreeSet<u64> = [s0, s1, s2, s3]
            .iter()
            .map(|s| s.derive_seed(42))
            .collect();
        assert_eq!(seeds.len(), 4);
        assert_eq!(s1.derive_seed(42), s1.derive_seed(42));
    }

    #[test]
    fn merge_explore_reports_combines_shards_and_coverage_digests_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-merge-reports-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let make_report = |shard_idx: usize, passed: usize, failed: usize, probes: &[&str], unreached: &[&str]| {
            ExploreReport {
                interrupted_audits: Vec::new(),
                interrupted_interventions: Vec::new(),
                alternatives: Vec::new(),
                name: "demo".into(),
                mode: "guided".into(),
                workers: 2,
                warm_ms: 50,
                warm_until_signal: None,
                quiesce_ms: 0,
                warm_cache_hit: true,
                boot_ms: 100.0 + shard_idx as f64 * 20.0,
                elapsed_ms: 1000 + shard_idx as u64 * 500,
                minimize_ms: 0,
                record_ms: 0,
                branches_per_sec: (passed + failed) as f64,
                total_branches: passed + failed,
                passed,
                failed,
                features: 10,
                points: 8,
                corpus_size: 2,
                probes: probes.iter().map(|s| (*s).to_string()).collect(),
                max_probes: BTreeMap::from([("depth".into(), (shard_idx as u64 + 1) * 5)]),
                max_probes_sum: BTreeMap::from([("depth".into(), (shard_idx as u64 + 1) * 10)]),
                guidance: BTreeMap::new(),
                properties: BTreeMap::from([(
                    "eventually_heals".into(),
                    PropertySummary {
                        kind: falsim_trace::sdk::PropertyKind::Sometimes,
                        must_hit: false,
                        registered: true,
                        hits: 1,
                        true_hits: if shard_idx == 1 { 1 } else { 0 },
                        false_hits: if shard_idx == 0 { 1 } else { 0 },
                        inconclusive_hits: 0,
                        branches_hit: 1,
                        branches_true: if shard_idx == 1 { 1 } else { 0 },
                        branches_false: if shard_idx == 0 { 1 } else { 0 },
                        branches_inconclusive: 0,
                    },
                )]),
                unmet_properties: if shard_idx == 0 {
                    vec!["eventually_heals".into()]
                } else {
                    Vec::new()
                },
                strict_properties: true,
                properties_failed: shard_idx == 0,
                verdict: if failed > 0 || shard_idx == 0 {
                    "failed".into()
                } else {
                    "passed".into()
                },
                edge_pauses: 3,
                sched_fuzz_events: 0,
                buggify_sites: 1,
                cross_node_pairs: 1,
                state_features: 1,
                cross_node_state_pairs: 1,
                switch_features: 1,
                syscall_features: 1,
                syscalls_dropped: 0,
                unreached_probes: unreached.iter().map(|s| (*s).to_string()).collect(),
                trigger_probes: Vec::new(),
                trigger_forks: 0,
                probe_orders: 1,
                order_forks: 1,
                sancov: RegionStats::default(),
                avg_rewind_ms: 2.0,
                avg_branch_ms: 10.0,
                first_failure: None,
                first_failure_ms: None,
                minimized_failure: None,
                failure_groups: if failed > 0 {
                    vec![FailureGroup {
                        signature: "panic: invariant".into(),
                        count: failed,
                        first_seed: shard_idx as u64,
                        first_schedule: 1,
                        first_depth: 1,
                        first_cluster_ns: 250_000_000,
                        failure_reasons: vec!["panic: invariant".into()],
                        recorded_run_id: None,
                        verification: FailureVerification::default(),
                        additional_verifications: Vec::new(),
                    }]
                } else {
                    Vec::new()
                },
                errors: 0,
                first_error: None,
                aborted_reason: None,
                reproducer_path: None,
                recorded_run_id: None,
                report_html_path: None,
                report_html_error: None,
                shard_index: Some(shard_idx),
                shard_count: Some(2),
                coverage_digest_path: None,
                corpus_loaded: 0,
                corpus_dropped: 0,
                corpus_out_path: None,
                growth: Vec::new(),
                corpus: Vec::new(),
                outcomes: Vec::new(),
            }
        };

        let mut empty = make_report(1, 0, 0, &[], &[]);
        empty.verdict.clear();
        let passing = make_report(1, 2, 0, &[], &[]);
        for (input, expected) in [
            ("", "passed"),
            ("passed", "passed"),
            ("failed", "failed"),
            ("error", "error"),
            ("unknown", "error"),
        ] {
            let mut remote = passing.clone();
            remote.verdict = input.into();
            remote.finalize_verdict();
            assert_eq!(remote.verdict, expected);
        }
        // A property no branch decided is not checked. Another shard can
        // decide it, and a violation always wins.
        let ltl = |passes: u64, open: u64, violations: u64| {
            let mut report = passing.clone();
            report.verdict.clear();
            let summary = PropertySummary {
                kind: falsim_trace::sdk::PropertyKind::Ltl,
                must_hit: true,
                registered: true,
                hits: 1,
                true_hits: passes,
                false_hits: violations,
                inconclusive_hits: open,
                branches_hit: 1,
                branches_true: 0,
                branches_false: 0,
                branches_inconclusive: 0,
            };
            report.properties.insert("recovers".into(), summary);
            report
        };
        for (input, expected) in [
            (ltl(0, 1, 0), "failed"),
            (ltl(1, 1, 0), "passed"),
            (ltl(1, 0, 1), "failed"),
        ] {
            let mut report = input;
            report.finalize_verdict();
            assert_eq!(report.verdict, expected);
        }
        let mut open = ltl(0, 1, 0);
        open.finalize_verdict();
        assert_eq!(open.undecided_properties(), ["recovers"]);
        let merged = merge_explore_reports(&[open, ltl(1, 0, 0)], &[], None, None, &[]).unwrap();
        assert_eq!(merged.verdict, "passed");
        let mut partial = passing.clone();
        partial.passed -= 1;
        partial.finalize_verdict();
        assert_eq!(partial.verdict, "error");
        let mut strict = make_report(0, 1, 0, &[], &[]);
        strict.properties_failed = false;
        strict.verdict.clear();
        strict.finalize_verdict();
        assert_eq!(strict.verdict, "failed");
        let merge = |reports: &[ExploreReport]| {
            merge_explore_reports(reports, &[], None, None, &[]).unwrap()
        };
        let once = merge(std::slice::from_ref(&empty));
        for input in [empty, once] {
            let mixed = merge(&[passing.clone(), input]);
            assert_eq!(mixed.verdict, "failed");
            assert_eq!(mixed.aborted_reason.as_deref(), Some(NO_BRANCH_COMPLETED));
            assert_eq!(merge(&[mixed, passing.clone()]).verdict, "failed");
        }
        let mut explicit = passing.clone();
        explicit.aborted_reason = Some("stopped".into());
        assert_eq!(merge(&[explicit]).aborted_reason.as_deref(), Some("stopped"));
        // Strict coverage is established by the union of the shards.
        let missing_property = make_report(0, 1, 0, &[], &[]);
        assert_eq!(merge(&[missing_property, passing]).verdict, "passed");

        let r0_path = dir.join("r0.json");
        let r1_path = dir.join("r1.json");
        write_explore_report_atomic(&r0_path, &make_report(0, 5, 1, &["p_a"], &["p_b", "p_c"]))
            .unwrap();
        write_explore_report_atomic(&r1_path, &make_report(1, 7, 1, &["p_b"], &["p_a", "p_c"]))
            .unwrap();

        let d0_path = dir.join("c0.json");
        let d1_path = dir.join("c1.json");
        let d0 = ExploreCoverageDigest {
            format_version: COVERAGE_DIGEST_VERSION,
            point_buckets: vec![(100, 0b0001), (200, 0b0010)],
            syscall_hashes: vec![1, 2],
            state_hashes: vec![40],
            cross_node_state_pair_hashes: vec![50],
            cross_node_pair_hashes: vec![10],
            probe_order_hashes: vec![70],
            switch_sig_hashes: vec![20],
            buggify_site_hashes: vec![30],
        };
        let d1 = ExploreCoverageDigest {
            format_version: COVERAGE_DIGEST_VERSION,
            point_buckets: vec![(100, 0b0101), (300, 0b0001)],
            syscall_hashes: vec![2, 3],
            state_hashes: vec![40, 41],
            cross_node_state_pair_hashes: vec![50, 51],
            cross_node_pair_hashes: vec![10, 11],
            probe_order_hashes: vec![70, 71],
            switch_sig_hashes: vec![21],
            buggify_site_hashes: vec![30, 31],
        };
        d0.write_atomic(&d0_path).unwrap();
        d1.write_atomic(&d1_path).unwrap();

        let html_path = dir.join("merged.html");
        let merged = merge_explore_report_files(
            &[r0_path, r1_path],
            &[d0_path, d1_path],
            Some(&html_path),
            None,
            &[],
        )
        .unwrap();

        assert_eq!(merged.total_branches, 14);
        assert_eq!(merged.passed, 12);
        assert_eq!(merged.failed, 2);
        assert_eq!(merged.workers, 4);
        assert_eq!(merged.elapsed_ms, 1500);
        assert_eq!(merged.probes, vec!["p_a", "p_b"]);
        assert_eq!(merged.unreached_probes, vec!["p_c"]);
        assert_eq!(merged.max_probes.get("depth"), Some(&10));
        // `eventually_heals` was satisfied in shard 1 so merged properties pass!
        assert!(merged.unmet_properties.is_empty());
        assert!(!merged.properties_failed);
        // Same failure signature across shards collapses into one group with count 2.
        assert_eq!(merged.failure_groups.len(), 1);
        assert_eq!(merged.failure_groups[0].count, 2);
        // Exact coverage digest union:
        // point 100 -> 0b0101 (2 bits), 200 -> 0b0010 (1 bit), 300 -> 0b0001 (1 bit) -> max(4, 10) = 10
        assert_eq!(merged.syscall_features, 3);
        assert_eq!(merged.cross_node_pairs, 2);
        assert_eq!(merged.probe_orders, 2);
        assert_eq!(merged.order_forks, 2);
        assert_eq!(merged.switch_features, 2);
        assert_eq!(merged.buggify_sites, 2);
        assert!(html_path.is_file());

        // Corrupt coverage digest version must fail closed.
        let bad_digest = dir.join("bad.json");
        std::fs::write(&bad_digest, r#"{"version": 99}"#).unwrap();
        assert!(ExploreCoverageDigest::load(&bad_digest).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn semantic_state_slots_hash_per_node_and_cross_node_pairs_and_preempt_sancov_noise() {
        // 1. Sampler records per-node state values (including explicit 0) and
        //    simultaneous cross-node pairs `(node_i < node_j, slot, v_i, v_j)`.
        let mut sampler = Sampler::new(EdgeBuckets::Presence, Vec::new());
        let mut vals0 = [0u64; STATE_SLOTS];
        vals0[0] = 0; // explicit 0 (Idle)
        vals0[1] = 2; // Draining
        let mut vals1 = [0u64; STATE_SLOTS];
        vals1[1] = 3; // Fencing
        vals1[2] = 9; // slot only active on node 1
        sampler.record_semantic_states(
            &[
                (0, (1u64 << 0) | (1u64 << 1), vals0),
                (1, (1u64 << 1) | (1u64 << 2), vals1),
            ],
            50_000_000,
        );
        assert!(sampler.saw_state_slots);
        assert!(sampler.first_seen.contains_key(&Feature {
            node: 0,
            point: Point::State { slot: 0, value: 0 },
            bucket: 1,
        }));
        assert!(sampler.first_seen.contains_key(&Feature {
            node: 0,
            point: Point::State { slot: 1, value: 2 },
            bucket: 1,
        }));
        assert!(sampler.first_seen.contains_key(&Feature {
            node: 1,
            point: Point::State { slot: 1, value: 3 },
            bucket: 1,
        }));
        assert!(sampler.first_seen.contains_key(&Feature {
            node: 1,
            point: Point::State { slot: 2, value: 9 },
            bucket: 1,
        }));
        // Only slot 1 is shared between node 0 and node 1.
        assert!(sampler.first_seen.contains_key(&Feature {
            node: 0,
            point: Point::CrossNodeState {
                peer_node: 1,
                slot: 1,
                value: 2,
                peer_value: 3,
            },
            bucket: 1,
        }));
        assert_eq!(sampler.cross_node_state_count, 1);

        // Adversarial cap: writing > MAX_STATE_FEATURES_PER_NODE monotonic
        // values stays bounded.
        for v in 0..(MAX_STATE_FEATURES_PER_NODE as u64 + 64) {
            let mut vals = [0u64; STATE_SLOTS];
            vals[0] = v + 100;
            sampler.record_semantic_states(&[(0, 1u64 << 0, vals)], 60_000_000);
        }
        assert_eq!(sampler.state_count_by_node[0], MAX_STATE_FEATURES_PER_NODE);

        // 2. Under heavy SanCov edge noise (1,000 raw edges), a rare
        //    CrossNodeState pair preempts active bursts, enters corpus with
        //    `new_states`, and is reported in `state_features` and
        //    `cross_node_state_pairs`.
        let cfg = config(ExploreMode::Guided);
        let mut s = Search::new(&cfg, 0, 1, 2);
        let job0 = s.next_job().expect("root job");
        let noise_edges: Vec<(Feature, u64)> = (0..1000u32)
            .map(|idx| {
                (
                    Feature {
                        node: 0,
                        point: Point::Edge { module: 1, index: idx },
                        bucket: 1,
                    },
                    10_000_000,
                )
            })
            .collect();
        s.take(job0, result(&noise_edges, 100_000_000));
        let epoch_after_edges = s.novel_point_epoch;

        let job1 = s.next_job().expect("guided job");
        let mut with_state = noise_edges.clone();
        with_state.push((
            Feature {
                node: 0,
                point: Point::State { slot: 0, value: 2 },
                bucket: 1,
            },
            40_000_000,
        ));
        with_state.push((
            Feature {
                node: 1,
                point: Point::State { slot: 0, value: 3 },
                bucket: 1,
            },
            40_000_000,
        ));
        with_state.push((
            Feature {
                node: 0,
                point: Point::CrossNodeState {
                    peer_node: 1,
                    slot: 0,
                    value: 2,
                    peer_value: 3,
                },
                bucket: 1,
            },
            40_000_000,
        ));
        let mut run1 = result(&with_state, 100_000_000);
        run1.coverage.saw_state_slots = true;
        s.take(job1, run1);

        assert!(
            s.novel_point_epoch > epoch_after_edges,
            "brand-new semantic state / cross-node pair must preempt active SanCov edge bursts"
        );
        assert!(s.saw_state_slots);

        // Opposite direction (#8273): once semantic states exist (even with
        // zero explicit probes), brand-new SanCov edges and syscalls must NOT
        // advance `novel_point_epoch` or cancel an active semantic state burst.
        let epoch_after_state = s.novel_point_epoch;
        let mut burst = None;
        let job2 = s
            .next_job_in_burst(0, &mut burst, FORK_BURST)
            .expect("burst start");
        assert!(burst.is_some());
        let mut edge_and_syscall_noise = with_state.clone();
        edge_and_syscall_noise.push((
            Feature {
                node: 0,
                point: Point::Edge {
                    module: 1,
                    index: 9999,
                },
                bucket: 1,
            },
            50_000_000,
        ));
        edge_and_syscall_noise.push((
            Feature {
                node: 0,
                point: Point::Syscall {
                    nr: 1,
                    outcome: 0,
                    kind: 0,
                    val: 42,
                },
                bucket: 1,
            },
            50_000_000,
        ));
        s.take(job2, result(&edge_and_syscall_noise, 100_000_000));
        assert_eq!(
            s.novel_point_epoch, epoch_after_state,
            "SanCov edge and syscall noise must not preempt active semantic state bursts"
        );
        let res = s.finish();
        assert_eq!(res.state_features, 2);
        assert_eq!(res.cross_node_state_pairs, 1);
        assert!(
            res.corpus
                .iter()
                .any(|e| e.new_states.iter().any(|s| s.contains(" x "))),
            "corpus entry should record discovered cross-node state pair: {:?}",
            res.corpus
        );
        let digest = res.coverage_digest.expect("coverage digest");
        assert_eq!(digest.state_hashes.len(), 2);
        assert_eq!(digest.cross_node_state_pair_hashes.len(), 1);
    }

    #[test]
    fn persisted_corpus_save_reload_rebases_drops_invalid_and_seeds_search() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-persisted-corpus-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let permissive_template = BranchConfig {
            fault_window: 30_000_000..u64::MAX,
            buggify_enabled: true,
            nemesis: Some(NemesisConfig {
                tick_ns: 10_000_000,
                partition_prob_ppm: 100_000,
                heal_prob_ppm: 100_000,
                clog_prob_ppm: 100_000,
                pause_prob_ppm: 100_000,
                crash_prob_ppm: 100_000,
                restart_prob_ppm: 100_000,
                max_crashed: 1,
                eligible_nodes: vec![0, 1],
                ..NemesisConfig::default()
            }),
            ..BranchConfig::default()
        };

        // Missing file loads cleanly as empty without dropping or failing.
        let missing = dir.join("does-not-exist.json");
        let empty =
            PersistedCorpus::load_for_explore(&missing, 50_000_000, 2, &permissive_template, false);
        assert!(empty.lineages.is_empty());
        assert_eq!(empty.dropped, 0);

        // Corrupt JSON and unsupported version drop cleanly without failing.
        let corrupt = dir.join("corrupt.json");
        std::fs::write(&corrupt, b"{not valid json").unwrap();
        let corrupt_res =
            PersistedCorpus::load_for_explore(&corrupt, 50_000_000, 2, &permissive_template, false);
        assert!(corrupt_res.lineages.is_empty());
        assert_eq!(corrupt_res.dropped, 1);

        let future = dir.join("future.json");
        std::fs::write(
            &future,
            serde_json::json!({
                "format_version": 999,
                "spec_name": "demo",
                "base_cluster_id": "abc",
                "root_ns": 50_000_000u64,
                "node_count": 2,
                "entries": []
            })
            .to_string(),
        )
        .unwrap();
        let future_res =
            PersistedCorpus::load_for_explore(&future, 50_000_000, 2, &permissive_template, false);
        assert!(future_res.lineages.is_empty());
        assert_eq!(future_res.dropped, 1);

        // Mixed valid + invalid lineages with a changed root_ns and changed
        // base_cluster_id (binary/rootfs rebuild): deeper valid entries sort
        // first and rebase onto current_root_ns (including absolute ClogNode
        // deadlines), while invalid entries drop cleanly.
        let step = |from_ns, seed, nemesis, faults: Vec<BranchFault>| LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns,
            seed,
            schedule: 1,
            buggify: false,
            nemesis,
            force_buggify: Vec::new(),
            faults,
            delayed_faults: Vec::new(),
        };
        let mut clog_step = step(
            45_000_000,
            3,
            true,
            vec![
                BranchFault::Crash { node: 1 },
                BranchFault::ClogNode {
                    node: 0,
                    until_ns: 65_000_000,
                },
            ],
        );
        clog_step.delayed_faults.push((
            10_000_000,
            BranchFault::ClogNode {
                node: 1,
                until_ns: 80_000_000,
            },
        ));
        let corpus = PersistedCorpus {
            format_version: PERSISTED_CORPUS_VERSION,
            spec_name: "demo".into(),
            base_cluster_id: "old-binary-id".into(),
            root_ns: 20_000_000,
            node_count: 3,
            buggify_sites: vec![0x1111, 0x2222],
            entries: vec![
                PersistedCorpusEntry {
                    lineage: vec![step(20_000_000, 1, false, vec![])],
                    depth: 0,
                    features: 5,
                    new_features: 5,
                    feature_hashes: vec![1, 2],
                    buggify_sites: vec![0x1111],
                    end_ns: 100_000_000,
                },
                PersistedCorpusEntry {
                    lineage: vec![step(20_000_000, 2, true, vec![]), clog_step],
                    depth: 1,
                    features: 12,
                    new_features: 7,
                    feature_hashes: vec![3, 4],
                    buggify_sites: vec![0x2222],
                    end_ns: 100_000_000,
                },
                // Invalid for a 2-node cluster: references node 2.
                PersistedCorpusEntry {
                    lineage: vec![step(20_000_000, 4, true, vec![BranchFault::Pause { node: 2 }])],
                    depth: 2,
                    features: 20,
                    new_features: 10,
                    feature_hashes: vec![5],
                    buggify_sites: Vec::new(),
                    end_ns: 100_000_000,
                },
                // Invalid: non-monotonic timestamps.
                PersistedCorpusEntry {
                    lineage: vec![
                        step(50_000_000, 5, false, vec![]),
                        step(30_000_000, 6, false, vec![]),
                    ],
                    depth: 1,
                    features: 8,
                    new_features: 2,
                    feature_hashes: vec![6],
                    buggify_sites: Vec::new(),
                    end_ns: 100_000_000,
                },
            ],
        };
        let corpus_path = dir.join("corpus.json");
        corpus.write_atomic(&corpus_path).unwrap();
        let reloaded = PersistedCorpus::load(&corpus_path).unwrap();
        assert_eq!(reloaded, corpus);

        let loaded = PersistedCorpus::load_for_explore(
            &corpus_path,
            50_000_000,
            2,
            &permissive_template,
            false,
        );
        assert_eq!(loaded.dropped, 2);
        assert_eq!(loaded.lineages.len(), 2);
        // Deepest entry comes first and rebases from 20ms/45ms to 50ms/75ms,
        // shifting immediate ClogNode (65ms -> 95ms) and delayed ClogNode
        // (fires at 75+10=85ms, until 80ms+30ms=110ms).
        assert_eq!(loaded.lineages[0].len(), 2);
        assert_eq!(loaded.lineages[0][0].from_ns, 50_000_000);
        assert_eq!(loaded.lineages[0][1].from_ns, 75_000_000);
        assert_eq!(
            loaded.lineages[0][1].faults[1],
            BranchFault::ClogNode {
                node: 0,
                until_ns: 95_000_000,
            }
        );
        assert_eq!(
            loaded.lineages[0][1].delayed_faults[0],
            (
                10_000_000,
                BranchFault::ClogNode {
                    node: 1,
                    until_ns: 110_000_000,
                }
            )
        );
        assert_eq!(loaded.lineages[1].len(), 1);
        assert_eq!(loaded.lineages[1][0].from_ns, 50_000_000);

        // Moving root earlier (20ms -> 10ms) shifts deadlines earlier equally.
        let earlier = PersistedCorpus::load_for_explore(
            &corpus_path,
            10_000_000,
            2,
            &permissive_template,
            false,
        );
        assert_eq!(earlier.lineages[0][1].from_ns, 35_000_000);
        assert_eq!(
            earlier.lineages[0][1].faults[1],
            BranchFault::ClogNode {
                node: 0,
                until_ns: 55_000_000,
            }
        );

        // Policy & quiescence enforcement (#8266, #8267):
        // - Without nemesis, the nemesis/crash/clog lineage is rejected.
        let strict_template = BranchConfig {
            fault_window: 50_000_000..100_000_000,
            buggify_enabled: false,
            nemesis: None,
            ..BranchConfig::default()
        };
        let strict = PersistedCorpus::load_for_explore(
            &corpus_path,
            50_000_000,
            2,
            &strict_template,
            false,
        );
        assert_eq!(strict.lineages.len(), 1);
        assert_eq!(strict.dropped, 3);

        // - With quiesce at 100ms, the delayed clog until 110ms is rejected.
        let mut quiesce_template = permissive_template.clone();
        quiesce_template.fault_window = 50_000_000..100_000_000;
        let quiesced = PersistedCorpus::load_for_explore(
            &corpus_path,
            50_000_000,
            2,
            &quiesce_template,
            false,
        );
        assert_eq!(quiesced.lineages.len(), 1);
        assert_eq!(quiesced.dropped, 3);

        // - Rejects BUGGIFY step when buggify_enabled=false, SetEdgePause when
        //   edge_pause_adaptive=false, and ineligible (driver) node targets.
        let buggify_step = vec![LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 20_000_000,
            seed: 1,
            schedule: 1,
            buggify: true,
            nemesis: false,
            force_buggify: vec![(42, true)],
            faults: Vec::new(),
            delayed_faults: Vec::new(),
        }];
        assert!(
            normalize_seed_lineage(&buggify_step, 20_000_000, 20_000_000, 2, &strict_template, false)
                .is_none()
        );
        let ep_step = vec![LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 20_000_000,
            seed: 1,
            schedule: 1,
            buggify: false,
            nemesis: false,
            force_buggify: Vec::new(),
            faults: vec![BranchFault::SetEdgePause {
                ppm: 25_000,
                adaptive: true,
            }],
            delayed_faults: Vec::new(),
        }];
        assert!(
            normalize_seed_lineage(&ep_step, 20_000_000, 20_000_000, 2, &permissive_template, false)
                .is_none()
        );
        assert!(
            normalize_seed_lineage(&ep_step, 20_000_000, 20_000_000, 2, &permissive_template, true)
                .is_some()
        );
        // Reject SetEdgePause with adaptive=false even when adaptive mode is on (#8284).
        let ep_uniform_step = vec![LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 20_000_000,
            seed: 1,
            schedule: 1,
            buggify: false,
            nemesis: false,
            force_buggify: Vec::new(),
            faults: vec![BranchFault::SetEdgePause {
                ppm: 1_000_000,
                adaptive: false,
            }],
            delayed_faults: Vec::new(),
        }];
        assert!(
            normalize_seed_lineage(
                &ep_uniform_step,
                20_000_000,
                20_000_000,
                2,
                &permissive_template,
                true
            )
            .is_none()
        );
        // Reject Restart when restart_prob_ppm == 0 even if crash_prob_ppm > 0 (#8284).
        let mut crash_only = permissive_template.clone();
        crash_only.nemesis.as_mut().unwrap().restart_prob_ppm = 0;
        let restart_step = vec![step(
            20_000_000,
            1,
            true,
            vec![BranchFault::Restart { node: 0 }],
        )];
        assert!(
            normalize_seed_lineage(&restart_step, 20_000_000, 20_000_000, 2, &crash_only, false)
                .is_none()
        );
        let mut driver_template = permissive_template.clone();
        driver_template.nemesis.as_mut().unwrap().eligible_nodes = vec![0];
        let hit_driver = vec![step(
            20_000_000,
            1,
            true,
            vec![BranchFault::Crash { node: 1 }],
        )];
        assert!(
            normalize_seed_lineage(&hit_driver, 20_000_000, 20_000_000, 2, &driver_template, false)
                .is_none()
        );
        // Reject delayed Crash followed by a step that turns nemesis off (#8289).
        let mut delayed_crash_step = step(20_000_000, 1, true, vec![BranchFault::Crash { node: 0 }]);
        delayed_crash_step
            .delayed_faults
            .push((20_000_000, BranchFault::Crash { node: 1 }));
        let disable_nemesis_step = step(25_000_000, 2, false, vec![]);
        assert!(
            normalize_seed_lineage(
                &[delayed_crash_step.clone(), disable_nemesis_step],
                20_000_000,
                20_000_000,
                2,
                &permissive_template,
                false,
            )
            .is_none()
        );
        let keep_nemesis_step = step(25_000_000, 2, true, vec![]);
        assert!(
            normalize_seed_lineage(
                &[delayed_crash_step, keep_nemesis_step],
                20_000_000,
                20_000_000,
                2,
                &permissive_template,
                false,
            )
            .is_some()
        );

        // `filter_branch_for_quiesce` drops delayed faults crossing
        // `fault_window.end` at actual pause time without changing VMM
        // `ApplyBranch` replay semantics (#8288).
        let branch_with_delayed = BranchConfig {
            fault_window: 0..900_000_000,
            faults: vec![FaultKind::ClogNode {
                node: 0,
                until_ns: 950_000_000,
                mode: ClogMode::All,
            }],
            delayed_faults: vec![
                (20_000_000, FaultKind::Heal),
                (10_000_000, FaultKind::Pause { node: 0 }),
            ],
            ..BranchConfig::default()
        };
        let filtered = filter_branch_for_quiesce(&branch_with_delayed, 880_000_000);
        assert_eq!(
            filtered.faults,
            vec![FaultKind::ClogNode {
                node: 0,
                until_ns: 900_000_000,
                mode: ClogMode::All,
            }]
        );
        assert_eq!(
            filtered.delayed_faults,
            vec![(10_000_000, FaultKind::Pause { node: 0 })]
        );
        let past_quiesce = filter_branch_for_quiesce(&branch_with_delayed, 900_000_000);
        assert!(past_quiesce.faults.is_empty());
        assert!(past_quiesce.delayed_faults.is_empty());

        // Live Search:
        // - Flat mode ignores seed_lineages and runs fresh roots only (#8269).
        let mut flat_cfg = config(ExploreMode::Flat);
        flat_cfg.max_branches = 2;
        flat_cfg.seed_lineages = loaded.lineages.clone();
        let mut flat_s = Search::new(&flat_cfg, 50_000_000, 1, 2);
        let fj0 = flat_s.next_job().expect("flat job");
        assert!(!fj0.is_seed);
        assert_eq!(fj0.lineage.len(), 1);
        assert_eq!(fj0.lineage[0].seed, flat_cfg.base_seed + 1);

        // - Fresh root generation skips (seed, schedule) pairs already reserved
        //   by imported seeds even while those seeds are in flight (#8282).
        let mut dup_cfg = config(ExploreMode::Guided);
        dup_cfg.base_seed = 9;
        dup_cfg.max_branches = 2;
        dup_cfg.seed_lineages = vec![vec![step(50_000_000, 10, false, vec![])]];
        let mut dup_s = Search::new(&dup_cfg, 50_000_000, 2, 2);
        let d0 = dup_s.next_job().expect("seed in flight");
        assert!(d0.is_seed);
        assert_eq!((d0.lineage[0].seed, d0.lineage[0].schedule), (10, 1));
        let d1 = dup_s.next_job().expect("fresh sibling while seed in flight");
        assert!(!d1.is_seed);
        assert_ne!((d1.lineage[0].seed, d1.lineage[0].schedule), (10, 1));
        assert_eq!((d1.lineage[0].seed, d1.lineage[0].schedule), (11, 2));

        // - Guided mode interleaves seeds and new forks once the corpus is
        //   non-empty (#8283), truncates unexecuted seed suffix (#8268), keeps
        //   operational worker errors visible (#8272), and forks from the
        //   seeded frontier without repeating unreachable timestamps.
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 4;
        cfg.seed_lineages = loaded.lineages;
        cfg.seed_dropped = loaded.dropped;
        let mut s = Search::new(&cfg, 50_000_000, 4, 2);

        // Seed 0 has 2 steps (50ms, 75ms), but the rebuilt guest completed at
        // 60ms after only executing step 0 (`executed_steps = Some(1)`).
        let j_seed0 = s.next_job().expect("deepest seed first");
        assert!(j_seed0.is_seed);
        assert_eq!(j_seed0.lineage.len(), 2);
        let mut partial = result(&[(feature(1), 55_000_000)], 60_000_000);
        partial.executed_steps = Some(1);
        let out0 = s.take(j_seed0, partial);
        assert_eq!(out0.lineage.len(), 1, "unexecuted suffix must be truncated");
        assert_eq!(out0.depth, 0);
        assert_eq!(s.corpus[0].report.lineage.len(), 1);

        // Next job (dispatched=1, corpus non-empty) immediately interleaves a
        // fresh fork from the seeded entry at <= 60ms (never 75ms!).
        let j_fork = s.next_job().expect("interleaved fork from seeded frontier");
        assert!(!j_fork.is_seed);
        assert_eq!(j_fork.parent, Some(0));
        assert!(
            j_fork.lineage.last().unwrap().from_ns <= 60_000_000,
            "fork must not inherit unexecuted 75ms step: {:?}",
            j_fork.lineage
        );
        s.take(j_fork, result(&[(feature(2), 58_000_000)], 60_000_000));

        // Next job (dispatched=2, even) drains seed 1; operational worker error
        // stays visible (not silently dropped).
        let j_seed1 = s.next_job().expect("second seed");
        assert!(j_seed1.is_seed);
        let err_out = s.take_error(j_seed1, "coverage read I/O failure".into());
        assert!(err_out.error.is_some());

        let res = s.finish();
        assert_eq!(res.corpus_loaded, 1);
        assert_eq!(res.corpus_dropped, 2);
        assert_eq!(res.outcomes.iter().filter(|o| o.error.is_some()).count(), 1);
        assert_eq!(res.persisted_entries.len(), 2);

        // Minimization keeps only the verified executed prefix when a candidate
        // reproduces the failure before reaching a later step (#8285).
        let fail_steps = vec![
            step(50_000_000, 1, true, vec![BranchFault::Crash { node: 0 }]),
            step(75_000_000, 2, true, vec![BranchFault::Pause { node: 1 }]),
        ];
        let fail_outcome = BranchOutcome {
            interventions: Vec::new(),
            seed: 2,
            schedule: 1,
            passed: false,
            stop: ClusterStop::Completed,
            cluster_ns: 60_000_000,
            cluster_step: 5,
            wall_ms: 1,
            rewind_us: 1,
            pages_rewritten: 0,
            failure_reasons: vec!["node n0: assert failed".into()],
            depth: 1,
            lineage: fail_steps.clone(),
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 1,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };
        let min_summary = minimize_lineage_with_progress(
            50_000_000,
            &fail_outcome,
            16,
            None,
            Instant::now(),
            0,
            &mut |_| {},
            &mut |batch| {
                let outcomes = batch
                    .iter()
                    .map(|cand| {
                        // Only candidates keeping step 0 without its Crash fault
                        // fail early after executing just step 0 (before step 1).
                        if cand.len() == 2 && cand[0].faults.is_empty() {
                            let mut o = fail_outcome.clone();
                            apply_executed_lineage(&mut o, cand, Some(1));
                            o.seed = cand[0].seed;
                            Some(o)
                        } else {
                            Some(result(&[], 100_000_000).outcome)
                        }
                    })
                    .collect();
                BatchEval {
                    outcomes,
                    transport_error: None,
                }
            },
        );
        assert_eq!(min_summary.outcome.lineage.len(), 1);
        assert_eq!(min_summary.outcome.depth, 0);
        assert_eq!(min_summary.outcome.seed, 1);

        // Shard distribution & budget reservation (#8278):
        let eight_seeds: Vec<Vec<LineageStep>> = (0..8u64)
            .map(|i| vec![step(50_000_000, 100 + i, false, vec![])])
            .collect();
        let mut seen_across_shards = HashSet::new();
        for idx in 0..4 {
            let sh = ExploreShard::new(idx, 4).unwrap();
            let picked = select_seeds_for_shard(eight_seeds.clone(), Some(sh), 8);
            assert_eq!(picked.len(), 2, "each of 4 shards gets 2 distinct seeds");
            for lin in picked {
                assert!(seen_across_shards.insert(lin[0].seed));
            }
        }
        assert_eq!(seen_across_shards.len(), 8);
        // Budget reservation caps seeds to `max_branches / 2` so new mutations
        // always run.
        let capped = select_seeds_for_shard(eight_seeds, None, 6);
        assert_eq!(capped.len(), 3);

        // Bucket-sensitive persisted `feature_hashes` (#8279):
        let f_b1 = Feature {
            node: 0,
            point: Point::Probe(7),
            bucket: 1,
        };
        let f_b2 = Feature {
            node: 0,
            point: Point::Probe(7),
            bucket: 2,
        };
        assert_ne!(hash_feature_u64(f_b1), hash_feature_u64(f_b2));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn branch_outcome_max_probes_ipc_backcompat_and_sum_aggregation() {
        // 1. Per-branch extraction takes max across nodes and formats nameless hashes.
        let h_ops = falsim_vmm::coverage::max_hash(b"chaos_ops_completed");
        let h_anon = 0xabcd_0000_0000_0001u64;
        let extracted = extract_branch_max_probes(
            &[
                (0, h_ops, 42, 10_000_000),
                (1, h_ops, 85, 20_000_000),
                (0, h_anon, 7, 15_000_000),
            ],
            &[(h_ops, "chaos_ops_completed".into())],
        );
        assert_eq!(extracted.get("chaos_ops_completed"), Some(&85));
        assert_eq!(extracted.get("#abcd000000000001"), Some(&7));

        // 2. Bincode worker IPC round-trip with populated `max_probes`.
        let mut r = result(&[(feature(1), 10)], 100);
        r.outcome.max_probes = extracted.clone();
        let mut wire = Vec::new();
        write_frame(&mut wire, &ExploreResp::Run(Box::new(Ok(r)))).unwrap();
        let mut cursor = wire.as_slice();
        let decoded = read_frame::<_, ExploreResp>(&mut cursor)
            .unwrap()
            .expect("frame");
        let ExploreResp::Run(boxed) = decoded else {
            panic!("expected Run");
        };
        let Ok(decoded_run) = *boxed else {
            panic!("expected Ok(RunResult)");
        };
        assert_eq!(decoded_run.outcome.max_probes, extracted);

        // 3. `Search::finish()` sums per-branch `max_probes` into `max_probes_sum`.
        let mut cfg = config(ExploreMode::Flat);
        cfg.max_branches = 3;
        let mut s = Search::new(&cfg, 0, 1, 1);
        for val in [30u64, 50, 40] {
            let job = s.next_job().expect("job");
            let mut rr = result(&[], 100);
            rr.outcome
                .max_probes
                .insert("chaos_ops_completed".into(), val);
            rr.coverage
                .max_values
                .push((0, h_ops, val, 50_000_000));
            rr.coverage
                .names
                .push((h_ops, "chaos_ops_completed".into()));
            s.take(job, rr);
        }
        let res = s.finish();
        assert_eq!(res.max_probes.get("chaos_ops_completed"), Some(&50));
        assert_eq!(res.max_probes_sum.get("chaos_ops_completed"), Some(&120));
        let summed: u64 = res
            .outcomes
            .iter()
            .filter_map(|o| o.max_probes.get("chaos_ops_completed").copied())
            .sum();
        assert_eq!(summed, 120);
    }

    #[test]
    fn fast_sancov_sampler_cow_and_afl_buckets_match_reference_across_reboots_and_wraparound() {
        // Exercise `Sampler::sample_module_edges` across fork CoW cloning,
        // repeated samples with zero delta, counter increments, wraparound to
        // 0, and post-reboot carry folding in both `Presence` and `Afl` modes.
        for mode in [EdgeBuckets::Presence, EdgeBuckets::Afl] {
            let mut root_sampler = Sampler::new(mode, Vec::new());
            let mut counters = vec![0u8; 4096];
            counters[0] = 1;
            counters[63] = 2;
            counters[64] = 4;
            counters[1024] = 255;
            root_sampler.sample_module_edges(0, 1, 0xaa, &counters, None, 10_000_000);

            // Fork clones `Arc<ModuleEdgeState>` without copying vectors.
            let mut fork_sampler = root_sampler.clone();
            assert_eq!(Arc::strong_count(&fork_sampler.edge_modules[&(0, 0xaa)]), 2);
            let ptr_before = Arc::as_ptr(&fork_sampler.edge_modules[&(0, 0xaa)]);

            // A sample with zero new edges must NOT trigger `Arc::make_mut`!
            fork_sampler.sample_module_edges(0, 1, 0xaa, &counters, None, 20_000_000);
            assert_eq!(
                Arc::as_ptr(&fork_sampler.edge_modules[&(0, 0xaa)]),
                ptr_before,
                "zero-delta sample on shared fork sampler must not copy ModuleEdgeState"
            );

            // Mutate counters on the child fork: increment idx 63 (2 -> 5,
            // enters bucket 8), wrap idx 1024 (255 -> 0), hit new idx 2000.
            let mut child_counters = counters.clone();
            child_counters[63] = 5;
            child_counters[1024] = 0;
            child_counters[2000] = 17;
            fork_sampler.sample_module_edges(0, 1, 0xaa, &child_counters, None, 30_000_000);

            // Root sampler must remain completely unmodified by child's CoW copy.
            let root_st = &root_sampler.edge_modules[&(0, 0xaa)];
            let child_st = &fork_sampler.edge_modules[&(0, 0xaa)];
            assert_ne!(Arc::as_ptr(root_st), Arc::as_ptr(child_st));
            assert_eq!(root_st.seen[2000], 0);
            assert_ne!(child_st.seen[2000], 0);

            match mode {
                EdgeBuckets::Presence => {
                    assert_eq!(
                        child_st.presence_hits,
                        vec![
                            (0, 10_000_000),
                            (63, 10_000_000),
                            (64, 10_000_000),
                            (1024, 10_000_000),
                            (2000, 30_000_000),
                        ]
                    );
                }
                EdgeBuckets::Afl => {
                    assert!(child_st.afl_hits.contains(&(63, crate::coverage::bucket(2), 10_000_000)));
                    assert!(child_st.afl_hits.contains(&(63, crate::coverage::bucket(5), 30_000_000)));
                    assert!(child_st.afl_hits.contains(&(2000, crate::coverage::bucket(17), 30_000_000)));
                }
            }

            // Simulate node crash + reboot (`vm_gen` 1 -> 2) with carry.
            let mut carry = Coverage::default();
            carry.edges.insert(0xaa, child_counters.clone());
            // Refolding identical carry on a shared fork sampler (as happens
            // when rewind increments `carry_gen`) must NOT trigger `Arc::make_mut`
            // in either Presence or Afl mode (#8276).
            let mut carry_shared = fork_sampler.clone();
            let carry_ptr = Arc::as_ptr(&carry_shared.edge_modules[&(0, 0xaa)]);
            assert_eq!(Arc::strong_count(&carry_shared.edge_modules[&(0, 0xaa)]), 2);
            carry_shared.fold_carry(0, &carry, 35_000_000);
            assert_eq!(
                Arc::as_ptr(&carry_shared.edge_modules[&(0, 0xaa)]),
                carry_ptr,
                "unchanged carry fold on shared fork sampler must not copy ModuleEdgeState"
            );
            drop(carry_shared);

            fork_sampler.fold_carry(0, &carry, 40_000_000);
            let mut post_reboot = vec![0u8; 4096];
            // Same live counter value `1` on idx 0 after reboot adds to carry `1` -> total `2`!
            post_reboot[0] = 1;
            fork_sampler.sample_module_edges(
                0,
                2,
                0xaa,
                &post_reboot,
                (mode == EdgeBuckets::Afl).then_some(child_counters.as_slice()),
                50_000_000,
            );
            if mode == EdgeBuckets::Afl {
                assert!(
                    fork_sampler.edge_modules[&(0, 0xaa)]
                        .afl_hits
                        .contains(&(0, crate::coverage::bucket(2), 50_000_000)),
                    "post-reboot counter + carry must trigger new AFL bucket even when raw counter equals pre-reboot value"
                );
            }
        }
    }

    #[test]
    fn warm_root_sched_fuzz_accounting_matches_between_cold_and_cache_hit() {
        // Cold warm-root: node A records 10 fuzz events and crashes before the
        // root (carry=10, live=0 -> published=10, baseline=10). On a branch,
        // node B adds 4 events (live cluster total=14 -> delta 14-10=4 -> total 14).
        // Persistent cache hit: restored cluster carry is 0 (live baseline=0),
        // while `meta.sched_fuzz_events` publishes 10. Branch adds 4 events
        // (live cluster total=4 -> delta 4-0=4 -> total 14). Both cases must
        // report identical totals with 0 branch events (10) and with 4 (14).
        let run_case = |published_warm: u64, live_baseline: u64, branch_live_totals: &[u64]| -> u64 {
            let mut search_cfg = config(ExploreMode::Flat);
            search_cfg.max_branches = branch_live_totals.len().max(1);
            let mut s = Search::new(&search_cfg, 100, 1, 2);
            s.seed_warm_root(&[], &[], 0, published_warm);
            for &live_total in branch_live_totals {
                let job = s.next_job().expect("job");
                let mut rr = result(&[], 100);
                rr.coverage.sched_fuzz_events = live_total.saturating_sub(live_baseline);
                s.take(job, rr);
            }
            s.finish().sched_fuzz_events
        };

        assert_eq!(run_case(10, 10, &[14]), 14);
        assert_eq!(run_case(10, 0, &[4]), 14);
        assert_eq!(run_case(10, 10, &[10]), 10);
        assert_eq!(run_case(10, 0, &[0]), 10);
    }

    #[test]
    fn replace_node_mutation_gating_and_lineage_minimization() {
        // BranchFault::ReplaceNode roundtrips cleanly through FaultKind.
        let bf = BranchFault::ReplaceNode { node: 2 };
        assert_eq!(BranchFault::from_fault_kind(&bf.to_fault_kind()), Some(bf.clone()));

        // Search emits MutOp::ReplaceNode when replace_prob_ppm > 0 && max_crashed > 0,
        // and only targets eligible_nodes.
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 400;
        cfg.template.buggify_enabled = false;
        cfg.template.nemesis = Some(NemesisConfig {
            tick_ns: 50_000_000,
            replace_prob_ppm: 50_000,
            max_crashed: 1,
            eligible_nodes: vec![0, 1],
            ..NemesisConfig::default()
        });
        let mut s = Search::new(&cfg, 50, 1, 3);
        let first = s.next_job().expect("root");
        s.take(first, result(&[(feature(1), 100)], 1_000));
        let mut saw_replace = false;
        for _ in 0..200 {
            let job = s.next_job().expect("fork");
            let step = job.lineage.last().expect("step");
            for f in step
                .faults
                .iter()
                .chain(step.delayed_faults.iter().map(|(_, f)| f))
            {
                if let BranchFault::ReplaceNode { node } = f {
                    assert!(
                        [0, 1].contains(node),
                        "ReplaceNode targeted protected node {node}"
                    );
                    saw_replace = true;
                }
            }
            s.take(job, result(&[(feature(1), 100)], 1_000));
        }
        assert!(saw_replace, "expected ReplaceNode mutation when replace_prob_ppm > 0");

        // max_crashed == 0 must disable ReplaceNode mutations.
        cfg.template.nemesis.as_mut().unwrap().max_crashed = 0;
        let mut s0 = Search::new(&cfg, 50, 1, 3);
        let r0 = s0.next_job().expect("root");
        s0.take(r0, result(&[(feature(1), 100)], 1_000));
        for _ in 0..80 {
            let job = s0.next_job().expect("fork");
            let step = job.lineage.last().expect("step");
            for f in step
                .faults
                .iter()
                .chain(step.delayed_faults.iter().map(|(_, f)| f))
            {
                assert!(
                    !matches!(f, BranchFault::ReplaceNode { .. }),
                    "ReplaceNode must be gated off when max_crashed == 0"
                );
            }
            s0.take(job, result(&[(feature(1), 100)], 1_000));
        }

        // Lineage minimization retains a required ReplaceNode while stripping noise.
        let required = BranchFault::ReplaceNode { node: 1 };
        let reason = "node n0: lost committed key after replacement".to_string();
        let original = vec![LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 50_000_000,
            seed: 1,
            schedule: 1,
            buggify: false,
            nemesis: false,
            force_buggify: Vec::new(),
            faults: vec![BranchFault::Pause { node: 0 }, required.clone()],
            delayed_faults: vec![(10_000_000, BranchFault::Heal)],
        }];
        let mk = |lin: &[LineageStep], failed: bool| BranchOutcome {
            interventions: Vec::new(),
            seed: lin.last().map_or(0, |s| s.seed),
            schedule: lin.last().map_or(0, |s| s.schedule),
            passed: !failed,
            stop: ClusterStop::Completed,
            cluster_ns: 200_000_000,
            cluster_step: 50,
            wall_ms: 2,
            rewind_us: 10,
            pages_rewritten: 0,
            failure_reasons: if failed { vec![reason.clone()] } else { Vec::new() },
            depth: lin.len().saturating_sub(1),
            lineage: lin.to_vec(),
            features: 0,
            new_features: 0,
            corpus_entry: None,
            at_ms: 0,
            budget_cutoff: false,
            error: None,
            max_probes: BTreeMap::new(),
        };
        let fail = mk(&original, true);
        let summary = minimize_lineage_with(50_000_000, &fail, 32, None, &mut |batch| BatchEval {
            outcomes: batch
                .iter()
                .map(|lin| {
                    let has_replace = lin.iter().any(|s| s.faults.contains(&required));
                    Some(mk(lin, has_replace))
                })
                .collect(),
            transport_error: None,
        });
        assert_eq!(summary.outcome.lineage.len(), 1);
        assert_eq!(summary.outcome.lineage[0].faults, vec![required]);
        assert!(summary.outcome.lineage[0].delayed_faults.is_empty());
    }

    #[test]
    fn mixed_version_per_node_sancov_and_probe_attribution_never_collides() {
        let mut virgin = Virgin::default();

        // Two heterogeneous nodes running different builds that happen to share
        // an edge index, a probe name, and even a colliding module hash.
        let p_edge_v1 = Point::Edge { module: 0xdead_beef, index: 7 };
        let p_edge_v2_same_mod = Point::Edge { module: 0xdead_beef, index: 7 };
        let p_edge_v2_diff_mod = Point::Edge { module: 0xcafe_babe, index: 7 };
        let p_probe = Point::Probe(0x1234_5678);

        let f_n0_edge = Feature { node: 0, point: p_edge_v1, bucket: 1 };
        let f_n1_edge_same = Feature { node: 1, point: p_edge_v2_same_mod, bucket: 1 };
        let f_n1_edge_diff = Feature { node: 1, point: p_edge_v2_diff_mod, bucket: 1 };
        let f_n0_probe = Feature { node: 0, point: p_probe, bucket: 1 };
        let f_n1_probe = Feature { node: 1, point: p_probe, bucket: 1 };

        // Each node's features register independently without masking the other node.
        assert!(!virgin.add(&[f_n0_edge]).features.is_empty());
        assert!(virgin.add(&[f_n0_edge]).features.is_empty());
        assert!(
            !virgin.add(&[f_n1_edge_same]).features.is_empty(),
            "same (module, index) on node 1 must not collide with node 0"
        );
        assert!(!virgin.add(&[f_n1_edge_diff]).features.is_empty());
        assert!(!virgin.add(&[f_n0_probe]).features.is_empty());
        assert!(
            !virgin.add(&[f_n1_probe]).features.is_empty(),
            "same probe hash on node 1 must not collide with node 0"
        );
        assert_eq!(virgin.features(), 5);
        assert_eq!(virgin.points(), 5);

        // ExploreCoverageDigest point hashing distinguishes (node, point) across nodes and modules.
        let h_n0_edge = hash_point_u64(0, p_edge_v1);
        let h_n1_edge_same = hash_point_u64(1, p_edge_v2_same_mod);
        let h_n1_edge_diff = hash_point_u64(1, p_edge_v2_diff_mod);
        let h_n0_probe = hash_point_u64(0, p_probe);
        let h_n1_probe = hash_point_u64(1, p_probe);
        assert_ne!(h_n0_edge, h_n1_edge_same);
        assert_ne!(h_n1_edge_same, h_n1_edge_diff);
        assert_ne!(h_n0_probe, h_n1_probe);
    }

    #[test]
    fn glob_match_and_probe_triggered_frontier_schedule_targeted_immediate_faults() {
        assert!(glob_match("fdisk_commit", "fdisk_commit"));
        assert!(!glob_match("fdisk_commit", "fdisk_commit2"));
        assert!(glob_match("fdisk_*", "fdisk_commit"));
        assert!(glob_match("*_recover", "wal_recover"));
        assert!(glob_match("a*b*c", "axxxbyyyc"));
        assert!(!glob_match("a*b*c", "axxxbyyy"));
        assert!(glob_match("*", "anything"));

        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 100;
        cfg.trigger_probes = vec!["fdisk_*".into()];
        cfg.template.fault_window = 50_000_000..200_000_000;
        cfg.template.nemesis = Some(NemesisConfig {
            tick_ns: 100_000_000,
            partition_prob_ppm: 50_000,
            heal_prob_ppm: 250_000,
            crash_prob_ppm: 50_000,
            restart_prob_ppm: 250_000,
            max_crashed: 1,
            clog_prob_ppm: 50_000,
            pause_prob_ppm: 50_000,
            disk_stall_prob_ppm: 50_000,
            max_disk_stall_ns: 200_000_000,
            disk_error_prob_ppm: 50_000,
            max_disk_error_ns: 200_000_000,
            disk_error_io_ppm: 500_000,
            eligible_nodes: vec![0, 1, 2],
            ..NemesisConfig::default()
        });

        let mut s = Search::new(&cfg, 10_000_000, 1, 3);
        let first = s.next_job().expect("root job");
        let mut r = result(&[(feature(1), 75_000_000)], 150_000_000);
        // Trigger hit inside fault_window (75ms) plus one outside (250ms, ignored).
        r.coverage.trigger_hits = vec![
            (0, 0xCAFE_BABE, 1, 75_000_000),
            (0, 0xDEAD_BEEF, 1, 250_000_000),
        ];
        s.take(first, r);
        assert_eq!(s.trigger_frontier.len(), 1);

        let mut saw_crash = false;
        let mut saw_asym = false;
        let mut saw_clog = false;
        let mut saw_stall = false;
        let mut saw_disk_err = false;
        let mut saw_pause = false;
        let mut fork_times = BTreeSet::new();

        for _ in 0..16 {
            let job = s.next_job().expect("trigger job");
            if !matches!(job.target, Some(Target::Trigger(_))) {
                break;
            }
            let step = job.lineage.last().unwrap();
            fork_times.insert(step.from_ns);
            for f in &step.faults {
                match f {
                    BranchFault::Crash { node: 0 } => saw_crash = true,
                    BranchFault::AsymmetricPartition { .. } => saw_asym = true,
                    BranchFault::ClogLink { from: 0, .. } => saw_clog = true,
                    BranchFault::StallDisk { node: 0, .. } => saw_stall = true,
                    BranchFault::SetDiskError { node: 0, .. } => saw_disk_err = true,
                    BranchFault::Pause { node: 0 } => saw_pause = true,
                    other => panic!("unexpected trigger fault: {other:?}"),
                }
            }
            // Feeding the same trigger hit again must not re-queue duplicates.
            let mut child_r = result(&[(feature(1), 75_000_000)], 150_000_000);
            child_r.coverage.trigger_hits = vec![(0, 0xCAFE_BABE, 1, 75_000_000)];
            s.take(job, child_r);
        }

        assert!(saw_crash && saw_asym && saw_clog && saw_stall && saw_disk_err && saw_pause);
        assert!(fork_times.contains(&75_000_000));
        assert!(fork_times.contains(&75_000_001));
        assert!(s.trigger_forks >= 6);
        assert_eq!(s.trigger_frontier.len(), 1);
        assert!(s.next_trigger_job(0).is_none());

        // New BranchFault variants roundtrip through JSON and convert cleanly.
        let new_faults = vec![
            BranchFault::ClogLink {
                from: 0,
                to: 1,
                until_ns: 50_000_000,
            },
            BranchFault::StallDisk {
                node: 0,
                until_ns: 100_000_000,
            },
            BranchFault::UnstallDisk { node: 0 },
            BranchFault::SetDiskError {
                node: 1,
                io_error_ppm: 500_000,
                until_ns: 80_000_000,
            },
        ];
        let encoded = serde_json::to_string(&new_faults).unwrap();
        let decoded: Vec<BranchFault> = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, new_faults);
    }

    #[test]
    fn review_2091_warm_disk_policy_trigger_bounds_syscalls_and_diskless_filter() {
        // 1. #8316: apply_warm_disk_fault_policy prepends at_ns=0 policy-only
        // SetDiskFaults before scripted SetDiskError on disk-backed nodes only
        // when a warm prefix runs, and changes warm_root_cache_key.
        let tmp = std::env::temp_dir().join(format!(
            "falsim-warm-policy-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let fake_kernel = tmp.join("vmlinux");
        std::fs::write(&fake_kernel, b"kernel-bytes").unwrap();
        let make_node = |name: &str, disk_mib: Option<u64>| ClusterNodeConfig {
            name: name.into(),
            role: NodeRole::Service,
            config: falsim_vmm::Config {
                kernel: fake_kernel.clone(),
                initrd: Vec::new(),
                image: None,
                layers: Vec::new(),
                mem_bytes: 64 * 1024 * 1024,
                cmdline: String::new(),
                seed: [0; 32],
                epoch: 0,
                quantum: 1,
                schedule: falsim_trace::schedule::Schedule::default(),
                cpu: CpuModel::default(),
                clock: ClockSource::Exits,
                preemption: falsim_vmm::Preemption::AtExits,
                extras: falsim_vmm::Extras::Absent,
                net: None,
                fb: None,
                disk_mib,
                disk_image: None,
                disk_image_hash: None,
                disk_dir: None,
                disk_attached: disk_mib.is_some(),
                sources: None,
                nested_kvm: false,
                coverage: false,
                fast_restart: false,
                root_blk: None,
                root_blk_hash: None,
                sched_fuzz_ppm: 0,
                sched_fuzz_seed: None,
            },
            clock_skew_ns: 0,
            clock_drift_ppm: 0,
            base_seed: 0,
        };
        let mut base = ClusterConfig {
            nodes: vec![make_node("stateless", None), make_node("storage", Some(16))],
            network: NetSwitchConfig {
                node_count: 2,
                faults: vec![falsim_vmm::net::ScheduledFault {
                    at_ns: 0,
                    at_step: None,
                    kind: FaultKind::SetDiskError {
                        node: 1,
                        io_error_ppm: 1_000_000,
                        until_ns: 100_000_000,
                    },
                }],
                ..NetSwitchConfig::default()
            },
            stop_when: StopWhen::All,
            max_virtual_ns: Some(200_000_000),
            stop_at_step: None,
            slice_ns: 1_000_000,
            parallel: false,
        };
        let key_plain = warm_root_cache_key(&base, 50_000_000).unwrap();

        // Default (false/false) or no warm prefix leaves config untouched.
        assert!(!apply_warm_disk_fault_policy(
            &mut base,
            Some(DiskFaultConfig {
                io_error_ppm: 500_000,
                ..DiskFaultConfig::default()
            }),
            true,
        ));
        assert!(!apply_warm_disk_fault_policy(
            &mut base,
            Some(DiskFaultConfig {
                arm_after_mount: true,
                ..DiskFaultConfig::default()
            }),
            false,
        ));
        assert_eq!(base.network.faults.len(), 1);

        // With warm prefix and policy flags enabled, SetDiskFaults is prepended
        // before at_ns=0 SetDiskError for disk-backed node 1 only, with io_error_ppm=0.
        assert!(apply_warm_disk_fault_policy(
            &mut base,
            Some(DiskFaultConfig {
                io_error_ppm: 500_000,
                arm_after_mount: true,
                fail_writes_only: true,
                ..DiskFaultConfig::default()
            }),
            true,
        ));
        assert_eq!(base.network.faults.len(), 2);
        assert_eq!(base.network.faults[0].at_ns, 0);
        assert!(matches!(
            base.network.faults[0].kind,
            FaultKind::SetDiskFaults {
                node: 1,
                faults: DiskFaultConfig {
                    io_error_ppm: 0,
                    arm_after_mount: true,
                    fail_writes_only: true,
                    ..
                },
            }
        ));
        assert!(matches!(
            base.network.faults[1].kind,
            FaultKind::SetDiskError { node: 1, .. }
        ));
        let key_armed = warm_root_cache_key(&base, 50_000_000).unwrap();
        assert_ne!(key_plain, key_armed);
        let _ = std::fs::remove_dir_all(&tmp);

        // 2. #8317: InMemoryJudgeObserver::on_round_syscalls captures watched
        // syscalls at their exact cluster slice (including final-slice calls
        // with no periodic sample_ms).
        let make_sc_buf = |arch: u32, nrs: &[u16]| -> Vec<u8> {
            let l1_cap: usize = 8;
            let l2_cap: usize = 8;
            let mut buf = vec![0u8; 64 + l1_cap * 8 + l2_cap * 8];
            buf[0..4].copy_from_slice(&falsim_vmm::coverage::SYSCALL_COV_MAGIC.to_le_bytes());
            buf[4..8].copy_from_slice(&falsim_vmm::coverage::SYSCALL_COV_VERSION.to_le_bytes());
            buf[8..12].copy_from_slice(&arch.to_le_bytes());
            buf[12..16].copy_from_slice(&(l1_cap as u32).to_le_bytes());
            buf[16..20].copy_from_slice(&(l2_cap as u32).to_le_bytes());
            for (i, &nr) in nrs.iter().enumerate() {
                let packed = (u64::from(nr) << 52)
                    | (u64::from(falsim_vmm::coverage::SC_KIND_BASE) << 32);
                let off = 64 + i * 8;
                buf[off..off + 8].copy_from_slice(&packed.to_le_bytes());
            }
            buf
        };
        let mut obs = InMemoryJudgeObserver::new(2);
        // Install watcher directly via round callback path: watch `rename` on x86_64 (nr=82).
        // Simulate pre-window call at 1ms (ignored), final-slice call at 3ms (captured at exact 3ms).
        let watch_cluster_obs = obs.clone();
        // Use helper by testing `on_round_syscalls` after installing via `configure` isn't needed
        // if we test `select_bounded_trigger_hits` + `InMemoryJudgeObserver` directly:
        // Exercise `ClusterObserver::on_round_syscalls` on a dummy observer configured for [2ms, 10ms).
        use falsim_vmm::cluster::ClusterObserver;
        assert!(!watch_cluster_obs.wants_syscall_round_watch());
        // Build a 1-node raw buffer with rename (82) and fsync (74) on x86_64.
        let sc_rename = make_sc_buf(falsim_vmm::coverage::SYSCALL_ARCH_X86_64, &[82]);
        let sc_rename_fsync = make_sc_buf(falsim_vmm::coverage::SYSCALL_ARCH_X86_64, &[82, 74]);
        obs.enable_syscall_trigger_watch_for_test(
            vec!["rename".into(), "fsync".into()],
            (2_000_000, 10_000_000),
        );
        assert!(obs.wants_syscall_round_watch());
        // Round at 3ms: `rename` appears in the final slice before 5ms exit.
        obs.on_round_syscalls(3_000_000, 0, 1, 0, Some(&sc_rename));
        // Round at 5ms: `fsync` appears right before exit.
        obs.on_round_syscalls(5_000_000, 0, 1, 0, Some(&sc_rename_fsync));
        let hits = obs.syscall_trigger_hits();
        let h_rename = falsim_vmm::coverage::name_hash(b"syscall:rename");
        let h_fsync = falsim_vmm::coverage::name_hash(b"syscall:fsync");
        assert!(hits.contains(&(0, h_rename, 1, 3_000_000)));
        assert!(hits.contains(&(0, h_fsync, 1, 5_000_000)));
        // Fork-hit compatibility check and post-rewind `syscall_clear_gen` resync:
        // a restored pre-window slot under bumped `syscall_clear_gen` must not
        // re-fire while preserving prefix hits.
        assert!(obs.has_compatible_syscall_watch(
            &["rename".into(), "fsync".into()],
            (2_000_000, 10_000_000),
        ));
        assert!(!obs.has_compatible_syscall_watch(
            &["rename".into()],
            (2_000_000, 10_000_000),
        ));
        assert!(!obs.has_compatible_syscall_watch(
            &["rename".into(), "fsync".into()],
            (0, 10_000_000),
        ));
        let mut fork_obs = obs.clone();
        fork_obs.resync_syscall_trigger_watch_for_test(0, 1, 1, Some(&sc_rename_fsync));
        // Re-scanning the restored buffer at 6ms under bumped clear_gen=1 must not
        // shift existing hit timestamps or invent new hits.
        fork_obs.on_round_syscalls(6_000_000, 0, 1, 1, Some(&sc_rename_fsync));
        let hits_after = fork_obs.syscall_trigger_hits();
        assert_eq!(hits_after, hits);

        // 3. #8318: 300 warm-prefix hits must not starve post-warm hits, and
        // truncation past MAX_TRIGGER_HITS_PER_RUN is deterministic by (at_ns, node, hash, bucket).
        let mut cands = Vec::new();
        for i in 0..300u64 {
            // Warm-prefix hits (< 50ms) and post-window hits (>= 200ms).
            cands.push((0u16, 1000 + i, 1u8, 10_000_000 + i));
            cands.push((0u16, 2000 + i, 1u8, 250_000_000 + i));
        }
        // Eligible hits inside [50ms, 200ms), pushed in reverse order.
        for i in (0..300u64).rev() {
            cands.push((0u16, 5000 + i, 1u8, 60_000_000 + i * 1_000));
        }
        let selected = select_bounded_trigger_hits(cands, (50_000_000, 200_000_000), MAX_TRIGGER_HITS_PER_RUN);
        assert_eq!(selected.len(), MAX_TRIGGER_HITS_PER_RUN);
        assert_eq!(selected[0], (0, 5000, 1, 60_000_000));
        assert_eq!(selected[255], (0, 5255, 1, 60_255_000));

        // 4. #8320: diskless nodes are skipped by disk MutOps, trigger shots,
        // and persisted corpus seed validation.
        let mut cfg = config(ExploreMode::Guided);
        cfg.template.fault_window = 10_000_000..200_000_000;
        cfg.template.nemesis = Some(NemesisConfig {
            tick_ns: 50_000_000,
            disk_stall_prob_ppm: 500_000,
            max_disk_stall_ns: 100_000_000,
            disk_error_prob_ppm: 500_000,
            max_disk_error_ns: 100_000_000,
            disk_error_io_ppm: 500_000,
            eligible_nodes: vec![0, 1],
            ..NemesisConfig::default()
        });
        // Node 0 diskless, node 1 has disk.
        let s_mixed = Search::new_with_disks(&cfg, 10_000_000, 1, 2, vec![false, true], None);
        assert!(s_mixed.enabled_ops(true, false).contains(&MutOp::StallDisk));
        assert!(s_mixed.enabled_ops(true, false).contains(&MutOp::DiskError));
        let shots = s_mixed.build_trigger_shots(0, 50_000_000);
        for (_, faults, _) in &shots {
            for f in faults {
                assert!(!matches!(
                    f,
                    BranchFault::StallDisk { node: 0, .. }
                        | BranchFault::SetDiskError { node: 0, .. }
                ));
            }
        }
        assert!(shots.iter().any(|(_, faults, _)| {
            faults
                .iter()
                .any(|f| matches!(f, BranchFault::StallDisk { node: 1, .. }))
        }));
        // All nodes diskless: disk MutOps disabled completely.
        let s_none = Search::new_with_disks(&cfg, 10_000_000, 1, 2, vec![false, false], None);
        assert!(!s_none.enabled_ops(true, false).contains(&MutOp::StallDisk));
        assert!(!s_none.enabled_ops(true, false).contains(&MutOp::DiskError));

        // Persisted corpus rejects StallDisk on diskless node 0, accepts on disk-backed node 1.
        let bad_seed = vec![LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 10_000_000,
            seed: 1,
            schedule: 1,
            buggify: false,
            nemesis: true,
            force_buggify: Vec::new(),
            faults: vec![BranchFault::StallDisk {
                node: 0,
                until_ns: 50_000_000,
            }],
            delayed_faults: Vec::new(),
        }];
        let good_seed = vec![LineageStep {
            audits: Vec::new(),
            alternatives: Vec::new(),
            operations: None,
            from_ns: 10_000_000,
            seed: 1,
            schedule: 1,
            buggify: false,
            nemesis: true,
            force_buggify: Vec::new(),
            faults: vec![BranchFault::StallDisk {
                node: 1,
                until_ns: 50_000_000,
            }],
            delayed_faults: Vec::new(),
        }];
        assert!(
            normalize_seed_lineage_with_disks(
                &bad_seed,
                10_000_000,
                10_000_000,
                2,
                &[false, true],
                &cfg.template,
                false,
            )
            .is_none()
        );
        assert!(
            normalize_seed_lineage_with_disks(
                &good_seed,
                10_000_000,
                10_000_000,
                2,
                &[false, true],
                &cfg.template,
                false,
            )
            .is_some()
        );

        // 5. #8343: Trigger hit discovered in an earlier prefix of a multi-step
        // lineage truncates the suffix past `target_at` and injects at the exact
        // hit timestamp instead of clamping forward to the last step (200ms).
        let mut multi_cfg = config(ExploreMode::Guided);
        multi_cfg.template.fault_window = 10_000_000..300_000_000;
        multi_cfg.template.nemesis = Some(NemesisConfig {
            tick_ns: 50_000_000,
            disk_stall_prob_ppm: 500_000,
            max_disk_stall_ns: 100_000_000,
            eligible_nodes: vec![0],
            ..NemesisConfig::default()
        });
        multi_cfg.seed_lineages = vec![vec![
            LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 10_000_000,
                seed: 10,
                schedule: 1,
                buggify: false,
                nemesis: true,
                force_buggify: Vec::new(),
                faults: Vec::new(),
                delayed_faults: Vec::new(),
            },
            LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: 200_000_000,
                seed: 11,
                schedule: 2,
                buggify: false,
                nemesis: true,
                force_buggify: Vec::new(),
                faults: Vec::new(),
                delayed_faults: Vec::new(),
            },
        ]];
        let mut s_multi = Search::new_with_disks(&multi_cfg, 10_000_000, 1, 1, vec![true], None);
        let seed_job = s_multi.next_job().expect("seed job");
        let mut seed_res = result(&[(feature(1), 50_000_000)], 250_000_000);
        seed_res.coverage.trigger_hits = vec![(0, 0xCAFE, 1, 50_000_000)];
        s_multi.take(seed_job, seed_res);
        let trig_job = s_multi.next_job().expect("trigger job");
        assert!(matches!(trig_job.target, Some(Target::Trigger(_))));
        assert_eq!(trig_job.lineage.len(), 2);
        assert_eq!(trig_job.lineage[0].from_ns, 10_000_000);
        assert_eq!(trig_job.lineage[1].from_ns, 50_000_000);
        assert!(matches!(
            trig_job.lineage[1].faults.as_slice(),
            [BranchFault::StallDisk {
                node: 0,
                until_ns: 100_000_000
            }]
        ));
    }

    /// Helper building a compact `RunModuleEdges` Presence batch for a range
    /// of edge indices `[start..end)` at `at_ns`.
    fn presence_module_edges(
        node: u16,
        module: u64,
        range: std::ops::Range<u32>,
        at_ns: u64,
    ) -> RunModuleEdges {
        let mut delta_indices = Vec::new();
        let mut prev: Option<u32> = None;
        let mut count = 0u32;
        let mut max_index = 0u32;
        for idx in range {
            max_index = max_index.max(idx);
            let delta = prev.map_or(idx, |p| idx - p);
            push_varint_u32(&mut delta_indices, delta);
            prev = Some(idx);
            count += 1;
        }
        RunModuleEdges {
            node,
            module,
            max_index,
            presence: if count > 0 {
                vec![RunPresenceBatch {
                    at_ns,
                    count,
                    delta_indices,
                }]
            } else {
                Vec::new()
            },
            afl: None,
        }
    }

    /// Helper building a compact `RunModuleEdges` AFL batch from sorted
    /// `(index, bucket, ft_ns, pt_first_ns)` tuples.
    fn afl_module_edges(
        node: u16,
        module: u64,
        entries: &[(u32, u8, u64, u64)],
    ) -> RunModuleEdges {
        let mut timestamps = Vec::new();
        let mut ts_map: FxHashMap<u64, u32> = FxHashMap::default();
        let mut intern = |t: u64| -> u32 {
            if let Some(&id) = ts_map.get(&t) {
                return id;
            }
            let id = timestamps.len() as u32;
            timestamps.push(t);
            ts_map.insert(t, id);
            id
        };
        let mut records = Vec::new();
        let mut prev: Option<u32> = None;
        let mut max_index = 0u32;
        for &(idx, bucket, ft, pt_first) in entries {
            max_index = max_index.max(idx);
            let delta = prev.map_or(idx, |p| idx - p);
            prev = Some(idx);
            let ft_id = intern(ft);
            let pt_id = intern(pt_first);
            push_varint_u32(&mut records, delta);
            records.push(bucket);
            push_varint_u32(&mut records, ft_id);
            push_varint_u32(&mut records, pt_id);
        }
        RunModuleEdges {
            node,
            module,
            max_index,
            presence: Vec::new(),
            afl: (!entries.is_empty()).then_some(RunAflEdges {
                timestamps,
                count: entries.len() as u32,
                records,
            }),
        }
    }

    #[test]
    fn pick_target_partitions_by_tier_and_scales_cleanly_with_200k_edges() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 1_000;
        let mut s = Search::new(&cfg, 0, 1, 2);

        // Seed 200,000 SanCov edges + 20 semantic states + 40 probes in one
        // compact worker report.
        let mut high_signal_feats: Vec<(Feature, u64)> = Vec::new();
        for slot in 0..20u64 {
            high_signal_feats.push((
                Feature {
                    node: 0,
                    point: Point::State {
                        slot: 0,
                        value: slot,
                    },
                    bucket: 1,
                },
                10_000_000 + slot * 1_000,
            ));
        }
        for p in 1..=40u16 {
            high_signal_feats.push((feature(p), 20_000_000 + u64::from(p) * 1_000));
        }
        let j0 = s.next_job().expect("root job");
        let mut r0 = result(&high_signal_feats, 100_000_000);
        r0.coverage.module_edges = vec![
            presence_module_edges(0, 0x1001, 0..100_000, 15_000_000),
            presence_module_edges(1, 0x1002, 0..100_000, 25_000_000),
        ];
        r0.outcome.features = r0.coverage.total_features();
        let out0 = s.take(j0, r0);
        assert_eq!(out0.corpus_entry, Some(0));
        assert_eq!(s.virgin.edge_points(), 200_000);
        assert_eq!(s.earliest.state.len(), 20);
        assert_eq!(s.earliest.probe.len(), 40);
        assert!(
            s.earliest.edge.len() <= MAX_EDGE_FRONTIER,
            "edge tier must stay bounded (got {})",
            s.earliest.edge.len()
        );

        // 1,000 consecutive `pick_target()` calls must deterministically scan
        // ONLY the selected tier's active candidates (`State == 20`,
        // `Probe == 40`, `Edge <= MAX_EDGE_FRONTIER`), never the 200,000
        // SanCov edges tracked in `Virgin`.
        let mut state_picks = 0usize;
        let mut probe_picks = 0usize;
        let mut edge_picks = 0usize;
        for _ in 0..1_000 {
            let (target, entry_idx, _, _) = s.pick_target(0);
            assert_eq!(entry_idx, 0);
            match target {
                Target::Feature(f) => match PointTier::of(f.point) {
                    PointTier::State => {
                        assert_eq!(s.last_pick_agg_visits, 20);
                        assert_eq!(s.last_pick_weight_visits, 20);
                        state_picks += 1;
                    }
                    PointTier::Probe => {
                        assert_eq!(s.last_pick_agg_visits, 40);
                        assert_eq!(s.last_pick_weight_visits, 40);
                        probe_picks += 1;
                    }
                    PointTier::Edge => {
                        assert!(s.last_pick_agg_visits <= MAX_EDGE_FRONTIER);
                        assert_eq!(s.last_pick_agg_visits, s.last_pick_weight_visits);
                        edge_picks += 1;
                    }
                    PointTier::Syscall => {}
                },
                _ => panic!("unexpected non-feature target: {target:?}"),
            }
        }
        assert!(state_picks > 200 && probe_picks > 150 && edge_picks > 20);
        // `feature_picks` and `feature_wins` must NEVER hold `Point::Edge`
        // entries; active edge picks/wins live inside `earliest.edge` and are
        // retired atomically on eviction.
        assert!(
            s.feature_picks
                .keys()
                .all(|f| !matches!(f.point, Point::Edge { .. })),
            "feature_picks must not accumulate Point::Edge entries"
        );

        // Exercise repeated edge picks + frontier eviction + burst continuation
        // + late result targeting an evicted edge to prove evicted pick/win
        // state is retired and never resurrects.
        let picked_edge = *s
            .earliest
            .edge
            .iter()
            .find(|(_, ep)| ep.picks > 0)
            .expect("at least one picked edge")
            .0;
        let mut stale_burst = Some(Burst {
            parent: 0,
            at_ns: 15_000_000,
            focus_node: 0,
            target: Target::Feature(picked_edge),
            remaining: 1,
            epoch: s.novel_point_epoch,
        });
        // Admit a new high-signal run with > MAX_EDGE_FRONTIER brand-new edges
        // (all `picks == 0`, `organic_runs == 1`) so `picked_edge` (`picks > 0`)
        // is evicted from `earliest.edge`.
        let evict_job = s.fork_from(0, 20_000_000, 0);
        let mut evict_res = result(
            &[(feature(999), 30_000_000)],
            100_000_000,
        );
        evict_res.coverage.module_edges = vec![presence_module_edges(
            0,
            0x1001,
            100_000..(100_000 + MAX_EDGE_FRONTIER as u32 + 64),
            30_000_000,
        )];
        s.take(evict_job, evict_res);
        assert!(
            !s.earliest.edge.contains_key(&picked_edge),
            "picked edge should be evicted by fresher unpicked edges"
        );
        assert!(s.earliest.edge.len() <= MAX_EDGE_FRONTIER);
        // Simulate a burst continuation and late result still referencing the
        // evicted edge: neither may resurrect it into `earliest.edge`,
        // `feature_picks`, or `feature_wins`.
        stale_burst.as_mut().unwrap().epoch = s.novel_point_epoch;
        let mut late_job = s
            .next_job_in_burst(0, &mut stale_burst, FORK_BURST)
            .expect("burst continuation");
        late_job.target = Some(Target::Feature(picked_edge));
        s.take(
            late_job,
            result(&[(feature(1000), 35_000_000)], 100_000_000),
        );
        assert!(!s.earliest.edge.contains_key(&picked_edge));
        assert!(
            s.feature_picks
                .keys()
                .all(|f| !matches!(f.point, Point::Edge { .. }))
        );
        assert!(
            s.feature_wins
                .keys()
                .all(|f| !matches!(f.point, Point::Edge { .. }))
        );
    }

    #[test]
    fn mopt_and_corpus_admission_filter_edge_only_noise_when_high_signal_present() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 1_000;
        cfg.template.buggify_enabled = false;
        cfg.template.nemesis = Some(NemesisConfig {
            tick_ns: 50_000_000,
            partition_prob_ppm: 50_000,
            heal_prob_ppm: 50_000,
            pause_prob_ppm: 50_000,
            eligible_nodes: vec![0, 1],
            ..NemesisConfig::default()
        });
        let mut s = Search::new(&cfg, 0, 1, 2);

        // Root establishes high-signal probes + 20,000 baseline SanCov edges.
        let j0 = s.next_job().expect("root");
        let mut r0 = result(&[(feature(1), 10_000_000)], 100_000_000);
        r0.coverage.module_edges = vec![presence_module_edges(0, 0xAAAA, 0..20_000, 10_000_000)];
        let out0 = s.take(j0, r0);
        assert_eq!(out0.corpus_entry, Some(0));
        assert_eq!(s.high_signal_corpus_entries, 1);
        assert_eq!(s.edge_only_corpus_entries, 0);

        // Simulate 40 branches:
        // - `MutOp::Heal` hits 5 incidental new SanCov edges on every run
        //   (below min_novel_edges = 20_000 / 1000 = 20) and ZERO new probes.
        // - `MutOp::Isolate` discovers a brand-new probe on every run.
        let mut next_edge = 20_000u32;
        let mut next_probe = 100u16;
        for i in 0..40 {
            let mut heal_job = s.fork_from(0, 20_000_000, 0);
            heal_job.op = Some(MutOp::Heal);
            heal_job.target = Some(Target::Feature(feature(1)));
            let mut r_heal = result(&[(feature(1), 10_000_000)], 100_000_000);
            r_heal.coverage.module_edges = vec![presence_module_edges(
                0,
                0xAAAA,
                next_edge..(next_edge + 5),
                30_000_000,
            )];
            next_edge += 5;
            let heal_out = s.take(heal_job, r_heal);
            assert_eq!(
                heal_out.corpus_entry, None,
                "5 incidental new edges must not flood corpus when high-signal probes exist"
            );
            assert_eq!(heal_out.new_features, 5);

            // AFL bucket-only churn on already-seen edges must also not admit
            // or credit MOpt when high-signal probes exist.
            if i == 0 {
                let mut afl_job = s.fork_from(0, 20_000_000, 0);
                afl_job.op = Some(MutOp::Pause);
                afl_job.target = Some(Target::Feature(feature(1)));
                let mut r_afl = result(&[(feature(1), 10_000_000)], 100_000_000);
                let afl_churn: Vec<(u32, u8, u64, u64)> =
                    (0..200u32).map(|idx| (idx, 4, 30_000_000, 10_000_000)).collect();
                r_afl.coverage.module_edges = vec![afl_module_edges(0, 0xAAAA, &afl_churn)];
                let afl_out = s.take(afl_job, r_afl);
                assert_eq!(
                    afl_out.corpus_entry, None,
                    "AFL bucket-only edge churn must not admit to corpus under high-signal mode"
                );
            }

            if i < 6 {
                let mut iso_job = s.fork_from(0, 20_000_000, 0);
                iso_job.op = Some(MutOp::Isolate);
                iso_job.target = Some(Target::Feature(feature(1)));
                let p = feature(next_probe);
                next_probe += 1;
                let iso_out = s.take(
                    iso_job,
                    result(&[(feature(1), 10_000_000), (p, 40_000_000)], 100_000_000),
                );
                assert!(iso_out.corpus_entry.is_some());
            }
        }

        // MOpt must credit Isolate (high-signal wins) and give ZERO wins to
        // Heal (40 edge-only noise runs) and Pause (AFL bucket churn).
        assert!(
            s.op_wins.get(&MutOp::Isolate).copied().unwrap_or(0.0) > 4.0,
            "Isolate should accumulate real wins: {:?}",
            s.op_wins
        );
        assert_eq!(
            s.op_wins.get(&MutOp::Heal).copied().unwrap_or(0.0),
            0.0,
            "Heal edge-only noise must not inflate op_wins under high-signal mode"
        );
        assert_eq!(
            s.op_wins.get(&MutOp::Pause).copied().unwrap_or(0.0),
            0.0,
            "Pause AFL bucket churn must not inflate op_wins under high-signal mode"
        );
        // `feature_wins` on Probe(1) only reflects the 6 real probe wins, not
        // the 40 edge-only noise runs.
        assert!(
            (s.feature_wins.get(&feature(1)).copied().unwrap_or(0.0) - 6.0).abs() < 1e-6,
            "feature_wins on probe 1 should be 6.0, got {:?}",
            s.feature_wins.get(&feature(1))
        );

        // Large genuine new-edge bursts (>= min_novel_edges) ARE admitted up
        // to the edge-only corpus cap `(high_signal / 2).max(4) == 4`, and
        // capped thereafter so edge-only entries never dominate the corpus.
        let mut admitted_edge_only = 0usize;
        for _ in 0..8 {
            let mut big_job = s.fork_from(0, 20_000_000, 0);
            big_job.op = Some(MutOp::Heal);
            let mut r_big = result(&[(feature(1), 10_000_000)], 100_000_000);
            r_big.coverage.module_edges = vec![presence_module_edges(
                0,
                0xAAAA,
                next_edge..(next_edge + 120),
                35_000_000,
            )];
            next_edge += 120;
            if s.take(big_job, r_big).corpus_entry.is_some() {
                admitted_edge_only += 1;
            }
        }
        assert_eq!(
            admitted_edge_only, 4,
            "edge-only corpus entries must be capped relative to high-signal entries"
        );
        assert_eq!(s.edge_only_corpus_entries, 4);

        // Ending the campaign with a filtered edge-only branch (new edges below
        // threshold, refused corpus admission) must still emit a GrowthPoint
        // so `growth.last()` matches final `features`/`points` and `corpus.len()`.
        let corpus_before = s.corpus.len();
        let mut tail_job = s.fork_from(0, 20_000_000, 0);
        tail_job.op = Some(MutOp::Heal);
        let mut r_tail = result(&[(feature(1), 10_000_000)], 100_000_000);
        r_tail.coverage.module_edges = vec![presence_module_edges(
            0,
            0xAAAA,
            next_edge..(next_edge + 5),
            40_000_000,
        )];
        let tail_out = s.take(tail_job, r_tail);
        assert_eq!(tail_out.corpus_entry, None);
        assert_eq!(tail_out.new_features, 5);
        let finished = s.finish();
        let last_growth = finished.growth.last().expect("growth sample present");
        assert_eq!(last_growth.features, finished.features);
        assert_eq!(last_growth.points, finished.points);
        assert_eq!(last_growth.corpus, corpus_before);
        assert_eq!(last_growth.branches, finished.outcomes.len());

        // Pure-SanCov mode (`!has_high_signal`) retains full edge-driven MOpt
        // learning and single-edge corpus admission.
        let mut pure = Search::new(&cfg, 0, 1, 2);
        let pj0 = pure.next_job().expect("pure root");
        let mut pr0 = result(&[], 100_000_000);
        pr0.coverage.module_edges = vec![presence_module_edges(0, 0xBBBB, 0..500, 10_000_000)];
        assert_eq!(pure.take(pj0, pr0).corpus_entry, Some(0));

        let mut pj1 = pure.fork_from(0, 20_000_000, 0);
        pj1.op = Some(MutOp::Isolate);
        let mut pr1 = result(&[], 100_000_000);
        pr1.coverage.module_edges = vec![presence_module_edges(0, 0xBBBB, 500..501, 25_000_000)];
        assert_eq!(
            pure.take(pj1, pr1).corpus_entry,
            Some(1),
            "pure-SanCov search must still admit single new edge"
        );
        assert_eq!(
            pure.op_wins.get(&MutOp::Isolate).copied().unwrap_or(0.0),
            1.0,
            "pure-SanCov search must still credit MOpt op_wins on new edges"
        );
    }

    #[test]
    fn coordinator_memory_per_entry_stays_bounded_with_100k_plus_edges() {
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 200;
        let mut s = Search::new(&cfg, 0, 1, 2);

        // Run 0 discovers 120,000 edges + probe 1.
        let j0 = s.next_job().expect("root");
        let mut r0 = result(&[(feature(1), 10_000_000)], 100_000_000);
        r0.coverage.module_edges = vec![
            presence_module_edges(0, 0x2001, 0..60_000, 10_000_000),
            presence_module_edges(1, 0x2002, 0..60_000, 12_000_000),
        ];
        r0.outcome.features = r0.coverage.total_features();
        let out0 = s.take(j0, r0);
        assert_eq!(out0.corpus_entry, Some(0));
        assert_eq!(s.virgin.edge_points(), 120_000);
        assert_eq!(s.corpus[0].report.new_edge_count, 120_000);
        assert_eq!(
            s.corpus[0].report.new_edges.len(),
            MAX_CORPUS_REPORT_NEW_EDGES
        );
        assert_eq!(s.corpus[0].points.len(), 1);
        assert!(s.corpus[0].rare_edges.len() <= MAX_ENTRY_RARE_EDGES);
        assert!(s.earliest.edge.len() <= MAX_EDGE_FRONTIER);

        // Admitting 25 more corpus entries (fresh root runs) that each touch
        // all 120,000 baseline edges plus 50 disjoint new edges and 1 new probe
        // must keep every entry's maps bounded, evict common edges from
        // `earliest.edge` in favor of newly discovered rare edges, and drop
        // common baseline edges (>16 organic runs) from `rare_edges`.
        let mut next_idx = 60_000u32;
        for step in 1..=25u16 {
            let job = Job {
                lineage: vec![s.fresh_step(0)],
                parent: None,
                target: None,
                op: None,
                resume: false,
                is_seed: false,
            };
            let mut r = result(
                &[(feature(1), 10_000_000), (feature(100 + step), 40_000_000)],
                100_000_000,
            );
            let mut mod0 = presence_module_edges(0, 0x2001, 0..60_000, 15_000_000);
            let extra = presence_module_edges(0, 0x2001, next_idx..(next_idx + 50), 30_000_000);
            mod0.max_index = extra.max_index;
            mod0.presence.extend(extra.presence);
            r.coverage.module_edges = vec![
                mod0,
                presence_module_edges(1, 0x2002, 0..60_000, 15_000_000),
            ];
            next_idx += 50;
            r.outcome.features = r.coverage.total_features();
            let out = s.take(job, r);
            let eid = out.corpus_entry.expect("new probe admits entry");
            let entry = &s.corpus[eid];
            assert!(
                entry.points.len() <= 2,
                "Entry::points must only store non-edge points, got {}",
                entry.points.len()
            );
            assert!(
                entry.rare_edges.len() <= MAX_ENTRY_RARE_EDGES,
                "Entry::rare_edges exceeded cap: {}",
                entry.rare_edges.len()
            );
            assert!(
                entry.report.new_edges.len() <= MAX_CORPUS_REPORT_NEW_EDGES,
                "CorpusEntry::new_edges exceeded cap: {}",
                entry.report.new_edges.len()
            );
            assert_eq!(entry.report.new_edge_count, 50);
            assert!(
                s.earliest.edge.len() <= MAX_EDGE_FRONTIER,
                "earliest.edge exceeded cap: {}",
                s.earliest.edge.len()
            );
        }

        // Verify rare new edges (organic_runs == 1) evicted common baseline
        // edges (organic_runs >= 25) in `earliest.edge`.
        let newest_idx = next_idx - 1;
        let newest_edge = Feature {
            node: 0,
            point: Point::Edge {
                module: 0x2001,
                index: newest_idx,
            },
            bucket: 1,
        };
        assert!(
            s.earliest.edge.contains_key(&newest_edge),
            "newly discovered rare edge should evict common baseline edges in earliest.edge"
        );
        // After > 16 organic runs, common baseline edges drop out of
        // `rare_edges` on new entries altogether, leaving only the 50 rare edges.
        let last_id = s.corpus.len() - 1;
        assert_eq!(
            s.corpus[last_id].rare_edges.len(),
            50,
            "once baseline edges are common (>16 runs), new entries should only retain rare edges"
        );

        // Forking `last_id` after 30ms inherits its 50 rare edges without
        // inflating their organic run count.
        let child = s.fork_from(last_id, 50_000_000, 0);
        let mut r_child = result(&[(feature(1), 10_000_000)], 100_000_000);
        r_child.coverage.module_edges = vec![presence_module_edges(
            0,
            0x2001,
            (next_idx - 50)..next_idx,
            30_000_000,
        )];
        s.take(child, r_child);
        let st = &s.edge_stats[&(0, 0x2001)];
        assert_eq!(st.organic(newest_idx), 1);
        assert_eq!(st.inherited(newest_idx), 1);
    }

    #[test]
    fn compact_module_edges_varint_roundtrip_parity_and_corrupt_input_safety() {
        // 1. Presence + AFL encoding matches `Point::Edge` in `coverage.features`
        //    bit-for-bit on Virgin counts, SearchResult, and ExploreCoverageDigest.
        let run_pair = |use_compact: bool| -> SearchResult {
            let mut cfg = config(ExploreMode::Guided);
            cfg.max_branches = 16;
            let mut s = Search::new(&cfg, 10_000_000, 1, 2);

            let j0 = s.next_job().expect("j0");
            let mut r0 = result(&[(feature(1), 20_000_000)], 100_000_000);
            let afl_rows = vec![
                (0u32, 1u8, 12_000_000u64, 12_000_000u64),
                (5, 4, 40_000_000, 15_000_000),
                (130, 16, 60_000_000, 20_000_000),
                (10_000, 128, 80_000_000, 25_000_000),
            ];
            if use_compact {
                r0.coverage.module_edges = vec![
                    presence_module_edges(0, 0x3333, 0..300, 15_000_000),
                    afl_module_edges(1, 0x4444, &afl_rows),
                ];
            } else {
                for idx in 0..300u32 {
                    r0.coverage.features.push((
                        Feature {
                            node: 0,
                            point: Point::Edge {
                                module: 0x3333,
                                index: idx,
                            },
                            bucket: 1,
                        },
                        15_000_000,
                    ));
                }
                for &(idx, b, ft, pt) in &afl_rows {
                    let pt_key = Point::Edge {
                        module: 0x4444,
                        index: idx,
                    };
                    r0.coverage.features.push((
                        Feature {
                            node: 1,
                            point: pt_key,
                            bucket: b,
                        },
                        ft,
                    ));
                    if pt < ft {
                        r0.coverage.point_first_ns.push(((1, pt_key), pt));
                    }
                }
            }
            r0.outcome.features = r0.coverage.total_features();
            s.take(j0, r0);

            // Second run forks and discovers a new probe + new edges.
            let j1 = s.next_job().expect("j1");
            let mut r1 = result(
                &[(feature(1), 20_000_000), (feature(2), 55_000_000)],
                100_000_000,
            );
            if use_compact {
                r1.coverage.module_edges = vec![
                    presence_module_edges(0, 0x3333, 0..320, 15_000_000),
                    afl_module_edges(1, 0x4444, &[(5, 8, 50_000_000, 15_000_000)]),
                ];
            } else {
                for idx in 0..320u32 {
                    r1.coverage.features.push((
                        Feature {
                            node: 0,
                            point: Point::Edge {
                                module: 0x3333,
                                index: idx,
                            },
                            bucket: 1,
                        },
                        15_000_000,
                    ));
                }
                let pt_key = Point::Edge {
                    module: 0x4444,
                    index: 5,
                };
                r1.coverage.features.push((
                    Feature {
                        node: 1,
                        point: pt_key,
                        bucket: 8,
                    },
                    50_000_000,
                ));
                r1.coverage.point_first_ns.push(((1, pt_key), 15_000_000));
            }
            r1.outcome.features = r1.coverage.total_features();
            s.take(j1, r1);
            s.finish()
        };

        let compact = run_pair(true);
        let legacy = run_pair(false);
        assert_eq!(compact.features, legacy.features);
        assert_eq!(compact.points, legacy.points);
        assert_eq!(compact.coverage_digest, legacy.coverage_digest);
        assert_eq!(compact.persisted_entries, legacy.persisted_entries);
        assert_eq!(compact.corpus.len(), legacy.corpus.len());
        for (c, l) in compact.corpus.iter().zip(legacy.corpus.iter()) {
            assert_eq!(c.lineage, l.lineage);
            assert_eq!(c.new_features, l.new_features);
            assert_eq!(c.new_edge_count, l.new_edge_count);
            assert_eq!(c.new_edges, l.new_edges);
        }

        // 2. PersistedCorpus save/load round-trip with compact edges stays
        //    bit-for-bit identical and deterministically reproducible.
        let tmp = std::env::temp_dir().join(format!(
            "falsim-persisted-compact-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let corpus_path = tmp.join("corpus.json");
        let persisted = PersistedCorpus {
            format_version: PERSISTED_CORPUS_VERSION,
            spec_name: "compact-test".into(),
            base_cluster_id: "cid-1".into(),
            root_ns: 10_000_000,
            node_count: 2,
            buggify_sites: compact.persisted_buggify_sites.clone(),
            entries: compact.persisted_entries.clone(),
        };
        persisted.write_atomic(&corpus_path).unwrap();
        let reloaded = PersistedCorpus::load(&corpus_path).unwrap();
        assert_eq!(reloaded, persisted);
        let _ = std::fs::remove_dir_all(&tmp);

        // 3. Adversarial varint / bounds / truncation / trailing-garbage /
        //    zero-delta / invalid-bucket / OOB-timestamp streams must ALL be
        //    rejected fail-closed before any allocation or Virgin mutation.
        let mut pos = 0;
        assert_eq!(read_varint_u32(&[0x80], &mut pos), None);
        pos = 0;
        assert_eq!(read_varint_u32(&[0xff, 0xff, 0xff, 0xff, 0x10], &mut pos), None);
        pos = 0;
        assert_eq!(
            read_varint_u32(&[0xff, 0xff, 0xff, 0xff, 0x0f], &mut pos),
            Some(u32::MAX)
        );

        let invalid_cases: Vec<(&str, RunModuleEdges)> = vec![
            (
                "max_index exceeds SanCov arena",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: falsim_vmm::coverage::COUNTERS_LEN as u32,
                    presence: vec![RunPresenceBatch {
                        at_ns: 10,
                        count: 1,
                        delta_indices: vec![0x01],
                    }],
                    afl: None,
                },
            ),
            (
                "decoded presence index exceeds declared max_index",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 5,
                    presence: vec![RunPresenceBatch {
                        at_ns: 10,
                        count: 1,
                        delta_indices: vec![0x09],
                    }],
                    afl: None,
                },
            ),
            (
                "truncated presence stream",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 100,
                    presence: vec![RunPresenceBatch {
                        at_ns: 10,
                        count: 2,
                        delta_indices: vec![7, 0x80],
                    }],
                    afl: None,
                },
            ),
            (
                "trailing bytes in presence batch",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 10,
                    presence: vec![RunPresenceBatch {
                        at_ns: 10,
                        count: 1,
                        delta_indices: vec![7, 1],
                    }],
                    afl: None,
                },
            ),
            (
                "zero delta in presence batch",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 10,
                    presence: vec![RunPresenceBatch {
                        at_ns: 10,
                        count: 2,
                        delta_indices: vec![7, 0],
                    }],
                    afl: None,
                },
            ),
            (
                "delta overflow in presence batch",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 10,
                    presence: vec![RunPresenceBatch {
                        at_ns: 10,
                        count: 2,
                        delta_indices: vec![0xff, 0xff, 0xff, 0xff, 0x0f, 0x01],
                    }],
                    afl: None,
                },
            ),
            (
                "zero AFL bucket mask",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 10,
                    presence: Vec::new(),
                    afl: Some(RunAflEdges {
                        timestamps: vec![10],
                        count: 1,
                        records: vec![0x01, 0x00, 0, 0],
                    }),
                },
            ),
            (
                "multi-bit AFL bucket mask",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 10,
                    presence: Vec::new(),
                    afl: Some(RunAflEdges {
                        timestamps: vec![10],
                        count: 1,
                        records: vec![0x01, 0x03, 0, 0],
                    }),
                },
            ),
            (
                "out-of-bounds AFL timestamp index",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 10,
                    presence: Vec::new(),
                    afl: Some(RunAflEdges {
                        timestamps: vec![10],
                        count: 1,
                        records: vec![0x01, 0x01, 99, 0],
                    }),
                },
            ),
            (
                "inflated in-range max_index for single AFL edge",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: (falsim_vmm::coverage::COUNTERS_LEN - 1) as u32,
                    presence: Vec::new(),
                    afl: Some(RunAflEdges {
                        timestamps: vec![10],
                        count: 1,
                        records: vec![0x00, 0x01, 0, 0],
                    }),
                },
            ),
            (
                "duplicate presence edge index across batches",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 20,
                    presence: vec![
                        RunPresenceBatch {
                            at_ns: 10,
                            count: 2,
                            delta_indices: vec![7, 13],
                        },
                        RunPresenceBatch {
                            at_ns: 20,
                            count: 1,
                            delta_indices: vec![7],
                        },
                    ],
                    afl: None,
                },
            ),
            (
                "mixed presence and AFL in same module",
                RunModuleEdges {
                    node: 0,
                    module: 1,
                    max_index: 10,
                    presence: vec![RunPresenceBatch {
                        at_ns: 10,
                        count: 1,
                        delta_indices: vec![1],
                    }],
                    afl: Some(RunAflEdges {
                        timestamps: vec![10],
                        count: 1,
                        records: vec![0x01, 0x01, 0, 0],
                    }),
                },
            ),
        ];

        let cfg = config(ExploreMode::Guided);
        let mut guard_search = Search::new(&cfg, 0, 1, 1);
        for (label, bad_mod) in invalid_cases {
            assert!(
                bad_mod.validate().is_err(),
                "expected validate() to reject: {label}"
            );
            let mut cov = RunCoverage {
                module_edges: vec![bad_mod],
                ..RunCoverage::default()
            };
            assert!(
                cov.validate().is_err(),
                "expected RunCoverage::validate() to reject: {label}"
            );
            let job = Job {
                lineage: vec![guard_search.fresh_step(0)],
                parent: None,
                target: None,
                op: None,
                resume: false,
                is_seed: false,
            };
            let mut rr = result(&[], 100);
            rr.coverage = std::mem::take(&mut cov);
            let out = guard_search.take(job, rr);
            assert_eq!(
                out.new_features, 0,
                "malformed edge stream ({label}) must not commit partial hits"
            );
            assert_eq!(
                guard_search.virgin.features(),
                0,
                "malformed edge stream ({label}) must leave Virgin untouched"
            );
            assert!(
                guard_search.edge_stats.is_empty(),
                "malformed edge stream ({label}) must not allocate edge_stats"
            );
        }

        // Duplicate `(node, module)` records in `RunCoverage::module_edges`
        // must be rejected before ingestion, while distinct out-of-order
        // presence batches within one module remain valid.
        let dup_mod_cov = RunCoverage {
            module_edges: vec![
                presence_module_edges(0, 0x5555, 0..3, 10),
                presence_module_edges(0, 0x5555, 3..5, 20),
            ],
            ..RunCoverage::default()
        };
        assert!(dup_mod_cov.validate().is_err());
        let distinct_batches = RunModuleEdges {
            node: 0,
            module: 0x6666,
            max_index: 20,
            presence: vec![
                RunPresenceBatch {
                    at_ns: 10,
                    count: 2,
                    delta_indices: vec![10, 10], // indices 10, 20
                },
                RunPresenceBatch {
                    at_ns: 20,
                    count: 2,
                    delta_indices: vec![5, 10], // indices 5, 15
                },
            ],
            afl: None,
        };
        assert!(distinct_batches.validate().is_ok());

        // Inline Point::Edge with out-of-bounds index or non-one-hot bucket is
        // also rejected by RunCoverage::validate() and skipped by Search::take().
        let bad_inline = RunCoverage {
            features: vec![
                (
                    Feature {
                        node: 0,
                        point: Point::Edge {
                            module: 1,
                            index: falsim_vmm::coverage::COUNTERS_LEN as u32,
                        },
                        bucket: 1,
                    },
                    10,
                ),
                (
                    Feature {
                        node: 0,
                        point: Point::Edge {
                            module: 1,
                            index: 5,
                        },
                        bucket: 0,
                    },
                    10,
                ),
            ],
            ..RunCoverage::default()
        };
        assert!(bad_inline.validate().is_err());
    }

    #[test]
    fn order_frontier_policy_and_set_probe_points_normalization() {
        // 1. Clog-only nemesis uses ClogNode + SetProbePoints (never Pause).
        let mut cfg = config(ExploreMode::Guided);
        cfg.template.nemesis = Some(NemesisConfig {
            clog_prob_ppm: 100_000,
            pause_prob_ppm: 0,
            eligible_nodes: vec![0, 1],
            ..NemesisConfig::default()
        });
        let mut s = Search::new(&cfg, 0, 1, 2);
        let job0 = s.next_job().expect("root job");
        let mut r0 = result(&[(feature(1), 10_000_000)], 50_000_000);
        let mut trace = order::Trace::default();
        trace.record(
            0,
            0,
            12_000_000,
            &[falsim_vmm::cluster::ObservedSliceProbe {
                event: falsim_vmm::coverage::Event {
                    hash: 101,
                    bucket: 1,
                    time_ns: 12_000_000,
                },
                start_ns: 10_000_000,
                delayed: false,
            }],
        );
        trace.record(
            1,
            0,
            17_000_000,
            &[falsim_vmm::cluster::ObservedSliceProbe {
                event: falsim_vmm::coverage::Event {
                    hash: 202,
                    bucket: 1,
                    time_ns: 17_000_000,
                },
                start_ns: 15_000_000,
                delayed: false,
            }],
        );
        r0.coverage.probe_pairs = trace.pairs(&[]);
        s.take(job0, r0);

        let order_job = s.next_job().expect("order reversal job");
        let last = order_job.lineage.last().expect("step");
        assert!(
            last.faults
                .iter()
                .any(|f| matches!(f, BranchFault::SetProbePoints { hashes } if hashes == &[101, 202])),
            "expected SetProbePoints for both hashes: {:?}",
            last.faults
        );
        assert!(
            last.faults
                .iter()
                .any(|f| matches!(f, BranchFault::ClogNode { node: 0, .. })),
            "expected ClogNode on earlier node 0 when only clogs are allowed: {:?}",
            last.faults
        );
        assert!(
            !last
                .faults
                .iter()
                .any(|f| matches!(f, BranchFault::Pause { .. })),
            "must not emit Pause when pause_prob_ppm == 0"
        );

        // 2. Same-node pairs never emit Pause even when pause_prob_ppm > 0.
        let mut cfg_same = config(ExploreMode::Guided);
        cfg_same.template.nemesis = Some(NemesisConfig {
            pause_prob_ppm: 100_000,
            eligible_nodes: vec![0],
            ..NemesisConfig::default()
        });
        let mut s_same = Search::new(&cfg_same, 0, 1, 1);
        let j0 = s_same.next_job().expect("root");
        let mut r_same = result(&[(feature(1), 10_000_000)], 50_000_000);
        let mut t_same = order::Trace::default();
        t_same.record(
            0,
            0,
            12_000_000,
            &[
                falsim_vmm::cluster::ObservedSliceProbe {
                    event: falsim_vmm::coverage::Event {
                        hash: 301,
                        bucket: 1,
                        time_ns: 12_000_000,
                    },
                    start_ns: 10_000_000,
                    delayed: false,
                },
                falsim_vmm::cluster::ObservedSliceProbe {
                    event: falsim_vmm::coverage::Event {
                        hash: 302,
                        bucket: 1,
                        time_ns: 12_000_000,
                    },
                    start_ns: 10_000_000,
                    delayed: false,
                },
            ],
        );
        r_same.coverage.probe_pairs = t_same.pairs(&[]);
        s_same.take(j0, r_same);

        let j1 = s_same.next_job().expect("same-node order job");
        let step1 = j1.lineage.last().expect("step");
        assert!(
            step1
                .faults
                .iter()
                .any(|f| matches!(f, BranchFault::SetProbePoints { hashes } if hashes == &[301, 302])),
            "expected SetProbePoints for same-node pair: {:?}",
            step1.faults
        );
        assert!(
            !step1
                .faults
                .iter()
                .any(|f| matches!(f, BranchFault::Pause { .. })),
            "same-node pair must never pause whole node: {:?}",
            step1.faults
        );

        // 3. BranchFault::SetProbePoints normalizes even with nemesis disabled.
        let norm = rebase_and_validate_branch_fault(
            &BranchFault::SetProbePoints {
                hashes: vec![0, 50, 10, 50],
            },
            false,
            10_000_000,
            10_000_000,
            u64::MAX,
            2,
            &[false, false],
            None,
            false,
        );
        assert_eq!(
            norm,
            Some(BranchFault::SetProbePoints {
                hashes: vec![10, 50]
            })
        );
    }

    #[test]
    fn guided_search_discovery_branch_error_runs_sibling_alternative() {
        // Reproduces the `worker_error_preserves_sibling` scenario: branch 0
        // discovers a 2-choice alternative menu and returns a branch error
        // without incrementing `completed_runs`; the owning worker must still
        // proceed immediately to run the sibling alternative without blocking.
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 2;
        let search_state = Search::new(&cfg, 0, 2, 1);
        let mut workers = vec![0usize, 1usize];
        let mut captured = HashMap::new();
        let calls = AtomicUsize::new(0);
        let res = run_search_with_workers(
            &mut workers,
            search_state,
            &cfg,
            None,
            &mut captured,
            |_| {},
            |_wid, _steps, plan, _| {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let mut r = result(&[(feature(1), 10)], 100);
                if n == 0 {
                    r.outcome.error = Some("broken menu after choice".into());
                    r.alternatives.choices.push(Choice {
                        node: 0,
                        at_ns: 20,
                        index: 0,
                        value: serde_json::json!(true).into(),
                        menu_hash: "a".repeat(64),
                        checkpoint: "b".repeat(64),
                    });
                    r.alternatives.menus.push((
                        0,
                        vec![
                            serde_json::json!(true).into(),
                            serde_json::json!(false).into(),
                        ],
                    ));
                } else {
                    assert!(matches!(plan.mode, ChoiceMode::Resume));
                    r.alternatives.choices.push(Choice {
                        node: 0,
                        at_ns: 20,
                        index: 1,
                        value: serde_json::json!(false).into(),
                        menu_hash: "a".repeat(64),
                        checkpoint: "b".repeat(64),
                    });
                }
                Ok(Ok(r))
            },
        )
        .expect("branch error should not abort search");
        assert_eq!(res.outcomes.len(), 2);
        assert_eq!(res.alternatives.len(), 1);
        assert_eq!(res.alternatives[0].missing, vec![0]);
        assert_eq!(res.alternatives[0].choices[1].passed, 1);
    }

    #[test]
    fn guided_search_owner_transport_error_wakes_waiting_sibling_workers() {
        // Multi-worker regression: worker 0 discovers a 3-choice alternative
        // menu, then fails with a transport error while still owning pending
        // alternatives. Waiting sibling workers must wake and exit cleanly
        // rather than deadlocking on `search_cvar`.
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 6;
        cfg.stop_on_failure = true;
        let search_state = Search::new(&cfg, 0, 3, 1);
        let mut workers = vec![0usize, 1usize, 2usize];
        let mut captured = HashMap::new();
        let owner_calls = AtomicUsize::new(0);
        let err = run_search_with_workers(
            &mut workers,
            search_state,
            &cfg,
            None,
            &mut captured,
            |_| {},
            |_wid, _steps, _plan, _| {
                let n = owner_calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // Let sibling workers enter the cvar wait before returning.
                    std::thread::sleep(Duration::from_millis(20));
                    let mut r = result(&[(feature(1), 10)], 100);
                    r.alternatives.choices.push(Choice {
                        node: 0,
                        at_ns: 20,
                        index: 0,
                        value: serde_json::json!("a").into(),
                        menu_hash: "a".repeat(64),
                        checkpoint: "c".repeat(64),
                    });
                    r.alternatives.menus.push((
                        0,
                        vec![
                            serde_json::json!("a").into(),
                            serde_json::json!("b").into(),
                            serde_json::json!("c").into(),
                        ],
                    ));
                    Ok(Ok(r))
                } else {
                    Err(anyhow!("simulated worker pipe EOF while owning alternatives"))
                }
            },
        )
        .expect_err("transport error must surface");
        assert!(err.to_string().contains("simulated worker pipe EOF"), "{err:#}");
    }

    #[test]
    fn guided_search_owner_budget_cutoff_abandons_pending_and_wakes_siblings() {
        // Multi-worker regression: worker 0 discovers pending alternatives and
        // then exits its loop on a budget cutoff while still owning pending
        // alternatives. Waiting sibling workers must wake and exit cleanly.
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 6;
        cfg.stop_on_failure = true;
        let search_state = Search::new(&cfg, 0, 2, 1);
        let mut workers = vec![0usize, 1usize];
        let mut captured = HashMap::new();
        let calls = AtomicUsize::new(0);
        let res = run_search_with_workers(
            &mut workers,
            search_state,
            &cfg,
            None,
            &mut captured,
            |_| {},
            |_wid, _steps, _plan, _| {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    std::thread::sleep(Duration::from_millis(15));
                    let mut r = result(&[(feature(1), 10)], 100);
                    r.outcome.budget_cutoff = true;
                    r.outcome.stop = ClusterStop::TimedOut;
                    r.outcome.passed = false;
                    r.outcome.failure_reasons = vec!["timed out".into()];
                    r.alternatives.choices.push(Choice {
                        node: 0,
                        at_ns: 20,
                        index: 0,
                        value: serde_json::json!("a").into(),
                        menu_hash: "a".repeat(64),
                        checkpoint: "d".repeat(64),
                    });
                    r.alternatives.menus.push((
                        0,
                        vec![
                            serde_json::json!("a").into(),
                            serde_json::json!("b").into(),
                        ],
                    ));
                    Ok(Ok(r))
                } else {
                    Ok(Ok(result(&[(feature(2), 10)], 100)))
                }
            },
        )
        .expect("budget cutoff must complete cleanly without deadlock");
        assert_eq!(res.alternatives.len(), 1);
    }

    #[test]
    fn guided_search_stop_on_failure_alternatives_do_not_race_siblings() {
        // Multi-worker regression: with 3 workers and `stop_on_failure = true`,
        // siblings wait while worker 0 drains its alternative menu; when choice
        // 1 fails, siblings exit without launching speculative branches.
        let mut cfg = config(ExploreMode::Guided);
        cfg.max_branches = 6;
        cfg.stop_on_failure = true;
        let search_state = Search::new(&cfg, 0, 3, 1);
        let mut workers = vec![0usize, 1usize, 2usize];
        let mut captured = HashMap::new();
        let calls = AtomicUsize::new(0);
        let res = run_search_with_workers(
            &mut workers,
            search_state,
            &cfg,
            None,
            &mut captured,
            |_| {},
            |_wid, _steps, plan, _| {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let mut r = result(&[(feature(1), 10)], 100);
                if n == 0 {
                    std::thread::sleep(Duration::from_millis(15));
                    r.alternatives.choices.push(Choice {
                        node: 0,
                        at_ns: 20,
                        index: 0,
                        value: serde_json::json!("pass").into(),
                        menu_hash: "a".repeat(64),
                        checkpoint: "e".repeat(64),
                    });
                    r.alternatives.menus.push((
                        0,
                        vec![
                            serde_json::json!("pass").into(),
                            serde_json::json!("fail").into(),
                        ],
                    ));
                } else {
                    assert!(matches!(plan.mode, ChoiceMode::Resume));
                    r.outcome.passed = false;
                    r.outcome.failure_reasons = vec!["stale read".into()];
                    r.alternatives.choices.push(Choice {
                        node: 0,
                        at_ns: 20,
                        index: 1,
                        value: serde_json::json!("fail").into(),
                        menu_hash: "a".repeat(64),
                        checkpoint: "e".repeat(64),
                    });
                }
                Ok(Ok(r))
            },
        )
        .expect("search should complete cleanly");
        assert_eq!(res.outcomes.len(), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
