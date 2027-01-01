//! Multi-node deterministic cluster engine: spec parsing, recording,
//! replaying, cluster keyframes, node seeking, forking, and schedule/fault
//! exploration (`falsim check`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::net::Ipv4Addr;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use falsim_init::{Job, JobFile, NetConfig, Output, Root, Sandbox};
use falsim_store::Store;
use falsim_trace::cluster::{
    CLUSTER_MANIFEST_VERSION, ClusterManifest, ClusterNodeManifest, ClusterParent, ClusterSpecFile,
    ClusterVerdict,
};
use falsim_trace::ending::ExitStatus;
use falsim_trace::manifest::{MANIFEST_VERSION, Manifest, RunId, RunOutcome, Source, Spec};
use falsim_trace::schedule::StallMax;
use falsim_trace::stop::Stop as TraceStop;
use falsim_trace::verdict::{FailedAssertion, Reason, Verdict};
use falsim_trace::{Event, EventKind, Trace};
use falsim_vmm::coverage::{Coverage, LegacyCoverageV11};
use falsim_vmm::cluster::{
    Cluster, ClusterConfig, ClusterKeyframe, ClusterNodeConfig, ClusterObserver, ClusterStop,
    DEFAULT_SLICE_NS, NodeRole, StopWhen,
};
use falsim_vmm::net::{
    DEFAULT_LATENCY_NS, FaultKind, LinkOverride, NemesisConfig, NetEvent, NetSwitchConfig,
    ScheduledFault, mac_for_node,
};
use falsim_vmm::{
    ClockSource, CpuModel, DirtyLog, FramebufferConfig, Machine, NetDeviceConfig, Preemption,
};

use crate::home::{Guest, Home};
use crate::run::{
    BASE_CMDLINE, CompareMachine, DEFAULT_CORES, DEFAULT_QUANTUM, Keyframes, Run, SpecExt,
    default_epoch,
};

/// Default per-node RAM in MiB for cluster runs.
pub const DEFAULT_CLUSTER_MEM_MIB: u64 = 256;

/// Default maximum virtual time (60s) if the spec does not specify one.
pub const DEFAULT_MAX_VIRTUAL_MS: u64 = 60_000;

/// Virtual-time interval between recorded cluster keyframes (500 ms virtual time).
pub(crate) const CLUSTER_KEYFRAME_INTERVAL_NS: u64 = 500_000_000;

/// Magic header for `.ckf` cluster keyframe files.
const CKF_MAGIC: &[u8; 8] = b"flckeyf\0";
const CKF_VERSION_V3: u32 = 3;
const CKF_VERSION_V4: u32 = 4;
const CKF_VERSION_V7: u32 = 7;
const CKF_VERSION_V8: u32 = 8;
const CKF_VERSION_V9: u32 = 9;
const CKF_VERSION_V10: u32 = 10;
const CKF_VERSION_V11: u32 = 11;
const CKF_VERSION_V12: u32 = 12;
const CKF_VERSION_V13: u32 = 13;
const CKF_VERSION_V14: u32 = 14;
const CKF_VERSION_V15: u32 = 15;
/// The layout after the header. 3: pre-CoW-disk keyframe bincode. 4: CoW-disk
/// keyframe bincode, before coverage. 7: CoW-disk keyframe bincode followed by
/// each node's coverage carried from earlier boots in the v3 coverage layout
/// (edges, exact probe counts, bucket-crossing events). 8: v7 followed by
/// optional JSON-encoded effective [`falsim_vmm::net::NetSwitchConfig`] so
/// active branch network settings survive snapshot/keyframe round-trips. 9: v8
/// followed by [`ClusterVirtioExtensionV9`] carrying 6-device VirtIO-MMIO
/// snapshots and pending vsock barrier waiters. 10: v8 followed by
/// [`ClusterVirtioExtension`] adding `virtio-blk`, `virtio-console`, and
/// `virtio-rng` snapshots. 11: v10 followed by [`ClusterBranchExtension`]
/// preserving active per-node schedules, per-node reboot base seeds, and
/// pending delayed branch faults across keyframe and snapshot restores.
/// 12: v11 with [`Coverage`] carries including presence-only guest syscall
/// coverage (`syscalls`); v7..v11 decode pre-syscall [`LegacyCoverageV11`]
/// carries explicitly. 13: v12 followed by [`ClusterNestedStateExtension`]
/// carrying optional per-node x86_64 `kvm_nested_state` blobs. 14: v13
/// followed by [`ClusterRootBlkExtension`] carrying optional per-node
/// read-only root `virtio-blk` snapshots. 15: v14 followed by
/// [`ClusterIncarnationExtension`] carrying per-node permanent replacement
/// incarnation counters. 16: v15 followed by [`ClusterDiskFaultExtension`]
/// carrying disk mount/arming state, transient disk errors, and `virtio-blk`
/// stall state. Unshipped dev versions 5 and 6 are rejected fail-closed.
const CKF_VERSION: u32 = 16;

/// Error returned when a persisted cluster manifest, keyframe, or saved
/// snapshot carries a format version newer than this build supports.
///
/// Both `falsim gc` and `falsim prune --invalid` check for this error
/// so an older binary advises upgrading `falsim` instead of deleting artifacts
/// created by a newer build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewerFormatVersionError {
    pub kind: &'static str,
    pub found: u32,
    pub max_supported: u32,
}

impl std::fmt::Display for NewerFormatVersionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} version {} is newer than this build supports (max {}); upgrade falsim",
            self.kind, self.found, self.max_supported
        )
    }
}

impl std::error::Error for NewerFormatVersionError {}

/// Returns `true` when `err` (or any cause in its chain) indicates a format
/// version newer than this build supports.
pub(crate) fn is_newer_format_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<NewerFormatVersionError>().is_some())
}

pub(crate) fn check_cluster_manifest_version(version: u32) -> Result<()> {
    if version > CLUSTER_MANIFEST_VERSION {
        return Err(NewerFormatVersionError {
            kind: "cluster manifest",
            found: version,
            max_supported: CLUSTER_MANIFEST_VERSION,
        }
        .into());
    }
    if version != CLUSTER_MANIFEST_VERSION {
        bail!("cluster manifest format {version}; this build reads format {CLUSTER_MANIFEST_VERSION}");
    }
    Ok(())
}

/// Peeks the `version` field of a JSON cluster manifest before full typed
/// deserialization so a newer-format manifest with incompatible schema changes
/// surfaces [`NewerFormatVersionError`] rather than a serde parse error.
fn peek_cluster_manifest_version(bytes: &[u8]) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct VersionOnly {
        #[serde(default)]
        version: Option<u32>,
    }
    if let Ok(peek) = serde_json::from_slice::<VersionOnly>(bytes)
        && let Some(version) = peek.version
    {
        check_cluster_manifest_version(version)?;
    }
    Ok(())
}

/// Single authoritative decoder for persisted `cluster.json` manifests (and
/// embedded saved-snapshot manifests).
pub(crate) fn parse_cluster_manifest(bytes: &[u8]) -> Result<ClusterManifest> {
    peek_cluster_manifest_version(bytes)?;
    let manifest: ClusterManifest = serde_json::from_slice(bytes)?;
    check_cluster_manifest_version(manifest.version)?;
    Ok(manifest)
}

/// Historical `.ckf` v9 / saved snapshot v9 extension carrying the 6-device
/// [`falsim_vmm::virtio_mmio::VirtioDevicesSnapshotV1`] layout.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct ClusterVirtioExtensionV9 {
    pub(crate) node_virtio: Vec<Option<falsim_vmm::virtio_mmio::VirtioDevicesSnapshotV1>>,
    pub(crate) vsock_barriers: BTreeMap<(usize, u64), String>,
    pub(crate) pending_vsock_responses: Vec<Vec<(u64, Vec<u8>)>>,
}

impl From<ClusterVirtioExtensionV9> for ClusterVirtioExtension {
    fn from(v9: ClusterVirtioExtensionV9) -> Self {
        Self {
            node_virtio: v9.node_virtio.into_iter().map(|v| v.map(Into::into)).collect(),
            vsock_barriers: v9.vsock_barriers,
            pending_vsock_responses: v9.pending_vsock_responses,
        }
    }
}

/// Out-of-band VirtIO-MMIO device state and vsock barrier waiters appended in
/// `.ckf` v10 and saved cluster snapshot v10 so v3..v9 files keep their exact
/// bincode layout.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct ClusterVirtioExtension {
    pub(crate) node_virtio: Vec<Option<falsim_vmm::virtio_mmio::VirtioDevicesSnapshot>>,
    pub(crate) vsock_barriers: BTreeMap<(usize, u64), String>,
    pub(crate) pending_vsock_responses: Vec<Vec<(u64, Vec<u8>)>>,
}

pub(crate) fn extract_virtio_ext(ckf: &ClusterKeyframe) -> ClusterVirtioExtension {
    ClusterVirtioExtension {
        node_virtio: ckf
            .nodes
            .iter()
            .map(|n| n.keyframe.as_ref().map(|kf| kf.virtio_state().clone()))
            .collect(),
        vsock_barriers: ckf.switch.control.vsock_barriers().clone(),
        pending_vsock_responses: ckf
            .nodes
            .iter()
            .map(|n| n.pending_vsock_responses.clone())
            .collect(),
    }
}

pub(crate) fn restore_virtio_ext(
    ckf: &mut ClusterKeyframe,
    ext: ClusterVirtioExtension,
) -> Result<()> {
    if ext.node_virtio.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe VirtIO extension has {} nodes, expected {}",
            ext.node_virtio.len(),
            ckf.nodes.len()
        );
    }
    if ext.pending_vsock_responses.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe pending_vsock_responses has {} nodes, expected {}",
            ext.pending_vsock_responses.len(),
            ckf.nodes.len()
        );
    }
    for (i, ((node, virtio), pending)) in ckf
        .nodes
        .iter_mut()
        .zip(ext.node_virtio)
        .zip(ext.pending_vsock_responses)
        .enumerate()
    {
        if pending.len() > 512 {
            bail!(
                "cluster keyframe node {i} pending_vsock_responses count ({}) exceeds limit",
                pending.len()
            );
        }
        match (node.keyframe.as_mut(), virtio) {
            (Some(kf), Some(v)) => {
                v.validate()
                    .with_context(|| format!("cluster keyframe node {i} invalid VirtIO state"))?;
                kf.set_virtio_state(v);
            }
            (None, None) => {}
            _ => bail!("cluster keyframe node {i} VirtIO extension presence mismatch"),
        }
        node.pending_vsock_responses = pending;
    }
    for &(node_idx, _) in ext.vsock_barriers.keys() {
        if node_idx >= ckf.nodes.len() {
            bail!(
                "cluster keyframe vsock barrier references out-of-range node {node_idx} (nodes={})",
                ckf.nodes.len()
            );
        }
    }
    ckf.switch.control.set_vsock_barriers(ext.vsock_barriers);
    Ok(())
}

/// Out-of-band branch execution state appended in `.ckf` v11 and saved cluster
/// snapshot v11 so `branch_in_place` schedules, reboot base seeds, and pending
/// delayed dynamic faults survive keyframe and snapshot restores without
/// altering v3..v10 bincode layouts.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct ClusterBranchExtension {
    pub(crate) node_schedules: Vec<falsim_trace::schedule::Schedule>,
    pub(crate) node_base_seeds: Vec<u64>,
    /// JSON-encoded `Vec<(u64, FaultKind)>` (`FaultKind` uses tagged serde).
    pub(crate) dynamic_faults_json: String,
}

pub(crate) fn extract_branch_ext(ckf: &ClusterKeyframe) -> Result<ClusterBranchExtension> {
    let dynamic_faults_json = serde_json::to_string(&ckf.dynamic_faults)
        .context("encoding dynamic_faults for cluster keyframe")?;
    Ok(ClusterBranchExtension {
        node_schedules: ckf.node_schedules.clone(),
        node_base_seeds: ckf.node_base_seeds.clone(),
        dynamic_faults_json,
    })
}

pub(crate) fn restore_branch_ext(
    ckf: &mut ClusterKeyframe,
    ext: ClusterBranchExtension,
) -> Result<()> {
    if !ext.node_schedules.is_empty() && ext.node_schedules.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe branch extension has {} node_schedules, expected {}",
            ext.node_schedules.len(),
            ckf.nodes.len()
        );
    }
    if !ext.node_base_seeds.is_empty() && ext.node_base_seeds.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe branch extension has {} node_base_seeds, expected {}",
            ext.node_base_seeds.len(),
            ckf.nodes.len()
        );
    }
    let dynamic_faults: Vec<(u64, FaultKind)> =
        serde_json::from_str(&ext.dynamic_faults_json)
            .context("decoding dynamic_faults from cluster keyframe")?;
    for (_, kind) in &dynamic_faults {
        if matches!(kind, FaultKind::ApplyBranch { .. }) {
            bail!("cluster keyframe dynamic_faults may not contain nested ApplyBranch");
        }
    }
    ckf.node_schedules = ext.node_schedules;
    ckf.node_base_seeds = ext.node_base_seeds;
    ckf.dynamic_faults = dynamic_faults;
    Ok(())
}

/// Out-of-band per-node x86_64 `kvm_nested_state` bytes appended in `.ckf` v13
/// and saved cluster snapshot v13 so v3..v12 files keep their exact layouts.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct ClusterNestedStateExtension {
    pub(crate) node_nested_state: Vec<Option<Vec<u8>>>,
}

pub(crate) fn extract_nested_state_ext(ckf: &ClusterKeyframe) -> ClusterNestedStateExtension {
    ClusterNestedStateExtension {
        node_nested_state: ckf
            .nodes
            .iter()
            .map(|n| {
                n.keyframe
                    .as_ref()
                    .and_then(|kf| kf.nested_state().map(ToOwned::to_owned))
            })
            .collect(),
    }
}

pub(crate) fn restore_nested_state_ext(
    ckf: &mut ClusterKeyframe,
    ext: ClusterNestedStateExtension,
) -> Result<()> {
    if ext.node_nested_state.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe nested-state extension has {} nodes, expected {}",
            ext.node_nested_state.len(),
            ckf.nodes.len()
        );
    }
    for (i, (node, nested)) in ckf
        .nodes
        .iter_mut()
        .zip(ext.node_nested_state)
        .enumerate()
    {
        match (node.keyframe.as_mut(), nested) {
            (Some(kf), Some(bytes)) => {
                falsim_vmm::validate_x86_nested_state(&bytes).with_context(|| {
                    format!("cluster keyframe node {i} invalid x86 nested KVM state")
                })?;
                kf.set_nested_state(Some(bytes));
            }
            (Some(kf), None) => kf.set_nested_state(None),
            (None, None) => {}
            (None, Some(_)) => {
                bail!(
                    "cluster keyframe node {i} carries x86 nested KVM state without a VM keyframe"
                );
            }
        }
    }
    Ok(())
}

/// Out-of-band read-only root `virtio-blk` snapshots appended in `.ckf` v14
/// and saved cluster snapshot v14 so v3..v13 files keep their exact bincode layout.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct ClusterRootBlkExtension {
    pub(crate) node_root_blk: Vec<Option<falsim_vmm::virtio_blk::VirtioBlkSnapshot>>,
}

pub(crate) fn extract_root_blk_ext(ckf: &ClusterKeyframe) -> ClusterRootBlkExtension {
    ClusterRootBlkExtension {
        node_root_blk: ckf
            .nodes
            .iter()
            .map(|n| {
                n.keyframe
                    .as_ref()
                    .and_then(|kf| kf.virtio_state().root_blk.clone())
            })
            .collect(),
    }
}

pub(crate) fn restore_root_blk_ext(
    ckf: &mut ClusterKeyframe,
    ext: ClusterRootBlkExtension,
) -> Result<()> {
    if ext.node_root_blk.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe root-blk extension has {} nodes, expected {}",
            ext.node_root_blk.len(),
            ckf.nodes.len()
        );
    }
    for (i, (node, root_blk)) in ckf
        .nodes
        .iter_mut()
        .zip(ext.node_root_blk)
        .enumerate()
    {
        match (node.keyframe.as_mut(), root_blk) {
            (Some(kf), Some(snap)) => {
                snap.validate().with_context(|| {
                    format!("cluster keyframe node {i} invalid virtio-root-blk state")
                })?;
                let mut virtio = kf.virtio_state().clone();
                virtio.root_blk = Some(snap);
                kf.set_virtio_state(virtio);
            }
            (Some(kf), None) => {
                let mut virtio = kf.virtio_state().clone();
                virtio.root_blk = None;
                kf.set_virtio_state(virtio);
            }
            (None, None) => {}
            (None, Some(_)) => {
                bail!(
                    "cluster keyframe node {i} carries virtio-root-blk state without a VM keyframe"
                );
            }
        }
    }
    Ok(())
}

/// Out-of-band per-node permanent replacement incarnation counters appended in
/// `.ckf` v15 and saved cluster snapshot v15 so v3..v14 files keep their exact
/// bincode layout.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct ClusterIncarnationExtension {
    pub(crate) node_incarnations: Vec<u32>,
}

pub(crate) fn extract_incarnation_ext(ckf: &ClusterKeyframe) -> ClusterIncarnationExtension {
    ClusterIncarnationExtension {
        node_incarnations: ckf.nodes.iter().map(|n| n.incarnation).collect(),
    }
}

pub(crate) fn restore_incarnation_ext(
    ckf: &mut ClusterKeyframe,
    ext: ClusterIncarnationExtension,
) -> Result<()> {
    if ext.node_incarnations.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe incarnation extension has {} nodes, expected {}",
            ext.node_incarnations.len(),
            ckf.nodes.len()
        );
    }
    for (i, (node, inc)) in ckf
        .nodes
        .iter_mut()
        .zip(ext.node_incarnations)
        .enumerate()
    {
        if inc >= node.boot_count {
            bail!(
                "cluster keyframe node {i} has impossible incarnation {inc} for boot_count {}",
                node.boot_count
            );
        }
        node.incarnation = inc;
        ckf.switch.control.set_node_incarnation(i, inc);
    }
    Ok(())
}

/// Out-of-band per-node disk fault arming/stall state persisted in `.ckf` v16
/// and saved cluster snapshot v16 so v3..v15 bincode streams stay untouched.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct NodeDiskFaultExtension {
    pub(crate) arm_after_mount: bool,
    pub(crate) fail_writes_only: bool,
    pub(crate) disk_mounted: bool,
    pub(crate) transient_io_error_ppm: Option<u32>,
    pub(crate) blk_stalled: bool,
}

/// Out-of-band switch + per-node disk stall / transient disk error / arming
/// state persisted in `.ckf` v16 and saved cluster snapshot v16.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ClusterDiskFaultExtension {
    pub(crate) stalled_disks: BTreeMap<usize, u64>,
    pub(crate) disk_errors: BTreeMap<usize, (u32, u64)>,
    pub(crate) nodes: Vec<NodeDiskFaultExtension>,
}

pub(crate) fn extract_disk_fault_ext(ckf: &ClusterKeyframe) -> ClusterDiskFaultExtension {
    ClusterDiskFaultExtension {
        stalled_disks: ckf.switch.stalled_disks.clone(),
        disk_errors: ckf.switch.disk_errors.clone(),
        nodes: ckf
            .nodes
            .iter()
            .map(|n| {
                let (arm_after_mount, fail_writes_only, disk_mounted, transient_io_error_ppm) =
                    match &n.disk {
                        Some(d) => (
                            d.faults.arm_after_mount,
                            d.faults.fail_writes_only,
                            d.disk_mounted,
                            d.transient_io_error_ppm,
                        ),
                        None => (false, false, false, None),
                    };
                let blk_stalled = n
                    .keyframe
                    .as_ref()
                    .and_then(|kf| kf.virtio_state().blk.as_ref())
                    .is_some_and(|b| b.stalled);
                NodeDiskFaultExtension {
                    arm_after_mount,
                    fail_writes_only,
                    disk_mounted,
                    transient_io_error_ppm,
                    blk_stalled,
                }
            })
            .collect(),
    }
}

pub(crate) fn restore_disk_fault_ext(
    ckf: &mut ClusterKeyframe,
    ext: ClusterDiskFaultExtension,
) -> Result<()> {
    let n = ckf.nodes.len();
    if ext.nodes.len() != n {
        bail!(
            "cluster keyframe disk-fault extension has {} nodes, expected {n}",
            ext.nodes.len()
        );
    }
    for &node_idx in ext.stalled_disks.keys() {
        if node_idx >= n {
            bail!(
                "cluster keyframe disk-fault extension stalled_disks node {node_idx} out of range for {n} nodes"
            );
        }
    }
    for (&node_idx, &(ppm, _)) in &ext.disk_errors {
        if node_idx >= n {
            bail!(
                "cluster keyframe disk-fault extension disk_errors node {node_idx} out of range for {n} nodes"
            );
        }
        if ppm > 1_000_000 {
            bail!(
                "cluster keyframe disk-fault extension disk_errors ppm {ppm} for node {node_idx} exceeds 1_000_000"
            );
        }
    }
    for (i, (node, next)) in ckf.nodes.iter_mut().zip(ext.nodes).enumerate() {
        if let Some(ppm) = next.transient_io_error_ppm
            && ppm > 1_000_000
        {
            bail!(
                "cluster keyframe node {i} transient_io_error_ppm {ppm} exceeds 1_000_000"
            );
        }
        match &mut node.disk {
            Some(d) => {
                d.faults.arm_after_mount = next.arm_after_mount;
                d.faults.fail_writes_only = next.fail_writes_only;
                d.disk_mounted = next.disk_mounted;
                d.transient_io_error_ppm = next.transient_io_error_ppm;
            }
            None => {
                if next.arm_after_mount
                    || next.fail_writes_only
                    || next.disk_mounted
                    || next.transient_io_error_ppm.is_some()
                {
                    bail!(
                        "cluster keyframe node {i} carries disk-fault state without a disk snapshot"
                    );
                }
            }
        }
        if next.blk_stalled {
            let Some(kf) = node.keyframe.as_mut() else {
                bail!("cluster keyframe node {i} marks virtio-blk stalled on a crashed node");
            };
            let mut virtio = kf.virtio_state().clone();
            let Some(blk) = virtio.blk.as_mut() else {
                bail!("cluster keyframe node {i} marks virtio-blk stalled without a virtio-blk snapshot");
            };
            blk.stalled = true;
            kf.set_virtio_state(virtio);
        }
    }
    ckf.switch.stalled_disks = ext.stalled_disks;
    ckf.switch.disk_errors = ext.disk_errors;
    ckf.has_disk_fault_ext = true;
    validate_disk_fault_consistency(ckf)?;
    Ok(())
}

/// Enforces bidirectional agreement between switch-level disk fault timers
/// (`stalled_disks`, `disk_errors`) and per-node device/disk snapshots so a
/// corrupted or tampered v15 keyframe/snapshot can never restore an orphan
/// stalled device or mismatched transient rate (shared by restore and `falsim gc`).
pub(crate) fn validate_disk_fault_consistency(ckf: &ClusterKeyframe) -> Result<()> {
    let n = ckf.nodes.len();
    for &node_idx in ckf.switch.stalled_disks.keys() {
        if node_idx >= n {
            bail!(
                "cluster keyframe switch stalled_disks node {node_idx} out of range for {n} nodes"
            );
        }
    }
    for (&node_idx, &(ppm, _)) in &ckf.switch.disk_errors {
        if node_idx >= n {
            bail!(
                "cluster keyframe switch disk_errors node {node_idx} out of range for {n} nodes"
            );
        }
        if ppm == 0 || ppm > 1_000_000 {
            bail!(
                "cluster keyframe switch disk_errors ppm {ppm} for node {node_idx} must be in 1..=1_000_000"
            );
        }
    }
    for (i, node) in ckf.nodes.iter().enumerate() {
        let live = node.keyframe.is_some();
        let has_blk = node
            .keyframe
            .as_ref()
            .and_then(|kf| kf.virtio_state().blk.as_ref())
            .is_some();
        let blk_stalled = node
            .keyframe
            .as_ref()
            .and_then(|kf| kf.virtio_state().blk.as_ref())
            .is_some_and(|b| b.stalled);
        let switch_stalled = ckf.switch.stalled_disks.contains_key(&i);
        if switch_stalled && (!live || !has_blk || node.disk.is_none()) {
            bail!(
                "cluster keyframe switch stalled_disks entry for node {i} requires a live node with virtio-blk and disk"
            );
        }
        if blk_stalled != switch_stalled {
            bail!(
                "cluster keyframe node {i} virtio-blk stalled ({blk_stalled}) disagrees with switch stalled_disks ({switch_stalled})"
            );
        }
        let disk_transient = node.disk.as_ref().and_then(|d| d.transient_io_error_ppm);
        if disk_transient == Some(0) {
            bail!("cluster keyframe node {i} transient_io_error_ppm may not be 0 (expected None)");
        }
        let switch_transient = ckf.switch.disk_errors.get(&i).map(|(ppm, _)| *ppm);
        if switch_transient.is_some() && (!live || node.disk.is_none()) {
            bail!(
                "cluster keyframe switch disk_errors entry for node {i} requires a live node with disk"
            );
        }
        if disk_transient != switch_transient {
            bail!(
                "cluster keyframe node {i} disk transient_io_error_ppm ({disk_transient:?}) disagrees with switch disk_errors ({switch_transient:?})"
            );
        }
    }
    Ok(())
}

/// Whether multi-node parallel execution across host threads is enabled
/// (defaults to `true`; set `FALSIM_CLUSTER_PARALLEL=0` to run the exact same
/// deterministic lookahead schedule sequentially on one thread).
pub fn cluster_parallel_enabled() -> bool {
    !matches!(
        std::env::var("FALSIM_CLUSTER_PARALLEL").as_deref(),
        Ok("0" | "false" | "no" | "off")
    )
}

/// Whether fast pre-mount checkpoint restarts are enabled for newly prepared
/// clusters (defaults to `true`; set `FALSIM_FAST_RESTART=0` to force cold
/// Linux boot on `FaultKind::Restart`). Persisted into the cluster manifest so
/// replay always matches the recorded setting regardless of environment.
pub fn fast_restart_enabled() -> bool {
    !matches!(
        std::env::var("FALSIM_FAST_RESTART").as_deref(),
        Ok("0" | "false" | "no" | "off")
    )
}

/// Options controlling how a cluster spec is resolved and executed.
#[derive(Clone, Debug)]
pub struct ClusterRunOptions {
    pub seed: u64,
    pub schedule: u64,
    pub fault_window_from_ns: u64,
    pub fault_window_until_ns: u64,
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
    pub keyframes: Keyframes,
    pub echo: bool,
    pub wall_timeout: Option<Duration>,
    pub parent: Option<ClusterParent>,
    /// Explicit override for fast pre-mount checkpoint restarts (`None` uses
    /// [`fast_restart_enabled()`]). Used by reproducers and cold-restart tests
    /// so preparation is independent of `FALSIM_FAST_RESTART`.
    pub fast_restart: Option<bool>,
    /// Optional override for deterministic guest kernel scheduler/wakeup-order
    /// perturbation rate in parts per million (`0..=1_000_000`). When `None`,
    /// uses `spec.sched_fuzz_ppm` (which defaults to `0`).
    pub sched_fuzz_ppm: Option<u32>,
}

impl Default for ClusterRunOptions {
    fn default() -> ClusterRunOptions {
        ClusterRunOptions {
            seed: 0,
            schedule: 0,
            fault_window_from_ns: 0,
            fault_window_until_ns: u64::MAX,
            epoch: None,
            #[cfg(target_arch = "aarch64")]
            cpu: CpuModel::Host,
            #[cfg(not(target_arch = "aarch64"))]
            cpu: CpuModel::V3,
            clock: ClockSource::Exits,
            mem_mib_override: None,
            cores_override: None,
            max_virtual_ms_override: None,
            nemesis_enabled: false,
            buggify_enabled: false,
            jitter_ns: None,
            link_overrides: Vec::new(),
            keyframes: Keyframes::Take,
            echo: false,
            wall_timeout: None,
            parent: None,
            fast_restart: None,
            sched_fuzz_ppm: None,
        }
    }
}

/// Parses a cluster spec file: JSON (`.json`) or Docker Compose YAML
/// (`.yml` / `.yaml`).
pub fn parse_spec_file(path: &Path) -> Result<ClusterSpecFile> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(ext.as_deref(), Some("yml" | "yaml")) {
        return crate::compose::parse_compose_file(path);
    }
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading cluster spec {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("parsing JSON cluster spec {}", path.display()))
}

/// Summary of one OCI image resolved and cached by [`pull_cluster_images`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PulledImageInfo {
    pub node: String,
    pub image: String,
    pub digest: String,
    pub image_hash: String,
    pub erofs_path: PathBuf,
    /// Additional EROFS devices below erofs_path, in OverlayFS priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<falsim_trace::manifest::Layer>,
}

/// Pre-pulls and caches every OCI `image` (and builds every `build` Dockerfile)
/// referenced in `spec_file` into `$FALSIM_HOME/blobs/sha256/`.
pub fn pull_cluster_images(
    home: &Home,
    spec_file: &ClusterSpecFile,
    spec_dir: &Path,
) -> Result<Vec<PulledImageInfo>> {
    let arch = crate::oci::default_guest_arch();
    let mut cache: HashMap<(Option<falsim_trace::cluster::DockerBuildSpec>, Option<String>), crate::oci::ResolvedOciImage> =
        HashMap::new();
    let mut out = Vec::new();
    for n in &spec_file.nodes {
        if n.image.is_none() && n.build.is_none() {
            continue;
        }
        let cache_key = (n.build.clone(), n.image.clone());
        let label = n.image.clone().unwrap_or_else(|| {
            let ctx = n
                .build
                .as_ref()
                .map(|b| b.context.display().to_string())
                .unwrap_or_else(|| ".".to_string());
            format!("build:{ctx}")
        });
        let resolved = if let Some(cached) = cache.get(&cache_key) {
            cached.clone()
        } else {
            let r = crate::oci::resolve_node_oci_source(
                home,
                n.image.as_deref(),
                n.build.as_ref(),
                spec_dir,
                arch,
            )
            .with_context(|| format!("resolving OCI image {label:?} for node {:?}", n.name))?;
            cache.insert(cache_key, r.clone());
            r
        };
        out.push(PulledImageInfo {
            node: n.name.clone(),
            image: label,
            digest: resolved.digest,
            image_hash: resolved.image_hash,
            erofs_path: resolved.image_path,
            layers: resolved.layers,
        });
    }
    Ok(out)
}

/// Resolves and caches OCI images from zero or more spec/Compose file paths
/// and/or standalone OCI image references (single authority shared by CLI
/// `falsim pull` and gRPC `PullImages`).
pub fn pull_targets(
    home: &Home,
    spec_paths: &[PathBuf],
    images: &[String],
    workdir: &Path,
) -> Result<Vec<PulledImageInfo>> {
    let arch = crate::oci::default_guest_arch();
    let mut out = Vec::new();
    for spec_path in spec_paths {
        let spec_file = parse_spec_file(spec_path)?;
        let spec_dir = spec_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| workdir.to_path_buf());
        out.extend(pull_cluster_images(home, &spec_file, &spec_dir)?);
    }
    for (idx, raw_img) in images.iter().enumerate() {
        let img = crate::oci::resolve_oci_image(home, raw_img, workdir, arch)?;
        out.push(PulledImageInfo {
            node: format!("image-{idx}"),
            image: raw_img.clone(),
            digest: img.digest,
            image_hash: img.image_hash,
            erofs_path: img.image_path,
            layers: img.layers,
        });
    }
    Ok(out)
}

/// Encodes a [`ClusterKeyframe`] to bytes with its versioned magic header.
pub fn encode_keyframe(ckf: &ClusterKeyframe) -> Result<Vec<u8>> {
    let mut out = CKF_MAGIC.to_vec();
    out.extend_from_slice(&CKF_VERSION.to_le_bytes());
    out.extend_from_slice(&bincode::serialize(ckf)?);
    out.extend_from_slice(&bincode::serialize(&keyframe_carries(ckf))?);
    let switch_cfg_json: Option<String> = ckf
        .switch_config
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    out.extend_from_slice(&bincode::serialize(&switch_cfg_json)?);
    out.extend_from_slice(&bincode::serialize(&extract_virtio_ext(ckf))?);
    out.extend_from_slice(&bincode::serialize(&extract_branch_ext(ckf)?)?);
    out.extend_from_slice(&bincode::serialize(&extract_nested_state_ext(ckf))?);
    out.extend_from_slice(&bincode::serialize(&extract_root_blk_ext(ckf))?);
    out.extend_from_slice(&bincode::serialize(&extract_incarnation_ext(ckf))?);
    out.extend_from_slice(&bincode::serialize(&extract_disk_fault_ext(ckf))?);
    Ok(out)
}

/// Each node's coverage carried from its earlier boots, which a keyframe's
/// own bincode leaves out (see [`ClusterNodeKeyframe::coverage_carry`]).
pub(crate) fn keyframe_carries(ckf: &ClusterKeyframe) -> Vec<Option<Box<Coverage>>> {
    ckf.nodes.iter().map(|n| n.coverage_carry.clone()).collect()
}

/// Converts pre-v12 positional bincode crash carries into [`Coverage`].
pub(crate) fn convert_legacy_carries(
    carries: Vec<Option<Box<LegacyCoverageV11>>>,
) -> Vec<Option<Box<Coverage>>> {
    carries
        .into_iter()
        .map(|c| c.map(|old| Box::new(Coverage::from(*old))))
        .collect()
}

/// Puts `carries` back into `ckf`'s nodes.
pub(crate) fn restore_carries(
    ckf: &mut ClusterKeyframe,
    carries: Vec<Option<Box<Coverage>>>,
) -> Result<()> {
    if carries.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe carries coverage for {} nodes, has {}",
            carries.len(),
            ckf.nodes.len()
        );
    }
    for (node, carry) in ckf.nodes.iter_mut().zip(carries) {
        node.coverage_carry = carry;
    }
    Ok(())
}

/// Decodes a [`ClusterKeyframe`] from `.ckf` bytes (supports v7, v4, and diskless v3).
pub fn decode_keyframe(bytes: &[u8]) -> Result<ClusterKeyframe> {
    decode_keyframe_inner(bytes, None)
}

/// Decodes a [`ClusterKeyframe`] from `.ckf` bytes, migrating any legacy v3
/// inline disk blocks into `store` when present.
#[cfg(test)]
pub(crate) fn decode_keyframe_with_store(
    bytes: &[u8],
    store: &mut Store,
) -> Result<ClusterKeyframe> {
    decode_keyframe_inner(bytes, Some(store))
}

/// Deserializes a bincode payload and requires complete consumption of `slice`
/// so a damaged length prefix (such as a zeroed node count) never silently
/// drops trailing nodes or references (#1135).
pub(crate) fn bincode_deserialize_exact<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T> {
    let mut cur = slice;
    let val: T = bincode::deserialize_from(&mut cur)?;
    if !cur.is_empty() {
        bail!(
            "corrupt bincode payload: {} unexpected trailing byte(s)",
            cur.len()
        );
    }
    Ok(val)
}

enum DecodedKeyframeFile {
    Current(Box<ClusterKeyframe>),
    LegacyV3(Box<LegacyClusterKeyframeV3>),
}

/// Single authoritative decoder/validator shared by both keyframe restore and
/// `falsim gc` live-asset scanning.
fn parse_keyframe_file(bytes: &[u8]) -> Result<DecodedKeyframeFile> {
    let header_len = CKF_MAGIC.len() + 4;
    if bytes.len() < header_len || &bytes[..CKF_MAGIC.len()] != CKF_MAGIC {
        bail!("not a valid cluster keyframe file");
    }
    let version = u32::from_le_bytes(
        bytes[CKF_MAGIC.len()..header_len]
            .try_into()
            .expect("four bytes"),
    );
    match version {
        CKF_VERSION
        | CKF_VERSION_V15
        | CKF_VERSION_V14
        | CKF_VERSION_V13
        | CKF_VERSION_V12
        | CKF_VERSION_V11 => {
            let mut rest = &bytes[header_len..];
            let mut ckf: ClusterKeyframe = bincode::deserialize_from(&mut rest)?;
            let carries: Vec<Option<Box<Coverage>>> = if version >= CKF_VERSION_V12 {
                bincode::deserialize_from(&mut rest)?
            } else {
                let legacy: Vec<Option<Box<LegacyCoverageV11>>> =
                    bincode::deserialize_from(&mut rest)?;
                convert_legacy_carries(legacy)
            };
            let switch_cfg_json: Option<String> = bincode::deserialize_from(&mut rest)?;
            let virtio_ext: ClusterVirtioExtension = bincode::deserialize_from(&mut rest)?;
            let (branch_ext, nested_ext, root_blk_ext, inc_ext, disk_fault_ext) = if version
                == CKF_VERSION
            {
                let branch_ext: ClusterBranchExtension = bincode::deserialize_from(&mut rest)?;
                let nested_ext: ClusterNestedStateExtension =
                    bincode::deserialize_from(&mut rest)?;
                let root_blk_ext: ClusterRootBlkExtension = bincode::deserialize_from(&mut rest)?;
                let inc_ext: ClusterIncarnationExtension = bincode::deserialize_from(&mut rest)?;
                let disk_fault_ext: ClusterDiskFaultExtension = bincode_deserialize_exact(rest)?;
                (
                    branch_ext,
                    Some(nested_ext),
                    Some(root_blk_ext),
                    Some(inc_ext),
                    Some(disk_fault_ext),
                )
            } else if version == CKF_VERSION_V15 {
                let branch_ext: ClusterBranchExtension = bincode::deserialize_from(&mut rest)?;
                let nested_ext: ClusterNestedStateExtension =
                    bincode::deserialize_from(&mut rest)?;
                let root_blk_ext: ClusterRootBlkExtension = bincode::deserialize_from(&mut rest)?;
                let inc_ext: ClusterIncarnationExtension = bincode_deserialize_exact(rest)?;
                (
                    branch_ext,
                    Some(nested_ext),
                    Some(root_blk_ext),
                    Some(inc_ext),
                    None,
                )
            } else if version == CKF_VERSION_V14 {
                let branch_ext: ClusterBranchExtension = bincode::deserialize_from(&mut rest)?;
                let nested_ext: ClusterNestedStateExtension =
                    bincode::deserialize_from(&mut rest)?;
                let root_blk_ext: ClusterRootBlkExtension = bincode_deserialize_exact(rest)?;
                (branch_ext, Some(nested_ext), Some(root_blk_ext), None, None)
            } else if version == CKF_VERSION_V13 {
                let branch_ext: ClusterBranchExtension = bincode::deserialize_from(&mut rest)?;
                let nested_ext: ClusterNestedStateExtension = bincode_deserialize_exact(rest)?;
                (branch_ext, Some(nested_ext), None, None, None)
            } else {
                let branch_ext: ClusterBranchExtension = bincode_deserialize_exact(rest)?;
                (branch_ext, None, None, None, None)
            };
            ckf.switch_config = switch_cfg_json
                .map(|json| {
                    serde_json::from_str(&json)
                        .context("decoding switch_config from cluster keyframe")
                })
                .transpose()?;
            restore_carries(&mut ckf, carries)?;
            restore_virtio_ext(&mut ckf, virtio_ext)?;
            restore_branch_ext(&mut ckf, branch_ext)?;
            if let Some(nested_ext) = nested_ext {
                restore_nested_state_ext(&mut ckf, nested_ext)?;
            }
            if let Some(root_blk_ext) = root_blk_ext {
                restore_root_blk_ext(&mut ckf, root_blk_ext)?;
            }
            if let Some(inc_ext) = inc_ext {
                restore_incarnation_ext(&mut ckf, inc_ext)?;
            }
            if let Some(disk_fault_ext) = disk_fault_ext {
                restore_disk_fault_ext(&mut ckf, disk_fault_ext)?;
            }
            validate_keyframe(&ckf)?;
            Ok(DecodedKeyframeFile::Current(Box::new(ckf)))
        }
        CKF_VERSION_V10 | CKF_VERSION_V9 => {
            let mut rest = &bytes[header_len..];
            let mut ckf: ClusterKeyframe = bincode::deserialize_from(&mut rest)?;
            let legacy_carries: Vec<Option<Box<LegacyCoverageV11>>> =
                bincode::deserialize_from(&mut rest)?;
            let carries = convert_legacy_carries(legacy_carries);
            let switch_cfg_json: Option<String> = bincode::deserialize_from(&mut rest)?;
            let virtio_ext: ClusterVirtioExtension = if version == CKF_VERSION_V9 {
                let v9: ClusterVirtioExtensionV9 = bincode_deserialize_exact(rest)?;
                v9.into()
            } else {
                bincode_deserialize_exact(rest)?
            };
            ckf.switch_config = switch_cfg_json
                .map(|json| {
                    serde_json::from_str(&json)
                        .context("decoding switch_config from cluster keyframe")
                })
                .transpose()?;
            restore_carries(&mut ckf, carries)?;
            restore_virtio_ext(&mut ckf, virtio_ext)?;
            validate_keyframe(&ckf)?;
            Ok(DecodedKeyframeFile::Current(Box::new(ckf)))
        }
        CKF_VERSION_V8 => {
            let mut rest = &bytes[header_len..];
            let mut ckf: ClusterKeyframe = bincode::deserialize_from(&mut rest)?;
            let legacy_carries: Vec<Option<Box<LegacyCoverageV11>>> =
                bincode::deserialize_from(&mut rest)?;
            let carries = convert_legacy_carries(legacy_carries);
            let switch_cfg_json: Option<String> = bincode_deserialize_exact(rest)?;
            ckf.switch_config = switch_cfg_json
                .map(|json| {
                    serde_json::from_str(&json)
                        .context("decoding switch_config from cluster keyframe")
                })
                .transpose()?;
            restore_carries(&mut ckf, carries)?;
            validate_keyframe(&ckf)?;
            Ok(DecodedKeyframeFile::Current(Box::new(ckf)))
        }
        CKF_VERSION_V7 => {
            let mut rest = &bytes[header_len..];
            let mut ckf: ClusterKeyframe = bincode::deserialize_from(&mut rest)?;
            let legacy_carries: Vec<Option<Box<LegacyCoverageV11>>> =
                bincode_deserialize_exact(rest)?;
            let carries = convert_legacy_carries(legacy_carries);
            restore_carries(&mut ckf, carries)?;
            validate_keyframe(&ckf)?;
            Ok(DecodedKeyframeFile::Current(Box::new(ckf)))
        }
        CKF_VERSION_V4 => {
            let ckf: ClusterKeyframe = bincode_deserialize_exact(&bytes[header_len..])?;
            validate_keyframe(&ckf)?;
            Ok(DecodedKeyframeFile::Current(Box::new(ckf)))
        }
        CKF_VERSION_V3 => {
            let ckf: LegacyClusterKeyframeV3 = bincode_deserialize_exact(&bytes[header_len..])?;
            validate_v3_keyframe(&ckf)?;
            Ok(DecodedKeyframeFile::LegacyV3(Box::new(ckf)))
        }
        v if v > CKF_VERSION => Err(NewerFormatVersionError {
            kind: "cluster keyframe",
            found: v,
            max_supported: CKF_VERSION,
        }
        .into()),
        _ => bail!("cluster keyframe version {version} is not supported (expected {CKF_VERSION})"),
    }
}

/// Restores each node keyframe's skipped `monitor_idle` flag from the
/// authoritative `ClusterNodeKeyframe::idle` field stored in every `.ckf` and
/// saved cluster snapshot version.
pub(crate) fn hydrate_node_monitor_idle(ckf: &mut ClusterKeyframe) {
    for node in &mut ckf.nodes {
        if let Some(kf) = node.keyframe.as_mut() {
            kf.set_monitor_idle(node.idle);
        }
    }
}

fn decode_keyframe_inner(
    bytes: &[u8],
    store: Option<&mut Store>,
) -> Result<ClusterKeyframe> {
    let mut ckf = match parse_keyframe_file(bytes)? {
        DecodedKeyframeFile::Current(ckf) => *ckf,
        DecodedKeyframeFile::LegacyV3(legacy) => convert_v3_keyframe(*legacy, store)?,
    };
    hydrate_node_monitor_idle(&mut ckf);
    Ok(ckf)
}

/// Legacy v3 `DiskStats` layout (without `backing_file_bytes`) for decoding
/// pre-v4 `.ckf` and saved snapshot files.
#[derive(serde::Deserialize)]
#[cfg_attr(test, derive(Clone, Default, serde::Serialize))]
pub(crate) struct LegacyDiskStatsV3 {
    pub(crate) capacity_bytes: u64,
    pub(crate) reads: u64,
    pub(crate) writes: u64,
    pub(crate) fua_writes: u64,
    pub(crate) flushes: u64,
    pub(crate) bytes_read: u64,
    pub(crate) bytes_written: u64,
    pub(crate) committed_blocks: u64,
    pub(crate) dirty_sectors: u64,
    pub(crate) dirty_dropped_on_crash: u64,
    pub(crate) power_losses: u64,
    pub(crate) partial_flushed_on_crash: u64,
    pub(crate) torn_sectors_on_crash: u64,
    pub(crate) io_errors_injected: u64,
    pub(crate) total_delay_ns: u64,
}

#[derive(serde::Deserialize)]
#[cfg_attr(test, derive(Clone, serde::Serialize))]
pub(crate) struct LegacyDiskSnapshotV3 {
    pub(crate) capacity_bytes: u64,
    pub(crate) committed: Vec<(u64, Vec<u8>)>,
    pub(crate) dirty: Vec<(u64, Vec<u8>)>,
    pub(crate) stats: LegacyDiskStatsV3,
    #[serde(with = "falsim_vmm::disk::disk_fault_v14")]
    pub(crate) faults: falsim_vmm::disk::DiskFaultConfig,
    pub(crate) rng_state: u64,
}

#[derive(serde::Deserialize)]
#[cfg_attr(test, derive(Clone, serde::Serialize))]
pub(crate) struct LegacyClusterNodeKeyframeV3 {
    pub(crate) keyframe: Option<falsim_vmm::snapshot::Keyframe>,
    pub(crate) idle: bool,
    pub(crate) net_rx_pending: bool,
    pub(crate) cluster_ns: u64,
    pub(crate) boot_cluster_ns: u64,
    pub(crate) local_base_ns: u64,
    pub(crate) boot_count: u32,
    pub(crate) step_base: u64,
    pub(crate) exited: bool,
    pub(crate) paused: bool,
    pub(crate) clock_drift_ppm: Option<i32>,
    pub(crate) reset_switches_next: bool,
    pub(crate) reset_io_next: bool,
    pub(crate) disk: Option<LegacyDiskSnapshotV3>,
    pub(crate) pending_rx: Vec<falsim_vmm::net::InFlightFrame>,
}

#[derive(serde::Deserialize)]
#[cfg_attr(test, derive(Clone, serde::Serialize))]
pub(crate) struct LegacyClusterKeyframeV3 {
    pub(crate) cluster_step: u64,
    pub(crate) cluster_ns: u64,
    pub(crate) parent: Option<u64>,
    pub(crate) switch: falsim_vmm::net::NetSwitchState,
    pub(crate) nodes: Vec<LegacyClusterNodeKeyframeV3>,
}

/// Single authoritative read-only validator for current (v4/v7/v8) cluster
/// keyframes, shared by keyframe/snapshot restore and `falsim gc`.
pub(crate) fn validate_keyframe(ckf: &ClusterKeyframe) -> Result<()> {
    if let Some(sc) = &ckf.switch_config {
        if sc.node_count != ckf.nodes.len() {
            bail!(
                "cluster keyframe switch_config has {} nodes, keyframe has {}",
                sc.node_count,
                ckf.nodes.len()
            );
        }
        for link in &sc.links {
            if link.from >= sc.node_count || link.to >= sc.node_count {
                bail!(
                    "cluster keyframe switch_config link ({}, {}) out of range for {} nodes",
                    link.from,
                    link.to,
                    sc.node_count
                );
            }
        }
        if let Some(nem) = &sc.nemesis {
            for &n in &nem.eligible_nodes {
                if n >= sc.node_count {
                    bail!(
                        "cluster keyframe switch_config nemesis eligible node {n} out of range for {} nodes",
                        sc.node_count
                    );
                }
            }
        }
        for f in &sc.faults {
            if let FaultKind::ApplyBranch { branch } = &f.kind {
                branch
                    .validate_no_nested_apply_branch()
                    .map_err(|msg| anyhow::anyhow!("cluster keyframe switch_config: {msg}"))?;
            }
        }
    }
    if !ckf.node_schedules.is_empty() && ckf.node_schedules.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe has {} node_schedules, expected {}",
            ckf.node_schedules.len(),
            ckf.nodes.len()
        );
    }
    if !ckf.node_base_seeds.is_empty() && ckf.node_base_seeds.len() != ckf.nodes.len() {
        bail!(
            "cluster keyframe has {} node_base_seeds, expected {}",
            ckf.node_base_seeds.len(),
            ckf.nodes.len()
        );
    }
    for (_, kind) in &ckf.dynamic_faults {
        if matches!(kind, FaultKind::ApplyBranch { .. }) {
            bail!("cluster keyframe dynamic_faults may not contain nested ApplyBranch");
        }
    }
    for node in &ckf.nodes {
        if let Some(disk) = &node.disk {
            disk.validate_structure()?;
        }
    }
    validate_disk_fault_consistency(ckf)?;
    Ok(())
}

/// Single authoritative read-only validator for legacy v3 cluster keyframes,
/// shared by keyframe/snapshot restore and `falsim gc` (#1356).
///
/// Enforces every inline disk block and sector invariant required by
/// [`convert_v3_keyframe`] before returning a decoded v3 keyframe.
pub(crate) fn validate_v3_keyframe(ckf: &LegacyClusterKeyframeV3) -> Result<()> {
    for ln in &ckf.nodes {
        let Some(ld) = &ln.disk else {
            continue;
        };
        let cap_blocks = ld
            .capacity_bytes
            .div_ceil(falsim_vmm::disk::BLOCK_SIZE as u64);
        let cap_sectors = ld
            .capacity_bytes
            .div_ceil(falsim_vmm::disk::SECTOR_SIZE as u64);
        let mut seen_committed: HashSet<u64> = HashSet::with_capacity(ld.committed.len());
        for (blk_idx, bytes) in &ld.committed {
            if bytes.len() != falsim_vmm::disk::BLOCK_SIZE {
                bail!(
                    "v3 disk snapshot committed block {blk_idx} has invalid length {} (expected {})",
                    bytes.len(),
                    falsim_vmm::disk::BLOCK_SIZE
                );
            }
            if *blk_idx >= cap_blocks {
                bail!(
                    "v3 disk snapshot committed block {blk_idx} exceeds capacity ({cap_blocks} blocks)"
                );
            }
            if !seen_committed.insert(*blk_idx) {
                bail!("v3 disk snapshot contains duplicate committed block {blk_idx}");
            }
        }
        let mut seen_dirty: HashSet<u64> = HashSet::with_capacity(ld.dirty.len());
        for (sec_idx, sec_bytes) in &ld.dirty {
            if sec_bytes.len() != falsim_vmm::disk::SECTOR_SIZE {
                bail!(
                    "v3 disk snapshot dirty sector {sec_idx} has invalid length {} (expected {})",
                    sec_bytes.len(),
                    falsim_vmm::disk::SECTOR_SIZE
                );
            }
            if *sec_idx >= cap_sectors {
                bail!(
                    "v3 disk snapshot dirty sector {sec_idx} exceeds capacity ({cap_sectors} sectors)"
                );
            }
            if !seen_dirty.insert(*sec_idx) {
                bail!("v3 disk snapshot contains duplicate dirty sector {sec_idx}");
            }
        }
    }
    Ok(())
}

pub(crate) fn convert_v3_keyframe(
    legacy: LegacyClusterKeyframeV3,
    mut store: Option<&mut Store>,
) -> Result<ClusterKeyframe> {
    validate_v3_keyframe(&legacy)?;
    let mut nodes = Vec::with_capacity(legacy.nodes.len());
    let mut wrote_pages = false;
    for ln in legacy.nodes {
        let disk = match ln.disk {
            None => None,
            Some(ld) => {
                let mut committed_hashes = Vec::with_capacity(ld.committed.len());
                for (blk_idx, bytes) in ld.committed {
                    if bytes.iter().all(|&b| b == 0) {
                        committed_hashes.push((blk_idx, falsim_vmm::snapshot::ZERO_PAGE));
                    } else {
                        let s = store.as_deref_mut().context(
                            "migrating v3 inline disk blocks requires an open page store",
                        )?;
                        let h = s.put(&bytes)?;
                        wrote_pages = true;
                        committed_hashes.push((blk_idx, h));
                    }
                }
                committed_hashes.sort_unstable_by_key(|&(blk, _)| blk);

                // In v3, `dirty` stored `(sector_idx, 512B)` entries; coalesce by 4 KiB block.
                let mut dirty_blocks: BTreeMap<u64, (u8, [u8; falsim_vmm::disk::BLOCK_SIZE])> =
                    BTreeMap::new();
                for (sec_idx, sec_bytes) in ld.dirty {
                    let blk_idx = sec_idx / 8;
                    let sub = (sec_idx % 8) as usize;
                    let entry = dirty_blocks
                        .entry(blk_idx)
                        .or_insert_with(|| (0, [0u8; falsim_vmm::disk::BLOCK_SIZE]));
                    entry.0 |= 1u8 << sub;
                    let off = sub * falsim_vmm::disk::SECTOR_SIZE;
                    entry.1[off..off + falsim_vmm::disk::SECTOR_SIZE].copy_from_slice(&sec_bytes);
                }
                let mut dirty_hashes = Vec::with_capacity(dirty_blocks.len());
                for (blk_idx, (mask, block)) in dirty_blocks {
                    if mask == 0xFF && block.iter().all(|&b| b == 0) {
                        dirty_hashes.push((blk_idx, 0xFF, falsim_vmm::snapshot::ZERO_PAGE));
                    } else {
                        let s = store.as_deref_mut().context(
                            "migrating v3 inline dirty disk blocks requires an open page store",
                        )?;
                        let h = s.put(&block)?;
                        wrote_pages = true;
                        dirty_hashes.push((blk_idx, mask, h));
                    }
                }
                Some(falsim_vmm::disk::DiskSnapshot {
                    capacity_bytes: ld.capacity_bytes,
                    base_image: None,
                    base_image_hash: None,
                    committed_hashes,
                    dirty_hashes,
                    stats: falsim_vmm::disk::DiskStats {
                        capacity_bytes: ld.stats.capacity_bytes,
                        reads: ld.stats.reads,
                        writes: ld.stats.writes,
                        fua_writes: ld.stats.fua_writes,
                        flushes: ld.stats.flushes,
                        bytes_read: ld.stats.bytes_read,
                        bytes_written: ld.stats.bytes_written,
                        committed_blocks: ld.stats.committed_blocks,
                        dirty_sectors: ld.stats.dirty_sectors,
                        dirty_dropped_on_crash: ld.stats.dirty_dropped_on_crash,
                        power_losses: ld.stats.power_losses,
                        partial_flushed_on_crash: ld.stats.partial_flushed_on_crash,
                        torn_sectors_on_crash: ld.stats.torn_sectors_on_crash,
                        io_errors_injected: ld.stats.io_errors_injected,
                        total_delay_ns: ld.stats.total_delay_ns,
                        backing_file_bytes: 0,
                    },
                    faults: ld.faults,
                    rng_state: ld.rng_state,
                    disk_mounted: false,
                    transient_io_error_ppm: None,
                })
            }
        };
        nodes.push(falsim_vmm::cluster::ClusterNodeKeyframe {
            keyframe: ln.keyframe,
            idle: ln.idle,
            net_rx_pending: ln.net_rx_pending,
            cluster_ns: ln.cluster_ns,
            boot_cluster_ns: ln.boot_cluster_ns,
            local_base_ns: ln.local_base_ns,
            boot_count: ln.boot_count,
            incarnation: 0,
            step_base: ln.step_base,
            exited: ln.exited,
            paused: ln.paused,
            clock_drift_ppm: ln.clock_drift_ppm,
            reset_switches_next: ln.reset_switches_next,
            reset_io_next: ln.reset_io_next,
            disk,
            pending_rx: ln.pending_rx,
            pending_vsock_responses: Vec::new(),
            coverage_carry: None,
        });
    }
    if wrote_pages
        && let Some(s) = store
    {
        s.sync()?;
    }
    Ok(ClusterKeyframe {
        cluster_step: legacy.cluster_step,
        cluster_ns: legacy.cluster_ns,
        parent: legacy.parent,
        switch: legacy.switch,
        nodes,
        switch_config: None,
        node_schedules: Vec::new(),
        node_base_seeds: Vec::new(),
        dynamic_faults: Vec::new(),
        has_disk_fault_ext: false,
    })
}

/// Single authoritative validator for the `(disk_image, disk_image_hash)` pair
/// in a cluster node manifest, shared by GC and restore (#1134, #1161).
///
/// Older manifests that omit both fields are valid (`Ok(None)`). Any partial
/// pair (only `disk_image` or only `disk_image_hash`) or malformed hex digest
/// fails closed.
pub(crate) fn validate_manifest_disk_image_pair<'a>(
    node_label: &str,
    disk_image: Option<&'a Path>,
    disk_image_hash: Option<&'a str>,
) -> Result<Option<(&'a Path, [u8; 32])>> {
    match (disk_image, disk_image_hash) {
        (None, None) => Ok(None),
        (None, Some(_)) => bail!(
            "cluster node {node_label} manifest has `disk_image_hash` without `disk_image`"
        ),
        (Some(_), None) => bail!(
            "cluster node {node_label} manifest has `disk_image` without `disk_image_hash`"
        ),
        (Some(img), Some(hex)) => {
            let parsed = blake3::Hash::from_hex(hex).with_context(|| {
                format!("invalid recorded disk_image_hash {hex:?} for node {node_label}")
            })?;
            Ok(Some((img, *parsed.as_bytes())))
        }
    }
}

/// Single authoritative extractor for image paths (`spec.image` and
/// `disk_image`) named by a cluster manifest JSON blob (recorded `cluster.json`
/// or embedded inside an exported snapshot). Fails closed if `nodes` is missing
/// or the JSON is malformed.
#[cfg(test)]
pub(crate) fn extract_cluster_manifest_images(bytes: &[u8]) -> Result<Vec<PathBuf>> {
    peek_cluster_manifest_version(bytes)?;
    #[derive(serde::Deserialize)]
    struct MinNode {
        #[serde(default)]
        name: Option<String>,
        spec: serde_json::Map<String, serde_json::Value>,
        #[serde(default)]
        root_blk: bool,
        #[serde(default)]
        disk_image: Option<PathBuf>,
        #[serde(default)]
        disk_image_hash: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct MinManifest {
        nodes: Vec<MinNode>,
    }
    let manifest: MinManifest = serde_json::from_slice(bytes)?;
    let mut images = Vec::new();
    for (idx, node) in manifest.nodes.into_iter().enumerate() {
        let label = node
            .name
            .as_deref()
            .map(|n| format!("{n:?}"))
            .unwrap_or_else(|| format!("#{idx}"));
        let image_val = node
            .spec
            .get("image")
            .context("cluster node spec is missing required `image` field")?;
        let image = serde_json::from_value::<Option<PathBuf>>(image_val.clone())
            .context("decoding cluster node `spec.image`")?;
        let job_val = node
            .spec
            .get("job")
            .context("cluster node spec is missing required `job` field")?;
        let job_obj = job_val
            .as_object()
            .context("cluster node `spec.job` must be a JSON object")?;
        let job_root_blk = match job_obj.get("root_blk") {
            Some(v) => serde_json::from_value::<bool>(v.clone())
                .context("decoding cluster node `spec.job.root_blk`")?,
            None => false,
        };
        validate_manifest_node_root_fields(&label, node.root_blk, job_root_blk, image.is_some())?;
        if let Some(img) = image {
            images.push(img);
        }
        if let Some((disk_img, _)) = validate_manifest_disk_image_pair(
            &label,
            node.disk_image.as_deref(),
            node.disk_image_hash.as_deref(),
        )? {
            images.push(disk_img.to_path_buf());
        }
    }
    Ok(images)
}

/// Computes the exact guest RAM page count for every node in `manifest`,
/// sharing [`falsim_vmm::ram_pages_for_mem_bytes`] with [`Machine::create`]
/// and [`Machine::restore`].
pub(crate) fn manifest_node_ram_pages(manifest: &ClusterManifest) -> Result<Vec<usize>> {
    manifest
        .nodes
        .iter()
        .map(|node| {
            let mem_bytes = node
                .spec
                .mem_mib
                .checked_shl(20)
                .with_context(|| format!("node {:?} memory size {} MiB overflows", node.name, node.spec.mem_mib))?;
            falsim_vmm::ram_pages_for_mem_bytes(mem_bytes)
                .with_context(|| format!("node {:?} configured memory is invalid", node.name))
        })
        .collect()
}

/// Validates every live node's per-boot RAM keyframe chains across a sequence
/// of decoded keyframes against `manifest`, sharing
/// [`falsim_vmm::snapshot::validate_keyframe_chain`] with [`Machine::restore`].
fn validate_node_ram_chains<'a, T>(
    kfs: &'a [T],
    manifest: &ClusterManifest,
    node_count_of: impl Fn(&T) -> usize,
    node_kf_of: impl Fn(&'a T, usize) -> (u32, Option<&'a falsim_vmm::snapshot::Keyframe>),
) -> Result<()> {
    let ram_pages = manifest_node_ram_pages(manifest)?;
    let node_count = ram_pages.len();
    for (kf_idx, kf) in kfs.iter().enumerate() {
        let actual = node_count_of(kf);
        if actual != node_count {
            bail!(
                "cluster keyframe {kf_idx} has {actual} nodes, manifest has {node_count}"
            );
        }
    }
    for (idx, &node_ram_pages) in ram_pages.iter().enumerate() {
        let mut by_boot: BTreeMap<u32, Vec<&falsim_vmm::snapshot::Keyframe>> = BTreeMap::new();
        for kf in kfs {
            let (boot_count, opt_kf) = node_kf_of(kf, idx);
            if let Some(node_kf) = opt_kf {
                let chain = by_boot.entry(boot_count).or_default();
                if node_kf.parent.is_none() && !chain.is_empty() {
                    falsim_vmm::snapshot::validate_keyframe_chain(chain, node_ram_pages)
                        .with_context(|| {
                            format!(
                                "validating RAM keyframe chain for node {:?} boot {boot_count}",
                                manifest.nodes[idx].name
                            )
                        })?;
                    chain.clear();
                }
                chain.push(node_kf);
            }
        }
        for (boot_count, chain) in by_boot {
            falsim_vmm::snapshot::validate_keyframe_chain(&chain, node_ram_pages)
                .with_context(|| {
                    format!(
                        "validating RAM keyframe chain for node {:?} boot {boot_count}",
                        manifest.nodes[idx].name
                    )
                })?;
        }
    }
    Ok(())
}

/// Validates per-boot RAM keyframe chains, page bounds, and VirtIO v2 device
/// topology for current (v4/v7/v8/v9/v10) cluster keyframes against `manifest` (#1422).
pub(crate) fn validate_cluster_keyframe_ram(
    kfs: &[ClusterKeyframe],
    manifest: &ClusterManifest,
) -> Result<()> {
    validate_node_ram_chains(
        kfs,
        manifest,
        |kf| kf.nodes.len(),
        |kf, idx| (kf.nodes[idx].boot_count, kf.nodes[idx].keyframe.as_ref()),
    )?;
    validate_cluster_keyframe_virtio(kfs, manifest)
}

/// Validates that every live keyframe's VirtIO v2 device set agrees with the
/// node's boot manifest (`virtio_devices && virtio_devices_v2` and disk
/// attachment), shared by restore and `falsim gc`.
pub(crate) fn validate_cluster_keyframe_virtio(
    kfs: &[ClusterKeyframe],
    manifest: &ClusterManifest,
) -> Result<()> {
    for (kf_idx, kf) in kfs.iter().enumerate() {
        for (node_idx, (node_kf, node_m)) in kf.nodes.iter().zip(manifest.nodes.iter()).enumerate() {
            let Some(vkf) = node_kf.keyframe.as_ref() else {
                continue;
            };
            if node_m.x86_nested_kvm && !node_m.nested_kvm {
                bail!(
                    "cluster keyframe {kf_idx} node {node_idx} ({:?}) manifest enables \
                     x86_nested_kvm without nested_kvm",
                    node_m.name
                );
            }
            match (node_m.x86_nested_kvm, vkf.nested_state()) {
                (true, Some(ns)) => {
                    falsim_vmm::validate_x86_nested_state(ns).with_context(|| {
                        format!(
                            "cluster keyframe {kf_idx} node {node_idx} ({:?}) invalid x86 nested KVM state",
                            node_m.name
                        )
                    })?;
                }
                (true, None) => {
                    bail!(
                        "cluster keyframe {kf_idx} node {node_idx} ({:?}) is missing required \
                         x86 nested KVM state for an x86_nested_kvm node",
                        node_m.name
                    );
                }
                (false, Some(_)) => {
                    bail!(
                        "cluster keyframe {kf_idx} node {node_idx} ({:?}) contains x86 nested KVM \
                         state while manifest disables x86_nested_kvm",
                        node_m.name
                    );
                }
                (false, None) => {}
            }
            let v = vkf.virtio_state();
            if v.fs.as_ref().and_then(|fs| fs.source_root()).is_some()
                != node_m.spec.job.sources.is_some()
            {
                bail!(
                    "cluster keyframe {kf_idx} node {node_idx} source mounts disagree with manifest"
                );
            }
            v.validate_features(node_m.virtio_fast_path)
                .with_context(|| {
                    format!(
                        "cluster keyframe {kf_idx} node {node_idx} ({:?}) VirtIO features \
                         disagree with manifest virtio_fast_path={}",
                        node_m.name, node_m.virtio_fast_path
                    )
                })?;
            let v2_expected = node_m.virtio_devices && node_m.virtio_devices_v2;
            if !v2_expected {
                if v.has_v2_devices() {
                    bail!(
                        "cluster keyframe {kf_idx} node {node_idx} ({:?}) contains v2 VirtIO \
                         device state while manifest disables virtio_devices_v2",
                        node_m.name
                    );
                }
                continue;
            }
            if v.console.is_none() || v.rng.is_none() {
                bail!(
                    "cluster keyframe {kf_idx} node {node_idx} ({:?}) is missing required \
                     virtio-console/virtio-rng state for a virtio_devices_v2 node",
                    node_m.name
                );
            }
            if v.blk.is_some() != node_kf.disk.is_some() {
                bail!(
                    "cluster keyframe {kf_idx} node {node_idx} ({:?}) virtio-blk presence ({}) \
                     disagrees with node disk presence ({})",
                    node_m.name,
                    v.blk.is_some(),
                    node_kf.disk.is_some()
                );
            }
            if v.root_blk.is_some() != node_m.root_blk {
                bail!(
                    "cluster keyframe {kf_idx} node {node_idx} ({:?}) virtio-root-blk presence ({}) \
                     disagrees with manifest root_blk ({})",
                    node_m.name,
                    v.root_blk.is_some(),
                    node_m.root_blk
                );
            }
        }
    }
    Ok(())
}

/// Validates per-boot RAM keyframe chains and page bounds for legacy v3
/// cluster keyframes against `manifest` (#1422).
#[cfg(test)]
pub(crate) fn validate_v3_cluster_keyframe_ram(
    kfs: &[LegacyClusterKeyframeV3],
    manifest: &ClusterManifest,
) -> Result<()> {
    validate_node_ram_chains(
        kfs,
        manifest,
        |kf| kf.nodes.len(),
        |kf, idx| (kf.nodes[idx].boot_count, kf.nodes[idx].keyframe.as_ref()),
    )
}

pub(crate) struct ClusterAssets {
    pub unused_startups: HashSet<i64>,
    pub sources: falsim_store::PageSet,
    pub hashes: Vec<[u8; 32]>,
    pub images: Vec<PathBuf>,
    pub run_ids: Vec<String>,
}

/// Scans a recorded cluster run directory's `falsim.sqlite` database,
/// validating the manifest, every recorded `keyframe` row (including per-boot
/// RAM chains, VirtIO topology, and page bounds against the manifest), and
/// verifying every referenced non-zero page hash exists in the cluster's local
/// `chunks/` store. Returns all external host image paths referenced by the
/// cluster so `falsim gc` keeps them protected.
pub(crate) fn scan_cluster_dir_assets(dir: &Path) -> Result<ClusterAssets> {
    let db_path = crate::session_db::cluster_db_path(dir);
    let mut db = crate::session_db::SessionDb::open_readonly(&db_path).with_context(|| {
        format!(
            "opening cluster database {} (repair or remove the cluster before running gc)",
            db_path.display()
        )
    })?;
    let primary_manifest = db.read_cluster_manifest().with_context(|| {
        format!(
            "decoding cluster manifest in {} (repair or remove the cluster before running gc)",
            db_path.display()
        )
    })?;
    let mut sources = falsim_store::PageSet::default();
    let mut mark = |key| {
        sources.insert(key);
    };
    let mut runs_by_id: HashMap<String, ClusterManifest> = HashMap::new();
    let mut images = validate_manifest_and_collect_images(&primary_manifest)
        .with_context(|| format!("validating cluster manifest in {}", db_path.display()))?;
    for m in db.list_runs().with_context(|| {
        format!(
            "listing cluster runs in {} (repair or remove the cluster before running gc)",
            db_path.display()
        )
    })? {
        if !m.source_inputs_omitted {
            walk_sources(&db_path, &m, &[], None, &mut mark)?;
        }
        images.extend(
            validate_manifest_and_collect_images(&m)
                .with_context(|| format!("validating run {} in {}", m.id, db_path.display()))?,
        );
        runs_by_id.insert(m.id.as_str().to_string(), m);
    }

    // Snapshot stream IDs below are internal and do not own source caches.
    let run_ids = runs_by_id.keys().cloned().collect();
    let mut unused_startups = HashSet::new();
    if db.session_kind()? == "fork_tree" {
        unused_startups = db.unused_startups()?;
        let mut saved_rows =
            db.load_all_snapshots_by_kind(crate::session_db::SNAPSHOT_KIND_SAVED)?;
        saved_rows.extend(db.load_all_snapshots_by_kind(crate::session_db::SNAPSHOT_KIND_STARTUP)?);
        for saved in saved_rows {
            let snapshot =
                crate::cluster_session::read_tree_snapshot(&mut db, saved.snap_id, &saved.kind)?;
            if unused_startups.contains(&saved.snap_id) {
                continue;
            }
            walk_sources(
                &db_path,
                &snapshot.manifest,
                &snapshot.keyframes,
                None,
                &mut mark,
            )?;
            images.extend(validate_manifest_and_collect_images(&snapshot.manifest)?);
            runs_by_id.insert(
                crate::session_db::snap_stream_id(saved.snap_id),
                snapshot.manifest,
            );
        }
    }
    let unused_streams: HashSet<_> = unused_startups
        .iter()
        .copied()
        .map(crate::session_db::snap_stream_id)
        .collect();
    let rows = db.load_all_snapshots_by_kind(crate::session_db::SNAPSHOT_KIND_KEYFRAME)?;
    let mut grouped: BTreeMap<Option<String>, Vec<DecodedKeyframeFile>> = BTreeMap::new();
    for row in &rows {
        if row
            .run_id
            .as_ref()
            .is_some_and(|id| unused_streams.contains(id))
        {
            continue;
        }
        let kf = parse_keyframe_file(&row.payload).with_context(|| {
            format!(
                "decoding recorded cluster keyframe snap_id={} in {} (repair or remove the cluster before running gc)",
                row.snap_id,
                db_path.display()
            )
        })?;
        grouped.entry(row.run_id.clone()).or_default().push(kf);
    }

    let mut local_hashes = Vec::new();
    for (run_id_opt, decoded) in &grouped {
        let manifest = run_id_opt
            .as_deref()
            .and_then(|rid| runs_by_id.get(rid))
            .unwrap_or(&primary_manifest);
        if !decoded.is_empty() {
            validate_node_ram_chains(
                decoded,
                manifest,
                |kf| match kf {
                    DecodedKeyframeFile::Current(c) => c.nodes.len(),
                    DecodedKeyframeFile::LegacyV3(c) => c.nodes.len(),
                },
                |kf, idx| match kf {
                    DecodedKeyframeFile::Current(c) => {
                        (c.nodes[idx].boot_count, c.nodes[idx].keyframe.as_ref())
                    }
                    DecodedKeyframeFile::LegacyV3(c) => {
                        (c.nodes[idx].boot_count, c.nodes[idx].keyframe.as_ref())
                    }
                },
            )
            .with_context(|| {
                format!(
                    "validating recorded cluster keyframes in {} (repair or remove the cluster before running gc)",
                    db_path.display()
                )
            })?;
        }
        for kf in decoded {
            match kf {
                DecodedKeyframeFile::Current(c) => {
                    walk_sources(&db_path, manifest, std::slice::from_ref(c), None, &mut mark)?;
                    validate_cluster_keyframe_virtio(std::slice::from_ref(c), manifest)
                        .with_context(|| {
                            format!(
                                "validating recorded cluster VirtIO topology in {} (repair or remove the cluster before running gc)",
                                db_path.display()
                            )
                        })?;
                    collect_keyframe_live_assets(c, &mut local_hashes, &mut images)?;
                }
                DecodedKeyframeFile::LegacyV3(c) => {
                    collect_v3_keyframe_live_assets(c, &mut local_hashes);
                }
            }
        }
    }
    let (warm_hashes, warm_images) = crate::explore::scan_warm_roots(dir)?;
    local_hashes.extend(warm_hashes);
    images.extend(warm_images);
    local_hashes.extend(db.blob_chunk_hashes()?);
    crate::session_db::verify_pages_present_in_chunks_dir(
        &local_hashes,
        &crate::session_db::cluster_chunks_dir(dir),
    )?;
    Ok(ClusterAssets {
        unused_startups,
        sources,
        hashes: local_hashes,
        images,
        run_ids,
    })
}

fn validate_manifest_node_root_fields(
    label: &str,
    manifest_root_blk: bool,
    job_root_blk: bool,
    has_image: bool,
) -> Result<()> {
    if manifest_root_blk != job_root_blk {
        bail!(
            "cluster node {label} manifest root_blk ({manifest_root_blk}) disagrees with spec.job.root_blk ({job_root_blk})"
        );
    }
    if manifest_root_blk && !has_image {
        bail!("cluster node {label} manifest enables root_blk without spec.image");
    }
    Ok(())
}

fn validate_manifest_node_root(node: &ClusterNodeManifest) -> Result<()> {
    if node.source_inputs.is_some() != node.spec.job.sources.is_some() {
        bail!("inconsistent VirtioFS input root for {:?}", node.name);
    }
    let label = format!("{:?}", node.name);
    validate_manifest_node_root_fields(
        &label,
        node.root_blk,
        node.spec.job.root_blk,
        node.spec.image.is_some(),
    )
}

/// Validates the pure-data manifest invariants enforced by
/// [`config_from_manifest`] (format version, network config JSON, `stop_when`,
/// per-node `role`, memory bounds, and `(disk_image, disk_image_hash)` pairs)
/// and returns every image path (`spec.image`, `spec.layers` and `disk_image`)
/// named by `manifest`.
pub(crate) fn validate_manifest_and_collect_images(
    manifest: &ClusterManifest,
) -> Result<Vec<PathBuf>> {
    check_cluster_manifest_version(manifest.version)?;
    let _: NetSwitchConfig = serde_json::from_value(manifest.network_json.clone())
        .context("decoding cluster network configuration from manifest")?;
    parse_stop_when(Some(&manifest.stop_when), false)?;
    let _ = manifest_node_ram_pages(manifest)?;
    let mut images = Vec::new();
    for node in &manifest.nodes {
        parse_role(Some(&node.role))?;
        validate_manifest_node_root(node)?;
        anyhow::ensure!(
            node.spec.job.layers as usize == node.spec.layers.len(),
            "layer count mismatch for node {:?}",
            node.name
        );
        images.extend(node.spec.layers.iter().map(|l| l.path.clone()));
        if let Some(img) = &node.spec.image {
            images.push(img.clone());
        }
        let label = format!("{:?}", node.name);
        if let Some((disk_img, _)) = validate_manifest_disk_image_pair(
            &label,
            node.disk_image.as_deref(),
            node.disk_image_hash.as_deref(),
        )? {
            images.push(disk_img.to_path_buf());
        }
    }
    Ok(images)
}

/// Collects every non-zero content-addressed page hash (guest RAM and disk
/// blocks) and `disk.base_image` path referenced by a v4/v7 [`ClusterKeyframe`],
/// enforcing the same structural invariants as
/// [`falsim_vmm::disk::VirtualDisk::from_snapshot`] via [`validate_keyframe`] (#1207).
pub(crate) fn collect_keyframe_live_assets(
    ckf: &ClusterKeyframe,
    hashes: &mut Vec<[u8; 32]>,
    images: &mut Vec<PathBuf>,
) -> Result<()> {
    validate_keyframe(ckf)?;
    for node in &ckf.nodes {
        if let Some(kf) = &node.keyframe {
            hashes.extend(
                kf.pages
                    .iter()
                    .map(|&(_, h)| h)
                    .filter(|h| *h != falsim_vmm::snapshot::ZERO_PAGE),
            );
        }
        if let Some(disk) = &node.disk {
            if let Some(base) = &disk.base_image {
                images.push(base.clone());
            }
            hashes.extend(disk.referenced_hashes());
        }
    }
    Ok(())
}

/// Collects every non-zero guest RAM page hash referenced by a legacy v3
/// [`LegacyClusterKeyframeV3`] (v3 disk blocks were stored inline).
pub(crate) fn collect_v3_keyframe_live_assets(
    ckf: &LegacyClusterKeyframeV3,
    hashes: &mut Vec<[u8; 32]>,
) {
    for node in &ckf.nodes {
        if let Some(kf) = &node.keyframe {
            hashes.extend(
                kf.pages
                    .iter()
                    .map(|&(_, h)| h)
                    .filter(|h| *h != falsim_vmm::snapshot::ZERO_PAGE),
            );
        }
    }
}

/// Extracts every non-zero content-addressed page hash (guest RAM and disk
/// blocks) and every `disk.base_image` path referenced by a `.ckf` file,
/// sharing [`parse_keyframe_file`] with restore so `falsim gc` validates
/// identically and fails closed on corrupt or unsupported keyframes.
#[cfg(test)]
pub(crate) fn decode_keyframe_live_assets(bytes: &[u8]) -> Result<(Vec<[u8; 32]>, Vec<PathBuf>)> {
    let mut hashes = Vec::new();
    let mut images = Vec::new();
    match parse_keyframe_file(bytes)? {
        DecodedKeyframeFile::Current(ckf) => {
            collect_keyframe_live_assets(&ckf, &mut hashes, &mut images)?;
        }
        DecodedKeyframeFile::LegacyV3(ckf) => {
            collect_v3_keyframe_live_assets(&ckf, &mut hashes);
        }
    }
    Ok((hashes, images))
}

/// Prepared, deterministic cluster ready to boot and execute.
#[derive(Clone, Debug)]
pub struct PreparedCluster {
    pub id: RunId,
    pub manifest: ClusterManifest,
    pub cluster_config: ClusterConfig,
}

/// Reusable prepared cluster template for high-throughput schedule/seed
/// exploration (`check_cluster`). Resolves root images, Nix closures, `initrd`
/// bytes, and job archives once up front so each trial only updates RNG seeds,
/// schedules, and fault-window settings in memory.
#[derive(Clone, Debug)]
pub struct PreparedClusterTemplate {
    base: PreparedCluster,
    base_latency_ns: u64,
    base_jitter_ns: u64,
    spec_nemesis: Option<NemesisConfig>,
    default_nemesis: NemesisConfig,
}

impl PreparedClusterTemplate {
    /// Prepares a reusable template once from `spec_file`.
    pub fn prepare(
        home: &Home,
        guest: &Guest,
        spec_file: &ClusterSpecFile,
        spec_dir: &Path,
        spec_source: &str,
        base_opts: &ClusterRunOptions,
    ) -> Result<Self> {
        let mut init_opts = base_opts.clone();
        init_opts.schedule = 0;
        init_opts.nemesis_enabled = false;
        let base = prepare_cluster(home, guest, spec_file, spec_dir, spec_source, &init_opts)?;

        let base_latency_ns = spec_file
            .network
            .latency_us
            .map(|us| us * 1_000)
            .or_else(|| spec_file.network.latency_ms.map(|ms| ms * 1_000_000))
            .unwrap_or(DEFAULT_LATENCY_NS);
        let base_jitter_ns = spec_file
            .network
            .jitter_us
            .map(|us| us * 1_000)
            .or_else(|| spec_file.network.jitter_ms.map(|ms| ms * 1_000_000))
            .unwrap_or(0);

        let name_to_idx: HashMap<&str, usize> = base
            .manifest
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.name.as_str(), i))
            .collect();
        let eligible_service_nodes: Vec<usize> = base
            .cluster_config
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.role == NodeRole::Service)
            .map(|(i, _)| i)
            .collect();
        let spec_nemesis = if let Some(n) = &spec_file.nemesis {
            let mut protected = std::collections::BTreeSet::new();
            for pname in &n.protect_nodes {
                let &idx = name_to_idx.get(pname.as_str()).with_context(|| {
                    format!("nemesis.protect_nodes references unknown node {pname:?}")
                })?;
                protected.insert(idx);
            }
            let eligible_nodes: Vec<usize> = eligible_service_nodes
                .iter()
                .copied()
                .filter(|i| !protected.contains(i))
                .collect();
            Some(NemesisConfig {
                tick_ns: n.tick_ms.saturating_mul(1_000_000).max(1_000_000),
                partition_prob_ppm: n.partition_prob_ppm,
                heal_prob_ppm: n.heal_prob_ppm,
                crash_prob_ppm: n.crash_prob_ppm,
                restart_prob_ppm: n.restart_prob_ppm,
                replace_prob_ppm: n.replace_prob_ppm,
                max_crashed: n.max_crashed,
                eligible_nodes,
                clog_prob_ppm: n.clog_prob_ppm,
                pause_prob_ppm: n.pause_prob_ppm,
                asymmetric_partition_prob_ppm: n.asymmetric_partition_prob_ppm,
                clock_step_prob_ppm: n.clock_step_prob_ppm,
                max_clock_step_ns: n.max_clock_step_ms.saturating_mul(1_000_000),
                clock_drift_prob_ppm: n.clock_drift_prob_ppm,
                max_clock_drift_ppm: n.max_clock_drift_ppm,
                disk_stall_prob_ppm: n.disk_stall_prob_ppm,
                max_disk_stall_ns: n.max_disk_stall_ms.saturating_mul(1_000_000),
                disk_error_prob_ppm: n.disk_error_prob_ppm,
                max_disk_error_ns: n.max_disk_error_ms.saturating_mul(1_000_000),
                disk_error_io_ppm: n.disk_error_io_ppm,
            })
        } else {
            None
        };
        let default_nemesis = NemesisConfig {
            tick_ns: 100_000_000,
            partition_prob_ppm: 100_000,
            heal_prob_ppm: 250_000,
            crash_prob_ppm: 40_000,
            restart_prob_ppm: 300_000,
            max_crashed: 1,
            eligible_nodes: eligible_service_nodes,
            ..NemesisConfig::default()
        };

        Ok(Self {
            base,
            base_latency_ns,
            base_jitter_ns,
            spec_nemesis,
            default_nemesis,
        })
    }

    /// Prepared base manifest (resolved epoch, node image hashes, and run ID).
    pub fn base_manifest(&self) -> &ClusterManifest {
        &self.base.manifest
    }

    /// Prepared base cluster ID hashing all resolved node specs and images.
    pub fn base_id(&self) -> &RunId {
        &self.base.id
    }

    /// Old minimized OCI reproducers pin one filesystem. Keep the resolved
    /// runtime defaults, rebuild the original job archive and check the
    /// resulting cluster ID against the artifact before starting any VM.
    pub(crate) fn with_legacy_oci_roots(
        mut self,
        inputs: &[crate::explore::ReproducerNodeInput],
    ) -> Result<Self> {
        let manifest = &mut self.base.manifest;
        let config = &mut self.base.cluster_config;
        for ((node, machine), pinned) in manifest.nodes.iter_mut().zip(&mut config.nodes).zip(inputs)
        {
            if node.oci_digest.is_none() || !pinned.lower_hashes.is_empty() {
                continue;
            }
            let (Some(path), Some(hash)) = (&pinned.root_image, &pinned.root_image_hash) else {
                continue;
            };
            let path = Path::new(path);
            if !path.is_file() || crate::image::hash_file(path)? != *hash {
                continue;
            }
            node.spec.image = Some(path.to_owned());
            node.spec.image_hash = Some(hash.clone());
            node.spec.layers.clear();
            node.spec.job.layers = 0;
            let restored = node.spec.config()?;
            machine.config.image = restored.image;
            machine.config.layers = restored.layers;
            machine.config.initrd = restored.initrd;
        }
        manifest.id = compute_cluster_id(
            &manifest.nodes,
            &manifest.network_json,
            config.stop_when,
            config.max_virtual_ns,
            config.slice_ns,
        );
        self.base.id = manifest.id.clone();
        Ok(self)
    }

    fn effective_nemesis(&self, schedule: u64, nemesis_enabled: bool) -> Option<NemesisConfig> {
        if let Some(n) = &self.spec_nemesis {
            if schedule != 0 || nemesis_enabled {
                Some(n.clone())
            } else {
                None
            }
        } else if nemesis_enabled && schedule != 0 {
            Some(self.default_nemesis.clone())
        } else {
            None
        }
    }

    /// Materializes only the [`ClusterConfig`] for an in-memory trial without
    /// rebuilding manifests, hashing IDs, or re-reading `initrd` / images.
    pub fn materialize_config(
        &self,
        seed: u64,
        schedule: u64,
        fault_window: Range<u64>,
        nemesis_enabled: bool,
        buggify_enabled: bool,
        parallel: bool,
    ) -> ClusterConfig {
        let mut cfg = self.base.cluster_config.clone();
        cfg.parallel = parallel;
        cfg.network.seed = mix64(seed ^ schedule.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        cfg.network.jitter_ns = if schedule != 0 && self.base_jitter_ns == 0 {
            self.base_latency_ns / 4
        } else {
            self.base_jitter_ns
        };
        cfg.network.fault_window = fault_window;
        if let Some(end) = cfg.network.recovery_at_ns {
            cfg.network.fault_window.end = cfg.network.fault_window.end.min(end);
        }
        cfg.network.nemesis = self.effective_nemesis(schedule, nemesis_enabled);
        cfg.network.buggify_enabled = buggify_enabled;

        for (idx, (node_cfg, node_manifest)) in cfg
            .nodes
            .iter_mut()
            .zip(self.base.manifest.nodes.iter())
            .enumerate()
        {
            let node_seed = mix64(seed ^ (idx as u64).wrapping_add(1));
            let node_schedule = if schedule == 0 {
                0
            } else {
                mix64(schedule ^ ((idx as u64 + 1).wrapping_mul(0x517c_c1b7_2722_0a95))).max(1)
            };
            let mut spec = node_manifest.spec.clone();
            spec.seed = node_seed;
            spec.schedule = node_schedule;
            node_cfg.config.seed = spec.rng_seed();
            node_cfg.config.schedule = spec.schedule();
            node_cfg.base_seed = node_seed;
        }
        cfg
    }

    /// Materializes a full [`PreparedCluster`] (including manifest & cluster ID)
    /// for recording a run on disk without re-reading `initrd` / images.
    pub fn materialize(
        &self,
        seed: u64,
        schedule: u64,
        fault_window: Range<u64>,
        nemesis_enabled: bool,
        buggify_enabled: bool,
        parallel: bool,
    ) -> Result<PreparedCluster> {
        let cfg = self.materialize_config(
            seed,
            schedule,
            fault_window.clone(),
            nemesis_enabled,
            buggify_enabled,
            parallel,
        );
        let mut manifest = self.base.manifest.clone();
        for (idx, nm) in manifest.nodes.iter_mut().enumerate() {
            nm.spec.seed = mix64(seed ^ (idx as u64).wrapping_add(1));
            nm.spec.schedule = if schedule == 0 {
                0
            } else {
                mix64(schedule ^ ((idx as u64 + 1).wrapping_mul(0x517c_c1b7_2722_0a95))).max(1)
            };
        }
        let network_json = serde_json::to_value(&cfg.network)?;
        let id = compute_cluster_id(
            &manifest.nodes,
            &network_json,
            cfg.stop_when,
            cfg.max_virtual_ns,
            cfg.slice_ns,
        );
        manifest.id = id.clone();
        manifest.seed = seed;
        manifest.schedule = schedule;
        manifest.fault_window_from_ns = fault_window.start;
        manifest.fault_window_until_ns = fault_window.end;
        manifest.network_json = network_json;
        manifest.created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        Ok(PreparedCluster {
            id,
            manifest,
            cluster_config: cfg,
        })
    }
}

fn mix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn parse_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .with_context(|| format!("subnet {cidr:?} must be CIDR like 10.0.0.0/24"))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .with_context(|| format!("invalid subnet IP {ip_str:?}"))?;
    let prefix: u8 = prefix_str
        .parse()
        .with_context(|| format!("invalid subnet prefix {prefix_str:?}"))?;
    if prefix > 30 {
        bail!("subnet prefix /{prefix} is too narrow for a multi-node cluster");
    }
    Ok((ip, prefix))
}

pub(crate) fn parse_role(s: Option<&str>) -> Result<NodeRole> {
    match s.unwrap_or("service") {
        "service" => Ok(NodeRole::Service),
        "driver" => Ok(NodeRole::Driver),
        other => bail!("unknown node role {other:?}; expected \"service\" or \"driver\""),
    }
}

fn role_str(r: NodeRole) -> &'static str {
    match r {
        NodeRole::Service => "service",
        NodeRole::Driver => "driver",
    }
}

pub(crate) fn parse_stop_when(s: Option<&str>, has_driver: bool) -> Result<StopWhen> {
    match s {
        None => Ok(if has_driver {
            StopWhen::Driver
        } else {
            StopWhen::All
        }),
        Some("all") => Ok(StopWhen::All),
        Some("any") => Ok(StopWhen::Any),
        Some("driver") => Ok(StopWhen::Driver),
        Some(other) => bail!("unknown stop_when {other:?}; expected \"all\", \"any\", or \"driver\""),
    }
}

fn stop_when_str(s: StopWhen) -> &'static str {
    match s {
        StopWhen::All => "all",
        StopWhen::Any => "any",
        StopWhen::Driver => "driver",
    }
}

/// Resolves a node root path (directory, `.erofs`, `.ext4`/`.img`, `.tar`,
/// block device, or `nbd+unix://` URI) into `(image_path, identity_hash, use_root_blk)`.
///
/// When `pinned_root_hash` is provided on an immutable image, block device, or
/// `nbd+unix://` URI, Falsim uses that identity directly instead of reading
/// every byte upfront so lazily-paged CladeFS snapshots never trigger a full
/// download before boot.
fn resolve_root_image(
    home: &Home,
    root: &Path,
    pinned_root_hash: Option<&str>,
) -> Result<(PathBuf, String, bool)> {
    let pinned = pinned_root_hash
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if falsim_vmm::ro_block::is_cladefs_snap_uri(root) {
        bail!(
            "root {} uses a cladefs-snap:// URI, which requires Hotbed L0 resolution \
             (pass --backend hotbed or run via `hotbed falsim`)",
            root.display()
        );
    }

    if falsim_vmm::ro_block::is_nbd_unix_uri(root) {
        let raw = root
            .to_str()
            .with_context(|| format!("non-UTF-8 NBD root URI {}", root.display()))?;
        let _ = falsim_vmm::ro_block::parse_nbd_unix_uri(raw)?;
        let hash = if let Some(h) = pinned {
            h
        } else {
            let blk = falsim_vmm::ro_block::open_read_only_block(root)?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"falsim-nbd-root-v1:");
            hasher.update(raw.as_bytes());
            hasher.update(b":");
            hasher.update(&blk.len().to_le_bytes());
            format!("nbd:{}", hasher.finalize().to_hex())
        };
        return Ok((root.to_path_buf(), hash, true));
    }

    if falsim_vmm::ro_block::is_block_device(root) {
        let hash = if let Some(h) = pinned {
            h
        } else {
            let blk = falsim_vmm::ro_block::open_read_only_block(root)?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"falsim-blk-root-v1:");
            hasher.update(root.to_string_lossy().as_bytes());
            hasher.update(b":");
            hasher.update(&blk.len().to_le_bytes());
            format!("blk:{}", hasher.finalize().to_hex())
        };
        return Ok((root.to_path_buf(), hash, true));
    }

    if root.is_dir() {
        let key = crate::image::dir_key(root)?;
        let out = home
            .images_for_write()?
            .join(format!("dir-{}.erofs", &key[..32]));
        if !out.exists() {
            let tmp = crate::image::temp_beside(&out);
            crate::image::from_dir(root, &tmp)?;
            crate::image::place(&tmp, &out)?;
        }
        let hash = crate::image::hash_file(&out)?;
        return Ok((out, hash, false));
    }

    let is_erofs_ext = root.extension().is_some_and(|e| e == "erofs");
    let detected = if is_erofs_ext {
        Some(falsim_vmm::ro_block::RootFsKind::Erofs)
    } else {
        falsim_vmm::ro_block::detect_file_fs_magic(root)?
    };
    if detected.is_some() {
        let hash = match pinned {
            Some(h) => h,
            None => crate::image::hash_file(root)?,
        };
        return Ok((root.to_path_buf(), hash, false));
    }

    let key = crate::image::hash_file(root)?;
    let out = home
        .images_for_write()?
        .join(format!("tar-{}.erofs", &key[..32]));
    if !out.exists() {
        let tmp = crate::image::temp_beside(&out);
        crate::image::from_tar(root, &tmp)?;
        crate::image::place(&tmp, &out)?;
    }
    let hash = crate::image::hash_file(&out)?;
    Ok((out, hash, false))
}

/// Resolves Nix installables or `/nix/store/...` paths into a cached EROFS
/// store image in `home` and returns `(image_path, image_hash, bin_dirs)`.
fn resolve_nix_packages(
    home: &Home,
    installables: &[String],
    cache: &mut HashMap<Vec<String>, (PathBuf, String, Vec<String>)>,
) -> Result<(PathBuf, String, Vec<String>)> {
    let mut cache_key = installables.to_vec();
    cache_key.sort();
    cache_key.dedup();
    if let Some(hit) = cache.get(&cache_key) {
        return Ok(hit.clone());
    }

    let (outputs, closure) = crate::nix::packages(installables)?;
    let bins: Vec<String> = outputs
        .iter()
        .map(|o| o.join("bin"))
        .filter(|b| b.is_dir())
        .map(|b| b.display().to_string())
        .collect();

    let key = blake3::hash(
        closure
            .iter()
            .map(|p| p.to_string_lossy())
            .collect::<Vec<_>>()
            .join("\n")
            .as_bytes(),
    )
    .to_hex();
    let out = home
        .images_for_write()?
        .join(format!("nix-{}.erofs", &key[..32]));
    if !out.exists() {
        let tmp = crate::image::temp_beside(&out);
        let store = Path::new(crate::nix::STORE);
        crate::image::from_store_paths(store, &closure, &tmp)?;
        crate::image::place(&tmp, &out)?;
    }
    let hash = crate::image::hash_file(&out)?;
    let resolved = (out, hash, bins);
    cache.insert(cache_key, resolved.clone());
    Ok(resolved)
}

fn merge_packages(cluster_pkgs: &[String], node_pkgs: &[String]) -> Vec<String> {
    let mut merged = Vec::with_capacity(cluster_pkgs.len() + node_pkgs.len());
    for p in cluster_pkgs.iter().chain(node_pkgs.iter()) {
        if !merged.contains(p) {
            merged.push(p.clone());
        }
    }
    merged
}

fn apply_path_env(env: &mut Vec<(String, String)>, extra_bins: &[String]) {
    const DEFAULT_PATH: &str =
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/falsim/tools/bin";
    if let Some((_, val)) = env.iter_mut().find(|(k, _)| k == "PATH") {
        if !extra_bins.is_empty() {
            let prefix = extra_bins.join(":");
            *val = format!("{prefix}:{val}");
        }
    } else if extra_bins.is_empty() {
        env.push(("PATH".into(), DEFAULT_PATH.into()));
    } else {
        env.push(("PATH".into(), format!("{}:{DEFAULT_PATH}", extra_bins.join(":"))));
    }
}

fn parse_env_list(items: &[String]) -> Result<Vec<(String, String)>> {
    items
        .iter()
        .map(|item| {
            let (k, v) = item
                .split_once('=')
                .with_context(|| format!("env entry {item:?} must be KEY=VALUE"))?;
            Ok((k.to_string(), v.to_string()))
        })
        .collect()
}

fn source_bindings(
    n: &falsim_trace::cluster::NodeSpecFile,
    spec_dir: &Path,
) -> Result<Vec<(PathBuf, bool)>> {
    let mut inputs = Vec::new();
    let mut targets: Vec<&Path> = Vec::new();
    if (n.disk_mib.is_some() || n.disk_image.is_some()) && n.disk_mount.as_deref() != Some("") {
        targets.push(Path::new(n.disk_mount.as_deref().unwrap_or("/data")));
    }
    for m in &n.mounts {
        let target = Path::new(&m.target);
        if m.source.as_os_str().is_empty()
            || !target.is_absolute()
            || m.target[1..]
                .split('/')
                .any(|p| matches!(p, "" | "." | "..") || p.contains('\0'))
            || targets
                .iter()
                .any(|p| target.starts_with(p) || p.starts_with(target))
            || n.files
                .iter()
                .any(|f| Path::new(&f.path).starts_with(target) || target.starts_with(&f.path))
            || ["/dev", "/sys", "/proc"]
                .iter()
                .any(|p| target.starts_with(p))
        {
            bail!(
                "node {:?}: invalid or overlapping VirtioFS target {:?}",
                n.name,
                m.target
            );
        }
        targets.push(target);
        let path = spec_dir.join(&m.source);
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("stat {}", path.display()))?;
        anyhow::ensure!(meta.is_file() || meta.is_dir(), "source mount must be a file or directory");
        inputs.push((path, m.read_only));
    }

    Ok(inputs)
}

fn prepare_sources(
    home: &Home,
    n: &falsim_trace::cluster::NodeSpecFile,
    spec_dir: &Path,
    uid: u32,
    gid: u32,
) -> Result<(
    Option<falsim_init::SourceTree>,
    Option<falsim_vmm::source_fs::SourceConfig>,
)> {
    if n.mounts.is_empty() {
        return Ok((None, None));
    }
    let inputs = source_bindings(n, spec_dir)?;
    let dir = crate::cluster_session::recording_dir(home)?;
    let db = crate::session_db::cluster_db_path(&dir);
    crate::session_db::SessionDb::create(&db, "fork_tree")?;
    let config = falsim_vmm::source_fs::SourceConfig::prepare(db, &inputs, uid, gid)?;
    let tree = falsim_init::SourceTree {
        root: config.root,
        mounts: n
            .mounts
            .iter()
            .map(|m| falsim_init::BindMount {
                target: m.target.clone(),
                read_only: m.read_only,
            })
            .collect(),
    };
    Ok((Some(tree), Some(config)))
}

pub(crate) fn sources_match(
    home: &Home,
    spec: &ClusterSpecFile,
    base: &Path,
    saved: &ClusterManifest,
) -> Result<bool> {
    leaf_sources_match(home, spec, base, saved, None)
}

pub(crate) fn leaf_sources_match(
    home: &Home,
    spec: &ClusterSpecFile,
    base: &Path,
    saved: &ClusterManifest,
    checked: Option<&ClusterManifest>,
) -> Result<bool> {
    if spec.nodes.iter().all(|n| n.mounts.is_empty()) {
        return Ok(saved.nodes.iter().all(|n| n.spec.job.sources.is_none()));
    }
    if spec.nodes.len() != saved.nodes.len() {
        return Ok(false);
    }
    for (i, (n, prev)) in spec.nodes.iter().zip(&saved.nodes).enumerate() {
        let job = &prev.spec.job;
        // The root was checked against this exact spec in the same lookup.
        // Only branches that observed more inputs need another host scan.
        if checked.and_then(|m| m.nodes.get(i)).is_some_and(|root| {
            root.name == prev.name
                && root.spec.job.sources == job.sources
                && root.source_inputs == prev.source_inputs
        }) {
            continue;
        }
        if n.name != prev.name {
            return Ok(false);
        }
        match (&job.sources, prev.source_inputs) {
            (None, None) if n.mounts.is_empty() => {}
            (Some(tree), Some(inputs))
                if tree.mounts.len() == n.mounts.len()
                    && tree
                        .mounts
                        .iter()
                        .zip(&n.mounts)
                        .all(|(a, b)| a.target == b.target && a.read_only == b.read_only) =>
            {
                let dir = crate::cluster_session::recording_dir(home)?;
                let source = falsim_vmm::source_fs::SourceConfig::recorded(
                    crate::session_db::cluster_db_path(&dir),
                    tree.root,
                )
                .with_inputs(inputs);
                if !source.matches_mounts(&source_bindings(n, base)?)? {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

pub(crate) fn node_sources_match(
    prev: &ClusterNodeManifest,
    current: Option<&falsim_init::SourceTree>,
    config: Option<&falsim_vmm::source_fs::SourceConfig>,
) -> Result<bool> {
    match (&prev.spec.job.sources, current, config, prev.source_inputs) {
        (None, None, None, None) => Ok(true),
        (Some(saved), Some(current), Some(config), Some(inputs))
            if current.mounts == saved.mounts => config.matches_snapshot(saved.root, inputs),
        _ => Ok(false),
    }
}

type ParsedClusterFaults = (
    Vec<ScheduledFault>,
    BTreeMap<String, Vec<(u64, FaultKind)>>,
    BTreeMap<String, Vec<(u64, FaultKind)>>,
    Option<u64>,
);

fn parse_cluster_faults(
    spec_faults: &[falsim_trace::cluster::FaultSpecFile],
    name_to_idx: &HashMap<String, usize>,
    roles: &[NodeRole],
    max_virtual_ns: Option<u64>,
) -> Result<ParsedClusterFaults> {
    let mut faults = Vec::new();
    let mut signal_faults = BTreeMap::<String, Vec<(u64, FaultKind)>>::new();
    let mut probe_faults = BTreeMap::<String, Vec<(u64, FaultKind)>>::new();
    let mut recovery_at_ns = None;
    for f in spec_faults {
        let at_ns = f.at_ms.saturating_mul(1_000_000);
        if f.after_signal.is_some() && f.after_probe.is_some() {
            bail!("fault cannot specify both after_signal and after_probe");
        }
        let kind = match f.kind.as_str() {
            "recover" => {
                if f.after_signal.is_some()
                    || f.after_probe.is_some()
                    || recovery_at_ns.is_some()
                    || at_ns == 0
                    || max_virtual_ns.is_none_or(|end| at_ns >= end)
                    || !roles.contains(&NodeRole::Driver)
                {
                    bail!("recover requires a driver and a single absolute 0 < at_ms < max_virtual_ms");
                }
                recovery_at_ns = Some(at_ns);
                continue;
            }
            "buggify_on" => FaultKind::SetBuggify { enabled: true },
            "buggify_off" => FaultKind::SetBuggify { enabled: false },
            "pause" | "resume" => {
                let target = f.node.as_ref().context("pause/resume requires a node")?;
                let node = *name_to_idx.get(target).context("unknown pause/resume target")?;
                if f.kind == "pause" { FaultKind::Pause { node } } else { FaultKind::Resume { node } }
            }
            "partition" => {
                let mut groups = Vec::new();
                for g in &f.groups {
                    let mut idxs = Vec::new();
                    for name in g {
                        let &i = name_to_idx.get(name).with_context(|| {
                            format!("partition fault references unknown node {name:?}")
                        })?;
                        idxs.push(i);
                    }
                    groups.push(idxs);
                }
                FaultKind::Partition { groups }
            }
            "asymmetric_partition" => {
                let mut blocked = Vec::new();
                for (a, b) in &f.blocked {
                    let &ai = name_to_idx
                        .get(a)
                        .with_context(|| format!("fault references unknown node {a:?}"))?;
                    let &bi = name_to_idx
                        .get(b)
                        .with_context(|| format!("fault references unknown node {b:?}"))?;
                    blocked.push((ai, bi));
                }
                FaultKind::AsymmetricPartition { blocked }
            }
            "heal" => FaultKind::Heal,
            "crash" => {
                let name = f
                    .node
                    .as_deref()
                    .context("crash fault requires `node = \"...\"`")?;
                let &i = name_to_idx
                    .get(name)
                    .with_context(|| format!("crash fault references unknown node {name:?}"))?;
                FaultKind::Crash { node: i }
            }
            "restart" => {
                let name = f
                    .node
                    .as_deref()
                    .context("restart fault requires `node = \"...\"`")?;
                let &i = name_to_idx
                    .get(name)
                    .with_context(|| format!("restart fault references unknown node {name:?}"))?;
                FaultKind::Restart { node: i }
            }
            "replace_node" => {
                let name = f
                    .node
                    .as_deref()
                    .context("replace_node fault requires `node = \"...\"`")?;
                let &i = name_to_idx.get(name).with_context(|| {
                    format!("replace_node fault references unknown node {name:?}")
                })?;
                FaultKind::ReplaceNode { node: i }
            }
            "stall_disk" => {
                let name = f
                    .node
                    .as_deref()
                    .context("stall_disk fault requires `node = \"...\"`")?;
                let &i = name_to_idx
                    .get(name)
                    .with_context(|| format!("stall_disk fault references unknown node {name:?}"))?;
                let until_ms = f
                    .until_ms
                    .context("stall_disk fault requires `until_ms = ...`")?;
                FaultKind::StallDisk {
                    node: i,
                    until_ns: until_ms.saturating_mul(1_000_000),
                }
            }
            "unstall_disk" => {
                let name = f
                    .node
                    .as_deref()
                    .context("unstall_disk fault requires `node = \"...\"`")?;
                let &i = name_to_idx.get(name).with_context(|| {
                    format!("unstall_disk fault references unknown node {name:?}")
                })?;
                FaultKind::UnstallDisk { node: i }
            }
            "set_disk_error" => {
                let name = f
                    .node
                    .as_deref()
                    .context("set_disk_error fault requires `node = \"...\"`")?;
                let &i = name_to_idx.get(name).with_context(|| {
                    format!("set_disk_error fault references unknown node {name:?}")
                })?;
                let io_error_ppm = f.io_error_ppm.unwrap_or(1_000_000);
                let until_ns = f
                    .until_ms
                    .map_or(u64::MAX, |ms| ms.saturating_mul(1_000_000));
                FaultKind::SetDiskError {
                    node: i,
                    io_error_ppm,
                    until_ns,
                }
            }
            other => bail!("unknown fault kind {other:?}"),
        };
        if let Some(name) = &f.after_signal {
            if name.trim().is_empty() || f.until_ms.is_some_and(|end| end <= f.at_ms) {
                bail!("after_signal needs a nonempty signal and until_ms greater than at_ms");
            }
            signal_faults.entry(name.clone()).or_default().push((at_ns, kind));
            continue;
        }
        if let Some(name) = &f.after_probe {
            if name.trim().is_empty() || f.until_ms.is_some_and(|end| end <= f.at_ms) {
                bail!("after_probe needs a nonempty probe name and until_ms greater than at_ms");
            }
            probe_faults.entry(name.clone()).or_default().push((at_ns, kind));
            continue;
        }
        faults.push(ScheduledFault {
            at_ns,
            at_step: None,
            kind,
        });
    }
    Ok((faults, signal_faults, probe_faults, recovery_at_ns))
}

/// Resolves a [`ClusterSpecFile`] into a deterministic [`PreparedCluster`].
pub fn prepare_cluster(
    home: &Home,
    guest: &Guest,
    spec_file: &ClusterSpecFile,
    spec_dir: &Path,
    spec_source: &str,
    opts: &ClusterRunOptions,
) -> Result<PreparedCluster> {
    if spec_file.nodes.is_empty() {
        bail!("cluster spec {:?} defines no nodes", spec_file.name);
    }

    let subnet = spec_file
        .network
        .subnet
        .as_deref()
        .unwrap_or("10.0.0.0/24");
    let (base_ip, prefix_len) = parse_cidr(subnet)?;
    let base_ip_u32 = u32::from(base_ip);

    // 1. Resolve unique names, IPs, MACs, roles, and /etc/hosts table.
    let mut name_to_idx: HashMap<String, usize> = HashMap::new();
    let mut resolved_ips: Vec<String> = Vec::with_capacity(spec_file.nodes.len());
    let mut hosts: Vec<(String, String)> = Vec::with_capacity(spec_file.nodes.len());
    let mut roles: Vec<NodeRole> = Vec::with_capacity(spec_file.nodes.len());

    for (idx, n) in spec_file.nodes.iter().enumerate() {
        if n.name.is_empty()
            || !n
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!(
                "invalid node name {:?}; use ASCII letters, digits, '-' or '_'",
                n.name
            );
        }
        if name_to_idx.insert(n.name.clone(), idx).is_some() {
            bail!("duplicate node name {:?}", n.name);
        }
        if n.command.is_empty() && n.image.is_none() && n.entrypoint.as_deref().is_none_or(<[String]>::is_empty) {
            bail!("node {:?} has an empty command", n.name);
        }
        let ip = match &n.ip {
            Some(ip) => {
                let _: Ipv4Addr = ip
                    .parse()
                    .with_context(|| format!("invalid IPv4 {ip:?} on node {}", n.name))?;
                ip.clone()
            }
            None => Ipv4Addr::from(base_ip_u32 + (idx as u32) + 1).to_string(),
        };
        hosts.push((ip.clone(), n.name.clone()));
        for alias in &n.aliases {
            let trimmed = alias.trim();
            if trimmed.is_empty() {
                continue;
            }
            validate_hosts_entry_name(&n.name, "alias", trimmed)?;
            if trimmed != n.name {
                hosts.push((ip.clone(), trimmed.to_string()));
            }
        }
        resolved_ips.push(ip);
        roles.push(parse_role(n.role.as_deref())?);
    }

    let has_driver = roles.contains(&NodeRole::Driver);
    let stop_when = parse_stop_when(spec_file.stop_when.as_deref(), has_driver)?;
    let epoch = opts.epoch.unwrap_or_else(default_epoch);
    let extras = falsim_vmm::extras_for(opts.cpu)?;
    let default_mem = opts
        .mem_mib_override
        .or(spec_file.mem_mib)
        .unwrap_or(DEFAULT_CLUSTER_MEM_MIB);
    let default_cores = opts
        .cores_override
        .or(spec_file.cores)
        .unwrap_or(DEFAULT_CORES);
    let max_virtual_ns = opts
        .max_virtual_ms_override
        .or(spec_file.max_virtual_ms)
        .or(Some(DEFAULT_MAX_VIRTUAL_MS))
        .map(|ms| ms.saturating_mul(1_000_000));
    let slice_ns = spec_file
        .slice_us
        .map_or(DEFAULT_SLICE_NS, |us| us.saturating_mul(1_000));

    // 2. Build network & fault config.
    let latency_ns = spec_file
        .network
        .latency_us
        .map(|us| us * 1_000)
        .or_else(|| spec_file.network.latency_ms.map(|ms| ms * 1_000_000))
        .unwrap_or(DEFAULT_LATENCY_NS);
    let jitter_ns = spec_file
        .network
        .jitter_us
        .map(|us| us * 1_000)
        .or_else(|| spec_file.network.jitter_ms.map(|ms| ms * 1_000_000))
        .unwrap_or(0);
    // When schedule != 0 and no explicit jitter was set, introduce mild deterministic
    // jitter (25% of base latency) so schedule exploration reorders packets too!
    let effective_jitter_ns = opts.jitter_ns.unwrap_or(if opts.schedule != 0 && jitter_ns == 0 {
        latency_ns / 4
    } else {
        jitter_ns
    });

    let mut links = Vec::new();
    for l in &spec_file.network.links {
        let &from = name_to_idx
            .get(&l.from)
            .with_context(|| format!("link references unknown node {:?}", l.from))?;
        let &to = name_to_idx
            .get(&l.to)
            .with_context(|| format!("link references unknown node {:?}", l.to))?;
        links.push(LinkOverride {
            from,
            to,
            latency_ns: l
                .latency_us
                .map(|us| us * 1_000)
                .or_else(|| l.latency_ms.map(|ms| ms * 1_000_000)),
            jitter_ns: l
                .jitter_us
                .map(|us| us * 1_000)
                .or_else(|| l.jitter_ms.map(|ms| ms * 1_000_000)),
            drop_ppm: l.drop_ppm,
            duplicate_ppm: None,
        });
    }
    for l in &opts.link_overrides {
        if l.from >= spec_file.nodes.len() || l.to >= spec_file.nodes.len() {
            bail!(
                "link override ({} -> {}) references out-of-range node index",
                l.from,
                l.to
            );
        }
        if let Some(existing) = links.iter_mut().find(|e| e.from == l.from && e.to == l.to) {
            *existing = l.clone();
        } else {
            links.push(l.clone());
        }
    }

    let (faults, signal_faults, probe_faults, recovery_at_ns) =
        parse_cluster_faults(&spec_file.faults, &name_to_idx, &roles, max_virtual_ns)?;

    let eligible_service_nodes: Vec<usize> = roles
        .iter()
        .enumerate()
        .filter(|(_, r)| **r == NodeRole::Service)
        .map(|(i, _)| i)
        .collect();
    let nemesis = if let Some(n) = &spec_file.nemesis {
        if opts.schedule != 0 || opts.nemesis_enabled {
            let mut protected = std::collections::BTreeSet::new();
            for pname in &n.protect_nodes {
                let &idx = name_to_idx.get(pname).with_context(|| {
                    format!("nemesis.protect_nodes references unknown node {pname:?}")
                })?;
                protected.insert(idx);
            }
            let eligible_nodes: Vec<usize> = eligible_service_nodes
                .iter()
                .copied()
                .filter(|i| !protected.contains(i))
                .collect();
            Some(NemesisConfig {
                tick_ns: n.tick_ms.saturating_mul(1_000_000).max(1_000_000),
                partition_prob_ppm: n.partition_prob_ppm,
                heal_prob_ppm: n.heal_prob_ppm,
                crash_prob_ppm: n.crash_prob_ppm,
                restart_prob_ppm: n.restart_prob_ppm,
                replace_prob_ppm: n.replace_prob_ppm,
                max_crashed: n.max_crashed,
                eligible_nodes,
                clog_prob_ppm: n.clog_prob_ppm,
                pause_prob_ppm: n.pause_prob_ppm,
                asymmetric_partition_prob_ppm: n.asymmetric_partition_prob_ppm,
                clock_step_prob_ppm: n.clock_step_prob_ppm,
                max_clock_step_ns: n.max_clock_step_ms.saturating_mul(1_000_000),
                clock_drift_prob_ppm: n.clock_drift_prob_ppm,
                max_clock_drift_ppm: n.max_clock_drift_ppm,
                disk_stall_prob_ppm: n.disk_stall_prob_ppm,
                max_disk_stall_ns: n.max_disk_stall_ms.saturating_mul(1_000_000),
                disk_error_prob_ppm: n.disk_error_prob_ppm,
                max_disk_error_ns: n.max_disk_error_ms.saturating_mul(1_000_000),
                disk_error_io_ppm: n.disk_error_io_ppm,
            })
        } else {
            None
        }
    } else if opts.nemesis_enabled && opts.schedule != 0 {
        // Default nemesis profile when `--nemesis` is passed on CLI without a `[nemesis]` block.
        Some(NemesisConfig {
            tick_ns: 100_000_000,
            partition_prob_ppm: 100_000,
            heal_prob_ppm: 250_000,
            crash_prob_ppm: 40_000,
            restart_prob_ppm: 300_000,
            max_crashed: 1,
            eligible_nodes: eligible_service_nodes,
            ..NemesisConfig::default()
        })
    } else {
        None
    };

    let mut control_nodes: Vec<falsim_vmm::control::ControlNodeMeta> =
        Vec::with_capacity(spec_file.nodes.len());
    for (idx, n) in spec_file.nodes.iter().enumerate() {
        control_nodes.push(falsim_vmm::control::ControlNodeMeta {
            name: n.name.clone(),
            ip: resolved_ips[idx].clone(),
            zone: n.zone.clone(),
            rack: n.rack.clone(),
            dc: n.dc.clone(),
        });
    }
    // Reserve the last usable host IP in the subnet (e.g. 10.0.0.254 for /24)
    // for the switch-resident `http://falsim` coordinator endpoint unless a
    // user explicitly assigned that exact IP to a node.
    let host_mask: u32 = if prefix_len == 0 {
        u32::MAX
    } else {
        !0u32 >> prefix_len
    };
    let network_u32 = base_ip_u32 & !host_mask;
    let candidate_ctrl_ip = Ipv4Addr::from((network_u32 | host_mask).saturating_sub(1));
    let candidate_ctrl_str = candidate_ctrl_ip.to_string();
    let control_ip = if !resolved_ips.iter().any(|ip| ip == &candidate_ctrl_str) {
        hosts.push((
            candidate_ctrl_str,
            falsim_vmm::control::CONTROL_HOST.to_string(),
        ));
        Some(candidate_ctrl_ip.octets())
    } else {
        None
    };

    let effective_sched_fuzz_ppm = opts.sched_fuzz_ppm.unwrap_or(spec_file.sched_fuzz_ppm);
    if effective_sched_fuzz_ppm > 1_000_000 {
        bail!(
            "sched_fuzz_ppm ({effective_sched_fuzz_ppm}) must be in 0..=1_000_000"
        );
    }
    let switch_seed = mix64(opts.seed ^ opts.schedule.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let net_config = NetSwitchConfig {
        recovery_at_ns,
        signal_faults,
        probe_faults,
        point_probes: Vec::new(),
        node_count: spec_file.nodes.len(),
        latency_ns,
        jitter_ns: effective_jitter_ns,
        drop_ppm: spec_file.network.drop_ppm.unwrap_or(0),
        duplicate_ppm: spec_file.network.duplicate_ppm.unwrap_or(0),
        seed: switch_seed,
        fault_window: opts.fault_window_from_ns..opts.fault_window_until_ns,
        links,
        faults,
        nemesis,
        control_ip,
        control_nodes,
        buggify_enabled: opts.buggify_enabled,
        edge_pause_ppm: 0,
        edge_pause_adaptive: false,
        sched_fuzz_ppm: effective_sched_fuzz_ppm,
    };

    // 3. Build each node's Spec + Config.
    let mut node_manifests = Vec::with_capacity(spec_file.nodes.len());
    let mut node_configs = Vec::with_capacity(spec_file.nodes.len());
    let mut nix_cache: HashMap<Vec<String>, (PathBuf, String, Vec<String>)> = HashMap::new();
    let mut oci_cache: HashMap<
        (Option<falsim_trace::cluster::DockerBuildSpec>, Option<String>),
        crate::oci::ResolvedOciImage,
    > = HashMap::new();
    let oci_arch = crate::oci::default_guest_arch();

    for (idx, n) in spec_file.nodes.iter().enumerate() {
        let mac = mac_for_node(idx);
        let merged_pkgs = merge_packages(&spec_file.packages, &n.packages);
        let has_oci = n.image.is_some() || n.build.is_some();
        let root_sources = usize::from(n.root.is_some())
            + usize::from(has_oci)
            + usize::from(!merged_pkgs.is_empty());
        if root_sources > 1 {
            bail!(
                "node {:?} can specify at most one of `image`/`build`, `root`, or Nix `packages`",
                n.name
            );
        }
        let mut oci_digest = None;
        let mut layers = Vec::new();
        let mut oci_config: Option<crate::oci::OciImageConfig> = None;
        let (image, image_hash, root_kind, nix_bins, root_blk) = if has_oci {
            let cache_key = (n.build.clone(), n.image.clone());
            let resolved = if let Some(cached) = oci_cache.get(&cache_key) {
                cached.clone()
            } else {
                let r = crate::oci::resolve_node_oci_source(
                    home,
                    n.image.as_deref(),
                    n.build.as_ref(),
                    spec_dir,
                    oci_arch,
                )
                .with_context(|| {
                    let src = n
                        .image
                        .as_deref()
                        .unwrap_or_else(|| {
                            n.build
                                .as_ref()
                                .and_then(|b| b.context.to_str())
                                .unwrap_or(".")
                        });
                    format!("resolving OCI image/build {src:?} for node {:?}", n.name)
                })?;
                oci_cache.insert(cache_key, r.clone());
                r
            };
            oci_digest = Some(resolved.digest);
            layers = resolved.layers;
            oci_config = Some(resolved.config);
            (
                Some(resolved.image_path),
                Some(resolved.image_hash),
                Root::Image,
                Vec::new(),
                false,
            )
        } else if !merged_pkgs.is_empty() {
            let (img, hash, bins) = resolve_nix_packages(home, &merged_pkgs, &mut nix_cache)?;
            (Some(img), Some(hash), Root::Store, bins, false)
        } else if let Some(p) = &n.root {
            let resolved = if falsim_vmm::ro_block::is_root_uri(p) || p.is_absolute() {
                p.clone()
            } else {
                spec_dir.join(p)
            };
            let (img, hash, use_root_blk) =
                resolve_root_image(home, &resolved, n.root_hash.as_deref())?;
            (Some(img), Some(hash), Root::Image, Vec::new(), use_root_blk)
        } else {
            (None, None, Root::Initramfs, Vec::new(), false)
        };
        let user_env = parse_env_list(&n.env)?;
        let (argv, mut env, cwd, uid, gid) = if let Some(oci_cfg) = &oci_config {
            let merged = crate::oci::merge_oci_runtime_defaults(
                oci_cfg,
                n.entrypoint.as_deref(),
                &n.command,
                &user_env,
                n.cwd.as_deref(),
                n.uid,
                n.gid,
            )
            .with_context(|| format!("resolving runtime defaults for node {:?}", n.name))?;
            (
                merged.argv,
                merged.env,
                merged.cwd,
                merged.uid,
                merged.gid,
            )
        } else {
            let mut argv = Vec::new();
            if let Some(ep) = &n.entrypoint {
                argv.extend(ep.iter().cloned());
            }
            argv.extend(n.command.iter().cloned());
            if argv.is_empty() {
                bail!("node {:?} has an empty command", n.name);
            }
            let default_cwd = if root_kind == Root::Store {
                crate::nix::BUILD_DIR
            } else {
                "/"
            };
            (
                argv,
                user_env,
                n.cwd.clone().unwrap_or_else(|| default_cwd.into()),
                n.uid.unwrap_or(0),
                n.gid.unwrap_or(0),
            )
        };
        apply_path_env(&mut env, &nix_bins);
        let files: Vec<JobFile> = n
            .files
            .iter()
            .map(|f| JobFile {
                path: f.path.clone(),
                contents: f.contents.clone(),
                mode: f.mode,
            })
            .collect();
        let mut node_hosts = hosts.clone();
        for raw_host in &n.extra_hosts {
            let (host, ip) = parse_extra_host_entry(&n.name, raw_host)?;
            node_hosts.push((ip, host));
        }
        let mut merged_ebpf = spec_file.ebpf.clone();
        merged_ebpf.extend(n.ebpf.iter().cloned());
        let ebpf_cache = home.ebpf_cache();
        let ebpf_objects = crate::ebpf::compile_specs(&merged_ebpf, &ebpf_cache)
            .with_context(|| format!("compiling eBPF programs for node {:?}", n.name))?;
        let job_ebpf: Vec<falsim_init::JobEbpf> = ebpf_objects
            .iter()
            .map(|o| falsim_init::JobEbpf {
                name: o.name.clone(),
                path: o.path.clone(),
                track_procs: o.track_procs.clone(),
            })
            .collect();
        let (sources, source_config) = prepare_sources(home, n, spec_dir, uid, gid)?;
        let job = Job {
            program: None,
            argv,
            env,
            cwd,
            uid,
            gid,
            hostname: n.name.clone(),
            root: root_kind,
            files,
            sources,
            outputs: Vec::new(),
            output: Output::Plain,
            sandbox: Sandbox::Shared,
            layers: layers.len().try_into()?,
            boot: None,
            net: Some(NetConfig {
                interface: "eth0".into(),
                ip: resolved_ips[idx].clone(),
                prefix_len,
                gateway: None,
                hosts: node_hosts,
            }),
            disk_mount: if n.disk_mib.is_some() || n.disk_image.is_some() {
                match n.disk_mount.as_deref() {
                    Some("") => None,
                    Some(m) => Some(m.to_string()),
                    None => Some("/data".into()),
                }
            } else {
                None
            },
            root_blk,
            ebpf: job_ebpf,
        };

        let (resolved_disk_image, disk_image_hash_bytes, disk_image_hash) = match &n.disk_image {
            Some(raw) => {
                let path = if raw.is_absolute() {
                    raw.clone()
                } else {
                    spec_dir.join(raw)
                };
                if !path.is_file() {
                    bail!(
                        "node {:?} disk_image {} does not exist or is not a regular file",
                        n.name,
                        path.display()
                    );
                }
                let canonical = fs::canonicalize(&path).with_context(|| {
                    format!(
                        "canonicalizing node {:?} disk_image {}",
                        n.name,
                        path.display()
                    )
                })?;
                let hash = falsim_vmm::disk::hash_file(&canonical)?;
                let hex = blake3::Hash::from(hash).to_hex().to_string();
                (Some(canonical), Some(hash), Some(hex))
            }
            None => (None, None, None),
        };

        let node_seed = mix64(opts.seed ^ (idx as u64).wrapping_add(1));
        let node_schedule = if opts.schedule == 0 {
            0
        } else {
            mix64(opts.schedule ^ ((idx as u64 + 1).wrapping_mul(0x517c_c1b7_2722_0a95))).max(1)
        };
        let spec = Spec {
            kernel: guest.kernel.clone(),
            initrd: guest.initrd.clone(),
            kernel_debug: guest.kernel_debug.clone(),
            image,
            image_hash,
            layers,
            mem_mib: n.mem_mib.unwrap_or(default_mem),
            cores: n.cores.unwrap_or(default_cores),
            seed: node_seed,
            epoch,
            quantum: DEFAULT_QUANTUM,
            schedule: node_schedule,
            schedule_from: 0,
            schedule_until: u64::MAX,
            stall_max: StallMax::default(),
            inherited_schedules: Vec::new(),
            reseeds: Vec::new(),
            cpu: opts.cpu,
            clock: opts.clock,
            preemption: Preemption::AtExits,
            extras,
            virtio_devices: false,
            cmdline: BASE_CMDLINE.to_string(),
            job,
            ebpf_objects,
        };
        let skew_ns = n.clock_skew_ms.saturating_mul(1_000_000);
        let x86_nested_kvm = cfg!(target_arch = "x86_64") && n.nested_kvm;
        let has_raw_unmounted_disk =
            (n.disk_mib.is_some() || n.disk_image.is_some()) && n.disk_mount.as_deref() == Some("");
        node_manifests.push(ClusterNodeManifest {
            source_inputs: spec.job.sources.as_ref().map(|tree| tree.root),
            oci_digest,
            command: None,
            name: n.name.clone(),
            ip: resolved_ips[idx].clone(),
            mac,
            role: role_str(roles[idx]).to_string(),
            zone: n.zone.clone(),
            rack: n.rack.clone(),
            dc: n.dc.clone(),
            clock_skew_ns: skew_ns,
            clock_drift_ppm: n.clock_drift_ppm,
            display: n.display,
            display_width: n.display_width,
            display_height: n.display_height,
            disk_mib: n.disk_mib,
            disk_image: resolved_disk_image,
            disk_image_hash,
            disk_mount: n.disk_mount.clone(),
            nested_kvm: n.nested_kvm,
            x86_nested_kvm,
            x86_nested_phys_bits: (x86_nested_kvm && opts.cpu != CpuModel::Host)
                .then_some(falsim_vmm::X86_NESTED_PHYS_BITS),
            // Every new cluster node has a coverage region: its probes,
            // BUGGIFY sites and sanitizer counters are what exploration reads.
            coverage: true,
            virtio_devices: true,
            virtio_devices_v2: true,
            fast_cluster_exits: opts.clock == ClockSource::Exits,
            virtio_fast_path: true,
            fast_restart: opts.fast_restart.unwrap_or_else(fast_restart_enabled)
                && !has_raw_unmounted_disk,
            root_blk,
            spec,
        });
        let mut cfg = node_machine_config(
            home,
            node_manifests.last().expect("pushed above"),
            disk_image_hash_bytes,
            effective_sched_fuzz_ppm,
        )?;
        cfg.sources = source_config;
        node_configs.push(ClusterNodeConfig {
            name: n.name.clone(),
            config: cfg,
            role: roles[idx],
            clock_skew_ns: skew_ns,
            clock_drift_ppm: n.clock_drift_ppm,
            base_seed: node_seed,
        });
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if node_manifests.iter().any(|n| n.x86_nested_kvm) {
        let kvm = falsim_vmm::kvm::open()?;
        falsim_vmm::cpu::check_nested(&kvm, opts.cpu)?;
    }

    let mut cluster_config = ClusterConfig {
        nodes: node_configs,
        network: net_config,
        stop_when,
        max_virtual_ns,
        stop_at_step: None,
        slice_ns,
        parallel: cluster_parallel_enabled(),
    };

    if let Some(at) = recovery_at_ns {
        if cluster_config.network.faults.iter().any(|f| f.at_ns >= at) {
            bail!("scripted faults must precede recovery");
        }
        crate::explore::schedule_recovery(&mut cluster_config, at);
    }
    let network_json = serde_json::to_value(&cluster_config.network)?;
    let id = compute_cluster_id(&node_manifests, &network_json, stop_when, max_virtual_ns, slice_ns);
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();

    let manifest = ClusterManifest {
        source_inputs_omitted: false,
        version: CLUSTER_MANIFEST_VERSION,
        id: id.clone(),
        name: spec_file.name.clone(),
        created,
        spec_source: spec_source.to_string(),
        seed: opts.seed,
        schedule: opts.schedule,
        fault_window_from_ns: opts.fault_window_from_ns,
        fault_window_until_ns: opts.fault_window_until_ns,
        epoch,
        cpu: opts.cpu,
        clock: opts.clock,
        stop_when: stop_when_str(stop_when).to_string(),
        max_virtual_ns,
        stop_at_step: None,
        slice_ns,
        network_json,
        nodes: node_manifests,
        parent: opts.parent.clone(),
        outcome: None,
        verdict: ClusterVerdict::Unfinished,
        trace_hash: None,
        probes: BTreeMap::new(),
        buggify_sites: BTreeMap::new(),
        explore_branch: None,
        recorded_by: crate::VERSION.to_string(),
    };

    Ok(PreparedCluster {
        id,
        manifest,
        cluster_config,
    })
}

pub(crate) fn compute_cluster_id(
    nodes: &[ClusterNodeManifest],
    network_json: &serde_json::Value,
    stop_when: StopWhen,
    max_virtual_ns: Option<u64>,
    slice_ns: u64,
) -> RunId {
    let mut hasher = blake3::Hasher::new();
    let mut boot_files = HashMap::new();
    for n in nodes {
        if n.spec.job.sources.is_some() {
            hasher.update(b"virtiofs-sources-v2");
            if let Some(root) = n.source_inputs {
                hasher.update(&root);
            }
        }
        if n.command.is_some() {
            hasher.update(b"command-v1");
        }
        hasher.update(n.name.as_bytes());
        hasher.update(n.ip.as_bytes());
        hasher.update(&n.mac);
        hasher.update(n.role.as_bytes());
        hasher.update(&n.clock_skew_ns.to_le_bytes());
        hasher.update(&n.clock_drift_ppm.to_le_bytes());
        if n.display {
            hasher.update(b"fb");
            hasher.update(
                &n.display_width
                    .unwrap_or(falsim_vmm::pv::FB_DEFAULT_WIDTH)
                    .to_le_bytes(),
            );
            hasher.update(
                &n.display_height
                    .unwrap_or(falsim_vmm::pv::FB_DEFAULT_HEIGHT)
                    .to_le_bytes(),
            );
        }
        if n.disk_mib.is_some() || n.disk_image.is_some() {
            hasher.update(b"disk");
            if let Some(mib) = n.disk_mib {
                hasher.update(&mib.to_le_bytes());
            }
            if let Some(img) = &n.disk_image {
                hasher.update(img.to_string_lossy().as_bytes());
            }
            if let Some(h) = &n.disk_image_hash {
                hasher.update(h.as_bytes());
            }
            if let Some(m) = &n.disk_mount {
                hasher.update(m.as_bytes());
            }
        }
        if n.coverage {
            hasher.update(b"coverage=1");
        }
        if n.nested_kvm {
            hasher.update(b"nested_kvm=1");
        }
        if n.x86_nested_kvm {
            hasher.update(b"x86_nested_kvm=1");
        }
        if let Some(bits) = n.x86_nested_phys_bits {
            hasher.update(b"x86_nested_phys_bits=");
            hasher.update(&[bits]);
        }
        if n.virtio_devices {
            hasher.update(b"virtio_devices=1");
        }
        if n.virtio_devices_v2 {
            hasher.update(b"virtio_devices_v2=1");
        }
        if n.fast_cluster_exits {
            hasher.update(b"fast_cluster_exits=1");
        }
        if n.virtio_fast_path {
            hasher.update(b"virtio_fast_path=1");
        }
        if n.fast_restart {
            hasher.update(b"fast_restart=1");
        }
        if n.root_blk {
            hasher.update(b"root_blk=1");
        }
        hasher.update(crate::run::spec_id(&n.spec, &mut boot_files).as_bytes());
    }
    hasher.update(network_json.to_string().as_bytes());
    hasher.update(stop_when_str(stop_when).as_bytes());
    if let Some(m) = max_virtual_ns {
        hasher.update(&m.to_le_bytes());
    }
    hasher.update(&slice_ns.to_le_bytes());
    let hex = hasher.finalize().to_hex();
    RunId::of_hash(&hex).expect("BLAKE3 hex is longer than RunId")
}

/// Computes a stable cache identity digest for `prepared` that hashes every
/// resolved simulation input (kernel, initrd, root EROFS/tar/dir/OCI/Nix image,
/// disk image, options, network/fault config, and keyframes) while normalizing
/// VirtioFS `sources.root` so `sources_match` can validate only demanded pre-fork
/// files on cache lookup without prematurely invalidating un-read mounts.
///
/// Returns `None` (bypassing automatic cache reuse fail-closed) when any node
/// uses an unpinned block device or NBD/URI root without an explicit `root_hash`.
pub fn test_cache_identity(
    spec_file: &ClusterSpecFile,
    prepared: &PreparedCluster,
    keyframes: Keyframes,
    salt: Option<&str>,
) -> Option<String> {
    for (node_spec, node_manifest) in spec_file.nodes.iter().zip(&prepared.manifest.nodes) {
        let has_pin = node_spec
            .root_hash
            .as_deref()
            .is_some_and(|h| !h.trim().is_empty());
        let unpinned_remote_or_blk = !has_pin
            && (node_manifest.root_blk
                || node_manifest
                    .spec
                    .image_hash
                    .as_deref()
                    .is_some_and(|h| h.starts_with("uri:") || h.starts_with("blk:")));
        if unpinned_remote_or_blk {
            return None;
        }
    }
    let mut nodes = prepared.manifest.nodes.clone();
    for n in &mut nodes {
        n.source_inputs = None;
        if let Some(ref mut src) = n.spec.job.sources {
            src.root = [0u8; 32];
        }
    }
    let stop_when =
        parse_stop_when(Some(&prepared.manifest.stop_when), false).unwrap_or(StopWhen::Driver);
    let base_id = compute_cluster_id(
        &nodes,
        &prepared.manifest.network_json,
        stop_when,
        prepared.manifest.max_virtual_ns,
        prepared.manifest.slice_ns,
    );
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"falsim-test-cache-v3");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(&[0]);
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(&[0]);
    hasher.update(base_id.as_str().as_bytes());
    hasher.update(&[u8::from(keyframes == Keyframes::Take)]);
    for n in &nodes {
        if let Some(ref digest) = n.oci_digest {
            hasher.update(b"oci:");
            hasher.update(digest.as_bytes());
            hasher.update(&[0]);
        }
    }
    if let Some(s) = salt {
        hasher.update(b"salt:");
        hasher.update(s.as_bytes());
    }
    let digest = hasher.finalize().to_hex();
    let slug = if prepared.manifest.name.is_empty() {
        "suite"
    } else {
        prepared.manifest.name.as_str()
    };
    Some(format!("{slug}-{}", &digest[..16]))
}

/// Verifies that a node's base `disk_image` still matches its recorded BLAKE3
/// digest and returns the parsed 32-byte digest so `VirtualDisk::open` also
/// validates the exact open file descriptor attached to the guest.
fn verify_and_parse_disk_image_hash(
    node_name: &str,
    disk_image: Option<&Path>,
    expected_hex: Option<&str>,
) -> Result<Option<[u8; 32]>> {
    let label = format!("{node_name:?}");
    let Some((img, expected_bytes)) =
        validate_manifest_disk_image_pair(&label, disk_image, expected_hex)?
    else {
        return Ok(None);
    };
    let actual = falsim_vmm::disk::hash_file(img)?;
    if actual != expected_bytes {
        bail!(
            "node {:?} base disk image {} changed on disk (expected {}, got {})",
            node_name,
            img.display(),
            blake3::Hash::from(expected_bytes).to_hex(),
            blake3::Hash::from(actual).to_hex()
        );
    }
    Ok(Some(expected_bytes))
}

/// A node's machine as its manifest describes it. A node recorded before
/// coverage regions existed has none, so it keeps the memory map it was
/// recorded with.
fn node_machine_config(
    home: &Home,
    n: &ClusterNodeManifest,
    preverified_disk_hash: Option<[u8; 32]>,
    sched_fuzz_ppm: u32,
) -> Result<falsim_vmm::Config> {
    let mut cfg = n.spec.config()?;
    cfg.net =
        (n.command.is_none() || n.spec.job.net.is_some()).then_some(NetDeviceConfig { mac: n.mac });
    cfg.fb = n.display.then(|| FramebufferConfig {
        width: n.display_width.unwrap_or(falsim_vmm::pv::FB_DEFAULT_WIDTH),
        height: n.display_height.unwrap_or(falsim_vmm::pv::FB_DEFAULT_HEIGHT),
    });
    let disk_image_hash = match preverified_disk_hash {
        Some(hash) => Some(hash),
        None => verify_and_parse_disk_image_hash(
            &n.name,
            n.disk_image.as_deref(),
            n.disk_image_hash.as_deref(),
        )?,
    };
    cfg.disk_mib = n.disk_mib;
    cfg.disk_image = n.disk_image.clone();
    cfg.disk_image_hash = disk_image_hash;
    cfg.disk_dir = Some(home.disks());
    #[cfg(target_arch = "x86_64")]
    {
        if n.x86_nested_kvm && !n.nested_kvm {
            bail!(
                "node {:?} manifest enables x86_nested_kvm without nested_kvm",
                n.name
            );
        }
        cfg.nested_kvm = n.nested_kvm && n.x86_nested_kvm;
        cfg.x86_nested_phys_bits = n.x86_nested_phys_bits;
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        cfg.nested_kvm = n.nested_kvm;
    }
    cfg.coverage = n.coverage;
    cfg.virtio_devices = n.virtio_devices;
    cfg.virtio_devices_v2 = n.virtio_devices_v2;
    cfg.fast_cluster_exits = n.fast_cluster_exits;
    cfg.virtio_fast_path = n.virtio_fast_path;
    cfg.fast_restart = n.fast_restart;
    cfg.sched_fuzz_ppm = sched_fuzz_ppm;
    Ok(cfg)
}

pub(crate) fn visit_sources(
    db: &Path,
    manifest: &ClusterManifest,
    frames: &[ClusterKeyframe],
    destination: Option<&Path>,
) -> Result<()> {
    let out = destination
        .map(|path| falsim_store::source::Objects::open(path, true))
        .transpose()?;
    walk_sources(db, manifest, frames, out.as_ref(), |_| {})
}

fn walk_sources(
    db: &Path,
    manifest: &ClusterManifest,
    frames: &[ClusterKeyframe],
    destination: Option<&falsim_store::source::Objects>,
    mut mark: impl FnMut([u8; 32]),
) -> Result<()> {
    for_each_source(db, manifest, frames, |source, roots, ro| {
        source.visit(roots, ro, destination, &mut mark)
    })
}

pub(crate) fn check_source_roots(
    db: &Path,
    manifest: &ClusterManifest,
    frames: &[ClusterKeyframe],
) -> Result<()> {
    for_each_source(db, manifest, frames, |source, roots, ro| {
        source.check_roots(roots, ro)
    })
}

fn for_each_source(
    db: &Path,
    manifest: &ClusterManifest,
    frames: &[ClusterKeyframe],
    mut visit: impl FnMut(
        falsim_vmm::source_fs::SourceConfig,
        &std::collections::BTreeSet<falsim_store::Hash>,
        &[bool],
    ) -> Result<()>,
) -> Result<()> {
    for (i, node) in manifest.nodes.iter().enumerate() {
        if let Some(tree) = &node.spec.job.sources {
            let roots = frames
                .iter()
                .filter_map(|frame| {
                    frame
                        .nodes
                        .get(i)?
                        .keyframe
                        .as_ref()?
                        .virtio_state()
                        .fs
                        .as_ref()?
                        .source_root()
                })
                .collect();
            let read_only: Vec<_> = tree.mounts.iter().map(|m| m.read_only).collect();
            let source = falsim_vmm::source_fs::SourceConfig::recorded(db.to_owned(), tree.root)
                .with_inputs(node.source_inputs.context("missing VirtioFS input root")?);
            visit(source, &roots, &read_only)?;
        }
    }
    Ok(())
}

/// Rebuilds a [`ClusterConfig`] from a persisted [`ClusterManifest`].
pub fn config_from_manifest(home: &Home, manifest: &ClusterManifest) -> Result<ClusterConfig> {
    config_from_recording(
        home,
        manifest,
        &crate::cluster_session::recording_dir(home)?,
    )
}

pub(crate) fn config_from_recording(
    home: &Home,
    manifest: &ClusterManifest,
    dir: &Path,
) -> Result<ClusterConfig> {
    if manifest.source_inputs_omitted {
        bail!("this trace-only import has no mounted inputs for replay");
    }
    check_cluster_manifest_version(manifest.version)?;
    let network: NetSwitchConfig = serde_json::from_value(manifest.network_json.clone())
        .context("decoding cluster network configuration from manifest")?;
    if network.sched_fuzz_ppm > 1_000_000 {
        bail!(
            "manifest network.sched_fuzz_ppm ({}) must be in 0..=1_000_000",
            network.sched_fuzz_ppm
        );
    }
    let stop_when = parse_stop_when(Some(&manifest.stop_when), false)?;
    let mut nodes = Vec::with_capacity(manifest.nodes.len());
    for n in &manifest.nodes {
        validate_manifest_node_root(n)?;
        let mut cfg = node_machine_config(home, n, None, network.sched_fuzz_ppm)?;
        if let Some(tree) = &n.spec.job.sources {
            let source = falsim_vmm::source_fs::SourceConfig::recorded(
                crate::session_db::cluster_db_path(dir),
                tree.root,
            )
            .with_inputs(n.source_inputs.context("missing VirtioFS input root")?);
            cfg.sources = Some(source);
        }
        nodes.push(ClusterNodeConfig {
            name: n.name.clone(),
            config: cfg,
            role: parse_role(Some(&n.role))?,
            clock_skew_ns: n.clock_skew_ns,
            clock_drift_ppm: n.clock_drift_ppm,
            base_seed: n.spec.seed,
        });
    }
    Ok(ClusterConfig {
        nodes,
        network,
        stop_when,
        max_virtual_ns: manifest
            .outcome
            .as_ref()
            .filter(|_| manifest.stop_at_step.is_some())
            .map(|outcome| outcome.cluster_ns)
            .or(manifest.max_virtual_ns),
        stop_at_step: manifest.stop_at_step,
        slice_ns: manifest.slice_ns,
        parallel: cluster_parallel_enabled(),
    })
}

/// Validates a hostname or alias written into `/etc/hosts` so whitespace,
/// comments (`#`), or newlines cannot inject extra hosts entries.
fn validate_hosts_entry_name(node: &str, kind: &str, name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("node {node:?} {kind} must not be empty");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        bail!(
            "node {node:?} {kind} {name:?} contains invalid `/etc/hosts` characters \
             (allowed: ASCII letters, digits, `-`, `.`, `_`)"
        );
    }
    Ok(())
}

/// Parses and validates a single `HOST:IP` or `HOST=IP` `extra_hosts` entry.
fn parse_extra_host_entry(node: &str, raw_host: &str) -> Result<(String, String)> {
    let Some((h, ip_str)) = raw_host
        .split_once(':')
        .or_else(|| raw_host.split_once('='))
    else {
        bail!(
            "node {node:?} extra_hosts entry {raw_host:?} must be formatted as `HOST:IP` or `HOST=IP`"
        );
    };
    let host = h.trim();
    let ip_trimmed = ip_str.trim();
    validate_hosts_entry_name(node, "extra_hosts hostname", host)?;
    if ip_trimmed.eq_ignore_ascii_case("host-gateway") {
        bail!(
            "node {node:?} extra_hosts entry {raw_host:?}: Docker `host-gateway` is not \
             supported in isolated deterministic clusters"
        );
    }
    if ip_trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        bail!(
            "node {node:?} extra_hosts entry {raw_host:?}: IPv6 address {ip_trimmed:?} is \
             not supported (Falsim virtual network is IPv4-only)"
        );
    }
    let _: Ipv4Addr = ip_trimmed.parse().with_context(|| {
        format!("node {node:?} extra_hosts entry {raw_host:?} has invalid IPv4 {ip_trimmed:?}")
    })?;
    Ok((host.to_string(), ip_trimmed.to_string()))
}

/// Maximum buffered bytes without a newline in live echo
/// before forcing a flush (keeps `\r` progress bars live and bounds RAM).
const ECHO_LINE_LIMIT: usize = 16 * 1024;

/// Appends `chunk` to a live-echo line buffer and emits every complete
/// newline-delimited line in a single O(n) pass. If the trailing partial line
/// exceeds [`ECHO_LINE_LIMIT`], flushes it immediately so memory stays bounded.
pub(crate) fn push_echo_chunk(buf: &mut String, chunk: &str, mut emit: impl FnMut(&str)) {
    buf.push_str(chunk);
    let mut start = 0usize;
    while let Some(rel) = buf[start..].find('\n') {
        let end = start + rel;
        emit(buf[start..end].trim_end_matches('\r'));
        start = end + 1;
    }
    if start > 0 {
        buf.drain(..start);
    }
    if buf.len() >= ECHO_LINE_LIMIT {
        emit(buf.trim_end_matches('\r'));
        buf.clear();
    }
}

/// Flushes any trailing partial line remaining in a live-echo buffer.
pub(crate) fn flush_echo_buf(buf: &mut String, mut emit: impl FnMut(&str)) {
    if !buf.is_empty() {
        emit(buf.trim_end_matches('\r'));
        buf.clear();
    }
}

/// A recorded multi-node cluster run on disk.
#[derive(Clone, Debug)]
pub struct ClusterRun {
    pub dir: PathBuf,
    pub manifest: ClusterManifest,
}

impl ClusterRun {
    /// Opens a cluster run directory backed by `falsim.sqlite`.
    pub fn open(dir: &Path) -> Result<ClusterRun> {
        let db_path = crate::session_db::cluster_db_path(dir);
        let mut db = crate::session_db::SessionDb::open_readonly(&db_path)?;
        let manifest = if db.session_kind()? == "fork_tree" {
            match db.list_runs()?.into_iter().next() {
                Some(manifest) => manifest,
                None => db.read_cluster_manifest()?,
            }
        } else {
            db.read_cluster_manifest()?
        };
        Ok(ClusterRun {
            dir: dir.to_path_buf(),
            manifest,
        })
    }

    /// Lists all cluster runs in `home`, newest first (including every leaf
    /// recorded inside shared fork-tree directories).
    pub fn list(home: &Home) -> Result<Vec<ClusterRun>> {
        let mut runs = Vec::new();
        let entries = match fs::read_dir(home.clusters()) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(runs),
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let entry = entry?;
            if entry.file_name() == ".staging" {
                continue;
            }
            if entry.file_type()?.is_dir() {
                let dir = entry.path();
                if home.entry_dir().is_some_and(|selected| selected != dir) {
                    continue;
                }
                let db_path = crate::session_db::cluster_db_path(&dir);
                if let Ok(mut db) = crate::session_db::SessionDb::open_readonly(&db_path)
                    && let Ok(manifests) = db.list_runs()
                {
                    for manifest in manifests {
                        runs.push(ClusterRun {
                            dir: dir.clone(),
                            manifest,
                        });
                    }
                }
            }
        }
        // SQLite orders equal timestamps by run id within each entry point.
        // Break ties across stores independently of read_dir iteration order.
        runs.sort_by(|a, b| {
            b.manifest
                .created
                .cmp(&a.manifest.created)
                .then_with(|| a.dir.cmp(&b.dir))
        });
        Ok(runs)
    }

    /// Finds a recording by id, prefix, name, `@N`, or directory path.
    pub fn find(home: &Home, query: &str) -> Result<ClusterRun> {
        let path = Path::new(query);
        if crate::session_db::has_cluster_db(path) {
            return ClusterRun::open(&path.canonicalize()?);
        }
        let mut runs = Self::list(home)?;
        let index = Self::index(&runs, query).map_err(|error| {
            let root = home.clusters();
            let searched = home.entry_dir().unwrap_or(&root);
            anyhow::anyhow!("{error} (searched {})", searched.display())
        })?;
        Ok(runs.swap_remove(index))
    }

    fn index(runs: &[Self], query: &str) -> Result<usize> {
        crate::run::select_recording(runs, query, |r| (r.manifest.id.as_str(), &r.manifest.name))
    }

    /// Resolve a batch against a single listing, so concurrent recordings
    /// cannot change the meaning of @N between arguments.
    pub(crate) fn selected<'a>(runs: &'a [Self], query: &str) -> Result<&'a Self> {
        let path = Path::new(query);
        if crate::session_db::has_cluster_db(path) {
            let dir = path.canonicalize()?;
            return runs
                .iter()
                .find(|run| run.dir == dir)
                .with_context(|| format!("no recording in this project at {query:?}"));
        }
        Ok(&runs[Self::index(runs, query)?])
    }

    /// A name may itself contain a colon (for example an image tag).
    /// Prefer a complete name to the RUN:NODE shorthand.
    pub fn find_node<'a>(
        home: &Home,
        query: &'a str,
        node: Option<&'a str>,
    ) -> Result<(Self, Option<&'a str>)> {
        if let Some((id, name)) = query.rsplit_once(':')
            && !id.is_empty()
            && !name.is_empty()
            && !crate::session_db::has_cluster_db(Path::new(query))
        {
            let mut runs = Self::list(home)?;
            if let Some(i) = runs.iter().position(|r| r.manifest.name == query) {
                return Ok((runs.swap_remove(i), node));
            }
            if node.is_some() {
                bail!("supply the node only once");
            }
            return Ok((Self::selected(&runs, id)?.clone(), Some(name)));
        }
        Ok((Self::find(home, query)?, node))
    }

    /// Only command jobs have the inputs for reproducing a command line
    /// and for step-based schedule changes.
    pub fn is_command(&self) -> bool {
        matches!(self.manifest.nodes.as_slice(), [node] if node.command.is_some())
    }

    /// Omitting the selector is unambiguous only for a single node.
    pub fn resolve_node_name<'a>(&'a self, name: &'a str) -> Result<&'a str> {
        if !name.is_empty() {
            return Ok(name);
        }
        let [node] = self.manifest.nodes.as_slice() else {
            bail!(
                "cluster {} has {} nodes, specify --node",
                self.manifest.id,
                self.manifest.nodes.len()
            );
        };
        Ok(&node.name)
    }

    /// Opens one node's standard [`Run`] view backed directly by this cluster's
    /// `falsim.sqlite` database (so `falsim log`, `events`, `ps`, `threads`
    /// read it directly without per-node files on disk).
    pub fn node_run(&self, node_name: &str) -> Result<Run> {
        let node_name = self.resolve_node_name(node_name)?;
        let Some((idx, nm)) = self
            .manifest
            .nodes
            .iter()
            .enumerate()
            .find(|(_, n)| n.name == node_name)
        else {
            let names: Vec<&str> = self.manifest.nodes.iter().map(|n| n.name.as_str()).collect();
            bail!(
                "cluster {} has no node {node_name:?} (nodes: {})",
                self.manifest.id,
                names.join(", ")
            );
        };
        let node_outcome = self
            .manifest
            .outcome
            .as_ref()
            .and_then(|o| o.nodes.get(idx).map(|nr| (o.wall_ms, nr)));
        let node_manifest = Manifest {
            version: MANIFEST_VERSION,
            id: self.manifest.id.clone(),
            name: if self.manifest.nodes.len() == 1 {
                self.manifest.name.clone()
            } else {
                format!("{}/{}", self.manifest.name, nm.name)
            },
            created: self.manifest.created,
            source: nm
                .command
                .as_ref()
                .map(|c| c.source.clone())
                .unwrap_or_else(|| Source::Image {
                    oci_digest: nm.oci_digest.clone(),
                    root: nm
                        .spec
                        .image
                        .as_ref()
                        .map_or_else(|| "initramfs".into(), |p| p.display().to_string()),
                }),
            spec: nm.spec.clone(),
            parent: nm.command.as_ref().and_then(|c| c.parent.clone()),
            shared_keyframes: None,
            outcome: node_outcome.map(|(wall_ms, nr)| RunOutcome {
                stop: nm
                    .command
                    .as_ref()
                    .and_then(|c| c.stop.clone())
                    .unwrap_or(TraceStop::PoweredOff),
                step: nr.steps,
                virtual_ns: nr.local_ns,
                status: nr.status,
                wall_ms,
            }),
            verdict: node_outcome
                .map(|(_, nr)| nr.verdict.clone())
                .unwrap_or(Verdict::Unfinished),
            trace_hash: self.manifest.trace_hash.clone(),
            first_difference: nm.command.as_ref().and_then(|c| c.first_difference),
            recorded_by: self.manifest.recorded_by.clone(),
        };
        Ok(Run::from_cluster_node(
            self.dir.clone(),
            self.manifest.id.as_str().to_string(),
            idx,
            node_manifest,
        ))
    }

    /// Reads all recorded [`NetEvent`]s from `falsim.sqlite`.
    pub fn net_events(&self) -> Result<Vec<NetEvent>> {
        let mut db = crate::session_db::SessionDb::open_readonly(&crate::session_db::cluster_db_path(
            &self.dir,
        ))?;
        db.load_net_events(self.manifest.id.as_str())
    }

    /// Evaluates native Rust LTL properties offline over this recorded cluster
    /// run by merge-sorting every node's trace and `network.bin` events into
    /// the shared streaming [`falsim_trace::ltl::LtlMonitor`].
    ///
    /// Recorded guest events carry the node's own clock. Fails if that differs
    /// from cluster time, because events of different nodes then have no known
    /// order. That happens when a node has clock skew or drift, or was restarted,
    /// replaced or had its clock adjusted. Check such runs with a guest monitor.
    pub fn evaluate_ltl(
        &self,
        properties: Vec<falsim_trace::ltl::LtlProperty>,
        stop_on_first_violation: bool,
    ) -> Result<Vec<falsim_trace::ltl::LtlPropertyResult>> {
        let mut node_runs = Vec::with_capacity(self.manifest.nodes.len());
        for nm in &self.manifest.nodes {
            node_runs.push((nm.name.clone(), self.node_run(&nm.name)?));
        }
        let mut node_traces = Vec::with_capacity(node_runs.len());
        for (name, run) in &node_runs {
            node_traces.push((name.clone(), run.trace()?));
        }
        let net_events = self.net_events()?;
        if let Some(node) = node_off_cluster_time(&self.manifest.nodes, &net_events) {
            bail!(
                "cannot evaluate LTL properties offline: the clock of node {node:?} did not follow cluster time (skew, drift, clock fault, restart or replacement)"
            );
        }
        Ok(falsim_trace::ltl::LtlMonitor::offline_evaluate(
            properties,
            &node_traces,
            &net_events,
            stop_on_first_violation,
        ))
    }

    /// Restores a cluster at the latest recorded keyframe at or before `from_ns`
    /// (or boots from virtual time 0 when `from_ns == 0` or no earlier keyframe
    /// exists).
    fn open_cluster_at(&self, home: &Home, from_ns: u64) -> Result<Cluster> {
        self.open_cluster_at_with_cutoff(home, from_ns, None)
    }

    fn open_cluster_at_with_cutoff(
        &self,
        home: &Home,
        from_ns: u64,
        max_fault_ns: Option<u64>,
    ) -> Result<Cluster> {
        let mut cfg = config_from_recording(home, &self.manifest, &self.dir)?;
        if let Some(cutoff) = max_fault_ns {
            cfg.network.faults.retain(|f| f.at_ns <= cutoff);
            cfg.network.nemesis = None;
        }
        if from_ns > 0
            && let Ok(keyframes) = load_cluster_keyframes(&self.dir, &self.manifest)
            && let Some(idx) = keyframes.iter().rposition(|ckf| ckf.cluster_ns <= from_ns)
            && let Ok(mut db) = crate::session_db::SessionDb::open_readonly(
                &crate::session_db::cluster_db_path(&self.dir),
            )
        {
            let chunks_dir = crate::session_db::cluster_chunks_dir(&self.dir);
            let local_store = if chunks_dir.is_dir() {
                Store::open(&chunks_dir).ok()
            } else {
                None
            };
            let pages = crate::session_db::LayeredPages {
                local: local_store.as_ref(),
                ancestor: None,
            };
            let mut node_traces = Vec::with_capacity(self.manifest.nodes.len());
            let mut traces_ok = true;
            for i in 0..self.manifest.nodes.len() {
                match db.load_node_trace(self.manifest.id.as_str(), i) {
                    Ok(recs) => node_traces.push(recs),
                    Err(_) => {
                        traces_ok = false;
                        break;
                    }
                }
            }
            if traces_ok
                && let Ok(cluster) = Cluster::restore(
                    cfg.clone(),
                    &keyframes[..=idx],
                    &pages,
                    &node_traces,
                    DirtyLog::Off,
                )
            {
                return Ok(cluster);
            }
        }
        Cluster::boot(cfg, DirtyLog::Off)
    }

    /// Replays this cluster run (from the nearest keyframe at or before
    /// `from_ms`, or from boot) and writes every raw transmitted Ethernet
    /// frame in `[from_ms, to_ms]` as a standard nanosecond-resolution `.pcap`
    /// (`LINKTYPE_ETHERNET`) readable by Wireshark, `tshark`, and `tcpdump`.
    pub fn export_pcap(
        &self,
        home: &Home,
        out: &mut dyn Write,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        node_filter: Option<&str>,
    ) -> Result<PcapStats> {
        let _read_lease = crate::cluster_session::lock_cluster_read(home, self.manifest.id.as_str())?;
        let from_ns = from_ms.map_or(0, |ms| ms.saturating_mul(1_000_000));
        let to_ns = to_ms.map(|ms| ms.saturating_mul(1_000_000));
        let filter = match node_filter {
            Some(name) => {
                let idx = self
                    .manifest
                    .nodes
                    .iter()
                    .position(|n| n.name == name)
                    .with_context(|| {
                        format!("cluster {} has no node {name:?}", self.manifest.id)
                    })?;
                Some((idx, self.manifest.nodes[idx].mac))
            }
            None => None,
        };

        let epoch_secs = self
            .manifest
            .nodes
            .first()
            .map_or(0, |n| n.spec.epoch);

        let mut cluster = self.open_cluster_at(home, from_ns)?;

        write_pcap_header(out)?;
        let segment_tso4 = self.manifest.nodes.iter().any(|n| n.virtio_fast_path);
        let mut observer = PcapObserver {
            out,
            epoch_secs,
            from_ns,
            to_ns,
            filter,
            segment_tso4,
            packets: 0,
            bytes: 0,
            error: None,
        };
        let _outcome = cluster.run(&mut observer, to_ns, None)?;
        if let Some(err) = observer.error {
            return Err(err);
        }
        observer.out.flush()?;
        Ok(PcapStats {
            packets: observer.packets,
            bytes: observer.bytes,
            from_ns,
            to_ns: to_ns.unwrap_or_else(|| cluster.cluster_ns()),
        })
    }

    /// Replays this cluster run (fast-forwarding from the nearest keyframe at
    /// or before `from_ms`) and samples `node_name`'s paravirtual framebuffer
    /// (`/dev/fb0`) at `opts.fps` virtual frames per second, writing a
    /// deterministic screencast (`.mp4`, `.webm`, `.gif`, `.png`, or `.raw`)
    /// synced to the exact same virtual-time axis as `falsim pcap`.
    pub fn export_video(
        &self,
        home: &Home,
        node_name: &str,
        out_path: &Path,
        opts: &VideoExportOptions,
    ) -> Result<VideoExportStats> {
        if opts.fps == 0 || opts.fps > 120 {
            bail!("fps must be between 1 and 120 (got {})", opts.fps);
        }
        let node_idx = self
            .manifest
            .nodes
            .iter()
            .position(|n| n.name == node_name)
            .with_context(|| {
                let names: Vec<&str> = self
                    .manifest
                    .nodes
                    .iter()
                    .map(|n| n.name.as_str())
                    .collect();
                format!(
                    "cluster {} has no node {node_name:?} (nodes: {})",
                    self.manifest.id,
                    names.join(", ")
                )
            })?;
        let node = &self.manifest.nodes[node_idx];
        if !node.display {
            bail!(
                "node {node_name:?} in cluster {} was recorded without display=true (no /dev/fb0)",
                self.manifest.id
            );
        }

        let width = node
            .display_width
            .unwrap_or(falsim_vmm::pv::FB_DEFAULT_WIDTH);
        let height = node
            .display_height
            .unwrap_or(falsim_vmm::pv::FB_DEFAULT_HEIGHT);
        let from_ns = opts.from_ms.map_or(0, |ms| ms.saturating_mul(1_000_000));
        let end_ns = opts
            .to_ms
            .map(|ms| ms.saturating_mul(1_000_000))
            .or_else(|| self.manifest.outcome.as_ref().map(|o| o.cluster_ns));

        let mut cluster = self.open_cluster_at(home, from_ns)?;
        let mut noop = NoopObserver;
        let mut hid_overlay = if opts.input_overlay {
            let network: NetSwitchConfig =
                serde_json::from_value(self.manifest.network_json.clone())
                    .context("decoding cluster network configuration for HID overlay")?;
            Some(crate::video_overlay::HidOverlay::from_faults(
                &network.faults,
                node_idx,
            ))
        } else {
            None
        };

        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let ext = out_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("mp4")
            .to_ascii_lowercase();
        let single_image = matches!(ext.as_str(), "png" | "bmp" | "ppm" | "jpg" | "jpeg" | "webp");
        let raw_mode = ext == "raw" || ext == "bgr0";

        let mut raw_file: Option<std::io::BufWriter<File>> = None;
        let mut ffmpeg: Option<FfmpegPipe> = None;

        let mut sink_w = width;
        let mut sink_h = height;
        let mut frames = 0u64;
        let mut non_blank_frames = 0u64;
        let mut last_ns = from_ns;
        let mut scratch = Vec::new();

        loop {
            let target_ns = if single_image {
                from_ns
            } else {
                from_ns
                    .saturating_add(frames.saturating_mul(1_000_000_000) / u64::from(opts.fps))
            };
            if !single_image
                && let Some(end) = end_ns
                && target_ns > end
            {
                break;
            }

            let outcome = if target_ns > cluster.cluster_ns() || frames == 0 {
                Some(cluster.run(&mut noop, Some(target_ns), None)?)
            } else {
                None
            };
            last_ns = cluster.cluster_ns();

            let fb = cluster.read_node_framebuffer(node_idx)?;
            let (fw, fh) = match &fb {
                Some((info, pixels)) => {
                    pack_bgr0_frame(info.width, info.height, info.stride, pixels, &mut scratch);
                    if scratch.iter().any(|&b| b != 0) {
                        non_blank_frames += 1;
                    }
                    (info.width, info.height)
                }
                None => {
                    let needed = (sink_w as usize) * (sink_h as usize) * 4;
                    scratch.resize(needed, 0);
                    scratch.fill(0);
                    (sink_w, sink_h)
                }
            };

            if frames == 0 {
                sink_w = fw;
                sink_h = fh;
                if !single_image {
                    if raw_mode {
                        let f = File::create(out_path)
                            .with_context(|| format!("creating {}", out_path.display()))?;
                        raw_file = Some(std::io::BufWriter::new(f));
                    } else {
                        ffmpeg = Some(FfmpegPipe::spawn(
                            out_path, &ext, sink_w, sink_h, opts.fps, false,
                        )?);
                    }
                }
            } else if fw != sink_w || fh != sink_h {
                let needed = (sink_w as usize) * (sink_h as usize) * 4;
                scratch.resize(needed, 0);
            }

            if let Some(overlay) = hid_overlay.as_mut() {
                overlay.draw(&mut scratch, sink_w, sink_h, target_ns);
            }
            if opts.timestamp_overlay {
                crate::video_overlay::draw_timestamp_hud(&mut scratch, sink_w, sink_h, target_ns);
            }

            if single_image {
                write_bgr0_image(out_path, sink_w, sink_h, &scratch)?;
                frames += 1;
                break;
            } else if let Some(f) = raw_file.as_mut() {
                f.write_all(&scratch)?;
            } else if let Some(pipe) = ffmpeg.as_mut() {
                pipe.write_frame(&scratch)?;
            }

            frames += 1;
            if let Some(o) = outcome
                && o.stop != ClusterStop::Paused
            {
                break;
            }
        }

        if let Some(mut f) = raw_file {
            f.flush()?;
        }
        if let Some(pipe) = ffmpeg {
            pipe.finish(out_path)?;
        }

        Ok(VideoExportStats {
            frames,
            width: sink_w,
            height: sink_h,
            fps: opts.fps,
            from_ns,
            to_ns: last_ns,
            non_blank_frames,
        })
    }

    /// Replays this cluster run in one linear pass and builds a low-resolution,
    /// content-deduplicated WebP scrub strip under `clusters/<id>/frames/<node>/`
    /// for instant 60 fps timeline scrubbing.
    pub fn export_frame_strip(
        &self,
        home: &Home,
        node_name: &str,
        fps: u32,
        max_width: u32,
        show_input: bool,
    ) -> Result<crate::frame_strip::FrameStripStats> {
        if fps == 0 || fps > 60 {
            bail!("fps must be between 1 and 60 (got {fps})");
        }
        let node_idx = self
            .manifest
            .nodes
            .iter()
            .position(|n| n.name == node_name)
            .with_context(|| {
                let names: Vec<&str> = self
                    .manifest
                    .nodes
                    .iter()
                    .map(|n| n.name.as_str())
                    .collect();
                format!(
                    "cluster {} has no node {node_name:?} (nodes: {})",
                    self.manifest.id,
                    names.join(", ")
                )
            })?;
        let node = &self.manifest.nodes[node_idx];
        if !node.display {
            bail!(
                "node {node_name:?} in cluster {} was recorded without display=true (no /dev/fb0)",
                self.manifest.id
            );
        }

        let width = node
            .display_width
            .unwrap_or(falsim_vmm::pv::FB_DEFAULT_WIDTH);
        let height = node
            .display_height
            .unwrap_or(falsim_vmm::pv::FB_DEFAULT_HEIGHT);
        let end_ns = self.manifest.outcome.as_ref().map(|o| o.cluster_ns);

        let mut cluster = self.open_cluster_at(home, 0)?;
        let mut noop = NoopObserver;
        let mut hid_overlay = if show_input {
            let network: NetSwitchConfig =
                serde_json::from_value(self.manifest.network_json.clone())
                    .context("decoding cluster network configuration for HID overlay")?;
            Some(crate::video_overlay::HidOverlay::from_faults(
                &network.faults,
                node_idx,
            ))
        } else {
            None
        };

        let mut writer = crate::frame_strip::FrameStripWriter::create(
            &self.dir, node_name, fps, max_width, show_input,
        )?;
        let mut scratch = Vec::new();
        let mut frames = 0u64;

        loop {
            let target_ns = frames.saturating_mul(1_000_000_000) / u64::from(fps);
            if let Some(end) = end_ns
                && target_ns > end
            {
                break;
            }
            let outcome = if target_ns > cluster.cluster_ns() || frames == 0 {
                Some(cluster.run(&mut noop, Some(target_ns), None)?)
            } else {
                None
            };

            let fb = cluster.read_node_framebuffer(node_idx)?;
            let (fw, fh) = match &fb {
                Some((info, pixels)) => {
                    pack_bgr0_frame(info.width, info.height, info.stride, pixels, &mut scratch);
                    (info.width, info.height)
                }
                None => {
                    let needed = (width as usize) * (height as usize) * 4;
                    scratch.resize(needed, 0);
                    scratch.fill(0);
                    (width, height)
                }
            };

            if let Some(overlay) = hid_overlay.as_mut() {
                overlay.draw(&mut scratch, fw, fh, target_ns);
            }
            writer.push_bgr0(target_ns / 1_000_000, fw, fh, &scratch)?;
            frames += 1;

            if let Some(o) = outcome
                && o.stop != ClusterStop::Paused
            {
                break;
            }
        }

        writer.finish()
    }

    /// Restores this recorded cluster into a **read-only in-memory fork** at
    /// `at_ms` (never mutating the recorded run on disk), disarms future
    /// scheduled faults, wires the optional in-process gRPC tunnel channel
    /// receiver and any requested host TCP listeners, and returns
    /// `(Cluster, HostTcpBridge, ForwardReady)`.
    pub fn prepare_forward(
        &self,
        home: &Home,
        at_ms: u64,
        incoming_channels: Option<mpsc::Receiver<crate::forward::IncomingChannel>>,
        bind_ip: std::net::IpAddr,
        specs: &[crate::forward::ForwardSpec],
    ) -> Result<(
        Cluster,
        crate::forward::HostTcpBridge,
        crate::forward::ForwardReady,
    )> {
        self.prepare_forward_with_options(home, at_ms, incoming_channels, bind_ip, specs, false)
    }

    /// Like [`ClusterRun::prepare_forward`], with `keep_alive` switching the
    /// read-only inspection fork's stop condition to [`StopWhen::All`] so
    /// service nodes remain reachable on forwarded ports even if driver nodes
    /// exit shortly after `at_ms`.
    pub fn prepare_forward_with_options(
        &self,
        home: &Home,
        at_ms: u64,
        incoming_channels: Option<mpsc::Receiver<crate::forward::IncomingChannel>>,
        bind_ip: std::net::IpAddr,
        specs: &[crate::forward::ForwardSpec],
        keep_alive: bool,
    ) -> Result<(
        Cluster,
        crate::forward::HostTcpBridge,
        crate::forward::ForwardReady,
    )> {
        let mut all_nodes = Vec::with_capacity(self.manifest.nodes.len());
        for (idx, node) in self.manifest.nodes.iter().enumerate() {
            let guest_ip: Ipv4Addr = node.ip.parse().with_context(|| {
                format!("parsing guest IP {:?} for node {:?}", node.ip, node.name)
            })?;
            all_nodes.push(crate::forward::ClusterNodeTarget {
                name: node.name.clone(),
                node_idx: idx,
                guest_ip: guest_ip.octets(),
                guest_mac: node.mac,
            });
        }

        let mut targets = Vec::with_capacity(specs.len());
        for spec in specs {
            let node = all_nodes
                .iter()
                .find(|n| n.name == spec.node)
                .with_context(|| {
                    let names: Vec<&str> = all_nodes.iter().map(|n| n.name.as_str()).collect();
                    format!(
                        "cluster {} has no node {:?} (nodes: {})",
                        self.manifest.id,
                        spec.node,
                        names.join(", ")
                    )
                })?;
            targets.push(crate::forward::ResolvedForwardTarget {
                node: node.name.clone(),
                node_idx: node.node_idx,
                guest_ip: node.guest_ip,
                guest_mac: node.guest_mac,
                guest_port: spec.guest_port,
                host_port: spec.host_port,
            });
        }

        let at_ns = at_ms.saturating_mul(1_000_000);
        let mut cluster = self.open_cluster_at_with_cutoff(home, at_ns, Some(at_ns))?;
        let mut noop = NoopObserver;
        if at_ns > cluster.cluster_ns() {
            cluster.run(&mut noop, Some(at_ns), None)?;
        }
        cluster.disarm_future_faults();
        if keep_alive {
            cluster.set_stop_when(StopWhen::All);
        }

        // Derive gateway fallback IP (.254 of first guest IP) if control_ip wasn't configured.
        let fallback_ip = all_nodes
            .first()
            .map(|n| [n.guest_ip[0], n.guest_ip[1], n.guest_ip[2], 254])
            .unwrap_or([10, 0, 0, 254]);
        cluster.enable_host_bridge(fallback_ip);
        let ctrl_ip = cluster.control_ip().unwrap_or(fallback_ip);

        let node_names: Vec<String> = all_nodes.iter().map(|n| n.name.clone()).collect();
        let bridge = crate::forward::HostTcpBridge::bind(
            ctrl_ip,
            all_nodes,
            incoming_channels,
            bind_ip,
            targets,
        )?;
        let ready = crate::forward::ForwardReady {
            cluster: self.manifest.id.as_str().to_string(),
            at_ms: cluster.cluster_ns() / 1_000_000,
            read_only_fork: true,
            nodes: node_names,
            forwards: bridge.bound_forwards(),
        };
        Ok((cluster, bridge, ready))
    }

    /// Executes and records a [`PreparedCluster`] into `home`.
    pub fn record(
        home: &Home,
        prepared: &PreparedCluster,
        keyframes: Keyframes,
        echo: bool,
        wall_timeout: Option<Duration>,
    ) -> Result<ClusterRun> {
        let _in_use = home.in_use()?;
        let mut session = crate::cluster_session::ClusterSession::start_prepared(
            home.clone(),
            prepared.clone(),
            keyframes,
            echo,
        )?;
        session.record_to_completion(wall_timeout)
    }

    /// Replays this cluster run from boot and verifies every node's trace
    /// records and every network/fault event match byte-for-byte.
    pub fn replay(&self, home: &Home, compare: CompareMachine) -> Result<ClusterReplayed> {
        Ok(self.replay_capture(home, compare, None)?.result)
    }

    /// Compare the cluster once and keep the node records for the command
    /// frontend. Only a node selector needs per-guest step coordinates.
    pub(crate) fn replay_capture(
        &self,
        home: &Home,
        compare: CompareMachine,
        selection: Option<(usize, Option<u64>)>,
    ) -> Result<ReplayCapture> {
        self.replay_observed(home, compare, selection, None)
    }

    pub(crate) fn replay_observed(
        &self,
        home: &Home,
        compare: CompareMachine,
        selection: Option<(usize, Option<u64>)>,
        trace: Option<&mut crate::tracing::Collector>,
    ) -> Result<ReplayCapture> {
        let dir_lock_name = self
            .dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(self.manifest.id.as_str());
        let _read_lease = crate::cluster_session::lock_cluster_read(home, dir_lock_name)?;
        let cfg = config_from_recording(home, &self.manifest, &self.dir)?;
        let node_count = self.manifest.nodes.len();
        let run_id = self.manifest.id.as_str();

        let mut db = crate::session_db::SessionDb::open_readonly(
            &crate::session_db::cluster_db_path(&self.dir),
        )?;
        let mut expected_traces: Vec<Vec<(u64, Vec<u8>)>> = Vec::with_capacity(node_count);
        for i in 0..node_count {
            expected_traces.push(db.load_node_trace(run_id, i)?);
        }
        let expected_net = db.load_net_events(run_id)?;

        let from = selection.and_then(|(node, step)| step.map(|s| (node, s)));
        if from.is_some() && !expected_net.is_empty() {
            bail!("replay a cluster with network events from boot to compare its network timeline");
        }
        let recorded_keyframes = if compare == CompareMachine::Never && from.is_none() {
            Vec::new()
        } else {
            load_cluster_keyframes(&self.dir, &self.manifest)?
        };
        let dirty_log = if compare == CompareMachine::Never || recorded_keyframes.is_empty() {
            DirtyLog::Off
        } else {
            DirtyLog::On
        };
        let excluded_counter_pages: Vec<Option<Range<usize>>> = cfg
            .nodes
            .iter()
            .map(|n| falsim_vmm::coverage_counter_page_range_for_config(&n.config))
            .collect::<Result<_>>()?;
        let start = from
            .map(|(node, step)| {
                recorded_keyframes
                    .iter()
                    .enumerate()
                    .rev()
                    .find_map(|(i, frame)| {
                        let n = frame.nodes.get(node)?;
                        let guest_step = n.keyframe.as_ref()?.step.checked_add(n.step_base)?;
                        (guest_step <= step).then_some((i, guest_step))
                    })
                    .context("the run has no keyframe at or before that step")
            })
            .transpose()?;
        let mut cluster = if let Some((index, _)) = start {
            let store = Store::open(&crate::session_db::cluster_chunks_dir(&self.dir))?;
            Cluster::restore(
                cfg,
                &recorded_keyframes[..=index],
                &crate::keyframes::ReadPages(&store),
                &expected_traces,
                DirtyLog::On,
            )?
        } else {
            Cluster::boot(cfg, dirty_log)?
        };
        let mut compared = Vec::new();
        let mut observer = ReplayObserver {
            trace,
            actual_nodes: vec![Vec::new(); node_count],
            actual_net: Vec::new(),
            cluster_step_limit: None,
        };

        let mut keyframes_compared = 0usize;
        let mut machine_diff: Option<String> = None;

        if !recorded_keyframes.is_empty() {
            let node_names: Vec<String> = self
                .manifest
                .nodes
                .iter()
                .map(|n| n.name.clone())
                .collect();
            let ram_pages = manifest_node_ram_pages(&self.manifest)?;
            let mut recorded_mem: Vec<crate::keyframes::Memory> = ram_pages
                .iter()
                .map(|&p| crate::keyframes::Memory::new(p))
                .collect();
            let mut replayed_mem: Vec<crate::keyframes::Memory> = ram_pages
                .iter()
                .map(|&p| crate::keyframes::Memory::new(p))
                .collect();
            let mut recorded_boots: Vec<u32> = vec![0; node_count];
            let mut replayed_boots: Vec<u32> = vec![0; node_count];
            let mut last_ckf_step: Option<u64> = None;
            let mut node_kf_parents: Vec<Option<u64>> = vec![None; node_count];
            let mut node_kf_boots: Vec<u32> = vec![1; node_count];

            let last_idx = recorded_keyframes.len() - 1;
            let mut cluster_ended = false;

            for (kf_idx, ckf) in recorded_keyframes.iter().enumerate() {
                // Always advance recorded RAM hashes through the keyframe chain
                // so `CompareMachine::Last` compares full reconstructed memory.
                apply_cluster_keyframe_memory(
                    &mut recorded_mem,
                    &mut recorded_boots,
                    &ram_pages,
                    &excluded_counter_pages,
                    ckf,
                )?;
                if start.is_some_and(|(index, _)| kf_idx <= index) {
                    // The first comparison after a restore needs the RAM hash
                    // chain and dirty-log parents at the restore point.
                    apply_cluster_keyframe_memory(
                        &mut replayed_mem,
                        &mut replayed_boots,
                        &ram_pages,
                        &excluded_counter_pages,
                        ckf,
                    )?;
                    last_ckf_step = Some(ckf.cluster_step);
                    for (i, node) in ckf.nodes.iter().enumerate() {
                        node_kf_parents[i] = node.keyframe.as_ref().map(|kf| kf.step);
                        node_kf_boots[i] = node.boot_count;
                    }
                    continue;
                }
                let should_compare = match compare {
                    CompareMachine::Every => true,
                    CompareMachine::Last => kf_idx == last_idx,
                    CompareMachine::Never => false,
                };
                if !should_compare || machine_diff.is_some() {
                    continue;
                }

                if let Some((node, _)) = selection {
                    let n = &ckf.nodes[node];
                    compared.push(n.step_base + n.keyframe.as_ref().map_or(0, |kf| kf.step));
                }
                let stop = advance_cluster_to(
                    &mut cluster,
                    &mut observer,
                    ckf.cluster_ns,
                    ckf.cluster_step,
                )?;
                if stop != ClusterStop::Paused {
                    cluster_ended = true;
                }

                if cluster.cluster_step() != ckf.cluster_step
                    || cluster.cluster_ns() != ckf.cluster_ns
                {
                    machine_diff = Some(format!(
                        "keyframe {} at (step={}, ns={}): replay reached (step={}, ns={}, stop={:?})",
                        kf_idx,
                        ckf.cluster_step,
                        ckf.cluster_ns,
                        cluster.cluster_step(),
                        cluster.cluster_ns(),
                        stop,
                    ));
                    continue;
                }

                let (parent_step, parents) = match compare {
                    CompareMachine::Every => (
                        last_ckf_step,
                        compute_node_parents(&cluster, &node_kf_parents, &node_kf_boots),
                    ),
                    CompareMachine::Last => (None, vec![None; node_count]),
                    CompareMachine::Never => unreachable!(),
                };
                let mut hash_pages = crate::state::HashPages;
                let actual = cluster.keyframe(&mut hash_pages, parent_step, &parents)?;
                apply_cluster_keyframe_memory(
                    &mut replayed_mem,
                    &mut replayed_boots,
                    &ram_pages,
                    &excluded_counter_pages,
                    &actual,
                )?;
                if compare == CompareMachine::Every {
                    last_ckf_step = Some(actual.cluster_step);
                    for (i, nk) in actual.nodes.iter().enumerate() {
                        if let Some(kf) = &nk.keyframe {
                            node_kf_parents[i] = Some(kf.step);
                            node_kf_boots[i] = nk.boot_count;
                        } else {
                            node_kf_parents[i] = None;
                        }
                    }
                }
                keyframes_compared += 1;
                if let Some(diff) = compare_cluster_keyframe(
                    &node_names,
                    ckf,
                    &actual,
                    &recorded_mem,
                    &replayed_mem,
                )? {
                    let pages = self
                        .describe_differing_pages(
                            home,
                            &mut cluster,
                            (ckf, &recorded_mem),
                            (&actual, &replayed_mem),
                        )
                        .unwrap_or_else(|e| {
                            format!("\n  the bytes that differ cannot be shown: {e:#}")
                        });
                    machine_diff = Some(diff + &pages);
                }
            }
            if !cluster_ended {
                let _outcome = cluster.run(&mut observer, None, None)?;
            }
        } else {
            let _outcome = cluster.run(&mut observer, None, None)?;
        }

        if let Some((index, _)) = start {
            // The restored VM emits the suffix only. Keep the recorded
            // prefix so the decoder sees the same switch and I/O state.
            for ((actual, expected), node) in observer
                .actual_nodes
                .iter_mut()
                .zip(&expected_traces)
                .zip(&recorded_keyframes[index].nodes)
            {
                let through = node.step_base + node.keyframe.as_ref().map_or(0, |kf| kf.step);
                let count = expected.partition_point(|(step, _)| *step <= through);
                actual.splice(..0, expected[..count].iter().cloned());
            }
        }
        let mut node_diffs = Vec::new();
        for (idx, n) in self.manifest.nodes.iter().enumerate() {
            let exp = &expected_traces[idx];
            let act = &observer.actual_nodes[idx];
            if exp != act {
                let first = exp
                    .iter()
                    .zip(act.iter())
                    .position(|(a, b)| a != b)
                    .unwrap_or_else(|| exp.len().min(act.len()));
                let exp_rec = exp
                    .get(first)
                    .map(|(s, r)| summarize_trace_record_for_diff(*s, r));
                let act_rec = act
                    .get(first)
                    .map(|(s, r)| summarize_trace_record_for_diff(*s, r));
                node_diffs.push(format!(
                    "node {} diverged at record {} (expected {} records, got {}): expected {}, got {}",
                    n.name,
                    first,
                    exp.len(),
                    act.len(),
                    exp_rec.as_deref().unwrap_or("<none>"),
                    act_rec.as_deref().unwrap_or("<none>"),
                ));
            }
        }
        let net_diff = if expected_net != observer.actual_net {
            let first = expected_net
                .iter()
                .zip(observer.actual_net.iter())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| expected_net.len().min(observer.actual_net.len()));
            let exp_ev = expected_net.get(first);
            let act_ev = observer.actual_net.get(first);
            Some(format!(
                "network timeline diverged at event {} (expected {}, got {}): expected {:?}, got {:?}",
                first,
                expected_net.len(),
                observer.actual_net.len(),
                exp_ev,
                act_ev,
            ))
        } else {
            None
        };

        let identical = node_diffs.is_empty() && net_diff.is_none() && machine_diff.is_none();
        let result = ClusterReplayed {
            identical,
            node_diffs,
            net_diff,
            machine_diff,
            keyframes_compared,
            total_events: observer.actual_nodes.iter().map(Vec::len).sum(),
            net_events: observer.actual_net.len(),
        };
        Ok(ReplayCapture {
            result,
            records: observer.actual_nodes,
            compared,
            keyframe: start.map(|(_, step)| step),
        })
    }

    /// The first pages of guest RAM that differ on each node, a line each,
    /// with the bytes on both sides. Empty when no node's RAM differs. A node
    /// that is down on either side has no RAM there to show.
    ///
    /// The replay's captures keep only hashes, so this captures the cluster
    /// once more for the contents. Every node stays where it runs, and the
    /// replay goes on as it would have; its later captures would lack a
    /// parent, but a replay compares nothing after its first difference.
    fn describe_differing_pages(
        &self,
        _home: &Home,
        cluster: &mut Cluster,
        (recorded, recorded_mem): (&ClusterKeyframe, &[crate::keyframes::Memory]),
        (replayed, replayed_mem): (&ClusterKeyframe, &[crate::keyframes::Memory]),
    ) -> Result<String> {
        const SHOWN_PAGES: usize = 4;
        let differing = differing_pages_of_live_nodes(
            (recorded, recorded_mem),
            (replayed, replayed_mem),
            SHOWN_PAGES,
        );
        if differing.iter().all(Vec::is_empty) {
            return Ok(String::new());
        }

        let wanted = differing.iter().flatten().map(|(_, _, replayed)| *replayed);
        let mut captured = crate::state::CollectPages::wanting(wanted);
        cluster.keyframe(&mut captured, None, &vec![None; self.manifest.nodes.len()])?;
        let chunks_dir = crate::session_db::cluster_chunks_dir(&self.dir);
        let store = if chunks_dir.is_dir() {
            Store::open(&chunks_dir).ok()
        } else {
            None
        };
        let mut out = String::new();
        for (node, pages) in self.manifest.nodes.iter().zip(&differing) {
            for (page, recorded, replayed) in pages {
                out.push_str(&format!("\n  node {} page {page:#x}", node.name));
                let runs =
                    crate::state::differing_bytes(store.as_ref(), recorded, &captured, replayed);
                for run in runs.iter().flatten() {
                    out.push_str(&format!(", {run}"));
                }
            }
        }
        Ok(out)
    }

    /// Restores the cluster to the exact causal point where `node_name` reaches
    /// `target_step`, returning that node's live [`Machine`] ready for
    /// inspection (`cat`, `files`, `shell`, `gdb`).
    pub fn seek_node(&self, home: &Home, node_name: &str, target_step: u64) -> Result<(Machine, u64)> {
        self.seek_node_observed(home, node_name, target_step, &mut falsim_vmm::Ignore)
    }

    pub(crate) fn seek_node_observed(
        &self,
        home: &Home,
        node_name: &str,
        target_step: u64,
        observer: &mut dyn falsim_vmm::Observer,
    ) -> Result<(Machine, u64)> {
        let (machine, step, _, _) = self.seek_node_position(home, node_name, target_step, observer)?;
        Ok((machine, step))
    }

    pub(crate) fn seek_node_position(
        &self,
        home: &Home,
        node_name: &str,
        target_step: u64,
        observer: &mut dyn falsim_vmm::Observer,
    ) -> Result<(Machine, u64, u64, u32)> {
        let node_name = self.resolve_node_name(node_name)?;
        let _read_lease = crate::cluster_session::lock_cluster_read(
            home,
            self.dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(self.manifest.id.as_str()),
        )?;
        let node_idx = self
            .manifest
            .nodes
            .iter()
            .position(|n| n.name == node_name)
            .with_context(|| format!("cluster {} has no node {node_name:?}", self.manifest.id))?;
        let cfg = config_from_recording(home, &self.manifest, &self.dir)?;

        // Try restoring from the latest cluster keyframe where node_idx <= target_step.
        let keyframes = load_cluster_keyframes(&self.dir, &self.manifest)?;
        let best_idx = keyframes.iter().rposition(|ckf| {
            let nk = &ckf.nodes[node_idx];
            let steps = nk.step_base + nk.keyframe.as_ref().map_or(0, |k| k.step);
            nk.keyframe.is_some() && steps <= target_step
        });

        let mut cluster = if let Some(idx) = best_idx {
            let mut db = crate::session_db::SessionDb::open_readonly(
                &crate::session_db::cluster_db_path(&self.dir),
            )?;
            let chunks_dir = crate::session_db::cluster_chunks_dir(&self.dir);
            let local_store = if chunks_dir.is_dir() {
                Some(Store::open(&chunks_dir)?)
            } else {
                None
            };
            let pages = crate::session_db::LayeredPages {
                local: local_store.as_ref(),
                ancestor: None,
            };
            let mut node_traces = Vec::with_capacity(self.manifest.nodes.len());
            for i in 0..self.manifest.nodes.len() {
                node_traces.push(db.load_node_trace(self.manifest.id.as_str(), i)?);
            }
            Cluster::restore(cfg, &keyframes[..=idx], &pages, &node_traces, DirtyLog::On)?
        } else {
            Cluster::boot(cfg, DirtyLog::On)?
        };

        let mut seeker = SeekNodeObserver {
            observer,
            target_node: node_idx,
            target_step,
            reached: cluster.node_steps(node_idx) >= target_step,
        };
        if !seeker.reached {
            let _ = cluster.run(&mut seeker, None, None)?;
        }
        let actual_step = cluster.node_steps(node_idx);
        let ns = cluster.node_cluster_ns(node_idx);
        let boot = cluster.node_boot_count(node_idx);
        let machine = cluster.take_node_machine(node_idx)?;
        Ok((machine, actual_step, ns, boot))
    }

    /// Forks this cluster run at virtual time `at_ms` under a new `schedule`
    /// (and optional `seed`), returning the recorded fork.
    pub fn fork(
        &self,
        home: &Home,
        at_ms: u64,
        schedule: u64,
        seed: Option<u64>,
        keyframes: Keyframes,
        echo: bool,
    ) -> Result<ClusterRun> {
        let at_ns = at_ms.saturating_mul(1_000_000);
        let mut net_cfg: NetSwitchConfig = serde_json::from_value(self.manifest.network_json.clone())?;
        let new_seed = seed.unwrap_or(self.manifest.seed);
        let mut nodes_manifest = self.manifest.nodes.clone();
        let mounted = nodes_manifest.iter().any(|n| n.spec.job.sources.is_some());
        if mounted {
            // Run the original schedule up to an exact slice boundary. Applying
            // the new seed at boot could change which files the prefix reads.
            let branch = falsim_vmm::net::BranchConfig {
                seed: new_seed,
                schedule,
                fault_window: at_ns..u64::MAX,
                nemesis: net_cfg.nemesis.clone(),
                buggify_enabled: net_cfg.buggify_enabled,
                ..Default::default()
            };
            net_cfg.faults.push(ScheduledFault {
                at_ns,
                at_step: None,
                kind: FaultKind::ApplyBranch { branch: Box::new(branch) },
            });
            net_cfg.faults.sort_by_key(|f| (f.at_ns, f.at_step.unwrap_or(0)));
        } else {
            net_cfg.seed = mix64(new_seed ^ schedule.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            net_cfg.fault_window = at_ns..u64::MAX;
            if schedule != 0 && net_cfg.jitter_ns == 0 {
                net_cfg.jitter_ns = net_cfg.latency_ns / 4;
            }

            for (idx, nm) in nodes_manifest.iter_mut().enumerate() {
                if let Some(s) = seed {
                    nm.spec.seed = mix64(s ^ (idx as u64).wrapping_add(1));
                }
                nm.spec.schedule = if schedule == 0 {
                    0
                } else {
                    mix64(schedule ^ ((idx as u64 + 1).wrapping_mul(0x517c_c1b7_2722_0a95))).max(1)
                };
            }
        }

        let stop_when = parse_stop_when(Some(&self.manifest.stop_when), false)?;
        let network_json = serde_json::to_value(&net_cfg)?;
        let id = compute_cluster_id(
            &nodes_manifest,
            &network_json,
            stop_when,
            self.manifest.max_virtual_ns,
            self.manifest.slice_ns,
        );
        let mut manifest = self.manifest.clone();
        manifest.id = id.clone();
        manifest.seed = new_seed;
        manifest.schedule = schedule;
        manifest.fault_window_from_ns = at_ns;
        manifest.fault_window_until_ns = u64::MAX;
        manifest.network_json = network_json;
        manifest.nodes = nodes_manifest;
        manifest.parent = Some(ClusterParent {
            cluster: self.manifest.id.clone(),
            at_ns,
        });
        manifest.outcome = None;
        manifest.verdict = ClusterVerdict::Unfinished;
        manifest.trace_hash = None;
        manifest.stop_at_step = None;
        manifest.created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();

        let mut cluster_config = config_from_recording(home, &manifest, &self.dir)?;
        for node in &mut cluster_config.nodes {
            if let Some(fs) = &mut node.config.sources {
                fs.fork_at(at_ns);
            }
        }
        let prepared = PreparedCluster {
            id,
            manifest,
            cluster_config,
        };
        ClusterRun::record(
            &home.for_recording(&self.dir)?,
            &prepared,
            keyframes,
            echo,
            None,
        )
    }

    /// Removes one recorded run, preserving other runs and cached snapshots.
    pub fn remove(home: &Home, id: &RunId) -> Result<()> {
        ClusterRun::remove_many(home, &[id.as_str().to_owned()]).map(|_| ())
    }

    fn validate_dir_name(dir_name: &str) -> Result<()> {
        let mut comps = Path::new(dir_name).components();
        let valid_single = matches!(comps.next(), Some(std::path::Component::Normal(_)))
            && comps.next().is_none()
            && dir_name != ".staging";
        if !valid_single {
            bail!("invalid cluster directory name {dir_name:?}");
        }
        Ok(())
    }

    /// Resolve every selector to a recorded run and lock all affected stores
    /// before removing anything. An unreadable store cannot identify a run.
    pub fn remove_many(home: &Home, queries: &[String]) -> Result<Vec<String>> {
        let runs = Self::list(home)?;
        let targets = queries
            .iter()
            .map(|q| Self::selected(&runs, q))
            .collect::<Result<Vec<_>>>()?;
        Self::remove_selected(home, &targets, false)
    }

    /// Preserve the selected store as well as the id. Equal ids in different
    /// entry points are separate recordings, even for a mixed batch.
    pub(crate) fn remove_selected(
        home: &Home,
        runs: &[&Self],
        dry_run: bool,
    ) -> Result<Vec<String>> {
        let _in_use = home.in_use()?;
        let mut targets = Vec::with_capacity(runs.len());
        let mut seen_runs = HashSet::new();
        for run in runs {
            let dir_name = run
                .dir
                .file_name()
                .and_then(|n| n.to_str())
                .context("invalid entry directory")?;
            ClusterRun::validate_dir_name(dir_name)?;
            let dir = home.clusters().join(dir_name);
            if !fs::symlink_metadata(&dir)?.is_dir()
                || dir.canonicalize()? != run.dir.canonicalize()?
            {
                bail!("cluster {} is outside the project store", run.dir.display());
            }
            let target = (dir_name.to_owned(), run.manifest.id.as_str().to_owned());
            if seen_runs.insert(target.clone()) {
                targets.push(target);
            }
        }
        // Acquire exclusive locks in deterministic directory-name order so
        // multiple runs from the same fork-tree directory share one lock.
        let mut dir_names: Vec<String> = targets.iter().map(|(d, _)| d.clone()).collect();
        dir_names.sort();
        dir_names.dedup();
        let mut locks = Vec::with_capacity(dir_names.len());
        for dir_name in dir_names {
            let Some(lock) = crate::cluster_session::try_lock_cluster_exclusive(home, &dir_name)?
            else {
                bail!(
                    "cluster {dir_name} is currently in use (recording or being read); try again once it finishes"
                );
            };
            locks.push(lock);
        }

        // A recording may have disappeared between lookup and locking. Check
        // the rows again under the leases before deleting the first one.
        let mut databases = BTreeMap::new();
        for (dir_name, run_id) in &targets {
            let db = match databases.entry(dir_name) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let path = crate::session_db::cluster_db_path(&home.clusters().join(dir_name));
                    entry.insert(if dry_run {
                        crate::session_db::SessionDb::open_readonly(&path)?
                    } else {
                        crate::session_db::SessionDb::open_readwrite(&path)?
                    })
                }
            };
            if db.read_run_manifest(run_id)?.is_none() {
                bail!("cluster run {run_id} does not exist");
            }
        }

        let removed = targets.iter().map(|(_, id)| id.clone()).collect();
        if !dry_run {
            for (dir_name, mut db) in databases {
                let ids: Vec<_> = targets
                    .iter()
                    .filter(|(dir, _)| dir == dir_name)
                    .map(|(_, id)| id.as_str())
                    .collect();
                let remaining = db.delete_runs(&ids)?;
                let dir = home.clusters().join(dir_name);
                if remaining == 0 && !db.has_snapshots()? && !crate::explore::has_warm_roots(&dir)?
                {
                    drop(db);
                    fs::remove_dir_all(&dir)
                        .with_context(|| format!("removing empty store {}", dir.display()))?;
                }
            }
        }
        Ok(removed)
    }
}

/// Verdict selector for [`ClusterPruneFilter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterVerdictFilter {
    Passed,
    Failed,
    Unfinished,
}

impl ClusterVerdictFilter {
    fn matches(self, verdict: &ClusterVerdict) -> bool {
        matches!(
            (self, verdict),
            (Self::Passed, ClusterVerdict::Passed)
                | (Self::Failed, ClusterVerdict::Failed { .. })
                | (Self::Unfinished, ClusterVerdict::Unfinished)
        )
    }
}

/// Filter criteria for [`prune_clusters`].
#[derive(Clone, Debug, Default)]
pub struct ClusterPruneFilter {
    /// Remove clusters older than this duration.
    pub older_than: Option<Duration>,
    /// Keep the `keep` newest matching valid clusters and remove older ones.
    pub keep: Option<usize>,
    /// Match only clusters with this exact name.
    pub name: Option<String>,
    /// Match only clusters with this verdict.
    pub verdict: Option<ClusterVerdictFilter>,
    /// Match clusters that fail authoritative manifest/keyframe validation
    /// (excluding clusters written by a newer build of `falsim`).
    pub invalid: bool,
}

/// One cluster removed (or planned for removal) by [`prune_clusters`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PrunedCluster {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub bytes: u64,
    pub reason: String,
}

/// A cluster skipped by [`prune_clusters`] because it uses a newer format
/// version than this build supports.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SkippedNewerCluster {
    pub id: String,
    pub reason: String,
}

/// Result of [`prune_clusters`].
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ClusterPruneReport {
    pub dry_run: bool,
    pub removed: Vec<PrunedCluster>,
    pub skipped_newer: Vec<SkippedNewerCluster>,
    pub bytes: u64,
}

/// Parses a human-friendly positive duration such as `30s`, `15m`, `24h`,
/// `7d`, `2w`, or composite `1d12h`.
pub fn parse_prune_duration(input: &str) -> Result<Duration> {
    let s = input.trim();
    if s.is_empty() {
        bail!("duration cannot be empty (examples: 30m, 24h, 7d, 2w)");
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total_secs: u64 = 0;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            bail!("invalid duration {input:?}: expected a number followed by s, m, h, d, or w");
        }
        let value: u64 = s[num_start..i]
            .parse()
            .with_context(|| format!("invalid number in duration {input:?}"))?;
        if i >= bytes.len() {
            bail!("invalid duration {input:?}: missing unit suffix (use s, m, h, d, or w)");
        }
        let unit = bytes[i] as char;
        i += 1;
        let mult: u64 = match unit {
            's' | 'S' => 1,
            'm' | 'M' => 60,
            'h' | 'H' => 3600,
            'd' | 'D' => 86_400,
            'w' | 'W' => 7 * 86_400,
            _ => bail!(
                "invalid duration unit {unit:?} in {input:?} (use s, m, h, d, or w)"
            ),
        };
        let add = value
            .checked_mul(mult)
            .with_context(|| format!("duration {input:?} overflows"))?;
        total_secs = total_secs
            .checked_add(add)
            .with_context(|| format!("duration {input:?} overflows"))?;
    }
    if total_secs == 0 {
        bail!("duration {input:?} must be greater than zero");
    }
    Ok(Duration::from_secs(total_secs))
}

fn format_prune_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if secs.is_multiple_of(7 * 86_400) && secs >= 7 * 86_400 {
        format!("{}w", secs / (7 * 86_400))
    } else if secs.is_multiple_of(86_400) && secs >= 86_400 {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3600) && secs >= 3600 {
        format!("{}h", secs / 3600)
    } else if secs.is_multiple_of(60) && secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

fn cluster_dir_created_secs(dir: &Path, manifest: Option<&ClusterManifest>) -> u64 {
    if let Some(m) = manifest {
        return m.created;
    }
    fs::metadata(dir)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn validate_cluster_dir(dir: &Path) -> Result<ClusterRun> {
    let run = ClusterRun::open(dir)?;
    let _ = validate_manifest_and_collect_images(&run.manifest)?;
    let _ = scan_cluster_dir_assets(dir)?;
    Ok(run)
}

/// Plans and optionally removes recorded cluster runs matching `filter`.
///
/// Holds `home.in_use()` for the duration so `falsim gc` cannot race with
/// cluster deletion. Clusters written by a newer build of `falsim` are never
/// deleted by `filter.invalid`; they are reported in `skipped_newer`.
pub fn prune_clusters(
    home: &Home,
    filter: &ClusterPruneFilter,
    dry_run: bool,
) -> Result<ClusterPruneReport> {
    if filter.older_than.is_none()
        && filter.keep.is_none()
        && filter.name.is_none()
        && filter.verdict.is_none()
        && !filter.invalid
    {
        bail!(
            "specify at least one prune filter (--older-than, --keep, --name, --verdict, or --invalid)"
        );
    }
    if filter.invalid && filter.keep.is_some() {
        bail!("--invalid cannot be combined with --keep");
    }

    let _in_use = home.in_use()?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let cutoff_secs = filter
        .older_than
        .map(|d| now_secs.saturating_sub(d.as_secs()));

    let mut dirs = Vec::new();
    match fs::read_dir(home.clusters()) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if entry.file_name() == ".staging" {
                    continue;
                }
                if entry.file_type()?.is_dir() {
                    dirs.push(entry.path());
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    dirs.sort();

    let mut shared_dirs = HashMap::new();
    let mut planned = Vec::new();
    let mut skipped_newer = Vec::new();

    if filter.invalid {
        for dir in dirs {
            let id = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // Skip clusters actively held by a recorder, publisher, or reader
            // so in-progress recordings (which write cluster.json at the end)
            // are never mistaken for invalid directories.
            let Some(_lock) = crate::cluster_session::try_lock_cluster_exclusive(home, &id)? else {
                continue;
            };
            match validate_cluster_dir(&dir) {
                Ok(_) => {}
                Err(err) if is_newer_format_error(&err) => {
                    skipped_newer.push(SkippedNewerCluster {
                        id,
                        reason: format!("{err:#}"),
                    });
                }
                Err(err) => {
                    let manifest = ClusterRun::open(&dir).ok().map(|r| r.manifest);
                    if let Some(ref want_name) = filter.name
                        && manifest.as_ref().map(|m| m.name.as_str()) != Some(want_name.as_str())
                    {
                        continue;
                    }
                    if let Some(want_verdict) = filter.verdict
                        && !manifest
                            .as_ref()
                            .is_some_and(|m| want_verdict.matches(&m.verdict))
                    {
                        continue;
                    }
                    if let Some(cutoff) = cutoff_secs {
                        let created = cluster_dir_created_secs(&dir, manifest.as_ref());
                        if created > cutoff {
                            continue;
                        }
                    }
                    let bytes = crate::home::bytes_under(&dir);
                    planned.push(PrunedCluster {
                        id,
                        name: manifest.map(|m| m.name),
                        bytes,
                        reason: format!("invalid: {err:#}"),
                    });
                }
            }
        }
    } else {
        let mut valid_runs = Vec::new();
        for dir in dirs {
            let id = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // Skip clusters currently locked by an active recorder, publisher,
            // or reader (`lock_cluster_read`).
            let Some(_lock) = crate::cluster_session::try_lock_cluster_exclusive(home, &id)? else {
                continue;
            };
            let manifests = crate::session_db::SessionDb::open_readonly(
                &crate::session_db::cluster_db_path(&dir),
            )
            .and_then(|mut db| db.list_runs());
            match manifests {
                Ok(manifests) => {
                    for manifest in manifests {
                        if let Some(ref name) = filter.name
                            && manifest.name != *name
                        {
                            continue;
                        }
                        if let Some(verdict) = filter.verdict
                            && !verdict.matches(&manifest.verdict)
                        {
                            continue;
                        }
                        valid_runs.push(ClusterRun {
                            dir: dir.clone(),
                            manifest,
                        });
                    }
                }
                Err(err) if is_newer_format_error(&err) => {
                    skipped_newer.push(SkippedNewerCluster {
                        id,
                        reason: format!("{err:#}"),
                    });
                }
                Err(_) => {}
            }
        }
        // Newest first, with deterministic tie-breaking by id descending.
        valid_runs.sort_by(|a, b| {
            b.manifest
                .created
                .cmp(&a.manifest.created)
                .then_with(|| b.manifest.id.as_str().cmp(a.manifest.id.as_str()))
        });
        let keep_n = filter.keep.unwrap_or(0);
        for (idx, run) in valid_runs.into_iter().enumerate() {
            if idx < keep_n {
                continue;
            }
            if let Some(cutoff) = cutoff_secs
                && run.manifest.created > cutoff
            {
                continue;
            }
            let reason = match (filter.older_than, filter.keep) {
                (Some(d), Some(k)) => {
                    format!("older than {} and outside newest {k}", format_prune_duration(d))
                }
                (Some(d), None) => format!("older than {}", format_prune_duration(d)),
                (None, Some(k)) => format!("outside newest {k}"),
                (None, None) => "matched filter".to_string(),
            };
            let bytes = if run.dir == home.clusters().join(run.manifest.id.as_str()) {
                crate::home::bytes_under(&run.dir)
            } else {
                shared_dirs.insert(run.manifest.id.as_str().to_owned(), run.dir.clone());
                0
            };
            planned.push(PrunedCluster {
                id: run.manifest.id.as_str().to_string(),
                name: Some(run.manifest.name),
                bytes,
                reason,
            });
        }
    }

    let removed = if dry_run {
        planned
    } else {
        let mut actually_removed = Vec::with_capacity(planned.len());
        for item in planned {
            ClusterRun::validate_dir_name(&item.id)?;
            if let Some(dir) = shared_dirs.get(&item.id) {
                let name = dir
                    .file_name()
                    .and_then(|v| v.to_str())
                    .context("invalid entry directory")?;
                let Some(_lease) = crate::cluster_session::try_lock_cluster_exclusive(home, name)?
                else {
                    continue;
                };
                if dir.is_dir() {
                    let mut db = crate::session_db::SessionDb::open_readwrite(
                        &crate::session_db::cluster_db_path(dir),
                    )?;
                    if db.read_run_manifest(&item.id)?.is_some() {
                        db.delete_run(&item.id)?;
                        actually_removed.push(item);
                    }
                }
                continue;
            }
            let dir = home.clusters().join(&item.id);
            let Some(_lock) = crate::cluster_session::try_lock_cluster_exclusive(home, &item.id)?
            else {
                // Another process started recording or reading this cluster
                // since planning; leave it untouched.
                continue;
            };
            if !dir.is_dir() {
                continue;
            }
            if filter.invalid {
                // Re-verify invalid status under the exclusive lock so a
                // concurrently published recording is never deleted.
                match validate_cluster_dir(&dir) {
                    Ok(_) => continue,
                    Err(err) if is_newer_format_error(&err) => {
                        skipped_newer.push(SkippedNewerCluster {
                            id: item.id,
                            reason: format!("{err:#}"),
                        });
                        continue;
                    }
                    Err(_) => {}
                }
            }
            fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
            actually_removed.push(item);
        }
        actually_removed
    };
    let bytes: u64 = removed.iter().map(|r| r.bytes).sum();
    Ok(ClusterPruneReport {
        dry_run,
        removed,
        skipped_newer,
        bytes,
    })
}

/// Result of replaying a cluster run.
#[derive(Clone, Debug)]
pub struct ClusterReplayed {
    pub identical: bool,
    pub node_diffs: Vec<String>,
    pub net_diff: Option<String>,
    pub machine_diff: Option<String>,
    pub keyframes_compared: usize,
    pub total_events: usize,
    pub net_events: usize,
}

pub(crate) struct ReplayCapture {
    pub result: ClusterReplayed,
    pub records: Vec<Vec<(u64, Vec<u8>)>>,
    pub compared: Vec<u64>,
    pub keyframe: Option<u64>,
}

/// A node whose recorded event times are not cluster times.
fn node_off_cluster_time<'a>(
    nodes: &'a [ClusterNodeManifest],
    net_events: &[NetEvent],
) -> Option<&'a str> {
    let configured = nodes
        .iter()
        .find(|n| n.clock_skew_ns != 0 || n.clock_drift_ppm != 0);
    let changed = net_events.iter().find_map(|event| match event {
        NetEvent::ClockStep { node, .. }
        | NetEvent::ClockDrift { node, .. }
        | NetEvent::NodeRestart { node, .. }
        | NetEvent::NodeReplace { node, .. } => nodes.get(*node),
        _ => None,
    });
    configured.or(changed).map(|n| n.name.as_str())
}

struct ReplayObserver<'a> {
    trace: Option<&'a mut crate::tracing::Collector>,
    actual_nodes: Vec<Vec<(u64, Vec<u8>)>>,
    actual_net: Vec<NetEvent>,
    cluster_step_limit: Option<u64>,
}

impl ClusterObserver for ReplayObserver<'_> {
    fn tracepoints(&self, node: usize) -> Option<&falsim_vmm::tracepoint::Tracepoints> {
        self.trace.as_ref()?.points(node)
    }

    fn trace_hit(&mut self, node: usize, boot: u32, ns: u64, hit: falsim_vmm::tracepoint::Hit) {
        if let Some(trace) = &mut self.trace {
            trace.hit(node, boot, ns, hit);
        }
    }

    fn trace_event(&mut self, node: usize, boot: u32, ns: u64, event: &Event) {
        if let Some(trace) = &mut self.trace {
            trace.record(node, boot, ns, event);
        }
    }

    fn net_tx_frame(&mut self, ns: u64, node: usize, frame: &[u8]) {
        if let Some(trace) = &mut self.trace {
            trace.packet(ns, node, frame);
        }
    }

    fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
        self.actual_nodes[node].push((step, record.to_vec()));
    }

    fn net_event(&mut self, event: &NetEvent) {
        if let Some(trace) = &mut self.trace {
            trace.network(event);
        }
        self.actual_net.push(event.clone());
    }

    fn cluster_step_limit(&self) -> Option<u64> {
        self.cluster_step_limit
    }
}

/// Advances `cluster` deterministically to `(target_ns, target_step)` without
/// altering slice boundaries, stopping as soon as both coordinates are reached
/// or the cluster finishes.
fn advance_cluster_to(
    cluster: &mut Cluster,
    observer: &mut ReplayObserver<'_>,
    target_ns: u64,
    target_step: u64,
) -> Result<ClusterStop> {
    loop {
        if cluster.cluster_ns() >= target_ns && cluster.cluster_step() >= target_step {
            return Ok(ClusterStop::Paused);
        }
        let prev = (cluster.cluster_ns(), cluster.cluster_step());
        let until = if cluster.cluster_ns() < target_ns {
            observer.cluster_step_limit = None;
            Some(target_ns)
        } else {
            observer.cluster_step_limit = Some(target_step);
            None
        };
        let out = cluster.run(observer, until, None)?;
        observer.cluster_step_limit = None;
        if out.stop != ClusterStop::Paused {
            return Ok(out.stop);
        }
        if (cluster.cluster_ns(), cluster.cluster_step()) == prev {
            return Ok(ClusterStop::Paused);
        }
    }
}

/// Updates per-node reconstructed RAM page hash maps from `ckf`, resetting a
/// node's memory map whenever its `boot_count` changes, it is crashed, or its
/// VM keyframe is a full snapshot (`parent.is_none()`).
fn apply_cluster_keyframe_memory(
    memories: &mut [crate::keyframes::Memory],
    boots: &mut [u32],
    ram_pages: &[usize],
    excluded_pages: &[Option<Range<usize>>],
    ckf: &ClusterKeyframe,
) -> Result<()> {
    for (i, nk) in ckf.nodes.iter().enumerate() {
        if i >= memories.len() {
            break;
        }
        match &nk.keyframe {
            Some(kf) => {
                if boots[i] != nk.boot_count || kf.parent.is_none() {
                    memories[i] = crate::keyframes::Memory::new(ram_pages[i]);
                    boots[i] = nk.boot_count;
                }
                memories[i].apply(kf.parent, &kf.pages)?;
                if let Some(Some(range)) = excluded_pages.get(i) {
                    memories[i].clear_range(range.clone());
                }
            }
            None => {
                memories[i] = crate::keyframes::Memory::new(ram_pages[i]);
                boots[i] = nk.boot_count;
            }
        }
    }
    Ok(())
}

/// The first `most` differing pages of each node, as [`Memory::differing`]
/// gives them, and none for a node that is down on either side: its memory
/// reads as zeros there, which no machine held.
///
/// [`Memory::differing`]: crate::keyframes::Memory::differing
fn differing_pages_of_live_nodes(
    (recorded, recorded_mem): (&ClusterKeyframe, &[crate::keyframes::Memory]),
    (replayed, replayed_mem): (&ClusterKeyframe, &[crate::keyframes::Memory]),
    most: usize,
) -> Vec<Vec<crate::keyframes::DifferingPage>> {
    let live = |ckf: &ClusterKeyframe, i: usize| {
        ckf.nodes.get(i).is_some_and(|node| node.keyframe.is_some())
    };
    recorded_mem
        .iter()
        .zip(replayed_mem)
        .enumerate()
        .map(|(i, (ours, theirs))| {
            if !live(recorded, i) || !live(replayed, i) {
                return Vec::new();
            }
            let mut pages = ours.differing(theirs);
            pages.truncate(most);
            pages
        })
        .collect()
}

/// Compares two optional [`DiskSnapshot`]s using only the fields persisted by
/// legacy v3..v14 keyframes (ignoring v15-only `disk_mounted`,
/// `transient_io_error_ppm`, `arm_after_mount`, and `fail_writes_only` so
/// replaying pre-v15 recordings with a live writable disk does not spuriously
/// diverge on `Mark::Start`).
fn legacy_disk_snapshot_eq(
    rec: Option<&falsim_vmm::disk::DiskSnapshot>,
    act: Option<&falsim_vmm::disk::DiskSnapshot>,
) -> bool {
    match (rec, act) {
        (None, None) => true,
        (Some(r), Some(a)) => {
            r.capacity_bytes == a.capacity_bytes
                && r.base_image == a.base_image
                && r.base_image_hash == a.base_image_hash
                && r.committed_hashes == a.committed_hashes
                && r.dirty_hashes == a.dirty_hashes
                && r.stats == a.stats
                && r.rng_state == a.rng_state
                && r.faults.seed == a.faults.seed
                && r.faults.read_latency_us == a.faults.read_latency_us
                && r.faults.write_latency_us == a.faults.write_latency_us
                && r.faults.flush_latency_us == a.faults.flush_latency_us
                && r.faults.jitter_us == a.faults.jitter_us
                && r.faults.partial_flush_on_crash_ppm == a.faults.partial_flush_on_crash_ppm
                && r.faults.torn_write_on_crash_ppm == a.faults.torn_write_on_crash_ppm
                && r.faults.io_error_ppm == a.faults.io_error_ppm
        }
        _ => false,
    }
}

/// Compares a recorded [`ClusterKeyframe`] against a replayed one: virtual
/// switch state, per-node metadata, virtual disk snapshots, CPU/device state,
/// and full reconstructed guest RAM page hashes.
fn compare_cluster_keyframe(
    node_names: &[String],
    recorded: &ClusterKeyframe,
    actual: &ClusterKeyframe,
    recorded_mem: &[crate::keyframes::Memory],
    actual_mem: &[crate::keyframes::Memory],
) -> Result<Option<String>> {
    let at = format!("step={} ns={}", recorded.cluster_step, recorded.cluster_ns);
    if recorded.cluster_step != actual.cluster_step || recorded.cluster_ns != actual.cluster_ns {
        return Ok(Some(format!(
            "cluster keyframe coordinate mismatch at {at}: replayed step={} ns={}",
            actual.cluster_step, actual.cluster_ns
        )));
    }
    if recorded.switch != actual.switch {
        return Ok(Some(format!(
            "virtual switch state differs at keyframe ({at})"
        )));
    }
    if recorded.switch_config.is_some() && recorded.switch_config != actual.switch_config {
        return Ok(Some(format!(
            "virtual switch config differs at keyframe ({at})"
        )));
    }
    if !recorded.node_schedules.is_empty() && recorded.node_schedules != actual.node_schedules {
        return Ok(Some(format!(
            "cluster node schedules differ at keyframe ({at})"
        )));
    }
    if !recorded.node_base_seeds.is_empty() && recorded.node_base_seeds != actual.node_base_seeds {
        return Ok(Some(format!(
            "cluster node base seeds differ at keyframe ({at})"
        )));
    }
    if !recorded.dynamic_faults.is_empty() && recorded.dynamic_faults != actual.dynamic_faults {
        return Ok(Some(format!(
            "cluster dynamic faults differ at keyframe ({at})"
        )));
    }
    if recorded.nodes.len() != actual.nodes.len() {
        return Ok(Some(format!(
            "cluster node count differs at keyframe ({at}): recorded {}, replayed {}",
            recorded.nodes.len(),
            actual.nodes.len()
        )));
    }
    for (idx, (rec, act)) in recorded.nodes.iter().zip(actual.nodes.iter()).enumerate() {
        let name = node_names
            .get(idx)
            .map_or("<unknown>", String::as_str);
        if rec.boot_count != act.boot_count
            || rec.step_base != act.step_base
            || rec.idle != act.idle
            || rec.net_rx_pending != act.net_rx_pending
            || rec.cluster_ns != act.cluster_ns
            || rec.boot_cluster_ns != act.boot_cluster_ns
            || rec.local_base_ns != act.local_base_ns
            || rec.exited != act.exited
            || rec.paused != act.paused
            || rec.clock_drift_ppm != act.clock_drift_ppm
            || rec.pending_rx != act.pending_rx
            || rec.pending_vsock_responses != act.pending_vsock_responses
            || rec.coverage_carry != act.coverage_carry
        {
            return Ok(Some(format!(
                "node {name} metadata differs at keyframe ({at}): \
                 recorded (boot={} step_base={} ns={} idle={} exited={} paused={}), \
                 replayed (boot={} step_base={} ns={} idle={} exited={} paused={})",
                rec.boot_count,
                rec.step_base,
                rec.cluster_ns,
                rec.idle,
                rec.exited,
                rec.paused,
                act.boot_count,
                act.step_base,
                act.cluster_ns,
                act.idle,
                act.exited,
                act.paused,
            )));
        }
        let disk_eq = if recorded.has_disk_fault_ext {
            rec.disk == act.disk
        } else {
            legacy_disk_snapshot_eq(rec.disk.as_ref(), act.disk.as_ref())
        };
        if !disk_eq {
            return Ok(Some(format!(
                "node {name} virtual disk snapshot differs at keyframe ({at})"
            )));
        }
        match (&rec.keyframe, &act.keyframe) {
            (None, None) => {}
            (Some(_), None) => {
                return Ok(Some(format!(
                    "node {name} was live in recorded keyframe ({at}) but crashed in replay"
                )));
            }
            (None, Some(_)) => {
                return Ok(Some(format!(
                    "node {name} was crashed in recorded keyframe ({at}) but live in replay"
                )));
            }
            (Some(rk), Some(ak)) => {
                if rk.step != ak.step {
                    return Ok(Some(format!(
                        "node {name} VM step differs at keyframe ({at}): recorded {}, replayed {}",
                        rk.step, ak.step
                    )));
                }
                if rk
                    .virtio_state()
                    .fs
                    .as_ref()
                    .and_then(|fs| fs.source_root())
                    != ak
                        .virtio_state()
                        .fs
                        .as_ref()
                        .and_then(|fs| fs.source_root())
                {
                    return Ok(Some(format!(
                        "node {name} VirtioFS roots differ at keyframe ({at})"
                    )));
                }
                let state_diffs = rk.state_differences(ak)?;
                if !state_diffs.is_empty() {
                    let summary: Vec<String> = state_diffs
                        .iter()
                        .take(4)
                        .map(|d| format!("{} (recorded {}, replayed {})", d.name, d.left, d.right))
                        .collect();
                    return Ok(Some(format!(
                        "node {name} machine state differs at keyframe ({at}): {}{}",
                        summary.join(", "),
                        if state_diffs.len() > 4 {
                            format!(" (+{} more)", state_diffs.len() - 4)
                        } else {
                            String::new()
                        }
                    )));
                }
                let page_diffs = recorded_mem[idx].differing(&actual_mem[idx]);
                if !page_diffs.is_empty() {
                    let sample: Vec<String> = page_diffs
                        .iter()
                        .take(4)
                        .map(|(page, _, _)| format!("{page:#x}"))
                        .collect();
                    return Ok(Some(format!(
                        "node {name} guest RAM differs at keyframe ({at}): {} page(s) (first: {})",
                        page_diffs.len(),
                        sample.join(", ")
                    )));
                }
            }
        }
    }
    Ok(None)
}

struct SeekNodeObserver<'a> {
    observer: &'a mut dyn falsim_vmm::Observer,
    target_node: usize,
    target_step: u64,
    reached: bool,
}

impl ClusterObserver for SeekNodeObserver<'_> {
    fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
        if node == self.target_node {
            self.observer.record(step, record);
            self.reached |= step >= self.target_step;
        }
    }

    fn node_serial(&mut self, node: usize, step: u64, byte: u8) {
        if node == self.target_node {
            self.observer.serial(step, byte);
        }
    }

    fn stop(&self) -> bool {
        self.reached || self.observer.stop()
    }

    fn stop_mid_slice(&self) -> bool {
        self.stop()
    }

    fn node_step_limit(&self, node: usize) -> Option<u64> {
        (node == self.target_node).then_some(self.target_step)
    }
}

pub(crate) fn compute_node_parents(
    cluster: &Cluster,
    prev_parents: &[Option<u64>],
    prev_boots: &[u32],
) -> Vec<Option<u64>> {
    (0..prev_parents.len())
        .map(|i| {
            if cluster.node_boot_count(i) == prev_boots[i] {
                prev_parents[i]
            } else {
                // Node rebooted since last keyframe: capture a full keyframe for it.
                None
            }
        })
        .collect()
}

pub(crate) fn load_cluster_keyframes(
    dir: &Path,
    manifest: &ClusterManifest,
) -> Result<Vec<ClusterKeyframe>> {
    let mut db = crate::session_db::SessionDb::open_readonly(&crate::session_db::cluster_db_path(dir))?;
    let rows = db.load_snapshots_by_kind(
        crate::session_db::SNAPSHOT_KIND_KEYFRAME,
        Some(manifest.id.as_str()),
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(decode_keyframe(&row.payload)?);
    }
    validate_cluster_keyframe_ram(&out, manifest)?;
    check_source_roots(db.path(), manifest, &out)?;
    Ok(out)
}

pub(crate) fn judge_cluster_node(
    role: NodeRole,
    stop_when: StopWhen,
    cluster_stop: ClusterStop,
    status: Option<i32>,
    crashed_by_fault: bool,
    trace: &Trace,
) -> Verdict {
    judge_cluster_node_with_assertions(
        role,
        stop_when,
        cluster_stop,
        status,
        crashed_by_fault,
        trace.failed_assertions(),
    )
}

pub(crate) fn judge_cluster_node_with_assertions(
    role: NodeRole,
    stop_when: StopWhen,
    cluster_stop: ClusterStop,
    status: Option<i32>,
    crashed_by_fault: bool,
    assertions: Vec<FailedAssertion>,
) -> Verdict {
    let mut reasons = Vec::new();
    if !assertions.is_empty() {
        reasons.push(Reason::FailedAssertions { assertions });
    }
    // Check exit status for drivers, or for all nodes when stop_when == All.
    let must_exit_zero = role == NodeRole::Driver || stop_when == StopWhen::All;
    if let Some(raw) = status {
        match ExitStatus::from_wait(raw) {
            ExitStatus::Code(0) => {}
            ExitStatus::Code(code) => reasons.push(Reason::Exited { code }),
            ExitStatus::Signal { signo, core } => reasons.push(Reason::Killed {
                signal: signo,
                core,
            }),
        }
    } else if must_exit_zero && !crashed_by_fault && cluster_stop == ClusterStop::Completed {
        reasons.push(Reason::Crashed);
    }
    if reasons.is_empty() {
        Verdict::Passed
    } else {
        Verdict::Failed { reasons }
    }
}

pub(crate) const CLUSTER_WALL_TIMEOUT_REASON: &str = "cluster timed out on host wall clock";

pub(crate) fn append_cluster_stop_failure(
    stop: ClusterStop,
    stop_when: StopWhen,
    failure_reasons: &mut Vec<String>,
) {
    if stop == ClusterStop::Stalled {
        failure_reasons.push(
            "cluster stalled (deadlock: all nodes idle with no timers or packets)".into(),
        );
    } else if stop == ClusterStop::TimedOut {
        failure_reasons.push(CLUSTER_WALL_TIMEOUT_REASON.into());
    } else if stop == ClusterStop::MaxVirtualTime && stop_when != StopWhen::All {
        failure_reasons.push("cluster reached max_virtual_ms before driver completed".into());
    }
}

const MAX_TRACED_NET_EVENTS: usize = 2048;
const MAX_TRACED_LOG_LINES: usize = 1024;
const MAX_TRACED_LINE_BYTES: usize = 512;

/// Compact network or fault event captured after a shared fork checkpoint for
/// passing-vs-failing divergence diffing. `fingerprint` hashes the exact
/// structured `NetEvent` fields so lossy display strings never hide a
/// difference (#1567).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TracedNetEvent {
    pub ns: u64,
    pub fingerprint: u64,
    pub summary: String,
    pub frame_hash: Option<u64>,
}

/// One console/serial log line captured after a shared fork checkpoint, stamped
/// with canonical cluster slice time (`at_ns`) and a full-line hash (`line_hash`)
/// so lines truncated past 512 bytes still detect trailing differences (#1555,
/// #1556, #1565).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TracedLogLine {
    pub at_ns: u64,
    pub node: usize,
    pub line_hash: u64,
    pub truncated: bool,
    pub line: String,
}

/// Result drained from [`InMemoryJudgeObserver::take_trace`].
#[derive(Clone, Debug, Default)]
pub(crate) struct CapturedTrace {
    pub(crate) net_events: Vec<TracedNetEvent>,
    pub(crate) console_lines: Vec<TracedLogLine>,
    pub(crate) net_truncated: bool,
    pub(crate) log_truncated: bool,
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

fn fnv_u64(mut h: u64, v: u64) -> u64 {
    for b in v.to_le_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

fn fnv_bytes(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

#[derive(Clone)]
struct PartialLineState {
    buf: Vec<u8>,
    hash: u64,
    total_len: usize,
    truncated: bool,
    /// Virtual cluster timestamp when the most recent byte of this partial
    /// line was emitted, so flushing an unterminated line at end-of-run does
    /// not inherit a later silent slice's timestamp (#1578).
    last_byte_ns: u64,
}

impl Default for PartialLineState {
    fn default() -> Self {
        Self {
            buf: Vec::new(),
            hash: FNV_OFFSET,
            total_len: 0,
            truncated: false,
            last_byte_ns: 0,
        }
    }
}

impl PartialLineState {
    fn push_byte(&mut self, b: u8, at_ns: u64) {
        self.hash ^= u64::from(b);
        self.hash = self.hash.wrapping_mul(FNV_PRIME);
        self.total_len += 1;
        self.last_byte_ns = at_ns;
        if self.buf.len() < MAX_TRACED_LINE_BYTES {
            self.buf.push(b);
        } else {
            self.truncated = true;
        }
    }

    fn finish_line(&mut self, node: usize, at_ns: u64) -> TracedLogLine {
        if self.buf.last() == Some(&b'\r') && !self.truncated {
            self.buf.pop();
        }
        let line = String::from_utf8_lossy(&self.buf).into_owned();
        let line_hash = fnv_u64(self.hash, self.total_len as u64);
        let truncated = self.truncated;
        self.buf.clear();
        self.hash = FNV_OFFSET;
        self.total_len = 0;
        self.truncated = false;
        self.last_byte_ns = 0;
        TracedLogLine {
            at_ns,
            node,
            line_hash,
            truncated,
            line,
        }
    }
}

#[derive(Clone)]
struct DivergenceTraceCapture {
    from_ns: u64,
    net_events: Vec<TracedNetEvent>,
    console_lines: Vec<TracedLogLine>,
    partial_lines: Vec<PartialLineState>,
    net_truncated: bool,
    log_truncated: bool,
}

impl DivergenceTraceCapture {
    fn new(nodes: usize, from_ns: u64) -> Self {
        Self {
            from_ns,
            net_events: Vec::new(),
            console_lines: Vec::new(),
            partial_lines: vec![PartialLineState::default(); nodes],
            net_truncated: false,
            log_truncated: false,
        }
    }

    fn push_bytes(&mut self, node: usize, at_ns: u64, bytes: &[u8]) {
        for &byte in bytes {
            if self.console_lines.len() >= MAX_TRACED_LOG_LINES {
                self.log_truncated = true;
                return;
            }
            let Some(st) = self.partial_lines.get_mut(node) else {
                return;
            };
            if byte == b'\n' {
                let line = st.finish_line(node, at_ns);
                self.console_lines.push(line);
            } else {
                st.push_byte(byte, at_ns);
            }
        }
    }

    fn flush_partial(&mut self) {
        for (node, st) in self.partial_lines.iter_mut().enumerate() {
            if st.total_len == 0 {
                continue;
            }
            if self.console_lines.len() >= MAX_TRACED_LOG_LINES {
                self.log_truncated = true;
                continue;
            }
            let at_ns = st.last_byte_ns;
            let line = st.finish_line(node, at_ns);
            if !line.line.is_empty() || line.truncated {
                self.console_lines.push(line);
            }
        }
    }
}

/// Computes a canonical 64-bit fingerprint over ALL exact fields of `event` so
/// divergence diffing never misses differences hidden by rounded or abbreviated
/// display strings (#1567).
fn fingerprint_net_event(event: &NetEvent) -> u64 {
    let mut h = FNV_OFFSET;
    match event {
        NetEvent::Tx {
            ns,
            src,
            dst_mac,
            len,
            frame_hash,
            summary,
        } => {
            h = fnv_u64(h, 1);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *src as u64);
            h = fnv_bytes(h, dst_mac.as_bytes());
            h = fnv_u64(h, *len as u64);
            h = fnv_u64(h, *frame_hash);
            h = fnv_bytes(h, summary.as_bytes());
        }
        NetEvent::Deliver {
            ns,
            src,
            dst,
            len,
            latency_ns,
        } => {
            h = fnv_u64(h, 2);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *src as u64);
            h = fnv_u64(h, *dst as u64);
            h = fnv_u64(h, *len as u64);
            h = fnv_u64(h, *latency_ns);
        }
        NetEvent::Drop {
            ns,
            src,
            dst,
            len,
            reason,
        } => {
            h = fnv_u64(h, 3);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *src as u64);
            h = fnv_u64(h, *dst as u64);
            h = fnv_u64(h, *len as u64);
            h = fnv_u64(h, *reason as u64);
        }
        NetEvent::Duplicate {
            ns,
            src,
            dst,
            len,
            extra_delay_ns,
        } => {
            h = fnv_u64(h, 4);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *src as u64);
            h = fnv_u64(h, *dst as u64);
            h = fnv_u64(h, *len as u64);
            h = fnv_u64(h, *extra_delay_ns);
        }
        NetEvent::Partition {
            ns,
            blocked_pairs,
            asymmetric,
        } => {
            h = fnv_u64(h, 5);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *blocked_pairs as u64);
            h = fnv_u64(h, u64::from(*asymmetric));
        }
        NetEvent::Heal { ns } => {
            h = fnv_u64(h, 6);
            h = fnv_u64(h, *ns);
        }
        NetEvent::NodeCrash { ns, node } => {
            h = fnv_u64(h, 7);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
        }
        NetEvent::NodeRestart {
            ns,
            node,
            boot_count,
        } => {
            h = fnv_u64(h, 8);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
            h = fnv_u64(h, u64::from(*boot_count));
        }
        NetEvent::LinkUpdated {
            ns,
            from,
            to,
            latency_ns,
            jitter_ns,
            drop_ppm,
            duplicate_ppm,
        } => {
            h = fnv_u64(h, 9);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *from as u64);
            h = fnv_u64(h, *to as u64);
            h = fnv_u64(h, *latency_ns);
            h = fnv_u64(h, *jitter_ns);
            h = fnv_u64(h, u64::from(*drop_ppm));
            h = fnv_u64(h, u64::from(*duplicate_ppm));
        }
        NetEvent::Clog {
            ns,
            from,
            to,
            until_ns,
            mode,
        } => {
            h = fnv_u64(h, 10);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, from.map_or(u64::MAX, |v| v as u64));
            h = fnv_u64(h, to.map_or(u64::MAX, |v| v as u64));
            h = fnv_u64(h, *until_ns);
            h = fnv_u64(h, *mode as u64);
        }
        NetEvent::Unclog { ns, from, to } => {
            h = fnv_u64(h, 11);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, from.map_or(u64::MAX, |v| v as u64));
            h = fnv_u64(h, to.map_or(u64::MAX, |v| v as u64));
        }
        NetEvent::NodePause { ns, node } => {
            h = fnv_u64(h, 12);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
        }
        NetEvent::NodeResume { ns, node } => {
            h = fnv_u64(h, 13);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
        }
        NetEvent::ClockStep { ns, node, delta_ns } => {
            h = fnv_u64(h, 14);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
            h = fnv_u64(h, *delta_ns);
        }
        NetEvent::ClockDrift {
            ns,
            node,
            drift_ppm,
        } => {
            h = fnv_u64(h, 15);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
            h = fnv_u64(h, *drift_ppm as u64);
        }
        NetEvent::NemesisToggled { ns, enabled } => {
            h = fnv_u64(h, 16);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, u64::from(*enabled));
        }
        NetEvent::BuggifyToggled { ns, enabled } => {
            h = fnv_u64(h, 17);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, u64::from(*enabled));
        }
        NetEvent::DiskPowerLoss {
            ns,
            node,
            dirty_dropped,
            partial_flushed,
            torn_sectors,
        } => {
            h = fnv_u64(h, 18);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
            h = fnv_u64(h, *dirty_dropped);
            h = fnv_u64(h, *partial_flushed);
            h = fnv_u64(h, *torn_sectors);
        }
        NetEvent::NodeReplace {
            ns,
            node,
            boot_count,
            incarnation,
        } => {
            h = fnv_u64(h, 19);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
            h = fnv_u64(h, u64::from(*boot_count));
            h = fnv_u64(h, u64::from(*incarnation));
        }
        NetEvent::DiskStall { ns, node, until_ns } => {
            h = fnv_u64(h, 20);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
            h = fnv_u64(h, *until_ns);
        }
        NetEvent::DiskUnstall { ns, node } => {
            h = fnv_u64(h, 21);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
        }
        NetEvent::DiskError {
            ns,
            node,
            io_error_ppm,
            until_ns,
        } => {
            h = fnv_u64(h, 22);
            h = fnv_u64(h, *ns);
            h = fnv_u64(h, *node as u64);
            h = fnv_u64(h, u64::from(*io_error_ppm));
            h = fnv_u64(h, *until_ns);
        }
    }
    h
}

fn format_net_event_compact(event: &NetEvent) -> (String, Option<u64>) {
    match event {
        NetEvent::Tx {
            src,
            len,
            frame_hash,
            summary,
            ..
        } => (
            format!("tx node{src} ({len}B): {summary}"),
            Some(*frame_hash),
        ),
        NetEvent::Deliver {
            src,
            dst,
            len,
            latency_ns,
            ..
        } => (
            format!("deliver node{src}->node{dst} ({len}B, +{latency_ns}ns)"),
            None,
        ),
        NetEvent::Drop {
            src,
            dst,
            len,
            reason,
            ..
        } => (
            format!("drop node{src}->node{dst} ({len}B, {reason:?})"),
            None,
        ),
        NetEvent::Duplicate {
            src,
            dst,
            len,
            extra_delay_ns,
            ..
        } => (
            format!("duplicate node{src}->node{dst} ({len}B, +{extra_delay_ns}ns)"),
            None,
        ),
        NetEvent::Partition {
            blocked_pairs,
            asymmetric,
            ..
        } => (
            format!("partition (blocked={blocked_pairs}, asymmetric={asymmetric})"),
            None,
        ),
        NetEvent::Heal { .. } => ("heal".into(), None),
        NetEvent::NodeCrash { node, .. } => (format!("crash node{node}"), None),
        NetEvent::NodeRestart {
            node, boot_count, ..
        } => (format!("restart node{node} (boot {boot_count})"), None),
        NetEvent::NodeReplace {
            node,
            boot_count,
            incarnation,
            ..
        } => (
            format!("replace node{node} (boot {boot_count}, inc {incarnation})"),
            None,
        ),
        NetEvent::LinkUpdated {
            from,
            to,
            latency_ns,
            jitter_ns,
            drop_ppm,
            duplicate_ppm,
            ..
        } => (
            format!(
                "link node{from}->node{to} (lat={latency_ns}ns, jit={jitter_ns}ns, drop={drop_ppm}ppm, dup={duplicate_ppm}ppm)"
            ),
            None,
        ),
        NetEvent::Clog {
            from,
            to,
            until_ns,
            mode,
            ..
        } => (
            format!("clog {from:?}->{to:?} ({mode:?}, until={until_ns}ns)"),
            None,
        ),
        NetEvent::Unclog { from, to, .. } => (format!("unclog {from:?}->{to:?}"), None),
        NetEvent::NodePause { node, .. } => (format!("pause node{node}"), None),
        NetEvent::NodeResume { node, .. } => (format!("resume node{node}"), None),
        NetEvent::ClockStep { node, delta_ns, .. } => {
            (format!("clock_step node{node} (+{delta_ns}ns)"), None)
        }
        NetEvent::ClockDrift {
            node, drift_ppm, ..
        } => (format!("clock_drift node{node} ({drift_ppm}ppm)"), None),
        NetEvent::NemesisToggled { enabled, .. } => (format!("nemesis={enabled}"), None),
        NetEvent::BuggifyToggled { enabled, .. } => (format!("buggify={enabled}"), None),
        NetEvent::DiskPowerLoss {
            node,
            dirty_dropped,
            partial_flushed,
            torn_sectors,
            ..
        } => (
            format!(
                "disk_power_loss node{node} (dropped={dirty_dropped}, partial_flushed={partial_flushed}, torn={torn_sectors})"
            ),
            None,
        ),
        NetEvent::DiskStall { node, until_ns, .. } => {
            (format!("disk_stall node{node} (until={until_ns}ns)"), None)
        }
        NetEvent::DiskUnstall { node, .. } => (format!("disk_unstall node{node}"), None),
        NetEvent::DiskError {
            node,
            io_error_ppm,
            until_ns,
            ..
        } => (
            format!("disk_error node{node} (ppm={io_error_ppm}, until={until_ns}ns)"),
            None,
        ),
    }
}

/// Lifecycle transition recorded on a node for boot-scoped cross-node pair
/// extraction (#1560, #1574).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum LifecycleResetKind {
    Crash,
    Restart,
}

/// One per-`(node, id)` best Antithesis guidance observation recorded in a branch.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct GuidanceBranchObs {
    pub(crate) node: u16,
    pub(crate) id: String,
    pub(crate) kind: falsim_trace::sdk::GuidanceKind,
    pub(crate) maximize: bool,
    pub(crate) best_score: u64,
    pub(crate) best_value: f64,
    pub(crate) at_ns: u64,
    pub(crate) hits: u64,
}

/// One per-property summary accumulated within a branch (and carried across warm roots).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PropertyBranchObs {
    pub(crate) kind: falsim_trace::sdk::PropertyKind,
    pub(crate) must_hit: bool,
    pub(crate) registered: bool,
    pub(crate) hits: u64,
    pub(crate) true_hits: u64,
    pub(crate) false_hits: u64,
    #[serde(default)]
    pub(crate) inconclusive_hits: u64,
}

/// Zero-I/O observer that tracks exit statuses, failed SDK assertions, and
/// node crash/restart lifecycle boundaries on the fly for fast in-memory
/// exploration trials, plus optional post-fork network and console trace
/// capture for divergence diffing.
#[derive(Clone, Debug)]
struct SyscallTriggerWatch {
    patterns: Vec<String>,
    window: (u64, u64),
    seen_sc: Vec<((u64, u64), Vec<u64>)>,
    hits: BTreeMap<(u16, u64), u64>,
}

impl SyscallTriggerWatch {
    fn new(patterns: Vec<String>, window: (u64, u64)) -> Self {
        Self {
            patterns,
            window,
            seen_sc: Vec::new(),
            hits: BTreeMap::new(),
        }
    }

    fn scan_node(
        &mut self,
        slice_ns: u64,
        node: usize,
        sc_key: (u64, u64),
        raw_syscalls: Option<&[u8]>,
        record_hits: bool,
    ) {
        if record_hits && slice_ns >= self.window.1 {
            return;
        }
        let in_window = record_hits && slice_ns >= self.window.0 && slice_ns < self.window.1;
        let node16 = node as u16;
        if let Some(sc_bytes) = raw_syscalls {
            if self.seen_sc.len() <= node {
                self.seen_sc
                    .resize_with(node + 1, || ((u64::MAX, u64::MAX), Vec::new()));
            }
            let (prev_key, bits) = &mut self.seen_sc[node];
            if *prev_key != sc_key {
                *prev_key = sc_key;
                bits.fill(0);
            }
            let arch = Coverage::raw_syscall_arch(sc_bytes);
            let patterns = &self.patterns;
            let hits = &mut self.hits;
            Coverage::scan_raw_syscalls(sc_bytes, |slot_idx, entry| {
                let word = slot_idx >> 6;
                let mask = 1u64 << (slot_idx & 63);
                if word >= bits.len() {
                    bits.resize(word + 1, 0);
                }
                if bits[word] & mask == 0 {
                    bits[word] |= mask;
                    if in_window
                        && let Some(sc_name) =
                            falsim_vmm::syscall_names::syscall_name(arch, entry.nr)
                        && patterns
                            .iter()
                            .any(|p| crate::explore::glob_match(p, sc_name))
                    {
                        let sc_hash = falsim_vmm::coverage::name_hash(
                            format!("syscall:{sc_name}").as_bytes(),
                        );
                        hits.entry((node16, sc_hash))
                            .and_modify(|prev| *prev = (*prev).min(slice_ns))
                            .or_insert(slice_ns);
                    }
                }
            });
        }
    }
}

#[derive(Clone)]
pub(crate) struct InMemoryJudgeObserver {
    pub(crate) audits: crate::explore::audit::Log,
    pub(crate) interventions: crate::intervention::Controller,
    pub(crate) probe_trace: Option<crate::explore::order::Trace>,
    pub(crate) statuses: Vec<Option<i32>>,
    pub(crate) failed_assertions: Vec<Vec<FailedAssertion>>,
    /// Crash/restart lifecycle boundaries `(ns, node, kind)` so cross-node pair
    /// extraction orders crashes after equal-time pre-crash probes and restarts
    /// before equal-time post-restart probes (#1560, #1574).
    pub(crate) lifecycle_resets: Vec<(u64, usize, LifecycleResetKind)>,
    /// Best live Antithesis guidance score per `(node, id)` in this branch.
    pub(crate) guidance: BTreeMap<(u16, String), GuidanceBranchObs>,
    /// Per-property catalog declarations and evaluations observed in this branch.
    pub(crate) properties: BTreeMap<String, PropertyBranchObs>,
    init_marks: Vec<falsim_trace::InitMarks>,
    node_slice_ns: Vec<u64>,
    trace: Option<DivergenceTraceCapture>,
    /// Optional non-barrier guest signal name (`http://falsim/signal/<name>`)
    /// that stops the warm-root boot immediately at the matching round.
    stop_on_signal: Option<String>,
    signal_matched: bool,
    /// Optional per-round watcher for `syscall:<name>` trigger patterns.
    syscall_trigger_watch: Option<SyscallTriggerWatch>,
    /// Pending `http://falsim/sim/<op>` control barrier requests.
    pub(crate) pending_guest_control:
        std::collections::VecDeque<falsim_vmm::control::ControlSignal>,
    /// Pending `POST http://falsim/fork` requests (rejected cleanly in explore).
    pending_guest_fork: Vec<falsim_vmm::control::ControlSignal>,
    /// Non-internal guest control signals (and synthetic Antithesis lifecycle
    /// mark signals) recorded so far in this branch.
    signals: Vec<falsim_vmm::control::ControlSignal>,
    /// Next sequence number for synthetic mark signals (matches `SessionRecorder`).
    next_mark_signal_seq: u64,
    /// Cluster node names indexed by node id (for `/sim/feed` and guest LTL).
    node_names: Vec<String>,
    /// Last observed canonical cluster virtual timestamp (ns).
    /// Cluster time of the trace event about to arrive as a record.
    event_ns: Option<u64>,
    /// Sequenced infrastructure + observation event feed (`POST /sim/feed`).
    sim_events: crate::guest_ltl::SimEventLog,
    /// Host-side tracker for guest-owned live LTL properties (`POST /sim/ltl`).
    guest_ltl: crate::guest_ltl::GuestLtlTracker,
    /// Optional host-side streaming LTL monitor cloned into each exploration branch.
    ltl: Option<falsim_trace::ltl::LiveMonitor>,
}

impl InMemoryJudgeObserver {
    fn next_mark_seq_from(signals: &[falsim_vmm::control::ControlSignal]) -> u64 {
        signals
            .iter()
            .filter(|s| s.seq >= crate::guest_control::SYNTHETIC_MARK_SEQ_BASE)
            .map(|s| s.seq.saturating_add(1))
            .max()
            .unwrap_or(crate::guest_control::SYNTHETIC_MARK_SEQ_BASE)
    }

    pub(crate) fn new(nodes: usize) -> Self {
        Self {
            probe_trace: None,
            statuses: vec![None; nodes],
            failed_assertions: vec![Vec::new(); nodes],
            lifecycle_resets: Vec::new(),
            guidance: BTreeMap::new(),
            properties: BTreeMap::new(),
            init_marks: vec![falsim_trace::InitMarks::default(); nodes],
            node_slice_ns: vec![0; nodes],
            trace: None,
            stop_on_signal: None,
            signal_matched: false,
            syscall_trigger_watch: None,
            audits: Default::default(),
            interventions: Default::default(),
            pending_guest_control: Default::default(),
            pending_guest_fork: Vec::new(),
            signals: Vec::new(),
            next_mark_signal_seq: crate::guest_control::SYNTHETIC_MARK_SEQ_BASE,
            node_names: (0..nodes).map(|i| format!("node{i}")).collect(),
            event_ns: None,
            sim_events: crate::guest_ltl::SimEventLog::default(),
            guest_ltl: crate::guest_ltl::GuestLtlTracker::default(),
            ltl: None,
        }
    }

    /// Preserve the guest-visible prefix without importing parent failures,
    /// coverage guidance or trace capture into a disposable computation.
    pub(crate) fn for_audit(
        statuses: &[Option<i32>],
        signals: &[falsim_vmm::control::ControlSignal],
        node_slice_ns: &[u64],
        interventions: &crate::intervention::Controller,
        pending: impl Iterator<Item = falsim_vmm::control::ControlSignal>,
        monitors: crate::guest_ltl::Monitors,
    ) -> Self {
        Self {
            node_names: monitors.node_names,
            sim_events: monitors.sim_events,
            guest_ltl: monitors.guest_ltl,
            ltl: monitors.ltl,
            audits: crate::explore::audit::Log {
                exits: Some(Vec::new()),
                ..Default::default()
            },
            statuses: statuses.to_vec(),
            signals: signals.to_vec(),
            next_mark_signal_seq: Self::next_mark_seq_from(signals),
            node_slice_ns: node_slice_ns.to_vec(),
            interventions: interventions.clone(),
            pending_guest_control: pending.collect(),
            ..Self::new(statuses.len())
        }
    }

    pub(crate) fn from_warm_root(
        statuses: Vec<Option<i32>>,
        failed_assertions: Vec<Vec<FailedAssertion>>,
        lifecycle_resets: Vec<(u64, usize, LifecycleResetKind)>,
        node_slice_ns: Vec<u64>,
        guidance: Vec<GuidanceBranchObs>,
        properties: BTreeMap<String, PropertyBranchObs>,
        signals: Vec<falsim_vmm::control::ControlSignal>,
    ) -> Self {
        let nodes = statuses.len();
        let next_mark_signal_seq = Self::next_mark_seq_from(&signals);
        let guidance_map = guidance
            .into_iter()
            .map(|g| ((g.node, g.id.clone()), g))
            .collect();
        Self {
            probe_trace: None,
            statuses,
            failed_assertions,
            lifecycle_resets,
            guidance: guidance_map,
            properties,
            init_marks: vec![falsim_trace::InitMarks::default(); nodes],
            node_slice_ns,
            trace: None,
            stop_on_signal: None,
            signal_matched: false,
            syscall_trigger_watch: None,
            audits: Default::default(),
            interventions: Default::default(),
            pending_guest_control: Default::default(),
            pending_guest_fork: Vec::new(),
            signals,
            next_mark_signal_seq,
            node_names: (0..nodes).map(|i| format!("node{i}")).collect(),
            event_ns: None,
            sim_events: crate::guest_ltl::SimEventLog::default(),
            guest_ltl: crate::guest_ltl::GuestLtlTracker::default(),
            ltl: None,
        }
    }

    pub(crate) fn set_node_names(&mut self, node_names: Vec<String>) {
        self.node_names = node_names;
    }

    pub(crate) fn sim_events_snapshot(&self) -> crate::guest_ltl::SimEventLog {
        self.sim_events.clone()
    }

    pub(crate) fn guest_ltl_snapshot(&self) -> crate::guest_ltl::GuestLtlTracker {
        self.guest_ltl.clone_for_branch()
    }

    pub(crate) fn restore_guest_ltl_state(
        &mut self,
        sim_events: crate::guest_ltl::SimEventLog,
        guest_ltl: crate::guest_ltl::GuestLtlTracker,
        root_ns: u64,
    ) {
        self.sim_events = sim_events;
        self.sim_events.note_clock(root_ns);
        self.guest_ltl = guest_ltl;
    }

    pub(crate) fn set_ltl(
        &mut self,
        node_names: Vec<String>,
        properties: Vec<falsim_trace::ltl::LtlProperty>,
    ) {
        self.node_names = node_names.clone();
        if properties.is_empty() {
            self.ltl = None;
            return;
        }
        self.ltl = Some(falsim_trace::ltl::LiveMonitor::new(
            falsim_trace::ltl::LtlMonitor::new(node_names, properties, true),
        ));
    }

    pub(crate) fn should_stop_ltl_fail_fast(&self) -> bool {
        self.guest_ltl.should_stop_fail_fast()
            || self
                .ltl
                .as_ref()
                .is_some_and(|m| m.monitor().should_stop_fail_fast())
    }

    pub(crate) fn sim_feed_poll(
        &mut self,
        sig: &falsim_vmm::control::ControlSignal,
        since_seq: u64,
        wait_until_ns: Option<u64>,
        max_events: usize,
    ) {
        self.sim_events
            .park_waiter(crate::guest_ltl::ParkedEventWaiter {
                barrier_name: sig.name.clone(),
                node: sig.node,
                asked_ns: sig.ns,
                since_seq,
                wait_until_ns,
                max_events,
            });
    }

    fn keep_signal(&mut self, signal: falsim_vmm::control::ControlSignal) {
        if self
            .stop_on_signal
            .as_deref()
            .is_some_and(|name| crate::explore::matches_warm_signal(name, &signal))
        {
            self.signal_matched = true;
        }
        self.signals.push(signal);
    }

    pub(crate) fn sim_observe(&mut self, obs: crate::guest_ltl::Observation) {
        let (node, key, value) = (obs.node.clone(), obs.key.clone(), obs.value.clone());
        let (ns, step) = (obs.asked_ns, obs.step);
        if self.sim_events.observe(obs)
            && let Some(mon) = &mut self.ltl
        {
            mon.observe(node, key, value, ns, step);
        }
    }

    pub(crate) fn sim_ltl(
        &mut self,
        src_node: usize,
        cluster_ns: u64,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.guest_ltl
            .handle_action(src_node, cluster_ns, &self.sim_events, body)
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    pub(crate) fn drain_ready_event_waiters(
        &mut self,
        cluster_ns: u64,
    ) -> Vec<crate::guest_ltl::ReadyEventWaiter> {
        self.sim_events.drain_ready_waiters(cluster_ns)
    }

    #[cfg(test)]
    pub(crate) fn finalize_ltl(
        &mut self,
        end_ns: u64,
    ) -> Vec<falsim_trace::ltl::LtlPropertyResult> {
        self.finalize_ltl_with_cutoff(end_ns, false)
    }

    pub(crate) fn finalize_ltl_with_cutoff(
        &mut self,
        end_ns: u64,
        budget_cutoff: bool,
    ) -> Vec<falsim_trace::ltl::LtlPropertyResult> {
        let host_fail_fast = self
            .ltl
            .as_ref()
            .is_some_and(|m| m.monitor().should_stop_fail_fast());
        let mut out = match self.ltl.as_mut() {
            Some(mon) => mon.finalize(end_ns, budget_cutoff),
            None => Vec::new(),
        };
        out.extend(
            self.guest_ltl
                .finalize(
                    end_ns,
                    budget_cutoff,
                    host_fail_fast,
                    &self.sim_events,
                    &self.node_names,
                ),
        );
        out
    }

    pub(crate) fn drain_ltl_obligations(&mut self) -> Vec<falsim_trace::ltl::ObligationFrontier> {
        let mut out = match self.ltl.as_mut() {
            Some(mon) => mon.monitor_mut().drain_new_obligations(),
            None => Vec::new(),
        };
        out.extend(self.guest_ltl.drain_new_obligations());
        out
    }

    pub(crate) fn drain_ltl_triggers(&mut self) -> Vec<crate::guest_ltl::ObligationTrigger> {
        self.guest_ltl.drain_obligation_triggers()
    }

    pub(crate) fn set_stop_on_signal(&mut self, name: Option<String>) {
        self.stop_on_signal = name;
        self.signal_matched = false;
    }

    /// Configures per-round syscall trigger watching for `patterns` inside
    /// Returns whether this cached observer already tracks the exact
    /// `(patterns, window)` syscall trigger watch needed by the branch.
    pub(crate) fn has_compatible_syscall_watch(
        &self,
        patterns: &[String],
        window: (u64, u64),
    ) -> bool {
        if patterns.is_empty() {
            return true;
        }
        self.syscall_trigger_watch
            .as_ref()
            .is_some_and(|w| w.patterns.as_slice() == patterns && w.window == window)
    }

    /// Configures per-round syscall trigger watching for `patterns` within
    /// `[window.0, window.1)`. On fork cache hits with matching patterns and
    /// window, keeps prefix `hits` intact while re-seeding `seen_sc` against
    /// the post-rewind `(vm_gen, syscall_clear_gen)` so restored slots never
    /// re-trigger spuriously after `Cluster::rewind` bumps `syscall_clear_gen`.
    pub(crate) fn configure_syscall_trigger_watch(
        &mut self,
        patterns: &[String],
        window: (u64, u64),
        cluster: &Cluster,
    ) -> Result<()> {
        if patterns.is_empty() {
            self.syscall_trigger_watch = None;
            return Ok(());
        }
        if let Some(existing) = self.syscall_trigger_watch.as_mut()
            && existing.patterns.as_slice() == patterns
            && existing.window == window
        {
            cluster.visit_node_coverage_raw(|meta, _region, syscalls, _carry| {
                existing.scan_node(
                    0,
                    meta.node_idx,
                    (meta.vm_gen, meta.syscall_clear_gen),
                    syscalls,
                    false,
                );
            })?;
            return Ok(());
        }
        let mut watch = SyscallTriggerWatch::new(patterns.to_vec(), window);
        cluster.visit_node_coverage_raw(|meta, _region, syscalls, _carry| {
            watch.scan_node(
                0,
                meta.node_idx,
                (meta.vm_gen, meta.syscall_clear_gen),
                syscalls,
                false,
            );
        })?;
        self.syscall_trigger_watch = Some(watch);
        Ok(())
    }

    // Keep coverage and syscall baselines, but give the continuation its
    // own sample of order pairs and first crossings after the last choice.
    pub(crate) fn begin_continuation(&mut self, at_ns: u64) {
        if let Some(trace) = &mut self.probe_trace {
            trace.begin_continuation(at_ns);
        }
        if let Some(watch) = &mut self.syscall_trigger_watch {
            watch.hits.clear();
        }
        self.guest_ltl.begin_continuation(at_ns);
    }

    /// See [`crate::guest_ltl::Monitors`].
    pub(crate) fn monitors(&self) -> crate::guest_ltl::Monitors {
        crate::guest_ltl::Monitors {
            node_names: self.node_names.clone(),
            sim_events: self.sim_events.clone(),
            guest_ltl: self.guest_ltl.clone_for_branch(),
            ltl: self.ltl.as_ref().map(falsim_trace::ltl::LiveMonitor::clone_for_branch),
        }
    }

    /// Temporal property evidence that a disposable copy adds to its parent's.
    /// `returned` says the computation is over, so a monitor it started and
    /// never finished will not be finished by anyone.
    pub(crate) fn monitor_failures(&self, parent: &Self, returned: bool) -> Vec<String> {
        let mut failures = self.guest_ltl.failures_since(&parent.guest_ltl, returned);
        let host = |obs: &Self| -> Vec<falsim_trace::ltl::LtlViolation> {
            let results = obs.ltl.as_ref().map(|m| m.monitor().results(0));
            results.into_iter().flatten().flat_map(|r| r.violations).collect()
        };
        let before = host(parent);
        let new = host(self).into_iter().filter(|v| !before.contains(v));
        failures.extend(new.map(|v| v.to_string()));
        failures
    }

    pub(crate) fn syscall_trigger_hits(&self) -> Vec<(u16, u64, u8, u64)> {
        let Some(watch) = self.syscall_trigger_watch.as_ref() else {
            return Vec::new();
        };
        watch
            .hits
            .iter()
            .map(|(&(node, hash), &at_ns)| (node, hash, 1u8, at_ns))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn enable_syscall_trigger_watch_for_test(
        &mut self,
        patterns: Vec<String>,
        window: (u64, u64),
    ) {
        self.syscall_trigger_watch = Some(SyscallTriggerWatch::new(patterns, window));
    }

    #[cfg(test)]
    pub(crate) fn resync_syscall_trigger_watch_for_test(
        &mut self,
        node: usize,
        vm_gen: u64,
        syscall_clear_gen: u64,
        raw_syscalls: Option<&[u8]>,
    ) {
        if let Some(watch) = self.syscall_trigger_watch.as_mut() {
            watch.scan_node(0, node, (vm_gen, syscall_clear_gen), raw_syscalls, false);
        }
    }

    /// Clones a warm-root observer for a fresh branch falsim: preserves warm-up
    /// exit statuses, failed assertions, lifecycle boundaries, and property
    /// catalog registrations (`kind`, `must_hit`, `registered`), while resetting
    /// warm-up evaluation counts (`hits`, `true_hits`, `false_hits`) and
    /// `guidance` so pre-branch warm-up counts are not re-added on every branch.
    pub(crate) fn clone_for_branch(&self) -> Self {
        let mut out = self.clone();
        out.guidance.clear();
        out.syscall_trigger_watch = None;
        out.pending_guest_control.clear();
        out.pending_guest_fork.clear();
        for prop in out.properties.values_mut() {
            prop.hits = 0;
            prop.true_hits = 0;
            prop.false_hits = 0;
            prop.inconclusive_hits = 0;
        }
        out.guest_ltl = self.guest_ltl.clone_for_branch();
        if let Some(mon) = &self.ltl {
            out.ltl = Some(mon.clone_for_branch());
        }
        out
    }

    pub(crate) fn signal_matched(&self) -> bool {
        self.signal_matched
    }

    pub(crate) fn drain_pending_guest_fork(&mut self) -> Vec<falsim_vmm::control::ControlSignal> {
        std::mem::take(&mut self.pending_guest_fork)
    }

    pub(crate) fn has_pending_guest_rpc(&self) -> bool {
        !self.pending_guest_control.is_empty() || !self.pending_guest_fork.is_empty()
    }

    pub(crate) fn signals(&self) -> &[falsim_vmm::control::ControlSignal] {
        &self.signals
    }

    pub(crate) fn clear_status(&mut self, node: usize) {
        if let Some(slot) = self.statuses.get_mut(node) {
            *slot = None;
        }
        if let Some(marks) = self.init_marks.get_mut(node) {
            *marks = falsim_trace::InitMarks::default();
        }
    }

    pub(crate) fn node_slice_ns(&self) -> &[u64] {
        &self.node_slice_ns
    }

    pub(crate) fn enable_trace(&mut self, from_ns: u64) {
        for t in &mut self.node_slice_ns {
            *t = (*t).max(from_ns);
        }
        self.trace = Some(DivergenceTraceCapture::new(self.statuses.len(), from_ns));
    }

    pub(crate) fn take_trace(&mut self) -> Option<CapturedTrace> {
        let mut tr = self.trace.take()?;
        tr.flush_partial();
        Some(CapturedTrace {
            net_events: tr.net_events,
            console_lines: tr.console_lines,
            net_truncated: tr.net_truncated,
            log_truncated: tr.log_truncated,
        })
    }
}

impl ClusterObserver for InMemoryJudgeObserver {
    fn trace_event(&mut self, _node: usize, _boot: u32, ns: u64, _event: &Event) {
        self.event_ns = Some(ns);
    }

    fn wants_slice_probes(&self) -> bool {
        self.probe_trace.as_ref().is_some_and(|t| !t.full())
    }

    fn slice_probes(
        &mut self,
        node: usize,
        boot: u32,
        end_ns: u64,
        probes: &[falsim_vmm::cluster::ObservedSliceProbe],
    ) {
        if let Some(trace) = &mut self.probe_trace {
            trace.record(node, boot, end_ns, probes);
        }
    }

    fn wants_trace_records(&self) -> bool {
        self.ltl
            .as_ref()
            .is_some_and(|m| m.monitor().needs_full_trace_records())
    }

    fn control_signal(&mut self, signal: &falsim_vmm::control::ControlSignal) {
        if crate::guest_control::is_internal_guest_control_signal(signal) {
            self.pending_guest_control.push_back(signal.clone());
            return;
        }
        if crate::guest_control::is_guest_fork_signal(signal) {
            self.pending_guest_fork.push(signal.clone());
            return;
        }
        let node_name = self
            .node_names
            .get(signal.node)
            .cloned()
            .unwrap_or_else(|| format!("node{}", signal.node));
        self.sim_events.push_signal(
            signal.ns,
            node_name,
            None,
            &signal.name,
            &signal.payload,
        );
        if let Some(mon) = &mut self.ltl {
            mon.on_control_signal(signal.node, &signal.name, &signal.payload, signal.ns);
        }
        self.keep_signal(signal.clone());
    }

    fn on_quiescent(
        &mut self,
        cluster_ns: u64,
        _state: &falsim_vmm::cluster::QuiescentState,
    ) -> bool {
        if let Some(mon) = &mut self.ltl {
            mon.on_quiescent(cluster_ns);
            return mon.monitor().should_stop_fail_fast();
        }
        false
    }

    fn stop(&self) -> bool {
        self.signal_matched
            || !self.pending_guest_control.is_empty()
            || !self.pending_guest_fork.is_empty()
            || self.sim_events.has_ready_waiter()
            || self.should_stop_ltl_fail_fast()
    }

    fn next_wake_ns(&self) -> Option<u64> {
        let feed_wake = self.sim_events.next_wake_ns();
        let ltl_wake = self
            .ltl
            .as_ref()
            .and_then(falsim_trace::ltl::LiveMonitor::next_wake_ns);
        [feed_wake, ltl_wake].into_iter().flatten().min()
    }

    fn on_clock_advance(&mut self, cluster_ns: u64) {
        self.sim_events.note_clock(cluster_ns);
        if let Some(mon) = &mut self.ltl {
            mon.advance(cluster_ns);
        }
    }

    fn node_slice_time(&mut self, node: usize, cluster_ns: u64) {
        if let Some(slot) = self.node_slice_ns.get_mut(node) {
            *slot = (*slot).max(cluster_ns);
        }
        if let Some(mon) = &mut self.ltl {
            mon.note_activity();
        }
    }

    fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
        if record.len() < 6 {
            return;
        }
        let kind = u16::from_le_bytes([record[4], record[5]]);
        let ltl_wants_all = self
            .ltl
            .as_ref()
            .is_some_and(|m| m.monitor().needs_full_trace_records());
        // Only Mark (10), Console (1, when capturing a divergence trace), or
        // full events when an active LTL property references them need decode.
        if kind != 10 && !(kind == 1 && self.trace.is_some()) && !ltl_wants_all {
            return;
        }
        let Ok(event) = Event::decode(step, record) else {
            return;
        };
        let at_ns = self.event_ns.take().unwrap_or_else(|| {
            let slice_ns = self.node_slice_ns.get(node).copied();
            slice_ns.unwrap_or(event.ns).max(event.ns)
        });
        if let Some(mon) = &mut self.ltl {
            mon.on_guest_event(node, &event, at_ns);
        }
        match &event.kind {
            EventKind::Console { text } => {
                if let Some(tr) = &mut self.trace {
                    let at_ns = self
                        .node_slice_ns
                        .get(node)
                        .copied()
                        .unwrap_or(tr.from_ns);
                    tr.push_bytes(node, at_ns, text.as_bytes());
                }
            }
            EventKind::Mark { .. } => {
                let node_name = self.node_names.get(node).cloned();
                let node_name = node_name.unwrap_or_else(|| format!("node{node}"));
                self.sim_events.push_mark(at_ns, &node_name, &event);
                if let Some(falsim_init::Mark::Exit { status }) =
                    self.init_marks[node].mark(&event)
                {
                    if status != 0
                        && let Some(exits) = &mut self.audits.exits
                    {
                        exits.push((node, status));
                    }
                    self.statuses[node] = Some(status);
                }
                if let Some(mark) = event.sdk_mark()
                    && mark.is_failed_assertion()
                {
                    self.failed_assertions[node].push(FailedAssertion {
                        step: event.step,
                        pid: event.pid,
                        tid: event.tid,
                        text: mark.words(),
                    });
                }
                if let Some(prop) = event.property_event() {
                    let entry = self
                        .properties
                        .entry(prop.id)
                        .or_insert(PropertyBranchObs {
                            kind: prop.kind,
                            must_hit: prop.must_hit,
                            registered: false,
                            hits: 0,
                            true_hits: 0,
                            false_hits: 0,
                            inconclusive_hits: 0,
                        });
                    if prop.must_hit {
                        entry.must_hit = true;
                        if entry.kind == falsim_trace::sdk::PropertyKind::AlwaysOrUnreachable
                            && prop.kind == falsim_trace::sdk::PropertyKind::Always
                        {
                            entry.kind = falsim_trace::sdk::PropertyKind::Always;
                        }
                    }
                    if !prop.hit {
                        entry.registered = true;
                    } else {
                        entry.hits = entry.hits.saturating_add(1);
                        if prop.condition {
                            entry.true_hits = entry.true_hits.saturating_add(1);
                        } else {
                            entry.false_hits = entry.false_hits.saturating_add(1);
                        }
                    }
                }
                if let Some(g) = event.antithesis_guidance() {
                    let at_ns = self.node_slice_ns.get(node).copied().unwrap_or(0);
                    let node_u16 = node as u16;
                    self.guidance
                        .entry((node_u16, g.id.clone()))
                        .and_modify(|cur| {
                            cur.hits = cur.hits.saturating_add(1);
                            if g.score > cur.best_score
                                || (g.score == cur.best_score && at_ns < cur.at_ns)
                            {
                                cur.best_score = g.score;
                                cur.best_value = g.value;
                                cur.at_ns = at_ns;
                            }
                        })
                        .or_insert(GuidanceBranchObs {
                            node: node_u16,
                            id: g.id,
                            kind: g.kind,
                            maximize: g.maximize,
                            best_score: g.score,
                            best_value: g.value,
                            at_ns,
                            hits: 1,
                        });
                }
                if let Some((name, payload)) = event.antithesis_signal() {
                    let seq = self.next_mark_signal_seq;
                    self.next_mark_signal_seq = seq.saturating_add(1);
                    let ns = self.node_slice_ns.get(node).copied().unwrap_or(0);
                    let sig = falsim_vmm::control::ControlSignal {
                        seq,
                        ns,
                        node,
                        name,
                        payload,
                        barrier: false,
                        conn_id: None,
                    };
                    // The feed and properties already have it from the mark.
                    self.keep_signal(sig);
                }
            }
            _ => {}
        }
    }

    fn node_serial(&mut self, node: usize, _step: u64, byte: u8) {
        let Some(tr) = &mut self.trace else {
            return;
        };
        let at_ns = self
            .node_slice_ns
            .get(node)
            .copied()
            .unwrap_or(tr.from_ns);
        tr.push_bytes(node, at_ns, &[byte]);
    }

    fn net_event(&mut self, event: &NetEvent) {
        self.sim_events.push_net_event(event, &self.node_names);
        if let Some(mon) = &mut self.ltl {
            mon.on_net_event(event);
        }
        match event {
            NetEvent::NodeCrash { ns, node } => {
                self.lifecycle_resets
                    .push((*ns, *node, LifecycleResetKind::Crash));
            }
            NetEvent::NodeRestart { ns, node, .. } => {
                if let Some(marks) = self.init_marks.get_mut(*node) {
                    *marks = falsim_trace::InitMarks::default();
                }
                if let Some(st) = self.statuses.get_mut(*node) {
                    *st = None;
                }
                self.lifecycle_resets
                    .push((*ns, *node, LifecycleResetKind::Restart));
            }
            NetEvent::NodeReplace { ns, node, .. } => {
                if let Some(marks) = self.init_marks.get_mut(*node) {
                    *marks = falsim_trace::InitMarks::default();
                }
                if let Some(st) = self.statuses.get_mut(*node) {
                    *st = None;
                }
                self.lifecycle_resets
                    .push((*ns, *node, LifecycleResetKind::Crash));
                self.lifecycle_resets
                    .push((*ns, *node, LifecycleResetKind::Restart));
            }
            _ => {}
        }
        let Some(tr) = &mut self.trace else {
            return;
        };
        if event.ns() < tr.from_ns {
            return;
        }
        if tr.net_events.len() >= MAX_TRACED_NET_EVENTS {
            tr.net_truncated = true;
            return;
        }
        let (summary, frame_hash) = format_net_event_compact(event);
        tr.net_events.push(TracedNetEvent {
            ns: event.ns(),
            fingerprint: fingerprint_net_event(event),
            summary,
            frame_hash,
        });
    }

    fn wants_syscall_round_watch(&self) -> bool {
        self.syscall_trigger_watch.is_some()
    }

    fn on_round_syscalls(
        &mut self,
        slice_ns: u64,
        node: usize,
        vm_gen: u64,
        syscall_clear_gen: u64,
        raw_syscalls: Option<&[u8]>,
    ) {
        if let Some(watch) = self.syscall_trigger_watch.as_mut() {
            watch.scan_node(
                slice_ns,
                node,
                (vm_gen, syscall_clear_gen),
                raw_syscalls,
                true,
            );
        }
    }
}

/// Outcome of an in-memory cluster trial with zero trace/manifest disk I/O.
#[derive(Clone, Debug)]
pub struct ClusterEvalResult {
    pub passed: bool,
    pub stop: ClusterStop,
    pub cluster_ns: u64,
    pub cluster_step: u64,
    pub wall_ms: u64,
    pub failure_reasons: Vec<String>,
}

impl ClusterRun {
    /// Executes a [`ClusterConfig`] purely in memory (`DirtyLog::Off`, zero
    /// trace/network/manifest disk writes) and computes the exact same pass/fail
    /// verdict as [`ClusterRun::record`].
    pub fn evaluate_in_memory(
        mut cfg: ClusterConfig,
        wall_timeout: Option<Duration>,
    ) -> Result<ClusterEvalResult> {
        crate::cluster_session::branch_sources(&mut cfg)?;
        let started = Instant::now();
        let deadline = wall_timeout.map(|d| started + d);
        let stop_when = cfg.stop_when;
        let node_meta: Vec<(String, NodeRole)> = cfg
            .nodes
            .iter()
            .map(|n| (n.name.clone(), n.role))
            .collect();
        let node_names: Vec<String> = node_meta.iter().map(|(n, _)| n.clone()).collect();

        let mut cluster = Cluster::boot(cfg, DirtyLog::Off)?;
        let mut observer = InMemoryJudgeObserver::new(node_meta.len());
        let outcome = crate::explore::run_warm_with_guest_control(
            &mut cluster,
            &mut observer,
            &node_names,
            &node_meta,
            None,
            deadline,
        )?;
        let wall_ms = started.elapsed().as_millis() as u64;

        let mut failure_reasons = Vec::new();
        for (idx, (name, role)) in node_meta.iter().enumerate() {
            let no = &outcome.nodes[idx];
            let assertions = std::mem::take(&mut observer.failed_assertions[idx]);
            let node_verdict = judge_cluster_node_with_assertions(
                *role,
                stop_when,
                outcome.stop,
                observer.statuses[idx],
                no.crashed,
                assertions,
            );
            if let Verdict::Failed { reasons } = &node_verdict {
                for r in reasons {
                    failure_reasons.push(format!("node {name}: {}", format_reason(r)));
                }
            }
        }
        append_cluster_stop_failure(outcome.stop, stop_when, &mut failure_reasons);
        if outcome.stop == ClusterStop::Paused {
            failure_reasons.push("cluster paused unexpectedly before completion".into());
        }

        crate::recovery::check(
            cluster.switch_config().recovery_at_ns,
            &outcome,
            observer.signals(),
            &mut failure_reasons,
        );

        Ok(ClusterEvalResult {
            passed: failure_reasons.is_empty(),
            stop: outcome.stop,
            cluster_ns: outcome.cluster_ns,
            cluster_step: outcome.cluster_step,
            wall_ms,
            failure_reasons,
        })
    }

    /// Evaluates one `falsim check` / narrowing trial with the exact same
    /// guest-control contract as the recorded baseline: runs purely in memory
    /// when the guest never calls `/sim/*` or `/fork`, and falls back to an
    /// unpublished `ClusterSession` when it does so `/sim/report`, `/sim/cat`,
    /// `/sim/files`, `/sim/coverage`, and full `/sim/status` behave identically
    /// to `ClusterRun::record`.
    #[allow(
        clippy::too_many_arguments,
        reason = "check trial evaluator takes template, schedule parameters, and wall timeout"
    )]
    fn evaluate_for_check(
        home: &Home,
        template: &PreparedClusterTemplate,
        seed: u64,
        schedule: u64,
        fault_window: Range<u64>,
        nemesis_enabled: bool,
        buggify_enabled: bool,
        parallel: bool,
        wall_timeout: Option<Duration>,
        skip_in_memory_probe: bool,
    ) -> Result<ClusterEvalResult> {
        let mut needs_full_session = skip_in_memory_probe;
        if !needs_full_session {
            let mut cfg = template.materialize_config(
                seed,
                schedule,
                fault_window.clone(),
                nemesis_enabled,
                buggify_enabled,
                parallel,
            );
            crate::cluster_session::branch_sources(&mut cfg)?;
            let started = Instant::now();
            let deadline = wall_timeout.map(|d| started + d);
            let stop_when = cfg.stop_when;
            let recovery_at_ns = cfg.network.recovery_at_ns;
            let node_meta: Vec<(String, NodeRole)> = cfg
                .nodes
                .iter()
                .map(|n| (n.name.clone(), n.role))
                .collect();

            let mut cluster = Cluster::boot(cfg, DirtyLog::Off)?;
            let mut observer = InMemoryJudgeObserver::new(node_meta.len());
            let outcome = loop {
                let mut out = cluster.run(&mut observer, None, deadline)?;
                if observer.has_pending_guest_rpc() {
                    needs_full_session = true;
                    break out;
                }
                if out.stop != ClusterStop::Paused {
                    break out;
                }
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    out.stop = ClusterStop::TimedOut;
                    break out;
                }
            };
            drop(cluster);

            if !needs_full_session {
                let wall_ms = started.elapsed().as_millis() as u64;
                let mut failure_reasons = Vec::new();
                for (idx, (name, role)) in node_meta.iter().enumerate() {
                    let no = &outcome.nodes[idx];
                    let assertions = std::mem::take(&mut observer.failed_assertions[idx]);
                    let node_verdict = judge_cluster_node_with_assertions(
                        *role,
                        stop_when,
                        outcome.stop,
                        observer.statuses[idx],
                        no.crashed,
                        assertions,
                    );
                    if let Verdict::Failed { reasons } = &node_verdict {
                        for r in reasons {
                            failure_reasons.push(format!("node {name}: {}", format_reason(r)));
                        }
                    }
                }
                append_cluster_stop_failure(outcome.stop, stop_when, &mut failure_reasons);
                if outcome.stop == ClusterStop::Paused {
                    failure_reasons.push("cluster paused unexpectedly before completion".into());
                }

                crate::recovery::check(
                    recovery_at_ns,
                    &outcome,
                    observer.signals(),
                    &mut failure_reasons,
                );

                return Ok(ClusterEvalResult {
                    passed: failure_reasons.is_empty(),
                    stop: outcome.stop,
                    cluster_ns: outcome.cluster_ns,
                    cluster_step: outcome.cluster_step,
                    wall_ms,
                    failure_reasons,
                });
            }
        }

        // Authoritative single-execution fallback using the exact same
        // `ClusterSession` guest-control contract and full `wall_timeout`
        // budget as the recorded baseline and differing reruns.
        let started = Instant::now();
        let prepared = template.materialize(
            seed,
            schedule,
            fault_window,
            nemesis_enabled,
            buggify_enabled,
            parallel,
        )?;
        let mut session = crate::cluster_session::ClusterSession::start_prepared(
            home.clone(),
            prepared,
            Keyframes::Skip,
            false,
        )?;
        session.set_suppress_result_file(true);
        let adv = session.advance(None, None, wall_timeout)?;
        let mut captured: Option<(bool, ClusterStop, Vec<String>)> = None;
        let _ = session.finish_if(None, None, |verdict, stop| {
            let mut reasons = match verdict {
                ClusterVerdict::Passed => Vec::new(),
                ClusterVerdict::Failed { reasons } => reasons.clone(),
                ClusterVerdict::Unfinished => vec!["cluster unfinished".into()],
            };
            if stop == ClusterStop::Paused {
                reasons.push("cluster paused unexpectedly before completion".into());
            }
            captured = Some((reasons.is_empty(), stop, reasons));
            false
        })?;
        let (passed, stop, failure_reasons) = captured.unwrap_or((
            false,
            session.last_stop(),
            vec!["missing session verdict".into()],
        ));
        Ok(ClusterEvalResult {
            passed,
            stop,
            cluster_ns: adv.cluster_ns,
            cluster_step: adv.cluster_step,
            wall_ms: started.elapsed().as_millis() as u64,
            failure_reasons,
        })
    }
}

pub(crate) fn format_reason(r: &Reason) -> String {
    match r {
        Reason::TimedOut => "timed out".into(),
        Reason::Exited { code } => format!("exited with code {code}"),
        Reason::Killed { signal, core } => {
            if *core {
                format!("killed by signal {signal} (core dumped)")
            } else {
                format!("killed by signal {signal}")
            }
        }
        Reason::Crashed => "crashed before exiting".into(),
        Reason::MissingOutputs { paths } => format!("missing outputs: {}", paths.join(", ")),
        Reason::FailedAssertions { assertions } => assertions
            .iter()
            .map(|a| format!("step {}: {}", a.step, a.text))
            .collect::<Vec<_>>()
            .join("; "),
        Reason::FailedLtl { violations } => violations
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; "),
    }
}

/// Summary of one explored schedule in `falsim check`.
#[derive(Clone, Debug)]
pub struct ClusterCheckEntry {
    pub seed: u64,
    pub schedule: u64,
    pub passed: bool,
    pub cluster_ns: u64,
    pub wall_ms: u64,
    /// Recorded on-disk run (present for differing runs; `None` for matching
    /// trials evaluated purely in memory with zero disk I/O).
    pub run: Option<ClusterRun>,
    pub differs: bool,
}

/// Narrowed fault window from `falsim check`.
#[derive(Clone, Debug)]
pub struct ClusterNarrowed {
    pub schedule: u64,
    pub seed: u64,
    pub from_ms: u64,
    pub until_ms: u64,
    pub failing: ClusterRun,
    pub passing: Option<ClusterRun>,
}

/// Full result of `falsim check`.
#[derive(Clone, Debug)]
pub struct ClusterCheckResult {
    pub baseline: ClusterRun,
    pub entries: Vec<ClusterCheckEntry>,
    pub narrowed: Option<ClusterNarrowed>,
}

/// Explores schedules/seeds/nemesis faults on a cluster spec in parallel across
/// host cores, and narrows the first differing schedule's fault window via
/// bisection.
///
/// Key fast-path properties:
/// - Resolves the spec, `initrd`, root images, and Nix packages **once** into a
///   [`PreparedClusterTemplate`].
/// - Runs each worker with `parallel = false` when `jobs > 1` to avoid
///   `jobs × nodes` thread oversubscription, and pins workers to allowed host
///   CPUs on Linux.
/// - Dispatches work via an `AtomicUsize` work queue (no straggler batch
///   barriers) with immediate early-stop on the first differing trial when
///   `!all`.
/// - Evaluates trials purely in memory (`DirtyLog::Off`, zero trace/manifest
///   disk I/O), recording on disk only the baseline, differing trials, and the
///   final narrowed failing run.
#[allow(clippy::too_many_arguments, reason = "cluster check parameters")]
pub fn check_cluster(
    home: &Home,
    guest: &Guest,
    spec_file: &ClusterSpecFile,
    spec_dir: &Path,
    spec_source: &str,
    base_opts: &ClusterRunOptions,
    schedules: u64,
    seeds: u64,
    jobs: usize,
    all: bool,
    narrow: bool,
    mut on_entry: impl FnMut(&ClusterCheckEntry),
) -> Result<ClusterCheckResult> {
    // 0. Prepare reusable cluster template once (reads initrd / hashes images once).
    let template =
        PreparedClusterTemplate::prepare(home, guest, spec_file, spec_dir, spec_source, base_opts)?;

    // 1. Run unperturbed baseline (schedule 0, base seed, nemesis off, full keyframes).
    let base_prepared = template.materialize(
        base_opts.seed,
        0,
        base_opts.fault_window_from_ns..base_opts.fault_window_until_ns,
        false,
        base_opts.buggify_enabled,
        cluster_parallel_enabled(),
    )?;
    let baseline = ClusterRun::record(
        home,
        &base_prepared,
        Keyframes::Take,
        false,
        base_opts.wall_timeout,
    )?;
    let base_passed = baseline.manifest.verdict.passed();
    let baseline_used_guest_control = serde_json::from_value::<NetSwitchConfig>(
        baseline.manifest.network_json.clone(),
    )
    .ok()
    .is_some_and(|cfg| {
        cfg.faults
            .iter()
            .any(|f| matches!(f.kind, FaultKind::ControlRelease { .. }))
    });

    let mut work_items: Vec<(u64, u64)> = Vec::new();
    for s_off in 0..seeds {
        let seed = base_opts.seed + s_off;
        if s_off > 0 {
            work_items.push((seed, 0));
        }
        for sched in 1..=schedules {
            work_items.push((seed, sched));
        }
    }

    let workers = jobs.max(1).min(work_items.len().max(1));
    let worker_parallel = workers == 1 && cluster_parallel_enabled();
    let pin_cpus = if workers > 1 && falsim_vmm::affinity::pin_enabled() {
        falsim_vmm::affinity::allowed_cpus()
    } else {
        Vec::new()
    };

    let mut entries = Vec::with_capacity(work_items.len());
    let mut first_diff: Option<ClusterCheckEntry> = None;

    if !work_items.is_empty() {
        let next_idx = AtomicUsize::new(0);
        let stop_flag = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel::<Result<ClusterCheckEntry>>();

        let template_ref = &template;
        let work_ref = &work_items;
        let next_ref = &next_idx;
        let stop_ref = &stop_flag;
        let cpus_ref = &pin_cpus;
        let fault_window = base_opts.fault_window_from_ns..base_opts.fault_window_until_ns;
        let nemesis_enabled = base_opts.nemesis_enabled;
        let buggify_enabled = base_opts.buggify_enabled;
        let wall_timeout = base_opts.wall_timeout;

        let mut first_err: Option<anyhow::Error> = None;

        std::thread::scope(|s| {
            for worker_id in 0..workers {
                let tx = tx.clone();
                let fw = fault_window.clone();
                s.spawn(move || {
                    if !cpus_ref.is_empty() {
                        falsim_vmm::affinity::pin_current_thread(
                            cpus_ref[worker_id % cpus_ref.len()],
                        );
                    }
                    loop {
                        if !all && stop_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= work_ref.len() {
                            break;
                        }
                        let (seed, schedule) = work_ref[idx];
                        let res = ClusterRun::evaluate_for_check(
                            home,
                            template_ref,
                            seed,
                            schedule,
                            fw.clone(),
                            nemesis_enabled,
                            buggify_enabled,
                            worker_parallel,
                            wall_timeout,
                            baseline_used_guest_control,
                        )
                        .map(|eval| {
                            let differs = eval.passed != base_passed;
                            if differs && !all {
                                stop_ref.store(true, Ordering::Release);
                            }
                            ClusterCheckEntry {
                                seed,
                                schedule,
                                passed: eval.passed,
                                cluster_ns: eval.cluster_ns,
                                wall_ms: eval.wall_ms,
                                run: None,
                                differs,
                            }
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
                    Ok(mut entry) => {
                        if entry.differs {
                            if !all {
                                stop_ref.store(true, Ordering::Release);
                            }
                            // Persist differing runs on disk so callers can inspect them.
                            let prep = template_ref.materialize(
                                entry.seed,
                                entry.schedule,
                                fault_window.clone(),
                                nemesis_enabled,
                                buggify_enabled,
                                worker_parallel,
                            );
                            match prep.and_then(|p| {
                                ClusterRun::record(home, &p, Keyframes::Skip, false, wall_timeout)
                            }) {
                                Ok(recorded) => entry.run = Some(recorded),
                                Err(e) => {
                                    first_err.get_or_insert(e);
                                    stop_ref.store(true, Ordering::Release);
                                    continue;
                                }
                            }
                            if first_diff.is_none() {
                                first_diff = Some(entry.clone());
                            }
                        }
                        on_entry(&entry);
                        entries.push(entry);
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                        stop_ref.store(true, Ordering::Release);
                    }
                }
            }
        });

        if let Some(err) = first_err {
            return Err(err);
        }
    }

    // 2. Bisect the virtual-time fault window (in milliseconds) of the first
    //    differing perturbed schedule!
    let narrowed = if narrow
        && let Some(diff) = first_diff
        && diff.schedule != 0
    {
        let end_ms = (diff.cluster_ns / 1_000_000).max(1);
        let seed = diff.seed;
        let schedule = diff.schedule;
        let initial_eval = ClusterEvalResult {
            passed: diff.passed,
            stop: ClusterStop::Completed,
            cluster_ns: diff.cluster_ns,
            cluster_step: 0,
            wall_ms: diff.wall_ms,
            failure_reasons: Vec::new(),
        };

        let narrowed = crate::check::narrow(
            (0, end_ms + 1),
            jobs.max(1),
            initial_eval,
            |windows| {
                let probe_parallel = windows.len() == 1 && cluster_parallel_enabled();
                let cpus_ref = &pin_cpus;
                let template_ref = &template;
                let nemesis_enabled = base_opts.nemesis_enabled;
                let buggify_enabled = base_opts.buggify_enabled;
                let wall_timeout = base_opts.wall_timeout;
                let results: Vec<Result<ClusterEvalResult>> = std::thread::scope(|s| {
                    let handles: Vec<_> = windows
                        .iter()
                        .enumerate()
                        .map(|(i, &(from_ms, until_ms))| {
                            s.spawn(move || -> Result<ClusterEvalResult> {
                                if !cpus_ref.is_empty() {
                                    falsim_vmm::affinity::pin_current_thread(
                                        cpus_ref[i % cpus_ref.len()],
                                    );
                                }
                                ClusterRun::evaluate_for_check(
                                    home,
                                    template_ref,
                                    seed,
                                    schedule,
                                    from_ms.saturating_mul(1_000_000)
                                        ..until_ms.saturating_mul(1_000_000),
                                    nemesis_enabled,
                                    buggify_enabled,
                                    probe_parallel,
                                    wall_timeout,
                                    baseline_used_guest_control,
                                )
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("cluster narrow worker panicked"))
                        .collect()
                });
                results.into_iter().collect()
            },
            |eval| Ok(eval.passed != base_passed),
        )?;

        // Re-record the narrowed failing run with keyframes so it can be inspected!
        let final_prep = template.materialize(
            seed,
            schedule,
            narrowed.from.saturating_mul(1_000_000)..narrowed.until.saturating_mul(1_000_000),
            base_opts.nemesis_enabled,
            base_opts.buggify_enabled,
            cluster_parallel_enabled(),
        )?;
        let failing = ClusterRun::record(
            home,
            &final_prep,
            Keyframes::Take,
            false,
            base_opts.wall_timeout,
        )?;
        let passing = if narrowed.without_last.is_some() && narrowed.until > narrowed.from + 1 {
            let pass_prep = template.materialize(
                seed,
                schedule,
                narrowed.from.saturating_mul(1_000_000)
                    ..(narrowed.until - 1).saturating_mul(1_000_000),
                base_opts.nemesis_enabled,
                base_opts.buggify_enabled,
                cluster_parallel_enabled(),
            )?;
            Some(ClusterRun::record(
                home,
                &pass_prep,
                Keyframes::Skip,
                false,
                base_opts.wall_timeout,
            )?)
        } else {
            None
        };

        Some(ClusterNarrowed {
            schedule,
            seed,
            from_ms: narrowed.from,
            until_ms: narrowed.until,
            failing,
            passing,
        })
    } else {
        None
    };

    Ok(ClusterCheckResult {
        baseline,
        entries,
        narrowed,
    })
}

/// Summary returned by [`ClusterRun::export_pcap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcapStats {
    pub packets: u64,
    pub bytes: u64,
    pub from_ns: u64,
    pub to_ns: u64,
}

/// Options controlling [`ClusterRun::export_video`].
#[derive(Clone, Debug)]
pub struct VideoExportOptions {
    pub fps: u32,
    pub from_ms: Option<u64>,
    pub to_ms: Option<u64>,
    /// Burn the virtual timestamp (`VT mm:ss.mmm`) into the top-right corner.
    pub timestamp_overlay: bool,
    /// Render recorded paravirtual mouse cursor, click ripples, and keypresses.
    pub input_overlay: bool,
}

impl Default for VideoExportOptions {
    fn default() -> VideoExportOptions {
        VideoExportOptions {
            fps: 30,
            from_ms: None,
            to_ms: None,
            timestamp_overlay: false,
            input_overlay: false,
        }
    }
}

/// Summary returned by [`ClusterRun::export_video`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoExportStats {
    pub frames: u64,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub from_ns: u64,
    pub to_ns: u64,
    pub non_blank_frames: u64,
}

struct NoopObserver;
impl ClusterObserver for NoopObserver {}

pub(crate) fn pack_bgr0_frame(
    width: u32,
    height: u32,
    stride: u32,
    src: &[u8],
    dst: &mut Vec<u8>,
) {
    let row_bytes = (width as usize) * 4;
    let total = row_bytes * (height as usize);
    dst.resize(total, 0);
    if stride as usize == row_bytes && src.len() >= total {
        dst.copy_from_slice(&src[..total]);
    } else {
        for y in 0..(height as usize) {
            let s_off = y * (stride as usize);
            let d_off = y * row_bytes;
            if s_off + row_bytes <= src.len() {
                dst[d_off..d_off + row_bytes].copy_from_slice(&src[s_off..s_off + row_bytes]);
            }
        }
    }
}

/// Writes one packed `bgr0` frame directly to `out_path`.
///
/// Zero-dependency formats (`.raw`, `.bgr0`, `.bmp`, `.ppm`) are written
/// directly in pure Rust without spawning a subprocess; compressed image
/// formats (`.png`, `.jpg`, `.jpeg`, `.webp`) are encoded via `ffmpeg`.
pub(crate) fn write_bgr0_image(
    out_path: &Path,
    width: u32,
    height: u32,
    bgr0: &[u8],
) -> Result<()> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let ext = out_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("png")
        .to_ascii_lowercase();
    match ext.as_str() {
        "raw" | "bgr0" => {
            fs::write(out_path, bgr0)
                .with_context(|| format!("writing {}", out_path.display()))?;
        }
        "bmp" => {
            // Standard 32-bit BI_RGB top-down BMP (negative height = top-to-bottom BGRX rows).
            let pixel_bytes = width
                .checked_mul(height)
                .and_then(|n| n.checked_mul(4))
                .context("BMP dimensions overflow u32")?;
            let file_size = 54u32.checked_add(pixel_bytes).context("BMP size overflow")?;
            let mut hdr = [0u8; 54];
            hdr[0..2].copy_from_slice(b"BM");
            hdr[2..6].copy_from_slice(&file_size.to_le_bytes());
            hdr[10..14].copy_from_slice(&54u32.to_le_bytes());
            hdr[14..18].copy_from_slice(&40u32.to_le_bytes()); // BITMAPINFOHEADER
            hdr[18..22].copy_from_slice(&(width as i32).to_le_bytes());
            hdr[22..26].copy_from_slice(&(-(height as i32)).to_le_bytes());
            hdr[26..28].copy_from_slice(&1u16.to_le_bytes()); // planes
            hdr[28..30].copy_from_slice(&32u16.to_le_bytes()); // bpp
            hdr[34..38].copy_from_slice(&pixel_bytes.to_le_bytes());
            let mut f = std::io::BufWriter::new(
                File::create(out_path)
                    .with_context(|| format!("creating {}", out_path.display()))?,
            );
            let mut opaque = bgr0[..pixel_bytes as usize].to_vec();
            for px in opaque.as_chunks_mut::<4>().0 {
                px[3] = 0xFF;
            }
            f.write_all(&hdr)?;
            f.write_all(&opaque)?;
            f.flush()?;
        }
        "ppm" => {
            let mut f = std::io::BufWriter::new(
                File::create(out_path)
                    .with_context(|| format!("creating {}", out_path.display()))?,
            );
            write!(f, "P6\n{width} {height}\n255\n")?;
            let mut rgb = Vec::with_capacity((width as usize) * (height as usize) * 3);
            for px in bgr0.as_chunks::<4>().0 {
                rgb.push(px[2]); // R
                rgb.push(px[1]); // G
                rgb.push(px[0]); // B
            }
            f.write_all(&rgb)?;
            f.flush()?;
        }
        _ => {
            let mut pipe = FfmpegPipe::spawn(out_path, &ext, width, height, 30, true)?;
            pipe.write_frame(bgr0)?;
            pipe.finish(out_path)?;
        }
    }
    Ok(())
}

struct FfmpegPipe {
    child: std::process::Child,
    stdin: Option<std::io::BufWriter<std::process::ChildStdin>>,
}

impl FfmpegPipe {
    fn spawn(
        out_path: &Path,
        ext: &str,
        width: u32,
        height: u32,
        fps: u32,
        single_png: bool,
    ) -> Result<FfmpegPipe> {
        let mut cmd = std::process::Command::new("ffmpeg");
        cmd.args([
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "bgr0",
            "-s",
            &format!("{width}x{height}"),
        ]);
        if !single_png {
            cmd.args(["-r", &fps.to_string()]);
        }
        cmd.args(["-i", "-"]);
        if single_png {
            cmd.args(["-frames:v", "1"]);
        } else {
            match ext {
                "mp4" | "mov" | "mkv" => {
                    cmd.args([
                        "-c:v",
                        "libx264",
                        "-pix_fmt",
                        "yuv420p",
                        "-crf",
                        "20",
                        "-preset",
                        "fast",
                        "-movflags",
                        "+faststart",
                    ]);
                }
                "webm" => {
                    cmd.args([
                        "-c:v",
                        "libvpx-vp9",
                        "-pix_fmt",
                        "yuv420p",
                        "-crf",
                        "30",
                        "-b:v",
                        "0",
                    ]);
                }
                "gif" => {
                    cmd.args([
                        "-vf",
                        "split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse",
                    ]);
                }
                _ => {
                    cmd.args(["-pix_fmt", "yuv420p"]);
                }
            }
        }
        cmd.arg(out_path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());

        let mut child = cmd.spawn().with_context(|| {
            "spawning `ffmpeg` to encode deterministic screencast (install ffmpeg or export `.raw`)"
        })?;
        let stdin = child
            .stdin
            .take()
            .context("capturing ffmpeg stdin")?;
        Ok(FfmpegPipe {
            child,
            stdin: Some(std::io::BufWriter::new(stdin)),
        })
    }

    fn write_frame(&mut self, bgr0: &[u8]) -> Result<()> {
        if let Some(stdin) = self.stdin.as_mut() {
            stdin.write_all(bgr0).context("writing frame to ffmpeg")?;
        }
        Ok(())
    }

    fn finish(mut self, out_path: &Path) -> Result<()> {
        if let Some(mut stdin) = self.stdin.take() {
            stdin.flush()?;
        }
        let output = self
            .child
            .wait_with_output()
            .context("waiting for ffmpeg to finish encoding")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "ffmpeg failed encoding {} ({}): {}",
                out_path.display(),
                output.status,
                stderr.trim()
            );
        }
        Ok(())
    }
}

/// Nanosecond-resolution libpcap magic (`0xa1b23c4d`, little-endian).
const PCAP_MAGIC_NSEC: u32 = 0xa1b2_3c4d;
const PCAP_VERSION_MAJOR: u16 = 2;
const PCAP_VERSION_MINOR: u16 = 4;
const PCAP_SNAPLEN: u32 = 65_535;
const PCAP_LINKTYPE_ETHERNET: u32 = 1;

fn write_pcap_header(out: &mut dyn Write) -> std::io::Result<()> {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&PCAP_MAGIC_NSEC.to_le_bytes());
    hdr[4..6].copy_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
    hdr[6..8].copy_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
    // thiszone = 0, sigfigs = 0
    hdr[16..20].copy_from_slice(&PCAP_SNAPLEN.to_le_bytes());
    hdr[20..24].copy_from_slice(&PCAP_LINKTYPE_ETHERNET.to_le_bytes());
    out.write_all(&hdr)
}

fn write_pcap_packet(
    out: &mut dyn Write,
    epoch_secs: u64,
    cluster_ns: u64,
    frame: &[u8],
) -> std::io::Result<()> {
    let ts_sec = epoch_secs.saturating_add(cluster_ns / 1_000_000_000) as u32;
    let ts_nsec = (cluster_ns % 1_000_000_000) as u32;
    let orig_len = frame.len() as u32;
    let incl_len = frame.len().min(PCAP_SNAPLEN as usize) as u32;
    let mut rec = [0u8; 16];
    rec[0..4].copy_from_slice(&ts_sec.to_le_bytes());
    rec[4..8].copy_from_slice(&ts_nsec.to_le_bytes());
    rec[8..12].copy_from_slice(&incl_len.to_le_bytes());
    rec[12..16].copy_from_slice(&orig_len.to_le_bytes());
    out.write_all(&rec)?;
    out.write_all(&frame[..incl_len as usize])
}

struct PcapObserver<'a> {
    out: &'a mut dyn Write,
    epoch_secs: u64,
    from_ns: u64,
    to_ns: Option<u64>,
    filter: Option<(usize, [u8; 6])>,
    segment_tso4: bool,
    packets: u64,
    bytes: u64,
    error: Option<anyhow::Error>,
}

impl ClusterObserver for PcapObserver<'_> {
    fn net_tx_frame(&mut self, ns: u64, src: usize, frame: &[u8]) {
        if self.error.is_some() || frame.len() < 14 {
            return;
        }
        if ns < self.from_ns || self.to_ns.is_some_and(|t| ns > t) {
            return;
        }
        if let Some((f_idx, f_mac)) = self.filter {
            let dst_mac = &frame[0..6];
            let is_bcast = dst_mac == [0xff; 6] || (dst_mac[0] & 1) != 0;
            if src != f_idx && dst_mac != f_mac && !is_bcast {
                return;
            }
        }
        if self.segment_tso4
            && let Some(segments) = falsim_vmm::virtio_net::segment_tso4_frame(frame)
        {
            for seg in segments {
                if let Err(e) = write_pcap_packet(self.out, self.epoch_secs, ns, &seg) {
                    self.error = Some(e.into());
                    return;
                }
                self.packets += 1;
                self.bytes += seg.len() as u64;
            }
        } else if let Err(e) = write_pcap_packet(self.out, self.epoch_secs, ns, frame) {
            self.error = Some(e.into());
        } else {
            self.packets += 1;
            self.bytes += frame.len() as u64;
        }
    }

    fn stop(&self) -> bool {
        self.error.is_some()
    }
}

/// Formats a `NetEvent` as one readable line using node names from `names`.
pub fn format_net_event(event: &NetEvent, names: &[String]) -> String {
    let name = |idx: usize| {
        names
            .get(idx)
            .map(String::as_str)
            .unwrap_or("?")
    };
    match event {
        NetEvent::Tx {
            ns,
            src,
            dst_mac,
            len,
            frame_hash,
            summary,
        } => format!(
            "{:>10.3}ms  TX       {} -> {}  ({} B, #{:016x})  {}",
            *ns as f64 / 1_000_000.0,
            name(*src),
            dst_mac,
            len,
            frame_hash,
            summary
        ),
        NetEvent::Deliver {
            ns,
            src,
            dst,
            len,
            latency_ns,
        } => format!(
            "{:>10.3}ms  DELIVER  {} -> {}  ({} B, lat {:.3}ms)",
            *ns as f64 / 1_000_000.0,
            name(*src),
            name(*dst),
            len,
            *latency_ns as f64 / 1_000_000.0
        ),
        NetEvent::Drop {
            ns,
            src,
            dst,
            len,
            reason,
        } => format!(
            "{:>10.3}ms  DROP     {} -> {}  ({} B, {:?})",
            *ns as f64 / 1_000_000.0,
            name(*src),
            name(*dst),
            len,
            reason
        ),
        NetEvent::Duplicate {
            ns,
            src,
            dst,
            len,
            extra_delay_ns,
        } => format!(
            "{:>10.3}ms  DUP      {} -> {}  ({} B, +{:.3}ms)",
            *ns as f64 / 1_000_000.0,
            name(*src),
            name(*dst),
            len,
            *extra_delay_ns as f64 / 1_000_000.0
        ),
        NetEvent::Partition {
            ns,
            blocked_pairs,
            asymmetric,
        } => format!(
            "{:>10.3}ms  PART     {} ({} directed links blocked)",
            *ns as f64 / 1_000_000.0,
            if *asymmetric { "asymmetric" } else { "symmetric" },
            blocked_pairs
        ),
        NetEvent::Heal { ns } => format!("{:>10.3}ms  HEAL     all partitions cleared", *ns as f64 / 1_000_000.0),
        NetEvent::NodeCrash { ns, node } => format!(
            "{:>10.3}ms  CRASH    {}",
            *ns as f64 / 1_000_000.0,
            name(*node)
        ),
        NetEvent::NodeRestart {
            ns,
            node,
            boot_count,
        } => format!(
            "{:>10.3}ms  RESTART  {} (boot #{})",
            *ns as f64 / 1_000_000.0,
            name(*node),
            boot_count
        ),
        NetEvent::NodeReplace {
            ns,
            node,
            boot_count,
            incarnation,
        } => format!(
            "{:>10.3}ms  REPLACE  {} (boot #{}, inc #{})",
            *ns as f64 / 1_000_000.0,
            name(*node),
            boot_count,
            incarnation
        ),
        NetEvent::LinkUpdated {
            ns,
            from,
            to,
            latency_ns,
            jitter_ns,
            drop_ppm,
            duplicate_ppm,
        } => format!(
            "{:>10.3}ms  LINK     {} -> {}  lat={:.3}ms jit={:.3}ms drop={}ppm dup={}ppm",
            *ns as f64 / 1_000_000.0,
            name(*from),
            name(*to),
            *latency_ns as f64 / 1_000_000.0,
            *jitter_ns as f64 / 1_000_000.0,
            drop_ppm,
            duplicate_ppm,
        ),
        NetEvent::Clog {
            ns,
            from,
            to,
            until_ns,
            mode,
        } => {
            let target = match (from, to) {
                (Some(f), Some(t)) => format!("{} -> {}", name(*f), name(*t)),
                (Some(n), None) => format!("{} ({:?})", name(*n), mode),
                _ => "all".into(),
            };
            format!(
                "{:>10.3}ms  CLOG     {target} until {:.3}ms",
                *ns as f64 / 1_000_000.0,
                *until_ns as f64 / 1_000_000.0,
            )
        }
        NetEvent::Unclog { ns, from, to } => {
            let target = match (from, to) {
                (Some(f), Some(t)) => format!("{} -> {}", name(*f), name(*t)),
                (Some(n), None) => name(*n).to_string(),
                _ => "all".into(),
            };
            format!(
                "{:>10.3}ms  UNCLOG   {target}",
                *ns as f64 / 1_000_000.0,
            )
        }
        NetEvent::NodePause { ns, node } => format!(
            "{:>10.3}ms  PAUSE    {}",
            *ns as f64 / 1_000_000.0,
            name(*node),
        ),
        NetEvent::NodeResume { ns, node } => format!(
            "{:>10.3}ms  RESUME   {}",
            *ns as f64 / 1_000_000.0,
            name(*node),
        ),
        NetEvent::ClockStep { ns, node, delta_ns } => format!(
            "{:>10.3}ms  CLKSTEP  {} +{:.3}ms",
            *ns as f64 / 1_000_000.0,
            name(*node),
            *delta_ns as f64 / 1_000_000.0,
        ),
        NetEvent::ClockDrift {
            ns,
            node,
            drift_ppm,
        } => format!(
            "{:>10.3}ms  DRIFT    {} {:+}ppm",
            *ns as f64 / 1_000_000.0,
            name(*node),
            drift_ppm,
        ),
        NetEvent::NemesisToggled { ns, enabled } => format!(
            "{:>10.3}ms  NEMESIS  {}",
            *ns as f64 / 1_000_000.0,
            if *enabled { "enabled" } else { "disabled" },
        ),
        NetEvent::BuggifyToggled { ns, enabled } => format!(
            "{:>10.3}ms  BUGGIFY  {}",
            *ns as f64 / 1_000_000.0,
            if *enabled { "enabled" } else { "disabled" },
        ),
        NetEvent::DiskPowerLoss {
            ns,
            node,
            dirty_dropped,
            partial_flushed,
            torn_sectors,
        } => format!(
            "{:>10.3}ms  DISKLOSS {}  dropped={} partial_flushed={} torn_sectors={}",
            *ns as f64 / 1_000_000.0,
            name(*node),
            dirty_dropped,
            partial_flushed,
            torn_sectors,
        ),
        NetEvent::DiskStall { ns, node, until_ns } => format!(
            "{:>10.3}ms  DISKSTALL {}  until={:.3}ms",
            *ns as f64 / 1_000_000.0,
            name(*node),
            *until_ns as f64 / 1_000_000.0,
        ),
        NetEvent::DiskUnstall { ns, node } => format!(
            "{:>10.3}ms  DISKUNSTALL {}",
            *ns as f64 / 1_000_000.0,
            name(*node),
        ),
        NetEvent::DiskError {
            ns,
            node,
            io_error_ppm,
            until_ns,
        } => format!(
            "{:>10.3}ms  DISKERR  {}  io_error_ppm={} until={:.3}ms",
            *ns as f64 / 1_000_000.0,
            name(*node),
            io_error_ppm,
            *until_ns as f64 / 1_000_000.0,
        ),
    }
}

/// Formats a compact, printable summary of one diverged guest trace record
/// without dumping raw multi-kilobyte binary payloads onto stderr.
fn summarize_trace_record_for_diff(step: u64, raw: &[u8]) -> String {
    const MAX_PREVIEW_BYTES: usize = 64;
    let kind = if raw.len() >= 6 {
        u16::from_le_bytes([raw[4], raw[5]])
    } else {
        0
    };
    let payload = &raw[20.min(raw.len())..];
    let shown = payload.len().min(MAX_PREVIEW_BYTES);
    let mut preview = String::with_capacity(shown);
    for &b in &payload[..shown] {
        if b.is_ascii_graphic() || b == b' ' {
            preview.push(b as char);
        } else {
            preview.push('.');
        }
    }
    if payload.len() > shown {
        let extra = payload.len() - shown;
        format!(
            "step={step} kind={kind} len={} preview={preview:?} (+{extra} bytes)",
            raw.len()
        )
    } else {
        format!(
            "step={step} kind={kind} len={} preview={preview:?}",
            raw.len()
        )
    }
}

/// Summary map of node names -> node indices for filtering.
pub fn node_index_map(manifest: &ClusterManifest) -> BTreeMap<String, usize> {
    manifest
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.name.clone(), i))
        .collect()
}

#[cfg(test)]
mod pcap_tests {
    use super::*;

    #[test]
    fn pcap_header_and_packet_format_match_libpcap_nsec() {
        let mut buf = Vec::new();
        write_pcap_header(&mut buf).unwrap();
        let frame = [0xffu8; 60];
        write_pcap_packet(&mut buf, 1_700_000_000, 1_234_567_890, &frame).unwrap();
        assert_eq!(buf.len(), 24 + 16 + 60);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 0xa1b2_3c4d);
        assert_eq!(u16::from_le_bytes(buf[4..6].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(buf[6..8].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(buf[20..24].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(buf[24..28].try_into().unwrap()),
            1_700_000_001
        );
        assert_eq!(
            u32::from_le_bytes(buf[28..32].try_into().unwrap()),
            234_567_890
        );
        assert_eq!(u32::from_le_bytes(buf[32..36].try_into().unwrap()), 60);
        assert_eq!(u32::from_le_bytes(buf[36..40].try_into().unwrap()), 60);
        assert_eq!(&buf[40..], &frame);
    }

    #[test]
    fn pack_bgr0_and_timestamp_hud_render_deterministically() {
        let mut src = vec![0u8; 320 * 4 * 64];
        for px in src.as_chunks_mut::<4>().0 {
            *px = [0x10, 0x20, 0x30, 0x00];
        }
        let mut dst = Vec::new();
        pack_bgr0_frame(300, 64, 320 * 4, &src, &mut dst);
        assert_eq!(dst.len(), 300 * 64 * 4);
        assert_eq!(&dst[0..4], &[0x10, 0x20, 0x30, 0x00]);

        let mut hud_a = dst.clone();
        let mut hud_b = dst.clone();
        crate::video_overlay::draw_timestamp_hud(&mut hud_a, 300, 64, 4_233_000_000);
        crate::video_overlay::draw_timestamp_hud(&mut hud_b, 300, 64, 4_233_000_000);
        assert_eq!(hud_a, hud_b);
        assert_ne!(hud_a, dst);
        // Top-left pixel (far from top-right HUD badge) stays untouched.
        assert_eq!(&hud_a[0..4], &[0x10, 0x20, 0x30, 0x00]);

        // Verify zero-dependency BMP, PPM, and raw BGR0 writers.
        let dir = std::env::temp_dir().join(format!("falsim-img-test-{}", std::process::id()));
        let bmp_path = dir.join("out.bmp");
        let ppm_path = dir.join("out.ppm");
        let raw_path = dir.join("out.raw");
        write_bgr0_image(&bmp_path, 300, 64, &hud_a).unwrap();
        write_bgr0_image(&ppm_path, 300, 64, &hud_a).unwrap();
        write_bgr0_image(&raw_path, 300, 64, &hud_a).unwrap();
        let bmp = fs::read(&bmp_path).unwrap();
        assert_eq!(&bmp[0..2], b"BM");
        assert_eq!(bmp.len(), 54 + 300 * 64 * 4);
        assert_eq!(&bmp[54..58], &[0x10, 0x20, 0x30, 0xff]);
        let ppm = fs::read(&ppm_path).unwrap();
        assert!(ppm.starts_with(b"P6\n300 64\n255\n"));
        assert_eq!(&ppm[14..17], &[0x30, 0x20, 0x10]); // RGB order
        assert_eq!(fs::read(&raw_path).unwrap(), hud_a);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepared_template_matches_prepare_cluster_exactly() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-tpl-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let kernel = dir.join("kernel");
        let initrd = dir.join("initrd");
        fs::write(&kernel, b"dummy-kernel").unwrap();
        fs::write(&initrd, b"dummy-initrd-bytes").unwrap();

        let home = Home::at(dir.join("home")).unwrap();
        let guest = Guest {
            kernel,
            initrd,
            kernel_debug: None,
        };
        let spec_file: ClusterSpecFile = serde_json::from_str(
            r#"{
                "name": "tpl-check",
                "mem_mib": 128,
                "network": { "latency_ms": 2 },
                "nodes": [
                    { "name": "srv", "command": ["/bin/true"], "role": "service" },
                    { "name": "cli", "command": ["/bin/true"], "role": "driver" }
                ]
            }"#,
        )
        .unwrap();
        let base_opts = ClusterRunOptions {
            epoch: Some(1_700_000_000),
            ..ClusterRunOptions::default()
        };
        let tpl = PreparedClusterTemplate::prepare(
            &home,
            &guest,
            &spec_file,
            &dir,
            "{}",
            &base_opts,
        )
        .unwrap();

        for (seed, schedule, from_ns, until_ns, nemesis, buggify) in [
            (0u64, 0u64, 0u64, u64::MAX, false, false),
            (42, 7, 100_000_000, 900_000_000, true, true),
            (99, 0, 0, u64::MAX, true, false),
        ] {
            let mut opts = base_opts.clone();
            opts.seed = seed;
            opts.schedule = schedule;
            opts.fault_window_from_ns = from_ns;
            opts.fault_window_until_ns = until_ns;
            opts.nemesis_enabled = nemesis;
            opts.buggify_enabled = buggify;

            let expected =
                prepare_cluster(&home, &guest, &spec_file, &dir, "{}", &opts).unwrap();
            let actual = tpl
                .materialize(
                    seed,
                    schedule,
                    from_ns..until_ns,
                    nemesis,
                    buggify,
                    expected.cluster_config.parallel,
                )
                .unwrap();

            assert_eq!(actual.id, expected.id);
            assert_eq!(actual.manifest.network_json, expected.manifest.network_json);
            assert_eq!(actual.cluster_config.network, expected.cluster_config.network);
            assert_eq!(actual.cluster_config.nodes.len(), expected.cluster_config.nodes.len());
            for (a, e) in actual
                .cluster_config
                .nodes
                .iter()
                .zip(expected.cluster_config.nodes.iter())
            {
                assert_eq!(a.base_seed, e.base_seed);
                assert_eq!(a.config.seed, e.config.seed);
                assert_eq!(a.config.schedule, e.config.schedule);
                assert_eq!(a.config.initrd, e.config.initrd);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_disk_image_pair_validation_is_symmetric_across_gc_and_restore() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-manifest-pair-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let home = Home::at(dir.join("home")).unwrap();
        let kernel = dir.join("Image");
        let initrd = dir.join("initrd");
        let disk_img = dir.join("base.img");
        fs::write(&kernel, b"fake-kernel").unwrap();
        fs::write(&initrd, b"fake-initrd").unwrap();
        fs::write(&disk_img, vec![0x5Au8; 4096]).unwrap();
        let good_hash =
            blake3::Hash::from(falsim_vmm::disk::hash_file(&disk_img).unwrap())
                .to_hex()
                .to_string();

        let guest = Guest {
            kernel,
            initrd,
            kernel_debug: None,
        };
        let spec_file: ClusterSpecFile = serde_json::from_str(
            r#"{
                "name": "pair-check",
                "nodes": [
                    { "name": "n1", "command": ["/bin/true"] }
                ]
            }"#,
        )
        .unwrap();
        let opts = ClusterRunOptions {
            epoch: Some(1_700_000_000),
            fast_restart: Some(true),
            ..ClusterRunOptions::default()
        };
        let mut prepared = prepare_cluster(&home, &guest, &spec_file, &dir, "{}", &opts).unwrap();

        // 1. Older manifests with neither `disk_image` nor `disk_image_hash` are valid.
        prepared.manifest.nodes[0].disk_image = None;
        prepared.manifest.nodes[0].disk_image_hash = None;
        let json_none = serde_json::to_vec(&prepared.manifest).unwrap();
        assert!(extract_cluster_manifest_images(&json_none).is_ok());
        assert!(config_from_manifest(&home, &prepared.manifest).is_ok());

        // 2. Complete matching pair succeeds in both GC and restore.
        prepared.manifest.nodes[0].disk_image = Some(disk_img.clone());
        prepared.manifest.nodes[0].disk_image_hash = Some(good_hash.clone());
        let json_both = serde_json::to_vec(&prepared.manifest).unwrap();
        assert_eq!(
            extract_cluster_manifest_images(&json_both).unwrap(),
            vec![disk_img.clone()]
        );
        assert!(config_from_manifest(&home, &prepared.manifest).is_ok());

        // 3. `disk_image` without `disk_image_hash` fails in BOTH GC and restore (#1161).
        prepared.manifest.nodes[0].disk_image = Some(disk_img.clone());
        prepared.manifest.nodes[0].disk_image_hash = None;
        let json_img_only = serde_json::to_vec(&prepared.manifest).unwrap();
        assert!(extract_cluster_manifest_images(&json_img_only).is_err());
        assert!(config_from_manifest(&home, &prepared.manifest).is_err());

        // 4. `disk_image_hash` without `disk_image` fails in BOTH GC and restore (#1161).
        prepared.manifest.nodes[0].disk_image = None;
        prepared.manifest.nodes[0].disk_image_hash = Some(good_hash.clone());
        let json_hash_only = serde_json::to_vec(&prepared.manifest).unwrap();
        assert!(extract_cluster_manifest_images(&json_hash_only).is_err());
        assert!(config_from_manifest(&home, &prepared.manifest).is_err());

        // 5. Mutating the base image on disk causes restore to reject the manifest.
        prepared.manifest.nodes[0].disk_image = Some(disk_img.clone());
        prepared.manifest.nodes[0].disk_image_hash = Some(good_hash);
        fs::write(&disk_img, vec![0xA5u8; 4096]).unwrap();
        assert!(config_from_manifest(&home, &prepared.manifest).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod keyframe_file_tests {
    use super::*;
    use falsim_vmm::cluster::ClusterNodeKeyframe;
    use falsim_vmm::net::{NetSwitch, NetSwitchConfig};

    fn keyframe(carry: Option<Box<Coverage>>) -> ClusterKeyframe {
        ClusterKeyframe {
            cluster_step: 7,
            cluster_ns: 9,
            parent: None,
            switch: NetSwitch::new(NetSwitchConfig::default()).snapshot(),
            nodes: vec![ClusterNodeKeyframe {
                keyframe: None,
                idle: false,
                net_rx_pending: false,
                cluster_ns: 9,
                boot_cluster_ns: 0,
                local_base_ns: 0,
                boot_count: 2,
                incarnation: 0,
                step_base: 3,
                exited: false,
                paused: false,
                clock_drift_ppm: None,
                reset_switches_next: false,
                reset_io_next: false,
                disk: None,
                pending_rx: Vec::new(),
                pending_vsock_responses: Vec::new(),
                coverage_carry: carry,
            }],
            switch_config: None,
            node_schedules: Vec::new(),
            node_base_seeds: Vec::new(),
            dynamic_faults: Vec::new(),
            has_disk_fault_ext: true,
        }
    }

    /// A node's coverage carried from earlier boots (including syscall
    /// coverage) survives v12 round-trip, and pre-v12 keyframes with non-empty
    /// legacy carries decode cleanly in both restore and GC.
    #[test]
    fn a_keyframe_file_keeps_the_coverage_carry() {
        let mut carry = Coverage::default();
        carry.edges.insert(0xa, vec![0, 0, 0, 5]);
        carry.syscalls.arch = falsim_vmm::coverage::SYSCALL_ARCH_X86_64;
        carry.syscalls.entries.insert(falsim_vmm::coverage::SyscallEntry {
            nr: 257,
            outcome: 2,
            kind: falsim_vmm::coverage::SC_KIND_BASE,
            val: 0,
        });
        let bytes = encode_keyframe(&keyframe(Some(Box::new(carry.clone())))).expect("encoding");
        let back = decode_keyframe(&bytes).expect("decoding");
        assert_eq!(back.nodes[0].coverage_carry.as_deref(), Some(&carry));
        assert_eq!(back.nodes[0].boot_count, 2);
        decode_keyframe_live_assets(&bytes).expect("gc accepts valid v12");

        // Legacy v7..v11 keyframes with a non-empty pre-syscall crash carry
        // decode without misreading trailing metadata as syscall coverage.
        let mut legacy = LegacyCoverageV11::default();
        legacy.edges.insert(0xa, vec![1, 2, 3]);
        let expected_legacy = Coverage::from(legacy.clone());
        let legacy_carries = vec![Some(Box::new(legacy))];
        let kf = keyframe(None);

        let mut v7 = CKF_MAGIC.to_vec();
        v7.extend_from_slice(&CKF_VERSION_V7.to_le_bytes());
        v7.extend_from_slice(&bincode::serialize(&kf).expect("v7 body"));
        v7.extend_from_slice(&bincode::serialize(&legacy_carries).expect("v7 carry"));
        let back_v7 = decode_keyframe(&v7).expect("decode legacy v7 carry");
        assert_eq!(back_v7.nodes[0].coverage_carry.as_deref(), Some(&expected_legacy));
        decode_keyframe_live_assets(&v7).expect("gc accepts legacy v7 carry");

        let mut v11 = CKF_MAGIC.to_vec();
        v11.extend_from_slice(&CKF_VERSION_V11.to_le_bytes());
        v11.extend_from_slice(&bincode::serialize(&kf).expect("v11 body"));
        v11.extend_from_slice(&bincode::serialize(&legacy_carries).expect("v11 carry"));
        v11.extend_from_slice(&bincode::serialize(&None::<String>).expect("v11 sc"));
        v11.extend_from_slice(&bincode::serialize(&extract_virtio_ext(&kf)).expect("v11 virtio"));
        v11.extend_from_slice(
            &bincode::serialize(&extract_branch_ext(&kf).expect("v11 branch")).expect("bincode"),
        );
        let back_v11 = decode_keyframe(&v11).expect("decode legacy v11 carry");
        assert_eq!(
            back_v11.nodes[0].coverage_carry.as_deref(),
            Some(&expected_legacy)
        );
        decode_keyframe_live_assets(&v11).expect("gc accepts legacy v11 carry");
    }

    /// A file written before coverage regions, version 4, is the keyframe's
    /// bincode alone, and still decodes, carrying nothing.
    #[test]
    fn a_keyframe_file_from_before_coverage_still_decodes() {
        let mut v4 = CKF_MAGIC.to_vec();
        v4.extend_from_slice(&4u32.to_le_bytes());
        v4.extend_from_slice(&bincode::serialize(&keyframe(None)).expect("encoding"));
        let back = decode_keyframe(&v4).expect("decoding a version 4 file");
        assert_eq!((back.cluster_step, back.nodes[0].step_base), (7, 3));
        assert_eq!(back.nodes[0].coverage_carry, None);
        decode_keyframe_live_assets(&v4).expect("gc accepts valid v4");
    }

    /// Finding #1421: v8 `.ckf` preserves the active branch's `NetSwitchConfig`
    /// (including nemesis, seed, jitter, and tagged-serde faults), v7 `.ckf`
    /// still decodes with `switch_config: None`, and invalid `switch_config`
    /// fails closed in both restore and GC.
    #[test]
    fn keyframe_file_roundtrips_and_validates_switch_config() {
        let mut kf = keyframe(None);
        let switch_cfg = NetSwitchConfig {
            node_count: 1,
            latency_ns: 2_000_000,
            jitter_ns: 250_000,
            seed: 0xfeed_face,
            fault_window: 100..900_000_000,
            faults: vec![ScheduledFault {
                at_ns: 500_000,
                at_step: None,
                kind: FaultKind::Heal,
            }],
            nemesis: Some(NemesisConfig {
                tick_ns: 10_000_000,
                partition_prob_ppm: 100_000,
                heal_prob_ppm: 200_000,
                crash_prob_ppm: 50_000,
                restart_prob_ppm: 300_000,
                max_crashed: 1,
                eligible_nodes: vec![0],
                ..NemesisConfig::default()
            }),
            buggify_enabled: true,
            ..NetSwitchConfig::default()
        };
        kf.switch_config = Some(switch_cfg.clone());
        let bytes = encode_keyframe(&kf).expect("encode v8");
        let back = decode_keyframe(&bytes).expect("decode v8");
        assert_eq!(back.switch_config.as_ref(), Some(&switch_cfg));
        decode_keyframe_live_assets(&bytes).expect("gc accepts valid v8");

        // Legacy v7 file without trailing switch_config still decodes cleanly.
        let mut v7 = CKF_MAGIC.to_vec();
        v7.extend_from_slice(&CKF_VERSION_V7.to_le_bytes());
        v7.extend_from_slice(&bincode::serialize(&keyframe(None)).expect("v7 body"));
        v7.extend_from_slice(&bincode::serialize(&vec![None::<Box<Coverage>>]).expect("v7 carries"));
        let back_v7 = decode_keyframe(&v7).expect("decode v7");
        assert!(back_v7.switch_config.is_none());
        decode_keyframe_live_assets(&v7).expect("gc accepts valid v7");

        // Legacy v8 file without trailing VirtIO extension still decodes cleanly.
        let mut v8 = CKF_MAGIC.to_vec();
        v8.extend_from_slice(&CKF_VERSION_V8.to_le_bytes());
        v8.extend_from_slice(&bincode::serialize(&keyframe(None)).expect("v8 body"));
        v8.extend_from_slice(&bincode::serialize(&vec![None::<Box<Coverage>>]).expect("v8 carries"));
        v8.extend_from_slice(&bincode::serialize(&None::<String>).expect("v8 switch_cfg"));
        let back_v8 = decode_keyframe(&v8).expect("decode v8");
        assert!(back_v8.switch.control.vsock_barriers().is_empty());
        decode_keyframe_live_assets(&v8).expect("gc accepts valid v8");

        // v10 preserves all 9 VirtIO devices (including blk/console/rng) and
        // legacy v9 files still decode cleanly alongside restore/GC rejection parity.
        let mut v10_kf = keyframe(None);
        let mut node_kf = falsim_vmm::snapshot::Keyframe::blank_for_test();
        let virtio = falsim_vmm::virtio_mmio::VirtioDevicesSnapshot {
            fs: Some(falsim_vmm::virtio_fs::VirtioFs::new(0x4fc0_0000, 4 << 20)),
            blk: Some(falsim_vmm::virtio_blk::VirtioBlk::new(16 << 20).snapshot()),
            console: Some(falsim_vmm::virtio_console::VirtioConsole::new().snapshot()),
            rng: Some(falsim_vmm::virtio_rng::VirtioRng::new([3u8; 32]).snapshot()),
            ..Default::default()
        };
        node_kf.set_virtio_state(virtio);
        v10_kf.nodes[0].keyframe = Some(node_kf);
        let mut barriers = BTreeMap::new();
        barriers.insert((0usize, 7u64), "ready".to_string());
        v10_kf.switch.control.set_vsock_barriers(barriers.clone());
        let v10_bytes = encode_keyframe(&v10_kf).expect("encode v10");
        let back_v10 = decode_keyframe(&v10_bytes).expect("decode v10");
        let back_virtio = back_v10.nodes[0]
            .keyframe
            .as_ref()
            .expect("node kf")
            .virtio_state();
        assert!(back_virtio.blk.is_some());
        assert!(back_virtio.console.is_some());
        assert!(back_virtio.rng.is_some());
        decode_keyframe_live_assets(&v10_bytes).expect("gc accepts valid v10");

        // Legacy v9 file with 6-device ClusterVirtioExtensionV9 decodes cleanly.
        let mut v9_legacy = CKF_MAGIC.to_vec();
        v9_legacy.extend_from_slice(&CKF_VERSION_V9.to_le_bytes());
        v9_legacy.extend_from_slice(&bincode::serialize(&v10_kf).expect("v9 body"));
        v9_legacy.extend_from_slice(
            &bincode::serialize(&vec![None::<Box<Coverage>>]).expect("v9 carries"),
        );
        v9_legacy.extend_from_slice(&bincode::serialize(&None::<String>).expect("v9 switch_cfg"));
        let v9_ext = ClusterVirtioExtensionV9 {
            node_virtio: vec![Some(back_virtio.to_v1())],
            vsock_barriers: barriers.clone(),
            pending_vsock_responses: vec![Vec::new()],
        };
        v9_legacy.extend_from_slice(&bincode::serialize(&v9_ext).expect("v9 ext"));
        let back_v9 = decode_keyframe(&v9_legacy).expect("decode legacy v9");
        assert!(
            back_v9.nodes[0]
                .keyframe
                .as_ref()
                .expect("v9 kf")
                .virtio_state()
                .fs
                .is_some()
        );
        assert!(
            !back_v9.nodes[0]
                .keyframe
                .as_ref()
                .expect("v9 kf")
                .virtio_state()
                .has_v2_devices()
        );
        decode_keyframe_live_assets(&v9_legacy).expect("gc accepts valid legacy v9");

        // Corrupt v10 VirtIO console rx_queue (> MAX_RX_QUEUE_BYTES) is rejected by both restore and GC.
        let mut bad_v10 = CKF_MAGIC.to_vec();
        bad_v10.extend_from_slice(&CKF_VERSION_V10.to_le_bytes());
        bad_v10.extend_from_slice(&bincode::serialize(&v10_kf).expect("bad v10 body"));
        bad_v10.extend_from_slice(
            &bincode::serialize(&vec![None::<Box<Coverage>>]).expect("bad v10 carries"),
        );
        bad_v10.extend_from_slice(&bincode::serialize(&None::<String>).expect("bad v10 switch"));
        let mut bad_ext = extract_virtio_ext(&v10_kf);
        bad_ext.node_virtio[0]
            .as_mut()
            .unwrap()
            .console
            .as_mut()
            .unwrap()
            .rx_queue = vec![0u8; falsim_vmm::virtio_console::MAX_RX_QUEUE_BYTES + 1];
        bad_v10.extend_from_slice(&bincode::serialize(&bad_ext).expect("bad ext"));
        assert!(decode_keyframe(&bad_v10).is_err());
        assert!(decode_keyframe_live_assets(&bad_v10).is_err());

        // Legacy v10 file (without ClusterBranchExtension) decodes cleanly in restore and GC.
        let mut v10_legacy = CKF_MAGIC.to_vec();
        v10_legacy.extend_from_slice(&CKF_VERSION_V10.to_le_bytes());
        v10_legacy.extend_from_slice(&bincode::serialize(&v10_kf).expect("v10 body"));
        v10_legacy.extend_from_slice(
            &bincode::serialize(&vec![None::<Box<Coverage>>]).expect("v10 carries"),
        );
        v10_legacy.extend_from_slice(&bincode::serialize(&None::<String>).expect("v10 switch"));
        v10_legacy.extend_from_slice(
            &bincode::serialize(&extract_virtio_ext(&v10_kf)).expect("v10 virtio"),
        );
        let back_v10_legacy = decode_keyframe(&v10_legacy).expect("decode legacy v10");
        assert!(back_v10_legacy.node_schedules.is_empty());
        assert!(back_v10_legacy.node_base_seeds.is_empty());
        assert!(back_v10_legacy.dynamic_faults.is_empty());
        decode_keyframe_live_assets(&v10_legacy).expect("gc accepts valid legacy v10");

        // v11 preserves node_schedules, node_base_seeds, dynamic_faults, and ApplyBranch faults.
        let mut v11_kf = v10_kf.clone();
        let sched = falsim_trace::schedule::Schedule {
            seed: 99,
            window: 10..u64::MAX,
            ..Default::default()
        };
        v11_kf.node_schedules = vec![sched.clone()];
        v11_kf.node_base_seeds = vec![0xdead_beef];
        v11_kf.dynamic_faults = vec![(500_000, FaultKind::Heal)];
        let mut sc = NetSwitchConfig {
            node_count: 1,
            ..NetSwitchConfig::default()
        };
        sc.faults.push(ScheduledFault {
            at_ns: 100_000,
            at_step: Some(3),
            kind: FaultKind::ApplyBranch {
                branch: Box::new(falsim_vmm::net::BranchConfig {
                    seed: 42,
                    schedule: 7,
                    ..Default::default()
                }),
            },
        });
        v11_kf.switch_config = Some(sc);
        let v11_bytes = encode_keyframe(&v11_kf).expect("encode v11");
        let back_v11 = decode_keyframe(&v11_bytes).expect("decode v11");
        assert_eq!(back_v11.node_schedules, vec![sched]);
        assert_eq!(back_v11.node_base_seeds, vec![0xdead_beef]);
        assert_eq!(back_v11.dynamic_faults, vec![(500_000, FaultKind::Heal)]);
        decode_keyframe_live_assets(&v11_bytes).expect("gc accepts valid v11");

        // Restore-vs-GC rejection parity on malformed v11 branch extension and nested ApplyBranch.
        let mut trailing = v11_bytes.clone();
        trailing.push(0);
        assert!(decode_keyframe(&trailing).is_err());
        assert!(decode_keyframe_live_assets(&trailing).is_err());

        let truncated = &v11_bytes[..v11_bytes.len() - 1];
        assert!(decode_keyframe(truncated).is_err());
        assert!(decode_keyframe_live_assets(truncated).is_err());

        let mut bad_branch_v11 = CKF_MAGIC.to_vec();
        bad_branch_v11.extend_from_slice(&CKF_VERSION_V11.to_le_bytes());
        bad_branch_v11.extend_from_slice(&bincode::serialize(&v11_kf).expect("body"));
        bad_branch_v11.extend_from_slice(
            &bincode::serialize(&vec![None::<Box<Coverage>>]).expect("carries"),
        );
        bad_branch_v11.extend_from_slice(&bincode::serialize(&None::<String>).expect("sc"));
        bad_branch_v11.extend_from_slice(
            &bincode::serialize(&extract_virtio_ext(&v11_kf)).expect("virtio"),
        );
        let mismatched = ClusterBranchExtension {
            node_schedules: vec![falsim_trace::schedule::Schedule::default(); 2],
            node_base_seeds: vec![1],
            dynamic_faults_json: "[]".into(),
        };
        bad_branch_v11.extend_from_slice(&bincode::serialize(&mismatched).expect("mismatched"));
        assert!(decode_keyframe(&bad_branch_v11).is_err());
        assert!(decode_keyframe_live_assets(&bad_branch_v11).is_err());

        // Legacy v11 file (without ClusterNestedStateExtension) decodes cleanly in restore and GC.
        let mut v11_legacy = CKF_MAGIC.to_vec();
        v11_legacy.extend_from_slice(&CKF_VERSION_V11.to_le_bytes());
        v11_legacy.extend_from_slice(&bincode::serialize(&v11_kf).expect("v11 body"));
        v11_legacy.extend_from_slice(
            &bincode::serialize(&vec![None::<Box<Coverage>>]).expect("v11 carries"),
        );
        v11_legacy.extend_from_slice(&bincode::serialize(&None::<String>).expect("v11 sc"));
        v11_legacy.extend_from_slice(
            &bincode::serialize(&extract_virtio_ext(&v11_kf)).expect("v11 virtio"),
        );
        v11_legacy.extend_from_slice(
            &bincode::serialize(&extract_branch_ext(&v11_kf).expect("v11 branch"))
                .expect("v11 branch enc"),
        );
        let back_v11_legacy = decode_keyframe(&v11_legacy).expect("decode legacy v11");
        assert!(
            back_v11_legacy.nodes[0]
                .keyframe
                .as_ref()
                .unwrap()
                .nested_state()
                .is_none()
        );
        decode_keyframe_live_assets(&v11_legacy).expect("gc accepts valid legacy v11");

        // Legacy v12 file (with syscall Coverage carry, without
        // ClusterNestedStateExtension) decodes cleanly in restore and GC.
        let mut v12_carry = Coverage::default();
        v12_carry.syscalls.arch = falsim_vmm::coverage::SYSCALL_ARCH_X86_64;
        v12_carry
            .syscalls
            .entries
            .insert(falsim_vmm::coverage::SyscallEntry {
                nr: 257,
                outcome: 2,
                kind: falsim_vmm::coverage::SC_KIND_BASE,
                val: 0,
            });
        let mut v12_legacy = CKF_MAGIC.to_vec();
        v12_legacy.extend_from_slice(&CKF_VERSION_V12.to_le_bytes());
        v12_legacy.extend_from_slice(&bincode::serialize(&v11_kf).expect("v12 body"));
        v12_legacy.extend_from_slice(
            &bincode::serialize(&vec![Some(Box::new(v12_carry.clone()))]).expect("v12 carries"),
        );
        v12_legacy.extend_from_slice(&bincode::serialize(&None::<String>).expect("v12 sc"));
        v12_legacy.extend_from_slice(
            &bincode::serialize(&extract_virtio_ext(&v11_kf)).expect("v12 virtio"),
        );
        v12_legacy.extend_from_slice(
            &bincode::serialize(&extract_branch_ext(&v11_kf).expect("v12 branch"))
                .expect("v12 branch enc"),
        );
        let back_v12_legacy = decode_keyframe(&v12_legacy).expect("decode legacy v12");
        assert_eq!(
            back_v12_legacy.nodes[0].coverage_carry.as_deref(),
            Some(&v12_carry)
        );
        assert!(
            back_v12_legacy.nodes[0]
                .keyframe
                .as_ref()
                .unwrap()
                .nested_state()
                .is_none()
        );
        decode_keyframe_live_assets(&v12_legacy).expect("gc accepts valid legacy v12");

        // v13 round-trips valid x86 nested KVM state and rejects malformed payloads in restore and GC.
        let mut svm_blob = vec![0u8; falsim_vmm::X86_NESTED_STATE_HDR_LEN];
        let svm_len = svm_blob.len() as u32;
        svm_blob[2..4].copy_from_slice(&1u16.to_le_bytes()); // KVM_STATE_NESTED_FORMAT_SVM
        svm_blob[4..8].copy_from_slice(&svm_len.to_le_bytes());
        let mut v13_kf = v11_kf.clone();
        v13_kf.nodes[0]
            .keyframe
            .as_mut()
            .unwrap()
            .set_nested_state(Some(svm_blob.clone()));
        let v13_bytes = encode_keyframe(&v13_kf).expect("encode v14 with nested");
        let back_v13 = decode_keyframe(&v13_bytes).expect("decode v14 with nested");
        assert_eq!(
            back_v13.nodes[0]
                .keyframe
                .as_ref()
                .unwrap()
                .nested_state(),
            Some(svm_blob.as_slice())
        );
        decode_keyframe_live_assets(&v13_bytes).expect("gc accepts valid v14");

        // Legacy v13 file (without ClusterRootBlkExtension) still decodes in restore and GC.
        let mut v13_legacy = CKF_MAGIC.to_vec();
        v13_legacy.extend_from_slice(&CKF_VERSION_V13.to_le_bytes());
        v13_legacy.extend_from_slice(&bincode::serialize(&v13_kf).expect("v13 body"));
        v13_legacy.extend_from_slice(
            &bincode::serialize(&vec![None::<Box<Coverage>>]).expect("v13 carries"),
        );
        v13_legacy.extend_from_slice(&bincode::serialize(&None::<String>).expect("v13 sc"));
        v13_legacy.extend_from_slice(
            &bincode::serialize(&extract_virtio_ext(&v13_kf)).expect("v13 virtio"),
        );
        v13_legacy.extend_from_slice(
            &bincode::serialize(&extract_branch_ext(&v13_kf).expect("v13 branch"))
                .expect("v13 branch enc"),
        );
        v13_legacy.extend_from_slice(
            &bincode::serialize(&extract_nested_state_ext(&v13_kf)).expect("v13 nested"),
        );
        let back_v13_legacy = decode_keyframe(&v13_legacy).expect("decode legacy v13");
        assert!(
            back_v13_legacy.nodes[0]
                .keyframe
                .as_ref()
                .unwrap()
                .virtio_state()
                .root_blk
                .is_none()
        );
        decode_keyframe_live_assets(&v13_legacy).expect("gc accepts valid legacy v13");

        // Current v14 round-trips read-only root virtio-blk state and rejects
        // writable-feature root_blk payloads in both restore and GC.
        let mut v14_kf = v11_kf.clone();
        let mut v14_virtio = v14_kf.nodes[0]
            .keyframe
            .as_ref()
            .unwrap()
            .virtio_state()
            .clone();
        v14_virtio.root_blk =
            Some(falsim_vmm::virtio_blk::VirtioBlk::new_read_only(16 << 20, false).snapshot());
        v14_kf.nodes[0]
            .keyframe
            .as_mut()
            .unwrap()
            .set_virtio_state(v14_virtio);
        let v14_bytes = encode_keyframe(&v14_kf).expect("encode v14 root_blk");
        let back_v14 = decode_keyframe(&v14_bytes).expect("decode v14 root_blk");
        assert!(
            back_v14.nodes[0]
                .keyframe
                .as_ref()
                .unwrap()
                .virtio_state()
                .root_blk
                .is_some()
        );
        decode_keyframe_live_assets(&v14_bytes).expect("gc accepts valid v14 root_blk");

        let mut bad_ro_snap =
            falsim_vmm::virtio_blk::VirtioBlk::new_read_only(16 << 20, false).snapshot();
        bad_ro_snap.status = 0x0f; // ACKNOWLEDGE | DRIVER | DRIVER_OK | FEATURES_OK
        bad_ro_snap.driver_features = (1u64 << 32) | (1u64 << 9); // VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH
        assert!(bad_ro_snap.validate_features_for(false, true).is_err());

        // Structural root_blk corruption fails both decode_keyframe and GC.
        bad_ro_snap.interrupt_status = 0x8000;
        let mut bad_ro_kf = v14_kf.clone();
        let mut bad_ro_virtio = bad_ro_kf.nodes[0]
            .keyframe
            .as_ref()
            .unwrap()
            .virtio_state()
            .clone();
        bad_ro_virtio.root_blk = Some(bad_ro_snap);
        bad_ro_kf.nodes[0]
            .keyframe
            .as_mut()
            .unwrap()
            .set_virtio_state(bad_ro_virtio);
        let bad_ro_bytes = encode_keyframe(&bad_ro_kf).expect("encode bad root_blk");
        assert!(decode_keyframe(&bad_ro_bytes).is_err());
        assert!(decode_keyframe_live_assets(&bad_ro_bytes).is_err());

        // Corrupt nested_state payloads fail both restore and GC: header size
        // mismatch, SVM > 4224, intermediate length, unknown flags, GUEST_MODE
        // without vmcb12/vmcs12, and cross-vendor flag bits.
        let bad_blobs: Vec<(&str, Vec<u8>)> = vec![
            (
                "header size mismatch",
                {
                    let mut b = svm_blob.clone();
                    b[4..8].copy_from_slice(&999u32.to_le_bytes());
                    b
                },
            ),
            (
                "svm oversize 8320",
                {
                    let mut b = vec![0u8; falsim_vmm::X86_NESTED_STATE_MAX_LEN];
                    let len = b.len() as u32;
                    b[0..2].copy_from_slice(&0x0001u16.to_le_bytes());
                    b[2..4].copy_from_slice(&1u16.to_le_bytes());
                    b[4..8].copy_from_slice(&len.to_le_bytes());
                    b
                },
            ),
            (
                "intermediate vmx length",
                {
                    let mut b = vec![0u8; 256];
                    b[2..4].copy_from_slice(&0u16.to_le_bytes());
                    b[4..8].copy_from_slice(&256u32.to_le_bytes());
                    b
                },
            ),
            (
                "unknown flag bit",
                {
                    let mut b = svm_blob.clone();
                    b[0..2].copy_from_slice(&0x8000u16.to_le_bytes());
                    b
                },
            ),
            (
                "svm guest mode without vmcb12",
                {
                    let mut b = svm_blob.clone();
                    b[0..2].copy_from_slice(&0x0001u16.to_le_bytes());
                    b
                },
            ),
            (
                "vmx with svm gif flag",
                {
                    let mut b = vec![0u8; falsim_vmm::X86_NESTED_STATE_HDR_LEN];
                    let len = b.len() as u32;
                    b[0..2].copy_from_slice(&0x0100u16.to_le_bytes());
                    b[2..4].copy_from_slice(&0u16.to_le_bytes());
                    b[4..8].copy_from_slice(&len.to_le_bytes());
                    b
                },
            ),
        ];
        for (label, bad_ns) in bad_blobs {
            let mut bad_v12_kf = v11_kf.clone();
            bad_v12_kf.nodes[0]
                .keyframe
                .as_mut()
                .unwrap()
                .set_nested_state(Some(bad_ns));
            let bad_v12_bytes = encode_keyframe(&bad_v12_kf).expect("encode bad v12");
            assert!(
                decode_keyframe(&bad_v12_bytes).is_err(),
                "restore must reject {label}"
            );
            assert!(
                decode_keyframe_live_assets(&bad_v12_bytes).is_err(),
                "gc must reject {label}"
            );
        }

        let mut nested_v11 = v11_kf.clone();
        nested_v11.dynamic_faults = vec![(
            100,
            FaultKind::ApplyBranch {
                branch: Box::new(falsim_vmm::net::BranchConfig::default()),
            },
        )];
        let nested_bytes = encode_keyframe(&nested_v11).expect("encode nested");
        assert!(decode_keyframe(&nested_bytes).is_err());
        assert!(decode_keyframe_live_assets(&nested_bytes).is_err());

        // v9_kf/v9_bytes alias kept for existing assertions below.
        let v9_kf = v10_kf;
        let v9_bytes = v10_bytes;
        let back_v9 = decode_keyframe(&v9_bytes).expect("decode v9");
        assert_eq!(back_v9.switch.control.vsock_barriers(), &barriers);
        assert_eq!(
            back_v9.nodes[0]
                .keyframe
                .as_ref()
                .unwrap()
                .virtio_state()
                .fs
                .as_ref()
                .map(|f| f.cov_addr()),
            Some(0x4fc0_0000)
        );
        decode_keyframe_live_assets(&v9_bytes).expect("gc accepts valid v9");

        let mut bad_barrier = v9_kf;
        let mut oob = BTreeMap::new();
        oob.insert((99usize, 1u64), "oob".to_string());
        bad_barrier.switch.control.set_vsock_barriers(oob);
        let bad_barrier_bytes = encode_keyframe(&bad_barrier).expect("encode bad barrier");
        assert!(decode_keyframe(&bad_barrier_bytes).is_err());
        assert!(decode_keyframe_live_assets(&bad_barrier_bytes).is_err());

        // v15 round-trips per-node incarnation counters, legacy v14 decodes cleanly
        // with incarnation 0, and malformed v15 incarnation extensions fail closed
        // identically in both decode_keyframe and GC.
        let mut v15_kf = v14_kf.clone();
        v15_kf.nodes[0].boot_count = 4;
        v15_kf.nodes[0].incarnation = 3;
        v15_kf.switch.control.set_node_incarnation(0, 3);
        let v15_bytes = encode_keyframe(&v15_kf).expect("encode v15");
        let back_v15 = decode_keyframe(&v15_bytes).expect("decode v15");
        assert_eq!(back_v15.nodes[0].incarnation, 3);
        assert_eq!(back_v15.switch.control.node_incarnations().get(&0), Some(&3));
        decode_keyframe_live_assets(&v15_bytes).expect("gc accepts valid v15");

        // Impossible incarnation >= boot_count (including boot_count == 0 and u32::MAX)
        // must fail closed in both restore and GC (#8302, #8331).
        for (bad_boot, bad_inc) in [(0u32, 0u32), (0, 1), (1, 1), (1, 2), (1, u32::MAX)] {
            let mut bad_inc_kf = v14_kf.clone();
            bad_inc_kf.nodes[0].boot_count = bad_boot;
            bad_inc_kf.nodes[0].incarnation = bad_inc;
            let bad_inc_bytes = encode_keyframe(&bad_inc_kf).expect("encode impossible inc");
            assert!(
                decode_keyframe(&bad_inc_bytes).is_err(),
                "restore must reject (boot_count={bad_boot}, incarnation={bad_inc})"
            );
            assert!(
                decode_keyframe_live_assets(&bad_inc_bytes).is_err(),
                "gc must reject (boot_count={bad_boot}, incarnation={bad_inc})"
            );
        }

        let mut v14_legacy = CKF_MAGIC.to_vec();
        v14_legacy.extend_from_slice(&CKF_VERSION_V14.to_le_bytes());
        v14_legacy.extend_from_slice(&bincode::serialize(&v14_kf).expect("v14 body"));
        v14_legacy.extend_from_slice(
            &bincode::serialize(&vec![None::<Box<Coverage>>]).expect("v14 carries"),
        );
        v14_legacy.extend_from_slice(&bincode::serialize(&None::<String>).expect("v14 sc"));
        v14_legacy.extend_from_slice(
            &bincode::serialize(&extract_virtio_ext(&v14_kf)).expect("v14 virtio"),
        );
        v14_legacy.extend_from_slice(
            &bincode::serialize(&extract_branch_ext(&v14_kf).expect("v14 branch"))
                .expect("v14 branch enc"),
        );
        v14_legacy.extend_from_slice(
            &bincode::serialize(&extract_nested_state_ext(&v14_kf)).expect("v14 nested"),
        );
        v14_legacy.extend_from_slice(
            &bincode::serialize(&extract_root_blk_ext(&v14_kf)).expect("v14 root_blk"),
        );
        let back_v14_legacy = decode_keyframe(&v14_legacy).expect("decode legacy v14");
        assert_eq!(back_v14_legacy.nodes[0].incarnation, 0);
        decode_keyframe_live_assets(&v14_legacy).expect("gc accepts valid legacy v14");

        // Restore-vs-GC rejection parity on truncated, trailing-garbage, and
        // count-mismatched ClusterIncarnationExtension.
        let trunc_v15 = &v15_bytes[..v15_bytes.len() - 1];
        assert!(decode_keyframe(trunc_v15).is_err());
        assert!(decode_keyframe_live_assets(trunc_v15).is_err());

        let mut trail_v15 = v15_bytes.clone();
        trail_v15.push(0x42);
        assert!(decode_keyframe(&trail_v15).is_err());
        assert!(decode_keyframe_live_assets(&trail_v15).is_err());

        let mut mismatch_v15 = CKF_MAGIC.to_vec();
        mismatch_v15.extend_from_slice(&CKF_VERSION_V15.to_le_bytes());
        mismatch_v15.extend_from_slice(&bincode::serialize(&v14_kf).expect("v15 body"));
        mismatch_v15.extend_from_slice(
            &bincode::serialize(&vec![None::<Box<Coverage>>]).expect("v15 carries"),
        );
        mismatch_v15.extend_from_slice(&bincode::serialize(&None::<String>).expect("v15 sc"));
        mismatch_v15.extend_from_slice(
            &bincode::serialize(&extract_virtio_ext(&v14_kf)).expect("v15 virtio"),
        );
        mismatch_v15.extend_from_slice(
            &bincode::serialize(&extract_branch_ext(&v14_kf).expect("v15 branch"))
                .expect("v15 branch enc"),
        );
        mismatch_v15.extend_from_slice(
            &bincode::serialize(&extract_nested_state_ext(&v14_kf)).expect("v15 nested"),
        );
        mismatch_v15.extend_from_slice(
            &bincode::serialize(&extract_root_blk_ext(&v14_kf)).expect("v15 root_blk"),
        );
        let bad_inc_ext = ClusterIncarnationExtension {
            node_incarnations: vec![1, 2],
        };
        mismatch_v15.extend_from_slice(&bincode::serialize(&bad_inc_ext).expect("bad inc"));
        assert!(decode_keyframe(&mismatch_v15).is_err());
        assert!(decode_keyframe_live_assets(&mismatch_v15).is_err());

        // Mismatched node_count in switch_config fails both restore and GC.
        let mut bad = kf.clone();
        bad.switch_config.as_mut().unwrap().node_count = 3;
        let bad_bytes = encode_keyframe(&bad).expect("encode bad");
        assert!(decode_keyframe(&bad_bytes).is_err());
        assert!(decode_keyframe_live_assets(&bad_bytes).is_err());

        // Out-of-range nemesis eligible_nodes fails both restore and GC.
        let mut bad_nem = kf;
        bad_nem
            .switch_config
            .as_mut()
            .unwrap()
            .nemesis
            .as_mut()
            .unwrap()
            .eligible_nodes = vec![5];
        let bad_nem_bytes = encode_keyframe(&bad_nem).expect("encode bad nem");
        assert!(decode_keyframe(&bad_nem_bytes).is_err());
        assert!(decode_keyframe_live_assets(&bad_nem_bytes).is_err());
    }

    /// Unshipped dev versions (5, 6), truncated, trailing-garbage, 1-byte
    /// corrupted, and node-count-mismatched keyframes are all rejected
    /// identically by restore and `falsim gc`.
    #[test]
    fn corrupt_and_unshipped_keyframes_fail_closed_in_restore_and_gc() {
        let mut carry = Coverage::default();
        carry.edges.insert(0xa, vec![1, 2, 3]);
        let good = encode_keyframe(&keyframe(Some(Box::new(carry)))).expect("encoding");

        // Unshipped v5 and v6 must be rejected fail-closed.
        for bad_ver in [5u32, 6u32] {
            let mut raw = CKF_MAGIC.to_vec();
            raw.extend_from_slice(&bad_ver.to_le_bytes());
            raw.extend_from_slice(&bincode::serialize(&keyframe(None)).expect("encoding"));
            raw.extend_from_slice(&bincode::serialize(&vec![None::<Box<Coverage>>]).expect("carries"));
            assert!(decode_keyframe(&raw).is_err(), "v{bad_ver} restore must fail");
            assert!(
                decode_keyframe_live_assets(&raw).is_err(),
                "v{bad_ver} gc must fail"
            );
        }

        // Trailing garbage byte on v7 must fail both restore and gc.
        let mut trailing = good.clone();
        trailing.push(0xaa);
        assert!(decode_keyframe(&trailing).is_err());
        assert!(decode_keyframe_live_assets(&trailing).is_err());

        // Truncated v7 must fail both restore and gc.
        let truncated = &good[..good.len() - 1];
        assert!(decode_keyframe(truncated).is_err());
        assert!(decode_keyframe_live_assets(truncated).is_err());

        // Corrupted v7 carries length (2 carries for 1 node) must fail both.
        let mut wrong_nodes = CKF_MAGIC.to_vec();
        wrong_nodes.extend_from_slice(&CKF_VERSION.to_le_bytes());
        wrong_nodes.extend_from_slice(&bincode::serialize(&keyframe(None)).expect("encoding"));
        wrong_nodes.extend_from_slice(
            &bincode::serialize(&vec![None::<Box<Coverage>>, None::<Box<Coverage>>])
                .expect("carries"),
        );
        assert!(decode_keyframe(&wrong_nodes).is_err());
        assert!(decode_keyframe_live_assets(&wrong_nodes).is_err());

        // 1-byte corruption in the header version fails both.
        let mut flipped = good.clone();
        flipped[CKF_MAGIC.len()] ^= 0x01;
        assert!(decode_keyframe(&flipped).is_err());
        assert!(decode_keyframe_live_assets(&flipped).is_err());
    }

    fn encode_v3_keyframe(ckf: &LegacyClusterKeyframeV3) -> Vec<u8> {
        let mut out = CKF_MAGIC.to_vec();
        out.extend_from_slice(&CKF_VERSION_V3.to_le_bytes());
        out.extend_from_slice(&bincode::serialize(ckf).expect("serialize v3 keyframe"));
        out
    }

    fn v3_keyframe_with_disk(disk: LegacyDiskSnapshotV3) -> LegacyClusterKeyframeV3 {
        LegacyClusterKeyframeV3 {
            cluster_step: 10,
            cluster_ns: 1000,
            parent: None,
            switch: NetSwitch::new(NetSwitchConfig::default()).snapshot(),
            nodes: vec![LegacyClusterNodeKeyframeV3 {
                keyframe: None,
                idle: false,
                net_rx_pending: false,
                cluster_ns: 1000,
                boot_cluster_ns: 0,
                local_base_ns: 0,
                boot_count: 1,
                step_base: 0,
                exited: false,
                paused: false,
                clock_drift_ppm: None,
                reset_switches_next: false,
                reset_io_next: false,
                disk: Some(disk),
                pending_rx: Vec::new(),
            }],
        }
    }

    /// Legacy v3 inline disk invariants and v7 disk snapshot structural checks
    /// must be rejected identically by restore and `falsim gc` (#1356).
    #[test]
    fn v3_and_v7_disk_invariants_fail_closed_in_restore_and_gc() {
        let tmp = std::env::temp_dir().join(format!(
            "falsim-kf-disk-parity-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let mut store = Store::open(&tmp.join("pages")).unwrap();

        let cap = (2 * falsim_vmm::disk::BLOCK_SIZE) as u64; // 2 blocks = 16 sectors
        let base_disk = LegacyDiskSnapshotV3 {
            capacity_bytes: cap,
            committed: vec![(0, vec![0x11u8; falsim_vmm::disk::BLOCK_SIZE])],
            dirty: vec![(1, vec![0x22u8; falsim_vmm::disk::SECTOR_SIZE])],
            stats: LegacyDiskStatsV3 {
                capacity_bytes: cap,
                ..LegacyDiskStatsV3::default()
            },
            faults: falsim_vmm::disk::DiskFaultConfig::default(),
            rng_state: 0,
        };

        // Valid v3 keyframe decodes in both restore (with store) and GC.
        let valid_v3 = encode_v3_keyframe(&v3_keyframe_with_disk(base_disk.clone()));
        assert!(decode_keyframe_with_store(&valid_v3, &mut store).is_ok());
        assert!(decode_keyframe_live_assets(&valid_v3).is_ok());

        // Malformed v3 committed block length.
        let mut bad_committed_len = base_disk.clone();
        bad_committed_len.committed = vec![(0, vec![0u8; falsim_vmm::disk::BLOCK_SIZE - 1])];
        let raw = encode_v3_keyframe(&v3_keyframe_with_disk(bad_committed_len));
        assert!(decode_keyframe(&raw).is_err());
        assert!(decode_keyframe_with_store(&raw, &mut store).is_err());
        assert!(decode_keyframe_live_assets(&raw).is_err());

        // Out-of-bounds v3 committed block index (>= cap_blocks).
        let mut bad_committed_idx = base_disk.clone();
        bad_committed_idx.committed = vec![(2, vec![0u8; falsim_vmm::disk::BLOCK_SIZE])];
        let raw = encode_v3_keyframe(&v3_keyframe_with_disk(bad_committed_idx));
        assert!(decode_keyframe(&raw).is_err());
        assert!(decode_keyframe_with_store(&raw, &mut store).is_err());
        assert!(decode_keyframe_live_assets(&raw).is_err());

        // Duplicate v3 committed block index.
        let mut dup_committed = base_disk.clone();
        dup_committed.committed = vec![
            (0, vec![0u8; falsim_vmm::disk::BLOCK_SIZE]),
            (0, vec![0u8; falsim_vmm::disk::BLOCK_SIZE]),
        ];
        let raw = encode_v3_keyframe(&v3_keyframe_with_disk(dup_committed));
        assert!(decode_keyframe(&raw).is_err());
        assert!(decode_keyframe_with_store(&raw, &mut store).is_err());
        assert!(decode_keyframe_live_assets(&raw).is_err());

        // Malformed v3 dirty sector length.
        let mut bad_dirty_len = base_disk.clone();
        bad_dirty_len.dirty = vec![(0, vec![0u8; falsim_vmm::disk::SECTOR_SIZE - 1])];
        let raw = encode_v3_keyframe(&v3_keyframe_with_disk(bad_dirty_len));
        assert!(decode_keyframe(&raw).is_err());
        assert!(decode_keyframe_with_store(&raw, &mut store).is_err());
        assert!(decode_keyframe_live_assets(&raw).is_err());

        // Out-of-bounds v3 dirty sector index (>= cap_sectors).
        let mut bad_dirty_idx = base_disk.clone();
        bad_dirty_idx.dirty = vec![(16, vec![0u8; falsim_vmm::disk::SECTOR_SIZE])];
        let raw = encode_v3_keyframe(&v3_keyframe_with_disk(bad_dirty_idx));
        assert!(decode_keyframe(&raw).is_err());
        assert!(decode_keyframe_with_store(&raw, &mut store).is_err());
        assert!(decode_keyframe_live_assets(&raw).is_err());

        // Duplicate v3 dirty sector index (#1423).
        let mut dup_dirty = base_disk.clone();
        dup_dirty.dirty = vec![
            (1, vec![0x22u8; falsim_vmm::disk::SECTOR_SIZE]),
            (1, vec![0x99u8; falsim_vmm::disk::SECTOR_SIZE]),
        ];
        let raw = encode_v3_keyframe(&v3_keyframe_with_disk(dup_dirty));
        assert!(decode_keyframe(&raw).is_err());
        assert!(decode_keyframe_with_store(&raw, &mut store).is_err());
        assert!(decode_keyframe_live_assets(&raw).is_err());

        // V7 disk snapshot structural mismatches fail identically in restore and GC.
        let bad_v7_disks = [
            falsim_vmm::disk::DiskSnapshot {
                capacity_bytes: 1024 * 1024,
                base_image: Some(PathBuf::from("/tmp/base.img")),
                base_image_hash: None,
                committed_hashes: Vec::new(),
                dirty_hashes: Vec::new(),
                stats: falsim_vmm::disk::DiskStats::default(),
                faults: falsim_vmm::disk::DiskFaultConfig::default(),
                rng_state: 0,
                disk_mounted: false,
                transient_io_error_ppm: None,
            },
            falsim_vmm::disk::DiskSnapshot {
                capacity_bytes: 1024 * 1024,
                base_image: None,
                base_image_hash: None,
                committed_hashes: vec![(256, falsim_vmm::snapshot::ZERO_PAGE)],
                dirty_hashes: Vec::new(),
                stats: falsim_vmm::disk::DiskStats::default(),
                faults: falsim_vmm::disk::DiskFaultConfig::default(),
                rng_state: 0,
                disk_mounted: false,
                transient_io_error_ppm: None,
            },
            falsim_vmm::disk::DiskSnapshot {
                capacity_bytes: 1024 * 1024,
                base_image: None,
                base_image_hash: None,
                committed_hashes: vec![
                    (0, falsim_vmm::snapshot::ZERO_PAGE),
                    (0, falsim_vmm::snapshot::ZERO_PAGE),
                ],
                dirty_hashes: Vec::new(),
                stats: falsim_vmm::disk::DiskStats::default(),
                faults: falsim_vmm::disk::DiskFaultConfig::default(),
                rng_state: 0,
                disk_mounted: false,
                transient_io_error_ppm: None,
            },
            falsim_vmm::disk::DiskSnapshot {
                capacity_bytes: 1024 * 1024,
                base_image: None,
                base_image_hash: None,
                committed_hashes: Vec::new(),
                dirty_hashes: vec![(0, 0, falsim_vmm::snapshot::ZERO_PAGE)],
                stats: falsim_vmm::disk::DiskStats::default(),
                faults: falsim_vmm::disk::DiskFaultConfig::default(),
                rng_state: 0,
                disk_mounted: false,
                transient_io_error_ppm: None,
            },
        ];
        for bad_disk in bad_v7_disks {
            let mut kf = keyframe(None);
            kf.nodes[0].disk = Some(bad_disk);
            let raw = encode_keyframe(&kf).expect("encode bad v7");
            assert!(decode_keyframe(&raw).is_err());
            assert!(decode_keyframe_live_assets(&raw).is_err());
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn compute_cluster_id_distinguishes_coverage_and_preserves_legacy() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-cov-id-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let home = Home::at(dir.join("home")).unwrap();
        let kernel = dir.join("Image");
        let initrd = dir.join("initrd");
        fs::write(&kernel, b"fake-kernel").unwrap();
        fs::write(&initrd, b"fake-initrd").unwrap();
        let guest = Guest {
            kernel,
            initrd,
            kernel_debug: None,
        };
        let spec_file: ClusterSpecFile = serde_json::from_str(
            r#"{
                "name": "cov-id-check",
                "nodes": [
                    { "name": "n1", "command": ["/bin/true"] }
                ]
            }"#,
        )
        .unwrap();
        let opts = ClusterRunOptions {
            epoch: Some(1_700_000_000),
            fast_restart: Some(true),
            ..ClusterRunOptions::default()
        };
        let prepared = prepare_cluster(&home, &guest, &spec_file, &dir, "{}", &opts).unwrap();
        let mut legacy_nodes = prepared.manifest.nodes.clone();
        legacy_nodes[0].coverage = false;
        legacy_nodes[0].virtio_devices = false;
        legacy_nodes[0].virtio_devices_v2 = false;
        legacy_nodes[0].fast_cluster_exits = false;
        legacy_nodes[0].virtio_fast_path = false;
        legacy_nodes[0].fast_restart = false;
        let mut cov_nodes = prepared.manifest.nodes.clone();
        cov_nodes[0].coverage = true;
        cov_nodes[0].virtio_devices = false;
        cov_nodes[0].virtio_devices_v2 = false;
        cov_nodes[0].fast_cluster_exits = false;
        cov_nodes[0].virtio_fast_path = false;
        cov_nodes[0].fast_restart = false;
        let mut virtio_v1_nodes = prepared.manifest.nodes.clone();
        virtio_v1_nodes[0].coverage = true;
        virtio_v1_nodes[0].virtio_devices = true;
        virtio_v1_nodes[0].virtio_devices_v2 = false;
        virtio_v1_nodes[0].fast_cluster_exits = false;
        virtio_v1_nodes[0].virtio_fast_path = false;
        virtio_v1_nodes[0].fast_restart = false;
        let mut virtio_nodes = prepared.manifest.nodes.clone();
        virtio_nodes[0].coverage = true;
        virtio_nodes[0].virtio_devices = true;
        virtio_nodes[0].virtio_devices_v2 = true;
        virtio_nodes[0].fast_cluster_exits = false;
        virtio_nodes[0].virtio_fast_path = false;
        virtio_nodes[0].fast_restart = false;
        let mut fast_exits_nodes = virtio_nodes.clone();
        fast_exits_nodes[0].fast_cluster_exits = true;
        let mut virtio_fast_nodes = fast_exits_nodes.clone();
        virtio_fast_nodes[0].virtio_fast_path = true;
        let mut fast_restart_nodes = virtio_fast_nodes.clone();
        fast_restart_nodes[0].fast_restart = true;

        let id_legacy = compute_cluster_id(
            &legacy_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        let id_cov = compute_cluster_id(
            &cov_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        let id_virtio_v1 = compute_cluster_id(
            &virtio_v1_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        let id_virtio = compute_cluster_id(
            &virtio_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        let id_fast_exits = compute_cluster_id(
            &fast_exits_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        let id_virtio_fast = compute_cluster_id(
            &virtio_fast_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        let id_fast_restart = compute_cluster_id(
            &fast_restart_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        let mut nested_nodes = virtio_fast_nodes.clone();
        nested_nodes[0].nested_kvm = true;
        let id_legacy_nested = compute_cluster_id(
            &nested_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        let mut x86_nested_nodes = nested_nodes.clone();
        x86_nested_nodes[0].x86_nested_kvm = true;
        let id_x86_nested = compute_cluster_id(
            &x86_nested_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        assert_ne!(id_legacy, id_cov, "coverage-enabled cluster must have distinct ID");
        assert_ne!(id_cov, id_virtio_v1, "virtio_devices cluster must have distinct ID");
        assert_ne!(
            id_virtio_v1, id_virtio,
            "virtio_devices_v2 cluster must have distinct ID"
        );
        assert_ne!(
            id_virtio, id_fast_exits,
            "fast_cluster_exits cluster must have distinct ID"
        );
        assert_ne!(
            id_fast_exits, id_virtio_fast,
            "virtio_fast_path cluster must have distinct ID"
        );
        assert_ne!(
            id_virtio_fast, id_fast_restart,
            "fast_restart cluster must have distinct ID"
        );
        assert_eq!(
            falsim_vmm::checkpoint::PRE_MOUNT_CMDLINE_FLAG,
            falsim_init::PRE_MOUNT_CMDLINE_FLAG,
            "VMM and guest init must agree on pre-mount cmdline flag"
        );
        assert_eq!(
            falsim_init::Mark::PreMount.to_string(),
            "falsim-pre-mount",
            "VMM pre-mount mark parser must match falsim-init Display"
        );
        assert_ne!(
            id_virtio_fast, id_legacy_nested,
            "nested_kvm cluster must have distinct ID"
        );
        assert_ne!(
            id_legacy_nested, id_x86_nested,
            "x86_nested_kvm discriminator must distinguish new x86 nested runs from legacy nested_kvm manifests"
        );
        // Legacy x86 manifest with nested_kvm=true and x86_nested_kvm=false must
        // keep cfg.nested_kvm=false on x86_64 so legacy recordings stay replayable.
        let legacy_cfg =
            node_machine_config(&home, &nested_nodes[0], None, 0).expect("legacy nested config");
        #[cfg(target_arch = "x86_64")]
        assert!(!legacy_cfg.nested_kvm);
        #[cfg(not(target_arch = "x86_64"))]
        assert!(legacy_cfg.nested_kvm);
        let x86_cfg =
            node_machine_config(&home, &x86_nested_nodes[0], None, 0).expect("x86 nested config");
        assert!(x86_cfg.nested_kvm);
        assert_eq!(x86_cfg.x86_nested_phys_bits, None, "a recording keeps its CPU's address width");

        let mut wide_nodes = x86_nested_nodes.clone();
        wide_nodes[0].x86_nested_phys_bits = Some(falsim_vmm::X86_NESTED_PHYS_BITS);
        let id_wide = compute_cluster_id(
            &wide_nodes,
            &prepared.manifest.network_json,
            prepared.cluster_config.stop_when,
            prepared.manifest.max_virtual_ns,
            prepared.manifest.slice_ns,
        );
        assert_ne!(
            id_x86_nested, id_wide,
            "a nested node with another address width must have a distinct ID"
        );
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            node_machine_config(&home, &wide_nodes[0], None, 0)
                .expect("wide nested config")
                .x86_nested_phys_bits,
            Some(falsim_vmm::X86_NESTED_PHYS_BITS)
        );
        assert_eq!(id_fast_restart, prepared.id);
        let cold_opts = ClusterRunOptions {
            fast_restart: Some(false),
            ..opts
        };
        let prepared_cold =
            prepare_cluster(&home, &guest, &spec_file, &dir, "{}", &cold_opts).unwrap();
        assert_eq!(
            id_virtio_fast, prepared_cold.id,
            "cold-restart mode must preserve the legacy virtio_fast_path cluster ID"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sched_fuzz_ppm_cluster_id_and_legacy_serde_compatibility() {
        // Default sched_fuzz_ppm == 0 must be omitted from JSON for legacy
        // cluster ID and manifest backwards compatibility.
        let mut net = NetSwitchConfig::default();
        let net_zero = serde_json::to_value(&net).expect("serialize default net");
        assert!(
            net_zero.get("sched_fuzz_ppm").is_none(),
            "sched_fuzz_ppm == 0 must not appear in serialized NetSwitchConfig: {net_zero}"
        );
        let decoded_legacy: NetSwitchConfig =
            serde_json::from_value(net_zero.clone()).expect("decode legacy net");
        assert_eq!(decoded_legacy.sched_fuzz_ppm, 0);

        net.sched_fuzz_ppm = 150_000;
        let net_fuzzed = serde_json::to_value(&net).expect("serialize fuzzed net");
        assert_eq!(net_fuzzed["sched_fuzz_ppm"], 150_000);
        assert_ne!(
            compute_cluster_id(&[], &net_zero, StopWhen::All, None, 50_000),
            compute_cluster_id(&[], &net_fuzzed, StopWhen::All, None, 50_000),
            "non-zero sched_fuzz_ppm must produce a distinct cluster ID"
        );

        let spec_json = serde_json::json!({
            "name": "legacy-spec",
            "nodes": []
        });
        let spec: ClusterSpecFile =
            serde_json::from_value(spec_json).expect("decode legacy ClusterSpecFile");
        assert_eq!(spec.sched_fuzz_ppm, 0);
        let re_encoded = serde_json::to_value(&spec).expect("encode ClusterSpecFile");
        assert!(
            re_encoded.get("sched_fuzz_ppm").is_none(),
            "zero sched_fuzz_ppm must be omitted from ClusterSpecFile JSON"
        );
    }

    #[test]
    fn parse_prune_duration_parses_units_and_rejects_invalid() {
        assert_eq!(parse_prune_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(
            parse_prune_duration("15m").unwrap(),
            Duration::from_secs(15 * 60)
        );
        assert_eq!(
            parse_prune_duration("24h").unwrap(),
            Duration::from_secs(24 * 3600)
        );
        assert_eq!(
            parse_prune_duration("7d").unwrap(),
            Duration::from_secs(7 * 86_400)
        );
        assert_eq!(
            parse_prune_duration("2w").unwrap(),
            Duration::from_secs(14 * 86_400)
        );
        assert_eq!(
            parse_prune_duration("1D12h").unwrap(),
            Duration::from_secs(36 * 3600)
        );
        for bad in ["", "0s", "0d", "7", "7x", "-5d", "abc"] {
            assert!(
                parse_prune_duration(bad).is_err(),
                "expected invalid duration for {bad:?}"
            );
        }
    }

    #[test]
    fn remove_requires_a_readable_run_and_preserves_sibling_recordings() {
        let dir =
            std::env::temp_dir().join(format!("falsim-unreadable-cluster-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home = Home::at(dir.clone()).unwrap();
        let broken = "example.ts-0123456789abcdef";
        let broken_dir = home.clusters().join(broken);
        fs::create_dir_all(&broken_dir).unwrap();
        let corrupt = crate::session_db::cluster_db_path(&broken_dir);
        fs::write(&corrupt, b"corrupt").unwrap();

        let store = home.clusters().join("other.ts-0123456789abcdef");
        let path = crate::session_db::cluster_db_path(&store);
        let first = "deadbeef00000001";
        let second = "deadcafe00000002";
        {
            let mut db = crate::session_db::SessionDb::create(&path, "fork_tree").unwrap();
            for id in [first, second] {
                let mut m = crate::cluster_session::test_cluster_manifest(&["n0"]);
                m.id = RunId::parse(id).unwrap();
                db.write_run_recording(&m, None, &[], &[], &[vec![]], true)
                    .unwrap();
            }
        }

        for selector in ["example", broken, ".staging", "..", "a/b", "dead"] {
            assert!(ClusterRun::remove_many(&home, &[first.into(), selector.into()]).is_err());
            assert_eq!(fs::read(&corrupt).unwrap(), b"corrupt");
            assert_eq!(ClusterRun::list(&home).unwrap().len(), 2);
        }
        let removed = ClusterRun::remove_many(&home, &["deadbeef".into(), first.into()]).unwrap();
        assert_eq!(removed, [first]);
        assert_eq!(ClusterRun::list(&home).unwrap().len(), 1);
        assert!(ClusterRun::find(&home, second).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_clusters_filters_and_protects_newer_versions() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-cluster-prune-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let home = Home::at(dir.clone()).unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let write_valid = |id: &str, name: &str, created: u64, verdict: ClusterVerdict| {
            let cdir = home.clusters().join(id);
            fs::create_dir_all(&cdir).unwrap();
            let mut m = crate::cluster_session::test_cluster_manifest(&["n0"]);
            m.id = RunId::parse(id).unwrap();
            m.name = name.to_string();
            m.created = created;
            m.verdict = verdict;
            let mut db = crate::session_db::SessionDb::create(
                &crate::session_db::cluster_db_path(&cdir),
                "cluster",
            )
            .unwrap();
            db.write_cluster_manifest(&m).unwrap();
            db.seal_single_file().unwrap();
            cdir
        };

        let recent_pass = write_valid("1000000000000001", "app", now - 60, ClusterVerdict::Passed);
        let mid_fail = write_valid(
            "1000000000000002",
            "app",
            now - 3 * 86_400,
            ClusterVerdict::Failed {
                reasons: vec!["boom".into()],
            },
        );
        let old_pass = write_valid(
            "1000000000000003",
            "app",
            now - 10 * 86_400,
            ClusterVerdict::Passed,
        );
        let other_old = write_valid(
            "1000000000000004",
            "other",
            now - 10 * 86_400,
            ClusterVerdict::Passed,
        );

        // Missing falsim.sqlite (invalid).
        let no_manifest = home.clusters().join("2000000000000001");
        fs::create_dir_all(&no_manifest).unwrap();
        fs::write(no_manifest.join("partial.bin"), b"partial").unwrap();

        // Legacy v2 keyframe payload (invalid).
        let legacy_v2 = home.clusters().join("2000000000000002");
        fs::create_dir_all(&legacy_v2).unwrap();
        let mut legacy_m = crate::cluster_session::test_cluster_manifest(&["n0"]);
        legacy_m.id = RunId::parse("2000000000000002").unwrap();
        legacy_m.name = "legacy".into();
        legacy_m.created = now - 20 * 86_400;
        let mut v2 = b"flckeyf\0".to_vec();
        v2.extend_from_slice(&2u32.to_le_bytes());
        v2.extend_from_slice(&[0u8; 8]);
        {
            let mut db = crate::session_db::SessionDb::create(
                &crate::session_db::cluster_db_path(&legacy_v2),
                "cluster",
            )
            .unwrap();
            db.write_cluster_manifest(&legacy_m).unwrap();
            db.insert_snapshot(
                None,
                None,
                crate::session_db::SNAPSHOT_KIND_KEYFRAME,
                None,
                100,
                1,
                &v2,
            )
            .unwrap();
            db.seal_single_file().unwrap();
        }

        // Newer v99 keyframe payload (must NEVER be deleted by --invalid!).
        let newer_ckf = home.clusters().join("3000000000000001");
        fs::create_dir_all(&newer_ckf).unwrap();
        let mut newer_m = crate::cluster_session::test_cluster_manifest(&["n0"]);
        newer_m.id = RunId::parse("3000000000000001").unwrap();
        newer_m.name = "future".into();
        newer_m.created = now - 30;
        let mut v99 = b"flckeyf\0".to_vec();
        v99.extend_from_slice(&99u32.to_le_bytes());
        v99.extend_from_slice(&[0u8; 8]);
        {
            let mut db = crate::session_db::SessionDb::create(
                &crate::session_db::cluster_db_path(&newer_ckf),
                "cluster",
            )
            .unwrap();
            db.write_cluster_manifest(&newer_m).unwrap();
            db.insert_snapshot(
                None,
                None,
                crate::session_db::SNAPSHOT_KIND_KEYFRAME,
                None,
                100,
                1,
                &v99,
            )
            .unwrap();
            db.seal_single_file().unwrap();
        }

        // Newer v99 manifest inside falsim.sqlite (must NEVER be deleted by --invalid!).
        let newer_manifest = home.clusters().join("3000000000000002");
        fs::create_dir_all(&newer_manifest).unwrap();
        let mut future_m = crate::cluster_session::test_cluster_manifest(&["n0"]);
        future_m.id = RunId::parse("3000000000000002").unwrap();
        future_m.version = 99;
        {
            let mut db = crate::session_db::SessionDb::create(
                &crate::session_db::cluster_db_path(&newer_manifest),
                "cluster",
            )
            .unwrap();
            db.write_cluster_manifest(&future_m).unwrap();
            db.seal_single_file().unwrap();
        }

        // Empty filter is rejected.
        assert!(prune_clusters(&home, &ClusterPruneFilter::default(), true).is_err());
        // Combining --invalid and --keep is rejected.
        assert!(
            prune_clusters(
                &home,
                &ClusterPruneFilter {
                    invalid: true,
                    keep: Some(1),
                    ..Default::default()
                },
                true,
            )
            .is_err()
        );

        // Dry-run --invalid finds no_manifest and legacy_v2, protects both v99 clusters.
        let dry_inv = prune_clusters(
            &home,
            &ClusterPruneFilter {
                invalid: true,
                ..Default::default()
            },
            true,
        )
        .unwrap();
        let removed_ids: Vec<&str> = dry_inv.removed.iter().map(|r| r.id.as_str()).collect();
        let skipped_ids: Vec<&str> = dry_inv.skipped_newer.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(removed_ids, vec!["2000000000000001", "2000000000000002"]);
        assert_eq!(skipped_ids, vec!["3000000000000001", "3000000000000002"]);
        assert!(no_manifest.exists());
        assert!(legacy_v2.exists());

        // Actual --invalid removes only invalid clusters, keeps valid & newer clusters intact.
        let inv = prune_clusters(
            &home,
            &ClusterPruneFilter {
                invalid: true,
                ..Default::default()
            },
            false,
        )
        .unwrap();
        assert_eq!(inv.removed.len(), 2);
        assert!(!no_manifest.exists());
        assert!(!legacy_v2.exists());
        assert!(newer_ckf.exists());
        assert!(newer_manifest.exists());
        assert!(recent_pass.exists());

        // Remove the newer fixtures manually so GC can run cleanly after retention pruning.
        fs::remove_dir_all(&newer_ckf).unwrap();
        fs::remove_dir_all(&newer_manifest).unwrap();

        // Combined --name app --keep 2 --older-than 5d:
        // app runs newest-first are [recent_pass (-60s), mid_fail (-3d), old_pass (-10d)].
        // keep=2 protects recent_pass and mid_fail; old_pass is >5d old -> removed.
        let pruned_app = prune_clusters(
            &home,
            &ClusterPruneFilter {
                name: Some("app".into()),
                keep: Some(2),
                older_than: Some(Duration::from_secs(5 * 86_400)),
                ..Default::default()
            },
            false,
        )
        .unwrap();
        assert_eq!(
            pruned_app
                .removed
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec!["1000000000000003"]
        );
        assert!(recent_pass.exists());
        assert!(mid_fail.exists());
        assert!(!old_pass.exists());
        assert!(other_old.exists());

        // --verdict failed removes mid_fail only.
        let pruned_failed = prune_clusters(
            &home,
            &ClusterPruneFilter {
                verdict: Some(ClusterVerdictFilter::Failed),
                ..Default::default()
            },
            false,
        )
        .unwrap();
        assert_eq!(
            pruned_failed
                .removed
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec!["1000000000000002"]
        );
        assert!(!mid_fail.exists());
        assert!(recent_pass.exists());
        assert!(other_old.exists());

        // After pruning invalid clusters, GC succeeds cleanly.
        crate::gc::collect(&home, crate::gc::Act::Remove).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn newer_schema_manifest_surfaces_newer_version_and_survives_prune_invalid() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-newer-schema-manifest-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let home = Home::at(dir.clone()).unwrap();

        // Future v4 manifest whose schema is completely incompatible with v1
        // (unknown verdict variant, renamed `nodes` -> `vms`, missing fields).
        let future_dir = home.clusters().join("4000000000000001");
        fs::create_dir_all(&future_dir).unwrap();
        let future_json = br#"{"version":4,"verdict":{"state":"timed_out"},"vms":[]}"#;
        {
            let mut db = crate::session_db::SessionDb::create(
                &crate::session_db::cluster_db_path(&future_dir),
                "cluster",
            )
            .unwrap();
            db.write_raw_manifest_json(std::str::from_utf8(future_json).unwrap())
                .unwrap();
            db.seal_single_file().unwrap();
        }

        let open_err = ClusterRun::open(&future_dir).unwrap_err();
        assert!(
            is_newer_format_error(&open_err),
            "expected NewerFormatVersionError from ClusterRun::open, got: {open_err:#}"
        );
        let extract_err = extract_cluster_manifest_images(future_json).unwrap_err();
        assert!(
            is_newer_format_error(&extract_err),
            "expected NewerFormatVersionError from extract_cluster_manifest_images, got: {extract_err:#}"
        );

        let gc_err = crate::gc::collect(&home, crate::gc::Act::DryRun).unwrap_err();
        let gc_msg = format!("{gc_err:#}");
        assert!(
            gc_msg.contains("upgrade falsim"),
            "gc must recommend upgrading rewind on newer-schema manifest, got: {gc_msg}"
        );
        assert!(
            !gc_msg.contains("prune --invalid"),
            "gc must not suggest pruning newer-schema manifest, got: {gc_msg}"
        );

        let report = prune_clusters(
            &home,
            &ClusterPruneFilter {
                invalid: true,
                ..Default::default()
            },
            false,
        )
        .unwrap();
        assert!(report.removed.is_empty());
        assert_eq!(report.skipped_newer.len(), 1);
        assert_eq!(report.skipped_newer[0].id, "4000000000000001");
        assert!(future_dir.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_and_remove_protect_in_progress_recordings_and_active_readers() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-cluster-lock-protect-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let home = Home::at(dir.clone()).unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // 1. Simulate an in-progress `ClusterRun::record`: directory exists
        //    without `cluster.json`, protected by `lock_cluster_exclusive`.
        let recording_id = "5000000000000001";
        let recording_dir = home.clusters().join(recording_id);
        fs::create_dir_all(&recording_dir).unwrap();
        let rec_lock = crate::cluster_session::lock_cluster_exclusive(&home, recording_id).unwrap();

        let inv_report = prune_clusters(
            &home,
            &ClusterPruneFilter {
                invalid: true,
                ..Default::default()
            },
            false,
        )
        .unwrap();
        assert!(
            inv_report.removed.is_empty(),
            "prune --invalid must skip locked in-progress recording"
        );
        assert!(recording_dir.exists());
        assert!(
            ClusterRun::remove_many(&home, &[recording_id.into()]).is_err(),
            "remove_many must refuse while recording lock is held"
        );
        assert!(recording_dir.exists());
        drop(rec_lock);

        // 2. Two valid old clusters; hold `lock_cluster_read` on one of them.
        let write_old = |id: &str| {
            let cdir = home.clusters().join(id);
            fs::create_dir_all(&cdir).unwrap();
            let mut m = crate::cluster_session::test_cluster_manifest(&["n0"]);
            m.id = RunId::parse(id).unwrap();
            m.created = now - 10 * 86_400;
            let mut db = crate::session_db::SessionDb::create(
                &crate::session_db::cluster_db_path(&cdir),
                "cluster",
            )
            .unwrap();
            db.write_cluster_manifest(&m).unwrap();
            db.seal_single_file().unwrap();
            cdir
        };
        let idle_id = "5000000000000002";
        let read_id = "5000000000000003";
        let idle_dir = write_old(idle_id);
        let read_dir = write_old(read_id);

        let read_lease = crate::cluster_session::lock_cluster_read(&home, read_id)
            .unwrap()
            .expect("read lease");

        // Transactional `remove_many`: refuses and removes NEITHER when any
        // target is actively being read.
        assert!(
            ClusterRun::remove_many(&home, &[idle_id.to_string(), read_id.to_string()]).is_err()
        );
        assert!(idle_dir.exists(), "remove_many must not partially delete");
        assert!(read_dir.exists());

        // `prune_clusters --older-than 1d` prunes the idle cluster and skips
        // the actively-read cluster.
        let age_report = prune_clusters(
            &home,
            &ClusterPruneFilter {
                older_than: Some(Duration::from_secs(86_400)),
                ..Default::default()
            },
            false,
        )
        .unwrap();
        assert_eq!(
            age_report
                .removed
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec![idle_id]
        );
        assert!(!idle_dir.exists());
        assert!(read_dir.exists());

        // Once the read lease drops, removal succeeds cleanly.
        drop(read_lease);
        let removed = ClusterRun::remove_many(&home, &[read_id.to_string()]).unwrap();
        assert_eq!(removed, vec![read_id]);
        assert!(!read_dir.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compare_cluster_keyframe_catches_ram_disk_metadata_switch_and_reboot_diffs() {
        use falsim_vmm::cluster::ClusterNodeKeyframe;
        use falsim_vmm::disk::{DiskFaultConfig, DiskSnapshot, DiskStats};
        use falsim_vmm::net::{NetSwitch, NetSwitchConfig};
        use falsim_vmm::snapshot::Keyframe;

        use crate::keyframes::Memory;

        let ram_pages = vec![64usize, 64usize];
        let names = vec!["n0".to_string(), "n1".to_string()];

        let make_node = |step: u64,
                         parent: Option<u64>,
                         boot_count: u32,
                         pages: Vec<(u32, [u8; 32])>,
                         disk_hash: Option<[u8; 32]>| {
            let mut kf = Keyframe::blank_for_test();
            kf.step = step;
            kf.parent = parent;
            kf.pages = pages;
            ClusterNodeKeyframe {
                keyframe: Some(kf),
                idle: false,
                net_rx_pending: false,
                cluster_ns: 1000,
                boot_cluster_ns: 0,
                local_base_ns: 0,
                boot_count,
                incarnation: 0,
                step_base: 0,
                exited: false,
                paused: false,
                clock_drift_ppm: None,
                reset_switches_next: false,
                reset_io_next: false,
                disk: disk_hash.map(|h| DiskSnapshot {
                    capacity_bytes: 4096,
                    base_image: None,
                    base_image_hash: None,
                    committed_hashes: vec![(0, h)],
                    dirty_hashes: Vec::new(),
                    stats: DiskStats::default(),
                    faults: DiskFaultConfig::default(),
                    rng_state: 42,
                    disk_mounted: false,
                    transient_io_error_ppm: None,
                }),
                pending_rx: Vec::new(),
                pending_vsock_responses: Vec::new(),
                coverage_carry: None,
            }
        };

        let switch_state = NetSwitch::new(NetSwitchConfig::default()).snapshot();
        let h_a = [0xaa; 32];
        let h_b = [0xbb; 32];
        let h_c = [0xcc; 32];

        // 1. Identical base + delta chain across both nodes passes cleanly.
        let rec_kf0 = ClusterKeyframe {
            cluster_step: 10,
            cluster_ns: 500_000,
            parent: None,
            switch: switch_state.clone(),
            nodes: vec![
                make_node(5, None, 1, vec![(1, h_a), (2, h_b)], Some(h_a)),
                make_node(3, None, 1, vec![(4, h_b)], None),
            ],
            switch_config: None,
            node_schedules: Vec::new(),
            node_base_seeds: Vec::new(),
            dynamic_faults: Vec::new(),
            has_disk_fault_ext: true,
        };
        let rec_kf1 = ClusterKeyframe {
            cluster_step: 20,
            cluster_ns: 1_000_000,
            parent: Some(10),
            switch: switch_state.clone(),
            nodes: vec![
                make_node(12, Some(5), 1, vec![(2, h_c)], Some(h_b)),
                // Node 1 rebooted (boot_count=2) with a fresh full keyframe.
                make_node(1, None, 2, vec![(7, h_a)], None),
            ],
            switch_config: None,
            node_schedules: Vec::new(),
            node_base_seeds: Vec::new(),
            dynamic_faults: Vec::new(),
            has_disk_fault_ext: true,
        };

        let mut rec_mem = vec![Memory::new(64), Memory::new(64)];
        let mut act_mem = vec![Memory::new(64), Memory::new(64)];
        let mut rec_boots = vec![0u32; 2];
        let mut act_boots = vec![0u32; 2];

        let no_excl: Vec<Option<Range<usize>>> = vec![None, None];
        apply_cluster_keyframe_memory(&mut rec_mem, &mut rec_boots, &ram_pages, &no_excl, &rec_kf0)
            .unwrap();
        apply_cluster_keyframe_memory(&mut act_mem, &mut act_boots, &ram_pages, &no_excl, &rec_kf0)
            .unwrap();
        assert_eq!(
            compare_cluster_keyframe(&names, &rec_kf0, &rec_kf0, &rec_mem, &act_mem).unwrap(),
            None
        );

        apply_cluster_keyframe_memory(&mut rec_mem, &mut rec_boots, &ram_pages, &no_excl, &rec_kf1)
            .unwrap();
        apply_cluster_keyframe_memory(&mut act_mem, &mut act_boots, &ram_pages, &no_excl, &rec_kf1)
            .unwrap();
        assert_eq!(
            compare_cluster_keyframe(&names, &rec_kf1, &rec_kf1, &rec_mem, &act_mem).unwrap(),
            None
        );

        // 2. Negative control: 1-page RAM hash difference on node 0 must fail.
        let mut bad_ram_mem = vec![Memory::new(64), Memory::new(64)];
        let mut bad_ram_boots = vec![0u32; 2];
        let mut bad_ram_kf = rec_kf1.clone();
        bad_ram_kf.nodes[0].keyframe.as_mut().unwrap().pages = vec![(2, h_a)];
        apply_cluster_keyframe_memory(
            &mut bad_ram_mem,
            &mut bad_ram_boots,
            &ram_pages,
            &no_excl,
            &rec_kf0,
        )
        .unwrap();
        apply_cluster_keyframe_memory(
            &mut bad_ram_mem,
            &mut bad_ram_boots,
            &ram_pages,
            &no_excl,
            &bad_ram_kf,
        )
        .unwrap();
        let ram_diff =
            compare_cluster_keyframe(&names, &rec_kf1, &bad_ram_kf, &rec_mem, &bad_ram_mem)
                .unwrap()
                .expect("RAM diff must be detected");
        assert!(ram_diff.contains("node n0 guest RAM differs"), "{ram_diff}");

        // 2b. Legacy recordings that stored SanCov counter pages must match new
        // replays that omit them when the counter page range is excluded, while
        // control pages right below the boundary still trigger diffs.
        let mut legacy_rec_mem = vec![Memory::new(64), Memory::new(64)];
        let mut new_act_mem = vec![Memory::new(64), Memory::new(64)];
        let mut legacy_boots = vec![0u32; 2];
        let mut new_boots = vec![0u32; 2];
        let excl = vec![Some(32..64), None];
        let mut legacy_kf = rec_kf0.clone();
        legacy_kf.nodes[0]
            .keyframe
            .as_mut()
            .unwrap()
            .pages
            .push((40, h_c));
        apply_cluster_keyframe_memory(
            &mut legacy_rec_mem,
            &mut legacy_boots,
            &ram_pages,
            &excl,
            &legacy_kf,
        )
        .unwrap();
        apply_cluster_keyframe_memory(
            &mut new_act_mem,
            &mut new_boots,
            &ram_pages,
            &excl,
            &rec_kf0,
        )
        .unwrap();
        assert_eq!(
            compare_cluster_keyframe(&names, &legacy_kf, &rec_kf0, &legacy_rec_mem, &new_act_mem)
                .unwrap(),
            None,
            "legacy stored SanCov counter pages must not cause replay diff"
        );
        // Page 31 (immediately below the excluded counter boundary) must still diff.
        let mut ctrl_diff_kf = rec_kf0.clone();
        ctrl_diff_kf.nodes[0]
            .keyframe
            .as_mut()
            .unwrap()
            .pages
            .push((31, h_c));
        let mut ctrl_mem = vec![Memory::new(64), Memory::new(64)];
        let mut ctrl_boots = vec![0u32; 2];
        apply_cluster_keyframe_memory(
            &mut ctrl_mem,
            &mut ctrl_boots,
            &ram_pages,
            &excl,
            &ctrl_diff_kf,
        )
        .unwrap();
        assert!(
            compare_cluster_keyframe(&names, &ctrl_diff_kf, &rec_kf0, &ctrl_mem, &new_act_mem)
                .unwrap()
                .is_some(),
            "coverage control pages below the counter split must remain compared"
        );

        // 3. Negative control: virtual disk block hash difference on node 0 must fail.
        let mut bad_disk_kf = rec_kf1.clone();
        bad_disk_kf.nodes[0].disk.as_mut().unwrap().committed_hashes = vec![(0, h_c)];
        let disk_diff =
            compare_cluster_keyframe(&names, &rec_kf1, &bad_disk_kf, &rec_mem, &act_mem)
                .unwrap()
                .expect("disk diff must be detected");
        assert!(
            disk_diff.contains("node n0 virtual disk snapshot differs"),
            "{disk_diff}"
        );

        // 4. Negative control: live vs crashed node mismatch must fail.
        let mut bad_crashed_kf = rec_kf1.clone();
        bad_crashed_kf.nodes[1].keyframe = None;
        let crash_diff =
            compare_cluster_keyframe(&names, &rec_kf1, &bad_crashed_kf, &rec_mem, &act_mem)
                .unwrap()
                .expect("crashed mismatch must be detected");
        assert!(crash_diff.contains("crashed in replay"), "{crash_diff}");

        // Only a node that is up on both sides has differing pages to show:
        // a crashed one's memory reads as zeros here.
        let pages_of = |replayed: &ClusterKeyframe, replayed_mem: &[Memory]| -> Vec<usize> {
            differing_pages_of_live_nodes((&rec_kf1, &rec_mem), (replayed, replayed_mem), 4)
                .iter()
                .map(Vec::len)
                .collect()
        };
        assert_eq!(pages_of(&bad_ram_kf, &bad_ram_mem), [1, 0]);
        let blank_mem = [Memory::new(ram_pages[0]), Memory::new(ram_pages[1])];
        assert!(!rec_mem[1].differing(&blank_mem[1]).is_empty());
        assert_eq!(pages_of(&bad_crashed_kf, &blank_mem)[1], 0);

        // 5. Negative control: node VM step difference must fail.
        let mut bad_step_kf = rec_kf1.clone();
        bad_step_kf.nodes[0].keyframe.as_mut().unwrap().step = 13;
        let step_diff =
            compare_cluster_keyframe(&names, &rec_kf1, &bad_step_kf, &rec_mem, &act_mem)
                .unwrap()
                .expect("VM step diff must be detected");
        assert!(step_diff.contains("node n0 VM step differs"), "{step_diff}");

        // 6. Negative control: node metadata (paused) difference must fail.
        let mut bad_meta_kf = rec_kf1.clone();
        bad_meta_kf.nodes[1].paused = true;
        let meta_diff =
            compare_cluster_keyframe(&names, &rec_kf1, &bad_meta_kf, &rec_mem, &act_mem)
                .unwrap()
                .expect("metadata diff must be detected");
        assert!(meta_diff.contains("node n1 metadata differs"), "{meta_diff}");

        // 7. Negative control: switch state difference must fail.
        let mut bad_switch_kf = rec_kf1.clone();
        bad_switch_kf.switch.crashed.insert(0);
        let sw_diff =
            compare_cluster_keyframe(&names, &rec_kf1, &bad_switch_kf, &rec_mem, &act_mem)
                .unwrap()
                .expect("switch diff must be detected");
        assert!(sw_diff.contains("virtual switch state differs"), "{sw_diff}");

        // 8. Negative control: coordinate mismatch must fail.
        let mut bad_coord_kf = rec_kf1.clone();
        bad_coord_kf.cluster_step += 1;
        let coord_diff =
            compare_cluster_keyframe(&names, &rec_kf1, &bad_coord_kf, &rec_mem, &act_mem)
                .unwrap()
                .expect("coordinate diff must be detected");
        assert!(coord_diff.contains("coordinate mismatch"), "{coord_diff}");
    }

    #[test]
    fn summarize_trace_record_for_diff_truncates_large_binary_payloads() {
        let mut raw = vec![0u8; 40_960];
        raw[4..6].copy_from_slice(&12u16.to_le_bytes());
        raw[20..25].copy_from_slice(b"hello");
        raw[25] = 0x00;
        raw[26] = 0xff;
        let summary = summarize_trace_record_for_diff(42, &raw);
        assert!(summary.len() < 200, "summary too large: {}", summary.len());
        assert!(summary.contains("step=42"), "{summary}");
        assert!(summary.contains("kind=12"), "{summary}");
        assert!(summary.contains("len=40960"), "{summary}");
        assert!(summary.contains("hello.."), "{summary}");
        assert!(summary.contains("bytes)"), "{summary}");
    }

    fn judge_mark(pid: u32, payload: &str) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&((20 + payload.len()) as u32).to_le_bytes());
        r.extend_from_slice(&10u16.to_le_bytes());
        r.extend_from_slice(&0u16.to_le_bytes());
        r.extend_from_slice(&pid.to_le_bytes());
        r.extend_from_slice(&pid.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(payload.as_bytes());
        falsim_trace::stamped(&r, 0)
    }

    #[test]
    fn audit_child_records_new_exit_even_if_parent_saw_the_same_status() {
        let status = 7 << 8;
        let record = judge_mark(
            falsim_init::INIT_PID,
            &falsim_init::Mark::Exit { status }.to_string(),
        );
        let mut parent = InMemoryJudgeObserver::new(1);
        parent.node_record(0, 1, &record);
        assert_eq!(parent.statuses, [Some(status)]);
        assert!(parent.audits.exits.is_none());
        let mut child = InMemoryJudgeObserver::for_audit(
            &parent.statuses,
            &[],
            &[0],
            &parent.interventions,
            std::iter::empty(),
            parent.monitors(),
        );
        assert!(child.audits.exits.as_ref().unwrap().is_empty());
        child.clear_status(0);
        child.node_record(0, 2, &record);
        assert_eq!(child.statuses, parent.statuses);
        assert_eq!(child.audits.exits.unwrap(), [(0, status)]);
    }

    #[test]
    fn an_audit_child_continues_the_parents_feed_and_monitors() {
        let mut parent = InMemoryJudgeObserver::new(1);
        parent.set_node_names(vec!["driver".into()]);
        parent.sim_events.note_clock(5);
        parent.net_event(&NetEvent::Heal { ns: 5 });
        let register = serde_json::json!({ "action": "register", "properties": [{ "id": "p" }] });
        let id = parent.sim_ltl(0, 5, &register).unwrap()["monitor"].clone();
        let mut child = InMemoryJudgeObserver::for_audit(
            &parent.statuses,
            &[],
            &[0],
            &parent.interventions,
            std::iter::empty(),
            parent.monitors(),
        );
        // The guest in the copy holds this id and a cursor after event 1.
        child.net_event(&NetEvent::NodeCrash { ns: 6, node: 0 });
        child.sim_events.note_clock(6);
        assert_eq!(child.sim_events.latest_seq(), 2);
        let violation = serde_json::json!({
            "action": "violation", "monitor": id, "violation": {
                "property_id": "p", "onset_ns": 5, "violation_ns": 6,
                "summary": "lost", "proof": [],
            },
        });
        child.sim_ltl(0, 6, &violation).unwrap();
        assert_eq!(child.monitor_failures(&parent, false).len(), 1);
        assert_eq!(parent.sim_events.latest_seq(), 1);
        assert!(parent.monitor_failures(&parent, true).is_empty());
    }

    #[test]
    fn in_memory_judge_observer_handles_antithesis_marks_and_signals() {
        let mut obs = InMemoryJudgeObserver::new(2);
        obs.set_stop_on_signal(Some("setup_complete".into()));
        assert!(!obs.stop());

        // Startup catalog registration (`hit: false`) must not record a failure.
        let catalog = r#"{"antithesis_assert":{"hit":false,"must_hit":true,"assert_type":"always","condition":false,"id":"inv","message":"inv"}}"#;
        obs.node_record(0, 1, &judge_mark(42, catalog));
        assert!(obs.failed_assertions[0].is_empty());
        assert!(!obs.stop());

        // Antithesis setup_complete stops the warm-root observer immediately.
        let setup = r#"{"antithesis_setup":{"status":"complete","details":{"ready":true}}}"#;
        obs.node_record(1, 2, &judge_mark(43, setup));
        assert!(obs.signal_matched());
        assert!(obs.stop());

        // Failing Antithesis assertion (`hit: true`, `condition: false`) is captured.
        let fail = r#"{"antithesis_assert":{"hit":true,"must_hit":true,"assert_type":"always","condition":false,"id":"balance conserved","message":"balance conserved","details":{"got":99}}}"#;
        obs.node_record(0, 3, &judge_mark(42, fail));
        assert_eq!(obs.failed_assertions[0].len(), 1);
        assert_eq!(
            obs.failed_assertions[0][0].text,
            r#"always "balance_conserved" failed: {"got":99}"#
        );
    }

    #[test]
    fn in_memory_judge_observer_tracks_guidance_and_property_catalog() {
        let mut obs = InMemoryJudgeObserver::new(2);
        obs.node_slice_time(0, 100);
        // Numeric guidance (maximize: true -> push left-right upward).
        let g1 = r#"{"antithesis_guidance":{"guidance_type":"numeric","id":"lag","message":"lag","hit":true,"maximize":true,"guidance_data":{"left":2.0,"right":10.0}}}"#;
        obs.node_record(0, 1, &judge_mark(10, g1));
        obs.node_slice_time(0, 200);
        let g2 = r#"{"antithesis_guidance":{"guidance_type":"numeric","id":"lag","message":"lag","hit":true,"maximize":true,"guidance_data":{"left":9.0,"right":10.0}}}"#;
        obs.node_record(0, 2, &judge_mark(10, g2));
        obs.node_slice_time(0, 300);
        // Worse score must not overwrite best_value/at_ns, but still increments hits.
        let g3 = r#"{"antithesis_guidance":{"guidance_type":"numeric","id":"lag","message":"lag","hit":true,"maximize":true,"guidance_data":{"left":1.0,"right":10.0}}}"#;
        obs.node_record(0, 3, &judge_mark(10, g3));
        // Catalog (`hit: false`) guidance must be ignored.
        let g_cat = r#"{"antithesis_guidance":{"guidance_type":"numeric","id":"lag","message":"lag","hit":false,"maximize":true,"guidance_data":{"left":999.0,"right":0.0}}}"#;
        obs.node_record(0, 4, &judge_mark(10, g_cat));

        // Minimize guidance (`maximize: false`, e.g., always_greater_than): smaller diff wins.
        let m1 = r#"{"antithesis_guidance":{"guidance_type":"numeric","id":"headroom","message":"headroom","hit":true,"maximize":false,"guidance_data":{"left":10.0,"right":2.0}}}"#;
        let m2 = r#"{"antithesis_guidance":{"guidance_type":"numeric","id":"headroom","message":"headroom","hit":true,"maximize":false,"guidance_data":{"left":3.0,"right":2.0}}}"#;
        obs.node_record(1, 1, &judge_mark(11, m1));
        obs.node_record(1, 2, &judge_mark(11, m2));

        // Boolean guidance (`sometimes_all`, maximize: true).
        let b1 = r#"{"antithesis_guidance":{"guidance_type":"boolean","id":"all_ok","message":"all_ok","hit":true,"maximize":true,"guidance_data":{"a":true,"b":false,"c":true}}}"#;
        obs.node_record(0, 5, &judge_mark(10, b1));

        // Property catalog + live evaluations.
        let p_cat = r#"{"antithesis_assert":{"hit":false,"must_hit":true,"assert_type":"always","condition":false,"id":"inv_a","message":"inv_a"}}"#;
        let p_ok = r#"{"antithesis_assert":{"hit":true,"must_hit":true,"assert_type":"always","condition":true,"id":"inv_a","message":"inv_a"}}"#;
        let p_opt = r#"{"antithesis_assert":{"hit":false,"must_hit":false,"assert_type":"always","condition":false,"id":"opt_a","message":"opt_a"}}"#;
        let p_some_cat = r#"{"antithesis_assert":{"hit":false,"must_hit":true,"assert_type":"sometimes","condition":false,"id":"some_a","message":"some_a"}}"#;
        let p_some_false = r#"{"antithesis_assert":{"hit":true,"must_hit":true,"assert_type":"sometimes","condition":false,"id":"some_a","message":"some_a"}}"#;
        for (i, payload) in [p_cat, p_ok, p_opt, p_some_cat, p_some_false]
            .into_iter()
            .enumerate()
        {
            obs.node_record(0, 10 + i as u64, &judge_mark(10, payload));
        }

        let lag = &obs.guidance[&(0, "lag".into())];
        assert_eq!(lag.best_value, -1.0);
        assert_eq!(lag.at_ns, 200);
        assert_eq!(lag.hits, 3);

        let headroom = &obs.guidance[&(1, "headroom".into())];
        assert_eq!(headroom.best_value, 1.0);
        assert!(!headroom.maximize);
        assert_eq!(headroom.hits, 2);

        let all_ok = &obs.guidance[&(0, "all_ok".into())];
        assert_eq!(all_ok.kind, falsim_trace::sdk::GuidanceKind::Boolean);
        assert_eq!(all_ok.best_value, 2.0);
        assert_eq!(all_ok.best_score, 2);

        let inv_a = &obs.properties["inv_a"];
        assert_eq!(inv_a.kind, falsim_trace::sdk::PropertyKind::Always);
        assert!(inv_a.registered && inv_a.must_hit);
        assert_eq!((inv_a.hits, inv_a.true_hits, inv_a.false_hits), (1, 1, 0));

        let opt_a = &obs.properties["opt_a"];
        assert_eq!(
            opt_a.kind,
            falsim_trace::sdk::PropertyKind::AlwaysOrUnreachable
        );
        assert!(opt_a.registered && !opt_a.must_hit);
        assert_eq!(opt_a.hits, 0);

        let some_a = &obs.properties["some_a"];
        assert_eq!(some_a.kind, falsim_trace::sdk::PropertyKind::Sometimes);
        assert!(some_a.registered && some_a.must_hit);
        assert_eq!((some_a.hits, some_a.true_hits, some_a.false_hits), (1, 0, 1));

        // Carrying observer state across warm-root restore preserves guidance & properties.
        let restored = InMemoryJudgeObserver::from_warm_root(
            obs.statuses.clone(),
            obs.failed_assertions.clone(),
            obs.lifecycle_resets.clone(),
            obs.node_slice_ns().to_vec(),
            obs.guidance.values().cloned().collect(),
            obs.properties.clone(),
            obs.signals().to_vec(),
        );
        assert_eq!(restored.guidance.len(), 3);
        assert_eq!(restored.properties.len(), 3);
        assert_eq!(restored.guidance[&(0, "lag".into())].best_value, -1.0);
    }

    #[test]
    fn job_file_mode_none_omits_field_for_legacy_hash_compatibility() {
        let legacy = JobFile {
            path: "/etc/a.conf".into(),
            contents: "k=v\n".into(),
            mode: None,
        };
        let json = serde_json::to_string(&legacy).unwrap();
        assert!(!json.contains("mode"), "legacy JSON must omit mode: {json}");
        let with_mode = JobFile {
            path: "/app/run.sh".into(),
            contents: "#!/bin/sh\n".into(),
            mode: Some(0o755),
        };
        let json_mode = serde_json::to_string(&with_mode).unwrap();
        assert!(json_mode.contains("\"mode\":493"), "expected mode 0755: {json_mode}");
    }

    #[test]
    fn cluster_recorder_line_buffer_merges_split_newline_chunks_and_bounds_partials() {
        let mut buf = String::new();
        let mut emitted = Vec::new();
        // Python unbuffered print() sends text and "\n" in two separate writes.
        push_echo_chunk(&mut buf, "hello", |l| emitted.push(l.to_string()));
        push_echo_chunk(&mut buf, "\n", |l| emitted.push(l.to_string()));
        push_echo_chunk(&mut buf, "a\r\nb\npartial", |l| emitted.push(l.to_string()));
        assert_eq!(emitted, vec!["hello", "a", "b"]);
        flush_echo_buf(&mut buf, |l| emitted.push(l.to_string()));
        assert_eq!(emitted, vec!["hello", "a", "b", "partial"]);
        assert!(buf.is_empty());

        // Long output without newlines flushes once it reaches ECHO_LINE_LIMIT.
        let mut long_emitted = Vec::new();
        let big = "x".repeat(ECHO_LINE_LIMIT);
        push_echo_chunk(&mut buf, &big, |l| long_emitted.push(l.len()));
        assert_eq!(long_emitted, vec![ECHO_LINE_LIMIT]);
        assert!(buf.is_empty());
    }

    #[test]
    fn hosts_entry_and_extra_hosts_validation_fails_closed() {
        assert!(validate_hosts_entry_name("n1", "alias", "etcd-1.internal").is_ok());
        assert!(validate_hosts_entry_name("n1", "alias", "bad host").is_err());
        assert!(validate_hosts_entry_name("n1", "alias", "bad#comment").is_err());
        assert!(validate_hosts_entry_name("n1", "alias", "bad\n127.0.0.1 evil").is_err());

        assert_eq!(
            parse_extra_host_entry("n1", "peer.ext:10.0.0.99").unwrap(),
            ("peer.ext".into(), "10.0.0.99".into())
        );
        assert_eq!(
            parse_extra_host_entry("n1", "dns.ext=10.0.0.100").unwrap(),
            ("dns.ext".into(), "10.0.0.100".into())
        );
        let gw = parse_extra_host_entry("n1", "host.docker.internal:host-gateway").unwrap_err();
        assert!(gw.to_string().contains("host-gateway"));
        let v6 = parse_extra_host_entry("n1", "v6.local:::1").unwrap_err();
        assert!(v6.to_string().contains("IPv6"));
        assert!(parse_extra_host_entry("n1", "bad name:10.0.0.1").is_err());
    }

    #[test]
    fn sched_fuzz_ppm_restore_and_gc_reject_invalid_rates_identically() {
        // 1. NetSwitchConfig deserializer (shared by GC, saved-snapshot
        //    validation, config_from_manifest, and keyframe switch_config)
        //    rejects sched_fuzz_ppm > 1_000_000 fail-closed.
        let net = NetSwitchConfig {
            sched_fuzz_ppm: 1_000_000,
            ..NetSwitchConfig::default()
        };
        let ok_json = serde_json::to_value(&net).unwrap();
        let decoded: NetSwitchConfig = serde_json::from_value(ok_json).unwrap();
        assert_eq!(decoded.sched_fuzz_ppm, 1_000_000);

        let mut bad_val = serde_json::to_value(&net).unwrap();
        bad_val["sched_fuzz_ppm"] = serde_json::json!(1_000_001);
        let err = serde_json::from_value::<NetSwitchConfig>(bad_val.clone()).unwrap_err();
        assert!(
            err.to_string().contains("0..=1_000_000"),
            "unexpected NetSwitchConfig error: {err}"
        );

        // 2. Both validate_manifest_and_collect_images (GC / saved snapshots)
        //    and config_from_manifest reject a manifest with invalid
        //    network.sched_fuzz_ppm.
        let manifest = ClusterManifest {
            source_inputs_omitted: false,
            version: CLUSTER_MANIFEST_VERSION,
            id: RunId::parse("3000000000000009").unwrap(),
            name: "bad-fuzz".into(),
            created: 0,
            spec_source: "test".into(),
            seed: 1,
            schedule: 0,
            fault_window_from_ns: 0,
            fault_window_until_ns: u64::MAX,
            epoch: 1_700_000_000,
            cpu: CpuModel::Host,
            clock: ClockSource::Exits,
            stop_when: "all".into(),
            max_virtual_ns: Some(1_000_000_000),
            stop_at_step: None,
            slice_ns: 50_000,
            network_json: bad_val,
            nodes: Vec::new(),
            parent: None,
            outcome: None,
            verdict: ClusterVerdict::Unfinished,
            trace_hash: None,
            probes: BTreeMap::new(),
            buggify_sites: BTreeMap::new(),
            explore_branch: None,
            recorded_by: crate::VERSION.to_string(),
        };
        let gc_err = validate_manifest_and_collect_images(&manifest).unwrap_err();
        assert!(
            format!("{gc_err:#}").contains("0..=1_000_000"),
            "GC manifest validation must reject sched_fuzz_ppm > 1_000_000: {gc_err:#}"
        );
        let home_dir = std::env::temp_dir().join(format!(
            "falsim-sched-fuzz-invalid-rate-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&home_dir);
        let home = Home::at(home_dir.clone()).unwrap();
        let restore_err = config_from_manifest(&home, &manifest).unwrap_err();
        let _ = fs::remove_dir_all(&home_dir);
        assert!(
            format!("{restore_err:#}").contains("0..=1_000_000"),
            "config_from_manifest must reject sched_fuzz_ppm > 1_000_000: {restore_err:#}"
        );

        // 3. ClusterSpecFile deserializer also rejects sched_fuzz_ppm > 1_000_000.
        let bad_spec = serde_json::json!({
            "name": "bad-spec",
            "sched_fuzz_ppm": 1_000_001,
            "nodes": []
        });
        let spec_err = serde_json::from_value::<ClusterSpecFile>(bad_spec).unwrap_err();
        assert!(
            spec_err.to_string().contains("0..=1_000_000"),
            "ClusterSpecFile must reject sched_fuzz_ppm > 1_000_000: {spec_err}"
        );
    }

    #[test]
    fn legacy_oci_reproducer_restores_only_the_verified_root() {
        let dir = std::env::temp_dir().join(format!("falsim-oci-repro-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let home = Home::at(dir.join("home")).unwrap();
        let root = dir.join("old.erofs");
        let top = dir.join("top.erofs");
        // Replay uses the recorded CPU settings. Preparing a new cluster
        // would probe the host's KVM device just to choose those settings.
        let mut manifest = crate::cluster_session::test_cluster_manifest(&["app"]);
        let node = &mut manifest.nodes[0];
        node.oci_digest = Some("source".into());
        node.spec.kernel = dir.join("kernel");
        node.spec.initrd = dir.join("initrd");
        for path in [&node.spec.kernel, &node.spec.initrd, &root, &top] {
            fs::write(path, path.as_os_str().as_encoded_bytes()).unwrap();
        }
        node.spec.job.root = Root::Image;
        node.spec.image = Some(root.clone());
        node.spec.image_hash = Some(crate::image::hash_file(&root).unwrap());
        let cluster_config = config_from_manifest(&home, &manifest).unwrap();
        manifest.id = compute_cluster_id(
            &manifest.nodes,
            &manifest.network_json,
            cluster_config.stop_when,
            cluster_config.max_virtual_ns,
            cluster_config.slice_ns,
        );
        let old = PreparedClusterTemplate {
            base: PreparedCluster {
                id: manifest.id.clone(),
                manifest,
                cluster_config,
            },
            base_latency_ns: 0,
            base_jitter_ns: 0,
            spec_nemesis: None,
            default_nemesis: NemesisConfig::default(),
        };
        let pinned = crate::explore::ReproducerNodeInput::from_manifest(old.base_manifest());
        let mut layered = old.clone();
        let node = &mut layered.base.manifest.nodes[0];
        node.spec.image = Some(top.clone());
        node.spec.image_hash = Some(crate::image::hash_file(&top).unwrap());
        node.spec.layers.push(falsim_trace::manifest::Layer {
            path: root.clone(),
            hash: crate::image::hash_file(&root).unwrap(),
        });
        node.spec.job.layers = 1;
        layered.base.cluster_config.nodes[0].config = node.spec.config().unwrap();
        let restored = layered.clone().with_legacy_oci_roots(&pinned).unwrap();
        assert_eq!(restored.base_id(), old.base_id());
        let machine = &restored.base.cluster_config.nodes[0].config;
        assert_eq!(machine.image.as_ref(), Some(&root));
        assert!(machine.layers.is_empty());
        assert_eq!(machine.initrd, old.base.cluster_config.nodes[0].config.initrd);
        fs::write(&root, b"changed").unwrap();
        let rejected = layered.with_legacy_oci_roots(&pinned).unwrap();
        assert_ne!(rejected.base_id(), old.base_id());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cluster_id_preserves_legacy_replace_zero_and_distinguishes_heterogeneous_roots() {
        let dir = std::env::temp_dir().join(format!(
            "falsim-mixed-id-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let home = Home::at(dir.join("home")).unwrap();
        let kernel = dir.join("Image");
        let initrd = dir.join("initrd");
        fs::write(&kernel, b"fake-kernel").unwrap();
        fs::write(&initrd, b"fake-initrd").unwrap();
        let guest = Guest {
            kernel,
            initrd,
            kernel_debug: None,
        };

        // Two distinct dummy .erofs images representing build N and build N+1.
        let img_v1 = dir.join("v1.erofs");
        let img_v2 = dir.join("v2.erofs");
        let mut b1 = vec![0u8; 4096];
        b1[1024..1028].copy_from_slice(&0xe0f5_e1e2u32.to_le_bytes());
        b1[2048] = 1;
        let mut b2 = vec![0u8; 4096];
        b2[1024..1028].copy_from_slice(&0xe0f5_e1e2u32.to_le_bytes());
        b2[2048] = 2;
        fs::write(&img_v1, &b1).unwrap();
        fs::write(&img_v2, &b2).unwrap();

        let make_spec = |r1: &Path, r2: &Path, replace_ppm: u32| -> ClusterSpecFile {
            let mut v = serde_json::json!({
                "name": "mixed-ver",
                "mem_mib": 128,
                "cores": 1,
                "stop_when": "all",
                "max_virtual_ms": 5000,
                "nemesis": {
                    "tick_ms": 100,
                    "partition_prob_ppm": 50000,
                    "heal_prob_ppm": 100000,
                    "crash_prob_ppm": 25000,
                    "restart_prob_ppm": 100000,
                    "replace_prob_ppm": replace_ppm,
                    "max_crashed": 1
                },
                "nodes": [
                    { "name": "host-a", "root": r1.display().to_string(), "command": ["/bin/true"] },
                    { "name": "host-b", "root": r2.display().to_string(), "command": ["/bin/true"] }
                ]
            });
            if replace_ppm == 0 {
                v["nemesis"].as_object_mut().unwrap().remove("replace_prob_ppm");
            }
            serde_json::from_value(v).expect("parse mixed spec")
        };

        let opts = ClusterRunOptions {
            epoch: Some(1_700_000_000),
            nemesis_enabled: true,
            ..ClusterRunOptions::default()
        };
        let s_same = make_spec(&img_v1, &img_v1, 0);
        let s_mixed = make_spec(&img_v1, &img_v2, 0);
        let s_swapped = make_spec(&img_v2, &img_v1, 0);
        let s_replace = make_spec(&img_v1, &img_v1, 50_000);

        let p_same = prepare_cluster(&home, &guest, &s_same, &dir, "{}", &opts).unwrap();
        let p_mixed = prepare_cluster(&home, &guest, &s_mixed, &dir, "{}", &opts).unwrap();
        let p_swapped = prepare_cluster(&home, &guest, &s_swapped, &dir, "{}", &opts).unwrap();
        let p_replace = prepare_cluster(&home, &guest, &s_replace, &dir, "{}", &opts).unwrap();

        let net_same_str = p_same.manifest.network_json.to_string();
        let net_rep_str = p_replace.manifest.network_json.to_string();
        assert!(
            !net_same_str.contains("replace_prob_ppm"),
            "replace_prob_ppm == 0 must be omitted from network_json to preserve legacy cluster IDs: {net_same_str}"
        );
        assert!(net_rep_str.contains("\"replace_prob_ppm\":50000"));
        assert_ne!(p_same.manifest.id, p_replace.manifest.id, "replace_prob_ppm > 0 must change cluster ID");
        assert_ne!(p_same.manifest.id, p_mixed.manifest.id, "mixed per-node roots must change cluster ID");
        assert_ne!(p_mixed.manifest.id, p_swapped.manifest.id, "swapping per-node roots must change cluster ID");

        // cladefs-snap:// must not have spec_dir prepended and must fail locally with actionable guidance.
        let snap_err = resolve_root_image(&home, Path::new("cladefs-snap://fsnap-123"), None)
            .unwrap_err();
        assert!(
            snap_err.to_string().contains("cladefs-snap://")
                && snap_err.to_string().contains("hotbed"),
            "unexpected cladefs-snap local error: {snap_err}"
        );

        // validate_manifest_and_collect_images, config_from_manifest (replay),
        // extract_cluster_manifest_images, and GC scan_cluster_dir_assets on a
        // Keyframes::Skip recording (no `.ckf` files) must ALL reject mismatched
        // root_blk or root_blk without spec.image (#8334, #8342).
        let mut bad_mismatch = p_mixed.manifest.clone();
        bad_mismatch.nodes[0].root_blk = !bad_mismatch.nodes[0].spec.job.root_blk;
        assert!(validate_manifest_and_collect_images(&bad_mismatch).is_err());
        assert!(config_from_manifest(&home, &bad_mismatch).is_err());
        let bad_mismatch_bytes = serde_json::to_vec(&bad_mismatch).unwrap();
        assert!(extract_cluster_manifest_images(&bad_mismatch_bytes).is_err());
        let skip_kf_dir = dir.join("gc-skip-kf-mismatch");
        fs::create_dir_all(&skip_kf_dir).unwrap();
        {
            let mut db = crate::session_db::SessionDb::create(
                &crate::session_db::cluster_db_path(&skip_kf_dir),
                "cluster",
            )
            .unwrap();
            db.write_cluster_manifest(&bad_mismatch).unwrap();
            db.seal_single_file().unwrap();
        }
        assert!(
            scan_cluster_dir_assets(&skip_kf_dir).is_err(),
            "GC must reject mismatched root_blk even without keyframes"
        );

        let mut bad_no_img = p_mixed.manifest.clone();
        bad_no_img.nodes[0].root_blk = true;
        bad_no_img.nodes[0].spec.job.root_blk = true;
        bad_no_img.nodes[0].spec.image = None;
        assert!(validate_manifest_and_collect_images(&bad_no_img).is_err());
        assert!(config_from_manifest(&home, &bad_no_img).is_err());
        let bad_no_img_bytes = serde_json::to_vec(&bad_no_img).unwrap();
        assert!(extract_cluster_manifest_images(&bad_no_img_bytes).is_err());
        let skip_kf_no_img_dir = dir.join("gc-skip-kf-no-img");
        fs::create_dir_all(&skip_kf_no_img_dir).unwrap();
        {
            let mut db = crate::session_db::SessionDb::create(
                &crate::session_db::cluster_db_path(&skip_kf_no_img_dir),
                "cluster",
            )
            .unwrap();
            db.write_cluster_manifest(&bad_no_img).unwrap();
            db.seal_single_file().unwrap();
        }
        assert!(
            scan_cluster_dir_assets(&skip_kf_no_img_dir).is_err(),
            "GC must reject root_blk without spec.image even without keyframes"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cluster_keyframe_v16_disk_fault_extension_roundtrip_and_fail_closed() {
        use falsim_vmm::disk::{DiskFaultConfig, DiskSnapshot, DiskStats};
        use falsim_vmm::virtio_blk::VirtioBlk;

        let mut blk_snap = VirtioBlk::new(1024 * 1024).snapshot();
        blk_snap.stalled = true;

        let mut ckf = keyframe(None);
        ckf.switch.stalled_disks.insert(0, 90_000_000);
        ckf.switch.disk_errors.insert(0, (250_000, 120_000_000));
        let mut node_kf = falsim_vmm::snapshot::Keyframe::blank_for_test();
        node_kf.set_virtio_state(falsim_vmm::virtio_mmio::VirtioDevicesSnapshot {
            blk: Some(blk_snap),
            ..Default::default()
        });
        ckf.nodes[0].keyframe = Some(node_kf);
        ckf.nodes[0].disk = Some(DiskSnapshot {
            capacity_bytes: 1024 * 1024,
            base_image: None,
            base_image_hash: None,
            committed_hashes: Vec::new(),
            dirty_hashes: Vec::new(),
            faults: DiskFaultConfig {
                io_error_ppm: 100_000,
                arm_after_mount: true,
                fail_writes_only: true,
                ..DiskFaultConfig::default()
            },
            rng_state: 7,
            stats: DiskStats::default(),
            disk_mounted: true,
            transient_io_error_ppm: Some(250_000),
        });

        let encoded = encode_keyframe(&ckf).unwrap();
        assert_eq!(u32::from_le_bytes(encoded[8..12].try_into().unwrap()), CKF_VERSION);
        let decoded = decode_keyframe(&encoded).unwrap();
        assert!(decoded.has_disk_fault_ext);
        decode_keyframe_live_assets(&encoded).expect("gc accepts valid v15");
        assert_eq!(decoded.switch.stalled_disks.get(&0), Some(&90_000_000));
        assert_eq!(decoded.switch.disk_errors.get(&0), Some(&(250_000, 120_000_000)));
        let n0_disk = decoded.nodes[0].disk.as_ref().unwrap();
        assert!(n0_disk.faults.arm_after_mount);
        assert!(n0_disk.faults.fail_writes_only);
        assert!(n0_disk.disk_mounted);
        assert_eq!(n0_disk.transient_io_error_ppm, Some(250_000));
        assert!(
            decoded.nodes[0]
                .keyframe
                .as_ref()
                .unwrap()
                .virtio_state()
                .blk
                .as_ref()
                .unwrap()
                .stalled
        );

        // Legacy v14 file (without v15 disk-fault extension) still decodes cleanly
        // in both restore and GC with default arm_after_mount/fail_writes_only/stalled,
        // and replay comparison ignores v15-only `disk_mounted` on legacy recordings.
        let mut v14 = CKF_MAGIC.to_vec();
        v14.extend_from_slice(&CKF_VERSION_V14.to_le_bytes());
        v14.extend_from_slice(&bincode::serialize(&ckf).unwrap());
        v14.extend_from_slice(&bincode::serialize(&keyframe_carries(&ckf)).unwrap());
        v14.extend_from_slice(&bincode::serialize(&None::<String>).unwrap());
        v14.extend_from_slice(&bincode::serialize(&extract_virtio_ext(&ckf)).unwrap());
        v14.extend_from_slice(&bincode::serialize(&extract_branch_ext(&ckf).unwrap()).unwrap());
        v14.extend_from_slice(&bincode::serialize(&extract_nested_state_ext(&ckf)).unwrap());
        v14.extend_from_slice(&bincode::serialize(&extract_root_blk_ext(&ckf)).unwrap());
        let decoded_v14 = decode_keyframe(&v14).expect("decode legacy v14");
        assert!(!decoded_v14.has_disk_fault_ext);
        decode_keyframe_live_assets(&v14).expect("gc accepts legacy v14");
        let v14_disk = decoded_v14.nodes[0].disk.as_ref().unwrap();
        assert!(!v14_disk.faults.arm_after_mount);
        assert!(!v14_disk.faults.fail_writes_only);
        assert!(!v14_disk.disk_mounted);
        assert_eq!(v14_disk.transient_io_error_ppm, None);
        assert!(decoded_v14.switch.stalled_disks.is_empty());

        // Replay of legacy v14 keyframe matches live replay where `disk_mounted = true`,
        // whereas v15 keyframe comparison catches any `disk_mounted` mismatch strictly.
        let mut replayed_v14 = decoded_v14.clone();
        replayed_v14.has_disk_fault_ext = true;
        replayed_v14.nodes[0].disk.as_mut().unwrap().disk_mounted = true;
        let names = vec!["n0".to_string()];
        let mems = vec![crate::keyframes::Memory::new(0)];
        assert_eq!(
            compare_cluster_keyframe(&names, &decoded_v14, &replayed_v14, &mems, &mems).unwrap(),
            None,
            "legacy v14 replay must tolerate disk_mounted=true from Mark::Start"
        );
        let mut v15_unmounted = decoded.clone();
        v15_unmounted.nodes[0].disk.as_mut().unwrap().disk_mounted = false;
        assert!(
            compare_cluster_keyframe(&names, &decoded, &v15_unmounted, &mems, &mems)
                .unwrap()
                .is_some(),
            "v15 replay must strictly catch disk_mounted mismatch"
        );

        // Trailing bytes after v15 extension must fail closed in both restore and GC.
        let mut trailing = encoded.clone();
        trailing.push(0xAA);
        assert!(decode_keyframe(&trailing).is_err());
        assert!(decode_keyframe_live_assets(&trailing).is_err());

        // Malformed and contradictory v15 extensions must fail closed in BOTH restore and GC.
        let make_v15_with_ext = |ext: &ClusterDiskFaultExtension| {
            let mut out = CKF_MAGIC.to_vec();
            out.extend_from_slice(&CKF_VERSION.to_le_bytes());
            out.extend_from_slice(&bincode::serialize(&ckf).unwrap());
            out.extend_from_slice(&bincode::serialize(&keyframe_carries(&ckf)).unwrap());
            out.extend_from_slice(&bincode::serialize(&None::<String>).unwrap());
            out.extend_from_slice(&bincode::serialize(&extract_virtio_ext(&ckf)).unwrap());
            out.extend_from_slice(&bincode::serialize(&extract_branch_ext(&ckf).unwrap()).unwrap());
            out.extend_from_slice(&bincode::serialize(&extract_nested_state_ext(&ckf)).unwrap());
            out.extend_from_slice(&bincode::serialize(&extract_root_blk_ext(&ckf)).unwrap());
            out.extend_from_slice(&bincode::serialize(&extract_incarnation_ext(&ckf)).unwrap());
            out.extend_from_slice(&bincode::serialize(ext).unwrap());
            out
        };

        let mut bad_stall = extract_disk_fault_ext(&ckf);
        bad_stall.stalled_disks.insert(99, 100);
        let bytes = make_v15_with_ext(&bad_stall);
        assert!(decode_keyframe(&bytes).is_err());
        assert!(decode_keyframe_live_assets(&bytes).is_err());

        let mut bad_ppm = extract_disk_fault_ext(&ckf);
        bad_ppm.disk_errors.insert(0, (1_000_001, 100));
        let bytes = make_v15_with_ext(&bad_ppm);
        assert!(decode_keyframe(&bytes).is_err());
        assert!(decode_keyframe_live_assets(&bytes).is_err());

        let mut bad_count = extract_disk_fault_ext(&ckf);
        bad_count.nodes.pop();
        let bytes = make_v15_with_ext(&bad_count);
        assert!(decode_keyframe(&bytes).is_err());
        assert!(decode_keyframe_live_assets(&bytes).is_err());

        // Orphan blk_stalled (switch has no stalled_disks entry) fails closed.
        let mut orphan_blk = extract_disk_fault_ext(&ckf);
        orphan_blk.stalled_disks.clear();
        let bytes = make_v15_with_ext(&orphan_blk);
        assert!(decode_keyframe(&bytes).is_err());
        assert!(decode_keyframe_live_assets(&bytes).is_err());

        // Orphan switch stalled_disks (blk_stalled is false) fails closed.
        let mut orphan_sw_stall = extract_disk_fault_ext(&ckf);
        orphan_sw_stall.nodes[0].blk_stalled = false;
        let bytes = make_v15_with_ext(&orphan_sw_stall);
        assert!(decode_keyframe(&bytes).is_err());
        assert!(decode_keyframe_live_assets(&bytes).is_err());

        // Mismatched switch disk_errors vs node transient_io_error_ppm fails closed.
        let mut mismatched_err = extract_disk_fault_ext(&ckf);
        mismatched_err.nodes[0].transient_io_error_ppm = Some(300_000);
        let bytes = make_v15_with_ext(&mismatched_err);
        assert!(decode_keyframe(&bytes).is_err());
        assert!(decode_keyframe_live_assets(&bytes).is_err());

        // Orphan disk transient_io_error_ppm with no switch deadline fails closed.
        let mut orphan_err = extract_disk_fault_ext(&ckf);
        orphan_err.disk_errors.clear();
        let bytes = make_v15_with_ext(&orphan_err);
        assert!(decode_keyframe(&bytes).is_err());
        assert!(decode_keyframe_live_assets(&bytes).is_err());

        // Setting blk_stalled on a node with no virtio_blk fails closed.
        let mut no_blk_kf = keyframe(None);
        let mut bad_blk = extract_disk_fault_ext(&no_blk_kf);
        bad_blk.nodes[0].blk_stalled = true;
        assert!(restore_disk_fault_ext(&mut no_blk_kf, bad_blk).is_err());

        // Legacy NemesisConfig and DiskFaultConfig JSON omit new fields when default/false,
        // preserving legacy cluster ID hashing.
        let default_nem = serde_json::to_string(&NemesisConfig::default()).unwrap();
        assert!(!default_nem.contains("disk_stall"));
        assert!(!default_nem.contains("disk_error"));
        let legacy_df = serde_json::to_string(&DiskFaultConfig {
            io_error_ppm: 50_000,
            ..DiskFaultConfig::default()
        })
        .unwrap();
        assert!(!legacy_df.contains("arm_after_mount"));
        assert!(!legacy_df.contains("fail_writes_only"));
        let active_df = serde_json::to_string(&DiskFaultConfig {
            io_error_ppm: 50_000,
            arm_after_mount: true,
            fail_writes_only: true,
            ..DiskFaultConfig::default()
        })
        .unwrap();
        assert!(active_df.contains("\"arm_after_mount\":true"));
        assert!(active_df.contains("\"fail_writes_only\":true"));
        // Bincode roundtrip preserves all 10 positional fields regardless of false values.
        let df_bin = bincode::serialize(&DiskFaultConfig {
            io_error_ppm: 50_000,
            arm_after_mount: false,
            fail_writes_only: true,
            ..DiskFaultConfig::default()
        })
        .unwrap();
        let df_back: DiskFaultConfig = bincode::deserialize(&df_bin).unwrap();
        assert_eq!(df_back.io_error_ppm, 50_000);
        assert!(!df_back.arm_after_mount);
        assert!(df_back.fail_writes_only);
    }

    #[test]
    fn after_probe_validation_and_cluster_id_compatibility() {
        let base_net = NetSwitchConfig::default();
        let base_json = serde_json::to_string(&base_net).unwrap();
        assert!(!base_json.contains("probe_faults"));
        assert!(!base_json.contains("point_probes"));
        let base_id = compute_cluster_id(
            &[],
            &serde_json::to_value(&base_net).unwrap(),
            StopWhen::All,
            None,
            50_000,
        );

        let mut with_probe_fault = NetSwitchConfig::default();
        with_probe_fault.probe_faults.insert(
            "handoff_accepted".to_string(),
            vec![(0, FaultKind::Pause { node: 0 })],
        );
        let probe_json = serde_json::to_string(&with_probe_fault).unwrap();
        assert!(probe_json.contains("probe_faults"));
        let probe_id = compute_cluster_id(
            &[],
            &serde_json::to_value(&with_probe_fault).unwrap(),
            StopWhen::All,
            None,
            50_000,
        );
        assert_ne!(base_id, probe_id);

        let with_point_probes = NetSwitchConfig {
            point_probes: vec![42],
            ..NetSwitchConfig::default()
        };
        let pt_json = serde_json::to_string(&with_point_probes).unwrap();
        assert!(pt_json.contains("point_probes"));
        let pt_id = compute_cluster_id(
            &[],
            &serde_json::to_value(&with_point_probes).unwrap(),
            StopWhen::All,
            None,
            50_000,
        );
        assert_ne!(base_id, pt_id);

        // Recovery must not inject SetProbePoints into scripted faults, keeping
        // legacy recovery cluster IDs unchanged when probes are unused.
        let mut rec_cfg = ClusterConfig {
            nodes: Vec::new(),
            network: NetSwitchConfig {
                node_count: 1,
                ..NetSwitchConfig::default()
            },
            max_virtual_ns: Some(200_000_000),
            stop_at_step: None,
            stop_when: StopWhen::All,
            slice_ns: 1_000_000,
            parallel: false,
        };
        crate::explore::schedule_recovery(&mut rec_cfg, 100_000_000);
        assert!(
            !rec_cfg
                .network
                .faults
                .iter()
                .any(|f| matches!(f.kind, FaultKind::SetProbePoints { .. })),
            "schedule_recovery must not add SetProbePoints to scripted faults"
        );

        // Spec validation rejects ambiguous, empty, or recovery `after_probe` faults
        // independently of host KVM/CPU availability.
        let name_to_idx = HashMap::from([("n0".to_string(), 0usize)]);
        let roles = vec![NodeRole::Driver];
        let bad_both = [falsim_trace::cluster::FaultSpecFile {
            after_signal: Some("sig".into()),
            after_probe: Some("prb".into()),
            at_ms: 0,
            kind: "pause".into(),
            groups: Vec::new(),
            blocked: Vec::new(),
            node: Some("n0".into()),
            until_ms: None,
            io_error_ppm: None,
        }];
        assert!(
            parse_cluster_faults(&bad_both, &name_to_idx, &roles, Some(1_000_000_000))
                .unwrap_err()
                .to_string()
                .contains("both after_signal and after_probe")
        );
        let bad_empty = [falsim_trace::cluster::FaultSpecFile {
            after_signal: None,
            after_probe: Some("   ".into()),
            at_ms: 0,
            kind: "pause".into(),
            groups: Vec::new(),
            blocked: Vec::new(),
            node: Some("n0".into()),
            until_ms: None,
            io_error_ppm: None,
        }];
        assert!(
            parse_cluster_faults(&bad_empty, &name_to_idx, &roles, Some(1_000_000_000))
                .unwrap_err()
                .to_string()
                .contains("after_probe needs a nonempty probe name")
        );
        let bad_recover = [falsim_trace::cluster::FaultSpecFile {
            after_signal: None,
            after_probe: Some("done".into()),
            at_ms: 500,
            kind: "recover".into(),
            groups: Vec::new(),
            blocked: Vec::new(),
            node: None,
            until_ms: None,
            io_error_ppm: None,
        }];
        assert!(
            parse_cluster_faults(&bad_recover, &name_to_idx, &roles, Some(1_000_000_000))
                .unwrap_err()
                .to_string()
                .contains("recover requires")
        );
        let ok_probe = [falsim_trace::cluster::FaultSpecFile {
            after_signal: None,
            after_probe: Some("handoff_accepted".into()),
            at_ms: 5,
            kind: "pause".into(),
            groups: Vec::new(),
            blocked: Vec::new(),
            node: Some("n0".into()),
            until_ms: None,
            io_error_ppm: None,
        }];
        let (_, _, parsed_probes, _) =
            parse_cluster_faults(&ok_probe, &name_to_idx, &roles, Some(1_000_000_000)).unwrap();
        assert_eq!(parsed_probes["handoff_accepted"].len(), 1);
    }

    #[test]
    fn judge_observer_ltl_branches_obligations_and_stops_fail_fast() {
        use falsim_trace::ltl::{
            LtlProperty, LtlPropertyStatus, SnapshotView, always, eventually_within, named, thunk,
        };
        use falsim_vmm::cluster::ClusterObserver;

        let prop = LtlProperty::new(
            "heal_within_500ms",
            always(|s: &SnapshotView<'_>| {
                named("net_partition", s.net_partition()).implies(eventually_within(
                    Duration::from_millis(500),
                    thunk("net_heal", |s: &SnapshotView<'_>| s.net_heal()),
                ))
            }),
        );

        let mut root = InMemoryJudgeObserver::new(2);
        root.set_ltl(vec!["a".into(), "b".into()], vec![prop]);
        assert!(!root.wants_trace_records());
        assert!(!root.stop());

        root.net_event(&NetEvent::Partition {
            ns: 200_000_000,
            blocked_pairs: 2,
            asymmetric: false,
        });
        // Another node can still report something earlier.
        assert!(root.drain_ltl_obligations().is_empty());
        assert_eq!(root.next_wake_ns(), Some(200_000_001));
        root.on_clock_advance(200_000_001);
        assert!(!root.stop());
        let root_obs = root.drain_ltl_obligations();
        assert!(
            !root_obs.is_empty(),
            "opening an eventually obligation must emit a frontier signal"
        );

        // Branch 1 inherits the open obligation from the warm root and heals in time.
        let mut branch_heal = root.clone_for_branch();
        assert!(branch_heal.drain_ltl_obligations().is_empty());
        branch_heal.net_event(&NetEvent::Heal { ns: 450_000_000 });
        assert!(!branch_heal.stop());
        let ok_res = branch_heal.finalize_ltl(1_000_000_000);
        assert_eq!(ok_res.len(), 1);
        assert_eq!(ok_res[0].status, LtlPropertyStatus::Pass);
        assert_eq!(ok_res[0].antecedent_hits, 1);

        // Branch 2 never heals; advancing slice time past the 700ms deadline triggers fail-fast.
        let mut branch_timeout = root.clone_for_branch();
        // An idle cluster jumps straight to the requested wake, so that instant
        // must expire the inclusive bound instead of asking for it again.
        let mut idle = root.clone_for_branch();
        assert_eq!(idle.next_wake_ns(), Some(700_000_001));
        idle.on_clock_advance(700_000_001);
        assert!(idle.stop());
        assert_eq!(idle.next_wake_ns(), None);
        // One node being past the deadline proves nothing about the others.
        branch_timeout.node_slice_time(0, 750_000_000);
        assert!(!branch_timeout.stop());
        branch_timeout.on_clock_advance(750_000_000);
        assert!(branch_timeout.stop());
        let fail_res = branch_timeout.finalize_ltl(750_000_000);
        assert_eq!(fail_res.len(), 1);
        assert_eq!(fail_res[0].status, LtlPropertyStatus::Fail);
        assert_eq!(fail_res[0].violations[0].onset_ns, 200_000_000);
        assert_eq!(fail_res[0].violations[0].violation_ns, 750_000_000);
    }
}
