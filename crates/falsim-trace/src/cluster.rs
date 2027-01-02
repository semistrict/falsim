//! Cluster manifests, declarative spec files (TOML/JSON), and verdicts for
//! multi-node Falsim runs.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ebpf::EbpfSpec;
use crate::ltl::LtlPropertyResult;
use crate::machine::{ClockSource, CpuModel};
use crate::manifest::{RunId, Spec};
use crate::verdict::Verdict;

/// All local (non-registry) OCI source prefixes.
pub const LOCAL_OCI_PREFIXES: &[&str] = &[
    "oci-archive:",
    "docker-archive:",
    "oci-dir:",
    "docker-daemon:",
];

/// Returns true if `raw` begins with any local OCI source prefix
/// (`oci-archive:`, `docker-archive:`, `oci-dir:`, or `docker-daemon:`).
pub fn is_local_oci_ref(raw: &str) -> bool {
    let trimmed = raw.trim();
    LOCAL_OCI_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

/// The manifest file inside a cluster run directory (`clusters/<id>/cluster.json`).
pub const CLUSTER_MANIFEST: &str = "cluster.json";

/// The binary network & fault event log inside a cluster run directory
/// (`clusters/<id>/network.bin`).
pub const CLUSTER_NETWORK_LOG: &str = "network.bin";

/// The directory holding per-node run directories inside a cluster run directory.
pub const CLUSTER_NODES_DIR: &str = "nodes";

/// The directory holding cluster keyframes (`*.ckf`) inside a cluster run directory.
pub const CLUSTER_KEYFRAMES_DIR: &str = "keyframes";

/// Extension for cluster keyframe files.
pub const CLUSTER_KEYFRAME_EXT: &str = "ckf";

/// Version of the cluster manifest format. Storage formats are unstable and
/// only exact-version manifests are accepted.
pub const CLUSTER_MANIFEST_VERSION: u32 = 2;

/// The Rust test driver parks here with its seed sequences until a branch
/// supplies its operations. This uses the existing guest barrier protocol.
pub const RUST_OPERATIONS_BARRIER: &str = "falsim-rust-operations-v1";

/// Outcome of one branch (or nested fork subtree) spawned by `POST /fork`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForkBranchResult {
    pub index: usize,
    pub depth: usize,
    pub branch: Value,
    pub verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    pub cluster_ns: u64,
    pub wall_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reports: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub driver_logs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ForkBranchResult>,
    #[serde(skip)]
    pub recorded: bool,
    #[serde(skip)]
    pub tx_frames: u64,
    #[serde(skip)]
    pub dropped_frames: u64,
}

/// Aggregated report returned by `run_fork_tree` / gRPC `RunForkTree`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForkRunReport<R = ()> {
    pub verdict: String,
    pub cache_hit: bool,
    pub total_leaves: usize,
    pub passed_leaves: usize,
    pub failed_leaves: usize,
    pub wall_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_cluster_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reports: Vec<Value>,
    #[serde(default)]
    pub branches: Vec<ForkBranchResult>,
    #[serde(skip)]
    pub root_run: Option<R>,
}

/// User-facing declarative cluster specification (loaded from `.toml` or `.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSpecFile {
    pub name: String,
    #[serde(default)]
    pub mem_mib: Option<u64>,
    #[serde(default)]
    pub cores: Option<u32>,
    /// `"all"`, `"any"`, or `"driver"` (defaults to `"driver"` if any node has
    /// `role = "driver"`, else `"all"`).
    #[serde(default)]
    pub stop_when: Option<String>,
    /// Maximum cluster virtual time in milliseconds before stopping.
    #[serde(default)]
    pub max_virtual_ms: Option<u64>,
    /// Virtual-time slice per node turn in microseconds (default 50 µs).
    #[serde(default)]
    pub slice_us: Option<u64>,
    /// Deterministic guest kernel scheduler and wakeup-order perturbation rate
    /// in parts per million (`0..=1_000_000`, `0` disables).
    #[serde(
        default,
        skip_serializing_if = "is_zero_u32",
        deserialize_with = "deserialize_sched_fuzz_ppm"
    )]
    pub sched_fuzz_ppm: u32,
    /// Cluster-wide default Nix installables or `/nix/store/...` paths mounted
    /// at `/nix/store` on every node (merged with each node's `packages`).
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub network: NetworkSpecFile,
    #[serde(default)]
    pub faults: Vec<FaultSpecFile>,
    #[serde(default)]
    pub nemesis: Option<NemesisSpecFile>,
    /// Optional default host path (relative to the spec file when not absolute)
    /// to load a persisted exploration corpus from. Overridden by `--corpus-in`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus_in: Option<PathBuf>,
    /// Optional default host path (relative to the spec file when not absolute)
    /// to save the exploration corpus to. Overridden by `--corpus-out`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus_out: Option<PathBuf>,
    /// Optional probe names (exact, `*` glob, or `"syscall:<name>"`) that
    /// trigger high-priority targeted fault forks during `falsim explore`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trigger_probes: Vec<String>,
    /// When true, automatically registers every attached uprobe's symbol or
    /// glob pattern from `ebpf` / `nodes[*].ebpf` into `trigger_probes` during
    /// guided exploration.
    #[serde(default, skip_serializing_if = "is_false")]
    pub trigger_uprobes: bool,
    /// Cluster-wide declarative eBPF tracing & invariant detection programs
    /// attached by `falsim-init` on every node (merged before each node's `ebpf`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ebpf: Vec<EbpfSpec>,
    pub nodes: Vec<NodeSpecFile>,
}

/// Network settings in a cluster spec file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSpecFile {
    /// IPv4 CIDR subnet (default `"10.0.0.0/24"`).
    #[serde(default)]
    pub subnet: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub latency_us: Option<u64>,
    #[serde(default)]
    pub jitter_ms: Option<u64>,
    #[serde(default)]
    pub jitter_us: Option<u64>,
    /// Packet drop probability in parts per million (`0..=1_000_000`).
    #[serde(default)]
    pub drop_ppm: Option<u32>,
    /// Packet duplication probability in parts per million (`0..=1_000_000`).
    #[serde(default)]
    pub duplicate_ppm: Option<u32>,
    #[serde(default)]
    pub links: Vec<LinkSpecFile>,
}

/// Per-directed-link override in a cluster spec file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkSpecFile {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub latency_us: Option<u64>,
    #[serde(default)]
    pub jitter_ms: Option<u64>,
    #[serde(default)]
    pub jitter_us: Option<u64>,
    #[serde(default)]
    pub drop_ppm: Option<u32>,
}

/// One scripted fault entry in a cluster spec file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultSpecFile {
    /// Reapply on each matching guest signal. Both times are offsets from its timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_signal: Option<String>,
    /// Reapply on each matching named probe crossing. Both times are offsets from its committed slice end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_probe: Option<String>,
    /// Optional source node name restricting `after_probe` to events emitted by
    /// that specific node (when omitted, any node emitting `after_probe` matches).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_probe_node: Option<String>,
    /// When true on an `after_probe` or `after_signal` fault, fires only on
    /// the first matching event and then disarms deterministically.
    #[serde(default, skip_serializing_if = "is_false")]
    pub once: bool,
    pub at_ms: u64,
    /// `"partition"`, `"asymmetric_partition"`, `"heal"`, `"crash"`,
    /// `"restart"`, `"replace_node"`, `"stall_disk"`, `"unstall_disk"`,
    /// `"set_disk_error"`.
    pub kind: String,
    #[serde(default)]
    pub groups: Vec<Vec<String>>,
    #[serde(default)]
    pub blocked: Vec<(String, String)>,
    #[serde(default)]
    pub node: Option<String>,
    /// Optional end timestamp in cluster virtual milliseconds for bounded
    /// faults (`"stall_disk"`, `"set_disk_error"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<u64>,
    /// Optional error rate in parts per million (`0..=1_000_000`) for
    /// `"set_disk_error"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_error_ppm: Option<u32>,
}

impl FaultSpecFile {
    /// Crashes `node` (simulated power loss).
    pub fn crash(node: impl Into<String>) -> Self {
        Self {
            kind: "crash".into(),
            node: Some(node.into()),
            ..Self::default()
        }
    }

    /// Restarts a previously crashed `node`.
    pub fn restart(node: impl Into<String>) -> Self {
        Self {
            kind: "restart".into(),
            node: Some(node.into()),
            ..Self::default()
        }
    }

    /// Stalls `node`'s VirtIO disk for `duration_ms` virtual milliseconds.
    pub fn stall_disk(node: impl Into<String>, duration_ms: u64) -> Self {
        Self {
            kind: "stall_disk".into(),
            node: Some(node.into()),
            until_ms: Some(duration_ms),
            ..Self::default()
        }
    }

    /// Injects disk I/O errors on `node` at `io_error_ppm` (`0..=1_000_000`)
    /// for `duration_ms` virtual milliseconds.
    pub fn disk_error(node: impl Into<String>, io_error_ppm: u32, duration_ms: u64) -> Self {
        Self {
            kind: "set_disk_error".into(),
            node: Some(node.into()),
            until_ms: Some(duration_ms),
            io_error_ppm: Some(io_error_ppm),
            ..Self::default()
        }
    }

    /// Partitions the cluster into mutually isolated `groups`.
    pub fn partition(
        groups: impl IntoIterator<Item = impl IntoIterator<Item = impl Into<String>>>,
    ) -> Self {
        Self {
            kind: "partition".into(),
            groups: groups
                .into_iter()
                .map(|g| g.into_iter().map(Into::into).collect())
                .collect(),
            ..Self::default()
        }
    }

    /// Blocks directed links `(from, to)` asymmetrically.
    pub fn asymmetric_partition(
        blocked: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        Self {
            kind: "asymmetric_partition".into(),
            blocked: blocked
                .into_iter()
                .map(|(a, b)| (a.into(), b.into()))
                .collect(),
            ..Self::default()
        }
    }

    /// Heals all active network partitions.
    pub fn heal() -> Self {
        Self {
            kind: "heal".into(),
            ..Self::default()
        }
    }

    /// Schedules this fault at `ms` virtual milliseconds (or offset `ms` after
    /// `after_probe` / `after_signal`), preserving bounded duration for
    /// `stall_disk` / `set_disk_error`.
    pub fn at_ms(mut self, ms: u64) -> Self {
        if let Some(until) = &mut self.until_ms {
            let duration = until.saturating_sub(self.at_ms);
            *until = ms.saturating_add(duration);
        }
        self.at_ms = ms;
        self
    }

    /// Alias for [`Self::at_ms`] that reads naturally on triggered faults
    /// (e.g. `Fault::restart("etcd2").after_probe(...).delay_ms(600)`).
    pub fn delay_ms(self, ms: u64) -> Self {
        self.at_ms(ms)
    }

    /// Triggers this fault on each matching guest control signal.
    pub fn after_signal(mut self, signal: impl Into<String>) -> Self {
        self.after_signal = Some(signal.into());
        self
    }

    /// Triggers this fault at the committed slice end of matching named probe
    /// bucket crossings.
    pub fn after_probe(mut self, probe: impl Into<String>) -> Self {
        self.after_probe = Some(probe.into());
        self
    }

    /// Restricts an `after_probe` fault so only events emitted by `source_node`
    /// trigger it.
    pub fn on_node(mut self, source_node: impl Into<String>) -> Self {
        self.after_probe_node = Some(source_node.into());
        self
    }

    /// Fires this `after_probe` or `after_signal` fault at most once.
    pub fn once(mut self) -> Self {
        self.once = true;
        self
    }
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn deserialize_sched_fuzz_ppm<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let ppm = u32::deserialize(deserializer)?;
    if ppm > 1_000_000 {
        return Err(serde::de::Error::custom(format!(
            "sched_fuzz_ppm ({ppm}) must be in 0..=1_000_000"
        )));
    }
    Ok(ppm)
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Schedule-driven nemesis settings in a cluster spec file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NemesisSpecFile {
    #[serde(default = "default_nemesis_tick_ms")]
    pub tick_ms: u64,
    #[serde(default)]
    pub partition_prob_ppm: u32,
    #[serde(default = "default_heal_prob_ppm")]
    pub heal_prob_ppm: u32,
    #[serde(default)]
    pub crash_prob_ppm: u32,
    #[serde(default = "default_restart_prob_ppm")]
    pub restart_prob_ppm: u32,
    /// Probability (ppm) on a tick to permanently replace an eligible node
    /// (kills it if running, wipes its persistent disk, increments its
    /// incarnation, and boots a fresh replacement).
    #[serde(default)]
    pub replace_prob_ppm: u32,
    #[serde(default = "default_max_crashed")]
    pub max_crashed: usize,
    #[serde(default)]
    pub clog_prob_ppm: u32,
    #[serde(default)]
    pub pause_prob_ppm: u32,
    #[serde(default)]
    pub asymmetric_partition_prob_ppm: u32,
    #[serde(default)]
    pub clock_step_prob_ppm: u32,
    #[serde(default)]
    pub max_clock_step_ms: u64,
    #[serde(default)]
    pub clock_drift_prob_ppm: u32,
    #[serde(default)]
    pub max_clock_drift_ppm: u32,
    #[serde(default)]
    pub disk_stall_prob_ppm: u32,
    #[serde(default)]
    pub max_disk_stall_ms: u64,
    #[serde(default)]
    pub disk_error_prob_ppm: u32,
    #[serde(default)]
    pub max_disk_error_ms: u64,
    #[serde(default)]
    pub disk_error_io_ppm: u32,
    #[serde(default)]
    pub protect_nodes: Vec<String>,
}

fn default_nemesis_tick_ms() -> u64 {
    100
}
fn default_heal_prob_ppm() -> u32 {
    250_000
}
fn default_restart_prob_ppm() -> u32 {
    300_000
}
fn default_max_crashed() -> usize {
    1
}

/// Dockerfile build configuration (mirrors Compose `services.<name>.build` and
/// `docker build` flags). Built via `docker build --platform linux/<guest_arch>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DockerBuildSpec {
    /// Host path to the build context directory.
    pub context: PathBuf,
    /// Optional path to the Dockerfile/Containerfile (resolved relative to
    /// `context` when relative, or used directly when absolute).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dockerfile: Option<PathBuf>,
    /// Optional multi-stage build target (`docker build --target`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Build-time arguments (`docker build --build-arg KEY=VALUE`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
}

/// One node entry in a cluster spec file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSpecFile {
    pub name: String,
    #[serde(default)]
    pub ip: Option<String>,
    /// Root filesystem (directory, `.erofs`, `.ext4`, `.img`, `.tar`, block
    /// device, or read-only NBD Unix socket URI `nbd+unix:///abs/path/to/sock`).
    /// Omit to run inside the guest initramfs (e.g. `/bin/sh` or
    /// `/falsim/tools/bin/...`).
    #[serde(default)]
    pub root: Option<PathBuf>,
    /// Optional immutable content identity (e.g. `"sha256:<hex>"` or
    /// `"cladefs:<tenant>/<cell>@<version>:<sha256>"`) pinned for `root`.
    /// When set on a lazily-paged backing such as `nbd+unix://` or a local
    /// immutable image, Falsim uses this identity for cluster IDs, warm-root
    /// cache keys, and reproducer verification without scanning every byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_hash: Option<String>,
    /// Nix installables (e.g. `nixpkgs#redis`, `.#my-server`) or `/nix/store/...`
    /// paths whose closure is packed into a cached EROFS image and mounted at
    /// `/nix/store`, with each package's `bin/` prepended to `PATH`.
    /// Mutually exclusive with `root`, `image`, and `build`.
    #[serde(default)]
    pub packages: Vec<String>,
    /// OCI/Docker container image reference (e.g. `"valkey/valkey:9.2"`,
    /// `"my-app:dev"`, `"ghcr.io/org/app:tag"`, `"oci-archive:./img.tar"`,
    /// `"oci-dir:./oci"`, or `"docker-daemon:my-app:dev"`). Pulled or imported
    /// deterministically into a cached EROFS root with OCI
    /// `Entrypoint`/`Cmd`/`Env`/`WorkingDir`/`User` defaults applied
    /// automatically. Mutually exclusive with `root` and `packages`; may be
    /// paired with `build` as the tag passed to `docker build -t`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Dockerfile build specification built via `docker build --platform
    /// linux/<guest_arch>` and packed into the cached OCI EROFS store.
    /// Mutually exclusive with `root` and `packages`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<DockerBuildSpec>,
    /// Optional entrypoint override for `image`-backed nodes (mirrors Docker
    /// and Compose: `None` keeps the image's `Entrypoint`, `Some([])` clears
    /// it, `Some([...])` replaces it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
    #[serde(default)]
    pub mem_mib: Option<u64>,
    #[serde(default)]
    pub cores: Option<u32>,
    #[serde(default)]
    pub clock_skew_ms: i64,
    #[serde(default)]
    pub clock_drift_ppm: i32,
    /// `"service"` (default) or `"driver"`.
    #[serde(default)]
    pub role: Option<String>,
    /// Optional fault-domain locality tags (mirroring FoundationDB `LocalityData`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dc: Option<String>,
    /// Attach a paravirtual framebuffer (`/dev/fb0`) for deterministic video capture.
    #[serde(default)]
    pub display: bool,
    /// Optional framebuffer width in pixels (default 1280 when `display` is true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_width: Option<u32>,
    /// Optional framebuffer height in pixels (default 720 when `display` is true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_height: Option<u32>,
    /// Optional crash-consistent writable ext4 virtual disk (`/dev/rwd0`) size in MiB.
    /// Persists across `crash()` + `restart()` while dropping unflushed volatile writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mib: Option<u64>,
    /// Optional read-only raw base image file backing `/dev/rwd0` (CoW overlay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_image: Option<PathBuf>,
    /// Mount point inside the guest for the virtual disk (default `"/data"` when `disk_mib` or `disk_image` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mount: Option<String>,
    /// Enable nested hardware virtualization (EL2 + GICv3 on Apple Silicon HVF,
    /// or VMX/SVM on x86_64 Linux KVM) so the guest exposes `/dev/kvm`.
    #[serde(default)]
    pub nested_kvm: bool,
    #[serde(default)]
    pub files: Vec<NodeFileSpec>,
    /// Host inputs mounted through VirtioFS. Writes belong to this branch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<SourceMount>,
    /// Extra hostnames added for this node's IP in every node's `/etc/hosts`
    /// (for example Compose `hostname:` and `networks.<net>.aliases`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Extra `host:ip` (or `host=ip`) entries added to this node's `/etc/hosts`
    /// (mirrors Docker Compose `extra_hosts`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_hosts: Vec<String>,
    /// Declarative or precompiled eBPF programs attached by `falsim-init`
    /// before this node's command starts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ebpf: Vec<EbpfSpec>,
}

/// A host file or directory bound at an absolute guest path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceMount {
    pub source: PathBuf,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
    /// When true, symlinks whose targets escape the mount root (such as Bazel
    /// runfiles) are materialized as regular files/directories in `source_fs`
    /// (falling back to raw symlinks if dangling or cyclic). Defaults to false
    /// so user mounts preserve symlinks for the guest to resolve.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub follow_external_symlinks: bool,
}

/// An inline file written into a node's filesystem before its command starts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeFileSpec {
    pub path: String,
    pub contents: String,
    /// Optional POSIX permission bits (`0o7777` mask) preserved inside the guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

/// Resolved cluster manifest persisted in `clusters/<id>/cluster.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterManifest {
    /// A trace-only import intentionally lacks the mounted inputs needed for replay.
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_inputs_omitted: bool,
    pub version: u32,
    pub id: RunId,
    pub name: String,
    pub created: u64,
    pub spec_source: String,
    pub seed: u64,
    pub schedule: u64,
    pub fault_window_from_ns: u64,
    pub fault_window_until_ns: u64,
    pub epoch: u64,
    pub cpu: CpuModel,
    pub clock: ClockSource,
    pub stop_when: String,
    pub max_virtual_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_at_step: Option<u64>,
    pub slice_ns: u64,
    pub network_json: Value,
    pub nodes: Vec<ClusterNodeManifest>,
    pub parent: Option<ClusterParent>,
    pub outcome: Option<ClusterRunOutcome>,
    pub verdict: ClusterVerdict,
    pub trace_hash: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub probes: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub buggify_sites: BTreeMap<String, bool>,
    /// Failing exploration branch coordinates when materialized via
    /// `explore --record-failure` (leaving `seed`/`schedule` at the base
    /// warm-root coordinates required for deterministic replay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explore_branch: Option<ExploreBranchMeta>,
    pub recorded_by: String,
}

/// Exploration branch coordinates captured on a recorded failing cluster run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploreBranchMeta {
    pub seed: u64,
    pub schedule: u64,
    pub depth: usize,
}

/// Parent cluster run from which a forked cluster branched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterParent {
    pub cluster: RunId,
    pub at_ns: u64,
}

/// Display and fork provenance retained by the single-command frontend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandMetadata {
    pub source: crate::manifest::Source,
    pub parent: Option<crate::manifest::Parent>,
    pub stop: Option<crate::stop::Stop>,
    pub first_difference: Option<u64>,
}

/// Per-node resolved inputs inside a [`ClusterManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterNodeManifest {
    /// The immutable input tree after capturing files demanded by this node.
    /// Kept outside the boot job so replay starts with identical guest bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_inputs: Option<[u8; 32]>,
    /// Immutable OCI source for this image, even when selected via a moving tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<CommandMetadata>,
    pub name: String,
    pub ip: String,
    pub mac: [u8; 6],
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dc: Option<String>,
    pub clock_skew_ns: i64,
    pub clock_drift_ppm: i32,
    #[serde(default)]
    pub display: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_image: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_image_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mount: Option<String>,
    #[serde(default)]
    pub nested_kvm: bool,
    /// Whether the node has a coverage region (`/dev/falsim-cov`).
    #[serde(default)]
    pub coverage: bool,
    /// Whether `FaultKind::Restart` reuses a per-node post-boot pre-mount
    /// checkpoint instead of cold-booting Linux from entry point 0.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fast_restart: bool,
    /// Whether this node's read-only root filesystem is attached via the
    /// dedicated read-only `virtio-blk` device (`VIRTIO_BLK_F_RO`, serial
    /// `"falsim-root"`) rather than `/dev/pmem0`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub root_blk: bool,
    pub spec: Spec,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Recorded outcome of a cluster execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterRunOutcome {
    pub stop: String,
    pub cluster_ns: u64,
    pub cluster_step: u64,
    pub wall_ms: u64,
    pub nodes: Vec<ClusterNodeResult>,
    pub tx_frames: u64,
    pub delivered_frames: u64,
    pub dropped_frames: u64,
    pub duplicated_frames: u64,
    pub partitions: u64,
    pub crashes: u64,
    pub restarts: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub replacements: u64,
    /// Structured per-property LTL evaluation outcomes from the live monitor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ltl_results: Vec<LtlPropertyResult>,
}

/// Per-node final outcome inside [`ClusterRunOutcome`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterNodeResult {
    pub name: String,
    pub role: String,
    pub steps: u64,
    pub local_ns: u64,
    pub boot_count: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub incarnation: u32,
    pub status: Option<i32>,
    pub verdict: Verdict,
}

/// Whole-cluster pass/fail verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ClusterVerdict {
    Unfinished,
    Passed,
    Failed { reasons: Vec<String> },
}

impl ClusterVerdict {
    pub fn passed(&self) -> bool {
        *self == ClusterVerdict::Passed
    }

    pub fn failed(&self) -> bool {
        matches!(self, ClusterVerdict::Failed { .. })
    }
}
