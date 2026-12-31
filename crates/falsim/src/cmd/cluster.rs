//! The `falsim cluster` subcommands: interactive gRPC control server (`serve`),
//! parallel script/nemesis exploration & bisection (`check`), standalone
//! replay, forking, listing, showing, and network inspection.

use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use falsim_core::cluster::{
    ClusterPruneFilter, ClusterRun, ClusterRunOptions, ClusterVerdictFilter, VideoExportOptions,
    format_net_event, node_index_map, parse_prune_duration, parse_spec_file,
    prune_clusters, pull_targets,
};
use falsim_core::cluster_grpc::{GrpcBind, ServeDefaults, serve_grpc};
use falsim_core::explore::{
    EdgePauseMode, ExploreShard, ExploreSpecOptions, explore_cluster_spec, load_known_probes_file,
    merge_explore_report_files, write_explore_report_atomic,
};
use falsim_core::hotbed_backend::{
    ExecutionBackend, HotbedDispatchOptions, HotbedOverrides, estimate_hotbed_mem_bytes,
    explore_via_hotbed, parse_hotbed_override, resolve_hotbed_url,
};
use falsim_core::{Guest, Home, Keyframes};
use falsim_trace::cluster::ClusterVerdict;
use falsim_vmm::disk::DiskFaultConfig;
use falsim_vmm::net::NetEvent;
use falsim_vmm::{ClockSource, CpuModel};

use crate::cmd::ui;
use crate::cmd::view::MachineArg;
use crate::color;
use crate::exit;

/// Top-level `falsim cluster` command.
#[derive(clap::Args)]
#[command(after_help = "Use falsim trace RUN -o trace.jsonl to inspect a recorded workload.")]
pub(crate) struct ClusterArgs {
    #[command(subcommand)]
    pub(crate) action: ClusterAction,
}

#[derive(clap::Subcommand)]
pub(crate) enum ClusterAction {
    /// Start the interactive gRPC cluster controller (Unix socket or TCP).
    Serve(ClusterServeArgs),
    /// Explore schedules, seeds, and nemesis faults by running a test script in parallel.
    Check(ClusterCheckArgs),
    /// Explore a cluster spec from a warm root over worker processes, guided by the nodes' coverage (or a flat seed sweep).
    Explore(Box<ClusterExploreArgs>),
    /// Merge sharded `cluster explore` reports (and optional coverage digests / reproducers) into one authoritative report.
    #[command(name = "merge-reports")]
    MergeReports(ClusterMergeReportsArgs),
    /// Boot and run a cluster from a JSON spec or Docker Compose YAML file.
    ///
    /// Bind source files or directories with Compose volumes or JSON node mounts.
    /// Guest writes to writable mounts stay in the simulation branch.
    Run(ClusterRunArgs),
    /// Convert a `docker-compose.yml` / `compose.yaml` file into a Falsim JSON cluster spec.
    #[command(name = "from-compose")]
    FromCompose(ClusterFromComposeArgs),
    /// Pre-pull and cache OCI/Docker images referenced by a cluster spec or Compose file into `$FALSIM_HOME/blobs/sha256/`.
    Pull(ClusterPullArgs),
    /// Replay a recorded cluster run standalone and verify every node and network event matches.
    Replay(ClusterReplayArgs),
    /// Replay an exported standalone reproducer JSON artifact (from `explore --repro-out` or `--minimize-out`).
    #[command(name = "replay-repro")]
    ReplayRepro(ClusterReplayReproArgs),
    /// Delta-debug an exported reproducer JSON artifact post-hoc across a warm worker pool.
    Minimize(ClusterMinimizeArgs),
    /// Fork a recorded cluster run from a virtual timestamp under another schedule or seed.
    Fork(ClusterForkArgs),
    /// List recorded cluster runs.
    Ls(ClusterLsArgs),
    /// Show details, node outcomes, and network summary of a cluster run.
    Show(ClusterShowArgs),
    /// Show the deterministic network packet & fault timeline of a cluster run.
    Net(ClusterNetArgs),
    /// Show captured stdout/stderr logs for a node in a recorded cluster run.
    Logs(ClusterLogsArgs),
    /// Reconstruct a full Ethernet `.pcap` capture (for Wireshark/tshark) by replaying a cluster run.
    Pcap(ClusterPcapArgs),
    /// Render a deterministic desktop screencast (`.mp4`, `.webm`, `.gif`, `.png`, `.bmp`, or `.raw`) from a node's `/dev/fb0` by replaying a cluster run.
    Video(ClusterVideoArgs),
    /// Build a low-res, deduplicated WebP scrub frame strip for instant desktop scrubbing.
    Frames(ClusterFramesArgs),
    /// Open a read-only in-memory fork of a recorded cluster at a virtual timestamp and forward host TCP ports to guest services (CDP/Playwright, SSH, PostgreSQL, HTTP, etc.).
    Inspect(ClusterInspectArgs),
    /// Remove recorded cluster runs.
    Remove(ClusterRemoveArgs),
    /// Prune recorded cluster runs by age, count, name, verdict, or validation status.
    Prune(ClusterPruneArgs),
    /// Internal per-node HVF worker process (spawned automatically on macOS).
    #[command(name = "_worker", hide = true)]
    Worker,
    /// Internal warm-cluster stdio worker process used by `ExplorePool`.
    #[command(name = "_explore-worker", hide = true)]
    ExploreWorker,
}

#[derive(clap::Args)]
pub(crate) struct ClusterServeArgs {
    /// Listen on a Unix domain socket path (defaults to an ephemeral socket in `$TMPDIR`).
    #[arg(long, value_name = "PATH", conflicts_with = "listen")]
    pub(crate) socket: Option<PathBuf>,
    /// Listen on a TCP address (e.g. `127.0.0.1:50051` or `127.0.0.1:0`) instead of a Unix socket.
    #[arg(long, value_name = "ADDR:PORT", conflicts_with = "socket")]
    pub(crate) listen: Option<std::net::SocketAddr>,
    /// Exit automatically when stdin reaches EOF (for SDK-managed lifecycles).
    #[arg(long = "exit-on-stdin-eof", hide = true)]
    pub(crate) exit_on_stdin_eof: bool,
    /// CPU model shown to every node (`v3`, `v3-compat`, or `host`).
    #[arg(long, value_enum)]
    pub(crate) cpu: Option<CpuArg>,
    /// Virtual clock source (`exits` or `branches`).
    #[arg(long, value_enum)]
    pub(crate) clock: Option<ClockArg>,
    /// ARM64 software branch counting (`auto`, `on`, or `off`).
    #[arg(long, value_enum, env = "FALSIM_SWCOUNT")]
    pub(crate) swcount: Option<SwcountArg>,
}

#[derive(clap::Args)]
pub(crate) struct ClusterCommonArgs {
    /// Cluster RNG seed (each node derives its own deterministic seed from this).
    #[arg(long)]
    pub(crate) seed: Option<u64>,
    /// Schedule & fault perturbation seed (0 = unperturbed).
    #[arg(long)]
    pub(crate) schedule: Option<u64>,
    /// Boot wall clock in seconds since Unix epoch.
    #[arg(long)]
    pub(crate) epoch: Option<u64>,
    /// CPU model shown to every node (`v3`, `v3-compat`, or `host`).
    #[arg(long, value_enum)]
    pub(crate) cpu: Option<CpuArg>,
    /// Virtual clock source (`exits` or `branches`).
    #[arg(long, value_enum)]
    pub(crate) clock: Option<ClockArg>,
    /// ARM64 software branch counting (`auto`, `on`, or `off`).
    #[arg(long, value_enum, env = "FALSIM_SWCOUNT")]
    pub(crate) swcount: Option<SwcountArg>,
    /// Override per-node RAM in MiB.
    #[arg(long)]
    pub(crate) mem: Option<u64>,
    /// Override virtual core count reported to each node.
    #[arg(long)]
    pub(crate) cores: Option<u32>,
    /// Override maximum cluster virtual time in milliseconds.
    #[arg(long)]
    pub(crate) max_virtual_ms: Option<u64>,
    /// Enable schedule-driven nemesis (random partitions, heals, node crashes & restarts).
    #[arg(long)]
    pub(crate) nemesis: bool,
    /// Turn BUGGIFY on: guests' BUGGIFY sites fire, drawn from the seed.
    #[arg(long)]
    pub(crate) buggify: bool,
    /// Host wall-clock timeout in seconds.
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub(crate) enum CpuArg {
    V3,
    V3Compat,
    Host,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub(crate) enum ClockArg {
    Exits,
    Branches,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub(crate) enum SwcountArg {
    Auto,
    On,
    Off,
}

impl From<SwcountArg> for falsim_core::pmu::SwcountMode {
    fn from(arg: SwcountArg) -> Self {
        match arg {
            SwcountArg::Auto => Self::Auto,
            SwcountArg::On => Self::On,
            SwcountArg::Off => Self::Off,
        }
    }
}

#[derive(clap::Args)]
pub(crate) struct ClusterRunArgs {
    /// Path to a JSON cluster spec or Docker Compose YAML file (`.json`, `.yml`, `.yaml`).
    pub(crate) spec: PathBuf,
    /// Skip taking cluster keyframes (faster, disables mid-run seeking).
    #[arg(long)]
    pub(crate) no_keyframes: bool,
    /// Suppress live node stdout/stderr echo.
    #[arg(long, short)]
    pub(crate) quiet: bool,
    /// Print the cluster manifest (or fork report) as JSON on stdout.
    #[arg(long)]
    pub(crate) json: bool,
    /// Reuse the pre-fork snapshot for this key in the spec’s store.
    #[arg(long, value_name = "KEY")]
    pub(crate) fork_cache_key: Option<String>,
    /// Maximum concurrent CoW child clusters for guest `POST /fork` calls.
    #[arg(long, value_name = "N")]
    pub(crate) fork_workers: Option<usize>,
    /// Attach a declarative eBPF JSON spec or precompiled `.bpf.o` object to
    /// every node in the cluster (repeatable).
    #[arg(long = "ebpf", value_name = "PATH")]
    pub(crate) ebpf: Vec<PathBuf>,
    #[command(flatten)]
    pub(crate) common: ClusterCommonArgs,
}

#[derive(clap::Args)]
pub(crate) struct ClusterTestArgs {
    /// Path to a JSON cluster spec or Docker Compose YAML file (`.json`, `.yml`, `.yaml`).
    pub(crate) spec: PathBuf,
    /// Filter guest tests by substring or pattern (passed to driver nodes via `FALSIM_TEST_FILTER`).
    #[arg(long, short = 'f', value_name = "PATTERN")]
    pub(crate) filter: Option<String>,
    /// Override branch payloads when resuming a cached pre-fork snapshot (JSON value, repeatable).
    #[arg(long = "branch", value_name = "JSON")]
    pub(crate) branches: Vec<String>,
    /// Reuse the warm pre-fork snapshot in the spec's entry store across test runs.
    #[arg(long)]
    pub(crate) cache: bool,
    /// Optional salt appended to the automatic cache key (implies `--cache`).
    #[arg(long, value_name = "KEY")]
    pub(crate) cache_key: Option<String>,
    /// Maximum concurrent CoW child clusters for guest `POST /fork` calls.
    #[arg(long, short = 'j', value_name = "N")]
    pub(crate) workers: Option<usize>,
    /// Verify bit-identical deterministic replay of every leaf test recording (`every`, `last`, or `none`).
    #[arg(long, value_enum)]
    pub(crate) verify_replay: Option<MachineArg>,
    /// Write a JUnit XML report of all test branches to `PATH`.
    #[arg(long, value_name = "PATH")]
    pub(crate) junit: Option<PathBuf>,
    /// Skip taking cluster keyframes (faster, disables `--verify-replay every` and mid-run seeking).
    #[arg(long)]
    pub(crate) no_keyframes: bool,
    /// Suppress live node stdout/stderr echo.
    #[arg(long, short)]
    pub(crate) quiet: bool,
    /// Print the aggregated test fork report as JSON on stdout.
    #[arg(long)]
    pub(crate) json: bool,
    /// Attach a declarative eBPF JSON spec or precompiled `.bpf.o` object to every node (repeatable).
    #[arg(long = "ebpf", value_name = "PATH")]
    pub(crate) ebpf: Vec<PathBuf>,
    #[command(flatten)]
    pub(crate) common: ClusterCommonArgs,
}

#[derive(clap::Args)]
pub(crate) struct ClusterFromComposeArgs {
    /// Path to a `docker-compose.yml` or `compose.yaml` file.
    pub(crate) compose: PathBuf,
    /// Optional output path to write the converted JSON cluster spec (defaults to stdout).
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub(crate) output: Option<PathBuf>,
}

#[derive(clap::Args)]
pub(crate) struct ClusterPullArgs {
    /// Cluster spec/Compose file paths (`.json`, `.yml`, `.yaml`) or OCI image references (`alpine:3.21`, `valkey/valkey:9.2`, `oci-archive:...`).
    #[arg(required = true)]
    pub(crate) targets: Vec<String>,
    /// Print resolved image metadata as JSON on stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterCheckArgs {
    /// Starting RNG seed.
    #[arg(long, default_value_t = 0)]
    pub(crate) seed: u64,
    /// Number of perturbed schedules to explore besides schedule 0.
    #[arg(long, default_value_t = 16)]
    pub(crate) schedules: u64,
    /// Number of cluster RNG seeds to try.
    #[arg(long, default_value_t = 1)]
    pub(crate) seeds: u64,
    /// Enable schedule-driven nemesis on perturbed runs (schedule > 0).
    #[arg(long)]
    pub(crate) nemesis: bool,
    /// Turn BUGGIFY on in perturbed runs (schedule > 0).
    #[arg(long)]
    pub(crate) buggify: bool,
    /// Parallel script executions across host cores.
    #[arg(long, short)]
    pub(crate) jobs: Option<usize>,
    /// Run every schedule instead of stopping at the first differing verdict.
    #[arg(long)]
    pub(crate) all: bool,
    /// Skip bisecting the deciding virtual-time fault window.
    #[arg(long)]
    pub(crate) no_narrow: bool,
    /// Virtual clock source forwarded to `FALSIM_CLOCK` (`exits` or `branches`).
    #[arg(long, value_enum)]
    pub(crate) clock: Option<ClockArg>,
    /// ARM64 software branch counting forwarded to `FALSIM_SWCOUNT` (`auto`, `on`, or `off`).
    #[arg(long, value_enum, env = "FALSIM_SWCOUNT")]
    pub(crate) swcount: Option<SwcountArg>,
    /// Print results as JSON.
    #[arg(long)]
    pub(crate) json: bool,
    /// Command to run for each trial (e.g. `-- python3 examples/cluster/fragile_rpc.py`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) command: Vec<String>,
}

#[derive(clap::Args)]
pub(crate) struct ClusterExploreArgs {
    /// Path to a JSON cluster spec or Docker Compose YAML file (`.json`, `.yml`, `.yaml`).
    pub(crate) spec: PathBuf,
    /// `guided`: fork the runs that reached new coverage (probes, BUGGIFY
    /// sites, sanitizer edges); `flat`: a seed sweep of the root.
    #[arg(long, default_value = "guided")]
    pub(crate) mode: falsim_core::explore::ExploreMode,
    /// Maximum runs to execute (defaults to 32, or uncapped when `--time-budget` is set).
    #[arg(long)]
    pub(crate) branches: Option<usize>,
    /// Stop starting runs after this many seconds of wall time.
    #[arg(long = "time-budget", value_name = "SECONDS")]
    pub(crate) time_budget: Option<u64>,
    /// How often a guided run's coverage is read, in virtual milliseconds,
    /// to learn when it took the sanitizer edges it took. When a probe
    /// first entered each hit-count bucket comes from the coverage region's
    /// event log, to within a slice, whatever this is. 0 reads it only at
    /// the end.
    #[arg(long = "sample-ms", default_value_t = 20)]
    pub(crate) sample_ms: u64,
    /// How sanitizer-coverage (`Point::Edge`) hit counts are bucketed
    /// (`presence` = 1-bit edge discovery; `afl` = full 8-bit AFL hit-count
    /// buckets). Explicit `probe!` sites always use full 8-bit AFL buckets.
    #[arg(long = "edge-buckets", default_value = "presence")]
    pub(crate) edge_buckets: falsim_core::explore::EdgeBuckets,
    /// Which node roles contribute sanitizer-coverage edges (`all`, `services`,
    /// or `none`). Explicit `probe!`, `probe_max!`, and `BUGGIFY` sites are
    /// always collected on every node.
    #[arg(long = "sancov", value_name = "SCOPE", conflicts_with = "sancov_node")]
    pub(crate) sancov: Option<String>,
    /// Restrict sanitizer-coverage edge scoring to the named node(s)
    /// (repeatable; conflicts with `--sancov`).
    #[arg(long = "sancov-node", value_name = "NODE")]
    pub(crate) sancov_node: Vec<String>,
    /// Virtual-time root checkpoint before branching (ms).
    #[arg(long = "warm-ms", default_value_t = 50, conflicts_with = "warm_until_signal")]
    pub(crate) warm_ms: u64,
    /// Boot the warm root until a guest emits `http://falsim/signal/<NAME>`
    /// instead of stopping at a fixed `--warm-ms` timestamp.
    #[arg(long = "warm-until-signal", value_name = "NAME")]
    pub(crate) warm_until_signal: Option<String>,
    /// Optional final quiet/recovery window (ms) at the end of `max_virtual_ms`
    /// where nemesis faults stop and partitions/clogs/pauses/crashes are healed.
    #[arg(long = "quiesce-ms", default_value_t = 0)]
    pub(crate) quiesce_ms: u64,
    /// Disable reading and writing the persistent warm-root snapshot cache
    /// in the entry point database (still shares a single warm boot
    /// across parallel workers within this invocation).
    #[arg(long = "no-warm-cache")]
    pub(crate) no_warm_cache: bool,
    /// A guest program (host path) built with the C or Rust SDK, whose
    /// `falsim_sites` section names its probes, so the report lists the
    /// ones no run reached (repeatable).
    #[arg(long = "sites-from", value_name = "BINARY")]
    pub(crate) sites_from: Vec<PathBuf>,
    /// Path to a JSON array of known probe names (alternative to `--sites-from`
    /// when guest ELFs are not present on the exploration worker).
    #[arg(long = "known-probes-file", value_name = "PATH")]
    pub(crate) known_probes_file: Option<PathBuf>,
    /// Deterministic shard specifier `INDEX/COUNT` (0-indexed) for multi-node
    /// exploration fan-out.
    #[arg(long = "shard", value_name = "INDEX/COUNT")]
    pub(crate) shard: Option<ExploreShard>,
    /// Write the final `ExploreReport` JSON atomically to this path.
    #[arg(long = "report-out", value_name = "PATH")]
    pub(crate) report_out: Option<PathBuf>,
    /// Write a compact merged-ready coverage digest JSON atomically to this
    /// path (used with `falsim cluster merge-reports --coverage`).
    #[arg(long = "coverage-out", value_name = "PATH")]
    pub(crate) coverage_out: Option<PathBuf>,
    /// Load a persisted exploration corpus JSON file from a prior run to seed
    /// guided exploration from its deepest lineages (overrides `corpus_in` in
    /// the spec file).
    #[arg(long = "corpus-in", value_name = "PATH")]
    pub(crate) corpus_in: Option<PathBuf>,
    /// Save the portable exploration corpus JSON atomically to this path for
    /// seeding future runs (overrides `corpus_out` in the spec file).
    #[arg(long = "corpus-out", value_name = "PATH")]
    pub(crate) corpus_out: Option<PathBuf>,
    /// Execution backend (`local` or `hotbed`; defaults to `FALSIM_BACKEND` or `local`).
    #[arg(long = "backend", value_name = "BACKEND")]
    pub(crate) backend: Option<String>,
    /// Number of parallel bare-metal shards when `--backend hotbed` is used.
    #[arg(long = "shards", default_value_t = 1, value_name = "N")]
    pub(crate) shards: usize,
    /// Override `$HOTBED_FALSIM_URL` when `--backend hotbed` is used.
    #[arg(long = "hotbed-url", value_name = "URL")]
    pub(crate) hotbed_url: Option<String>,
    /// Target architecture (`amd64` or `arm64`) when `--backend hotbed` is used.
    #[arg(long = "hotbed-arch", value_name = "ARCH")]
    pub(crate) hotbed_arch: Option<String>,
    /// Pin execution to a specific Hotbed worker node when `--backend hotbed` is used.
    #[arg(long = "hotbed-node", value_name = "NODE")]
    pub(crate) hotbed_node: Option<String>,
    /// Memory reservation in bytes for each Hotbed shard (`--backend hotbed`).
    #[arg(long = "hotbed-mem-bytes", value_name = "BYTES")]
    pub(crate) hotbed_mem_bytes: Option<u64>,
    /// CPU reservation for each Hotbed shard (`--backend hotbed`).
    #[arg(long = "hotbed-cpus", value_name = "CPUS")]
    pub(crate) hotbed_cpus: Option<u32>,
    /// Whole-shard timeout in seconds when `--backend hotbed` is used.
    #[arg(long = "hotbed-timeout-seconds", value_name = "SECS")]
    pub(crate) hotbed_timeout_seconds: Option<u32>,
    /// Override managed `falsim` binary on Hotbed (JSON, `URL#SHA256`, or `[VERSION,]URL,SHA256`).
    #[arg(long = "override-falsim", value_name = "SPEC")]
    pub(crate) override_falsim: Option<String>,
    /// Override managed guest kernel on Hotbed (JSON, `URL#SHA256`, or `[VERSION,]URL,SHA256`).
    #[arg(long = "override-kernel", value_name = "SPEC")]
    pub(crate) override_kernel: Option<String>,
    /// Override managed guest initrd on Hotbed (JSON, `URL#SHA256`, or `[VERSION,]URL,SHA256`).
    #[arg(long = "override-initrd", value_name = "SPEC")]
    pub(crate) override_initrd: Option<String>,
    /// Base RNG seed for deterministic branch generation.
    #[arg(long, default_value_t = 0)]
    pub(crate) seed: u64,
    /// Number of parallel warm OS worker processes (defaults to `host_cpus / node_count`).
    #[arg(long, short)]
    pub(crate) jobs: Option<usize>,
    /// Enable schedule-driven nemesis across branches.
    #[arg(long)]
    pub(crate) nemesis: bool,
    /// Turn BUGGIFY on in every branch.
    #[arg(long)]
    pub(crate) buggify: bool,
    /// Override branch network jitter in milliseconds.
    #[arg(long = "jitter-ms")]
    pub(crate) jitter_ms: Option<u64>,
    /// Override branch network jitter in microseconds.
    #[arg(long = "jitter-us")]
    pub(crate) jitter_us: Option<u64>,
    /// Deterministic disk read latency in microseconds.
    #[arg(long = "disk-read-latency-us", default_value_t = 0)]
    pub(crate) disk_read_latency_us: u64,
    /// Deterministic disk write latency in microseconds.
    #[arg(long = "disk-write-latency-us", default_value_t = 0)]
    pub(crate) disk_write_latency_us: u64,
    /// Deterministic disk flush latency in microseconds.
    #[arg(long = "disk-flush-latency-us", default_value_t = 0)]
    pub(crate) disk_flush_latency_us: u64,
    /// Deterministic disk I/O jitter in microseconds.
    #[arg(long = "disk-jitter-us", default_value_t = 0)]
    pub(crate) disk_jitter_us: u64,
    /// Probability (ppm) that an unflushed dirty disk sector survives crash (out-of-order partial flush).
    #[arg(long = "disk-partial-flush-ppm", default_value_t = 0)]
    pub(crate) disk_partial_flush_ppm: u32,
    /// Probability (ppm) that a crash-flushed disk sector is torn mid-sector.
    #[arg(long = "disk-torn-write-ppm", default_value_t = 0)]
    pub(crate) disk_torn_write_ppm: u32,
    /// Probability (ppm) that a disk read/write/flush returns `EIO`.
    #[arg(long = "disk-io-error-ppm", default_value_t = 0)]
    pub(crate) disk_io_error_ppm: u32,
    /// Arm `disk_io_error_ppm` (and transient `SetDiskError` faults) only after
    /// `falsim-init` finishes mounting `/data` on initial boot and crash-restarts.
    #[arg(long = "disk-arm-after-mount")]
    pub(crate) disk_arm_after_mount: bool,
    /// Inject disk `EIO` faults only on writes/flushes while allowing reads to succeed.
    #[arg(long = "disk-fail-writes-only")]
    pub(crate) disk_fail_writes_only: bool,
    /// Watched probe/syscall name (`wal_recover`, `wal_*`, or `syscall:rename`)
    /// that triggers high-priority targeted fault forks right at its exact crossing
    /// timestamp (repeatable).
    #[arg(long = "trigger-probe", value_name = "NAME")]
    pub(crate) trigger_probes: Vec<String>,
    /// Attach a declarative eBPF JSON spec or precompiled `.bpf.o` object to
    /// every node in the cluster (repeatable).
    #[arg(long = "ebpf", value_name = "PATH")]
    pub(crate) ebpf: Vec<PathBuf>,
    /// Evaluate all branches instead of stopping at the first failure.
    #[arg(long)]
    pub(crate) all: bool,
    /// Stop dispatching new branches once this many distinct canonical failure
    /// signatures have been observed.
    #[arg(long = "max-failure-groups", value_name = "N")]
    pub(crate) max_failure_groups: Option<usize>,
    /// Disable the systematic-failure circuit breaker (by default exploration
    /// aborts early if >= 80% of the first 10+ branches fail with the same
    /// signature).
    #[arg(long = "no-abort-systematic")]
    pub(crate) no_abort_systematic: bool,
    /// Exit non-zero if any `Always` (`must_hit: true`) property was never
    /// reached or any `Sometimes` / `Reachable` property was never true across
    /// all explored branches.
    #[arg(long = "strict-properties")]
    pub(crate) strict_properties: bool,
    /// Deterministic `libvoidstar.so` edge-pause probability in parts per
    /// million (`0..=1_000_000`, `0` disables). Injects `sched_yield` at
    /// deterministically sampled coverage edges to widen concurrency windows.
    #[arg(long = "edge-pause-ppm", default_value_t = 0)]
    pub(crate) edge_pause_ppm: u32,
    /// Edge-pause scheduling mode: `uniform` (pause uniformly at
    /// `--edge-pause-ppm` on every edge visit) or `adaptive` (rare-edge decay
    /// that drops pause probability on hot loops plus guided `SetEdgePause`
    /// mutations across child forks).
    #[arg(long = "edge-pause-mode", default_value = "uniform")]
    pub(crate) edge_pause_mode: EdgePauseMode,
    /// Deterministic guest kernel scheduler and wakeup-order perturbation rate
    /// in parts per million (`0..=1_000_000`, `0` falls back to the spec's
    /// `sched_fuzz_ppm`). Perturbs `futex_wake`, `epoll_wait`, and
    /// `userfaultfd` ordering in guest RAM without dedicated fuzz or yield
    /// VM exits.
    #[arg(long = "sched-fuzz-ppm", default_value_t = 0)]
    pub(crate) sched_fuzz_ppm: u32,
    /// Re-record the first failing branch with full keyframes for replay/inspection.
    #[arg(long = "record-failure")]
    pub(crate) record_failure: bool,
    /// Maximum distinct failure groups to record with full keyframes (defaults
    /// to 1 when `--record-failure` is set; `0` records all up to 16; implies
    /// `--record-failure`).
    #[arg(long = "record-max-groups", value_name = "N")]
    pub(crate) record_max_groups: Option<usize>,
    /// Delta-debug the first failing lineage on the warm worker pool and report
    /// the earliest probe, network, and console divergence against its passing sibling.
    #[arg(long)]
    pub(crate) minimize: bool,
    /// Cap candidate replays during inline `--minimize` (defaults to 64; implies `--minimize`).
    #[arg(long = "minimize-max-trials", value_name = "N")]
    pub(crate) minimize_max_trials: Option<usize>,
    /// Cap wall-clock duration in seconds for inline `--minimize` (keeps
    /// `--time-budget` + `--minimize` bounded; implies `--minimize`).
    #[arg(long = "minimize-budget", value_name = "SECS")]
    pub(crate) minimize_budget: Option<u64>,
    /// Write the minimized reproducer JSON artifact to this path (implies `--minimize`).
    #[arg(long = "minimize-out", value_name = "PATH")]
    pub(crate) minimize_out: Option<PathBuf>,
    /// Export the first failing branch as a standalone reproducer JSON artifact
    /// without running inline minimization (can be replayed or minimized later
    /// with `falsim cluster replay-repro` / `falsim cluster minimize`).
    #[arg(long = "repro-out", value_name = "PATH")]
    pub(crate) repro_out: Option<PathBuf>,
    /// Write a self-contained HTML campaign property scorecard to this path.
    #[arg(long = "report-html", value_name = "PATH")]
    pub(crate) report_html: Option<PathBuf>,
    /// Per-branch host wall-clock timeout in seconds.
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Boot wall clock in seconds since Unix epoch.
    #[arg(long)]
    pub(crate) epoch: Option<u64>,
    /// CPU model shown to every node (`v3`, `v3-compat`, or `host`).
    #[arg(long, value_enum)]
    pub(crate) cpu: Option<CpuArg>,
    /// Virtual clock source (`exits` or `branches`).
    #[arg(long, value_enum)]
    pub(crate) clock: Option<ClockArg>,
    /// ARM64 software branch counting (`auto`, `on`, or `off`).
    #[arg(long, value_enum, env = "FALSIM_SWCOUNT")]
    pub(crate) swcount: Option<SwcountArg>,
    /// Override per-node RAM in MiB.
    #[arg(long)]
    pub(crate) mem: Option<u64>,
    /// Override virtual core count reported to each node.
    #[arg(long)]
    pub(crate) cores: Option<u32>,
    /// Override maximum cluster virtual time in milliseconds.
    #[arg(long = "max-virtual-ms")]
    pub(crate) max_virtual_ms: Option<u64>,
    /// Print the exploration report as JSON on stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterMergeReportsArgs {
    /// Input shard `ExploreReport` JSON files to merge.
    #[arg(required = true, value_name = "REPORT")]
    pub(crate) reports: Vec<PathBuf>,
    /// Optional per-shard coverage digest files produced by `explore --coverage-out`.
    #[arg(long = "coverage", value_name = "PATH", num_args = 1..)]
    pub(crate) coverage: Vec<PathBuf>,
    /// Optional per-shard reproducer files produced by `explore --repro-out`.
    #[arg(long = "repro", value_name = "PATH", num_args = 1..)]
    pub(crate) repro: Vec<PathBuf>,
    /// Write the merged `ExploreReport` JSON atomically to this path.
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub(crate) output: Option<PathBuf>,
    /// Write a self-contained HTML campaign property scorecard for the merged report.
    #[arg(long = "report-html", value_name = "PATH")]
    pub(crate) report_html: Option<PathBuf>,
    /// Copy the first available shard reproducer atomically to this path.
    #[arg(long = "repro-out", value_name = "PATH")]
    pub(crate) repro_out: Option<PathBuf>,
    /// Print the merged exploration report as JSON on stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterReplayArgs {
    /// Cluster run id, prefix, name, or `@N`.
    pub(crate) cluster: String,
    /// Where to compare machine & switch state (`every`, `last`, or `none`).
    #[arg(long, value_enum, default_value_t = MachineArg::Every)]
    pub(crate) machine: MachineArg,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterReplayReproArgs {
    /// Path to an exported MinimizedReproducer JSON artifact.
    pub(crate) path: PathBuf,
    /// Record full keyframes into `.falsim/` when the failure reproduces.
    #[arg(long)]
    pub(crate) record: bool,
    /// Host wall-clock timeout in seconds (overrides the artifact's saved timeout).
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Print the replay report as JSON on stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterMinimizeArgs {
    /// Path to an exported MinimizedReproducer JSON artifact.
    pub(crate) path: PathBuf,
    /// Write the newly minimized reproducer JSON artifact atomically to this path.
    #[arg(short, long, value_name = "PATH")]
    pub(crate) out: Option<PathBuf>,
    /// Number of parallel warm OS worker processes (defaults to `host_cpus / node_count`).
    #[arg(long, short)]
    pub(crate) jobs: Option<usize>,
    /// Maximum candidate trials during delta-debugging (defaults to 64).
    #[arg(long = "max-trials", value_name = "N")]
    pub(crate) max_trials: Option<usize>,
    /// Per-trial host wall-clock timeout in seconds.
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Record full keyframes for the minimized failing lineage.
    #[arg(long)]
    pub(crate) record: bool,
    /// Print the minimization report as JSON on stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterForkArgs {
    /// Parent cluster run id, prefix, name, or `@N`.
    pub(crate) cluster: String,
    /// Cluster virtual timestamp (ms) from which the new schedule takes effect.
    #[arg(long = "at-ms", value_name = "MS")]
    pub(crate) at_ms: u64,
    /// New schedule seed from `at-ms` onward.
    #[arg(long, default_value_t = 1)]
    pub(crate) schedule: u64,
    /// Optional new cluster RNG seed.
    #[arg(long)]
    pub(crate) seed: Option<u64>,
    #[arg(long)]
    pub(crate) no_keyframes: bool,
    #[arg(long, short)]
    pub(crate) quiet: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterLsArgs {
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterShowArgs {
    /// Cluster run id, prefix, name, or `@N`.
    pub(crate) cluster: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterNetArgs {
    /// Cluster run id, prefix, name, or `@N`.
    pub(crate) cluster: String,
    /// Filter events involving this node name.
    #[arg(long)]
    pub(crate) node: Option<String>,
    /// Show only fault events (partitions, heals, link updates, crashes, restarts, drops).
    #[arg(long)]
    pub(crate) faults: bool,
    /// Show only dropped packets.
    #[arg(long)]
    pub(crate) drops: bool,
    /// Start of virtual-time window in ms.
    #[arg(long = "from-ms")]
    pub(crate) from_ms: Option<u64>,
    /// End of virtual-time window in ms.
    #[arg(long = "to-ms")]
    pub(crate) to_ms: Option<u64>,
    /// Output raw JSONL events.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterPcapArgs {
    /// Cluster run id, prefix, name, or `@N`.
    pub(crate) cluster: String,
    /// Output `.pcap` file path (or `-` to write raw pcap bytes to stdout).
    #[arg(short, long, value_name = "PATH")]
    pub(crate) output: PathBuf,
    /// Only include frames sent by, addressed to, or broadcast to this node.
    #[arg(long)]
    pub(crate) node: Option<String>,
    /// Start of virtual-time window in ms (fast-forwards via nearest keyframe).
    #[arg(long = "from-ms")]
    pub(crate) from_ms: Option<u64>,
    /// End of virtual-time window in ms.
    #[arg(long = "to-ms")]
    pub(crate) to_ms: Option<u64>,
}

#[derive(clap::Args)]
pub(crate) struct ClusterVideoArgs {
    /// Cluster run id, prefix, name, or `@N`.
    pub(crate) cluster: String,
    /// Node whose `/dev/fb0` framebuffer to record.
    #[arg(long, value_name = "NAME")]
    pub(crate) node: String,
    /// Output video or image path (`.mp4`, `.webm`, `.gif`, `.png`, or `.raw`).
    #[arg(short, long, value_name = "PATH")]
    pub(crate) output: PathBuf,
    /// Virtual frames per second to sample (default 30).
    #[arg(long, default_value_t = 30)]
    pub(crate) fps: u32,
    /// Start of virtual-time window in ms (fast-forwards via nearest keyframe).
    #[arg(long = "from-ms")]
    pub(crate) from_ms: Option<u64>,
    /// End of virtual-time window in ms.
    #[arg(long = "to-ms")]
    pub(crate) to_ms: Option<u64>,
    /// Burn the virtual timestamp (`VT mm:ss.mmm`) into the top-right corner.
    #[arg(long)]
    pub(crate) timestamp: bool,
    /// Render recorded paravirtual cursor, click ripples, and keypresses onto the video.
    #[arg(long = "show-input", alias = "input-overlay")]
    pub(crate) show_input: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterLogsArgs {
    /// Cluster run id, prefix, name, or `@N`.
    pub(crate) cluster: String,
    /// Optional positional node name (shorthand for `--node <NAME>`).
    #[arg(value_name = "NODE", conflicts_with = "node")]
    pub(crate) node_pos: Option<String>,
    /// Node name inside the cluster run (omit to print all nodes with prefixes).
    #[arg(long, value_name = "NAME")]
    pub(crate) node: Option<String>,
    /// Show only the last N lines per node.
    #[arg(long, value_name = "N")]
    pub(crate) tail: Option<usize>,
    /// Skip the first N lines per node (0-based line offset).
    #[arg(long, default_value_t = 0, value_name = "N")]
    pub(crate) since: usize,
    /// Stop reading output at this node step.
    #[arg(long, value_name = "STEP")]
    pub(crate) step: Option<u64>,
    /// Print JSON output on stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterFramesArgs {
    /// Cluster run id, prefix, name, or `@N`.
    pub(crate) cluster: String,
    /// Node whose `/dev/fb0` framebuffer to sample.
    #[arg(long, value_name = "NAME")]
    pub(crate) node: String,
    /// Virtual frames per second to sample (default 10).
    #[arg(long, default_value_t = falsim_core::frame_strip::DEFAULT_STRIP_FPS)]
    pub(crate) fps: u32,
    /// Maximum width in pixels for the low-res WebP strip (default 480).
    #[arg(long = "max-width", default_value_t = falsim_core::frame_strip::DEFAULT_STRIP_MAX_WIDTH)]
    pub(crate) max_width: u32,
    /// Omit paravirtual mouse cursor, click ripples, and keypress HUD overlay.
    #[arg(long = "no-input")]
    pub(crate) no_input: bool,
    /// Print frame strip stats as JSON on stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterInspectArgs {
    /// Recorded cluster run id, prefix, name, or `@N`.
    pub(crate) cluster: String,
    /// Virtual timestamp (ms) at which to open the read-only in-memory fork.
    #[arg(long = "at-ms", default_value_t = 0, value_name = "MS")]
    pub(crate) at_ms: u64,
    /// Host TCP port forward(s): `node:guest_port[=host_port]` or `host_port:node:guest_port` (repeatable).
    #[arg(long = "forward", short = 'L', value_name = "SPEC", required = true)]
    pub(crate) forwards: Vec<String>,
    /// Host IP address to bind listeners on (default `127.0.0.1`).
    #[arg(long, default_value = "127.0.0.1", value_name = "IP")]
    pub(crate) bind: std::net::IpAddr,
    /// Keep service nodes running on forwarded ports even if driver nodes exit
    /// shortly after `--at-ms`.
    #[arg(long = "keep-alive")]
    pub(crate) keep_alive: bool,
    /// Print bound endpoints as one JSON line on stdout once ready.
    #[arg(long)]
    pub(crate) json: bool,
    /// Exit automatically when stdin reaches EOF (for parent-managed lifecycles).
    #[arg(long = "exit-on-stdin-eof", hide = true)]
    pub(crate) exit_on_stdin_eof: bool,
}

#[derive(clap::Args)]
pub(crate) struct ClusterRemoveArgs {
    /// Cluster run ids, prefixes, names, or `@N`.
    #[arg(required = true)]
    pub(crate) clusters: Vec<String>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum VerdictArg {
    Passed,
    Failed,
    Unfinished,
}

impl From<VerdictArg> for ClusterVerdictFilter {
    fn from(v: VerdictArg) -> Self {
        match v {
            VerdictArg::Passed => Self::Passed,
            VerdictArg::Failed => Self::Failed,
            VerdictArg::Unfinished => Self::Unfinished,
        }
    }
}

#[derive(clap::Args)]
pub(crate) struct ClusterPruneArgs {
    /// Remove clusters older than this duration (e.g. `30m`, `24h`, `7d`, `2w`).
    #[arg(long = "older-than", value_name = "DURATION")]
    pub(crate) older_than: Option<String>,
    /// Keep the N newest matching valid clusters and remove older ones.
    #[arg(long, value_name = "N")]
    pub(crate) keep: Option<usize>,
    /// Match only clusters with this exact name.
    #[arg(long, value_name = "NAME")]
    pub(crate) name: Option<String>,
    /// Match only clusters with this verdict.
    #[arg(long, value_enum)]
    pub(crate) verdict: Option<VerdictArg>,
    /// Remove clusters that fail manifest or keyframe validation (excluding
    /// clusters written by a newer build of falsim).
    #[arg(long)]
    pub(crate) invalid: bool,
    /// Show what would be removed without deleting anything.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Print the prune report as JSON on stdout.
    #[arg(long)]
    pub(crate) json: bool,
}

impl ClusterArgs {
    pub(crate) fn holds_home(&self) -> bool {
        matches!(
            self.action,
            ClusterAction::Serve(_)
                | ClusterAction::Run(_)
                | ClusterAction::Pull(_)
                | ClusterAction::Check(_)
                | ClusterAction::Explore(_)
                | ClusterAction::Replay(_)
                | ClusterAction::ReplayRepro(_)
                | ClusterAction::Minimize(_)
                | ClusterAction::Fork(_)
                | ClusterAction::Pcap(_)
                | ClusterAction::Video(_)
                | ClusterAction::Frames(_)
                | ClusterAction::Inspect(_)
        )
    }
}

pub(crate) fn dispatch(
    home: &Home,
    args: ClusterArgs,
    progress: crate::progress::Format,
) -> Result<ExitCode> {
    match args.action {
        ClusterAction::Serve(a) => cmd_serve(home, a),
        ClusterAction::Check(a) => cmd_check(home, a),
        ClusterAction::Explore(a) => cmd_explore(home, *a, progress),
        ClusterAction::MergeReports(a) => cmd_merge_reports(a),
        ClusterAction::Run(a) => cmd_run(home, a),
        ClusterAction::FromCompose(a) => cmd_from_compose(a),
        ClusterAction::Pull(a) => cmd_pull(home, a),
        ClusterAction::Replay(a) => cmd_replay(home, a),
        ClusterAction::ReplayRepro(a) => cmd_replay_repro(home, a),
        ClusterAction::Minimize(a) => cmd_minimize(home, a),
        ClusterAction::Fork(a) => cmd_fork(home, a),
        ClusterAction::Ls(a) => cmd_ls(home, a),
        ClusterAction::Show(a) => cmd_show(home, a),
        ClusterAction::Net(a) => cmd_net(home, a),
        ClusterAction::Logs(a) => cmd_logs(home, a),
        ClusterAction::Pcap(a) => cmd_pcap(home, a),
        ClusterAction::Video(a) => cmd_video(home, a),
        ClusterAction::Frames(a) => cmd_frames(home, a),
        ClusterAction::Inspect(a) => cmd_inspect(home, a),
        ClusterAction::Remove(a) => cmd_remove(home, a),
        ClusterAction::Prune(a) => cmd_prune(home, a),
        ClusterAction::Worker => {
            falsim_vmm::cluster::run_process_worker_stdio()?;
            Ok(ExitCode::SUCCESS)
        }
        ClusterAction::ExploreWorker => {
            falsim_core::explore::run_explore_worker_stdio()?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn resolve_cpu(arg: Option<CpuArg>) -> Result<CpuModel> {
    match arg {
        Some(CpuArg::V3) => Ok(CpuModel::V3),
        Some(CpuArg::V3Compat) => Ok(CpuModel::V3Compat),
        Some(CpuArg::Host) => Ok(CpuModel::Host),
        None => {
            let kvm = falsim_vmm::kvm::open()?;
            falsim_vmm::cpu::default_model(&kvm)
        }
    }
}

fn resolve_clock(
    home: &Home,
    guest: &Guest,
    arg: Option<ClockArg>,
    swcount: Option<SwcountArg>,
) -> Result<ClockSource> {
    use falsim_core::pmu::{self, ClockPreference, SwcountMode};
    let pref = match arg {
        Some(ClockArg::Exits) => ClockPreference::Exits,
        Some(ClockArg::Branches) => ClockPreference::Branches,
        None => ClockPreference::from_env()?.unwrap_or(ClockPreference::Auto),
    };
    let sw_mode = match swcount {
        Some(s) => s.into(),
        None => SwcountMode::from_env()?.unwrap_or(SwcountMode::Auto),
    };
    let (clock, _warning) = pmu::resolve_clock(home, guest, pref, sw_mode)?;
    Ok(clock)
}

fn cmd_serve(home: &Home, args: ClusterServeArgs) -> Result<ExitCode> {
    falsim_vmm::kvm::open()?;
    let guest = Guest::from_env()?;
    let defaults = ServeDefaults {
        home: home.clone(),
        guest: guest.clone(),
        cpu: resolve_cpu(args.cpu)?,
        clock: resolve_clock(home, &guest, args.clock, args.swcount)?,
        workdir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    let bind = if let Some(addr) = args.listen {
        GrpcBind::Tcp(addr)
    } else if let Some(sock) = args.socket {
        GrpcBind::Unix(sock)
    } else {
        GrpcBind::UnixEphemeralIn(std::env::temp_dir())
    };
    serve_grpc(bind, defaults, args.exit_on_stdin_eof)?;
    Ok(ExitCode::SUCCESS)
}

#[derive(Clone, Debug)]
struct ScriptTrial {
    seed: u64,
    schedule: u64,
    passed: bool,
    run: Option<ClusterRun>,
    cluster_ns: u64,
    tx_frames: u64,
    dropped_frames: u64,
    differs: bool,
}

#[derive(serde::Deserialize)]
struct TrialResultFile {
    id: String,
    passed: bool,
    cluster_ns: u64,
    #[serde(default = "default_recorded")]
    recorded: bool,
    #[serde(default)]
    tx_frames: u64,
    #[serde(default)]
    dropped_frames: u64,
}

fn default_recorded() -> bool {
    true
}

static TRIAL_SEQ: AtomicU64 = AtomicU64::new(1);

#[allow(clippy::too_many_arguments, reason = "script trial invocation parameters")]
fn run_script_trial(
    home: &Home,
    falsim_bin: &PathBuf,
    command: &[String],
    clock: Option<ClockArg>,
    swcount: Option<SwcountArg>,
    seed: u64,
    schedule: u64,
    nemesis: bool,
    buggify: bool,
    from_ms: Option<u64>,
    until_ms: Option<u64>,
    keyframes: bool,
    force_sequential: bool,
    skip_record_if_passed: Option<&str>,
) -> Result<ScriptTrial> {
    let seq = TRIAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let result_path = std::env::temp_dir().join(format!(
        "falsim-cluster-trial-{}-{seq}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&result_path);

    let (prog, rest) = command
        .split_first()
        .context("cluster check requires a command after `--`")?;
    let mut cmd = Command::new(prog);
    cmd.args(rest)
        .env("FALSIM_BIN", falsim_bin)
        .env("FALSIM_HOME", home.oci_cache())
        .env("FALSIM_SEED", seed.to_string())
        .env("FALSIM_SCHEDULE", schedule.to_string())
        .env("FALSIM_NEMESIS", if nemesis { "1" } else { "0" })
        .env("FALSIM_BUGGIFY", if buggify { "1" } else { "0" })
        .env("FALSIM_KEYFRAMES", if keyframes { "1" } else { "0" })
        .env("FALSIM_RESULT_FILE", &result_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if force_sequential && std::env::var_os("FALSIM_CLUSTER_PARALLEL").is_none() {
        cmd.env("FALSIM_CLUSTER_PARALLEL", "0");
    }
    if let Some(mode) = skip_record_if_passed {
        cmd.env("FALSIM_SKIP_RECORD_IF_PASSED", mode);
    } else {
        cmd.env_remove("FALSIM_SKIP_RECORD_IF_PASSED");
    }
    if let Some(c) = clock {
        cmd.env(
            "FALSIM_CLOCK",
            match c {
                ClockArg::Exits => "exits",
                ClockArg::Branches => "branches",
            },
        );
    }
    if let Some(s) = swcount {
        let mode: falsim_core::pmu::SwcountMode = s.into();
        cmd.env("FALSIM_SWCOUNT", mode.as_str());
    }
    if let Some(f) = from_ms {
        cmd.env("FALSIM_FAULT_FROM_MS", f.to_string());
    } else {
        cmd.env_remove("FALSIM_FAULT_FROM_MS");
    }
    if let Some(u) = until_ms {
        cmd.env("FALSIM_FAULT_UNTIL_MS", u.to_string());
    } else {
        cmd.env_remove("FALSIM_FAULT_UNTIL_MS");
    }

    let output = cmd
        .output()
        .with_context(|| format!("spawning cluster test script `{prog}`"))?;

    let parsed: Option<TrialResultFile> = std::fs::read(&result_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let _ = std::fs::remove_file(&result_path);

    let run = match &parsed {
        Some(r) if r.recorded => ClusterRun::find(home, &r.id).ok(),
        _ => None,
    };
    let passed = match &parsed {
        Some(r) => output.status.success() && r.passed,
        None => {
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if run.is_none() && stderr.contains("No such file") {
                    bail!("cluster test script failed to run: {}", stderr.trim());
                }
            }
            output.status.success()
        }
    };
    let cluster_ns = parsed.as_ref().map_or(0, |r| r.cluster_ns);
    let (tx_frames, dropped_frames) = match &parsed {
        Some(r) => (r.tx_frames, r.dropped_frames),
        None => run
            .as_ref()
            .and_then(|r| r.manifest.outcome.as_ref())
            .map_or((0, 0), |o| (o.tx_frames, o.dropped_frames)),
    };
    Ok(ScriptTrial {
        seed,
        schedule,
        passed,
        run,
        cluster_ns,
        tx_frames,
        dropped_frames,
        differs: false,
    })
}

fn cmd_check(home: &Home, args: ClusterCheckArgs) -> Result<ExitCode> {
    falsim_vmm::kvm::open()?;
    let falsim_bin = std::env::current_exe().context("locating current rewind executable")?;
    let jobs = args.jobs.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
    });

    // 1. Run unperturbed baseline (schedule 0, nemesis off, keyframes on).
    let baseline = run_script_trial(
        home,
        &falsim_bin,
        &args.command,
        args.clock,
        args.swcount,
        args.seed,
        0,
        false,
        false,
        None,
        None,
        true,
        false,
        None,
    )?;
    let base_passed = baseline.passed;

    let mut work: Vec<(u64, u64)> = Vec::new();
    for s_off in 0..args.seeds {
        let seed = args.seed + s_off;
        if s_off > 0 {
            work.push((seed, 0));
        }
        for sched in 1..=args.schedules {
            work.push((seed, sched));
        }
    }

    let workers = jobs.max(1).min(work.len().max(1));
    let force_sequential = workers > 1;
    let skip_mode = if base_passed { "1" } else { "0" };
    let pin_cpus = if workers > 1 && falsim_vmm::affinity::pin_enabled() {
        falsim_vmm::affinity::allowed_cpus()
    } else {
        Vec::new()
    };

    let mut entries: Vec<ScriptTrial> = Vec::with_capacity(work.len());
    let mut first_diff: Option<ScriptTrial> = None;

    let bin_ref = &falsim_bin;
    let cmd_ref: &[String] = &args.command;
    let clock = args.clock;
    let swcount = args.swcount;
    let nemesis = args.nemesis;
    let buggify = args.buggify;
    let run_all = args.all;

    if !work.is_empty() {
        let next_idx = AtomicUsize::new(0);
        let stop_flag = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel::<Result<ScriptTrial>>();
        let work_ref = &work;
        let next_ref = &next_idx;
        let stop_ref = &stop_flag;
        let cpus_ref = &pin_cpus;
        let mut first_err: Option<anyhow::Error> = None;

        std::thread::scope(|s| {
            for worker_id in 0..workers {
                let tx = tx.clone();
                s.spawn(move || {
                    if !cpus_ref.is_empty() {
                        falsim_vmm::affinity::pin_current_thread(
                            cpus_ref[worker_id % cpus_ref.len()],
                        );
                    }
                    loop {
                        if !run_all && stop_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= work_ref.len() {
                            break;
                        }
                        let (seed, sched) = work_ref[idx];
                        let res = run_script_trial(
                            home,
                            bin_ref,
                            cmd_ref,
                            clock,
                            swcount,
                            seed,
                            sched,
                            nemesis && sched != 0,
                            buggify && sched != 0,
                            None,
                            None,
                            false,
                            force_sequential,
                            Some(skip_mode),
                        )
                        .map(|mut t| {
                            t.differs = t.passed != base_passed;
                            if t.differs && !run_all {
                                stop_ref.store(true, Ordering::Release);
                            }
                            t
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
                    Ok(entry) => {
                        if !args.json && (entry.differs || args.all) {
                            print_trial_line(&entry);
                        }
                        if entry.differs {
                            if !args.all {
                                stop_flag.store(true, Ordering::Release);
                            }
                            if first_diff.is_none() {
                                first_diff = Some(entry.clone());
                            }
                        }
                        entries.push(entry);
                    }
                    Err(e) => {
                        first_err.get_or_insert(e);
                        stop_flag.store(true, Ordering::Release);
                    }
                }
            }
        });

        if let Some(err) = first_err {
            return Err(err);
        }
    }

    // 2. Bisect the virtual-time fault window of the first differing schedule.
    let mut narrowed_info: Option<(u64, u64, u64, u64, Option<ClusterRun>)> = None;
    if !args.no_narrow
        && let Some(diff) = &first_diff
        && diff.schedule != 0
    {
        let end_ms = (diff.cluster_ns / 1_000_000).max(1);
        let seed = diff.seed;
        let sched = diff.schedule;
        let narrowed = falsim_core::check::narrow(
            (0, end_ms + 1),
            jobs.max(1),
            diff.clone(),
            |windows| {
                let probe_seq = windows.len() > 1;
                let cpus_ref = &pin_cpus;
                let res: Vec<Result<ScriptTrial>> = std::thread::scope(|s| {
                    let handles: Vec<_> = windows
                        .iter()
                        .enumerate()
                        .map(|(i, &(from_ms, until_ms))| {
                            s.spawn(move || {
                                if !cpus_ref.is_empty() {
                                    falsim_vmm::affinity::pin_current_thread(
                                        cpus_ref[i % cpus_ref.len()],
                                    );
                                }
                                run_script_trial(
                                    home,
                                    bin_ref,
                                    cmd_ref,
                                    clock,
                                    swcount,
                                    seed,
                                    sched,
                                    nemesis,
                                    buggify,
                                    Some(from_ms),
                                    Some(until_ms),
                                    false,
                                    probe_seq,
                                    Some("all"),
                                )
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("cluster narrow worker panicked"))
                        .collect()
                });
                res.into_iter().collect()
            },
            |t| Ok(t.passed != base_passed),
        )?;

        // Re-record the narrowed failing run with full keyframes so it can be inspected!
        let final_trial = run_script_trial(
            home,
            bin_ref,
            cmd_ref,
            clock,
            swcount,
            seed,
            sched,
            nemesis,
            buggify,
            Some(narrowed.from),
            Some(narrowed.until),
            true,
            false,
            None,
        )?;
        narrowed_info = Some((seed, sched, narrowed.from, narrowed.until, final_trial.run));
    }

    if args.json {
        let out = serde_json::json!({
            "baseline": {
                "passed": baseline.passed,
                "id": baseline.run.as_ref().map(|r| r.manifest.id.as_str()),
            },
            "checked": entries.len(),
            "differing": entries.iter().filter(|e| e.differs).count(),
            "narrowed": narrowed_info.as_ref().map(|(seed, sched, from_ms, until_ms, run)| {
                serde_json::json!({
                    "seed": seed,
                    "schedule": sched,
                    "from_ms": from_ms,
                    "until_ms": until_ms,
                    "failing_id": run.as_ref().map(|r| r.manifest.id.as_str()),
                })
            }),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let diff_count = entries.iter().filter(|e| e.differs).count();
        let base_id = baseline
            .run
            .as_ref()
            .map_or("(no cluster)", |r| r.manifest.id.as_str());
        println!(
            "\nbaseline (schedule 0): {}  cluster {base_id}",
            if baseline.passed { "passed" } else { "FAILED" }
        );
        println!("checked {} perturbed runs: {diff_count} ended differently", entries.len());
        if let Some((seed, sched, from_ms, until_ms, run)) = &narrowed_info {
            println!("narrowed schedule {sched} (seed {seed}) to fault window {from_ms}ms..{until_ms}ms:");
            if let Some(r) = run {
                println!("  failing: cluster {}", r.manifest.id);
                println!(
                    "  inspect: falsim cluster net {} --from-ms {} --to-ms {}",
                    r.manifest.id,
                    from_ms.saturating_sub(50),
                    until_ms + 50
                );
            }
        }
    }

    if first_diff.is_some() || !baseline.passed {
        return Ok(ExitCode::from(exit::DIFFERS));
    }
    Ok(ExitCode::SUCCESS)
}

fn print_trial_line(t: &ScriptTrial) {
    let status = if t.passed { "passed" } else { "FAILED" };
    let ms = t.cluster_ns as f64 / 1_000_000.0;
    let id = t.run.as_ref().map_or("-", |r| r.manifest.id.as_str());
    println!(
        "seed {:>2} schedule {:>3}: {:<10} {:>8.1}ms  {:>5} tx ({} drop)  cluster {id}",
        t.seed, t.schedule, status, ms, t.tx_frames, t.dropped_frames
    );
}

fn build_options(
    home: &Home,
    guest: &Guest,
    common: &ClusterCommonArgs,
    keyframes: Keyframes,
    echo: bool,
) -> Result<ClusterRunOptions> {
    Ok(ClusterRunOptions {
        seed: common.seed.unwrap_or(0),
        schedule: common.schedule.unwrap_or(0),
        fault_window_from_ns: 0,
        fault_window_until_ns: u64::MAX,
        epoch: common.epoch,
        cpu: resolve_cpu(common.cpu)?,
        clock: resolve_clock(home, guest, common.clock, common.swcount)?,
        mem_mib_override: common.mem,
        cores_override: common.cores,
        max_virtual_ms_override: common.max_virtual_ms,
        nemesis_enabled: common.nemesis,
        buggify_enabled: common.buggify,
        jitter_ns: None,
        link_overrides: Vec::new(),
        keyframes,
        echo,
        wall_timeout: common.timeout.map(Duration::from_secs),
        parent: None,
        fast_restart: None,
        sched_fuzz_ppm: None,
    })
}

fn load_cli_ebpf_file(path: &std::path::Path) -> Result<falsim_trace::ebpf::EbpfSpec> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading --ebpf file {}", path.display()))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(ToString::to_string);
    if bytes.starts_with(b"\x7fELF") {
        return Ok(falsim_trace::ebpf::EbpfSpec::Object { name, bytes });
    }
    let text = String::from_utf8(bytes)
        .with_context(|| format!("--ebpf file {} is neither ELF64 nor UTF-8 JSON", path.display()))?;
    if let Ok(spec) = serde_json::from_str::<falsim_trace::ebpf::EbpfSpec>(&text) {
        return Ok(spec);
    }
    let mut prog: falsim_trace::ebpf::EbpfProgram = serde_json::from_str(&text)
        .with_context(|| format!("parsing --ebpf JSON {}", path.display()))?;
    if prog.name.is_none() {
        prog.name = name;
    }
    Ok(falsim_trace::ebpf::EbpfSpec::Program(prog))
}

fn cmd_explore(
    home: &Home,
    args: ClusterExploreArgs,
    progress: crate::progress::Format,
) -> Result<ExitCode> {
    let backend = ExecutionBackend::resolve(args.backend.as_deref())?;
    let home = &home.with_entry_point(&args.spec)?;
    let mut spec_file = parse_spec_file(&args.spec)?;
    for path in &args.ebpf {
        spec_file.ebpf.push(load_cli_ebpf_file(path)?);
    }

    let mut known_probes: Vec<String> = match args.known_probes_file.as_deref() {
        Some(path) => load_known_probes_file(path)?,
        None => Vec::new(),
    };

    if backend == ExecutionBackend::Hotbed {
        // Extract probe names from any local --sites-from binaries client-side
        // so guest ELFs never need to be shipped to remote L0 workers.
        for bin in &args.sites_from {
            let bytes = std::fs::read(bin)
                .with_context(|| format!("reading --sites-from {}", bin.display()))?;
            let sites = falsim_core::coverage::sites_in_elf(&bytes)
                .with_context(|| format!("parsing falsim_sites from {}", bin.display()))?;
            for (kind, name) in sites {
                if kind & (falsim_vmm::coverage::KIND_PROBE | falsim_vmm::coverage::KIND_MAX) != 0 {
                    known_probes.push(name);
                }
            }
        }
        known_probes.sort();
        known_probes.dedup();

        let disk_cfg = DiskFaultConfig {
            seed: args.seed,
            read_latency_us: args.disk_read_latency_us,
            write_latency_us: args.disk_write_latency_us,
            flush_latency_us: args.disk_flush_latency_us,
            jitter_us: args.disk_jitter_us,
            partial_flush_on_crash_ppm: args.disk_partial_flush_ppm,
            torn_write_on_crash_ppm: args.disk_torn_write_ppm,
            io_error_ppm: args.disk_io_error_ppm,
            arm_after_mount: args.disk_arm_after_mount,
            fail_writes_only: args.disk_fail_writes_only,
        };
        let mut options = serde_json::Map::new();
        options.insert(
            "mode".into(),
            serde_json::json!(match args.mode {
                falsim_core::explore::ExploreMode::Guided => "guided",
                falsim_core::explore::ExploreMode::Flat => "flat",
            }),
        );
        if let Some(b) = args.branches {
            options.insert("branches".into(), serde_json::json!(b));
        }
        if let Some(tb) = args.time_budget {
            options.insert(
                "time_budget_ms".into(),
                serde_json::json!(tb.saturating_mul(1000)),
            );
        }
        options.insert("sample_ms".into(), serde_json::json!(args.sample_ms));
        options.insert(
            "edge_buckets".into(),
            serde_json::json!(args.edge_buckets.as_str()),
        );
        if let Some(ref sc) = args.sancov {
            options.insert("sancov".into(), serde_json::json!(sc));
        }
        if !args.sancov_node.is_empty() {
            options.insert("sancov_nodes".into(), serde_json::json!(args.sancov_node));
        }
        options.insert("warm_ms".into(), serde_json::json!(args.warm_ms));
        if let Some(ref sig) = args.warm_until_signal {
            options.insert("warm_until_signal".into(), serde_json::json!(sig));
        }
        options.insert("quiesce_ms".into(), serde_json::json!(args.quiesce_ms));
        options.insert("warm_cache".into(), serde_json::json!(!args.no_warm_cache));
        options.insert("seed".into(), serde_json::json!(args.seed));
        if let Some(j) = args.jobs {
            options.insert("jobs".into(), serde_json::json!(j));
        }
        if let Some(ep) = args.epoch {
            options.insert("epoch".into(), serde_json::json!(ep));
        }
        if let Some(m) = args.mem {
            options.insert("mem_mib".into(), serde_json::json!(m));
        }
        if let Some(c) = args.cores {
            options.insert("cores".into(), serde_json::json!(c));
        }
        if let Some(mv) = args.max_virtual_ms {
            options.insert("max_virtual_ms".into(), serde_json::json!(mv));
        }
        options.insert("nemesis_enabled".into(), serde_json::json!(args.nemesis));
        options.insert("buggify".into(), serde_json::json!(args.buggify));
        if let Some(jm) = args.jitter_ms {
            options.insert("jitter_ms".into(), serde_json::json!(jm));
        }
        if let Some(ju) = args.jitter_us {
            options.insert("jitter_us".into(), serde_json::json!(ju));
        }
        if disk_cfg.is_configured() {
            options.insert("disk_faults".into(), serde_json::json!(disk_cfg));
        }
        if !args.trigger_probes.is_empty() {
            options.insert("trigger_probes".into(), serde_json::json!(args.trigger_probes));
        }
        options.insert("all".into(), serde_json::json!(args.all));
        if let Some(mfg) = args.max_failure_groups {
            options.insert("max_failure_groups".into(), serde_json::json!(mfg));
        }
        options.insert(
            "abort_on_systematic_failure".into(),
            serde_json::json!(!args.no_abort_systematic),
        );
        options.insert(
            "strict_properties".into(),
            serde_json::json!(args.strict_properties),
        );
        options.insert(
            "edge_pause_ppm".into(),
            serde_json::json!(args.edge_pause_ppm),
        );
        options.insert(
            "edge_pause_mode".into(),
            serde_json::json!(args.edge_pause_mode.as_str()),
        );
        options.insert(
            "sched_fuzz_ppm".into(),
            serde_json::json!(args.sched_fuzz_ppm),
        );
        options.insert(
            "record_failure".into(),
            serde_json::json!(args.record_failure),
        );
        if let Some(rmg) = args.record_max_groups {
            options.insert("record_max_groups".into(), serde_json::json!(rmg));
        }
        options.insert("minimize".into(), serde_json::json!(args.minimize));
        if let Some(mt) = args.minimize_max_trials {
            options.insert("minimize_max_trials".into(), serde_json::json!(mt));
        }
        if let Some(mb) = args.minimize_budget {
            options.insert(
                "minimize_budget_ms".into(),
                serde_json::json!(mb.saturating_mul(1000)),
            );
        }
        if let Some(wt) = args.timeout {
            options.insert(
                "wall_timeout_ms".into(),
                serde_json::json!(wt.saturating_mul(1000)),
            );
        }
        let want_repro = args.repro_out.is_some() || args.minimize_out.is_some();
        if args.corpus_in.is_some()
            || args.corpus_out.is_some()
            || spec_file.corpus_in.is_some()
            || spec_file.corpus_out.is_some()
        {
            anyhow::bail!(
                "--corpus-in/--corpus-out (and spec corpus_in/corpus_out) are not yet supported \
                 with --backend hotbed; run with --backend local"
            );
        }
        options.insert(
            "want_report_html".into(),
            serde_json::json!(args.report_html.is_some()),
        );
        options.insert("want_repro".into(), serde_json::json!(want_repro));

        let url = resolve_hotbed_url(args.hotbed_url.as_deref())?;
        let repro_dest = args.repro_out.as_deref().or(args.minimize_out.as_deref());
        let json_progress = progress == crate::progress::Format::Json;
        let overrides = HotbedOverrides {
            falsim: args
                .override_falsim
                .as_deref()
                .map(|raw| parse_hotbed_override(raw, "--override-falsim"))
                .transpose()?,
            kernel: args
                .override_kernel
                .as_deref()
                .map(|raw| parse_hotbed_override(raw, "--override-kernel"))
                .transpose()?,
            initrd: args
                .override_initrd
                .as_deref()
                .map(|raw| parse_hotbed_override(raw, "--override-initrd"))
                .transpose()?,
        };
        let eff_jobs = args.jobs.unwrap_or(1).max(1);
        let dispatch = HotbedDispatchOptions {
            shards: args.shards,
            arch: args.hotbed_arch.clone(),
            node: args.hotbed_node.clone(),
            mem_bytes: Some(
                args.hotbed_mem_bytes
                    .unwrap_or_else(|| estimate_hotbed_mem_bytes(&spec_file, eff_jobs)),
            ),
            cpus: args.hotbed_cpus.or_else(|| u32::try_from(eff_jobs).ok()),
            timeout_seconds: args.hotbed_timeout_seconds,
            overrides: (!overrides.is_empty()).then_some(overrides),
        };
        let report = explore_via_hotbed(
            &url,
            &spec_file,
            serde_json::Value::Object(options),
            &known_probes,
            &dispatch,
            args.report_out.as_deref(),
            args.report_html.as_deref(),
            repro_dest,
            |ev| {
                if json_progress {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "type": "started",
                            "run_id": ev.run_id,
                            "shards": ev.shards,
                        })
                    );
                } else if !args.json && !ev.run_id.is_empty() {
                    let placement = ev
                        .shards
                        .iter()
                        .map(|s| format!("shard#{}@{}", s.shard, s.node))
                        .collect::<Vec<_>>()
                        .join(", ");
                    eprintln!(
                        "  [hotbed] run {} started ({})",
                        ev.run_id,
                        if placement.is_empty() {
                            "scheduled"
                        } else {
                            &placement
                        }
                    );
                }
            },
            |ev| {
                if json_progress {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "type": "progress",
                            "branches": ev.branches,
                            "passed": ev.passed,
                            "failed": ev.failed,
                            "branches_per_sec": ev.branches_per_sec,
                            "features": ev.features,
                            "elapsed_ms": ev.elapsed_ms,
                            "status": ev.status,
                        })
                    );
                } else if !args.json {
                    eprintln!(
                        "  [hotbed {:.1}s] branches={} passed={} failed={} ({:.1} br/s, {} features)",
                        ev.elapsed_ms as f64 / 1000.0,
                        ev.branches,
                        ev.passed,
                        ev.failed,
                        ev.branches_per_sec,
                        ev.features,
                    );
                }
            },
        )?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print_explore_summary(home, &report, args.buggify, args.edge_pause_ppm, None);
        }
        return Ok(explore_exit_code(
            report.failed + usize::from(report.properties_failed),
            report.errors,
        ));
    }

    falsim_vmm::kvm::open()?;
    let guest = Guest::from_env()?;
    let spec_dir = args
        .spec
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let spec_source = std::fs::read_to_string(&args.spec)
        .with_context(|| format!("reading {}", args.spec.display()))?;

    let host_cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let default_jobs = falsim_core::explore::default_explore_jobs(spec_file.nodes.len());
    let jobs = args.jobs.unwrap_or(default_jobs).max(1);
    if !args.json
        && args.jobs.is_some()
        && jobs.saturating_mul(spec_file.nodes.len().max(1)) > host_cpus.saturating_mul(2)
    {
        eprintln!(
            "warning: -j {jobs} with {} nodes/cluster ({} active vCPUs on {} host CPUs) \
             oversubscribes the host and may cause wall-clock timeouts; consider -j {default_jobs}",
            spec_file.nodes.len(),
            jobs.saturating_mul(spec_file.nodes.len()),
            host_cpus,
        );
    }
    let jitter_ns = args
        .jitter_us
        .map(|u| u.saturating_mul(1_000))
        .or_else(|| args.jitter_ms.map(|m| m.saturating_mul(1_000_000)));

    let disk_cfg = DiskFaultConfig {
        seed: args.seed,
        read_latency_us: args.disk_read_latency_us,
        write_latency_us: args.disk_write_latency_us,
        flush_latency_us: args.disk_flush_latency_us,
        jitter_us: args.disk_jitter_us,
        partial_flush_on_crash_ppm: args.disk_partial_flush_ppm,
        torn_write_on_crash_ppm: args.disk_torn_write_ppm,
        io_error_ppm: args.disk_io_error_ppm,
        arm_after_mount: args.disk_arm_after_mount,
        fail_writes_only: args.disk_fail_writes_only,
    };
    let disk_faults = disk_cfg.is_configured().then_some(disk_cfg);

    let sancov_nodes = (!args.sancov_node.is_empty()).then(|| args.sancov_node.clone());
    let sancov_filter = falsim_core::explore::SancovFilter::from_scope_and_nodes(
        args.sancov.as_deref(),
        sancov_nodes,
    )?;

    let time_budget = args.time_budget.map(Duration::from_secs);
    let opts = ExploreSpecOptions {
        mode: args.mode,
        warm_ms: args.warm_ms,
        warm_until_signal: args.warm_until_signal.clone(),
        quiesce_ms: args.quiesce_ms,
        warm_cache: !args.no_warm_cache,
        branches: falsim_core::explore::effective_explore_branches(args.branches, time_budget),
        time_budget,
        sample_ms: args.sample_ms,
        edge_buckets: args.edge_buckets,
        sancov_filter,
        seed: args.seed,
        jobs,
        epoch: args.epoch,
        cpu: resolve_cpu(args.cpu)?,
        clock: resolve_clock(home, &guest, args.clock, args.swcount)?,
        mem_mib_override: args.mem,
        cores_override: args.cores,
        max_virtual_ms_override: args.max_virtual_ms,
        nemesis_enabled: args.nemesis,
        buggify_enabled: args.buggify,
        jitter_ns,
        link_overrides: Vec::new(),
        disk_faults,
        run_all: args.all,
        max_failure_groups: args.max_failure_groups,
        abort_on_systematic_failure: !args.no_abort_systematic,
        strict_properties: args.strict_properties,
        edge_pause_ppm: args.edge_pause_ppm,
        edge_pause_mode: args.edge_pause_mode,
        sched_fuzz_ppm: args.sched_fuzz_ppm,
        record_failure: args.record_failure,
        record_max_groups: args.record_max_groups,
        minimize: args.minimize,
        minimize_max_trials: args.minimize_max_trials,
        minimize_budget: args.minimize_budget.map(Duration::from_secs),
        minimize_out: args.minimize_out.clone(),
        repro_out: args.repro_out.clone(),
        report_html: args.report_html.clone(),
        wall_timeout: args.timeout.map(Duration::from_secs),
        sites_from: args.sites_from.clone(),
        known_probes,
        shard: args.shard,
        report_out: args.report_out.clone(),
        coverage_out: args.coverage_out.clone(),
        corpus_in: args.corpus_in.clone(),
        corpus_out: args.corpus_out.clone(),
        trigger_probes: args.trigger_probes.clone(),
    };

    let print_progress = !args.json;
    let progress_started = Instant::now();
    let mut last_progress = progress_started;
    let mut last_json_progress = progress_started;
    let mut progress_done = 0usize;
    let mut progress_passed = 0usize;
    let mut progress_failed = 0usize;
    let mut progress_errors = 0usize;
    let mut progress_features = 0usize;
    let json_progress = progress == crate::progress::Format::Json;
    let total = ui::branch_total(&opts);
    let mut campaign = ui::Campaign::start(home, &spec_file.name, &args.spec, &opts);
    let explore_result = explore_cluster_spec(
        home,
        &guest,
        &spec_file,
        &spec_dir,
        &spec_source,
        &opts,
        |o| {
            progress_done += 1;
            if o.error.is_some() {
                progress_errors += 1;
            } else if !o.passed {
                progress_failed += 1;
            } else {
                progress_passed += 1;
            }
            progress_features = progress_features.max(o.features);
            if let Some(campaign) = campaign.as_mut() {
                campaign.branch(progress_done, o);
            }
            if json_progress {
                eprintln!("{}", ui::branch_event(progress_done, total, o));
                if progress_done == 1 || last_json_progress.elapsed() >= Duration::from_secs(1) {
                    let elapsed_ms = progress_started.elapsed().as_millis() as u64;
                    let bps = if elapsed_ms > 0 {
                        progress_done as f64 / (elapsed_ms as f64 / 1000.0)
                    } else {
                        0.0
                    };
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "type": "progress",
                            "branches": progress_done,
                            "passed": progress_passed,
                            "failed": progress_failed,
                            "branches_per_sec": bps,
                            "features": progress_features,
                            "elapsed_ms": elapsed_ms,
                        })
                    );
                    last_json_progress = Instant::now();
                }
            } else if print_progress && !o.passed {
                let reason = o
                    .failure_reasons
                    .first()
                    .map_or("failed", String::as_str);
                eprintln!(
                    "  FAIL seed={} schedule={} depth={} at {:.1}ms: {}",
                    o.seed,
                    o.schedule,
                    o.depth,
                    o.cluster_ns as f64 / 1_000_000.0,
                    reason
                );
            }
            if print_progress
                && !json_progress
                && last_progress.elapsed() >= Duration::from_secs(5)
            {
                eprintln!(
                    "  [explore {:.1}s] branches={} failed={} errors={}",
                    progress_started.elapsed().as_secs_f64(),
                    progress_done,
                    progress_failed,
                    progress_errors
                );
                last_progress = Instant::now();
            }
        },
    );
    if let Some(campaign) = campaign.as_mut() {
        campaign.finish(&explore_result);
    }
    let report = explore_result?;
    if json_progress {
        eprintln!(
            "{}",
            serde_json::json!({
                "type": "progress",
                "branches": report.total_branches,
                "passed": report.passed,
                "failed": report.failed,
                "branches_per_sec": report.branches_per_sec,
                "features": report.features,
                "elapsed_ms": report.elapsed_ms,
            })
        );
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_explore_summary(
            home,
            &report,
            args.buggify,
            args.edge_pause_ppm,
            campaign.as_ref().map(ui::Campaign::id),
        );
    }

    Ok(explore_exit_code(
        report.failed + usize::from(report.properties_failed),
        report.errors,
    ))
}

fn cmd_merge_reports(args: ClusterMergeReportsArgs) -> Result<ExitCode> {
    let report = merge_explore_report_files(
        &args.reports,
        &args.coverage,
        args.report_html.as_deref(),
        args.repro_out.as_deref(),
        &args.repro,
    )?;
    if let Some(out) = args.output.as_deref() {
        write_explore_report_atomic(out, &report)?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "merged {} shard report(s) for {} ({} mode, {} workers):",
            args.reports.len(),
            report.name,
            report.mode,
            report.workers,
        );
        println!(
            "  {} branches in {}ms ({:.1} br/s, avg branch {:.1}ms, avg rewind {:.2}ms): {} passed, {} failed",
            report.total_branches,
            report.elapsed_ms,
            report.branches_per_sec,
            report.avg_branch_ms,
            report.avg_rewind_ms,
            report.passed,
            report.failed
        );
        println!(
            "  coverage: {} features at {} points, {} probes reached, {} syscall targets",
            report.features,
            report.points,
            report.probes.len(),
            report.syscall_features
        );
        if let Some(ref out) = args.output {
            println!("  merged report: {}", out.display());
        }
        if let Some(ref path) = report.report_html_path {
            println!("  scorecard: {path}");
        }
        if let Some(ref path) = report.reproducer_path {
            println!("  reproducer: {path}");
        }
    }
    Ok(explore_exit_code(
        report.failed + usize::from(report.properties_failed),
        report.errors,
    ))
}

fn print_explore_summary(
    home: &Home,
    report: &falsim_core::explore::ExploreReport,
    buggify_enabled: bool,
    edge_pause_ppm: u32,
    campaign_id: Option<&str>,
) {
        let warm_str = match &report.warm_until_signal {
            Some(sig) => format!("warm signal {sig:?} ({}ms)", report.warm_ms),
            None => format!("warm {}ms", report.warm_ms),
        };
        let quiesce_str = if report.quiesce_ms > 0 {
            format!(", quiesce {}ms", report.quiesce_ms)
        } else {
            String::new()
        };
        println!(
            "cluster explore {} ({} mode, {} workers, {warm_str}{quiesce_str}, avg boot {:.0}ms):",
            report.name, report.mode, report.workers, report.boot_ms
        );
        if let Some(reason) = &report.aborted_reason {
            println!("  aborted: {reason}");
        }
        println!(
            "  {} branches in {}ms ({:.1} br/s, avg branch {:.1}ms, avg rewind {:.2}ms): {} passed, {} failed",
            report.total_branches,
            report.elapsed_ms,
            report.branches_per_sec,
            report.avg_branch_ms,
            report.avg_rewind_ms,
            report.passed,
            report.failed
        );
        println!(
            "  coverage: {} features at {} points (probes, edges, syscalls), {} corpus entries, {} probes reached, {} syscall targets",
            report.features,
            report.points,
            report.corpus_size,
            report.probes.len(),
            report.syscall_features
        );
        if report.syscalls_dropped > 0 {
            println!(
                "  warning: {} guest syscall coverage insertion(s) dropped because the syscall table reached capacity",
                report.syscalls_dropped
            );
        }
        if let Some(last) = report.growth.last() {
            let half = report
                .growth
                .iter()
                .find(|g| g.features * 2 >= last.features)
                .map_or(0, |g| g.at_ms);
            println!(
                "  growth: half the features by {half}ms, the last new one at {}ms (run {})",
                last.at_ms, last.branches
            );
        }
        if report.sancov.sancov_partial > 0 {
            println!(
                "  warning: {} instrumented module(s) had counters that were not page aligned; \
                 {} edge counters were not counted (link with -Wl,-T,sdk/c/falsim-cov.ld)",
                report.sancov.sancov_partial, report.sancov.sancov_lost
            );
        }
        if report.sancov.modules_full > 0 {
            println!(
                "  warning: {} instrumented module(s) found no room in the coverage region; \
                 their edges were not counted",
                report.sancov.modules_full
            );
        }
        if buggify_enabled && report.buggify_sites == 0 && report.total_branches > 0 {
            println!(
                "  warning: --buggify was enabled, but no guest registered any BUGGIFY site \
                 (build guests with the Falsim C/Rust/Go BUGGIFY macros to inject fault sites)"
            );
        }
        if edge_pause_ppm > 0 && report.edge_pauses == 0 && report.total_branches > 0 {
            println!(
                "  warning: --edge-pause-ppm={} was set, but 0 edge pauses fired \
                 (edge pauses require coverage-instrumented binaries using libvoidstar.so)",
                edge_pause_ppm
            );
        }
        if !report.probes.is_empty() {
            println!("  probes: {}", report.probes.join(", "));
        }
        if !report.max_probes.is_empty() {
            let pairs: Vec<String> = report
                .max_probes
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            println!("  max probes: {}", pairs.join(", "));
        }
        if !report.guidance.is_empty() {
            let pairs: Vec<String> = report
                .guidance
                .iter()
                .map(|(k, g)| {
                    let dir = if g.maximize { "max" } else { "min" };
                    format!("{k}({dir})={}", g.best_value)
                })
                .collect();
            println!("  guidance: {}", pairs.join(", "));
        }
        if !report.properties.is_empty() {
            let prop_fail = report
                .properties
                .values()
                .filter(|p| {
                    falsim_core::scorecard::classify_property(p)
                        == falsim_core::scorecard::PropertyStatus::Fail
                })
                .count();
            println!(
                "  properties: {} tracked ({} failed, {} unmet)",
                report.properties.len(),
                prop_fail,
                report.unmet_properties.len()
            );
            for line in falsim_core::scorecard::format_property_scorecard(&report.properties) {
                println!("{line}");
            }
        }
        if report.edge_pauses > 0 {
            println!("  edge pauses: {}", report.edge_pauses);
        }
        if report.sched_fuzz_events > 0 {
            println!("  sched fuzz events: {}", report.sched_fuzz_events);
        }
        if report.cross_node_pairs > 0
            || report.switch_features > 0
            || report.state_features > 0
            || report.cross_node_state_pairs > 0
        {
            println!(
                "  cluster signals: {} cross-node probe pairs, {} switch topology features, {} state tags, {} cross-node state pairs",
                report.cross_node_pairs,
                report.switch_features,
                report.state_features,
                report.cross_node_state_pairs
            );
        }
        if report.corpus_loaded > 0 || report.corpus_dropped > 0 || report.corpus_out_path.is_some()
        {
            let mut parts = Vec::new();
            if report.corpus_loaded > 0 {
                parts.push(format!("{} seeded", report.corpus_loaded));
            }
            if report.corpus_dropped > 0 {
                parts.push(format!("{} dropped", report.corpus_dropped));
            }
            if let Some(ref path) = report.corpus_out_path {
                parts.push(format!("saved to {path}"));
            }
            println!("  corpus: {}", parts.join(", "));
        }
        if !report.unreached_probes.is_empty() {
            println!("  never reached: {}", report.unreached_probes.join(", "));
        }
        if let Some(ref fail) = report.first_failure {
            let reason = fail
                .failure_reasons
                .first()
                .map_or("failed", String::as_str);
            println!(
                "  first failure after {}ms: seed={} schedule={} depth={} ({:.1}ms): {}",
                fail.at_ms,
                fail.seed,
                fail.schedule,
                fail.depth,
                fail.cluster_ns as f64 / 1_000_000.0,
                reason
            );
            if !fail.lineage.is_empty() {
                let path: Vec<String> = fail
                    .lineage
                    .iter()
                    .map(|s| {
                        let base = format!(
                            "{:.1}ms:{}:{}",
                            s.from_ns as f64 / 1_000_000.0,
                            s.seed,
                            s.schedule
                        );
                        let fault_count = s.faults.len() + s.delayed_faults.len();
                        if fault_count == 0 {
                            base
                        } else {
                            format!("{base}[{fault_count}f]")
                        }
                    })
                    .collect();
                println!("  lineage: {}", path.join(" -> "));
            }
        }
        if let Some(ref min) = report.minimized_failure {
            let status_note = match (min.incomplete, min.error_trials > 0) {
                (true, true) => format!(", incomplete, {} error trial(s)", min.error_trials),
                (true, false) => ", incomplete (budget reached)".to_string(),
                (false, true) => format!(", {} error trial(s)", min.error_trials),
                (false, false) => String::new(),
            };
            let mut_summary = match min.materialized_mutations {
                Some(mat) => format!(
                    "{} -> {} (materialized {} nemesis fault(s) from {} lineage flag(s))",
                    mat,
                    min.minimized_mutations,
                    min.nemesis_materialized_faults,
                    min.original_mutations
                ),
                None => format!("{} -> {}", min.original_mutations, min.minimized_mutations),
            };
            println!(
                "  minimized: steps {} -> {}, mutations {} ({} trials, {}ms{status_note})",
                min.original_steps,
                min.minimized_steps,
                mut_summary,
                min.trials,
                min.elapsed_ms
            );
            if let Some(ref err) = min.error {
                println!("  minimization error (partial reduction preserved): {err}");
            }
            if let Some(ref path) = min.reproducer_path {
                println!("  reproducer: {path}");
            }
            if let Some(ref diff) = min.divergence {
                print_divergence_diff(diff);
            }
        }
        if report.failure_groups.len() > 1 {
            println!("  distinct failure signatures ({}):", report.failure_groups.len());
            for g in &report.failure_groups {
                let rec = g
                    .recorded_run_id
                    .as_deref()
                    .map(|id| format!(" [recorded {id}]"))
                    .unwrap_or_default();
                println!("    {}x {}{rec}", g.count, g.signature);
            }
        }
        if let Some(ref err) = report.first_error {
            let path: Vec<String> = err
                .lineage
                .iter()
                .map(|s| format!("{:.1}ms:{}:{}", s.from_ns as f64 / 1_000_000.0, s.seed, s.schedule))
                .collect();
            println!(
                "  {} run(s) Falsim failed to make; the first: {} (lineage {})",
                report.errors,
                err.error.as_deref().unwrap_or(""),
                path.join(" -> ")
            );
        }
        if let Some(ref id) = report.recorded_run_id {
            println!("  recorded failing run: cluster {id}");
        }
        if report.minimize_ms > 0 || report.record_ms > 0 {
            println!(
                "  phase timings: boot {:.0}ms, explore {}ms, minimize {}ms, record {}ms",
                report.boot_ms, report.elapsed_ms, report.minimize_ms, report.record_ms
            );
        }
        if let Some(ref path) = report.report_html_path {
            println!("  scorecard: {path}");
        }
        if let Some(ref err) = report.report_html_error {
            eprintln!("  warning: failed to write HTML scorecard: {err}");
        }
        if let Some(ui_url) = ui::active_url(home) {
            if let Some(cid) = campaign_id {
                println!("  ui: {ui_url}/explore?campaign={cid}");
            }
            if let Some(ref run_id) = report.recorded_run_id {
                println!("  ui run: {ui_url}/forensics/{run_id}");
            }
        }
}

fn print_divergence_diff(diff: &falsim_core::explore::DivergenceDiff) {
    let earliest = match (&diff.earliest_kind, diff.earliest_ns) {
        (Some(k), Some(ns)) => format!("{k} @ {:.1}ms", ns as f64 / 1e6),
        (Some(k), None) => k.clone(),
        _ => "none".into(),
    };
    let mut notes = Vec::new();
    if !diff.boundary_reached {
        notes.push("fork boundary not reached".to_string());
    }
    if diff.trace_truncated {
        notes.push(format!("truncated: {}", diff.truncated_streams.join(",")));
    }
    let suffix = if notes.is_empty() {
        String::new()
    } else {
        format!(" [{}]", notes.join("; "))
    };
    println!(
        "  divergence from {:.1}ms (earliest: {earliest}){suffix}:",
        diff.fork_at_ns as f64 / 1e6
    );
    if let Some(ref p) = diff.first_probe {
        println!(
            "    probe @ {:.1}ms ({}): pass={} | fail={}",
            p.at_ns as f64 / 1e6,
            p.node,
            p.passing.as_deref().unwrap_or("<none>"),
            p.failing.as_deref().unwrap_or("<none>")
        );
    }
    if let Some(ref n) = diff.first_net_event {
        println!(
            "    network @ {:.1}ms: pass={} | fail={}",
            n.at_ns as f64 / 1e6,
            n.passing.as_deref().unwrap_or("<none>"),
            n.failing.as_deref().unwrap_or("<none>")
        );
    }
    if let Some(ref l) = diff.first_log {
        println!(
            "    log @ {:.1}ms ({} #{}): pass={} | fail={}",
            l.at_ns as f64 / 1e6,
            l.node,
            l.line_index,
            l.passing.as_deref().unwrap_or("<none>"),
            l.failing.as_deref().unwrap_or("<none>")
        );
    }
}

fn explore_exit_code(failed: usize, errors: usize) -> ExitCode {
    if failed > 0 {
        ExitCode::from(exit::DIFFERS)
    } else if errors > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_from_compose(args: ClusterFromComposeArgs) -> Result<ExitCode> {
    let spec = falsim_core::compose::from_compose_file(&args.compose, args.output.as_deref())?;
    if let Some(out) = &args.output {
        eprintln!(
            "wrote Falsim cluster spec ({} node(s)) to {}",
            spec.nodes.len(),
            out.display()
        );
    } else {
        println!("{}", serde_json::to_string_pretty(&spec)?);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_pull(home: &Home, args: ClusterPullArgs) -> Result<ExitCode> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut spec_paths = Vec::new();
    let mut images = Vec::new();

    for target in &args.targets {
        let as_path = PathBuf::from(target);
        let is_spec_file = !target.contains("://")
            && !falsim_core::oci::is_local_oci_ref(target)
            && as_path.is_file()
            && matches!(
                as_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                Some("json" | "yml" | "yaml")
            );
        if is_spec_file {
            spec_paths.push(as_path);
        } else {
            images.push(target.clone());
        }
    }
    let results = pull_targets(home, &spec_paths, &images, &cwd)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "images": results }))?
        );
    } else if results.is_empty() {
        println!("no OCI images referenced");
    } else {
        for item in &results {
            let short_hash = &item.image_hash[..item.image_hash.len().min(12)];
            println!(
                "{:<16} {:<36} {} -> {}",
                item.node,
                item.image,
                short_hash,
                item.erofs_path.display()
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_run(home: &Home, args: ClusterRunArgs) -> Result<ExitCode> {
    let home = &home.with_entry_point(&args.spec)?;
    falsim_vmm::kvm::open()?;
    let guest = Guest::from_env()?;
    let mut spec_file = parse_spec_file(&args.spec)?;
    for path in &args.ebpf {
        spec_file.ebpf.push(load_cli_ebpf_file(path)?);
    }
    let spec_dir = args
        .spec
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let keyframes = if args.no_keyframes {
        Keyframes::Skip
    } else {
        Keyframes::Take
    };
    let echo = !args.quiet && !args.json;
    let opts = build_options(home, &guest, &args.common, keyframes, echo)?;
    let fork_opts = falsim_core::guest_control::ForkRunOptions {
        cache_key: args.fork_cache_key.clone(),
        branches_override: None,
        max_workers: args.fork_workers,
        max_depth: falsim_core::guest_control::DEFAULT_MAX_FORK_DEPTH,
        timeout_ns: None,
        wall_timeout: opts.wall_timeout,
        keyframes,
        echo,
        publish_result_file: true,
        force_record: false,
    };

    let report = if let Some(cached) = falsim_core::guest_control::try_run_fork_tree_for_spec(
        home,
        &fork_opts,
        Some((&spec_file, &spec_dir)),
    )? {
        cached
    } else {
        let session = falsim_core::cluster_session::ClusterSession::start(
            home.clone(),
            &guest,
            &spec_file,
            &spec_dir,
            &opts,
        )?;
        falsim_core::guest_control::run_fork_tree(session, &fork_opts)?
    };

    if report.branches.is_empty()
        && let Some(run) = report.root_run
    {
        if args.json {
            println!("{}", serde_json::to_string_pretty(&run.manifest)?);
        } else {
            print_cluster_summary(home, &run);
        }
        if run.manifest.verdict.failed() {
            return Ok(ExitCode::from(exit::DIFFERS));
        }
        return Ok(ExitCode::SUCCESS);
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "fork run {} ({}/{} passed, cache_hit={}, {:.2}s)",
            report.verdict,
            report.passed_leaves,
            report.total_leaves,
            report.cache_hit,
            report.wall_ms as f64 / 1000.0,
        );
        for b in &report.branches {
            println!(
                "  [{}] {} -> {} ({:.2}s){}",
                b.index,
                b.branch,
                b.verdict,
                b.wall_ms as f64 / 1000.0,
                b.error
                    .as_deref()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default(),
            );
        }
    }
    if report.verdict != "passed" {
        return Ok(ExitCode::from(exit::DIFFERS));
    }
    Ok(ExitCode::SUCCESS)
}

fn collect_leaf_branches<'a>(
    branches: &'a [falsim_core::guest_control::ForkBranchResult],
    out: &mut Vec<&'a falsim_core::guest_control::ForkBranchResult>,
) {
    for b in branches {
        if b.children.is_empty() {
            out.push(b);
        } else {
            collect_leaf_branches(&b.children, out);
        }
    }
}

fn is_valid_xml_1_0_char(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if is_valid_xml_1_0_char(c) => out.push(c),
            // Drop XML 1.0 forbidden control characters (e.g. ANSI ESC 0x1B).
            _ => {}
        }
    }
    out
}

fn format_branch_label(branch: &serde_json::Value, index: usize) -> String {
    if let Some(s) = branch.as_str() {
        return s.to_string();
    }
    if let Some(obj) = branch.as_object() {
        for key in ["title", "name", "test", "id"] {
            if let Some(s) = obj.get(key).and_then(serde_json::Value::as_str) {
                return s.to_string();
            }
        }
    }
    format!("branch-{index}")
}

fn render_junit_xml(
    suite_name: &str,
    report: &falsim_core::guest_control::ForkRunReport,
    root_error: Option<&str>,
) -> String {
    let mut leaves = Vec::new();
    collect_leaf_branches(&report.branches, &mut leaves);
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let tests = if leaves.is_empty() {
        report.total_leaves
    } else {
        leaves.len()
    };
    let failures = report.failed_leaves;
    let total_secs = report.wall_ms as f64 / 1000.0;
    xml.push_str(&format!(
        "<testsuite name=\"{}\" tests=\"{tests}\" failures=\"{failures}\" time=\"{total_secs:.3}\">\n",
        xml_escape(suite_name),
    ));
    if leaves.is_empty() {
        let passed = report.verdict == "passed";
        xml.push_str(&format!(
            "  <testcase classname=\"{}\" name=\"{}\" time=\"{total_secs:.3}\"",
            xml_escape(suite_name),
            xml_escape(suite_name),
        ));
        if passed {
            xml.push_str("/>\n");
        } else {
            let msg = root_error.unwrap_or("cluster test failed");
            xml.push_str(&format!(
                ">\n    <failure message=\"{}\"/>\n  </testcase>\n",
                xml_escape(msg),
            ));
        }
    } else {
        for leaf in leaves {
            let label = format_branch_label(&leaf.branch, leaf.index);
            let secs = leaf.wall_ms as f64 / 1000.0;
            xml.push_str(&format!(
                "  <testcase classname=\"{}\" name=\"{}\" time=\"{secs:.3}\"",
                xml_escape(suite_name),
                xml_escape(&label),
            ));
            if leaf.verdict == "passed" {
                xml.push_str("/>\n");
            } else {
                let msg = leaf.error.as_deref().unwrap_or("test failed");
                let detail = if leaf.driver_logs.is_empty() {
                    String::new()
                } else {
                    leaf.driver_logs.join("\n")
                };
                xml.push_str(&format!(
                    ">\n    <failure message=\"{}\">{}</failure>\n  </testcase>\n",
                    xml_escape(msg),
                    xml_escape(&detail),
                ));
            }
        }
    }
    xml.push_str("</testsuite>\n");
    xml
}

fn write_junit_xml(
    path: &std::path::Path,
    suite_name: &str,
    report: &falsim_core::guest_control::ForkRunReport,
    root_error: Option<&str>,
) -> Result<()> {
    let xml = render_junit_xml(suite_name, report, root_error);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    falsim_core::image::write_atomic(path, xml.as_bytes())
        .with_context(|| format!("writing JUnit XML atomically to {}", path.display()))
}

fn apply_replay_failures_recursive(
    branches: &mut [falsim_core::guest_control::ForkBranchResult],
    failures_by_cluster: &std::collections::HashMap<String, String>,
) -> (usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;
    for branch in branches {
        if branch.children.is_empty() {
            if let Some(ref id) = branch.cluster_id
                && let Some(msg) = failures_by_cluster.get(id)
            {
                branch.verdict = "failed".to_string();
                branch.error = Some(match &branch.error {
                    Some(prev) => format!("{prev}; {msg}"),
                    None => msg.clone(),
                });
            }
            if branch.verdict == "passed" {
                passed += 1;
            } else {
                failed += 1;
            }
        } else {
            let (child_passed, child_failed) =
                apply_replay_failures_recursive(&mut branch.children, failures_by_cluster);
            if child_failed > 0 {
                branch.verdict = "failed".to_string();
            }
            passed += child_passed;
            failed += child_failed;
        }
    }
    (passed, failed)
}

fn apply_replay_failures_to_report(
    report: &mut falsim_core::guest_control::ForkRunReport,
    failures_by_cluster: &std::collections::HashMap<String, String>,
) -> Option<String> {
    if failures_by_cluster.is_empty() {
        return None;
    }
    let mut root_err: Option<String> = None;
    if report.branches.is_empty() {
        if let Some(ref id) = report.root_cluster_id
            && let Some(msg) = failures_by_cluster.get(id)
        {
            report.verdict = "failed".to_string();
            report.passed_leaves = 0;
            report.failed_leaves = report.total_leaves.max(1);
            root_err = Some(msg.clone());
        }
    } else {
        let (passed, failed) =
            apply_replay_failures_recursive(&mut report.branches, failures_by_cluster);
        report.passed_leaves = passed;
        report.failed_leaves = failed;
        if failed > 0 {
            report.verdict = "failed".to_string();
        }
    }
    if report.verdict == "passed" {
        report.verdict = "failed".to_string();
        report.failed_leaves = report.failed_leaves.max(1);
        report.passed_leaves = report.total_leaves.saturating_sub(report.failed_leaves);
        root_err = failures_by_cluster.values().next().cloned();
    }
    root_err
}

pub(crate) fn cmd_test(home: &Home, args: ClusterTestArgs) -> Result<ExitCode> {
    let home = &home.with_entry_point(&args.spec)?;
    falsim_vmm::kvm::open()?;
    let guest = Guest::from_env()?;
    let mut spec_file = parse_spec_file(&args.spec)?;
    for path in &args.ebpf {
        spec_file.ebpf.push(load_cli_ebpf_file(path)?);
    }
    if let Some(ref filter) = args.filter {
        let env_entry = format!("FALSIM_TEST_FILTER={filter}");
        let mut injected = false;
        for node in &mut spec_file.nodes {
            if node
                .role
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("driver"))
            {
                node.env.retain(|e| !e.starts_with("FALSIM_TEST_FILTER="));
                node.env.push(env_entry.clone());
                injected = true;
            }
        }
        if !injected && let Some(first) = spec_file.nodes.first_mut() {
            first.env.retain(|e| !e.starts_with("FALSIM_TEST_FILTER="));
            first.env.push(env_entry);
        }
    }
    let spec_dir = args
        .spec
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let verify_mode = args.verify_replay;
    let env_bool = |name: &str| -> Option<bool> {
        match std::env::var(name).ok()?.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Some(true),
            "0" | "false" | "no" => Some(false),
            _ => None,
        }
    };
    let env_u64 = |name: &str| -> Result<Option<u64>> {
        match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => Ok(Some(
                v.trim()
                    .parse::<u64>()
                    .with_context(|| format!("invalid {name}={v:?}"))?,
            )),
            _ => Ok(None),
        }
    };
    let keyframes = if args.no_keyframes {
        if matches!(verify_mode, Some(MachineArg::Every | MachineArg::Last)) {
            bail!("--no-keyframes cannot be combined with --verify-replay every/last");
        }
        Keyframes::Skip
    } else if matches!(verify_mode, Some(MachineArg::Every | MachineArg::Last)) {
        Keyframes::Take
    } else if env_bool("FALSIM_KEYFRAMES") == Some(false) {
        Keyframes::Skip
    } else {
        Keyframes::Take
    };
    let echo = !args.quiet && !args.json;
    let mut common = args.common;
    if common.seed.is_none() {
        common.seed = env_u64("FALSIM_SEED")?;
    }
    if common.schedule.is_none() {
        common.schedule = env_u64("FALSIM_SCHEDULE")?;
    }
    if !common.nemesis && env_bool("FALSIM_NEMESIS") == Some(true) {
        common.nemesis = true;
    }
    if !common.buggify && env_bool("FALSIM_BUGGIFY") == Some(true) {
        common.buggify = true;
    }
    if common.clock.is_none()
        && let Ok(raw) = std::env::var("FALSIM_CLOCK")
    {
        common.clock = match raw.trim().to_ascii_lowercase().as_str() {
            "exits" => Some(ClockArg::Exits),
            "branches" => Some(ClockArg::Branches),
            "" => None,
            other => bail!("invalid FALSIM_CLOCK={other:?}"),
        };
    }
    let mut opts = build_options(home, &guest, &common, keyframes, echo)?;
    if let Some(from_ms) = env_u64("FALSIM_FAULT_FROM_MS")? {
        opts.fault_window_from_ns = from_ms.saturating_mul(1_000_000);
    }
    if let Some(until_ms) = env_u64("FALSIM_FAULT_UNTIL_MS")? {
        opts.fault_window_until_ns = until_ms.saturating_mul(1_000_000);
    }

    let branches_override = if args.branches.is_empty() {
        None
    } else {
        let mut parsed = Vec::with_capacity(args.branches.len());
        for raw in &args.branches {
            let val: serde_json::Value = serde_json::from_str(raw)
                .unwrap_or_else(|_| serde_json::Value::String(raw.clone()));
            parsed.push(val);
        }
        Some(parsed)
    };

    let spec_source = serde_json::to_string(&spec_file)?;
    let prepared = falsim_core::cluster::prepare_cluster(
        home,
        &guest,
        &spec_file,
        &spec_dir,
        &spec_source,
        &opts,
    )?;

    let cache_key = if args.cache || args.cache_key.is_some() {
        falsim_core::cluster::test_cache_identity(
            &spec_file,
            &prepared,
            keyframes,
            args.cache_key.as_deref(),
        )
    } else {
        None
    };

    let fork_opts = falsim_core::guest_control::ForkRunOptions {
        cache_key,
        branches_override,
        max_workers: args.workers,
        max_depth: falsim_core::guest_control::DEFAULT_MAX_FORK_DEPTH,
        timeout_ns: None,
        wall_timeout: opts.wall_timeout,
        keyframes,
        echo,
        publish_result_file: false,
        force_record: verify_mode.is_some(),
    };

    let mut report = if let Some(cached) = falsim_core::guest_control::try_run_fork_tree_for_spec(
        home,
        &fork_opts,
        Some((&spec_file, &spec_dir)),
    )? {
        cached
    } else {
        let session = falsim_core::cluster_session::ClusterSession::start_prepared(
            home.clone(),
            prepared,
            keyframes,
            echo,
        )?;
        falsim_core::guest_control::run_fork_tree(session, &fork_opts)?
    };

    // Run replay verification BEFORE publishing JUnit XML or JSON/text output
    // so replay failures are reflected accurately in every artifact.
    let mut replay_failures: Vec<String> = Vec::new();
    let mut replay_failures_by_cluster: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    if let Some(mode) = verify_mode {
        let mut ids: Vec<String> = Vec::new();
        let mut leaves = Vec::new();
        collect_leaf_branches(&report.branches, &mut leaves);
        for leaf in leaves {
            if let Some(ref id) = leaf.cluster_id {
                ids.push(id.clone());
            }
        }
        if ids.is_empty()
            && let Some(ref id) = report.root_cluster_id
        {
            ids.push(id.clone());
        }
        for id in ids {
            let err_msg = match ClusterRun::find(home, &id) {
                Err(e) => Some(format!("cluster {id} failed to open for replay: {e:#}")),
                Ok(run) => match run.replay(home, mode.into()) {
                    Err(e) => Some(format!("cluster {id} replay errored: {e:#}")),
                    Ok(replayed) if !replayed.identical => {
                        Some(format!("cluster {id} diverged on replay"))
                    }
                    Ok(_) => None,
                },
            };
            if let Some(msg) = err_msg {
                replay_failures.push(msg.clone());
                replay_failures_by_cluster.insert(id, msg);
            }
        }
    }
    let root_replay_err = apply_replay_failures_to_report(&mut report, &replay_failures_by_cluster);
    falsim_core::guest_control::publish_fork_tree_result_file(&report)?;

    let suite_name = if !spec_file.name.is_empty() {
        spec_file.name.as_str()
    } else {
        args.spec
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("falsim-test")
    };
    if let Some(ref junit_path) = args.junit {
        write_junit_xml(junit_path, suite_name, &report, root_replay_err.as_deref())?;
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let mut leaves = Vec::new();
        collect_leaf_branches(&report.branches, &mut leaves);
        println!(
            "test {} ({}/{} passed, cache_hit={}, {:.2}s)",
            report.verdict,
            report.passed_leaves,
            report.total_leaves,
            report.cache_hit,
            report.wall_ms as f64 / 1000.0,
        );
        for leaf in leaves {
            let label = format_branch_label(&leaf.branch, leaf.index);
            println!(
                "  [{}] {} ({:.2}s){}",
                if leaf.verdict == "passed" {
                    "PASS"
                } else {
                    "FAIL"
                },
                label,
                leaf.wall_ms as f64 / 1000.0,
                leaf.error
                    .as_deref()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default(),
            );
            if leaf.verdict != "passed" && !leaf.driver_logs.is_empty() {
                for line in leaf.driver_logs.iter().rev().take(10).rev() {
                    println!("      {line}");
                }
            }
        }
        for rf in &replay_failures {
            eprintln!("replay verification failed: {rf}");
        }
    }

    if report.verdict != "passed" || !replay_failures.is_empty() {
        return Ok(ExitCode::from(exit::DIFFERS));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_replay(home: &Home, args: ClusterReplayArgs) -> Result<ExitCode> {
    falsim_vmm::kvm::open()?;
    let run = ClusterRun::find(home, &args.cluster)?;
    let replayed = run.replay(home, args.machine.into())?;

    if args.json {
        let out = serde_json::json!({
            "cluster": run.manifest.id.as_str(),
            "identical": replayed.identical,
            "total_events": replayed.total_events,
            "net_events": replayed.net_events,
            "keyframes_compared": replayed.keyframes_compared,
            "node_diffs": replayed.node_diffs,
            "net_diff": replayed.net_diff,
            "machine_diff": replayed.machine_diff,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if replayed.identical {
        println!(
            "identical to the recording: {} nodes, {} trace records, {} network events, {} cluster keyframe(s) matched",
            run.manifest.nodes.len(),
            replayed.total_events,
            replayed.net_events,
            replayed.keyframes_compared,
        );
    } else {
        let paint = color::stderr();
        eprintln!(
            "{} replay of cluster {} diverged:",
            paint.prefix(),
            run.manifest.id
        );
        for d in &replayed.node_diffs {
            eprintln!("  - {d}");
        }
        if let Some(d) = &replayed.net_diff {
            eprintln!("  - {d}");
        }
        if let Some(d) = &replayed.machine_diff {
            eprintln!("  - {d}");
        }
        return Ok(ExitCode::from(exit::DIFFERS));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_replay_repro(home: &Home, args: ClusterReplayReproArgs) -> Result<ExitCode> {
    falsim_vmm::kvm::open()?;
    let guest = Guest::from_env()?;
    let repro = falsim_core::explore::MinimizedReproducer::load(&args.path)?;
    let report = falsim_core::explore::replay_minimized_reproducer_with_record(
        home,
        &guest,
        &repro,
        args.timeout.map(Duration::from_secs),
        args.record,
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let status = if report.reproduced {
            "REPRODUCED"
        } else if report.passed {
            "PASSED (did not reproduce expected failure)"
        } else {
            "DIFFERENT FAILURE"
        };
        println!(
            "reproducer {} ({}): {status} at {:.1}ms VT (wall {}ms)",
            args.path.display(),
            report.name,
            report.cluster_ns as f64 / 1_000_000.0,
            report.wall_ms,
        );
        for r in &report.failure_reasons {
            println!("  reason: {r}");
        }
        if let Some(id) = &report.recorded_run_id {
            println!("  recorded: {id} (inspect with `falsim cluster show {id}` or `falsim cluster replay {id}`)");
            if let Some(ui_url) = ui::active_url(home) {
                println!("  ui: {ui_url}/forensics/{id}");
            }
        }
    }
    if report.reproduced {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(exit::DIFFERS))
    }
}

fn cmd_minimize(home: &Home, args: ClusterMinimizeArgs) -> Result<ExitCode> {
    falsim_vmm::kvm::open()?;
    let guest = Guest::from_env()?;
    let repro = falsim_core::explore::MinimizedReproducer::load(&args.path)?;
    let default_jobs = falsim_core::explore::default_explore_jobs(repro.spec.nodes.len());
    let jobs = args.jobs.unwrap_or(default_jobs).max(1);
    let print_progress = !args.json;
    let mut last_progress = Instant::now();
    let report = falsim_core::explore::minimize_reproducer_artifact_with_progress(
        home,
        &guest,
        &repro,
        jobs,
        args.max_trials,
        args.timeout.map(Duration::from_secs),
        args.out.as_deref(),
        args.record,
        |p| {
            if print_progress && last_progress.elapsed() >= Duration::from_secs(5) {
                eprintln!(
                    "  [minimize {:.1}s] trials={} steps={} mutations={}",
                    p.elapsed_ms as f64 / 1000.0,
                    p.trials,
                    p.best_steps,
                    p.best_mutations
                );
                last_progress = Instant::now();
            }
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let status = if report.incomplete {
            " (incomplete)"
        } else {
            ""
        };
        println!(
            "minimized {} ({}) in {}ms ({} trials, {} errors{status}):",
            args.path.display(),
            report.name,
            report.elapsed_ms,
            report.trials,
            report.error_trials,
        );
        let mut_summary = match report.materialized_mutations {
            Some(mat) => format!(
                "{} -> {} (materialized {} nemesis fault(s) from {} lineage flag(s))",
                mat,
                report.minimized_mutations,
                report.nemesis_materialized_faults,
                report.original_mutations
            ),
            None => format!(
                "{} -> {} (materialized {} nemesis faults)",
                report.original_mutations,
                report.minimized_mutations,
                report.nemesis_materialized_faults
            ),
        };
        println!(
            "  steps: {} -> {}, mutations: {}",
            report.original_steps, report.minimized_steps, mut_summary,
        );
        if let Some(ref diff) = report.divergence {
            print_divergence_diff(diff);
        }
        if let Some(path) = &report.reproducer_path {
            println!("  wrote: {path}");
        }
        if let Some(id) = &report.recorded_run_id {
            println!("  recorded: {id}");
            if let Some(ui_url) = ui::active_url(home) {
                println!("  ui: {ui_url}/forensics/{id}");
            }
        }
        if let Some(err) = &report.error {
            eprintln!("  warning: {err}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_fork(home: &Home, args: ClusterForkArgs) -> Result<ExitCode> {
    falsim_vmm::kvm::open()?;
    let parent = ClusterRun::find(home, &args.cluster)?;
    let keyframes = if args.no_keyframes {
        Keyframes::Skip
    } else {
        Keyframes::Take
    };
    let forked = parent.fork(
        home,
        args.at_ms,
        args.schedule,
        args.seed,
        keyframes,
        !args.quiet,
    )?;
    print_cluster_summary(home, &forked);
    if forked.manifest.verdict.failed() {
        return Ok(ExitCode::from(exit::DIFFERS));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_ls(home: &Home, args: ClusterLsArgs) -> Result<ExitCode> {
    let runs = ClusterRun::list(home)?;
    for run in &runs {
        if args.json {
            println!("{}", serde_json::to_string(&run.manifest)?);
        } else {
            let status = verdict_tag(&run.manifest.verdict);
            let nodes = run.manifest.nodes.len();
            let ms = run
                .manifest
                .outcome
                .as_ref()
                .map_or(0.0, |o| o.cluster_ns as f64 / 1_000_000.0);
            println!(
                "{}  {:<20}  {:<10}  {} nodes  {:>8.1}ms  sched={}",
                run.manifest.id, run.manifest.name, status, nodes, ms, run.manifest.schedule
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_show(home: &Home, args: ClusterShowArgs) -> Result<ExitCode> {
    let run = ClusterRun::find(home, &args.cluster)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&run.manifest)?);
        return Ok(ExitCode::SUCCESS);
    }
    print_cluster_summary(home, &run);
    Ok(ExitCode::SUCCESS)
}

fn cmd_net(home: &Home, args: ClusterNetArgs) -> Result<ExitCode> {
    let run = ClusterRun::find(home, &args.cluster)?;
    let events = run.net_events()?;
    let names: Vec<String> = run.manifest.nodes.iter().map(|n| n.name.clone()).collect();
    let idx_map = node_index_map(&run.manifest);
    let filter_node = match &args.node {
        Some(name) => {
            let &i = idx_map.get(name).with_context(|| {
                format!(
                    "cluster {} has no node {name:?} (nodes: {})",
                    run.manifest.id,
                    names.join(", ")
                )
            })?;
            Some(i)
        }
        None => None,
    };
    let from_ns = args.from_ms.map_or(0, |ms| ms.saturating_mul(1_000_000));
    let to_ns = args
        .to_ms
        .map_or(u64::MAX, |ms| ms.saturating_mul(1_000_000));

    for ev in &events {
        let ns = net_event_ns(ev);
        if ns < from_ns || ns > to_ns {
            continue;
        }
        if args.drops && !matches!(ev, NetEvent::Drop { .. }) {
            continue;
        }
        if args.faults && matches!(ev, NetEvent::Tx { .. } | NetEvent::Deliver { .. }) {
            continue;
        }
        if let Some(target) = filter_node
            && !net_event_involves(ev, target)
        {
            continue;
        }
        if args.json {
            println!("{}", serde_json::to_string(ev)?);
        } else {
            println!("{}", format_net_event(ev, &names));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_logs(home: &Home, args: ClusterLogsArgs) -> Result<ExitCode> {
    let run = ClusterRun::find(home, &args.cluster)?;
    let selected_node = args.node.as_deref().or(args.node_pos.as_deref());
    let target_nodes: Vec<String> = match selected_node {
        Some(name) => vec![name.to_string()],
        None => run.manifest.nodes.iter().map(|n| n.name.clone()).collect(),
    };
    let multi = target_nodes.len() > 1;
    if args.json {
        let mut out = serde_json::Map::new();
        for name in &target_nodes {
            let node_run = run.node_run(name)?;
            let mut lines = Vec::new();
            node_run.output_lines(args.step, &mut |line| {
                lines.push(line.text.to_string());
            })?;
            let next_offset = lines.len();
            let start = args.since.min(next_offset);
            let mut slice = lines[start..].to_vec();
            if let Some(t) = args.tail
                && slice.len() > t
            {
                slice = slice[slice.len() - t..].to_vec();
            }
            if !multi {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "node": name,
                        "lines": slice,
                        "next_offset": next_offset,
                    }))?
                );
                return Ok(ExitCode::SUCCESS);
            }
            out.insert(
                name.clone(),
                serde_json::json!({
                    "lines": slice,
                    "next_offset": next_offset,
                }),
            );
        }
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(ExitCode::SUCCESS);
    }
    for name in &target_nodes {
        let node_run = run.node_run(name)?;
        let mut lines = Vec::new();
        node_run.output_lines(args.step, &mut |line| {
            lines.push(line.text.to_string());
        })?;
        let start = args.since.min(lines.len());
        let mut slice = &lines[start..];
        if let Some(t) = args.tail
            && slice.len() > t
        {
            slice = &slice[slice.len() - t..];
        }
        for line in slice {
            if multi {
                println!("[{name}] {line}");
            } else {
                println!("{line}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_pcap(home: &Home, args: ClusterPcapArgs) -> Result<ExitCode> {
    falsim_vmm::kvm::open()?;
    let run = ClusterRun::find(home, &args.cluster)?;
    let to_stdout = args.output.as_os_str() == "-";
    let stats = if to_stdout {
        let stdout = std::io::stdout();
        let mut out = std::io::BufWriter::new(stdout.lock());
        run.export_pcap(
            home,
            &mut out,
            args.from_ms,
            args.to_ms,
            args.node.as_deref(),
        )?
    } else {
        let file = std::fs::File::create(&args.output)
            .with_context(|| format!("creating {}", args.output.display()))?;
        let mut out = std::io::BufWriter::new(file);
        run.export_pcap(
            home,
            &mut out,
            args.from_ms,
            args.to_ms,
            args.node.as_deref(),
        )?
    };
    if !to_stdout {
        eprintln!(
            "wrote {} ({} packets, {} bytes, {:.3}ms..{:.3}ms)",
            args.output.display(),
            stats.packets,
            stats.bytes,
            stats.from_ns as f64 / 1_000_000.0,
            stats.to_ns as f64 / 1_000_000.0,
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_video(home: &Home, args: ClusterVideoArgs) -> Result<ExitCode> {
    falsim_vmm::kvm::open()?;
    let run = ClusterRun::find(home, &args.cluster)?;
    let opts = VideoExportOptions {
        fps: args.fps,
        from_ms: args.from_ms,
        to_ms: args.to_ms,
        timestamp_overlay: args.timestamp,
        input_overlay: args.show_input,
    };
    let stats = run.export_video(home, &args.node, &args.output, &opts)?;
    eprintln!(
        "wrote {} ({}x{}, {} frames @ {} fps, {} non-blank, {:.3}ms..{:.3}ms)",
        args.output.display(),
        stats.width,
        stats.height,
        stats.frames,
        stats.fps,
        stats.non_blank_frames,
        stats.from_ns as f64 / 1_000_000.0,
        stats.to_ns as f64 / 1_000_000.0,
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_frames(home: &Home, args: ClusterFramesArgs) -> Result<ExitCode> {
    falsim_vmm::kvm::open()?;
    let run = ClusterRun::find(home, &args.cluster)?;
    let stats = run.export_frame_strip(home, &args.node, args.fps, args.max_width, !args.no_input)?;
    if args.json {
        println!("{}", serde_json::to_string(&stats)?);
    } else {
        eprintln!(
            "wrote {} ({}x{} WebP, {} samples, {} unique frames, {:.1} KiB @ {} fps)",
            stats.dir.display(),
            stats.width,
            stats.height,
            stats.samples,
            stats.unique_frames,
            stats.total_bytes as f64 / 1024.0,
            stats.fps,
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_inspect(home: &Home, args: ClusterInspectArgs) -> Result<ExitCode> {
    use std::io::Write as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    falsim_vmm::kvm::open()?;
    let specs: Vec<falsim_core::forward::ForwardSpec> = args
        .forwards
        .iter()
        .map(|s| falsim_core::forward::ForwardSpec::parse(s))
        .collect::<Result<Vec<_>>>()?;

    let run = ClusterRun::find(home, &args.cluster)?;
    let (mut cluster, mut bridge, ready) = run.prepare_forward_with_options(
        home,
        args.at_ms,
        None,
        args.bind,
        &specs,
        args.keep_alive,
    )?;

    if args.json {
        println!("{}", serde_json::to_string(&ready)?);
        std::io::stdout().flush()?;
    } else {
        eprintln!(
            "read-only fork of cluster {} ({}) at {}ms VT (Ctrl-C to stop):",
            run.manifest.id, run.manifest.name, ready.at_ms
        );
        for f in &ready.forwards {
            eprintln!(
                "  {}:{}  ->  {} ({}:{})",
                f.host, f.host_port, f.node, f.guest_ip, f.guest_port
            );
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    if args.exit_on_stdin_eof {
        let stop_stdin = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let mut stdin = std::io::stdin().lock();
            loop {
                match std::io::Read::read(&mut stdin, &mut buf) {
                    Ok(0) | Err(_) => {
                        stop_stdin.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });
    }

    falsim_core::forward::run_forward_loop(&mut cluster, &mut bridge, stop)?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_remove(home: &Home, args: ClusterRemoveArgs) -> Result<ExitCode> {
    let removed = ClusterRun::remove_many(home, &args.clusters)?;
    for id in &removed {
        println!("removed cluster {id}");
    }
    if !removed.is_empty() {
        eprintln!(
            "{} `falsim gc` removes the pages and images no run uses any more",
            color::stderr().prefix()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_prune(home: &Home, args: ClusterPruneArgs) -> Result<ExitCode> {
    let older_than = args
        .older_than
        .as_deref()
        .map(parse_prune_duration)
        .transpose()?;
    let filter = ClusterPruneFilter {
        older_than,
        keep: args.keep,
        name: args.name,
        verdict: args.verdict.map(Into::into),
        invalid: args.invalid,
    };
    let report = prune_clusters(home, &filter, args.dry_run)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }
    let verb = if args.dry_run {
        "would remove"
    } else {
        "removed"
    };
    for item in &report.removed {
        let label = item
            .name
            .as_deref()
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        println!(
            "{verb} {}{} ({}): {}",
            item.id,
            label,
            crate::show::size(item.bytes),
            item.reason
        );
    }
    for skipped in &report.skipped_newer {
        eprintln!(
            "{} skipped {} (newer format; upgrade falsim): {}",
            color::stderr().prefix(),
            skipped.id,
            skipped.reason
        );
    }
    if report.removed.is_empty() {
        eprintln!(
            "{} no recorded clusters matched prune criteria",
            color::stderr().prefix()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let summary_verb = if args.dry_run { "would free" } else { "freed" };
    println!(
        "{summary_verb} {} across {} cluster(s)",
        crate::show::size(report.bytes),
        report.removed.len()
    );
    if !args.dry_run {
        eprintln!(
            "{} `falsim gc` removes the pages and images no run uses any more",
            color::stderr().prefix()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn net_event_ns(ev: &NetEvent) -> u64 {
    match ev {
        NetEvent::Tx { ns, .. }
        | NetEvent::Deliver { ns, .. }
        | NetEvent::Drop { ns, .. }
        | NetEvent::Duplicate { ns, .. }
        | NetEvent::Partition { ns, .. }
        | NetEvent::Heal { ns }
        | NetEvent::NodeCrash { ns, .. }
        | NetEvent::NodeRestart { ns, .. }
        | NetEvent::NodeReplace { ns, .. }
        | NetEvent::LinkUpdated { ns, .. }
        | NetEvent::Clog { ns, .. }
        | NetEvent::Unclog { ns, .. }
        | NetEvent::NodePause { ns, .. }
        | NetEvent::NodeResume { ns, .. }
        | NetEvent::ClockStep { ns, .. }
        | NetEvent::ClockDrift { ns, .. }
        | NetEvent::NemesisToggled { ns, .. }
        | NetEvent::BuggifyToggled { ns, .. }
        | NetEvent::DiskPowerLoss { ns, .. }
        | NetEvent::DiskStall { ns, .. }
        | NetEvent::DiskUnstall { ns, .. }
        | NetEvent::DiskError { ns, .. } => *ns,
    }
}

fn net_event_involves(ev: &NetEvent, node: usize) -> bool {
    match ev {
        NetEvent::Tx { src, .. } => *src == node,
        NetEvent::Deliver { src, dst, .. }
        | NetEvent::Drop { src, dst, .. }
        | NetEvent::Duplicate { src, dst, .. } => *src == node || *dst == node,
        NetEvent::LinkUpdated { from, to, .. } => *from == node || *to == node,
        NetEvent::Clog { from, to, .. } | NetEvent::Unclog { from, to, .. } => {
            from.is_none_or(|f| f == node) || to.is_some_and(|t| t == node)
        }
        NetEvent::NodeCrash { node: n, .. }
        | NetEvent::NodeRestart { node: n, .. }
        | NetEvent::NodeReplace { node: n, .. }
        | NetEvent::NodePause { node: n, .. }
        | NetEvent::NodeResume { node: n, .. }
        | NetEvent::ClockStep { node: n, .. }
        | NetEvent::ClockDrift { node: n, .. }
        | NetEvent::DiskPowerLoss { node: n, .. }
        | NetEvent::DiskStall { node: n, .. }
        | NetEvent::DiskUnstall { node: n, .. }
        | NetEvent::DiskError { node: n, .. } => *n == node,
        NetEvent::Partition { .. }
        | NetEvent::Heal { .. }
        | NetEvent::NemesisToggled { .. }
        | NetEvent::BuggifyToggled { .. } => true,
    }
}

fn verdict_tag(v: &ClusterVerdict) -> String {
    match v {
        ClusterVerdict::Unfinished => "unfinished".into(),
        ClusterVerdict::Passed => "passed".into(),
        ClusterVerdict::Failed { .. } => "FAILED".into(),
    }
}

fn print_cluster_summary(home: &Home, run: &ClusterRun) {
    let m = &run.manifest;
    println!("cluster {} ({})", m.id, m.name);
    println!(
        "  verdict: {}  seed={}  schedule={}  stop_when={}",
        verdict_tag(&m.verdict),
        m.seed,
        m.schedule,
        m.stop_when
    );
    if let Some(br) = &m.explore_branch {
        println!(
            "  branch:  seed={}  schedule={}  depth={}",
            br.seed, br.schedule, br.depth
        );
    }
    if let Some(o) = &m.outcome {
        println!(
            "  virtual: {:.3}ms  wall: {}ms  stop: {}  frames: {} tx / {} delivered / {} dropped / {} dup",
            o.cluster_ns as f64 / 1_000_000.0,
            o.wall_ms,
            o.stop,
            o.tx_frames,
            o.delivered_frames,
            o.dropped_frames,
            o.duplicated_frames
        );
        if o.partitions > 0 || o.crashes > 0 || o.restarts > 0 {
            println!(
                "  faults:  {} partitions, {} crashes, {} restarts",
                o.partitions, o.crashes, o.restarts
            );
        }
        println!("  nodes:");
        for (nm, nr) in m.nodes.iter().zip(&o.nodes) {
            let state = if let Some(raw) = nr.status {
                match falsim_trace::ending::ExitStatus::from_wait(raw) {
                    falsim_trace::ending::ExitStatus::Code(c) => format!("exited:{c}"),
                    falsim_trace::ending::ExitStatus::Signal { signo, .. } => {
                        format!("signal:{signo}")
                    }
                }
            } else {
                "running".to_string()
            };
            println!(
                "    {:<12} {:<15} {:<8} {:>7} steps {:>9.2}ms  boots={}  {state}",
                nm.name,
                nm.ip,
                nm.role,
                nr.steps,
                nr.local_ns as f64 / 1_000_000.0,
                nr.boot_count,
            );
        }
    }
    if let ClusterVerdict::Failed { reasons } = &m.verdict {
        println!("  failures:");
        for r in reasons {
            println!("    - {r}");
        }
    }
    if !m.probes.is_empty() {
        let items: Vec<String> = m
            .probes
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        println!("  probes:  {}", items.join(", "));
    }
    if let Some(hash) = &m.trace_hash {
        println!("  trace:   {}", &hash[..12.min(hash.len())]);
    }
    if let Some(ui_url) = ui::active_url(home) {
        println!("  ui:      {ui_url}/forensics/{}", m.id);
    }
}

/// Resolves either a single-node `Run` (when `node` is `None`) or one node's
/// `Run` view inside a multi-node `ClusterRun` (when `node` is `Some(name)`).
pub(crate) fn resolve_run_or_node(
    home: &Home,
    query: &str,
    node: Option<&str>,
) -> Result<falsim_core::Run> {
    if let Some(name) = node {
        let cluster = ClusterRun::find(home, query)?;
        cluster.node_run(name)
    } else {
        falsim_core::Run::find(home, query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explore_exit_code_fails_on_engine_errors() {
        assert_eq!(format!("{:?}", explore_exit_code(0, 0)), format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(
            format!("{:?}", explore_exit_code(0, 1)),
            format!("{:?}", ExitCode::FAILURE)
        );
        assert_eq!(
            format!("{:?}", explore_exit_code(1, 0)),
            format!("{:?}", ExitCode::from(exit::DIFFERS))
        );
        assert_eq!(
            format!("{:?}", explore_exit_code(1, 2)),
            format!("{:?}", ExitCode::from(exit::DIFFERS))
        );
    }

    #[test]
    fn junit_xml_sanitizes_control_chars_and_folds_replay_failures() {
        let mut report = falsim_core::guest_control::ForkRunReport {
            verdict: "passed".into(),
            cache_hit: false,
            total_leaves: 2,
            passed_leaves: 2,
            failed_leaves: 0,
            wall_ms: 120,
            root_cluster_id: Some("root-1".into()),
            reports: Vec::new(),
            branches: vec![
                falsim_core::guest_control::ForkBranchResult {
                    index: 0,
                    depth: 1,
                    branch: serde_json::json!("case-a"),
                    verdict: "passed".into(),
                    exit_code: Some(0),
                    cluster_id: Some("leaf-a".into()),
                    cluster_ns: 1_000,
                    wall_ms: 50,
                    error: None,
                    reports: Vec::new(),
                    driver_logs: vec!["\x1b[31mANSI red\x1b[0m\x00line\tkeep\nnext".into()],
                    children: Vec::new(),
                    recorded: true,
                    tx_frames: 0,
                    dropped_frames: 0,
                },
                falsim_core::guest_control::ForkBranchResult {
                    index: 1,
                    depth: 1,
                    branch: serde_json::json!("case-b"),
                    verdict: "passed".into(),
                    exit_code: Some(0),
                    cluster_id: Some("leaf-b".into()),
                    cluster_ns: 1_000,
                    wall_ms: 70,
                    error: None,
                    reports: Vec::new(),
                    driver_logs: Vec::new(),
                    children: Vec::new(),
                    recorded: true,
                    tx_frames: 0,
                    dropped_frames: 0,
                },
            ],
            root_run: None,
        };
        let mut failures = std::collections::HashMap::new();
        failures.insert("leaf-a".into(), "cluster leaf-a diverged on replay".into());
        let root_err = apply_replay_failures_to_report(&mut report, &failures);
        assert!(root_err.is_none());
        assert_eq!(report.verdict, "failed");
        assert_eq!(report.passed_leaves, 1);
        assert_eq!(report.failed_leaves, 1);
        assert_eq!(report.branches[0].verdict, "failed");
        assert!(
            report.branches[0]
                .error
                .as_deref()
                .unwrap_or("")
                .contains("diverged on replay")
        );

        let xml = render_junit_xml("suite\x1bname", &report, None);
        let doc = roxmltree::Document::parse(&xml).expect("JUnit XML must parse cleanly");
        assert_eq!(doc.root_element().attribute("failures"), Some("1"));
        assert!(!xml.contains('\x1b'));
        assert!(!xml.contains('\x00'));
        assert!(xml.contains("line\tkeep\nnext"));

        // Nested fork tree: a grandchild replay divergence must flip its parent
        // branch verdict to "failed" as well as the top-level report.
        let mut nested = falsim_core::guest_control::ForkRunReport {
            verdict: "passed".into(),
            cache_hit: false,
            total_leaves: 1,
            passed_leaves: 1,
            failed_leaves: 0,
            wall_ms: 80,
            root_cluster_id: None,
            reports: Vec::new(),
            branches: vec![falsim_core::guest_control::ForkBranchResult {
                index: 0,
                depth: 1,
                branch: serde_json::json!("outer"),
                verdict: "passed".into(),
                exit_code: None,
                cluster_id: None,
                cluster_ns: 0,
                wall_ms: 80,
                error: None,
                reports: Vec::new(),
                driver_logs: Vec::new(),
                children: vec![falsim_core::guest_control::ForkBranchResult {
                    index: 0,
                    depth: 2,
                    branch: serde_json::json!("grandchild"),
                    verdict: "passed".into(),
                    exit_code: Some(0),
                    cluster_id: Some("leaf-gc".into()),
                    cluster_ns: 500,
                    wall_ms: 40,
                    error: None,
                    reports: Vec::new(),
                    driver_logs: Vec::new(),
                    children: Vec::new(),
                    recorded: true,
                    tx_frames: 0,
                    dropped_frames: 0,
                }],
                recorded: false,
                tx_frames: 0,
                dropped_frames: 0,
            }],
            root_run: None,
        };
        let mut nested_failures = std::collections::HashMap::new();
        nested_failures.insert(
            "leaf-gc".into(),
            "cluster leaf-gc diverged on replay".into(),
        );
        let _ = apply_replay_failures_to_report(&mut nested, &nested_failures);
        assert_eq!(nested.verdict, "failed");
        assert_eq!(nested.passed_leaves, 0);
        assert_eq!(nested.failed_leaves, 1);
        assert_eq!(nested.branches[0].verdict, "failed");
        assert_eq!(nested.branches[0].children[0].verdict, "failed");
    }

}
