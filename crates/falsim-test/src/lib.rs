//! Run Rust libtest cases and guest workloads under Falsim.
//!
//! ```no_run
//! #[falsim_test::test]
//! fn isolated() -> falsim_test::Result<()> {
//!     let n = falsim_test::sim::fork(|| 42)?;
//!     assert_eq!(n, 42);
//!     Ok(())
//! }
//! ```
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail, ensure};
use serde_json::{Value, json};

pub use anyhow::Result;
#[doc(hidden)]
pub use driver::__run;
pub use falsim_sdk as sdk;
pub use falsim_test_macros::{ebpf, test};
pub use falsim_trace::cluster as spec;
pub use falsim_trace::ebpf;
pub use falsim_trace::verdict;
pub use spec::{ClusterSpecFile, ForkBranchResult, SourceMount};

/// Fluent alias for [`spec::FaultSpecFile`], for use with [`Suite::fault`].
pub type Fault = spec::FaultSpecFile;

/// The server keeps the root recording on disk. Its ID appears in the report.
pub type Report = spec::ForkRunReport;

mod bridge;
mod driver;
mod explore;
mod hotbed;
mod inputs;
pub mod ltl;
pub use explore::{Alternative, Alternatives, Coverage, DiskFaults, Explore};
mod server;
pub mod sim;

// Use the same checked-in message definitions as the server.
#[allow(
    clippy::all,
    clippy::allow_attributes_without_reason,
    clippy::unwrap_used,
    missing_debug_implementations,
    unreachable_pub,
    unused_qualifications,
    dead_code,
    reason = "generated protobuf and tonic gRPC service stubs"
)]
#[rustfmt::skip]
mod proto;

use proto::{FromComposeRequest, OptionalClusterRequest, RunForkTreeRequest};
use server::Server;

/// Run an async guest test on its own thread.
#[doc(hidden)]
pub fn __block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("creating the guest test runtime")
        .block_on(future)
}

/// How much machine state to compare when replaying each recording.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replay {
    Off,
    Trace,
    Every,
}

impl Replay {
    fn from_env() -> Result<Self> {
        match std::env::var("FALSIM_VERIFY_REPLAY")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "every" | "true" | "1" => Ok(Self::Every),
            "none" => Ok(Self::Trace),
            "" | "off" | "false" | "0" => Ok(Self::Off),
            other => bail!("unknown FALSIM_VERIFY_REPLAY value {other:?}"),
        }
    }
}

#[derive(Clone, Debug)]
enum Workload {
    Path(PathBuf),
    Inline(Box<ClusterSpecFile>),
}

#[derive(Clone, Debug, Default)]
struct NodeOverrides {
    command: Option<Vec<String>>,
    ebpf: Vec<ebpf::EbpfSpec>,
}

/// Host configuration. The attribute adds a driver to the selected topology.
/// With `run()`, the workload supplies its own driver.
#[derive(Clone, Debug, Default)]
#[must_use]
pub struct Suite {
    workload: Option<Workload>,
    test_node: Option<String>,
    runtime: Option<PathBuf>,
    mounts: Vec<(Option<String>, SourceMount)>,
    extra_ebpf: Vec<ebpf::EbpfSpec>,
    extra_faults: Vec<spec::FaultSpecFile>,
    overrides: BTreeMap<String, NodeOverrides>,
    entry_point: Option<PathBuf>,
    seed: Option<u64>,
    schedule: Option<u64>,
    replay: Option<Replay>,
    cache: Option<String>,
    explore: Option<Explore>,
    request: RunForkTreeRequest,
}

impl Suite {
    /// Load a Compose YAML or cluster JSON file relative to the package.
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self {
            workload: Some(Workload::Path(path.into())),
            ..Self::default()
        }
    }

    /// Use the same declarative schema as the CLI.
    pub fn new(spec: ClusterSpecFile) -> Self {
        Self {
            workload: Some(Workload::Inline(Box::new(spec))),
            ..Self::default()
        }
    }

    /// Use an existing node for the guest test. Leave its command empty.
    pub fn test_node(mut self, node: impl Into<String>) -> Self {
        self.test_node = Some(node.into());
        self
    }

    /// Mount this application's files read-only at /app on every node.
    pub fn runtime_dir(mut self, directory: impl Into<PathBuf>) -> Self {
        self.runtime = Some(directory.into());
        self
    }

    /// Attach a file or directory to each node, including the default test node.
    pub fn mount(mut self, mount: SourceMount) -> Self {
        self.mounts.push((None, mount));
        self
    }

    /// Attach a file or directory to one node.
    pub fn mount_on(mut self, node: impl Into<String>, mount: SourceMount) -> Self {
        self.mounts.push((Some(node.into()), mount));
        self
    }

    /// Replace a service's command while keeping its image and mounts.
    pub fn node_command(
        mut self,
        node: impl Into<String>,
        command: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.overrides.entry(node.into()).or_default().command =
            Some(command.into_iter().map(Into::into).collect());
        self
    }

    /// Attach an additional eBPF program to every node in the cluster.
    pub fn ebpf(mut self, program: impl Into<ebpf::EbpfSpec>) -> Self {
        self.extra_ebpf.push(program.into());
        self
    }

    /// Attach an additional program to one service before it starts.
    pub fn node_ebpf(
        mut self,
        node: impl Into<String>,
        program: impl Into<ebpf::EbpfSpec>,
    ) -> Self {
        self.overrides
            .entry(node.into())
            .or_default()
            .ebpf
            .push(program.into());
        self
    }

    /// Attach an additional eBPF program to each named service before it starts.
    pub fn ebpf_on(
        mut self,
        nodes: impl IntoIterator<Item = impl Into<String>>,
        program: impl Into<ebpf::EbpfSpec>,
    ) -> Self {
        let program = program.into();
        for node in nodes {
            self.overrides
                .entry(node.into())
                .or_default()
                .ebpf
                .push(program.clone());
        }
        self
    }

    /// Attach entry uprobes for `symbols` (exact names or globs) on one
    /// service's own spawned executable, defaulting each probe name to the
    /// full trapped symbol name.
    pub fn node_uprobes(
        self,
        node: impl Into<String>,
        symbols: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.node_ebpf(node, ebpf::EbpfSpec::uprobes_self(symbols))
    }

    /// Attach entry uprobes for `symbols` (exact names or globs) on each named
    /// service's own spawned executable.
    pub fn uprobes_on(
        self,
        nodes: impl IntoIterator<Item = impl Into<String>>,
        symbols: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.ebpf_on(nodes, ebpf::EbpfSpec::uprobes_self(symbols))
    }

    /// Attach entry uprobes for `symbols` inside an explicit binary or shared
    /// library path (e.g. `"/usr/lib/libsqlite3.so.0"`) on one service.
    pub fn node_uprobes_in(
        self,
        node: impl Into<String>,
        path: impl Into<String>,
        symbols: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.node_ebpf(node, ebpf::EbpfSpec::uprobes(path, symbols))
    }

    /// Attach entry uprobes for `symbols` inside an explicit binary or shared
    /// library path on each named service.
    pub fn uprobes_in(
        self,
        nodes: impl IntoIterator<Item = impl Into<String>>,
        path: impl Into<String>,
        symbols: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.ebpf_on(nodes, ebpf::EbpfSpec::uprobes(path, symbols))
    }

    /// Append a deterministic or probe/signal-triggered fault to the workload.
    pub fn fault(mut self, fault: spec::FaultSpecFile) -> Self {
        self.extra_faults.push(fault);
        self
    }

    /// Override the location used to scope recording and snapshot IDs.
    pub fn entry_point(mut self, path: impl Into<PathBuf>) -> Self {
        self.entry_point = Some(path.into());
        self
    }

    /// Run the annotated case as a guided search. Configure the seed with
    /// `seed` and concurrent search workers with `max_workers`.
    pub fn explore(mut self, options: Explore) -> Self {
        self.explore = Some(options);
        self
    }

    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    pub fn schedule(mut self, schedule: u64) -> Self {
        self.schedule = Some(schedule);
        self
    }

    pub fn verify_replay(mut self, replay: Replay) -> Self {
        self.replay = Some(replay);
        self
    }

    /// Reuse the first branch-list snapshot. Change the key when external
    /// inputs such as image tags or build contexts change.
    pub fn cache_key(mut self, key: impl Into<String>) -> Self {
        self.cache = Some(key.into());
        self
    }

    pub fn max_workers(mut self, workers: u32) -> Self {
        self.request.max_workers = Some(workers);
        self
    }

    pub fn max_depth(mut self, depth: u32) -> Self {
        self.request.max_depth = Some(depth);
        self
    }

    pub fn timeout_ms(mut self, virtual_ms: u64) -> Self {
        self.request.timeout_ms = Some(virtual_ms);
        self
    }

    pub fn wall_timeout_ms(mut self, wall_ms: u64) -> Self {
        self.request.wall_timeout_ms = Some(wall_ms);
        self
    }

    /// Replace the first branch list, including on a snapshot cache hit.
    pub fn branches(mut self, branches: &[Value]) -> Self {
        self.request.branches_override_json = Some(json!(branches).to_string());
        self
    }

    /// Run a complete workload, returning an error for a failed verdict or
    /// replay mismatch. Call this from a synchronous Rust test.
    #[track_caller]
    pub fn run(self) -> Result<Report> {
        self.for_caller().execute(None)
    }

    /// Run a complete workload on an existing Tokio runtime.
    #[track_caller]
    pub fn run_async(self) -> impl Future<Output = Result<Report>> {
        self.for_caller().execute_async(None)
    }

    /// Inspect a single recording, including an intentionally failed verdict.
    /// Replay mismatches, missing recordings and branched workloads are errors.
    #[track_caller]
    pub fn record_async(self) -> impl Future<Output = Result<spec::ClusterManifest>> {
        self.for_caller().with_server(async |suite, server| {
            let (report, _, replay) = suite.run_tree(server, None).await?;
            ensure!(
                report.branches.is_empty() && report.total_leaves == 1,
                "record_async expects a single run. Use run_async for branch trees"
            );
            let id = report.root_cluster_id.context("missing root recording")?;
            server.replay(&id, replay).await?;
            let manifest = server
                .json("ShowCluster", OptionalClusterRequest { cluster: Some(id) })
                .await?;
            Ok(serde_json::from_value(manifest)?)
        })
    }

    #[track_caller]
    fn for_caller(mut self) -> Self {
        let file = std::panic::Location::caller().file();
        self.entry_point.get_or_insert_with(|| {
            let thread = std::thread::current();
            PathBuf::from(format!("{file}-{}", thread.name().unwrap_or("suite")))
        });
        self
    }

    fn execute(self, test: Option<&str>) -> Result<Report> {
        ensure!(
            tokio::runtime::Handle::try_current().is_err(),
            "use Suite::run_async inside a Tokio runtime"
        );
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(self.execute_async(test))
    }

    async fn execute_async(self, test: Option<&str>) -> Result<Report> {
        self.with_server(async |suite, server| suite.run_on(server, test).await)
            .await
    }

    async fn with_server<T>(
        self,
        run: impl AsyncFnOnce(Self, &mut Server) -> Result<T>,
    ) -> Result<T> {
        let dir = match &self.workload {
            Some(Workload::Path(path)) => std::path::absolute(path)?
                .parent()
                .context("missing spec directory")?
                .to_owned(),
            _ => std::env::current_dir()?,
        };
        let mut server = Server::start(&dir).await?;
        let result = run(self, &mut server).await;
        let closed = server.close().await;
        let report = result?;
        closed?;
        Ok(report)
    }

    async fn workload_spec(
        &mut self,
        server: Option<&mut Server>,
        test: Option<&str>,
        remote: bool,
    ) -> Result<Value> {
        let base = match &self.workload {
            Some(Workload::Path(path)) => std::path::absolute(path)?
                .parent()
                .context("missing spec directory")?
                .to_owned(),
            _ => std::env::current_dir()?,
        };
        let mut workload: ClusterSpecFile = match self.workload.take() {
            Some(Workload::Path(path)) if path.extension().is_some_and(|e| e == "json") => {
                let data = tokio::fs::read(&path)
                    .await
                    .with_context(|| format!("reading {}", path.display()))?;
                serde_json::from_slice(&data)?
            }
            Some(Workload::Path(path)) => {
                let path = std::path::absolute(path)?
                    .into_os_string()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("expected a UTF-8 Compose path"))?;
                let mut response = server
                    .context("Compose requires a local server")?
                    .json(
                        "FromCompose",
                        FromComposeRequest {
                            path,
                            out_path: None,
                        },
                    )
                    .await?;
                serde_json::from_value(response["spec"].take())?
            }
            Some(Workload::Inline(spec)) => *spec,
            None => serde_json::from_value(json!({"name":"rust", "nodes":[]}))?,
        };
        workload.ebpf.extend(std::mem::take(&mut self.extra_ebpf));
        workload
            .faults
            .extend(std::mem::take(&mut self.extra_faults));
        for (name, overrides) in std::mem::take(&mut self.overrides) {
            let node = workload
                .nodes
                .iter_mut()
                .find(|n| n.name == name)
                .with_context(|| format!("unknown workload node {name:?}"))?;
            if let Some(command) = overrides.command {
                node.command = command;
            }
            node.ebpf.extend(overrides.ebpf);
        }
        let runtime = self
            .runtime
            .take()
            .or_else(|| std::env::var_os("FALSIM_RUNTIME_DIR").map(PathBuf::from));
        let driver = if let Some(name) = test {
            let mut spec = serde_json::to_value(workload)?;
            let exe = driver::install(
                &mut spec,
                name,
                self.explore.is_some(),
                self.test_node.as_deref(),
            )
            .await?;
            workload = serde_json::from_value(spec)?;
            Some((self.test_node.as_deref().unwrap_or(driver::DRIVER), exe))
        } else {
            ensure!(
                self.test_node.is_none(),
                "test_node requires #[falsim_test::test]"
            );
            None
        };
        for (target, mut mount) in self.mounts.drain(..) {
            if !mount
                .source
                .to_string_lossy()
                .starts_with("cladefs-snap://")
            {
                mount.source = std::path::absolute(mount.source)?;
            }
            let mut matched = false;
            for node in &mut workload.nodes {
                if target.as_ref().is_none_or(|name| *name == node.name) {
                    node.mounts.push(mount.clone());
                    matched = true;
                }
            }
            ensure!(matched, "no nodes for mount {target:?}");
        }
        inputs::prepare(
            &mut workload,
            &base,
            runtime.as_deref(),
            driver.as_ref().map(|(node, exe)| (*node, exe.as_path())),
            remote,
        )?;
        let mut spec = serde_json::to_value(workload)?;
        spec["entry_point"] = serde_json::to_value(&self.entry_point)?;
        spec["wall_timeout_ms"] = json!(self.request.wall_timeout_ms);
        Ok(spec)
    }

    async fn run_tree(
        mut self,
        server: &mut Server,
        test: Option<&str>,
    ) -> Result<(Report, Vec<String>, Replay)> {
        ensure!(
            self.explore.is_none(),
            "explore requires #[falsim_test::test]"
        );
        let replay = match self.replay {
            Some(mode) => mode,
            None => Replay::from_env()?,
        };
        ensure!(
            replay != Replay::Every
                || !matches!(
                    std::env::var("FALSIM_KEYFRAMES").as_deref(),
                    Ok("0" | "false" | "no" | "off")
                ),
            "Replay::Every requires keyframes. Remove the FALSIM_KEYFRAMES override"
        );
        let mut spec = self.workload_spec(Some(server), test, false).await?;
        spec["seed"] = json!(self.seed);
        spec["schedule"] = json!(self.schedule);
        let nodes = spec["nodes"].as_array().context("missing nodes")?;
        ensure!(!nodes.is_empty(), "Suite::run requires a workload");
        let drivers: Vec<_> = nodes
            .iter()
            .filter(|n| n["role"] == "driver" || nodes.len() == 1)
            .filter_map(|node| node["name"].as_str().map(str::to_owned))
            .collect();
        let mut request = self.request;
        request.start_params_json = Some(serde_json::to_string(&spec)?);
        request.keyframes = Some(true);
        if let Some(key) = self.cache {
            request.cache_key = cache_key(&spec, &key, &request)?;
        }
        let response = server.json("RunForkTree", request).await?;
        let report: Report = serde_json::from_value(response)?;
        Ok((report, drivers, replay))
    }

    async fn run_on(self, server: &mut Server, test: Option<&str>) -> Result<Report> {
        let (report, drivers, replay) = self.run_tree(server, test).await?;
        let leaves = leaves(&report.branches);
        let mut errors = Vec::new();
        if report.verdict != "passed"
            || report.passed_leaves != report.total_leaves
            || report.failed_leaves != 0
        {
            if let Some(id) = &report.root_cluster_id {
                for node in drivers {
                    match server.logs(&node, id).await {
                        Ok(lines) => eprintln!("{node} ({id})\n{lines}"),
                        Err(e) => eprintln!("reading {node} logs: {e:#}"),
                    }
                }
            }
            errors.push(format!(
                "Falsim workload failed: {}",
                serde_json::to_string_pretty(&report)?
            ));
        }
        if report.total_leaves != leaves.len().max(1) {
            errors.push("invalid Falsim leaf count".into());
        }
        if let Some(name) = test
            && let Err(e) = driver::check_completion(&report, &leaves, name)
        {
            errors.push(e.to_string());
        }
        if replay != Replay::Off {
            errors.extend(
                replay_recordings(&report, &leaves, async |id| server.replay(id, replay).await)
                    .await,
            );
        }
        ensure!(errors.is_empty(), "{}", errors.join("\n"));
        Ok(report)
    }
}

// Keep the workload failure and check every available recording, even if
// another leaf failed to record or diverged during replay.
async fn replay_recordings(
    report: &Report,
    leaves: &[&ForkBranchResult],
    mut replay: impl AsyncFnMut(&str) -> Result<()>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let root = leaves
        .is_empty()
        .then_some(report.root_cluster_id.as_deref());
    let branches = leaves.iter().map(|leaf| leaf.cluster_id.as_deref());
    for (index, id) in root.into_iter().chain(branches).enumerate() {
        match id {
            Some(id) => {
                if let Err(e) = replay(id).await {
                    errors.push(format!("replay of {id} failed: {e:#}"));
                }
            }
            None => errors.push(format!("missing recording for leaf {index}")),
        }
    }
    errors
}

fn leaves(branches: &[ForkBranchResult]) -> Vec<&ForkBranchResult> {
    let mut out = Vec::new();
    for branch in branches {
        if branch.children.is_empty() {
            out.push(branch);
        } else {
            out.extend(leaves(&branch.children));
        }
    }
    out
}

fn cache_key(spec: &Value, salt: &str, request: &RunForkTreeRequest) -> Result<Option<String>> {
    if std::env::var("FALSIM_NO_SNAPSHOT_CACHE").as_deref() == Ok("1")
        || std::env::var("FALSIM_SNAPSHOT_CACHE").as_deref() == Ok("0")
    {
        return Ok(None);
    }
    let day = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() / 86400;
    let mut env = BTreeMap::new();
    for key in [
        "SEED",
        "SCHEDULE",
        "NEMESIS",
        "BUGGIFY",
        "FAULT_FROM_MS",
        "FAULT_UNTIL_MS",
        "KEYFRAMES",
        "CLOCK",
        "SWCOUNT",
        "KERNEL",
        "INITRD",
        "BIN",
    ] {
        env.insert(key, std::env::var(format!("FALSIM_{key}")).ok());
    }
    Ok(Some(cache_digest(spec, salt, request, day, &env)?))
}

fn cache_digest(
    spec: &Value,
    salt: &str,
    request: &RunForkTreeRequest,
    day: u64,
    env: &BTreeMap<&str, Option<String>>,
) -> Result<String> {
    let bytes = serde_json::to_vec(&(
        "falsim-rust-v2",
        std::env::consts::ARCH,
        day,
        spec,
        salt,
        env,
        request.timeout_ms,
        request.max_depth,
    ))?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::{BTreeMap, Report, Suite, cache_digest, ensure, json, leaves, replay_recordings};

    #[test]
    fn warm_setup_is_scoped_to_timeout_and_depth() {
        let digest = |suite: Suite| {
            cache_digest(&json!({}), "salt", &suite.request, 1, &BTreeMap::new()).unwrap()
        };
        let suite = Suite::default().timeout_ms(1_000).max_depth(4);
        let original = digest(suite.clone());
        assert_ne!(original, digest(suite.clone().timeout_ms(100)));
        assert_ne!(original, digest(suite.clone().max_depth(1)));
        assert_eq!(original, digest(suite.branches(&[json!(2)])));
    }

    #[tokio::test]
    async fn failed_leaves_and_replay_errors_do_not_skip_other_recordings() {
        let branch = |id: Option<&str>| {
            json!({
                "branch": 0, "index": 0, "depth": 1, "cluster_id": id,
                "verdict": "failed", "cluster_ns": 0, "wall_ms": 0
            })
        };
        let report: Report = serde_json::from_value(json!({
            "verdict": "failed", "total_leaves": 3, "passed_leaves": 0,
            "failed_leaves": 3, "wall_ms": 0, "cache_hit": false,
            "branches": [branch(Some("first")), branch(None), branch(Some("last"))]
        }))
        .unwrap();
        let mut calls = Vec::new();
        let errors = replay_recordings(&report, &leaves(&report.branches), async |id| {
            calls.push(id.to_owned());
            ensure!(id != "first", "divergence");
            Ok(())
        })
        .await;
        assert_eq!(calls, ["first", "last"]);
        assert_eq!(errors.len(), 2);
        assert!(errors[0].contains("divergence"));
        assert!(errors[1].contains("missing recording"));
    }
}
