#![allow(
    dead_code,
    unreachable_pub,
    reason = "shared helpers used selectively across integration test binaries"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use falsim_core::cluster_grpc::proto;
use prost::Message;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{ChildStdin, Command as AsyncCommand};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_stream::StreamExt;
use tonic::client::Grpc;
use tonic::codegen::http::uri::PathAndQuery;
use tonic::transport::{Channel, Endpoint};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("falsim-e2e-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn falsim_bin() -> PathBuf {
    if let Ok(env_bin) = std::env::var("FALSIM_BIN")
        && !env_bin.is_empty()
        && Path::new(&env_bin).is_file()
    {
        return PathBuf::from(env_bin);
    }
    PathBuf::from(env!("CARGO_BIN_EXE_falsim"))
}

pub fn which(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn find_c_compiler(prefer_clang: bool) -> Option<PathBuf> {
    let order: &[&str] = if prefer_clang {
        &["clang", "cc", "gcc"]
    } else {
        &["gcc", "cc", "clang"]
    };
    if !prefer_clang
        && let Ok(cc) = std::env::var("CC")
        && !cc.is_empty()
    {
        let p = PathBuf::from(&cc);
        if p.is_file() {
            return Some(p);
        }
        if let Some(found) = which(&cc) {
            return Some(found);
        }
    }
    if prefer_clang
        && let Ok(clang) = std::env::var("CLANG")
        && !clang.is_empty()
    {
        let p = PathBuf::from(&clang);
        if p.is_file() {
            return Some(p);
        }
        if let Some(found) = which(&clang) {
            return Some(found);
        }
    }
    for name in order {
        if let Some(found) = which(name) {
            return Some(found);
        }
    }
    None
}

pub struct GuestEnv {
    pub kernel: PathBuf,
    pub initrd: PathBuf,
}

pub fn require_kvm_and_guest() -> Option<GuestEnv> {
    let kvm_ok = Path::new("/dev/kvm").exists()
        || (cfg!(target_os = "macos") && cfg!(target_arch = "aarch64"));
    if !kvm_ok {
        eprintln!("skipped: /dev/kvm unavailable");
        return None;
    }
    let kernel = std::env::var("FALSIM_KERNEL").ok().map(PathBuf::from)?;
    let initrd = std::env::var("FALSIM_INITRD").ok().map(PathBuf::from)?;
    if !kernel.is_file() || !initrd.is_file() {
        eprintln!("skipped: FALSIM_KERNEL or FALSIM_INITRD missing");
        return None;
    }
    Some(GuestEnv { kernel, initrd })
}

pub fn run_cmd(cmd: &mut Command) -> Output {
    let desc = format!("{cmd:?}");
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to run {desc}: {e}"));
    if !out.status.success() {
        panic!(
            "command failed ({}): {desc}\nSTDOUT:\n{}\nSTDERR:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
    out
}

pub struct GrpcClient {
    stdin: Option<ChildStdin>,
    shutdown: Option<oneshot::Sender<()>>,
    exit: Option<JoinHandle<Result<()>>>,
    client: Grpc<Channel>,
}

impl GrpcClient {
    pub async fn start_in(cwd: &Path, extra_env: &[(&str, &str)]) -> Result<Self> {
        let bin = falsim_bin();
        let mut cmd = AsyncCommand::new(&bin);
        cmd.current_dir(cwd)
            .args(["serve", "--exit-on-stdin-eof"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawning {} serve", bin.display()))?;
        let stdout = child.stdout.take().context("missing stdout")?;
        let stdin = child.stdin.take().context("missing stdin")?;
        let (shutdown, cancelled) = oneshot::channel();
        let exit = tokio::spawn(async move {
            let _ = cancelled.await;
            match timeout(Duration::from_secs(10), child.wait()).await {
                Ok(Ok(_status)) => Ok(()),
                Ok(Err(e)) => Err(e.into()),
                Err(_) => {
                    let _ = child.kill().await;
                    Ok(())
                }
            }
        });
        let mut lines = BufReader::new(stdout).lines();
        let ready_line = timeout(Duration::from_secs(30), lines.next_line())
            .await
            .context("timed out waiting for falsim serve ready line")??
            .context("falsim serve exited before printing ready line")?;
        let ready: Value = serde_json::from_str(&ready_line)?;
        let endpoint = ready["endpoint"]
            .as_str()
            .context("missing endpoint in serve ready JSON")?;
        let channel = Endpoint::from_shared(endpoint.to_owned())?
            .connect_timeout(Duration::from_secs(10))
            .connect()
            .await?;
        let client = Grpc::new(channel).max_decoding_message_size(64 * 1024 * 1024);
        Ok(Self {
            stdin: Some(stdin),
            shutdown: Some(shutdown),
            exit: Some(exit),
            client,
        })
    }

    pub async fn close(mut self) -> Result<()> {
        let _ = self
            .unary::<_, proto::ShutdownResponse>(
                "/falsim.cluster.v1.ClusterService/Shutdown",
                proto::ShutdownRequest {},
            )
            .await;
        self.stdin.take();
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.exit.take() {
            let _ = handle.await;
        }
        Ok(())
    }

    pub async fn unary<Req, Resp>(&mut self, path: &'static str, req: Req) -> Result<Resp>
    where
        Req: Message + 'static,
        Resp: Message + Default + 'static,
    {
        self.client
            .ready()
            .await
            .map_err(|e| anyhow!("gRPC client not ready for {path}: {e}"))?;
        let codec = tonic_prost::ProstCodec::<Req, Resp>::default();
        let pq = PathAndQuery::from_static(path);
        let resp = self
            .client
            .unary(tonic::Request::new(req), pq, codec)
            .await
            .map_err(|s| anyhow!("gRPC {path} failed: {} ({:?})", s.message(), s.code()))?;
        Ok(resp.into_inner())
    }

    pub async fn json_unary<Req>(&mut self, path: &'static str, req: Req) -> Result<Value>
    where
        Req: Message + 'static,
    {
        let resp: proto::JsonResponse = self.unary(path, req).await?;
        serde_json::from_str(&resp.json).with_context(|| format!("parsing JSON from {path}"))
    }

    pub async fn start(&mut self, params: Value) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/Start",
            proto::StartRequest {
                params_json: params.to_string(),
            },
        )
        .await
    }

    pub async fn start_from_snapshot(
        &mut self,
        req: proto::StartFromSnapshotRequest,
    ) -> Result<Value> {
        self.json_unary("/falsim.cluster.v1.ClusterService/StartFromSnapshot", req)
            .await
    }

    pub async fn advance_ms(&mut self, ms: u64) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/Advance",
            proto::AdvanceRequest {
                ms: Some(ms),
                us: None,
                ns: None,
                until_ms: None,
                wall_timeout_ms: None,
            },
        )
        .await
    }

    pub async fn signals(&mut self, since: u64) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/Signals",
            proto::SignalsRequest { since },
        )
        .await
    }

    pub async fn wait_exit(
        &mut self,
        node: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/WaitExit",
            proto::WaitExitRequest {
                node: node.map(str::to_owned),
                timeout_ms,
                wall_timeout_ms: None,
                detect_deadlock: false,
            },
        )
        .await
    }

    pub async fn run_fork_tree(&mut self, req: proto::RunForkTreeRequest) -> Result<Value> {
        self.json_unary("/falsim.cluster.v1.ClusterService/RunForkTree", req)
            .await
    }

    pub async fn finish(&mut self, verdict: Option<&str>) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/Finish",
            proto::FinishRequest {
                verdict: verdict.map(str::to_owned),
                reason: None,
            },
        )
        .await
    }

    pub async fn replay(&mut self, cluster: Option<&str>, machine: Option<&str>) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/Replay",
            proto::ReplayRequest {
                cluster: cluster.map(str::to_owned),
                machine: machine.map(str::to_owned),
            },
        )
        .await
    }

    pub async fn explore(&mut self, params: Value) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/Explore",
            proto::ExploreRequest {
                params_json: params.to_string(),
            },
        )
        .await
    }

    pub async fn logs(&mut self, node: &str) -> Result<proto::LogsResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/Logs",
            proto::LogsRequest {
                node: node.to_owned(),
                stream: None,
                since: 0,
                cluster: None,
                step: None,
            },
        )
        .await
    }

    pub async fn net_events(&mut self) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/NetEvents",
            proto::NetEventsRequest {
                since: 0,
                cluster: None,
                node: None,
                faults: false,
                drops: false,
                from_ms: None,
                to_ms: None,
            },
        )
        .await
    }

    pub async fn checkpoint(&mut self, name: Option<&str>) -> Result<proto::CheckpointResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/Checkpoint",
            proto::CheckpointRequest {
                name: name.map(str::to_owned),
            },
        )
        .await
    }

    pub async fn rewind(&mut self, checkpoint: &str) -> Result<proto::RewindResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/Rewind",
            proto::RewindRequest {
                checkpoint: checkpoint.to_owned(),
                branch_json: None,
            },
        )
        .await
    }

    pub async fn crash(&mut self, node: &str) -> Result<proto::BootCountResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/Crash",
            proto::NodeRequest {
                node: node.to_owned(),
            },
        )
        .await
    }

    pub async fn restart(&mut self, node: &str) -> Result<proto::BootCountResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/Restart",
            proto::NodeRequest {
                node: node.to_owned(),
            },
        )
        .await
    }

    pub async fn replace_node(&mut self, node: &str) -> Result<proto::ReplaceNodeResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/ReplaceNode",
            proto::NodeRequest {
                node: node.to_owned(),
            },
        )
        .await
    }

    pub async fn set_disk_faults(
        &mut self,
        req: proto::SetDiskFaultsRequest,
    ) -> Result<proto::ClusterTimeResponse> {
        self.unary("/falsim.cluster.v1.ClusterService/SetDiskFaults", req)
            .await
    }

    pub async fn stall_disk(
        &mut self,
        node: &str,
        duration_ms: u64,
    ) -> Result<proto::UntilResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/StallDisk",
            proto::StallDiskRequest {
                node: node.to_owned(),
                duration_ms: Some(duration_ms),
                duration_us: None,
                duration_ns: None,
            },
        )
        .await
    }

    pub async fn set_disk_error(
        &mut self,
        node: &str,
        io_error_ppm: u32,
        duration_ms: u64,
    ) -> Result<proto::UntilResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/SetDiskError",
            proto::SetDiskErrorRequest {
                node: node.to_owned(),
                io_error_ppm,
                duration_ms: Some(duration_ms),
                duration_us: None,
                duration_ns: None,
            },
        )
        .await
    }

    pub async fn snapshot(
        &mut self,
        name: Option<&str>,
        cache_key: Option<&str>,
        persist: Option<bool>,
    ) -> Result<proto::SnapshotResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/Snapshot",
            proto::SnapshotRequest {
                name: name.map(str::to_owned),
                cache_key: cache_key.map(str::to_owned),
                persist,
            },
        )
        .await
    }

    pub async fn save_snapshot(
        &mut self,
        path: &Path,
        name: Option<&str>,
        persist: Option<bool>,
    ) -> Result<proto::SaveSnapshotResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/SaveSnapshot",
            proto::SaveSnapshotRequest {
                path: path.to_string_lossy().into_owned(),
                name: name.map(str::to_owned),
                persist,
            },
        )
        .await
    }

    pub async fn convert_compose(&mut self, path: &Path) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/FromCompose",
            proto::FromComposeRequest {
                path: path.to_string_lossy().into_owned(),
                out_path: None,
            },
        )
        .await
    }

    pub async fn pull_images(&mut self, spec_path: &Path) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/PullImages",
            proto::PullImagesRequest {
                spec_path: Some(spec_path.to_string_lossy().into_owned()),
                images: Vec::new(),
            },
        )
        .await
    }

    pub async fn remove_clusters(
        &mut self,
        clusters: Vec<String>,
    ) -> Result<proto::RemoveClustersResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/RemoveClusters",
            proto::RemoveClustersRequest { clusters },
        )
        .await
    }

    pub async fn prune_clusters(&mut self, req: proto::PruneClustersRequest) -> Result<Value> {
        self.json_unary("/falsim.cluster.v1.ClusterService/PruneClusters", req)
            .await
    }

    pub async fn show_cluster(&mut self, cluster: Option<&str>) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/ShowCluster",
            proto::OptionalClusterRequest {
                cluster: cluster.map(str::to_owned),
            },
        )
        .await
    }

    pub async fn replay_reproducer(&mut self, path: &Path, record: bool) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/ReplayReproducer",
            proto::ReplayReproducerRequest {
                path: path.to_string_lossy().into_owned(),
                record,
                wall_timeout_ms: None,
            },
        )
        .await
    }

    pub async fn minimize_reproducer(
        &mut self,
        path: &Path,
        out_path: &Path,
        jobs: u32,
        max_trials: u32,
    ) -> Result<Value> {
        self.json_unary(
            "/falsim.cluster.v1.ClusterService/MinimizeReproducer",
            proto::MinimizeReproducerRequest {
                path: path.to_string_lossy().into_owned(),
                out_path: Some(out_path.to_string_lossy().into_owned()),
                jobs: Some(jobs),
                max_trials: Some(max_trials),
                wall_timeout_ms: None,
                record: false,
            },
        )
        .await
    }

    pub async fn open_inspection(
        &mut self,
        cluster: &str,
        at_ms: u64,
        keep_alive: bool,
    ) -> Result<proto::OpenInspectionResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/OpenInspection",
            proto::OpenInspectionRequest {
                cluster: Some(cluster.to_owned()),
                at_ms,
                forwards: Vec::new(),
                bind: None,
                keep_alive,
            },
        )
        .await
    }

    pub async fn close_inspection(&mut self, id: u64) -> Result<proto::CloseInspectionResponse> {
        self.unary(
            "/falsim.cluster.v1.ClusterService/CloseInspection",
            proto::CloseInspectionRequest { id },
        )
        .await
    }

    pub async fn tunnel_read_line(
        &mut self,
        inspection_id: u64,
        node: &str,
        guest_port: u32,
    ) -> Result<Vec<u8>> {
        self.client
            .ready()
            .await
            .map_err(|e| anyhow!("gRPC client not ready for Tunnel: {e}"))?;
        let codec = tonic_prost::ProstCodec::<proto::TunnelChunk, proto::TunnelChunk>::default();
        let pq = PathAndQuery::from_static("/falsim.cluster.v1.ClusterService/Tunnel");
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(proto::TunnelChunk {
            open: Some(proto::TunnelOpen {
                inspection_id,
                node: node.to_owned(),
                guest_port,
            }),
            data: Vec::new(),
            eof: false,
        })
        .await
        .map_err(|_| anyhow!("tunnel open send failed"))?;
        let req = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(rx));
        let resp = self
            .client
            .streaming(req, pq, codec)
            .await
            .map_err(|s| anyhow!("Tunnel RPC failed: {}", s.message()))?;
        let mut inbound = resp.into_inner();
        let mut buf = Vec::new();
        let read_fut = async {
            while let Some(chunk) = inbound.next().await {
                let chunk = chunk.map_err(|s| anyhow!("tunnel chunk error: {}", s.message()))?;
                buf.extend_from_slice(&chunk.data);
                if buf.contains(&b'\n') || chunk.eof {
                    break;
                }
            }
            Ok::<_, anyhow::Error>(buf)
        };
        let result = timeout(Duration::from_secs(15), read_fut)
            .await
            .context("timed out reading line from inspection tunnel")??;
        let _ = tx
            .send(proto::TunnelChunk {
                open: None,
                data: Vec::new(),
                eof: true,
            })
            .await;
        Ok(result)
    }
}

impl Drop for GrpcClient {
    fn drop(&mut self) {
        self.stdin.take();
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

pub fn copy_ldd_deps(binary: &Path, rootfs: &Path) -> Result<()> {
    let out = run_cmd(Command::new("ldd").arg(binary));
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        for tok in line.split_whitespace() {
            if tok.starts_with('/') && tok.contains(".so") {
                let src = Path::new(tok);
                if src.file_name().and_then(|n| n.to_str()) == Some("libvoidstar.so")
                    || !src.exists()
                {
                    continue;
                }
                let rel = src.strip_prefix("/").unwrap_or(src);
                let dst = rootfs.join(rel);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(src, &dst)?;
            }
        }
    }
    Ok(())
}

pub fn apply_env(cmd: &mut Command, envs: &BTreeMap<String, String>) {
    for (k, v) in envs {
        cmd.env(k, v);
    }
}

pub fn check_f64_near(actual: f64, expected: f64, label: &str) {
    assert!(
        (actual - expected).abs() < 1e-6,
        "{label}: expected {expected}, got {actual}"
    );
}

pub fn signal_entries(resp: &Value) -> &[Value] {
    resp["signals"].as_array().map(Vec::as_slice).unwrap_or(&[])
}

pub fn require_linux_c_and_erofs() -> Option<(PathBuf, PathBuf)> {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: requires Linux host");
        return None;
    }
    let cc = find_c_compiler(true)?;
    let mkfs = which("mkfs.erofs")?;
    Some((cc, mkfs))
}

pub fn build_libvoidstar_stub(cc: &Path, out_so: &Path) {
    let mut cmd = Command::new(cc);
    cmd.args([
        "-shared",
        "-fPIC",
        "-O2",
        "-nostdlib",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables",
        "-fvisibility=hidden",
        "-Wl,-soname,libvoidstar.so",
    ]);
    if cfg!(target_arch = "aarch64") {
        cmd.arg("-mno-outline-atomics");
    }
    cmd.arg(repo_root().join("sdk/c/libvoidstar.c"))
        .arg("-o")
        .arg(out_so);
    run_cmd(&mut cmd);
}

pub fn ok_spec_node(name: &str, cmd: &[&str], role: &str) -> Value {
    json!({
        "name": name,
        "command": cmd,
        "role": role,
    })
}

pub fn ensure_replay_ok(replay: &Value, context: &str) {
    assert_eq!(
        replay["identical"],
        json!(true),
        "{context}: replay mismatch: {replay}"
    );
}

pub fn expect_err_contains<T: std::fmt::Debug>(res: Result<T>, needle: &str) {
    match res {
        Ok(v) => panic!("expected error containing {needle:?}, got Ok({v:?})"),
        Err(e) => {
            let msg = format!("{e:#}");
            assert!(
                msg.contains(needle),
                "expected error containing {needle:?}, got: {msg}"
            );
        }
    }
}

pub fn fail_if_missing_bin(path: &Path) -> Result<()> {
    if !path.is_file() {
        bail!("missing binary: {}", path.display());
    }
    Ok(())
}
