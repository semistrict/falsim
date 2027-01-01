//! Each selected test owns a server. EOF on its stdin also covers a runner
//! killing a test process on timeout, including nextest retries.
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use falsim_trace::release::{FetchConfig, HostPlatform, ensure_engine_release};
use prost::Message;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{ChildStdin, Command};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tonic::client::Grpc;
use tonic::codegen::http::uri::PathAndQuery;
use tonic::transport::{Channel, Endpoint};

use super::Replay;
use super::proto::{
    JsonResponse, LogsRequest, LogsResponse, ReplayRequest, ShutdownRequest, ShutdownResponse,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct ServerLaunch {
    bin: PathBuf,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
}

fn parse_falsim_version_output(stdout: &str) -> Option<&str> {
    let trimmed = stdout.trim();
    let rest = trimmed.strip_prefix("falsim ").unwrap_or(trimmed);
    rest.split_whitespace().next().filter(|s| !s.is_empty())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn kernel_filename_for(platform: HostPlatform) -> &'static str {
    match platform {
        HostPlatform::LinuxX86_64 => "vmlinux",
        HostPlatform::LinuxAarch64 | HostPlatform::DarwinAarch64 => "Image",
    }
}

fn find_bundled_guest(
    bin: &Path,
    platform: HostPlatform,
    need_kernel: bool,
    need_initrd: bool,
) -> Option<(Option<PathBuf>, Option<PathBuf>)> {
    if !need_kernel && !need_initrd {
        return Some((None, None));
    }
    let kernel_file = kernel_filename_for(platform);
    let mut roots = vec![bin.to_path_buf()];
    if let Ok(canon) = std::fs::canonicalize(bin)
        && canon != bin
    {
        roots.push(canon);
    }
    for exe in roots {
        let Some(bin_dir) = exe.parent() else {
            continue;
        };
        for cand in [
            bin_dir.join("../share/falsim"),
            bin_dir.join("share/falsim"),
            bin_dir.join("guest"),
        ] {
            let kernel_path = cand.join(kernel_file);
            let initrd_path = cand.join("initrd");
            let kernel_ok = !need_kernel || kernel_path.is_file();
            let initrd_ok = !need_initrd || initrd_path.is_file();
            if kernel_ok && initrd_ok {
                return Some((
                    need_kernel.then(|| {
                        std::fs::canonicalize(&kernel_path)
                            .or_else(|_| std::path::absolute(&kernel_path))
                            .unwrap_or(kernel_path)
                    }),
                    need_initrd.then(|| {
                        std::fs::canonicalize(&initrd_path)
                            .or_else(|_| std::path::absolute(&initrd_path))
                            .unwrap_or(initrd_path)
                    }),
                ));
            }
        }
    }
    None
}

fn find_matching_path_binary(
    path_var: Option<&OsString>,
    expected_version: &str,
    platform: HostPlatform,
    has_kernel_env: bool,
    has_initrd_env: bool,
) -> Option<ServerLaunch> {
    let path_var = path_var?;
    for dir in std::env::split_paths(path_var) {
        let base_dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        let Ok(candidate) = std::path::absolute(base_dir.join("falsim")) else {
            continue;
        };
        if !is_executable_file(&candidate) {
            continue;
        }
        // Check guest eligibility before invoking the candidate so bare shims
        // or wrappers without bundled guest images are never executed during
        // PATH probing.
        let Some((kernel, initrd)) =
            find_bundled_guest(&candidate, platform, !has_kernel_env, !has_initrd_env)
        else {
            continue;
        };
        let Ok(out) = std::process::Command::new(&candidate)
            .arg("--version")
            .env(falsim_trace::release::ENV_OFFLINE, "1")
            .stdin(Stdio::null())
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if parse_falsim_version_output(&stdout) != Some(expected_version) {
            continue;
        }
        return Some(ServerLaunch {
            bin: candidate,
            kernel,
            initrd,
        });
    }
    None
}

fn resolve_server_launch_with(
    expected_version: &str,
    platform: HostPlatform,
    var: impl Fn(&str) -> Option<OsString>,
    fetch_config: Option<FetchConfig>,
) -> Result<ServerLaunch> {
    let set = |name: &str| var(name).filter(|v| !v.is_empty());

    // 1. Explicit FALSIM_BIN -> use verbatim and never touch the network.
    if let Some(raw_bin) = set("FALSIM_BIN") {
        let bin = PathBuf::from(raw_bin);
        let bin = if bin.components().count() > 1 {
            std::path::absolute(bin)?
        } else {
            bin
        };
        return Ok(ServerLaunch {
            bin,
            kernel: None,
            initrd: None,
        });
    }

    let has_kernel_env = set("FALSIM_KERNEL").is_some();
    let has_initrd_env = set("FALSIM_INITRD").is_some();

    // 2. Matching `falsim` on PATH with guest images available -> use verbatim.
    if let Some(launch) = find_matching_path_binary(
        set("PATH").as_ref(),
        expected_version,
        platform,
        has_kernel_env,
        has_initrd_env,
    ) {
        return Ok(launch);
    }

    // 3 & 4. Versioned local cache or SHA-256-verified auto-fetch.
    let config = match fetch_config {
        Some(cfg) => cfg,
        None => FetchConfig::from_lookup(&var)?,
    };
    let release = ensure_engine_release(expected_version, platform, &config)?;
    Ok(ServerLaunch {
        bin: release.bin,
        kernel: (!has_kernel_env).then_some(release.kernel),
        initrd: (!has_initrd_env).then_some(release.initrd),
    })
}

fn resolve_server_launch() -> Result<ServerLaunch> {
    let platform = HostPlatform::current()?;
    resolve_server_launch_with(
        env!("CARGO_PKG_VERSION"),
        platform,
        |k| std::env::var_os(k),
        None,
    )
}

pub(super) struct Server {
    #[cfg(test)]
    socket: PathBuf,
    stdin: ChildStdin,
    shutdown: oneshot::Sender<()>,
    exit: JoinHandle<Result<()>>,
    client: Grpc<Channel>,
}

impl Server {
    pub(super) async fn start(dir: &Path) -> Result<Self> {
        let launch = tokio::task::spawn_blocking(resolve_server_launch)
            .await
            .context("joining Falsim release resolution task")??;
        let mut command = Command::new(&launch.bin);
        // The server resolves workload paths relative to the spec. Keep
        // caller-supplied host paths relative to the caller's own directory.
        for key in [
            "FALSIM_KERNEL",
            "FALSIM_KERNEL_DEBUG",
            "FALSIM_INITRD",
            "FALSIM_HOME",
            "FALSIM_CACHE_DIR",
            "FALSIM_EBPF_CACHE_DIR",
            "FALSIM_BPF_TOOLCHAIN_DIR",
            "FALSIM_BPF_LINKER",
            "FALSIM_BPF_VENDOR_DIR",
        ] {
            if let Some(value) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                command.env(key, std::path::absolute(value)?);
            }
        }
        if let Some(kernel) = &launch.kernel {
            command.env("FALSIM_KERNEL", kernel);
        }
        if let Some(initrd) = &launch.initrd {
            command.env("FALSIM_INITRD", initrd);
        }
        // Keep engine releases, BPF toolchains, and compiled eBPF objects under
        // FALSIM_CACHE_DIR when callers set FALSIM_CACHE_DIR without an explicit
        // FALSIM_EBPF_CACHE_DIR override (including older falsim binaries).
        if std::env::var_os("FALSIM_EBPF_CACHE_DIR")
            .filter(|v| !v.is_empty())
            .is_none()
            && let Some(cache_dir) = std::env::var_os("FALSIM_CACHE_DIR").filter(|v| !v.is_empty())
        {
            command.env(
                "FALSIM_EBPF_CACHE_DIR",
                std::path::absolute(cache_dir)?.join("ebpf"),
            );
        }
        let mut child = command
            .current_dir(dir)
            .args(["serve", "--exit-on-stdin-eof"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .with_context(|| format!("starting {:?} serve", launch.bin))?;
        let stdout = child.stdout.take().context("missing server stdout")?;
        // Keep the pipe in the startup future and then Server. Cancellation
        // delivers EOF even if the runtime stops polling the supervisor.
        let stdin = child.stdin.take().context("missing server stdin")?;
        let (shutdown, cancelled) = oneshot::channel();
        let exit = tokio::spawn(async move {
            let _ = cancelled.await;
            let Ok(status) = timeout(Duration::from_secs(5), child.wait()).await else {
                child.kill().await?;
                anyhow::bail!("timed out stopping falsim serve");
            };
            let status = status?;
            ensure!(status.success(), "falsim serve exited with {status}");
            Ok(())
        });
        let mut lines = BufReader::new(stdout).lines();
        let ready = timeout(Duration::from_secs(30), lines.next_line())
            .await
            .context("waiting for falsim serve")??
            .context("falsim serve exited before announcing its socket")?;
        let ready: Value = serde_json::from_str(&ready)?;
        let endpoint = ready["endpoint"]
            .as_str()
            .context("missing server endpoint")?;
        let channel = Endpoint::from_shared(endpoint.to_owned())?
            .connect_timeout(Duration::from_secs(10))
            .connect()
            .await?;
        let client = Grpc::new(channel).max_decoding_message_size(64 * 1024 * 1024);
        Ok(Self {
            #[cfg(test)]
            socket: ready["socket"]
                .as_str()
                .context("missing Unix socket")?
                .into(),
            stdin,
            shutdown,
            exit,
            client,
        })
    }

    pub(super) async fn close(mut self) -> Result<()> {
        // Keep the gRPC connection open through the server's graceful drain.
        // An early disconnect can deliver SIGPIPE while it flushes frames.
        // Stdin EOF also stops older servers or a failed RPC.
        let _ = timeout(
            Duration::from_secs(3),
            self.call::<_, ShutdownResponse>("Shutdown", ShutdownRequest {}),
        )
        .await;
        drop(self.stdin);
        drop(self.shutdown);
        self.exit.await?
    }

    async fn call<Req, Res>(&mut self, method: &str, request: Req) -> Result<Res>
    where
        Req: Message + 'static,
        Res: Message + Default + 'static,
    {
        self.client.ready().await?;
        let path = format!("/falsim.cluster.v1.ClusterService/{method}").parse::<PathAndQuery>()?;
        let response = self
            .client
            .unary(
                tonic::Request::new(request),
                path,
                tonic_prost::ProstCodec::default(),
            )
            .await
            .with_context(|| format!("Falsim {method}"))?;
        Ok(response.into_inner())
    }

    pub(super) async fn json(
        &mut self,
        method: &str,
        request: impl Message + 'static,
    ) -> Result<Value> {
        let response: JsonResponse = self.call(method, request).await?;
        serde_json::from_str(&response.json).with_context(|| format!("invalid {method} response"))
    }

    pub(super) async fn logs(&mut self, node: &str, id: &str) -> Result<String> {
        let response: LogsResponse = self
            .call(
                "Logs",
                LogsRequest {
                    node: node.to_owned(),
                    cluster: Some(id.to_owned()),
                    ..Default::default()
                },
            )
            .await?;
        Ok(response.lines.join("\n"))
    }

    pub(super) async fn replay(&mut self, id: &str, replay: Replay) -> Result<()> {
        let mode = match replay {
            Replay::Off => return Ok(()),
            Replay::Trace => "none",
            Replay::Every => "every",
        };
        let response = self
            .json(
                "Replay",
                ReplayRequest {
                    cluster: Some(id.to_owned()),
                    machine: Some(mode.to_owned()),
                },
            )
            .await
            .with_context(|| format!("replaying {id}"))?;
        verify_replay(id, replay, &response)
    }
}

fn verify_replay(id: &str, replay: Replay, response: &Value) -> Result<()> {
    ensure!(
        response["identical"] == true,
        "replay mismatch for {id} ({replay:?}): {response}"
    );
    ensure!(
        replay != Replay::Every
            || response["keyframes_compared"]
                .as_u64()
                .is_some_and(|n| n > 0),
        "replay of {id} compared no machine keyframes"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    #[ignore = "requires a Falsim CLI and guest images"]
    async fn cancellation_reaps_the_server_and_removes_its_socket() -> Result<()> {
        let (ready, socket) = oneshot::channel();
        let task = tokio::spawn(async move {
            let server = Server::start(Path::new(".")).await.unwrap();
            ready.send(server.socket.clone()).unwrap();
            std::future::pending::<()>().await;
            server.close().await.unwrap();
        });
        let path = socket.await?;
        assert!(path.exists());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(8), async {
            while path.parent().unwrap().exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        Ok(())
    }

    #[test]
    #[ignore = "requires a Falsim CLI and guest images"]
    fn cancellation_delivers_eof_while_the_runtime_is_idle() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (path, exit) = runtime.block_on(async {
            let server = Server::start(Path::new(".")).await?;
            assert!(server.socket.exists());
            Ok::<_, anyhow::Error>((server.socket, server.exit))
        })?;
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while path.parent().unwrap().exists() {
            ensure!(std::time::Instant::now() < deadline, "server did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
        runtime.block_on(exit)?
    }

    #[test]
    fn machine_replay_requires_an_actual_comparison() {
        let mut response = json!({"identical": true});
        assert!(verify_replay("id", Replay::Every, &response).is_err());
        response["keyframes_compared"] = json!(0);
        assert!(verify_replay("id", Replay::Every, &response).is_err());
        assert!(verify_replay("id", Replay::Trace, &response).is_ok());
        response["keyframes_compared"] = json!(1);
        verify_replay("id", Replay::Every, &response).unwrap();
        response["identical"] = json!(false);
        assert!(verify_replay("id", Replay::Every, &response).is_err());
    }

    #[test]
    fn version_parser_handles_plain_and_commit_suffixed_output() {
        assert_eq!(parse_falsim_version_output("falsim 0.11.2\n"), Some("0.11.2"));
        assert_eq!(
            parse_falsim_version_output("falsim 0.11.2 (daa108c35724)\n"),
            Some("0.11.2")
        );
        assert_eq!(parse_falsim_version_output("0.11.2"), Some("0.11.2"));
        assert_eq!(parse_falsim_version_output(""), None);
    }

    #[cfg(unix)]
    #[test]
    fn server_launch_resolution_respects_override_path_and_autofetch() {
        use std::collections::BTreeMap;
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        use sha2::{Digest, Sha256};

        fn hex(bytes: &[u8]) -> String {
            Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }

        let commit = "cccccccccccccccccccccccccccccccccccccccc";
        let bin_bytes = b"downloaded-falsim-bin".to_vec();
        let kern_bytes = b"downloaded-vmlinux".to_vec();
        let initrd_bytes = b"downloaded-initrd".to_vec();
        let sums = format!(
            "{}  falsim-linux-amd64\n{}  vmlinux-linux-amd64\n{}  initrd-linux-amd64\n",
            hex(&bin_bytes),
            hex(&kern_bytes),
            hex(&initrd_bytes),
        );
        let manifest = json!({
            "schema_version": 1,
            "mode": "release",
            "tag": "v0.11.2",
            "version": "0.11.2",
            "commit": commit,
            "short_commit": &commit[..12],
            "assets": {
                "falsim-linux-amd64": { "sha256": hex(&bin_bytes), "size": bin_bytes.len() },
                "vmlinux-linux-amd64": { "sha256": hex(&kern_bytes), "size": kern_bytes.len() },
                "initrd-linux-amd64": { "sha256": hex(&initrd_bytes), "size": initrd_bytes.len() },
            }
        });
        let mut routes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        routes.insert(
            "/v0.11.2/manifest.json".into(),
            serde_json::to_vec(&manifest).unwrap(),
        );
        routes.insert("/v0.11.2/SHA256SUMS".into(), sums.into_bytes());
        routes.insert("/v0.11.2/falsim-linux-amd64".into(), bin_bytes);
        routes.insert("/v0.11.2/vmlinux-linux-amd64".into(), kern_bytes);
        routes.insert("/v0.11.2/initrd-linux-amd64".into(), initrd_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let hits_bg = Arc::clone(&hits);
        let bg = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_err() {
                            continue;
                        }
                        loop {
                            let mut hdr = String::new();
                            match reader.read_line(&mut hdr) {
                                Ok(0) | Err(_) => break,
                                Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                                Ok(_) => {}
                            }
                        }
                        let path = line.split_whitespace().nth(1).unwrap_or("/");
                        hits_bg.fetch_add(1, Ordering::Relaxed);
                        let (status, body) = match routes.get(path) {
                            Some(b) => (200, b.as_slice()),
                            None => (404, b"missing".as_slice()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.write_all(body);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("cache");
        let base_url = format!("http://{addr}");
        let make_cfg = |offline| FetchConfig::for_test(cache_dir.clone(), &base_url, offline).unwrap();

        let env_map = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, OsString)> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
                .collect();
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
            }
        };

        // 1. Explicit FALSIM_BIN never touches the network.
        let explicit = resolve_server_launch_with(
            "0.11.2",
            HostPlatform::LinuxX86_64,
            env_map(&[("FALSIM_BIN", "/custom/falsim")]),
            Some(make_cfg(false)),
        )
        .unwrap();
        assert_eq!(explicit.bin, PathBuf::from("/custom/falsim"));
        assert_eq!(explicit.kernel, None);
        assert_eq!(explicit.initrd, None);
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // 2. Matching PATH binary with bundled guest never touches the network,
        //    and propagates resolved missing guest paths when partially overridden.
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let path_root = tmp.path().join("bundled");
        std::fs::create_dir_all(path_root.join("bin")).unwrap();
        std::fs::create_dir_all(path_root.join("share/falsim")).unwrap();
        let fake_bin = path_root.join("bin/falsim");
        std::fs::copy(fixtures.join("fake-falsim-with-commit.sh"), &fake_bin).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bundled_kernel = path_root.join("share/falsim/vmlinux");
        let bundled_initrd = path_root.join("share/falsim/initrd");
        std::fs::write(&bundled_kernel, "k").unwrap();
        std::fs::write(&bundled_initrd, "i").unwrap();
        let path_dir = path_root.join("bin").to_string_lossy().into_owned();
        let from_path = resolve_server_launch_with(
            "0.11.2",
            HostPlatform::LinuxX86_64,
            env_map(&[("PATH", &path_dir)]),
            Some(make_cfg(false)),
        )
        .unwrap();
        assert_eq!(from_path.bin, std::path::absolute(&fake_bin).unwrap());
        assert_eq!(
            from_path.kernel,
            Some(std::fs::canonicalize(&bundled_kernel).unwrap())
        );
        assert_eq!(
            from_path.initrd,
            Some(std::fs::canonicalize(&bundled_initrd).unwrap())
        );
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // Partial guest override on PATH candidate preserves explicit kernel and supplies bundled initrd.
        let partial_root = tmp.path().join("partial-bundled");
        std::fs::create_dir_all(partial_root.join("bin")).unwrap();
        std::fs::create_dir_all(partial_root.join("share/falsim")).unwrap();
        let partial_bin = partial_root.join("bin/falsim");
        std::fs::copy(fixtures.join("fake-falsim-with-commit.sh"), &partial_bin).unwrap();
        std::fs::set_permissions(&partial_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let partial_initrd = partial_root.join("share/falsim/initrd");
        std::fs::write(&partial_initrd, "i").unwrap();
        let partial_dir = partial_root.join("bin").to_string_lossy().into_owned();
        let partial_launch = resolve_server_launch_with(
            "0.11.2",
            HostPlatform::LinuxX86_64,
            env_map(&[("PATH", &partial_dir), ("FALSIM_KERNEL", "/override/vmlinux")]),
            Some(make_cfg(false)),
        )
        .unwrap();
        assert_eq!(partial_launch.bin, std::path::absolute(&partial_bin).unwrap());
        assert_eq!(partial_launch.kernel, None);
        assert_eq!(
            partial_launch.initrd,
            Some(std::fs::canonicalize(&partial_initrd).unwrap())
        );
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // 3. Matching PATH binary WITHOUT guest images falls through to auto-fetch.
        let bare_dir = tmp.path().join("bare-bin");
        std::fs::create_dir_all(&bare_dir).unwrap();
        let bare_bin = bare_dir.join("falsim");
        std::fs::copy(fixtures.join("fake-falsim-plain.sh"), &bare_bin).unwrap();
        std::fs::set_permissions(&bare_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bare_str = bare_dir.to_string_lossy().into_owned();
        // Offline first -> fails loudly without network hits.
        assert!(
            resolve_server_launch_with(
                "0.11.2",
                HostPlatform::LinuxX86_64,
                env_map(&[("PATH", &bare_str)]),
                Some(make_cfg(true)),
            )
            .is_err()
        );
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // Online -> auto-fetches into cache and keeps explicit FALSIM_KERNEL override untouched.
        let fetched = resolve_server_launch_with(
            "0.11.2",
            HostPlatform::LinuxX86_64,
            env_map(&[("PATH", &bare_str), ("FALSIM_KERNEL", "/override/vmlinux")]),
            Some(make_cfg(false)),
        )
        .unwrap();
        assert!(
            fetched
                .bin
                .ends_with("releases/v0.11.2/rust-linux-amd64/falsim-linux-amd64")
        );
        assert_eq!(fetched.kernel, None);
        assert!(
            fetched
                .initrd
                .as_ref()
                .unwrap()
                .ends_with("releases/v0.11.2/rust-linux-amd64/initrd-linux-amd64")
        );
        let after_fetch = hits.load(Ordering::Relaxed);
        assert!(after_fetch > 0);

        // Warm cache hit -> zero additional HTTP requests.
        let warm = resolve_server_launch_with(
            "0.11.2",
            HostPlatform::LinuxX86_64,
            env_map(&[("PATH", &bare_str)]),
            Some(make_cfg(false)),
        )
        .unwrap();
        assert_eq!(warm.bin, fetched.bin);
        assert!(warm.kernel.is_some());
        assert!(warm.initrd.is_some());
        assert_eq!(hits.load(Ordering::Relaxed), after_fetch);

        stop.store(true, Ordering::Relaxed);
        let _ = bg.join();
    }
}
