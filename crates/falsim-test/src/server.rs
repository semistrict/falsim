//! Each selected test owns a server. EOF on its stdin also covers a runner
//! killing a test process on timeout, including nextest retries.
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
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

pub(super) struct Server {
    #[cfg(test)]
    socket: std::path::PathBuf,
    stdin: ChildStdin,
    shutdown: oneshot::Sender<()>,
    exit: JoinHandle<Result<()>>,
    client: Grpc<Channel>,
}

impl Server {
    pub(super) async fn start(dir: &std::path::Path) -> Result<Self> {
        let bin = std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into());
        let bin = std::path::PathBuf::from(bin);
        let bin = if bin.components().count() > 1 {
            std::path::absolute(bin)?
        } else {
            bin
        };
        let mut command = Command::new(&bin);
        // The server resolves workload paths relative to the spec. Keep
        // caller-supplied host paths relative to the caller's own directory.
        for key in [
            "FALSIM_KERNEL",
            "FALSIM_KERNEL_DEBUG",
            "FALSIM_INITRD",
            "FALSIM_HOME",
        ] {
            if let Some(value) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                command.env(key, std::path::absolute(value)?);
            }
        }
        let mut child = command
            .current_dir(dir)
            .args(["cluster", "serve", "--exit-on-stdin-eof"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .with_context(|| format!("starting {bin:?} cluster serve"))?;
        let stdout = child.stdout.take().context("missing server stdout")?;
        // Keep the pipe in the startup future and then Server. Cancellation
        // delivers EOF even if the runtime stops polling the supervisor.
        let stdin = child.stdin.take().context("missing server stdin")?;
        let (shutdown, cancelled) = oneshot::channel();
        let exit = tokio::spawn(async move {
            let _ = cancelled.await;
            let Ok(status) = timeout(Duration::from_secs(5), child.wait()).await else {
                child.kill().await?;
                anyhow::bail!("timed out stopping falsim cluster serve");
            };
            let status = status?;
            ensure!(
                status.success(),
                "falsim cluster serve exited with {status}"
            );
            Ok(())
        });
        let mut lines = BufReader::new(stdout).lines();
        let ready = timeout(Duration::from_secs(30), lines.next_line())
            .await
            .context("waiting for falsim cluster serve")??
            .context("falsim cluster serve exited before announcing its socket")?;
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
            let server = Server::start(std::path::Path::new(".")).await.unwrap();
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
            let server = Server::start(std::path::Path::new(".")).await?;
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
}
