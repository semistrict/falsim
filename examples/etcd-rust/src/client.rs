//! Async etcd v3 HTTP JSON gateway client helpers used by the guest driver.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

/// Raft status snapshot returned by `/v3/maintenance/status`.
#[derive(Clone, Debug)]
pub struct NodeStatus {
    pub member_id: String,
    pub leader_id: String,
    pub raft_term: u64,
}

/// Elected Raft leader node name and term confirmed by quorum status checks.
#[derive(Clone, Debug)]
pub struct LeaderInfo {
    pub node: String,
    pub term: u64,
}

/// Handle to a `POST /v3/kv/put` request sent through the `proxy` node.
pub struct InFlightPut {
    handle: JoinHandle<reqwest::Result<reqwest::Response>>,
}

impl InFlightPut {
    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// Consumes a request that finished before `response_point_async` parked it
    /// and formats an explanatory error.
    pub async fn into_early_exit_err(self) -> anyhow::Error {
        match self.handle.await {
            Ok(outcome) => {
                anyhow!("in-flight proxied PUT ended before response_point hit: {outcome:?}")
            }
            Err(join_err) => anyhow!(join_err)
                .context("in-flight proxied PUT task failed before response_point hit"),
        }
    }

    /// Waits for a delivered reply, verifies `200 OK`, and returns the committed
    /// Raft revision from `header.revision`.
    pub async fn expect_delivered(self, wait: Duration) -> Result<i64> {
        let deadline = Instant::now() + wait;
        let resp = timeout(remaining_budget(deadline, wait)?, self.handle).await???;
        ensure!(
            resp.status().is_success(),
            "expected 200 OK from delivered reply, got {}",
            resp.status()
        );
        let body_bytes = timeout(remaining_budget(deadline, wait)?, resp.bytes())
            .await
            .context("reading delivered put reply body timed out")??;
        let body: Value = serde_json::from_slice(&body_bytes)?;
        parse_i64_field(&body["header"]["revision"])
            .context("missing revision in delivered put reply")
    }

    /// Waits for a suppressed reply and verifies that the proxy aborted the
    /// connection rather than letting the client time out.
    pub async fn expect_suppressed(self, wait: Duration) -> Result<()> {
        let suppressed = timeout(wait, self.handle)
            .await
            .context("suppressed reply timed out instead of aborting")??;
        let Err(err) = suppressed else {
            bail!("suppressed reply must fail on the client");
        };
        ensure!(
            !err.is_timeout(),
            "suppressed reply should abort, not stall: {err}"
        );
        Ok(())
    }
}

/// Async client for the etcd v3 HTTP JSON gateway and the local reply proxy.
#[derive(Clone)]
pub struct EtcdClient {
    client: Client,
}

impl EtcdClient {
    pub fn new() -> Result<Self> {
        let client = Client::builder()
            .connect_timeout(Duration::from_millis(400))
            .build()?;
        Ok(Self { client })
    }

    pub async fn node_status(
        &self,
        node: &str,
        deadline: Instant,
        per_call_cap: Duration,
    ) -> Result<NodeStatus> {
        let v = post_json(
            &self.client,
            &format!("http://{node}:2379/v3/maintenance/status"),
            &json!({}),
            deadline,
            per_call_cap,
        )
        .await?;
        let member_id = v["header"]["member_id"].as_str().unwrap_or("0").to_owned();
        let leader_id = v["leader"].as_str().unwrap_or("0").to_owned();
        let raft_term = parse_u64_field(&v["raftTerm"])
            .or_else(|| parse_u64_field(&v["header"]["raft_term"]))
            .unwrap_or(0);
        Ok(NodeStatus {
            member_id,
            leader_id,
            raft_term,
        })
    }

    /// Waits until `proxy:2379` accepts TCP connections and every node in
    /// `nodes` agrees on a single Raft leader with `raft_term >= min_term`.
    pub async fn wait_cluster_ready(
        &self,
        nodes: &[&str],
        min_term: u64,
        deadline: Instant,
    ) -> Result<LeaderInfo> {
        loop {
            let budget = remaining_budget(deadline, Duration::from_millis(400))?;
            if matches!(
                timeout(budget, TcpStream::connect("proxy:2379")).await,
                Ok(Ok(_))
            ) {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }

        self.find_leader(nodes, nodes.len(), min_term, deadline)
            .await
    }

    /// Waits until at least `min_quorum` nodes in `candidates` agree on the
    /// same non-zero `(leader_id, raft_term)` with `raft_term >= min_term` and
    /// the leader itself reports self-leadership at that exact term.
    pub async fn find_leader(
        &self,
        candidates: &[&str],
        min_quorum: usize,
        min_term: u64,
        deadline: Instant,
    ) -> Result<LeaderInfo> {
        loop {
            let mut statuses = Vec::new();
            for &node in candidates {
                if let Ok(st) = self
                    .node_status(node, deadline, Duration::from_millis(400))
                    .await
                {
                    statuses.push((node, st));
                }
            }
            if statuses.len() >= min_quorum {
                let mut votes: BTreeMap<(String, u64), usize> = BTreeMap::new();
                for (_, st) in &statuses {
                    if st.leader_id != "0" && !st.leader_id.is_empty() && st.raft_term >= min_term {
                        *votes
                            .entry((st.leader_id.clone(), st.raft_term))
                            .or_default() += 1;
                    }
                }
                if let Some(((leader_id, term), count)) = votes.into_iter().max_by_key(|(_, c)| *c)
                    && count >= min_quorum
                    && let Some((node, _)) = statuses.iter().find(|(_, st)| {
                        st.member_id == leader_id
                            && st.leader_id == leader_id
                            && st.raft_term == term
                    })
                {
                    return Ok(LeaderInfo {
                        node: (*node).to_owned(),
                        term,
                    });
                }
            }
            ensure!(
                Instant::now() < deadline,
                "no consistent etcd leader (min_term={min_term}) among {candidates:?}"
            );
            sleep(Duration::from_millis(30)).await;
        }
    }

    /// Revalidates that `expected.node` still reports itself as the Raft leader
    /// at `expected.term` right before injecting a fault against it.
    pub async fn verify_still_leader(
        &self,
        expected: &LeaderInfo,
        deadline: Instant,
    ) -> Result<()> {
        let st = self
            .node_status(&expected.node, deadline, Duration::from_secs(1))
            .await?;
        ensure!(
            st.member_id == st.leader_id && st.raft_term == expected.term,
            "expected {} to remain leader at term {}, got leader_id={} member_id={} term={}",
            expected.node,
            expected.term,
            st.leader_id,
            st.member_id,
            st.raft_term
        );
        Ok(())
    }

    pub async fn put(
        &self,
        candidates: &[&str],
        key: &str,
        val: &str,
        deadline: Instant,
    ) -> Result<i64> {
        let payload = json!({
            "key": B64.encode(key.as_bytes()),
            "value": B64.encode(val.as_bytes()),
        });
        let mut last_err = anyhow!("no candidates");
        while Instant::now() < deadline {
            for &node in candidates {
                match post_json(
                    &self.client,
                    &format!("http://{node}:2379/v3/kv/put"),
                    &payload,
                    deadline,
                    Duration::from_millis(700),
                )
                .await
                {
                    Ok(resp) => {
                        if let Some(rev) = parse_i64_field(&resp["header"]["revision"]) {
                            return Ok(rev);
                        }
                    }
                    Err(e) => last_err = e,
                }
            }
            sleep(Duration::from_millis(30)).await;
        }
        Err(last_err.context(format!("put {key} failed on {candidates:?}")))
    }

    pub async fn delete(&self, candidates: &[&str], key: &str, deadline: Instant) -> Result<i64> {
        let payload = json!({ "key": B64.encode(key.as_bytes()) });
        let mut last_err = anyhow!("no candidates");
        while Instant::now() < deadline {
            for &node in candidates {
                match post_json(
                    &self.client,
                    &format!("http://{node}:2379/v3/kv/deleterange"),
                    &payload,
                    deadline,
                    Duration::from_millis(700),
                )
                .await
                {
                    Ok(resp) => {
                        if let Some(rev) = parse_i64_field(&resp["header"]["revision"]) {
                            return Ok(rev);
                        }
                    }
                    Err(e) => last_err = e,
                }
            }
            sleep(Duration::from_millis(30)).await;
        }
        Err(last_err.context(format!("delete {key} failed on {candidates:?}")))
    }

    pub async fn get_once(
        &self,
        node: &str,
        key: &str,
        serializable: bool,
        deadline: Instant,
        per_call_cap: Duration,
    ) -> Result<(Option<String>, i64)> {
        let payload = json!({
            "key": B64.encode(key.as_bytes()),
            "serializable": serializable,
        });
        let resp = post_json(
            &self.client,
            &format!("http://{node}:2379/v3/kv/range"),
            &payload,
            deadline,
            per_call_cap,
        )
        .await?;
        let rev = parse_i64_field(&resp["header"]["revision"])
            .context("missing revision in range reply")?;
        let value = match resp["kvs"].as_array().and_then(|a| a.first()) {
            Some(entry) => {
                let raw = entry["value"].as_str().unwrap_or("");
                Some(String::from_utf8(B64.decode(raw)?)?)
            }
            None => None,
        };
        Ok((value, rev))
    }

    pub async fn get(
        &self,
        candidates: &[&str],
        key: &str,
        serializable: bool,
        deadline: Instant,
    ) -> Result<(Option<String>, i64)> {
        let mut last_err = anyhow!("no candidates");
        while Instant::now() < deadline {
            for &node in candidates {
                match self
                    .get_once(
                        node,
                        key,
                        serializable,
                        deadline,
                        Duration::from_millis(500),
                    )
                    .await
                {
                    Ok(res) => return Ok(res),
                    Err(e) => last_err = e,
                }
            }
            sleep(Duration::from_millis(30)).await;
        }
        Err(last_err.context(format!("get {key} failed on {candidates:?}")))
    }

    pub async fn compact(&self, node: &str, rev: i64, deadline: Instant) -> Result<()> {
        let _ = post_json(
            &self.client,
            &format!("http://{node}:2379/v3/kv/compaction"),
            &json!({ "revision": rev.to_string(), "physical": true }),
            deadline,
            Duration::from_secs(3),
        )
        .await?;
        Ok(())
    }

    pub async fn defrag(&self, node: &str, deadline: Instant) -> Result<()> {
        let _ = post_json(
            &self.client,
            &format!("http://{node}:2379/v3/maintenance/defragment"),
            &json!({}),
            deadline,
            Duration::from_secs(3),
        )
        .await?;
        Ok(())
    }

    /// Spawns a `POST /v3/kv/put` forwarded through the `proxy` node to
    /// `target_node:2379` so the proxy can hold the committed reply.
    pub fn spawn_proxied_put(&self, target_node: &str, key: &str, val: &str) -> InFlightPut {
        let client = self.client.clone();
        let target = format!("{target_node}:2379");
        let key_header = key.to_owned();
        let payload = json!({
            "key": B64.encode(key.as_bytes()),
            "value": B64.encode(val.as_bytes()),
        });
        let handle = tokio::spawn(async move {
            client
                .post("http://proxy:2379/v3/kv/put")
                .header("content-type", "application/json")
                .header("x-etcd-target", target)
                .header("x-etcd-key", key_header)
                .timeout(Duration::from_secs(10))
                .body(serde_json::to_vec(&payload).expect("serialize put"))
                .send()
                .await
        });
        InFlightPut { handle }
    }
}

pub(crate) fn parse_i64_field(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

fn parse_u64_field(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

fn remaining_budget(deadline: Instant, cap: Duration) -> Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    ensure!(!left.is_zero(), "operation deadline exhausted");
    Ok(left.min(cap))
}

async fn post_json(
    client: &Client,
    url: &str,
    payload: &Value,
    deadline: Instant,
    per_call_cap: Duration,
) -> Result<Value> {
    let budget = remaining_budget(deadline, per_call_cap)?;
    let resp = timeout(
        budget,
        client
            .post(url)
            .header("content-type", "application/json")
            .timeout(budget)
            .body(serde_json::to_vec(payload)?)
            .send(),
    )
    .await
    .with_context(|| format!("POST {url} timed out"))?
    .with_context(|| format!("POST {url}"))?;
    let status = resp.status();
    let body = timeout(remaining_budget(deadline, per_call_cap)?, resp.bytes())
        .await
        .with_context(|| format!("reading response body from {url} timed out"))??;
    ensure!(
        status.is_success(),
        "HTTP {status} from {url}: {}",
        String::from_utf8_lossy(&body)
    );
    Ok(serde_json::from_slice(&body)?)
}
