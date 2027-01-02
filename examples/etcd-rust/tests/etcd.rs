//! End-to-end async Rust verification of an unmodified 3-node etcd v3.5.21 cluster.
//!
//! Combines all four guided exploration capabilities against real etcd nodes
//! backed by persistent ext4 VirtIO-blk disks:
//! - `sim::operations_async` drives typed KV writes, deletes, and compactions.
//! - `sim::arm_response_async` + `sim::response_point_async` (via an async
//!   `hyper` reverse proxy node) holds a committed `POST /v3/kv/put` reply
//!   after Raft commits it and before the client sees `200 OK`.
//! - `sim::explore_alternatives_async` branches from that parked-reply
//!   checkpoint across delivery, leader crash, and leader isolation.
//! - `sim::audit_map_async` compares live reads against a disposable copy that
//!   runs compaction, defragmentation, and a leader power-loss restart.
//! - `GuestMonitor` enforces bounded recovery after real hypervisor crash and
//!   partition events plus monotonic read revisions across failovers.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use falsim_test::ltl::{
    GuestMonitor, LtlProperty, LtlPropertyStatus, SnapshotEvent, SnapshotView, always,
    eventually_within, named, pure, thunk,
};
use falsim_test::{
    ClusterSpecFile, DiskFaults, Explore, Suite, sdk,
    sim::{self, AuditVariant, Observation, ResponseAction},
    spec::{NetworkSpecFile, NodeSpecFile},
};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, sleep, timeout};

/// Multi-arch manifest list for official `quay.io/coreos/etcd:v3.5.21`
/// (resolves both `linux/amd64` and `linux/arm64`).
const ETCD_IMAGE: &str =
    "quay.io/coreos/etcd:v3.5.21@sha256:a3ccd299377af4b9968d8cbaaf9722fe354297f11908f74a846075e1e5f4ee89";

const ETCD_NODES: [&str; 3] = ["etcd1", "etcd2", "etcd3"];
const REPLY_SITE: &str = "etcd.put.reply";
const HANDOFF_KEY: &str = "handoff";
const PROP_RECOVERY: &str = "committed_write_recovers_after_fault";
const PROP_MONOTONIC: &str = "monotonic_read_revision";
const SCENARIO_MONOTONIC: &str = "etcd_monotonic_reads";

fn parse_i64_field(value: &Value) -> Option<i64> {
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

// ---------------------------------------------------------------------------
// Async proxy node: holds committed etcd PUT replies at `response_point_async`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct PutReplyHit {
    target: String,
    key: String,
    revision: i64,
}

async fn proxy_request(
    client: Client,
    req: Request<Incoming>,
) -> std::result::Result<Response<Full<Bytes>>, io::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let target = req
        .headers()
        .get("x-etcd-target")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let key = req
        .headers()
        .get("x-etcd-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    if target.is_empty() {
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::new()))
            .expect("valid response"));
    }

    let req_body = req
        .into_body()
        .collect()
        .await
        .map_err(io::Error::other)?
        .to_bytes();

    let upstream = client
        .post(format!("http://{target}{path}"))
        .header("content-type", "application/json")
        .timeout(Duration::from_secs(5))
        .body(req_body)
        .send()
        .await
        .map_err(io::Error::other)?;
    let status = upstream.status();
    let resp_body = upstream.bytes().await.map_err(io::Error::other)?;

    if method == hyper::Method::POST && path == "/v3/kv/put" && status.is_success() {
        let parsed: Value = serde_json::from_slice(&resp_body).map_err(io::Error::other)?;
        let revision = parse_i64_field(&parsed["header"]["revision"])
            .ok_or_else(|| io::Error::other("missing revision in etcd put reply"))?;
        let ctx = PutReplyHit {
            target,
            key,
            revision,
        };
        // Park after etcd committed the write to Raft and before returning
        // `200 OK` to the client. Returning Err aborts the connection without
        // writing any HTTP response bytes.
        if !sim::response_point_async(REPLY_SITE, ctx)
            .await
            .map_err(io::Error::other)?
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "suppressed",
            ));
        }
    }

    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(resp_body))
        .expect("valid response"))
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "service entry point in the guest"]
async fn reply_proxy() -> Result<()> {
    if std::env::var_os("ETCD_REPLY_PROXY").is_none() {
        return Ok(());
    }
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .build()?;
    let listener = TcpListener::bind("0.0.0.0:2379").await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let client = client.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            if let Err(err) = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(io, service_fn(move |req| proxy_request(client.clone(), req)))
                .await
            {
                let msg = err.to_string();
                if !msg.contains("suppressed") {
                    eprintln!("reply_proxy error: {msg}");
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Async etcd client helpers used by the guest driver
// ---------------------------------------------------------------------------

struct NodeStatus {
    member_id: String,
    leader_id: String,
    raft_term: u64,
}

#[derive(Clone, Debug)]
struct LeaderInfo {
    node: String,
    term: u64,
}

async fn node_status(
    client: &Client,
    node: &str,
    deadline: Instant,
    per_call_cap: Duration,
) -> Result<NodeStatus> {
    let v = post_json(
        client,
        &format!("http://{node}:2379/v3/maintenance/status"),
        &json!({}),
        deadline,
        per_call_cap,
    )
    .await?;
    let member_id = v["header"]["member_id"]
        .as_str()
        .unwrap_or("0")
        .to_owned();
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

async fn wait_cluster_ready(
    client: &Client,
    min_term: u64,
    deadline: Instant,
) -> Result<LeaderInfo> {
    loop {
        let budget = remaining_budget(deadline, Duration::from_millis(400))?;
        if matches!(timeout(budget, TcpStream::connect("proxy:2379")).await, Ok(Ok(_))) {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }

    find_leader(client, &ETCD_NODES, ETCD_NODES.len(), min_term, deadline).await
}

/// Waits until at least `min_quorum` nodes in `candidates` agree on the same
/// non-zero `(leader_id, raft_term)` with `raft_term >= min_term` AND the
/// leader itself reports self-leadership at that exact term.
async fn find_leader(
    client: &Client,
    candidates: &[&str],
    min_quorum: usize,
    min_term: u64,
    deadline: Instant,
) -> Result<LeaderInfo> {
    loop {
        let mut statuses = Vec::new();
        for &node in candidates {
            if let Ok(st) = node_status(client, node, deadline, Duration::from_millis(400)).await {
                statuses.push((node, st));
            }
        }
        if statuses.len() >= min_quorum {
            let mut votes: BTreeMap<(String, u64), usize> = BTreeMap::new();
            for (_, st) in &statuses {
                if st.leader_id != "0" && !st.leader_id.is_empty() && st.raft_term >= min_term {
                    *votes.entry((st.leader_id.clone(), st.raft_term)).or_default() += 1;
                }
            }
            if let Some(((leader_id, term), count)) = votes.into_iter().max_by_key(|(_, c)| *c)
                && count >= min_quorum
                && let Some((node, _)) = statuses.iter().find(|(_, st)| {
                    st.member_id == leader_id && st.leader_id == leader_id && st.raft_term == term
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

/// Revalidates that `expected.node` still reports itself as the Raft leader at
/// `expected.term` right before injecting a fault against it.
async fn verify_still_leader(
    client: &Client,
    expected: &LeaderInfo,
    deadline: Instant,
) -> Result<()> {
    let st = node_status(client, &expected.node, deadline, Duration::from_secs(1)).await?;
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

async fn etcd_put(
    client: &Client,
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
                client,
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

async fn etcd_delete(
    client: &Client,
    candidates: &[&str],
    key: &str,
    deadline: Instant,
) -> Result<i64> {
    let payload = json!({ "key": B64.encode(key.as_bytes()) });
    let mut last_err = anyhow!("no candidates");
    while Instant::now() < deadline {
        for &node in candidates {
            match post_json(
                client,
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

async fn etcd_get_once(
    client: &Client,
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
        client,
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

async fn etcd_get(
    client: &Client,
    candidates: &[&str],
    key: &str,
    serializable: bool,
    deadline: Instant,
) -> Result<(Option<String>, i64)> {
    let mut last_err = anyhow!("no candidates");
    while Instant::now() < deadline {
        for &node in candidates {
            match etcd_get_once(
                client,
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

async fn etcd_compact(client: &Client, node: &str, rev: i64, deadline: Instant) -> Result<()> {
    let _ = post_json(
        client,
        &format!("http://{node}:2379/v3/kv/compaction"),
        &json!({ "revision": rev.to_string(), "physical": true }),
        deadline,
        Duration::from_secs(3),
    )
    .await?;
    Ok(())
}

async fn etcd_defrag(client: &Client, node: &str, deadline: Instant) -> Result<()> {
    let _ = post_json(
        client,
        &format!("http://{node}:2379/v3/maintenance/defragment"),
        &json!({}),
        deadline,
        Duration::from_secs(3),
    )
    .await?;
    Ok(())
}

/// Reads every key in `keys` linearly and reports each individual read
/// revision to `monitor` so individual regressions cannot be masked by a max.
async fn read_all_keys(
    client: &Client,
    candidates: &[&str],
    keys: &[String],
    monitor: &mut GuestMonitor,
    deadline: Instant,
) -> Result<BTreeMap<String, Option<String>>> {
    let mut out = BTreeMap::new();
    for k in keys {
        let (val, rev) = etcd_get(client, candidates, k, false, deadline).await?;
        monitor.observe_async(None, "read_rev", rev).await?;
        out.insert(k.clone(), val);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Cluster spec, operations, audits, and LTL properties
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
enum EtcdOp {
    Put { key: String, val: String },
    Delete { key: String },
    Compact,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
enum RecoveryAction {
    Deliver,
    SuppressAndCrashLeader,
    SuppressAndPartitionLeader,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum AuditOp {
    Compact,
    Defrag,
    CrashAndRestartLeader,
    ReadAll,
}

fn locate_runtime_dir() -> PathBuf {
    for candidate in [
        PathBuf::from("runtime"),
        PathBuf::from("examples/etcd-rust/runtime"),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("runtime"),
    ] {
        if candidate.is_dir() {
            return candidate;
        }
    }
    PathBuf::from("runtime")
}

fn etcd_node_spec(name: &str, clock_skew_ms: i64) -> NodeSpecFile {
    NodeSpecFile {
        name: name.into(),
        image: Some(ETCD_IMAGE.into()),
        mem_mib: Some(256),
        disk_mib: Some(192),
        disk_mount: Some("/etcd-data".into()),
        clock_skew_ms,
        command: vec![
            "/usr/local/bin/etcd".into(),
            format!("--name={name}"),
            "--data-dir=/etcd-data/node".into(),
            "--listen-client-urls=http://0.0.0.0:2379".into(),
            format!("--advertise-client-urls=http://{name}:2379"),
            "--listen-peer-urls=http://0.0.0.0:2380".into(),
            format!("--initial-advertise-peer-urls=http://{name}:2380"),
            "--initial-cluster=etcd1=http://etcd1:2380,etcd2=http://etcd2:2380,etcd3=http://etcd3:2380".into(),
            "--initial-cluster-token=falsim-etcd".into(),
            "--initial-cluster-state=new".into(),
            "--heartbeat-interval=50".into(),
            "--election-timeout=250".into(),
            "--quota-backend-bytes=33554432".into(),
            "--auto-compaction-retention=0".into(),
            "--log-level=error".into(),
        ],
        ..NodeSpecFile::default()
    }
}

fn etcd_suite(serializable: bool) -> Suite {
    let mode = if serializable {
        "serializable"
    } else {
        "linearizable"
    };
    let spec = ClusterSpecFile {
        name: format!("etcd-{mode}"),
        network: NetworkSpecFile {
            latency_ms: Some(1),
            jitter_us: Some(200),
            ..NetworkSpecFile::default()
        },
        nodes: vec![
            etcd_node_spec("etcd1", 0),
            etcd_node_spec("etcd2", 17),
            etcd_node_spec("etcd3", 37),
            NodeSpecFile {
                name: "proxy".into(),
                mem_mib: Some(128),
                env: vec!["ETCD_REPLY_PROXY=1".into()],
                entrypoint: Some(vec!["/app/.falsim-test".into()]),
                command: vec![
                    "--exact".into(),
                    "reply_proxy".into(),
                    "--ignored".into(),
                    "--nocapture".into(),
                    "--test-threads=1".into(),
                ],
                ..NodeSpecFile::default()
            },
            NodeSpecFile {
                name: "driver".into(),
                mem_mib: Some(128),
                env: vec![format!("ETCD_READ_MODE={mode}")],
                ..NodeSpecFile::default()
            },
        ],
        ..ClusterSpecFile::default()
    };

    // Use partial_flush_on_crash_ppm (leaving torn_write_on_crash_ppm at 0 so
    // ext4 remains mountable across simulated power-loss crashes).
    let disk_faults = DiskFaults {
        partial_flush_on_crash_ppm: 500_000,
        arm_after_mount: true,
        ..DiskFaults::default()
    };

    let explore = Explore::new(6)
        .operations()
        .disk_faults(disk_faults)
        .minimize(if serializable { 12 } else { 1 });

    let explore = if serializable {
        explore
    } else {
        explore.check_coverage(|report| {
            ensure!(
                !report.alternatives.is_empty(),
                "expected at least one explore_alternatives checkpoint"
            );
            for cp in &report.alternatives {
                ensure!(
                    cp.missing.is_empty(),
                    "missing alternative choices at {}: {:?}",
                    cp.checkpoint,
                    cp.missing
                );
                ensure!(cp.choices.len() == 3, "expected 3 recovery choices");
                for choice in &cp.choices {
                    ensure!(
                        choice.passed >= 1,
                        "expected passing run for {:?}",
                        choice.value
                    );
                }
            }
            for probe in [
                "etcd-put",
                "etcd-delete",
                "etcd-compact",
                "etcd-reply-parked",
                "etcd-audit-ok",
                "etcd-crash-recovered",
                "etcd-partition-recovered",
            ] {
                ensure!(
                    report.probes.iter().any(|p| p.contains(probe)),
                    "expected probe {probe} to be hit"
                );
            }
            Ok(())
        })
    };

    Suite::new(spec)
        .test_node("driver")
        .runtime_dir(locate_runtime_dir())
        .seed(42)
        .timeout_ms(60_000)
        .wall_timeout_ms(180_000)
        .explore(explore)
}

fn is_driver_read_event(s: &SnapshotView<'_>) -> bool {
    s.current_node() == "driver"
        && matches!(
            s.current_event(),
            Some(SnapshotEvent::ObsUpdate { key, .. }) if key == "read_rev"
        )
}

fn ltl_properties() -> Vec<LtlProperty> {
    // Require a fresh driver `read_rev` observation *after* the fault event so
    // a stale pre-fault read already in the snapshot cannot discharge recovery.
    let recovery = LtlProperty::new(
        PROP_RECOVERY,
        always(|s: &SnapshotView<'_>| {
            let Some(rev) = s.obs_i64("driver", "committed_rev") else {
                return pure(true);
            };
            let fault = named("node_crashed", s.node_crashed(None))
                .or(named("net_partition", s.net_partition()));
            fault.implies(eventually_within(
                Duration::from_secs(5),
                thunk(
                    "post_fault_read_serves_committed_rev",
                    move |s: &SnapshotView<'_>| {
                        is_driver_read_event(s)
                            && s.obs_i64("driver", "read_rev").is_some_and(|r| r >= rev)
                    },
                ),
            ))
        }),
    )
    .description(
        "committed write stays readable within 5s virtual time after leader crash or partition",
    )
    .scenario("etcd_fault_recovery");

    // Gate on actual `read_rev` observations so unrelated ticks or fault events
    // do not accumulate redundant inner `always` checks.
    let monotonic = LtlProperty::new(
        PROP_MONOTONIC,
        always(|s: &SnapshotView<'_>| {
            if !is_driver_read_event(s) {
                return pure(true);
            }
            let Some(r1) = s.obs_i64("driver", "read_rev") else {
                return pure(true);
            };
            always(thunk(
                "read_rev_non_decreasing",
                move |s: &SnapshotView<'_>| {
                    !is_driver_read_event(s)
                        || s.obs_i64("driver", "read_rev").is_none_or(|r2| r2 >= r1)
                },
            ))
        }),
    )
    .description("observed read revisions never move backwards across failovers or partitions")
    .scenario(SCENARIO_MONOTONIC);

    vec![recovery, monotonic]
}

fn operation_seeds() -> Vec<Vec<EtcdOp>> {
    use EtcdOp::*;
    vec![vec![
        Put {
            key: "alpha".into(),
            val: "v1".into(),
        },
        Put {
            key: "beta".into(),
            val: "v1".into(),
        },
        Delete { key: "beta".into() },
        Compact,
        Put {
            key: "alpha".into(),
            val: "v2".into(),
        },
    ]]
}

async fn run_etcd_workload(serializable: bool) -> Result<()> {
    let client = Client::builder()
        .connect_timeout(Duration::from_millis(400))
        .build()?;
    let _initial_leader =
        wait_cluster_ready(&client, 1, Instant::now() + Duration::from_secs(20)).await?;
    let mut monitor = GuestMonitor::start_async(ltl_properties()).await?;

    let mut model: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut all_keys: BTreeSet<String> = BTreeSet::new();
    let mut latest_rev = 0i64;
    let mut compacted_rev = 0i64;

    // 1. Explore typed operations from a warm, already-elected 3-node cluster.
    for op in sim::operations_async(&operation_seeds()).await? {
        let op_deadline = Instant::now() + Duration::from_secs(10);
        match op {
            EtcdOp::Put { key, val } => {
                let rev = etcd_put(&client, &ETCD_NODES, &key, &val, op_deadline).await?;
                latest_rev = latest_rev.max(rev);
                all_keys.insert(key.clone());
                model.insert(key, Some(val));
                monitor
                    .observe_async(None, "committed_rev", latest_rev)
                    .await?;
                sdk::probe!("etcd-put");
            }
            EtcdOp::Delete { key } => {
                let rev = etcd_delete(&client, &ETCD_NODES, &key, op_deadline).await?;
                latest_rev = latest_rev.max(rev);
                all_keys.insert(key.clone());
                model.insert(key, None);
                monitor
                    .observe_async(None, "committed_rev", latest_rev)
                    .await?;
                sdk::probe!("etcd-delete");
            }
            EtcdOp::Compact => {
                if latest_rev > compacted_rev {
                    let leader = find_leader(&client, &ETCD_NODES, 2, 1, op_deadline).await?;
                    etcd_compact(&client, &leader.node, latest_rev, op_deadline).await?;
                    compacted_rev = latest_rev;
                    sdk::probe!("etcd-compact");
                }
            }
        }
    }

    // 2. Arm a response intervention on `proxy`, send a PUT to the verified
    //    current leader through it, and wait until Raft commits the write while
    //    its `200 OK` reply is parked inside the proxy.
    let handoff_deadline = Instant::now() + Duration::from_secs(10);
    let leader = find_leader(&client, &ETCD_NODES, 3, 1, handoff_deadline).await?;
    let others: Vec<&str> = ETCD_NODES
        .iter()
        .copied()
        .filter(|&n| n != leader.node)
        .collect();
    let arm = sim::arm_response_async("proxy", REPLY_SITE, json!({ "key": HANDOFF_KEY })).await?;
    let put_client = client.clone();
    let put_target = format!("{}:2379", leader.node);
    let mut in_flight = tokio::spawn(async move {
        let payload = json!({
            "key": B64.encode(HANDOFF_KEY.as_bytes()),
            "value": B64.encode(b"committed-1"),
        });
        put_client
            .post("http://proxy:2379/v3/kv/put")
            .header("content-type", "application/json")
            .header("x-etcd-target", put_target)
            .header("x-etcd-key", HANDOFF_KEY)
            .timeout(Duration::from_secs(10))
            .body(serde_json::to_vec(&payload).expect("serialize put"))
            .send()
            .await
    });

    let poll_deadline = Instant::now() + Duration::from_secs(10);
    let hit = loop {
        if let Some(hit) = arm.poll_async::<PutReplyHit>().await? {
            break hit;
        }
        if in_flight.is_finished() {
            let outcome = (&mut in_flight).await?;
            bail!("in-flight proxied PUT ended before response_point hit: {outcome:?}");
        }
        ensure!(
            Instant::now() < poll_deadline,
            "timed out waiting for proxy response_point hit"
        );
        sleep(Duration::from_millis(10)).await;
    };
    ensure!(
        hit.context.target == format!("{}:2379", leader.node),
        "proxy replied from unexpected node {}",
        hit.context.target
    );
    verify_still_leader(&client, &leader, Instant::now() + Duration::from_secs(2)).await?;
    let held_rev = hit.context.revision;
    latest_rev = latest_rev.max(held_rev);
    all_keys.insert(HANDOFF_KEY.into());
    model.insert(HANDOFF_KEY.into(), Some("committed-1".into()));
    monitor
        .observe_async(None, "committed_rev", latest_rev)
        .await?;
    sdk::probe!("etcd-reply-parked");

    // 3. Branch every recovery fate from that exact live checkpoint.
    let action = sim::explore_alternatives_async(&[
        RecoveryAction::Deliver,
        RecoveryAction::SuppressAndCrashLeader,
        RecoveryAction::SuppressAndPartitionLeader,
    ])
    .await?;

    match action {
        RecoveryAction::Deliver => {
            arm.resolve_async(ResponseAction::Deliver).await?;
            let resp = timeout(Duration::from_secs(5), in_flight).await???;
            ensure!(resp.status().is_success(), "expected 200 OK from delivered reply");
            let body: Value = serde_json::from_slice(&resp.bytes().await?)?;
            ensure!(
                parse_i64_field(&body["header"]["revision"]) == Some(held_rev),
                "delivered revision mismatch"
            );
            let read_deadline = Instant::now() + Duration::from_secs(5);
            let (val, rev) = etcd_get(&client, &ETCD_NODES, HANDOFF_KEY, false, read_deadline).await?;
            sdk::always!(
                val.as_deref() == Some("committed-1") && rev >= latest_rev,
                "delivered-write-readable"
            );
            monitor.observe_async(None, "read_rev", rev).await?;

            // 4. Disposable guided audit: compare live reads (including deleted
            //    keys so resurrection is detectable) against a copy that
            //    compacts, defragments, and power-loss restarts the leader.
            let tracked_keys: Vec<String> = all_keys.iter().cloned().collect();
            let audit_leader = leader.clone();
            let audit_rev = rev;
            let programs = [
                AuditVariant::new("live", vec![AuditOp::ReadAll]).timeout_ms(10_000),
                AuditVariant::new(
                    "compact-defrag-restart",
                    vec![
                        AuditOp::Compact,
                        AuditOp::Defrag,
                        AuditOp::CrashAndRestartLeader,
                        AuditOp::ReadAll,
                    ],
                )
                .timeout_ms(20_000),
            ];
            let results = sim::audit_map_async(
                "compact-defrag-restart",
                &programs,
                async |variant, ops| {
                    let budget = if variant == "live" {
                        Duration::from_secs(8)
                    } else {
                        Duration::from_secs(18)
                    };
                    let audit_deadline = Instant::now() + budget;
                    let mut steps = Vec::new();
                    let mut crashed = false;
                    for op in ops {
                        match op {
                            AuditOp::Compact => {
                                if audit_rev > compacted_rev {
                                    etcd_compact(&client, &audit_leader.node, audit_rev, audit_deadline)
                                        .await?;
                                }
                                steps.push("compact");
                            }
                            AuditOp::Defrag => {
                                etcd_defrag(&client, &audit_leader.node, audit_deadline).await?;
                                steps.push("defrag");
                            }
                            AuditOp::CrashAndRestartLeader => {
                                verify_still_leader(&client, &audit_leader, audit_deadline).await?;
                                sim::call_async("crash", json!({ "node": audit_leader.node }))
                                    .await?;
                                monitor.poll_async().await?;
                                ensure!(
                                    monitor.next_deadline_ns().is_some(),
                                    "audit crash must open a post-fault recovery deadline"
                                );
                                crashed = true;
                                sim::call_async("restart", json!({ "node": audit_leader.node }))
                                    .await?;
                                let rejoined =
                                    wait_cluster_ready(&client, audit_leader.term + 1, audit_deadline)
                                        .await?;
                                ensure!(
                                    rejoined.term > audit_leader.term,
                                    "restarted cluster must advance beyond term {}",
                                    audit_leader.term
                                );
                                steps.push("restart");
                            }
                            AuditOp::ReadAll => {
                                let kvs = read_all_keys(
                                    &client,
                                    &ETCD_NODES,
                                    &tracked_keys,
                                    &mut monitor,
                                    audit_deadline,
                                )
                                .await?;
                                if crashed {
                                    ensure!(
                                        monitor.next_deadline_ns().is_none(),
                                        "audit restart must discharge its recovery obligation"
                                    );
                                }
                                steps.push("read");
                                return Ok(Observation::new(
                                    format!("{variant}:{}", steps.join("+")),
                                    kvs,
                                ));
                            }
                        }
                    }
                    bail!("audit variant {variant} ran no ReadAll")
                },
            )
            .await?;
            sdk::always!(results[0].value == model, "audit-live-matches-model");
            sdk::always!(
                results[0].value == results[1].value,
                "audit-compact-restart-preserves-kv"
            );
            sdk::probe!("etcd-audit-ok");
        }
        RecoveryAction::SuppressAndCrashLeader => {
            arm.resolve_async(ResponseAction::Suppress).await?;
            let suppressed = timeout(Duration::from_secs(2), in_flight)
                .await
                .context("suppressed reply timed out instead of aborting")??;
            let err = suppressed.expect_err("suppressed reply must fail on the client");
            ensure!(
                !err.is_timeout(),
                "suppressed reply should abort, not stall: {err}"
            );

            let fault_deadline = Instant::now() + Duration::from_secs(10);
            verify_still_leader(&client, &leader, fault_deadline).await?;

            // Real hypervisor crash of the leader emits `node_crashed` on the
            // canonical feed and opens the 5s bounded LTL recovery obligation.
            sim::call_async("crash", json!({ "node": leader.node })).await?;
            monitor.poll_async().await?;
            ensure!(
                monitor.next_deadline_ns().is_some(),
                "expected pending fault-recovery deadline after leader crash"
            );

            // Wait for the surviving majority to elect a new leader in a
            // strictly higher term (etcd's /v3/maintenance/status updates
            // `leader` on SoftState before `raftTerm` advances on apply).
            let new_leader =
                find_leader(&client, &others, 2, leader.term + 1, fault_deadline).await?;
            ensure!(
                new_leader.node != leader.node && new_leader.term > leader.term,
                "majority must elect a new leader in a higher term (old={leader:?}, new={new_leader:?})"
            );
            let (val, rev) = etcd_get(&client, &others, HANDOFF_KEY, false, fault_deadline).await?;
            sdk::always!(
                val.as_deref() == Some("committed-1") && rev >= latest_rev,
                "crashed-leader-write-survives"
            );
            monitor.observe_async(None, "read_rev", rev).await?;
            ensure!(
                monitor.next_deadline_ns().is_none(),
                "expected recovery obligation to be discharged after majority read"
            );

            // Restart the crashed leader and verify it rejoins cleanly.
            sim::call_async("restart", json!({ "node": leader.node })).await?;
            let _ = wait_cluster_ready(
                &client,
                new_leader.term,
                Instant::now() + Duration::from_secs(15),
            )
            .await?;
            sdk::probe!("etcd-crash-recovered");
        }
        RecoveryAction::SuppressAndPartitionLeader => {
            arm.resolve_async(ResponseAction::Suppress).await?;
            let suppressed = timeout(Duration::from_secs(2), in_flight)
                .await
                .context("suppressed reply timed out instead of aborting")??;
            let err = suppressed.expect_err("suppressed reply must fail on the client");
            ensure!(
                !err.is_timeout(),
                "suppressed reply should abort, not stall: {err}"
            );

            let fault_deadline = Instant::now() + Duration::from_secs(10);
            verify_still_leader(&client, &leader, fault_deadline).await?;

            // Partition the old leader from the other two etcd nodes while the
            // driver can still reach all three.
            sim::call_async("partition", json!({ "a": [leader.node], "b": others })).await?;
            monitor.poll_async().await?;
            ensure!(
                monitor.next_deadline_ns().is_some(),
                "expected pending fault-recovery deadline after leader partition"
            );

            // First confirm the surviving majority elects a new leader in a
            // strictly higher term and still serves the held `committed-1`
            // write via a real Range RPC before overwriting it.
            let new_leader =
                find_leader(&client, &others, 2, leader.term + 1, fault_deadline).await?;
            ensure!(
                new_leader.node != leader.node && new_leader.term > leader.term,
                "majority must elect a new leader in a higher term (old={leader:?}, new={new_leader:?})"
            );
            let (survived_val, survived_rev) =
                etcd_get(&client, &others, HANDOFF_KEY, false, fault_deadline).await?;
            sdk::always!(
                survived_val.as_deref() == Some("committed-1") && survived_rev >= latest_rev,
                "partitioned-leader-write-survives"
            );
            monitor.observe_async(None, "read_rev", survived_rev).await?;
            ensure!(
                monitor.next_deadline_ns().is_none(),
                "expected recovery obligation to be discharged by majority read"
            );

            // Now advance the majority to `committed-2` and observe it via a
            // real linearizable Range read on the majority.
            let rev2 =
                etcd_put(&client, &others, HANDOFF_KEY, "committed-2", fault_deadline).await?;
            ensure!(rev2 > latest_rev, "expected newer revision on majority");
            monitor.observe_async(None, "committed_rev", rev2).await?;
            let (maj_val, maj_rev) =
                etcd_get(&client, &others, HANDOFF_KEY, false, fault_deadline).await?;
            ensure!(
                maj_val.as_deref() == Some("committed-2") && maj_rev >= rev2,
                "majority must serve committed-2 at rev >= {rev2}"
            );
            monitor.observe_async(None, "read_rev", maj_rev).await?;

            // Probe the isolated old leader directly:
            // - Serializable (`serializable: true`): the isolated old leader
            //   serves stale `committed-1` at `held_rev < maj_rev`, triggering
            //   `monotonic_read_revision`.
            // - Linearizable (`serializable: false`): the isolated old leader
            //   cannot confirm quorum, so the direct read fails and the client
            //   reads `committed-2` at `maj_rev` from the surviving majority.
            if serializable {
                let (stale_val, stale_rev) = etcd_get_once(
                    &client,
                    &leader.node,
                    HANDOFF_KEY,
                    true,
                    fault_deadline,
                    Duration::from_secs(2),
                )
                .await
                .with_context(|| format!("expected isolated {} to answer serializable read", leader.node))?;
                ensure!(
                    stale_val.as_deref() == Some("committed-1")
                        && stale_rev == held_rev
                        && stale_rev < maj_rev,
                    "expected isolated {} to serve stale committed-1 at rev {held_rev} (< {maj_rev}), got {stale_val:?} at {stale_rev}",
                    leader.node
                );
                monitor.observe_async(None, "read_rev", stale_rev).await?;
                sdk::always!(
                    stale_val.as_deref() == Some("committed-2") && stale_rev >= maj_rev,
                    "partitioned-read-not-stale"
                );
            } else {
                let isolated_res = etcd_get_once(
                    &client,
                    &leader.node,
                    HANDOFF_KEY,
                    false,
                    Instant::now() + Duration::from_millis(600),
                    Duration::from_millis(500),
                )
                .await;
                ensure!(
                    isolated_res.is_err(),
                    "isolated old leader {} must not serve a linearizable read: {isolated_res:?}",
                    leader.node
                );
                let (val, observed_rev) =
                    etcd_get(&client, &others, HANDOFF_KEY, false, fault_deadline).await?;
                monitor.observe_async(None, "read_rev", observed_rev).await?;
                sdk::always!(
                    val.as_deref() == Some("committed-2") && observed_rev >= maj_rev,
                    "partitioned-read-not-stale"
                );
            }

            sim::call_async("heal", json!({})).await?;
            sdk::probe!("etcd-partition-recovered");
        }
    }

    let verdicts = monitor.finish_async().await?;
    for v in &verdicts {
        let expected_pass = match (v.id.as_str(), action) {
            // `Deliver` injects no fault in the parent branch (the crash inside
            // the disposable audit is discarded), so the fault-recovery
            // implication is vacuous (`Unmet`) there and must `Pass` on both
            // fault branches.
            (PROP_RECOVERY, RecoveryAction::Deliver) => {
                matches!(v.status, LtlPropertyStatus::Pass | LtlPropertyStatus::Unmet)
            }
            _ => v.status == LtlPropertyStatus::Pass,
        };
        ensure!(
            expected_pass,
            "LTL property {} finished with {:?} on {:?}",
            v.id,
            v.status,
            action
        );
    }
    Ok(())
}

/// Passing campaign: linearizable reads satisfy bounded fault recovery,
/// monotonic revisions, held-reply alternatives, and disposable compaction
/// audits on a real 3-node etcd v3.5.21 cluster.
#[falsim_test::test(etcd_suite(false))]
async fn linearizable_recovery() -> Result<()> {
    run_etcd_workload(false).await
}

/// Deliberately failing campaign: enabling `serializable: true` lets an
/// isolated old leader serve a stale revision after the new majority committed
/// a newer write, violating `monotonic_read_revision` and exporting a
/// minimized `repro.json`.
#[falsim_test::test(etcd_suite(true))]
#[ignore = "deliberately fails with a stale serializable read to produce a minimized repro.json"]
async fn serializable_stale_read() -> Result<()> {
    run_etcd_workload(true).await
}

fn replay_repro(repro: &Path) -> Result<Value> {
    let bin = std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into());
    let output = Command::new(bin)
        .args(["replay-repro", "--json"])
        .arg(repro)
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(output.status.success(), "replay-repro failed: {stderr}");
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn assert_only_monotonic_reason(reasons: &Value, context: &str) {
    let list = reasons
        .as_array()
        .unwrap_or_else(|| panic!("{context}: expected failure_reasons array, got {reasons}"));
    assert_eq!(list.len(), 1, "{context}: {list:?}");
    let reason = list[0].as_str().unwrap_or("");
    assert!(
        reason.starts_with(&format!("ltl \"{PROP_MONOTONIC}\""))
            && reason.contains(&format!("scenario=\"{SCENARIO_MONOTONIC}\"")),
        "{context}: unexpected reason {reason:?}"
    );
}

/// Runs the deliberately failing `serializable_stale_read` campaign as a child
/// process, verifies that `GuestMonitor` catches `monotonic_read_revision` (and
/// no unrelated failure), and checks that `falsim replay-repro` reproduces the
/// exact minimized failure.
#[test]
fn serializable_stale_read_fails_and_replays() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "serializable_stale_read",
            "--ignored",
            "--nocapture",
        ])
        .env("TMPDIR", temp.path())
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    ensure!(
        !output.status.success(),
        "expected serializable_stale_read to fail, got success:\n{stderr}"
    );
    let report_path: PathBuf = stderr
        .lines()
        .find_map(|s| s.strip_prefix("Falsim report: "))
        .with_context(|| format!("missing Falsim report path in stderr:\n{stderr}"))?
        .into();
    let report: Value = serde_json::from_slice(&std::fs::read(&report_path)?)?;
    assert_eq!(report["verdict"], "failed", "{stderr}");
    assert_eq!(report["errors"], 0, "{stderr}");

    // Only `SuppressAndPartitionLeader` may fail; `Deliver` and
    // `SuppressAndCrashLeader` must still pass.
    let choices = report["alternatives"][0]["choices"]
        .as_array()
        .expect("alternative choices");
    assert_eq!(choices.len(), 3, "{choices:?}");
    assert_eq!(choices[0]["value"], "Deliver");
    assert_eq!(choices[0]["failed"], 0, "{choices:?}");
    assert_eq!(choices[1]["value"], "SuppressAndCrashLeader");
    assert_eq!(choices[1]["failed"], 0, "{choices:?}");
    assert_eq!(choices[2]["value"], "SuppressAndPartitionLeader");
    assert!(
        choices[2]["failed"].as_u64().unwrap_or(0) >= 1,
        "{choices:?}"
    );

    let monotonic = &report["properties"][PROP_MONOTONIC];
    assert_eq!(monotonic["kind"], "ltl", "{monotonic}");
    assert_eq!(monotonic["false_hits"], 1, "{monotonic}");
    let recovery = &report["properties"][PROP_RECOVERY];
    assert_eq!(recovery["kind"], "ltl", "{recovery}");
    assert_eq!(recovery["false_hits"], 0, "{recovery}");
    // `SuppressAndCrashLeader` finishes cleanly and records `true_hits = 1`;
    // `SuppressAndPartitionLeader` discharges its recovery deadline before
    // fail-fast stops on `monotonic_read_revision` prior to `finish_async()`.
    assert!(
        recovery["true_hits"].as_u64().unwrap_or(0) >= 1,
        "expected {PROP_RECOVERY} to pass on crash recovery: {recovery}"
    );
    assert!(
        report["properties"]["audit-compact-restart-preserves-kv"]["true_hits"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected compact/defrag/restart audit to run: {}",
        report["properties"]
    );

    let first = &report["first_failure"];
    assert_only_monotonic_reason(&first["failure_reasons"], "first_failure");
    assert_eq!(first["interventions"][0]["site"], REPLY_SITE, "{first}");
    assert_eq!(first["interventions"][0]["decision"], "suppress", "{first}");
    assert_eq!(
        first["lineage"][0]["alternatives"][0]["value"],
        "SuppressAndPartitionLeader",
        "{first}"
    );

    if !report["minimized_failure"].is_null() {
        assert_only_monotonic_reason(
            &report["minimized_failure"]["outcome"]["failure_reasons"],
            "minimized_failure",
        );
    }

    let groups = report["failure_groups"].as_array().expect("failure groups");
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_only_monotonic_reason(&groups[0]["failure_reasons"], "failure_groups[0]");
    assert_eq!(groups[0]["verification"]["status"], "verified", "{groups:?}");

    let repro_path = report_path.with_file_name("repro.json");
    assert!(repro_path.is_file(), "missing reproducer at {repro_path:?}");
    let replay = replay_repro(&repro_path)?;
    assert_eq!(replay["reproduced"], true, "{replay}");
    assert_eq!(replay["passed"], false, "{replay}");
    assert_only_monotonic_reason(&replay["failure_reasons"], "replay.failure_reasons");
    assert_only_monotonic_reason(
        &replay["expected_failure_reasons"],
        "replay.expected_failure_reasons",
    );
    Ok(())
}
