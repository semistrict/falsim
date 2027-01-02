//! End-to-end Rust verification of an unmodified 3-node etcd v3.5.21 cluster.
//!
//! Combines all four guided exploration capabilities against real etcd nodes
//! backed by persistent ext4 VirtIO-blk disks:
//! - `sim::operations` drives typed KV writes, deletes, and compactions.
//! - `sim::arm_response` + `sim::response_point` (via a small HTTP proxy node)
//!   holds a committed `POST /v3/kv/put` reply after Raft commits it and before
//!   the client sees `200 OK`.
//! - `sim::explore_alternatives` branches from that parked-reply checkpoint
//!   across delivery, leader crash, and leader isolation.
//! - `sim::audit_map` compares live reads against a disposable copy that runs
//!   compaction, defragmentation, and a leader power-loss restart.
//! - `GuestMonitor` enforces bounded recovery after real hypervisor crash and
//!   partition events plus monotonic read revisions across failovers.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use falsim_test::ltl::{
    GuestMonitor, LtlProperty, LtlPropertyStatus, SnapshotView, always, eventually_within, named,
    pure, thunk,
};
use falsim_test::{
    DiskFaults, Explore, Suite, sdk,
    sim::{self, AuditVariant, Observation, ResponseAction},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Multi-arch manifest list for official `quay.io/coreos/etcd:v3.5.21`
/// (resolves both `linux/amd64` and `linux/arm64`).
const ETCD_IMAGE: &str =
    "quay.io/coreos/etcd:v3.5.21@sha256:a3ccd299377af4b9968d8cbaaf9722fe354297f11908f74a846075e1e5f4ee89";

const ETCD_NODES: [&str; 3] = ["etcd1", "etcd2", "etcd3"];
const REPLY_SITE: &str = "etcd.put.reply";
const HANDOFF_KEY: &str = "handoff";
const PROP_RECOVERY: &str = "committed_write_recovers_after_fault";
const PROP_MONOTONIC: &str = "monotonic_read_revision";

// ---------------------------------------------------------------------------
// Minimal RFC 4648 base64 helpers for etcd's v3 HTTP/JSON gateway
// ---------------------------------------------------------------------------

const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ENC[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ENC[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ENC[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ENC[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_val(b: u8) -> Result<u32> {
    match b {
        b'A'..=b'Z' => Ok(u32::from(b - b'A')),
        b'a'..=b'z' => Ok(u32::from(b - b'a' + 26)),
        b'0'..=b'9' => Ok(u32::from(b - b'0' + 52)),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => bail!("invalid base64 byte {b}"),
    }
}

fn b64_decode(input: &str) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    ensure!(bytes.len().is_multiple_of(4), "unaligned base64 length");
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push((((b & 0xf) << 4) | (c >> 2)) as u8);
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push((((c & 0x3) << 6) | d) as u8);
            }
        }
    }
    Ok(out)
}

fn parse_i64_field(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 client and reverse proxy framing (zero extra crates)
// ---------------------------------------------------------------------------

struct HttpResponse {
    status: u16,
    raw: Vec<u8>,
    body: Vec<u8>,
}

fn read_http_response(stream: &mut TcpStream) -> Result<HttpResponse> {
    let mut reader = BufReader::new(stream);
    let mut raw = Vec::new();
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line)?;
    ensure!(n > 0, "empty HTTP response");
    raw.extend_from_slice(status_line.as_bytes());
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status")?
        .parse()
        .context("invalid HTTP status")?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        ensure!(n > 0, "truncated HTTP headers");
        raw.extend_from_slice(line.as_bytes());
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(val.trim().parse()?);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body = if chunked {
        let mut decoded = Vec::new();
        loop {
            let mut size_line = String::new();
            let n = reader.read_line(&mut size_line)?;
            ensure!(n > 0, "truncated chunk size");
            raw.extend_from_slice(size_line.as_bytes());
            let hex = size_line
                .trim()
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let size = usize::from_str_radix(hex, 16)?;
            if size == 0 {
                let mut crlf = String::new();
                let _ = reader.read_line(&mut crlf)?;
                raw.extend_from_slice(crlf.as_bytes());
                break;
            }
            let mut chunk = vec![0u8; size];
            reader.read_exact(&mut chunk)?;
            raw.extend_from_slice(&chunk);
            decoded.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf)?;
            raw.extend_from_slice(&crlf);
        }
        decoded
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        raw.extend_from_slice(&buf);
        buf
    } else {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf)?;
        raw.extend_from_slice(&buf);
        buf
    };

    Ok(HttpResponse { status, raw, body })
}

fn format_post_request(
    host: &str,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> Vec<u8> {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn http_post_json(addr: &str, path: &str, payload: &Value, timeout: Duration) -> Result<Value> {
    let mut stream = TcpStream::connect(addr).with_context(|| format!("connect {addr}"))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let body = serde_json::to_vec(payload)?;
    let req = format_post_request(addr, path, &body, &[]);
    stream.write_all(&req)?;
    stream.flush()?;
    let resp = read_http_response(&mut stream)?;
    ensure!(
        resp.status == 200,
        "HTTP {} from {addr}{path}: {}",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    Ok(serde_json::from_slice(&resp.body)?)
}

// ---------------------------------------------------------------------------
// Proxy node: holds committed etcd PUT replies at `sim::response_point`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct PutReplyHit {
    target: String,
    key: String,
    revision: i64,
}

fn handle_proxy_conn(mut client: TcpStream) -> Result<()> {
    let mut reader = BufReader::new(client.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let mut content_length = 0usize;
    let mut target = String::new();
    let mut key = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("x-etcd-target") {
                target = val.to_owned();
            } else if name.eq_ignore_ascii_case("x-etcd-key") {
                key = val.to_owned();
            }
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body)?;
    drop(reader);

    if target.is_empty() {
        client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")?;
        return Ok(());
    }

    let mut upstream = TcpStream::connect(&target)?;
    upstream.set_read_timeout(Some(Duration::from_secs(5)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let upstream_req = format_post_request(&target, path, &body, &[]);
    upstream.write_all(&upstream_req)?;
    upstream.flush()?;
    let resp = read_http_response(&mut upstream)?;

    if method == "POST" && path == "/v3/kv/put" && resp.status == 200 {
        let parsed: Value = serde_json::from_slice(&resp.body)?;
        let revision = parse_i64_field(&parsed["header"]["revision"])
            .context("missing revision in etcd put reply")?;
        let ctx = PutReplyHit {
            target: target.clone(),
            key,
            revision,
        };
        // Park after etcd committed the write to Raft and before returning
        // `200 OK` to the client.
        if !sim::response_point(REPLY_SITE, ctx)? {
            return Ok(());
        }
    }

    client.write_all(&resp.raw)?;
    client.flush()?;
    Ok(())
}

#[test]
#[ignore = "service entry point in the guest"]
fn reply_proxy() -> Result<()> {
    if std::env::var_os("ETCD_REPLY_PROXY").is_none() {
        return Ok(());
    }
    let listener = TcpListener::bind("0.0.0.0:2379")?;
    for conn in listener.incoming() {
        let stream = conn?;
        thread::spawn(move || {
            let _ = handle_proxy_conn(stream);
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// etcd client helpers used by the guest driver
// ---------------------------------------------------------------------------

struct NodeStatus {
    member_id: String,
    leader_id: String,
}

fn node_status(node: &str, timeout: Duration) -> Result<NodeStatus> {
    let v = http_post_json(
        &format!("{node}:2379"),
        "/v3/maintenance/status",
        &json!({}),
        timeout,
    )?;
    let member_id = v["header"]["member_id"]
        .as_str()
        .unwrap_or("0")
        .to_owned();
    let leader_id = v["leader"].as_str().unwrap_or("0").to_owned();
    Ok(NodeStatus {
        member_id,
        leader_id,
    })
}

fn wait_cluster_ready() -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    // Wait until the proxy listener is accepting connections too.
    loop {
        if TcpStream::connect("proxy:2379").is_ok() {
            break;
        }
        ensure!(Instant::now() < deadline, "proxy did not start");
        thread::sleep(Duration::from_millis(20));
    }

    loop {
        let mut by_member = BTreeMap::new();
        let mut leader_ids = Vec::new();
        let mut ready = 0usize;
        for node in ETCD_NODES {
            if let Ok(st) = node_status(node, Duration::from_millis(400)) {
                ready += 1;
                by_member.insert(st.member_id, node.to_owned());
                if st.leader_id != "0" && !st.leader_id.is_empty() {
                    leader_ids.push(st.leader_id);
                }
            }
        }
        if ready == ETCD_NODES.len()
            && leader_ids.len() == ETCD_NODES.len()
            && leader_ids.iter().all(|id| id == &leader_ids[0])
            && let Some(leader) = by_member.get(&leader_ids[0])
        {
            return Ok(leader.clone());
        }
        ensure!(Instant::now() < deadline, "etcd cluster did not elect a leader");
        thread::sleep(Duration::from_millis(30));
    }
}

fn find_leader(candidates: &[&str]) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut by_member = BTreeMap::new();
        let mut seen_leader = None;
        for &node in candidates {
            if let Ok(st) = node_status(node, Duration::from_millis(400)) {
                by_member.insert(st.member_id, node.to_owned());
                if st.leader_id != "0" && !st.leader_id.is_empty() {
                    seen_leader = Some(st.leader_id);
                }
            }
        }
        if let Some(lid) = seen_leader
            && let Some(name) = by_member.get(&lid)
        {
            return Ok(name.clone());
        }
        ensure!(
            Instant::now() < deadline,
            "no etcd leader elected among {candidates:?}"
        );
        thread::sleep(Duration::from_millis(30));
    }
}

fn etcd_put(candidates: &[&str], key: &str, val: &str) -> Result<i64> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let payload = json!({
        "key": b64_encode(key.as_bytes()),
        "value": b64_encode(val.as_bytes()),
    });
    let mut last_err = anyhow!("no candidates");
    while Instant::now() < deadline {
        for &node in candidates {
            match http_post_json(
                &format!("{node}:2379"),
                "/v3/kv/put",
                &payload,
                Duration::from_millis(700),
            ) {
                Ok(resp) => {
                    if let Some(rev) = parse_i64_field(&resp["header"]["revision"]) {
                        return Ok(rev);
                    }
                }
                Err(e) => last_err = e,
            }
        }
        thread::sleep(Duration::from_millis(30));
    }
    Err(last_err.context(format!("put {key} failed on {candidates:?}")))
}

fn etcd_delete(candidates: &[&str], key: &str) -> Result<i64> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let payload = json!({ "key": b64_encode(key.as_bytes()) });
    let mut last_err = anyhow!("no candidates");
    while Instant::now() < deadline {
        for &node in candidates {
            match http_post_json(
                &format!("{node}:2379"),
                "/v3/kv/delete_range",
                &payload,
                Duration::from_millis(700),
            ) {
                Ok(resp) => {
                    if let Some(rev) = parse_i64_field(&resp["header"]["revision"]) {
                        return Ok(rev);
                    }
                }
                Err(e) => last_err = e,
            }
        }
        thread::sleep(Duration::from_millis(30));
    }
    Err(last_err.context(format!("delete {key} failed on {candidates:?}")))
}

fn etcd_get(
    candidates: &[&str],
    key: &str,
    serializable: bool,
) -> Result<(Option<String>, i64)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let payload = json!({
        "key": b64_encode(key.as_bytes()),
        "serializable": serializable,
    });
    let mut last_err = anyhow!("no candidates");
    while Instant::now() < deadline {
        for &node in candidates {
            match http_post_json(
                &format!("{node}:2379"),
                "/v3/kv/range",
                &payload,
                Duration::from_millis(500),
            ) {
                Ok(resp) => {
                    let rev = parse_i64_field(&resp["header"]["revision"])
                        .context("missing revision in range reply")?;
                    let value = match resp["kvs"].as_array().and_then(|a| a.first()) {
                        Some(entry) => {
                            let raw = entry["value"].as_str().unwrap_or("");
                            Some(String::from_utf8(b64_decode(raw)?)?)
                        }
                        None => None,
                    };
                    return Ok((value, rev));
                }
                Err(e) => last_err = e,
            }
        }
        thread::sleep(Duration::from_millis(30));
    }
    Err(last_err.context(format!("get {key} failed on {candidates:?}")))
}

fn etcd_compact(node: &str, rev: i64) -> Result<()> {
    let _ = http_post_json(
        &format!("{node}:2379"),
        "/v3/kv/compaction",
        &json!({ "revision": rev.to_string(), "physical": true }),
        Duration::from_secs(3),
    )?;
    Ok(())
}

fn etcd_defrag(node: &str) -> Result<()> {
    let _ = http_post_json(
        &format!("{node}:2379"),
        "/v3/maintenance/defragment",
        &json!({}),
        Duration::from_secs(3),
    )?;
    Ok(())
}

fn send_proxied_put(target: &str, key: &str, val: &str) -> Result<TcpStream> {
    let mut stream = TcpStream::connect("proxy:2379")?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let body = serde_json::to_vec(&json!({
        "key": b64_encode(key.as_bytes()),
        "value": b64_encode(val.as_bytes()),
    }))?;
    let req = format_post_request(
        "proxy:2379",
        "/v3/kv/put",
        &body,
        &[("X-Etcd-Target", &format!("{target}:2379")), ("X-Etcd-Key", key)],
    );
    stream.write_all(&req)?;
    stream.flush()?;
    Ok(stream)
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

fn etcd_node_spec(name: &str, clock_skew_ms: i64) -> Value {
    json!({
        "name": name,
        "image": ETCD_IMAGE,
        "mem_mib": 256,
        "disk_mib": 192,
        "disk_mount": "/etcd-data",
        "clock_skew_ms": clock_skew_ms,
        "command": [
            "/usr/local/bin/etcd",
            format!("--name={name}"),
            "--data-dir=/etcd-data/node",
            "--listen-client-urls=http://0.0.0.0:2379",
            format!("--advertise-client-urls=http://{name}:2379"),
            "--listen-peer-urls=http://0.0.0.0:2380",
            format!("--initial-advertise-peer-urls=http://{name}:2380"),
            "--initial-cluster=etcd1=http://etcd1:2380,etcd2=http://etcd2:2380,etcd3=http://etcd3:2380",
            "--initial-cluster-token=falsim-etcd",
            "--initial-cluster-state=new",
            "--heartbeat-interval=50",
            "--election-timeout=250",
            "--quota-backend-bytes=33554432",
            "--auto-compaction-retention=0",
            "--log-level=error"
        ]
    })
}

fn etcd_suite(serializable: bool) -> Suite {
    let mode = if serializable {
        "serializable"
    } else {
        "linearizable"
    };
    let spec = serde_json::from_value(json!({
        "name": format!("etcd-{mode}"),
        "network": {
            "latency_ms": 1,
            "jitter_us": 200
        },
        "nodes": [
            etcd_node_spec("etcd1", 0),
            etcd_node_spec("etcd2", 17),
            etcd_node_spec("etcd3", 37),
            {
                "name": "proxy",
                "mem_mib": 128,
                "env": ["ETCD_REPLY_PROXY=1"],
                "entrypoint": ["/app/.falsim-test"],
                "command": [
                    "--exact", "reply_proxy", "--ignored", "--nocapture", "--test-threads=1"
                ]
            },
            {
                "name": "driver",
                "mem_mib": 128,
                "command": [],
                "env": [format!("ETCD_READ_MODE={mode}")]
            }
        ]
    }))
    .expect("valid etcd cluster spec");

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
                    ensure!(choice.passed >= 1, "expected passing run for {:?}", choice.value);
                }
            }
            ensure!(
                report.probes.iter().any(|p| p.contains("etcd-audit-ok")),
                "expected disposable compact/defrag/restart audit to run"
            );
            Ok(())
        })
    };

    Suite::new(spec)
        .test_node("driver")
        .runtime_dir("runtime")
        .seed(42)
        .timeout_ms(60_000)
        .wall_timeout_ms(180_000)
        .explore(explore)
}

fn ltl_properties() -> Vec<LtlProperty> {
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
                thunk("cluster_serves_committed_rev", move |s: &SnapshotView<'_>| {
                    s.obs_i64("driver", "read_rev").is_some_and(|r| r >= rev)
                }),
            ))
        }),
    )
    .description("committed write stays readable within 5s virtual time after leader crash or partition")
    .scenario("etcd_fault_recovery");

    let monotonic = LtlProperty::new(
        PROP_MONOTONIC,
        always(|s: &SnapshotView<'_>| {
            let Some(r1) = s.obs_i64("driver", "read_rev") else {
                return pure(true);
            };
            always(thunk("read_rev_non_decreasing", move |s: &SnapshotView<'_>| {
                s.obs_i64("driver", "read_rev").is_none_or(|r2| r2 >= r1)
            }))
        }),
    )
    .description("observed read revisions never move backwards across failovers or partitions")
    .scenario("etcd_monotonic_reads");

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
        Compact,
        Put {
            key: "alpha".into(),
            val: "v2".into(),
        },
    ]]
}

fn read_all_keys(
    candidates: &[&str],
    keys: &[String],
    serializable: bool,
) -> Result<(BTreeMap<String, Option<String>>, i64)> {
    let mut out = BTreeMap::new();
    let mut max_rev = 0i64;
    for k in keys {
        let (val, rev) = etcd_get(candidates, k, serializable)?;
        max_rev = max_rev.max(rev);
        out.insert(k.clone(), val);
    }
    Ok((out, max_rev))
}

fn run_etcd_workload(serializable: bool) -> Result<()> {
    let _initial_leader = wait_cluster_ready()?;
    let mut monitor = GuestMonitor::start(ltl_properties())?;

    let mut model: BTreeMap<String, String> = BTreeMap::new();
    let mut latest_rev = 0i64;
    let mut compacted_rev = 0i64;

    // 1. Explore typed operations from a warm, already-elected 3-node cluster.
    for op in sim::operations(&operation_seeds())? {
        match op {
            EtcdOp::Put { key, val } => {
                let rev = etcd_put(&ETCD_NODES, &key, &val)?;
                latest_rev = latest_rev.max(rev);
                model.insert(key, val);
                monitor.observe(None, "committed_rev", latest_rev)?;
                sdk::probe!("etcd-put");
            }
            EtcdOp::Delete { key } => {
                let rev = etcd_delete(&ETCD_NODES, &key)?;
                latest_rev = latest_rev.max(rev);
                model.remove(&key);
                monitor.observe(None, "committed_rev", latest_rev)?;
                sdk::probe!("etcd-delete");
            }
            EtcdOp::Compact => {
                if latest_rev > compacted_rev {
                    let leader = find_leader(&ETCD_NODES)?;
                    etcd_compact(&leader, latest_rev)?;
                    compacted_rev = latest_rev;
                    sdk::probe!("etcd-compact");
                }
            }
        }
    }

    // 2. Arm a response intervention on `proxy`, send a PUT through it, and
    //    wait until Raft has committed the write while its `200 OK` reply is
    //    still parked inside the proxy.
    let leader = find_leader(&ETCD_NODES)?;
    let others: Vec<&str> = ETCD_NODES
        .iter()
        .copied()
        .filter(|&n| n != leader)
        .collect();
    let arm = sim::arm_response("proxy", REPLY_SITE, json!({ "key": HANDOFF_KEY }))?;
    let mut in_flight = send_proxied_put(&leader, HANDOFF_KEY, "committed-1")?;
    let hit = loop {
        if let Some(hit) = arm.poll::<PutReplyHit>()? {
            break hit;
        }
        thread::sleep(Duration::from_millis(10));
    };
    latest_rev = latest_rev.max(hit.context.revision);
    model.insert(HANDOFF_KEY.into(), "committed-1".into());
    monitor.observe(None, "committed_rev", latest_rev)?;
    sdk::probe!("etcd-reply-parked");

    // 3. Branch every recovery fate from that exact live checkpoint.
    let action = sim::explore_alternatives(&[
        RecoveryAction::Deliver,
        RecoveryAction::SuppressAndCrashLeader,
        RecoveryAction::SuppressAndPartitionLeader,
    ])?;

    match action {
        RecoveryAction::Deliver => {
            arm.resolve(ResponseAction::Deliver)?;
            let resp = read_http_response(&mut in_flight)?;
            ensure!(resp.status == 200, "expected 200 OK from delivered reply");
            let body: Value = serde_json::from_slice(&resp.body)?;
            ensure!(
                parse_i64_field(&body["header"]["revision"]) == Some(hit.context.revision),
                "delivered revision mismatch"
            );
            let (val, rev) = etcd_get(&ETCD_NODES, HANDOFF_KEY, serializable)?;
            sdk::always!(
                val.as_deref() == Some("committed-1") && rev >= latest_rev,
                "delivered-write-readable"
            );
            monitor.observe(None, "read_rev", rev)?;

            // 4. Disposable guided audit: compare live reads against a copy
            //    that compacts, defragments, and power-loss restarts the leader.
            let tracked_keys: Vec<String> = model.keys().cloned().collect();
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
            let results = sim::audit_map("compact-defrag-restart", &programs, |variant, ops| {
                let mut steps = Vec::new();
                for op in ops {
                    match op {
                        AuditOp::Compact => {
                            if audit_rev > compacted_rev {
                                etcd_compact(&audit_leader, audit_rev)?;
                            }
                            steps.push("compact");
                        }
                        AuditOp::Defrag => {
                            etcd_defrag(&audit_leader)?;
                            steps.push("defrag");
                        }
                        AuditOp::CrashAndRestartLeader => {
                            sim::call("crash", json!({ "node": audit_leader }))?;
                            sim::call("restart", json!({ "node": audit_leader }))?;
                            let _ = wait_cluster_ready()?;
                            steps.push("restart");
                        }
                        AuditOp::ReadAll => {
                            let (kvs, read_rev) =
                                read_all_keys(&ETCD_NODES, &tracked_keys, false)?;
                            steps.push("read");
                            monitor.observe(None, "read_rev", read_rev)?;
                            return Ok(Observation::new(
                                format!("{variant}:{}", steps.join("+")),
                                kvs,
                            ));
                        }
                    }
                }
                bail!("audit variant {variant} ran no ReadAll")
            })?;
            sdk::always!(
                results[0].value == results[1].value,
                "audit-compact-restart-preserves-kv"
            );
            sdk::probe!("etcd-audit-ok");
        }
        RecoveryAction::SuppressAndCrashLeader => {
            arm.resolve(ResponseAction::Suppress)?;
            let mut leftover = Vec::new();
            let _ = in_flight.read_to_end(&mut leftover);
            ensure!(leftover.is_empty(), "suppressed reply should return EOF");

            // Real hypervisor crash of the leader emits `node_crashed` on the
            // canonical feed and opens the 5s bounded LTL recovery obligation.
            sim::call("crash", json!({ "node": leader }))?;
            monitor.poll()?;

            let _new_leader = find_leader(&others)?;
            let (val, rev) = etcd_get(&others, HANDOFF_KEY, serializable)?;
            sdk::always!(
                val.as_deref() == Some("committed-1") && rev >= latest_rev,
                "crashed-leader-write-survives"
            );
            monitor.observe(None, "read_rev", rev)?;

            // Restart the crashed leader and verify it rejoins cleanly.
            sim::call("restart", json!({ "node": leader }))?;
            let _ = wait_cluster_ready()?;
            sdk::probe!("etcd-crash-recovered");
        }
        RecoveryAction::SuppressAndPartitionLeader => {
            arm.resolve(ResponseAction::Suppress)?;
            let mut leftover = Vec::new();
            let _ = in_flight.read_to_end(&mut leftover);
            ensure!(leftover.is_empty(), "suppressed reply should return EOF");

            // Partition the old leader from the other two etcd nodes while the
            // driver can still reach all three.
            sim::call("partition", json!({ "a": [leader], "b": others }))?;
            monitor.poll()?;

            // Wait for the surviving majority to elect a new leader and commit
            // a newer value at `rev2 > latest_rev`.
            let _new_leader = find_leader(&others)?;
            let rev2 = etcd_put(&others, HANDOFF_KEY, "committed-2")?;
            ensure!(rev2 > latest_rev, "expected newer revision on majority");
            model.insert(HANDOFF_KEY.into(), "committed-2".into());
            monitor.observe(None, "committed_rev", rev2)?;
            monitor.observe(None, "read_rev", rev2)?;

            // Query `[old_leader, others...]` using the configured read mode:
            // - Linearizable (`serializable: false`): the isolated old leader
            //   cannot confirm quorum, so the client reads `committed-2` at
            //   `rev2` from the majority.
            // - Serializable (`serializable: true`): the isolated old leader
            //   serves stale `committed-1` at `rev1 < rev2`, violating
            //   `monotonic_read_revision`.
            let ordered = [leader.as_str(), others[0], others[1]];
            let (val, observed_rev) = etcd_get(&ordered, HANDOFF_KEY, serializable)?;
            monitor.observe(None, "read_rev", observed_rev)?;
            sdk::always!(
                val.as_deref() == Some("committed-2") && observed_rev >= rev2,
                "partitioned-read-not-stale"
            );

            sim::call("heal", json!({}))?;
            sdk::probe!("etcd-partition-recovered");
        }
    }

    let verdicts = monitor.finish()?;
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
fn linearizable_recovery() -> Result<()> {
    run_etcd_workload(false)
}

/// Deliberately failing campaign: enabling `serializable: true` lets an
/// isolated old leader serve a stale revision after the new majority committed
/// a newer write, violating `monotonic_read_revision` and exporting a
/// minimized `repro.json`.
#[falsim_test::test(etcd_suite(true))]
#[ignore = "deliberately fails with a stale serializable read to produce a minimized repro.json"]
fn serializable_stale_read() -> Result<()> {
    run_etcd_workload(true)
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

/// Runs the deliberately failing `serializable_stale_read` campaign as a child
/// process, verifies that `GuestMonitor` catches `monotonic_read_revision`,
/// and checks that `falsim replay-repro` reproduces the minimized failure.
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

    let monotonic = &report["properties"][PROP_MONOTONIC];
    assert_eq!(monotonic["kind"], "ltl", "{monotonic}");
    assert!(
        monotonic["false_hits"].as_u64().unwrap_or(0) >= 1,
        "expected {PROP_MONOTONIC} violation: {monotonic}"
    );
    let recovery = &report["properties"][PROP_RECOVERY];
    assert_eq!(recovery["kind"], "ltl", "{recovery}");
    assert!(
        recovery["true_hits"].as_u64().unwrap_or(0) >= 1,
        "expected {PROP_RECOVERY} to pass on fault recovery: {recovery}"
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
    assert_eq!(first["interventions"][0]["site"], REPLY_SITE, "{first}");
    assert_eq!(first["interventions"][0]["decision"], "suppress", "{first}");
    assert_eq!(
        first["lineage"][0]["alternatives"][0]["value"],
        "SuppressAndPartitionLeader",
        "{first}"
    );

    let group = &report["failure_groups"][0];
    assert_eq!(group["verification"]["status"], "verified", "{group}");

    let repro_path = report_path.with_file_name("repro.json");
    assert!(repro_path.is_file(), "missing reproducer at {repro_path:?}");
    let replay = replay_repro(&repro_path)?;
    assert_eq!(replay["reproduced"], true, "{replay}");
    Ok(())
}
