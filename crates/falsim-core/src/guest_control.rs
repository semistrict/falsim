//! Privileged in-guest cluster control (`http://falsim/sim/<op>`) and
//! whole-cluster Unix-`fork()`-style parallel CoW branching
//! (`POST http://falsim/fork`).
//!
//! Security boundary:
//! - Only nodes configured with `role = "driver"` may invoke `/sim/*` or
//!   `/fork`. Any `role = "service"` node receives HTTP `403 Forbidden`.
//! - No operation accepts or exposes arbitrary host filesystem paths. Persistent
//!   pre-fork snapshot caching uses only host-configured directories and keys.
//! - Every fault and every HTTP response is recorded via
//!   [`ClusterSession::apply_interactive_fault`] and `FaultKind::ControlRelease`
//!   so `falsim cluster replay --machine every` reproduces runs bit-for-bit.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use falsim_trace::cluster::ClusterVerdict;
use falsim_vmm::cluster::ClusterStop;
use falsim_vmm::control::{
    ControlSignal, GUEST_CONTROL_BARRIER_PREFIX, GUEST_FORK_BARRIER_NAME,
};
use falsim_vmm::disk::DiskFaultConfig;
use falsim_vmm::net::{ClogMode, HidEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cluster_session::{ClusterSession, LogStream};
use crate::{Home, Keyframes};

/// Default maximum nested `sim.fork(...)` depth to prevent fork bombs.
pub const DEFAULT_MAX_FORK_DEPTH: usize = 8;

/// Maximum branch fan-out allowed in a single guest `POST /fork` call.
pub const MAX_BRANCHES_PER_FORK: usize = 256;

/// Returns `true` if `sig` is an internal `http://falsim/sim/<op>` guest
/// cluster-control barrier request.
pub(crate) fn is_internal_guest_control_signal(sig: &ControlSignal) -> bool {
    sig.barrier && sig.name.starts_with(GUEST_CONTROL_BARRIER_PREFIX)
}

/// Returns `true` if `sig` is a `POST http://falsim/fork` whole-cluster fork
/// barrier request (either legacy `__falsim_fork` or per-request `__falsim_fork:<seq>`).
pub(crate) fn is_guest_fork_signal(sig: &ControlSignal) -> bool {
    sig.barrier
        && (sig.name == GUEST_FORK_BARRIER_NAME
            || sig
                .name
                .strip_prefix(GUEST_FORK_BARRIER_NAME)
                .is_some_and(|rest| rest.starts_with(':')))
}

fn extract_guest_control_op(barrier_name: &str) -> &str {
    let rest = barrier_name
        .strip_prefix(GUEST_CONTROL_BARRIER_PREFIX)
        .unwrap_or("");
    if let Some((seq_part, op)) = rest.split_once(':')
        && !seq_part.is_empty()
        && seq_part.bytes().all(|b| b.is_ascii_digit())
    {
        return op;
    }
    rest
}

/// Formats live coverage maps into the canonical JSON shape shared between
/// `ClusterGrpcService::coverage` and guest `sim.coverage(...)`.
pub fn coverage_json(
    cov_map: BTreeMap<String, falsim_vmm::coverage::Coverage>,
    node_filter: Option<&str>,
) -> Result<Value> {
    let mut nodes = serde_json::Map::new();
    for (name, cov) in cov_map {
        if node_filter.is_some_and(|n| n != name) {
            continue;
        }
        let modules: Vec<_> = cov
            .edges
            .iter()
            .map(|(key, counters)| {
                json!({
                    "key": format!("{key:016x}"),
                    "edges": counters.len(),
                    "taken": counters.iter().filter(|c| **c != 0).count(),
                })
            })
            .collect();
        nodes.insert(
            name,
            json!({
                "probes": cov.probes(),
                "max_probes": cov.max_probes(),
                "buggify_sites": cov.buggify_sites(),
                "buggify": cov.buggify,
                "features": crate::coverage::features(0, &cov).len(),
                "edges_taken": cov.edges_reached(),
                "modules": modules,
                "syscalls_reached": cov.syscalls_reached(),
                "syscalls": cov.syscalls.formatted(),
                "syscalls_dropped": cov.syscalls.total_dropped(),
                "stats": cov.stats,
            }),
        );
    }
    if let Some(n) = node_filter
        && !nodes.contains_key(n)
    {
        bail!("node {n:?} has no coverage region");
    }
    Ok(json!({ "nodes": nodes }))
}

/// Formats live process state from a node trace into the canonical JSON shape
/// shared between `ClusterGrpcService::ps` and guest `sim.ps(...)`.
pub fn processes_json(trace: &falsim_trace::Trace, step: Option<u64>, all: bool) -> Value {
    let at = step.unwrap_or_else(|| trace.last_step());
    let processes: Vec<Value> = trace
        .processes()
        .into_iter()
        .filter(|p| p.alive_at(at))
        .filter(|p| {
            all || (p.pid != falsim_trace::KTHREADD_PID && p.parent != falsim_trace::KTHREADD_PID)
        })
        .map(|p| p.as_of(at))
        .map(|p| {
            let threads: Vec<u32> = p
                .threads
                .iter()
                .filter(|(_, start, end)| *start <= at && end.is_none_or(|e| at < e))
                .map(|(tid, _, _)| *tid)
                .collect();
            json!({
                "pid": p.pid,
                "parent": p.parent,
                "argv": p.argv,
                "execd": p.execd,
                "threads": threads,
            })
        })
        .collect();
    json!({ "step": at, "processes": processes })
}

fn parse_body_object(payload: &str) -> std::result::Result<Value, (u16, Value)> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Object(map)) => Ok(Value::Object(map)),
        Ok(_) => Err((
            400,
            json!({ "ok": false, "error": "request body must be a JSON object" }),
        )),
        Err(e) => Err((
            400,
            json!({ "ok": false, "error": format!("invalid JSON request body: {e}") }),
        )),
    }
}

fn required_string(body: &Value, key: &str) -> std::result::Result<String, (u16, Value)> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            (
                400,
                json!({ "ok": false, "error": format!("missing required string field {key:?}") }),
            )
        })
}

fn optional_string_vec(
    body: &Value,
    key: &str,
) -> std::result::Result<Option<Vec<String>>, (u16, Value)> {
    let Some(val) = body.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let arr = val.as_array().ok_or_else(|| {
        (
            400,
            json!({ "ok": false, "error": format!("field {key:?} must be an array of strings") }),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err((
                400,
                json!({ "ok": false, "error": format!("field {key:?} entries must be strings") }),
            ));
        };
        out.push(s.to_owned());
    }
    Ok(Some(out))
}

fn duration_ns_field(
    body: &Value,
    ns_key: &str,
    ms_key: &str,
    us_key: Option<&str>,
) -> Option<u64> {
    if let Some(ns) = body.get(ns_key).and_then(Value::as_u64) {
        return Some(ns);
    }
    if let Some(uk) = us_key
        && let Some(us) = body.get(uk).and_then(Value::as_u64)
    {
        return Some(us.saturating_mul(1_000));
    }
    body.get(ms_key)
        .and_then(Value::as_u64)
        .map(|ms| ms.saturating_mul(1_000_000))
}

fn parse_clog_mode(s: Option<&str>) -> std::result::Result<ClogMode, (u16, Value)> {
    match s.unwrap_or("all").to_ascii_lowercase().as_str() {
        "all" | "both" => Ok(ClogMode::All),
        "send" | "tx" => Ok(ClogMode::Send),
        "recv" | "rx" => Ok(ClogMode::Recv),
        other => Err((
            400,
            json!({ "ok": false, "error": format!("invalid clog mode {other:?}; expected all|send|recv") }),
        )),
    }
}

fn err_resp(err: anyhow::Error) -> (u16, Value) {
    (400, json!({ "ok": false, "error": format!("{err:#}") }))
}

/// Dispatches one privileged `http://falsim/sim/<op>` guest control request
/// against `session`, returning `(http_status, json_body)`.
pub(crate) fn dispatch_guest_control(
    session: &mut ClusterSession,
    sig: &ControlSignal,
) -> (u16, Value) {
    if !session.is_guest_control_allowed(sig.node) {
        return (
            403,
            json!({
                "ok": false,
                "error": "guest cluster control requires node role=driver",
            }),
        );
    }

    let op = extract_guest_control_op(&sig.name);
    if op != "report" {
        session.note_guest_control_state_read();
    }
    let body = match parse_body_object(&sig.payload) {
        Ok(v) => v,
        Err(e) => return e,
    };

    match op {
        // --- Network control ---
        "partition" => {
            let a = match optional_string_vec(&body, "a") {
                Ok(Some(v)) if !v.is_empty() => v,
                Ok(_) => {
                    return (
                        400,
                        json!({ "ok": false, "error": "partition requires non-empty `a` node list" }),
                    );
                }
                Err(e) => return e,
            };
            let b = match optional_string_vec(&body, "b") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let symmetric = body
                .get("symmetric")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            match session.partition(&a, b.as_deref(), symmetric) {
                Ok(blocked_links) => (200, json!({ "ok": true, "blocked_links": blocked_links })),
                Err(e) => err_resp(e),
            }
        }
        "heal" => {
            let a = match optional_string_vec(&body, "a") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let b = match optional_string_vec(&body, "b") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.heal(a.as_deref(), b.as_deref()) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => err_resp(e),
            }
        }
        "partition-zone" | "partition_zone" => {
            let zone = match required_string(&body, "zone") {
                Ok(z) => z,
                Err(e) => return e,
            };
            let symmetric = body
                .get("symmetric")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let status = match session.status() {
                Ok(st) => st,
                Err(e) => return err_resp(e),
            };
            let mut isolated = Vec::new();
            let mut peers = Vec::new();
            for n in &status.nodes {
                if n.zone.as_deref() == Some(zone.as_str()) {
                    isolated.push(n.name.clone());
                } else {
                    peers.push(n.name.clone());
                }
            }
            if isolated.is_empty() {
                return (
                    400,
                    json!({ "ok": false, "error": format!("no nodes found in zone {zone:?}") }),
                );
            }
            if peers.is_empty() {
                return (
                    200,
                    json!({
                        "ok": true,
                        "zone": zone,
                        "isolated": isolated,
                        "peers": peers,
                        "blocked_links": 0,
                    }),
                );
            }
            match session.partition(&isolated, Some(&peers), symmetric) {
                Ok(blocked_links) => (
                    200,
                    json!({
                        "ok": true,
                        "zone": zone,
                        "isolated": isolated,
                        "peers": peers,
                        "blocked_links": blocked_links,
                    }),
                ),
                Err(e) => err_resp(e),
            }
        }
        "set-link" | "set_link" => {
            let from = match required_string(&body, "from") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let to = match required_string(&body, "to") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let latency_ns = duration_ns_field(&body, "latency_ns", "latency_ms", Some("latency_us"));
            let jitter_ns = duration_ns_field(&body, "jitter_ns", "jitter_ms", Some("jitter_us"));
            let drop_ppm = body
                .get("drop_ppm")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let duplicate_ppm = body
                .get("duplicate_ppm")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let bidirectional = body
                .get("bidirectional")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            match session.set_link(
                &from,
                &to,
                latency_ns,
                jitter_ns,
                drop_ppm,
                duplicate_ppm,
                bidirectional,
            ) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => err_resp(e),
            }
        }
        "clog-link" | "clog_link" => {
            let from = match required_string(&body, "from") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let to = match required_string(&body, "to") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(duration_ns) =
                duration_ns_field(&body, "duration_ns", "duration_ms", Some("duration_us"))
            else {
                return (
                    400,
                    json!({ "ok": false, "error": "clog_link requires duration_ns, duration_us, or duration_ms" }),
                );
            };
            let bidirectional = body
                .get("bidirectional")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match session.clog_link(&from, &to, duration_ns, bidirectional) {
                Ok(until_ns) => (200, json!({ "ok": true, "until_ns": until_ns })),
                Err(e) => err_resp(e),
            }
        }
        "unclog-link" | "unclog_link" => {
            let from = match required_string(&body, "from") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let to = match required_string(&body, "to") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let bidirectional = body
                .get("bidirectional")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match session.unclog_link(&from, &to, bidirectional) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => err_resp(e),
            }
        }
        "clog-node" | "clog_node" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(duration_ns) =
                duration_ns_field(&body, "duration_ns", "duration_ms", Some("duration_us"))
            else {
                return (
                    400,
                    json!({ "ok": false, "error": "clog_node requires duration_ns, duration_us, or duration_ms" }),
                );
            };
            let mode = match parse_clog_mode(body.get("mode").and_then(Value::as_str)) {
                Ok(m) => m,
                Err(e) => return e,
            };
            match session.clog_node(&node, duration_ns, mode) {
                Ok(until_ns) => (200, json!({ "ok": true, "until_ns": until_ns })),
                Err(e) => err_resp(e),
            }
        }
        "unclog" => {
            let node = body.get("node").and_then(Value::as_str);
            match session.unclog(node) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => err_resp(e),
            }
        }

        // --- Node & fault control ---
        "crash" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.crash(&node) {
                Ok(boot_count) => (
                    200,
                    json!({ "ok": true, "node": node, "boot_count": boot_count }),
                ),
                Err(e) => err_resp(e),
            }
        }
        "restart" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.restart(&node) {
                Ok(boot_count) => (
                    200,
                    json!({ "ok": true, "node": node, "boot_count": boot_count }),
                ),
                Err(e) => err_resp(e),
            }
        }
        "replace" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.replace_node(&node) {
                Ok((boot_count, incarnation)) => (
                    200,
                    json!({
                        "ok": true,
                        "node": node,
                        "boot_count": boot_count,
                        "incarnation": incarnation,
                    }),
                ),
                Err(e) => err_resp(e),
            }
        }
        "pause" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.pause(&node) {
                Ok(()) => (200, json!({ "ok": true, "node": node })),
                Err(e) => err_resp(e),
            }
        }
        "resume" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.resume(&node) {
                Ok(()) => (200, json!({ "ok": true, "node": node })),
                Err(e) => err_resp(e),
            }
        }
        "step-clock" | "step_clock" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(delta_ns) =
                duration_ns_field(&body, "delta_ns", "delta_ms", Some("delta_us"))
            else {
                return (
                    400,
                    json!({ "ok": false, "error": "step_clock requires delta_ns, delta_us, or delta_ms" }),
                );
            };
            match session.step_clock(&node, delta_ns) {
                Ok(()) => (200, json!({ "ok": true, "node": node, "delta_ns": delta_ns })),
                Err(e) => err_resp(e),
            }
        }
        "set-clock-drift" | "set_clock_drift" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(drift_ppm) = body.get("drift_ppm").and_then(Value::as_i64) else {
                return (
                    400,
                    json!({ "ok": false, "error": "set_clock_drift requires integer `drift_ppm`" }),
                );
            };
            let Ok(drift_i32) = i32::try_from(drift_ppm) else {
                return (
                    400,
                    json!({ "ok": false, "error": "drift_ppm out of i32 range" }),
                );
            };
            match session.set_clock_drift(&node, drift_i32) {
                Ok(()) => (
                    200,
                    json!({ "ok": true, "node": node, "drift_ppm": drift_i32 }),
                ),
                Err(e) => err_resp(e),
            }
        }
        "set-disk-faults" | "set_disk_faults" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let faults_val = body.get("faults").cloned().unwrap_or_else(|| body.clone());
            let cfg: DiskFaultConfig = match serde_json::from_value(faults_val) {
                Ok(c) => c,
                Err(e) => {
                    return (
                        400,
                        json!({ "ok": false, "error": format!("invalid disk fault config: {e}") }),
                    );
                }
            };
            match session.set_disk_faults(&node, cfg) {
                Ok(()) => (200, json!({ "ok": true, "node": node })),
                Err(e) => err_resp(e),
            }
        }
        "hid" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(ev_val) = body.get("events").cloned() else {
                return (
                    400,
                    json!({ "ok": false, "error": "hid requires `events` array" }),
                );
            };
            let events: Vec<HidEvent> = match serde_json::from_value(ev_val) {
                Ok(ev) => ev,
                Err(e) => {
                    return (
                        400,
                        json!({ "ok": false, "error": format!("invalid hid events: {e}") }),
                    );
                }
            };
            let count = events.len();
            match session.send_hid(&node, events) {
                Ok(()) => (200, json!({ "ok": true, "node": node, "count": count })),
                Err(e) => err_resp(e),
            }
        }
        "send-input" | "send_input" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let data = body
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or("")
                .as_bytes()
                .to_vec();
            match session.send_input(&node, data) {
                Ok(()) => (200, json!({ "ok": true, "node": node })),
                Err(e) => err_resp(e),
            }
        }
        "set-nemesis" | "set_nemesis" => {
            let Some(enabled) = body.get("enabled").and_then(Value::as_bool) else {
                return (
                    400,
                    json!({ "ok": false, "error": "set_nemesis requires boolean `enabled`" }),
                );
            };
            match session.set_nemesis(enabled) {
                Ok(()) => (200, json!({ "ok": true, "nemesis_enabled": enabled })),
                Err(e) => err_resp(e),
            }
        }
        "set-buggify" | "set_buggify" => {
            let Some(enabled) = body.get("enabled").and_then(Value::as_bool) else {
                return (
                    400,
                    json!({ "ok": false, "error": "set_buggify requires boolean `enabled`" }),
                );
            };
            match session.set_buggify(enabled) {
                Ok(()) => (200, json!({ "ok": true, "buggify_enabled": enabled })),
                Err(e) => err_resp(e),
            }
        }

        // --- Introspection & structured reporting ---
        "status" => match session.status() {
            Ok(st) => (200, serde_json::to_value(st).unwrap_or_else(|_| json!({}))),
            Err(e) => err_resp(e),
        },
        "coverage" => {
            let node = body.get("node").and_then(Value::as_str);
            match session
                .coverage()
                .and_then(|cov| coverage_json(cov, node))
            {
                Ok(val) => (200, val),
                Err(e) => err_resp(e),
            }
        }
        "probes" => match session.probes() {
            Ok(probes) => (200, json!({ "ok": true, "probes": probes })),
            Err(e) => err_resp(e),
        },
        "buggify-sites" | "buggify_sites" => match session.buggify_sites() {
            Ok(sites) => (200, json!({ "ok": true, "sites": sites })),
            Err(e) => err_resp(e),
        },
        "net-events" | "net_events" => {
            let since = body.get("since").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = body.get("limit").and_then(Value::as_u64).map(|v| v as usize);
            let (mut events, full_next) = session.net_events(since);
            let full_len = events.len();
            if let Some(max) = limit
                && events.len() > max
            {
                events.truncate(max);
            }
            let next = if events.len() < full_len {
                since.saturating_add(events.len())
            } else {
                full_next
            };
            (200, json!({ "ok": true, "events": events, "next": next }))
        }
        "logs" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let stream_str = body
                .get("stream")
                .and_then(Value::as_str)
                .unwrap_or("output");
            let stream = match LogStream::parse(stream_str) {
                Ok(s) => s,
                Err(e) => return err_resp(e),
            };
            let since = body.get("since").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = body.get("limit").and_then(Value::as_u64).map(|v| v as usize);
            match session.logs(&node, stream, since) {
                Ok((mut lines, full_next)) => {
                    let full_len = lines.len();
                    if let Some(max) = limit
                        && lines.len() > max
                    {
                        lines.truncate(max);
                    }
                    let next = if lines.len() < full_len {
                        since.saturating_add(lines.len())
                    } else {
                        full_next
                    };
                    (
                        200,
                        json!({ "ok": true, "node": node, "lines": lines, "next": next }),
                    )
                }
                Err(e) => err_resp(e),
            }
        }
        "ps" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let step = body.get("step").and_then(Value::as_u64);
            let all = body.get("all").and_then(Value::as_bool).unwrap_or(false);
            match session.node_trace(&node) {
                Ok(trace) => (200, processes_json(&trace, step, all)),
                Err(e) => err_resp(e),
            }
        }
        "events" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let from = body.get("from_step").and_then(Value::as_u64).unwrap_or(0);
            let to = body
                .get("to_step")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX);
            let limit = body.get("limit").and_then(Value::as_u64).map(|v| v as usize);
            match session.node_trace(&node) {
                Ok(trace) => {
                    let mut events: Vec<_> = trace
                        .events
                        .iter()
                        .filter(|e| (from..=to).contains(&e.step))
                        .collect();
                    if let Some(max) = limit
                        && events.len() > max
                    {
                        events.truncate(max);
                    }
                    (200, json!({ "ok": true, "node": node, "events": events }))
                }
                Err(e) => err_resp(e),
            }
        }
        "disk-stats" | "disk_stats" => {
            let node = match required_string(&body, "node") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.disk_stats(&node) {
                Ok(stats) => (200, json!({ "ok": true, "node": node, "stats": stats })),
                Err(e) => err_resp(e),
            }
        }
        "signals" => {
            let since_seq = body.get("since_seq").and_then(Value::as_u64).unwrap_or(0);
            let signals = session.signals(since_seq);
            (200, json!({ "ok": true, "signals": signals }))
        }
        "release" => {
            let name = match required_string(&body, "name") {
                Ok(v) => v,
                Err(e) => return e,
            };
            if name.starts_with(GUEST_CONTROL_BARRIER_PREFIX)
                || name == GUEST_FORK_BARRIER_NAME
                || name
                    .strip_prefix(GUEST_FORK_BARRIER_NAME)
                    .is_some_and(|rest| rest.starts_with(':'))
            {
                return (
                    403,
                    json!({ "ok": false, "error": "cannot release internal falsim control barrier" }),
                );
            }
            let node = body.get("node").and_then(Value::as_str);
            let status = body
                .get("status")
                .and_then(Value::as_u64)
                .map_or(200u16, |v| v.min(599) as u16);
            let (content_type, raw_body) = match body.get("body") {
                None | Some(Value::Null) => (None, Vec::new()),
                Some(Value::String(s)) => (
                    Some("text/plain; charset=utf-8".to_string()),
                    s.as_bytes().to_vec(),
                ),
                Some(v) => (
                    Some("application/json".to_string()),
                    serde_json::to_vec(v).unwrap_or_default(),
                ),
            };
            match session.release_barrier(&name, node, status, content_type, raw_body) {
                Ok(released) => (200, json!({ "ok": true, "released": released })),
                Err(e) => err_resp(e),
            }
        }
        "report" => {
            let payload = body.get("data").cloned().unwrap_or(body);
            session.record_guest_report(payload);
            (200, json!({ "ok": true }))
        }

        _ => (
            404,
            json!({
                "ok": false,
                "error": format!("unknown guest cluster control op {op:?}"),
            }),
        ),
    }
}

/// Structured explanation of why a cached fork stage or leaf branch could not
/// be reused, pinpointing the exact `(node, path, op)` dependency that changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheMissReason {
    /// Scope that missed (e.g. `"stage-2 (specs)"`, `"leaf: tests/websites.spec.ts"`, `"cache"`).
    pub scope: String,
    /// Node whose FUSE read set or mount topology invalidated the cached entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Guest path under `/files` (e.g. `"/build/tests/websites.spec.ts"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// FUSE observation / invalidation category (`"file"`, `"dir_listed"`,
    /// `"dir_lookup"`, `"missing"`, `"symlink"`, `"mount_added"`,
    /// `"mount_removed"`, `"bypassed"`, `"fresh_seed"`, `"depth_limit"`,
    /// `"corrupt"`, `"inputs_changed"`, `"cluster_missing"`, `"cold"`).
    pub op: String,
    /// Human-readable description of the invalidation.
    pub detail: String,
}

/// Current resolved stacked `virtio-fs` `/rootfs` for one OCI-backed node,
/// used to validate cached stage/leaf [`falsim_vmm::oci_layer::RootfsReadSet`]s
/// across Docker image rebuilds.
#[derive(Clone, Debug)]
pub struct ResolvedNodeRootfs {
    pub tree: Arc<falsim_vmm::oci_layer::StackedRootfsTree>,
    pub layer_hashes: Vec<[u8; 32]>,
    /// BLAKE3 hex digest of the node's `OciImageConfig` (`Entrypoint`/`Cmd`/
    /// `Env`/`WorkingDir`/`User`) so config-only image rebuilds never reuse
    /// a snapshot booted with old environment/entrypoint settings.
    pub config_hash: String,
}

/// Host options controlling whole-cluster `POST http://falsim/fork` execution.
#[derive(Clone, Debug)]
pub struct ForkRunOptions {
    /// Host-controlled directory for opt-in pre-fork `.rwcsnap` caching.
    pub cache_dir: Option<PathBuf>,
    /// Host-computed content-addressed cache key for the root fork point.
    pub cache_key: Option<String>,
    /// Current per-node sealed `virtio-fs` `/files` bundles, validated against
    /// each cached stage's recorded [`falsim_vmm::virtio_fs::FuseReadSet`] and
    /// attached via step-pinned `FaultKind::MountFiles` on cache hit.
    pub current_bundles: BTreeMap<String, (Arc<falsim_vmm::virtio_fs::MountedFilesTree>, [u8; 32])>,
    /// Current per-node stacked `virtio-fs` `/rootfs` OCI layer stacks,
    /// validated against each cached stage/leaf's recorded
    /// [`falsim_vmm::oci_layer::RootfsReadSet`] and hot-swapped via
    /// step-pinned `FaultKind::MountRootfs` on cache hit.
    pub current_rootfs_layers: BTreeMap<String, ResolvedNodeRootfs>,
    /// Optional branch filter/override applied when resuming a cached root fork.
    pub branches_override: Option<Vec<Value>>,
    /// Maximum concurrent CoW child clusters (defaults to host CPU parallelism).
    pub max_workers: Option<usize>,
    /// Maximum allowed nested fork depth (default: [`DEFAULT_MAX_FORK_DEPTH`]).
    pub max_depth: usize,
    /// Optional per-branch virtual-time timeout in nanoseconds.
    pub timeout_ns: Option<u64>,
    /// Optional per-branch wall-clock timeout.
    pub wall_timeout: Option<Duration>,
    /// Keyframes mode for child clusters (defaults to parent's mode).
    pub keyframes: Keyframes,
    /// Whether child clusters echo guest logs to stderr.
    pub echo: bool,
    /// Bypass reading and writing both stage snapshots and cached leaf results.
    pub no_cache: bool,
    /// Reuse cached stage snapshots while forcing every leaf branch to run fresh.
    pub no_leaf_cache: bool,
    /// Optional fresh deterministic seed requested by the caller (incorporated
    /// into the effective cache key and recorded as an explicit cache miss reason).
    pub fresh_seed: Option<u64>,
    /// Cache-miss explanations captured during [`probe_fork_tree_cache`] before
    /// falling back to cold execution.
    pub prior_cache_misses: Vec<CacheMissReason>,
}

impl Default for ForkRunOptions {
    fn default() -> Self {
        Self {
            cache_dir: None,
            cache_key: None,
            current_bundles: BTreeMap::new(),
            current_rootfs_layers: BTreeMap::new(),
            branches_override: None,
            max_workers: None,
            max_depth: DEFAULT_MAX_FORK_DEPTH,
            timeout_ns: None,
            wall_timeout: None,
            keyframes: Keyframes::Take,
            echo: false,
            no_cache: false,
            no_leaf_cache: false,
            fresh_seed: None,
            prior_cache_misses: Vec::new(),
        }
    }
}

/// Derives the effective cache key incorporating any explicit `fresh_seed` with
/// an unambiguous domain prefix so fresh-seed runs can never alias baseline keys
/// regardless of substrings contained in `base_key`.
pub fn effective_cache_key(base_key: Option<&str>, fresh_seed: Option<u64>) -> Option<String> {
    let base = base_key?;
    match fresh_seed {
        Some(seed) => Some(format!("fresh:{seed}:{base}")),
        None => Some(format!("base:{base}")),
    }
}

/// Formats a concise multi-line human-readable summary of stage/leaf cache
/// hits and exact `(node, path, op)` cache misses for CLI `--explain-cache`.
pub fn format_cache_explanation(report: &ForkRunReport) -> String {
    let mut lines = Vec::new();
    let stage = report.cache_stage.as_deref().unwrap_or("none");
    lines.push(format!(
        "cache: hit={} stage={} leaves={} (cached={}, executed={})",
        report.cache_hit,
        stage,
        report.total_leaves,
        report.cached_leaves,
        report.executed_leaves
    ));
    for m in &report.cache_misses {
        let loc = match (m.node.as_deref(), m.path.as_deref()) {
            (Some(n), Some(p)) => format!(" [{n}:{p} op={}]", m.op),
            (Some(n), None) => format!(" [{n} op={}]", m.op),
            (None, Some(p)) => format!(" [{p} op={}]", m.op),
            (None, None) => format!(" [op={}]", m.op),
        };
        lines.push(format!("  miss {}:{} {}", m.scope, loc, m.detail));
    }
    lines.join("\n")
}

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
    #[serde(default)]
    pub cache_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_miss: Option<CacheMissReason>,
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

/// Aggregated report returned by [`run_fork_tree`] / gRPC `RunForkTree`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForkRunReport {
    pub verdict: String,
    pub cache_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_stage: Option<String>,
    pub total_leaves: usize,
    pub passed_leaves: usize,
    pub failed_leaves: usize,
    #[serde(default)]
    pub cached_leaves: usize,
    #[serde(default)]
    pub executed_leaves: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cache_misses: Vec<CacheMissReason>,
    pub wall_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_cluster_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reports: Vec<Value>,
    #[serde(default)]
    pub branches: Vec<ForkBranchResult>,
    #[serde(skip)]
    pub root_run: Option<crate::cluster::ClusterRun>,
}

/// Result of probing the multi-stage & leaf cache before booting a cold cluster.
#[derive(Debug)]
pub struct ForkCacheProbe {
    pub hit: Option<ForkRunReport>,
    pub misses: Vec<CacheMissReason>,
}

struct PersistedForkSnapshot {
    snap_path: PathBuf,
    temp_dir: Option<PathBuf>,
    read_lease: Option<SnapshotReadLease>,
    leaf_ctx: Option<LeafCacheContext>,
}

#[derive(Clone, Debug, Deserialize)]
struct GuestForkRequest {
    branches: Vec<Value>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    max_workers: Option<usize>,
    /// Marks this fork as an intermediate setup stage along the linear cache
    /// spine (must have exactly 1 branch; never receives `branches_override`).
    #[serde(default)]
    stage: bool,
}

/// Schema version stamped on [`CachedForkMeta`] so upgrades (domain-separated
/// cache keys in v2, stacked `virtio-fs` `/rootfs` read sets in v3) never
/// alias legacy stage metadata.
const FORK_CACHE_SCHEMA_VERSION: u32 = 3;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CachedForkMeta {
    #[serde(default)]
    cache_schema: u32,
    /// Original unsanitized cache key so distinct keys that sanitize identically
    /// cannot alias one another.
    #[serde(default)]
    cache_key: String,
    /// Stage depth along the single-branch cache spine (`0` for root fork).
    #[serde(default)]
    stage_depth: usize,
    /// Whether this fork point was declared as an intermediate setup stage
    /// (`stage: true` with 1 branch) rather than a leaf fan-out.
    #[serde(default)]
    stage: bool,
    /// Filename of the immutable generation snapshot inside `cache_dir`.
    snapshot_file: String,
    node: String,
    #[serde(default = "default_fork_barrier_name")]
    barrier_name: String,
    name: Option<String>,
    branches: Vec<Value>,
    max_workers: Option<usize>,
    #[serde(default)]
    reports: Vec<Value>,
    /// Per-node exact deterministic FUSE read set observed on `/files` from
    /// boot up to this cached snapshot.
    #[serde(default)]
    read_sets: BTreeMap<String, falsim_vmm::virtio_fs::FuseReadSet>,
    /// Per-node active `.fbundle` BLAKE3 hex hashes at the time this snapshot
    /// was captured.
    #[serde(default)]
    bundle_hashes: BTreeMap<String, String>,
    /// Per-node exact deterministic FUSE read set observed on `/rootfs` from
    /// boot up to this cached snapshot.
    #[serde(default)]
    rootfs_read_sets: BTreeMap<String, falsim_vmm::oci_layer::RootfsReadSet>,
    /// Per-node ordered `.flayer` BLAKE3 hex hashes active at snapshot capture.
    #[serde(default)]
    rootfs_layer_hashes: BTreeMap<String, Vec<String>>,
    /// Per-node `OciImageConfig` BLAKE3 hex hashes active at snapshot capture.
    #[serde(default)]
    rootfs_config_hashes: BTreeMap<String, String>,
}

/// Single authoritative rule shared across cold root, cold nested, and warm
/// cache hits: only an explicit `stage: true` single-branch fork acts as an
/// intermediate setup stage on the linear cache spine.
fn is_stage_fork(stage: bool, original_branches: &[Value]) -> bool {
    stage && original_branches.len() == 1
}

/// Removes `meta_path` only if it still names `expected_snapshot_file`, so a
/// stale cache-hit probe failure can never unlink a newer writer's metadata.
fn remove_meta_if_same_generation(meta_path: &Path, expected_snapshot_file: &str) {
    let same = std::fs::read(meta_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<CachedForkMeta>(&b).ok())
        .is_some_and(|cur| cur.snapshot_file == expected_snapshot_file);
    if same {
        let _ = std::fs::remove_file(meta_path);
    }
}

fn default_fork_barrier_name() -> String {
    GUEST_FORK_BARRIER_NAME.to_string()
}

static CACHE_GEN_SEQ: AtomicU64 = AtomicU64::new(1);

struct WorkerSemaphore {
    state: Mutex<usize>,
    cv: Condvar,
    /// Tree-wide cap on extra spawned helper OS threads so deep nested forks
    /// fall back to inline execution on their caller thread instead of spawning
    /// unbounded waiting threads.
    extra_threads: Mutex<usize>,
}

impl WorkerSemaphore {
    fn new(permits: usize) -> Arc<Self> {
        let cap = permits.max(1);
        Arc::new(Self {
            state: Mutex::new(cap),
            cv: Condvar::new(),
            extra_threads: Mutex::new(cap.saturating_sub(1)),
        })
    }

    fn acquire(self: &Arc<Self>) -> WorkerPermit {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *guard == 0 {
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        *guard -= 1;
        WorkerPermit {
            sem: Arc::clone(self),
        }
    }

    fn reserve_extra_threads(self: &Arc<Self>, wanted: usize) -> ThreadReservation {
        let mut avail = self
            .extra_threads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let granted = (*avail).min(wanted);
        *avail -= granted;
        ThreadReservation {
            sem: Arc::clone(self),
            count: granted,
        }
    }
}

struct ThreadReservation {
    sem: Arc<WorkerSemaphore>,
    count: usize,
}

impl Drop for ThreadReservation {
    fn drop(&mut self) {
        if self.count > 0 {
            let mut avail = self
                .sem
                .extra_threads
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *avail += self.count;
        }
    }
}

struct WorkerPermit {
    sem: Arc<WorkerSemaphore>,
}

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        let mut guard = self.sem.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard += 1;
        self.sem.cv.notify_one();
    }
}

fn derive_branch_run_name(fork_name: Option<&str>, index: usize, branch: &Value) -> String {
    let label_slug = branch
        .as_str()
        .map(ToOwned::to_owned)
        .or_else(|| {
            branch
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| format!("b{index}"));
    let clean_slug: String = label_slug
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(36)
        .collect();
    format!(
        "{}-{}",
        fork_name.unwrap_or("fork"),
        if clean_slug.is_empty() {
            format!("b{index}")
        } else {
            clean_slug
        }
    )
}

fn cache_key_stem(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.').replace("..", "_");
    let slug: String = if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.chars().take(40).collect()
    };
    let hash = blake3::hash(raw.as_bytes()).to_hex();
    format!("{slug}-{}", &hash[..16])
}

fn is_safe_snapshot_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name.ends_with(".rwcsnap")
}

fn keyframes_mode_str(mode: Keyframes) -> &'static str {
    match mode {
        Keyframes::Take => "take",
        Keyframes::Skip => "skip",
        Keyframes::AtExit => "at_exit",
    }
}

fn count_cluster_keyframes(home: &Home, cid: &str) -> usize {
    let kf_dir = home.clusters().join(cid).join("keyframes");
    let Ok(rd) = std::fs::read_dir(kf_dir) else {
        return 0;
    };
    rd.filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".ckf"))
        })
        .count()
}

fn recorded_cluster_valid(home: &Home, cid: &str, min_keyframes: usize) -> bool {
    if cid.is_empty() || cid.contains('/') || cid.contains('\\') || cid.contains("..") {
        return false;
    }
    let dir = home.clusters().join(cid);
    if !dir.join(falsim_trace::cluster::CLUSTER_MANIFEST).is_file() {
        return false;
    }
    if min_keyframes > 0 && count_cluster_keyframes(home, cid) < min_keyframes {
        return false;
    }
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CachedLeafEntry {
    cache_key: String,
    stage_depth: usize,
    parent_snapshot_file: String,
    index: usize,
    total: usize,
    branch: Value,
    max_depth: usize,
    timeout_ns: Option<u64>,
    keyframes_mode: String,
    expected_keyframes: usize,
    deterministic_complete: bool,
    observed_cluster_state: bool,
    #[serde(default)]
    tx_frames: u64,
    #[serde(default)]
    dropped_frames: u64,
    read_sets: BTreeMap<String, falsim_vmm::virtio_fs::FuseReadSet>,
    /// Per-node bundle hashes active at fork resume (after any pre-barrier
    /// `MountFiles` swap and before releasing the fork barrier).
    resume_bundle_hashes: BTreeMap<String, String>,
    bundle_hashes: BTreeMap<String, String>,
    #[serde(default)]
    rootfs_read_sets: BTreeMap<String, falsim_vmm::oci_layer::RootfsReadSet>,
    #[serde(default)]
    resume_rootfs_layers: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    rootfs_layer_hashes: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    rootfs_config_hashes: BTreeMap<String, String>,
    result: ForkBranchResult,
}

#[derive(Clone, Debug)]
struct LeafCacheContext {
    cache_dir: PathBuf,
    raw_key: String,
    stem: String,
    parent_stage_depth: usize,
    parent_snapshot_file: String,
}

fn cache_leaf_path(
    cache_dir: &Path,
    stem: &str,
    parent_stage_depth: usize,
    index: usize,
    total: usize,
    branch: &Value,
) -> PathBuf {
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-leaf-cache-v1\0");
    h.update(&(index as u64).to_le_bytes());
    h.update(&(total as u64).to_le_bytes());
    if let Ok(bytes) = serde_json::to_vec(branch) {
        h.update(&bytes);
    }
    let hex = h.finalize().to_hex();
    cache_dir.join(format!("{stem}-s{parent_stage_depth}-leaf-{}.json", &hex[..16]))
}

fn leaf_scope_label(index: usize, branch: &Value) -> String {
    let label = branch
        .as_str()
        .map(ToOwned::to_owned)
        .or_else(|| {
            branch
                .get("target")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .or_else(|| {
            branch
                .get("file")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .or_else(|| {
            branch
                .get("title")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .or_else(|| {
            branch
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| format!("#{index}"));
    format!("leaf: {label}")
}

fn stage_scope_label(stage_depth: usize, name: Option<&str>) -> String {
    match name {
        Some(n) if !n.is_empty() => format!("stage-{stage_depth} ({n})"),
        _ => format!("stage-{stage_depth}"),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "records a deterministic leaf cache entry with all soundness-validation inputs"
)]
fn persist_cached_leaf(
    ctx: &LeafCacheContext,
    index: usize,
    total: usize,
    branch: &Value,
    max_depth: usize,
    timeout_ns: Option<u64>,
    keyframes: Keyframes,
    expected_keyframes: usize,
    observed_cluster_state: bool,
    read_sets: BTreeMap<String, falsim_vmm::virtio_fs::FuseReadSet>,
    resume_bundle_hashes: BTreeMap<String, String>,
    bundle_hashes: BTreeMap<String, String>,
    rootfs_read_sets: BTreeMap<String, falsim_vmm::oci_layer::RootfsReadSet>,
    resume_rootfs_layers: BTreeMap<String, Vec<String>>,
    rootfs_layer_hashes: BTreeMap<String, Vec<String>>,
    rootfs_config_hashes: BTreeMap<String, String>,
    result: &ForkBranchResult,
) {
    let path = cache_leaf_path(
        &ctx.cache_dir,
        &ctx.stem,
        ctx.parent_stage_depth,
        index,
        total,
        branch,
    );
    let mut stored_result = result.clone();
    stored_result.cache_hit = false;
    stored_result.cache_miss = None;
    let entry = CachedLeafEntry {
        cache_key: ctx.raw_key.clone(),
        stage_depth: ctx.parent_stage_depth,
        parent_snapshot_file: ctx.parent_snapshot_file.clone(),
        index,
        total,
        branch: branch.clone(),
        max_depth,
        timeout_ns,
        keyframes_mode: keyframes_mode_str(keyframes).to_string(),
        expected_keyframes,
        deterministic_complete: true,
        observed_cluster_state,
        tx_frames: result.tx_frames,
        dropped_frames: result.dropped_frames,
        read_sets,
        resume_bundle_hashes,
        bundle_hashes,
        rootfs_read_sets,
        resume_rootfs_layers,
        rootfs_layer_hashes,
        rootfs_config_hashes,
        result: stored_result,
    };
    let Ok(bytes) = serde_json::to_vec_pretty(&entry) else {
        return;
    };
    let _ = crate::image::write_atomic(&path, &bytes);
}

fn explain_rootfs_read_set_mismatch(
    scope: &str,
    rootfs_read_sets: &BTreeMap<String, falsim_vmm::oci_layer::RootfsReadSet>,
    rootfs_layer_hashes: &BTreeMap<String, Vec<String>>,
    rootfs_config_hashes: &BTreeMap<String, String>,
    current_rootfs_layers: &BTreeMap<String, ResolvedNodeRootfs>,
) -> Option<CacheMissReason> {
    for node in rootfs_layer_hashes.keys() {
        if !rootfs_read_sets.contains_key(node) {
            return Some(CacheMissReason {
                scope: scope.to_string(),
                node: Some(node.clone()),
                path: None,
                op: "corrupt".into(),
                detail: "cached metadata is missing per-node rootfs FUSE read set".into(),
            });
        }
    }
    for (node, cur) in current_rootfs_layers {
        if !rootfs_layer_hashes.contains_key(node) {
            return Some(CacheMissReason {
                scope: scope.to_string(),
                node: Some(node.clone()),
                path: None,
                op: "rootfs_added".into(),
                detail: "node switched to stacked virtio-fs /rootfs after cached snapshot was captured".into(),
            });
        }
        if rootfs_config_hashes.get(node).map(String::as_str) != Some(cur.config_hash.as_str()) {
            return Some(CacheMissReason {
                scope: scope.to_string(),
                node: Some(node.clone()),
                path: None,
                op: "oci_config_changed".into(),
                detail: "node OCI image runtime config (Env/Entrypoint/Cmd/User/WorkingDir) changed".into(),
            });
        }
    }
    for node in rootfs_layer_hashes.keys() {
        if !current_rootfs_layers.contains_key(node) {
            return Some(CacheMissReason {
                scope: scope.to_string(),
                node: Some(node.clone()),
                path: None,
                op: "rootfs_removed".into(),
                detail: "node no longer uses stacked virtio-fs /rootfs".into(),
            });
        }
    }
    for (node, read_set) in rootfs_read_sets {
        let Some(cur) = current_rootfs_layers.get(node) else {
            if !read_set.is_empty() {
                return Some(CacheMissReason {
                    scope: scope.to_string(),
                    node: Some(node.clone()),
                    path: None,
                    op: "rootfs_removed".into(),
                    detail: "node no longer uses stacked virtio-fs /rootfs".into(),
                });
            }
            continue;
        };
        if let Some(m) = read_set.first_mismatch(&cur.tree) {
            let guest_path = if m.path.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", m.path)
            };
            return Some(CacheMissReason {
                scope: scope.to_string(),
                node: Some(node.clone()),
                path: Some(guest_path),
                op: m.op,
                detail: m.detail,
            });
        }
    }
    None
}

fn compute_rootfs_updates(
    meta: &CachedForkMeta,
    current_rootfs_layers: &BTreeMap<String, ResolvedNodeRootfs>,
) -> BTreeMap<String, Vec<[u8; 32]>> {
    let mut updates = BTreeMap::new();
    for (node, cur) in current_rootfs_layers {
        let cur_hex = crate::oci_layers::format_layer_hashes(&cur.layer_hashes);
        if meta.rootfs_layer_hashes.get(node) != Some(&cur_hex) {
            updates.insert(node.clone(), cur.layer_hashes.clone());
        }
    }
    updates
}

fn explain_read_set_mismatch(
    scope: &str,
    read_sets: &BTreeMap<String, falsim_vmm::virtio_fs::FuseReadSet>,
    bundle_hashes: &BTreeMap<String, String>,
    current_bundles: &BTreeMap<String, (Arc<falsim_vmm::virtio_fs::MountedFilesTree>, [u8; 32])>,
) -> Option<CacheMissReason> {
    for node in bundle_hashes.keys() {
        if !read_sets.contains_key(node) {
            return Some(CacheMissReason {
                scope: scope.to_string(),
                node: Some(node.clone()),
                path: None,
                op: "corrupt".into(),
                detail: "cached metadata is missing per-node FUSE read set".into(),
            });
        }
    }
    for (node, read_set) in read_sets {
        match current_bundles.get(node) {
            Some((tree, _)) => {
                if let Some(m) = read_set.first_mismatch(tree) {
                    let guest_path = if m.path.is_empty() {
                        "/".to_string()
                    } else {
                        format!("/{}", m.path)
                    };
                    return Some(CacheMissReason {
                        scope: scope.to_string(),
                        node: Some(node.clone()),
                        path: Some(guest_path),
                        op: m.op,
                        detail: m.detail,
                    });
                }
            }
            None => {
                if !read_set.is_empty() {
                    return Some(CacheMissReason {
                        scope: scope.to_string(),
                        node: Some(node.clone()),
                        path: None,
                        op: "mount_removed".into(),
                        detail: "node previously had mounted files that were removed".into(),
                    });
                }
            }
        }
    }
    for node in bundle_hashes.keys() {
        if !current_bundles.contains_key(node) {
            return Some(CacheMissReason {
                scope: scope.to_string(),
                node: Some(node.clone()),
                path: None,
                op: "mount_removed".into(),
                detail: "node previously had mounted files that were removed".into(),
            });
        }
    }
    for node in current_bundles.keys() {
        if !bundle_hashes.contains_key(node) {
            return Some(CacheMissReason {
                scope: scope.to_string(),
                node: Some(node.clone()),
                path: None,
                op: "mount_added".into(),
                detail: "node added mounted files after cached snapshot was captured".into(),
            });
        }
    }
    None
}

#[allow(
    clippy::too_many_arguments,
    reason = "soundness validation of a cached leaf entry against all deterministic inputs"
)]
fn try_load_cached_leaf(
    home: &Home,
    ctx: &LeafCacheContext,
    index: usize,
    total: usize,
    branch: &Value,
    opts: &ForkRunOptions,
) -> std::result::Result<ForkBranchResult, CacheMissReason> {
    let scope = leaf_scope_label(index, branch);
    if opts.no_leaf_cache {
        return Err(CacheMissReason {
            scope,
            node: None,
            path: None,
            op: "bypassed".into(),
            detail: "leaf cache bypassed via no_leaf_cache".into(),
        });
    }
    let path = cache_leaf_path(
        &ctx.cache_dir,
        &ctx.stem,
        ctx.parent_stage_depth,
        index,
        total,
        branch,
    );
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => {
            return Err(CacheMissReason {
                scope,
                node: None,
                path: None,
                op: "cold".into(),
                detail: "no cached result for this leaf".into(),
            });
        }
    };
    let entry: CachedLeafEntry = match serde_json::from_slice(&bytes) {
        Ok(e) => e,
        Err(_) => {
            let _ = std::fs::remove_file(&path);
            return Err(CacheMissReason {
                scope,
                node: None,
                path: None,
                op: "corrupt".into(),
                detail: "cached leaf metadata was unreadable".into(),
            });
        }
    };
    let want_keyframes_mode = keyframes_mode_str(opts.keyframes);
    if !entry.deterministic_complete
        || !entry.result.children.is_empty()
        || entry.cache_key != ctx.raw_key
        || entry.stage_depth != ctx.parent_stage_depth
        || entry.parent_snapshot_file != ctx.parent_snapshot_file
        || entry.index != index
        || entry.total != total
        || entry.branch != *branch
        || entry.result.index != index
        || entry.result.branch != *branch
        || entry.max_depth != opts.max_depth
        || entry.timeout_ns != opts.timeout_ns
        || entry.keyframes_mode != want_keyframes_mode
    {
        return Err(CacheMissReason {
            scope,
            node: None,
            path: None,
            op: "inputs_changed".into(),
            detail: "leaf parent snapshot, branch payload, or execution options changed".into(),
        });
    }
    let min_kf = if matches!(opts.keyframes, Keyframes::Skip) {
        0
    } else {
        entry.expected_keyframes
    };
    match entry.result.cluster_id.as_deref() {
        Some(cid) if recorded_cluster_valid(home, cid, min_kf) => {}
        Some(cid) => {
            return Err(CacheMissReason {
                scope,
                node: None,
                path: None,
                op: "cluster_missing".into(),
                detail: format!(
                    "recorded cluster {cid} manifest or keyframes are no longer present in store"
                ),
            });
        }
        None => {
            return Err(CacheMissReason {
                scope,
                node: None,
                path: None,
                op: "cluster_missing".into(),
                detail: "cached leaf had no recorded cluster id".into(),
            });
        }
    }
    if let Some(miss) = explain_read_set_mismatch(
        &scope,
        &entry.read_sets,
        &entry.resume_bundle_hashes,
        &opts.current_bundles,
    ) {
        return Err(miss);
    }
    if let Some(miss) = explain_rootfs_read_set_mismatch(
        &scope,
        &entry.rootfs_read_sets,
        &entry.resume_rootfs_layers,
        &entry.rootfs_config_hashes,
        &opts.current_rootfs_layers,
    ) {
        return Err(miss);
    }
    // If the leaf invoked guest `/sim/*` control RPCs (which observe
    // `cluster_step` or event/log streams), a bundle or rootfs swap at fork
    // resume adds a fault step that could alter control-plane replies;
    // require exact equality against the mounts/layers active at fork resume.
    if entry.observed_cluster_state {
        for (node, (_, cur_hash)) in &opts.current_bundles {
            let cur_hex = crate::files_bundle::format_bundle_hash(cur_hash);
            if entry.resume_bundle_hashes.get(node).map(String::as_str) != Some(cur_hex.as_str()) {
                return Err(CacheMissReason {
                    scope,
                    node: Some(node.clone()),
                    path: None,
                    op: "bundle_step_changed".into(),
                    detail: "leaf inspected cluster control-plane state and mounted bundle hash changed"
                        .into(),
                });
            }
        }
        for (node, cur) in &opts.current_rootfs_layers {
            let cur_hex = crate::oci_layers::format_layer_hashes(&cur.layer_hashes);
            if entry.resume_rootfs_layers.get(node) != Some(&cur_hex) {
                return Err(CacheMissReason {
                    scope,
                    node: Some(node.clone()),
                    path: None,
                    op: "rootfs_step_changed".into(),
                    detail: "leaf inspected cluster control-plane state and rootfs layer stack changed"
                        .into(),
                });
            }
        }
    }
    let mut hit = entry.result;
    hit.cache_hit = true;
    hit.cache_miss = None;
    hit.wall_ms = 0;
    hit.tx_frames = entry.tx_frames;
    hit.dropped_frames = entry.dropped_frames;
    hit.recorded = hit
        .cluster_id
        .as_deref()
        .is_some_and(|cid| recorded_cluster_valid(home, cid, min_kf));
    Ok(hit)
}

fn cache_meta_path_for_depth(
    opts: &ForkRunOptions,
    depth: usize,
) -> Option<(PathBuf, String, String, PathBuf)> {
    let dir = opts.cache_dir.as_ref()?.clone();
    let raw_key = effective_cache_key(opts.cache_key.as_deref(), opts.fresh_seed)?;
    let stem = cache_key_stem(&raw_key);
    let meta = if depth == 0 {
        dir.join(format!("{stem}-fork.meta.json"))
    } else {
        dir.join(format!("{stem}-s{depth}-fork.meta.json"))
    };
    Some((dir, raw_key, stem, meta))
}

/// Returns `true` iff `meta`'s recorded per-node FUSE read sets match
/// `current_bundles` on every observed path and every currently mounted node
/// already has `virtio-fs` `/files` initialized in the cached snapshot.
#[cfg(test)]
fn cached_stage_matches_bundles(
    meta: &CachedForkMeta,
    current_bundles: &BTreeMap<String, (Arc<falsim_vmm::virtio_fs::MountedFilesTree>, [u8; 32])>,
) -> bool {
    explain_read_set_mismatch("stage", &meta.read_sets, &meta.bundle_hashes, current_bundles)
        .is_none()
}

/// Computes the per-node `.fbundle` swaps needed when resuming `meta` against
/// `current_bundles` (empty when every mounted bundle hash is already identical).
fn compute_bundle_updates(
    meta: &CachedForkMeta,
    current_bundles: &BTreeMap<String, (Arc<falsim_vmm::virtio_fs::MountedFilesTree>, [u8; 32])>,
) -> BTreeMap<String, [u8; 32]> {
    let mut updates = BTreeMap::new();
    for (node, (_, cur_hash)) in current_bundles {
        let cur_hex = crate::files_bundle::format_bundle_hash(cur_hash);
        if meta.bundle_hashes.get(node).map(String::as_str) != Some(cur_hex.as_str()) {
            updates.insert(node.clone(), *cur_hash);
        }
    }
    updates
}

fn first_leaf_matching(
    branches: &[ForkBranchResult],
    want_failed: bool,
) -> Option<&ForkBranchResult> {
    for b in branches {
        if b.children.is_empty() {
            let is_failed = b.verdict != "passed";
            if !want_failed || is_failed {
                return Some(b);
            }
        } else if let Some(found) = first_leaf_matching(&b.children, want_failed) {
            return Some(found);
        }
    }
    None
}

/// Publishes one deterministic aggregate trial result to `FALSIM_RESULT_FILE`
/// when a forked tree runs under `falsim cluster check -- <script>`, avoiding
/// concurrent overwrites by individual fork leaves and propagating write
/// failures so missing result files can never masquerade as a pass.
fn publish_fork_tree_result_file(report: &ForkRunReport) -> Result<()> {
    let Ok(result_file) = std::env::var("FALSIM_RESULT_FILE") else {
        return Ok(());
    };
    if result_file.is_empty() {
        return Ok(());
    }
    let passed = report.failed_leaves == 0;
    let rep_leaf = if !passed {
        first_leaf_matching(&report.branches, true)
    } else {
        first_leaf_matching(&report.branches, false)
    };
    let id = rep_leaf
        .and_then(|l| l.cluster_id.as_deref())
        .unwrap_or("");
    let cluster_ns = rep_leaf.map_or(0, |l| l.cluster_ns);
    let recorded = rep_leaf.is_some_and(|l| l.recorded && l.cluster_id.is_some());
    let tx_frames = rep_leaf.map_or(0, |l| l.tx_frames);
    let dropped_frames = rep_leaf.map_or(0, |l| l.dropped_frames);
    let payload = json!({
        "id": id,
        "passed": passed,
        "cluster_ns": cluster_ns,
        "recorded": recorded,
        "tx_frames": tx_frames,
        "dropped_frames": dropped_frames,
    });
    let bytes = serde_json::to_vec(&payload).context("serializing fork trial result file")?;
    let dest = PathBuf::from(&result_file);
    crate::image::write_atomic(&dest, &bytes)
        .with_context(|| format!("writing FALSIM_RESULT_FILE {}", dest.display()))?;
    Ok(())
}

/// Shared cross-process read lease held on a cached fork snapshot file while
/// branch workers are opening it, preventing a concurrent cache refresh from
/// unregistering its GC root or deleting the file mid-fan-out.
struct SnapshotReadLease {
    _file: std::fs::File,
}

#[cfg(unix)]
fn acquire_snapshot_read_lease(path: &Path) -> Option<SnapshotReadLease> {
    use std::os::unix::fs::MetadataExt;

    for _ in 0..4 {
        let file = std::fs::File::open(path).ok()?;
        file.lock_shared().ok()?;
        let Ok(fd_meta) = file.metadata() else {
            return None;
        };
        let Ok(path_meta) = std::fs::metadata(path) else {
            return None;
        };
        if fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino() {
            return Some(SnapshotReadLease { _file: file });
        }
        // Unlinked/replaced between open and flock; retry against current path.
    }
    None
}

#[cfg(not(unix))]
fn acquire_snapshot_read_lease(path: &Path) -> Option<SnapshotReadLease> {
    let file = std::fs::File::open(path).ok()?;
    file.lock_shared().ok()?;
    Some(SnapshotReadLease { _file: file })
}

/// Attempts to unregister and remove a superseded cached snapshot file only
/// when no process holds a shared read lease on it.
#[cfg(unix)]
fn try_retire_cached_snapshot(home: &Home, path: &Path) {
    use std::os::unix::fs::MetadataExt;

    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    if file.try_lock().is_err() {
        // Another process still holds a shared read lease; the last reader
        // will retire it once its fan-out completes.
        return;
    }
    let same_inode = file
        .metadata()
        .ok()
        .zip(std::fs::metadata(path).ok())
        .is_some_and(|(a, b)| a.dev() == b.dev() && a.ino() == b.ino());
    if same_inode {
        crate::cluster_session::unregister_snapshot_root(home, path);
        let _ = std::fs::remove_file(path);
    }
    drop(file);
}

#[cfg(not(unix))]
fn try_retire_cached_snapshot(home: &Home, path: &Path) {
    crate::cluster_session::unregister_snapshot_root(home, path);
    let _ = std::fs::remove_file(path);
}

fn count_leaves(branch: &ForkBranchResult) -> (usize, usize, usize, usize, usize) {
    if branch.children.is_empty() {
        let passed = usize::from(branch.verdict == "passed");
        let failed = 1 - passed;
        let cached = usize::from(branch.cache_hit);
        let executed = 1 - cached;
        return (1, passed, failed, cached, executed);
    }
    let mut total = 0;
    let mut passed = 0;
    let mut failed = 0;
    let mut cached = 0;
    let mut executed = 0;
    for child in &branch.children {
        let (t, p, f, c, e) = count_leaves(child);
        total += t;
        passed += p;
        failed += f;
        cached += c;
        executed += e;
    }
    (total, passed, failed, cached, executed)
}

fn collect_branch_cache_misses(branches: &[ForkBranchResult], out: &mut Vec<CacheMissReason>) {
    for b in branches {
        if let Some(ref miss) = b.cache_miss {
            out.push(miss.clone());
        }
        collect_branch_cache_misses(&b.children, out);
    }
}

/// Computes `(verdict_override, extra_failure_reason)` for `ClusterSession::finish`.
///
/// Normal exits return `(None, None)` so `ClusterSession::finish` delegates to
/// `judge_cluster_node` (checking `/dev/falsim` assertions and `stop_when=all`
/// service exits) and `append_cluster_stop_failure` (preserving bounded
/// `max_virtual_ms` runs under `stop_when=all`).
fn finish_override_from_exit(
    exited: bool,
    last_stop: ClusterStop,
    stop_when: &str,
    deadlock_msg: Option<String>,
) -> (Option<bool>, Option<String>) {
    if let Some(msg) = deadlock_msg {
        return (Some(false), Some(msg));
    }
    if exited || (last_stop == ClusterStop::MaxVirtualTime && stop_when == "all") {
        return (None, None);
    }
    if last_stop == ClusterStop::Paused {
        return (
            Some(false),
            Some("branch timed out before completing".into()),
        );
    }
    // Stalled / TimedOut / MaxVirtualTime (non-all) are already judged and
    // explained by `append_cluster_stop_failure` inside `ClusterSession::finish`.
    (None, None)
}

fn collect_driver_tail_logs(session: &ClusterSession, max_lines: usize) -> Vec<String> {
    let mut out = Vec::new();
    for name in session.driver_node_names() {
        if let Ok((lines, _)) = session.logs(&name, LogStream::Output, 0) {
            let start = lines.len().saturating_sub(max_lines);
            out.extend(lines.into_iter().skip(start));
        }
    }
    out
}

/// Probes cached multi-stage fork snapshots (and leaf-level read-set caches)
/// from deepest eligible stage down to root (`0`), returning either a cache-hit
/// [`ForkRunReport`] (with zero VMs booted when every leaf is pruned) or the
/// exact structured [`CacheMissReason`]s explaining why each stage missed.
pub fn probe_fork_tree_cache(home: &Home, opts: &ForkRunOptions) -> Result<ForkCacheProbe> {
    if let Some(over) = &opts.branches_override
        && over.is_empty()
    {
        bail!("branches_override must not be empty");
    }
    let mut stage_misses = Vec::new();
    if opts.no_cache {
        stage_misses.push(CacheMissReason {
            scope: "cache".into(),
            node: None,
            path: None,
            op: "bypassed".into(),
            detail: "stage and leaf cache reads bypassed via no_cache".into(),
        });
        return Ok(ForkCacheProbe {
            hit: None,
            misses: stage_misses,
        });
    }
    if opts.cache_dir.is_none() || opts.cache_key.is_none() {
        return Ok(ForkCacheProbe {
            hit: None,
            misses: stage_misses,
        });
    }

    // Match cold execution's depth limit: root fork (stage_depth=0) is always
    // allowed, and nested stages require `stage_depth < opts.max_depth`.
    let max_cached_stage_depth = opts.max_depth.saturating_sub(1);
    for stage_depth in (0..=max_cached_stage_depth).rev() {
        let Some((cache_dir, raw_key, stem, meta_path)) =
            cache_meta_path_for_depth(opts, stage_depth)
        else {
            continue;
        };
        if !meta_path.exists() {
            continue;
        }
        let meta_bytes = match std::fs::read(&meta_path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let meta: CachedForkMeta = match serde_json::from_slice::<CachedForkMeta>(&meta_bytes) {
            Ok(m)
                if m.cache_schema == FORK_CACHE_SCHEMA_VERSION
                    && is_safe_snapshot_filename(&m.snapshot_file)
                    && m.cache_key == raw_key
                    && m.stage_depth == stage_depth =>
            {
                m
            }
            _ => {
                let _ = std::fs::remove_file(&meta_path);
                stage_misses.push(CacheMissReason {
                    scope: stage_scope_label(stage_depth, None),
                    node: None,
                    path: None,
                    op: "corrupt".into(),
                    detail: "cached stage metadata was corrupt or mismatched".into(),
                });
                continue;
            }
        };
        let scope = stage_scope_label(stage_depth, meta.name.as_deref());
        if let Some(miss) = explain_read_set_mismatch(
            &scope,
            &meta.read_sets,
            &meta.bundle_hashes,
            &opts.current_bundles,
        ) {
            stage_misses.push(miss);
            continue;
        }
        if let Some(miss) = explain_rootfs_read_set_mismatch(
            &scope,
            &meta.rootfs_read_sets,
            &meta.rootfs_layer_hashes,
            &meta.rootfs_config_hashes,
            &opts.current_rootfs_layers,
        ) {
            stage_misses.push(miss);
            continue;
        }
        let snap_path = cache_dir.join(&meta.snapshot_file);
        let Some(read_lease) = acquire_snapshot_read_lease(&snap_path) else {
            stage_misses.push(CacheMissReason {
                scope,
                node: None,
                path: None,
                op: "corrupt".into(),
                detail: "cached stage snapshot file was missing or retired".into(),
            });
            continue;
        };
        let is_stage = is_stage_fork(meta.stage, &meta.branches);
        let apply_override = !is_stage && opts.branches_override.is_some();
        let branches = if apply_override {
            opts.branches_override
                .clone()
                .unwrap_or_else(|| meta.branches.clone())
        } else {
            meta.branches.clone()
        };
        if branches.is_empty() {
            drop(read_lease);
            continue;
        }

        let t0 = Instant::now();
        let stage_label = meta
            .name
            .clone()
            .unwrap_or_else(|| format!("stage-{stage_depth}"));

        // Leaf-level read-set test pruning: when resuming a non-stage fan-out
        // point whose pre-fork snapshot is an exact cache hit, evaluate every
        // branch's cumulative cross-VM `FuseReadSet` before booting any VM.
        let leaf_ctx = LeafCacheContext {
            cache_dir: cache_dir.clone(),
            raw_key: raw_key.clone(),
            stem: stem.clone(),
            parent_stage_depth: stage_depth,
            parent_snapshot_file: meta.snapshot_file.clone(),
        };
        let mut cached_slots: Vec<Option<ForkBranchResult>> = vec![None; branches.len()];
        let mut miss_plan: Vec<(usize, Option<CacheMissReason>)> = Vec::new();
        if !is_stage {
            if opts.no_leaf_cache {
                stage_misses.push(CacheMissReason {
                    scope: "leaves".into(),
                    node: None,
                    path: None,
                    op: "bypassed".into(),
                    detail: "leaf cache bypassed via no_leaf_cache".into(),
                });
                for i in 0..branches.len() {
                    miss_plan.push((i, None));
                }
            } else {
                for (i, b) in branches.iter().enumerate() {
                    match try_load_cached_leaf(home, &leaf_ctx, i, branches.len(), b, opts) {
                        Ok(hit) => cached_slots[i] = Some(hit),
                        Err(miss) => miss_plan.push((i, Some(miss))),
                    }
                }
            }
        } else {
            for i in 0..branches.len() {
                miss_plan.push((i, None));
            }
        }

        // Fast path: 100% of leaves pruned via sound read-set cache hits (zero VMs booted).
        if !is_stage && miss_plan.is_empty() {
            drop(read_lease);
            let superseded = std::fs::read(&meta_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<CachedForkMeta>(&b).ok())
                .is_some_and(|cur| cur.snapshot_file != meta.snapshot_file);
            if superseded {
                try_retire_cached_snapshot(home, &snap_path);
            }
            let results: Vec<ForkBranchResult> = cached_slots
                .into_iter()
                .map(|s| s.expect("all leaves matched cache"))
                .collect();
            let mut total = 0;
            let mut passed = 0;
            let mut failed = 0;
            let mut cached = 0;
            let mut executed = 0;
            for b in &results {
                let (t, p, f, c, e) = count_leaves(b);
                total += t;
                passed += p;
                failed += f;
                cached += c;
                executed += e;
            }
            let report = ForkRunReport {
                verdict: if failed == 0 {
                    "passed".into()
                } else {
                    "failed".into()
                },
                cache_hit: true,
                cache_stage: Some(stage_label),
                total_leaves: total,
                passed_leaves: passed,
                failed_leaves: failed,
                cached_leaves: cached,
                executed_leaves: executed,
                cache_misses: stage_misses,
                wall_ms: t0.elapsed().as_millis() as u64,
                root_cluster_id: None,
                reports: meta.reports,
                branches: results,
                root_run: None,
            };
            publish_fork_tree_result_file(&report)?;
            return Ok(ForkCacheProbe {
                hit: Some(report),
                misses: Vec::new(),
            });
        }

        // Derive the exact same guest-visible cluster name for the first
        // executed branch as a cold run so warm cache hits stay bit-for-bit
        // identical in `sim.status().name`.
        let first_exec_idx = miss_plan[0].0;
        let first_name = derive_branch_run_name(
            meta.name.as_deref(),
            first_exec_idx,
            &branches[first_exec_idx],
        );
        let probe = match ClusterSession::start_from_snapshot(
            home.clone(),
            &snap_path,
            Some(first_name),
            opts.keyframes,
            opts.echo,
        ) {
            Ok(s) => s,
            Err(_) => {
                drop(read_lease);
                remove_meta_if_same_generation(&meta_path, &meta.snapshot_file);
                stage_misses.push(CacheMissReason {
                    scope,
                    node: None,
                    path: None,
                    op: "corrupt".into(),
                    detail: "cached stage snapshot failed to open".into(),
                });
                continue;
            }
        };

        let bundle_updates = compute_bundle_updates(&meta, &opts.current_bundles);
        let rootfs_updates = compute_rootfs_updates(&meta, &opts.current_rootfs_layers);
        let host_parallel = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4);
        let tree_budget = opts.max_workers.unwrap_or(host_parallel).max(1);
        let sem = WorkerSemaphore::new(tree_budget);
        let child_on_spine = is_stage;
        let child_opts = if apply_override {
            let mut next = opts.clone();
            next.branches_override = None;
            next
        } else {
            opts.clone()
        };
        let executed_res = fan_out_fork_children_indices(
            home,
            &snap_path,
            &meta.node,
            &meta.barrier_name,
            &branches,
            &miss_plan,
            meta.name.as_deref(),
            stage_depth + 1,
            meta.max_workers,
            &child_opts,
            &sem,
            Some(probe),
            child_on_spine,
            &bundle_updates,
            &rootfs_updates,
            if !is_stage { Some(&leaf_ctx) } else { None },
        );
        drop(read_lease);
        // If another writer superseded this generation while we held the shared
        // read lease, attempt non-blocking retirement now that our lease is dropped.
        let superseded = std::fs::read(&meta_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<CachedForkMeta>(&b).ok())
            .is_some_and(|cur| cur.snapshot_file != meta.snapshot_file);
        if superseded {
            try_retire_cached_snapshot(home, &snap_path);
        }
        let executed_branches = executed_res?;
        for res in executed_branches {
            let idx = res.index;
            if idx < cached_slots.len() {
                cached_slots[idx] = Some(res);
            }
        }
        let results: Vec<ForkBranchResult> = cached_slots
            .into_iter()
            .enumerate()
            .map(|(i, slot)| {
                slot.unwrap_or_else(|| ForkBranchResult {
                    index: i,
                    depth: stage_depth + 1,
                    branch: branches[i].clone(),
                    verdict: "failed".into(),
                    exit_code: None,
                    cluster_id: None,
                    cluster_ns: 0,
                    wall_ms: 0,
                    cache_hit: false,
                    cache_miss: None,
                    error: Some("missing fork branch result".into()),
                    reports: Vec::new(),
                    driver_logs: Vec::new(),
                    children: Vec::new(),
                    recorded: false,
                    tx_frames: 0,
                    dropped_frames: 0,
                })
            })
            .collect();
        let wall_ms = t0.elapsed().as_millis() as u64;
        let mut total = 0;
        let mut passed = 0;
        let mut failed = 0;
        let mut cached = 0;
        let mut executed = 0;
        for b in &results {
            let (t, p, f, c, e) = count_leaves(b);
            total += t;
            passed += p;
            failed += f;
            cached += c;
            executed += e;
        }
        let mut all_misses = stage_misses;
        collect_branch_cache_misses(&results, &mut all_misses);
        let report = ForkRunReport {
            verdict: if failed == 0 {
                "passed".into()
            } else {
                "failed".into()
            },
            cache_hit: true,
            cache_stage: Some(stage_label),
            total_leaves: total,
            passed_leaves: passed,
            failed_leaves: failed,
            cached_leaves: cached,
            executed_leaves: executed,
            cache_misses: all_misses,
            wall_ms,
            root_cluster_id: None,
            reports: meta.reports,
            branches: results,
            root_run: None,
        };
        publish_fork_tree_result_file(&report)?;
        return Ok(ForkCacheProbe {
            hit: Some(report),
            misses: Vec::new(),
        });
    }

    if let Some(seed) = opts.fresh_seed {
        stage_misses.push(CacheMissReason {
            scope: "cache".into(),
            node: None,
            path: None,
            op: "fresh_seed".into(),
            detail: format!("fresh seed {seed} requested"),
        });
    } else if stage_misses.is_empty() {
        stage_misses.push(CacheMissReason {
            scope: "cache".into(),
            node: None,
            path: None,
            op: "cold".into(),
            detail: "no cached fork stage found for cache key".into(),
        });
    }

    Ok(ForkCacheProbe {
        hit: None,
        misses: stage_misses,
    })
}

/// Convenience wrapper around [`probe_fork_tree_cache`] returning `Some(report)`
/// on a stage or leaf cache hit and `None` when a cold boot is required.
pub fn try_run_fork_tree_from_cache(
    home: &Home,
    opts: &ForkRunOptions,
) -> Result<Option<ForkRunReport>> {
    Ok(probe_fork_tree_cache(home, opts)?.hit)
}

/// Runs `session` until completion, automatically servicing all guest
/// `/sim/*` control calls and expanding any `POST http://falsim/fork` calls
/// (including nested forks) across parallel CoW child clusters.
pub fn run_fork_tree(
    session: ClusterSession,
    opts: &ForkRunOptions,
) -> Result<ForkRunReport> {
    let mut slot = Some(session);
    run_fork_tree_in_place(&mut slot, opts)
}

/// Transactional variant of [`run_fork_tree`] that keeps `*session_slot` alive
/// while validating overrides and persisting the pre-fork snapshot, only
/// consuming the active session once fallible preparation has succeeded.
pub fn run_fork_tree_in_place(
    session_slot: &mut Option<ClusterSession>,
    opts: &ForkRunOptions,
) -> Result<ForkRunReport> {
    if let Some(over) = &opts.branches_override
        && over.is_empty()
    {
        bail!("branches_override must not be empty");
    }
    let t0 = Instant::now();
    let outcome = {
        let session = session_slot
            .as_mut()
            .context("no active cluster session for run_fork_tree")?;
        let virtual_deadline = opts
            .timeout_ns
            .map(|d| session.cluster_ns().saturating_add(d));
        let wall_deadline = opts.wall_timeout.map(|d| Instant::now() + d);
        run_until_exit_or_fork(session, virtual_deadline, wall_deadline)?
    };

    match outcome {
        ExitOrFork::Exited {
            exited,
            deadlock_msg,
        } => {
            let (run, reports) = {
                let session = session_slot
                    .as_mut()
                    .context("active cluster session disappeared before finish")?;
                let (verdict_override, extra_reason) = finish_override_from_exit(
                    exited,
                    session.last_stop(),
                    session.stop_when(),
                    deadlock_msg,
                );
                let reports = session.guest_reports().to_vec();
                let run = session.finish(verdict_override, extra_reason)?;
                (run, reports)
            };
            // Commit consumption only after finish succeeds so failed finishes
            // leave the live session usable and retriable.
            let _ = session_slot.take();
            let passed = usize::from(matches!(run.manifest.verdict, ClusterVerdict::Passed));
            let root_id = run.manifest.id.as_str().to_string();
            Ok(ForkRunReport {
                verdict: if passed == 1 {
                    "passed".into()
                } else {
                    "failed".into()
                },
                cache_hit: false,
                cache_stage: None,
                total_leaves: 1,
                passed_leaves: passed,
                failed_leaves: 1 - passed,
                cached_leaves: 0,
                executed_leaves: 1,
                cache_misses: opts.prior_cache_misses.clone(),
                wall_ms: t0.elapsed().as_millis() as u64,
                root_cluster_id: Some(root_id),
                reports,
                branches: Vec::new(),
                root_run: Some(run),
            })
        }
        ExitOrFork::Fork {
            sig,
            node_name,
            req,
        } => {
            let (snap_path, owns_temp_dir, cached_lease, leaf_ctx, prefix_reports, home) = {
                let session = session_slot
                    .as_mut()
                    .context("active cluster session missing at fork point")?;
                let prefix_reports = session.guest_reports().to_vec();
                let persisted = match persist_fork_snapshot(
                    session,
                    &node_name,
                    &sig.name,
                    &req,
                    &prefix_reports,
                    0,
                    true,
                    opts,
                ) {
                    Ok(p) => p,
                    Err(err) => {
                        // Stage-then-commit: restore the pending fork signal so
                        // the caller's live session remains usable & retriable.
                        session.push_front_pending_fork(sig);
                        return Err(err);
                    }
                };
                (
                    persisted.snap_path,
                    persisted.temp_dir,
                    persisted.read_lease,
                    persisted.leaf_ctx,
                    prefix_reports,
                    session.home().clone(),
                )
            };
            let is_stage = is_stage_fork(req.stage, &req.branches);
            let apply_override = !is_stage && opts.branches_override.is_some();
            let branches = if apply_override {
                opts.branches_override
                    .clone()
                    .unwrap_or_else(|| req.branches.clone())
            } else {
                req.branches.clone()
            };
            // Commit handoff and release root HVF/KVM vCPUs and RAM before fan-out.
            let _ = session_slot.take();

            let host_parallel = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(4);
            let tree_budget = opts.max_workers.unwrap_or(host_parallel).max(1);
            let sem = WorkerSemaphore::new(tree_budget);
            let child_on_spine = is_stage;
            let child_opts = if apply_override {
                let mut next = opts.clone();
                next.branches_override = None;
                next
            } else {
                opts.clone()
            };
            let no_updates = BTreeMap::new();
            let no_rootfs_updates = BTreeMap::new();

            let children_res = fan_out_fork_children(
                &home,
                &snap_path,
                &node_name,
                &sig.name,
                &branches,
                req.name.as_deref(),
                1,
                req.max_workers,
                &child_opts,
                &sem,
                None,
                child_on_spine,
                &no_updates,
                &no_rootfs_updates,
                if !is_stage { leaf_ctx.as_ref() } else { None },
            );
            drop(cached_lease);
            if let Some(tmp_dir) = owns_temp_dir {
                crate::cluster_session::unregister_snapshot_root(&home, &snap_path);
                let _ = std::fs::remove_dir_all(tmp_dir);
            } else if let Some((_, _, _, meta_path)) = cache_meta_path_for_depth(opts, 0) {
                let my_name = snap_path.file_name().and_then(|s| s.to_str());
                let superseded = std::fs::read(&meta_path)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<CachedForkMeta>(&b).ok())
                    .is_some_and(|cur| Some(cur.snapshot_file.as_str()) != my_name);
                if superseded {
                    try_retire_cached_snapshot(&home, &snap_path);
                }
            }
            let results = children_res?;

            let mut total = 0;
            let mut passed = 0;
            let mut failed = 0;
            let mut cached = 0;
            let mut executed = 0;
            for b in &results {
                let (t, p, f, c, e) = count_leaves(b);
                total += t;
                passed += p;
                failed += f;
                cached += c;
                executed += e;
            }
            let mut all_misses = opts.prior_cache_misses.clone();
            collect_branch_cache_misses(&results, &mut all_misses);
            let report = ForkRunReport {
                verdict: if failed == 0 {
                    "passed".into()
                } else {
                    "failed".into()
                },
                cache_hit: false,
                cache_stage: None,
                total_leaves: total,
                passed_leaves: passed,
                failed_leaves: failed,
                cached_leaves: cached,
                executed_leaves: executed,
                cache_misses: all_misses,
                wall_ms: t0.elapsed().as_millis() as u64,
                root_cluster_id: None,
                reports: prefix_reports,
                branches: results,
                root_run: None,
            };
            publish_fork_tree_result_file(&report)?;
            Ok(report)
        }
    }
}

enum ExitOrFork {
    Exited {
        exited: bool,
        deadlock_msg: Option<String>,
    },
    Fork {
        sig: ControlSignal,
        node_name: String,
        req: GuestForkRequest,
    },
}

fn reject_overlapping_forks(session: &mut ClusterSession) -> Result<()> {
    let extras = session.drain_extra_pending_forks();
    for extra in extras {
        let extra_node = session.node_name(extra.node).to_string();
        let body = serde_json::to_vec(&json!({
            "ok": false,
            "error": "concurrent fork already in progress; serialize fork calls",
        }))?;
        session.release_barrier(
            &extra.name,
            Some(&extra_node),
            409,
            Some("application/json".into()),
            body,
        )?;
    }
    Ok(())
}

fn run_until_exit_or_fork(
    session: &mut ClusterSession,
    virtual_deadline_ns: Option<u64>,
    wall_deadline: Option<Instant>,
) -> Result<ExitOrFork> {
    loop {
        match session.wait_exit_or_fork_until(virtual_deadline_ns, wall_deadline)? {
            crate::cluster_session::WaitExitOrFork::Exited(res) => {
                return Ok(ExitOrFork::Exited {
                    exited: res.exited,
                    deadlock_msg: res.deadlock.map(|d| d.message),
                });
            }
            crate::cluster_session::WaitExitOrFork::Fork(sig) => {
                let node_name = session.node_name(sig.node).to_string();
                if !session.is_guest_control_allowed(sig.node) {
                    let body = serde_json::to_vec(&json!({
                        "ok": false,
                        "error": "guest cluster fork requires node role=driver",
                    }))?;
                    session.release_barrier(
                        &sig.name,
                        Some(&node_name),
                        403,
                        Some("application/json".into()),
                        body,
                    )?;
                    continue;
                }
                let parsed: std::result::Result<GuestForkRequest, _> =
                    serde_json::from_str(&sig.payload);
                match parsed {
                    Ok(req) if req.stage && req.branches.len() != 1 => {
                        let body = serde_json::to_vec(&json!({
                            "ok": false,
                            "error": "fork with stage=true requires exactly one branch",
                        }))?;
                        session.release_barrier(
                            &sig.name,
                            Some(&node_name),
                            400,
                            Some("application/json".into()),
                            body,
                        )?;
                    }
                    Ok(req) if !req.branches.is_empty() && req.branches.len() <= MAX_BRANCHES_PER_FORK => {
                        reject_overlapping_forks(session)?;
                        return Ok(ExitOrFork::Fork {
                            sig,
                            node_name,
                            req,
                        });
                    }
                    Ok(req) if req.branches.is_empty() => {
                        let body = serde_json::to_vec(&json!({
                            "ok": false,
                            "error": "fork requires a non-empty `branches` array",
                        }))?;
                        session.release_barrier(
                            &sig.name,
                            Some(&node_name),
                            400,
                            Some("application/json".into()),
                            body,
                        )?;
                    }
                    Ok(req) => {
                        let body = serde_json::to_vec(&json!({
                            "ok": false,
                            "error": format!(
                                "fork branch count {} exceeds maximum {}",
                                req.branches.len(),
                                MAX_BRANCHES_PER_FORK
                            ),
                        }))?;
                        session.release_barrier(
                            &sig.name,
                            Some(&node_name),
                            400,
                            Some("application/json".into()),
                            body,
                        )?;
                    }
                    Err(e) => {
                        let body = serde_json::to_vec(&json!({
                            "ok": false,
                            "error": format!("invalid fork JSON body: {e}"),
                        }))?;
                        session.release_barrier(
                            &sig.name,
                            Some(&node_name),
                            400,
                            Some("application/json".into()),
                            body,
                        )?;
                    }
                }
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "persists a cached or ephemeral fork snapshot with FUSE read-set metadata"
)]
fn persist_fork_snapshot(
    session: &mut ClusterSession,
    node_name: &str,
    barrier_name: &str,
    req: &GuestForkRequest,
    prefix_reports: &[Value],
    depth: usize,
    on_cache_spine: bool,
    opts: &ForkRunOptions,
) -> Result<PersistedForkSnapshot> {
    let home = session.home().clone();

    if on_cache_spine
        && !opts.no_cache
        && let Some((cache_dir, raw_key, stem, meta_path)) = cache_meta_path_for_depth(opts, depth)
    {
        std::fs::create_dir_all(&cache_dir)
            .with_context(|| format!("creating fork cache dir {}", cache_dir.display()))?;
        let prev_snapshot_file = std::fs::read(&meta_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<CachedForkMeta>(&bytes).ok())
            .filter(|m| is_safe_snapshot_filename(&m.snapshot_file))
            .map(|m| m.snapshot_file);

        let vfs_states = session.virtio_fs_states()?;
        let mut read_sets = BTreeMap::new();
        let mut bundle_hashes = BTreeMap::new();
        for (node, (rs, bundle_opt)) in vfs_states {
            read_sets.insert(node.clone(), rs);
            if let Some(h) = bundle_opt {
                bundle_hashes.insert(node, crate::files_bundle::format_bundle_hash(&h));
            }
        }
        let vfs_rootfs_states = session.virtio_fs_rootfs_states()?;
        let mut rootfs_read_sets = BTreeMap::new();
        let mut rootfs_layer_hashes = BTreeMap::new();
        for (node, (rs, layers)) in vfs_rootfs_states {
            rootfs_read_sets.insert(node.clone(), rs);
            if !layers.is_empty() {
                rootfs_layer_hashes.insert(node, crate::oci_layers::format_layer_hashes(&layers));
            }
        }
        let rootfs_config_hashes: BTreeMap<String, String> = opts
            .current_rootfs_layers
            .iter()
            .map(|(node, r)| (node.clone(), r.config_hash.clone()))
            .collect();

        let pid = std::process::id();
        let seq = CACHE_GEN_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        // Export an unpublished capture directly to an immutable generation
        // filename, acquire our own shared read lease BEFORE publishing
        // metadata so no concurrent writer can retire this generation mid-fan-out,
        // and only then atomically rename the metadata file into place.
        let snapshot_file = if depth == 0 {
            format!("{stem}-g{pid}-{ts}-{seq}.rwcsnap")
        } else {
            format!("{stem}-s{depth}-g{pid}-{ts}-{seq}.rwcsnap")
        };
        let snap_path = cache_dir.join(&snapshot_file);
        let tmp_meta = cache_dir.join(format!("{stem}-s{depth}-fork.meta.json.tmp-{pid}-{seq}"));

        let save_res = (|| -> Result<SnapshotReadLease> {
            session.export_current_snapshot(&snap_path)?;
            let lease = acquire_snapshot_read_lease(&snap_path).with_context(|| {
                format!(
                    "acquiring read lease on newly exported cached snapshot {}",
                    snap_path.display()
                )
            })?;
            let meta = CachedForkMeta {
                cache_schema: FORK_CACHE_SCHEMA_VERSION,
                cache_key: raw_key.clone(),
                stage_depth: depth,
                stage: req.stage,
                snapshot_file: snapshot_file.clone(),
                node: node_name.to_string(),
                barrier_name: barrier_name.to_string(),
                name: req.name.clone(),
                branches: req.branches.clone(),
                max_workers: req.max_workers,
                reports: prefix_reports.to_vec(),
                read_sets,
                bundle_hashes,
                rootfs_read_sets,
                rootfs_layer_hashes,
                rootfs_config_hashes,
            };
            std::fs::write(&tmp_meta, serde_json::to_vec_pretty(&meta)?)?;
            std::fs::rename(&tmp_meta, &meta_path)?;
            Ok(lease)
        })();
        let read_lease = match save_res {
            Ok(lease) => lease,
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_meta);
                crate::cluster_session::unregister_snapshot_root(&home, &snap_path);
                let _ = std::fs::remove_file(&snap_path);
                return Err(err);
            }
        };
        // Retire any superseded snapshot generation only when no concurrent
        // reader holds a shared read lease on it; active readers retire it
        // themselves once their fan-out completes.
        if let Some(old_file) = prev_snapshot_file
            && old_file != snapshot_file
        {
            let old_path = cache_dir.join(old_file);
            try_retire_cached_snapshot(&home, &old_path);
        }
        let leaf_ctx = LeafCacheContext {
            cache_dir,
            raw_key,
            stem,
            parent_stage_depth: depth,
            parent_snapshot_file: snapshot_file,
        };
        return Ok(PersistedForkSnapshot {
            snap_path,
            temp_dir: None,
            read_lease: Some(read_lease),
            leaf_ctx: Some(leaf_ctx),
        });
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "falsim-fork-{}-d{}-{}",
        std::process::id(),
        depth,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&tmp_dir)?;
    let snap_path = tmp_dir.join("fork.rwcsnap");
    if let Err(err) = session.export_current_snapshot(&snap_path) {
        crate::cluster_session::unregister_snapshot_root(&home, &snap_path);
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(err);
    }
    Ok(PersistedForkSnapshot {
        snap_path,
        temp_dir: Some(tmp_dir),
        read_lease: None,
        leaf_ctx: None,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal parallel CoW fork fan-out coordinator"
)]
fn fan_out_fork_children(
    home: &Home,
    snap_path: &Path,
    node_name: &str,
    barrier_name: &str,
    branches: &[Value],
    fork_name: Option<&str>,
    depth: usize,
    guest_max_workers: Option<usize>,
    opts: &ForkRunOptions,
    sem: &Arc<WorkerSemaphore>,
    first_preopened: Option<ClusterSession>,
    on_cache_spine: bool,
    bundle_updates: &BTreeMap<String, [u8; 32]>,
    rootfs_updates: &BTreeMap<String, Vec<[u8; 32]>>,
    leaf_cache_ctx: Option<&LeafCacheContext>,
) -> Result<Vec<ForkBranchResult>> {
    let plan: Vec<(usize, Option<CacheMissReason>)> =
        (0..branches.len()).map(|i| (i, None)).collect();
    fan_out_fork_children_indices(
        home,
        snap_path,
        node_name,
        barrier_name,
        branches,
        &plan,
        fork_name,
        depth,
        guest_max_workers,
        opts,
        sem,
        first_preopened,
        on_cache_spine,
        bundle_updates,
        rootfs_updates,
        leaf_cache_ctx,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal parallel CoW fork fan-out coordinator for selected branch indices"
)]
fn fan_out_fork_children_indices(
    home: &Home,
    snap_path: &Path,
    node_name: &str,
    barrier_name: &str,
    branches: &[Value],
    plan: &[(usize, Option<CacheMissReason>)],
    fork_name: Option<&str>,
    depth: usize,
    guest_max_workers: Option<usize>,
    opts: &ForkRunOptions,
    sem: &Arc<WorkerSemaphore>,
    first_preopened: Option<ClusterSession>,
    on_cache_spine: bool,
    bundle_updates: &BTreeMap<String, [u8; 32]>,
    rootfs_updates: &BTreeMap<String, Vec<[u8; 32]>>,
    leaf_cache_ctx: Option<&LeafCacheContext>,
) -> Result<Vec<ForkBranchResult>> {
    if plan.is_empty() {
        return Ok(Vec::new());
    }
    let host_parallel = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    let mut workers = opts.max_workers.unwrap_or(host_parallel);
    if let Some(gw) = guest_max_workers {
        workers = workers.min(gw.max(1));
    }
    workers = workers.clamp(1, plan.len());

    let total_branches = branches.len();
    let run_count = plan.len();
    let next_pos = AtomicUsize::new(0);
    let preopened = Mutex::new(first_preopened);
    let slots: Vec<Mutex<Option<ForkBranchResult>>> =
        (0..run_count).map(|_| Mutex::new(None)).collect();

    // Always execute branches on the current thread and only spawn additional
    // helper threads up to the global tree-wide thread budget so deep nested
    // forks cannot exhaust OS thread limits.
    let extra = sem.reserve_extra_threads(workers.saturating_sub(1));
    let worker_loop = || {
        loop {
            let pos = next_pos.fetch_add(1, Ordering::Relaxed);
            if pos >= run_count {
                break;
            }
            let (orig_idx, ref cache_miss) = plan[pos];
            let branch_val = branches[orig_idx].clone();
            let initial_session = if pos == 0 {
                preopened.lock().ok().and_then(|mut g| g.take())
            } else {
                None
            };
            let mut res = run_single_fork_branch(
                home,
                snap_path,
                node_name,
                barrier_name,
                orig_idx,
                total_branches,
                branch_val,
                fork_name,
                depth,
                opts,
                sem,
                initial_session,
                on_cache_spine,
                bundle_updates,
                rootfs_updates,
                leaf_cache_ctx,
            );
            res.cache_miss = cache_miss.clone();
            if let Ok(mut slot) = slots[pos].lock() {
                *slot = Some(res);
            }
        }
    };

    if extra.count == 0 {
        worker_loop();
    } else {
        std::thread::scope(|scope| {
            for _ in 0..extra.count {
                scope.spawn(worker_loop);
            }
            worker_loop();
        });
    }
    drop(extra);

    let mut ordered = Vec::with_capacity(run_count);
    for (pos, slot) in slots.into_iter().enumerate() {
        let (orig_idx, ref cache_miss) = plan[pos];
        let item = slot
            .into_inner()
            .ok()
            .flatten()
            .unwrap_or_else(|| ForkBranchResult {
                index: orig_idx,
                depth,
                branch: branches[orig_idx].clone(),
                verdict: "failed".into(),
                exit_code: None,
                cluster_id: None,
                cluster_ns: 0,
                wall_ms: 0,
                cache_hit: false,
                cache_miss: cache_miss.clone(),
                error: Some("fork worker panicked".into()),
                reports: Vec::new(),
                driver_logs: Vec::new(),
                children: Vec::new(),
                recorded: false,
                tx_frames: 0,
                dropped_frames: 0,
            });
        ordered.push(item);
    }
    Ok(ordered)
}

#[allow(
    clippy::too_many_arguments,
    reason = "executes one CoW child cluster branch with optional nested fork recursion"
)]
fn run_single_fork_branch(
    home: &Home,
    snap_path: &Path,
    node_name: &str,
    barrier_name: &str,
    index: usize,
    total: usize,
    branch: Value,
    fork_name: Option<&str>,
    depth: usize,
    opts: &ForkRunOptions,
    sem: &Arc<WorkerSemaphore>,
    preopened: Option<ClusterSession>,
    on_cache_spine: bool,
    bundle_updates: &BTreeMap<String, [u8; 32]>,
    rootfs_updates: &BTreeMap<String, Vec<[u8; 32]>>,
    leaf_cache_ctx: Option<&LeafCacheContext>,
) -> ForkBranchResult {
    let t0 = Instant::now();
    // Acquire a global tree-wide execution permit before opening/running a VM.
    let permit = sem.acquire();
    let run_name = derive_branch_run_name(fork_name, index, &branch);

    let mut session = match preopened {
        Some(s) => s,
        None => match ClusterSession::start_from_snapshot(
            home.clone(),
            snap_path,
            Some(run_name),
            opts.keyframes,
            opts.echo,
        ) {
            Ok(s) => s,
            Err(e) => {
                return ForkBranchResult {
                    index,
                    depth,
                    branch,
                    verdict: "failed".into(),
                    exit_code: None,
                    cluster_id: None,
                    cluster_ns: 0,
                    wall_ms: t0.elapsed().as_millis() as u64,
                    cache_hit: false,
                    cache_miss: None,
                    error: Some(format!("failed to fork snapshot: {e:#}")),
                    reports: Vec::new(),
                    driver_logs: Vec::new(),
                    children: Vec::new(),
                    recorded: false,
                    tx_frames: 0,
                    dropped_frames: 0,
                };
            }
        },
    };
    session.set_suppress_result_file(true);
    let prefix_reports_len = session.guest_reports().len();
    let before_ctrl_reads = session.guest_control_state_reads();

    // Apply any step-pinned virtio-fs `/files` bundle updates before releasing
    // the fork barrier so resumed cache hits see updated untouched host files
    // natively and replay bit-for-bit via `FaultKind::MountFiles`.
    for (target_node, &bundle_hash) in bundle_updates {
        if let Err(e) = session.mount_files_bundle(target_node, bundle_hash) {
            return ForkBranchResult {
                index,
                depth,
                branch,
                verdict: "failed".into(),
                exit_code: None,
                cluster_id: None,
                cluster_ns: session.cluster_ns(),
                wall_ms: t0.elapsed().as_millis() as u64,
                cache_hit: false,
                cache_miss: None,
                error: Some(format!(
                    "failed to mount updated virtio-fs bundle on {target_node}: {e:#}"
                )),
                reports: Vec::new(),
                driver_logs: collect_driver_tail_logs(&session, 30),
                children: Vec::new(),
                recorded: false,
                tx_frames: 0,
                dropped_frames: 0,
            };
        }
    }

    for (target_node, layer_hashes) in rootfs_updates {
        if let Err(e) = session.mount_rootfs_layers(target_node, layer_hashes.clone()) {
            return ForkBranchResult {
                index,
                depth,
                branch,
                verdict: "failed".into(),
                exit_code: None,
                cluster_id: None,
                cluster_ns: session.cluster_ns(),
                wall_ms: t0.elapsed().as_millis() as u64,
                cache_hit: false,
                cache_miss: None,
                error: Some(format!(
                    "failed to mount updated virtio-fs /rootfs layers on {target_node}: {e:#}"
                )),
                reports: Vec::new(),
                driver_logs: collect_driver_tail_logs(&session, 30),
                children: Vec::new(),
                recorded: false,
                tx_frames: 0,
                dropped_frames: 0,
            };
        }
    }

    let resume_bundle_hashes: BTreeMap<String, String> = session
        .virtio_fs_states()
        .ok()
        .map(|states| {
            states
                .into_iter()
                .filter_map(|(node, (_, bundle_opt))| {
                    bundle_opt.map(|h| (node, crate::files_bundle::format_bundle_hash(&h)))
                })
                .collect()
        })
        .unwrap_or_default();
    let resume_rootfs_layers: BTreeMap<String, Vec<String>> = session
        .virtio_fs_rootfs_states()
        .ok()
        .map(|states| {
            states
                .into_iter()
                .filter_map(|(node, (_, layers))| {
                    (!layers.is_empty())
                        .then(|| (node, crate::oci_layers::format_layer_hashes(&layers)))
                })
                .collect()
        })
        .unwrap_or_default();

    let reply_body = match serde_json::to_vec(&json!({
        "ok": true,
        "index": index,
        "total": total,
        "branch": branch,
        "depth": depth,
    })) {
        Ok(b) => b,
        Err(e) => {
            return ForkBranchResult {
                index,
                depth,
                branch,
                verdict: "failed".into(),
                exit_code: None,
                cluster_id: None,
                cluster_ns: 0,
                wall_ms: t0.elapsed().as_millis() as u64,
                cache_hit: false,
                cache_miss: None,
                error: Some(format!("failed to encode fork response: {e}")),
                reports: Vec::new(),
                driver_logs: Vec::new(),
                children: Vec::new(),
                recorded: false,
                tx_frames: 0,
                dropped_frames: 0,
            };
        }
    };

    if let Err(e) = session.release_barrier(
        barrier_name,
        Some(node_name),
        200,
        Some("application/json".into()),
        reply_body,
    ) {
        return ForkBranchResult {
            index,
            depth,
            branch,
            verdict: "failed".into(),
            exit_code: None,
            cluster_id: None,
            cluster_ns: session.cluster_ns(),
            wall_ms: t0.elapsed().as_millis() as u64,
            cache_hit: false,
            cache_miss: None,
            error: Some(format!("failed to release fork barrier: {e:#}")),
            reports: Vec::new(),
            driver_logs: collect_driver_tail_logs(&session, 30),
            children: Vec::new(),
            recorded: false,
            tx_frames: 0,
            dropped_frames: 0,
        };
    }

    let virtual_deadline = opts
        .timeout_ns
        .map(|d| session.cluster_ns().saturating_add(d));
    let wall_deadline = opts.wall_timeout.map(|d| Instant::now() + d);

    loop {
        match run_until_exit_or_fork(&mut session, virtual_deadline, wall_deadline) {
            Ok(ExitOrFork::Exited {
                exited,
                deadlock_msg,
            }) => {
                let cluster_ns = session.cluster_ns();
                let last_stop = session.last_stop();
                let stop_when = session.stop_when().to_string();
                let exit_code = session
                    .driver_exit_statuses()
                    .into_iter()
                    .find_map(|(_, c)| c);
                let (verdict_override, extra_reason) = finish_override_from_exit(
                    exited,
                    last_stop,
                    &stop_when,
                    deadlock_msg,
                );
                // Capture final cumulative per-node FUSE read sets before
                // consuming `session` so leaf-level pruning has the exact
                // cross-VM file dependency set for this leaf.
                let final_vfs = if leaf_cache_ctx.is_some() && !opts.no_cache {
                    session.virtio_fs_states().ok()
                } else {
                    None
                };
                let final_rootfs_vfs = if leaf_cache_ctx.is_some() && !opts.no_cache {
                    session.virtio_fs_rootfs_states().ok()
                } else {
                    None
                };
                let observed_cluster_state =
                    session.guest_control_state_reads() > before_ctrl_reads;
                let all_reports = session.guest_reports();
                let reports = all_reports
                    .get(prefix_reports_len..)
                    .unwrap_or(&[])
                    .to_vec();
                let driver_logs = collect_driver_tail_logs(&session, 40);
                let finish_res = session.finish(verdict_override, extra_reason.clone());
                let deterministic_complete = finish_res.is_ok()
                    && (exited
                        || last_stop != ClusterStop::TimedOut
                            && last_stop != ClusterStop::Paused);
                let (cluster_id, final_verdict, err, recorded, tx_frames, dropped_frames) =
                    match finish_res {
                        Ok(run) => {
                            let passed = matches!(run.manifest.verdict, ClusterVerdict::Passed);
                            let reason = match &run.manifest.verdict {
                                ClusterVerdict::Passed => None,
                                ClusterVerdict::Failed { reasons } => {
                                    if !reasons.is_empty() {
                                        Some(reasons.join("; "))
                                    } else {
                                        extra_reason
                                    }
                                }
                                ClusterVerdict::Unfinished => extra_reason
                                    .or_else(|| Some("cluster finished unfinished".into())),
                            };
                            let (tx, drop_f) = run
                                .manifest
                                .outcome
                                .as_ref()
                                .map_or((0, 0), |o| (o.tx_frames, o.dropped_frames));
                            (
                                Some(run.manifest.id.as_str().to_string()),
                                if passed {
                                    "passed".into()
                                } else {
                                    "failed".into()
                                },
                                reason,
                                run.dir.exists(),
                                tx,
                                drop_f,
                            )
                        }
                        Err(e) => (
                            None,
                            "failed".into(),
                            Some(format!("failed to finish forked cluster: {e:#}")),
                            false,
                            0,
                            0,
                        ),
                    };
                let result = ForkBranchResult {
                    index,
                    depth,
                    branch: branch.clone(),
                    verdict: final_verdict,
                    exit_code,
                    cluster_id,
                    cluster_ns,
                    wall_ms: t0.elapsed().as_millis() as u64,
                    cache_hit: false,
                    cache_miss: None,
                    error: err,
                    reports,
                    driver_logs,
                    children: Vec::new(),
                    recorded,
                    tx_frames,
                    dropped_frames,
                };
                if deterministic_complete
                    && let (Some(ctx), Some(vfs_states)) = (leaf_cache_ctx, final_vfs)
                {
                    let mut read_sets = BTreeMap::new();
                    let mut bundle_hashes = BTreeMap::new();
                    for (node, (rs, bundle_opt)) in vfs_states {
                        read_sets.insert(node.clone(), rs);
                        if let Some(h) = bundle_opt {
                            bundle_hashes.insert(node, crate::files_bundle::format_bundle_hash(&h));
                        }
                    }
                    let mut rootfs_read_sets = BTreeMap::new();
                    let mut rootfs_layer_hashes = BTreeMap::new();
                    if let Some(r_states) = final_rootfs_vfs {
                        for (node, (rs, layers)) in r_states {
                            rootfs_read_sets.insert(node.clone(), rs);
                            if !layers.is_empty() {
                                rootfs_layer_hashes.insert(
                                    node,
                                    crate::oci_layers::format_layer_hashes(&layers),
                                );
                            }
                        }
                    }
                    let rootfs_config_hashes: BTreeMap<String, String> = opts
                        .current_rootfs_layers
                        .iter()
                        .map(|(node, r)| (node.clone(), r.config_hash.clone()))
                        .collect();
                    let expected_keyframes = result
                        .cluster_id
                        .as_deref()
                        .map_or(0, |cid| count_cluster_keyframes(home, cid));
                    persist_cached_leaf(
                        ctx,
                        index,
                        total,
                        &branch,
                        opts.max_depth,
                        opts.timeout_ns,
                        opts.keyframes,
                        expected_keyframes,
                        observed_cluster_state,
                        read_sets,
                        resume_bundle_hashes.clone(),
                        bundle_hashes,
                        rootfs_read_sets,
                        resume_rootfs_layers.clone(),
                        rootfs_layer_hashes,
                        rootfs_config_hashes,
                        &result,
                    );
                }
                return result;
            }
            Ok(ExitOrFork::Fork {
                sig: child_sig,
                node_name: child_node,
                req: child_req,
            }) => {
                if depth >= opts.max_depth {
                    let body = serde_json::to_vec(&json!({
                        "ok": false,
                        "error": format!("nested fork depth limit ({}) exceeded", opts.max_depth),
                    }))
                    .unwrap_or_default();
                    let _ = session.release_barrier(
                        &child_sig.name,
                        Some(&child_node),
                        400,
                        Some("application/json".into()),
                        body,
                    );
                    continue;
                }
                let cluster_ns = session.cluster_ns();
                let all_reports = session.guest_reports().to_vec();
                let reports = all_reports
                    .get(prefix_reports_len..)
                    .unwrap_or(&[])
                    .to_vec();
                let persisted = persist_fork_snapshot(
                    &mut session,
                    &child_node,
                    &child_sig.name,
                    &child_req,
                    &all_reports,
                    depth,
                    on_cache_spine,
                    opts,
                );
                let PersistedForkSnapshot {
                    snap_path: child_snap,
                    temp_dir: child_tmp,
                    read_lease: cached_lease,
                    leaf_ctx: child_leaf_ctx,
                } = match persisted {
                    Ok(p) => p,
                    Err(e) => {
                        return ForkBranchResult {
                            index,
                            depth,
                            branch,
                            verdict: "failed".into(),
                            exit_code: None,
                            cluster_id: None,
                            cluster_ns,
                            wall_ms: t0.elapsed().as_millis() as u64,
                            cache_hit: false,
                            cache_miss: None,
                            error: Some(format!("nested fork snapshot failed: {e:#}")),
                            reports,
                            driver_logs: collect_driver_tail_logs(&session, 40),
                            children: Vec::new(),
                            recorded: false,
                            tx_frames: 0,
                            dropped_frames: 0,
                        };
                    }
                };
                // Drop VM session and release this parent's permit BEFORE
                // recursing so the global tree worker budget is strictly honored
                // and cannot deadlock.
                drop(session);
                drop(permit);
                let is_stage = is_stage_fork(child_req.stage, &child_req.branches);
                let apply_override =
                    on_cache_spine && !is_stage && opts.branches_override.is_some();
                let next_on_spine = on_cache_spine && is_stage;
                let child_branches = if apply_override {
                    opts.branches_override
                        .clone()
                        .unwrap_or_else(|| child_req.branches.clone())
                } else {
                    child_req.branches.clone()
                };
                let child_opts = if apply_override {
                    let mut next = opts.clone();
                    next.branches_override = None;
                    next
                } else {
                    opts.clone()
                };
                let no_updates = BTreeMap::new();
                let no_rootfs_updates = BTreeMap::new();
                let nested = fan_out_fork_children(
                    home,
                    &child_snap,
                    &child_node,
                    &child_sig.name,
                    &child_branches,
                    child_req.name.as_deref(),
                    depth + 1,
                    child_req.max_workers,
                    &child_opts,
                    sem,
                    None,
                    next_on_spine,
                    &no_updates,
                    &no_rootfs_updates,
                    if !is_stage {
                        child_leaf_ctx.as_ref()
                    } else {
                        None
                    },
                );
                drop(cached_lease);
                if let Some(dir) = child_tmp {
                    crate::cluster_session::unregister_snapshot_root(home, &child_snap);
                    let _ = std::fs::remove_dir_all(dir);
                } else if let Some((_, _, _, meta_path)) = cache_meta_path_for_depth(opts, depth) {
                    let my_name = child_snap.file_name().and_then(|s| s.to_str());
                    let superseded = std::fs::read(&meta_path)
                        .ok()
                        .and_then(|b| serde_json::from_slice::<CachedForkMeta>(&b).ok())
                        .is_some_and(|cur| Some(cur.snapshot_file.as_str()) != my_name);
                    if superseded {
                        try_retire_cached_snapshot(home, &child_snap);
                    }
                }
                match nested {
                    Ok(children) => {
                        let any_failed = children.iter().any(|c| c.verdict != "passed");
                        return ForkBranchResult {
                            index,
                            depth,
                            branch,
                            verdict: if any_failed {
                                "failed".into()
                            } else {
                                "passed".into()
                            },
                            exit_code: None,
                            cluster_id: None,
                            cluster_ns,
                            wall_ms: t0.elapsed().as_millis() as u64,
                            cache_hit: false,
                            cache_miss: None,
                            error: None,
                            reports,
                            driver_logs: Vec::new(),
                            children,
                            recorded: false,
                            tx_frames: 0,
                            dropped_frames: 0,
                        };
                    }
                    Err(e) => {
                        return ForkBranchResult {
                            index,
                            depth,
                            branch,
                            verdict: "failed".into(),
                            exit_code: None,
                            cluster_id: None,
                            cluster_ns,
                            wall_ms: t0.elapsed().as_millis() as u64,
                            cache_hit: false,
                            cache_miss: None,
                            error: Some(format!("nested fork fan-out failed: {e:#}")),
                            reports,
                            driver_logs: Vec::new(),
                            children: Vec::new(),
                            recorded: false,
                            tx_frames: 0,
                            dropped_frames: 0,
                        };
                    }
                }
            }
            Err(e) => {
                let cluster_ns = session.cluster_ns();
                let all_reports = session.guest_reports();
                let reports = all_reports
                    .get(prefix_reports_len..)
                    .unwrap_or(&[])
                    .to_vec();
                let driver_logs = collect_driver_tail_logs(&session, 40);
                return ForkBranchResult {
                    index,
                    depth,
                    branch,
                    verdict: "failed".into(),
                    exit_code: None,
                    cluster_id: None,
                    cluster_ns,
                    wall_ms: t0.elapsed().as_millis() as u64,
                    cache_hit: false,
                    cache_miss: None,
                    error: Some(format!("fork branch execution error: {e:#}")),
                    reports,
                    driver_logs,
                    children: Vec::new(),
                    recorded: false,
                    tx_frames: 0,
                    dropped_frames: 0,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_signal(name: &str, barrier: bool) -> ControlSignal {
        ControlSignal {
            seq: 1,
            ns: 0,
            node: 0,
            name: name.into(),
            payload: String::new(),
            barrier,
            conn_id: barrier.then_some(1),
        }
    }

    #[test]
    fn internal_signal_classification() {
        assert!(is_internal_guest_control_signal(&mk_signal(
            "__falsim_ctl:status",
            true
        )));
        assert!(is_internal_guest_control_signal(&mk_signal(
            "__falsim_ctl:42:network/partition",
            true
        )));
        assert_eq!(extract_guest_control_op("__falsim_ctl:42:logs"), "logs");
        assert_eq!(extract_guest_control_op("__falsim_ctl:logs"), "logs");
        assert!(!is_internal_guest_control_signal(&mk_signal(
            "__falsim_ctl:status",
            false
        )));
        assert!(!is_internal_guest_control_signal(&mk_signal(
            "__falsim_fork",
            true
        )));
        assert!(!is_internal_guest_control_signal(&mk_signal(
            "ready",
            true
        )));

        assert!(is_guest_fork_signal(&mk_signal("__falsim_fork", true)));
        assert!(is_guest_fork_signal(&mk_signal("__falsim_fork:7", true)));
        assert!(!is_guest_fork_signal(&mk_signal("__falsim_fork", false)));
        assert!(!is_guest_fork_signal(&mk_signal("__falsim_ctl:fork", true)));
        assert!(!is_guest_fork_signal(&mk_signal("ready", true)));
    }

    #[test]
    fn duration_parsing_precedence_and_defaults() {
        let obj = json!({ "duration_ms": 25 });
        assert_eq!(
            duration_ns_field(&obj, "duration_ns", "duration_ms", Some("duration_us")),
            Some(25_000_000)
        );
        let obj_us = json!({ "duration_us": 500 });
        assert_eq!(
            duration_ns_field(&obj_us, "duration_ns", "duration_ms", Some("duration_us")),
            Some(500_000)
        );
        let obj_ns = json!({ "duration_ns": 1234 });
        assert_eq!(
            duration_ns_field(&obj_ns, "duration_ns", "duration_ms", Some("duration_us")),
            Some(1234)
        );
        let empty = json!({});
        assert_eq!(
            duration_ns_field(&empty, "duration_ns", "duration_ms", Some("duration_us")),
            None
        );
    }

    #[test]
    fn cache_key_stem_strips_path_traversal_and_separates_collisions() {
        let trav = cache_key_stem("../etc/passwd");
        assert!(trav.starts_with("_etc_passwd-"));
        assert!(!trav.contains('/'));
        assert!(!trav.contains(".."));
        assert!(cache_key_stem("umami-v1_abc.2").starts_with("umami-v1_abc.2-"));
        assert!(cache_key_stem("...").starts_with("default-"));
        assert!(cache_key_stem("").starts_with("default-"));
        // Distinct keys that sanitize to the same slug must never collide (#8563).
        assert_ne!(cache_key_stem("suite/a"), cache_key_stem("suite_a"));
        assert!(is_safe_snapshot_filename("key-g1-2-3.rwcsnap"));
        assert!(!is_safe_snapshot_filename("../evil.rwcsnap"));
        assert!(!is_safe_snapshot_filename("subdir/snap.rwcsnap"));
    }

    #[test]
    fn count_leaves_handles_nested_fork_trees() {
        let leaf = |verdict: &str| ForkBranchResult {
            index: 0,
            depth: 2,
            branch: json!("leaf"),
            verdict: verdict.into(),
            exit_code: Some(if verdict == "passed" { 0 } else { 1 }),
            cluster_id: Some("c1".into()),
            cluster_ns: 100,
            wall_ms: 10,
            cache_hit: false,
            cache_miss: None,
            error: None,
            reports: Vec::new(),
            driver_logs: Vec::new(),
            children: Vec::new(),
            recorded: true,
            tx_frames: 0,
            dropped_frames: 0,
        };
        let parent = ForkBranchResult {
            index: 0,
            depth: 1,
            branch: json!("suite"),
            verdict: "failed".into(),
            exit_code: None,
            cluster_id: None,
            cluster_ns: 50,
            wall_ms: 20,
            cache_hit: false,
            cache_miss: None,
            error: None,
            reports: Vec::new(),
            driver_logs: Vec::new(),
            children: vec![leaf("passed"), leaf("failed"), leaf("passed")],
            recorded: false,
            tx_frames: 0,
            dropped_frames: 0,
        };
        assert_eq!(count_leaves(&parent), (3, 2, 1, 0, 3));
    }

    #[test]
    fn finish_override_preserves_judge_and_bounded_all_service_runs() {
        assert_eq!(
            finish_override_from_exit(true, ClusterStop::Completed, "driver", None),
            (None, None)
        );
        assert_eq!(
            finish_override_from_exit(false, ClusterStop::MaxVirtualTime, "all", None),
            (None, None)
        );
        let (v, reason) = finish_override_from_exit(false, ClusterStop::Paused, "driver", None);
        assert_eq!(v, Some(false));
        assert!(reason.as_deref().unwrap_or("").contains("timed out"));
        let (v2, reason2) = finish_override_from_exit(
            false,
            ClusterStop::Stalled,
            "driver",
            Some("deadlock".into()),
        );
        assert_eq!(v2, Some(false));
        assert_eq!(reason2.as_deref(), Some("deadlock"));
    }

    #[test]
    fn fork_run_report_always_serializes_branches_array() {
        let rep = ForkRunReport {
            verdict: "passed".into(),
            cache_hit: false,
            cache_stage: None,
            total_leaves: 1,
            passed_leaves: 1,
            failed_leaves: 0,
            cached_leaves: 0,
            executed_leaves: 1,
            cache_misses: Vec::new(),
            wall_ms: 10,
            root_cluster_id: Some("c1".into()),
            reports: Vec::new(),
            branches: Vec::new(),
            root_run: None,
        };
        let val = serde_json::to_value(&rep).unwrap();
        assert_eq!(val["branches"], json!([]));
    }

    #[test]
    fn cached_stage_matches_bundles_and_emits_updates_for_untouched_edits() {
        use falsim_vmm::virtio_fs::{FuseReadSet, ObservedPath};

        let tmp = std::env::temp_dir().join(format!(
            "falsim-stage-match-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let home = Home::at(tmp.join("home")).unwrap();
        let dir = tmp.join("mount");
        std::fs::create_dir_all(dir.join("tests")).unwrap();
        std::fs::write(dir.join("setup.ts"), "export const v = 1;\n").unwrap();
        std::fs::write(dir.join("tests/a.spec.ts"), "test('v1');\n").unwrap();

        let mount = vec![crate::files_bundle::HostMountSpec {
            host_path: dir.clone(),
            guest_path: "/build".into(),
            read_only: true,
        }];
        let (tree1, hash1) = crate::files_bundle::seal_mounts_to_bundle(&home, &mount).unwrap();
        let falsim_vmm::virtio_fs::MountedEntryKind::File {
            mode,
            size,
            content_hash,
            ..
        } = &tree1.get_path("build/setup.ts").unwrap().kind
        else {
            panic!("expected file entry for build/setup.ts");
        };

        let mut rs = FuseReadSet::default();
        rs.record(
            "build/setup.ts".to_string(),
            ObservedPath::File {
                mode: *mode,
                size: *size,
                content_hash: *content_hash,
            },
        );
        let mut read_sets = BTreeMap::new();
        read_sets.insert("browser".to_string(), rs);
        let mut bundle_hashes = BTreeMap::new();
        bundle_hashes.insert(
            "browser".to_string(),
            crate::files_bundle::format_bundle_hash(&hash1),
        );
        let meta = CachedForkMeta {
            cache_schema: FORK_CACHE_SCHEMA_VERSION,
            cache_key: "k".into(),
            stage_depth: 1,
            stage: true,
            snapshot_file: "snap.rwcsnap".into(),
            node: "browser".into(),
            barrier_name: GUEST_FORK_BARRIER_NAME.into(),
            name: Some("umami-logged-in".into()),
            branches: vec![json!("stage2")],
            max_workers: None,
            reports: Vec::new(),
            read_sets,
            bundle_hashes,
            rootfs_read_sets: BTreeMap::new(),
            rootfs_layer_hashes: BTreeMap::new(),
            rootfs_config_hashes: BTreeMap::new(),
        };

        // Case 1: edit untouched `tests/a.spec.ts` -> read set still matches,
        // and `compute_bundle_updates` emits the new bundle hash for `browser`.
        std::fs::write(dir.join("tests/a.spec.ts"), "test('v2');\n").unwrap();
        let (tree2, hash2) = crate::files_bundle::seal_mounts_to_bundle(&home, &mount).unwrap();
        assert_ne!(hash1, hash2);
        let mut cur = BTreeMap::new();
        cur.insert("browser".to_string(), (tree2, hash2));
        assert!(cached_stage_matches_bundles(&meta, &cur));
        let updates = compute_bundle_updates(&meta, &cur);
        assert_eq!(updates.get("browser"), Some(&hash2));

        // Case 2: edit `setup.ts` which WAS read -> stage invalidated.
        std::fs::write(dir.join("setup.ts"), "export const v = 2;\n").unwrap();
        let (tree3, hash3) = crate::files_bundle::seal_mounts_to_bundle(&home, &mount).unwrap();
        cur.insert("browser".to_string(), (tree3, hash3));
        assert!(!cached_stage_matches_bundles(&meta, &cur));

        // #8638 & #8639: explicit stage flag governs spine membership and override eligibility.
        assert!(is_stage_fork(true, &[json!("stage1")]));
        assert!(!is_stage_fork(false, &[json!("default")]));
        assert!(!is_stage_fork(true, &[json!("a"), json!("b")]));

        // #8640: max_depth=1 must never resume a depth-1 cached stage.
        let cache_dir = tmp.join("fork-cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let opts = ForkRunOptions {
            cache_dir: Some(cache_dir.clone()),
            cache_key: Some("k".into()),
            max_depth: 1,
            ..ForkRunOptions::default()
        };
        let (_, _, _, meta_path) = cache_meta_path_for_depth(&opts, 1).unwrap();
        std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();
        assert!(
            try_run_fork_tree_from_cache(&home, &opts).unwrap().is_none(),
            "max_depth=1 must not launch children from a stage_depth=1 cached snapshot"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn leaf_pruning_fast_path_single_edit_miss_and_controls() {
        use falsim_vmm::virtio_fs::{FuseReadSet, MountedEntryKind, ObservedPath};

        let tmp = std::env::temp_dir().join(format!(
            "falsim-leaf-pruning-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let home = Home::at(tmp.join("home")).unwrap();
        let mount_dir = tmp.join("mount");
        std::fs::create_dir_all(mount_dir.join("tests")).unwrap();
        std::fs::write(mount_dir.join("entrypoint.ts"), "export const ep = 1;\n").unwrap();
        std::fs::write(mount_dir.join("tests/a.spec.ts"), "test('a v1');\n").unwrap();
        std::fs::write(mount_dir.join("tests/b.spec.ts"), "test('b v1');\n").unwrap();

        let mount = vec![crate::files_bundle::HostMountSpec {
            host_path: mount_dir.clone(),
            guest_path: "/build".into(),
            read_only: true,
        }];
        let (tree1, hash1) = crate::files_bundle::seal_mounts_to_bundle(&home, &mount).unwrap();

        let obs_file = |tree: &falsim_vmm::virtio_fs::MountedFilesTree, p: &str| {
            let MountedEntryKind::File {
                mode,
                size,
                content_hash,
                ..
            } = tree.get_path(p).unwrap().kind
            else {
                panic!("expected file at {p}");
            };
            ObservedPath::File {
                mode,
                size,
                content_hash,
            }
        };

        // Stage 2 (`specs`) read only entrypoint.ts and listed /build/tests.
        let mut stage_rs = FuseReadSet::default();
        stage_rs.record("build/entrypoint.ts".into(), obs_file(&tree1, "build/entrypoint.ts"));
        let mut stage_read_sets = BTreeMap::new();
        stage_read_sets.insert("browser".to_string(), stage_rs.clone());
        let mut bundle_hashes = BTreeMap::new();
        bundle_hashes.insert(
            "browser".to_string(),
            crate::files_bundle::format_bundle_hash(&hash1),
        );

        let cache_dir = tmp.join("fork-cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let snap_file = "specs-s2-g1-1-1.rwcsnap";
        // Touch a placeholder snapshot file (zero-VM all-leaf-hit fast path never opens it as a cluster).
        std::fs::write(cache_dir.join(snap_file), b"placeholder").unwrap();

        // Create recorded cluster dirs + cluster.json + keyframe for both leaves.
        for cid in ["leaf-a-cid", "leaf-b-cid"] {
            let dir = home.clusters().join(cid);
            std::fs::create_dir_all(dir.join("keyframes")).unwrap();
            std::fs::write(dir.join(falsim_trace::cluster::CLUSTER_MANIFEST), b"{}").unwrap();
            std::fs::write(dir.join("keyframes").join("000000.ckf"), b"kf").unwrap();
        }

        let mut cur_bundles = BTreeMap::new();
        cur_bundles.insert("browser".to_string(), (Arc::clone(&tree1), hash1));
        let opts = ForkRunOptions {
            cache_dir: Some(cache_dir.clone()),
            cache_key: Some("umami-key".into()),
            current_bundles: cur_bundles.clone(),
            keyframes: Keyframes::Take,
            ..ForkRunOptions::default()
        };
        let (_, raw_key, stem, meta_path) = cache_meta_path_for_depth(&opts, 2).unwrap();
        let branches = vec![json!("a.spec.ts"), json!("b.spec.ts")];
        let meta = CachedForkMeta {
            cache_schema: FORK_CACHE_SCHEMA_VERSION,
            cache_key: raw_key.clone(),
            stage_depth: 2,
            stage: false,
            snapshot_file: snap_file.into(),
            node: "browser".into(),
            barrier_name: GUEST_FORK_BARRIER_NAME.into(),
            name: Some("specs".into()),
            branches: branches.clone(),
            max_workers: None,
            reports: vec![json!({ "phase": "specs" })],
            read_sets: stage_read_sets,
            bundle_hashes: bundle_hashes.clone(),
            rootfs_read_sets: BTreeMap::new(),
            rootfs_layer_hashes: BTreeMap::new(),
            rootfs_config_hashes: BTreeMap::new(),
        };
        std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();

        let leaf_ctx = LeafCacheContext {
            cache_dir: cache_dir.clone(),
            raw_key: raw_key.clone(),
            stem: stem.clone(),
            parent_stage_depth: 2,
            parent_snapshot_file: snap_file.into(),
        };
        for (i, (spec, cid)) in [("a.spec.ts", "leaf-a-cid"), ("b.spec.ts", "leaf-b-cid")]
            .into_iter()
            .enumerate()
        {
            let mut lrs = stage_rs.clone();
            let rel = format!("build/tests/{spec}");
            lrs.record(rel.clone(), obs_file(&tree1, &rel));
            let mut lrs_map = BTreeMap::new();
            lrs_map.insert("browser".to_string(), lrs);
            let res = ForkBranchResult {
                index: i,
                depth: 3,
                branch: json!(spec),
                verdict: "passed".into(),
                exit_code: Some(0),
                cluster_id: Some(cid.into()),
                cluster_ns: 500,
                wall_ms: 42,
                cache_hit: false,
                cache_miss: None,
                error: None,
                reports: vec![json!({ "spec": spec, "passed": true })],
                driver_logs: Vec::new(),
                children: Vec::new(),
                recorded: true,
                tx_frames: 10,
                dropped_frames: 0,
            };
            persist_cached_leaf(
                &leaf_ctx,
                i,
                2,
                &json!(spec),
                opts.max_depth,
                None,
                Keyframes::Take,
                1,
                false,
                lrs_map,
                bundle_hashes.clone(),
                bundle_hashes.clone(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                &res,
            );
        }

        // 1. Warm no-change: 100% of leaves pruned via zero-VM fast path!
        let probe = probe_fork_tree_cache(&home, &opts).unwrap();
        let report = probe.hit.expect("warm no-change must hit zero-VM leaf fast path");
        assert!(report.cache_hit);
        assert_eq!(report.cache_stage.as_deref(), Some("specs"));
        assert_eq!(report.total_leaves, 2);
        assert_eq!(report.passed_leaves, 2);
        assert_eq!(report.cached_leaves, 2);
        assert_eq!(report.executed_leaves, 0);
        assert!(report.cache_misses.is_empty());
        assert!(report.branches.iter().all(|b| b.cache_hit && b.recorded));

        // 2. Edit ONLY `tests/a.spec.ts`: leaf A misses with exact `(browser, /build/tests/a.spec.ts, file)`,
        //    while leaf B still hits cleanly!
        std::fs::write(mount_dir.join("tests/a.spec.ts"), "test('a v2');\n").unwrap();
        let (tree2, hash2) = crate::files_bundle::seal_mounts_to_bundle(&home, &mount).unwrap();
        let mut opts_edit = opts.clone();
        opts_edit.current_bundles.insert("browser".to_string(), (tree2, hash2));
        let leaf_a = try_load_cached_leaf(&home, &leaf_ctx, 0, 2, &json!("a.spec.ts"), &opts_edit);
        let miss_a = leaf_a.unwrap_err();
        assert_eq!(miss_a.node.as_deref(), Some("browser"));
        assert_eq!(miss_a.path.as_deref(), Some("/build/tests/a.spec.ts"));
        assert_eq!(miss_a.op, "file");
        let leaf_b = try_load_cached_leaf(&home, &leaf_ctx, 1, 2, &json!("b.spec.ts"), &opts_edit)
            .expect("untouched leaf B must still hit");
        assert!(leaf_b.cache_hit);
        assert_eq!(leaf_b.cluster_id.as_deref(), Some("leaf-b-cid"));

        // 2b. A leaf that inspected control-plane state (`observed_cluster_state=true`)
        //     must miss with `bundle_step_changed` when bundle hashes change, even on untouched files.
        {
            let mut lrs_map = BTreeMap::new();
            lrs_map.insert("browser".to_string(), stage_rs.clone());
            let ctrl_res = ForkBranchResult {
                index: 1,
                depth: 3,
                branch: json!("b.spec.ts"),
                verdict: "passed".into(),
                exit_code: Some(0),
                cluster_id: Some("leaf-b-cid".into()),
                cluster_ns: 500,
                wall_ms: 42,
                cache_hit: false,
                cache_miss: None,
                error: None,
                reports: Vec::new(),
                driver_logs: Vec::new(),
                children: Vec::new(),
                recorded: true,
                tx_frames: 10,
                dropped_frames: 0,
            };
            persist_cached_leaf(
                &leaf_ctx,
                1,
                2,
                &json!("b.spec.ts"),
                opts.max_depth,
                None,
                Keyframes::Take,
                1,
                true,
                lrs_map,
                bundle_hashes.clone(),
                bundle_hashes.clone(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                &ctrl_res,
            );
            // Same bundles still hit; changed bundles miss with `bundle_step_changed`.
            assert!(try_load_cached_leaf(&home, &leaf_ctx, 1, 2, &json!("b.spec.ts"), &opts).is_ok());
            let miss_ctrl =
                try_load_cached_leaf(&home, &leaf_ctx, 1, 2, &json!("b.spec.ts"), &opts_edit)
                    .unwrap_err();
            assert_eq!(miss_ctrl.op, "bundle_step_changed");
        }

        // 2c. Missing per-node read set in metadata must fail closed as `corrupt`.
        assert_eq!(
            explain_read_set_mismatch("stage", &BTreeMap::new(), &bundle_hashes, &cur_bundles)
                .unwrap()
                .op,
            "corrupt"
        );

        // 2c. Increasing `max_depth` invalidates a cached leaf.
        let mut opts_deeper = opts.clone();
        opts_deeper.max_depth = opts.max_depth + 1;
        assert_eq!(
            try_load_cached_leaf(&home, &leaf_ctx, 1, 2, &json!("b.spec.ts"), &opts_deeper)
                .unwrap_err()
                .op,
            "inputs_changed"
        );

        // 2d. Removing a mount whose recorded read set was empty still invalidates with `mount_removed`.
        let mut empty_rs = BTreeMap::new();
        empty_rs.insert("browser".to_string(), FuseReadSet::default());
        let removed_miss =
            explain_read_set_mismatch("stage", &empty_rs, &bundle_hashes, &BTreeMap::new())
                .expect("removing mount with empty read set must fail closed");
        assert_eq!(removed_miss.op, "mount_removed");

        // 2e. `effective_cache_key` never aliases a baseline key containing `#fresh-seed=`.
        assert_ne!(
            effective_cache_key(Some("foo#fresh-seed=7"), None),
            effective_cache_key(Some("foo"), Some(7))
        );

        // 3. `no_cache: true` bypasses stage and leaf cache with explicit reason.
        let mut opts_no_cache = opts.clone();
        opts_no_cache.no_cache = true;
        let probe_bypass = probe_fork_tree_cache(&home, &opts_no_cache).unwrap();
        assert!(probe_bypass.hit.is_none());
        assert_eq!(probe_bypass.misses[0].op, "bypassed");

        // 4. `no_leaf_cache: true` rejects cached leaf with `bypassed`.
        let mut opts_no_leaf = opts.clone();
        opts_no_leaf.no_leaf_cache = true;
        let miss_leaf_bypass =
            try_load_cached_leaf(&home, &leaf_ctx, 0, 2, &json!("a.spec.ts"), &opts_no_leaf)
                .unwrap_err();
        assert_eq!(miss_leaf_bypass.op, "bypassed");

        // 5. `fresh_seed: Some(99)` isolates cache key & reports `fresh_seed`.
        let mut opts_seed = opts.clone();
        opts_seed.fresh_seed = Some(99);
        let probe_seed = probe_fork_tree_cache(&home, &opts_seed).unwrap();
        assert!(probe_seed.hit.is_none());
        assert_eq!(probe_seed.misses[0].op, "fresh_seed");

        // 6. Stripped keyframes or missing cluster.json invalidates cached leaf.
        std::fs::remove_file(
            home.clusters()
                .join("leaf-b-cid")
                .join("keyframes")
                .join("000000.ckf"),
        )
        .unwrap();
        let miss_missing_kf =
            try_load_cached_leaf(&home, &leaf_ctx, 1, 2, &json!("b.spec.ts"), &opts).unwrap_err();
        assert_eq!(miss_missing_kf.op, "cluster_missing");
        std::fs::write(
            home.clusters()
                .join("leaf-b-cid")
                .join("keyframes")
                .join("000000.ckf"),
            b"kf",
        )
        .unwrap();
        std::fs::remove_file(
            home.clusters()
                .join("leaf-b-cid")
                .join(falsim_trace::cluster::CLUSTER_MANIFEST),
        )
        .unwrap();
        let miss_missing_cluster =
            try_load_cached_leaf(&home, &leaf_ctx, 1, 2, &json!("b.spec.ts"), &opts).unwrap_err();
        assert_eq!(miss_missing_cluster.op, "cluster_missing");

        // 6b. Cached leaf JSON missing `read_sets` is rejected as `corrupt`.
        let leaf_a_path = cache_leaf_path(&cache_dir, &stem, 2, 0, 2, &json!("a.spec.ts"));
        let mut leaf_val: Value =
            serde_json::from_slice(&std::fs::read(&leaf_a_path).unwrap()).unwrap();
        leaf_val.as_object_mut().unwrap().remove("read_sets");
        std::fs::write(&leaf_a_path, serde_json::to_vec(&leaf_val).unwrap()).unwrap();
        let miss_corrupt =
            try_load_cached_leaf(&home, &leaf_ctx, 0, 2, &json!("a.spec.ts"), &opts).unwrap_err();
        assert_eq!(miss_corrupt.op, "corrupt");

        // 7. `format_cache_explanation` includes stage, counts, and structured miss location.
        let mut rep_with_miss = report;
        rep_with_miss.cache_misses.push(miss_a);
        let explained = format_cache_explanation(&rep_with_miss);
        assert!(explained.contains("stage=specs"));
        assert!(explained.contains("[browser:/build/tests/a.spec.ts op=file]"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rootfs_read_set_pruning_oci_config_hash_and_step_change_guards() {
        use falsim_vmm::oci_layer::{
            OciLayerEntry, OciLayerEntryKind, OciLayerManifest, RootfsObservedPath, RootfsReadSet,
            StackedRootfsTree, decode_layer_bytes, encode_layer_bytes, format_layer_hash,
        };

        let base_bytes = b"base-bin";
        let (l1_bytes, l1_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "usr/bin/app".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    kind: OciLayerEntryKind::File {
                        size: base_bytes.len() as u64,
                        content_hash: *blake3::hash(base_bytes).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            base_bytes,
        )
        .unwrap();
        let l1 = decode_layer_bytes(l1_bytes, Some(l1_hash)).unwrap();

        let top1_bytes = b"v1";
        let (l2a_bytes, l2a_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "app/extra.txt".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: top1_bytes.len() as u64,
                        content_hash: *blake3::hash(top1_bytes).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            top1_bytes,
        )
        .unwrap();
        let l2a = decode_layer_bytes(l2a_bytes, Some(l2a_hash)).unwrap();

        let top2_bytes = b"v2-untouched";
        let (l2b_bytes, l2b_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "app/extra.txt".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: top2_bytes.len() as u64,
                        content_hash: *blake3::hash(top2_bytes).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            top2_bytes,
        )
        .unwrap();
        let l2b = decode_layer_bytes(l2b_bytes, Some(l2b_hash)).unwrap();

        let edited_bin = b"base-bin-v2";
        let (l2c_bytes, l2c_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "usr/bin/app".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    kind: OciLayerEntryKind::File {
                        size: edited_bin.len() as u64,
                        content_hash: *blake3::hash(edited_bin).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            edited_bin,
        )
        .unwrap();
        let l2c = decode_layer_bytes(l2c_bytes, Some(l2c_hash)).unwrap();

        let tree_a = StackedRootfsTree::from_layers(vec![Arc::clone(&l1), l2a]).unwrap();
        let tree_b = StackedRootfsTree::from_layers(vec![Arc::clone(&l1), l2b]).unwrap();
        let tree_c = StackedRootfsTree::from_layers(vec![l1, l2c]).unwrap();

        let app_ref = tree_a.get_path("usr/bin/app").unwrap();
        let mut rrs = RootfsReadSet::default();
        rrs.record(
            "usr/bin/app".into(),
            RootfsObservedPath::File {
                ino: app_ref.ino,
                uid: app_ref.uid,
                gid: app_ref.gid,
                mode: app_ref.mode,
                nlink: app_ref.nlink,
                size: app_ref.size(),
                content_hash: app_ref.content_hash(),
                xattrs_hash: app_ref.xattrs_hash(),
            },
        );
        let mut rootfs_read_sets = BTreeMap::new();
        rootfs_read_sets.insert("app".to_string(), rrs);
        let mut rootfs_layer_hashes = BTreeMap::new();
        rootfs_layer_hashes.insert(
            "app".to_string(),
            vec![format_layer_hash(&l1_hash), format_layer_hash(&l2a_hash)],
        );
        let mut rootfs_config_hashes = BTreeMap::new();
        rootfs_config_hashes.insert("app".to_string(), "cfg-v1".to_string());

        let meta = CachedForkMeta {
            cache_schema: FORK_CACHE_SCHEMA_VERSION,
            cache_key: "k".into(),
            stage_depth: 1,
            stage: true,
            snapshot_file: "snap.rwcsnap".into(),
            node: "app".into(),
            barrier_name: GUEST_FORK_BARRIER_NAME.into(),
            name: Some("stage1".into()),
            branches: vec![json!("b1")],
            max_workers: None,
            reports: Vec::new(),
            read_sets: BTreeMap::new(),
            bundle_hashes: BTreeMap::new(),
            rootfs_read_sets: rootfs_read_sets.clone(),
            rootfs_layer_hashes: rootfs_layer_hashes.clone(),
            rootfs_config_hashes: rootfs_config_hashes.clone(),
        };

        // 1. Rebuilding untouched top layer hits rootfs read-set and emits MountRootfs update!
        let mut cur_b = BTreeMap::new();
        cur_b.insert(
            "app".to_string(),
            ResolvedNodeRootfs {
                tree: Arc::clone(&tree_b),
                layer_hashes: vec![l1_hash, l2b_hash],
                config_hash: "cfg-v1".to_string(),
            },
        );
        assert!(
            explain_rootfs_read_set_mismatch(
                "stage1",
                &rootfs_read_sets,
                &rootfs_layer_hashes,
                &rootfs_config_hashes,
                &cur_b,
            )
            .is_none()
        );
        let updates = compute_rootfs_updates(&meta, &cur_b);
        assert_eq!(updates.get("app"), Some(&vec![l1_hash, l2b_hash]));

        // 2. Editing an observed OCI file misses with exact `(app, /usr/bin/app, file)`.
        let mut cur_c = BTreeMap::new();
        cur_c.insert(
            "app".to_string(),
            ResolvedNodeRootfs {
                tree: tree_c,
                layer_hashes: vec![l1_hash, l2c_hash],
                config_hash: "cfg-v1".to_string(),
            },
        );
        let miss_file = explain_rootfs_read_set_mismatch(
            "stage1",
            &rootfs_read_sets,
            &rootfs_layer_hashes,
            &rootfs_config_hashes,
            &cur_c,
        )
        .expect("observed rootfs file edit must invalidate");
        assert_eq!(miss_file.node.as_deref(), Some("app"));
        assert_eq!(miss_file.path.as_deref(), Some("/usr/bin/app"));
        assert_eq!(miss_file.op, "file");

        // 3. Changing OCI image config (Env/Entrypoint/Cmd/User) misses soundly even if layers match.
        let mut cur_cfg = BTreeMap::new();
        cur_cfg.insert(
            "app".to_string(),
            ResolvedNodeRootfs {
                tree: Arc::clone(&tree_a),
                layer_hashes: vec![l1_hash, l2a_hash],
                config_hash: "cfg-v2".to_string(),
            },
        );
        let miss_cfg = explain_rootfs_read_set_mismatch(
            "stage1",
            &rootfs_read_sets,
            &rootfs_layer_hashes,
            &rootfs_config_hashes,
            &cur_cfg,
        )
        .expect("OCI config change must invalidate");
        assert_eq!(miss_cfg.op, "oci_config_changed");

        // 4. Removing a node's stacked rootfs fails closed with `rootfs_removed`.
        let miss_rm = explain_rootfs_read_set_mismatch(
            "stage1",
            &rootfs_read_sets,
            &rootfs_layer_hashes,
            &rootfs_config_hashes,
            &BTreeMap::new(),
        )
        .expect("removing stacked rootfs must fail closed");
        assert_eq!(miss_rm.op, "rootfs_removed");
    }
}
