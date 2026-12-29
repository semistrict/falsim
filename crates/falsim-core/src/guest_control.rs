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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use falsim_trace::cluster::ClusterVerdict;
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
/// barrier request.
pub(crate) fn is_guest_fork_signal(sig: &ControlSignal) -> bool {
    sig.barrier && sig.name == GUEST_FORK_BARRIER_NAME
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

    let op = sig
        .name
        .strip_prefix(GUEST_CONTROL_BARRIER_PREFIX)
        .unwrap_or("");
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
            let (mut events, next) = session.net_events(since);
            if let Some(max) = limit
                && events.len() > max
            {
                events.truncate(max);
            }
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
                Ok((mut lines, next)) => {
                    if let Some(max) = limit
                        && lines.len() > max
                    {
                        lines.truncate(max);
                    }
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

/// Host options controlling whole-cluster `POST http://falsim/fork` execution.
#[derive(Clone, Debug)]
pub struct ForkRunOptions {
    /// Host-controlled directory for opt-in pre-fork `.rwcsnap` caching.
    pub cache_dir: Option<PathBuf>,
    /// Host-computed content-addressed cache key for the root fork point.
    pub cache_key: Option<String>,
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
}

impl Default for ForkRunOptions {
    fn default() -> Self {
        Self {
            cache_dir: None,
            cache_key: None,
            branches_override: None,
            max_workers: None,
            max_depth: DEFAULT_MAX_FORK_DEPTH,
            timeout_ns: None,
            wall_timeout: None,
            keyframes: Keyframes::Take,
            echo: false,
        }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reports: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub driver_logs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ForkBranchResult>,
}

/// Aggregated report returned by [`run_fork_tree`] / gRPC `RunForkTree`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForkRunReport {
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches: Vec<ForkBranchResult>,
}

#[derive(Clone, Debug, Deserialize)]
struct GuestForkRequest {
    branches: Vec<Value>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    max_workers: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CachedForkMeta {
    node: String,
    name: Option<String>,
    branches: Vec<Value>,
    max_workers: Option<usize>,
}

fn sanitize_cache_key(raw: &str) -> String {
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
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.replace("..", "_")
    }
}

fn cache_paths(opts: &ForkRunOptions) -> Option<(PathBuf, PathBuf)> {
    let dir = opts.cache_dir.as_ref()?;
    let key = sanitize_cache_key(opts.cache_key.as_ref()?);
    Some((
        dir.join(format!("{key}-fork.rwcsnap")),
        dir.join(format!("{key}-fork.meta.json")),
    ))
}

fn count_leaves(branch: &ForkBranchResult) -> (usize, usize, usize) {
    if branch.children.is_empty() {
        let passed = usize::from(branch.verdict == "passed");
        let failed = 1 - passed;
        return (1, passed, failed);
    }
    let mut total = 0;
    let mut passed = 0;
    let mut failed = 0;
    for child in &branch.children {
        let (t, p, f) = count_leaves(child);
        total += t;
        passed += p;
        failed += f;
    }
    (total, passed, failed)
}

fn leaf_verdict_from_exit(
    exited: bool,
    exit_code: Option<i32>,
    driver_statuses: &[(String, Option<i32>)],
) -> (Option<bool>, Option<String>) {
    if !exited {
        return (
            Some(false),
            Some("branch did not exit before timeout or deadlock".into()),
        );
    }
    if let Some(code) = exit_code
        && code != 0
    {
        return (
            Some(false),
            Some(format!("driver exited with code {code}")),
        );
    }
    for (name, code) in driver_statuses {
        if let Some(c) = code
            && *c != 0
        {
            return (
                Some(false),
                Some(format!("driver {name:?} exited with code {c}")),
            );
        }
    }
    (Some(true), None)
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

/// Checks whether a host-cached root fork snapshot exists and, if valid, runs
/// all child branches directly from that snapshot without booting the root
/// cluster. Returns `Ok(None)` on cache miss or stale/invalid cache.
pub fn try_run_fork_tree_from_cache(
    home: &Home,
    opts: &ForkRunOptions,
) -> Result<Option<ForkRunReport>> {
    let Some((snap_path, meta_path)) = cache_paths(opts) else {
        return Ok(None);
    };
    if !snap_path.exists() || !meta_path.exists() {
        return Ok(None);
    }
    let meta_bytes = match std::fs::read(&meta_path) {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    let meta: CachedForkMeta = match serde_json::from_slice(&meta_bytes) {
        Ok(m) => m,
        Err(_) => {
            let _ = std::fs::remove_file(&snap_path);
            let _ = std::fs::remove_file(&meta_path);
            return Ok(None);
        }
    };
    let branches = opts
        .branches_override
        .clone()
        .unwrap_or_else(|| meta.branches.clone());
    if branches.is_empty() {
        return Ok(None);
    }

    // Probe the first snapshot open before committing to the cache hit so a
    // format upgrade or corrupt file falls back transparently to a cold boot.
    let probe = match ClusterSession::start_from_snapshot(
        home.clone(),
        &snap_path,
        None,
        opts.keyframes,
        opts.echo,
    ) {
        Ok(s) => s,
        Err(_) => {
            let _ = std::fs::remove_file(&snap_path);
            let _ = std::fs::remove_file(&meta_path);
            return Ok(None);
        }
    };

    let t0 = Instant::now();
    let results = fan_out_fork_children(
        home,
        &snap_path,
        &meta.node,
        &branches,
        meta.name.as_deref(),
        1,
        meta.max_workers,
        opts,
        Some(probe),
    )?;
    let wall_ms = t0.elapsed().as_millis() as u64;
    let mut total = 0;
    let mut passed = 0;
    let mut failed = 0;
    for b in &results {
        let (t, p, f) = count_leaves(b);
        total += t;
        passed += p;
        failed += f;
    }
    Ok(Some(ForkRunReport {
        verdict: if failed == 0 {
            "passed".into()
        } else {
            "failed".into()
        },
        cache_hit: true,
        total_leaves: total,
        passed_leaves: passed,
        failed_leaves: failed,
        wall_ms,
        root_cluster_id: None,
        reports: Vec::new(),
        branches: results,
    }))
}

/// Runs `session` until completion, automatically servicing all guest
/// `/sim/*` control calls and expanding any `POST http://falsim/fork` calls
/// (including nested forks) across parallel CoW child clusters.
pub fn run_fork_tree(
    mut session: ClusterSession,
    opts: &ForkRunOptions,
) -> Result<ForkRunReport> {
    let t0 = Instant::now();
    let home = session.home().clone();

    match run_until_exit_or_fork(&mut session, opts)? {
        ExitOrFork::Exited {
            exited,
            exit_code,
            deadlock_msg,
        } => {
            let driver_statuses = session.driver_exit_statuses();
            let (verdict, mut reason) = leaf_verdict_from_exit(exited, exit_code, &driver_statuses);
            if reason.is_none() {
                reason = deadlock_msg;
            }
            let reports = session.guest_reports().to_vec();
            let run = session.finish(verdict, reason)?;
            let passed = usize::from(matches!(run.manifest.verdict, ClusterVerdict::Passed));
            Ok(ForkRunReport {
                verdict: if passed == 1 {
                    "passed".into()
                } else {
                    "failed".into()
                },
                cache_hit: false,
                total_leaves: 1,
                passed_leaves: passed,
                failed_leaves: 1 - passed,
                wall_ms: t0.elapsed().as_millis() as u64,
                root_cluster_id: Some(run.manifest.id.as_str().to_string()),
                reports,
                branches: Vec::new(),
            })
        }
        ExitOrFork::Fork { node_name, req } => {
            let (snap_path, owns_temp_dir) =
                persist_fork_snapshot(&mut session, &node_name, &req, 0, opts)?;
            let branches = opts
                .branches_override
                .clone()
                .unwrap_or_else(|| req.branches.clone());
            // Drop the root session BEFORE spawning parallel CoW children to
            // immediately release its HVF/KVM vCPUs and RAM.
            drop(session);

            let children_res = fan_out_fork_children(
                &home,
                &snap_path,
                &node_name,
                &branches,
                req.name.as_deref(),
                1,
                req.max_workers,
                opts,
                None,
            );
            if let Some(tmp_dir) = owns_temp_dir {
                let _ = std::fs::remove_dir_all(tmp_dir);
            }
            let results = children_res?;

            let mut total = 0;
            let mut passed = 0;
            let mut failed = 0;
            for b in &results {
                let (t, p, f) = count_leaves(b);
                total += t;
                passed += p;
                failed += f;
            }
            Ok(ForkRunReport {
                verdict: if failed == 0 {
                    "passed".into()
                } else {
                    "failed".into()
                },
                cache_hit: false,
                total_leaves: total,
                passed_leaves: passed,
                failed_leaves: failed,
                wall_ms: t0.elapsed().as_millis() as u64,
                root_cluster_id: None,
                reports: Vec::new(),
                branches: results,
            })
        }
    }
}

enum ExitOrFork {
    Exited {
        exited: bool,
        exit_code: Option<i32>,
        deadlock_msg: Option<String>,
    },
    Fork {
        node_name: String,
        req: GuestForkRequest,
    },
}

fn run_until_exit_or_fork(
    session: &mut ClusterSession,
    opts: &ForkRunOptions,
) -> Result<ExitOrFork> {
    loop {
        match session.wait_exit_or_fork(opts.timeout_ns, opts.wall_timeout)? {
            crate::cluster_session::WaitExitOrFork::Exited(res) => {
                return Ok(ExitOrFork::Exited {
                    exited: res.exited,
                    exit_code: res.exit_code,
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
                        GUEST_FORK_BARRIER_NAME,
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
                    Ok(req) if !req.branches.is_empty() && req.branches.len() <= MAX_BRANCHES_PER_FORK => {
                        return Ok(ExitOrFork::Fork { node_name, req });
                    }
                    Ok(req) if req.branches.is_empty() => {
                        let body = serde_json::to_vec(&json!({
                            "ok": false,
                            "error": "fork requires a non-empty `branches` array",
                        }))?;
                        session.release_barrier(
                            GUEST_FORK_BARRIER_NAME,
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
                            GUEST_FORK_BARRIER_NAME,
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
                            GUEST_FORK_BARRIER_NAME,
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

fn persist_fork_snapshot(
    session: &mut ClusterSession,
    node_name: &str,
    req: &GuestForkRequest,
    depth: usize,
    opts: &ForkRunOptions,
) -> Result<(PathBuf, Option<PathBuf>)> {
    let snap_label = req.name.clone().unwrap_or_else(|| format!("fork-d{depth}"));
    let (label, _, _) = session.snapshot(Some(snap_label))?;

    if depth == 0
        && let Some((snap_path, meta_path)) = cache_paths(opts)
    {
        if let Some(parent) = snap_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating fork cache dir {}", parent.display()))?;
        }
        let pid = std::process::id();
        let nonce = Instant::now().elapsed().as_nanos();
        let tmp_snap = snap_path.with_extension(format!("rwcsnap.tmp-{pid}-{nonce}"));
        let tmp_meta = meta_path.with_extension(format!("json.tmp-{pid}-{nonce}"));

        let save_res = (|| -> Result<()> {
            session.save_snapshot(Some(label.clone()), &tmp_snap)?;
            let meta = CachedForkMeta {
                node: node_name.to_string(),
                name: req.name.clone(),
                branches: req.branches.clone(),
                max_workers: req.max_workers,
            };
            std::fs::write(&tmp_meta, serde_json::to_vec_pretty(&meta)?)?;
            std::fs::rename(&tmp_snap, &snap_path)?;
            std::fs::rename(&tmp_meta, &meta_path)?;
            Ok(())
        })();
        if let Err(err) = save_res {
            let _ = std::fs::remove_file(&tmp_snap);
            let _ = std::fs::remove_file(&tmp_meta);
            return Err(err);
        }
        return Ok((snap_path, None));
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
    if let Err(err) = session.save_snapshot(Some(label), &snap_path) {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(err);
    }
    Ok((snap_path, Some(tmp_dir)))
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal parallel CoW fork fan-out coordinator"
)]
fn fan_out_fork_children(
    home: &Home,
    snap_path: &Path,
    node_name: &str,
    branches: &[Value],
    fork_name: Option<&str>,
    depth: usize,
    guest_max_workers: Option<usize>,
    opts: &ForkRunOptions,
    first_preopened: Option<ClusterSession>,
) -> Result<Vec<ForkBranchResult>> {
    if branches.is_empty() {
        bail!("fork requires at least one branch");
    }
    let host_parallel = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    let mut workers = opts.max_workers.unwrap_or(host_parallel);
    if let Some(gw) = guest_max_workers {
        workers = workers.min(gw.max(1));
    }
    workers = workers.clamp(1, branches.len());

    let total = branches.len();
    let next_idx = AtomicUsize::new(0);
    let preopened = std::sync::Mutex::new(first_preopened);
    let slots: Vec<std::sync::Mutex<Option<ForkBranchResult>>> =
        (0..total).map(|_| std::sync::Mutex::new(None)).collect();

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    if i >= total {
                        break;
                    }
                    let branch_val = branches[i].clone();
                    let initial_session = if i == 0 {
                        preopened.lock().ok().and_then(|mut g| g.take())
                    } else {
                        None
                    };
                    let res = run_single_fork_branch(
                        home,
                        snap_path,
                        node_name,
                        i,
                        total,
                        branch_val,
                        fork_name,
                        depth,
                        opts,
                        initial_session,
                    );
                    if let Ok(mut slot) = slots[i].lock() {
                        *slot = Some(res);
                    }
                }
            });
        }
    });

    let mut ordered = Vec::with_capacity(total);
    for (i, slot) in slots.into_iter().enumerate() {
        let item = slot
            .into_inner()
            .ok()
            .flatten()
            .unwrap_or_else(|| ForkBranchResult {
                index: i,
                depth,
                branch: branches[i].clone(),
                verdict: "failed".into(),
                exit_code: None,
                cluster_id: None,
                cluster_ns: 0,
                wall_ms: 0,
                error: Some("fork worker panicked".into()),
                reports: Vec::new(),
                driver_logs: Vec::new(),
                children: Vec::new(),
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
    index: usize,
    total: usize,
    branch: Value,
    fork_name: Option<&str>,
    depth: usize,
    opts: &ForkRunOptions,
    preopened: Option<ClusterSession>,
) -> ForkBranchResult {
    let t0 = Instant::now();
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
    let run_name = format!(
        "{}-{}",
        fork_name.unwrap_or("fork"),
        if clean_slug.is_empty() {
            format!("b{index}")
        } else {
            clean_slug
        }
    );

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
                    error: Some(format!("failed to fork snapshot: {e:#}")),
                    reports: Vec::new(),
                    driver_logs: Vec::new(),
                    children: Vec::new(),
                };
            }
        },
    };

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
                error: Some(format!("failed to encode fork response: {e}")),
                reports: Vec::new(),
                driver_logs: Vec::new(),
                children: Vec::new(),
            };
        }
    };

    if let Err(e) = session.release_barrier(
        GUEST_FORK_BARRIER_NAME,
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
            error: Some(format!("failed to release fork barrier: {e:#}")),
            reports: Vec::new(),
            driver_logs: collect_driver_tail_logs(&session, 30),
            children: Vec::new(),
        };
    }

    loop {
        match run_until_exit_or_fork(&mut session, opts) {
            Ok(ExitOrFork::Exited {
                exited,
                exit_code,
                deadlock_msg,
            }) => {
                let cluster_ns = session.cluster_ns();
                let driver_statuses = session.driver_exit_statuses();
                let (verdict, mut reason) =
                    leaf_verdict_from_exit(exited, exit_code, &driver_statuses);
                if reason.is_none() {
                    reason = deadlock_msg;
                }
                let reports = session.guest_reports().to_vec();
                let driver_logs = collect_driver_tail_logs(&session, 40);
                let finish_res = session.finish(verdict, reason.clone());
                let (cluster_id, final_verdict, err) = match finish_res {
                    Ok(run) => (
                        Some(run.manifest.id.as_str().to_string()),
                        if matches!(run.manifest.verdict, ClusterVerdict::Passed) {
                            "passed".into()
                        } else {
                            "failed".into()
                        },
                        reason,
                    ),
                    Err(e) => (
                        None,
                        "failed".into(),
                        Some(format!("failed to finish forked cluster: {e:#}")),
                    ),
                };
                return ForkBranchResult {
                    index,
                    depth,
                    branch,
                    verdict: final_verdict,
                    exit_code,
                    cluster_id,
                    cluster_ns,
                    wall_ms: t0.elapsed().as_millis() as u64,
                    error: err,
                    reports,
                    driver_logs,
                    children: Vec::new(),
                };
            }
            Ok(ExitOrFork::Fork {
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
                        GUEST_FORK_BARRIER_NAME,
                        Some(&child_node),
                        400,
                        Some("application/json".into()),
                        body,
                    );
                    continue;
                }
                let cluster_ns = session.cluster_ns();
                let persisted = persist_fork_snapshot(&mut session, &child_node, &child_req, depth, opts);
                let (child_snap, child_tmp) = match persisted {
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
                            error: Some(format!("nested fork snapshot failed: {e:#}")),
                            reports: session.guest_reports().to_vec(),
                            driver_logs: collect_driver_tail_logs(&session, 40),
                            children: Vec::new(),
                        };
                    }
                };
                let reports = session.guest_reports().to_vec();
                drop(session);
                let nested = fan_out_fork_children(
                    home,
                    &child_snap,
                    &child_node,
                    &child_req.branches,
                    child_req.name.as_deref(),
                    depth + 1,
                    child_req.max_workers,
                    opts,
                    None,
                );
                if let Some(dir) = child_tmp {
                    let _ = std::fs::remove_dir_all(dir);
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
                            error: None,
                            reports,
                            driver_logs: Vec::new(),
                            children,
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
                            error: Some(format!("nested fork fan-out failed: {e:#}")),
                            reports,
                            driver_logs: Vec::new(),
                            children: Vec::new(),
                        };
                    }
                }
            }
            Err(e) => {
                let cluster_ns = session.cluster_ns();
                let reports = session.guest_reports().to_vec();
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
                    error: Some(format!("fork branch execution error: {e:#}")),
                    reports,
                    driver_logs,
                    children: Vec::new(),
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
            "__falsim_ctl:network/partition",
            true
        )));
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
    fn sanitize_cache_key_strips_path_traversal() {
        assert_eq!(sanitize_cache_key("../etc/passwd"), "_etc_passwd");
        assert_eq!(sanitize_cache_key("umami-v1_abc.2"), "umami-v1_abc.2");
        assert_eq!(sanitize_cache_key("..."), "default");
        assert_eq!(sanitize_cache_key(""), "default");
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
            error: None,
            reports: Vec::new(),
            driver_logs: Vec::new(),
            children: Vec::new(),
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
            error: None,
            reports: Vec::new(),
            driver_logs: Vec::new(),
            children: vec![leaf("passed"), leaf("failed"), leaf("passed")],
        };
        assert_eq!(count_leaves(&parent), (3, 2, 1));
    }

    #[test]
    fn leaf_verdict_from_exit_checks_driver_statuses() {
        let (v, reason) = leaf_verdict_from_exit(true, Some(0), &[("browser".into(), Some(0))]);
        assert_eq!(v, Some(true));
        assert!(reason.is_none());

        let (v2, reason2) = leaf_verdict_from_exit(true, Some(1), &[("browser".into(), Some(1))]);
        assert_eq!(v2, Some(false));
        assert!(reason2.as_deref().unwrap_or("").contains("exited with code 1"));

        let (v3, reason3) = leaf_verdict_from_exit(false, None, &[]);
        assert_eq!(v3, Some(false));
        assert!(reason3.as_deref().unwrap_or("").contains("did not exit"));
    }
}
