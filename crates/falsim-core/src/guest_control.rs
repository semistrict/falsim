//! In-guest cluster control (`http://falsim/sim/<op>`) and
//! whole-cluster Unix-`fork()`-style parallel CoW branching
//! (`POST http://falsim/fork`).
//!
//! All nodes may control the simulation, regardless of role.
//! - No operation accepts or exposes arbitrary host filesystem paths. Persistent
//!   pre-fork snapshot caching uses only host-configured directories and keys.
//! - Every fault and every HTTP response is recorded via
//!   [`ClusterSession::apply_interactive_fault`] and `FaultKind::ControlRelease`
//!   so `falsim replay --machine every` reproduces runs bit-for-bit.

mod passes;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use falsim_trace::cluster::ClusterVerdict;
use falsim_vmm::cluster::ClusterStop;
use falsim_vmm::control::{ControlSignal, GUEST_CONTROL_BARRIER_PREFIX, GUEST_FORK_BARRIER_NAME};
use falsim_vmm::disk::DiskFaultConfig;
use falsim_vmm::net::{ClogMode, HidEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cluster_session::{ClusterSession, FilesResult, LogStream};
use crate::inspect::Inspection;
use crate::{Home, Keyframes};

/// Default maximum nested `sim.fork(...)` depth to prevent fork bombs.
pub const DEFAULT_MAX_FORK_DEPTH: usize = 8;

/// Maximum branch fan-out allowed in a single guest `POST /fork` call.
pub const MAX_BRANCHES_PER_FORK: usize = 256;

/// Maximum raw file bytes buffered by an in-guest `POST /sim/cat` clone inspection.
pub(crate) const MAX_GUEST_CAT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum listing bytes buffered by an in-guest `POST /sim/files` clone inspection.
pub(crate) const MAX_GUEST_FILES_BYTES: usize = 4 * 1024 * 1024;

/// Execution step budget for a single in-guest `cat` or `files` clone inspection.
pub(crate) const MAX_GUEST_INSPECT_STEPS: u64 = 2_000_000;

/// JSON body returned with HTTP `409 Conflict` when a guest calls
/// `POST /fork` during `falsim explore` (which owns the fork tree).
pub(crate) const REJECT_EXPLORE_FORK_BODY: &str =
    r#"{"ok":false,"error":"POST /fork is not supported inside falsim explore (explore owns the fork tree); run via falsim run or falsim test"}"#;

/// Deterministic guest projection of [`falsim_vmm::disk::DiskStats`] that omits
/// host-dependent physical backing-file allocation (`backing_file_bytes`).
pub(crate) fn guest_disk_stats_json(stats: Option<falsim_vmm::disk::DiskStats>) -> Value {
    match stats {
        None => Value::Null,
        Some(s) => json!({
            "capacity_bytes": s.capacity_bytes,
            "reads": s.reads,
            "writes": s.writes,
            "fua_writes": s.fua_writes,
            "flushes": s.flushes,
            "bytes_read": s.bytes_read,
            "bytes_written": s.bytes_written,
            "committed_blocks": s.committed_blocks,
            "dirty_sectors": s.dirty_sectors,
            "dirty_dropped_on_crash": s.dirty_dropped_on_crash,
            "power_losses": s.power_losses,
            "partial_flushed_on_crash": s.partial_flushed_on_crash,
            "torn_sectors_on_crash": s.torn_sectors_on_crash,
            "io_errors_injected": s.io_errors_injected,
            "total_delay_ns": s.total_delay_ns,
        }),
    }
}

/// Antithesis marks use a separate sequence range from switch-issued signals.
pub(crate) const SYNTHETIC_MARK_SEQ_BASE: u64 = 1u64 << 62;

/// Canonical `/sim/signals` serialization shared between `WarmCluster` and
/// `ClusterSession` so cursor semantics (`cursor > since_seq`) and JSON shape
/// (including `conn_id`) stay identical across warm runs and failure recording.
///
/// Advances a single monotonic JS-safe high-water cursor across both HTTP
/// `/signal/*` events and synthetic Antithesis marks: ordinary HTTP signals
/// keep their `POST /signal/<name>` acknowledgment `seq` whenever it exceeds
/// the current cursor (so passing `POST /signal` ack `seq` directly to
/// `since_seq` never drops later signals), while synthetic marks increment the
/// cursor monotonically without jumping to `2^62`.
pub(crate) fn format_signals_json(
    signals: &[ControlSignal],
    node_names: &[String],
    since_seq: u64,
) -> Value {
    let mut cursor = 0u64;
    let mut list = Vec::new();
    for s in signals {
        cursor = if s.seq < SYNTHETIC_MARK_SEQ_BASE && s.seq > cursor {
            s.seq
        } else {
            cursor.saturating_add(1)
        };
        if cursor <= since_seq {
            continue;
        }
        let node = node_names
            .get(s.node)
            .cloned()
            .unwrap_or_else(|| format!("node-{}", s.node));
        list.push(json!({
            "seq": cursor,
            "ns": s.ns,
            "node": node,
            "name": s.name,
            "payload": s.payload,
            "barrier": s.barrier,
            "conn_id": s.conn_id,
        }));
    }
    json!({ "ok": true, "signals": list })
}

/// Canonical `/sim/status` payload shared by `WarmCluster` and
/// `ClusterSession` in `explore_compat` mode so warm exploration and
/// `record_failing_lineage` emit byte-for-byte identical status JSON.
pub(crate) fn explore_status_json(
    cluster: &falsim_vmm::cluster::Cluster,
    node_names: &[String],
    node_roles: &[falsim_vmm::cluster::NodeRole],
    statuses: &[Option<i32>],
) -> Result<Value> {
    let outcomes = cluster.node_outcomes();
    let ctrl = &cluster.switch_config().control_nodes;
    let nodes: Vec<Value> = node_names
        .iter()
        .zip(node_roles.iter())
        .enumerate()
        .map(|(i, (name, role))| {
            let o = &outcomes[i];
            let meta = ctrl.get(i);
            let exit_code = statuses.get(i).copied().flatten().map(|raw| {
                if (raw & 0x7f) == 0 {
                    (raw >> 8) & 0xff
                } else {
                    128 + (raw & 0x7f)
                }
            });
            json!({
                "name": name,
                "ip": meta.map(|m| m.ip.as_str()).unwrap_or(""),
                "role": match role {
                    falsim_vmm::cluster::NodeRole::Driver => "driver",
                    falsim_vmm::cluster::NodeRole::Service => "service",
                },
                "zone": meta.and_then(|m| m.zone.as_deref()),
                "rack": meta.and_then(|m| m.rack.as_deref()),
                "dc": meta.and_then(|m| m.dc.as_deref()),
                "step": o.steps,
                "local_ns": o.local_ns,
                "boot_count": o.boot_count,
                "incarnation": o.incarnation,
                "crashed": o.crashed,
                "paused": cluster.node_is_paused(i),
                "exited": cluster.node_exited(i),
                "exit_code": exit_code,
            })
        })
        .collect();
    let active_partitions: Vec<(String, String)> = cluster
        .active_partitions()
        .into_iter()
        .map(|(a, b)| (node_names[a].clone(), node_names[b].clone()))
        .collect();
    Ok(json!({
        "cluster_ns": cluster.cluster_ns(),
        "cluster_step": cluster.cluster_step(),
        "nemesis_enabled": cluster.nemesis_enabled(),
        "buggify_enabled": cluster.buggify_enabled(),
        "stats": cluster.switch_stats(),
        "active_partitions": active_partitions,
        "probes": cluster.probes()?,
        "nodes": nodes,
    }))
}

/// HTTP response returned to a guest for one `POST http://falsim/sim/<op>` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuestControlResponse {
    pub(crate) status: u16,
    pub(crate) content_type: &'static str,
    pub(crate) body: Vec<u8>,
}

impl GuestControlResponse {
    pub(crate) fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    pub(crate) fn bytes(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: "application/octet-stream",
            body,
        }
    }
}

/// Execution target shared by `ClusterSession` (`falsim run`,
/// `falsim test`, `falsim serve`) and `WarmCluster` (`falsim explore`)
/// so every `http://falsim/sim/<op>` guest control call goes through one
/// authoritative dispatcher.
pub(crate) trait GuestControlTarget {
    fn node_name_by_id(&self, _id: u32) -> Option<String> {
        None
    }
    fn symbol_name_by_id(&self, _id: u32) -> Option<String> {
        None
    }
    fn node_zones(&self) -> Result<Vec<(String, Option<String>)>>;
    fn partition(&mut self, a: &[String], b: Option<&[String]>, symmetric: bool) -> Result<usize>;
    fn heal(&mut self, a: Option<&[String]>, b: Option<&[String]>) -> Result<()>;
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors ClusterSession::set_link fault parameters"
    )]
    fn set_link(
        &mut self,
        from: &str,
        to: &str,
        latency_ns: Option<u64>,
        jitter_ns: Option<u64>,
        drop_ppm: Option<u32>,
        duplicate_ppm: Option<u32>,
        bidirectional: bool,
    ) -> Result<()>;
    fn clog_link(
        &mut self,
        from: &str,
        to: &str,
        duration_ns: u64,
        bidirectional: bool,
    ) -> Result<u64>;
    fn unclog_link(&mut self, from: &str, to: &str, bidirectional: bool) -> Result<()>;
    fn clog_node(&mut self, node: &str, duration_ns: u64, mode: ClogMode) -> Result<u64>;
    fn unclog(&mut self, node: Option<&str>) -> Result<()>;

    fn crash(&mut self, node: &str) -> Result<u32>;
    fn restart(&mut self, node: &str) -> Result<u32>;
    fn replace_node(&mut self, node: &str) -> Result<(u32, u32)>;
    fn pause(&mut self, node: &str) -> Result<()>;
    fn resume(&mut self, node: &str) -> Result<()>;
    fn step_clock(&mut self, node: &str, delta_ns: u64) -> Result<()>;
    fn set_clock_drift(&mut self, node: &str, drift_ppm: i32) -> Result<()>;
    fn set_disk_faults(&mut self, node: &str, cfg: DiskFaultConfig) -> Result<()>;
    fn stall_disk(&mut self, node: &str, duration_ns: u64) -> Result<u64>;
    fn unstall_disk(&mut self, node: &str) -> Result<()>;
    fn set_disk_error(
        &mut self,
        node: &str,
        io_error_ppm: u32,
        duration_ns: u64,
    ) -> Result<u64>;
    fn send_hid(&mut self, node: &str, events: Vec<HidEvent>) -> Result<()>;
    fn send_input(&mut self, node: &str, data: Vec<u8>) -> Result<()>;
    fn set_nemesis(&mut self, enabled: bool) -> Result<()>;
    fn set_buggify(&mut self, enabled: bool) -> Result<()>;

    fn status_json(&self) -> Result<Value>;
    fn coverage(&self) -> Result<BTreeMap<String, falsim_vmm::coverage::Coverage>> {
        bail!("coverage is not available during warm exploration")
    }
    fn probes(&self) -> Result<BTreeMap<String, u64>>;
    fn buggify_sites(&self) -> Result<BTreeMap<String, bool>>;
    fn net_events_json(&self, _since: usize, _limit: Option<usize>) -> Result<Value> {
        bail!("net-events is not recorded during warm exploration")
    }
    fn logs_json(
        &self,
        _node: &str,
        _stream: LogStream,
        _since: usize,
        _limit: Option<usize>,
    ) -> Result<Value> {
        bail!("logs are not recorded during warm exploration")
    }
    fn ps_json(&self, _node: &str, _step: Option<u64>, _all: bool) -> Result<Value> {
        bail!("ps is not recorded during warm exploration")
    }
    fn events_json(
        &self,
        _node: &str,
        _from: u64,
        _to: u64,
        _limit: Option<usize>,
    ) -> Result<Value> {
        bail!("events are not recorded during warm exploration")
    }
    fn cat_file(&mut self, _node: &str, _path: &str, _pid: Option<u32>) -> Result<Inspection> {
        bail!("cat is not available during warm exploration")
    }
    fn list_files(&mut self, _node: &str, _path: &str, _pid: Option<u32>) -> Result<FilesResult> {
        bail!("files is not available during warm exploration")
    }
    fn disk_stats(&self, node: &str) -> Result<Option<falsim_vmm::disk::DiskStats>>;
    fn signals_json(&self, since_seq: u64) -> Value;
    /// Parks the request. It is answered from the event feed.
    fn sim_feed_poll(
        &mut self,
        sig: &ControlSignal,
        since_seq: u64,
        wait_until_ns: Option<u64>,
        max_events: usize,
    );
    /// Accepts the observation. It is answered from the event feed.
    fn sim_observe(
        &mut self,
        sig: &ControlSignal,
        node: Option<&str>,
        key: String,
        value: Value,
        id: Option<String>,
    ) -> Result<()>;
    fn sim_ltl(&mut self, _src_node: usize, _body: &Value) -> Result<Value> {
        bail!("ltl reporting is not supported on this target")
    }
    fn record_guest_report(&mut self, _payload: Value) -> Result<()> {
        bail!("report is not collected during warm exploration")
    }
}

impl GuestControlTarget for ClusterSession {
    fn node_name_by_id(&self, id: u32) -> Option<String> {
        self.node_names().get(id as usize).cloned()
    }

    fn symbol_name_by_id(&self, id: u32) -> Option<String> {
        self.upfront_symbol_name(id).map(str::to_owned)
    }

    fn node_zones(&self) -> Result<Vec<(String, Option<String>)>> {
        let status = self.status()?;
        Ok(status
            .nodes
            .into_iter()
            .map(|n| (n.name, n.zone))
            .collect())
    }

    fn partition(&mut self, a: &[String], b: Option<&[String]>, symmetric: bool) -> Result<usize> {
        ClusterSession::partition(self, a, b, symmetric)
    }

    fn heal(&mut self, a: Option<&[String]>, b: Option<&[String]>) -> Result<()> {
        ClusterSession::heal(self, a, b)
    }

    fn set_link(
        &mut self,
        from: &str,
        to: &str,
        latency_ns: Option<u64>,
        jitter_ns: Option<u64>,
        drop_ppm: Option<u32>,
        duplicate_ppm: Option<u32>,
        bidirectional: bool,
    ) -> Result<()> {
        ClusterSession::set_link(
            self,
            from,
            to,
            latency_ns,
            jitter_ns,
            drop_ppm,
            duplicate_ppm,
            bidirectional,
        )
    }

    fn clog_link(
        &mut self,
        from: &str,
        to: &str,
        duration_ns: u64,
        bidirectional: bool,
    ) -> Result<u64> {
        ClusterSession::clog_link(self, from, to, duration_ns, bidirectional)
    }

    fn unclog_link(&mut self, from: &str, to: &str, bidirectional: bool) -> Result<()> {
        ClusterSession::unclog_link(self, from, to, bidirectional)
    }

    fn clog_node(&mut self, node: &str, duration_ns: u64, mode: ClogMode) -> Result<u64> {
        ClusterSession::clog_node(self, node, duration_ns, mode)
    }

    fn unclog(&mut self, node: Option<&str>) -> Result<()> {
        ClusterSession::unclog(self, node)
    }

    fn crash(&mut self, node: &str) -> Result<u32> {
        ClusterSession::crash(self, node)
    }

    fn restart(&mut self, node: &str) -> Result<u32> {
        ClusterSession::restart(self, node)
    }

    fn replace_node(&mut self, node: &str) -> Result<(u32, u32)> {
        ClusterSession::replace_node(self, node)
    }

    fn pause(&mut self, node: &str) -> Result<()> {
        ClusterSession::pause(self, node)
    }

    fn resume(&mut self, node: &str) -> Result<()> {
        ClusterSession::resume(self, node)
    }

    fn step_clock(&mut self, node: &str, delta_ns: u64) -> Result<()> {
        ClusterSession::step_clock(self, node, delta_ns)
    }

    fn set_clock_drift(&mut self, node: &str, drift_ppm: i32) -> Result<()> {
        ClusterSession::set_clock_drift(self, node, drift_ppm)
    }

    fn set_disk_faults(&mut self, node: &str, cfg: DiskFaultConfig) -> Result<()> {
        ClusterSession::set_disk_faults(self, node, cfg)
    }

    fn stall_disk(&mut self, node: &str, duration_ns: u64) -> Result<u64> {
        ClusterSession::stall_disk(self, node, duration_ns)
    }

    fn unstall_disk(&mut self, node: &str) -> Result<()> {
        ClusterSession::unstall_disk(self, node)
    }

    fn set_disk_error(
        &mut self,
        node: &str,
        io_error_ppm: u32,
        duration_ns: u64,
    ) -> Result<u64> {
        ClusterSession::set_disk_error(self, node, io_error_ppm, duration_ns)
    }

    fn send_hid(&mut self, node: &str, events: Vec<HidEvent>) -> Result<()> {
        ClusterSession::send_hid(self, node, events)
    }

    fn send_input(&mut self, node: &str, data: Vec<u8>) -> Result<()> {
        ClusterSession::send_input(self, node, data)
    }

    fn set_nemesis(&mut self, enabled: bool) -> Result<()> {
        ClusterSession::set_nemesis(self, enabled)
    }

    fn set_buggify(&mut self, enabled: bool) -> Result<()> {
        ClusterSession::set_buggify(self, enabled)
    }

    fn status_json(&self) -> Result<Value> {
        if self.is_explore_compat() {
            return self.explore_status_json();
        }
        let st = ClusterSession::status(self)?;
        Ok(serde_json::to_value(st).unwrap_or_else(|_| json!({})))
    }

    fn coverage(&self) -> Result<BTreeMap<String, falsim_vmm::coverage::Coverage>> {
        if self.is_explore_compat() {
            bail!("coverage is not available during warm exploration");
        }
        ClusterSession::coverage(self)
    }

    fn probes(&self) -> Result<BTreeMap<String, u64>> {
        ClusterSession::probes(self)
    }

    fn buggify_sites(&self) -> Result<BTreeMap<String, bool>> {
        ClusterSession::buggify_sites(self)
    }

    fn net_events_json(&self, since: usize, limit: Option<usize>) -> Result<Value> {
        if self.is_explore_compat() {
            bail!("net-events is not recorded during warm exploration");
        }
        let (events, next) = self.net_event_page(since, limit.unwrap_or(usize::MAX));
        Ok(json!({ "ok": true, "events": events, "next": next }))
    }

    fn logs_json(
        &self,
        node: &str,
        stream: LogStream,
        since: usize,
        limit: Option<usize>,
    ) -> Result<Value> {
        if self.is_explore_compat() {
            bail!("logs are not recorded during warm exploration");
        }
        let (mut lines, full_next) = self.logs(node, stream, since)?;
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
        Ok(json!({ "ok": true, "node": node, "lines": lines, "next": next }))
    }

    fn ps_json(&self, node: &str, step: Option<u64>, all: bool) -> Result<Value> {
        if self.is_explore_compat() {
            bail!("ps is not recorded during warm exploration");
        }
        let trace = self.node_trace(node)?;
        Ok(processes_json(&trace, step, all))
    }

    fn events_json(
        &self,
        node: &str,
        from: u64,
        to: u64,
        limit: Option<usize>,
    ) -> Result<Value> {
        if self.is_explore_compat() {
            bail!("events are not recorded during warm exploration");
        }
        let trace = self.node_trace(node)?;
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
        Ok(json!({ "ok": true, "node": node, "events": events }))
    }

    fn cat_file(&mut self, node: &str, path: &str, pid: Option<u32>) -> Result<Inspection> {
        if self.is_explore_compat() {
            bail!("cat is not available during warm exploration");
        }
        ClusterSession::cat_inspection_bounded(
            self,
            node,
            path,
            pid,
            MAX_GUEST_CAT_BYTES,
            MAX_GUEST_INSPECT_STEPS,
        )
    }

    fn list_files(&mut self, node: &str, path: &str, pid: Option<u32>) -> Result<FilesResult> {
        if self.is_explore_compat() {
            bail!("files is not available during warm exploration");
        }
        ClusterSession::files_bounded(
            self,
            node,
            path,
            pid,
            MAX_GUEST_FILES_BYTES,
            MAX_GUEST_INSPECT_STEPS,
        )
    }

    fn disk_stats(&self, node: &str) -> Result<Option<falsim_vmm::disk::DiskStats>> {
        ClusterSession::disk_stats(self, node)
    }

    fn signals_json(&self, since_seq: u64) -> Value {
        format_signals_json(self.raw_signals(), self.node_names(), since_seq)
    }

    fn sim_feed_poll(
        &mut self,
        sig: &ControlSignal,
        since_seq: u64,
        wait_until_ns: Option<u64>,
        max_events: usize,
    ) {
        ClusterSession::sim_feed_poll(self, sig, since_seq, wait_until_ns, max_events);
    }

    fn sim_observe(
        &mut self,
        sig: &ControlSignal,
        node: Option<&str>,
        key: String,
        value: Value,
        id: Option<String>,
    ) -> Result<()> {
        ClusterSession::sim_observe(self, sig, node, key, value, id)
    }

    fn sim_ltl(&mut self, src_node: usize, body: &Value) -> Result<Value> {
        ClusterSession::sim_ltl(self, src_node, body)
    }

    fn record_guest_report(&mut self, payload: Value) -> Result<()> {
        if self.is_explore_compat() {
            bail!("report is not collected during warm exploration");
        }
        ClusterSession::record_guest_report(self, payload);
        Ok(())
    }
}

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

pub(crate) fn is_audit(sig: &ControlSignal) -> bool {
    is_internal_guest_control_signal(sig) && extract_guest_control_op(&sig.name) == "audit"
}

pub(crate) fn is_audit_return(sig: &ControlSignal) -> bool {
    is_internal_guest_control_signal(sig) && extract_guest_control_op(&sig.name) == "audit-return"
}

pub(crate) fn is_intervention(sig: &ControlSignal) -> bool {
    is_internal_guest_control_signal(sig) && extract_guest_control_op(&sig.name) == "intervention"
}

pub(crate) fn is_alternatives(sig: &ControlSignal) -> bool {
    is_internal_guest_control_signal(sig)
        && extract_guest_control_op(&sig.name) == "explore-alternatives"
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

fn resolve_node_arg<T: GuestControlTarget>(
    session: &T,
    body: &Value,
    name_key: &str,
    id_key: &str,
) -> std::result::Result<String, (u16, Value)> {
    if let Some(id_val) = body.get(id_key)
        && !id_val.is_null()
    {
        let Some(id_u64) = id_val.as_u64().and_then(|v| u32::try_from(v).ok()) else {
            return Err((
                400,
                json!({ "ok": false, "error": format!("field {id_key:?} must be an unsigned 32-bit node id") }),
            ));
        };
        return session.node_name_by_id(id_u64).ok_or_else(|| {
            (
                400,
                json!({ "ok": false, "error": format!("unknown node id {id_u64} in field {id_key:?}") }),
            )
        });
    }
    required_string(body, name_key)
}

fn resolve_optional_node_arg<T: GuestControlTarget>(
    session: &T,
    body: &Value,
    name_key: &str,
    id_key: &str,
) -> std::result::Result<Option<String>, (u16, Value)> {
    if let Some(id_val) = body.get(id_key)
        && !id_val.is_null()
    {
        let Some(id_u64) = id_val.as_u64().and_then(|v| u32::try_from(v).ok()) else {
            return Err((
                400,
                json!({ "ok": false, "error": format!("field {id_key:?} must be an unsigned 32-bit node id") }),
            ));
        };
        return session
            .node_name_by_id(id_u64)
            .map(Some)
            .ok_or_else(|| {
                (
                    400,
                    json!({ "ok": false, "error": format!("unknown node id {id_u64} in field {id_key:?}") }),
                )
            });
    }
    Ok(body.get(name_key).and_then(Value::as_str).map(str::to_owned))
}

fn resolve_optional_node_list<T: GuestControlTarget>(
    session: &T,
    body: &Value,
    names_key: &str,
    ids_key: &str,
) -> std::result::Result<Option<Vec<String>>, (u16, Value)> {
    if let Some(val) = body.get(ids_key)
        && !val.is_null()
    {
        let arr = val.as_array().ok_or_else(|| {
            (
                400,
                json!({ "ok": false, "error": format!("field {ids_key:?} must be an array of node ids") }),
            )
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(id) = item.as_u64().and_then(|v| u32::try_from(v).ok()) else {
                return Err((
                    400,
                    json!({ "ok": false, "error": format!("field {ids_key:?} entries must be unsigned 32-bit node ids") }),
                ));
            };
            let name = session.node_name_by_id(id).ok_or_else(|| {
                (
                    400,
                    json!({ "ok": false, "error": format!("unknown node id {id} in field {ids_key:?}") }),
                )
            })?;
            out.push(name);
        }
        return Ok(Some(out));
    }
    optional_string_vec(body, names_key)
}

fn resolve_symbol_arg<T: GuestControlTarget>(
    session: &T,
    body: &Value,
    name_key: &str,
    id_key: &str,
) -> std::result::Result<String, (u16, Value)> {
    if let Some(id_val) = body.get(id_key)
        && !id_val.is_null()
    {
        let Some(id) = id_val.as_u64().and_then(|v| u32::try_from(v).ok()) else {
            return Err((
                400,
                json!({ "ok": false, "error": format!("field {id_key:?} must be an unsigned 32-bit symbol id") }),
            ));
        };
        return session.symbol_name_by_id(id).ok_or_else(|| {
            (
                400,
                json!({ "ok": false, "error": format!("unknown symbol id {id} in field {id_key:?}") }),
            )
        });
    }
    required_string(body, name_key)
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

fn optional_pid(body: &Value) -> std::result::Result<Option<u32>, (u16, Value)> {
    let Some(val) = body.get("pid") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(pid_u64) = val.as_u64() else {
        return Err((
            400,
            json!({ "ok": false, "error": "field \"pid\" must be a positive integer in 1..=2147483647" }),
        ));
    };
    if pid_u64 == 0 || pid_u64 > i32::MAX as u64 {
        return Err((
            400,
            json!({ "ok": false, "error": format!("field \"pid\" ({pid_u64}) must be in 1..={}", i32::MAX) }),
        ));
    }
    Ok(Some(pid_u64 as u32))
}

fn err_resp(err: anyhow::Error) -> (u16, Value) {
    (400, json!({ "ok": false, "error": format!("{err:#}") }))
}

/// Dispatches one `http://falsim/sim/<op>` guest control request
/// against `session`, returning `Some(response)` when ready immediately or
/// `None` when the request was parked (for example a `POST /sim/feed` waiter
/// waiting for new events or a virtual-time deadline).
pub(crate) fn dispatch_guest_control(
    session: &mut ClusterSession,
    sig: &ControlSignal,
) -> Option<GuestControlResponse> {
    dispatch_guest_control_on(session, sig)
}

/// Dispatches one `http://falsim/sim/<op>` guest control request against any
/// [`GuestControlTarget`] (`ClusterSession` or `WarmCluster`).
pub(crate) fn dispatch_guest_control_on<T: GuestControlTarget>(
    session: &mut T,
    sig: &ControlSignal,
) -> Option<GuestControlResponse> {
    let op = extract_guest_control_op(&sig.name);
    let body = match parse_body_object(&sig.payload) {
        Ok(v) => v,
        Err((status, val)) => return Some(GuestControlResponse::json(status, val)),
    };

    if op == "feed" {
        let since_seq = body.get("since_seq").and_then(Value::as_u64).unwrap_or(0);
        let wait_until_ns = body.get("wait_until_ns").and_then(Value::as_u64);
        let max_events = body
            .get("max_events")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(crate::guest_ltl::DEFAULT_MAX_EVENTS_BATCH);
        session.sim_feed_poll(sig, since_seq, wait_until_ns, max_events);
        return None;
    }

    if op == "observe" {
        let node = match resolve_optional_node_arg(session, &body, "node", "node_id") {
            Ok(v) => v,
            Err((status, val)) => return Some(GuestControlResponse::json(status, val)),
        };
        let key = match resolve_symbol_arg(session, &body, "key", "key_id") {
            Ok(v) => v,
            Err((status, val)) => return Some(GuestControlResponse::json(status, val)),
        };
        let value = body.get("value").cloned().unwrap_or(Value::Null);
        let limit = crate::guest_ltl::MAX_VALUE_DEPTH;
        if !crate::guest_ltl::fits_depth(&value, limit) {
            let error = format!("field \"value\" nests deeper than {limit} levels");
            return Some(GuestControlResponse::json(
                400,
                json!({ "ok": false, "error": error }),
            ));
        }
        let id = body.get("id").and_then(Value::as_str).map(str::to_string);
        return session
            .sim_observe(sig, node.as_deref(), key, value, id)
            .err()
            .map(|e| {
                let (status, val) = err_resp(e);
                GuestControlResponse::json(status, val)
            });
    }

    if op == "ltl" {
        return Some(match session.sim_ltl(sig.node, &body) {
            Ok(val) => GuestControlResponse::json(200, val),
            Err(e) => {
                let (status, val) = err_resp(e);
                GuestControlResponse::json(status, val)
            }
        });
    }

    if op == "cat" {
        let node = match resolve_node_arg(session, &body, "node", "node_id") {
            Ok(v) => v,
            Err((status, val)) => return Some(GuestControlResponse::json(status, val)),
        };
        let path = match required_string(&body, "path") {
            Ok(v) => v,
            Err((status, val)) => return Some(GuestControlResponse::json(status, val)),
        };
        let pid = match optional_pid(&body) {
            Ok(p) => p,
            Err((status, val)) => return Some(GuestControlResponse::json(status, val)),
        };
        return Some(match session.cat_file(&node, &path, pid) {
            Ok(Inspection::Contents(bytes)) => GuestControlResponse::bytes(200, bytes),
            Ok(Inspection::NotFound(msg)) => {
                GuestControlResponse::json(404, json!({ "ok": false, "error": msg }))
            }
            Ok(Inspection::Failed(msg)) => {
                GuestControlResponse::json(400, json!({ "ok": false, "error": msg }))
            }
            Err(e) => {
                let (status, val) = err_resp(e);
                GuestControlResponse::json(status, val)
            }
        });
    }

    let (status, val) = dispatch_guest_control_json(session, op, body);
    Some(GuestControlResponse::json(status, val))
}

fn dispatch_guest_control_json<T: GuestControlTarget>(
    session: &mut T,
    op: &str,
    body: Value,
) -> (u16, Value) {

    match op {
        "audit" | "audit-return" => (
            409,
            json!({"error":"audits require a guided driver after setup"}),
        ),
        "intervention" => (
            409,
            json!({"error":"interventions require guided exploration after setup"}),
        ),
        "explore-alternatives" => (
            409,
            json!({"ok": false, "error": "explore-alternatives requires a guided branch after warmup"}),
        ),
        // --- Network control ---
        "partition" => {
            let a = match resolve_optional_node_list(session, &body, "a", "a_ids") {
                Ok(Some(v)) if !v.is_empty() => v,
                Ok(_) => {
                    return (
                        400,
                        json!({ "ok": false, "error": "partition requires non-empty `a` or `a_ids` node list" }),
                    );
                }
                Err(e) => return e,
            };
            let b = match resolve_optional_node_list(session, &body, "b", "b_ids") {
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
            let a = match resolve_optional_node_list(session, &body, "a", "a_ids") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let b = match resolve_optional_node_list(session, &body, "b", "b_ids") {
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
            let node_zones = match session.node_zones() {
                Ok(zs) => zs,
                Err(e) => return err_resp(e),
            };
            let mut isolated = Vec::new();
            let mut peers = Vec::new();
            for (name, node_zone) in node_zones {
                if node_zone.as_deref() == Some(zone.as_str()) {
                    isolated.push(name);
                } else {
                    peers.push(name);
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
            let from = match resolve_node_arg(session, &body, "from", "from_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let to = match resolve_node_arg(session, &body, "to", "to_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let latency_ns =
                duration_ns_field(&body, "latency_ns", "latency_ms", Some("latency_us"));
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
            let from = match resolve_node_arg(session, &body, "from", "from_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let to = match resolve_node_arg(session, &body, "to", "to_id") {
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
            let from = match resolve_node_arg(session, &body, "from", "from_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let to = match resolve_node_arg(session, &body, "to", "to_id") {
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
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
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
            let node = match resolve_optional_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.unclog(node.as_deref()) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => err_resp(e),
            }
        }

        // --- Node & fault control ---
        "crash" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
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
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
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
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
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
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.pause(&node) {
                Ok(()) => (200, json!({ "ok": true, "node": node })),
                Err(e) => err_resp(e),
            }
        }
        "resume" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.resume(&node) {
                Ok(()) => (200, json!({ "ok": true, "node": node })),
                Err(e) => err_resp(e),
            }
        }
        "step-clock" | "step_clock" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(delta_ns) = duration_ns_field(&body, "delta_ns", "delta_ms", Some("delta_us"))
            else {
                return (
                    400,
                    json!({ "ok": false, "error": "step_clock requires delta_ns, delta_us, or delta_ms" }),
                );
            };
            match session.step_clock(&node, delta_ns) {
                Ok(()) => (
                    200,
                    json!({ "ok": true, "node": node, "delta_ns": delta_ns }),
                ),
                Err(e) => err_resp(e),
            }
        }
        "set-clock-drift" | "set_clock_drift" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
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
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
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
        "stall-disk" | "stall_disk" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(duration_ns) =
                duration_ns_field(&body, "duration_ns", "duration_ms", Some("duration_us"))
            else {
                return (
                    400,
                    json!({ "ok": false, "error": "stall_disk requires duration_ns, duration_us, or duration_ms" }),
                );
            };
            match session.stall_disk(&node, duration_ns) {
                Ok(until_ns) => (200, json!({ "ok": true, "node": node, "until_ns": until_ns })),
                Err(e) => err_resp(e),
            }
        }
        "unstall-disk" | "unstall_disk" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.unstall_disk(&node) {
                Ok(()) => (200, json!({ "ok": true, "node": node })),
                Err(e) => err_resp(e),
            }
        }
        "set-disk-error" | "set_disk_error" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(ppm_u64) = body.get("io_error_ppm").and_then(Value::as_u64) else {
                return (
                    400,
                    json!({ "ok": false, "error": "set_disk_error requires integer `io_error_ppm` in 0..=1_000_000" }),
                );
            };
            if ppm_u64 > 1_000_000 {
                return (
                    400,
                    json!({ "ok": false, "error": "io_error_ppm must be in 0..=1_000_000" }),
                );
            }
            let io_error_ppm = ppm_u64 as u32;
            let duration_ns =
                duration_ns_field(&body, "duration_ns", "duration_ms", Some("duration_us"))
                    .unwrap_or(0);
            if io_error_ppm > 0 && duration_ns == 0 {
                return (
                    400,
                    json!({ "ok": false, "error": "set_disk_error with io_error_ppm > 0 requires duration_ns, duration_us, or duration_ms" }),
                );
            }
            match session.set_disk_error(&node, io_error_ppm, duration_ns) {
                Ok(until_ns) => (
                    200,
                    json!({
                        "ok": true,
                        "node": node,
                        "io_error_ppm": io_error_ppm,
                        "until_ns": until_ns,
                    }),
                ),
                Err(e) => err_resp(e),
            }
        }
        "hid" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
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
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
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
        "status" => match session.status_json() {
            Ok(val) => (200, val),
            Err(e) => err_resp(e),
        },
        "coverage" => {
            let node = match resolve_optional_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session
                .coverage()
                .and_then(|cov| coverage_json(cov, node.as_deref()))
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
            let limit = body
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            match session.net_events_json(since, limit) {
                Ok(val) => (200, val),
                Err(e) => err_resp(e),
            }
        }
        "logs" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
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
            let limit = body
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            match session.logs_json(&node, stream, since, limit) {
                Ok(val) => (200, val),
                Err(e) => err_resp(e),
            }
        }
        "ps" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let step = body.get("step").and_then(Value::as_u64);
            let all = body.get("all").and_then(Value::as_bool).unwrap_or(false);
            match session.ps_json(&node, step, all) {
                Ok(val) => (200, val),
                Err(e) => err_resp(e),
            }
        }
        "events" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let from = body.get("from_step").and_then(Value::as_u64).unwrap_or(0);
            let to = body
                .get("to_step")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX);
            let limit = body
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            match session.events_json(&node, from, to, limit) {
                Ok(val) => (200, val),
                Err(e) => err_resp(e),
            }
        }
        "files" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let path = match required_string(&body, "path") {
                Ok(v) => v,
                Err(e) => return e,
            };
            let pid = match optional_pid(&body) {
                Ok(p) => p,
                Err(e) => return e,
            };
            match session.list_files(&node, &path, pid) {
                Ok(res) => (
                    200,
                    json!({
                        "ok": true,
                        "node": node,
                        "path": path,
                        "found": res.found,
                        "entries": res.entries,
                        "error": res.error,
                    }),
                ),
                Err(e) => err_resp(e),
            }
        }
        "disk-stats" | "disk_stats" => {
            let node = match resolve_node_arg(session, &body, "node", "node_id") {
                Ok(v) => v,
                Err(e) => return e,
            };
            match session.disk_stats(&node) {
                Ok(stats) => (
                    200,
                    json!({ "ok": true, "node": node, "stats": guest_disk_stats_json(stats) }),
                ),
                Err(e) => err_resp(e),
            }
        }
        "signals" => {
            let since_seq = body.get("since_seq").and_then(Value::as_u64).unwrap_or(0);
            (200, session.signals_json(since_seq))
        }
        "report" => {
            let payload = body.get("data").cloned().unwrap_or(body);
            match session.record_guest_report(payload) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => err_resp(e),
            }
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
    /// Whether `run_fork_tree` / `try_run_fork_tree_for_spec` writes
    /// `FALSIM_RESULT_FILE` immediately on completion. Callers that run
    /// post-execution checks (such as `falsim test --verify-replay`) set this
    /// to `false` and call [`publish_fork_tree_result_file`] once verified.
    pub publish_result_file: bool,
    /// When `true`, forces on-disk recording even if
    /// `FALSIM_SKIP_RECORD_IF_PASSED` is set in the environment.
    pub force_record: bool,
}

impl Default for ForkRunOptions {
    fn default() -> Self {
        Self {
            cache_key: None,
            branches_override: None,
            max_workers: None,
            max_depth: DEFAULT_MAX_FORK_DEPTH,
            timeout_ns: None,
            wall_timeout: None,
            keyframes: Keyframes::Take,
            echo: false,
            publish_result_file: true,
            force_record: false,
        }
    }
}

pub use falsim_trace::cluster::ForkBranchResult;
/// The server retains the local root recording alongside the wire report.
pub type ForkRunReport = falsim_trace::cluster::ForkRunReport<crate::cluster::ClusterRun>;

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    passes: Vec<Option<passes::Pass>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    startup: Option<crate::cluster_session::startup::Prefixes>,
    node: String,
    #[serde(default = "default_fork_barrier_name")]
    barrier_name: String,
    name: Option<String>,
    branches: Vec<Value>,
    max_workers: Option<usize>,
    #[serde(default)]
    reports: Vec<Value>,
}

pub(crate) fn cached_prefixes(request: &str) -> Option<crate::cluster_session::startup::Prefixes> {
    serde_json::from_str::<CachedForkMeta>(request)
        .ok()?
        .startup
}

pub(crate) fn startup_ids(request: &str) -> Result<Vec<i64>> {
    let meta: CachedForkMeta = serde_json::from_str(request)?;
    Ok(meta
        .startup
        .map(|prefixes| prefixes.snapshot_ids())
        .unwrap_or_default())
}

fn default_fork_barrier_name() -> String {
    GUEST_FORK_BARRIER_NAME.to_string()
}

struct WorkerSemaphore {
    /// Tree-wide cap on extra spawned helper OS threads so deep nested forks
    /// fall back to inline execution on their caller thread instead of spawning
    /// unbounded waiting threads.
    extra_threads: Mutex<usize>,
    time_callbacks: bool,
}

impl WorkerSemaphore {
    fn new(permits: usize) -> Arc<Self> {
        let cap = permits.max(1);
        Arc::new(Self {
            extra_threads: Mutex::new(cap.saturating_sub(1)),
            time_callbacks: std::env::var_os("FALSIM_BENCH_CALLBACKS").is_some(),
        })
    }

    fn reserve_extra_threads(self: &Arc<Self>, wanted: usize) -> ThreadReservation {
        let mut avail = self.extra_threads.lock().unwrap_or_else(|e| e.into_inner());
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

/// The calling thread is already budgeted. Nested batches borrow only spare
/// threads, so even a single worker can run arbitrarily nested callbacks.
/// Each worker gets its own state. The last argument tells it whether it
/// might receive another item after this one.
fn parallel_map<T: Send, S: Default>(
    sem: &Arc<WorkerSemaphore>,
    total: usize,
    workers: usize,
    f: impl Fn(usize, &mut S, bool) -> T + Sync,
) -> Vec<T> {
    let extra = sem.reserve_extra_threads(workers.min(total).saturating_sub(1));
    let active = extra.count + 1;
    // Reserve the first item for each worker. A batch that fits entirely
    // on the available workers can skip checkpointing every child.
    let next = AtomicUsize::new(active);
    let slots: Vec<_> = (0..total).map(|_| Mutex::new(None)).collect();
    let run = |mut i: usize| {
        // Keep each worker's state on its own thread and only for this batch.
        let mut state = S::default();
        while let Some(slot) = slots.get(i) {
            let more = active < total && i + 1 < total;
            *slot.lock().expect("exclusive result slot") = Some(f(i, &mut state, more));
            i = next.fetch_add(1, Ordering::Relaxed);
        }
    };
    std::thread::scope(|scope| {
        for i in 1..active {
            scope.spawn(move || run(i));
        }
        run(0);
    });
    slots
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .expect("worker completed")
                .expect("one result per index")
        })
        .collect()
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
/// when a forked tree or test suite runs under `falsim check -- <script>`,
/// avoiding concurrent overwrites by individual fork leaves and propagating
/// write failures so missing result files can never masquerade as a pass.
pub fn publish_fork_tree_result_file(report: &ForkRunReport) -> Result<()> {
    let Ok(result_file) = std::env::var("FALSIM_RESULT_FILE") else {
        return Ok(());
    };
    if result_file.is_empty() {
        return Ok(());
    }
    let passed = report.verdict == "passed" && report.failed_leaves == 0;
    let rep_leaf = if !passed {
        first_leaf_matching(&report.branches, true)
    } else {
        first_leaf_matching(&report.branches, false)
    };
    let (id, cluster_ns, recorded, tx_frames, dropped_frames) = if let Some(leaf) = rep_leaf {
        (
            leaf.cluster_id.as_deref().unwrap_or(""),
            leaf.cluster_ns,
            leaf.recorded && leaf.cluster_id.is_some(),
            leaf.tx_frames,
            leaf.dropped_frames,
        )
    } else if let Some(run) = report.root_run.as_ref() {
        let outcome = run.manifest.outcome.as_ref();
        let was_recorded = run.manifest.trace_hash.is_some();
        (
            run.manifest.id.as_str(),
            outcome.map_or(0, |o| o.cluster_ns),
            was_recorded,
            outcome.map_or(0, |o| o.tx_frames),
            outcome.map_or(0, |o| o.dropped_frames),
        )
    } else {
        (
            report.root_cluster_id.as_deref().unwrap_or(""),
            0,
            false,
            0,
            0,
        )
    };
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

/// Checks whether a host-cached fork tree exists and, if valid, runs all child
/// branches directly from that tree's shared `falsim.sqlite` + `chunks/` store
/// without booting the root cluster or copying any pre-fork pages.
/// Returns `Ok(None)` on cache miss or stale cache.
pub fn try_run_fork_tree_from_cache(
    home: &Home,
    opts: &ForkRunOptions,
) -> Result<Option<ForkRunReport>> {
    try_run_fork_tree_for_spec(home, opts, None)
}

/// A source edit invalidates a named fork snapshot even when the user
/// chooses to keep the cache key and application image.
pub fn try_run_fork_tree_for_spec(
    home: &Home,
    opts: &ForkRunOptions,
    inputs: Option<(&falsim_trace::cluster::ClusterSpecFile, &Path)>,
) -> Result<Option<ForkRunReport>> {
    try_run_cached_tree(home, opts, inputs, None)
}

/// Use the same resolved boot artifacts for the cache probe and a fresh boot.
pub fn try_run_fork_tree_for_guest(
    home: &Home,
    opts: &ForkRunOptions,
    guest: &crate::Guest,
    spec: &falsim_trace::cluster::ClusterSpecFile,
    base: &Path,
) -> Result<Option<ForkRunReport>> {
    try_run_cached_tree(home, opts, Some((spec, base)), Some(guest))
}

fn try_run_cached_tree(
    home: &Home,
    opts: &ForkRunOptions,
    inputs: Option<(&falsim_trace::cluster::ClusterSpecFile, &Path)>,
    guest: Option<&crate::Guest>,
) -> Result<Option<ForkRunReport>> {
    if let Some(over) = &opts.branches_override
        && over.is_empty()
    {
        bail!("branches_override must not be empty");
    }
    let (Some(key), Some(tree_dir)) = (opts.cache_key.as_deref(), home.entry_dir()) else {
        return Ok(None);
    };
    let read_lease = crate::cluster_session::entry_lease(home, tree_dir)?;
    let db_path = crate::session_db::cluster_db_path(tree_dir);
    if !db_path.try_exists()? {
        return Ok(None);
    }
    let mut db = crate::session_db::SessionDb::open_readonly(&db_path)?;
    let Some((snap_id, Some(request))) = db.cached_snapshot("fork", key)? else {
        return Ok(None);
    };
    let Ok(meta) = serde_json::from_str::<CachedForkMeta>(&request) else {
        return Ok(None);
    };
    let tree_dir = tree_dir.to_owned();
    let branches = opts
        .branches_override
        .clone()
        .unwrap_or_else(|| meta.branches.clone());
    if branches.is_empty() {
        return Ok(None);
    }

    let Some(snapshot) = crate::cluster_session::decode_cached_tree_snapshot(&mut db, snap_id)?
    else {
        return Ok(None);
    };
    if let Some((spec, base)) = inputs
        && !crate::cluster::sources_match(home, spec, base, &snapshot.manifest)?
    {
        return Ok(None);
    }
    if snapshot
        .manifest
        .nodes
        .iter()
        .any(|n| n.spec.job.sources.is_some())
    {
        let Some(guest) = guest.cloned().or_else(|| crate::Guest::from_env().ok()) else {
            return Ok(None);
        };
        // Restore opens the recorded paths. A different selection must go
        // through preparation even if the old files still exist.
        if snapshot
            .manifest
            .nodes
            .iter()
            .any(|node| node.spec.kernel != guest.kernel || node.spec.initrd != guest.initrd)
            || !crate::cluster_session::startup::boot_matches(&snapshot.manifest)?
        {
            return Ok(None);
        }
    }
    let hits = passes::lookup(&mut db, home, inputs, &snapshot, opts, &meta)?;
    drop(db);
    let decoded = Arc::new(snapshot);

    // Derive the exact same guest-visible cluster name for branch 0 as a cold
    // run so warm cache hits are bit-for-bit identical in `sim.status().name`.
    let first_name = derive_branch_run_name(meta.name.as_deref(), 0, &branches[0]);
    let probe = if hits.first().is_some_and(Option::is_some) {
        None
    } else {
        Some(ClusterSession::start_fork_child(
            home, &tree_dir, snap_id, &decoded, first_name, opts,
        )?)
    };

    let t0 = Instant::now();
    let host_parallel = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4);
    let tree_budget = opts.max_workers.unwrap_or(host_parallel).max(1);
    let sem = WorkerSemaphore::new(tree_budget);
    let results_res = fan_out_fork_children(
        home,
        &tree_dir,
        snap_id,
        &decoded,
        &meta.node,
        &meta.barrier_name,
        &branches,
        meta.name.as_deref(),
        1,
        meta.max_workers,
        opts,
        &sem,
        probe,
        &hits,
    );
    drop(read_lease);
    let results = results_res?;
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
    let report = ForkRunReport {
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
        reports: meta.reports,
        branches: results,
        root_run: None,
    };
    if opts.publish_result_file {
        publish_fork_tree_result_file(&report)?;
    }
    Ok(Some(report))
}

/// Runs `session` until completion, automatically servicing all guest
/// `/sim/*` control calls and expanding any `POST http://falsim/fork` calls
/// (including nested forks) across parallel CoW child clusters.
pub fn run_fork_tree(session: ClusterSession, opts: &ForkRunOptions) -> Result<ForkRunReport> {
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
    let sem = WorkerSemaphore::new(
        opts.max_workers
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, usize::from)),
    );
    let outcome = {
        let session = session_slot
            .as_mut()
            .context("no active cluster session for run_fork_tree")?;
        let virtual_deadline = opts
            .timeout_ns
            .map(|d| session.cluster_ns().saturating_add(d));
        let wall_deadline = opts.wall_timeout.map(|d| Instant::now() + d);
        if let Some(key) = &opts.cache_key {
            session.begin_startup(key, virtual_deadline, wall_deadline)?;
        }
        run_until_exit_or_fork(session, virtual_deadline, wall_deadline, opts, &sem, 0)?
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
                if !opts.publish_result_file {
                    session.set_suppress_result_file(true);
                }
                if opts.force_record {
                    session.set_force_record(true);
                }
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
                total_leaves: 1,
                passed_leaves: passed,
                failed_leaves: 1 - passed,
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
            let (tree_dir, tree_dir_name, snap_id, decoded, prefix_reports, home) = {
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
                    persisted.0,
                    persisted.1,
                    persisted.2,
                    persisted.3,
                    prefix_reports,
                    session.home().clone(),
                )
            };
            let tree_lease = crate::cluster_session::lock_cluster_read(&home, &tree_dir_name)?;
            let branches = opts
                .branches_override
                .clone()
                .unwrap_or_else(|| req.branches.clone());
            // The root is at the exact barrier just published. Hand its live
            // workers to the first child when they can be checkpointed.
            let first = session_slot.take().and_then(|session| {
                let name = derive_branch_run_name(req.name.as_deref(), 0, &branches[0]);
                session.into_fork_child(snap_id, &decoded, name, opts)
            });

            let children_res = fan_out_fork_children(
                &home,
                &tree_dir,
                snap_id,
                &decoded,
                &node_name,
                &sig.name,
                &branches,
                req.name.as_deref(),
                1,
                req.max_workers,
                opts,
                &sem,
                first,
                &[],
            );
            drop(tree_lease);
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
            let report = ForkRunReport {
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
                reports: prefix_reports,
                branches: results,
                root_run: None,
            };
            if opts.publish_result_file {
                publish_fork_tree_result_file(&report)?;
            }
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
        session.reply_to_guest(
            &extra.name,
            extra.node,
            409,
            json!({
                "ok": false,
                "error": "concurrent fork already in progress; serialize fork calls",
            }),
        )?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ForkMessage {
    Branches(GuestForkRequest),
    Callbacks { callbacks: usize },
    Return { result: String },
}

struct ForkContext<'a> {
    opts: &'a ForkRunOptions,
    sem: &'a Arc<WorkerSemaphore>,
    depth: usize,
    virtual_deadline: Option<u64>,
    wall_deadline: Option<Instant>,
}

enum CallbackOutcome {
    Returned(String),
    GuestError(String),
    WallTimeout,
    Aborted,
}

enum CallbackBatch {
    Completed(Value),
    WallTimeout,
}

enum ForkHandle {
    Continue,
    Branches(GuestForkRequest),
    Return(String),
    WallTimeout,
}

impl ForkContext<'_> {
    /// Keep the parent stopped at the request until every sibling returns.
    /// Only the ordered response enters the parent's replay log.
    fn callbacks(
        &self,
        session: &mut ClusterSession,
        sig: &ControlSignal,
        count: usize,
    ) -> Result<CallbackBatch> {
        if self.wall_deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(CallbackBatch::WallTimeout);
        }
        // Host diagnostics only. The simulated response never contains wall time.
        let start = self.sem.time_callbacks.then(Instant::now);
        let snapshot = session.callback_snapshot()?;
        let home = session.home().clone();
        let tree = session.tree_dir().to_owned();
        let abort = AtomicBool::new(false);
        let run = |index,
                   worker: &mut Option<ClusterSession>,
                   more: bool|
         -> Result<CallbackOutcome> {
            if abort.load(Ordering::Acquire) {
                return Ok(CallbackOutcome::Aborted);
            }
            if self.wall_deadline.is_some_and(|d| Instant::now() >= d) {
                return Ok(CallbackOutcome::WallTimeout);
            }

            // A checkpoint belongs to one disposable child, before it receives
            // any index. Rewinding restores the switch, disks and recorder too.
            const BASE: &str = "callback";
            let child = if let Some(child) = worker {
                child.rewind(BASE, None)?;
                child
            } else {
                let mut child = ClusterSession::start_from_tree_snapshot(
                    home.clone(),
                    tree.clone(),
                    None,
                    &snapshot,
                    None,
                    Keyframes::Skip,
                    false,
                )?;
                if more {
                    child.checkpoint(Some(BASE.into()))?;
                }
                worker.insert(child)
            };
            child.reply_to_guest(&sig.name, sig.node, 200, json!({"index": index}))?;
            let nested = ForkContext {
                depth: self.depth + 1,
                ..*self
            };
            loop {
                if abort.load(Ordering::Acquire) {
                    return Ok(CallbackOutcome::Aborted);
                }
                match child.wait_exit_or_fork_until(self.virtual_deadline, self.wall_deadline)? {
                    crate::cluster_session::WaitExitOrFork::Fork(request) => {
                        match nested.handle(child, &request, Some(sig.node))? {
                            ForkHandle::Return(result) => {
                                return Ok(CallbackOutcome::Returned(result));
                            }
                            ForkHandle::Continue => continue,
                            ForkHandle::WallTimeout => return Ok(CallbackOutcome::WallTimeout),
                            ForkHandle::Branches(_) => unreachable!(),
                        }
                    }
                    crate::cluster_session::WaitExitOrFork::Exited(_) => {
                        if child.last_stop() == ClusterStop::TimedOut {
                            return Ok(CallbackOutcome::WallTimeout);
                        }
                        return Ok(CallbackOutcome::GuestError(
                            "fork child stopped before returning a result".into(),
                        ));
                    }
                }
            }
        };
        let outcomes = parallel_map(self.sem, count, count, |i, worker, more| {
            let child = self.sem.time_callbacks.then(Instant::now);
            let outcome = run(i, worker, more);
            if matches!(outcome, Err(_) | Ok(CallbackOutcome::WallTimeout)) {
                abort.store(true, Ordering::Release);
            }
            if let Some(t) = child {
                eprintln!(
                    "falsim-bench child {} {}",
                    self.depth,
                    t.elapsed().as_nanos()
                );
            }
            outcome
        });
        if let Some(t) = start {
            eprintln!(
                "falsim-bench batch {} {}",
                self.depth,
                t.elapsed().as_nanos()
            );
        }
        let mut results = Vec::with_capacity(outcomes.len());
        let mut timed_out = false;
        for outcome in outcomes {
            match outcome? {
                CallbackOutcome::Returned(result) => results.push(json!({"result": result})),
                CallbackOutcome::GuestError(error) => results.push(json!({"error": error})),
                CallbackOutcome::WallTimeout | CallbackOutcome::Aborted => timed_out = true,
            }
        }
        if timed_out {
            return Ok(CallbackBatch::WallTimeout);
        }
        Ok(CallbackBatch::Completed(json!({"results": results})))
    }

    fn handle(
        &self,
        session: &mut ClusterSession,
        sig: &ControlSignal,
        caller: Option<usize>,
    ) -> Result<ForkHandle> {
        let msg = serde_json::from_str::<ForkMessage>(&sig.payload);
        let error = match msg {
            Ok(ForkMessage::Return { result }) if caller == Some(sig.node) => {
                return Ok(ForkHandle::Return(result));
            }
            Ok(ForkMessage::Return { .. }) => "unexpected callback result".into(),
            Ok(ForkMessage::Branches(_)) if caller.is_some() => {
                "a callback cannot replace its parent with branches".into()
            }
            Ok(ForkMessage::Branches(req))
                if !req.branches.is_empty() && req.branches.len() <= MAX_BRANCHES_PER_FORK =>
            {
                reject_overlapping_forks(session)?;
                return Ok(ForkHandle::Branches(req));
            }
            Ok(ForkMessage::Callbacks { callbacks: count })
                if (1..=MAX_BRANCHES_PER_FORK).contains(&count) =>
            {
                if self.depth >= self.opts.max_depth {
                    format!("nested fork depth limit ({}) exceeded", self.opts.max_depth)
                } else {
                    if self.wall_deadline.is_some_and(|d| Instant::now() >= d) {
                        session.push_front_pending_fork(sig.clone());
                        session.set_last_stop(ClusterStop::TimedOut);
                        return Ok(ForkHandle::WallTimeout);
                    }
                    reject_overlapping_forks(session)?;
                    match self.callbacks(session, sig, count) {
                        Ok(CallbackBatch::Completed(body)) => {
                            session.reply_to_guest(&sig.name, sig.node, 200, body)?;
                            return Ok(ForkHandle::Continue);
                        }
                        Ok(CallbackBatch::WallTimeout) => {
                            session.push_front_pending_fork(sig.clone());
                            session.set_last_stop(ClusterStop::TimedOut);
                            return Ok(ForkHandle::WallTimeout);
                        }
                        Err(err) => {
                            session.push_front_pending_fork(sig.clone());
                            return Err(err);
                        }
                    }
                }
            }
            Ok(_) => format!("fork requires between 1 and {MAX_BRANCHES_PER_FORK} branches"),
            Err(e) => format!("invalid fork JSON body: {e}"),
        };
        session.reply_to_guest(&sig.name, sig.node, 400, json!({"error": error}))?;
        Ok(ForkHandle::Continue)
    }
}

fn run_until_exit_or_fork(
    session: &mut ClusterSession,
    virtual_deadline: Option<u64>,
    wall_deadline: Option<Instant>,
    opts: &ForkRunOptions,
    sem: &Arc<WorkerSemaphore>,
    depth: usize,
) -> Result<ExitOrFork> {
    let ctx = ForkContext {
        opts,
        sem,
        depth,
        virtual_deadline,
        wall_deadline,
    };
    loop {
        match session.wait_exit_or_fork_until(virtual_deadline, wall_deadline)? {
            crate::cluster_session::WaitExitOrFork::Exited(res) => {
                return Ok(ExitOrFork::Exited {
                    exited: res.exited,
                    deadlock_msg: res.deadlock.map(|d| d.message),
                });
            }
            crate::cluster_session::WaitExitOrFork::Fork(sig) => {
                match ctx.handle(session, &sig, None)? {
                    ForkHandle::Continue => {}
                    ForkHandle::Branches(req) => {
                        return Ok(ExitOrFork::Fork {
                            node_name: session.node_name(sig.node).to_owned(),
                            sig,
                            req,
                        });
                    }
                    ForkHandle::WallTimeout => {
                        return Ok(ExitOrFork::Exited {
                            exited: false,
                            deadlock_msg: None,
                        });
                    }
                    ForkHandle::Return(_) => unreachable!(),
                }
            }
        }
    }
}

fn persist_fork_snapshot(
    session: &mut ClusterSession,
    node_name: &str,
    barrier_name: &str,
    req: &GuestForkRequest,
    prefix_reports: &[Value],
    depth: usize,
    opts: &ForkRunOptions,
) -> Result<(
    PathBuf,
    String,
    i64,
    Arc<crate::cluster_session::DecodedSavedSnapshot>,
)> {
    let tree_dir = session.tree_dir().to_owned();
    let tree_dir_name = tree_dir
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid entry directory")?
        .to_owned();
    let key = opts
        .cache_key
        .as_deref()
        .filter(|_| depth == 0 && !session.guest_inspected_mounted_sources());
    let (snap_id, decoded) = session.persist_fork(req.name.as_deref(), key, |startup| {
        Ok(serde_json::to_string(&CachedForkMeta {
            passes: Vec::new(),
            startup,
            node: node_name.to_owned(),
            barrier_name: barrier_name.to_owned(),
            name: req.name.clone(),
            branches: req.branches.clone(),
            max_workers: req.max_workers,
            reports: prefix_reports.to_vec(),
        })?)
    })?;
    Ok((tree_dir, tree_dir_name, snap_id, Arc::new(decoded)))
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal parallel CoW fork fan-out coordinator"
)]
fn fan_out_fork_children(
    home: &Home,
    tree_dir: &Path,
    snap_id: i64,
    decoded: &Arc<crate::cluster_session::DecodedSavedSnapshot>,
    node_name: &str,
    barrier_name: &str,
    branches: &[Value],
    fork_name: Option<&str>,
    depth: usize,
    guest_max_workers: Option<usize>,
    opts: &ForkRunOptions,
    sem: &Arc<WorkerSemaphore>,
    first_preopened: Option<ClusterSession>,
    hits: &[Option<ForkBranchResult>],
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
    let preopened = Mutex::new(first_preopened);
    let cache = depth == 1 && passes::eligible(decoded, opts);
    let (results, hashes): (Vec<_>, Vec<_>) = parallel_map(sem, total, workers, |i, _: &mut (), _| {
        if let Some(Some(hit)) = hits.get(i) {
            if opts.echo {
                eprintln!("reused passed fork branch {i}");
            }
            return (hit.clone(), None);
        }
        let mut hash = None;
        let branch_val = branches[i].clone();
        let initial_session = if i == 0 {
            preopened.lock().ok().and_then(|mut g| g.take())
        } else {
            None
        };
        let result = run_single_fork_branch(
            home,
            tree_dir,
            snap_id,
            decoded,
            node_name,
            barrier_name,
            i,
            total,
            branch_val,
            fork_name,
            depth,
            opts,
            sem,
            initial_session,
            cache.then_some(&mut hash),
        );
        (result, hash)
    })
    .into_iter()
    .unzip();
    if hashes.iter().any(Option::is_some)
        && let Some(key) = &opts.cache_key
    {
        passes::publish(tree_dir, key, snap_id, decoded, &results, hashes, hits)?;
    }
    Ok(results)
}

#[allow(
    clippy::too_many_arguments,
    reason = "executes one CoW child cluster branch with optional nested fork recursion"
)]
fn run_single_fork_branch(
    home: &Home,
    tree_dir: &Path,
    snap_id: i64,
    decoded: &Arc<crate::cluster_session::DecodedSavedSnapshot>,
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
    pass: Option<&mut Option<String>>,
) -> ForkBranchResult {
    let t0 = Instant::now();
    let run_name = derive_branch_run_name(fork_name, index, &branch);

    let mut session = match preopened {
        Some(s) => s,
        None => {
            match ClusterSession::start_fork_child(home, tree_dir, snap_id, decoded, run_name, opts)
            {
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
                        recorded: false,
                        tx_frames: 0,
                        dropped_frames: 0,
                    };
                }
            }
        }
    };
    session.set_suppress_result_file(true);
    let prefix_reports_len = session.guest_reports().len();

    let reply = json!({
        "ok": true,
        "index": index,
        "total": total,
        "branch": branch,
        "depth": depth,
    });
    if let Err(e) = session
        .node_index(node_name)
        .and_then(|node| session.reply_to_guest(barrier_name, node, 200, reply))
    {
        return ForkBranchResult {
            index,
            depth,
            branch,
            verdict: "failed".into(),
            exit_code: None,
            cluster_id: None,
            cluster_ns: session.cluster_ns(),
            wall_ms: t0.elapsed().as_millis() as u64,
            error: Some(format!("failed to send fork reply: {e:#}")),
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
        match run_until_exit_or_fork(
            &mut session,
            virtual_deadline,
            wall_deadline,
            opts,
            sem,
            depth,
        ) {
            Ok(ExitOrFork::Exited {
                exited,
                deadlock_msg,
            }) => {
                let cluster_ns = session.cluster_ns();
                let exit_code = session
                    .driver_exit_statuses()
                    .into_iter()
                    .find_map(|(_, c)| c);
                let (verdict_override, extra_reason) = finish_override_from_exit(
                    exited,
                    session.last_stop(),
                    session.stop_when(),
                    deadlock_msg,
                );
                let all_reports = session.guest_reports();
                let reports = all_reports
                    .get(prefix_reports_len..)
                    .unwrap_or(&[])
                    .to_vec();
                let driver_logs = collect_driver_tail_logs(&session, 40);
                if opts.force_record {
                    session.set_force_record(true);
                }
                let finish_res = session.finish(verdict_override, extra_reason.clone());
                let (cluster_id, final_verdict, err, recorded, tx_frames, dropped_frames) =
                    match finish_res {
                        Ok(run) => {
                            let passed = matches!(run.manifest.verdict, ClusterVerdict::Passed);
                            if passed
                                && session.was_recorded()
                                && !session.guest_inspected_mounted_sources()
                                && let Some(slot) = pass
                            {
                                *slot = passes::manifest_hash(&run.manifest).ok();
                            }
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
                                session.was_recorded(),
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
                if depth == 1 && final_verdict == "passed" {
                    session.park_fork_child(decoded);
                }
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
                    recorded,
                    tx_frames,
                    dropped_frames,
                };
            }
            Ok(ExitOrFork::Fork {
                sig: child_sig,
                node_name: child_node,
                req: child_req,
            }) => {
                if depth >= opts.max_depth {
                    let _ = session.reply_to_guest(&child_sig.name, child_sig.node, 400, json!({
                        "ok": false,
                        "error": format!("nested fork depth limit ({}) exceeded", opts.max_depth),
                    }));
                    continue;
                }
                let cluster_ns = session.cluster_ns();
                let all_reports = session.guest_reports();
                let reports = all_reports
                    .get(prefix_reports_len..)
                    .unwrap_or(&[])
                    .to_vec();
                let persisted = persist_fork_snapshot(
                    &mut session,
                    &child_node,
                    &child_sig.name,
                    &child_req,
                    &reports,
                    depth,
                    opts,
                );
                let (child_tree_dir, _child_dir_name, child_snap_id, child_decoded) =
                    match persisted {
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
                                reports,
                                driver_logs: collect_driver_tail_logs(&session, 40),
                                children: Vec::new(),
                                recorded: false,
                                tx_frames: 0,
                                dropped_frames: 0,
                            };
                        }
                    };
                drop(session);
                let nested = fan_out_fork_children(
                    home,
                    &child_tree_dir,
                    child_snap_id,
                    &child_decoded,
                    &child_node,
                    &child_sig.name,
                    &child_req.branches,
                    child_req.name.as_deref(),
                    depth + 1,
                    child_req.max_workers,
                    opts,
                    sem,
                    None,
                    &[],
                );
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
    fn callback_workers_overlap_and_return_in_submission_order() {
        let sem = WorkerSemaphore::new(2);
        let rendezvous = std::sync::Barrier::new(2);
        let ordered = parallel_map(&sem, 2, 2, |i, _: &mut (), _| {
            rendezvous.wait();
            parallel_map(&sem, 2, 2, |j, _: &mut (), _| (i, j))
        });
        assert_eq!(ordered, [vec![(0, 0), (0, 1)], vec![(1, 0), (1, 1)]]);
    }

    #[test]
    fn callback_state_lives_for_one_worker_in_one_batch() {
        let sem = WorkerSemaphore::new(2);
        let batch = |count, workers| {
            parallel_map(&sem, count, workers, |_, seen: &mut usize, more| {
                *seen += 1;
                (*seen, more)
            })
        };
        assert_eq!(batch(2, 2), [(1, false), (1, false)]);
        assert_eq!(batch(3, 1), [(1, true), (2, true), (3, false)]);
        assert_eq!(batch(1, 2), [(1, false)]);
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
        assert!(!is_internal_guest_control_signal(&mk_signal("ready", true)));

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
            error: None,
            reports: Vec::new(),
            driver_logs: Vec::new(),
            children: vec![leaf("passed"), leaf("failed"), leaf("passed")],
            recorded: false,
            tx_frames: 0,
            dropped_frames: 0,
        };
        assert_eq!(count_leaves(&parent), (3, 2, 1));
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
            total_leaves: 1,
            passed_leaves: 1,
            failed_leaves: 0,
            wall_ms: 10,
            root_cluster_id: Some("c1".into()),
            reports: Vec::new(),
            branches: Vec::new(),
            root_run: None,
        };
        let val = serde_json::to_value(&rep).unwrap();
        assert_eq!(val["branches"], json!([]));
    }

    #[derive(Default)]
    struct MockTarget {
        calls: Vec<String>,
        cat_result: Option<Inspection>,
        files_result: Option<FilesResult>,
    }

    impl GuestControlTarget for MockTarget {
        fn sim_feed_poll(&mut self, sig: &ControlSignal, since: u64, until: Option<u64>, _: usize) {
            let (name, asked) = (&sig.name, sig.ns);
            self.calls
                .push(format!("feed {name} {asked} {since} {until:?}"));
        }
        fn sim_observe(
            &mut self,
            sig: &ControlSignal,
            node: Option<&str>,
            key: String,
            _value: Value,
            id: Option<String>,
        ) -> Result<()> {
            if node == Some("missing") {
                bail!("unknown node");
            }
            self.calls.push(format!("observe {} {key} {id:?}", sig.name));
            Ok(())
        }
        fn node_zones(&self) -> Result<Vec<(String, Option<String>)>> {
            Ok(vec![
                ("n1".into(), Some("z1".into())),
                ("n2".into(), Some("z2".into())),
            ])
        }
        fn node_name_by_id(&self, id: u32) -> Option<String> {
            match id {
                0 => Some("n1".into()),
                1 => Some("n2".into()),
                _ => None,
            }
        }
        fn symbol_name_by_id(&self, id: u32) -> Option<String> {
            match id {
                0 => Some("committed_rev".into()),
                1 => Some("read_rev".into()),
                _ => None,
            }
        }
        fn partition(
            &mut self,
            a: &[String],
            b: Option<&[String]>,
            symmetric: bool,
        ) -> Result<usize> {
            self.calls.push(format!("partition:{a:?}:{b:?}:{symmetric}"));
            Ok(1)
        }
        fn heal(&mut self, _a: Option<&[String]>, _b: Option<&[String]>) -> Result<()> {
            self.calls.push("heal".into());
            Ok(())
        }
        fn set_link(
            &mut self,
            _from: &str,
            _to: &str,
            _latency_ns: Option<u64>,
            _jitter_ns: Option<u64>,
            _drop_ppm: Option<u32>,
            _duplicate_ppm: Option<u32>,
            _bidirectional: bool,
        ) -> Result<()> {
            Ok(())
        }
        fn clog_link(
            &mut self,
            _from: &str,
            _to: &str,
            duration_ns: u64,
            _bidirectional: bool,
        ) -> Result<u64> {
            Ok(duration_ns)
        }
        fn unclog_link(&mut self, _from: &str, _to: &str, _bidirectional: bool) -> Result<()> {
            Ok(())
        }
        fn clog_node(&mut self, _node: &str, duration_ns: u64, _mode: ClogMode) -> Result<u64> {
            Ok(duration_ns)
        }
        fn unclog(&mut self, _node: Option<&str>) -> Result<()> {
            Ok(())
        }
        fn crash(&mut self, _node: &str) -> Result<u32> {
            Ok(1)
        }
        fn restart(&mut self, _node: &str) -> Result<u32> {
            Ok(2)
        }
        fn replace_node(&mut self, _node: &str) -> Result<(u32, u32)> {
            Ok((2, 1))
        }
        fn pause(&mut self, _node: &str) -> Result<()> {
            Ok(())
        }
        fn resume(&mut self, _node: &str) -> Result<()> {
            Ok(())
        }
        fn step_clock(&mut self, _node: &str, _delta_ns: u64) -> Result<()> {
            Ok(())
        }
        fn set_clock_drift(&mut self, _node: &str, _drift_ppm: i32) -> Result<()> {
            Ok(())
        }
        fn set_disk_faults(&mut self, _node: &str, _cfg: DiskFaultConfig) -> Result<()> {
            Ok(())
        }
        fn stall_disk(&mut self, node: &str, duration_ns: u64) -> Result<u64> {
            self.calls.push(format!("stall-disk:{node}:{duration_ns}"));
            Ok(1_000 + duration_ns)
        }
        fn unstall_disk(&mut self, node: &str) -> Result<()> {
            self.calls.push(format!("unstall-disk:{node}"));
            Ok(())
        }
        fn set_disk_error(
            &mut self,
            node: &str,
            io_error_ppm: u32,
            duration_ns: u64,
        ) -> Result<u64> {
            self.calls
                .push(format!("set-disk-error:{node}:{io_error_ppm}:{duration_ns}"));
            Ok(1_000 + duration_ns)
        }
        fn send_hid(&mut self, _node: &str, _events: Vec<HidEvent>) -> Result<()> {
            Ok(())
        }
        fn send_input(&mut self, _node: &str, _data: Vec<u8>) -> Result<()> {
            Ok(())
        }
        fn set_nemesis(&mut self, _enabled: bool) -> Result<()> {
            Ok(())
        }
        fn set_buggify(&mut self, _enabled: bool) -> Result<()> {
            Ok(())
        }
        fn status_json(&self) -> Result<Value> {
            Ok(json!({ "ok": true }))
        }
        fn coverage(&self) -> Result<BTreeMap<String, falsim_vmm::coverage::Coverage>> {
            Ok(BTreeMap::new())
        }
        fn probes(&self) -> Result<BTreeMap<String, u64>> {
            Ok(BTreeMap::new())
        }
        fn buggify_sites(&self) -> Result<BTreeMap<String, bool>> {
            Ok(BTreeMap::new())
        }
        fn cat_file(&mut self, _node: &str, _path: &str, _pid: Option<u32>) -> Result<Inspection> {
            Ok(self
                .cat_result
                .take()
                .unwrap_or_else(|| Inspection::Contents(b"hello\x00world".to_vec())))
        }
        fn list_files(
            &mut self,
            _node: &str,
            _path: &str,
            _pid: Option<u32>,
        ) -> Result<FilesResult> {
            Ok(self.files_result.clone().unwrap_or(FilesResult {
                found: true,
                entries: Vec::new(),
                error: None,
            }))
        }
        fn disk_stats(&self, _node: &str) -> Result<Option<falsim_vmm::disk::DiskStats>> {
            Ok(None)
        }
        fn signals_json(&self, _since_seq: u64) -> Value {
            json!({ "ok": true, "signals": [] })
        }
        fn record_guest_report(&mut self, _payload: Value) -> Result<()> {
            Ok(())
        }
    }

    fn ctl_sig(op: &str, payload: Value) -> ControlSignal {
        ControlSignal {
            seq: 1,
            ns: 1_000,
            node: 0,
            name: format!("{GUEST_CONTROL_BARRIER_PREFIX}1:{op}"),
            payload: payload.to_string(),
            barrier: true,
            conn_id: None,
        }
    }

    #[test]
    fn dispatch_disk_and_file_ops_validate_and_return_raw_cat_bytes() {
        let mut target = MockTarget::default();
        let parse_json = |resp: &GuestControlResponse| -> Value {
            assert_eq!(resp.content_type, "application/json");
            serde_json::from_slice(&resp.body).expect("json response")
        };

        let resp = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("stall-disk", json!({ "node": "n1", "duration_ms": 25 })),
        )
        .expect("immediate response");
        assert_eq!(resp.status, 200);
        assert_eq!(parse_json(&resp)["until_ns"], json!(25_001_000));

        let resp = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("unstall-disk", json!({ "node": "n1" })),
        )
        .expect("immediate response");
        assert_eq!(resp.status, 200);

        let resp = dispatch_guest_control_on(
            &mut target,
            &ctl_sig(
                "set-disk-error",
                json!({ "node": "n1", "io_error_ppm": 500_000, "duration_ms": 10 }),
            ),
        )
        .expect("immediate response");
        assert_eq!(resp.status, 200);
        assert_eq!(parse_json(&resp)["io_error_ppm"], json!(500_000));

        // Reject out-of-range ppm or missing duration when io_error_ppm > 0.
        let resp = dispatch_guest_control_on(
            &mut target,
            &ctl_sig(
                "set-disk-error",
                json!({ "node": "n1", "io_error_ppm": 2_000_000, "duration_ms": 10 }),
            ),
        )
        .expect("immediate response");
        assert_eq!(resp.status, 400);
        let resp = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("set-disk-error", json!({ "node": "n1", "io_error_ppm": 100 })),
        )
        .expect("immediate response");
        assert_eq!(resp.status, 400);

        // cat returns raw file bytes directly without JSON or base64 wrapping.
        let resp = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("cat", json!({ "node": "n1", "path": "/bin/data" })),
        )
        .expect("immediate response");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.content_type, "application/octet-stream");
        assert_eq!(resp.body, b"hello\x00world");

        // Missing file returns HTTP 404.
        target.cat_result = Some(Inspection::NotFound("/missing: no such file".into()));
        let resp = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("cat", json!({ "node": "n1", "path": "/missing" })),
        )
        .expect("immediate response");
        assert_eq!(resp.status, 404);

        let resp = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("files", json!({ "node": "n1", "path": "/etc" })),
        )
        .expect("immediate response");
        assert_eq!(resp.status, 200);
        assert_eq!(parse_json(&resp)["found"], json!(true));

        // Invalid PIDs (0, negative, > i32::MAX, non-integer) are rejected with 400.
        for bad_pid in [json!(0), json!(-1), json!(4_294_967_297u64), json!("1")] {
            for op in ["cat", "files"] {
                let resp = dispatch_guest_control_on(
                    &mut target,
                    &ctl_sig(op, json!({ "node": "n1", "path": "/etc", "pid": bad_pid })),
                )
                .expect("immediate response");
                assert_eq!(resp.status, 400, "op={op} pid={bad_pid}");
            }
        }

        // guest_disk_stats_json omits host backing_file_bytes.
        let ds = guest_disk_stats_json(Some(falsim_vmm::disk::DiskStats {
            capacity_bytes: 1024,
            backing_file_bytes: 999_999,
            io_errors_injected: 2,
            ..falsim_vmm::disk::DiskStats::default()
        }));
        assert!(ds.get("backing_file_bytes").is_none());
        assert_eq!(ds["io_errors_injected"], json!(2));

        // format_signals_json uses a single JS-safe monotonic cursor across
        // synthetic Antithesis marks (seq >= 2^62) and ordinary HTTP signals.
        let mixed_signals = vec![
            ControlSignal {
                seq: 1u64 << 62,
                ns: 100,
                node: 0,
                name: "setup_complete".into(),
                payload: "{}".into(),
                barrier: false,
                conn_id: None,
            },
            ControlSignal {
                seq: 1,
                ns: 200,
                node: 0,
                name: "http-ready".into(),
                payload: "ok".into(),
                barrier: false,
                conn_id: None,
            },
        ];
        let node_names = vec!["n1".to_string()];
        let all = format_signals_json(&mixed_signals, &node_names, 0);
        let arr = all["signals"].as_array().expect("signals array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["seq"], json!(1));
        assert_eq!(arr[0]["name"], json!("setup_complete"));
        assert_eq!(arr[1]["seq"], json!(2));
        assert_eq!(arr[1]["name"], json!("http-ready"));
        let after_mark = format_signals_json(&mixed_signals, &node_names, 1);
        let arr2 = after_mark["signals"].as_array().expect("signals array");
        assert_eq!(arr2.len(), 1);
        assert_eq!(arr2[0]["seq"], json!(2));
        assert_eq!(arr2[0]["name"], json!("http-ready"));

        // After an internal /sim/status call consumes ControlPlane seq=1,
        // POST /signal/A acknowledges seq=2 and POST /signal/B acknowledges seq=3;
        // polling /sim/signals with since_seq=2 must return B without dropping it.
        let post_control_signals = vec![
            ControlSignal {
                seq: 2,
                ns: 300,
                node: 0,
                name: "A".into(),
                payload: String::new(),
                barrier: false,
                conn_id: None,
            },
            ControlSignal {
                seq: 3,
                ns: 400,
                node: 0,
                name: "B".into(),
                payload: String::new(),
                barrier: false,
                conn_id: None,
            },
        ];
        let all_post = format_signals_json(&post_control_signals, &node_names, 0);
        let post_arr = all_post["signals"].as_array().expect("signals array");
        assert_eq!(post_arr[0]["seq"], json!(2));
        assert_eq!(post_arr[1]["seq"], json!(3));
        let since_a = format_signals_json(&post_control_signals, &node_names, 2);
        let since_a_arr = since_a["signals"].as_array().expect("signals array");
        assert_eq!(since_a_arr.len(), 1);
        assert_eq!(since_a_arr[0]["name"], json!("B"));
        assert_eq!(since_a_arr[0]["seq"], json!(3));

        // Canonical numeric IDs work across /sim/observe, /sim/crash, and
        // /sim/partition, and fail closed with HTTP 400 on unknown IDs.
        target.calls.clear();
        let obs_ok = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("observe", json!({ "node_id": 1, "key_id": 0, "value": 42 })),
        );
        assert!(obs_ok.is_none(), "valid observe parks/succeeds via sim_observe");
        assert!(
            target
                .calls
                .iter()
                .any(|c| c.contains("committed_rev")),
            "calls={:?}",
            target.calls
        );

        let obs_bad_key = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("observe", json!({ "key_id": 99, "value": 42 })),
        )
        .expect("immediate response");
        assert_eq!(obs_bad_key.status, 400);

        let obs_bad_node = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("observe", json!({ "node_id": 9, "key_id": 0, "value": 42 })),
        )
        .expect("immediate response");
        assert_eq!(obs_bad_node.status, 400);

        let part_ok = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("partition", json!({ "a_ids": [0], "b_ids": [1] })),
        )
        .expect("immediate response");
        assert_eq!(part_ok.status, 200);
        assert!(
            target
                .calls
                .iter()
                .any(|c| c == r#"partition:["n1"]:Some(["n2"]):true"#),
            "calls={:?}",
            target.calls
        );

        let part_bad = dispatch_guest_control_on(
            &mut target,
            &ctl_sig("partition", json!({ "a_ids": [7] })),
        )
        .expect("immediate response");
        assert_eq!(part_bad.status, 400);
    }
}
