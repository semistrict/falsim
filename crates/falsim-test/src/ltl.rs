//! Guest-side streaming LTL monitoring and native Rust combinator DSL for
//! `#[falsim_test::test]` drivers.
//!
//! All property closures and captured domain values live in guest memory, so
//! pending obligations checkpoint and fork automatically across `sim::operations`,
//! `sim::fork`, `sim::branches`, and `ExplorePool` rewinds on both local and
//! Hotbed workers without closure serialization or string grammars.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use falsim_trace::ltl::*;

/// One deterministically ordered event delivered by `POST /sim/feed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedEvent {
    pub seq: u64,
    pub cluster_ns: u64,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub step: Option<u64>,
    pub kind: String,
    #[serde(default)]
    pub payload: Value,
}

/// Explicit delivery gap returned when a consumer falls behind the host's
/// retained event window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedGap {
    pub expected_seq: u64,
    pub first_available_seq: u64,
}

/// Decoded response from one `POST /sim/feed` poll or deadline wait.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedBatch {
    pub cluster_ns: u64,
    pub next_seq: u64,
    #[serde(default)]
    pub latest_seq: u64,
    pub woke_reason: String,
    #[serde(default)]
    pub gap: Option<FeedGap>,
    #[serde(default)]
    pub events: Vec<FeedEvent>,
}

/// Guest-side streaming LTL driver wired to `http://falsim/sim/feed`,
/// `http://falsim/sim/observe`, and `http://falsim/sim/ltl`.
///
/// Construct inside a `#[falsim_test::test]` driver before forking or starting
/// operations:
/// - [`GuestMonitor::register`] tells the host to enforce driver liveness.
/// - [`GuestMonitor::observe`] stamps structured observations on the canonical
///   host feed and advances local properties in exact event order.
/// - [`GuestMonitor::poll`] and [`GuestMonitor::wait_next`] consume ordered
///   infrastructure events (`node_crash`, `node_replace`, `partition`, `heal`,
///   disk faults, clock steps) and wake deterministically on pending deadlines
///   even during quiet intervals.
/// - Obligation openings/closings and confirmed violations are automatically
///   reported to `POST /sim/ltl` for coverage guidance, targeted fault forks,
///   fail-fast stopping, and scorecard/reproducer reporting.
#[derive(Clone, Debug)]
pub struct GuestMonitor {
    monitor: LtlMonitor,
    self_node: Option<String>,
    fail_fast_by_id: BTreeMap<String, bool>,
    registered_meta: Vec<Value>,
    cursor_seq: u64,
    last_ns: u64,
    reported_violations: usize,
    registered: bool,
    finished: bool,
}

impl GuestMonitor {
    /// Builds a guest monitor with explicit cluster `node_names` and native
    /// Rust [`LtlProperty`] formulas. Call [`GuestMonitor::register`] (or use
    /// [`GuestMonitor::start`]) to register with the host coordinator.
    pub fn new(node_names: Vec<String>, properties: Vec<LtlProperty>) -> Self {
        let fail_fast_by_id: BTreeMap<String, bool> = properties
            .iter()
            .map(|p| (p.id.clone(), p.fail_fast))
            .collect();
        let registered_meta = properties
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "description": p.description,
                    "scenario": p.scenario,
                    "has_implication": p.formula.has_implication(),
                })
            })
            .collect();
        let self_node = node_names.first().cloned();
        Self {
            monitor: LtlMonitor::new(node_names, properties, true),
            self_node,
            fail_fast_by_id,
            registered_meta,
            cursor_seq: 0,
            last_ns: 0,
            reported_violations: 0,
            registered: false,
            finished: false,
        }
    }

    /// Reads cluster node names from `GET /meta`, constructs the monitor, and
    /// registers it with `POST /sim/ltl` so the host enforces driver liveness.
    pub fn start(properties: Vec<LtlProperty>) -> Result<Self> {
        let meta = crate::sim::meta().context("reading /meta for GuestMonitor")?;
        let mut mon = Self::new(node_names_from_meta(&meta), properties);
        mon.register()?;
        Ok(mon)
    }

    /// Async version of [`GuestMonitor::start`].
    pub async fn start_async(properties: Vec<LtlProperty>) -> Result<Self> {
        let meta = crate::sim::meta_async()
            .await
            .context("reading /meta for GuestMonitor")?;
        let mut mon = Self::new(node_names_from_meta(&meta), properties);
        mon.register_async().await?;
        Ok(mon)
    }

    /// Registers this driver and its properties with `POST /sim/ltl`.
    pub fn register(&mut self) -> Result<()> {
        if self.registered {
            return Ok(());
        }
        let resp = crate::sim::ltl(json!({
            "action": "register",
            "properties": self.registered_meta,
        }))?;
        if let Some(ns) = resp.get("cluster_ns").and_then(Value::as_u64) {
            self.last_ns = self.last_ns.max(ns);
        }
        self.registered = true;
        Ok(())
    }

    /// Async version of [`GuestMonitor::register`].
    pub async fn register_async(&mut self) -> Result<()> {
        if self.registered {
            return Ok(());
        }
        let resp = crate::sim::ltl_async(json!({
            "action": "register",
            "properties": self.registered_meta,
        }))
        .await?;
        if let Some(ns) = resp.get("cluster_ns").and_then(Value::as_u64) {
            self.last_ns = self.last_ns.max(ns);
        }
        self.registered = true;
        Ok(())
    }

    /// Emits one structured observation `(node, key, value)` to the host feed
    /// (`POST /sim/observe`) and immediately polls the feed so all preceding
    /// infrastructure events and this observation are evaluated in canonical
    /// `(seq, cluster_ns)` order.
    pub fn observe(
        &mut self,
        node: Option<&str>,
        key: &str,
        value: impl Serialize,
    ) -> Result<u64> {
        let resp = crate::sim::observe(node, key, value)?;
        let at_ns = resp
            .get("cluster_ns")
            .and_then(Value::as_u64)
            .unwrap_or(self.last_ns);
        self.last_ns = self.last_ns.max(at_ns);
        self.poll()?;
        Ok(self.last_ns)
    }

    /// Async version of [`GuestMonitor::observe`].
    pub async fn observe_async(
        &mut self,
        node: Option<&str>,
        key: &str,
        value: impl Serialize,
    ) -> Result<u64> {
        let resp = crate::sim::observe_async(node, key, value).await?;
        let at_ns = resp
            .get("cluster_ns")
            .and_then(Value::as_u64)
            .unwrap_or(self.last_ns);
        self.last_ns = self.last_ns.max(at_ns);
        self.poll_async().await?;
        Ok(self.last_ns)
    }

    /// Non-blocking drain of all newly available ordered events from
    /// `POST /sim/feed`. Errors loudly if the host reports a delivery gap.
    pub fn poll(&mut self) -> Result<FeedBatch> {
        let raw = crate::sim::feed(self.cursor_seq, None, None)?;
        let batch: FeedBatch = serde_json::from_value(raw).context("decoding /sim/feed batch")?;
        self.ingest_batch(&batch)?;
        self.flush_host_reports()?;
        Ok(batch)
    }

    /// Async version of [`GuestMonitor::poll`].
    pub async fn poll_async(&mut self) -> Result<FeedBatch> {
        let raw = crate::sim::feed_async(self.cursor_seq, None, None).await?;
        let batch: FeedBatch = serde_json::from_value(raw).context("decoding /sim/feed batch")?;
        self.ingest_batch(&batch)?;
        self.flush_host_reports_async().await?;
        Ok(batch)
    }

    /// Long-polls `POST /sim/feed` until either a new event arrives or canonical
    /// cluster virtual time reaches the earliest of `until_ns` and any active
    /// property's `next_deadline_ns()` (waking deterministically even during
    /// completely quiet intervals).
    pub fn wait_next(&mut self, until_ns: Option<u64>) -> Result<FeedBatch> {
        let monitor_wake = self
            .monitor
            .next_deadline_ns()
            .map(|d| d.saturating_add(1));
        let deadline = [until_ns, monitor_wake].into_iter().flatten().min();
        let raw = crate::sim::feed(self.cursor_seq, deadline, None)?;
        let batch: FeedBatch = serde_json::from_value(raw).context("decoding /sim/feed batch")?;
        self.ingest_batch(&batch)?;
        self.flush_host_reports()?;
        Ok(batch)
    }

    /// Async version of [`GuestMonitor::wait_next`].
    pub async fn wait_next_async(&mut self, until_ns: Option<u64>) -> Result<FeedBatch> {
        let monitor_wake = self
            .monitor
            .next_deadline_ns()
            .map(|d| d.saturating_add(1));
        let deadline = [until_ns, monitor_wake].into_iter().flatten().min();
        let raw = crate::sim::feed_async(self.cursor_seq, deadline, None).await?;
        let batch: FeedBatch = serde_json::from_value(raw).context("decoding /sim/feed batch")?;
        self.ingest_batch(&batch)?;
        self.flush_host_reports_async().await?;
        Ok(batch)
    }

    /// Finalizes all open temporal obligations at the current canonical cluster
    /// time and reports final structured verdicts (`PASS` / `FAIL` / `UNMET` /
    /// `INCONCLUSIVE`) to `POST /sim/ltl`.
    pub fn finish(&mut self) -> Result<Vec<LtlPropertyResult>> {
        self.finish_with_cutoff(false)
    }

    /// Finalizes with an explicit `budget_cutoff` flag: when `true`, pending
    /// obligations whose deadlines have not yet expired are classified
    /// `Inconclusive` while any real or same-tick confirmed failure stays `Fail`.
    pub fn finish_with_cutoff(&mut self, budget_cutoff: bool) -> Result<Vec<LtlPropertyResult>> {
        if !self.finished {
            let _ = self.poll();
            let results = self.monitor.finalize_with_cutoff(self.last_ns, budget_cutoff);
            self.finished = true;
            crate::sim::ltl(json!({
                "action": "finish",
                "results": results,
            }))?;
            return Ok(results);
        }
        Ok(self.monitor.results(self.last_ns))
    }

    /// Async version of [`GuestMonitor::finish`].
    pub async fn finish_async(&mut self) -> Result<Vec<LtlPropertyResult>> {
        self.finish_with_cutoff_async(false).await
    }

    /// Async version of [`GuestMonitor::finish_with_cutoff`].
    pub async fn finish_with_cutoff_async(
        &mut self,
        budget_cutoff: bool,
    ) -> Result<Vec<LtlPropertyResult>> {
        if !self.finished {
            let _ = self.poll_async().await;
            let results = self.monitor.finalize_with_cutoff(self.last_ns, budget_cutoff);
            self.finished = true;
            crate::sim::ltl_async(json!({
                "action": "finish",
                "results": results,
            }))
            .await?;
            return Ok(results);
        }
        Ok(self.monitor.results(self.last_ns))
    }

    /// Earliest active bounded deadline across all open obligations (ns).
    pub fn next_deadline_ns(&self) -> Option<u64> {
        self.monitor.next_deadline_ns()
    }

    /// Latest canonical cluster virtual timestamp observed by this monitor (ns).
    pub fn cluster_ns(&self) -> u64 {
        self.last_ns
    }

    /// True if any registered property has confirmed a violation.
    pub fn has_violation(&self) -> bool {
        self.monitor.has_any_violation()
    }

    /// Name of the calling guest node reported by `GET /meta`.
    pub fn self_node(&self) -> Option<&str> {
        self.self_node.as_deref()
    }

    /// Read-only access to the underlying [`LtlMonitor`].
    pub fn monitor(&self) -> &LtlMonitor {
        &self.monitor
    }

    fn ingest_batch(&mut self, batch: &FeedBatch) -> Result<()> {
        if let Some(gap) = batch.gap {
            bail!(
                "LTL event feed delivery gap detected: expected seq {}, oldest available seq {}",
                gap.expected_seq,
                gap.first_available_seq
            );
        }
        self.last_ns = self.last_ns.max(batch.cluster_ns);
        for ev in &batch.events {
            if ev.seq <= self.cursor_seq {
                continue;
            }
            if ev.seq != self.cursor_seq.saturating_add(1) {
                bail!(
                    "LTL event feed sequence gap: expected seq {}, got seq {}",
                    self.cursor_seq.saturating_add(1),
                    ev.seq
                );
            }
            self.cursor_seq = ev.seq;
            self.last_ns = self.last_ns.max(ev.cluster_ns);
            apply_feed_event(&mut self.monitor, ev);
        }
        if batch.next_seq > self.cursor_seq {
            self.cursor_seq = batch.next_seq;
        }
        self.monitor.advance_time(self.last_ns);
        Ok(())
    }

    fn collect_host_messages(&mut self) -> Vec<Value> {
        let mut msgs = Vec::new();
        for ob in self.monitor.drain_obligation_events() {
            if ob.opened {
                msgs.push(json!({
                    "action": "obligation_open",
                    "property_id": ob.property_id,
                    "obligation_hash": ob.obligation_hash,
                    "onset_ns": ob.at_ns,
                    "deadline_ns": ob.deadline_ns,
                    "scenario": ob.scenario,
                }));
            } else {
                msgs.push(json!({
                    "action": "obligation_close",
                    "property_id": ob.property_id,
                    "obligation_hash": ob.obligation_hash,
                    "at_ns": ob.at_ns,
                }));
            }
        }
        let all_violations: Vec<LtlViolation> = self
            .monitor
            .results(self.last_ns)
            .into_iter()
            .flat_map(|r| r.violations)
            .collect();
        if all_violations.len() > self.reported_violations {
            for v in &all_violations[self.reported_violations..] {
                let fail_fast = self
                    .fail_fast_by_id
                    .get(&v.property_id)
                    .copied()
                    .unwrap_or(true);
                msgs.push(json!({
                    "action": "violation",
                    "violation": v,
                    "fail_fast": fail_fast,
                }));
            }
            self.reported_violations = all_violations.len();
        }
        msgs
    }

    fn flush_host_reports(&mut self) -> Result<()> {
        for msg in self.collect_host_messages() {
            crate::sim::ltl(msg)?;
        }
        Ok(())
    }

    async fn flush_host_reports_async(&mut self) -> Result<()> {
        for msg in self.collect_host_messages() {
            crate::sim::ltl_async(msg).await?;
        }
        Ok(())
    }
}

fn node_names_from_meta(meta: &Value) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(self_name) = meta.get("node").and_then(Value::as_str) {
        names.push(self_name.to_string());
    }
    if let Some(peers) = meta.get("peers").and_then(Value::as_array) {
        for peer in peers {
            if let Some(name) = peer.get("name").and_then(Value::as_str)
                && !names.iter().any(|n| n == name)
            {
                names.push(name.to_string());
            }
        }
    }
    names
}

fn apply_feed_event(monitor: &mut LtlMonitor, ev: &FeedEvent) {
    let node_name = ev
        .node
        .clone()
        .unwrap_or_else(|| "network".to_string());
    match ev.kind.as_str() {
        "observe" => {
            if let Some(key) = ev.payload.get("key").and_then(Value::as_str) {
                let value = ev.payload.get("value").cloned().unwrap_or(Value::Null);
                monitor.observe(node_name, key, value, ev.cluster_ns, ev.step);
            }
        }
        "signal" => {
            if let Some(name) = ev.payload.get("name").and_then(Value::as_str) {
                let payload = ev
                    .payload
                    .get("payload")
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_default();
                monitor.on_snapshot_event(
                    ev.cluster_ns,
                    node_name,
                    ev.step,
                    SnapshotEvent::Signal {
                        name: name.to_string(),
                        payload,
                    },
                );
            }
        }
        "node_crash" => {
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::NodeCrash { node: node_name },
            );
        }
        "node_restart" => {
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::NodeRestart { node: node_name },
            );
        }
        "node_replace" => {
            let incarnation = ev
                .payload
                .get("incarnation")
                .and_then(Value::as_u64)
                .unwrap_or(1) as u32;
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::NodeReplace {
                    node: node_name,
                    incarnation,
                },
            );
        }
        "node_pause" => {
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::NodePause { node: node_name },
            );
        }
        "node_resume" => {
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::NodeResume { node: node_name },
            );
        }
        "partition" => {
            let blocked_pairs = ev
                .payload
                .get("blocked_pairs")
                .and_then(Value::as_u64)
                .unwrap_or(1) as usize;
            let asymmetric = ev
                .payload
                .get("asymmetric")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::NetPartition {
                    blocked_pairs,
                    asymmetric,
                },
            );
        }
        "heal" => {
            monitor.on_snapshot_event(ev.cluster_ns, "network", ev.step, SnapshotEvent::NetHeal);
        }
        "disk_stall" => {
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::DiskStall { node: node_name },
            );
        }
        "disk_unstall" => {
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::DiskUnstall { node: node_name },
            );
        }
        "disk_error" => {
            let io_error_ppm = ev
                .payload
                .get("io_error_ppm")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32;
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::DiskError {
                    node: node_name,
                    io_error_ppm,
                },
            );
        }
        "disk_power_loss" => {
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::DiskPowerLoss { node: node_name },
            );
        }
        "clock_step" => {
            let delta_ns = ev
                .payload
                .get("delta_ns")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::ClockStep {
                    node: node_name,
                    delta_ns,
                },
            );
        }
        "clock_drift" => {
            let drift_ppm = ev
                .payload
                .get("drift_ppm")
                .and_then(Value::as_i64)
                .unwrap_or(0) as i32;
            monitor.on_snapshot_event(
                ev.cluster_ns,
                "network",
                ev.step,
                SnapshotEvent::ClockDrift {
                    node: node_name,
                    drift_ppm,
                },
            );
        }
        _ => {
            monitor.advance_time(ev.cluster_ns);
        }
    }
}
