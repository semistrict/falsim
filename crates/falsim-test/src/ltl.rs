//! Guest-side streaming LTL monitoring and native Rust combinator DSL for
//! `#[falsim_test::test]` drivers.
//!
//! All property closures and captured domain values live in guest memory, so
//! pending obligations checkpoint and fork automatically across `sim::operations`,
//! `sim::fork`, `sim::branches`, and `ExplorePool` rewinds on both local and
//! Hotbed workers without closure serialization or string grammars.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use falsim_trace::ltl::*;
pub use falsim_trace::symbol::SymbolId;

/// Extension methods on [`SnapshotView`] for looking up structured observations
/// by first-class [`crate::ObsKey`] objects with zero string hashing on the hot
/// path once registered.
pub trait SnapshotObsExt {
    fn obs_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<&Value>;
    fn obs_i64_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<i64>;
    fn obs_u64_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<u64>;
    fn obs_bool_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<bool>;
    fn obs_str_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<&str>;
}

impl SnapshotObsExt for SnapshotView<'_> {
    fn obs_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<&Value> {
        if let Some(id) = key.id() {
            let sym = SymbolId::from_u32(id);
            if self.resolve(sym) == Some(key.name()) {
                return self.obs_id(node, sym);
            }
        }
        if let Some(sym) = self.symbol(key.name()) {
            self.obs_id(node, sym)
        } else {
            self.obs(self.resolve(node).unwrap_or(""), key.name())
        }
    }

    fn obs_i64_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<i64> {
        self.obs_key(node, key).and_then(Value::as_i64)
    }

    fn obs_u64_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<u64> {
        self.obs_key(node, key).and_then(Value::as_u64)
    }

    fn obs_bool_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<bool> {
        self.obs_key(node, key).and_then(Value::as_bool)
    }

    fn obs_str_key(&self, node: SymbolId, key: &crate::ObsKey) -> Option<&str> {
        self.obs_key(node, key).and_then(Value::as_str)
    }
}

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
///
/// A [`GuestMonitor`] call returns every event it read. `next_seq` is below
/// `latest_seq` when more arrived while it was reading.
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

/// Verdict bytes put in one report, well under the 64 KiB request limit.
const MAX_VERDICT_BYTES: usize = 32 * 1024;
/// Id, description and scenario of one property, which share a report with up
/// to about 20 KiB of evidence.
const MAX_METADATA_BYTES: usize = 16 * 1024;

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
///
/// A failed call can be retried. Reports stay queued until the host
/// acknowledges them, and the host ignores ones it already has. After
/// [`GuestMonitor::observe`] fails, repeating it with the same arguments
/// completes that observation and does not add a second one.
#[derive(Clone, Debug)]
pub struct GuestMonitor {
    monitor: LtlMonitor,
    self_node: Option<String>,
    fail_fast: Vec<bool>,
    registered_meta: Vec<Value>,
    /// Names this registration so repeating it finds the same monitor.
    registration: String,
    cursor_seq: u64,
    last_ns: u64,
    /// Violations already queued for the host, per property.
    queued_violations: Vec<usize>,
    /// Reports the host has not acknowledged yet, oldest first.
    outbox: VecDeque<Value>,
    /// Names this object's observations. Unlike `registration`, a monitor that
    /// takes over another's registration does not share it.
    instance: String,
    /// Observation whose `observe` call has not succeeded yet.
    unconfirmed: Option<Unconfirmed>,
    observations: u64,
    /// Last cursor queued as an acknowledgement.
    acked_seq: u64,
    /// Host-assigned id, present once registered.
    host_id: Option<u64>,
    /// Final verdicts, kept so a failed `finish` can be sent again.
    verdicts: Option<Vec<LtlPropertyResult>>,
    finished: bool,
}

impl GuestMonitor {
    /// Builds a guest monitor with explicit cluster `node_names` and native
    /// Rust [`LtlProperty`] formulas. The first call that talks to the host
    /// registers it. Use [`GuestMonitor::start`] to register immediately.
    /// Clone a monitor only to use the copy in another fork: copies report to
    /// the host as the same monitor.
    pub fn new(node_names: Vec<String>, properties: Vec<LtlProperty>) -> Self {
        Self::new_with_symbols(node_names, &[], properties)
    }

    /// Builds a guest monitor pre-seeded with up-front canonical `symbols`
    /// (`SymbolId(0..symbols.len())`).
    pub fn new_with_symbols(
        node_names: Vec<String>,
        symbols: &[String],
        properties: Vec<LtlProperty>,
    ) -> Self {
        let registered_meta = properties
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "description": p.description,
                    "scenario": p.scenario,
                    "has_implication": p.formula.has_implication(),
                    "require_antecedent": p.require_antecedent,
                })
            })
            .collect();
        Self {
            self_node: node_names.first().cloned(),
            fail_fast: properties.iter().map(|p| p.fail_fast).collect(),
            queued_violations: vec![0; properties.len()],
            monitor: LtlMonitor::new_with_symbols(node_names, symbols, properties, true),
            registered_meta,
            registration: unique_name(),
            cursor_seq: 0,
            last_ns: 0,
            outbox: VecDeque::new(),
            instance: unique_name(),
            unconfirmed: None,
            observations: 0,
            acked_seq: 0,
            host_id: None,
            verdicts: None,
            finished: false,
        }
    }

    /// Names this monitor's registration, which is otherwise unique to the
    /// object. A monitor rebuilt with the same name and properties takes over
    /// the registration, so a retry of [`GuestMonitor::start`] should use
    /// [`GuestMonitor::start_named`]. Names are per node. Call before
    /// registering.
    pub fn named(mut self, registration: impl Into<String>) -> Self {
        self.registration = registration.into();
        self
    }

    /// Like [`GuestMonitor::start`], and safe to repeat if it fails or is
    /// cancelled. See [`GuestMonitor::named`].
    pub fn start_named(
        registration: impl Into<String>,
        properties: Vec<LtlProperty>,
    ) -> Result<Self> {
        let meta = crate::sim::meta().context("reading /meta for GuestMonitor")?;
        let symbols = symbols_from_meta(&meta);
        let mut mon = Self::new_with_symbols(node_names_from_meta(&meta), &symbols, properties)
            .named(registration);
        mon.register()?;
        Ok(mon)
    }

    /// Async version of [`GuestMonitor::start_named`].
    pub async fn start_named_async(
        registration: impl Into<String>,
        properties: Vec<LtlProperty>,
    ) -> Result<Self> {
        let meta = crate::sim::meta_async()
            .await
            .context("reading /meta for GuestMonitor")?;
        let symbols = symbols_from_meta(&meta);
        let mut mon = Self::new_with_symbols(node_names_from_meta(&meta), &symbols, properties)
            .named(registration);
        mon.register_async().await?;
        Ok(mon)
    }

    /// Reads cluster node names from `GET /meta`, constructs the monitor, and
    /// registers it with `POST /sim/ltl` so the host enforces driver liveness.
    /// If this fails after the host registered the monitor, the run fails
    /// because nothing finishes it. Use [`GuestMonitor::start_named`] to retry.
    pub fn start(properties: Vec<LtlProperty>) -> Result<Self> {
        let meta = crate::sim::meta().context("reading /meta for GuestMonitor")?;
        let symbols = symbols_from_meta(&meta);
        let mut mon = Self::new_with_symbols(node_names_from_meta(&meta), &symbols, properties);
        mon.register()?;
        Ok(mon)
    }

    /// Async version of [`GuestMonitor::start`].
    pub async fn start_async(properties: Vec<LtlProperty>) -> Result<Self> {
        let meta = crate::sim::meta_async()
            .await
            .context("reading /meta for GuestMonitor")?;
        let symbols = symbols_from_meta(&meta);
        let mut mon = Self::new_with_symbols(node_names_from_meta(&meta), &symbols, properties);
        mon.register_async().await?;
        Ok(mon)
    }

    /// Registers this driver and its properties with `POST /sim/ltl`.
    pub fn register(&mut self) -> Result<()> {
        if self.host_id.is_none() {
            self.check_metadata()?;
            let resp = crate::sim::ltl(self.registration())?;
            self.accept_registration(&resp)?;
        }
        Ok(())
    }

    /// Async version of [`GuestMonitor::register`].
    pub async fn register_async(&mut self) -> Result<()> {
        if self.host_id.is_none() {
            self.check_metadata()?;
            let resp = crate::sim::ltl_async(self.registration()).await?;
            self.accept_registration(&resp)?;
        }
        Ok(())
    }

    /// Emits one structured observation `(node, key, value)` to the host feed
    /// (`POST /sim/observe`) and drains the feed through it, so all preceding
    /// infrastructure events and this observation are evaluated in canonical
    /// `(seq, cluster_ns)` order.
    pub fn observe(
        &mut self,
        node: Option<&str>,
        key: &str,
        value: impl Serialize,
    ) -> Result<u64> {
        let request = self.observation(node, key, serde_json::to_value(value)?);
        if let Some(request) = request {
            let resp = crate::sim::call("observe", request)?;
            self.accept_observation(&resp)?;
        }
        self.poll()?;
        self.ensure_consumed()
    }

    /// Async version of [`GuestMonitor::observe`].
    pub async fn observe_async(
        &mut self,
        node: Option<&str>,
        key: &str,
        value: impl Serialize,
    ) -> Result<u64> {
        let request = self.observation(node, key, serde_json::to_value(value)?);
        if let Some(request) = request {
            let resp = crate::sim::call_async("observe", request).await?;
            self.accept_observation(&resp)?;
        }
        self.poll_async().await?;
        self.ensure_consumed()
    }

    /// Emits one structured observation addressed by canonical [`crate::SymbolDef`]
    /// key (`key_id`) and optional numeric `node_id`.
    pub fn observe_id(
        &mut self,
        node_id: Option<u32>,
        key: crate::SymbolDef,
        value: impl Serialize,
    ) -> Result<u64> {
        let request = self.observation_id(node_id, key, serde_json::to_value(value)?);
        if let Some(request) = request {
            let resp = crate::sim::call("observe", request)?;
            self.accept_observation(&resp)?;
        }
        self.poll()?;
        self.ensure_consumed()
    }

    /// Async version of [`GuestMonitor::observe_id`].
    pub async fn observe_id_async(
        &mut self,
        node_id: Option<u32>,
        key: crate::SymbolDef,
        value: impl Serialize,
    ) -> Result<u64> {
        let request = self.observation_id(node_id, key, serde_json::to_value(value)?);
        if let Some(request) = request {
            let resp = crate::sim::call_async("observe", request).await?;
            self.accept_observation(&resp)?;
        }
        self.poll_async().await?;
        self.ensure_consumed()
    }

    /// Emits one structured observation addressed by a first-class
    /// [`crate::ObsKey`] object (registering pending symbols transparently if
    /// needed).
    pub fn observe_key(
        &mut self,
        node_id: Option<u32>,
        key: &crate::ObsKey,
        value: impl Serialize,
    ) -> Result<u64> {
        if key.id().is_none() {
            let _ = crate::sim::flush_pending_symbols()?;
        }
        let id = key
            .id()
            .with_context(|| format!("ObsKey {:?} was not bound after registration", key.name()))?;
        self.observe_id(node_id, crate::SymbolDef::new(id, key.name()), value)
    }

    /// Async version of [`GuestMonitor::observe_key`].
    pub async fn observe_key_async(
        &mut self,
        node_id: Option<u32>,
        key: &crate::ObsKey,
        value: impl Serialize,
    ) -> Result<u64> {
        if key.id().is_none() {
            let _ = crate::sim::flush_pending_symbols_async().await?;
        }
        let id = key
            .id()
            .with_context(|| format!("ObsKey {:?} was not bound after registration", key.name()))?;
        self.observe_id_async(node_id, crate::SymbolDef::new(id, key.name()), value)
            .await
    }

    /// Non-blocking drain of every ordered event available from
    /// `POST /sim/feed`. Errors loudly if the host reports a delivery gap.
    pub fn poll(&mut self) -> Result<FeedBatch> {
        self.drain(None)
    }

    /// Async version of [`GuestMonitor::poll`].
    pub async fn poll_async(&mut self) -> Result<FeedBatch> {
        self.drain_async(None).await
    }

    /// Long-polls `POST /sim/feed` until either a new event arrives or canonical
    /// cluster virtual time reaches the earliest of `until_ns` and the next
    /// instant a pending obligation can expire (waking deterministically even
    /// during completely quiet intervals).
    pub fn wait_next(&mut self, until_ns: Option<u64>) -> Result<FeedBatch> {
        let wake = self.wake_ns(until_ns);
        self.drain(wake)
    }

    /// Async version of [`GuestMonitor::wait_next`].
    pub async fn wait_next_async(&mut self, until_ns: Option<u64>) -> Result<FeedBatch> {
        let wake = self.wake_ns(until_ns);
        self.drain_async(wake).await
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
    ///
    /// Fails without deciding anything if the feed cannot be drained. Once
    /// verdicts exist they are fixed, and calling again resends them until the
    /// host acknowledges.
    pub fn finish_with_cutoff(&mut self, budget_cutoff: bool) -> Result<Vec<LtlPropertyResult>> {
        if self.verdicts.is_none() {
            self.poll()?;
        }
        let verdicts = self.decide(budget_cutoff);
        if !self.finished {
            let (parts, last) = self.final_reports(&verdicts);
            self.flush()?;
            for part in parts {
                crate::sim::ltl(part)?;
            }
            crate::sim::ltl(last)?;
            self.finished = true;
        }
        Ok(verdicts)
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
        if self.verdicts.is_none() {
            self.poll_async().await?;
        }
        let verdicts = self.decide(budget_cutoff);
        if !self.finished {
            let (parts, last) = self.final_reports(&verdicts);
            self.flush_async().await?;
            for part in parts {
                crate::sim::ltl_async(part).await?;
            }
            crate::sim::ltl_async(last).await?;
            self.finished = true;
        }
        Ok(verdicts)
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

    /// Every later report repeats a property's metadata next to its evidence, so
    /// refuse now what could not be reported then.
    fn check_metadata(&self) -> Result<()> {
        for meta in &self.registered_meta {
            let size = meta.to_string().len();
            if size > MAX_METADATA_BYTES {
                let id: String = meta["id"].as_str().unwrap_or("").chars().take(40).collect();
                bail!(
                    "LTL property {id:?} has {size} bytes of id, description and scenario; the limit is {MAX_METADATA_BYTES}"
                );
            }
        }
        Ok(())
    }

    fn registration(&self) -> Value {
        json!({
            "action": "register",
            "registration": self.registration,
            "properties": self.registered_meta,
        })
    }

    /// Verdicts as reports that each fit in one request, the last being
    /// `finish`. Violations already went out on their own and the host has the
    /// descriptions, so only the outcome is repeated here.
    fn final_reports(&self, verdicts: &[LtlPropertyResult]) -> (Vec<Value>, Value) {
        let report = |action: &str, results: &[LtlPropertyResult]| {
            self.addressed(json!({ "action": action, "results": results }))
        };
        let results: Vec<LtlPropertyResult> = verdicts
            .iter()
            .cloned()
            .map(|mut r| {
                r.violations.clear();
                r.description = None;
                r
            })
            .collect();
        let mut parts = Vec::new();
        let (mut start, mut size) = (0, 0);
        for (idx, result) in results.iter().enumerate() {
            let len = json!(result).to_string().len() + 1;
            if idx > start && size + len > MAX_VERDICT_BYTES {
                parts.push(report("verdicts", &results[start..idx]));
                (start, size) = (idx, 0);
            }
            size += len;
        }
        (parts, report("finish", &results[start..]))
    }

    fn accept_registration(&mut self, resp: &Value) -> Result<()> {
        let id = resp.get("monitor").and_then(Value::as_u64);
        self.host_id = Some(id.context("/sim/ltl register returned no monitor id")?);
        Ok(())
    }

    fn addressed(&self, mut body: Value) -> Value {
        body["monitor"] = json!(self.host_id);
        body
    }

    fn wake_ns(&self, until_ns: Option<u64>) -> Option<u64> {
        [until_ns, self.monitor.next_wake_ns()]
            .into_iter()
            .flatten()
            .min()
    }

    fn feed_request(&self, wait_until_ns: Option<u64>, drained: Option<&Drained>) -> Value {
        json!({
            "since_seq": self.cursor_seq,
            "wait_until_ns": wait_until_ns,
            "max_events": drained.map(|d| d.through_seq.saturating_sub(self.cursor_seq)),
        })
    }

    /// Request for an observation, or `None` if the host already has it and only
    /// reading it back failed. An identical one that has not succeeded yet keeps
    /// its id, which is how the host recognizes the retry.
    fn observation(&mut self, node: Option<&str>, key: &str, value: Value) -> Option<Value> {
        let request = json!({ "node": node, "key": key, "value": value });
        self.stage_observation_request(request)
    }

    fn observation_id(
        &mut self,
        node_id: Option<u32>,
        key: crate::SymbolDef,
        value: Value,
    ) -> Option<Value> {
        let request = json!({ "node_id": node_id, "key_id": key.id, "value": value });
        self.stage_observation_request(request)
    }

    fn stage_observation_request(&mut self, request: Value) -> Option<Value> {
        let pending = match self.unconfirmed.take() {
            Some(pending) if pending.request == request => pending,
            _ => {
                self.observations += 1;
                Unconfirmed { request, seq: None }
            }
        };
        let pending = self.unconfirmed.insert(pending);
        pending.seq.is_none().then(|| {
            let mut request = pending.request.clone();
            request["id"] = json!(format!("{}#{}", self.instance, self.observations));
            request
        })
    }

    fn accept_observation(&mut self, resp: &Value) -> Result<()> {
        let seq = resp.get("seq").and_then(Value::as_u64);
        let seq = seq.context("/sim/observe returned no sequence number")?;
        if let Some(pending) = &mut self.unconfirmed {
            pending.seq = Some(seq);
        }
        Ok(())
    }

    /// Reads pages through the newest event at the time of the first response.
    /// Later arrivals wait for the next call, so a busy feed cannot hold it.
    fn drain(&mut self, mut wait_until_ns: Option<u64>) -> Result<FeedBatch> {
        self.register()?;
        self.flush()?;
        let mut drained: Option<Drained> = None;
        loop {
            let raw = crate::sim::call("feed", self.feed_request(wait_until_ns.take(), drained.as_ref()))?;
            let caught_up = self.ingest(raw, &mut drained)?;
            self.flush()?;
            if caught_up {
                let drained = drained.context("/sim/feed returned no batch")?;
                return Ok(drained.batch);
            }
        }
    }

    async fn drain_async(&mut self, mut wait_until_ns: Option<u64>) -> Result<FeedBatch> {
        self.register_async().await?;
        self.flush_async().await?;
        let mut drained: Option<Drained> = None;
        loop {
            let request = self.feed_request(wait_until_ns.take(), drained.as_ref());
            let raw = crate::sim::call_async("feed", request).await?;
            let caught_up = self.ingest(raw, &mut drained)?;
            self.flush_async().await?;
            if caught_up {
                let drained = drained.context("/sim/feed returned no batch")?;
                return Ok(drained.batch);
            }
        }
    }

    /// Applies one page and folds it into `drained`. Returns whether the drain
    /// is complete. Time advances past the final event only then, because an
    /// event on a later page may satisfy an obligation that would otherwise
    /// expire.
    fn ingest(&mut self, raw: Value, drained: &mut Option<Drained>) -> Result<bool> {
        let mut batch: FeedBatch =
            serde_json::from_value(raw).context("decoding /sim/feed batch")?;
        if let Some(gap) = batch.gap {
            bail!(
                "LTL event feed delivery gap detected: expected seq {}, oldest available seq {}",
                gap.expected_seq,
                gap.first_available_seq
            );
        }
        if batch.events.is_empty() && self.cursor_seq < batch.latest_seq {
            bail!(
                "LTL event feed stalled at seq {} of {}",
                self.cursor_seq,
                batch.latest_seq
            );
        }
        // A page can run past the end of this drain. The rest is read next time.
        let through_seq = drained.as_ref().map_or(batch.latest_seq, |d| d.through_seq);
        batch.events.retain(|ev| ev.seq <= through_seq);
        for ev in &batch.events {
            let expected = self.cursor_seq.saturating_add(1);
            if ev.seq != expected {
                bail!("LTL event feed sequence gap: expected seq {expected}, got seq {}", ev.seq);
            }
            self.cursor_seq = ev.seq;
            self.last_ns = self.last_ns.max(ev.cluster_ns);
            apply_feed_event(&mut self.monitor, ev);
        }
        let all = match drained {
            Some(all) => {
                all.batch.latest_seq = batch.latest_seq;
                all.batch.events.extend(batch.events);
                all
            }
            None => drained.insert(Drained { through_seq, batch }),
        };
        all.batch.next_seq = self.cursor_seq;
        let complete = self.cursor_seq >= through_seq;
        if complete {
            // Every event up to the first response's clock has been applied.
            self.last_ns = self.last_ns.max(all.batch.cluster_ns);
            all.batch.cluster_ns = self.last_ns;
            self.monitor.advance_time(self.last_ns);
        }
        self.queue_reports(None);
        Ok(complete)
    }

    fn ensure_consumed(&mut self) -> Result<u64> {
        if let Some(seq) = self.unconfirmed.as_ref().and_then(|p| p.seq)
            && self.cursor_seq < seq
        {
            bail!(
                "LTL event feed ended at seq {} before observation {seq}",
                self.cursor_seq
            );
        }
        self.unconfirmed = None;
        Ok(self.last_ns)
    }

    fn decide(&mut self, budget_cutoff: bool) -> Vec<LtlPropertyResult> {
        if let Some(verdicts) = &self.verdicts {
            return verdicts.clone();
        }
        let verdicts = self
            .monitor
            .finalize_with_cutoff(self.last_ns, budget_cutoff);
        // The driver is ending anyway. Stopping the run here would cut off the
        // rest of its report.
        self.queue_reports(Some(false));
        self.verdicts.insert(verdicts).clone()
    }

    /// Queues what changed since the last call. Violations go first: closing an
    /// obligation withdraws the host's only other evidence of it. The
    /// acknowledgement goes last, once it covers everything before it.
    fn queue_reports(&mut self, fail_fast: Option<bool>) {
        let results = self.monitor.results(self.last_ns);
        for (idx, result) in results.iter().enumerate() {
            for violation in &result.violations[self.queued_violations[idx]..] {
                self.outbox.push_back(json!({
                    "action": "violation",
                    "violation": violation,
                    "fail_fast": fail_fast.unwrap_or(self.fail_fast[idx]),
                }));
            }
            self.queued_violations[idx] = result.violations.len();
        }
        for ob in self.monitor.drain_obligation_events() {
            self.outbox.push_back(if ob.opened {
                json!({
                    "action": "obligation_open",
                    "property_id": ob.property_id,
                    "obligation_hash": ob.obligation_hash,
                    "onset_ns": ob.at_ns,
                    "deadline_ns": ob.deadline_ns,
                    "definitive_on_expiry": ob.definitive_on_expiry,
                    "scenario": ob.scenario,
                })
            } else {
                json!({
                    "action": "obligation_close",
                    "property_id": ob.property_id,
                    "obligation_hash": ob.obligation_hash,
                })
            });
        }
        // The host uses the cursor only to judge obligations left open.
        if self.monitor.has_open_obligations() && self.acked_seq < self.cursor_seq {
            self.acked_seq = self.cursor_seq;
            self.outbox
                .push_back(json!({ "action": "ack", "seq": self.cursor_seq }));
        }
    }

    fn flush(&mut self) -> Result<()> {
        while let Some(report) = self.outbox.front() {
            crate::sim::ltl(self.addressed(report.clone()))?;
            self.outbox.pop_front();
        }
        Ok(())
    }

    async fn flush_async(&mut self) -> Result<()> {
        while let Some(report) = self.outbox.front() {
            crate::sim::ltl_async(self.addressed(report.clone())).await?;
            self.outbox.pop_front();
        }
        Ok(())
    }
}

/// An observation in progress.
#[derive(Clone, Debug)]
struct Unconfirmed {
    request: Value,
    /// Its place in the feed, once the host has it.
    seq: Option<u64>,
}

/// Pages read by one call, through the newest event of its first response.
#[derive(Debug)]
struct Drained {
    through_seq: u64,
    batch: FeedBatch,
}

/// Distinct for every monitor a node creates, including after a reboot that
/// repeats process ids.
fn unique_name() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!(
        "{}-{}-{now}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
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

fn symbols_from_meta(meta: &Value) -> Vec<String> {
    meta.get("symbols")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn seen(key: &'static str) -> LtlFormula {
        thunk(key, move |s: &SnapshotView<'_>| s.obs_i64("n", key).is_some())
    }

    fn never(key: &'static str) -> LtlFormula {
        always(not(seen(key)))
    }

    fn page(events: &[(u64, u64, &str)], latest_seq: u64, cluster_ns: u64) -> Value {
        let events: Vec<Value> = events
            .iter()
            .map(|(seq, ns, key)| {
                json!({
                    "seq": seq, "cluster_ns": ns, "node": "n", "kind": "observe",
                    "payload": { "key": key, "value": 1 },
                })
            })
            .collect();
        json!({
            "cluster_ns": cluster_ns, "next_seq": 0, "latest_seq": latest_seq,
            "woke_reason": "events", "events": events,
        })
    }

    fn violations(mon: &GuestMonitor) -> Vec<(String, bool)> {
        mon.outbox
            .iter()
            .filter(|m| m["action"] == "violation")
            .map(|m| {
                let id = m["violation"]["property_id"].as_str().unwrap();
                (id.to_string(), m["fail_fast"] == true)
            })
            .collect()
    }

    #[test]
    fn a_later_page_can_satisfy_an_obligation_before_its_deadline() {
        let prop = || {
            let recovers = eventually_within(Duration::from_nanos(100), seen("recovered"));
            LtlProperty::new("recovers", always(seen("lost").implies(recovers)))
        };
        // The host is already at 500 when it returns the first of two pages.
        let mut mon = GuestMonitor::new(vec!["n".into()], vec![prop()]);
        let mut drained = None;
        assert!(!mon.ingest(page(&[(1, 10, "lost")], 2, 500), &mut drained).unwrap());
        assert!(!mon.has_violation());
        assert!(mon.ingest(page(&[(2, 50, "recovered")], 2, 510), &mut drained).unwrap());
        assert!(!mon.has_violation());
        // The first response's clock. Time after it waits for the next call.
        assert_eq!(mon.cluster_ns(), 500);
        assert_eq!(drained.unwrap().batch.events.len(), 2);

        let mut late = GuestMonitor::new(vec!["n".into()], vec![prop()]);
        late.ingest(page(&[(1, 10, "lost")], 2, 500), &mut None).unwrap();
        late.ingest(page(&[(2, 400, "recovered")], 2, 510), &mut None).unwrap();
        assert!(late.has_violation());
    }

    #[test]
    fn gaps_and_stalls_are_errors() {
        let mut mon = GuestMonitor::new(vec!["n".into()], vec![]);
        assert!(mon.ingest(page(&[(2, 10, "k")], 2, 20), &mut None).is_err());
        assert!(mon.ingest(page(&[], 2, 20), &mut None).is_err());
        let mut gap = page(&[], 9, 20);
        gap["gap"] = json!({ "expected_seq": 1, "first_available_seq": 5 });
        assert!(mon.ingest(gap, &mut None).is_err());
    }

    #[test]
    fn each_propertys_violation_is_queued_once_whatever_the_order() {
        let mut mon = GuestMonitor::new(
            vec!["n".into()],
            vec![
                LtlProperty::new("first", never("a")),
                LtlProperty::new("second", never("b")).fail_fast(false),
            ],
        );
        mon.ingest(page(&[(1, 10, "b")], 1, 10), &mut None).unwrap();
        assert_eq!(violations(&mon), [("second".to_string(), false)]);
        // Still queued because the host has not acknowledged it.
        mon.ingest(page(&[(2, 20, "a")], 2, 20), &mut None).unwrap();
        assert_eq!(
            violations(&mon),
            [("second".to_string(), false), ("first".to_string(), true)]
        );
    }

    #[test]
    fn verdicts_are_fixed_once_decided() {
        let pending = LtlProperty::new("pending", eventually(seen("never")));
        let mut mon = GuestMonitor::new(vec!["n".into()], vec![pending]);
        mon.ingest(page(&[(1, 10, "k")], 1, 10), &mut None).unwrap();
        let first = mon.decide(true);
        assert_eq!(first[0].status, LtlPropertyStatus::Inconclusive);
        assert!(!mon.finished);
        assert_eq!(mon.decide(false), first);
    }

    fn actions(mon: &GuestMonitor) -> Vec<&str> {
        mon.outbox
            .iter()
            .map(|m| m["action"].as_str().unwrap())
            .collect()
    }

    fn recovers() -> LtlProperty {
        let recovers = eventually_within(Duration::from_nanos(100), seen("recovered"));
        LtlProperty::new("recovers", always(seen("lost").implies(recovers)))
    }

    #[test]
    fn a_drain_ends_at_the_first_responses_newest_event() {
        let mut mon = GuestMonitor::new(vec!["n".into()], vec![recovers()]);
        let mut drained = None;
        assert!(!mon.ingest(page(&[(1, 10, "lost")], 2, 50), &mut drained).unwrap());
        // The next page is cut at event 2 even if the host sends more, because
        // an obligation opened by event 3 might be met by one still unread.
        let request = mon.feed_request(None, drained.as_ref());
        assert_eq!(request["max_events"], 1);
        let busy = page(&[(2, 20, "k"), (3, 60, "lost")], 9, 900);
        assert!(mon.ingest(busy, &mut drained).unwrap());
        let batch = drained.unwrap().batch;
        assert_eq!((batch.next_seq, batch.latest_seq), (2, 9));
        assert_eq!(mon.cluster_ns(), 50);
        assert!(!mon.has_violation());
        mon.ingest(page(&[(3, 60, "lost")], 3, 70), &mut None).unwrap();
        assert_eq!(mon.cursor_seq, 3);
    }

    #[test]
    fn violations_precede_closes_and_the_acknowledgement_comes_last() {
        let mut mon = GuestMonitor::new(vec!["n".into()], vec![recovers()]);
        mon.ingest(page(&[(1, 10, "lost")], 1, 10), &mut None).unwrap();
        let sent = actions(&mon);
        assert!(sent.contains(&"obligation_open"));
        assert_eq!(sent.last(), Some(&"ack"));
        assert_eq!(mon.outbox.back().unwrap()["seq"], 1);

        mon.outbox.clear();
        mon.ingest(page(&[], 1, 500), &mut None).unwrap();
        let sent = actions(&mon);
        assert_eq!(sent[0], "violation");
        assert!(sent[1..].iter().all(|a| *a == "obligation_close"), "{sent:?}");
    }

    #[test]
    fn large_evidence_still_fits_in_control_requests() {
        let limit = falsim_sdk::sim::MAX_REQUEST_BYTES / 2;
        let wanted = eventually_within(
            Duration::from_nanos(1_000),
            thunk("value", |s: &SnapshotView<'_>| s.obs_str("n", "value").is_none()),
        );
        let props = (0..8)
            .map(|i| LtlProperty::new(format!("p{i}"), always(wanted.clone())))
            .collect();
        let mut mon = GuestMonitor::new(vec!["n".into()], props);
        for seq in 1..=32u64 {
            let mut batch = page(&[(seq, seq, "value")], seq, seq);
            batch["events"][0]["payload"]["value"] = json!(format!("{seq}-{}", "é".repeat(3_000)));
            mon.ingest(batch, &mut None).unwrap();
        }
        mon.ingest(page(&[], 32, 5_000), &mut None).unwrap();
        let verdicts = mon.decide(false);
        assert_eq!(violations(&mon).len(), 8);
        assert!(verdicts.iter().all(|r| !r.violations[0].proof.is_empty()));
        let (parts, last) = mon.final_reports(&verdicts);
        for report in mon.outbox.iter().chain(&parts).chain([&last]) {
            assert!(report.to_string().len() < limit);
        }
    }

    #[test]
    fn violations_found_at_the_end_are_reported_without_stopping_the_run() {
        let pending = LtlProperty::new("pending", eventually(seen("never")));
        let mut mon = GuestMonitor::new(vec!["n".into()], vec![pending]);
        mon.ingest(page(&[(1, 10, "k")], 1, 10), &mut None).unwrap();
        let verdicts = mon.decide(false);
        assert_eq!(violations(&mon), [("pending".to_string(), false)]);
        let (parts, report) = mon.final_reports(&verdicts);
        assert!(parts.is_empty());
        assert_eq!(report["results"][0]["status"], "fail");
        assert!(report["results"][0].get("violations").is_none());
        assert_eq!(verdicts[0].violations.len(), 1);
    }

    #[test]
    fn verdicts_for_many_properties_are_split_across_requests() {
        let props = (0..500)
            .map(|i| LtlProperty::new(format!("p{i}"), always(pure(true))).description("d"))
            .collect();
        let mut mon = GuestMonitor::new(vec!["n".into()], props);
        mon.ingest(page(&[(1, 1_000_000_000, "k")], 1, 1_000_000_000), &mut None)
            .unwrap();
        let verdicts = mon.decide(false);
        let (parts, last) = mon.final_reports(&verdicts);
        assert!(!parts.is_empty());
        let mut ids = Vec::new();
        for (idx, report) in parts.iter().chain([&last]).enumerate() {
            assert!(report.to_string().len() < 40 * 1024);
            assert_eq!(report["action"] == "finish", idx == parts.len());
            let results = report["results"].as_array().unwrap();
            ids.extend(results.iter().map(|r| r["id"].clone()));
        }
        assert!(ids.iter().eq(verdicts.iter().map(|r| &r.id)));
    }

    #[test]
    fn a_repeated_observation_is_sent_until_the_host_has_it() {
        let mut mon = GuestMonitor::new(vec!["n".into()], vec![]).named("m");
        let first = mon.observation(None, "k", json!(1)).unwrap();
        // The reply was lost, so the same request goes out again.
        assert_eq!(mon.observation(None, "k", json!(1)).unwrap(), first);
        mon.accept_observation(&json!({ "seq": 1 })).unwrap();
        // Reading it back failed. The host must not get it a second time.
        assert!(mon.ensure_consumed().is_err());
        assert!(mon.observation(None, "k", json!(1)).is_none());
        mon.cursor_seq = 1;
        mon.ensure_consumed().unwrap();
        // Confirmed, so the same value again is a new observation.
        let second = mon.observation(None, "k", json!(1)).unwrap();
        assert_ne!(second["id"], first["id"]);

        // A monitor that takes over the registration observes on its own.
        let mut next = GuestMonitor::new(vec!["n".into()], vec![]).named("m");
        assert_eq!(next.registration, mon.registration);
        assert_ne!(next.observation(None, "k", json!(0)).unwrap()["id"], first["id"]);
    }

    #[test]
    fn metadata_that_could_not_be_reported_later_is_refused_at_once() {
        let with = |id: usize, description: usize| {
            let prop = LtlProperty::new("i".repeat(id), pure(true));
            let prop = prop.description("d".repeat(description));
            GuestMonitor::new(vec!["n".into()], vec![prop]).check_metadata()
        };
        assert!(with(100, 10_000).is_ok());
        assert!(with(64_850, 0).is_err());
        assert!(with(1, 62 * 1024).is_err());
    }

    #[test]
    fn a_quiet_run_does_not_pass_something_that_never_happened() {
        let prop = eventually_within(Duration::from_secs(1), seen("ready"));
        let mut mon = GuestMonitor::new(vec!["n".into()], vec![LtlProperty::new("p", prop)]);
        mon.ingest(page(&[], 0, 2_000_000_000), &mut None).unwrap();
        assert_eq!(mon.decide(false)[0].status, LtlPropertyStatus::Fail);
    }

    #[test]
    fn every_monitor_has_its_own_registration() {
        let new = || GuestMonitor::new(vec!["n".into()], vec![]).registration;
        assert_ne!(new(), new());
        let mon = GuestMonitor::new(vec!["n".into()], vec![]);
        assert_eq!(mon.registration(), mon.registration());
    }
}
