//! Unified streaming [`LtlMonitor`] powering both live online cluster execution
//! (`ClusterObserver`) and offline retroactive trace evaluation over native
//! Rust [`LtlProperty`] formulas.
//!
//! [`LtlMonitor`] is `Clone + Send + Sync` (cloning in nanoseconds via `Arc`
//! thunks) so warm-root snapshots in `falsim explore` pass in-flight temporal
//! residuals and [`ClusterSnapshot`] state directly to child branches without
//! replaying from `t = 0`.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::hash::{Hash, Hasher};

use crate::net_log::NetEvent;
use crate::symbol::SymbolId;
use crate::{Event, Trace};

use super::dsl::{LtlProperty, RustDomain, ThunkFn};
use super::engine::{
    EvalError, Evaluator, EventuallyViolation, Formula, Residual, StopDefault, Syntax,
    UntilViolation, Value, Violation, stop_default, stop_default_antecedent_hits,
};
use super::snapshot::{
    AccessedFacts, ClusterSnapshot, SnapshotEvent, VirtualTime, decode_guest_event, decode_net_event,
};
use super::spec::{LtlFact, LtlPropertyResult, LtlPropertyStatus, LtlViolation};

/// Frontier signal emitted when a property opens a new active temporal
/// obligation (e.g. an `Eventually`/`Until` recovery window or `Implies`
/// antecedent) at virtual time `at_ns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObligationFrontier {
    pub property_hash: u64,
    pub obligation_hash: u64,
    pub at_ns: u64,
}

/// Lifecycle transition emitted when a temporal obligation opens or closes,
/// used by guest-side drivers to report pending recovery windows to the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObligationEvent {
    pub property_id: String,
    pub property_hash: u64,
    pub obligation_hash: u64,
    pub at_ns: u64,
    pub deadline_ns: Option<u64>,
    pub definitive_on_expiry: bool,
    pub scenario: Option<String>,
    pub opened: bool,
}

#[derive(Clone, Debug)]
struct ActiveProperty {
    id: String,
    description: Option<String>,
    scenario: Option<String>,
    fail_fast: bool,
    require_antecedent: bool,
    max_pending_residuals: Option<usize>,
    property_hash: u64,
    formula: Formula<RustDomain>,
    has_implication: bool,
    residual: Option<Residual<RustDomain>>,
    /// Antecedents followed only to learn whether the property was vacuous.
    /// Dropped at the first hit, and kept after the formula itself is decided.
    undecided: Vec<Residual<RustDomain>>,
    terminated: bool,
    inconclusive: bool,
    antecedent_hits: u64,
    steps_evaluated: usize,
    violations: Vec<LtlViolation>,
    active_obligations: BTreeMap<u64, (Option<u64>, bool)>,
    seen_obligations: BTreeSet<u64>,
    new_obligations: Vec<ObligationFrontier>,
    obligation_events: Vec<ObligationEvent>,
}

/// Cloneable streaming LTL monitor shared across online runs, in-process
/// branched explorations, and offline trace evaluation.
#[derive(Clone, Debug)]
pub struct LtlMonitor {
    node_names: Vec<String>,
    node_ids: Vec<SymbolId>,
    network_sym: SymbolId,
    cluster_sym: SymbolId,
    snapshot: ClusterSnapshot,
    properties: Vec<ActiveProperty>,
    needs_full_trace: bool,
    stop_on_first_violation: bool,
    finalized: bool,
}

impl LtlMonitor {
    /// Build a live streaming monitor from native Rust [`LtlProperty`] formulas.
    pub fn new(
        node_names: Vec<String>,
        properties: Vec<LtlProperty>,
        stop_on_first_violation: bool,
    ) -> Self {
        Self::new_with_symbols(node_names, &[], properties, stop_on_first_violation)
    }

    /// Build a live streaming monitor whose snapshot symbol table is pre-seeded
    /// with up-front canonical `upfront_symbols` (`0..upfront_symbols.len()`).
    pub fn new_with_symbols(
        node_names: Vec<String>,
        upfront_symbols: &[String],
        properties: Vec<LtlProperty>,
        stop_on_first_violation: bool,
    ) -> Self {
        let mut snapshot = ClusterSnapshot::with_nodes_and_symbols(&node_names, upfront_symbols);
        let node_ids: Vec<SymbolId> = node_names
            .iter()
            .map(|name| snapshot.symbols.intern(name))
            .collect();
        let network_sym = snapshot.symbols.intern("network");
        let cluster_sym = snapshot.symbols.intern("cluster");
        let mut active = Vec::with_capacity(properties.len());
        let mut needs_full_trace = false;
        for prop in properties {
            needs_full_trace |= prop.full_trace_records;
            let formula = prop.formula.into_nnf();
            let has_implication = formula.has_implication();
            let property_hash = hash_str(&prop.id);
            active.push(ActiveProperty {
                id: prop.id,
                description: prop.description,
                scenario: prop.scenario,
                fail_fast: prop.fail_fast,
                require_antecedent: prop.require_antecedent,
                max_pending_residuals: prop.max_pending_residuals,
                property_hash,
                formula,
                has_implication,
                residual: None,
                undecided: Vec::new(),
                terminated: false,
                inconclusive: false,
                antecedent_hits: 0,
                steps_evaluated: 0,
                violations: Vec::new(),
                active_obligations: BTreeMap::new(),
                seen_obligations: BTreeSet::new(),
                new_obligations: Vec::new(),
                obligation_events: Vec::new(),
            });
        }
        Self {
            node_names,
            node_ids,
            network_sym,
            cluster_sym,
            snapshot,
            properties: active,
            needs_full_trace,
            stop_on_first_violation,
            finalized: false,
        }
    }

    /// Clone a warm-root monitor for a child branch: preserves the full
    /// streaming [`ClusterSnapshot`] and all in-flight [`Residual`]s, while
    /// resetting per-branch newly-opened frontier deltas.
    pub fn clone_for_branch(&self) -> Self {
        let mut out = self.clone();
        for prop in &mut out.properties {
            prop.new_obligations.clear();
            prop.obligation_events.clear();
        }
        out
    }

    /// Whether any registered property opted in to full guest trace record
    /// decoding (`Exec`, `Exit`, `Open`, `Unlink`, `Rename`, `Output`, `Console`).
    pub fn needs_full_trace_records(&self) -> bool {
        self.needs_full_trace
    }

    /// True when at least one `fail_fast` property has a confirmed violation.
    pub fn should_stop_fail_fast(&self) -> bool {
        self.properties
            .iter()
            .any(|p| p.fail_fast && !p.violations.is_empty())
    }

    /// True when any registered property (regardless of `fail_fast`) has at
    /// least one confirmed violation.
    pub fn has_any_violation(&self) -> bool {
        self.properties.iter().any(|p| !p.violations.is_empty())
    }

    /// Earliest active `within` deadline across all open residuals (ns).
    pub fn next_deadline_ns(&self) -> Option<u64> {
        self.properties
            .iter()
            .flat_map(|p| p.residual.iter().chain(&p.undecided))
            .filter_map(|r| r.next_deadline().map(|t| t.0))
            .min()
    }

    /// First instant at which [`Self::advance_time`] can expire an obligation.
    /// Bounds are inclusive, so a monitor woken at the deadline itself would
    /// find nothing to do and ask for the same instant again. A bound at the
    /// end of time never expires.
    pub fn next_wake_ns(&self) -> Option<u64> {
        self.next_deadline_ns().and_then(|d| d.checked_add(1))
    }

    /// Whether any reported obligation is still open.
    pub fn has_open_obligations(&self) -> bool {
        self.properties
            .iter()
            .any(|p| !p.active_obligations.is_empty())
    }

    /// Drain newly opened pending obligations (`OrEventually` / `Until` / active
    /// `Implies`) for coverage-guided exploration frontier scoring.
    pub fn drain_new_obligations(&mut self) -> Vec<ObligationFrontier> {
        let mut out = Vec::new();
        for prop in &mut self.properties {
            out.append(&mut prop.new_obligations);
        }
        out
    }

    /// Drain obligation open/close lifecycle events emitted since the last call.
    pub fn drain_obligation_events(&mut self) -> Vec<ObligationEvent> {
        let mut out = Vec::new();
        for prop in &mut self.properties {
            out.append(&mut prop.obligation_events);
        }
        out
    }

    /// Returns a reference to the current streaming cluster snapshot.
    pub fn snapshot(&self) -> &ClusterSnapshot {
        &self.snapshot
    }

    /// Feed a single structured observation `(node, step, ns, key, value)`
    /// directly into the streaming monitor (preserving repeated observations).
    pub fn observe(
        &mut self,
        node: impl Into<String>,
        key: impl Into<String>,
        value: serde_json::Value,
        ns: u64,
        step: Option<u64>,
    ) {
        if self.finalized {
            return;
        }
        let node = node.into();
        self.snapshot.apply_event(
            ns,
            node,
            step,
            SnapshotEvent::ObsUpdate {
                key: key.into(),
                value,
            },
        );
        self.step_all(VirtualTime(self.snapshot.now_ns));
    }

    /// Feed a pre-decoded [`SnapshotEvent`] directly into the streaming monitor.
    pub fn on_snapshot_event(
        &mut self,
        ns: u64,
        node: impl Into<String>,
        step: Option<u64>,
        ev: SnapshotEvent,
    ) {
        if self.finalized {
            return;
        }
        let node = node.into();
        self.snapshot.apply_event(ns, node, step, ev);
        self.step_all(VirtualTime(self.snapshot.now_ns));
    }

    /// Expires every bound that `cluster_ns` has passed. This is not an event:
    /// `next` still waits for one and predicates are not evaluated, so verdicts
    /// do not depend on when or how often time is advanced.
    pub fn advance_time(&mut self, cluster_ns: u64) {
        if self.finalized {
            return;
        }
        if let Some(deadline) = self.next_deadline_ns()
            && cluster_ns > deadline
        {
            self.snapshot.apply_time_tick(cluster_ns);
            self.step(VirtualTime(cluster_ns), true);
        }
    }

    /// Feed a guest kernel trace [`Event`] from `node_idx` stamped with canonical
    /// cluster virtual time `canonical_ns`.
    pub fn on_guest_event(&mut self, node_idx: usize, ev: &Event, canonical_ns: u64) {
        if self.finalized {
            return;
        }
        let events = decode_guest_event(ev, self.needs_full_trace);
        if events.is_empty() {
            self.advance_time(canonical_ns);
            return;
        }
        let node_sym = self.resolve_node_sym(node_idx);
        for snap_ev in events {
            self.snapshot
                .apply_event_sym(canonical_ns, node_sym, Some(ev.step), snap_ev);
            self.step_all(VirtualTime(self.snapshot.now_ns));
        }
    }

    /// Feed a cluster [`NetEvent`] (partition, heal, crash, restart, disk fault,
    /// clock step/drift, packet drop). High-volume `Tx`/`Deliver` frames are
    /// skipped unless a deadline expired.
    pub fn on_net_event(&mut self, event: &NetEvent) {
        if self.finalized {
            return;
        }
        let Some((ns, snap_ev)) = decode_net_event(event, &self.node_names) else {
            self.advance_time(event.ns());
            return;
        };
        self.snapshot
            .apply_event_sym(ns, self.network_sym, None, snap_ev);
        self.step_all(VirtualTime(self.snapshot.now_ns));
    }

    /// Feed a guest `http://falsim/signal/<name>` control signal.
    pub fn on_control_signal(&mut self, node_idx: usize, name: &str, payload: &str, ns: u64) {
        if self.finalized {
            return;
        }
        let node_sym = self.resolve_node_sym(node_idx);
        self.snapshot.apply_event_sym(
            ns,
            node_sym,
            None,
            SnapshotEvent::Signal {
                name: name.to_string(),
                payload: payload.to_string(),
            },
        );
        self.step_all(VirtualTime(self.snapshot.now_ns));
    }

    /// Feed a direct eBPF counter update from host/guest hooks.
    pub fn on_ebpf_counter(&mut self, node_idx: usize, key: &str, value: i64, ns: u64) {
        if self.finalized {
            return;
        }
        let node_sym = self.resolve_node_sym(node_idx);
        self.snapshot.apply_event_sym(
            ns,
            node_sym,
            None,
            SnapshotEvent::EbpfUpdate {
                key: key.to_string(),
                value,
            },
        );
        self.step_all(VirtualTime(self.snapshot.now_ns));
    }

    /// Feed a cluster quiescence boundary (all live nodes idle, network empty).
    pub fn on_quiescent(&mut self, cluster_ns: u64) {
        if self.finalized {
            return;
        }
        self.snapshot.apply_event_sym(
            cluster_ns,
            self.cluster_sym,
            None,
            SnapshotEvent::Quiescent,
        );
        self.step_all(VirtualTime(self.snapshot.now_ns));
    }

    /// Resolve all open temporal residuals at `end_ns` via [`stop_default`] and
    /// return the final per-property [`LtlPropertyResult`]s.
    pub fn finalize(&mut self, end_ns: u64) -> Vec<LtlPropertyResult> {
        self.finalize_with_cutoff(end_ns, false)
    }

    /// Resolve all open temporal residuals at `end_ns`. When `budget_cutoff` is
    /// true (the run or exploration budget ended early), pending obligations
    /// whose deadlines have not yet expired at `end_ns` are marked
    /// [`LtlPropertyStatus::Inconclusive`] while any already-confirmed or
    /// expired violation (including on the exact same tick) is preserved as
    /// [`LtlPropertyStatus::Fail`].
    pub fn finalize_with_cutoff(
        &mut self,
        end_ns: u64,
        budget_cutoff: bool,
    ) -> Vec<LtlPropertyResult> {
        let final_ns = self.snapshot.now_ns.max(end_ns);
        if !self.finalized {
            self.advance_time(final_ns);
            self.finalized = true;
            let cutoff = VirtualTime(final_ns);
            for prop in &mut self.properties {
                let residual = if prop.steps_evaluated == 0 && !prop.terminated {
                    Some(prop.unstarted(&self.snapshot, cutoff))
                } else {
                    prop.residual.take()
                };
                let undecided = std::mem::take(&mut prop.undecided);
                if !prop.violations.is_empty() && self.stop_on_first_violation {
                    continue;
                }
                if budget_cutoff {
                    let vacuity_open = prop.require_antecedent
                        && prop.antecedent_hits == 0
                        && (!undecided.is_empty()
                            || residual
                                .as_ref()
                                .is_some_and(|r| !r.pending_antecedents().is_empty()));
                    prop.inconclusive =
                        vacuity_open || residual.as_ref().is_some_and(Residual::awaits_outcome);
                    continue;
                }
                let held = undecided
                    .iter()
                    .filter(|r| matches!(stop_default(r, cutoff), Some(StopDefault::True(_))))
                    .count() as u64;
                let nested: u64 = residual
                    .iter()
                    .chain(&undecided)
                    .map(|r| stop_default_antecedent_hits(r, cutoff))
                    .fold(held, u64::saturating_add);
                prop.antecedent_hits = prop.antecedent_hits.saturating_add(nested);
                if let Some(StopDefault::False(violation)) =
                    residual.as_ref().and_then(|r| stop_default(r, cutoff))
                {
                    prop.violations.push(build_violation(
                        &prop.id,
                        prop.description.as_deref(),
                        prop.scenario.as_deref(),
                        &violation,
                        cutoff,
                    ));
                }
            }
        }
        self.results(final_ns)
    }

    /// Snapshot current per-property results.
    pub fn results(&self, end_ns: u64) -> Vec<LtlPropertyResult> {
        let final_ns = self.snapshot.now_ns.max(end_ns);
        self.properties
            .iter()
            .map(|p| {
                let status = if !p.violations.is_empty() {
                    LtlPropertyStatus::Fail
                } else if p.inconclusive {
                    LtlPropertyStatus::Inconclusive
                } else if p.require_antecedent && p.has_implication && p.antecedent_hits == 0 {
                    LtlPropertyStatus::Unmet
                } else {
                    LtlPropertyStatus::Pass
                };
                LtlPropertyResult {
                    id: p.id.clone(),
                    description: p.description.clone(),
                    status,
                    has_implication: p.has_implication,
                    require_antecedent: p.require_antecedent,
                    antecedent_hits: p.antecedent_hits,
                    steps_evaluated: p.steps_evaluated,
                    end_ns: final_ns,
                    violations: p.violations.clone(),
                }
            })
            .collect()
    }

    /// Offline evaluation. Guest events must carry cluster time, which a node's
    /// own clock only is while nothing has reset or adjusted it. Merge-sort recorded per-node traces and `network.bin`
    /// events by `(cluster_ns, node_idx, step)` and drive the exact same
    /// streaming [`LtlMonitor`].
    pub fn offline_evaluate(
        properties: Vec<LtlProperty>,
        nodes: &[(String, &Trace)],
        net_events: &[NetEvent],
        stop_on_first_violation: bool,
    ) -> Vec<LtlPropertyResult> {
        let node_names: Vec<String> = nodes.iter().map(|(n, _)| n.clone()).collect();
        let mut monitor = Self::new(node_names, properties, stop_on_first_violation);

        enum RawItem<'a> {
            Guest {
                ns: u64,
                node_idx: usize,
                step: u64,
                seq: u64,
                ev: &'a Event,
            },
            Net {
                ns: u64,
                seq: u64,
                ev: &'a NetEvent,
            },
        }

        let mut items: Vec<RawItem<'_>> = Vec::new();
        let mut seq = 0u64;
        let mut end_ns = 0u64;

        for (node_idx, (_, trace)) in nodes.iter().enumerate() {
            for ev in &trace.events {
                end_ns = end_ns.max(ev.ns);
                items.push(RawItem::Guest {
                    ns: ev.ns,
                    node_idx,
                    step: ev.step,
                    seq,
                    ev,
                });
                seq = seq.saturating_add(1);
            }
        }
        for net in net_events {
            let ns = net.ns();
            end_ns = end_ns.max(ns);
            items.push(RawItem::Net { ns, seq, ev: net });
            seq = seq.saturating_add(1);
        }

        items.sort_by_key(|item| match item {
            RawItem::Guest {
                ns,
                node_idx,
                step,
                seq,
                ..
            } => (*ns, 1u8, *node_idx, *step, *seq),
            RawItem::Net { ns, seq, .. } => (*ns, 0u8, 0usize, 0u64, *seq),
        });

        for item in items {
            match item {
                RawItem::Guest {
                    ns, node_idx, ev, ..
                } => monitor.on_guest_event(node_idx, ev, ns),
                RawItem::Net { ev, .. } => monitor.on_net_event(ev),
            }
        }

        monitor.finalize(end_ns)
    }

    fn resolve_node_sym(&mut self, node_idx: usize) -> SymbolId {
        if let Some(&sym) = self.node_ids.get(node_idx) {
            return sym;
        }
        let fallback = format!("node{node_idx}");
        self.snapshot.symbols.intern(&fallback)
    }

    fn step_all(&mut self, time: VirtualTime) {
        self.step(time, false);
    }

    fn step(&mut self, time: VirtualTime, expiring: bool) {
        let snapshot = &self.snapshot;
        let stop_on_first = self.stop_on_first_violation;

        for prop in &mut self.properties {
            let started = prop.residual.is_some() || !prop.undecided.is_empty();
            if (prop.terminated || expiring) && !started {
                continue;
            }

            let mut saw_dynamic_implication = false;
            let mut thunk = |func: &ThunkFn, negated: bool| -> Result<_, Infallible> {
                let (formula, facts) = evaluate_thunk(snapshot, func, negated);
                saw_dynamic_implication |= formula.has_implication();
                Ok((formula, facts))
            };

            let mut evaluator = Evaluator::new(&mut thunk)
                .with_max_pending_residuals(prop.max_pending_residuals);
            if expiring {
                evaluator = evaluator.expire();
            }
            let undecided = std::mem::take(&mut prop.undecided);
            let eval_res = evaluator.step_undecided(undecided, time).and_then(|()| {
                if prop.terminated {
                    return Ok(None);
                }
                match &prop.residual {
                    None if expiring => return Ok(None),
                    None => evaluator.evaluate(&prop.formula, time),
                    Some(res) => evaluator.step(res, time),
                }
                .map(Some)
            });
            let ant_hits = evaluator.antecedent_hits();
            let undecided = evaluator.take_undecided();
            if saw_dynamic_implication {
                prop.has_implication = true;
            }
            prop.antecedent_hits = prop.antecedent_hits.saturating_add(ant_hits);
            if prop.antecedent_hits == 0 {
                prop.undecided = undecided;
            }

            let value = match eval_res {
                Ok(Some(v)) => v,
                Ok(None) => continue,
                Err(EvalError::ResourceExhausted { limit, active }) => {
                    let violation = Violation::ResourceExhausted {
                        time,
                        limit,
                        active,
                    };
                    prop.violations.push(build_violation(
                        &prop.id,
                        prop.description.as_deref(),
                        prop.scenario.as_deref(),
                        &violation,
                        time,
                    ));
                    close_all_obligations(prop, time);
                    prop.residual = None;
                    prop.undecided.clear();
                    prop.terminated = true;
                    continue;
                }
                Err(EvalError::Thunk(never)) => match never {},
            };

            prop.steps_evaluated = prop.steps_evaluated.saturating_add(usize::from(!expiring));
            match value {
                Value::True(_) => {
                    close_all_obligations(prop, time);
                    prop.residual = None;
                    prop.terminated = true;
                }
                Value::False(violation, next_residual) => {
                    prop.violations.push(build_violation(
                        &prop.id,
                        prop.description.as_deref(),
                        prop.scenario.as_deref(),
                        &violation,
                        time,
                    ));
                    if stop_on_first || next_residual.is_none() {
                        close_all_obligations(prop, time);
                        prop.residual = None;
                        prop.undecided.clear();
                        prop.terminated = true;
                    } else if let Some(next_residual) = next_residual {
                        sync_active_obligations(prop, &next_residual, time);
                        prop.residual = Some(next_residual);
                    }
                }
                Value::Residual(next_residual) => {
                    sync_active_obligations(prop, &next_residual, time);
                    prop.residual = Some(next_residual);
                }
            }
        }
    }
}

fn evaluate_thunk(
    snapshot: &ClusterSnapshot,
    func: &ThunkFn,
    negated: bool,
) -> (Formula<RustDomain>, AccessedFacts) {
    let view = snapshot.view();
    let produced = func.eval(&view).syntax;
    let facts = view.into_facts();
    let syntax = if negated {
        Syntax::Not(Box::new(produced))
    } else {
        produced
    };
    (syntax.nnf(), facts)
}

impl ActiveProperty {
    /// Residual of a property that never saw an event.
    fn unstarted(
        &mut self,
        snapshot: &ClusterSnapshot,
        time: VirtualTime,
    ) -> Residual<RustDomain> {
        let mut has_implication = self.has_implication;
        let mut thunk = |func: &ThunkFn, negated: bool| -> Result<_, Infallible> {
            let (formula, facts) = evaluate_thunk(snapshot, func, negated);
            has_implication |= formula.has_implication();
            Ok((formula, facts))
        };
        let residual = match Evaluator::new(&mut thunk).unstarted(&self.formula, time) {
            Ok(residual) => residual,
            Err(EvalError::ResourceExhausted { limit, active }) => {
                Residual::False(Violation::ResourceExhausted {
                    time,
                    limit,
                    active,
                })
            }
            Err(EvalError::Thunk(never)) => match never {},
        };
        self.has_implication = has_implication;
        residual
    }
}

fn close_all_obligations(prop: &mut ActiveProperty, time: VirtualTime) {
    for closed in std::mem::take(&mut prop.active_obligations).into_keys() {
        prop.obligation_events.push(ObligationEvent {
            property_id: prop.id.clone(),
            property_hash: prop.property_hash,
            obligation_hash: closed,
            at_ns: time.0,
            deadline_ns: None,
            definitive_on_expiry: false,
            scenario: prop.scenario.clone(),
            opened: false,
        });
    }
}

fn sync_active_obligations(
    prop: &mut ActiveProperty,
    next_residual: &Residual<RustDomain>,
    time: VirtualTime,
) {
    let current: BTreeMap<u64, (Option<u64>, bool)> = next_residual
        .active_obligations()
        .into_iter()
        .map(|o| (o.hash, (o.deadline.map(|t| t.0), o.definitive_on_expiry)))
        .collect();
    for (&ob_hash, &(deadline_ns, definitive_on_expiry)) in &current {
        if prop.seen_obligations.insert(ob_hash) {
            prop.new_obligations.push(ObligationFrontier {
                property_hash: prop.property_hash,
                obligation_hash: ob_hash,
                at_ns: time.0,
            });
        }
        let prev_meta = prop.active_obligations.get(&ob_hash).copied();
        if prev_meta != Some((deadline_ns, definitive_on_expiry)) {
            prop.obligation_events.push(ObligationEvent {
                property_id: prop.id.clone(),
                property_hash: prop.property_hash,
                obligation_hash: ob_hash,
                at_ns: time.0,
                deadline_ns,
                definitive_on_expiry,
                scenario: prop.scenario.clone(),
                opened: true,
            });
        }
    }
    for &prev in prop.active_obligations.keys() {
        if !current.contains_key(&prev) {
            prop.obligation_events.push(ObligationEvent {
                property_id: prop.id.clone(),
                property_hash: prop.property_hash,
                obligation_hash: prev,
                at_ns: time.0,
                deadline_ns: None,
                definitive_on_expiry: false,
                scenario: prop.scenario.clone(),
                opened: false,
            });
        }
    }
    prop.active_obligations = current;
}

fn format_formula(f: &Formula<RustDomain>) -> String {
    match f {
        Formula::Pure { pretty, .. } => pretty.clone(),
        Formula::Thunk { function, negated } => {
            if *negated {
                format!("!{function}")
            } else {
                function.to_string()
            }
        }
        Formula::And(l, r) => format!("({} && {})", format_formula(l), format_formula(r)),
        Formula::Or(l, r) => format!("({} || {})", format_formula(l), format_formula(r)),
        Formula::Implies(l, r) => format!("({} -> {})", format_formula(l), format_formula(r)),
        Formula::Next { subformula, strong } => {
            if *strong {
                format!("strong_next({})", format_formula(subformula))
            } else {
                format!("next({})", format_formula(subformula))
            }
        }
        Formula::Always(sub, None) => format!("always({})", format_formula(sub)),
        Formula::Always(sub, Some(d)) => format!("always[{d}]({})", format_formula(sub)),
        Formula::Eventually(sub, None) => format!("eventually({})", format_formula(sub)),
        Formula::Eventually(sub, Some(d)) => format!("eventually[{d}]({})", format_formula(sub)),
        Formula::Until(l, r, None) => format!("({} until {})", format_formula(l), format_formula(r)),
        Formula::Until(l, r, Some(d)) => {
            format!("until[{d}]({}, {})", format_formula(l), format_formula(r))
        }
        Formula::Release(l, r, None) => {
            format!("({} release {})", format_formula(l), format_formula(r))
        }
        Formula::Release(l, r, Some(d)) => {
            format!("release[{d}]({}, {})", format_formula(l), format_formula(r))
        }
    }
}

/// Encoded size kept for one violation's proof. A guest reports a violation in
/// one control request, which the switch limits to 64 KiB.
const MAX_PROOF_BYTES: usize = 16 * 1024;
/// Encoded size kept for one observed value inside a proof.
const MAX_FACT_VALUE_BYTES: usize = 1024;
const MAX_SUMMARY_BYTES: usize = 4096;
/// Encoded size kept for a scenario taken from a formula's label.
const MAX_SCENARIO_BYTES: usize = 512;

fn shorten(text: &mut String, max: usize) {
    if text.len() > max {
        let total = text.len();
        let cut = (0..=max).rev().find(|i| text.is_char_boundary(*i));
        text.truncate(cut.unwrap_or(0));
        text.push_str(&format!("... ({total} bytes)"));
    }
}

/// Shortens long values, then drops facts from the middle so the trigger and
/// the latest evidence both survive.
fn bound_proof(proof: &mut Vec<LtlFact>) {
    let size = |fact: &LtlFact| serde_json::to_string(fact).map_or(usize::MAX, |s| s.len());
    for fact in proof.iter_mut() {
        let mut text = fact.value.to_string();
        if text.len() > MAX_FACT_VALUE_BYTES {
            shorten(&mut text, MAX_FACT_VALUE_BYTES);
            fact.value = serde_json::Value::String(text);
        }
    }
    let mut total = proof.iter().map(size).fold(0, usize::saturating_add);
    while total > MAX_PROOF_BYTES && !proof.is_empty() {
        let dropped = proof.remove(proof.len() / 2);
        total = total.saturating_sub(size(&dropped));
    }
}

fn build_violation(
    property_id: &str,
    description: Option<&str>,
    explicit_scenario: Option<&str>,
    v: &Violation<RustDomain>,
    confirmed_at: VirtualTime,
) -> LtlViolation {
    let mut proof = Vec::new();
    let mut derived_scenario = None;
    let (onset, violation_at, mut summary) =
        describe_violation(v, confirmed_at, &mut proof, &mut derived_scenario);
    shorten(&mut summary, MAX_SUMMARY_BYTES);
    bound_proof(&mut proof);
    let last_fact = proof.last();
    if let Some(scenario) = &mut derived_scenario {
        shorten(scenario, MAX_SCENARIO_BYTES);
    }
    let scenario = explicit_scenario.map(str::to_string).or(derived_scenario);
    LtlViolation {
        property_id: property_id.to_string(),
        description: description.map(str::to_string),
        scenario,
        onset_ns: onset.0,
        violation_ns: violation_at.0,
        node: last_fact.map(|f| f.node.clone()),
        step: last_fact.and_then(|f| f.step),
        summary,
        proof,
    }
}

fn push_unique_facts(dst: &mut Vec<LtlFact>, src: &[LtlFact]) {
    for fact in src {
        if !dst.contains(fact) {
            dst.push(fact.clone());
        }
    }
}

fn describe_violation(
    v: &Violation<RustDomain>,
    fallback: VirtualTime,
    proof: &mut Vec<LtlFact>,
    derived_scenario: &mut Option<String>,
) -> (VirtualTime, VirtualTime, String) {
    match v {
        Violation::False {
            time,
            condition,
            state,
        } => {
            push_unique_facts(proof, &state.facts);
            (*time, *time, format!("{condition} was false at {time}"))
        }
        Violation::NextEnded {
            subformula,
            start,
            state,
        } => {
            push_unique_facts(proof, &state.facts);
            (
                *start,
                fallback,
                format!(
                    "strong_next({}) opened at {start} had no subsequent step before trace ended at {fallback}",
                    format_formula(subformula)
                ),
            )
        }
        Violation::ResourceExhausted {
            time,
            limit,
            active,
        } => {
            derived_scenario.get_or_insert_with(|| "monitor_resource_exhausted".to_string());
            (
                *time,
                *time,
                format!(
                    "LTL monitor resource exhausted at {time}: {active} distinct pending obligations exceeded limit {limit}"
                ),
            )
        }
        Violation::Eventually {
            subformula,
            start,
            reason,
            state,
            ..
        } => {
            push_unique_facts(proof, &state.facts);
            match reason {
                EventuallyViolation::TimedOut(at) => (
                    *start,
                    *at,
                    format!(
                        "eventually({}) opened at {start} timed out by {at}",
                        format_formula(subformula)
                    ),
                ),
                EventuallyViolation::TraceEnded => (
                    *start,
                    fallback,
                    format!(
                        "eventually({}) opened at {start} never held before trace ended at {fallback}",
                        format_formula(subformula)
                    ),
                ),
            }
        }
        Violation::Until {
            left,
            right,
            start,
            reason,
            state,
            ..
        } => {
            push_unique_facts(proof, &state.facts);
            match reason {
                UntilViolation::LeftViolated {
                    time,
                    left_violation,
                } => {
                    let (_, _, l_msg) =
                        describe_violation(left_violation, *time, proof, derived_scenario);
                    (
                        *start,
                        *time,
                        format!(
                            "until({}, {}) opened at {start} failed at {time}: {l_msg}",
                            format_formula(left),
                            format_formula(right)
                        ),
                    )
                }
                UntilViolation::TimedOut(at) => (
                    *start,
                    *at,
                    format!(
                        "until({}, {}) opened at {start} timed out by {at}",
                        format_formula(left),
                        format_formula(right)
                    ),
                ),
                UntilViolation::TraceEnded => (
                    *start,
                    fallback,
                    format!(
                        "until({}, {}) opened at {start} never resolved before trace ended at {fallback}",
                        format_formula(left),
                        format_formula(right)
                    ),
                ),
            }
        }
        Violation::Always {
            violation,
            start,
            end,
            time,
            ..
        } => {
            let (inner_onset, inner_viol, inner_msg) =
                describe_violation(violation, *time, proof, derived_scenario);
            let window = match end {
                Some(end) => format!("[{start}..{end}]"),
                None => format!("from {start}"),
            };
            (
                inner_onset.min(*time),
                inner_viol,
                format!("always({window}) violated: {inner_msg}"),
            )
        }
        Violation::Implies {
            left,
            right,
            onset,
            state,
        } => {
            derived_scenario.get_or_insert_with(|| format_formula(left));
            push_unique_facts(proof, &state.facts);
            let (_, inner_viol, inner_msg) =
                describe_violation(right, fallback, proof, derived_scenario);
            (
                *onset,
                inner_viol,
                format!("{} held at {onset}, but {inner_msg}", format_formula(left)),
            )
        }
        Violation::And { left, right } => {
            let (o_l, v_l, m_l) = describe_violation(left, fallback, proof, derived_scenario);
            let (_, _, m_r) = describe_violation(right, fallback, proof, derived_scenario);
            (o_l, v_l, format!("({m_l}) and ({m_r})"))
        }
        Violation::Or { left, right } => {
            let (o_l, v_l, m_l) = describe_violation(left, fallback, proof, derived_scenario);
            let (_, _, m_r) = describe_violation(right, fallback, proof, derived_scenario);
            (o_l, v_l, format!("neither ({m_l}) nor ({m_r})"))
        }
    }
}

fn hash_str(s: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut hasher);
    hasher.finish()
}
