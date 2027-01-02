//! Streaming Linear Temporal Logic (LTL) engine adapted from
//! [Bombadil](https://github.com/antithesishq/bombadil) (`bombadil-ltl`,
//! Copyright (c) 2024 Antithesis, MIT License), extended for Falsim with:
//!
//! - `Until` and its NNF dual `Release` (with optional virtual-time bounds),
//! - strong/weak `Next` duality under NNF (`!Next(p) <=> StrongNext(!p)`),
//! - exact pending-residual deduplication with optional fail-loud tree-wide
//!   capacity caps (`EvalError::ResourceExhausted`, propagated independently of
//!   logical falsity so capacity failure can never certify a property),
//! - implication vacuity tracking (`antecedent_hits`), which follows an
//!   undecided antecedent after the formula no longer needs it,
//! - outer time-bound expiry that stops spawning new candidates while still
//!   resolving nested evaluations opened within the window,
//! - bounded causal fact retention on `Eventually`/`Until` timeout violations,
//! - earliest active deadline inspection (`next_deadline`) for event-driven
//!   timer advancement, and
//! - per-obligation deadline & disjunction-aware fingerprinting for coverage
//!   guidance and host tracking.

use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::ops::Add;

/// Optional default limit constant exposed for callers that want an explicit
/// hard cap on residual tree size (default is unbounded so distinct
/// obligations are never silently dropped).
pub const DEFAULT_MAX_PENDING_RESIDUALS: Option<usize> = None;

/// Partial state snapshots collected while evaluating thunks, merged across
/// subformulas so violations carry minimal causal proof trees.
pub trait State: Clone + Default + Debug + PartialEq {
    fn merge(&self, other: &Self) -> Self;
    fn is_empty(&self) -> bool;
}

impl State for () {
    fn merge(&self, _other: &Self) -> Self {}
    fn is_empty(&self) -> bool {
        true
    }
}

/// Host domain types plugged into the streaming LTL evaluator.
pub trait Domain: Clone + Debug + PartialEq {
    type Function: Clone + Debug + PartialEq;
    type Time: Copy + Ord + Debug + PartialEq + Add<Self::Duration, Output = Self::Time>;
    type Duration: Copy + Debug + PartialEq;
    type State: State;
}

/// Error returned by [`Evaluator::evaluate`] or [`Evaluator::step`].
/// Capacity exhaustion is returned out-of-band as an error (never as logical
/// `Value::False`) so it cannot be inverted by `Implies` or discarded by `Or` /
/// `Eventually`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError<E> {
    Thunk(E),
    ResourceExhausted { limit: usize, active: usize },
}

/// Syntactic LTL formula prior to negation normal form (NNF) conversion.
#[derive(Debug, Clone, PartialEq)]
pub enum Syntax<D: Domain> {
    Pure { value: bool, pretty: String },
    Thunk(D::Function),
    Not(Box<Syntax<D>>),
    And(Box<Syntax<D>>, Box<Syntax<D>>),
    Or(Box<Syntax<D>>, Box<Syntax<D>>),
    Implies(Box<Syntax<D>>, Box<Syntax<D>>),
    Next(Box<Syntax<D>>),
    Always(Box<Syntax<D>>, Option<D::Duration>),
    Eventually(Box<Syntax<D>>, Option<D::Duration>),
    Until(Box<Syntax<D>>, Box<Syntax<D>>, Option<D::Duration>),
    Release(Box<Syntax<D>>, Box<Syntax<D>>, Option<D::Duration>),
}

impl<D: Domain> Syntax<D> {
    /// Convert to negation normal form, pushing negations down to thunks while
    /// preserving `Implies` for clear counterexamples and strong/weak `Next`
    /// duality (`!WeakNext(p) <=> StrongNext(!p)`).
    pub fn nnf(&self) -> Formula<D> {
        fn go<D: Domain>(node: &Syntax<D>, negated: bool) -> Formula<D> {
            match node {
                Syntax::Pure { value, pretty } => Formula::Pure {
                    value: if negated { !*value } else { *value },
                    pretty: pretty.clone(),
                },
                Syntax::Thunk(function) => Formula::Thunk {
                    function: function.clone(),
                    negated,
                },
                Syntax::Not(syntax) => go(syntax, !negated),
                Syntax::And(left, right) => {
                    if negated {
                        Formula::Or(Box::new(go(left, true)), Box::new(go(right, true)))
                    } else {
                        Formula::And(Box::new(go(left, false)), Box::new(go(right, false)))
                    }
                }
                Syntax::Or(left, right) => {
                    if negated {
                        Formula::And(Box::new(go(left, true)), Box::new(go(right, true)))
                    } else {
                        Formula::Or(Box::new(go(left, false)), Box::new(go(right, false)))
                    }
                }
                Syntax::Implies(left, right) => {
                    if negated {
                        Formula::And(Box::new(go(left, false)), Box::new(go(right, true)))
                    } else {
                        Formula::Implies(Box::new(go(left, false)), Box::new(go(right, false)))
                    }
                }
                Syntax::Next(sub) => Formula::Next {
                    subformula: Box::new(go(sub, negated)),
                    strong: negated,
                },
                Syntax::Always(sub, bound) => {
                    if negated {
                        Formula::Eventually(Box::new(go(sub, true)), *bound)
                    } else {
                        Formula::Always(Box::new(go(sub, false)), *bound)
                    }
                }
                Syntax::Eventually(sub, bound) => {
                    if negated {
                        Formula::Always(Box::new(go(sub, true)), *bound)
                    } else {
                        Formula::Eventually(Box::new(go(sub, false)), *bound)
                    }
                }
                Syntax::Until(left, right, bound) => {
                    if negated {
                        Formula::Release(
                            Box::new(go(left, true)),
                            Box::new(go(right, true)),
                            *bound,
                        )
                    } else {
                        Formula::Until(
                            Box::new(go(left, false)),
                            Box::new(go(right, false)),
                            *bound,
                        )
                    }
                }
                Syntax::Release(left, right, bound) => {
                    if negated {
                        Formula::Until(
                            Box::new(go(left, true)),
                            Box::new(go(right, true)),
                            *bound,
                        )
                    } else {
                        Formula::Release(
                            Box::new(go(left, false)),
                            Box::new(go(right, false)),
                            *bound,
                        )
                    }
                }
            }
        }
        go(self, false)
    }
}

/// Formula in negation normal form (NNF), up to thunks.
#[derive(Clone, Debug, PartialEq)]
pub enum Formula<D: Domain> {
    Pure { value: bool, pretty: String },
    Thunk { function: D::Function, negated: bool },
    And(Box<Formula<D>>, Box<Formula<D>>),
    Or(Box<Formula<D>>, Box<Formula<D>>),
    Implies(Box<Formula<D>>, Box<Formula<D>>),
    Next {
        subformula: Box<Formula<D>>,
        /// `false` = weak next (defaults true at trace end);
        /// `true` = strong next (negation of weak next; defaults false at trace end).
        strong: bool,
    },
    Always(Box<Formula<D>>, Option<D::Duration>),
    Eventually(Box<Formula<D>>, Option<D::Duration>),
    Until(Box<Formula<D>>, Box<Formula<D>>, Option<D::Duration>),
    Release(Box<Formula<D>>, Box<Formula<D>>, Option<D::Duration>),
}

impl<D: Domain> Formula<D> {
    /// Returns true if this formula contains any `Implies` node.
    pub fn has_implication(&self) -> bool {
        match self {
            Formula::Pure { .. } | Formula::Thunk { .. } => false,
            Formula::Implies(_, _) => true,
            Formula::Next { subformula: s, .. }
            | Formula::Always(s, _)
            | Formula::Eventually(s, _) => s.has_implication(),
            Formula::And(l, r)
            | Formula::Or(l, r)
            | Formula::Until(l, r, _)
            | Formula::Release(l, r, _) => l.has_implication() || r.has_implication(),
        }
    }
}

/// Why an `Eventually` or `Until` liveness obligation failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EventuallyViolation<Time> {
    TimedOut(Time),
    TraceEnded,
}

/// Structured explanation of why a formula failed, carrying onset and
/// confirmation timestamps plus minimal accessed state snapshots.
#[derive(Clone, Debug, PartialEq)]
pub enum Violation<D: Domain> {
    False {
        time: D::Time,
        condition: String,
        state: D::State,
    },
    NextEnded {
        subformula: Box<Formula<D>>,
        start: D::Time,
        state: D::State,
    },
    Eventually {
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        reason: EventuallyViolation<D::Time>,
        state: D::State,
    },
    Always {
        violation: Box<Violation<D>>,
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        time: D::Time,
    },
    Until {
        left: Box<Formula<D>>,
        right: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        reason: UntilViolation<D>,
        state: D::State,
    },
    And {
        left: Box<Violation<D>>,
        right: Box<Violation<D>>,
    },
    Or {
        left: Box<Violation<D>>,
        right: Box<Violation<D>>,
    },
    Implies {
        left: Formula<D>,
        right: Box<Violation<D>>,
        onset: D::Time,
        state: D::State,
    },
    /// The monitor hit its configured pending-obligation limit on a new
    /// distinct obligation instead of silently dropping it.
    ResourceExhausted {
        time: D::Time,
        limit: usize,
        active: usize,
    },
}

impl<D: Domain> Violation<D> {
    /// Collects the merged accessed causal state carried anywhere in this
    /// violation tree.
    pub fn collect_state(&self) -> D::State {
        match self {
            Violation::False { state, .. }
            | Violation::NextEnded { state, .. }
            | Violation::Eventually { state, .. } => state.clone(),
            Violation::Until { reason, state, .. } => match reason {
                UntilViolation::LeftViolated { left_violation, .. } => {
                    state.merge(&left_violation.collect_state())
                }
                UntilViolation::TimedOut(_) | UntilViolation::TraceEnded => state.clone(),
            },
            Violation::Always { violation, .. } => violation.collect_state(),
            Violation::Implies { state, right, .. } => state.merge(&right.collect_state()),
            Violation::And { left, right } | Violation::Or { left, right } => {
                left.collect_state().merge(&right.collect_state())
            }
            Violation::ResourceExhausted { .. } => D::State::default(),
        }
    }
}

/// Why an `Until(left, right)` formula failed.
#[derive(Clone, Debug, PartialEq)]
pub enum UntilViolation<D: Domain> {
    /// `left` became false before `right` held.
    LeftViolated {
        time: D::Time,
        left_violation: Box<Violation<D>>,
    },
    /// The `within` bound expired before `right` held.
    TimedOut(D::Time),
    /// The trace ended before `right` held.
    TraceEnded,
}

/// Result of evaluating or stepping a formula at a timestamp.
#[derive(Clone, Debug, PartialEq)]
pub enum Value<D: Domain> {
    True(D::State),
    False(Violation<D>, Option<Residual<D>>),
    Residual(Residual<D>),
}

/// Default assumption when a trace ends before a derived obligation resolves.
#[derive(Clone, Debug, PartialEq)]
pub enum Leaning<D: Domain> {
    AssumeTrue,
    AssumeFalse(Violation<D>),
}

/// Per-instance active obligation metadata extracted from a [`Residual`] tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveObligation<Time> {
    pub hash: u64,
    pub deadline: Option<Time>,
    /// True if this obligation is conjunctive/top-level (not inside an `Or`
    /// disjunction), meaning its expiry definitively fails the property.
    pub definitive_on_expiry: bool,
}

/// Unresolved formula state carried from one trace step to the next.
#[derive(Clone, Debug, PartialEq)]
pub enum Residual<D: Domain> {
    True(D::State),
    False(Violation<D>),
    Derived(Derived<D>, Leaning<D>),
    And {
        left: Box<Residual<D>>,
        right: Box<Residual<D>>,
    },
    Or {
        left: Box<Residual<D>>,
        right: Box<Residual<D>>,
    },
    Implies {
        left_formula: Formula<D>,
        onset: D::Time,
        left: Box<Residual<D>>,
        right: Box<Residual<D>>,
    },
    OrEventually {
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        pending: Vec<Residual<D>>,
        evidence: D::State,
    },
    AndAlways {
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        onset: D::Time,
        pending: Vec<Residual<D>>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Derived<D: Domain> {
    Once {
        start: D::Time,
        subformula: Box<Formula<D>>,
        strong: bool,
        state: D::State,
    },
    Always {
        start: D::Time,
        end: Option<D::Time>,
        subformula: Box<Formula<D>>,
        state: D::State,
    },
    Eventually {
        start: D::Time,
        end: Option<D::Time>,
        subformula: Box<Formula<D>>,
        evidence: D::State,
    },
    Until {
        start: D::Time,
        end: Option<D::Time>,
        left: Box<Formula<D>>,
        right: Box<Formula<D>>,
        evidence: D::State,
    },
    Release {
        start: D::Time,
        end: Option<D::Time>,
        left: Box<Formula<D>>,
        right: Box<Formula<D>>,
        state: D::State,
    },
}

impl<D: Domain> Derived<D> {
    /// Whether this operator's own bound lies before `time`.
    fn expired(&self, time: D::Time) -> bool {
        match self {
            Derived::Once { .. } => false,
            Derived::Always { end, .. }
            | Derived::Eventually { end, .. }
            | Derived::Until { end, .. }
            | Derived::Release { end, .. } => end.is_some_and(|end| end < time),
        }
    }

    fn state_mut(&mut self) -> &mut D::State {
        match self {
            Derived::Once { state, .. }
            | Derived::Always { state, .. }
            | Derived::Release { state, .. } => state,
            Derived::Eventually { evidence, .. } | Derived::Until { evidence, .. } => evidence,
        }
    }
}

impl<D: Domain> Residual<D> {
    /// Total number of nodes in this residual tree (used to enforce tree-wide
    /// `max_pending_residuals` limits across `And`, `Or`, `Until`, `Release`,
    /// `AndAlways`, and `OrEventually`).
    pub fn node_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack = vec![self];
        while let Some(res) = stack.pop() {
            count = count.saturating_add(1);
            match res {
                Residual::True(_) | Residual::False(_) | Residual::Derived(_, _) => {}
                Residual::And { left, right }
                | Residual::Or { left, right }
                | Residual::Implies { left, right, .. } => {
                    stack.push(left);
                    stack.push(right);
                }
                Residual::OrEventually { pending, .. } | Residual::AndAlways { pending, .. } => {
                    for child in pending {
                        stack.push(child);
                    }
                }
            }
        }
        count
    }

    /// Earliest active time bound (`end`) anywhere in this residual tree, so
    /// event-driven callers only wake up on relevant events or deadline expiry.
    pub fn next_deadline(&self) -> Option<D::Time> {
        let mut min_time: Option<D::Time> = None;
        let mut update = |t: Option<D::Time>| {
            if let Some(t) = t {
                min_time = Some(match min_time {
                    Some(cur) => cur.min(t),
                    None => t,
                });
            }
        };
        let mut stack = vec![self];
        while let Some(res) = stack.pop() {
            match res {
                Residual::True(_) | Residual::False(_) => {}
                Residual::Derived(derived, _) => match derived {
                    Derived::Once { .. } => {}
                    Derived::Always { end, .. }
                    | Derived::Eventually { end, .. }
                    | Derived::Until { end, .. }
                    | Derived::Release { end, .. } => update(*end),
                },
                Residual::And { left, right }
                | Residual::Or { left, right }
                | Residual::Implies { left, right, .. } => {
                    stack.push(left);
                    stack.push(right);
                }
                // The operator's own `Derived` child carries its bound while the
                // window is open. Once expired, only nested bounds can wake.
                Residual::OrEventually { pending, .. } | Residual::AndAlways { pending, .. } => {
                    for child in pending {
                        stack.push(child);
                    }
                }
            }
        }
        min_time
    }

    /// Collect active recovery/liveness obligations with each obligation's own
    /// deadline and disjunction status (`definitive_on_expiry`).
    pub fn active_obligations(&self) -> Vec<ActiveObligation<D::Time>> {
        let mut out: Vec<ActiveObligation<D::Time>> = Vec::new();
        let mut stack = vec![(self, false)];
        while let Some((res, in_disjunction)) = stack.pop() {
            match res {
                Residual::Derived(Derived::Eventually { subformula, end, .. }, _) => {
                    out.push(ActiveObligation {
                        hash: hash_debug("eventually", subformula),
                        deadline: *end,
                        definitive_on_expiry: !in_disjunction,
                    });
                }
                Residual::Derived(Derived::Until { left, right, end, .. }, _) => {
                    out.push(ActiveObligation {
                        hash: hash_debug("until", &(left, right)),
                        deadline: *end,
                        definitive_on_expiry: !in_disjunction,
                    });
                }
                Residual::OrEventually {
                    subformula,
                    start,
                    end,
                    pending,
                    ..
                } => {
                    // A candidate opened inside the window can still hold after
                    // `end`, so expiry alone decides nothing while one is live.
                    let is_own =
                        |r: &Residual<D>| is_own_eventually_derived(r, subformula, *start, *end);
                    out.push(ActiveObligation {
                        hash: hash_debug("or_eventually", subformula),
                        deadline: if pending.iter().any(is_own) { *end } else { None },
                        definitive_on_expiry: !in_disjunction && pending.iter().all(is_own),
                    });
                    // With the window closed, a sole survivor decides it alone.
                    let shared = in_disjunction || pending.len() > 1;
                    for child in pending {
                        stack.push((child, shared));
                    }
                }
                Residual::Implies {
                    left_formula,
                    left,
                    right,
                    ..
                } => {
                    let antecedent_held = matches!(left.as_ref(), Residual::True(_));
                    if antecedent_held {
                        out.push(ActiveObligation {
                            hash: hash_debug("implies_active", left_formula),
                            deadline: right.next_deadline(),
                            definitive_on_expiry: false,
                        });
                    }
                    stack.push((left, true));
                    stack.push((right, in_disjunction || !antecedent_held));
                }
                Residual::And { left, right } => {
                    stack.push((left, in_disjunction));
                    stack.push((right, in_disjunction));
                }
                Residual::Or { left, right } => {
                    stack.push((left, true));
                    stack.push((right, true));
                }
                Residual::AndAlways { pending, .. } => {
                    for child in pending {
                        stack.push((child, in_disjunction));
                    }
                }
                Residual::True(_)
                | Residual::False(_)
                | Residual::Derived(_, _) => {}
            }
        }
        // Instances sharing a hash merge into the one that decides first: the
        // earliest definitive deadline, or the earliest of any when none is.
        out.sort_by_key(|o| {
            (
                o.hash,
                !o.definitive_on_expiry,
                o.deadline.is_none(),
                o.deadline,
            )
        });
        let mut merged = out;
        merged.dedup_by_key(|o| o.hash);
        merged
    }

    /// Implication antecedents in this tree that are not decided yet.
    pub fn pending_antecedents(&self) -> Vec<&Residual<D>> {
        let mut out = Vec::new();
        let mut stack = vec![self];
        while let Some(res) = stack.pop() {
            match res {
                Residual::True(_) | Residual::False(_) | Residual::Derived(_, _) => {}
                Residual::And { left, right } | Residual::Or { left, right } => {
                    stack.push(left);
                    stack.push(right);
                }
                Residual::Implies { left, right, .. } => {
                    if !matches!(left.as_ref(), Residual::True(_)) {
                        out.push(left.as_ref());
                    }
                    stack.push(right);
                }
                Residual::OrEventually { pending, .. } | Residual::AndAlways { pending, .. } => {
                    stack.extend(pending);
                }
            }
        }
        out
    }

    /// Whether a run cut off here leaves something that had to happen and has
    /// not. Unviolated safety obligations do not count. The end-of-trace
    /// defaults of [`stop_default`] are no evidence about a run that would have
    /// gone on, so this looks at what is pending instead.
    pub fn awaits_outcome(&self) -> bool {
        match self {
            Residual::True(_) => false,
            Residual::False(_) => true,
            Residual::Derived(derived, _) => match derived {
                Derived::Once { strong, .. } => *strong,
                Derived::Always { .. } | Derived::Release { .. } => false,
                Derived::Eventually { .. } | Derived::Until { .. } => true,
            },
            Residual::And { left, right } | Residual::Or { left, right } => {
                left.awaits_outcome() || right.awaits_outcome()
            }
            // The antecedent can only excuse the consequent.
            Residual::Implies { right, .. } => right.awaits_outcome(),
            Residual::OrEventually { pending, .. } | Residual::AndAlways { pending, .. } => {
                pending.iter().any(Residual::awaits_outcome)
            }
        }
    }

    /// Collect structural hashes of active recovery/liveness obligations.
    pub fn active_obligation_hashes(&self) -> Vec<u64> {
        self.active_obligations().into_iter().map(|o| o.hash).collect()
    }
}

fn hash_debug<T: Debug>(tag: &str, value: &T) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    tag.hash(&mut hasher);
    format!("{value:?}").hash(&mut hasher);
    hasher.finish()
}

/// Callback evaluating a domain predicate at the current trace step.
pub type EvaluateThunk<'a, D, Error> = &'a mut dyn FnMut(
    &'_ <D as Domain>::Function,
    bool,
) -> Result<(Formula<D>, <D as Domain>::State), Error>;

/// Streaming LTL evaluator with implication vacuity tracking and optional
/// fail-loud tree-wide pending-obligation limits.
pub struct Evaluator<'a, D: Domain, Error> {
    evaluate_thunk: EvaluateThunk<'a, D, Error>,
    antecedent_hits: u64,
    max_pending_residuals: Option<usize>,
    /// Antecedents the formula stopped needing before they were decided.
    undecided: Vec<Residual<D>>,
    /// Time passed but nothing happened: see [`Self::expire`].
    expiring: bool,
}

impl<D: Domain, Error> Debug for Evaluator<'_, D, Error> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Evaluator")
            .field("antecedent_hits", &self.antecedent_hits)
            .field("max_pending_residuals", &self.max_pending_residuals)
            .finish()
    }
}

impl<'a, D: Domain, Error> Evaluator<'a, D, Error> {
    pub fn new(evaluate_thunk: EvaluateThunk<'a, D, Error>) -> Self {
        Evaluator {
            evaluate_thunk,
            antecedent_hits: 0,
            max_pending_residuals: DEFAULT_MAX_PENDING_RESIDUALS,
            undecided: Vec::new(),
            expiring: false,
        }
    }

    /// Resolves only the bounds that `time` has passed. Nothing happened, so
    /// this is not a step of the trace: `Next` keeps waiting and no predicate is
    /// evaluated. Applies to every `step` call on this evaluator.
    pub fn expire(mut self) -> Self {
        self.expiring = true;
        self
    }

    /// Steps antecedents left undecided by earlier calls, counting those that
    /// hold. Call before evaluating the formula at the same `time`.
    pub fn step_undecided(
        &mut self,
        antecedents: Vec<Residual<D>>,
        time: D::Time,
    ) -> Result<(), EvalError<Error>> {
        for antecedent in antecedents {
            match self.step_inner(&antecedent, time)? {
                Value::True(_) => self.antecedent_hits = self.antecedent_hits.saturating_add(1),
                Value::False(_, _) => {}
                Value::Residual(next) => self.undecided.push(next),
            }
        }
        self.check_budget(0)
    }

    /// What `formula` leaves open on a trace with no events: nothing was
    /// observed to break an `Always`, and nothing happened to satisfy an
    /// `Eventually`.
    pub fn unstarted(
        &mut self,
        formula: &Formula<D>,
        time: D::Time,
    ) -> Result<Residual<D>, EvalError<Error>> {
        Ok(match formula {
            Formula::Always(..) | Formula::Release(..) => Residual::True(D::State::default()),
            Formula::Eventually(subformula, bound) => {
                let end = bound.map(|duration| time + duration);
                let (start, state) = (time, D::State::default());
                Residual::Derived(
                    Derived::Eventually {
                        start,
                        end,
                        subformula: subformula.clone(),
                        evidence: state.clone(),
                    },
                    Leaning::AssumeFalse(Violation::Eventually {
                        subformula: subformula.clone(),
                        start,
                        end,
                        reason: EventuallyViolation::TraceEnded,
                        state,
                    }),
                )
            }
            Formula::Until(left, right, bound) => {
                let end = bound.map(|duration| time + duration);
                let (start, state) = (time, D::State::default());
                Residual::Derived(
                    Derived::Until {
                        start,
                        end,
                        left: left.clone(),
                        right: right.clone(),
                        evidence: state.clone(),
                    },
                    Leaning::AssumeFalse(Violation::Until {
                        left: left.clone(),
                        right: right.clone(),
                        start,
                        end,
                        reason: UntilViolation::TraceEnded,
                        state,
                    }),
                )
            }
            Formula::And(left, right) => Residual::And {
                left: Box::new(self.unstarted(left, time)?),
                right: Box::new(self.unstarted(right, time)?),
            },
            Formula::Or(left, right) => Residual::Or {
                left: Box::new(self.unstarted(left, time)?),
                right: Box::new(self.unstarted(right, time)?),
            },
            Formula::Implies(left_formula, right) => Residual::Implies {
                left_formula: left_formula.as_ref().clone(),
                onset: time,
                left: Box::new(self.unstarted(left_formula, time)?),
                right: Box::new(self.unstarted(right, time)?),
            },
            Formula::Thunk { function, negated } => {
                let (formula, _) =
                    (self.evaluate_thunk)(function, *negated).map_err(EvalError::Thunk)?;
                self.unstarted(&formula, time)?
            }
            Formula::Pure { .. } | Formula::Next { .. } => {
                match self.evaluate_inner(formula, time)? {
                    Value::True(state) => Residual::True(state),
                    Value::False(violation, _) => Residual::False(violation),
                    Value::Residual(residual) => residual,
                }
            }
        })
    }

    /// Takes the antecedents to hand back to [`Self::step_undecided`].
    pub fn take_undecided(&mut self) -> Vec<Residual<D>> {
        std::mem::take(&mut self.undecided)
    }

    fn keep_antecedents(&mut self, dropped: &Value<D>) {
        if let Value::Residual(residual) | Value::False(_, Some(residual)) = dropped {
            self.keep_antecedents_of(residual);
        }
    }

    fn keep_antecedents_of(&mut self, dropped: &Residual<D>) {
        self.undecided
            .extend(dropped.pending_antecedents().into_iter().cloned());
    }

    /// Configures a hard cap on residual tree size. When exceeded, `evaluate` /
    /// `step` returns `Err(EvalError::ResourceExhausted { .. })` instead of
    /// silently dropping obligations or returning logical falsity.
    pub fn with_max_pending_residuals(mut self, limit: Option<usize>) -> Self {
        self.max_pending_residuals = limit;
        self
    }

    /// Number of times an `Implies` antecedent evaluated to true during this
    /// evaluation/step call.
    pub fn antecedent_hits(&self) -> u64 {
        self.antecedent_hits
    }

    fn check_value_budget(&self, value: Value<D>) -> Result<Value<D>, EvalError<Error>> {
        self.check_budget(match &value {
            Value::Residual(r) | Value::False(_, Some(r)) => r.node_count(),
            Value::True(_) | Value::False(_, None) => 0,
        })?;
        Ok(value)
    }

    /// Checks `tree` nodes plus the undecided antecedents against the cap.
    fn check_budget(&self, tree: usize) -> Result<(), EvalError<Error>> {
        let Some(limit) = self.max_pending_residuals else {
            return Ok(());
        };
        let active = self
            .undecided
            .iter()
            .fold(tree, |n, r| n.saturating_add(r.node_count()));
        if active > limit {
            return Err(EvalError::ResourceExhausted { limit, active });
        }
        Ok(())
    }

    pub fn evaluate(
        &mut self,
        formula: &Formula<D>,
        time: D::Time,
    ) -> Result<Value<D>, EvalError<Error>> {
        let val = self.evaluate_inner(formula, time)?;
        self.check_value_budget(val)
    }

    fn evaluate_inner(
        &mut self,
        formula: &Formula<D>,
        time: D::Time,
    ) -> Result<Value<D>, EvalError<Error>> {
        match formula {
            Formula::Pure { value, pretty } => Ok(if *value {
                Value::True(D::State::default())
            } else {
                Value::False(
                    Violation::False {
                        time,
                        condition: pretty.clone(),
                        state: D::State::default(),
                    },
                    None,
                )
            }),
            Formula::Thunk { function, negated } => {
                let (formula, state) =
                    (self.evaluate_thunk)(function, *negated).map_err(EvalError::Thunk)?;
                let mut value = self.evaluate_inner(&formula, time)?;
                attach_state(&mut value, state);
                Ok(value)
            }
            Formula::And(left, right) => {
                let left = self.evaluate_inner(left.as_ref(), time)?;
                let right = self.evaluate_inner(right.as_ref(), time)?;
                Ok(self.evaluate_and(left, right))
            }
            Formula::Or(left, right) => {
                let left = self.evaluate_inner(left.as_ref(), time)?;
                let right = self.evaluate_inner(right.as_ref(), time)?;
                Ok(self.evaluate_or(left, right))
            }
            Formula::Implies(left_formula, right) => {
                let left = self.evaluate_inner(left_formula.as_ref(), time)?;
                if matches!(left, Value::False(_, _)) {
                    return Ok(Value::True(D::State::default()));
                }
                if matches!(left, Value::True(_)) {
                    self.antecedent_hits = self.antecedent_hits.saturating_add(1);
                }
                let right = self.evaluate_inner(right.as_ref(), time)?;
                Ok(self.evaluate_implies(left_formula, time, &left, &right))
            }
            Formula::Next { subformula, strong } => {
                let leaning = if *strong {
                    Leaning::AssumeFalse(Violation::NextEnded {
                        subformula: subformula.clone(),
                        start: time,
                        state: D::State::default(),
                    })
                } else {
                    Leaning::AssumeTrue
                };
                Ok(Value::Residual(Residual::Derived(
                    Derived::Once {
                        start: time,
                        subformula: subformula.clone(),
                        strong: *strong,
                        state: D::State::default(),
                    },
                    leaning,
                )))
            }
            Formula::Always(formula, bound) => {
                let end = bound.map(|duration| time + duration);
                self.evaluate_always(formula.clone(), time, end, time, D::State::default())
            }
            Formula::Eventually(formula, bound) => {
                let end = bound.map(|duration| time + duration);
                self.evaluate_eventually(formula.clone(), time, end, time, D::State::default())
            }
            Formula::Until(left, right, bound) => {
                let end = bound.map(|duration| time + duration);
                self.evaluate_until(
                    left.clone(),
                    right.clone(),
                    time,
                    end,
                    time,
                    D::State::default(),
                )
            }
            Formula::Release(left, right, bound) => {
                let end = bound.map(|duration| time + duration);
                self.evaluate_release(
                    left.clone(),
                    right.clone(),
                    time,
                    end,
                    time,
                    D::State::default(),
                )
            }
        }
    }

    pub fn step(
        &mut self,
        residual: &Residual<D>,
        time: D::Time,
    ) -> Result<Value<D>, EvalError<Error>> {
        let val = self.step_inner(residual, time)?;
        self.check_value_budget(val)
    }

    fn step_inner(
        &mut self,
        residual: &Residual<D>,
        time: D::Time,
    ) -> Result<Value<D>, EvalError<Error>> {
        Ok(match residual {
            Residual::True(state) => Value::True(state.clone()),
            Residual::False(violation) => Value::False(violation.clone(), None),
            Residual::And { left, right } => {
                let left = self.step_inner(left, time)?;
                let right = self.step_inner(right, time)?;
                self.evaluate_and(left, right)
            }
            Residual::Or { left, right } => {
                let left = self.step_inner(left, time)?;
                let right = self.step_inner(right, time)?;
                self.evaluate_or(left, right)
            }
            Residual::Implies {
                left_formula,
                onset,
                left,
                right,
            } => {
                let was_true = matches!(left.as_ref(), Residual::True(_));
                let left_val = self.step_inner(left, time)?;
                if !was_true && matches!(left_val, Value::True(_)) {
                    self.antecedent_hits = self.antecedent_hits.saturating_add(1);
                }
                let right_val = self.step_inner(right, time)?;
                self.evaluate_implies(left_formula, *onset, &left_val, &right_val)
            }
            Residual::Derived(derived, _) if self.expiring && !derived.expired(time) => {
                Value::Residual(residual.clone())
            }
            Residual::Derived(derived, _) => match derived {
                Derived::Once {
                    subformula, state, ..
                } => {
                    let mut val = self.evaluate_inner(subformula, time)?;
                    attach_state(&mut val, state.clone());
                    val
                }
                Derived::Always {
                    start,
                    end,
                    subformula,
                    state,
                } => self.evaluate_always(subformula.clone(), *start, *end, time, state.clone())?,
                Derived::Eventually {
                    start,
                    end,
                    subformula,
                    evidence,
                } => self.evaluate_eventually(
                    subformula.clone(),
                    *start,
                    *end,
                    time,
                    evidence.clone(),
                )?,
                Derived::Until {
                    start,
                    end,
                    left,
                    right,
                    evidence,
                } => self.evaluate_until(
                    left.clone(),
                    right.clone(),
                    *start,
                    *end,
                    time,
                    evidence.clone(),
                )?,
                Derived::Release {
                    start,
                    end,
                    left,
                    right,
                    state,
                } => self.evaluate_release(
                    left.clone(),
                    right.clone(),
                    *start,
                    *end,
                    time,
                    state.clone(),
                )?,
            },
            Residual::OrEventually {
                subformula,
                start,
                end,
                pending,
                evidence,
            } => {
                let expired = end.is_some_and(|e| e < time);
                let mut evidence = evidence.clone();
                let mut stepped = Vec::with_capacity(pending.len());
                for r in pending {
                    if expired && is_own_eventually_derived(r, subformula, *start, *end) {
                        if let Residual::Derived(
                            Derived::Eventually {
                                evidence: observed, ..
                            },
                            _,
                        ) = r
                        {
                            evidence = evidence.merge(observed);
                        }
                        continue;
                    }
                    stepped.push(self.step_inner(r, time)?);
                }
                self.evaluate_or_eventually(
                    subformula.clone(),
                    *start,
                    *end,
                    time,
                    stepped,
                    evidence,
                )?
            }
            Residual::AndAlways {
                subformula,
                start,
                end,
                onset,
                pending,
            } => {
                let expired = end.is_some_and(|e| e < time);
                let mut stepped = Vec::with_capacity(pending.len());
                for r in pending {
                    if expired && is_own_always_derived(r, subformula, *start, *end) {
                        continue;
                    }
                    stepped.push(self.step_inner(r, time)?);
                }
                self.evaluate_and_always(subformula.clone(), *start, *end, *onset, time, stepped)?
            }
        })
    }

    fn evaluate_and(&mut self, left: Value<D>, right: Value<D>) -> Value<D> {
        fn combine_and<D: Domain>(left: Residual<D>, right: Residual<D>) -> Residual<D> {
            Residual::And {
                left: Box::new(left),
                right: Box::new(right),
            }
        }

        // Fold a resolved side into an enclosing resolved side so `Until` and
        // `Release` stay the same size when each step adds only known facts.
        fn with_true<D: Domain>(state: D::State, residual: Residual<D>) -> Residual<D> {
            match residual {
                Residual::And { left, right } => match *left {
                    Residual::True(inner) => combine_and(Residual::True(state.merge(&inner)), *right),
                    left => combine_and(
                        Residual::True(state),
                        Residual::And {
                            left: Box::new(left),
                            right,
                        },
                    ),
                },
                other if state.is_empty() => other,
                other => combine_and(Residual::True(state), other),
            }
        }

        match (left, right) {
            (Value::True(left_state), Value::True(right_state)) => {
                Value::True(left_state.merge(&right_state))
            }
            (Value::True(state), Value::Residual(residual))
            | (Value::Residual(residual), Value::True(state)) => {
                Value::Residual(with_true(state, residual))
            }
            (Value::True(_), right) => right,
            (left, Value::True(_)) => left,
            (
                Value::False(violation_left, residual_left),
                Value::False(violation_right, residual_right),
            ) => Value::False(
                Violation::And {
                    left: Box::new(violation_left),
                    right: Box::new(violation_right),
                },
                combine_options(residual_left, residual_right, combine_and),
            ),
            (Value::Residual(residual), Value::False(violation, continuation))
            | (Value::False(violation, continuation), Value::Residual(residual)) => {
                let continuation = match continuation {
                    Some(continuation) => combine_and(residual, continuation),
                    None => residual,
                };
                Value::False(violation, Some(continuation))
            }
            (Value::Residual(left), Value::Residual(right)) => {
                Value::Residual(combine_and(left, right))
            }
        }
    }

    fn evaluate_or(&mut self, left: Value<D>, right: Value<D>) -> Value<D> {
        match (left, right) {
            (
                Value::False(violation_left, residual_left),
                Value::False(violation_right, residual_right),
            ) => Value::False(
                Violation::Or {
                    left: Box::new(violation_left),
                    right: Box::new(violation_right),
                },
                combine_options(residual_left, residual_right, |left, right| Residual::Or {
                    left: Box::new(left),
                    right: Box::new(right),
                }),
            ),
            (Value::True(left_state), Value::True(right_state)) => {
                Value::True(left_state.merge(&right_state))
            }
            (Value::True(state), other) | (other, Value::True(state)) => {
                self.keep_antecedents(&other);
                Value::True(state)
            }
            (left, Value::False(_, _)) => left,
            (Value::False(_, _), right) => right,
            (Value::Residual(left), Value::Residual(right)) => Value::Residual(Residual::Or {
                left: Box::new(left),
                right: Box::new(right),
            }),
        }
    }

    fn evaluate_implies(
        &mut self,
        left_formula: &Formula<D>,
        onset: D::Time,
        left: &Value<D>,
        right: &Value<D>,
    ) -> Value<D> {
        match (left, right) {
            (Value::False(_, _), _) => Value::True(D::State::default()),
            (Value::True(left_state), Value::False(violation, continuation)) => Value::False(
                Violation::Implies {
                    left: left_formula.clone(),
                    right: Box::new(violation.clone()),
                    onset,
                    state: left_state.clone(),
                },
                continuation.as_ref().map(|c| Residual::Implies {
                    left_formula: left_formula.clone(),
                    onset,
                    left: Box::new(Residual::True(left_state.clone())),
                    right: Box::new(c.clone()),
                }),
            ),
            (Value::True(left_state), Value::True(right_state)) => {
                Value::True(left_state.merge(right_state))
            }
            (Value::True(left_state), Value::Residual(right)) => {
                Value::Residual(Residual::Implies {
                    left_formula: left_formula.clone(),
                    onset,
                    left: Box::new(Residual::True(left_state.clone())),
                    right: Box::new(right.clone()),
                })
            }
            // True whatever the antecedent does, so only vacuity still needs it.
            (Value::Residual(left), Value::True(state)) => {
                self.undecided.push(left.clone());
                Value::True(state.clone())
            }
            (Value::Residual(left), Value::False(violation, _)) => {
                Value::Residual(Residual::Implies {
                    left_formula: left_formula.clone(),
                    onset,
                    left: Box::new(left.clone()),
                    right: Box::new(Residual::False(violation.clone())),
                })
            }
            (Value::Residual(left), Value::Residual(right)) => Value::Residual(Residual::Implies {
                left_formula: left_formula.clone(),
                onset,
                left: Box::new(left.clone()),
                right: Box::new(right.clone()),
            }),
        }
    }

    fn evaluate_always(
        &mut self,
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        time: D::Time,
        captured: D::State,
    ) -> Result<Value<D>, EvalError<Error>> {
        if let Some(end) = end
            && end < time
        {
            return Ok(Value::True(D::State::default()));
        }

        let residual = Residual::Derived(
            Derived::Always {
                subformula: subformula.clone(),
                start,
                end,
                state: captured.clone(),
            },
            Leaning::AssumeTrue,
        );

        let mut inner_val = self.evaluate_inner(&subformula, time)?;
        attach_state(&mut inner_val, captured);
        Ok(match inner_val {
            Value::True(_) => Value::Residual(residual),
            Value::False(violation, continuation) => {
                let continuation = match continuation {
                    Some(inner) => Residual::AndAlways {
                        subformula: subformula.clone(),
                        start,
                        end,
                        onset: time,
                        pending: vec![inner, residual],
                    },
                    None => residual,
                };
                Value::False(
                    Violation::Always {
                        violation: Box::new(violation),
                        subformula,
                        start,
                        end,
                        time,
                    },
                    Some(continuation),
                )
            }
            Value::Residual(inner) => Value::Residual(Residual::AndAlways {
                subformula,
                start,
                end,
                onset: time,
                pending: vec![inner, residual],
            }),
        })
    }

    fn evaluate_and_always(
        &mut self,
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        onset: D::Time,
        time: D::Time,
        pending: Vec<Value<D>>,
    ) -> Result<Value<D>, EvalError<Error>> {
        let expired = end.is_some_and(|e| e < time);
        let mut pending_updated = Vec::with_capacity(pending.len());
        let mut has_own_derived_residual = false;
        let mut first_violation: Option<(Violation<D>, D::Time)> = None;

        for value in pending {
            let (violation, residual) = match value {
                Value::True(_) => (None, None),
                Value::Residual(residual) => (None, Some(residual)),
                Value::False(violation, continuation) => (Some(violation), continuation),
            };
            // Flatten this operator's own continuation so its window is never
            // evaluated twice on the next step.
            let items = match residual {
                Some(Residual::AndAlways {
                    subformula: subformula_inner,
                    start: start_inner,
                    end: end_inner,
                    pending: pending_inner,
                    ..
                }) if subformula_inner == subformula
                    && start_inner == start
                    && end_inner == end =>
                {
                    pending_inner
                }
                other => other.into_iter().collect(),
            };
            for item in items {
                if is_own_always_derived(&item, &subformula, start, end) {
                    has_own_derived_residual = true;
                }
                push_dedup_checked(&mut pending_updated, item, self.max_pending_residuals)?;
            }
            if let Some(violation) = violation
                && first_violation.is_none()
            {
                let mut current = &violation;
                let mut violation_time = time;
                while let Violation::Always {
                    violation: violation_inner,
                    time: time_inner,
                    ..
                } = current
                {
                    violation_time = *time_inner;
                    current = violation_inner.as_ref();
                }
                first_violation = Some((current.clone(), violation_time));
            }
        }

        if !expired && !has_own_derived_residual {
            let residual = Residual::Derived(
                Derived::Always {
                    subformula: subformula.clone(),
                    start,
                    end,
                    state: D::State::default(),
                },
                Leaning::AssumeTrue,
            );
            push_dedup_checked(&mut pending_updated, residual, self.max_pending_residuals)?;
        }

        Ok(match first_violation {
            Some((violation, violation_time)) => {
                let continuation = (!pending_updated.is_empty()).then_some(Residual::AndAlways {
                    subformula: subformula.clone(),
                    start,
                    end,
                    onset,
                    pending: pending_updated,
                });
                Value::False(
                    Violation::Always {
                        violation: Box::new(violation),
                        subformula,
                        start,
                        end,
                        time: violation_time,
                    },
                    continuation,
                )
            }
            None if pending_updated.is_empty() => Value::True(D::State::default()),
            None => Value::Residual(Residual::AndAlways {
                subformula,
                start,
                end,
                onset,
                pending: pending_updated,
            }),
        })
    }

    fn evaluate_eventually(
        &mut self,
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        time: D::Time,
        prior_evidence: D::State,
    ) -> Result<Value<D>, EvalError<Error>> {
        if let Some(end) = end
            && end < time
        {
            return Ok(Value::False(
                Violation::Eventually {
                    subformula,
                    start,
                    end: Some(end),
                    reason: EventuallyViolation::TimedOut(time),
                    state: prior_evidence,
                },
                None,
            ));
        }

        match self.evaluate_inner(&subformula, time)? {
            Value::True(state) => Ok(Value::True(state)),
            Value::False(violation, _) => {
                let evidence = prior_evidence.merge(&violation.collect_state());
                let residual = Residual::Derived(
                    Derived::Eventually {
                        subformula: subformula.clone(),
                        start,
                        end,
                        evidence: evidence.clone(),
                    },
                    Leaning::AssumeFalse(Violation::Eventually {
                        subformula,
                        start,
                        end,
                        reason: EventuallyViolation::TraceEnded,
                        state: evidence,
                    }),
                );
                Ok(Value::Residual(residual))
            }
            Value::Residual(left) => {
                let residual = Residual::Derived(
                    Derived::Eventually {
                        subformula: subformula.clone(),
                        start,
                        end,
                        evidence: prior_evidence.clone(),
                    },
                    Leaning::AssumeFalse(Violation::Eventually {
                        subformula: subformula.clone(),
                        start,
                        end,
                        reason: EventuallyViolation::TraceEnded,
                        state: prior_evidence.clone(),
                    }),
                );
                Ok(Value::Residual(Residual::OrEventually {
                    subformula,
                    end,
                    start,
                    pending: vec![left, residual],
                    evidence: prior_evidence,
                }))
            }
        }
    }

    fn evaluate_or_eventually(
        &mut self,
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        time: D::Time,
        pending: Vec<Value<D>>,
        prior_evidence: D::State,
    ) -> Result<Value<D>, EvalError<Error>> {
        let expired = end.is_some_and(|e| e < time);
        let mut pending_updated = Vec::with_capacity(pending.len());
        let mut witness_found: Option<D::State> = None;
        let mut has_own_derived_residual = false;
        let mut evidence = prior_evidence;

        for value in pending {
            match value {
                Value::True(state) => {
                    witness_found = Some(match witness_found {
                        Some(s) => s.merge(&state),
                        None => state,
                    });
                }
                Value::Residual(Residual::OrEventually {
                    subformula: si,
                    start: sti,
                    end: ei,
                    pending: pi,
                    evidence: evi,
                }) if si == subformula && sti == start && ei == end => {
                    evidence = evidence.merge(&evi);
                    for r in pi {
                        if is_own_eventually_derived(&r, &subformula, start, end) {
                            if expired {
                                continue;
                            }
                            has_own_derived_residual = true;
                        }
                        push_dedup_checked(
                            &mut pending_updated,
                            r,
                            self.max_pending_residuals,
                        )?;
                    }
                }
                Value::Residual(r) => {
                    if is_own_eventually_derived(&r, &subformula, start, end) {
                        if expired {
                            continue;
                        }
                        has_own_derived_residual = true;
                    }
                    push_dedup_checked(&mut pending_updated, r, self.max_pending_residuals)?;
                }
                Value::False(v, _) => {
                    evidence = evidence.merge(&v.collect_state());
                }
            }
        }

        if let Some(state) = witness_found {
            for residual in &pending_updated {
                self.keep_antecedents_of(residual);
            }
            return Ok(Value::True(state));
        }

        if !expired && !has_own_derived_residual {
            let residual = Residual::Derived(
                Derived::Eventually {
                    subformula: subformula.clone(),
                    start,
                    end,
                    evidence: evidence.clone(),
                },
                Leaning::AssumeFalse(Violation::Eventually {
                    subformula: subformula.clone(),
                    start,
                    end,
                    reason: EventuallyViolation::TraceEnded,
                    state: evidence.clone(),
                }),
            );
            push_dedup_checked(&mut pending_updated, residual, self.max_pending_residuals)?;
        }

        Ok(if pending_updated.is_empty() {
            Value::False(
                Violation::Eventually {
                    subformula,
                    start,
                    end,
                    reason: if expired {
                        EventuallyViolation::TimedOut(time)
                    } else {
                        EventuallyViolation::TraceEnded
                    },
                    state: evidence,
                },
                None,
            )
        } else {
            Value::Residual(Residual::OrEventually {
                subformula,
                start,
                end,
                pending: pending_updated,
                evidence,
            })
        })
    }

    /// Strong `Until`: `left U right` holds iff `right` holds now (within
    /// `end`), or `left` holds now and `left U right` holds at the next step.
    fn evaluate_until(
        &mut self,
        left: Box<Formula<D>>,
        right: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        time: D::Time,
        prior_evidence: D::State,
    ) -> Result<Value<D>, EvalError<Error>> {
        if let Some(end) = end
            && end < time
        {
            return Ok(Value::False(
                Violation::Until {
                    left,
                    right,
                    start,
                    end: Some(end),
                    reason: UntilViolation::TimedOut(time),
                    state: prior_evidence,
                },
                None,
            ));
        }

        let right_val = self.evaluate_inner(&right, time)?;
        if let Value::True(state) = right_val {
            return Ok(Value::True(state));
        }
        let evidence = match &right_val {
            Value::False(v, _) => prior_evidence.merge(&v.collect_state()),
            _ => prior_evidence,
        };

        let next_step = Residual::Derived(
            Derived::Until {
                start,
                end,
                left: left.clone(),
                right: right.clone(),
                evidence: evidence.clone(),
            },
            Leaning::AssumeFalse(Violation::Until {
                left: left.clone(),
                right: right.clone(),
                start,
                end,
                reason: UntilViolation::TraceEnded,
                state: evidence.clone(),
            }),
        );

        let left_val = self.evaluate_inner(&left, time)?;
        let cont_val = match left_val {
            left @ (Value::True(_) | Value::Residual(_)) => {
                self.evaluate_and(left, Value::Residual(next_step))
            }
            Value::False(l_viol, _) => Value::False(
                Violation::Until {
                    left,
                    right,
                    start,
                    end,
                    reason: UntilViolation::LeftViolated {
                        time,
                        left_violation: Box::new(l_viol),
                    },
                    state: evidence,
                },
                None,
            ),
        };

        Ok(match right_val {
            Value::False(_, _) => cont_val,
            Value::Residual(r_res) => self.evaluate_or(Value::Residual(r_res), cont_val),
            Value::True(_) => unreachable!(),
        })
    }

    /// Dual `Release`: `left R right` holds iff `right` holds now AND either
    /// `left` holds now or `left R right` holds at the next step (vacuously
    /// satisfied once `end` passes or the trace ends).
    fn evaluate_release(
        &mut self,
        left: Box<Formula<D>>,
        right: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        time: D::Time,
        captured: D::State,
    ) -> Result<Value<D>, EvalError<Error>> {
        if let Some(end) = end
            && end < time
        {
            return Ok(Value::True(D::State::default()));
        }

        let mut right_val = self.evaluate_inner(&right, time)?;
        attach_state(&mut right_val, captured.clone());
        if matches!(right_val, Value::False(_, _)) {
            return Ok(right_val);
        }

        let left_val = self.evaluate_inner(&left, time)?;
        let next_step = Value::Residual(Residual::Derived(
            Derived::Release {
                start,
                end,
                left,
                right,
                state: captured,
            },
            Leaning::AssumeTrue,
        ));
        let release_or_next = self.evaluate_or(left_val, next_step);
        Ok(self.evaluate_and(right_val, release_or_next))
    }
}

fn is_own_always_derived<D: Domain>(
    residual: &Residual<D>,
    subformula: &Formula<D>,
    start: D::Time,
    end: Option<D::Time>,
) -> bool {
    matches!(
        residual,
        Residual::Derived(
            Derived::Always {
                subformula: subformula_other,
                start: start_other,
                end: end_other,
                ..
            },
            _
        ) if **subformula_other == *subformula && *start_other == start && *end_other == end
    )
}

fn is_own_eventually_derived<D: Domain>(
    residual: &Residual<D>,
    subformula: &Formula<D>,
    start: D::Time,
    end: Option<D::Time>,
) -> bool {
    matches!(
        residual,
        Residual::Derived(
            Derived::Eventually {
                subformula: subformula_other,
                start: start_other,
                end: end_other,
                ..
            },
            _
        ) if **subformula_other == *subformula && *start_other == start && *end_other == end
    )
}

/// Resolution of a remaining residual when the trace ends.
#[derive(Clone, Debug, PartialEq)]
pub enum StopDefault<D: Domain> {
    True(D::State),
    False(Violation<D>),
}

/// Counts pending implication antecedents that resolve to `True` under
/// [`stop_default`] at trace end.
pub fn stop_default_antecedent_hits<D: Domain>(residual: &Residual<D>, time: D::Time) -> u64 {
    use Residual::*;
    match residual {
        True(_) | False(_) | Derived(_, _) => 0,
        Implies { left, right, .. } => {
            let own = if matches!(left.as_ref(), True(_)) {
                0
            } else {
                u64::from(matches!(stop_default(left, time), Some(StopDefault::True(_))))
            };
            own.saturating_add(stop_default_antecedent_hits(left, time))
                .saturating_add(stop_default_antecedent_hits(right, time))
        }
        And { left, right } | Or { left, right } => stop_default_antecedent_hits(left, time)
            .saturating_add(stop_default_antecedent_hits(right, time)),
        AndAlways { pending, .. } | OrEventually { pending, .. } => pending
            .iter()
            .map(|r| stop_default_antecedent_hits(r, time))
            .fold(0u64, u64::saturating_add),
    }
}

/// Finalize any unresolved temporal obligations at the end of a finite trace.
pub fn stop_default<D: Domain>(residual: &Residual<D>, time: D::Time) -> Option<StopDefault<D>> {
    use Residual::*;
    match residual {
        True(state) => Some(StopDefault::True(state.clone())),
        False(violation) => Some(StopDefault::False(violation.clone())),
        Derived(_, leaning) => match leaning {
            Leaning::AssumeFalse(violation) => Some(StopDefault::False(violation.clone())),
            Leaning::AssumeTrue => Some(StopDefault::True(D::State::default())),
        },
        And { left, right } => stop_default(left, time)
            .and_then(|s1| stop_default(right, time).map(|s2| stop_and_default(&s1, &s2))),
        Or { left, right } => stop_default(left, time)
            .and_then(|s1| stop_default(right, time).map(|s2| stop_or_default(&s1, &s2))),
        Implies {
            left_formula,
            onset,
            left,
            right,
        } => stop_default(left, time).and_then(|s1| {
            stop_default(right, time).map(|s2| stop_implies_default(left_formula, *onset, &s1, &s2))
        }),
        AndAlways {
            subformula,
            start,
            end,
            pending,
            ..
        } => {
            let resolved: Vec<_> = pending
                .iter()
                .filter_map(|r| stop_default(r, time))
                .collect();
            stop_and_always_default(subformula, *start, *end, time, &resolved)
        }
        OrEventually { pending, .. } => {
            let resolved: Vec<_> = pending
                .iter()
                .filter_map(|r| stop_default(r, time))
                .collect();
            stop_or_eventually_default(&resolved)
        }
    }
}

fn push_dedup_checked<D: Domain, E>(
    dst: &mut Vec<Residual<D>>,
    item: Residual<D>,
    max_pending_residuals: Option<usize>,
) -> Result<(), EvalError<E>> {
    if dst.contains(&item) {
        return Ok(());
    }
    if let Some(limit) = max_pending_residuals
        && dst.len() >= limit
    {
        return Err(EvalError::ResourceExhausted {
            limit,
            active: dst.len().saturating_add(1),
        });
    }
    dst.push(item);
    Ok(())
}

fn stop_and_default<D: Domain>(left: &StopDefault<D>, right: &StopDefault<D>) -> StopDefault<D> {
    use StopDefault::*;
    match (left, right) {
        (True(l), True(r)) => True(l.merge(r)),
        (True(_), r) => r.clone(),
        (l, True(_)) => l.clone(),
        (False(l), False(r)) => False(Violation::And {
            left: Box::new(l.clone()),
            right: Box::new(r.clone()),
        }),
    }
}

fn stop_or_default<D: Domain>(left: &StopDefault<D>, right: &StopDefault<D>) -> StopDefault<D> {
    use StopDefault::*;
    match (left, right) {
        (True(l), True(r)) => True(l.merge(r)),
        (True(s), _) | (_, True(s)) => True(s.clone()),
        (False(l), False(r)) => False(Violation::Or {
            left: Box::new(l.clone()),
            right: Box::new(r.clone()),
        }),
    }
}

fn stop_implies_default<D: Domain>(
    left_formula: &Formula<D>,
    onset: D::Time,
    left: &StopDefault<D>,
    right: &StopDefault<D>,
) -> StopDefault<D> {
    use StopDefault::*;
    match (left, right) {
        (False(_), _) => True(D::State::default()),
        (True(state), False(violation)) => False(Violation::Implies {
            left: left_formula.clone(),
            right: Box::new(violation.clone()),
            onset,
            state: state.clone(),
        }),
        (True(l), True(r)) => True(l.merge(r)),
    }
}

fn stop_and_always_default<D: Domain>(
    subformula: &Formula<D>,
    start: D::Time,
    end: Option<D::Time>,
    time: D::Time,
    children: &[StopDefault<D>],
) -> Option<StopDefault<D>> {
    use StopDefault::*;
    let mut states_true = Vec::with_capacity(children.len());
    let mut violation_first: Option<Violation<D>> = None;

    for child in children {
        match child {
            True(state) => states_true.push(state),
            False(violation) => {
                violation_first = Some(violation.clone());
                break;
            }
        }
    }

    if let Some(violation) = violation_first {
        Some(False(Violation::Always {
            violation: Box::new(violation),
            subformula: Box::new(subformula.clone()),
            start,
            end,
            time,
        }))
    } else if !children.is_empty() {
        Some(True(
            states_true
                .iter()
                .fold(D::State::default(), |a, b| a.merge(b)),
        ))
    } else {
        None
    }
}

fn stop_or_eventually_default<D: Domain>(children: &[StopDefault<D>]) -> Option<StopDefault<D>> {
    use StopDefault::*;
    let mut last_violation = None;
    for child in children {
        match child {
            True(state) => return Some(True(state.clone())),
            False(violation) => last_violation = Some(violation),
        }
    }
    last_violation.cloned().map(False)
}

fn attach_state<D: Domain>(value: &mut Value<D>, resolved: D::State) {
    if resolved.is_empty() {
        return;
    }
    match value {
        Value::True(state) => {
            *state = if state.is_empty() {
                resolved
            } else {
                state.merge(&resolved)
            };
        }
        Value::False(violation, residual) => {
            attach_to_violation(violation, &resolved);
            if let Some(r) = residual {
                attach_to_residual(r, &resolved);
            }
        }
        Value::Residual(residual) => attach_to_residual(residual, &resolved),
    }
}

fn attach_to_violation<D: Domain>(violation: &mut Violation<D>, resolved: &D::State) {
    let mut queue = vec![violation];
    while let Some(v) = queue.pop() {
        match v {
            Violation::False { state, .. }
            | Violation::NextEnded { state, .. }
            | Violation::Eventually { state, .. } => *state = state.merge(resolved),
            Violation::Implies { state, right, .. } => {
                *state = state.merge(resolved);
                queue.push(right.as_mut());
            }
            Violation::And { left, right } | Violation::Or { left, right } => {
                queue.push(left.as_mut());
                queue.push(right.as_mut());
            }
            Violation::Always { violation, .. } => queue.push(violation.as_mut()),
            Violation::Until { reason, state, .. } => {
                *state = state.merge(resolved);
                if let UntilViolation::LeftViolated { left_violation, .. } = reason {
                    queue.push(left_violation.as_mut());
                }
            }
            Violation::ResourceExhausted { .. } => {}
        }
    }
}

fn attach_to_residual<D: Domain>(residual: &mut Residual<D>, resolved: &D::State) {
    let mut queue = vec![residual];
    while let Some(r) = queue.pop() {
        match r {
            Residual::True(state) => *state = state.merge(resolved),
            Residual::False(violation) => attach_to_violation(violation, resolved),
            Residual::Derived(derived, leaning) => {
                let st = derived.state_mut();
                *st = st.merge(resolved);
                if let Leaning::AssumeFalse(v) = leaning {
                    attach_to_violation(v, resolved);
                }
            }
            Residual::And { left, right } | Residual::Or { left, right } => {
                queue.push(left.as_mut());
                queue.push(right.as_mut());
            }
            Residual::AndAlways { pending, .. } => {
                for child in pending {
                    queue.push(child);
                }
            }
            Residual::OrEventually {
                pending, evidence, ..
            } => {
                *evidence = evidence.merge(resolved);
                for child in pending {
                    queue.push(child);
                }
            }
            Residual::Implies { left, right, .. } => {
                queue.push(left.as_mut());
                queue.push(right.as_mut());
            }
        }
    }
}

fn combine_options<T, F>(left: Option<T>, right: Option<T>, f: F) -> Option<T>
where
    F: FnOnce(T, T) -> T,
{
    match (left, right) {
        (Some(left), Some(right)) => Some(f(left, right)),
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (None, None) => None,
    }
}
