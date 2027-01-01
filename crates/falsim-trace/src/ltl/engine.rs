//! Streaming Linear Temporal Logic (LTL) engine adapted from
//! [Bombadil](https://github.com/antithesishq/bombadil) (`bombadil-ltl`,
//! Copyright (c) 2024 Antithesis, MIT License), extended for Falsim with:
//!
//! - `Until` and its NNF dual `Release` (with optional virtual-time bounds),
//! - exact pending-residual deduplication with optional fail-loud capacity caps
//!   (never silently dropping distinct obligations),
//! - implication vacuity tracking (`antecedent_hits`),
//! - earliest active deadline inspection (`next_deadline`) for event-driven
//!   timer advancement without stepping on every VM slice, and
//! - active-obligation fingerprinting for coverage-guided exploration.

use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::ops::Add;

/// Optional default limit constant exposed for callers that want an explicit
/// hard cap on pending residuals per operator (default is unbounded so distinct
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
    /// Whether this syntactic tree contains at least one implication whose
    /// antecedent vacuity should be tracked.
    pub fn has_implication(&self) -> bool {
        match self {
            Syntax::Implies(_, _) => true,
            Syntax::Not(s)
            | Syntax::Next(s)
            | Syntax::Always(s, _)
            | Syntax::Eventually(s, _) => s.has_implication(),
            Syntax::And(l, r)
            | Syntax::Or(l, r)
            | Syntax::Until(l, r, _)
            | Syntax::Release(l, r, _) => l.has_implication() || r.has_implication(),
            Syntax::Pure { .. } | Syntax::Thunk(_) => false,
        }
    }

    /// Convert to negation normal form, pushing negations down to thunks while
    /// preserving `Implies` for clear counterexamples.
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
                Syntax::Next(sub) => Formula::Next(Box::new(go(sub, negated))),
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
                    // !(l U r) <=> (!l R !r)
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
                    // !(l R r) <=> (!l U !r)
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
    Next(Box<Formula<D>>),
    Always(Box<Formula<D>>, Option<D::Duration>),
    Eventually(Box<Formula<D>>, Option<D::Duration>),
    Until(Box<Formula<D>>, Box<Formula<D>>, Option<D::Duration>),
    Release(Box<Formula<D>>, Box<Formula<D>>, Option<D::Duration>),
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
    Eventually {
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        reason: EventuallyViolation<D::Time>,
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
    /// Returns true if every leaf of this violation is a `TraceEnded` liveness
    /// obligation whose time bound (if any) had not yet expired at `cutoff`.
    /// Used when an exploration budget cuts off a branch before a pending
    /// obligation's deadline so it can be classified `Inconclusive` while
    /// preserving any real or same-tick confirmed violation as `Fail`.
    pub fn is_budget_cutoff_only(&self, cutoff: D::Time) -> bool {
        match self {
            Violation::Eventually { end, reason, .. } => {
                matches!(reason, EventuallyViolation::TraceEnded)
                    && end.is_none_or(|deadline| cutoff <= deadline)
            }
            Violation::Until { end, reason, .. } => {
                matches!(reason, UntilViolation::TraceEnded)
                    && end.is_none_or(|deadline| cutoff <= deadline)
            }
            Violation::Always { violation, .. } => violation.is_budget_cutoff_only(cutoff),
            Violation::Implies { right, .. } => right.is_budget_cutoff_only(cutoff),
            Violation::And { left, right } | Violation::Or { left, right } => {
                left.is_budget_cutoff_only(cutoff) && right.is_budget_cutoff_only(cutoff)
            }
            Violation::False { .. } | Violation::ResourceExhausted { .. } => false,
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
    },
    Always {
        start: D::Time,
        end: Option<D::Time>,
        subformula: Box<Formula<D>>,
    },
    Eventually {
        start: D::Time,
        end: Option<D::Time>,
        subformula: Box<Formula<D>>,
    },
    Until {
        start: D::Time,
        end: Option<D::Time>,
        left: Box<Formula<D>>,
        right: Box<Formula<D>>,
    },
    Release {
        start: D::Time,
        end: Option<D::Time>,
        left: Box<Formula<D>>,
        right: Box<Formula<D>>,
    },
}

impl<D: Domain> Residual<D> {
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
                Residual::OrEventually { end, pending, .. }
                | Residual::AndAlways { end, pending, .. } => {
                    update(*end);
                    for child in pending {
                        stack.push(child);
                    }
                }
            }
        }
        min_time
    }

    /// Collect structural hashes of active recovery/liveness obligations
    /// (`Eventually`, `Until`, or active `Implies` with true LHS) so guided
    /// exploration can score branches that enter active obligation windows.
    pub fn active_obligation_hashes(&self) -> Vec<u64> {
        let mut out = Vec::new();
        let mut stack = vec![self];
        while let Some(res) = stack.pop() {
            match res {
                Residual::Derived(Derived::Eventually { subformula, .. }, _) => {
                    out.push(hash_debug("eventually", subformula));
                }
                Residual::Derived(Derived::Until { left, right, .. }, _) => {
                    out.push(hash_debug("until", &(left, right)));
                }
                Residual::OrEventually {
                    subformula,
                    pending,
                    ..
                } => {
                    out.push(hash_debug("or_eventually", subformula));
                    for child in pending {
                        stack.push(child);
                    }
                }
                Residual::Implies {
                    left_formula,
                    left,
                    right,
                    ..
                } => {
                    if matches!(left.as_ref(), Residual::True(_)) {
                        out.push(hash_debug("implies_active", left_formula));
                    }
                    stack.push(left);
                    stack.push(right);
                }
                Residual::And { left, right } | Residual::Or { left, right } => {
                    stack.push(left);
                    stack.push(right);
                }
                Residual::AndAlways { pending, .. } => {
                    for child in pending {
                        stack.push(child);
                    }
                }
                Residual::True(_) | Residual::False(_) | Residual::Derived(_, _) => {}
            }
        }
        out.sort_unstable();
        out.dedup();
        out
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
/// fail-loud pending-obligation limits.
pub struct Evaluator<'a, D: Domain, Error> {
    evaluate_thunk: EvaluateThunk<'a, D, Error>,
    antecedent_hits: u64,
    max_pending_residuals: Option<usize>,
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
        }
    }

    /// Configures a hard cap on distinct pending obligations per temporal
    /// operator. When exceeded, the evaluator fails with
    /// [`Violation::ResourceExhausted`] instead of silently dropping obligations.
    pub fn with_max_pending_residuals(mut self, limit: Option<usize>) -> Self {
        self.max_pending_residuals = limit;
        self
    }

    /// Number of times an `Implies` antecedent evaluated to true during this
    /// evaluation/step call.
    pub fn antecedent_hits(&self) -> u64 {
        self.antecedent_hits
    }

    pub fn evaluate(&mut self, formula: &Formula<D>, time: D::Time) -> Result<Value<D>, Error> {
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
                let (formula, state) = (self.evaluate_thunk)(function, *negated)?;
                let mut value = self.evaluate(&formula, time)?;
                attach_state(&mut value, state);
                Ok(value)
            }
            Formula::And(left, right) => {
                let left = self.evaluate(left.as_ref(), time)?;
                let right = self.evaluate(right.as_ref(), time)?;
                Ok(self.evaluate_and(left, right))
            }
            Formula::Or(left, right) => {
                let left = self.evaluate(left.as_ref(), time)?;
                let right = self.evaluate(right.as_ref(), time)?;
                Ok(self.evaluate_or(left, right))
            }
            Formula::Implies(left_formula, right) => {
                let left = self.evaluate(left_formula.as_ref(), time)?;
                // Short-circuit RHS when LHS is already definitively false:
                // avoids allocating unnecessary pending obligations and keeps
                // `Always(A -> B)` O(1) when `A` is false.
                if matches!(left, Value::False(_, _)) {
                    return Ok(Value::True(D::State::default()));
                }
                if matches!(left, Value::True(_)) {
                    self.antecedent_hits = self.antecedent_hits.saturating_add(1);
                }
                let right = self.evaluate(right.as_ref(), time)?;
                Ok(self.evaluate_implies(left_formula, time, &left, &right))
            }
            Formula::Next(formula) => Ok(Value::Residual(Residual::Derived(
                Derived::Once {
                    start: time,
                    subformula: formula.clone(),
                },
                Leaning::AssumeTrue,
            ))),
            Formula::Always(formula, bound) => {
                let end = bound.map(|duration| time + duration);
                self.evaluate_always(formula.clone(), time, end, time)
            }
            Formula::Eventually(formula, bound) => {
                let end = bound.map(|duration| time + duration);
                self.evaluate_eventually(formula.clone(), time, end, time)
            }
            Formula::Until(left, right, bound) => {
                let end = bound.map(|duration| time + duration);
                self.evaluate_until(left.clone(), right.clone(), time, end, time)
            }
            Formula::Release(left, right, bound) => {
                let end = bound.map(|duration| time + duration);
                self.evaluate_release(left.clone(), right.clone(), time, end, time)
            }
        }
    }

    pub fn step(&mut self, residual: &Residual<D>, time: D::Time) -> Result<Value<D>, Error> {
        Ok(match residual {
            Residual::True(state) => Value::True(state.clone()),
            Residual::False(violation) => Value::False(violation.clone(), None),
            Residual::And { left, right } => {
                let left = self.step(left, time)?;
                let right = self.step(right, time)?;
                self.evaluate_and(left, right)
            }
            Residual::Or { left, right } => {
                let left = self.step(left, time)?;
                let right = self.step(right, time)?;
                self.evaluate_or(left, right)
            }
            Residual::Implies {
                left_formula,
                onset,
                left,
                right,
            } => {
                let was_true = matches!(left.as_ref(), Residual::True(_));
                let left_val = self.step(left, time)?;
                if !was_true && matches!(left_val, Value::True(_)) {
                    self.antecedent_hits = self.antecedent_hits.saturating_add(1);
                }
                let right_val = self.step(right, time)?;
                self.evaluate_implies(left_formula, *onset, &left_val, &right_val)
            }
            Residual::Derived(derived, _) => match derived {
                Derived::Once { subformula, .. } => self.evaluate(subformula, time)?,
                Derived::Always {
                    start,
                    end,
                    subformula,
                } => self.evaluate_always(subformula.clone(), *start, *end, time)?,
                Derived::Eventually {
                    start,
                    end,
                    subformula,
                } => self.evaluate_eventually(subformula.clone(), *start, *end, time)?,
                Derived::Until {
                    start,
                    end,
                    left,
                    right,
                } => self.evaluate_until(left.clone(), right.clone(), *start, *end, time)?,
                Derived::Release {
                    start,
                    end,
                    left,
                    right,
                } => self.evaluate_release(left.clone(), right.clone(), *start, *end, time)?,
            },
            Residual::OrEventually {
                subformula,
                start,
                end,
                pending,
            } => {
                let pending: Vec<Value<D>> = pending
                    .iter()
                    .map(|r| self.step(r, time))
                    .collect::<Result<_, _>>()?;
                self.evaluate_or_eventually(subformula.clone(), *start, *end, time, pending)?
            }
            Residual::AndAlways {
                subformula,
                start,
                end,
                onset,
                pending,
            } => {
                let pending: Vec<Value<D>> = pending
                    .iter()
                    .map(|r| self.step(r, time))
                    .collect::<Result<_, _>>()?;
                self.evaluate_and_always(subformula.clone(), *start, *end, *onset, time, pending)?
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

        match (left, right) {
            (Value::True(left_state), Value::True(right_state)) => {
                Value::True(left_state.merge(&right_state))
            }
            (Value::True(state), Value::Residual(residual)) => {
                Value::Residual(combine_and(Residual::True(state), residual))
            }
            (Value::Residual(residual), Value::True(state)) => {
                Value::Residual(combine_and(residual, Residual::True(state)))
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
            (Value::True(state), _) | (_, Value::True(state)) => Value::True(state),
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
            (Value::Residual(_), Value::True(state)) => Value::True(state.clone()),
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
    ) -> Result<Value<D>, Error> {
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
            },
            Leaning::AssumeTrue,
        );

        Ok(match self.evaluate(&subformula, time)? {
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
    ) -> Result<Value<D>, Error> {
        if let Some(end) = end
            && end < time
        {
            return Ok(Value::True(D::State::default()));
        }

        let mut pending_updated = Vec::with_capacity(pending.len());
        let mut has_own_derived_residual = false;

        fn is_own_derived<D: Domain>(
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
                    },
                    _
                ) if **subformula_other == *subformula && *start_other == start && *end_other == end
            )
        }

        let mut first_violation: Option<(Violation<D>, D::Time)> = None;
        let mut resource_exhausted: Option<(usize, usize)> = None;

        for value in pending {
            match value {
                Value::True(_) => {}
                Value::Residual(Residual::AndAlways {
                    subformula: subformula_inner,
                    start: start_inner,
                    end: end_inner,
                    pending: pending_inner,
                    ..
                }) if subformula_inner == subformula
                    && start_inner == start
                    && end_inner == end =>
                {
                    for item in pending_inner {
                        if is_own_derived(&item, &subformula, start, end) {
                            has_own_derived_residual = true;
                        }
                        if let Err((limit, active)) = push_dedup_checked(
                            &mut pending_updated,
                            item,
                            self.max_pending_residuals,
                        ) {
                            resource_exhausted.get_or_insert((limit, active));
                        }
                    }
                }
                Value::Residual(residual) => {
                    if is_own_derived(&residual, &subformula, start, end) {
                        has_own_derived_residual = true;
                    }
                    if let Err((limit, active)) = push_dedup_checked(
                        &mut pending_updated,
                        residual,
                        self.max_pending_residuals,
                    ) {
                        resource_exhausted.get_or_insert((limit, active));
                    }
                }
                Value::False(violation, residual) => {
                    if let Some(residual) = residual
                        && let Err((limit, active)) = push_dedup_checked(
                            &mut pending_updated,
                            residual,
                            self.max_pending_residuals,
                        )
                    {
                        resource_exhausted.get_or_insert((limit, active));
                    }
                    if first_violation.is_none() {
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
            }
        }

        if let Some((limit, active)) = resource_exhausted {
            return Ok(Value::False(
                Violation::ResourceExhausted {
                    time,
                    limit,
                    active,
                },
                None,
            ));
        }

        let residual = Residual::Derived(
            Derived::Always {
                subformula: subformula.clone(),
                start,
                end,
            },
            Leaning::AssumeTrue,
        );
        if !has_own_derived_residual {
            pending_updated.push(residual);
        }

        Ok(match first_violation {
            Some((violation, violation_time)) => Value::False(
                Violation::Always {
                    violation: Box::new(violation),
                    subformula: subformula.clone(),
                    start,
                    end,
                    time: violation_time,
                },
                Some(Residual::AndAlways {
                    subformula,
                    start,
                    end,
                    onset,
                    pending: pending_updated,
                }),
            ),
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
    ) -> Result<Value<D>, Error> {
        if let Some(end) = end
            && end < time
        {
            return Ok(Value::False(
                Violation::Eventually {
                    subformula,
                    start,
                    end: Some(end),
                    reason: EventuallyViolation::TimedOut(time),
                },
                None,
            ));
        }

        let residual = Residual::Derived(
            Derived::Eventually {
                subformula: subformula.clone(),
                start,
                end,
            },
            Leaning::AssumeFalse(Violation::Eventually {
                subformula: subformula.clone(),
                start,
                end,
                reason: EventuallyViolation::TraceEnded,
            }),
        );

        Ok(match self.evaluate(&subformula, time)? {
            Value::True(state) => Value::True(state),
            Value::False(_, _) => Value::Residual(residual),
            Value::Residual(left) => Value::Residual(Residual::OrEventually {
                subformula,
                end,
                start,
                pending: vec![left, residual],
            }),
        })
    }

    fn evaluate_or_eventually(
        &mut self,
        subformula: Box<Formula<D>>,
        start: D::Time,
        end: Option<D::Time>,
        time: D::Time,
        pending: Vec<Value<D>>,
    ) -> Result<Value<D>, Error> {
        if let Some(end) = end
            && end < time
        {
            return Ok(Value::False(
                Violation::Eventually {
                    subformula,
                    start,
                    end: Some(end),
                    reason: EventuallyViolation::TimedOut(time),
                },
                None,
            ));
        }

        let mut pending_updated = Vec::with_capacity(pending.len());
        let mut witness_found: Option<D::State> = None;
        let mut has_own_derived_residual = false;

        fn is_own_derived_residual<D: Domain>(
            r: &Residual<D>,
            subformula: &Formula<D>,
            start: D::Time,
            end: Option<D::Time>,
        ) -> bool {
            matches!(
                r,
                Residual::Derived(
                    Derived::Eventually {
                        subformula: subformula_other,
                        start: start_other,
                        end: end_other,
                    },
                    _
                ) if **subformula_other == *subformula && *start_other == start && *end_other == end
            )
        }

        let mut resource_exhausted: Option<(usize, usize)> = None;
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
                    ..
                }) if si == subformula && sti == start && ei == end => {
                    for r in pi {
                        if is_own_derived_residual(&r, &subformula, start, end) {
                            has_own_derived_residual = true;
                        }
                        if let Err((limit, active)) = push_dedup_checked(
                            &mut pending_updated,
                            r,
                            self.max_pending_residuals,
                        ) {
                            resource_exhausted.get_or_insert((limit, active));
                        }
                    }
                }
                Value::Residual(r) => {
                    if is_own_derived_residual(&r, &subformula, start, end) {
                        has_own_derived_residual = true;
                    }
                    if let Err((limit, active)) = push_dedup_checked(
                        &mut pending_updated,
                        r,
                        self.max_pending_residuals,
                    ) {
                        resource_exhausted.get_or_insert((limit, active));
                    }
                }
                Value::False(_, _) => {}
            }
        }

        if let Some(state) = witness_found {
            return Ok(Value::True(state));
        }

        if let Some((limit, active)) = resource_exhausted {
            return Ok(Value::False(
                Violation::ResourceExhausted {
                    time,
                    limit,
                    active,
                },
                None,
            ));
        }

        let residual = Residual::Derived(
            Derived::Eventually {
                subformula: subformula.clone(),
                start,
                end,
            },
            Leaning::AssumeFalse(Violation::Eventually {
                subformula: subformula.clone(),
                start,
                end,
                reason: EventuallyViolation::TraceEnded,
            }),
        );
        if !has_own_derived_residual {
            pending_updated.push(residual);
        }

        Ok(if pending_updated.is_empty() {
            Value::False(
                Violation::Eventually {
                    subformula,
                    start,
                    end,
                    reason: EventuallyViolation::TraceEnded,
                },
                None,
            )
        } else {
            Value::Residual(Residual::OrEventually {
                subformula,
                start,
                end,
                pending: pending_updated,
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
    ) -> Result<Value<D>, Error> {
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
                },
                None,
            ));
        }

        let next_step = Residual::Derived(
            Derived::Until {
                start,
                end,
                left: left.clone(),
                right: right.clone(),
            },
            Leaning::AssumeFalse(Violation::Until {
                left: left.clone(),
                right: right.clone(),
                start,
                end,
                reason: UntilViolation::TraceEnded,
            }),
        );

        let right_val = self.evaluate(&right, time)?;
        if let Value::True(state) = right_val {
            return Ok(Value::True(state));
        }

        let left_val = self.evaluate(&left, time)?;
        let cont_val = match left_val {
            Value::True(l_state) => Value::Residual(if l_state.is_empty() {
                next_step
            } else {
                Residual::And {
                    left: Box::new(Residual::True(l_state)),
                    right: Box::new(next_step),
                }
            }),
            Value::Residual(l_res) => Value::Residual(Residual::And {
                left: Box::new(l_res),
                right: Box::new(next_step),
            }),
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
    ) -> Result<Value<D>, Error> {
        if let Some(end) = end
            && end < time
        {
            return Ok(Value::True(D::State::default()));
        }

        let right_val = self.evaluate(&right, time)?;
        if matches!(right_val, Value::False(_, _)) {
            return Ok(right_val);
        }

        let left_val = self.evaluate(&left, time)?;
        let next_step = Value::Residual(Residual::Derived(
            Derived::Release {
                start,
                end,
                left,
                right,
            },
            Leaning::AssumeTrue,
        ));
        let release_or_next = self.evaluate_or(left_val, next_step);
        Ok(self.evaluate_and(right_val, release_or_next))
    }
}

/// Resolution of a remaining residual when the trace ends.
#[derive(Clone, Debug, PartialEq)]
pub enum StopDefault<D: Domain> {
    True(D::State),
    False(Violation<D>),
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

fn push_dedup_checked<D: Domain>(
    dst: &mut Vec<Residual<D>>,
    item: Residual<D>,
    max_pending_residuals: Option<usize>,
) -> Result<(), (usize, usize)> {
    if dst.contains(&item) {
        return Ok(());
    }
    if let Some(limit) = max_pending_residuals
        && dst.len() >= limit
    {
        return Err((limit, dst.len().saturating_add(1)));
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
        Value::False(violation, _) => attach_to_violation(violation, &resolved),
        Value::Residual(residual) => attach_to_residual(residual, &resolved),
    }
}

fn attach_to_violation<D: Domain>(violation: &mut Violation<D>, resolved: &D::State) {
    let mut queue = vec![violation];
    while let Some(v) = queue.pop() {
        match v {
            Violation::False { state, .. } => *state = state.merge(resolved),
            Violation::Implies { state, right, .. } => {
                *state = state.merge(resolved);
                queue.push(right.as_mut());
            }
            Violation::And { left, right } | Violation::Or { left, right } => {
                queue.push(left.as_mut());
                queue.push(right.as_mut());
            }
            Violation::Always { violation, .. } => queue.push(violation.as_mut()),
            Violation::Until {
                reason: UntilViolation::LeftViolated { left_violation, .. },
                ..
            } => queue.push(left_violation.as_mut()),
            Violation::Eventually { .. }
            | Violation::Until { .. }
            | Violation::ResourceExhausted { .. } => {}
        }
    }
}

fn attach_to_residual<D: Domain>(residual: &mut Residual<D>, resolved: &D::State) {
    let mut queue = vec![residual];
    while let Some(r) = queue.pop() {
        match r {
            Residual::True(state) => *state = state.merge(resolved),
            Residual::False(violation) => attach_to_violation(violation, resolved),
            Residual::And { left, right } | Residual::Or { left, right } => {
                queue.push(left.as_mut());
                queue.push(right.as_mut());
            }
            Residual::AndAlways { pending, .. } | Residual::OrEventually { pending, .. } => {
                for child in pending {
                    queue.push(child);
                }
            }
            Residual::Implies { left, right, .. } => {
                queue.push(left.as_mut());
                queue.push(right.as_mut());
            }
            Residual::Derived(_, _) => {}
        }
    }
}

fn combine_options<T: Clone>(
    left: Option<T>,
    right: Option<T>,
    combine: fn(T, T) -> T,
) -> Option<T> {
    match (left, right) {
        (Some(l), Some(r)) => Some(combine(l, r)),
        (Some(v), None) | (None, Some(v)) => Some(v),
        (None, None) => None,
    }
}
