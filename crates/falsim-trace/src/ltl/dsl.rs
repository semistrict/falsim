//! Native Rust combinator DSL over the Bombadil-derived streaming LTL engine.
//!
//! Properties are ordinary Rust closures (`Fn(&SnapshotView<'_>) -> impl IntoFormula`),
//! enabling compile-time type checking, arbitrary Rust logic, and cross-time
//! value capture without any bespoke string grammar:
//!
//! ```rust
//! use std::time::Duration;
//! use falsim_trace::ltl::*;
//!
//! // Monotonic Raft term across consecutive steps (cross-time value capture):
//! let monotonic_term = always(|s: &SnapshotView<'_>| {
//!     if let Some(term) = s.obs_i64("store", "term") {
//!         next(move |s: &SnapshotView<'_>| {
//!             s.obs_i64("store", "term").is_none_or(|t| t >= term)
//!         })
//!     } else {
//!         pure(true)
//!     }
//! });
//!
//! // Bounded recovery after partition:
//! let fast_heal = always(|s: &SnapshotView<'_>| {
//!     now(s.net_partition()).implies(eventually_within(
//!         Duration::from_millis(500),
//!         |s: &SnapshotView<'_>| s.net_heal(),
//!     ))
//! });
//! ```

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::engine::{Domain, Syntax};
use super::snapshot::{AccessedFacts, SnapshotView, VirtualDuration, VirtualTime};

static NEXT_THUNK_ID: AtomicU64 = AtomicU64::new(1);

/// Reference-counted, `Clone + Send + Sync` Rust closure evaluated against a
/// [`SnapshotView`] at a trace step to dynamically produce a subformula.
#[derive(Clone)]
pub struct ThunkFn {
    id: u64,
    label: String,
    func: Arc<dyn Fn(&SnapshotView<'_>) -> LtlFormula + Send + Sync>,
}

impl ThunkFn {
    pub fn new<F, R>(label: impl Into<String>, f: F) -> Self
    where
        F: Fn(&SnapshotView<'_>) -> R + Send + Sync + 'static,
        R: IntoFormula,
    {
        Self {
            id: NEXT_THUNK_ID.fetch_add(1, Ordering::Relaxed),
            label: label.into(),
            func: Arc::new(move |s| f(s).into_formula()),
        }
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub(crate) fn eval(&self, view: &SnapshotView<'_>) -> LtlFormula {
        (self.func)(view)
    }
}

impl PartialEq for ThunkFn {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for ThunkFn {}

impl fmt::Debug for ThunkFn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Thunk({:?})", self.label)
    }
}

impl fmt::Display for ThunkFn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// Falsim LTL domain binding backed by native Rust closures (`ThunkFn`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustDomain;

impl Domain for RustDomain {
    type Function = ThunkFn;
    type Time = VirtualTime;
    type Duration = VirtualDuration;
    type State = AccessedFacts;
}

/// Ergonomic wrapper around [`Syntax<RustDomain>`] with Bombadil-style fluent
/// combinator methods.
#[derive(Clone, Debug, PartialEq)]
pub struct LtlFormula {
    pub(crate) syntax: Syntax<RustDomain>,
    pub(crate) contains_dynamic_implication: bool,
}

impl LtlFormula {
    /// Whether this formula contains an implication whose antecedent vacuity
    /// should be tracked.
    pub fn has_implication(&self) -> bool {
        self.contains_dynamic_implication
    }

    fn from_syntax(syntax: Syntax<RustDomain>) -> Self {
        let contains_dynamic_implication = syntax.has_implication();
        Self {
            syntax,
            contains_dynamic_implication,
        }
    }

    /// Logical conjunction (`self && other`).
    pub fn and(self, other: impl IntoFormula) -> Self {
        let rhs = other.into_formula();
        Self {
            contains_dynamic_implication: self.contains_dynamic_implication
                || rhs.contains_dynamic_implication,
            syntax: Syntax::And(Box::new(self.syntax), Box::new(rhs.syntax)),
        }
    }

    /// Logical disjunction (`self || other`).
    pub fn or(self, other: impl IntoFormula) -> Self {
        let rhs = other.into_formula();
        Self {
            contains_dynamic_implication: self.contains_dynamic_implication
                || rhs.contains_dynamic_implication,
            syntax: Syntax::Or(Box::new(self.syntax), Box::new(rhs.syntax)),
        }
    }

    /// Material implication (`self -> other`), with antecedent vacuity tracking.
    pub fn implies(self, other: impl IntoFormula) -> Self {
        let rhs = other.into_formula();
        Self {
            contains_dynamic_implication: true,
            syntax: Syntax::Implies(Box::new(self.syntax), Box::new(rhs.syntax)),
        }
    }

    /// Logical negation (`!self`).
    pub fn negate(self) -> Self {
        Self {
            contains_dynamic_implication: self.contains_dynamic_implication,
            syntax: Syntax::Not(Box::new(self.syntax)),
        }
    }

    /// Strong temporal `Until` (`self U other`).
    pub fn until(self, other: impl IntoFormula) -> Self {
        let rhs = other.into_formula();
        Self {
            contains_dynamic_implication: self.contains_dynamic_implication
                || rhs.contains_dynamic_implication,
            syntax: Syntax::Until(Box::new(self.syntax), Box::new(rhs.syntax), None),
        }
    }

    /// Time-bounded strong `Until` (`self U[<=bound] other`).
    pub fn until_within(self, bound: Duration, other: impl IntoFormula) -> Self {
        let rhs = other.into_formula();
        Self {
            contains_dynamic_implication: self.contains_dynamic_implication
                || rhs.contains_dynamic_implication,
            syntax: Syntax::Until(
                Box::new(self.syntax),
                Box::new(rhs.syntax),
                Some(VirtualDuration::from(bound)),
            ),
        }
    }

    /// Attach or override a virtual-time bound on `Always`, `Eventually`,
    /// `Until`, or `Release` (mirroring Bombadil's `.within(...)`).
    pub fn within(self, bound: Duration) -> Self {
        let d = Some(VirtualDuration::from(bound));
        let syntax = match self.syntax {
            Syntax::Always(sub, _) => Syntax::Always(sub, d),
            Syntax::Eventually(sub, _) => Syntax::Eventually(sub, d),
            Syntax::Until(l, r, _) => Syntax::Until(l, r, d),
            Syntax::Release(l, r, _) => Syntax::Release(l, r, d),
            other => other,
        };
        Self {
            syntax,
            contains_dynamic_implication: self.contains_dynamic_implication,
        }
    }

    /// Convert to negation normal form (`Formula<RustDomain>`).
    pub fn into_nnf(self) -> super::engine::Formula<RustDomain> {
        self.syntax.nnf()
    }
}

/// Anything convertible into an [`LtlFormula`]: a `bool`, an [`LtlFormula`], or
/// a Rust closure `Fn(&SnapshotView<'_>) -> impl IntoFormula + Send + Sync`.
pub trait IntoFormula {
    fn into_formula(self) -> LtlFormula;
}

impl IntoFormula for LtlFormula {
    fn into_formula(self) -> LtlFormula {
        self
    }
}

impl IntoFormula for bool {
    fn into_formula(self) -> LtlFormula {
        LtlFormula::from_syntax(Syntax::Pure {
            value: self,
            pretty: self.to_string(),
        })
    }
}

impl<F, R> IntoFormula for F
where
    F: Fn(&SnapshotView<'_>) -> R + Send + Sync + 'static,
    R: IntoFormula,
{
    fn into_formula(self) -> LtlFormula {
        LtlFormula::from_syntax(Syntax::Thunk(ThunkFn::new("predicate", self)))
    }
}

/// Constant boolean formula.
pub fn pure(value: bool) -> LtlFormula {
    value.into_formula()
}

/// Named boolean formula (produces a readable violation label if `value` is `false`).
pub fn named(label: impl Into<String>, value: bool) -> LtlFormula {
    LtlFormula::from_syntax(Syntax::Pure {
        value,
        pretty: label.into(),
    })
}

/// Evaluate `x` at the current step (accepts `bool`, [`LtlFormula`], or a closure).
pub fn now(x: impl IntoFormula) -> LtlFormula {
    x.into_formula()
}

/// Named dynamic closure thunk (`Fn(&SnapshotView<'_>) -> impl IntoFormula`)
/// for readable violation summaries.
pub fn thunk<F, R>(label: impl Into<String>, f: F) -> LtlFormula
where
    F: Fn(&SnapshotView<'_>) -> R + Send + Sync + 'static,
    R: IntoFormula,
{
    LtlFormula::from_syntax(Syntax::Thunk(ThunkFn::new(label, f)))
}

/// Logical negation (`!x`).
pub fn not(x: impl IntoFormula) -> LtlFormula {
    x.into_formula().negate()
}

/// Temporal `Next`: `x` must hold at the next transition.
pub fn next(x: impl IntoFormula) -> LtlFormula {
    let inner = x.into_formula();
    LtlFormula {
        contains_dynamic_implication: inner.contains_dynamic_implication,
        syntax: Syntax::Next(Box::new(inner.syntax)),
    }
}

/// Unbounded `Always` (`G x`): `x` holds at the current step and every future step.
pub fn always(x: impl IntoFormula) -> LtlFormula {
    let inner = x.into_formula();
    LtlFormula {
        contains_dynamic_implication: inner.contains_dynamic_implication,
        syntax: Syntax::Always(Box::new(inner.syntax), None),
    }
}

/// Time-bounded `Always` (`G[<=bound] x`): `x` holds for every step within `bound`.
pub fn always_within(bound: Duration, x: impl IntoFormula) -> LtlFormula {
    let inner = x.into_formula();
    LtlFormula {
        contains_dynamic_implication: inner.contains_dynamic_implication,
        syntax: Syntax::Always(Box::new(inner.syntax), Some(VirtualDuration::from(bound))),
    }
}

/// Unbounded `Eventually` (`F x`): `x` must hold at some step before trace end.
pub fn eventually(x: impl IntoFormula) -> LtlFormula {
    let inner = x.into_formula();
    LtlFormula {
        contains_dynamic_implication: inner.contains_dynamic_implication,
        syntax: Syntax::Eventually(Box::new(inner.syntax), None),
    }
}

/// Time-bounded `Eventually` (`F[<=bound] x`): `x` must hold within `bound`.
pub fn eventually_within(bound: Duration, x: impl IntoFormula) -> LtlFormula {
    let inner = x.into_formula();
    LtlFormula {
        contains_dynamic_implication: inner.contains_dynamic_implication,
        syntax: Syntax::Eventually(Box::new(inner.syntax), Some(VirtualDuration::from(bound))),
    }
}

/// Strong `Until` (`left U right`): `left` holds at every step until `right` holds.
pub fn until(left: impl IntoFormula, right: impl IntoFormula) -> LtlFormula {
    left.into_formula().until(right)
}

/// Time-bounded strong `Until` (`left U[<=bound] right`).
pub fn until_within(bound: Duration, left: impl IntoFormula, right: impl IntoFormula) -> LtlFormula {
    left.into_formula().until_within(bound, right)
}

/// Weak `Release` (`left R right`, dual of `Until`).
pub fn release(left: impl IntoFormula, right: impl IntoFormula) -> LtlFormula {
    let l = left.into_formula();
    let r = right.into_formula();
    LtlFormula {
        contains_dynamic_implication: l.contains_dynamic_implication
            || r.contains_dynamic_implication,
        syntax: Syntax::Release(Box::new(l.syntax), Box::new(r.syntax), None),
    }
}

/// Time-bounded `Release` (`left R[<=bound] right`).
pub fn release_within(
    bound: Duration,
    left: impl IntoFormula,
    right: impl IntoFormula,
) -> LtlFormula {
    let l = left.into_formula();
    let r = right.into_formula();
    LtlFormula {
        contains_dynamic_implication: l.contains_dynamic_implication
            || r.contains_dynamic_implication,
        syntax: Syntax::Release(
            Box::new(l.syntax),
            Box::new(r.syntax),
            Some(VirtualDuration::from(bound)),
        ),
    }
}

/// Named, configured temporal property registered with [`super::LtlMonitor`].
#[derive(Clone, Debug)]
pub struct LtlProperty {
    pub id: String,
    pub description: Option<String>,
    /// Optional explicit scenario tag attached to violations for stable
    /// minimization matching across shifted timestamps/steps.
    pub scenario: Option<String>,
    pub formula: LtlFormula,
    /// Stop the run/branch at the next boundary once a violation is confirmed.
    pub fail_fast: bool,
    /// Mark an implication property whose antecedent never fired as `UNMET`
    /// (vacuous) rather than `PASS`.
    pub require_antecedent: bool,
    /// Opt in to decoding full guest trace records (`Exec`, `Exit`, `Open`,
    /// `Unlink`, `Rename`, `Output`, `Console`) during in-memory exploration.
    pub full_trace_records: bool,
    /// Optional hard limit on distinct pending obligations per operator; when
    /// exceeded, fails explicitly with resource exhaustion rather than silently
    /// dropping obligations. Defaults to `None` (unbounded).
    pub max_pending_residuals: Option<usize>,
}

impl LtlProperty {
    pub fn new(id: impl Into<String>, formula: impl IntoFormula) -> Self {
        Self {
            id: id.into(),
            description: None,
            scenario: None,
            formula: formula.into_formula(),
            fail_fast: true,
            require_antecedent: true,
            full_trace_records: false,
            max_pending_residuals: None,
        }
    }

    pub fn description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }

    /// Tag violations of this property with a stable scenario identifier used
    /// by minimization and `replay-repro`.
    pub fn scenario(mut self, scenario: impl Into<String>) -> Self {
        self.scenario = Some(scenario.into());
        self
    }

    pub fn fail_fast(mut self, enabled: bool) -> Self {
        self.fail_fast = enabled;
        self
    }

    pub fn require_antecedent(mut self, required: bool) -> Self {
        self.require_antecedent = required;
        self
    }

    /// Enable full guest trace record decoding (`Output`, `Console`, `Exec`,
    /// `ProcCrash`, `FileWrite`/`Unlink`/`Rename`) in fast in-memory observers.
    pub fn full_trace_records(mut self, enabled: bool) -> Self {
        self.full_trace_records = enabled;
        self
    }

    /// Set a fail-loud cap on distinct pending obligations per temporal
    /// operator (`None` preserves exact unbounded semantics).
    pub fn max_pending_residuals(mut self, limit: Option<usize>) -> Self {
        self.max_pending_residuals = limit;
        self
    }
}
