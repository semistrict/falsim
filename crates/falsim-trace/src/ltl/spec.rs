//! Structured LTL verdict, violation proof, and result wire types persisted on
//! cluster manifests, verdicts, and scorecards.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Single accessed `(node, step, ns, key, value)` fact contributing to a
/// minimal causal LTL proof tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LtlFact {
    pub node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u64>,
    pub ns: u64,
    pub key: String,
    pub value: Value,
}

/// Structured temporal violation carrying both onset and violation timestamps
/// plus the minimal accessed causal proof facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LtlViolation {
    pub property_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Stable scenario/trigger key (for example the implication antecedent
    /// label or an explicit property scenario tag) used by minimization and
    /// `replay-repro` to match the same failure across shifted timestamps/steps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    /// Virtual timestamp (ns) when the violated obligation opened (for example,
    /// when an `always(...)` subformula or `implies` antecedent fired).
    pub onset_ns: u64,
    /// Virtual timestamp (ns) when the failure was confirmed or timed out.
    pub violation_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u64>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proof: Vec<LtlFact>,
}

impl LtlViolation {
    /// Timestamp- and step-independent failure signature for grouping,
    /// minimization, and `replay-repro`.
    pub fn canonical_signature(&self) -> String {
        match &self.scenario {
            Some(scenario) if !scenario.is_empty() => {
                format!("ltl {:?} [scenario={scenario:?}]", self.property_id)
            }
            _ => format!("ltl {:?}", self.property_id),
        }
    }
}

impl fmt::Display for LtlViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.scenario {
            Some(scenario) if !scenario.is_empty() => write!(
                f,
                "ltl {:?} [scenario={scenario:?}] failed (onset {:.3}ms, violated {:.3}ms): {}",
                self.property_id,
                self.onset_ns as f64 / 1_000_000.0,
                self.violation_ns as f64 / 1_000_000.0,
                self.summary
            ),
            _ => write!(
                f,
                "ltl {:?} failed (onset {:.3}ms, violated {:.3}ms): {}",
                self.property_id,
                self.onset_ns as f64 / 1_000_000.0,
                self.violation_ns as f64 / 1_000_000.0,
                self.summary
            ),
        }
    }
}

/// Final outcome for one evaluated LTL property on a run or branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LtlPropertyStatus {
    Pass,
    Fail,
    Unmet,
    /// The exploration or virtual-time budget ended while a pending obligation
    /// had not yet reached its deadline (distinct from both `Pass` and `Fail`).
    Inconclusive,
}

impl LtlPropertyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Unmet => "UNMET",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }
}

/// Persisted evaluation summary for one LTL property on a recorded cluster run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LtlPropertyResult {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub status: LtlPropertyStatus,
    pub has_implication: bool,
    /// Whether an implication with zero antecedent hits should be treated as
    /// `Unmet` (vacuous) rather than `Pass` (defaults to `true`).
    #[serde(default = "default_true")]
    pub require_antecedent: bool,
    pub antecedent_hits: u64,
    pub steps_evaluated: usize,
    pub end_ns: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<LtlViolation>,
}

fn default_true() -> bool {
    true
}

impl fmt::Display for LtlPropertyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.description {
            Some(desc) => writeln!(f, "[{}] {} ({desc})", self.status.as_str(), self.id)?,
            None => writeln!(f, "[{}] {}", self.status.as_str(), self.id)?,
        }
        if self.status == LtlPropertyStatus::Unmet && self.violations.is_empty() {
            writeln!(
                f,
                "  vacuous: implication antecedent never fired across {} step(s)",
                self.steps_evaluated
            )?;
        } else if self.status == LtlPropertyStatus::Inconclusive && self.violations.is_empty() {
            writeln!(
                f,
                "  inconclusive: budget cut off while obligation remained pending at {:.3}ms",
                self.end_ns as f64 / 1_000_000.0
            )?;
        }
        for v in &self.violations {
            writeln!(
                f,
                "  onset {:.3}ms, violated {:.3}ms: {}",
                v.onset_ns as f64 / 1_000_000.0,
                v.violation_ns as f64 / 1_000_000.0,
                v.summary
            )?;
            for fact in &v.proof {
                match fact.step {
                    Some(step) => writeln!(
                        f,
                        "    proof: {:.3}ms [{} step {}] {} = {}",
                        fact.ns as f64 / 1_000_000.0,
                        fact.node,
                        step,
                        fact.key,
                        fact.value
                    )?,
                    None => writeln!(
                        f,
                        "    proof: {:.3}ms [{}] {} = {}",
                        fact.ns as f64 / 1_000_000.0,
                        fact.node,
                        fact.key,
                        fact.value
                    )?,
                }
            }
        }
        Ok(())
    }
}
