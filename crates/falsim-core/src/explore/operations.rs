//! Input for one Rust test. The guest parks at a barrier with typed seeds.
//! The first branch step releases it with one concrete sequence. Later steps
//! can still fork on coverage, but never replace input already read by a VM.
use std::hash::{Hash, Hasher};

use anyhow::{Context, Result, ensure};
use falsim_vmm::control::ControlSignal;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, value::RawValue};

use super::{Job, LineageStep, RUST_OPERATIONS_BARRIER, Search, Target};

const MAX_OPS: usize = 128;
const MAX_BYTES: usize = 16 * 1024;

pub(crate) fn matches_warm_signal(name: &str, signal: &ControlSignal) -> bool {
    signal.name == name && signal.barrier == (name == RUST_OPERATIONS_BARRIER)
}

/// A compact JSON operation. Compare the bytes released to the guest, since
/// JSON value equality treats even nested -0.0 and 0.0 as interchangeable.
/// Decode through Value first so report indentation never affects identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(from = "Value")]
pub struct Operation(Box<RawValue>);

impl From<Value> for Operation {
    fn from(value: Value) -> Self {
        Self(serde_json::value::to_raw_value(&value).expect("JSON operations serialize"))
    }
}

impl Operation {
    /// The JSON for this operation as delivered to the test.
    pub fn as_json(&self) -> &str {
        self.0.get()
    }
}

impl PartialEq for Operation {
    fn eq(&self, other: &Self) -> bool {
        self.as_json() == other.as_json()
    }
}

impl Eq for Operation {}

impl Hash for Operation {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_json().hash(state);
    }
}

// Keep operations readable in reports and reproducers. Worker IPC uses
// positional bincode, which cannot deserialize a dynamically typed JSON value.
pub(super) fn serialize<S: Serializer>(
    input: &Option<Vec<Operation>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable() {
        input.serialize(serializer)
    } else {
        input
            .as_ref()
            .map(|ops| serde_json::to_string(ops).expect("JSON operations serialize"))
            .serialize(serializer)
    }
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<Operation>>, D::Error> {
    if d.is_human_readable() {
        Option::deserialize(d)
    } else {
        Option::<String>::deserialize(d)?
            .map(|s| serde_json::from_str(&s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

fn fits(ops: &[Operation]) -> bool {
    ops.len() <= MAX_OPS && serde_json::to_vec(ops).is_ok_and(|bytes| bytes.len() <= MAX_BYTES)
}

pub(super) fn validate_lineage(lineage: &[LineageStep], structured: bool) -> Result<()> {
    let input = lineage.first().and_then(|s| s.operations.as_deref());
    ensure!(
        input.is_some() == structured && lineage.iter().skip(1).all(|s| s.operations.is_none()),
        "expected operations only at the operation checkpoint"
    );
    ensure!(input.is_none_or(fits), "operation sequence exceeds limits");
    Ok(())
}

#[derive(Debug)]
pub(super) struct Seeds {
    pub(super) sequences: Vec<Vec<Operation>>,
}

impl Seeds {
    pub(super) fn parse(payload: &str) -> Result<Self> {
        let sequences: Vec<Vec<Operation>> =
            serde_json::from_str(payload).context("decoding operation seeds")?;
        ensure!(
            !sequences.is_empty() && sequences.iter().all(|s| !s.is_empty() && fits(s)),
            "provide nonempty operation seeds of at most {MAX_OPS} operations and {MAX_BYTES} JSON bytes each"
        );
        Ok(Self { sequences })
    }

    fn accepts(&self, input: &[Operation]) -> bool {
        input
            .iter()
            .all(|op| self.sequences.iter().any(|seed| seed.contains(op)))
    }
}

pub(super) fn compatible(lineage: &[LineageStep], seeds: Option<&Seeds>) -> bool {
    validate_lineage(lineage, seeds.is_some()).is_ok()
        && seeds
            .is_none_or(|s| s.accepts(lineage[0].operations.as_deref().expect("validated input")))
}

impl Search<'_> {
    pub(super) fn choose_operations(&mut self, job: &mut Job) {
        // Each trigger or probe-order shot spends a finite attempt at a time
        // observed with this input. A shot at the root replaces even the
        // release step.
        if matches!(job.target, Some(Target::Trigger(_) | Target::Order)) {
            let parent = job.parent.expect("targeted parent");
            job.lineage[0].operations = self.corpus[parent].report.lineage[0].operations.clone();
            return;
        }
        let mutate = job.parent.is_none() || self.chance(2);
        let donor = self.next_u64() as usize;
        let draws = [self.next_u64(), self.next_u64(), self.next_u64()];
        let seeds = &self
            .operations
            .as_ref()
            .expect("operation search")
            .sequences;
        let seed = &seeds[(donor / 2) % seeds.len()];
        let parent = job
            .parent
            .map(|i| {
                self.corpus[i].report.lineage[0]
                    .operations
                    .as_ref()
                    .expect("operation parent")
            })
            .unwrap_or(seed);
        // A sibling can replace even the root step.
        let root = &mut job.lineage[0];
        root.operations = Some(parent.clone());
        if mutate {
            let other = if !self.corpus.is_empty() && donor.is_multiple_of(2) {
                self.corpus[(donor / 2) % self.corpus.len()].report.lineage[0]
                    .operations
                    .as_ref()
                    .expect("operation donor")
            } else {
                seed
            };
            let input = edit(parent, other, draws);
            if input != *parent && fits(&input) {
                root.operations = Some(input);
                // No features from the old execution prefix are inherited.
                job.parent = None;
            }
        }
    }
}

// Keep values opaque, including enum discriminants and correlated arguments.
// Replacing one value with another permits argument variation without making
// the engine guess which values deserialize or satisfy domain constraints.
fn edit(parent: &[Operation], donor: &[Operation], [kind, a, b]: [u64; 3]) -> Vec<Operation> {
    let mut ops = parent.to_vec();
    let n = ops.len();
    let i = a as usize % n.max(1);
    let j = b as usize % donor.len().max(1);
    match kind % 6 {
        0 if n > 0 => {
            ops.remove(i);
        }
        1 if n > 0 => ops.insert(i, ops[i].clone()),
        2 if n > 1 => ops.swap(i, (i + 1 + b as usize % (n - 1)) % n),
        3 if !donor.is_empty() => {
            ops.truncate(a as usize % (n + 1));
            ops.extend_from_slice(&donor[j..]);
        }
        4 if n > 0 && !donor.is_empty() => ops[i] = donor[j].clone(),
        _ if !donor.is_empty() => ops.insert(a as usize % (n + 1), donor[j].clone()),
        _ => {}
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn edits_preserve_typed_records_and_arguments() {
        let a = Operation::from(json!({"Write": {"key": 1, "value": [42]}}));
        let b = Operation::from(json!({"Write": {"key": 2, "value": [0]}}));
        let c = Operation::from(json!("Commit"));
        let parent = [a.clone(), c.clone()];
        let donor = [c.clone(), b.clone()];
        let run = |kind| edit(&parent, &donor, [kind, 0, 1]);
        assert_eq!(run(0), std::slice::from_ref(&c));
        assert_eq!(run(1), [a.clone(), a.clone(), c.clone()]);
        assert_eq!(run(2), [c.clone(), a.clone()]);
        assert_eq!(edit(&parent, &donor, [3, 1, 1]), [a.clone(), b.clone()]);
        assert_eq!(run(4), [b.clone(), c.clone()]);
        assert_eq!(run(5), [b, a, c]);
        for kind in 0..6 {
            assert!(edit(&[], &[], [kind, 0, 0]).is_empty());
            assert!(!edit(&[], &donor, [kind, 0, 0]).is_empty());
        }
    }

    #[test]
    fn signed_zero_survives_import_substitution_and_deduplication() {
        let positive = Seeds::parse(r#"[[{"Write":[0.0]}]]"#).unwrap();
        let negative = Seeds::parse(r#"[[{"Write":[-0.0]}]]"#).unwrap();
        let a = &positive.sequences[0];
        let b = &negative.sequences[0];
        assert!(!positive.accepts(b));
        let edited = edit(a, b, [4, 0, 0]);
        assert_ne!(edited, *a);
        assert_eq!(edited, *b);
        let spaced: Vec<Operation> = serde_json::from_str(r#"[ { "Write": [ -0.0 ] } ]"#).unwrap();
        assert_eq!(spaced, *b);
        assert_eq!(
            serde_json::to_string(&edited).unwrap(),
            r#"[{"Write":[-0.0]}]"#
        );
        assert_eq!(std::collections::HashSet::from([a, b, &spaced]).len(), 2);
    }

    #[test]
    fn seed_limits_reject_malformed_and_oversized_sequences() {
        for bad in ["", "null", "[]", "[[]]", "[[1],[]]", "[1]", "[[1]]!"] {
            assert!(Seeds::parse(bad).is_err());
        }
        let full = vec![Operation::from(Value::Null); MAX_OPS];
        assert!(fits(&full));
        assert!(!fits(&vec![Operation::from(Value::Null); MAX_OPS + 1]));
        assert!(fits(&[json!("a".repeat(MAX_BYTES - 4)).into()]));
        assert!(!fits(&[json!("a".repeat(MAX_BYTES - 3)).into()]));
    }
}
