//! Evidence from replaying a recorded failure, independent of the workload verdict.

use std::fmt;
use std::num::NonZeroUsize;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::{BranchOutcome, FailureGroup};
use crate::cluster::{ClusterReplayed, ClusterRun};
use crate::home::Home;
use crate::run::CompareMachine;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FailureVerification {
    Verified {
        keyframes_compared: NonZeroUsize,
    },
    Diverged {
        keyframes_compared: usize,
        node_diffs: Vec<String>,
        net_diff: Option<String>,
        machine_diff: Option<String>,
    },
    DidNotReproduce,
    Error {
        message: String,
    },
    Unverified {
        reason: String,
    },
}

impl Default for FailureVerification {
    fn default() -> Self {
        Self::Unverified {
            reason: "no verification result in report".into(),
        }
    }
}

impl FailureVerification {
    fn from_replay(result: Result<ClusterReplayed>) -> Self {
        match result {
            Err(err) => Self::Error {
                message: format!("replaying recording: {err:#}"),
            },
            Ok(r) if !r.identical => Self::Diverged {
                keyframes_compared: r.keyframes_compared,
                node_diffs: r.node_diffs,
                net_diff: r.net_diff,
                machine_diff: r.machine_diff,
            },
            Ok(r) => match NonZeroUsize::new(r.keyframes_compared) {
                Some(keyframes_compared) => Self::Verified { keyframes_compared },
                None => Self::Unverified {
                    reason: "no machine keyframes compared".into(),
                },
            },
        }
    }
}

impl fmt::Display for FailureVerification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified { keyframes_compared } => {
                write!(f, "verified (keyframes compared: {keyframes_compared})")
            }
            Self::Diverged {
                keyframes_compared,
                node_diffs,
                net_diff,
                machine_diff,
            } => {
                write!(f, "diverged (keyframes compared: {keyframes_compared})")?;
                for diff in node_diffs.iter().chain(net_diff).chain(machine_diff) {
                    write!(f, "\n{diff}")?;
                }
                Ok(())
            }
            Self::DidNotReproduce => f.write_str("failure did not reproduce while recording"),
            Self::Error { message } => write!(f, "verification error: {message}"),
            Self::Unverified { reason } => write!(f, "unverified ({reason})"),
        }
    }
}

/// Another shard's evidence for the same signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardVerification {
    pub recorded_run_id: Option<String>,
    pub verification: FailureVerification,
}

pub(super) fn record_groups(
    home: &Home,
    groups: &mut [(FailureGroup, BranchOutcome)],
    limit: usize,
    minimized: Option<&BranchOutcome>,
    mut record: impl FnMut(&BranchOutcome) -> Result<Option<ClusterRun>>,
) {
    for (idx, (group, representative)) in groups.iter_mut().enumerate() {
        if representative.budget_cutoff {
            group.verification = FailureVerification::Unverified {
                reason: "campaign cutoff left an incomplete failure witness".into(),
            };
            continue;
        }
        if idx >= limit {
            group.verification = FailureVerification::Unverified {
                reason: if limit == 0 {
                    "recording disabled"
                } else {
                    "recording group limit reached"
                }
                .into(),
            };
            continue;
        }
        let target = if idx == 0 {
            minimized.unwrap_or(representative)
        } else {
            representative
        };
        (group.recorded_run_id, group.verification) = match record(target) {
            Ok(Some(run)) => (
                Some(run.manifest.id.as_str().to_owned()),
                FailureVerification::from_replay(run.replay(home, CompareMachine::Every)),
            ),
            Ok(None) => (None, FailureVerification::DidNotReproduce),
            Err(err) => (
                None,
                FailureVerification::Error {
                    message: format!("recording failure: {err:#}"),
                },
            ),
        };
    }
}

impl FailureGroup {
    pub fn verifications(&self) -> impl Iterator<Item = (Option<&str>, &FailureVerification)> {
        std::iter::once((self.recorded_run_id.as_deref(), &self.verification)).chain(
            self.additional_verifications
                .iter()
                .map(|v| (v.recorded_run_id.as_deref(), &v.verification)),
        )
    }

    pub(super) fn merge_shard(&mut self, other: &Self) {
        self.count = self.count.saturating_add(other.count);
        // Keep the first available recording as before. Move the verification
        // with its ID and retain conflicting evidence, even for the same ID.
        for (id, result) in other.verifications() {
            let mut id = id.map(str::to_owned);
            let mut result = result.clone();
            if self.recorded_run_id.is_none()
                && (id.is_some()
                    || matches!(self.verification, FailureVerification::Unverified { .. }))
            {
                std::mem::swap(&mut self.recorded_run_id, &mut id);
                std::mem::swap(&mut self.verification, &mut result);
            }
            if id.is_some() || !matches!(result, FailureVerification::Unverified { .. }) {
                self.additional_verifications.push(ShardVerification {
                    recorded_run_id: id,
                    verification: result,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn replay() -> ClusterReplayed {
        ClusterReplayed {
            identical: true,
            node_diffs: Vec::new(),
            net_diff: None,
            machine_diff: None,
            keyframes_compared: 3,
            total_events: 12,
            net_events: 4,
        }
    }

    #[test]
    fn verification_requires_machine_evidence_and_preserves_mismatches() {
        let classify =
            |replay| serde_json::to_value(FailureVerification::from_replay(Ok(replay))).unwrap();
        assert_eq!(
            classify(replay()),
            json!({"status": "verified", "keyframes_compared": 3})
        );
        let trace_only = ClusterReplayed {
            keyframes_compared: 0,
            ..replay()
        };
        assert_eq!(classify(trace_only.clone())["status"], "unverified");
        // Replay can fail to reach even the first machine comparison.
        let mismatch = ClusterReplayed {
            identical: false,
            machine_diff: Some("keyframe 0 unreachable".into()),
            ..trace_only
        };
        let result = classify(mismatch);
        assert_eq!(result["status"], "diverged");
        assert_eq!(result["machine_diff"], "keyframe 0 unreachable");
        let mismatch = ClusterReplayed {
            identical: false,
            node_diffs: vec!["driver record 2".into()],
            net_diff: Some("event 1".into()),
            ..replay()
        };
        let result = classify(mismatch);
        assert_eq!(result["status"], "diverged");
        assert_eq!(result["node_diffs"][0], "driver record 2");
        assert_eq!(result["net_diff"], "event 1");
        assert!(
            serde_json::from_value::<FailureVerification>(
                json!({"status": "verified", "keyframes_compared": 0})
            )
            .is_err()
        );
    }

    fn legacy_group() -> FailureGroup {
        serde_json::from_value(json!({
            "signature": "driver failed", "count": 1, "first_seed": 1,
            "first_schedule": 1, "first_depth": 1, "first_cluster_ns": 5,
            "failure_reasons": ["driver failed"]
        }))
        .unwrap()
    }

    #[test]
    fn replay_errors_and_legacy_reports_are_never_verified() {
        assert!(matches!(
            legacy_group().verification,
            FailureVerification::Unverified { .. }
        ));
        let error = FailureVerification::from_replay(Err(anyhow::anyhow!("unreadable keyframe")));
        assert!(
            matches!(error, FailureVerification::Error { message } if message.contains("unreadable keyframe"))
        );
    }

    #[test]
    fn merging_shards_keeps_each_result_with_its_own_recording() {
        let mut group = legacy_group();
        let mut shard = legacy_group();
        shard.verification = FailureVerification::DidNotReproduce;
        group.merge_shard(&shard);
        shard.recorded_run_id = Some("first".into());
        shard.verification = FailureVerification::from_replay(Ok(replay()));
        group.merge_shard(&shard);
        shard.recorded_run_id = Some("second".into());
        shard.verification = FailureVerification::from_replay(Ok(ClusterReplayed {
            identical: false,
            machine_diff: Some("different RAM".into()),
            ..replay()
        }));
        group.merge_shard(&shard);
        assert_eq!(group.count, 4);
        let mut merged = legacy_group();
        merged.merge_shard(&group);
        let checks: Vec<_> = merged.verifications().collect();
        assert!(matches!(
            checks.as_slice(),
            [
                (Some("first"), FailureVerification::Verified { .. }),
                (None, FailureVerification::DidNotReproduce),
                (Some("second"), FailureVerification::Diverged { .. })
            ]
        ));
    }
}
