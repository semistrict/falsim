//! End-to-end guest-side LTL recovery example:
//! - Captures an acknowledged write ID across time inside a native Rust closure.
//! - Opens a bounded recovery obligation on writer loss and forks while pending.
//! - Verifies one branch recovers (`PASS`), another violates after heal (`FAIL`),
//!   and guided exploration minimizes and replays the failing branch with the
//!   same property ID, scenario, and causal proof evidence.

use std::time::Duration;

use falsim_test::ltl::{
    GuestMonitor, LtlProperty, LtlPropertyStatus, SnapshotObsExt, SnapshotView, always,
    eventually_within, named, pure, thunk,
};
use falsim_test::{Explore, ObsKey, Result, Suite, sdk, sim};
use serde::{Deserialize, Serialize};
use serde_json::json;

struct RecoveryKeys {
    ack_write: ObsKey,
    writer_lost: ObsKey,
    recovered_commit: ObsKey,
}

impl RecoveryKeys {
    fn new() -> Self {
        Self {
            ack_write: ObsKey::new("ack_write"),
            writer_lost: ObsKey::new("writer_lost"),
            recovered_commit: ObsKey::new("recovered_commit"),
        }
    }
}

fn recovery_property(driver_node: String, keys: &RecoveryKeys) -> LtlProperty {
    let ack_write = keys.ack_write.clone();
    let writer_lost = keys.writer_lost.clone();
    let recovered_commit = keys.recovered_commit.clone();
    LtlProperty::new(
        "ack_write_recovers_after_writer_loss",
        always(move |s: &SnapshotView<'_>| {
            let Some(node_id) = s.symbol(&driver_node) else {
                return pure(true);
            };
            if let Some(commit_id) = s.obs_i64_key(node_id, &ack_write) {
                let recovered_commit = recovered_commit.clone();
                named(
                    "writer_lost",
                    s.obs_bool_key(node_id, &writer_lost) == Some(true),
                )
                .implies(eventually_within(
                    Duration::from_millis(300),
                    thunk("commit_recovered", move |s: &SnapshotView<'_>| {
                        s.obs_i64_key(node_id, &recovered_commit) == Some(commit_id)
                    }),
                ))
            } else {
                pure(true)
            }
        }),
    )
    .description("acknowledged write must recover within 300ms after writer loss")
    .scenario("writer_loss_after_ack_write")
}

#[falsim_test::test(Suite::from_path("services.json"))]
fn fork_with_pending_obligation() -> Result<()> {
    let keys = RecoveryKeys::new();
    let driver = sim::meta()?["node"]
        .as_str()
        .unwrap_or("falsim-test")
        .to_string();
    let mut monitor = GuestMonitor::start(vec![recovery_property(driver, &keys).fail_fast(false)])?;

    monitor.observe_key(None, &keys.ack_write, 42)?;
    sim::call("partition", json!({ "a": ["peer"], "symmetric": true }))?;
    monitor.observe_key(None, &keys.writer_lost, true)?;
    assert!(monitor.next_deadline_ns().is_some());

    let outcomes = sim::fork_map(&["recover", "violate_after_heal"], |mode| -> String {
        let mut branch_mon = monitor.clone();
        sim::call("heal", json!({})).expect("heal network");
        match *mode {
            "recover" => {
                branch_mon
                    .observe_key(None, &keys.recovered_commit, 42)
                    .expect("observe recovered commit");
                let res = branch_mon.finish().expect("finish recovering branch");
                assert_eq!(res[0].status, LtlPropertyStatus::Pass);
                "PASS".to_string()
            }
            "violate_after_heal" => {
                branch_mon
                    .observe_key(None, &keys.recovered_commit, 0)
                    .expect("observe lost write");
                while !branch_mon.has_violation() {
                    let deadline = branch_mon
                        .next_deadline_ns()
                        .expect("bounded deadline active")
                        .saturating_add(1_000_000);
                    branch_mon
                        .wait_next(Some(deadline))
                        .expect("quiet-interval deadline wakeup");
                }
                let res = branch_mon.finish().expect("finish violating branch");
                assert_eq!(res[0].status, LtlPropertyStatus::Fail);
                format!("FAIL:{}", res[0].violations[0].property_id)
            }
            other => panic!("unexpected branch {other}"),
        }
    })?;

    assert_eq!(outcomes, ["PASS", "FAIL:ack_write_recovers_after_writer_loss"]);

    sim::call("heal", json!({}))?;
    monitor.observe_key(None, &keys.recovered_commit, 42)?;
    let res = monitor.finish()?;
    assert_eq!(res[0].status, LtlPropertyStatus::Pass);
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum RecoveryOp {
    Noop,
    HealAndRecover,
    HealAndLoseWrite,
}

fn seeds() -> Vec<Vec<RecoveryOp>> {
    use RecoveryOp::*;
    vec![
        vec![Noop, Noop, HealAndRecover],
        vec![Noop, Noop, Noop, HealAndLoseWrite],
    ]
}

#[falsim_test::test(
    Suite::from_path("services.json")
        .seed(42)
        .explore(Explore::new(6).operations().minimize(16))
)]
#[ignore = "deliberately fails on HealAndLoseWrite to emit a minimized repro.json"]
fn guided_recovery_failure() -> Result<()> {
    let keys = RecoveryKeys::new();

    let driver = sim::meta()?["node"]
        .as_str()
        .unwrap_or("falsim-test")
        .to_string();
    let mut monitor = GuestMonitor::start(vec![recovery_property(driver, &keys)])?;

    monitor.observe_key(None, &keys.ack_write, 42)?;
    sim::call("partition", json!({ "a": ["peer"], "symmetric": true }))?;
    monitor.observe_key(None, &keys.writer_lost, true)?;

    let mut healed = false;
    let mut recovered = false;
    for op in sim::operations(&seeds())? {
        match op {
            RecoveryOp::Noop => {
                let next_tick = monitor.cluster_ns().saturating_add(10_000_000);
                monitor.wait_next(Some(next_tick))?;
                sdk::probe!(ltl_noop);
            }
            RecoveryOp::HealAndRecover => {
                sim::call("heal", json!({}))?;
                monitor.observe_key(None, &keys.recovered_commit, 42)?;
                healed = true;
                recovered = true;
                sdk::probe!(ltl_recovered);
            }
            RecoveryOp::HealAndLoseWrite => {
                sim::call("heal", json!({}))?;
                monitor.observe_key(None, &keys.recovered_commit, 0)?;
                healed = true;
                sdk::probe!(ltl_lost_write);
            }
        }
    }

    if healed && !recovered {
        while !monitor.has_violation() {
            let Some(deadline) = monitor.next_deadline_ns() else {
                break;
            };
            monitor.wait_next(Some(deadline.saturating_add(1_000_000)))?;
        }
    } else if !healed {
        sim::call("heal", json!({}))?;
        monitor.observe_key(None, &keys.recovered_commit, 42)?;
    }

    let _ = monitor.finish()?;
    Ok(())
}
