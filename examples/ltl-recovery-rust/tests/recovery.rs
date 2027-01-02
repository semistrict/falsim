//! End-to-end guest-side LTL recovery example:
//! - Captures an acknowledged write ID across time inside a native Rust closure.
//! - Opens a bounded recovery obligation on writer loss and forks while pending.
//! - Verifies one branch recovers (`PASS`), another violates after heal (`FAIL`),
//!   and guided exploration minimizes and replays the failing branch with the
//!   same property ID, scenario, and causal proof evidence.

use std::time::Duration;

use falsim_test::ltl::{
    GuestMonitor, LtlProperty, LtlPropertyStatus, SnapshotView, SymbolId, always,
    eventually_within, named, pure, thunk,
};
use falsim_test::{Explore, Result, Suite, define_symbols, sdk, sim};
use serde::{Deserialize, Serialize};
use serde_json::json;

define_symbols! {
    mod sym {
        ACK_WRITE = "ack_write",
        WRITER_LOST = "writer_lost",
        RECOVERED_COMMIT = "recovered_commit",
        LTL_NOOP = "ltl-noop",
        LTL_RECOVERED = "ltl-recovered",
        LTL_LOST_WRITE = "ltl-lost-write",
    }
}

const SYM_ACK_WRITE: SymbolId = SymbolId::from_u32(sym::ACK_WRITE.id);
const SYM_WRITER_LOST: SymbolId = SymbolId::from_u32(sym::WRITER_LOST.id);
const SYM_RECOVERED_COMMIT: SymbolId = SymbolId::from_u32(sym::RECOVERED_COMMIT.id);

fn recovery_property(driver_node: String) -> LtlProperty {
    LtlProperty::new(
        "ack_write_recovers_after_writer_loss",
        always(move |s: &SnapshotView<'_>| {
            let Some(node_id) = s.symbol(&driver_node) else {
                return pure(true);
            };
            if let Some(commit_id) = s.obs_i64_id(node_id, SYM_ACK_WRITE) {
                named(
                    "writer_lost",
                    s.obs_bool_id(node_id, SYM_WRITER_LOST) == Some(true),
                )
                .implies(eventually_within(
                    Duration::from_millis(300),
                    thunk("commit_recovered", move |s: &SnapshotView<'_>| {
                        s.obs_i64_id(node_id, SYM_RECOVERED_COMMIT) == Some(commit_id)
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

#[falsim_test::test(Suite::from_path("services.json").symbols(sym::ALL))]
fn fork_with_pending_obligation() -> Result<()> {
    let driver = sim::meta()?["node"]
        .as_str()
        .unwrap_or("falsim-test")
        .to_string();
    let mut monitor = GuestMonitor::start(vec![recovery_property(driver).fail_fast(false)])?;

    monitor.observe_id(None, sym::ACK_WRITE, 42)?;
    sim::call("partition", json!({ "a": ["peer"], "symmetric": true }))?;
    monitor.observe_id(None, sym::WRITER_LOST, true)?;
    assert!(monitor.next_deadline_ns().is_some());

    let outcomes = sim::fork_map(&["recover", "violate_after_heal"], |mode| -> String {
        let mut branch_mon = monitor.clone();
        sim::call("heal", json!({})).expect("heal network");
        match *mode {
            "recover" => {
                branch_mon
                    .observe_id(None, sym::RECOVERED_COMMIT, 42)
                    .expect("observe recovered commit");
                let res = branch_mon.finish().expect("finish recovering branch");
                assert_eq!(res[0].status, LtlPropertyStatus::Pass);
                "PASS".to_string()
            }
            "violate_after_heal" => {
                branch_mon
                    .observe_id(None, sym::RECOVERED_COMMIT, 0)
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
    monitor.observe_id(None, sym::RECOVERED_COMMIT, 42)?;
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
        .symbols(sym::ALL)
        .seed(42)
        .explore(Explore::new(6).operations().minimize(16))
)]
#[ignore = "deliberately fails on HealAndLoseWrite to emit a minimized repro.json"]
fn guided_recovery_failure() -> Result<()> {
    let driver = sim::meta()?["node"]
        .as_str()
        .unwrap_or("falsim-test")
        .to_string();
    let mut monitor = GuestMonitor::start(vec![recovery_property(driver)])?;

    monitor.observe_id(None, sym::ACK_WRITE, 42)?;
    sim::call("partition", json!({ "a": ["peer"], "symmetric": true }))?;
    monitor.observe_id(None, sym::WRITER_LOST, true)?;

    let mut healed = false;
    let mut recovered = false;
    for op in sim::operations(&seeds())? {
        match op {
            RecoveryOp::Noop => {
                let next_tick = monitor.cluster_ns().saturating_add(10_000_000);
                monitor.wait_next(Some(next_tick))?;
                sdk::probe_id(sym::LTL_NOOP);
            }
            RecoveryOp::HealAndRecover => {
                sim::call("heal", json!({}))?;
                monitor.observe_id(None, sym::RECOVERED_COMMIT, 42)?;
                healed = true;
                recovered = true;
                sdk::probe_id(sym::LTL_RECOVERED);
            }
            RecoveryOp::HealAndLoseWrite => {
                sim::call("heal", json!({}))?;
                monitor.observe_id(None, sym::RECOVERED_COMMIT, 0)?;
                healed = true;
                sdk::probe_id(sym::LTL_LOST_WRITE);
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
        monitor.observe_id(None, sym::RECOVERED_COMMIT, 42)?;
    }

    let _ = monitor.finish()?;
    Ok(())
}
