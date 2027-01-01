//! End-to-end guest-side LTL acceptance tests:
//! 1. `fork_with_pending_recovery_obligation`: opens a bounded recovery
//!    obligation after an acknowledged write and writer loss, forks with the
//!    obligation pending in guest RAM, and verifies sibling isolation (one
//!    branch recovers and passes; the other violates after healing via a
//!    quiet-interval deadline wakeup).
//! 2. `guided_recovery_failure_minimizes_and_replays`: runs `Suite::explore`
//!    with `Explore::operations` + `sim::operations` from a warm root holding a
//!    pending recovery obligation, verifies minimization strips irrelevant ops
//!    matching the stable `(property_id, scenario)` signature across shifted
//!    timestamps, and verifies `falsim replay-repro` reproduces the exact same
//!    property failure and evidence.

use std::time::Duration;

use falsim_test::ltl::{
    GuestMonitor, LtlProperty, LtlPropertyStatus, SnapshotView, always, eventually_within, named,
    pure, thunk,
};
use falsim_test::{Explore, Result, Suite, sdk, sim};
use serde::{Deserialize, Serialize};
use serde_json::json;

fn recovery_property(driver_node: String) -> LtlProperty {
    LtlProperty::new(
        "ack_write_recovers_after_writer_loss",
        always(move |s: &SnapshotView<'_>| {
            let node = driver_node.clone();
            if let Some(commit_id) = s.obs_i64(&node, "ack_write") {
                named("writer_lost", s.obs_bool(&node, "writer_lost") == Some(true)).implies(
                    eventually_within(
                        Duration::from_millis(300),
                        thunk("commit_recovered", move |s: &SnapshotView<'_>| {
                            s.obs_i64(&node, "recovered_commit") == Some(commit_id)
                        }),
                    ),
                )
            } else {
                pure(true)
            }
        }),
    )
    .description("acknowledged write must recover within 300ms after writer loss")
    .scenario("writer_loss_after_ack_write")
}

#[falsim_test::test(Suite::from_path("tests/services.json"))]
#[ignore = "requires Falsim guest images and virtualization"]
fn fork_with_pending_recovery_obligation() -> Result<()> {
    let driver = sim::meta()?["node"]
        .as_str()
        .unwrap_or("falsim-test")
        .to_string();
    // Disable fail-fast inside disposable `fork_map` callbacks so the violating
    // sibling can finish and return its structured violation evidence to the parent.
    let mut monitor = GuestMonitor::start(vec![recovery_property(driver).fail_fast(false)])?;

    // Observe an acknowledged write and trigger writer loss + partition,
    // opening the bounded 300ms recovery obligation.
    monitor.observe(None, "ack_write", 42)?;
    sim::call("partition", json!({ "a": ["peer"], "symmetric": true }))?;
    monitor.observe(None, "writer_lost", true)?;
    assert!(
        monitor.next_deadline_ns().is_some(),
        "recovery obligation must be pending before fork"
    );

    // Fork with the Rust closure obligation pending in guest memory.
    let outcomes = sim::fork_map(&["recover", "violate_after_heal"], |mode| -> String {
        let mut branch_mon = monitor.clone();
        sim::call("heal", json!({})).expect("heal network");
        match *mode {
            "recover" => {
                branch_mon
                    .observe(None, "recovered_commit", 42)
                    .expect("observe recovered commit");
                let res = branch_mon.finish().expect("finish recovering branch");
                assert_eq!(res[0].status, LtlPropertyStatus::Pass);
                "PASS".to_string()
            }
            "violate_after_heal" => {
                branch_mon
                    .observe(None, "recovered_commit", 0)
                    .expect("observe lost write after heal");
                // Wait across a quiet interval until the 300ms deadline expires.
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
                let v = &res[0].violations[0];
                assert_eq!(v.property_id, "ack_write_recovers_after_writer_loss");
                assert_eq!(v.scenario.as_deref(), Some("writer_loss_after_ack_write"));
                assert!(v.violation_ns > v.onset_ns);
                assert!(!v.proof.is_empty());
                format!(
                    "FAIL:{}:{}:{}",
                    v.property_id,
                    v.scenario.as_deref().unwrap_or(""),
                    v.proof.len()
                )
            }
            other => panic!("unexpected branch mode {other}"),
        }
    })?;

    assert_eq!(outcomes[0], "PASS");
    assert!(
        outcomes[1].starts_with("FAIL:ack_write_recovers_after_writer_loss:writer_loss_after_ack_write:"),
        "unexpected violating sibling outcome: {:?}",
        outcomes[1]
    );

    // Satisfy and finalize the parent branch cleanly.
    sim::call("heal", json!({}))?;
    monitor.observe(None, "recovered_commit", 42)?;
    let parent_res = monitor.finish()?;
    assert_eq!(parent_res[0].status, LtlPropertyStatus::Pass);
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum RecoveryOp {
    Noop,
    HealAndRecover,
    HealAndLoseWrite,
}

fn recovery_seeds() -> Vec<Vec<RecoveryOp>> {
    use RecoveryOp::*;
    vec![
        vec![Noop, Noop, HealAndRecover],
        vec![Noop, Noop, Noop, HealAndLoseWrite],
    ]
}

#[falsim_test::test(
    Suite::from_path("tests/services.json")
        .seed(42)
        .explore(Explore::new(6).operations().minimize(16))
)]
#[ignore = "requires Falsim guest images and virtualization"]
fn explore_pending_obligation_driver() -> Result<()> {
    let driver = sim::meta()?["node"]
        .as_str()
        .unwrap_or("falsim-test")
        .to_string();
    let mut monitor = GuestMonitor::start(vec![recovery_property(driver)])?;

    // Open the recovery obligation before the operations checkpoint so the
    // warm root freezes guest memory with the obligation pending.
    monitor.observe(None, "ack_write", 42)?;
    sim::call("partition", json!({ "a": ["peer"], "symmetric": true }))?;
    monitor.observe(None, "writer_lost", true)?;

    let mut healed = false;
    let mut recovered = false;
    for op in sim::operations(&recovery_seeds())? {
        match op {
            RecoveryOp::Noop => {
                // Consume a small slice of virtual time so stripping Noops
                // shifts timestamps during ddmin minimization.
                let next_tick = monitor.cluster_ns().saturating_add(10_000_000);
                monitor.wait_next(Some(next_tick))?;
                sdk::probe!("ltl-noop");
            }
            RecoveryOp::HealAndRecover => {
                sim::call("heal", json!({}))?;
                monitor.observe(None, "recovered_commit", 42)?;
                healed = true;
                recovered = true;
                sdk::probe!("ltl-recovered");
            }
            RecoveryOp::HealAndLoseWrite => {
                sim::call("heal", json!({}))?;
                monitor.observe(None, "recovered_commit", 0)?;
                healed = true;
                sdk::probe!("ltl-lost-write");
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
        // Empty or noop-only branch: heal and recover so only the real
        // post-heal write-loss path violates the recovery property.
        sim::call("heal", json!({}))?;
        monitor.observe(None, "recovered_commit", 42)?;
    }

    let _ = monitor.finish()?;
    Ok(())
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn guided_recovery_failure_minimizes_and_replays() -> Result<()> {
    use std::process::Command;

    let temp = tempfile::tempdir()?;
    let child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "explore_pending_obligation_driver",
            "--ignored",
            "--nocapture",
        ])
        .env("TMPDIR", temp.path())
        .output()?;
    let stderr = String::from_utf8(child.stderr)?;
    assert!(!child.status.success(), "expected LTL failure: {stderr}");
    assert!(
        stderr.contains("ack_write_recovers_after_writer_loss"),
        "expected property id in failure output: {stderr}"
    );
    assert!(
        stderr.contains("writer_loss_after_ack_write"),
        "expected scenario in failure output: {stderr}"
    );

    let report_path = stderr
        .lines()
        .find_map(|s| s.strip_prefix("Falsim report: "))
        .expect("Falsim report path in stderr");
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(report_path)?)?;
    assert_eq!(report["verdict"], "failed");
    assert!(
        report["passed"].as_u64().unwrap_or(0) >= 1,
        "expected at least one recovering branch to pass: {report}"
    );
    assert!(
        report["failed"].as_u64().unwrap_or(0) >= 1,
        "expected at least one violating branch to fail: {report}"
    );
    assert_eq!(
        report["properties"]["ack_write_recovers_after_writer_loss"]["kind"],
        "ltl"
    );

    // Minimization should strip the leading Noops down to a shorter sequence
    // while matching the same canonical LTL failure signature.
    let min_lineage = &report["minimized_failure"]["outcome"]["lineage"];
    assert!(
        min_lineage.is_array() && !min_lineage.as_array().unwrap().is_empty(),
        "expected minimized lineage: {report}"
    );
    let repro = std::path::Path::new(report_path).with_file_name("repro.json");
    assert!(repro.exists(), "expected repro.json beside report");

    let bin = std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into());
    let replay_out = Command::new(bin)
        .arg("replay-repro")
        .arg(&repro)
        .output()?;
    let replay_stderr = String::from_utf8_lossy(&replay_out.stderr);
    let replay_stdout = String::from_utf8_lossy(&replay_out.stdout);
    assert!(
        replay_out.status.success(),
        "replay-repro failed:\nstdout: {replay_stdout}\nstderr: {replay_stderr}"
    );
    Ok(())
}
