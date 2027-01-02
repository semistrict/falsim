//! Temporal properties across guided alternatives, held replies and audits.
//! Run with cargo test -p falsim-test --test monitored_exploration
//! -- --ignored --nocapture --test-threads=1.
use falsim_test::ltl::{
    FeedBatch, GuestMonitor, LtlProperty, LtlPropertyStatus, SnapshotView, always,
    eventually_within, named, pure, thunk,
};
use falsim_test::{Explore, Result, Suite, sim};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sim::ResponseAction::{Deliver, Suppress};
use std::{
    fs,
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    path::Path,
    process::Command,
    thread,
    time::Duration,
};

const PROPERTY: &str = "ack_write_recovers";

/// An acknowledged write is readable again within 300 ms of losing its writer.
fn recovery() -> LtlProperty {
    LtlProperty::new(
        PROPERTY,
        always(|s: &SnapshotView<'_>| {
            let Some(id) = s.obs_i64("falsim-test", "ack_write") else {
                return pure(true);
            };
            named("writer_lost", s.obs_bool("falsim-test", "writer_lost") == Some(true)).implies(
                eventually_within(
                    Duration::from_millis(300),
                    thunk("recovered", move |s: &SnapshotView<'_>| {
                        s.obs_i64("falsim-test", "recovered") == Some(id)
                    }),
                ),
            )
        }),
    )
    .scenario("writer_loss")
}

/// Starts a monitor and leaves its recovery obligation pending.
fn pending() -> Result<GuestMonitor> {
    let mut monitor = GuestMonitor::start(vec![recovery()])?;
    monitor.observe(None, "ack_write", 42)?;
    monitor.observe(None, "writer_lost", true)?;
    assert!(monitor.next_deadline_ns().is_some());
    Ok(monitor)
}

fn wait_for_violation(monitor: &mut GuestMonitor) -> Result<()> {
    while !monitor.has_violation() {
        monitor.wait_next(None)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
enum Outcome {
    Lose,
    Recover,
}

#[falsim_test::test(Suite::from_path("tests/services.json").seed(7)
    .explore(Explore::new(4).minimize(16).collect_failures(4)))]
#[ignore = "requires Falsim guest images and virtualization"]
fn alternatives() -> Result<()> {
    let mut monitor = pending()?;
    // The losing branch runs first, so anything it leaks reaches the other.
    match sim::explore_alternatives(&[Outcome::Lose, Outcome::Recover])? {
        Outcome::Lose => {
            monitor.observe(None, "recovered", 0)?;
            wait_for_violation(&mut monitor)?;
        }
        Outcome::Recover => {
            monitor.observe(None, "recovered", 42)?;
        }
    }
    let verdicts = monitor.finish()?;
    assert_eq!(verdicts[0].status, LtlPropertyStatus::Pass);
    Ok(())
}

fn store_suite() -> Suite {
    let spec = serde_json::from_value(json!({"name":"monitored-reply","nodes":[
        {"name":"store","env":["STORE=1"],"entrypoint":["/app/.falsim-test"],"command":[
            "--exact","store","--ignored","--nocapture","--test-threads=1"]},
        {"name":"falsim-test","command":[]}
    ]}))
    .expect("store workload");
    Suite::new(spec)
        .test_node("falsim-test")
        .runtime_dir("tests/fixtures")
        .seed(7)
        .explore(Explore::new(3).minimize(8).collect_failures(4))
}

#[test]
#[ignore = "service entry point in the guest"]
fn store() -> Result<()> {
    if std::env::var_os("STORE").is_none() {
        return Ok(());
    }
    for conn in TcpListener::bind("0.0.0.0:8000")?.incoming() {
        let mut conn = conn?;
        conn.read_to_end(&mut Vec::new())?;
        if sim::response_point("recover", json!({"id":42}))? {
            conn.write_all(b"42")?;
        }
    }
    Ok(())
}

fn request() -> Result<TcpStream> {
    let stream = loop {
        if let Ok(stream) = TcpStream::connect("store:8000") {
            break stream;
        }
        thread::sleep(Duration::from_millis(5));
    };
    stream.shutdown(Shutdown::Write)?;
    Ok(stream)
}

#[falsim_test::test(store_suite())]
#[ignore = "requires Falsim guest images and virtualization"]
fn held_reply() -> Result<()> {
    let arm = sim::arm_response("store", "recover", json!({"id":42}))?;
    let mut reply = request()?;
    while arm.poll::<Value>()?.is_none() {
        thread::sleep(Duration::from_millis(1));
    }
    let mut monitor = pending()?;
    // The last choice leaves the reply held when the deadline passes.
    let decision = sim::explore_alternatives(&[Some(Deliver), Some(Suppress), None])?;
    if let Some(decision) = decision {
        arm.resolve(decision)?;
        let mut body = String::new();
        reply.read_to_string(&mut body)?;
        monitor.observe(None, "recovered", body.parse::<i64>().unwrap_or(0))?;
    }
    if decision != Some(Deliver) {
        wait_for_violation(&mut monitor)?;
    }
    assert_eq!(monitor.finish()?[0].status, LtlPropertyStatus::Pass);
    Ok(())
}

fn feed_end() -> Result<u64> {
    let batch: FeedBatch = serde_json::from_value(sim::feed(0, None, None)?)?;
    Ok(batch.latest_seq)
}

#[falsim_test::test(Suite::from_path("tests/services.json").seed(7).explore(Explore::new(1)))]
#[ignore = "requires Falsim guest images and virtualization"]
fn audit_keeps_the_parents_monitor() -> Result<()> {
    let mut monitor = pending()?;
    let before = (monitor.next_deadline_ns(), feed_end()?);
    let seen = sim::audit("would-recover", || {
        // The copy continues the parent's feed and registration.
        monitor.observe(None, "recovered", 42)?;
        let verdicts = monitor.finish()?;
        let passed = verdicts[0].status == LtlPropertyStatus::Pass;
        Ok(sim::Observation::new("finished", passed))
    })?;
    assert!(seen.value);
    assert_eq!((monitor.next_deadline_ns(), feed_end()?), before);
    monitor.observe(None, "recovered", 42)?;
    assert_eq!(monitor.finish()?[0].status, LtlPropertyStatus::Pass);
    Ok(())
}

#[falsim_test::test(Suite::from_path("tests/services.json").seed(7).explore(Explore::new(1)))]
#[ignore = "requires Falsim guest images and virtualization"]
fn audit_violation() -> Result<()> {
    let mut monitor = pending()?;
    // Ignoring the error must not hide what the copy found.
    let _ = sim::audit("loses", || {
        wait_for_violation(&mut monitor)?;
        Ok(sim::Observation::new("waited", true))
    });
    monitor.observe(None, "recovered", 42)?;
    monitor.finish()?;
    Ok(())
}

#[falsim_test::test(Suite::from_path("tests/services.json").seed(7).explore(Explore::new(1)))]
#[ignore = "requires Falsim guest images and virtualization"]
fn audit_abandons_a_monitor() -> Result<()> {
    sim::audit("abandons", || {
        pending()?;
        Ok(sim::Observation::new("started", true))
    })?;
    Ok(())
}

#[falsim_test::test(Suite::from_path("tests/services.json").seed(7)
    .explore(Explore::new(1).from_checkpoint().time_budget_ms(1_000).minimize(1)))]
#[ignore = "requires Falsim guest images and virtualization"]
fn cut_off() -> Result<()> {
    let seen = |key: &'static str| {
        thunk(key, move |s: &SnapshotView<'_>| {
            s.obs_bool("falsim-test", key) == Some(true)
        })
    };
    let lost = LtlProperty::new("never_lost", always(seen("lost").negate())).fail_fast(false);
    let open = LtlProperty::new("still_open", eventually_within(Duration::from_secs(50), seen("done")));
    let mut monitor = GuestMonitor::start(vec![lost, open])?;
    // The budget starts here, so a slow boot cannot use it up.
    sim::checkpoint()?;
    monitor.observe(None, "lost", true)?;
    // Keep the host busy past the campaign's budget with both outcomes known.
    for _ in 0..2_000 {
        let next = monitor.cluster_ns() + 1_000_000;
        monitor.wait_next(Some(next))?;
    }
    monitor.observe(None, "done", true)?;
    monitor.finish()?;
    Ok(())
}

/// Runs a failing campaign and returns its report and reproducer path.
fn failing(name: &str, temp: &Path) -> Result<(Value, std::path::PathBuf)> {
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--ignored", "--nocapture"])
        .env("TMPDIR", temp)
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(!output.status.success(), "{stderr}");
    let path = stderr
        .lines()
        .find_map(|s| s.strip_prefix("Falsim report: "))
        .unwrap_or_else(|| panic!("{stderr}"));
    let report: Value = serde_json::from_slice(&fs::read(path)?)?;
    assert_eq!(report["verdict"], "failed", "{stderr}");
    assert_eq!(report["errors"], 0, "{stderr}");
    Ok((report, Path::new(path).with_file_name("repro.json")))
}

fn reasons(outcome: &Value) -> Vec<&str> {
    let reasons = outcome["failure_reasons"].as_array().expect("reasons");
    reasons
        .iter()
        .map(|r| r.as_str().expect("reason"))
        .collect()
}

fn replays(repro: &Path) -> Result<bool> {
    let bin = std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into());
    let output = Command::new(bin)
        .args(["replay-repro", "--json"])
        .arg(repro)
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    Ok(serde_json::from_slice::<Value>(&output.stdout)?["reproduced"] == true)
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn each_alternative_keeps_its_own_verdict() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (report, repro) = failing("alternatives", temp.path())?;
    let point = &report["alternatives"][0];
    assert_eq!(point["missing"], json!([]));
    let [lose, recover] = [&point["choices"][0], &point["choices"][1]];
    assert!(lose["failed"].as_u64() >= Some(1) && lose["passed"] == 0, "{point}");
    assert!(recover["passed"].as_u64() >= Some(1) && recover["failed"] == 0, "{point}");
    for outcome in report["outcomes"].as_array().unwrap() {
        let lost = outcome["lineage"][0]["alternatives"][0]["index"] == 0;
        let reasons = reasons(outcome);
        // One violation each, so none is inherited from a sibling.
        assert_eq!(reasons.len(), usize::from(lost), "{reasons:?}");
        assert!(reasons.iter().all(|r| r.contains(PROPERTY)), "{reasons:?}");
    }
    let summary = &report["properties"][PROPERTY];
    assert_eq!(summary["kind"], "ltl");
    assert!(summary["true_hits"].as_u64() >= Some(1), "{summary}");
    assert_eq!(
        report["failure_groups"][0]["verification"]["status"],
        "verified"
    );
    let saved: Value = serde_json::from_slice(&fs::read(&repro)?)?;
    assert_eq!(saved["lineage"][0]["alternatives"][0]["value"], "Lose");
    assert!(replays(&repro)?);
    Ok(())
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn a_held_reply_cannot_hide_or_add_to_a_violation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (report, repro) = failing("held_reply", temp.path())?;
    let choices = report["alternatives"][0]["choices"].as_array().unwrap();
    let passed: Vec<_> = choices.iter().map(|c| c["passed"] == 1).collect();
    assert_eq!(passed, [true, false, false], "{choices:?}");
    for outcome in report["outcomes"].as_array().unwrap() {
        // The violation stops the run, so an unresolved reply is no failure.
        let reasons = reasons(outcome);
        assert!(reasons.len() <= 1, "{reasons:?}");
        assert!(reasons.iter().all(|r| r.contains(PROPERTY)), "{reasons:?}");
        assert_eq!(outcome["interventions"].as_array().unwrap().len(), 1);
    }
    assert!(replays(&repro)?);
    Ok(())
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn audits_report_property_failures() -> Result<()> {
    for (name, expected) in [
        ("audit_violation", "child property failed: ltl"),
        ("audit_abandons_a_monitor", "started but never finished"),
    ] {
        let temp = tempfile::tempdir()?;
        let (report, repro) = failing(name, temp.path())?;
        let reasons = reasons(&report["outcomes"][0]);
        let found = reasons.iter().filter(|r| r.contains(expected)).count();
        assert_eq!(found, 1, "{reasons:?}");
        assert!(replays(&repro)?);
    }
    Ok(())
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn a_campaign_cutoff_keeps_both_kinds_of_evidence() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (report, repro) = failing("cut_off", temp.path())?;
    let outcome = &report["outcomes"][0];
    assert_eq!(outcome["budget_cutoff"], true, "{outcome}");
    let reasons = reasons(outcome);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(reasons[0].contains("never_lost"), "{reasons:?}");
    let properties = &report["properties"];
    assert_eq!(properties["never_lost"]["false_hits"], 1, "{properties}");
    assert_eq!(properties["still_open"]["inconclusive_hits"], 1, "{properties}");
    // The saved witness is the same branch run to its end.
    let group = &report["failure_groups"][0];
    assert_eq!(group["verification"]["status"], "verified", "{group}");
    assert!(replays(&repro)?);
    Ok(())
}
