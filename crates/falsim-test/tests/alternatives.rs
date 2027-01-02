//! Run the recovery example with cargo test -p falsim-test --test alternatives
//! -- --ignored --nocapture --test-threads=1.
use falsim_test::{Explore, Result, Suite, sdk, sim};
use serde::Serialize;
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
enum Recovery {
    Healthy,
    PausePeer,
    PartitionPeer,
}

fn campaign() -> Suite {
    let (suite, branches) = match std::env::var("ALTERNATIVES_CASE").as_deref() {
        Ok("lost") => (Suite::default(), 3),
        Ok("short") => (Suite::from_path("tests/services.json"), 2),
        _ => (Suite::from_path("tests/services.json"), 6),
    };
    suite.seed(77).explore(
        Explore::new(branches)
            .operations()
            .minimize(24)
            .check_coverage(|report| {
                assert_eq!(report.alternatives.len(), 1);
                let checkpoint = &report.alternatives[0];
                assert!(checkpoint.missing.is_empty());
                assert_eq!(checkpoint.choices.len(), 3);
                for choice in &checkpoint.choices {
                    assert_eq!(choice.passed, 2);
                }
                Ok(())
            }),
    )
}

#[falsim_test::test(campaign())]
#[ignore = "requires Falsim guest images and virtualization"]
fn acknowledged_write() -> Result<()> {
    use Recovery::*;
    // Setup and failure recording must agree on pre-checkpoint rejection.
    assert!(sim::explore_alternatives(&[Healthy]).is_err());
    let journal = sim::operations(&[vec![7, 42, 9]])?;
    let mut pending = journal.clone();
    let has_peer = sim::meta()?["nodes"].as_array().unwrap().len() == 2;
    let prefix = sim::call("status", json!({}))?["cluster_ns"]
        .as_u64()
        .unwrap();
    sdk::probe_max!("ack-time", prefix);
    let action = sim::explore_alternatives(&[Healthy, PausePeer, PartitionPeer])?;
    assert_eq!(pending, journal);
    assert!(!Path::new("/tmp/continued").exists());
    fs::write("/tmp/continued", format!("{action:?}"))?;
    if has_peer {
        let status = sim::call("status", json!({}))?;
        assert_eq!(status["nodes"][0]["paused"], false);
        assert_eq!(status["active_partitions"], json!([]));
        match action {
            Healthy => {}
            PausePeer => {
                sim::call("pause", json!({"node":"peer"}))?;
                assert_eq!(sim::call("status", json!({}))?["nodes"][0]["paused"], true);
            }
            PartitionPeer => {
                sim::call("partition", json!({"a":["peer"]}))?;
                assert_ne!(
                    sim::call("status", json!({}))?["active_partitions"],
                    json!([])
                );
            }
        }
    }
    // Removing the only peer intentionally loses the acknowledged record.
    let mut recovered = journal.clone();
    if !has_peer && action == PartitionPeer {
        recovered.retain(|id| *id != 42);
    }
    while let Some(id) = pending.pop() {
        sdk::always!(recovered.contains(&id), "acknowledged-write-survives");
    }
    Ok(())
}

#[falsim_test::test(Suite::default().explore(Explore::new(4).check_coverage(|report| {
    assert_eq!(report.alternatives.len(), 3);
    assert!(report.alternatives.iter().all(|a| a.missing.is_empty()));
    Ok(())
})))]
#[ignore = "requires Falsim guest images and virtualization"]
async fn nested_without_novelty() -> Result<()> {
    assert!(sim::branches_async(&[false, true]).await.is_err());
    let a = sim::explore_alternatives_async(&[0, 1]).await?;
    fs::write("/tmp/parent", [a])?;
    let _ = sim::explore_alternatives_async(&[false, true]).await?;
    assert_eq!(fs::read("/tmp/parent")?, [a]);
    Ok(())
}

fn seeded_campaign() -> Suite {
    let search = match std::env::var_os("ALTERNATIVE_CORPUS") {
        Some(path) => Explore::new(1).corpus(path),
        None => Explore::new(2),
    };
    Suite::default().explore(search)
}

#[falsim_test::test(seeded_campaign())]
#[ignore = "requires Falsim guest images and virtualization"]
fn seeded_menu() -> Result<()> {
    sim::explore_alternatives(&[false, true])?;
    Ok(())
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn imported_seed_still_reports_missing_sibling() -> Result<()> {
    if std::env::var("FALSIM_BACKEND").as_deref() == Ok("hotbed") {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let corpus = temp.path().join("corpus.json");
    for _ in 0..2 {
        let output = Command::new(std::env::current_exe()?)
            .args(["--exact", "seeded_menu", "--ignored", "--nocapture"])
            .env("TMPDIR", temp.path())
            .env("ALTERNATIVE_CORPUS", &corpus)
            .output()?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(!output.status.success(), "{stderr}");
        assert!(corpus.exists(), "{stderr}");
        let path = stderr
            .lines()
            .find_map(|s| s.strip_prefix("Falsim report: "))
            .unwrap_or_else(|| panic!("{stderr}"));
        let report: Value = serde_json::from_slice(&fs::read(path)?)?;
        assert_eq!(report["alternatives"][0]["missing"], json!([1]), "{stderr}");
        assert_eq!(report["verdict"], "failed");
    }
    Ok(())
}

fn broken_campaign() -> Suite {
    let broken = std::env::var_os("BROKEN_MENU").is_some();
    let spec = serde_json::from_value(json!({"name":"broken-menu","nodes":[{
        "name":"driver","command":[],"env":[format!("BROKEN_MENU={broken}")]
    }]}))
    .expect("broken menu workload");
    Suite::new(spec)
        .test_node("driver")
        .explore(Explore::new(2))
}

#[falsim_test::test(broken_campaign())]
#[ignore = "requires Falsim guest images and virtualization"]
fn broken_continuation() -> Result<()> {
    if sim::explore_alternatives(&[true, false])? && std::env::var("BROKEN_MENU")? == "true" {
        sim::call("explore-alternatives", json!({"choices":[]}))?;
    }
    Ok(())
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn worker_error_preserves_sibling() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", "broken_continuation", "--ignored", "--nocapture"])
        .env("TMPDIR", temp.path())
        .env("BROKEN_MENU", "1")
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(!output.status.success(), "{stderr}");
    let path = stderr
        .lines()
        .find_map(|s| s.strip_prefix("Falsim report: "))
        .unwrap_or_else(|| panic!("{stderr}"));
    let report: Value = serde_json::from_slice(&fs::read(path)?)?;
    assert_eq!(report["errors"], 1, "{stderr}");
    assert_eq!(report["alternatives"][0]["missing"], json!([0]));
    assert_eq!(report["alternatives"][0]["choices"][1]["passed"], 1);
    Ok(())
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn missing_and_minimized() -> Result<()> {
    let temp = tempfile::tempdir()?;
    for case in ["short", "lost"] {
        // For the local `lost` case, run from an ephemeral copy of the test
        // binary so we can verify `replay-repro` after rebuilding or deleting
        // the original executable without touching the cargo target binary.
        let ephemeral_bin = (case == "lost").then(|| temp.path().join("ephemeral-alternatives"));
        let exe = if let Some(copy_path) = &ephemeral_bin {
            fs::copy(std::env::current_exe()?, copy_path)?;
            copy_path.clone()
        } else {
            std::env::current_exe()?
        };
        let output = Command::new(&exe)
            .args(["--exact", "acknowledged_write", "--ignored", "--nocapture"])
            .env("ALTERNATIVES_CASE", case)
            .env("TMPDIR", temp.path())
            .output()?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(!output.status.success(), "{stderr}");
        let path = stderr
            .lines()
            .find_map(|s| s.strip_prefix("Falsim report: "))
            .unwrap_or_else(|| panic!("{stderr}"));
        let report: Value = serde_json::from_slice(&fs::read(path)?)?;
        let outcomes = report["outcomes"].as_array().unwrap();
        let prefix = &outcomes[0]["max_probes"]["ack-time"];
        assert!(prefix.is_u64(), "{stderr}");
        for (i, o) in outcomes.iter().enumerate() {
            assert_eq!(o["max_probes"]["ack-time"], *prefix);
            assert_eq!(o["lineage"][0]["operations"], json!([7, 42, 9]));
            assert_eq!(o["lineage"][0]["alternatives"][0]["index"], i);
            assert_eq!(
                o["lineage"][0]["alternatives"][0]["checkpoint"],
                report["alternatives"][0]["checkpoint"]
            );
        }
        if case == "short" {
            assert!(
                stderr.contains("missing exploration alternatives")
                    && stderr.contains("PartitionPeer"),
                "{stderr}"
            );
            assert_eq!(report["alternatives"][0]["missing"], json!([2]));
            assert_eq!(report["verdict"], "failed");
            continue;
        }
        assert_eq!(report["failed"], 1, "{stderr}");
        assert_eq!(
            report["failure_groups"][0]["verification"]["status"], "verified",
            "{stderr}"
        );
        let repro = Path::new(path).with_file_name("repro.json");
        let data: Value = serde_json::from_slice(&fs::read(&repro)?)?;
        assert_eq!(data["lineage"][0]["operations"], json!([42]), "{stderr}");
        assert_eq!(
            data["lineage"][0]["alternatives"][0]["value"],
            "PartitionPeer"
        );
        assert!(
            data["failure_reasons"]
                .to_string()
                .contains("acknowledged-write-survives")
        );
        let result = if stderr.contains("hotbed falsim replay-repro") {
            let arch = if cfg!(target_arch = "aarch64") {
                "arm64"
            } else {
                "amd64"
            };
            let out = temp.path().join("replay.json");
            assert!(
                Command::new("hotbed")
                    .args(["falsim", "replay-repro", "--arch", arch, "--spec"])
                    .arg(&repro)
                    .arg("--report-out")
                    .arg(&out)
                    .status()?
                    .success()
            );
            fs::read(out)?
        } else {
            let bin = std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into());
            let mut altered = data.clone();
            altered["lineage"][0]["alternatives"][0]["at_ns"] = json!(1);
            let invalid = repro.with_file_name("wrong-time.json");
            fs::write(&invalid, serde_json::to_vec(&altered)?)?;
            let rejected = Command::new(&bin)
                .args(["minimize", "-j1", "--max-trials", "1"])
                .arg(invalid)
                .output()?;
            assert!(!rejected.status.success());
            assert!(String::from_utf8_lossy(&rejected.stderr).contains("before minimization"));
            let output = Command::new(&bin)
                .args(["replay-repro", "--json"])
                .arg(&repro)
                .output()?;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            // Verify reproducer resilience when the mounted binary is rebuilt
            // or deleted (`cargo clean`), and fail-closed rejection when both
            // the original binary and the frozen copy are gone.
            if let Some(copy_path) = &ephemeral_bin {
                let mounts = data["node_inputs"][0]["source_mounts"]
                    .as_array()
                    .expect("frozen source_mounts recorded in repro.json");
                assert!(
                    mounts.iter().any(|m| m["target"] == "/.falsim-test"),
                    "expected /.falsim-test in source_mounts: {mounts:?}"
                );
                // 1. Rebuild (different bytes at original path): reproduces from frozen copy.
                fs::write(copy_path, b"rebuilt-different-binary")?;
                let rebuilt = Command::new(&bin)
                    .args(["replay-repro", "--json"])
                    .arg(&repro)
                    .output()?;
                assert!(
                    rebuilt.status.success(),
                    "replay-repro after rebuild failed: {}",
                    String::from_utf8_lossy(&rebuilt.stderr)
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&rebuilt.stdout)?["reproduced"],
                    true
                );

                // 2. Rebuilt + frozen copy missing: MUST fail closed (never "reproduced": false).
                let mut unpinned = data.clone();
                for node in unpinned["node_inputs"].as_array_mut().unwrap() {
                    if let Some(arr) = node["source_mounts"].as_array_mut() {
                        for m in arr {
                            m["pinned_path"] =
                                json!(temp.path().join("missing-frozen-copy").display().to_string());
                        }
                    }
                }
                let unpinned_path = repro.with_file_name("unpinned.json");
                fs::write(&unpinned_path, serde_json::to_vec(&unpinned)?)?;
                let changed_err = Command::new(&bin)
                    .args(["replay-repro", "--json"])
                    .arg(&unpinned_path)
                    .output()?;
                assert!(!changed_err.status.success());
                let changed_stderr = String::from_utf8_lossy(&changed_err.stderr);
                assert!(
                    changed_stderr.contains("changed since export"),
                    "expected fail-closed changed error, got: {changed_stderr}"
                );

                // 3. Deleted (`cargo clean`): reproduces from frozen copy.
                fs::remove_file(copy_path)?;
                let deleted = Command::new(&bin)
                    .args(["replay-repro", "--json"])
                    .arg(&repro)
                    .output()?;
                assert!(
                    deleted.status.success(),
                    "replay-repro after binary removal failed: {}",
                    String::from_utf8_lossy(&deleted.stderr)
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&deleted.stdout)?["reproduced"],
                    true
                );

                // 4. Deleted + frozen copy missing: MUST fail closed.
                let removed_err = Command::new(&bin)
                    .args(["replay-repro", "--json"])
                    .arg(&unpinned_path)
                    .output()?;
                assert!(!removed_err.status.success());
                let removed_stderr = String::from_utf8_lossy(&removed_err.stderr);
                assert!(
                    removed_stderr.contains("was removed since export"),
                    "expected fail-closed removed error, got: {removed_stderr}"
                );
            }
            output.stdout
        };
        assert_eq!(
            serde_json::from_slice::<Value>(&result)?["reproduced"],
            true
        );
    }
    Ok(())
}
