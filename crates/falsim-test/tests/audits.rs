//! Run with cargo test -p falsim-test --test audits -- --ignored --nocapture --test-threads=1.
use falsim_test::{
    Explore, Result, Suite, sdk,
    sim::{self, AuditVariant, Observation},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

const LIVE: &str = "/tmp/live";
const DEAD: &str = "/tmp/dead";

#[derive(Serialize, Deserialize)]
enum Op {
    Noise,
    Cleanup,
    Read,
}

fn read_live() -> std::io::Result<Option<Vec<u8>>> {
    match fs::read(LIVE) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn check_signals() -> Result<()> {
    let history = sim::call("signals", json!({}))?.to_string();
    assert!(history.contains("audit-start"));
    assert!(!history.contains("child-only-signal"));
    Ok(())
}

// Keep the cluster floor close to the peer while the driver runs ahead.
#[test]
#[ignore = "service entry point in the guest"]
fn ticking_peer() {
    if std::env::var_os("TICKING_PEER").is_some() {
        loop {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn campaign() -> Suite {
    let mode = std::env::var("AUDIT_CASE").unwrap_or_else(|_| "healthy".into());
    if mode == "restart" {
        let spec = serde_json::from_value(json!({
            "name":"restart",
            "network":{"latency_us":10,"links":[
                {"from":"peer","to":"reader","latency_ms":10000},
                {"from":"reader","to":"peer","latency_ms":10000}
            ]},
            "nodes":[
                {"name":"reader","command":[],"env":["AUDIT_CASE=restart"]},
                {"name":"peer","env":["TICKING_PEER=1"],"entrypoint":["/.falsim-test"],
                 "command":["--exact","ticking_peer","--ignored","--nocapture","--test-threads=1"]}
            ]
        }))
        .expect("restart workload");
        return Suite::new(spec)
            .test_node("reader")
            .runtime_dir("tests/fixtures")
            .explore(Explore::new(1).from_checkpoint());
    }
    let spec = serde_json::from_value(json!({"name":"compare",
        "faults":[{"after_signal":"audit-start", "at_ms":60,"kind":"crash","node":"peer"}],
        "nodes":[
        {"name":"peer", "command":["/falsim/tools/bin/sleep","30"]},
        {"name":"reader","command":[],"env":[format!("AUDIT_CASE={mode}")]}
    ]}))
    .expect("audit workload");
    Suite::new(spec).test_node("reader").seed(36).explore(
        Explore::new(1)
            .operations()
            .minimize(
                if matches!(mode.as_str(), "defect" | "assertion" | "panicked" | "mixed") {
                    48
                } else {
                    1
                },
            )
            .check_coverage(|report| {
                assert!(!report.probes.iter().any(|p| p.contains("audit-only")));
                assert!(report.probes.iter().any(|p| p.contains("parent-continued")));
                Ok(())
            }),
    )
}

#[falsim_test::test(campaign())]
#[ignore = "requires guest images and virtualization"]
fn compare_cleanup() -> Result<()> {
    use Op::*;
    let mode = std::env::var("AUDIT_CASE")?;
    if mode == "restart" {
        let boot = sim::call("status", json!({}))?["nodes"][0]["boot_count"]
            .as_u64()
            .unwrap();
        if boot == 1 {
            sim::checkpoint()?;
            std::thread::sleep(Duration::from_secs(5));
        }
        let result = sim::audit("read", || Ok(Observation::new("sample", boot)))?;
        assert_eq!(result.value, boot);
        if boot == 1 {
            sim::call("restart", json!({"node":"reader"}))?;
            anyhow::bail!("old driver resumed");
        }
        sdk::always!(false, "restarted-reader");
        return Ok(());
    }
    let mut model = Vec::new();
    for op in sim::operations(&[vec![7, 42, 9]])? {
        if op == 42 {
            fs::write(LIVE, [0, 42, 255])?;
        } else {
            fs::write("/tmp/noise", [op])?;
        }
        model.push(op);
    }
    if mode == "healthy" {
        let pressure = sim::audit("console", || {
            sim::call("pause", json!({"node":"peer"}))?;
            let chunk = "x".repeat(8192);
            for _ in 0..128 {
                if let Err(error) = sim::call("send-input", json!({"node":"peer","data":chunk})) {
                    assert!(error.to_string().contains("input buffer full"), "{error:#}");
                    sim::call("resume", json!({"node":"peer"}))?;
                    return Ok(Observation::new("recovered", true));
                }
            }
            anyhow::bail!("paused peer kept accepting input")
        })?;
        assert!(pressure.value);
    }
    if mode == "invalid" {
        let duplicate = json!({"name":"read","operations":[],"timeout_ms":1000});
        let bad = json!({"observation":"lookup","variants":[duplicate,duplicate]});
        assert!(sim::call("audit", bad.clone()).is_err());
        assert!(sim::call("audit", bad).is_err());
        sdk::probe!("parent-continued");
        return Ok(());
    }
    if mode == "combined" {
        sim::arm_response("peer", "unmatched", json!({}))?;
    }
    let original = model.clone();
    let live = read_live()?;
    fs::write(DEAD, b"garbage")?;
    sim::signal("audit-start", json!({}))?;
    let start = Instant::now();
    let programs = [
        AuditVariant::new("immediate", vec![Noise, Read, Noise]),
        AuditVariant::new("after-cleanup", vec![Noise, Cleanup, Noise, Read, Noise])
            .timeout_ms(if mode == "timeout" { 50 } else { 5000 }),
    ];
    let results = sim::audit_map("live-bytes", &programs, |name, ops| {
        assert_eq!(model, original);
        model.clear();
        assert!(Path::new(DEAD).exists());
        assert_eq!(sim::call("status", json!({}))?["nodes"][0]["paused"], false);
        check_signals()?;
        sim::signal("child-only-signal", json!({}))?;
        sdk::probe!("audit-only");
        // Guest validation errors can be handled by the callback.
        let invalid = sim::call("stall-disk", json!({"node":"peer","duration_ms":1})).unwrap_err();
        assert!(invalid.to_string().contains("virtual disk"), "{invalid:#}");
        sim::call("pause", json!({"node":"peer"}))?;
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(sim::call("status", json!({}))?["nodes"][0]["crashed"], true);
        let mut collected = false;
        for op in ops {
            match op {
                Noise => fs::write("/tmp/audit-noise", b"x")?,
                Cleanup => {
                    fs::remove_file(DEAD)?;
                    collected = !Path::new(DEAD).exists();
                    if mode == "defect" && live.is_some() {
                        fs::remove_file(LIVE)?;
                    }
                }
                Read => {
                    if name == "after-cleanup" {
                        if mode == "mixed" {
                            sdk::always!(false, "sanity");
                            anyhow::ensure!(collected, "missing fixture");
                            anyhow::bail!("lost committed value");
                        }
                        if mode == "assertion" {
                            sdk::always!(false, "sanity");
                            if !collected {
                                sdk::always!(false, "missing-fixture");
                            }
                        }
                        if mode == "panicked" && !collected {
                            panic!("missing fixture");
                        }
                        anyhow::ensure!(collected, "collector skipped");
                        match mode.as_str() {
                            "error" | "combined" => anyhow::bail!("reader failed"),
                            "arm" => {
                                sim::arm_response("peer", "unmatched", json!({}))?;
                            }
                            "missing" => std::process::exit(0),
                            "panicked" => panic!("audit panic"),
                            "assertion" => {
                                sdk::always!(false, "child-assertion");
                            }
                            _ => {}
                        }
                    }
                    return Ok(Observation::new(
                        if collected {
                            "collected-and-read"
                        } else {
                            "read"
                        },
                        read_live()?,
                    ));
                }
            }
        }
        anyhow::bail!("read skipped")
    });
    // Destructive work and the two guest sleeps are absent in the parent.
    assert!(start.elapsed() < Duration::from_millis(100));
    assert_eq!(model, original);
    assert!(Path::new(DEAD).exists());
    assert!(!Path::new("/tmp/audit-noise").exists());
    assert_eq!(read_live()?, live);
    assert_eq!(sim::call("status", json!({}))?["nodes"][0]["paused"], false);
    check_signals()?;
    // Both children consumed the scheduled crash. It is still pending here.
    assert_eq!(
        sim::call("status", json!({}))?["nodes"][0]["crashed"],
        false
    );
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(sim::call("status", json!({}))?["nodes"][0]["crashed"], true);
    sdk::probe!("parent-continued");
    if !matches!(mode.as_str(), "healthy" | "defect") {
        // Swallowing a callback error must still fail the branch.
        assert!(results.is_err());
        return Ok(());
    }
    let observations = results?;
    assert_eq!(observations[0].evidence, "read");
    assert_eq!(observations[1].evidence, "collected-and-read");
    assert_eq!(observations[0].value, live);
    sdk::always!(
        observations[0].value == observations[1].value,
        "cleanup-preserves-live-bytes"
    );
    fs::write(LIVE, b"next write")?;
    Ok(())
}

#[falsim_test::test(Suite::default().explore(Explore::new(2)))]
#[ignore = "requires guest images and virtualization"]
async fn single_and_alternatives() -> Result<()> {
    fs::write(LIVE, b"original")?;
    let random = || -> Result<[u8; 16]> {
        use std::io::Read;
        let mut bytes = [0; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        Ok(bytes)
    };
    let sample = sim::audit("random", || Ok(Observation::new("sampled", random()?)))?;
    assert_eq!(sample.value, random()?);
    let proof = sdk::sim::SimClient::default().audit("read", || {
        Ok(json!({"evidence":"read","value":fs::read(LIVE)?}))
    })?;
    assert_eq!(proof["value"], json!(b"original"));
    let first = sim::audit("unlink", || {
        fs::remove_file(LIVE)?;
        Ok(Observation::new("unlinked", Path::new(LIVE).exists()))
    })?;
    assert!(!first.value);
    let choice = sim::explore_alternatives_async(&[1, 2]).await?;
    let result = sim::audit_async("overwrite", async || {
        fs::write(LIVE, [choice])?;
        Ok(Observation::new("overwritten", fs::read(LIVE)?))
    })
    .await?;
    assert_eq!(result.value, [choice]);
    assert_eq!(fs::read(LIVE)?, b"original");
    Ok(())
}

#[test]
#[ignore = "requires guest images and virtualization"]
fn verify_audits() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let cases = [
        ("defect", "cleanup-preserves-live-bytes"),
        ("error", "reader failed"),
        ("combined", "reader failed"),
        ("arm", "never matched"),
        ("timeout", "virtual timeout"),
        ("missing", "driver stopped without returning"),
        ("panicked", "audit callback panicked"),
        ("assertion", "child-assertion"),
        ("mixed", "lost committed value"),
        ("invalid", "distinct"),
        ("restart", "restarted-reader"),
    ];
    let exe = std::env::current_exe()?;
    let workers = if std::env::var_os("FALSIM_BACKEND").is_some() {
        1
    } else {
        std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(4)
            .min(cases.len())
    };
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let exe = &exe;
            let root_tmp = temp.path();
            let next = &next;
            handles.push(scope.spawn(move || -> Result<()> {
                loop {
                    let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&(case, reason)) = cases.get(idx) else {
                        break;
                    };
                    verify_audit_case(exe, root_tmp, case, reason)?;
                }
                Ok(())
            }));
        }
        for handle in handles {
            match handle.join() {
                Ok(res) => res?,
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        Ok(())
    })
}

fn verify_audit_case(exe: &Path, root_tmp: &Path, case: &str, reason: &str) -> Result<()> {
    let case_dir = root_tmp.join(case);
    fs::create_dir_all(&case_dir)?;
    let output = Command::new(exe)
        .args(["--exact", "compare_cleanup", "--ignored", "--nocapture"])
        .env("AUDIT_CASE", case)
        .env("TMPDIR", &case_dir)
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(!output.status.success(), "{case}: {stderr}");
    let path = stderr
        .lines()
        .find_map(|s| s.strip_prefix("Falsim report: "))
        .unwrap_or_else(|| panic!("{case}: {stderr}"));
    let report: Value = serde_json::from_slice(&fs::read(path)?)?;
    assert_eq!(report["failed"], 1, "{case}: {stderr}");
    let outcome = &report["outcomes"][0];
    assert!(
        outcome["failure_reasons"].to_string().contains(reason),
        "{case}: {stderr}"
    );
    if case == "restart" {
        assert_eq!(
            outcome["failure_reasons"].as_array().unwrap().len(),
            1,
            "{stderr}"
        );
        let calls = &outcome["lineage"][0]["audits"];
        assert_eq!(calls[0]["variants"][0]["result"]["value"], 1);
        assert_eq!(calls[1]["variants"][0]["result"]["value"], 2);
        assert!(
            calls[1]["at_ns"].as_u64().unwrap() < calls[0]["at_ns"].as_u64().unwrap(),
            "{calls}"
        );
        assert_eq!(
            report["failure_groups"][0]["verification"]["status"], "verified",
            "{stderr}"
        );
        return Ok(());
    }
    assert!(!report["probes"].to_string().contains("audit-only"));
    assert!(report["probes"].to_string().contains("parent-continued"));
    assert_eq!(
        outcome["max_probes"]["__falsim_test/falsim-test/audits::compare_cleanup/completed"],
        1
    );
    let original = &outcome["lineage"][0];
    assert_eq!(original["operations"], json!([7, 42, 9]));
    if case == "invalid" {
        let calls = original["audits"].as_array().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0]["rejection"].as_str().unwrap().contains("distinct"));
        assert_eq!(
            report["failure_groups"][0]["verification"]["status"], "verified",
            "{stderr}"
        );
        return Ok(());
    }
    if case == "combined" {
        assert_eq!(
            report["failure_groups"][0]["verification"]["status"], "verified",
            "{stderr}"
        );
        assert!(
            outcome["failure_reasons"][0]
                .as_str()
                .unwrap()
                .contains("never matched")
        );
    }
    if matches!(case, "assertion" | "panicked" | "mixed") {
        let failed =
            &report["minimized_failure"]["outcome"]["lineage"][0]["audits"][0]["variants"][1];
        assert!(
            failed["error"].as_str().is_some_and(|e| match case {
                "panicked" => e.contains("audit panic"),
                "mixed" => e.contains("sanity") && e.contains("lost committed value"),
                _ =>
                    e.contains("reader")
                        && e.contains("sanity")
                        && e.contains("child-assertion"),
            }),
            "{failed}"
        );
        assert!(
            failed["operations"]
                .as_array()
                .unwrap()
                .contains(&json!("Cleanup"))
        );
    }
    let variants = &original["audits"][0]["variants"];
    assert_eq!(variants[0]["operations"], json!(["Noise", "Read", "Noise"]));
    assert!(variants[0]["elapsed_ns"].as_u64().unwrap() >= 100_000_000);
    assert!(variants[0]["steps"].as_u64().unwrap() > 0);
    if case != "defect" {
        assert!(variants[1]["result"].is_null());
        assert!(variants[1]["error"].as_str().unwrap().contains(reason));
        return Ok(());
    }
    assert_eq!(
        report["failure_groups"][0]["verification"]["status"], "verified",
        "{stderr}"
    );
    let repro = Path::new(path).with_file_name("repro.json");
    let mut data: Value = serde_json::from_slice(&fs::read(&repro)?)?;
    let root = &data["lineage"][0];
    assert_eq!(root["operations"], json!([42]));
    let audit = &root["audits"][0];
    assert_eq!(audit["observation"], "live-bytes");
    let reduced = audit["variants"].as_array().unwrap();
    assert_eq!(reduced.len(), 2);
    assert_eq!(reduced[0]["name"], "immediate");
    assert_eq!(reduced[0]["operations"], json!(["Read"]));
    assert_eq!(
        reduced[0]["result"],
        json!({"evidence":"read","value":[0,42,255]})
    );
    assert_eq!(reduced[1]["name"], "after-cleanup");
    assert_eq!(reduced[1]["operations"], json!(["Cleanup", "Read"]));
    assert_eq!(
        reduced[1]["result"],
        json!({"evidence":"collected-and-read","value":null})
    );
    if stderr.contains("hotbed falsim replay-repro") {
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        };
        let out = case_dir.join("replay.json");
        assert!(
            Command::new("hotbed")
                .args(["falsim", "replay-repro", "--arch", arch, "--spec"])
                .arg(&repro)
                .arg("--report-out")
                .arg(&out)
                .status()?
                .success()
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(out)?)?["reproduced"],
            true
        );
    } else {
        let replay = |file: &Path| {
            Command::new(std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into()))
                .args(["replay-repro", "--json"])
                .arg(file)
                .output()
        };
        let out = replay(&repro)?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let replayed: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(replayed["reproduced"], true);
        assert!(replayed["failure_reasons"].to_string().contains(reason));
        let forged = repro.with_file_name("forged-rejection.json");
        let mut fake = data.clone();
        let call = &mut fake["lineage"][0]["audits"][0];
        call["observation"] = json!("rejected");
        call["rejection"] = json!("invalid audit: unexpected audit");
        call["variants"] = json!([]);
        fake["failure_reasons"] = json!(["invalid audit: unexpected audit"]);
        fs::write(&forged, serde_json::to_vec(&fake)?)?;
        let rejected = replay(&forged)?;
        assert!(!rejected.status.success());
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("cannot replay a rejection")
        );
        let altered_time = repro.with_file_name("wrong-time.json");
        let mut wrong = data.clone();
        let at = &mut wrong["lineage"][0]["audits"][0]["at_ns"];
        *at = json!(at.as_u64().unwrap() + 1);
        fs::write(&altered_time, serde_json::to_vec(&wrong)?)?;
        let rejected = replay(&altered_time)?;
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("audit evidence differs"));
        let altered_steps = repro.with_file_name("wrong-steps.json");
        let mut wrong = data.clone();
        let steps = &mut wrong["lineage"][0]["audits"][0]["variants"][0]["steps"];
        *steps = json!(steps.as_u64().unwrap() + 1);
        fs::write(&altered_steps, serde_json::to_vec(&wrong)?)?;
        let rejected =
            Command::new(std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into()))
                .args(["minimize", "-j1", "--max-trials", "1"])
                .arg(&altered_steps)
                .output()?;
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("before minimization"));
        // Removing cleanup invalidates this witness even if the driver
        // catches the callback error and finishes normally.
        data["lineage"][0]["audits"][0]["variants"][1]["operations"] = json!(["Read"]);
        let altered = repro.with_file_name("skipped-cleanup.json");
        fs::write(&altered, serde_json::to_vec(&data)?)?;
        let rejected = replay(&altered)?;
        assert!(!rejected.status.success());
        let error = String::from_utf8_lossy(&rejected.stderr);
        assert!(error.contains("audit evidence differs"), "{error}");
    }
    Ok(())
}
