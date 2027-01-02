//! End-to-end gRPC and CLI tests for exploration efficiency, minimization,
//! warm-root caching, nemesis quiesce, interactive disk faults, disk power-loss
//! forensics, and guest scheduler fuzzing (`sched_fuzz_ppm`).

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use common::{
    GrpcClient, TempDir, ensure_replay_ok, falsim_bin, find_c_compiler, repo_root,
    require_kvm_and_guest, run_cmd,
};
use falsim_core::cluster_grpc::proto;
use serde_json::{Value, json};

#[tokio::test]
async fn warm_until_signal_and_systematic_failure_abort() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("explore-eff");
    let home_str = tmp.path().to_string_lossy().into_owned();
    let bin = falsim_bin();

    // 1. Passing cluster warmed via warm_until_signal="ready".
    let mut client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &home_str)])
        .await
        .expect("start grpc");
    let report = client
        .explore(json!({
            "name": "sig-warm-pass",
            "mem_mib": 128,
            "cores": 1,
            "max_virtual_ms": 2000,
            "stop_when": "driver",
            "seed": 7,
            "epoch": 1_700_000_000,
            "nodes": [{
                "name": "driver",
                "ip": "10.0.0.1",
                "role": "driver",
                "command": [
                    "/bin/sh",
                    "-c",
                    "sleep 0.1 && wget -qO- http://falsim/signal/ready >/dev/null && sleep 0.1"
                ]
            }],
            "mode": "flat",
            "branches": 4,
            "jobs": 2,
            "warm_until_signal": "ready",
            "quiesce_ms": 200,
            "warm_cache": true,
        }))
        .await
        .expect("explore warm pass");
    assert_eq!(report["warm_until_signal"], "ready", "{report}");
    assert!(report["warm_ms"].as_u64().unwrap_or(0) > 0, "{report}");
    assert_eq!(report["passed"], 4, "{report}");
    assert_eq!(report["failed"], 0, "{report}");
    assert!(report["aborted_reason"].is_null(), "{report}");
    client.close().await.expect("close");

    // 2. Systematic failing harness aborts early, skips minimization, and records a replayable failure.
    let mut client2 = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &home_str)])
        .await
        .expect("start grpc 2");
    let fail_report = client2
        .explore(json!({
            "name": "sig-warm-sysfail",
            "mem_mib": 128,
            "cores": 1,
            "max_virtual_ms": 2000,
            "stop_when": "driver",
            "seed": 7,
            "epoch": 1_700_000_000,
            "nodes": [{
                "name": "driver",
                "ip": "10.0.0.1",
                "role": "driver",
                "command": [
                    "/bin/sh",
                    "-c",
                    "sleep 0.1 && wget -qO- http://falsim/signal/ready >/dev/null && sleep 0.1 && exit 2"
                ]
            }],
            "mode": "flat",
            "branches": 24,
            "jobs": 2,
            "warm_until_signal": "ready",
            "all": true,
            "record_failure": true,
            "minimize": true,
            "abort_on_systematic_failure": true,
        }))
        .await
        .expect("explore sysfail");
    let total = fail_report["total_branches"].as_u64().unwrap_or(0);
    assert!(
        (10..24).contains(&total),
        "expected early abort: {fail_report}"
    );
    assert!(
        fail_report["aborted_reason"]
            .as_str()
            .unwrap_or("")
            .contains("systematic failure"),
        "{fail_report}"
    );
    assert!(fail_report["minimized_failure"].is_null(), "{fail_report}");
    let rec_id = fail_report["recorded_run_id"]
        .as_str()
        .expect("recorded_run_id");
    client2.close().await.expect("close 2");

    run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home_str)
            .current_dir(tmp.path())
            .args(["replay", rec_id, "--machine", "every"]),
    );
}

#[tokio::test]
async fn nemesis_minimize_materializes_faults_and_records_keyframes() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("explore-mindup");
    let home_str = tmp.path().to_string_lossy().into_owned();
    let mut client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &home_str)])
        .await
        .expect("start grpc");

    let report = client
        .explore(json!({
            "name": "mindup-e2e",
            "mem_mib": 128,
            "cores": 1,
            "stop_when": "driver",
            "max_virtual_ms": 2500,
            "seed": 11,
            "epoch": 1_700_000_000,
            "nemesis": {
                "tick_ms": 100,
                "partition_prob_ppm": 500_000,
                "heal_prob_ppm": 0,
                "crash_prob_ppm": 500_000,
                "restart_prob_ppm": 0,
                "max_crashed": 1,
                "protect_nodes": ["drv"],
            },
            "nodes": [
                {"name": "n0", "ip": "10.0.0.1", "role": "service", "command": ["/bin/sh", "-c", "sleep 10"]},
                {"name": "n1", "ip": "10.0.0.2", "role": "service", "command": ["/bin/sh", "-c", "sleep 10"]},
                {"name": "drv", "ip": "10.0.0.3", "role": "driver", "command": ["/bin/sh", "-c", "sleep 1.2 && ping -c 1 -W 1 10.0.0.1 && ping -c 1 -W 1 10.0.0.2"]},
            ],
            "mode": "flat",
            "branches": 4,
            "warm_ms": 200,
            "warm_cache": false,
            "sample_ms": 100,
            "nemesis_enabled": true,
            "jobs": 2,
            "minimize": true,
            "record_failure": true,
        }))
        .await
        .expect("explore mindup");

    assert!(report["failed"].as_u64().unwrap_or(0) >= 1, "{report}");
    assert!(
        report["avg_branch_ms"].as_f64().unwrap_or(0.0) > 0.0,
        "{report}"
    );

    let groups = report["failure_groups"].as_array().expect("failure_groups");
    assert!(!groups.is_empty(), "{report}");
    let rec_id = report["recorded_run_id"].as_str().expect("recorded_run_id");
    assert_eq!(groups[0]["recorded_run_id"], rec_id);

    let mf = &report["minimized_failure"];
    assert!(mf.is_object(), "{report}");
    assert!(
        mf["nemesis_materialized_faults"].as_u64().unwrap_or(0) > 0,
        "{mf}"
    );
    let min_lineage = mf["outcome"]["lineage"].as_array().expect("min_lineage");
    assert_eq!(min_lineage.len(), 1);
    assert_eq!(min_lineage[0]["nemesis"], false, "{min_lineage:?}");
    let concrete_count = min_lineage[0]["faults"].as_array().map_or(0, Vec::len)
        + min_lineage[0]["delayed_faults"]
            .as_array()
            .map_or(0, Vec::len);
    assert!((1..=2).contains(&concrete_count), "{min_lineage:?}");

    let rep = client
        .replay(Some(rec_id), Some("every"))
        .await
        .expect("replay");
    ensure_replay_ok(&rep, "mindup replay");
    assert_eq!(
        groups[0]["verification"],
        json!({"status": "verified", "keyframes_compared": rep["keyframes_compared"]})
    );
    for skipped in &groups[1..] {
        assert_eq!(skipped["verification"]["status"], "unverified");
    }
    assert!(
        rep["keyframes_compared"].as_u64().unwrap_or(0) >= 1,
        "{rep}"
    );
    client.close().await.expect("close");
}

#[tokio::test]
async fn warm_cache_matches_cold_boot_end_to_end() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("explore-warm-cache");
    let images_home = tmp.path().join("images");
    let images_str = images_home.to_string_lossy().into_owned();
    let entry_file = tmp.path().join("campaign.rs");
    fs::write(&entry_file, "").expect("touch entry file");

    let mut client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &images_str)])
        .await
        .expect("start grpc");

    let base_req = |warm_cache: bool, jobs: u32| {
        json!({
            "name": "warm-cache-e2e",
            "entry_point": "campaign.rs",
            "mem_mib": 128,
            "cores": 1,
            "stop_when": "driver",
            "max_virtual_ms": 2000,
            "seed": 42,
            "epoch": 1_700_000_000,
            "nodes": [
                {"name": "srv", "ip": "10.0.0.1", "role": "service", "command": ["/bin/sh", "-c", "sleep 2"]},
                {"name": "drv", "ip": "10.0.0.2", "role": "driver", "command": ["/bin/sh", "-c", "sleep 0.2; echo drv-done"]},
            ],
            "mode": "guided",
            "branches": 4,
            "warm_ms": 100,
            "warm_cache": warm_cache,
            "sample_ms": 50,
            "jobs": jobs,
        })
    };

    let warm_count = || -> i64 {
        let falsim_dir = tmp.path().join(".falsim");
        if !falsim_dir.is_dir() {
            return 0;
        }
        let dbs: Vec<PathBuf> = fs::read_dir(&falsim_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("campaign.rs-"))
            .map(|e| e.path().join("falsim.sqlite"))
            .filter(|p| p.is_file())
            .collect();
        if dbs.is_empty() {
            return 0;
        }
        assert_eq!(dbs.len(), 1);
        let conn = rusqlite::Connection::open(&dbs[0]).expect("open sqlite");
        conn.query_row("SELECT count(*) FROM warm_roots", [], |r| r.get(0))
            .expect("query warm_roots")
    };

    let cold = client
        .explore(base_req(false, 1))
        .await
        .expect("cold explore");
    assert!(!cold["warm_cache_hit"].as_bool().unwrap_or(false));
    assert_eq!(warm_count(), 0);

    let populate = client
        .explore(base_req(true, 1))
        .await
        .expect("populate explore");
    assert!(!populate["warm_cache_hit"].as_bool().unwrap_or(false));
    assert_eq!(warm_count(), 1);

    let entry_dir = fs::read_dir(tmp.path().join(".falsim"))
        .unwrap()
        .filter_map(|e| e.ok())
        .find(|e| e.file_name().to_string_lossy().starts_with("campaign.rs-"))
        .expect("entry store dir")
        .path();
    let has_pack = fs::read_dir(entry_dir.join("chunks"))
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("pack"));
    assert!(has_pack, "expected .pack in chunks/");
    let unexpected_dirs = fs::read_dir(&entry_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.path().is_dir() && e.file_name() != "chunks");
    assert!(!unexpected_dirs);

    let cached = client
        .explore(base_req(true, 1))
        .await
        .expect("cached explore");
    assert_eq!(cached["warm_cache_hit"], true, "{cached}");

    let cached_multi = client
        .explore(base_req(true, 2))
        .await
        .expect("cached multi explore");
    assert_eq!(cached_multi["warm_cache_hit"], true, "{cached_multi}");
    client.close().await.expect("close");

    assert_eq!(warm_count(), 1);
    let mut entry_names: Vec<String> = fs::read_dir(&entry_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    entry_names.sort();
    assert_eq!(entry_names, vec!["chunks", "falsim.sqlite"]);

    for (label, rep) in [
        ("cold", &cold),
        ("populate", &populate),
        ("cached", &cached),
        ("cached_multi", &cached_multi),
    ] {
        assert_eq!(rep["errors"].as_u64().unwrap_or(0), 0, "{label}: {rep}");
        assert_eq!(rep["failed"], 0, "{label}: {rep}");
        assert_eq!(rep["passed"], 4, "{label}: {rep}");
    }

    fn lineages(r: &Value) -> Vec<&Value> {
        r["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| &o["lineage"])
            .collect()
    }
    assert_eq!(lineages(&cold), lineages(&populate));
    assert_eq!(lineages(&cold), lineages(&cached));

    for key in [
        "total_branches",
        "passed",
        "failed",
        "features",
        "points",
        "corpus_size",
        "switch_features",
        "syscall_features",
    ] {
        assert_eq!(
            cold[key], populate[key],
            "cold vs populate mismatch on {key}"
        );
        assert_eq!(cold[key], cached[key], "cold vs cached mismatch on {key}");
    }
}

#[tokio::test]
async fn quiesce_heals_restarts_and_replays_bit_for_bit() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("quiesce");
    let home_str = tmp.path().to_string_lossy().into_owned();
    let mut client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &home_str)])
        .await
        .expect("start grpc");

    // 1. Quiesce heals asymmetric partitions and restarts crashed nodes before driver checks.
    let report = client
        .explore(json!({
            "name": "quiesce-e2e",
            "mem_mib": 128,
            "cores": 1,
            "stop_when": "driver",
            "max_virtual_ms": 2500,
            "seed": 7,
            "epoch": 1_700_000_000,
            "nemesis": {
                "tick_ms": 50,
                "partition_prob_ppm": 0,
                "asymmetric_partition_prob_ppm": 500_000,
                "heal_prob_ppm": 0,
                "crash_prob_ppm": 500_000,
                "restart_prob_ppm": 0,
                "max_crashed": 1,
                "clock_step_prob_ppm": 500_000,
                "max_clock_step_ms": 100,
                "clock_drift_prob_ppm": 500_000,
                "max_clock_drift_ppm": 1_500,
                "protect_nodes": ["drv"],
            },
            "nodes": [
                {"name": "n0", "ip": "10.0.0.1", "role": "service", "command": ["/bin/sh", "-c", "sleep 10"]},
                {"name": "n1", "ip": "10.0.0.2", "role": "service", "command": ["/bin/sh", "-c", "sleep 10"]},
                {"name": "drv", "ip": "10.0.0.3", "role": "driver", "command": ["/bin/sh", "-c", "sleep 1.8 && ping -c 1 -W 1 10.0.0.1 && ping -c 1 -W 1 10.0.0.2"]},
            ],
            "mode": "guided",
            "branches": 4,
            "warm_ms": 200,
            "quiesce_ms": 1000,
            "warm_cache": false,
            "sample_ms": 100,
            "nemesis_enabled": true,
            "jobs": 2,
        }))
        .await
        .expect("explore quiesce");
    assert_eq!(report["quiesce_ms"], 1000, "{report}");
    assert_eq!(report["failed"], 0, "{report}");
    assert_eq!(report["passed"], 4, "{report}");

    // 2. Recorded failure spanning the quiesce transition replays bit-for-bit.
    let fail_report = client
        .explore(json!({
            "name": "quiesce-replay-e2e",
            "mem_mib": 128,
            "cores": 1,
            "stop_when": "driver",
            "max_virtual_ms": 2000,
            "seed": 9,
            "epoch": 1_700_000_000,
            "nemesis": {
                "tick_ms": 50,
                "partition_prob_ppm": 500_000,
                "heal_prob_ppm": 0,
                "crash_prob_ppm": 500_000,
                "restart_prob_ppm": 0,
                "max_crashed": 1,
                "protect_nodes": ["drv"],
            },
            "nodes": [
                {"name": "n0", "ip": "10.0.0.1", "role": "service", "command": ["/bin/sh", "-c", "sleep 10"]},
                {"name": "drv", "ip": "10.0.0.2", "role": "driver", "command": ["/bin/sh", "-c", "sleep 1.5 && exit 1"]},
            ],
            "mode": "flat",
            "branches": 2,
            "warm_ms": 200,
            "quiesce_ms": 800,
            "warm_cache": false,
            "sample_ms": 100,
            "nemesis_enabled": true,
            "record_failure": true,
            "jobs": 1,
        }))
        .await
        .expect("explore quiesce fail");
    let rec_id = fail_report["recorded_run_id"]
        .as_str()
        .expect("recorded_run_id");
    let rep = client
        .replay(Some(rec_id), Some("every"))
        .await
        .expect("replay quiesce");
    ensure_replay_ok(&rep, "quiesce replay");
    assert!(
        rep["keyframes_compared"].as_u64().unwrap_or(0) >= 1,
        "{rep}"
    );
    client.close().await.expect("close");
}

#[tokio::test]
async fn interactive_disk_faults_power_loss_forensics_and_logs_cli() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("disk-faults");
    let home_str = tmp.path().to_string_lossy().into_owned();
    let bin = falsim_bin();
    let script =
        fs::read_to_string(repo_root().join("crates/falsim-core/tests/fixtures/disk_stall_srv.sh"))
            .expect("read disk_stall_srv.sh");

    // 1. Interactive StallDisk and SetDiskError over gRPC + exact replay.
    let mut client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &home_str)])
        .await
        .expect("start grpc");
    client
        .start(json!({
            "name": "disk-stall-e2e",
            "mem_mib": 128,
            "cores": 1,
            "stop_when": "driver",
            "max_virtual_ms": 4000,
            "seed": 29,
            "epoch": 1_700_000_000,
            "nodes": [
                {
                    "name": "srv",
                    "ip": "10.0.0.1",
                    "role": "driver",
                    "disk_mib": 32,
                    "disk_mount": "/data",
                    "command": ["/bin/sh", "-c", script],
                },
                {
                    "name": "peer",
                    "ip": "10.0.0.2",
                    "role": "service",
                    "command": ["/bin/sh", "-c", "sleep 5"],
                }
            ]
        }))
        .await
        .expect("start disk stall");
    client.advance_ms(150).await.expect("advance 1");
    client.stall_disk("srv", 300).await.expect("stall disk");
    client.advance_ms(400).await.expect("advance 2");
    client
        .set_disk_error("srv", 1_000_000, 300)
        .await
        .expect("set disk error");
    client.advance_ms(1500).await.expect("advance 3");
    let summary = client.finish(None).await.expect("finish");
    assert_eq!(summary["verdict"], "passed", "{summary}");
    let logs = client.logs("srv").await.expect("logs").lines.join("\n");
    assert!(logs.contains("STALL_BASELINE_OK"), "{logs}");
    assert!(logs.contains("STALL_DONE"), "{logs}");
    assert!(logs.contains("TRANSIENT_EIO_OK"), "{logs}");
    assert!(logs.contains("TRANSIENT_HEALED_OK"), "{logs}");
    let rep = client
        .replay(summary["id"].as_str(), Some("every"))
        .await
        .expect("replay disk stall");
    ensure_replay_ok(&rep, "disk stall replay");
    client.close().await.expect("close");

    // 2. Dirty disk write + crash -> NetEvent::DiskPowerLoss + `falsim net --faults` + `falsim logs --json`.
    let mut client2 = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &home_str)])
        .await
        .expect("start grpc 2");
    client2
        .start(json!({
            "name": "disk-powerloss-e2e",
            "mem_mib": 128,
            "cores": 1,
            "stop_when": "driver",
            "max_virtual_ms": 2000,
            "seed": 5,
            "epoch": 1_700_000_000,
            "nodes": [
                {
                    "name": "svc",
                    "ip": "10.0.0.1",
                    "role": "service",
                    "disk_mib": 4,
                    "disk_mount": "",
                    "command": ["/bin/sh", "-c", "dd if=/dev/zero of=/dev/vda bs=4096 count=8 2>/dev/null || dd if=/dev/zero of=/dev/rwd0 bs=4096 count=8 2>/dev/null; echo svc-dirty-ready; sleep 5"],
                },
                {
                    "name": "drv",
                    "ip": "10.0.0.2",
                    "role": "driver",
                    "command": ["/bin/sh", "-c", "sleep 0.8; echo drv-finished"],
                }
            ]
        }))
        .await
        .expect("start powerloss");
    client2
        .set_disk_faults(proto::SetDiskFaultsRequest {
            node: "svc".into(),
            seed: 0,
            read_latency_us: 0,
            write_latency_us: 0,
            flush_latency_us: 0,
            jitter_us: 0,
            partial_flush_on_crash_ppm: 300_000,
            torn_write_on_crash_ppm: 300_000,
            io_error_ppm: 0,
            arm_after_mount: false,
            fail_writes_only: false,
        })
        .await
        .expect("set disk faults");
    client2.advance_ms(400).await.expect("advance dirty");
    client2.crash("svc").await.expect("crash svc");
    client2.advance_ms(600).await.expect("advance post-crash");
    let summary2 = client2.finish(None).await.expect("finish 2");
    let cluster_id = summary2["id"].as_str().expect("cluster id").to_owned();
    let net_ev = client2.net_events().await.expect("net events");
    let events = net_ev["events"].as_array().expect("events");
    let disk_loss: Vec<&Value> = events
        .iter()
        .filter(|e| e["type"] == "disk_power_loss")
        .collect();
    assert!(
        !disk_loss.is_empty(),
        "expected disk_power_loss: {events:?}"
    );
    let ev0 = disk_loss[0];
    let affected = ev0["dirty_dropped"].as_u64().unwrap_or(0)
        + ev0["partial_flushed"].as_u64().unwrap_or(0)
        + ev0["torn_sectors"].as_u64().unwrap_or(0);
    assert!(affected > 0, "expected non-zero power loss counters: {ev0}");
    client2.close().await.expect("close 2");

    let net_out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home_str)
            .current_dir(tmp.path())
            .args(["net", &cluster_id, "--faults"]),
    );
    assert!(String::from_utf8_lossy(&net_out.stdout).contains("DISKLOSS"));

    let logs_out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home_str)
            .current_dir(tmp.path())
            .args(["logs", &cluster_id, "--node", "svc"]),
    );
    assert!(String::from_utf8_lossy(&logs_out.stdout).contains("svc-dirty-ready"));

    let logs_json_out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home_str)
            .current_dir(tmp.path())
            .args(["logs", &cluster_id, "--node", "drv", "--json"]),
    );
    let logs_json: Value = serde_json::from_slice(&logs_json_out.stdout).expect("parse logs json");
    assert_eq!(logs_json["node"], "drv");
    assert!(
        logs_json["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l.as_str().unwrap_or("").contains("drv-finished")),
        "{logs_json}"
    );
}

#[tokio::test]
async fn explore_sched_fuzz_ppm_e2e() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    if !cfg!(target_os = "linux") {
        return;
    }
    let Some(cc) = find_c_compiler(false) else {
        eprintln!("skipped: requires C compiler");
        return;
    };

    let tmp = TempDir::new("sched-fuzz");
    let root_dir = tmp.path().join("root");
    fs::create_dir_all(&root_dir).expect("create root");
    let guest_bin = root_dir.join("sched_fuzz_race");
    run_cmd(
        Command::new(&cc)
            .args(["-static", "-O2", "-pthread", "-o"])
            .arg(&guest_bin)
            .arg(repo_root().join("crates/falsim-core/tests/guest/sched_fuzz_race.c")),
    );

    let mut client = GrpcClient::start_in(tmp.path(), &[])
        .await
        .expect("start grpc");
    let req_with = |ppm: u32| {
        json!({
            "name": "sched-fuzz-e2e",
            "mem_mib": 128,
            "cores": 2,
            "max_virtual_ms": 15_000,
            "nodes": [{
                "name": "driver",
                "command": ["/sched_fuzz_race", "all"],
                "root": root_dir,
                "role": "driver",
            }],
            "mode": "flat",
            "warm_ms": 0,
            "warm_cache": false,
            "branches": 6,
            "jobs": 1,
            "seed": 42,
            "epoch": 1_700_000_000,
            "sancov": "none",
            "sched_fuzz_ppm": ppm,
        })
    };

    let base_report = client.explore(req_with(0)).await.expect("base explore");
    assert_eq!(base_report["failed"], 0, "{base_report}");
    assert_eq!(
        base_report["errors"].as_u64().unwrap_or(0),
        0,
        "{base_report}"
    );
    assert_eq!(base_report["sched_fuzz_events"].as_u64().unwrap_or(0), 0);

    let fuzz_report = client
        .explore(req_with(500_000))
        .await
        .expect("fuzz explore");
    assert_eq!(
        fuzz_report["errors"].as_u64().unwrap_or(0),
        0,
        "{fuzz_report}"
    );
    assert!(
        fuzz_report["failed"].as_u64().unwrap_or(0) >= 1,
        "{fuzz_report}"
    );
    assert!(
        fuzz_report["sched_fuzz_events"].as_u64().unwrap_or(0) > 0,
        "{fuzz_report}"
    );
    let groups = fuzz_report["failure_groups"]
        .as_array()
        .expect("failure_groups");
    assert!(!groups.is_empty(), "{fuzz_report}");
    for grp in groups {
        let reasons: String = grp["failure_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            reasons.contains("exited with code 1"),
            "expected RACE_CAUGHT exit 1: {grp}"
        );
    }
    client.close().await.expect("close");
}
