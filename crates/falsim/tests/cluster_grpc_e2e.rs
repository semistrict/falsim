#![recursion_limit = "256"]
//! End-to-end gRPC cluster lifecycle tests: pruning and safe removal, entry
//! store caching and source pinning, `ReplaceNode` & heterogeneous explore,
//! reproducer export/replay/minimize and `OpenInspection(keep_alive=true)` with
//! bidirectional gRPC `Tunnel`, event-feed ordering/deadline-restore, and
//! recovery checked readback.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{
    GrpcClient, TempDir, ensure_replay_ok, expect_err_contains, falsim_bin, find_c_compiler,
    fixtures_dir, repo_root, require_kvm_and_guest, run_cmd, signal_entries,
};
use falsim_core::cluster_grpc::proto;
use serde_json::{Value, json};

fn minimal_cluster_manifest(cluster_id: &str, name: &str, created: u64, verdict: Value) -> Value {
    json!({
        "version": 1,
        "id": cluster_id,
        "name": name,
        "created": created,
        "spec_source": "{}",
        "seed": 0,
        "schedule": 0,
        "fault_window_from_ns": 0,
        "fault_window_until_ns": u64::MAX,
        "epoch": 1_700_000_000,
        "cpu": "v3",
        "clock": "exits",
        "stop_when": "all",
        "max_virtual_ns": 1_000_000_000u64,
        "stop_at_step": null,
        "slice_ns": 1_000_000,
        "network_json": {
            "buggify_enabled": false,
            "control_ip": [10, 0, 0, 254],
            "control_nodes": [{"ip": "10.0.0.2", "name": "n0"}],
            "drop_ppm": 0,
            "duplicate_ppm": 0,
            "fault_window": {"end": u64::MAX, "start": 0},
            "faults": [],
            "jitter_ns": 0,
            "latency_ns": 1_000_000,
            "links": [],
            "nemesis": null,
            "node_count": 1,
            "seed": 0,
        },
        "nodes": [{
            "name": "n0",
            "ip": "10.0.0.2",
            "mac": [2, 0, 0, 0, 0, 1],
            "role": "service",
            "zone": null,
            "rack": null,
            "dc": null,
            "clock_skew_ns": 0,
            "clock_drift_ppm": 0,
            "display": false,
            "display_width": null,
            "display_height": null,
            "disk_mib": null,
            "disk_image": null,
            "disk_image_hash": null,
            "disk_mount": null,
            "nested_kvm": false,
            "x86_nested_kvm": false,
            "coverage": false,
            "virtio_devices": false,
            "virtio_devices_v2": false,
            "fast_cluster_exits": false,
            "spec": {
                "kernel": "/dev/null",
                "initrd": "/dev/null",
                "kernel_debug": null,
                "image": null,
                "image_hash": null,
                "layers": [],
                "mem_mib": 64,
                "cores": 1,
                "seed": 0,
                "epoch": 1_700_000_000,
                "quantum": 5000,
                "schedule": 0,
                "schedule_from": 0,
                "schedule_until": u64::MAX,
                "stall_max_ns": 1_280_000,
                "inherited_schedules": [],
                "reseeds": [],
                "cpu": "v3",
                "clock": "exits",
                "preemption": "at_exits",
                "extras": "reserved",
                "cmdline": "panic=-1 rdinit=/init",
                "job": {
                    "program": null,
                    "argv": ["/bin/true"],
                    "env": [],
                    "cwd": "/",
                    "uid": 0,
                    "gid": 0,
                    "hostname": "n0",
                    "root": "initramfs",
                    "files": [],
                    "outputs": [],
                    "output": "plain",
                    "sandbox": "shared",
                    "layers": 0,
                    "boot": null,
                    "net": null,
                }
            }
        }],
        "parent": null,
        "outcome": null,
        "verdict": verdict,
        "trace_hash": null,
        "recorded_by": "0.18.0 (test)",
    })
}

fn write_migrated_cluster(
    clusters_dir: &Path,
    cid: &str,
    name: &str,
    created: u64,
    verdict: Value,
) -> PathBuf {
    let cdir = clusters_dir.join(cid);
    fs::create_dir_all(&cdir).expect("create cluster dir");
    let manifest = minimal_cluster_manifest(cid, name, created, verdict);
    let crates = repo_root().join("crates");
    let mut scripts: Vec<(String, PathBuf)> = Vec::new();
    for pkg in ["falsim-core", "falsim-store"] {
        let mig_dir = crates.join(pkg).join("migrations");
        if let Ok(entries) = fs::read_dir(&mig_dir) {
            for e in entries.flatten() {
                let up = e.path().join("up.sql");
                if up.is_file() {
                    scripts.push((e.file_name().to_string_lossy().into_owned(), up));
                }
            }
        }
    }
    scripts.sort_by(|a, b| a.0.cmp(&b.0));

    let conn = rusqlite::Connection::open(cdir.join("falsim.sqlite")).expect("open sqlite");
    conn.execute_batch(
        "CREATE TABLE __diesel_schema_migrations (version TEXT PRIMARY KEY, run_on TEXT DEFAULT CURRENT_TIMESTAMP);",
    )
    .expect("create migrations table");
    for (dir_name, up) in &scripts {
        let sql = fs::read_to_string(up).expect("read up.sql");
        conn.execute_batch(&sql).expect("apply migration");
        let ver = dir_name
            .split('_')
            .next()
            .expect("migration version prefix");
        conn.execute(
            "INSERT INTO __diesel_schema_migrations(version) VALUES (?1)",
            [ver],
        )
        .expect("record migration");
    }
    conn.execute(
        "INSERT INTO session(id, kind, cluster_id, manifest_json) VALUES (1, 'cluster', ?1, ?2)",
        [cid, &manifest.to_string()],
    )
    .expect("insert session");
    cdir
}

fn insert_keyframe_version(cdir: &Path, version: u32) {
    let mut payload = Vec::with_capacity(20);
    payload.extend_from_slice(b"flckeyf\0");
    payload.extend_from_slice(&version.to_le_bytes());
    payload.extend_from_slice(&[0u8; 8]);
    let conn = rusqlite::Connection::open(cdir.join("falsim.sqlite")).expect("open sqlite");
    conn.execute(
        "INSERT INTO snapshots(kind, cluster_ns, cluster_step, payload) VALUES ('keyframe', 100, 1, ?1)",
        [payload],
    )
    .expect("insert keyframe");
}

#[tokio::test]
async fn prune_and_remove_unreadable_end_to_end() {
    if !Path::new("/dev/kvm").exists()
        && !(cfg!(target_os = "macos") && cfg!(target_arch = "aarch64"))
    {
        eprintln!("skipped: cluster serve requires KVM or HVF");
        return;
    }
    let tmp = TempDir::new("prune-grpc");
    let clusters_dir = tmp.path().join(".falsim");
    fs::create_dir_all(&clusters_dir).expect("create .falsim");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let keep_new = write_migrated_cluster(
        &clusters_dir,
        "1000000000000001",
        "app",
        now - 60,
        json!({"state": "passed"}),
    );
    let old_app = write_migrated_cluster(
        &clusters_dir,
        "1000000000000002",
        "app",
        now - 10 * 86_400,
        json!({"state": "passed"}),
    );
    let fail_run = write_migrated_cluster(
        &clusters_dir,
        "1000000000000003",
        "other",
        now - 3600,
        json!({"state": "failed", "reasons": ["boom"]}),
    );

    let no_manifest = clusters_dir.join("example.rs-0123456789abcdef");
    fs::create_dir_all(&no_manifest).expect("create no_manifest");
    fs::write(no_manifest.join("network.bin"), b"partial").expect("write partial");

    let removable = write_migrated_cluster(
        &clusters_dir,
        "2000000000000009",
        "removable",
        now,
        json!({"state": "passed"}),
    );

    let legacy_v2 = write_migrated_cluster(
        &clusters_dir,
        "2000000000000002",
        "legacy",
        now - 20 * 86_400,
        json!({"state": "passed"}),
    );
    insert_keyframe_version(&legacy_v2, 2);

    let newer_v99 = write_migrated_cluster(
        &clusters_dir,
        "3000000000000001",
        "future",
        now - 30,
        json!({"state": "passed"}),
    );
    insert_keyframe_version(&newer_v99, 99);

    let dummy_kernel = tmp.path().join("dummy-kernel");
    let dummy_initrd = tmp.path().join("dummy-initrd");
    fs::write(&dummy_kernel, b"").unwrap();
    fs::write(&dummy_initrd, b"").unwrap();
    let oci_home = tmp.path().join("oci");

    let oci_str = oci_home.to_string_lossy().into_owned();
    let k_str = std::env::var("FALSIM_KERNEL")
        .unwrap_or_else(|_| dummy_kernel.to_string_lossy().into_owned());
    let i_str = std::env::var("FALSIM_INITRD")
        .unwrap_or_else(|_| dummy_initrd.to_string_lossy().into_owned());

    let mut client = GrpcClient::start_in(
        tmp.path(),
        &[
            ("FALSIM_HOME", &oci_str),
            ("FALSIM_KERNEL", &k_str),
            ("FALSIM_INITRD", &i_str),
        ],
    )
    .await
    .expect("start grpc");

    // 1. Unreadable store rejects the entire remove batch.
    let no_manifest_name = no_manifest
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let removable_name = removable
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    for sel in ["example", no_manifest_name.as_str()] {
        let res = client
            .remove_clusters(vec![removable_name.clone(), sel.to_owned()])
            .await;
        expect_err_contains(res, "no run matches");
        assert!(removable.exists());
        assert_eq!(
            fs::read(no_manifest.join("network.bin")).unwrap(),
            b"partial"
        );
    }
    let removed = client
        .remove_clusters(vec![removable_name.clone()])
        .await
        .expect("remove valid");
    assert_eq!(removed.removed, vec![removable_name]);
    assert!(!removable.exists());

    // 2. Dry-run prune(invalid=true) detects missing manifest + legacy v2, skips v99.
    let dry = client
        .prune_clusters(proto::PruneClustersRequest {
            older_than_secs: None,
            keep: None,
            name: None,
            verdict: None,
            invalid: true,
            dry_run: true,
        })
        .await
        .expect("dry prune");
    assert_eq!(dry["dry_run"], true);
    let dry_removed: Vec<&str> = dry["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        dry_removed,
        vec!["2000000000000002", no_manifest_name.as_str()]
    );
    let dry_newer: Vec<&str> = dry["skipped_newer"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(dry_newer, vec!["3000000000000001"]);
    assert!(no_manifest.exists());
    assert!(legacy_v2.exists());
    assert!(newer_v99.exists());

    // 3. Actual prune(invalid=true) deletes invalid clusters, protects v99.
    let actual = client
        .prune_clusters(proto::PruneClustersRequest {
            older_than_secs: None,
            keep: None,
            name: None,
            verdict: None,
            invalid: true,
            dry_run: false,
        })
        .await
        .expect("actual prune");
    assert_eq!(actual["dry_run"], false);
    assert_eq!(actual["removed"].as_array().unwrap().len(), 2);
    assert!(!no_manifest.exists());
    assert!(!legacy_v2.exists());
    assert!(newer_v99.exists());

    // 4. Prune by name + keep + older_than.
    let app_prune = client
        .prune_clusters(proto::PruneClustersRequest {
            older_than_secs: Some(5 * 86_400),
            keep: Some(1),
            name: Some("app".into()),
            verdict: None,
            invalid: false,
            dry_run: false,
        })
        .await
        .expect("app prune");
    let app_removed: Vec<&str> = app_prune["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(app_removed, vec!["1000000000000002"]);
    assert!(keep_new.exists());
    assert!(!old_app.exists());

    // 5. Prune by verdict.
    let fail_prune = client
        .prune_clusters(proto::PruneClustersRequest {
            older_than_secs: None,
            keep: None,
            name: None,
            verdict: Some("failed".into()),
            invalid: false,
            dry_run: false,
        })
        .await
        .expect("fail prune");
    let fail_removed: Vec<&str> = fail_prune["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(fail_removed, vec!["1000000000000003"]);
    assert!(!fail_run.exists());
    assert!(keep_new.exists());

    client.close().await.expect("close");
}

#[tokio::test]
async fn cached_setup_pins_only_observed_source_files() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("entry-mount");
    let oci_str = tmp.path().join("oci").to_string_lossy().into_owned();
    let entry = tmp.path().join("suite.rs");
    fs::write(&entry, "").unwrap();
    let source = tmp.path().join("input");
    fs::write(&source, "first").unwrap();

    let start_params = |cache_key: &str| {
        json!({
            "entry_point": entry,
            "clock": "exits",
            "snapshot_cache_key": cache_key,
            "nodes": [{
                "name": "main",
                "command": ["/falsim/tools/bin/cat", "/input"],
                "role": "driver",
                "mounts": [{"source": source, "target": "/input", "read_only": true}],
            }]
        })
    };

    let mut cold = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    let st = cold.start(start_params("setup")).await.unwrap();
    assert_eq!(st["cache_hit"], false);
    cold.advance_ms(1).await.unwrap();
    cold.snapshot(Some("ready"), Some("setup"), Some(true))
        .await
        .unwrap();
    cold.wait_exit(None, None).await.unwrap();
    cold.snapshot(Some("done"), Some("done"), Some(true))
        .await
        .unwrap();
    let first = cold.finish(None).await.unwrap();
    assert_eq!(first["verdict"], "passed");
    cold.close().await.unwrap();

    let mut warm = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    let st = warm.start(start_params("setup")).await.unwrap();
    assert_eq!(st["cache_hit"], true);
    warm.wait_exit(None, None).await.unwrap();
    assert_eq!(
        warm.finish(None).await.unwrap()["trace_hash"],
        first["trace_hash"]
    );
    warm.close().await.unwrap();

    let replacement = tmp.path().join("replacement");
    fs::write(&replacement, "another version").unwrap();
    fs::rename(&replacement, &source).unwrap();

    let mut stale = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    let st = stale.start(start_params("done")).await.unwrap();
    assert_eq!(st["cache_hit"], false);
    stale.close().await.unwrap();

    let mut edited = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    let st = edited.start(start_params("setup")).await.unwrap();
    assert_eq!(st["cache_hit"], true);
    edited.wait_exit(None, None).await.unwrap();
    let second = edited.finish(None).await.unwrap();
    assert_eq!(second["verdict"], "passed");
    assert_ne!(second["id"], first["id"]);
    assert_ne!(second["trace_hash"], first["trace_hash"]);
    fs::remove_file(&source).unwrap();
    let rep = edited.replay(first["id"].as_str(), None).await.unwrap();
    ensure_replay_ok(&rep, "replay after source removal");
    edited.close().await.unwrap();
}

#[tokio::test]
async fn cache_clear_preserves_recording_and_immutable_fork() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("entry-clear");
    let oci_str = tmp.path().join("oci").to_string_lossy().into_owned();
    let entry = tmp.path().join("suite.rs");
    fs::write(&entry, "").unwrap();
    let key = "input/a";

    let start_params = |clear: bool| {
        json!({
            "entry_point": entry,
            "snapshot_cache_key": key,
            "clear_snapshot_cache": clear,
            "nodes": [{
                "name": "main",
                "command": ["/bin/sh", "-c", "echo ready"],
                "role": "driver",
            }]
        })
    };

    let mut cold = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    assert_eq!(
        cold.start(start_params(false)).await.unwrap()["cache_hit"],
        false
    );
    cold.advance_ms(1).await.unwrap();
    let snap = cold
        .snapshot(Some("ready"), Some(key), Some(true))
        .await
        .unwrap()
        .tree_snapshot_id
        .expect("tree_snapshot_id");
    cold.wait_exit(None, None).await.unwrap();
    let recording = cold.finish(None).await.unwrap();
    assert_eq!(recording["verdict"], "passed");
    cold.close().await.unwrap();

    let mut warm = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    let status = warm.start(start_params(false)).await.unwrap();
    assert_eq!(status["cache_hit"], true);
    assert_eq!(status["tree_snapshot_id"], snap);
    warm.wait_exit(None, None).await.unwrap();
    assert_eq!(
        warm.finish(None).await.unwrap()["trace_hash"],
        recording["trace_hash"]
    );
    warm.close().await.unwrap();

    let mut reset = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    let status = reset.start(start_params(true)).await.unwrap();
    assert_eq!(status["cache_hit"], false);
    reset.wait_exit(None, None).await.unwrap();
    reset.finish(None).await.unwrap();
    let rep = reset.replay(recording["id"].as_str(), None).await.unwrap();
    ensure_replay_ok(&rep, "replay after cache clear");
    reset.close().await.unwrap();

    let mut fork = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    let fork_st = fork
        .start_from_snapshot(proto::StartFromSnapshotRequest {
            path: String::new(),
            name: None,
            keyframes: None,
            echo: false,
            tree_snapshot_id: Some(snap),
            entry_point: Some(entry.to_string_lossy().into_owned()),
        })
        .await
        .unwrap();
    assert_eq!(fork_st["nodes"][0]["name"], "main");
    fork.wait_exit(None, None).await.unwrap();
    assert_eq!(
        fork.finish(None).await.unwrap()["trace_hash"],
        recording["trace_hash"]
    );
    fork.close().await.unwrap();

    let stores: Vec<PathBuf> = fs::read_dir(tmp.path().join(".falsim"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("suite.rs-"))
        .map(|e| e.path())
        .collect();
    assert_eq!(stores.len(), 1);
    let mut names: Vec<String> = fs::read_dir(&stores[0])
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["chunks", "falsim.sqlite"]);

    let conn = rusqlite::Connection::open(stores[0].join("falsim.sqlite")).unwrap();
    let sc_count: i64 = conn
        .query_row("SELECT count(*) FROM snapshot_cache", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sc_count, 0);
    let chunk_count: i64 = conn
        .query_row("SELECT count(*) FROM chunks", [], |r| r.get(0))
        .unwrap();
    assert!(chunk_count > 0);
    let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check").unwrap();
    let fk_rows: Vec<String> = fk_stmt
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(fk_rows.is_empty(), "{fk_rows:?}");
    assert!(!tmp.path().join(".falsim-cache").exists());
    assert!(!tmp.path().join("oci").exists());
}

#[tokio::test]
async fn replace_node_and_rewind_over_grpc() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("replace-node");
    let srv_script = fs::read_to_string(
        repo_root().join("crates/falsim-core/tests/fixtures/replace_node_srv.sh"),
    )
    .expect("read replace_node_srv.sh");

    let mut client = GrpcClient::start_in(tmp.path(), &[]).await.unwrap();
    client
        .start(json!({
            "name": "replace-node-e2e",
            "mem_mib": 128,
            "cores": 1,
            "max_virtual_ms": 6000,
            "seed": 73,
            "epoch": 1_700_000_000,
            "nemesis": {"replace_prob_ppm": 50_000, "max_crashed": 1},
            "nodes": [{
                "name": "srv",
                "ip": "10.0.0.1",
                "role": "service",
                "disk_mib": 32,
                "disk_mount": "/data",
                "command": ["/bin/sh", "-c", srv_script],
            }]
        }))
        .await
        .unwrap();
    client.advance_ms(250).await.unwrap();

    let cp_before = client
        .checkpoint(Some("before-replace"))
        .await
        .unwrap()
        .checkpoint;
    let res = client.replace_node("srv").await.unwrap();
    assert_eq!(res.boot_count, 2);
    assert_eq!(res.incarnation, 1);
    client.advance_ms(250).await.unwrap();

    let lines = client.logs("srv").await.unwrap().lines;
    let boots: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with("REP_BOOT "))
        .collect();
    assert!(boots.len() >= 2, "{lines:?}");
    let last = boots.last().unwrap();
    assert!(last.contains("sentinel=absent"), "{last}");
    assert!(last.contains("env_inc=1"), "{last}");
    assert!(last.contains("has_meta_inc=1"), "{last}");

    client.rewind(&cp_before).await.unwrap();
    client.crash("srv").await.unwrap();
    client.restart("srv").await.unwrap();
    client.advance_ms(250).await.unwrap();

    let lines_rewound = client.logs("srv").await.unwrap().lines;
    let boots_rewound: Vec<&String> = lines_rewound
        .iter()
        .filter(|l| l.starts_with("REP_BOOT "))
        .collect();
    let last_rewound = boots_rewound.last().unwrap();
    assert!(
        last_rewound.contains("sentinel=inc-0-boot-1"),
        "{last_rewound}"
    );
    assert!(last_rewound.contains("env_inc=0"), "{last_rewound}");
    client.close().await.unwrap();
}

#[tokio::test]
async fn heterogeneous_mixed_version_explore_over_grpc() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let Some(cc) = find_c_compiler(true) else {
        eprintln!("skipped: requires C compiler");
        return;
    };
    let is_clang = cc
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.contains("clang"));
    let sdk_c = repo_root().join("sdk/c");
    let src = repo_root().join("crates/falsim-core/tests/guest/mixed_rootfs_node.c");

    let tmp = TempDir::new("mixed-explore");
    let mut roots = Vec::new();
    let mut bins = Vec::new();
    for ver in [1u32, 2] {
        let rdir = tmp.path().join(format!("root-v{ver}"));
        fs::create_dir_all(rdir.join("etc")).unwrap();
        fs::write(rdir.join("etc/node-version"), format!("rootfs-v{ver}\n")).unwrap();
        let out_bin = rdir.join("mixed_node");
        let mut cmd = Command::new(&cc);
        cmd.args(["-static", "-O2", "-o"])
            .arg(&out_bin)
            .arg(format!("-DMIXED_NODE_VER={ver}"))
            .arg("-I")
            .arg(&sdk_c)
            .arg(&src);
        if is_clang {
            cmd.args([
                "-fsanitize-coverage=inline-8bit-counters,pc-table",
                "-fno-sanitize-link-runtime",
                &format!("-Wl,-T,{}", sdk_c.join("falsim-cov.ld").display()),
            ])
            .arg(sdk_c.join("falsim-cov.c"));
        }
        run_cmd(&mut cmd);
        roots.push(rdir);
        bins.push(out_bin);
    }

    let mut client = GrpcClient::start_in(tmp.path(), &[]).await.unwrap();
    let report = client
        .explore(json!({
            "name": "mixed-explore",
            "mem_mib": 128,
            "cores": 1,
            "max_virtual_ms": 1500,
            "seed": 17,
            "epoch": 1_700_000_000,
            "nemesis": {
                "tick_ms": 80,
                "crash_prob_ppm": 100_000,
                "restart_prob_ppm": 300_000,
                "replace_prob_ppm": 150_000,
                "max_crashed": 1,
            },
            "nodes": [
                {"name": "host-a", "command": ["/mixed_node", "4"], "root": roots[0], "role": "service", "disk_mib": 16, "disk_mount": "/data"},
                {"name": "host-b", "command": ["/mixed_node", "4"], "root": roots[1], "role": "service", "disk_mib": 16, "disk_mount": "/data"},
            ],
            "branches": 6,
            "jobs": 2,
            "warm_ms": 40,
            "warm_cache": false,
            "nemesis_enabled": true,
            "buggify": true,
            "sites_from": bins,
        }))
        .await
        .unwrap();
    assert_eq!(report["errors"].as_u64().unwrap_or(0), 0, "{report}");
    assert!(
        report["total_branches"].as_u64().unwrap_or(0) >= 4,
        "{report}"
    );
    let probes: Vec<&str> = report["probes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for expected in [
        "mixed.shared",
        "mixed.v1_only",
        "mixed.v2_only",
        "mixed.v1_max",
        "mixed.v2_max",
    ] {
        assert!(
            probes.contains(&expected),
            "missing {expected} in {probes:?}"
        );
    }
    assert!(report["features"].as_u64().unwrap_or(0) > 0, "{report}");
    client.close().await.unwrap();
}

#[tokio::test]
async fn export_replay_minimize_branch_meta_and_inspect_keep_alive() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("repro-forensics");
    let oci_str = tmp.path().join("oci").to_string_lossy().into_owned();
    let repro_path = tmp.path().join("raw-repro.json");
    let min_path = tmp.path().join("min-repro.json");
    let bin = falsim_bin();

    let mut client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    let exp = client
        .explore(json!({
            "name": "repro-e2e",
            "mem_mib": 128,
            "cores": 1,
            "max_virtual_ms": 2000,
            "stop_when": "driver",
            "seed": 5,
            "epoch": 1_700_000_000,
            "nodes": [
                {
                    "name": "svc",
                    "ip": "10.0.0.1",
                    "role": "service",
                    "command": ["/bin/sh", "-c", "while true; do /falsim/tools/bin/nc -l -p 8080 -e /bin/sh -c 'echo pong-keepalive'; done"],
                },
                {
                    "name": "drv",
                    "ip": "10.0.0.2",
                    "role": "driver",
                    "command": ["/bin/sh", "-c", "sleep 0.25 && exit 3"],
                }
            ],
            "mode": "flat",
            "branches": 2,
            "jobs": 1,
            "warm_ms": 100,
            "warm_cache": false,
            "nemesis_enabled": false,
            "repro_out": repro_path,
            "record_failure": true,
        }))
        .await
        .unwrap();
    assert_eq!(
        exp["reproducer_path"],
        repro_path.to_string_lossy().as_ref()
    );
    assert!(repro_path.is_file());
    let rec_id = exp["recorded_run_id"]
        .as_str()
        .expect("recorded_run_id")
        .to_owned();

    let show_out = run_cmd(
        Command::new(&bin)
            .current_dir(tmp.path())
            .env("FALSIM_HOME", &oci_str)
            .args(["show", &rec_id]),
    );
    assert!(String::from_utf8_lossy(&show_out.stdout).contains("branch:"));

    let stores: Vec<PathBuf> = fs::read_dir(tmp.path().join(".falsim"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.join("falsim.sqlite").is_file())
        .collect();
    assert_eq!(stores.len(), 1);
    let original_store = stores[0].canonicalize().unwrap();
    let original_store_str = original_store.to_string_lossy().into_owned();
    assert_eq!(
        client
            .show_cluster(Some(&original_store_str))
            .await
            .unwrap()["id"],
        rec_id
    );

    let rep = client.replay_reproducer(&repro_path, true).await.unwrap();
    assert_eq!(rep["reproduced"], true, "{rep}");
    assert!(rep["recorded_run_id"].as_str().is_some(), "{rep}");

    let mrep = client
        .minimize_reproducer(&repro_path, &min_path, 1, 16)
        .await
        .unwrap();
    assert!(min_path.is_file());
    assert_eq!(mrep["reproducer_path"], min_path.to_string_lossy().as_ref());

    let cli_rep = run_cmd(
        Command::new(&bin)
            .current_dir(tmp.path())
            .env("FALSIM_HOME", &oci_str)
            .args(["replay-repro", min_path.to_str().unwrap(), "--json"]),
    );
    let cli_rep_val: Value = serde_json::from_slice(&cli_rep.stdout).unwrap();
    assert_eq!(cli_rep_val["reproduced"], true);
    client.close().await.unwrap();

    // OpenInspection with keep_alive=true keeps service nodes alive past driver exit.
    let mut insp_client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &oci_str)])
        .await
        .unwrap();
    let insp = insp_client
        .open_inspection(&original_store_str, 240, true)
        .await
        .unwrap();
    assert_eq!(insp.cluster, rec_id);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let line = insp_client
        .tunnel_read_line(insp.id, "svc", 8080)
        .await
        .unwrap();
    assert_eq!(line, b"pong-keepalive\n");
    insp_client.close_inspection(insp.id).await.unwrap();
    insp_client.close().await.unwrap();
}

#[tokio::test]
async fn event_feed_ordering_deadline_restore_and_abandoned_monitor() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let Some(cc) = find_c_compiler(false) else {
        eprintln!("skipped: requires C compiler");
        return;
    };

    let tmp = TempDir::new("event-feed");
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let guest_bin = root.join("event_feed_guest");
    run_cmd(
        Command::new(&cc)
            .args(["-static", "-O2", "-o"])
            .arg(&guest_bin)
            .arg(fixtures_dir().join("event_feed_guest.c")),
    );

    // 1. Busy peers keep feed order and replay exact.
    {
        let sub = TempDir::new("event-feed-race");
        let entry = sub.path().join("race.rs");
        fs::write(&entry, "").unwrap();
        let mut client = GrpcClient::start_in(sub.path(), &[]).await.unwrap();
        client
            .start(json!({
                "name": "event-feed-race",
                "epoch": 1_700_000_000,
                "stop_when": "driver",
                "entry_point": entry,
                "nodes": [
                    {"name": "driver", "ip": "10.0.0.1", "role": "driver", "root": root, "command": ["/event_feed_guest", "race-driver"]},
                    {"name": "peer1", "ip": "10.0.0.2", "role": "service", "root": root, "command": ["/event_feed_guest", "race-peer", "10.0.0.1"]},
                    {"name": "peer2", "ip": "10.0.0.3", "role": "service", "root": root, "command": ["/event_feed_guest", "race-peer", "10.0.0.1"]},
                ]
            }))
            .await
            .unwrap();
        client.wait_exit(Some("driver"), None).await.unwrap();
        let result = client.finish(None).await.unwrap();
        assert_eq!(result["verdict"], "passed", "{result}");
        let rep = client
            .replay(result["id"].as_str(), Some("every"))
            .await
            .unwrap();
        ensure_replay_ok(&rep, "event-feed-race replay");
        client.close().await.unwrap();
    }

    // 2. Parked feed resumes at deadline after snapshot restore, and abandoned monitor fails.
    for (mode, expected_verdict) in [("finish", "passed"), ("abandon", "failed")] {
        let sub = TempDir::new(&format!("event-feed-{mode}"));
        let entry = sub.path().join("test.rs");
        fs::write(&entry, "").unwrap();
        let snap_path = sub.path().join("parked.sqlite");

        let mut client = GrpcClient::start_in(sub.path(), &[]).await.unwrap();
        client
            .start(json!({
                "name": "event-feed",
                "epoch": 1_700_000_000,
                "entry_point": entry,
                "nodes": [{
                    "name": "driver",
                    "role": "driver",
                    "root": root,
                    "command": ["/event_feed_guest", mode],
                }]
            }))
            .await
            .unwrap();
        let mut parked = false;
        for _ in 0..200 {
            let sigs = client.signals(0).await.unwrap();
            if signal_entries(&sigs).iter().any(|s| s["name"] == "parked") {
                parked = true;
                break;
            }
            client.advance_ms(10).await.unwrap();
        }
        if !parked {
            let logs = client.logs("driver").await.unwrap().lines.join("\n");
            panic!("timed out waiting for parked signal; driver logs:\n{logs}");
        }
        client.advance_ms(1000).await.unwrap();
        client.save_snapshot(&snap_path, None, None).await.unwrap();
        client.wait_exit(None, None).await.unwrap();
        let original = client.finish(None).await.unwrap();
        let rep = client.replay(original["id"].as_str(), None).await.unwrap();
        ensure_replay_ok(&rep, "event-feed original replay");
        client.close().await.unwrap();

        let mut restored = GrpcClient::start_in(sub.path(), &[]).await.unwrap();
        restored
            .start_from_snapshot(proto::StartFromSnapshotRequest {
                path: snap_path.to_string_lossy().into_owned(),
                name: None,
                keyframes: None,
                echo: false,
                tree_snapshot_id: None,
                entry_point: Some(entry.to_string_lossy().into_owned()),
            })
            .await
            .unwrap();
        restored.wait_exit(None, None).await.unwrap();
        let result = restored.finish(None).await.unwrap();
        assert_eq!(result["verdict"], original["verdict"], "{result}");
        assert_eq!(result["trace_hash"], original["trace_hash"]);
        assert_eq!(result["verdict"], expected_verdict, "{result}");
        if mode == "abandon" {
            assert!(
                result
                    .to_string()
                    .contains("without finalizing registered properties"),
                "{result}"
            );
        }
        restored.close().await.unwrap();
    }
}

#[tokio::test]
async fn recovery_checked_readback_and_warm_cache() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let Some(cc) = find_c_compiler(false) else {
        eprintln!("skipped: requires C compiler");
        return;
    };

    let tmp = TempDir::new("recovery-e2e");
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let guest_bin = root.join("recovery_guest");
    run_cmd(
        Command::new(&cc)
            .args(["-static", "-O2", "-o"])
            .arg(&guest_bin)
            .arg(fixtures_dir().join("recovery_guest.c")),
    );

    let entry = tmp.path().join("test.rs");
    fs::write(&entry, "").unwrap();

    for (value, verdict) in [("committed", "passed"), ("lost", "failed")] {
        let mut client = GrpcClient::start_in(tmp.path(), &[]).await.unwrap();
        let start_params = json!({
            "name": "recovery",
            "entry_point": entry,
            "epoch": 1_700_000_000,
            "max_virtual_ms": 15_000,
            "faults": [{"kind": "recover", "at_ms": 3000}],
            "nodes": [{
                "name": "driver",
                "role": "driver",
                "root": root,
                "command": ["/recovery_guest", value],
            }]
        });
        let run = client
            .run_fork_tree(proto::RunForkTreeRequest {
                start_params_json: Some(start_params.to_string()),
                cache_key: None,
                branches_override_json: None,
                max_workers: None,
                max_depth: None,
                timeout_ms: None,
                wall_timeout_ms: None,
                keyframes: Some(true),
                echo: Some(false),
            })
            .await
            .unwrap();
        assert_eq!(run["verdict"], verdict, "{run}");
        let rep = client
            .replay(run["root_cluster_id"].as_str(), Some("every"))
            .await
            .unwrap();
        ensure_replay_ok(&rep, "recovery replay");

        for cached in [false, true] {
            let mut explore_params = start_params.clone();
            explore_params["branches"] = json!(1);
            explore_params["jobs"] = json!(1);
            explore_params["seed"] = json!(42);
            explore_params["warm_until_signal"] = json!("falsim.owner");
            explore_params["warm_cache"] = json!(true);
            explore_params["sample_ms"] = json!(100);
            let report = client.explore(explore_params).await.unwrap();
            assert_eq!(
                report["warm_cache_hit"].as_bool().unwrap_or(false),
                cached,
                "{report}"
            );
            assert_eq!(report[verdict], 1, "{report}");
        }
        client.close().await.unwrap();
    }
}

#[tokio::test]
async fn fork_callbacks_run_and_replay_over_grpc() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let Some(cc) = find_c_compiler(false) else {
        eprintln!("skipped: requires C compiler");
        return;
    };

    let tmp = TempDir::new("fork-callbacks-e2e");
    let root = tmp.path().join("root");
    fs::create_dir_all(&root).unwrap();
    let guest_bin = root.join("fork_callbacks_guest");
    run_cmd(
        Command::new(&cc)
            .args(["-static", "-O2", "-o"])
            .arg(&guest_bin)
            .arg(fixtures_dir().join("fork_callbacks_guest.c")),
    );

    let mut ids: Vec<String> = Vec::new();
    let mut traces: Vec<String> = Vec::new();

    for (entry_name, workers) in [("first.rs", 1u32), ("second.rs", 2u32), ("first.rs", 2u32)] {
        let entry = tmp.path().join(entry_name);
        fs::write(&entry, "").unwrap();

        let mut client = GrpcClient::start_in(tmp.path(), &[]).await.unwrap();
        let start_params = json!({
            "name": "callbacks",
            "entry_point": entry_name,
            "stop_when": "all",
            "epoch": 1_700_000_000,
            "nodes": [
                {
                    "name": "peer",
                    "role": "driver",
                    "command": ["/falsim/tools/bin/sleep", "1"],
                },
                {
                    "name": "svc",
                    "role": "service",
                    "root": root,
                    "mem_mib": 256,
                    "command": ["/fork_callbacks_guest"],
                }
            ]
        });
        let run = client
            .run_fork_tree(proto::RunForkTreeRequest {
                start_params_json: Some(start_params.to_string()),
                cache_key: None,
                branches_override_json: None,
                max_workers: Some(workers),
                max_depth: None,
                timeout_ms: None,
                wall_timeout_ms: None,
                keyframes: Some(true),
                echo: Some(false),
            })
            .await
            .unwrap();
        assert_eq!(run["verdict"], "passed", "{run}");
        assert_eq!(run["reports"], json!([[[2, 2], [0, 2]]]), "{run}");
        let root_id = run["root_cluster_id"]
            .as_str()
            .expect("root_cluster_id")
            .to_owned();
        let shown = client.show_cluster(Some(&root_id)).await.unwrap();
        let trace_hash = shown["trace_hash"].as_str().expect("trace_hash").to_owned();
        ids.push(root_id);
        traces.push(trace_hash);
        client.close().await.unwrap();
    }

    assert_ne!(
        ids[0], ids[1],
        "distinct entry_point must produce distinct cluster IDs"
    );
    assert_eq!(
        ids[0], ids[2],
        "same entry_point with 1 vs 2 workers must match"
    );
    assert!(!traces[0].is_empty());
    let unique_traces: std::collections::BTreeSet<&str> =
        traces.iter().map(String::as_str).collect();
    assert_eq!(
        unique_traces.len(),
        1,
        "expected identical trace hashes: {traces:?}"
    );

    let mut reader = GrpcClient::start_in(tmp.path(), &[]).await.unwrap();
    let unique_ids: std::collections::BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    for recording in unique_ids {
        let rep = reader.replay(Some(recording), Some("every")).await.unwrap();
        ensure_replay_ok(&rep, &format!("fork callbacks replay {recording}"));
    }
    reader.close().await.unwrap();
}
