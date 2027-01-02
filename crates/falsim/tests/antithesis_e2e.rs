//! End-to-end tests for Antithesis `libvoidstar.so` auto-injection, JSONL
//! fallback, guidance hill-climbing, property catalogs / scorecards, v2
//! coverage leases, and EPS-lite edge pausing over CLI and gRPC.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{
    GrpcClient, TempDir, build_libvoidstar_stub, check_f64_near, copy_ldd_deps, falsim_bin,
    fixtures_dir, require_kvm_and_guest, require_linux_c_and_erofs, run_cmd, signal_entries,
};
use serde_json::{Value, json};

fn build_c_guest_erofs(tmp: &Path) -> Option<PathBuf> {
    if let Ok(prebuilt) = std::env::var("FALSIM_ANTITHESIS_C_EROFS")
        && Path::new(&prebuilt).is_file()
    {
        return Some(PathBuf::from(prebuilt));
    }
    let (cc, mkfs) = require_linux_c_and_erofs()?;
    let is_clang = cc
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.contains("clang"));

    let link_dir = tmp.join("link");
    fs::create_dir_all(&link_dir).expect("create link dir");
    build_libvoidstar_stub(&cc, &link_dir.join("libvoidstar.so"));

    let rootfs = tmp.join("c-rootfs");
    fs::create_dir_all(rootfs.join("bin")).expect("create rootfs bin");
    let guest_bin = rootfs.join("bin/antithesis_c_guest");

    let mut cmd = Command::new(&cc);
    cmd.arg("-O2");
    if is_clang {
        cmd.args([
            "-fsanitize-coverage=trace-pc-guard",
            "-fno-sanitize-link-runtime",
        ]);
    }
    cmd.arg(fixtures_dir().join("antithesis_c_guest.c"))
        .arg(format!("-L{}", link_dir.display()))
        .args(["-lvoidstar", "-Wl,-rpath,/usr/lib", "-o"])
        .arg(&guest_bin);
    run_cmd(&mut cmd);
    copy_ldd_deps(&guest_bin, &rootfs).expect("copy ldd deps");
    assert!(!rootfs.join("usr/lib/libvoidstar.so").exists());

    let erofs = tmp.join("c-guest.erofs");
    run_cmd(
        Command::new(mkfs)
            .args(["-zlz4hc"])
            .arg(&erofs)
            .arg(&rootfs),
    );
    Some(erofs)
}

fn build_v2_guest_erofs(tmp: &Path) -> Option<PathBuf> {
    if let Ok(prebuilt) = std::env::var("FALSIM_ANTITHESIS_V2_EROFS")
        && Path::new(&prebuilt).is_file()
    {
        return Some(PathBuf::from(prebuilt));
    }
    let (cc, mkfs) = require_linux_c_and_erofs()?;

    let link_dir = tmp.join("link");
    fs::create_dir_all(&link_dir).expect("create link dir");
    build_libvoidstar_stub(&cc, &link_dir.join("libvoidstar.so"));

    let rootfs = tmp.join("v2-rootfs");
    fs::create_dir_all(rootfs.join("bin")).expect("create v2 rootfs bin");
    let guest_bin = rootfs.join("bin/antithesis_v2_leases_guest");
    run_cmd(
        Command::new(&cc)
            .arg("-O2")
            .arg(fixtures_dir().join("antithesis_v2_leases_guest.c"))
            .arg(format!("-L{}", link_dir.display()))
            .args(["-lvoidstar", "-Wl,-rpath,/usr/lib", "-o"])
            .arg(&guest_bin),
    );
    copy_ldd_deps(&guest_bin, &rootfs).expect("copy v2 ldd deps");
    assert!(!rootfs.join("usr/lib/libvoidstar.so").exists());

    let erofs = tmp.join("v2-guest.erofs");
    run_cmd(
        Command::new(mkfs)
            .args(["-zlz4hc"])
            .arg(&erofs)
            .arg(&rootfs),
    );
    Some(erofs)
}

#[test]
fn c_sancov_auto_injected_libvoidstar_explore_and_replay() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("antithesis-c");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("create home");
    let Some(erofs) = build_c_guest_erofs(tmp.path()) else {
        eprintln!("skipped: requires Linux C compiler and mkfs.erofs");
        return;
    };
    let bin = falsim_bin();

    let write_spec = |name: &str, extra_env: &[&str]| -> PathBuf {
        let mut env_list = vec!["LD_LIBRARY_PATH=/lib"];
        env_list.extend_from_slice(extra_env);
        let spec_path = tmp.path().join(format!("{name}.json"));
        fs::write(
            &spec_path,
            serde_json::to_string_pretty(&json!({
                "name": name,
                "max_virtual_ms": 5000,
                "nodes": [{
                    "name": "n0",
                    "root": erofs,
                    "command": ["/bin/antithesis_c_guest"],
                    "env": env_list,
                    "role": "driver",
                }]
            }))
            .expect("serialize spec"),
        )
        .expect("write spec");
        spec_path
    };

    // 1. Passing explore with auto-injected /usr/lib/libvoidstar.so.
    let pass_spec = write_spec("antithesis-c-pass", &[]);
    let out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args([
                "explore",
                pass_spec.to_str().unwrap(),
                "--mode",
                "flat",
                "--branches",
                "2",
                "-j",
                "1",
                "--warm-until-signal",
                "setup_complete",
                "--sancov",
                "all",
                "--json",
            ]),
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("parse pass report");
    assert_eq!(report["failed"], 0, "{report}");
    assert_eq!(report["warm_until_signal"], "setup_complete", "{report}");
    assert!(
        report["sancov"]["sancov_modules"].as_u64().unwrap_or(0) > 0,
        "{report}"
    );
    assert!(report["points"].as_u64().unwrap_or(0) > 0, "{report}");

    // 2. Failing assertion via libvoidstar.so: recorded and replayable.
    let fail_spec = write_spec("antithesis-c-fail", &["FAIL_MODE=always"]);
    let fail_out = Command::new(&bin)
        .env("FALSIM_HOME", &home)
        .current_dir(tmp.path())
        .args([
            "explore",
            fail_spec.to_str().unwrap(),
            "--mode",
            "flat",
            "--branches",
            "1",
            "-j",
            "1",
            "--warm-until-signal",
            "setup_complete",
            "--record-failure",
            "--json",
        ])
        .output()
        .expect("run fail explore");
    assert!(
        !fail_out.status.success(),
        "expected failing assertion exit"
    );
    let fail_report: Value = serde_json::from_slice(&fail_out.stdout).expect("parse fail report");
    assert_eq!(fail_report["failed"], 1, "{fail_report}");
    assert!(fail_report["first_failure"].is_object(), "{fail_report}");
    assert!(
        fail_report["first_failure"]
            .to_string()
            .contains("c_invariant")
    );
    let rec_id = fail_report["recorded_run_id"]
        .as_str()
        .expect("recorded_run_id");
    run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args(["replay", rec_id, "--machine", "every"]),
    );

    // 3. Oversized (>6 KiB) failing assertion compacted into valid JSON.
    let oversized_spec = write_spec("antithesis-c-oversized", &["FAIL_MODE=oversized"]);
    let ov_out = Command::new(&bin)
        .env("FALSIM_HOME", &home)
        .current_dir(tmp.path())
        .args([
            "explore",
            oversized_spec.to_str().unwrap(),
            "--mode",
            "flat",
            "--branches",
            "1",
            "-j",
            "1",
            "--warm-until-signal",
            "setup_complete",
            "--json",
        ])
        .output()
        .expect("run oversized explore");
    assert!(
        !ov_out.status.success(),
        "expected oversized failing assertion"
    );
    let ov_report: Value = serde_json::from_slice(&ov_out.stdout).expect("parse oversized report");
    assert_eq!(ov_report["failed"], 1, "{ov_report}");
    let ov_summary = ov_report["first_failure"].to_string();
    assert!(ov_summary.contains("c_oversized_invariant"), "{ov_summary}");
    assert!(ov_summary.contains("_truncated"), "{ov_summary}");

    // 4. Oversized numeric and boolean guidance payloads.
    let og_spec = write_spec(
        "antithesis-c-oversized-guidance",
        &["FAIL_MODE=oversized_guidance"],
    );
    let og_out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args([
                "explore",
                og_spec.to_str().unwrap(),
                "--mode",
                "flat",
                "--branches",
                "1",
                "-j",
                "1",
                "--warm-until-signal",
                "setup_complete",
                "--json",
            ]),
    );
    let og_report: Value = serde_json::from_slice(&og_out.stdout).expect("parse guidance report");
    assert_eq!(og_report["failed"], 0, "{og_report}");
    let guidance = &og_report["guidance"];
    check_f64_near(
        guidance["c_oversized_num"]["best_value"].as_f64().unwrap(),
        -3.5,
        "c_oversized_num",
    );
    check_f64_near(
        guidance["c_oversized_bool"]["best_value"].as_f64().unwrap(),
        2.0,
        "c_oversized_bool",
    );
    check_f64_near(
        guidance["c_oversized_bool_map"]["best_value"]
            .as_f64()
            .unwrap(),
        3.0,
        "c_oversized_bool_map",
    );
}

#[tokio::test]
async fn fallback_jsonl_via_grpc() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("antithesis-fallback");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("create home");
    let script = fs::read_to_string(fixtures_dir().join("antithesis_fallback_guest.sh"))
        .expect("read fallback guest script");

    let home_str = home.to_string_lossy().into_owned();
    let mut client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &home_str)])
        .await
        .expect("start grpc");
    client
        .start(json!({
            "name": "antithesis-fallback",
            "max_virtual_ms": 5000,
            "nodes": [{
                "name": "n0",
                "command": ["/bin/sh", "/fallback.sh"],
                "env": ["ANTITHESIS_SDK_LOCAL_OUTPUT=/dev/falsim"],
                "files": [{"path": "/fallback.sh", "contents": script}],
                "role": "driver",
            }]
        }))
        .await
        .expect("start cluster");
    client
        .wait_exit(Some("n0"), Some(4000))
        .await
        .expect("wait exit");

    let sigs_resp = client.signals(0).await.expect("signals");
    let sigs = signal_entries(&sigs_resp);
    let sig1 = sigs
        .iter()
        .find(|s| s["name"] == "setup_complete")
        .expect("setup_complete signal");
    assert_eq!(sig1["node"], "n0");
    assert!(sig1["payload"].as_str().unwrap_or("").contains("fallback"));

    let sig2 = sigs
        .iter()
        .find(|s| s["name"] == "fallback_done")
        .expect("fallback_done signal");
    assert!(sig2["payload"].as_str().unwrap_or("").contains("true"));

    let res = client.finish(None).await.expect("finish");
    assert_eq!(res["verdict"], "passed", "{res}");
    client.close().await.expect("close");
}

#[tokio::test]
async fn guidance_and_strict_properties_cli_and_grpc() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("antithesis-guidance");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("create home");
    let guest_script = fs::read_to_string(fixtures_dir().join("antithesis_guidance_guest.sh"))
        .expect("read guidance guest");
    let bin = falsim_bin();

    let write_spec = |name: &str, satisfy_all: bool| -> PathBuf {
        let mut node_env = vec!["ANTITHESIS_SDK_LOCAL_OUTPUT=/dev/falsim"];
        if satisfy_all {
            node_env.push("SATISFY_ALL=1");
        }
        let spec_path = tmp.path().join(format!("{name}.json"));
        fs::write(
            &spec_path,
            serde_json::to_string_pretty(&json!({
                "name": name,
                "max_virtual_ms": 5000,
                "nodes": [{
                    "name": "n0",
                    "command": ["/bin/sh", "/guest.sh"],
                    "env": node_env,
                    "files": [{"path": "/guest.sh", "contents": guest_script}],
                    "role": "driver",
                }]
            }))
            .expect("serialize spec"),
        )
        .expect("write spec");
        spec_path
    };

    let unmet_spec = write_spec("guidance-unmet", false);
    let ok_spec = write_spec("guidance-ok", true);

    // 1. Without --strict-properties: exits 0, reports guidance + scorecard HTML.
    let cli_html = tmp.path().join("cli-scorecard.html");
    let base_out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args([
                "explore",
                unmet_spec.to_str().unwrap(),
                "--mode",
                "guided",
                "--branches",
                "2",
                "-j",
                "1",
                "--warm-until-signal",
                "setup_complete",
                "--report-html",
                cli_html.to_str().unwrap(),
                "--json",
            ]),
    );
    let report: Value = serde_json::from_slice(&base_out.stdout).expect("parse base report");
    assert_eq!(report["failed"], 0, "{report}");
    assert!(
        !report["strict_properties"].as_bool().unwrap_or(false),
        "{report}"
    );
    assert!(
        !report["properties_failed"].as_bool().unwrap_or(false),
        "{report}"
    );
    assert_eq!(report["verdict"], "passed", "{report}");
    assert_eq!(report["max_probes"], json!({}), "{report}");

    let guidance = &report["guidance"];
    check_f64_near(
        guidance["lag_margin"]["best_value"].as_f64().unwrap(),
        -3.0,
        "lag_margin",
    );
    assert_eq!(guidance["lag_margin"]["maximize"], true);
    assert_eq!(guidance["lag_margin"]["kind"], "numeric");
    check_f64_near(
        guidance["headroom"]["best_value"].as_f64().unwrap(),
        1.0,
        "headroom",
    );
    assert_eq!(guidance["headroom"]["maximize"], false);
    check_f64_near(
        guidance["all_checks"]["best_value"].as_f64().unwrap(),
        2.0,
        "all_checks",
    );
    assert_eq!(guidance["all_checks"]["kind"], "boolean");

    let props = &report["properties"];
    for pid in [
        "always_required",
        "always_optional",
        "sometimes_hit",
        "sometimes_never",
        "reachable_never",
        "unreachable_safe",
    ] {
        assert_eq!(
            props[pid]["registered"], true,
            "missing registered {pid}: {props}"
        );
    }
    assert_eq!(props["sometimes_warmup_only"]["hits"], 1);
    assert_eq!(props["sometimes_warmup_only"]["true_hits"], 1);
    assert_eq!(props["sometimes_warmup_only"]["branches_true"], 0);

    let unmet = report["unmet_properties"]
        .as_array()
        .expect("unmet_properties");
    assert_eq!(unmet.len(), 2, "{unmet:?}");
    assert!(
        unmet
            .iter()
            .any(|u| u.as_str().unwrap_or("").contains("sometimes_never"))
    );
    assert!(
        unmet
            .iter()
            .any(|u| u.as_str().unwrap_or("").contains("reachable_never"))
    );

    assert_eq!(
        report["report_html_path"],
        cli_html.to_string_lossy().as_ref()
    );
    let html_body = fs::read_to_string(&cli_html).expect("read cli html");
    assert!(html_body.contains("Property Scorecard"));
    assert!(html_body.contains("sometimes_never"));
    assert!(html_body.contains("UNMET"));
    assert!(html_body.contains("lag_margin"));

    // 2. With --strict-properties and unmet properties: exits non-zero.
    let strict_fail = Command::new(&bin)
        .env("FALSIM_HOME", &home)
        .current_dir(tmp.path())
        .args([
            "explore",
            unmet_spec.to_str().unwrap(),
            "--mode",
            "flat",
            "--branches",
            "1",
            "-j",
            "1",
            "--warm-until-signal",
            "setup_complete",
            "--strict-properties",
            "--json",
        ])
        .output()
        .expect("run strict fail");
    assert!(!strict_fail.status.success());
    let strict_report: Value =
        serde_json::from_slice(&strict_fail.stdout).expect("parse strict fail");
    assert_eq!(strict_report["strict_properties"], true);
    assert_eq!(strict_report["properties_failed"], true);
    assert_eq!(strict_report["verdict"], "failed");
    assert_eq!(
        strict_report["unmet_properties"].as_array().unwrap().len(),
        2
    );

    // 3. With --strict-properties and all satisfied: exits 0.
    let strict_ok = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args([
                "explore",
                ok_spec.to_str().unwrap(),
                "--mode",
                "flat",
                "--branches",
                "1",
                "-j",
                "1",
                "--warm-until-signal",
                "setup_complete",
                "--strict-properties",
                "--json",
            ]),
    );
    let ok_report: Value = serde_json::from_slice(&strict_ok.stdout).expect("parse strict ok");
    assert_eq!(ok_report["strict_properties"], true);
    assert!(
        !ok_report["properties_failed"].as_bool().unwrap_or(false),
        "{ok_report}"
    );
    assert_eq!(ok_report["verdict"], "passed");
    assert!(
        ok_report["unmet_properties"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{ok_report}"
    );

    // 4. gRPC parity via Explore RPC.
    let home_str = home.to_string_lossy().into_owned();
    let grpc_html = tmp.path().join("grpc-scorecard.html");
    let mut client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &home_str)])
        .await
        .expect("start grpc");
    let grpc_report = client
        .explore(json!({
            "name": "guidance-grpc",
            "max_virtual_ms": 5000,
            "nodes": [{
                "name": "n0",
                "command": ["/bin/sh", "/guest.sh"],
                "env": ["ANTITHESIS_SDK_LOCAL_OUTPUT=/dev/falsim"],
                "files": [{"path": "/guest.sh", "contents": guest_script}],
                "role": "driver",
            }],
            "mode": "flat",
            "branches": 1,
            "jobs": 1,
            "warm_until_signal": "setup_complete",
            "strict_properties": true,
            "minimize_max_trials": 8,
            "minimize_budget_ms": 5000,
            "report_html": grpc_html,
        }))
        .await
        .expect("grpc explore");
    assert_eq!(grpc_report["strict_properties"], true);
    assert_eq!(grpc_report["properties_failed"], true);
    assert_eq!(grpc_report["verdict"], "failed");
    check_f64_near(
        grpc_report["guidance"]["lag_margin"]["best_value"]
            .as_f64()
            .unwrap(),
        -3.0,
        "grpc lag_margin",
    );
    assert_eq!(grpc_report["unmet_properties"].as_array().unwrap().len(), 2);
    assert!(grpc_html.is_file());
    assert_eq!(
        fs::canonicalize(grpc_report["report_html_path"].as_str().unwrap()).unwrap(),
        fs::canonicalize(&grpc_html).unwrap()
    );
    client.close().await.expect("close");
}

#[tokio::test]
async fn v2_leases_revocation_eps_and_deterministic_replay() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("antithesis-v2");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("create home");
    let Some(erofs) = build_v2_guest_erofs(tmp.path()) else {
        eprintln!("skipped: requires Linux C compiler and mkfs.erofs");
        return;
    };
    let bin = falsim_bin();

    let write_spec = |name: &str, extra_env: &[&str]| -> PathBuf {
        let mut node_env = vec!["LD_LIBRARY_PATH=/lib"];
        node_env.extend_from_slice(extra_env);
        let spec_path = tmp.path().join(format!("{name}.json"));
        fs::write(
            &spec_path,
            serde_json::to_string_pretty(&json!({
                "name": name,
                "max_virtual_ms": 5000,
                "nodes": [{
                    "name": "n0",
                    "root": erofs,
                    "command": ["/bin/antithesis_v2_leases_guest"],
                    "env": node_env,
                    "role": "driver",
                }]
            }))
            .expect("serialize spec"),
        )
        .expect("write spec");
        spec_path
    };

    let pass_spec = write_spec("v2-pass", &["EXPECT_LEASE_CACHE=1"]);
    let eps_spec = write_spec("v2-eps", &["FALSIM_EDGE_PAUSE_PPM=0"]);
    let fail_spec = write_spec("v2-fail", &["FAIL_AFTER_PAUSE=1"]);

    // 1. Default edge-pause-ppm=0: v2 ABI negotiated, hot loop cached, zero pauses.
    let out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args([
                "explore",
                pass_spec.to_str().unwrap(),
                "--mode",
                "flat",
                "--branches",
                "2",
                "-j",
                "1",
                "--warm-until-signal",
                "setup_complete",
                "--json",
            ]),
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("parse v2 pass");
    assert_eq!(report["passed"], 2, "{report}");
    assert_eq!(report["failed"], 0, "{report}");
    assert!(
        report["sancov"]["sancov_modules"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );
    assert_eq!(report["edge_pauses"].as_u64().unwrap_or(0), 0, "{report}");

    // 2. Uniform EPS-lite (--edge-pause-ppm 1000000): exact 377 pauses.
    let eps_out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args([
                "explore",
                eps_spec.to_str().unwrap(),
                "--mode",
                "flat",
                "--branches",
                "2",
                "-j",
                "1",
                "--warm-until-signal",
                "setup_complete",
                "--edge-pause-ppm",
                "1000000",
                "--json",
            ]),
    );
    let eps_report: Value = serde_json::from_slice(&eps_out.stdout).expect("parse eps");
    assert_eq!(eps_report["passed"], 2, "{eps_report}");
    assert_eq!(eps_report["failed"], 0, "{eps_report}");
    assert_eq!(
        eps_report["edge_pauses"].as_u64().unwrap_or(0),
        377,
        "{eps_report}"
    );

    // 2b. Adaptive EPS-lite: decays hot edge while pausing rare post-branch edges.
    let adap_out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args([
                "explore",
                eps_spec.to_str().unwrap(),
                "--mode",
                "flat",
                "--branches",
                "2",
                "-j",
                "1",
                "--warm-until-signal",
                "setup_complete",
                "--edge-pause-ppm",
                "1000000",
                "--edge-pause-mode",
                "adaptive",
                "--json",
            ]),
    );
    let adap_report: Value = serde_json::from_slice(&adap_out.stdout).expect("parse adaptive");
    assert_eq!(adap_report["passed"], 2, "{adap_report}");
    assert_eq!(adap_report["failed"], 0, "{adap_report}");
    let adap_pauses = adap_report["edge_pauses"].as_u64().unwrap_or(0);
    assert!(
        (74..180).contains(&adap_pauses),
        "unexpected adaptive pauses: {adap_report}"
    );

    // 2c. Guided adaptive EPS-lite starting from --edge-pause-ppm 0.
    let guided_out = run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args([
                "explore",
                eps_spec.to_str().unwrap(),
                "--mode",
                "guided",
                "--branches",
                "8",
                "-j",
                "1",
                "--warm-until-signal",
                "setup_complete",
                "--sample-ms",
                "1",
                "--edge-pause-ppm",
                "0",
                "--edge-pause-mode",
                "adaptive",
                "--json",
            ]),
    );
    let guided_report: Value = serde_json::from_slice(&guided_out.stdout).expect("parse guided");
    assert_eq!(guided_report["passed"], 8, "{guided_report}");
    assert_eq!(guided_report["failed"], 0, "{guided_report}");
    assert!(
        guided_report["edge_pauses"].as_u64().unwrap_or(0) > 0,
        "{guided_report}"
    );

    // 3. Record failure with active adaptive EPS-lite and verify --machine every replay.
    let rec_out = Command::new(&bin)
        .env("FALSIM_HOME", &home)
        .current_dir(tmp.path())
        .args([
            "explore",
            fail_spec.to_str().unwrap(),
            "--mode",
            "flat",
            "--branches",
            "1",
            "-j",
            "1",
            "--warm-until-signal",
            "setup_complete",
            "--edge-pause-ppm",
            "500000",
            "--edge-pause-mode",
            "adaptive",
            "--record-failure",
            "--json",
        ])
        .output()
        .expect("run eps fail");
    assert!(!rec_out.status.success());
    let rec_report: Value = serde_json::from_slice(&rec_out.stdout).expect("parse eps fail");
    assert_eq!(rec_report["failed"], 1, "{rec_report}");
    assert!(
        rec_report["edge_pauses"].as_u64().unwrap_or(0) > 0,
        "{rec_report}"
    );
    let rec_id = rec_report["recorded_run_id"]
        .as_str()
        .expect("recorded_run_id");
    run_cmd(
        Command::new(&bin)
            .env("FALSIM_HOME", &home)
            .current_dir(tmp.path())
            .args(["replay", rec_id, "--machine", "every"]),
    );

    // 4. gRPC parity via Explore RPC.
    let home_str = home.to_string_lossy().into_owned();
    let mut client = GrpcClient::start_in(tmp.path(), &[("FALSIM_HOME", &home_str)])
        .await
        .expect("start grpc");
    let grpc_report = client
        .explore(json!({
            "name": "v2-grpc",
            "max_virtual_ms": 5000,
            "nodes": [{
                "name": "n0",
                "root": erofs,
                "command": ["/bin/antithesis_v2_leases_guest"],
                "env": ["LD_LIBRARY_PATH=/lib"],
                "role": "driver",
            }],
            "mode": "flat",
            "branches": 1,
            "jobs": 1,
            "warm_until_signal": "setup_complete",
            "edge_pause_ppm": 1_000_000,
            "edge_pause_mode": "adaptive",
        }))
        .await
        .expect("grpc v2 explore");
    assert_eq!(grpc_report["passed"], 1, "{grpc_report}");
    let grpc_pauses = grpc_report["edge_pauses"].as_u64().unwrap_or(0);
    assert!((37..150).contains(&grpc_pauses), "{grpc_report}");
    client.close().await.expect("close");
}
