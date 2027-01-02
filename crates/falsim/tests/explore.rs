//! End-to-end integration tests for `falsim explore --record-failure`
//! on real KVM/HVF clusters (Finding #1424).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use falsim_core::cluster::ClusterRun;
use falsim_core::explore::{ExploreReport, FailureVerification};
use falsim_core::run::CompareMachine;
use falsim_core::{Guest, Home};
use falsim_trace::cluster::{ClusterSpecFile, ClusterVerdict, NetworkSpecFile, NodeSpecFile};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "falsim-explore-it-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("creating temp dir");
        TempDir(dir)
    }

    fn falsim(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_falsim"));
        cmd.current_dir(&self.0)
            .env("FALSIM_HOME", self.0.join("oci"));
        cmd
    }

    fn home(&self) -> Home {
        Home::at(self.0.clone()).expect("open test project")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn require_kvm_and_guest() -> Option<Guest> {
    if falsim_vmm::kvm::open().is_err() {
        eprintln!("skipped: /dev/kvm unavailable");
        return None;
    }
    let Ok(guest) = Guest::from_env() else {
        eprintln!("skipped: FALSIM_KERNEL / FALSIM_INITRD not set");
        return None;
    };
    Some(guest)
}

fn build_cov_probes(root: &Path) {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let sdk = repo().join("sdk/c");
    let status = Command::new(&cc)
        .args(["-static", "-O2", "-o"])
        .arg(root.join("cov_probes"))
        .arg("-I")
        .arg(&sdk)
        .arg(repo().join("crates/falsim-core/tests/guest/cov_probes.c"))
        .status()
        .unwrap_or_else(|e| panic!("running {cc}: {e}"));
    assert!(status.success(), "{cc} failed to build cov_probes: {status}");
}

/// Finding #1424: `falsim explore --record-failure` replays the exact
/// failing lineage from the baseline warm prefix `[0, warm_ms]` through every
/// branch step (including BUGGIFY activation after warm-up) and publishes a
/// recorded run whose verdict matches the explored failure.
#[test]
fn explore_record_failure_replays_post_warmup_buggify_lineage() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let root = TempDir::new("root-pwbug");
    build_cov_probes(&root.0);
    let home_dir = TempDir::new("home-pwbug");

    let spec = ClusterSpecFile {
        name: "pwbug-test".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(10_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: None,
            latency_us: Some(1_000),
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: None,
            duplicate_ppm: None,
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![NodeSpecFile {
            name: "n1".into(),
            ip: Some("10.0.0.1".into()),
            root: Some(root.0.clone()),
        root_hash: None,
            image: None,
            build: None,
            packages: Vec::new(),
            entrypoint: None,
            cwd: None,
            command: vec!["/cov_probes".into(), "post-warm-buggify".into()],
            env: Vec::new(),
            uid: None,
            gid: None,
            mem_mib: Some(128),
            cores: Some(1),
            clock_skew_ms: 0,
            clock_drift_ppm: 0,
            role: Some("driver".into()),
            zone: None,
            rack: None,
            dc: None,
            display: false,
            display_width: None,
            display_height: None,
            disk_mib: None,
            disk_image: None,
            disk_mount: None,
            nested_kvm: false,
            files: Vec::new(),
            mounts: Vec::new(),
            aliases: Vec::new(),
            extra_hosts: Vec::new(),
        ebpf: Vec::new(),
        }],
    };
    let spec_path = home_dir.0.join("cluster.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).expect("write spec");

    let output = home_dir
        .falsim()
        .args([
            "explore",
            spec_path.to_str().unwrap(),
            "--mode",
            "guided",
            "--warm-ms",
            "20",
            "--branches",
            "24",
            "--jobs",
            "1",
            "--seed",
            "7",
            "--clock",
            "exits",
            "--buggify",
            "--record-failure",
            "--json",
        ])
        .output()
        .expect("running falsim explore");
    // `falsim explore` exits 1 when a bug is found while still writing
    // the full `ExploreReport` JSON to stdout.
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 on found failure (status={}): stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let report: ExploreReport = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "parsing ExploreReport JSON: {e}\nstdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    let first_failure = report
        .first_failure
        .as_ref()
        .expect("exploration must trigger post-warm-buggify failure");
    assert!(
        first_failure
            .failure_reasons
            .iter()
            .any(|r| r.contains("post-warm-buggify-fail")),
        "unexpected explored failure reasons: {:?}",
        first_failure.failure_reasons
    );
    let recorded_id = report
        .recorded_run_id
        .as_deref()
        .expect("--record-failure must publish matching recorded_run_id");

    assert_eq!(report.verdict, "failed");
    let group = &report.failure_groups[0];
    assert_eq!(group.recorded_run_id.as_deref(), Some(recorded_id));
    assert!(
        matches!(group.verification, FailureVerification::Verified { .. }),
        "expected a verified recording: {group:?}"
    );

    let home = home_dir.home();
    let run = ClusterRun::find(&home, recorded_id).expect("open recorded ClusterRun");
    assert_eq!(
        run.manifest.verdict,
        ClusterVerdict::Failed {
            reasons: first_failure.failure_reasons.clone(),
        },
        "recorded run verdict must match the exact explored failure"
    );
}

fn build_syscall_cov_test(root: &Path) {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let status = Command::new(&cc)
        .args(["-static", "-O2", "-o"])
        .arg(root.join("syscall_cov_test"))
        .arg(repo().join("crates/falsim-core/tests/guest/syscall_cov_test.c"))
        .status()
        .unwrap_or_else(|e| panic!("running {cc}: {e}"));
    assert!(
        status.success(),
        "{cc} failed to build syscall_cov_test: {status}"
    );
}

/// An uninstrumented binary (no falsim.h probes, no SanCov) drives guided
/// coverage growth across a 2-node cluster purely via per-node syscall coverage.
#[test]
fn explore_guided_grows_corpus_from_uninstrumented_syscall_coverage() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let root = TempDir::new("root-uninst-sc");
    build_syscall_cov_test(&root.0);
    let home_dir = TempDir::new("home-uninst-sc");

    let mk_node = |name: &str, ip: &str, role: &str| NodeSpecFile {
        name: name.into(),
        ip: Some(ip.into()),
        root: Some(root.0.clone()),
        root_hash: None,
        image: None,
        build: None,
        packages: Vec::new(),
        entrypoint: None,
        cwd: None,
        command: vec!["/syscall_cov_test".into(), "explore".into()],
        env: Vec::new(),
        uid: None,
        gid: None,
        mem_mib: Some(128),
        cores: Some(1),
        clock_skew_ms: 0,
        clock_drift_ppm: 0,
        role: Some(role.into()),
        zone: None,
        rack: None,
        dc: None,
        display: false,
        display_width: None,
        display_height: None,
        disk_mib: None,
        disk_image: None,
        disk_mount: None,
        nested_kvm: false,
        files: Vec::new(),
        mounts: Vec::new(),
        aliases: Vec::new(),
        extra_hosts: Vec::new(),
        ebpf: Vec::new(),
    };

    let spec = ClusterSpecFile {
        name: "uninst-syscall-explore".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(10_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: None,
            latency_us: Some(1_000),
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: None,
            duplicate_ppm: None,
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![
            mk_node("n1", "10.0.0.1", "driver"),
            mk_node("n2", "10.0.0.2", "driver"),
        ],
    };
    let spec_path = home_dir.0.join("cluster.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).expect("write spec");

    let output = home_dir
        .falsim()
        .args([
            "explore",
            "--mode",
            "guided",
            "--warm-ms",
            "10",
            "--sample-ms",
            "20",
            "--branches",
            "12",
            "--jobs",
            "1",
            "--seed",
            "7",
            "--json",
        ])
        .arg(&spec_path)
        .output()
        .expect("running falsim explore");

    assert!(
        output.status.success(),
        "explore exited {}: stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let report: ExploreReport = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "parsing ExploreReport JSON: {e}\nstdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert!(
        report.probes.is_empty() && report.sancov.sancov_modules == 0,
        "binary must remain completely uninstrumented"
    );
    assert!(
        report.syscall_features > 0,
        "expected syscall coverage features on uninstrumented binary: {report:?}"
    );
    assert!(
        report.corpus_size >= 2,
        "syscall coverage should grow the guided corpus beyond the first run (got {}): {:?}",
        report.corpus_size,
        report.corpus
    );
    let nodes_with_syscalls: std::collections::BTreeSet<u16> = report
        .corpus
        .iter()
        .flat_map(|e| e.new_syscalls.iter().map(|(node, _)| *node))
        .collect();
    assert_eq!(
        nodes_with_syscalls,
        std::collections::BTreeSet::from([0u16, 1u16]),
        "both nodes must contribute distinct node-scoped syscall coverage: {:?}",
        report.corpus
    );

    // Cold-root (`--warm-ms 0`) determinism: the root checkpoint precedes
    // guest PORT_SETUP, yet successive branches on the same worker must keep
    // periodic sampling enabled and produce identical deterministic lineages.
    let run_cold = || {
        let out = home_dir
            .falsim()
            .args([
                "explore",
                "--mode",
                "guided",
                "--warm-ms",
                "0",
                "--sample-ms",
                "20",
                "--branches",
                "6",
                "--jobs",
                "1",
                "--seed",
                "7",
                "--json",
            ])
            .arg(&spec_path)
            .output()
            .expect("running cold-root falsim explore");
        assert!(
            out.status.success(),
            "cold-root explore exited {}: stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<ExploreReport>(&out.stdout).expect("parse cold-root ExploreReport")
    };
    let cold_a = run_cold();
    let cold_b = run_cold();
    assert!(
        cold_a.syscall_features > 0 && cold_a.corpus_size >= 2,
        "cold-root explore should discover syscall coverage and grow corpus: {cold_a:?}"
    );
    let cold_corpus_sig = |r: &ExploreReport| {
        r.corpus
            .iter()
            .map(|e| {
                (
                    e.id,
                    e.parent,
                    e.branch,
                    e.new_features,
                    e.new_syscalls.clone(),
                    e.lineage
                        .iter()
                        .map(|s| (s.from_ns, s.seed, s.schedule))
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        cold_corpus_sig(&cold_a),
        cold_corpus_sig(&cold_b),
        "cold-root exploration must be deterministic across runs"
    );
    assert!(
        cold_a.corpus.iter().any(|e| {
            e.lineage.len() >= 2
                && e.lineage.last().is_some_and(|s| s.from_ns > 0)
        }),
        "cold-root guided forks should branch at sampled non-zero timestamps: {:?}",
        cold_a.corpus
    );
}

/// End-to-end KVM test covering zero-exit semantic state tags (`FALSIM_STATE_TAG`),
/// cross-node state pairs, per-branch `BranchOutcome.max_probes` + `max_probes_sum`,
/// and persistent corpus save/reload (`--corpus-out` -> `--corpus-in`, including
/// graceful re-evaluation when cluster ID / warm-ms / invalid entries change).
#[test]
fn explore_semantic_state_pairs_per_branch_max_probes_and_persistent_corpus() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let root = TempDir::new("root-state-corpus");
    build_cov_probes(&root.0);
    let home_dir = TempDir::new("home-state-corpus");

    let mk_node = |name: &str, ip: &str, arg: &str| NodeSpecFile {
        name: name.into(),
        ip: Some(ip.into()),
        root: Some(root.0.clone()),
        root_hash: None,
        image: None,
        build: None,
        packages: Vec::new(),
        entrypoint: None,
        cwd: None,
        command: vec!["/cov_probes".into(), "state-tags".into(), arg.into()],
        env: Vec::new(),
        uid: None,
        gid: None,
        mem_mib: Some(128),
        cores: Some(1),
        clock_skew_ms: 0,
        clock_drift_ppm: 0,
        role: Some("driver".into()),
        zone: None,
        rack: None,
        dc: None,
        display: false,
        display_width: None,
        display_height: None,
        disk_mib: None,
        disk_image: None,
        disk_mount: None,
        nested_kvm: false,
        files: Vec::new(),
        mounts: Vec::new(),
        aliases: Vec::new(),
        extra_hosts: Vec::new(),
        ebpf: Vec::new(),
    };

    let corpus_path = home_dir.0.join("corpus.json");
    let spec = ClusterSpecFile {
        name: "state-corpus-test".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(5_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: None,
            latency_us: Some(1_000),
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: None,
            duplicate_ppm: None,
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![
            mk_node("n0", "10.0.0.1", "1"),
            mk_node("n1", "10.0.0.2", "2"),
        ],
    };
    let spec_path = home_dir.0.join("cluster.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).expect("write spec");

    // 1. Run with `--corpus-out` and verify semantic state tags, cross-node
    //    state pairs, and per-branch `max_probes` + `max_probes_sum`.
    let out1 = home_dir
        .falsim()
        .args([
            "explore",
            "--mode",
            "guided",
            "--warm-ms",
            "5",
            "--sample-ms",
            "10",
            "--branches",
            "4",
            "--jobs",
            "1",
            "--seed",
            "11",
            "--corpus-out",
            corpus_path.to_str().unwrap(),
            "--json",
        ])
        .arg(&spec_path)
        .output()
        .expect("run explore with --corpus-out");
    assert!(
        out1.status.success(),
        "explore run 1 failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let rep1: ExploreReport = serde_json::from_slice(&out1.stdout).expect("parse rep1");
    assert!(
        rep1.state_features >= 4,
        "expected >= 4 per-node semantic state values (2 phases x 2 nodes), got {rep1:?}"
    );
    assert!(
        rep1.cross_node_state_pairs >= 1,
        "expected >= 1 simultaneous cross-node semantic state pair, got {rep1:?}"
    );
    assert_eq!(rep1.outcomes.len(), 4);
    let mut sum_ops = 0u64;
    for o in &rep1.outcomes {
        let ops = o
            .max_probes
            .get("ops_done")
            .copied()
            .expect("each branch outcome must report per-branch max_probes");
        assert_eq!(ops, 14, "max(1+12, 2+12) = 14 per branch");
        sum_ops += ops;
    }
    assert_eq!(rep1.max_probes.get("ops_done"), Some(&14));
    assert_eq!(rep1.max_probes_sum.get("ops_done"), Some(&sum_ops));
    assert!(corpus_path.is_file(), "--corpus-out must write corpus.json");

    // 2. Mutate saved corpus to simulate binary/rootfs change + inject one
    //    invalid out-of-range-node lineage, then reload via `--corpus-in`.
    let mut persisted =
        falsim_core::explore::PersistedCorpus::load(&corpus_path).expect("load persisted corpus");
    assert!(!persisted.entries.is_empty());
    persisted.base_cluster_id = "stale-binary-id".into();
    persisted
        .entries
        .push(falsim_core::explore::PersistedCorpusEntry {
            lineage: vec![falsim_core::explore::LineageStep {
                audits: Vec::new(),
                alternatives: Vec::new(),
                operations: None,
                from_ns: persisted.root_ns,
                seed: 999,
                schedule: 999,
                buggify: false,
                nemesis: false,
                force_buggify: Vec::new(),
                faults: vec![falsim_core::explore::BranchFault::Crash { node: 9 }],
                delayed_faults: Vec::new(),
            }],
            depth: 5,
            features: 99,
            new_features: 99,
            feature_hashes: vec![1],
            buggify_sites: Vec::new(),
            end_ns: 100_000_000,
        });
    let stale_corpus_path = home_dir.0.join("stale_corpus.json");
    persisted
        .write_atomic(&stale_corpus_path)
        .expect("write stale corpus");

    let out2 = home_dir
        .falsim()
        .args([
            "explore",
            "--mode",
            "guided",
            "--warm-ms",
            "8",
            "--sample-ms",
            "10",
            "--branches",
            "4",
            "--jobs",
            "1",
            "--seed",
            "22",
            "--corpus-in",
            stale_corpus_path.to_str().unwrap(),
            "--json",
        ])
        .arg(&spec_path)
        .output()
        .expect("run explore with --corpus-in");
    assert!(
        out2.status.success(),
        "explore run 2 with stale corpus failed: stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let rep2: ExploreReport = serde_json::from_slice(&out2.stdout).expect("parse rep2");
    assert!(
        rep2.corpus_loaded >= 1,
        "valid lineages must be revalidated and seeded: {rep2:?}"
    );
    assert_eq!(
        rep2.corpus_dropped, 1,
        "out-of-range node lineage must be cleanly dropped without failing the run"
    );
    assert_eq!(rep2.errors, 0);
}

/// End-to-end CLI exploration test for `--sched-fuzz-ppm`:
/// - At `--sched-fuzz-ppm 0`, `sched_fuzz_race all` passes deterministically
///   across explored branches with `sched_fuzz_events == 0`.
/// - At `--sched-fuzz-ppm 500000`, `falsim explore` catches the hidden
///   multi-threaded race with `sched_fuzz_events > 0`, records full keyframes
///   via `--record-failure`, replays bit-for-bit under `CompareMachine::Every`,
///   and reproduces identically via `falsim replay-repro`.
#[cfg(target_os = "linux")]
#[test]
fn explore_sched_fuzz_catches_hidden_concurrency_races_and_replays_bit_for_bit() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let root = TempDir::new("root-sched-fuzz");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let status = Command::new(&cc)
        .args(["-static", "-O2", "-pthread", "-o"])
        .arg(root.0.join("sched_fuzz_race"))
        .arg(repo().join("crates/falsim-core/tests/guest/sched_fuzz_race.c"))
        .status()
        .unwrap_or_else(|e| panic!("running {cc}: {e}"));
    assert!(
        status.success(),
        "{cc} failed to build sched_fuzz_race: {status}"
    );

    let home_dir = TempDir::new("home-sched-fuzz");

    let spec = ClusterSpecFile {
        name: "sched-fuzz-explore".into(),
        mem_mib: Some(128),
        cores: Some(2),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(15_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile::default(),
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![NodeSpecFile {
            name: "driver".into(),
            ip: Some("10.0.0.10".into()),
            root: Some(root.0.clone()),
            root_hash: None,
            image: None,
            build: None,
            packages: Vec::new(),
            entrypoint: None,
            cwd: None,
            command: vec!["/sched_fuzz_race".into(), "all".into()],
            env: Vec::new(),
            uid: None,
            gid: None,
            mem_mib: Some(128),
            cores: Some(2),
            clock_skew_ms: 0,
            clock_drift_ppm: 0,
            role: Some("driver".into()),
            zone: None,
            rack: None,
            dc: None,
            display: false,
            display_width: None,
            display_height: None,
            disk_mib: None,
            disk_image: None,
            disk_mount: None,
            nested_kvm: false,
            files: Vec::new(),
            mounts: Vec::new(),
            aliases: Vec::new(),
            extra_hosts: Vec::new(),
        ebpf: Vec::new(),
        }],
    };
    let spec_path = home_dir.0.join("spec.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).expect("write spec");

    // 1. Baseline explore with --sched-fuzz-ppm 0 passes all branches cleanly.
    let base_out = home_dir
        .falsim()
        .args([
            "explore",
            "--mode",
            "flat",
            "--warm-ms",
            "0",
            "--no-warm-cache",
            "--branches",
            "3",
            "--jobs",
            "1",
            "--seed",
            "7",
            "--epoch",
            "1700000000",
            "--sched-fuzz-ppm",
            "0",
            "--json",
        ])
        .arg(&spec_path)
        .output()
        .expect("running baseline falsim explore");
    assert!(
        base_out.status.success(),
        "baseline explore failed ({}): stderr={}",
        base_out.status,
        String::from_utf8_lossy(&base_out.stderr)
    );
    let base_report: ExploreReport =
        serde_json::from_slice(&base_out.stdout).expect("parse baseline ExploreReport");
    assert_eq!(base_report.failed, 0, "baseline must not fail: {base_report:?}");
    assert_eq!(base_report.sched_fuzz_events, 0);

    // 2. Perturbed explore with --sched-fuzz-ppm 500000 catches the race,
    //    records full keyframes, and exports a standalone reproducer.
    let repro_path = home_dir.0.join("repro.json");
    let fuzz_out = home_dir
        .falsim()
        .args([
            "explore",
            "--mode",
            "flat",
            "--warm-ms",
            "0",
            "--no-warm-cache",
            "--branches",
            "6",
            "--jobs",
            "1",
            "--seed",
            "42",
            "--epoch",
            "1700000000",
            "--sched-fuzz-ppm",
            "500000",
            "--record-failure",
            "--repro-out",
        ])
        .arg(&repro_path)
        .arg("--json")
        .arg(&spec_path)
        .output()
        .expect("running perturbed falsim explore");
    assert!(
        !fuzz_out.status.success(),
        "perturbed explore should exit non-zero on caught race"
    );
    let fuzz_report: ExploreReport =
        serde_json::from_slice(&fuzz_out.stdout).expect("parse perturbed ExploreReport");
    assert!(
        fuzz_report.failed >= 1,
        "expected perturbed explore to catch race: {fuzz_report:?}"
    );
    assert!(
        fuzz_report.sched_fuzz_events > 0,
        "expected sched_fuzz_events > 0: {fuzz_report:?}"
    );
    let run_id = fuzz_report
        .recorded_run_id
        .as_deref()
        .expect("expected recorded_run_id");

    // 3. Bit-for-bit whole-machine replay (CompareMachine::Every) and strict
    //    verification that the driver exited specifically with code 1 and
    //    `RACE_CAUGHT:` (not an unrelated setup/syscall error exit 2).
    let home = home_dir.home();
    let recorded = ClusterRun::find(&home, run_id).expect("open recorded failing run");
    let driver_status = recorded
        .manifest
        .outcome
        .as_ref()
        .and_then(|o| o.nodes.first())
        .and_then(|n| n.status);
    let mut driver_out = String::new();
    recorded
        .node_run("driver")
        .expect("open driver node run")
        .output_lines(None, &mut |line| {
            driver_out.push_str(&line.text);
            driver_out.push('\n');
        })
        .expect("read driver output");
    // POSIX wait status encodes normal exit code `c` as `c << 8`.
    assert!(
        !recorded.manifest.verdict.passed()
            && driver_status == Some(1 << 8)
            && driver_out.contains("RACE_CAUGHT:"),
        "recorded failing run must fail specifically with exit 1 (wait status 256) and RACE_CAUGHT:, \
         got verdict={:?} status={:?} output={driver_out:?}",
        recorded.manifest.verdict,
        driver_status,
    );
    let replay = recorded
        .replay(&home, CompareMachine::Every)
        .expect("whole-machine replay");
    assert!(replay.identical, "explore->replay diverged: {replay:?}");
    assert!(
        replay.keyframes_compared >= 1,
        "expected >= 1 keyframe compared"
    );

    // 4. Standalone reproducer replay preserves sched_fuzz_ppm and reproduces.
    let repro_out = home_dir
        .falsim()
        .args(["replay-repro", "--json"])
        .arg(&repro_path)
        .output()
        .expect("running falsim replay-repro");
    assert!(
        repro_out.status.success(),
        "replay-repro failed ({}): stderr={}",
        repro_out.status,
        String::from_utf8_lossy(&repro_out.stderr)
    );
    let repro_json: serde_json::Value =
        serde_json::from_slice(&repro_out.stdout).expect("parse replay-repro json");
    assert_eq!(
        repro_json["reproduced"],
        serde_json::Value::Bool(true),
        "reproducer did not reproduce: {repro_json}"
    );
}

#[test]
fn probe_triggered_explore_hits_narrow_window_and_replays_deterministically() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let root = TempDir::new("root-trigger-window");
    let home_dir = TempDir::new("home-trigger-window");

    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let status = Command::new(&cc)
        .args(["-static", "-O2", "-o"])
        .arg(root.0.join("trigger_window"))
        .arg("-I")
        .arg(repo.join("sdk/c"))
        .arg(repo.join("crates/falsim-core/tests/guest/trigger_window.c"))
        .status()
        .expect("compile trigger_window");
    assert!(status.success(), "{cc} failed compiling trigger_window");

    let spec = ClusterSpecFile {
        name: "probe-trigger-window".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(1_500),
        slice_us: Some(500),
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile::default(),
        faults: Vec::new(),
        nemesis: Some(falsim_trace::cluster::NemesisSpecFile {
            tick_ms: 500,
            partition_prob_ppm: 0,
            asymmetric_partition_prob_ppm: 0,
            heal_prob_ppm: 0,
            crash_prob_ppm: 100_000,
            restart_prob_ppm: 1_000_000,
            replace_prob_ppm: 0,
            max_crashed: 1,
            clog_prob_ppm: 0,
            pause_prob_ppm: 0,
            clock_step_prob_ppm: 0,
            max_clock_step_ms: 0,
            clock_drift_prob_ppm: 0,
            max_clock_drift_ppm: 0,
            disk_stall_prob_ppm: 0,
            max_disk_stall_ms: 0,
            disk_error_prob_ppm: 0,
            max_disk_error_ms: 0,
            disk_error_io_ppm: 0,
            protect_nodes: vec!["drv".into()],
        }),
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![
            NodeSpecFile {
                name: "svc".into(),
                ip: Some("10.0.0.1".into()),
                root: Some(root.0.clone()),
                root_hash: None,
                image: None,
                build: None,
                packages: Vec::new(),
                entrypoint: None,
                cwd: None,
                command: vec!["/trigger_window".into()],
                env: Vec::new(),
                uid: None,
                gid: None,
                mem_mib: Some(128),
                cores: Some(1),
                clock_skew_ms: 0,
                clock_drift_ppm: 0,
                role: Some("service".into()),
                zone: None,
                rack: None,
                dc: None,
                display: false,
                display_width: None,
                display_height: None,
                disk_mib: Some(32),
                disk_image: None,
                disk_mount: Some("/data".into()),
                nested_kvm: false,
                files: Vec::new(),
                mounts: Vec::new(),
                aliases: Vec::new(),
                extra_hosts: Vec::new(),
        ebpf: Vec::new(),
            },
            NodeSpecFile {
                name: "drv".into(),
                ip: Some("10.0.0.2".into()),
                root: None,
                root_hash: None,
                image: None,
                build: None,
                packages: Vec::new(),
                entrypoint: None,
                cwd: None,
                command: vec!["/bin/sh".into(), "-c".into(), "sleep 0.9".into()],
                env: Vec::new(),
                uid: None,
                gid: None,
                mem_mib: Some(128),
                cores: Some(1),
                clock_skew_ms: 0,
                clock_drift_ppm: 0,
                role: Some("driver".into()),
                zone: None,
                rack: None,
                dc: None,
                display: false,
                display_width: None,
                display_height: None,
                disk_mib: None,
                disk_image: None,
                disk_mount: None,
                nested_kvm: false,
                files: Vec::new(),
                mounts: Vec::new(),
                aliases: Vec::new(),
                extra_hosts: Vec::new(),
        ebpf: Vec::new(),
            },
        ],
    };

    let spec_path = home_dir.0.join("cluster.json");
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).expect("write spec");

    let out = home_dir
        .falsim()
        .args([
            "explore",
            "--mode",
            "guided",
            "--warm-ms",
            "20",
            "--sample-ms",
            "100",
            "--branches",
            "8",
            "--jobs",
            "1",
            "--seed",
            "5",
            "--nemesis",
            "--no-warm-cache",
            "--record-failure",
            "--trigger-probe",
            "critical_*",
            "--json",
        ])
        .arg(&spec_path)
        .output()
        .expect("running falsim explore --trigger-probe");
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected failing explore exit code 1, got {:?}\nstderr={}\nstdout={}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );

    let report: ExploreReport =
        serde_json::from_slice(&out.stdout).expect("parse trigger ExploreReport");
    assert!(
        report.trigger_forks >= 1,
        "expected probe-triggered forks >= 1: {report:?}"
    );
    assert_eq!(report.trigger_probes, vec!["critical_*"]);
    assert!(
        report.failed >= 1,
        "expected probe-triggered crash to catch lost-commit-window: {report:?}"
    );
    let fail = report.first_failure.as_ref().expect("first failure");
    assert!(
        fail.failure_reasons
            .iter()
            .any(|r| r.contains("lost-commit-window")),
        "unexpected failure reasons: {:?}",
        fail.failure_reasons
    );

    let run_id = report
        .recorded_run_id
        .as_deref()
        .expect("recorded failing run id");
    let home = home_dir.home();
    let recorded = ClusterRun::find(&home, run_id).expect("open recorded run");
    let rep = recorded
        .replay(&home, CompareMachine::Every)
        .expect("replay recorded probe-triggered failure");
    assert!(
        rep.identical,
        "probe-triggered recorded failure replay diverged: {rep:?}"
    );
}

#[test]
fn ebpf_kfunc_explore_trigger_probes_and_fail() {
    if require_kvm_and_guest().is_none() {
        return;
    }
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());
    if Command::new(&clang).arg("--version").output().is_err() {
        eprintln!("skipped: {clang} unavailable for BPF compilation");
        return;
    }

    let root = TempDir::new("ebpf-explore-root");
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let sdk = repo.join("sdk/c");
    let guest_dir = repo.join("crates/falsim-core/tests/guest");

    let bpf_status = Command::new(&clang)
        .args(["-O2", "-g", "-target", "bpf", "-c", "-I"])
        .arg(&sdk)
        .arg(guest_dir.join("ebpf_cov.bpf.c"))
        .arg("-o")
        .arg(root.0.join("ebpf_cov.bpf.o"))
        .status()
        .expect("compile ebpf_cov.bpf.c");
    assert!(bpf_status.success(), "{clang} failed compiling ebpf_cov.bpf.c");

    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let cc_status = Command::new(&cc)
        .args(["-static", "-O2", "-pthread", "-I"])
        .arg(&sdk)
        .arg(guest_dir.join("ebpf_cov_guest.c"))
        .arg("-o")
        .arg(root.0.join("ebpf_cov_guest"))
        .status()
        .expect("compile ebpf_cov_guest.c");
    assert!(cc_status.success(), "{cc} failed compiling ebpf_cov_guest.c");

    let make_spec = |name: &str, mode: &str| ClusterSpecFile {
        name: name.into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(5_000),
        slice_us: Some(5_000),
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: None,
            latency_us: Some(500),
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: None,
            duplicate_ppm: None,
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![NodeSpecFile {
            name: "n1".into(),
            ip: Some("10.0.0.1".into()),
            root: Some(root.0.clone()),
            root_hash: None,
            image: None,
            build: None,
            packages: Vec::new(),
            entrypoint: None,
            cwd: None,
            command: vec!["/ebpf_cov_guest".into(), mode.into()],
            env: Vec::new(),
            uid: None,
            gid: None,
            mem_mib: Some(128),
            cores: Some(1),
            clock_skew_ms: 0,
            clock_drift_ppm: 0,
            role: Some("driver".into()),
            zone: None,
            rack: None,
            dc: None,
            display: false,
            display_width: None,
            display_height: None,
            disk_mib: None,
            disk_image: None,
            disk_mount: None,
            nested_kvm: false,
            files: Vec::new(),
            mounts: Vec::new(),
            aliases: Vec::new(),
            extra_hosts: Vec::new(),
        ebpf: Vec::new(),
        }],
    };

    // 1. Warm-root explore: attach BPF once before setup_complete, verify
    //    probes, probe_max, and trigger_probes work across rewound branches.
    {
        let home_dir = TempDir::new("ebpf-explore-warm");
        let spec_path = home_dir.0.join("cluster.json");
        let spec = make_spec("ebpf-warm-explore", "warm_explore");
        fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let out = home_dir
            .falsim()
            .args([
                "explore",
                "--mode",
                "guided",
                "--warm-until-signal",
                "setup_complete",
                "--sample-ms",
                "20",
                "--branches",
                "3",
                "--jobs",
                "1",
                "--seed",
                "11",
                "--no-warm-cache",
                "--trigger-probe",
                "ebpf_fentry_*",
                "--json",
            ])
            .arg(&spec_path)
            .output()
            .expect("running falsim explore warm_explore");
        assert!(
            out.status.success(),
            "warm_explore failed: {:?}\nstderr={}\nstdout={}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        let report: ExploreReport =
            serde_json::from_slice(&out.stdout).expect("parse warm ExploreReport");
        assert_eq!(report.failed, 0, "unexpected failure: {report:?}");
        assert!(
            report.probes.iter().any(|p| p == "ebpf_fentry_sync"),
            "expected ebpf_fentry_sync in report.probes: {:?}",
            report.probes
        );
        assert!(
            report.probes.iter().any(|p| p == "ebpf_buf_sync"),
            "expected ebpf_buf_sync in report.probes: {:?}",
            report.probes
        );
        assert!(
            report.probes.iter().any(|p| p == "ebpf_raw_tp_sys_enter"),
            "expected ebpf_raw_tp_sys_enter in report.probes: {:?}",
            report.probes
        );
        assert!(
            report.probes.iter().any(|p| p == "ebpf_guest_checks_ok"),
            "expected ebpf_guest_checks_ok in report.probes: {:?}",
            report.probes
        );
        assert!(
            report.trigger_forks >= 1,
            "expected trigger_forks >= 1 from ebpf_fentry_sync: {report:?}"
        );
    }

    // 2. Kernel-detected invariant violations via bpf_falsim_fail and bpf_falsim_fail_buf
    //    must fail the exploration branch cleanly and replay identically.
    for (mode, expected_id, expected_msg) in [
        ("fail", "ebpf_sync_invariant", "sync threshold exceeded"),
        ("fail_buf", "ebpf_buf_invariant", "sync_hit=1"),
    ] {
        let home_dir = TempDir::new(&format!("ebpf-explore-{mode}"));
        let spec_path = home_dir.0.join("cluster.json");
        let spec = make_spec(&format!("ebpf-{mode}"), mode);
        fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let out = home_dir
            .falsim()
            .args([
                "explore",
                "--mode",
                "guided",
                "--warm-ms",
                "0",
                "--branches",
                "1",
                "--jobs",
                "1",
                "--seed",
                "13",
                "--no-warm-cache",
                "--record-failure",
                "--json",
            ])
            .arg(&spec_path)
            .output()
            .expect("running falsim explore fail mode");
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected failing explore exit code 1 for {mode}, got {:?}\nstderr={}\nstdout={}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        let report: ExploreReport =
            serde_json::from_slice(&out.stdout).expect("parse fail ExploreReport");
        assert!(report.failed >= 1, "expected failed >= 1 for {mode}: {report:?}");
        let fail = report.first_failure.as_ref().expect("first_failure");
        assert!(
            fail.failure_reasons
                .iter()
                .any(|r| r.contains(expected_id) && r.contains(expected_msg)),
            "mode={mode}: unexpected failure_reasons={:?}",
            fail.failure_reasons
        );

        let run_id = report
            .recorded_run_id
            .as_deref()
            .expect("recorded failing run id");
        let home = home_dir.home();
        let recorded = ClusterRun::find(&home, run_id).expect("open recorded run");
        let rep = recorded
            .replay(&home, CompareMachine::Every)
            .expect("replay recorded eBPF failure");
        assert!(
            rep.identical,
            "mode={mode}: recorded eBPF failure replay diverged: {rep:?}"
        );
    }

    // 3. Invariant IDs longer than 64 bytes that share a 64-byte prefix must
    //    produce distinct 64-byte hashed IDs (<47-byte prefix>_<16-hex>).
    {
        let home_dir = TempDir::new("ebpf-explore-fail-long-id");
        let spec_path = home_dir.0.join("cluster.json");
        let spec = make_spec("ebpf-fail-long-id", "fail_long_id");
        fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

        let out = home_dir
            .falsim()
            .args([
                "explore",
                "--mode",
                "guided",
                "--warm-ms",
                "0",
                "--branches",
                "1",
                "--jobs",
                "1",
                "--seed",
                "17",
                "--no-warm-cache",
                "--json",
            ])
            .arg(&spec_path)
            .output()
            .expect("running falsim explore fail_long_id");
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected failing explore exit code 1 for fail_long_id, got {:?}\nstderr={}\nstdout={}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        let report: ExploreReport =
            serde_json::from_slice(&out.stdout).expect("parse fail_long_id ExploreReport");
        let fail = report.first_failure.as_ref().expect("first_failure");
        let prefix = "ebpf_long_invariant_012345678901234567890123456_";
        assert_eq!(prefix.len(), 48);
        let assertions: Vec<&str> = fail
            .failure_reasons
            .iter()
            .flat_map(|r| r.split("; "))
            .collect();
        let r1 = assertions
            .iter()
            .copied()
            .find(|r| r.contains(prefix) && r.contains("first long id"))
            .unwrap_or_else(|| panic!("missing first long id failure: {:?}", fail.failure_reasons));
        let r2 = assertions
            .iter()
            .copied()
            .find(|r| r.contains(prefix) && r.contains("second long id"))
            .unwrap_or_else(|| panic!("missing second long id failure: {:?}", fail.failure_reasons));
        fn extract_id<'a>(reason: &'a str, prefix: &str) -> &'a str {
            let start = reason.find(prefix).expect("prefix");
            &reason[start..start + 64]
        }
        let id1 = extract_id(r1, prefix);
        let id2 = extract_id(r2, prefix);
        assert_ne!(
            id1, id2,
            "distinct >64-byte invariant IDs must not collide after hashing: id1={id1} id2={id2}"
        );
    }
}

/// Verifies `falsim explore` with pure-Rust host-compiled declarative
/// eBPF probes (both spec-inline `ebpf` and CLI `--ebpf <program.json>`)
/// attached automatically by `falsim-init` before workload start (zero clang,
/// zero guest loader).
#[test]
fn declarative_ebpf_explore_and_cli_flag() {
    if require_kvm_and_guest().is_none() {
        return;
    }
    let tmp = TempDir::new("decl-ebpf-explore");
    let spec_path = tmp.0.join("cluster.json");
    let cli_prog_path = tmp.0.join("sync_probe.json");

    let cli_prog = falsim_trace::ebpf::EbpfSpec::Program(falsim_trace::ebpf::EbpfProgram {
        name: Some("cli-sync".into()),
        track_procs: Vec::new(),
        hooks: vec![falsim_trace::ebpf::EbpfHook {
            attach: falsim_trace::ebpf::EbpfAttach::Fentry {
                func: "ksys_sync".into(),
            },
            filter: None,
            ops: vec![
                falsim_trace::ebpf::EbpfStmt::Inc {
                    counter: "cli_syncs".into(),
                    delta: 1,
                },
                falsim_trace::ebpf::EbpfStmt::Probe {
                    name: "ebpf_cli_flag_sync".into(),
                },
                falsim_trace::ebpf::EbpfStmt::ProbeMax {
                    name: "ebpf_cli_flag_sync_max".into(),
                    value: falsim_trace::ebpf::EbpfExpr::Counter {
                        name: "cli_syncs".into(),
                    },
                },
            ],
        }],
    });
    fs::write(
        &cli_prog_path,
        serde_json::to_string_pretty(&cli_prog).expect("serialize cli ebpf json"),
    )
    .expect("write cli ebpf json");

    let spec = ClusterSpecFile {
        name: "decl-ebpf-explore".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(10_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile::default(),
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: vec![falsim_trace::ebpf::EbpfSpec::Program(
            falsim_trace::ebpf::EbpfProgram {
                name: Some("spec-fexit".into()),
                track_procs: Vec::new(),
                hooks: vec![falsim_trace::ebpf::EbpfHook {
                    attach: falsim_trace::ebpf::EbpfAttach::Fexit {
                        func: "ksys_sync".into(),
                    },
                    filter: None,
                    ops: vec![falsim_trace::ebpf::EbpfStmt::Probe {
                        name: "ebpf_spec_fexit_sync".into(),
                    }],
                }],
            },
        )],
        nodes: vec![NodeSpecFile {
            name: "n1".into(),
            ip: Some("10.0.0.1".into()),
            root: None,
            root_hash: None,
            packages: Vec::new(),
            image: None,
            build: None,
            entrypoint: None,
            cwd: None,
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf '{\"antithesis_setup\":{\"status\":\"complete\"}}\n' >> /dev/falsim; /falsim/tools/bin/sync; /falsim/tools/bin/sync".into(),
            ],
            env: Vec::new(),
            uid: None,
            gid: None,
            mem_mib: Some(128),
            cores: Some(1),
            clock_skew_ms: 0,
            clock_drift_ppm: 0,
            role: Some("driver".into()),
            zone: None,
            rack: None,
            dc: None,
            display: false,
            display_width: None,
            display_height: None,
            disk_mib: None,
            disk_image: None,
            disk_mount: None,
            nested_kvm: false,
            files: Vec::new(),
            mounts: Vec::new(),
            aliases: Vec::new(),
            extra_hosts: Vec::new(),
            ebpf: Vec::new(),
        }],
    };
    fs::write(&spec_path, serde_json::to_string_pretty(&spec).unwrap()).unwrap();

    let out = tmp
        .falsim()
        .args([
            "explore",
            "--mode",
            "guided",
            "--warm-until-signal",
            "setup_complete",
            "--sample-ms",
            "20",
            "--branches",
            "3",
            "--jobs",
            "2",
            "--seed",
            "9",
            "--no-warm-cache",
            "--ebpf",
        ])
        .arg(&cli_prog_path)
        .arg("--json")
        .arg(&spec_path)
        .output()
        .expect("running falsim explore declarative ebpf");
    assert!(
        out.status.success(),
        "declarative explore failed: {:?}\nstderr={}\nstdout={}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let report: ExploreReport =
        serde_json::from_slice(&out.stdout).expect("parse declarative ExploreReport");
    assert_eq!(report.verdict, "passed");
    assert_eq!(report.total_branches, 3);
    assert!(
        report.probes.iter().any(|p| p == "ebpf_spec_fexit_sync"),
        "expected spec-inline eBPF probe across explored branches: {:?}",
        report.probes
    );
    assert!(
        report.probes.iter().any(|p| p == "ebpf_cli_flag_sync"),
        "expected CLI --ebpf probe across explored branches: {:?}",
        report.probes
    );
    assert_eq!(
        report.max_probes.get("ebpf_cli_flag_sync_max"),
        Some(&2),
        "expected probe_max=2 across rewound branches: {:?}",
        report.max_probes
    );
}

#[test]
fn commands_and_specs_share_selection_inspection_replay_and_removal() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let root = TempDir::new("cli-root");
    build_cov_probes(&root.0);
    fs::write(root.0.join("marker"), "from the guest").unwrap();
    let project = TempDir::new("cli-project");
    let cli = |args: &[&str]| {
        let output = project.falsim().args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let json = |args: &[&str]| serde_json::from_str::<serde_json::Value>(&cli(args)).unwrap();
    let command = [
        "run",
        "--root",
        root.0.to_str().unwrap(),
        "--name",
        "job",
        "--json",
        "--clock",
        "exits",
        "--epoch",
        "1700000000",
        "--mem",
        "128",
        "--",
        "/cov_probes",
        "plain",
        "3",
    ];
    let job = json(&command);
    assert_eq!(job["nodes"][0]["name"], "main");
    assert_eq!(json(&command)["id"], job["id"]);
    let job_id = job["id"].as_str().unwrap();
    let step = job["steps"].to_string();
    assert_eq!(cli(&["cat", "job", &step, "/marker"]), "from the guest");
    assert_eq!(
        cli(&["log", "job"]),
        cli(&["log", job_id, "--node", "main"])
    );
    assert_eq!(json(&["show", "job", "--json"])["nodes"][0]["name"], "main");

    let node = |name| {
        serde_json::json!({
            "name": name, "root": root.0, "command": ["/cov_probes", "plain", "5"]
        })
    };
    let spec = serde_json::json!({
        "name": "pair", "mem_mib": 128, "cores": 1, "stop_when": "all",
        "nodes": [node("one"), node("two")]
    });
    fs::write(project.0.join("pair.json"), spec.to_string()).unwrap();
    let pair = json(&[
        "run",
        "pair.json",
        "--clock",
        "exits",
        "--epoch",
        "1700000000",
        "--json",
    ]);
    assert_eq!(pair["nodes"][0]["spec"]["mem_mib"], 128);
    let pair_id = pair["id"].as_str().unwrap();
    let pair_step = pair["outcome"]["nodes"][0]["steps"].to_string();
    assert_eq!(
        cli(&["cat", "pair", &pair_step, "/marker", "--node", "one"]),
        "from the guest"
    );
    assert_eq!(cli(&["log", "pair:one"]), cli(&["logs", "pair", "one"]));
    assert!(cli(&["log", "pair"]).contains("[two]"));
    assert_eq!(
        json(&["log", "pair", "--tail", "0", "--json"])["two"]["lines"],
        serde_json::json!([])
    );
    assert!(
        !project
            .falsim()
            .args(["events", "pair"])
            .status()
            .unwrap()
            .success()
    );
    cli(&["events", &pair_id[..12], "--node", "one", "--to", "1"]);
    cli(&["net", "pair", "--json"]);

    let listing = cli(&["ls", "--json"]);
    assert_eq!(listing.lines().count(), 2);
    for (i, line) in listing.lines().enumerate() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let query = if i == 0 { "@" } else { "@2" };
        assert_eq!(json(&["show", query, "--json"])["id"], row["id"]);
        assert_eq!(
            cli(&["log", query]),
            cli(&["log", row["id"].as_str().unwrap()])
        );
        assert_eq!(
            json(&["replay", query, "--machine", "every", "--json"])["identical"],
            true
        );
    }
    assert!(
        !project
            .falsim()
            .args(["remove", "job", "absent"])
            .status()
            .unwrap()
            .success()
    );
    cli(&["remove", "job", "pair", "--dry-run"]);
    assert_eq!(listing, cli(&["ls", "--json"]));
    let branch = json(&["fork", "pair", "--at-ms", "0", "--schedule", "4", "--json"]);
    assert_eq!(branch["parent"]["cluster"], pair_id);
    assert_eq!(
        json(&["ls", "--forks-of", pair_id, "--json"])["id"],
        branch["id"]
    );
    cli(&["remove", job_id, pair_id]);
    assert!(cli(&["ls"]).is_empty());
}

#[test]
fn explore_dispatches_guest_control_and_falsim_test_runs_fork_suite() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("guest-ctl-explore");
    let explore_spec_path = tmp.0.join("explore-guest-control.json");
    let test_spec_path = tmp.0.join("test-fork.json");
    let junit_path = tmp.0.join("junit.xml");

    let mk_sh_node = |name: &str, ip: &str, role: &str, disk_mib: Option<u64>, script: &str| {
        NodeSpecFile {
            name: name.into(),
            ip: Some(ip.into()),
            root: None,
            root_hash: None,
            packages: Vec::new(),
            image: None,
            build: None,
            entrypoint: None,
            cwd: None,
            command: vec!["/bin/sh".into(), "/run.sh".into()],
            env: Vec::new(),
            uid: None,
            gid: None,
            mem_mib: Some(128),
            cores: Some(1),
            clock_skew_ms: 0,
            clock_drift_ppm: 0,
            role: Some(role.into()),
            zone: None,
            rack: None,
            dc: None,
            display: false,
            display_width: None,
            display_height: None,
            disk_mib,
            disk_image: None,
            disk_mount: None,
            nested_kvm: false,
            files: vec![falsim_trace::cluster::NodeFileSpec {
                path: "/run.sh".into(),
                contents: script.into(),
                mode: Some(0o755),
            }],
            mounts: Vec::new(),
            aliases: Vec::new(),
            extra_hosts: Vec::new(),
            ebpf: Vec::new(),
        }
    };

    let explore_spec = ClusterSpecFile {
        name: "explore-guest-control".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(10_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            ..NetworkSpecFile::default()
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![
            mk_sh_node(
                "driver",
                "10.0.0.1",
                "driver",
                None,
                include_str!("../../falsim-core/tests/guest/guest_control_explore_driver.sh"),
            ),
            mk_sh_node(
                "svc",
                "10.0.0.2",
                "service",
                Some(16),
                include_str!("../../falsim-core/tests/guest/guest_control_explore_svc.sh"),
            ),
        ],
    };
    fs::write(
        &explore_spec_path,
        serde_json::to_string_pretty(&explore_spec).unwrap(),
    )
    .unwrap();

    let out = tmp
        .falsim()
        .args([
            "explore",
            "--mode",
            "flat",
            "--warm-ms",
            "0",
            "--branches",
            "2",
            "--jobs",
            "1",
            "--seed",
            "7",
            "--no-warm-cache",
            "--json",
        ])
        .arg(&explore_spec_path)
        .output()
        .expect("running falsim explore guest control");
    assert!(
        out.status.success(),
        "explore with guest control failed: {:?}\nstderr={}\nstdout={}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let report: ExploreReport =
        serde_json::from_slice(&out.stdout).expect("parse guest-control ExploreReport");
    assert_eq!(report.verdict, "passed");
    assert_eq!(report.passed, 2);
    assert_eq!(report.failed, 0);

    // Exercise top-level `falsim test` CLI with POST /fork + /sim/cat + JUnit XML + replay verification.
    let test_spec = ClusterSpecFile {
        name: "cli-test-fork".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(10_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            ..NetworkSpecFile::default()
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![mk_sh_node(
            "driver",
            "10.0.0.1",
            "driver",
            None,
            include_str!("../../falsim-core/tests/guest/guest_test_fork_driver.sh"),
        )],
    };
    fs::write(
        &test_spec_path,
        serde_json::to_string_pretty(&test_spec).unwrap(),
    )
    .unwrap();

    let test_out = tmp
        .falsim()
        .args(["test", "--verify-replay", "every", "--junit"])
        .arg(&junit_path)
        .arg("--json")
        .arg(&test_spec_path)
        .output()
        .expect("running falsim test CLI");
    assert!(
        test_out.status.success(),
        "falsim test failed: {:?}\nstderr={}\nstdout={}",
        test_out.status,
        String::from_utf8_lossy(&test_out.stderr),
        String::from_utf8_lossy(&test_out.stdout)
    );
    let junit = fs::read_to_string(&junit_path).expect("read junit.xml");
    assert!(junit.contains("testsuite name=\"cli-test-fork\""));
    assert!(junit.contains("tests=\"2\""));
    assert!(junit.contains("failures=\"0\""));
    assert!(junit.contains("name=\"alpha\""));
    assert!(junit.contains("name=\"beta\""));
}

fn build_probe_order_race(root: &Path) {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let sdk = repo().join("sdk/c");
    let status = Command::new(&cc)
        .args(["-static", "-O2", "-o"])
        .arg(root.join("probe_order_race"))
        .arg("-I")
        .arg(&sdk)
        .arg(repo().join("crates/falsim-core/tests/guest/probe_order_race.c"))
        .status()
        .unwrap_or_else(|e| panic!("running {cc}: {e}"));
    assert!(
        status.success(),
        "{cc} failed to build probe_order_race: {status}"
    );
}

fn build_probe_thread_race(root: &Path) {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let sdk = repo().join("sdk/c");
    let status = Command::new(&cc)
        .args(["-static", "-O2", "-pthread", "-o"])
        .arg(root.join("probe_thread_race"))
        .arg("-I")
        .arg(&sdk)
        .arg(repo().join("crates/falsim-core/tests/guest/probe_thread_race.c"))
        .status()
        .unwrap_or_else(|e| panic!("running {cc}: {e}"));
    assert!(
        status.success(),
        "{cc} failed to build probe_thread_race: {status}"
    );
}

/// The first run publishes before the read. Permit pauses, but give the
/// random nemesis no ticks and supply no time, victim, or trigger rule.
#[test]
fn guided_reverses_probe_order_and_replays_failure() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let root = TempDir::new("order-root");
    let dir = TempDir::new("order");
    build_probe_order_race(&root.0);
    let spec_path = dir.0.join("cluster.json");
    let repro_path = dir.0.join("repro.json");
    let spec = serde_json::json!({
        "name": "publish-race", "mem_mib": 128, "max_virtual_ms": 3000,
        "network": {"subnet": "10.0.0.0/24", "latency_us": 500},
        "nemesis": {"pause_prob_ppm": 1, "tick_ms": 5000},
        "nodes": [
            {"name": "writer", "root": root.0, "ip": "10.0.0.1",
             "command": ["/probe_order_race", "publish-race", "1"]},
            {"name": "reader", "root": root.0, "ip": "10.0.0.2", "role": "driver",
             "command": ["/probe_order_race", "publish-race", "0"]}
        ]
    });
    fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
    let out = dir.falsim().args([
        "explore", "--mode", "guided", "--clock", "exits", "--warm-ms", "20",
        "--branches", "2", "--jobs", "1", "--seed", "7", "--nemesis", "--no-warm-cache",
        "--minimize", "--minimize-max-trials", "12", "--repro-out",
    ]).arg(&repro_path).args(["--record-failure", "--json"]).arg(&spec_path).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}\n{}",
        String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout));
    let report: ExploreReport = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report.trigger_probes.is_empty());
    assert!(report.probe_orders >= 2, "{report:?}");
    assert!(report.order_forks >= 1, "{report:?}");
    let orders: Vec<_> = report.corpus.iter().flat_map(|e| &e.new_probe_orders).collect();
    assert_eq!(orders.len(), 2, "{report:?}");
    assert!(orders[0].contains("publish[") && orders[0].starts_with("n0/"), "{orders:?}");
    assert!(orders[1].contains("read[") && orders[1].starts_with("n1/"), "{orders:?}");
    assert_eq!(report.corpus[1].parent, Some(0));
    let fail = report.first_failure.as_ref().unwrap();
    assert!(fail.failure_reasons.iter().any(|r| r.contains("read-before-publish")), "{fail:?}");
    assert!(report.minimized_failure.is_some(), "expected minimized failure: {report:?}");
    assert!(repro_path.is_file(), "expected exported reproducer JSON");
    let home = dir.home();
    let run = ClusterRun::find(&home, report.recorded_run_id.as_deref().unwrap()).unwrap();
    let replay = run.replay(&home, CompareMachine::Every).unwrap();
    assert!(replay.identical, "{replay:?}");
}

/// Two threads on one node use ONLY FALSIM_PROBE() (no falsim_point() and no
/// nemesis). Guided exploration dynamically arms SetProbePoints for those
/// probes on targeted branches, reverses worker_a -> worker_b into
/// worker_b -> worker_a, catches the bug, and replays bit-for-bit.
#[test]
fn guided_arms_probe_points_for_same_node_thread_race_and_replays() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let root = TempDir::new("thread-order-root");
    let dir = TempDir::new("thread-order");
    build_probe_thread_race(&root.0);
    let spec_path = dir.0.join("cluster.json");
    let spec = serde_json::json!({
        "name": "thread-order-race",
        "mem_mib": 128,
        "max_virtual_ms": 3000,
        "nodes": [
            {"name": "app", "root": root.0, "ip": "10.0.0.1", "role": "driver",
             "command": ["/probe_thread_race"]}
        ]
    });
    fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
    let out = dir.falsim().args([
        "explore", "--mode", "guided", "--clock", "exits", "--warm-ms", "10",
        "--branches", "10", "--jobs", "1", "--seed", "11", "--no-warm-cache",
        "--record-failure", "--json",
    ]).arg(&spec_path).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}\n{}",
        String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout));
    let report: ExploreReport = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report.trigger_probes.is_empty());
    assert!(report.order_forks >= 1, "{report:?}");
    let orders: Vec<_> = report.corpus.iter().flat_map(|e| &e.new_probe_orders).collect();
    assert!(
        orders.iter().any(|o| {
            o.contains("worker_a[") && o.contains("-> n0/") && o.contains("worker_b[")
                && o.find("worker_a[") < o.find("worker_b[")
        }),
        "expected initial worker_a -> worker_b order: {orders:?}"
    );
    assert!(
        orders.iter().any(|o| {
            o.contains("worker_b[") && o.contains("-> n0/") && o.contains("worker_a[")
                && o.find("worker_b[") < o.find("worker_a[")
        }),
        "expected reversed worker_b -> worker_a order: {orders:?}"
    );
    let fail = report.first_failure.as_ref().unwrap();
    assert!(
        fail.lineage.iter().any(|s| s
            .faults
            .iter()
            .any(|f| matches!(f, falsim_core::explore::BranchFault::SetProbePoints { hashes } if !hashes.is_empty()))),
        "expected failing lineage to arm SetProbePoints: {:?}",
        fail.lineage
    );
    assert!(
        fail.failure_reasons.iter().any(|r| r.contains("worker-b-before-a")),
        "{fail:?}"
    );
    let home = dir.home();
    let run = ClusterRun::find(&home, report.recorded_run_id.as_deref().unwrap()).unwrap();
    let replay = run.replay(&home, CompareMachine::Every).unwrap();
    assert!(replay.identical, "{replay:?}");
}

/// Explicit event-triggered fault control (`after_probe`) uses the same
/// slice-probe observer to drop B's handoff reply immediately after B logs
/// `handoff_accepted`, and replays deterministically.
#[test]
fn after_probe_drops_handoff_reply_and_replays() {
    let Some(_guest) = require_kvm_and_guest() else {
        return;
    };
    let root = TempDir::new("handoff-root");
    let dir = TempDir::new("handoff");
    build_probe_order_race(&root.0);

    // Baseline without `after_probe` passes.
    let pass_spec = dir.0.join("pass.json");
    let base = serde_json::json!({
        "name": "handoff-pass",
        "mem_mib": 128,
        "max_virtual_ms": 3000,
        "network": {"subnet": "10.0.0.0/24", "latency_us": 2000},
        "nodes": [
            {"name": "sender", "root": root.0, "ip": "10.0.0.1", "role": "driver",
             "command": ["/probe_order_race", "handoff-race", "1"]},
            {"name": "receiver", "root": root.0, "ip": "10.0.0.2",
             "command": ["/probe_order_race", "handoff-race", "0"]}
        ]
    });
    fs::write(&pass_spec, serde_json::to_vec(&base).unwrap()).unwrap();
    let pass_out = dir.falsim().args(["run", "--clock", "exits"]).arg(&pass_spec).output().unwrap();
    assert!(
        pass_out.status.success(),
        "baseline handoff must pass:\n{}\n{}",
        String::from_utf8_lossy(&pass_out.stderr),
        String::from_utf8_lossy(&pass_out.stdout)
    );

    // Adding `after_probe: "handoff_accepted"` drops B's reply to A cleanly.
    let fail_spec = dir.0.join("fail.json");
    let with_fault = serde_json::json!({
        "name": "handoff-fail",
        "mem_mib": 128,
        "max_virtual_ms": 3000,
        "network": {"subnet": "10.0.0.0/24", "latency_us": 2000},
        "faults": [
            {
                "after_probe": "handoff_accepted",
                "at_ms": 0,
                "kind": "asymmetric_partition",
                "blocked": [["receiver", "sender"]]
            }
        ],
        "nodes": [
            {"name": "sender", "root": root.0, "ip": "10.0.0.1", "role": "driver",
             "command": ["/probe_order_race", "handoff-race", "1"]},
            {"name": "receiver", "root": root.0, "ip": "10.0.0.2",
             "command": ["/probe_order_race", "handoff-race", "0"]}
        ]
    });
    fs::write(&fail_spec, serde_json::to_vec(&with_fault).unwrap()).unwrap();
    let fail_out = dir.falsim().args(["run", "--clock", "exits", "--json"]).arg(&fail_spec).output().unwrap();
    assert_eq!(
        fail_out.status.code(),
        Some(1),
        "after_probe asymmetric partition must trigger handoff-ack-lost:\n{}\n{}",
        String::from_utf8_lossy(&fail_out.stderr),
        String::from_utf8_lossy(&fail_out.stdout)
    );
    let summary: serde_json::Value = serde_json::from_slice(&fail_out.stdout).unwrap();
    let run_id = summary["id"].as_str().expect("recorded cluster run id");
    let home = dir.home();
    let run = ClusterRun::find(&home, run_id).unwrap();
    let replay = run.replay(&home, CompareMachine::Every).unwrap();
    assert!(replay.identical, "{replay:?}");
}
