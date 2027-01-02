//! Integration tests for conservative parallel discrete-event execution in
//! Falsim's multi-node cluster coordinator.
//!
//! Tests require `/dev/kvm` and `FALSIM_KERNEL`/`FALSIM_INITRD` (skipped
//! cleanly when absent so `cargo test --workspace` still succeeds on hosts
//! without KVM or guest artifacts).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use falsim_core::cluster::{
    ClusterRun, ClusterRunOptions, prepare_cluster,
};
use falsim_core::cluster_session::ClusterSession;
use falsim_core::run::{CompareMachine, Keyframes};
use falsim_core::{Guest, Home, pmu};
use falsim_trace::cluster::{
    ClusterSpecFile, FaultSpecFile, NetworkSpecFile, NodeSpecFile,
};
use falsim_vmm::cluster::{Cluster, ClusterObserver, ClusterStop};
use falsim_vmm::net::NetEvent;
use falsim_vmm::{ClockSource, CpuModel, DirtyLog};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempHome {
    dir: PathBuf,
    home: Home,
}

impl TempHome {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "falsim-cluster-parallel-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let home = Home::at(dir.clone()).expect("creating temp home");
        TempHome { dir, home }
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn require_kvm_and_guest() -> Option<(Guest, CpuModel)> {
    let Ok(kvm) = falsim_vmm::kvm::open() else {
        eprintln!("skipped: /dev/kvm unavailable");
        return None;
    };
    let Ok(guest) = Guest::from_env() else {
        eprintln!("skipped: FALSIM_KERNEL / FALSIM_INITRD not set");
        return None;
    };
    let cpu = falsim_vmm::cpu::default_model(&kvm).expect("default cpu model");
    Some((guest, cpu))
}

fn node_spec(name: &str, ip: &str, role: &str, cmd: &str, skew_ms: i64, drift_ppm: i32) -> NodeSpecFile {
    NodeSpecFile {
        name: name.into(),
        ip: Some(ip.into()),
        root: None,
        root_hash: None,
        image: None,
        build: None,
        packages: Vec::new(),
        entrypoint: None,
        cwd: None,
        command: vec!["/bin/sh".into(), "-c".into(), cmd.into()],
        env: Vec::new(),
        uid: None,
        gid: None,
        mem_mib: Some(128),
        cores: Some(1),
        clock_skew_ms: skew_ms,
        clock_drift_ppm: drift_ppm,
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
    }
}

fn three_node_tcp_spec(faults: Vec<FaultSpecFile>, latency_us: u64) -> ClusterSpecFile {
    ClusterSpecFile {
        name: "parallel-tcp-test".into(),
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
            latency_us: Some(latency_us),
            jitter_ms: None,
            jitter_us: Some(200),
            drop_ppm: Some(50_000),
            duplicate_ppm: Some(50_000),
            links: Vec::new(),
        },
        faults,
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![
            node_spec(
                "s1",
                "10.0.0.1",
                "service",
                "echo READY_S1; while true; do /falsim/tools/bin/nc -l -p 7000 -e /bin/sh -c 'echo ok-s1'; done",
                0,
                0,
            ),
            node_spec(
                "s2",
                "10.0.0.2",
                "service",
                "echo READY_S2; while true; do /falsim/tools/bin/nc -l -p 7000 -e /bin/sh -c 'echo ok-s2'; done",
                15,
                2_000,
            ),
            node_spec(
                "cli",
                "10.0.0.10",
                "driver",
                "set -e; sleep 0.15; \
                 echo R1=$(/falsim/tools/bin/nc -w 1 s1 7000 2>/dev/null || echo blocked); \
                 echo R2=$(/falsim/tools/bin/nc -w 1 s2 7000 2>/dev/null || echo blocked); \
                 sleep 0.25; \
                 echo R3=$(/falsim/tools/bin/nc -w 1 s1 7000 2>/dev/null || echo blocked); \
                 echo R4=$(/falsim/tools/bin/nc -w 1 s2 7000 2>/dev/null || echo blocked); \
                 echo DONE",
                -10,
                -2_000,
            ),
        ],
    }
}

fn assert_runs_bit_for_bit_equal(a: &ClusterRun, b: &ClusterRun) {
    assert_eq!(a.manifest.verdict, b.manifest.verdict, "verdict mismatch");
    assert_eq!(
        a.manifest.trace_hash, b.manifest.trace_hash,
        "combined trace_hash mismatch"
    );
    let oa = a.manifest.outcome.as_ref().expect("outcome a");
    let ob = b.manifest.outcome.as_ref().expect("outcome b");
    assert_eq!(oa.stop, ob.stop);
    assert_eq!(oa.cluster_ns, ob.cluster_ns);
    assert_eq!(oa.cluster_step, ob.cluster_step);
    assert_eq!(oa.tx_frames, ob.tx_frames);
    assert_eq!(oa.delivered_frames, ob.delivered_frames);
    assert_eq!(oa.dropped_frames, ob.dropped_frames);
    assert_eq!(oa.duplicated_frames, ob.duplicated_frames);
    assert_eq!(oa.nodes, ob.nodes);
    assert_eq!(
        a.net_events().expect("net events a"),
        b.net_events().expect("net events b"),
        "network.jsonl diverged"
    );
    for (idx, n) in a.manifest.nodes.iter().enumerate() {
        let mut db_a = falsim_core::session_db::SessionDb::open_readonly(
            &falsim_core::session_db::cluster_db_path(&a.dir),
        )
        .expect("open cluster db a");
        let mut db_b = falsim_core::session_db::SessionDb::open_readonly(
            &falsim_core::session_db::cluster_db_path(&b.dir),
        )
        .expect("open cluster db b");
        let ta = db_a
            .load_node_trace(a.manifest.id.as_str(), idx)
            .expect("trace a");
        let tb = db_b
            .load_node_trace(b.manifest.id.as_str(), idx)
            .expect("trace b");
        assert_eq!(ta, tb, "trace diverged for node {}", n.name);
    }
}

#[test]
fn parallel_vs_sequential_bit_for_bit_equivalence() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };

    let tmp_check = TempHome::new("pmu-check");
    let mut clocks = vec![ClockSource::Exits];
    if let Ok(vendor) = pmu::Vendor::detect()
        && let Some(ev) = vendor.event()
        && pmu::counter_usable_this_boot(&tmp_check.home, &guest, &vendor).unwrap_or(false)
    {
        clocks.push(ClockSource::Branches(ev));
    }

    let spec = three_node_tcp_spec(Vec::new(), 2_000);
    let spec_src = serde_json::to_string(&spec).unwrap();

    for clock in clocks {
        let tmp_seq = TempHome::new("eq-seq");
        let tmp_par = TempHome::new("eq-par");
        let opts = ClusterRunOptions {
            seed: 42,
            schedule: 7,
            epoch: Some(1_700_000_000),
            cpu,
            clock,
            keyframes: Keyframes::Take,
            ..ClusterRunOptions::default()
        };

        let mut prep_seq =
            prepare_cluster(&tmp_seq.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts)
                .expect("prepare seq");
        prep_seq.cluster_config.parallel = false;
        let run_seq = ClusterRun::record(&tmp_seq.home, &prep_seq, Keyframes::Take, false, None)
            .expect("record seq");

        let mut prep_par =
            prepare_cluster(&tmp_par.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts)
                .expect("prepare par");
        prep_par.cluster_config.parallel = true;
        let run_par = ClusterRun::record(&tmp_par.home, &prep_par, Keyframes::Take, false, None)
            .expect("record par");

        assert!(
            run_par.manifest.verdict.passed(),
            "expected passing run under {clock:?}, got {:?}",
            run_par.manifest.verdict
        );
        assert_runs_bit_for_bit_equal(&run_seq, &run_par);

        // Standalone replay must match bit-for-bit across both Every and Last.
        let replayed = run_par
            .replay(&tmp_par.home, CompareMachine::Every)
            .expect("replay par every");
        assert!(
            replayed.identical,
            "replay diverged under {clock:?}: nodes={:?} net={:?} machine={:?}",
            replayed.node_diffs, replayed.net_diff, replayed.machine_diff
        );
        assert!(replayed.net_events > 0);
        assert!(replayed.keyframes_compared >= 1);

        let replayed_last = run_par
            .replay(&tmp_par.home, CompareMachine::Last)
            .expect("replay par last");
        assert!(
            replayed_last.identical,
            "replay(Last) diverged under {clock:?}: nodes={:?} net={:?} machine={:?}",
            replayed_last.node_diffs, replayed_last.net_diff, replayed_last.machine_diff
        );
        assert_eq!(replayed_last.keyframes_compared, 1);

        // Negative control: corrupt 1 guest RAM page hash in the final recorded
        // keyframe inside `falsim.sqlite` and verify both CompareMachine::Every
        // and CompareMachine::Last catch the divergence rather than silently passing.
        let db_path = falsim_core::session_db::cluster_db_path(&run_par.dir);
        let (last_snap_id, orig_bytes) = {
            let mut db = falsim_core::session_db::SessionDb::open_readonly(&db_path)
                .expect("open cluster db");
            let mut kfs = db
                .load_snapshots_by_kind(
                    falsim_core::session_db::SNAPSHOT_KIND_KEYFRAME,
                    Some(run_par.manifest.id.as_str()),
                )
                .expect("load keyframes");
            let last = kfs.pop().expect("at least one cluster keyframe");
            (last.snap_id, last.payload)
        };
        let mut mutated =
            falsim_core::cluster::decode_keyframe(&orig_bytes).expect("decode keyframe");
        let target_kf = mutated
            .nodes
            .iter_mut()
            .find_map(|n| n.keyframe.as_mut())
            .expect("at least one live node keyframe");
        if let Some((_, hash)) = target_kf.pages.first_mut() {
            hash[0] ^= 0xff;
        } else {
            target_kf.pages.push((0, [0xfe; 32]));
        }
        {
            let mut db = falsim_core::session_db::SessionDb::create(&db_path, "cluster")
                .expect("open cluster db rw");
            db.update_snapshot_payload(
                last_snap_id,
                &falsim_core::cluster::encode_keyframe(&mutated).expect("encode mutated keyframe"),
            )
            .expect("write mutated keyframe");
            db.seal_single_file().expect("seal mutated db");
        }

        let neg_every = run_par
            .replay(&tmp_par.home, CompareMachine::Every)
            .expect("negative-control replay every");
        assert!(
            !neg_every.identical,
            "CompareMachine::Every must fail when a node RAM page hash is mutated"
        );
        assert!(
            neg_every
                .machine_diff
                .as_deref()
                .is_some_and(|d| d.contains("guest RAM differs")),
            "expected guest RAM diff under Every, got {:?}",
            neg_every.machine_diff
        );

        let neg_last = run_par
            .replay(&tmp_par.home, CompareMachine::Last)
            .expect("negative-control replay last");
        assert!(
            !neg_last.identical,
            "CompareMachine::Last must fail when a node RAM page hash is mutated"
        );
        assert!(
            neg_last
                .machine_diff
                .as_deref()
                .is_some_and(|d| d.contains("guest RAM differs")),
            "expected guest RAM diff under Last, got {:?}",
            neg_last.machine_diff
        );
        {
            let mut db = falsim_core::session_db::SessionDb::create(&db_path, "cluster")
                .expect("open cluster db rw");
            db.update_snapshot_payload(last_snap_id, &orig_bytes)
                .expect("restore original keyframe");
            db.seal_single_file().expect("seal restored db");
        }
    }
}

#[test]
fn partitioned_node_decoupling_and_heal_equivalence() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };

    // Short link latency (100 µs) + scripted partition from 50ms to 300ms so
    // partitioned nodes decouple by up to the unconstrained window (5 ms) and
    // cleanly re-synchronize at the 300ms heal barrier.
    let faults = vec![
        FaultSpecFile {
            after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
            at_ms: 50,
            kind: "partition".into(),
            groups: vec![vec!["s1".into(), "cli".into()], vec!["s2".into()]],
            blocked: Vec::new(),
            node: None,
            until_ms: None,
            io_error_ppm: None,
        },
        FaultSpecFile {
            after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
            at_ms: 300,
            kind: "heal".into(),
            groups: Vec::new(),
            blocked: Vec::new(),
            node: None,
            until_ms: None,
            io_error_ppm: None,
        },
    ];
    let spec = three_node_tcp_spec(faults, 100);
    let spec_src = serde_json::to_string(&spec).unwrap();

    let tmp_seq = TempHome::new("part-seq");
    let tmp_par = TempHome::new("part-par");
    let opts = ClusterRunOptions {
        seed: 11,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };

    let mut prep_seq =
        prepare_cluster(&tmp_seq.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts)
            .expect("prepare seq");
    prep_seq.cluster_config.parallel = false;
    let run_seq = ClusterRun::record(&tmp_seq.home, &prep_seq, Keyframes::Take, false, None)
        .expect("record seq");

    let mut prep_par =
        prepare_cluster(&tmp_par.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts)
            .expect("prepare par");
    prep_par.cluster_config.parallel = true;
    let run_par = ClusterRun::record(&tmp_par.home, &prep_par, Keyframes::Take, false, None)
        .expect("record par");

    assert!(run_par.manifest.verdict.passed());
    assert_runs_bit_for_bit_equal(&run_seq, &run_par);

    let net = run_par.net_events().expect("net events");
    assert!(
        net.iter().any(|e| matches!(e, NetEvent::Partition { .. })),
        "expected Partition event"
    );
    assert!(
        net.iter().any(|e| matches!(e, NetEvent::Heal { .. })),
        "expected Heal event"
    );

    let replayed = run_par
        .replay(&tmp_par.home, CompareMachine::Every)
        .expect("replay");
    assert!(replayed.identical, "partition replay diverged: {replayed:?}");
}

#[derive(Default)]
struct CaptureObserver {
    records: Vec<Vec<(u64, Vec<u8>)>>,
    net: Vec<NetEvent>,
}

impl ClusterObserver for CaptureObserver {
    fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
        self.records[node].push((step, record.to_vec()));
    }

    fn net_event(&mut self, event: &NetEvent) {
        self.net.push(event.clone());
    }
}

#[test]
fn clock_skew_drift_and_until_ns_chunking_invariance() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };

    let spec = three_node_tcp_spec(Vec::new(), 1_500);
    let spec_src = serde_json::to_string(&spec).unwrap();
    let tmp = TempHome::new("drift-chunk");
    let opts = ClusterRunOptions {
        seed: 77,
        schedule: 3,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        ..ClusterRunOptions::default()
    };
    let mut prep =
        prepare_cluster(&tmp.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts)
            .expect("prepare");
    prep.cluster_config.parallel = true;

    // 1. Run straight through with until_ns = None.
    let mut c_whole = Cluster::boot(prep.cluster_config.clone(), DirtyLog::Off).expect("boot whole");
    let mut obs_whole = CaptureObserver {
        records: vec![Vec::new(); 3],
        net: Vec::new(),
    };
    let out_whole = c_whole.run(&mut obs_whole, None, None).expect("run whole");
    assert_eq!(out_whole.stop, ClusterStop::Completed);

    // 2. Run in irregular until_ns chunks (37ms, 73ms, 111ms, ...).
    let mut c_chunked =
        Cluster::boot(prep.cluster_config.clone(), DirtyLog::Off).expect("boot chunked");
    let mut obs_chunked = CaptureObserver {
        records: vec![Vec::new(); 3],
        net: Vec::new(),
    };
    let chunk_sizes_ns = [37_000_000u64, 73_000_000, 111_000_000, 19_000_000];
    let mut ci = 0usize;
    let out_chunked = loop {
        let target = c_chunked
            .cluster_ns()
            .saturating_add(chunk_sizes_ns[ci % chunk_sizes_ns.len()]);
        ci += 1;
        let out = c_chunked
            .run(&mut obs_chunked, Some(target), None)
            .expect("run chunk");
        if out.stop != ClusterStop::Paused {
            break out;
        }
    };

    assert_eq!(out_whole.stop, out_chunked.stop);
    assert_eq!(out_whole.cluster_ns, out_chunked.cluster_ns);
    assert_eq!(out_whole.cluster_step, out_chunked.cluster_step);
    assert_eq!(out_whole.nodes, out_chunked.nodes);
    assert_eq!(obs_whole.records, obs_chunked.records);
    assert_eq!(obs_whole.net, obs_chunked.net);
}

#[test]
fn snapshot_fault_snapshot_restore_and_standalone_replay() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };

    let tmp = TempHome::new("snap-fault-snap");
    let spec = ClusterSpecFile {
        name: "snap-fault-snap".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(10_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(2),
            latency_us: None,
            jitter_ms: None,
            jitter_us: Some(100),
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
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
            node_spec(
                "srv",
                "10.0.0.1",
                "service",
                "while true; do /falsim/tools/bin/nc -l -p 7000 -e /bin/sh -c 'echo pong'; done",
                0,
                0,
            ),
            node_spec(
                "cli",
                "10.0.0.2",
                "driver",
                include_str!("fixtures/snapshot_client.sh"),
                5,
                500,
            ),
        ],
    };

    let opts = ClusterRunOptions {
        seed: 5,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };

    let mut session =
        ClusterSession::start(tmp.home.clone(), &guest, &spec, PathBuf::from(".").as_path(), &opts)
            .expect("session start");

    // The guest makes its first request and sleeps in simulation time.
    session.advance(None, Some(1_000_000_000), None).expect("advance");
    let first = session.signals(0);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].payload, "pong");

    // Snapshot BEFORE partition, then immediately partition, then immediately
    // snapshot AFTER partition (no virtual time advance in between!).
    let (snap_a, _, step_a) = session.snapshot(Some("before-part".into())).expect("snap a");
    session
        .partition(&["srv".into()], Some(&["cli".into()]), true)
        .expect("partition");
    let (snap_b, _, step_b) = session.snapshot(Some("after-part".into())).expect("snap b");
    assert!(
        step_b > step_a,
        "applying a fault must advance cluster_step so consecutive snapshots are distinct"
    );

    let check_second_request = |session: &mut ClusterSession, expected: &str| {
        let exit = session.wait_exit(Some("cli"), Some(5_000_000_000), None).expect("wait exit");
        assert!(exit.exited && exit.exit_code == Some(0));
        let second = session.signals(first[0].seq);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].payload, expected);
    };
    check_second_request(&mut session, "blocked");
    session.restore(&snap_b).expect("restore snap_b");
    assert!(!session.status().unwrap().active_partitions.is_empty());
    check_second_request(&mut session, "blocked");
    session.restore(&snap_a).expect("restore snap_a");
    assert!(session.status().unwrap().active_partitions.is_empty());
    check_second_request(&mut session, "pong");

    let run = session.finish(None, None).expect("finish");
    assert!(run.manifest.verdict.passed());

    let replayed = run
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay finished session");
    assert!(
        replayed.identical,
        "finished session replay diverged: {replayed:?}"
    );

    // Verify exact mid-run node seeking via ClusterRun::seek_node.
    let total_cli_steps = run
        .manifest
        .outcome
        .as_ref()
        .unwrap()
        .nodes
        .iter()
        .find(|n| n.name == "cli")
        .unwrap()
        .steps;
    let target_step = (total_cli_steps / 2).max(1);
    let (_m, actual_step) = run
        .seek_node(&tmp.home, "cli", target_step)
        .expect("seek_node");
    assert_eq!(actual_step, target_step);
}

#[test]
fn in_place_dirty_page_restore_and_crash_fallback() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };

    let tmp = TempHome::new("in-place-restore");
    let spec = three_node_tcp_spec(Vec::new(), 1_500);
    let spec_src = serde_json::to_string(&spec).unwrap();
    let opts = ClusterRunOptions {
        seed: 99,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let mut prep =
        prepare_cluster(&tmp.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts)
            .expect("prepare");
    prep.cluster_config.parallel = true;

    let mut store = falsim_store::Store::open(&tmp.home.store()).expect("open store");
    let mut cluster =
        Cluster::boot(prep.cluster_config.clone(), DirtyLog::On).expect("boot cluster");

    // Advance past kernel + server startup, then capture a full cluster keyframe
    // directly into the page store (anchoring each node's origin for in-place rollback).
    let mut boot_obs = CaptureObserver {
        records: vec![Vec::new(); 3],
        net: Vec::new(),
    };
    let paused = cluster
        .run(&mut boot_obs, Some(180_000_000), None)
        .expect("advance to boot");
    assert_eq!(paused.stop, ClusterStop::Paused);

    let kf0 = {
        let mut sp = falsim_core::keyframes::StorePages(&mut store);
        cluster
            .keyframe(&mut sp, None, &[None, None, None])
            .expect("capture full keyframe")
    };
    let encoders_kf0 = cluster.node_encoders();
    let total_kf0_pages: usize = kf0
        .nodes
        .iter()
        .filter_map(|n| n.keyframe.as_ref().map(|k| k.pages.len()))
        .sum();
    assert!(total_kf0_pages > 1000, "expected full keyframe pages");

    // Branch 1: run to completion.
    let mut obs1 = CaptureObserver {
        records: vec![Vec::new(); 3],
        net: Vec::new(),
    };
    let out1 = cluster.run(&mut obs1, None, None).expect("run branch 1");
    assert_eq!(out1.stop, ClusterStop::Completed);

    // Roll back in place to kf0: all 3 nodes must use in-place dirty-page rollback
    // and rewrite strictly fewer pages than a full restore!
    let stats1 = cluster
        .restore_in_place(
            std::slice::from_ref(&kf0),
            &falsim_core::keyframes::ReadPages(&store),
            &boot_obs.records,
        )
        .expect("in-place restore 1");
    cluster.set_node_encoders(&encoders_kf0);
    assert_eq!(stats1.in_place_nodes, 3, "expected all 3 nodes in place: {stats1:?}");
    assert_eq!(stats1.full_restore_nodes, 0, "unexpected full restore: {stats1:?}");
    assert_eq!(stats1.crashed_nodes, 0);
    assert!(stats1.pages_rewritten > 0, "expected dirty pages rewritten");
    assert!(
        stats1.pages_rewritten < total_kf0_pages,
        "in-place restore rewrote {} pages vs {} full pages",
        stats1.pages_rewritten,
        total_kf0_pages
    );

    // Branch 2: must produce bit-for-bit identical execution to Branch 1!
    let mut obs2 = CaptureObserver {
        records: vec![Vec::new(); 3],
        net: Vec::new(),
    };
    let out2 = cluster.run(&mut obs2, None, None).expect("run branch 2");
    assert_eq!(out1.stop, out2.stop);
    assert_eq!(out1.cluster_ns, out2.cluster_ns);
    assert_eq!(out1.cluster_step, out2.cluster_step);
    assert_eq!(out1.nodes, out2.nodes);
    assert_eq!(obs1.records, obs2.records, "branch 2 records diverged after in-place restore");
    assert_eq!(obs1.net, obs2.net, "branch 2 net events diverged after in-place restore");

    // Now crash node 1 (s2) and restore kf0 again: live nodes (0, 2) must roll
    // back in place while crashed node 1 seamlessly falls back to a full restore
    // inside its existing worker!
    let mut crash_obs = CaptureObserver {
        records: vec![Vec::new(); 3],
        net: Vec::new(),
    };
    cluster
        .apply_fault_now(&falsim_vmm::net::FaultKind::Crash { node: 1 }, &mut crash_obs)
        .expect("crash s2");
    let stats2 = cluster
        .restore_in_place(
            std::slice::from_ref(&kf0),
            &falsim_core::keyframes::ReadPages(&store),
            &boot_obs.records,
        )
        .expect("in-place restore after crash");
    cluster.set_node_encoders(&encoders_kf0);
    assert_eq!(stats2.in_place_nodes, 2, "expected 2 live nodes in place: {stats2:?}");
    assert_eq!(stats2.full_restore_nodes, 1, "expected 1 crashed node full restore: {stats2:?}");
    assert_eq!(stats2.crashed_nodes, 0);

    // Branch 3: must STILL be bit-for-bit identical to Branch 1!
    let mut obs3 = CaptureObserver {
        records: vec![Vec::new(); 3],
        net: Vec::new(),
    };
    let out3 = cluster.run(&mut obs3, None, None).expect("run branch 3");
    assert_eq!(out1.stop, out3.stop);
    assert_eq!(out1.cluster_ns, out3.cluster_ns);
    assert_eq!(out1.cluster_step, out3.cluster_step);
    assert_eq!(out1.nodes, out3.nodes);
    assert_eq!(obs1.records, obs3.records, "branch 3 records diverged after crash+restore");
    assert_eq!(obs1.net, obs3.net, "branch 3 net events diverged after crash+restore");
}

#[test]
fn deadlock_detection_on_crash_and_legacy_parked_request() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("deadlock");
    let spec = ClusterSpecFile {
        name: "deadlock-test".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(20_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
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
            node_spec("srv", "10.0.0.1", "service", "exit 7", 0, 0),
            node_spec(
                "cli",
                "10.0.0.2",
                "driver",
                "printf 'GET /barrier/actual HTTP/1.1\\r\\nHost: falsim\\r\\nConnection: close\\r\\n\\r\\n' | /falsim/tools/bin/nc falsim 80 >/dev/null",
                0,
                0,
            ),
        ],
    };

    let opts = ClusterRunOptions {
        seed: 1,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        ..ClusterRunOptions::default()
    };

    let mut session =
        ClusterSession::start(tmp.home.clone(), &guest, &spec, PathBuf::from(".").as_path(), &opts)
            .expect("session start");

    session.crash("srv").expect("crash service");
    let dead = session.wait_exit(Some("srv"), Some(10_000_000_000), None).unwrap();
    assert_eq!(dead.deadlock.unwrap().kind, "targets_dead");
    assert!(dead.cluster_ns < 500_000_000);

    // A legacy guest can still request a barrier. Report the blocked request
    // immediately, even though the host no longer exposes a release operation.
    let parked = session.wait_exit(Some("cli"), Some(10_000_000_000), None).unwrap();
    assert!(!parked.exited);
    let diagnostic = parked.deadlock.unwrap();
    assert_eq!(diagnostic.kind, "barriers_parked");
    assert!(diagnostic.cluster_ns < 500_000_000);
    assert_eq!(diagnostic.waiting_barriers.len(), 1);
    assert_eq!(diagnostic.waiting_barriers[0].node, "cli");
    assert_eq!(diagnostic.waiting_barriers[0].name, "actual");
}

#[derive(Default)]
struct InMemPages {
    pages: std::collections::HashMap<[u8; 32], Vec<u8>>,
}

impl falsim_vmm::snapshot::Pages for InMemPages {
    fn put_all(&mut self, pages: &[&[u8]]) -> anyhow::Result<Vec<[u8; 32]>> {
        let mut out = Vec::with_capacity(pages.len());
        for &p in pages {
            let h = *blake3::hash(p).as_bytes();
            self.pages.entry(h).or_insert_with(|| p.to_vec());
            out.push(h);
        }
        Ok(out)
    }

    fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> anyhow::Result<()> {
        let data = self
            .pages
            .get(hash)
            .ok_or_else(|| anyhow::anyhow!("missing test page"))?;
        out.copy_from_slice(data);
        Ok(())
    }
}

struct FailingPutPages;

impl falsim_vmm::snapshot::Pages for FailingPutPages {
    fn put_all(&mut self, _pages: &[&[u8]]) -> anyhow::Result<Vec<[u8; 32]>> {
        anyhow::bail!("injected put_all failure")
    }

    fn get(&self, _hash: &[u8; 32], _out: &mut [u8]) -> anyhow::Result<()> {
        anyhow::bail!("injected get failure")
    }
}

#[test]
fn restore_in_place_failure_preserves_siblings_checkpoints_and_worker_sync() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("restore-rollback-2node");
    let spec = ClusterSpecFile {
        name: "rollback-2node".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(5_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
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
            node_spec("n0", "10.0.0.1", "service", "sleep 2; echo n0", 0, 0),
            node_spec("n1", "10.0.0.2", "service", "sleep 2; echo n1", 0, 0),
        ],
    };
    let opts = ClusterRunOptions {
        seed: 7,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        ..ClusterRunOptions::default()
    };
    let mut prepared =
        prepare_cluster(&tmp.home, &guest, &spec, PathBuf::from(".").as_path(), "{}", &opts)
            .expect("prepare");
    prepared.cluster_config.parallel = true;

    let mut cluster =
        Cluster::boot(prepared.cluster_config.clone(), DirtyLog::On).expect("boot 2-node");
    let mut obs = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = cluster.run(&mut obs, Some(150_000_000), None).expect("run 150ms");

    let mut pages = InMemPages::default();
    let kf0 = cluster
        .keyframe(&mut pages, None, &[None, None])
        .expect("kf0");

    let _ = cluster
        .run(&mut obs, Some(220_000_000), None)
        .expect("run 220ms");
    let cp = cluster.checkpoint().expect("checkpoint");
    let pre_steps = [cluster.node_steps(0), cluster.node_steps(1)];
    let pre_ns = cluster.cluster_ns();
    let pre_hashes = cluster.ram_hashes().expect("pre ram hashes");
    let traces = vec![Vec::new(), Vec::new()];

    // Fault 1: Corrupt node 1's keyframe by zeroing all its non-zero pages
    // (wiping the guest PV shared interface version) while node 0 is valid ->
    // restore must fail atomically without moving node 0 (#1151).
    let mut bad_iface = kf0.clone();
    if let Some(nk) = bad_iface.nodes[1].keyframe.as_mut() {
        nk.pages.clear();
    }
    assert!(
        cluster
            .restore_in_place(&[bad_iface], &pages, &traces)
            .is_err(),
        "corrupt sibling PV interface must fail restore_in_place"
    );
    assert_eq!(cluster.cluster_ns(), pre_ns);
    assert_eq!([cluster.node_steps(0), cluster.node_steps(1)], pre_steps);
    assert_eq!(cluster.ram_hashes().expect("post fault1 hashes"), pre_hashes);

    // Fault 2: Missing page hash on node 1 -> restore fails, siblings untouched.
    let mut bad_page = kf0.clone();
    if let Some(nk) = bad_page.nodes[1].keyframe.as_mut() {
        nk.pages.push((0, [0xEEu8; 32]));
    }
    assert!(
        cluster
            .restore_in_place(&[bad_page], &pages, &traces)
            .is_err(),
        "missing sibling page must fail restore_in_place"
    );
    assert_eq!(cluster.cluster_ns(), pre_ns);
    assert_eq!([cluster.node_steps(0), cluster.node_steps(1)], pre_steps);
    assert_eq!(cluster.ram_hashes().expect("post fault2 hashes"), pre_hashes);

    // Fault 3: Failing Pages::put_all in Cluster::keyframe must drain ALL
    // workers AND retain dirty pages so retrying the delta succeeds with
    // bit-for-bit identical RAM upon restore (#1164, #1199).
    let mut bad_pages = FailingPutPages;
    assert!(
        cluster
            .keyframe(&mut bad_pages, Some(0), &[Some(0), Some(0)])
            .is_err()
    );
    assert_eq!(cluster.ram_hashes().expect("post keyframe-err hashes"), pre_hashes);
    let kf1_retry = cluster
        .keyframe(&mut pages, Some(0), &[Some(0), Some(0)])
        .expect("retry delta after put_all failure");
    let restored_from_retry = Cluster::restore(
        prepared.cluster_config.clone(),
        &[kf0.clone(), kf1_retry],
        &pages,
        &traces,
        DirtyLog::On,
    )
    .expect("restore retried delta chain");
    assert_eq!(
        restored_from_retry.ram_hashes().expect("retried delta hashes"),
        pre_hashes,
        "retried delta keyframe lost dirty RAM after failed put_all (#1199)"
    );

    // Pre-failure checkpoint still rewinds cleanly without panicking.
    let _ = cluster.rewind(cp).expect("rewind after failed restores");
    assert_eq!([cluster.node_steps(0), cluster.node_steps(1)], pre_steps);

    // Valid restore_in_place succeeds and invalidates pre-restore checkpoints
    // so rewinding `cp` returns a clean Err instead of panicking (#1163).
    let _ = cluster
        .restore_in_place(std::slice::from_ref(&kf0), &pages, &traces)
        .expect("valid restore_in_place");
    assert!(
        cluster.rewind(cp).is_err(),
        "pre-restore checkpoint must be invalidated after restore_in_place"
    );
    let cp2 = cluster.checkpoint().expect("post-restore checkpoint");
    assert_ne!(cp2, cp);
    let _ = cluster.rewind(cp2).expect("new checkpoint rewinds cleanly");

    // Fresh Cluster::restore with a diskless keyframe must NOT attach a boot-
    // time configured disk (#1159).
    let mut cfg_with_disk = prepared.cluster_config.clone();
    cfg_with_disk.nodes[0].config.disk_mib = Some(4);
    let restored_diskless =
        Cluster::restore(cfg_with_disk, &[kf0], &pages, &traces, DirtyLog::On)
            .expect("restore diskless over disk config");
    assert!(
        restored_diskless
            .node_disk_stats(0)
            .expect("disk stats")
            .is_none(),
        "diskless snapshot must not attach boot-time disk (#1159)"
    );
}

#[test]
fn local_full_restore_failure_preserves_vm_and_checkpoints() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("local-full-restore-rollback");
    let spec = ClusterSpecFile {
        name: "local-rollback".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(5_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![node_spec("n0", "10.0.0.1", "driver", "sleep 2; echo n0", 0, 0)],
    };
    let opts = ClusterRunOptions {
        seed: 11,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        ..ClusterRunOptions::default()
    };
    let mut prepared =
        prepare_cluster(&tmp.home, &guest, &spec, PathBuf::from(".").as_path(), "{}", &opts)
            .expect("prepare");
    prepared.cluster_config.parallel = false;

    let mut cluster =
        Cluster::boot(prepared.cluster_config, DirtyLog::On).expect("boot 1-node local");
    let mut obs = CaptureObserver {
        records: vec![Vec::new(); 1],
        net: Vec::new(),
    };
    let _ = cluster.run(&mut obs, Some(150_000_000), None).expect("run 150ms");

    let mut pages = InMemPages::default();
    let kf0 = cluster.keyframe(&mut pages, None, &[None]).expect("kf0");
    let _ = cluster
        .run(&mut obs, Some(220_000_000), None)
        .expect("run 220ms");
    let cp = cluster.checkpoint().expect("checkpoint");
    let pre_steps = cluster.node_steps(0);
    let pre_hashes = cluster.ram_hashes().expect("pre hashes");
    let traces = vec![Vec::new()];

    // Force the local Full-restore path by bumping `boot_count` on a corrupt
    // target (zeroed PV shared page) -> must fail without destroying the local
    // VM or losing its checkpoint tree (#1152, #1153).
    let mut bad_full = kf0.clone();
    bad_full.nodes[0].boot_count += 1;
    if let Some(nk) = bad_full.nodes[0].keyframe.as_mut() {
        nk.pages.clear();
    }
    assert!(
        cluster
            .restore_in_place(&[bad_full], &pages, &traces)
            .is_err()
    );
    assert!(!cluster.node_is_crashed(0));
    assert_eq!(cluster.node_steps(0), pre_steps);
    assert_eq!(cluster.ram_hashes().expect("post hashes"), pre_hashes);
    let _ = cluster
        .rewind(cp)
        .expect("checkpoint rewind must still succeed after failed local full restore (#1153)");
}

#[test]
fn session_save_snapshot_on_dir_does_not_block_gc_and_restore_invalidates_checkpoints() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("session-save-dir-gc");
    let spec = ClusterSpecFile {
        name: "save-dir-gc".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(5_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![node_spec("n0", "10.0.0.1", "driver", "sleep 2; echo ok", 0, 0)],
    };
    let opts = ClusterRunOptions {
        seed: 19,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        ..ClusterRunOptions::default()
    };

    let existing_dir = tmp.dir.join("already-a-directory");
    fs::create_dir_all(&existing_dir).unwrap();

    {
        let mut session = ClusterSession::start(
            tmp.home.clone(),
            &guest,
            &spec,
            PathBuf::from(".").as_path(),
            &opts,
        )
        .expect("session start");
        let _ = session
            .advance(Some(150_000_000), None, None)
            .expect("advance 150ms");
        let (snap_name, _, _) = session.snapshot(Some("s0".into())).expect("snapshot");
        let _ = session
            .advance(Some(50_000_000), None, None)
            .expect("advance 50ms");
        let (cp_name, _, _) = session.checkpoint(Some("cp0".into())).expect("checkpoint");

        // Saving to an existing directory must fail BEFORE registering a GC
        // root marker or publishing a new in-memory snapshot label (#1157, #1210).
        assert!(
            session
                .save_snapshot(Some("unsaved-label".into()), &existing_dir)
                .is_err(),
            "save_snapshot to an existing directory must fail"
        );
        assert!(
            session.restore("unsaved-label").is_err(),
            "rejected save_snapshot must not publish new snapshot label (#1210)"
        );

        // Restoring `s0` must invalidate `cp0` cleanly (Err, no panic, #1163).
        let _ = session.restore(&snap_name).expect("restore s0");
        assert!(
            session.rewind(&cp_name, None).is_err(),
            "pre-restore named checkpoint must return Err after session restore (#1163)"
        );
    }

    // GC must succeed on the same home after the failed directory save (#1157).
    falsim_core::gc::collect(&tmp.home, falsim_core::gc::Act::DryRun)
        .expect("GC must not be blocked after failed save_snapshot to directory");
}

/// Finding #1417: opening a saved 2-node cluster with `DirtyLog::On`, taking
/// a checkpoint, dirtying an originally non-zero restored page on node B, and
/// calling `Cluster::rewind` must succeed cleanly on BOTH nodes with
/// byte-identical RAM hashes.
#[test]
fn restored_two_node_cluster_rewinds_modified_nonzero_origin_pages_cleanly() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("restored-2node-rewind");
    let spec = ClusterSpecFile {
        name: "restored-2node-rewind".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(10_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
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
            node_spec("a", "10.0.0.1", "service", "sleep 2; echo a", 0, 0),
            node_spec(
                "b",
                "10.0.0.2",
                "service",
                "sleep 1; head -c 16384 /dev/zero >/tmp/dirty; echo b",
                0,
                0,
            ),
        ],
    };
    let opts = ClusterRunOptions {
        seed: 71,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let prepared = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        "",
        &opts,
    )
    .expect("prepare");
    let mut cfg = prepared.cluster_config.clone();
    cfg.parallel = true;

    let mut pages = InMemPages::default();
    let kf0 = {
        let mut c = Cluster::boot(cfg.clone(), DirtyLog::On).expect("boot");
        let mut obs = CaptureObserver {
            records: vec![Vec::new(); 2],
            net: Vec::new(),
        };
        let _ = c.run(&mut obs, Some(200_000_000), None).expect("warm 200ms");
        c.keyframe(&mut pages, None, &[None, None]).expect("kf0")
    };

    // Reopen fresh from the saved keyframe with DirtyLog::On.
    let mut restored = Cluster::restore(
        cfg,
        &[kf0],
        &pages,
        &[Vec::new(), Vec::new()],
        DirtyLog::On,
    )
    .expect("restore 2-node cluster");
    let cp = restored.checkpoint().expect("checkpoint restored cluster");
    let expected_hashes = restored.ram_hashes().expect("hashes at checkpoint");

    // Advance past node B's 1s sleep so guest execution dirties originally
    // non-zero restored pages (stack, kernel heap, page cache) on node B.
    let mut obs = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = restored
        .run(&mut obs, Some(1_500_000_000), None)
        .expect("advance after checkpoint");
    let mutated_hashes = restored.ram_hashes().expect("hashes after run");
    assert_ne!(
        mutated_hashes[1], expected_hashes[1],
        "node B guest execution must have mutated restored pages"
    );

    let stats = restored
        .rewind(cp)
        .expect("rewind on restored 2-node cluster must succeed without external page store");
    assert!(
        stats.pages_rewritten > 0,
        "rewind must rewrite dirtied restored pages"
    );
    assert_eq!(
        restored.ram_hashes().expect("hashes after rewind"),
        expected_hashes,
        "both nodes must return to byte-identical RAM after rewind"
    );
}

/// Finding #1421: branching a live session to enable a nemesis + custom seed
/// and jitter absent from the base spec, saving a snapshot, and reopening it
/// fresh must preserve the active branch's effective `NetSwitchConfig`.
#[test]
fn branched_session_snapshot_preserves_active_switch_config_across_save_reopen() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("branched-snap-switch-cfg");
    let spec = ClusterSpecFile {
        name: "branched-snap-switch-cfg".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(5_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![node_spec("n0", "10.0.0.1", "driver", "sleep 2; echo ok", 0, 0)],
    };
    let opts = ClusterRunOptions {
        seed: 23,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let snap_path = tmp.dir.join("branched.rwcsnap");
    let nem = falsim_vmm::net::NemesisConfig {
        tick_ns: 20_000_000,
        partition_prob_ppm: 150_000,
        heal_prob_ppm: 250_000,
        crash_prob_ppm: 50_000,
        restart_prob_ppm: 300_000,
        max_crashed: 1,
        eligible_nodes: vec![0],
        ..falsim_vmm::net::NemesisConfig::default()
    };
    let expected_cfg = {
        let mut session = ClusterSession::start(
            tmp.home.clone(),
            &guest,
            &spec,
            PathBuf::from(".").as_path(),
            &opts,
        )
        .expect("start session");
        let _ = session
            .advance(Some(120_000_000), None, None)
            .expect("warm 120ms");
        let (cp, _, _) = session.checkpoint(Some("root".into())).expect("cp");
        let branch = falsim_vmm::cluster::BranchConfig {
            seed: 0x9999_8888,
            schedule: 42,
            fault_window: 50_000_000..4_000_000_000,
            jitter_ns: Some(375_000),
            nemesis: Some(nem.clone()),
            buggify_enabled: true,
            ..falsim_vmm::cluster::BranchConfig::default()
        };
        let _ = session
            .rewind(&cp, Some(&branch))
            .expect("rewind with branch");
        let cfg = session.switch_config().clone();
        assert_eq!(cfg.jitter_ns, 375_000);
        assert_eq!(cfg.nemesis, Some(nem));
        assert!(cfg.buggify_enabled);
        let _ = session
            .save_snapshot(Some("branched".into()), &snap_path)
            .expect("save branched snapshot");
        cfg
    };

    let reopened = ClusterSession::start_from_snapshot(
        tmp.home.clone(),
        &snap_path,
        None,
        Keyframes::Take,
        false,
    )
    .expect("reopen branched snapshot");
    assert_eq!(
        reopened.switch_config(),
        &expected_cfg,
        "reopened session must preserve active branch switch_config"
    );
}

#[test]
fn virtio_blk_console_rng_end_to_end_and_replay_determinism() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };

    const GUEST_SCRIPT: &str = include_str!("guest/virtio_v2_e2e.sh");

    let wait_for_output = |session: &mut ClusterSession, needle: &str| -> String {
        for _ in 0..150 {
            let (lines, _) = session
                .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
                .expect("read n0 logs");
            let joined = lines.join("\n");
            if joined.contains(needle) {
                return joined;
            }
            session
                .advance(Some(100_000_000), None, None)
                .expect("advance 100ms");
        }
        let (lines, _) = session
            .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
            .expect("read n0 logs");
        panic!(
            "timed out waiting for {needle:?}; output:\n{}",
            lines.join("\n")
        );
    };

    let run_once =
        |tag: &str, seed: u64, home: &Home, save_snap_to: Option<&std::path::Path>| -> (String, String) {
            let mut node = node_spec("n0", "10.0.0.1", "driver", "true", 0, 0);
        node.command = vec!["/bin/sh".into(), "/tmp/virtio_v2_e2e.sh".into()];
        node.mem_mib = Some(256);
        node.disk_mib = Some(16);
        node.disk_mount = Some(String::new());
        node.files = vec![falsim_trace::cluster::NodeFileSpec {
            path: "/tmp/virtio_v2_e2e.sh".into(),
            contents: GUEST_SCRIPT.into(),
            mode: None,
        }];
        let spec = ClusterSpecFile {
            name: tag.into(),
            mem_mib: Some(256),
            cores: Some(1),
            stop_when: Some("driver".into()),
            max_virtual_ms: Some(30_000),
            slice_us: None,
            sched_fuzz_ppm: 0,
            packages: Vec::new(),
            network: NetworkSpecFile {
                subnet: Some("10.0.0.0/24".into()),
                latency_ms: Some(1),
                latency_us: None,
                jitter_ms: None,
                jitter_us: None,
                drop_ppm: Some(0),
                duplicate_ppm: Some(0),
                links: Vec::new(),
            },
            faults: Vec::new(),
            nemesis: None,
            corpus_in: None,
            corpus_out: None,
            trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
            nodes: vec![node],
        };
        let opts = ClusterRunOptions {
            seed,
            schedule: 0,
            epoch: Some(1_700_000_000),
            cpu,
            clock: ClockSource::Exits,
            keyframes: Keyframes::Take,
            ..ClusterRunOptions::default()
        };
        let mut session = ClusterSession::start(
            home.clone(),
            &guest,
            &spec,
            PathBuf::from(".").as_path(),
            &opts,
        )
        .expect("start virtio v2 session");

        let _ = wait_for_output(&mut session, "READY_FOR_CONSOLE");
        session
            .send_input("n0", b"PING-VIRTIO-CONSOLE\n".to_vec())
            .expect("send virtio-console input");
        let _ = wait_for_output(&mut session, "READY_FOR_CRASH");

        // Verify the unflushed direct write actually landed in VirtioBlk's volatile
        // cache before simulating power loss.
        let pre_crash_stats = session
            .disk_stats("n0")
            .expect("query pre-crash disk_stats")
            .expect("expected pre-crash disk_stats on n0");
        assert!(
            pre_crash_stats.dirty_sectors >= 8,
            "expected volatile write in device dirty cache before crash: {pre_crash_stats:?}"
        );

        if let Some(snap_path) = save_snap_to {
            session
                .save_snapshot(Some("pre-crash".into()), snap_path)
                .expect("save v10 snapshot with virtio-blk/console/rng");
        }

        session.crash("n0").expect("crash n0");
        session.restart("n0").expect("restart n0");
        let exited = session
            .wait_exit(Some("n0"), Some(15_000_000_000), None)
            .expect("wait n0 exit");
        assert!(exited.exited, "expected n0 exit after restart: {exited:?}");

        let (lines, _) = session
            .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
            .expect("read final n0 logs");
        let out = lines.join("\n");
        assert!(out.contains("VIRTIO_BLK_SIZE=32768"), "bad blk size:\n{out}");
        assert!(
            out.contains("VIRTIO_BLK_SERIAL=falsum-vda"),
            "bad blk serial:\n{out}"
        );
        assert!(
            out.contains("CONSOLE_RX=PING-VIRTIO-CONSOLE"),
            "missing virtio-console RX:\n{out}"
        );
        assert!(
            out.contains("POST_CRASH_PERSISTED=durable-virtio-blk"),
            "durable virtio-blk write lost on crash:\n{out}"
        );
        assert!(
            out.contains("POST_CRASH_UNFLUSHED=dropped"),
            "unflushed virtio-blk volatile write unexpectedly survived power loss:\n{out}"
        );

        let stats = session
            .disk_stats("n0")
            .expect("query disk_stats")
            .expect("expected disk_stats on n0");
        assert!(stats.flushes >= 1, "expected flushes >= 1: {stats:?}");
        assert_eq!(stats.power_losses, 1, "expected 1 power loss: {stats:?}");
        assert!(stats.writes > 0 && stats.reads > 0, "expected disk I/O: {stats:?}");

        // Verify virtio-console TX arrived verbatim as fd=3 output records
        // without TTY echo or ONLCR (\r\n) translation (proving raw mode persisted).
        let trace = session.node_trace("n0").expect("read n0 trace");
        let mut console_tx = Vec::new();
        for ev in &trace.events {
            if let falsim_trace::EventKind::Output { fd: 3, bytes } = &ev.kind {
                console_tx.extend_from_slice(bytes);
            }
        }
        let tx_text = String::from_utf8_lossy(&console_tx);
        assert_eq!(
            tx_text, "PONG-VIRTIO-CONSOLE\n",
            "virtio-console TX must match raw output without echo/ONLCR: {tx_text:?}"
        );

        let rng_hex = out
            .lines()
            .find_map(|l| l.strip_prefix("VIRTIO_RNG_HEX="))
            .expect("missing VIRTIO_RNG_HEX line")
            .trim()
            .to_string();
        assert_eq!(rng_hex.len(), 64, "unexpected rng hex: {rng_hex:?}");

        let run = session
            .finish(Some(true), None)
            .expect("finish virtio v2 run");
        let replayed = run
            .replay(home, CompareMachine::Every)
            .expect("replay virtio v2 run");
        assert!(
            replayed.identical,
            "virtio v2 replay diverged: {replayed:?}"
        );
        (rng_hex, out)
    };

    let snap_tmp = TempHome::new("virtio-v2-snap");
    let snap_path = snap_tmp.dir.join("pre-crash.rwcsnap");
    let tmp_b = TempHome::new("virtio-v2-seed42-b");
    let tmp_c = TempHome::new("virtio-v2-seed99");
    let (rng1, out1) = run_once("virtio-v2-seed42-a", 42, &snap_tmp.home, Some(&snap_path));
    let (rng2, out2) = run_once("virtio-v2-seed42-b", 42, &tmp_b.home, None);
    let (rng3, _) = run_once("virtio-v2-seed99", 99, &tmp_c.home, None);

    assert_eq!(rng1, rng2, "virtio-rng must be deterministic across equal seeds");
    assert_eq!(out1, out2, "virtio v2 guest output must match across equal seeds");
    assert_ne!(rng1, rng3, "virtio-rng must vary across distinct seeds");

    // Reopen the v10 saved snapshot and confirm virtio-blk power-loss recovery still works.
    let mut reopened = ClusterSession::start_from_snapshot(
        snap_tmp.home.clone(),
        &snap_path,
        None,
        Keyframes::Take,
        false,
    )
    .expect("reopen v10 virtio snapshot");
    reopened.crash("n0").expect("crash reopened n0");
    reopened.restart("n0").expect("restart reopened n0");
    let exited = reopened
        .wait_exit(Some("n0"), Some(15_000_000_000), None)
        .expect("wait reopened n0 exit");
    assert!(exited.exited, "expected reopened n0 exit: {exited:?}");
    let (lines, _) = reopened
        .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
        .expect("read reopened logs");
    let reopened_out = lines.join("\n");
    assert!(
        reopened_out.contains("POST_CRASH_PERSISTED=durable-virtio-blk"),
        "reopened v10 snapshot lost persisted virtio-blk data:\n{reopened_out}"
    );
    assert!(
        reopened_out.contains("POST_CRASH_UNFLUSHED=dropped"),
        "reopened v10 snapshot did not drop volatile virtio-blk write:\n{reopened_out}"
    );

    // Verify virtio-rng's background hwrng kthread parks without arming a
    // periodic 300s reseed timer (zero virtio-rng IRQs over a 320s idle sleep).
    let idle_tmp = TempHome::new("virtio-rng-idle");
    let idle_spec = ClusterSpecFile {
        name: "virtio-rng-idle".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(400_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![node_spec(
            "n0",
            "10.0.0.1",
            "driver",
            "sleep 1; D=$(basename /sys/bus/virtio/drivers/virtio_rng/virtio*); B=$(awk -v d=\"$D\" '$NF==d {print $2}' /proc/interrupts); sleep 320; A=$(awk -v d=\"$D\" '$NF==d {print $2}' /proc/interrupts); echo \"HWRNG_IRQ=$D:$B:$A\"; test -n \"$B\" && test \"$B\" = \"$A\"",
            0,
            0,
        )],
    };
    let idle_opts = ClusterRunOptions {
        seed: 7,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        ..ClusterRunOptions::default()
    };
    let mut idle_session = ClusterSession::start(
        idle_tmp.home.clone(),
        &guest,
        &idle_spec,
        PathBuf::from(".").as_path(),
        &idle_opts,
    )
    .expect("start idle virtio-rng session");
    let idle_exit = idle_session
        .wait_exit(Some("n0"), Some(360_000_000_000), None)
        .expect("wait idle virtio-rng exit");
    assert!(
        idle_exit.exited && idle_exit.exit_code == Some(0),
        "virtio-rng fired background IRQs during 320s idle sleep: {idle_exit:?}"
    );
}

#[test]
fn interactive_set_disk_faults_records_and_replays_deterministically() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    const GUEST_SCRIPT: &str = include_str!("guest/disk_faults_replay.sh");
    let wait_for_output = |session: &mut ClusterSession, needle: &str| -> String {
        for _ in 0..150 {
            let (lines, _) = session
                .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
                .expect("read n0 logs");
            let joined = lines.join("\n");
            if joined.contains(needle) {
                return joined;
            }
            session
                .advance(Some(100_000_000), None, None)
                .expect("advance 100ms");
        }
        let (lines, _) = session
            .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
            .expect("read n0 logs");
        panic!(
            "timed out waiting for {needle:?}; output:\n{}",
            lines.join("\n")
        );
    };

    let tmp = TempHome::new("disk-faults-replay");
    let mut n0 = node_spec("n0", "10.0.0.1", "driver", "true", 0, 0);
    n0.command = vec!["/bin/sh".into(), "/tmp/disk_faults_replay.sh".into()];
    n0.mem_mib = Some(192);
    n0.disk_mib = Some(16);
    n0.disk_mount = Some(String::new());
    n0.files = vec![falsim_trace::cluster::NodeFileSpec {
        path: "/tmp/disk_faults_replay.sh".into(),
        contents: GUEST_SCRIPT.into(),
        mode: None,
    }];
    let n1 = node_spec("n1", "10.0.0.2", "service", "sleep 60", 0, 0);

    let spec = ClusterSpecFile {
        name: "disk-faults-replay".into(),
        mem_mib: Some(192),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(30_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![n0, n1],
    };
    let opts = ClusterRunOptions {
        seed: 100,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let mut session = ClusterSession::start(
        tmp.home.clone(),
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &opts,
    )
    .expect("start disk_faults_replay session");

    let _ = wait_for_output(&mut session, "READY_FOR_EIO");

    // Rejected set_disk_faults on a diskless node must fail closed without
    // polluting recorded_faults or breaking the live session.
    assert!(
        session
            .set_disk_faults(
                "n1",
                falsim_vmm::disk::DiskFaultConfig {
                    seed: 177,
                    io_error_ppm: 1_000_000,
                    ..Default::default()
                },
            )
            .is_err(),
        "expected set_disk_faults on diskless node n1 to fail"
    );

    session
        .set_disk_faults(
            "n0",
            falsim_vmm::disk::DiskFaultConfig {
                seed: 177,
                io_error_ppm: 1_000_000,
                ..Default::default()
            },
        )
        .expect("enable io_error_ppm on n0");
    session
        .send_input("n0", b"GO_EIO\n".to_vec())
        .expect("release EIO phase");
    let _ = wait_for_output(&mut session, "EIO_OBSERVED");

    // Capture a mid-run keyframe while EIO is still enabled so we also verify
    // historical keyframe restore fires the subsequent interactive EIO clear.
    let (_snap_label, _mid_ns, _mid_cluster_step) = session
        .snapshot(Some("during-eio".into()))
        .expect("capture keyframe during EIO");

    session
        .set_disk_faults(
            "n0",
            falsim_vmm::disk::DiskFaultConfig {
                seed: 177,
                io_error_ppm: 0,
                ..Default::default()
            },
        )
        .expect("clear io_error_ppm on n0");
    session
        .send_input("n0", b"GO_CLEAR\n".to_vec())
        .expect("release clear phase");

    // Advance until the post-clear readback file exists and record n0's step
    // while n0 is still alive waiting on /dev/hvc0 (strictly between the
    // `during-eio` keyframe and the final post-exit keyframe).
    let _ = wait_for_output(&mut session, "CLEAR_READBACK=disk-fault-baseline");
    let post_clear_step = session
        .status()
        .expect("query cluster status after clear")
        .nodes
        .iter()
        .find(|n| n.name == "n0")
        .expect("n0 in status")
        .step;
    session
        .send_input("n0", b"GO_EXIT\n".to_vec())
        .expect("release exit phase");

    let exited = session
        .wait_exit(Some("n0"), Some(15_000_000_000), None)
        .expect("wait n0 exit");
    assert!(
        exited.exited && exited.exit_code == Some(0),
        "disk_faults_replay failed: {exited:?}"
    );
    let (lines, _) = session
        .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
        .expect("read n0 logs");
    let out = lines.join("\n");
    assert!(
        out.contains("DISK_FAULTS_REPLAY_OK"),
        "expected DISK_FAULTS_REPLAY_OK:\n{out}"
    );
    let stats = session
        .disk_stats("n0")
        .expect("query disk_stats")
        .expect("n0 disk_stats");
    assert!(
        stats.io_errors_injected >= 1,
        "expected at least one injected EIO in disk_stats: {stats:?}"
    );

    let run = session
        .finish(Some(true), None)
        .expect("finish disk_faults_replay session");
    let replayed = run
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay disk_faults_replay");
    assert!(
        replayed.identical,
        "set_disk_faults replay diverged: {replayed:?}"
    );
    assert!(
        replayed.keyframes_compared >= 1,
        "expected replay to compare at least one keyframe: {replayed:?}"
    );

    // Seek n0 from the `during-eio` keyframe to `post_clear_step` and inspect
    // `/tmp/readback`: this fails if the keyframe lost the later interactive
    // `SetDiskFaults(io_error_ppm=0)` fault.
    let (mut sought, actual_step) = run
        .seek_node(&tmp.home, "n0", post_clear_step)
        .expect("seek n0 past interactive EIO clear using mid-EIO keyframe");
    let readback = falsim_core::inspect::cat_on_machine(
        &mut sought,
        actual_step,
        None,
        "/tmp/readback",
    )
    .expect("cat /tmp/readback on sought n0");
    match readback {
        falsim_core::inspect::Inspection::Contents(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                text.starts_with("disk-fault-baseline"),
                "unexpected /tmp/readback after keyframe seek past EIO clear: {text:?}"
            );
        }
        other => panic!(
            "expected /tmp/readback after keyframe seek past EIO clear, got {other:?}"
        ),
    }
}

#[test]
fn interactive_finish_with_inflight_packet_past_horizon_replays_identically() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("inflight-horizon-replay");
    let n0 = node_spec(
        "n0",
        "10.0.0.1",
        "driver",
        "ping -c 1 -W 5 10.0.0.2 >/dev/null 2>&1 || true; sleep 10",
        0,
        0,
    );
    let n1 = node_spec("n1", "10.0.0.2", "service", "sleep 10", 0, 0);
    let spec = ClusterSpecFile {
        name: "inflight-horizon-replay".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(30_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(500),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![n0, n1],
    };
    let opts = ClusterRunOptions {
        seed: 502,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let mut session = ClusterSession::start(
        tmp.home.clone(),
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &opts,
    )
    .expect("start inflight-horizon session");

    // Advance until at least one packet is transmitted (with 500ms latency),
    // then stop mid-flight while all nodes are idle before the 500ms delivery.
    let mut saw_tx = false;
    for _ in 0..40 {
        session
            .advance(Some(50_000_000), None, None)
            .expect("advance 50ms");
        let (evs, _) = session.net_events(0);
        if evs.iter().any(|e| matches!(e, NetEvent::Tx { .. })) {
            saw_tx = true;
            break;
        }
    }
    assert!(saw_tx, "expected at least one transmitted packet before horizon stop");

    let run = session
        .finish(Some(true), None)
        .expect("finish inflight-horizon session");
    let replayed = run
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay inflight-horizon session");
    assert!(
        replayed.identical,
        "replay must clamp idle-skip to max_virtual_ns at stop_at_step without delivering past-horizon frames: {replayed:?}"
    );
    assert!(
        replayed.keyframes_compared >= 1,
        "expected replay to compare at least one keyframe: {replayed:?}"
    );
}

#[test]
fn recorded_branch_in_place_replays_and_seeks_deterministically() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("branch-in-place-replay");

    let n0 = node_spec(
        "n0",
        "10.0.0.1",
        "driver",
        "sleep 0.2; echo post-branch-ok > /tmp/marker; echo MARKER_WRITTEN; read -r _ < /dev/hvc0",
        0,
        0,
    );
    let n1 = node_spec("n1", "10.0.0.2", "service", "sleep 5", 0, 0);
    let spec = ClusterSpecFile {
        name: "branch-in-place-replay".into(),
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
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![n0, n1],
    };
    let opts = ClusterRunOptions {
        seed: 77,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let mut session = ClusterSession::start(
        tmp.home.clone(),
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &opts,
    )
    .expect("start branch-in-place session");

    // Advance past an initial warm prefix and capture a pre-branch keyframe.
    session
        .advance(None, Some(100_000_000), None)
        .expect("advance to 100ms");
    let _ = session
        .snapshot(Some("pre-branch".into()))
        .expect("capture pre-branch keyframe");

    // Apply a branch_in_place mutation carrying schedule + RNG reseed +
    // BUGGIFY + immediate Pause + delayed Resume (covering dynamic_faults).
    let branch = falsim_vmm::cluster::BranchConfig {
        seed: 24,
        schedule: 23,
        fault_window: 100_000_000..u64::MAX,
        jitter_ns: Some(250_000),
        nemesis: None,
        buggify_enabled: true,
        link_overrides: Vec::new(),
        disk_faults: None,
        force_buggify: Vec::new(),
        faults: vec![falsim_vmm::net::FaultKind::Pause { node: 0 }],
        delayed_faults: vec![(
            150_000_000,
            falsim_vmm::net::FaultKind::Resume { node: 0 },
        )],
    };
    session
        .branch_in_place(&branch)
        .expect("apply branch_in_place");

    // Capture a post-branch keyframe BEFORE the delayed Resume fires so
    // `seek_node` below must restore `dynamic_faults` + branched schedule from
    // this v11 keyframe to wake n0 and write `/tmp/marker`.
    let _ = session
        .snapshot(Some("post-branch-paused".into()))
        .expect("capture post-branch-paused keyframe");

    // Advance until delayed Resume wakes n0 and it writes `/tmp/marker`, then
    // capture n0's exact step while n0 is still alive on /dev/hvc0.
    let mut saw_marker = false;
    for _ in 0..40 {
        session
            .advance(Some(50_000_000), None, None)
            .expect("advance 50ms waiting for MARKER_WRITTEN");
        let (lines, _) = session
            .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
            .expect("read n0 logs");
        if lines.iter().any(|l| l.contains("MARKER_WRITTEN")) {
            saw_marker = true;
            break;
        }
    }
    assert!(saw_marker, "expected n0 to print MARKER_WRITTEN after delayed Resume");
    let marker_step = session
        .status()
        .expect("query cluster status after MARKER_WRITTEN")
        .nodes
        .iter()
        .find(|n| n.name == "n0")
        .expect("n0 in status")
        .step;

    session
        .send_input("n0", b"GO\n".to_vec())
        .expect("release n0 exit");
    let exited = session
        .wait_exit(Some("n0"), Some(5_000_000_000), None)
        .expect("wait n0 exit");
    assert!(
        exited.exited && exited.exit_code == Some(0),
        "branch_in_place driver failed: {exited:?}"
    );
    let run = session
        .finish(None, None)
        .expect("finish branch-in-place session");

    let replayed = run
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay branch-in-place session");
    assert!(
        replayed.identical,
        "recorded branch_in_place session must replay bit-for-bit identically: {replayed:?}"
    );
    assert!(
        replayed.keyframes_compared >= 1,
        "expected replay to compare final keyframe after branch_in_place: {replayed:?}"
    );

    // Seek n0 to `marker_step`: restores `post-branch-paused` v11 keyframe,
    // fires the persisted delayed Resume, and reads `/tmp/marker`.
    let (mut machine, actual_step) = run
        .seek_node(&tmp.home, "n0", marker_step)
        .expect("seek n0 post-branch");
    assert!(
        actual_step >= marker_step.saturating_sub(1),
        "expected seek near step {marker_step}, got {actual_step}"
    );
    let marker = falsim_core::inspect::cat_on_machine(
        &mut machine,
        actual_step,
        None,
        "/tmp/marker",
    )
    .expect("cat /tmp/marker after post-branch seek");
    match marker {
        falsim_core::inspect::Inspection::Contents(bytes) => {
            assert_eq!(
                String::from_utf8_lossy(&bytes).trim(),
                "post-branch-ok",
                "post-branch keyframe seek must observe exact branched guest state"
            );
        }
        other => panic!("expected /tmp/marker contents after post-branch seek, got {other:?}"),
    }
}

/// Regression test for `#2729`, `#2730`, and `#2732`: `ClusterSession::rewind`
/// with a `BranchConfig` on a single-node local (`NodeBackend::Local`) cluster
/// must reject nested `ApplyBranch` without poisoning the session, record the
/// step-pinned `FaultKind::ApplyBranch` and immediate branch `NetEvent`s,
/// return the live post-branch `cluster_step`, preserve the new branch schedule
/// in subsequent local keyframes, and replay/seek bit-for-bit identically.
#[test]
fn checkpoint_rewind_with_branch_records_and_replays_deterministically() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("checkpoint-falsim-branch-replay");

    let n0 = node_spec(
        "n0",
        "10.0.0.1",
        "driver",
        "sleep 0.2; echo post-falsim-ok > /tmp/marker; echo MARKER_WRITTEN; read -r _ < /dev/hvc0",
        0,
        0,
    );
    let spec = ClusterSpecFile {
        name: "checkpoint-falsim-branch-replay".into(),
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
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![n0],
    };
    let opts = ClusterRunOptions {
        seed: 77,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let mut session = ClusterSession::start(
        tmp.home.clone(),
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &opts,
    )
    .expect("start local checkpoint-rewind session");

    session
        .advance(None, Some(100_000_000), None)
        .expect("advance to 100ms");
    let (cp_name, cp_ns, cp_step) = session
        .checkpoint(Some("warm".into()))
        .expect("capture in-RAM checkpoint");

    // Advance beyond the checkpoint so rewind actually rewrites dirty pages.
    session
        .advance(Some(50_000_000), None, None)
        .expect("advance past checkpoint");

    // Nested ApplyBranch must be rejected BEFORE mutating or poisoning session.
    let invalid_nested = falsim_vmm::cluster::BranchConfig {
        seed: 5,
        schedule: 7,
        faults: vec![falsim_vmm::net::FaultKind::ApplyBranch {
            branch: Box::new(falsim_vmm::cluster::BranchConfig::default()),
        }],
        ..Default::default()
    };
    assert!(
        session.rewind(&cp_name, Some(&invalid_nested)).is_err(),
        "nested ApplyBranch during checkpoint rewind must fail closed"
    );

    // Valid rewind with a BranchConfig must succeed on the same live session,
    // return live post-branch step (cp_step + 1), and deliver immediate NetEvents.
    let branch = falsim_vmm::cluster::BranchConfig {
        seed: 24,
        schedule: 23,
        fault_window: 100_000_000..u64::MAX,
        jitter_ns: Some(250_000),
        nemesis: None,
        buggify_enabled: true,
        link_overrides: Vec::new(),
        disk_faults: None,
        force_buggify: Vec::new(),
        faults: vec![falsim_vmm::net::FaultKind::Pause { node: 0 }],
        delayed_faults: vec![(
            150_000_000,
            falsim_vmm::net::FaultKind::Resume { node: 0 },
        )],
    };
    let (rewound_ns, rewound_step, _pages) = session
        .rewind(&cp_name, Some(&branch))
        .expect("valid rewind with BranchConfig succeeds after rejected nested call");
    let st = session.status().expect("status after rewind");
    assert_eq!(rewound_ns, cp_ns);
    assert_eq!(rewound_ns, st.cluster_ns);
    assert_eq!(
        rewound_step,
        cp_step + 1,
        "rewind with BranchConfig must return live post-branch step, not stale pre-branch step"
    );
    assert_eq!(rewound_step, st.cluster_step);
    let (net_events, _) = session.net_events(0);
    assert!(
        net_events
            .iter()
            .any(|e| matches!(e, NetEvent::NodePause { node: 0, .. })),
        "rewind with BranchConfig must record immediate branch NetEvents: {net_events:?}"
    );

    // Capture a post-rewind keyframe BEFORE the delayed Resume fires so both
    // the new local active_schedule (#2730) and dynamic_faults are persisted.
    let _ = session
        .snapshot(Some("post-falsim-paused".into()))
        .expect("capture post-falsim-paused keyframe");

    let mut saw_marker = false;
    for _ in 0..40 {
        session
            .advance(Some(50_000_000), None, None)
            .expect("advance 50ms waiting for MARKER_WRITTEN");
        let (lines, _) = session
            .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
            .expect("read n0 logs");
        if lines.iter().any(|l| l.contains("MARKER_WRITTEN")) {
            saw_marker = true;
            break;
        }
    }
    assert!(
        saw_marker,
        "expected n0 to print MARKER_WRITTEN after delayed Resume"
    );
    let marker_step = session
        .status()
        .expect("query status after MARKER_WRITTEN")
        .nodes
        .iter()
        .find(|n| n.name == "n0")
        .expect("n0 in status")
        .step;

    session
        .send_input("n0", b"GO\n".to_vec())
        .expect("release n0 exit");
    let exited = session
        .wait_exit(Some("n0"), Some(5_000_000_000), None)
        .expect("wait n0 exit");
    assert!(
        exited.exited && exited.exit_code == Some(0),
        "checkpoint-rewind branch driver failed: {exited:?}"
    );
    let run = session
        .finish(None, None)
        .expect("finish checkpoint-rewind session");

    let replayed = run
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay checkpoint-rewind session");
    assert!(
        replayed.identical,
        "recorded checkpoint-rewind branch session must replay bit-for-bit identically: {replayed:?}"
    );

    let (mut machine, actual_step) = run
        .seek_node(&tmp.home, "n0", marker_step)
        .expect("seek n0 post-rewind");
    assert!(
        actual_step >= marker_step.saturating_sub(1),
        "expected seek near step {marker_step}, got {actual_step}"
    );
    let marker = falsim_core::inspect::cat_on_machine(
        &mut machine,
        actual_step,
        None,
        "/tmp/marker",
    )
    .expect("cat /tmp/marker after post-rewind seek");
    match marker {
        falsim_core::inspect::Inspection::Contents(bytes) => {
            assert_eq!(
                String::from_utf8_lossy(&bytes).trim(),
                "post-falsim-ok",
                "post-rewind keyframe seek must observe exact branched guest state"
            );
        }
        other => panic!("expected /tmp/marker contents after post-rewind seek, got {other:?}"),
    }
}

/// Regression test for the rewind fast-path (`#2998`, `#3008`):
/// - Taking an in-RAM checkpoint after boot must not re-dirty boot pages in
///   `monitor_dirty_pages` (immediate rewind rewrites `<= 16` pages).
/// - Rewinding to checkpoint C across a later snapshot K2 (which cleared
///   `keyframe_dirty_pages`) must still restore dirtiness relative to C's
///   keyframe parent K1, so a delta keyframe K3 taken after rewind preserves
///   pages modified between K1 and C when restored on a fresh machine.
#[test]
fn first_rewind_skips_boot_pages_and_preserves_keyframe_dirty_set() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("first-falsim-dirty-split");

    let n0 = node_spec(
        "n0",
        "10.0.0.1",
        "driver",
        "echo BOOT_READY; read -r _ < /dev/hvc0; echo dirty-page-ok > /tmp/dirty_check; echo DIRTY_WRITTEN; read -r _ < /dev/hvc0; echo DONE",
        0,
        0,
    );
    let n1 = node_spec("n1", "10.0.0.2", "service", "sleep 5", 0, 0);
    let spec = ClusterSpecFile {
        name: "first-falsim-dirty-split".into(),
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
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![n0, n1],
    };
    let opts = ClusterRunOptions {
        seed: 91,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let mut session = ClusterSession::start(
        tmp.home.clone(),
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &opts,
    )
    .expect("start 2-node session");

    let mut boot_ready = false;
    for _ in 0..80 {
        session
            .advance(Some(50_000_000), None, None)
            .expect("advance waiting for BOOT_READY");
        let (lines, _) = session
            .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
            .expect("read n0 logs");
        if lines.iter().any(|l| l.contains("BOOT_READY")) {
            boot_ready = true;
            break;
        }
    }
    assert!(boot_ready, "expected n0 to print BOOT_READY");

    // K1: baseline keyframe captured BEFORE `/tmp/dirty_check` exists.
    let _ = session
        .snapshot(Some("k1-before-write".into()))
        .expect("capture K1 before file write");

    session
        .send_input("n0", b"WRITE\n".to_vec())
        .expect("trigger /tmp/dirty_check write");
    let mut dirty_written = false;
    for _ in 0..80 {
        session
            .advance(Some(50_000_000), None, None)
            .expect("advance waiting for DIRTY_WRITTEN");
        let (lines, _) = session
            .logs("n0", falsim_core::cluster_session::LogStream::Output, 0)
            .expect("read n0 logs");
        if lines.iter().any(|l| l.contains("DIRTY_WRITTEN")) {
            dirty_written = true;
            break;
        }
    }
    assert!(dirty_written, "expected n0 to print DIRTY_WRITTEN");

    // Checkpoint C captures state where `/tmp/dirty_check` exists relative to K1.
    let (cp_name, cp_ns, cp_step) = session
        .checkpoint(Some("warm".into()))
        .expect("capture warm checkpoint");

    // Rewinding immediately from the checkpoint must only touch the minimal
    // shared/interface pages (<= 16), never the tens of thousands of boot pages.
    let (rewound_ns, rewound_step, first_pages) = session
        .rewind(&cp_name, None)
        .expect("immediate rewind after checkpoint");
    assert_eq!(rewound_ns, cp_ns);
    assert_eq!(rewound_step, cp_step);
    assert!(
        first_pages <= 16,
        "immediate rewind after checkpoint rewrote {first_pages} pages (expected <= 16)"
    );

    // Advance and capture K2 (clearing `keyframe_dirty_pages`) without modifying
    // `/tmp/dirty_check`, then rewind back to C (rolling keyframe parent back
    // to K1) and capture delta keyframe K3.
    session
        .advance(Some(50_000_000), None, None)
        .expect("advance 50ms past checkpoint");
    let _ = session
        .snapshot(Some("k2-clears-bitmap".into()))
        .expect("capture K2 to clear keyframe_dirty_pages");
    let _ = session
        .rewind(&cp_name, None)
        .expect("rewind back to C across K2");
    let _ = session
        .snapshot(Some("k3-delta-after-rewind".into()))
        .expect("capture delta keyframe K3 after rewind");
    let k3_step = session
        .status()
        .expect("query status at K3")
        .nodes
        .iter()
        .find(|n| n.name == "n0")
        .expect("n0 in status")
        .step;

    session
        .send_input("n0", b"GO\n".to_vec())
        .expect("release n0 exit");
    session
        .advance(None, None, None)
        .expect("run cluster to completion");
    let run = session.finish(None, None).expect("finish session");

    // Restore directly from delta keyframe K3 on a fresh machine and verify the
    // bytes written between K1 and C survived across K2 + rewind (#2998, #3008).
    let (mut machine, actual_step) = run
        .seek_node(&tmp.home, "n0", k3_step)
        .expect("seek n0 to post-rewind delta keyframe K3");
    let contents = falsim_core::inspect::cat_on_machine(
        &mut machine,
        actual_step,
        None,
        "/tmp/dirty_check",
    )
    .expect("cat /tmp/dirty_check from restored K3");
    match contents {
        falsim_core::inspect::Inspection::Contents(bytes) => {
            assert_eq!(
                String::from_utf8_lossy(&bytes).trim(),
                "dirty-page-ok",
                "restoring delta K3 after rewinding across K2 must preserve pre-C dirty pages"
            );
        }
        other => panic!("expected /tmp/dirty_check contents from restored K3, got {other:?}"),
    }

    let replayed = run
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay cluster after checkpoint/falsim");
    assert!(
        replayed.identical,
        "cluster run with clock striding, buffered switches, and checkpoint/falsim must replay identically: {replayed:?}"
    );
}

#[test]
fn non_zero_schedule_keyframe_replay_determinism() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    const GUEST_SCRIPT: &str = include_str!("guest/schedule_irq_determinism.sh");

    // Non-zero schedules inject PENDING_PREEMPT and PENDING_STALL on exits
    // where DAIF.I == 1 (falsim_emit, falsim_hvc_timer). Verify both multi-run
    // trace equivalence and repeated CompareMachine::Every replays across
    // multiple non-zero schedules (catching both ELR_EL1 drift and IRQ-stack
    // RAM page diffs).
    for schedule in [1u64, 2] {
        let tmp_a = TempHome::new(&format!("sched-irq-det-a-{schedule}"));
        let tmp_b = TempHome::new(&format!("sched-irq-det-b-{schedule}"));
        let mut n0 = node_spec("driver", "10.0.0.1", "driver", "true", 0, 0);
        n0.command = vec!["/bin/sh".into(), "/tmp/schedule_irq_determinism.sh".into()];
        n0.files = vec![falsim_trace::cluster::NodeFileSpec {
            path: "/tmp/schedule_irq_determinism.sh".into(),
            contents: GUEST_SCRIPT.into(),
            mode: None,
        }];
        let spec = ClusterSpecFile {
            name: format!("sched-irq-det-{schedule}"),
            mem_mib: Some(64),
            cores: Some(1),
            stop_when: Some("driver".into()),
            max_virtual_ms: Some(3_000),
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
            nodes: vec![n0],
        };
        let spec_src = serde_json::to_string(&spec).unwrap();
        let opts = ClusterRunOptions {
            seed: 1,
            schedule,
            epoch: Some(1_700_000_000),
            cpu,
            clock: ClockSource::Exits,
            keyframes: Keyframes::Take,
            ..ClusterRunOptions::default()
        };

        let prep_a = prepare_cluster(
            &tmp_a.home,
            &guest,
            &spec,
            PathBuf::from(".").as_path(),
            &spec_src,
            &opts,
        )
        .expect("prepare run_a under non-zero schedule");
        let run_a = ClusterRun::record(&tmp_a.home, &prep_a, Keyframes::Take, false, None)
            .expect("record run_a under non-zero schedule");
        let prep_b = prepare_cluster(
            &tmp_b.home,
            &guest,
            &spec,
            PathBuf::from(".").as_path(),
            &spec_src,
            &opts,
        )
        .expect("prepare run_b under non-zero schedule");
        let run_b = ClusterRun::record(&tmp_b.home, &prep_b, Keyframes::Take, false, None)
            .expect("record run_b under non-zero schedule");
        assert_eq!(
            run_a.manifest.trace_hash, run_b.manifest.trace_hash,
            "two fresh schedule={schedule} runs must produce identical trace_hash"
        );

        for attempt in 1..=5 {
            let rep = run_a
                .replay(&tmp_a.home, CompareMachine::Every)
                .expect("replay under non-zero schedule");
            assert!(
                rep.identical,
                "schedule={schedule} replay attempt {attempt}/5 diverged: {rep:?}"
            );
            assert!(
                rep.keyframes_compared >= 2,
                "expected >= 2 keyframes compared for schedule={schedule}, got {}",
                rep.keyframes_compared
            );
        }
    }

    // Two-node virtio-net RPC workload under schedule=1 with mid-run snapshot
    // restore and repeated CompareMachine::Every replays: exercises concurrent
    // Falsim SPI and VirtIO-NET SPI arrival (single-SPI-in-flight serialization).
    const PEER_SCRIPT: &str = include_str!("guest/schedule_irq_net_peer.sh");
    const DRIVER_SCRIPT: &str = include_str!("guest/schedule_irq_net_driver.sh");
    let net_tmp = TempHome::new("sched-irq-net-det");
    let mut svc = node_spec("svc", "10.0.0.1", "service", "true", 0, 0);
    svc.command = vec!["/bin/sh".into(), "/tmp/schedule_irq_net_peer.sh".into()];
    svc.files = vec![falsim_trace::cluster::NodeFileSpec {
        path: "/tmp/schedule_irq_net_peer.sh".into(),
        contents: PEER_SCRIPT.into(),
        mode: None,
    }];
    let mut drv = node_spec("driver", "10.0.0.2", "driver", "true", 0, 0);
    drv.command = vec!["/bin/sh".into(), "/tmp/schedule_irq_net_driver.sh".into()];
    drv.files = vec![falsim_trace::cluster::NodeFileSpec {
        path: "/tmp/schedule_irq_net_driver.sh".into(),
        contents: DRIVER_SCRIPT.into(),
        mode: None,
    }];
    let net_spec = ClusterSpecFile {
        name: "sched-irq-net-det".into(),
        mem_mib: Some(96),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(10_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(2),
            latency_us: None,
            jitter_ms: Some(1),
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![svc, drv],
    };
    let net_opts = ClusterRunOptions {
        seed: 1,
        schedule: 1,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let mut session = ClusterSession::start(
        net_tmp.home.clone(),
        &guest,
        &net_spec,
        PathBuf::from(".").as_path(),
        &net_opts,
    )
    .expect("start 2-node net schedule=1 session");
    session
        .advance(Some(400_000_000), None, None)
        .expect("advance 400ms before snapshot");
    let snap = session
        .snapshot(Some("mid-sched-net".into()))
        .expect("capture mid-run snapshot under schedule=1");
    let exit1 = session
        .wait_exit(Some("driver"), Some(10_000_000_000), None)
        .expect("wait driver exit before restore");
    assert!(exit1.exited && exit1.exit_code == Some(0), "{exit1:?}");
    let (logs1, _) = session
        .logs("driver", falsim_core::cluster_session::LogStream::Output, 0)
        .expect("read driver logs before restore");
    assert!(
        logs1.iter().any(|l| l.contains("SCHEDULE_IRQ_NET_OK")),
        "missing marker in logs1: {logs1:?}"
    );
    session
        .restore(&snap.0)
        .expect("restore mid-run snapshot under schedule=1");
    let exit2 = session
        .wait_exit(Some("driver"), Some(10_000_000_000), None)
        .expect("wait driver exit after restore");
    assert!(exit2.exited && exit2.exit_code == Some(0), "{exit2:?}");
    let (logs2, _) = session
        .logs("driver", falsim_core::cluster_session::LogStream::Output, 0)
        .expect("read driver logs after restore");
    assert_eq!(logs1, logs2, "mid-run snapshot restore diverged under schedule=1");
    let net_run = session.finish(None, None).expect("finish 2-node net session");
    for attempt in 1..=5 {
        let rep = net_run
            .replay(&net_tmp.home, CompareMachine::Every)
            .expect("replay 2-node net schedule=1");
        assert!(
            rep.identical,
            "2-node net schedule=1 replay attempt {attempt}/5 diverged: {rep:?}"
        );
    }
}

/// End-to-end verification of `virtio_fast_path` (TSO4, CSUM, MRG_RXBUF,
/// INDIRECT_DESC, and EVENT_IDX on `virtio-net` and `virtio-blk`):
/// 1. Transfers 2 × 2 MiB over TCP with virtio-blk writes + `sync` and verifies
///    bit-for-bit SHA-256 integrity.
/// 2. Confirms the guest actually emits >1514-byte TSO4 super-frames over the
///    virtual switch.
/// 3. Verifies bit-for-bit determinism across two independent runs, mid-run
///    snapshot/restore equivalence, and `replay(CompareMachine::Every)`.
/// 4. Verifies `.pcap` export segments all TSO4 super-frames into standard
///    <= 1514-byte Ethernet frames.
#[test]
fn virtio_fast_path_tso4_mrg_rxbuf_event_idx_determinism_and_pcap() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    const SERVER_SCRIPT: &str = include_str!("guest/tso4_bulk_server.sh");
    const CLIENT_SCRIPT: &str = include_str!("guest/tso4_bulk_client.sh");

    let mut srv = node_spec("srv", "10.0.0.1", "service", "true", 0, 0);
    srv.disk_mib = Some(16);
    srv.command = vec!["/bin/sh".into(), "/tmp/tso4_bulk_server.sh".into()];
    srv.files = vec![falsim_trace::cluster::NodeFileSpec {
        path: "/tmp/tso4_bulk_server.sh".into(),
        contents: SERVER_SCRIPT.into(),
        mode: Some(0o755),
    }];

    let mut cli = node_spec("cli", "10.0.0.2", "driver", "true", 0, 0);
    cli.disk_mib = Some(16);
    cli.command = vec!["/bin/sh".into(), "/tmp/tso4_bulk_client.sh".into()];
    cli.files = vec![falsim_trace::cluster::NodeFileSpec {
        path: "/tmp/tso4_bulk_client.sh".into(),
        contents: CLIENT_SCRIPT.into(),
        mode: Some(0o755),
    }];

    let spec = ClusterSpecFile {
        name: "virtio-fast-path-tso4".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(15_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: None,
            latency_us: Some(500),
            jitter_ms: None,
            jitter_us: Some(100),
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![srv, cli],
    };
    let spec_src = serde_json::to_string(&spec).unwrap();
    let opts = ClusterRunOptions {
        seed: 7,
        schedule: 3,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };

    // 1. Two independent recorded runs must be bit-for-bit identical and use TSO4 super-frames.
    let tmp_a = TempHome::new("tso4-a");
    let tmp_b = TempHome::new("tso4-b");
    let prep_a = prepare_cluster(&tmp_a.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts).unwrap();
    let prep_b = prepare_cluster(&tmp_b.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts).unwrap();
    let run_a = ClusterRun::record(&tmp_a.home, &prep_a, Keyframes::Take, false, None).unwrap();
    let run_b = ClusterRun::record(&tmp_b.home, &prep_b, Keyframes::Take, false, None).unwrap();
    assert!(run_a.manifest.verdict.passed(), "run_a failed: {:?}", run_a.manifest.verdict);
    assert_runs_bit_for_bit_equal(&run_a, &run_b);

    let net_events = run_a.net_events().unwrap();
    let max_tx_len = net_events
        .iter()
        .filter_map(|e| match e {
            NetEvent::Tx { len, .. } => Some(*len),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    assert!(
        max_tx_len > 1514,
        "expected TSO4 super-frames > 1514 bytes on wire, max_tx_len={max_tx_len}"
    );

    // 2. Full replay with whole-machine keyframe comparison.
    let rep = run_a
        .replay(&tmp_a.home, CompareMachine::Every)
        .expect("replay tso4 run");
    assert!(rep.identical, "tso4 replay diverged: {rep:?}");

    // 3. Pcap export must segment every TSO4 super-frame down to <= 1514 bytes.
    let mut pcap_bytes = Vec::new();
    let pcap_stats = run_a
        .export_pcap(&tmp_a.home, &mut pcap_bytes, None, None, None)
        .expect("export pcap");
    assert!(pcap_stats.packets > 0);
    assert!(pcap_bytes.len() >= 24);
    let mut pos = 24usize;
    let mut parsed_pkts = 0u64;
    while pos < pcap_bytes.len() {
        assert!(pos + 16 <= pcap_bytes.len(), "truncated pcap record header");
        let incl_len = u32::from_le_bytes(pcap_bytes[pos + 8..pos + 12].try_into().unwrap()) as usize;
        let orig_len = u32::from_le_bytes(pcap_bytes[pos + 12..pos + 16].try_into().unwrap()) as usize;
        assert_eq!(incl_len, orig_len);
        assert!(
            orig_len <= 1514,
            "pcap packet {parsed_pkts} exceeded 1514 bytes ({orig_len}); TSO4 segmentation missed"
        );
        pos += 16 + incl_len;
        parsed_pkts += 1;
    }
    assert_eq!(parsed_pkts, pcap_stats.packets);

    // 4. Mid-run snapshot + restore during bulk transfer must reproduce identical output.
    let tmp_s = TempHome::new("tso4-snap");
    let mut session = ClusterSession::start(
        tmp_s.home.clone(),
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &opts,
    )
    .expect("start tso4 session");
    session
        .advance(Some(250_000_000), None, None)
        .expect("advance before snapshot");
    let snap = session
        .snapshot(Some("mid-tso4".into()))
        .expect("snapshot mid-tso4");
    let exit1 = session
        .wait_exit(Some("cli"), Some(15_000_000_000), None)
        .expect("wait cli exit 1");
    assert!(exit1.exited && exit1.exit_code == Some(0), "{exit1:?}");
    let (logs1, _) = session
        .logs("cli", falsim_core::cluster_session::LogStream::Output, 0)
        .expect("logs1");
    assert!(
        logs1.iter().any(|l| l.contains("TSO4_BULK_OK")),
        "missing TSO4_BULK_OK in logs1: {logs1:?}"
    );
    session.restore(&snap.0).expect("restore mid-tso4");
    let exit2 = session
        .wait_exit(Some("cli"), Some(15_000_000_000), None)
        .expect("wait cli exit 2");
    assert!(exit2.exited && exit2.exit_code == Some(0), "{exit2:?}");
    let (logs2, _) = session
        .logs("cli", falsim_core::cluster_session::LogStream::Output, 0)
        .expect("logs2");
    assert_eq!(logs1, logs2, "mid-tso4 snapshot restore diverged");
}

/// Verifies that booting a cluster with `DirtyLog::Off` (2 MiB huge pages),
/// rejecting checkpoint/keyframe before enabling dirty logging, transitioning
/// via `Cluster::enable_dirty_log()`, and running repeated rewinds across the
/// manual-protect cold-page re-protection threshold produces bit-for-bit
/// identical RAM hashes and execution traces to booting directly with
/// `DirtyLog::On`.
#[test]
fn hugepage_boot_enable_dirty_log_matches_dirty_on_and_survives_sticky_rewinds() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("hugepage-boot-sticky-rewinds");
    let spec = ClusterSpecFile {
        name: "hugepage-boot-sticky".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(5_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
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
            node_spec(
                "n0",
                "10.0.0.1",
                "driver",
                "dd if=/dev/zero of=/tmp/b bs=1M count=8 2>/dev/null; sleep 0.08; \
                 dd if=/dev/urandom of=/tmp/b bs=1M count=2 conv=notrunc 2>/dev/null; \
                 od -An -N8 -tx8 /dev/urandom; echo DONE0",
                0,
                0,
            ),
            node_spec(
                "n1",
                "10.0.0.2",
                "driver",
                "dd if=/dev/zero of=/tmp/b bs=1M count=8 2>/dev/null; sleep 0.08; \
                 dd if=/dev/urandom of=/tmp/b bs=1M count=2 conv=notrunc 2>/dev/null; \
                 od -An -N8 -tx8 /dev/urandom; echo DONE1",
                0,
                0,
            ),
        ],
    };
    let opts = ClusterRunOptions {
        seed: 77,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let spec_src = serde_json::to_string(&spec).expect("serialize spec");
    let prep = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &spec_src,
        &opts,
    )
    .expect("prepare cluster");
    let mut cfg = prep.cluster_config.clone();
    cfg.parallel = false;

    let warm_ns = 60_000_000u64;

    // 1. Reference: boot with DirtyLog::On.
    let mut ref_cluster = Cluster::boot(cfg.clone(), DirtyLog::On).expect("boot ref DirtyLog::On");
    let mut ref_warm_obs = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = ref_cluster
        .run(&mut ref_warm_obs, Some(warm_ns), None)
        .expect("run ref warm");
    let ref_root_hashes = ref_cluster.ram_hashes().expect("ref root hashes");

    // 2. Candidate: boot with DirtyLog::Off, verify fail-closed before enable, then enable.
    let mut cand = Cluster::boot(cfg, DirtyLog::Off).expect("boot cand DirtyLog::Off");
    let mut cand_warm_obs = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = cand
        .run(&mut cand_warm_obs, Some(warm_ns), None)
        .expect("run cand warm");
    assert!(
        cand.checkpoint().is_err(),
        "checkpoint before enable_dirty_log must fail closed"
    );
    let mut dummy_pages = InMemPages::default();
    assert!(
        cand.keyframe(&mut dummy_pages, None, &[None, None]).is_err(),
        "keyframe before enable_dirty_log must fail closed"
    );
    assert!(!cand.is_poisoned(), "rejected calls must not poison cluster");

    cand.enable_dirty_log().expect("enable_dirty_log");
    assert_eq!(
        cand.ram_hashes().expect("cand root hashes"),
        ref_root_hashes,
        "DirtyLog::Off boot + enable_dirty_log must match DirtyLog::On RAM bit-for-bit"
    );
    assert_eq!(
        cand_warm_obs.records, ref_warm_obs.records,
        "warm-up trace records must be bit-for-bit identical"
    );

    let root = cand.checkpoint().expect("root checkpoint");
    let branch_a = falsim_vmm::cluster::BranchConfig {
        seed: 1001,
        schedule: 1,
        fault_window: 0..u64::MAX,
        ..falsim_vmm::cluster::BranchConfig::default()
    };
    let branch_b = falsim_vmm::cluster::BranchConfig {
        seed: 2002,
        schedule: 1,
        fault_window: 0..u64::MAX,
        ..falsim_vmm::cluster::BranchConfig::default()
    };

    // Run 10 branches across `root` (crossing HOT_COLD_REPROTECT_THRESHOLD=8)
    // plus a mid-branch child fork checkpoint `fork_cp` to verify both
    // backward and forward rewinds under sticky-writable manual dirty logging.
    type NodeTraces = Vec<Vec<(u64, Vec<u8>)>>;
    let mut first_a_records: Option<NodeTraces> = None;
    let mut first_b_records: Option<NodeTraces> = None;
    let mut fork_cp = None;
    let mut fork_hashes = None;

    for iter in 0..10usize {
        let branch = if iter % 2 == 0 { &branch_a } else { &branch_b };
        let _ = cand.rewind(root).expect("plain rewind to root");
        assert_eq!(
            cand.ram_hashes().expect("hashes at root"),
            ref_root_hashes,
            "iter {iter}: RAM after rewind to root must match bit-for-bit"
        );
        let _ = cand
            .rewind_with_branch(root, branch)
            .expect("rewind with branch");
        let mut obs = CaptureObserver {
            records: vec![Vec::new(); 2],
            net: Vec::new(),
        };
        if iter == 2 {
            let _ = cand
                .run(&mut obs, Some(warm_ns + 40_000_000), None)
                .expect("run to fork point");
            fork_cp = Some(cand.checkpoint().expect("capture child fork checkpoint"));
            fork_hashes = Some(cand.ram_hashes().expect("hashes at fork"));
        }
        let _ = cand.run(&mut obs, None, None).expect("run branch to exit");
        if iter % 2 == 0 {
            if let Some(prev) = &first_a_records {
                assert_eq!(
                    &obs.records, prev,
                    "iter {iter}: branch A diverged across sticky rewinds"
                );
            } else {
                first_a_records = Some(obs.records);
            }
        } else if let Some(prev) = &first_b_records {
            assert_eq!(
                &obs.records, prev,
                "iter {iter}: branch B diverged across sticky rewinds"
            );
        } else {
            first_b_records = Some(obs.records);
        }
    }
    assert_ne!(
        first_a_records, first_b_records,
        "distinct branch seeds must diverge"
    );

    // Rewind to the child fork checkpoint and confirm exact RAM restoration.
    let fcp = fork_cp.expect("fork checkpoint captured");
    let _ = cand.rewind(fcp).expect("rewind to child fork checkpoint");
    assert_eq!(
        cand.ram_hashes().expect("hashes after fork rewind"),
        fork_hashes.expect("fork hashes"),
        "child fork checkpoint rewind must restore RAM bit-for-bit"
    );
}

/// Verifies that nemesis/scheduled `Crash` + `Restart` (which boots restarted
/// VMs lazily in `DirtyLog::Off` huge-page mode) preserves deterministic ext4
/// recovery, replays identically under `CompareMachine::Every`, and supports
/// taking both `Cluster::checkpoint()` and `Cluster::keyframe()` AFTER restart
/// by enabling dirty logging lazily on demand.
#[test]
fn fast_dirty_off_crash_restart_preserves_determinism_and_lazy_checkpoint_and_keyframe() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("fast-restart-lazy-dirty-log");
    let mut svc = node_spec(
        "svc",
        "10.0.0.1",
        "service",
        "echo boot >> /data/boots; sync; \
         dd if=/dev/zero of=/tmp/buf bs=1M count=8 2>/dev/null; \
         cat /data/boots | wc -l; \
         while true; do sleep 0.05; done",
        0,
        0,
    );
    svc.disk_mib = Some(32);
    svc.disk_mount = Some("/data".into());
    let drv = node_spec("drv", "10.0.0.2", "driver", "sleep 0.6; echo DRV_DONE", 0, 0);

    let spec = ClusterSpecFile {
        name: "fast-restart-lazy-dirty".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(4_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: vec![
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 150,
                kind: "crash".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("svc".into()),
                until_ms: None,
                io_error_ppm: None,
            },
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 200,
                kind: "restart".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("svc".into()),
                until_ms: None,
                io_error_ppm: None,
            },
        ],
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![svc, drv],
    };
    let opts = ClusterRunOptions {
        seed: 55,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        fast_restart: Some(false),
        ..ClusterRunOptions::default()
    };

    // 1. Record & replay with CompareMachine::Every to verify full determinism
    //    across Crash + Restart + ext4 mount + keyframe capture.
    let spec_src = serde_json::to_string(&spec).expect("serialize spec");
    let prep = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &spec_src,
        &opts,
    )
    .expect("prepare cluster");
    let recorded = ClusterRun::record(&tmp.home, &prep, Keyframes::Take, false, None)
        .expect("record crash-restart cluster");
    let rep = recorded
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay crash-restart cluster");
    assert!(
        rep.identical,
        "crash-restart cluster replay must match whole-machine state bit-for-bit: {rep:?}"
    );

    // 2. Take a Cluster::checkpoint() and Cluster::keyframe() AFTER restart
    //    (exercising lazy enable_dirty_log on the restarted node), advance,
    //    rewind back to the post-restart checkpoint, and verify exact RAM hash.
    let mut cfg = prep.cluster_config;
    cfg.parallel = false;
    let mut cluster = Cluster::boot(cfg, DirtyLog::On).expect("boot cluster");
    let mut obs = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    // Advance past crash (150ms) and restart (200ms) so svc is on boot 2.
    let _ = cluster
        .run(&mut obs, Some(320_000_000), None)
        .expect("run past restart");
    assert_eq!(cluster.node_boot_count(0), 2, "svc must have restarted");
    assert_eq!(
        cluster.node_restart_counts(0),
        (0, 1),
        "cold-restart regression test must stay on the cold AtExits boot path"
    );

    // Review #2042 finding #7992: accessing a restarted local AtExits node
    // via `node_machine_mut` on a `DirtyLog::On` cluster must promote it
    // before handing back `&mut Machine`.
    {
        let m0 = cluster
            .node_machine_mut(0)
            .expect("node_machine_mut on restarted local AtExits node");
        let _ = m0
            .checkpoint()
            .expect("checkpoint on restarted local node promoted by node_machine_mut");
    }

    let post_restart_cp = cluster
        .checkpoint()
        .expect("checkpoint after lazy DirtyLog::Off restart must succeed");
    let expected_hashes = cluster.ram_hashes().expect("hashes at post-restart cp");

    // Also capture a keyframe on the restarted node (full + delta).
    let mut mem_pages = InMemPages::default();
    let kf_full = cluster
        .keyframe(&mut mem_pages, None, &[None, None])
        .expect("full keyframe after restart");
    assert!(kf_full.nodes[0].keyframe.is_some());

    // Advance further, mutate RAM, then rewind back to post_restart_cp.
    let _ = cluster
        .run(&mut obs, Some(480_000_000), None)
        .expect("advance after post-restart cp");
    assert_ne!(
        cluster.ram_hashes().expect("mutated hashes"),
        expected_hashes
    );
    let _ = cluster
        .rewind(post_restart_cp)
        .expect("rewind to post-restart checkpoint");
    assert_eq!(
        cluster.ram_hashes().expect("rewound hashes"),
        expected_hashes,
        "post-restart checkpoint rewind must restore RAM bit-for-bit"
    );
}

/// End-to-end verification of fast pre-mount snapshot crash-restarts:
/// - Reuses a per-node post-boot pre-mount template VM across multiple
///   crash-restarts and across multiple branch rewinds (zero cold fallback).
/// - Preserves real ext4 persistent disk state (fsynced files survive,
///   un-fsynced writes drop on power loss, real ext4 mount & journal replay).
/// - Preserves cluster virtual time across restart (wall clock advances,
///   never rewinds) and keeps `eth0` networking functional with zero stale
///   packets.
/// - Reseeds guest RNG deterministically per `(base_seed, boot_count)` across
///   both reboots and distinct branch seeds, while matching bit-for-bit across
///   `record`, `replay(CompareMachine::Every)`, and mid-run keyframe restore.
#[test]
fn fast_pre_mount_restart_preserves_ext4_clock_rng_net_and_determinism() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("fast-pre-mount-restart");
    let srv_script = include_str!("fixtures/fast_restart_srv.sh");
    let drv_script = include_str!("fixtures/fast_restart_drv.sh");
    let mut srv = node_spec("srv", "10.0.0.1", "service", srv_script, 0, 0);
    srv.disk_mib = Some(32);
    srv.disk_mount = Some("/data".into());

    let drv = node_spec("drv", "10.0.0.2", "driver", drv_script, 0, 0);

    let spec = ClusterSpecFile {
        name: "fast-pre-mount-restart".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(8_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: vec![
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 250,
                kind: "crash".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("srv".into()),
                until_ms: None,
                io_error_ppm: None,
            },
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 1_350,
                kind: "restart".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("srv".into()),
                until_ms: None,
                io_error_ppm: None,
            },
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 1_600,
                kind: "crash".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("srv".into()),
                until_ms: None,
                io_error_ppm: None,
            },
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 2_700,
                kind: "restart".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("srv".into()),
                until_ms: None,
                io_error_ppm: None,
            },
        ],
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![srv, drv],
    };

    let base_epoch = 1_700_000_000u64;
    let opts = ClusterRunOptions {
        seed: 77,
        schedule: 0,
        epoch: Some(base_epoch),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        fast_restart: Some(true),
        ..ClusterRunOptions::default()
    };
    let spec_src = serde_json::to_string(&spec).expect("serialize spec");
    let prep = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &spec_src,
        &opts,
    )
    .expect("prepare cluster");
    assert!(
        prep.manifest.nodes.iter().all(|n| n.fast_restart),
        "prepared cluster must enable fast_restart by default"
    );

    // 1. Record and replay with CompareMachine::Every across 2 fast restarts.
    let recorded = ClusterRun::record(&tmp.home, &prep, Keyframes::Take, false, None)
        .expect("record cluster with 2 fast restarts");
    let replayed = recorded
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay cluster with CompareMachine::Every");
    assert!(
        replayed.identical,
        "fast pre-mount restart replay must match bit-for-bit: {replayed:?}"
    );

    // Inspect decoded guest output from both nodes to verify ext4 persistence,
    // advancing wall clock, unique per-boot RNG, and live TCP across restarts.
    let srv_stdout = node_stdout_text(&recorded, "srv");
    let drv_stdout = node_stdout_text(&recorded, "drv");
    let boot_lines: Vec<&str> = srv_stdout
        .lines()
        .filter(|l| l.starts_with("SRV_BOOT "))
        .collect();
    assert_eq!(
        boot_lines.len(),
        3,
        "expected 3 boots (initial + 2 fast restarts), got: {srv_stdout}"
    );
    let parse_field = |line: &str, key: &str| -> String {
        line.split_whitespace()
            .find_map(|tok| tok.strip_prefix(key))
            .unwrap_or_else(|| panic!("missing {key} in {line:?}"))
            .to_string()
    };
    assert_eq!(parse_field(boot_lines[0], "n="), "1");
    assert_eq!(parse_field(boot_lines[1], "n="), "2");
    assert_eq!(parse_field(boot_lines[2], "n="), "3");
    assert_eq!(
        parse_field(boot_lines[0], "prev_unflushed="),
        "absent",
        "boot 1 starts with clean ext4 filesystem"
    );
    assert_eq!(
        parse_field(boot_lines[1], "prev_unflushed="),
        "absent",
        "un-fsynced /data/unflushed from boot 1 must drop on power loss"
    );
    assert_eq!(
        parse_field(boot_lines[2], "prev_unflushed="),
        "absent",
        "un-fsynced /data/unflushed from boot 2 must drop on power loss"
    );

    let t1: u64 = parse_field(boot_lines[0], "now=").parse().unwrap();
    let t2: u64 = parse_field(boot_lines[1], "now=").parse().unwrap();
    let t3: u64 = parse_field(boot_lines[2], "now=").parse().unwrap();
    assert!(
        t1 >= base_epoch && t2 > t1 && t3 > t2,
        "wall clock must strictly advance across 1.1s fast-restart crash windows: t1={t1} t2={t2} t3={t3}"
    );

    let rnd1 = parse_field(boot_lines[0], "rnd=");
    let rnd2 = parse_field(boot_lines[1], "rnd=");
    let rnd3 = parse_field(boot_lines[2], "rnd=");
    assert_ne!(rnd1, rnd2, "boot 2 RNG must differ from boot 1");
    assert_ne!(rnd2, rnd3, "boot 3 RNG must differ from boot 2");
    assert_ne!(rnd1, rnd3, "boot 3 RNG must differ from boot 1");

    let hwrng1 = parse_field(boot_lines[0], "hwrng=");
    let hwrng2 = parse_field(boot_lines[1], "hwrng=");
    let hwrng3 = parse_field(boot_lines[2], "hwrng=");
    assert_ne!(
        hwrng1, hwrng2,
        "boot 2 /dev/hwrng must not reuse template prefetch bytes"
    );
    assert_ne!(
        hwrng2, hwrng3,
        "boot 3 /dev/hwrng must not reuse boot 2 prefetch bytes"
    );
    assert_ne!(hwrng1, hwrng3, "boot 3 /dev/hwrng must differ from boot 1");

    assert!(
        drv_stdout.contains(&format!("CLI_R1=srv-b1-r{rnd1}"))
            && drv_stdout.contains(&format!("CLI_R2=srv-b2-r{rnd2}"))
            && drv_stdout.contains(&format!("CLI_R3=srv-b3-r{rnd3}")),
        "TCP replies across fast restarts must reflect live boots 1, 2, 3: {drv_stdout}"
    );

    let decode_stdout = |recs: &[(u64, Vec<u8>)]| -> String {
        let mut out = Vec::new();
        for (step, raw) in recs {
            if let Ok(ev) = falsim_trace::Event::decode(*step, raw)
                && let falsim_trace::EventKind::Output { bytes, .. } = ev.kind
            {
                out.extend_from_slice(&bytes);
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };

    // 2. Verify mid-run keyframe restore after fast restart 1 matches the
    //    uninterrupted run's suffix (including fast restart 2) bit-for-bit.
    {
        let mut cfg_kf = prep.cluster_config.clone();
        cfg_kf.parallel = false;
        let mut cl_full = Cluster::boot(cfg_kf.clone(), DirtyLog::On).expect("boot kf source");
        let mut obs_prefix = CaptureObserver {
            records: vec![Vec::new(); 2],
            net: Vec::new(),
        };
        let _ = cl_full
            .run(&mut obs_prefix, Some(1_550_000_000), None)
            .expect("run past fast restart 1");
        assert_eq!(cl_full.node_boot_count(0), 2);
        assert_eq!(cl_full.node_restart_counts(0), (1, 0));

        let mut kf_pages = InMemPages::default();
        let kf_mid = cl_full
            .keyframe(&mut kf_pages, None, &[None, None])
            .expect("capture mid-run keyframe after fast restart 1");
        let drv_cut_ns = kf_mid.nodes[1].cluster_ns;
        let drv_cut_step = kf_mid.nodes[1].step_base
            + kf_mid.nodes[1]
                .keyframe
                .as_ref()
                .expect("drv keyframe at mid-run")
                .step;

        let mut obs_suffix_orig = CaptureObserver {
            records: vec![Vec::new(); 2],
            net: Vec::new(),
        };
        let out_orig = cl_full
            .run(&mut obs_suffix_orig, None, None)
            .expect("finish original run from mid-run");
        assert_eq!(out_orig.stop, ClusterStop::Completed);
        assert_eq!(cl_full.node_restart_counts(0), (2, 0));

        let mut restored = Cluster::restore(
            cfg_kf,
            &[kf_mid],
            &kf_pages,
            &obs_prefix.records,
            DirtyLog::On,
        )
        .expect("restore fresh cluster from mid-run keyframe after fast restart 1");
        let mut obs_suffix_restored = CaptureObserver {
            records: vec![Vec::new(); 2],
            net: Vec::new(),
        };
        let out_restored = restored
            .run(&mut obs_suffix_restored, None, None)
            .expect("run restored cluster across fast restart 2");
        assert_eq!(out_restored.stop, ClusterStop::Completed);
        assert_eq!(
            restored.node_restart_counts(0),
            (1, 0),
            "restored cluster must execute fast restart 2 using its lazy template"
        );
        // Node 0 (`srv`) fast-restarts after `kf_mid` with a fresh switches
        // encoder, so its entire suffix trace (including `Switches` batches)
        // must match byte-for-byte.
        assert_eq!(
            obs_suffix_orig.records[0], obs_suffix_restored.records[0],
            "mid-run keyframe restore node 0 suffix traces (including switches) must match bit-for-bit"
        );
        // Node 1 (`drv`) stays live across `kf_mid`: `cl_full` flushes its
        // pre-keyframe + post-keyframe context switches together at shutdown,
        // while `Cluster::restore` starts `drv` with an empty switches buffer
        // and emits only entries after the keyframe cut (`drv_cut_ns`). Assert
        // byte-for-byte equality on all non-Switches records AND exact equality
        // of the entire post-cut decoded switch and wake sequences derived
        // independently from `kf_mid` (so dropping even the first post-cut
        // switch or wake fails).
        let non_switch_records = |recs: &[(u64, Vec<u8>)]| -> Vec<(u64, Vec<u8>)> {
            recs.iter()
                .filter(|(_, raw)| !falsim_trace::switches::is_batch(raw))
                .cloned()
                .collect()
        };
        assert_eq!(
            non_switch_records(&obs_suffix_orig.records[1]),
            non_switch_records(&obs_suffix_restored.records[1]),
            "mid-run keyframe restore node 1 non-switch suffix traces must match bit-for-bit"
        );
        let decode_switches = |recs: &[(u64, Vec<u8>)]| {
            let mut dec = falsim_trace::switches::Decoder::default();
            let mut switches = Vec::new();
            let mut wakes = Vec::new();
            for (step, raw) in recs {
                if falsim_trace::switches::is_batch(raw) {
                    dec.decode(*step, raw, &mut switches, &mut wakes)
                        .expect("decode switches batch");
                }
            }
            (switches, wakes)
        };
        let (orig_sw, orig_wakes) = decode_switches(&obs_suffix_orig.records[1]);
        let (rest_sw, rest_wakes) = decode_switches(&obs_suffix_restored.records[1]);
        let orig_sw_post: Vec<_> = orig_sw
            .into_iter()
            .filter(|s| s.ns > drv_cut_ns)
            .collect();
        let orig_wakes_post: Vec<_> = orig_wakes
            .into_iter()
            .filter(|w| w.ns > drv_cut_ns)
            .collect();
        assert!(
            !orig_sw_post.is_empty(),
            "expected post-keyframe switches on node 1 after {drv_cut_ns} ns"
        );
        assert!(
            !orig_wakes_post.is_empty(),
            "expected post-keyframe wakes on node 1 after {drv_cut_ns} ns"
        );
        assert!(
            orig_sw_post.iter().all(|s| s.step >= drv_cut_step)
                && orig_wakes_post.iter().all(|w| w.step >= drv_cut_step),
            "post-cut entries must all lie at or after keyframe step {drv_cut_step}"
        );
        assert_eq!(
            orig_sw_post, rest_sw,
            "entire post-keyframe switch sequence on node 1 must match from keyframe cut {drv_cut_ns} ns"
        );
        assert_eq!(
            orig_wakes_post, rest_wakes,
            "entire post-keyframe wake sequence on node 1 must match from keyframe cut {drv_cut_ns} ns"
        );
        assert_eq!(
            obs_suffix_orig.net, obs_suffix_restored.net,
            "mid-run keyframe restore suffix net events must match uninterrupted run bit-for-bit"
        );
        assert_eq!(
            cl_full.ram_hashes().expect("orig final RAM hashes"),
            restored.ram_hashes().expect("restored final RAM hashes"),
            "mid-run keyframe restore final RAM hashes must match uninterrupted run bit-for-bit"
        );
        let restored_srv_out = decode_stdout(&obs_suffix_restored.records[0]);
        assert!(
            restored_srv_out.contains("SRV_BOOT n=3 "),
            "restored suffix must run boot 3 after fast restart 2: {restored_srv_out}"
        );
    }

    // 3. Verify warm-root branch exploration: rewind -> branch A (2 fast restarts)
    //    -> rewind -> branch B (identical schedule, different seed) -> rewind ->
    //    branch A again. Confirm zero cold fallback, bit-for-bit branch A replay,
    //    and distinct post-restart RNG samples when only `seed` changes.
    let mut cfg = prep.cluster_config.clone();
    cfg.parallel = false;
    let mut cluster = Cluster::boot(cfg, DirtyLog::Off).expect("boot explore-like cluster");
    let mut warm_obs = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = cluster
        .run(&mut warm_obs, Some(100_000_000), None)
        .expect("warm up to 100ms");
    cluster.enable_dirty_log().expect("enable dirty log");
    let root = cluster.checkpoint().expect("root checkpoint");
    let root_hashes = cluster.ram_hashes().expect("root RAM hashes");

    let branch_a = falsim_vmm::cluster::BranchConfig {
        seed: 1001,
        schedule: 11,
        fault_window: 0..u64::MAX,
        ..falsim_vmm::cluster::BranchConfig::default()
    };
    let branch_b = falsim_vmm::cluster::BranchConfig {
        seed: 2002,
        schedule: 11,
        fault_window: 0..u64::MAX,
        ..falsim_vmm::cluster::BranchConfig::default()
    };

    let run_branch = |cl: &mut Cluster, b: &falsim_vmm::cluster::BranchConfig| {
        let _ = cl.rewind_with_branch(root, b).expect("rewind with branch");
        let mut obs = CaptureObserver {
            records: vec![Vec::new(); 2],
            net: Vec::new(),
        };
        let out = cl.run(&mut obs, None, None).expect("run branch");
        assert_eq!(out.stop, ClusterStop::Completed);
        (obs.records, obs.net)
    };

    let (rec_a1, net_a1) = run_branch(&mut cluster, &branch_a);
    assert_eq!(
        cluster.node_restart_counts(0),
        (2, 0),
        "branch A must use 2 fast restarts and 0 cold fallbacks"
    );

    let (rec_b, _net_b) = run_branch(&mut cluster, &branch_b);
    assert_eq!(
        cluster.node_restart_counts(0),
        (4, 0),
        "branch B must reuse the parked template for 2 more fast restarts"
    );
    let extract_post_restart_field = |recs: &[(u64, Vec<u8>)], key: &str| -> Vec<String> {
        decode_stdout(recs)
            .lines()
            .filter(|l| l.starts_with("SRV_BOOT "))
            .map(|l| parse_field(l, key))
            .collect()
    };
    let rng_a = extract_post_restart_field(&rec_a1[0], "rnd=");
    let rng_b = extract_post_restart_field(&rec_b[0], "rnd=");
    assert_eq!(rng_a.len(), 2, "expected boot 2 & boot 3 RNG in branch A");
    assert_eq!(rng_b.len(), 2, "expected boot 2 & boot 3 RNG in branch B");
    assert_ne!(
        rng_a[0], rng_b[0],
        "changing only branch seed must produce distinct boot-2 RNG after fast restart"
    );
    assert_ne!(
        rng_a[1], rng_b[1],
        "changing only branch seed must produce distinct boot-3 RNG after fast restart"
    );
    let hwrng_a = extract_post_restart_field(&rec_a1[0], "hwrng=");
    let hwrng_b = extract_post_restart_field(&rec_b[0], "hwrng=");
    assert_eq!(hwrng_a.len(), 2);
    assert_eq!(hwrng_b.len(), 2);
    assert_ne!(
        hwrng_a[0], hwrng_b[0],
        "changing only branch seed must produce distinct boot-2 /dev/hwrng bytes"
    );
    assert_ne!(
        hwrng_a[1], hwrng_b[1],
        "changing only branch seed must produce distinct boot-3 /dev/hwrng bytes"
    );

    let (rec_a2, net_a2) = run_branch(&mut cluster, &branch_a);
    assert_eq!(
        cluster.node_restart_counts(0),
        (6, 0),
        "second branch A run must reuse the parked template again"
    );
    assert_eq!(
        rec_a1, rec_a2,
        "re-running branch A across fast restarts must match bit-for-bit"
    );
    assert_eq!(net_a1, net_a2, "branch A net events must match bit-for-bit");

    // Plain rewind back to root restores boot-1 RAM bit-for-bit.
    let _ = cluster.rewind(root).expect("plain rewind to root");
    assert_eq!(
        cluster.ram_hashes().expect("root hashes after fast restarts"),
        root_hashes
    );
}

/// Verifies boundary conditions for fast pre-mount restart:
/// - `io_error_ppm = 1_000_000` on `/dev/vda` during post-restart mount fails
///   `mount_disk` cleanly (proving `BLKFLSBUF` drops cached template sectors
///   and mount reads the real attached disk through `virtio-blk`).
/// - Disabling `fast_restart = false` cleanly uses cold boot (`cold_restarts == 1`).
/// - Taking a `Cluster::checkpoint()` AFTER fast restart, crashing again,
///   restarting again, and releasing the post-restart checkpoint preserves all
///   restarts and leaves no leaked parked VMs.
#[test]
fn fast_pre_mount_restart_disk_fault_on_mount_cold_fallback_and_post_restart_cp_release() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("fast-restart-boundaries");
    let mut svc = node_spec(
        "svc",
        "10.0.0.1",
        "service",
        "echo ok >> /data/log; sync; while true; do sleep 0.05; done",
        0,
        0,
    );
    svc.disk_mib = Some(32);
    svc.disk_mount = Some("/data".into());
    let drv = node_spec("drv", "10.0.0.2", "driver", "sleep 1.2", 0, 0);

    let spec = ClusterSpecFile {
        name: "fast-restart-boundaries".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(4_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![svc, drv],
    };
    let opts = ClusterRunOptions {
        seed: 88,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        fast_restart: Some(true),
        ..ClusterRunOptions::default()
    };
    let spec_src = serde_json::to_string(&spec).expect("serialize spec");
    let prep = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &spec_src,
        &opts,
    )
    .expect("prepare");

    // 1. Cold fallback when `fast_restart = false`.
    {
        let mut cfg = prep.cluster_config.clone();
        cfg.parallel = false;
        for n in &mut cfg.nodes {
            n.config.fast_restart = false;
        }
        let mut cl = Cluster::boot(cfg, DirtyLog::Off).expect("boot cold fallback");
        let mut obs = CaptureObserver {
            records: vec![Vec::new(); 2],
            net: Vec::new(),
        };
        let _ = cl.run(&mut obs, Some(150_000_000), None).expect("run");
        cl.apply_fault_now(&falsim_vmm::net::FaultKind::Crash { node: 0 }, &mut obs)
            .expect("crash");
        cl.apply_fault_now(&falsim_vmm::net::FaultKind::Restart { node: 0 }, &mut obs)
            .expect("cold restart");
        assert_eq!(cl.node_restart_counts(0), (0, 1));
    }

    // 2. Post-restart checkpoint + second crash-restart + release + io_error_ppm
    //    on mount after fast restart.
    {
        let mut cfg = prep.cluster_config;
        cfg.parallel = false;
        let mut cl = Cluster::boot(cfg, DirtyLog::On).expect("boot fast restart");
        let mut obs = CaptureObserver {
            records: vec![Vec::new(); 2],
            net: Vec::new(),
        };
        let _ = cl.run(&mut obs, Some(150_000_000), None).expect("boot 1");
        let cp_root = cl.checkpoint().expect("root checkpoint on boot 1");
        let root_ns = cl.cluster_ns();
        cl.run(&mut obs, Some(root_ns + 10_000_000), None).unwrap();
        let leaf = cl.checkpoint().expect("disposable checkpoint");
        let leaf_ns = cl.cluster_ns();
        assert!(cl.discard_leaf_checkpoint(cp_root).is_err());
        assert!(cl.release_checkpoint(leaf).is_err());
        cl.run(&mut obs, Some(leaf_ns + 10_000_000), None).unwrap();
        cl.rewind(leaf).expect("leaf still usable");
        cl.discard_leaf_checkpoint(leaf)
            .expect("discard rewound leaf");
        assert!(cl.rewind(leaf).is_err());
        assert!(cl.discard_leaf_checkpoint(leaf).is_err());
        assert_eq!(cl.cluster_ns(), leaf_ns);
        cl.rewind(cp_root).expect("parent still usable");
        assert_eq!(cl.cluster_ns(), root_ns);
        cl.apply_fault_now(&falsim_vmm::net::FaultKind::Crash { node: 0 }, &mut obs)
            .expect("crash 1");
        cl.apply_fault_now(&falsim_vmm::net::FaultKind::Restart { node: 0 }, &mut obs)
            .expect("fast restart 1");
        assert_eq!(cl.node_restart_counts(0), (1, 0));
        let _ = cl.run(&mut obs, Some(250_000_000), None).expect("boot 2");
        assert!(!cl.node_exited(0), "svc must stay alive on boot 2");

        // Take a cluster checkpoint on the fast-restarted boot 2, then crash
        // and restart into boot 3 (which parks boot 2's VM to preserve cp_b2).
        let cp_b2 = cl.checkpoint().expect("checkpoint on boot 2");
        cl.apply_fault_now(&falsim_vmm::net::FaultKind::Crash { node: 0 }, &mut obs)
            .expect("crash 2");
        cl.apply_fault_now(&falsim_vmm::net::FaultKind::Restart { node: 0 }, &mut obs)
            .expect("fast restart 2");
        assert_eq!(cl.node_restart_counts(0), (2, 0));

        // Rewind to cp_root so cp_b2 is no longer drv's anchor, then release
        // cp_b2 to confirm the parked boot-2 template VM is cleanly released.
        let _ = cl.rewind(cp_root).expect("rewind to cp_root");
        cl.release_checkpoint(cp_b2)
            .expect("release post-restart checkpoint");

        // Now inject 100% disk I/O errors before a fast restart:
        // BLKFLSBUF drops clean cached sectors, so mount_disk hits real
        // virtio-blk errors and svc exits with status 127<<8.
        cl.apply_fault_now(&falsim_vmm::net::FaultKind::Crash { node: 0 }, &mut obs)
            .expect("crash 3");
        cl.set_disk_faults(
            0,
            falsim_vmm::disk::DiskFaultConfig {
                io_error_ppm: 1_000_000,
                ..falsim_vmm::disk::DiskFaultConfig::default()
            },
        )
        .expect("set 100% disk io_error_ppm");
        cl.apply_fault_now(&falsim_vmm::net::FaultKind::Restart { node: 0 }, &mut obs)
            .expect("fast restart 3 with io_error_ppm");
        assert_eq!(cl.node_restart_counts(0), (3, 0));
        let _ = cl
            .run(&mut obs, Some(500_000_000), None)
            .expect("run boot 4 with failing disk");
        assert!(
            cl.node_exited(0),
            "svc must exit when mount_disk hits 100% disk I/O errors after fast restart"
        );
    }
}

fn node_stdout_text(run: &ClusterRun, node_name: &str) -> String {
    let node_run = run.node_run(node_name).expect("open node run");
    let trace = node_run.trace().expect("decode trace");
    let mut out = Vec::new();
    for ev in &trace.events {
        if let falsim_trace::EventKind::Output { fd: 1, bytes } = &ev.kind {
            out.extend_from_slice(bytes);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// End-to-end verification of Wave 2 exit-reduction paths
/// (`TRACE_FLAG_FAST_VIRTIO`, `TRACE_FLAG_SHARED_TIMER`,
/// `TRACE_FLAG_BUFFER_EVENTS`):
/// 1. Confirms buffered file and process events (`Open`, `Close`, `Rename`,
///    `Unlink`, `Fork`, `Exit`) are reconstructed intact in recorded traces.
/// 2. Verifies multi-run bit-for-bit determinism and `CompareMachine::Every`
///    replay equivalence under fast VirtIO, shared timer, and buffered events.
#[test]
fn wave2_fast_virtio_shared_timer_and_buffered_events_end_to_end() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    const GUEST_SCRIPT: &str = include_str!("guest/wave2_exit_killers.sh");

    let mut n0 = node_spec("n0", "10.0.0.1", "driver", "true", 0, 0);
    n0.disk_mib = Some(16);
    n0.command = vec!["/bin/sh".into(), "/tmp/wave2_exit_killers.sh".into()];
    n0.files = vec![falsim_trace::cluster::NodeFileSpec {
        path: "/tmp/wave2_exit_killers.sh".into(),
        contents: GUEST_SCRIPT.into(),
        mode: Some(0o755),
    }];

    let spec = ClusterSpecFile {
        name: "wave2-exit-killers".into(),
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
            latency_us: None,
            jitter_ms: None,
            jitter_us: None,
            drop_ppm: Some(0),
            duplicate_ppm: Some(0),
            links: Vec::new(),
        },
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![n0],
    };
    let spec_src = serde_json::to_string(&spec).unwrap();
    let opts = ClusterRunOptions {
        seed: 19,
        schedule: 2,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };

    let tmp_a = TempHome::new("wave2-e2e-a");
    let tmp_b = TempHome::new("wave2-e2e-b");
    let prep_a =
        prepare_cluster(&tmp_a.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts)
            .unwrap();
    let prep_b =
        prepare_cluster(&tmp_b.home, &guest, &spec, PathBuf::from(".").as_path(), &spec_src, &opts)
            .unwrap();
    let run_a = ClusterRun::record(&tmp_a.home, &prep_a, Keyframes::Take, false, None).unwrap();
    let run_b = ClusterRun::record(&tmp_b.home, &prep_b, Keyframes::Take, false, None).unwrap();
    assert!(
        run_a.manifest.verdict.passed(),
        "wave2 run_a failed: {:?}",
        run_a.manifest.verdict
    );
    assert_runs_bit_for_bit_equal(&run_a, &run_b);

    // Confirm buffered events were reconstructed into standard trace records,
    // actually batched onto shared drain steps (impossible on legacy PORT_EMIT),
    // and EXEC remained an immediate direct exit.
    let n0_run = run_a.node_run("n0").expect("open n0 run");
    let raw_records = n0_run.records().expect("read n0 trace");
    let mut saw_open = false;
    let mut saw_close = false;
    let mut saw_rename = false;
    let mut saw_unlink = false;
    let mut saw_fork = false;
    let mut saw_exit = false;
    let mut saw_exec = false;
    let mut saw_output = false;
    let mut events_by_step: std::collections::BTreeMap<u64, Vec<falsim_trace::Event>> =
        std::collections::BTreeMap::new();
    for (step, raw) in raw_records {
        let Ok(ev) = falsim_trace::Event::decode(*step, raw) else {
            continue;
        };
        match &ev.kind {
            falsim_trace::EventKind::Open { path, .. } if path.contains("/data/w2_") => {
                saw_open = true;
            }
            falsim_trace::EventKind::Close { path } if path.contains("/data/w2_") => {
                saw_close = true;
            }
            falsim_trace::EventKind::Rename { from, to }
                if from.contains("/data/w2_") && to.contains("/data/w2_") =>
            {
                saw_rename = true;
            }
            falsim_trace::EventKind::Unlink { path } if path.contains("/data/w2_") => {
                saw_unlink = true;
            }
            falsim_trace::EventKind::Fork { .. } => saw_fork = true,
            falsim_trace::EventKind::Exit { .. } => saw_exit = true,
            falsim_trace::EventKind::Exec { .. } => saw_exec = true,
            falsim_trace::EventKind::Output { bytes, .. }
                if String::from_utf8_lossy(bytes).contains("WAVE2_FILES_OK count=8") =>
            {
                saw_output = true;
            }
            _ => {}
        }
        events_by_step.entry(*step).or_default().push(ev);
    }
    assert!(saw_open, "missing buffered Open event for /data/w2_*");
    assert!(saw_close, "missing buffered Close event for /data/w2_*");
    assert!(saw_rename, "missing buffered Rename event for /data/w2_*");
    assert!(saw_unlink, "missing buffered Unlink event for /data/w2_*");
    assert!(saw_fork, "missing buffered Fork event");
    assert!(saw_exit, "missing buffered Exit event");
    assert!(saw_exec, "missing immediate Exec event");
    assert!(saw_output, "missing WAVE2_FILES_OK count=8 output");

    // Multiple buffered events sharing one drain step proves BUFFER_EVENTS ran.
    let shared_drain_step = events_by_step.values().any(|evs| {
        evs.iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    falsim_trace::EventKind::Open { .. }
                        | falsim_trace::EventKind::Close { .. }
                        | falsim_trace::EventKind::Rename { .. }
                        | falsim_trace::EventKind::Unlink { .. }
                        | falsim_trace::EventKind::Fork { .. }
                        | falsim_trace::EventKind::Exit { .. }
                )
            })
            .count()
            >= 2
    });
    assert!(
        shared_drain_step,
        "expected >=2 buffered events sharing a drain step (proving TRACE_FLAG_BUFFER_EVENTS active)"
    );
    // EXEC must stay unbuffered: never followed by another event on the same step.
    for (step, evs) in &events_by_step {
        if let Some(pos) = evs
            .iter()
            .position(|e| matches!(e.kind, falsim_trace::EventKind::Exec { .. }))
        {
            assert_eq!(
                pos,
                evs.len() - 1,
                "Exec at step {step} must be the direct (last) event on its step"
            );
        }
    }

    // Verify all Wave 2 trace_flags were actually negotiated in falsim_shared
    // by inspecting n0's cluster keyframe chain in `run_a.dir/falsim.sqlite`.
    let mut db = falsim_core::session_db::SessionDb::open_readonly(
        &falsim_core::session_db::cluster_db_path(&run_a.dir),
    )
    .expect("open cluster db");
    let kf_rows = db
        .load_snapshots_by_kind(
            falsim_core::session_db::SNAPSHOT_KIND_KEYFRAME,
            Some(run_a.manifest.id.as_str()),
        )
        .expect("load keyframes");
    assert!(!kf_rows.is_empty(), "expected at least one cluster keyframe");
    let mut chain = Vec::new();
    for row in &kf_rows {
        let ckf = falsim_core::cluster::decode_keyframe(&row.payload).expect("decode keyframe");
        if let Some(kf) = ckf.nodes.into_iter().next().and_then(|n| n.keyframe) {
            chain.push(kf);
        }
    }
    let shared_gpa = chain
        .last()
        .and_then(falsim_vmm::snapshot::Keyframe::shared_gpa)
        .expect("post-setup keyframe has shared_gpa");
    let ram_pages = (n0_run.manifest.spec.mem_mib as usize) * 256;
    let mem = falsim_core::keyframes::Memory::of(&chain, ram_pages).expect("reconstruct memory");
    let page_idx = ((shared_gpa - falsim_vmm::layout::RAM_BASE)
        / (falsim_vmm::layout::PAGE_SIZE as u64)) as u32;
    let page_off = ((shared_gpa - falsim_vmm::layout::RAM_BASE)
        % (falsim_vmm::layout::PAGE_SIZE as u64)) as usize;
    let mut page_bytes = vec![0u8; falsim_vmm::layout::PAGE_SIZE];
    let hash = mem.hash_of(page_idx);
    if hash != falsim_vmm::snapshot::ZERO_PAGE {
        let store = falsim_store::Store::open(
            &falsim_core::session_db::cluster_chunks_dir(&run_a.dir),
        )
        .expect("open local cluster chunks store");
        store.get(&hash, &mut page_bytes).expect("read shared page");
    }
    let flags_at = page_off + (falsim_vmm::pv::SHARED_TRACE_FLAGS as usize);
    let negotiated = u32::from_le_bytes(page_bytes[flags_at..flags_at + 4].try_into().unwrap());
    let expected_flags = falsim_vmm::pv::TRACE_FLAG_BUFFER_SWITCH
        | falsim_vmm::pv::TRACE_FLAG_FAST_VIRTIO
        | falsim_vmm::pv::TRACE_FLAG_SHARED_TIMER
        | falsim_vmm::pv::TRACE_FLAG_BUFFER_EVENTS;
    assert_eq!(
        negotiated & expected_flags,
        expected_flags,
        "expected all Wave 2 flags negotiated in falsim_shared.trace_flags, got {negotiated:#x}"
    );

    // Critical-path graph must still resolve init's start/exit marks cleanly
    // even when buffered events share a step with direct marks.
    let trace = n0_run.trace().expect("decode n0 trace");
    let end_ns = trace
        .switches
        .last()
        .map(|s| s.ns)
        .into_iter()
        .chain(trace.events.last().map(|e| e.ns))
        .max()
        .unwrap_or(0);
    falsim_trace::critical::Graph::new(trace, end_ns)
        .expect("build critical-path graph on Wave 2 trace");

    let rep = run_a
        .replay(&tmp_a.home, CompareMachine::Every)
        .expect("replay wave2 run");
    assert!(rep.identical, "wave2 replay diverged: {rep:?}");
}

#[test]
fn replace_node_wipes_disk_fast_and_cold_rewinds_and_replays_bit_for_bit() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let srv_script = include_str!("fixtures/replace_node_srv.sh");
    let drv_script = include_str!("fixtures/replace_node_drv.sh");

    let build_spec = || {
        let mut srv = node_spec("srv", "10.0.0.1", "service", srv_script, 0, 0);
        srv.disk_mib = Some(32);
        srv.disk_mount = Some("/data".into());
        let drv = node_spec("drv", "10.0.0.2", "driver", drv_script, 0, 0);
        ClusterSpecFile {
            name: "replace-node-e2e".into(),
            mem_mib: Some(128),
            cores: Some(1),
            stop_when: Some("driver".into()),
            max_virtual_ms: Some(8_000),
            slice_us: None,
            sched_fuzz_ppm: 0,
            packages: Vec::new(),
            network: NetworkSpecFile {
                subnet: Some("10.0.0.0/24".into()),
                latency_ms: Some(1),
                latency_us: None,
                jitter_ms: None,
                jitter_us: None,
                drop_ppm: Some(0),
                duplicate_ppm: Some(0),
                links: Vec::new(),
            },
            faults: vec![
                // Ordinary crash + restart preserves /data/sentinel (incarnation stays 0).
                FaultSpecFile {
                    after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                    at_ms: 250,
                    kind: "crash".into(),
                    groups: Vec::new(),
                    blocked: Vec::new(),
                    node: Some("srv".into()),
                    until_ms: None,
                    io_error_ppm: None,
                },
                FaultSpecFile {
                    after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                    at_ms: 450,
                    kind: "restart".into(),
                    groups: Vec::new(),
                    blocked: Vec::new(),
                    node: Some("srv".into()),
                    until_ms: None,
                    io_error_ppm: None,
                },
                // ReplaceNode on running srv wipes /data and bumps incarnation to 1.
                FaultSpecFile {
                    after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                    at_ms: 950,
                    kind: "replace_node".into(),
                    groups: Vec::new(),
                    blocked: Vec::new(),
                    node: Some("srv".into()),
                    until_ms: None,
                    io_error_ppm: None,
                },
                // Crash srv then ReplaceNode on crashed srv wipes /data again (incarnation 2).
                FaultSpecFile {
                    after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                    at_ms: 1_550,
                    kind: "crash".into(),
                    groups: Vec::new(),
                    blocked: Vec::new(),
                    node: Some("srv".into()),
                    until_ms: None,
                    io_error_ppm: None,
                },
                FaultSpecFile {
                    after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                    at_ms: 1_750,
                    kind: "replace_node".into(),
                    groups: Vec::new(),
                    blocked: Vec::new(),
                    node: Some("srv".into()),
                    until_ms: None,
                    io_error_ppm: None,
                },
            ],
            nemesis: None,
            corpus_in: None,
            corpus_out: None,
            trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
            nodes: vec![srv, drv],
        }
    };

    let parse_field = |line: &str, key: &str| -> String {
        line.split_whitespace()
            .find_map(|tok| tok.strip_prefix(key))
            .unwrap_or_else(|| panic!("missing {key} in {line:?}"))
            .to_string()
    };

    for fast_restart in [true, false] {
        let tmp = TempHome::new(if fast_restart { "replace-fast" } else { "replace-cold" });
        let spec = build_spec();
        let spec_src = serde_json::to_string(&spec).expect("serialize spec");
        let opts = ClusterRunOptions {
            seed: 91,
            schedule: 0,
            epoch: Some(1_700_000_000),
            cpu,
            clock: ClockSource::Exits,
            keyframes: Keyframes::Take,
            fast_restart: Some(fast_restart),
            ..ClusterRunOptions::default()
        };
        let prep = prepare_cluster(
            &tmp.home,
            &guest,
            &spec,
            PathBuf::from(".").as_path(),
            &spec_src,
            &opts,
        )
        .expect("prepare replace_node cluster");
        let recorded = ClusterRun::record(&tmp.home, &prep, Keyframes::Take, false, None)
            .expect("record replace_node run");
        let replayed = recorded
            .replay(&tmp.home, CompareMachine::Every)
            .expect("replay replace_node run");
        assert!(
            replayed.identical,
            "replace_node replay (fast_restart={fast_restart}) diverged: {replayed:?}"
        );

        let outcome = recorded.manifest.outcome.as_ref().expect("outcome");
        assert_eq!(outcome.replacements, 2, "expected 2 replacements");
        let srv_res = outcome.nodes.iter().find(|n| n.name == "srv").expect("srv result");
        assert_eq!(srv_res.incarnation, 2, "srv final incarnation must be 2");
        assert_eq!(srv_res.boot_count, 4, "srv boot_count must be 4");

        let net_evs = recorded.net_events().expect("net events");
        let replace_evs: Vec<(u32, u32)> = net_evs
            .iter()
            .filter_map(|e| match *e {
                NetEvent::NodeReplace {
                    node: 0,
                    boot_count,
                    incarnation,
                    ..
                } => Some((boot_count, incarnation)),
                _ => None,
            })
            .collect();
        assert_eq!(replace_evs, vec![(3, 1), (4, 2)]);

        let srv_stdout = node_stdout_text(&recorded, "srv");
        let drv_stdout = node_stdout_text(&recorded, "drv");
        let boots: Vec<&str> = srv_stdout
            .lines()
            .filter(|l| l.starts_with("REP_BOOT "))
            .collect();
        assert_eq!(
            boots.len(),
            4,
            "fast_restart={fast_restart}: expected 4 boots, got:\n{srv_stdout}"
        );
        // Boot 1: initial empty disk, incarnation 0.
        assert_eq!(parse_field(boots[0], "n="), "1");
        assert_eq!(parse_field(boots[0], "sentinel="), "absent");
        assert_eq!(parse_field(boots[0], "env_inc="), "0");
        assert_eq!(parse_field(boots[0], "cov_inc="), "0");
        assert_eq!(parse_field(boots[0], "has_meta_inc="), "0");
        // Boot 2: ordinary restart preserves /data/sentinel and keeps incarnation 0.
        assert_eq!(parse_field(boots[1], "n="), "2");
        assert_eq!(parse_field(boots[1], "sentinel="), "inc-0-boot-1");
        assert_eq!(parse_field(boots[1], "env_inc="), "0");
        assert_eq!(parse_field(boots[1], "cov_inc="), "0");
        assert_eq!(parse_field(boots[1], "has_meta_inc="), "0");
        // Boot 3: ReplaceNode on running srv wipes /data/sentinel, inc=1.
        assert_eq!(parse_field(boots[2], "n="), "1");
        assert_eq!(parse_field(boots[2], "sentinel="), "absent");
        assert_eq!(parse_field(boots[2], "env_inc="), "1");
        assert_eq!(parse_field(boots[2], "cov_inc="), "1");
        assert_eq!(parse_field(boots[2], "has_meta_inc="), "1");
        // Boot 4: ReplaceNode on crashed srv wipes /data/sentinel again, inc=2.
        assert_eq!(parse_field(boots[3], "n="), "1");
        assert_eq!(parse_field(boots[3], "sentinel="), "absent");
        assert_eq!(parse_field(boots[3], "env_inc="), "2");
        assert_eq!(parse_field(boots[3], "cov_inc="), "2");
        assert_eq!(parse_field(boots[3], "has_meta_inc="), "1");

        assert!(
            drv_stdout.contains("DRV_R1=srv-inc0-b1-prev:absent")
                && drv_stdout.contains("DRV_R2=srv-inc0-b2-prev:inc-0-boot-1")
                && drv_stdout.contains("DRV_R3=srv-inc1-b1-prev:absent")
                && drv_stdout.contains("DRV_R4=srv-inc2-b1-prev:absent"),
            "fast_restart={fast_restart}: driver TCP responses mismatch:\n{drv_stdout}"
        );
    }

    // Interactive session: ReplaceNode + rewind past ReplaceNode restores pre-wipe disk
    // and incarnation, and v15 save_snapshot/restore_snapshot preserves incarnation.
    let tmp_sess = TempHome::new("replace-session-rewind");
    let mut srv = node_spec("srv", "10.0.0.1", "service", srv_script, 0, 0);
    srv.disk_mib = Some(32);
    srv.disk_mount = Some("/data".into());
    let sess_spec = ClusterSpecFile {
        name: "replace-session".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(8_000),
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
        nodes: vec![srv],
    };
    let opts = ClusterRunOptions {
        seed: 55,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        fast_restart: Some(true),
        ..ClusterRunOptions::default()
    };
    let mut session = ClusterSession::start(
        tmp_sess.home.clone(),
        &guest,
        &sess_spec,
        PathBuf::from(".").as_path(),
        &opts,
    )
    .expect("start replace session");

    let _ = session
        .advance(Some(250_000_000), None, None)
        .expect("advance past boot 1");
    let status0 = session.status().expect("status 0");
    assert_eq!(status0.nodes[0].incarnation, 0);
    let (cp_before_replace, _, _) = session
        .checkpoint(Some("before-replace".into()))
        .expect("checkpoint before replace");

    let (boot_after, inc_after) = session.replace_node("srv").expect("replace_node");
    assert_eq!((boot_after, inc_after), (2, 1));
    assert_eq!(session.status().expect("status 1").nodes[0].incarnation, 1);
    let _ = session
        .advance(Some(250_000_000), None, None)
        .expect("advance after replace");
    let (after_lines, _) = session
        .logs("srv", falsim_core::cluster_session::LogStream::Output, 0)
        .expect("stdout after replace");
    let after_replace_out = after_lines.join("\n");
    let rep_boot_line = after_replace_out
        .lines()
        .rfind(|l| l.starts_with("REP_BOOT "))
        .expect("post-replace boot line");
    assert_eq!(parse_field(rep_boot_line, "sentinel="), "absent");
    assert_eq!(parse_field(rep_boot_line, "env_inc="), "1");

    // Save v15 snapshot at incarnation 1 and verify start_from_snapshot preserves
    // both node incarnation AND cumulative cluster replacements count (#8300).
    let snap_path = tmp_sess.dir.join("after-replace.rwcsnap");
    session
        .save_snapshot(None, &snap_path)
        .expect("save v15 snapshot");
    let mut restored_sess = ClusterSession::start_from_snapshot(
        tmp_sess.home.clone(),
        &snap_path,
        None,
        Keyframes::Take,
        false,
    )
    .expect("restore v15 snapshot");
    assert_eq!(
        restored_sess.status().expect("restored status").nodes[0].incarnation,
        1,
        "restored v15 snapshot must preserve node incarnation"
    );
    let snap_run = restored_sess
        .finish(Some(true), None)
        .expect("finish restored v15 snapshot");
    assert_eq!(
        snap_run.manifest.outcome.as_ref().expect("snap outcome").replacements,
        1,
        "restored v15 snapshot must preserve cumulative cluster replacements"
    );

    // Rewind back past ReplaceNode: incarnation returns to 0 and ordinary restart
    // observes the pre-replacement /data/sentinel!
    let _ = session
        .rewind(&cp_before_replace, None)
        .expect("rewind before replace");
    assert_eq!(session.status().expect("status rewound").nodes[0].incarnation, 0);
    session.crash("srv").expect("crash after rewind");
    session.restart("srv").expect("restart after rewind");
    let _ = session
        .advance(Some(250_000_000), None, None)
        .expect("advance after rewind+restart");
    let (rewound_lines, _) = session
        .logs("srv", falsim_core::cluster_session::LogStream::Output, 0)
        .expect("stdout after rewind");
    let rewound_out = rewound_lines.join("\n");
    let rewound_boot = rewound_out
        .lines()
        .rfind(|l| l.starts_with("REP_BOOT "))
        .expect("rewound boot line");
    assert_eq!(
        parse_field(rewound_boot, "sentinel="),
        "inc-0-boot-1",
        "rewinding past ReplaceNode must restore pre-replacement /data/sentinel: {rewound_out}"
    );
    assert_eq!(parse_field(rewound_boot, "env_inc="), "0");

    // Rewind with an immediate BranchConfig ReplaceNode must keep fresh trace
    // encoders and replay bit-for-bit under CompareMachine::Every (#8298).
    let imm_branch = falsim_vmm::cluster::BranchConfig {
        seed: 999,
        schedule: 3,
        fault_window: 0..u64::MAX,
        faults: vec![falsim_vmm::net::FaultKind::ReplaceNode { node: 0 }],
        ..falsim_vmm::cluster::BranchConfig::default()
    };
    let _ = session
        .rewind(&cp_before_replace, Some(&imm_branch))
        .expect("rewind with immediate ReplaceNode");
    assert_eq!(session.status().expect("status imm").nodes[0].incarnation, 1);
    let _ = session
        .advance(Some(250_000_000), None, None)
        .expect("advance after immediate branch ReplaceNode");
    let imm_run = session
        .finish(Some(true), None)
        .expect("finish immediate branch ReplaceNode");
    let imm_replayed = imm_run
        .replay(&tmp_sess.home, CompareMachine::Every)
        .expect("replay immediate branch ReplaceNode");
    assert!(
        imm_replayed.identical,
        "immediate branch ReplaceNode replay diverged: {imm_replayed:?}"
    );

    // Regression test (#8301): replacing a completed node in a stop_when=all
    // session must fire its recorded pinned ReplaceNode during standalone replay.
    let tmp_done = TempHome::new("replace-after-exit");
    let done_node = node_spec(
        "n0",
        "10.0.0.1",
        "service",
        "echo EXIT_BOOT inc=${FALSIM_NODE_INCARNATION:-unset}",
        0,
        0,
    );
    let done_spec = ClusterSpecFile {
        name: "replace-after-exit".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(4_000),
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
        nodes: vec![done_node],
    };
    let mut done_sess = ClusterSession::start(
        tmp_done.home.clone(),
        &guest,
        &done_spec,
        PathBuf::from(".").as_path(),
        &opts,
    )
    .expect("start replace-after-exit session");
    let _ = done_sess.advance(None, None, None).expect("run boot 1 to exit");
    let (b2, i1) = done_sess.replace_node("n0").expect("replace exited node");
    assert_eq!((b2, i1), (2, 1));
    let _ = done_sess.advance(None, None, None).expect("run boot 2 to exit");
    let done_run = done_sess.finish(None, None).expect("finish replace-after-exit");
    let done_replayed = done_run
        .replay(&tmp_done.home, CompareMachine::Every)
        .expect("replay replace-after-exit");
    assert!(
        done_replayed.identical,
        "replace-after-exit replay diverged: {done_replayed:?}"
    );
    assert!(
        done_run
            .net_events()
            .expect("done net events")
            .iter()
            .any(|e| matches!(e, NetEvent::NodeReplace { node: 0, boot_count: 2, incarnation: 1, .. }))
    );

    // Regression test (#8297, #8327): if cold ReplaceNode fails mid-boot on
    // EITHER a live running node OR a crashed node (e.g. kernel missing), the
    // live VM and disk wipe are rolled back so the running VM keeps working
    // and a subsequent ordinary restart still sees the pre-failure /data/sentinel.
    let tmp_fail = TempHome::new("replace-fail-rollback");
    let kernel_copy = tmp_fail.dir.join("kernel-ephemeral");
    fs::copy(&guest.kernel, &kernel_copy).expect("copy kernel");
    let ephemeral_guest = Guest {
        kernel: kernel_copy.clone(),
        initrd: guest.initrd.clone(),
        kernel_debug: None,
    };
    let mut cold_opts = opts.clone();
    cold_opts.fast_restart = Some(false);
    let mut fail_sess = ClusterSession::start(
        tmp_fail.home.clone(),
        &ephemeral_guest,
        &sess_spec,
        PathBuf::from(".").as_path(),
        &cold_opts,
    )
    .expect("start fail-rollback session");
    let _ = fail_sess
        .advance(Some(250_000_000), None, None)
        .expect("advance boot 1");

    // 1. Live node failure: kernel removed while srv is RUNNING (#8327).
    fs::remove_file(&kernel_copy).expect("remove kernel to force live ReplaceNode boot error");
    assert!(
        fail_sess.replace_node("srv").is_err(),
        "live ReplaceNode must fail when kernel cannot be loaded"
    );
    let live_st = fail_sess.status().expect("status after failed live replace");
    assert_eq!(live_st.nodes[0].incarnation, 0);
    assert!(!live_st.nodes[0].crashed, "live node must remain running after failed ReplaceNode");
    // Live VM must still advance cleanly after rollback.
    let _ = fail_sess
        .advance(Some(50_000_000), None, None)
        .expect("advance live node after failed ReplaceNode");
    fs::copy(&guest.kernel, &kernel_copy).expect("restore kernel");

    // 2. Crashed node failure: disk wipe rolled back so ordinary restart keeps /data/sentinel.
    fail_sess.crash("srv").expect("crash srv");
    fs::remove_file(&kernel_copy).expect("remove kernel to force crashed ReplaceNode boot error");
    assert!(
        fail_sess.replace_node("srv").is_err(),
        "crashed ReplaceNode must fail when kernel cannot be loaded"
    );
    assert_eq!(
        fail_sess.status().expect("status after failed replace").nodes[0].incarnation,
        0
    );
    fs::copy(&guest.kernel, &kernel_copy).expect("restore kernel");
    fail_sess.restart("srv").expect("ordinary restart after failed ReplaceNode");
    let _ = fail_sess
        .advance(Some(250_000_000), None, None)
        .expect("advance after rollback restart");
    let (rb_lines, _) = fail_sess
        .logs("srv", falsim_core::cluster_session::LogStream::Output, 0)
        .expect("logs after rollback restart");
    let rb_boot = rb_lines
        .join("\n")
        .lines()
        .rfind(|l| l.starts_with("REP_BOOT "))
        .expect("rollback boot line")
        .to_string();
    assert_eq!(
        parse_field(&rb_boot, "sentinel="),
        "inc-0-boot-1",
        "failed ReplaceNode must roll back disk wipe so ordinary restart keeps /data/sentinel: {rb_lines:?}"
    );
    assert_eq!(parse_field(&rb_boot, "env_inc="), "0");

    // Regression test (#8328): repeated live fast replacements without external
    // checkpoints must reclaim outgoing template VMs instead of leaking one
    // parked VM per replacement.
    let tmp_retain = TempHome::new("replace-fast-no-vm-leak");
    let mut retain_spec = done_spec.clone();
    retain_spec.name = "replace-fast-retain".into();
    retain_spec.nodes[0].command = vec!["/bin/sh".into(), "-c".into(), "sleep 5".into()];
    let retain_src = serde_json::to_string(&retain_spec).expect("serialize retain spec");
    let mut retain_prep = prepare_cluster(
        &tmp_retain.home,
        &guest,
        &retain_spec,
        PathBuf::from(".").as_path(),
        &retain_src,
        &opts,
    )
    .expect("prepare retain cluster");
    retain_prep.cluster_config.parallel = false;
    let mut retain_cl =
        Cluster::boot(retain_prep.cluster_config, DirtyLog::On).expect("boot retain cluster");
    let mut retain_obs = CaptureObserver {
        records: vec![Vec::new()],
        net: Vec::new(),
    };
    let _ = retain_cl
        .run(&mut retain_obs, Some(40_000_000), None)
        .expect("warm retain cluster");
    for expected_inc in 1..=3u32 {
        retain_cl
            .apply_fault_now(
                &falsim_vmm::net::FaultKind::ReplaceNode { node: 0 },
                &mut retain_obs,
            )
            .expect("live fast ReplaceNode");
        assert_eq!(retain_cl.node_incarnation(0), expected_inc);
        assert_eq!(
            retain_cl.local_parked_vm_count(),
            0,
            "live fast replacement {expected_inc} must not leak outgoing template VMs into parked_machines"
        );
        let _ = retain_cl
            .run(&mut retain_obs, Some(20_000_000), None)
            .expect("advance after live fast ReplaceNode");
    }

    // Regression test (#8332): failed branch_in_place rollback on a crashed
    // local node preserves the prior switch replacement count.
    let tmp_br = TempHome::new("replace-branch-rollback-count");
    let br_kernel = tmp_br.dir.join("kernel-ephemeral");
    fs::copy(&guest.kernel, &br_kernel).expect("copy branch kernel");
    let br_guest = Guest {
        kernel: br_kernel.clone(),
        initrd: guest.initrd.clone(),
        kernel_debug: None,
    };
    let mut br_prep = prepare_cluster(
        &tmp_br.home,
        &br_guest,
        &retain_spec,
        PathBuf::from(".").as_path(),
        &retain_src,
        &cold_opts,
    )
    .expect("prepare branch rollback cluster");
    br_prep.cluster_config.parallel = false;
    let mut br_cl =
        Cluster::boot(br_prep.cluster_config, DirtyLog::On).expect("boot branch rollback cluster");
    let mut br_obs = CaptureObserver {
        records: vec![Vec::new()],
        net: Vec::new(),
    };
    br_cl
        .apply_fault_now(
            &falsim_vmm::net::FaultKind::ReplaceNode { node: 0 },
            &mut br_obs,
        )
        .expect("initial ReplaceNode");
    br_cl
        .apply_fault_now(&falsim_vmm::net::FaultKind::Crash { node: 0 }, &mut br_obs)
        .expect("crash replaced node");
    assert_eq!(
        br_cl
            .current_outcome(ClusterStop::Completed)
            .replacements,
        1
    );
    fs::remove_file(&br_kernel).expect("remove kernel for branch rollback");
    let mut bad_branch = falsim_vmm::cluster::BranchConfig::default();
    bad_branch.faults.push(falsim_vmm::net::FaultKind::ReplaceNode { node: 0 });
    assert!(
        br_cl.branch_in_place(&bad_branch).is_err(),
        "branch_in_place with missing kernel must fail"
    );
    assert_eq!(
        br_cl
            .current_outcome(ClusterStop::Completed)
            .replacements,
        1,
        "failed branch_in_place rollback must preserve prior replacement count"
    );
    assert_eq!(br_cl.node_incarnation(0), 1);

    // Regression test (#8341): retrying a mixed timed batch where a scripted
    // Partition commits before a nemesis ReplaceNode fails (missing kernel)
    // must commit a single coordinator step so CompareMachine::Every replay
    // matches bit-for-bit.
    let tmp_retry = TempHome::new("replace-mixed-batch-retry-replay");
    let retry_kernel = tmp_retry.dir.join("kernel-ephemeral");
    fs::copy(&guest.kernel, &retry_kernel).expect("copy retry kernel");
    let retry_guest = Guest {
        kernel: retry_kernel.clone(),
        initrd: guest.initrd.clone(),
        kernel_debug: None,
    };
    let retry_spec = ClusterSpecFile {
        name: "replace-mixed-retry".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(4_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            ..NetworkSpecFile::default()
        },
        faults: vec![FaultSpecFile {
            after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
            at_ms: 80,
            kind: "partition".into(),
            groups: vec![vec!["n0".into()], vec!["n1".into()]],
            blocked: Vec::new(),
            node: None,
            until_ms: None,
            io_error_ppm: None,
        }],
        nemesis: Some(falsim_trace::cluster::NemesisSpecFile {
            tick_ms: 80,
            partition_prob_ppm: 0,
            asymmetric_partition_prob_ppm: 0,
            heal_prob_ppm: 0,
            crash_prob_ppm: 0,
            restart_prob_ppm: 0,
            replace_prob_ppm: 1_000_000,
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
            protect_nodes: Vec::new(),
        }),
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![
            node_spec("n0", "10.0.0.1", "service", "sleep 2", 0, 0),
            node_spec("n1", "10.0.0.2", "service", "sleep 2", 0, 0),
        ],
    };
    let mut retry_opts = cold_opts.clone();
    retry_opts.nemesis_enabled = true;
    let mut retry_sess = ClusterSession::start(
        tmp_retry.home.clone(),
        &retry_guest,
        &retry_spec,
        PathBuf::from(".").as_path(),
        &retry_opts,
    )
    .expect("start mixed-batch retry session");
    let _ = retry_sess
        .advance(Some(40_000_000), None, None)
        .expect("advance before 80ms batch");
    fs::remove_file(&retry_kernel).expect("remove kernel before 80ms batch");
    assert!(
        retry_sess.advance(Some(80_000_000), None, None).is_err(),
        "80ms mixed Partition + nemesis ReplaceNode batch must fail without kernel"
    );
    fs::copy(&guest.kernel, &retry_kernel).expect("restore kernel for retry");
    let _ = retry_sess
        .advance(Some(120_000_000), None, None)
        .expect("retry advance after restoring kernel");
    let retry_run = retry_sess.finish(None, None).expect("finish retried run");
    let retry_replayed = retry_run
        .replay(&tmp_retry.home, CompareMachine::Every)
        .expect("replay retried mixed-batch run");
    assert!(
        retry_replayed.identical,
        "retried mixed-batch run must replay bit-for-bit: {retry_replayed:?}"
    );
    let retry_net = retry_run.net_events().expect("retry net events");
    assert!(retry_net.iter().any(|e| matches!(e, NetEvent::Partition { ns: 80_000_000, .. })));
    assert!(retry_net.iter().any(|e| matches!(e, NetEvent::NodeReplace { ns: 80_000_000, .. })));
}

/// Verifies first-class heterogeneous / mixed-version per-node rootfs clusters:
/// - `host-a` boots build `v1` rootfs and `host-b` boots build `v2` rootfs (as
///   distinct `.erofs` images when `mkfs.erofs` is installed, else distinct dirs).
/// - Fast pre-mount restart (`RestartTemplate`) and `ReplaceNode` keep each
///   node's rootfs isolated (never sharing templates across nodes).
/// - `ClusterRun::record` + `replay(CompareMachine::Every)` matches bit-for-bit.
/// - `explore_cluster_spec` with `sites_from: [v1_bin, v2_bin]` reaches probes,
///   max-probes, BUGGIFY sites, and SanCov edges cleanly across both builds.
#[test]
fn heterogeneous_mixed_version_rootfs_cluster_restarts_explores_and_replays() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let has_clang = std::process::Command::new(&clang)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let cc = if has_clang {
        clang.clone()
    } else {
        std::env::var("CC").unwrap_or_else(|_| "cc".into())
    };
    if !std::process::Command::new(&cc)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        eprintln!("skipped: no C compiler ({cc}) available");
        return;
    }

    let tmp = TempHome::new("mixed-version-rootfs");
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let sdk = repo.join("sdk/c");
    let src = repo.join("crates/falsim-core/tests/guest/mixed_rootfs_node.c");
    let has_erofs = std::process::Command::new("mkfs.erofs")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    let build_root = |ver: u32| -> (PathBuf, PathBuf) {
        let root_dir = tmp.dir.join(format!("root-v{ver}"));
        fs::create_dir_all(root_dir.join("etc")).expect("mkdir etc");
        fs::write(root_dir.join("etc/node-version"), format!("rootfs-v{ver}\n"))
            .expect("write version file");
        let bin = root_dir.join("mixed_node");
        let mut cmd = std::process::Command::new(&cc);
        cmd.args(["-static", "-O2", "-o"])
            .arg(&bin)
            .arg(format!("-DMIXED_NODE_VER={ver}"))
            .arg("-I")
            .arg(&sdk)
            .arg(&src);
        if has_clang {
            cmd.args([
                "-fsanitize-coverage=inline-8bit-counters,pc-table",
                "-fno-sanitize-link-runtime",
            ])
            .arg(format!("-Wl,-T,{}", sdk.join("falsim-cov.ld").display()))
            .arg(sdk.join("falsim-cov.c"));
        }
        let st = cmd.status().expect("compile mixed_rootfs_node.c");
        assert!(st.success(), "failed to compile mixed_rootfs_node v{ver}");

        if has_erofs {
            let img = tmp.dir.join(format!("root-v{ver}.erofs"));
            let st = std::process::Command::new("mkfs.erofs")
                .args(["-T", "0", "-U", "00000000-0000-0000-0000-000000000000"])
                .arg(&img)
                .arg(&root_dir)
                .status()
                .expect("run mkfs.erofs");
            assert!(st.success(), "mkfs.erofs failed for v{ver}");
            (img, bin)
        } else {
            (root_dir, bin)
        }
    };

    let (root_v1, bin_v1) = build_root(1);
    let (root_v2, bin_v2) = build_root(2);

    let make_node = |name: &str, ip: &str, root: &PathBuf, loops: &str| {
        let mut n = node_spec(name, ip, "service", "", 0, 0);
        n.root = Some(root.clone());
        n.command = vec!["/mixed_node".into(), loops.into()];
        n.disk_mib = Some(16);
        n.disk_mount = Some("/data".into());
        n
    };

    // 1. Record + replay with per-node fast_restart + ReplaceNode across heterogeneous roots.
    let spec = ClusterSpecFile {
        name: "mixed-version-replay".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(4_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile {
            subnet: Some("10.0.0.0/24".into()),
            latency_ms: Some(1),
            ..NetworkSpecFile::default()
        },
        faults: vec![
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 80,
                kind: "crash".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("host-a".into()),
                until_ms: None,
                io_error_ppm: None,
            },
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 140,
                kind: "restart".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("host-a".into()),
                until_ms: None,
                io_error_ppm: None,
            },
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 160,
                kind: "replace_node".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("host-b".into()),
                until_ms: None,
                io_error_ppm: None,
            },
        ],
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![
            make_node("host-a", "10.0.0.1", &root_v1, "6"),
            make_node("host-b", "10.0.0.2", &root_v2, "6"),
        ],
    };
    let spec_src = serde_json::to_string(&spec).expect("serialize mixed spec");
    let opts = ClusterRunOptions {
        seed: 123,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        fast_restart: Some(true),
        ..ClusterRunOptions::default()
    };
    let prep = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &spec_src,
        &opts,
    )
    .expect("prepare mixed cluster");
    let recorded = ClusterRun::record(&tmp.home, &prep, Keyframes::Take, false, None)
        .expect("record mixed cluster");
    let replayed = recorded
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay mixed cluster");
    assert!(
        replayed.identical,
        "mixed-version cluster replay diverged: {replayed:?}"
    );

    // Regression test (#8334): flipping only the outer manifest `root_blk` bit
    // must be rejected by public `ClusterRun::replay` (parity with GC/prune).
    let mut bad_root_run = recorded.clone();
    bad_root_run.manifest.nodes[0].root_blk = !bad_root_run.manifest.nodes[0].spec.job.root_blk;
    assert!(
        bad_root_run.replay(&tmp.home, CompareMachine::Never).is_err(),
        "ClusterRun::replay must reject mismatched manifest root_blk"
    );

    let out_a = node_stdout_text(&recorded, "host-a");
    let out_b = node_stdout_text(&recorded, "host-b");
    let a_boots: Vec<&str> = out_a
        .lines()
        .filter(|l| l.starts_with("MIXED_BOOT "))
        .collect();
    let b_boots: Vec<&str> = out_b
        .lines()
        .filter(|l| l.starts_with("MIXED_BOOT "))
        .collect();
    assert_eq!(a_boots.len(), 2, "host-a expected 2 boots:\n{out_a}");
    assert!(
        a_boots.iter().all(|l| *l == "MIXED_BOOT bin=v1 rootfs=rootfs-v1 inc=0"),
        "host-a must stay on v1 rootfs across fast restart: {a_boots:?}"
    );
    assert_eq!(b_boots.len(), 2, "host-b expected 2 boots:\n{out_b}");
    assert_eq!(b_boots[0], "MIXED_BOOT bin=v2 rootfs=rootfs-v2 inc=0");
    assert_eq!(b_boots[1], "MIXED_BOOT bin=v2 rootfs=rootfs-v2 inc=1");

    // 2. Per-node SanCov, probes, max_probes, BUGGIFY, sites_in_elf, and warm
    //    checkpoint/rewind branching across both heterogeneous rootfs builds.
    let sites_v1 = falsim_core::coverage::sites_in_elf(&fs::read(&bin_v1).expect("read v1"))
        .expect("sites_in_elf v1");
    let sites_v2 = falsim_core::coverage::sites_in_elf(&fs::read(&bin_v2).expect("read v2"))
        .expect("sites_in_elf v2");
    assert!(sites_v1.iter().any(|(k, n)| (*k & 1) != 0 && n == "mixed.v1_only"));
    assert!(sites_v1.iter().any(|(k, n)| (*k & 4) != 0 && n == "mixed.v1_max"));
    assert!(sites_v2.iter().any(|(k, n)| (*k & 1) != 0 && n == "mixed.v2_only"));
    assert!(sites_v2.iter().any(|(k, n)| (*k & 4) != 0 && n == "mixed.v2_max"));

    let explore_spec = ClusterSpecFile {
        name: "mixed-version-explore".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("all".into()),
        max_virtual_ms: Some(1_500),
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
            make_node("host-a", "10.0.0.1", &root_v1, "4"),
            make_node("host-b", "10.0.0.2", &root_v2, "4"),
        ],
    };
    let explore_src = serde_json::to_string(&explore_spec).expect("serialize explore spec");
    let explore_prep = prepare_cluster(
        &tmp.home,
        &guest,
        &explore_spec,
        PathBuf::from(".").as_path(),
        &explore_src,
        &opts,
    )
    .expect("prepare mixed explore cluster");
    let mut cl = Cluster::boot(explore_prep.cluster_config.clone(), DirtyLog::On)
        .expect("boot mixed explore cluster");
    let mut warm_obs = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = cl
        .run(&mut warm_obs, Some(40_000_000), None)
        .expect("warm mixed cluster");
    let warm_cp = cl.checkpoint().expect("warm checkpoint");

    // Branch 1: BUGGIFY enabled + nemesis with ReplaceNode across both builds.
    let branch_cfg = falsim_vmm::cluster::BranchConfig {
        seed: 700,
        schedule: 1,
        fault_window: 40_000_000..u64::MAX,
        buggify_enabled: true,
        nemesis: Some(falsim_vmm::net::NemesisConfig {
            tick_ns: 80_000_000,
            crash_prob_ppm: 100_000,
            restart_prob_ppm: 300_000,
            replace_prob_ppm: 250_000,
            max_crashed: 1,
            eligible_nodes: vec![0, 1],
            ..falsim_vmm::net::NemesisConfig::default()
        }),
        ..falsim_vmm::cluster::BranchConfig::default()
    };
    let mut obs_b1 = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = cl
        .rewind_with_branch(warm_cp, &branch_cfg)
        .expect("rewind branch 1");
    let _ = cl.run(&mut obs_b1, None, None).expect("run branch 1");

    let covs = cl.coverage().expect("read branch 1 coverage");
    let cov_a = covs[0].as_ref().expect("host-a coverage");
    let cov_b = covs[1].as_ref().expect("host-b coverage");
    assert!(cov_a.probes().contains_key("mixed.v1_only"), "host-a missing v1 probe: {:?}", cov_a.probes());
    assert!(cov_a.probes().contains_key("mixed.shared"));
    assert!(!cov_a.probes().contains_key("mixed.v2_only"), "host-a must not see v2 probe");
    assert!(cov_a.max_probes().get("mixed.v1_max").copied().unwrap_or(0) >= 1);

    assert!(cov_b.probes().contains_key("mixed.v2_only"), "host-b missing v2 probe: {:?}", cov_b.probes());
    assert!(cov_b.probes().contains_key("mixed.shared"));
    assert!(!cov_b.probes().contains_key("mixed.v1_only"), "host-b must not see v1 probe");
    assert!(cov_b.max_probes().get("mixed.v2_max").copied().unwrap_or(0) >= 2);

    if has_clang {
        assert_eq!(cov_a.stats.sancov_modules, 1, "host-a sancov_modules");
        assert_eq!(cov_b.stats.sancov_modules, 1, "host-b sancov_modules");
        assert!(cov_a.edges_reached() > 0, "host-a must record SanCov edges");
        assert!(
            cov_b.edges_reached() > cov_a.edges_reached(),
            "v2 binary with extra branches must record more SanCov edges than v1 even at identical /mixed_node path: v1={} v2={}",
            cov_a.edges_reached(),
            cov_b.edges_reached()
        );
    }

    // Branch 2: rewind back to warm_cp and inject explicit ReplaceNode on host-a;
    // verify host-a stays on v1 rootfs with inc=1 and host-b stays on v2 with inc=0.
    let mut branch2 = falsim_vmm::cluster::BranchConfig {
        seed: 701,
        schedule: 2,
        fault_window: 40_000_000..u64::MAX,
        buggify_enabled: false,
        ..falsim_vmm::cluster::BranchConfig::default()
    };
    branch2.delayed_faults.push((
        20_000_000,
        falsim_vmm::net::FaultKind::ReplaceNode { node: 0 },
    ));
    let _ = cl
        .rewind_with_branch(warm_cp, &branch2)
        .expect("rewind branch 2");
    assert_eq!(cl.node_incarnation(0), 0);
    assert_eq!(cl.node_incarnation(1), 0);
    let mut obs_b2 = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = cl.run(&mut obs_b2, None, None).expect("run branch 2");
    assert_eq!(cl.node_incarnation(0), 1);
    assert_eq!(cl.node_incarnation(1), 0);
}

#[test]
fn sched_fuzz_catches_hidden_concurrency_races_and_replays_bit_for_bit() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("sched-fuzz-race");
    let root_dir = tmp.dir.join("root");
    fs::create_dir_all(&root_dir).expect("create guest root");

    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let src = repo.join("crates/falsim-core/tests/guest/sched_fuzz_race.c");
    let bin = root_dir.join("sched_fuzz_race");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let output = std::process::Command::new(&cc)
        .args(["-static", "-O2", "-pthread", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .unwrap_or_else(|e| panic!("running {cc} to compile sched_fuzz_race.c: {e}"));
    assert!(
        output.status.success(),
        "{cc} failed compiling sched_fuzz_race.c:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let make_spec = |name: &str, mode: &str, sched_fuzz_ppm: u32| ClusterSpecFile {
        name: name.into(),
        mem_mib: Some(128),
        cores: Some(2),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(15_000),
        slice_us: None,
        sched_fuzz_ppm,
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
            root: Some(root_dir.clone()),
            root_hash: None,
            image: None,
            build: None,
            packages: Vec::new(),
            entrypoint: None,
            cwd: None,
            command: vec!["/sched_fuzz_race".into(), mode.into()],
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

    let collect_driver_output = |run: &ClusterRun| -> String {
        let mut out = String::new();
        let node_run = run.node_run("driver").expect("open driver node run");
        node_run
            .output_lines(None, &mut |line| {
                out.push_str(&line.text);
                out.push('\n');
            })
            .expect("read driver output");
        out
    };

    // For every mode, compare identical (mode, seed, schedule) inputs at
    // sched_fuzz_ppm=0 (must pass cleanly with exit 0) vs sched_fuzz_ppm=500000
    // (must fail specifically with exit 1 and `RACE_CAUGHT: <mode>`, never an
    // unrelated setup/syscall exit 2, and replay bit-for-bit under
    // CompareMachine::Every).
    for (idx, mode) in ["futex-postwake", "futex-order", "epoll-order", "uffd-race"]
        .into_iter()
        .enumerate()
    {
        let seed = 42 + idx as u64;
        let schedule = 1;

        // 1. Baseline (sched_fuzz_ppm == 0) with exact same (mode, seed, schedule).
        let base_home =
            Home::at(tmp.dir.join(format!("home-base-{mode}"))).expect("create baseline home");
        let base_spec = make_spec(&format!("sched-fuzz-base-{mode}"), mode, 0);
        let base_opts = ClusterRunOptions {
            seed,
            schedule,
            epoch: Some(1_700_000_000),
            cpu,
            clock: ClockSource::Exits,
            keyframes: Keyframes::Take,
            echo: false,
            wall_timeout: Some(std::time::Duration::from_secs(60)),
            ..ClusterRunOptions::default()
        };
        let base_prep = prepare_cluster(
            &base_home,
            &guest,
            &base_spec,
            &tmp.dir,
            &format!("sched-fuzz-base-{mode}.json"),
            &base_opts,
        )
        .expect("prepare baseline run");
        let base_run = ClusterRun::record(
            &base_home,
            &base_prep,
            Keyframes::Take,
            false,
            base_opts.wall_timeout,
        )
        .unwrap_or_else(|e| panic!("record baseline {mode} failed: {e:#}"));
        let base_status = base_run
            .manifest
            .outcome
            .as_ref()
            .and_then(|o| o.nodes.first())
            .and_then(|n| n.status);
        assert!(
            base_run.manifest.verdict.passed() && base_status == Some(0),
            "baseline sched_fuzz_ppm=0 for {mode} must pass with exit 0, got verdict={:?} status={:?} output={}",
            base_run.manifest.verdict,
            base_status,
            collect_driver_output(&base_run)
        );
        if idx == 0 {
            let base_rep = base_run
                .replay(&base_home, CompareMachine::Every)
                .expect("replay baseline");
            assert!(base_rep.identical, "baseline replay diverged: {base_rep:?}");
        }

        // 2. Perturbed (sched_fuzz_ppm == 500_000) with exact same (mode, seed, schedule).
        let mode_home = Home::at(tmp.dir.join(format!("home-{mode}"))).expect("create mode home");
        let spec = make_spec(&format!("sched-fuzz-{mode}"), mode, 500_000);
        let opts = ClusterRunOptions {
            seed,
            schedule,
            epoch: Some(1_700_000_000),
            cpu,
            clock: ClockSource::Exits,
            keyframes: Keyframes::Take,
            echo: false,
            wall_timeout: Some(std::time::Duration::from_secs(60)),
            ..ClusterRunOptions::default()
        };
        let prep = prepare_cluster(
            &mode_home,
            &guest,
            &spec,
            &tmp.dir,
            &format!("sched-fuzz-{mode}.json"),
            &opts,
        )
        .expect("prepare perturbed run");
        let run = ClusterRun::record(
            &mode_home,
            &prep,
            Keyframes::Take,
            false,
            opts.wall_timeout,
        )
        .unwrap_or_else(|e| panic!("record perturbed {mode} failed: {e:#}"));
        // POSIX wait status encodes normal exit code `c` as `c << 8`.
        let driver_status = run
            .manifest
            .outcome
            .as_ref()
            .and_then(|o| o.nodes.first())
            .and_then(|n| n.status);
        let driver_out = collect_driver_output(&run);
        let expected_marker = format!("RACE_CAUGHT: {mode}");
        assert!(
            !run.manifest.verdict.passed()
                && driver_status == Some(1 << 8)
                && driver_out.contains(&expected_marker),
            "expected sched_fuzz_ppm=500000 to catch {mode} with exit 1 (wait status 256) and {expected_marker:?}, \
             got verdict={:?} status={:?} output={driver_out:?}",
            run.manifest.verdict,
            driver_status,
        );
        let rep = run
            .replay(&mode_home, CompareMachine::Every)
            .unwrap_or_else(|e| panic!("replay perturbed {mode} failed: {e:#}"));
        assert!(
            rep.identical,
            "perturbed {mode} replay diverged under CompareMachine::Every: {rep:?}"
        );
        assert!(
            rep.keyframes_compared >= 1,
            "expected >= 1 keyframe compared in perturbed {mode} replay"
        );
    }

    // 3. Pre-setup branch seed preservation across rewind-without-branch AND
    //    step-0 persisted keyframe restore (no stale branch seed leak and no
    //    lost step-0 branch seed on reopen).
    let pre_spec = make_spec("sched-fuzz-presetup", "futex-postwake", 500_000);
    let pre_opts = ClusterRunOptions {
        seed: 101,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        echo: false,
        wall_timeout: Some(std::time::Duration::from_secs(60)),
        ..ClusterRunOptions::default()
    };
    let pre_home = Home::at(tmp.dir.join("home-presetup")).expect("create presetup home");
    let pre_prep = prepare_cluster(
        &pre_home,
        &guest,
        &pre_spec,
        &tmp.dir,
        "sched-fuzz-presetup.json",
        &pre_opts,
    )
    .expect("prepare presetup cluster");
    let pre_cfg = falsim_core::cluster::config_from_manifest(&pre_home, &pre_prep.manifest)
        .expect("config_from_manifest");

    // 3a. Checkpoint at step 0 (pre-PORT_SETUP) -> rewind with branch B ->
    //     rewind same checkpoint WITHOUT branch -> must match a fresh
    //     unbranched boot bit-for-bit.
    let mut ref_cluster = Cluster::boot(pre_cfg.clone(), DirtyLog::On).expect("boot ref cluster");
    let mut ref_obs = CaptureObserver {
        records: vec![Vec::new(); 1],
        net: Vec::new(),
    };
    let ref_outcome = ref_cluster
        .run(&mut ref_obs, None, None)
        .expect("run ref cluster");
    let ref_events = ref_cluster
        .total_sched_fuzz_events()
        .expect("ref sched_fuzz_events");
    let ref_ram = ref_cluster.ram_hashes().expect("ref ram hashes");

    let mut rw_cluster = Cluster::boot(pre_cfg.clone(), DirtyLog::On).expect("boot rw cluster");
    let cp0 = rw_cluster.checkpoint().expect("step-0 checkpoint");
    let branch_b = falsim_vmm::net::BranchConfig {
        seed: 9999,
        schedule: 77,
        ..falsim_vmm::net::BranchConfig::default()
    };
    rw_cluster
        .rewind_with_branch(cp0, &branch_b)
        .expect("rewind with branch B before PORT_SETUP");
    rw_cluster
        .rewind(cp0)
        .expect("rewind without branch before PORT_SETUP");
    let mut rw_obs = CaptureObserver {
        records: vec![Vec::new(); 1],
        net: Vec::new(),
    };
    let rw_outcome = rw_cluster
        .run(&mut rw_obs, None, None)
        .expect("run rewound cluster");
    let rw_events = rw_cluster
        .total_sched_fuzz_events()
        .expect("rw sched_fuzz_events");
    let rw_ram = rw_cluster.ram_hashes().expect("rw ram hashes");
    assert_eq!(
        (rw_outcome.cluster_ns, rw_outcome.cluster_step, rw_outcome.nodes[0].steps),
        (ref_outcome.cluster_ns, ref_outcome.cluster_step, ref_outcome.nodes[0].steps),
        "pre-setup rewind without branch must discard earlier branch B's seed"
    );
    assert_eq!(rw_events, ref_events, "pre-setup rewind sched_fuzz_events mismatch");
    assert_eq!(rw_ram, ref_ram, "pre-setup rewind RAM hashes diverged");

    // 3b. Step-0 branch_in_place -> save keyframe immediately (before
    //     PORT_SETUP) -> both Cluster::restore_in_place (bit-for-bit RAM and
    //     trace match) and fresh Cluster::restore preserve the staged branch
    //     seed.
    let mut br_cluster = Cluster::boot(pre_cfg.clone(), DirtyLog::On).expect("boot br cluster");
    br_cluster
        .branch_in_place(&branch_b)
        .expect("step-0 branch_in_place");
    let mut mem_pages = InMemPages::default();
    let kf0 = br_cluster
        .keyframe(&mut mem_pages, None, &[None])
        .expect("step-0 keyframe after branch_in_place");
    let mut br_obs = CaptureObserver {
        records: vec![Vec::new(); 1],
        net: Vec::new(),
    };
    let br_outcome = br_cluster
        .run(&mut br_obs, None, None)
        .expect("run uninterrupted branched cluster");
    let br_events = br_cluster
        .total_sched_fuzz_events()
        .expect("br sched_fuzz_events");

    // In-place restore onto a booted cluster (which already holds another
    // stale pre-setup seed) must overwrite it with kf0's branch seed, and
    // fresh Cluster::restore of kf0 must produce the exact same execution,
    // trace records, and final RAM hashes bit-for-bit.
    let mut rip_cluster = Cluster::boot(pre_cfg.clone(), DirtyLog::On).expect("boot rip cluster");
    let other_branch = falsim_vmm::net::BranchConfig {
        seed: 12345,
        schedule: 88,
        ..falsim_vmm::net::BranchConfig::default()
    };
    rip_cluster
        .branch_in_place(&other_branch)
        .expect("stage competing pre-setup branch");
    rip_cluster
        .restore_in_place(std::slice::from_ref(&kf0), &mem_pages, &[])
        .expect("restore_in_place step-0 branched keyframe");
    let mut rip_obs = CaptureObserver {
        records: vec![Vec::new(); 1],
        net: Vec::new(),
    };
    let rip_outcome = rip_cluster
        .run(&mut rip_obs, None, None)
        .expect("run restore_in_place branched cluster");
    let rip_events = rip_cluster
        .total_sched_fuzz_events()
        .expect("rip sched_fuzz_events");
    let rip_ram = rip_cluster.ram_hashes().expect("rip ram hashes");
    assert_eq!(
        (
            rip_outcome.cluster_ns,
            rip_outcome.cluster_step,
            rip_outcome.nodes[0].steps,
        ),
        (
            br_outcome.cluster_ns,
            br_outcome.cluster_step,
            br_outcome.nodes[0].steps,
        ),
        "restore_in_place of step-0 branched keyframe must preserve staged branch seed"
    );
    assert_eq!(rip_events, br_events, "restore_in_place sched_fuzz_events mismatch");

    // Fresh Cluster::restore must reconstruct kf0's staged branch seed and
    // match restore_in_place bit-for-bit on outcomes, records, and RAM.
    let mut restored_cluster =
        Cluster::restore(pre_cfg, std::slice::from_ref(&kf0), &mem_pages, &[], DirtyLog::On)
            .expect("restore step-0 branched keyframe");
    let mut restored_obs = CaptureObserver {
        records: vec![Vec::new(); 1],
        net: Vec::new(),
    };
    let restored_outcome = restored_cluster
        .run(&mut restored_obs, None, None)
        .expect("run restored branched cluster");
    let restored_events = restored_cluster
        .total_sched_fuzz_events()
        .expect("restored sched_fuzz_events");
    let restored_ram = restored_cluster.ram_hashes().expect("restored ram hashes");
    assert_eq!(
        (
            restored_outcome.cluster_ns,
            restored_outcome.cluster_step,
            restored_outcome.nodes[0].steps,
        ),
        (
            br_outcome.cluster_ns,
            br_outcome.cluster_step,
            br_outcome.nodes[0].steps,
        ),
        "restoring step-0 branched keyframe must preserve staged branch seed"
    );
    assert_eq!(
        restored_events, br_events,
        "restored step-0 branched sched_fuzz_events mismatch"
    );
    assert_eq!(
        restored_obs.records, rip_obs.records,
        "fresh Cluster::restore and restore_in_place trace records diverged"
    );
    assert_eq!(
        restored_ram, rip_ram,
        "fresh Cluster::restore and restore_in_place RAM hashes diverged"
    );
}

#[test]
fn arm_after_mount_protects_boot_and_fast_restart_while_failing_workload_io() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("arm-after-mount");
    let srv_script = include_str!("fixtures/arm_after_mount_srv.sh");
    let mut srv = node_spec("srv", "10.0.0.1", "service", srv_script, 0, 0);
    srv.disk_mib = Some(32);
    srv.disk_mount = Some("/data".into());
    let drv = node_spec("drv", "10.0.0.2", "driver", "sleep 1.4; echo DRV_OK", 0, 0);

    let spec = ClusterSpecFile {
        name: "arm-after-mount-e2e".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(5_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile::default(),
        faults: vec![
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 400,
                kind: "crash".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("srv".into()),
                until_ms: None,
                io_error_ppm: None,
            },
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 600,
                kind: "restart".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("srv".into()),
                until_ms: None,
                io_error_ppm: None,
            },
        ],
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![srv, drv],
    };

    let spec_src = serde_json::to_string(&spec).expect("serialize spec");
    let opts = ClusterRunOptions {
        seed: 19,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        fast_restart: Some(true),
        ..ClusterRunOptions::default()
    };
    let mut prep = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &spec_src,
        &opts,
    )
    .expect("prepare arm_after_mount cluster");

    // Arm io_error_ppm=1_000_000 + fail_writes_only + arm_after_mount from t=0!
    let disk_faults = falsim_vmm::disk::DiskFaultConfig {
        seed: 19,
        io_error_ppm: 1_000_000,
        partial_flush_on_crash_ppm: 500_000,
        arm_after_mount: true,
        fail_writes_only: true,
        ..falsim_vmm::disk::DiskFaultConfig::default()
    };
    prep.cluster_config.network.faults.insert(
        0,
        falsim_vmm::net::ScheduledFault {
            at_ns: 0,
            at_step: None,
            kind: falsim_vmm::net::FaultKind::SetDiskFaults {
                node: 0,
                faults: disk_faults,
            },
        },
    );
    prep.manifest.network_json =
        serde_json::to_value(&prep.cluster_config.network).expect("encode network_json");

    let run = ClusterRun::record(&tmp.home, &prep, Keyframes::Take, false, None)
        .expect("record arm_after_mount cluster");
    assert!(
        !run.manifest.verdict.failed(),
        "arm_after_mount run failed: {:?}",
        run.manifest.verdict
    );

    let srv_out = node_stdout_text(&run, "srv");
    assert_eq!(
        srv_out.matches("MOUNT_OK").count(),
        2,
        "expected MOUNT_OK on both boot 1 and fast-restarted boot 2, got:\n{srv_out}"
    );
    assert_eq!(
        srv_out.matches("DIRECT_READ_OK").count(),
        2,
        "expected DIRECT_READ_OK on both boots, got:\n{srv_out}"
    );
    assert_eq!(
        srv_out.matches("WORKLOAD_EIO_OK").count(),
        2,
        "expected WORKLOAD_EIO_OK on both boots, got:\n{srv_out}"
    );

    // Also verify fast pre-mount restart path was taken on a direct Cluster::boot.
    let mut direct_cfg = prep.cluster_config.clone();
    direct_cfg.parallel = false;
    let mut cluster = Cluster::boot(direct_cfg, DirtyLog::Off).expect("boot direct cluster");
    let mut obs = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = cluster.run(&mut obs, None, None).expect("run direct cluster");
    assert_eq!(cluster.node_boot_count(0), 2);
    assert_eq!(
        cluster.node_restart_counts(0),
        (1, 0),
        "expected fast pre-mount restart with arm_after_mount"
    );

    let rep = run
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay arm_after_mount cluster");
    assert!(rep.identical, "arm_after_mount replay diverged: {rep:?}");
}

/// Verifies `FaultKind::StallDisk` and `FaultKind::SetDiskError` end-to-end:
/// - `StallDisk` holds `virtio-blk` completions until `until_ns` while peer
///   nodes keep advancing, then drains and wakes the guest cleanly.
/// - `SetDiskError` injects transient `EIO` during `[at_ns, until_ns)` and
///   heals cleanly back to baseline after `until_ns`.
/// - Recorded run replays bit-for-bit (`CompareMachine::Every`), and a
///   checkpoint taken mid-stall rewinds cleanly and still unstalls at `until_ns`.
#[test]
fn disk_stall_and_transient_disk_error_heal_and_replay_deterministically() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("disk-stall-e2e");
    let srv_script = include_str!("fixtures/disk_stall_srv.sh");
    let mut srv = node_spec("srv", "10.0.0.1", "driver", srv_script, 0, 0);
    srv.disk_mib = Some(32);
    srv.disk_mount = Some("/data".into());
    let peer = node_spec("peer", "10.0.0.2", "service", "sleep 5", 0, 0);

    let spec = ClusterSpecFile {
        name: "disk-stall-and-error".into(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(4_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        packages: Vec::new(),
        network: NetworkSpecFile::default(),
        faults: vec![
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 150,
                kind: "stall_disk".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("srv".into()),
                until_ms: Some(450),
                io_error_ppm: None,
            },
            FaultSpecFile {
                after_signal: None,
            after_probe: None,
            after_probe_node: None,
            once: false,
                at_ms: 550,
                kind: "set_disk_error".into(),
                groups: Vec::new(),
                blocked: Vec::new(),
                node: Some("srv".into()),
                until_ms: Some(850),
                io_error_ppm: Some(1_000_000),
            },
        ],
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
        nodes: vec![srv, peer],
    };

    let spec_src = serde_json::to_string(&spec).expect("serialize spec");
    let opts = ClusterRunOptions {
        seed: 23,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..ClusterRunOptions::default()
    };
    let prep = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        PathBuf::from(".").as_path(),
        &spec_src,
        &opts,
    )
    .expect("prepare disk_stall cluster");

    let run = ClusterRun::record(&tmp.home, &prep, Keyframes::Take, false, None)
        .expect("record disk_stall cluster");
    assert!(
        !run.manifest.verdict.failed(),
        "disk_stall run failed: {:?}",
        run.manifest.verdict
    );

    let srv_out = node_stdout_text(&run, "srv");
    assert!(srv_out.contains("STALL_BASELINE_OK"), "{srv_out}");
    assert!(srv_out.contains("STALL_DONE"), "{srv_out}");
    assert!(srv_out.contains("TRANSIENT_EIO_OK"), "{srv_out}");
    assert!(srv_out.contains("TRANSIENT_HEALED_OK"), "{srv_out}");

    let net_events = run.net_events().expect("read net events");
    assert!(
        net_events
            .iter()
            .any(|e| matches!(e, NetEvent::DiskStall { node: 0, .. })),
        "missing DiskStall in net log"
    );
    assert!(
        net_events
            .iter()
            .any(|e| matches!(e, NetEvent::DiskUnstall { node: 0, .. })),
        "missing DiskUnstall in net log"
    );
    assert!(
        net_events.iter().any(|e| matches!(
            e,
            NetEvent::DiskError {
                node: 0,
                io_error_ppm: 1_000_000,
                ..
            }
        )),
        "missing DiskError start in net log"
    );
    assert!(
        net_events.iter().any(|e| matches!(
            e,
            NetEvent::DiskError {
                node: 0,
                io_error_ppm: 0,
                ..
            }
        )),
        "missing DiskError heal in net log"
    );

    // Replay bit-for-bit across all keyframes.
    let rep = run
        .replay(&tmp.home, CompareMachine::Every)
        .expect("replay disk_stall cluster");
    assert!(rep.identical, "disk_stall replay diverged: {rep:?}");

    // Mid-stall checkpoint + rewind must preserve stalled state and unstall cleanly.
    let mut cfg = prep.cluster_config;
    cfg.parallel = false;
    let mut cluster = Cluster::boot(cfg, DirtyLog::On).expect("boot cluster");
    let mut obs = CaptureObserver {
        records: vec![Vec::new(); 2],
        net: Vec::new(),
    };
    let _ = cluster
        .run(&mut obs, Some(250_000_000), None)
        .expect("run into stall window");
    let cp = cluster.checkpoint().expect("checkpoint mid-stall");
    let expected_hashes = cluster.ram_hashes().expect("mid-stall hashes");
    let _ = cluster
        .run(&mut obs, Some(600_000_000), None)
        .expect("run past unstall");
    let _ = cluster.rewind(cp).expect("rewind back into stall");
    assert_eq!(cluster.ram_hashes().expect("rewound hashes"), expected_hashes);
    let outcome = cluster.run(&mut obs, None, None).expect("complete after rewind");
    assert_eq!(outcome.stop, ClusterStop::Completed);
}

#[test]
fn source_mount_forks_reopen_without_the_checkout() {
    use falsim_trace::cluster::SourceMount;
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("source-mount");
    let source = tmp.dir.join("src");
    fs::create_dir_all(source.join("sub")).unwrap();
    fs::write(source.join("sub/input"), "initial").unwrap();
    fs::File::open(source.join("sub/input"))
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_234_567_890))
        .unwrap();
    fs::create_dir_all(source.join("listed")).unwrap();
    fs::write(source.join("listed/first"), "untouched").unwrap();
    fs::create_dir_all(source.join("unvisited")).unwrap();
    std::os::unix::net::UnixListener::bind(source.join("unvisited/socket")).unwrap();
    fs::write(source.join("unused"), "never demanded").unwrap();
    fs::write(source.join("discard"), "never needed").unwrap();
    let untouched = fs::File::open(source.join("unused")).unwrap();
    untouched
        .set_times(fs::FileTimes::new().set_accessed(std::time::UNIX_EPOCH))
        .unwrap();
    fs::write(source.join("binary"), vec![0xab; 131073]).unwrap();
    fs::write(tmp.dir.join("fixed"), "fixed").unwrap();
    fs::write(
        source.join("test.sh"),
        include_bytes!("guest/source_mount.sh"),
    )
    .unwrap();
    let mut spec = three_node_tcp_spec(Vec::new(), 0);
    spec.nodes = vec![node_spec(
        "app",
        "10.0.0.1",
        "driver",
        "/bin/sh /source/test.sh",
        0,
        0,
    )];
    spec.nodes[0].mounts = vec![
        SourceMount {
            source: "src".into(),
            target: "/source".into(),
            read_only: false,
            follow_external_symlinks: false,
        },
        SourceMount {
            source: "fixed".into(),
            target: "/fixed".into(),
            read_only: true,
            follow_external_symlinks: false,
        },
    ];
    let opts = ClusterRunOptions {
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        echo: true,
        ..Default::default()
    };
    let mut session =
        ClusterSession::start(tmp.home.clone(), &guest, &spec, &tmp.dir, &opts).unwrap();
    let home = tmp.home.with_entry_point("interactive".as_ref()).unwrap();
    let db = home.entry_dir().unwrap().join(falsim_store::DATABASE);
    let captured = |bytes: &[u8]| {
        fs::read_dir(db.with_extension("sqlite.sources"))
            .unwrap()
            .any(|entry| {
                let path = entry.unwrap().path();
                let mut conn = falsim_store::connect_sqlite(&path, "ro").unwrap();
                diesel::select(
                    diesel::dsl::sql::<diesel::sql_types::Bool>(
                        "EXISTS (SELECT 1 FROM source_objects WHERE checksum = ",
                    )
                    .bind::<diesel::sql_types::Binary, _>(blake3::hash(bytes).as_bytes().as_slice())
                    .sql(")"),
                )
                .get_result::<bool>(&mut conn)
                .unwrap()
            })
    };
    assert!(!captured(b"initial"));
    session.advance(Some(200_000_000), None, None).unwrap();
    assert!(captured(b"initial"));
    assert!(!captured(b"untouched"));
    let path = tmp.dir.join("branch.sqlite");
    session.save_snapshot(Some("fork".into()), &path).unwrap();
    assert!(!captured(b"untouched"));
    assert!(!captured(b"never demanded"));
    fs::write(source.join("missing"), "absent at first lookup").unwrap();
    fs::write(source.join("listed/second"), "absent at first listing").unwrap();
    fs::write(source.join("unvisited/new"), "created after snapshot").unwrap();
    fs::write(source.join("later"), "later").unwrap();
    let (cp, _, _) = session.checkpoint(None).unwrap();
    assert_eq!(
        fs::read_to_string(source.join("sub/input")).unwrap(),
        "initial"
    );
    assert_eq!(fs::read(source.join("binary")).unwrap(), vec![0xab; 131073]);
    assert!(!source.join("generated").exists());
    fs::remove_file(source.join("sub/input")).unwrap();
    fs::remove_file(tmp.dir.join("fixed")).unwrap();
    let finish = |s: &mut ClusterSession| {
        let result = s.wait_exit(Some("app"), Some(3_000_000_000), None).unwrap();
        assert_eq!(result.exit_code, Some(0));
    };
    finish(&mut session);
    assert!(captured(b"later"));
    fs::write(source.join("later"), "other").unwrap();
    session.rewind(&cp, None).unwrap();
    session.restart("app").unwrap();
    finish(&mut session);
    assert!(captured(b"other"));
    fs::write(source.join("later"), "later").unwrap();
    session.restore("fork").unwrap();
    finish(&mut session);
    let complete = tmp.dir.join("complete.sqlite");
    session.save_snapshot(Some("complete".into()), &complete).unwrap();
    let run = session.finish(None, None).unwrap();
    assert!(!captured(b"never demanded"));
    assert!(!captured(b"never needed"));
    assert_eq!(untouched.metadata().unwrap().accessed().unwrap(), std::time::UNIX_EPOCH);
    // sub/input and the negative lookup were observed before 200ms.
    // The parent first read later after the one-second sleep.
    fs::write(source.join("sub/input"), "changed").unwrap();
    fs::write(source.join("later"), "other").unwrap();
    assert!(node_stdout_text(&run, "app").contains("observed=later"));
    let check_replay = |run: &ClusterRun, home: &Home| {
        let result = run.replay(home, CompareMachine::Every).unwrap();
        assert!(result.identical, "{result:?}");
        assert!(result.keyframes_compared > 0);
    };
    check_replay(&run, &tmp.home);
    let fork = run
        .fork(&tmp.home, 200, 17, None, Keyframes::Take, false)
        .unwrap();
    // This schedule runs longer than its parent. It must retain the
    // original virtual time budget and reach the guest exit mark.
    assert_eq!(
        fork.manifest.outcome.as_ref().unwrap().nodes[0].status,
        Some(0)
    );
    assert!(node_stdout_text(&fork, "app").contains("observed=other"));
    fs::remove_dir_all(&source).unwrap();
    check_replay(&fork, &tmp.home);
    check_replay(&run, &tmp.home);
    let archive = tmp.dir.join("mounted.fls");
    falsim_core::export::export(
        &tmp.home,
        &run.node_run("app").unwrap(),
        falsim_core::export::Contents::Replayable,
        &archive,
    )
    .unwrap();
    let dest = TempHome::new("source-import");
    let imported = falsim_core::export::import(&dest.home, &archive).unwrap();
    check_replay(&ClusterRun::open(&imported.dir).unwrap(), &dest.home);
    let imported_db = imported.dir.join(falsim_store::DATABASE);
    let garbage =
        falsim_store::source::layer_path(&imported_db, blake3::hash(b"discarded").as_bytes());
    fs::write(&garbage, b"discarded").unwrap();
    falsim_core::gc::collect(&dest.home, falsim_core::gc::Act::DryRun).unwrap();
    assert!(garbage.exists());
    falsim_core::gc::collect(&dest.home, falsim_core::gc::Act::Remove).unwrap();
    assert!(!garbage.exists());
    check_replay(&ClusterRun::open(&imported.dir).unwrap(), &dest.home);
    let view = tmp.dir.join("view.fls");
    falsim_core::export::export(
        &tmp.home,
        &run.node_run("app").unwrap(),
        falsim_core::export::Contents::View,
        &view,
    ).unwrap();
    let viewer = TempHome::new("source-view");
    let trace = falsim_core::export::import(&viewer.home, &view).unwrap();
    falsim_core::gc::collect(&viewer.home, falsim_core::gc::Act::DryRun).unwrap();
    assert!(ClusterRun::open(&trace.dir).unwrap().replay(&viewer.home, CompareMachine::Every).is_err());
    drop(session);
    // The input was unlinked in the guest. Its captured bytes must still be
    // checked for replay even when the checkout has disappeared.
    use diesel::RunQueryDsl;
    let scan = || falsim_core::gc::collect(&tmp.home, falsim_core::gc::Act::DryRun);
    scan().unwrap();
    let second = TempHome::new("source-reopen");
    let reopen = || {
        ClusterSession::start_from_snapshot(second.home.clone(), &path, None, Keyframes::Take, true)
    };
    let replace = |value: &[u8]| {
        let mut conn = falsim_store::connect_sqlite(&path, "rw").unwrap();
        let rows = diesel::sql_query("UPDATE source_objects SET data = ? WHERE checksum = ?")
            .bind::<diesel::sql_types::Binary, _>(value)
            .bind::<diesel::sql_types::Binary, _>(blake3::hash(b"initial").as_bytes().as_slice())
            .execute(&mut conn)
            .unwrap();
        assert_eq!(rows, 1);
    };
    for bad in [b"initia".as_slice(), b"initiax", b"initial!"] {
        replace(bad);
        assert!(reopen().is_err());
        assert!(scan().is_err());
    }
    replace(b"initial");
    scan().unwrap();
    let mut reopened = reopen().unwrap();
    // This entry has no local binding for the unread file.
    let error = reopened.wait_exit(Some("app"), Some(3_000_000_000), None).unwrap_err();
    assert!(format!("{error:#}").contains("uncaptured VirtioFS input"), "{error:#}");
    drop(reopened);
    let mut complete = ClusterSession::start_from_snapshot(
        second.home.clone(), &complete, None, Keyframes::Take, true,
    ).unwrap();
    check_replay(&complete.finish(None, None).unwrap(), &second.home);
}

#[test]
fn callback_forks_preserve_no_keyframes_reboot_boundaries_and_replay() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let make_spec = |branch_after: bool| {
        let mut spec = three_node_tcp_spec(Vec::new(), 0);
        spec.stop_when = Some("driver".into());
        spec.max_virtual_ms = Some(15_000);
        let mut cli = node_spec(
            "cli",
            "10.0.0.2",
            "driver",
            include_str!("fixtures/callback_lifecycle.sh"),
            0,
            0,
        );
        if branch_after {
            cli.env.push("BRANCH=1".into());
        }
        spec.nodes = vec![
            node_spec(
                "srv",
                "10.0.0.1",
                "service",
                "while true; do /falsim/tools/bin/nc -l -p 7000 -e /bin/sh -c 'echo pong'; done",
                0,
                0,
            ),
            cli,
        ];
        spec
    };

    // 1. Keyframes::Skip (--no-keyframes): sequential callback forks across a
    //    node reboot must persist ZERO keyframes in falsim.sqlite and replay cleanly.
    let tmp_skip = TempHome::new("cb-no-keyframes");
    let home_skip = tmp_skip
        .home
        .with_entry_point(std::path::Path::new("skip.json"))
        .unwrap();
    let opts_skip = ClusterRunOptions {
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        ..Default::default()
    };
    let session_skip = ClusterSession::start(
        home_skip.clone(),
        &guest,
        &make_spec(false),
        &tmp_skip.dir,
        &opts_skip,
    )
    .expect("start skip session");
    let report_skip = falsim_core::guest_control::run_fork_tree(
        session_skip,
        &falsim_core::guest_control::ForkRunOptions {
            // Force the sibling after the crash to reuse the same worker.
            max_workers: Some(1),
            keyframes: Keyframes::Skip,
            ..Default::default()
        },
    )
    .expect("run skip callback fork tree");
    assert_eq!(report_skip.verdict, "passed", "{report_skip:?}");
    let run_skip = report_skip.root_run.expect("root run");
    let mut db = falsim_core::session_db::SessionDb::open_readonly(
        &falsim_core::session_db::cluster_db_path(&run_skip.dir),
    )
    .unwrap();
    assert!(
        db.keyframe_steps(Some(run_skip.manifest.id.as_str()))
            .unwrap()
            .is_empty(),
        "--no-keyframes run with callback forks must not persist keyframes"
    );
    let rep_skip = run_skip
        .replay(&home_skip, CompareMachine::Every)
        .expect("replay skip run");
    assert!(rep_skip.identical, "{rep_skip:?}");

    // 2. Keyframes::Take: periodic keyframes + callback forks across reboot +
    //    branch fork afterward must preserve dirty-page base and replay every keyframe.
    let tmp_take = TempHome::new("cb-with-keyframes");
    let home_take = tmp_take
        .home
        .with_entry_point(std::path::Path::new("take.json"))
        .unwrap();
    let opts_take = ClusterRunOptions {
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        ..Default::default()
    };
    let session_take = ClusterSession::start(
        home_take.clone(),
        &guest,
        &make_spec(true),
        &tmp_take.dir,
        &opts_take,
    )
    .expect("start take session");
    let report_take = falsim_core::guest_control::run_fork_tree(
        session_take,
        &falsim_core::guest_control::ForkRunOptions {
            max_workers: Some(2),
            keyframes: Keyframes::Take,
            ..Default::default()
        },
    )
    .expect("run take callback+branch fork tree");
    assert_eq!(report_take.verdict, "passed", "{report_take:?}");
    assert_eq!(report_take.branches.len(), 2);
    for branch in &report_take.branches {
        let id = branch.cluster_id.as_deref().expect("branch cluster id");
        let run = ClusterRun::find(&home_take, id).expect("find branch run");
        let rep = run
            .replay(&home_take, CompareMachine::Every)
            .expect("replay branch run");
        assert!(rep.identical, "branch {} diverged: {rep:?}", branch.branch);
    }
}

#[test]
fn callback_fork_wall_timeout_and_host_error_preserve_pending_request() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let make_spec = |mode: &str| {
        let mut spec = three_node_tcp_spec(Vec::new(), 0);
        spec.stop_when = Some("driver".into());
        spec.max_virtual_ms = Some(15_000);
        let mut cli = node_spec(
            "cli",
            "10.0.0.1",
            "driver",
            include_str!("fixtures/callback_wall_timeout.sh"),
            0,
            0,
        );
        cli.env.push(format!("MODE={mode}"));
        spec.nodes = vec![cli];
        spec
    };

    // 1. Host wall-clock timeout during callback children stops the run with
    //    TimedOut without injecting any ControlRelease reply into the guest.
    let tmp_to = TempHome::new("cb-wall-timeout");
    let home_to = tmp_to
        .home
        .with_entry_point(std::path::Path::new("to.json"))
        .unwrap();
    let opts = ClusterRunOptions {
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        ..Default::default()
    };
    let mut session_to =
        ClusterSession::start(home_to.clone(), &guest, &make_spec("slow"), &tmp_to.dir, &opts)
            .expect("start timeout session");
    // Advance until the guest parks at POST /fork {"callbacks": 2}.
    let parked = session_to
        .wait_exit(None, Some(5_000_000_000), None)
        .unwrap_err();
    assert!(
        format!("{parked:#}").contains("guest requested a fork"),
        "{parked:#}"
    );
    let mut slot_to = Some(session_to);
    let report_to = falsim_core::guest_control::run_fork_tree_in_place(
        &mut slot_to,
        &falsim_core::guest_control::ForkRunOptions {
            max_workers: Some(2),
            wall_timeout: Some(std::time::Duration::from_millis(150)),
            keyframes: Keyframes::Skip,
            ..Default::default()
        },
    )
    .expect("timed-out fork tree finishes cleanly");
    assert_eq!(report_to.verdict, "failed", "{report_to:?}");
    let run_to = report_to.root_run.expect("timed-out root run");
    assert_eq!(
        run_to.manifest.outcome.as_ref().map(|o| o.stop.as_str()),
        Some("TimedOut")
    );
    let net_cfg: falsim_vmm::net::NetSwitchConfig =
        serde_json::from_value(run_to.manifest.network_json.clone()).unwrap();
    assert!(
        !net_cfg.faults.iter().any(|f| matches!(
            &f.kind,
            falsim_vmm::net::FaultKind::ControlRelease { name, .. }
                if name.starts_with("__falsim_fork")
        )),
        "host wall timeout must never record a ControlRelease fork reply: {:?}",
        net_cfg.faults
    );
    let rep_to = run_to
        .replay(&home_to, CompareMachine::Every)
        .expect("replay timed-out run");
    assert!(rep_to.identical, "{rep_to:?}");

    // 2. Host infrastructure error during callback_snapshot / child start must
    //    return Err, keep the live session usable with its pending fork intact,
    //    and succeed cleanly on retry once the host error clears.
    let tmp_err = TempHome::new("cb-host-error");
    let home_err = tmp_err
        .home
        .with_entry_point(std::path::Path::new("err.json"))
        .unwrap();
    let mut session_err =
        ClusterSession::start(home_err.clone(), &guest, &make_spec("fast"), &tmp_err.dir, &opts)
            .expect("start host-error session");
    let parked_err = session_err
        .wait_exit(None, Some(5_000_000_000), None)
        .unwrap_err();
    assert!(
        format!("{parked_err:#}").contains("guest requested a fork"),
        "{parked_err:#}"
    );
    let chunks_dir = falsim_core::session_db::cluster_chunks_dir(home_err.entry_dir().unwrap());
    let _ = fs::remove_dir_all(&chunks_dir);
    fs::write(&chunks_dir, b"not-a-directory").unwrap();

    let mut slot_err = Some(session_err);
    let fail = falsim_core::guest_control::run_fork_tree_in_place(
        &mut slot_err,
        &falsim_core::guest_control::ForkRunOptions {
            max_workers: Some(2),
            keyframes: Keyframes::Skip,
            ..Default::default()
        },
    );
    assert!(fail.is_err(), "host store failure must return Err, not HTTP 500");
    assert!(
        slot_err.is_some(),
        "live session must remain usable after callback host error"
    );

    // Restore the chunks directory and retry: the preserved pending fork must
    // succeed without restarting the cluster.
    fs::remove_file(&chunks_dir).unwrap();
    let report_ok = falsim_core::guest_control::run_fork_tree_in_place(
        &mut slot_err,
        &falsim_core::guest_control::ForkRunOptions {
            max_workers: Some(2),
            keyframes: Keyframes::Skip,
            ..Default::default()
        },
    )
    .expect("retry after host error must succeed");
    assert_eq!(report_ok.verdict, "passed", "{report_ok:?}");
    let run_ok = report_ok.root_run.expect("root run after retry");
    let rep_ok = run_ok
        .replay(&home_err, CompareMachine::Every)
        .expect("replay recovered run");
    assert!(rep_ok.identical, "{rep_ok:?}");
}

#[test]
fn recovery_syscall_rules_and_triggered_crash_replay() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempHome::new("recovery");
    let root = tmp.dir.join("root");
    fs::create_dir(&root).unwrap();
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/guest/recovery.c");
    assert!(
        std::process::Command::new("cc")
            .args(["-static", "-O2", "-o"])
            .arg(root.join("driver"))
            .arg(src)
            .status()
            .unwrap()
            .success()
    );
    let mut spec = three_node_tcp_spec(Vec::new(), 500);
    spec.network = NetworkSpecFile::default();
    let mut driver = node_spec("driver", "10.0.0.2", "driver", "", 0, 0);
    driver.root = Some(root);
    driver.command = vec!["/driver".into()];
    driver.env.push(format!(
        "FALSIM_SYSCALL_FAULTS={}",
        [
            "pwrite64 short=2 1 1000000 driver /tmp/wal",
            "fsync EIO 1 1000000 * /tmp/wal",
            "fdatasync ENOSPC 1 1000000 * /tmp/wal",
            "dirsync ENOSPC 1 1000000 * /tmp",
            "ftruncate EIO 0 1000000 * /tmp/wal",
            "renameat2 EIO 0 1000000 * /tmp/wal",
            "unlinkat EIO 0 1000000 * wal",
            "openat EMFILE 0 1000000 * wal",
        ]
        .join(";")
    ));
    spec.nodes = vec![
        node_spec("peer", "10.0.0.1", "service", "sleep 30", 0, 0),
        driver,
    ];
    spec.faults = serde_json::from_value(serde_json::json!([
        {"at_ms": 0, "kind":"buggify_on"},
        {"at_ms": 5, "after_signal": "written", "kind":"crash", "node":"peer"},
        {"at_ms": 2000, "kind":"recover"}
    ]))
    .unwrap();
    let opts = ClusterRunOptions {
        seed: 42,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        ..ClusterRunOptions::default()
    };
    let prep = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        &tmp.dir,
        &serde_json::to_string(&spec).unwrap(),
        &opts,
    )
    .unwrap();
    let run = ClusterRun::record(&tmp.home, &prep, Keyframes::Take, false, None).unwrap();
    assert!(run.manifest.verdict.passed(), "{:?}", run.manifest.verdict);
    assert_eq!(
        run.manifest.outcome.as_ref().unwrap().nodes[0].boot_count,
        2
    );
    assert!(
        run.replay(&tmp.home, CompareMachine::Every)
            .unwrap()
            .identical
    );
    spec.nodes[1] = node_spec("driver", "10.0.0.2", "driver", "exit 0", 0, 0);
    let prep = prepare_cluster(
        &tmp.home,
        &guest,
        &spec,
        &tmp.dir,
        &serde_json::to_string(&spec).unwrap(),
        &opts,
    )
    .unwrap();
    let eval = ClusterRun::evaluate_in_memory(prep.cluster_config, None).unwrap();
    assert!(
        !eval.passed
            && eval
                .failure_reasons
                .iter()
                .any(|s| s.contains("missing falsim.verified"))
    );
}

#[path = "../examples/independent/workload.rs"]
mod independent;

#[test]
fn independent_startup_reuse_and_offline_replay() -> anyhow::Result<()> {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return Ok(());
    };
    // Capture the normal echo stream, including the actual worker selection.
    // A correct result alone cannot distinguish a partial hit from a cold boot.
    const CHILD: &str = "FALSIM_TEST_CAPTURE_STARTUP";
    if std::env::var_os(CHILD).is_some() {
        let home = TempHome::new("independent");
        return independent::exercise(
            &home.dir,
            false,
            guest,
            ClusterRunOptions {
                cpu,
                ..Default::default()
            },
        );
    }
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "independent_startup_reuse_and_offline_replay",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()?;
    let echo = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{echo}");
    assert_eq!(
        echo.matches("reused VM startup: browser").count(),
        1,
        "{echo}"
    );
    // The added test and setup edit rewind to login and readiness. A
    // damaged readiness trace must force a new boot even with a warm worker.
    assert_eq!(echo.matches("rewound warm startup worker").count(), 2, "{echo}");
    let (prior, changed) = echo.split_once("Editing a leaf").unwrap();
    assert!(
        prior.contains("reused passed fork branch 0")
            && prior.contains("reused passed fork branch 1"),
        "{echo}"
    );
    let (partial, forced) = changed.split_once("Forcing fresh recordings").unwrap();
    assert!(partial.contains("reused passed fork branch 0"), "{echo}");
    assert!(!partial.contains("reused passed fork branch 1"), "{echo}");
    assert!(partial.contains("reused fork worker"), "{echo}");
    assert!(
        !forced
            .split_once("Finished forced recordings")
            .unwrap()
            .0
            .contains("reused passed fork branch"),
        "{echo}"
    );
    let edit = echo
        .split_once("Editing the app")
        .unwrap()
        .1
        .split_once("RESULT carol v2")
        .unwrap()
        .0;
    assert!(!edit.contains("[browser] BROWSER READY"), "{echo}");
    assert_eq!(echo.matches("[app] READY app v2").count(), 1, "{echo}");
    assert!(
        echo.contains("fork startup cache miss: startup input changed for node 1"),
        "{echo}"
    );
    Ok(())
}
