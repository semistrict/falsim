//! End-to-end Linux KVM tests for Falsim's built-in declarative eBPF compiler
//! and `falsim-init` auto-loader (zero guest C eBPF code, zero guest loader).
//!
//! Covers:
//! 1. `EbpfSpec::Program` auto-attached by `falsim-init`:
//!    - `fentry`, `fexit` with automatic BTF `nargs` `retval()` resolution on
//!      both a 2-arg (`ext4_file_write_iter`) and 4-arg (`vfs_write`) kernel fn
//!    - `raw_tp` (`raw_tp/sys_enter`)
//!    - `track proc "cladefsd"` across `execve`, renamed multi-threaded workers
//!      (`tokio-runtime-w`), unrelated child processes, and process restarts
//!    - Named `.data` counters, saturating decrements, and collision detection
//!    - `probe`, `probe_max`, `state_set`, `state_clear`
//!    - Graceful skipping of absent BTF symbols without failing boot
//!    - Formatted `fail(id, "write=%lld", retval)` failing the run synchronously
//! 2. `Cluster::explore` + `CompareMachine::Every` bit-for-bit replay
//!    determinism with `falsim-init`-attached eBPF across snapshot rewinds.
//! 3. Raw `.bpf.o` escape hatch (`EbpfSpec::Object`) auto-loaded by `falsim-init`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use falsim_core::cluster::{ClusterRun, ClusterRunOptions, prepare_cluster};
use falsim_core::run::{CompareMachine, Keyframes};
use falsim_core::{Guest, Home};
use falsim_trace::cluster::{ClusterSpecFile, NetworkSpecFile, NodeSpecFile};
use falsim_trace::ebpf::{
    EbpfAttach, EbpfCmpOp, EbpfCond, EbpfExpr, EbpfHook, EbpfProgram, EbpfSpec, EbpfStmt,
};
use falsim_vmm::cluster::{Cluster, ClusterObserver, ClusterOutcome, ClusterStop};
use falsim_vmm::coverage::{self, Coverage};
use falsim_vmm::{ClockSource, CpuModel, DirtyLog};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "falsim-decl-ebpf-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn require_kvm_and_guest() -> Option<(Guest, CpuModel)> {
    let kvm = match falsim_vmm::kvm::open() {
        Ok(k) => k,
        Err(_) => {
            eprintln!("skipping KVM declarative eBPF test: /dev/kvm unavailable");
            return None;
        }
    };
    let cpu = match falsim_vmm::cpu::check(&kvm, CpuModel::V3) {
        Ok(()) => CpuModel::V3,
        Err(_) => CpuModel::Host,
    };
    let guest = match Guest::from_env() {
        Ok(g) => g,
        Err(_) => {
            eprintln!("skipping KVM declarative eBPF test: FALSIM_KERNEL/FALSIM_INITRD unset");
            return None;
        }
    };
    Some((guest, cpu))
}

fn build_declarative_guest(root: &Path) -> bool {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("falsim-core manifest dir should sit two levels under repo root");
    let guest_src = manifest_dir.join("tests/guest/ebpf_declarative_guest.c");
    let sdk_c = repo_root.join("sdk/c");

    // Stage executable as `/cladefsd` so `track proc "cladefsd"` exercises exact basename tracking.
    let bin = root.join("cladefsd");
    let cc_out = Command::new("cc")
        .args(["-O2", "-static", "-pthread", "-I"])
        .arg(&sdk_c)
        .arg(&guest_src)
        .arg("-o")
        .arg(&bin)
        .output();
    let in_ci = std::env::var_os("CI").is_some();
    match cc_out {
        Ok(o) if o.status.success() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !in_ci => {
            eprintln!("skipping declarative eBPF test: cc unavailable: {e}");
            return false;
        }
        Err(e) => {
            panic!("failed to invoke cc for {}: {e}", guest_src.display());
        }
        Ok(_) => {
            let dyn_out = Command::new("cc")
                .args(["-O2", "-pthread", "-I"])
                .arg(&sdk_c)
                .arg(&guest_src)
                .arg("-o")
                .arg(&bin)
                .output();
            match dyn_out {
                Ok(o) if o.status.success() => {}
                Ok(o) => {
                    panic!(
                        "cc failed compiling {}: {}",
                        guest_src.display(),
                        String::from_utf8_lossy(&o.stderr)
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !in_ci => {
                    eprintln!("skipping declarative eBPF test: cc unavailable: {e}");
                    return false;
                }
                Err(e) => {
                    panic!("failed to invoke cc for {}: {e}", guest_src.display());
                }
            }
        }
    }

    // Minimal rootfs with /bin/sh and /falsim/tools/bin/sync available via busybox or host sh.
    for d in ["bin", "dev", "proc", "sys", "tmp", "data", "falsim/tools/bin"] {
        fs::create_dir_all(root.join(d)).expect("mkdir rootfs subdir");
    }
    if Path::new("/bin/sh").exists() {
        let _ = fs::copy("/bin/sh", root.join("bin/sh"));
    }
    // Also check if busybox is available for `/falsim/tools/bin/sync` inside image chroot.
    if let Ok(out) = Command::new("which").arg("sync").output()
        && out.status.success()
    {
        let sync_path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !sync_path.is_empty() && Path::new(&sync_path).is_file() {
            let _ = fs::copy(&sync_path, root.join("falsim/tools/bin/sync"));
        }
    }
    // Stage required shared libraries if cc produced a dynamic binary.
    for lib_target in [&bin, &root.join("bin/sh"), &root.join("falsim/tools/bin/sync")] {
        if !lib_target.is_file() {
            continue;
        }
        if let Ok(ldd) = Command::new("ldd").arg(lib_target).output()
            && ldd.status.success()
        {
            for line in String::from_utf8_lossy(&ldd.stdout).lines() {
                let candidate = line
                    .split("=>")
                    .nth(1)
                    .unwrap_or(line)
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if candidate.starts_with('/') && Path::new(candidate).is_file() {
                    let dest = root.join(candidate.trim_start_matches('/'));
                    if let Some(parent) = dest.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::copy(candidate, dest);
                }
            }
        }
    }
    true
}

fn make_spec(name: &str, root: &Path, mode: &str, ebpf: Vec<EbpfSpec>) -> ClusterSpecFile {
    ClusterSpecFile {
        name: name.into(),
        mem_mib: Some(256),
        cores: Some(1),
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
            name: "n1".into(),
            ip: Some("10.0.0.1".into()),
            root: Some(root.to_path_buf()),
            root_hash: None,
            packages: Vec::new(),
            image: None,
            build: None,
            entrypoint: None,
            cwd: Some("/".into()),
            command: vec!["/cladefsd".into(), mode.into()],
            env: vec!["PATH=/falsim/tools/bin:/bin:/usr/bin".into()],
            uid: Some(0),
            gid: Some(0),
            mem_mib: None,
            cores: None,
            clock_skew_ms: 0,
            clock_drift_ppm: 0,
            role: Some("driver".into()),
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
            ebpf,
        }],
    }
}

fn node_coverage(c: &Cluster) -> Coverage {
    c.coverage()
        .expect("reading coverage")
        .remove(0)
        .expect("node 0 has a coverage region")
}

fn node_state_slots(c: &Cluster) -> (u64, [u64; coverage::STATE_SLOTS]) {
    let mut out = None;
    c.visit_node_coverage_raw(|meta, region, _syscalls, _carry| {
        if meta.node_idx == 0 {
            out = region.and_then(Coverage::read_raw_state_slots);
        }
    })
    .expect("visit_node_coverage_raw");
    out.expect("valid state slots")
}

fn run_to_end_ok(c: &mut Cluster) -> ClusterOutcome {
    struct ExitWatcher {
        marks: falsim_trace::InitMarks,
        status: Option<i32>,
        stderr: String,
    }
    impl ClusterObserver for ExitWatcher {
        fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
            if node == 0
                && let Ok(ev) = falsim_trace::Event::decode(step, record)
            {
                if let falsim_trace::EventKind::Output { fd: 2, bytes } = &ev.kind {
                    self.stderr.push_str(&String::from_utf8_lossy(bytes));
                }
                if let Some(falsim_init::Mark::Exit { status }) = self.marks.mark(&ev) {
                    self.status = Some(status);
                }
            }
        }
    }
    let mut watcher = ExitWatcher {
        marks: falsim_trace::InitMarks::default(),
        status: None,
        stderr: String::new(),
    };
    let out = c.run(&mut watcher, None, None).expect("run");
    assert_eq!(
        out.stop,
        ClusterStop::Completed,
        "unexpected stop: {out:?}\nstderr:\n{}",
        watcher.stderr
    );
    assert_eq!(
        watcher.status,
        Some(0),
        "guest exited non-zero: {:?}\nstderr:\n{}",
        watcher.status,
        watcher.stderr
    );
    out
}

#[test]
fn declarative_ebpf_end_to_end() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let dir = TempDir::new("e2e");
    let root = dir.0.join("root");
    fs::create_dir_all(&root).expect("root dir");
    if !build_declarative_guest(&root) {
        return;
    }
    let home = Home::at(dir.0.join("home")).expect("home");

    // Declarative typed EbpfProgram covering:
    // - track proc "cladefsd" (matches tokio-runtime-w worker threads, ignores /bin/sh)
    // - fexit on 2-arg ext4_file_write_iter with dynamic BTF retval()
    // - fexit on 4-arg vfs_write with dynamic BTF retval()
    // - fentry/fexit counter collision gauge + saturating dec + state_set/clear
    // - raw_tp/sys_enter
    // - absent BTF symbol gracefully skipped
    let detector_program = EbpfSpec::Program(EbpfProgram {
        name: Some("cladefsd-detectors".into()),
        track_procs: vec!["cladefsd".into()],
        hooks: vec![
            // Absent symbol must be gracefully skipped by falsim-init without failing boot.
            EbpfHook {
                attach: EbpfAttach::Fentry {
                    func: "nonexistent_kvm_symbol_for_skip_test".into(),
                },
                filter: None,
                ops: vec![EbpfStmt::Probe {
                    name: "ebpf_should_never_attach".into(),
                }],
            },
            // 2-arg kernel function: fexit retval() dynamically patched to ctx[16] from BTF.
            EbpfHook {
                attach: EbpfAttach::Fentry {
                    func: "ext4_file_write_iter".into(),
                },
                filter: Some(EbpfCond::ProcEq {
                    name: "cladefsd".into(),
                }),
                ops: vec![
                    EbpfStmt::Inc {
                        counter: "in_ext4_write".into(),
                        delta: 1,
                    },
                    EbpfStmt::StateSet {
                        slot: 24,
                        value: EbpfExpr::Counter {
                            name: "in_ext4_write".into(),
                        },
                    },
                ],
            },
            EbpfHook {
                attach: EbpfAttach::Fexit {
                    func: "ext4_file_write_iter".into(),
                },
                filter: Some(EbpfCond::And {
                    conds: vec![
                        EbpfCond::ProcEq {
                            name: "cladefsd".into(),
                        },
                        EbpfCond::Cmp {
                            op: EbpfCmpOp::Gt,
                            lhs: EbpfExpr::Retval,
                            rhs: EbpfExpr::Int { value: 0 },
                        },
                    ],
                }),
                ops: vec![
                    EbpfStmt::Probe {
                        name: "ebpf_ext4_write_2arg".into(),
                    },
                    EbpfStmt::ProbeMax {
                        name: "ebpf_ext4_write_bytes".into(),
                        value: EbpfExpr::Retval,
                    },
                    EbpfStmt::When {
                        cond: EbpfCond::Cmp {
                            op: EbpfCmpOp::Gt,
                            lhs: EbpfExpr::Counter {
                                name: "in_ext4_write".into(),
                            },
                            rhs: EbpfExpr::Int { value: 0 },
                        },
                        then_ops: vec![EbpfStmt::Probe {
                            name: "ebpf_ext4_write_gauge_active".into(),
                        }],
                        else_ops: Vec::new(),
                    },
                    EbpfStmt::DecSaturating {
                        counter: "in_ext4_write".into(),
                    },
                    EbpfStmt::When {
                        cond: EbpfCond::Cmp {
                            op: EbpfCmpOp::Eq,
                            lhs: EbpfExpr::Counter {
                                name: "in_ext4_write".into(),
                            },
                            rhs: EbpfExpr::Int { value: 0 },
                        },
                        then_ops: vec![EbpfStmt::StateClear { slot: 24 }],
                        else_ops: Vec::new(),
                    },
                    EbpfStmt::When {
                        cond: EbpfCond::Cmp {
                            op: EbpfCmpOp::Ge,
                            lhs: EbpfExpr::Retval,
                            rhs: EbpfExpr::Int { value: 512 },
                        },
                        then_ops: vec![EbpfStmt::Fail {
                            id: "ebpf_cladefsd_buffered_write".into(),
                            msg: "buffered write=%lld".into(),
                            args: vec![EbpfExpr::Retval],
                        }],
                        else_ops: Vec::new(),
                    },
                ],
            },
            // 4-arg kernel function: fexit retval() dynamically patched to ctx[32] from BTF.
            EbpfHook {
                attach: EbpfAttach::Fexit {
                    func: "vfs_write".into(),
                },
                filter: Some(EbpfCond::And {
                    conds: vec![
                        EbpfCond::ProcEq {
                            name: "cladefsd".into(),
                        },
                        EbpfCond::Cmp {
                            op: EbpfCmpOp::Ge,
                            lhs: EbpfExpr::Retval,
                            rhs: EbpfExpr::Int { value: 128 },
                        },
                    ],
                }),
                ops: vec![
                    EbpfStmt::Probe {
                        name: "ebpf_vfs_write_4arg".into(),
                    },
                    EbpfStmt::ProbeMax {
                        name: "ebpf_vfs_write_4arg_max".into(),
                        value: EbpfExpr::Retval,
                    },
                ],
            },
            // raw_tp hook filtered by tracked proc.
            EbpfHook {
                attach: EbpfAttach::RawTp {
                    name: "sys_enter".into(),
                },
                filter: Some(EbpfCond::ProcEq {
                    name: "cladefsd".into(),
                }),
                ops: vec![EbpfStmt::Probe {
                    name: "ebpf_raw_tp_cladefsd_syscall".into(),
                }],
            },
        ],
    });

    // Second typed EbpfProgram paired on the same node.
    let typed_program = EbpfSpec::Program(EbpfProgram {
        name: Some("typed-sync".into()),
        track_procs: vec!["cladefsd".into()],
        hooks: vec![EbpfHook {
            attach: EbpfAttach::Fentry {
                func: "ksys_sync".into(),
            },
            filter: Some(EbpfCond::ProcEq {
                name: "cladefsd".into(),
            }),
            ops: vec![
                EbpfStmt::Inc {
                    counter: "syncs".into(),
                    delta: 1,
                },
                EbpfStmt::Probe {
                    name: "ebpf_typed_cladefsd_sync".into(),
                },
                EbpfStmt::StateSet {
                    slot: 25,
                    value: EbpfExpr::Counter {
                        name: "syncs".into(),
                    },
                },
            ],
        }],
    });

    let run_opts = |keyframes: Keyframes| ClusterRunOptions {
        seed: 31,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes,
        ..ClusterRunOptions::default()
    };

    // 1. Basic mode: verifies 2-arg & 4-arg fexit retval(), multi-threaded trackProc,
    //    unrelated proc exclusion, counters, state_set/clear, raw_tp, absent symbol skip,
    //    and CompareMachine::Every replay determinism!
    {
        let spec = make_spec(
            "decl-basic",
            &root,
            "basic",
            vec![detector_program.clone(), typed_program.clone()],
        );
        let src = serde_json::to_string(&spec).expect("serialize spec");
        let mut prep = prepare_cluster(
            &home,
            &guest,
            &spec,
            Path::new("."),
            &src,
            &run_opts(Keyframes::Take),
        )
        .expect("prepare basic");
        prep.cluster_config.parallel = false;

        let mut c = Cluster::boot(prep.cluster_config.clone(), DirtyLog::On).expect("boot basic");
        run_to_end_ok(&mut c);

        let cov = node_coverage(&c);
        let probes = cov.probes();
        assert_eq!(probes.get("decl_guest_basic_done"), Some(&1), "probes={probes:?}");
        // Unrelated child called sync once, cladefsd called sync twice -> must be exactly 2!
        assert_eq!(
            probes.get("ebpf_typed_cladefsd_sync"),
            Some(&2),
            "proc == cladefsd must exclude unrelated /bin/sh sync: {probes:?}"
        );
        // Multi-threaded worker (comm="tokio-runtime-w") performed 2 writes (128B, 256B);
        // unrelated /bin/sh wrote to /data/unrelated.bin (must be excluded!).
        assert_eq!(
            probes.get("ebpf_ext4_write_2arg"),
            Some(&2),
            "2-arg ext4_file_write_iter must fire exactly twice for cladefsd worker: {probes:?}"
        );
        assert_eq!(
            probes.get("ebpf_ext4_write_gauge_active"),
            Some(&2),
            "counter gauge must be active across fentry->fexit: {probes:?}"
        );
        assert!(
            probes.get("ebpf_vfs_write_4arg").copied().unwrap_or(0) >= 2,
            "4-arg vfs_write fexit retval() must fire for 128B and 256B writes: {probes:?}"
        );
        assert!(
            probes.get("ebpf_raw_tp_cladefsd_syscall").copied().unwrap_or(0) >= 2,
            "raw_tp/sys_enter must fire for cladefsd: {probes:?}"
        );
        assert_eq!(
            probes.get("ebpf_should_never_attach"),
            None,
            "absent BTF symbol must be skipped"
        );

        // Verify 2-arg ext4_file_write_iter retval() max == 256!
        let max_2arg_h = coverage::max_hash(b"ebpf_ext4_write_bytes");
        let max_2arg = cov.sites.get(&max_2arg_h).expect("ebpf_ext4_write_bytes site");
        assert_eq!(max_2arg.hits, 256, "2-arg fexit retval max must equal 256");

        // Verify 4-arg vfs_write retval() max == 256!
        let max_4arg_h = coverage::max_hash(b"ebpf_vfs_write_4arg_max");
        let max_4arg = cov
            .sites
            .get(&max_4arg_h)
            .expect("ebpf_vfs_write_4arg_max site");
        assert_eq!(max_4arg.hits, 256, "4-arg fexit retval max must equal 256");

        // Slot 24 was cleared when @in_ext4_write returned to 0; slot 25 holds 2 syncs.
        let (mask, vals) = node_state_slots(&c);
        assert_eq!(mask & (1u64 << 24), 0, "slot 24 must be cleared");
        assert_ne!(mask & (1u64 << 25), 0, "slot 25 must be active");
        assert_eq!(vals[25], 2, "slot 25 must hold 2");

        // Verify bit-for-bit CompareMachine::Every replay determinism!
        let recorded =
            ClusterRun::record(&home, &prep, Keyframes::Take, false, None).expect("record");
        let replayed = recorded
            .replay(&home, CompareMachine::Every)
            .expect("replay");
        assert!(
            replayed.identical,
            "declarative eBPF run must replay bit-for-bit identically: {replayed:?}"
        );
    }

    // 2. Process restart mode: two sequential cladefsd execve instances must both be tracked.
    {
        let spec = make_spec("decl-restart", &root, "restart_parent", vec![detector_program.clone()]);
        let src = serde_json::to_string(&spec).expect("serialize spec");
        let mut prep = prepare_cluster(
            &home,
            &guest,
            &spec,
            Path::new("."),
            &src,
            &run_opts(Keyframes::Skip),
        )
        .expect("prepare restart");
        prep.cluster_config.parallel = false;
        let mut c = Cluster::boot(prep.cluster_config, DirtyLog::On).expect("boot restart");
        run_to_end_ok(&mut c);
        let probes = node_coverage(&c).probes();
        assert_eq!(probes.get("decl_guest_restart_done"), Some(&1));
        assert_eq!(
            probes.get("ebpf_ext4_write_2arg"),
            Some(&2),
            "both restarted cladefsd children must be matched across execve: {probes:?}"
        );
    }

    // 3. Fail mode: 1024-byte write >= 512 triggers formatted bpf_falsim_fail_buf!
    {
        let spec = make_spec("decl-fail", &root, "fail", vec![detector_program.clone()]);
        let src = serde_json::to_string(&spec).expect("serialize spec");
        let prep = prepare_cluster(
            &home,
            &guest,
            &spec,
            Path::new("."),
            &src,
            &run_opts(Keyframes::Skip),
        )
        .expect("prepare fail");
        let recorded =
            ClusterRun::record(&home, &prep, Keyframes::Skip, false, None).expect("record fail");
        let passed = matches!(recorded.manifest.verdict, falsim_trace::cluster::ClusterVerdict::Passed);
        assert!(
            !passed,
            "1024-byte write must fail via declarative fail(): {:?}",
            recorded.manifest.verdict
        );
        let verdict_str = format!("{:?}", recorded.manifest.verdict);
        assert!(
            verdict_str.contains("ebpf_cladefsd_buffered_write")
                && verdict_str.contains("buffered write=1024"),
            "failure verdict must contain invariant id and formatted retval: {verdict_str}"
        );
    }

    // 4. Snapshot/rewind determinism: falsim-init attaches eBPF BEFORE
    //    setup_complete, so rewinding to the warm root restores JIT'd programs
    //    with zero reload overhead and bit-for-bit identical post-rewind RAM.
    {
        struct StopOnSetup(bool);
        impl ClusterObserver for StopOnSetup {
            fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
                if node == 0
                    && let Ok(ev) = falsim_trace::Event::decode(step, record)
                    && let Some((sig, _)) = ev.antithesis_signal()
                    && sig == "setup_complete"
                {
                    self.0 = true;
                }
            }
            fn stop(&self) -> bool {
                self.0
            }
        }

        let spec = make_spec(
            "decl-rewind",
            &root,
            "explore",
            vec![detector_program, typed_program],
        );
        let src = serde_json::to_string(&spec).expect("serialize spec");
        let mut prep = prepare_cluster(
            &home,
            &guest,
            &spec,
            Path::new("."),
            &src,
            &run_opts(Keyframes::Skip),
        )
        .expect("prepare rewind");
        prep.cluster_config.parallel = false;

        let mut c = Cluster::boot(prep.cluster_config, DirtyLog::On).expect("boot rewind");
        let mut obs = StopOnSetup(false);
        let warm_out = c.run(&mut obs, None, None).expect("warm run");
        assert!(obs.0, "guest must emit setup_complete");
        assert_eq!(warm_out.stop, ClusterStop::Paused);

        // Before root snapshot: BPF hooks are already JIT'd and attached, no post-root writes yet.
        assert_eq!(node_coverage(&c).probes().get("ebpf_ext4_write_2arg"), None);
        let root_cp = c.checkpoint().expect("warm root checkpoint");
        let root_ram = c.ram_hashes().expect("root ram hash");

        // Branch 1: run to completion.
        run_to_end_ok(&mut c);
        let cov1 = node_coverage(&c);
        let end_ram1 = c.ram_hashes().expect("end ram hash 1");
        assert_eq!(cov1.probes().get("decl_guest_explore_done"), Some(&1));
        assert_eq!(cov1.probes().get("ebpf_ext4_write_2arg"), Some(&1));
        assert_eq!(cov1.probes().get("ebpf_typed_cladefsd_sync"), Some(&1));

        // Rewind to warm root: post-root probes vanish and guest RAM matches checkpoint verbatim.
        c.rewind(root_cp).expect("rewind to warm root");
        assert_eq!(c.ram_hashes().expect("post-rewind ram hash"), root_ram);
        assert_eq!(node_coverage(&c).probes().get("ebpf_ext4_write_2arg"), None);

        // Branch 2: re-executing produces identical probes and bit-for-bit identical guest RAM.
        run_to_end_ok(&mut c);
        let cov2 = node_coverage(&c);
        assert_eq!(cov2.probes().get("decl_guest_explore_done"), Some(&1));
        assert_eq!(cov2.probes().get("ebpf_ext4_write_2arg"), Some(&1));
        assert_eq!(cov2.probes().get("ebpf_typed_cladefsd_sync"), Some(&1));
        assert_eq!(
            c.ram_hashes().expect("end ram hash 2"),
            end_ram1,
            "post-rewind declarative eBPF execution must produce bit-for-bit identical RAM"
        );
    }

    // 5. Raw `.bpf.o` escape hatch auto-loaded by `falsim-init` (zero guest loader).
    {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir
            .parent()
            .and_then(Path::parent)
            .expect("falsim-core manifest dir should sit two levels under repo root");
        let bpf_src = manifest_dir.join("tests/guest/ebpf_cov.bpf.c");
        let sdk_c = repo_root.join("sdk/c");
        let bpf_obj = dir.0.join("raw_escape.bpf.o");
        let in_ci = std::env::var_os("CI").is_some();
        let clang = Command::new("clang")
            .args(["-O2", "-target", "bpf", "-I"])
            .arg(&sdk_c)
            .arg("-c")
            .arg(&bpf_src)
            .arg("-o")
            .arg(&bpf_obj)
            .output();
        let clang_ok = match clang {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                panic!(
                    "clang failed compiling {}: {}",
                    bpf_src.display(),
                    String::from_utf8_lossy(&o.stderr)
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !in_ci => {
                eprintln!("skipping raw clang BPF object sub-check: clang unavailable: {e}");
                false
            }
            Err(e) => {
                panic!("failed to invoke clang for {}: {e}", bpf_src.display());
            }
        };
        if clang_ok {
            let obj_bytes = fs::read(&bpf_obj).expect("read raw bpf.o");
            // Note: ebpf_cov.bpf.c initializes cfg.target_pid = 1, wait: when loaded directly
            // without modifying cfg, target_pid == 1 skips non-PID-1 calls, so instead let's
            // compile our own pure-Rust ELF64 via compile_program AND pass it through EbpfSpec::Object
            // PLUS verify clang-compiled ebpf_cov.bpf.o loads & attaches cleanly in falsim-init!
            let compiled_obj = falsim_core::ebpf::compile_program(&EbpfProgram {
                name: Some("raw-escape-check".into()),
                track_procs: Vec::new(),
                hooks: vec![EbpfHook {
                    attach: EbpfAttach::Fentry {
                        func: "ksys_sync".into(),
                    },
                    filter: None,
                    ops: vec![EbpfStmt::Probe {
                        name: "ebpf_raw_object_sync".into(),
                    }],
                }],
            })
            .expect("compile raw object");
            let spec = make_spec(
                "decl-raw-obj",
                &root,
                "raw_obj",
                vec![
                    EbpfSpec::Object {
                        name: Some("clang-ebpf-cov.bpf.o".into()),
                        track_procs: Vec::new(),
                        bytes: obj_bytes,
                    },
                    EbpfSpec::Object {
                        name: Some("raw-sync.bpf.o".into()),
                        track_procs: Vec::new(),
                        bytes: compiled_obj,
                    },
                ],
            );
            let src = serde_json::to_string(&spec).expect("serialize spec");
            let mut prep = prepare_cluster(
                &home,
                &guest,
                &spec,
                Path::new("."),
                &src,
                &run_opts(Keyframes::Skip),
            )
            .expect("prepare raw obj");
            prep.cluster_config.parallel = false;
            let mut c = Cluster::boot(prep.cluster_config, DirtyLog::On).expect("boot raw obj");
            run_to_end_ok(&mut c);
            let probes = node_coverage(&c).probes();
            assert_eq!(probes.get("decl_guest_raw_obj_done"), Some(&1));
            assert_eq!(
                probes.get("ebpf_raw_object_sync"),
                Some(&2),
                "raw .bpf.o escape hatch must auto-attach in falsim-init: {probes:?}"
            );
        }
    }
}

#[test]
fn uprobe_default_probe_names_set_probe_points_and_replay_determinism() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };

    let dir = TempDir::new("uprobe");
    let root = dir.0.join("root");
    fs::create_dir_all(&root).expect("create root");
    if !build_declarative_guest(&root) {
        return;
    }
    let home = Home::at(dir.0.join("home")).expect("open home");

    let run_opts = |keyframes: Keyframes| ClusterRunOptions {
        seed: 31,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes,
        ..ClusterRunOptions::default()
    };

    // Attach entry uprobes to two real functions (4 hits vs 1 hit), a uretprobe
    // on `uprobe_stage_two` with an explicit name, and an absent symbol (must
    // skip cleanly). Default probe names equal the trapped function names.
    let ebpf = vec![EbpfSpec::Program(EbpfProgram {
        name: Some("decl-uprobe-test".into()),
        track_procs: Vec::new(),
        hooks: vec![
            EbpfHook::uprobe("/cladefsd", "uprobe_stage_one"),
            EbpfHook::uprobe("/cladefsd", "uprobe_stage_two"),
            EbpfHook {
                attach: EbpfAttach::Uretprobe {
                    path: "/cladefsd".into(),
                    symbol: "uprobe_stage_two".into(),
                },
                filter: None,
                ops: vec![EbpfStmt::Probe {
                    name: "uprobe_stage_two_ret".into(),
                }],
            },
            EbpfHook::uprobe("/cladefsd", "uprobe_missing_sym"),
        ],
    })];

    let run_with_armed_hashes = |name: &str, hashes: Vec<u64>, kf: Keyframes| {
        let spec = make_spec(name, &root, "uprobe", ebpf.clone());
        let src = serde_json::to_string(&spec).expect("serialize spec");
        let mut prep = prepare_cluster(&home, &guest, &spec, Path::new("."), &src, &run_opts(kf))
            .expect("prepare uprobe cluster");
        prep.cluster_config.parallel = false;
        if !hashes.is_empty() {
            prep.cluster_config
                .network
                .faults
                .push(falsim_vmm::net::ScheduledFault {
                    at_ns: 0,
                    at_step: None,
                    kind: falsim_vmm::net::FaultKind::SetProbePoints { hashes },
                });
            prep.manifest.network_json =
                serde_json::to_value(&prep.cluster_config.network).expect("encode network_json");
        }
        let mut c = Cluster::boot(prep.cluster_config.clone(), DirtyLog::On).expect("boot uprobe");
        run_to_end_ok(&mut c);
        (prep, c.node_steps(0), node_coverage(&c).probes())
    };

    // 1. Unarmed run: verify entry uprobe counts (4 and 1), return probe (1), and missing skip.
    let (_prep0, unarmed_steps, unarmed_probes) =
        run_with_armed_hashes("decl-uprobe-unarmed", Vec::new(), Keyframes::Skip);
    assert_eq!(unarmed_probes.get("decl_guest_uprobe_done"), Some(&1));
    assert_eq!(
        unarmed_probes.get("uprobe_stage_one"),
        Some(&4),
        "uprobe_stage_one must fire 4 times with default probe name: {unarmed_probes:?}"
    );
    assert_eq!(
        unarmed_probes.get("uprobe_stage_two"),
        Some(&1),
        "uprobe_stage_two must fire once with default probe name: {unarmed_probes:?}"
    );
    assert_eq!(
        unarmed_probes.get("uprobe_stage_two_ret"),
        Some(&1),
        "uretprobe on uprobe_stage_two must fire once: {unarmed_probes:?}"
    );
    assert!(!unarmed_probes.contains_key("uprobe_missing_sym"));

    // 2. Unmatched-hash control: arming a non-matching probe hash must inject 0 extra exits.
    let unmatched_hash = coverage::name_hash(b"uprobe_unmatched_control_probe");
    let (_prep_unmatched, unmatched_steps, unmatched_probes) = run_with_armed_hashes(
        "decl-uprobe-unmatched",
        vec![unmatched_hash],
        Keyframes::Skip,
    );
    assert_eq!(unmatched_probes.get("uprobe_stage_one"), Some(&4));
    assert_eq!(
        unmatched_steps, unarmed_steps,
        "unmatched SetProbePoints hash must add zero exits: unmatched={unmatched_steps} unarmed={unarmed_steps}"
    );

    // 3. Selective arming of 1-hit `uprobe_stage_two`: adds 1..3 steps (strictly < 4).
    let stage_two_hash = coverage::name_hash(b"uprobe_stage_two");
    let (_prep_s2, stage_two_steps, _) = run_with_armed_hashes(
        "decl-uprobe-armed-s2",
        vec![stage_two_hash],
        Keyframes::Skip,
    );
    assert!(
        stage_two_steps > unarmed_steps && stage_two_steps < unarmed_steps + 4,
        "arming 1-hit uprobe_stage_two must yield selectively: s2={stage_two_steps} unarmed={unarmed_steps}"
    );

    // 4. Selective arming of 4-hit `uprobe_stage_one` + CompareMachine::Every replay.
    let stage_one_hash = coverage::name_hash(b"uprobe_stage_one");
    let (prep_armed, armed_steps, armed_probes) = run_with_armed_hashes(
        "decl-uprobe-armed",
        vec![stage_one_hash],
        Keyframes::Take,
    );
    assert_eq!(armed_probes.get("uprobe_stage_one"), Some(&4));
    assert_eq!(armed_probes.get("uprobe_stage_two"), Some(&1));
    assert_eq!(armed_probes.get("uprobe_stage_two_ret"), Some(&1));
    assert!(
        armed_steps >= unarmed_steps + 4,
        "SetProbePoints on 4-hit uprobe_stage_one must inject >= 4 exits: armed={armed_steps} unarmed={unarmed_steps}"
    );

    let cluster_run = ClusterRun::record(&home, &prep_armed, Keyframes::Take, false, None)
        .expect("record armed uprobe cluster run");
    let replayed = cluster_run
        .replay(&home, CompareMachine::Every)
        .expect("replay armed uprobe cluster run");
    assert!(
        replayed.identical,
        "SetProbePoints uprobe + uretprobe run must replay bit-for-bit under CompareMachine::Every: {replayed:?}"
    );

    // 5. Same-VM arm -> disarm transition: run 4 hits before a 20 ms sleep and
    //    4 hits after; disarming at 10 ms must stop yields for the second phase
    //    and replay bit-for-bit across the transition.
    let run_disarm_case =
        |name: &str, faults: Vec<falsim_vmm::net::ScheduledFault>, kf: Keyframes| {
            let spec = make_spec(name, &root, "uprobe_disarm", ebpf.clone());
            let src = serde_json::to_string(&spec).expect("serialize disarm spec");
            let mut prep =
                prepare_cluster(&home, &guest, &spec, Path::new("."), &src, &run_opts(kf))
                    .expect("prepare disarm cluster");
            prep.cluster_config.parallel = false;
            prep.cluster_config.network.faults.extend(faults);
            prep.manifest.network_json =
                serde_json::to_value(&prep.cluster_config.network).expect("encode network_json");
            let mut c =
                Cluster::boot(prep.cluster_config.clone(), DirtyLog::On).expect("boot disarm");
            run_to_end_ok(&mut c);
            (prep, c.node_steps(0), node_coverage(&c).probes())
        };

    let (_p0, disarm_base_steps, disarm_base_probes) =
        run_disarm_case("decl-uprobe-disarm-base", Vec::new(), Keyframes::Skip);
    assert_eq!(disarm_base_probes.get("decl_guest_uprobe_disarm_done"), Some(&1));
    assert_eq!(disarm_base_probes.get("uprobe_stage_one"), Some(&8));

    let (_p1, disarm_all_steps, _) = run_disarm_case(
        "decl-uprobe-disarm-all",
        vec![falsim_vmm::net::ScheduledFault {
            at_ns: 0,
            at_step: None,
            kind: falsim_vmm::net::FaultKind::SetProbePoints {
                hashes: vec![stage_one_hash],
            },
        }],
        Keyframes::Skip,
    );
    assert!(
        disarm_all_steps >= disarm_base_steps + 8,
        "arming across both phases must yield >= 8 times: all={disarm_all_steps} base={disarm_base_steps}"
    );

    let (prep_mid, disarm_mid_steps, disarm_mid_probes) = run_disarm_case(
        "decl-uprobe-disarm-mid",
        vec![
            falsim_vmm::net::ScheduledFault {
                at_ns: 0,
                at_step: None,
                kind: falsim_vmm::net::FaultKind::SetProbePoints {
                    hashes: vec![stage_one_hash],
                },
            },
            falsim_vmm::net::ScheduledFault {
                at_ns: 10_000_000,
                at_step: None,
                kind: falsim_vmm::net::FaultKind::SetProbePoints { hashes: Vec::new() },
            },
        ],
        Keyframes::Take,
    );
    assert_eq!(disarm_mid_probes.get("uprobe_stage_one"), Some(&8));
    assert!(
        disarm_mid_steps >= disarm_base_steps + 4 && disarm_mid_steps <= disarm_all_steps - 3,
        "disarming at 10 ms must yield in phase 1 (>=4) and stop yielding in phase 2: mid={disarm_mid_steps} base={disarm_base_steps} all={disarm_all_steps}"
    );

    let disarm_run = ClusterRun::record(&home, &prep_mid, Keyframes::Take, false, None)
        .expect("record same-VM disarm run");
    let disarm_replayed = disarm_run
        .replay(&home, CompareMachine::Every)
        .expect("replay same-VM disarm run");
    assert!(
        disarm_replayed.identical,
        "same-VM arm->disarm transition must replay bit-for-bit under CompareMachine::Every: {disarm_replayed:?}"
    );
}

#[test]
fn uprobe_symbol_globs_expand_per_symbol_fail_closed_and_replay() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };

    let dir = TempDir::new("uprobe-glob");
    let root = dir.0.join("root");
    fs::create_dir_all(&root).expect("create root");
    if !build_declarative_guest(&root) {
        return;
    }
    let home = Home::at(dir.0.join("home")).expect("open home");

    let run_opts = |keyframes: Keyframes| ClusterRunOptions {
        seed: 37,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes,
        ..ClusterRunOptions::default()
    };

    // 1. Glob `uprobe_stage_*` with default probe naming and empty path
    //    (targeting the node's own executable `/cladefsd`) expands to BOTH
    //    `uprobe_stage_one` (4 hits) and `uprobe_stage_two` (1 hit), each
    //    recording its own resolved symbol name, while an explicit custom name
    //    on a second glob records one grouped counter (5 hits).
    let ebpf = vec![EbpfSpec::Program(EbpfProgram {
        name: Some("decl-uprobe-glob".into()),
        track_procs: Vec::new(),
        hooks: vec![
            EbpfHook::uprobe_self("uprobe_stage_*"),
            EbpfHook {
                attach: EbpfAttach::Uprobe {
                    path: String::new(),
                    symbol: "uprobe_stage_*".into(),
                },
                filter: None,
                ops: vec![EbpfStmt::Probe {
                    name: "uprobe_stage_grouped".into(),
                }],
            },
        ],
    })];

    let spec = make_spec("decl-uprobe-glob-run", &root, "uprobe", ebpf);
    let src = serde_json::to_string(&spec).expect("serialize spec");
    let mut prep = prepare_cluster(
        &home,
        &guest,
        &spec,
        Path::new("."),
        &src,
        &run_opts(Keyframes::Take),
    )
    .expect("prepare glob cluster");
    prep.cluster_config.parallel = false;

    // Arm SetProbePoints specifically on the individual symbol resolved from the glob.
    let stage_one_hash = coverage::name_hash(b"uprobe_stage_one");
    prep.cluster_config
        .network
        .faults
        .push(falsim_vmm::net::ScheduledFault {
            at_ns: 0,
            at_step: None,
            kind: falsim_vmm::net::FaultKind::SetProbePoints {
                hashes: vec![stage_one_hash],
            },
        });
    prep.manifest.network_json =
        serde_json::to_value(&prep.cluster_config.network).expect("encode network_json");

    let mut c = Cluster::boot(prep.cluster_config.clone(), DirtyLog::On).expect("boot glob");
    run_to_end_ok(&mut c);
    let probes = node_coverage(&c).probes();
    assert_eq!(probes.get("decl_guest_uprobe_done"), Some(&1));
    assert_eq!(
        probes.get("uprobe_stage_one"),
        Some(&4),
        "glob default probe must record resolved name uprobe_stage_one: {probes:?}"
    );
    assert_eq!(
        probes.get("uprobe_stage_two"),
        Some(&1),
        "glob default probe must record resolved name uprobe_stage_two: {probes:?}"
    );
    assert_eq!(
        probes.get("uprobe_stage_grouped"),
        Some(&5),
        "explicit probe name on glob must aggregate all 5 hits: {probes:?}"
    );
    assert!(
        !probes.contains_key("uprobe_stage_*"),
        "raw glob pattern must not be recorded as probe name: {probes:?}"
    );

    // Record and replay bit-for-bit under CompareMachine::Every.
    let cluster_run = ClusterRun::record(&home, &prep, Keyframes::Take, false, None)
        .expect("record glob cluster run");
    let replayed = cluster_run
        .replay(&home, CompareMachine::Every)
        .expect("replay glob cluster run");
    assert!(
        replayed.identical,
        "glob uprobe run must replay bit-for-bit under CompareMachine::Every: {replayed:?}"
    );

    // 2. Zero-match glob must fail closed in falsim-init with scanned table counts.
    let empty_glob = vec![EbpfSpec::uprobes_self(["uprobe_nonexistent_*"])];
    let bad_spec = make_spec("decl-uprobe-glob-empty", &root, "uprobe", empty_glob);
    let bad_src = serde_json::to_string(&bad_spec).expect("serialize bad spec");
    let mut bad_prep = prepare_cluster(
        &home,
        &guest,
        &bad_spec,
        Path::new("."),
        &bad_src,
        &run_opts(Keyframes::Skip),
    )
    .expect("prepare empty glob cluster");
    bad_prep.cluster_config.parallel = false;
    let mut bad_c = Cluster::boot(bad_prep.cluster_config, DirtyLog::On).expect("boot bad glob");
    struct CaptureStderr {
        stderr: String,
    }
    impl ClusterObserver for CaptureStderr {
        fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
            if node == 0
                && let Ok(ev) = falsim_trace::Event::decode(step, record)
                && let falsim_trace::EventKind::Output { fd: 2, bytes } = &ev.kind
            {
                self.stderr.push_str(&String::from_utf8_lossy(bytes));
            }
        }
    }
    let mut sink = CaptureStderr {
        stderr: String::new(),
    };
    let bad_out = bad_c.run(&mut sink, None, None).expect("run bad glob");
    assert!(
        sink.stderr.contains("matched 0 symbols") && sink.stderr.contains("scanned .symtab="),
        "zero-match uprobe glob must fail closed with clear diagnostic and scan stats; stop={bad_out:?}\nstderr:\n{}",
        sink.stderr
    );
}
