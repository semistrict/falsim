//! End-to-end Linux KVM integration tests for first-class Aya (`aya-ebpf`)
//! Rust detectors compiled via `EbpfSpec::RustSource` and loaded by `falsim-init`.
//!
//! Covers:
//! 1. `EbpfSpec::RustSource` host compilation, content-hash cache hit, and
//!    bit-for-bit deterministic ELF64 output across separate cache directories.
//! 2. Aya `#[map]` (`HashMap`, `Array`, `PerCpuArray`), `BPF_PSEUDO_CALL`
//!    non-inlined Rust helper subprograms in `.text`, load-time BTF CO-RE
//!    struct dereferences (`file->f_path.dentry`, `file->f_inode->i_sb`),
//!    TGID process tracking across renamed worker threads (`tokio-runtime-w`),
//!    restarts, and unrelated child processes (`track_procs` + `is_proc!`),
//!    `fexit_retval`, and dynamic `fail_fmt` violation reporting.
//! 3. `CompareMachine::Every` deterministic replay using the persisted
//!    `CompiledEbpfObject` without invoking any BPF compiler.
//! 4. Standard clang CO-RE `.bpf.o` with BTF-defined `.maps` and `.BTF.ext`
//!    `core_relo` relocations loaded natively by `falsim-init`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use falsim_core::cluster::{ClusterRun, ClusterRunOptions, prepare_cluster};
use falsim_core::ebpf::rust_compile::compile_rust_source;
use falsim_core::run::{CompareMachine, Keyframes};
use falsim_core::{Guest, Home};
use falsim_trace::cluster::{ClusterSpecFile, NetworkSpecFile, NodeSpecFile};
use falsim_trace::ebpf::EbpfSpec;
use falsim_vmm::cluster::{Cluster, ClusterObserver, ClusterOutcome, ClusterStop};
use falsim_vmm::coverage::{self, Coverage};
use falsim_vmm::{ClockSource, CpuModel, DirtyLog};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "falsim-aya-ebpf-{tag}-{}-{n}",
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
            eprintln!("skipping KVM Aya eBPF test: /dev/kvm unavailable");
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
            eprintln!("skipping KVM Aya eBPF test: FALSIM_KERNEL/FALSIM_INITRD unset");
            return None;
        }
    };
    Some((guest, cpu))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("falsim-core sits two levels under repo root")
        .to_path_buf()
}

fn aya_detector_source() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/guest/aya_full_detector.rs");
    fs::read_to_string(&path).expect("read tests/guest/aya_full_detector.rs")
}

fn build_guest_binary(root: &Path) -> bool {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let guest_src = manifest_dir.join("tests/guest/ebpf_declarative_guest.c");
    let sdk_c = repo_root().join("sdk/c");
    let bin = root.join("cladefsd");

    let in_ci = std::env::var_os("CI").is_some();
    let static_out = Command::new("cc")
        .args(["-O2", "-static", "-pthread", "-I"])
        .arg(&sdk_c)
        .arg(&guest_src)
        .arg("-o")
        .arg(&bin)
        .output();
    match static_out {
        Ok(o) if o.status.success() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !in_ci => {
            eprintln!("skipping Aya eBPF KVM test: cc unavailable: {e}");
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
                    eprintln!("skipping Aya eBPF KVM test: cc unavailable: {e}");
                    return false;
                }
                Err(e) => {
                    panic!("failed to invoke cc for {}: {e}", guest_src.display());
                }
            }
        }
    }

    for d in ["bin", "dev", "proc", "sys", "tmp", "data", "falsim/tools/bin"] {
        fs::create_dir_all(root.join(d)).expect("mkdir rootfs subdir");
    }
    if Path::new("/bin/sh").exists() {
        let _ = fs::copy("/bin/sh", root.join("bin/sh"));
    }
    if let Ok(out) = Command::new("which").arg("sync").output()
        && out.status.success()
    {
        let sync_path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !sync_path.is_empty() && Path::new(&sync_path).is_file() {
            let _ = fs::copy(&sync_path, root.join("falsim/tools/bin/sync"));
        }
    }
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
            name: "n0".into(),
            ip: Some("10.42.0.10".into()),
            role: Some("driver".into()),
            zone: None,
            rack: None,
            dc: None,
            root: Some(root.to_path_buf()),
            root_hash: None,
            image: None,
            build: None,
            packages: Vec::new(),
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

fn run_opts(cpu: CpuModel, keyframes: Keyframes) -> ClusterRunOptions {
    ClusterRunOptions {
        seed: 42,
        schedule: 0,
        fault_window_from_ns: 0,
        fault_window_until_ns: u64::MAX,
        epoch: None,
        cpu,
        clock: ClockSource::Exits,
        mem_mib_override: None,
        cores_override: None,
        max_virtual_ms_override: None,
        nemesis_enabled: false,
        buggify_enabled: false,
        jitter_ns: None,
        link_overrides: Vec::new(),
        keyframes,
        echo: false,
        wall_timeout: Some(std::time::Duration::from_secs(60)),
        parent: None,
        fast_restart: None,
        sched_fuzz_ppm: None,
        source_mount_overrides: Default::default(),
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
fn aya_rust_source_compiles_deterministically_and_runs_end_to_end_with_replay() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("full");
    let root = tmp.0.join("root");
    fs::create_dir_all(&root).expect("mkdir root");
    if !build_guest_binary(&root) {
        return;
    }

    let source = aya_detector_source();

    // 1. Verify content-hash caching, isolation from ancestor `.cargo/config.toml`,
    //    and bit-for-bit deterministic output across separate cache directories.
    let cache_a = tmp.0.join("cache-a");
    let poisoned_ancestor = tmp.0.join("poisoned-home");
    fs::create_dir_all(poisoned_ancestor.join(".cargo")).expect("mkdir poisoned .cargo");
    fs::write(
        poisoned_ancestor.join(".cargo/config.toml"),
        "[build]\nrustc-wrapper = \"/nonexistent/falsim-poison-wrapper\"\n\
         [env]\nFALSIM_INLINE_MODULE = { value = \"/nonexistent/falsim-poison.rs\", force = true }\n\
         CARGO_ENCODED_RUSTFLAGS = { value = \"--bogus-poison-flag\", force = true }\n",
    )
    .expect("write poisoned ancestor config");
    let cache_b = poisoned_ancestor.join("cache-b");
    let elf_a1 = match compile_rust_source(&source, &cache_a) {
        Ok(b) => b,
        Err(err) => {
            let msg = format!("{err:#}");
            let in_ci = std::env::var_os("CI").is_some();
            if !in_ci && (msg.contains("unavailable") || msg.contains("bpf-linker not found")) {
                eprintln!("skipping Aya eBPF KVM test (BPF toolchain absent): {msg}");
                return;
            }
            panic!("compiling Aya RustSource failed: {msg}");
        }
    };
    let elf_a2 = compile_rust_source(&source, &cache_a).expect("cache hit compile");
    assert_eq!(elf_a1, elf_a2);
    let elf_b = compile_rust_source(&source, &cache_b).expect("independent cache compile");
    assert_eq!(
        elf_a1, elf_b,
        "RustSource compilation must be bit-for-bit deterministic across cache dirs"
    );

    let home = Home::at(tmp.0.join("home")).expect("create Home");
    let rust_spec = EbpfSpec::RustSource {
        name: Some("aya-full".into()),
        track_procs: vec!["cladefsd".into()],
        source: source.clone(),
    };

    // 2. Basic run: renamed tokio worker writes (128B + 256B), unrelated sh child ignored,
    //    CO-RE file->f_path.dentry + file->f_inode->i_sb verified, maps + subprog exercised,
    //    and CompareMachine::Every replay verified.
    {
        let spec = make_spec("aya-basic", &root, "basic", vec![rust_spec.clone()]);
        let src = serde_json::to_string(&spec).expect("serialize spec");
        let mut prep = prepare_cluster(
            &home,
            &guest,
            &spec,
            Path::new("."),
            &src,
            &run_opts(cpu, Keyframes::Take),
        )
        .expect("prepare basic cluster");
        prep.cluster_config.parallel = false;
        assert_eq!(prep.manifest.nodes[0].spec.ebpf_objects.len(), 1);
        assert_eq!(
            prep.manifest.nodes[0].spec.ebpf_objects[0].track_procs,
            vec!["cladefsd".to_string()]
        );

        let mut cluster =
            Cluster::boot(prep.cluster_config.clone(), DirtyLog::On).expect("boot basic");
        run_to_end_ok(&mut cluster);

        let cov = node_coverage(&cluster);
        let probes = cov.probes();
        assert_eq!(
            probes.get("aya_cladefsd_sync").copied(),
            Some(2),
            "expected 2 syncs from cladefsd (ignoring sh child), probes={probes:?}"
        );
        assert!(
            probes.get("aya_core_file_chain").copied().unwrap_or(0) >= 2,
            "expected CO-RE file->f_path.dentry & f_inode->i_sb reads, probes={probes:?}"
        );
        assert!(
            probes.get("aya_vfs_write").copied().unwrap_or(0) >= 2,
            "expected renamed worker writes matched via TGID tracking, probes={probes:?}"
        );
        let max_bytes = cov
            .sites
            .get(&coverage::max_hash(b"aya_vfs_write_max"))
            .expect("aya_vfs_write_max site");
        assert_eq!(max_bytes.hits, 256, "expected max write = 256B");
        let max_count = cov
            .sites
            .get(&coverage::max_hash(b"aya_vfs_write_count"))
            .expect("aya_vfs_write_count site");
        assert!(
            max_count.hits >= 2,
            "expected HashMap per-TGID count >= 2, got {}",
            max_count.hits
        );
        let percpu_bytes = cov
            .sites
            .get(&coverage::max_hash(b"aya_percpu_bytes"))
            .expect("aya_percpu_bytes site");
        assert!(
            percpu_bytes.hits >= 384,
            "expected nested subprogram PerCpuArray bytes >= 384, got {}",
            percpu_bytes.hits
        );
        let (mask, vals) = node_state_slots(&cluster);
        assert_ne!(mask & (1u64 << 25), 0, "state slot 25 must be active");
        assert!(vals[25] >= 2, "state slot 25 must hold write count >= 2");

        // Verify CompareMachine::Every replay reads persisted CompiledEbpfObject cleanly.
        let recorded =
            ClusterRun::record(&home, &prep, Keyframes::Take, false, None).expect("record basic");
        assert!(
            matches!(
                recorded.manifest.verdict,
                falsim_trace::cluster::ClusterVerdict::Passed
            ),
            "expected basic run to pass, verdict={:?}",
            recorded.manifest.verdict
        );
        let replayed = recorded
            .replay(&home, CompareMachine::Every)
            .expect("CompareMachine::Every replay");
        assert!(
            replayed.identical,
            "Aya RustSource run must replay bit-for-bit identically: {replayed:?}"
        );
    }

    // 3. Restart run: verifies TGID tracking follows execve restarts across child processes.
    {
        let spec = make_spec(
            "aya-restart",
            &root,
            "restart_parent",
            vec![rust_spec.clone()],
        );
        let src = serde_json::to_string(&spec).expect("serialize restart spec");
        let mut prep = prepare_cluster(
            &home,
            &guest,
            &spec,
            Path::new("."),
            &src,
            &run_opts(cpu, Keyframes::Skip),
        )
        .expect("prepare restart cluster");
        prep.cluster_config.parallel = false;
        let mut cluster =
            Cluster::boot(prep.cluster_config, DirtyLog::On).expect("boot restart");
        run_to_end_ok(&mut cluster);
        let probes = node_coverage(&cluster).probes();
        assert!(
            probes.get("aya_vfs_write").copied().unwrap_or(0) >= 2,
            "expected writes from both restarted cladefsd children, probes={probes:?}"
        );
    }

    // 4. Fail run: 1024B write triggers dynamic `fail_fmt` with formatted tgid, bytes, and count.
    {
        let spec = make_spec("aya-fail", &root, "fail", vec![rust_spec]);
        let src = serde_json::to_string(&spec).expect("serialize fail spec");
        let prep = prepare_cluster(
            &home,
            &guest,
            &spec,
            Path::new("."),
            &src,
            &run_opts(cpu, Keyframes::Take),
        )
        .expect("prepare fail cluster");
        let recorded =
            ClusterRun::record(&home, &prep, Keyframes::Take, false, None).expect("record fail");
        let passed = matches!(
            recorded.manifest.verdict,
            falsim_trace::cluster::ClusterVerdict::Passed
        );
        assert!(
            !passed,
            "expected fail_fmt to fail the run, verdict={:?}",
            recorded.manifest.verdict
        );
        let verdict_text = format!("{:?}", recorded.manifest.verdict);
        assert!(
            verdict_text.contains("aya_buffered_write"),
            "missing invariant id in verdict: {verdict_text}"
        );
        assert!(
            verdict_text.contains("bytes=1024"),
            "missing dynamic formatted bytes=1024 in verdict: {verdict_text}"
        );
        assert!(
            verdict_text.contains("writes="),
            "missing dynamic formatted writes count in verdict: {verdict_text}"
        );
        let replayed = recorded
            .replay(&home, CompareMachine::Every)
            .expect("replay failed run");
        assert!(
            replayed.identical,
            "failed Aya run must replay deterministically: {replayed:?}"
        );
    }
}

#[test]
fn clang_btf_dot_maps_and_core_relo_load_and_run_in_kvm() {
    let Some((guest, cpu)) = require_kvm_and_guest() else {
        return;
    };
    let tmp = TempDir::new("core-maps");
    let root = tmp.0.join("root");
    fs::create_dir_all(&root).expect("mkdir root");
    if !build_guest_binary(&root) {
        return;
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let bpf_src = manifest_dir.join("tests/guest/ebpf_core_maps.bpf.c");
    let sdk_c = repo_root().join("sdk/c");
    let bpf_obj = tmp.0.join("ebpf_core_maps.bpf.o");

    let clang_out = Command::new("clang")
        .args(["-O2", "-g", "-target", "bpf", "-I"])
        .arg(&sdk_c)
        .arg("-c")
        .arg(&bpf_src)
        .arg("-o")
        .arg(&bpf_obj)
        .output();
    match clang_out {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            panic!(
                "clang failed compiling {}: {}",
                bpf_src.display(),
                String::from_utf8_lossy(&o.stderr)
            );
        }
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && std::env::var_os("CI").is_none() =>
        {
            eprintln!("skipping clang CO-RE .maps test: clang unavailable: {e}");
            return;
        }
        Err(e) => {
            panic!("failed to invoke clang for {}: {e}", bpf_src.display());
        }
    }

    let bytes = fs::read(&bpf_obj).expect("read compiled CO-RE .bpf.o");
    let home = Home::at(tmp.0.join("home")).expect("create Home");
    let spec = make_spec(
        "clang-core-maps",
        &root,
        "basic",
        vec![EbpfSpec::Object {
            name: Some("ebpf_core_maps.bpf.o".into()),
            track_procs: Vec::new(),
            bytes,
        }],
    );
    let src = serde_json::to_string(&spec).expect("serialize spec");
    let mut prep = prepare_cluster(
        &home,
        &guest,
        &spec,
        Path::new("."),
        &src,
        &run_opts(cpu, Keyframes::Skip),
    )
    .expect("prepare clang CO-RE cluster");
    prep.cluster_config.parallel = false;
    let mut cluster = Cluster::boot(prep.cluster_config, DirtyLog::On).expect("boot");
    run_to_end_ok(&mut cluster);

    let cov = node_coverage(&cluster);
    let probes = cov.probes();
    assert!(
        probes.get("core_btf_maps_write").copied().unwrap_or(0) >= 2,
        "expected clang .maps + .BTF.ext CO-RE hook hits, probes={probes:?}"
    );
    let max_count = cov
        .sites
        .get(&coverage::max_hash(b"core_btf_maps_count"))
        .expect("core_btf_maps_count site");
    assert!(
        max_count.hits >= 2,
        "expected BTF-defined .maps HashMap count >= 2, got {}",
        max_count.hits
    );
    let max_total = cov
        .sites
        .get(&coverage::max_hash(b"core_btf_maps_total"))
        .expect("core_btf_maps_total site");
    assert!(
        max_total.hits >= 2,
        "expected second BTF-defined .maps Array total >= 2, got {}",
        max_total.hits
    );
}

#[cfg(unix)]
fn set_tree_readonly(root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fn walk(path: &Path) -> std::io::Result<()> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        if meta.is_dir() {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                walk(&entry.path())?;
            }
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() & !0o222);
            fs::set_permissions(path, perms)?;
        } else {
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() & !0o222);
            fs::set_permissions(path, perms)?;
        }
        Ok(())
    }

    walk(root)
}

#[cfg(unix)]
fn set_tree_writable_best_effort(root: &Path) {
    use std::os::unix::fs::PermissionsExt;

    fn walk(path: &Path) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_dir() {
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() | 0o200);
            let _ = fs::set_permissions(path, perms);
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    walk(&entry.path());
                }
            }
        } else {
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() | 0o200);
            let _ = fs::set_permissions(path, perms);
        }
    }

    walk(root);
}

#[test]
#[ignore = "helper invoked by relocated_readonly_bpf_toolchain_dir_compiles_offline_deterministically under env_clear()"]
fn compile_rust_source_child_probe() {
    let cache_dir = PathBuf::from(
        std::env::var_os("FALSIM_EBPF_CACHE_DIR").expect("FALSIM_EBPF_CACHE_DIR set"),
    );
    let out_path = PathBuf::from(
        std::env::var_os("FALSIM_TEST_ELF_OUT").expect("FALSIM_TEST_ELF_OUT set"),
    );
    let source = aya_detector_source();
    let elf = compile_rust_source(&source, &cache_dir).expect("offline compile_rust_source");
    fs::write(&out_path, &elf).expect("write compiled ELF");
}

#[cfg(unix)]
#[test]
fn relocated_readonly_bpf_toolchain_dir_compiles_offline_deterministically() {
    let tar_path = std::env::var_os("FALSIM_TEST_BPF_TOOLCHAIN_TAR").filter(|v| !v.is_empty());
    let dir_path = std::env::var_os("FALSIM_BPF_TOOLCHAIN_DIR").filter(|v| !v.is_empty());
    if tar_path.is_none() && dir_path.is_none() {
        eprintln!(
            "skipping relocated toolchain test: neither FALSIM_TEST_BPF_TOOLCHAIN_TAR nor FALSIM_BPF_TOOLCHAIN_DIR is set"
        );
        return;
    }

    // When only FALSIM_BPF_TOOLCHAIN_DIR is set, skip cleanly if it points to
    // a split custom sysroot (separate FALSIM_BPF_LINKER / FALSIM_BPF_VENDOR_DIR)
    // rather than a self-contained bundle.
    let bundle_dir = if tar_path.is_none() {
        let src = PathBuf::from(dir_path.as_ref().expect("dir_path checked"));
        let inner = if src.join("falsim-bpf-toolchain/bin/rustc").is_file() {
            src.join("falsim-bpf-toolchain")
        } else {
            src
        };
        let is_complete_bundle = inner.join(".falsim-bpf-toolchain").is_file()
            || (inner.join("bin/cargo").is_file()
                && inner.join("bin/rustc").is_file()
                && inner.join("bin/bpf-linker").is_file()
                && inner.join("vendor").is_dir());
        if !is_complete_bundle {
            eprintln!(
                "skipping relocated bundle test: FALSIM_BPF_TOOLCHAIN_DIR {} is not a self-contained bundle",
                inner.display()
            );
            return;
        }
        Some(inner)
    } else {
        None
    };

    struct RoCleanup(PathBuf);
    impl Drop for RoCleanup {
        fn drop(&mut self) {
            set_tree_writable_best_effort(&self.0);
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let tmp = TempDir::new("reloc-ro");
    let _cleanup = RoCleanup(tmp.0.clone());

    let wrapped_dir = tmp.0.join("moved-wrapped-alpha");
    let direct_dir = tmp.0.join("moved-direct-beta");
    fs::create_dir_all(&wrapped_dir).expect("mkdir wrapped_dir");
    fs::create_dir_all(&direct_dir).expect("mkdir direct_dir");

    if let Some(tar) = tar_path {
        let status = Command::new("tar")
            .args(["-xzf"])
            .arg(&tar)
            .arg("-C")
            .arg(&wrapped_dir)
            .status()
            .expect("extract wrapped tarball");
        assert!(status.success(), "tar extract (wrapped) failed");

        let status = Command::new("tar")
            .args(["-xzf"])
            .arg(&tar)
            .arg("-C")
            .arg(&direct_dir)
            .arg("--strip-components=1")
            .status()
            .expect("extract direct tarball");
        assert!(status.success(), "tar extract (direct) failed");
    } else if let Some(inner) = bundle_dir {
        let status = Command::new("cp")
            .args(["-pR"])
            .arg(&inner)
            .arg(wrapped_dir.join("falsim-bpf-toolchain"))
            .status()
            .expect("copy wrapped dir");
        assert!(status.success(), "cp (wrapped) failed");

        let status = Command::new("cp")
            .args(["-pR"])
            .arg(inner.join("."))
            .arg(&direct_dir)
            .status()
            .expect("copy direct dir");
        assert!(status.success(), "cp (direct) failed");
    }

    set_tree_readonly(&wrapped_dir).expect("mark wrapped_dir read-only");
    set_tree_readonly(&direct_dir).expect("mark direct_dir read-only");

    // Create a poisoned host library directory with truncated dummy LLVM/rustc
    // shared libraries matching the bundle's filenames; direct-mode probes and
    // builds must ignore parent LD_LIBRARY_PATH / DYLD_LIBRARY_PATH completely.
    let poisoned_lib_dir = tmp.0.join("poisoned-host-libs");
    fs::create_dir_all(&poisoned_lib_dir).expect("mkdir poisoned_lib_dir");
    if let Ok(entries) = fs::read_dir(direct_dir.join("lib")) {
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                fs::write(poisoned_lib_dir.join(entry.file_name()), b"corrupt-lib")
                    .expect("write poisoned dummy shared library");
            }
        }
    }
    let lib_env_key = if cfg!(target_os = "macos") {
        "DYLD_LIBRARY_PATH"
    } else {
        "LD_LIBRARY_PATH"
    };

    let exe = std::env::current_exe().expect("current test binary");
    let run_child = |tc_dir: &Path, label: &str, poison_lib: bool| -> Vec<u8> {
        let cache = tmp.0.join(format!("cache-{label}"));
        let elf_out = tmp.0.join(format!("out-{label}.bpf.o"));
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "compile_rust_source_child_probe",
            "--ignored",
            "--nocapture",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("FALSIM_BPF_TOOLCHAIN_DIR", tc_dir)
        .env("FALSIM_EBPF_CACHE_DIR", &cache)
        .env("FALSIM_TEST_ELF_OUT", &elf_out);
        if poison_lib {
            cmd.env(lib_env_key, &poisoned_lib_dir);
        }
        let out = cmd.output().expect("spawn isolated compile child");
        assert!(
            out.status.success(),
            "isolated offline compile ({label}) failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        fs::read(&elf_out).expect("read child compiled ELF")
    };

    let elf_wrapped = run_child(&wrapped_dir, "wrapped", false);
    let elf_direct = run_child(&direct_dir, "direct", true);
    assert!(
        !elf_wrapped.is_empty(),
        "compiled BPF ELF must not be empty"
    );
    assert_eq!(
        elf_wrapped, elf_direct,
        "relocated read-only BPF toolchain must compile bit-for-bit identical ELFs across paths"
    );
}
