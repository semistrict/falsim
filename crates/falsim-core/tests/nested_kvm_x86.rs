//! End-to-end x86_64 deterministic nested KVM integration tests.
//!
//! Verifies L1 `nested_kvm=true` (AMD SVM / Intel VMX) executing an L2 64-bit
//! guest via `/dev/kvm`, including:
//!   - L2 CPUID determinism (emulated TSC + TSC-deadline advertised; RDRAND,
//!     RDSEED, VMX, SVM, PMU hidden)
//!   - Hardware-intercepted L2 RDTSC backed by Falsim's deterministic 1 GHz clock
//!   - L2 LAPIC one-shot timer + HLT -> L1 hrtimer -> L0 virtual-time fast-forward
//!   - Mid-L2 live `snapshot()` / `restore()` AND on-disk `.csnap` v13 reopen
//!   - Full `replay(CompareMachine::Every)` across L0 keyframes (including
//!     `kvm_nested_state`, MSRs, registers, and guest RAM)
//!   - Multi-run bit-for-bit determinism (`trace_hash` and L2 `RDTSC` outputs)
//!   - L2 vCPUs that spin with PAUSE, for each other or for an L1 thread
//!   - Probes and marks of an L2 guest, through `/dev/falsim-sdk`, also from a
//!     stock Linux in a stock Firecracker (`FALSIM_STOCK_VM`)
//!   - Optional full Linux L2 boot (Nested Falsim) when `FALSIM_LINUX_BIN` is set
//!
//! Tests require Linux x86_64 with `/dev/kvm`, nested virtualization enabled
//! (`kvm_amd.nested=1` or `kvm_intel.nested=1`), `FALSIM_KERNEL` and
//! `FALSIM_INITRD`. A test skips when one is missing, or fails when
//! `FALSIM_REQUIRE_NESTED_KVM=1` is set, as CI does. Past those, a missing C
//! compiler (`cc`, linking statically) or `mkfs.erofs` always fails.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use falsim_core::cluster::{ClusterRun, ClusterRunOptions};
use falsim_core::cluster_session::{ClusterSession, LogStream};
use falsim_core::run::{CompareMachine, Keyframes};
use falsim_core::{Guest, Home};
use falsim_trace::cluster::{ClusterSpecFile, NetworkSpecFile, NodeSpecFile};
use falsim_vmm::cpu::{self, Nested};
use falsim_vmm::{ClockSource, CpuModel};

/// How long the host may take to come to a point of a run. An inner Linux
/// boots in seconds of it, and in many more where other tests run too.
const HOST_DEADLINE: Duration = Duration::from_secs(120);

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "falsim-nested-x86-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Notes that a test cannot run here, and why. Where the tests are meant to
/// run, `FALSIM_REQUIRE_NESTED_KVM=1` makes that a failure, so that a host that
/// lost a requirement does not pass by running nothing.
fn skip<T>(reason: &str) -> Option<T> {
    let required = std::env::var("FALSIM_REQUIRE_NESTED_KVM").is_ok_and(|v| v == "1");
    assert!(!required, "FALSIM_REQUIRE_NESTED_KVM=1, but {reason}");
    eprintln!("skipped: {reason}");
    None
}

fn on_intel() -> bool {
    std::arch::x86_64::__cpuid(0).ebx == u32::from_le_bytes(*b"Genu")
}

fn require_x86_nested_kvm_and_guest() -> Option<(Guest, CpuModel)> {
    let Ok(kvm) = falsim_vmm::kvm::open() else {
        return skip("/dev/kvm is unavailable");
    };
    let Ok(guest) = Guest::from_env() else {
        return skip("FALSIM_KERNEL and FALSIM_INITRD do not name a guest");
    };
    let host_cpuid = match cpu::cpuid(&kvm, CpuModel::Host, Nested::NEW) {
        Ok(cpuid) => cpuid,
        Err(err) => {
            return skip(&format!("the host does not support x86_64 nested KVM: {err}"));
        }
    };
    let is_amd = host_cpuid
        .as_slice()
        .iter()
        .find(|e| e.function == 0 && e.index == 0)
        .is_some_and(|e| e.ebx == u32::from_le_bytes(*b"Auth"));
    let cpu = match cpu::default_model(&kvm) {
        Ok(default_cpu) if is_amd => {
            // On AMD hosts that support the default fixed model, v3/v3-compat
            // nested_kvm MUST work without falling back to --cpu host.
            cpu::check_nested(&kvm, default_cpu)
                .expect("default fixed CPU model must support nested_kvm on AMD KVM");
            cpu::cpuid(&kvm, default_cpu, Nested::NEW)
                .expect("default fixed CPUID must build with nested_kvm on AMD KVM");
            default_cpu
        }
        Ok(default_cpu) if cpu::cpuid(&kvm, default_cpu, Nested::NEW).is_ok() => default_cpu,
        _ => CpuModel::Host,
    };
    Some((guest, cpu))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Compiles `tests/guest/<name>.c` into the node's root, as `/<name>`.
fn compile_l2_program(root: &Path, name: &str) {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let status = Command::new(&cc)
        .args(["-O2", "-static", "-pthread", "-Wall", "-Wextra"])
        .arg("-I")
        .arg(repo_root().join("sdk/c"))
        .arg("-I")
        .arg(repo_root().join("guest/linux"))
        .arg("-o")
        .arg(root.join(name))
        .arg(repo_root().join(format!("crates/falsim-core/tests/guest/{name}.c")))
        .status()
        .unwrap_or_else(|e| panic!("running {cc}: {e}"));
    assert!(status.success(), "{cc} failed compiling {name}.c");
}

/// A node that runs `command` in `root`, and a peer of it.
fn l2_spec(name: &str, root: &Path, command: &str) -> ClusterSpecFile {
    ClusterSpecFile {
        name: format!("nested-kvm-x86-{name}"),
        mem_mib: Some(256),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(30_000),
        slice_us: Some(500),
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
        ebpf: Vec::new(),
        nodes: vec![
            NodeSpecFile {
                name: "l1".into(),
                ip: Some("10.0.0.1".into()),
                root: Some(root.to_path_buf()),
                root_hash: None,
                image: None,
                build: None,
                packages: Vec::new(),
                entrypoint: None,
                cwd: None,
                command: vec![command.into()],
                env: Vec::new(),
                uid: None,
                gid: None,
                mem_mib: Some(256),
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
                nested_kvm: true,
                files: Vec::new(),
                mounts: Vec::new(),
                aliases: Vec::new(),
                extra_hosts: Vec::new(),
        ebpf: Vec::new(),
            },
            NodeSpecFile {
                name: "peer".into(),
                ip: Some("10.0.0.2".into()),
                root: None,
                root_hash: None,
                image: None,
                build: None,
                packages: Vec::new(),
                entrypoint: None,
                cwd: None,
                command: vec!["/bin/sh".into(), "-c".into(), "echo PEER_UP; sleep 10".into()],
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
    }
}

fn assert_probe_lines(lines: &[String]) {
    let joined = lines.join("\n");
    assert!(
        lines.iter().any(|l| l.contains("L2_CPUID_OK")),
        "missing L2_CPUID_OK:\n{joined}"
    );
    assert!(
        lines.iter().any(|l| l.contains("L2_IO_MARK=0x41")),
        "missing L2_IO_MARK=0x41:\n{joined}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("L2_MSR_TSC=")),
        "missing L2_MSR_TSC:\n{joined}"
    );
    assert!(
        lines.iter().any(|l| l.contains("L2_IRQ_COUNT=1")),
        "missing L2_IRQ_COUNT=1:\n{joined}"
    );
    assert!(
        lines.iter().any(|l| l.contains("L2_X86_PROBE_OK")),
        "missing L2_X86_PROBE_OK:\n{joined}"
    );
}

/// Replays `run` from boot and compares the whole machine at each of its
/// keyframes.
fn assert_replays_identically(run: &ClusterRun, home: &Home, what: &str) {
    let replayed = run.replay(home, CompareMachine::Every).expect("replay");
    assert!(replayed.identical, "the replay of {what} differs: {replayed:?}");
    assert!(
        replayed.keyframes_compared > 0,
        "the replay of {what} compared no keyframe"
    );
}

/// Runs an L2 test program, compiled into a root of its own, through
/// [`assert_l2_run_is_deterministic`].
fn assert_l2_program_is_deterministic(
    program: &str,
    mid_l2_ns: u64,
    check: impl Fn(&ClusterSession, &[String]),
) {
    let Some((guest, cpu)) = require_x86_nested_kvm_and_guest() else {
        return;
    };
    let root_dir = TempDir::new(program);
    compile_l2_program(&root_dir.0, program);
    let spec = l2_spec(program, &root_dir.0, &format!("/{program}"));
    assert_l2_run_is_deterministic(&guest, cpu, &spec, mid_l2_ns, check);
}

/// Takes the run of `spec` through every way a run can be cut and repeated:
/// a live snapshot `mid_l2_ns` in, restored in place and from disk, a replay,
/// and a second run from scratch. All must print the same lines, which
/// `check` reads, with the session as the node's program leaves it.
fn assert_l2_run_is_deterministic(
    guest: &Guest,
    cpu: CpuModel,
    spec: &ClusterSpecFile,
    mid_l2_ns: u64,
    check: impl Fn(&ClusterSession, &[String]),
) {
    let opts = ClusterRunOptions {
        seed: 42,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        echo: false,
        ..ClusterRunOptions::default()
    };

    // Run 1: live mid-L2 snapshot + on-disk .csnap v13 save/reopen + replay(Every).
    let home1_dir = TempDir::new("home1");
    let home1 = Home::at(home1_dir.0.clone()).expect("home1");
    let snap_path = home1_dir.0.join("mid-l2.csnap");

    let mut session = ClusterSession::start(
        home1.clone(),
        guest,
        spec,
        Path::new("."),
        &opts,
    )
    .expect("start nested_kvm cluster session");

    // Capture a pre-L2 snapshot before L1 enters nested virtualization.
    let (pre_l2_label, _, _) = session
        .snapshot(Some("pre-l2".into()))
        .expect("pre-L2 in-memory snapshot");

    // Advance into L1+L2 execution, capture both in-memory and on-disk v13
    // snapshots, then restore back to pre-L2 in place. Deterministic live
    // KVM_STATE_NESTED_GUEST_MODE -> non-nested and GUEST_MODE -> GUEST_MODE
    // in-place rewind assertions live in
    // falsim_vmm::machine_tests::nested_svm_live_guest_mode_in_place_restore_and_rewind.
    let _ = session
        .advance(Some(mid_l2_ns), None, Some(HOST_DEADLINE))
        .expect("advance into L2");
    let (snap_label, _, _) = session
        .snapshot(Some("mid-l2".into()))
        .expect("in-memory snapshot");
    let _ = session
        .save_snapshot(Some("mid-l2-disk".into()), &snap_path)
        .expect("save v13 snapshot to disk");

    // In-place restore back to pre-L2 state and re-run to completion.
    session
        .restore(&pre_l2_label)
        .expect("restore live mid-L2 -> pre-L2 in place");
    let exit_pre = session
        .wait_exit(Some("l1"), Some(15_000_000_000), Some(HOST_DEADLINE))
        .expect("wait_exit after mid-L2 -> pre-L2 restore");
    let (out1, _) = session.logs("l1", LogStream::Output, 0).expect("logs 1");
    let (con1, _) = session.logs("l1", LogStream::Console, 0).expect("console 1");
    assert_eq!(
        exit_pre.exit_code,
        Some(0),
        "l1 failed after mid-L2 -> pre-L2 restore: {exit_pre:?}\noutput:\n{}\nconsole:\n{}",
        out1.join("\n"),
        con1.join("\n")
    );
    check(&session, &out1);

    // Restore in-memory mid-L2 snapshot and verify identical L2 RDTSC, RDMSR & output.
    session.restore(&snap_label).expect("restore in-memory snapshot");
    let exit2 = session
        .wait_exit(Some("l1"), Some(15_000_000_000), Some(HOST_DEADLINE))
        .expect("wait_exit after restore");
    assert_eq!(exit2.exit_code, Some(0), "l1 post-restore failed: {exit2:?}");
    let (out2, _) = session.logs("l1", LogStream::Output, 0).expect("logs 2");
    assert_eq!(out1, out2, "in-memory snapshot/restore diverged");

    let run1 = session.finish(Some(true), None).expect("finish run 1");
    assert!(run1.manifest.verdict.passed());

    // Reopen saved on-disk v13 snapshot in a fresh session and verify identical output.
    let mut reopened = ClusterSession::start_from_snapshot(
        home1.clone(),
        &snap_path,
        Some("nested-kvm-x86-reopened".into()),
        Keyframes::Take,
        false,
    )
    .expect("reopen saved v13 snapshot");
    let exit3 = reopened
        .wait_exit(Some("l1"), Some(15_000_000_000), Some(HOST_DEADLINE))
        .expect("wait_exit reopened");
    assert_eq!(exit3.exit_code, Some(0), "reopened l1 failed: {exit3:?}");
    let (out3, _) = reopened.logs("l1", LogStream::Output, 0).expect("logs 3");
    assert_eq!(out1, out3, "on-disk .csnap v13 restore diverged");
    drop(reopened);

    // Whole-machine bit-for-bit replay across every L0 keyframe (including nested_state).
    assert_replays_identically(&run1, &home1, "a run restored in place");

    // Run 2: completely independent run with identical seed/epoch must match bit-for-bit.
    let home2_dir = TempDir::new("home2");
    let home2 = Home::at(home2_dir.0.clone()).expect("home2");
    let mut session2 = ClusterSession::start(
        home2.clone(),
        guest,
        spec,
        Path::new("."),
        &opts,
    )
    .expect("start second nested_kvm cluster session");
    let exit_b = session2
        .wait_exit(Some("l1"), Some(15_000_000_000), Some(HOST_DEADLINE))
        .expect("wait_exit run 2");
    assert_eq!(exit_b.exit_code, Some(0));
    let (out_b, _) = session2.logs("l1", LogStream::Output, 0).expect("logs run 2");
    assert_eq!(out1, out_b, "independent runs produced different L2 outputs");
    let run2 = session2.finish(Some(true), None).expect("finish run 2");
    assert_eq!(
        run1.manifest.trace_hash, run2.manifest.trace_hash,
        "independent x86_64 nested_kvm runs had different trace hashes"
    );
    assert_replays_identically(&run2, &home2, "a run that was never restored");
}

#[test]
fn nested_kvm_x86_l2_probe_determinism_snapshot_and_replay() {
    assert_l2_program_is_deterministic("l2_x86_probe", 20_000_000, |_, lines| {
        assert_probe_lines(lines);
    });
}

/// An inner guest that spins, for a thread of the node or for another of its
/// own vCPUs, leaves the node its time: the clock moves, and what the guest
/// waits for gets to run.
#[test]
fn nested_kvm_x86_l2_spins_let_the_node_run() {
    assert_l2_program_is_deterministic("l2_x86_spin", 10_000_000, |_, lines| {
        assert!(
            lines.iter().any(|l| l == "L2_X86_SPIN_OK"),
            "missing L2_X86_SPIN_OK:\n{}",
            lines.join("\n")
        );
    });
}

/// An interrupt that waits for an inner guest to allow it comes when the
/// instruction after the guest's `STI` has run, and the guest is in no shadow
/// but the ones it cast, wherever an interrupt of the host's stops it.
#[test]
fn nested_kvm_x86_l2_takes_interrupts_where_it_allows_them() {
    assert_l2_program_is_deterministic("l2_x86_window", 10_000_000, |_, lines| {
        assert!(
            lines.iter().any(|l| l == "L2_X86_WINDOW_OK"),
            "missing L2_X86_WINDOW_OK:\n{}",
            lines.join("\n")
        );
    });
}

/// Asserts that the node's marks are `want`, in order, between those its init
/// makes of its program's start and end.
fn assert_marks(session: &ClusterSession, want: &[&str]) {
    let (marks, _) = session.logs("l1", LogStream::Mark, 0).expect("marks");
    // A filler of x's stands for a line's length, which matters, not its text.
    let marks: Vec<&str> = marks.iter().map(|m| m.trim_end_matches('x')).collect();
    let want = [&["falsim-start"], want, &["falsim-exit 0"]].concat();
    assert_eq!(marks, want, "the inner guest's marks");
}

/// An inner guest reaches the node's SDK by itself, through the memory of
/// `/dev/falsim-sdk`: its probe hits count in the node's coverage, and each
/// line it appends is a mark of the node, wherever in the image it goes on.
#[test]
fn nested_kvm_x86_l2_uses_the_nodes_sdk() {
    assert_l2_program_is_deterministic("l2_x86_sdk", 2_000_000, |session, lines| {
        assert!(
            lines.iter().any(|l| l == "L2_X86_SDK_OK"),
            "missing L2_X86_SDK_OK:\n{}",
            lines.join("\n")
        );
        let probes = session.probes().expect("probes");
        assert_eq!(probes.get("l2_sdk_probe"), Some(&1001), "{probes:?}");
        let small = [
            "l2 first",
            "l2 second",
            "l2 in halves",
            "l2 long ",
            "l2 across two pages",
            "l2 restored",
            "l2 mounted again",
        ];
        let large = ["l2 page "; 1024];
        let last = ["l2 once more", "l2 last words"];
        assert_marks(session, &[&small[..], &large, &last].concat());
    });
}

/// Packs `root` as an initramfs.
fn pack_initramfs(root: &Path, to: &Path) {
    let status = Command::new("sh")
        .args(["-c", "find . | LC_ALL=C sort | cpio -o -H newc --quiet > \"$0\""])
        .arg(to)
        .current_dir(root)
        .status()
        .expect("run cpio to pack an initramfs");
    assert!(status.success(), "packing {} failed: {status}", root.display());
}

fn build_stock_linux_fixture(
    guest: &Guest,
    stock: &Path,
    vcpus: u32,
    reboot_mode: &str,
    loglevel: u32,
    vmm_script: &str,
) -> (TempDir, TempDir, ClusterSpecFile) {
    let sources = repo_root().join("crates/falsim-core/tests/guest");
    let copy = |from: PathBuf, to: PathBuf, mode: u32| {
        use std::os::unix::fs::PermissionsExt;
        fs::copy(&from, &to).unwrap_or_else(|e| panic!("copying {}: {e}", from.display()));
        fs::set_permissions(&to, fs::Permissions::from_mode(mode)).expect("chmod");
    };

    let l2 = TempDir::new("stock-l2");
    install_busybox_from_initrd(&guest.initrd, &l2.0);
    for dir in ["dev", "proc", "falsim"] {
        fs::create_dir_all(l2.0.join(dir)).expect("create a mount point");
    }
    copy(stock.join("l2_linux_sdk"), l2.0.join("l2_linux_sdk"), 0o755);
    let mut init = fs::read_to_string(sources.join("l2_linux_init.sh")).expect("l2 init");
    if vcpus != 2 {
        init = init.replace(
            r#"[ "$cpus" = 2 ] || fail "$cpus CPUs came up, not 2""#,
            &format!(r#"[ "$cpus" = {vcpus} ] || fail "$cpus CPUs came up, not {vcpus}""#),
        );
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let dst = l2.0.join("init");
        fs::write(&dst, init).expect("write l2 init");
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).expect("chmod l2 init");
    }
    copy(repo_root().join("sdk/sh/falsim.sh"), l2.0.join("falsim.sh"), 0o644);

    let node = TempDir::new("stock-node");
    install_busybox_from_initrd(&guest.initrd, &node.0);
    pack_initramfs(&l2.0, &node.0.join("l2-initrd"));
    copy(stock.join("firecracker"), node.0.join("firecracker"), 0o755);
    copy(stock.join("vmlinux"), node.0.join("vmlinux"), 0o644);
    copy(sources.join(vmm_script), node.0.join("vmm.sh"), 0o755);
    let mut config = fs::read_to_string(sources.join("l2_linux_vm.json")).expect("the VM's config");
    if vcpus != 2 {
        config = config.replace("\"vcpu_count\": 2", &format!("\"vcpu_count\": {vcpus}"));
    }
    if reboot_mode != "k" {
        config = config.replace("reboot=k", &format!("reboot={reboot_mode}"));
    }
    if loglevel != 4 {
        config = config.replace("loglevel=4", &format!("loglevel={loglevel}"));
    }
    if on_intel() {
        // What XSAVE writes there depends on the host too: see "An inner VM on
        // Intel can see the host in `XINUSE`" in docs/design.md.
        config = config.replace(" rdinit=", " noxsave rdinit=");
        assert!(config.contains("noxsave"), "the VM's config has no rdinit=");
    }
    fs::write(node.0.join("vm.json"), config).expect("write the VM's config");

    let mut spec = l2_spec("stock-linux", &node.0, "/vmm.sh");
    spec.nodes[0].mem_mib = Some(512);
    (l2, node, spec)
}

/// A Linux nobody patched, in a VMM nobody patched, uses the node's SDK with
/// nothing but a mount: programs in it that know nothing of the VM count
/// probes and make marks, and a mark made right before a crash still counts,
/// up to the last the log has room for.
#[test]
fn nested_kvm_x86_stock_linux_uses_the_nodes_sdk() {
    let Some((guest, cpu)) = require_x86_nested_kvm_and_guest() else {
        return;
    };
    let Some(stock) = std::env::var_os("FALSIM_STOCK_VM")
        .map(PathBuf::from)
        .or_else(|| skip("FALSIM_STOCK_VM does not name a build of nix/stock-vm.nix"))
    else {
        return;
    };
    let (_l2, _node, spec) = build_stock_linux_fixture(&guest, &stock, 2, "k", 4, "l2_linux_vmm.sh");
    // By then the first VM is gone, and the second one's Linux boots.
    assert_l2_run_is_deterministic(&guest, cpu, &spec, 250_000_000, |session, lines| {
        let all = lines.join("\n");
        let said = |what: &str| lines.iter().filter(|l| l.trim_end() == what).count();
        assert_eq!(said("L2_LINUX_OK"), 2, "both VMs should come to their end:\n{all}");
        assert_eq!(said("L1_VM_ENDED 2"), 1, "the node's program did not end:\n{all}");
        let probes = session.probes().expect("probes");
        assert_eq!(probes.get("l2_linux_probe"), Some(&(2 * 1024)), "{probes:?}");
        let marks = [
            "falsim-sdk 1 sometimes hit l2_linux_c_mark",
            "falsim-sdk 1 sometimes hit l2-linux-sh-mark",
            "falsim-sdk 1 sometimes hit l2_linux_c_mark",
            "falsim-sdk 1 sometimes hit l2-linux-again",
            "falsim-sdk 1 sometimes hit l2_linux_log_end",
            "falsim-sdk 1 sometimes hit l2_linux_log_end",
        ];
        assert_marks(session, &[marks, marks].concat());
    });
}

/// Reproduces mid-L2-boot in-RAM checkpoint/rewind (exact WarmCluster
/// `DirtyLog::Off -> enable_dirty_log() -> checkpoint -> rewind` lifecycle):
/// boots VM 1 under `DirtyLog::Off`, promotes dirty logging and takes `root`,
/// rewinds across cold-page re-protection, captures mid-boot checkpoints while
/// stock Firecracker boots VM 2, records exact `ram_hashes()`, runs to
/// completion, rewinds in place, verifies bit-for-bit RAM equivalence and
/// identical L2 completion without `KVM_EXIT_SHUTDOWN`.
#[test]
fn nested_kvm_x86_stock_linux_mid_boot_checkpoint_rewind() {
    use falsim_core::cluster::prepare_cluster;
    use falsim_vmm::cluster::{Cluster, ClusterObserver, ClusterStop};
    use falsim_vmm::DirtyLog;
    use std::time::Instant;

    #[derive(Default)]
    struct OutputCollector {
        l1_bytes: Vec<u8>,
        stop_on_substr: Option<&'static str>,
        matched_stop: bool,
    }
    impl OutputCollector {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.l1_bytes).into_owned()
        }
        fn has_line(&self, want: &str) -> bool {
            self.text().lines().any(|l| l.trim_end() == want)
        }
    }
    impl ClusterObserver for OutputCollector {
        fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
            if node != 0 {
                return;
            }
            if let Ok(ev) = falsim_trace::Event::decode(step, record)
                && let falsim_trace::EventKind::Output { fd: 1 | 2, bytes } = ev.kind
            {
                self.l1_bytes.extend_from_slice(&bytes);
                if let Some(needle) = self.stop_on_substr
                    && self.text().contains(needle)
                {
                    self.matched_stop = true;
                }
            }
        }
        fn stop(&self) -> bool {
            self.matched_stop
        }
        fn stop_mid_slice(&self) -> bool {
            self.matched_stop
        }
    }

    let Some((guest, cpu)) = require_x86_nested_kvm_and_guest() else {
        return;
    };
    let Some(stock) = std::env::var_os("FALSIM_STOCK_VM")
        .map(PathBuf::from)
        .or_else(|| skip("FALSIM_STOCK_VM does not name a build of nix/stock-vm.nix"))
    else {
        return;
    };
    let (_l2, _node, mut spec) =
        build_stock_linux_fixture(&guest, &stock, 1, "t", 7, "l2_linux_mid_boot_rewind.sh");
    spec.sched_fuzz_ppm = 100_000;

    let opts = ClusterRunOptions {
        seed: 42,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        echo: false,
        ..ClusterRunOptions::default()
    };
    let home_dir = TempDir::new("stock-rewind");
    let home = Home::at(home_dir.0.clone()).expect("home");
    let spec_json = serde_json::to_string(&spec).expect("serialize spec");
    let prepared = prepare_cluster(&home, &guest, &spec, Path::new("."), &spec_json, &opts)
        .expect("prepare cluster");

    // Boot with DirtyLog::Off, matching WarmCluster::boot, then promote dirty
    // logging before VM 1 finishes so L1 stays alive (EFER.SVME == 1) across
    // VM 1's `reboot=t` teardown and our in-place rewind.
    let mut cluster = Cluster::boot(prepared.cluster_config, DirtyLog::Off)
        .expect("boot cluster DirtyLog::Off");
    let mut obs = OutputCollector::default();
    let out = cluster
        .run(
            &mut obs,
            Some(cluster.cluster_ns() + 10_000_000),
            Some(Instant::now() + HOST_DEADLINE),
        )
        .expect("initial L1 boot under DirtyLog::Off");
    assert_eq!(out.stop, ClusterStop::Paused, "cluster stopped early: {out:?}");
    assert!(
        !obs.text().contains("Linux version"),
        "expected L1 boot checkpoint before VM 1 banner"
    );

    // Promote DirtyLog::Off -> On and capture root.
    cluster.enable_dirty_log().expect("enable_dirty_log");
    let root_cp = cluster.checkpoint().expect("root checkpoint");
    let root_ns = cluster.cluster_ns();
    let root_hashes = cluster.ram_hashes().expect("root ram_hashes");

    // Rewind to root once so cold-page re-protection runs before VM 1.
    {
        let mut tmp_obs = OutputCollector::default();
        let _ = cluster
            .run(
                &mut tmp_obs,
                Some(root_ns + 2_000_000),
                Some(Instant::now() + HOST_DEADLINE),
            )
            .expect("warmup run");
        let _ = cluster.rewind(root_cp).expect("rewind to root");
        assert_eq!(
            cluster.ram_hashes().expect("post-root-rewind ram_hashes"),
            root_hashes,
            "root rewind corrupted guest RAM"
        );
    }

    // Advance until L2 Linux is well past early IDT setup and stop mid-slice
    // right on L1 serial output events (so L1 is in non-guest mode while
    // Firecracker's `fc_vcpu 0` has an active `vmcb12` with `VMCB_CLEAN` bits
    // set, matching how exploration fork checkpoints fire on L1 syscalls/probes).
    let mut base_obs = OutputCollector::default();
    let mut mid_cps = Vec::new();
    for marker in ["Serial: 8250", "loop: module loaded"] {
        base_obs.stop_on_substr = Some(marker);
        base_obs.matched_stop = false;
        let out = cluster
            .run(&mut base_obs, None, Some(Instant::now() + HOST_DEADLINE))
            .expect("advance until VM 1 marker");
        assert!(
            base_obs.matched_stop,
            "VM 1 never printed {marker:?} (stop={:?}):\n{}",
            out.stop,
            base_obs.text()
        );
        base_obs.stop_on_substr = None;
        base_obs.matched_stop = false;
        let cp = cluster.checkpoint().expect("mid-vm1 checkpoint");
        let hashes = cluster.ram_hashes().expect("mid-vm1 ram_hashes");
        mid_cps.push((marker, cp, hashes, base_obs.l1_bytes.len()));
    }
    assert!(!mid_cps.is_empty(), "captured no mid-VM1 checkpoints");

    // Advance through VM 1 completion (`reboot=t` zeroes IDTR in `vmcb02`) and
    // stop once Firecracker exits while L1 stays alive in `sleep 1` (no second
    // VM overwriting `last_vmcb12_gpa`, and no L1 poweroff clearing `EFER.SVME`).
    base_obs.stop_on_substr = Some("L1_VM_ENDED 1");
    base_obs.matched_stop = false;
    let out = cluster
        .run(&mut base_obs, None, Some(Instant::now() + HOST_DEADLINE))
        .expect("run baseline through VM 1 end");
    assert!(
        base_obs.matched_stop && base_obs.has_line("L2_LINUX_OK"),
        "baseline VM 1 did not finish cleanly (stop={:?}):\n{}",
        out.stop,
        base_obs.text()
    );
    base_obs.stop_on_substr = None;
    base_obs.matched_stop = false;
    let baseline_end_ns = cluster.cluster_ns();

    // Rewind to each mid-VM1 checkpoint twice (including a perturbed branch)
    // while L1 is live, verifying bit-for-bit RAM equivalence and full L2 boot
    // through L2_LINUX_OK without an immediate `KVM_EXIT_SHUTDOWN`.
    for (idx, &(marker, cp, ref expected_hashes, prefix_len)) in mid_cps.iter().enumerate() {
        for attempt in 1..=2u64 {
            let stats = cluster
                .rewind(cp)
                .unwrap_or_else(|e| panic!("rewind mid-vm1 ({marker}) attempt {attempt}: {e:#}"));
            let actual_hashes = cluster.ram_hashes().expect("post-rewind ram_hashes");
            assert_eq!(
                &actual_hashes, expected_hashes,
                "RAM mismatch immediately after rewinding to mid-vm1 ({marker}) attempt {attempt} (rewritten={})",
                stats.pages_rewritten
            );
            if attempt == 2 {
                let branch = falsim_vmm::net::BranchConfig {
                    seed: 279 + idx as u64,
                    schedule: 279 + idx as u64,
                    ..falsim_vmm::net::BranchConfig::default()
                };
                cluster.branch_in_place(&branch).expect("branch_in_place");
            }
            let mut post_obs = OutputCollector {
                stop_on_substr: Some("L1_VM_ENDED 1"),
                ..OutputCollector::default()
            };
            let out = cluster
                .run(&mut post_obs, None, Some(Instant::now() + HOST_DEADLINE))
                .expect("run after rewind");
            assert!(
                post_obs.matched_stop,
                "mid-vm1 ({marker}) attempt {attempt} never reached L1_VM_ENDED 1 (stop={:?}):\n{}",
                out.stop,
                post_obs.text()
            );
            assert!(
                post_obs.has_line("L2_LINUX_OK"),
                "mid-vm1 ({marker}) attempt {attempt} never reached L2_LINUX_OK (early L2 Shutdown?):\n{}",
                post_obs.text()
            );
            if attempt == 1 {
                assert_eq!(
                    cluster.cluster_ns(),
                    baseline_end_ns,
                    "mid-vm1 ({marker}) attempt 1 end time diverged from baseline"
                );
                assert_eq!(
                    post_obs.l1_bytes,
                    base_obs.l1_bytes[prefix_len..],
                    "mid-vm1 ({marker}) attempt 1 output diverged from baseline"
                );
            }
        }
    }

    // Confirm the same `reboot=t` stock Linux L2 workload stays deterministic
    // under `replay(CompareMachine::Every)`.
    assert_l2_run_is_deterministic(&guest, cpu, &spec, 2_000_000_000, |_session, lines| {
        assert_eq!(
            lines.iter().filter(|l| l.trim_end() == "L2_LINUX_OK").count(),
            1,
            "VM 1 must reach L2_LINUX_OK:\n{}",
            lines.join("\n")
        );
    });
}

fn install_busybox_from_initrd(initrd: &Path, root_dir: &Path) {
    let bin_dir = root_dir.join("bin");
    fs::create_dir_all(&bin_dir).expect("create /bin");
    fs::create_dir_all(root_dir.join("tmp")).expect("create /tmp");
    let extract = TempDir::new("initrd-busybox");
    let initrd_file = fs::File::open(initrd).expect("open initrd");
    let status = Command::new("cpio")
        .args(["-id", "--quiet", "falsim/tools/busybox", "./falsim/tools/busybox"])
        .current_dir(&extract.0)
        .stdin(initrd_file)
        .status()
        .expect("run cpio to extract busybox from initrd");
    assert!(status.success(), "cpio extract busybox failed: {status}");
    let extracted = extract.0.join("falsim/tools/busybox");
    let dst = bin_dir.join("busybox");
    fs::copy(&extracted, &dst).expect("copy busybox into /bin/busybox");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))
            .expect("chmod busybox");
        for applet in [
            "sh", "cat", "echo", "test", "ls", "ln", "mkdir", "mount", "reboot", "rm", "sleep",
            "basename", "true", "umount", "uname",
        ] {
            std::os::unix::fs::symlink("busybox", bin_dir.join(applet))
                .expect("symlink busybox applet");
        }
    }
}

#[test]
fn nested_kvm_x86_full_linux_l2_nested_falsim() {
    let Some((guest, cpu)) = require_x86_nested_kvm_and_guest() else {
        return;
    };
    let Some(linux_bin) = std::env::var_os("FALSIM_LINUX_BIN")
        .map(PathBuf::from)
        .or_else(|| skip("FALSIM_LINUX_BIN does not name a static x86_64 falsim binary"))
    else {
        return;
    };
    assert!(
        linux_bin.exists(),
        "FALSIM_LINUX_BIN does not exist: {}",
        linux_bin.display()
    );

    let root_dir = TempDir::new("nested-falsim-root");
    install_busybox_from_initrd(&guest.initrd, &root_dir.0);
    let opt_nested = root_dir.0.join("opt/nested");
    fs::create_dir_all(&opt_nested).expect("create /opt/nested");
    let falsim_dst = opt_nested.join("falsim");
    fs::copy(&linux_bin, &falsim_dst).expect("copy static falsim");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&falsim_dst, fs::Permissions::from_mode(0o755))
            .expect("chmod static falsim");
    }
    fs::copy(&guest.kernel, opt_nested.join("vmlinux")).expect("copy guest vmlinux");
    fs::copy(&guest.initrd, opt_nested.join("initrd")).expect("copy guest initrd");

    // Pack a tiny busybox EROFS root for the inner L2 VM so L1 does not need mkfs.erofs.
    let l2_root = TempDir::new("l2-busybox-root");
    install_busybox_from_initrd(&guest.initrd, &l2_root.0);
    for d in ["dev", "proc", "sys", "tmp"] {
        fs::create_dir_all(l2_root.0.join(d)).expect("create l2 root dir");
    }
    let l2_erofs = opt_nested.join("busybox.erofs");
    let erofs_out = Command::new("mkfs.erofs")
        .arg(&l2_erofs)
        .arg(&l2_root.0)
        .output()
        .expect("run mkfs.erofs for l2 root");
    assert!(
        erofs_out.status.success(),
        "mkfs.erofs failed: {}",
        String::from_utf8_lossy(&erofs_out.stderr)
    );

    let script = include_str!("guest/nested_falsim_x86.sh");
    let spec = ClusterSpecFile {
        name: "nested-falsim-x86".into(),
        mem_mib: Some(512),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(120_000),
        slice_us: Some(500),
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
        ebpf: Vec::new(),
        nodes: vec![NodeSpecFile {
            name: "l1".into(),
            ip: Some("10.0.0.1".into()),
            root: Some(root_dir.0.clone()),
            root_hash: None,
            image: None,
            build: None,
            packages: Vec::new(),
            entrypoint: None,
            cwd: None,
            command: vec!["/bin/sh".into(), "/tmp/nested_falsim_x86.sh".into()],
            env: vec![format!("FALSIM_L2_CPU={}", cpu.cli_name())],
            uid: None,
            gid: None,
            mem_mib: Some(512),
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
            nested_kvm: true,
            mounts: Vec::new(),
            files: vec![falsim_trace::cluster::NodeFileSpec {
                path: "/tmp/nested_falsim_x86.sh".into(),
                contents: script.into(),
                mode: None,
            }],
            aliases: Vec::new(),
            extra_hosts: Vec::new(),
        ebpf: Vec::new(),
        }],
    };

    let home_dir = TempDir::new("nested-falsim-home");
    let home = Home::at(home_dir.0.clone()).expect("home");
    let opts = ClusterRunOptions {
        seed: 42,
        schedule: 0,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Take,
        echo: false,
        ..ClusterRunOptions::default()
    };

    let mut session = ClusterSession::start(home.clone(), &guest, &spec, Path::new("."), &opts)
        .expect("start nested falsim session");
    let exit = session
        .wait_exit(
            Some("l1"),
            Some(90_000_000_000),
            Some(HOST_DEADLINE),
        )
        .expect("wait_exit nested falsim");
    let (out, _) = session.logs("l1", LogStream::Output, 0).expect("output");
    let (err, _) = session.logs("l1", LogStream::Console, 0).expect("console");
    assert_eq!(
        exit.exit_code,
        Some(0),
        "nested falsim L1 failed: {exit:?}\nstdout:\n{}\nstderr:\n{}",
        out.join("\n"),
        err.join("\n")
    );
    assert!(
        out.iter().any(|l| l.contains("L2_LINUX_KERNEL_OK")),
        "missing L2_LINUX_KERNEL_OK:\n{}",
        out.join("\n")
    );
    assert!(
        out.iter().any(|l| l.contains("L2_NESTED_FALSIM_X86_OK")),
        "missing L2_NESTED_FALSIM_X86_OK:\n{}",
        out.join("\n")
    );

    let run = session.finish(Some(true), None).expect("finish");
    let replayed = run
        .replay(&home, CompareMachine::Every)
        .expect("outer replay(Every)");
    assert!(
        replayed.identical,
        "outer L0 replay(Every) of full Linux L2 boot diverged: {replayed:?}"
    );
}
