//! End-to-end integration tests for immutable read-only ext4 rootfs backing via
//! both `/dev/pmem0` (local `.ext4` files) and read-only `virtio-blk` over
//! `nbd+unix://` (coexisting with writable `/data` `virtio-blk`), plus sharded
//! `falsim explore` (`--shard`, `--coverage-out`, `--report-out`,
//! `--known-probes-file`, `--progress json`) and `falsim merge-reports`.
//!
//! Skips cleanly when `/dev/kvm`, `FALSIM_KERNEL`/`FALSIM_INITRD`, `mkfs.ext4`,
//! or static `busybox` are unavailable.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use falsim_core::cluster::{ClusterRun, ClusterRunOptions, prepare_cluster};
use falsim_core::explore::ExploreReport;
use falsim_core::run::{CompareMachine, Keyframes};
use falsim_core::{Guest, Home};
use falsim_trace::cluster::{ClusterSpecFile, NetworkSpecFile, NodeSpecFile};
use falsim_vmm::{ClockSource, CpuModel};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "falsim-ro-ext4-nbd-{tag}-{}-{seq}",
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

fn require_env() -> Option<(Guest, CpuModel, PathBuf, PathBuf)> {
    let Ok(kvm) = falsim_vmm::kvm::open() else {
        eprintln!("skipped: /dev/kvm unavailable");
        return None;
    };
    let Ok(guest) = Guest::from_env() else {
        eprintln!("skipped: FALSIM_KERNEL / FALSIM_INITRD not set");
        return None;
    };
    let cpu = falsim_vmm::cpu::default_model(&kvm).expect("default cpu model");
    let Some(mkfs) = find_in_path("mkfs.ext4") else {
        eprintln!("skipped: mkfs.ext4 not found on PATH");
        return None;
    };
    let busybox = find_static_busybox()?;
    Some((guest, cpu, mkfs, busybox))
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_static_busybox() -> Option<PathBuf> {
    if let Some(p) = find_in_path("busybox")
        && let Ok(out) = Command::new("ldd").arg(&p).output()
    {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if text.contains("statically linked") || text.contains("not a dynamic executable") {
            return Some(p);
        }
    }
    eprintln!("skipped: static busybox not found on PATH");
    None
}

fn build_ext4_rootfs(dir: &Path, mkfs: &Path, busybox: &Path) -> PathBuf {
    let root_tree = dir.join("tree");
    fs::create_dir_all(root_tree.join("bin")).expect("create bin dir");
    fs::create_dir_all(root_tree.join("etc")).expect("create etc dir");
    for d in ["dev", "proc", "sys", "tmp", "run", "data"] {
        fs::create_dir_all(root_tree.join(d)).expect("create mountpoint dir");
    }
    let dst_bb = root_tree.join("bin/busybox");
    fs::copy(busybox, &dst_bb).expect("copy busybox");
    for applet in ["sh", "cat", "echo", "mkdir", "touch", "sync", "ls", "grep", "head", "wc", "sleep"] {
        std::os::unix::fs::symlink("busybox", root_tree.join("bin").join(applet))
            .expect("symlink busybox applet");
    }
    fs::write(root_tree.join("etc/marker.txt"), "immutable-ext4-root-ok\n")
        .expect("write marker file");

    let img_path = dir.join("rootfs.ext4");
    let status = Command::new(mkfs)
        .args(["-q", "-t", "ext4", "-b", "4096", "-O", "^has_journal", "-d"])
        .arg(&root_tree)
        .arg(&img_path)
        .arg("16M")
        .status()
        .expect("run mkfs.ext4");
    assert!(status.success(), "mkfs.ext4 failed with {status}");
    img_path
}

struct MockNbdServer {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockNbdServer {
    fn start(dir: &Path, data: Arc<Vec<u8>>) -> Self {
        let sock_path = dir.join("rootfs.nbd");
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind nbd unix socket");
        listener.set_nonblocking(true).expect("set nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let data_c = Arc::clone(&data);
                        workers.push(std::thread::spawn(move || serve_nbd_conn(stream, &data_c)));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        Self {
            sock_path,
            stop,
            handle: Some(handle),
        }
    }

    fn uri(&self) -> String {
        format!("nbd+unix://{}", self.sock_path.display())
    }
}

impl Drop for MockNbdServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.sock_path);
    }
}

fn serve_nbd_conn(mut stream: std::os::unix::net::UnixStream, data: &[u8]) {
    const NBDMAGIC: u64 = 0x4e42_444d_4147_4943;
    const IHAVEOPT: u64 = 0x4948_4156_454f_5054;
    const NBD_OPT_GO: u32 = 7;
    const NBD_REP_MAGIC: u64 = 0x0003_e889_0455_65a9;
    const NBD_REP_ACK: u32 = 1;
    const NBD_REP_INFO: u32 = 3;
    const NBD_INFO_EXPORT: u16 = 0;
    const NBD_REQ_MAGIC: u32 = 0x2560_9513;
    const NBD_SIMPLE_REP_MAGIC: u32 = 0x6744_6698;
    const NBD_CMD_READ: u16 = 0;
    const NBD_CMD_DISC: u16 = 2;

    let mut greeting = [0u8; 18];
    greeting[0..8].copy_from_slice(&NBDMAGIC.to_be_bytes());
    greeting[8..16].copy_from_slice(&IHAVEOPT.to_be_bytes());
    greeting[16..18].copy_from_slice(&0x0003u16.to_be_bytes());
    if stream.write_all(&greeting).is_err() {
        return;
    }
    let mut cflags = [0u8; 4];
    if stream.read_exact(&mut cflags).is_err() {
        return;
    }
    loop {
        let mut hdr = [0u8; 16];
        if stream.read_exact(&mut hdr).is_err() {
            return;
        }
        let opt = u32::from_be_bytes(hdr[8..12].try_into().expect("4 bytes"));
        let len = u32::from_be_bytes(hdr[12..16].try_into().expect("4 bytes")) as usize;
        let mut payload = vec![0u8; len];
        if stream.read_exact(&mut payload).is_err() {
            return;
        }
        if opt == NBD_OPT_GO {
            let mut info = [0u8; 12];
            info[0..2].copy_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
            info[2..10].copy_from_slice(&(data.len() as u64).to_be_bytes());
            info[10..12].copy_from_slice(&0x0003u16.to_be_bytes());

            let mut rep = [0u8; 20];
            rep[0..8].copy_from_slice(&NBD_REP_MAGIC.to_be_bytes());
            rep[8..12].copy_from_slice(&NBD_OPT_GO.to_be_bytes());
            rep[12..16].copy_from_slice(&NBD_REP_INFO.to_be_bytes());
            rep[16..20].copy_from_slice(&(info.len() as u32).to_be_bytes());
            if stream.write_all(&rep).is_err() || stream.write_all(&info).is_err() {
                return;
            }
            rep[12..16].copy_from_slice(&NBD_REP_ACK.to_be_bytes());
            rep[16..20].copy_from_slice(&0u32.to_be_bytes());
            if stream.write_all(&rep).is_err() {
                return;
            }
            break;
        }
    }

    loop {
        let mut req = [0u8; 28];
        if stream.read_exact(&mut req).is_err() {
            return;
        }
        let magic = u32::from_be_bytes(req[0..4].try_into().expect("4 bytes"));
        if magic != NBD_REQ_MAGIC {
            return;
        }
        let cmd = u16::from_be_bytes(req[6..8].try_into().expect("2 bytes"));
        let handle = &req[8..16];
        let offset = u64::from_be_bytes(req[16..24].try_into().expect("8 bytes")) as usize;
        let len = u32::from_be_bytes(req[24..28].try_into().expect("4 bytes")) as usize;
        match cmd {
            NBD_CMD_READ => {
                let mut rep = [0u8; 16];
                rep[0..4].copy_from_slice(&NBD_SIMPLE_REP_MAGIC.to_be_bytes());
                rep[8..16].copy_from_slice(handle);
                if offset + len <= data.len() {
                    if stream.write_all(&rep).is_err()
                        || stream.write_all(&data[offset..offset + len]).is_err()
                    {
                        return;
                    }
                } else {
                    rep[4..8].copy_from_slice(&5u32.to_be_bytes());
                    if stream.write_all(&rep).is_err() {
                        return;
                    }
                }
            }
            NBD_CMD_DISC => return,
            _ => {
                let mut rep = [0u8; 16];
                rep[0..4].copy_from_slice(&NBD_SIMPLE_REP_MAGIC.to_be_bytes());
                rep[4..8].copy_from_slice(&1u32.to_be_bytes());
                rep[8..16].copy_from_slice(handle);
                if stream.write_all(&rep).is_err() {
                    return;
                }
            }
        }
    }
}

fn make_node(root: String, root_hash: Option<String>, disk_mib: Option<u64>, cmd: &str) -> NodeSpecFile {
    NodeSpecFile {
        name: "n1".into(),
        ip: Some("10.0.0.10".into()),
        root: Some(PathBuf::from(root)),
        root_hash,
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
        clock_skew_ms: 0,
        clock_drift_ppm: 0,
        role: Some("driver".into()),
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
        files: Vec::new(),
        mounts: Vec::new(),
        aliases: Vec::new(),
        extra_hosts: Vec::new(),
        ebpf: Vec::new(),
    }
}

#[test]
fn ext4_pmem_and_nbd_root_blk_coexist_with_data_disk_replay_and_sharded_explore() {
    let Some((guest, cpu, mkfs, busybox)) = require_env() else {
        return;
    };
    let tmp = TempDir::new("e2e");
    let ext4_path = build_ext4_rootfs(&tmp.0, &mkfs, &busybox);
    let ext4_bytes = fs::read(&ext4_path).expect("read ext4");
    let hash_before = blake3::hash(&ext4_bytes).to_hex().to_string();

    let guest_cmd = "set -e; \
        MARKER=$(cat /etc/marker.txt); \
        test \"$MARKER\" = \"immutable-ext4-root-ok\"; \
        sleep 0.05; \
        echo overlay-write > /tmp/o.txt; \
        test \"$(cat /tmp/o.txt)\" = \"overlay-write\"; \
        echo persistent-write > /data/d.txt; \
        sync; \
        test \"$(cat /data/d.txt)\" = \"persistent-write\"; \
        echo PASS_ALL";

    // 1. Local immutable .ext4 file on /dev/pmem0 + writable /data virtio-blk.
    let home_pmem = Home::at(tmp.0.join("home-pmem")).expect("create pmem home");
    let spec_pmem = ClusterSpecFile {
        name: "ext4-pmem".into(),
        network: NetworkSpecFile::default(),
        packages: Vec::new(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(15_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        nodes: vec![make_node(
            ext4_path.display().to_string(),
            None,
            Some(8),
            guest_cmd,
        )],
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
    };
    let spec_pmem_json = serde_json::to_string(&spec_pmem).expect("serialize pmem spec");
    let opts = ClusterRunOptions {
        seed: 7,
        schedule: 0,
        fault_window_from_ns: 0,
        fault_window_until_ns: u64::MAX,
        epoch: Some(1_700_000_000),
        cpu,
        clock: ClockSource::Exits,
        mem_mib_override: None,
        cores_override: None,
        max_virtual_ms_override: None,
        nemesis_enabled: false,
        buggify_enabled: false,
        jitter_ns: None,
        link_overrides: Vec::new(),
        keyframes: Keyframes::Take,
        echo: false,
        wall_timeout: Some(Duration::from_secs(60)),
        parent: None,
        fast_restart: None,
        sched_fuzz_ppm: None,
        source_mount_overrides: Default::default(),
    };
    let prepared_pmem =
        prepare_cluster(&home_pmem, &guest, &spec_pmem, &tmp.0, &spec_pmem_json, &opts)
            .expect("prepare ext4 pmem cluster");
    assert!(!prepared_pmem.manifest.nodes[0].root_blk);
    let run_pmem = ClusterRun::record(
        &home_pmem,
        &prepared_pmem,
        Keyframes::Take,
        false,
        Some(Duration::from_secs(60)),
    )
    .expect("record ext4 pmem cluster");
    assert!(!run_pmem.manifest.verdict.failed(), "{:?}", run_pmem.manifest.verdict);
    let replay_pmem = run_pmem
        .replay(&home_pmem, CompareMachine::Every)
        .expect("replay ext4 pmem cluster");
    assert!(replay_pmem.identical, "ext4 pmem replay diverged: {replay_pmem:?}");

    // 2. Read-only ext4 over nbd+unix:// (virtio-blk "falsim-root") + writable /data ("falsum-vda").
    let nbd = MockNbdServer::start(&tmp.0, Arc::new(ext4_bytes));
    let home_nbd = Home::at(tmp.0.join("home-nbd")).expect("create nbd home");
    let pinned_hash = format!("cladefs:test/rootfs@1:{hash_before}");
    let spec_nbd = ClusterSpecFile {
        name: "ext4-nbd".into(),
        network: NetworkSpecFile::default(),
        packages: Vec::new(),
        mem_mib: Some(128),
        cores: Some(1),
        stop_when: Some("driver".into()),
        max_virtual_ms: Some(15_000),
        slice_us: None,
        sched_fuzz_ppm: 0,
        nodes: vec![make_node(
            nbd.uri(),
            Some(pinned_hash.clone()),
            Some(8),
            guest_cmd,
        )],
        faults: Vec::new(),
        nemesis: None,
        corpus_in: None,
        corpus_out: None,
        trigger_probes: Vec::new(),
        trigger_uprobes: false,
        ebpf: Vec::new(),
    };
    let spec_nbd_json = serde_json::to_string_pretty(&spec_nbd).expect("serialize nbd spec");
    let prepared_nbd =
        prepare_cluster(&home_nbd, &guest, &spec_nbd, &tmp.0, &spec_nbd_json, &opts)
            .expect("prepare ext4 nbd cluster");
    assert!(prepared_nbd.manifest.nodes[0].root_blk);
    let run_nbd = ClusterRun::record(
        &home_nbd,
        &prepared_nbd,
        Keyframes::Take,
        false,
        Some(Duration::from_secs(60)),
    )
    .expect("record ext4 nbd cluster");
    assert!(!run_nbd.manifest.verdict.failed(), "{:?}", run_nbd.manifest.verdict);
    let replay_nbd = run_nbd
        .replay(&home_nbd, CompareMachine::Every)
        .expect("replay ext4 nbd cluster");
    assert!(replay_nbd.identical, "ext4 nbd replay diverged: {replay_nbd:?}");

    // Backing ext4 image bytes must remain 100% untouched.
    let hash_after = blake3::hash(&fs::read(&ext4_path).expect("re-read ext4"))
        .to_hex()
        .to_string();
    assert_eq!(hash_before, hash_after, "backing ext4 image was mutated");

    // 3. Sharded CLI explore (0/2 and 1/2) over nbd+unix:// + --progress json +
    // --known-probes-file + --coverage-out + `falsim merge-reports`.
    let spec_nbd_path = tmp.0.join("spec-nbd.json");
    fs::write(&spec_nbd_path, &spec_nbd_json).expect("write spec-nbd.json");
    let probes_path = tmp.0.join("known-probes.json");
    fs::write(&probes_path, r#"["never_hit_probe"]"#).expect("write known-probes.json");

    let falsim_bin = env!("CARGO_BIN_EXE_falsim");
    let mut shard_reports = Vec::new();
    let mut shard_digests = Vec::new();
    for idx in 0..2 {
        let rep_path = tmp.0.join(format!("shard-{idx}.json"));
        let cov_path = tmp.0.join(format!("cov-{idx}.json"));
        let out = Command::new(falsim_bin)
            .env("FALSIM_HOME", home_nbd.root())
            .env("FALSIM_KERNEL", &guest.kernel)
            .env("FALSIM_INITRD", &guest.initrd)
            .args([
                "--progress",
                "json",
                "explore",
            ])
            .arg(&spec_nbd_path)
            .args([
                "--mode",
                "flat",
                "--branches",
                "4",
                "--warm-ms",
                "20",
                "--seed",
                "42",
                "--jobs",
                "1",
                "--clock",
                "exits",
                "--all",
                "--shard",
                &format!("{idx}/2"),
                "--known-probes-file",
            ])
            .arg(&probes_path)
            .arg("--report-out")
            .arg(&rep_path)
            .arg("--coverage-out")
            .arg(&cov_path)
            .arg("--json")
            .output()
            .expect("spawn falsim explore");
        assert!(
            out.status.success(),
            "shard {idx} explore failed ({}):\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr_str.lines().any(|l| l.contains(r#""type":"progress""#)),
            "expected NDJSON progress line on stderr, got:\n{stderr_str}"
        );
        let report: ExploreReport =
            serde_json::from_slice(&out.stdout).expect("parse explore stdout JSON");
        assert_eq!(report.total_branches, 2);
        assert_eq!(report.passed, 2);
        assert_eq!(report.failed, 0);
        assert_eq!(report.shard_index, Some(idx));
        assert_eq!(report.shard_count, Some(2));
        if idx == 1 {
            assert!(
                report.warm_cache_hit,
                "expected warm-root cache hit across shards via pinned root_hash"
            );
        }
        assert!(rep_path.is_file());
        assert!(cov_path.is_file());
        shard_reports.push(rep_path);
        shard_digests.push(cov_path);
    }

    let merged_json_path = tmp.0.join("merged.json");
    let merged_html = tmp.0.join("merged.html");
    let merge_out = Command::new(falsim_bin)
        .args(["merge-reports"])
        .args(&shard_reports)
        .arg("--coverage")
        .args(&shard_digests)
        .arg("-o")
        .arg(&merged_json_path)
        .arg("--report-html")
        .arg(&merged_html)
        .arg("--json")
        .output()
        .expect("spawn falsim merge-reports");
    assert!(
        merge_out.status.success(),
        "merge-reports failed: {}",
        String::from_utf8_lossy(&merge_out.stderr)
    );
    let merged: ExploreReport =
        serde_json::from_slice(&merge_out.stdout).expect("parse merged JSON");
    assert_eq!(merged.total_branches, 4);
    assert_eq!(merged.passed, 4);
    assert_eq!(merged.failed, 0);
    assert_eq!(merged.unreached_probes, vec!["never_hit_probe"]);
    assert!(merged_html.is_file());
    assert!(merged_json_path.is_file());
}
