//! SanCov counter-arena benchmark: measures rewind latency, dirty
//! `pages_rewritten`, keyframe size, and exploration `branches/sec` for a
//! cluster running a binary with a 2 MiB SanCov counter section.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use falsim_core::cluster::{ClusterRunOptions, PreparedClusterTemplate};
use falsim_core::explore::{
    EdgeBuckets, EdgePauseMode, ExploreMode, ExploreSpecOptions, SancovFilter,
    explore_cluster_spec,
};
use falsim_core::{Guest, Home, Keyframes};
use falsim_trace::cluster::ClusterSpecFile;
use falsim_vmm::cluster::{BranchConfig, Cluster, ClusterObserver};
use falsim_vmm::snapshot::{Pages, ZERO_PAGE};
use falsim_vmm::{ClockSource, CpuModel, DirtyLog};

#[derive(Default)]
struct MemPages {
    inner: Mutex<HashMap<[u8; 32], Vec<u8>>>,
}

impl Pages for MemPages {
    fn put_all(&mut self, pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
        let mut map = self.inner.lock().expect("mem pages lock");
        let mut hashes = Vec::with_capacity(pages.len());
        for page in pages {
            if page.iter().all(|&b| b == 0) {
                hashes.push(ZERO_PAGE);
            } else {
                let h = *blake3::hash(page).as_bytes();
                map.entry(h).or_insert_with(|| page.to_vec());
                hashes.push(h);
            }
        }
        Ok(hashes)
    }

    fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()> {
        if *hash == ZERO_PAGE {
            out.fill(0);
            return Ok(());
        }
        let map = self.inner.lock().expect("mem pages lock");
        let bytes = map.get(hash).context("page missing from MemPages")?;
        out.copy_from_slice(bytes);
        Ok(())
    }
}

struct TraceCollectObserver {
    records: Vec<Vec<(u64, Vec<u8>)>>,
}

impl TraceCollectObserver {
    fn new(nodes: usize) -> Self {
        Self {
            records: vec![Vec::new(); nodes],
        }
    }
}

impl ClusterObserver for TraceCollectObserver {
    fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
        self.records[node].push((step, record.to_vec()));
    }
}

struct NoopObserver;
impl ClusterObserver for NoopObserver {}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn resolve_guest() -> Result<Guest> {
    let kernel = std::env::var("FALSIM_KERNEL")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            #[cfg(target_arch = "aarch64")]
            {
                PathBuf::from("target/arm64-guest/Image")
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                PathBuf::from("target/guest/vmlinux")
            }
        });
    let initrd = std::env::var("FALSIM_INITRD")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            #[cfg(target_arch = "aarch64")]
            {
                PathBuf::from("target/arm64-guest/initrd")
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                PathBuf::from("target/guest/initrd")
            }
        });
    Ok(Guest {
        kernel,
        initrd,
        kernel_debug: None,
    })
}

fn build_sancov_guest(root: &Path) -> Result<()> {
    let repo = repo_root();
    let sdk = repo.join("sdk/c");
    let guest_src = repo.join("crates/falsim-core/tests/guest/sancov_bench_guest.c");
    let ld = sdk.join("falsim-cov.ld");
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());
    std::fs::create_dir_all(root)?;
    let out = root.join("sancov_bench_guest");
    let ld_arg = format!("-Wl,-T,{}", ld.display());
    let status = Command::new(&clang)
        .args([
            "-static",
            "-O2",
            "-fsanitize-coverage=inline-8bit-counters,pc-table",
            "-fno-sanitize-link-runtime",
            &ld_arg,
            "-I",
        ])
        .arg(&sdk)
        .arg(&guest_src)
        .arg(sdk.join("falsim-cov.c"))
        .arg("-o")
        .arg(&out)
        .status()
        .with_context(|| format!("running {clang} to build sancov_bench_guest"))?;
    if !status.success() {
        bail!("{clang} failed to build sancov_bench_guest: {status}");
    }
    Ok(())
}

fn make_spec(root: &Path, touch_pages: u32) -> ClusterSpecFile {
    let root_s = root.to_string_lossy().into_owned();
    let pages_s = touch_pages.to_string();
    serde_json::from_value(serde_json::json!({
        "name": "sancov-bench-2n",
        "mem_mib": 128,
        "cores": 1,
        "stop_when": "all",
        "max_virtual_ms": 5000,
        "network": {
            "latency_ms": 2,
            "jitter_us": 200,
        },
        "nodes": [
            {
                "name": "svc0",
                "root": root_s,
                "command": ["/sancov_bench_guest", pages_s],
                "role": "service",
            },
            {
                "name": "svc1",
                "root": root_s,
                "command": ["/sancov_bench_guest", pages_s],
                "role": "service",
            },
        ],
    }))
    .expect("valid benchmark ClusterSpecFile JSON")
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("cluster")
        && args.get(2).map(String::as_str) == Some("_explore-worker")
    {
        return falsim_core::explore::run_explore_worker_stdio();
    }
    let guest = resolve_guest()?;
    let tmp_dir = std::env::temp_dir().join(format!("falsim-bench-sancov-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let root_dir = tmp_dir.join("root");
    build_sancov_guest(&root_dir)?;
    let home = Home::at(tmp_dir.join("home"))?;

    let touch_pages = 400u32;
    let spec = make_spec(&root_dir, touch_pages);
    let spec_src = serde_json::to_string(&spec)?;
    let base_opts = ClusterRunOptions {
        seed: 1,
        epoch: Some(1_700_000_000),
        cpu: CpuModel::Host,
        clock: ClockSource::Exits,
        keyframes: Keyframes::Skip,
        ..ClusterRunOptions::default()
    };

    let tpl = PreparedClusterTemplate::prepare(&home, &guest, &spec, &tmp_dir, &spec_src, &base_opts)?;

    // 1. Keyframe page count and serialized size (warm-root full + post-branch delta).
    let mut mem_pages = MemPages::default();
    let mut kf_cluster = Cluster::boot(
        tpl.materialize_config(1, 0, 0..u64::MAX, false, false, false),
        DirtyLog::On,
    )?;
    let mut collector = TraceCollectObserver::new(2);
    let _ = kf_cluster.run(&mut collector, Some(40_000_000), None)?;
    let kf_warm = kf_cluster.keyframe(&mut mem_pages, None, &[None, None])?;
    let warm_pages_n0 = kf_warm.nodes[0].keyframe.as_ref().map_or(0, |k| k.pages.len());
    let warm_pages_n1 = kf_warm.nodes[1].keyframe.as_ref().map_or(0, |k| k.pages.len());
    let warm_kf_bytes = bincode::serialize(&kf_warm)?.len();
    let warm_store_pages = mem_pages.inner.lock().expect("lock").len();

    let p0 = kf_warm.nodes[0].keyframe.as_ref().map(|k| k.step);
    let p1 = kf_warm.nodes[1].keyframe.as_ref().map(|k| k.step);
    let _ = kf_cluster.run(&mut collector, None, None)?;
    let kf_delta = kf_cluster.keyframe(&mut mem_pages, Some(kf_warm.cluster_step), &[p0, p1])?;
    let delta_pages_n0 = kf_delta.nodes[0].keyframe.as_ref().map_or(0, |k| k.pages.len());
    let delta_pages_n1 = kf_delta.nodes[1].keyframe.as_ref().map_or(0, |k| k.pages.len());
    let delta_kf_bytes = bincode::serialize(&kf_delta)?.len();
    let total_store_pages = mem_pages.inner.lock().expect("lock").len();

    // Verify restore_in_place from end back to warm-root keyframe (5 cycles).
    let mut rip_times_us = Vec::new();
    let mut rip_pages = Vec::new();
    for _ in 0..5 {
        let t0 = Instant::now();
        let st = kf_cluster.restore_in_place(std::slice::from_ref(&kf_warm), &mem_pages, &collector.records)?;
        rip_times_us.push(t0.elapsed().as_micros() as u64);
        rip_pages.push(st.pages_rewritten);
        let mut noop = NoopObserver;
        let _ = kf_cluster.run(&mut noop, None, None)?;
    }
    let avg_rip_us = rip_times_us.iter().sum::<u64>() as f64 / rip_times_us.len() as f64;
    let avg_rip_pages = rip_pages.iter().sum::<usize>() as f64 / rip_pages.len() as f64;
    drop(kf_cluster);

    // 2. Warm checkpoint / rewind latency and dirty pages_rewritten (20 cycles).
    let mut rw_cluster = Cluster::boot(
        tpl.materialize_config(1, 0, 0..u64::MAX, false, false, false),
        DirtyLog::On,
    )?;
    let mut noop = NoopObserver;
    let _ = rw_cluster.run(&mut noop, Some(40_000_000), None)?;
    let root_cp = rw_cluster.checkpoint()?;
    let ram_before = rw_cluster.ram_hashes()?;
    let cov_at_root = rw_cluster.coverage()?;
    let sancov_modules_root: u32 = cov_at_root
        .iter()
        .flatten()
        .map(|c| c.stats.sancov_modules)
        .sum();

    let mut rw_us = Vec::new();
    let mut rw_pages = Vec::new();
    let mut run_us = Vec::new();
    let mut edges_seen = 0usize;
    for i in 0..20u64 {
        let branch = BranchConfig {
            seed: i + 100,
            schedule: i + 1,
            fault_window: 0..u64::MAX,
            ..BranchConfig::default()
        };
        let t_rw = Instant::now();
        let st = rw_cluster.rewind_with_branch(root_cp, &branch)?;
        rw_us.push(t_rw.elapsed().as_micros() as u64);
        rw_pages.push(st.pages_rewritten);
        let t_run = Instant::now();
        let _ = rw_cluster.run(&mut noop, None, None)?;
        run_us.push(t_run.elapsed().as_micros() as u64);
        if i == 0 {
            edges_seen = rw_cluster
                .coverage()?
                .iter()
                .flatten()
                .map(|c| c.edges_reached())
                .sum();
        }
    }
    // Final rewind to verify ram_hash invariance and measure steady-state rewind.
    let t_check = Instant::now();
    let final_st = rw_cluster.rewind(root_cp)?;
    rw_us.push(t_check.elapsed().as_micros() as u64);
    rw_pages.push(final_st.pages_rewritten);
    let ram_after = rw_cluster.ram_hashes()?;
    assert_eq!(ram_before, ram_after, "ram_hash diverged after rewind");
    drop(rw_cluster);

    // Drop the very first rewind (which rewinds from anchor with 0 dirty pages).
    let steady_rw_us = &rw_us[1..];
    let steady_rw_pages = &rw_pages[1..];
    let mut sorted_rw_us = steady_rw_us.to_vec();
    sorted_rw_us.sort_unstable();
    let avg_rw_us = steady_rw_us.iter().sum::<u64>() as f64 / steady_rw_us.len() as f64;
    let p50_rw_us = sorted_rw_us[sorted_rw_us.len() / 2];
    let max_rw_us = *sorted_rw_us.last().unwrap_or(&0);
    let avg_rw_pages = steady_rw_pages.iter().sum::<usize>() as f64 / steady_rw_pages.len() as f64;
    let avg_run_us = run_us.iter().sum::<u64>() as f64 / run_us.len() as f64;

    // 3. Full `explore_cluster_spec` throughput: sancov=services --edge-buckets afl (j=1 and j=4)
    //    and sancov=none (j=4).
    let run_explore = |jobs: usize,
                       branches: usize,
                       sancov_filter: SancovFilter,
                       edge_buckets: EdgeBuckets|
     -> Result<falsim_core::explore::ExploreReport> {
        let explore_home = Home::at(tmp_dir.join(format!("explore-j{jobs}-{branches}-{:?}", edge_buckets)))?;
        let opts = ExploreSpecOptions {
            mode: ExploreMode::Guided,
            warm_ms: 40,
            warm_until_signal: None,
            quiesce_ms: 0,
            warm_cache: false,
            branches,
            time_budget: None,
            sample_ms: 50,
            edge_buckets,
            sancov_filter,
            seed: 42,
            jobs,
            epoch: Some(1_700_000_000),
            cpu: CpuModel::Host,
            clock: ClockSource::Exits,
            mem_mib_override: None,
            cores_override: None,
            max_virtual_ms_override: None,
            nemesis_enabled: false,
            buggify_enabled: false,
            jitter_ns: None,
            link_overrides: Vec::new(),
            disk_faults: None,
            run_all: true,
            max_failure_groups: None,
            abort_on_systematic_failure: false,
            strict_properties: false,
            edge_pause_ppm: 0,
            edge_pause_mode: EdgePauseMode::Uniform,
            sched_fuzz_ppm: 0,
            record_failure: false,
            record_max_groups: None,
            minimize: false,
            minimize_max_trials: None,
            minimize_budget: None,
            minimize_out: None,
            repro_out: None,
            report_html: None,
            wall_timeout: Some(Duration::from_secs(60)),
            sites_from: Vec::new(),
            known_probes: Vec::new(),
            trigger_probes: Vec::new(),
            shard: None,
            report_out: None,
            coverage_out: None,
            corpus_in: None,
            corpus_out: None,
        };
        explore_cluster_spec(&explore_home, &guest, &spec, &tmp_dir, &spec_src, &opts, |_| {})
    };

    let rep_afl_j1 = run_explore(1, 40, SancovFilter::Services, EdgeBuckets::Afl)?;
    let rep_afl_j4 = run_explore(4, 120, SancovFilter::Services, EdgeBuckets::Afl)?;
    let rep_none_j4 = run_explore(4, 120, SancovFilter::None, EdgeBuckets::Presence)?;

    let summary = serde_json::json!({
        "workload": "sancov-bench-2n (2 MiB counter section, 400 pages/branch/node)",
        "sancov_modules_root": sancov_modules_root,
        "edges_reached_branch0": edges_seen,
        "keyframe": {
            "warm_pages_total": warm_pages_n0 + warm_pages_n1,
            "warm_pages_n0": warm_pages_n0,
            "warm_pages_n1": warm_pages_n1,
            "warm_kf_bytes": warm_kf_bytes,
            "warm_store_pages": warm_store_pages,
            "delta_pages_total": delta_pages_n0 + delta_pages_n1,
            "delta_pages_n0": delta_pages_n0,
            "delta_pages_n1": delta_pages_n1,
            "delta_kf_bytes": delta_kf_bytes,
            "total_store_pages": total_store_pages,
            "restore_in_place_avg_us": avg_rip_us,
            "restore_in_place_avg_pages": avg_rip_pages,
        },
        "rewind": {
            "avg_us": avg_rw_us,
            "p50_us": p50_rw_us,
            "max_us": max_rw_us,
            "avg_pages_rewritten": avg_rw_pages,
            "avg_branch_run_us": avg_run_us,
        },
        "explore": {
            "afl_j1_branches_per_sec": rep_afl_j1.branches_per_sec,
            "afl_j1_features": rep_afl_j1.features,
            "afl_j1_elapsed_ms": rep_afl_j1.elapsed_ms,
            "afl_j4_branches_per_sec": rep_afl_j4.branches_per_sec,
            "afl_j4_features": rep_afl_j4.features,
            "afl_j4_elapsed_ms": rep_afl_j4.elapsed_ms,
            "none_j4_branches_per_sec": rep_none_j4.branches_per_sec,
            "none_j4_features": rep_none_j4.features,
            "none_j4_elapsed_ms": rep_none_j4.elapsed_ms,
        }
    });

    println!("{}", serde_json::to_string_pretty(&summary)?);
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(())
}
