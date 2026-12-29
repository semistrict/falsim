//! Before/after benchmark for fast pre-mount snapshot crash-restarts:
//! 1. Per-restart wall latency (`FaultKind::Crash` + `FaultKind::Restart` +
//!    ext4 mount + workload start) for cold boot (`fast_restart = false`) vs
//!    reusable pre-mount checkpoint (`fast_restart = true`).
//! 2. Multi-process `ExplorePool` throughput (branches/sec) across `j=1, 4, 8`
//!    (and `j=16` when available) with scheduled crash-restarts enabled.

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Result, ensure};
use falsim_core::cluster::{ClusterRunOptions, PreparedClusterTemplate};
use falsim_core::explore::ExplorePool;
use falsim_core::{Guest, Home};
use falsim_trace::cluster::ClusterSpecFile;
use falsim_trace::{Event, EventKind};
use falsim_vmm::cluster::{BranchConfig, Cluster, ClusterObserver, ClusterStop};
use falsim_vmm::net::FaultKind;
use falsim_vmm::DirtyLog;

#[derive(Default)]
struct BootCountObserver {
    srv_stdout: Vec<u8>,
}

impl BootCountObserver {
    fn srv_boot_lines(&self) -> usize {
        String::from_utf8_lossy(&self.srv_stdout)
            .lines()
            .filter(|l| l.starts_with("SRV_BOOT "))
            .count()
    }
}

impl ClusterObserver for BootCountObserver {
    fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
        if node == 0
            && let Ok(ev) = Event::decode(step, record)
            && let EventKind::Output { bytes, .. } = ev.kind
        {
            self.srv_stdout.extend_from_slice(&bytes);
        }
    }
}

fn resolve_guest() -> Result<Guest> {
    let kernel = std::env::var("FALSIM_KERNEL")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/work/kernel/vmlinux"));
    let initrd = std::env::var("FALSIM_INITRD")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/work/initrd-fast/initrd"));
    Ok(Guest {
        kernel,
        initrd,
        kernel_debug: None,
    })
}

fn make_crash_spec(with_scheduled_restarts: bool) -> ClusterSpecFile {
    let faults = if with_scheduled_restarts {
        serde_json::json!([
            { "at_ms": 220, "kind": "crash", "node": "srv" },
            { "at_ms": 250, "kind": "restart", "node": "srv" },
            { "at_ms": 520, "kind": "crash", "node": "srv" },
            { "at_ms": 550, "kind": "restart", "node": "srv" },
        ])
    } else {
        serde_json::json!([])
    };
    let drv_cmd = if with_scheduled_restarts {
        "sleep 0.75; echo DONE"
    } else {
        "sleep 5; echo DONE"
    };
    serde_json::from_value(serde_json::json!({
        "name": "bench-crash-restart",
        "mem_mib": 128,
        "cores": 1,
        "stop_when": "driver",
        "max_virtual_ms": 10000,
        "network": {
            "latency_ms": 1,
            "jitter_us": 100
        },
        "faults": faults,
        "nodes": [
            {
                "name": "srv",
                "role": "service",
                "disk_mib": 32,
                "disk_mount": "/data",
                "command": [
                    "/bin/sh",
                    "-c",
                    "echo boot >> /data/boots; sync; echo SRV_BOOT $(wc -l < /data/boots); while true; do sleep 0.05; done"
                ]
            },
            {
                "name": "drv",
                "role": "driver",
                "command": [
                    "/bin/sh",
                    "-c",
                    drv_cmd
                ]
            }
        ]
    }))
    .expect("valid benchmark ClusterSpecFile")
}

fn measure_single_restarts(
    tpl: &PreparedClusterTemplate,
    fast_restart: bool,
    iters: usize,
) -> Result<(f64, Vec<f64>)> {
    let mut cfg = tpl.materialize_config(1, 0, 0..u64::MAX, false, false, false);
    for n in &mut cfg.nodes {
        n.config.fast_restart = fast_restart;
    }
    let mut cl = Cluster::boot(cfg, DirtyLog::Off)?;
    let mut obs = BootCountObserver::default();
    let warm = cl.run(&mut obs, Some(150_000_000), None)?;
    ensure!(
        warm.stop == ClusterStop::Paused && cl.cluster_ns() >= 150_000_000,
        "warmup did not reach 150ms interval: stop={:?} ns={}",
        warm.stop,
        cl.cluster_ns()
    );
    ensure!(
        obs.srv_boot_lines() == 1,
        "expected 1 initial SRV_BOOT after warmup, got {}",
        obs.srv_boot_lines()
    );

    let mut ms = Vec::with_capacity(iters);
    let mut first_ms = 0.0;
    for i in 0..iters {
        let before_boots = obs.srv_boot_lines();
        cl.apply_fault_now(&FaultKind::Crash { node: 0 }, &mut obs)?;
        let t0 = Instant::now();
        cl.apply_fault_now(&FaultKind::Restart { node: 0 }, &mut obs)?;
        let until = cl.cluster_ns() + 120_000_000;
        let step_out = cl.run(&mut obs, Some(until), None)?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        ensure!(
            step_out.stop == ClusterStop::Paused && cl.cluster_ns() >= until,
            "iteration {i} ended early: stop={:?} ns={} expected_until={until}",
            step_out.stop,
            cl.cluster_ns()
        );
        ensure!(
            obs.srv_boot_lines() == before_boots + 1,
            "iteration {i} service did not finish mounting /data (boots {} -> {})",
            before_boots,
            obs.srv_boot_lines()
        );
        if i == 0 {
            first_ms = elapsed_ms;
        } else {
            ms.push(elapsed_ms);
        }
    }
    let (fast_c, cold_c) = cl.node_restart_counts(0);
    if fast_restart {
        ensure!(
            fast_c == iters as u64 && cold_c == 0,
            "expected {iters} fast restarts and 0 cold fallbacks, got ({fast_c}, {cold_c})"
        );
    } else {
        ensure!(
            fast_c == 0 && cold_c == iters as u64,
            "expected 0 fast restarts and {iters} cold restarts, got ({fast_c}, {cold_c})"
        );
    }
    println!(
        "    fast_restart={fast_restart:<5} counts=(fast={fast_c}, cold={cold_c}) first={first_ms:.1}ms steady_avg={:.1}ms steady_min={:.1}ms steady_max={:.1}ms",
        ms.iter().sum::<f64>() / ms.len().max(1) as f64,
        ms.iter().copied().fold(f64::INFINITY, f64::min),
        ms.iter().copied().fold(0.0_f64, f64::max),
    );
    Ok((first_ms, ms))
}

fn measure_explore_pool(
    tpl: &PreparedClusterTemplate,
    fast_restart: bool,
    workers: usize,
    trials: usize,
) -> Result<f64> {
    let mut cfg = tpl.materialize_config(1, 0, 0..u64::MAX, false, false, false);
    for n in &mut cfg.nodes {
        n.config.fast_restart = fast_restart;
    }
    let mut pool = ExplorePool::spawn(&cfg, 120_000_000, workers)?;
    let branches: Vec<BranchConfig> = (0..trials as u64)
        .map(|i| BranchConfig {
            seed: i + 10,
            schedule: i + 10,
            fault_window: 0..u64::MAX,
            ..BranchConfig::default()
        })
        .collect();
    // Warm up 1 branch per worker so lazy template creation is amortized.
    let warmup = pool.run_branches(&branches[..workers], None, None, |_| {})?;
    let warm_ok = warmup
        .iter()
        .filter(|o| o.passed && o.stop == ClusterStop::Completed)
        .count();

    let t0 = Instant::now();
    let outcomes = pool.run_branches(&branches, None, None, |_| {})?;
    let dur = t0.elapsed();
    let rate = outcomes.len() as f64 / dur.as_secs_f64();
    let ok = outcomes
        .iter()
        .filter(|o| o.passed && o.stop == ClusterStop::Completed)
        .count();
    let avg_wall =
        outcomes.iter().map(|o| o.wall_ms).sum::<u64>() as f64 / outcomes.len().max(1) as f64;
    let avg_rw_ms = outcomes.iter().map(|o| o.rewind_us).sum::<u64>() as f64
        / outcomes.len().max(1) as f64
        / 1000.0;
    println!(
        "    fast_restart={fast_restart:<5} j={workers:>2}: {:>6.2}s ({:>6.2} br/s) avg_wall={avg_wall:.1}ms avg_rw={avg_rw_ms:.2}ms ok={ok}/{trials} (warm_ok={warm_ok}/{workers})",
        dur.as_secs_f64(),
        rate,
    );
    ensure!(
        warm_ok == workers && ok == trials,
        "benchmark pool had failing branches: fast_restart={fast_restart} j={workers} ok={ok}/{trials} warm_ok={warm_ok}/{workers}"
    );
    Ok(rate)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("cluster") {
        match args.get(2).map(String::as_str) {
            Some("_worker") => return falsim_vmm::cluster::run_process_worker_stdio(),
            Some("_explore-worker") => return falsim_core::explore::run_explore_worker_stdio(),
            _ => {}
        }
    }
    let guest = resolve_guest()?;
    let tmp = std::env::temp_dir().join(format!("falsim-bench-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let home = Home::at(tmp.join("home"))?;
    let opts = ClusterRunOptions {
        epoch: Some(1_700_000_000),
        ..ClusterRunOptions::default()
    };

    let ncpus = std::thread::available_parallelism().map_or(1, usize::from);
    println!(
        "=== Falsim Fast Pre-Mount Crash-Restart Benchmark (arch={}, cpus={ncpus}) ===",
        std::env::consts::ARCH
    );

    let single_spec = make_crash_spec(false);
    let single_src = serde_json::to_string(&single_spec)?;
    let single_tpl =
        PreparedClusterTemplate::prepare(&home, &guest, &single_spec, &tmp, &single_src, &opts)?;

    println!("\n[1] Per-restart wall time (Crash + Restart + ext4 mount + 120ms VT, 6 cycles):");
    let (_, cold_ms) = measure_single_restarts(&single_tpl, false, 6)?;
    let (_, fast_ms) = measure_single_restarts(&single_tpl, true, 6)?;
    let cold_avg = cold_ms.iter().sum::<f64>() / cold_ms.len() as f64;
    let fast_avg = fast_ms.iter().sum::<f64>() / fast_ms.len() as f64;
    println!(
        "    --> steady-state restart speedup: {:.2}x ({cold_avg:.1} ms -> {fast_avg:.1} ms)",
        cold_avg / fast_avg
    );

    let pool_spec = make_crash_spec(true);
    let pool_src = serde_json::to_string(&pool_spec)?;
    let pool_tpl =
        PreparedClusterTemplate::prepare(&home, &guest, &pool_spec, &tmp, &pool_src, &opts)?;

    println!("\n[2] ExplorePool throughput with 2 crash-restarts + ext4 recovery per branch:");
    let mut worker_counts: Vec<usize> = vec![1, 4, 8, 16]
        .into_iter()
        .filter(|&w| w <= ncpus)
        .collect();
    if worker_counts.is_empty() {
        worker_counts.push(1);
    }
    for w in worker_counts {
        let trials = (w * 6).max(12);
        let cold_rate = measure_explore_pool(&pool_tpl, false, w, trials)?;
        let fast_rate = measure_explore_pool(&pool_tpl, true, w, trials)?;
        println!(
            "    --> j={w:>2} explore speedup: {:.2}x ({cold_rate:.2} -> {fast_rate:.2} br/s)",
            fast_rate / cold_rate
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
