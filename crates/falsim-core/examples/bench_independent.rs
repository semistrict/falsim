//! Exercise the normal fork cache across edits with fresh sessions.
#[path = "independent/workload.rs"]
mod workload;

use anyhow::{Context, Result};
use falsim_core::Guest;
use std::fs;

fn run(chrome: bool, timing: bool) -> Result<()> {
    let root = std::env::current_dir()?
        .join("target")
        .join(format!("independent-{}", std::process::id()));
    fs::create_dir_all(root.parent().context("missing parent")?)?;
    fs::create_dir(&root)?;
    let result = if timing {
        measure(&root, chrome)
    } else {
        workload::exercise(&root, chrome, Guest::from_env()?, Default::default())
    };
    let cleanup = fs::remove_dir_all(root);
    result?;
    Ok(cleanup?)
}

fn main() -> Result<()> {
    run(
        std::env::args().any(|a| a == "--chrome"),
        std::env::args().any(|a| a == "--timing"),
    )
}

fn measure(root: &std::path::Path, chrome: bool) -> Result<()> {
    use falsim_core::cluster_session::ClusterSession;
    use falsim_core::guest_control::{ForkRunOptions, run_fork_tree, try_run_fork_tree_for_guest};
    use std::time::Instant;

    let mut guest = Guest::from_env()?;
    let mut opts = falsim_core::cluster::ClusterRunOptions::default();
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        opts.cpu = falsim_vmm::cpu::default_model(&falsim_vmm::kvm::open()?)?;
    }
    let (home, spec, mut options, app) = workload::prepare(root, chrome, &mut guest, &mut opts)?;
    opts.echo = false;
    options.echo = false;
    let trial = |label: &str, options: &ForkRunOptions, count, hit| -> Result<()> {
        let start = Instant::now();
        let report = match try_run_fork_tree_for_guest(&home, options, &guest, &spec, root)? {
            Some(hit) => hit,
            None => run_fork_tree(
                ClusterSession::start(home.clone(), &guest, &spec, root, &opts)?,
                options,
            )?,
        };
        let elapsed = start.elapsed().as_secs_f64() * 1000.;
        anyhow::ensure!(
            report.cache_hit == hit
                && report.total_leaves == count
                && report.passed_leaves == count,
            "{report:?}"
        );
        let slowest = report
            .branches
            .iter()
            .map(|b| b.wall_ms)
            .max()
            .unwrap_or_default();
        let sum = report.branches.iter().map(|b| b.wall_ms).sum::<u64>();
        // Read timings after stopping the clock. A restored session starts
        // its own clock after restore and stops it before publication.
        let mut active = 0;
        for branch in report.branches.iter().filter(|b| b.wall_ms != 0) {
            let id = branch.cluster_id.as_deref().context("missing recording")?;
            let run = falsim_core::cluster::ClusterRun::find(&home, id)?;
            active += run.manifest.outcome.context("missing outcome")?.wall_ms;
        }
        println!(
            "{label},{elapsed:.3},{},{sum},{slowest},{active}",
            report.wall_ms
        );
        Ok(())
    };
    trial("cold", &options, 1, false)?;
    trial("single", &options, 1, true)?;
    fs::write(
        root.join("browser/tests/response.mjs"),
        include_bytes!("independent/response.mjs"),
    )?;
    trial("add", &options, 2, false)?;
    for _ in 0..3 {
        trial("unchanged", &options, 2, true)?;
    }
    let mut parallel = options.clone();
    parallel.max_workers = Some(2);
    parallel.force_record = true;
    trial("parallel", &parallel, 2, true)?;
    fs::write(root.join("browser/setup"), "bob")?;
    trial("setup", &options, 2, false)?;
    fs::write(&app, fs::read_to_string(&app)?.replace("v1", "v2"))?;
    trial("app", &options, 2, false)?;
    Ok(())
}
