//! Exercise the normal fork cache across edits with fresh sessions.
use anyhow::{Context, Result, ensure};
use falsim_core::cluster::{ClusterRun, ClusterRunOptions};
use falsim_core::cluster_session::ClusterSession;
use falsim_core::guest_control::{ForkRunOptions, run_fork_tree, try_run_fork_tree_for_spec};
use falsim_core::run::CompareMachine;
use falsim_core::session_db::{SNAPSHOT_KIND_SAVED, SessionDb, cluster_db_path};
use falsim_core::{Guest, Home};
use std::fs;
use std::path::Path;

fn exercise(root: &Path, chrome: bool) -> Result<()> {
    let home = if chrome {
        // Share the existing Playwright OCI cache across invocations.
        Home::open()?.with_entry_point(&root.join("suite"))?
    } else {
        Home::at(root.to_owned())?.with_entry_point(&root.join("suite"))?
    };
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/independent");
    fs::create_dir(root.join("app"))?;
    fs::create_dir_all(root.join("browser/tests"))?;
    let service = if chrome { "service.mjs" } else { "service.sh" };
    let app = root.join("app").join(service);
    fs::copy(fixtures.join(service), &app)?;
    fs::copy(fixtures.join("client.sh"), root.join("browser/client.sh"))?;
    fs::write(root.join("browser/setup"), "alice")?;
    let mut spec: falsim_trace::cluster::ClusterSpecFile =
        serde_json::from_value(serde_json::json!({
            "name":"independent", "mem_mib":128, "max_virtual_ms":30000, "stop_when":"driver",
            "network":{"latency_ms":1},
            "nodes":[
                {"name":"app","role":"service","command":["/bin/sh","/src/service.sh"],
                 "mounts":[{"source":"app","target":"/src","read_only":true}]},
                {"name":"browser","role":"driver","command":["/bin/sh","/src/client.sh"],
                 "mounts":[{"source":"browser","target":"/src","read_only":true}]}
            ]
        }))?;
    if chrome {
        let app = &mut spec.nodes[0];
        app.image = Some("docker-daemon:falsim-bench-playwright:local".into());
        app.mem_mib = Some(384);
        app.command = vec!["node".into(), "/src/service.mjs".into()];
        let driver = &mut spec.nodes[1];
        driver.image = Some("docker-daemon:falsim-bench-playwright:local".into());
        driver.mem_mib = Some(1024);
        driver.command = vec!["node".into(), "/build/browser.mjs".into()];
        driver.env = vec!["HOME=/tmp".into()];
        driver.mounts.push(falsim_trace::cluster::SourceMount {
            source: fixtures.join("browser.mjs"),
            target: "/build/browser.mjs".into(),
            read_only: true,
        });
    }
    let opts = ClusterRunOptions {
        echo: true,
        epoch: Some(1780000000),
        ..Default::default()
    };

    let guest = Guest::from_env()?;
    let options = ForkRunOptions {
        cache_key: Some("source-suite".into()),
        max_workers: Some(1),
        echo: true,
        ..Default::default()
    };
    let snapshots = || -> Result<_> {
        let path = cluster_db_path(home.entry_dir().context("missing entry")?);
        let mut db = SessionDb::open_readonly(&path)?;
        db.load_all_snapshots_by_kind(SNAPSHOT_KIND_SAVED)
    };
    let trial = |expected: &str, leaves, hit| -> Result<ClusterRun> {
        let report = match try_run_fork_tree_for_spec(&home, &options, Some((&spec, root)))? {
            Some(hit) => hit,
            None => run_fork_tree(
                ClusterSession::start(home.clone(), &guest, &spec, root, &opts)?,
                &options,
            )?,
        };
        eprintln!("{expected} in {}ms", report.wall_ms);
        ensure!(
            report.cache_hit == hit
                && report.total_leaves == leaves
                && report.passed_leaves == leaves,
            "{report:?}"
        );
        let run = ClusterRun::find(
            &home,
            report.branches[0]
                .cluster_id
                .as_deref()
                .context("no recording")?,
        )?;
        let browser = run.node_run("browser")?;
        let trace = browser.trace()?;
        let output = trace
            .events
            .iter()
            .filter_map(|e| match &e.kind {
                falsim_trace::EventKind::Output { bytes, .. } => {
                    Some(String::from_utf8_lossy(bytes))
                }
                _ => None,
            })
            .collect::<String>();
        ensure!(output.contains(expected), "unexpected output {output}");
        Ok(run)
    };
    trial("RESULT alice v1", 1, false)?;
    let mut cold = snapshots()?;
    cold.sort_by_key(|s| s.snap_id);
    ensure!(cold.len() == 3, "expected two signals and one fork");
    let ready = cold[0].snap_id;
    let login = cold[1].snap_id;
    drop(cold);
    fs::copy(
        fixtures.join("response.mjs"),
        root.join("browser/tests/response.mjs"),
    )?;
    trial("RESULT alice v1", 2, false)?;
    let added = snapshots()?;
    ensure!(
        added.len() == 4 && added.iter().any(|s| s.parent_id == Some(login)),
        "discovery did not resume after login"
    );
    drop(added);
    fs::write(root.join("browser/setup"), "bob")?;
    trial("RESULT bob v1", 2, false)?;
    let changed = snapshots()?;
    ensure!(
        changed.len() == 6 && changed.iter().any(|s| s.parent_id == Some(ready)),
        "setup did not resume after browser startup"
    );
    drop(changed);
    fs::write(&app, fs::read_to_string(&app)?.replace("v1", "v2"))?;
    let edited = trial("RESULT bob v2", 2, false)?;
    trial("RESULT bob v2", 2, true)?;
    fs::rename(root.join("app"), root.join("app-offline"))?;
    fs::rename(root.join("browser"), root.join("browser-offline"))?;
    let replay = edited.replay(&home, CompareMachine::Every)?;
    ensure!(replay.identical, "replay diverged: {replay:?}");
    Ok(())
}

fn run(chrome: bool) -> Result<()> {
    let root = std::env::current_dir()?
        .join("target")
        .join(format!("independent-{}", std::process::id()));
    fs::create_dir_all(root.parent().context("missing parent")?)?;
    fs::create_dir(&root)?;
    let result = exercise(&root, chrome);
    let cleanup = fs::remove_dir_all(root);
    result?;
    Ok(cleanup?)
}

fn main() -> Result<()> {
    run(std::env::args().any(|a| a == "--chrome"))
}

#[test]
fn startup_reuse_and_offline_replay() -> Result<()> {
    if Guest::from_env().is_err() || (cfg!(target_os = "linux") && !Path::new("/dev/kvm").exists())
    {
        eprintln!("skipping independent startup without guest artifacts and a hypervisor");
        return Ok(());
    }
    run(false)
}
