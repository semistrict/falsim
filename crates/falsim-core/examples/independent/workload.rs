//! Exercise the normal fork cache across edits with fresh sessions.
use anyhow::{Context, Result, ensure};
use falsim_core::cluster::{ClusterRun, ClusterRunOptions};
use falsim_core::cluster_session::ClusterSession;
use falsim_core::guest_control::{ForkRunOptions, run_fork_tree, try_run_fork_tree_for_guest};
use falsim_core::run::CompareMachine;
use falsim_core::session_db::{
    SNAPSHOT_KIND_SAVED, SNAPSHOT_KIND_STARTUP, SessionDb, cluster_db_path,
};
use falsim_core::{Guest, Home};
use std::fs;
use std::path::Path;

pub(crate) fn exercise(
    root: &Path,
    chrome: bool,
    mut guest: Guest,
    mut opts: ClusterRunOptions,
) -> Result<()> {
    let (home, spec, options, app) = prepare(root, chrome, &mut guest, &mut opts)?;
    let snapshots = || -> Result<_> {
        let path = cluster_db_path(home.entry_dir().context("missing entry")?);
        let mut db = SessionDb::open_readonly(&path)?;
        let mut rows = db.load_all_snapshots_by_kind(SNAPSHOT_KIND_SAVED)?;
        rows.extend(db.load_all_snapshots_by_kind(SNAPSHOT_KIND_STARTUP)?);
        Ok(rows)
    };
    if !chrome {
        fs::write(root.join("browser/setup"), "fail")?;
        for _ in 0..2 {
            let failed = run_fork_tree(
                ClusterSession::start(home.clone(), &guest, &spec, root, &opts)?,
                &options,
            )?;
            ensure!(failed.failed_leaves == 1 && failed.branches.is_empty());
            ensure!(snapshots()?.is_empty(), "failed setup leaked a checkpoint");
        }
        let filter = falsim_core::cluster::ClusterPruneFilter {
            keep: Some(0),
            ..Default::default()
        };
        let pruned = falsim_core::cluster::prune_clusters(&home, &filter, false)?;
        ensure!(
            !pruned.removed.is_empty(),
            "failed setup runs were not pruned"
        );
        falsim_core::gc::collect(&home, falsim_core::gc::Act::Remove)?;
        fs::write(root.join("browser/setup"), "alice")?;
    }
    let trial = |expected: &str, leaves, hit, options: &ForkRunOptions| -> Result<ClusterRun> {
        let report = match try_run_fork_tree_for_guest(&home, options, &guest, &spec, root)? {
            Some(hit) => hit,
            None => run_fork_tree(
                ClusterSession::start(home.clone(), &guest, &spec, root, &opts)?,
                options,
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
    trial("RESULT alice v1", 1, false, &options)?;
    let mut cold = snapshots()?;
    cold.sort_by_key(|s| s.snap_id);
    ensure!(cold.len() == 3, "expected two signals and one fork");
    let ready = cold[0].snap_id;
    let login = cold[1].snap_id;
    drop(cold);
    fs::write(
        root.join("browser/tests/response.mjs"),
        include_bytes!("response.mjs"),
    )?;
    let discovery = trial("RESULT alice v1", 2, false, &options)?;
    let added = snapshots()?;
    ensure!(
        added.len() == 4 && added.iter().any(|s| s.parent_id == Some(login)),
        "discovery did not resume after login"
    );
    drop(added);
    fs::write(root.join("browser/setup"), "bob")?;
    let setup = trial("RESULT bob v1", 2, false, &options)?;
    let changed = snapshots()?;
    ensure!(
        changed.len() == 6 && changed.iter().any(|s| s.parent_id == Some(ready)),
        "setup did not resume after browser startup"
    );
    drop(changed);
    if !chrome {
        // Alter one byte inside a valid output record, preserving the frame
        // length, step, and record count used by the startup journal.
        let mut db = SessionDb::open_readwrite(&cluster_db_path(
            home.entry_dir().context("missing entry")?,
        ))?;
        let stream = format!("snap:{ready}");
        let mut traces = [
            db.load_node_trace(&stream, 0)?,
            db.load_node_trace(&stream, 1)?,
        ];
        let original = traces.clone();
        let marker = b"BROWSER READY";
        let (record, offset) = traces[1]
            .iter_mut()
            .find_map(|(_, record)| {
                let offset = record
                    .windows(marker.len())
                    .position(|bytes| bytes == marker)?;
                Some((record, offset))
            })
            .context("missing browser output at startup")?;
        record[offset] ^= 1;
        db.write_node_traces(&stream, &traces)?;
        fs::write(root.join("browser/setup"), "carol")?;
        trial("RESULT carol v1", 2, false, &options)?;
        ensure!(snapshots()?.len() == 9, "damaged startup trace was reused");
        ensure!(falsim_core::gc::collect(&home, falsim_core::gc::Act::DryRun).is_err());
        db.write_node_traces(&stream, &original)?;
    }
    let user = if chrome { "bob" } else { "carol" };
    eprintln!("Editing the app");
    fs::write(&app, fs::read_to_string(&app)?.replace("v1", "v2"))?;
    let edited = trial(&format!("RESULT {user} v2"), 2, false, &options)?;
    trial(&format!("RESULT {user} v2"), 2, true, &options)?;
    let mut replay_runs = vec![discovery, setup, edited];
    if !chrome {
        eprintln!("Editing a leaf");
        fs::write(root.join("browser/leaf"), "changed leaf\n")?;
        let partial = try_run_fork_tree_for_guest(&home, &options, &guest, &spec, root)?
            .context("editing a leaf invalidated login")?;
        ensure!(
            partial.passed_leaves == 2
                && partial.branches[1]
                    .driver_logs
                    .iter()
                    .any(|line| line.contains("changed leaf")),
            "{partial:?}"
        );
        let serial = partial
            .branches
            .iter()
            .map(|branch| {
                ClusterRun::find(
                    &home,
                    branch
                        .cluster_id
                        .as_deref()
                        .context("missing serial recording")?,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        eprintln!("Forcing fresh recordings");
        let mut forced = options.clone();
        forced.force_record = true;
        forced.max_workers = Some(2);
        let replayed = try_run_fork_tree_for_guest(&home, &forced, &guest, &spec, root)?
            .context("missing forced fork")?;
        ensure!(replayed.passed_leaves == 2);
        for branch in &replayed.branches {
            let run = ClusterRun::find(
                &home,
                branch
                    .cluster_id
                    .as_deref()
                    .context("missing parallel recording")?,
            )?;
            ensure!(
                run.manifest.trace_hash.is_some()
                    && run.manifest.trace_hash == serial[branch.index].manifest.trace_hash
            );
            replay_runs.push(run);
        }
        eprintln!("Finished forced recordings");
    }
    let mut cold_snapshots = 0;
    if !chrome {
        // A new connection to the driver before its first signal invalidates
        // the previously independent worker, even though its files match.
        fs::write(&app, fs::read_to_string(&app)?.replace("v2", "v3"))?;
        let retry = trial("RESULT carol v3", 2, false, &options)?;
        let fresh = ForkRunOptions {
            cache_key: Some("fresh".into()),
            max_workers: Some(1),
            ..Default::default()
        };
        let before = snapshots()?.len();
        let cold = trial("RESULT carol v3", 2, false, &fresh)?;
        cold_snapshots = snapshots()?.len() - before;
        ensure!(cold_snapshots >= 3);
        ensure!(
            retry.manifest.trace_hash.is_some()
                && retry.manifest.trace_hash == cold.manifest.trace_hash,
            "retry differs from cold execution"
        );
        replay_runs.push(retry);
    }
    fs::rename(root.join("app"), root.join("app-offline"))?;
    fs::rename(root.join("browser"), root.join("browser-offline"))?;
    for run in replay_runs {
        let replay = run.replay(&home, CompareMachine::Every)?;
        ensure!(replay.identical, "replay diverged: {replay:?}");
    }
    if !chrome {
        use std::io::Write;
        fs::rename(root.join("app-offline"), root.join("app"))?;
        fs::rename(root.join("browser-offline"), root.join("browser"))?;
        let mut other = guest.clone();
        other.initrd = root.join("other-initrd");
        fs::copy(&guest.initrd, &other.initrd)?;
        fs::OpenOptions::new()
            .append(true)
            .open(&other.initrd)?
            .write_all(&[0; 4])?;
        ensure!(
            try_run_fork_tree_for_guest(&home, &options, &other, &spec, root)?.is_none(),
            "stale fork after selecting a different initrd"
        );
        // Padding changes the boot bytes without changing the path or guest files.
        fs::OpenOptions::new()
            .append(true)
            .open(&guest.initrd)?
            .write_all(&[0; 4])?;
        ensure!(
            try_run_fork_tree_for_guest(&home, &options, &guest, &spec, root)?.is_none(),
            "stale fork after initrd replacement"
        );
        fs::remove_file(root.join("browser/tests/response.mjs"))?;
        let before = snapshots()?.len();
        trial("RESULT carol v3", 1, false, &options)?;
        ensure!(
            snapshots()?.len() == before + cold_snapshots,
            "stale startup after initrd replacement"
        );
        let filter = falsim_core::cluster::ClusterPruneFilter {
            keep: Some(0),
            ..Default::default()
        };
        falsim_core::cluster::prune_clusters(&home, &filter, false)?;
        let before = snapshots()?;
        falsim_core::gc::collect(&home, falsim_core::gc::Act::DryRun)?;
        ensure!(snapshots()? == before);
        falsim_core::gc::collect(&home, falsim_core::gc::Act::Remove)?;
        let kept = snapshots()?;
        let mut db =
            SessionDb::open_readonly(&cluster_db_path(home.entry_dir().context("missing entry")?))?;
        ensure!(
            kept.len() < before.len(),
            "no obsolete startup snapshots removed"
        );
        for old in before.iter().filter(|row| !kept.contains(row)) {
            ensure!(old.kind == SNAPSHOT_KIND_STARTUP);
            ensure!(!kept.iter().any(|row| row.parent_id == Some(old.snap_id)));
            let stream = format!("snap:{}", old.snap_id);
            ensure!(db.load_node_trace(&stream, 1)?.is_empty());
            ensure!(db.load_net_events(&stream)?.is_empty());
            ensure!(
                db.load_snapshots_by_kind(
                    falsim_core::session_db::SNAPSHOT_KIND_KEYFRAME,
                    Some(&stream)
                )?
                .is_empty()
            );
        }
        drop(db);
        trial("RESULT carol v3", 1, true, &options)?;
    }
    Ok(())
}

pub(crate) fn prepare(
    root: &Path,
    chrome: bool,
    guest: &mut Guest,
    opts: &mut ClusterRunOptions,
) -> Result<(
    Home,
    falsim_trace::cluster::ClusterSpecFile,
    ForkRunOptions,
    std::path::PathBuf,
)> {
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
    if chrome {
        fs::copy(fixtures.join(service), &app)?;
    } else {
        fs::write(&app, include_bytes!("service.sh"))?;
        let initrd = root.join("initrd");
        // The replacement test needs a writable copy even for read-only Nix inputs.
        std::io::copy(
            &mut fs::File::open(&guest.initrd)?,
            &mut fs::File::create_new(&initrd)?,
        )?;
        guest.initrd = initrd;
    }
    fs::write(root.join("browser/client.sh"), include_bytes!("client.sh"))?;
    fs::write(root.join("browser/leaf"), "original leaf\n")?;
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
            follow_external_symlinks: false,
        });
    }
    opts.echo = true;
    opts.epoch = Some(1780000000);
    let options = ForkRunOptions {
        cache_key: Some("source-suite".into()),
        max_workers: Some(1),
        echo: true,
        ..Default::default()
    };
    Ok((home, spec, options, app))
}
