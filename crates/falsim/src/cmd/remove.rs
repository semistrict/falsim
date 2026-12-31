//! The `falsim` subcommands that remove runs, and the images and pages no
//! run uses any more.

use std::process::ExitCode;

use anyhow::Result;
use falsim_core::Home;

use crate::{RUN_HELP, RUN_LONG_HELP, show};

/// The arguments of `falsim prune`.
#[derive(clap::Args)]
pub(crate) struct PruneArgs {
    #[arg(help = RUN_HELP, long_help = RUN_LONG_HELP)]
    #[arg(requires = "identical", conflicts_with = "ClusterPruneArgs")]
    pub(crate) run: Option<String>,
    #[command(flatten)]
    pub(crate) filter: super::cluster::ClusterPruneArgs,
    /// Remove forks whose trace is the same as an older fork's in the
    /// family, or the run's own.
    #[arg(long, requires = "run")]
    pub(crate) identical: bool,
    /// Show what would be removed and remove nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Print the ids removed as one JSON array on standard output, for
    /// programs such as the desktop app.
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) fn prune(home: &Home, args: PruneArgs) -> Result<ExitCode> {
    let PruneArgs {
        run,
        filter,
        identical: _,
        dry_run,
        json,
    } = args;
    let Some(run) = run else {
        return super::cluster::prune(home, filter, dry_run, json);
    };
    let removals = falsim_core::prune::prune_identical_recordings(home, &run, dry_run)?;
    if json {
        let ids: Vec<&str> = removals.iter().map(|r| r.id.as_str()).collect();
        println!("{}", serde_json::json!(ids));
        return Ok(ExitCode::SUCCESS);
    }
    let verb = if dry_run { "would remove" } else { "removed" };
    for r in &removals {
        println!("{verb} {}: the same trace as {}", r.id, r.same_as);
    }
    if removals.is_empty() {
        eprintln!(
            "{} no fork of {} needs pruning",
            crate::color::stderr().prefix(),
            run
        );
        return Ok(ExitCode::SUCCESS);
    }
    if !dry_run {
        print_gc_hint(home);
    }
    Ok(ExitCode::SUCCESS)
}

/// The arguments of `falsim remove`.
#[derive(clap::Args)]
pub(crate) struct RemoveArgs {
    #[arg(value_name = "RUN", required = true, help = RUN_HELP, long_help = RUN_LONG_HELP)]
    pub(crate) runs: Vec<String>,
    /// Show what would be removed and remove nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Print {"removed": [ids]} on standard output, each run named
    /// before its forks, for programs such as the desktop app.
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) fn remove(home: &Home, args: RemoveArgs) -> Result<ExitCode> {
    let RemoveArgs {
        runs,
        dry_run,
        json,
    } = args;
    let removed = falsim_core::prune::remove_recordings(home, &runs, dry_run)?;
    if json {
        println!("{}", serde_json::json!({ "removed": removed }));
        return Ok(ExitCode::SUCCESS);
    }
    let verb = if dry_run { "would remove" } else { "removed" };
    for id in &removed {
        println!("{verb} {id}");
    }
    if !dry_run {
        print_gc_hint(home);
    }
    Ok(ExitCode::SUCCESS)
}

/// The arguments of `falsim gc`.
#[derive(clap::Args)]
pub(crate) struct GcArgs {
    /// Show what would be removed and remove nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Print what was removed as one JSON object on standard output:
    /// {"images": [{"path", "bytes"}], "source_caches": [paths],
    /// "debuginfod_caches": [{"path", "bytes"}], "leftovers": [{"path",
    /// "bytes"}], "pages", "page_bytes", "bytes"}.
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) fn gc(home: &Home, args: GcArgs) -> Result<ExitCode> {
    let GcArgs { dry_run, json } = args;
    let act = if dry_run {
        falsim_core::gc::Act::DryRun
    } else {
        falsim_core::gc::Act::Remove
    };
    let garbage = falsim_core::gc::collect(home, act)?;
    if json {
        let images: Vec<serde_json::Value> = garbage
            .images
            .iter()
            .map(|i| serde_json::json!({ "path": i.path, "bytes": i.bytes }))
            .collect();
        let source_caches: Vec<&std::path::Path> = garbage
            .source_caches
            .iter()
            .map(|c| c.path.as_path())
            .collect();
        let debuginfod_caches: Vec<serde_json::Value> = garbage
            .debuginfod_caches
            .iter()
            .map(|c| serde_json::json!({ "path": c.path, "bytes": c.bytes }))
            .collect();
        let leftovers: Vec<serde_json::Value> = garbage
            .leftovers
            .iter()
            .map(|l| serde_json::json!({ "path": l.path, "bytes": l.bytes }))
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "images": images,
                "source_caches": source_caches,
                "debuginfod_caches": debuginfod_caches,
                "leftovers": leftovers,
                "pages": garbage.pages.pages,
                "page_bytes": garbage.pages.bytes,
                "bytes": garbage.bytes(),
            })
        );
        return Ok(ExitCode::SUCCESS);
    }
    let (verb, freed) = if dry_run {
        ("would remove", "would free")
    } else {
        ("removed", "freed")
    };
    for image in &garbage.images {
        println!(
            "{verb} {} ({})",
            image.path.display(),
            show::size(image.bytes)
        );
    }
    for cache in &garbage.source_caches {
        println!(
            "{verb} {} ({})",
            cache.path.display(),
            show::size(cache.bytes)
        );
    }
    for cache in &garbage.debuginfod_caches {
        println!(
            "{verb} {} ({})",
            cache.path.display(),
            show::size(cache.bytes)
        );
    }
    for leftover in &garbage.leftovers {
        println!(
            "{verb} {} ({})",
            leftover.path.display(),
            show::size(leftover.bytes)
        );
    }
    println!(
        "{verb} {} pages ({})",
        garbage.pages.pages,
        show::size(garbage.pages.bytes)
    );
    if garbage.unreadable_keyframes > 0 {
        eprintln!(
            "{} {} keyframes do not read back, as from another build of falsim; \
                 the pages only they name were not kept",
            crate::color::stderr().prefix(),
            garbage.unreadable_keyframes
        );
    }
    println!("{freed} {}", show::size(garbage.bytes()));
    Ok(ExitCode::SUCCESS)
}

/// After runs are removed, says how much of the image cache `falsim gc`
/// would free, which takes reading every manifest. Counting the pages too
/// would take reading every keyframe and the whole page index, which is
/// too slow to do after each removal, so the line only mentions them. A
/// failure to count is not the removal's, and prints nothing.
fn print_gc_hint(home: &Home) {
    let Ok(images) = falsim_core::gc::unused_images(home) else {
        return;
    };
    let bytes: u64 = images.iter().map(|i| i.bytes).sum();
    if bytes == 0 {
        eprintln!(
            "{} `falsim gc` removes the pages no run uses any more",
            crate::color::stderr().prefix()
        );
        return;
    }
    eprintln!(
        "{} images no run uses take {}; `falsim gc` removes them and the pages no run uses",
        crate::color::stderr().prefix(),
        show::size(bytes)
    );
}
