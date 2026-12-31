//! Exercise the normal fork cache across edits with fresh sessions.
#[path = "independent/workload.rs"]
mod workload;

use anyhow::{Context, Result};
use falsim_core::Guest;
use std::fs;

fn run(chrome: bool) -> Result<()> {
    let root = std::env::current_dir()?
        .join("target")
        .join(format!("independent-{}", std::process::id()));
    fs::create_dir_all(root.parent().context("missing parent")?)?;
    fs::create_dir(&root)?;
    let result = workload::exercise(&root, chrome, Guest::from_env()?, Default::default());
    let cleanup = fs::remove_dir_all(root);
    result?;
    Ok(cleanup?)
}

fn main() -> Result<()> {
    run(std::env::args().any(|a| a == "--chrome"))
}
