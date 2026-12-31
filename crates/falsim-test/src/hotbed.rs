//! Pin the driver to a Hotbed rootfs snapshot before submitting a bare-metal search.
use std::path::{Component, Path};

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use tokio::{fs, process::Command};

use crate::ClusterSpecFile;

pub(super) fn arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("amd64"),
        "aarch64" => Ok("arm64"),
        arch => anyhow::bail!("unsupported Hotbed architecture {arch}"),
    }
}

fn validate(spec: &ClusterSpecFile) -> Result<()> {
    ensure!(spec.corpus_in.is_none(), "Hotbed cannot load a host corpus");
    ensure!(
        spec.packages.is_empty(),
        "Hotbed cannot resolve host packages"
    );
    for node in &spec.nodes {
        ensure!(
            node.mounts.is_empty()
                && node.packages.is_empty()
                && node.build.is_none()
                && node.disk_image.is_none()
                && node.root.as_ref().is_none_or(|p| p
                    .to_str()
                    .is_some_and(|s| s.starts_with("cladefs-snap://fsnap-")))
                && node.image.as_ref().is_none_or(|s| ![
                    "oci-archive:",
                    "docker-archive:",
                    "oci-dir:"
                ]
                .iter()
                .any(|prefix| s.trim().starts_with(prefix))),
            "Hotbed requires a self-contained service or immutable snapshot for {}",
            node.name
        );
    }
    Ok(())
}

pub(super) async fn search(spec: Value, options: Value, dir: &Path) -> Result<Value> {
    let project =
        std::env::var("HOTBED_PROJECT").context("set HOTBED_PROJECT for Rust test snapshots")?;
    ensure!(!project.trim().is_empty(), "empty HOTBED_PROJECT");
    let mut spec: ClusterSpecFile = serde_json::from_value(spec)?;
    let mut driver = spec.nodes.pop().context("missing Rust driver")?;
    validate(&spec)?;
    let arch = arch()?;
    let root = dir.join("root");
    for mount in driver.mounts.drain(..) {
        let relative = Path::new(&mount.target).strip_prefix("/")?;
        ensure!(
            relative
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "invalid driver path"
        );
        let dest = root.join(relative);
        fs::create_dir_all(dest.parent().context("missing driver directory")?).await?;
        fs::copy(mount.source, dest).await?;
    }
    // Serialize publication for this binary across libtest threads and nextest
    // processes. Hotbed reuses an unchanged snapshot on the next sync.
    let binary = std::fs::File::open(std::env::current_exe()?)?;
    binary.lock()?;
    let sync = Command::new("hotbed")
        .args([
            "falsim",
            "rootfs",
            "sync",
            "--json",
            "--project",
            &project,
            "--arch",
            arch,
            "--name",
            &format!("falsim-rust-{arch}"),
            "--dir",
        ])
        .arg(&root)
        .kill_on_drop(true)
        .output()
        .await
        .context("running hotbed falsim rootfs sync")?;
    drop(binary);
    ensure!(
        sync.status.success(),
        "Hotbed rootfs sync failed: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    let snapshot: Value = serde_json::from_slice(&sync.stdout)?;
    let reference = snapshot["data"]["rootRef"]
        .as_str()
        .context("missing Hotbed rootRef")?;
    ensure!(
        reference.starts_with("cladefs-snap://fsnap-"),
        "expected immutable Hotbed root"
    );
    driver.root = Some(reference.into());
    spec.nodes.push(driver);
    fs::remove_dir_all(root).await?;
    let spec_path = dir.join("spec.json");
    let report = dir.join("report.json");
    fs::write(&spec_path, serde_json::to_vec(&spec)?).await?;
    let output = Command::new("hotbed")
        .args([
            "falsim",
            "explore",
            "--wait",
            "--jq",
            ".id",
            "--project",
            &project,
            "--arch",
            arch,
            "--options-json",
            &options.to_string(),
            "--spec",
        ])
        .arg(spec_path)
        .arg("--report-out")
        .arg(&report)
        .arg("--repro-out")
        .arg(dir.join("repro.json"))
        .kill_on_drop(true)
        .output()
        .await
        .context("running hotbed falsim explore")?;
    // Hotbed also exits nonzero for a completed search with a failing guest.
    if output.status.success() {
        eprintln!(
            "Hotbed run {}",
            String::from_utf8_lossy(&output.stdout).trim()
        );
    } else {
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    }
    let bytes = fs::read(report)
        .await
        .with_context(|| format!("missing Hotbed report ({})", output.status))?;
    let result: Value = serde_json::from_slice(&bytes).context("invalid Hotbed report")?;
    ensure!(
        output.status.success() || result["verdict"] == "failed" || result["verdict"] == "error",
        "Hotbed exploration failed ({})",
        output.status
    );
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reject_host_inputs_before_upload() {
        for field in [
            json!({"root":"/tmp/root"}),
            json!({"mounts":[{"source":".","target":"/app","read_only":true}]}),
            json!({"image":"oci-dir:local"}),
            json!({"disk_image":"host.ext4"}),
        ] {
            let mut node = field;
            node["name"] = json!("peer");
            node["command"] = json!(["sleep", "10"]);
            let spec = serde_json::from_value(json!({"name":"test","nodes":[node]})).unwrap();
            assert!(validate(&spec).is_err());
        }
    }
}
