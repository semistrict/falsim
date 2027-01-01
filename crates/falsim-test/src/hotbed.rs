//! Pin the driver to a Hotbed rootfs snapshot before submitting a bare-metal search.
use std::path::{Component, Path};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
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
                && !node
                    .image
                    .as_deref()
                    .is_some_and(crate::spec::is_local_oci_ref),
            "Hotbed requires a self-contained service or immutable snapshot for {}",
            node.name
        );
    }
    Ok(())
}

async fn stage_driver(
    spec: &mut ClusterSpecFile,
    project: &str,
    arch: &str,
    dir: &Path,
) -> Result<()> {
    let mut driver = spec.nodes.pop().context("missing Rust driver")?;
    validate(spec)?;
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
            project,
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
    Ok(())
}

pub(super) struct Placement {
    pub shards: u32,
    pub node: Option<String>,
    pub memory: u64,
    pub overrides: Value,
}

impl Placement {
    fn new(spec: &ClusterSpecFile, jobs: u64) -> Result<Self> {
        let shards = std::env::var("FALSIM_HOTBED_SHARDS")
            .unwrap_or_else(|_| "1".into())
            .parse()?;
        ensure!(shards > 0, "Hotbed needs at least one shard");
        let node = std::env::var("FALSIM_HOTBED_NODE")
            .ok()
            .filter(|n| !n.is_empty());
        let mut overrides = json!({});
        for name in ["falsim", "kernel", "initrd"] {
            let key = format!("FALSIM_OVERRIDE_{}", name.to_ascii_uppercase());
            if let Ok(raw) = std::env::var(&key)
                && !raw.is_empty()
            {
                let value = if raw.trim().starts_with('{') {
                    serde_json::from_str(&raw)?
                } else {
                    let (url, sha) = raw.rsplit_once('#').context("expected URL#SHA256")?;
                    json!({"url":url, "sha256":sha})
                };
                ensure!(
                    value["url"].as_str().is_some_and(|url| !url.is_empty())
                        && value["sha256"].as_str().is_some_and(
                            |sha| sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit())
                        ),
                    "invalid {key}"
                );
                overrides[name] = value;
            }
        }
        // Account for RAM-backed disks, snapshot and copy-on-write memory.
        let mib = spec.nodes.iter().fold(0u64, |sum, node| {
            sum.saturating_add(node.mem_mib.or(spec.mem_mib).unwrap_or(256))
                .saturating_add(node.disk_mib.unwrap_or_default())
        });
        let memory =
            (mib.saturating_mul(jobs).saturating_mul(3) / 2 + 1024).clamp(4096, 32768) << 20;
        Ok(Self {
            shards,
            node,
            memory,
            overrides,
        })
    }
}

pub(super) async fn search(
    spec: Value,
    mut options: Value,
    dir: &Path,
    staged: bool,
) -> Result<Value> {
    let mut spec: ClusterSpecFile = serde_json::from_value(spec)?;
    let arch = arch()?;
    let placement = Placement::new(&spec, options["jobs"].as_u64().unwrap_or(1))?;
    options["sched_fuzz_ppm"] = json!(spec.sched_fuzz_ppm);
    if let Ok(url) = std::env::var("HOTBED_FALSIM_URL")
        && !url.is_empty()
    {
        ensure!(
            staged,
            "Hotbed workspace exploration requires a prepared test_node snapshot"
        );
        validate(&spec)?;
        return crate::bridge::search(&url, &spec, &options, dir, &placement);
    }
    let project =
        std::env::var("HOTBED_PROJECT").context("set HOTBED_PROJECT for Rust test snapshots")?;
    ensure!(!project.trim().is_empty(), "empty HOTBED_PROJECT");
    if staged {
        validate(&spec)?;
    } else {
        stage_driver(&mut spec, &project, arch, dir).await?;
    }
    let spec_path = dir.join("spec.json");
    // Bound the worker even if the harness is killed before it can cancel.
    let timeout = std::env::var_os("FALSIM_HOTBED_TIMEOUT").unwrap_or_else(|| {
        let seconds = options["time_budget_ms"].as_u64().unwrap_or(0) / 1000;
        format!("{}s", (seconds + 600).max(3600)).into()
    });
    fs::write(&spec_path, serde_json::to_vec(&spec)?).await?;
    let mut cmd = Command::new("hotbed");
    cmd.args([
        "falsim",
        "explore",
        "--shards",
        &placement.shards.to_string(),
        "--mem",
        &format!("{}M", placement.memory >> 20),
        "--cpus",
        &options["jobs"].to_string(),
    ]);
    if let Some(node) = placement.node {
        cmd.args(["--node", &node]);
    }
    for (name, value) in placement
        .overrides
        .as_object()
        .context("missing overrides")?
    {
        let url = value["url"].as_str().context("missing override URL")?;
        let sha = value["sha256"]
            .as_str()
            .context("missing override checksum")?;
        let version = value["version"]
            .as_str()
            .map(|v| format!("{v},"))
            .unwrap_or_default();
        cmd.args([
            format!("--{name}-override"),
            format!("{version}{url},{sha}"),
        ]);
    }
    let output = cmd
        .args([
            "--no-wait",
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
        .arg("--timeout")
        .arg(timeout)
        // Request the artifact at submission. Detached runs download separately.
        .arg("--repro-out")
        .arg(dir.join("repro.part"))
        .kill_on_drop(true)
        .output()
        .await
        .context("submitting Hotbed exploration")?;
    ensure!(
        output.status.success(),
        "Hotbed submission failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id = std::str::from_utf8(&output.stdout)?.trim();
    ensure!(id.starts_with("fsim-"), "missing Hotbed run ID");
    eprintln!("Hotbed run {id}");
    let status = wait_for_run(id)
        .await
        .with_context(|| format!("waiting for Hotbed run {id}"))?;
    let artifacts = status["artifacts"]
        .as_array()
        .context("missing Hotbed artifacts")?;
    let size = |name: &str| -> Result<Option<u64>> {
        artifacts
            .iter()
            .find(|a| a["name"] == name)
            .map(|a| {
                a["sizeBytes"]
                    .as_str()
                    .context("missing Hotbed artifact size")?
                    .parse()
                    .context("invalid Hotbed artifact size")
            })
            .transpose()
    };
    let report = if let Some(len) = size("report.json")? {
        Some(download(id, dir, "report.json", len).await?)
    } else {
        None
    };
    if let Some(len) = size("repro.json")? {
        download(id, dir, "repro.json", len).await?;
    }
    ensure!(
        status["state"] == "completed",
        "Hotbed run {id} ended with {}: {}",
        status["state"],
        status["error"]
    );
    report.with_context(|| format!("missing Hotbed report for {id}"))
}

// Only an active run needs cancellation. A status transport error or a
// cancelled future drops this guard before observing a terminal state.
struct ActiveRun<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Drop for ActiveRun<F> {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            cancel();
        }
    }
}

async fn wait_for_run(id: &str) -> Result<Value> {
    let mut active = ActiveRun(Some(|| {
        let result = std::process::Command::new("hotbed")
            .args(["falsim", "cancel", id])
            .output();
        if !result.is_ok_and(|output| output.status.success()) {
            eprintln!("Could not cancel Hotbed run. Retry with hotbed falsim cancel {id}");
        }
    }));
    loop {
        let output = Command::new("hotbed")
            .args([
                "falsim",
                "status",
                id,
                "--jq",
                "{state,error,artifacts:[.artifacts[]?|{name,sizeBytes}]}",
            ])
            .kill_on_drop(true)
            .output()
            .await?;
        ensure!(
            output.status.success(),
            "Hotbed status failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let status: Value = serde_json::from_slice(&output.stdout)?;
        match status["state"].as_str().context("missing Hotbed state")? {
            "completed" | "failed" | "cancelled" => {
                active.0.take();
                return Ok(status);
            }
            _ => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
}

async fn download(id: &str, dir: &Path, name: &str, len: u64) -> Result<Value> {
    let dest = dir.join(name);
    let staged = dest.with_extension("part");
    let output = Command::new("hotbed")
        .args(["falsim", "download", id, name, "--out"])
        .arg(&staged)
        .kill_on_drop(true)
        .output()
        .await?;
    ensure!(
        output.status.success(),
        "Hotbed download {id}/{name} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    publish(&staged, &dest, len)
        .await
        .with_context(|| format!("validating Hotbed download {id}/{name}"))
}

async fn publish(staged: &Path, dest: &Path, len: u64) -> Result<Value> {
    let bytes = fs::read(staged).await?;
    ensure!(bytes.len() as u64 == len, "Hotbed artifact size mismatch");
    let value = serde_json::from_slice(&bytes).context("invalid Hotbed artifact")?;
    fs::rename(staged, dest).await?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_abandoned_runs_are_cancelled() {
        let count = std::cell::Cell::new(0);
        let cancel = || count.set(count.get() + 1);
        let mut complete = ActiveRun(Some(cancel));
        complete.0.take();
        drop(complete);
        assert_eq!(count.get(), 0);
        drop(ActiveRun(Some(cancel)));
        assert_eq!(count.get(), 1);
    }

    #[tokio::test]
    async fn partial_downloads_never_become_reproducers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let staged = dir.path().join("repro.part");
        let dest = dir.path().join("repro.json");
        for bad in ["{", "{}trailing", ""] {
            fs::write(&staged, bad).await?;
            assert!(publish(&staged, &dest, bad.len() as u64).await.is_err());
            assert!(!dest.exists());
        }
        fs::write(&staged, "{}").await?;
        assert!(publish(&staged, &dest, 3).await.is_err());
        assert!(!dest.exists());
        publish(&staged, &dest, 2).await?;
        assert!(!staged.exists() && dest.is_file());
        Ok(())
    }

    #[test]
    fn reject_host_inputs_before_upload() {
        for field in [
            json!({"root":"/tmp/root"}),
            json!({"mounts":[{"source":".","target":"/app","read_only":true}]}),
            json!({"image":"oci-dir:local"}),
            json!({"image":"docker-daemon:local"}),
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
