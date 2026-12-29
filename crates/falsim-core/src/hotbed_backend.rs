//! Remote execution backend targeting Hotbed's L0 bare-metal Falsim bridge
//! (`$HOTBED_FALSIM_URL`, activated by `FALSIM_BACKEND=hotbed` or
//! `--backend hotbed`).
//!
//! Submits a self-contained declarative [`ClusterSpecFile`] and exploration
//! options to `POST /explore`, streams `application/x-ndjson` progress events
//! (`started`, `progress`, `result`, `error`), downloads requested local
//! artifacts (`repro.json`, `report.html`) from `GET /runs/<id>/artifacts/<name>`,
//! and returns the standard [`ExploreReport`].

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use falsim_trace::cluster::ClusterSpecFile;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::explore::{ExploreReport, write_explore_report_atomic};

/// Environment variable selecting the execution backend (`local` or `hotbed`).
pub const ENV_BACKEND: &str = "FALSIM_BACKEND";
/// Environment variable naming Hotbed's in-VM Falsim bridge base URL.
pub const ENV_HOTBED_URL: &str = "HOTBED_FALSIM_URL";

/// Execution backend for `falsim cluster explore`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExecutionBackend {
    #[default]
    Local,
    Hotbed,
}

impl ExecutionBackend {
    /// Resolves the backend from an explicit override or `FALSIM_BACKEND`.
    pub fn resolve(explicit: Option<&str>) -> Result<Self> {
        let raw = match explicit {
            Some(v) if !v.trim().is_empty() => v.trim().to_ascii_lowercase(),
            _ => match std::env::var(ENV_BACKEND) {
                Ok(v) if !v.trim().is_empty() => v.trim().to_ascii_lowercase(),
                _ => return Ok(Self::Local),
            },
        };
        match raw.as_str() {
            "local" => Ok(Self::Local),
            "hotbed" => Ok(Self::Hotbed),
            other => bail!("unknown Falsim backend {other:?} (expected `local` or `hotbed`)"),
        }
    }
}

/// Optional artifact overrides passed to Hotbed's L0 Falsim executor.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HotbedOverrides {
    pub falsim: Option<String>,
    pub kernel: Option<String>,
    pub initrd: Option<String>,
}

/// Request payload for `POST $HOTBED_FALSIM_URL/explore`.
#[derive(Clone, Debug, Serialize)]
pub struct HotbedExploreRequest {
    pub spec: ClusterSpecFile,
    pub options: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_probes: Vec<String>,
    pub shards: usize,
    pub override_spec: Option<HotbedOverrides>,
}

/// Live progress update emitted by the Hotbed L0 bridge.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct HotbedProgressEvent {
    #[serde(default)]
    pub branches: usize,
    #[serde(default)]
    pub passed: usize,
    #[serde(default)]
    pub failed: usize,
    #[serde(default)]
    pub branches_per_sec: f64,
    #[serde(default)]
    pub features: usize,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct HotbedArtifacts {
    #[serde(default)]
    report_html: Option<String>,
    #[serde(default)]
    repro_json: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum NdjsonEvent {
    Started {
        #[serde(default)]
        run_id: String,
    },
    Progress(HotbedProgressEvent),
    Result {
        #[serde(default)]
        run_id: String,
        report: Box<ExploreReport>,
        #[serde(default)]
        artifacts: HotbedArtifacts,
    },
    Error {
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: String,
    },
}

/// Resolves the Hotbed Falsim bridge base URL from an explicit override or
/// `HOTBED_FALSIM_URL`.
pub fn resolve_hotbed_url(explicit: Option<&str>) -> Result<String> {
    let raw = match explicit {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => std::env::var(ENV_HOTBED_URL).with_context(|| {
            format!(
                "{ENV_HOTBED_URL} is not set (required when using the Hotbed execution backend)"
            )
        })?,
    };
    let trimmed = raw.trim().trim_end_matches('/').to_string();
    if trimmed.is_empty() {
        bail!("{ENV_HOTBED_URL} must not be empty");
    }
    Ok(trimmed)
}

fn artifact_url(base_url: &str, run_id: &str, artifact_ref: &str) -> String {
    let trimmed = artifact_ref.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    let clean = trimmed.trim_start_matches('/');
    if clean.starts_with("runs/") {
        return format!("{base_url}/{clean}");
    }
    format!("{base_url}/runs/{run_id}/artifacts/{clean}")
}

fn download_artifact_atomic(agent: &ureq::Agent, url: &str, dest: &Path) -> Result<()> {
    let resp = agent
        .get(url)
        .call()
        .with_context(|| format!("downloading Hotbed artifact {url}"))?;
    let mut bytes = Vec::new();
    resp.into_body()
        .into_reader()
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading Hotbed artifact body {url}"))?;
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    crate::image::write_atomic(dest, &bytes)
        .with_context(|| format!("writing downloaded artifact to {}", dest.display()))
}

/// Submits an exploration job to Hotbed's L0 bridge, streams live progress,
/// downloads requested local output files (`report_out`, `report_html`,
/// `repro_out`), and returns the authoritative [`ExploreReport`].
#[allow(clippy::too_many_arguments, reason = "explicit artifact paths and progress hook")]
pub fn explore_via_hotbed(
    base_url: &str,
    spec: &ClusterSpecFile,
    options: Value,
    known_probes: &[String],
    shards: usize,
    overrides: Option<&HotbedOverrides>,
    report_out: Option<&Path>,
    report_html: Option<&Path>,
    repro_out: Option<&Path>,
    mut on_progress: impl FnMut(&HotbedProgressEvent),
) -> Result<ExploreReport> {
    if let Some(node) = spec.nodes.iter().find(|n| !n.mounts.is_empty()) {
        bail!(
            "Hotbed remote backend does not support local host `mounts` on node {:?}; use `backend=local` or embed files into the image/spec",
            node.name
        );
    }
    if spec
        .faults
        .iter()
        .any(|f| f.kind == "mount_files" || !f.mounts.is_empty())
    {
        bail!(
            "Hotbed remote backend does not support scripted `mount_files` faults; use `backend=local`"
        );
    }
    let base = base_url.trim_end_matches('/');
    let endpoint = format!("{base}/explore");
    let override_val = overrides.cloned().unwrap_or_default();
    let payload = serde_json::json!({
        "spec": spec,
        "options": options,
        "known_probes": known_probes,
        "shards": shards.max(1),
        "override": override_val,
    });
    let body = serde_json::to_vec(&payload).context("serializing Hotbed explore request")?;

    // Long exploration runs stream NDJSON over hours; keep connect timeout
    // tight while allowing unlimited body read duration.
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_connect(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .build(),
    );

    let response = agent
        .post(&endpoint)
        .content_type("application/json")
        .send(&body[..])
        .with_context(|| format!("POST {endpoint}"))?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        let mut err_body = String::new();
        let _ = response
            .into_body()
            .into_reader()
            .take(8192)
            .read_to_string(&mut err_body);
        bail!(
            "Hotbed explore bridge returned HTTP {status} from {endpoint}: {}",
            err_body.trim()
        );
    }

    let mut run_id = String::new();
    let mut final_report: Option<ExploreReport> = None;
    let mut final_artifacts = HotbedArtifacts::default();

    let reader = BufReader::new(response.into_body().into_reader());
    for line in reader.lines() {
        let line = line.context("reading NDJSON stream from Hotbed explore bridge")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let event: NdjsonEvent = serde_json::from_str(trimmed).with_context(|| {
            format!("parsing NDJSON event from Hotbed explore bridge: {trimmed}")
        })?;
        match event {
            NdjsonEvent::Started { run_id: rid } => {
                if !rid.is_empty() {
                    run_id = rid;
                }
            }
            NdjsonEvent::Progress(ev) => {
                on_progress(&ev);
            }
            NdjsonEvent::Result {
                run_id: rid,
                report,
                artifacts,
            } => {
                if !rid.is_empty() {
                    run_id = rid;
                }
                final_report = Some(*report);
                final_artifacts = artifacts;
            }
            NdjsonEvent::Error { code, message } => {
                let prefix = code
                    .as_deref()
                    .filter(|c| !c.is_empty())
                    .map(|c| format!("[{c}] "))
                    .unwrap_or_default();
                bail!("Hotbed explore failed: {prefix}{message}");
            }
        }
    }

    let mut report = final_report
        .context("Hotbed explore stream ended without a terminal `result` event")?;

    if let Some(html_dest) = report_html {
        if let Some(html_ref) = final_artifacts.report_html.as_deref() {
            let url = artifact_url(base, &run_id, html_ref);
            download_artifact_atomic(&agent, &url, html_dest)?;
            report.report_html_path = Some(html_dest.display().to_string());
        } else {
            // Fall back to generating the HTML scorecard locally from the returned report.
            crate::scorecard::write_campaign_scorecard_html_atomic(html_dest, &report)?;
            report.report_html_path = Some(html_dest.display().to_string());
        }
    }

    if let Some(repro_dest) = repro_out
        && let Some(repro_ref) = final_artifacts.repro_json.as_deref()
    {
        let url = artifact_url(base, &run_id, repro_ref);
        download_artifact_atomic(&agent, &url, repro_dest)?;
        report.reproducer_path = Some(repro_dest.display().to_string());
    }

    if let Some(out_path) = report_out {
        write_explore_report_atomic(out_path, &report)?;
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn artifact_url_handles_relative_and_bare_names() {
        let base = "http://127.0.0.1:8982/v1/progress/tok/falsim";
        assert_eq!(
            artifact_url(base, "fsim-1", "runs/fsim-1/artifacts/report.html"),
            "http://127.0.0.1:8982/v1/progress/tok/falsim/runs/fsim-1/artifacts/report.html"
        );
        assert_eq!(
            artifact_url(base, "fsim-1", "repro.json"),
            "http://127.0.0.1:8982/v1/progress/tok/falsim/runs/fsim-1/artifacts/repro.json"
        );
        assert_eq!(
            artifact_url(base, "fsim-1", "http://example.local/a.html"),
            "http://example.local/a.html"
        );
    }

    #[test]
    fn explore_via_hotbed_streams_ndjson_and_downloads_artifacts() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = vec![0u8; 8192];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("POST /explore ") {
                    let report = serde_json::json!({
                        "name": "demo",
                        "mode": "guided",
                        "warm_ms": 50,
                        "workers": 4,
                        "boot_ms": 12.5,
                        "total_branches": 10,
                        "passed": 9,
                        "failed": 1,
                        "elapsed_ms": 1000,
                        "branches_per_sec": 10.0,
                        "avg_branch_ms": 100.0,
                        "avg_rewind_ms": 1.2,
                        "features": 42,
                        "points": 30,
                        "corpus_size": 5,
                        "probes": ["probe_a"],
                        "unreached_probes": [],
                        "sancov": {
                            "sites_full": 0,
                            "names_full": 0,
                            "sancov_modules": 0,
                            "sancov_partial": 0,
                            "sancov_lost": 0,
                            "modules_full": 0,
                            "events_dropped": 0
                        },
                        "first_failure": null,
                        "first_failure_ms": null,
                        "errors": 0,
                        "first_error": null,
                        "recorded_run_id": null,
                        "growth": [],
                        "corpus": [],
                        "outcomes": []
                    });
                    let ndjson = format!(
                        "{}\n{}\n{}\n",
                        serde_json::json!({"type": "started", "run_id": "fsim-42"}),
                        serde_json::json!({"type": "progress", "branches": 5, "passed": 5, "failed": 0, "branches_per_sec": 9.5, "features": 21, "elapsed_ms": 500}),
                        serde_json::json!({
                            "type": "result",
                            "run_id": "fsim-42",
                            "report": report,
                            "artifacts": {
                                "report_html": "runs/fsim-42/artifacts/report.html",
                                "repro_json": "repro.json"
                            }
                        }),
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        ndjson.len(),
                        ndjson
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if first_line.starts_with("GET /runs/fsim-42/artifacts/report.html ") {
                    let body = "<html>scorecard</html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if first_line.starts_with("GET /runs/fsim-42/artifacts/repro.json ") {
                    let body = r#"{"version":1,"repro":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("falsim-hotbed-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let report_out = dir.join("report.json");
        let html_out = dir.join("report.html");
        let repro_out = dir.join("repro.json");

        let spec: ClusterSpecFile = serde_json::from_value(serde_json::json!({
            "name": "demo",
            "nodes": [{"name": "n1", "command": ["/bin/true"]}]
        }))
        .unwrap();

        let mut progress_seen = Vec::new();
        let report = explore_via_hotbed(
            &format!("http://{addr}"),
            &spec,
            serde_json::json!({"mode": "guided", "branches": 10}),
            &["probe_a".to_string()],
            2,
            None,
            Some(&report_out),
            Some(&html_out),
            Some(&repro_out),
            |ev| progress_seen.push(ev.branches),
        )
        .expect("explore_via_hotbed should succeed");

        assert_eq!(progress_seen, vec![5]);
        assert_eq!(report.total_branches, 10);
        assert_eq!(report.passed, 9);
        assert_eq!(report.failed, 1);
        assert_eq!(std::fs::read_to_string(&html_out).unwrap(), "<html>scorecard</html>");
        assert_eq!(
            std::fs::read_to_string(&repro_out).unwrap(),
            r#"{"version":1,"repro":true}"#
        );
        assert!(report_out.is_file());

        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
