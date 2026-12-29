//! Remote execution backend targeting Hotbed's L0 bare-metal Falsim bridge
//! (`$HOTBED_FALSIM_URL`, activated by `FALSIM_BACKEND=hotbed` or
//! `--backend hotbed`).
//!
//! Submits a self-contained declarative [`ClusterSpecFile`] and exploration
//! options to `POST /explore`, streams `application/x-ndjson` progress events
//! (`started`, `progress`, `result`, `error`), downloads requested local
//! artifacts (`repro.json`, `report.html`) from `GET /runs/<id>/artifacts/<name>`,
//! and returns the standard [`ExploreReport`].

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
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

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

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

/// Structured managed artifact reference matching Hotbed's `ManagedArtifact`
/// wire schema (`{ url, sha256, version? }`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotbedManagedArtifact {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses a Hotbed managed-artifact override from JSON (`{"url","sha256","version"?}`),
/// `URL#SHA256` shorthand, or comma-separated `URL,SHA256` / `VERSION,URL,SHA256`.
pub fn parse_hotbed_override(raw: &str, label: &str) -> Result<HotbedManagedArtifact> {
    let text = raw.trim();
    if text.is_empty() {
        bail!("{label} must not be empty");
    }
    if text.starts_with('{') {
        let val: Value = serde_json::from_str(text)
            .with_context(|| format!("invalid JSON for {label}"))?;
        let obj = val
            .as_object()
            .with_context(|| format!("{label} JSON must be an object"))?;
        let sha256 = obj
            .get("sha256")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .with_context(|| format!("{label} JSON must include non-empty 'sha256'"))?
            .to_string();
        let url = obj
            .get("url")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let version = obj
            .get("version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        return Ok(HotbedManagedArtifact {
            url,
            sha256,
            version,
        });
    }

    if let Some((url_part, sha_part)) = text.rsplit_once('#') {
        let url = url_part.trim();
        let sha = sha_part.trim().to_ascii_lowercase();
        if url.is_empty() || !is_valid_sha256_hex(&sha) {
            bail!("{label} requires a valid URL and 64-hex SHA-256 (got {raw:?})");
        }
        return Ok(HotbedManagedArtifact {
            url: url.to_string(),
            sha256: sha,
            version: None,
        });
    }

    let parts: Vec<&str> = text.split(',').map(str::trim).collect();
    match parts.as_slice() {
        [url, sha] if !url.is_empty() && is_valid_sha256_hex(sha) => Ok(HotbedManagedArtifact {
            url: (*url).to_string(),
            sha256: sha.to_ascii_lowercase(),
            version: None,
        }),
        [ver, url, sha] if !ver.is_empty() && !url.is_empty() && is_valid_sha256_hex(sha) => {
            Ok(HotbedManagedArtifact {
                url: (*url).to_string(),
                sha256: sha.to_ascii_lowercase(),
                version: Some((*ver).to_string()),
            })
        }
        _ => bail!(
            "{label} must be JSON, URL#SHA256, URL,SHA256, or VERSION,URL,SHA256 (got {raw:?})"
        ),
    }
}

/// Optional artifact overrides passed to Hotbed's L0 Falsim executor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotbedOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub falsim: Option<HotbedManagedArtifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<HotbedManagedArtifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<HotbedManagedArtifact>,
}

impl HotbedOverrides {
    /// Returns `true` when no artifact overrides are configured.
    pub fn is_empty(&self) -> bool {
        self.falsim.is_none() && self.kernel.is_none() && self.initrd.is_none()
    }
}

/// Estimates the cgroup v2 `memory.high` reservation (in bytes) for a Hotbed
/// L0 Falsim shard running `jobs` parallel workers over `spec`.
///
/// Each worker holds guest RAM, RAM-backed `/data` disks, warm-root snapshot
/// state, and CoW pages; undersizing causes cgroup v2 throttling without
/// OOM-killing.
pub fn estimate_hotbed_mem_bytes(spec: &ClusterSpecFile, jobs: usize) -> u64 {
    let default_mem = spec.mem_mib.unwrap_or(256);
    let per_worker_mib: u64 = spec
        .nodes
        .iter()
        .map(|n| {
            n.mem_mib
                .unwrap_or(default_mem)
                .saturating_add(n.disk_mib.unwrap_or(0))
        })
        .fold(0u64, u64::saturating_add);
    let effective_jobs = jobs.max(1) as u64;
    let est_mib = (per_worker_mib
        .saturating_mul(effective_jobs)
        .saturating_mul(3)
        / 2)
        .saturating_add(1024);
    est_mib.saturating_mul(MIB).clamp(4 * GIB, 32 * GIB)
}

/// Request payload for `POST $HOTBED_FALSIM_URL/explore`.
#[derive(Clone, Debug, Serialize)]
pub struct HotbedExploreRequest {
    pub spec: ClusterSpecFile,
    pub options: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_probes: Vec<String>,
    pub shards: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub want_report_html: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub want_repro: bool,
    #[serde(rename = "override", default, skip_serializing_if = "Option::is_none")]
    pub override_spec: Option<HotbedOverrides>,
}

/// Placement and scheduling options for dispatching a run to Hotbed's L0 bridge.
#[derive(Clone, Debug, Default)]
pub struct HotbedDispatchOptions {
    pub shards: usize,
    pub arch: Option<String>,
    pub node: Option<String>,
    pub mem_bytes: Option<u64>,
    pub cpus: Option<u32>,
    pub timeout_seconds: Option<u32>,
    pub overrides: Option<HotbedOverrides>,
}

/// Per-shard placement metadata included in Hotbed `started` events.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct HotbedShardInfo {
    #[serde(default)]
    pub shard: usize,
    #[serde(default)]
    pub node: String,
    #[serde(default)]
    pub state: String,
}

/// Initial `started` event emitted by the Hotbed L0 bridge.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct HotbedStartedEvent {
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub shards: Vec<HotbedShardInfo>,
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

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum NdjsonEvent {
    Started(HotbedStartedEvent),
    Progress(HotbedProgressEvent),
    Result {
        #[serde(default)]
        run_id: String,
        report: Box<ExploreReport>,
        #[serde(default)]
        artifacts: BTreeMap<String, String>,
    },
    Error {
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: String,
    },
}

fn artifact_ref<'a>(artifacts: &'a BTreeMap<String, String>, dotted: &str, underscored: &str) -> Option<&'a str> {
    artifacts
        .get(dotted)
        .or_else(|| artifacts.get(underscored))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

fn resolve_repro_dest(dest: &Path) -> PathBuf {
    if dest.is_dir() {
        dest.join("repro.json")
    } else {
        dest.to_path_buf()
    }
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
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let mut err_body = String::new();
        let _ = resp
            .into_body()
            .into_reader()
            .take(4096)
            .read_to_string(&mut err_body);
        bail!(
            "downloading Hotbed artifact {url} failed (HTTP {status}): {}",
            err_body.trim()
        );
    }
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
#[allow(clippy::too_many_arguments, reason = "explicit artifact paths and event callbacks")]
pub fn explore_via_hotbed(
    base_url: &str,
    spec: &ClusterSpecFile,
    options: Value,
    known_probes: &[String],
    dispatch: &HotbedDispatchOptions,
    report_out: Option<&Path>,
    report_html: Option<&Path>,
    repro_out: Option<&Path>,
    mut on_started: impl FnMut(&HotbedStartedEvent),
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
    let override_spec = dispatch
        .overrides
        .as_ref()
        .filter(|o| !o.is_empty())
        .cloned();
    let request = HotbedExploreRequest {
        spec: spec.clone(),
        options,
        known_probes: known_probes.to_vec(),
        shards: dispatch.shards.max(1),
        arch: dispatch.arch.clone(),
        node: dispatch.node.clone(),
        mem_bytes: dispatch.mem_bytes,
        cpus: dispatch.cpus,
        timeout_seconds: dispatch.timeout_seconds,
        want_report_html: report_html.is_some(),
        want_repro: repro_out.is_some(),
        override_spec,
    };
    let body = serde_json::to_vec(&request).context("serializing Hotbed explore request")?;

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
    let mut final_artifacts: BTreeMap<String, String> = BTreeMap::new();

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
            NdjsonEvent::Started(ev) => {
                if !ev.run_id.is_empty() {
                    run_id = ev.run_id.clone();
                }
                on_started(&ev);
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
        if let Some(html_ref) = artifact_ref(&final_artifacts, "report.html", "report_html") {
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
        && let Some(repro_ref) = artifact_ref(&final_artifacts, "repro.json", "repro_json")
    {
        let resolved_dest = resolve_repro_dest(repro_dest);
        let url = artifact_url(base, &run_id, repro_ref);
        download_artifact_atomic(&agent, &url, &resolved_dest)?;
        report.reproducer_path = Some(resolved_dest.display().to_string());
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
    use std::sync::{Arc, Mutex};

    const VALID_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
    fn parse_hotbed_override_supports_json_hash_and_comma_shorthands() {
        let from_json = parse_hotbed_override(
            &format!(r#"{{"url":"https://example.test/falsim","sha256":"{VALID_SHA}","version":"v0.3.0"}}"#),
            "--override-falsim",
        )
        .unwrap();
        assert_eq!(from_json.url, "https://example.test/falsim");
        assert_eq!(from_json.sha256, VALID_SHA);
        assert_eq!(from_json.version.as_deref(), Some("v0.3.0"));

        let from_hash = parse_hotbed_override(
            &format!("https://example.test/vmlinux#{}", VALID_SHA.to_uppercase()),
            "--override-kernel",
        )
        .unwrap();
        assert_eq!(from_hash.url, "https://example.test/vmlinux");
        assert_eq!(from_hash.sha256, VALID_SHA);
        assert_eq!(from_hash.version, None);

        let from_comma = parse_hotbed_override(
            &format!("v0.3.0,https://example.test/initrd,{VALID_SHA}"),
            "--override-initrd",
        )
        .unwrap();
        assert_eq!(from_comma.version.as_deref(), Some("v0.3.0"));
        assert_eq!(from_comma.url, "https://example.test/initrd");
        assert_eq!(from_comma.sha256, VALID_SHA);

        assert!(parse_hotbed_override("", "--override-falsim").is_err());
        assert!(parse_hotbed_override(r#"{"url":"https://a"}"#, "--override-falsim").is_err());
        assert!(parse_hotbed_override("https://a#short", "--override-falsim").is_err());
        assert!(parse_hotbed_override("not-a-valid-override", "--override-falsim").is_err());
    }

    #[test]
    fn estimate_hotbed_mem_bytes_clamps_between_4_and_32_gib() {
        let small: ClusterSpecFile = serde_json::from_value(serde_json::json!({
            "name": "small",
            "mem_mib": 128,
            "nodes": [{"name": "n1", "command": ["/bin/true"]}]
        }))
        .unwrap();
        assert_eq!(estimate_hotbed_mem_bytes(&small, 1), 4 * GIB);

        let medium: ClusterSpecFile = serde_json::from_value(serde_json::json!({
            "name": "medium",
            "mem_mib": 512,
            "nodes": [
                {"name": "n1", "mem_mib": 1024, "disk_mib": 512, "command": ["/bin/true"]},
                {"name": "n2", "disk_mib": 256, "command": ["/bin/true"]}
            ]
        }))
        .unwrap();
        // perWorkerMib = (1024+512) + (512+256) = 2304; * 4 * 3 / 2 + 1024 = 14848 MiB
        assert_eq!(estimate_hotbed_mem_bytes(&medium, 4), 14_848 * MIB);

        let huge: ClusterSpecFile = serde_json::from_value(serde_json::json!({
            "name": "huge",
            "mem_mib": 4096,
            "nodes": [
                {"name": "n1", "command": ["/bin/true"]},
                {"name": "n2", "command": ["/bin/true"]}
            ]
        }))
        .unwrap();
        assert_eq!(estimate_hotbed_mem_bytes(&huge, 8), 32 * GIB);
    }

    #[test]
    fn explore_via_hotbed_streams_ndjson_handles_dotted_artifacts_and_dir_repro_out() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let captured_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let captured_clone = Arc::clone(&captured_body);

        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                };
                let Some(header_end) = header_end else {
                    break;
                };
                let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len: usize = header_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let n = stream.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let first_line = header_str.lines().next().unwrap_or("");
                if first_line.starts_with("POST /explore ") {
                    let body_bytes = &buf[header_end..(header_end + content_len).min(buf.len())];
                    if let Ok(parsed) = serde_json::from_slice::<Value>(body_bytes) {
                        *captured_clone.lock().unwrap() = Some(parsed);
                    }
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
                        serde_json::json!({
                            "type": "started",
                            "run_id": "fsim-42",
                            "shards": [{"shard": 0, "node": "ubu1", "state": "running"}]
                        }),
                        serde_json::json!({
                            "type": "progress",
                            "branches": 5,
                            "passed": 5,
                            "failed": 0,
                            "branches_per_sec": 9.5,
                            "features": 21,
                            "elapsed_ms": 500
                        }),
                        serde_json::json!({
                            "type": "result",
                            "run_id": "fsim-42",
                            "report": report,
                            "artifacts": {
                                "report.html": "runs/fsim-42/artifacts/report.html",
                                "report_html": "runs/fsim-42/artifacts/report.html",
                                "repro.json": "repro.json"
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
        let repro_dir = dir.join("repro-dir");
        std::fs::create_dir_all(&repro_dir).unwrap();
        let report_out = dir.join("report.json");
        let html_out = dir.join("report.html");

        let spec: ClusterSpecFile = serde_json::from_value(serde_json::json!({
            "name": "demo",
            "nodes": [{"name": "n1", "command": ["/bin/true"]}]
        }))
        .unwrap();

        let dispatch = HotbedDispatchOptions {
            shards: 2,
            arch: Some("amd64".to_string()),
            node: Some("ubu1".to_string()),
            mem_bytes: Some(estimate_hotbed_mem_bytes(&spec, 4)),
            cpus: Some(4),
            timeout_seconds: Some(900),
            overrides: Some(HotbedOverrides {
                falsim: Some(
                    parse_hotbed_override(
                        &format!("https://example.test/falsim#{VALID_SHA}"),
                        "--override-falsim",
                    )
                    .unwrap(),
                ),
                kernel: None,
                initrd: None,
            }),
        };

        let mut started_seen = Vec::new();
        let mut progress_seen = Vec::new();
        let report = explore_via_hotbed(
            &format!("http://{addr}"),
            &spec,
            serde_json::json!({"mode": "guided", "branches": 10}),
            &["probe_a".to_string()],
            &dispatch,
            Some(&report_out),
            Some(&html_out),
            Some(&repro_dir),
            |ev| started_seen.push(ev.clone()),
            |ev| progress_seen.push(ev.branches),
        )
        .expect("explore_via_hotbed should succeed");

        assert_eq!(started_seen.len(), 1);
        assert_eq!(started_seen[0].run_id, "fsim-42");
        assert_eq!(started_seen[0].shards.len(), 1);
        assert_eq!(started_seen[0].shards[0].node, "ubu1");
        assert_eq!(progress_seen, vec![5]);
        assert_eq!(report.total_branches, 10);
        assert_eq!(report.passed, 9);
        assert_eq!(report.failed, 1);
        assert_eq!(
            std::fs::read_to_string(&html_out).unwrap(),
            "<html>scorecard</html>"
        );
        let expected_repro = repro_dir.join("repro.json");
        assert_eq!(
            std::fs::read_to_string(&expected_repro).unwrap(),
            r#"{"version":1,"repro":true}"#
        );
        assert_eq!(
            report.reproducer_path.as_deref(),
            Some(expected_repro.to_string_lossy().as_ref())
        );
        assert!(report_out.is_file());

        let sent = captured_body
            .lock()
            .unwrap()
            .clone()
            .expect("POST /explore body captured");
        assert_eq!(sent["arch"], "amd64");
        assert_eq!(sent["node"], "ubu1");
        assert_eq!(sent["cpus"], 4);
        assert_eq!(sent["timeout_seconds"], 900);
        assert_eq!(sent["want_report_html"], true);
        assert_eq!(sent["want_repro"], true);
        assert_eq!(sent["mem_bytes"], 4 * GIB);
        assert_eq!(sent["override"]["falsim"]["url"], "https://example.test/falsim");
        assert_eq!(sent["override"]["falsim"]["sha256"], VALID_SHA);

        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
