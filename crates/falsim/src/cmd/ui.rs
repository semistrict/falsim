//! What the CLI shares with the local web UI in `ui/`. The UI says where it
//! listens in `ui.json` in the home, so commands can print links to it, and
//! an exploration keeps a file in `campaigns/` that the UI follows live.
//! Both are advisory: no command fails because one could not be written.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use falsim_core::Home;
use falsim_core::explore::{
    BranchOutcome, EdgeBuckets, EdgePauseMode, ExploreMode, ExploreReport, ExploreSpecOptions,
};
use serde_json::{Value, json};

/// Set by the UI for the explorations it starts and follows itself, which
/// need no file here.
const MANAGED_ENV: &str = "FALSIM_UI_MANAGED";

/// How many of the latest progress lines a campaign file keeps.
const PROGRESS_LINES: usize = 200;

/// The address of the UI running on this home, if one is.
pub(crate) fn active_url(home: &Home) -> Option<String> {
    let raw = std::fs::read_to_string(home.root().join("ui.json")).ok()?;
    let info: Value = serde_json::from_str(&raw).ok()?;
    let pid = info.get("pid").and_then(Value::as_u64)?;
    if !process_exists(pid) {
        return None;
    }
    let url = info.get("url").and_then(Value::as_str)?.trim();
    (!url.is_empty()).then(|| url.trim_end_matches('/').to_string())
}

fn process_exists(pid: u64) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // Zero would name this process's own group.
    if pid == 0 {
        return false;
    }
    // SAFETY: signal 0 is never delivered; the call only checks the process.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// How many branches an exploration will run, or `None` when only its time
/// budget ends it.
pub(crate) fn branch_total(opts: &ExploreSpecOptions) -> Option<usize> {
    (opts.branches != usize::MAX).then_some(opts.branches)
}

/// The line `--progress json` prints as a branch ends.
pub(crate) fn branch_event(completed: usize, total: Option<usize>, o: &BranchOutcome) -> Value {
    json!({
        "event": "branch",
        "completed": completed,
        "total": total,
        "passed": o.passed,
        "seed": o.seed,
        "schedule": o.schedule,
        "depth": o.depth,
        "features": o.features,
        "new_features": o.new_features,
        "cluster_ns": o.cluster_ns,
        "wall_ms": o.wall_ms,
        "at_ms": o.at_ms,
        "reason": reason(o),
    })
}

/// Why a branch failed, or why Falsim could not run it to its end.
fn reason(o: &BranchOutcome) -> Option<&str> {
    o.failure_reasons
        .first()
        .map(String::as_str)
        .or(o.error.as_deref())
}

/// An exploration started from the command line, as the UI lists it.
pub(crate) struct Campaign {
    id: String,
    path: PathBuf,
    /// The fields that stay as they are at the start.
    header: Value,
    total: Option<usize>,
    completed: usize,
    passed: usize,
    failed: usize,
    features: usize,
    lines: VecDeque<String>,
}

impl Campaign {
    /// Starts the campaign's file, unless the UI runs this exploration.
    pub(crate) fn start(
        home: &Home,
        spec_name: &str,
        spec: &Path,
        opts: &ExploreSpecOptions,
    ) -> Option<Self> {
        if std::env::var_os(MANAGED_ENV).is_some() {
            return None;
        }
        let started_at = now_ms();
        let id = format!("cli-{started_at:x}-{:x}", std::process::id());
        let spec_path = std::fs::canonicalize(spec)
            .unwrap_or_else(|_| spec.to_path_buf())
            .display()
            .to_string();
        let warming = match &opts.warm_until_signal {
            Some(signal) => format!("signal:{signal}"),
            None => format!("{}ms", opts.warm_ms),
        };
        let campaign = Self {
            path: home
                .root()
                .join("campaigns")
                .join(format!("{id}.campaign.json")),
            header: json!({
                "id": id,
                "label": spec_name,
                "source": "cli",
                "pid": std::process::id(),
                "startedAt": started_at,
                "config": config(spec_name, &spec_path, opts),
                "specPath": spec_path,
                "commandPreview": std::env::args().collect::<Vec<_>>().join(" "),
            }),
            id,
            total: branch_total(opts),
            completed: 0,
            passed: 0,
            failed: 0,
            features: 0,
            lines: VecDeque::from([format!("[cli] Warming cluster root ({warming})...")]),
        };
        campaign.write("running", "warming", json!({}));
        Some(campaign)
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// Adds the branch that just ended, the `completed`th.
    pub(crate) fn branch(&mut self, completed: usize, o: &BranchOutcome) {
        self.completed = completed;
        if o.passed {
            self.passed += 1;
        } else {
            self.failed += 1;
        }
        self.features = self.features.max(o.features);
        self.say(self.branch_line(o));
        let phase = if self.total.is_some_and(|total| completed >= total) {
            "finalizing"
        } else {
            "exploring"
        };
        self.write("running", phase, json!({}));
    }

    /// Says how the exploration ended.
    pub(crate) fn finish(&mut self, result: &anyhow::Result<ExploreReport>) {
        let finished_at = now_ms();
        match result {
            Ok(report) => self.write(
                "completed",
                "finalizing",
                json!({ "finishedAt": finished_at, "report": report }),
            ),
            Err(e) => {
                let error = format!("{e:#}");
                self.say(format!("[cli] Error: {error}"));
                self.write(
                    "failed",
                    "finalizing",
                    json!({ "finishedAt": finished_at, "error": error }),
                );
            }
        }
    }

    fn branch_line(&self, o: &BranchOutcome) -> String {
        let total = self
            .total
            .map_or("?".to_string(), |total| total.to_string());
        let verdict = if o.passed { "PASS" } else { "FAIL" };
        let mut line = format!(
            "[{}/{total}] {verdict} seed={} sched={} d={} @ {:.1}ms feat={}",
            self.completed,
            o.seed,
            o.schedule,
            o.depth,
            o.cluster_ns as f64 / 1_000_000.0,
            o.features,
        );
        if o.new_features > 0 {
            line.push_str(&format!(" (+{} new)", o.new_features));
        }
        if let Some(reason) = reason(o) {
            line.push_str(&format!(" | {reason}"));
        }
        line
    }

    fn say(&mut self, line: String) {
        if self.lines.len() == PROGRESS_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    fn write(&self, status: &str, phase: &str, ending: Value) {
        let mut doc = self.header.clone();
        let state = json!({
            "status": status,
            "finishedAt": null,
            "error": null,
            "report": null,
            "progressLines": self.lines,
            "liveProgress": {
                "phase": phase,
                "completed": self.completed,
                "total": self.total,
                "passed": self.passed,
                "failed": self.failed,
                "latestFeatures": self.features,
            },
        });
        for part in [state, ending] {
            if let (Value::Object(doc), Value::Object(part)) = (&mut doc, part) {
                doc.extend(part);
            }
        }
        // The UI goes without what could not be written.
        let _ = write_json(&self.path, &doc);
    }
}

/// The exploration's options under the names the UI's own form uses.
fn config(spec_name: &str, spec_path: &str, opts: &ExploreSpecOptions) -> Value {
    let faults = opts.disk_faults.unwrap_or_default();
    json!({
        "label": spec_name,
        "specPath": spec_path,
        "mode": match opts.mode {
            ExploreMode::Guided => "guided",
            ExploreMode::Flat => "flat",
        },
        "branches": branch_total(opts),
        "timeBudgetSecs": opts.time_budget.map(|d| d.as_secs()),
        "jobs": opts.jobs,
        "seed": opts.seed,
        "warmMs": opts.warm_ms,
        "warmUntilSignal": opts.warm_until_signal,
        "quiesceMs": opts.quiesce_ms,
        "warmCache": opts.warm_cache,
        "sampleMs": opts.sample_ms,
        "edgeBuckets": match opts.edge_buckets {
            EdgeBuckets::Presence => "presence",
            EdgeBuckets::Afl => "afl",
        },
        "nemesis": opts.nemesis_enabled,
        "buggify": opts.buggify_enabled,
        "jitterMs": opts.jitter_ns.map(|ns| ns / 1_000_000),
        "diskFaults": {
            "read_latency_us": faults.read_latency_us,
            "write_latency_us": faults.write_latency_us,
            "flush_latency_us": faults.flush_latency_us,
            "jitter_us": faults.jitter_us,
            "partial_flush_on_crash_ppm": faults.partial_flush_on_crash_ppm,
            "torn_write_on_crash_ppm": faults.torn_write_on_crash_ppm,
            "io_error_ppm": faults.io_error_ppm,
        },
        "edgePausePpm": opts.edge_pause_ppm,
        "edgePauseMode": match opts.edge_pause_mode {
            EdgePauseMode::Uniform => "uniform",
            EdgePauseMode::Adaptive => "adaptive",
        },
        "schedFuzzPpm": opts.sched_fuzz_ppm,
        "strictProperties": opts.strict_properties,
        "all": opts.run_all,
        "maxFailureGroups": opts.max_failure_groups,
        "abortOnSystematicFailure": opts.abort_on_systematic_failure,
        "recordFailure": opts.record_failure,
        "recordMaxGroups": opts.record_max_groups,
        "minimize": opts.minimize,
        "minimizeMaxTrials": opts.minimize_max_trials,
        "minimizeBudgetSecs": opts.minimize_budget.map(|d| d.as_secs()),
        "exportRepro": opts.repro_out.is_some() || opts.minimize_out.is_some(),
        "exportReportHtml": opts.report_html.is_some(),
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Writes `value` beside `path` and renames it there, so the UI never reads
/// half a file.
fn write_json(path: &Path, value: &Value) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    // Files the UI reads, written to a home of the test's own: whose UI's
    // links are printed, and what a campaign says as it goes.

    use falsim_vmm::cluster::ClusterStop;

    use super::*;

    fn home(test: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("falsim-ui-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Home::at(dir).expect("create a home")
    }

    #[test]
    fn links_go_only_to_a_ui_that_still_runs() {
        let home = home("links");
        let info = home.root().join("ui.json");
        assert_eq!(active_url(&home), None);

        let url = "http://127.0.0.1:3180/";
        write_json(&info, &json!({ "url": url, "pid": std::process::id() })).unwrap();
        assert_eq!(active_url(&home).as_deref(), Some("http://127.0.0.1:3180"));

        for dead in [json!(0), json!(u64::MAX), json!(null)] {
            write_json(&info, &json!({ "url": url, "pid": dead })).unwrap();
            assert_eq!(active_url(&home), None);
        }
        std::fs::remove_dir_all(home.root()).unwrap();
    }

    fn branch(passed: bool) -> BranchOutcome {
        BranchOutcome {
            interventions: Vec::new(),
            seed: 7,
            schedule: 3,
            passed,
            stop: ClusterStop::Completed,
            cluster_ns: 1_500_000,
            cluster_step: 10,
            wall_ms: 1,
            rewind_us: 0,
            pages_rewritten: 0,
            failure_reasons: Vec::new(),
            depth: 0,
            lineage: Vec::new(),
            features: 12,
            new_features: 0,
            corpus_entry: None,
            at_ms: 0,
            budget_cutoff: false,
            error: (!passed).then(|| "the guest did not boot".to_string()),
            max_probes: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn a_campaign_without_a_branch_limit_has_no_total() {
        let home = home("campaign");
        let path = home.root().join("campaigns/c.campaign.json");
        let read = || -> Value { serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap() };
        let mut campaign = Campaign {
            id: "c".to_string(),
            path: path.clone(),
            header: json!({ "id": "c" }),
            total: None,
            completed: 0,
            passed: 0,
            failed: 0,
            features: 0,
            lines: VecDeque::new(),
        };

        for i in 1..=PROGRESS_LINES + 1 {
            campaign.branch(i, &branch(i % 2 == 0));
        }
        let doc = read();
        assert_eq!(doc["status"], "running");
        assert_eq!(doc["liveProgress"]["total"], Value::Null);
        assert_eq!(doc["liveProgress"]["phase"], "exploring");
        assert_eq!(doc["liveProgress"]["passed"], 100);
        assert_eq!(doc["liveProgress"]["failed"], 101);
        let lines = doc["progressLines"].as_array().unwrap();
        assert_eq!(lines.len(), PROGRESS_LINES);
        assert_eq!(
            lines.last().unwrap(),
            "[201/?] FAIL seed=7 sched=3 d=0 @ 1.5ms feat=12 | the guest did not boot"
        );

        campaign.finish(&Err(anyhow::anyhow!("no disk space")));
        let doc = read();
        assert_eq!(doc["status"], "failed");
        assert_eq!(doc["error"], "no disk space");
        assert!(doc["finishedAt"].is_u64());
        std::fs::remove_dir_all(home.root()).unwrap();
    }
}
