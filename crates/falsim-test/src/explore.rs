//! Guided search for a single libtest driver.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Replay, Suite, Workload, hotbed, proto::ExploreRequest, server::Server};

/// Faults applied to simulated disks, with latencies in virtual microseconds.
#[derive(Clone, Debug, Default, Serialize)]
pub struct DiskFaults {
    pub read_latency_us: u64,
    pub write_latency_us: u64,
    pub flush_latency_us: u64,
    pub jitter_us: u64,
    pub partial_flush_on_crash_ppm: u32,
    pub torn_write_on_crash_ppm: u32,
    pub io_error_ppm: u32,
    pub arm_after_mount: bool,
    pub fail_writes_only: bool,
}

/// Outcomes at a single explicit guest checkpoint.
#[derive(Debug, Deserialize)]
pub struct Alternatives {
    pub checkpoint: String,
    pub seed: u64,
    pub node: usize,
    pub at_ns: u64,
    pub path: Vec<usize>,
    pub choices: Vec<Alternative>,
    pub missing: Vec<usize>,
}

/// Branch counts for one choice, including guided descendants.
#[derive(Debug, Deserialize)]
pub struct Alternative {
    pub value: Value,
    pub passed: usize,
    pub failed: usize,
}

/// Coverage reached across all branches of a single test.
#[derive(Debug, Deserialize)]
pub struct Coverage {
    #[serde(default)]
    pub alternatives: Vec<Alternatives>,
    #[serde(default)]
    pub probes: Vec<String>,
    #[serde(default)]
    pub probe_orders: usize,
    #[serde(default)]
    pub order_forks: usize,
    #[serde(default)]
    pub buggify_sites: usize,
    pub total_branches: usize,
    pub passed: usize,
}

/// Guided search budget and perturbations for [`Suite::explore`].
#[derive(Clone, Debug, Default, Serialize)]
#[must_use]
pub struct Explore {
    branches: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    sample_ms: Option<u64>,
    #[serde(skip)]
    corpus: Option<std::path::PathBuf>,
    time_budget_ms: Option<u64>,
    buggify: bool,
    nemesis_enabled: bool,
    jitter_us: Option<u64>,
    minimize_max_trials: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warm_until_signal: Option<String>,
    disk_faults: Option<DiskFaults>,
    sancov: Option<String>,
    sancov_nodes: Option<Vec<String>>,
    trigger_probes: Vec<String>,
    trigger_uprobes: bool,
    epoch: Option<u64>,
    edge_pause_ppm: u32,
    edge_pause_mode: Option<String>,
    all: bool,
    max_failure_groups: Option<usize>,
    minimize_budget_ms: Option<u64>,
    #[serde(skip)]
    allow_virtual_timeouts: bool,
    #[serde(skip)]
    check: Option<fn(&Coverage) -> Result<()>>,
    #[serde(skip)]
    artifacts: Option<std::path::PathBuf>,
}

impl Explore {
    /// Explore at most this many branches, starting at boot.
    pub fn new(branches: usize) -> Self {
        Self {
            branches,
            ..Self::default()
        }
    }

    /// Interval between coverage samples in virtual milliseconds.
    pub fn sample_ms(mut self, ms: u64) -> Self {
        self.sample_ms = Some(ms);
        self
    }

    /// Load an existing local corpus if present and save the updated corpus.
    /// Give each independently scheduled test its own file.
    pub fn corpus(mut self, file: impl Into<std::path::PathBuf>) -> Self {
        self.corpus = Some(file.into());
        self
    }

    /// Fork the whole cluster when the guest calls [`crate::sim::checkpoint`].
    pub fn from_checkpoint(self) -> Self {
        self.warm_until_signal(crate::sim::CHECKPOINT)
    }

    /// Checkpoint at [`crate::sim::operations`] and explore its input together
    /// with schedules, BUGGIFY decisions and enabled faults.
    pub fn operations(mut self) -> Self {
        self.warm_until_signal = Some(crate::spec::RUST_OPERATIONS_BARRIER.into());
        self
    }

    /// Wait for an existing program's setup signal before injecting faults.
    pub fn warm_until_signal(mut self, name: impl Into<String>) -> Self {
        self.warm_until_signal = Some(name.into());
        self
    }

    /// Count an incomplete branch as inconclusive only when the selected guest
    /// started and its sole failure was exhausting the virtual time limit.
    /// At least one other branch must pass. The engine report stays unchanged.
    pub fn allow_virtual_timeouts(mut self) -> Self {
        self.allow_virtual_timeouts = true;
        self
    }

    /// Additional host-side assertions. These cannot override guest failures.
    pub fn check_coverage(mut self, check: fn(&Coverage) -> Result<()>) -> Self {
        self.check = Some(check);
        self
    }

    /// Preserve reports and reproducers in a separate directory per attempt.
    pub fn artifacts(mut self, parent: impl Into<std::path::PathBuf>) -> Self {
        self.artifacts = Some(parent.into());
        self
    }

    pub fn disk_faults(mut self, config: DiskFaults) -> Self {
        self.disk_faults = Some(config);
        self
    }

    /// Restrict sanitizer edge guidance to named nodes. Empty disables it.
    pub fn sanitizer_nodes(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let nodes: Vec<_> = names.into_iter().map(Into::into).collect();
        self.sancov = Some(if nodes.is_empty() { "none" } else { "all" }.into());
        self.sancov_nodes = (!nodes.is_empty()).then_some(nodes);
        self
    }

    pub fn trigger_probes(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.trigger_probes = names.into_iter().map(Into::into).collect();
        self
    }

    /// Automatically register every declarative uprobe/uretprobe hook's probe
    /// name (or glob pattern) from the workload as a trigger probe.
    pub fn trigger_uprobes(mut self) -> Self {
        self.trigger_uprobes = true;
        self
    }

    pub fn epoch(mut self, seconds: u64) -> Self {
        self.epoch = Some(seconds);
        self
    }

    pub fn adaptive_edge_pauses(mut self, ppm: u32) -> Self {
        self.edge_pause_ppm = ppm;
        self.edge_pause_mode = Some("adaptive".into());
        self
    }

    pub fn collect_failures(mut self, groups: usize) -> Self {
        self.all = true;
        self.max_failure_groups = Some(groups);
        self
    }

    pub fn minimize_budget_ms(mut self, ms: u64) -> Self {
        self.minimize_budget_ms = Some(ms);
        self
    }

    /// Also bound search wall time, excluding setup and minimization.
    pub fn time_budget_ms(mut self, ms: u64) -> Self {
        self.time_budget_ms = Some(ms);
        self
    }

    /// Enable guest BUGGIFY sites.
    pub fn buggify(mut self) -> Self {
        self.buggify = true;
        self
    }

    /// Enable the engine's fault injector.
    pub fn nemesis(mut self) -> Self {
        self.nemesis_enabled = true;
        self
    }

    pub fn jitter_us(mut self, us: u64) -> Self {
        self.jitter_us = Some(us);
        self
    }

    /// Shrink the first failing lineage before exporting its reproducer.
    pub fn minimize(mut self, max_trials: usize) -> Self {
        self.minimize_max_trials = Some(max_trials);
        self
    }
}

impl Suite {
    pub(super) fn run_explore(self, name: &str) -> Result<()> {
        let backend = std::env::var_os("FALSIM_BACKEND").unwrap_or_default();
        let backend = backend.to_str().context("invalid FALSIM_BACKEND")?;
        let remote = match backend.trim().to_ascii_lowercase().as_str() {
            "" | "local" => false,
            "hotbed" => true,
            _ => anyhow::bail!("unknown FALSIM_BACKEND {backend:?}"),
        };
        self.validate_search(remote)?;
        let seed = self.seed.unwrap_or(0);
        let needs_server = !remote
            || matches!(&self.workload, Some(Workload::Path(path))
            if path.extension().is_none_or(|e| e != "json"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result =
            if needs_server {
                runtime.block_on(self.with_server(async |suite, server| {
                    suite.search(name, remote, Some(server)).await
                }))
            } else {
                runtime.block_on(self.search(name, remote, None))
            };
        result.with_context(|| format!("guided exploration seed={seed}"))
    }

    fn validate_search(&self, remote: bool) -> Result<()> {
        let replay = match self.replay {
            Some(mode) => mode,
            None => Replay::from_env()?,
        };
        ensure!(
            replay == Replay::Off,
            "guided search has no per-branch replay. Use replay-repro on a failure"
        );
        ensure!(
            self.schedule.is_none()
                && self.cache.is_none()
                && self.request.max_depth.is_none()
                && self.request.branches_override_json.is_none(),
            "schedule, cache_key, max_depth and branches are incompatible with guided search"
        );
        let options = self.explore.as_ref().context("missing search options")?;
        ensure!(
            options.branches > 0
                && options.time_budget_ms != Some(0)
                && options.minimize_max_trials != Some(0)
                && options.sample_ms != Some(0)
                && options.minimize_budget_ms != Some(0)
                && options.max_failure_groups != Some(0)
                && self.request.max_workers != Some(0)
                && self.request.wall_timeout_ms != Some(0),
            "search budgets and worker count must be positive"
        );
        if let Some(name) = &options.warm_until_signal {
            ensure!(!name.trim().is_empty(), "empty setup signal");
        }
        if let Some(faults) = &options.disk_faults {
            ensure!(
                faults.io_error_ppm <= 1_000_000
                    && faults.partial_flush_on_crash_ppm <= 1_000_000
                    && faults.torn_write_on_crash_ppm <= 1_000_000,
                "disk fault probability exceeds one million ppm"
            );
        }
        ensure!(
            options.edge_pause_ppm <= 1_000_000,
            "invalid edge pause probability"
        );
        if remote {
            ensure!(options.corpus.is_none(), "Hotbed cannot load a host corpus");
            for ms in [options.time_budget_ms, self.request.wall_timeout_ms]
                .into_iter()
                .flatten()
            {
                ensure!(
                    ms > 0 && ms.is_multiple_of(1000),
                    "Hotbed wall budgets must be positive whole seconds"
                );
            }
        }
        Ok(())
    }

    async fn search(
        mut self,
        name: &str,
        remote: bool,
        mut server: Option<&mut Server>,
    ) -> Result<()> {
        let mut spec = self
            .workload_spec(server.as_deref_mut(), Some(name), remote)
            .await?;
        ensure!(
            spec["corpus_out"].is_null(),
            "remove corpus_out to keep test outputs isolated"
        );
        let seed = self.seed.unwrap_or(0);
        let search = self.explore.context("missing exploration options")?;
        if let Some(file) = &search.corpus {
            ensure!(spec["corpus_in"].is_null(), "conflicting corpus inputs");
            let file = std::path::absolute(file)?;
            if file.try_exists()? {
                spec["corpus_in"] = json!(file);
            }
            spec["corpus_out"] = json!(file);
        }
        let mut options = serde_json::to_value(&search)?;
        if options["warm_until_signal"] == crate::spec::RUST_OPERATIONS_BARRIER {
            let driver = spec["nodes"]
                .as_array_mut()
                .and_then(|nodes| nodes.iter_mut().find(|n| n["role"] == "driver"))
                .context("missing Rust driver")?;
            driver["env"]
                .as_array_mut()
                .context("missing driver environment")?
                .push(json!("FALSIM_RUST_OPERATIONS=1"));
        }
        let mut probes = Vec::new();
        for probe in spec["trigger_probes"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(options["trigger_probes"].as_array().into_iter().flatten())
        {
            if !probes.contains(probe) {
                probes.push(probe.clone());
            }
        }
        options["trigger_probes"] = Value::Array(probes);
        let trigger_uprobes =
            spec["trigger_uprobes"].as_bool().unwrap_or(false) || search.trigger_uprobes;
        options["trigger_uprobes"] = json!(trigger_uprobes);
        if let Some(nodes) = &search.sancov_nodes {
            for node in nodes {
                ensure!(
                    spec["nodes"]
                        .as_array()
                        .is_some_and(|ns| ns.iter().any(|n| n["name"] == *node)),
                    "unknown sanitizer node {node}"
                );
            }
        }
        options["minimize"] = json!(!options["minimize_max_trials"].is_null());
        options["mode"] = json!("guided");
        options["warm_ms"] = json!(0);
        options["seed"] = json!(seed);
        options["jobs"] = json!(self.request.max_workers.unwrap_or(1));
        options["wall_timeout_ms"] = json!(self.request.wall_timeout_ms);
        options["record_failure"] = json!(true);
        if let Some(ms) = self.request.timeout_ms {
            spec["max_virtual_ms"] = json!(ms);
        }
        let mut temp = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.permissions(std::fs::Permissions::from_mode(0o700));
        }
        temp.prefix("falsim-explore-");
        let dir = if let Some(parent) = &search.artifacts {
            std::fs::create_dir_all(parent)?;
            temp.tempdir_in(std::path::absolute(parent)?)?
        } else {
            temp.tempdir()?
        };
        let result = if remote {
            hotbed::search(spec, options, dir.path()).await
        } else {
            if search.artifacts.is_some() {
                spec["report_html"] = json!(dir.path().join("report.html"));
            }
            local_search(
                server.context("missing local server")?,
                spec,
                options,
                dir.path(),
            )
            .await
        };
        let result = result.and_then(|report| {
            check_report(&report, name, seed, search.allow_virtual_timeouts)?;
            if let Some(check) = search.check {
                let coverage = serde_json::from_value(report)?;
                std::panic::catch_unwind(|| check(&coverage))
                    .map_err(|_| anyhow::anyhow!("coverage assertion panicked"))??;
            }
            Ok(())
        });
        if search.artifacts.is_some() && result.is_ok() {
            eprintln!("Falsim artifacts: {}", dir.keep().display());
            return Ok(());
        }
        finish_search(dir, remote, result)
    }
}

async fn local_search(
    server: &mut Server,
    mut spec: Value,
    options: Value,
    dir: &std::path::Path,
) -> Result<Value> {
    let Value::Object(fields) = options else {
        anyhow::bail!("missing search options")
    };
    spec.as_object_mut()
        .context("missing workload")?
        .extend(fields);
    spec["repro_out"] = json!(dir.join("repro.json"));
    let path = dir.join("report.json");
    spec["report_out"] = json!(path);
    spec["report_transfer_path"] = json!(path);

    let driver = spec["nodes"]
        .as_array()
        .and_then(|nodes| nodes.iter().find(|n| n["role"] == "driver"))
        .and_then(|n| n["name"].as_str())
        .context("missing test driver")?;
    let report = server
        .json(
            "Explore",
            ExploreRequest {
                params_json: serde_json::to_string(&spec)?,
            },
        )
        .await?;
    let report = if report["report_written"] == true {
        serde_json::from_slice(&std::fs::read(path)?)?
    } else {
        report
    };
    if let Some(id) = report["recorded_run_id"].as_str() {
        match server.logs(driver, id).await {
            Ok(lines) => eprintln!("{driver} ({id})\n{lines}"),
            Err(e) => eprintln!("reading driver logs for {id}: {e:#}"),
        }
    }
    Ok(report)
}

// The engine can export a lineage before recording or returning the report fails.
fn finish_search(dir: tempfile::TempDir, remote: bool, result: Result<()>) -> Result<()> {
    let repro = dir.path().join("repro.json");
    let report = dir.path().join("report.json");
    if result.is_err() && (report.is_file() || repro.is_file()) {
        let _ = dir.keep();
        if report.is_file() {
            eprintln!("Falsim report: {}", report.display());
        }
        if repro.is_file() {
            let cmd = if remote {
                format!(
                    "hotbed falsim replay-repro --arch {} --spec",
                    hotbed::arch()?
                )
            } else {
                "\"${FALSIM_BIN:-falsim}\" replay-repro".to_owned()
            };
            let path = repro.display().to_string().replace('\'', "'\\''");
            eprintln!("{cmd} '{path}'");
        }
    }
    result
}

fn check_report(report: &Value, name: &str, seed: u64, allow_virtual_timeouts: bool) -> Result<()> {
    let total = report["total_branches"]
        .as_u64()
        .context("missing branch count")?;
    let marker = crate::driver::completion_site(name);
    let outcomes = report["outcomes"].as_array().map_or(&[][..], Vec::as_slice);
    let completed = outcomes
        .iter()
        .filter(|branch| branch["max_probes"][&marker] == 1)
        .count() as u64;
    // Match only the engine's sole virtual deadline reason. An assertion can
    // fail in the same time slice, and must still fail the whole test.
    let deadline = json!(["cluster reached max_virtual_ms before driver completed"]);
    let inconclusive = outcomes
        .iter()
        .filter(|branch| {
            allow_virtual_timeouts
                && branch["stop"] == "max_virtual_time"
                && branch["passed"] == false
                && branch["error"].is_null()
                && branch["budget_cutoff"] == false
                && branch["max_probes"][&marker] == 0
                && branch["failure_reasons"] == deadline
        })
        .count() as u64;
    eprintln!(
        "{name}: guided seed={seed} branches={total} completed={completed} inconclusive={inconclusive} features={} corpus={}",
        report["features"], report["corpus_size"]
    );
    ensure!(report["mode"] == "guided", "expected guided exploration");
    let mut incomplete = Vec::new();
    if let Some(audits) = report["interrupted_audits"].as_array() {
        for audit in audits {
            incomplete.push(format!("time budget interrupted audit: {audit}"));
        }
    }
    let interrupted = &report["interrupted_interventions"];
    if interrupted
        .as_array()
        .is_some_and(|gates| !gates.is_empty())
    {
        incomplete.push(format!(
            "time budget interrupted response interventions: {interrupted}"
        ));
    }
    let mut missing = Vec::new();
    for point in report["alternatives"].as_array().into_iter().flatten() {
        let point: Alternatives = serde_json::from_value(point.clone())?;
        for (index, choice) in point.choices.iter().enumerate() {
            eprintln!(
                "  {}ns #{index} {} passed={} failed={}",
                point.at_ns, choice.value, choice.passed, choice.failed
            );
            if point.missing.contains(&index) {
                missing.push(format!("{}ns #{index} {}", point.at_ns, choice.value));
            }
        }
    }
    if !missing.is_empty() {
        incomplete.push(format!(
            "missing exploration alternatives: {}",
            missing.join(", ")
        ));
    }
    ensure!(incomplete.is_empty(), "{}", incomplete.join("\n"));
    let passed =
        report["verdict"] == "passed" && report["passed"] == total && report["failed"] == 0;
    let only_deadlines = inconclusive > 0
        && report["verdict"] == "failed"
        && report["failed"] == inconclusive
        && report["passed"] == completed
        && report["errors"] == 0
        && report["first_error"].is_null()
        && (report["unmet_properties"].is_null() || report["unmet_properties"] == json!([]))
        && outcomes
            .iter()
            .filter(|b| b["max_probes"][&marker] == 1)
            .all(|b| {
                b["passed"] == true && b["error"].is_null() && b["failure_reasons"] == json!([])
            });
    ensure!(
        passed || only_deadlines,
        "guided verdict={} first_failure={} first_error={} unmet_properties={}",
        report["verdict"],
        report["first_failure"],
        report["first_error"],
        report["unmet_properties"]
    );
    ensure!(
        report["aborted_reason"].is_null(),
        "exploration aborted: {}",
        report["aborted_reason"]
    );
    ensure!(total > 0, "no branches completed within the search budget");
    ensure!(
        completed > 0 && completed + inconclusive == total && outcomes.len() as u64 == total,
        "guest did not complete {name} in every branch. Check the guest binary and filter"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cutoff_names_audits_held_replies_and_unvisited_choices() {
        let report = json!({
            "mode":"guided", "verdict":"failed", "total_branches":0,
            "interrupted_audits":[{"observation":"live","variant":"readback"}],
            "interrupted_interventions":[{"site":"committed"}],
            "alternatives":[{"checkpoint":"abc", "node":1, "at_ns":4, "seed":0, "path":[],
                "choices":[{"value":"suppress","passed":0,"failed":0}],"missing":[0]}]
        });
        let reason = check_report(&report, "case", 0, false)
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains("readback")
                && reason.contains("committed")
                && reason.contains("suppress")
        );
    }

    #[test]
    fn require_completion_on_every_branch() {
        let mut report = json!({"mode":"guided", "verdict":"passed", "total_branches":0, "passed":0, "failed":0});
        let check = |r: &Value| check_report(r, "case", 0, false);
        assert!(check(&report).is_err());
        report["total_branches"] = json!(2);
        report["passed"] = json!(2);
        assert!(check(&report).is_err());
        let marker = crate::driver::completion_site("case");
        report["outcomes"] = json!([{"max_probes":{"falsim-rust-completed":1}},{}]);
        assert!(check(&report).is_err());
        report["outcomes"][0]["max_probes"][&marker] = json!(2);
        assert!(check(&report).is_err());
        report["outcomes"][0]["max_probes"][&marker] = json!(1);
        report["outcomes"][1] = report["outcomes"][0].clone();
        check(&report).unwrap();
        assert!(check_report(&report, "other", 0, false).is_err());
        report["verdict"] = json!("error");
        report["first_error"] = json!({"seed":73,"error":"worker stopped"});
        let error = check(&report).unwrap_err().to_string();
        assert!(error.contains("worker stopped") && error.contains("73"));
    }

    #[test]
    fn a_deadline_never_hides_another_failure_or_an_empty_search() {
        let marker = crate::driver::completion_site("case");
        let complete = json!({"passed":true, "max_probes":{&marker:1}, "failure_reasons":[]});
        let timeout = json!({"passed":false, "stop":"max_virtual_time", "budget_cutoff":false,
            "max_probes":{&marker:0}, "failure_reasons":["cluster reached max_virtual_ms before driver completed"]});
        let mut report = json!({"mode":"guided", "verdict":"failed", "errors":0, "total_branches":2,
            "passed":1, "failed":1, "outcomes":[complete, timeout]});
        let check = |r: &Value| check_report(r, "case", 0, true);
        assert!(check_report(&report, "case", 0, false).is_err());
        check(&report).unwrap();
        for (key, bad) in [
            ("stop", json!("timed_out")),
            ("max_probes", json!({})),
            ("budget_cutoff", json!(true)),
            ("error", json!("worker lost")),
            (
                "failure_reasons",
                json!([
                    "cluster reached max_virtual_ms before driver completed",
                    "node assertion failed"
                ]),
            ),
        ] {
            let mut broken = report.clone();
            broken["outcomes"][1][key] = bad;
            assert!(check(&broken).is_err());
        }
        report["outcomes"][0] = timeout;
        report["passed"] = json!(0);
        report["failed"] = json!(2);
        assert!(check(&report).is_err());
    }

    #[test]
    fn late_errors_retain_only_attempts_with_exports() {
        let parent = tempfile::tempdir().unwrap();
        for export in [None, Some("repro.json"), Some("report.json")] {
            let dir = tempfile::tempdir_in(parent.path()).unwrap();
            let path = dir.path().to_owned();
            if let Some(file) = export {
                std::fs::write(path.join(file), b"{}").unwrap();
            }
            let error =
                finish_search(dir, false, Err(anyhow::anyhow!("record failed"))).unwrap_err();
            assert_eq!(error.to_string(), "record failed");
            assert_eq!(path.exists(), export.is_some());
        }
    }

    #[test]
    fn reject_conflicts_before_starting_any_backend() {
        let suite = Suite::default()
            .verify_replay(Replay::Off)
            .explore(Explore::new(2));
        for invalid in [
            suite.clone().schedule(1),
            suite.clone().max_workers(0),
            suite.clone().verify_replay(Replay::Every),
            suite.clone().branches(&[]),
            suite.clone().explore(Explore::new(0)),
            suite.clone().explore(Explore::new(1).minimize(0)),
            suite.clone().explore(Explore::new(1).sample_ms(0)),
            suite
                .clone()
                .explore(Explore::new(1).warm_until_signal(" ")),
            suite
                .clone()
                .explore(Explore::new(1).adaptive_edge_pauses(1_000_001)),
            suite
                .clone()
                .explore(Explore::new(1).disk_faults(DiskFaults {
                    io_error_ppm: 1_000_001,
                    ..Default::default()
                })),
        ] {
            assert!(invalid.validate_search(false).is_err());
        }
        let short = suite.explore(Explore::new(1).time_budget_ms(10));
        short.validate_search(false).unwrap();
        assert!(short.validate_search(true).is_err());
    }
}
