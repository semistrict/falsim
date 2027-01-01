//! Guided search for a single libtest driver.
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{Replay, Suite, Workload, hotbed, proto::ExploreRequest, server::Server};

/// Guided search budget and perturbations for [`Suite::explore`].
#[derive(Clone, Debug, Serialize)]
#[must_use]
pub struct Explore {
    branches: usize,
    time_budget_ms: Option<u64>,
    buggify: bool,
    nemesis_enabled: bool,
    jitter_us: Option<u64>,
    minimize_max_trials: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warm_until_signal: Option<String>,
}

impl Explore {
    /// Explore at most this many branches, starting at boot.
    pub fn new(branches: usize) -> Self {
        Self {
            branches,
            time_budget_ms: None,
            buggify: false,
            nemesis_enabled: false,
            jitter_us: None,
            minimize_max_trials: None,
            warm_until_signal: None,
        }
    }

    /// Checkpoint at [`crate::sim::operations`] and explore its input together
    /// with schedules, BUGGIFY decisions and enabled faults.
    pub fn operations(mut self) -> Self {
        self.warm_until_signal = Some(crate::spec::RUST_OPERATIONS_BARRIER.into());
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
                && self.request.max_workers != Some(0),
            "search budgets and worker count must be positive"
        );
        if remote {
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
            .workload_spec(server.as_deref_mut(), Some(name))
            .await?;
        ensure!(
            spec["corpus_out"].is_null(),
            "remove corpus_out to keep test outputs isolated"
        );
        let seed = self.seed.unwrap_or(0);
        let mut options = serde_json::to_value(self.explore)?;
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
        let dir = temp.prefix("falsim-explore-").tempdir()?;
        let result = if remote {
            hotbed::search(spec, options, dir.path()).await
        } else {
            local_search(
                server.context("missing local server")?,
                spec,
                options,
                dir.path(),
            )
            .await
        };
        finish_search(
            dir,
            remote,
            result.and_then(|report| check_report(&report, name, seed)),
        )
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
    spec["report_out"] = json!(dir.join("report.json"));

    let report = server
        .json(
            "Explore",
            ExploreRequest {
                params_json: serde_json::to_string(&spec)?,
            },
        )
        .await?;
    if let Some(id) = report["recorded_run_id"].as_str() {
        match server.logs("falsim-test", id).await {
            Ok(lines) => eprintln!("falsim-test ({id})\n{lines}"),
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

fn check_report(report: &Value, name: &str, seed: u64) -> Result<()> {
    let total = report["total_branches"]
        .as_u64()
        .context("missing branch count")?;
    let marker = crate::driver::completion_site(name);
    let outcomes = report["outcomes"].as_array().map_or(&[][..], Vec::as_slice);
    let completed = outcomes
        .iter()
        .filter(|branch| branch["max_probes"][&marker] == 1)
        .count() as u64;
    eprintln!(
        "{name}: guided seed={seed} branches={total} completed={completed} features={} corpus={}",
        report["features"], report["corpus_size"]
    );
    ensure!(report["mode"] == "guided", "expected guided exploration");
    ensure!(
        report["verdict"] == "passed" && report["passed"] == total && report["failed"] == 0,
        "guided verdict={} first_failure={} first_error={} unmet_properties={}",
        report["verdict"],
        report["first_failure"],
        report["first_error"],
        report["unmet_properties"]
    );
    ensure!(total > 0, "no branches completed within the search budget");
    ensure!(
        completed == total && outcomes.len() as u64 == total,
        "guest did not complete {name} in every branch. Check the guest binary and filter"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_completion_on_every_branch() {
        let mut report = json!({"mode":"guided", "verdict":"passed", "total_branches":0, "passed":0, "failed":0});
        let check = |r: &Value| check_report(r, "case", 0);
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
        assert!(check_report(&report, "other", 0).is_err());
        report["verdict"] = json!("error");
        report["first_error"] = json!({"seed":73,"error":"worker stopped"});
        let error = check(&report).unwrap_err().to_string();
        assert!(error.contains("worker stopped") && error.contains("73"));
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
        ] {
            assert!(invalid.validate_search(false).is_err());
        }
        let short = suite.explore(Explore::new(1).time_budget_ms(10));
        short.validate_search(false).unwrap();
        assert!(short.validate_search(true).is_err());
    }
}
