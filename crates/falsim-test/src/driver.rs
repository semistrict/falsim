//! Re-enter one exact libtest case as a driver in the simulated cluster.
use std::path::Path;
use std::process::{ExitCode, Termination};

use anyhow::{Context, Result, ensure};
use falsim_sdk::guest_test;
use serde_json::{Value, json};
use tokio::process::Command;

use crate::{ForkBranchResult, Report, Suite, sim};

pub(super) const DRIVER: &str = "falsim-test";
const CASE: &str = "FALSIM_RUST_TEST";
const PROGRAM: &str = "/app/.falsim-test";

pub(super) fn completion_site(name: &str) -> String {
    format!("__falsim_test/{DRIVER}/{name}/completed")
}

fn completion(name: &str) -> Value {
    json!({"falsim_rust_test_passed": name})
}

/// Implementation detail of the test attribute.
#[doc(hidden)]
pub fn __run<T: Termination>(
    name: &str,
    file: &str,
    suite: impl FnOnce() -> Suite,
    body: impl FnOnce() -> T,
) -> ExitCode {
    if let Ok(expected) = std::env::var(CASE) {
        assert_eq!(expected, name, "wrong Falsim guest test");
        // The guest runs one exact case. Claim its site and name storage before
        // application probes can exhaust either coverage table.
        let marker = std::env::var_os("FALSIM_RUST_EXPLORE").map(|_| {
            static SITE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            let site = falsim_sdk::cov::Site::new_max(SITE.get_or_init(|| completion_site(name)));
            site.probe_max(0);
            site
        });
        let code = guest_test(name, body);
        if code == ExitCode::SUCCESS {
            if let Some(site) = marker {
                site.probe_max(1);
            } else {
                sim::report(completion(name)).expect("reporting test completion");
            }
        }
        return code;
    }
    let mut suite = suite();
    suite
        .entry_point
        .get_or_insert_with(|| format!("{file}-{name}").into());
    let result = if suite.explore.is_some() {
        suite.run_explore(name)
    } else {
        suite.execute(Some(name)).map(drop)
    };
    if let Err(e) = result {
        eprintln!("Falsim test {name} failed: {e:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

pub(super) fn check_completion(
    report: &Report,
    leaves: &[&ForkBranchResult],
    name: &str,
) -> Result<()> {
    let expected = completion(name);
    let complete = if leaves.is_empty() {
        report.reports.contains(&expected)
    } else {
        leaves.iter().all(|leaf| leaf.reports.contains(&expected))
    };
    ensure!(
        complete,
        "guest did not complete {name} in every branch. Check the guest test binary and filter"
    );
    Ok(())
}

pub(super) async fn install(
    spec: &mut Value,
    name: &str,
    explore: bool,
    target: Option<&str>,
    shared_runtime: bool,
) -> Result<std::path::PathBuf> {
    let nodes = spec["nodes"]
        .as_array_mut()
        .context("missing workload nodes")?;
    let filter = name.split_once("::").context("missing Rust crate name")?.1;
    let node = target.unwrap_or(DRIVER);
    ensure!(
        nodes.iter().filter(|n| n["name"] == node).count() == usize::from(target.is_some()),
        "missing or conflicting test node {node}"
    );
    ensure!(
        nodes
            .iter()
            .all(|n| n["name"] == node || n["role"] != "driver"),
        "another node already supplies a driver"
    );
    if target.is_none() {
        nodes.push(json!({"name": node, "command": [], "env": []}));
    }
    let driver = nodes
        .iter_mut()
        .find(|n| n["name"] == node)
        .context("missing test node")?;
    ensure!(
        driver["command"].as_array().is_some_and(Vec::is_empty) && driver["entrypoint"].is_null(),
        "test node must have no command or entrypoint"
    );
    let vars = driver["env"]
        .as_array_mut()
        .context("missing test node environment")?;
    ensure!(
        !vars
            .iter()
            .filter_map(Value::as_str)
            .any(|s| s.starts_with("FALSIM_RUST_TEST=") || s.starts_with("FALSIM_RUST_EXPLORE=")),
        "test node reserves the Rust harness environment"
    );
    vars.push(json!(format!("{CASE}={name}")));
    if explore {
        vars.push(json!("FALSIM_RUST_EXPLORE=1"));
    }
    driver["role"] = json!("driver");
    driver["command"] = json!([
        PROGRAM,
        "--exact",
        filter,
        "--include-ignored",
        "--nocapture",
        "--test-threads=1"
    ]);
    let mut mounts = Vec::new();
    let override_bin = std::env::var_os("FALSIM_TEST_BINARY");
    let exe = match override_bin {
        Some(path) => tokio::fs::canonicalize(path)
            .await
            .context("opening FALSIM_TEST_BINARY")?,
        None => {
            ensure!(
                cfg!(target_os = "linux"),
                "set FALSIM_TEST_BINARY to a matching static Linux test binary"
            );
            let exe = std::env::current_exe()?;
            for target in libraries(&exe).await? {
                let source = tokio::fs::canonicalize(&target).await?;
                mounts.push(json!({"source": source, "target": target, "read_only": true}));
            }
            exe
        }
    };
    if !mounts.is_empty() {
        // A service may run a second libtest case from the shared runtime.
        for vm in nodes.iter_mut().filter(|n| {
            let program = n["entrypoint"].get(0).unwrap_or(&n["command"][0]);
            n["name"] == node || (shared_runtime && program == PROGRAM)
        }) {
            vm.as_object_mut()
                .context("missing test node")?
                .entry("mounts")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .context("invalid mounts")?
                .extend_from_slice(&mounts);
        }
    }
    spec["stop_when"] = json!("driver");
    Ok(exe)
}

// Only inspect the currently running Linux executable. A supplied cross-build
// may be for a different host and must be static.
async fn libraries(exe: &Path) -> Result<Vec<String>> {
    let output = Command::new("ldd")
        .env("LC_ALL", "C")
        .arg(exe)
        .kill_on_drop(true)
        .output()
        .await
        .context("locating test libraries with ldd")?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if text.contains("statically linked") || text.contains("not a dynamic executable") {
        return Ok(Vec::new());
    }
    ensure!(
        output.status.success() && !text.contains("=> not found"),
        "ldd failed: {text}"
    );
    let paths: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let path = line.split_once(" => ").map_or(line, |(_, rhs)| rhs);
            let path = path.trim().rsplit_once(" (")?.0;
            path.starts_with('/').then(|| path.to_owned())
        })
        .collect();
    ensure!(
        !paths.is_empty(),
        "no libraries found in ldd output: {text}"
    );
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prepared_node_preserves_topology_and_rejects_conflicts() -> Result<()> {
        let original = json!({"nodes":[{"name":"peer","role":"service"},
            {"name":"client","command":[],"env":["PORT=42"],"disk_mib":64,
             "ip":"10.0.0.3","root":"disk.erofs","nested_kvm":true}]});
        let target = "client";
        let mut spec = original.clone();
        install(&mut spec, "tests::module::one", true, Some(target), false).await?;
        assert_eq!(spec["nodes"].as_array().unwrap().len(), 2);
        let client = &spec["nodes"][1];
        for field in ["disk_mib", "ip", "root", "nested_kvm"] {
            assert_eq!(client[field], original["nodes"][1][field]);
        }
        assert_eq!(client["command"][0], PROGRAM);
        assert_eq!(client["command"][2], "module::one");
        assert_eq!(
            client["env"],
            json!([
                "PORT=42",
                "FALSIM_RUST_TEST=tests::module::one",
                "FALSIM_RUST_EXPLORE=1"
            ])
        );
        assert_eq!(client["role"], "driver");
        assert_eq!(spec["stop_when"], "driver");
        for (idx, key, value) in [
            (0, "name", json!("client")),
            (0, "role", json!("driver")),
            (1, "name", json!("other")),
            (1, "command", json!(["busybox"])),
            (1, "entrypoint", json!(["sh"])),
            (1, "env", json!(["FALSIM_RUST_TEST=wrong"])),
            (1, "env", json!(["FALSIM_RUST_EXPLORE=0"])),
        ] {
            let mut invalid = original.clone();
            invalid["nodes"][idx][key] = value;
            let before = invalid.clone();
            assert!(
                install(&mut invalid, "tests::one", true, Some(target), false)
                    .await
                    .is_err()
            );
            assert_eq!(invalid, before);
        }
        Ok(())
    }

    #[tokio::test]
    async fn service_only_gets_test_libraries_for_a_shared_test_binary() -> Result<()> {
        for shared in [false, true] {
            let mut spec = json!({"nodes":[
                {"name":"mock", "command":[PROGRAM, "--exact", "head"]},
                {"name":"other", "entrypoint":["/bin/other"], "command":[PROGRAM]},
                {"name":"entry", "entrypoint":[PROGRAM], "command":["--exact", "head"]},
                {"name":"empty", "entrypoint":[], "command":[PROGRAM]}
            ]});
            install(&mut spec, "case::driver", true, None, shared).await?;
            let nodes = &spec["nodes"];
            assert!(nodes[1]["mounts"].is_null());
            assert_eq!(nodes[0]["mounts"], nodes[2]["mounts"]);
            assert_eq!(nodes[0]["mounts"], nodes[3]["mounts"]);
            if shared {
                assert_eq!(nodes[0]["mounts"], nodes[4]["mounts"]);
            } else {
                assert!(nodes[0]["mounts"].is_null());
            }
        }
        Ok(())
    }

    fn branch(children: Vec<Value>, reports: Vec<Value>) -> Value {
        json!({
            "index": 0, "depth": 1, "branch": "input", "verdict": "passed",
            "cluster_ns": 1, "wall_ms": 1, "children": children, "reports": reports,
        })
    }

    #[test]
    fn libtest_zero_matches_and_incomplete_branches_cannot_pass() {
        let mut root = json!({
            "verdict": "passed", "total_leaves": 1, "passed_leaves": 1,
            "failed_leaves": 0, "wall_ms": 1, "cache_hit": false,
        });
        let check = |root: &Value| {
            let report: Report = serde_json::from_value(root.clone()).unwrap();
            check_completion(&report, &crate::leaves(&report.branches), "case")
        };
        assert!(check(&root).is_err());
        root["reports"] = json!([completion("case")]);
        check(&root).unwrap();
        let leaf = branch(vec![], vec![completion("case")]);
        let wrong = branch(vec![], vec![completion("other")]);
        root["branches"] = json!([leaf, branch(vec![wrong], vec![completion("case")])]);
        assert!(check(&root).is_err());
        root["branches"][1]["children"][0] = leaf;
        check(&root).unwrap();
    }

    #[tokio::test]
    async fn conflicting_topology_does_not_replace_a_user_driver() {
        for node in [json!({"role":"driver"}), json!({"name":DRIVER})] {
            let mut spec = json!({"nodes":[node]});
            let original = spec.clone();
            assert!(
                install(&mut spec, "crate::case", false, None, false)
                    .await
                    .is_err()
            );
            assert_eq!(spec, original);
        }
    }
}
