//! In a Hotbed workspace the local bridge owns authentication and placement.
//! Use the same immutable snapshot and search options as the workstation CLI.
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use crate::ClusterSpecFile;

const MAX_EVENT: u64 = 256 << 20;

fn events(input: impl Read) -> Result<(String, Value, Value)> {
    let mut reader = BufReader::new(input);
    let mut id = String::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(MAX_EVENT + 1)
            .read_until(b'\n', &mut line)?;
        ensure!(n != 0, "Hotbed stream ended before a result for {id}");
        ensure!(n as u64 <= MAX_EVENT, "oversize Hotbed event");
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let mut event: Value = serde_json::from_slice(&line)?;
        if let Some(run) = event["run_id"].as_str() {
            ensure!(
                run.starts_with("fsim-")
                    && run.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "invalid Hotbed run ID"
            );
            ensure!(id.is_empty() || id == run, "Hotbed run ID changed");
            id = run.into();
        }
        match event["type"].as_str() {
            Some("started") => eprintln!("Hotbed run {id}"),
            Some("progress") => {}
            Some("error") => bail!("Hotbed {id}: {} {}", event["code"], event["message"]),
            Some("result") => {
                ensure!(
                    !id.is_empty() && event["report"].is_object(),
                    "incomplete Hotbed result"
                );
                return Ok((id, event["report"].take(), event["artifacts"].take()));
            }
            _ => bail!("unknown Hotbed event type {}", event["type"]),
        }
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .build()
        .into()
}

pub(super) fn mount(url: &str, path: &Path, digest: &str) -> Result<Value> {
    let base = format!("{}/mounts", url.trim_end_matches('/'));
    let agent = agent();
    let response = match agent.get(format!("{base}/{digest}")).call() {
        Ok(hit) => hit,
        Err(ureq::Error::StatusCode(404)) => {
            let file = std::fs::File::open(path)?;
            agent
                .post(&base)
                .content_type("application/x-tar")
                .send(&file)
                .context("uploading Hotbed mount")?
        }
        Err(error) => return Err(error).context("looking up Hotbed mount"),
    };
    Ok(serde_json::from_slice(
        &response.into_body().read_to_vec()?,
    )?)
}

pub(super) fn search(
    url: &str,
    spec: &ClusterSpecFile,
    options: &Value,
    dir: &Path,
    placement: &super::hotbed::Placement,
) -> Result<Value> {
    let url = url.trim_end_matches('/');
    let mut request = json!({
        "spec":spec, "options":options, "arch":super::hotbed::arch()?,
        "shards":placement.shards, "cpus":options["jobs"], "mem_bytes":placement.memory,
        "want_repro":true, "want_report_html":true, "override":placement.overrides,
        "node":placement.node,
    });
    if let Some(ms) = options["time_budget_ms"].as_u64() {
        request["timeout_seconds"] = json!(
            ms.div_ceil(1000)
                + 180
                + options["wall_timeout_ms"]
                    .as_u64()
                    .unwrap_or(300_000)
                    .div_ceil(1000)
                + options["minimize_budget_ms"]
                    .as_u64()
                    .unwrap_or(0)
                    .div_ceil(1000)
        );
    }
    let agent = agent();
    let response = agent
        .post(format!("{url}/explore"))
        .content_type("application/json")
        .send(serde_json::to_vec(&request)?)
        .context("submitting Hotbed exploration")?;
    let (id, report, artifacts) = events(response.into_body().into_reader())?;
    std::fs::write(dir.join("report.json"), serde_json::to_vec(&report)?)?;
    for name in ["repro.json", "report.html"] {
        if artifacts.get(name).is_none() {
            continue;
        }
        let response = agent
            .get(format!("{url}/runs/{id}/artifacts/{name}"))
            .call()?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        std::io::copy(&mut response.into_body().into_reader(), &mut file)?;
        if name == "repro.json" {
            serde_json::from_reader::<_, Value>(file.reopen()?)
                .context("invalid Hotbed reproducer")?;
        }
        file.persist(dir.join(name))?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_results_from_the_submitted_run_are_accepted() {
        let start = json!({"type":"started","run_id":"fsim-a"});
        for last in [
            json!({"type":"progress","branches":2}),
            json!({"type":"error","message":"worker lost"}),
            json!({"type":"result","run_id":"fsim-b","report":{}}),
            json!({"type":"result","report":null}),
        ] {
            assert!(events(format!("{start}\n{last}").as_bytes()).is_err());
        }
        let last = json!({"type":"result","report":{"passed":2},"artifacts":{"repro.json":"ref"}});
        let (id, report, files) = events(format!("{start}\n{last}").as_bytes()).unwrap();
        assert_eq!(id, "fsim-a");
        assert_eq!(report["passed"], 2);
        assert!(files.get("repro.json").is_some());
    }
}
