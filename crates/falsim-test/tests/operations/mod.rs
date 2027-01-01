//! A retry must not credit an account twice, including after recovery.
use std::collections::{BTreeMap, BTreeSet};

use falsim_test::{Explore, Result, Suite, sdk, sim};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Op {
    Credit { id: u32, amount: u32 },
    Read,
}

fn seeds() -> Vec<Vec<Op>> {
    use Op::*;
    vec![
        vec![
            Read,
            Credit { id: 1, amount: 20 },
            Read,
            Credit { id: 2, amount: 22 },
        ],
        vec![Credit { id: 3, amount: 7 }, Read],
    ]
}

fn campaign(branches: usize) -> Suite {
    Suite::default()
        .seed(42)
        .explore(Explore::new(branches).operations().buggify().minimize(32))
}

fn ledger(broken: bool) -> Result<()> {
    let mut journal = Vec::new();
    let mut model = BTreeMap::new();
    let mut balance = 0;
    for op in sim::operations(&seeds())? {
        match op {
            Op::Credit { id, amount } => {
                model.entry(id).or_insert(amount);
                if !journal.iter().any(|&(seen, _)| seen == id) {
                    balance += amount;
                    sdk::probe!("accepted");
                } else {
                    sdk::probe!("retry");
                }
                journal.push((id, amount));
                sdk::state_tag(0, model.len() as u64);
            }
            Op::Read => assert_eq!(balance, model.values().sum::<u32>()),
        }
    }
    // Recover solely from the journal. A replica may return records in reverse.
    if sdk::buggify!("reverse-delivery") {
        journal.reverse();
    }
    let mut seen = BTreeSet::new();
    let recovered: u32 = journal
        .into_iter()
        .filter(|(id, _)| broken || seen.insert(*id))
        .map(|(_, amount)| amount)
        .sum();
    sdk::probe_max!("recovered-balance", u64::from(recovered));
    sdk::always!(
        recovered == model.values().sum::<u32>(),
        "retry-credited-once"
    );
    Ok(())
}

#[falsim_test::test(campaign(48))]
#[ignore = "requires Falsim guest images and virtualization"]
fn credits() -> Result<()> {
    ledger(false)
}

#[falsim_test::test(campaign(4).max_workers(2))]
#[ignore = "requires Falsim guest images and virtualization"]
async fn async_operations() -> Result<()> {
    let seeds = [vec![1.79088e-28_f64, 2.0], vec![3.0]];
    let operations = sim::operations_async(&seeds).await?;
    for value in operations {
        assert!(
            seeds
                .iter()
                .flatten()
                .any(|x| x.to_bits() == value.to_bits())
        );
    }
    assert!(sim::operations(&seeds).is_err());
    Ok(())
}

// Both curated inputs pass even with the bug. The regression below gives
// this same test enough additional branches to discover a failing mutation.
#[falsim_test::test(campaign(if std::env::var_os("TEST_MUTATE_RETRIES").is_some() {
    48
} else {
    seeds().len()
}))]
#[ignore = "requires Falsim guest images and virtualization"]
fn broken_credits() -> Result<()> {
    ledger(true)
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn discovers_and_replays_retry() -> Result<()> {
    use serde_json::Value;
    use std::{fs, path::Path, process::Command};

    let dir = tempfile::tempdir()?;
    let result = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "operations::broken_credits",
            "--ignored",
            "--nocapture",
        ])
        .env("TEST_MUTATE_RETRIES", "1")
        .env("TMPDIR", dir.path())
        .output()?;
    let stderr = String::from_utf8(result.stderr)?;
    assert!(!result.status.success(), "{stderr}");
    let path = stderr
        .lines()
        .find_map(|s| s.strip_prefix("Falsim report: "))
        .unwrap_or_else(|| panic!("{stderr}"));
    let report: Value = serde_json::from_slice(&fs::read(path)?)?;
    assert_eq!(report["failed"], 1, "{stderr}");
    assert!(report["state_features"].as_u64().unwrap() > 0);
    assert!(report["buggify_sites"].as_u64().unwrap() > 0);
    assert_eq!(
        report["failure_groups"][0]["verification"]["status"],
        "verified"
    );
    let outcomes = report["outcomes"].as_array().unwrap();
    for (outcome, seed) in outcomes.iter().zip(seeds()) {
        assert_eq!(outcome["passed"], true);
        assert_eq!(
            outcome["lineage"][0]["operations"],
            serde_json::to_value(seed)?
        );
    }
    // The broken implementation sums every credit, so the guest probe
    // independently checks which input a restored branch actually consumed.
    let minimized = &report["minimized_failure"]["outcome"];
    for branch in outcomes.iter().chain([minimized]) {
        let ops = branch["lineage"][0]["operations"].as_array().unwrap();
        let total: u64 = ops
            .iter()
            .filter_map(|op| op["Credit"]["amount"].as_u64())
            .sum();
        assert_eq!(
            branch["max_probes"]["recovered-balance"]
                .as_u64()
                .unwrap_or(0),
            total
        );
    }
    let original = &report["first_failure"]["lineage"][0]["operations"];
    let retry = minimized["lineage"][0]["operations"].as_array().unwrap();
    assert!(original.as_array().unwrap().len() > retry.len());
    assert_eq!(retry.len(), 2);
    assert_eq!(retry[0], retry[1]);
    assert!(retry[0]["Credit"].is_object());
    let repro = Path::new(path).with_file_name("repro.json");
    let data: Value = serde_json::from_slice(&fs::read(&repro)?)?;
    assert_eq!(data["lineage"], minimized["lineage"]);
    assert!(
        data["failure_reasons"]
            .to_string()
            .contains("retry-credited-once")
    );
    let replay: Value = if stderr.contains("hotbed falsim replay-repro") {
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        };
        let out = dir.path().join("replay.json");
        let status = Command::new("hotbed")
            .args(["falsim", "replay-repro", "--arch", arch, "--spec"])
            .arg(repro)
            .arg("--report-out")
            .arg(&out)
            .status()?;
        assert!(status.success());
        serde_json::from_slice(&fs::read(out)?)?
    } else {
        let bin = std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into());
        let result = Command::new(bin)
            .args(["replay-repro", "--json"])
            .arg(repro)
            .output()?;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice(&result.stdout)?
    };
    assert_eq!(replay["reproduced"], true);
    Ok(())
}
