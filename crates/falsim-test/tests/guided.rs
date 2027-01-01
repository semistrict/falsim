use falsim_test::{Explore, Suite, sdk};

#[falsim_test::test(Suite::default().seed(42).explore(Explore::new(3).buggify()))]
#[ignore = "requires Falsim guest images and virtualization"]
fn deposits() {
    let mut deposits = [20, 22];
    if sdk::buggify!("reverse-deposits") {
        deposits.reverse();
        sdk::probe!("reversed");
    }
    assert_eq!(deposits.iter().sum::<u32>(), 42);
}

#[falsim_test::test(Suite::default().explore(Explore::new(2)))]
#[ignore = "requires Falsim guest images and virtualization"]
fn full_probe_table() {
    sdk::probe_max!("falsim-rust-completed", 42);
    for i in 0..1100 {
        let site = format!("site-{i}").leak();
        sdk::cov::Site::new(site, sdk::cov::KIND_PROBE).probe();
    }
}

mod nested {
    use super::*;

    fn topology() -> Suite {
        if std::env::var_os("TEST_MISSING_PEER").is_some() {
            Suite::default()
        } else {
            Suite::from_path("tests/services.json")
        }
    }

    #[falsim_test::test(topology().seed(73).explore(Explore::new(2).minimize(3)))]
    #[ignore = "requires Falsim guest images and virtualization"]
    async fn peer_present() -> falsim_test::Result<()> {
        let meta = falsim_test::sim::meta_async().await?;
        assert_eq!(meta["nodes"].as_array().map(Vec::len), Some(2));
        Ok(())
    }
}

#[test]
#[ignore = "requires Falsim guest images and virtualization"]
fn selected_failure_exports_a_replayable_lineage() -> falsim_test::Result<()> {
    use std::process::Command;

    let temp = tempfile::tempdir()?;
    let child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "nested::peer_present",
            "--ignored",
            "--nocapture",
        ])
        .env("TEST_MISSING_PEER", "1")
        .env("TMPDIR", temp.path())
        .output()?;
    let stderr = String::from_utf8(child.stderr)?;
    assert!(!child.status.success(), "{stderr}");
    assert!(
        stderr.contains("guided::nested::peer_present: guided seed=73"),
        "{stderr}"
    );
    assert!(!stderr.contains("guided::deposits"));
    assert!(stderr.contains("replay-repro"), "{stderr}");
    let path = stderr
        .lines()
        .find_map(|s| s.strip_prefix("Falsim report: "))
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    assert_eq!(report["mode"], "guided");
    assert_eq!(report["verdict"], "failed");
    assert_eq!(report["failed"], 1);
    let repro = std::path::Path::new(path).with_file_name("repro.json");
    assert!(repro.starts_with(temp.path()));
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(&repro)?)?;
    assert_eq!(data["seed"], 73);
    assert!(report["first_failure"]["seed"].is_u64());
    assert_eq!(
        data["lineage"],
        report["minimized_failure"]["outcome"]["lineage"]
    );
    if stderr.contains("hotbed falsim replay-repro") {
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            other => panic!("unsupported architecture {other}"),
        };
        assert!(stderr.contains(&format!("hotbed falsim replay-repro --arch {arch} --spec")));
        let output = temp.path().join("replay.json");
        let status = Command::new("hotbed")
            .args(["falsim", "replay-repro", "--arch", arch, "--spec"])
            .arg(repro)
            .arg("--report-out")
            .arg(&output)
            .output()?;
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        let replay: serde_json::Value = serde_json::from_slice(&std::fs::read(output)?)?;
        assert_eq!(replay["reproduced"], true);
    } else {
        assert!(
            stderr.contains("assertion `left == right` failed"),
            "{stderr}"
        );
        let bin = std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into());
        assert!(
            Command::new(bin)
                .arg("replay-repro")
                .arg(repro)
                .status()?
                .success()
        );
    }
    Ok(())
}

#[falsim_test::test(Suite::default().explore(
    Explore::new(2).from_checkpoint().check_coverage(|report| {
        assert_eq!(report.passed, 2);
        assert!(report.probes.iter().any(|name| name == "after-checkpoint"));
        Ok(())
    })
))]
#[ignore = "requires Falsim guest images and virtualization"]
async fn resume_after_setup() -> falsim_test::Result<()> {
    let before = falsim_test::sim::meta_async().await?;
    falsim_test::sim::checkpoint_async().await?;
    sdk::probe!("after-checkpoint");
    assert_eq!(
        falsim_test::sim::meta_async().await?["node"],
        before["node"]
    );
    Ok(())
}
