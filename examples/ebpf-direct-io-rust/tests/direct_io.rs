//! Both tests run the same mounted worker and replay every machine step.
use falsim_test::{
    Replay, Result, Suite,
    ebpf::EbpfSpec,
    spec::ClusterManifest,
    verdict::{Reason, Verdict},
};

async fn record(mode: &str) -> Result<ClusterManifest> {
    let path = std::env::var_os("FALSIM_EBPF_OBJECT")
        .unwrap_or_else(|| "hook/target/bpfel-unknown-none/release/direct-io-hook".into());
    let bytes = tokio::fs::read(&path).await.map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("reading {path:?} (build the Aya hook first): {e}"),
        )
    })?;
    Suite::from_path("../ebpf-direct-io/compose.yaml")
        .node_command("storage", ["python3", "-B", "/build/storage.py", mode, "5"])
        .node_ebpf(
            "storage",
            EbpfSpec::Object {
                name: Some("rust-direct-io".into()),
                bytes,
            },
        )
        .verify_replay(Replay::Every)
        .record_async()
        .await
}

#[tokio::test]
async fn direct_writes_bypass_the_page_cache() -> Result<()> {
    let run = record("fix").await?;
    assert!(run.verdict.passed(), "{:?}", run.verdict);
    assert_eq!(run.probes.get("rust_fsync"), Some(&5));
    assert!(!run.probes.contains_key("buffered_write"));
    Ok(())
}

#[tokio::test]
async fn buffered_write_fails_the_invariant_even_on_exit_zero() -> Result<()> {
    let run = record("bug").await?;
    assert!(run.verdict.failed(), "{:?}", run.verdict);
    let worker = &run.outcome.as_ref().expect("recorded outcome").nodes[0];
    assert_eq!(worker.status, Some(0));
    let Verdict::Failed { reasons } = &worker.verdict else {
        panic!("unexpected worker verdict: {:?}", worker.verdict);
    };
    let [Reason::FailedAssertions { assertions }] = reasons.as_slice() else {
        panic!("unexpected failures: {reasons:?}");
    };
    assert_eq!(assertions.len(), 1);
    assert!(
        assertions[0].text.contains("rust_direct_io"),
        "{assertions:?}"
    );
    assert_eq!(run.probes.get("buffered_write"), Some(&1));
    assert_eq!(run.probes.get("rust_fsync"), Some(&5));
    Ok(())
}
