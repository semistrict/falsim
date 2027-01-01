//! Run with `cargo nextest run -p falsim-test --run-ignored all` and a
//! matching FALSIM_BIN, FALSIM_KERNEL and FALSIM_INITRD.
use falsim_test::{ClusterSpecFile, Replay, Result, Suite, sim};

mod operations;

mod nested {
    use super::*;
    use tokio::time::{Duration, sleep, timeout};

    #[falsim_test::test(Suite::default().verify_replay(Replay::Every))]
    #[ignore = "requires Falsim guest images and virtualization"]
    async fn isolated_callbacks() -> Result<()> {
        let (meta, ack) = tokio::try_join!(
            sim::meta_async(),
            sim::signal_async("ready / callbacks?", serde_json::json!({"ready": true})),
        )?;
        assert_eq!(meta["node"], "falsim-test");
        assert_eq!(ack["name"], "ready / callbacks?");
        let mut seen = 0;
        let values = sim::fork_map_async(&[3, 1, 2], async |i| {
            sleep(Duration::from_millis(*i)).await;
            seen += i;
            seen
        })
        .await?;
        assert_eq!(seen, 0);
        assert_eq!(values, [3, 1, 2]);
        let err = sim::fork_async::<()>(async || {
            tokio::task::yield_now().await;
            panic!("callback failure")
        })
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("callback failure"));
        let value = sim::fork_async(async || tokio::spawn(async { 42 }).await.unwrap()).await?;
        assert_eq!(value, 42);
        Ok(())
    }

    #[falsim_test::test(Suite::default().verify_replay(Replay::Every))]
    #[ignore = "requires Falsim guest images and virtualization"]
    async fn tokio_timers_and_branch_tasks() -> Result<()> {
        let choice = sim::branches_async(&[3_u64, 7]).await?;
        let delay = Duration::from_millis(choice.branch);
        let task = tokio::spawn(async move {
            sleep(delay).await;
            sim::call_async("status", serde_json::json!({})).await
        });
        assert!(timeout(delay, std::future::pending::<()>()).await.is_err());
        let status = task.await??;
        assert_eq!(status["active_partitions"], serde_json::json!([]));
        sim::report_async(choice.index).await
    }
}

#[falsim_test::test(Suite::from_path("tests/services.json")
    .seed(42).max_workers(2).cache_key("v1").verify_replay(Replay::Every))]
#[ignore = "requires Falsim guest images and virtualization"]
fn service_branches() -> Result<()> {
    assert_eq!(sim::meta()?["nodes"].as_array().map(Vec::len), Some(2));
    assert_eq!(sim::signal("ready", serde_json::json!({}))?["ok"], true);
    assert_eq!(sim::fork(|| 42)?, 42);
    let branch = sim::branches(&[10, 20])?;
    assert_eq!(branch.total, 2);
    assert_eq!(branch.branch, 10 * (branch.index + 1));
    sim::report(branch.branch)
}

#[tokio::test]
#[ignore = "requires Falsim guest images and virtualization"]
async fn host_workload() -> Result<()> {
    let spec: ClusterSpecFile = serde_json::from_value(serde_json::json!({
        "name":"host-workload",
        "nodes":[{"name":"driver","command":["/falsim/tools/bin/true"],"role":"driver"}]
    }))?;
    let suite = Suite::new(spec).verify_replay(Replay::Every);
    let error = suite
        .clone()
        .node_command("missing", ["/falsim/tools/bin/true"])
        .run_async()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("unknown workload node"));
    let failing = suite
        .clone()
        .node_command("driver", ["/falsim/tools/bin/false"]);
    let error = failing.clone().run_async().await.unwrap_err();
    assert!(error.to_string().contains("Falsim workload failed"));
    let recording = failing.record_async().await?;
    assert!(recording.verdict.failed());
    assert_eq!(recording.outcome.unwrap().nodes[0].status, Some(1 << 8));

    let report = suite.run_async().await?;
    assert_eq!(report.passed_leaves, 1);
    assert!(report.root_cluster_id.is_some());
    Ok(())
}
