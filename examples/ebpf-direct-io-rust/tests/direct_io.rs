//! Both tests run the same mounted worker and replay every machine step.
use falsim_test::{
    Replay, Result, Suite,
    spec::ClusterManifest,
    verdict::{Reason, Verdict},
};

#[falsim_test::ebpf]
mod guard {
    use aya_ebpf::{
        macros::{fentry, fexit},
        programs::{FEntryContext, FExitContext},
    };
    use falsim_ebpf::{always, current_comm, fail, probe, probe_max};

    #[inline(always)]
    fn is_worker() -> bool {
        let Ok(comm) = current_comm() else {
            fail(c"comm_unavailable", c"cannot identify the writer");
            return false;
        };
        comm[..8] == *b"python3\0"
    }

    #[fentry(function = "ext4_sync_file")]
    pub fn record_sync(_: FEntryContext) -> u32 {
        if is_worker() {
            probe(c"rust_fsync");
        }
        0
    }

    #[fexit(function = "generic_perform_write")]
    pub fn check_write(ctx: FExitContext) -> u32 {
        if !is_worker() {
            return 0;
        }
        // Aya uses bpf_get_func_ret, independent of the kernel's argument count.
        let Ok(written) = ctx.ret::<i64>() else {
            fail(c"retval_unavailable", c"cannot read buffered write result");
            return 0;
        };
        if written > 0 {
            probe(c"buffered_write");
            probe_max(c"buffered_write_bytes", written as u64);
        }
        always(
            written <= 0,
            c"rust_direct_io",
            c"buffered write reached the page cache",
        );
        0
    }
}

async fn record(mode: &str) -> Result<ClusterManifest> {
    Suite::from_path("../ebpf-direct-io/compose.yaml")
        .node_command("storage", ["python3", "-B", "/build/storage.py", mode, "5"])
        .node_ebpf("storage", guard())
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
