//! Both tests run the same mounted worker and replay every machine step.
use falsim_test::{
    Replay, Result, Suite, define_symbols,
    spec::ClusterManifest,
    verdict::{Reason, Verdict},
};

define_symbols! {
    mod sym {
        BUFFERED_FALLBACK = "buffered_fallback",
        RUST_FSYNC = "rust_fsync",
        BUFFERED_WRITE = "buffered_write",
        BUFFERED_WRITE_BYTES = "buffered_write_bytes",
        RUST_DIRECT_IO = "rust_direct_io",
        COMM_UNAVAILABLE = "comm_unavailable",
        RETVAL_UNAVAILABLE = "retval_unavailable",
    }
}

#[falsim_test::ebpf]
mod guard {
    use aya_ebpf::{
        macros::{fentry, fexit},
        programs::{FEntryContext, FExitContext},
    };
    use falsim_ebpf::{always_id, current_comm, fail_id, probe_id, probe_max_id};

    // Match the indices registered via `Suite::symbols(sym::ALL)`.
    const SYM_RUST_FSYNC: u32 = 1;
    const SYM_BUFFERED_WRITE: u32 = 2;
    const SYM_BUFFERED_WRITE_BYTES: u32 = 3;
    const SYM_RUST_DIRECT_IO: u32 = 4;
    const SYM_COMM_UNAVAILABLE: u32 = 5;
    const SYM_RETVAL_UNAVAILABLE: u32 = 6;

    #[inline(always)]
    fn is_worker() -> bool {
        let Ok(comm) = current_comm() else {
            fail_id(SYM_COMM_UNAVAILABLE, c"cannot identify the writer");
            return false;
        };
        comm[..8] == *b"python3\0"
    }

    #[fentry(function = "ext4_sync_file")]
    pub fn record_sync(_: FEntryContext) -> u32 {
        if is_worker() {
            probe_id(SYM_RUST_FSYNC);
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
            fail_id(SYM_RETVAL_UNAVAILABLE, c"cannot read buffered write result");
            return 0;
        };
        if written > 0 {
            probe_id(SYM_BUFFERED_WRITE);
            probe_max_id(SYM_BUFFERED_WRITE_BYTES, written as u64);
        }
        always_id(
            written <= 0,
            SYM_RUST_DIRECT_IO,
            c"buffered write reached the page cache",
        );
        0
    }
}

async fn record(mode: &str) -> Result<ClusterManifest> {
    Suite::from_path("../ebpf-direct-io/compose.yaml")
        .symbols(sym::ALL)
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
