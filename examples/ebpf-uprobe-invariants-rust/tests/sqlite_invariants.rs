//! Zero-instrumentation cross-boundary durability invariant (Aya `#[uprobe]` +
//! kernel `#[fentry]` + BPF maps) and shared-library uprobe glob tests against
//! unmodified `python:3.12-alpine` and `/usr/lib/libsqlite3.so.0`.

use falsim_test::{
    Replay, Result, Suite,
    spec::ClusterManifest,
    verdict::{Reason, Verdict},
};

#[falsim_test::ebpf]
mod durability_guard {
    use aya_ebpf::{
        macros::{fexit, map, uprobe},
        maps::HashMap,
        programs::{FExitContext, ProbeContext},
    };
    use falsim_ebpf::{
        always_fmt, current_comm, current_tgid, fail, fexit_retval, probe, probe_max,
        probe_uprobe_symbol, state_set,
    };

    #[map]
    static SQLITE_STEPS: HashMap<u32, u64> = HashMap::with_max_entries(64, 0);

    #[map]
    static UNSYNCED_STEPS: HashMap<u32, u64> = HashMap::with_max_entries(64, 0);

    #[map]
    static EXT4_FSYNCS: HashMap<u32, u64> = HashMap::with_max_entries(64, 0);

    #[inline(always)]
    fn is_python() -> bool {
        let Ok(comm) = current_comm() else {
            return false;
        };
        comm[..8] == *b"python3\0"
    }

    /// Userspace uprobe on unmodified `/usr/lib/libsqlite3.so.0` tracking
    /// SQLite statement execution and unsynced work per TGID.
    #[uprobe(path = "/usr/lib/libsqlite3.so.0", function = "sqlite3_step")]
    pub fn on_sqlite_step(_ctx: ProbeContext) -> u32 {
        if !is_python() {
            return 0;
        }
        let tgid = current_tgid();
        let steps = unsafe { SQLITE_STEPS.get(&tgid).copied().unwrap_or(0) } + 1;
        let _ = SQLITE_STEPS.insert(&tgid, &steps, 0);

        let unsynced = unsafe { UNSYNCED_STEPS.get(&tgid).copied().unwrap_or(0) } + 1;
        let _ = UNSYNCED_STEPS.insert(&tgid, &unsynced, 0);

        probe(c"uprobe_sqlite3_step");
        probe_max(c"sqlite_unsynced_steps", unsynced);
        state_set(0, steps);
        0
    }

    /// Kernel `fexit` hook observing completed ext4 `fsync` durability barriers
    /// from the same TGID. Only a successful sync (`ret == 0`) counts and
    /// clears `UNSYNCED_STEPS`.
    #[fexit(function = "ext4_sync_file")]
    pub fn on_ext4_sync(ctx: FExitContext) -> u32 {
        if !is_python() {
            return 0;
        }
        let Ok(ret) = fexit_retval::<i32>(&ctx) else {
            return 0;
        };
        if ret != 0 {
            return 0;
        }
        let tgid = current_tgid();
        let syncs = unsafe { EXT4_FSYNCS.get(&tgid).copied().unwrap_or(0) } + 1;
        let _ = EXT4_FSYNCS.insert(&tgid, &syncs, 0);
        let zero = 0u64;
        let _ = UNSYNCED_STEPS.insert(&tgid, &zero, 0);

        probe(c"kernel_ext4_sync_file");
        state_set(1, syncs);
        0
    }

    /// Userspace uprobe glob (`sqlite3_close*`) matching both `sqlite3_close`
    /// and `sqlite3_close_v2` in `libsqlite3.so.0`. Verifies the cross-boundary
    /// invariant: every stepped write sequence must have been followed by a
    /// successful `ext4_sync_file` (`UNSYNCED_STEPS == 0` and `EXT4_FSYNCS > 0`)
    /// before closing, so earlier schema syncs cannot mask later unsynced rows.
    #[uprobe(path = "/usr/lib/libsqlite3.so.0", function = "sqlite3_close*")]
    pub fn on_sqlite_close(_ctx: ProbeContext) -> u32 {
        if !is_python() {
            return 0;
        }
        let tgid = current_tgid();
        let steps = unsafe { SQLITE_STEPS.get(&tgid).copied().unwrap_or(0) };
        let unsynced = unsafe { UNSYNCED_STEPS.get(&tgid).copied().unwrap_or(0) };
        let syncs = unsafe { EXT4_FSYNCS.get(&tgid).copied().unwrap_or(0) };
        probe(c"uprobe_sqlite3_close");
        probe_uprobe_symbol();
        if steps > 0 {
            always_fmt(
                syncs > 0 && unsynced == 0,
                c"sqlite_commit_durability",
                c"sqlite closed with %llu unsynced steps (successful ext4_sync_file=%llu)",
                &[unsynced, syncs],
            );
        }
        0
    }

    /// Instant fatal oracle: fails immediately if the unmodified Python runtime
    /// ever enters `Py_FatalError`.
    #[uprobe(path = "/usr/lib/libpython3.12.so.1.0", function = "Py_FatalError")]
    pub fn on_python_fatal(_ctx: ProbeContext) -> u32 {
        fail(
            c"python_fatal_error",
            c"unmodified python runtime hit Py_FatalError",
        );
        0
    }
}

async fn record_with_aya(mode: &str) -> Result<ClusterManifest> {
    Suite::from_path("compose.yaml")
        .node_command("ledger", ["python3", "-B", "/build/ledger.py", mode, "5"])
        .node_ebpf("ledger", durability_guard())
        .verify_replay(Replay::Every)
        .record_async()
        .await
}

#[tokio::test]
async fn sqlite_full_sync_satisfies_durability_invariant() -> Result<()> {
    let run = record_with_aya("full").await?;
    assert!(run.verdict.passed(), "{:?}", run.verdict);
    assert!(
        run.probes.get("uprobe_sqlite3_step").copied().unwrap_or(0) > 0,
        "expected libsqlite3 uprobe_sqlite3_step hits: {:?}",
        run.probes
    );
    assert!(
        run.probes.get("kernel_ext4_sync_file").copied().unwrap_or(0) > 0,
        "expected kernel ext4_sync_file hits: {:?}",
        run.probes
    );
    assert!(
        run.probes.get("uprobe_sqlite3_close").copied().unwrap_or(0) > 0,
        "expected sqlite3_close* glob uprobe hits: {:?}",
        run.probes
    );
    assert!(
        run.probes.get("sqlite3_close_v2").copied().unwrap_or(0) > 0
            || run.probes.get("sqlite3_close").copied().unwrap_or(0) > 0,
        "expected Aya probe_uprobe_symbol() to record resolved sqlite3_close* symbol: {:?}",
        run.probes
    );
    Ok(())
}

#[tokio::test]
async fn sqlite_synchronous_off_fails_durability_oracle_even_on_exit_zero() -> Result<()> {
    let run = record_with_aya("unsafe").await?;
    assert!(run.verdict.failed(), "{:?}", run.verdict);
    let ledger = &run.outcome.as_ref().expect("recorded outcome").nodes[0];
    assert_eq!(ledger.status, Some(0));
    let Verdict::Failed { reasons } = &ledger.verdict else {
        panic!("unexpected worker verdict: {:?}", ledger.verdict);
    };
    let [Reason::FailedAssertions { assertions }] = reasons.as_slice() else {
        panic!("unexpected failure reasons: {reasons:?}");
    };
    assert!(
        assertions
            .iter()
            .any(|a| a.text.contains("sqlite_commit_durability")),
        "expected sqlite_commit_durability failure: {assertions:?}"
    );
    assert!(
        run.probes.get("uprobe_sqlite3_step").copied().unwrap_or(0) > 0,
        "expected sqlite3_step hits before durability violation: {:?}",
        run.probes
    );
    assert_eq!(
        run.probes.get("kernel_ext4_sync_file").copied().unwrap_or(0),
        0,
        "synchronous=OFF must produce zero ext4_sync_file calls: {:?}",
        run.probes
    );
    Ok(())
}

#[tokio::test]
async fn sqlite_mixed_mode_dropping_sync_after_schema_fails_oracle() -> Result<()> {
    let run = record_with_aya("mixed").await?;
    assert!(run.verdict.failed(), "{:?}", run.verdict);
    let ledger = &run.outcome.as_ref().expect("recorded outcome").nodes[0];
    assert_eq!(ledger.status, Some(0));
    let Verdict::Failed { reasons } = &ledger.verdict else {
        panic!("unexpected worker verdict: {:?}", ledger.verdict);
    };
    let [Reason::FailedAssertions { assertions }] = reasons.as_slice() else {
        panic!("unexpected failure reasons: {reasons:?}");
    };
    assert!(
        assertions
            .iter()
            .any(|a| a.text.contains("sqlite_commit_durability")),
        "expected sqlite_commit_durability failure in mixed mode: {assertions:?}"
    );
    assert!(
        run.probes.get("kernel_ext4_sync_file").copied().unwrap_or(0) > 0,
        "mixed mode must observe earlier schema ext4_sync_file before failing on unsynced inserts: {:?}",
        run.probes
    );
    Ok(())
}

#[tokio::test]
async fn shared_library_uprobe_globs_resolve_individual_sqlite_symbols() -> Result<()> {
    let run = Suite::from_path("compose.yaml")
        .node_command("ledger", ["python3", "-B", "/build/ledger.py", "full", "3"])
        .node_uprobes_in(
            "ledger",
            "/usr/lib/libsqlite3.so.0",
            [
                "sqlite3_open*",
                "sqlite3_prepare_v*",
                "sqlite3_step",
                "sqlite3_close*",
            ],
        )
        .verify_replay(Replay::Every)
        .record_async()
        .await?;

    assert!(run.verdict.passed(), "{:?}", run.verdict);
    assert!(
        run.probes.get("sqlite3_open_v2").copied().unwrap_or(0) > 0
            || run.probes.get("sqlite3_open").copied().unwrap_or(0) > 0,
        "expected resolved sqlite3_open* symbol hit: {:?}",
        run.probes
    );
    assert!(
        run.probes.get("sqlite3_prepare_v2").copied().unwrap_or(0) > 0
            || run.probes.get("sqlite3_prepare_v3").copied().unwrap_or(0) > 0,
        "expected resolved sqlite3_prepare_v* symbol hit: {:?}",
        run.probes
    );
    assert!(
        run.probes.get("sqlite3_step").copied().unwrap_or(0) > 0,
        "expected sqlite3_step hit: {:?}",
        run.probes
    );
    assert!(
        run.probes.get("sqlite3_close_v2").copied().unwrap_or(0) > 0
            || run.probes.get("sqlite3_close").copied().unwrap_or(0) > 0,
        "expected resolved sqlite3_close* symbol hit: {:?}",
        run.probes
    );
    assert!(
        !run.probes.contains_key("sqlite3_open*")
            && !run.probes.contains_key("sqlite3_close*"),
        "raw glob patterns must not be recorded as probe names: {:?}",
        run.probes
    );
    Ok(())
}
