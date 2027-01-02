//! End-to-end eBPF uprobe examples against an unmodified 3-node
//! `quay.io/coreos/etcd:v3.5.21` cluster:
//!
//! 1. Guided probe-ordering exploration using uprobe symbol globs and
//!    `trigger_probes` globs (`etcd_uprobe_probe_ordering`).
//! 2. Probe-triggered `after_probe` fault injection scoped to `etcd1`'s
//!    `(*WAL).Save` bucket crossings at committed slice ends
//!    (`etcd_uprobe_surgical_wal_fault`).
//! 3. Go runtime internals probing (`runtime.gcStart`, `net.(*conn).Read`,
//!    and a fatal `runtime.throw` trap) (`etcd_uprobe_go_runtime_internals`).

use std::time::Duration;

use anyhow::{Result, ensure};
use etcd_rust::client::EtcdClient;
use etcd_rust::cluster::{self, ETCD_NODES};
use falsim_test::ebpf::{EbpfHook, EbpfProgram};
use falsim_test::{Explore, Fault, Replay, Suite, sdk, sim};
use tokio::time::Instant;

const WAL_SAVE_SYM: &str = "go.etcd.io/etcd/server/v3/wal.(*WAL).Save";
const APPLY_NORMAL_SYM: &str = "go.etcd.io/etcd/server/v3/etcdserver.(*EtcdServer).applyEntryNormal";
const BACKEND_COMMIT_SYM: &str = "go.etcd.io/etcd/server/v3/mvcc/backend.(*batchTxBuffered).Commit";
const LINEARIZABLE_READ_SYM: &str =
    "go.etcd.io/etcd/server/v3/etcdserver.(*EtcdServer).linearizableReadNotify";

const ETCD_UPROBE_GLOBS: [&str; 4] = [
    "*/wal.(*WAL).Save*",
    "*/etcdserver.(*EtcdServer).applyEntry*",
    "*/mvcc/backend.(*batchTxBuffered).Commit*",
    "*/etcdserver.(*EtcdServer).linearizableReadNotify",
];

const EXPECTED_RESOLVED_PROBES: [&str; 4] = [
    WAL_SAVE_SYM,
    APPLY_NORMAL_SYM,
    BACKEND_COMMIT_SYM,
    LINEARIZABLE_READ_SYM,
];

fn uprobe_suite() -> Suite {
    let mut spec = cluster::spec("uprobe");
    // Drop the unused reply-proxy node so only etcd1..3 and driver boot.
    spec.nodes.retain(|n| n.name != "proxy");

    // Each glob expands deterministically in `falsim-init` over each node's own
    // `etcd` binary (`.gopclntab`) without repeating the binary path, and
    // `trigger_uprobes()` registers all uprobe hooks as guided trigger probes.
    let explore = Explore::new(10)
        .from_checkpoint()
        .nemesis()
        .sample_ms(25)
        .trigger_uprobes()
        .check_coverage(|report| {
            for expected in EXPECTED_RESOLVED_PROBES {
                ensure!(
                    report.probes.iter().any(|p| p == expected),
                    "expected glob-resolved eBPF uprobe {expected:?} to fire on unmodified etcd; observed: {:?}",
                    report.probes
                );
            }
            ensure!(
                report.probe_orders > 0,
                "expected guided exploration to observe directed probe orders across etcd uprobes"
            );
            ensure!(
                report.order_forks > 0,
                "expected guided exploration to dispatch alternate-ordering branches"
            );
            Ok(())
        });

    Suite::new(spec)
        .test_node("driver")
        .seed(42)
        .timeout_ms(60_000)
        .wall_timeout_ms(180_000)
        .uprobes_on(ETCD_NODES, ETCD_UPROBE_GLOBS)
        .explore(explore)
}

#[falsim_test::test(uprobe_suite())]
async fn etcd_uprobe_probe_ordering() -> Result<()> {
    let client = EtcdClient::new()?;
    let _leader = client
        .find_leader(
            &ETCD_NODES,
            ETCD_NODES.len(),
            1,
            Instant::now() + Duration::from_secs(20),
        )
        .await?;

    // Checkpoint the warm 3-node cluster so every guided branch forks after
    // Raft election and focuses perturbation directly on concurrent KV traffic.
    sim::checkpoint_async().await?;

    let deadline = Instant::now() + Duration::from_secs(15);
    let (r1, r2, r3) = tokio::join!(
        client.put(&ETCD_NODES, "k1", "v1", deadline),
        client.put(&ETCD_NODES, "k2", "v2", deadline),
        client.get(&ETCD_NODES, "k1", false, deadline),
    );
    let rev1 = r1?;
    let rev2 = r2?;
    let (_maybe_v1, read_rev) = r3?;

    let rev3 = client.put(&ETCD_NODES, "k1", "v3", deadline).await?;
    let (v1_final, r1_final) = client.get(&ETCD_NODES, "k1", false, deadline).await?;
    let (v2_final, r2_final) = client.get(&ETCD_NODES, "k2", false, deadline).await?;

    sdk::always!(
        v1_final.as_deref() == Some("v3") && r1_final >= rev3,
        "k1-final-linearizable"
    );
    sdk::always!(
        v2_final.as_deref() == Some("v2") && r2_final >= rev2 && rev1 > 0 && read_rev >= 0,
        "k2-final-linearizable"
    );
    Ok(())
}

fn surgical_wal_fault_suite() -> Suite {
    let mut spec = cluster::spec("uprobe-wal-fault");
    spec.nodes.retain(|n| n.name != "proxy");

    // Attach the WAL uprobe across all three etcd nodes, while scoping each
    // one-shot (`once()`) `after_probe` fault specifically to `etcd1`'s first
    // `(*WAL).Save` crossing (`on_node("etcd1")`):
    // 1. Stall `etcd1`'s disk for 100 ms.
    // 2. Crash `etcd2` and restart it 600 ms later while `etcd1` + `etcd3`
    //    maintain Raft quorum.
    Suite::new(spec)
        .test_node("driver")
        .seed(7)
        .timeout_ms(60_000)
        .wall_timeout_ms(180_000)
        .uprobes_on(ETCD_NODES, ["*/wal.(*WAL).Save*"])
        .fault(
            Fault::stall_disk("etcd1", 100)
                .after_probe(WAL_SAVE_SYM)
                .on_node("etcd1")
                .once(),
        )
        .fault(
            Fault::crash("etcd2")
                .after_probe(WAL_SAVE_SYM)
                .on_node("etcd1")
                .once(),
        )
        .fault(
            Fault::restart("etcd2")
                .after_probe(WAL_SAVE_SYM)
                .on_node("etcd1")
                .once()
                .delay_ms(600),
        )
        .verify_replay(Replay::Every)
}

#[falsim_test::test(surgical_wal_fault_suite())]
async fn etcd_uprobe_surgical_wal_fault() -> Result<()> {
    let client = EtcdClient::new()?;
    let _leader = client
        .find_leader(&ETCD_NODES, 2, 1, Instant::now() + Duration::from_secs(20))
        .await?;

    let deadline = Instant::now() + Duration::from_secs(20);
    let rev1 = client.put(&ETCD_NODES, "wal-key", "v1", deadline).await?;
    let rev2 = client.put(&ETCD_NODES, "wal-key", "v2", deadline).await?;
    let (val, read_rev) = client
        .get(&ETCD_NODES, "wal-key", false, deadline)
        .await?;

    // Verify from the cluster event feed that `etcd1`'s `(*WAL).Save` uprobe
    // triggered each `once()` fault exactly once (even though all 3 nodes emit
    // `(*WAL).Save` across many bucket crossings).
    let feed = sim::feed_async(0, None, Some(512)).await?;
    let events = feed["events"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let stall_count = events
        .iter()
        .filter(|e| e["kind"] == "disk_stall" && e["node"] == "etcd1")
        .count();
    let crash_count = events
        .iter()
        .filter(|e| e["kind"] == "node_crash" && e["node"] == "etcd2")
        .count();
    let restart_count = events
        .iter()
        .filter(|e| e["kind"] == "node_restart" && e["node"] == "etcd2")
        .count();
    ensure!(
        stall_count == 1 && crash_count == 1 && restart_count == 1,
        "expected once() after_probe(WAL.Save) on etcd1 to trigger exactly 1 disk_stall/crash/restart (got stall={stall_count}, crash={crash_count}, restart={restart_count}); feed={feed}"
    );

    sdk::always!(
        val.as_deref() == Some("v2") && read_rev >= rev2 && rev2 > rev1,
        "wal-boundary-crash-preserves-linearizability"
    );
    Ok(())
}

fn go_runtime_suite() -> Suite {
    let mut spec = cluster::spec("uprobe-go-runtime");
    spec.nodes.retain(|n| n.name != "proxy");

    // Probe unmodified Go runtime internals directly on each node's own `etcd`
    // executable (`.gopclntab`) with fluent Rust builders:
    // - `runtime.gcStart*` (garbage collector cycle start, glob fails closed if absent)
    // - `net.(*conn).Read*` (Go netpoller TCP read path)
    // - `runtime.throw` (instant fatal oracle failing the run if Go throws)
    let ebpf = EbpfProgram::new()
        .name("etcd-go-runtime")
        .hook(EbpfHook::uprobe_self("runtime.gcStart*"))
        .hook(EbpfHook::uprobe_self("net.(*conn).Read*"))
        .hook(
            EbpfHook::uprobe_self("runtime.throw")
                .fail("go_runtime_throw", "unmodified etcd entered runtime.throw"),
        );

    let explore = Explore::new(2)
        .from_checkpoint()
        .sample_ms(25)
        .check_coverage(|report| {
            ensure!(
                report.probes.iter().any(|p| p == "runtime.gcStart"),
                "expected Go runtime.gcStart uprobe to fire on unmodified etcd; observed: {:?}",
                report.probes
            );
            ensure!(
                report.probes.iter().any(|p| p == "net.(*conn).Read"),
                "expected Go net.(*conn).Read uprobe to fire on unmodified etcd; observed: {:?}",
                report.probes
            );
            Ok(())
        });

    Suite::new(spec)
        .test_node("driver")
        .seed(11)
        .timeout_ms(60_000)
        .wall_timeout_ms(180_000)
        .ebpf_on(ETCD_NODES, ebpf)
        .explore(explore)
}

#[falsim_test::test(go_runtime_suite())]
async fn etcd_uprobe_go_runtime_internals() -> Result<()> {
    let client = EtcdClient::new()?;
    let _leader = client
        .find_leader(&ETCD_NODES, 2, 1, Instant::now() + Duration::from_secs(30))
        .await?;

    sim::checkpoint_async().await?;

    let deadline = Instant::now() + Duration::from_secs(15);
    let rev = client.put(&ETCD_NODES, "rt", "ok", deadline).await?;
    let (val, read_rev) = client.get(&ETCD_NODES, "rt", false, deadline).await?;
    sdk::always!(
        val.as_deref() == Some("ok") && read_rev >= rev,
        "go-runtime-uprobe-linearizable"
    );
    Ok(())
}
