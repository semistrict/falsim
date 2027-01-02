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
use falsim_test::ebpf::{EbpfAttach, EbpfHook, EbpfProgram, EbpfSpec, EbpfStmt};
use falsim_test::spec::FaultSpecFile;
use falsim_test::{Explore, Replay, Suite, sdk, sim};
use tokio::time::Instant;

const ETCD_BIN: &str = "/usr/local/bin/etcd";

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

    // Each glob expands deterministically in `falsim-init` over etcd's
    // `.gopclntab`, recording each matched symbol's own resolved name.
    let ebpf = EbpfSpec::uprobes(ETCD_BIN, ETCD_UPROBE_GLOBS);
    let explore = Explore::new(10)
        .from_checkpoint()
        .nemesis()
        .sample_ms(25)
        .trigger_probes(ETCD_UPROBE_GLOBS)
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

    let mut suite = Suite::new(spec)
        .test_node("driver")
        .seed(42)
        .timeout_ms(60_000)
        .wall_timeout_ms(180_000)
        .explore(explore);

    for node in ETCD_NODES {
        suite = suite.node_ebpf(node, ebpf.clone());
    }
    suite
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

    // Scope the WAL uprobe exclusively to `etcd1` so `after_probe` schedules
    // faults at the committed slice end of `etcd1`'s `(*WAL).Save` bucket
    // crossings (1, 2, 4, ...):
    // 1. Stall `etcd1`'s disk for 100 ms.
    // 2. Crash `etcd2` and restart it 600 ms later while `etcd1` + `etcd3`
    //    maintain Raft quorum.
    spec.faults = vec![
        FaultSpecFile {
            after_signal: None,
            after_probe: Some(WAL_SAVE_SYM.into()),
            at_ms: 0,
            kind: "stall_disk".into(),
            groups: Vec::new(),
            blocked: Vec::new(),
            node: Some("etcd1".into()),
            until_ms: Some(100),
            io_error_ppm: None,
        },
        FaultSpecFile {
            after_signal: None,
            after_probe: Some(WAL_SAVE_SYM.into()),
            at_ms: 0,
            kind: "crash".into(),
            groups: Vec::new(),
            blocked: Vec::new(),
            node: Some("etcd2".into()),
            until_ms: None,
            io_error_ppm: None,
        },
        FaultSpecFile {
            after_signal: None,
            after_probe: Some(WAL_SAVE_SYM.into()),
            at_ms: 600,
            kind: "restart".into(),
            groups: Vec::new(),
            blocked: Vec::new(),
            node: Some("etcd2".into()),
            until_ms: None,
            io_error_ppm: None,
        },
    ];

    let ebpf = EbpfSpec::uprobes(ETCD_BIN, ["*/wal.(*WAL).Save*"]);

    Suite::new(spec)
        .test_node("driver")
        .seed(7)
        .timeout_ms(60_000)
        .wall_timeout_ms(180_000)
        .node_ebpf("etcd1", ebpf)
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
    // actually triggered disk stalls on `etcd1` plus crash and restart of
    // `etcd2` via `after_probe` (no other fault triggers exist in this spec).
    let feed = sim::feed_async(0, None, Some(512)).await?;
    let events = feed["events"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let saw_stall = events
        .iter()
        .any(|e| e["kind"] == "disk_stall" && e["node"] == "etcd1");
    let saw_crash = events
        .iter()
        .any(|e| e["kind"] == "node_crash" && e["node"] == "etcd2");
    let saw_restart = events
        .iter()
        .any(|e| e["kind"] == "node_restart" && e["node"] == "etcd2");
    ensure!(
        saw_stall && saw_crash && saw_restart,
        "expected after_probe(WAL.Save) on etcd1 to trigger etcd1 disk_stall and etcd2 node_crash/node_restart; feed={feed}"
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

    // Probe unmodified Go runtime internals directly from etcd's `.gopclntab`:
    // - `runtime.gcStart*` (garbage collector cycle start, glob fails closed if absent)
    // - `net.(*conn).Read*` (Go netpoller TCP read path)
    // - `runtime.throw` (instant fatal oracle failing the run if Go throws)
    let ebpf = EbpfSpec::Program(EbpfProgram {
        name: Some("etcd-go-runtime".into()),
        track_procs: Vec::new(),
        hooks: vec![
            EbpfHook::uprobe(ETCD_BIN, "runtime.gcStart*"),
            EbpfHook::uprobe(ETCD_BIN, "net.(*conn).Read*"),
            EbpfHook {
                attach: EbpfAttach::Uprobe {
                    path: ETCD_BIN.into(),
                    symbol: "runtime.throw".into(),
                },
                filter: None,
                ops: vec![EbpfStmt::Fail {
                    id: "go_runtime_throw".into(),
                    msg: "unmodified etcd entered runtime.throw".into(),
                    args: Vec::new(),
                }],
            },
        ],
    });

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

    let mut suite = Suite::new(spec)
        .test_node("driver")
        .seed(11)
        .timeout_ms(60_000)
        .wall_timeout_ms(180_000)
        .explore(explore);

    for node in ETCD_NODES {
        suite = suite.node_ebpf(node, ebpf.clone());
    }
    suite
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
