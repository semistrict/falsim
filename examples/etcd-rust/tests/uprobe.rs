//! End-to-end eBPF uprobe scheduling and probe-ordering exploration against
//! an unmodified 3-node `quay.io/coreos/etcd:v3.5.21` cluster.

use std::time::Duration;

use anyhow::{Result, ensure};
use etcd_rust::client::EtcdClient;
use etcd_rust::cluster::{self, ETCD_NODES};
use falsim_test::ebpf::EbpfSpec;
use falsim_test::{Explore, Suite, sdk, sim};
use tokio::time::Instant;

const ETCD_BIN: &str = "/usr/local/bin/etcd";

const ETCD_UPROBE_FUNCS: [&str; 4] = [
    "go.etcd.io/etcd/server/v3/wal.(*WAL).Save",
    "go.etcd.io/etcd/server/v3/etcdserver.(*EtcdServer).applyEntryNormal",
    "go.etcd.io/etcd/server/v3/mvcc/backend.(*batchTxBuffered).Commit",
    "go.etcd.io/etcd/server/v3/etcdserver.(*EtcdServer).linearizableReadNotify",
];

fn uprobe_suite() -> Suite {
    let mut spec = cluster::spec("uprobe");
    // Drop the unused reply-proxy node so only etcd1..3 and driver boot.
    spec.nodes.retain(|n| n.name != "proxy");

    // Each uprobe defaults its probe name to the full trapped function name.
    let ebpf = EbpfSpec::uprobes(ETCD_BIN, ETCD_UPROBE_FUNCS);
    let explore = Explore::new(10)
        .from_checkpoint()
        .nemesis()
        .sample_ms(25)
        .trigger_probes(ETCD_UPROBE_FUNCS)
        .check_coverage(|report| {
            for expected in ETCD_UPROBE_FUNCS {
                ensure!(
                    report.probes.iter().any(|p| p == expected),
                    "expected eBPF uprobe {expected:?} to fire on unmodified etcd; observed: {:?}",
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
        .runtime_dir(cluster::locate_runtime_dir())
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
