//! End-to-end async Rust verification of an unmodified 3-node etcd v3.5.21 cluster.
//!
//! Combines all four guided exploration capabilities against real etcd nodes
//! backed by persistent ext4 VirtIO-blk disks:
//! - `sim::operations_async` drives typed KV writes, deletes, and compactions.
//! - `sim::arm_response_async` + `sim::response_point_async` (via the `proxy`
//!   node in `src/proxy.rs`) holds a committed `POST /v3/kv/put` reply after
//!   Raft commits it and before the client sees `200 OK`.
//! - `sim::explore_alternatives_async` branches from that parked-reply
//!   checkpoint across delivery, leader crash, and leader isolation.
//! - `sim::audit_map_async` compares live reads against a disposable copy that
//!   runs compaction, defragmentation, and a leader power-loss restart.
//! - `GuestMonitor` enforces bounded recovery after real hypervisor crash and
//!   partition events plus monotonic read revisions across failovers.
//!
//! Reusable etcd HTTP client, proxy server, and cluster topology boilerplate
//! live under `src/` (`etcd_rust::{client, cluster, proxy}`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use etcd_rust::client::EtcdClient;
use etcd_rust::cluster::{self, ETCD_NODES};
use etcd_rust::proxy::{self, PutReplyHit, REPLY_SITE};
use falsim_test::ltl::{
    GuestMonitor, LtlProperty, LtlPropertyStatus, SnapshotEvent, SnapshotObsExt, SnapshotView,
    always, eventually_within, named, pure, thunk,
};
use falsim_test::{
    DiskFaults, Explore, ObsKey, ResponseSite, Suite, sdk,
    sim::{self, AuditVariant, Observation, ResponseAction},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::{Instant, sleep};

const HANDOFF_KEY: &str = "handoff";
const PROP_RECOVERY: &str = "committed_write_recovers_after_fault";
const PROP_MONOTONIC: &str = "monotonic_read_revision";
const SCENARIO_MONOTONIC: &str = "etcd_monotonic_reads";

struct EtcdObservables {
    committed_rev: ObsKey,
    read_rev: ObsKey,
    reply_site: ResponseSite,
}

impl EtcdObservables {
    fn new() -> Self {
        Self {
            committed_rev: ObsKey::new("committed_rev"),
            read_rev: ObsKey::new("read_rev"),
            reply_site: ResponseSite::new(REPLY_SITE),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum EtcdOp {
    Put { key: String, val: String },
    Delete { key: String },
    Compact,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
enum RecoveryAction {
    Deliver,
    SuppressAndCrashLeader,
    SuppressAndPartitionLeader,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum AuditOp {
    Compact,
    Defrag,
    CrashAndRestartLeader,
    ReadAll,
}

/// Guest entry point launched on the `proxy` node by `cluster::spec`.
#[tokio::test(flavor = "current_thread")]
#[ignore = "service entry point in the guest"]
async fn reply_proxy() -> Result<()> {
    if std::env::var_os(proxy::ENV_VAR).is_none() {
        return Ok(());
    }
    proxy::serve().await
}

fn etcd_suite(serializable: bool) -> Suite {
    let mode = if serializable {
        "serializable"
    } else {
        "linearizable"
    };

    // Use partial_flush_on_crash_ppm (leaving torn_write_on_crash_ppm at 0 so
    // ext4 remains mountable across simulated power-loss crashes).
    let disk_faults = DiskFaults {
        partial_flush_on_crash_ppm: 500_000,
        arm_after_mount: true,
        ..DiskFaults::default()
    };

    let explore = Explore::new(6)
        .operations()
        .disk_faults(disk_faults)
        .minimize(if serializable { 12 } else { 1 });

    let explore = if serializable {
        explore
    } else {
        explore.check_coverage(|report| {
            ensure!(
                !report.alternatives.is_empty(),
                "expected at least one explore_alternatives checkpoint"
            );
            for cp in &report.alternatives {
                ensure!(
                    cp.missing.is_empty(),
                    "missing alternative choices at {}: {:?}",
                    cp.checkpoint,
                    cp.missing
                );
                ensure!(cp.choices.len() == 3, "expected 3 recovery choices");
                for choice in &cp.choices {
                    ensure!(
                        choice.passed >= 1,
                        "expected passing run for {:?}",
                        choice.value
                    );
                }
            }
            for probe in [
                "etcd_put",
                "etcd_delete",
                "etcd_compact",
                "etcd_reply_parked",
                "etcd_audit_ok",
                "etcd_crash_recovered",
                "etcd_partition_recovered",
            ] {
                ensure!(
                    report.probes.iter().any(|p| p.contains(probe)),
                    "expected probe {probe} to be hit"
                );
            }
            Ok(())
        })
    };

    Suite::new(cluster::spec(mode))
        .test_node("driver")
        .runtime_dir(cluster::locate_runtime_dir())
        .seed(42)
        .timeout_ms(60_000)
        .wall_timeout_ms(180_000)
        .explore(explore)
}

fn is_driver_read_event(s: &SnapshotView<'_>, read_rev: &ObsKey) -> bool {
    s.current_node() == "driver"
        && matches!(
            s.current_event(),
            Some(SnapshotEvent::ObsUpdate { key, .. }) if key == read_rev.name()
        )
}

fn ltl_properties(obs: &EtcdObservables) -> Vec<LtlProperty> {
    let committed_rev = obs.committed_rev.clone();
    let read_rev_rec = obs.read_rev.clone();
    // Require a fresh driver `read_rev` observation *after* the fault event so
    // a stale pre-fault read already in the snapshot cannot discharge recovery.
    let recovery = LtlProperty::new(
        PROP_RECOVERY,
        always(move |s: &SnapshotView<'_>| {
            let Some(driver_id) = s.symbol("driver") else {
                return pure(true);
            };
            let Some(rev) = s.obs_i64_key(driver_id, &committed_rev) else {
                return pure(true);
            };
            let read_rev = read_rev_rec.clone();
            let fault = named("node_crashed", s.node_crashed(None))
                .or(named("net_partition", s.net_partition()));
            fault.implies(eventually_within(
                Duration::from_secs(5),
                thunk(
                    "post_fault_read_serves_committed_rev",
                    move |s: &SnapshotView<'_>| {
                        is_driver_read_event(s, &read_rev)
                            && s.obs_i64_key(driver_id, &read_rev)
                                .is_some_and(|r| r >= rev)
                    },
                ),
            ))
        }),
    )
    .description(
        "committed write stays readable within 5s virtual time after leader crash or partition",
    )
    .scenario("etcd_fault_recovery");

    let read_rev_mono = obs.read_rev.clone();
    // Gate on actual `read_rev` observations so unrelated ticks or fault events
    // do not accumulate redundant inner `always` checks.
    let monotonic = LtlProperty::new(
        PROP_MONOTONIC,
        always(move |s: &SnapshotView<'_>| {
            if !is_driver_read_event(s, &read_rev_mono) {
                return pure(true);
            }
            let Some(driver_id) = s.symbol("driver") else {
                return pure(true);
            };
            let Some(r1) = s.obs_i64_key(driver_id, &read_rev_mono) else {
                return pure(true);
            };
            let read_rev = read_rev_mono.clone();
            always(thunk(
                "read_rev_non_decreasing",
                move |s: &SnapshotView<'_>| {
                    !is_driver_read_event(s, &read_rev)
                        || s.obs_i64_key(driver_id, &read_rev)
                            .is_none_or(|r2| r2 >= r1)
                },
            ))
        }),
    )
    .description("observed read revisions never move backwards across failovers or partitions")
    .scenario(SCENARIO_MONOTONIC);

    vec![recovery, monotonic]
}

fn operation_seeds() -> Vec<Vec<EtcdOp>> {
    use EtcdOp::*;
    vec![vec![
        Put {
            key: "alpha".into(),
            val: "v1".into(),
        },
        Put {
            key: "beta".into(),
            val: "v1".into(),
        },
        Delete { key: "beta".into() },
        Compact,
        Put {
            key: "alpha".into(),
            val: "v2".into(),
        },
    ]]
}

/// Reads every key in `keys` linearly and reports each individual read
/// revision to `monitor` so individual regressions cannot be masked by a max.
async fn read_all_keys(
    client: &EtcdClient,
    candidates: &[&str],
    keys: &[String],
    monitor: &mut GuestMonitor,
    read_rev: &ObsKey,
    deadline: Instant,
) -> Result<BTreeMap<String, Option<String>>> {
    let mut out = BTreeMap::new();
    for k in keys {
        let (val, rev) = client.get(candidates, k, false, deadline).await?;
        monitor.observe_key_async(None, read_rev, rev).await?;
        out.insert(k.clone(), val);
    }
    Ok(out)
}

async fn run_etcd_workload(serializable: bool) -> Result<()> {
    let obs = EtcdObservables::new();
    let client = EtcdClient::new()?;
    let _initial_leader = client
        .wait_cluster_ready(&ETCD_NODES, 1, Instant::now() + Duration::from_secs(20))
        .await?;
    let mut monitor = GuestMonitor::start_async(ltl_properties(&obs)).await?;

    let mut model: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut all_keys: BTreeSet<String> = BTreeSet::new();
    let mut latest_rev = 0i64;
    let mut compacted_rev = 0i64;

    // 1. Explore typed operations from a warm, already-elected 3-node cluster.
    for op in sim::operations_async(&operation_seeds()).await? {
        let op_deadline = Instant::now() + Duration::from_secs(10);
        match op {
            EtcdOp::Put { key, val } => {
                let rev = client.put(&ETCD_NODES, &key, &val, op_deadline).await?;
                latest_rev = latest_rev.max(rev);
                all_keys.insert(key.clone());
                model.insert(key, Some(val));
                monitor
                    .observe_key_async(None, &obs.committed_rev, latest_rev)
                    .await?;
                sdk::probe!(etcd_put);
            }
            EtcdOp::Delete { key } => {
                let rev = client.delete(&ETCD_NODES, &key, op_deadline).await?;
                latest_rev = latest_rev.max(rev);
                all_keys.insert(key.clone());
                model.insert(key, None);
                monitor
                    .observe_key_async(None, &obs.committed_rev, latest_rev)
                    .await?;
                sdk::probe!(etcd_delete);
            }
            EtcdOp::Compact => {
                if latest_rev > compacted_rev {
                    let leader = client.find_leader(&ETCD_NODES, 2, 1, op_deadline).await?;
                    client
                        .compact(&leader.node, latest_rev, op_deadline)
                        .await?;
                    compacted_rev = latest_rev;
                    sdk::probe!(etcd_compact);
                }
            }
        }
    }

    // 2. Arm a response intervention on `proxy`, send a PUT to the verified
    //    current leader through it, and wait until Raft commits the write while
    //    its `200 OK` reply is parked inside the proxy.
    let handoff_deadline = Instant::now() + Duration::from_secs(10);
    let leader = client
        .find_leader(&ETCD_NODES, 3, 1, handoff_deadline)
        .await?;
    let others: Vec<&str> = ETCD_NODES
        .iter()
        .copied()
        .filter(|&n| n != leader.node)
        .collect();
    let arm =
        sim::arm_response_site_async("proxy", &obs.reply_site, json!({ "key": HANDOFF_KEY }))
            .await?;
    let in_flight = client.spawn_proxied_put(&leader.node, HANDOFF_KEY, "committed-1");

    let poll_deadline = Instant::now() + Duration::from_secs(10);
    let hit = loop {
        if let Some(hit) = arm.poll_async::<PutReplyHit>().await? {
            break hit;
        }
        if in_flight.is_finished() {
            return Err(in_flight.into_early_exit_err().await);
        }
        ensure!(
            Instant::now() < poll_deadline,
            "timed out waiting for proxy response_point hit"
        );
        sleep(Duration::from_millis(10)).await;
    };
    ensure!(
        hit.context.target == format!("{}:2379", leader.node),
        "proxy replied from unexpected node {}",
        hit.context.target
    );
    client
        .verify_still_leader(&leader, Instant::now() + Duration::from_secs(2))
        .await?;
    let held_rev = hit.context.revision;
    latest_rev = latest_rev.max(held_rev);
    all_keys.insert(HANDOFF_KEY.into());
    model.insert(HANDOFF_KEY.into(), Some("committed-1".into()));
    monitor
        .observe_key_async(None, &obs.committed_rev, latest_rev)
        .await?;
    sdk::probe!(etcd_reply_parked);

    // 3. Branch every recovery fate from that exact live checkpoint.
    let action = sim::explore_alternatives_async(&[
        RecoveryAction::Deliver,
        RecoveryAction::SuppressAndCrashLeader,
        RecoveryAction::SuppressAndPartitionLeader,
    ])
    .await?;

    match action {
        RecoveryAction::Deliver => {
            arm.resolve_async(ResponseAction::Deliver).await?;
            let delivered_rev = in_flight.expect_delivered(Duration::from_secs(5)).await?;
            ensure!(delivered_rev == held_rev, "delivered revision mismatch");
            let read_deadline = Instant::now() + Duration::from_secs(5);
            let (val, rev) = client
                .get(&ETCD_NODES, HANDOFF_KEY, false, read_deadline)
                .await?;
            sdk::always!(
                val.as_deref() == Some("committed-1") && rev >= latest_rev,
                delivered_write_readable
            );
            monitor.observe_key_async(None, &obs.read_rev, rev).await?;

            // 4. Disposable guided audit: compare live reads (including deleted
            //    keys so resurrection is detectable) against a copy that
            //    compacts, defragments, and power-loss restarts the leader.
            let tracked_keys: Vec<String> = all_keys.iter().cloned().collect();
            let audit_leader = leader.clone();
            let audit_rev = rev;
            let programs = [
                AuditVariant::new("live", vec![AuditOp::ReadAll]).timeout_ms(10_000),
                AuditVariant::new(
                    "compact-defrag-restart",
                    vec![
                        AuditOp::Compact,
                        AuditOp::Defrag,
                        AuditOp::CrashAndRestartLeader,
                        AuditOp::ReadAll,
                    ],
                )
                .timeout_ms(20_000),
            ];
            let results =
                sim::audit_map_async("compact-defrag-restart", &programs, async |variant, ops| {
                    let budget = if variant == "live" {
                        Duration::from_secs(8)
                    } else {
                        Duration::from_secs(18)
                    };
                    let audit_deadline = Instant::now() + budget;
                    let mut steps = Vec::new();
                    let mut crashed = false;
                    for op in ops {
                        match op {
                            AuditOp::Compact => {
                                if audit_rev > compacted_rev {
                                    client
                                        .compact(&audit_leader.node, audit_rev, audit_deadline)
                                        .await?;
                                }
                                steps.push("compact");
                            }
                            AuditOp::Defrag => {
                                client.defrag(&audit_leader.node, audit_deadline).await?;
                                steps.push("defrag");
                            }
                            AuditOp::CrashAndRestartLeader => {
                                client
                                    .verify_still_leader(&audit_leader, audit_deadline)
                                    .await?;
                                sim::call_async("crash", json!({ "node": audit_leader.node }))
                                    .await?;
                                monitor.poll_async().await?;
                                ensure!(
                                    monitor.next_deadline_ns().is_some(),
                                    "audit crash must open a post-fault recovery deadline"
                                );
                                crashed = true;
                                sim::call_async("restart", json!({ "node": audit_leader.node }))
                                    .await?;
                                let rejoined = client
                                    .wait_cluster_ready(
                                        &ETCD_NODES,
                                        audit_leader.term + 1,
                                        audit_deadline,
                                    )
                                    .await?;
                                ensure!(
                                    rejoined.term > audit_leader.term,
                                    "restarted cluster must advance beyond term {}",
                                    audit_leader.term
                                );
                                steps.push("restart");
                            }
                            AuditOp::ReadAll => {
                                let kvs = read_all_keys(
                                    &client,
                                    &ETCD_NODES,
                                    &tracked_keys,
                                    &mut monitor,
                                    &obs.read_rev,
                                    audit_deadline,
                                )
                                .await?;
                                if crashed {
                                    ensure!(
                                        monitor.next_deadline_ns().is_none(),
                                        "audit restart must discharge its recovery obligation"
                                    );
                                }
                                steps.push("read");
                                return Ok(Observation::new(
                                    format!("{variant}:{}", steps.join("+")),
                                    kvs,
                                ));
                            }
                        }
                    }
                    bail!("audit variant {variant} ran no ReadAll")
                })
                .await?;
            sdk::always!(results[0].value == model, audit_live_matches_model);
            sdk::always!(
                results[0].value == results[1].value,
                audit_compact_restart_preserves_kv
            );
            sdk::probe!(etcd_audit_ok);
        }
        RecoveryAction::SuppressAndCrashLeader => {
            arm.resolve_async(ResponseAction::Suppress).await?;
            in_flight.expect_suppressed(Duration::from_secs(2)).await?;

            let fault_deadline = Instant::now() + Duration::from_secs(10);
            client.verify_still_leader(&leader, fault_deadline).await?;

            // Real hypervisor crash of the leader emits `node_crashed` on the
            // canonical feed and opens the 5s bounded LTL recovery obligation.
            sim::call_async("crash", json!({ "node": leader.node })).await?;
            monitor.poll_async().await?;
            ensure!(
                monitor.next_deadline_ns().is_some(),
                "expected pending fault-recovery deadline after leader crash"
            );

            // Wait for the surviving majority to elect a new leader in a
            // strictly higher term (etcd's /v3/maintenance/status updates
            // `leader` on SoftState before `raftTerm` advances on apply).
            let new_leader = client
                .find_leader(&others, 2, leader.term + 1, fault_deadline)
                .await?;
            ensure!(
                new_leader.node != leader.node && new_leader.term > leader.term,
                "majority must elect a new leader in a higher term (old={leader:?}, new={new_leader:?})"
            );
            let (val, rev) = client
                .get(&others, HANDOFF_KEY, false, fault_deadline)
                .await?;
            sdk::always!(
                val.as_deref() == Some("committed-1") && rev >= latest_rev,
                crashed_leader_write_survives
            );
            monitor.observe_key_async(None, &obs.read_rev, rev).await?;
            ensure!(
                monitor.next_deadline_ns().is_none(),
                "expected recovery obligation to be discharged after majority read"
            );

            // Restart the crashed leader and verify it rejoins cleanly.
            sim::call_async("restart", json!({ "node": leader.node })).await?;
            let _ = client
                .wait_cluster_ready(
                    &ETCD_NODES,
                    new_leader.term,
                    Instant::now() + Duration::from_secs(15),
                )
                .await?;
            sdk::probe!(etcd_crash_recovered);
        }
        RecoveryAction::SuppressAndPartitionLeader => {
            arm.resolve_async(ResponseAction::Suppress).await?;
            in_flight.expect_suppressed(Duration::from_secs(2)).await?;

            let fault_deadline = Instant::now() + Duration::from_secs(10);
            client.verify_still_leader(&leader, fault_deadline).await?;

            // Partition the old leader from the other two etcd nodes while the
            // driver can still reach all three.
            sim::call_async("partition", json!({ "a": [leader.node], "b": others })).await?;
            monitor.poll_async().await?;
            ensure!(
                monitor.next_deadline_ns().is_some(),
                "expected pending fault-recovery deadline after leader partition"
            );

            // First confirm the surviving majority elects a new leader in a
            // strictly higher term and still serves the held `committed-1`
            // write via a real Range RPC before overwriting it.
            let new_leader = client
                .find_leader(&others, 2, leader.term + 1, fault_deadline)
                .await?;
            ensure!(
                new_leader.node != leader.node && new_leader.term > leader.term,
                "majority must elect a new leader in a higher term (old={leader:?}, new={new_leader:?})"
            );
            let (survived_val, survived_rev) = client
                .get(&others, HANDOFF_KEY, false, fault_deadline)
                .await?;
            sdk::always!(
                survived_val.as_deref() == Some("committed-1") && survived_rev >= latest_rev,
                partitioned_leader_write_survives
            );
            monitor
                .observe_key_async(None, &obs.read_rev, survived_rev)
                .await?;
            ensure!(
                monitor.next_deadline_ns().is_none(),
                "expected recovery obligation to be discharged by majority read"
            );

            // Now advance the majority to `committed-2` and observe it via a
            // real linearizable Range read on the majority.
            let rev2 = client
                .put(&others, HANDOFF_KEY, "committed-2", fault_deadline)
                .await?;
            ensure!(rev2 > latest_rev, "expected newer revision on majority");
            monitor
                .observe_key_async(None, &obs.committed_rev, rev2)
                .await?;
            let (maj_val, maj_rev) = client
                .get(&others, HANDOFF_KEY, false, fault_deadline)
                .await?;
            ensure!(
                maj_val.as_deref() == Some("committed-2") && maj_rev >= rev2,
                "majority must serve committed-2 at rev >= {rev2}"
            );
            monitor
                .observe_key_async(None, &obs.read_rev, maj_rev)
                .await?;

            // Probe the isolated old leader directly:
            // - Serializable (`serializable: true`): the isolated old leader
            //   serves stale `committed-1` at `held_rev < maj_rev`, triggering
            //   `monotonic_read_revision`.
            // - Linearizable (`serializable: false`): the isolated old leader
            //   cannot confirm quorum, so the direct read fails and the client
            //   reads `committed-2` at `maj_rev` from the surviving majority.
            let not_stale = if serializable {
                let (stale_val, stale_rev) = client
                    .get_once(
                        &leader.node,
                        HANDOFF_KEY,
                        true,
                        fault_deadline,
                        Duration::from_secs(2),
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "expected isolated {} to answer serializable read",
                            leader.node
                        )
                    })?;
                ensure!(
                    stale_val.as_deref() == Some("committed-1")
                        && stale_rev == held_rev
                        && stale_rev < maj_rev,
                    "expected isolated {} to serve stale committed-1 at rev {held_rev} (< {maj_rev}), got {stale_val:?} at {stale_rev}",
                    leader.node
                );
                monitor
                    .observe_key_async(None, &obs.read_rev, stale_rev)
                    .await?;
                stale_val.as_deref() == Some("committed-2") && stale_rev >= maj_rev
            } else {
                let isolated_res = client
                    .get_once(
                        &leader.node,
                        HANDOFF_KEY,
                        false,
                        Instant::now() + Duration::from_millis(600),
                        Duration::from_millis(500),
                    )
                    .await;
                ensure!(
                    isolated_res.is_err(),
                    "isolated old leader {} must not serve a linearizable read: {isolated_res:?}",
                    leader.node
                );
                let (val, observed_rev) = client
                    .get(&others, HANDOFF_KEY, false, fault_deadline)
                    .await?;
                monitor
                    .observe_key_async(None, &obs.read_rev, observed_rev)
                    .await?;
                val.as_deref() == Some("committed-2") && observed_rev >= maj_rev
            };
            sdk::always!(not_stale, partitioned_read_not_stale);

            sim::call_async("heal", json!({})).await?;
            sdk::probe!(etcd_partition_recovered);
        }
    }

    let verdicts = monitor.finish_async().await?;
    for v in &verdicts {
        let expected_pass = match (v.id.as_str(), action) {
            // `Deliver` injects no fault in the parent branch (the crash inside
            // the disposable audit is discarded), so the fault-recovery
            // implication is vacuous (`Unmet`) there and must `Pass` on both
            // fault branches.
            (PROP_RECOVERY, RecoveryAction::Deliver) => {
                matches!(v.status, LtlPropertyStatus::Pass | LtlPropertyStatus::Unmet)
            }
            _ => v.status == LtlPropertyStatus::Pass,
        };
        ensure!(
            expected_pass,
            "LTL property {} finished with {:?} on {:?}",
            v.id,
            v.status,
            action
        );
    }
    Ok(())
}

/// Passing campaign: linearizable reads satisfy bounded fault recovery,
/// monotonic revisions, held-reply alternatives, and disposable compaction
/// audits on a real 3-node etcd v3.5.21 cluster.
#[falsim_test::test(etcd_suite(false))]
async fn linearizable_recovery() -> Result<()> {
    run_etcd_workload(false).await
}

/// Deliberately failing campaign: enabling `serializable: true` lets an
/// isolated old leader serve a stale revision after the new majority committed
/// a newer write, violating `monotonic_read_revision` and exporting a
/// minimized `repro.json`.
#[falsim_test::test(etcd_suite(true))]
#[ignore = "deliberately fails with a stale serializable read to produce a minimized repro.json"]
async fn serializable_stale_read() -> Result<()> {
    run_etcd_workload(true).await
}

fn replay_repro(repro: &Path) -> Result<Value> {
    let bin = std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into());
    let output = Command::new(bin)
        .args(["replay-repro", "--json"])
        .arg(repro)
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(output.status.success(), "replay-repro failed: {stderr}");
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn assert_only_monotonic_reason(reasons: &Value, context: &str) {
    let list = reasons
        .as_array()
        .unwrap_or_else(|| panic!("{context}: expected failure_reasons array, got {reasons}"));
    assert_eq!(list.len(), 1, "{context}: {list:?}");
    let reason = list[0].as_str().unwrap_or("");
    assert!(
        reason.starts_with(&format!("ltl \"{PROP_MONOTONIC}\""))
            && reason.contains(&format!("scenario=\"{SCENARIO_MONOTONIC}\"")),
        "{context}: unexpected reason {reason:?}"
    );
}

/// Runs the deliberately failing `serializable_stale_read` campaign as a child
/// process, verifies that `GuestMonitor` catches `monotonic_read_revision` (and
/// no unrelated failure), and checks that `falsim replay-repro` reproduces the
/// exact minimized failure.
#[test]
fn serializable_stale_read_fails_and_replays() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "serializable_stale_read",
            "--ignored",
            "--nocapture",
        ])
        .env("TMPDIR", temp.path())
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    ensure!(
        !output.status.success(),
        "expected serializable_stale_read to fail, got success:\n{stderr}"
    );
    let report_path: PathBuf = stderr
        .lines()
        .find_map(|s| s.strip_prefix("Falsim report: "))
        .with_context(|| format!("missing Falsim report path in stderr:\n{stderr}"))?
        .into();
    let report: Value = serde_json::from_slice(&std::fs::read(&report_path)?)?;
    assert_eq!(report["verdict"], "failed", "{stderr}");
    assert_eq!(report["errors"], 0, "{stderr}");

    // Only `SuppressAndPartitionLeader` may fail; `Deliver` and
    // `SuppressAndCrashLeader` must still pass.
    let choices = report["alternatives"][0]["choices"]
        .as_array()
        .expect("alternative choices");
    assert_eq!(choices.len(), 3, "{choices:?}");
    assert_eq!(choices[0]["value"], "Deliver");
    assert_eq!(choices[0]["failed"], 0, "{choices:?}");
    assert_eq!(choices[1]["value"], "SuppressAndCrashLeader");
    assert_eq!(choices[1]["failed"], 0, "{choices:?}");
    assert_eq!(choices[2]["value"], "SuppressAndPartitionLeader");
    assert!(
        choices[2]["failed"].as_u64().unwrap_or(0) >= 1,
        "{choices:?}"
    );

    let monotonic = &report["properties"][PROP_MONOTONIC];
    assert_eq!(monotonic["kind"], "ltl", "{monotonic}");
    assert_eq!(monotonic["false_hits"], 1, "{monotonic}");
    let recovery = &report["properties"][PROP_RECOVERY];
    assert_eq!(recovery["kind"], "ltl", "{recovery}");
    assert_eq!(recovery["false_hits"], 0, "{recovery}");
    // `SuppressAndCrashLeader` finishes cleanly and records `true_hits = 1`;
    // `SuppressAndPartitionLeader` discharges its recovery deadline before
    // fail-fast stops on `monotonic_read_revision` prior to `finish_async()`.
    assert!(
        recovery["true_hits"].as_u64().unwrap_or(0) >= 1,
        "expected {PROP_RECOVERY} to pass on crash recovery: {recovery}"
    );
    assert!(
        report["properties"]["audit_compact_restart_preserves_kv"]["true_hits"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected compact/defrag/restart audit to run: {}",
        report["properties"]
    );

    let first = &report["first_failure"];
    assert_only_monotonic_reason(&first["failure_reasons"], "first_failure");
    assert_eq!(first["interventions"][0]["site"], REPLY_SITE, "{first}");
    assert_eq!(first["interventions"][0]["decision"], "suppress", "{first}");
    assert_eq!(
        first["lineage"][0]["alternatives"][0]["value"], "SuppressAndPartitionLeader",
        "{first}"
    );

    if !report["minimized_failure"].is_null() {
        assert_only_monotonic_reason(
            &report["minimized_failure"]["outcome"]["failure_reasons"],
            "minimized_failure",
        );
    }

    let groups = report["failure_groups"].as_array().expect("failure groups");
    assert_eq!(groups.len(), 1, "{groups:?}");
    assert_only_monotonic_reason(&groups[0]["failure_reasons"], "failure_groups[0]");
    assert_eq!(
        groups[0]["verification"]["status"], "verified",
        "{groups:?}"
    );

    let repro_path = report_path.with_file_name("repro.json");
    assert!(repro_path.is_file(), "missing reproducer at {repro_path:?}");
    let replay = replay_repro(&repro_path)?;
    assert_eq!(replay["reproduced"], true, "{replay}");
    assert_eq!(replay["passed"], false, "{replay}");
    assert_only_monotonic_reason(&replay["failure_reasons"], "replay.failure_reasons");
    assert_only_monotonic_reason(
        &replay["expected_failure_reasons"],
        "replay.expected_failure_reasons",
    );
    Ok(())
}
