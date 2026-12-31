/**
 * Deterministic FoundationDB 8.0.1 simulation & historical bug repros.
 * Shared cluster setup and replay helpers live in `./foundationdb/fdbHarness.ts`.
 *
 * Run with:
 *   npx falsim run examples/foundationdb/index.ts --scenario stale-peer
 *   npx falsim run examples/foundationdb/index.ts --scenario globalconfig-crash
 *   npx falsim run examples/foundationdb/index.ts --scenario all --replay
 */

import assert from "node:assert/strict";
import { Cluster, type ClusterRunOutcome, defineWorkload } from "falsim";
import compose, { type ServiceName } from "./compose.yaml";
import { FDB_3_UNSET, FDB_5_ROLES, createFdbCluster, maybeReplay } from "./fdbHarness.ts";

async function runClient<T extends string>(sim: Cluster<T>) {
  const report = await sim.runForkTree();
  assert.ok(report.root_cluster_id, JSON.stringify(report));
  const outcome = (await sim.show()).outcome as ClusterRunOutcome;
  // Some historical scenarios expect a server failure. The client must always succeed.
  assert.equal(outcome.nodes.find((n) => n.name === "client")?.status, 0, JSON.stringify(outcome));
  assert.equal(report.reports?.length, 1);
  return { id: report.root_cluster_id, outcome, data: report.reports![0] };
}

async function runStalePeerTrial(mode: "buggy" | "fixed", verifyReplay: boolean) {
  await using sim = new Cluster<ServiceName>({ keyframes: false });
  await sim.loadCompose(compose.path, { name: `fdb-stale-peer-${mode}` });
  sim.configureNode("client", {
    command: ["python3", "-u", "/build/stale_peer_client.py", mode],
  });

  const run = await runClient(sim);
  const victim = run.data as { ip: string; victim: string; count: number; kill_ms: number };
  const killMs = victim.kill_ms;

  const lateEvents = ((await sim.network.events({ node: "client", fromMs: killMs + 25_000 }))
    .events ?? []) as Array<{ type?: string; summary?: string }>;
  const lateToDead = lateEvents.filter(
    (e) => e.type === "tx" && (e.summary ?? "").includes(victim.ip),
  );
  const lateSyn = lateToDead.filter((e) => (e.summary ?? "").includes("[S]"));
  const lateReconnects = lateToDead.filter(
    (e) => (e.summary ?? "").includes("[S]") || (e.summary ?? "").includes("ARP"),
  );

  const info = run.data as { evictions: number; connect_failed_victim: number };
  const replay = await maybeReplay(sim as Cluster<string>, verifyReplay);
  const { outcome } = run;
  console.log(
    `[stale-peer:${mode}] late_syn=${lateSyn.length} late_reconnects=${lateReconnects.length} ` +
      `evictions=${info.evictions} connect_failed=${info.connect_failed_victim} wall=${outcome.wall_ms}ms`,
  );
  return {
    mode,
    victim: `${victim.victim} (${victim.ip})`,
    pre_to_victim: victim.count,
    late_syn_reconnects: lateSyn.length,
    late_reconnects: lateReconnects.length,
    late_to_dead_victim: lateToDead.length,
    evictions: info.evictions,
    connect_failed_victim: info.connect_failed_victim,
    cluster_id: run.id,
    wall_ms: outcome.wall_ms,
    replay,
  };
}

async function scenarioStalePeer(verifyReplay: boolean) {
  const buggy = await runStalePeerTrial("buggy", verifyReplay);
  const fixed = await runStalePeerTrial("fixed", verifyReplay);
  assert.ok(buggy.late_syn_reconnects > 0 && buggy.late_reconnects > 0 && buggy.evictions === 0);
  assert.ok(
    fixed.late_syn_reconnects === 0 &&
      fixed.evictions > 0 &&
      fixed.late_reconnects < buggy.late_reconnects &&
      fixed.connect_failed_victim < buggy.connect_failed_victim,
  );
  return { buggy, fixed };
}

async function scenarioGlobalConfigCrash(verifyReplay: boolean) {
  await using sim = createFdbCluster({
    name: "fdb-bug-f8e1e90a40",
    clientScript: "globalconfig_client.py",
    nodes: FDB_3_UNSET,
  });
  const run = await runClient(sim);

  const failedNodes: Array<Record<string, unknown>> = [];
  for (const n of run.outcome.nodes) {
    if (!n.name.startsWith("fdb")) continue;
    const logs = (await sim.logs(n.name)).lines;
    const hits = logs.filter((ln) => ln.includes("Assertion !globalConfigHistory.empty() failed"));
    if (hits.length > 0 || (n.status !== null && n.status !== 0)) {
      const signal = (n.status ?? 0) & 127;
      failedNodes.push({
        node: n.name,
        exited: n.status !== null,
        exit_code: n.status === null ? null : signal ? 128 + signal : n.status >> 8,
        assertions: hits.length,
      });
    }
  }

  const replay = await maybeReplay(sim, verifyReplay);
  assert.ok(failedNodes.length > 0, "expected FDB 8.0.1 globalConfigHistory assertion failure");
  return { cluster_id: run.id, failed_nodes: failedNodes, after_status: run.data, replay };
}

async function scenarioRebootChaos(verifyReplay: boolean) {
  await using sim = createFdbCluster({
    name: "fdb-reboot-chaos",
    clientScript: "reboot_chaos_client.py",
    nodes: FDB_5_ROLES,
    maxVirtual: "120s",
    sharedArgs: ["--knob_peek_reply_timeout=2"],
  });
  const run = await runClient(sim);
  const postData = run.data as { k0_ok: boolean; results: Array<{ ok: boolean }> };
  assert.equal(postData.k0_ok, true);
  assert.ok(postData.results.some((r) => r.ok));

  return { cluster_id: run.id, post_fault: postData, replay: await maybeReplay(sim, verifyReplay) };
}

async function scenarioStaleCoordinatorDns(verifyReplay: boolean) {
  await using sim = createFdbCluster({
    name: "fdb-bug-1915da14fc",
    clientScript: "stale_coord_dns_client.py",
    nodes: FDB_3_UNSET,
    maxVirtual: "90s",
  });
  const run = await runClient(sim);
  const info = run.data as {
    clean_err: number;
    stuck_timeout_1031: number;
    total_stale_dbs: number;
  };

  assert.equal(info.clean_err, 0);
  assert.ok(info.stuck_timeout_1031 > 0);
  return { cluster_id: run.id, ...info, replay: await maybeReplay(sim, verifyReplay) };
}

async function runPeekTimeoutTrial(label: string, peekTimeout: number, verifyReplay: boolean) {
  await using sim = createFdbCluster({
    name: `fdb-bug-446079cc6a-${label}`,
    clientScript: "peek_timeout_client.py",
    nodes: FDB_5_ROLES,
    maxVirtual: "120s",
    sharedArgs: ["--knob_peek_using_streaming=0", `--knob_peek_reply_timeout=${peekTimeout}`],
  });
  const run = await runClient(sim);
  const { clog_ms: clogMs, unclog_ms: unclogMs } = run.data as {
    clog_ms: number;
    unclog_ms: number;
  };
  const clogEvents = ((
    await sim.network.events({ node: "fdb4", fromMs: clogMs + 1_500, toMs: unclogMs + 200 })
  ).events ?? []) as Array<{ type?: string; summary?: string; len?: number }>;
  const tlogTx = clogEvents.filter(
    (e) =>
      e.type === "tx" &&
      ((e.summary ?? "").includes("10.0.0.2:4500") || (e.summary ?? "").includes("10.0.0.3:4500")),
  );
  const tlogTxBytes = tlogTx.reduce((sum, e) => sum + Number(e.len ?? 0), 0);

  const postOk = (run.data as { post_ok: boolean }).post_ok;
  return {
    label,
    fdb4_tlog_tx_frames: tlogTx.length,
    fdb4_tlog_tx_bytes: tlogTxBytes,
    post_ok: postOk,
    cluster_id: run.id,
    replay: await maybeReplay(sim, verifyReplay),
  };
}

async function scenarioPeekTimeoutClog(verifyReplay: boolean) {
  const buggy = await runPeekTimeoutTrial("buggy-timeout0", 0, verifyReplay);
  const fixed = await runPeekTimeoutTrial("fixed-timeout2", 2, verifyReplay);
  assert.ok(fixed.fdb4_tlog_tx_bytes > buggy.fdb4_tlog_tx_bytes);
  assert.equal(fixed.post_ok, true);
  return { buggy, fixed, extra_retry_bytes: fixed.fdb4_tlog_tx_bytes - buggy.fdb4_tlog_tx_bytes };
}

async function scenarioSubnetPrefixBypass(verifyReplay: boolean) {
  const nodes = FDB_3_UNSET.map((n, i) =>
    i === 0 ? { ...n, extraArgs: ["--trusted-subnet-1=10.0.0.1/-1"] } : n,
  );
  await using sim = createFdbCluster({
    name: "fdb-bug-be737227dc",
    clientScript: "subnet_prefix_client.py",
    nodes,
  });
  const run = await runClient(sim);
  const info = run.data as {
    cluster_with_neg1_subnet_ok: boolean;
    probes: Array<{ subnet: string; accepted: boolean }>;
  };

  const accepted = info.probes.filter((p) => p.accepted).map((p) => p.subnet);
  assert.equal(info.cluster_with_neg1_subnet_ok, true);
  assert.equal(accepted.length, info.probes.length);
  return { cluster_id: run.id, ...info, replay: await maybeReplay(sim, verifyReplay) };
}

export default defineWorkload({
  name: "foundationdb-sim",

  async run({ args }) {
    const scenario = args.scenario ?? "stale-peer";
    const verifyReplay = Boolean(args.flags.replay);
    const summary: Record<string, unknown> = {};

    if (scenario === "stale-peer" || scenario === "all")
      summary["stale-peer"] = await scenarioStalePeer(verifyReplay);
    if (scenario === "globalconfig-crash" || scenario === "all")
      summary["globalconfig-crash"] = await scenarioGlobalConfigCrash(verifyReplay);
    if (scenario === "stale-coordinator-dns" || scenario === "all")
      summary["stale-coordinator-dns"] = await scenarioStaleCoordinatorDns(verifyReplay);
    if (scenario === "peek-timeout-clog" || scenario === "all")
      summary["peek-timeout-clog"] = await scenarioPeekTimeoutClog(verifyReplay);
    if (scenario === "subnet-prefix-bypass" || scenario === "all")
      summary["subnet-prefix-bypass"] = await scenarioSubnetPrefixBypass(verifyReplay);
    if (scenario === "reboot-chaos" || scenario === "all")
      summary["reboot-chaos"] = await scenarioRebootChaos(verifyReplay);

    console.log("\n=== SUMMARY ===");
    console.log(JSON.stringify(summary, null, 2));
    return summary;
  },
});
