/**
 * Deterministic FoundationDB 8.0.1 simulation & historical bug repros.
 * Shared cluster setup and replay helpers live in `./foundationdb/fdbHarness.ts`.
 *
 * Run with:
 *   npx falsim run examples/cluster/foundationdbSim.ts --scenario stale-peer
 *   npx falsim run examples/cluster/foundationdbSim.ts --scenario globalconfig-crash
 *   npx falsim run examples/cluster/foundationdbSim.ts --scenario all --replay
 */

import assert from "node:assert/strict";
import { Cluster, defineWorkload } from "falsim";
import compose, { type ServiceName } from "./foundationdb/compose.yaml";
import {
  FDB_3_UNSET,
  FDB_5_ROLES,
  createFdbCluster,
  maybeReplay,
  waitConfigured,
} from "./foundationdb/fdbHarness.ts";

async function runStalePeerTrial(mode: "buggy" | "fixed", verifyReplay: boolean) {
  await using sim = new Cluster<ServiceName>({ keyframes: false });
  await sim.loadCompose(compose.path, { name: `fdb-stale-peer-${mode}` });
  const client = sim.configureNode("client", {
    command: ["python3", "-u", "/build/stale_peer_client.py", mode],
  });

  await sim.start();
  await waitConfigured(sim as Cluster<string>);
  const warm = await sim.waitFor.signal("warmed-up", { timeout: "30s" });
  assert.ok(warm);
  await client.waitBarrier("ss-killed", { timeout: "10s" });

  const preEvents = ((await sim.network.events({ node: "client" })).events ?? []) as Array<{
    type?: string;
    summary?: string;
  }>;
  const victim = (
    [
      ["fdb4", "10.0.0.4"],
      ["fdb5", "10.0.0.5"],
      ["fdb6", "10.0.0.6"],
    ] as const
  )
    .map(([name, ip]) => ({
      cnt: preEvents.filter((e) => e.type === "tx" && (e.summary ?? "").includes(`${ip}:4500`))
        .length,
      name,
      ip,
    }))
    .sort((a, b) => b.cnt - a.cnt)[0];
  assert.ok(victim.cnt > 0);

  const killMs = Math.trunc((await sim.crash(victim.name)).cluster_ns / 1_000_000);
  await sim.release("ss-killed", victim.ip);

  const done = await sim.waitFor.signal("done", { timeout: "120s" });
  assert.ok(done);
  await client.waitExit({ timeout: "10s" });

  const lateEvents = ((await sim.network.events({ node: "client", fromMs: killMs + 25_000 }))
    .events ?? []) as Array<{ type?: string; summary?: string }>;
  const lateToDead = lateEvents.filter(
    (e) => e.type === "tx" && (e.summary ?? "").includes(victim.ip),
  );
  const lateSyn = lateToDead.filter((e) => (e.summary ?? "").includes("[S]"));
  const lateReconnects = lateToDead.filter(
    (e) => (e.summary ?? "").includes("[S]") || (e.summary ?? "").includes("ARP"),
  );

  const run = await sim.finish({ verdict: "passed" });
  const info = done.json<{ evictions: number; connect_failed_victim: number }>();
  const replay = await maybeReplay(sim as Cluster<string>, verifyReplay);
  const outcome = run.outcome as { wall_ms: number; cluster_ns: number };
  console.log(
    `[stale-peer:${mode}] late_syn=${lateSyn.length} late_reconnects=${lateReconnects.length} ` +
      `evictions=${info.evictions} connect_failed=${info.connect_failed_victim} wall=${outcome.wall_ms}ms`,
  );
  return {
    mode,
    victim: `${victim.name} (${victim.ip})`,
    pre_to_victim: victim.cnt,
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
  const { sim, client } = createFdbCluster({
    name: "fdb-bug-f8e1e90a40",
    clientScript: "globalconfig_client.py",
    nodes: FDB_3_UNSET,
  });
  await using _sim = sim;
  await sim.start();
  await waitConfigured(sim);
  await sim.waitFor.signal("before-bug", { timeout: "20s" });
  await sim.waitFor.signal("wrote-corrupt-globalconfig", { timeout: "20s" });
  const after = await sim.waitFor.signal("after-bug-status", { timeout: "20s" });
  assert.ok(after);

  const st = await sim.status();
  const failedNodes: Array<Record<string, unknown>> = [];
  for (const n of st.nodes as Array<{ name: string; exited: boolean; exit_code: number }>) {
    if (!n.name.startsWith("fdb")) continue;
    const logs = (await sim.logs(n.name)).lines;
    const hits = logs.filter((ln) => ln.includes("Assertion !globalConfigHistory.empty() failed"));
    if (hits.length > 0 || (n.exited && n.exit_code !== 0)) {
      failedNodes.push({
        node: n.name,
        exited: n.exited,
        exit_code: n.exit_code,
        assertions: hits.length,
      });
    }
  }

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
  const replay = await maybeReplay(sim, verifyReplay);
  assert.ok(failedNodes.length > 0, "expected FDB 8.0.1 globalConfigHistory assertion failure");
  return { cluster_id: run.id, failed_nodes: failedNodes, after_status: after.json(), replay };
}

async function scenarioRebootChaos(verifyReplay: boolean) {
  const { sim, client } = createFdbCluster({
    name: "fdb-reboot-chaos",
    clientScript: "reboot_chaos_client.py",
    nodes: FDB_5_ROLES,
    maxVirtual: "120s",
    sharedArgs: ["--knob_peek_reply_timeout=2"],
  });
  await using _sim = sim;
  await sim.start();
  await waitConfigured(sim);
  await sim.waitFor.signal("initial-kv", { timeout: "20s" });
  await client.waitBarrier("after-fault", { timeout: "10s" });

  await sim.network.clogLink("fdb2", "fdb4", "1500ms");
  await sim.pause("fdb5");
  await sim.stepClock("fdb4", { deltaMs: 250 });
  await sim.setClockDrift("fdb4", 500);
  await sim.advance("150ms");
  await sim.resume("fdb5");
  await sim.crash("fdb2");
  await sim.advance("50ms");
  await sim.restart("fdb2");
  await sim.network.unclog();

  await sim.release("after-fault");
  const post = await sim.waitFor.signal("post-fault-kv", { timeout: "60s" });
  assert.ok(post);
  const postData = post.json<{ k0_ok: boolean; results: Array<{ ok: boolean }> }>();
  assert.equal(postData.k0_ok, true);
  assert.ok(postData.results.some((r) => r.ok));

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
  return { cluster_id: run.id, post_fault: postData, replay: await maybeReplay(sim, verifyReplay) };
}

async function scenarioStaleCoordinatorDns(verifyReplay: boolean) {
  const { sim, client } = createFdbCluster({
    name: "fdb-bug-1915da14fc",
    clientScript: "stale_coord_dns_client.py",
    nodes: FDB_3_UNSET,
    maxVirtual: "90s",
  });
  await using _sim = sim;
  await sim.start();
  await waitConfigured(sim);
  const done = await sim.waitFor.signal("done", { timeout: "60s" });
  assert.ok(done);
  const info = done.json<{
    clean_err: number;
    stuck_timeout_1031: number;
    total_stale_dbs: number;
  }>();

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
  assert.equal(info.clean_err, 0);
  assert.ok(info.stuck_timeout_1031 > 0);
  return { cluster_id: run.id, ...info, replay: await maybeReplay(sim, verifyReplay) };
}

async function runPeekTimeoutTrial(label: string, peekTimeout: number, verifyReplay: boolean) {
  const { sim, client } = createFdbCluster({
    name: `fdb-bug-446079cc6a-${label}`,
    clientScript: "peek_timeout_client.py",
    nodes: FDB_5_ROLES,
    maxVirtual: "120s",
    sharedArgs: ["--knob_peek_using_streaming=0", `--knob_peek_reply_timeout=${peekTimeout}`],
  });
  await using _sim = sim;
  await sim.start();
  await waitConfigured(sim);
  await sim.waitFor.signal("warmed-up", { timeout: "20s" });
  await client.waitBarrier("clogged", { timeout: "10s" });

  const clogMs = Math.trunc(
    (await sim.network.clogLink("fdb2", "fdb4", "15s")).cluster_ns / 1_000_000,
  );
  await sim.network.clogLink("fdb3", "fdb4", "15s");
  await sim.release("clogged");

  await sim.waitFor.signal("clog-phase-done", { timeout: "45s" });
  await client.waitBarrier("unclogged", { timeout: "10s" });
  const unclogMs = Math.trunc((await sim.network.unclog()).cluster_ns / 1_000_000);
  await sim.release("unclogged");

  const done = await sim.waitFor.signal("done", { timeout: "30s" });
  assert.ok(done);

  const clogEvents = ((
    await sim.network.events({ node: "fdb4", fromMs: clogMs + 1_500, toMs: unclogMs + 200 })
  ).events ?? []) as Array<{ type?: string; summary?: string; len?: number }>;
  const tlogTx = clogEvents.filter(
    (e) =>
      e.type === "tx" &&
      ((e.summary ?? "").includes("10.0.0.2:4500") || (e.summary ?? "").includes("10.0.0.3:4500")),
  );
  const tlogTxBytes = tlogTx.reduce((sum, e) => sum + Number(e.len ?? 0), 0);

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
  const postOk = done.json<{ post_ok: boolean }>().post_ok;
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
  const { sim, client } = createFdbCluster({
    name: "fdb-bug-be737227dc",
    clientScript: "subnet_prefix_client.py",
    nodes,
  });
  await using _sim = sim;
  await sim.start();
  await waitConfigured(sim);
  const done = await sim.waitFor.signal("done", { timeout: "30s" });
  assert.ok(done);
  const info = done.json<{
    cluster_with_neg1_subnet_ok: boolean;
    probes: Array<{ subnet: string; accepted: boolean }>;
  }>();

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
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
