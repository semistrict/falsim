/**
 * Run real Jepsen (`jepsen 0.3.10` + `jepsen-io/nats`) against unmodified
 * NATS 2.12.1 inside a deterministic Falsim cluster loaded from
 * `jepsen_nats/compose.yaml` via typed codegen.
 *
 * Run with:
 *   npx falsim run examples/cluster/jepsen_nats.ts --scenario healthy
 *   npx falsim run examples/cluster/jepsen_nats.ts --scenario crash-loss
 *   npx falsim run examples/cluster/jepsen_nats.ts --scenario ab --replay
 *   npx falsim run examples/cluster/jepsen_nats.ts --scenario chaos
 *   npx falsim run examples/cluster/jepsen_nats.ts --scenario all --replay
 */

import assert from "node:assert/strict";
import { Cluster, defineWorkload } from "falsim";
import { compose, type ServiceName } from "./jepsen_nats/compose.falsim.ts";

interface JepsenFaultCmd {
  op: string;
  src?: ServiceName;
  dst?: ServiceName;
  blocked?: Array<[ServiceName, ServiceName]>;
  nodes?: ServiceName[];
  node?: ServiceName;
  mean_ms?: number;
  jitter_ms?: number;
  drop_ppm?: number;
  delta_ms?: number;
  drift_ppm?: number;
}

async function applyFault(
  sim: Cluster<ServiceName>,
  cmd: JepsenFaultCmd,
  crashed: Set<ServiceName>,
  paused: Set<ServiceName>,
): Promise<string> {
  const op = cmd.op;
  if (op === "drop" && cmd.src && cmd.dst) {
    await sim.network.partition([cmd.src], [cmd.dst], { symmetric: false });
  } else if (op === "asymmetric_partition" && cmd.blocked) {
    for (const [a, b] of cmd.blocked) {
      await sim.network.partition([a], [b], { symmetric: false });
    }
  } else if (op === "heal") {
    await sim.network.heal();
    await sim.network.unclog();
  } else if (op === "slow" && cmd.nodes) {
    const meanMs = Math.trunc(cmd.mean_ms ?? 50);
    const jitterMs = Math.trunc(cmd.jitter_ms ?? 10);
    for (const a of cmd.nodes) {
      for (const b of cmd.nodes) {
        if (a !== b) await sim.network.setLink(a, b, { latencyMs: meanMs, jitterMs });
      }
    }
  } else if (op === "flaky" && cmd.nodes) {
    const dropPpm = Math.trunc(cmd.drop_ppm ?? 200_000);
    for (const a of cmd.nodes) {
      for (const b of cmd.nodes) {
        if (a !== b) await sim.network.setLink(a, b, { dropPpm });
      }
    }
  } else if (op === "fast" && cmd.nodes) {
    for (const a of cmd.nodes) {
      for (const b of cmd.nodes) {
        if (a !== b) {
          await sim.network.setLink(a, b, { latencyMs: 1, jitterMs: 0, dropPpm: 0 });
        }
      }
    }
  } else if (op === "crash" && cmd.node) {
    if (!crashed.has(cmd.node)) {
      paused.delete(cmd.node);
      await sim.crash(cmd.node);
      crashed.add(cmd.node);
    }
  } else if (op === "restart" && cmd.node) {
    if (crashed.has(cmd.node)) {
      await sim.restart(cmd.node);
      crashed.delete(cmd.node);
      paused.delete(cmd.node);
    } else {
      return `noop:already-running:${cmd.node}`;
    }
  } else if (op === "pause" && cmd.node) {
    if (!crashed.has(cmd.node) && !paused.has(cmd.node)) {
      await sim.pause(cmd.node);
      paused.add(cmd.node);
    } else {
      return `noop:cannot-pause:${cmd.node}`;
    }
  } else if (op === "resume" && cmd.node) {
    if (paused.has(cmd.node)) {
      await sim.resume(cmd.node);
      paused.delete(cmd.node);
    } else {
      return `noop:not-paused:${cmd.node}`;
    }
  } else if (op === "step_clock" && cmd.node) {
    if (!crashed.has(cmd.node)) {
      await sim.stepClock(cmd.node, { deltaMs: Math.trunc(cmd.delta_ms ?? 0) });
    }
  } else if (op === "set_clock_drift" && cmd.node) {
    if (!crashed.has(cmd.node)) {
      await sim.setClockDrift(cmd.node, Math.trunc(cmd.drift_ppm ?? 0));
    }
  } else {
    return `ignored:${op}`;
  }
  return `ok:${op}`;
}

async function runJepsenScenario(opts: {
  label: string;
  nemesis: string;
  dbTargets?: string;
  timeLimit?: number;
  finalTimeLimit?: number;
  rate?: number;
  nemesisInterval?: number;
  syncInterval?: string;
  diskMib?: number;
  expectValid: boolean;
  verifyReplay: boolean;
}) {
  const syncInterval = opts.syncInterval ?? "2m";
  const diskMib = opts.diskMib ?? 64;
  const jepsenCmd = [
    "java",
    "-Xms256m",
    "-Xmx512m",
    "-XX:ActiveProcessorCount=1",
    "-Djava.awt.headless=true",
    "-Djava.net.preferIPv4Stack=true",
    "-jar",
    "/opt/jepsen/jepsen-nats.jar",
    "--nodes",
    "n1,n2,n3",
    "--nemesis",
    opts.nemesis,
    "--db-targets",
    opts.dbTargets ?? "one,majority",
    "--time-limit",
    String(opts.timeLimit ?? 16),
    "--final-time-limit",
    String(opts.finalTimeLimit ?? 12),
    "--initial-quiet-period",
    "2",
    "--rate",
    String(opts.rate ?? 20),
    "--concurrency",
    "3",
    "--nemesis-interval",
    String(opts.nemesisInterval ?? 4),
  ];

  await using sim = new Cluster<ServiceName>({ keyframes: false });
  await sim.loadCompose(compose.path, { name: `jepsen-nats-2.12.1-${opts.label}` });
  for (const name of ["n1", "n2", "n3"] as const) {
    sim.configureNode(name, { env: { NATS_SYNC_INTERVAL: syncInterval }, diskMib });
  }
  const control = sim.configureNode("control", { command: jepsenCmd });

  await sim.start();
  const faultsApplied: Array<Record<string, unknown>> = [];
  const crashedNodes = new Set<ServiceName>();
  const pausedNodes = new Set<ServiceName>();
  let jepsenSummary: Record<string, unknown> | null = null;

  while (true) {
    const sig = await sim.waitFor.signal(undefined, {
      names: ["jepsen-fault", "jepsen-result", "jepsen-error"],
      node: "control",
      timeout: "150s",
    });
    assert.ok(sig);
    if (sig.name === "jepsen-fault") {
      const cmd = sig.json<JepsenFaultCmd>();
      const reply = await applyFault(sim, cmd, crashedNodes, pausedNodes);
      if (!reply.startsWith("noop:")) {
        faultsApplied.push({ at_ms: Number(sig.ms.toFixed(1)), ...cmd });
      }
      await sim.release("jepsen-fault", reply);
    } else if (sig.name === "jepsen-error") {
      throw new Error(`Jepsen control VM failed: ${sig.payload}`);
    } else {
      jepsenSummary = sig.json<Record<string, unknown>>();
      break;
    }
  }

  const diskStats: Record<string, Record<string, unknown> | null> = {
    n1: await sim.diskStats("n1"),
    n2: await sim.diskStats("n2"),
    n3: await sim.diskStats("n3"),
  };
  await control.waitExit({ timeout: "15s" });
  const run = await sim.finish({ verdict: "passed" });

  let replayOk: Record<string, unknown> | null = null;
  if (opts.verifyReplay) {
    const rep = await sim.replay({ machine: "none" });
    assert.equal(rep.identical, true);
    replayOk = {
      identical: true,
      total_events: rep.total_events,
      net_events: rep.net_events,
    };
  }

  assert.ok(jepsenSummary);
  assert.ok(Number(jepsenSummary.acknowledged_count) > 0);
  assert.equal(jepsenSummary.workload_valid, opts.expectValid);

  const lost = (jepsenSummary.lost ?? {}) as Record<string, number>;
  const flushes = (["n1", "n2", "n3"] as const)
    .map((n) => String(diskStats[n]?.flushes ?? 0))
    .join("/");
  const outcome = run.outcome as { wall_ms: number; cluster_ns: number };
  console.log(
    `[jepsen:${opts.label}] sync=${syncInterval} valid=${jepsenSummary.workload_valid} ` +
      `acked=${jepsenSummary.acknowledged_count} read=${jepsenSummary.read_count} ` +
      `lost=${lost["lost-count"] ?? 0} flushes=${flushes} faults=${faultsApplied.length} ` +
      `wall=${outcome.wall_ms}ms VT=${(outcome.cluster_ns / 1e6).toFixed(1)}ms (cluster ${run.id})` +
      (replayOk ? " replay=IDENTICAL" : ""),
  );

  return {
    label: opts.label,
    sync_interval: syncInterval,
    cluster_id: run.id,
    faults_applied: faultsApplied,
    jepsen: jepsenSummary,
    disk_stats: diskStats,
    wall_ms: outcome.wall_ms,
    virtual_ms: Number((outcome.cluster_ns / 1e6).toFixed(1)),
    replay: replayOk,
  };
}

export default defineWorkload({
  name: "jepsen-nats",

  async run({ args }) {
    const scenario = args.scenario ?? "ab";
    const syncInterval =
      typeof args.flags["sync-interval"] === "string" ? args.flags["sync-interval"] : "2m";
    const verifyReplay = Boolean(args.flags.replay);

    const summary: Record<string, unknown> = {};
    if (scenario === "healthy" || scenario === "all") {
      summary.healthy = await runJepsenScenario({
        label: "healthy",
        nemesis: "none",
        timeLimit: 10,
        finalTimeLimit: 8,
        syncInterval,
        expectValid: true,
        verifyReplay,
      });
    }
    if (scenario === "crash-loss" || scenario === "ab" || scenario === "all") {
      summary["crash-loss-2m"] = await runJepsenScenario({
        label: "sync-2m",
        nemesis: "kill",
        dbTargets: "all",
        timeLimit: 16,
        finalTimeLimit: 12,
        nemesisInterval: 4,
        syncInterval: scenario === "crash-loss" ? syncInterval : "2m",
        expectValid: scenario === "crash-loss" && syncInterval === "always",
        verifyReplay,
      });
    }
    if (scenario === "ab" || scenario === "all") {
      summary["crash-safe-always"] = await runJepsenScenario({
        label: "sync-always",
        nemesis: "kill",
        dbTargets: "all",
        timeLimit: 16,
        finalTimeLimit: 12,
        nemesisInterval: 4,
        syncInterval: "always",
        expectValid: true,
        verifyReplay,
      });
    }
    if (scenario === "chaos" || scenario === "all") {
      summary.chaos = await runJepsenScenario({
        label: "chaos",
        nemesis: "partition,pause,clock,kill",
        dbTargets: "one,majority,all",
        timeLimit: 22,
        finalTimeLimit: 12,
        nemesisInterval: 3,
        syncInterval,
        expectValid: false,
        verifyReplay,
      });
    }

    console.log("\n=== SUMMARY ===");
    console.log(JSON.stringify(summary, null, 2));
    return summary;
  },
});
