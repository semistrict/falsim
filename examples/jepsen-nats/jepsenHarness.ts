/**
 * Jepsen recording and scenario results for
 * `examples/jepsen-nats/index.ts`.
 */

import assert from "node:assert/strict";
import { Cluster } from "falsim";
import compose, { type ServiceName } from "./compose.yaml";

export interface JepsenScenarioOptions {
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
}

export async function runJepsenScenario(opts: JepsenScenarioOptions) {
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
  sim.configureNode("control", { command: jepsenCmd });

  const report = await sim.runForkTree();
  assert.equal(report.verdict, "passed", JSON.stringify(report));
  const events = (report.reports ?? []) as Array<Record<string, unknown>>;
  const faultsApplied = events.filter((event) => event.op);
  const jepsenSummary = events.find((event) => event.summary)?.summary as Record<string, unknown>;
  const diskStats = events.find((event) => event.disks)?.disks as Record<
    string,
    Record<string, number>
  >;
  const run = await sim.show(report.root_cluster_id!);

  let replayOk: Record<string, unknown> | null = null;
  if (opts.verifyReplay) {
    const rep = await sim.replay({ cluster: report.root_cluster_id!, machine: "none" });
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
