/**
 * Playwright spec dispatch helper for `examples/cluster/umamiPlaywright.ts`.
 */

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import type { Cluster } from "falsim";
import type { ServiceName } from "./compose.yaml";

export const SPECS = [
  "create_website",
  "track_pageview",
  "update_and_delete_website",
  "db_partition_and_recover",
  "clean_isolation",
] as const;

export type SpecName = (typeof SPECS)[number];

export async function dispatchUmamiSpec(
  sim: Cluster<ServiceName>,
  spec: SpecName,
): Promise<void> {
  const browser = sim.node("browser");
  await browser.release("dispatch", spec);

  if (spec === "db_partition_and_recover") {
    await browser.waitBarrier("db_partition", { timeout: "30s" });
    await sim.network.partition(["db"], ["app", "browser"]);
    await browser.release("db_partition");
    await browser.waitBarrier("db_heal", { timeout: "30s" });
    await sim.network.heal();
    await browser.release("db_heal");
  }

  const done = await browser.waitSignal("pass", { timeout: "60s" });
  assert.equal(done?.payload, spec, `expected pass for ${spec}, got ${done?.payload}`);
}

export async function runFanOutSpec(branch: Cluster<ServiceName>, spec: SpecName) {
  const t0 = performance.now();
  await dispatchUmamiSpec(branch, spec);
  const exitRes = await branch.node("browser").waitExit({ timeout: "30s" });
  assert.equal(exitRes.exit_code, 0, `${spec}: browser exited with ${JSON.stringify(exitRes)}`);
  const run = await branch.finish({ verdict: "passed" });
  return {
    spec,
    runId: String(run.id),
    wallS: (performance.now() - t0) / 1000,
    clusterMs: Number(exitRes.cluster_ns) / 1e6,
  };
}
