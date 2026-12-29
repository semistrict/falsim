/**
 * 3-VM PostgreSQL + Umami (Next.js + Prisma) + Playwright snapshot-after-login
 * workload loaded from `umami_playwright/compose.yaml` via typed codegen.
 *
 * Run with:
 *   npx falsim run examples/cluster/umami_playwright.ts
 *   npx falsim run examples/cluster/umami_playwright.ts --parallel
 */

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { defineWorkload, type Cluster } from "falsim";
import { compose, type ServiceName } from "./umami_playwright/compose.falsim.ts";

const SPECS = [
  "create_website",
  "track_pageview",
  "update_and_delete_website",
  "db_partition_and_recover",
  "clean_isolation",
] as const;

type SpecName = (typeof SPECS)[number];

async function runOneSpec(branch: Cluster<ServiceName>, spec: SpecName) {
  const t0 = performance.now();
  const browser = branch.node("browser");
  await browser.release("dispatch", spec);

  if (spec === "db_partition_and_recover") {
    await browser.waitBarrier("db_partition", { timeout: "30s" });
    await branch.network.partition(["db"], ["app", "browser"]);
    await browser.release("db_partition");
    await browser.waitBarrier("db_heal", { timeout: "30s" });
    await branch.network.heal();
    await browser.release("db_heal");
  }

  const done = await browser.waitSignal("pass", { timeout: "60s" });
  assert.equal(done?.payload, spec, `expected pass for ${spec}, got ${done?.payload}`);
  const exitRes = await browser.waitExit({ timeout: "30s" });
  assert.equal(exitRes.exit_code, 0, `${spec}: browser exited with ${JSON.stringify(exitRes)}`);
  const run = await branch.finish({ verdict: "passed" });
  return {
    spec,
    runId: String(run.id),
    wallS: (performance.now() - t0) / 1000,
    clusterMs: Number(exitRes.cluster_ns) / 1e6,
  };
}

export default defineWorkload({
  compose,

  async run({ sim, nodes, args }) {
    const parallelSpecs =
      Boolean(args.flags.parallel) ||
      ["1", "true", "yes", "on"].includes(
        (process.env.FALSIM_PARALLEL_SPECS ?? "0").toLowerCase(),
      );

    const t0 = performance.now();
    try {
      await nodes.browser.waitBarrier("dispatch", { timeout: "180s" });
      const tBoot = performance.now();

      const tSnap0 = performance.now();
      const snap = await sim.snapshot("logged-in");
      const tSnap = (performance.now() - tSnap0) / 1000;
      console.log(
        `[setup] booted Postgres + Umami (Next.js) + Chromium login in ${((tBoot - t0) / 1000).toFixed(2)}s; snapshot=${tSnap.toFixed(2)}s`,
      );

      if (parallelSpecs) {
        const maxWorkers = Number.parseInt(
          process.env.FALSIM_FANOUT_WORKERS ?? String(SPECS.length),
          10,
        );
        const tFan0 = performance.now();
        const results = await snap.fanOut(SPECS, runOneSpec, {
          maxWorkers,
          namePrefix: "umami",
          closeOrigin: true,
        });
        const tFan = (performance.now() - tFan0) / 1000;
        const sumS = results.reduce((acc, [, r]) => acc + r.wallS, 0);
        for (const [spec, r] of results) {
          console.log(
            `[parallel] ${spec.padEnd(26)} PASS  (run=${r.wallS.toFixed(2)}s, vtime=${r.clusterMs.toFixed(1)}ms, id=${r.runId})`,
          );
        }
        console.log(
          `fan-out ${SPECS.length} parallel 3-VM clusters (${SPECS.length * 3} VMs) ` +
            `finished in ${tFan.toFixed(2)}s wall (sum=${sumS.toFixed(2)}s, ${(sumS / tFan).toFixed(2)}x speedup)`,
        );
        return;
      }

      const restoreTimesMs: number[] = [];
      for (const spec of SPECS) {
        const tR0 = performance.now();
        await snap.restore();
        const tRestoreMs = performance.now() - tR0;
        restoreTimesMs.push(tRestoreMs);

        const tTest0 = performance.now();
        await nodes.browser.release("dispatch", spec);

        if (spec === "db_partition_and_recover") {
          await nodes.browser.waitBarrier("db_partition", { timeout: "30s" });
          await sim.network.partition(["db"], ["app", "browser"]);
          await nodes.browser.release("db_partition");
          await nodes.browser.waitBarrier("db_heal", { timeout: "30s" });
          await sim.network.heal();
          await nodes.browser.release("db_heal");
        }

        const done = await nodes.browser.waitSignal("pass", { timeout: "60s" });
        assert.equal(done?.payload, spec);
        const tTestS = (performance.now() - tTest0) / 1000;
        console.log(
          `[test] ${spec.padEnd(26)} PASS  (restore=${tRestoreMs.toFixed(1)}ms, run=${tTestS.toFixed(2)}s)`,
        );
      }

      const exitRes = await nodes.browser.waitExit({ timeout: "30s" });
      assert.equal(exitRes.exit_code, 0, `browser exited with ${JSON.stringify(exitRes)}`);
      const run = await sim.finish({ verdict: "passed" });
      const avgRestore =
        restoreTimesMs.reduce((a, b) => a + b, 0) / restoreTimesMs.length;
      console.log(
        `recorded cluster ${run.id} (${run.verdict}) at ${(Number(exitRes.cluster_ns) / 1e6).toFixed(1)}ms virtual time ` +
          `(avg restore=${avgRestore.toFixed(1)}ms across ${SPECS.length} Playwright tests)`,
      );
    } catch (err) {
      if (sim.isStarted) {
        for (const h of [nodes.db, nodes.app, nodes.browser]) {
          console.error(`\n=== ${h.name} output (tail) ===`);
          for (const line of (await h.logs()).slice(-30)) {
            console.error(line);
          }
        }
      }
      throw err;
    }
  },
});
