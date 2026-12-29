/**
 * 3-VM PostgreSQL + Umami (Next.js + Prisma) + Playwright snapshot-after-login
 * CLI workload using Falsim's recorded CDP bridge (`connectLivePlaywright`).
 *
 * Run with:
 *   npx falsim run examples/umami-playwright/index.ts
 *   npx falsim run examples/umami-playwright/index.ts --parallel
 */

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { defineWorkload, type Cluster } from "falsim";
import { connectLivePlaywright, waitForCdpBridge } from "falsim/playwright";
import compose, { type ServiceName } from "./compose.yaml";
import { createWebsiteViaUi, listWebsites, loginToUmami } from "./umamiHelpers.ts";

const SCENARIOS = ["create_website", "clean_isolation"] as const;
type ScenarioName = (typeof SCENARIOS)[number];

async function runScenario(sim: Cluster<ServiceName>, scenario: ScenarioName): Promise<void> {
  await using pw = await connectLivePlaywright(sim.node("browser"));
  if (scenario === "create_website") {
    await createWebsiteViaUi(pw.page, "Falsim Demo", "falsim.local");
    const sites = await listWebsites(pw.page);
    assert.ok(sites.some((s) => s.name === "Falsim Demo"));
  } else {
    const sites = await listWebsites(pw.page);
    assert.equal(sites.length, 0);
  }
}

export default defineWorkload({
  compose,

  async run({ sim, nodes, args }) {
    const parallel = Boolean(args.flags.parallel);
    const t0 = performance.now();
    await waitForCdpBridge(nodes.browser, { timeout: "180s" });
    {
      await using pw = await connectLivePlaywright(nodes.browser);
      await loginToUmami(pw.page);
    }
    const snap = await sim.snapshot("logged-in");
    console.log(
      `[setup] logged into Umami + snapshot in ${((performance.now() - t0) / 1000).toFixed(2)}s`,
    );

    if (parallel) {
      await snap.fanOut(
        SCENARIOS,
        async (branch, scenario) => {
          await runScenario(branch, scenario);
          await branch.finish({ verdict: "passed" });
          return scenario;
        },
        { closeOrigin: true },
      );
      return;
    }

    for (const scenario of SCENARIOS) {
      await snap.restore();
      const t1 = performance.now();
      await runScenario(sim, scenario);
      console.log(`[test] ${scenario} PASS (${((performance.now() - t1) / 1000).toFixed(2)}s)`);
    }
    const run = await sim.finish({ verdict: "passed" });
    console.log(`recorded cluster ${run.id} (${run.verdict})`);
  },
});
