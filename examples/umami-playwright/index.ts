/**
 * 3-VM PostgreSQL + Umami (Next.js + Prisma) + vanilla `@playwright/test`
 * workload powered by whole-cluster `sim.fork(...)` + in-guest `sim.network`.
 *
 * Run with:
 *   npx falsim run examples/umami-playwright/index.ts
 *   npx falsim run examples/umami-playwright/index.ts --cache
 */

import path from "node:path";
import { defineWorkload } from "falsim";
import compose from "./compose.yaml";

export default defineWorkload({
  compose,

  async run({ sim, args }) {
    const useCache = Boolean(args.flags.cache);
    const report = await sim.runForkTree<string>({
      cacheDir: useCache ? path.resolve(".falsim-cache/snapshots") : undefined,
      cacheKey: useCache ? "umami-playwright-cli" : undefined,
    });
    for (const branch of report.branches) {
      console.log(
        `[${branch.verdict.toUpperCase()}] ${branch.branch} (${branch.wall_ms}ms${
          branch.cluster_id ? `, cluster=${branch.cluster_id}` : ""
        })`,
      );
      if (branch.verdict !== "passed" && branch.driver_logs?.length) {
        console.error(branch.driver_logs.join("\n"));
      }
    }
    if (report.verdict !== "passed") {
      throw new Error(
        `umami-playwright failed (${report.passed_leaves}/${report.total_leaves} specs passed)`,
      );
    }
    console.log(
      `passed ${report.passed_leaves}/${report.total_leaves} Playwright specs in ${(report.wall_ms / 1000).toFixed(2)}s (cache_hit=${report.cache_hit})`,
    );
  },
});
