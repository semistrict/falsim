/**
 * 3-VM PostgreSQL + Umami (Next.js + Prisma) + vanilla `@playwright/test`
 * workload powered by whole-cluster `sim.fork(...)` + in-guest `sim.network`.
 *
 * Run with:
 *   npx falsim run examples/umami-playwright/index.ts
 *   npx falsim run examples/umami-playwright/index.ts --cache
 */

import { defineWorkload, type ComposeWorkload } from "falsim";
import { resolveSnapshotCacheSpec } from "falsim/vitest";
import compose from "./compose.yaml";

interface SpecBranch {
  title: string;
  target: string;
}

export default defineWorkload((args): ComposeWorkload => ({
  compose,
  cacheKey: resolveSnapshotCacheSpec({ compose }, Boolean(args.flags.cache), false)?.key,
  afterRun(report) {
    for (const branch of report.branches) {
      const label = (branch.branch as SpecBranch)?.title ?? JSON.stringify(branch.branch);
      console.log(
        `[${branch.verdict.toUpperCase()}] ${label} (${branch.wall_ms}ms${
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
}));
