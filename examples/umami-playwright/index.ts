/**
 * 3-VM PostgreSQL + Umami (Next.js + Prisma) + vanilla `@playwright/test`
 * workload powered by whole-cluster `sim.fork(...)` + in-guest `sim.network`.
 *
 * Run with:
 *   npx falsim run examples/umami-playwright/index.ts
 *   npx falsim run examples/umami-playwright/index.ts --cache
 */

import { defineWorkload, leafBranches } from "falsim";
import { resolveSnapshotCacheSpec } from "falsim/vitest";
import compose from "./compose.yaml";

interface SpecFileBranch {
  name: string;
  file: string;
}

export default defineWorkload({
  compose,
  // Keep cluster unstarted so `runForkTree` can hit the opt-in disk cache
  // without booting the root cluster on repeat `--cache` runs.
  autoStart: false,

  async run({ sim, args }) {
    const useCache = Boolean(args.flags.cache);
    const cacheSpec = useCache
      ? resolveSnapshotCacheSpec({ compose }, [], true, false, { readSetValidated: true })
      : null;
    const report = await sim.runForkTree<SpecFileBranch>({
      cacheDir: cacheSpec?.cacheDir,
      cacheKey: cacheSpec?.key,
      noCache: Boolean(args.flags["no-cache"]),
      noLeafCache: Boolean(args.flags["no-leaf-cache"]),
      explainCache: Boolean(args.flags["explain-cache"]),
    });
    for (const branch of leafBranches(report)) {
      const label = branch.branch?.file ?? branch.branch?.name ?? JSON.stringify(branch.branch);
      const cachedTag = branch.cache_hit ? ", cached" : "";
      console.log(
        `[${branch.verdict.toUpperCase()}] ${label} (${branch.wall_ms}ms${cachedTag}${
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
      `passed ${report.passed_leaves}/${report.total_leaves} Playwright specs in ${(report.wall_ms / 1000).toFixed(2)}s (cache_hit=${report.cache_hit}, stage=${report.cache_stage ?? "cold"}, cached=${report.cached_leaves ?? 0}, executed=${report.executed_leaves ?? 0})`,
    );
  },
});
