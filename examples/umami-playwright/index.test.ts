/**
 * Runs the vanilla `@playwright/test` suite (`./tests/*.spec.ts`) inside
 * the 3-VM PostgreSQL + Umami (Next.js + Prisma) + Chromium cluster using
 * Falsim's whole-cluster `sim.fork(...)` primitive + read-set-validated
 * multi-stage and leaf-level snapshot caching.
 *
 * The `browser` driver boots Postgres + Chromium (Stage 0), logs into Umami
 * once (Stage 1), discovers spec files via `readdirSync` without reading their
 * contents (Stage 2), and fans out one isolated CoW cluster per spec file in
 * parallel across host CPU cores (zero CDP tunneling).
 *
 * Run with:
 *   pnpm exec vp test run examples/umami-playwright
 */

import { beforeAll, describe, expect, test } from "vite-plus/test";
import { leafBranches, type ForkRunReport } from "falsim";
import { runFalsimForkSuite } from "falsim/vitest";
import compose from "./compose.yaml";

const EXPECTED_SPECS = [
  { name: "websites", file: "tests/websites.spec.ts" },
  { name: "analytics", file: "tests/analytics.spec.ts" },
  { name: "crud", file: "tests/crud.spec.ts" },
  { name: "isolation", file: "tests/isolation.spec.ts" },
  { name: "partition", file: "tests/partition.spec.ts" },
] as const;

interface SpecFileBranch {
  name: string;
  file: string;
}

describe("Umami Playwright (vanilla @playwright/test + sim.fork)", () => {
  let report: ForkRunReport<SpecFileBranch>;

  beforeAll(async () => {
    report = await runFalsimForkSuite<SpecFileBranch>({
      compose,
      // Opt-in disk cache of staged pre-fork snapshots + leaf-level read-set pruning.
      cache: true,
      // Run Chromium headless for fast test runs (skip software Wayland compositor).
      services: {
        browser: { display: false },
      },
    });
  }, 240_000);

  test("aggregate fork report passes all discovered specs", () => {
    expect(report.verdict).toBe("passed");
    expect(report.failed_leaves).toBe(0);
    expect(report.total_leaves).toBe(EXPECTED_SPECS.length);
  });

  for (const spec of EXPECTED_SPECS) {
    test(`${spec.name} (${spec.file})`, () => {
      const branch = leafBranches(report).find((b) => b.branch?.file === spec.file);
      expect(branch, `missing fork branch for ${spec.file}`).toBeDefined();
      const diagnostics = [branch?.error ?? "", ...(branch?.driver_logs ?? [])]
        .filter(Boolean)
        .join("\n");
      expect(branch!.verdict, diagnostics).toBe("passed");
    });
  }
});
