/**
 * Runs the vanilla `@playwright/test` suite (`./tests/specs/umami.spec.ts`) inside
 * the 3-VM PostgreSQL + Umami (Next.js + Prisma) + Chromium cluster using
 * Falsim's whole-cluster `sim.fork(...)` primitive + opt-in disk snapshot cache.
 *
 * The `browser` driver logs into Umami ONCE and calls `sim.fork(titles)`:
 * Falsim snapshots the warm 3-VM cluster and fans out one isolated CoW cluster
 * per Playwright test in parallel across host CPU cores (zero CDP tunneling).
 *
 * Run with:
 *   pnpm exec vp test run examples/umami-playwright
 */

import { beforeAll, describe, expect, test } from "vite-plus/test";
import type { ForkRunReport } from "falsim";
import { runFalsimForkSuite } from "falsim/vitest";
import compose from "./compose.yaml";

const EXPECTED_SPECS = [
  "creates a website via UI and persists it in Postgres",
  "tracks pageviews via /api/send and renders website stats",
  "updates and deletes a website cleanly",
  "starts completely isolated from sibling Playwright tests",
  "recovers cleanly after a live Postgres network partition",
] as const;

interface SpecBranch {
  title: string;
  target: string;
}

describe("Umami Playwright (vanilla @playwright/test + sim.fork)", () => {
  let report: ForkRunReport<SpecBranch>;

  beforeAll(async () => {
    report = await runFalsimForkSuite<SpecBranch>({
      compose,
      // Opt-in disk cache of the warm logged-in pre-fork snapshot.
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
    expect(report.total_leaves).toBeGreaterThanOrEqual(EXPECTED_SPECS.length);
  });

  for (const title of EXPECTED_SPECS) {
    test(title, () => {
      const branch = report.branches.find((b) => b.branch?.title === title);
      expect(branch, `missing fork branch for ${JSON.stringify(title)}`).toBeDefined();
      const diagnostics = [branch?.error ?? "", ...(branch?.driver_logs ?? [])]
        .filter(Boolean)
        .join("\n");
      expect(branch!.verdict, diagnostics).toBe("passed");
    });
  }
});
