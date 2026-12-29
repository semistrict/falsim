/**
 * Vitest prototype for the 3-VM PostgreSQL + Umami (Next.js + Prisma) +
 * Playwright suite.
 *
 * `ready()` boots Postgres, runs migrations, starts Next.js, opens Chromium,
 * and logs into Umami ONCE, then snapshots `logged-in`. Every Playwright test
 * below starts directly from that warm logged-in snapshot with zero repeated
 * login or database setup and full isolation between tests.
 *
 * Run with:
 *   pnpm exec vp test run examples/umamiPlaywright.test.ts
 */

import { describe, expect } from "vite-plus/test";
import { createFalsimTest } from "falsim/vitest";
import compose from "./umami_playwright/compose.yaml";
import { dispatchUmamiSpec } from "./umami_playwright/specRunner.ts";

const test = createFalsimTest({
  compose,
  snapshotName: "logged-in",
  async ready({ nodes }) {
    await nodes.browser.waitBarrier("dispatch", { timeout: "180s" });
  },
});

describe("Umami Playwright (snapshot after login)", () => {
  test.for([
    "create_website",
    "track_pageview",
    "update_and_delete_website",
    "clean_isolation",
  ] as const)(
    "spec %s passes from warm logged-in snapshot",
    async (spec, { sim }) => {
      await dispatchUmamiSpec(sim, spec);
    },
    90_000,
  );

  test("recovers cleanly after a live Postgres network partition", async ({ sim, nodes }) => {
    await nodes.browser.release("dispatch", "db_partition_and_recover");

    await nodes.browser.waitBarrier("db_partition", { timeout: "30s" });
    await sim.network.partition(["db"], ["app", "browser"]);
    await nodes.browser.release("db_partition");

    await nodes.browser.waitBarrier("db_heal", { timeout: "30s" });
    await sim.network.heal();
    await nodes.browser.release("db_heal");

    const done = await nodes.browser.waitSignal("pass", { timeout: "60s" });
    expect(done?.payload).toBe("db_partition_and_recover");
  }, 90_000);
});
