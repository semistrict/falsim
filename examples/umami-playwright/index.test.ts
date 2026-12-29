/**
 * Real host-driven Playwright + Vitest suite for the 3-VM PostgreSQL + Umami
 * (Next.js + Prisma) + Chromium stack.
 *
 * `ready()` boots Postgres, runs migrations, starts Next.js, launches headless
 * Chromium inside the `browser` VM, and logs into Umami via real Playwright
 * calls ONCE, then snapshots `logged-in` (cached on disk via `cache: true`).
 *
 * Every `test.concurrent(...)` below CoW-forks that warm logged-in 3-VM cluster
 * in parallel, reconnects Playwright over Falsim's recorded CDP bridge, and
 * executes real Playwright assertions directly alongside `sim.network.partition()`.
 *
 * Run with:
 *   pnpm exec vp test run examples/umami-playwright
 */

import { setTimeout as delay } from "node:timers/promises";
import { describe, expect } from "vite-plus/test";
import { connectLivePlaywright, waitForCdpBridge } from "falsim/playwright";
import { createFalsimTest } from "falsim/vitest";
import compose from "./compose.yaml";
import {
  APP_URL,
  createWebsiteViaUi,
  listWebsites,
  loginToUmami,
  umamiApi,
} from "./umamiHelpers.ts";

const test = createFalsimTest({
  compose,
  snapshotName: "logged-in",
  // Opt-in persistent snapshot cache: repeat `vp test run` skips cold boot.
  cache: true,
  // Run Chromium headless for fast test runs (skipping software Wayland compositor).
  services: {
    browser: { display: false },
  },
  async ready({ nodes }) {
    await waitForCdpBridge(nodes.browser, { timeout: "180s" });
    await using pw = await connectLivePlaywright(nodes.browser);
    await loginToUmami(pw.page);
  },
});

describe("Umami Playwright (snapshot after login)", () => {
  test.concurrent("creates a website via UI and persists it in Postgres", async ({ nodes }) => {
    await using pw = await connectLivePlaywright(nodes.browser);
    await createWebsiteViaUi(pw.page, "Falsim Demo", "falsim.local");
    await pw.page.reload({ waitUntil: "domcontentloaded" });
    await pw.page.getByText("Falsim Demo").first().waitFor({ state: "visible", timeout: 15_000 });

    const sites = await listWebsites(pw.page);
    expect(sites.map((s) => s.name)).toContain("Falsim Demo");
  }, 90_000);

  test.concurrent("tracks pageviews via /api/send and renders website stats", async ({ nodes }) => {
    await using pw = await connectLivePlaywright(nodes.browser);
    await createWebsiteViaUi(pw.page, "Tracked App", "tracked.local");
    const sites = await listWebsites(pw.page);
    const site = sites.find((s) => s.name === "Tracked App");
    expect(site).toBeDefined();

    for (const urlPath of ["/", "/pricing"]) {
      const res = await umamiApi(
        pw.page,
        "POST",
        "/api/send",
        {
          type: "event",
          payload: {
            website: site!.id,
            hostname: "tracked.local",
            language: "en-US",
            referrer: "",
            screen: "1280x720",
            title: `Page ${urlPath}`,
            url: urlPath,
          },
        },
        { auth: false },
      );
      expect(res.ok).toBe(true);
    }

    // Query using the VM's deterministic virtual clock rather than the host wall clock.
    const nowMs = await pw.page.evaluate(() => Date.now());
    const statsRes = await umamiApi<{ pageviews?: number | { value?: number } }>(
      pw.page,
      "GET",
      `/api/websites/${site!.id}/stats?startAt=${nowMs - 3_600_000}&endAt=${nowMs + 3_600_000}`,
    );
    expect(statsRes.ok).toBe(true);
    const rawPv = statsRes.data.pageviews;
    const pageviews = typeof rawPv === "number" ? rawPv : (rawPv?.value ?? 0);
    expect(pageviews).toBeGreaterThanOrEqual(2);

    await pw.page.goto(`${APP_URL}/websites/${site!.id}`, { waitUntil: "domcontentloaded" });
    await pw.page.getByText("Tracked App").first().waitFor({ state: "visible", timeout: 15_000 });
  }, 90_000);

  test.concurrent("updates and deletes a website cleanly", async ({ nodes }) => {
    await using pw = await connectLivePlaywright(nodes.browser);
    await createWebsiteViaUi(pw.page, "Temp Site", "temp.local");
    const sites = await listWebsites(pw.page);
    const site = sites.find((s) => s.name === "Temp Site");
    expect(site).toBeDefined();

    const upd = await umamiApi(pw.page, "POST", `/api/websites/${site!.id}`, {
      name: "Renamed Site",
      domain: "renamed.local",
    });
    expect(upd.ok).toBe(true);

    await pw.page.goto(`${APP_URL}/websites`, { waitUntil: "domcontentloaded" });
    await pw.page.getByText("Renamed Site").first().waitFor({ state: "visible", timeout: 15_000 });

    const del = await umamiApi(pw.page, "DELETE", `/api/websites/${site!.id}`);
    expect(del.ok).toBe(true);
    const remaining = (await listWebsites(pw.page)).map((s) => s.name);
    expect(remaining).not.toContain("Renamed Site");
  }, 90_000);

  test.concurrent("starts completely isolated from sibling Playwright tests", async ({ nodes }) => {
    await using pw = await connectLivePlaywright(nodes.browser);
    const sites = await listWebsites(pw.page);
    expect(sites).toEqual([]);

    await pw.page.goto(`${APP_URL}/websites`, { waitUntil: "domcontentloaded" });
    await pw.page.getByRole("button", { name: "Add website" }).first().waitFor({
      state: "visible",
      timeout: 15_000,
    });
    expect(await pw.page.getByText("Falsim Demo").count()).toBe(0);
    expect(await pw.page.getByText("Tracked App").count()).toBe(0);
    expect(await pw.page.getByText("Post-Heal Site").count()).toBe(0);
  }, 90_000);

  test.concurrent("recovers cleanly after a live Postgres network partition", async ({
    sim,
    nodes,
  }) => {
    await using pw = await connectLivePlaywright(nodes.browser);

    await sim.network.partition(["db"], ["app", "browser"]);
    let writeFailed = false;
    try {
      const res = await umamiApi(
        pw.page,
        "POST",
        "/api/websites",
        { name: "Should Fail", domain: "fail.local" },
        { timeoutMs: 6_000 },
      );
      if (!res.ok) writeFailed = true;
    } catch {
      writeFailed = true;
    }
    expect(writeFailed).toBe(true);

    await sim.network.heal();

    let lastErr: unknown = null;
    for (let attempt = 0; attempt < 10; attempt += 1) {
      try {
        await createWebsiteViaUi(pw.page, "Post-Heal Site", "healed.local");
        lastErr = null;
        break;
      } catch (err) {
        lastErr = err;
        await delay(250);
      }
    }
    expect(lastErr).toBeNull();

    await pw.page.reload({ waitUntil: "domcontentloaded" });
    await pw.page
      .getByText("Post-Heal Site")
      .first()
      .waitFor({ state: "visible", timeout: 15_000 });
  }, 90_000);
});
