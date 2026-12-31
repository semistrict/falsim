/**
 * Vanilla `@playwright/test` specs running inside the `browser` VM against the
 * simulated 3-VM stack (`db` Postgres + `app` Umami Next.js + `browser` Chromium).
 *
 * Each test resumes from a warm logged-in whole-cluster CoW snapshot via
 * `sim.fork(...)` and can inject live cluster faults directly with `sim.network`.
 */

import { sim } from "falsim/guest";
import { APP_URL, expect, test } from "../fixtures.ts";

test("creates a website via UI and persists it in Postgres", async ({ page, umami }) => {
  await umami.createWebsite("Falsim Demo", "falsim.local");
  await page.reload({ waitUntil: "domcontentloaded" });
  await expect(page.getByText("Falsim Demo").first()).toBeVisible();

  const sites = await umami.listWebsites();
  expect(sites.map((s) => s.name)).toContain("Falsim Demo");
});

test("tracks pageviews via /api/send and renders website stats", async ({ page, umami }) => {
  await umami.createWebsite("Tracked App", "tracked.local");
  const sites = await umami.listWebsites();
  const site = sites.find((s) => s.name === "Tracked App");
  expect(site).toBeDefined();

  for (const urlPath of ["/", "/pricing"]) {
    const res = await umami.api(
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

  const nowMs = Date.now();
  const statsRes = await umami.api<{ pageviews?: number | { value?: number } }>(
    "GET",
    `/api/websites/${site!.id}/stats?startAt=${nowMs - 3_600_000}&endAt=${nowMs + 3_600_000}`,
  );
  expect(statsRes.ok).toBe(true);
  const rawPv = statsRes.data.pageviews;
  const pageviews = typeof rawPv === "number" ? rawPv : (rawPv?.value ?? 0);
  expect(pageviews).toBeGreaterThanOrEqual(2);

  await page.goto(`${APP_URL}/websites/${site!.id}`, { waitUntil: "domcontentloaded" });
  await expect(page.getByText("Tracked App").first()).toBeVisible();
});

test("updates and deletes a website cleanly", async ({ page, umami }) => {
  await umami.createWebsite("Temp Site", "temp.local");
  const sites = await umami.listWebsites();
  const site = sites.find((s) => s.name === "Temp Site");
  expect(site).toBeDefined();

  const upd = await umami.api("POST", `/api/websites/${site!.id}`, {
    name: "Renamed Site",
    domain: "renamed.local",
  });
  expect(upd.ok).toBe(true);

  await page.goto(`${APP_URL}/websites`, { waitUntil: "domcontentloaded" });
  await expect(page.getByText("Renamed Site").first()).toBeVisible();

  const del = await umami.api("DELETE", `/api/websites/${site!.id}`);
  expect(del.ok).toBe(true);
  const remaining = (await umami.listWebsites()).map((s) => s.name);
  expect(remaining).not.toContain("Renamed Site");
});

test("starts completely isolated from sibling Playwright tests", async ({ page, umami }) => {
  const sites = await umami.listWebsites();
  expect(sites).toEqual([]);

  await page.goto(`${APP_URL}/websites`, { waitUntil: "domcontentloaded" });
  await expect(page.getByRole("button", { name: "Add website" }).first()).toBeVisible();
  await expect(page.getByText("Falsim Demo")).toHaveCount(0);
  await expect(page.getByText("Tracked App")).toHaveCount(0);
  await expect(page.getByText("Post-Heal Site")).toHaveCount(0);
});

test("recovers cleanly after a live Postgres network partition", async ({ page, umami }) => {
  await sim.network.partition(["db"], ["app", "browser"]);

  let writeFailed = false;
  try {
    const res = await umami.api(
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

  await expect(async () => {
    await umami.createWebsite("Post-Heal Site", "healed.local");
  }).toPass({ timeout: 15_000, intervals: [250] });

  await page.reload({ waitUntil: "domcontentloaded" });
  await expect(page.getByText("Post-Heal Site").first()).toBeVisible();
});
