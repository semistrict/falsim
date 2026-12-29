/**
 * Vanilla `@playwright/test` spec verifying `/api/send` pageview ingestion & stats rendering.
 */

import { APP_URL, expect, test } from "./fixtures.ts";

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
