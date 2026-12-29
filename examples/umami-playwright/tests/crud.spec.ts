/**
 * Vanilla `@playwright/test` spec verifying website rename and delete flows.
 */

import { APP_URL, expect, test } from "./fixtures.ts";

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
