/**
 * Vanilla `@playwright/test` spec verifying website creation & Postgres persistence.
 */

import { expect, test } from "./fixtures.ts";

test("creates a website via UI and persists it in Postgres", async ({ page, umami }) => {
  await umami.createWebsite("Falsim Demo", "falsim.local");
  await page.reload({ waitUntil: "domcontentloaded" });
  await expect(page.getByText("Falsim Demo").first()).toBeVisible();

  const sites = await umami.listWebsites();
  expect(sites.map((s) => s.name)).toContain("Falsim Demo");
});
