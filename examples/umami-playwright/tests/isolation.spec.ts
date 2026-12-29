/**
 * Vanilla `@playwright/test` spec verifying clean CoW cluster isolation across sibling forks.
 */

import { APP_URL, expect, test } from "./fixtures.ts";

test("starts completely isolated from sibling Playwright tests", async ({ page, umami }) => {
  const sites = await umami.listWebsites();
  expect(sites).toEqual([]);

  await page.goto(`${APP_URL}/websites`, { waitUntil: "domcontentloaded" });
  await expect(page.getByRole("button", { name: "Add website" }).first()).toBeVisible();
  await expect(page.getByText("Falsim Demo")).toHaveCount(0);
  await expect(page.getByText("Tracked App")).toHaveCount(0);
  await expect(page.getByText("Post-Heal Site")).toHaveCount(0);
});
