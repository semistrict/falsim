/**
 * Vanilla `@playwright/test` spec verifying live Postgres network partition & recovery.
 */

import { sim } from "falsim/guest";
import { expect, test } from "./fixtures.ts";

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
