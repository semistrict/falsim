/**
 * Pre-test Umami login helper executed once during Stage 1 (`umami-logged-in`),
 * kept outside `./tests/` so editing Playwright test files never invalidates
 * the warm logged-in cluster snapshot.
 */

import type { Page } from "@playwright/test";

export const APP_URL = "http://app:3000";

export async function loginToUmami(page: Page): Promise<void> {
  await page.goto(`${APP_URL}/login`, { waitUntil: "domcontentloaded", timeout: 30_000 });
  await page.locator('input[name="username"]').fill("admin");
  await page.locator('input[name="password"]').fill("umami");

  const [loginResp] = await Promise.all([
    page.waitForResponse(
      (r) => r.url().includes("/api/auth/login") && r.request().method() === "POST",
      { timeout: 20_000 },
    ),
    page.getByRole("button", { name: "Login" }).first().click(),
  ]);
  if (!loginResp.ok()) {
    throw new Error(`UI login failed: ${loginResp.status()} ${await loginResp.text()}`);
  }

  await page.waitForURL((u) => !u.pathname.includes("/login"), { timeout: 20_000 });
  await page.goto(`${APP_URL}/websites`, { waitUntil: "domcontentloaded", timeout: 20_000 });

  const changePwHeading = page.getByText("Change password").first();
  try {
    await changePwHeading.waitFor({ state: "visible", timeout: 1_500 });
    const dialog = page.getByRole("dialog").first();
    const inputs = dialog.locator('input[type="password"]');
    await inputs.nth(0).fill("umami");
    await inputs.nth(1).fill("falsim-secure-pass");
    await inputs.nth(2).fill("falsim-secure-pass");
    await dialog.getByRole("button", { name: "Save" }).first().click();
    await dialog.waitFor({ state: "hidden", timeout: 15_000 });
  } catch {
    // No forced password-change dialog on this Umami version.
  }

  await page.getByRole("button", { name: "Add website" }).first().waitFor({
    state: "visible",
    timeout: 15_000,
  });
}
