/**
 * Vanilla `@playwright/test` fixtures attaching `page` to the already-logged-in
 * local Chromium instance (`http://127.0.0.1:9222`) captured in Falsim's
 * pre-fork snapshot, plus small Umami UI/API helpers.
 */

import { chromium, test as base, expect, type Page } from "@playwright/test";

export const APP_URL = "http://app:3000";

export interface UmamiWebsite {
  id: string;
  name: string;
  domain: string;
}

export interface UmamiApiResponse<T = unknown> {
  ok: boolean;
  status: number;
  data: T;
}

export interface UmamiFixture {
  createWebsite(name: string, domain: string): Promise<void>;
  listWebsites(): Promise<UmamiWebsite[]>;
  api<T = unknown>(
    method: "GET" | "POST" | "DELETE",
    apiPath: string,
    body?: unknown,
    opts?: { auth?: boolean; timeoutMs?: number },
  ): Promise<UmamiApiResponse<T>>;
}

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

async function umamiApi<T = unknown>(
  page: Page,
  method: "GET" | "POST" | "DELETE",
  apiPath: string,
  body?: unknown,
  opts: { auth?: boolean; timeoutMs?: number } = {},
): Promise<UmamiApiResponse<T>> {
  const auth = opts.auth ?? true;
  const timeoutMs = opts.timeoutMs ?? 15_000;
  return page.evaluate(
    async ({ method, apiPath, body, auth, timeoutMs }) => {
      const headers: Record<string, string> = {};
      if (auth) {
        const raw = (
          globalThis as unknown as { localStorage: { getItem(k: string): string | null } }
        ).localStorage.getItem("umami.auth");
        if (raw) {
          let token = raw;
          try {
            const parsed = JSON.parse(raw) as unknown;
            if (typeof parsed === "string" && parsed) token = parsed;
          } catch {
            // Raw JWT token.
          }
          headers.Authorization = `Bearer ${token}`;
        }
      }
      if (body !== undefined) {
        headers["Content-Type"] = "application/json";
      }
      const resp = await fetch(apiPath, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(timeoutMs),
      });
      const text = await resp.text();
      let data: unknown = text;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        // Non-JSON response body.
      }
      return { ok: resp.ok, status: resp.status, data };
    },
    { method, apiPath, body, auth, timeoutMs },
  ) as Promise<UmamiApiResponse<T>>;
}

async function createWebsiteViaUi(page: Page, name: string, domain: string): Promise<void> {
  await page.goto(`${APP_URL}/websites`, { waitUntil: "domcontentloaded" });
  const addBtn = page.getByRole("button", { name: "Add website" }).first();
  await addBtn.waitFor({ state: "visible", timeout: 20_000 });
  await addBtn.click();

  const dialog = page.getByRole("dialog").first();
  await dialog.waitFor({ state: "visible", timeout: 10_000 });
  await dialog.locator('input[name="name"]').first().fill(name);
  await dialog.locator('input[name="domain"]').first().fill(domain);
  await dialog.getByRole("button", { name: "Save" }).first().click();
  await dialog.waitFor({ state: "hidden", timeout: 15_000 });
}

export const test = base.extend<{ umami: UmamiFixture }>({
  page: async ({ baseURL: _baseURL }, use) => {
    const cdpUrl = process.env.CDP_URL || "http://127.0.0.1:9222";
    const browser = await chromium.connectOverCDP(cdpUrl);
    try {
      const context = browser.contexts()[0] ?? (await browser.newContext());
      const page = context.pages()[0] ?? (await context.newPage());
      await use(page);
    } finally {
      await browser.close();
    }
  },

  umami: async ({ page }, use) => {
    await use({
      createWebsite: (name, domain) => createWebsiteViaUi(page, name, domain),
      api: (method, apiPath, body, opts) => umamiApi(page, method, apiPath, body, opts),
      async listWebsites(): Promise<UmamiWebsite[]> {
        const res = await umamiApi<{ data?: UmamiWebsite[] } | UmamiWebsite[]>(
          page,
          "GET",
          "/api/websites",
        );
        if (!res.ok) {
          throw new Error(`GET /api/websites failed: ${res.status} ${JSON.stringify(res.data)}`);
        }
        return Array.isArray(res.data) ? res.data : (res.data.data ?? []);
      },
    });
  },
});

export { expect };
