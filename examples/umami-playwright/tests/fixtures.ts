/**
 * Vanilla `@playwright/test` fixtures attaching `page` to the already-logged-in
 * local Chromium instance (`http://127.0.0.1:9222`) captured in Falsim's
 * pre-fork snapshot, plus small Umami UI/API helpers.
 */

import { chromium, test as base, expect, type Page } from "@playwright/test";
import { APP_URL, loginToUmami } from "../setup/login.ts";

export { APP_URL, loginToUmami };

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
