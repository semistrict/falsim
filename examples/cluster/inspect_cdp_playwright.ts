/**
 * Inspect a recorded Falsim Chromium VM from the host using Playwright over
 * CDP on a read-only in-memory fork backed by gRPC `Tunnel` (`localProxy`).
 *
 * Run with:
 *   npx falsim run examples/cluster/inspect_cdp_playwright.ts <cluster_id> --at-ms 5500
 */

import assert from "node:assert/strict";
import { defineWorkload, inspect } from "falsim";

interface CdpPage {
  url(): string;
  title(): Promise<string>;
  evaluate<T>(expr: string): Promise<T>;
}

interface CdpBrowserContext {
  pages(): CdpPage[];
  cookies(): Promise<Array<{ name: string }>>;
}

interface CdpBrowser {
  contexts(): CdpBrowserContext[];
  close(): Promise<void>;
}

interface PlaywrightModule {
  chromium: {
    connectOverCDP(endpointUrl: string): Promise<CdpBrowser>;
  };
}

export default defineWorkload({
  name: "inspect-cdp-playwright",

  async run({ args }) {
    const clusterId = args.positionals[0];
    if (!clusterId) {
      throw new Error(
        "usage: npx falsim run examples/cluster/inspect_cdp_playwright.ts <cluster_id> [--at-ms 5500] [--cdp-port 9222]",
      );
    }
    const atMs =
      typeof args.flags["at-ms"] === "string"
        ? Number.parseInt(args.flags["at-ms"], 10)
        : 5500;
    const cdpPort =
      typeof args.flags["cdp-port"] === "string"
        ? Number.parseInt(args.flags["cdp-port"], 10)
        : 9222;

    // Dynamically import optional `playwright` only when running this example.
    const pwModuleName = "playwright";
    const { chromium } = (await import(pwModuleName)) as PlaywrightModule;

    await using session = await inspect(clusterId, { atMs });
    await using cdp = await session.openLocalProxy("desktop", cdpPort);

    const browser = await chromium.connectOverCDP(cdp.url);
    try {
      const contexts = browser.contexts();
      const pages = contexts.flatMap((ctx) => ctx.pages());
      assert.ok(pages.length > 0, "no open pages found in forked Chromium");
      const page = pages[0];
      const result = {
        cluster: session.cluster,
        at_ms: session.atMs,
        read_only_fork: session.readOnlyFork,
        page_url: page.url(),
        page_title: await page.title(),
        ready_state: await page.evaluate<string>("document.readyState"),
        inputs: await page.evaluate<unknown[]>(
          "Array.from(document.querySelectorAll('input')).map(el => ({ name: el.name || el.id || null, type: el.type, value: el.type === 'password' ? '*'.repeat(el.value.length) : el.value }))",
        ),
        headings_and_buttons: await page.evaluate<string[]>(
          "Array.from(document.querySelectorAll('h1,h2,h3,button')).map(e => e.innerText.trim()).filter(Boolean)",
        ),
        cookie_names: (await contexts[0].cookies()).map((c) => c.name),
      };
      console.log(JSON.stringify(result, null, 2));
      return result;
    } finally {
      await browser.close();
    }
  },
});
