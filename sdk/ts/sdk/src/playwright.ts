/**
 * Playwright CDP bridge for interacting with browsers running inside Falsim VMs
 * over zero-port gRPC `Tunnel` streams (`falsim/playwright`).
 *
 * Works with either `playwright` or `playwright-core` (optional peer dependency)
 * on both live inspection forks and historical point-in-time forks (`inspect({ at })`).
 */

import { createRequire } from "node:module";
import path from "node:path";

import type { Browser, BrowserContext, BrowserType, Page } from "playwright-core";

import {
  inspect,
  type ClusterInspection,
  type ClusterInspectionOptions,
  type LocalTcpProxy,
} from "./cluster.js";
import type { Duration } from "./duration.js";
import { ClusterError } from "./types.js";

export type { Browser, BrowserContext, BrowserType, Page };

export type PlaywrightChromium = Pick<BrowserType<Browser>, "connectOverCDP">;

export interface ConnectPlaywrightOptions {
  /** Guest TCP port exposing Chromium's DevTools Protocol (default: `9222`). */
  port?: number;
  /** CDP connection timeout in milliseconds (default: `15_000`). */
  timeoutMs?: number;
  /** Optional Playwright `chromium` object (resolved automatically from `playwright` / `playwright-core` if omitted). */
  chromium?: PlaywrightChromium;
}

/**
 * Active Playwright CDP session tunneled into an in-VM Chromium browser.
 * Implements `Symbol.asyncDispose` so `await using pw = await connectPlaywright(...)`
 * tears down both Playwright and the local gRPC tunnel proxy cleanly.
 */
export class PlaywrightSession {
  public readonly browser: Browser;
  public readonly proxy: LocalTcpProxy;
  private readonly ownedInspection: ClusterInspection | null;
  private closed = false;

  constructor(
    browser: Browser,
    proxy: LocalTcpProxy,
    ownedInspection: ClusterInspection | null = null,
  ) {
    this.browser = browser;
    this.proxy = proxy;
    this.ownedInspection = ownedInspection;
  }

  /** All open browser contexts inside the in-VM Chromium instance. */
  get contexts(): BrowserContext[] {
    return this.browser.contexts();
  }

  /** All open pages across all contexts inside the in-VM Chromium instance. */
  get pages(): Page[] {
    return this.browser.contexts().flatMap((c) => c.pages());
  }

  /** The first open page inside the in-VM Chromium instance (throws if none exist). */
  get page(): Page {
    const first = this.pages[0];
    if (!first) {
      throw new ClusterError("in-VM Chromium browser has no open pages");
    }
    return first;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      await this.browser.close();
    } catch {
      // Ignore CDP disconnect errors during teardown.
    }
    try {
      await this.proxy.close();
    } catch {
      // Ignore proxy close errors during teardown.
    }
    if (this.ownedInspection) {
      try {
        await this.ownedInspection.close();
      } catch {
        // Ignore inspection close errors during teardown.
      }
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

/** Resolves Playwright's `chromium` launcher from `playwright` or `playwright-core`. */
export function resolvePlaywrightChromium(explicit?: PlaywrightChromium): PlaywrightChromium {
  if (explicit) return explicit;
  const roots = [path.join(process.cwd(), "package.json"), import.meta.url];
  const pkgs = ["playwright", "playwright-core"] as const;
  for (const root of roots) {
    let req: NodeJS.Require;
    try {
      req = createRequire(root);
    } catch {
      continue;
    }
    for (const pkg of pkgs) {
      try {
        const mod = req(pkg) as { chromium?: PlaywrightChromium };
        if (mod?.chromium && typeof mod.chromium.connectOverCDP === "function") {
          return mod.chromium;
        }
      } catch {
        // Try next package.
      }
    }
  }
  throw new ClusterError(
    "falsim/playwright could not resolve `playwright` or `playwright-core`. " +
      "Install playwright or pass `{ chromium }` explicitly.",
  );
}

/**
 * Connects host Playwright over CDP to a Chromium browser running inside `node`
 * on an active `ClusterInspection` fork using a local gRPC `Tunnel` proxy.
 */
export async function connectPlaywright(
  inspection: ClusterInspection,
  node: string,
  opts: ConnectPlaywrightOptions = {},
): Promise<PlaywrightSession> {
  const chromium = resolvePlaywrightChromium(opts.chromium);
  const port = opts.port ?? 9222;
  const proxy = await inspection.openLocalProxy(node, port);
  try {
    const browser = await chromium.connectOverCDP(proxy.url, {
      timeout: opts.timeoutMs ?? 15_000,
    });
    return new PlaywrightSession(browser, proxy, null);
  } catch (err) {
    await proxy.close().catch(() => {});
    throw err;
  }
}

/**
 * Opens a read-only inspection fork of `clusterId` at `at` (e.g. `"5.5s"`)
 * and connects Playwright directly to the in-VM Chromium on `node`.
 */
export async function openPlaywrightAt(
  clusterId: string,
  node: string,
  opts: ConnectPlaywrightOptions &
    Omit<ClusterInspectionOptions, "at"> & {
      at?: Duration;
    } = {},
): Promise<PlaywrightSession> {
  const { port, timeoutMs, chromium, ...inspectOpts } = opts;
  const insp = await inspect(clusterId, inspectOpts);
  try {
    const session = await connectPlaywright(insp, node, {
      port,
      timeoutMs,
      chromium,
    });
    return new PlaywrightSession(session.browser, session.proxy, insp);
  } catch (err) {
    await insp.close().catch(() => {});
    throw err;
  }
}
