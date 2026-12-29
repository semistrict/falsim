/**
 * Playwright CDP bridge for interacting with browsers running inside Falsim VMs
 * over zero-port gRPC `Tunnel` streams (`falsim/playwright`).
 *
 * Works with either `playwright` or `playwright-core` (optional peer dependency)
 * on both live inspection forks and historical point-in-time forks (`inspect({ at })`).
 */

import { createRequire } from "node:module";
import path from "node:path";

import {
  inspect,
  type ClusterInspection,
  type ClusterInspectionOptions,
  type LocalTcpProxy,
} from "./cluster.js";
import type { Duration } from "./duration.js";
import { ClusterError } from "./types.js";

/** Minimal structural types for Playwright's CDP API (avoids hard runtime coupling). */
export interface PlaywrightPageLike {
  url(): string;
  title(): Promise<string>;
  evaluate<T = unknown>(fn: string | ((...args: never[]) => T), arg?: unknown): Promise<T>;
  screenshot(opts?: Record<string, unknown>): Promise<Buffer>;
  close(): Promise<void>;
  [key: string]: unknown;
}

export interface PlaywrightContextLike {
  pages(): PlaywrightPageLike[];
  newPage(): Promise<PlaywrightPageLike>;
  close(): Promise<void>;
  [key: string]: unknown;
}

export interface PlaywrightBrowserLike {
  contexts(): PlaywrightContextLike[];
  newPage(): Promise<PlaywrightPageLike>;
  close(): Promise<void>;
  [key: string]: unknown;
}

export interface PlaywrightChromiumLike {
  connectOverCDP(
    endpointURL: string,
    opts?: { timeout?: number; [key: string]: unknown },
  ): Promise<PlaywrightBrowserLike>;
}

export interface ConnectPlaywrightOptions {
  /** Guest TCP port exposing Chromium's DevTools Protocol (default: `9222`). */
  port?: number;
  /** CDP connection timeout in milliseconds (default: `15_000`). */
  timeoutMs?: number;
  /** Optional Playwright `chromium` object (resolved automatically from `playwright` / `playwright-core` if omitted). */
  chromium?: PlaywrightChromiumLike;
}

/**
 * Active Playwright CDP session tunneled into an in-VM Chromium browser.
 * Implements `Symbol.asyncDispose` so `await using pw = await connectPlaywright(...)`
 * tears down both Playwright and the local gRPC tunnel proxy cleanly.
 */
export class PlaywrightSession<TBrowser extends PlaywrightBrowserLike = PlaywrightBrowserLike> {
  public readonly browser: TBrowser;
  public readonly proxy: LocalTcpProxy;
  private readonly ownedInspection: ClusterInspection | null;
  private closed = false;

  constructor(
    browser: TBrowser,
    proxy: LocalTcpProxy,
    ownedInspection: ClusterInspection | null = null,
  ) {
    this.browser = browser;
    this.proxy = proxy;
    this.ownedInspection = ownedInspection;
  }

  /** All open browser contexts inside the in-VM Chromium instance. */
  get contexts(): PlaywrightContextLike[] {
    return this.browser.contexts();
  }

  /** All open pages across all contexts inside the in-VM Chromium instance. */
  get pages(): PlaywrightPageLike[] {
    return this.browser.contexts().flatMap((c) => c.pages());
  }

  /** The first open page inside the in-VM Chromium instance (throws if none exist). */
  get page(): PlaywrightPageLike {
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
export function resolvePlaywrightChromium(
  explicit?: PlaywrightChromiumLike,
): PlaywrightChromiumLike {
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
        const mod = req(pkg) as { chromium?: PlaywrightChromiumLike };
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
export async function connectPlaywright<
  TBrowser extends PlaywrightBrowserLike = PlaywrightBrowserLike,
>(
  inspection: ClusterInspection,
  node: string,
  opts: ConnectPlaywrightOptions = {},
): Promise<PlaywrightSession<TBrowser>> {
  const chromium = resolvePlaywrightChromium(opts.chromium);
  const port = opts.port ?? 9222;
  const proxy = await inspection.openLocalProxy(node, port);
  try {
    const browser = (await chromium.connectOverCDP(proxy.url, {
      timeout: opts.timeoutMs ?? 15_000,
    })) as TBrowser;
    return new PlaywrightSession<TBrowser>(browser, proxy, null);
  } catch (err) {
    await proxy.close().catch(() => {});
    throw err;
  }
}

/**
 * Opens a read-only inspection fork of `clusterOrId` at `at` (e.g. `"5.5s"`)
 * and connects Playwright directly to the in-VM Chromium on `node`.
 */
export async function openPlaywrightAt<
  TBrowser extends PlaywrightBrowserLike = PlaywrightBrowserLike,
>(
  clusterId: string,
  node: string,
  opts: ConnectPlaywrightOptions &
    Omit<ClusterInspectionOptions, "at"> & {
      at?: Duration;
    } = {},
): Promise<PlaywrightSession<TBrowser>> {
  const { port, timeoutMs, chromium, ...inspectOpts } = opts;
  const insp = await inspect(clusterId, inspectOpts);
  try {
    const session = await connectPlaywright<TBrowser>(insp, node, {
      port,
      timeoutMs,
      chromium,
    });
    return new PlaywrightSession<TBrowser>(session.browser, session.proxy, insp);
  } catch (err) {
    await insp.close().catch(() => {});
    throw err;
  }
}
