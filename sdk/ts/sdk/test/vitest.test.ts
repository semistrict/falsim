import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { afterEach, describe, expect, test } from "vite-plus/test";
import { falsimComposePlugin } from "../dist/vite.js";
import {
  connectPlaywright,
  PlaywrightSession,
  resolvePlaywrightChromium,
} from "../dist/playwright.js";
import {
  createFalsimTest,
  registerFalsimMatchers,
  resolveFastCheck,
  resolveSnapshotCacheSpec,
  resolveVerifyReplayMode,
  resolveVitestBaseTest,
} from "../dist/vitest.js";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("falsim/vite compose plugin", () => {
  test("compiles .yaml Compose files into virtual ComposeFile modules and watches them", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-vite-"));
    tempDirs.push(dir);
    const composePath = path.join(dir, "compose.yaml");
    fs.writeFileSync(
      composePath,
      "services:\n  db:\n    image: postgres:18-alpine\n  app:\n    image: node:22-alpine\n",
    );

    const plugin = falsimComposePlugin();
    const watched: string[] = [];
    const loaded = plugin.load.call({ addWatchFile: (id) => watched.push(id) }, composePath);

    expect(loaded).not.toBeNull();
    expect(watched).toEqual([composePath]);
    expect(loaded?.code).toContain(`export const path = ${JSON.stringify(composePath)};`);
    expect(loaded?.code).toContain('export const services = Object.freeze(["db","app"]);');
    expect(loaded?.code).toContain('Symbol.for("falsim.compose")');

    // Non-YAML files are ignored.
    expect(plugin.load.call({}, path.join(dir, "index.ts"))).toBeNull();
  });
});

describe("falsim/vitest helpers", () => {
  test("resolveVitestBaseTest locates the active Vitest test runner automatically", () => {
    const resolved = resolveVitestBaseTest();
    expect(typeof resolved).toBe("function");
    expect(typeof resolved.extend).toBe("function");
  });

  test("resolveVerifyReplayMode respects explicit values and FALSIM_VERIFY_REPLAY", () => {
    const prev = process.env.FALSIM_VERIFY_REPLAY;
    try {
      delete process.env.FALSIM_VERIFY_REPLAY;
      expect(resolveVerifyReplayMode()).toBe(false);
      expect(resolveVerifyReplayMode("every")).toBe("every");
      expect(resolveVerifyReplayMode("none")).toBe("none");

      process.env.FALSIM_VERIFY_REPLAY = "every";
      expect(resolveVerifyReplayMode()).toBe("every");
      expect(resolveVerifyReplayMode(false)).toBe(false);

      process.env.FALSIM_VERIFY_REPLAY = "none";
      expect(resolveVerifyReplayMode()).toBe("none");
    } finally {
      if (prev === undefined) delete process.env.FALSIM_VERIFY_REPLAY;
      else process.env.FALSIM_VERIFY_REPLAY = prev;
    }
  });

  test("createFalsimTest attaches .snapshot() and .explore() onto the extended Vitest API", () => {
    const falsimTest = createFalsimTest({
      baseTest: test as never,
      name: "unit-check",
      image: "alpine:3.21",
      command: ["true"],
    });
    expect(typeof falsimTest).toBe("function");
    expect(typeof falsimTest.snapshot).toBe("function");
    expect(typeof falsimTest.explore).toBe("function");

    const derived = falsimTest.snapshot("warm", async () => {});
    expect(typeof derived).toBe("function");
    expect(typeof derived.snapshot).toBe("function");
    expect(typeof derived.prop).toBe("function");
    expect(typeof derived.explore).toBe("function");
  });

  test("falsim/playwright connectPlaywright manages CDP browser + LocalTcpProxy lifecycle", async () => {
    let proxyClosed = false;
    let browserClosed = false;
    let connectedEndpoint = "";

    const fakeProxy = {
      url: "http://127.0.0.1:49222",
      async close() {
        proxyClosed = true;
      },
    };
    const fakeInspection = {
      async openLocalProxy(node: string, port: number) {
        expect(node).toBe("desktop");
        expect(port).toBe(9222);
        return fakeProxy;
      },
    };
    const fakePage = {
      url: () => "http://app:3000/dashboard",
      title: async () => "Umami",
      evaluate: async () => "ok",
      screenshot: async () => Buffer.alloc(0),
      close: async () => {},
    } as unknown as Page;
    const fakeContext = {
      pages: () => [fakePage],
      newPage: async () => fakePage,
      close: async () => {},
    } as unknown as BrowserContext;
    const fakeBrowser = {
      contexts: () => [fakeContext],
      newPage: async () => fakePage,
      close: async () => {
        browserClosed = true;
      },
    } as unknown as Browser;
    const fakeChromium = {
      async connectOverCDP(endpoint: string) {
        connectedEndpoint = endpoint;
        return fakeBrowser;
      },
    };

    const pw = await connectPlaywright(fakeInspection as never, "desktop", {
      port: 9222,
      chromium: fakeChromium,
    });
    expect(pw).toBeInstanceOf(PlaywrightSession);
    expect(connectedEndpoint).toBe("http://127.0.0.1:49222");
    const page: Page = pw.page;
    expect(await page.title()).toBe("Umami");
    expect(pw.pages).toHaveLength(1);

    await pw.close();
    expect(browserClosed).toBe(true);
    expect(proxyClosed).toBe(true);
  });

  test("resolvePlaywrightChromium locates the optional playwright-core peer dependency", () => {
    const chromium = resolvePlaywrightChromium();
    expect(typeof chromium.connectOverCDP).toBe("function");
  });

  test("resolveFastCheck accepts an explicit fast-check module", () => {
    const stub = {
      record: () => ({}),
      asyncProperty: () => ({}),
      assert: async () => {},
    };
    expect(resolveFastCheck(stub)).toBe(stub);
  });

  test("resolveSnapshotCacheSpec is opt-in, deterministic, and invalidates on input edits", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-cache-"));
    tempDirs.push(dir);
    const composePath = path.join(dir, "compose.yaml");
    const appFile = path.join(dir, "app.ts");
    fs.writeFileSync(appFile, "console.log('v1');\n");
    fs.writeFileSync(
      composePath,
      "services:\n  app:\n    image: node:22-alpine\n    volumes:\n      - ./app.ts:/build/app.ts:ro\n",
    );

    const def = { compose: composePath } as never;
    const setupChain = [{ name: "ready", fn: () => {} }];

    // Opt-in by default: disabled when `cache` is omitted or false.
    expect(resolveSnapshotCacheSpec(def, setupChain, undefined, false)).toBeNull();
    expect(resolveSnapshotCacheSpec(def, setupChain, false, false)).toBeNull();

    const cacheDir = path.join(dir, "cache");
    const spec1 = resolveSnapshotCacheSpec(def, setupChain, { dir: cacheDir }, false);
    const spec2 = resolveSnapshotCacheSpec(def, setupChain, { dir: cacheDir }, false);
    expect(spec1).not.toBeNull();
    expect(spec1?.cacheDir).toBe(cacheDir);
    expect(spec1?.key).toBe(spec2?.key);
    expect(spec1?.cachePath.endsWith(".rwcsnap")).toBe(true);

    // Modifying a bind-mounted guest file invalidates the cache key.
    fs.writeFileSync(appFile, "console.log('v2');\n");
    const spec3 = resolveSnapshotCacheSpec(def, setupChain, { dir: cacheDir }, false);
    expect(spec3?.key).not.toBe(spec1?.key);

    // Adding an explicit salt invalidates the cache key.
    const spec4 = resolveSnapshotCacheSpec(def, setupChain, { dir: cacheDir, key: "v2" }, false);
    expect(spec4?.key).not.toBe(spec3?.key);

    // FALSIM_NO_SNAPSHOT_CACHE=1 disables caching even when opted in.
    const prev = process.env.FALSIM_NO_SNAPSHOT_CACHE;
    try {
      process.env.FALSIM_NO_SNAPSHOT_CACHE = "1";
      expect(resolveSnapshotCacheSpec(def, setupChain, { dir: cacheDir }, false)).toBeNull();
    } finally {
      if (prev === undefined) delete process.env.FALSIM_NO_SNAPSHOT_CACHE;
      else process.env.FALSIM_NO_SNAPSHOT_CACHE = prev;
    }
  });

  test("registerFalsimMatchers wires toReplayIdentically and toExitWith", async () => {
    registerFalsimMatchers(expect as never);

    const fakeSim = {
      async replay() {
        return { identical: true };
      },
    };
    const fakeNode = {
      name: "n1",
      async waitExit() {
        return { exited: true, exit_code: 0 };
      },
    };

    await (
      expect(fakeSim) as unknown as { toReplayIdentically: () => Promise<void> }
    ).toReplayIdentically();
    await (
      expect(fakeNode) as unknown as { toExitWith: (code: number) => Promise<void> }
    ).toExitWith(0);
  });
});
