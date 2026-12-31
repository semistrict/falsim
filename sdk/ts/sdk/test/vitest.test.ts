import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { afterEach, describe, expect, test, vi } from "vite-plus/test";
import { AsyncGrpcClient } from "../dist/grpcClient.js";
import { Cluster, type SnapshotHandle } from "../dist/index.js";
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
  runFalsimForkSuite,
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
  test("direct clusters use this test file unless an entry point is specified", () => {
    const file = expect.getState().testPath;
    expect(file).toBeDefined();
    expect(new Cluster({ dedicated: true }).entryPoint).toBe(file);
    const explicit = new Cluster({ dedicated: true, entryPoint: "runner.ts" });
    expect(explicit.entryPoint).toBe(path.join(process.cwd(), "runner.ts"));
  });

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

    const spec1 = resolveSnapshotCacheSpec(def, setupChain, true, false);
    const spec2 = resolveSnapshotCacheSpec(def, setupChain, true, false);
    expect(spec1).not.toBeNull();
    expect(spec1).toEqual({ key: expect.stringMatching(/^[a-f0-9]{24}$/) });
    expect(spec1?.key).toBe(spec2?.key);
    const inputs = { inputs: [dir] };
    const before = resolveSnapshotCacheSpec(def, setupChain, inputs, false);
    fs.mkdirSync(path.join(dir, ".falsim"));
    fs.writeFileSync(path.join(dir, ".falsim", "falsim.sqlite"), "recording");
    expect(resolveSnapshotCacheSpec(def, setupChain, inputs, false)).toEqual(before);
    fs.writeFileSync(path.join(dir, "context.txt"), "changed input");
    expect(resolveSnapshotCacheSpec(def, setupChain, inputs, false)).not.toEqual(before);

    // The server validates observed bind inputs after looking up this key.
    fs.writeFileSync(appFile, "console.log('v2');\n");
    const spec3 = resolveSnapshotCacheSpec(def, setupChain, true, false);
    expect(spec3?.key).toBe(spec1?.key);

    // Adding an explicit salt invalidates the cache key.
    const spec4 = resolveSnapshotCacheSpec(def, setupChain, { key: "v2" }, false);
    expect(spec4?.key).not.toBe(spec3?.key);

    // FALSIM_NO_SNAPSHOT_CACHE=1 disables caching even when opted in.
    const prev = process.env.FALSIM_NO_SNAPSHOT_CACHE;
    try {
      process.env.FALSIM_NO_SNAPSHOT_CACHE = "1";
      expect(resolveSnapshotCacheSpec(def, setupChain, true, false)).toBeNull();
    } finally {
      if (prev === undefined) delete process.env.FALSIM_NO_SNAPSHOT_CACHE;
      else process.env.FALSIM_NO_SNAPSHOT_CACHE = prev;
    }

    // Epoch 0 must not collide with the default UTC-day epoch (#8565).
    const epochDefault = resolveSnapshotCacheSpec(def, setupChain, true, false);
    const epochZero = resolveSnapshotCacheSpec({ ...def, epoch: 0 }, setupChain, true, false);
    expect(epochDefault?.key).not.toBe(epochZero?.key);

    // Compose cache invalidates on .env, interpolated env vars, and COMPOSE_PROFILES (#8565).
    const composeDir = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-compose-cache-"));
    const envComposePath = path.join(composeDir, "compose.yaml");
    fs.writeFileSync(
      envComposePath,
      "services:\n  app:\n    image: alpine:${APP_TAG:-3.21}\n    env_file:\n      - app.env\n    environment:\n      - HOST_MODE\n",
      "utf8",
    );
    fs.writeFileSync(path.join(composeDir, "app.env"), "FOO=1\n", "utf8");
    const composeDef = { compose: envComposePath, name: "compose-cache" };
    const prevTag = process.env.APP_TAG;
    const prevProfiles = process.env.COMPOSE_PROFILES;
    const prevHostMode = process.env.HOST_MODE;
    try {
      process.env.APP_TAG = "3.20";
      process.env.COMPOSE_PROFILES = "a";
      process.env.HOST_MODE = "old";
      const k1 = resolveSnapshotCacheSpec(composeDef, [], true, false);
      process.env.APP_TAG = "3.21";
      const k2 = resolveSnapshotCacheSpec(composeDef, [], true, false);
      expect(k1?.key).not.toBe(k2?.key);

      process.env.COMPOSE_PROFILES = "b";
      const k3 = resolveSnapshotCacheSpec(composeDef, [], true, false);
      expect(k2?.key).not.toBe(k3?.key);

      fs.writeFileSync(path.join(composeDir, "app.env"), "FOO=2\n", "utf8");
      const k4 = resolveSnapshotCacheSpec(composeDef, [], true, false);
      expect(k3?.key).not.toBe(k4?.key);

      // Bare host environment passthrough (`environment: [HOST_MODE]`) invalidates cache (#8613).
      process.env.HOST_MODE = "new";
      const k5 = resolveSnapshotCacheSpec(composeDef, [], true, false);
      expect(k4?.key).not.toBe(k5?.key);
    } finally {
      if (prevTag === undefined) delete process.env.APP_TAG;
      else process.env.APP_TAG = prevTag;
      if (prevProfiles === undefined) delete process.env.COMPOSE_PROFILES;
      else process.env.COMPOSE_PROFILES = prevProfiles;
      if (prevHostMode === undefined) delete process.env.HOST_MODE;
      else process.env.HOST_MODE = prevHostMode;
      fs.rmSync(composeDir, { recursive: true, force: true });
    }
  });

  test("file fixtures skip setup on a hit and both cache APIs use the active Vitest file", async () => {
    const ready = vi.fn();
    const calls: Array<[string, Record<string, unknown>]> = [];
    let warm = false;
    const invoke = vi
      .spyOn(AsyncGrpcClient.prototype, "invoke")
      .mockImplementation(async (method, req = {}) => {
        calls.push([method, req]);
        switch (method) {
          case "Start":
            return {
              json: JSON.stringify({ cache_hit: warm, tree_snapshot_id: warm ? "21" : undefined }),
            };
          case "Snapshot":
            return { snapshot: "ready", tree_snapshot_id: warm ? undefined : "21" };
          case "Finish":
            return { json: JSON.stringify({ verdict: "passed" }) };
          case "RunForkTree":
            return { json: JSON.stringify({ verdict: "passed", branches: [] }) };
          default:
            throw new Error(`unexpected request ${method}`);
        }
      });
    type Shared = { snapshot: SnapshotHandle };
    type Fixture = (ctx: object, use: (state: Shared) => Promise<void>) => Promise<void>;
    let fixture!: Fixture;
    const baseTest = {
      extend({ _falsimShared }: { _falsimShared: [Fixture] }) {
        [fixture] = _falsimShared;
        return () => {};
      },
    };
    const def = { name: "api", image: "alpine:3.21", cache: true, verifyReplay: false } as const;
    try {
      createFalsimTest({ ...def, baseTest: baseTest as never, ready });
      const checkRef = async ({ snapshot }: Shared) => {
        expect(await snapshot.persist()).toEqual({
          entryPoint: expect.getState().testPath,
          treeSnapshotId: "21",
        });
      };
      await fixture({}, checkRef);
      warm = true;
      await fixture({}, checkRef);
      expect(ready).toHaveBeenCalledTimes(1);
      const first = JSON.parse(String(calls[0][1].params_json));
      expect(first.entry_point).toBe(expect.getState().testPath);
      expect(first.snapshot_cache_key).toMatch(/^[a-f0-9]{24}$/);
      expect(calls[1]).toEqual([
        "Snapshot",
        { name: "ready", cache_key: first.snapshot_cache_key },
      ]);
      expect(calls[4]).toEqual(["Snapshot", { name: "ready" }]);
      await runFalsimForkSuite(def);
      const [method, req] = calls[6];
      expect(method).toBe("RunForkTree");
      expect(JSON.parse(String(req.start_params_json)).entry_point).toBe(first.entry_point);
      expect(req.cache_key).toMatch(/^[a-f0-9]{24}$/);
      expect(req).not.toHaveProperty("cache_dir");
    } finally {
      invoke.mockRestore();
    }
  });

  test("createFalsimTest rejects isolation=restore combined with verifyReplay", () => {
    expect(() =>
      createFalsimTest({
        name: "bad-combo",
        image: "alpine:3.21",
        command: ["/bin/true"],
        snapshotOnStart: true,
        isolation: "restore",
        verifyReplay: "every",
        baseTest: test,
      }),
    ).toThrow(/isolation="restore" cannot be combined with verifyReplay/);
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
