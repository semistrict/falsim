import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { afterEach, describe, expect, test } from "vite-plus/test";
import { formatCacheExplanation } from "../dist/index.js";
import { falsimComposePlugin } from "../dist/vite.js";
import {
  connectPlaywright,
  PlaywrightSession,
  resolvePlaywrightChromium,
} from "../dist/playwright.js";
import {
  createFalsimTest,
  leafBranches,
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

    // Epoch 0 must not collide with the default UTC-day epoch (#8565).
    const epochDefault = resolveSnapshotCacheSpec(def, setupChain, { dir: cacheDir }, false);
    const epochZero = resolveSnapshotCacheSpec(
      { ...def, epoch: 0 },
      setupChain,
      { dir: cacheDir },
      false,
    );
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
      const k1 = resolveSnapshotCacheSpec(composeDef, [], { dir: cacheDir }, false);
      process.env.APP_TAG = "3.21";
      const k2 = resolveSnapshotCacheSpec(composeDef, [], { dir: cacheDir }, false);
      expect(k1?.key).not.toBe(k2?.key);

      process.env.COMPOSE_PROFILES = "b";
      const k3 = resolveSnapshotCacheSpec(composeDef, [], { dir: cacheDir }, false);
      expect(k2?.key).not.toBe(k3?.key);

      fs.writeFileSync(path.join(composeDir, "app.env"), "FOO=2\n", "utf8");
      const k4 = resolveSnapshotCacheSpec(composeDef, [], { dir: cacheDir }, false);
      expect(k3?.key).not.toBe(k4?.key);

      // Bare host environment passthrough (`environment: [HOST_MODE]`) invalidates cache (#8613).
      process.env.HOST_MODE = "new";
      const k5 = resolveSnapshotCacheSpec(composeDef, [], { dir: cacheDir }, false);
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

  test("resolveSnapshotCacheSpec readSetValidated skips :ro directory bind mount contents and leafBranches flattens nested forks", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-rodir-cache-"));
    tempDirs.push(dir);
    const testsDir = path.join(dir, "tests");
    fs.mkdirSync(testsDir, { recursive: true });
    const specFile = path.join(testsDir, "a.spec.ts");
    fs.writeFileSync(specFile, "export const v = 1;\n");
    const composePath = path.join(dir, "compose.yaml");
    fs.writeFileSync(
      composePath,
      "services:\n  driver:\n    image: node:22-alpine\n    volumes:\n      - ./tests:/build/tests:ro\n",
    );
    const cacheDir = path.join(dir, "cache");
    const def = { compose: composePath } as never;

    const strict1 = resolveSnapshotCacheSpec(def, [], { dir: cacheDir }, false);
    const readSet1 = resolveSnapshotCacheSpec(def, [], { dir: cacheDir }, false, {
      readSetValidated: true,
    });
    fs.writeFileSync(specFile, "export const v = 2;\n");
    const strict2 = resolveSnapshotCacheSpec(def, [], { dir: cacheDir }, false);
    const readSet2 = resolveSnapshotCacheSpec(def, [], { dir: cacheDir }, false, {
      readSetValidated: true,
    });
    expect(strict1?.key).not.toBe(strict2?.key);
    expect(readSet1?.key).toBe(readSet2?.key);

    // `FALSIM_OCI_ROOTFS` isolates EROFS vs virtiofs cache keys, and under
    // virtiofs + `readSetValidated: true`, `build:` Dockerfile context edits
    // keep the outer stage key stable so `RootfsReadSet` can decide soundness.
    const buildDir = path.join(dir, "img");
    fs.mkdirSync(buildDir, { recursive: true });
    const dfPath = path.join(buildDir, "Dockerfile");
    fs.writeFileSync(dfPath, "FROM alpine:3.21\nRUN echo v1 > /tag\n");
    const buildCompose = path.join(dir, "build.compose.yaml");
    fs.writeFileSync(buildCompose, "services:\n  app:\n    build: ./img\n");
    const buildDef = { compose: buildCompose } as never;
    const prevOciRootfs = process.env.FALSIM_OCI_ROOTFS;
    try {
      delete process.env.FALSIM_OCI_ROOTFS;
      const vfs1 = resolveSnapshotCacheSpec(buildDef, [], { dir: cacheDir }, false, {
        readSetValidated: true,
      });
      process.env.FALSIM_OCI_ROOTFS = "erofs";
      const erofs1 = resolveSnapshotCacheSpec(buildDef, [], { dir: cacheDir }, false, {
        readSetValidated: true,
      });
      expect(vfs1?.key).not.toBe(erofs1?.key);

      fs.writeFileSync(dfPath, "FROM alpine:3.21\nRUN echo v2 > /tag\n");
      delete process.env.FALSIM_OCI_ROOTFS;
      const vfs2 = resolveSnapshotCacheSpec(buildDef, [], { dir: cacheDir }, false, {
        readSetValidated: true,
      });
      process.env.FALSIM_OCI_ROOTFS = "erofs";
      const erofs2 = resolveSnapshotCacheSpec(buildDef, [], { dir: cacheDir }, false, {
        readSetValidated: true,
      });
      expect(vfs1?.key).toBe(vfs2?.key);
      expect(erofs1?.key).not.toBe(erofs2?.key);
    } finally {
      if (prevOciRootfs === undefined) delete process.env.FALSIM_OCI_ROOTFS;
      else process.env.FALSIM_OCI_ROOTFS = prevOciRootfs;
    }

    // Non-fork `ready()` snapshots MUST also hash explicit `x-falsim.mounts`
    // and programmatic `node.mounts` / `services[s].mounts` contents (#8644).
    const xFalsimCompose = path.join(dir, "x-falsim.compose.yaml");
    fs.writeFileSync(
      xFalsimCompose,
      "services:\n  driver:\n    image: node:22-alpine\n    x-falsim:\n      mounts:\n        - source: ./tests\n          target: /build/tests\n",
    );
    const xf1 = resolveSnapshotCacheSpec(
      { compose: xFalsimCompose } as never,
      [],
      { dir: cacheDir },
      false,
    );
    const progDef = {
      name: "prog-mounts",
      image: "node:22-alpine",
      command: ["/bin/true"],
      mounts: [{ source: testsDir, target: "/build/tests" }],
    } as never;
    const prog1 = resolveSnapshotCacheSpec(progDef, [], { dir: cacheDir }, false);
    fs.writeFileSync(specFile, "export const v = 3;\n");
    const xf2 = resolveSnapshotCacheSpec(
      { compose: xFalsimCompose } as never,
      [],
      { dir: cacheDir },
      false,
    );
    const prog2 = resolveSnapshotCacheSpec(progDef, [], { dir: cacheDir }, false);
    expect(xf1?.key).not.toBe(xf2?.key);
    expect(prog1?.key).not.toBe(prog2?.key);

    const leaves = leafBranches({
      verdict: "passed",
      cache_hit: true,
      cache_stage: "umami-logged-in",
      total_leaves: 2,
      passed_leaves: 2,
      failed_leaves: 0,
      wall_ms: 10,
      branches: [
        {
          index: 0,
          depth: 1,
          branch: "stage2",
          verdict: "passed",
          cluster_ns: 1,
          wall_ms: 5,
          children: [
            { index: 0, depth: 2, branch: "t1", verdict: "passed", cluster_ns: 2, wall_ms: 2 },
            { index: 1, depth: 2, branch: "t2", verdict: "passed", cluster_ns: 3, wall_ms: 3 },
          ],
        },
      ],
    });
    expect(leaves.map((l) => l.branch)).toEqual(["t1", "t2"]);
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

  test("formatCacheExplanation renders stage, leaf counts, and exact miss locations", () => {
    const text = formatCacheExplanation({
      verdict: "passed",
      cache_hit: true,
      cache_stage: "specs",
      total_leaves: 5,
      passed_leaves: 5,
      failed_leaves: 0,
      cached_leaves: 4,
      executed_leaves: 1,
      cache_misses: [
        {
          scope: "leaf: tests/websites.spec.ts",
          node: "browser",
          path: "/build/tests/websites.spec.ts",
          op: "file",
          detail: "file content hash changed",
        },
      ],
      wall_ms: 2100,
      branches: [],
    });
    expect(text).toContain("cache: hit=true stage=specs leaves=5 (cached=4, executed=1)");
    expect(text).toContain(
      "miss leaf: tests/websites.spec.ts: [browser:/build/tests/websites.spec.ts op=file] file content hash changed",
    );
  });
});
