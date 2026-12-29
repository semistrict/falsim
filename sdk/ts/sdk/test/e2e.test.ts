import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, test } from "node:test";

import { Cluster, defineWorkload, executeWorkload, readRelativeFile } from "../dist/index.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "..", "..", "..", "..");
const GUEST_DIST_DIR = path.join(REPO_ROOT, "sdk", "ts", "guest", "dist");
const GUEST_SCRIPT = path.join(THIS_DIR, "fixtures", "ts_guest.mjs");

function findLiveFalsimEnv(): {
  bin: string;
  kernel?: string;
  initrd?: string;
} | null {
  if (process.env.FALSIM_BIN && fs.existsSync(process.env.FALSIM_BIN)) {
    return {
      bin: process.env.FALSIM_BIN,
      kernel: process.env.FALSIM_KERNEL,
      initrd: process.env.FALSIM_INITRD,
    };
  }
  const cacheDir =
    process.platform === "darwin"
      ? path.join(os.homedir(), "Library", "Caches", "falsim")
      : path.join(os.homedir(), ".cache", "falsim");
  const platformKey = `${process.platform}-${process.arch}`;
  const version = fs.readFileSync(path.join(REPO_ROOT, "VERSION"), "utf8").trim();
  const installDir = path.join(cacheDir, "releases", `v${version}`, platformKey);
  const bin = path.join(installDir, "bin", "falsim");
  if (!fs.existsSync(bin)) {
    return null;
  }
  const shareDir = path.join(installDir, "share", "falsim");
  const kernelName = process.arch === "arm64" ? "Image" : "vmlinux";
  const kernel = path.join(shareDir, kernelName);
  const initrd = path.join(shareDir, "initrd");
  if (!fs.existsSync(kernel) || !fs.existsSync(initrd)) {
    return null;
  }
  return { bin, kernel, initrd };
}

function collectGuestSdkFiles(): Record<string, string> {
  const files: Record<string, string> = {
    "/build/package.json": JSON.stringify({ type: "module" }),
    "/build/ts_guest.mjs": fs.readFileSync(GUEST_SCRIPT, "utf8"),
  };
  for (const name of fs.readdirSync(GUEST_DIST_DIR)) {
    if (name.endsWith(".js")) {
      files[`/build/guest/${name}`] = fs.readFileSync(
        path.join(GUEST_DIST_DIR, name),
        "utf8",
      );
    }
  }
  return files;
}

const liveEnv = process.env.FALSIM_SKIP_E2E === "1" ? null : findLiveFalsimEnv();

describe("live E2E: TypeScript host SDK + TypeScript in-guest SDK", () => {
  test(
    "runs Node.js guest using falsim/guest (/dev/falsim, /dev/falsim-cov, http://falsim) with snapshot branching and replay",
    { skip: !liveEnv || process.env.FALSIM_RUN_TS_E2E !== "1" },
    async () => {
      assert.ok(liveEnv);
      if (liveEnv.kernel && !process.env.FALSIM_KERNEL) {
        process.env.FALSIM_KERNEL = liveEnv.kernel;
      }
      if (liveEnv.initrd && !process.env.FALSIM_INITRD) {
        process.env.FALSIM_INITRD = liveEnv.initrd;
      }
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-ts-e2e-"));
      try {
        const wl = defineWorkload({
          name: "ts-sdk-e2e",
          falsimBin: liveEnv.bin,
          maxVirtual: "30s",
          memMib: 256,
          seed: 123,
          schedule: 1,
          buggify: true,
          keyframes: true,
          image: "node:22-alpine",
          command: ["node", "/build/ts_guest.mjs"],
          files: collectGuestSdkFiles(),

          async run({ sim, node }) {
            const ready = await node.waitSignal("guest-ready", { timeout: "20s" });
            assert.ok(ready, "expected guest-ready signal");
            const payload = ready.json<{
              node: string;
              ip: string;
              buggify: boolean;
              sites: Record<string, boolean>;
            }>();
            assert.equal(payload.node, "ts-sdk-e2e");
            assert.equal(payload.buggify, true);

            // Verify zero-dependency Node.js guest wrote directly into /dev/falsim-cov!
            const probes = await sim.probes();
            assert.equal(probes["ts-boot-ok"], 3);

            const cov = await node.coverage();
            assert.equal((cov.probes as Record<string, number>)["ts-boot-ok"], 3);
            assert.equal(Object.keys(cov.buggify_sites as Record<string, unknown>).length, 16);

            // Verify live filesystem inspection + File-Path Bulk I/O copyToHost.
            assert.equal(
              (await node.fs.readText("/tmp/ts-guest.txt")).trim(),
              "hello-from-ts-sdk-e2e",
            );
            const copied = path.join(tmpDir, "guest-copy.txt");
            const copyRes = await node.fs.copyToHost("/tmp/ts-guest.txt", copied);
            assert.equal(copyRes.found, true);
            assert.equal(fs.readFileSync(copied, "utf8").trim(), "hello-from-ts-sdk-e2e");

            // Park at barrier, snapshot, branch A vs branch B.
            await node.waitBarrier("dispatch", { timeout: "10s" });
            const snap = await sim.snapshot("at-dispatch");

            // Branch A: release with alpha payload.
            await node.release("dispatch", { branch: "alpha", count: 1 });
            const doneA = await node.waitSignal("guest-done", { timeout: "10s" });
            assert.deepEqual(doneA?.json<{ cmd: unknown }>().cmd, {
              branch: "alpha",
              count: 1,
            });
            assert.equal((await sim.probes())["ts-after-barrier"], 1);

            // Restore and run Branch B with BUGGIFY disabled.
            await snap.restore();
            await sim.buggify.disable();
            await node.release("dispatch", { branch: "beta", count: 2 });
            const doneB = await node.waitSignal("guest-done", { timeout: "10s" });
            const doneBJson = doneB!.json<{ cmd: unknown; bugAfterDisable: boolean }>();
            assert.deepEqual(doneBJson.cmd, { branch: "beta", count: 2 });
            assert.equal(doneBJson.bugAfterDisable, false);

            const exitRes = await node.waitExit({ timeout: "10s" });
            assert.equal(exitRes.exit_code, 0);

            const run = await sim.finish({ verdict: "passed" });
            assert.equal(run.verdict, "passed");

            const replay = await sim.replay({ machine: "every" });
            assert.equal(replay.identical, true);
          },
        });

        await executeWorkload(wl, "run");
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    },
  );
});
