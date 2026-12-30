import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, test } from "node:test";

import { counter, defineEbpf, fentry, fexit, probe, probeMax, stateSet } from "../dist/ebpf.js";
import { Cluster, defineWorkload, executeWorkload, findFalsimBin } from "../dist/index.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "..", "..", "..", "..");
const GUEST_DIST_DIR = path.join(REPO_ROOT, "sdk", "ts", "guest", "dist");
const GUEST_SCRIPT = path.join(THIS_DIR, "fixtures", "tsGuest.mjs");
const FORK_DRIVER_SCRIPT = path.join(THIS_DIR, "fixtures", "forkDriver.mjs");
const UNPRIV_SERVICE_SCRIPT = path.join(THIS_DIR, "fixtures", "unprivService.mjs");

function findLiveFalsimEnv(): {
  bin: string;
  kernel?: string;
  initrd?: string;
} | null {
  const bin = findFalsimBin();
  if (!bin || (bin === "falsim" && !process.env.FALSIM_BIN)) {
    return null;
  }
  const cacheDir =
    process.platform === "darwin"
      ? path.join(os.homedir(), "Library", "Caches", "falsim")
      : path.join(os.homedir(), ".cache", "falsim");
  const platformKey = `${process.platform}-${process.arch}`;
  const version = fs.readFileSync(path.join(REPO_ROOT, "VERSION"), "utf8").trim();
  const shareDir = path.join(cacheDir, "releases", `v${version}`, platformKey, "share", "falsim");
  const kernelName = process.arch === "arm64" ? "Image" : "vmlinux";
  const kernel =
    process.env.FALSIM_KERNEL ??
    (fs.existsSync(path.join(shareDir, kernelName)) ? path.join(shareDir, kernelName) : undefined);
  const initrd =
    process.env.FALSIM_INITRD ??
    (fs.existsSync(path.join(shareDir, "initrd")) ? path.join(shareDir, "initrd") : undefined);
  if (!kernel || !initrd) {
    return null;
  }
  return { bin, kernel, initrd };
}

function collectGuestSdkFiles(extraFiles: Record<string, string> = {}): Record<string, string> {
  const files: Record<string, string> = {
    "/build/package.json": JSON.stringify({ type: "module" }),
    "/build/tsGuest.mjs": fs.readFileSync(GUEST_SCRIPT, "utf8"),
    ...extraFiles,
  };
  for (const name of fs.readdirSync(GUEST_DIST_DIR)) {
    if (name.endsWith(".js")) {
      files[`/build/guest/${name}`] = fs.readFileSync(path.join(GUEST_DIST_DIR, name), "utf8");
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
        const entryPoint = path.join(tmpDir, "dispatch.test.ts");
        fs.writeFileSync(entryPoint, "");
        const snapshotCacheKey = "dispatch-v1";
        let cachedId: string | undefined;
        const wl = defineWorkload({
          entryPoint,
          autoStart: false,
          name: "ts-sdk-e2e",
          falsimBin: liveEnv.bin,
          maxVirtual: "30s",
          memMib: 256,
          seed: 123,
          schedule: 1,
          buggify: true,
          keyframes: true,
          image: "node:22-alpine",
          command: ["node", "/build/tsGuest.mjs"],
          files: collectGuestSdkFiles(),

          async run({ sim, node }) {
            const status = await sim.start({ snapshotCacheKey });
            assert.equal(sim.node().name, node.name);
            assert.equal(status.cache_hit, cachedId !== undefined);
            if (cachedId) {
              assert.equal(status.tree_snapshot_id, cachedId);
              await node.release("dispatch", { branch: "cached", count: 3 });
              const done = await node.waitSignal("guest-done", { timeout: "10s" });
              assert.deepEqual(done?.json<{ cmd: unknown }>().cmd, { branch: "cached", count: 3 });
              assert.equal((await node.waitExit({ timeout: "10s" })).exit_code, 0);
              assert.equal((await sim.finish()).verdict, "passed");
              assert.equal((await sim.replay({ machine: "every" })).identical, true);
              return;
            }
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
            const snap = await sim.snapshot("at-dispatch", { cacheKey: snapshotCacheKey });
            cachedId = (await snap.persist()).treeSnapshotId;
            assert.ok(cachedId);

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
        await executeWorkload(wl, "run");
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    },
  );

  test(
    "enforces role=driver on /sim/* & /fork, supports nested sim.fork + disk cache hit, and replays identically",
    { skip: !liveEnv || process.env.FALSIM_RUN_TS_E2E !== "1" },
    async () => {
      assert.ok(liveEnv);
      if (liveEnv.kernel && !process.env.FALSIM_KERNEL) {
        process.env.FALSIM_KERNEL = liveEnv.kernel;
      }
      if (liveEnv.initrd && !process.env.FALSIM_INITRD) {
        process.env.FALSIM_INITRD = liveEnv.initrd;
      }
      const suite = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-fork-suite-"));
      const entryPoint = path.join(suite, "fork.test.ts");
      fs.writeFileSync(entryPoint, "");
      try {
        const makeCluster = () => {
          const cluster = new Cluster({
            entryPoint,
            name: "ts-guest-control-fork",
            falsimBin: liveEnv.bin,
            maxVirtual: "30s",
            memMib: 256,
            seed: 77,
            schedule: 1,
            keyframes: true,
          });
          cluster.addNode("svc", ["node", "/build/unprivService.mjs"], {
            role: "service",
            image: "node:22-alpine",
            files: collectGuestSdkFiles({
              "/build/unprivService.mjs": fs.readFileSync(UNPRIV_SERVICE_SCRIPT, "utf8"),
            }),
          });
          cluster.addNode("driver", ["node", "/build/forkDriver.mjs"], {
            role: "driver",
            image: "node:22-alpine",
            files: collectGuestSdkFiles({
              "/build/forkDriver.mjs": fs.readFileSync(FORK_DRIVER_SCRIPT, "utf8"),
            }),
          });
          return cluster;
        };

        // 1. Cold run: boots root cluster, verifies 403 on service, runs nested forks, caches snapshot.
        const cold = makeCluster();
        let leafClusterId: string | null = null;
        try {
          const report = await cold.runForkTree<string>({
            cacheKey: "nested-e2e-v1",
            keyframes: true,
          });
          assert.equal(report.verdict, "passed");
          assert.equal(report.cache_hit, false);
          assert.equal(report.total_leaves, 3);
          assert.equal(report.passed_leaves, 3);
          assert.equal(report.failed_leaves, 0);

          const outerA = report.branches.find((b) => b.branch === "outer-a");
          assert.ok(outerA && outerA.children && outerA.children.length === 2);
          leafClusterId = outerA.children[0].cluster_id ?? null;
          assert.ok(leafClusterId, "expected recorded cluster_id on nested leaf");

          // Verify deterministic replay(machine="every") on the nested forked leaf that ran sim.network.partition/heal!
          const rep = await cold.replay({ cluster: leafClusterId, machine: "every" });
          assert.equal(rep.identical, true);
        } finally {
          await cold.close();
        }

        // 2. Warm cached run: skips root boot completely (`cache_hit === true`).
        const warm = makeCluster();
        try {
          const report2 = await warm.runForkTree<string>({
            cacheKey: "nested-e2e-v1",
            keyframes: true,
          });
          assert.equal(report2.verdict, "passed");
          assert.equal(report2.cache_hit, true);
          assert.equal(report2.total_leaves, 3);
          assert.equal(report2.passed_leaves, 3);
        } finally {
          await warm.close();
        }
      } finally {
        fs.rmSync(suite, { recursive: true, force: true });
      }
    },
  );

  test(
    "attaches declarative ebpf.program hooks via defineWorkload and replays identically",
    { skip: !liveEnv || process.env.FALSIM_RUN_TS_E2E !== "1" },
    async () => {
      assert.ok(liveEnv);
      if (liveEnv.kernel && !process.env.FALSIM_KERNEL) {
        process.env.FALSIM_KERNEL = liveEnv.kernel;
      }
      if (liveEnv.initrd && !process.env.FALSIM_INITRD) {
        process.env.FALSIM_INITRD = liveEnv.initrd;
      }

      const wl = defineWorkload({
        name: "ts-ebpf-e2e",
        falsimBin: liveEnv.bin,
        maxVirtual: "20s",
        memMib: 256,
        seed: 42,
        keyframes: true,
        command: [
          "/bin/sh",
          "-c",
          "/falsim/tools/bin/sync; /falsim/tools/bin/sync; /falsim/tools/bin/sync",
        ],
        ebpf: [
          defineEbpf(
            {
              name: "ts-fentry-ebpf",
              counters: { syncCount: counter() },
            },
            ({ counters }) => [
              fentry("ksys_sync").do(
                counters.syncCount.inc(),
                probe("ts_ebpf_fentry_sync"),
                probeMax("ts_ebpf_fentry_sync_max", counters.syncCount),
              ),
            ],
          ),
          defineEbpf({
            name: "ts-fexit-ebpf",
            hooks: [fexit("ksys_sync").do(probe("ts_ebpf_fexit_sync"), stateSet(25, 99))],
          }),
        ],

        async run({ sim, node }) {
          const exitRes = await node.waitExit({ timeout: "15s" });
          assert.equal(exitRes.exit_code, 0);

          const probes = await sim.probes();
          assert.equal(probes.ts_ebpf_fentry_sync, 3);
          assert.equal(probes.ts_ebpf_fexit_sync, 3);

          const cov = await node.coverage();
          const maxProbes = cov.max_probes as Record<string, number> | undefined;
          assert.equal(maxProbes?.ts_ebpf_fentry_sync_max, 3);

          const run = await sim.finish({ verdict: "passed" });
          assert.equal(run.verdict, "passed");

          const replay = await sim.replay({ machine: "every" });
          assert.equal(replay.identical, true);
        },
      });

      await executeWorkload(wl, "run");
    },
  );
});
