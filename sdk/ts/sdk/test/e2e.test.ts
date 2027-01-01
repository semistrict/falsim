import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, test } from "node:test";

import { workloadToClusterOptions } from "../dist/workload.js";
import { counter, defineEbpf, fentry, fexit, probe, probeMax, stateSet } from "../dist/ebpf.js";
import {
  Cluster,
  configureClusterFromWorkload,
  defineWorkload,
  executeWorkload,
  findFalsimBin,
} from "../dist/index.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "..", "..", "..", "..");
const GUEST_DIST_DIR = path.join(REPO_ROOT, "sdk", "ts", "guest", "dist");
const GUEST_SCRIPT = path.join(THIS_DIR, "fixtures", "tsGuest.mjs");
const FORK_DRIVER_SCRIPT = path.join(THIS_DIR, "fixtures", "forkDriver.mjs");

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
    "verifies one representative of duplicate exploration failures only when recorded",
    { skip: !liveEnv || process.env.FALSIM_RUN_TS_E2E !== "1" },
    async () => {
      assert.ok(liveEnv);
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-verify-"));
      try {
        const entryPoint = path.join(tmp, "verify.test.ts");
        fs.writeFileSync(entryPoint, "");
        await using cluster = new Cluster({
          entryPoint,
          name: "verify",
          falsimBin: liveEnv.bin,
          memMib: 128,
          cores: 1,
        });
        cluster.addNode("driver", ["/bin/sh", "-c", "exit 7"], { role: "driver" });
        const options = { warmMs: 0, branches: 2, jobs: 1, all: true };
        const skippedPath = path.join(tmp, "skipped.json");
        const recordedPath = path.join(tmp, "recorded.json");
        const skipped = await cluster.explore({ ...options, reportOut: skippedPath });
        assert.equal(skipped.failure_groups?.[0].verification?.status, "unverified");
        assert.equal(skipped.recorded_run_id, null);
        const report = await cluster.explore({
          ...options,
          recordFailure: true,
          reportOut: recordedPath,
        });
        assert.equal(report.verdict, "failed");
        assert.equal(report.failure_groups?.length, 1);
        const group = report.failure_groups[0];
        assert.equal(group.count, 2);
        assert.ok(group.recorded_run_id);
        assert.equal(group.verification?.status, "verified");
        assert.ok(group.verification.keyframes_compared > 0);
        const merged = await cluster.mergeReports([skippedPath, recordedPath]);
        assert.equal(merged.failure_groups?.[0].recorded_run_id, group.recorded_run_id);
        assert.deepEqual(merged.failure_groups?.[0].verification, group.verification);
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    },
  );
  test(
    "enforces recovery after a signal-triggered fault",
    { skip: !liveEnv || process.env.FALSIM_RUN_TS_E2E !== "1" },
    async () => {
      assert.ok(liveEnv);
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-recovery-"));
      try {
        const entryPoint = path.join(tmp, "recovery.test.ts");
        fs.writeFileSync(entryPoint, "");
        await using cluster = new Cluster({
          entryPoint,
          name: "recovery",
          falsimBin: liveEnv.bin,
          maxVirtual: "15s",
          faults: [
            { kind: "recover", at_ms: 3000 },
            { kind: "pause", node: "peer", at_ms: 1, after_signal: "written" },
          ],
        });
        cluster.addNode("peer", ["/falsim/tools/bin/sleep", "30"], { role: "service" });
        cluster.addNode("driver", ["node", "/build/recovery.mjs"], {
          role: "driver",
          memMib: 256,
          image: "node:22-alpine",
          files: collectGuestSdkFiles({
            "/build/recovery.mjs": fs.readFileSync(
              path.join(THIS_DIR, "fixtures", "recovery.mjs"),
              "utf8",
            ),
          }),
        });
        const report = await cluster.runForkTree();
        assert.equal(report.verdict, "passed", JSON.stringify(report));
        assert.equal(
          (await cluster.replay({ cluster: report.root_cluster_id!, machine: "every" })).identical,
          true,
        );
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    },
  );
  test(
    "runs Node.js guest using falsim/guest (/dev/falsim, /dev/falsim-cov, http://falsim) with filesystem inspection and replay",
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
      // Keep recordings in the temporary project so repeat runs resolve the same ID unambiguously.
      const cwd = process.cwd();
      try {
        process.chdir(tmpDir);
        const entryPoint = path.join(tmpDir, "dispatch.test.ts");
        fs.writeFileSync(entryPoint, "");
        const wl = defineWorkload({
          entryPoint,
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

          async afterRun(run) {
            await using sim = new Cluster({ entryPoint, falsimBin: liveEnv.bin });
            assert.equal(run.verdict, "passed", JSON.stringify(run));
            const { step } = run.reports![0] as { step: number };
            const cluster = run.root_cluster_id!;
            assert.equal((await sim.probes(cluster))["ts-boot-ok"], 3);
            assert.equal(Object.keys(await sim.buggifySites(cluster)).length, 16);
            // Use the guest's recorded step before the VM shut down.
            const guestPath = "/tmp/ts-guest.txt";
            const expected = "hello-from-ts-sdk-e2e";
            assert.equal(
              (await sim.cat("ts-sdk-e2e", guestPath, { cluster, step })).trim(),
              expected,
            );
            const copied = path.join(tmpDir, "guest-copy.txt");
            const copyRes = await sim.catToFile("ts-sdk-e2e", guestPath, copied, { cluster, step });
            assert.equal(copyRes.found, true);
            assert.equal(fs.readFileSync(copied, "utf8").trim(), expected);
            const replay = await sim.replay({ cluster, machine: "every" });
            assert.equal(replay.identical, true);
          },
        });

        await executeWorkload(wl, "run");
      } finally {
        process.chdir(cwd);
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    },
  );

  test(
    "lets a service control the network and fork with nested replay and cache reuse",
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
      const cwd = process.cwd();
      try {
        process.chdir(suite);
        const makeCluster = () => {
          const cluster = new Cluster({
            entryPoint,
            name: "ts-guest-control-fork",
            stopWhen: "all",
            falsimBin: liveEnv.bin,
            maxVirtual: "30s",
            memMib: 256,
            seed: 77,
            schedule: 1,
            keyframes: true,
          });
          cluster.addNode("driver", ["/falsim/tools/bin/sleep", "1"], { role: "driver" });
          cluster.addNode("svc", ["node", "/build/forkDriver.mjs"], {
            role: "service",
            image: "node:22-alpine",
            files: collectGuestSdkFiles({
              "/build/forkDriver.mjs": fs.readFileSync(FORK_DRIVER_SCRIPT, "utf8"),
            }),
          });
          return cluster;
        };

        // 1. Cold run: boots the cluster, runs nested forks, caches snapshot.
        const cold = makeCluster();
        let leafClusterId: string | null = null;
        try {
          const report = await cold.runForkTree<string>({
            cacheKey: "nested-e2e-v1",
            keyframes: true,
          });
          assert.equal(report.verdict, "passed", JSON.stringify(report));
          assert.equal(report.cache_hit, false);
          assert.equal(report.total_leaves, 3);
          assert.equal(report.passed_leaves, 3);
          assert.equal(report.failed_leaves, 0);

          const outerA = report.branches.find((b) => b.branch === "outer-a");
          assert.ok(outerA && outerA.children && outerA.children.length === 2);
          assert.deepEqual(outerA.children[0].reports, [{ path: "outer-a/inner-1", depth: 2 }]);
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
        process.chdir(cwd);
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
      });

      // Live eBPF maps exist only while the VM is open.
      await using sim = new Cluster(workloadToClusterOptions(wl.definition!));
      const { primaryNode: node } = await configureClusterFromWorkload(sim, wl.definition!);
      await sim.start();
      const exitRes = await node.waitExit({ timeout: "15s" });
      assert.equal(exitRes.exit_code, 0);

      const probes = await sim.probes();
      assert.equal(probes.ts_ebpf_fentry_sync, 3);
      assert.equal(probes.ts_ebpf_fexit_sync, 3);

      const cov = await node.coverage();
      const maxProbes = cov.max_probes as Record<string, number> | undefined;
      assert.equal(maxProbes?.ts_ebpf_fentry_sync_max, 3);

      const run = await sim.finish();
      assert.equal(run.verdict, "passed");

      const replay = await sim.replay({ machine: "every" });
      assert.equal(replay.identical, true);
    },
  );
});
