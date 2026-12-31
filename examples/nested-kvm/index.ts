/**
 * Boot an unmodified stock ARM64 Linux kernel inside `/dev/kvm` on Apple
 * Silicon HVF (nested KVM determinism, mid-L2 snapshot/restore, and full
 * `replay(machine="every")`).
 *
 * Run with:
 *   FALSIM_KERNEL=target/arm64-guest/Image-nested \
 *   FALSIM_INITRD=target/arm64-guest/initrd \
 *   npx falsim run examples/nested-kvm/index.ts
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { Cluster, defineWorkload } from "falsim";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const DEFAULT_IMAGE = path.join(REPO_ROOT, "target", "arm64-erofs", "nested-l2.erofs");
const DEFAULT_BIN = path.join(REPO_ROOT, "target", "release", "falsim");

export default defineWorkload({
  async run() {
    await using sim = new Cluster({
      name: "nested-kvm-hvf-demo",
      seed: 42,
      epoch: 1700000000,
      keyframes: true,
      falsimBin: process.env.FALSIM_BIN || (fs.existsSync(DEFAULT_BIN) ? DEFAULT_BIN : undefined),
    });
    const node = sim.addNode(
      "n1",
      ["/usr/local/bin/l2_vmm", "/opt/l2/Image", "/opt/l2/initrd.cpio", "128"],
      {
        role: "driver",
        root: process.env.FALSIM_NESTED_IMAGE || DEFAULT_IMAGE,
        memMib: 512,
        nestedKvm: true,
      },
    );
    await sim.start();
    const t0 = performance.now();
    await sim.advance("600ms");
    const snap = await sim.snapshot("mid-l2-boot");

    await node.waitExit({ timeout: "30s" });
    const out1 = await node.logs();
    const wallS = (performance.now() - t0) / 1000;

    await snap.restore();
    await node.waitExit({ timeout: "30s" });
    const out2 = await node.logs();

    assert.ok(
      out1.some((line) => line.includes("L2_DONE_OK")),
      out1.slice(-10).join("\n"),
    );
    assert.deepEqual(out1, out2, "mid-L2 snapshot/restore output mismatch");

    const run = await sim.finish({ verdict: "passed" });
    const replay = await sim.replay({ machine: "every" });
    assert.equal(replay.identical, true);

    console.log(
      JSON.stringify(
        {
          id: run.id,
          trace_hash: run.trace_hash,
          wall_s: Number(wallS.toFixed(2)),
          snapshot_restore_identical: true,
          replay_identical: replay.identical,
          keyframes_compared: replay.keyframes_compared,
          l2_tail: out1.slice(-6),
        },
        null,
        2,
      ),
    );
  },
});
