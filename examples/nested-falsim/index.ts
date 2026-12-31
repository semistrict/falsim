/**
 * Nested Falsim: run Linux ARM64 `falsim` inside a Falsim L1 VM on Apple
 * Silicon HVF, verifying L0 snapshot/restore and outer `replay(machine="every")`.
 *
 * Run with:
 *   FALSIM_KERNEL=target/arm64-guest/Image-nested \
 *   FALSIM_INITRD=target/arm64-guest/initrd \
 *   npx falsim run examples/nested-falsim/index.ts
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { Cluster, defineWorkload, readRelativeFile } from "falsim";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const DEFAULT_IMAGE = path.join(REPO_ROOT, "target", "arm64-erofs", "nested-falsim.erofs");
const DEFAULT_BIN = path.join(REPO_ROOT, "target", "release", "falsim");

export default defineWorkload({
  async run() {
    await using sim = new Cluster({
      name: "nested-falsim-hvf-demo",
      seed: 42,
      epoch: 1700000000,
      keyframes: true,
      falsimBin: process.env.FALSIM_BIN || (fs.existsSync(DEFAULT_BIN) ? DEFAULT_BIN : undefined),
    });
    const node = sim.addNode("n1", ["/bin/sh", "/tmp/run_examples.sh"], {
      role: "driver",
      root: process.env.FALSIM_NESTED_FALSIM_IMAGE || DEFAULT_IMAGE,
      memMib: 1024,
      nestedKvm: true,
      files: {
        "/tmp/run_examples.sh": readRelativeFile(import.meta.url, "./run_examples.sh"),
      },
    });
    await sim.start();
    const t0 = performance.now();
    await sim.advance("800ms");
    const snap = await sim.snapshot("mid-nested-falsim");

    await node.waitExit({ timeout: "120s" });
    const out1 = await node.logs();
    const wallS = (performance.now() - t0) / 1000;

    await snap.restore();
    await node.waitExit({ timeout: "120s" });
    const out2 = await node.logs();

    assert.ok(
      out1.some((line) => line.includes("NESTED_FALSIM_ALL_OK")),
      out1.slice(-40).join("\n"),
    );
    assert.deepEqual(out1, out2, "mid-nested-falsim snapshot/restore output mismatch");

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
          tail: out1.slice(-12),
        },
        null,
        2,
      ),
    );
  },
});
