/**
 * Single-node crash-consistent paravirtual disk (`falsim-blk` / `/dev/rwd0`)
 * demonstration using the declarative TypeScript workload API.
 *
 * Run with:
 *   npx falsim run examples/cluster/disk_power_loss.ts
 */

import assert from "node:assert/strict";
import { defineNode, defineWorkload, readRelativeFile } from "falsim";

export default defineWorkload({
  name: "disk-power-loss-demo",
  maxVirtual: "30s",
  keyframes: false,
  node: defineNode({
    name: "n1",
    ip: "10.0.0.1",
    role: "driver",
    command: ["/bin/sh", "/build/test_disk.sh"],
    files: {
      "/build/test_disk.sh": readRelativeFile(
        import.meta.url,
        "./disk_power_loss/test_disk.sh",
      ),
    },
    disk: { sizeMib: 16, mount: "/data" },
  }),

  async run({ sim, node }) {
    const sig1 = await node.waitSignal("written", { timeout: "10s" });
    assert.ok(sig1, "timed out waiting for boot 1 write");
    const beforeCrash = await node.disk.stats();

    await node.crash();
    const afterCrash = await node.disk.stats();
    await node.restart();

    const sig2 = await node.waitSignal("recovered", { timeout: "10s" });
    assert.ok(sig2, "timed out waiting for boot 2 recovery");
    const afterRecovery = await node.disk.stats();

    await node.waitExit({ timeout: "5s" });
    const run = await sim.finish({ verdict: "passed" });
    const replay = await sim.replay({ machine: "none" });

    assert.equal(afterCrash?.power_losses, 1);
    assert.ok(Number(beforeCrash?.flushes ?? 0) > 0);
    assert.equal(replay.identical, true);

    const outcome = run.outcome as { wall_ms: number };
    console.log(
      JSON.stringify(
        {
          cluster_id: run.id,
          wall_ms: outcome.wall_ms,
          before_crash: beforeCrash,
          after_crash: afterCrash,
          after_recovery: afterRecovery,
          replay_identical: replay.identical,
        },
        null,
        2,
      ),
    );
  },
});
