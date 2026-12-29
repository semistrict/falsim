/**
 * Demonstrates `http://falsim` virtual coordinator signaling, barriers,
 * partition-immunity, and snapshot branching using Docker Compose + typed
 * codegen (`control_http/compose.falsim.ts`).
 *
 * Run with:
 *   npx falsim run examples/cluster/control_http_demo.ts
 */

import assert from "node:assert/strict";
import { defineWorkload } from "falsim";
import { compose, services, type ServiceName } from "./control_http/compose.falsim.ts";

const ALL_NODES = Object.keys(services) as ServiceName[];

export default defineWorkload({
  compose,

  async run({ sim }) {
    // 1. Wait until all 3 nodes report `ready`.
    const ready = await sim.waitFor.allSignals("ready", ALL_NODES, { timeout: "20s" });
    console.log(`[host] all 3 nodes signaled ready: ${Object.keys(ready).sort().join(", ")}`);

    // 2. Partition n1 from n2/n3 BEFORE the barrier: http://falsim stays reachable.
    await sim.network.partition(["n1"], ["n2", "n3"]);
    await sim.waitFor.allBarriers("dispatch", ALL_NODES, { timeout: "20s" });
    console.log("[host] all 3 nodes blocked at /barrier/dispatch (even while n1 is partitioned)");

    // 3. Snapshot while all 3 nodes are parked inside `/barrier/dispatch`.
    const snap = await sim.snapshot("at-barrier");

    // Branch A: release with structured JSON payload.
    const relA = await sim.release("dispatch", { cmd: "alpha", ops: 10 });
    assert.equal(relA.released, 3);
    const doneA = await sim.waitFor.allSignals("done", ALL_NODES, { timeout: "20s" });
    for (const sig of Object.values(doneA)) {
      const data = sig.json<{ cmd: string; ops: number }>();
      assert.equal(data.cmd, "alpha");
      assert.equal(data.ops, 10);
    }
    console.log("[Branch A] all 3 nodes completed alpha");

    // 4. Restore back to `at-barrier` and release with a different payload.
    await snap.restore();
    const relB = await sim.release("dispatch", { cmd: "beta", ops: 25 });
    assert.equal(relB.released, 3);
    const doneB = await sim.waitFor.allSignals("done", ALL_NODES, { timeout: "20s" });
    for (const sig of Object.values(doneB)) {
      const data = sig.json<{ cmd: string; ops: number }>();
      assert.equal(data.cmd, "beta");
      assert.equal(data.ops, 25);
    }
    console.log("[Branch B] all 3 nodes completed beta");

    const exitRes = await sim.waitFor.exit(null, { timeout: "10s" });
    assert.ok(exitRes.exited, JSON.stringify(exitRes));
    const run = await sim.finish({ verdict: "passed" });
    console.log(
      `recorded control-http cluster ${run.id} (${run.verdict}) at ${(Number(exitRes.cluster_ns) / 1e6).toFixed(1)}ms VT`,
    );
  },
});
