/**
 * Deterministic 3-node Apache Cassandra 6.0 (CEP-15 Accord) protocol stress
 * test loaded from `cassandra_accord/compose.yaml` via typed codegen.
 *
 * Run with:
 *   npx falsim run examples/cluster/cassandra_accord.ts
 */

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { defineWorkload } from "falsim";
import { compose } from "./cassandra_accord/compose.falsim.ts";

export default defineWorkload({
  compose,

  async run({ sim, nodes }) {
    const t0 = performance.now();
    try {
      await nodes.client.waitSignal("cluster_3_nodes_joined", { timeout: "240s" });
      await nodes.client.waitBarrier("cluster_ready", { timeout: "60s" });
      const tBoot = performance.now();

      const snapReady = await sim.snapshot("cluster-ready");
      const tSnap = performance.now();

      // Branch A: Mid-flight minority partition + lossy/jittery quorum link + heal.
      await nodes.client.release("cluster_ready");
      await nodes.client.waitSignal("storm_in_flight", { timeout: "60s" });
      await sim.network.partition(["node3"], ["node1", "node2", "client"]);
      await sim.network.setLink("node1", "node2", {
        latency: "8ms",
        jitter: "3ms",
        dropPpm: 50_000,
        duplicatePpm: 20_000,
      });

      await nodes.client.waitSignal("storm_mid", { timeout: "90s" });
      await sim.network.heal();
      await sim.network.setLink("node1", "node2", {
        latency: "2ms",
        jitter: "300us",
        dropPpm: 0,
        duplicatePpm: 0,
      });

      const convA = await nodes.client.waitSignal("convergence", { timeout: "90s" });
      assert.equal(convA?.json<{ nodes: number }>().nodes, 3);
      await nodes.client.waitSignal("accord_all_ok", { timeout: "30s" });
      const tBranchA = performance.now();
      console.log(
        `[Branch A] ${convA?.payload} (${((tBranchA - tSnap) / 1000).toFixed(2)}s wall)`,
      );

      // Rewind to `cluster-ready` (zero JVM reboot).
      await snapReady.restore();
      const tRestore = performance.now();

      // Branch B: Mid-flight asymmetric partition -> hard crash of node3.
      await nodes.client.release("cluster_ready");
      await nodes.client.waitSignal("storm_in_flight", { timeout: "60s" });
      await sim.network.partition(["node1"], ["node2"], { symmetric: false });

      await nodes.client.waitSignal("storm_mid", { timeout: "90s" });
      await sim.network.heal();
      await nodes.node3.crash();

      const convB = await nodes.client.waitSignal("convergence", { timeout: "90s" });
      assert.equal(convB?.json<{ nodes: number }>().nodes, 2);
      await nodes.client.waitSignal("accord_all_ok", { timeout: "30s" });
      const res = await nodes.client.waitExit({ timeout: "10s" });
      assert.ok(res.exited && res.exit_code === 0, JSON.stringify(res));
      const tBranchB = performance.now();
      console.log(
        `[Branch B] ${convB?.payload} (${((tBranchB - tRestore) / 1000).toFixed(2)}s wall; ` +
          `restore=${((tRestore - tBranchA) / 1000).toFixed(2)}s)`,
      );

      const fin = await sim.finish();
      console.log(
        `recorded cluster ${fin.id} (${fin.verdict}) at ${(Number(res.cluster_ns) / 1e6).toFixed(1)}ms virtual time ` +
          `(boot=${((tBoot - t0) / 1000).toFixed(1)}s, branch_a=${((tBranchA - tSnap) / 1000).toFixed(1)}s, ` +
          `branch_b=${((tBranchB - tRestore) / 1000).toFixed(1)}s)`,
      );
    } catch (err) {
      for (const h of [nodes.node1, nodes.node2, nodes.node3, nodes.client]) {
        const allOut = await h.logs();
        const errs = allOut
          .filter((l) => l.includes("ERROR") || l.includes("Exception") || l.includes("WARN"))
          .slice(-15);
        console.error(`\n=== ${h.name} errors/warns ===`);
        for (const line of errs) console.error(line);
        console.error(`=== ${h.name} output (tail) ===`);
        for (const line of allOut.slice(-25)) console.error(line);
      }
      throw err;
    }
  },
});
