/**
 * Vitest prototype for the 3-node Apache Cassandra 6.0 (CEP-15 Accord)
 * fault-injection suite. Boots Cassandra once per file, snapshots at
 * `cluster_ready`, and runs each fault scenario as an isolated Vitest test.
 *
 * Run with:
 *   pnpm exec vp test run examples/cassandra-accord/index.test.ts
 */

import { describe, expect } from "vite-plus/test";
import { createFalsimTest } from "falsim/vitest";
import compose from "./compose.yaml";

const test = createFalsimTest({
  compose,
  // Opt-in persistent snapshot cache: repeat `vp test run` skips 3-node JVM boot.
  cache: true,
  async ready({ nodes }) {
    await nodes.client.waitSignal("cluster_3_nodes_joined", { timeout: "240s" });
    await nodes.client.waitBarrier("cluster_ready", { timeout: "60s" });
  },
});

describe("Cassandra 6.0 Accord", () => {
  test.concurrent("converges across a minority partition and lossy quorum link", async ({
    sim,
    nodes,
  }) => {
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

    const conv = await nodes.client.waitSignal("convergence", { timeout: "90s" });
    expect(conv?.json<{ nodes: number }>().nodes).toBe(3);
    await nodes.client.waitSignal("accord_all_ok", { timeout: "30s" });
  }, 180_000);

  test.concurrent("survives an asymmetric partition and hard crash of node3", async ({
    sim,
    nodes,
  }) => {
    await nodes.client.release("cluster_ready");
    await nodes.client.waitSignal("storm_in_flight", { timeout: "60s" });
    await sim.network.partition(["node1"], ["node2"], { symmetric: false });

    await nodes.client.waitSignal("storm_mid", { timeout: "90s" });
    await sim.network.heal();
    await nodes.node3.crash();

    const conv = await nodes.client.waitSignal("convergence", { timeout: "90s" });
    expect(conv?.json<{ nodes: number }>().nodes).toBe(2);
    await nodes.client.waitSignal("accord_all_ok", { timeout: "30s" });

    const res = await nodes.client.waitExit({ timeout: "10s" });
    expect(res.exited).toBe(true);
    expect(res.exit_code).toBe(0);
  }, 180_000);
});
