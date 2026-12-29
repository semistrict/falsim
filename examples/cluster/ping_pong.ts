/**
 * Reactive 3-node distributed TCP workload driven by the TypeScript Falsim SDK.
 *
 * Run with:
 *   npx falsim run examples/cluster/ping_pong.ts
 */

import assert from "node:assert/strict";
import { defineNode, defineWorkload, readRelativeFile } from "falsim";

const serverSh = readRelativeFile(import.meta.url, "./ping_pong/server.sh");
const clientSh = readRelativeFile(import.meta.url, "./ping_pong/client.sh");

export default defineWorkload({
  name: "ping-pong-sdk",
  network: { latency: "2ms", jitter: "200us" },
  memMib: 128,
  stopWhen: "driver",
  maxVirtual: "20s",
  echo: process.env.FALSIM_ECHO === "1",
  nodes: {
    node1: defineNode({
      ip: "10.0.0.1",
      role: "service",
      command: ["/bin/sh", "/build/server.sh", "node1"],
      files: { "/build/server.sh": serverSh },
    }),
    node2: defineNode({
      ip: "10.0.0.2",
      role: "service",
      clock: { skewMs: 25, driftPpm: 500 },
      command: ["/bin/sh", "/build/server.sh", "node2"],
      files: { "/build/server.sh": serverSh },
    }),
    client: defineNode({
      ip: "10.0.0.10",
      role: "driver",
      command: ["/bin/sh", "/build/client.sh"],
      files: { "/build/client.sh": clientSh },
    }),
  },

  async run({ sim, nodes }) {
    // 1. Wait for both servers and the client's start barrier, then run phase 1.
    await nodes.node1.waitSignal("ready");
    await nodes.node2.waitSignal("ready");
    await nodes.client.waitBarrier("start");
    await nodes.client.release("start");

    const p1 = await nodes.client.waitSignal("phase1");
    assert.equal(p1?.payload, "n1=hello-from-node1 n2=hello-from-node2");

    // 2. Zero-perturbation live guest file inspection.
    assert.equal((await nodes.node1.fs.readText("/tmp/reply")).trim(), "hello-from-node1");
    const tmpEntries = await nodes.node1.fs.list("/tmp");
    assert.ok(tmpEntries.some((e) => e.path === "reply"));

    // 3. Park client at `phase2` barrier and snapshot before injecting faults.
    await nodes.client.waitBarrier("phase2");
    const snap = await sim.snapshot("after-phase1");

    // Branch A: isolate node2, verify node2 is blocked.
    await nodes.node2.isolate();
    await nodes.client.release("phase2");
    const p2a = await nodes.client.waitSignal("phase2");
    assert.equal(p2a?.payload, "n1=hello-from-node1 n2=blocked");

    // Restore back to `after-phase1` and explore Branch B.
    await snap.restore();

    // Branch B: isolate node1 and add latency on client <-> node2.
    await sim.network.partition(["node1"], ["node2", "client"]);
    await sim.network.setLink("client", "node2", { latency: "10ms" });
    await nodes.client.release("phase2");
    const p2b = await nodes.client.waitSignal("phase2");
    assert.equal(p2b?.payload, "n1=blocked n2=hello-from-node2");

    // Heal partition and crash + cold-reboot node2 before phase 3.
    await nodes.client.waitBarrier("phase3");
    await sim.network.heal();
    await nodes.node2.crash();
    await sim.advance("150ms");
    await nodes.node2.restart();
    await nodes.node2.waitSignal("ready");
    await nodes.client.release("phase3");

    const p3 = await nodes.client.waitSignal("phase3");
    assert.equal(p3?.payload, "n1=hello-from-node1 n2=hello-from-node2");
    await nodes.client.waitSignal("done");
    const exitRes = await nodes.client.waitExit();
    assert.ok(exitRes.exited && exitRes.exit_code === 0, JSON.stringify(exitRes));

    const res = await sim.finish();
    const outcome = res.outcome as { cluster_ns: number };
    console.log(
      `recorded cluster ${res.id} (${res.verdict}) at ${(outcome.cluster_ns / 1e6).toFixed(2)}ms`,
    );
  },
});
