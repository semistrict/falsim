/**
 * Multi-node workload running real Nix packages (`nixpkgs#python3`, `nixpkgs#curl`).
 *
 * Requires `nix` on PATH. Run with:
 *   npx falsim run examples/cluster/nix_http.ts
 */

import assert from "node:assert/strict";
import { defineNode, defineWorkload, readRelativeFile } from "falsim";

export default defineWorkload({
  name: "nix-http-demo",
  network: { latency: "2ms", jitter: "200us" },
  memMib: 256,
  stopWhen: "driver",
  maxVirtual: "20s",
  nodes: {
    api: defineNode({
      ip: "10.0.0.1",
      role: "service",
      packages: ["nixpkgs#python3"],
      command: ["/bin/sh", "/build/api.sh"],
      files: {
        "/build/api.sh": readRelativeFile(import.meta.url, "./nix_http/api.sh"),
      },
    }),
    client: defineNode({
      ip: "10.0.0.2",
      role: "driver",
      packages: ["nixpkgs#curl"],
      command: ["/bin/sh", "/build/client.sh"],
      files: {
        "/build/client.sh": readRelativeFile(import.meta.url, "./nix_http/client.sh"),
      },
    }),
  },

  async run({ sim, nodes }) {
    await nodes.api.waitSignal("ready");
    await nodes.client.waitBarrier("start");
    await nodes.client.release("start");

    const r1 = await nodes.client.waitSignal("r1");
    assert.equal(r1?.payload, "hello-from-nix");
    assert.equal((await nodes.api.fs.readText("/build/greeting.txt")).trim(), "hello-from-nix");

    await nodes.client.waitBarrier("r2");
    await sim.network.partition(["api"], ["client"]);
    await nodes.client.release("r2");
    const r2 = await nodes.client.waitSignal("r2");
    assert.equal(r2?.payload, "blocked");

    await nodes.client.waitBarrier("r3");
    await sim.network.heal();
    await nodes.client.release("r3");
    const r3 = await nodes.client.waitSignal("r3");
    assert.equal(r3?.payload, "hello-from-nix");

    await nodes.client.waitSignal("done");
    const res = await nodes.client.waitExit();
    assert.ok(res.exited && res.exit_code === 0, JSON.stringify(res));
    const fin = await sim.finish();
    console.log(`recorded cluster ${fin.id} (${fin.verdict})`);
  },
});
