/**
 * Vitest prototype for `http://falsim` control-plane signaling, partition-immune
 * barriers, and snapshot-backed test isolation.
 *
 * Run with:
 *   pnpm exec vp test run examples/controlHttpDemo.test.ts
 */

import { describe, expect } from "vite-plus/test";
import { createFalsimTest } from "falsim/vitest";
import compose, { services } from "./control_http/compose.yaml";

// Boots all 3 VMs ONCE, parks them at `/barrier/dispatch` while `n1` is
// partitioned, and snapshots. Every test below restores from that snapshot in ms.
const test = createFalsimTest({
  compose,
  async ready({ sim }) {
    await sim.waitFor.allSignals("ready", services, { timeout: "20s" });
    await sim.network.partition(["n1"], ["n2", "n3"]);
    await sim.waitFor.allBarriers("dispatch", services, { timeout: "20s" });
  },
});

describe("http://falsim control plane", () => {
  test("dispatches alpha payload across all 3 nodes while n1 is partitioned", async ({ sim }) => {
    const rel = await sim.release("dispatch", { cmd: "alpha", ops: 10 });
    expect(rel.released).toBe(3);

    const done = await sim.waitFor.allSignals("done", services, { timeout: "20s" });
    for (const [name, sig] of Object.entries(done)) {
      expect(sig.json<{ node: string; cmd: string; ops: number }>()).toEqual({
        node: name,
        cmd: "alpha",
        ops: 10,
      });
    }

    const exitRes = await sim.waitFor.exit(null, { timeout: "10s" });
    expect(exitRes.exited).toBe(true);
  });

  test("restores the parked barrier snapshot and dispatches beta payload", async ({ sim }) => {
    const rel = await sim.release("dispatch", { cmd: "beta", ops: 25 });
    expect(rel.released).toBe(3);

    const done = await sim.waitFor.allSignals("done", services, { timeout: "20s" });
    for (const [name, sig] of Object.entries(done)) {
      expect(sig.json<{ node: string; cmd: string; ops: number }>()).toEqual({
        node: name,
        cmd: "beta",
        ops: 25,
      });
    }

    const exitRes = await sim.waitFor.exit(null, { timeout: "10s" });
    expect(exitRes.exited).toBe(true);
  });
});
