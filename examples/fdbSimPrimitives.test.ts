/**
 * Vitest prototype for FDB-style simulation primitives with automatic
 * bit-identical `replay(machine="every")` verification.
 *
 * Run with:
 *   pnpm exec vp test run examples/fdbSimPrimitives.test.ts
 */

import { describe, expect } from "vite-plus/test";
import { createFalsimTest } from "falsim/vitest";
import compose from "./fdb-sim-primitives/compose.yaml";

const test = createFalsimTest({
  compose,
  seed: 42,
  buggify: true,
  keyframes: true,
  verifyReplay: "every",
});

describe("FDB simulation primitives", () => {
  test("verifies locality, BUGGIFY, link clog, pause/resume, clock step, and replay", async ({
    sim,
    nodes,
  }) => {
    const n1MetaSig = await nodes.n1.waitSignal("n1-meta", { timeout: "15s" });
    const n2MetaSig = await nodes.n2.waitSignal("n2-meta", { timeout: "15s" });
    expect(n1MetaSig).not.toBeNull();
    expect(n2MetaSig).not.toBeNull();

    const n1Data = n1MetaSig!.json<{
      meta: { zone: string; rack: string; dc: string; buggify: boolean };
      sites: Record<string, boolean>;
    }>();
    expect(n1Data.meta).toMatchObject({ zone: "az-a", rack: "r1", dc: "us-east", buggify: true });
    expect(n2MetaSig!.json<{ meta: { zone: string } }>().meta.zone).toBe("az-b");

    const activeSites = Object.entries(n1Data.sites)
      .filter(([, fired]) => fired)
      .map(([name]) => name);
    expect(activeSites.length).toBeGreaterThan(0);
    expect(activeSites.length).toBeLessThan(Object.keys(n1Data.sites).length);

    // Disable BUGGIFY live and confirm the activated site stops firing.
    await nodes.n1.waitBarrier("check-buggify-off", { timeout: "15s" });
    expect((await sim.buggify.disable()).buggify_enabled).toBe(false);
    await nodes.n1.release("check-buggify-off", activeSites[0]);
    const afterOff = await nodes.n1.waitSignal("buggify-after-off", { timeout: "15s" });
    expect(afterOff?.json<{ fire: boolean }>().fire).toBe(false);

    // Clog n1 -> n2, buffer UDP burst, and verify burst release on unclog.
    await nodes.n2.waitSignal("udp-listening", { timeout: "15s" });
    await nodes.n1.waitBarrier("send-clogged", { timeout: "15s" });
    await sim.network.clogLink("n1", "n2", "5s");
    await nodes.n1.release("send-clogged");
    await nodes.n1.waitSignal("sent-clogged-ok", { timeout: "15s" });
    expect(await nodes.n2.waitSignal("udp-recv", { timeout: "50ms", check: false })).toBeNull();

    await sim.network.unclogLink("n1", "n2");
    const r1 = await nodes.n2.waitSignal("udp-recv", { timeout: "5s" });
    const r2 = await nodes.n2.waitSignal("udp-recv", { timeout: "5s" });
    expect([r1?.json<{ msg: string }>().msg, r2?.json<{ msg: string }>().msg]).toEqual([
      "msg-1",
      "msg-2",
    ]);

    // Pause n2's vCPU, queue a packet, then resume and verify delivery.
    await nodes.n1.waitBarrier("send-while-paused", { timeout: "15s" });
    await nodes.n2.pause();
    await nodes.n1.release("send-while-paused");
    await nodes.n1.waitSignal("sent-paused-ok", { timeout: "15s" });
    expect(await nodes.n2.waitSignal("udp-recv", { timeout: "50ms", check: false })).toBeNull();

    await nodes.n2.resume();
    const r3 = await nodes.n2.waitSignal("udp-recv", { timeout: "5s" });
    expect(r3?.json<{ msg: string }>().msg).toBe("while-paused");

    // Dynamic monotonic clock step (+5s) + drift (+2000ppm).
    await nodes.n1.waitBarrier("clock-step", { timeout: "15s" });
    await nodes.n1.clock.step("5s");
    await nodes.n1.clock.setDrift(2000);
    await nodes.n1.release("clock-step");
    const clk = await nodes.n1.waitSignal("clock-result", { timeout: "15s" });
    expect(clk!.json<{ dt_ms: number }>().dt_ms).toBeGreaterThanOrEqual(4500);

    // Zone partition + heal + clean exit (replay verified automatically by fixture).
    expect((await sim.nemesis.disable()).nemesis_enabled).toBe(false);
    expect((await sim.zones.partition("az-a")).blocked_links).toBeGreaterThan(0);
    await sim.network.heal();
    await sim.waitFor.allBarriers("done", ["n1", "n2"], { timeout: "10s" });
    expect((await sim.release("done")).released).toBe(2);
    expect((await sim.waitFor.exit(null, { timeout: "15s" })).exited).toBe(true);
  });
});
