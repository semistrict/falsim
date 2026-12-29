/**
 * Demonstrates all six FoundationDB-inspired Falsim simulation primitives
 * using `examples/cluster/fdb_sim_primitives/compose.yaml` + typed codegen:
 *   1. Network clogging (`clogLink` / `unclogLink`)
 *   2. Node vCPU pause/resume (`pause` / `resume`)
 *   3. Dynamic mid-run clock faults (`clock.step` + `clock.setDrift`)
 *   4. Quiet / settle phase (`nemesis.disable`) + protected nodes
 *   5. Fault-domain locality (`zones.nodesIn`, `zones.partition`)
 *   6. Two-stage `BUGGIFY` & `CODE_PROBE` via `/dev/falsim-cov` + `replay`
 *
 * Run with:
 *   npx falsim run examples/cluster/fdb_sim_primitives.ts
 */

import assert from "node:assert/strict";
import { defineWorkload } from "falsim";
import { compose } from "./fdb_sim_primitives/compose.falsim.ts";

export default defineWorkload({
  compose,
  seed: 777,
  schedule: 1,
  buggify: true,
  nemesisEnabled: true,
  autoStart: false,

  async run({ sim, nodes }) {
    assert.deepEqual(await sim.zones.nodesIn({ zone: "az-a" }), ["n1"]);
    assert.deepEqual(await sim.zones.nodesIn({ zone: "az-b" }), ["n2"]);
    assert.deepEqual(await sim.zones.nodesIn({ dc: "us-east" }), ["n1", "n2"]);

    await sim.start();

    // 1. Locality + two-stage BUGGIFY + CODE_PROBE
    const s1 = await sim.waitFor.signal("n1-meta", { timeout: "20s" });
    const s2 = await sim.waitFor.signal("n2-meta", { timeout: "20s" });
    assert.ok(s1 && s2);
    const d1 = s1.json<{
      meta: { zone: string; rack: string; dc: string; buggify: boolean };
      sites: Record<string, boolean>;
    }>();
    const d2 = s2.json<{ meta: { zone: string } }>();
    assert.equal(d1.meta.zone, "az-a");
    assert.equal(d1.meta.rack, "r1");
    assert.equal(d1.meta.dc, "us-east");
    assert.equal(d1.meta.buggify, true);
    assert.equal(d2.meta.zone, "az-b");

    const firedSites = Object.entries(d1.sites)
      .filter(([, v]) => v)
      .map(([k]) => k);
    const quietSites = Object.entries(d1.sites)
      .filter(([, v]) => !v)
      .map(([k]) => k);
    assert.ok(firedSites.length > 0 && quietSites.length > 0);
    console.log(`[1] locality + two-stage BUGGIFY OK (${firedSites.length}/24 active)`);

    await nodes.n1.waitBarrier("check-buggify-off", { timeout: "10s" });
    await sim.buggify.disable();
    await nodes.n1.release("check-buggify-off", firedSites[0]);
    const offSig = await sim.waitFor.signal("buggify-after-off", { timeout: "10s" });
    assert.equal(offSig?.json<{ fire: boolean }>().fire, false);
    console.log("[2] buggify.disable() OK");

    assert.equal((await sim.probes())["boot-ok"], 2);
    const n1Cov = await nodes.n1.coverage();
    assert.equal((n1Cov.probes as Record<string, number>)["boot-ok"], 1);
    assert.equal(Object.keys(n1Cov.buggify_sites as Record<string, unknown>).length, 24);
    assert.equal((n1Cov.buggify as { enabled: boolean }).enabled, false);
    console.log(`[2b] coverage(): ${n1Cov.features} features on n1`);

    // 2. Network clogging (0 drops, burst on unclog)
    await nodes.n2.waitSignal("udp-listening", { timeout: "10s" });
    await nodes.n1.waitBarrier("send-clogged", { timeout: "10s" });
    await sim.network.clogLink("n1", "n2", "5s", { bidirectional: false });
    await nodes.n1.release("send-clogged");
    await nodes.n1.waitSignal("sent-clogged-ok", { timeout: "10s" });

    const early = await nodes.n2.waitSignal("udp-recv", {
      timeout: "200ms",
      detectDeadlock: false,
      check: false,
    });
    assert.equal(early, null, "expected clogged packet to stay queued");
    const stClog = await sim.status();
    const clogStats = stClog.stats as { dropped_frames: number; clogs: number };
    assert.equal(clogStats.dropped_frames, 0);
    assert.ok(clogStats.clogs >= 1);

    await sim.network.unclogLink("n1", "n2", { bidirectional: false });
    const r1 = await nodes.n2.waitSignal("udp-recv", { timeout: "5s" });
    const r2 = await nodes.n2.waitSignal("udp-recv", { timeout: "5s" });
    assert.ok(r1 && r2);
    assert.deepEqual(
      new Set([r1.json<{ msg: string }>().msg, r2.json<{ msg: string }>().msg]),
      new Set(["msg-1", "msg-2"]),
    );
    console.log("[3] clogLink + unclogLink burst OK (0 drops)");

    // 3. Node pause / resume
    await nodes.n1.waitBarrier("send-while-paused", { timeout: "10s" });
    await nodes.n2.pause();
    const stPaused = await sim.status();
    const n2St = (stPaused.nodes as Array<{ name: string; paused: boolean; step: number }>).find(
      (x) => x.name === "n2",
    )!;
    assert.equal(n2St.paused, true);
    const stepBefore = n2St.step;

    await nodes.n1.release("send-while-paused");
    await nodes.n1.waitSignal("sent-paused-ok", { timeout: "10s" });
    await sim.advance("200ms");
    const n2Still = (
      (await sim.status()).nodes as Array<{ name: string; step: number }>
    ).find((x) => x.name === "n2")!;
    assert.equal(n2Still.step, stepBefore);

    await nodes.n2.resume();
    const r3 = await nodes.n2.waitSignal("udp-recv", { timeout: "5s" });
    assert.equal(r3?.json<{ msg: string }>().msg, "while-paused");
    console.log("[4] pause + queued RX + resume OK");

    // 4. Dynamic clock step + drift
    await nodes.n1.waitBarrier("clock-step", { timeout: "10s" });
    await nodes.n1.clock.step("5s");
    await nodes.n1.clock.setDrift(50_000);
    await nodes.n1.release("clock-step");
    const clk = await nodes.n1.waitSignal("clock-result", { timeout: "10s" });
    const dtMs = clk!.json<{ dt_ms: number }>().dt_ms;
    assert.ok(dtMs >= 4_900);
    console.log(`[5] clock.step + clock.setDrift OK (+${dtMs.toFixed(1)}ms)`);

    // 5. Quiet / settle phase + fault-domain partition
    await sim.nemesis.disable();
    assert.equal((await sim.status()).nemesis_enabled, false);
    await sim.zones.partition("az-a");
    assert.equal(((await sim.status()).active_partitions as unknown[]).length, 2);
    await sim.network.heal();
    assert.equal(((await sim.status()).active_partitions as unknown[]).length, 0);
    console.log("[6] nemesis.disable + zones.partition + heal OK");

    await nodes.n1.waitBarrier("done", { timeout: "10s" });
    await nodes.n2.waitBarrier("done", { timeout: "10s" });
    const rel = await sim.release("done");
    assert.equal(rel.released, 2);
    const ex = await sim.waitFor.exit(null, { timeout: "10s" });
    assert.ok(ex.exited);

    const run = await sim.finish({ verdict: "passed" });
    const manifest = await sim.show();
    assert.deepEqual(manifest.probes, { "boot-ok": 2, "sent-clogged": 1, "udp-recv": 3 });
    assert.equal(Object.keys(manifest.buggify_sites as Record<string, unknown>).length, 24);

    const rep = await sim.replay({ machine: "every" });
    assert.equal(rep.identical, true);
    console.log(
      `[7] recorded ${run.id} and verified replay(machine='every') IDENTICAL: ` +
        `${rep.total_events} trace records, ${rep.net_events} net events, ` +
        `${rep.keyframes_compared} keyframe(s)`,
    );
  },
});
