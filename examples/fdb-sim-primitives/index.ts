// Run with npx falsim run examples/fdb-sim-primitives/index.ts
import assert from "node:assert/strict";
import { Cluster, defineWorkload } from "falsim";
import compose from "./compose.yaml";
import { SYM } from "./symbols.ts";

export default defineWorkload({
  compose,
  symbols: SYM,
  seed: 777,
  schedule: 1,
  buggify: true,
  nemesisEnabled: true,
  keyframes: true,
  async afterRun(run) {
    await using sim = new Cluster();
    assert.equal(run.verdict, "passed", JSON.stringify(run));
    const manifest = await sim.show(run.root_cluster_id!);
    assert.deepEqual(manifest.probes, { "boot-ok": 2, "sent-clogged": 1, "udp-recv": 3 });
    assert.equal(Object.keys(manifest.buggify_sites as object).length, 24);
    const replay = await sim.replay({ cluster: run.root_cluster_id!, machine: "every" });
    assert.equal(replay.identical, true, JSON.stringify(replay));
    console.log(`Verified recording and replay of ${run.root_cluster_id}`);
  },
});
