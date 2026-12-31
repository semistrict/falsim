import assert from "node:assert/strict";
import { sim } from "falsim/guest";

if ((await sim.meta()).node === "n1") {
  const isolated = await Promise.all(
    ["n2", "n3"].map((peer) =>
      sim.fork(async () => {
        assert.deepEqual((await sim.status()).active_partitions, []);
        await sim.network.partition("n1", peer);
        assert.equal(((await sim.status()).active_partitions as unknown[]).length, 2);
        await sim.network.heal();
        assert.deepEqual((await sim.status()).active_partitions, []);
        await sim.network.partition("n1", peer);
        return peer;
      }),
    ),
  );
  assert.deepEqual((await sim.status()).active_partitions, []);
  await sim.report({ isolated });
}
