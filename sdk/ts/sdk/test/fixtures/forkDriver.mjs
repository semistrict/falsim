import assert from "node:assert/strict";
import { sim } from "./guest/index.js";

async function main() {
  const { node } = await sim.meta();
  assert.equal((await sim.status()).nodes.find((n) => n.name === node).role, "service");

  const before = (await sim.status()).cluster_ns;
  let touched = false;
  const values = await Promise.all(
    [2000, 10].map((delay) =>
      sim.fork(async () => {
        assert.equal(touched, false);
        touched = true;
        await sim.network.partition("svc", "driver");
        await new Promise((resolve) => setTimeout(resolve, delay));
        return { delay, links: (await sim.status()).active_partitions.length };
      }),
    ),
  );
  assert.deepEqual(values, [
    { delay: 2000, links: 2 },
    { delay: 10, links: 2 },
  ]);
  assert.equal(touched, false);
  const after = await sim.status();
  assert.deepEqual(after.active_partitions, []);
  assert.ok(after.cluster_ns - before < 1e9);
  const [failure, success, oversized] = await Promise.allSettled([
    sim.fork(async () => {
      throw new TypeError("from child");
    }),
    sim.fork(async () => 17),
    sim.fork(async () => "x".repeat(48_000)),
  ]);
  assert.equal(failure.status, "rejected");
  assert.ok(failure.reason instanceof TypeError);
  assert.equal(failure.reason.message, "from child");
  assert.deepEqual(success, { status: "fulfilled", value: 17 });
  assert.equal(oversized.status, "rejected");
  assert.ok(oversized.reason instanceof RangeError);
  assert.match(oversized.reason.message, /48000 bytes/);
  await assert.rejects(
    sim.fork(async function failingTrial() {
      throw new Error("transfer failed", { cause: () => 1 });
    }),
    { message: "transfer failed", stack: /failingTrial/ },
  );
  assert.equal(await sim.fork(() => sim.fork(async () => 42n)), 42n);

  const links = async () => (await sim.status()).active_partitions.length;
  assert.equal(await sim.compareRecovery(links, { heal: () => sim.network.heal() }), 0);
  await assert.rejects(
    sim.compareRecovery(links, { cut: () => sim.network.partition("svc", "driver") }),
    /cut differs/,
  );
  assert.equal(await links(), 0);

  // Level-1 whole-cluster fork: 2 outer branches.
  const outer = await sim.fork(["outer-a", "outer-b"], { name: "outer" });
  if (outer.branch === "outer-a") {
    // Exercise recorded in-guest network partition + heal before nested fork.
    const part = await sim.network.partition(["svc"], ["driver"]);
    assert.ok(part.blocked_links > 0);
    assert.equal((await sim.status()).active_partitions.length, 2);
    await sim.network.heal();
    assert.deepEqual((await sim.status()).active_partitions, []);

    // Level-2 nested fork: 2 inner leaves.
    const inner = await sim.fork(["inner-1", "inner-2"], { name: "inner" });
    await sim.report({ path: `${outer.branch}/${inner.branch}`, depth: inner.depth });
    console.log(`leaf ${outer.branch}/${inner.branch} depth=${inner.depth}`);
    return;
  }

  // Outer-b runs a single leaf with node-scoped control + reporting.
  const logs = await sim.node("svc").logs();
  assert.equal(logs.ok, true);
  await sim.report({ path: outer.branch, depth: outer.depth });
  console.log(`leaf ${outer.branch} depth=${outer.depth}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
