import assert from "node:assert/strict";
import { sim } from "./guest/index.js";

async function main() {
  // Wait for service node to confirm 403 rejection on /sim/status and /fork.
  let svcChecked = null;
  for (let i = 0; i < 60; i += 1) {
    const res = await sim.signals();
    const match = (res.signals || []).find((s) => s.name === "service-checked");
    if (match) {
      svcChecked = JSON.parse(match.payload);
      break;
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.ok(svcChecked, "expected service-checked signal");
  assert.equal(svcChecked.statusCode, 403);
  assert.equal(svcChecked.forkCode, 403);

  // Verify privileged driver can inspect status and logs.
  const st = await sim.status();
  assert.ok(Array.isArray(st.nodes));

  // Level-1 whole-cluster fork: 2 outer branches.
  const outer = await sim.fork(["outer-a", "outer-b"], { name: "outer" });
  if (outer.branch === "outer-a") {
    // Exercise recorded in-guest network partition + heal before nested fork.
    const part = await sim.network.partition(["svc"], ["driver"]);
    assert.ok(part.blocked_links > 0);
    await sim.network.heal();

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
