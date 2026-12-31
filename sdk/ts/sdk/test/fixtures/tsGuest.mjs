// Standalone Node.js in-guest workload testing `falsim/guest` end-to-end inside a Linux VM.
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  PASS,
  always,
  sim,
  buggify,
  meta,
  point,
  probe,
  probeMax,
  sometimes,
  stateTag,
  testBegin,
  testEnd,
} from "./guest/index.js";

async function main() {
  testBegin("ts-guest-e2e");
  point();

  const info = await meta();
  always(Boolean(info.node && info.ip), "meta-valid", "missing node or ip");
  sometimes(info.role === "driver", "is-driver");

  probe("ts-boot-ok");
  probe("ts-boot-ok");
  probe("ts-boot-ok");
  probeMax("ts-progress", 42);
  stateTag(2, 0xbeef);

  const sites = {};
  for (let i = 0; i < 16; i += 1) {
    sites[`ts-site-${i}`] = buggify(`ts-site-${i}`, 1.0);
  }

  fs.writeFileSync("/tmp/ts-guest.txt", `hello-from-${info.node}\n`, "utf8");

  assert.equal(info.node, "ts-sdk-e2e");
  assert.equal(info.buggify, true);
  await sim.setBuggify(false);
  assert.equal(buggify("ts-site-0", 1.0), false);

  await sim.report({ step: (await sim.status()).nodes[0].step });
  testEnd("ts-guest-e2e", PASS);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
