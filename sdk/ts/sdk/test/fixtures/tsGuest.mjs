// Standalone Node.js in-guest workload testing `falsim/guest` end-to-end inside a Linux VM.
import fs from "node:fs";
import {
  PASS,
  always,
  barrier,
  buggify,
  meta,
  point,
  probe,
  probeMax,
  signal,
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

  await signal("guest-ready", {
    node: info.node,
    ip: info.ip,
    buggify: info.buggify,
    sites,
  });

  const cmd = await barrier("dispatch");
  probe("ts-after-barrier");
  const bugAfterDisable = buggify("ts-site-0", 1.0);

  await signal("guest-done", {
    cmd,
    bugAfterDisable,
  });

  testEnd("ts-guest-e2e", PASS);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
