import { test } from "vite-plus/test";
import { defineWorkload, executeWorkload } from "falsim";
import workload from "./index.ts";

test("locality, BUGGIFY, UDP faults, clock changes and replay", async () => {
  const suite = defineWorkload({
    ...workload.definition!,
    seed: 42,
    schedule: 0,
    services: { n1: { env: { DRIFT_PPM: "2000" } } },
  });
  await executeWorkload(suite, "run");
});
