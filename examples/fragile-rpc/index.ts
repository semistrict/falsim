/**
 * Flaky 2-node RPC workload for `falsim cluster check --nemesis`.
 *
 * Run with:
 *   npx falsim run examples/fragile-rpc/index.ts
 */

import { defineNemesis, defineNode, defineWorkload, readRelativeFile } from "falsim";

export default defineWorkload({
  name: "fragile-rpc",
  network: { latency: "2ms", jitter: "200us" },
  memMib: 128,
  stopWhen: "driver",
  maxVirtual: "10s",
  nemesis: defineNemesis({
    tickMs: 100,
    partitionProbPpm: 250_000,
    healProbPpm: 250_000,
    crashProbPpm: 150_000,
    restartProbPpm: 300_000,
    maxCrashed: 1,
  }),
  nodes: {
    server: defineNode({
      ip: "10.0.0.1",
      role: "service",
      command: ["/bin/sh", "/build/server.sh"],
      files: {
        "/build/server.sh": readRelativeFile(import.meta.url, "./server.sh"),
      },
    }),
    client: defineNode({
      ip: "10.0.0.2",
      role: "driver",
      command: ["/bin/sh", "/build/client.sh"],
      files: {
        "/build/client.sh": readRelativeFile(import.meta.url, "./client.sh"),
      },
    }),
  },
});
