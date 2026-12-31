/**
 * Three-node TCP workload driven by the client VM.
 *
 * Run with:
 *   npx falsim run examples/ping-pong/index.ts
 */

import { defineNode, defineWorkload, readRelativeFile } from "falsim";

const serverSh = readRelativeFile(import.meta.url, "./server.sh");
const clientSh = readRelativeFile(import.meta.url, "./client.sh");

export default defineWorkload({
  name: "ping-pong-sdk",
  network: { latency: "2ms", jitter: "200us" },
  memMib: 128,
  stopWhen: "driver",
  maxVirtual: "20s",
  echo: process.env.FALSIM_ECHO === "1",
  nodes: {
    node1: defineNode({
      ip: "10.0.0.1",
      role: "service",
      command: ["/bin/sh", "/build/server.sh", "node1"],
      files: { "/build/server.sh": serverSh },
    }),
    node2: defineNode({
      ip: "10.0.0.2",
      role: "service",
      clock: { skewMs: 25, driftPpm: 500 },
      command: ["/bin/sh", "/build/server.sh", "node2"],
      files: { "/build/server.sh": serverSh },
    }),
    client: defineNode({
      ip: "10.0.0.10",
      role: "driver",
      command: ["/bin/sh", "/build/client.sh"],
      files: { "/build/client.sh": clientSh },
    }),
  },
});
