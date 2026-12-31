/**
 * Multi-node workload running real Nix packages (`nixpkgs#python3`, `nixpkgs#curl`).
 *
 * Requires `nix` on PATH. Run with:
 *   npx falsim run examples/nix-http/index.ts
 */

import { defineNode, defineWorkload, readRelativeFile } from "falsim";

export default defineWorkload({
  name: "nix-http-demo",
  network: { latency: "2ms", jitter: "200us" },
  memMib: 256,
  stopWhen: "driver",
  maxVirtual: "20s",
  nodes: {
    api: defineNode({
      ip: "10.0.0.1",
      role: "service",
      packages: ["nixpkgs#python3"],
      command: ["/bin/sh", "/build/api.sh"],
      files: {
        "/build/api.sh": readRelativeFile(import.meta.url, "./api.sh"),
      },
    }),
    client: defineNode({
      ip: "10.0.0.2",
      role: "driver",
      packages: ["nixpkgs#curl"],
      command: ["/bin/sh", "/build/client.sh"],
      files: {
        "/build/client.sh": readRelativeFile(import.meta.url, "./client.sh"),
      },
    }),
  },
});
