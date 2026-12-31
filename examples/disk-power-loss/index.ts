/**
 * Single-node crash-consistent paravirtual disk (`falsim-blk` / `/dev/rwd0`)
 * demonstration using the declarative TypeScript workload API.
 *
 * Run with:
 *   npx falsim run examples/disk-power-loss/index.ts
 */

import { defineNode, defineWorkload, readRelativeFile } from "falsim";

export default defineWorkload({
  name: "disk-power-loss-demo",
  maxVirtual: "30s",
  keyframes: false,
  stopWhen: "driver",
  nodes: {
    n1: defineNode({
      ip: "10.0.0.1",
      role: "service",
      command: ["/bin/sh", "/build/test_disk.sh"],
      files: {
        "/build/test_disk.sh": readRelativeFile(import.meta.url, "./test_disk.sh"),
      },
      disk: { sizeMib: 16, mount: "/data" },
    }),
    client: defineNode({
      ip: "10.0.0.2",
      role: "driver",
      command: ["/bin/sh", "/build/driver.sh"],
      files: { "/build/driver.sh": readRelativeFile(import.meta.url, "./driver.sh") },
    }),
  },
});
