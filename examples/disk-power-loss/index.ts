/**
 * Single-node crash-consistent paravirtual disk (`falsim-blk` / `/dev/rwd0`)
 * demonstration using the declarative TypeScript workload API.
 *
 * Run with:
 *   npx falsim run examples/disk-power-loss/index.ts
 */

import { defineWorkload } from "falsim";
import compose from "./compose.yaml";

export default defineWorkload({ compose, keyframes: false });
