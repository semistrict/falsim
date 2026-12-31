/**
 * Three-node TCP workload driven by the client VM.
 *
 * Run with:
 *   npx falsim run examples/ping-pong/index.ts
 */

import { defineWorkload } from "falsim";
import compose from "./compose.yaml";

export default defineWorkload({ compose, echo: process.env.FALSIM_ECHO === "1" });
