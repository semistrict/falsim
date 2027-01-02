/**
 * Probe Maze: a bug behind a chain of races, for comparing guided vs flat
 * exploration modes. Loaded from `probe-maze/compose.yaml` via typed codegen.
 *
 * Run with:
 *   npx falsim explore examples/probe-maze/index.ts --mode guided --branches 2000
 *   npx falsim explore examples/probe-maze/index.ts --mode flat --branches 2000
 *   npx falsim run examples/probe-maze/index.ts --write-spec /tmp/probe_maze.json
 */

import { defineWorkload } from "falsim";
import compose from "./compose.yaml";
import { SYM } from "./symbols.ts";

export default defineWorkload((args) => {
  const depth = typeof args.flags.depth === "string" ? Number.parseInt(args.flags.depth, 10) : 12;

  return {
    compose,
    symbols: SYM,
    services: {
      client: {
        command: ["node", "/build/client.ts", String(depth)],
      },
    },
    explore: {
      mode: "guided",
      branches: 2000,
      warmMs: 5,
      seed: 1,
    },
  };
});
