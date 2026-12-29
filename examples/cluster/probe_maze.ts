/**
 * Probe Maze: a bug behind a chain of races, for comparing guided vs flat
 * exploration modes. Loaded from `probe_maze/compose.yaml` via typed codegen.
 *
 * Run with:
 *   npx falsim explore examples/cluster/probe_maze.ts --mode guided --branches 2000
 *   npx falsim explore examples/cluster/probe_maze.ts --mode flat --branches 2000
 *   npx falsim run examples/cluster/probe_maze.ts --write-spec /tmp/probe_maze.json
 */

import { defineWorkload } from "falsim";
import { compose } from "./probe_maze/compose.falsim.ts";

export default defineWorkload((args) => {
  const depth =
    typeof args.flags.depth === "string"
      ? Number.parseInt(args.flags.depth, 10)
      : 12;

  return {
    compose,
    services: {
      client: {
        command: ["python3", "-u", "/build/client.py", String(depth)],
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
