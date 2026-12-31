/**
 * Multi-node workload running real Nix packages (`nixpkgs#python3`, `nixpkgs#curl`).
 *
 * Requires `nix` on PATH. Run with:
 *   npx falsim run examples/nix-http/index.ts
 */

import { defineWorkload } from "falsim";
import compose from "./compose.yaml";

export default defineWorkload({ compose });
