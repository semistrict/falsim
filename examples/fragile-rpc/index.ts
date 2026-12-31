/**
 * Flaky 2-node RPC workload for `falsim cluster check --nemesis`.
 *
 * Run with:
 *   npx falsim run examples/fragile-rpc/index.ts
 */

import { defineWorkload } from "falsim";
import compose from "./compose.yaml";

export default defineWorkload({ compose });
