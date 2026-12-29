/**
 * Side-effect entrypoint for `node --import falsim/register workload.ts`,
 * enabling direct `import compose from "./compose.yaml"` outside `npx falsim run`.
 */

import { registerComposeImportHook } from "./compose-loader.js";

registerComposeImportHook();
