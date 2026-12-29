#!/usr/bin/env node

// Stage compiled TypeScript SDK outputs (`sdk/ts/guest/dist`, `sdk/ts/sdk/dist`,
// and `proto/falsim/cluster/v1/cluster.proto`) into `npm/falsim/sdk/` so both
// local pnpm workspace consumers (`import ... from "falsim"` / `"falsim/guest"`)
// and published `npm pack` tarballs resolve identically.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, "..");

const guestDist = path.join(repoRoot, "sdk", "ts", "guest", "dist");
const hostDist = path.join(repoRoot, "sdk", "ts", "sdk", "dist");
const protoFile = path.join(repoRoot, "proto", "falsim", "cluster", "v1", "cluster.proto");
const targetRoot = path.join(repoRoot, "npm", "falsim", "sdk");

if (!fs.existsSync(path.join(guestDist, "index.js"))) {
  throw new Error(`missing ${guestDist}/index.js; run pnpm --filter falsim-guest build first`);
}
if (!fs.existsSync(path.join(hostDist, "index.js"))) {
  throw new Error(`missing ${hostDist}/index.js; run pnpm --filter falsim-sdk build first`);
}

fs.rmSync(targetRoot, { recursive: true, force: true });
fs.mkdirSync(path.join(targetRoot, "proto", "falsim", "cluster", "v1"), { recursive: true });
function copyDistWithoutSourceMaps(srcDir, dstDir) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyDistWithoutSourceMaps(srcPath, dstPath);
    } else if (entry.name.endsWith(".map")) {
      continue;
    } else if (entry.name.endsWith(".js") || entry.name.endsWith(".d.ts")) {
      const content = fs
        .readFileSync(srcPath, "utf8")
        .replace(/\n?\/\/# sourceMappingURL=[^\n]*\n?$/, "\n");
      fs.writeFileSync(dstPath, content, "utf8");
    } else {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

copyDistWithoutSourceMaps(guestDist, path.join(targetRoot, "guest"));
copyDistWithoutSourceMaps(hostDist, path.join(targetRoot, "host"));
fs.copyFileSync(
  protoFile,
  path.join(targetRoot, "proto", "falsim", "cluster", "v1", "cluster.proto"),
);
// Mark ESM package type inside `npm/falsim/sdk/` so Node loads `.js` files as ESM
// even though `npm/falsim/package.json` stays CommonJS for `bin/falsim.js`.
fs.writeFileSync(
  path.join(targetRoot, "package.json"),
  `${JSON.stringify({ type: "module" }, null, 2)}\n`,
  "utf8",
);
