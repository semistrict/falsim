/**
 * Standalone zero-dependency helper executed via `execFileSync` by `objects.ts`
 * on the very first synchronous `Probe`/`Buggify`/`Assertion` call when no
 * async control call (`meta()` / `sim.*`) has flushed pending symbols yet.
 *
 * Reads a JSON string array of symbol names from stdin, sends one
 * `POST /symbols` HTTP/1.1 request to `process.argv[2]` (default
 * `http://falsim`), and writes the host-assigned JSON `ids` array to stdout.
 */

import fs from "node:fs";
import { GuestClient } from "./control.js";

const baseUrl = process.argv[2] ?? "http://falsim";
const raw = fs.readFileSync(0, "utf8");
const names = JSON.parse(raw) as unknown;

if (!Array.isArray(names) || names.some((n) => typeof n !== "string")) {
  process.exit(1);
}

try {
  const ids = await new GuestClient(baseUrl).registerSymbols(names, { timeoutMs: 5_000 });
  process.stdout.write(JSON.stringify(ids));
} catch {
  process.exit(1);
}
