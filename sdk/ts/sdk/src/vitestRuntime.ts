import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

import type { VitestTestApi } from "./vitest.js";

interface VitestModule {
  test?: VitestTestApi;
  expect?: { getState(): { testPath?: string } };
}

export async function loadVitest(): Promise<VitestModule | null> {
  // Prefer direct ESM import so Vitest's module runner supplies the active worker instance.
  for (const spec of ["vite-plus/test", "vitest"] as const) {
    try {
      const mod = (await import(spec)) as VitestModule;
      if (mod && typeof mod.test === "function") {
        return mod;
      }
    } catch {
      // Try next specifier.
    }
  }
  // Fallback for monorepo / linked-package installs: resolve ESM entry from cwd.
  try {
    const req = createRequire(path.join(process.cwd(), "package.json"));
    for (const spec of ["vite-plus/test", "vitest"] as const) {
      try {
        const resolved = req.resolve(spec);
        const esmPath = resolved.endsWith(".cjs") ? resolved.replace(/\.cjs$/, ".js") : resolved;
        const mod = (await import(pathToFileURL(esmPath).href)) as VitestModule;
        if (mod && typeof mod.test === "function") {
          return mod;
        }
      } catch {
        // Try next specifier.
      }
    }
  } catch {
    // Running outside Vitest (callers may pass `{ baseTest }` explicitly).
  }
  return null;
}

// The host SDK only loads the optional runner inside Vitest. A worker may
// execute multiple files, so read expect.getState() at construction time.
export const activeVitest = process.env.VITEST ? await loadVitest() : null;
