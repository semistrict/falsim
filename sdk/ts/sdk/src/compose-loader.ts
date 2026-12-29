/**
 * Node.js ESM import hook that lets TypeScript workloads import Docker Compose
 * files directly (`import compose from "./compose.yaml"`), paired with the
 * `.d.yaml.ts` declarations emitted by `falsim codegen`.
 */

import * as nodeModule from "node:module";
import { fileURLToPath } from "node:url";

import { parseComposeFileMetadata } from "./compose-codegen.js";
import { ClusterError } from "./types.js";

let registered = false;

function isComposeSpecifier(specifier: string): boolean {
  const clean = specifier.split("?")[0].split("#")[0].toLowerCase();
  return clean.endsWith(".yaml") || clean.endsWith(".yml");
}

/**
 * Registers a synchronous Node.js ESM load hook (idempotently) so `.yaml` and
 * `.yml` imports resolve directly to typed `ComposeFile` objects without
 * duplicating Compose contents into generated `.ts` code.
 */
export function registerComposeImportHook(): void {
  if (registered) {
    return;
  }
  const mod = nodeModule as unknown as {
    registerHooks?: (hooks: {
      load?: (
        url: string,
        context: Record<string, unknown>,
        nextLoad: (url: string, context?: Record<string, unknown>) => unknown,
      ) => unknown;
    }) => void;
  };
  if (typeof mod.registerHooks !== "function") {
    throw new ClusterError(
      "importing .yaml/.yml Compose files directly requires Node.js 22.15+ (module.registerHooks)",
    );
  }
  mod.registerHooks({
    load(url, context, nextLoad) {
      if (url.startsWith("file://") && isComposeSpecifier(url)) {
        const composePath = fileURLToPath(url.split("?")[0].split("#")[0]);
        const meta = parseComposeFileMetadata(composePath);
        const serviceNames = meta.services.map((s) => s.name);
        const source = [
          `export const path = ${JSON.stringify(composePath)};`,
          `export const services = Object.freeze(${JSON.stringify(serviceNames)});`,
          `const compose = Object.freeze({ [Symbol.for("falsim.compose")]: true, path, services });`,
          "export default compose;",
          "",
        ].join("\n");
        return {
          format: "module",
          shortCircuit: true,
          source,
        };
      }
      return nextLoad(url, context);
    },
  });
  registered = true;
}
