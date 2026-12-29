/**
 * Vite / Vitest plugin enabling direct typed imports of Docker Compose files
 * (`import compose, { services } from "./compose.yaml"`), paired with
 * `falsim codegen` `.d.yaml.ts` declarations.
 */

import { parseComposeFileMetadata } from "./composeCodegen.js";

export interface FalsimVitePlugin {
  name: string;
  enforce?: "pre" | "post";
  load(
    this: { addWatchFile?: (id: string) => void },
    id: string,
  ): { code: string; map: null } | null;
}

function stripQueryAndHash(id: string): string {
  const q = id.indexOf("?");
  const noQuery = q >= 0 ? id.slice(0, q) : id;
  const h = noQuery.indexOf("#");
  return h >= 0 ? noQuery.slice(0, h) : noQuery;
}

function isComposeYamlId(id: string): boolean {
  const clean = stripQueryAndHash(id).toLowerCase();
  return clean.endsWith(".yaml") || clean.endsWith(".yml");
}

/**
 * Vite / Vitest plugin that compiles `.yaml` / `.yml` Docker Compose imports
 * into typed `ComposeFile` modules (`default`, `path`, `services`) and watches
 * the YAML file for Vitest watch mode.
 */
export function falsimComposePlugin(): FalsimVitePlugin {
  return {
    name: "falsim:compose",
    enforce: "pre",
    load(id) {
      if (!isComposeYamlId(id)) {
        return null;
      }
      const composePath = stripQueryAndHash(id);
      this.addWatchFile?.(composePath);
      const meta = parseComposeFileMetadata(composePath);
      const serviceNames = meta.services.map((s) => s.name);
      const code = [
        `export const path = ${JSON.stringify(composePath)};`,
        `export const services = Object.freeze(${JSON.stringify(serviceNames)});`,
        `const compose = Object.freeze({ [Symbol.for("falsim.compose")]: true, path, services });`,
        "export default compose;",
        "",
      ].join("\n");
      return { code, map: null };
    },
  };
}

/** Alias for `falsimComposePlugin()`. */
export const falsimPlugin = falsimComposePlugin;
