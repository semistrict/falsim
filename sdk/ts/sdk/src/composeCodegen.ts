/**
 * Native Docker Compose parser and TypeScript typed declaration codegen.
 *
 * Parses `compose.yaml` / `docker-compose.yml` (including YAML anchors and
 * `<<` merge keys) and generates a terse `.d.yaml.ts` / `.d.yml.ts` TypeScript
 * declaration file (for `allowArbitraryExtensions: true`) so workloads can
 * write `import compose from "./compose.yaml"` directly with compile-time
 * checked service names across `nodes.*`, `sim.network.partition(...)`,
 * `sim.network.setLink(...)`, and `inspect.openConnection(...)`.
 */

import fs from "node:fs";
import path from "node:path";

import YAML from "yaml";

import { toPathString } from "./paths.js";
import { ClusterError, type PathInput } from "./types.js";

export interface ComposeServiceMeta {
  name: string;
  ip?: string;
  image?: string;
  build?: string | Record<string, unknown>;
  ports: number[];
  role?: string;
  networks: string[];
  profiles: string[];
  volumes: string[];
}

export interface ComposeMetadata {
  name: string;
  composePath: string;
  services: ComposeServiceMeta[];
}

function defaultNameFromComposePath(filePath: string): string {
  const resolved = path.resolve(filePath);
  const parent = path.basename(path.dirname(resolved));
  if (parent && parent !== "." && parent !== path.sep) {
    return parent;
  }
  const base = path.basename(resolved, path.extname(resolved));
  return base || "cluster";
}

function parsePortEntry(entry: unknown): number | null {
  if (typeof entry === "number" && Number.isInteger(entry) && entry > 0 && entry <= 65535) {
    return entry;
  }
  if (typeof entry === "object" && entry !== null && !Array.isArray(entry)) {
    const target = (entry as Record<string, unknown>).target;
    if (typeof target === "number" && Number.isInteger(target) && target > 0 && target <= 65535) {
      return target;
    }
    if (typeof target === "string" && /^\d+$/.test(target.trim())) {
      const n = Number.parseInt(target.trim(), 10);
      if (n > 0 && n <= 65535) return n;
    }
    return null;
  }
  if (typeof entry !== "string") return null;
  // Strip trailing `/tcp` or `/udp` protocol suffix.
  const withoutProto = entry.trim().replace(/\/(tcp|udp)$/i, "");
  // Short syntax: `[ip:][host_port:]container_port` (ignoring port ranges for scalar union).
  const lastColon = withoutProto.lastIndexOf(":");
  const portPart = lastColon >= 0 ? withoutProto.slice(lastColon + 1) : withoutProto;
  if (/^\d+$/.test(portPart)) {
    const n = Number.parseInt(portPart, 10);
    if (n > 0 && n <= 65535) return n;
  }
  return null;
}

function extractPorts(rawPorts: unknown, rawExpose: unknown): number[] {
  const ports = new Set<number>();
  for (const list of [rawPorts, rawExpose]) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      const p = parsePortEntry(item);
      if (p !== null) ports.add(p);
    }
  }
  return Array.from(ports).sort((a, b) => a - b);
}

function extractNetworks(raw: unknown): string[] {
  if (Array.isArray(raw)) return raw.map(String);
  if (raw && typeof raw === "object") return Object.keys(raw as Record<string, unknown>);
  return [];
}

function extractIpv4(rawNetworks: unknown, xFalsim?: Record<string, unknown>): string | undefined {
  if (typeof xFalsim?.ip === "string" && xFalsim.ip.trim()) {
    return xFalsim.ip.trim();
  }
  if (rawNetworks && typeof rawNetworks === "object" && !Array.isArray(rawNetworks)) {
    for (const netVal of Object.values(rawNetworks as Record<string, unknown>)) {
      if (netVal && typeof netVal === "object" && !Array.isArray(netVal)) {
        const ip = (netVal as Record<string, unknown>).ipv4_address;
        if (typeof ip === "string" && ip.trim()) {
          return ip.trim();
        }
      }
    }
  }
  return undefined;
}

function extractVolumes(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .map((item) => {
      if (typeof item === "string") return item;
      if (item && typeof item === "object") {
        const rec = item as Record<string, unknown>;
        return String(rec.target ?? rec.source ?? "");
      }
      return "";
    })
    .filter(Boolean);
}

/**
 * Parses a Docker Compose YAML string and extracts typed service metadata.
 */
export function parseComposeMetadataFromString(
  yamlText: string,
  composePath: string,
): ComposeMetadata {
  let doc: unknown;
  try {
    doc = YAML.parse(yamlText, { merge: true });
  } catch (err) {
    throw new ClusterError(
      `failed to parse Compose YAML ${composePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    throw new ClusterError(`Compose file ${composePath} must be a YAML mapping`);
  }
  const root = doc as Record<string, unknown>;
  const rawServices = root.services;
  if (!rawServices || typeof rawServices !== "object" || Array.isArray(rawServices)) {
    throw new ClusterError(`Compose file ${composePath} defines no \`services\``);
  }

  const serviceEntries = Object.entries(rawServices as Record<string, unknown>);
  if (serviceEntries.length === 0) {
    throw new ClusterError(`Compose file ${composePath} defines no \`services\``);
  }

  const services: ComposeServiceMeta[] = [];
  for (const [svcName, svcVal] of serviceEntries) {
    const svc =
      svcVal && typeof svcVal === "object" && !Array.isArray(svcVal)
        ? (svcVal as Record<string, unknown>)
        : {};
    const xFalsim =
      svc["x-falsim"] && typeof svc["x-falsim"] === "object"
        ? (svc["x-falsim"] as Record<string, unknown>)
        : undefined;
    const role = typeof xFalsim?.role === "string" ? xFalsim.role : undefined;
    const ip = extractIpv4(svc.networks, xFalsim);
    const image = typeof svc.image === "string" ? svc.image : undefined;
    const build =
      typeof svc.build === "string" || (svc.build && typeof svc.build === "object")
        ? (svc.build as string | Record<string, unknown>)
        : undefined;
    const profiles = Array.isArray(svc.profiles) ? svc.profiles.map(String) : [];

    services.push({
      name: svcName,
      ip,
      image,
      build,
      ports: extractPorts(svc.ports, svc.expose),
      role,
      networks: extractNetworks(svc.networks),
      profiles,
      volumes: extractVolumes(svc.volumes),
    });
  }

  const name =
    typeof root.name === "string" && root.name.trim()
      ? root.name.trim()
      : defaultNameFromComposePath(composePath);

  return {
    name,
    composePath,
    services,
  };
}

/**
 * Reads and parses a Docker Compose file from disk.
 */
export function parseComposeFileMetadata(composePath: PathInput): ComposeMetadata {
  const rawPath = toPathString(composePath);
  const text = fs.readFileSync(rawPath, "utf8");
  return parseComposeMetadataFromString(text, rawPath);
}

/**
 * Renders the generated `.d.yaml.ts` / `.d.yml.ts` declaration file for a
 * parsed Compose file.
 *
 * Emits only the typed service names so `compose.yaml` remains the single
 * source of truth with zero duplicated fields or runtime paths.
 */
export function renderComposeCodegen(
  meta: ComposeMetadata,
  opts: {
    sdkImport?: string;
  } = {},
): string {
  const sdkImport = opts.sdkImport ?? "falsim";
  const serviceList = meta.services.map((s) => JSON.stringify(s.name)).join(", ");

  return [
    "// Auto-generated by `falsim codegen`. Do not edit by hand.",
    `import type { ComposeFile } from ${JSON.stringify(sdkImport)};`,
    "",
    `export declare const services: readonly [${serviceList}];`,
    "export type ServiceName = (typeof services)[number];",
    "declare const compose: ComposeFile<ServiceName>;",
    "export default compose;",
    "",
  ].join("\n");
}

/**
 * Computes the default TypeScript arbitrary-extension declaration file path
 * for a Compose file (e.g. `compose.yaml` -> `compose.d.yaml.ts`,
 * `docker-compose.yml` -> `docker-compose.d.yml.ts`).
 */
export function defaultCodegenOutputPath(composePath: PathInput): string {
  const raw = toPathString(composePath);
  const dir = path.dirname(raw);
  const ext = path.extname(raw);
  const stem = path.basename(raw, ext);
  const extNoDot = ext.startsWith(".") ? ext.slice(1) : ext;
  if (!extNoDot) {
    return path.join(dir, `${stem}.d.ts`);
  }
  return path.join(dir, `${stem}.d.${extNoDot}.ts`);
}

/**
 * Generates (or checks) the typed TypeScript declaration file for a Compose file.
 */
export function codegenComposeFile(
  composePath: PathInput,
  opts: {
    outPath?: PathInput;
    sdkImport?: string;
    check?: boolean;
  } = {},
): { outPath: string; content: string; changed: boolean; meta: ComposeMetadata } {
  const absCompose = path.resolve(toPathString(composePath));
  const outPath = path.resolve(
    opts.outPath !== undefined ? toPathString(opts.outPath) : defaultCodegenOutputPath(absCompose),
  );
  const meta = parseComposeFileMetadata(absCompose);
  const content = renderComposeCodegen(meta, {
    sdkImport: opts.sdkImport,
  });

  const existing = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8") : null;
  const changed = existing !== content;

  if (opts.check) {
    return { outPath, content, changed, meta };
  }

  if (changed) {
    const outDir = path.dirname(outPath);
    fs.mkdirSync(outDir, { recursive: true });
    const tmpPath = path.join(
      outDir,
      `.${path.basename(outPath)}.${process.pid}.${Date.now()}.tmp`,
    );
    try {
      fs.writeFileSync(tmpPath, content, "utf8");
      fs.renameSync(tmpPath, outPath);
    } catch (err) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore temp cleanup error.
      }
      throw err;
    }
  }

  return { outPath, content, changed, meta };
}
