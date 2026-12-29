/**
 * Centralized host path normalization, URI handling, OCI ref rebasing,
 * Docker build spec normalization, and duration parsing.
 *
 * Every host path field in `@falsim/sdk` flows through `hostPath()`, matching
 * `_host_path()` in `sdk/python/falsim/cluster.py` and the File-Path Bulk I/O
 * conventions in `AGENTS.md`.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import type { DockerBuildInput, PathInput } from "./types.js";

const URI_SCHEME_PREFIXES = [
  "nbd+unix://",
  "cladefs-snap://",
  "http://",
  "https://",
] as const;

const LOCAL_OCI_PREFIXES = [
  "oci-archive:",
  "docker-archive:",
  "oci-dir:",
] as const;

const DURATION_UNITS: Record<string, number> = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86_400,
  w: 7 * 86_400,
};

/** Converts a `string | URL` path input to a plain path string. */
export function toPathString(input: PathInput): string {
  if (input instanceof URL) {
    return fileURLToPath(input);
  }
  return String(input);
}

/** Returns `true` when `raw` starts with a recognized URI scheme. */
export function isUriRef(raw: string): boolean {
  return URI_SCHEME_PREFIXES.some((prefix) => raw.startsWith(prefix));
}

/**
 * Joins `baseDir` and `rel` without lexically collapsing `..`, preserving
 * OS symlink traversal semantics (unlike `path.join` / `path.resolve`).
 */
export function joinPreserveDotDot(baseDir: string, rel: string): string {
  if (!baseDir) return rel;
  if (!rel) return baseDir;
  const trimmedBase = baseDir.endsWith(path.sep) ? baseDir.slice(0, -1) : baseDir;
  return `${trimmedBase}${path.sep}${rel}`;
}

/**
 * Makes a relative host path absolute relative to caller `process.cwd()`
 * without lexically collapsing `..`.
 */
export function prefixCwd(raw: string): string {
  if (isUriRef(raw) || path.isAbsolute(raw)) {
    return raw;
  }
  return joinPreserveDotDot(process.cwd(), raw);
}

/**
 * Central host path resolver: resolves relative paths against `process.cwd()`
 * when talking to a local daemon while preserving URIs and remote paths.
 */
export function hostPath(input: PathInput, isLocalTarget: boolean): string {
  const raw = toPathString(input);
  if (isUriRef(raw)) {
    return raw;
  }
  if (isLocalTarget) {
    return prefixCwd(raw);
  }
  return raw;
}

/**
 * Rebases a relative path against `baseDir` without collapsing `..`.
 */
export function rebaseRelativePath(raw: string, baseDir: string): string {
  if (
    !baseDir ||
    !raw ||
    isUriRef(raw) ||
    path.isAbsolute(raw) ||
    raw.startsWith("~")
  ) {
    return raw;
  }
  if (raw === ".") {
    return baseDir;
  }
  if (raw.startsWith("./")) {
    return joinPreserveDotDot(baseDir, raw.slice(2));
  }
  return joinPreserveDotDot(baseDir, raw);
}

/** Rebases local OCI image refs (`oci-archive:`, `docker-archive:`, `oci-dir:`). */
export function rebaseOciImageRef(ref: string, baseDir: string): string {
  for (const prefix of LOCAL_OCI_PREFIXES) {
    if (ref.startsWith(prefix)) {
      const rest = ref.slice(prefix.length);
      if (rest) {
        return `${prefix}${rebaseRelativePath(rest, baseDir)}`;
      }
      return ref;
    }
  }
  return ref;
}

/** Normalizes local OCI image refs through `hostPath()`. */
export function normalizeOciImageRef(ref: string, isLocalTarget: boolean): string {
  for (const prefix of LOCAL_OCI_PREFIXES) {
    if (ref.startsWith(prefix)) {
      const rest = ref.slice(prefix.length);
      if (rest) {
        return `${prefix}${hostPath(rest, isLocalTarget)}`;
      }
      return ref;
    }
  }
  return ref;
}

/**
 * Resolves filesystem-path cluster selectors against caller cwd for local
 * daemons while preserving symbolic run IDs and names (including names
 * containing `/` such as `"nightly/network"`).
 */
export function resolveLocalClusterSelector(
  selector: string,
  isLocalTarget: boolean,
): string {
  if (!isLocalTarget || !selector || path.isAbsolute(selector)) {
    return selector;
  }
  try {
    if (fs.statSync(path.join(selector, "cluster.json")).isFile()) {
      return prefixCwd(selector);
    }
  } catch {
    // Not a local cluster directory on disk; keep symbolic selector verbatim.
  }
  return selector;
}

/** Normalizes a Dockerfile build input (string/URL context or config object). */
export function normalizeBuildSpec(
  build: DockerBuildInput,
  isLocalTarget: boolean,
): Record<string, unknown> {
  if (typeof build === "string" || build instanceof URL) {
    const rawCtx = toPathString(build);
    if (!rawCtx.trim()) {
      throw new RangeError("build context must not be empty");
    }
    return { context: hostPath(rawCtx, isLocalTarget) };
  }
  if (typeof build !== "object" || build === null) {
    throw new TypeError(
      "build must be a path string/URL or object with context/dockerfile/target/args",
    );
  }
  const rawCtx = build.context !== undefined ? toPathString(build.context) : ".";
  if (!rawCtx.trim()) {
    throw new RangeError("build.context must not be empty");
  }
  const out: Record<string, unknown> = {
    context: hostPath(rawCtx, isLocalTarget),
  };
  if (build.dockerfile !== undefined) {
    const rawDf = toPathString(build.dockerfile);
    if (!rawDf.trim()) {
      throw new RangeError("build.dockerfile must not be empty");
    }
    out.dockerfile = rawDf;
  }
  if (build.target !== undefined) {
    if (!String(build.target).trim()) {
      throw new RangeError("build.target must not be empty");
    }
    out.target = String(build.target);
  }
  if (build.args !== undefined) {
    if (Array.isArray(build.args)) {
      const parsed: Record<string, string> = {};
      for (const item of build.args) {
        const eq = item.indexOf("=");
        if (eq < 0) {
          throw new RangeError(
            `build.args entry ${JSON.stringify(item)} must be in KEY=VALUE form`,
          );
        }
        parsed[item.slice(0, eq)] = item.slice(eq + 1);
      }
      out.args = parsed;
    } else {
      const parsed: Record<string, string> = {};
      for (const [k, v] of Object.entries(build.args)) {
        parsed[String(k)] = String(v);
      }
      out.args = parsed;
    }
  }
  return out;
}

/** Parses a prune duration (seconds or string like `"30m"`, `"24h"`, `"7d"`, `"2w"`). */
export function parseDurationSecs(value: string | number): number {
  if (typeof value === "number") {
    if (!Number.isFinite(value) || Math.trunc(value) <= 0) {
      throw new RangeError("olderThan must be greater than zero");
    }
    return Math.trunc(value);
  }
  const s = String(value).trim();
  if (!s) {
    throw new RangeError("olderThan duration cannot be empty");
  }
  const re = /(\d+)([smhdwSMHDW])/g;
  let pos = 0;
  let total = 0;
  for (const match of s.matchAll(re)) {
    if (match.index !== pos) {
      throw new RangeError(
        `invalid duration ${JSON.stringify(value)} (examples: '30m', '24h', '7d', '2w')`,
      );
    }
    const unit = DURATION_UNITS[match[2].toLowerCase()];
    total += Number.parseInt(match[1], 10) * unit;
    pos = match.index + match[0].length;
  }
  if (pos !== s.length || total <= 0) {
    throw new RangeError(
      `invalid duration ${JSON.stringify(value)} (examples: '30m', '24h', '7d', '2w')`,
    );
  }
  return total;
}

/** Simple POSIX-like shell word splitter for string `entrypoint` overrides. */
export function splitShellWords(input: string): string[] {
  const words: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let hasToken = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      hasToken = true;
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        cur += ch;
      }
      hasToken = true;
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (ch === "\\") {
        escaped = true;
      } else {
        cur += ch;
      }
      hasToken = true;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      hasToken = true;
    } else if (ch === "'") {
      inSingle = true;
      hasToken = true;
    } else if (ch === '"') {
      inDouble = true;
      hasToken = true;
    } else if (/\s/.test(ch)) {
      if (hasToken) {
        words.push(cur);
        cur = "";
        hasToken = false;
      }
    } else {
      cur += ch;
      hasToken = true;
    }
  }
  if (inSingle || inDouble) {
    throw new RangeError(`unterminated quote in entrypoint: ${JSON.stringify(input)}`);
  }
  if (hasToken) {
    words.push(cur);
  }
  return words;
}
