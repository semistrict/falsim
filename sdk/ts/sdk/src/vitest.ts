/**
 * First-principles Vitest integration (`falsim/vitest`) for deterministic VM
 * and cluster simulation testing.
 *
 * Key capabilities:
 * - File-scoped boot + `ready()` hook snapshotted once per test file
 * - Per-test isolation with automatic `restore` (sequential) and `fork`
 *   (automatic under `test.concurrent`, `isolation: "fork"`, or `verifyReplay`)
 * - Hierarchical `.snapshot(name, setup)` derivation for multi-stage suites
 * - Automatic tail-log and cluster-ID forensics attached on test failure
 * - Native `test.explore(...)` for coverage-guided exploration as a test case
 * - Optional custom Vitest matchers (`registerFalsimMatchers`)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

import YAML from "yaml";

import { Cluster, type ExploreOptions, type SnapshotHandle } from "./cluster.js";
import { parseComposeFileMetadata } from "./composeCodegen.js";
import { findFalsimBin } from "./grpcClient.js";
import type { NodeHandle } from "./node.js";
import { configureClusterFromWorkload } from "./runner.js";
import {
  ClusterError,
  leafBranches,
  type ForkBranchResult,
  type ForkRunReport,
  type RunForkTreeOptions,
} from "./types.js";
import {
  composeInputPath,
  isComposeRef,
  isDefinedWorkload,
  workloadToClusterOptions,
  type AnyWorkloadDefinition,
  type ComposeInput,
  type DefinedWorkload,
  type LinkDefinition,
  type NodeDefinition,
  type WorkloadBaseOptions,
} from "./workload.js";

/** Isolation strategy between tests sharing a file-scoped `ready` snapshot. */
export type FalsimIsolationMode = "auto" | "restore" | "fork";

/** Replay verification mode executed automatically after tests. */
export type ReplayVerifyMode = "every" | "none" | false;

/**
 * Opt-in persistent on-disk cache options for file-scoped `ready()` snapshots.
 * When enabled, the warm baseline snapshot is saved to `<dir>/<slug>-<hash>.rwcsnap`
 * and reopened directly via `Cluster.fromSnapshot(...)` on subsequent test runs.
 */
export interface FalsimSnapshotCacheOptions {
  /** Directory storing cached `.rwcsnap` files (default: `<cwd>/.falsim-cache/snapshots`). */
  dir?: string;
  /** Optional user salt appended to the cache key for manual invalidation. */
  key?: string;
  /** Optional extra file or directory paths hashed into the cache key. */
  inputs?: readonly string[];
}

/** Setup context passed to `ready(...)` and `.snapshot(name, setup)` hooks. */
export interface FalsimSetupContext<TNodeName extends string = string> {
  sim: Cluster<TNodeName>;
  cluster: Cluster<TNodeName>;
  nodes: Record<TNodeName, NodeHandle<TNodeName>>;
  node: NodeHandle<TNodeName>;
}

/** Per-test fixtures injected into every Vitest test created by `createFalsimTest`. */
export interface FalsimFixtures<TNodeName extends string = string> {
  /** Active Falsim simulation/cluster handle for this test. */
  sim: Cluster<TNodeName>;
  /** Alias for `sim`. */
  cluster: Cluster<TNodeName>;
  /** Strongly typed node handles keyed by node/service name. */
  nodes: Record<TNodeName, NodeHandle<TNodeName>>;
  /** Primary node handle (sole node in single-node mode, or first node). */
  node: NodeHandle<TNodeName>;
  /** Baseline snapshot taken after `ready()` (or `null` when no snapshot was taken). */
  snapshot: SnapshotHandle | null;
}

/** Minimal structural type for a Vitest test context (`task`, `annotate`, `onTestFailed`). */
export interface VitestTaskContext {
  task?: {
    name?: string;
    result?: { state?: string; errors?: unknown[] };
  };
  annotate?: (message: string, type?: string) => Promise<unknown> | unknown;
  onTestFailed?: (fn: (result: unknown) => void | Promise<void>) => void;
}

type FixtureFn<TVal, TDeps extends object> = (
  deps: TDeps & VitestTaskContext,
  use: (value: TVal) => Promise<void>,
) => Promise<void>;

type FixtureSpec<TVal, TDeps extends object> =
  | FixtureFn<TVal, TDeps>
  | readonly [FixtureFn<TVal, TDeps>, { scope?: "test" | "file" | "worker"; auto?: boolean }];

/** Structural type for Vitest's `test` API (compatible with `vitest` and `vite-plus/test`). */
export interface VitestTestApi<TContext extends object = Record<string, unknown>> {
  (
    name: string,
    fn: (ctx: TContext & VitestTaskContext) => unknown | Promise<unknown>,
    timeout?: number,
  ): void;
  (
    name: string,
    options: Record<string, unknown>,
    fn: (ctx: TContext & VitestTaskContext) => unknown | Promise<unknown>,
  ): void;
  concurrent: VitestTestApi<TContext>;
  sequential: VitestTestApi<TContext>;
  only: VitestTestApi<TContext>;
  skip: VitestTestApi<TContext>;
  fails: VitestTestApi<TContext>;
  skipIf: (condition: unknown) => VitestTestApi<TContext>;
  runIf: (condition: unknown) => VitestTestApi<TContext>;
  todo: (name: string) => void;
  for: <T>(
    cases: readonly T[],
  ) => (
    name: string,
    fn: (value: T, ctx: TContext & VitestTaskContext) => unknown | Promise<unknown>,
    timeout?: number,
  ) => void;
  extend<TExtra extends object>(fixtures: {
    [K in keyof TExtra]: FixtureSpec<TExtra[K], TContext & TExtra>;
  }): VitestTestApi<TContext & TExtra>;
}

/** Shared Vitest integration options accepted by `createFalsimTest`. */
export interface FalsimTestOptions<TNodeName extends string = string> extends WorkloadBaseOptions {
  /**
   * Optional warmup hook run ONCE per test file after `sim.start()`.
   * A VM snapshot is taken immediately after `ready()` completes so every
   * subsequent test starts from that warm state in milliseconds.
   */
  ready?: (ctx: FalsimSetupContext<TNodeName>) => Promise<void> | void;
  /** Name of the baseline snapshot taken after `ready()` (default: `"ready"`). */
  snapshotName?: string;
  /**
   * When `ready` is omitted, set `snapshotOnStart: true` to still boot once
   * per file and snapshot immediately after `sim.start()`.
   */
  snapshotOnStart?: boolean;
  /**
   * Isolation strategy between tests sharing a file-scoped snapshot:
   * - `"auto"` (default): restores in-place sequentially, auto-forks under `test.concurrent` or `verifyReplay`
   * - `"restore"`: always restores in-place (errors if concurrent tests overlap)
   * - `"fork"`: always CoW-forks an isolated cluster per test (independent recording ID & replay)
   */
  isolation?: FalsimIsolationMode;
  /**
   * Automatically verify deterministic replay after tests (`"every"` | `"none"` | `false`).
   * Also honors `process.env.FALSIM_VERIFY_REPLAY`.
   */
  verifyReplay?: ReplayVerifyMode;
  /**
   * Opt-in persistent on-disk cache for the file-scoped `ready()` baseline
   * snapshot (default: `false`). Set `cache: true` or `{ dir, key, inputs }`
   * to persist the warm snapshot across `vp test run` / `vitest` invocations.
   * Set `FALSIM_NO_SNAPSHOT_CACHE=1` to bypass the cache without editing tests.
   */
  cache?: boolean | FalsimSnapshotCacheOptions;
  /** Dump tail logs of every node and cluster diagnostics when a test fails (default: `true`). */
  dumpLogsOnFailure?: boolean;
  /** Number of tail log lines collected per node on failure (default: `30`). */
  tailLogLines?: number;
  /**
   * Optional Vitest `test` function to extend (e.g. from `"vite-plus/test"` or `"vitest"`).
   * When omitted, `falsim/vitest` resolves `vite-plus/test` or `vitest` automatically.
   */
  baseTest?: VitestTestApi;
}

export interface FalsimComposeTestConfig<
  TServiceName extends string = string,
> extends FalsimTestOptions<TServiceName> {
  compose: ComposeInput<TServiceName>;
  services?: Partial<Record<TServiceName, Partial<NodeDefinition>>>;
  links?: readonly LinkDefinition<TServiceName>[];
  node?: undefined;
  nodes?: undefined;
}

export interface FalsimMultiNodeTestConfig<
  TNodes extends Record<string, NodeDefinition> = Record<string, NodeDefinition>,
> extends FalsimTestOptions<Extract<keyof TNodes, string>> {
  nodes: TNodes;
  links?: readonly LinkDefinition<Extract<keyof TNodes, string>>[];
  node?: undefined;
  compose?: undefined;
}

export interface FalsimSingleNodeTestConfig<
  TNodeName extends string = "main",
> extends FalsimTestOptions<TNodeName> {
  node: NodeDefinition & { name?: TNodeName };
  nodes?: undefined;
  compose?: undefined;
  links?: undefined;
}

export interface FalsimSingleShorthandTestConfig<TNodeName extends string = "main">
  extends FalsimTestOptions<TNodeName>, NodeDefinition {
  name?: TNodeName;
  node?: undefined;
  nodes?: undefined;
  compose?: undefined;
  links?: undefined;
}

/** Minimal structural type for a `fast-check` arbitrary (`fc.Arbitrary<T>`). */
export interface FastCheckArbitrary<T = unknown> {
  generate: (...args: never[]) => { readonly value: T };
  canShrinkWithoutContext?: (...args: never[]) => boolean;
}

/** Extracts the generated TypeScript record type from a `fast-check` arbitrary map. */
export type InferArbitraries<TMap extends Record<string, FastCheckArbitrary<unknown>>> = {
  [K in keyof TMap]: TMap[K] extends FastCheckArbitrary<infer V> ? V : unknown;
};

/** Options for snapshot-backed property tests (`test.prop(...)`). */
export interface FalsimPropertyOptions {
  /** Number of property trials to execute (default: `10`). */
  numRuns?: number;
  /** Deterministic RNG seed for `fast-check` (default: `42`). */
  seed?: number;
  /** Maximum shrinking steps on failure (passed to `fast-check`). */
  maxSkipsPerRun?: number;
  /** Vitest test timeout in milliseconds. */
  timeout?: number;
  /** Optional `fast-check` module instance (resolved automatically if installed). */
  fastCheck?: FastCheckModule;
}

export interface FastCheckModule {
  record: (spec: Record<string, unknown>) => unknown;
  asyncProperty: (arb: unknown, predicate: (value: unknown) => Promise<boolean | void>) => unknown;
  assert: (property: unknown, params?: Record<string, unknown>) => Promise<void>;
}

/** Returned Vitest test API augmented with `.snapshot(...)`, `.prop(...)`, and `.explore(...)`. */
export type FalsimTestApi<TNodeName extends string = string> = VitestTestApi<
  FalsimFixtures<TNodeName>
> & {
  /**
   * Derives a child Vitest test API that layers an additional file-scoped
   * setup step + VM snapshot on top of this suite's `ready` hook.
   */
  snapshot(
    name: string,
    setup: (ctx: FalsimSetupContext<TNodeName>) => Promise<void> | void,
    overrides?: Partial<FalsimTestOptions<TNodeName>>,
  ): FalsimTestApi<TNodeName>;

  /**
   * Registers a snapshot-backed property-based Vitest test powered by
   * `fast-check`. Each trial (and each shrinking step on failure) restores
   * the warm baseline snapshot in milliseconds before running the property
   * deterministically, so distributed counterexamples shrink cleanly.
   */
  prop<TArbs extends Record<string, FastCheckArbitrary<unknown>>>(
    title: string,
    arbitraries: TArbs,
    predicate: (
      input: InferArbitraries<TArbs>,
      ctx: FalsimFixtures<TNodeName> & VitestTaskContext,
    ) => Promise<boolean | void> | boolean | void,
    options?: FalsimPropertyOptions,
  ): void;

  /**
   * Registers a Vitest test that runs Falsim coverage-guided exploration
   * (`sim.explore(...)`) and fails if any safety/liveness violation is found.
   */
  explore(title: string, exploreOpts?: ExploreOptions, testOptions?: { timeout?: number }): void;
};

interface SharedClusterState<TNodeName extends string> {
  cluster: Cluster<TNodeName>;
  nodes: Record<TNodeName, NodeHandle<TNodeName>>;
  primaryNode: NodeHandle<TNodeName>;
  snapshot: SnapshotHandle | null;
  snapshotUsedOnce: boolean;
  leased: boolean;
  broken: boolean;
  recordedFailure: string | null;
  anyTestFailed: boolean;
}

/** Resolves the effective replay verification mode from explicit config or env. */
export function resolveVerifyReplayMode(explicit?: ReplayVerifyMode): ReplayVerifyMode {
  if (explicit !== undefined) return explicit;
  const raw = (process.env.FALSIM_VERIFY_REPLAY ?? "").trim().toLowerCase();
  if (raw === "every" || raw === "1" || raw === "true") return "every";
  if (raw === "none") return "none";
  return false;
}

async function loadDefaultVitestTest(): Promise<VitestTestApi | null> {
  // Prefer direct ESM import so Vitest's module runner supplies the active worker instance.
  for (const spec of ["vite-plus/test", "vitest"] as const) {
    try {
      const mod = (await import(spec)) as { test?: VitestTestApi };
      if (mod && typeof mod.test === "function") {
        return mod.test;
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
        const mod = (await import(pathToFileURL(esmPath).href)) as { test?: VitestTestApi };
        if (mod && typeof mod.test === "function") {
          return mod.test;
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

const DEFAULT_VITEST_TEST = await loadDefaultVitestTest();

/** Resolves the active Vitest `test` API from `vite-plus/test` or `vitest`. */
export function resolveVitestBaseTest(explicit?: VitestTestApi): VitestTestApi {
  if (explicit) return explicit;
  if (DEFAULT_VITEST_TEST) return DEFAULT_VITEST_TEST;
  throw new ClusterError(
    "falsim/vitest could not resolve `vite-plus/test` or `vitest`. " +
      "Install vite-plus or vitest, or pass `{ baseTest: test }` explicitly.",
  );
}

function extractFastCheckModule(mod: unknown): FastCheckModule | null {
  if (!mod || typeof mod !== "object") return null;
  const raw = mod as Partial<FastCheckModule> & { default?: Partial<FastCheckModule> };
  const candidate = raw.asyncProperty ? raw : raw.default;
  if (
    candidate &&
    typeof candidate.record === "function" &&
    typeof candidate.asyncProperty === "function" &&
    typeof candidate.assert === "function"
  ) {
    return candidate as FastCheckModule;
  }
  return null;
}

/** Resolves `fast-check` synchronously from the caller workspace when running `test.prop(...)`. */
export function resolveFastCheck(explicit?: FastCheckModule): FastCheckModule {
  if (explicit) return explicit;
  const roots = [path.join(process.cwd(), "package.json"), import.meta.url];
  for (const root of roots) {
    let req: NodeJS.Require;
    try {
      req = createRequire(root);
    } catch {
      continue;
    }
    try {
      const candidate = extractFastCheckModule(req("fast-check"));
      if (candidate) return candidate;
    } catch {
      // Try next root.
    }
  }
  throw new ClusterError(
    "falsim/vitest `test.prop(...)` requires `fast-check`. " +
      "Install `fast-check` as a devDependency or pass `{ fastCheck: fc }` in options.",
  );
}

async function loadFastCheck(explicit?: FastCheckModule): Promise<FastCheckModule> {
  if (explicit) return explicit;
  try {
    const candidate = extractFastCheckModule(await import("fast-check"));
    if (candidate) return candidate;
  } catch {
    // Fall back to cwd-rooted resolution.
  }
  return resolveFastCheck();
}

/** Collects a compact failure forensics report (cluster ID, virtual time, tail logs). */
export async function collectFailureDiagnostics<TNodeName extends string>(
  sim: Cluster<TNodeName>,
  nodes: Record<TNodeName, NodeHandle<TNodeName>>,
  opts: { tailLines?: number; runId?: string } = {},
): Promise<string> {
  const tailLines = opts.tailLines ?? 30;
  const lines: string[] = [];
  if (opts.runId) {
    lines.push(`falsim cluster id: ${opts.runId} (inspect: falsim cluster show ${opts.runId})`);
  }
  if (!sim.isStarted) {
    lines.push("cluster was not started when test failed");
    return lines.join("\n");
  }
  try {
    const st = await sim.status();
    const ns = Number(st.cluster_ns ?? 0);
    lines.push(`virtual time: ${(ns / 1_000_000).toFixed(1)}ms`);
  } catch {
    // Ignore status errors during failure forensics.
  }
  for (const handle of Object.values(nodes) as NodeHandle<TNodeName>[]) {
    try {
      const logLines = await handle.logs();
      const tail = logLines.slice(-tailLines);
      if (tail.length > 0) {
        lines.push(`--- ${handle.name} logs (last ${tail.length} lines) ---`);
        lines.push(...tail);
      }
    } catch (err) {
      lines.push(`--- ${handle.name} logs unavailable: ${String(err)} ---`);
    }
  }
  return lines.join("\n");
}

function buildHandles<TNodeName extends string>(
  cluster: Cluster<TNodeName>,
  names: readonly TNodeName[],
): { nodes: Record<TNodeName, NodeHandle<TNodeName>>; primaryNode: NodeHandle<TNodeName> } {
  const nodes = {} as Record<TNodeName, NodeHandle<TNodeName>>;
  for (const name of names) {
    nodes[name] = cluster.node(name);
  }
  const primaryNode = nodes[names[0]];
  return { nodes, primaryNode };
}

const CACHE_IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  "target",
  ".falsim-cache",
  "dist",
  "__pycache__",
]);

function hashPathInto(hash: crypto.Hash, targetPath: string, label: string): void {
  let st: fs.Stats;
  try {
    st = fs.statSync(targetPath);
  } catch {
    hash.update(`missing:${label}\0`);
    return;
  }
  if (st.isFile()) {
    hash.update(`file:${label}\0`);
    hash.update(fs.readFileSync(targetPath));
    hash.update("\0");
    return;
  }
  if (st.isDirectory()) {
    hash.update(`dir:${label}\0`);
    const entries = fs
      .readdirSync(targetPath, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (CACHE_IGNORE_DIRS.has(entry.name)) continue;
      hashPathInto(hash, path.join(targetPath, entry.name), `${label}/${entry.name}`);
    }
  }
}

function hashExplicitMountContents(
  hash: crypto.Hash,
  baseDir: string,
  nodeMap: Record<string, Partial<NodeDefinition> | undefined>,
): void {
  for (const nodeName of Object.keys(nodeMap).sort()) {
    const nodeDef = nodeMap[nodeName];
    if (!nodeDef || !Array.isArray(nodeDef.mounts)) continue;
    for (const mount of nodeDef.mounts) {
      if (!mount || typeof mount.source !== "string" || !mount.source.trim()) continue;
      const absSource = path.resolve(baseDir, mount.source);
      hashPathInto(hash, absSource, `mount:${nodeName}:${mount.target}`);
    }
  }
}

function ociRootfsUsesVirtioFs(): boolean {
  const raw = (process.env.FALSIM_OCI_ROOTFS ?? "").trim().toLowerCase();
  return !["erofs", "0", "false", "off", "no"].includes(raw);
}

function collectComposeInputPaths(
  composePath: string,
  opts: { skipReadOnlyDirMounts?: boolean; skipVirtioFsBuilds?: boolean } = {},
): {
  paths: string[];
  envVars: Record<string, string>;
} {
  const absCompose = path.resolve(composePath);
  const baseDir = path.dirname(absCompose);
  const paths = new Set<string>([absCompose]);
  const envVars: Record<string, string> = {
    COMPOSE_PROFILES: process.env.COMPOSE_PROFILES ?? "",
    COMPOSE_PROJECT_NAME: process.env.COMPOSE_PROJECT_NAME ?? "",
  };
  const dotEnvPath = path.join(baseDir, ".env");
  if (fs.existsSync(dotEnvPath)) {
    paths.add(dotEnvPath);
  }
  try {
    const rawYaml = fs.readFileSync(absCompose, "utf8");
    // Hash every `${VAR...}` or `$VAR` referenced in the Compose file so
    // changing interpolated host process environment variables invalidates the cache.
    const varRe = /\$\{([A-Za-z_][A-Za-z0-9_]*)|\$\b([A-Za-z_][A-Za-z0-9_]*)/g;
    for (const m of rawYaml.matchAll(varRe)) {
      const varName = m[1] ?? m[2];
      if (varName) {
        envVars[varName] = process.env[varName] ?? "";
      }
    }
    const doc = YAML.parse(rawYaml) as {
      services?: Record<
        string,
        {
          build?: string | { context?: string; dockerfile?: string };
          volumes?: Array<string | { type?: string; source?: string; read_only?: boolean }>;
          env_file?: string | Array<string | { path?: string }>;
          environment?: string[] | Record<string, string | number | boolean | null | undefined>;
          "x-falsim"?: {
            mounts?: Array<{ source?: string; target?: string; read_only?: boolean }>;
          };
        }
      >;
    } | null;
    const services = doc?.services ?? {};
    for (const svc of Object.values(services)) {
      if (!svc || typeof svc !== "object") continue;
      // Hash Compose host-environment passthrough entries (bare list entries
      // without `=` and mapping entries with null/undefined values).
      if (Array.isArray(svc.environment)) {
        for (const entry of svc.environment) {
          if (typeof entry === "string" && !entry.includes("=")) {
            const key = entry.trim();
            if (key) envVars[key] = process.env[key] ?? "";
          }
        }
      } else if (svc.environment && typeof svc.environment === "object") {
        for (const [key, val] of Object.entries(svc.environment)) {
          if (val === null || val === undefined) {
            envVars[key] = process.env[key] ?? "";
          }
        }
      }
      if (!opts.skipVirtioFsBuilds) {
        if (typeof svc.build === "string") {
          paths.add(path.resolve(baseDir, svc.build));
        } else if (svc.build && typeof svc.build === "object") {
          const ctxDir = path.resolve(baseDir, svc.build.context ?? ".");
          paths.add(ctxDir);
          if (typeof svc.build.dockerfile === "string") {
            paths.add(path.resolve(ctxDir, svc.build.dockerfile));
          }
        }
      }
      if (typeof svc.env_file === "string") {
        paths.add(path.resolve(baseDir, svc.env_file));
      } else if (Array.isArray(svc.env_file)) {
        for (const ef of svc.env_file) {
          if (typeof ef === "string") {
            paths.add(path.resolve(baseDir, ef));
          } else if (ef && typeof ef === "object" && typeof ef.path === "string") {
            paths.add(path.resolve(baseDir, ef.path));
          }
        }
      }
      if (Array.isArray(svc["x-falsim"]?.mounts)) {
        for (const m of svc["x-falsim"].mounts) {
          if (typeof m?.source !== "string" || !m.source.trim()) continue;
          const resolvedMount = path.resolve(baseDir, m.source);
          if (opts.skipReadOnlyDirMounts) {
            // Served over virtio-fs `/files` and validated exactly by
            // `FuseReadSet` per fork stage; compose.yaml still hashes the
            // structural mount declaration.
            continue;
          }
          paths.add(resolvedMount);
        }
      }
      if (Array.isArray(svc.volumes)) {
        for (const vol of svc.volumes) {
          let hostSource: string | null = null;
          let isReadOnly = false;
          if (typeof vol === "string") {
            const parts = vol.split(":");
            if (parts.length >= 2) {
              const candidate = parts[0];
              if (candidate.startsWith(".") || candidate.startsWith("/")) {
                hostSource = candidate;
                if (parts.length >= 3) {
                  isReadOnly = parts[2].split(",").some((opt) => opt.trim().toLowerCase() === "ro");
                }
              }
            }
          } else if (
            vol &&
            typeof vol === "object" &&
            vol.type === "bind" &&
            typeof vol.source === "string"
          ) {
            hostSource = vol.source;
            isReadOnly = Boolean(vol.read_only);
          }
          if (hostSource !== null) {
            const resolvedVol = path.resolve(baseDir, hostSource);
            if (opts.skipReadOnlyDirMounts && isReadOnly) {
              try {
                if (fs.statSync(resolvedVol).isDirectory()) {
                  // Served over virtio-fs `/files` and validated exactly by
                  // `FuseReadSet` per fork stage; compose.yaml still hashes the
                  // structural mount declaration.
                  continue;
                }
              } catch {
                // Missing path: fall through and hash missing marker.
              }
            }
            paths.add(resolvedVol);
          }
        }
      }
    }
  } catch {
    // Compose content itself is still hashed via absCompose.
  }
  const sortedEnvVars: Record<string, string> = {};
  for (const k of Object.keys(envVars).sort()) {
    sortedEnvVars[k] = envVars[k];
  }
  return { paths: Array.from(paths).sort(), envVars: sortedEnvVars };
}

function inferNodeNamesFromStatus<TNodeName extends string>(
  status: { nodes?: ReadonlyArray<{ name?: unknown }> },
  fallbackDef: AnyWorkloadDefinition,
): TNodeName[] {
  if (Array.isArray(status.nodes)) {
    const names = (status.nodes as Array<{ name?: unknown }>)
      .map((n) => (typeof n?.name === "string" ? (n.name as TNodeName) : null))
      .filter((n): n is TNodeName => n !== null);
    if (names.length > 0) return names;
  }
  if ("compose" in fallbackDef && fallbackDef.compose !== undefined) {
    const absCompose = path.resolve(composeInputPath(fallbackDef.compose));
    return parseComposeFileMetadata(absCompose).services.map((s) => s.name as TNodeName);
  }
  if ("nodes" in fallbackDef && fallbackDef.nodes !== undefined) {
    return Object.keys(fallbackDef.nodes) as TNodeName[];
  }
  if ("node" in fallbackDef && fallbackDef.node !== undefined) {
    return [(fallbackDef.node.name ?? "main") as TNodeName];
  }
  return [(fallbackDef.name ?? "main") as TNodeName];
}

/**
 * Computes a deterministic content-addressed `.rwcsnap` cache key and path
 * for a file-scoped `ready()` snapshot when `cache` is opted in.
 */
export function resolveSnapshotCacheSpec(
  def: AnyWorkloadDefinition,
  setupChain: ReadonlyArray<{ name: string; fn: (...args: never[]) => unknown }>,
  cacheOption: boolean | FalsimSnapshotCacheOptions | undefined,
  forceKeyframes: boolean,
  extraOpts: { readSetValidated?: boolean } = {},
): { cacheDir: string; cachePath: string; key: string } | null {
  if (!cacheOption) return null;
  if (process.env.FALSIM_NO_SNAPSHOT_CACHE === "1" || process.env.FALSIM_SNAPSHOT_CACHE === "0") {
    return null;
  }

  const opts: FalsimSnapshotCacheOptions = cacheOption === true ? {} : cacheOption;
  const cacheDir = path.resolve(opts.dir ?? path.join(process.cwd(), ".falsim-cache", "snapshots"));
  const hash = crypto.createHash("sha256");
  hash.update("falsim-vitest-snapshot-cache-v2\0");
  hash.update(`${process.platform}:${process.arch}\0`);

  const clusterOpts = workloadToClusterOptions(def);
  if (forceKeyframes && clusterOpts.keyframes === undefined) {
    clusterOpts.keyframes = true;
  }
  const bin = findFalsimBin(clusterOpts.falsimBin);
  hash.update(`bin:${bin}\0`);
  try {
    const st = fs.statSync(bin);
    hash.update(`binStat:${st.size}:${Math.trunc(st.mtimeMs)}\0`);
  } catch {
    // Non-absolute PATH binary.
  }

  // Hash all effective cluster options and FALSIM_* environment overrides so
  // changing seed, schedule, faults, nemesis, or kernel/clock never reuses a
  // mismatched snapshot.
  hash.update(
    JSON.stringify({
      name: clusterOpts.name ?? "",
      subnet: clusterOpts.subnet ?? null,
      latency: clusterOpts.latency ?? null,
      jitter: clusterOpts.jitter ?? null,
      latencyMs: clusterOpts.latencyMs ?? null,
      latencyUs: clusterOpts.latencyUs ?? null,
      jitterMs: clusterOpts.jitterMs ?? null,
      jitterUs: clusterOpts.jitterUs ?? null,
      dropPpm: clusterOpts.dropPpm ?? 0,
      duplicatePpm: clusterOpts.duplicatePpm ?? 0,
      memMib: clusterOpts.memMib ?? null,
      cores: clusterOpts.cores ?? null,
      stopWhen: clusterOpts.stopWhen ?? null,
      packages: clusterOpts.packages ?? [],
      seed: clusterOpts.seed ?? 0,
      schedule: clusterOpts.schedule ?? 0,
      epoch:
        clusterOpts.epoch !== undefined
          ? clusterOpts.epoch
          : `utc-day:${Math.floor(Date.now() / 86_400_000)}`,
      slice: clusterOpts.slice ?? null,
      sliceUs: clusterOpts.sliceUs ?? null,
      schedFuzzPpm: clusterOpts.schedFuzzPpm ?? 0,
      faults: clusterOpts.faults ?? [],
      faultWindowFromMs: clusterOpts.faultWindowFromMs ?? null,
      faultWindowUntilMs: clusterOpts.faultWindowUntilMs ?? null,
      nemesis: clusterOpts.nemesis ?? null,
      nemesisEnabled: clusterOpts.nemesisEnabled ?? null,
      buggify: clusterOpts.buggify ?? false,
      triggerProbes: clusterOpts.triggerProbes ?? [],
      keyframes: clusterOpts.keyframes ?? false,
      cpu: clusterOpts.cpu ?? "",
      clock: clusterOpts.clock ?? "",
      swcount: clusterOpts.swcount ?? "",
      maxVirtual: clusterOpts.maxVirtual ?? null,
      maxVirtualMs: clusterOpts.maxVirtualMs ?? null,
      env: {
        FALSIM_SEED: process.env.FALSIM_SEED ?? "",
        FALSIM_SCHEDULE: process.env.FALSIM_SCHEDULE ?? "",
        FALSIM_NEMESIS: process.env.FALSIM_NEMESIS ?? "",
        FALSIM_BUGGIFY: process.env.FALSIM_BUGGIFY ?? "",
        FALSIM_FAULT_FROM_MS: process.env.FALSIM_FAULT_FROM_MS ?? "",
        FALSIM_FAULT_UNTIL_MS: process.env.FALSIM_FAULT_UNTIL_MS ?? "",
        FALSIM_KEYFRAMES: process.env.FALSIM_KEYFRAMES ?? "",
        FALSIM_CLOCK: process.env.FALSIM_CLOCK ?? "",
        FALSIM_SWCOUNT: process.env.FALSIM_SWCOUNT ?? "",
        FALSIM_KERNEL: process.env.FALSIM_KERNEL ?? "",
        FALSIM_INITRD: process.env.FALSIM_INITRD ?? "",
        FALSIM_OCI_ROOTFS: ociRootfsUsesVirtioFs() ? "virtiofs" : "erofs",
      },
    }),
  );
  hash.update("\0");

  if ("compose" in def && def.compose !== undefined) {
    const absCompose = path.resolve(composeInputPath(def.compose));
    const composeInputs = collectComposeInputPaths(absCompose, {
      skipReadOnlyDirMounts: Boolean(extraOpts.readSetValidated),
      skipVirtioFsBuilds: Boolean(extraOpts.readSetValidated) && ociRootfsUsesVirtioFs(),
    });
    for (const inputPath of composeInputs.paths) {
      hashPathInto(hash, inputPath, path.relative(path.dirname(absCompose), inputPath) || ".");
    }
    hash.update(`composeEnv:${JSON.stringify(composeInputs.envVars)}\0`);
    if (isComposeRef(def.compose) && def.compose.overrides) {
      hash.update(`composeRefOverrides:${JSON.stringify(def.compose.overrides)}\0`);
      if (!extraOpts.readSetValidated) {
        hashExplicitMountContents(hash, path.dirname(absCompose), def.compose.overrides);
      }
    }
    if (def.services) {
      hash.update(`serviceOverrides:${JSON.stringify(def.services)}\0`);
      if (!extraOpts.readSetValidated) {
        hashExplicitMountContents(hash, path.dirname(absCompose), def.services);
      }
    }
    if (def.links) {
      hash.update(`links:${JSON.stringify(def.links)}\0`);
    }
  } else {
    hash.update(`def:${JSON.stringify(def)}\0`);
    if (!extraOpts.readSetValidated) {
      if ("nodes" in def && def.nodes && typeof def.nodes === "object") {
        hashExplicitMountContents(hash, process.cwd(), def.nodes);
      } else if ("node" in def && def.node && typeof def.node === "object") {
        hashExplicitMountContents(hash, process.cwd(), { main: def.node });
      } else {
        hashExplicitMountContents(hash, process.cwd(), { main: def as Partial<NodeDefinition> });
      }
    }
  }

  for (const step of setupChain) {
    hash.update(`setup:${step.name}:${step.fn.toString()}\0`);
  }

  if (opts.key !== undefined) {
    hash.update(`userKey:${opts.key}\0`);
  }
  if (opts.inputs) {
    for (const extra of opts.inputs) {
      const absExtra = path.resolve(extra);
      hashPathInto(hash, absExtra, extra);
    }
  }

  const key = hash.digest("hex").slice(0, 24);
  const rawSlug =
    (clusterOpts.name ??
      (setupChain.length > 0 ? setupChain[setupChain.length - 1].name : "ready")) ||
    "ready";
  const slug = rawSlug.replace(/[^a-zA-Z0-9_-]+/g, "-").slice(0, 40) || "ready";
  return {
    cacheDir,
    cachePath: path.join(cacheDir, `${slug}-${key}.rwcsnap`),
    key,
  };
}

function extractWorkloadDef<TNodeName extends string>(
  config: FalsimTestOptions<TNodeName> & Record<string, unknown>,
): AnyWorkloadDefinition {
  const def: Record<string, unknown> = { ...config };
  delete def.ready;
  delete def.snapshotName;
  delete def.snapshotOnStart;
  delete def.isolation;
  delete def.verifyReplay;
  delete def.cache;
  delete def.dumpLogsOnFailure;
  delete def.tailLogLines;
  delete def.baseTest;
  return def as AnyWorkloadDefinition;
}

async function bootConfiguredCluster<TNodeName extends string>(
  def: AnyWorkloadDefinition,
  forceKeyframes: boolean,
): Promise<{
  cluster: Cluster<TNodeName>;
  nodes: Record<TNodeName, NodeHandle<TNodeName>>;
  primaryNode: NodeHandle<TNodeName>;
  nodeNames: TNodeName[];
}> {
  const clusterOpts = workloadToClusterOptions(def);
  if (forceKeyframes && clusterOpts.keyframes === undefined) {
    clusterOpts.keyframes = true;
  }
  const cluster = new Cluster<TNodeName>(clusterOpts);
  try {
    const configured = await configureClusterFromWorkload(
      cluster as unknown as Cluster<string>,
      def,
    );
    await cluster.start();
    const nodeNames = Object.keys(configured.nodes) as TNodeName[];
    return {
      cluster,
      nodes: configured.nodes as Record<TNodeName, NodeHandle<TNodeName>>,
      primaryNode: configured.primaryNode as NodeHandle<TNodeName>,
      nodeNames,
    };
  } catch (err) {
    await cluster.close().catch(() => {});
    throw err;
  }
}

function buildFalsimTest<TNodeName extends string>(
  config: FalsimTestOptions<TNodeName> & Record<string, unknown>,
  setupChain: ReadonlyArray<{
    name: string;
    fn: (ctx: FalsimSetupContext<TNodeName>) => Promise<void> | void;
  }>,
): FalsimTestApi<TNodeName> {
  const baseTest = resolveVitestBaseTest(config.baseTest);
  const def = extractWorkloadDef(config);
  const isolation = config.isolation ?? "auto";
  const verifyReplay = resolveVerifyReplayMode(config.verifyReplay);
  const dumpLogsOnFailure = config.dumpLogsOnFailure ?? true;
  const tailLogLines = config.tailLogLines ?? 30;
  const useFileSnapshot = setupChain.length > 0 || Boolean(config.snapshotOnStart);

  if (useFileSnapshot && isolation === "restore" && Boolean(verifyReplay)) {
    throw new ClusterError(
      'falsim/vitest: isolation="restore" cannot be combined with verifyReplay because restoring the shared cluster discards earlier tests before replay. Use isolation="auto" (default) or isolation="fork".',
    );
  }

  interface InternalFixtures extends FalsimFixtures<TNodeName> {
    _falsimShared: SharedClusterState<TNodeName> | null;
    _falsimRun: {
      sim: Cluster<TNodeName>;
      nodes: Record<TNodeName, NodeHandle<TNodeName>>;
      node: NodeHandle<TNodeName>;
      getSnapshot: () => Promise<SnapshotHandle | null>;
    };
  }

  const extended = baseTest.extend<InternalFixtures>({
    _falsimShared: [
      // oxlint-disable-next-line eslint/no-empty-pattern -- Vitest requires object destructuring for fixture parameters
      async ({}, use) => {
        if (!useFileSnapshot) {
          await use(null);
          return;
        }
        const forceKeyframes = verifyReplay === "every" || config.keyframes === true;
        const snapLabel =
          setupChain.length > 0
            ? setupChain[setupChain.length - 1].name
            : (config.snapshotName ?? "ready");
        const cacheSpec = resolveSnapshotCacheSpec(def, setupChain, config.cache, forceKeyframes);

        let cluster: Cluster<TNodeName> | null = null;
        let nodes: Record<TNodeName, NodeHandle<TNodeName>> | null = null;
        let primaryNode: NodeHandle<TNodeName> | null = null;
        let snap: SnapshotHandle | null = null;

        if (cacheSpec && fs.existsSync(cacheSpec.cachePath)) {
          const clusterOpts = workloadToClusterOptions(def);
          if (forceKeyframes && clusterOpts.keyframes === undefined) {
            clusterOpts.keyframes = true;
          }
          try {
            const restored = await Cluster.fromSnapshot<TNodeName>(cacheSpec.cachePath, {
              name: clusterOpts.name,
              keyframes: clusterOpts.keyframes,
              echo: clusterOpts.echo,
              clock: clusterOpts.clock,
              cpu: clusterOpts.cpu,
              falsimBin: clusterOpts.falsimBin,
              target: clusterOpts.target,
              socketPath: clusterOpts.socketPath,
            });
            try {
              const restoredStatus = await restored.status();
              const names = inferNodeNamesFromStatus<TNodeName>(restoredStatus, def);
              const handles = buildHandles(restored, names);
              const cachedSnap = await restored.snapshot(snapLabel);
              cachedSnap.seedForkCachePath(cacheSpec.cachePath);
              cluster = restored;
              nodes = handles.nodes;
              primaryNode = handles.primaryNode;
              snap = cachedSnap;
            } catch (err) {
              await restored.close().catch(() => {});
              throw err;
            }
          } catch {
            // Stale or incompatible snapshot cache: discard and fall back to cold boot.
            try {
              fs.rmSync(cacheSpec.cachePath, { force: true });
            } catch {
              // Ignore unlink errors.
            }
          }
        }

        if (!cluster || !nodes || !primaryNode || !snap) {
          const booted = await bootConfiguredCluster<TNodeName>(def, forceKeyframes);
          try {
            for (const step of setupChain) {
              await step.fn({
                sim: booted.cluster,
                cluster: booted.cluster,
                nodes: booted.nodes,
                node: booted.primaryNode,
              });
            }
            snap = await booted.cluster.snapshot(snapLabel);
            if (cacheSpec) {
              fs.mkdirSync(cacheSpec.cacheDir, { recursive: true });
              // Save directly to the final cache path: the Rust server writes
              // atomically AND registers the exact final destination as a GC root.
              await snap.save(cacheSpec.cachePath);
              snap.seedForkCachePath(cacheSpec.cachePath);
            }
          } catch (err) {
            if (dumpLogsOnFailure) {
              const diag = await collectFailureDiagnostics(booted.cluster, booted.nodes, {
                tailLines: tailLogLines,
              });
              if (diag) console.error(`[falsim/vitest] ready() failed:\n${diag}`);
            }
            await booted.cluster.close().catch(() => {});
            throw err;
          }
          cluster = booted.cluster;
          nodes = booted.nodes;
          primaryNode = booted.primaryNode;
        }

        const state: SharedClusterState<TNodeName> = {
          cluster,
          nodes,
          primaryNode,
          snapshot: snap,
          snapshotUsedOnce: false,
          leased: false,
          broken: false,
          recordedFailure: null,
          anyTestFailed: false,
        };

        let fileFinishErr: Error | null = null;
        try {
          await use(state);
        } finally {
          try {
            if (!state.broken && state.cluster.isStarted && !state.cluster.isFinished) {
              const fin = await state.cluster.finish(
                state.anyTestFailed
                  ? {
                      verdict: "failed",
                      ...(state.recordedFailure ? { reason: state.recordedFailure } : {}),
                    }
                  : {},
              );
              if (!state.anyTestFailed && fin.verdict !== "passed") {
                fileFinishErr = new ClusterError(
                  `falsim/vitest cluster verdict failed: ${JSON.stringify(fin.verdict_reasons ?? fin)}`,
                );
              } else if (verifyReplay && !state.anyTestFailed) {
                const rep = await state.cluster.replay({ machine: verifyReplay });
                if (!rep.identical) {
                  fileFinishErr = new ClusterError(
                    `falsim/vitest replay mismatch (${verifyReplay}): ${JSON.stringify(rep)}`,
                  );
                }
              }
            } else if (!state.anyTestFailed && state.cluster.isFinished && state.cluster.result) {
              const res = state.cluster.result;
              if (
                (typeof res.verdict === "string" && res.verdict !== "passed") ||
                (typeof res.failed_leaves === "number" && res.failed_leaves > 0)
              ) {
                fileFinishErr = new ClusterError(
                  `falsim/vitest cluster verdict failed: ${JSON.stringify(res.verdict_reasons ?? res)}`,
                );
              }
            }
          } finally {
            state.snapshot?.cleanupForkCache();
            await state.cluster.close().catch(() => {});
          }
        }
        if (fileFinishErr) throw fileFinishErr;
      },
      { scope: "file" },
    ],

    _falsimRun: async ({ _falsimShared, task, annotate, onTestFailed }, use) => {
      const shared = _falsimShared;
      const testName = task?.name ?? "test";
      let sim: Cluster<TNodeName>;
      let nodes: Record<TNodeName, NodeHandle<TNodeName>>;
      let primaryNode: NodeHandle<TNodeName>;
      let getSnapshot: () => Promise<SnapshotHandle | null> = async () => null;
      let ownsCluster = false;
      let holdsSharedLease = false;

      if (shared && shared.snapshot) {
        const baseSnapshot = shared.snapshot;
        const shouldFork =
          isolation === "fork" ||
          (isolation === "auto" && (shared.leased || Boolean(verifyReplay) || shared.broken));

        if (!shouldFork && shared.leased) {
          throw new ClusterError(
            `falsim/vitest: concurrent test ${JSON.stringify(testName)} cannot share a cluster under isolation="restore". ` +
              `Use isolation="auto" (default) or isolation="fork" for test.concurrent().`,
          );
        }

        if (shouldFork) {
          const safeSlug = testName.replace(/[^a-zA-Z0-9_-]+/g, "-").slice(0, 40) || "branch";
          const forked = await baseSnapshot.fork<TNodeName>({
            name: `${shared.cluster.name ?? "falsim"}-${safeSlug}`,
          });
          try {
            const names = Object.keys(shared.nodes) as TNodeName[];
            const handles = buildHandles(forked, names);
            sim = forked;
            nodes = handles.nodes;
            primaryNode = handles.primaryNode;
            // Lazily bind a local snapshot on `forked` only if the test actually
            // destructures `{ snapshot }` or uses `test.prop(...)`, avoiding extra
            // snapshot overhead on ordinary parallel `test.concurrent(...)` forks.
            let forkedSnap: SnapshotHandle | null = null;
            getSnapshot = async () => {
              if (!forkedSnap) {
                forkedSnap = await forked.snapshot(baseSnapshot.name);
              }
              return forkedSnap;
            };
            ownsCluster = true;
          } catch (err) {
            await forked.close().catch(() => {});
            throw err;
          }
        } else {
          shared.leased = true;
          holdsSharedLease = true;
          if (shared.snapshotUsedOnce) {
            await baseSnapshot.restore();
          }
          shared.snapshotUsedOnce = true;
          sim = shared.cluster;
          nodes = shared.nodes;
          primaryNode = shared.primaryNode;
          getSnapshot = async () => baseSnapshot;
        }
      } else {
        const booted = await bootConfiguredCluster<TNodeName>(
          def,
          verifyReplay === "every" || config.keyframes === true,
        );
        sim = booted.cluster;
        nodes = booted.nodes;
        primaryNode = booted.primaryNode;
        ownsCluster = true;
      }

      let failed = false;
      let diagCollected = false;
      onTestFailed?.(async () => {
        failed = true;
        if (!dumpLogsOnFailure || diagCollected) return;
        diagCollected = true;
        const diag = await collectFailureDiagnostics(sim, nodes, {
          tailLines: tailLogLines,
        });
        if (!diag) return;
        if (typeof annotate === "function") {
          try {
            await annotate(diag, "falsim");
            return;
          } catch {
            // Fall through to stderr if Vitest already closed the test annotation window.
          }
        }
        console.error(`\n[falsim/vitest] diagnostics for "${testName}":\n${diag}`);
      });

      let postTestErr: Error | null = null;
      try {
        await use({ sim, nodes, node: primaryNode, getSnapshot });
      } finally {
        const taskFailed = failed || task?.result?.state === "fail";
        let runId: string | undefined;

        if (taskFailed && shared && holdsSharedLease) {
          shared.anyTestFailed = true;
          shared.recordedFailure ??= `test failed: ${testName}`;
        }

        if (ownsCluster) {
          try {
            if (sim.isStarted && !sim.isFinished) {
              const fin = await sim.finish(
                taskFailed ? { verdict: "failed", reason: `vitest failure: ${testName}` } : {},
              );
              runId = typeof fin.id === "string" ? fin.id : undefined;
              if (!taskFailed && fin.verdict !== "passed") {
                postTestErr = new ClusterError(
                  `falsim/vitest guest/cluster verdict failed for "${testName}": ${JSON.stringify(fin.verdict_reasons ?? fin)}`,
                );
              }
            } else if (!taskFailed && sim.isFinished && sim.result) {
              const res = sim.result;
              runId = typeof res.id === "string" ? res.id : undefined;
              if (
                (typeof res.verdict === "string" && res.verdict !== "passed") ||
                (typeof res.failed_leaves === "number" && res.failed_leaves > 0)
              ) {
                postTestErr = new ClusterError(
                  `falsim/vitest guest/cluster verdict failed for "${testName}": ${JSON.stringify(res.verdict_reasons ?? res)}`,
                );
              }
            }
          } catch (finishErr) {
            // Preserve the original test failure, but never hide finalization
            // errors (which would also skip verifyReplay) on a passing test.
            if (!taskFailed) {
              postTestErr =
                finishErr instanceof Error ? finishErr : new ClusterError(String(finishErr));
            }
          }
        } else if (!taskFailed) {
          // Shared-cluster restore isolation: judge the live timeline BEFORE
          // releasing the lease so the next test's restore() cannot discard
          // guest assertion failures or non-zero exits (#8607, #8608).
          try {
            if (sim.isFinished && sim.result) {
              const res = sim.result;
              if (
                (typeof res.verdict === "string" && res.verdict !== "passed") ||
                (typeof res.failed_leaves === "number" && res.failed_leaves > 0)
              ) {
                postTestErr = new ClusterError(
                  `falsim/vitest guest/cluster verdict failed for "${testName}": ${JSON.stringify(res.verdict_reasons ?? res)}`,
                );
              }
            } else if (sim.isStarted) {
              const st = await sim.status();
              const reasons = Array.isArray(st.failure_reasons)
                ? (st.failure_reasons as string[])
                : [];
              if (reasons.length > 0) {
                postTestErr = new ClusterError(
                  `falsim/vitest guest/cluster verdict failed for "${testName}": ${reasons.join("; ")}`,
                );
              }
            }
          } catch (judgeErr) {
            postTestErr = judgeErr instanceof Error ? judgeErr : new ClusterError(String(judgeErr));
          }
          if (postTestErr && shared && holdsSharedLease) {
            shared.anyTestFailed = true;
            shared.recordedFailure ??= postTestErr.message;
          }
        }

        if (taskFailed && dumpLogsOnFailure && !diagCollected) {
          const diag = await collectFailureDiagnostics(sim, nodes, {
            tailLines: tailLogLines,
            runId,
          });
          if (diag) {
            console.error(`\n[falsim/vitest] diagnostics for "${testName}":\n${diag}`);
          }
        }

        if (ownsCluster) {
          try {
            if (!taskFailed && !postTestErr && verifyReplay) {
              if (!sim.isFinished) {
                postTestErr = new ClusterError(
                  `falsim/vitest could not run requested replay (${verifyReplay}) for "${testName}": cluster was not finalized`,
                );
              } else {
                const rep = await sim.replay({ machine: verifyReplay });
                if (!rep.identical) {
                  postTestErr = new ClusterError(
                    `falsim/vitest replay mismatch (${verifyReplay}) for "${testName}": ${JSON.stringify(rep)}`,
                  );
                }
              }
            }
          } finally {
            await sim.close().catch(() => {});
          }
        } else if (holdsSharedLease && shared) {
          shared.leased = false;
          if (!sim.isStarted || sim.isFinished) {
            shared.broken = true;
          }
        }
      }
      if (postTestErr) throw postTestErr;
    },

    sim: async ({ _falsimRun }, use) => {
      await use(_falsimRun.sim);
    },
    cluster: async ({ _falsimRun }, use) => {
      await use(_falsimRun.sim);
    },
    nodes: async ({ _falsimRun }, use) => {
      await use(_falsimRun.nodes);
    },
    node: async ({ _falsimRun }, use) => {
      await use(_falsimRun.node);
    },
    snapshot: async ({ _falsimRun }, use) => {
      await use(await _falsimRun.getSnapshot());
    },
  });

  const api = extended as unknown as FalsimTestApi<TNodeName>;

  api.snapshot = (name, setup, overrides = {}) => {
    const merged: FalsimTestOptions<TNodeName> & Record<string, unknown> = {
      ...config,
      ...overrides,
    };
    return buildFalsimTest<TNodeName>(merged, [...setupChain, { name, fn: setup }]);
  };

  api.prop = (title, arbitraries, predicate, options = {}) => {
    const runProp = async ({
      sim,
      cluster,
      nodes,
      node,
      snapshot,
      task,
      annotate,
      onTestFailed,
    }: FalsimFixtures<TNodeName> & VitestTaskContext) => {
      const ctx: FalsimFixtures<TNodeName> & VitestTaskContext = {
        sim,
        cluster,
        nodes,
        node,
        snapshot,
        task,
        annotate,
        onTestFailed,
      };
      const fc = await loadFastCheck(options.fastCheck);
      if (!snapshot) {
        throw new ClusterError(
          `test.prop("${title}") requires a baseline snapshot (provide a \`ready\` hook or \`snapshotOnStart: true\` in createFalsimTest)`,
        );
      }
      let trial = 0;
      const prop = fc.asyncProperty(fc.record(arbitraries), async (input) => {
        if (trial > 0) {
          await snapshot.restore();
        }
        trial += 1;
        const out = await predicate(input as never, ctx);
        // Judge guest assertions and node exit statuses at the end of EVERY
        // trial before the next iteration restores over the recorder (#8607).
        if (sim.isFinished && sim.result) {
          const res = sim.result;
          if (
            (typeof res.verdict === "string" && res.verdict !== "passed") ||
            (typeof res.failed_leaves === "number" && res.failed_leaves > 0)
          ) {
            throw new ClusterError(
              `falsim/vitest property "${title}" trial ${trial} failed guest verdict: ${JSON.stringify(res.verdict_reasons ?? res)}`,
            );
          }
        } else if (sim.isStarted) {
          const st = await sim.status();
          const reasons = Array.isArray(st.failure_reasons) ? (st.failure_reasons as string[]) : [];
          if (reasons.length > 0) {
            throw new ClusterError(
              `falsim/vitest property "${title}" trial ${trial} failed guest verdict: ${reasons.join("; ")}`,
            );
          }
        }
        return out;
      });
      await fc.assert(prop, {
        numRuns: options.numRuns ?? 10,
        seed: options.seed ?? 42,
        ...(options.maxSkipsPerRun !== undefined ? { maxSkipsPerRun: options.maxSkipsPerRun } : {}),
      });
    };
    if (options.timeout !== undefined) {
      extended(title, runProp as never, options.timeout);
    } else {
      extended(title, runProp as never);
    }
  };

  api.explore = (title, exploreOpts = {}, testOptions = {}) => {
    const mergedExplore: ExploreOptions = {
      ...config.explore,
      ...exploreOpts,
    };
    const fn = async (ctx: VitestTaskContext) => {
      const cluster = new Cluster<TNodeName>(workloadToClusterOptions(def));
      try {
        await configureClusterFromWorkload(cluster as unknown as Cluster<string>, def);
        const report = await cluster.explore(mergedExplore);
        const verdict = String(report.verdict ?? "passed");
        const failed =
          verdict !== "passed" ||
          report.properties_failed === true ||
          report.failed > 0 ||
          report.errors > 0;
        if (failed) {
          const summary = JSON.stringify(
            {
              verdict,
              total_branches: report.total_branches,
              failed: report.failed,
              errors: report.errors,
              properties_failed: report.properties_failed,
              unmet_properties: report.unmet_properties,
              first_failure: report.first_failure,
              failure_groups: report.failure_groups,
              reproducer_path: report.reproducer_path,
              recorded_run_id: report.recorded_run_id,
            },
            null,
            2,
          );
          if (typeof ctx.annotate === "function") {
            await ctx.annotate(summary, "falsim-explore");
          }
          throw new ClusterError(`falsim explore "${title}" failed:\n${summary}`);
        }
      } finally {
        await cluster.close().catch(() => {});
      }
    };
    if (testOptions.timeout !== undefined) {
      baseTest(title, fn, testOptions.timeout);
    } else {
      baseTest(title, fn);
    }
  };

  return api;
}

// Overloads preserving exact literal `TNodeName` inference across every topology shape.
export function createFalsimTest<TServiceName extends string>(
  config: FalsimComposeTestConfig<TServiceName>,
): FalsimTestApi<TServiceName>;
export function createFalsimTest<TNodes extends Record<string, NodeDefinition>>(
  config: FalsimMultiNodeTestConfig<TNodes>,
): FalsimTestApi<Extract<keyof TNodes, string>>;
export function createFalsimTest<TNodeName extends string = "main">(
  config: FalsimSingleNodeTestConfig<TNodeName>,
): FalsimTestApi<TNodeName>;
export function createFalsimTest<TNodeName extends string = "main">(
  config: FalsimSingleShorthandTestConfig<TNodeName>,
): FalsimTestApi<TNodeName>;
export function createFalsimTest<TNodeName extends string = string>(
  workload: DefinedWorkload,
  options?: FalsimTestOptions<TNodeName>,
): FalsimTestApi<TNodeName>;
export function createFalsimTest(
  configOrWorkload: unknown,
  extraOptions: FalsimTestOptions<string> = {},
): FalsimTestApi<string> {
  let merged: FalsimTestOptions<string> & Record<string, unknown>;
  if (isDefinedWorkload(configOrWorkload)) {
    if (!configOrWorkload.definition) {
      throw new ClusterError(
        "createFalsimTest(workload) requires a static workload definition (not an async CLI factory)",
      );
    }
    merged = {
      ...(configOrWorkload.definition as Record<string, unknown>),
      ...extraOptions,
    };
  } else {
    merged = { ...(configOrWorkload as FalsimTestOptions<string> & Record<string, unknown>) };
  }

  const setupChain: Array<{
    name: string;
    fn: (ctx: FalsimSetupContext<string>) => Promise<void> | void;
  }> = [];
  if (merged.ready) {
    setupChain.push({
      name: merged.snapshotName ?? "ready",
      fn: merged.ready,
    });
  }
  return buildFalsimTest<string>(merged, setupChain);
}

/** Options for `runFalsimForkSuite(...)`. */
export interface FalsimForkSuiteOptions<TNodeName extends string = string>
  extends
    Omit<
      FalsimTestOptions<TNodeName>,
      "ready" | "snapshotName" | "snapshotOnStart" | "isolation" | "baseTest"
    >,
    Omit<RunForkTreeOptions, "cacheDir" | "cacheKey"> {
  compose?: ComposeInput<TNodeName>;
  services?: Partial<Record<TNodeName, Partial<NodeDefinition>>>;
  links?: readonly LinkDefinition<TNodeName>[];
  nodes?: Record<string, NodeDefinition>;
  node?: NodeDefinition & { name?: TNodeName };
}

function collectLeafBranches<TBranch>(
  branches: readonly ForkBranchResult<TBranch>[],
): ForkBranchResult<TBranch>[] {
  const out: ForkBranchResult<TBranch>[] = [];
  for (const b of branches) {
    if (b.children && b.children.length > 0) {
      out.push(...collectLeafBranches(b.children as ForkBranchResult<TBranch>[]));
    } else {
      out.push(b);
    }
  }
  return out;
}

export { leafBranches };

/**
 * Runs a guest-driven `sim.fork(...)` simulation suite (with opt-in persistent
 * on-disk caching of the pre-fork snapshot via `cache: true` and optional
 * `verifyReplay: "every"` verification on every leaf recording).
 */
export async function runFalsimForkSuite<TBranch = unknown, TNodeName extends string = string>(
  config: FalsimForkSuiteOptions<TNodeName> | DefinedWorkload,
  extra: Partial<FalsimForkSuiteOptions<TNodeName>> = {},
): Promise<ForkRunReport<TBranch>> {
  const merged: Record<string, unknown> = isDefinedWorkload(config)
    ? { ...(config.definition as Record<string, unknown>), ...extra }
    : { ...(config as Record<string, unknown>), ...extra };

  const def: Record<string, unknown> = { ...merged };
  for (const k of [
    "cache",
    "verifyReplay",
    "dumpLogsOnFailure",
    "tailLogLines",
    "branchesOverride",
    "maxWorkers",
    "maxDepth",
    "timeoutMs",
    "wallTimeoutMs",
    "keyframes",
    "echo",
    "noCache",
    "noLeafCache",
    "freshSeed",
    "explainCache",
  ]) {
    delete def[k];
  }

  const workloadDef = def as AnyWorkloadDefinition;
  const clusterOpts = workloadToClusterOptions(workloadDef);
  const verifyMode = resolveVerifyReplayMode(merged.verifyReplay as ReplayVerifyMode | undefined);
  const forceKeyframes = Boolean(merged.keyframes ?? verifyMode === "every");
  const cacheSpec = resolveSnapshotCacheSpec(
    workloadDef,
    [],
    merged.cache as boolean | FalsimSnapshotCacheOptions | undefined,
    forceKeyframes,
    { readSetValidated: true },
  );

  const cluster = new Cluster<TNodeName>(clusterOpts);
  try {
    await configureClusterFromWorkload(cluster as unknown as Cluster<string>, workloadDef);
    const report = await cluster.runForkTree<TBranch>({
      cacheDir: cacheSpec?.cacheDir,
      cacheKey: cacheSpec?.key,
      branchesOverride: merged.branchesOverride as readonly unknown[] | undefined,
      maxWorkers: merged.maxWorkers as number | undefined,
      maxDepth: merged.maxDepth as number | undefined,
      timeoutMs: merged.timeoutMs as number | undefined,
      wallTimeoutMs: merged.wallTimeoutMs as number | undefined,
      keyframes: merged.keyframes as boolean | undefined,
      echo: merged.echo as boolean | undefined,
      noCache: merged.noCache as boolean | undefined,
      noLeafCache: merged.noLeafCache as boolean | undefined,
      freshSeed: merged.freshSeed as number | "random" | undefined,
      explainCache: merged.explainCache as boolean | undefined,
    });

    if (verifyMode === "every" || verifyMode === "none") {
      const leaves = collectLeafBranches(report.branches ?? []);
      const ids = leaves
        .map((l) => l.cluster_id)
        .filter((id): id is string => typeof id === "string" && id.length > 0);
      if (ids.length === 0 && report.root_cluster_id) {
        ids.push(report.root_cluster_id);
      }
      for (const id of ids) {
        const rep = await cluster.replay({ cluster: id, machine: verifyMode });
        if (rep.identical !== true) {
          throw new ClusterError(
            `deterministic replay mismatch for forked cluster ${id} (machine=${verifyMode}): ${JSON.stringify(rep)}`,
          );
        }
      }
    }

    return report;
  } finally {
    await cluster.close().catch(() => {});
  }
}

/**
 * Registers Falsim-specific Vitest matchers (`toReplayIdentically`, `toExitWith`)
 * on a Vitest `expect` instance.
 */
export function registerFalsimMatchers(expectApi: {
  extend: (matchers: Record<string, (...args: never[]) => unknown>) => void;
}): void {
  expectApi.extend({
    async toReplayIdentically(
      received: Cluster<string>,
      opts: { machine?: "none" | "every" | string } = {},
    ) {
      const rep = await received.replay({ machine: opts.machine ?? "every" });
      const pass = rep.identical === true;
      return {
        pass,
        message: () =>
          pass
            ? `expected cluster not to replay identically`
            : `expected cluster to replay identically (machine=${opts.machine ?? "every"}), got: ${JSON.stringify(rep)}`,
      };
    },
    async toExitWith(
      received: NodeHandle<string>,
      expectedCode: number,
      opts: { timeout?: import("./duration.js").Duration } = {},
    ) {
      const res = await received.waitExit(opts);
      const pass = Boolean(res.exited) && Number(res.exit_code) === expectedCode;
      return {
        pass,
        message: () =>
          pass
            ? `expected node ${received.name} not to exit with code ${expectedCode}`
            : `expected node ${received.name} to exit with code ${expectedCode}, got ${JSON.stringify(res)}`,
      };
    },
  });
}
