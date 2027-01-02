/** Run and replay suites whose tests execute inside the guest. */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import YAML from "yaml";

import { Cluster } from "./cluster.js";
import { findFalsimBin } from "./grpcClient.js";
import {
  configureClusterFromWorkload,
  parseWorkloadArgs,
  resolveWorkloadDefinition,
} from "./runner.js";
import { activeVitest, loadVitest } from "./vitestRuntime.js";
import { normalizeSymbols } from "./symbols.js";
import {
  ClusterError,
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

/** Replay verification mode executed automatically after tests. */
export type ReplayVerifyMode = "every" | "none" | false;

/** Opt in to reusing a guest fork snapshot in the test file's recording store. */
export interface FalsimSnapshotCacheOptions {
  /** Optional user salt appended to the cache key for manual invalidation. */
  key?: string;
  /** Optional extra file or directory paths hashed into the cache key. */
  inputs?: readonly string[];
}

/** Resolves the effective replay verification mode from explicit config or env. */
export function resolveVerifyReplayMode(explicit?: ReplayVerifyMode): ReplayVerifyMode {
  if (explicit !== undefined) return explicit;
  const raw = (process.env.FALSIM_VERIFY_REPLAY ?? "").trim().toLowerCase();
  if (raw === "every" || raw === "1" || raw === "true") return "every";
  if (raw === "none") return "none";
  return false;
}

const vitest = activeVitest ?? (await loadVitest());
const CACHE_IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  "target",
  ".falsim",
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

function collectComposeInputPaths(composePath: string): {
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
          volumes?: Array<string | { type?: string; source?: string }>;
          env_file?: string | Array<string | { path?: string }>;
          environment?: string[] | Record<string, string | number | boolean | null | undefined>;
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
      if (typeof svc.build === "string") {
        paths.add(path.resolve(baseDir, svc.build));
      } else if (svc.build && typeof svc.build === "object") {
        const ctxDir = path.resolve(baseDir, svc.build.context ?? ".");
        paths.add(ctxDir);
        if (typeof svc.build.dockerfile === "string") {
          paths.add(path.resolve(ctxDir, svc.build.dockerfile));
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
      // The server checks only inputs observed by the saved guest. Walking
      // bind mounts here would read the whole checkout before the first boot.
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

/** Compute the input key used by the entry point's snapshot cache. */
export function resolveSnapshotCacheSpec(
  def: AnyWorkloadDefinition,
  cacheOption: boolean | FalsimSnapshotCacheOptions | undefined,
  forceKeyframes: boolean,
): { key: string } | null {
  if (!cacheOption) return null;
  if (process.env.FALSIM_NO_SNAPSHOT_CACHE === "1" || process.env.FALSIM_SNAPSHOT_CACHE === "0") {
    return null;
  }

  const opts: FalsimSnapshotCacheOptions = cacheOption === true ? {} : cacheOption;
  const hash = crypto.createHash("sha256");
  hash.update("falsim-vitest-snapshot-cache-v3\0");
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
      symbols: normalizeSymbols(clusterOpts.symbols),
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
      },
    }),
  );
  hash.update("\0");

  if ("compose" in def && def.compose !== undefined) {
    const absCompose = path.resolve(composeInputPath(def.compose));
    const composeInputs = collectComposeInputPaths(absCompose);
    for (const inputPath of composeInputs.paths) {
      hashPathInto(hash, inputPath, path.relative(path.dirname(absCompose), inputPath) || ".");
    }
    hash.update(`composeEnv:${JSON.stringify(composeInputs.envVars)}\0`);
    if (isComposeRef(def.compose) && def.compose.overrides) {
      hash.update(`composeRefOverrides:${JSON.stringify(def.compose.overrides)}\0`);
    }
    if (def.services) {
      hash.update(`serviceOverrides:${JSON.stringify(def.services)}\0`);
    }
    if (def.links) {
      hash.update(`links:${JSON.stringify(def.links)}\0`);
    }
  } else {
    hash.update(`def:${JSON.stringify(def)}\0`);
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

  return { key: hash.digest("hex").slice(0, 24) };
}

/** Options for `runFalsimForkSuite(...)`. */
export interface FalsimForkSuiteOptions<TNodeName extends string = string>
  extends WorkloadBaseOptions, Omit<RunForkTreeOptions, "cacheKey"> {
  cache?: boolean | FalsimSnapshotCacheOptions;
  verifyReplay?: ReplayVerifyMode;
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

/**
 * Runs a guest-driven `sim.fork(...)` simulation suite (with opt-in persistent
 * on-disk caching of the pre-fork snapshot via `cache: true` and optional
 * `verifyReplay: "every"` verification on every leaf recording).
 */
export async function runFalsimForkSuite<TBranch = unknown, TNodeName extends string = string>(
  config: FalsimForkSuiteOptions<TNodeName> | DefinedWorkload,
  extra: Partial<FalsimForkSuiteOptions<TNodeName>> = {},
): Promise<ForkRunReport<TBranch>> {
  const definition = isDefinedWorkload(config)
    ? await resolveWorkloadDefinition(config, parseWorkloadArgs([]))
    : config;
  const merged: Record<string, unknown> = { ...definition, ...extra };

  const def: Record<string, unknown> = { ...merged };
  for (const k of [
    "cache",
    "verifyReplay",
    "branchesOverride",
    "maxWorkers",
    "maxDepth",
    "timeoutMs",
    "wallTimeoutMs",
    "keyframes",
    "echo",
  ]) {
    delete def[k];
  }

  def.entryPoint ??= vitest?.expect?.getState().testPath;
  const workloadDef = def as AnyWorkloadDefinition;
  const clusterOpts = workloadToClusterOptions(workloadDef);
  const verifyMode = resolveVerifyReplayMode(merged.verifyReplay as ReplayVerifyMode | undefined);
  const keyframes =
    (merged.keyframes as boolean | undefined) ?? (verifyMode === "every" ? true : undefined);
  const cacheSpec = resolveSnapshotCacheSpec(
    workloadDef,
    merged.cache as boolean | FalsimSnapshotCacheOptions | undefined,
    Boolean(keyframes),
  );

  const cluster = new Cluster<TNodeName>(clusterOpts);
  try {
    await configureClusterFromWorkload(cluster as unknown as Cluster<string>, workloadDef);
    const report = await cluster.runForkTree<TBranch>({
      cacheKey: cacheSpec?.key ?? workloadDef.cacheKey,
      branchesOverride: merged.branchesOverride as readonly unknown[] | undefined,
      maxWorkers: merged.maxWorkers as number | undefined,
      maxDepth: merged.maxDepth as number | undefined,
      timeoutMs: merged.timeoutMs as number | undefined,
      wallTimeoutMs: merged.wallTimeoutMs as number | undefined,
      keyframes,
      echo: merged.echo as boolean | undefined,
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

    await workloadDef.afterRun?.(report);
    return report;
  } finally {
    await cluster.close().catch(() => {});
  }
}

/**
 * Registers the `toReplayIdentically` matcher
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
  });
}
