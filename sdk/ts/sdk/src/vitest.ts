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

import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { Cluster, type ExploreOptions, type SnapshotHandle } from "./cluster.js";
import type { NodeHandle } from "./node.js";
import { configureClusterFromWorkload } from "./runner.js";
import { ClusterError } from "./types.js";
import {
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

export interface FalsimSingleShorthandTestConfig extends FalsimTestOptions<"main">, NodeDefinition {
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

function extractWorkloadDef<TNodeName extends string>(
  config: FalsimTestOptions<TNodeName> & Record<string, unknown>,
): AnyWorkloadDefinition {
  const def: Record<string, unknown> = { ...config };
  delete def.ready;
  delete def.snapshotName;
  delete def.snapshotOnStart;
  delete def.isolation;
  delete def.verifyReplay;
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

  interface InternalFixtures extends FalsimFixtures<TNodeName> {
    _falsimShared: SharedClusterState<TNodeName> | null;
    _falsimRun: {
      sim: Cluster<TNodeName>;
      nodes: Record<TNodeName, NodeHandle<TNodeName>>;
      node: NodeHandle<TNodeName>;
      snapshot: SnapshotHandle | null;
    };
  }

  const extended = baseTest.extend<InternalFixtures>({
    _falsimShared: [
      // oxlint-disable-next-line eslint/no-empty-pattern
      async ({}, use) => {
        if (!useFileSnapshot) {
          await use(null);
          return;
        }
        const booted = await bootConfiguredCluster<TNodeName>(
          def,
          verifyReplay === "every" || config.keyframes === true,
        );
        let snap: SnapshotHandle | null = null;
        try {
          for (const step of setupChain) {
            await step.fn({
              sim: booted.cluster,
              cluster: booted.cluster,
              nodes: booted.nodes,
              node: booted.primaryNode,
            });
          }
          const snapLabel =
            setupChain.length > 0
              ? setupChain[setupChain.length - 1].name
              : (config.snapshotName ?? "ready");
          snap = await booted.cluster.snapshot(snapLabel);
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

        const state: SharedClusterState<TNodeName> = {
          cluster: booted.cluster,
          nodes: booted.nodes,
          primaryNode: booted.primaryNode,
          snapshot: snap,
          snapshotUsedOnce: false,
          leased: false,
          broken: false,
          recordedFailure: null,
          anyTestFailed: false,
        };

        let fileReplayErr: Error | null = null;
        try {
          await use(state);
        } finally {
          try {
            if (!state.broken && state.cluster.isStarted && !state.cluster.isFinished) {
              await state.cluster.finish({
                verdict: state.anyTestFailed ? "failed" : "passed",
                ...(state.recordedFailure ? { reason: state.recordedFailure } : {}),
              });
              if (verifyReplay && !state.anyTestFailed) {
                const rep = await state.cluster.replay({ machine: verifyReplay });
                if (!rep.identical) {
                  fileReplayErr = new ClusterError(
                    `falsim/vitest replay mismatch (${verifyReplay}): ${JSON.stringify(rep)}`,
                  );
                }
              }
            }
          } finally {
            state.snapshot?.cleanupForkCache();
            await state.cluster.close().catch(() => {});
          }
        }
        if (fileReplayErr) throw fileReplayErr;
      },
      { scope: "file" },
    ],

    _falsimRun: async ({ _falsimShared, task, annotate, onTestFailed }, use) => {
      const shared = _falsimShared;
      const testName = task?.name ?? "test";
      let sim: Cluster<TNodeName>;
      let nodes: Record<TNodeName, NodeHandle<TNodeName>>;
      let primaryNode: NodeHandle<TNodeName>;
      let snapshot: SnapshotHandle | null = null;
      let ownsCluster = false;
      let holdsSharedLease = false;

      if (shared && shared.snapshot) {
        snapshot = shared.snapshot;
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
          const forked = await shared.snapshot.fork<TNodeName>({
            name: `${shared.cluster.name ?? "falsim"}-${safeSlug}`,
          });
          try {
            const names = Object.keys(shared.nodes) as TNodeName[];
            const handles = buildHandles(forked, names);
            sim = forked;
            nodes = handles.nodes;
            primaryNode = handles.primaryNode;
            // Bind the test's `snapshot` handle to the forked cluster so in-test
            // `snapshot.restore()` and `test.prop(...)` roll back `sim`, not `shared.cluster`.
            snapshot = await forked.snapshot(shared.snapshot.name);
            ownsCluster = true;
          } catch (err) {
            await forked.close().catch(() => {});
            throw err;
          }
        } else {
          shared.leased = true;
          holdsSharedLease = true;
          if (shared.snapshotUsedOnce) {
            await shared.snapshot.restore();
          }
          shared.snapshotUsedOnce = true;
          sim = shared.cluster;
          nodes = shared.nodes;
          primaryNode = shared.primaryNode;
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

      let replayErr: Error | null = null;
      try {
        await use({ sim, nodes, node: primaryNode, snapshot });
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
              const fin = await sim.finish({
                verdict: taskFailed ? "failed" : "passed",
                ...(taskFailed ? { reason: `vitest failure: ${testName}` } : {}),
              });
              runId = typeof fin.id === "string" ? fin.id : undefined;
            }
          } catch {
            // Preserve original test failure if finish fails.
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
            if (!taskFailed && verifyReplay && sim.isFinished) {
              const rep = await sim.replay({ machine: verifyReplay });
              if (!rep.identical) {
                replayErr = new ClusterError(
                  `falsim/vitest replay mismatch (${verifyReplay}) for "${testName}": ${JSON.stringify(rep)}`,
                );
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
      if (replayErr) throw replayErr;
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
      await use(_falsimRun.snapshot);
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
        return await predicate(input as never, ctx);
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
        if (verdict !== "passed") {
          const summary = JSON.stringify(
            {
              verdict,
              violations: report.violations,
              reproducer: report.reproducer,
              branches_run: report.branches_run,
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
export function createFalsimTest(config: FalsimSingleShorthandTestConfig): FalsimTestApi<"main">;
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
