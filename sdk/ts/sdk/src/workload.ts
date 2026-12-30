/**
 * Declarative workload descriptor DSL (`defineWorkload`, `defineNode`,
 * `defineCompose`, `defineNemesis`, `defineDiskFaults`, `defineBranch`).
 *
 * Works uniformly for single-machine workloads, multi-node workloads, and
 * Docker Compose-backed stacks (with optional typed codegen from
 * `falsim codegen compose.yaml`).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import type { Cluster, ClusterOptions, ExploreOptions } from "./cluster.js";
import type { Duration } from "./duration.js";
import type { EbpfInput } from "./ebpf.js";
import type { NodeHandle } from "./node.js";
import { toPathString } from "./paths.js";
import {
  BranchConfig,
  DiskFaults,
  Nemesis,
  type BranchConfigInput,
  type DiskFaultsConfig,
  type LinkOptions,
  type NemesisConfig,
  type NemesisInput,
  type NetworkOptions,
  type NodeOptions,
  type PathInput,
} from "./types.js";

export const WORKLOAD_BRAND = Symbol.for("falsim.workload");
export const COMPOSE_BRAND = Symbol.for("falsim.compose");

/** Declarative definition of one machine/node. */
export interface NodeDefinition extends NodeOptions {
  /** Optional explicit name (used in single-node mode; inferred from map key in multi-node mode). */
  name?: string;
  command?: string | readonly string[] | null;
}

/** Declarative link override between two named nodes. */
export interface LinkDefinition<TNodeName extends string = string> extends LinkOptions {
  from: TNodeName;
  to: TNodeName;
}

/** Typed Docker Compose file handle (imported from `.yaml`/`.yml` or created via `defineCompose`). */
export interface ComposeFile<TServiceName extends string = string> {
  readonly [COMPOSE_BRAND]: true;
  readonly path: PathInput;
  readonly name?: string;
  readonly services?: readonly TServiceName[];
  readonly overrides?: Partial<Record<TServiceName, Partial<NodeDefinition>>>;
}

/** Alias for `ComposeFile` for callers creating references with `defineCompose`. */
export type ComposeRef<TServiceName extends string = string> = ComposeFile<TServiceName>;

export type ComposeInput<TServiceName extends string = string> =
  | PathInput
  | ComposeFile<TServiceName>;

export type ServiceNameOf<TCompose> = TCompose extends ComposeFile<infer S> ? S : string;

/** Parsed CLI arguments passed to `workload.run(ctx)` and workload factories. */
export interface WorkloadCliArgs {
  /** Raw arguments after the workload file path. */
  raw: string[];
  /** Positional arguments (not starting with `--`). */
  positionals: string[];
  /** Parsed `--flag` / `--key=value` / `--key value` map (booleans or strings). */
  flags: Record<string, string | boolean>;
  /** Selected `--scenario <name>` if provided. */
  scenario?: string;
}

/** Execution context passed to `workload.run(ctx)` and scenario handlers. */
export interface WorkloadContext<TNodeName extends string = string> {
  /** Primary simulation controller (same instance as `cluster`). */
  sim: Cluster<TNodeName>;
  /** Alias for `sim`. */
  cluster: Cluster<TNodeName>;
  /** Strongly-typed node handles keyed by node/service name. */
  nodes: Record<TNodeName, NodeHandle<TNodeName>>;
  /** Primary node handle (the sole node in single-node mode, or first node otherwise). */
  node: NodeHandle<TNodeName>;
  /** CLI arguments passed to `falsim run <workload.ts> [args...]`. */
  args: WorkloadCliArgs;
  /** Active scenario name, if any. */
  scenario?: string;
}

export type WorkloadRunFn<TNodeName extends string = string> = (
  ctx: WorkloadContext<TNodeName>,
) => Promise<unknown> | unknown;

/** Shared cluster/runtime options available on every workload definition. */
export interface WorkloadBaseOptions {
  entryPoint?: PathInput;
  name?: string;
  description?: string;
  network?: NetworkOptions;
  memMib?: number;
  cores?: number;
  stopWhen?: string;
  maxVirtual?: Duration;
  maxVirtualMs?: number;
  slice?: Duration;
  sliceUs?: number;
  schedFuzzPpm?: number;
  packages?: readonly string[];
  seed?: number;
  schedule?: number;
  epoch?: number;
  faults?: readonly Record<string, unknown>[];
  faultWindowFromMs?: number;
  faultWindowUntilMs?: number;
  nemesis?: NemesisInput;
  nemesisEnabled?: boolean;
  buggify?: boolean;
  triggerProbes?: readonly string[];
  /** Cluster-wide declarative eBPF programs attached by `falsim-init` on every node. */
  ebpf?: EbpfInput;
  keyframes?: boolean;
  echo?: boolean;
  wallTimeout?: Duration;
  wallTimeoutMs?: number;
  clockSource?: string;
  swcount?: string;
  cpu?: string;
  falsimBin?: string;
  target?: string;
  socketPath?: string;
  dedicated?: boolean;
  backend?: string;
  hotbedUrl?: string;
  /**
   * Whether the runner automatically starts the workload before invoking `run(ctx)`.
   * Defaults to `true` whenever a topology (`node`, `nodes`, `compose`, or shorthand
   * `image`/`build`/`command`/`root`) is declared. Set `false` to inspect or customize
   * `cluster` before calling `await cluster.start()`.
   */
  autoStart?: boolean;
  /** Default options for `falsim explore <workload.ts>`. */
  explore?: ExploreOptions;
}

/** Single-machine shorthand workload (no cluster boilerplate needed). */
export interface SingleShorthandWorkload<TNodeName extends string = "main">
  extends WorkloadBaseOptions, NodeDefinition {
  name?: TNodeName;
  node?: undefined;
  nodes?: undefined;
  compose?: undefined;
  links?: undefined;
  run?: WorkloadRunFn<TNodeName>;
  scenarios?: Record<string, WorkloadRunFn<TNodeName>>;
}

/** Single-machine workload using an explicit `node: defineNode(...)`. */
export interface SingleNodeWorkload<TNodeName extends string = "main"> extends WorkloadBaseOptions {
  node: NodeDefinition & { name?: TNodeName };
  nodes?: undefined;
  compose?: undefined;
  links?: undefined;
  run?: WorkloadRunFn<TNodeName>;
  scenarios?: Record<string, WorkloadRunFn<TNodeName>>;
}

/** Multi-node workload with a declarative keyed `nodes` map (keys become literal types). */
export interface MultiNodeWorkload<
  TNodes extends Record<string, NodeDefinition> = Record<string, NodeDefinition>,
> extends WorkloadBaseOptions {
  nodes: TNodes;
  node?: undefined;
  compose?: undefined;
  links?: readonly LinkDefinition<Extract<keyof TNodes, string>>[];
  run?: WorkloadRunFn<Extract<keyof TNodes, string>>;
  scenarios?: Record<string, WorkloadRunFn<Extract<keyof TNodes, string>>>;
}

/** Docker Compose-backed workload (typed when using a `falsim codegen` schema). */
export interface ComposeWorkload<TServiceName extends string = string> extends WorkloadBaseOptions {
  compose: ComposeInput<TServiceName>;
  /** Optional per-service overrides merged onto the Compose topology. */
  services?: Partial<Record<TServiceName, Partial<NodeDefinition>>>;
  links?: readonly LinkDefinition<TServiceName>[];
  node?: undefined;
  nodes?: undefined;
  run?: WorkloadRunFn<TServiceName>;
  scenarios?: Record<string, WorkloadRunFn<TServiceName>>;
}

/** Custom/inspect-only workload (no auto-booted topology; e.g. historical fork inspection). */
export interface CustomWorkload extends WorkloadBaseOptions {
  node?: undefined;
  nodes?: undefined;
  compose?: undefined;
  image?: undefined;
  build?: undefined;
  command?: undefined;
  root?: undefined;
  run?: (ctx: { args: WorkloadCliArgs; scenario?: string }) => Promise<unknown> | unknown;
  scenarios?: Record<
    string,
    (ctx: { args: WorkloadCliArgs; scenario?: string }) => Promise<unknown> | unknown
  >;
}

export type AnyWorkloadDefinition =
  | SingleShorthandWorkload<string>
  | SingleNodeWorkload<string>
  | MultiNodeWorkload<Record<string, NodeDefinition>>
  | ComposeWorkload<string>
  | CustomWorkload;

/** Factory returning a workload definition from parsed CLI arguments. */
export type WorkloadFactory<TDef = AnyWorkloadDefinition> = (
  args: WorkloadCliArgs,
) => TDef | Promise<TDef>;

export interface DefinedWorkload<TDef = unknown> {
  readonly [WORKLOAD_BRAND]: true;
  readonly definition?: TDef;
  readonly factory?: WorkloadFactory<TDef>;
}

/** Declares a single machine/node with full TypeScript type checking. */
export function defineNode<T extends NodeDefinition>(spec: T): T {
  return spec;
}

/** Declares a nemesis fault-injection profile. */
export function defineNemesis(config: NemesisConfig = {}): Nemesis {
  return new Nemesis(config);
}

/** Declares a paravirtual disk fault-injection profile. */
export function defineDiskFaults(config: DiskFaultsConfig = {}): DiskFaults {
  return new DiskFaults(config);
}

/** Declares a checkpoint rewind branch perturbation profile. */
export function defineBranch(config: BranchConfigInput = {}): BranchConfig {
  return new BranchConfig(config);
}

/**
 * Declares a Docker Compose-backed topology reference manually (when not
 * importing `.yaml`/`.yml` directly).
 */
export function defineCompose<TServiceName extends string = string>(
  composePath: PathInput,
  meta: {
    name?: string;
    services?: readonly TServiceName[];
    overrides?: Partial<Record<TServiceName, Partial<NodeDefinition>>>;
  } = {},
): ComposeFile<TServiceName> {
  return {
    [COMPOSE_BRAND]: true,
    path: composePath,
    name: meta.name,
    services: meta.services,
    overrides: meta.overrides,
  };
}

/** Checks whether a value is a `ComposeFile` (from a `.yaml` import or `defineCompose`). */
export function isComposeRef(val: unknown): val is ComposeFile<string> {
  return Boolean(val && typeof val === "object" && COMPOSE_BRAND in val);
}

/** Checks whether a value is a `DefinedWorkload` created by `defineWorkload`. */
export function isDefinedWorkload(val: unknown): val is DefinedWorkload {
  return Boolean(val && typeof val === "object" && WORKLOAD_BRAND in val);
}

// Overloads for exact type inference on every workload topology shape.
export function defineWorkload<TServiceName extends string>(
  spec: ComposeWorkload<TServiceName>,
): DefinedWorkload<ComposeWorkload<TServiceName>>;
export function defineWorkload<TNodes extends Record<string, NodeDefinition>>(
  spec: MultiNodeWorkload<TNodes>,
): DefinedWorkload<MultiNodeWorkload<TNodes>>;
export function defineWorkload<TNodeName extends string = "main">(
  spec: SingleNodeWorkload<TNodeName>,
): DefinedWorkload<SingleNodeWorkload<TNodeName>>;
export function defineWorkload<TNodeName extends string = "main">(
  spec: SingleShorthandWorkload<TNodeName>,
): DefinedWorkload<SingleShorthandWorkload<TNodeName>>;
export function defineWorkload(spec: CustomWorkload): DefinedWorkload<CustomWorkload>;
export function defineWorkload<TDef = AnyWorkloadDefinition>(
  factory: WorkloadFactory<TDef>,
): DefinedWorkload<TDef>;
export function defineWorkload(specOrFactory: unknown): DefinedWorkload {
  if (typeof specOrFactory === "function") {
    return {
      [WORKLOAD_BRAND]: true,
      factory: specOrFactory as WorkloadFactory<unknown>,
    };
  }
  return {
    [WORKLOAD_BRAND]: true,
    definition: specOrFactory,
  };
}

/**
 * Reads a guest script or fixture file relative to the calling module's
 * `import.meta.url` (avoiding embedded multi-line source strings).
 */
export function readRelativeFile(metaUrl: string, relPath: string): string {
  const dir = path.dirname(fileURLToPath(metaUrl));
  return fs.readFileSync(path.resolve(dir, relPath), "utf8");
}

/**
 * Resolves a path relative to the calling module's `import.meta.url`.
 */
export function resolveRelativePath(metaUrl: string, relPath: string): string {
  const dir = path.dirname(fileURLToPath(metaUrl));
  return path.resolve(dir, relPath);
}

/** Extracts `ClusterOptions` from a workload definition. */
export function workloadToClusterOptions(def: WorkloadBaseOptions): ClusterOptions {
  return {
    name: def.name,
    entryPoint: def.entryPoint,
    subnet: def.network?.subnet,
    latency: def.network?.latency,
    jitter: def.network?.jitter,
    latencyMs: def.network?.latencyMs,
    latencyUs: def.network?.latencyUs,
    jitterMs: def.network?.jitterMs,
    jitterUs: def.network?.jitterUs,
    dropPpm: def.network?.dropPpm,
    duplicatePpm: def.network?.duplicatePpm,
    memMib: def.memMib,
    cores: def.cores,
    stopWhen: def.stopWhen,
    maxVirtual: def.maxVirtual,
    maxVirtualMs: def.maxVirtualMs,
    slice: def.slice,
    sliceUs: def.sliceUs,
    schedFuzzPpm: def.schedFuzzPpm,
    packages: def.packages,
    seed: def.seed,
    schedule: def.schedule,
    epoch: def.epoch,
    faults: def.faults,
    faultWindowFromMs: def.faultWindowFromMs,
    faultWindowUntilMs: def.faultWindowUntilMs,
    nemesis: def.nemesis,
    nemesisEnabled: def.nemesisEnabled,
    buggify: def.buggify,
    triggerProbes: def.triggerProbes,
    ebpf: def.ebpf,
    keyframes: def.keyframes,
    echo: def.echo,
    wallTimeout: def.wallTimeout,
    wallTimeoutMs: def.wallTimeoutMs,
    clock: def.clockSource,
    swcount: def.swcount,
    cpu: def.cpu,
    falsimBin: def.falsimBin,
    target: def.target,
    socketPath: def.socketPath,
    dedicated: def.dedicated,
    backend: def.backend,
    hotbedUrl: def.hotbedUrl,
  };
}

/** Returns whether a workload definition declares any VM topology. */
export function hasTopology(def: AnyWorkloadDefinition): boolean {
  if ("compose" in def && def.compose !== undefined) return true;
  if ("nodes" in def && def.nodes !== undefined) return true;
  if ("node" in def && def.node !== undefined) return true;
  const s = def as SingleShorthandWorkload;
  return (
    s.image !== undefined ||
    s.build !== undefined ||
    s.command !== undefined ||
    s.root !== undefined ||
    s.entrypoint !== undefined
  );
}

/** Resolves the path string of a `ComposeInput`. */
export function composeInputPath(compose: ComposeInput): string {
  return isComposeRef(compose) ? toPathString(compose.path) : toPathString(compose);
}
