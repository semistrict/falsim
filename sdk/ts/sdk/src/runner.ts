/**
 * CLI runner for executing declarative TypeScript/JavaScript Falsim workloads
 * (`falsim run <file.ts>`, `falsim explore <file.ts>`, `falsim codegen <compose.yaml>`).
 */

import fs from "node:fs";
import module from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { Cluster, type ExploreOptions } from "./cluster.js";
import { codegenComposeFile } from "./composeCodegen.js";
import { registerComposeImportHook } from "./composeLoader.js";
import { durationToMs } from "./duration.js";
import { normalizeEbpfSpecs } from "./ebpf.js";
import { normalizeSymbols } from "./symbols.js";
import type { NodeHandle } from "./node.js";
import { ClusterError } from "./types.js";
import {
  composeInputPath,
  hasTopology,
  isComposeRef,
  isDefinedWorkload,
  workloadToClusterOptions,
  type AnyWorkloadDefinition,
  type ComposeWorkload,
  type DefinedWorkload,
  type MultiNodeWorkload,
  type NodeDefinition,
  type SingleNodeWorkload,
  type SingleShorthandWorkload,
  type WorkloadCliArgs,
  type CustomWorkload,
} from "./workload.js";

/** Parses CLI arguments into positional args and `--flag` / `--key value` pairs. */
export function parseWorkloadArgs(rawArgs: readonly string[]): WorkloadCliArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let passthrough = false;

  for (let i = 0; i < rawArgs.length; i += 1) {
    const arg = rawArgs[i];
    if (passthrough) {
      positionals.push(arg);
      continue;
    }
    if (arg === "--") {
      passthrough = true;
      continue;
    }
    if (arg.startsWith("--") && arg.length > 2) {
      const body = arg.slice(2);
      const eq = body.indexOf("=");
      if (eq >= 0) {
        flags[body.slice(0, eq)] = body.slice(eq + 1);
      } else {
        const next = rawArgs[i + 1];
        if (next !== undefined && !next.startsWith("-")) {
          flags[body] = next;
          i += 1;
        } else {
          flags[body] = true;
        }
      }
    } else if (arg.startsWith("-") && arg.length === 2) {
      const key = arg.slice(1);
      const next = rawArgs[i + 1];
      if (next !== undefined && !next.startsWith("-")) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positionals.push(arg);
    }
  }

  const scenarioFlag = flags.scenario;
  const scenario = typeof scenarioFlag === "string" ? scenarioFlag : undefined;

  return {
    raw: [...rawArgs],
    positionals,
    flags,
    scenario,
  };
}

function intFlag(flags: Record<string, string | boolean>, key: string): number | undefined {
  const v = flags[key];
  if (typeof v !== "string") return undefined;
  const n = Number.parseInt(v, 10);
  if (!Number.isFinite(n)) {
    throw new ClusterError(`invalid integer for --${key}: ${JSON.stringify(v)}`);
  }
  return n;
}

function strFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const v = flags[key];
  return typeof v === "string" ? v : undefined;
}

function boolFlag(flags: Record<string, string | boolean>, key: string): boolean | undefined {
  const v = flags[key];
  if (v === undefined) return undefined;
  if (typeof v === "boolean") return v;
  const lower = v.toLowerCase();
  if (["1", "true", "yes", "on"].includes(lower)) return true;
  if (["0", "false", "no", "off"].includes(lower)) return false;
  throw new ClusterError(`invalid boolean for --${key}: ${JSON.stringify(v)}`);
}

/** Dynamically imports a workload `.ts` / `.mts` / `.js` / `.mjs` module. */
export async function loadWorkloadModule(filePath: string): Promise<DefinedWorkload> {
  // Only register the `.yaml` Compose ESM hook when Node supports
  // `module.registerHooks` (Node >= 22.15), so plain JS/MJS workloads still
  // load cleanly on Node 20.
  const registerHooksFn = (module as unknown as { registerHooks?: unknown }).registerHooks;
  if (typeof registerHooksFn === "function") {
    registerComposeImportHook();
  }
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new ClusterError(`workload file not found: ${abs}`);
  }
  let mod: Record<string, unknown>;
  try {
    mod = (await import(pathToFileURL(abs).href)) as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (
      typeof registerHooksFn !== "function" &&
      (msg.includes(".yaml") || msg.includes(".yml") || msg.includes("ERR_UNKNOWN_FILE_EXTENSION"))
    ) {
      throw new ClusterError(
        `loading ${filePath} requires Node >= 22.15 (for direct .yaml Compose imports or native TypeScript) or Vite/Vitest: ${msg}`,
      );
    }
    throw err;
  }
  const candidate = mod.default ?? mod.workload;
  if (isDefinedWorkload(candidate)) {
    return candidate;
  }
  throw new ClusterError(
    `${filePath} must default-export a workload created with defineWorkload(...)`,
  );
}

/** Resolves a `DefinedWorkload` into its concrete definition object. */
export async function resolveWorkloadDefinition(
  wl: DefinedWorkload,
  args: WorkloadCliArgs,
): Promise<AnyWorkloadDefinition> {
  if (wl.factory) {
    return (await wl.factory(args)) as AnyWorkloadDefinition;
  }
  if (wl.definition) {
    return wl.definition as AnyWorkloadDefinition;
  }
  throw new ClusterError("empty DefinedWorkload");
}

const SUPPORTED_SERVICE_OVERRIDE_KEYS = new Set([
  "command",
  "entrypoint",
  "cwd",
  "uid",
  "gid",
  "role",
  "ip",
  "zone",
  "rack",
  "dc",
  "locality",
  "memMib",
  "cores",
  "clock",
  "clockSkewMs",
  "clockDriftPpm",
  "display",
  "displayWidth",
  "displayHeight",
  "disk",
  "diskMib",
  "diskMount",
  "diskImage",
  "nestedKvm",
  "root",
  "rootHash",
  "image",
  "build",
  "packages",
  "env",
  "files",
  "mounts",
  "aliases",
  "extraHosts",
  "ebpf",
]);

function applyServiceOverrides(
  cluster: Cluster<string>,
  spec: Record<string, unknown>,
  overrides?: Partial<Record<string, Partial<NodeDefinition>>>,
): void {
  if (!overrides) return;
  const nodes = spec.nodes as Array<Record<string, unknown>> | undefined;
  if (!Array.isArray(nodes)) return;
  for (const [svcName, patch] of Object.entries(overrides)) {
    if (!patch) continue;
    const index = nodes.findIndex((n) => n.name === svcName);
    if (index < 0) {
      throw new ClusterError(
        `compose service override references unknown service ${JSON.stringify(svcName)}`,
      );
    }
    for (const key of Object.keys(patch)) {
      if (!SUPPORTED_SERVICE_OVERRIDE_KEYS.has(key)) {
        throw new ClusterError(
          `unsupported compose service override key ${JSON.stringify(key)} on service ${JSON.stringify(svcName)}`,
        );
      }
    }
    nodes[index] = cluster.patchNodeSpec(nodes[index]!, patch);
  }
}

/**
 * Configures a `Cluster` instance from a declarative workload definition
 * (single-node, multi-node, or Docker Compose) and returns its node handles.
 */
export async function configureClusterFromWorkload(
  cluster: Cluster<string>,
  def: AnyWorkloadDefinition,
): Promise<{ nodes: Record<string, NodeHandle<string>>; primaryNode: NodeHandle<string> }> {
  if ("run" in def || "scenarios" in def || "autoStart" in def) {
    throw new ClusterError(
      "Run tests inside the guest. Use afterRun(report) to inspect a completed workload.",
    );
  }
  const nodes: Record<string, NodeHandle<string>> = {};

  if ("compose" in def && def.compose !== undefined) {
    const composeDef = def as ComposeWorkload<string>;
    const composePath = composeInputPath(composeDef.compose);
    const resolved = cluster.hostPath(composePath);
    const conv = await cluster.fromCompose(composePath);
    const spec = conv.spec as Record<string, unknown>;
    const refOverrides = isComposeRef(composeDef.compose)
      ? composeDef.compose.overrides
      : undefined;
    applyServiceOverrides(cluster, spec, refOverrides);
    applyServiceOverrides(cluster, spec, composeDef.services);
    if (composeDef.name) {
      spec.name = composeDef.name;
    }
    if (composeDef.symbols !== undefined) {
      const existing = Array.isArray(spec.symbols) ? (spec.symbols as string[]) : [];
      spec.symbols = normalizeSymbols([...existing, ...normalizeSymbols(composeDef.symbols)]);
    }
    if (composeDef.ebpf !== undefined) {
      const existing = Array.isArray(spec.ebpf) ? (spec.ebpf as unknown[]) : [];
      spec.ebpf = [...existing, ...normalizeEbpfSpecs(composeDef.ebpf)];
    }
    const loaded = cluster.applySpec(spec, { baseDir: path.dirname(resolved) });
    Object.assign(nodes, loaded);
    if (def.network) cluster.setNetwork(def.network);
    if (composeDef.links) {
      for (const l of composeDef.links) {
        cluster.addLink(l.from, l.to, l);
      }
    }
  } else if ("nodes" in def && def.nodes !== undefined) {
    const multi = def as MultiNodeWorkload<Record<string, NodeDefinition>>;
    for (const [key, nodeDef] of Object.entries(multi.nodes)) {
      const { name: _ignored, command, ...opts } = nodeDef;
      nodes[key] = cluster.addNode(key, command, opts);
    }
    if (multi.links) {
      for (const l of multi.links) {
        cluster.addLink(l.from, l.to, l);
      }
    }
  } else if ("node" in def && def.node !== undefined) {
    const single = def as SingleNodeWorkload<string>;
    const nodeName = single.node.name ?? "main";
    const { name: _ignored, command, ...opts } = single.node;
    nodes[nodeName] = cluster.addNode(nodeName, command, {
      role: opts.role ?? "driver",
      ...opts,
    });
  } else {
    const shorthand = def as SingleShorthandWorkload;
    const nodeName = shorthand.name ?? "main";
    nodes[nodeName] = cluster.addNode(nodeName, shorthand.command, {
      ip: shorthand.ip,
      role: shorthand.role ?? "driver",
      zone: shorthand.zone,
      rack: shorthand.rack,
      dc: shorthand.dc,
      locality: shorthand.locality,
      root: shorthand.root,
      rootHash: shorthand.rootHash,
      image: shorthand.image,
      build: shorthand.build,
      packages: shorthand.packages,
      entrypoint: shorthand.entrypoint,
      env: shorthand.env,
      cwd: shorthand.cwd,
      uid: shorthand.uid,
      gid: shorthand.gid,
      memMib: shorthand.memMib,
      cores: shorthand.cores,
      clock: shorthand.clock,
      clockSkewMs: shorthand.clockSkewMs,
      clockDriftPpm: shorthand.clockDriftPpm,
      display: shorthand.display,
      displayWidth: shorthand.displayWidth,
      displayHeight: shorthand.displayHeight,
      disk: shorthand.disk,
      diskMib: shorthand.diskMib,
      diskImage: shorthand.diskImage,
      diskMount: shorthand.diskMount,
      nestedKvm: shorthand.nestedKvm,
      files: shorthand.files,
      mounts: shorthand.mounts,
      aliases: shorthand.aliases,
      extraHosts: shorthand.extraHosts,
    });
  }

  const keys = Object.keys(nodes);
  if (keys.length === 0) {
    throw new ClusterError("workload configured zero nodes");
  }
  return { nodes, primaryNode: nodes[keys[0]] };
}

function mergeExploreOptions(
  base: ExploreOptions | undefined,
  flags: Record<string, string | boolean>,
): ExploreOptions {
  const out: ExploreOptions = { ...base };
  const mode = strFlag(flags, "mode");
  if (mode !== undefined) out.mode = mode;
  const branches = intFlag(flags, "branches");
  if (branches !== undefined) out.branches = branches;
  const timeBudgetS = intFlag(flags, "time-budget-s") ?? intFlag(flags, "time-budget");
  if (timeBudgetS !== undefined) {
    delete out.timeBudget;
    out.timeBudgetMs = timeBudgetS * 1000;
  }
  const timeBudgetMs = intFlag(flags, "time-budget-ms");
  if (timeBudgetMs !== undefined) {
    delete out.timeBudget;
    out.timeBudgetMs = timeBudgetMs;
  }
  const warmMs = intFlag(flags, "warm-ms");
  if (warmMs !== undefined) {
    delete out.warm;
    out.warmMs = warmMs;
  }
  const seed = intFlag(flags, "seed");
  if (seed !== undefined) out.seed = seed;
  const jobs = intFlag(flags, "jobs");
  if (jobs !== undefined) out.jobs = jobs;
  const nemesis = boolFlag(flags, "nemesis");
  if (nemesis !== undefined) out.nemesis = nemesis;
  const buggify = boolFlag(flags, "buggify");
  if (buggify !== undefined) out.buggify = buggify;
  const reproOut = strFlag(flags, "repro-out");
  if (reproOut !== undefined) out.reproOut = reproOut;
  const reportHtml = strFlag(flags, "report-html");
  if (reportHtml !== undefined) out.reportHtml = reportHtml;
  const reportOut = strFlag(flags, "report-out");
  if (reportOut !== undefined) out.reportOut = reportOut;
  const warmUntilSignal = strFlag(flags, "warm-until-signal");
  if (warmUntilSignal !== undefined) out.warmUntilSignal = warmUntilSignal;
  return out;
}

async function executeWorkloadInternal(
  wl: DefinedWorkload,
  mode: "run" | "explore",
  rawArgs: readonly string[] = [],
  entryPoint?: string,
): Promise<{ value: unknown; verdictFailed: boolean }> {
  const args = parseWorkloadArgs(rawArgs);
  const definition = await resolveWorkloadDefinition(wl, args);
  const def = { ...definition, entryPoint: definition.entryPoint ?? entryPoint };

  // Support `--write-spec <path>` on any declarative workload.
  const writeSpecPath = strFlag(args.flags, "write-spec");
  if (writeSpecPath !== undefined) {
    if (!hasTopology(def)) {
      throw new ClusterError("--write-spec requires a workload with a declared topology");
    }
    const cluster = new Cluster(workloadToClusterOptions(def));
    try {
      await configureClusterFromWorkload(cluster, def);
      const spec = cluster.toSpec();
      const outPath = path.resolve(writeSpecPath);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, `${JSON.stringify(spec, null, 2)}\n`, "utf8");
      process.stdout.write(`wrote ${outPath}\n`);
      return { value: spec, verdictFailed: false };
    } finally {
      await cluster.close();
    }
  }

  // Explore mode (`falsim explore <workload.ts>`).
  if (mode === "explore") {
    if (!hasTopology(def)) {
      throw new ClusterError("explore requires a workload with a declared topology");
    }
    const cluster = new Cluster(workloadToClusterOptions(def));
    try {
      await configureClusterFromWorkload(cluster, def);
      const exploreOpts = mergeExploreOptions(def.explore, args.flags);
      const report = await cluster.explore(exploreOpts);
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      return {
        value: report,
        verdictFailed: report.verdict !== "passed" || report.properties_failed === true,
      };
    } finally {
      await cluster.close();
    }
  }

  // Custom / inspect-only workload (no VM topology).
  if (!hasTopology(def)) {
    const { run, scenarios } = def as CustomWorkload;
    const handler = args.scenario && scenarios ? scenarios[args.scenario] : run;
    if (!handler) {
      throw new ClusterError(
        args.scenario
          ? `unknown scenario ${JSON.stringify(args.scenario)}`
          : "missing workload topology or launcher",
      );
    }
    const value = await handler({ args, scenario: args.scenario });
    const rec = value && typeof value === "object" ? (value as Record<string, unknown>) : null;
    return {
      value,
      verdictFailed:
        (typeof rec?.verdict === "string" && rec.verdict !== "passed") ||
        rec?.properties_failed === true,
    };
  }

  const clusterOpts = workloadToClusterOptions(def);
  const cluster = new Cluster(clusterOpts);
  try {
    await configureClusterFromWorkload(cluster, def);
    const effectiveWallTimeoutMs =
      clusterOpts.wallTimeout !== undefined
        ? durationToMs(clusterOpts.wallTimeout)
        : clusterOpts.wallTimeoutMs;
    const report = await cluster.runForkTree({
      cacheKey: def.cacheKey,
      ...(effectiveWallTimeoutMs !== undefined ? { wallTimeoutMs: effectiveWallTimeoutMs } : {}),
      ...(clusterOpts.keyframes !== undefined ? { keyframes: clusterOpts.keyframes } : {}),
      ...(clusterOpts.echo !== undefined ? { echo: clusterOpts.echo } : {}),
    });
    if (def.afterRun) await def.afterRun(report);
    else process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return { value: report, verdictFailed: report.verdict !== "passed" };
  } finally {
    await cluster.close();
  }
}

/**
 * Executes a `DefinedWorkload` in `"run"` or `"explore"` mode.
 */
export async function executeWorkload(
  wl: DefinedWorkload,
  mode: "run" | "explore",
  rawArgs: readonly string[] = [],
): Promise<unknown> {
  const { value } = await executeWorkloadInternal(wl, mode, rawArgs);
  return value;
}

/**
 * CLI entrypoint invoked by `npx falsim run|explore|codegen ...`.
 */
export async function runCli(
  subcommand: "run" | "explore" | "codegen",
  argv: readonly string[],
): Promise<void> {
  if (subcommand === "codegen") {
    let composePath: string | undefined;
    let outFlag: string | undefined;
    let sdkImport: string | undefined;
    let check = false;
    let help = false;

    for (let i = 0; i < argv.length; i += 1) {
      const arg = argv[i];
      if (arg === "-h" || arg === "--help") {
        help = true;
      } else if (arg === "--check") {
        check = true;
      } else if (arg === "--out" || arg === "-o") {
        const val = argv[i + 1];
        if (!val || val.startsWith("-")) {
          throw new ClusterError(`${arg} requires a file path`);
        }
        outFlag = val;
        i += 1;
      } else if (arg.startsWith("--out=")) {
        outFlag = arg.slice("--out=".length);
      } else if (arg === "--sdk-import") {
        const val = argv[i + 1];
        if (!val || val.startsWith("-")) {
          throw new ClusterError("--sdk-import requires a module specifier");
        }
        sdkImport = val;
        i += 1;
      } else if (arg.startsWith("--sdk-import=")) {
        sdkImport = arg.slice("--sdk-import=".length);
      } else if (arg.startsWith("-")) {
        throw new ClusterError(`unknown option for codegen: ${arg}`);
      } else if (!composePath) {
        composePath = arg;
      } else {
        throw new ClusterError(`unexpected argument for codegen: ${arg}`);
      }
    }

    if (!composePath || help) {
      process.stdout.write(
        [
          "Generate typed TypeScript interfaces from a Docker Compose file.",
          "",
          "Usage: falsim codegen <compose.yaml> [OPTIONS]",
          "",
          "Options:",
          "  --out <FILE>         Output declaration path (default: <stem>.d.<ext>.ts)",
          "  --sdk-import <MOD>   Import specifier for ComposeFile (default: falsim)",
          "  --check              Exit non-zero if generated output differs from disk",
          "  -h, --help           Show this help",
          "",
        ].join("\n"),
      );
      return;
    }
    const res = codegenComposeFile(composePath, {
      outPath: outFlag,
      sdkImport,
      check,
    });
    if (check) {
      if (res.changed) {
        process.stderr.write(`falsim codegen: ${res.outPath} is out of date\n`);
        process.exitCode = 1;
      } else {
        process.stdout.write(`falsim codegen: ${res.outPath} is up to date\n`);
      }
      return;
    }
    process.stdout.write(
      `falsim codegen: wrote ${res.outPath} (${res.meta.services.length} services: ${res.meta.services.map((s) => s.name).join(", ")})\n`,
    );
    return;
  }

  const filePath = argv[0];
  if (!filePath || filePath === "-h" || filePath === "--help") {
    process.stdout.write(
      [
        `Execute a declarative TypeScript/JavaScript Falsim workload (${subcommand}).`,
        "",
        `Usage: falsim ${subcommand} <workload.ts> [OPTIONS]`,
        "",
        "Options:",
        "  --scenario <NAME>    Run a named scenario from workload.scenarios",
        "  --write-spec <FILE>  Emit the resolved cluster spec JSON and exit",
        "  --mode <guided|flat> Exploration mode (for explore)",
        "  --branches <N>       Maximum branches (for explore)",
        "  --time-budget-s <S>  Wall-clock time budget in seconds (for explore)",
        "  --seed <N>           RNG seed override",
        "",
      ].join("\n"),
    );
    return;
  }

  const wl = await loadWorkloadModule(filePath);
  const { verdictFailed } = await executeWorkloadInternal(wl, subcommand, argv.slice(1), filePath);
  if (verdictFailed) {
    process.exitCode = 1;
  }
}
