/**
 * Data types, wire models, and errors for the async Falsim TypeScript SDK.
 */

export type PathInput = string | URL;

/** Raised when the Falsim cluster RPC server or SDK encounters an error. */
export class ClusterError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ClusterError";
  }
}

/** Raised when a guest file lookup (`cat`, `files`) reports not found. */
export class GuestFileNotFoundError extends Error {
  public readonly code = "ENOENT";

  constructor(message: string) {
    super(message);
    this.name = "GuestFileNotFoundError";
  }
}

export interface DeadlockInfo {
  message?: string;
  kind?: string;
  cluster_ns?: number;
  cluster_step?: number;
  waiting_barriers?: Array<Record<string, unknown>>;
  unconsumed_signals?: Array<Record<string, unknown>>;
  node_states?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

/** Raised when a cluster wait detects a deterministic deadlock. */
export class DeadlockError extends ClusterError {
  public readonly info: DeadlockInfo;
  public readonly kind: string;
  public readonly clusterNs: number;
  public readonly clusterStep: number;
  public readonly waitingBarriers: Array<Record<string, unknown>>;
  public readonly unconsumedSignals: SignalEvent[];
  public readonly nodeStates: Array<Record<string, unknown>>;

  constructor(info: DeadlockInfo) {
    super(String(info.message || "cluster deadlock detected"));
    this.name = "DeadlockError";
    this.info = info;
    this.kind = String(info.kind ?? "deadlock");
    this.clusterNs = Number(info.cluster_ns ?? 0);
    this.clusterStep = Number(info.cluster_step ?? 0);
    this.waitingBarriers = Array.isArray(info.waiting_barriers) ? [...info.waiting_barriers] : [];
    this.unconsumedSignals = Array.isArray(info.unconsumed_signals)
      ? info.unconsumed_signals.map((s) => SignalEvent.fromWire(s))
      : [];
    this.nodeStates = Array.isArray(info.node_states) ? [...info.node_states] : [];
  }
}

export interface NemesisConfig {
  tickMs?: number;
  partitionProbPpm?: number;
  healProbPpm?: number;
  crashProbPpm?: number;
  restartProbPpm?: number;
  maxCrashed?: number;
  clogProbPpm?: number;
  pauseProbPpm?: number;
  asymmetricPartitionProbPpm?: number;
  clockStepProbPpm?: number;
  maxClockStepMs?: number;
  clockDriftProbPpm?: number;
  maxClockDriftPpm?: number;
  protectNodes?: readonly string[];
  replaceProbPpm?: number;
  diskStallProbPpm?: number;
  maxDiskStallMs?: number;
  diskErrorProbPpm?: number;
  maxDiskErrorMs?: number;
  diskErrorIoPpm?: number;
}

/** Schedule-driven fault injection profile (active when schedule > 0 or nemesis=true). */
export class Nemesis {
  public tickMs: number;
  public partitionProbPpm: number;
  public healProbPpm: number;
  public crashProbPpm: number;
  public restartProbPpm: number;
  public maxCrashed: number;
  public clogProbPpm: number;
  public pauseProbPpm: number;
  public asymmetricPartitionProbPpm: number;
  public clockStepProbPpm: number;
  public maxClockStepMs: number;
  public clockDriftProbPpm: number;
  public maxClockDriftPpm: number;
  public protectNodes: string[];
  public replaceProbPpm: number;
  public diskStallProbPpm: number;
  public maxDiskStallMs: number;
  public diskErrorProbPpm: number;
  public maxDiskErrorMs: number;
  public diskErrorIoPpm: number;

  constructor(config: NemesisConfig = {}) {
    this.tickMs = config.tickMs ?? 100;
    this.partitionProbPpm = config.partitionProbPpm ?? 150_000;
    this.healProbPpm = config.healProbPpm ?? 250_000;
    this.crashProbPpm = config.crashProbPpm ?? 100_000;
    this.restartProbPpm = config.restartProbPpm ?? 300_000;
    this.maxCrashed = config.maxCrashed ?? 1;
    this.clogProbPpm = config.clogProbPpm ?? 0;
    this.pauseProbPpm = config.pauseProbPpm ?? 0;
    this.asymmetricPartitionProbPpm = config.asymmetricPartitionProbPpm ?? 0;
    this.clockStepProbPpm = config.clockStepProbPpm ?? 0;
    this.maxClockStepMs = config.maxClockStepMs ?? 0;
    this.clockDriftProbPpm = config.clockDriftProbPpm ?? 0;
    this.maxClockDriftPpm = config.maxClockDriftPpm ?? 0;
    this.protectNodes = config.protectNodes ? [...config.protectNodes] : [];
    this.replaceProbPpm = config.replaceProbPpm ?? 0;
    this.diskStallProbPpm = config.diskStallProbPpm ?? 0;
    this.maxDiskStallMs = config.maxDiskStallMs ?? 0;
    this.diskErrorProbPpm = config.diskErrorProbPpm ?? 0;
    this.maxDiskErrorMs = config.maxDiskErrorMs ?? 0;
    this.diskErrorIoPpm = config.diskErrorIoPpm ?? 0;
  }

  toWire(): Record<string, unknown> {
    const out: Record<string, unknown> = {
      tick_ms: Math.trunc(this.tickMs),
      partition_prob_ppm: Math.trunc(this.partitionProbPpm),
      heal_prob_ppm: Math.trunc(this.healProbPpm),
      crash_prob_ppm: Math.trunc(this.crashProbPpm),
      restart_prob_ppm: Math.trunc(this.restartProbPpm),
      max_crashed: Math.trunc(this.maxCrashed),
      clog_prob_ppm: Math.trunc(this.clogProbPpm),
      pause_prob_ppm: Math.trunc(this.pauseProbPpm),
      protect_nodes: [...this.protectNodes],
    };
    if (this.replaceProbPpm) {
      out.replace_prob_ppm = Math.trunc(this.replaceProbPpm);
    }
    if (this.asymmetricPartitionProbPpm) {
      out.asymmetric_partition_prob_ppm = Math.trunc(this.asymmetricPartitionProbPpm);
    }
    if (this.clockStepProbPpm) {
      out.clock_step_prob_ppm = Math.trunc(this.clockStepProbPpm);
    }
    if (this.maxClockStepMs) {
      out.max_clock_step_ms = Math.trunc(this.maxClockStepMs);
    }
    if (this.clockDriftProbPpm) {
      out.clock_drift_prob_ppm = Math.trunc(this.clockDriftProbPpm);
    }
    if (this.maxClockDriftPpm) {
      out.max_clock_drift_ppm = Math.trunc(this.maxClockDriftPpm);
    }
    if (this.diskStallProbPpm) {
      out.disk_stall_prob_ppm = Math.trunc(this.diskStallProbPpm);
    }
    if (this.maxDiskStallMs) {
      out.max_disk_stall_ms = Math.trunc(this.maxDiskStallMs);
    }
    if (this.diskErrorProbPpm) {
      out.disk_error_prob_ppm = Math.trunc(this.diskErrorProbPpm);
    }
    if (this.maxDiskErrorMs) {
      out.max_disk_error_ms = Math.trunc(this.maxDiskErrorMs);
    }
    if (this.diskErrorIoPpm) {
      out.disk_error_io_ppm = Math.trunc(this.diskErrorIoPpm);
    }
    return out;
  }
}

export type NemesisInput = Nemesis | NemesisConfig | Record<string, unknown>;

function pickNum(obj: Record<string, unknown>, camel: string, snake: string): number | undefined {
  const raw = obj[camel] !== undefined ? obj[camel] : obj[snake];
  return raw !== undefined && raw !== null ? Number(raw) : undefined;
}

function pickBool(obj: Record<string, unknown>, camel: string, snake: string): boolean | undefined {
  const raw = obj[camel] !== undefined ? obj[camel] : obj[snake];
  return raw !== undefined && raw !== null ? Boolean(raw) : undefined;
}

export function nemesisToWire(input: NemesisInput): Record<string, unknown> {
  if (input instanceof Nemesis) {
    return input.toWire();
  }
  const obj = input as Record<string, unknown>;
  const protectRaw = obj.protectNodes !== undefined ? obj.protectNodes : obj.protect_nodes;
  return new Nemesis({
    tickMs: pickNum(obj, "tickMs", "tick_ms"),
    partitionProbPpm: pickNum(obj, "partitionProbPpm", "partition_prob_ppm"),
    healProbPpm: pickNum(obj, "healProbPpm", "heal_prob_ppm"),
    crashProbPpm: pickNum(obj, "crashProbPpm", "crash_prob_ppm"),
    restartProbPpm: pickNum(obj, "restartProbPpm", "restart_prob_ppm"),
    maxCrashed: pickNum(obj, "maxCrashed", "max_crashed"),
    clogProbPpm: pickNum(obj, "clogProbPpm", "clog_prob_ppm"),
    pauseProbPpm: pickNum(obj, "pauseProbPpm", "pause_prob_ppm"),
    asymmetricPartitionProbPpm: pickNum(
      obj,
      "asymmetricPartitionProbPpm",
      "asymmetric_partition_prob_ppm",
    ),
    clockStepProbPpm: pickNum(obj, "clockStepProbPpm", "clock_step_prob_ppm"),
    maxClockStepMs: pickNum(obj, "maxClockStepMs", "max_clock_step_ms"),
    clockDriftProbPpm: pickNum(obj, "clockDriftProbPpm", "clock_drift_prob_ppm"),
    maxClockDriftPpm: pickNum(obj, "maxClockDriftPpm", "max_clock_drift_ppm"),
    protectNodes: Array.isArray(protectRaw) ? protectRaw.map(String) : undefined,
    replaceProbPpm: pickNum(obj, "replaceProbPpm", "replace_prob_ppm"),
    diskStallProbPpm: pickNum(obj, "diskStallProbPpm", "disk_stall_prob_ppm"),
    maxDiskStallMs: pickNum(obj, "maxDiskStallMs", "max_disk_stall_ms"),
    diskErrorProbPpm: pickNum(obj, "diskErrorProbPpm", "disk_error_prob_ppm"),
    maxDiskErrorMs: pickNum(obj, "maxDiskErrorMs", "max_disk_error_ms"),
    diskErrorIoPpm: pickNum(obj, "diskErrorIoPpm", "disk_error_io_ppm"),
  }).toWire();
}

export interface DiskFaultsConfig {
  seed?: number;
  readLatencyUs?: number;
  writeLatencyUs?: number;
  flushLatencyUs?: number;
  jitterUs?: number;
  partialFlushOnCrashPpm?: number;
  tornWriteOnCrashPpm?: number;
  ioErrorPpm?: number;
  armAfterMount?: boolean;
  failWritesOnly?: boolean;
}

/** Deterministic disk fault injection profile for a paravirtual disk (`/dev/rwd0`). */
export class DiskFaults {
  public seed: number;
  public readLatencyUs: number;
  public writeLatencyUs: number;
  public flushLatencyUs: number;
  public jitterUs: number;
  public partialFlushOnCrashPpm: number;
  public tornWriteOnCrashPpm: number;
  public ioErrorPpm: number;
  public armAfterMount: boolean;
  public failWritesOnly: boolean;

  constructor(config: DiskFaultsConfig = {}) {
    this.seed = config.seed ?? 0;
    this.readLatencyUs = config.readLatencyUs ?? 0;
    this.writeLatencyUs = config.writeLatencyUs ?? 0;
    this.flushLatencyUs = config.flushLatencyUs ?? 0;
    this.jitterUs = config.jitterUs ?? 0;
    this.partialFlushOnCrashPpm = config.partialFlushOnCrashPpm ?? 0;
    this.tornWriteOnCrashPpm = config.tornWriteOnCrashPpm ?? 0;
    this.ioErrorPpm = config.ioErrorPpm ?? 0;
    this.armAfterMount = Boolean(config.armAfterMount ?? false);
    this.failWritesOnly = Boolean(config.failWritesOnly ?? false);
  }

  toWire(): Record<string, number | boolean> {
    const out: Record<string, number | boolean> = {
      seed: Math.trunc(this.seed),
      read_latency_us: Math.trunc(this.readLatencyUs),
      write_latency_us: Math.trunc(this.writeLatencyUs),
      flush_latency_us: Math.trunc(this.flushLatencyUs),
      jitter_us: Math.trunc(this.jitterUs),
      partial_flush_on_crash_ppm: Math.trunc(this.partialFlushOnCrashPpm),
      torn_write_on_crash_ppm: Math.trunc(this.tornWriteOnCrashPpm),
      io_error_ppm: Math.trunc(this.ioErrorPpm),
    };
    if (this.armAfterMount) out.arm_after_mount = true;
    if (this.failWritesOnly) out.fail_writes_only = true;
    return out;
  }
}

export type DiskFaultsInput = DiskFaults | DiskFaultsConfig | Record<string, unknown>;

export function diskFaultsToWire(input: DiskFaultsInput): Record<string, number | boolean> {
  if (input instanceof DiskFaults) {
    return input.toWire();
  }
  const obj = input as Record<string, unknown>;
  return new DiskFaults({
    seed: pickNum(obj, "seed", "seed"),
    readLatencyUs: pickNum(obj, "readLatencyUs", "read_latency_us"),
    writeLatencyUs: pickNum(obj, "writeLatencyUs", "write_latency_us"),
    flushLatencyUs: pickNum(obj, "flushLatencyUs", "flush_latency_us"),
    jitterUs: pickNum(obj, "jitterUs", "jitter_us"),
    partialFlushOnCrashPpm: pickNum(obj, "partialFlushOnCrashPpm", "partial_flush_on_crash_ppm"),
    tornWriteOnCrashPpm: pickNum(obj, "tornWriteOnCrashPpm", "torn_write_on_crash_ppm"),
    ioErrorPpm: pickNum(obj, "ioErrorPpm", "io_error_ppm"),
    armAfterMount: pickBool(obj, "armAfterMount", "arm_after_mount"),
    failWritesOnly: pickBool(obj, "failWritesOnly", "fail_writes_only"),
  }).toWire();
}

export interface BranchConfigInput {
  seed?: number;
  schedule?: number;
  faultWindowFromMs?: number;
  faultWindowUntilMs?: number;
  jitterNs?: number;
  jitterUs?: number;
  jitterMs?: number;
  buggifyEnabled?: boolean;
  diskFaults?: DiskFaultsInput;
}

/** Perturbation profile applied when rewinding to an in-RAM checkpoint via `Cluster.rewind`. */
export class BranchConfig {
  public seed: number;
  public schedule: number;
  public faultWindowFromMs?: number;
  public faultWindowUntilMs?: number;
  public jitterNs?: number;
  public jitterUs?: number;
  public jitterMs?: number;
  public buggifyEnabled: boolean;
  public diskFaults?: DiskFaultsInput;

  constructor(config: BranchConfigInput = {}) {
    this.seed = config.seed ?? 0;
    this.schedule = config.schedule ?? 0;
    this.faultWindowFromMs = config.faultWindowFromMs;
    this.faultWindowUntilMs = config.faultWindowUntilMs;
    this.jitterNs = config.jitterNs;
    this.jitterUs = config.jitterUs;
    this.jitterMs = config.jitterMs;
    this.buggifyEnabled = config.buggifyEnabled ?? false;
    this.diskFaults = config.diskFaults;
  }

  toWire(): Record<string, unknown> {
    const out: Record<string, unknown> = {
      seed: Math.trunc(this.seed),
      schedule: Math.trunc(this.schedule),
      buggify_enabled: Boolean(this.buggifyEnabled),
    };
    if (this.faultWindowFromMs !== undefined || this.faultWindowUntilMs !== undefined) {
      const startNs =
        this.faultWindowFromMs !== undefined ? Math.trunc(this.faultWindowFromMs) * 1_000_000 : 0;
      const endNs =
        this.faultWindowUntilMs !== undefined
          ? Math.trunc(this.faultWindowUntilMs) * 1_000_000
          : Number.MAX_SAFE_INTEGER;
      out.fault_window = { start: startNs, end: endNs };
    }
    let effectiveJitter = this.jitterNs;
    if (effectiveJitter === undefined && this.jitterUs !== undefined) {
      effectiveJitter = Math.trunc(this.jitterUs) * 1_000;
    }
    if (effectiveJitter === undefined && this.jitterMs !== undefined) {
      effectiveJitter = Math.trunc(this.jitterMs) * 1_000_000;
    }
    if (effectiveJitter !== undefined) {
      out.jitter_ns = Math.trunc(effectiveJitter);
    }
    if (this.diskFaults !== undefined) {
      out.disk_faults = diskFaultsToWire(this.diskFaults);
    }
    return out;
  }
}

export type BranchInput = BranchConfig | BranchConfigInput | Record<string, unknown>;

export function branchToWire(input: BranchInput): Record<string, unknown> {
  if (input instanceof BranchConfig) {
    return input.toWire();
  }
  const obj = input as Record<string, unknown>;
  const rawDiskFaults =
    obj.diskFaults !== undefined
      ? obj.diskFaults
      : (obj.disk_faults as DiskFaultsInput | undefined);
  const out = new BranchConfig({
    seed: pickNum(obj, "seed", "seed"),
    schedule: pickNum(obj, "schedule", "schedule"),
    faultWindowFromMs: pickNum(obj, "faultWindowFromMs", "fault_window_from_ms"),
    faultWindowUntilMs: pickNum(obj, "faultWindowUntilMs", "fault_window_until_ms"),
    jitterNs: pickNum(obj, "jitterNs", "jitter_ns"),
    jitterUs: pickNum(obj, "jitterUs", "jitter_us"),
    jitterMs: pickNum(obj, "jitterMs", "jitter_ms"),
    buggifyEnabled: pickBool(obj, "buggifyEnabled", "buggify_enabled"),
    diskFaults: rawDiskFaults as DiskFaultsInput | undefined,
  }).toWire();
  if (
    obj.fault_window !== undefined &&
    obj.fault_window !== null &&
    out.fault_window === undefined
  ) {
    out.fault_window = obj.fault_window;
  }
  return out;
}

/** Parses a uint64 signal sequence without losing precision past `2^53 - 1`. */
export function parseSignalSeq(raw: unknown): { seq: number | bigint; seqBigInt: bigint } {
  let bi: bigint;
  if (typeof raw === "bigint") {
    bi = raw;
  } else if (typeof raw === "string" && /^\d+$/.test(raw)) {
    bi = BigInt(raw);
  } else if (typeof raw === "number" && Number.isFinite(raw)) {
    bi = BigInt(Math.trunc(raw));
  } else {
    bi = 0n;
  }
  const seq: number | bigint = bi <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(bi) : bi;
  return { seq, seqBigInt: bi };
}

/** One signal or barrier arrival sent by a guest to `http://falsim`. */
export class SignalEvent {
  /** Exact sequence ID (`number` when `<= MAX_SAFE_INTEGER`, `bigint` for synthetic guest marks >= `2^62`). */
  public readonly seq: number | bigint;
  /** Exact uint64 sequence ID as a `bigint` for lossless cursor arithmetic. */
  public readonly seqBigInt: bigint;
  public readonly ns: number;
  public readonly node: string;
  public readonly name: string;
  public readonly payload: string;
  public readonly barrier: boolean;
  public readonly connId: number | null;

  constructor(fields: {
    seq: number | bigint | string;
    ns: number;
    node: string;
    name: string;
    payload: string;
    barrier: boolean;
    connId?: number | null;
  }) {
    const parsed = parseSignalSeq(fields.seq);
    this.seq = parsed.seq;
    this.seqBigInt = parsed.seqBigInt;
    this.ns = fields.ns;
    this.node = fields.node;
    this.name = fields.name;
    this.payload = fields.payload;
    this.barrier = fields.barrier;
    this.connId = fields.connId ?? null;
  }

  get ms(): number {
    return this.ns / 1_000_000;
  }

  json<T = unknown>(): T {
    return JSON.parse(this.payload) as T;
  }

  static fromWire(d: Record<string, unknown>): SignalEvent {
    return new SignalEvent({
      seq: (d.seq as number | bigint | string | undefined) ?? 0,
      ns: Number(d.ns ?? 0),
      node: String(d.node ?? ""),
      name: String(d.name ?? ""),
      payload: String(d.payload ?? ""),
      barrier: Boolean(d.barrier ?? false),
      connId: d.conn_id !== undefined && d.conn_id !== null ? Number(d.conn_id) : null,
    });
  }
}

/** One probe hit threshold match returned by `Cluster.waitProbe`. */
export class ProbeEvent {
  public readonly name: string;
  public readonly hits: number;
  public readonly clusterNs: number;
  public readonly clusterStep: number;
  public readonly node: string | null;
  public readonly nodeHits: Record<string, number>;

  constructor(fields: {
    name: string;
    hits: number;
    clusterNs: number;
    clusterStep: number;
    node?: string | null;
    nodeHits?: Record<string, number>;
  }) {
    this.name = fields.name;
    this.hits = fields.hits;
    this.clusterNs = fields.clusterNs;
    this.clusterStep = fields.clusterStep;
    this.node = fields.node ?? null;
    this.nodeHits = fields.nodeHits ?? {};
  }

  get ms(): number {
    return this.clusterNs / 1_000_000;
  }

  static fromWire(d: Record<string, unknown>): ProbeEvent {
    const rawHits = (d.node_hits ?? {}) as Record<string, unknown>;
    const nodeHits: Record<string, number> = {};
    for (const [k, v] of Object.entries(rawHits)) {
      nodeHits[k] = Number(v);
    }
    return new ProbeEvent({
      name: String(d.name ?? ""),
      hits: Number(d.hits ?? 0),
      clusterNs: Number(d.cluster_ns ?? 0),
      clusterStep: Number(d.cluster_step ?? 0),
      node: d.node !== undefined && d.node !== null ? String(d.node) : null,
      nodeHits,
    });
  }
}

export interface ClusterTimeResult {
  cluster_ns: number;
  cluster_step: number;
}

export interface BootCountResult extends ClusterTimeResult {
  boot_count: number;
}

export interface ReplaceNodeResult extends BootCountResult {
  incarnation: number;
}

export interface PartitionResult extends ClusterTimeResult {
  blocked_links: number;
}

export interface UntilResult extends ClusterTimeResult {
  until_ns: number;
}

export interface ReleaseResult extends ClusterTimeResult {
  released: number;
}

export interface ToggleNemesisResult extends ClusterTimeResult {
  nemesis_enabled: boolean;
}

export interface ToggleBuggifyResult extends ClusterTimeResult {
  buggify_enabled: boolean;
}

export interface LogsResult {
  lines: string[];
  next_offset: number;
}

export interface CatToFileResult {
  found: true;
  path: string;
  bytes: number;
}

export interface SnapshotResult extends ClusterTimeResult {
  snapshot: string;
}

export interface CheckpointResult extends ClusterTimeResult {
  checkpoint: string;
}

export interface RewindResult extends CheckpointResult {
  pages_rewritten: number;
}

export interface ForkBranchResult<TBranch = unknown> {
  index: number;
  depth: number;
  branch: TBranch;
  verdict: "passed" | "failed" | string;
  exit_code?: number | null;
  cluster_id?: string | null;
  cluster_ns: number;
  wall_ms: number;
  error?: string | null;
  reports?: unknown[];
  driver_logs?: string[];
  children?: ForkBranchResult[];
}

export interface ForkRunReport<TBranch = unknown> {
  verdict: "passed" | "failed" | string;
  cache_hit: boolean;
  cache_stage?: string | null;
  total_leaves: number;
  passed_leaves: number;
  failed_leaves: number;
  wall_ms: number;
  root_cluster_id?: string | null;
  reports?: unknown[];
  branches: ForkBranchResult<TBranch>[];
}

/**
 * Flattens a (potentially multi-stage nested) `ForkRunReport` or branch list
 * into its terminal leaf branch results in deterministic order.
 */
export function leafBranches<TBranch = unknown>(
  reportOrBranches: ForkRunReport<TBranch> | readonly ForkBranchResult<TBranch>[],
): ForkBranchResult<TBranch>[] {
  const roots = Array.isArray(reportOrBranches)
    ? reportOrBranches
    : ((reportOrBranches as ForkRunReport<TBranch>).branches ?? []);
  const out: ForkBranchResult<TBranch>[] = [];
  const visit = (list: readonly ForkBranchResult<TBranch>[]) => {
    for (const b of list) {
      if (b.children && b.children.length > 0) {
        visit(b.children as ForkBranchResult<TBranch>[]);
      } else {
        out.push(b);
      }
    }
  };
  visit(roots);
  return out;
}

export interface RunForkTreeOptions {
  /** Host directory for opt-in pre-fork `.rwcsnap` caching. */
  cacheDir?: PathInput;
  /** Content-addressed cache key computed by the host caller. */
  cacheKey?: string;
  /** Optional branch filter/override applied when resuming a cached root fork. */
  branchesOverride?: readonly unknown[];
  /** Maximum concurrent CoW child clusters. */
  maxWorkers?: number;
  /** Maximum allowed nested `sim.fork(...)` depth (default: 8). */
  maxDepth?: number;
  /** Per-branch virtual-time timeout in milliseconds. */
  timeoutMs?: number;
  /** Per-branch wall-clock timeout in milliseconds. */
  wallTimeoutMs?: number;
  /** Whether child clusters record keyframes. */
  keyframes?: boolean;
  /** Whether child clusters echo guest logs to stderr. */
  echo?: boolean;
}

export type ForwardSpec<TNodeName extends string = string> =
  | readonly [TNodeName, number]
  | readonly [TNodeName, number, number]
  | {
      node: TNodeName;
      guestPort?: number;
      guest_port?: number;
      hostPort?: number;
      host_port?: number;
    };

export interface BoundForward {
  node: string;
  guest_ip: string;
  guest_port: number;
  host: string;
  host_port: number;
  url: string;
}

export interface InspectionInfo {
  id: number;
  cluster: string;
  at_ms: number;
  read_only_fork: boolean;
  nodes: string[];
  forwards: BoundForward[];
}

export interface DockerBuildConfig {
  context?: PathInput;
  dockerfile?: PathInput;
  target?: string;
  args?: Record<string, string> | readonly string[];
}

export type DockerBuildInput = PathInput | DockerBuildConfig;

export type NodeFileEntry =
  | string
  | readonly [string, number]
  | { contents: string; mode?: number };

export interface NodeMountSpec {
  source: PathInput;
  target: string;
  readOnly?: boolean;
  read_only?: boolean;
}

export interface NodeDiskOptions {
  sizeMib?: number;
  image?: PathInput;
  mount?: string;
}

export interface NodeDisplayOptions {
  width?: number;
  height?: number;
}

export interface NodeClockOptions {
  skewMs?: number;
  driftPpm?: number;
}

export interface NodeLocalityOptions {
  zone?: string;
  rack?: string;
  dc?: string;
}

export interface NodeOptions {
  ip?: string;
  role?: "service" | "driver" | string;
  zone?: string;
  rack?: string;
  dc?: string;
  locality?: NodeLocalityOptions;
  root?: PathInput;
  rootHash?: string;
  image?: string;
  build?: DockerBuildInput;
  packages?: readonly string[];
  entrypoint?: string | readonly string[];
  env?: Record<string, string> | readonly string[];
  cwd?: string;
  uid?: number;
  gid?: number;
  memMib?: number;
  cores?: number;
  clock?: NodeClockOptions;
  clockSkewMs?: number;
  clockDriftPpm?: number;
  display?: boolean | NodeDisplayOptions;
  displayWidth?: number;
  displayHeight?: number;
  disk?: number | NodeDiskOptions;
  diskMib?: number;
  diskImage?: PathInput;
  diskMount?: string;
  nestedKvm?: boolean;
  files?: Record<string, NodeFileEntry>;
  mounts?: readonly NodeMountSpec[];
  aliases?: readonly string[];
  extraHosts?: Record<string, string> | readonly string[];
}

export interface LinkOptions {
  latency?: import("./duration.js").Duration;
  jitter?: import("./duration.js").Duration;
  latencyMs?: number;
  latencyUs?: number;
  jitterMs?: number;
  jitterUs?: number;
  dropPpm?: number;
  duplicatePpm?: number;
  bidirectional?: boolean;
}

export interface NetworkOptions {
  subnet?: string;
  latency?: import("./duration.js").Duration;
  jitter?: import("./duration.js").Duration;
  latencyMs?: number;
  latencyUs?: number;
  jitterMs?: number;
  jitterUs?: number;
  dropPpm?: number;
  duplicatePpm?: number;
}
