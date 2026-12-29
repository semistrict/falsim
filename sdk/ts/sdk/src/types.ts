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

  toWire(): NemesisSpecFile {
    const out: NemesisSpecFile = {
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

export type NemesisInput = Nemesis | NemesisConfig | NemesisSpecFile | Record<string, unknown>;

function pickNum(obj: Record<string, unknown>, camel: string, snake: string): number | undefined {
  const raw = obj[camel] !== undefined ? obj[camel] : obj[snake];
  return raw !== undefined && raw !== null ? Number(raw) : undefined;
}

function pickBool(obj: Record<string, unknown>, camel: string, snake: string): boolean | undefined {
  const raw = obj[camel] !== undefined ? obj[camel] : obj[snake];
  return raw !== undefined && raw !== null ? Boolean(raw) : undefined;
}

export function nemesisToWire(input: NemesisInput): NemesisSpecFile {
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

  toWire(): DiskFaultsSpec {
    const out: DiskFaultsSpec = {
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

export type DiskFaultsInput =
  | DiskFaults
  | DiskFaultsConfig
  | DiskFaultsSpec
  | Record<string, unknown>;

export function diskFaultsToWire(input: DiskFaultsInput): DiskFaultsSpec {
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

/** Structured explanation of why a cached fork stage or leaf could not be reused. */
export interface CacheMissReason {
  scope: string;
  node?: string | null;
  path?: string | null;
  op: string;
  detail: string;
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
  cache_hit?: boolean;
  cache_miss?: CacheMissReason | null;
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
  cached_leaves?: number;
  executed_leaves?: number;
  cache_misses?: CacheMissReason[];
  wall_ms: number;
  root_cluster_id?: string | null;
  reports?: unknown[];
  branches: ForkBranchResult<TBranch>[];
}

/**
 * Formats a concise human-readable summary of stage/leaf cache hits and exact
 * `(node, path, op)` cache misses from a `ForkRunReport`.
 */
export function formatCacheExplanation(report: ForkRunReport): string {
  const stage = report.cache_stage ?? "none";
  const cached = report.cached_leaves ?? 0;
  const executed = report.executed_leaves ?? report.total_leaves - cached;
  const lines = [
    `cache: hit=${String(report.cache_hit)} stage=${stage} leaves=${report.total_leaves} (cached=${cached}, executed=${executed})`,
  ];
  for (const m of report.cache_misses ?? []) {
    const loc =
      m.node && m.path
        ? ` [${m.node}:${m.path} op=${m.op}]`
        : m.node
          ? ` [${m.node} op=${m.op}]`
          : m.path
            ? ` [${m.path} op=${m.op}]`
            : ` [op=${m.op}]`;
    lines.push(`  miss ${m.scope}:${loc} ${m.detail}`);
  }
  return lines.join("\n");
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
  /** Bypass reading and writing both stage snapshots and cached leaf results. */
  noCache?: boolean;
  /** Reuse cached stage snapshots while forcing every leaf branch to run fresh. */
  noLeafCache?: boolean;
  /** Run with a fresh deterministic seed isolated from baseline fork caches. */
  freshSeed?: number | "random";
  /** Print exact `(node, path, op)` cache hit/miss explanations to stderr. */
  explainCache?: boolean;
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
  ebpf?: import("./ebpf.js").EbpfInput;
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

// ---------------------------------------------------------------------------
// Wire spec types (matching `falsim_trace::cluster::ClusterSpecFile` & friends)
// ---------------------------------------------------------------------------

/** Inline file written into a guest node before its command starts (`NodeFileSpec`). */
export interface NodeFileSpec {
  path: string;
  contents: string;
  mode?: number;
}

/** Wire Dockerfile build configuration (`DockerBuildSpec`). */
export interface DockerBuildWireSpec {
  context: string;
  dockerfile?: string;
  target?: string;
  args?: Record<string, string>;
}

/** Per-directed-link network override (`LinkSpecFile`). */
export interface LinkSpecFile {
  from: string;
  to: string;
  latency_ms?: number;
  latency_us?: number;
  jitter_ms?: number;
  jitter_us?: number;
  drop_ppm?: number;
}

/** Cluster network settings in a wire spec (`NetworkSpecFile`). */
export interface NetworkSpecFile {
  subnet?: string;
  latency_ms?: number;
  latency_us?: number;
  jitter_ms?: number;
  jitter_us?: number;
  drop_ppm?: number;
  duplicate_ppm?: number;
  links?: LinkSpecFile[];
}

/** Scripted fault entry in a wire spec (`FaultSpecFile`). */
export interface FaultSpecFile {
  at_ms: number;
  kind: string;
  groups?: string[][];
  blocked?: [string, string][];
  node?: string;
  until_ms?: number;
  io_error_ppm?: number;
  mounts?: NodeMountSpec[];
}

/** Schedule-driven nemesis wire settings (`NemesisSpecFile`). */
export interface NemesisSpecFile {
  tick_ms?: number;
  partition_prob_ppm?: number;
  heal_prob_ppm?: number;
  crash_prob_ppm?: number;
  restart_prob_ppm?: number;
  replace_prob_ppm?: number;
  max_crashed?: number;
  clog_prob_ppm?: number;
  pause_prob_ppm?: number;
  asymmetric_partition_prob_ppm?: number;
  clock_step_prob_ppm?: number;
  max_clock_step_ms?: number;
  clock_drift_prob_ppm?: number;
  max_clock_drift_ppm?: number;
  disk_stall_prob_ppm?: number;
  max_disk_stall_ms?: number;
  disk_error_prob_ppm?: number;
  max_disk_error_ms?: number;
  disk_error_io_ppm?: number;
  protect_nodes?: string[];
}

/** Deterministic disk fault injection wire settings (`DiskFaultConfig`). */
export interface DiskFaultsSpec {
  seed?: number;
  read_latency_us?: number;
  write_latency_us?: number;
  flush_latency_us?: number;
  jitter_us?: number;
  partial_flush_on_crash_ppm?: number;
  torn_write_on_crash_ppm?: number;
  io_error_ppm?: number;
  arm_after_mount?: boolean;
  fail_writes_only?: boolean;
}

/** One node entry in a declarative wire cluster spec (`NodeSpecFile`). */
export interface NodeSpecFile {
  name: string;
  ip?: string;
  root?: string;
  root_hash?: string;
  packages?: string[];
  image?: string;
  build?: DockerBuildWireSpec;
  entrypoint?: string[];
  cwd?: string;
  command?: string[];
  env?: string[];
  uid?: number;
  gid?: number;
  mem_mib?: number;
  cores?: number;
  clock_skew_ms?: number;
  clock_drift_ppm?: number;
  role?: "service" | "driver" | string;
  zone?: string;
  rack?: string;
  dc?: string;
  display?: boolean;
  display_width?: number;
  display_height?: number;
  disk_mib?: number;
  disk_image?: string;
  disk_mount?: string;
  nested_kvm?: boolean;
  files?: NodeFileSpec[];
  mounts?: NodeMountSpec[];
  aliases?: string[];
  extra_hosts?: string[];
  ebpf?: import("./ebpf.js").EbpfSpec[];
}

/** Declarative cluster specification (`ClusterSpecFile`). */
export interface ClusterSpecFile {
  name: string;
  mem_mib?: number;
  cores?: number;
  stop_when?: "all" | "any" | "driver" | string;
  max_virtual_ms?: number;
  slice_us?: number;
  sched_fuzz_ppm?: number;
  packages?: string[];
  network?: NetworkSpecFile;
  faults?: FaultSpecFile[];
  nemesis?: NemesisSpecFile;
  corpus_in?: string;
  corpus_out?: string;
  trigger_probes?: string[];
  ebpf?: import("./ebpf.js").EbpfSpec[];
  nodes: NodeSpecFile[];
}

/** Wire `options` object submitted to `/explore`. */
export interface ExploreWireOptions {
  mode?: "guided" | "flat" | string;
  branches?: number;
  time_budget_ms?: number;
  sample_ms?: number;
  edge_buckets?: "presence" | "afl" | string;
  sancov?: "all" | "services" | "service" | "none" | string;
  sancov_nodes?: string[];
  warm_ms?: number;
  warm_until_signal?: string;
  quiesce_ms?: number;
  warm_cache?: boolean;
  seed?: number;
  jobs?: number;
  epoch?: number;
  mem_mib?: number;
  cores?: number;
  max_virtual_ms?: number;
  nemesis_enabled?: boolean;
  buggify?: boolean;
  jitter_ms?: number;
  jitter_us?: number;
  disk_faults?: DiskFaultsSpec;
  all?: boolean;
  max_failure_groups?: number;
  abort_on_systematic_failure?: boolean;
  strict_properties?: boolean;
  edge_pause_ppm?: number;
  edge_pause_mode?: "uniform" | "adaptive" | string;
  sched_fuzz_ppm?: number;
  record_failure?: boolean;
  record_max_groups?: number;
  minimize?: boolean;
  minimize_max_trials?: number;
  minimize_budget_ms?: number;
  wall_timeout_ms?: number;
  trigger_probes?: string[];
  want_report_html?: boolean;
  want_repro?: boolean;
  [key: string]: unknown;
}

/** Wire `options` object submitted to `/run`. */
export interface RunWireOptions {
  seed?: number;
  schedule?: number;
  epoch?: number;
  mem_mib?: number;
  cores?: number;
  max_virtual_ms?: number;
  nemesis_enabled?: boolean;
  buggify?: boolean;
  keyframes?: boolean;
  wall_timeout_ms?: number;
  sched_fuzz_ppm?: number;
  [key: string]: unknown;
}

// ---------------------------------------------------------------------------
// Report, verdict, and live session result types
// ---------------------------------------------------------------------------

/** Why a cluster execution stopped (`ClusterStop`). */
export type ClusterStop =
  | "completed"
  | "stalled"
  | "max_virtual_time"
  | "timed_out"
  | "paused"
  | string;

/** Immediate or delayed fault action recorded in an exploration lineage (`BranchFault`). */
export type ExploreBranchFault =
  | "heal"
  | "unclog_all"
  | { partition: { groups: number[][] } }
  | { asymmetric_partition: { blocked: [number, number][] } }
  | { pause: { node: number } }
  | { resume: { node: number } }
  | { clog_link: { from: number; to: number; until_ns: number } }
  | { clog_node: { node: number; until_ns: number } }
  | { crash: { node: number } }
  | { restart: { node: number } }
  | { replace_node: { node: number } }
  | { step_clock: { node: number; delta_ns: number } }
  | { set_clock_drift: { node: number; drift_ppm: number } }
  | { set_edge_pause: { ppm: number; adaptive: boolean } }
  | { stall_disk: { node: number; until_ns: number } }
  | { unstall_disk: { node: number } }
  | { set_disk_error: { node: number; io_error_ppm: number; until_ns: number } }
  | Record<string, unknown>;

/** One step of an exploration branch's lineage (`LineageStep`). */
export interface ExploreLineageStep {
  from_ns: number;
  seed: number;
  schedule: number;
  buggify: boolean;
  nemesis: boolean;
  force_buggify: [number, boolean][];
  faults: ExploreBranchFault[];
  delayed_faults: [number, ExploreBranchFault][];
}

/** Outcome of one explored branch (`BranchOutcome`). */
export interface ExploreOutcome {
  seed: number;
  schedule: number;
  passed: boolean;
  stop: ClusterStop;
  cluster_ns: number;
  cluster_step: number;
  wall_ms: number;
  rewind_us: number;
  pages_rewritten: number;
  failure_reasons: string[];
  depth: number;
  lineage: ExploreLineageStep[];
  features: number;
  new_features: number;
  corpus_entry: number | null;
  at_ms: number;
  budget_cutoff: boolean;
  error: string | null;
  max_probes: Record<string, number>;
}

/** Summary of one distinct failure signature observed during exploration (`FailureGroup`). */
export interface ExploreFailureGroup {
  signature: string;
  count: number;
  first_seed: number;
  first_schedule: number;
  first_depth: number;
  first_cluster_ns: number;
  failure_reasons: string[];
  recorded_run_id?: string | null;
}

/** Guest coverage region overflow & SanCov mapping counters (`RegionStats`). */
export interface ExploreRegionStats {
  sites_full: number;
  names_full: number;
  sancov_modules: number;
  sancov_partial: number;
  sancov_lost: number;
  modules_full: number;
  events_dropped: number;
}

/** Best live Antithesis guidance observation for one guided assertion (`GuidanceSummary`). */
export interface ExploreGuidanceSummary {
  kind: "numeric" | "boolean" | string;
  maximize: boolean;
  best_value: number;
  hits: number;
}

/** Campaign-level property catalog summary aggregated across branches (`PropertySummary`). */
export interface ExplorePropertySummary {
  kind: "always" | "always_or_unreachable" | "sometimes" | "reachable" | "unreachable" | string;
  must_hit: boolean;
  registered: boolean;
  hits: number;
  true_hits: number;
  false_hits: number;
  branches_hit: number;
  branches_true: number;
  branches_false: number;
}

/** One coverage growth timeline sample (`GrowthPoint`). */
export interface ExploreGrowthPoint {
  at_ms: number;
  branches: number;
  features: number;
  points: number;
  corpus: number;
}

/** One retained corpus entry in an exploration report (`CorpusEntry`). */
export interface ExploreCorpusEntry {
  id: number;
  parent: number | null;
  lineage: ExploreLineageStep[];
  branch: number;
  found_ms: number;
  new_features: number;
  new_probes: string[];
  new_edges?: [number, number, number][];
  new_edge_count?: number;
  new_syscalls?: [number, string][];
  new_states?: string[];
  picks: number;
}

export interface ExploreProbeDivergence {
  at_ns: number;
  node: string;
  passing?: string | null;
  failing?: string | null;
}

export interface ExploreNetDivergence {
  at_ns: number;
  passing?: string | null;
  failing?: string | null;
}

export interface ExploreLogDivergence {
  at_ns: number;
  node: string;
  line_index: number;
  passing?: string | null;
  failing?: string | null;
}

/** Divergence diff between minimized failing run and closest passing sibling (`DivergenceDiff`). */
export interface ExploreDivergenceDiff {
  fork_at_ns: number;
  passing_lineage: ExploreLineageStep[];
  boundary_reached: boolean;
  trace_truncated?: boolean;
  truncated_streams?: string[];
  earliest_kind?: string | null;
  earliest_ns?: number | null;
  first_probe?: ExploreProbeDivergence | null;
  failing_only_probes?: string[];
  passing_only_probes?: string[];
  divergent_edges?: number;
  first_net_event?: ExploreNetDivergence | null;
  first_log?: ExploreLogDivergence | null;
}

/** Summary of inline failure minimization & divergence diffing (`MinimizedFailure`). */
export interface ExploreMinimizedFailure {
  original_steps: number;
  minimized_steps: number;
  original_mutations: number;
  minimized_mutations: number;
  materialized_mutations?: number | null;
  nemesis_materialized_faults?: number;
  trials: number;
  error_trials?: number;
  incomplete?: boolean;
  error?: string | null;
  elapsed_ms: number;
  outcome: ExploreOutcome;
  divergence?: ExploreDivergenceDiff | null;
  reproducer_path?: string | null;
}

/** Structured campaign result returned by `Cluster.explore()` and `HotbedBackend.explore()` (`ExploreReport`). */
export interface ExploreReport {
  name: string;
  mode: string;
  workers: number;
  warm_ms: number;
  warm_until_signal?: string | null;
  quiesce_ms?: number;
  warm_cache_hit?: boolean;
  boot_ms: number;
  elapsed_ms: number;
  minimize_ms?: number;
  record_ms?: number;
  branches_per_sec: number;
  total_branches: number;
  passed: number;
  failed: number;
  features: number;
  points: number;
  corpus_size: number;
  probes: string[];
  max_probes?: Record<string, number>;
  max_probes_sum?: Record<string, number>;
  guidance?: Record<string, ExploreGuidanceSummary>;
  properties?: Record<string, ExplorePropertySummary>;
  unmet_properties?: string[];
  strict_properties?: boolean;
  properties_failed?: boolean;
  verdict?: "passed" | "failed" | "error" | string;
  edge_pauses?: number;
  sched_fuzz_events?: number;
  buggify_sites?: number;
  trigger_probes?: string[];
  trigger_forks?: number;
  cross_node_pairs?: number;
  state_features?: number;
  cross_node_state_pairs?: number;
  switch_features?: number;
  syscall_features?: number;
  syscalls_dropped?: number;
  unreached_probes: string[];
  sancov: ExploreRegionStats;
  avg_rewind_ms: number;
  avg_branch_ms?: number;
  first_failure: ExploreOutcome | null;
  first_failure_ms: number | null;
  minimized_failure?: ExploreMinimizedFailure | null;
  failure_groups?: ExploreFailureGroup[];
  errors: number;
  first_error: ExploreOutcome | null;
  aborted_reason?: string | null;
  reproducer_path?: string | null;
  recorded_run_id: string | null;
  report_html_path?: string | null;
  report_html_error?: string | null;
  shard_index?: number | null;
  shard_count?: number | null;
  coverage_digest_path?: string | null;
  corpus_loaded?: number;
  corpus_dropped?: number;
  corpus_out_path?: string | null;
  growth: ExploreGrowthPoint[];
  corpus: ExploreCorpusEntry[];
  outcomes: ExploreOutcome[];
}

/** Whole-cluster pass/fail verdict (`ClusterVerdict`). */
export type ClusterVerdict =
  | { state: "unfinished" }
  | { state: "passed" }
  | { state: "failed"; reasons: string[] };

/** Per-node final outcome inside `ClusterRunOutcome` (`ClusterNodeResult`). */
export interface ClusterNodeResult {
  name: string;
  role: string;
  steps: number;
  local_ns: number;
  boot_count: number;
  incarnation?: number;
  status: number | null;
  verdict: unknown;
}

/** Recorded outcome of a cluster execution (`ClusterRunOutcome`). */
export interface ClusterRunOutcome {
  stop: ClusterStop;
  cluster_ns: number;
  cluster_step: number;
  wall_ms: number;
  nodes: ClusterNodeResult[];
  tx_frames: number;
  delivered_frames: number;
  dropped_frames: number;
  duplicated_frames: number;
  partitions: number;
  crashes: number;
  restarts: number;
  replacements?: number;
}

/** Result returned by `Cluster.runSpec()` and `HotbedBackend.run()`. */
export interface ClusterRunResult {
  id?: string;
  name?: string;
  verdict: ClusterVerdict | "passed" | "failed" | string;
  trace_hash?: string | null;
  outcome?: ClusterRunOutcome | null;
  probes?: Record<string, number>;
  buggify_sites?: Record<string, boolean>;
  reports?: unknown[];
  branches?: ForkBranchResult[];
  [key: string]: unknown;
}

/** Per-node live snapshot returned by `start()` / `status()` / `advance()` (`NodeStatus`). */
export interface NodeStatus {
  name: string;
  ip: string;
  mac: string;
  role: string;
  zone?: string;
  rack?: string;
  dc?: string;
  step: number;
  local_ns: number;
  boot_count: number;
  incarnation: number;
  crashed: boolean;
  paused: boolean;
  exited: boolean;
  exit_code: number | null;
}

/** One guest connection parked on `http://falsim/barrier/<name>` (`ParkedBarrier`). */
export interface ParkedBarrier {
  node: string;
  name: string;
}

/** Cumulative virtual switch counters (`NetStats`). */
export interface ClusterNetStats {
  tx_frames: number;
  delivered_frames: number;
  dropped_frames: number;
  duplicated_frames: number;
  partitions: number;
  crashes: number;
  restarts: number;
  clogs?: number;
  pauses?: number;
}

/** Live cluster status returned by `Cluster.start()` and `Cluster.status()` (`ClusterStatus`). */
export interface ClusterStartResult {
  id: string;
  name: string;
  seed: number;
  schedule: number;
  cluster_ns: number;
  cluster_step: number;
  nemesis_enabled: boolean;
  buggify_enabled: boolean;
  stats: ClusterNetStats;
  active_partitions: [string, string][];
  waiting_barriers: ParkedBarrier[];
  probes: Record<string, number>;
  nodes: NodeStatus[];
  failure_reasons?: string[];
}

/** Result returned by `Cluster.advance()` (`AdvanceResult`). */
export interface ClusterAdvanceResult {
  cluster_ns: number;
  cluster_step: number;
  stop: ClusterStop;
  nodes: NodeStatus[];
}
