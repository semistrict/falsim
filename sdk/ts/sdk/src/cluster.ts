/**
 * TypeScript-native simulation & cluster controller (`Cluster` / `Simulation`),
 * typed `SnapshotHandle` & `CheckpointHandle`, zero-port `ClusterInspection`
 * + `TunnelConnection`, `LocalTcpProxy`, and standalone `runs` & `inspect` helpers.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import {
  durationToMs,
  durationToNs,
  durationToPositiveSecs,
  durationToUs,
  type Duration,
} from "./duration.js";
import { normalizeEbpfSpecs, type EbpfInput, type EbpfSpec } from "./ebpf.js";
import { AsyncGrpcClient, type TunnelReader, type TunnelWriter } from "./grpcClient.js";
import * as hid from "./hid.js";
import {
  HotbedBackend,
  collectKnownProbes,
  estimateHotbedMemBytes,
  normalizeHotbedOverrides,
  resolveBackend,
  type HotbedExploreRequest,
  type HotbedOverride,
  type HotbedProgressForwardOptions,
  type ProgressCallback,
  type StartedCallback,
} from "./hotbed.js";
import { NodeHandle, type WaitTimeoutOptions } from "./node.js";
import {
  hostPath,
  normalizeBuildSpec,
  normalizeOciImageRef,
  rebaseOciImageRef,
  rebaseRelativePath,
  resolveLocalClusterSelector,
  splitShellWords,
  toPathString,
} from "./paths.js";
import {
  ClusterError,
  DeadlockError,
  GuestFileNotFoundError,
  ProbeEvent,
  SignalEvent,
  branchToWire,
  diskFaultsToWire,
  formatCacheExplanation,
  nemesisToWire,
  type BootCountResult,
  type BoundForward,
  type BranchInput,
  type CatToFileResult,
  type CheckpointResult,
  type ClusterAdvanceResult,
  type ClusterRunResult,
  type ClusterSpecFile,
  type ClusterStartResult,
  type ClusterTimeResult,
  type DiskFaultsConfig,
  type DiskFaultsInput,
  type ExploreReport,
  type ExploreWireOptions,
  type FaultSpecFile,
  type ForkRunReport,
  type ForwardSpec,
  type InspectionInfo,
  type LinkOptions,
  type LinkSpecFile,
  type LogsResult,
  type NemesisInput,
  type NodeMountSpec,
  type NemesisSpecFile,
  type NetworkSpecFile,
  type NodeOptions,
  type NodeSpecFile,
  type PartitionResult,
  type PathInput,
  type ReleaseResult,
  type ReplaceNodeResult,
  type RewindResult,
  type RunForkTreeOptions,
  type RunWireOptions,
  type SnapshotResult,
  type ToggleBuggifyResult,
  type ToggleNemesisResult,
  type UntilResult,
} from "./types.js";

function resolveFreshSeed(value: number | "random" | undefined): number | undefined {
  if (value === undefined) return undefined;
  if (value === "random") {
    const n = crypto.randomBytes(6).readUIntBE(0, 6);
    return n > 0 ? n : 1;
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(
      `freshSeed must be a non-negative safe integer or "random", got ${String(value)}`,
    );
  }
  return value;
}

function envFlagTruthy(name: string): boolean {
  const raw = process.env[name]?.trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
}

function normalizeForwardSpec(item: ForwardSpec): {
  node: string;
  guest_port: number;
  host_port: number;
} {
  if (Array.isArray(item)) {
    if (item.length === 2) {
      return { node: String(item[0]), guest_port: Math.trunc(item[1]), host_port: 0 };
    }
    if (item.length === 3) {
      return {
        node: String(item[0]),
        guest_port: Math.trunc(item[1]),
        host_port: Math.trunc(item[2]),
      };
    }
    throw new RangeError(`invalid forward spec: ${JSON.stringify(item)}`);
  }
  const obj = item as {
    node: string;
    guestPort?: number;
    guest_port?: number;
    hostPort?: number;
    host_port?: number;
  };
  return {
    node: String(obj.node),
    guest_port: Math.trunc(obj.guestPort ?? obj.guest_port ?? 0),
    host_port: Math.trunc(obj.hostPort ?? obj.host_port ?? 0),
  };
}

function boundForwardFromWire(raw: Record<string, unknown>): BoundForward {
  return {
    node: String(raw.node ?? ""),
    guest_ip: String(raw.guest_ip ?? ""),
    guest_port: Number(raw.guest_port ?? 0),
    host: String(raw.host ?? ""),
    host_port: Number(raw.host_port ?? 0),
    url: String(raw.url ?? ""),
  };
}

/**
 * Full-duplex zero-port connection over gRPC `Tunnel` with `await using` support.
 */
export class TunnelConnection {
  public readonly reader: TunnelReader;
  public readonly writer: TunnelWriter;

  constructor(reader: TunnelReader, writer: TunnelWriter) {
    this.reader = reader;
    this.writer = writer;
  }

  read(n = -1): Promise<Buffer> {
    return this.reader.read(n);
  }

  readExactly(n: number): Promise<Buffer> {
    return this.reader.readExactly(n);
  }

  readUntil(separator: Buffer | string = "\n"): Promise<Buffer> {
    return this.reader.readUntil(separator);
  }

  readLine(): Promise<Buffer> {
    return this.reader.readLine();
  }

  write(data: Buffer | Uint8Array | string): void {
    this.writer.write(data);
  }

  async send(data: Buffer | Uint8Array | string): Promise<void> {
    this.writer.write(data);
    await this.writer.drain();
  }

  drain(): Promise<void> {
    return this.writer.drain();
  }

  async close(): Promise<void> {
    this.writer.close();
    await this.writer.waitClosed();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

/**
 * First-class handle for an in-session cluster snapshot.
 * Supports in-place rollback (`restore()`), persistence (`save()`), and
 * parallel multi-worker branching (`fanOut()`).
 */
export class SnapshotHandle<TNodeName extends string = string> {
  private readonly cluster: Cluster<TNodeName>;
  public readonly name: string;
  private savedTempDir: string | null = null;
  private savedPath: string | null = null;
  private savingPromise: Promise<string> | null = null;

  constructor(cluster: Cluster<TNodeName>, name: string) {
    this.cluster = cluster;
    this.name = name;
  }

  /** Restores the live simulation in place to this snapshot. */
  restore(): Promise<SnapshotResult> {
    return this.cluster.restore(this.name);
  }

  /** Saves this snapshot directly to a `.rwcsnap` file on disk. */
  save(outPath: PathInput): Promise<string> {
    return this.cluster.saveSnapshot(outPath, { name: this.name });
  }

  /**
   * Lazily persists this snapshot to a reusable `.rwcsnap` file on disk and
   * forks a fresh, independent `Cluster` instance from it.
   *
   * Call `cleanupForkCache()` (or close the owning test fixture) once all forks
   * have been launched to remove the temporary `.rwcsnap` file.
   */
  async fork<TName extends string = TNodeName>(
    opts: {
      name?: string;
      snapshotPath?: PathInput;
      keyframes?: boolean;
      echo?: boolean;
      clock?: string;
      cpu?: string;
      falsimBin?: string;
      target?: string;
      socketPath?: string;
      dedicated?: boolean;
    } = {},
  ): Promise<Cluster<TName>> {
    let snapPath: string;
    if (opts.snapshotPath !== undefined) {
      snapPath = toPathString(opts.snapshotPath);
      if (!fs.existsSync(snapPath)) {
        await this.save(snapPath);
      }
    } else if (this.savedPath !== null) {
      snapPath = this.savedPath;
    } else {
      if (this.savingPromise === null) {
        this.savingPromise = (async () => {
          const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-fork-"));
          const dest = path.join(tmpDir, `${this.name.replace(/[^a-zA-Z0-9_-]/g, "_")}.rwcsnap`);
          try {
            await this.save(dest);
            this.savedTempDir = tmpDir;
            this.savedPath = dest;
            return dest;
          } catch (err) {
            try {
              fs.rmSync(tmpDir, { recursive: true, force: true });
            } catch {
              // Ignore temp cleanup errors.
            }
            this.savingPromise = null;
            throw err;
          }
        })();
      }
      snapPath = await this.savingPromise;
    }

    const effectiveTarget = opts.target ?? process.env.FALSIM_GRPC_TARGET;
    const dedicated = opts.dedicated ?? !effectiveTarget;
    return Cluster.fromSnapshot<TName>(snapPath, {
      name: opts.name ?? `${this.name}-fork`,
      keyframes: opts.keyframes,
      echo: opts.echo,
      clock: opts.clock,
      cpu: opts.cpu,
      falsimBin: opts.falsimBin,
      target: effectiveTarget,
      socketPath: opts.socketPath,
      dedicated,
    });
  }

  /**
   * Registers an externally managed `.rwcsnap` path on disk (for example a
   * persistent snapshot cache) so subsequent `fork()` calls reuse it directly
   * without re-saving a temporary copy. `cleanupForkCache()` will not delete it.
   */
  seedForkCachePath(snapPath: PathInput): void {
    this.savedPath = toPathString(snapPath);
    this.savedTempDir = null;
    this.savingPromise = null;
  }

  /** Deletes any temporary `.rwcsnap` file created by `fork()`. */
  cleanupForkCache(): void {
    const dir = this.savedTempDir;
    this.savedTempDir = null;
    this.savedPath = null;
    this.savingPromise = null;
    if (dir !== null) {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch {
        // Ignore temp cleanup errors.
      }
    }
  }

  /**
   * Saves this snapshot to a temporary file (unless `snapshotPath` is provided)
   * and fans out `items` across parallel isolated simulations.
   */
  async fanOut<TItem, TResult>(
    items: readonly TItem[],
    workerFn: (branch: Cluster<TNodeName>, item: TItem) => Promise<TResult>,
    opts: {
      maxWorkers?: number;
      namePrefix?: string;
      snapshotPath?: PathInput;
      closeOrigin?: boolean;
      keyframes?: boolean;
      echo?: boolean;
      clock?: string;
      cpu?: string;
      falsimBin?: string;
      target?: string;
    } = {},
  ): Promise<Array<[TItem, TResult]>> {
    let tmpDir: string | null = null;
    let snapPath: string;
    if (opts.snapshotPath !== undefined) {
      snapPath = toPathString(opts.snapshotPath);
    } else {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-fanout-"));
      snapPath = path.join(tmpDir, `${this.name.replace(/[^a-zA-Z0-9_-]/g, "_")}.rwcsnap`);
    }
    try {
      await this.save(snapPath);
      if (opts.closeOrigin) {
        await this.cluster.close();
      }
      return await Cluster.fanOut<TItem, TResult, TNodeName>(snapPath, items, workerFn, {
        maxWorkers: opts.maxWorkers,
        namePrefix: opts.namePrefix ?? this.name,
        keyframes: opts.keyframes,
        echo: opts.echo,
        clock: opts.clock,
        cpu: opts.cpu,
        falsimBin: opts.falsimBin,
        target: opts.target,
      });
    } finally {
      if (tmpDir !== null) {
        try {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        } catch {
          // Ignore temp cleanup errors.
        }
      }
    }
  }

  toString(): string {
    return this.name;
  }
}

/**
 * First-class handle for a fast, zero-disk in-RAM checkpoint.
 */
export class CheckpointHandle<TNodeName extends string = string> {
  private readonly cluster: Cluster<TNodeName>;
  public readonly name: string;
  public readonly clusterNs: number;
  public readonly clusterStep: number;

  constructor(cluster: Cluster<TNodeName>, info: CheckpointResult) {
    this.cluster = cluster;
    this.name = info.checkpoint;
    this.clusterNs = info.cluster_ns;
    this.clusterStep = info.cluster_step;
  }

  /** Rewinds the live simulation in place to this checkpoint with optional perturbations. */
  rewind(branch?: BranchInput): Promise<RewindResult> {
    return this.cluster.rewind(this.name, { branch });
  }

  toString(): string {
    return this.name;
  }
}

/**
 * Ephemeral local TCP listener backed by `ClusterInspection.openConnection`.
 * Lets external tools (Playwright `connectOverCDP`, `ssh`, `psql`, `curl`)
 * connect over TCP while every byte travels through the gRPC `Tunnel` stream.
 */
export class LocalTcpProxy {
  private readonly inspection: ClusterInspection<string>;
  private readonly node: string;
  private readonly guestPort: number;
  private readonly bindHost: string;
  private readonly bindPort: number;
  private readonly scheme: string;
  private server: net.Server | null = null;
  private readonly activeSockets = new Set<net.Socket>();
  public host: string;
  public port: number;
  public url = "";

  constructor(
    inspection: ClusterInspection<string>,
    node: string,
    guestPort: number,
    opts: { host?: string; port?: number; scheme?: string } = {},
  ) {
    this.inspection = inspection;
    this.node = node;
    this.guestPort = Math.trunc(guestPort);
    this.bindHost = opts.host ?? "127.0.0.1";
    this.bindPort = Math.trunc(opts.port ?? 0);
    this.scheme = opts.scheme ?? "http";
    this.host = this.bindHost;
    this.port = this.bindPort;
  }

  async start(): Promise<this> {
    if (this.server) return this;
    const server = net.createServer((socket) => {
      this.activeSockets.add(socket);
      socket.on("close", () => this.activeSockets.delete(socket));
      void this.handleClient(socket);
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.bindPort, this.bindHost, () => {
        server.off("error", reject);
        resolve();
      });
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      server.close();
      throw new ClusterError("failed to bind local TCP proxy");
    }
    this.server = server;
    this.host = addr.address;
    this.port = addr.port;
    this.url = `${this.scheme}://${this.host}:${this.port}`;
    return this;
  }

  private async handleClient(socket: net.Socket): Promise<void> {
    let tunnel: { reader: TunnelReader; writer: TunnelWriter };
    try {
      tunnel = await this.inspection.openConnection(this.node, this.guestPort);
    } catch {
      socket.destroy();
      return;
    }

    const { reader, writer } = tunnel;
    const tcpToTunnel = new Promise<void>((resolve) => {
      let chain = Promise.resolve();
      socket.on("data", (chunk: Buffer) => {
        chain = chain
          .then(async () => {
            if (!writer.isClosing()) {
              writer.write(chunk);
              await writer.drain();
            }
          })
          .catch(() => {
            // Ignore write errors on closing tunnel.
          });
      });
      const finish = () => {
        chain
          .then(() => writer.flushEof())
          .catch(() => undefined)
          .finally(resolve);
      };
      socket.once("end", finish);
      socket.once("error", finish);
      socket.once("close", finish);
    });

    const tunnelToTcp = (async () => {
      try {
        for await (const chunk of reader) {
          if (socket.destroyed) break;
          await new Promise<void>((resolve) => {
            if (socket.write(chunk)) {
              resolve();
            } else {
              socket.once("drain", resolve);
            }
          });
        }
      } catch {
        // Ignore read errors on teardown.
      } finally {
        try {
          socket.end();
        } catch {
          // Ignore end errors.
        }
      }
    })();

    try {
      await Promise.allSettled([tcpToTunnel, tunnelToTcp]);
    } finally {
      writer.close();
      await writer.waitClosed();
      socket.destroy();
    }
  }

  async close(): Promise<void> {
    for (const sock of this.activeSockets) {
      sock.destroy();
    }
    this.activeSockets.clear();
    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export interface ClusterInspectionOptions<TNodeName extends string = string> {
  cluster?: string | null;
  at?: Duration;
  atMs?: number;
  forward?: readonly ForwardSpec<TNodeName>[];
  bind?: string;
  keepAlive?: boolean;
  grpcClient?: AsyncGrpcClient;
  falsimBin?: string;
  target?: string;
  socketPath?: string;
  dedicated?: boolean;
}

/**
 * Holds a read-only historical inspection fork with zero-port gRPC
 * bidirectional TCP streams (and optional host TCP forwards).
 */
export class ClusterInspection<TNodeName extends string = string> {
  private readonly clusterRef: string | null;
  private readonly specs: Array<{ node: string; guest_port: number; host_port: number }>;
  private readonly atMsReq: number;
  private readonly bind: string;
  private readonly keepAlive: boolean;
  private readonly ownsClient: boolean;
  private readonly grpc: AsyncGrpcClient;

  public id: number | null = null;
  public cluster: string;
  public atMs: number;
  public readOnlyFork = true;
  public nodes: string[] = [];
  public forwards: BoundForward[] = [];

  constructor(opts: ClusterInspectionOptions<TNodeName>) {
    this.specs = (opts.forward ?? []).map((f) => normalizeForwardSpec(f));
    this.atMsReq = opts.at !== undefined ? durationToMs(opts.at) : Math.trunc(opts.atMs ?? 0);
    this.bind = opts.bind ?? "127.0.0.1";
    this.keepAlive = Boolean(opts.keepAlive ?? false);
    this.ownsClient = !opts.grpcClient;

    const resolvedTarget = opts.dedicated
      ? undefined
      : (opts.target ?? process.env.FALSIM_GRPC_TARGET);
    const resolvedSocket = opts.dedicated
      ? undefined
      : opts.socketPath === "auto"
        ? "auto"
        : (opts.socketPath ?? process.env.FALSIM_CLUSTER_SOCK);

    this.grpc =
      opts.grpcClient ??
      new AsyncGrpcClient({
        falsimBin: opts.falsimBin,
        target: resolvedTarget,
        socketPath: resolvedSocket,
      });

    this.clusterRef =
      opts.cluster !== undefined && opts.cluster !== null
        ? resolveLocalClusterSelector(opts.cluster, this.grpc.isLocalTarget)
        : null;
    this.cluster = opts.cluster ?? "";
    this.atMs = this.atMsReq;
  }

  async open(): Promise<this> {
    const req: Record<string, unknown> = {
      at_ms: this.atMsReq,
      forwards: this.specs,
      bind: this.bind,
      keep_alive: this.keepAlive,
    };
    if (this.clusterRef !== null) {
      req.cluster = this.clusterRef;
    }
    const resp = await this.grpc.invoke<Record<string, unknown>>("OpenInspection", req);
    this.id = Number(resp.id ?? 0);
    this.cluster = String(resp.cluster ?? this.cluster);
    this.atMs = Number(resp.at_ms ?? this.atMsReq);
    this.readOnlyFork = Boolean(resp.read_only_fork ?? true);
    this.nodes = Array.isArray(resp.nodes) ? resp.nodes.map(String) : [];
    this.forwards = Array.isArray(resp.forwards)
      ? resp.forwards.map((f) => boundForwardFromWire(f as Record<string, unknown>))
      : [];
    return this;
  }

  /** Opens a raw `{ reader, writer }` gRPC Tunnel pair to `node:guestPort`. */
  async openConnection(
    node: TNodeName,
    guestPort: number,
  ): Promise<{ reader: TunnelReader; writer: TunnelWriter }> {
    if (this.id === null) {
      throw new ClusterError("inspection session is not open");
    }
    return this.grpc.openTunnel(this.id, node, guestPort);
  }

  /** Opens a zero-port `TunnelConnection` with `await using` support. */
  async connect(node: TNodeName, guestPort: number): Promise<TunnelConnection> {
    const { reader, writer } = await this.openConnection(node, guestPort);
    return new TunnelConnection(reader, writer);
  }

  /** Starts and returns an ephemeral loopback TCP proxy backed by the gRPC Tunnel. */
  async openLocalProxy(
    node: TNodeName,
    guestPort: number,
    opts: { host?: string; port?: number; scheme?: string } = {},
  ): Promise<LocalTcpProxy> {
    const proxy = this.localProxy(node, guestPort, opts);
    return proxy.start();
  }

  localProxy(
    node: TNodeName,
    guestPort: number,
    opts: { host?: string; port?: number; scheme?: string } = {},
  ): LocalTcpProxy {
    return new LocalTcpProxy(this as unknown as ClusterInspection<string>, node, guestPort, opts);
  }

  async close(): Promise<void> {
    try {
      if (this.id !== null) {
        const inspectId = this.id;
        this.id = null;
        try {
          await this.grpc.invoke("CloseInspection", { id: inspectId });
        } catch {
          // Ignore close errors.
        }
      }
    } finally {
      if (this.ownsClient) {
        await this.grpc.close();
      }
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private find(node: TNodeName, guestPort: number): BoundForward {
    const found = this.forwards.find(
      (f) => f.node === node && f.guest_port === Math.trunc(guestPort),
    );
    if (!found) {
      throw new RangeError(`no forward registered for ${node}:${guestPort}`);
    }
    return found;
  }

  port(node: TNodeName, guestPort: number): number {
    return this.find(node, guestPort).host_port;
  }

  addr(node: TNodeName, guestPort: number): [string, number] {
    const f = this.find(node, guestPort);
    return [f.host, f.host_port];
  }

  url(node: TNodeName, guestPort: number, scheme = "http"): string {
    const [host, port] = this.addr(node, guestPort);
    return `${scheme}://${host}:${port}`;
  }
}

/**
 * Opens a read-only historical inspection fork with zero-port gRPC `Tunnel`
 * streaming (ready for `await using session = await inspect(id, { at: "5.5s" })`).
 */
export async function inspect<TName extends string = string>(
  cluster: string,
  opts: Omit<ClusterInspectionOptions<TName>, "cluster" | "grpcClient"> = {},
): Promise<ClusterInspection<TName>> {
  const session = new ClusterInspection<TName>({ ...opts, cluster });
  return session.open();
}

export interface ClusterOptions {
  name?: string;
  subnet?: string;
  latency?: Duration;
  jitter?: Duration;
  latencyMs?: number | null;
  latencyUs?: number | null;
  jitterMs?: number | null;
  jitterUs?: number | null;
  dropPpm?: number;
  duplicatePpm?: number;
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
  ebpf?: EbpfInput;
  corpusIn?: PathInput;
  corpusOut?: PathInput;
  keyframes?: boolean;
  echo?: boolean;
  wallTimeout?: Duration;
  wallTimeoutMs?: number;
  clock?: string;
  swcount?: string;
  cpu?: string;
  falsimBin?: string;
  target?: string;
  socketPath?: string;
  dedicated?: boolean;
  backend?: string;
  hotbedUrl?: string;
  protoPath?: string;
}

export interface ExploreOptions {
  specPath?: PathInput;
  mode?: "guided" | "flat" | string;
  branches?: number;
  timeBudget?: Duration;
  timeBudgetMs?: number;
  sampleMs?: number;
  edgeBuckets?: "presence" | "afl" | string;
  sancov?: "all" | "services" | "service" | "none" | string;
  sancovNodes?: readonly string[];
  warm?: Duration;
  warmMs?: number;
  warmUntilSignal?: string;
  quiesceMs?: number;
  warmCache?: boolean;
  seed?: number;
  jobs?: number;
  epoch?: number;
  memMib?: number;
  cores?: number;
  maxVirtualMs?: number;
  nemesis?: boolean;
  buggify?: boolean;
  jitterMs?: number;
  jitterUs?: number;
  diskFaults?: DiskFaultsInput;
  all?: boolean;
  maxFailureGroups?: number;
  abortOnSystematicFailure?: boolean;
  strictProperties?: boolean;
  edgePausePpm?: number;
  edgePauseMode?: "uniform" | "adaptive" | string;
  schedFuzzPpm?: number;
  recordFailure?: boolean;
  recordMaxGroups?: number;
  minimize?: boolean;
  minimizeMaxTrials?: number;
  minimizeBudgetMs?: number;
  minimizeOut?: PathInput;
  reproOut?: PathInput;
  reportHtml?: PathInput;
  reportOut?: PathInput;
  coverageOut?: PathInput;
  corpusIn?: PathInput;
  corpusOut?: PathInput;
  wallTimeoutMs?: number;
  sitesFrom?: readonly PathInput[];
  knownProbes?: readonly string[];
  triggerProbes?: readonly string[];
  shardIndex?: number;
  shardCount?: number;
  backend?: string;
  shards?: number;
  hotbedUrl?: string;
  hotbedOverride?: HotbedOverride;
  arch?: string;
  node?: string;
  memBytes?: number;
  cpus?: number;
  timeoutSeconds?: number;
  wantReportHtml?: boolean;
  wantRepro?: boolean;
  onStarted?: StartedCallback;
  onProgress?: ProgressCallback;
  forwardProgress?: boolean | HotbedProgressForwardOptions;
}

export interface NetworkController<TNodeName extends string = string> {
  partition(
    a: Iterable<TNodeName>,
    b?: Iterable<TNodeName> | null,
    opts?: { symmetric?: boolean },
  ): Promise<PartitionResult>;
  partitionZone(zone: string, opts?: { symmetric?: boolean }): Promise<PartitionResult>;
  heal(a?: Iterable<TNodeName> | null, b?: Iterable<TNodeName> | null): Promise<ClusterTimeResult>;
  setLink(src: TNodeName, dst: TNodeName, opts?: LinkOptions): Promise<ClusterTimeResult>;
  clogLink(
    src: TNodeName,
    dst: TNodeName,
    durationOrOpts?:
      | Duration
      | {
          duration?: Duration;
          durationMs?: number;
          durationUs?: number;
          durationNs?: number;
          bidirectional?: boolean;
        },
    opts?: { bidirectional?: boolean },
  ): Promise<UntilResult>;
  unclogLink(
    src: TNodeName,
    dst: TNodeName,
    opts?: { bidirectional?: boolean },
  ): Promise<ClusterTimeResult>;
  clogNode(
    node: TNodeName,
    durationOrOpts?:
      | Duration
      | {
          duration?: Duration;
          durationMs?: number;
          durationUs?: number;
          durationNs?: number;
          mode?: string;
        },
    opts?: { mode?: string },
  ): Promise<UntilResult>;
  unclog(node?: TNodeName): Promise<ClusterTimeResult>;
  events(opts?: {
    since?: number;
    node?: TNodeName;
    faults?: boolean;
    drops?: boolean;
    fromMs?: number;
    toMs?: number;
    cluster?: string;
  }): Promise<Record<string, unknown>>;
  exportPcap(
    outPath: PathInput,
    opts?: { node?: TNodeName; fromMs?: number; toMs?: number; cluster?: string },
  ): Promise<Record<string, unknown>>;
}

export interface WaitController<TNodeName extends string = string> {
  signal(
    name?: string,
    opts?: WaitTimeoutOptions & {
      names?: readonly string[];
      node?: TNodeName;
      nodes?: readonly TNodeName[];
      barrier?: boolean;
      fromStart?: boolean;
    },
  ): Promise<SignalEvent | null>;
  barrier(
    name: string,
    opts?: WaitTimeoutOptions & {
      node?: TNodeName;
      nodes?: readonly TNodeName[];
      fromStart?: boolean;
    },
  ): Promise<SignalEvent | null>;
  /** Waits until every node in `nodes` (or `count` distinct nodes) emits `signal(name)`. */
  allSignals(
    name: string,
    nodesOrCount: readonly TNodeName[] | number,
    opts?: WaitTimeoutOptions & { fromStart?: boolean },
  ): Promise<Record<string, SignalEvent>>;
  /** Waits until every node in `nodes` (or `count` distinct nodes) parks at `barrier(name)`. */
  allBarriers(
    name: string,
    nodesOrCount: readonly TNodeName[] | number,
    opts?: WaitTimeoutOptions & { fromStart?: boolean },
  ): Promise<Record<string, SignalEvent>>;
  probe(
    name?: string,
    opts?: WaitTimeoutOptions & {
      names?: readonly string[];
      node?: TNodeName;
      nodes?: readonly TNodeName[];
      minHits?: number;
      fromStart?: boolean;
    },
  ): Promise<ProbeEvent | null>;
  exit(node?: TNodeName | null, opts?: WaitTimeoutOptions): Promise<Record<string, unknown>>;
}

export interface ZonesController<TNodeName extends string = string> {
  nodesIn(opts?: { zone?: string; rack?: string; dc?: string }): Promise<TNodeName[]>;
  partition(zone: string, opts?: { symmetric?: boolean }): Promise<PartitionResult>;
  crash(zone: string): Promise<BootCountResult[]>;
  restart(zone: string): Promise<BootCountResult[]>;
  pause(zone: string): Promise<ClusterTimeResult[]>;
  resume(zone: string): Promise<ClusterTimeResult[]>;
}

/**
 * Async interactive controller for deterministic Falsim simulations and
 * multi-node clusters.
 */
export class Cluster<TNodeName extends string = string> {
  public name: string;
  private networkConfig: Record<string, unknown>;
  private memMib: number;
  private cores: number;
  private stopWhen: string;
  private maxVirtualMs: number;
  private sliceUs?: number;
  private schedFuzzPpm: number;
  private packages: string[];
  private seed?: number;
  private schedule?: number;
  private epoch?: number;
  private faults: Array<Record<string, unknown>>;
  private faultWindowFromMs?: number;
  private faultWindowUntilMs?: number;
  private nemesisConfig?: NemesisSpecFile;
  private nemesisEnabled?: boolean;
  private buggifyConfig?: boolean;
  private triggerProbes: string[];
  private ebpfSpecs: EbpfSpec[];
  private corpusIn?: string;
  private corpusOut?: string;
  private keyframes?: boolean;
  private echo: boolean;
  private wallTimeoutMs?: number;
  private readonly grpc: AsyncGrpcClient;
  private readonly backend?: string;
  private readonly hotbedUrl?: string;

  private nodesList: Array<Record<string, unknown>> = [];
  private linksList: Array<Record<string, unknown>> = [];
  private started = false;
  private finished = false;
  public result: Record<string, unknown> | null = null;

  /** Cohesive network topology & fault controller (`partition`, `heal`, `setLink`, `clogLink`, ...). */
  public readonly network: NetworkController<TNodeName>;
  /** Cohesive synchronization controller (`signal`, `barrier`, `allSignals`, `allBarriers`, `probe`, `exit`). */
  public readonly waitFor: WaitController<TNodeName>;
  /** Locality/zone fault-domain controller (`nodesIn`, `partition`, `crash`, `restart`, `pause`, `resume`). */
  public readonly zones: ZonesController<TNodeName>;
  /** Live nemesis toggle controller. */
  public readonly nemesis: {
    enable(): Promise<ToggleNemesisResult>;
    disable(): Promise<ToggleNemesisResult>;
    set(enabled: boolean): Promise<ToggleNemesisResult>;
  };
  /** Live BUGGIFY toggle & site inspection controller. */
  public readonly buggify: {
    enable(): Promise<ToggleBuggifyResult>;
    disable(): Promise<ToggleBuggifyResult>;
    set(enabled: boolean): Promise<ToggleBuggifyResult>;
    sites(cluster?: string): Promise<Record<string, boolean>>;
  };

  constructor(nameOrOptions: string | ClusterOptions = "cluster", maybeOpts?: ClusterOptions) {
    const opts: ClusterOptions =
      typeof nameOrOptions === "string" ? { ...maybeOpts, name: nameOrOptions } : nameOrOptions;

    this.name = opts.name ?? "cluster";
    this.networkConfig = {
      subnet: opts.subnet ?? "10.0.0.0/24",
      drop_ppm: opts.dropPpm ?? 0,
      duplicate_ppm: opts.duplicatePpm ?? 0,
    };
    if (opts.latency !== undefined) {
      this.networkConfig.latency_us = durationToUs(opts.latency);
    } else if (opts.latencyUs !== undefined && opts.latencyUs !== null) {
      this.networkConfig.latency_us = Math.trunc(opts.latencyUs);
    } else if (opts.latencyMs !== null) {
      this.networkConfig.latency_ms = Math.trunc(opts.latencyMs ?? 1);
    }
    if (opts.jitter !== undefined) {
      this.networkConfig.jitter_us = durationToUs(opts.jitter);
    } else if (opts.jitterUs !== undefined && opts.jitterUs !== null) {
      this.networkConfig.jitter_us = Math.trunc(opts.jitterUs);
    } else if (opts.jitterMs !== undefined && opts.jitterMs !== null) {
      this.networkConfig.jitter_ms = Math.trunc(opts.jitterMs);
    }

    this.memMib = opts.memMib ?? 128;
    this.cores = opts.cores ?? 1;
    this.stopWhen = opts.stopWhen ?? "driver";
    this.maxVirtualMs =
      opts.maxVirtual !== undefined ? durationToMs(opts.maxVirtual) : (opts.maxVirtualMs ?? 60_000);
    this.sliceUs = opts.slice !== undefined ? durationToUs(opts.slice) : opts.sliceUs;
    const schedFuzz = Math.trunc(opts.schedFuzzPpm ?? 0);
    if (schedFuzz < 0 || schedFuzz > 1_000_000) {
      throw new RangeError(`schedFuzzPpm (${schedFuzz}) must be in 0..=1_000_000`);
    }
    this.schedFuzzPpm = schedFuzz;
    this.packages = opts.packages ? [...opts.packages] : [];
    this.seed = opts.seed;
    this.schedule = opts.schedule;
    this.epoch = opts.epoch;
    this.faults = opts.faults ? opts.faults.map((f) => ({ ...f })) : [];
    this.faultWindowFromMs = opts.faultWindowFromMs;
    this.faultWindowUntilMs = opts.faultWindowUntilMs;
    this.nemesisConfig = opts.nemesis !== undefined ? nemesisToWire(opts.nemesis) : undefined;
    this.nemesisEnabled = opts.nemesisEnabled;
    this.buggifyConfig = opts.buggify;
    this.triggerProbes = opts.triggerProbes ? opts.triggerProbes.map(String) : [];
    this.ebpfSpecs = normalizeEbpfSpecs(opts.ebpf);
    this.corpusIn = opts.corpusIn !== undefined ? this.hostPath(opts.corpusIn) : undefined;
    this.corpusOut = opts.corpusOut !== undefined ? this.hostPath(opts.corpusOut) : undefined;
    this.keyframes = opts.keyframes;
    this.echo = Boolean(opts.echo ?? false);
    this.wallTimeoutMs =
      opts.wallTimeout !== undefined ? durationToMs(opts.wallTimeout) : opts.wallTimeoutMs;

    const resolvedTarget = opts.dedicated
      ? undefined
      : (opts.target ?? process.env.FALSIM_GRPC_TARGET);
    const resolvedSocket = opts.dedicated
      ? undefined
      : opts.socketPath === "auto"
        ? "auto"
        : (opts.socketPath ?? process.env.FALSIM_CLUSTER_SOCK);

    const explicitServerOpts =
      opts.clock !== undefined || opts.swcount !== undefined || opts.cpu !== undefined;

    this.grpc = new AsyncGrpcClient({
      falsimBin: opts.falsimBin,
      target: resolvedTarget,
      socketPath: resolvedSocket,
      clock: opts.clock ?? process.env.FALSIM_CLOCK,
      swcount: opts.swcount ?? process.env.FALSIM_SWCOUNT,
      cpu: opts.cpu,
      strictServerOptions: explicitServerOpts,
      protoPath: opts.protoPath,
    });
    this.backend = opts.backend;
    this.hotbedUrl = opts.hotbedUrl;

    this.network = {
      partition: (a, b = null, o) => this.partition(a, b, o),
      partitionZone: (zone, o) => this.partitionZone(zone, o),
      heal: (a = null, b = null) => this.heal(a, b),
      setLink: (src, dst, o) => this.setLink(src, dst, o),
      clogLink: (src, dst, durOrOpts, o) => {
        if (
          durOrOpts !== undefined &&
          (typeof durOrOpts === "string" ||
            typeof durOrOpts === "number" ||
            "ns" in durOrOpts ||
            "us" in durOrOpts ||
            "ms" in durOrOpts ||
            "s" in durOrOpts)
        ) {
          return this.clogLink(src, dst, {
            durationNs: durationToNs(durOrOpts as Duration, "ms"),
            bidirectional: o?.bidirectional,
          });
        }
        const rec = (durOrOpts ?? {}) as {
          duration?: Duration;
          durationMs?: number;
          durationUs?: number;
          durationNs?: number;
          bidirectional?: boolean;
        };
        return this.clogLink(src, dst, {
          durationMs: rec.durationMs,
          durationUs: rec.durationUs,
          durationNs:
            rec.duration !== undefined ? durationToNs(rec.duration, "ms") : rec.durationNs,
          bidirectional: rec.bidirectional,
        });
      },
      unclogLink: (src, dst, o) => this.unclogLink(src, dst, o),
      clogNode: (node, durOrOpts, o) => {
        if (
          durOrOpts !== undefined &&
          (typeof durOrOpts === "string" ||
            typeof durOrOpts === "number" ||
            "ns" in durOrOpts ||
            "us" in durOrOpts ||
            "ms" in durOrOpts ||
            "s" in durOrOpts)
        ) {
          return this.clogNode(node, {
            durationNs: durationToNs(durOrOpts as Duration, "ms"),
            mode: o?.mode,
          });
        }
        const rec = (durOrOpts ?? {}) as {
          duration?: Duration;
          durationMs?: number;
          durationUs?: number;
          durationNs?: number;
          mode?: string;
        };
        return this.clogNode(node, {
          durationMs: rec.durationMs,
          durationUs: rec.durationUs,
          durationNs:
            rec.duration !== undefined ? durationToNs(rec.duration, "ms") : rec.durationNs,
          mode: rec.mode,
        });
      },
      unclog: (node) => this.unclog(node),
      events: (o) => this.netEvents(o),
      exportPcap: (outPath, o) => this.exportPcap(outPath, o),
    };

    this.waitFor = {
      signal: (name, o = {}) =>
        this.waitSignal(name, {
          ...o,
          timeoutMs:
            o.timeout !== undefined
              ? o.timeout === null
                ? null
                : durationToMs(o.timeout)
              : o.timeoutMs,
          wallTimeoutMs:
            o.wallTimeout !== undefined
              ? o.wallTimeout === null
                ? null
                : durationToMs(o.wallTimeout)
              : o.wallTimeoutMs,
        }),
      barrier: (name, o = {}) => this.waitFor.signal(name, { ...o, barrier: true }),
      allSignals: (name, nodesOrCount, o = {}) =>
        this.collectMultiSignal(name, nodesOrCount, false, o),
      allBarriers: (name, nodesOrCount, o = {}) =>
        this.collectMultiSignal(name, nodesOrCount, true, o),
      probe: (name, o = {}) =>
        this.waitProbe(name, {
          ...o,
          timeoutMs:
            o.timeout !== undefined
              ? o.timeout === null
                ? null
                : durationToMs(o.timeout)
              : o.timeoutMs,
          wallTimeoutMs:
            o.wallTimeout !== undefined
              ? o.wallTimeout === null
                ? null
                : durationToMs(o.wallTimeout)
              : o.wallTimeoutMs,
        }),
      exit: (node, o = {}) =>
        this.waitExit(node, {
          ...o,
          timeoutMs:
            o.timeout !== undefined
              ? o.timeout === null
                ? null
                : durationToMs(o.timeout)
              : o.timeoutMs,
          wallTimeoutMs:
            o.wallTimeout !== undefined
              ? o.wallTimeout === null
                ? null
                : durationToMs(o.wallTimeout)
              : o.wallTimeoutMs,
        }),
    };

    this.zones = {
      nodesIn: (o) => this.nodesIn(o),
      partition: (zone, o) => this.partitionZone(zone, o),
      crash: (zone) => this.crashZone(zone),
      restart: (zone) => this.restartZone(zone),
      pause: (zone) => this.pauseZone(zone),
      resume: (zone) => this.resumeZone(zone),
    };

    this.nemesis = {
      enable: () => this.setNemesis(true),
      disable: () => this.setNemesis(false),
      set: (enabled) => this.setNemesis(enabled),
    };

    this.buggify = {
      enable: () => this.setBuggify(true),
      disable: () => this.setBuggify(false),
      set: (enabled) => this.setBuggify(enabled),
      sites: (cluster) => this.buggifySites(cluster),
    };
  }

  private async collectMultiSignal(
    name: string,
    nodesOrCount: readonly TNodeName[] | number,
    barrier: boolean,
    opts: WaitTimeoutOptions & { fromStart?: boolean },
  ): Promise<Record<string, SignalEvent>> {
    const targetNodes = typeof nodesOrCount === "number" ? null : new Set<string>(nodesOrCount);
    const targetCount = typeof nodesOrCount === "number" ? nodesOrCount : targetNodes!.size;
    const seen: Record<string, SignalEvent> = {};
    if (targetCount <= 0) {
      return seen;
    }

    const totalWallMs =
      opts.wallTimeout !== undefined
        ? opts.wallTimeout === null
          ? null
          : durationToMs(opts.wallTimeout)
        : (opts.wallTimeoutMs ?? null);
    const wallDeadline = totalWallMs !== null ? Date.now() + totalWallMs : null;

    // Seed from existing recorded signals when `fromStart` is requested so
    // count-based waits never loop forever re-matching the first historical signal (#8609).
    if (opts.fromStart) {
      const existing = await this.signals({ since: 0 });
      for (const sig of existing) {
        if (sig.name !== name || sig.barrier !== barrier) continue;
        if (targetNodes && !targetNodes.has(sig.node)) continue;
        if (!(sig.node in seen)) {
          seen[sig.node] = sig;
          if (Object.keys(seen).length >= targetCount) {
            return seen;
          }
        }
      }
    }

    let knownNodeNames: TNodeName[] | null = targetNodes
      ? (Array.from(targetNodes) as TNodeName[])
      : this.nodesList.length > 0
        ? this.nodesList.map((n) => String(n.name) as TNodeName)
        : null;
    if (knownNodeNames === null) {
      const st = await this.status();
      if (Array.isArray(st.nodes)) {
        knownNodeNames = (st.nodes as Array<{ name?: unknown }>)
          .map((n) => (typeof n?.name === "string" ? (n.name as TNodeName) : null))
          .filter((n): n is TNodeName => n !== null);
      }
    }

    while (Object.keys(seen).length < targetCount) {
      const remaining = knownNodeNames ? knownNodeNames.filter((n) => !(n in seen)) : undefined;
      if (remaining && remaining.length === 0) {
        break;
      }
      let remainingWallMs: number | null | undefined = opts.wallTimeoutMs;
      if (wallDeadline !== null) {
        const left = wallDeadline - Date.now();
        if (left <= 0) break;
        remainingWallMs = left;
      }
      const sig = await this.waitFor.signal(name, {
        ...opts,
        fromStart: false,
        nodes: remaining,
        barrier,
        wallTimeout: undefined,
        wallTimeoutMs: remainingWallMs,
      });
      if (!sig) break;
      if (sig.node in seen) break;
      seen[sig.node] = sig;
    }
    return seen;
  }

  get isStarted(): boolean {
    return this.started;
  }

  get isFinished(): boolean {
    return this.finished;
  }

  get isLocalTarget(): boolean {
    return this.grpc.isLocalTarget;
  }

  /** Centralized host path resolution helper (matches Python's `_host_path`). */
  hostPath(input: PathInput): string {
    return hostPath(input, this.grpc.isLocalTarget);
  }

  private resolveCluster(cluster?: string | null): string | undefined {
    if (cluster !== undefined && cluster !== null) {
      return resolveLocalClusterSelector(cluster, this.grpc.isLocalTarget);
    }
    if (this.finished && this.result && typeof this.result.id === "string" && this.result.id) {
      return this.result.id;
    }
    return undefined;
  }

  /** Registers a node before calling `start()`. */
  addNode<TName extends TNodeName = TNodeName>(
    name: TName,
    command?: string | readonly string[] | null,
    opts: NodeOptions = {},
  ): NodeHandle<TName> {
    if (this.started) {
      throw new ClusterError("cannot add nodes after cluster.start()");
    }
    if (
      (command === undefined || command === null) &&
      opts.image === undefined &&
      opts.build === undefined &&
      opts.entrypoint === undefined
    ) {
      throw new RangeError("addNode requires command, entrypoint, image, or build");
    }
    const rootSources =
      Number(opts.root !== undefined) +
      Number(opts.image !== undefined || opts.build !== undefined) +
      Number(Boolean(opts.packages && opts.packages.length > 0));
    if (rootSources > 1) {
      throw new RangeError("addNode accepts at most one of image/build, root, or packages");
    }
    if (opts.build !== undefined && opts.image !== undefined) {
      const trimmed = opts.image.trim();
      if (
        trimmed.startsWith("oci-archive:") ||
        trimmed.startsWith("docker-archive:") ||
        trimmed.startsWith("oci-dir:") ||
        trimmed.startsWith("docker-daemon:")
      ) {
        throw new RangeError("addNode cannot combine build with a local OCI prefix in image");
      }
    }

    let cmd: string[];
    if (command === undefined || command === null) {
      cmd = [];
    } else if (typeof command === "string") {
      cmd = ["/bin/sh", "-c", command];
    } else {
      cmd = [...command];
    }

    let envList: string[] = [];
    if (Array.isArray(opts.env)) {
      envList = [...opts.env];
    } else if (opts.env) {
      envList = Object.entries(opts.env).map(([k, v]) => `${k}=${v}`);
    }

    const fileList: Array<Record<string, unknown>> = [];
    if (opts.files) {
      for (const [guestPath, specVal] of Object.entries(opts.files)) {
        if (Array.isArray(specVal)) {
          fileList.push({
            path: guestPath,
            contents: String(specVal[0]),
            mode: Math.trunc(Number(specVal[1])),
          });
        } else if (typeof specVal === "object" && specVal !== null && "contents" in specVal) {
          const entry: Record<string, unknown> = {
            path: guestPath,
            contents: String(specVal.contents),
          };
          if (specVal.mode !== undefined) {
            entry.mode = Math.trunc(specVal.mode);
          }
          fileList.push(entry);
        } else {
          fileList.push({ path: guestPath, contents: String(specVal) });
        }
      }
    }

    const zone = opts.locality?.zone ?? opts.zone;
    const rack = opts.locality?.rack ?? opts.rack;
    const dc = opts.locality?.dc ?? opts.dc;
    const clockSkewMs = opts.clock?.skewMs ?? opts.clockSkewMs ?? 0;
    const clockDriftPpm = opts.clock?.driftPpm ?? opts.clockDriftPpm ?? 0;

    const displayEnabled = typeof opts.display === "object" ? true : Boolean(opts.display ?? false);
    const displayWidth =
      typeof opts.display === "object"
        ? (opts.display.width ?? opts.displayWidth)
        : opts.displayWidth;
    const displayHeight =
      typeof opts.display === "object"
        ? (opts.display.height ?? opts.displayHeight)
        : opts.displayHeight;

    const diskMib =
      typeof opts.disk === "number"
        ? opts.disk
        : typeof opts.disk === "object"
          ? (opts.disk.sizeMib ?? opts.diskMib)
          : opts.diskMib;
    const diskImage =
      typeof opts.disk === "object" ? (opts.disk.image ?? opts.diskImage) : opts.diskImage;
    const diskMount =
      typeof opts.disk === "object" ? (opts.disk.mount ?? opts.diskMount) : opts.diskMount;

    const node: Record<string, unknown> = {
      name,
      role: opts.role ?? "service",
      command: cmd,
      env: envList,
      clock_skew_ms: Math.trunc(clockSkewMs),
      clock_drift_ppm: Math.trunc(clockDriftPpm),
      files: fileList,
    };
    if (opts.ip !== undefined) node.ip = opts.ip;
    if (zone !== undefined) node.zone = zone;
    if (rack !== undefined) node.rack = rack;
    if (dc !== undefined) node.dc = dc;
    if (opts.root !== undefined) node.root = this.hostPath(opts.root);
    if (opts.rootHash !== undefined) node.root_hash = String(opts.rootHash);
    if (opts.image !== undefined) {
      node.image = normalizeOciImageRef(opts.image, this.grpc.isLocalTarget);
    }
    if (opts.build !== undefined) {
      node.build = normalizeBuildSpec(opts.build, this.grpc.isLocalTarget);
    }
    if (opts.packages !== undefined) node.packages = [...opts.packages];
    if (opts.entrypoint !== undefined) {
      node.entrypoint =
        typeof opts.entrypoint === "string"
          ? splitShellWords(opts.entrypoint)
          : [...opts.entrypoint];
    }
    if (opts.cwd !== undefined) node.cwd = opts.cwd;
    if (opts.uid !== undefined) node.uid = Math.trunc(opts.uid);
    if (opts.gid !== undefined) node.gid = Math.trunc(opts.gid);
    if (opts.memMib !== undefined) node.mem_mib = Math.trunc(opts.memMib);
    if (opts.cores !== undefined) node.cores = Math.trunc(opts.cores);
    if (displayEnabled) node.display = true;
    if (displayWidth !== undefined) node.display_width = Math.trunc(displayWidth);
    if (displayHeight !== undefined) node.display_height = Math.trunc(displayHeight);
    if (diskMib !== undefined) node.disk_mib = Math.trunc(diskMib);
    if (diskImage !== undefined) node.disk_image = this.hostPath(diskImage);
    if (diskMount !== undefined) node.disk_mount = diskMount;
    if (opts.nestedKvm) node.nested_kvm = true;
    if (opts.aliases && opts.aliases.length > 0) node.aliases = [...opts.aliases];
    if (opts.mounts && opts.mounts.length > 0) {
      node.mounts = opts.mounts.map((m) => ({
        source: this.hostPath(m.source),
        target: m.target,
        read_only: m.readOnly ?? m.read_only ?? true,
      }));
    }
    if (opts.extraHosts) {
      node.extra_hosts = Array.isArray(opts.extraHosts)
        ? [...opts.extraHosts]
        : Object.entries(opts.extraHosts).map(([h, ip]) => `${h}:${ip}`);
    }
    if (opts.ebpf !== undefined) {
      const specs = normalizeEbpfSpecs(opts.ebpf);
      if (specs.length > 0) node.ebpf = specs;
    }

    this.nodesList.push(node);
    return new NodeHandle(this as unknown as Cluster<TName>, name);
  }

  /** Adds an initial link override before `start()`. */
  addLink(src: TNodeName, dst: TNodeName, opts: LinkOptions = {}): void {
    const bidir = opts.bidirectional ?? true;
    const pairs: Array<[string, string]> = bidir
      ? [
          [src, dst],
          [dst, src],
        ]
      : [[src, dst]];
    for (const [a, b] of pairs) {
      const entry: Record<string, unknown> = { from: a, to: b };
      if (opts.latency !== undefined) entry.latency_us = durationToUs(opts.latency);
      else if (opts.latencyUs !== undefined) entry.latency_us = Math.trunc(opts.latencyUs);
      else if (opts.latencyMs !== undefined) entry.latency_ms = Math.trunc(opts.latencyMs);
      if (opts.jitter !== undefined) entry.jitter_us = durationToUs(opts.jitter);
      else if (opts.jitterUs !== undefined) entry.jitter_us = Math.trunc(opts.jitterUs);
      else if (opts.jitterMs !== undefined) entry.jitter_ms = Math.trunc(opts.jitterMs);
      if (opts.dropPpm !== undefined) entry.drop_ppm = Math.trunc(opts.dropPpm);
      if (opts.duplicatePpm !== undefined) entry.duplicate_ppm = Math.trunc(opts.duplicatePpm);
      this.linksList.push(entry);
    }
  }

  /** Returns a `NodeHandle` for `name`. */
  node<TName extends TNodeName = TNodeName>(name: TName): NodeHandle<TName> {
    return new NodeHandle(this as unknown as Cluster<TName>, name);
  }

  /** Updates network defaults before `start()` (useful after `loadCompose()`). */
  setNetwork(opts: {
    subnet?: string;
    latency?: Duration;
    jitter?: Duration;
    latencyMs?: number;
    latencyUs?: number;
    jitterMs?: number;
    jitterUs?: number;
    dropPpm?: number;
    duplicatePpm?: number;
  }): void {
    if (this.started) {
      throw new ClusterError("cannot setNetwork() after cluster.start()");
    }
    if (opts.subnet !== undefined) this.networkConfig.subnet = opts.subnet;
    if (opts.latency !== undefined) {
      delete this.networkConfig.latency_ms;
      this.networkConfig.latency_us = durationToUs(opts.latency);
    } else if (opts.latencyUs !== undefined) {
      delete this.networkConfig.latency_ms;
      this.networkConfig.latency_us = Math.trunc(opts.latencyUs);
    } else if (opts.latencyMs !== undefined) {
      delete this.networkConfig.latency_us;
      this.networkConfig.latency_ms = Math.trunc(opts.latencyMs);
    }
    if (opts.jitter !== undefined) {
      delete this.networkConfig.jitter_ms;
      this.networkConfig.jitter_us = durationToUs(opts.jitter);
    } else if (opts.jitterUs !== undefined) {
      delete this.networkConfig.jitter_ms;
      this.networkConfig.jitter_us = Math.trunc(opts.jitterUs);
    } else if (opts.jitterMs !== undefined) {
      delete this.networkConfig.jitter_us;
      this.networkConfig.jitter_ms = Math.trunc(opts.jitterMs);
    }
    if (opts.dropPpm !== undefined) this.networkConfig.drop_ppm = Math.trunc(opts.dropPpm);
    if (opts.duplicatePpm !== undefined) {
      this.networkConfig.duplicate_ppm = Math.trunc(opts.duplicatePpm);
    }
  }

  /**
   * Patches a registered node's configuration before `start()` (useful after
   * `loadCompose()`). Env entries and files merge cleanly with existing values.
   */
  configureNode<TName extends TNodeName = TNodeName>(
    name: TName,
    patch: NodeOptions & { command?: string | readonly string[] | null },
  ): NodeHandle<TName> {
    if (this.started) {
      throw new ClusterError("cannot configureNode() after cluster.start()");
    }
    const target = this.nodesList.find((n) => n.name === name);
    if (!target) {
      throw new ClusterError(`unknown node ${JSON.stringify(name)}`);
    }
    if (patch.command !== undefined) {
      target.command =
        patch.command === null
          ? []
          : typeof patch.command === "string"
            ? ["/bin/sh", "-c", patch.command]
            : [...patch.command];
    }
    if (patch.role !== undefined) target.role = patch.role;
    if (patch.ip !== undefined) target.ip = patch.ip;
    const zone = patch.locality?.zone ?? patch.zone;
    const rack = patch.locality?.rack ?? patch.rack;
    const dc = patch.locality?.dc ?? patch.dc;
    if (zone !== undefined) target.zone = zone;
    if (rack !== undefined) target.rack = rack;
    if (dc !== undefined) target.dc = dc;
    if (patch.memMib !== undefined) target.mem_mib = Math.trunc(patch.memMib);
    if (patch.cores !== undefined) target.cores = Math.trunc(patch.cores);
    const skew = patch.clock?.skewMs ?? patch.clockSkewMs;
    const drift = patch.clock?.driftPpm ?? patch.clockDriftPpm;
    if (skew !== undefined) target.clock_skew_ms = Math.trunc(skew);
    if (drift !== undefined) target.clock_drift_ppm = Math.trunc(drift);
    if (patch.display !== undefined) {
      if (typeof patch.display === "boolean") {
        target.display = patch.display;
        if (!patch.display) {
          delete target.display_width;
          delete target.display_height;
        }
      } else {
        target.display = true;
        if (patch.display.width !== undefined) {
          target.display_width = Math.trunc(patch.display.width);
        }
        if (patch.display.height !== undefined) {
          target.display_height = Math.trunc(patch.display.height);
        }
      }
    }
    if (patch.displayWidth !== undefined) target.display_width = Math.trunc(patch.displayWidth);
    if (patch.displayHeight !== undefined) target.display_height = Math.trunc(patch.displayHeight);
    const diskMib =
      typeof patch.disk === "number"
        ? patch.disk
        : typeof patch.disk === "object"
          ? (patch.disk.sizeMib ?? patch.diskMib)
          : patch.diskMib;
    const diskImage =
      typeof patch.disk === "object" ? (patch.disk.image ?? patch.diskImage) : patch.diskImage;
    const diskMount =
      typeof patch.disk === "object" ? (patch.disk.mount ?? patch.diskMount) : patch.diskMount;
    if (diskMib !== undefined) target.disk_mib = Math.trunc(diskMib);
    if (diskImage !== undefined) target.disk_image = this.hostPath(diskImage);
    if (diskMount !== undefined) target.disk_mount = diskMount;
    if (patch.nestedKvm !== undefined) target.nested_kvm = Boolean(patch.nestedKvm);
    if (patch.ebpf !== undefined) {
      const existing = Array.isArray(target.ebpf) ? (target.ebpf as EbpfSpec[]) : [];
      target.ebpf = [...existing, ...normalizeEbpfSpecs(patch.ebpf)];
    }
    if (patch.root !== undefined) target.root = this.hostPath(patch.root);
    if (patch.image !== undefined) {
      target.image = normalizeOciImageRef(patch.image, this.grpc.isLocalTarget);
    }
    if (patch.build !== undefined) {
      target.build = normalizeBuildSpec(patch.build, this.grpc.isLocalTarget);
    }
    if (patch.env !== undefined) {
      const merged = new Map<string, string>();
      const existing = Array.isArray(target.env) ? (target.env as string[]) : [];
      for (const item of existing) {
        const eq = item.indexOf("=");
        if (eq >= 0) merged.set(item.slice(0, eq), item.slice(eq + 1));
      }
      if (Array.isArray(patch.env)) {
        for (const item of patch.env) {
          const eq = item.indexOf("=");
          if (eq >= 0) merged.set(item.slice(0, eq), item.slice(eq + 1));
        }
      } else {
        for (const [k, v] of Object.entries(patch.env)) {
          merged.set(k, v);
        }
      }
      target.env = Array.from(merged.entries()).map(([k, v]) => `${k}=${v}`);
    }
    if (patch.files !== undefined) {
      const existing = Array.isArray(target.files)
        ? (target.files as Array<Record<string, unknown>>)
        : [];
      for (const [guestPath, specVal] of Object.entries(patch.files)) {
        const idx = existing.findIndex((e) => e.path === guestPath);
        const entry: Record<string, unknown> = Array.isArray(specVal)
          ? { path: guestPath, contents: String(specVal[0]), mode: Math.trunc(Number(specVal[1])) }
          : typeof specVal === "object" && specVal !== null && "contents" in specVal
            ? {
                path: guestPath,
                contents: String(specVal.contents),
                ...(specVal.mode !== undefined ? { mode: Math.trunc(specVal.mode) } : {}),
              }
            : { path: guestPath, contents: String(specVal) };
        if (idx >= 0) existing[idx] = entry;
        else existing.push(entry);
      }
      target.files = existing;
    }
    if (patch.mounts !== undefined) {
      target.mounts = patch.mounts.map((m) => ({
        source: this.hostPath(m.source),
        target: m.target,
        read_only: m.readOnly ?? m.read_only ?? true,
      }));
    }
    return new NodeHandle(this as unknown as Cluster<TName>, name);
  }

  /** Serializes this simulation's declarative configuration into a `ClusterSpecFile` object. */
  toSpec(opts: { memMib?: number; cores?: number; maxVirtualMs?: number } = {}): ClusterSpecFile {
    if (this.nodesList.length === 0) {
      throw new ClusterError("toSpec() requires at least one node registered via addNode()");
    }
    const network: NetworkSpecFile = { ...(this.networkConfig as NetworkSpecFile) };
    if (this.linksList.length > 0) {
      network.links = this.linksList.map((l) => ({ ...(l as unknown as LinkSpecFile) }));
    }
    const spec: ClusterSpecFile = {
      name: this.name,
      mem_mib: Math.trunc(opts.memMib ?? this.memMib),
      cores: Math.trunc(opts.cores ?? this.cores),
      stop_when: this.stopWhen,
      max_virtual_ms: Math.trunc(opts.maxVirtualMs ?? this.maxVirtualMs),
      network,
      packages: [...this.packages],
      nodes: this.nodesList.map((n) => ({ ...(n as unknown as NodeSpecFile) })),
    };
    if (this.sliceUs !== undefined) spec.slice_us = Math.trunc(this.sliceUs);
    if (this.schedFuzzPpm > 0) spec.sched_fuzz_ppm = this.schedFuzzPpm;
    if (this.faults.length > 0) {
      spec.faults = this.faults.map((f) => ({ ...(f as unknown as FaultSpecFile) }));
    }
    if (this.nemesisConfig !== undefined) {
      spec.nemesis = { ...(this.nemesisConfig as NemesisSpecFile) };
    }
    if (this.triggerProbes.length > 0) spec.trigger_probes = [...this.triggerProbes];
    if (this.ebpfSpecs.length > 0) spec.ebpf = this.ebpfSpecs.map((e) => ({ ...e }));
    if (this.corpusIn !== undefined) spec.corpus_in = this.corpusIn;
    if (this.corpusOut !== undefined) spec.corpus_out = this.corpusOut;
    return spec;
  }

  /** Builds a self-contained `POST /explore` request payload for Hotbed's L0 bridge. */
  toExploreRequest(opts: ExploreOptions = {}): HotbedExploreRequest {
    const specDict: ClusterSpecFile =
      opts.specPath !== undefined
        ? (JSON.parse(fs.readFileSync(toPathString(opts.specPath), "utf8")) as ClusterSpecFile)
        : this.toSpec({
            memMib: opts.memMib,
            cores: opts.cores,
            maxVirtualMs: opts.maxVirtualMs,
          });

    const effSchedFuzzPpm =
      opts.schedFuzzPpm !== undefined
        ? Math.trunc(opts.schedFuzzPpm)
        : opts.specPath === undefined
          ? this.schedFuzzPpm
          : 0;
    if (effSchedFuzzPpm < 0 || effSchedFuzzPpm > 1_000_000) {
      throw new ClusterError(`schedFuzzPpm (${effSchedFuzzPpm}) must be in 0..=1_000_000`);
    }
    if (opts.specPath === undefined) {
      if (effSchedFuzzPpm > 0) specDict.sched_fuzz_ppm = effSchedFuzzPpm;
      else delete specDict.sched_fuzz_ppm;
    }

    const warmMs = opts.warm !== undefined ? durationToMs(opts.warm) : (opts.warmMs ?? 50);
    const timeBudgetMs =
      opts.timeBudget !== undefined ? durationToMs(opts.timeBudget) : opts.timeBudgetMs;
    const wantReportHtml = Boolean(opts.wantReportHtml ?? opts.reportHtml !== undefined);
    const wantRepro = Boolean(
      opts.wantRepro ?? (opts.reproOut !== undefined || opts.minimizeOut !== undefined),
    );

    const options: ExploreWireOptions = {
      mode: opts.mode ?? "guided",
      sample_ms: Math.trunc(opts.sampleMs ?? 20),
      edge_buckets: opts.edgeBuckets ?? "presence",
      sancov: opts.sancov ?? "all",
      warm_ms: Math.trunc(warmMs),
      quiesce_ms: Math.trunc(opts.quiesceMs ?? 0),
      warm_cache: Boolean(opts.warmCache ?? true),
      seed: Math.trunc(opts.seed ?? this.seed ?? 0),
      nemesis_enabled: Boolean(opts.nemesis ?? false),
      buggify: Boolean(opts.buggify ?? false),
      all: Boolean(opts.all ?? false),
      abort_on_systematic_failure: Boolean(opts.abortOnSystematicFailure ?? true),
      strict_properties: Boolean(opts.strictProperties ?? false),
      edge_pause_ppm: Math.trunc(opts.edgePausePpm ?? 0),
      edge_pause_mode: opts.edgePauseMode ?? "uniform",
      sched_fuzz_ppm: effSchedFuzzPpm,
      record_failure: Boolean(opts.recordFailure ?? false),
      minimize: Boolean(opts.minimize ?? false),
      want_report_html: wantReportHtml,
      want_repro: wantRepro,
    };
    if (opts.triggerProbes && opts.triggerProbes.length > 0) {
      options.trigger_probes = opts.triggerProbes.map(String);
    }
    if (opts.branches !== undefined) options.branches = Math.trunc(opts.branches);
    if (timeBudgetMs !== undefined) options.time_budget_ms = Math.trunc(timeBudgetMs);
    if (opts.warmUntilSignal !== undefined) {
      options.warm_until_signal = String(opts.warmUntilSignal);
    }
    if (opts.jobs !== undefined) options.jobs = Math.trunc(opts.jobs);
    if (opts.epoch !== undefined) options.epoch = Math.trunc(opts.epoch);
    else if (this.epoch !== undefined) options.epoch = Math.trunc(this.epoch);
    if (opts.specPath !== undefined) {
      if (opts.memMib !== undefined) options.mem_mib = Math.trunc(opts.memMib);
      if (opts.cores !== undefined) options.cores = Math.trunc(opts.cores);
      if (opts.maxVirtualMs !== undefined) options.max_virtual_ms = Math.trunc(opts.maxVirtualMs);
    }
    if (opts.jitterMs !== undefined) options.jitter_ms = Math.trunc(opts.jitterMs);
    if (opts.jitterUs !== undefined) options.jitter_us = Math.trunc(opts.jitterUs);
    if (opts.diskFaults !== undefined) options.disk_faults = diskFaultsToWire(opts.diskFaults);
    if (opts.maxFailureGroups !== undefined) {
      options.max_failure_groups = Math.trunc(opts.maxFailureGroups);
    }
    if (opts.recordMaxGroups !== undefined) {
      options.record_max_groups = Math.trunc(opts.recordMaxGroups);
    }
    if (opts.minimizeMaxTrials !== undefined) {
      options.minimize_max_trials = Math.trunc(opts.minimizeMaxTrials);
    }
    if (opts.minimizeBudgetMs !== undefined) {
      options.minimize_budget_ms = Math.trunc(opts.minimizeBudgetMs);
    }
    if (opts.wallTimeoutMs !== undefined) {
      options.wall_timeout_ms = Math.trunc(opts.wallTimeoutMs);
    }
    if (opts.sancovNodes !== undefined) {
      options.sancov_nodes = opts.sancovNodes.map(String);
    }

    const probes = collectKnownProbes({
      knownProbes: opts.knownProbes,
      sitesFrom: opts.sitesFrom,
    });
    const req: HotbedExploreRequest = {
      spec: specDict,
      options,
      known_probes: probes,
      shards: Math.max(1, Math.trunc(opts.shards ?? 1)),
      mem_bytes:
        opts.memBytes !== undefined
          ? Math.trunc(opts.memBytes)
          : estimateHotbedMemBytes(specDict, opts.jobs ?? 1),
    };
    if (opts.arch !== undefined && opts.arch.trim()) req.arch = opts.arch.trim();
    if (opts.node !== undefined && opts.node.trim()) req.node = opts.node.trim();
    if (opts.cpus !== undefined) req.cpus = Math.trunc(opts.cpus);
    else if (opts.jobs !== undefined) req.cpus = Math.max(1, Math.trunc(opts.jobs));
    if (opts.timeoutSeconds !== undefined) req.timeout_seconds = Math.trunc(opts.timeoutSeconds);
    if (wantReportHtml) req.want_report_html = true;
    if (wantRepro) req.want_repro = true;
    const normalizedOverride = normalizeHotbedOverrides(opts.hotbedOverride);
    if (normalizedOverride) req.override = normalizedOverride;
    return req;
  }

  /**
   * Validates and stages a parsed `ClusterSpecFile` object before committing
   * atomically (stage-then-commit transactional state).
   */
  applySpec(
    spec: ClusterSpecFile | Record<string, unknown>,
    opts: { baseDir?: string } = {},
  ): Record<TNodeName, NodeHandle<TNodeName>> {
    if (this.started) {
      throw new ClusterError("cannot load a cluster spec after cluster has started");
    }
    if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
      throw new ClusterError("cluster spec must be a JSON object");
    }
    const rawNodes = spec.nodes;
    if (!Array.isArray(rawNodes) || rawNodes.length === 0) {
      throw new ClusterError("cluster spec defines no nodes");
    }

    const baseDir = opts.baseDir ?? "";
    const stagedNodes: Array<Record<string, unknown>> = [];
    const seenNames = new Set<string>();

    for (const rawNode of rawNodes) {
      if (!rawNode || typeof rawNode !== "object" || Array.isArray(rawNode)) {
        throw new ClusterError("each cluster spec node must be an object");
      }
      const rec = rawNode as Record<string, unknown>;
      const nodeName = rec.name;
      if (typeof nodeName !== "string" || !nodeName.trim()) {
        throw new ClusterError("each cluster spec node must have a non-empty name");
      }
      if (seenNames.has(nodeName)) {
        throw new ClusterError(`duplicate node name ${JSON.stringify(nodeName)} in cluster spec`);
      }
      seenNames.add(nodeName);

      const node: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rec)) {
        if (v !== null && v !== undefined) {
          node[k] = v;
        }
      }
      if (baseDir) {
        if (typeof node.image === "string") {
          node.image = rebaseOciImageRef(node.image, baseDir);
        }
        if (node.build && typeof node.build === "object" && !Array.isArray(node.build)) {
          const buildCopy = { ...(node.build as Record<string, unknown>) };
          if (typeof buildCopy.context === "string") {
            buildCopy.context = rebaseRelativePath(buildCopy.context, baseDir);
          }
          node.build = buildCopy;
        }
        if (typeof node.root === "string") {
          node.root = rebaseRelativePath(node.root, baseDir);
        }
        if (typeof node.disk_image === "string") {
          node.disk_image = rebaseRelativePath(node.disk_image, baseDir);
        }
        if (Array.isArray(node.mounts)) {
          node.mounts = node.mounts.map((m) => {
            if (m && typeof m === "object" && !Array.isArray(m)) {
              const mc = { ...(m as Record<string, unknown>) };
              if (typeof mc.source === "string") {
                mc.source = rebaseRelativePath(mc.source, baseDir);
              }
              return mc;
            }
            return m;
          });
        }
      }
      stagedNodes.push(node);
    }

    const stagedName = typeof spec.name === "string" && spec.name.trim() ? spec.name : this.name;
    const stagedMemMib =
      spec.mem_mib !== undefined && spec.mem_mib !== null
        ? Math.trunc(Number(spec.mem_mib))
        : this.memMib;
    const stagedCores =
      spec.cores !== undefined && spec.cores !== null ? Math.trunc(Number(spec.cores)) : this.cores;
    const stagedStopWhen =
      spec.stop_when !== undefined && spec.stop_when !== null
        ? String(spec.stop_when)
        : this.stopWhen;
    const stagedMaxVirtualMs =
      spec.max_virtual_ms !== undefined && spec.max_virtual_ms !== null
        ? Math.trunc(Number(spec.max_virtual_ms))
        : this.maxVirtualMs;
    const stagedSliceUs =
      spec.slice_us !== undefined && spec.slice_us !== null
        ? Math.trunc(Number(spec.slice_us))
        : this.sliceUs;
    let stagedSchedFuzzPpm = this.schedFuzzPpm;
    if (spec.sched_fuzz_ppm !== undefined && spec.sched_fuzz_ppm !== null) {
      const parsed = Math.trunc(Number(spec.sched_fuzz_ppm));
      if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1_000_000) {
        throw new ClusterError(`sched_fuzz_ppm (${parsed}) must be in 0..=1_000_000`);
      }
      stagedSchedFuzzPpm = parsed;
    }
    const stagedTriggerProbes = Array.isArray(spec.trigger_probes)
      ? spec.trigger_probes.map(String)
      : [...this.triggerProbes];
    const stagedEbpf = Array.isArray(spec.ebpf)
      ? normalizeEbpfSpecs(spec.ebpf as EbpfInput)
      : [...this.ebpfSpecs];
    const stagedCorpusIn =
      typeof spec.corpus_in === "string" && spec.corpus_in.trim()
        ? baseDir
          ? rebaseRelativePath(spec.corpus_in, baseDir)
          : spec.corpus_in
        : this.corpusIn;
    const stagedCorpusOut =
      typeof spec.corpus_out === "string" && spec.corpus_out.trim()
        ? baseDir
          ? rebaseRelativePath(spec.corpus_out, baseDir)
          : spec.corpus_out
        : this.corpusOut;
    const stagedPackages = Array.isArray(spec.packages)
      ? spec.packages.map(String)
      : [...this.packages];
    const stagedFaults = Array.isArray(spec.faults)
      ? spec.faults.map((f) => ({ ...(f as Record<string, unknown>) }))
      : [...this.faults];
    const stagedNemesis =
      spec.nemesis !== undefined && spec.nemesis !== null
        ? { ...(spec.nemesis as Record<string, unknown>) }
        : this.nemesisConfig;

    const stagedNetwork = { ...this.networkConfig };
    let stagedLinks = this.linksList.map((l) => ({ ...l }));
    if (spec.network && typeof spec.network === "object" && !Array.isArray(spec.network)) {
      const rn = spec.network as Record<string, unknown>;
      if (rn.subnet !== undefined && rn.subnet !== null) stagedNetwork.subnet = rn.subnet;
      if (rn.latency_us !== undefined && rn.latency_us !== null) {
        delete stagedNetwork.latency_ms;
        stagedNetwork.latency_us = Math.trunc(Number(rn.latency_us));
      } else if (rn.latency_ms !== undefined && rn.latency_ms !== null) {
        delete stagedNetwork.latency_us;
        stagedNetwork.latency_ms = Math.trunc(Number(rn.latency_ms));
      }
      if (rn.jitter_us !== undefined && rn.jitter_us !== null) {
        delete stagedNetwork.jitter_ms;
        stagedNetwork.jitter_us = Math.trunc(Number(rn.jitter_us));
      } else if (rn.jitter_ms !== undefined && rn.jitter_ms !== null) {
        delete stagedNetwork.jitter_us;
        stagedNetwork.jitter_ms = Math.trunc(Number(rn.jitter_ms));
      }
      if (rn.drop_ppm !== undefined && rn.drop_ppm !== null) {
        stagedNetwork.drop_ppm = Math.trunc(Number(rn.drop_ppm));
      }
      if (rn.duplicate_ppm !== undefined && rn.duplicate_ppm !== null) {
        stagedNetwork.duplicate_ppm = Math.trunc(Number(rn.duplicate_ppm));
      }
      if (Array.isArray(rn.links)) {
        stagedLinks = rn.links.map((l) => ({ ...(l as Record<string, unknown>) }));
      }
    }

    // Infallible commit after all validation and path rebasing succeed.
    this.name = stagedName;
    this.memMib = stagedMemMib;
    this.cores = stagedCores;
    this.stopWhen = stagedStopWhen;
    this.maxVirtualMs = stagedMaxVirtualMs;
    this.sliceUs = stagedSliceUs;
    this.schedFuzzPpm = stagedSchedFuzzPpm;
    this.triggerProbes = stagedTriggerProbes;
    this.ebpfSpecs = stagedEbpf;
    this.corpusIn = stagedCorpusIn;
    this.corpusOut = stagedCorpusOut;
    this.packages = stagedPackages;
    this.faults = stagedFaults;
    this.nemesisConfig = stagedNemesis;
    this.networkConfig = stagedNetwork;
    this.linksList = stagedLinks;
    this.nodesList = stagedNodes;

    const handles = {} as Record<TNodeName, NodeHandle<TNodeName>>;
    for (const n of stagedNodes) {
      const nm = n.name as TNodeName;
      handles[nm] = new NodeHandle(this, nm);
    }
    return handles;
  }

  /**
   * Loads a `docker-compose.yml` / `compose.yaml` topology into this unstarted
   * simulation using the server's authoritative Compose parser.
   */
  async loadCompose(
    composePath: PathInput,
    opts: { name?: string } = {},
  ): Promise<Record<TNodeName, NodeHandle<TNodeName>>> {
    if (this.started) {
      throw new ClusterError("cannot loadCompose() after cluster has started");
    }
    const resolved = this.hostPath(composePath);
    const conv = await this.fromCompose(composePath);
    const spec = conv.spec as Record<string, unknown>;
    if (opts.name) {
      spec.name = opts.name;
    }
    return this.applySpec(spec, {
      baseDir: path.dirname(resolved),
    });
  }

  private buildStartParams(): Record<string, unknown> {
    if (this.nodesList.length === 0) {
      throw new ClusterError("add at least one node before calling start()");
    }
    const params: Record<string, unknown> = {
      name: this.name,
      mem_mib: this.memMib,
      cores: this.cores,
      stop_when: this.stopWhen,
      max_virtual_ms: this.maxVirtualMs,
      echo: this.echo,
      network: this.networkConfig,
      links: this.linksList,
      packages: this.packages,
      nodes: this.nodesList,
    };
    if (this.sliceUs !== undefined) params.slice_us = Math.trunc(this.sliceUs);
    if (this.schedFuzzPpm > 0) params.sched_fuzz_ppm = this.schedFuzzPpm;
    if (this.seed !== undefined) params.seed = Math.trunc(this.seed);
    if (this.schedule !== undefined) params.schedule = Math.trunc(this.schedule);
    if (this.epoch !== undefined) params.epoch = Math.trunc(this.epoch);
    if (this.faults.length > 0) params.faults = this.faults;
    if (this.faultWindowFromMs !== undefined) {
      params.fault_window_from_ms = Math.trunc(this.faultWindowFromMs);
    }
    if (this.faultWindowUntilMs !== undefined) {
      params.fault_window_until_ms = Math.trunc(this.faultWindowUntilMs);
    }
    if (this.nemesisConfig !== undefined) params.nemesis = this.nemesisConfig;
    if (this.ebpfSpecs.length > 0) params.ebpf = this.ebpfSpecs.map((e) => ({ ...e }));
    if (this.nemesisEnabled !== undefined) params.nemesis_enabled = Boolean(this.nemesisEnabled);
    if (this.buggifyConfig !== undefined) params.buggify = Boolean(this.buggifyConfig);
    if (this.keyframes !== undefined) params.keyframes = Boolean(this.keyframes);
    if (this.wallTimeoutMs !== undefined) {
      params.wall_timeout_ms = Math.trunc(this.wallTimeoutMs);
    }
    return params;
  }

  /** Boots all configured VMs and begins deterministic recording. */
  async start(): Promise<ClusterStartResult> {
    const params = this.buildStartParams();
    const res = await this.grpc.invokeJson<ClusterStartResult>("Start", {
      params_json: JSON.stringify(params),
    });
    this.started = true;
    this.finished = false;
    this.result = null;
    return res;
  }

  /**
   * Runs the cluster while servicing guest `http://falsim/sim/*` control calls
   * and expanding any guest `POST http://falsim/fork` calls (including nested
   * forks) into parallel CoW child clusters across host CPU cores.
   *
   * May be called either before `start()` (enabling opt-in disk cache hits via
   * `cacheDir` + `cacheKey` that skip booting the root cluster completely) or
   * on an already-started cluster.
   */
  async runForkTree<TBranch = unknown>(
    opts: RunForkTreeOptions = {},
  ): Promise<ForkRunReport<TBranch>> {
    if (!this.started) {
      const effectiveBackend = resolveBackend(this.backend);
      if (effectiveBackend === "hotbed") {
        if (
          opts.cacheDir !== undefined ||
          opts.cacheKey !== undefined ||
          opts.branchesOverride !== undefined ||
          opts.maxWorkers !== undefined ||
          opts.maxDepth !== undefined ||
          opts.timeoutMs !== undefined ||
          opts.noCache ||
          opts.noLeafCache ||
          opts.freshSeed !== undefined ||
          opts.explainCache
        ) {
          throw new ClusterError(
            "runForkTree with fork cache, branch override, depth, timeout, freshSeed, explainCache, or worker options is not yet supported with backend='hotbed'; use backend='local'",
          );
        }
        const res = await this.runSpec(undefined, {
          seed: this.seed,
          schedule: this.schedule,
          epoch: this.epoch,
          memMib: this.memMib,
          cores: this.cores,
          maxVirtualMs: this.maxVirtualMs,
          nemesisEnabled: this.nemesisEnabled,
          buggify: this.buggifyConfig,
          keyframes: opts.keyframes ?? this.keyframes,
          wallTimeoutMs: opts.wallTimeoutMs ?? this.wallTimeoutMs,
          backend: "hotbed",
        });
        return res as unknown as ForkRunReport<TBranch>;
      }
    }
    const req: Record<string, unknown> = {};
    if (!this.started) {
      req.start_params_json = JSON.stringify(this.buildStartParams());
    }
    if (opts.cacheDir !== undefined) {
      req.cache_dir = this.hostPath(opts.cacheDir);
    }
    if (opts.cacheKey !== undefined) {
      req.cache_key = opts.cacheKey;
    }
    if (opts.branchesOverride !== undefined) {
      req.branches_override_json = JSON.stringify(opts.branchesOverride);
    }
    if (opts.maxWorkers !== undefined) {
      req.max_workers = Math.trunc(opts.maxWorkers);
    }
    if (opts.maxDepth !== undefined) {
      req.max_depth = Math.trunc(opts.maxDepth);
    }
    if (opts.timeoutMs !== undefined) {
      req.timeout_ms = Math.trunc(opts.timeoutMs);
    }
    if (opts.wallTimeoutMs !== undefined) {
      req.wall_timeout_ms = Math.trunc(opts.wallTimeoutMs);
    }
    if (opts.keyframes !== undefined) {
      req.keyframes = Boolean(opts.keyframes);
    }
    if (opts.echo !== undefined) {
      req.echo = Boolean(opts.echo);
    }
    if (opts.noCache) {
      req.no_cache = true;
    }
    if (opts.noLeafCache) {
      req.no_leaf_cache = true;
    }
    const freshSeed = resolveFreshSeed(opts.freshSeed);
    if (freshSeed !== undefined) {
      req.fresh_seed = freshSeed;
    }
    const report = (await this.grpc.invokeJson(
      "RunForkTree",
      req,
    )) as unknown as ForkRunReport<TBranch>;
    if (opts.explainCache || envFlagTruthy("FALSIM_EXPLAIN_CACHE")) {
      process.stderr.write(`${formatCacheExplanation(report)}\n`);
    }
    this.started = false;
    this.finished = true;
    const resultRecord: Record<string, unknown> = {
      ...(report as unknown as Record<string, unknown>),
    };
    if (typeof report.root_cluster_id === "string" && report.root_cluster_id) {
      resultRecord.id = report.root_cluster_id;
    }
    this.result = resultRecord;
    return report;
  }

  async status(): Promise<ClusterStartResult> {
    return this.grpc.invokeJson<ClusterStartResult>("Status", {});
  }

  /**
   * Advances deterministic virtual time. Accepts a `Duration` literal
   * (`"250ms"`, `"2.5s"`, `"500us"`) or structured `{ ms, us, ns, untilMs, wallTimeoutMs }`.
   */
  async advance(
    durationOrOpts:
      | Duration
      | {
          ms?: number;
          us?: number;
          ns?: number;
          s?: number;
          untilMs?: number;
          wallTimeoutMs?: number;
        } = {},
  ): Promise<ClusterAdvanceResult> {
    if (typeof durationOrOpts === "string" || typeof durationOrOpts === "number") {
      return this.grpc.invokeJson<ClusterAdvanceResult>("Advance", {
        ns: durationToNs(durationOrOpts, "ms"),
      });
    }
    const req: Record<string, unknown> = {};
    if (durationOrOpts.s !== undefined) {
      req.ns = durationToNs(durationOrOpts, "ms");
    } else {
      if (durationOrOpts.ms !== undefined) req.ms = Math.trunc(durationOrOpts.ms);
      if (durationOrOpts.us !== undefined) req.us = Math.trunc(durationOrOpts.us);
      if (durationOrOpts.ns !== undefined) req.ns = Math.trunc(durationOrOpts.ns);
    }
    if ("untilMs" in durationOrOpts && durationOrOpts.untilMs !== undefined) {
      req.until_ms = Math.trunc(durationOrOpts.untilMs);
    }
    if ("wallTimeoutMs" in durationOrOpts && durationOrOpts.wallTimeoutMs !== undefined) {
      req.wall_timeout_ms = Math.trunc(durationOrOpts.wallTimeoutMs);
    }
    return this.grpc.invokeJson<ClusterAdvanceResult>("Advance", req);
  }

  async waitSignal(
    name?: string,
    opts: {
      names?: readonly string[];
      node?: TNodeName;
      nodes?: readonly TNodeName[];
      barrier?: boolean;
      timeout?: Duration | null;
      timeoutMs?: number | null;
      fromStart?: boolean;
      wallTimeout?: Duration | null;
      wallTimeoutMs?: number | null;
      detectDeadlock?: boolean;
      check?: boolean;
    } = {},
  ): Promise<SignalEvent | null> {
    const req: Record<string, unknown> = {
      from_start: Boolean(opts.fromStart ?? false),
      detect_deadlock: Boolean(opts.detectDeadlock ?? true),
    };
    if (name !== undefined) req.name = name;
    if (opts.names !== undefined) req.names = [...opts.names];
    if (opts.node !== undefined) req.node = opts.node;
    if (opts.nodes !== undefined) req.nodes = [...opts.nodes];
    if (opts.barrier !== undefined) req.barrier = Boolean(opts.barrier);
    const timeoutMs =
      opts.timeout !== undefined
        ? opts.timeout === null
          ? null
          : durationToMs(opts.timeout)
        : opts.timeoutMs === undefined
          ? 10_000
          : opts.timeoutMs;
    if (timeoutMs !== null) req.timeout_ms = Math.trunc(timeoutMs);
    const wallMs =
      opts.wallTimeout !== undefined
        ? opts.wallTimeout === null
          ? null
          : durationToMs(opts.wallTimeout)
        : opts.wallTimeoutMs;
    if (wallMs !== undefined && wallMs !== null) {
      req.wall_timeout_ms = Math.trunc(wallMs);
    }

    const res = await this.grpc.invokeJson<Record<string, unknown>>("WaitSignal", req);
    if (res.matched && res.signal) {
      return SignalEvent.fromWire(res.signal as Record<string, unknown>);
    }
    const check = opts.check ?? true;
    if (check) {
      if (res.deadlock) {
        throw new DeadlockError(res.deadlock as Record<string, unknown>);
      }
      const wanted = opts.names ? [...opts.names] : name ? [name] : ["*"];
      const atMs = Number(res.cluster_ns ?? 0) / 1_000_000;
      const extras: string[] = [];
      const bars = (res.waiting_barriers as Array<Record<string, unknown>>) ?? [];
      if (bars.length > 0) {
        extras.push(`parked barriers: ${bars.map((b) => `${b.node}:${b.name}`).join(", ")}`);
      }
      const unconsumed = (res.unconsumed_signals as Array<Record<string, unknown>>) ?? [];
      if (unconsumed.length > 0) {
        extras.push(
          `unconsumed signals: ${unconsumed
            .map((s) => `${s.node}:${s.barrier ? "barrier" : "signal"}:${s.name}`)
            .join(", ")}`,
        );
      }
      const suffix = extras.length > 0 ? ` (${extras.join("; ")})` : "";
      throw new ClusterError(
        `timed out waiting for signal ${JSON.stringify(wanted)} at ${atMs.toFixed(1)}ms${suffix}`,
      );
    }
    return null;
  }

  async waitProbe(
    name?: string,
    opts: {
      names?: readonly string[];
      node?: TNodeName;
      nodes?: readonly TNodeName[];
      minHits?: number;
      timeout?: Duration | null;
      timeoutMs?: number | null;
      fromStart?: boolean;
      wallTimeout?: Duration | null;
      wallTimeoutMs?: number | null;
      detectDeadlock?: boolean;
      check?: boolean;
    } = {},
  ): Promise<ProbeEvent | null> {
    const req: Record<string, unknown> = {
      from_start: Boolean(opts.fromStart ?? false),
      detect_deadlock: Boolean(opts.detectDeadlock ?? true),
    };
    if (name !== undefined) req.name = name;
    if (opts.names !== undefined) req.names = [...opts.names];
    if (opts.node !== undefined) req.node = opts.node;
    if (opts.nodes !== undefined) req.nodes = [...opts.nodes];
    if (opts.minHits !== undefined) req.min_hits = Math.trunc(opts.minHits);
    const timeoutMs =
      opts.timeout !== undefined
        ? opts.timeout === null
          ? null
          : durationToMs(opts.timeout)
        : opts.timeoutMs === undefined
          ? 10_000
          : opts.timeoutMs;
    if (timeoutMs !== null) req.timeout_ms = Math.trunc(timeoutMs);
    const wallMs =
      opts.wallTimeout !== undefined
        ? opts.wallTimeout === null
          ? null
          : durationToMs(opts.wallTimeout)
        : opts.wallTimeoutMs;
    if (wallMs !== undefined && wallMs !== null) {
      req.wall_timeout_ms = Math.trunc(wallMs);
    }

    const res = await this.grpc.invokeJson<Record<string, unknown>>("WaitProbe", req);
    if (res.matched && res.probe) {
      return ProbeEvent.fromWire(res.probe as Record<string, unknown>);
    }
    const check = opts.check ?? true;
    if (check) {
      if (res.deadlock) {
        throw new DeadlockError(res.deadlock as Record<string, unknown>);
      }
      const wanted = opts.names ? [...opts.names] : name ? [name] : [];
      const atMs = Number(res.cluster_ns ?? 0) / 1_000_000;
      const bars = (res.waiting_barriers as Array<Record<string, unknown>>) ?? [];
      const suffix =
        bars.length > 0
          ? ` (parked barriers: ${bars.map((b) => `${b.node}:${b.name}`).join(", ")})`
          : "";
      throw new ClusterError(
        `timed out waiting for probe ${JSON.stringify(wanted)} at ${atMs.toFixed(1)}ms${suffix}`,
      );
    }
    return null;
  }

  async release(
    name: string,
    body?: unknown,
    opts: { node?: TNodeName; status?: number } = {},
  ): Promise<ReleaseResult> {
    let rawBody: Buffer;
    let contentType: string;
    if (body === undefined || body === null) {
      rawBody = Buffer.alloc(0);
      contentType = "application/x-falsim-empty";
    } else if (Buffer.isBuffer(body)) {
      rawBody = body;
      contentType = "application/octet-stream";
    } else if (body instanceof Uint8Array) {
      rawBody = Buffer.from(body);
      contentType = "application/octet-stream";
    } else if (typeof body === "string") {
      rawBody = Buffer.from(body, "utf8");
      contentType = "text/plain; charset=utf-8";
    } else {
      rawBody = Buffer.from(JSON.stringify(body), "utf8");
      contentType = "application/json";
    }

    const req: Record<string, unknown> = {
      name,
      status: Math.trunc(opts.status ?? 200),
      content_type: contentType,
      body: rawBody,
    };
    if (opts.node !== undefined) req.node = opts.node;

    const resp = await this.grpc.invoke<Record<string, unknown>>("Release", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      released: Number(resp.released ?? 0),
    };
  }

  async signals(opts: { since?: number | bigint | string } = {}): Promise<SignalEvent[]> {
    const sinceWire =
      typeof opts.since === "bigint"
        ? opts.since.toString()
        : typeof opts.since === "string"
          ? opts.since
          : String(Math.trunc(opts.since ?? 0));
    const res = await this.grpc.invokeJson<Record<string, unknown>>("Signals", {
      since: sinceWire,
    });
    const list = (res.signals as Array<Record<string, unknown>>) ?? [];
    return list.map((d) => SignalEvent.fromWire(d));
  }

  async waitExit(
    node?: TNodeName | null,
    opts: {
      timeout?: Duration | null;
      timeoutMs?: number | null;
      wallTimeout?: Duration | null;
      wallTimeoutMs?: number | null;
      detectDeadlock?: boolean;
      check?: boolean;
    } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      detect_deadlock: Boolean(opts.detectDeadlock ?? true),
    };
    if (node !== undefined && node !== null) req.node = node;
    const timeoutMs =
      opts.timeout !== undefined
        ? opts.timeout === null
          ? null
          : durationToMs(opts.timeout)
        : opts.timeoutMs === undefined
          ? 30_000
          : opts.timeoutMs;
    if (timeoutMs !== null) req.timeout_ms = Math.trunc(timeoutMs);
    const wallMs =
      opts.wallTimeout !== undefined
        ? opts.wallTimeout === null
          ? null
          : durationToMs(opts.wallTimeout)
        : opts.wallTimeoutMs;
    if (wallMs !== undefined && wallMs !== null) {
      req.wall_timeout_ms = Math.trunc(wallMs);
    }
    const res = await this.grpc.invokeJson<Record<string, unknown>>("WaitExit", req);
    const check = opts.check ?? true;
    if (check && !res.exited && res.deadlock) {
      throw new DeadlockError(res.deadlock as Record<string, unknown>);
    }
    return res;
  }

  async partition(
    a: Iterable<TNodeName>,
    b: Iterable<TNodeName> | null = null,
    opts: { symmetric?: boolean } = {},
  ): Promise<PartitionResult> {
    const req: Record<string, unknown> = {
      a: Array.from(a),
      has_b: b !== null,
      symmetric: Boolean(opts.symmetric ?? true),
    };
    if (b !== null) req.b = Array.from(b);
    const resp = await this.grpc.invoke<Record<string, unknown>>("Partition", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      blocked_links: Number(resp.blocked_links ?? 0),
    };
  }

  async heal(
    a: Iterable<TNodeName> | null = null,
    b: Iterable<TNodeName> | null = null,
  ): Promise<ClusterTimeResult> {
    const req: Record<string, unknown> = {
      has_a: a !== null,
      has_b: b !== null,
    };
    if (a !== null) req.a = Array.from(a);
    if (b !== null) req.b = Array.from(b);
    const resp = await this.grpc.invoke<Record<string, unknown>>("Heal", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async setLink(
    src: TNodeName,
    dst: TNodeName,
    opts: LinkOptions = {},
  ): Promise<ClusterTimeResult> {
    const req: Record<string, unknown> = {
      from: src,
      to: dst,
      bidirectional: Boolean(opts.bidirectional ?? true),
    };
    if (opts.latency !== undefined) req.latency_us = durationToUs(opts.latency);
    else if (opts.latencyUs !== undefined) req.latency_us = Math.trunc(opts.latencyUs);
    else if (opts.latencyMs !== undefined) req.latency_ms = Math.trunc(opts.latencyMs);
    if (opts.jitter !== undefined) req.jitter_us = durationToUs(opts.jitter);
    else if (opts.jitterUs !== undefined) req.jitter_us = Math.trunc(opts.jitterUs);
    else if (opts.jitterMs !== undefined) req.jitter_ms = Math.trunc(opts.jitterMs);
    if (opts.dropPpm !== undefined) req.drop_ppm = Math.trunc(opts.dropPpm);
    if (opts.duplicatePpm !== undefined) req.duplicate_ppm = Math.trunc(opts.duplicatePpm);
    const resp = await this.grpc.invoke<Record<string, unknown>>("SetLink", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async crash(node: TNodeName): Promise<BootCountResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("Crash", { node });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      boot_count: Number(resp.boot_count ?? 0),
    };
  }

  async restart(node: TNodeName): Promise<BootCountResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("Restart", { node });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      boot_count: Number(resp.boot_count ?? 0),
    };
  }

  /**
   * Permanently replaces `node`: kills it if running, wipes its persistent
   * virtual disk to a fresh empty disk of the same capacity, increments its
   * incarnation counter, and boots a fresh replacement VM.
   */
  async replaceNode(node: TNodeName): Promise<ReplaceNodeResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("ReplaceNode", { node });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      boot_count: Number(resp.boot_count ?? 0),
      incarnation: Number(resp.incarnation ?? 0),
    };
  }

  async diskStats(node: TNodeName): Promise<Record<string, unknown> | null> {
    const res = await this.grpc.invokeJson<Record<string, unknown>>("DiskStats", { node });
    return (res.disk as Record<string, unknown> | null) ?? null;
  }

  async setDiskFaults(
    node: TNodeName,
    faults: DiskFaultsInput | DiskFaultsConfig = {},
  ): Promise<ClusterTimeResult> {
    const wire = diskFaultsToWire(faults);
    const resp = await this.grpc.invoke<Record<string, unknown>>("SetDiskFaults", {
      node,
      ...wire,
    });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async stallDisk(
    node: TNodeName,
    opts: { durationMs?: number; durationUs?: number; durationNs?: number } = {},
  ): Promise<UntilResult> {
    const req: Record<string, unknown> = { node };
    if (opts.durationMs !== undefined) req.duration_ms = Math.trunc(opts.durationMs);
    if (opts.durationUs !== undefined) req.duration_us = Math.trunc(opts.durationUs);
    if (opts.durationNs !== undefined) req.duration_ns = Math.trunc(opts.durationNs);
    const resp = await this.grpc.invoke<Record<string, unknown>>("StallDisk", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      until_ns: Number(resp.until_ns ?? 0),
    };
  }

  async unstallDisk(node: TNodeName): Promise<ClusterTimeResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("UnstallDisk", { node });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async setDiskError(
    node: TNodeName,
    ioErrorPpm: number,
    opts: { durationMs?: number; durationUs?: number; durationNs?: number } = {},
  ): Promise<UntilResult> {
    const req: Record<string, unknown> = {
      node,
      io_error_ppm: Math.trunc(ioErrorPpm),
    };
    if (opts.durationMs !== undefined) req.duration_ms = Math.trunc(opts.durationMs);
    if (opts.durationUs !== undefined) req.duration_us = Math.trunc(opts.durationUs);
    if (opts.durationNs !== undefined) req.duration_ns = Math.trunc(opts.durationNs);
    const resp = await this.grpc.invoke<Record<string, unknown>>("SetDiskError", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      until_ns: Number(resp.until_ns ?? 0),
    };
  }

  async clogLink(
    src: TNodeName,
    dst: TNodeName,
    opts: {
      durationMs?: number;
      durationUs?: number;
      durationNs?: number;
      bidirectional?: boolean;
    } = {},
  ): Promise<UntilResult> {
    const req: Record<string, unknown> = {
      from: src,
      to: dst,
      bidirectional: Boolean(opts.bidirectional ?? true),
    };
    if (opts.durationMs !== undefined) req.duration_ms = Math.trunc(opts.durationMs);
    if (opts.durationUs !== undefined) req.duration_us = Math.trunc(opts.durationUs);
    if (opts.durationNs !== undefined) req.duration_ns = Math.trunc(opts.durationNs);
    const resp = await this.grpc.invoke<Record<string, unknown>>("ClogLink", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      until_ns: Number(resp.until_ns ?? 0),
    };
  }

  async unclogLink(
    src: TNodeName,
    dst: TNodeName,
    opts: { bidirectional?: boolean } = {},
  ): Promise<ClusterTimeResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("UnclogLink", {
      from: src,
      to: dst,
      bidirectional: Boolean(opts.bidirectional ?? true),
    });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async clogNode(
    node: TNodeName,
    opts: {
      durationMs?: number;
      durationUs?: number;
      durationNs?: number;
      mode?: string;
    } = {},
  ): Promise<UntilResult> {
    const req: Record<string, unknown> = {
      node,
      mode: opts.mode ?? "all",
    };
    if (opts.durationMs !== undefined) req.duration_ms = Math.trunc(opts.durationMs);
    if (opts.durationUs !== undefined) req.duration_us = Math.trunc(opts.durationUs);
    if (opts.durationNs !== undefined) req.duration_ns = Math.trunc(opts.durationNs);
    const resp = await this.grpc.invoke<Record<string, unknown>>("ClogNode", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      until_ns: Number(resp.until_ns ?? 0),
    };
  }

  async unclog(node?: TNodeName): Promise<ClusterTimeResult> {
    const req: Record<string, unknown> = {};
    if (node !== undefined) req.node = node;
    const resp = await this.grpc.invoke<Record<string, unknown>>("Unclog", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async pause(node: TNodeName): Promise<ClusterTimeResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("Pause", { node });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async resume(node: TNodeName): Promise<ClusterTimeResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("Resume", { node });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async stepClock(
    node: TNodeName,
    opts: { deltaMs?: number; deltaUs?: number; deltaNs?: number } = {},
  ): Promise<ClusterTimeResult> {
    const req: Record<string, unknown> = { node };
    if (opts.deltaMs !== undefined) req.delta_ms = Math.trunc(opts.deltaMs);
    if (opts.deltaUs !== undefined) req.delta_us = Math.trunc(opts.deltaUs);
    if (opts.deltaNs !== undefined) req.delta_ns = Math.trunc(opts.deltaNs);
    const resp = await this.grpc.invoke<Record<string, unknown>>("StepClock", req);
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async setClockDrift(node: TNodeName, driftPpm: number): Promise<ClusterTimeResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("SetClockDrift", {
      node,
      drift_ppm: Math.trunc(driftPpm),
    });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async setNemesis(enabled: boolean): Promise<ToggleNemesisResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("SetNemesis", {
      enabled: Boolean(enabled),
    });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      nemesis_enabled: Boolean(resp.enabled ?? false),
    };
  }

  async setBuggify(enabled: boolean): Promise<ToggleBuggifyResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("SetBuggify", {
      enabled: Boolean(enabled),
    });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      buggify_enabled: Boolean(resp.enabled ?? false),
    };
  }

  async probes(cluster?: string): Promise<Record<string, number>> {
    const req: Record<string, unknown> = {};
    const resolved = this.resolveCluster(cluster);
    if (resolved !== undefined) req.cluster = resolved;
    const resp = await this.grpc.invoke<Record<string, unknown>>("Probes", req);
    const raw = (resp.probes ?? {}) as Record<string, unknown>;
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries(raw)) out[k] = Number(v);
    return out;
  }

  async buggifySites(cluster?: string): Promise<Record<string, boolean>> {
    const req: Record<string, unknown> = {};
    const resolved = this.resolveCluster(cluster);
    if (resolved !== undefined) req.cluster = resolved;
    const resp = await this.grpc.invoke<Record<string, unknown>>("BuggifySites", req);
    const raw = (resp.sites ?? {}) as Record<string, unknown>;
    const out: Record<string, boolean> = {};
    for (const [k, v] of Object.entries(raw)) out[k] = Boolean(v);
    return out;
  }

  async coverage(node?: TNodeName): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {};
    if (node !== undefined) req.node = node;
    const res = await this.grpc.invokeJson<Record<string, unknown>>("Coverage", req);
    return (res.nodes as Record<string, unknown>) ?? {};
  }

  async nodesIn(opts: { zone?: string; rack?: string; dc?: string } = {}): Promise<TNodeName[]> {
    const info: ReadonlyArray<{
      name?: unknown;
      zone?: unknown;
      rack?: unknown;
      dc?: unknown;
    }> = this.started ? ((await this.status()).nodes ?? []) : this.nodesList;
    const out: TNodeName[] = [];
    for (const n of info) {
      if (opts.zone !== undefined && n.zone !== opts.zone) continue;
      if (opts.rack !== undefined && n.rack !== opts.rack) continue;
      if (opts.dc !== undefined && n.dc !== opts.dc) continue;
      out.push(String(n.name) as TNodeName);
    }
    return out;
  }

  async partitionZone(zone: string, opts: { symmetric?: boolean } = {}): Promise<PartitionResult> {
    const members = await this.nodesIn({ zone });
    if (members.length === 0) {
      throw new ClusterError(`no nodes in zone ${JSON.stringify(zone)}`);
    }
    return this.partition(members, null, opts);
  }

  async crashZone(zone: string): Promise<BootCountResult[]> {
    const members = await this.nodesIn({ zone });
    if (members.length === 0) {
      throw new ClusterError(`no nodes in zone ${JSON.stringify(zone)}`);
    }
    const out: BootCountResult[] = [];
    for (const name of members) out.push(await this.crash(name));
    return out;
  }

  async restartZone(zone: string): Promise<BootCountResult[]> {
    const members = await this.nodesIn({ zone });
    if (members.length === 0) {
      throw new ClusterError(`no nodes in zone ${JSON.stringify(zone)}`);
    }
    const out: BootCountResult[] = [];
    for (const name of members) out.push(await this.restart(name));
    return out;
  }

  async pauseZone(zone: string): Promise<ClusterTimeResult[]> {
    const members = await this.nodesIn({ zone });
    if (members.length === 0) {
      throw new ClusterError(`no nodes in zone ${JSON.stringify(zone)}`);
    }
    const out: ClusterTimeResult[] = [];
    for (const name of members) out.push(await this.pause(name));
    return out;
  }

  async resumeZone(zone: string): Promise<ClusterTimeResult[]> {
    const members = await this.nodesIn({ zone });
    if (members.length === 0) {
      throw new ClusterError(`no nodes in zone ${JSON.stringify(zone)}`);
    }
    const out: ClusterTimeResult[] = [];
    for (const name of members) out.push(await this.resume(name));
    return out;
  }

  async sendInput(node: TNodeName, data: string | Uint8Array | Buffer): Promise<ClusterTimeResult> {
    const raw =
      typeof data === "string"
        ? Buffer.from(data, "utf8")
        : Buffer.isBuffer(data)
          ? data
          : Buffer.from(data);
    const resp = await this.grpc.invoke<Record<string, unknown>>("SendInput", {
      node,
      data: raw,
    });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async sendHid(node: TNodeName, events: readonly hid.HidEventTuple[]): Promise<ClusterTimeResult> {
    const msgs = events.map(([t, c, v]) => ({
      event_type: Math.trunc(t),
      code: Math.trunc(c),
      value: Math.trunc(v),
    }));
    const resp = await this.grpc.invoke<Record<string, unknown>>("SendHid", {
      node,
      events: msgs,
    });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async mouseMove(
    node: TNodeName,
    x: number,
    y: number,
    opts: { width?: number; height?: number } = {},
  ): Promise<ClusterTimeResult> {
    return this.sendHid(node, hid.absMoveEvents(x, y, opts.width ?? 1280, opts.height ?? 720));
  }

  async click(
    node: TNodeName,
    x: number,
    y: number,
    opts: {
      button?: string;
      width?: number;
      height?: number;
      moveMs?: number;
      holdMs?: number;
    } = {},
  ): Promise<ClusterTimeResult> {
    const btn = hid.buttonCode(opts.button ?? "left");
    const moveMs = opts.moveMs ?? 20;
    const holdMs = opts.holdMs ?? 30;
    await this.mouseMove(node, x, y, { width: opts.width, height: opts.height });
    if (moveMs > 0) await this.advance({ ms: moveMs });
    await this.sendHid(node, [
      [hid.EV_KEY, btn, 1],
      [hid.EV_SYN, hid.SYN_REPORT, 0],
    ]);
    if (holdMs > 0) await this.advance({ ms: holdMs });
    return this.sendHid(node, [
      [hid.EV_KEY, btn, 0],
      [hid.EV_SYN, hid.SYN_REPORT, 0],
    ]);
  }

  async key(
    node: TNodeName,
    keyName: string,
    opts: { holdMs?: number } = {},
  ): Promise<ClusterTimeResult> {
    const code = hid.keyCode(keyName);
    const holdMs = opts.holdMs ?? 20;
    await this.sendHid(node, [
      [hid.EV_KEY, code, 1],
      [hid.EV_SYN, hid.SYN_REPORT, 0],
    ]);
    if (holdMs > 0) await this.advance({ ms: holdMs });
    return this.sendHid(node, [
      [hid.EV_KEY, code, 0],
      [hid.EV_SYN, hid.SYN_REPORT, 0],
    ]);
  }

  async typeText(node: TNodeName, text: string, opts: { delayMs?: number } = {}): Promise<void> {
    const delayMs = opts.delayMs ?? 15;
    for (const ch of text) {
      const [press, release] = hid.charPressRelease(ch);
      await this.sendHid(node, press);
      if (delayMs > 0) await this.advance({ ms: delayMs });
      await this.sendHid(node, release);
      if (delayMs > 0) await this.advance({ ms: delayMs });
    }
  }

  /**
   * Deterministically replaces a node's read-only `virtio-fs` `/files` mount
   * bundle (recorded as `FaultKind::MountFiles` for bit-for-bit replay).
   */
  async mountFiles(node: TNodeName, mounts: readonly NodeMountSpec[]): Promise<ClusterTimeResult> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("MountFiles", {
      node,
      mounts: mounts.map((m) => ({
        source: this.hostPath(m.source),
        target: m.target,
        read_only: m.readOnly ?? m.read_only ?? true,
      })),
    });
    return {
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  async logs(
    node: TNodeName,
    opts: { stream?: string; since?: number; step?: number; cluster?: string } = {},
  ): Promise<LogsResult> {
    const req: Record<string, unknown> = {
      node,
      stream: opts.stream ?? "output",
      since: Math.trunc(opts.since ?? 0),
    };
    if (opts.step !== undefined) req.step = Math.trunc(opts.step);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    const resp = await this.grpc.invoke<Record<string, unknown>>("Logs", req);
    return {
      lines: Array.isArray(resp.lines) ? resp.lines.map(String) : [],
      next_offset: Number(resp.next_offset ?? 0),
    };
  }

  async netEvents(
    opts: {
      since?: number;
      node?: TNodeName;
      faults?: boolean;
      drops?: boolean;
      fromMs?: number;
      toMs?: number;
      cluster?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      since: Math.trunc(opts.since ?? 0),
      faults: Boolean(opts.faults ?? false),
      drops: Boolean(opts.drops ?? false),
    };
    if (opts.node !== undefined) req.node = opts.node;
    if (opts.fromMs !== undefined) req.from_ms = Math.trunc(opts.fromMs);
    if (opts.toMs !== undefined) req.to_ms = Math.trunc(opts.toMs);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    return this.grpc.invokeJson("NetEvents", req);
  }

  async ps(
    node: TNodeName,
    opts: { step?: number; all?: boolean; cluster?: string } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      node,
      all: Boolean(opts.all ?? false),
    };
    if (opts.step !== undefined) req.step = Math.trunc(opts.step);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    return this.grpc.invokeJson("Ps", req);
  }

  async events(
    node: TNodeName,
    opts: { fromStep?: number; toStep?: number; cluster?: string } = {},
  ): Promise<Array<Record<string, unknown>>> {
    const req: Record<string, unknown> = { node };
    if (opts.fromStep !== undefined) req.from_step = Math.trunc(opts.fromStep);
    if (opts.toStep !== undefined) req.to_step = Math.trunc(opts.toStep);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    const res = await this.grpc.invokeJson<Record<string, unknown>>("Events", req);
    return Array.isArray(res.events) ? (res.events as Array<Record<string, unknown>>) : [];
  }

  async catBytes(
    node: TNodeName,
    guestPath: string,
    opts: { pid?: number; step?: number; cluster?: string } = {},
  ): Promise<Buffer> {
    const req: Record<string, unknown> = { node, path: guestPath };
    if (opts.pid !== undefined) req.pid = Math.trunc(opts.pid);
    if (opts.step !== undefined) req.step = Math.trunc(opts.step);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    const resp = await this.grpc.invoke<Record<string, unknown>>("Cat", req);
    if (!resp.found) {
      throw new GuestFileNotFoundError(String(resp.error || `${node}:${guestPath} not found`));
    }
    const content = resp.content;
    if (Buffer.isBuffer(content)) return content;
    if (content instanceof Uint8Array) return Buffer.from(content);
    return Buffer.alloc(0);
  }

  async cat(
    node: TNodeName,
    guestPath: string,
    opts: { pid?: number; step?: number; cluster?: string } = {},
  ): Promise<string> {
    return (await this.catBytes(node, guestPath, opts)).toString("utf8");
  }

  async catToFile(
    node: TNodeName,
    guestPath: string,
    outPath: PathInput,
    opts: { pid?: number; step?: number; cluster?: string } = {},
  ): Promise<CatToFileResult> {
    const req: Record<string, unknown> = {
      node,
      path: guestPath,
      out_path: this.hostPath(outPath),
    };
    if (opts.pid !== undefined) req.pid = Math.trunc(opts.pid);
    if (opts.step !== undefined) req.step = Math.trunc(opts.step);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    const resp = await this.grpc.invoke<Record<string, unknown>>("Cat", req);
    if (!resp.found) {
      throw new GuestFileNotFoundError(String(resp.error || `${node}:${guestPath} not found`));
    }
    return {
      found: true,
      path: String(resp.path ?? ""),
      bytes: Number(resp.bytes_written ?? 0),
    };
  }

  async files(
    node: TNodeName,
    guestPath: string,
    opts: { pid?: number; step?: number; cluster?: string } = {},
  ): Promise<Array<Record<string, unknown>>> {
    const req: Record<string, unknown> = { node, path: guestPath };
    if (opts.pid !== undefined) req.pid = Math.trunc(opts.pid);
    if (opts.step !== undefined) req.step = Math.trunc(opts.step);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    const res = await this.grpc.invokeJson<Record<string, unknown>>("Files", req);
    if (!res.found) {
      throw new GuestFileNotFoundError(String(res.error || `${node}:${guestPath} not found`));
    }
    return (res.entries as Array<Record<string, unknown>>) ?? [];
  }

  async screenshot(
    node: TNodeName,
    outPath: PathInput,
    opts: { timestamp?: boolean; showInput?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    return this.grpc.invokeJson("Screenshot", {
      node,
      path: this.hostPath(outPath),
      timestamp: Boolean(opts.timestamp ?? false),
      show_input: Boolean(opts.showInput ?? false),
    });
  }

  async exportVideo(
    node: TNodeName,
    outPath: PathInput,
    opts: {
      fps?: number;
      fromMs?: number;
      toMs?: number;
      timestamp?: boolean;
      showInput?: boolean;
      cluster?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      node,
      path: this.hostPath(outPath),
      fps: Math.trunc(opts.fps ?? 30),
      timestamp: Boolean(opts.timestamp ?? false),
      show_input: Boolean(opts.showInput ?? false),
    };
    if (opts.fromMs !== undefined) req.from_ms = Math.trunc(opts.fromMs);
    if (opts.toMs !== undefined) req.to_ms = Math.trunc(opts.toMs);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    return this.grpc.invokeJson("ExportVideo", req);
  }

  async exportFrames(
    node: TNodeName,
    opts: { fps?: number; maxWidth?: number; showInput?: boolean; cluster?: string } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      node,
      fps: Math.trunc(opts.fps ?? 10),
      max_width: Math.trunc(opts.maxWidth ?? 480),
      show_input: Boolean(opts.showInput ?? true),
    };
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    return this.grpc.invokeJson("ExportFrames", req);
  }

  async inspectStart(
    opts: {
      forward?: readonly ForwardSpec<TNodeName>[];
      at?: Duration;
      atMs?: number;
      cluster?: string;
      bind?: string;
      keepAlive?: boolean;
    } = {},
  ): Promise<InspectionInfo> {
    const atMs = opts.at !== undefined ? durationToMs(opts.at) : Math.trunc(opts.atMs ?? 0);
    const req: Record<string, unknown> = {
      at_ms: atMs,
      forwards: (opts.forward ?? []).map((f) => normalizeForwardSpec(f)),
      bind: opts.bind ?? "127.0.0.1",
      keep_alive: Boolean(opts.keepAlive ?? false),
    };
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    const resp = await this.grpc.invoke<Record<string, unknown>>("OpenInspection", req);
    return {
      id: Number(resp.id ?? 0),
      cluster: String(resp.cluster ?? ""),
      at_ms: Number(resp.at_ms ?? 0),
      read_only_fork: Boolean(resp.read_only_fork ?? true),
      nodes: Array.isArray(resp.nodes) ? resp.nodes.map(String) : [],
      forwards: Array.isArray(resp.forwards)
        ? resp.forwards.map((f) => boundForwardFromWire(f as Record<string, unknown>))
        : [],
    };
  }

  async inspectStop(inspectId: number): Promise<{ id: number; stopped: boolean }> {
    const resp = await this.grpc.invoke<Record<string, unknown>>("CloseInspection", {
      id: Math.trunc(inspectId),
    });
    return {
      id: Number(resp.id ?? inspectId),
      stopped: Boolean(resp.stopped ?? false),
    };
  }

  inspectSession(
    opts: {
      cluster?: string;
      at?: Duration;
      atMs?: number;
      forward?: readonly ForwardSpec<TNodeName>[];
      bind?: string;
      keepAlive?: boolean;
    } = {},
  ): ClusterInspection<TNodeName> {
    return new ClusterInspection<TNodeName>({
      cluster: this.resolveCluster(opts.cluster),
      at: opts.at,
      atMs: opts.atMs,
      forward: opts.forward,
      bind: opts.bind,
      keepAlive: opts.keepAlive,
      grpcClient: this.grpc,
    });
  }

  static inspect<TName extends string = string>(
    cluster: string,
    opts: Omit<ClusterInspectionOptions<TName>, "cluster" | "grpcClient"> = {},
  ): ClusterInspection<TName> {
    return new ClusterInspection<TName>({
      ...opts,
      cluster,
    });
  }

  async exportPcap(
    outPath: PathInput,
    opts: { node?: TNodeName; fromMs?: number; toMs?: number; cluster?: string } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = { path: this.hostPath(outPath) };
    if (opts.node !== undefined) req.node = opts.node;
    if (opts.fromMs !== undefined) req.from_ms = Math.trunc(opts.fromMs);
    if (opts.toMs !== undefined) req.to_ms = Math.trunc(opts.toMs);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    return this.grpc.invokeJson("ExportPcap", req);
  }

  async runSpec(
    specPath?: PathInput | null,
    opts: {
      seed?: number;
      schedule?: number;
      epoch?: number;
      memMib?: number;
      cores?: number;
      maxVirtualMs?: number;
      nemesisEnabled?: boolean;
      buggify?: boolean;
      keyframes?: boolean;
      echo?: boolean;
      wallTimeoutMs?: number;
      forkCacheDir?: PathInput;
      forkCacheKey?: string;
      forkWorkers?: number;
      noCache?: boolean;
      noLeafCache?: boolean;
      freshSeed?: number | "random";
      explainCache?: boolean;
      backend?: string;
      hotbedUrl?: string;
      hotbedOverride?: HotbedOverride;
      arch?: string;
      node?: string;
      memBytes?: number;
      cpus?: number;
      timeoutSeconds?: number;
      onStarted?: StartedCallback;
      onProgress?: ProgressCallback;
      forwardProgress?: boolean | HotbedProgressForwardOptions;
    } = {},
  ): Promise<ClusterRunResult> {
    const effectiveBackend = resolveBackend(opts.backend ?? this.backend);
    if (effectiveBackend === "hotbed") {
      if (
        opts.forkCacheDir !== undefined ||
        opts.forkCacheKey !== undefined ||
        opts.forkWorkers !== undefined ||
        opts.noCache ||
        opts.noLeafCache ||
        opts.freshSeed !== undefined ||
        opts.explainCache
      ) {
        throw new ClusterError(
          "forkCacheDir, forkCacheKey, forkWorkers, noCache, noLeafCache, freshSeed, and explainCache are not yet supported with backend='hotbed'; use backend='local'",
        );
      }
      const specDict: ClusterSpecFile =
        specPath !== undefined && specPath !== null
          ? (JSON.parse(fs.readFileSync(toPathString(specPath), "utf8")) as ClusterSpecFile)
          : this.toSpec({
              memMib: opts.memMib,
              cores: opts.cores,
              maxVirtualMs: opts.maxVirtualMs,
            });
      if (
        Array.isArray(specDict.nodes) &&
        specDict.nodes.some((n) => Array.isArray(n.mounts) && n.mounts.length > 0)
      ) {
        throw new ClusterError(
          "local host `mounts` are not supported with backend='hotbed'; use backend='local'",
        );
      }
      if (
        Array.isArray(specDict.faults) &&
        specDict.faults.some(
          (f) => f.kind === "mount_files" || (Array.isArray(f.mounts) && f.mounts.length > 0),
        )
      ) {
        throw new ClusterError(
          "scripted `mount_files` faults are not supported with backend='hotbed'; use backend='local'",
        );
      }
      const wireOpts: RunWireOptions = {};
      if (opts.seed !== undefined) wireOpts.seed = Math.trunc(opts.seed);
      if (opts.schedule !== undefined) wireOpts.schedule = Math.trunc(opts.schedule);
      if (opts.epoch !== undefined) wireOpts.epoch = Math.trunc(opts.epoch);
      if (opts.memMib !== undefined) wireOpts.mem_mib = Math.trunc(opts.memMib);
      if (opts.cores !== undefined) wireOpts.cores = Math.trunc(opts.cores);
      if (opts.maxVirtualMs !== undefined) wireOpts.max_virtual_ms = Math.trunc(opts.maxVirtualMs);
      if (opts.nemesisEnabled !== undefined) {
        wireOpts.nemesis_enabled = Boolean(opts.nemesisEnabled);
      }
      if (opts.buggify !== undefined) wireOpts.buggify = Boolean(opts.buggify);
      if (opts.keyframes !== undefined) wireOpts.keyframes = Boolean(opts.keyframes);
      if (opts.wallTimeoutMs !== undefined) {
        wireOpts.wall_timeout_ms = Math.trunc(opts.wallTimeoutMs);
      }
      const hb = new HotbedBackend(opts.hotbedUrl ?? this.hotbedUrl);
      const res = await hb.run(specDict, wireOpts, {
        arch: opts.arch,
        node: opts.node,
        memBytes: opts.memBytes ?? estimateHotbedMemBytes(specDict, 1),
        cpus: opts.cpus ?? 1,
        timeoutSeconds: opts.timeoutSeconds,
        override: opts.hotbedOverride,
        onStarted: opts.onStarted,
        onProgress: opts.onProgress,
        forwardProgress: opts.forwardProgress,
      });
      this.finished = true;
      this.result = res;
      return res;
    }

    if (specPath === undefined || specPath === null) {
      throw new RangeError("runSpec requires specPath when using the local backend");
    }
    const req: Record<string, unknown> = {
      path: this.hostPath(specPath),
      echo: Boolean(opts.echo ?? false),
    };
    if (opts.seed !== undefined) req.seed = Math.trunc(opts.seed);
    if (opts.schedule !== undefined) req.schedule = Math.trunc(opts.schedule);
    if (opts.epoch !== undefined) req.epoch = Math.trunc(opts.epoch);
    if (opts.memMib !== undefined) req.mem_mib = Math.trunc(opts.memMib);
    if (opts.cores !== undefined) req.cores = Math.trunc(opts.cores);
    if (opts.maxVirtualMs !== undefined) req.max_virtual_ms = Math.trunc(opts.maxVirtualMs);
    if (opts.nemesisEnabled !== undefined) req.nemesis_enabled = Boolean(opts.nemesisEnabled);
    if (opts.buggify !== undefined) req.buggify = Boolean(opts.buggify);
    if (opts.keyframes !== undefined) req.keyframes = Boolean(opts.keyframes);
    if (opts.wallTimeoutMs !== undefined) req.wall_timeout_ms = Math.trunc(opts.wallTimeoutMs);
    if (opts.forkCacheDir !== undefined) req.fork_cache_dir = this.hostPath(opts.forkCacheDir);
    if (opts.forkCacheKey !== undefined) req.fork_cache_key = opts.forkCacheKey;
    if (opts.forkWorkers !== undefined) req.fork_workers = Math.trunc(opts.forkWorkers);
    if (opts.noCache) req.no_cache = true;
    if (opts.noLeafCache) req.no_leaf_cache = true;
    const freshSeed = resolveFreshSeed(opts.freshSeed);
    if (freshSeed !== undefined) req.fresh_seed = freshSeed;
    const res = await this.grpc.invokeJson<ClusterRunResult>("RunSpec", req);
    if (
      (opts.explainCache || envFlagTruthy("FALSIM_EXPLAIN_CACHE")) &&
      typeof (res as unknown as ForkRunReport).total_leaves === "number"
    ) {
      process.stderr.write(`${formatCacheExplanation(res as unknown as ForkRunReport)}\n`);
    }
    this.finished = true;
    this.result = res;
    return res;
  }

  async pull(opts: {
    specPath?: PathInput;
    images?: readonly string[];
  }): Promise<Array<Record<string, unknown>>> {
    if (opts.specPath === undefined && (!opts.images || opts.images.length === 0)) {
      throw new RangeError("pull requires specPath or at least one image reference");
    }
    const req: Record<string, unknown> = {
      images: (opts.images ?? []).map((img) => normalizeOciImageRef(img, this.grpc.isLocalTarget)),
    };
    if (opts.specPath !== undefined) {
      req.spec_path = this.hostPath(opts.specPath);
    }
    const res = await this.grpc.invokeJson<Record<string, unknown>>("PullImages", req);
    return Array.isArray(res.images) ? (res.images as Array<Record<string, unknown>>) : [];
  }

  async fromCompose(
    composePath: PathInput,
    opts: { output?: PathInput } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      path: this.hostPath(composePath),
    };
    if (opts.output !== undefined) {
      req.out_path = this.hostPath(opts.output);
    }
    return this.grpc.invokeJson("FromCompose", req);
  }

  async ls(): Promise<Array<Record<string, unknown>>> {
    const res = await this.grpc.invokeJson<Record<string, unknown>>("ListClusters", {});
    return Array.isArray(res.clusters) ? (res.clusters as Array<Record<string, unknown>>) : [];
  }

  async show(cluster?: string): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {};
    const resolved = this.resolveCluster(cluster);
    if (resolved !== undefined) req.cluster = resolved;
    return this.grpc.invokeJson("ShowCluster", req);
  }

  async remove(...clusters: string[]): Promise<string[]> {
    const resolved = clusters.map((c) => resolveLocalClusterSelector(c, this.grpc.isLocalTarget));
    const resp = await this.grpc.invoke<Record<string, unknown>>("RemoveClusters", {
      clusters: resolved,
    });
    return Array.isArray(resp.removed) ? resp.removed.map(String) : [];
  }

  async prune(
    opts: {
      olderThan?: Duration | string;
      keep?: number;
      name?: string;
      verdict?: string;
      invalid?: boolean;
      dryRun?: boolean;
    } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      invalid: Boolean(opts.invalid ?? false),
      dry_run: Boolean(opts.dryRun ?? false),
    };
    if (opts.olderThan !== undefined) {
      req.older_than_secs = durationToPositiveSecs(opts.olderThan);
    }
    if (opts.keep !== undefined) {
      if (opts.keep < 0) throw new RangeError("keep must be non-negative");
      req.keep = Math.trunc(opts.keep);
    }
    if (opts.name !== undefined) req.name = String(opts.name);
    if (opts.verdict !== undefined) req.verdict = String(opts.verdict);
    return this.grpc.invokeJson("PruneClusters", req);
  }

  async replay(
    clusterOrOpts?: string | { cluster?: string; machine?: string },
    maybeOpts?: { machine?: string },
  ): Promise<Record<string, unknown>> {
    const cluster = typeof clusterOrOpts === "string" ? clusterOrOpts : clusterOrOpts?.cluster;
    const machine =
      typeof clusterOrOpts === "string"
        ? (maybeOpts?.machine ?? "every")
        : (clusterOrOpts?.machine ?? "every");
    const req: Record<string, unknown> = { machine };
    const resolved = this.resolveCluster(cluster);
    if (resolved !== undefined) req.cluster = resolved;
    return this.grpc.invokeJson("Replay", req);
  }

  async fork(
    at: Duration,
    opts: {
      schedule?: number;
      seed?: number;
      keyframes?: boolean;
      echo?: boolean;
      cluster?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      at_ms: durationToMs(at),
      schedule: Math.trunc(opts.schedule ?? 1),
      keyframes: Boolean(opts.keyframes ?? true),
      echo: Boolean(opts.echo ?? false),
    };
    if (opts.seed !== undefined) req.seed = Math.trunc(opts.seed);
    const resolved = this.resolveCluster(opts.cluster);
    if (resolved !== undefined) req.cluster = resolved;
    return this.grpc.invokeJson("Fork", req);
  }

  /** Captures an in-session snapshot and returns a typed `SnapshotHandle`. */
  async snapshot(name?: string): Promise<SnapshotHandle<TNodeName>> {
    const req: Record<string, unknown> = {};
    if (name !== undefined) req.name = name;
    const resp = await this.grpc.invoke<Record<string, unknown>>("Snapshot", req);
    return new SnapshotHandle(this, String(resp.snapshot ?? name ?? ""));
  }

  async saveSnapshot(outPath: PathInput, opts: { name?: string } = {}): Promise<string> {
    const req: Record<string, unknown> = { path: this.hostPath(outPath) };
    if (opts.name !== undefined) req.name = opts.name;
    const resp = await this.grpc.invoke<Record<string, unknown>>("SaveSnapshot", req);
    return String(resp.path ?? "");
  }

  static async fromSnapshot<TName extends string = string>(
    snapPath: PathInput,
    opts: {
      name?: string;
      keyframes?: boolean;
      echo?: boolean;
      clock?: string;
      cpu?: string;
      falsimBin?: string;
      target?: string;
      socketPath?: string;
      dedicated?: boolean;
    } = {},
  ): Promise<Cluster<TName>> {
    const c = new Cluster<TName>({
      name: opts.name ?? "snapshot-branch",
      keyframes: opts.keyframes,
      echo: opts.echo,
      clock: opts.clock,
      cpu: opts.cpu,
      falsimBin: opts.falsimBin,
      target: opts.target,
      socketPath: opts.socketPath,
      dedicated: opts.dedicated,
    });
    const req: Record<string, unknown> = {
      path: c.hostPath(snapPath),
      echo: Boolean(opts.echo ?? false),
    };
    if (opts.name !== undefined) req.name = opts.name;
    if (opts.keyframes !== undefined) req.keyframes = Boolean(opts.keyframes);
    try {
      await c.grpc.invoke("StartFromSnapshot", req);
    } catch (err) {
      await c.grpc.close();
      throw err;
    }
    c.started = true;
    c.finished = false;
    c.result = null;
    return c;
  }

  static async fanOut<TItem, TResult, TName extends string = string>(
    snapshotPath: PathInput,
    items: readonly TItem[],
    workerFn: (cluster: Cluster<TName>, item: TItem) => Promise<TResult>,
    opts: {
      maxWorkers?: number;
      namePrefix?: string;
      keyframes?: boolean;
      echo?: boolean;
      clock?: string;
      cpu?: string;
      falsimBin?: string;
      target?: string;
    } = {},
  ): Promise<Array<[TItem, TResult]>> {
    if (opts.maxWorkers !== undefined) {
      if (!Number.isInteger(opts.maxWorkers) || opts.maxWorkers < 1) {
        throw new RangeError(
          `Cluster.fanOut maxWorkers must be a positive integer (got ${String(opts.maxWorkers)})`,
        );
      }
    }
    if (items.length === 0) {
      return [];
    }
    const workers = opts.maxWorkers ?? Math.max(1, Math.min(items.length, os.cpus().length || 1));
    const effectiveTarget = opts.target ?? process.env.FALSIM_GRPC_TARGET;
    let useDedicated = true;
    if (effectiveTarget) {
      if (workers > 1 && items.length > 1) {
        throw new RangeError(
          "Cluster.fanOut with maxWorkers > 1 cannot share a single remote gRPC server (FALSIM_GRPC_TARGET); set maxWorkers=1 or unset FALSIM_GRPC_TARGET to spawn parallel local servers",
        );
      }
      useDedicated = false;
    }

    const prefix = opts.namePrefix ?? "branch";
    const results: Array<[TItem, TResult]> = new Array(items.length);
    let nextIdx = 0;
    let failed = false;
    let firstErr: unknown = null;

    const runWorker = async () => {
      while (!failed) {
        const idx = nextIdx;
        nextIdx += 1;
        if (idx >= items.length) return;
        const item = items[idx];
        let c: Cluster<TName>;
        try {
          c = await Cluster.fromSnapshot<TName>(snapshotPath, {
            name: `${prefix}-${String(item)}`,
            keyframes: opts.keyframes,
            echo: opts.echo,
            clock: opts.clock,
            cpu: opts.cpu,
            falsimBin: opts.falsimBin,
            target: effectiveTarget,
            dedicated: useDedicated,
          });
        } catch (err) {
          if (!failed) {
            failed = true;
            firstErr = err;
          }
          return;
        }
        try {
          const out = await workerFn(c, item);
          if (c.isStarted && !c.isFinished) {
            await c.finish();
          }
          results[idx] = [item, out];
        } catch (err) {
          if (c.isStarted && !c.isFinished) {
            try {
              await c.finish({
                verdict: "failed",
                reason: err instanceof Error ? `${err.name}: ${err.message}` : String(err),
              });
            } catch {
              // Ignore finish error during failure teardown.
            }
          }
          if (!failed) {
            failed = true;
            firstErr = err;
          }
          return;
        } finally {
          await c.close();
        }
      }
    };

    const pool = Array.from({ length: Math.min(workers, items.length) }, () => runWorker());
    await Promise.all(pool);
    if (failed) {
      throw firstErr;
    }
    return results;
  }

  async restore(snapshot: string | SnapshotHandle<TNodeName>): Promise<SnapshotResult> {
    const snapName = typeof snapshot === "string" ? snapshot : snapshot.name;
    const resp = await this.grpc.invoke<Record<string, unknown>>("Restore", {
      snapshot: snapName,
    });
    return {
      snapshot: String(resp.snapshot ?? snapName),
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    };
  }

  /** Captures a fast, zero-disk in-RAM checkpoint and returns a `CheckpointHandle`. */
  async checkpoint(name?: string): Promise<CheckpointHandle<TNodeName>> {
    const req: Record<string, unknown> = {};
    if (name !== undefined) req.name = name;
    const resp = await this.grpc.invoke<Record<string, unknown>>("Checkpoint", req);
    return new CheckpointHandle(this, {
      checkpoint: String(resp.checkpoint ?? name ?? ""),
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
    });
  }

  async rewind(
    checkpoint: string | CheckpointHandle<TNodeName>,
    opts: { branch?: BranchInput } = {},
  ): Promise<RewindResult> {
    const cpName = typeof checkpoint === "string" ? checkpoint : checkpoint.name;
    const req: Record<string, unknown> = { checkpoint: cpName };
    if (opts.branch !== undefined) {
      req.branch_json = JSON.stringify(branchToWire(opts.branch));
    }
    const resp = await this.grpc.invoke<Record<string, unknown>>("Rewind", req);
    return {
      checkpoint: String(resp.checkpoint ?? cpName),
      cluster_ns: Number(resp.cluster_ns ?? 0),
      cluster_step: Number(resp.cluster_step ?? 0),
      pages_rewritten: Number(resp.pages_rewritten ?? 0),
    };
  }

  async explore(opts: ExploreOptions = {}): Promise<ExploreReport> {
    const mode = opts.mode ?? "guided";
    const edgeBuckets = opts.edgeBuckets ?? "presence";
    const edgePauseMode = opts.edgePauseMode ?? "uniform";
    const sancov = opts.sancov ?? "all";

    if (mode !== "guided" && mode !== "flat") {
      throw new ClusterError(
        `unknown explore mode ${JSON.stringify(mode)} (expected 'guided' or 'flat')`,
      );
    }
    if (edgeBuckets !== "presence" && edgeBuckets !== "afl") {
      throw new ClusterError(
        `unknown edgeBuckets mode ${JSON.stringify(edgeBuckets)} (expected 'presence' or 'afl')`,
      );
    }
    if (edgePauseMode !== "uniform" && edgePauseMode !== "adaptive") {
      throw new ClusterError(
        `unknown edgePauseMode ${JSON.stringify(edgePauseMode)} (expected 'uniform' or 'adaptive')`,
      );
    }
    if (!["all", "services", "service", "none"].includes(sancov)) {
      throw new ClusterError(
        `unknown sancov filter ${JSON.stringify(sancov)} (expected 'all', 'services', or 'none')`,
      );
    }
    let nodesList: string[] | undefined;
    if (opts.sancovNodes !== undefined) {
      if (typeof opts.sancovNodes === "string") {
        throw new ClusterError("sancovNodes must be an array of node names, not a single string");
      }
      nodesList = opts.sancovNodes.map(String);
      if (sancov !== "all") {
        throw new ClusterError(
          `cannot combine sancov=${JSON.stringify(sancov)} with explicit sancovNodes`,
        );
      }
      if (nodesList.length === 0) {
        throw new ClusterError(
          "sancovNodes must not be empty (use sancov='none' to disable SanCov edges)",
        );
      }
    }

    const effectiveBackend = resolveBackend(opts.backend ?? this.backend);
    if (effectiveBackend === "hotbed") {
      if (opts.corpusIn !== undefined || opts.corpusOut !== undefined) {
        throw new ClusterError(
          "corpusIn and corpusOut are not yet supported with backend='hotbed'; use backend='local'",
        );
      }
      const reqPayload = this.toExploreRequest({
        ...opts,
        mode,
        edgeBuckets,
        edgePauseMode,
        sancov,
        sancovNodes: nodesList,
        wantReportHtml: opts.wantReportHtml ?? opts.reportHtml !== undefined,
        wantRepro:
          opts.wantRepro ?? (opts.reproOut !== undefined || opts.minimizeOut !== undefined),
      });
      const specDict = reqPayload.spec;
      if (specDict.corpus_in !== undefined || specDict.corpus_out !== undefined) {
        throw new ClusterError(
          "spec corpus_in and corpus_out are not yet supported with backend='hotbed'; use backend='local'",
        );
      }
      if (
        specDict &&
        Array.isArray(specDict.nodes) &&
        specDict.nodes.some((n) => Array.isArray(n.mounts) && n.mounts.length > 0)
      ) {
        throw new ClusterError(
          "local host `mounts` are not supported with backend='hotbed'; use backend='local'",
        );
      }
      if (
        specDict &&
        Array.isArray(specDict.faults) &&
        specDict.faults.some(
          (f) => f.kind === "mount_files" || (Array.isArray(f.mounts) && f.mounts.length > 0),
        )
      ) {
        throw new ClusterError(
          "scripted `mount_files` faults are not supported with backend='hotbed'; use backend='local'",
        );
      }
      const hb = new HotbedBackend(opts.hotbedUrl ?? this.hotbedUrl);
      return hb.explore(specDict, reqPayload.options, {
        knownProbes: reqPayload.known_probes,
        shards: reqPayload.shards,
        arch: reqPayload.arch,
        node: reqPayload.node,
        memBytes: reqPayload.mem_bytes,
        cpus: reqPayload.cpus,
        timeoutSeconds: reqPayload.timeout_seconds,
        wantReportHtml: reqPayload.want_report_html,
        wantRepro: reqPayload.want_repro,
        override: reqPayload.override,
        reportOut: opts.reportOut,
        reportHtml: opts.reportHtml,
        reproOut: opts.reproOut ?? opts.minimizeOut,
        onStarted: opts.onStarted,
        onProgress: opts.onProgress,
        forwardProgress: opts.forwardProgress,
      });
    }

    const warmMs = opts.warm !== undefined ? durationToMs(opts.warm) : (opts.warmMs ?? 50);
    const timeBudgetMs =
      opts.timeBudget !== undefined ? durationToMs(opts.timeBudget) : opts.timeBudgetMs;

    const effSchedFuzzPpm =
      opts.schedFuzzPpm !== undefined
        ? Math.trunc(opts.schedFuzzPpm)
        : opts.specPath === undefined
          ? this.schedFuzzPpm
          : 0;
    if (effSchedFuzzPpm < 0 || effSchedFuzzPpm > 1_000_000) {
      throw new ClusterError(`schedFuzzPpm (${effSchedFuzzPpm}) must be in 0..=1_000_000`);
    }

    const params: Record<string, unknown> = {
      mode,
      sample_ms: Math.trunc(opts.sampleMs ?? 20),
      edge_buckets: edgeBuckets,
      sancov,
      warm_ms: Math.trunc(warmMs),
      quiesce_ms: Math.trunc(opts.quiesceMs ?? 0),
      warm_cache: Boolean(opts.warmCache ?? true),
      seed: Math.trunc(opts.seed ?? this.seed ?? 0),
      nemesis_enabled: Boolean(opts.nemesis ?? false),
      buggify: Boolean(opts.buggify ?? false),
      all: Boolean(opts.all ?? false),
      abort_on_systematic_failure: Boolean(opts.abortOnSystematicFailure ?? true),
      strict_properties: Boolean(opts.strictProperties ?? false),
      edge_pause_ppm: Math.trunc(opts.edgePausePpm ?? 0),
      edge_pause_mode: edgePauseMode,
      sched_fuzz_ppm: effSchedFuzzPpm,
      record_failure: Boolean(opts.recordFailure ?? false),
      minimize: Boolean(opts.minimize ?? false),
    };
    if (opts.branches !== undefined) params.branches = Math.trunc(opts.branches);
    if (opts.warmUntilSignal !== undefined) params.warm_until_signal = String(opts.warmUntilSignal);
    if (opts.maxFailureGroups !== undefined) {
      params.max_failure_groups = Math.trunc(opts.maxFailureGroups);
    }
    if (opts.specPath !== undefined) {
      params.spec_path = this.hostPath(opts.specPath);
    } else {
      if (this.nodesList.length === 0) {
        throw new ClusterError(
          "explore() requires either specPath or nodes registered via addNode()",
        );
      }
      params.name = this.name;
      params.mem_mib = Math.trunc(opts.memMib ?? this.memMib);
      params.cores = Math.trunc(opts.cores ?? this.cores);
      params.stop_when = this.stopWhen;
      params.max_virtual_ms = Math.trunc(opts.maxVirtualMs ?? this.maxVirtualMs);
      if (this.sliceUs !== undefined) params.slice_us = Math.trunc(this.sliceUs);
      params.network = this.networkConfig;
      params.links = this.linksList;
      params.packages = this.packages;
      params.nodes = this.nodesList;
      if (this.faults.length > 0) params.faults = this.faults;
      if (this.nemesisConfig !== undefined) params.nemesis = this.nemesisConfig;
      if (this.triggerProbes.length > 0) params.spec_trigger_probes = [...this.triggerProbes];
      if (this.ebpfSpecs.length > 0) params.ebpf = this.ebpfSpecs.map((e) => ({ ...e }));
      if (this.corpusIn !== undefined) params.spec_corpus_in = this.hostPath(this.corpusIn);
      if (this.corpusOut !== undefined) params.spec_corpus_out = this.hostPath(this.corpusOut);
    }
    if (timeBudgetMs !== undefined) params.time_budget_ms = Math.trunc(timeBudgetMs);
    if (opts.jobs !== undefined) params.jobs = Math.trunc(opts.jobs);
    if (opts.epoch !== undefined) params.epoch = Math.trunc(opts.epoch);
    else if (this.epoch !== undefined) params.epoch = Math.trunc(this.epoch);
    if (opts.specPath !== undefined) {
      if (opts.memMib !== undefined) params.mem_mib = Math.trunc(opts.memMib);
      if (opts.cores !== undefined) params.cores = Math.trunc(opts.cores);
      if (opts.maxVirtualMs !== undefined) params.max_virtual_ms = Math.trunc(opts.maxVirtualMs);
    }
    if (opts.jitterMs !== undefined) params.jitter_ms = Math.trunc(opts.jitterMs);
    if (opts.jitterUs !== undefined) params.jitter_us = Math.trunc(opts.jitterUs);
    if (opts.diskFaults !== undefined) params.disk_faults = diskFaultsToWire(opts.diskFaults);
    if (opts.recordMaxGroups !== undefined) {
      params.record_max_groups = Math.trunc(opts.recordMaxGroups);
    }
    if (opts.minimizeMaxTrials !== undefined) {
      params.minimize_max_trials = Math.trunc(opts.minimizeMaxTrials);
    }
    if (opts.minimizeBudgetMs !== undefined) {
      params.minimize_budget_ms = Math.trunc(opts.minimizeBudgetMs);
    }
    if (opts.minimizeOut !== undefined) params.minimize_out = this.hostPath(opts.minimizeOut);
    if (opts.reproOut !== undefined) params.repro_out = this.hostPath(opts.reproOut);
    if (opts.reportHtml !== undefined) params.report_html = this.hostPath(opts.reportHtml);
    if (opts.reportOut !== undefined) params.report_out = this.hostPath(opts.reportOut);
    if (opts.coverageOut !== undefined) params.coverage_out = this.hostPath(opts.coverageOut);
    if (opts.corpusIn !== undefined) params.corpus_in = this.hostPath(opts.corpusIn);
    if (opts.corpusOut !== undefined) params.corpus_out = this.hostPath(opts.corpusOut);
    if (opts.wallTimeoutMs !== undefined) params.wall_timeout_ms = Math.trunc(opts.wallTimeoutMs);
    if (opts.sitesFrom && opts.sitesFrom.length > 0) {
      params.sites_from = opts.sitesFrom.map((p) => this.hostPath(p));
    }
    if (opts.knownProbes && opts.knownProbes.length > 0) {
      params.known_probes = opts.knownProbes.map(String);
    }
    if (opts.triggerProbes && opts.triggerProbes.length > 0) {
      params.trigger_probes = opts.triggerProbes.map(String);
    }
    if (opts.shardIndex !== undefined || opts.shardCount !== undefined) {
      if (opts.shardIndex === undefined || opts.shardCount === undefined) {
        throw new ClusterError("shardIndex and shardCount must be set together");
      }
      params.shard_index = Math.trunc(opts.shardIndex);
      params.shard_count = Math.trunc(opts.shardCount);
    }
    if (nodesList !== undefined) {
      params.sancov_nodes = nodesList;
    }

    return this.grpc.invokeJson<ExploreReport>("Explore", {
      params_json: JSON.stringify(params),
    });
  }

  async mergeReports(
    reportPaths: readonly PathInput[],
    opts: {
      coveragePaths?: readonly PathInput[];
      reproPaths?: readonly PathInput[];
      outPath?: PathInput;
      reportHtml?: PathInput;
      reproOut?: PathInput;
    } = {},
  ): Promise<Record<string, unknown>> {
    if (reportPaths.length === 0) {
      throw new RangeError("mergeReports requires at least one report path");
    }
    const req: Record<string, unknown> = {
      report_paths: reportPaths.map((p) => this.hostPath(p)),
      coverage_paths: (opts.coveragePaths ?? []).map((p) => this.hostPath(p)),
      repro_paths: (opts.reproPaths ?? []).map((p) => this.hostPath(p)),
    };
    if (opts.outPath !== undefined) req.out_path = this.hostPath(opts.outPath);
    if (opts.reportHtml !== undefined) req.report_html = this.hostPath(opts.reportHtml);
    if (opts.reproOut !== undefined) req.repro_out = this.hostPath(opts.reproOut);
    return this.grpc.invokeJson("MergeReports", req);
  }

  async replayReproducer(
    reproPath: PathInput,
    opts: { record?: boolean; wallTimeoutMs?: number } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      path: this.hostPath(reproPath),
      record: Boolean(opts.record ?? false),
    };
    if (opts.wallTimeoutMs !== undefined) req.wall_timeout_ms = Math.trunc(opts.wallTimeoutMs);
    return this.grpc.invokeJson("ReplayReproducer", req);
  }

  async minimizeReproducer(
    reproPath: PathInput,
    opts: {
      outPath?: PathInput;
      jobs?: number;
      maxTrials?: number;
      wallTimeoutMs?: number;
      record?: boolean;
    } = {},
  ): Promise<Record<string, unknown>> {
    const req: Record<string, unknown> = {
      path: this.hostPath(reproPath),
      record: Boolean(opts.record ?? false),
    };
    if (opts.outPath !== undefined) req.out_path = this.hostPath(opts.outPath);
    if (opts.jobs !== undefined) req.jobs = Math.trunc(opts.jobs);
    if (opts.maxTrials !== undefined) req.max_trials = Math.trunc(opts.maxTrials);
    if (opts.wallTimeoutMs !== undefined) req.wall_timeout_ms = Math.trunc(opts.wallTimeoutMs);
    return this.grpc.invokeJson("MinimizeReproducer", req);
  }

  async finish(opts: { verdict?: string; reason?: string } = {}): Promise<Record<string, unknown>> {
    if (this.finished && this.result !== null) {
      return this.result;
    }
    const req: Record<string, unknown> = {};
    if (opts.verdict !== undefined) req.verdict = opts.verdict;
    if (opts.reason !== undefined) req.reason = opts.reason;
    const res = await this.grpc.invokeJson("Finish", req);
    this.finished = true;
    this.result = res;
    return res;
  }

  async close(): Promise<void> {
    this.started = false;
    await this.grpc.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    try {
      if (this.started && !this.finished) {
        await this.finish();
      }
    } finally {
      await this.close();
    }
  }
}

/** First-principles alias emphasizing that Falsim simulations aren't cluster-only. */
export { Cluster as Simulation };

/**
 * Standalone client for managing recorded runs, reproducers, images, and
 * Compose conversions without constructing a live simulation.
 */
export function createRunsClient(opts: ClusterOptions = {}) {
  const withClient = async <T>(fn: (c: Cluster) => Promise<T>): Promise<T> => {
    const c = new Cluster(opts);
    try {
      return await fn(c);
    } finally {
      await c.close();
    }
  };
  return {
    list: () => withClient((c) => c.ls()),
    show: (cluster?: string) => withClient((c) => c.show(cluster)),
    remove: (...clusters: string[]) => withClient((c) => c.remove(...clusters)),
    prune: (o?: Parameters<Cluster["prune"]>[0]) => withClient((c) => c.prune(o)),
    replay: (cluster: string, o?: { machine?: string }) => withClient((c) => c.replay(cluster, o)),
    fork: (cluster: string, at: Duration, o?: Omit<Parameters<Cluster["fork"]>[1], "cluster">) =>
      withClient((c) => c.fork(at, { ...o, cluster })),
    pull: (o: Parameters<Cluster["pull"]>[0]) => withClient((c) => c.pull(o)),
    fromCompose: (composePath: PathInput, o?: { output?: PathInput }) =>
      withClient((c) => c.fromCompose(composePath, o)),
    mergeReports: (reportPaths: readonly PathInput[], o?: Parameters<Cluster["mergeReports"]>[1]) =>
      withClient((c) => c.mergeReports(reportPaths, o)),
    replayReproducer: (reproPath: PathInput, o?: Parameters<Cluster["replayReproducer"]>[1]) =>
      withClient((c) => c.replayReproducer(reproPath, o)),
    minimizeReproducer: (reproPath: PathInput, o?: Parameters<Cluster["minimizeReproducer"]>[1]) =>
      withClient((c) => c.minimizeReproducer(reproPath, o)),
  };
}

/** Default standalone recorded-run management client. */
export const runs = createRunsClient();
