/**
 * Async gRPC transport (`@grpc/grpc-js`) to `falsim cluster serve` over a
 * Unix domain socket (default) or TCP, plus zero-port bidirectional `Tunnel`
 * streams into read-only in-memory cluster forks.
 */

import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import * as grpc from "@grpc/grpc-js";
import * as protoLoader from "@grpc/proto-loader";

import { prefixCwd } from "./paths.js";
import { ClusterError } from "./types.js";

const MAX_GRPC_MESSAGE_BYTES = 64 * 1024 * 1024;
const DEFAULT_RPC_TIMEOUT_MS = 600_000;

interface TunnelChunkWire {
  open?: {
    inspection_id: number;
    node: string;
    guest_port: number;
  };
  data?: Buffer;
  eof?: boolean;
}

type UnaryMethod = (
  req: Record<string, unknown>,
  options: grpc.CallOptions,
  cb: (err: grpc.ServiceError | null, res: Record<string, unknown>) => void,
) => grpc.ClientUnaryCall;

type BidiTunnelMethod = () => grpc.ClientDuplexStream<TunnelChunkWire, TunnelChunkWire>;

type ClusterServiceClient = grpc.Client & {
  Tunnel: BidiTunnelMethod;
} & Record<string, UnaryMethod>;

function falsimHome(): string {
  const envHome = process.env.FALSIM_HOME;
  if (envHome) return envHome;
  const xdg = process.env.XDG_DATA_HOME;
  if (xdg) return path.join(xdg, "falsim");
  return path.join(os.homedir(), ".local", "share", "falsim");
}

function releaseCacheDirs(): string[] {
  const dirs: string[] = [];
  if (process.env.FALSIM_CACHE_DIR) {
    dirs.push(path.join(process.env.FALSIM_CACHE_DIR, "releases"));
  }
  if (process.platform === "darwin") {
    dirs.push(path.join(os.homedir(), "Library", "Caches", "falsim", "releases"));
  } else {
    const xdg = process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache");
    dirs.push(path.join(xdg, "falsim", "releases"));
  }
  return dirs;
}

function releasePlatformDirs(): string[] {
  const nativeKey = `${process.platform}-${process.arch}`;
  const dirs = [nativeKey];
  if (process.arch === "x64") {
    dirs.push(`${process.platform}-amd64`);
  }
  return dirs;
}

function isExecutableFile(candidate: string): boolean {
  try {
    fs.accessSync(candidate, fs.constants.X_OK);
    return fs.statSync(candidate).isFile();
  } catch {
    return false;
  }
}

function findCachedReleaseBin(): string | null {
  const plats = releasePlatformDirs();
  for (const base of releaseCacheDirs()) {
    if (!fs.existsSync(base)) continue;
    let versions: string[];
    try {
      versions = fs.readdirSync(base).sort().reverse();
    } catch {
      continue;
    }
    for (const ver of versions) {
      for (const plat of plats) {
        const platDir = path.join(base, ver, plat);
        const direct = path.join(platDir, "bin", "falsim");
        if (isExecutableFile(direct)) return direct;
        if (!fs.existsSync(platDir)) continue;
        try {
          for (const sub of fs.readdirSync(platDir)) {
            const nested = path.join(platDir, sub, "bin", "falsim");
            if (isExecutableFile(nested)) return nested;
          }
        } catch {
          // Ignore unreadable cache entries.
        }
      }
    }
  }
  return null;
}

function populateShareEnvFromRoot(env: NodeJS.ProcessEnv, root: string): void {
  const shareDir = path.join(root, "share", "falsim");
  if (fs.existsSync(shareDir)) {
    if (!env.FALSIM_KERNEL) {
      const kernelName = process.arch === "arm64" ? "Image" : "vmlinux";
      const k = path.join(shareDir, kernelName);
      if (fs.existsSync(k)) env.FALSIM_KERNEL = k;
    }
    if (!env.FALSIM_INITRD) {
      const initrd = path.join(shareDir, "initrd");
      if (fs.existsSync(initrd)) env.FALSIM_INITRD = initrd;
    }
  }
  const extraDirs = [path.join(root, "tools"), path.join(root, "libexec", "falsim")].filter((d) =>
    fs.existsSync(d),
  );
  if (extraDirs.length > 0) {
    const cur = env.PATH ?? "";
    const existing = new Set(cur.split(path.delimiter));
    const missing = extraDirs.filter((d) => !existing.has(d));
    if (missing.length > 0) {
      env.PATH = cur
        ? `${cur}${path.delimiter}${missing.join(path.delimiter)}`
        : missing.join(path.delimiter);
    }
  }
}

function buildFalsimSpawnEnv(bin: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (path.isAbsolute(bin)) {
    const binDir = path.dirname(bin);
    const root = path.dirname(binDir);
    populateShareEnvFromRoot(env, root);
  }
  // When running a locally-compiled repo binary (e.g. `target/debug/falsim`),
  // fall back to a cached release bundle for `FALSIM_KERNEL`/`FALSIM_INITRD`
  // when neither is already set.
  if (!env.FALSIM_KERNEL || !env.FALSIM_INITRD) {
    const cached = findCachedReleaseBin();
    if (cached) {
      populateShareEnvFromRoot(env, path.dirname(path.dirname(cached)));
    }
  }
  return env;
}

function findWorkspaceTargetBin(): string | null {
  let dir = process.cwd();
  for (let i = 0; i < 6; i += 1) {
    const marker = path.join(dir, "crates", "falsim", "Cargo.toml");
    if (fs.existsSync(marker)) {
      const candidates = [
        path.join(dir, "target", "release", "falsim"),
        path.join(dir, "target", "debug", "falsim"),
      ].filter(isExecutableFile);
      if (candidates.length === 1) return candidates[0];
      if (candidates.length > 1) {
        // Prefer whichever local build was compiled most recently.
        candidates.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
        return candidates[0];
      }
      return null;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

/**
 * Locates the `falsim` CLI binary: explicit arg -> `FALSIM_BIN` ->
 * local workspace `target/{release,debug}/falsim` (inside the falsim repo) ->
 * `PATH` -> cached release binary -> `"falsim"`.
 */
export function findFalsimBin(explicit?: string | null): string {
  if (explicit) return explicit;
  const envBin = process.env.FALSIM_BIN;
  if (envBin) return envBin;

  const workspaceBin = findWorkspaceTargetBin();
  if (workspaceBin) return workspaceBin;

  const pathEnv = process.env.PATH ?? "";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, "falsim");
    if (isExecutableFile(candidate)) {
      return candidate;
    }
  }

  const cached = findCachedReleaseBin();
  if (cached) return cached;

  return "falsim";
}

function resolveProtoPath(explicit?: string): string {
  if (explicit) return explicit;
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, "..", "proto", "falsim", "cluster", "v1", "cluster.proto"),
    path.resolve(here, "..", "..", "proto", "falsim", "cluster", "v1", "cluster.proto"),
    path.resolve(here, "..", "..", "..", "..", "proto", "falsim", "cluster", "v1", "cluster.proto"),
    path.resolve(
      here,
      "..",
      "..",
      "..",
      "..",
      "..",
      "proto",
      "falsim",
      "cluster",
      "v1",
      "cluster.proto",
    ),
    path.resolve(process.cwd(), "proto", "falsim", "cluster", "v1", "cluster.proto"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new ClusterError(
    `could not locate proto/falsim/cluster/v1/cluster.proto (checked ${candidates.join(", ")})`,
  );
}

let cachedServiceCtor:
  | (new (
      addr: string,
      creds: grpc.ChannelCredentials,
      opts?: grpc.ChannelOptions,
    ) => ClusterServiceClient)
  | null = null;
let cachedProtoPath: string | null = null;

function loadClusterServiceCtor(protoPath?: string) {
  const resolved = resolveProtoPath(protoPath);
  if (cachedServiceCtor && cachedProtoPath === resolved) {
    return cachedServiceCtor;
  }
  const pkgDef = protoLoader.loadSync(resolved, {
    keepCase: true,
    longs: Number,
    enums: String,
    defaults: false,
    oneofs: true,
  });
  const grpcObj = grpc.loadPackageDefinition(pkgDef) as unknown as {
    falsim: {
      cluster: {
        v1: {
          ClusterService: new (
            addr: string,
            creds: grpc.ChannelCredentials,
            opts?: grpc.ChannelOptions,
          ) => ClusterServiceClient;
        };
      };
    };
  };
  cachedServiceCtor = grpcObj.falsim.cluster.v1.ClusterService;
  cachedProtoPath = resolved;
  return cachedServiceCtor;
}

function normalizeGrpcTarget(endpoint: string): {
  address: string;
  ssl: boolean;
} {
  if (endpoint.startsWith("unix://")) {
    return { address: endpoint, ssl: false };
  }
  if (endpoint.startsWith("unix:")) {
    return { address: endpoint, ssl: false };
  }
  if (endpoint.startsWith("https://")) {
    const u = new URL(endpoint);
    const port = u.port || "443";
    return { address: `${u.hostname}:${port}`, ssl: true };
  }
  if (endpoint.startsWith("http://")) {
    const u = new URL(endpoint);
    const port = u.port || "80";
    return { address: `${u.hostname}:${port}`, ssl: false };
  }
  return { address: endpoint, ssl: false };
}

function unixSocketConnectable(sockPath: string, timeoutMs = 250): Promise<boolean> {
  if (!fs.existsSync(sockPath)) {
    return Promise.resolve(false);
  }
  return new Promise((resolve) => {
    const sock = net.createConnection({ path: sockPath });
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve(ok);
    };
    sock.setTimeout(timeoutMs, () => finish(false));
    sock.once("connect", () => finish(true));
    sock.once("error", () => finish(false));
  });
}

async function socketRespondsToPing(sockPath: string): Promise<boolean> {
  if (!fs.existsSync(sockPath)) return false;
  const Ctor = loadClusterServiceCtor();
  const client = new Ctor(`unix://${sockPath}`, grpc.credentials.createInsecure());
  try {
    const ok = await new Promise<boolean>((resolve) => {
      const deadline = new Date(Date.now() + 500);
      client.Ping({}, { deadline }, (err, res) => {
        if (err) {
          resolve(false);
          return;
        }
        resolve(Boolean(res?.ok));
      });
    });
    return ok;
  } catch {
    return false;
  } finally {
    try {
      client.close();
    } catch {
      // Ignore close errors.
    }
  }
}

/**
 * Returns the live Unix socket path from `FALSIM_CLUSTER_SOCK` or
 * `<FALSIM_HOME>/falsim.sock`, or `null` if none is reachable.
 */
export async function defaultAppSocket(): Promise<string | null> {
  const envSock = process.env.FALSIM_CLUSTER_SOCK;
  if (envSock) return envSock;
  const sock = path.join(falsimHome(), "falsim.sock");
  if (await unixSocketConnectable(sock)) {
    return sock;
  }
  return null;
}

/**
 * Discovers a live Falsim gRPC Unix socket and verifies it responds to `Ping`.
 */
export async function discoverAppSocket(): Promise<string | null> {
  const envSock = process.env.FALSIM_CLUSTER_SOCK;
  if (envSock) return envSock;
  const sock = path.join(falsimHome(), "falsim.sock");
  if (await socketRespondsToPing(sock)) {
    return sock;
  }
  return null;
}

/**
 * Async byte stream reading guest -> host bytes from a gRPC `Tunnel` bidi call.
 */
export class TunnelReader implements AsyncIterable<Buffer> {
  private readonly stream: grpc.ClientDuplexStream<TunnelChunkWire, TunnelChunkWire>;
  private buf: Buffer = Buffer.alloc(0);
  private eof = false;
  private err: Error | null = null;
  private waiters: Array<() => void> = [];

  constructor(stream: grpc.ClientDuplexStream<TunnelChunkWire, TunnelChunkWire>) {
    this.stream = stream;

    stream.on("data", (chunk: TunnelChunkWire) => {
      if (chunk.data && chunk.data.length > 0) {
        const piece = Buffer.isBuffer(chunk.data) ? chunk.data : Buffer.from(chunk.data);
        this.buf = this.buf.length === 0 ? piece : Buffer.concat([this.buf, piece]);
      }
      if (chunk.eof) {
        this.eof = true;
      }
      this.notify();
    });

    stream.on("end", () => {
      this.eof = true;
      this.notify();
    });

    stream.on("error", (err: grpc.ServiceError) => {
      this.eof = true;
      if (err.code !== grpc.status.CANCELLED && err.code !== grpc.status.OK) {
        this.err = new ClusterError(err.details || err.message);
      }
      this.notify();
    });
  }

  private notify(): void {
    const list = this.waiters;
    this.waiters = [];
    for (const wake of list) wake();
  }

  private waitForUpdate(): Promise<void> {
    if (this.eof || this.err) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      this.waiters.push(resolve);
    });
  }

  atEof(): boolean {
    return this.eof && this.buf.length === 0;
  }

  async read(n = -1): Promise<Buffer> {
    if (n === 0) return Buffer.alloc(0);
    if (n < 0) {
      while (!this.eof) {
        await this.waitForUpdate();
      }
      if (this.err && this.buf.length === 0) {
        throw this.err;
      }
      const out = this.buf;
      this.buf = Buffer.alloc(0);
      return out;
    }
    while (this.buf.length === 0 && !this.eof) {
      await this.waitForUpdate();
    }
    if (this.err && this.buf.length === 0) {
      throw this.err;
    }
    const take = Math.min(n, this.buf.length);
    const out = this.buf.subarray(0, take);
    this.buf = this.buf.subarray(take);
    return Buffer.from(out);
  }

  async readExactly(n: number): Promise<Buffer> {
    if (n < 0) {
      throw new RangeError("readExactly size cannot be negative");
    }
    while (this.buf.length < n) {
      if (this.eof) {
        if (this.err) throw this.err;
        throw new ClusterError(
          `incomplete read: expected ${n} bytes, got ${this.buf.length} before EOF`,
        );
      }
      await this.waitForUpdate();
    }
    const out = Buffer.from(this.buf.subarray(0, n));
    this.buf = this.buf.subarray(n);
    return out;
  }

  async readUntil(separator: Buffer | string = "\n"): Promise<Buffer> {
    const sep = Buffer.isBuffer(separator) ? separator : Buffer.from(separator, "utf8");
    if (sep.length === 0) {
      throw new RangeError("separator must be non-empty");
    }
    while (true) {
      const idx = this.buf.indexOf(sep);
      if (idx !== -1) {
        const end = idx + sep.length;
        const out = Buffer.from(this.buf.subarray(0, end));
        this.buf = this.buf.subarray(end);
        return out;
      }
      if (this.eof) {
        if (this.err) throw this.err;
        throw new ClusterError("EOF reached before separator");
      }
      await this.waitForUpdate();
    }
  }

  async readLine(): Promise<Buffer> {
    while (true) {
      const idx = this.buf.indexOf(0x0a);
      if (idx !== -1) {
        const end = idx + 1;
        const out = Buffer.from(this.buf.subarray(0, end));
        this.buf = this.buf.subarray(end);
        return out;
      }
      if (this.eof) {
        if (this.err && this.buf.length === 0) throw this.err;
        const out = Buffer.from(this.buf);
        this.buf = Buffer.alloc(0);
        return out;
      }
      await this.waitForUpdate();
    }
  }

  async *[Symbol.asyncIterator](): AsyncIterator<Buffer> {
    while (true) {
      const chunk = await this.read(32768);
      if (chunk.length === 0) return;
      yield chunk;
    }
  }
}

/**
 * Async byte stream writing host -> guest bytes onto a gRPC `Tunnel` bidi call.
 */
export class TunnelWriter {
  private readonly stream: grpc.ClientDuplexStream<TunnelChunkWire, TunnelChunkWire>;
  private pending: Buffer[] = [];
  private eofSent = false;
  private closing = false;
  private closed = false;

  constructor(stream: grpc.ClientDuplexStream<TunnelChunkWire, TunnelChunkWire>) {
    this.stream = stream;
  }

  isClosing(): boolean {
    return this.closing;
  }

  canWriteEof(): boolean {
    return true;
  }

  write(data: Buffer | Uint8Array | string): void {
    if (this.closing || this.eofSent) {
      throw new ClusterError("cannot write to closing TunnelWriter");
    }
    const buf =
      typeof data === "string"
        ? Buffer.from(data, "utf8")
        : Buffer.isBuffer(data)
          ? data
          : Buffer.from(data);
    if (buf.length > 0) {
      this.pending.push(buf);
    }
  }

  async drain(): Promise<void> {
    if (this.pending.length === 0) return;
    const payload = this.pending.length === 1 ? this.pending[0] : Buffer.concat(this.pending);
    this.pending = [];
    await new Promise<void>((resolve, reject) => {
      const ok = this.stream.write({ data: payload }, (err?: Error | null) => {
        if (err) {
          reject(new ClusterError(err.message));
          return;
        }
        resolve();
      });
      if (!ok) {
        this.stream.once("drain", () => resolve());
      }
    });
  }

  writeEof(): void {
    this.eofSent = true;
  }

  async flushEof(): Promise<void> {
    try {
      await this.drain();
    } catch {
      // Ignore write error while half-closing.
    }
    this.eofSent = true;
    try {
      this.stream.write({ eof: true });
      this.stream.end();
    } catch {
      // Ignore end error on closed stream.
    }
  }

  close(): void {
    this.closing = true;
    this.eofSent = true;
  }

  async waitClosed(): Promise<void> {
    this.closing = true;
    if (this.closed) return;
    this.closed = true;
    try {
      if (this.pending.length > 0) {
        const payload = this.pending.length === 1 ? this.pending[0] : Buffer.concat(this.pending);
        this.pending = [];
        this.stream.write({ data: payload });
      }
      this.stream.write({ eof: true });
      this.stream.end();
    } catch {
      // Ignore write errors during close.
    }
    try {
      this.stream.cancel();
    } catch {
      // Ignore cancel errors during close.
    }
  }
}

export interface AsyncGrpcClientOptions {
  falsimBin?: string;
  target?: string;
  socketPath?: string;
  clock?: string;
  swcount?: string;
  cpu?: string;
  strictServerOptions?: boolean;
  protoPath?: string;
  rpcTimeoutMs?: number;
}

/**
 * Manages an async `@grpc/grpc-js` connection to `falsim cluster serve`.
 */
export class AsyncGrpcClient {
  private readonly falsimBin?: string;
  private readonly target: string | null;
  private readonly autoSocket: boolean;
  private readonly clock?: string;
  private readonly swcount?: string;
  private readonly cpu?: string;
  private readonly protoPath?: string;
  private readonly rpcTimeoutMs: number;

  private proc: ChildProcess | null = null;
  private client: ClusterServiceClient | null = null;
  private connecting: Promise<ClusterServiceClient> | null = null;
  public endpoint: string | null;

  constructor(opts: AsyncGrpcClientOptions = {}) {
    if (opts.swcount !== undefined && !["auto", "on", "off"].includes(opts.swcount)) {
      throw new RangeError(
        `invalid swcount mode ${JSON.stringify(opts.swcount)} (expected 'auto', 'on', or 'off')`,
      );
    }
    this.falsimBin = opts.falsimBin;
    this.protoPath = opts.protoPath;
    this.rpcTimeoutMs = opts.rpcTimeoutMs ?? DEFAULT_RPC_TIMEOUT_MS;
    this.autoSocket = false;

    if (opts.target) {
      this.target = opts.target;
    } else if (opts.socketPath === "auto") {
      this.target = null;
      this.autoSocket = true;
    } else if (opts.socketPath) {
      this.target = opts.socketPath.startsWith("unix:")
        ? opts.socketPath
        : `unix://${path.isAbsolute(opts.socketPath) ? opts.socketPath : prefixCwd(opts.socketPath)}`;
    } else {
      this.target = null;
    }

    if (
      this.target !== null &&
      opts.strictServerOptions &&
      (opts.clock || opts.swcount || opts.cpu)
    ) {
      throw new RangeError(
        "clock, swcount, and cpu cannot be configured when connecting to an existing gRPC server via target or socketPath",
      );
    }
    this.clock = opts.clock;
    this.swcount = opts.swcount;
    this.cpu = opts.cpu;
    this.endpoint = this.target;
  }

  get isLocalTarget(): boolean {
    return this.target === null || this.target.startsWith("unix:");
  }

  get connected(): boolean {
    return this.client !== null;
  }

  async connect(): Promise<ClusterServiceClient> {
    if (this.client) return this.client;
    if (this.connecting) return this.connecting;
    this.connecting = this.doConnect().finally(() => {
      this.connecting = null;
    });
    return this.connecting;
  }

  private async doConnect(): Promise<ClusterServiceClient> {
    if (this.client) return this.client;

    let endpoint = this.target;
    if (endpoint === null && this.autoSocket && !this.clock && !this.swcount && !this.cpu) {
      const discovered = await discoverAppSocket();
      if (discovered) {
        endpoint = discovered.startsWith("unix:")
          ? discovered
          : `unix://${path.isAbsolute(discovered) ? discovered : prefixCwd(discovered)}`;
      }
    }

    if (endpoint === null) {
      const bin = findFalsimBin(this.falsimBin);
      const args = ["cluster", "serve", "--exit-on-stdin-eof"];
      if (this.clock) args.push("--clock", this.clock);
      if (this.swcount) args.push("--swcount", this.swcount);
      if (this.cpu) args.push("--cpu", this.cpu);

      const child = spawn(bin, args, {
        stdio: ["pipe", "pipe", "inherit"],
        env: buildFalsimSpawnEnv(bin),
      });
      this.proc = child;

      endpoint = await new Promise<string>((resolve, reject) => {
        let settled = false;
        const rl = readline.createInterface({ input: child.stdout! });

        const done = (err: Error | null, ep?: string) => {
          if (settled) return;
          settled = true;
          rl.close();
          if (err) {
            reject(err);
          } else {
            resolve(ep!);
          }
        };

        child.once("error", (err) => {
          this.proc = null;
          done(new ClusterError(`failed to spawn ${bin} cluster serve: ${err.message}`));
        });

        child.once("exit", (code, sig) => {
          this.proc = null;
          done(
            new ClusterError(
              `falsim cluster serve exited before ready (code=${code}, signal=${sig})`,
            ),
          );
        });

        rl.once("line", (line) => {
          try {
            const parsed = JSON.parse(line) as {
              endpoint?: string;
              address?: string;
              listen?: string;
            };
            const ep = parsed.endpoint ?? parsed.address ?? parsed.listen;
            if (!ep) {
              done(new ClusterError(`unexpected falsim cluster serve ready line: ${line}`));
              return;
            }
            done(null, ep);
          } catch (err) {
            done(
              new ClusterError(
                `failed to parse falsim cluster serve ready line ${JSON.stringify(line)}: ${String(err)}`,
              ),
            );
          }
        });
      });
    }

    this.endpoint = endpoint;
    const { address, ssl } = normalizeGrpcTarget(endpoint);
    const Ctor = loadClusterServiceCtor(this.protoPath);
    const creds = ssl ? grpc.credentials.createSsl() : grpc.credentials.createInsecure();
    const client = new Ctor(address, creds, {
      "grpc.max_receive_message_length": MAX_GRPC_MESSAGE_BYTES,
      "grpc.max_send_message_length": MAX_GRPC_MESSAGE_BYTES,
    });
    this.client = client;
    return client;
  }

  async invoke<T = Record<string, unknown>>(
    method: string,
    payload: Record<string, unknown> = {},
    timeoutMs: number = this.rpcTimeoutMs,
  ): Promise<T> {
    const client = await this.connect();
    const fn = client[method];
    if (typeof fn !== "function") {
      throw new ClusterError(`unknown ClusterService RPC method: ${method}`);
    }
    return new Promise<T>((resolve, reject) => {
      const deadline = new Date(Date.now() + timeoutMs);
      fn.call(client, payload, { deadline }, (err, res) => {
        if (err) {
          reject(new ClusterError(err.details || err.message));
          return;
        }
        resolve((res ?? {}) as T);
      });
    });
  }

  async invokeJson<T = Record<string, unknown>>(
    method: string,
    payload: Record<string, unknown> = {},
    timeoutMs: number = this.rpcTimeoutMs,
  ): Promise<T> {
    const res = await this.invoke<{ json?: string }>(method, payload, timeoutMs);
    const raw = res.json ?? "{}";
    // Preserve exact 64-bit integer precision for `"seq"` cursors (synthetic
    // guest marks start at 2^62, exceeding JS `Number.MAX_SAFE_INTEGER`).
    return JSON.parse(raw, (key, value, context?: { source?: string }) => {
      if (
        key === "seq" &&
        typeof value === "number" &&
        context &&
        typeof context.source === "string" &&
        /^\d+$/.test(context.source) &&
        !Number.isSafeInteger(value)
      ) {
        return context.source;
      }
      return value;
    }) as T;
  }

  async openTunnel(
    inspectionId: number,
    node: string,
    guestPort: number,
  ): Promise<{ reader: TunnelReader; writer: TunnelWriter }> {
    const client = await this.connect();
    const stream = client.Tunnel();
    const reader = new TunnelReader(stream);
    const writer = new TunnelWriter(stream);
    await new Promise<void>((resolve, reject) => {
      stream.write(
        {
          open: {
            inspection_id: Math.trunc(inspectionId),
            node: String(node),
            guest_port: Math.trunc(guestPort),
          },
        },
        (err?: Error | null) => {
          if (err) {
            try {
              stream.cancel();
            } catch {
              // Ignore cancel errors.
            }
            reject(new ClusterError(err.message));
            return;
          }
          resolve();
        },
      );
    });
    return { reader, writer };
  }

  async close(): Promise<void> {
    try {
      if (this.client && this.proc) {
        try {
          await this.invoke("Shutdown", {}, 3_000);
        } catch {
          // Ignore shutdown RPC errors during teardown.
        }
      }
    } finally {
      if (this.client) {
        try {
          this.client.close();
        } catch {
          // Ignore close errors.
        }
        this.client = null;
      }
      if (this.proc) {
        const proc = this.proc;
        this.proc = null;
        try {
          proc.stdin?.end();
        } catch {
          // Ignore stdin close errors.
        }
        if (proc.exitCode === null && proc.signalCode === null) {
          await new Promise<void>((resolve) => {
            const timer = setTimeout(() => {
              try {
                proc.kill("SIGKILL");
              } catch {
                // Ignore kill errors.
              }
              resolve();
            }, 10_000);
            proc.once("exit", () => {
              clearTimeout(timer);
              resolve();
            });
          });
        }
      }
    }
  }
}
