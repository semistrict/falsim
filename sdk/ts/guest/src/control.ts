/**
 * Guest-side HTTP/1.1 control-plane client for `http://falsim` (10.0.0.254),
 * imported from inside a cluster VM.
 *
 * Uses only Node.js built-ins (`node:net`, `node:url`) with zero third-party
 * dependencies.
 */

import net from "node:net";

export const DEFAULT_CONTROL_URL = "http://falsim";

/** Error raised by guest control-plane operations (`meta`, `signal`, `barrier`, `sim`). */
export class GuestError extends Error {
  public readonly status?: number;

  constructor(message: string, status?: number) {
    super(message);
    this.name = "GuestError";
    if (status !== undefined) {
      this.status = status;
    }
  }
}

export interface GuestMeta {
  node: string;
  ip: string;
  role?: string;
  zone?: string | null;
  rack?: string | null;
  dc?: string | null;
  buggify?: boolean;
  nodes: Array<Record<string, unknown>>;
  peers?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface ControlCallOptions {
  baseUrl?: string;
  /** Request timeout in milliseconds (`null` disables timeout). */
  timeoutMs?: number | null;
}

function encodePayload(payload: unknown): { body: Buffer; contentType: string } {
  if (payload === null || payload === undefined) {
    return { body: Buffer.alloc(0), contentType: "text/plain; charset=utf-8" };
  }
  if (Buffer.isBuffer(payload)) {
    return { body: payload, contentType: "application/octet-stream" };
  }
  if (payload instanceof Uint8Array) {
    return { body: Buffer.from(payload), contentType: "application/octet-stream" };
  }
  if (typeof payload === "string") {
    return { body: Buffer.from(payload, "utf8"), contentType: "text/plain; charset=utf-8" };
  }
  return {
    body: Buffer.from(JSON.stringify(payload), "utf8"),
    contentType: "application/json",
  };
}

function decodeResponseBody(contentType: string, body: Buffer): unknown {
  const ctype = contentType.split(";", 1)[0].trim().toLowerCase();
  if (ctype === "application/x-falsim-empty" && body.length === 0) {
    return null;
  }
  if (ctype === "application/json") {
    return JSON.parse(body.toString("utf8"));
  }
  if (ctype === "application/octet-stream") {
    return body;
  }
  return body.toString("utf8");
}

function decodeChunkedBody(raw: Buffer): Buffer {
  const parts: Buffer[] = [];
  let offset = 0;
  while (offset < raw.length) {
    const lineEnd = raw.indexOf("\r\n", offset);
    if (lineEnd < 0) break;
    const sizeHex = raw.subarray(offset, lineEnd).toString("latin1").split(";", 1)[0].trim();
    const size = Number.parseInt(sizeHex, 16);
    if (!Number.isFinite(size) || size < 0) {
      throw new GuestError(`invalid chunk size in HTTP response: ${JSON.stringify(sizeHex)}`);
    }
    offset = lineEnd + 2;
    if (size === 0) break;
    parts.push(raw.subarray(offset, offset + size));
    offset += size + 2; // skip trailing \r\n
  }
  return Buffer.concat(parts);
}

interface RawHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

async function httpRequest(
  baseUrl: string,
  method: string,
  reqPath: string,
  opts: {
    body?: Buffer;
    contentType?: string;
    timeoutMs?: number | null;
  } = {},
): Promise<RawHttpResponse> {
  const parsed = new URL(baseUrl);
  const host = parsed.hostname || "falsim";
  const port = parsed.port ? Number(parsed.port) : 80;
  const prefix = parsed.pathname.replace(/\/+$/, "");
  const target = `${prefix}${reqPath}`;
  const body = opts.body ?? Buffer.alloc(0);
  const contentType = opts.contentType ?? "text/plain; charset=utf-8";
  const timeoutMs = opts.timeoutMs === undefined ? 30_000 : opts.timeoutMs;

  return new Promise<RawHttpResponse>((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    const chunks: Buffer[] = [];
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const finish = (err: Error | null, res?: RawHttpResponse) => {
      if (settled) return;
      settled = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      socket.destroy();
      if (err) {
        reject(err);
      } else {
        resolve(res!);
      }
    };

    if (timeoutMs !== null && timeoutMs > 0) {
      timer = setTimeout(() => {
        finish(
          new GuestError(`request ${method} ${baseUrl}${reqPath} timed out after ${timeoutMs}ms`),
        );
      }, timeoutMs);
    }

    socket.on("connect", () => {
      const headers = [`${method} ${target} HTTP/1.1`, `Host: ${host}`, "Connection: close"];
      if (body.length > 0) {
        headers.push(`Content-Type: ${contentType}`);
        headers.push(`Content-Length: ${body.length}`);
      }
      const headBuf = Buffer.from(`${headers.join("\r\n")}\r\n\r\n`, "latin1");
      socket.write(headBuf);
      if (body.length > 0) {
        socket.write(body);
      }
    });

    socket.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
    });

    socket.on("error", (err) => {
      finish(new GuestError(`HTTP request to ${baseUrl}${reqPath} failed: ${err.message}`));
    });

    socket.on("end", () => {
      const rawResp = Buffer.concat(chunks);
      const sep = rawResp.indexOf("\r\n\r\n");
      if (sep < 0) {
        finish(new GuestError(`malformed HTTP response from ${baseUrl}${reqPath}`));
        return;
      }
      const head = rawResp.subarray(0, sep).toString("latin1");
      const respBody = rawResp.subarray(sep + 4);
      const lines = head.split("\r\n");
      const statusParts = lines[0].split(" ");
      if (statusParts.length < 2) {
        finish(new GuestError(`invalid HTTP status line: ${lines[0]}`));
        return;
      }
      const status = Number.parseInt(statusParts[1], 10);
      if (!Number.isFinite(status)) {
        finish(new GuestError(`invalid HTTP status code: ${lines[0]}`));
        return;
      }
      const respHeaders: Record<string, string> = {};
      for (let i = 1; i < lines.length; i += 1) {
        const idx = lines[i].indexOf(":");
        if (idx >= 0) {
          const k = lines[i].slice(0, idx).trim().toLowerCase();
          const v = lines[i].slice(idx + 1).trim();
          respHeaders[k] = v;
        }
      }
      const te = (respHeaders["transfer-encoding"] ?? "").toLowerCase();
      const decodedBody = te.includes("chunked") ? decodeChunkedBody(respBody) : respBody;
      finish(null, { status, headers: respHeaders, body: decodedBody });
    });
  });
}

/**
 * Async guest-side client talking HTTP/1.1 to `http://falsim`.
 */
export class GuestClient {
  public readonly baseUrl: string;

  constructor(baseUrl: string = DEFAULT_CONTROL_URL) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  /** Fetches this node's identity and cluster peer list from `GET /meta`. */
  async meta(opts: { timeoutMs?: number | null } = {}): Promise<GuestMeta> {
    const res = await httpRequest(this.baseUrl, "GET", "/meta", {
      timeoutMs: opts.timeoutMs ?? 30_000,
    });
    if (res.status !== 200) {
      throw new GuestError(`GET /meta failed (${res.status}): ${res.body.toString("utf8")}`);
    }
    return JSON.parse(res.body.toString("utf8")) as GuestMeta;
  }

  /** Emits a one-way signal via `POST /signal/<name>`. */
  async signal(
    name: string,
    payload?: unknown,
    opts: { timeoutMs?: number | null } = {},
  ): Promise<Record<string, unknown>> {
    const { body, contentType } = encodePayload(payload);
    const encoded = encodeURIComponent(name);
    const res = await httpRequest(this.baseUrl, "POST", `/signal/${encoded}`, {
      body,
      contentType,
      timeoutMs: opts.timeoutMs ?? 30_000,
    });
    if (res.status !== 200) {
      throw new GuestError(
        `POST /signal/${name} failed (${res.status}): ${res.body.toString("utf8")}`,
      );
    }
    return JSON.parse(res.body.toString("utf8")) as Record<string, unknown>;
  }

  /**
   * Blocks on `/barrier/<name>` until the host calls `release(name, body)`.
   * Decodes the response automatically from `Content-Type`.
   */
  async barrier<T = unknown>(
    name: string,
    payload?: unknown,
    opts: { timeoutMs?: number | null } = {},
  ): Promise<T> {
    const { body, contentType } = encodePayload(payload);
    const method = body.length > 0 ? "POST" : "GET";
    const encoded = encodeURIComponent(name);
    const res = await httpRequest(this.baseUrl, method, `/barrier/${encoded}`, {
      body,
      contentType,
      timeoutMs: opts.timeoutMs === undefined ? null : opts.timeoutMs,
    });
    if (res.status < 200 || res.status >= 300) {
      throw new GuestError(
        `${method} /barrier/${name} failed (${res.status}): ${res.body.toString("utf8")}`,
      );
    }
    return decodeResponseBody(res.headers["content-type"] ?? "", res.body) as T;
  }
}

/** Fetches this guest node's identity and peer list from `http://falsim/meta`. */
export async function meta(opts: ControlCallOptions = {}): Promise<GuestMeta> {
  return new GuestClient(opts.baseUrl ?? DEFAULT_CONTROL_URL).meta({
    timeoutMs: opts.timeoutMs,
  });
}

/** Emits a one-way signal from inside a guest via `http://falsim/signal/<name>`. */
export async function signal(
  name: string,
  payload?: unknown,
  opts: ControlCallOptions = {},
): Promise<Record<string, unknown>> {
  return new GuestClient(opts.baseUrl ?? DEFAULT_CONTROL_URL).signal(name, payload, {
    timeoutMs: opts.timeoutMs,
  });
}

/** Blocks inside a guest on `http://falsim/barrier/<name>` until host release. */
export async function barrier<T = unknown>(
  name: string,
  payload?: unknown,
  opts: ControlCallOptions = {},
): Promise<T> {
  return new GuestClient(opts.baseUrl ?? DEFAULT_CONTROL_URL).barrier<T>(name, payload, {
    timeoutMs: opts.timeoutMs,
  });
}

export interface GuestLinkOptions {
  latencyMs?: number;
  latencyUs?: number;
  latencyNs?: number;
  jitterMs?: number;
  jitterUs?: number;
  jitterNs?: number;
  dropPpm?: number;
  duplicatePpm?: number;
  bidirectional?: boolean;
}

export interface GuestDurationOptions {
  durationMs?: number;
  durationUs?: number;
  durationNs?: number;
}

export interface GuestStepClockOptions {
  deltaMs?: number;
  deltaUs?: number;
  deltaNs?: number;
}

export interface GuestDiskFaultsOptions {
  readErrorPpm?: number;
  writeErrorPpm?: number;
  flushErrorPpm?: number;
  corruptReadPpm?: number;
  corruptWritePpm?: number;
  readLatencyUs?: number;
  writeLatencyUs?: number;
  tornWritePpm?: number;
  dropUnflushedOnCrash?: boolean;
  [key: string]: unknown;
}

export interface GuestForkOptions {
  /** Optional human-readable label for this fork snapshot. */
  name?: string;
  /** Optional concurrency cap for child CoW workers on the host. */
  maxWorkers?: number;
  /** Request timeout in milliseconds (default: `null`, no timeout). */
  timeoutMs?: number | null;
  /**
   * Marks this single-branch fork as an intermediate setup stage along the
   * linear cache spine (never overridden by host `branchesOverride`).
   */
  stage?: boolean;
}

export interface GuestForkResult<T = unknown> {
  ok: true;
  index: number;
  total: number;
  branch: T;
  depth: number;
}

export interface GuestLogsResult {
  ok: true;
  node: string;
  lines: string[];
  next: number;
}

function normalizeDurationBody(opts: GuestDurationOptions | number): Record<string, number> {
  if (typeof opts === "number") {
    return { duration_ms: Math.trunc(opts) };
  }
  const out: Record<string, number> = {};
  if (opts.durationMs !== undefined) out.duration_ms = Math.trunc(opts.durationMs);
  if (opts.durationUs !== undefined) out.duration_us = Math.trunc(opts.durationUs);
  if (opts.durationNs !== undefined) out.duration_ns = Math.trunc(opts.durationNs);
  return out;
}

function normalizeDiskFaultsBody(faults: GuestDiskFaultsOptions): Record<string, unknown> {
  const out: Record<string, unknown> = { ...faults };
  const rename: Array<[string, string]> = [
    ["readErrorPpm", "read_error_ppm"],
    ["writeErrorPpm", "write_error_ppm"],
    ["flushErrorPpm", "flush_error_ppm"],
    ["corruptReadPpm", "corrupt_read_ppm"],
    ["corruptWritePpm", "corrupt_write_ppm"],
    ["readLatencyUs", "read_latency_us"],
    ["writeLatencyUs", "write_latency_us"],
    ["tornWritePpm", "torn_write_ppm"],
    ["dropUnflushedOnCrash", "drop_unflushed_on_crash"],
  ];
  for (const [camel, snake] of rename) {
    if (camel in out) {
      if (!(snake in out)) {
        out[snake] = out[camel];
      }
      delete out[camel];
    }
  }
  return out;
}

/** Network fault-injection sub-client on `GuestSimClient`. */
export class GuestNetworkControl {
  private readonly sim: GuestSimClient;

  constructor(sim: GuestSimClient) {
    this.sim = sim;
  }

  /** Partitions node group `a` from `b` (or from all other nodes when `b` is omitted). */
  async partition(
    a: readonly string[] | string,
    b?: readonly string[] | string,
    opts: { symmetric?: boolean } = {},
  ): Promise<{ ok: true; blocked_links: number }> {
    const body: Record<string, unknown> = {
      a: Array.isArray(a) ? [...a] : [a],
      symmetric: opts.symmetric ?? true,
    };
    if (b !== undefined) {
      body.b = Array.isArray(b) ? [...b] : [b];
    }
    return this.sim.call<{ ok: true; blocked_links: number }>("partition", body);
  }

  /** Heals partitions (all links when called with no arguments). */
  async heal(
    a?: readonly string[] | string,
    b?: readonly string[] | string,
  ): Promise<{ ok: true }> {
    const body: Record<string, unknown> = {};
    if (a !== undefined) body.a = Array.isArray(a) ? [...a] : [a];
    if (b !== undefined) body.b = Array.isArray(b) ? [...b] : [b];
    return this.sim.call<{ ok: true }>("heal", body);
  }

  /** Isolates every node in the given availability `zone` from all other zones. */
  async partitionZone(
    zone: string,
    opts: { symmetric?: boolean } = {},
  ): Promise<{
    ok: true;
    zone: string;
    isolated: string[];
    peers: string[];
    blocked_links: number;
  }> {
    return this.sim.call("partition-zone", {
      zone,
      symmetric: opts.symmetric ?? true,
    });
  }

  /** Configures per-link latency, jitter, packet drop, and duplication. */
  async setLink(from: string, to: string, opts: GuestLinkOptions = {}): Promise<{ ok: true }> {
    const body: Record<string, unknown> = {
      from,
      to,
      bidirectional: opts.bidirectional ?? true,
    };
    if (opts.latencyMs !== undefined) body.latency_ms = Math.trunc(opts.latencyMs);
    if (opts.latencyUs !== undefined) body.latency_us = Math.trunc(opts.latencyUs);
    if (opts.latencyNs !== undefined) body.latency_ns = Math.trunc(opts.latencyNs);
    if (opts.jitterMs !== undefined) body.jitter_ms = Math.trunc(opts.jitterMs);
    if (opts.jitterUs !== undefined) body.jitter_us = Math.trunc(opts.jitterUs);
    if (opts.jitterNs !== undefined) body.jitter_ns = Math.trunc(opts.jitterNs);
    if (opts.dropPpm !== undefined) body.drop_ppm = Math.trunc(opts.dropPpm);
    if (opts.duplicatePpm !== undefined) body.duplicate_ppm = Math.trunc(opts.duplicatePpm);
    return this.sim.call<{ ok: true }>("set-link", body);
  }

  /** Clogs (silently drops packets on) a directed or bidirectional link for a duration. */
  async clogLink(
    from: string,
    to: string,
    duration: GuestDurationOptions | number,
    opts: { bidirectional?: boolean } = {},
  ): Promise<{ ok: true; until_ns: number }> {
    return this.sim.call("clog-link", {
      from,
      to,
      ...normalizeDurationBody(duration),
      bidirectional: opts.bidirectional ?? false,
    });
  }

  /** Removes a link clog immediately. */
  async unclogLink(
    from: string,
    to: string,
    opts: { bidirectional?: boolean } = {},
  ): Promise<{ ok: true }> {
    return this.sim.call("unclog-link", {
      from,
      to,
      bidirectional: opts.bidirectional ?? false,
    });
  }

  /** Clogs all traffic entering/leaving `node` for a duration. */
  async clogNode(
    node: string,
    duration: GuestDurationOptions | number,
    opts: { mode?: "all" | "send" | "recv" } = {},
  ): Promise<{ ok: true; until_ns: number }> {
    return this.sim.call("clog-node", {
      node,
      ...normalizeDurationBody(duration),
      mode: opts.mode ?? "all",
    });
  }

  /** Clears all clogs (or all clogs affecting `node` when specified). */
  async unclog(node?: string): Promise<{ ok: true }> {
    return this.sim.call("unclog", node ? { node } : {});
  }
}

/** Node-scoped helper returned by `sim.node(name)`. */
export class GuestNodeControl {
  public readonly name: string;
  private readonly sim: GuestSimClient;

  constructor(sim: GuestSimClient, name: string) {
    this.sim = sim;
    this.name = name;
  }

  crash(): Promise<{ ok: true; node: string; boot_count: number }> {
    return this.sim.crash(this.name);
  }

  restart(): Promise<{ ok: true; node: string; boot_count: number }> {
    return this.sim.restart(this.name);
  }

  replace(): Promise<{ ok: true; node: string; boot_count: number; incarnation: number }> {
    return this.sim.replace(this.name);
  }

  pause(): Promise<{ ok: true; node: string }> {
    return this.sim.pause(this.name);
  }

  resume(): Promise<{ ok: true; node: string }> {
    return this.sim.resume(this.name);
  }

  stepClock(
    delta: GuestStepClockOptions | number,
  ): Promise<{ ok: true; node: string; delta_ns: number }> {
    return this.sim.stepClock(this.name, delta);
  }

  setClockDrift(driftPpm: number): Promise<{ ok: true; node: string; drift_ppm: number }> {
    return this.sim.setClockDrift(this.name, driftPpm);
  }

  setDiskFaults(faults: GuestDiskFaultsOptions): Promise<{ ok: true; node: string }> {
    return this.sim.setDiskFaults(this.name, faults);
  }

  sendInput(data: string): Promise<{ ok: true; node: string }> {
    return this.sim.sendInput(this.name, data);
  }

  hid(
    events: readonly Record<string, unknown>[],
  ): Promise<{ ok: true; node: string; count: number }> {
    return this.sim.hid(this.name, events);
  }

  logs(opts: { stream?: string; since?: number; limit?: number } = {}): Promise<GuestLogsResult> {
    return this.sim.logs(this.name, opts);
  }

  ps(opts: { step?: number; all?: boolean } = {}): Promise<Record<string, unknown>> {
    return this.sim.ps(this.name, opts);
  }

  events(
    opts: { fromStep?: number; toStep?: number; limit?: number } = {},
  ): Promise<Record<string, unknown>> {
    return this.sim.events(this.name, opts);
  }

  diskStats(): Promise<Record<string, unknown>> {
    return this.sim.diskStats(this.name);
  }
}

/**
 * Full privileged in-guest cluster control and whole-cluster `fork()` client
 * backed by `http://falsim/sim/*` and `POST http://falsim/fork`.
 *
 * Only nodes configured with `role = "driver"` may invoke these endpoints;
 * `service` nodes receive HTTP 403 (`GuestError` with `status === 403`).
 */
export class GuestSimClient {
  public readonly baseUrl: string;
  public readonly network: GuestNetworkControl;

  constructor(baseUrl: string = DEFAULT_CONTROL_URL) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.network = new GuestNetworkControl(this);
  }

  /** Low-level JSON call to `POST /sim/<op>`. */
  async call<T = Record<string, unknown>>(
    op: string,
    payload: Record<string, unknown> = {},
    opts: { timeoutMs?: number | null } = {},
  ): Promise<T> {
    const body = Buffer.from(JSON.stringify(payload), "utf8");
    const res = await httpRequest(this.baseUrl, "POST", `/sim/${op}`, {
      body,
      contentType: "application/json",
      timeoutMs: opts.timeoutMs === undefined ? 30_000 : opts.timeoutMs,
    });
    const text = res.body.toString("utf8");
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (res.status < 200 || res.status >= 300) {
      const msg =
        parsed && typeof parsed === "object" && "error" in parsed
          ? String((parsed as { error: unknown }).error)
          : text || `HTTP ${res.status}`;
      throw new GuestError(`POST /sim/${op} failed (${res.status}): ${msg}`, res.status);
    }
    return parsed as T;
  }

  /** Returns a scoped control handle for a specific cluster node. */
  node(name: string): GuestNodeControl {
    return new GuestNodeControl(this, name);
  }

  /** Fetches this node's identity and cluster peer list from `GET /meta`. */
  meta(opts: { timeoutMs?: number | null } = {}): Promise<GuestMeta> {
    return new GuestClient(this.baseUrl).meta(opts);
  }

  /**
   * Whole-cluster Unix-`fork()`-style parallel CoW branching (`POST /fork`).
   *
   * Falsim snapshots the entire cluster frozen mid-request, spawns parallel
   * CoW child clusters across host CPU cores, and resumes each child by
   * returning its assigned `branch` payload. Supports nested forks up to the
   * host-configured depth limit.
   */
  async fork<T>(branches: readonly T[], opts: GuestForkOptions = {}): Promise<GuestForkResult<T>> {
    if (branches.length === 0) {
      throw new GuestError("sim.fork requires at least one branch");
    }
    const reqBody: Record<string, unknown> = { branches: [...branches] };
    if (opts.name !== undefined) reqBody.name = opts.name;
    if (opts.maxWorkers !== undefined) reqBody.max_workers = Math.trunc(opts.maxWorkers);
    if (opts.stage !== undefined) reqBody.stage = Boolean(opts.stage);

    const res = await httpRequest(this.baseUrl, "POST", "/fork", {
      body: Buffer.from(JSON.stringify(reqBody), "utf8"),
      contentType: "application/json",
      timeoutMs: opts.timeoutMs === undefined ? null : opts.timeoutMs,
    });
    const text = res.body.toString("utf8");
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (res.status < 200 || res.status >= 300) {
      const msg =
        parsed && typeof parsed === "object" && "error" in parsed
          ? String((parsed as { error: unknown }).error)
          : text || `HTTP ${res.status}`;
      throw new GuestError(`POST /fork failed (${res.status}): ${msg}`, res.status);
    }
    return parsed as GuestForkResult<T>;
  }

  crash(node: string): Promise<{ ok: true; node: string; boot_count: number }> {
    return this.call("crash", { node });
  }

  restart(node: string): Promise<{ ok: true; node: string; boot_count: number }> {
    return this.call("restart", { node });
  }

  replace(
    node: string,
  ): Promise<{ ok: true; node: string; boot_count: number; incarnation: number }> {
    return this.call("replace", { node });
  }

  pause(node: string): Promise<{ ok: true; node: string }> {
    return this.call("pause", { node });
  }

  resume(node: string): Promise<{ ok: true; node: string }> {
    return this.call("resume", { node });
  }

  stepClock(
    node: string,
    delta: GuestStepClockOptions | number,
  ): Promise<{ ok: true; node: string; delta_ns: number }> {
    const body: Record<string, unknown> = { node };
    if (typeof delta === "number") {
      body.delta_ms = Math.trunc(delta);
    } else {
      if (delta.deltaMs !== undefined) body.delta_ms = Math.trunc(delta.deltaMs);
      if (delta.deltaUs !== undefined) body.delta_us = Math.trunc(delta.deltaUs);
      if (delta.deltaNs !== undefined) body.delta_ns = Math.trunc(delta.deltaNs);
    }
    return this.call("step-clock", body);
  }

  setClockDrift(
    node: string,
    driftPpm: number,
  ): Promise<{ ok: true; node: string; drift_ppm: number }> {
    return this.call("set-clock-drift", { node, drift_ppm: Math.trunc(driftPpm) });
  }

  setDiskFaults(node: string, faults: GuestDiskFaultsOptions): Promise<{ ok: true; node: string }> {
    return this.call("set-disk-faults", { node, faults: normalizeDiskFaultsBody(faults) });
  }

  sendInput(node: string, data: string): Promise<{ ok: true; node: string }> {
    return this.call("send-input", { node, data });
  }

  hid(
    node: string,
    events: readonly Record<string, unknown>[],
  ): Promise<{ ok: true; node: string; count: number }> {
    return this.call("hid", { node, events: [...events] });
  }

  setNemesis(enabled: boolean): Promise<{ ok: true; nemesis_enabled: boolean }> {
    return this.call("set-nemesis", { enabled });
  }

  setBuggify(enabled: boolean): Promise<{ ok: true; buggify_enabled: boolean }> {
    return this.call("set-buggify", { enabled });
  }

  status(): Promise<Record<string, unknown>> {
    return this.call("status", {});
  }

  coverage(node?: string): Promise<Record<string, unknown>> {
    return this.call("coverage", node ? { node } : {});
  }

  probes(): Promise<{ ok: true; probes: Record<string, unknown> }> {
    return this.call("probes", {});
  }

  buggifySites(): Promise<{ ok: true; sites: Record<string, unknown> }> {
    return this.call("buggify-sites", {});
  }

  netEvents(
    opts: { since?: number; limit?: number } = {},
  ): Promise<{ ok: true; events: unknown[]; next: number }> {
    const body: Record<string, unknown> = {};
    if (opts.since !== undefined) body.since = Math.trunc(opts.since);
    if (opts.limit !== undefined) body.limit = Math.trunc(opts.limit);
    return this.call("net-events", body);
  }

  logs(
    node: string,
    opts: { stream?: string; since?: number; limit?: number } = {},
  ): Promise<GuestLogsResult> {
    const body: Record<string, unknown> = { node };
    if (opts.stream !== undefined) body.stream = opts.stream;
    if (opts.since !== undefined) body.since = Math.trunc(opts.since);
    if (opts.limit !== undefined) body.limit = Math.trunc(opts.limit);
    return this.call("logs", body);
  }

  ps(node: string, opts: { step?: number; all?: boolean } = {}): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { node };
    if (opts.step !== undefined) body.step = Math.trunc(opts.step);
    if (opts.all !== undefined) body.all = opts.all;
    return this.call("ps", body);
  }

  events(
    node: string,
    opts: { fromStep?: number; toStep?: number; limit?: number } = {},
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { node };
    if (opts.fromStep !== undefined) body.from_step = Math.trunc(opts.fromStep);
    if (opts.toStep !== undefined) body.to_step = Math.trunc(opts.toStep);
    if (opts.limit !== undefined) body.limit = Math.trunc(opts.limit);
    return this.call("events", body);
  }

  diskStats(node: string): Promise<Record<string, unknown>> {
    return this.call("disk-stats", { node });
  }

  signals(sinceSeq?: number): Promise<{ ok: true; signals: unknown[] }> {
    return this.call("signals", sinceSeq !== undefined ? { since_seq: Math.trunc(sinceSeq) } : {});
  }

  /** Releases peers parked at `http://falsim/barrier/<name>` from a driver node. */
  release(
    name: string,
    opts: { node?: string; body?: unknown; status?: number } = {},
  ): Promise<{ ok: true; released: number }> {
    const req: Record<string, unknown> = { name };
    if (opts.node !== undefined) req.node = opts.node;
    if (opts.body !== undefined) req.body = opts.body;
    if (opts.status !== undefined) req.status = Math.trunc(opts.status);
    return this.call("release", req);
  }

  /** Attaches a structured JSON report (e.g. Playwright results) to this branch's ForkBranchResult. */
  report(data: unknown): Promise<{ ok: true }> {
    return this.call("report", { data });
  }
}

/** Default in-guest cluster control & whole-cluster `fork()` client (`http://falsim`). */
export const sim = new GuestSimClient(DEFAULT_CONTROL_URL);
