/**
 * Guest-side HTTP/1.1 control-plane client for `http://falsim` (10.0.0.254),
 * imported from inside a cluster VM.
 *
 * Uses only Node.js built-ins (`node:net`, `node:url`) with zero third-party
 * dependencies.
 */

import { createHash } from "node:crypto";
import net from "node:net";
import { isDeepStrictEqual } from "node:util";
import { setTimeout as sleep } from "node:timers/promises";
import { deserialize, serialize } from "node:v8";

export const DEFAULT_CONTROL_URL = "http://falsim";

/** Error raised by guest control-plane operations (`meta`, `signal`, `sim`). */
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

export interface AuditVariant<O> {
  name: string;
  operations: readonly O[];
  timeoutMs?: number;
}
export interface AuditObservation<T> {
  evidence: string;
  value: T;
}

export type ResponseAction = "deliver" | "suppress" | { delay_ms: number };
export type ResponseContext = Record<string, string | boolean | number>;
export interface ResponseStatus {
  hit: { boot: number; seq: number; at_ns: number; context: ResponseContext } | null;
  decision: ResponseAction | null;
}

function checkResponseContext(context: ResponseContext) {
  for (const value of Object.values(context)) {
    if (typeof value === "string" || typeof value === "boolean") continue;
    if (!Number.isSafeInteger(value) || value < 0)
      throw new GuestError(
        "expected an unsigned integer, boolean or string, use a string for a large ID",
      );
  }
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

function tryDecodeChunkedIncremental(
  raw: Buffer,
): { complete: false } | { complete: true; body: Buffer; consumed: number } {
  const parts: Buffer[] = [];
  let offset = 0;
  while (offset < raw.length) {
    const lineEnd = raw.indexOf("\r\n", offset);
    if (lineEnd < 0) return { complete: false };
    const sizeHex = raw.subarray(offset, lineEnd).toString("latin1").split(";", 1)[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeHex)) {
      throw new GuestError(`invalid chunk size in HTTP response: ${JSON.stringify(sizeHex)}`);
    }
    const size = Number.parseInt(sizeHex, 16);
    if (!Number.isSafeInteger(size) || size < 0) {
      throw new GuestError(`invalid chunk size in HTTP response: ${JSON.stringify(sizeHex)}`);
    }
    offset = lineEnd + 2;
    if (size === 0) {
      while (true) {
        const trailerEnd = raw.indexOf("\r\n", offset);
        if (trailerEnd < 0) return { complete: false };
        if (trailerEnd === offset) {
          return { complete: true, body: Buffer.concat(parts), consumed: trailerEnd + 2 };
        }
        offset = trailerEnd + 2;
      }
    }
    if (raw.length - offset < size + 2) return { complete: false };
    if (raw.subarray(offset + size, offset + size + 2).toString("latin1") !== "\r\n") {
      throw new GuestError("truncated chunk body in HTTP response");
    }
    parts.push(raw.subarray(offset, offset + size));
    offset += size + 2;
  }
  return { complete: false };
}

function decodeChunkedBody(raw: Buffer): Buffer {
  const parts: Buffer[] = [];
  let offset = 0;
  let sawEnd = false;
  while (offset < raw.length) {
    const lineEnd = raw.indexOf("\r\n", offset);
    if (lineEnd < 0) {
      throw new GuestError("truncated chunk header in HTTP response");
    }
    const sizeHex = raw.subarray(offset, lineEnd).toString("latin1").split(";", 1)[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeHex)) {
      throw new GuestError(`invalid chunk size in HTTP response: ${JSON.stringify(sizeHex)}`);
    }
    const size = Number.parseInt(sizeHex, 16);
    if (!Number.isSafeInteger(size) || size < 0) {
      throw new GuestError(`invalid chunk size in HTTP response: ${JSON.stringify(sizeHex)}`);
    }
    offset = lineEnd + 2;
    if (size === 0) {
      while (true) {
        const trailerEnd = raw.indexOf("\r\n", offset);
        if (trailerEnd < 0) {
          throw new GuestError("truncated final chunk trailer in HTTP response");
        }
        if (trailerEnd === offset) {
          sawEnd = true;
          break;
        }
        offset = trailerEnd + 2;
      }
      break;
    }
    if (
      size > raw.length - offset - 2 ||
      raw.subarray(offset + size, offset + size + 2).toString("latin1") !== "\r\n"
    ) {
      throw new GuestError("truncated chunk body in HTTP response");
    }
    parts.push(raw.subarray(offset, offset + size));
    offset += size + 2; // skip trailing \r\n
  }
  if (!sawEnd) {
    throw new GuestError("unterminated chunked HTTP response body");
  }
  return Buffer.concat(parts);
}

const MAX_GUEST_PID = 2_147_483_647;

function validateGuestPid(pid: number | undefined): number | undefined {
  if (pid === undefined) return undefined;
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid < 1 || pid > MAX_GUEST_PID) {
    throw new GuestError(
      `pid must be an integer between 1 and ${MAX_GUEST_PID}, got ${String(pid)}`,
    );
  }
  return pid;
}

interface RawHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

interface PooledSocket {
  socket: net.Socket;
  cleanup: () => void;
}

const httpPool = new Map<string, PooledSocket[]>();

function takePooledSocket(poolKey: string): net.Socket | undefined {
  const bucket = httpPool.get(poolKey);
  while (bucket && bucket.length > 0) {
    const entry = bucket.pop()!;
    entry.cleanup();
    if (!entry.socket.destroyed && entry.socket.readable && entry.socket.writable) {
      entry.socket.ref();
      return entry.socket;
    }
    entry.socket.destroy();
  }
  return undefined;
}

function parkPooledSocket(poolKey: string, socket: net.Socket): void {
  let list = httpPool.get(poolKey);
  if (!list) {
    list = [];
    httpPool.set(poolKey, list);
  }
  if (list.length >= 8) {
    socket.destroy();
    return;
  }
  const onIdleClose = () => {
    entry.cleanup();
    const cur = httpPool.get(poolKey);
    if (cur) {
      const idx = cur.indexOf(entry);
      if (idx >= 0) cur.splice(idx, 1);
    }
    socket.destroy();
  };
  const entry: PooledSocket = {
    socket,
    cleanup: () => {
      socket.off("error", onIdleClose);
      socket.off("end", onIdleClose);
      socket.off("close", onIdleClose);
    },
  };
  socket.on("error", onIdleClose);
  socket.on("end", onIdleClose);
  socket.on("close", onIdleClose);
  socket.unref();
  list.push(entry);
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
  if (parsed.protocol !== "http:") {
    throw new GuestError("Guest control requires HTTP. Use http://falsim");
  }
  const host = parsed.hostname || "falsim";
  const port = parsed.port ? Number(parsed.port) : 80;
  const prefix = parsed.pathname.replace(/\/+$/, "");
  const target = `${prefix}${reqPath}`;
  const body = opts.body ?? Buffer.alloc(0);
  const contentType = opts.contentType ?? "text/plain; charset=utf-8";
  const timeoutMs = opts.timeoutMs === undefined ? 30_000 : opts.timeoutMs;
  const poolKey = `${host}:${port}`;

  return new Promise<RawHttpResponse>((resolve, reject) => {
    let socket = takePooledSocket(poolKey);
    const reused = socket !== undefined;
    if (!socket) {
      socket = net.createConnection({ host, port });
      socket.setNoDelay(true);
    }

    let acc: Buffer = Buffer.alloc(0);
    let parsedHeader: {
      status: number;
      headers: Record<string, string>;
      bodyOffset: number;
      contentLength: number | null;
      chunked: boolean;
      keepAlive: boolean;
    } | null = null;
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const detach = () => {
      socket!.off("connect", onConnect);
      socket!.off("data", onData);
      socket!.off("error", onError);
      socket!.off("end", onEnd);
    };

    const finish = (err: Error | null, res?: RawHttpResponse, keepSocket = false) => {
      if (settled) return;
      settled = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      detach();
      if (!err && keepSocket && !socket!.destroyed && socket!.readable && socket!.writable) {
        parkPooledSocket(poolKey, socket!);
      } else {
        socket!.destroy();
      }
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

    const sendRequest = () => {
      const headers = [`${method} ${target} HTTP/1.1`, `Host: ${host}`, "Connection: keep-alive"];
      if (body.length > 0) {
        headers.push(`Content-Type: ${contentType}`);
        headers.push(`Content-Length: ${body.length}`);
      }
      const headBuf = Buffer.from(`${headers.join("\r\n")}\r\n\r\n`, "latin1");
      socket!.write(headBuf);
      if (body.length > 0) {
        socket!.write(body);
      }
    };

    const tryParseHeader = () => {
      if (parsedHeader !== null) return true;
      const sep = acc.indexOf("\r\n\r\n");
      if (sep < 0) return false;
      const head = acc.subarray(0, sep).toString("latin1");
      const lines = head.split("\r\n");
      const statusParts = lines[0].split(" ");
      if (statusParts.length < 2) {
        finish(new GuestError(`invalid HTTP status line: ${lines[0]}`));
        return false;
      }
      const status = Number.parseInt(statusParts[1], 10);
      if (!Number.isFinite(status)) {
        finish(new GuestError(`invalid HTTP status code: ${lines[0]}`));
        return false;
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
      const te = (respHeaders["transfer-encoding"] ?? "").trim().toLowerCase();
      if (te.length > 0 && te !== "chunked") {
        finish(
          new GuestError(
            `unsupported Transfer-Encoding ${JSON.stringify(te)} from ${baseUrl}${reqPath}`,
          ),
        );
        return false;
      }
      let contentLength: number | null = null;
      if (te.length === 0 && "content-length" in respHeaders) {
        const expected = Number.parseInt(respHeaders["content-length"], 10);
        if (
          !Number.isFinite(expected) ||
          expected < 0 ||
          String(expected) !== respHeaders["content-length"].trim()
        ) {
          finish(
            new GuestError(
              `invalid Content-Length ${JSON.stringify(respHeaders["content-length"])} from ${baseUrl}${reqPath}`,
            ),
          );
          return false;
        }
        contentLength = expected;
      }
      const connTokens = (respHeaders.connection ?? "")
        .split(",")
        .map((t) => t.trim().toLowerCase());
      parsedHeader = {
        status,
        headers: respHeaders,
        bodyOffset: sep + 4,
        contentLength,
        chunked: te === "chunked",
        keepAlive: connTokens.includes("keep-alive"),
      };
      return true;
    };

    const onConnect = () => {
      sendRequest();
    };

    const onData = (chunk: Buffer) => {
      acc = acc.length === 0 ? chunk : Buffer.concat([acc, chunk]);
      if (!tryParseHeader() || parsedHeader === null) return;
      if (parsedHeader.chunked) {
        const rawBody = acc.subarray(parsedHeader.bodyOffset);
        try {
          const decoded = tryDecodeChunkedIncremental(rawBody);
          if (decoded.complete) {
            const keep = parsedHeader.keepAlive && decoded.consumed === rawBody.length;
            finish(
              null,
              { status: parsedHeader.status, headers: parsedHeader.headers, body: decoded.body },
              keep,
            );
          }
        } catch (err) {
          finish(err instanceof Error ? err : new GuestError(String(err)));
        }
        return;
      }
      if (parsedHeader.contentLength !== null) {
        const have = acc.length - parsedHeader.bodyOffset;
        if (have >= parsedHeader.contentLength) {
          const respBody = acc.subarray(
            parsedHeader.bodyOffset,
            parsedHeader.bodyOffset + parsedHeader.contentLength,
          );
          const keep = parsedHeader.keepAlive && have === parsedHeader.contentLength;
          finish(
            null,
            { status: parsedHeader.status, headers: parsedHeader.headers, body: respBody },
            keep,
          );
        }
      }
    };

    const onError = (err: Error) => {
      finish(new GuestError(`HTTP request to ${baseUrl}${reqPath} failed: ${err.message}`));
    };

    const onEnd = () => {
      if (!tryParseHeader()) {
        if (!settled) {
          finish(new GuestError(`malformed HTTP response from ${baseUrl}${reqPath}`));
        }
        return;
      }
      const hdr = parsedHeader!;
      const respBody = acc.subarray(hdr.bodyOffset);
      let decodedBody: Buffer;
      if (hdr.chunked) {
        try {
          decodedBody = decodeChunkedBody(respBody);
        } catch (err) {
          finish(err instanceof Error ? err : new GuestError(String(err)));
          return;
        }
      } else if (hdr.contentLength !== null) {
        if (respBody.length !== hdr.contentLength) {
          finish(
            new GuestError(
              `incomplete HTTP response body from ${baseUrl}${reqPath}: expected ${hdr.contentLength} bytes, got ${respBody.length}`,
            ),
          );
          return;
        }
        decodedBody = respBody;
      } else {
        decodedBody = respBody;
      }
      finish(null, { status: hdr.status, headers: hdr.headers, body: decodedBody }, false);
    };

    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("end", onEnd);
    if (reused) {
      sendRequest();
    } else {
      socket.on("connect", onConnect);
    }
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

  async waitRecovery(timeoutMs = 30000): Promise<number> {
    const deadline = performance.now() + timeoutMs;
    while (performance.now() < deadline) {
      const res = await httpRequest(this.baseUrl, "GET", "/recovery", {
        timeoutMs: Math.max(1, deadline - performance.now()),
      });
      if (res.status !== 200) throw new GuestError("Configure a recover fault", res.status);
      const state = JSON.parse(res.body.toString("utf8")) as {
        ready: boolean;
        at_ns: number;
        now_ns: number;
      };
      if (state.ready) return state.at_ns;
      await sleep(Math.min(50, (state.at_ns - state.now_ns) / 1e6));
    }
    throw new GuestError("Recovery deadline exceeded");
  }

  async invoke(
    key: string,
    op: "read" | "write" | "delete",
    value?: string,
    deadlineMs?: number,
  ): Promise<number> {
    const event = await this.signal("falsim.invoke", { key, op, value, deadline_ms: deadlineMs });
    if (!Number.isSafeInteger(event.seq)) throw new GuestError("Invalid operation id");
    return Number(event.seq);
  }

  async complete(
    id: number,
    status: "ok" | "rejected" | "unknown",
    value?: string | null,
  ): Promise<void> {
    await this.signal("falsim.return", { id, status, value });
  }

  async owner(key: string, owner: string, epoch: number): Promise<void> {
    if (!Number.isSafeInteger(epoch)) throw new GuestError("Invalid ownership epoch");
    await this.signal("falsim.owner", { key, owner, epoch });
  }

  async observe(key: string, value: string | null): Promise<void> {
    await this.signal("falsim.observe", { key, value });
  }

  async verified(): Promise<void> {
    await this.signal("falsim.verified");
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

export interface GuestFeedOptions {
  /** Return events after this sequence number (default: `0`). */
  sinceSeq?: number;
  /** Park until an event arrives or cluster time reaches this many nanoseconds. */
  waitUntilNs?: number;
  /** Page size. */
  maxEvents?: number;
}

export interface GuestFeedEvent {
  seq: number;
  cluster_ns: number;
  node?: string;
  step?: number;
  kind: string;
  payload: Record<string, unknown>;
}

export interface GuestFeedBatch {
  ok: true;
  cluster_ns: number;
  next_seq: number;
  latest_seq: number;
  woke_reason: "events" | "deadline" | "gap";
  /** Present when the host no longer has the next event. */
  gap?: { expected_seq: number; first_available_seq: number };
  events: GuestFeedEvent[];
}

export interface GuestLtlReport extends Record<string, unknown> {
  action:
    | "register"
    | "obligation_open"
    | "obligation_close"
    | "violation"
    | "ack"
    | "verdicts"
    | "finish";
  /** For `register`: names the registration, so a retry returns the same id. */
  registration?: string;
  /** For `ack`: last feed event whose reports were all sent. */
  seq?: number;
  /** Id returned by `register`. Required for every other action. */
  monitor?: number;
}

export interface GuestForkOptions {
  /** Optional human-readable label for this fork snapshot. */
  name?: string;
  /** Optional concurrency cap for child CoW workers on the host. */
  maxWorkers?: number;
  /** Request timeout in milliseconds (default: `null`, no timeout). */
  timeoutMs?: number | null;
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

  stallDisk(
    duration: GuestDurationOptions | number,
  ): Promise<{ ok: true; node: string; until_ns: number }> {
    return this.sim.stallDisk(this.name, duration);
  }

  unstallDisk(): Promise<{ ok: true; node: string }> {
    return this.sim.unstallDisk(this.name);
  }

  setDiskError(
    ioErrorPpm: number,
    duration?: GuestDurationOptions | number,
  ): Promise<{ ok: true; node: string; io_error_ppm: number; until_ns: number }> {
    return this.sim.setDiskError(this.name, ioErrorPpm, duration);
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

  cat(filePath: string, opts: { pid?: number } = {}): Promise<Buffer> {
    return this.sim.cat(this.name, filePath, opts);
  }

  files(
    dirPath: string,
    opts: { pid?: number } = {},
  ): Promise<{
    ok: true;
    node: string;
    path: string;
    found: boolean;
    entries: Array<Record<string, unknown>>;
    error: string | null;
  }> {
    return this.sim.files(this.name, dirPath, opts);
  }
}

/**
 * Any node can control the cluster and fork it through `http://falsim`.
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

  /** Run each program from the same guided checkpoint, in input order. */
  async auditMap<O, T>(
    observation: string,
    variants: readonly AuditVariant<O>[],
    callback: (
      name: string,
      operations: readonly O[],
    ) => Promise<AuditObservation<T>> | AuditObservation<T>,
  ): Promise<AuditObservation<T>[]> {
    if (!variants.length || variants.length > 8)
      throw new GuestError("expected 1 to 8 audit variants");
    const programs = variants.map(({ name, operations, timeoutMs }) => ({
      name,
      operations,
      timeout_ms: timeoutMs ?? 5000,
    }));
    const reply = await this.call<
      { results: AuditObservation<T>[] } | { index: number; operations: O[] }
    >("audit", { observation, variants: programs }, { timeoutMs: null });
    if ("results" in reply) {
      if (!Array.isArray(reply.results) || reply.results.length !== programs.length)
        throw new GuestError("incomplete audit results");
      return reply.results;
    }
    const program = programs[reply.index];
    if (!Number.isInteger(reply.index) || !program) throw new GuestError("invalid audit index");
    let result: Record<string, unknown>;
    try {
      const { evidence, value } = await callback(program.name, reply.operations);
      result = { evidence, value };
      if (Buffer.byteLength(JSON.stringify(result)) > 8192)
        throw new GuestError("oversized audit result");
    } catch (err) {
      const message = String(err);
      const chars = Array.from(message);
      const error =
        chars.length <= 256
          ? message
          : chars.slice(0, 180).join("") +
            " [sha256:" +
            createHash("sha256").update(message).digest("hex") +
            "]";
      result = { error };
    }
    await this.call("audit-return", result, { timeoutMs: null });
    throw new GuestError("audit child resumed after returning");
  }

  /** Run one destructive check and resume at the original checkpoint. */
  async audit<T>(
    name: string,
    callback: () => Promise<AuditObservation<T>> | AuditObservation<T>,
  ): Promise<AuditObservation<T>> {
    const results = await this.auditMap(name, [{ name, operations: [] }], callback);
    return results[0]!;
  }

  /** Hold one matching service reply in a guided branch. */
  async armResponse(node: string, site: string, filter: ResponseContext): Promise<number> {
    checkResponseContext(filter);
    const { id } = await this.call<{ id: number }>("intervention", {
      action: "arm",
      node,
      site,
      filter,
    });
    if (!Number.isInteger(id) || id < 0) throw new GuestError("invalid response arm");
    return id;
  }

  /** Both hit and decision are initially null. */
  async pollResponse(id: number): Promise<ResponseStatus> {
    const reply = await this.call<ResponseStatus>("intervention", { action: "poll", id });
    if (reply.hit) checkResponseContext(reply.hit.context);
    return reply;
  }

  async resolveResponse(id: number, decision: ResponseAction): Promise<void> {
    await this.call("intervention", { action: "resolve", id, decision });
  }

  /** After committing the operation, send its reply only if this returns true. */
  async responsePoint(site: string, context: ResponseContext): Promise<boolean> {
    checkResponseContext(context);
    const { decision } = await this.call<{ decision: ResponseAction }>(
      "intervention",
      { action: "point", site, context },
      { timeoutMs: null },
    );
    if (decision === "deliver" || decision === "suppress") return decision === "deliver";
    if (!Number.isInteger(decision?.delay_ms) || decision.delay_ms < 1 || decision.delay_ms > 60000)
      throw new GuestError("invalid response decision");
    await sleep(decision.delay_ms);
    return true;
  }

  /** Run each value from the same live checkpoint in guided exploration. */
  async exploreAlternatives<T>(values: readonly T[]): Promise<T> {
    const choices = [...values];
    if (choices.length < 1 || choices.length > 256)
      throw new GuestError("expected 1 to 256 alternatives");
    const { index } = await this.call<{ index: number }>("explore-alternatives", { choices });
    if (!Number.isInteger(index) || index < 0 || index >= choices.length)
      throw new GuestError("invalid alternative index");
    return choices[index]!;
  }

  /** Returns a scoped control handle for a specific cluster node. */
  node(name: string): GuestNodeControl {
    return new GuestNodeControl(this, name);
  }

  /** Fetches this node's identity and cluster peer list from `GET /meta`. */
  meta(opts: { timeoutMs?: number | null } = {}): Promise<GuestMeta> {
    return new GuestClient(this.baseUrl).meta(opts);
  }

  private pending?: {
    calls: Array<() => Promise<unknown>>;
    results: Promise<Array<{ result?: string; error?: string }>>;
  };

  /** Compare variants of one snapshot. The caller's cluster stays untouched. */
  async compareRecovery<T>(
    observe: () => Promise<T>,
    variants: Record<string, () => Promise<unknown>>,
    equivalent: (baseline: T, actual: T) => boolean = isDeepStrictEqual,
  ): Promise<T> {
    const entries = Object.entries(variants);
    if (!entries.length) throw new GuestError("Supply at least one recovery variant");
    const baseline = this.fork(observe);
    const results = entries.map(([, action]) =>
      this.fork(async () => {
        await action();
        return observe();
      }),
    );
    const [expected, ...actual] = await Promise.all([baseline, ...results]);
    for (const [i, result] of actual.entries()) {
      if (!equivalent(expected, result))
        throw new GuestError(`Recovery variant ${entries[i][0]} differs from baseline`);
    }
    return expected;
  }

  /** Run a callback in a disposable cluster copy, or branch into named leaves. */
  fork<T>(fn: () => Promise<T>): Promise<T>;
  fork<T>(branches: readonly T[], opts?: GuestForkOptions): Promise<GuestForkResult<T>>;
  async fork<T>(
    branches: readonly T[] | (() => Promise<T>),
    opts: GuestForkOptions = {},
  ): Promise<T | GuestForkResult<T>> {
    if (typeof branches === "function") {
      // Calls submitted together share one snapshot. The callbacks themselves
      // stay in guest memory, including their lexical environments.
      if (!this.pending) {
        const calls: Array<() => Promise<unknown>> = [];
        this.pending = {
          calls,
          results: Promise.resolve().then(() => {
            this.pending = undefined;
            return this.runCallbacks(calls);
          }),
        };
      }
      const batch = this.pending;
      const index = batch.calls.push(branches) - 1;
      const item = (await batch.results)[index];
      if (!item?.result) throw new GuestError(item?.error ?? "missing fork result");
      const [ok, value] = deserialize(Buffer.from(item.result, "base64"));
      if (!ok) throw value;
      return value as T;
    }
    if (branches.length === 0) {
      throw new GuestError("sim.fork requires at least one branch");
    }
    const reqBody: Record<string, unknown> = { branches: [...branches] };
    if (opts.name !== undefined) reqBody.name = opts.name;
    if (opts.maxWorkers !== undefined) reqBody.max_workers = Math.trunc(opts.maxWorkers);

    return this.forkRequest<GuestForkResult<T>>(reqBody, opts.timeoutMs);
  }

  private async runCallbacks(calls: Array<() => Promise<unknown>>) {
    const response = await this.forkRequest<
      { index: number } | { results: Array<{ result?: string; error?: string }> }
    >({ callbacks: calls.length });
    if ("results" in response) return response.results;

    let result: Buffer;
    try {
      result = serialize([true, await calls[response.index]()]);
    } catch (error) {
      try {
        result = serialize([false, error]);
      } catch {
        // V8 cannot clone every Error.cause. Preserve the failing guest's stack.
        const fallback = new Error("fork exception cannot be serialized");
        try {
          fallback.message = error instanceof Error ? error.message : String(error);
          if (error instanceof Error && error.stack) fallback.stack = error.stack;
        } catch {
          // A thrown object can also reject inspection.
        }
        result = serialize([false, fallback]);
      }
    }
    // The switch accepts requests up to 64 KiB including HTTP headers.
    if (result.length > 48_000) {
      result = serialize([false, new RangeError("fork result exceeds 48000 bytes")]);
    }
    await this.forkRequest({ result: result.toString("base64") });
    throw new GuestError("fork child resumed after returning");
  }

  private async forkRequest<T>(
    reqBody: Record<string, unknown>,
    timeoutMs?: number | null,
  ): Promise<T> {
    const res = await httpRequest(this.baseUrl, "POST", "/fork", {
      body: Buffer.from(JSON.stringify(reqBody), "utf8"),
      contentType: "application/json",
      timeoutMs: timeoutMs ?? null,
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
    return parsed as T;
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

  stallDisk(
    node: string,
    duration: GuestDurationOptions | number,
  ): Promise<{ ok: true; node: string; until_ns: number }> {
    const body: Record<string, unknown> = { node };
    if (typeof duration === "number") {
      body.duration_ms = Math.trunc(duration);
    } else {
      if (duration.durationMs !== undefined) body.duration_ms = Math.trunc(duration.durationMs);
      if (duration.durationUs !== undefined) body.duration_us = Math.trunc(duration.durationUs);
      if (duration.durationNs !== undefined) body.duration_ns = Math.trunc(duration.durationNs);
    }
    return this.call("stall-disk", body);
  }

  unstallDisk(node: string): Promise<{ ok: true; node: string }> {
    return this.call("unstall-disk", { node });
  }

  setDiskError(
    node: string,
    ioErrorPpm: number,
    duration?: GuestDurationOptions | number,
  ): Promise<{ ok: true; node: string; io_error_ppm: number; until_ns: number }> {
    const body: Record<string, unknown> = { node, io_error_ppm: Math.trunc(ioErrorPpm) };
    if (typeof duration === "number") {
      body.duration_ms = Math.trunc(duration);
    } else if (duration) {
      if (duration.durationMs !== undefined) body.duration_ms = Math.trunc(duration.durationMs);
      if (duration.durationUs !== undefined) body.duration_us = Math.trunc(duration.durationUs);
      if (duration.durationNs !== undefined) body.duration_ns = Math.trunc(duration.durationNs);
    }
    return this.call("set-disk-error", body);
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

  async cat(node: string, filePath: string, opts: { pid?: number } = {}): Promise<Buffer> {
    const payload: Record<string, unknown> = { node, path: filePath };
    const pid = validateGuestPid(opts.pid);
    if (pid !== undefined) payload.pid = pid;
    const res = await httpRequest(this.baseUrl, "POST", "/sim/cat", {
      body: Buffer.from(JSON.stringify(payload), "utf8"),
      contentType: "application/json",
      timeoutMs: 30_000,
    });
    if (res.status < 200 || res.status >= 300) {
      const text = res.body.toString("utf8");
      let msg = text || `HTTP ${res.status}`;
      if (text.length > 0) {
        try {
          const parsed = JSON.parse(text) as { error?: unknown };
          if (parsed && typeof parsed === "object" && "error" in parsed) {
            msg = String(parsed.error);
          }
        } catch {
          // Keep raw response text.
        }
      }
      throw new GuestError(`POST /sim/cat failed (${res.status}): ${msg}`, res.status);
    }
    return res.body;
  }

  async files(
    node: string,
    dirPath: string,
    opts: { pid?: number } = {},
  ): Promise<{
    ok: true;
    node: string;
    path: string;
    found: boolean;
    entries: Array<Record<string, unknown>>;
    error: string | null;
  }> {
    const body: Record<string, unknown> = { node, path: dirPath };
    const pid = validateGuestPid(opts.pid);
    if (pid !== undefined) body.pid = pid;
    return this.call("files", body);
  }

  signals(sinceSeq?: number): Promise<{ ok: true; signals: unknown[] }> {
    return this.call("signals", sinceSeq !== undefined ? { since_seq: Math.trunc(sinceSeq) } : {});
  }

  /** Attaches a structured JSON report (e.g. Playwright results) to this branch's ForkBranchResult. */
  report(data: unknown): Promise<{ ok: true }> {
    return this.call("report", { data });
  }

  /**
   * Reads faults, signals and observations after `sinceSeq` in time order.
   * Nothing earlier than a page's `cluster_ns` arrives after it. With
   * `waitUntilNs` the call parks until an event arrives or cluster time reaches
   * it. Read again from `next_seq` while it is below `latest_seq`.
   */
  feed(opts: GuestFeedOptions = {}): Promise<GuestFeedBatch> {
    const body: Record<string, unknown> = { since_seq: Math.trunc(opts.sinceSeq ?? 0) };
    if (opts.waitUntilNs !== undefined) body.wait_until_ns = Math.trunc(opts.waitUntilNs);
    if (opts.maxEvents !== undefined) body.max_events = Math.trunc(opts.maxEvents);
    // A parked read lasts as long as the caller asked for.
    return this.call("feed", body, {
      timeoutMs: opts.waitUntilNs === undefined ? 30_000 : null,
    });
  }

  /**
   * Adds one observation to the feed, attributed to `node` or this guest. Give
   * it an `id` unique to this guest to make a retry safe. Repeating a recent
   * `id` returns the first call's result and adds nothing.
   */
  observe(
    key: string,
    value: unknown,
    opts: { node?: string; id?: string } = {},
  ): Promise<{ ok: true; seq: number; cluster_ns: number }> {
    const body: Record<string, unknown> = { key, value: value ?? null };
    if (opts.node !== undefined) body.node = opts.node;
    if (opts.id !== undefined) body.id = opts.id;
    return this.call("observe", body);
  }

  /**
   * Sends one temporal-property report from a monitor in this guest. `register`
   * returns the `monitor` id that later reports carry. After reporting on feed
   * events, `ack` the last one so the host can judge obligations still open when
   * the run ends. A run fails if a registered monitor never finishes.
   */
  ltl(report: GuestLtlReport): Promise<{ ok: true; cluster_ns: number; monitor?: number }> {
    return this.call("ltl", report);
  }
}

/** Default in-guest cluster control & whole-cluster `fork()` client (`http://falsim`). */
export const sim = new GuestSimClient(DEFAULT_CONTROL_URL);
