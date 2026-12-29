/**
 * Guest-side HTTP/1.1 control-plane client for `http://falsim` (10.0.0.254),
 * imported from inside a cluster VM.
 *
 * Uses only Node.js built-ins (`node:net`, `node:url`) with zero third-party
 * dependencies.
 */

import net from "node:net";

export const DEFAULT_CONTROL_URL = "http://falsim";

/** Error raised by guest control-plane operations (`meta`, `signal`, `barrier`). */
export class GuestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GuestError";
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
        finish(new GuestError(`request ${method} ${baseUrl}${reqPath} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
    }

    socket.on("connect", () => {
      const headers = [
        `${method} ${target} HTTP/1.1`,
        `Host: ${host}`,
        "Connection: close",
      ];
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
