/**
 * Playwright CDP bridge for interacting with browsers running inside Falsim VMs
 * over zero-port gRPC `Tunnel` streams (`falsim/playwright`).
 *
 * Works with either `playwright` or `playwright-core` (optional peer dependency)
 * on both live inspection forks and historical point-in-time forks (`inspect({ at })`).
 */

import crypto from "node:crypto";
import http from "node:http";
import { createRequire } from "node:module";
import type { Duplex } from "node:stream";
import path from "node:path";

import type { Browser, BrowserContext, BrowserType, Page } from "playwright-core";

import {
  inspect,
  type ClusterInspection,
  type ClusterInspectionOptions,
  type LocalTcpProxy,
} from "./cluster.js";
import type { Duration } from "./duration.js";
import type { NodeHandle } from "./node.js";
import { ClusterError } from "./types.js";

export type { Browser, BrowserContext, BrowserType, Page };

export type PlaywrightChromium = Pick<BrowserType<Browser>, "connectOverCDP">;

export interface CdpProxyHandle {
  readonly url: string;
  close(): Promise<void>;
}

export interface ConnectPlaywrightOptions {
  /** Guest TCP port exposing Chromium's DevTools Protocol (default: `9222`). */
  port?: number;
  /** CDP connection timeout in milliseconds (default: `15_000`). */
  timeoutMs?: number;
  /** Optional Playwright `chromium` object (resolved automatically from `playwright` / `playwright-core` if omitted). */
  chromium?: PlaywrightChromium;
}

export interface ConnectLivePlaywrightOptions {
  /** CDP connection timeout in milliseconds (default: `30_000`). */
  timeoutMs?: number;
  /** Control-plane barrier name used by `runCdpBridge` (default: `"cdp"`). */
  barrierName?: string;
  /** Control-plane response signal name used by `runCdpBridge` (default: `"cdp_res"`). */
  responseSignal?: string;
  /** Virtual-time wait slice in ms per idle CDP poll (default: `25`). */
  pollWaitMs?: number;
  /** Optional Playwright `chromium` object (resolved automatically from `playwright` / `playwright-core` if omitted). */
  chromium?: PlaywrightChromium;
}

/**
 * Active Playwright CDP session tunneled into an in-VM Chromium browser.
 * Implements `Symbol.asyncDispose` so `await using pw = await connectLivePlaywright(...)`
 * tears down both Playwright and the CDP bridge cleanly while leaving the
 * in-VM browser parked for snapshotting or subsequent connections.
 */
export class PlaywrightSession {
  public readonly browser: Browser;
  public readonly proxy: LocalTcpProxy | CdpProxyHandle;
  private readonly ownedInspection: ClusterInspection | null;
  private closed = false;

  constructor(
    browser: Browser,
    proxy: LocalTcpProxy | CdpProxyHandle,
    ownedInspection: ClusterInspection | null = null,
  ) {
    this.browser = browser;
    this.proxy = proxy;
    this.ownedInspection = ownedInspection;
  }

  /** All open browser contexts inside the in-VM Chromium instance. */
  get contexts(): BrowserContext[] {
    return this.browser.contexts();
  }

  /** All open pages across all contexts inside the in-VM Chromium instance. */
  get pages(): Page[] {
    return this.browser.contexts().flatMap((c) => c.pages());
  }

  /** The first open page inside the in-VM Chromium instance (throws if none exist). */
  get page(): Page {
    const first = this.pages[0];
    if (!first) {
      throw new ClusterError("in-VM Chromium browser has no open pages");
    }
    return first;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      await this.browser.close();
    } catch {
      // Ignore CDP disconnect errors during teardown.
    }
    try {
      await this.proxy.close();
    } catch {
      // Ignore proxy close errors during teardown.
    }
    if (this.ownedInspection) {
      try {
        await this.ownedInspection.close();
      } catch {
        // Ignore inspection close errors during teardown.
      }
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

/** Resolves Playwright's `chromium` launcher from `playwright` or `playwright-core`. */
export function resolvePlaywrightChromium(explicit?: PlaywrightChromium): PlaywrightChromium {
  if (explicit) return explicit;
  const roots = [path.join(process.cwd(), "package.json"), import.meta.url];
  const pkgs = ["playwright", "playwright-core"] as const;
  for (const root of roots) {
    let req: NodeJS.Require;
    try {
      req = createRequire(root);
    } catch {
      continue;
    }
    for (const pkg of pkgs) {
      try {
        const mod = req(pkg) as { chromium?: PlaywrightChromium };
        if (mod?.chromium && typeof mod.chromium.connectOverCDP === "function") {
          return mod.chromium;
        }
      } catch {
        // Try next package.
      }
    }
  }
  throw new ClusterError(
    "falsim/playwright could not resolve `playwright` or `playwright-core`. " +
      "Install playwright or pass `{ chromium }` explicitly.",
  );
}

/**
 * Connects host Playwright over CDP to a Chromium browser running inside `node`
 * on an active `ClusterInspection` fork using a local gRPC `Tunnel` proxy.
 */
export async function connectPlaywright(
  inspection: ClusterInspection,
  node: string,
  opts: ConnectPlaywrightOptions = {},
): Promise<PlaywrightSession> {
  const chromium = resolvePlaywrightChromium(opts.chromium);
  const port = opts.port ?? 9222;
  const proxy = await inspection.openLocalProxy(node, port);
  try {
    const browser = await chromium.connectOverCDP(proxy.url, {
      timeout: opts.timeoutMs ?? 15_000,
    });
    return new PlaywrightSession(browser, proxy, null);
  } catch (err) {
    await proxy.close().catch(() => {});
    throw err;
  }
}

/**
 * Opens a read-only inspection fork of `clusterId` at `at` (e.g. `"5.5s"`)
 * and connects Playwright directly to the in-VM Chromium on `node`.
 */
export async function openPlaywrightAt(
  clusterId: string,
  node: string,
  opts: ConnectPlaywrightOptions &
    Omit<ClusterInspectionOptions, "at"> & {
      at?: Duration;
    } = {},
): Promise<PlaywrightSession> {
  const { port, timeoutMs, chromium, ...inspectOpts } = opts;
  const insp = await inspect(clusterId, inspectOpts);
  try {
    const session = await connectPlaywright(insp, node, {
      port,
      timeoutMs,
      chromium,
    });
    return new PlaywrightSession(session.browser, session.proxy, insp);
  } catch (err) {
    await insp.close().catch(() => {});
    throw err;
  }
}

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_LIVE_TX_CHUNK = 32_000;
const MAX_LIVE_TX_BATCH = 36_000;

function encodeWsFrame(opcode: number, payload: Buffer): Buffer {
  const len = payload.length;
  let header: Buffer;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len <= 0xffff) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function createWsFrameParser(callbacks: {
  onText: (message: string) => void;
  onPing: (payload: Buffer) => void;
  onClose: () => void;
}): (chunk: Buffer) => void {
  let buf: Buffer = Buffer.alloc(0);
  let fragments: Buffer[] = [];
  let fragOpcode = 0;

  return (chunk: Buffer) => {
    buf = buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (buf.length < offset + 2) return;
        payloadLen = buf.readUInt16BE(offset);
        offset += 2;
      } else if (payloadLen === 127) {
        if (buf.length < offset + 8) return;
        payloadLen = Number(buf.readBigUInt64BE(offset));
        offset += 8;
      }

      const maskLen = masked ? 4 : 0;
      if (buf.length < offset + maskLen + payloadLen) return;

      let payload = Buffer.from(buf.subarray(offset + maskLen, offset + maskLen + payloadLen));
      if (masked) {
        const mask = buf.subarray(offset, offset + 4);
        for (let i = 0; i < payload.length; i += 1) {
          payload[i] ^= mask[i & 3];
        }
      }
      buf = buf.subarray(offset + maskLen + payloadLen);

      if (opcode === 0x8) {
        callbacks.onClose();
        return;
      }
      if (opcode === 0x9) {
        callbacks.onPing(payload);
        continue;
      }
      if (opcode === 0xa) {
        continue;
      }

      if (opcode !== 0x0) {
        fragOpcode = opcode;
        fragments = [payload];
      } else {
        fragments.push(payload);
      }

      if (fin) {
        const full = fragments.length === 1 ? fragments[0] : Buffer.concat(fragments);
        fragments = [];
        if (fragOpcode === 0x1) {
          callbacks.onText(full.toString("utf8"));
        }
      }
    }
  };
}

interface CdpRxChunk {
  d: string;
  more?: boolean;
}

/**
 * Waits once for an in-guest `runCdpBridge()` node to boot Chromium and park
 * at its initial `cdp` barrier. Call this once in `ready()` before calling
 * `connectLivePlaywright(node)` and taking a baseline snapshot.
 */
export async function waitForCdpBridge(
  node: NodeHandle<string>,
  opts: {
    timeout?: Duration;
    readySignal?: string;
    barrierName?: string;
  } = {},
): Promise<Record<string, unknown>> {
  const timeout = opts.timeout ?? "180s";
  const readySig = await node.waitSignal(opts.readySignal ?? "cdp_ready", { timeout });
  if (!readySig) {
    throw new ClusterError(`timed out waiting for ${node.name} CDP bridge ready signal`);
  }
  await node.waitBarrier(opts.barrierName ?? "cdp", { timeout: "30s" });
  return readySig.json<Record<string, unknown>>();
}

/**
 * Connects host Playwright (`chromium.connectOverCDP`) to an in-VM Chromium
 * browser driven by `runCdpBridge()` over Falsim's recorded `http://falsim`
 * control plane.
 *
 * Precondition: `node` is parked at `barrier("cdp")` (established by
 * `waitForCdpBridge(node)` and preserved across `pw.close()`, `snapshot()`,
 * `restore()`, and `fork()`).
 *
 * Because every CDP frame travels through recorded control-plane signals and
 * barriers, the entire Playwright test stays deterministic, snapshot-safe,
 * fork-safe, and replayable (`replay(machine="every")`).
 */
export async function connectLivePlaywright(
  node: NodeHandle<string>,
  opts: ConnectLivePlaywrightOptions = {},
): Promise<PlaywrightSession> {
  const chromium = resolvePlaywrightChromium(opts.chromium);
  const barrierName = opts.barrierName ?? "cdp";
  const responseSignal = opts.responseSignal ?? "cdp_res";
  const pollWaitMs = opts.pollWaitMs ?? 25;

  let rpcChain: Promise<unknown> = Promise.resolve();
  const cdpRpc = <T = Record<string, unknown>>(payload: Record<string, unknown>): Promise<T> => {
    const run = async (): Promise<T> => {
      await node.release(barrierName, payload);
      const sig = await node.waitSignal(responseSignal, { timeout: "60s" });
      if (!sig) {
        throw new ClusterError(`${node.name}: timed out waiting for ${responseSignal}`);
      }
      await node.waitBarrier(barrierName, { timeout: "60s" });
      return sig.json<T>();
    };
    const next = rpcChain.then(run, run);
    rpcChain = next.catch(() => {});
    return next;
  };

  let activeSocket: Duplex | null = null;
  let clientClosed = false;
  let closing = false;
  let pumpPromise: Promise<void> | null = null;
  let nextLargeId = 1;
  const pendingTx: string[] = [];
  let rxAssembler = "";

  const startPump = (socket: Duplex): void => {
    activeSocket = socket;
    clientClosed = false;
    rxAssembler = "";
    pumpPromise = (async () => {
      while (!closing && !clientClosed && !socket.destroyed) {
        const batch: string[] = [];
        let batchChars = 0;
        while (pendingTx.length > 0) {
          const head = pendingTx[0];
          if (head.length > MAX_LIVE_TX_CHUNK) {
            if (batch.length > 0) break;
            pendingTx.shift();
            const id = nextLargeId;
            nextLargeId += 1;
            const total = Math.ceil(head.length / MAX_LIVE_TX_CHUNK);
            for (let part = 0; part < total; part += 1) {
              const data = head.slice(part * MAX_LIVE_TX_CHUNK, (part + 1) * MAX_LIVE_TX_CHUNK);
              await cdpRpc({ op: "tx_chunk", id, part, total, data });
            }
            continue;
          }
          if (batch.length > 0 && batchChars + head.length > MAX_LIVE_TX_BATCH) {
            break;
          }
          pendingTx.shift();
          batch.push(head);
          batchChars += head.length;
        }

        let res: { ok?: boolean; rx?: CdpRxChunk[]; more?: boolean; closed?: boolean };
        try {
          res = await cdpRpc({
            op: "exchange",
            tx: batch,
            waitMs: pendingTx.length > 0 ? 0 : pollWaitMs,
          });
        } catch {
          break;
        }

        const chunks = Array.isArray(res.rx) ? res.rx : [];
        for (const chunk of chunks) {
          rxAssembler += chunk.d;
          if (!chunk.more) {
            const fullMsg = rxAssembler;
            rxAssembler = "";
            if (!socket.destroyed && !clientClosed) {
              socket.write(encodeWsFrame(0x1, Buffer.from(fullMsg, "utf8")));
            }
          }
        }

        if (res.closed) {
          if (!socket.destroyed) {
            socket.end(encodeWsFrame(0x8, Buffer.alloc(0)));
          }
          break;
        }

        if (!res.more && pendingTx.length === 0) {
          // Yield to let Playwright process received CDP frames and enqueue follow-up commands.
          await new Promise<void>((resolve) => setImmediate(resolve));
        }
      }
    })();
  };

  let listenPort = 0;
  const server = http.createServer((req, res) => {
    const reqPath = (req.url ?? "/").split("?")[0].replace(/\/+$/, "");
    if (reqPath === "/json/version") {
      void cdpRpc<{ ok?: boolean; version?: Record<string, unknown> }>({ op: "version" })
        .then((reply) => {
          const version = {
            ...reply.version,
            webSocketDebuggerUrl: `ws://127.0.0.1:${listenPort}/cdp`,
          };
          const body = JSON.stringify(version);
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
          });
          res.end(body);
        })
        .catch((err) => {
          res.writeHead(502);
          res.end(String(err));
        });
      return;
    }
    if (reqPath === "/json/list" || reqPath === "/json") {
      void cdpRpc<{ ok?: boolean; list?: unknown[] }>({ op: "list" })
        .then((reply) => {
          const body = JSON.stringify(reply.list ?? []);
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
          });
          res.end(body);
        })
        .catch((err) => {
          res.writeHead(502);
          res.end(String(err));
        });
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  server.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    if (typeof key !== "string") {
      socket.destroy();
      return;
    }
    const accept = crypto.createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
    void cdpRpc<{ ok?: boolean; error?: string }>({ op: "connect" })
      .then((reply) => {
        if (!reply.ok) {
          socket.destroy();
          return;
        }
        socket.write(
          "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        const feed = createWsFrameParser({
          onText: (msg) => {
            pendingTx.push(msg);
          },
          onPing: (payload) => {
            if (!socket.destroyed) socket.write(encodeWsFrame(0xa, payload));
          },
          onClose: () => {
            clientClosed = true;
            if (!socket.destroyed) socket.end(encodeWsFrame(0x8, Buffer.alloc(0)));
          },
        });
        socket.on("data", feed);
        socket.on("close", () => {
          clientClosed = true;
        });
        socket.on("error", () => {
          clientClosed = true;
        });
        startPump(socket);
      })
      .catch(() => {
        socket.destroy();
      });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      listenPort = typeof addr === "object" && addr ? addr.port : 0;
      resolve();
    });
  });

  const url = `http://127.0.0.1:${listenPort}`;
  let proxyClosed = false;
  const proxy: CdpProxyHandle = {
    url,
    async close(): Promise<void> {
      if (proxyClosed) return;
      proxyClosed = true;
      closing = true;
      if (activeSocket && !activeSocket.destroyed) {
        try {
          activeSocket.end(encodeWsFrame(0x8, Buffer.alloc(0)));
        } catch {
          // Ignore socket close errors.
        }
      }
      if (pumpPromise) {
        await pumpPromise.catch(() => {});
      }
      try {
        await cdpRpc({ op: "disconnect" });
      } catch {
        // Ignore disconnect errors if cluster already stopped.
      }
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    },
  };

  try {
    const browser = await chromium.connectOverCDP(url, {
      timeout: opts.timeoutMs ?? 30_000,
    });
    return new PlaywrightSession(browser, proxy, null);
  } catch (err) {
    await proxy.close().catch(() => {});
    throw err;
  }
}
