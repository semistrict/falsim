/**
 * Zero-dependency in-guest Chromium CDP bridge over Falsim's recorded
 * `http://falsim` control plane (`barrier("cdp")` / `signal("cdp_res")`).
 *
 * Launching this bridge inside a browser VM lets host-side Playwright tests
 * (`connectLivePlaywright(nodes.browser)` from `falsim/playwright`) drive the
 * in-VM Chromium browser directly with real Playwright APIs while keeping
 * every CDP exchange 100% deterministic, snapshot-safe, fork-safe, and
 * replayable (`replay(machine="every")`).
 */

import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

import { barrier, signal } from "./control.js";

/** Maximum chunk size kept safely below `control.rs`'s 64 KiB `MAX_REQ_BYTES`. */
const MAX_CHUNK_CHARS = 32_000;
const MAX_BATCH_CHARS = 36_000;

interface MinimalWebSocket {
  readonly readyState: number;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (ev: { data: unknown }) => void): void;
  addEventListener(type: "error", listener: (ev: unknown) => void): void;
  addEventListener(type: "close", listener: () => void): void;
  send(data: string): void;
  close(): void;
}

type WebSocketCtor = new (url: string) => MinimalWebSocket;

export interface CdpBridgeOptions {
  /** Local CDP port inside the guest (default: `9222`). */
  port?: number;
  /** Optional URL to wait for (HTTP 2xx-4xx) before launching Chromium (or `process.env.WAIT_URL`). */
  waitUrl?: string;
  /** Wait timeout in ms for `waitUrl` (default: `120_000`). */
  waitTimeoutMs?: number;
  /** Force headless Chromium even if `/dev/dri/card0` is present (or `process.env.HEADLESS === "1"`). */
  headless?: boolean;
  /** Initial viewport width (default: `1280`). */
  width?: number;
  /** Initial viewport height (default: `720`). */
  height?: number;
  /** Control-plane barrier name (default: `"cdp"`). */
  barrierName?: string;
  /** Control-plane response signal name (default: `"cdp_res"`). */
  responseSignal?: string;
  /** Control-plane readiness signal name (default: `"cdp_ready"`). */
  readySignal?: string;
  /** Explicit Chromium binary path (otherwise auto-detected from `/ms-playwright` or `PATH`). */
  chromiumPath?: string;
}

interface CdpRxChunk {
  /** Complete message (when `more` is omitted/false) or chunk payload. */
  d: string;
  /** True when this message continues in the next chunk. */
  more?: boolean;
}

type CdpBridgeCommand =
  | { op: "version" }
  | { op: "list" }
  | { op: "connect"; targetUrl?: string }
  | { op: "tx_chunk"; id: number; part: number; total: number; data: string }
  | { op: "exchange"; tx?: string[]; waitMs?: number }
  | { op: "disconnect" }
  | { op: "exit" };

function whichBin(name: string): string | null {
  for (const dir of (process.env.PATH ?? "").split(":")) {
    if (!dir) continue;
    const candidate = path.join(dir, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      // Try next PATH entry.
    }
  }
  return null;
}

function findPlaywrightBinary(headless: boolean, explicit?: string): string {
  if (explicit && fs.existsSync(explicit)) return explicit;
  if (process.env.CHROMIUM_BIN && fs.existsSync(process.env.CHROMIUM_BIN)) {
    return process.env.CHROMIUM_BIN;
  }

  const msRoot = process.env.PLAYWRIGHT_BROWSERS_PATH || "/ms-playwright";
  if (fs.existsSync(msRoot)) {
    const entries = fs.readdirSync(msRoot).sort().reverse();
    if (headless) {
      for (const entry of entries) {
        if (!entry.startsWith("chromium_headless_shell-")) continue;
        for (const sub of ["chrome-linux", "chrome-linux64", "chrome-headless-shell-linux64"]) {
          const candidate = path.join(msRoot, entry, sub, "headless_shell");
          if (fs.existsSync(candidate)) return candidate;
        }
      }
    }
    for (const entry of entries) {
      if (!entry.startsWith("chromium-")) continue;
      for (const sub of ["chrome-linux", "chrome-linux64"]) {
        const candidate = path.join(msRoot, entry, sub, "chrome");
        if (fs.existsSync(candidate)) return candidate;
      }
    }
  }

  for (const name of ["chromium", "chromium-browser", "google-chrome", "chrome"]) {
    const found = whichBin(name);
    if (found) return found;
  }
  throw new Error(
    `falsim/guest cdpBridge: could not locate Chromium under ${msRoot} or PATH; set CHROMIUM_BIN`,
  );
}

async function waitForHttp(url: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown = null;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(url, { signal: AbortSignal.timeout(3_000) });
      if (resp.status >= 200 && resp.status < 500) return;
    } catch (err) {
      lastErr = err;
    }
    await delay(100);
  }
  throw new Error(`timed out waiting for ${url}: ${String(lastErr)}`);
}

async function startWaylandCompositor(): Promise<{
  procs: ChildProcess[];
  env: Record<string, string>;
}> {
  if (!fs.existsSync("/dev/dri/card0")) {
    return { procs: [], env: {} };
  }
  const seatdBin = whichBin("seatd");
  const labwcBin = whichBin("labwc");
  if (!seatdBin || !labwcBin) {
    return { procs: [], env: {} };
  }

  fs.mkdirSync("/run", { recursive: true });
  const xdgDir = "/tmp/xdg";
  fs.mkdirSync(xdgDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(xdgDir, 0o700);

  const cfgDir = "/tmp/labwc-cfg";
  fs.mkdirSync(cfgDir, { recursive: true });
  fs.writeFileSync(
    path.join(cfgDir, "rc.xml"),
    '<?xml version="1.0"?>\n' +
      "<labwc_config>\n" +
      "  <windowRules>\n" +
      '    <windowRule identifier="*">\n' +
      '      <action name="Maximize" />\n' +
      '      <action name="ToggleDecorations" />\n' +
      "    </windowRule>\n" +
      "  </windowRules>\n" +
      "</labwc_config>\n",
    "utf8",
  );

  const procs: ChildProcess[] = [];
  const seatdSock = "/run/seatd.sock";
  if (fs.existsSync(seatdSock)) fs.unlinkSync(seatdSock);
  const seatdLog = fs.openSync("/tmp/seatd.log", "w");
  procs.push(spawn(seatdBin, ["-l", "error"], { stdio: ["ignore", seatdLog, seatdLog] }));

  const seatdDeadline = Date.now() + 10_000;
  while (!fs.existsSync(seatdSock) && Date.now() < seatdDeadline) {
    await delay(20);
  }
  if (!fs.existsSync(seatdSock)) {
    throw new Error("seatd did not create /run/seatd.sock");
  }

  const wlEnv: NodeJS.ProcessEnv = {
    ...process.env,
    XDG_RUNTIME_DIR: xdgDir,
    LIBSEAT_BACKEND: "seatd",
    SEATD_SOCK: seatdSock,
    WLR_BACKENDS: "drm",
    WLR_RENDERER: "pixman",
    WLR_LIBINPUT_NO_DEVICES: "1",
    WLR_DRM_DEVICES: "/dev/dri/card0",
    WLR_NO_HARDWARE_CURSORS: "1",
  };
  const labwcLog = fs.openSync("/tmp/labwc.log", "w");
  const labwc = spawn(labwcBin, ["-C", cfgDir], {
    env: wlEnv,
    stdio: ["ignore", labwcLog, labwcLog],
  });
  procs.push(labwc);

  let wlSock: string | null = null;
  const wlDeadline = Date.now() + 15_000;
  while (Date.now() < wlDeadline) {
    for (const entry of fs.readdirSync(xdgDir).sort()) {
      if (entry.startsWith("wayland-") && !entry.endsWith(".lock")) {
        wlSock = entry;
        break;
      }
    }
    if (wlSock) break;
    if (labwc.exitCode !== null) {
      throw new Error(`labwc exited early: ${fs.readFileSync("/tmp/labwc.log", "utf8")}`);
    }
    await delay(50);
  }
  if (!wlSock) {
    throw new Error("timed out waiting for labwc Wayland socket");
  }

  console.log(`WAYLAND_READY:${wlSock}`);
  return {
    procs,
    env: {
      XDG_RUNTIME_DIR: xdgDir,
      WAYLAND_DISPLAY: wlSock,
    },
  };
}

function enqueueMessageChunks(queue: CdpRxChunk[], message: string): void {
  if (message.length <= MAX_CHUNK_CHARS) {
    queue.push({ d: message });
    return;
  }
  for (let offset = 0; offset < message.length; offset += MAX_CHUNK_CHARS) {
    const end = Math.min(offset + MAX_CHUNK_CHARS, message.length);
    const more = end < message.length;
    queue.push(more ? { d: message.slice(offset, end), more: true } : { d: message.slice(offset) });
  }
}

function drainBatch(queue: CdpRxChunk[]): { rx: CdpRxChunk[]; more: boolean } {
  const rx: CdpRxChunk[] = [];
  let chars = 0;
  while (queue.length > 0) {
    const next = queue[0];
    const cost = next.d.length + 24;
    if (rx.length > 0 && chars + cost > MAX_BATCH_CHARS) {
      break;
    }
    queue.shift();
    rx.push(next);
    chars += cost;
  }
  return { rx, more: queue.length > 0 };
}

/**
 * Starts Chromium inside the Falsim guest VM and relays CDP messages over
 * `http://falsim/barrier/cdp` + `http://falsim/signal/cdp_res` until the host
 * sends `{ op: "exit" }`.
 */
export async function runCdpBridge(opts: CdpBridgeOptions = {}): Promise<void> {
  const port = opts.port ?? Number(process.env.CDP_PORT ?? 9222);
  const waitUrl = opts.waitUrl ?? process.env.WAIT_URL;
  const waitTimeoutMs = opts.waitTimeoutMs ?? 120_000;
  const width = opts.width ?? Number(process.env.VIEWPORT_W ?? 1280);
  const height = opts.height ?? Number(process.env.VIEWPORT_H ?? 720);
  const barrierName = opts.barrierName ?? "cdp";
  const responseSignal = opts.responseSignal ?? "cdp_res";
  const readySignal = opts.readySignal ?? "cdp_ready";

  if (waitUrl) {
    console.log(`CDP_BRIDGE_WAITING:${waitUrl}`);
    await waitForHttp(waitUrl, waitTimeoutMs);
    console.log("CDP_BRIDGE_APP_REACHABLE");
  }

  const forceHeadless = opts.headless ?? process.env.HEADLESS === "1";
  const wl = forceHeadless ? { procs: [], env: {} } : await startWaylandCompositor();
  const hasWayland = Object.keys(wl.env).length > 0;
  const headless = !hasWayland;

  const chromeBin = findPlaywrightBinary(headless, opts.chromiumPath);
  const isHeadlessShell = path.basename(chromeBin).includes("headless_shell");
  const args = [
    `--remote-debugging-port=${port}`,
    "--remote-debugging-address=127.0.0.1",
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    `--window-size=${width},${height}`,
    "--user-data-dir=/tmp/chromium-profile",
  ];
  if (headless) {
    if (!isHeadlessShell) {
      args.push("--headless=new");
    }
    args.push(
      "--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
    );
  }
  if (hasWayland) {
    args.push("--ozone-platform=wayland", "--start-maximized");
  }
  args.push("about:blank");

  const chromeLog = fs.openSync("/tmp/chromium.log", "w");
  const chromeProc = spawn(chromeBin, args, {
    env: { ...process.env, ...wl.env },
    stdio: ["ignore", chromeLog, chromeLog],
  });

  const cdpBase = `http://127.0.0.1:${port}`;
  let versionJson: Record<string, unknown> | null = null;
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (chromeProc.exitCode !== null) {
      throw new Error(
        `Chromium exited early (${chromeProc.exitCode}): ${fs.readFileSync("/tmp/chromium.log", "utf8")}`,
      );
    }
    try {
      const resp = await fetch(`${cdpBase}/json/version`, { signal: AbortSignal.timeout(2_000) });
      if (resp.ok) {
        versionJson = (await resp.json()) as Record<string, unknown>;
        break;
      }
    } catch {
      // Chromium still starting.
    }
    await delay(50);
  }
  if (!versionJson || typeof versionJson.webSocketDebuggerUrl !== "string") {
    chromeProc.kill();
    throw new Error(`Chromium did not expose ${cdpBase}/json/version within 30s`);
  }

  console.log(`CDP_BRIDGE_READY:${port}`);
  await signal(readySignal, { port, version: versionJson });

  const WsCtor = (globalThis as unknown as { WebSocket?: WebSocketCtor }).WebSocket;
  if (!WsCtor) {
    throw new Error("falsim/guest cdpBridge requires Node.js >= 22 with global WebSocket");
  }

  let ws: MinimalWebSocket | null = null;
  let wsClosed = false;
  const rxQueue: CdpRxChunk[] = [];
  let rxWaiter: (() => void) | null = null;
  const pendingTxChunks = new Map<number, { parts: Array<string | undefined>; received: number }>();

  const wakeWaiter = (): void => {
    const fn = rxWaiter;
    if (fn) {
      rxWaiter = null;
      fn();
    }
  };

  const sendLocalWs = (frame: string): void => {
    if (ws && ws.readyState === 1) {
      ws.send(frame);
    }
  };

  let wsGeneration = 0;

  const closeLocalWs = (): void => {
    wsGeneration += 1;
    if (ws) {
      try {
        ws.close();
      } catch {
        // Ignore close errors.
      }
      ws = null;
    }
    wsClosed = false;
    rxQueue.length = 0;
    pendingTxChunks.clear();
  };

  const openLocalWs = async (targetUrl?: string): Promise<void> => {
    closeLocalWs();
    const myGen = wsGeneration;
    const wsUrl =
      targetUrl ??
      (
        (await (await fetch(`${cdpBase}/json/version`)).json()) as {
          webSocketDebuggerUrl: string;
        }
      ).webSocketDebuggerUrl;
    await new Promise<void>((resolve, reject) => {
      const sock = new WsCtor(wsUrl);
      let settled = false;
      sock.addEventListener("open", () => {
        if (myGen !== wsGeneration) {
          sock.close();
          return;
        }
        if (!settled) {
          settled = true;
          ws = sock;
          wsClosed = false;
          resolve();
        }
      });
      sock.addEventListener("message", (ev) => {
        if (myGen !== wsGeneration) return;
        const text = typeof ev.data === "string" ? ev.data : String(ev.data);
        enqueueMessageChunks(rxQueue, text);
        wakeWaiter();
      });
      sock.addEventListener("error", (ev) => {
        if (myGen !== wsGeneration) return;
        if (!settled) {
          settled = true;
          reject(new Error(`CDP WebSocket error: ${String(ev)}`));
        }
      });
      sock.addEventListener("close", () => {
        if (myGen !== wsGeneration) return;
        wsClosed = true;
        wakeWaiter();
      });
    });
  };

  try {
    while (true) {
      const cmd = (await barrier(barrierName)) as CdpBridgeCommand;
      if (!cmd || typeof cmd !== "object") {
        await signal(responseSignal, { ok: false, error: "invalid cdp command" });
        continue;
      }

      if (cmd.op === "exit") {
        await signal(responseSignal, { ok: true });
        break;
      }

      if (cmd.op === "version") {
        const version = await (await fetch(`${cdpBase}/json/version`)).json();
        await signal(responseSignal, { ok: true, version });
        continue;
      }

      if (cmd.op === "list") {
        const list = await (await fetch(`${cdpBase}/json/list`)).json();
        await signal(responseSignal, { ok: true, list });
        continue;
      }

      if (cmd.op === "connect") {
        try {
          await openLocalWs(cmd.targetUrl);
          await signal(responseSignal, { ok: true });
        } catch (err) {
          await signal(responseSignal, { ok: false, error: String(err) });
        }
        continue;
      }

      if (cmd.op === "disconnect") {
        closeLocalWs();
        await signal(responseSignal, { ok: true });
        continue;
      }

      if (cmd.op === "tx_chunk") {
        let entry = pendingTxChunks.get(cmd.id);
        if (!entry) {
          entry = { parts: new Array<string | undefined>(cmd.total), received: 0 };
          pendingTxChunks.set(cmd.id, entry);
        }
        if (entry.parts[cmd.part] === undefined) {
          entry.parts[cmd.part] = cmd.data;
          entry.received += 1;
        }
        if (entry.received >= cmd.total) {
          pendingTxChunks.delete(cmd.id);
          const full = entry.parts.join("");
          sendLocalWs(full);
        }
        await signal(responseSignal, { ok: true });
        continue;
      }

      if (cmd.op === "exchange") {
        if (Array.isArray(cmd.tx)) {
          for (const frame of cmd.tx) {
            sendLocalWs(frame);
          }
        }
        const waitMs = cmd.waitMs ?? 15;
        if (rxQueue.length === 0 && !wsClosed && waitMs > 0) {
          await new Promise<void>((resolve) => {
            const timer = setTimeout(() => {
              if (rxWaiter === done) rxWaiter = null;
              resolve();
            }, waitMs);
            const done = () => {
              clearTimeout(timer);
              resolve();
            };
            rxWaiter = done;
          });
          // Brief coalesce turn so simultaneous CDP response + event bursts batch cleanly.
          if (rxQueue.length > 0) {
            await delay(1);
          }
        }
        const { rx, more } = drainBatch(rxQueue);
        await signal(responseSignal, { ok: true, rx, more, closed: wsClosed });
        continue;
      }

      await signal(responseSignal, { ok: false, error: `unknown op` });
    }
  } finally {
    closeLocalWs();
    chromeProc.kill();
    for (const proc of wl.procs.reverse()) {
      proc.kill();
    }
  }
}

const isMain =
  typeof process.argv[1] === "string" &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isMain) {
  await runCdpBridge();
}
