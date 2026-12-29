/**
 * TypeScript-native per-node handle for a Falsim simulation/cluster.
 *
 * Groups domain operations into discoverable namespaces (`clock`, `disk`,
 * `fs`, `input`, `display`) while keeping frequent lifecycle, sync, and
 * network verbs directly on the handle.
 */

import type { Cluster } from "./cluster.js";
import { durationToMs, durationToNs, type Duration } from "./duration.js";
import type { HidEventTuple } from "./hid.js";
import type {
  BootCountResult,
  CatToFileResult,
  ClusterTimeResult,
  DiskFaultsConfig,
  DiskFaultsInput,
  NodeMountSpec,
  PartitionResult,
  PathInput,
  ProbeEvent,
  ReleaseResult,
  ReplaceNodeResult,
  SignalEvent,
  UntilResult,
} from "./types.js";

export interface WaitTimeoutOptions {
  timeout?: Duration | null;
  timeoutMs?: number | null;
  wallTimeout?: Duration | null;
  wallTimeoutMs?: number | null;
  detectDeadlock?: boolean;
  check?: boolean;
}

function resolveTimeoutMs(
  timeout: Duration | null | undefined,
  timeoutMs: number | null | undefined,
): number | null | undefined {
  if (timeout !== undefined) {
    return timeout === null ? null : durationToMs(timeout);
  }
  return timeoutMs;
}

export interface NodeClockController {
  /** Steps this node's monotonic virtual clock forward immediately. */
  step(
    delta: Duration | { deltaMs?: number; deltaUs?: number; deltaNs?: number },
  ): Promise<ClusterTimeResult>;
  /** Updates this node's virtual clock rate drift in ppm dynamically. */
  setDrift(driftPpm: number): Promise<ClusterTimeResult>;
}

export interface NodeDiskController {
  /** Returns I/O and power-loss statistics for this node's virtual disk. */
  stats(): Promise<Record<string, unknown> | null>;
  /** Configures deterministic disk fault injection on this node's virtual disk. */
  setFaults(faults?: DiskFaultsInput | DiskFaultsConfig): Promise<ClusterTimeResult>;
  /** Deterministically stalls `virtio-blk` completions on this node. */
  stall(
    duration: Duration | { durationMs?: number; durationUs?: number; durationNs?: number },
  ): Promise<UntilResult>;
  /** Immediately clears an active disk stall on this node. */
  unstall(): Promise<ClusterTimeResult>;
  /** Injects a bounded transient `EIO` burst on this node's virtual disk. */
  setError(
    ioErrorPpm: number,
    duration?: Duration | { durationMs?: number; durationUs?: number; durationNs?: number },
  ): Promise<UntilResult>;
}

export interface NodeFsController {
  /** Reads a guest file as UTF-8 text (zero-perturbation inspection). */
  readText(guestPath: string, opts?: { pid?: number; step?: number }): Promise<string>;
  /** Reads a guest file as raw bytes. */
  readBytes(guestPath: string, opts?: { pid?: number; step?: number }): Promise<Buffer>;
  /** Writes a guest file directly to a host path on disk (File-Path Bulk I/O). */
  copyToHost(
    guestPath: string,
    outPath: PathInput,
    opts?: { pid?: number; step?: number },
  ): Promise<CatToFileResult>;
  /** Lists entries in a guest directory. */
  list(
    guestPath: string,
    opts?: { pid?: number; step?: number },
  ): Promise<Array<Record<string, unknown>>>;
  /** Deterministically replaces this node's read-only `virtio-fs` `/files` mounts. */
  mountFiles(mounts: readonly NodeMountSpec[]): Promise<ClusterTimeResult>;
}

export interface NodeInputController {
  /** Sends raw console stdin bytes/text to this node. */
  send(data: string | Uint8Array | Buffer): Promise<ClusterTimeResult>;
  /** Injects raw Linux evdev `(type, code, value)` HID events. */
  sendHid(events: readonly HidEventTuple[]): Promise<ClusterTimeResult>;
  /** Moves the absolute pointer to pixel `(x, y)`. */
  moveMouse(
    x: number,
    y: number,
    opts?: { width?: number; height?: number },
  ): Promise<ClusterTimeResult>;
  /** Smoothly glides the pointer from `from` to `to` using smoothstep easing. */
  glideMouse(
    from: readonly [number, number],
    to: readonly [number, number],
    opts?: { steps?: number; step?: Duration; width?: number; height?: number },
  ): Promise<void>;
  /** Moves the pointer to `(x, y)` and clicks `button` deterministically. */
  click(
    x: number,
    y: number,
    opts?: {
      button?: string;
      width?: number;
      height?: number;
      moveMs?: number;
      holdMs?: number;
    },
  ): Promise<ClusterTimeResult>;
  /** Presses and releases one named key (e.g. `"enter"`, `"tab"`, `"a"`). */
  key(keyName: string, opts?: { holdMs?: number }): Promise<ClusterTimeResult>;
  /** Types an ASCII string deterministically via `/dev/input/event1`. */
  type(text: string, opts?: { delayMs?: number }): Promise<void>;
}

export interface NodeDisplayController {
  /** Captures this node's live framebuffer directly to a host path on disk. */
  screenshot(
    outPath: PathInput,
    opts?: { timestamp?: boolean; showInput?: boolean },
  ): Promise<Record<string, unknown>>;
  /** Exports a retroactive screencast of this node directly to a host path on disk. */
  exportVideo(
    outPath: PathInput,
    opts?: {
      fps?: number;
      fromMs?: number;
      toMs?: number;
      timestamp?: boolean;
      showInput?: boolean;
    },
  ): Promise<Record<string, unknown>>;
  /** Builds a low-res deduplicated WebP scrub frame strip for this node. */
  exportFrames(opts?: {
    fps?: number;
    maxWidth?: number;
    showInput?: boolean;
  }): Promise<Record<string, unknown>>;
}

/** Async typed handle for one node in a Falsim simulation. */
export class NodeHandle<TNodeName extends string = string> {
  private readonly cluster: Cluster<TNodeName>;
  public readonly name: TNodeName;
  public readonly clock: NodeClockController;
  public readonly disk: NodeDiskController;
  public readonly fs: NodeFsController;
  public readonly input: NodeInputController;
  public readonly display: NodeDisplayController;

  constructor(cluster: Cluster<TNodeName>, name: TNodeName) {
    this.cluster = cluster;
    this.name = name;

    this.clock = {
      step: (delta) => this.stepClock(delta),
      setDrift: (driftPpm) => this.setClockDrift(driftPpm),
    };

    this.disk = {
      stats: () => this.diskStats(),
      setFaults: (faults) => this.setDiskFaults(faults),
      stall: (duration) => this.stallDisk(duration),
      unstall: () => this.unstallDisk(),
      setError: (ioErrorPpm, duration) => this.setDiskError(ioErrorPpm, duration),
    };

    this.fs = {
      readText: (guestPath, opts) => this.cat(guestPath, opts),
      readBytes: (guestPath, opts) => this.catBytes(guestPath, opts),
      copyToHost: (guestPath, outPath, opts) => this.catToFile(guestPath, outPath, opts),
      list: (guestPath, opts) => this.files(guestPath, opts),
      mountFiles: (mounts) => this.mountFiles(mounts),
    };

    this.input = {
      send: (data) => this.sendInput(data),
      sendHid: (events) => this.sendHid(events),
      moveMouse: (x, y, opts) => this.mouseMove(x, y, opts),
      glideMouse: async ([x0, y0], [x1, y1], opts = {}) => {
        const steps = Math.max(1, Math.trunc(opts.steps ?? 10));
        const stepDuration = opts.step ?? "20ms";
        for (let step = 1; step <= steps; step += 1) {
          const frac = step / steps;
          const eased = frac * frac * (3 - 2 * frac);
          const gx = Math.round(x0 + (x1 - x0) * eased);
          const gy = Math.round(y0 + (y1 - y0) * eased);
          await this.mouseMove(gx, gy, { width: opts.width, height: opts.height });
          await this.cluster.advance(stepDuration);
        }
      },
      click: (x, y, opts) => this.click(x, y, opts),
      key: (keyName, opts) => this.key(keyName, opts),
      type: (text, opts) => this.typeText(text, opts),
    };

    this.display = {
      screenshot: (outPath, opts) => this.screenshot(outPath, opts),
      exportVideo: (outPath, opts) => this.exportVideo(outPath, opts),
      exportFrames: (opts) => this.exportFrames(opts),
    };
  }

  async waitExit(opts: WaitTimeoutOptions = {}): Promise<Record<string, unknown>> {
    return this.cluster.waitExit(this.name, {
      timeoutMs: resolveTimeoutMs(opts.timeout, opts.timeoutMs),
      wallTimeoutMs: resolveTimeoutMs(opts.wallTimeout, opts.wallTimeoutMs),
      detectDeadlock: opts.detectDeadlock,
      check: opts.check,
    });
  }

  async waitSignal(
    name?: string,
    opts: WaitTimeoutOptions & {
      names?: readonly string[];
      barrier?: boolean;
      fromStart?: boolean;
    } = {},
  ): Promise<SignalEvent | null> {
    return this.cluster.waitSignal(name, {
      names: opts.names,
      node: this.name,
      barrier: opts.barrier,
      fromStart: opts.fromStart,
      timeoutMs: resolveTimeoutMs(opts.timeout, opts.timeoutMs),
      wallTimeoutMs: resolveTimeoutMs(opts.wallTimeout, opts.wallTimeoutMs),
      detectDeadlock: opts.detectDeadlock,
      check: opts.check,
    });
  }

  /** Shorthand for `waitSignal(name, { ...opts, barrier: true })`. */
  async waitBarrier(
    name: string,
    opts: WaitTimeoutOptions & { fromStart?: boolean } = {},
  ): Promise<SignalEvent | null> {
    return this.waitSignal(name, { ...opts, barrier: true });
  }

  async waitProbe(
    name?: string,
    opts: WaitTimeoutOptions & {
      names?: readonly string[];
      minHits?: number;
      fromStart?: boolean;
    } = {},
  ): Promise<ProbeEvent | null> {
    return this.cluster.waitProbe(name, {
      names: opts.names,
      node: this.name,
      minHits: opts.minHits,
      fromStart: opts.fromStart,
      timeoutMs: resolveTimeoutMs(opts.timeout, opts.timeoutMs),
      wallTimeoutMs: resolveTimeoutMs(opts.wallTimeout, opts.wallTimeoutMs),
      detectDeadlock: opts.detectDeadlock,
      check: opts.check,
    });
  }

  async release(
    name: string,
    body?: unknown,
    opts: { status?: number } = {},
  ): Promise<ReleaseResult> {
    return this.cluster.release(name, body, { ...opts, node: this.name });
  }

  async crash(): Promise<BootCountResult> {
    return this.cluster.crash(this.name);
  }

  async restart(): Promise<BootCountResult> {
    return this.cluster.restart(this.name);
  }

  /** Permanently replaces this node with a fresh empty disk and incremented incarnation. */
  async replace(): Promise<ReplaceNodeResult> {
    return this.cluster.replaceNode(this.name);
  }

  /** Alias for `replace()`, matching `Cluster.replaceNode()`. */
  async replaceNode(): Promise<ReplaceNodeResult> {
    return this.cluster.replaceNode(this.name);
  }

  async coverage(): Promise<Record<string, unknown>> {
    const all = await this.cluster.coverage(this.name);
    return all[this.name] as Record<string, unknown>;
  }

  async diskStats(): Promise<Record<string, unknown> | null> {
    return this.cluster.diskStats(this.name);
  }

  async setDiskFaults(faults?: DiskFaultsInput | DiskFaultsConfig): Promise<ClusterTimeResult> {
    return this.cluster.setDiskFaults(this.name, faults);
  }

  async stallDisk(
    duration: Duration | { durationMs?: number; durationUs?: number; durationNs?: number },
  ): Promise<UntilResult> {
    if (
      typeof duration === "string" ||
      typeof duration === "number" ||
      "ns" in duration ||
      "us" in duration ||
      "ms" in duration ||
      "s" in duration
    ) {
      return this.cluster.stallDisk(this.name, {
        durationNs: durationToNs(duration as Duration, "ms"),
      });
    }
    return this.cluster.stallDisk(
      this.name,
      duration as { durationMs?: number; durationUs?: number; durationNs?: number },
    );
  }

  async unstallDisk(): Promise<ClusterTimeResult> {
    return this.cluster.unstallDisk(this.name);
  }

  async setDiskError(
    ioErrorPpm: number,
    duration?: Duration | { durationMs?: number; durationUs?: number; durationNs?: number },
  ): Promise<UntilResult> {
    if (duration === undefined) {
      return this.cluster.setDiskError(this.name, ioErrorPpm);
    }
    if (
      typeof duration === "string" ||
      typeof duration === "number" ||
      "ns" in duration ||
      "us" in duration ||
      "ms" in duration ||
      "s" in duration
    ) {
      return this.cluster.setDiskError(this.name, ioErrorPpm, {
        durationNs: durationToNs(duration as Duration, "ms"),
      });
    }
    return this.cluster.setDiskError(
      this.name,
      ioErrorPpm,
      duration as { durationMs?: number; durationUs?: number; durationNs?: number },
    );
  }

  async clog(
    durationOrOpts:
      | Duration
      | {
          duration?: Duration;
          durationMs?: number;
          durationUs?: number;
          durationNs?: number;
          mode?: string;
        } = {},
    maybeOpts?: { mode?: string },
  ): Promise<UntilResult> {
    if (
      typeof durationOrOpts === "string" ||
      typeof durationOrOpts === "number" ||
      "ns" in durationOrOpts ||
      "us" in durationOrOpts ||
      "ms" in durationOrOpts ||
      "s" in durationOrOpts
    ) {
      return this.cluster.clogNode(this.name, {
        durationNs: durationToNs(durationOrOpts as Duration, "ms"),
        mode: maybeOpts?.mode,
      });
    }
    const opts = durationOrOpts as {
      duration?: Duration;
      durationMs?: number;
      durationUs?: number;
      durationNs?: number;
      mode?: string;
    };
    return this.cluster.clogNode(this.name, {
      durationMs: opts.durationMs,
      durationUs: opts.durationUs,
      durationNs: opts.duration !== undefined ? durationToNs(opts.duration, "ms") : opts.durationNs,
      mode: opts.mode,
    });
  }

  async unclog(): Promise<ClusterTimeResult> {
    return this.cluster.unclog(this.name);
  }

  async pause(): Promise<ClusterTimeResult> {
    return this.cluster.pause(this.name);
  }

  async resume(): Promise<ClusterTimeResult> {
    return this.cluster.resume(this.name);
  }

  /** Deterministically replaces this node's read-only `virtio-fs` `/files` mounts. */
  async mountFiles(mounts: readonly NodeMountSpec[]): Promise<ClusterTimeResult> {
    return this.cluster.mountFiles(this.name, mounts);
  }

  async stepClock(
    deltaOrOpts: Duration | { deltaMs?: number; deltaUs?: number; deltaNs?: number } = {},
  ): Promise<ClusterTimeResult> {
    if (
      typeof deltaOrOpts === "string" ||
      typeof deltaOrOpts === "number" ||
      "ns" in deltaOrOpts ||
      "us" in deltaOrOpts ||
      "ms" in deltaOrOpts ||
      "s" in deltaOrOpts
    ) {
      return this.cluster.stepClock(this.name, {
        deltaNs: durationToNs(deltaOrOpts as Duration, "ms"),
      });
    }
    return this.cluster.stepClock(
      this.name,
      deltaOrOpts as { deltaMs?: number; deltaUs?: number; deltaNs?: number },
    );
  }

  async setClockDrift(driftPpm: number): Promise<ClusterTimeResult> {
    return this.cluster.setClockDrift(this.name, driftPpm);
  }

  async sendInput(data: string | Uint8Array | Buffer): Promise<ClusterTimeResult> {
    return this.cluster.sendInput(this.name, data);
  }

  async sendHid(events: readonly HidEventTuple[]): Promise<ClusterTimeResult> {
    return this.cluster.sendHid(this.name, events);
  }

  async mouseMove(
    x: number,
    y: number,
    opts: { width?: number; height?: number } = {},
  ): Promise<ClusterTimeResult> {
    return this.cluster.mouseMove(this.name, x, y, opts);
  }

  async click(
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
    return this.cluster.click(this.name, x, y, opts);
  }

  async key(keyName: string, opts: { holdMs?: number } = {}): Promise<ClusterTimeResult> {
    return this.cluster.key(this.name, keyName, opts);
  }

  async typeText(text: string, opts: { delayMs?: number } = {}): Promise<void> {
    return this.cluster.typeText(this.name, text, opts);
  }

  async isolate(opts: { symmetric?: boolean } = {}): Promise<PartitionResult> {
    return this.cluster.partition([this.name], null, opts);
  }

  async heal(): Promise<ClusterTimeResult> {
    return this.cluster.heal([this.name]);
  }

  async cat(guestPath: string, opts: { pid?: number; step?: number } = {}): Promise<string> {
    return this.cluster.cat(this.name, guestPath, opts);
  }

  async catBytes(guestPath: string, opts: { pid?: number; step?: number } = {}): Promise<Buffer> {
    return this.cluster.catBytes(this.name, guestPath, opts);
  }

  async catToFile(
    guestPath: string,
    outPath: PathInput,
    opts: { pid?: number; step?: number } = {},
  ): Promise<CatToFileResult> {
    return this.cluster.catToFile(this.name, guestPath, outPath, opts);
  }

  async files(
    guestPath: string,
    opts: { pid?: number; step?: number } = {},
  ): Promise<Array<Record<string, unknown>>> {
    return this.cluster.files(this.name, guestPath, opts);
  }

  async screenshot(
    outPath: PathInput,
    opts: { timestamp?: boolean; showInput?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    return this.cluster.screenshot(this.name, outPath, opts);
  }

  async exportVideo(
    outPath: PathInput,
    opts: {
      fps?: number;
      fromMs?: number;
      toMs?: number;
      timestamp?: boolean;
      showInput?: boolean;
    } = {},
  ): Promise<Record<string, unknown>> {
    return this.cluster.exportVideo(this.name, outPath, opts);
  }

  async exportFrames(
    opts: { fps?: number; maxWidth?: number; showInput?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    return this.cluster.exportFrames(this.name, opts);
  }

  async exportPcap(
    outPath: PathInput,
    opts: { fromMs?: number; toMs?: number } = {},
  ): Promise<Record<string, unknown>> {
    return this.cluster.exportPcap(outPath, { ...opts, node: this.name });
  }

  async logs(opts: { stream?: string; since?: number; step?: number } = {}): Promise<string[]> {
    const res = await this.cluster.logs(this.name, opts);
    return res.lines;
  }

  async netEvents(
    opts: {
      since?: number;
      faults?: boolean;
      drops?: boolean;
      fromMs?: number;
      toMs?: number;
    } = {},
  ): Promise<Record<string, unknown>> {
    return this.cluster.netEvents({ ...opts, node: this.name });
  }

  async ps(opts: { step?: number; all?: boolean } = {}): Promise<Record<string, unknown>> {
    return this.cluster.ps(this.name, opts);
  }

  async events(
    opts: { fromStep?: number; toStep?: number } = {},
  ): Promise<Array<Record<string, unknown>>> {
    return this.cluster.events(this.name, opts);
  }
}
