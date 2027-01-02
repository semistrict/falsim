/**
 * Async HTTP NDJSON backend for Hotbed's L0 bare-metal Falsim bridge.
 * Parity with `crates/falsim-core/src/hotbed_backend.rs` and `crates/falsim-test/src/hotbed.rs`.
 */

import { parseReportJson } from "./reportJson.js";
import fs from "node:fs";
import path from "node:path";

import { toPathString } from "./paths.js";
import {
  ClusterError,
  type ClusterRunResult,
  type ClusterSpecFile,
  type ExploreReport,
  type ExploreWireOptions,
  type PathInput,
  type RunWireOptions,
} from "./types.js";

export const ENV_BACKEND = "FALSIM_BACKEND";
export const ENV_HOTBED_URL = "HOTBED_FALSIM_URL";
export const ENV_HOTBED_PROGRESS_URL = "HOTBED_PROGRESS_URL";

const KIND_PROBE = 1;
const KIND_MAX = 4;
const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

export type FalsimBackend = "local" | "hotbed";

/** Structured managed-artifact reference matching Hotbed's `ManagedArtifact` schema. */
export interface HotbedManagedArtifact {
  url: string;
  sha256: string;
  version?: string;
}

/** Structured wire `override` payload sent to Hotbed's L0 Falsim bridge. */
export interface HotbedArtifactOverrides {
  falsim?: HotbedManagedArtifact;
  kernel?: HotbedManagedArtifact;
  initrd?: HotbedManagedArtifact;
}

/** Input accepted per artifact override slot (structured object or string shorthand). */
export type HotbedArtifactOverrideInput = HotbedManagedArtifact | string | null | undefined;

/** Caller-facing override map accepting structured artifacts or string shorthands. */
export interface HotbedOverride {
  falsim?: HotbedArtifactOverrideInput;
  kernel?: HotbedArtifactOverrideInput;
  initrd?: HotbedArtifactOverrideInput;
}

/** Per-shard placement entry reported in Hotbed `started` NDJSON events. */
export interface HotbedShardInfo {
  shard: number;
  node: string;
  state: string;
}

/** Initial `started` event emitted by Hotbed's `/explore` and `/run` NDJSON stream. */
export interface HotbedStartedEvent {
  type: "started";
  run_id: string;
  shards?: HotbedShardInfo[];
}

/** Live `progress` event emitted by Hotbed's `/explore` and `/run` NDJSON stream. */
export interface HotbedProgressEvent {
  type: "progress";
  branches: number;
  passed: number;
  failed: number;
  branches_per_sec: number;
  features: number;
  elapsed_ms: number;
  status?: string;
}

export type StartedCallback = (event: HotbedStartedEvent) => void | Promise<void>;
export type ProgressCallback = (event: HotbedProgressEvent) => void | Promise<void>;

/** Configuration for forwarding Hotbed L0 stream telemetry to `$HOTBED_PROGRESS_URL`. */
export interface HotbedProgressForwardOptions {
  /** Override `$HOTBED_PROGRESS_URL`. */
  url?: string | null;
  /** Short label prefix included in status messages (defaults to `spec.name`). */
  label?: string;
  /** Expected wall-time budget in milliseconds used to compute percent complete. */
  budgetMs?: number;
  /** Minimum interval in milliseconds between forwarded progress updates (default: 10000). */
  minIntervalMs?: number;
}

/** Wire payload for `POST $HOTBED_FALSIM_URL/explore`. */
export interface HotbedExploreRequest {
  spec: ClusterSpecFile;
  options: ExploreWireOptions;
  known_probes: string[];
  shards: number;
  arch?: string;
  node?: string;
  mem_bytes?: number;
  cpus?: number;
  timeout_seconds?: number;
  want_report_html?: boolean;
  want_repro?: boolean;
  override?: HotbedArtifactOverrides;
}

/** Wire payload for `POST $HOTBED_FALSIM_URL/run`. */
export interface HotbedRunRequest {
  spec: ClusterSpecFile;
  options: RunWireOptions;
  arch?: string;
  node?: string;
  mem_bytes?: number;
  cpus?: number;
  timeout_seconds?: number;
  override?: HotbedArtifactOverrides;
}

/** Options for `HotbedBackend.explore()`. */
export interface HotbedExploreOptions {
  knownProbes?: readonly string[];
  shards?: number;
  arch?: string;
  node?: string;
  memBytes?: number;
  cpus?: number;
  timeoutSeconds?: number;
  wantReportHtml?: boolean;
  wantRepro?: boolean;
  override?: HotbedOverride | HotbedArtifactOverrides | null;
  reportOut?: PathInput;
  reportHtml?: PathInput;
  reproOut?: PathInput;
  onStarted?: StartedCallback;
  onProgress?: ProgressCallback;
  forwardProgress?: boolean | HotbedProgressForwardOptions;
}

/** Options for `HotbedBackend.run()`. */
export interface HotbedRunOptions {
  arch?: string;
  node?: string;
  memBytes?: number;
  cpus?: number;
  timeoutSeconds?: number;
  override?: HotbedOverride | HotbedArtifactOverrides | null;
  onStarted?: StartedCallback;
  onProgress?: ProgressCallback;
  forwardProgress?: boolean | HotbedProgressForwardOptions;
}

/** Resolves the execution backend (`"local"` or `"hotbed"`). */
export function resolveBackend(explicit?: string | null): FalsimBackend {
  const raw =
    explicit !== undefined && explicit !== null && explicit.trim()
      ? explicit
      : (process.env[ENV_BACKEND] ?? "local");
  const normalized = raw.trim().toLowerCase() || "local";
  if (normalized !== "local" && normalized !== "hotbed") {
    throw new ClusterError(
      `unknown Falsim backend ${JSON.stringify(raw)} (expected 'local' or 'hotbed')`,
    );
  }
  return normalized;
}

/** Resolves Hotbed's in-VM Falsim bridge base URL. */
export function resolveHotbedUrl(explicit?: string | null): string {
  const raw =
    explicit !== undefined && explicit !== null && explicit.trim()
      ? explicit
      : (process.env[ENV_HOTBED_URL] ?? "");
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) {
    throw new ClusterError(`${ENV_HOTBED_URL} is not set (required when using backend='hotbed')`);
  }
  return trimmed;
}

/**
 * Parses a Hotbed `ManagedArtifact` override from a structured object, JSON
 * string (`{"url","sha256","version"?}`), `URL#SHA256` shorthand, or
 * comma-separated `URL,SHA256` / `VERSION,URL,SHA256` shorthand.
 */
export function parseHotbedOverride(
  raw: HotbedArtifactOverrideInput,
  label = "override",
): HotbedManagedArtifact | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw === "object") {
    if (Array.isArray(raw)) {
      throw new ClusterError(`${label} must be a ManagedArtifact object or string`);
    }
    const rec = raw as unknown as Record<string, unknown>;
    const sha = typeof rec.sha256 === "string" ? rec.sha256.trim() : "";
    if (!sha) {
      throw new ClusterError(`${label} must include non-empty 'sha256'`);
    }
    const url = typeof rec.url === "string" ? rec.url.trim() : "";
    const version =
      typeof rec.version === "string" && rec.version.trim() ? rec.version.trim() : undefined;
    const out: HotbedManagedArtifact = { url, sha256: sha };
    if (version !== undefined) out.version = version;
    return out;
  }

  const text = raw.trim();
  if (!text) return null;

  if (text.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      throw new ClusterError(
        `invalid JSON for ${label}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new ClusterError(`${label} JSON must be an object`);
    }
    const rec = parsed as Record<string, unknown>;
    const sha = typeof rec.sha256 === "string" ? rec.sha256.trim() : "";
    if (!sha) {
      throw new ClusterError(`${label} JSON must include non-empty 'sha256'`);
    }
    const url = typeof rec.url === "string" ? rec.url.trim() : "";
    const version =
      typeof rec.version === "string" && rec.version.trim() ? rec.version.trim() : undefined;
    const out: HotbedManagedArtifact = { url, sha256: sha };
    if (version !== undefined) out.version = version;
    return out;
  }

  const hashIdx = text.lastIndexOf("#");
  if (hashIdx !== -1) {
    const url = text.slice(0, hashIdx).trim();
    const sha = text
      .slice(hashIdx + 1)
      .trim()
      .toLowerCase();
    if (!url || !SHA256_HEX_RE.test(sha)) {
      throw new ClusterError(
        `${label} requires a valid URL and 64-hex SHA-256 (got ${JSON.stringify(raw)})`,
      );
    }
    return { url, sha256: sha };
  }

  const parts = text.split(",").map((p) => p.trim());
  if (parts.length === 2 && parts[0] && SHA256_HEX_RE.test(parts[1])) {
    return { url: parts[0], sha256: parts[1].toLowerCase() };
  }
  if (parts.length === 3 && parts[0] && parts[1] && SHA256_HEX_RE.test(parts[2])) {
    return { version: parts[0], url: parts[1], sha256: parts[2].toLowerCase() };
  }

  throw new ClusterError(
    `${label} must be JSON, URL#SHA256, URL,SHA256, or VERSION,URL,SHA256 (got ${JSON.stringify(raw)})`,
  );
}

/** Normalizes a caller-supplied override map into Hotbed's structured wire schema. */
export function normalizeHotbedOverrides(
  override?: HotbedOverride | HotbedArtifactOverrides | null,
): HotbedArtifactOverrides | undefined {
  if (!override) return undefined;
  const out: HotbedArtifactOverrides = {};
  const falsim = parseHotbedOverride(override.falsim, "override.falsim");
  if (falsim) out.falsim = falsim;
  const kernel = parseHotbedOverride(override.kernel, "override.kernel");
  if (kernel) out.kernel = kernel;
  const initrd = parseHotbedOverride(override.initrd, "override.initrd");
  if (initrd) out.initrd = initrd;
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * Estimates the cgroup v2 `memory.high` reservation (in bytes) for a Hotbed L0
 * Falsim shard running `jobs` parallel workers over `spec`.
 *
 * Each worker holds guest RAM, RAM-backed `/data` disks, warm-root snapshot
 * state, and CoW pages; undersizing causes cgroup v2 throttling without
 * OOM-killing.
 */
export function estimateHotbedMemBytes(spec: ClusterSpecFile, jobs = 1): number {
  const defaultMem = Math.trunc(spec.mem_mib ?? 256);
  let perWorkerMib = 0;
  for (const node of spec.nodes ?? []) {
    perWorkerMib += Math.trunc(node.mem_mib ?? defaultMem);
    perWorkerMib += Math.trunc(node.disk_mib ?? 0);
  }
  const effectiveJobs = Math.max(1, Math.trunc(jobs || 1));
  const estMib = Math.floor((perWorkerMib * effectiveJobs * 3) / 2) + 1024;
  return Math.max(4 * GIB, Math.min(32 * GIB, estMib * MIB));
}

/**
 * Sends an advisory live-progress update to `$HOTBED_PROGRESS_URL` (no-op when
 * unset; network errors are swallowed so telemetry never fails a simulation).
 */
export async function emitHotbedProgress(
  status: string,
  percent: number | null = null,
  opts: { url?: string | null; timeoutMs?: number } = {},
): Promise<void> {
  const rawUrl = opts.url !== undefined ? opts.url : process.env[ENV_HOTBED_PROGRESS_URL];
  const url = rawUrl?.trim();
  if (!url) return;
  const bodyObj: Record<string, unknown> = { status };
  if (percent !== null && Number.isFinite(percent)) {
    bodyObj.percent = Math.max(0, Math.min(100, Math.trunc(percent)));
  }
  const controller = new AbortController();
  const timeoutMs = Math.max(100, Math.trunc(opts.timeoutMs ?? 2000));
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bodyObj),
      signal: controller.signal,
    });
  } catch {
    // Telemetry is advisory; never fail exploration if progress reporting drops.
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Reads probe site names from a 64-bit ELF's `falsim_sites` section (both
 * little-endian and big-endian ELF64), aligning with
 * `falsim_core::coverage::sites_in_elf`.
 */
export function extractProbeSitesFromElf(filePath: PathInput): string[] {
  const rawPath = toPathString(filePath);
  const data = fs.readFileSync(rawPath);
  if (
    data.length < 64 ||
    data[0] !== 0x7f ||
    data[1] !== 0x45 ||
    data[2] !== 0x4c ||
    data[3] !== 0x46 ||
    data[4] !== 0x02 ||
    (data[5] !== 0x01 && data[5] !== 0x02)
  ) {
    throw new ClusterError(`${JSON.stringify(rawPath)}: not a 64-bit ELF`);
  }
  const bigEndian = data[5] === 0x02;
  const fileLen = BigInt(data.length);

  const readU16 = (buf: Buffer, off: number): number =>
    bigEndian ? buf.readUInt16BE(off) : buf.readUInt16LE(off);
  const readU32 = (buf: Buffer, off: number): number =>
    bigEndian ? buf.readUInt32BE(off) : buf.readUInt32LE(off);
  const readU64 = (buf: Buffer, off: number): bigint =>
    bigEndian ? buf.readBigUInt64BE(off) : buf.readBigUInt64LE(off);

  const span = (off: bigint, length: bigint): Buffer => {
    if (off < 0n || length < 0n || off + length > fileLen) {
      throw new ClusterError(
        `${JSON.stringify(rawPath)}: ELF section offset/size extends past end of file`,
      );
    }
    return data.subarray(Number(off), Number(off + length));
  };

  const shoff = readU64(data, 0x28);
  const shentsize = readU16(data, 0x3a);
  const shnum = readU16(data, 0x3c);
  const shstrndx = readU16(data, 0x3e);

  if (shentsize < 0x28) {
    throw new ClusterError(
      `${JSON.stringify(rawPath)}: invalid ELF section header size ${shentsize}`,
    );
  }
  if (shstrndx >= shnum) {
    throw new ClusterError(`${JSON.stringify(rawPath)}: invalid shstrndx ${shstrndx}`);
  }

  const section = (index: number): { nameOff: number; off: bigint; size: bigint } => {
    const at = shoff + BigInt(index) * BigInt(shentsize);
    const hdr = span(at, 0x28n);
    return {
      nameOff: readU32(hdr, 0),
      off: readU64(hdr, 0x18),
      size: readU64(hdr, 0x20),
    };
  };

  const strSec = section(shstrndx);
  const strtab = span(strSec.off, strSec.size);

  const probes = new Set<string>();
  for (let i = 0; i < shnum; i += 1) {
    const sec = section(i);
    if (sec.nameOff >= strtab.length) continue;
    const nul = strtab.indexOf(0, sec.nameOff);
    const secName = strtab.subarray(sec.nameOff, nul === -1 ? strtab.length : nul).toString("utf8");
    if (secName !== "falsim_sites") continue;

    const secData = span(sec.off, sec.size);
    let start = 0;
    while (start < secData.length) {
      const end = secData.indexOf(0, start);
      const sliceEnd = end === -1 ? secData.length : end;
      if (sliceEnd - start > 1) {
        const kind = secData[start];
        if ((kind & (KIND_PROBE | KIND_MAX)) !== 0) {
          probes.add(secData.subarray(start + 1, sliceEnd).toString("utf8"));
        }
      }
      if (end === -1) break;
      start = end + 1;
    }
  }
  return Array.from(probes).sort();
}

/** Combines explicit `knownProbes` with probe names extracted from ELF binaries. */
export function collectKnownProbes(opts: {
  knownProbes?: readonly string[];
  sitesFrom?: readonly PathInput[];
}): string[] {
  const merged = new Set<string>();
  if (opts.knownProbes) {
    for (const p of opts.knownProbes) {
      if (p) merged.add(String(p));
    }
  }
  if (opts.sitesFrom) {
    for (const binPath of opts.sitesFrom) {
      for (const p of extractProbeSitesFromElf(binPath)) {
        merged.add(p);
      }
    }
  }
  return Array.from(merged).sort();
}

function artifactUrl(baseUrl: string, runId: string, artifactRef: string): string {
  const trimmed = artifactRef.trim();
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    return trimmed;
  }
  const clean = trimmed.replace(/^\/+/, "");
  if (clean.startsWith("runs/")) {
    return `${baseUrl}/${clean}`;
  }
  return `${baseUrl}/runs/${runId}/artifacts/${clean}`;
}

function resolveArtifactRef(
  artifacts: Record<string, unknown>,
  dottedKey: string,
  underscoredKey: string,
): string | null {
  const dotted = artifacts[dottedKey];
  if (typeof dotted === "string" && dotted.trim()) return dotted.trim();
  const underscored = artifacts[underscoredKey];
  if (typeof underscored === "string" && underscored.trim()) return underscored.trim();
  return null;
}

function resolveReproDest(dest: PathInput): string {
  const destPath = toPathString(dest);
  try {
    if (fs.existsSync(destPath) && fs.statSync(destPath).isDirectory()) {
      return path.join(destPath, "repro.json");
    }
  } catch {
    // Path does not exist yet; treat as a file path.
  }
  return destPath;
}

function writeBytesAtomic(dest: PathInput, payload: Uint8Array): string {
  const destPath = toPathString(dest);
  const dir = path.dirname(destPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.${path.basename(destPath)}.${process.pid}.${Date.now()}.tmp`);
  try {
    const fd = fs.openSync(tmpPath, "w");
    try {
      fs.writeFileSync(fd, payload);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, destPath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup error.
    }
    throw err;
  }
  return destPath;
}

async function downloadArtifact(url: string, dest: PathInput): Promise<string> {
  const res = await fetch(url, { method: "GET" });
  if (!res.ok) {
    const text = (await res.text()).slice(0, 4096).trim();
    throw new ClusterError(
      `downloading Hotbed artifact ${url} failed (HTTP ${res.status}): ${text}`,
    );
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  return writeBytesAtomic(dest, buf);
}

function parseShardInfos(raw: unknown): HotbedShardInfo[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  return raw
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
    .map((item) => ({
      shard: Number(item.shard ?? 0),
      node: String(item.node ?? ""),
      state: String(item.state ?? ""),
    }));
}

/** Client for Hotbed's L0 bare-metal Falsim HTTP NDJSON bridge. */
export class HotbedBackend {
  public readonly baseUrl: string;

  constructor(baseUrl?: string | null) {
    this.baseUrl = resolveHotbedUrl(baseUrl);
  }

  private async postNdjsonStream<TReport>(
    endpointPath: string,
    payload: Record<string, unknown>,
    callbacks: {
      onStarted?: StartedCallback;
      onProgress?: ProgressCallback;
      forwardProgress?: boolean | HotbedProgressForwardOptions;
      defaultLabel?: string;
      defaultBudgetMs?: number;
    } = {},
  ): Promise<{
    runId: string;
    report: TReport;
    artifacts: Record<string, unknown>;
  }> {
    const url = `${this.baseUrl}/${endpointPath.replace(/^\/+/, "")}`;
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/x-ndjson",
      },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const errText = (await res.text()).slice(0, 8192).trim();
      throw new ClusterError(`POST ${url} returned HTTP ${res.status}: ${errText}`);
    }
    if (!res.body) {
      throw new ClusterError(`POST ${url} returned an empty response body`);
    }

    const fwdCfg: HotbedProgressForwardOptions | null =
      callbacks.forwardProgress === true
        ? {}
        : callbacks.forwardProgress && typeof callbacks.forwardProgress === "object"
          ? callbacks.forwardProgress
          : null;
    const fwdLabel = fwdCfg?.label || callbacks.defaultLabel || "falsim";
    const fwdBudgetMs = fwdCfg?.budgetMs ?? callbacks.defaultBudgetMs;
    const fwdMinIntervalMs = Math.max(0, Math.trunc(fwdCfg?.minIntervalMs ?? 10_000));
    let lastFwdMs = 0;

    const decoder = new TextDecoder();
    let buffer = "";
    let runId = "";
    let finalReport: TReport | null = null;
    let finalArtifacts: Record<string, unknown> = {};

    const processLine = async (rawLine: string) => {
      const line = rawLine.trim();
      if (!line) return;
      let ev: Record<string, unknown>;
      try {
        ev = parseReportJson(line) as Record<string, unknown>;
      } catch (err) {
        throw new ClusterError(
          `invalid NDJSON from ${url}: ${String(err)}: ${JSON.stringify(line)}`,
        );
      }
      const evType = ev.type;
      if (evType === "started") {
        if (typeof ev.run_id === "string" && ev.run_id) runId = ev.run_id;
        const startedEv: HotbedStartedEvent = {
          type: "started",
          run_id: runId,
        };
        const shards = parseShardInfos(ev.shards);
        if (shards !== undefined) startedEv.shards = shards;
        if (fwdCfg) {
          void emitHotbedProgress(`${fwdLabel}: started (${runId || "pending"})`, 0, {
            url: fwdCfg.url,
          });
        }
        if (callbacks.onStarted) await callbacks.onStarted(startedEv);
      } else if (evType === "progress") {
        const progressEv: HotbedProgressEvent = {
          type: "progress",
          branches: Number(ev.branches ?? 0),
          passed: Number(ev.passed ?? 0),
          failed: Number(ev.failed ?? 0),
          branches_per_sec: Number(ev.branches_per_sec ?? 0),
          features: Number(ev.features ?? 0),
          elapsed_ms: Number(ev.elapsed_ms ?? 0),
        };
        if (typeof ev.status === "string" && ev.status) {
          progressEv.status = ev.status;
        }
        if (fwdCfg) {
          const nowMs = Date.now();
          if (nowMs - lastFwdMs >= fwdMinIntervalMs) {
            lastFwdMs = nowMs;
            const pct =
              fwdBudgetMs && fwdBudgetMs > 0
                ? Math.min(99, Math.trunc((progressEv.elapsed_ms / fwdBudgetMs) * 100))
                : null;
            void emitHotbedProgress(
              `${fwdLabel}: ${progressEv.branches} branches (${progressEv.branches_per_sec.toFixed(1)}/s, ${progressEv.features} feat)`,
              pct,
              { url: fwdCfg.url },
            );
          }
        }
        if (callbacks.onProgress) await callbacks.onProgress(progressEv);
      } else if (evType === "result") {
        if (typeof ev.run_id === "string" && ev.run_id) runId = ev.run_id;
        if (!ev.report || typeof ev.report !== "object") {
          throw new ClusterError("Hotbed bridge result missing report object");
        }
        finalReport = ev.report as TReport;
        if (ev.artifacts && typeof ev.artifacts === "object") {
          finalArtifacts = ev.artifacts as Record<string, unknown>;
        }
        if (fwdCfg) {
          void emitHotbedProgress(`${fwdLabel}: completed (${runId || "done"})`, 100, {
            url: fwdCfg.url,
          });
        }
      } else if (evType === "error") {
        const code = ev.code ? `[${String(ev.code)}] ` : "";
        const msg = ev.message ? String(ev.message) : "unknown error";
        throw new ClusterError(`Hotbed L0 execution failed: ${code}${msg}`);
      }
    };

    const reader = res.body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let nl = buffer.indexOf("\n");
        while (nl !== -1) {
          const line = buffer.slice(0, nl);
          buffer = buffer.slice(nl + 1);
          await processLine(line);
          nl = buffer.indexOf("\n");
        }
      }
      buffer += decoder.decode();
      if (buffer.trim()) {
        await processLine(buffer);
      }
    } finally {
      reader.releaseLock();
    }

    if (finalReport === null) {
      throw new ClusterError(`POST ${url} stream ended without a terminal 'result' event`);
    }
    return { runId, report: finalReport, artifacts: finalArtifacts };
  }

  async explore(
    spec: ClusterSpecFile,
    options: ExploreWireOptions,
    opts: HotbedExploreOptions = {},
  ): Promise<ExploreReport> {
    if (spec.nodes.some((node) => node.mounts?.length)) {
      throw new ClusterError("VirtioFS source mounts require backend='local'");
    }
    const requestPayload: HotbedExploreRequest = {
      spec,
      options: { ...options },
      known_probes: [...(opts.knownProbes ?? [])],
      shards: Math.max(1, Math.trunc(opts.shards ?? 1)),
    };
    if (opts.arch !== undefined && opts.arch.trim()) {
      requestPayload.arch = opts.arch.trim();
    }
    if (opts.node !== undefined && opts.node.trim()) {
      requestPayload.node = opts.node.trim();
    }
    if (opts.memBytes !== undefined) {
      requestPayload.mem_bytes = Math.trunc(opts.memBytes);
    }
    if (opts.cpus !== undefined) {
      requestPayload.cpus = Math.trunc(opts.cpus);
    }
    if (opts.timeoutSeconds !== undefined) {
      requestPayload.timeout_seconds = Math.trunc(opts.timeoutSeconds);
    }
    const wantReportHtml =
      opts.wantReportHtml ?? (opts.reportHtml !== undefined || Boolean(options.want_report_html));
    const wantRepro =
      opts.wantRepro ?? (opts.reproOut !== undefined || Boolean(options.want_repro));
    if (wantReportHtml) requestPayload.want_report_html = true;
    if (wantRepro) requestPayload.want_repro = true;

    const normalizedOverride = normalizeHotbedOverrides(opts.override);
    if (normalizedOverride) {
      requestPayload.override = normalizedOverride;
    }

    const { runId, report, artifacts } = await this.postNdjsonStream<ExploreReport>(
      "/explore",
      requestPayload as unknown as Record<string, unknown>,
      {
        onStarted: opts.onStarted,
        onProgress: opts.onProgress,
        forwardProgress: opts.forwardProgress,
        defaultLabel: `falsim ${spec.name || "explore"}`,
        defaultBudgetMs:
          typeof options.time_budget_ms === "number" ? options.time_budget_ms : undefined,
      },
    );

    if (opts.reportHtml !== undefined) {
      const htmlRef = resolveArtifactRef(artifacts, "report.html", "report_html");
      if (htmlRef) {
        const url = artifactUrl(this.baseUrl, runId, htmlRef);
        report.report_html_path = await downloadArtifact(url, opts.reportHtml);
      }
    }
    if (opts.reproOut !== undefined) {
      const reproRef = resolveArtifactRef(artifacts, "repro.json", "repro_json");
      if (reproRef) {
        const url = artifactUrl(this.baseUrl, runId, reproRef);
        report.reproducer_path = await downloadArtifact(url, resolveReproDest(opts.reproOut));
      }
    }
    if (opts.reportOut !== undefined) {
      writeBytesAtomic(opts.reportOut, Buffer.from(`${JSON.stringify(report, null, 2)}\n`, "utf8"));
    }
    return report;
  }

  async run(
    spec: ClusterSpecFile,
    options: RunWireOptions = {},
    opts: HotbedRunOptions = {},
  ): Promise<ClusterRunResult> {
    if (spec.nodes.some((node) => node.mounts?.length)) {
      throw new ClusterError("VirtioFS source mounts require backend='local'");
    }
    const requestPayload: HotbedRunRequest = {
      spec,
      options: { ...options },
    };
    if (opts.arch !== undefined && opts.arch.trim()) {
      requestPayload.arch = opts.arch.trim();
    }
    if (opts.node !== undefined && opts.node.trim()) {
      requestPayload.node = opts.node.trim();
    }
    if (opts.memBytes !== undefined) {
      requestPayload.mem_bytes = Math.trunc(opts.memBytes);
    }
    if (opts.cpus !== undefined) {
      requestPayload.cpus = Math.trunc(opts.cpus);
    }
    if (opts.timeoutSeconds !== undefined) {
      requestPayload.timeout_seconds = Math.trunc(opts.timeoutSeconds);
    }
    const normalizedOverride = normalizeHotbedOverrides(opts.override);
    if (normalizedOverride) {
      requestPayload.override = normalizedOverride;
    }

    const { report } = await this.postNdjsonStream<ClusterRunResult>(
      "/run",
      requestPayload as unknown as Record<string, unknown>,
      {
        onStarted: opts.onStarted,
        onProgress: opts.onProgress,
        forwardProgress: opts.forwardProgress,
        defaultLabel: `falsim ${spec.name || "run"}`,
        defaultBudgetMs:
          typeof options.wall_timeout_ms === "number" ? options.wall_timeout_ms : undefined,
      },
    );
    return report;
  }
}
