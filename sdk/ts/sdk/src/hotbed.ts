/**
 * Async HTTP NDJSON backend for Hotbed's L0 bare-metal Falsim bridge.
 * Parity with `sdk/python/falsim/hotbed.py`.
 */

import fs from "node:fs";
import path from "node:path";

import { toPathString } from "./paths.js";
import { ClusterError, type PathInput } from "./types.js";

export const ENV_BACKEND = "FALSIM_BACKEND";
export const ENV_HOTBED_URL = "HOTBED_FALSIM_URL";

const KIND_PROBE = 1;
const KIND_MAX = 4;

export type FalsimBackend = "local" | "hotbed";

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
    throw new ClusterError(
      `${ENV_HOTBED_URL} is not set (required when using backend='hotbed')`,
    );
  }
  return trimmed;
}

/**
 * Reads probe site names from a 64-bit little-endian ELF's `falsim_sites`
 * section, matching `falsim_core::coverage::sites_in_elf` byte-for-byte.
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
    data[5] !== 0x01
  ) {
    throw new ClusterError(`${JSON.stringify(rawPath)}: not a little-endian 64-bit ELF`);
  }

  const span = (off: number, length: number): Buffer => {
    const end = off + length;
    if (off < 0 || length < 0 || end > data.length) {
      throw new ClusterError(
        `${JSON.stringify(rawPath)}: ELF section offset/size extends past end of file`,
      );
    }
    return data.subarray(off, end);
  };

  const shoff = Number(data.readBigUInt64LE(0x28));
  const shentsize = data.readUInt16LE(0x3a);
  const shnum = data.readUInt16LE(0x3c);
  const shstrndx = data.readUInt16LE(0x3e);

  const section = (index: number): { nameOff: number; off: number; size: number } => {
    const at = shoff + index * shentsize;
    const hdr = span(at, 0x28);
    return {
      nameOff: hdr.readUInt32LE(0),
      off: Number(hdr.readBigUInt64LE(0x18)),
      size: Number(hdr.readBigUInt64LE(0x20)),
    };
  };

  if (shstrndx >= shnum) {
    throw new ClusterError(`${JSON.stringify(rawPath)}: invalid shstrndx ${shstrndx}`);
  }
  const strSec = section(shstrndx);
  const strtab = span(strSec.off, strSec.size);

  const probes = new Set<string>();
  for (let i = 0; i < shnum; i += 1) {
    const sec = section(i);
    if (sec.nameOff >= strtab.length) continue;
    const nul = strtab.indexOf(0, sec.nameOff);
    const secName = strtab
      .subarray(sec.nameOff, nul === -1 ? strtab.length : nul)
      .toString("utf8");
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

function writeBytesAtomic(dest: PathInput, payload: Uint8Array): string {
  const destPath = toPathString(dest);
  const dir = path.dirname(destPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(destPath)}.${process.pid}.${Date.now()}.tmp`,
  );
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

export interface HotbedOverride {
  falsim?: string | null;
  kernel?: string | null;
  initrd?: string | null;
}

export type ProgressCallback = (event: Record<string, unknown>) => void | Promise<void>;

/** Client for Hotbed's L0 bare-metal Falsim HTTP NDJSON bridge. */
export class HotbedBackend {
  public readonly baseUrl: string;

  constructor(baseUrl?: string | null) {
    this.baseUrl = resolveHotbedUrl(baseUrl);
  }

  private async postNdjsonStream(
    endpointPath: string,
    payload: Record<string, unknown>,
    onProgress?: ProgressCallback,
  ): Promise<{
    runId: string;
    report: Record<string, unknown>;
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

    const decoder = new TextDecoder();
    let buffer = "";
    let runId = "";
    let finalReport: Record<string, unknown> | null = null;
    let finalArtifacts: Record<string, unknown> = {};

    const processLine = async (rawLine: string) => {
      const line = rawLine.trim();
      if (!line) return;
      let ev: Record<string, unknown>;
      try {
        ev = JSON.parse(line) as Record<string, unknown>;
      } catch (err) {
        throw new ClusterError(
          `invalid NDJSON from ${url}: ${String(err)}: ${JSON.stringify(line)}`,
        );
      }
      const evType = ev.type;
      if (evType === "started") {
        if (typeof ev.run_id === "string" && ev.run_id) runId = ev.run_id;
      } else if (evType === "progress") {
        if (onProgress) await onProgress(ev);
      } else if (evType === "result") {
        if (typeof ev.run_id === "string" && ev.run_id) runId = ev.run_id;
        if (!ev.report || typeof ev.report !== "object") {
          throw new ClusterError(`Hotbed bridge result missing report object`);
        }
        finalReport = ev.report as Record<string, unknown>;
        if (ev.artifacts && typeof ev.artifacts === "object") {
          finalArtifacts = ev.artifacts as Record<string, unknown>;
        }
      } else if (evType === "error") {
        const code = ev.code ? `[${ev.code}] ` : "";
        const msg = ev.message || "unknown error";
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
    spec: Record<string, unknown>,
    options: Record<string, unknown>,
    opts: {
      knownProbes?: readonly string[];
      shards?: number;
      override?: HotbedOverride;
      reportOut?: PathInput;
      reportHtml?: PathInput;
      reproOut?: PathInput;
      onProgress?: ProgressCallback;
    } = {},
  ): Promise<Record<string, unknown>> {
    const overridePayload = {
      falsim: opts.override?.falsim ?? null,
      kernel: opts.override?.kernel ?? null,
      initrd: opts.override?.initrd ?? null,
    };
    const requestPayload = {
      spec,
      options: { ...options },
      known_probes: [...(opts.knownProbes ?? [])],
      shards: Math.max(1, Math.trunc(opts.shards ?? 1)),
      override: overridePayload,
    };

    const { runId, report, artifacts } = await this.postNdjsonStream(
      "/explore",
      requestPayload,
      opts.onProgress,
    );

    if (opts.reportHtml !== undefined) {
      const htmlRef = artifacts.report_html;
      if (typeof htmlRef === "string" && htmlRef) {
        const url = artifactUrl(this.baseUrl, runId, htmlRef);
        report.report_html_path = await downloadArtifact(url, opts.reportHtml);
      }
    }
    if (opts.reproOut !== undefined) {
      const reproRef = artifacts.repro_json;
      if (typeof reproRef === "string" && reproRef) {
        const url = artifactUrl(this.baseUrl, runId, reproRef);
        report.reproducer_path = await downloadArtifact(url, opts.reproOut);
      }
    }
    if (opts.reportOut !== undefined) {
      writeBytesAtomic(
        opts.reportOut,
        Buffer.from(`${JSON.stringify(report, null, 2)}\n`, "utf8"),
      );
    }
    return report;
  }

  async run(
    spec: Record<string, unknown>,
    options: Record<string, unknown> = {},
    opts: {
      override?: HotbedOverride;
      onProgress?: ProgressCallback;
    } = {},
  ): Promise<Record<string, unknown>> {
    const overridePayload = {
      falsim: opts.override?.falsim ?? null,
      kernel: opts.override?.kernel ?? null,
      initrd: opts.override?.initrd ?? null,
    };
    const requestPayload = {
      spec,
      options: { ...options },
      override: overridePayload,
    };
    const { report } = await this.postNdjsonStream(
      "/run",
      requestPayload,
      opts.onProgress,
    );
    return report;
  }
}
