import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatNs(ns: number | null | undefined): string {
  if (ns == null || !Number.isFinite(ns)) return "-";
  if (ns < 1_000) return `${ns} ns`;
  if (ns < 1_000_000) return `${(ns / 1_000).toFixed(1)} us`;
  if (ns < 1_000_000_000) return `${(ns / 1_000_000).toFixed(2)} ms`;
  return `${(ns / 1_000_000_000).toFixed(3)} s`;
}

export function formatMs(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return "-";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(2)} s`;
  const m = Math.floor(ms / 60_000);
  const s = ((ms % 60_000) / 1000).toFixed(1);
  return `${m}m ${s}s`;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes)) return "-";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatTimestamp(epochSecs: number | null | undefined): string {
  if (!epochSecs) return "-";
  const d = new Date(epochSecs * 1000);
  return d.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export function shortHash(hash: string | null | undefined, len = 12): string {
  if (!hash) return "-";
  return hash.length > len ? hash.slice(0, len) : hash;
}

export function formatWaitStatus(status: number | null | undefined): string {
  if (status == null) return "-";
  if (status === 0) return "0";
  const sig = status & 0x7f;
  if (sig !== 0) return `sig ${sig}`;
  return String((status >> 8) & 0xff);
}

export function joinGuestPath(dir: string, entry: string): string {
  if (!entry) return dir || "/";
  if (entry.startsWith("/")) return entry;
  const cleanDir = (dir || "/").replace(/\/+$/, "");
  return cleanDir ? `${cleanDir}/${entry}` : `/${entry}`;
}

export function pluralize(count: number, singular: string, plural?: string): string {
  return `${count} ${count === 1 ? singular : (plural ?? `${singular}s`)}`;
}

export function notifyStatusChanged(): void {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("falsim:status-changed"));
  }
}

export function formatHexAsciiRows(hexPreview: string): Array<{
  offset: string;
  hexLeft: string;
  hexRight: string;
  ascii: string;
}> {
  const bytes = hexPreview
    .trim()
    .split(/\s+/)
    .filter((b) => /^[0-9a-fA-F]{2}$/.test(b));
  const rows: Array<{ offset: string; hexLeft: string; hexRight: string; ascii: string }> = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    const left = chunk.slice(0, 8).join(" ").padEnd(23, " ");
    const right = chunk.slice(8, 16).join(" ").padEnd(23, " ");
    const ascii = chunk
      .map((hex) => {
        const code = Number.parseInt(hex, 16);
        return code >= 32 && code <= 126 ? String.fromCharCode(code) : ".";
      })
      .join("");
    rows.push({
      offset: i.toString(16).padStart(4, "0"),
      hexLeft: left,
      hexRight: right,
      ascii,
    });
  }
  return rows;
}
