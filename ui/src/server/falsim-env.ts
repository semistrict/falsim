import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import type { DiskBreakdown } from "@/lib/types";

export interface FalsimPaths {
  repoRoot: string;
  uiRoot: string;
  falsimBin: string;
  kernelPath: string | null;
  initrdPath: string | null;
  falsimHome: string;
  protoPath: string;
  storesDir: string;
  campaignsDir: string;
  uiInfoPath: string;
  uiSpecsDir: string;
  uiCampaignsDir: string;
  uiExportsDir: string;
  uiTmpDir: string;
  presetsDir: string;
}

function isRepoCheckout(dir: string): boolean {
  return (
    fs.existsSync(path.join(dir, "proto", "falsim", "cluster", "v1", "cluster.proto")) &&
    fs.existsSync(path.join(dir, "Cargo.toml"))
  );
}

function findRepoRoot(): string {
  if (process.env.FALSIM_REPO_ROOT && process.env.FALSIM_REPO_ROOT.trim()) {
    return path.resolve(process.env.FALSIM_REPO_ROOT.trim());
  }
  if (process.env.FALSIM_WORKDIR && process.env.FALSIM_WORKDIR.trim()) {
    return path.resolve(process.env.FALSIM_WORKDIR.trim());
  }
  const cwd = process.cwd();
  const candidates = [cwd, path.resolve(cwd, ".."), path.resolve(cwd, "../..")];

  for (const dir of candidates) {
    if (isRepoCheckout(dir)) {
      return dir;
    }
  }
  return cwd;
}

function findOnPath(binName: string): string | null {
  try {
    const out = execFileSync("which", [binName], { encoding: "utf8", timeout: 2000 }).trim();
    return out || null;
  } catch {
    return null;
  }
}

function resolveFalsimBin(repoRoot: string): string {
  const candidates = [
    process.env.FALSIM_BIN,
    path.join(repoRoot, "target", "debug", "falsim"),
    path.join(repoRoot, "target", "release", "falsim"),
    findOnPath("falsim"),
  ].filter(Boolean) as string[];

  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return isRepoCheckout(repoRoot) ? path.join(repoRoot, "target", "debug", "falsim") : "falsim";
}

function resolveAssetsDir(): string | null {
  const raw = process.env.FALSIM_UI_ASSETS_DIR?.trim();
  if (raw) {
    const resolved = path.resolve(raw);
    if (fs.existsSync(resolved)) return resolved;
  }
  return null;
}

function resolveGuestArtifacts(
  repoRoot: string,
  falsimBin: string,
): { kernelPath: string | null; initrdPath: string | null } {
  const kernelFilename = process.arch === "arm64" ? "Image" : "vmlinux";
  const binDir = path.dirname(falsimBin);

  const kernelCandidates = [
    process.env.FALSIM_KERNEL,
    path.join(repoRoot, "target", "hvf-test-artifacts", kernelFilename),
    path.join(binDir, "..", "share", "falsim", kernelFilename),
  ].filter(Boolean) as string[];

  const initrdCandidates = [
    process.env.FALSIM_INITRD,
    path.join(repoRoot, "target", "hvf-test-artifacts", "initrd"),
    path.join(binDir, "..", "share", "falsim", "initrd"),
  ].filter(Boolean) as string[];

  const kernelPath = kernelCandidates.find((p) => fs.existsSync(p)) ?? null;
  const initrdPath = initrdCandidates.find((p) => fs.existsSync(p)) ?? null;
  return { kernelPath, initrdPath };
}

function resolveFalsimHome(): string {
  if (process.env.FALSIM_HOME && process.env.FALSIM_HOME.trim()) {
    return process.env.FALSIM_HOME.trim();
  }
  if (process.env.XDG_DATA_HOME && process.env.XDG_DATA_HOME.trim()) {
    return path.join(process.env.XDG_DATA_HOME.trim(), "falsim");
  }
  return path.join(os.homedir(), ".local", "share", "falsim");
}

export function getFalsimPaths(): FalsimPaths {
  const repoRoot = findRepoRoot();
  const assetsDir = resolveAssetsDir();
  const uiRoot = assetsDir ?? path.join(repoRoot, "ui");
  const falsimBin = resolveFalsimBin(repoRoot);
  const { kernelPath, initrdPath } = resolveGuestArtifacts(repoRoot, falsimBin);
  const falsimHome = resolveFalsimHome();

  const storesDir = path.join(repoRoot, ".falsim");
  const staging = path.join(storesDir, ".staging");
  const campaignsDir = path.join(staging, "campaigns");
  const uiInfoPath = path.join(staging, "ui.json");
  const uiSpecsDir = path.join(staging, "ui-specs");
  const uiCampaignsDir = path.join(staging, "ui-campaigns");
  const uiExportsDir = path.join(staging, "ui-exports");
  const uiTmpDir = path.join(staging, "tmp", "ui");

  for (const d of [campaignsDir, uiSpecsDir, uiCampaignsDir, uiExportsDir, uiTmpDir]) {
    fs.mkdirSync(d, { recursive: true });
  }

  const protoCandidates = [
    process.env.FALSIM_PROTO_PATH?.trim(),
    assetsDir ? path.join(assetsDir, "proto", "falsim", "cluster", "v1", "cluster.proto") : null,
    path.join(repoRoot, "proto", "falsim", "cluster", "v1", "cluster.proto"),
  ].filter(Boolean) as string[];
  const protoPath =
    protoCandidates.find((p) => fs.existsSync(p)) ??
    path.join(repoRoot, "proto", "falsim", "cluster", "v1", "cluster.proto");

  const presetsCandidates = [
    assetsDir ? path.join(assetsDir, "presets") : null,
    path.join(uiRoot, "presets"),
  ].filter(Boolean) as string[];
  const presetsDir = presetsCandidates.find((p) => fs.existsSync(p)) ?? path.join(uiRoot, "presets");

  return {
    repoRoot,
    uiRoot,
    falsimBin,
    kernelPath,
    initrdPath,
    falsimHome,
    protoPath,
    storesDir,
    campaignsDir,
    uiInfoPath,
    uiSpecsDir,
    uiCampaignsDir,
    uiExportsDir,
    uiTmpDir,
    presetsDir,
  };
}

export function buildFalsimEnv(paths?: FalsimPaths): NodeJS.ProcessEnv {
  const p = paths ?? getFalsimPaths();
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    FALSIM_HOME: p.falsimHome,
    NO_COLOR: "1",
  };
  const toolsDir = path.resolve(path.dirname(p.falsimBin), "..", "libexec", "falsim-tools");
  if (fs.existsSync(toolsDir)) {
    const currentPath = env.PATH ?? "";
    const parts = currentPath.split(path.delimiter).filter(Boolean);
    if (!parts.includes(toolsDir)) {
      env.PATH = [toolsDir, ...parts].join(path.delimiter);
    }
  }
  if (p.kernelPath) env.FALSIM_KERNEL = p.kernelPath;
  if (p.initrdPath) env.FALSIM_INITRD = p.initrdPath;
  return env;
}

export function dirSizeBytes(dirPath: string): number {
  if (!fs.existsSync(dirPath)) return 0;
  let total = 0;
  const stack = [dirPath];
  while (stack.length > 0) {
    const current = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      try {
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
          stack.push(full);
        } else if (entry.isFile()) {
          const st = fs.statSync(full);
          total += st.blocks ? st.blocks * 512 : st.size;
        }
      } catch {
        // Ignore transient or unreadable entries.
      }
    }
  }
  return total;
}

/** Count each shared pack and whole OCI blob once, regardless of reference count. */
export function computeDiskBreakdown(paths: FalsimPaths): DiskBreakdown {
  let storeBytes = 0;
  let clustersBytes = 0;
  for (const entry of fs.readdirSync(paths.storesDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith(".")) continue;
    const dir = path.join(paths.storesDir, entry.name);
    const chunks = dirSizeBytes(path.join(dir, "chunks"));
    storeBytes += chunks;
    clustersBytes += Math.max(0, dirSizeBytes(dir) - chunks);
  }
  const stagingBytes = dirSizeBytes(path.join(paths.storesDir, ".staging"));
  const imagesBytes = dirSizeBytes(path.join(paths.falsimHome, "blobs"));
  const ociCacheBytes = Math.max(0, dirSizeBytes(paths.falsimHome) - imagesBytes);
  const totalBytes = clustersBytes + storeBytes + stagingBytes + imagesBytes + ociCacheBytes;
  return { clustersBytes, storeBytes, stagingBytes, imagesBytes, ociCacheBytes, totalBytes };
}

export function isPathWithin(candidate: string, allowedRoots: string[]): boolean {
  const resolved = path.resolve(candidate);
  return allowedRoots.some((root) => {
    const absRoot = path.resolve(root);
    return resolved === absRoot || resolved.startsWith(absRoot + path.sep);
  });
}
