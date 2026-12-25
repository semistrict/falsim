import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

export interface FalsumPaths {
  repoRoot: string;
  uiRoot: string;
  falsumBin: string;
  kernelPath: string | null;
  initrdPath: string | null;
  falsumHome: string;
  protoPath: string;
  campaignsDir: string;
  uiInfoPath: string;
  uiSpecsDir: string;
  uiCampaignsDir: string;
  uiExportsDir: string;
  uiTmpDir: string;
  presetsDir: string;
}

function findRepoRoot(): string {
  const cwd = process.cwd();
  const candidates = [
    process.env.FALSUM_REPO_ROOT,
    cwd,
    path.resolve(cwd, ".."),
    path.resolve(cwd, "../.."),
  ].filter(Boolean) as string[];

  for (const dir of candidates) {
    if (
      fs.existsSync(path.join(dir, "proto", "falsum", "cluster", "v1", "cluster.proto")) &&
      fs.existsSync(path.join(dir, "Cargo.toml"))
    ) {
      return dir;
    }
  }
  return path.resolve(cwd, "..");
}

function findOnPath(binName: string): string | null {
  try {
    const out = execFileSync("which", [binName], { encoding: "utf8", timeout: 2000 }).trim();
    return out || null;
  } catch {
    return null;
  }
}

function resolveFalsumBin(repoRoot: string): string {
  const candidates = [
    process.env.FALSUM_BIN,
    path.join(repoRoot, "target", "debug", "falsum"),
    path.join(repoRoot, "target", "release", "falsum"),
    findOnPath("falsum"),
  ].filter(Boolean) as string[];

  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return path.join(repoRoot, "target", "debug", "falsum");
}

function resolveGuestArtifacts(
  repoRoot: string,
  falsumBin: string,
): { kernelPath: string | null; initrdPath: string | null } {
  const kernelFilename = process.arch === "arm64" ? "Image" : "vmlinux";
  const binDir = path.dirname(falsumBin);

  const kernelCandidates = [
    process.env.FALSUM_KERNEL,
    path.join(repoRoot, "target", "hvf-test-artifacts", kernelFilename),
    path.join(binDir, "..", "share", "falsum", kernelFilename),
  ].filter(Boolean) as string[];

  const initrdCandidates = [
    process.env.FALSUM_INITRD,
    path.join(repoRoot, "target", "hvf-test-artifacts", "initrd"),
    path.join(binDir, "..", "share", "falsum", "initrd"),
  ].filter(Boolean) as string[];

  const kernelPath = kernelCandidates.find((p) => fs.existsSync(p)) ?? null;
  const initrdPath = initrdCandidates.find((p) => fs.existsSync(p)) ?? null;
  return { kernelPath, initrdPath };
}

function resolveFalsumHome(): string {
  if (process.env.FALSUM_HOME && process.env.FALSUM_HOME.trim()) {
    return process.env.FALSUM_HOME.trim();
  }
  if (process.env.XDG_DATA_HOME && process.env.XDG_DATA_HOME.trim()) {
    return path.join(process.env.XDG_DATA_HOME.trim(), "falsum");
  }
  return path.join(os.homedir(), ".local", "share", "falsum");
}

export function getFalsumPaths(): FalsumPaths {
  const repoRoot = findRepoRoot();
  const uiRoot = path.join(repoRoot, "ui");
  const falsumBin = resolveFalsumBin(repoRoot);
  const { kernelPath, initrdPath } = resolveGuestArtifacts(repoRoot, falsumBin);
  const falsumHome = resolveFalsumHome();

  const campaignsDir = path.join(falsumHome, "campaigns");
  const uiInfoPath = path.join(falsumHome, "ui.json");
  const uiSpecsDir = path.join(falsumHome, "ui-specs");
  const uiCampaignsDir = path.join(falsumHome, "ui-campaigns");
  const uiExportsDir = path.join(falsumHome, "ui-exports");
  const uiTmpDir = path.join(falsumHome, "tmp", "ui");

  for (const d of [campaignsDir, uiSpecsDir, uiCampaignsDir, uiExportsDir, uiTmpDir]) {
    fs.mkdirSync(d, { recursive: true });
  }

  return {
    repoRoot,
    uiRoot,
    falsumBin,
    kernelPath,
    initrdPath,
    falsumHome,
    protoPath: path.join(repoRoot, "proto", "falsum", "cluster", "v1", "cluster.proto"),
    campaignsDir,
    uiInfoPath,
    uiSpecsDir,
    uiCampaignsDir,
    uiExportsDir,
    uiTmpDir,
    presetsDir: path.join(uiRoot, "presets"),
  };
}

export function buildFalsumEnv(paths?: FalsumPaths): NodeJS.ProcessEnv {
  const p = paths ?? getFalsumPaths();
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    FALSUM_HOME: p.falsumHome,
    NO_COLOR: "1",
  };
  if (p.kernelPath) env.FALSUM_KERNEL = p.kernelPath;
  if (p.initrdPath) env.FALSUM_INITRD = p.initrdPath;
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

export function isPathWithin(candidate: string, allowedRoots: string[]): boolean {
  const resolved = path.resolve(candidate);
  return allowedRoots.some((root) => {
    const absRoot = path.resolve(root);
    return resolved === absRoot || resolved.startsWith(absRoot + path.sep);
  });
}
