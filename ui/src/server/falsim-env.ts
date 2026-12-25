import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

export interface FalsimPaths {
  repoRoot: string;
  uiRoot: string;
  falsimBin: string;
  kernelPath: string | null;
  initrdPath: string | null;
  falsimHome: string;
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
    process.env.FALSIM_REPO_ROOT,
    cwd,
    path.resolve(cwd, ".."),
    path.resolve(cwd, "../.."),
  ].filter(Boolean) as string[];

  for (const dir of candidates) {
    if (
      fs.existsSync(path.join(dir, "proto", "falsim", "cluster", "v1", "cluster.proto")) &&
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
  return path.join(repoRoot, "target", "debug", "falsim");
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
  const uiRoot = path.join(repoRoot, "ui");
  const falsimBin = resolveFalsimBin(repoRoot);
  const { kernelPath, initrdPath } = resolveGuestArtifacts(repoRoot, falsimBin);
  const falsimHome = resolveFalsimHome();

  const campaignsDir = path.join(falsimHome, "campaigns");
  const uiInfoPath = path.join(falsimHome, "ui.json");
  const uiSpecsDir = path.join(falsimHome, "ui-specs");
  const uiCampaignsDir = path.join(falsimHome, "ui-campaigns");
  const uiExportsDir = path.join(falsimHome, "ui-exports");
  const uiTmpDir = path.join(falsimHome, "tmp", "ui");

  for (const d of [campaignsDir, uiSpecsDir, uiCampaignsDir, uiExportsDir, uiTmpDir]) {
    fs.mkdirSync(d, { recursive: true });
  }

  return {
    repoRoot,
    uiRoot,
    falsimBin,
    kernelPath,
    initrdPath,
    falsimHome,
    protoPath: path.join(repoRoot, "proto", "falsim", "cluster", "v1", "cluster.proto"),
    campaignsDir,
    uiInfoPath,
    uiSpecsDir,
    uiCampaignsDir,
    uiExportsDir,
    uiTmpDir,
    presetsDir: path.join(uiRoot, "presets"),
  };
}

export function buildFalsimEnv(paths?: FalsimPaths): NodeJS.ProcessEnv {
  const p = paths ?? getFalsimPaths();
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    FALSIM_HOME: p.falsimHome,
    NO_COLOR: "1",
  };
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

export function isPathWithin(candidate: string, allowedRoots: string[]): boolean {
  const resolved = path.resolve(candidate);
  return allowedRoots.some((root) => {
    const absRoot = path.resolve(root);
    return resolved === absRoot || resolved.startsWith(absRoot + path.sep);
  });
}
