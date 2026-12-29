import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import type {
  DiskBreakdown,
  DoctorFinding,
  OciCachedImage,
  StandaloneRunEntry,
  WorkspaceSpecEntry,
} from "@/lib/types";
import { buildFalsimEnv, dirSizeBytes, getFalsimPaths, isPathWithin } from "./falsim-env";

export interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

export function runFalsimCli(args: string[], timeoutMs = 120_000, cwd?: string): Promise<CliResult> {
  const paths = getFalsimPaths();
  return new Promise((resolve, reject) => {
    const child = spawn(paths.falsimBin, args, {
      cwd: cwd ?? paths.repoRoot,
      env: buildFalsimEnv(paths),
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      reject(new Error(`falsim ${args.join(" ")} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code: code ?? 1, stdout, stderr });
    });
  });
}

export async function runDoctor(): Promise<{
  version: string;
  findings: DoctorFinding[];
  canRecord: boolean;
}> {
  const res = await runFalsimCli(["doctor"], 20_000);
  const lines = res.stdout.split(/\r?\n/).filter((l) => l.trim().length > 0);
  let version = "falsim";
  const findings: DoctorFinding[] = [];

  for (const line of lines) {
    if (line.startsWith("falsim ")) {
      version = line.trim();
      continue;
    }
    const m = line.match(/^(ok|warn|fail)\s+(\S+)\s+(.*)$/);
    if (m) {
      findings.push({
        level: m[1] as DoctorFinding["level"],
        topic: m[2]!,
        text: m[3]!.trim(),
      });
    }
  }
  const canRecord = res.code === 0 && !findings.some((f) => f.level === "fail");
  return { version, findings, canRecord };
}

export function computeDiskBreakdown(): DiskBreakdown {
  const paths = getFalsimPaths();
  const home = paths.falsimHome;
  const runsBytes = dirSizeBytes(path.join(home, "runs"));
  const clustersBytes = dirSizeBytes(path.join(home, "clusters"));
  const imagesBytes = dirSizeBytes(path.join(home, "images"));
  const storeBytes = dirSizeBytes(path.join(home, "store"));
  const warmRootsBytes = dirSizeBytes(path.join(home, "cache", "warm-roots"));
  const ociCacheBytes = dirSizeBytes(path.join(home, "cache", "oci"));
  const totalBytes = runsBytes + clustersBytes + imagesBytes + storeBytes + warmRootsBytes + ociCacheBytes;

  return {
    homePath: home,
    runsBytes,
    clustersBytes,
    imagesBytes,
    storeBytes,
    warmRootsBytes,
    ociCacheBytes,
    totalBytes,
  };
}

export function listOciCache(): OciCachedImage[] {
  const paths = getFalsimPaths();
  const ociDir = path.join(paths.falsimHome, "cache", "oci");
  if (!fs.existsSync(ociDir)) return [];

  const images: OciCachedImage[] = [];
  const walk = (dir: string) => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && entry.name.endsWith(".json")) {
        try {
          const raw = JSON.parse(fs.readFileSync(full, "utf8")) as Record<string, unknown>;
          const erofsPath = String(raw.erofs_path ?? raw.image_path ?? raw.path ?? "");
          if (!erofsPath && !raw.digest && !raw.reference) continue;
          let erofsBytes = 0;
          if (erofsPath && fs.existsSync(erofsPath)) {
            erofsBytes = fs.statSync(erofsPath).size;
          }
          const cfg = (raw.config ?? raw) as Record<string, unknown>;
          const st = fs.statSync(full);
          images.push({
            reference: String(raw.reference ?? raw.ref ?? entry.name.replace(/\.json$/, "")),
            digest: String(raw.digest ?? raw.manifest_digest ?? raw.config_digest ?? "-"),
            platform: String(raw.platform ?? raw.arch ?? `${process.arch}/linux`),
            erofsPath,
            erofsBytes,
            entrypoint: Array.isArray(cfg.entrypoint) ? cfg.entrypoint.map(String) : [],
            cmd: Array.isArray(cfg.cmd) ? cfg.cmd.map(String) : [],
            env: Array.isArray(cfg.env) ? cfg.env.map(String) : [],
            workingDir: cfg.working_dir ? String(cfg.working_dir) : null,
            user: cfg.user ? String(cfg.user) : null,
            cachedAt: st.mtime.toISOString(),
          });
        } catch {
          // Skip non-metadata JSON files.
        }
      }
    }
  };
  walk(ociDir);
  return images;
}

export async function runGc(): Promise<{ ok: boolean; output: string }> {
  const res = await runFalsimCli(["gc"], 60_000);
  const output = [res.stdout.trim(), res.stderr.trim()].filter(Boolean).join("\n") || "GC completed.";
  return { ok: res.code === 0, output };
}

export async function listStandaloneRuns(): Promise<StandaloneRunEntry[]> {
  const res = await runFalsimCli(["ls", "--json"], 20_000);
  if (res.code !== 0) return [];
  const runs: StandaloneRunEntry[] = [];
  for (const line of res.stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      runs.push(JSON.parse(trimmed) as StandaloneRunEntry);
    } catch {
      // Ignore malformed line.
    }
  }
  return runs;
}

export async function showStandaloneRun(runId: string): Promise<Record<string, unknown>> {
  const res = await runFalsimCli(["show", runId, "--json"], 20_000);
  if (res.code !== 0) {
    throw new Error(res.stderr.trim() || `falsim show failed with code ${res.code}`);
  }
  return JSON.parse(res.stdout) as Record<string, unknown>;
}

export async function replayStandaloneRun(
  runId: string,
  machine: "every" | "last" | "none" = "every",
): Promise<{ identical: boolean; output: string; code: number }> {
  const res = await runFalsimCli(["replay", runId, "--machine", machine], 180_000);
  return {
    identical: res.code === 0,
    output: [res.stdout.trim(), res.stderr.trim()].filter(Boolean).join("\n"),
    code: res.code,
  };
}

export async function diffRuns(params: {
  left: string;
  right: string;
  file?: string | null;
  outputs?: boolean;
}): Promise<{ identical: boolean; output: string; code: number }> {
  const args = ["diff", params.left, params.right];
  if (params.file && params.file.trim()) {
    args.push("--file", params.file.trim());
  } else if (params.outputs) {
    args.push("--outputs");
  }
  const res = await runFalsimCli(args, 120_000);
  return {
    identical: res.code === 0,
    output: [res.stdout.trim(), res.stderr.trim()].filter(Boolean).join("\n"),
    code: res.code,
  };
}

export async function blameFile(params: {
  left: string;
  right: string;
  filePath: string;
}): Promise<{ output: string; code: number }> {
  const res = await runFalsimCli(["blame", params.left, params.right, params.filePath], 120_000);
  return {
    output: [res.stdout.trim(), res.stderr.trim()].filter(Boolean).join("\n"),
    code: res.code,
  };
}

export function listWorkspaceSpecs(): WorkspaceSpecEntry[] {
  const paths = getFalsimPaths();
  const entries: WorkspaceSpecEntry[] = [];

  // 1. Curated built-in presets in ui/presets/
  if (fs.existsSync(paths.presetsDir)) {
    for (const file of fs.readdirSync(paths.presetsDir).sort()) {
      const full = path.join(paths.presetsDir, file);
      if (file.endsWith(".json")) {
        entries.push({
          name: file,
          path: full,
          kind: "preset",
          source: "preset",
          description:
            file === "antithesis-fault-lab.json"
              ? "2-node fault-injection + Antithesis property scorecard & guidance lab (fast initramfs)"
              : file === "kv-interactive-cluster.json"
                ? "2-node interactive cluster for live console, partition, crash/restart & rewind"
                : "Built-in cluster spec preset",
        });
      } else if (file.endsWith(".compose.yml") || file.endsWith(".compose.yaml")) {
        entries.push({
          name: file,
          path: full,
          kind: "compose",
          source: "preset",
          description: "Self-contained Alpine Docker Compose preset (ready for from-compose)",
        });
      }
    }
  }

  // 2. Saved specs in $FALSIM_HOME/ui-specs/ (ignore any legacy ephemeral files)
  if (fs.existsSync(paths.uiSpecsDir)) {
    for (const file of fs.readdirSync(paths.uiSpecsDir).sort()) {
      if (
        file.startsWith("_run-") ||
        file.startsWith("_preset-run-") ||
        file.startsWith("import-")
      ) {
        continue;
      }
      const full = path.join(paths.uiSpecsDir, file);
      if (file.endsWith(".json") || file.endsWith(".yml") || file.endsWith(".yaml")) {
        entries.push({
          name: file,
          path: full,
          kind: file.endsWith(".json") ? "json" : "compose",
          source: "saved",
        });
      }
    }
  }

  // 3. Examples in examples/
  const examplesDir = path.join(paths.repoRoot, "examples");
  if (fs.existsSync(examplesDir)) {
    for (const file of fs.readdirSync(examplesDir).sort()) {
      const full = path.join(examplesDir, file);
      if (file.endsWith(".json") || file.endsWith(".yml") || file.endsWith(".yaml")) {
        entries.push({
          name: file,
          path: full,
          kind: file.endsWith(".json") ? "json" : "compose",
          source: "example",
        });
      } else if (fs.statSync(full).isDirectory()) {
        const compose = path.join(full, "compose.yaml");
        if (fs.existsSync(compose)) {
          entries.push({
            name: `${file}/compose.yaml`,
            path: compose,
            kind: "compose",
            source: "example",
          });
        }
      }
    }
  }

  return entries;
}

export function readTextFileAtPath(rawPath: string): { path: string; content: string } {
  const paths = getFalsimPaths();
  const resolved = path.isAbsolute(rawPath) ? rawPath : path.resolve(paths.repoRoot, rawPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`File not found: ${resolved}`);
  }
  return {
    path: resolved,
    content: fs.readFileSync(resolved, "utf8"),
  };
}

export function saveSpecFile(filename: string, content: string): { path: string; name: string } {
  const paths = getFalsimPaths();
  const clean = path.basename(filename).replace(/[^a-zA-Z0-9._-]/g, "_");
  if (!clean) throw new Error("Invalid spec filename");
  const finalName =
    clean.endsWith(".json") || clean.endsWith(".yml") || clean.endsWith(".yaml")
      ? clean
      : `${clean}.json`;
  const target = path.join(paths.uiSpecsDir, finalName);
  if (!isPathWithin(target, [paths.uiSpecsDir])) {
    throw new Error("Refusing to write outside ui-specs directory");
  }
  const tmp = `${target}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, content, "utf8");
  fs.renameSync(tmp, target);
  return { path: target, name: finalName };
}

export function hydratePresetSpec(specPath: string): string {
  const raw = fs.readFileSync(specPath, "utf8");
  if (!specPath.endsWith(".json")) return raw;
  const parsed = JSON.parse(raw) as {
    nodes?: Array<{
      files?: Array<{ path: string; contents?: string; source_file?: string }>;
    }>;
  };
  const baseDir = path.dirname(specPath);
  let mutated = false;
  if (Array.isArray(parsed.nodes)) {
    for (const node of parsed.nodes) {
      if (!Array.isArray(node.files)) continue;
      for (const f of node.files) {
        if (f.source_file && !f.contents) {
          const src = path.resolve(baseDir, f.source_file);
          f.contents = fs.readFileSync(src, "utf8");
          delete f.source_file;
          mutated = true;
        }
      }
    }
  }
  return mutated ? JSON.stringify(parsed, null, 2) : raw;
}
