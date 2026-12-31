import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import type {
  DoctorFinding,
  OciCachedImage,
  WorkspaceSpecEntry,
} from "@/lib/types";
import imageQuery from "./oci-cache.sql?raw";
import { buildFalsimEnv, getFalsimPaths, isPathWithin } from "./falsim-env";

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

export function listOciCache(): OciCachedImage[] {
  const { falsimHome } = getFalsimPaths();
  const catalog = path.join(falsimHome, "falsim.sqlite");
  if (!fs.existsSync(catalog)) return [];

  // Older Node installations can still run the UI without the image browser.
  const sqlite = process.getBuiltinModule?.("node:sqlite");
  if (!sqlite) return [];
  const db = new sqlite.DatabaseSync(catalog, { readOnly: true });
  try {
    const images: OciCachedImage[] = [];
    for (const row of db.prepare(imageQuery).all()) {
      const digest = String(row.erofs_digest);
      if (!/^sha256:[0-9a-f]{64}$/.test(digest)) continue;
      const erofsPath = path.join(falsimHome, "blobs", "sha256", digest.slice(7));
      if (!fs.existsSync(erofsPath)) continue;
      const lower = JSON.parse(String(row.lower_layers ?? "[]")) as [string, string][];
      const paths = lower.map(([id]) =>
        /^sha256:[0-9a-f]{64}$/.test(id) ? path.join(falsimHome, "blobs", "sha256", id.slice(7)) : "",
      );
      if (paths.some((file) => !fs.existsSync(file))) continue;
      const cfg = JSON.parse(String(row.runtime_json)) as Record<string, unknown>;
      images.push({
        reference: String(row.name ?? row.source_digest),
        digest: String(row.source_digest),
        platform: `linux/${String(row.arch)}`,
        erofsPath,
        erofsBytes: paths.reduce((bytes, file) => bytes + fs.statSync(file).size, Number(row.byte_len)),
        erofsLayers: paths.length + 1,
        entrypoint: Array.isArray(cfg.entrypoint) ? cfg.entrypoint.map(String) : [],
        cmd: Array.isArray(cfg.cmd) ? cfg.cmd.map(String) : [],
        env: Array.isArray(cfg.env) ? cfg.env.map(String) : [],
        workingDir: cfg.working_dir ? String(cfg.working_dir) : null,
        user: cfg.user ? String(cfg.user) : null,
        cachedAt: new Date(Number(row.last_access) * 1000).toISOString(),
      });
    }
    return images;
  } finally {
    db.close();
  }
}

export async function runGc(): Promise<{ ok: boolean; output: string }> {
  const res = await runFalsimCli(["gc"], 60_000);
  const output = [res.stdout.trim(), res.stderr.trim()].filter(Boolean).join("\n") || "GC completed.";
  return { ok: res.code === 0, output };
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

  // 2. Saved specs in the project (ignore any legacy ephemeral files)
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
