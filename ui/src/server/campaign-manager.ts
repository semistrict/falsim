import { parseReportJson } from "../../../sdk/ts/sdk/src/reportJson";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import readline from "node:readline";
import type { CampaignJob, ExploreConfig, ExploreReport } from "@/lib/types";
import { buildFalsimEnv, getFalsimPaths } from "./falsim-env";
import { hydratePresetSpec } from "./cli-runner";

interface RunningCampaign {
  job: CampaignJob;
  child: ChildProcess;
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

function defaultExploreConfig(overrides: Partial<ExploreConfig> = {}): ExploreConfig {
  return {
    mode: "guided",
    branches: 16,
    seed: 0,
    warmMs: 50,
    quiesceMs: 0,
    warmCache: true,
    sampleMs: 20,
    edgeBuckets: "presence",
    nemesis: false,
    buggify: false,
    diskFaults: {
      read_latency_us: 0,
      write_latency_us: 0,
      flush_latency_us: 0,
      jitter_us: 0,
      partial_flush_on_crash_ppm: 0,
      torn_write_on_crash_ppm: 0,
      io_error_ppm: 0,
    },
    edgePausePpm: 0,
    edgePauseMode: "uniform",
    strictProperties: false,
    all: false,
    abortOnSystematicFailure: true,
    recordFailure: false,
    minimize: false,
    exportRepro: false,
    exportReportHtml: false,
    ...overrides,
  };
}

class CampaignManager {
  private jobs = new Map<string, CampaignJob>();
  private running = new Map<string, RunningCampaign>();

  private syncFromDisk(): void {
    const paths = getFalsimPaths();
    const seenIds = new Set<string>(this.running.keys());

    const dirs: Array<{ dir: string; defaultSource: "ui" | "cli" }> = [
      { dir: paths.uiCampaignsDir, defaultSource: "ui" },
      { dir: paths.campaignsDir, defaultSource: "cli" },
    ];

    for (const { dir, defaultSource } of dirs) {
      if (!fs.existsSync(dir)) continue;
      let files: string[];
      try {
        files = fs.readdirSync(dir);
      } catch {
        continue;
      }
      for (const file of files) {
        if (!file.endsWith(".campaign.json")) continue;
        const full = path.join(dir, file);
        try {
          const parsed = parseReportJson(fs.readFileSync(full, "utf8"), true) as CampaignJob & {
            pid?: number | null;
          };
          if (!parsed || typeof parsed.id !== "string") continue;
          if (this.running.has(parsed.id)) continue;
          seenIds.add(parsed.id);

          const job: CampaignJob = {
            ...parsed,
            source: parsed.source ?? defaultSource,
            config: parsed.config ?? defaultExploreConfig({ mode: (parsed.report?.mode as "guided" | "flat") || "guided", branches: parsed.report?.total_branches ?? 0 }),
            progressLines: Array.isArray(parsed.progressLines) ? parsed.progressLines : [],
          };

          if (job.status === "running") {
            if (defaultSource === "ui") {
              job.status = "cancelled";
              job.finishedAt = job.finishedAt ?? Date.now();
              job.error = job.error ?? "Server restarted while campaign was running";
              this.persist(job);
            } else if (typeof parsed.pid === "number" && !isPidAlive(parsed.pid)) {
              job.status = "cancelled";
              job.finishedAt = job.finishedAt ?? Date.now();
              job.error = job.error ?? "CLI explore process exited before finalizing report";
            }
          }

          this.jobs.set(job.id, job);
        } catch {
          // Ignore transient or corrupt campaign record.
        }
      }
    }

    for (const existingId of Array.from(this.jobs.keys())) {
      if (!seenIds.has(existingId)) {
        this.jobs.delete(existingId);
      }
    }
  }

  private persist(job: CampaignJob): void {
    const paths = getFalsimPaths();
    const target = path.join(paths.uiCampaignsDir, `${job.id}.campaign.json`);
    const tmp = `${target}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(job, null, 2), "utf8");
    fs.renameSync(tmp, target);
  }

  public list(): CampaignJob[] {
    this.syncFromDisk();
    return Array.from(this.jobs.values()).sort((a, b) => b.startedAt - a.startedAt);
  }

  public get(id: string): CampaignJob | null {
    this.syncFromDisk();
    return this.jobs.get(id) ?? null;
  }

  public cancel(id: string): CampaignJob {
    this.syncFromDisk();
    const entry = this.running.get(id);
    if (!entry) {
      const existing = this.jobs.get(id);
      if (!existing) throw new Error(`Campaign ${id} not found`);
      return existing;
    }
    entry.job.status = "cancelled";
    entry.job.progressLines.push("[ui] Sending SIGTERM to stop exploration campaign...");
    try {
      entry.child.kill("SIGTERM");
    } catch {
      // Process may have exited already.
    }
    this.persist(entry.job);
    return entry.job;
  }

  public delete(id: string): void {
    this.syncFromDisk();
    if (this.running.has(id)) {
      this.cancel(id);
    }
    this.jobs.delete(id);
    const paths = getFalsimPaths();
    for (const dir of [paths.uiCampaignsDir, paths.campaignsDir]) {
      const f = path.join(dir, `${id}.campaign.json`);
      if (fs.existsSync(f)) {
        fs.unlinkSync(f);
      }
    }
  }

  public importReport(params: {
    reportPath: string;
    label?: string;
    specPath?: string;
    reproPath?: string;
  }): CampaignJob {
    this.syncFromDisk();
    const paths = getFalsimPaths();
    const rawPath = params.reportPath.trim();
    if (!rawPath) throw new Error("Provide a path to a CLI explore --json report file");
    const resolved = path.isAbsolute(rawPath) ? rawPath : path.resolve(paths.repoRoot, rawPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Explore report file not found: ${resolved}`);
    }
    const parsed = parseReportJson(fs.readFileSync(resolved, "utf8"), true) as ExploreReport;
    if (!parsed || typeof parsed.total_branches !== "number" || !Array.isArray(parsed.outcomes)) {
      throw new Error("File is not a valid falsim explore --json report");
    }
    if (params.reproPath?.trim() && !parsed.reproducer_path) {
      parsed.reproducer_path = params.reproPath.trim();
    }

    const st = fs.statSync(resolved);
    const id = `imp-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
    const label =
      params.label?.trim() ||
      parsed.name ||
      path.basename(resolved).replace(/\.json$/i, "");
    const config = defaultExploreConfig({
      label,
      specPath: params.specPath?.trim() || "",
      mode: parsed.mode === "flat" ? "flat" : "guided",
      branches: parsed.total_branches,
      warmMs: parsed.warm_ms ?? 50,
      warmUntilSignal: parsed.warm_until_signal ?? null,
      quiesceMs: parsed.quiesce_ms ?? 0,
      strictProperties: Boolean(parsed.strict_properties),
      minimize: Boolean(parsed.minimized_failure),
      exportRepro: Boolean(parsed.reproducer_path),
      exportReportHtml: Boolean(parsed.report_html_path),
    });

    const job: CampaignJob = {
      id,
      label,
      source: "imported",
      status: "completed",
      startedAt: Math.max(0, st.mtimeMs - (parsed.elapsed_ms ?? 0)),
      finishedAt: st.mtimeMs,
      config,
      specPath: params.specPath?.trim() || resolved,
      commandPreview: `falsim explore ${params.specPath?.trim() || "<spec>"} --json > ${resolved}`,
      progressLines: [
        `[import] Loaded CLI explore report from ${resolved}`,
        `[import] ${parsed.total_branches} branches (${parsed.passed} passed / ${parsed.failed} failed), ${parsed.features} features, ${parsed.corpus_size} corpus entries`,
      ],
      liveProgress: {
        phase: "finalizing",
        completed: parsed.total_branches,
        total: parsed.total_branches,
        passed: parsed.passed,
        failed: parsed.failed,
        latestFeatures: parsed.features,
      },
      error: null,
      report: parsed,
    };

    this.jobs.set(id, job);
    this.persist(job);
    return job;
  }

  public start(config: ExploreConfig): CampaignJob {
    this.syncFromDisk();
    const paths = getFalsimPaths();
    const id = `cmp-${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;

    let resolvedSpecPath: string;
    if (config.inlineSpecJson && config.inlineSpecJson.trim()) {
      const specFile = path.join(paths.uiCampaignsDir, `${id}.spec.json`);
      fs.writeFileSync(specFile, config.inlineSpecJson, "utf8");
      resolvedSpecPath = specFile;
    } else if (config.specPath && config.specPath.trim()) {
      const candidate = path.isAbsolute(config.specPath)
        ? config.specPath
        : path.resolve(paths.repoRoot, config.specPath);
      if (!fs.existsSync(candidate)) {
        throw new Error(`Cluster spec file not found: ${candidate}`);
      }
      if (candidate.startsWith(paths.presetsDir) && candidate.endsWith(".json")) {
        const hydrated = hydratePresetSpec(candidate);
        const specFile = path.join(paths.uiCampaignsDir, `${id}.spec.json`);
        fs.writeFileSync(specFile, hydrated, "utf8");
        resolvedSpecPath = specFile;
      } else {
        resolvedSpecPath = candidate;
      }
    } else {
      throw new Error("Explore requires either a spec path or inline spec JSON");
    }

    const args: string[] = ["--progress", "json", "explore", resolvedSpecPath, "--json"];
    args.push("--mode", config.mode || "guided");
    if (config.branches != null || !config.timeBudgetSecs) {
      args.push("--branches", String(Math.max(1, config.branches ?? 16)));
    }
    args.push("--seed", String(config.seed ?? 0));

    if (config.timeBudgetSecs && config.timeBudgetSecs > 0) {
      args.push("--time-budget", String(config.timeBudgetSecs));
    }
    if (config.jobs && config.jobs > 0) {
      args.push("--jobs", String(config.jobs));
    }
    if (config.warmUntilSignal && config.warmUntilSignal.trim()) {
      args.push("--warm-until-signal", config.warmUntilSignal.trim());
    } else {
      args.push("--warm-ms", String(Math.max(0, config.warmMs ?? 50)));
    }
    if (config.quiesceMs && config.quiesceMs > 0) {
      args.push("--quiesce-ms", String(config.quiesceMs));
    }
    if (config.warmCache === false) {
      args.push("--no-warm-cache");
    }
    args.push("--sample-ms", String(Math.max(0, config.sampleMs ?? 20)));
    args.push("--edge-buckets", config.edgeBuckets || "presence");
    if (config.sancov && config.sancov.trim() && config.sancov !== "default") {
      args.push("--sancov", config.sancov.trim());
    }
    if (config.nemesis) args.push("--nemesis");
    if (config.buggify) args.push("--buggify");
    if (config.jitterMs != null && config.jitterMs > 0) {
      args.push("--jitter-ms", String(config.jitterMs));
    }

    const df = config.diskFaults;
    if (df) {
      if (df.read_latency_us > 0) args.push("--disk-read-latency-us", String(df.read_latency_us));
      if (df.write_latency_us > 0) args.push("--disk-write-latency-us", String(df.write_latency_us));
      if (df.flush_latency_us > 0) args.push("--disk-flush-latency-us", String(df.flush_latency_us));
      if (df.jitter_us > 0) args.push("--disk-jitter-us", String(df.jitter_us));
      if (df.partial_flush_on_crash_ppm > 0) {
        args.push("--disk-partial-flush-ppm", String(df.partial_flush_on_crash_ppm));
      }
      if (df.torn_write_on_crash_ppm > 0) {
        args.push("--disk-torn-write-ppm", String(df.torn_write_on_crash_ppm));
      }
      if (df.io_error_ppm > 0) {
        args.push("--disk-io-error-ppm", String(df.io_error_ppm));
      }
    }

    if (config.edgePausePpm > 0) {
      args.push("--edge-pause-ppm", String(config.edgePausePpm));
    }
    if (config.edgePauseMode && config.edgePauseMode !== "uniform") {
      args.push("--edge-pause-mode", config.edgePauseMode);
    }
    if (config.strictProperties) args.push("--strict-properties");
    if (config.all) args.push("--all");
    if (config.maxFailureGroups && config.maxFailureGroups > 0) {
      args.push("--max-failure-groups", String(config.maxFailureGroups));
    }
    if (config.abortOnSystematicFailure === false) {
      args.push("--no-abort-systematic");
    }
    if (config.recordFailure) {
      args.push("--record-failure");
      if (config.recordMaxGroups != null && config.recordMaxGroups >= 0) {
        args.push("--record-max-groups", String(config.recordMaxGroups));
      }
    }

    const reproPath = path.join(paths.uiExportsDir, `${id}-repro.json`);
    if (config.minimize) {
      args.push("--minimize");
      if (config.minimizeMaxTrials && config.minimizeMaxTrials > 0) {
        args.push("--minimize-max-trials", String(config.minimizeMaxTrials));
      }
      if (config.minimizeBudgetSecs && config.minimizeBudgetSecs > 0) {
        args.push("--minimize-budget", String(config.minimizeBudgetSecs));
      }
      if (config.exportRepro) {
        args.push("--minimize-out", reproPath);
      }
    } else if (config.exportRepro) {
      args.push("--repro-out", reproPath);
    }

    if (config.exportReportHtml) {
      args.push("--report-html", path.join(paths.uiExportsDir, `${id}-scorecard.html`));
    }
    if (config.maxVirtualMs && config.maxVirtualMs > 0) {
      args.push("--max-virtual-ms", String(config.maxVirtualMs));
    }
    if (config.memMib && config.memMib > 0) {
      args.push("--mem", String(config.memMib));
    }
    if (config.cores && config.cores > 0) {
      args.push("--cores", String(config.cores));
    }
    if (config.wallTimeoutSecs && config.wallTimeoutSecs > 0) {
      args.push("--timeout", String(config.wallTimeoutSecs));
    }

    const job: CampaignJob = {
      id,
      label: config.label?.trim() || path.basename(resolvedSpecPath),
      source: "ui",
      status: "running",
      startedAt: Date.now(),
      finishedAt: null,
      config,
      specPath: resolvedSpecPath,
      commandPreview: `falsim ${args.filter((a, i) => !(a === "--progress" || (i > 0 && args[i - 1] === "--progress"))).join(" ")}`,
      progressLines: [`[ui] Warming cluster root (${config.warmUntilSignal ? `signal:${config.warmUntilSignal}` : `${config.warmMs}ms`})...`],
      liveProgress: {
        phase: "warming",
        completed: 0,
        total: config.branches ?? (config.timeBudgetSecs ? null : 16),
        passed: 0,
        failed: 0,
        latestFeatures: 0,
      },
      error: null,
      report: null,
    };

    const child = spawn(paths.falsimBin, args, {
      cwd: paths.repoRoot,
      env: {
        ...buildFalsimEnv(paths),
        FALSIM_UI_MANAGED: "1",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    this.jobs.set(id, job);
    this.running.set(id, { job, child });
    this.persist(job);

    let stdout = "";
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });

    const rlErr = readline.createInterface({ input: child.stderr });
    rlErr.on("line", (line) => {
      const cleaned = line.replace(/\r/g, "").trim();
      if (!cleaned) return;
      if (cleaned.startsWith("{") && cleaned.endsWith("}")) {
        try {
          const ev = parseReportJson(cleaned, true) as {
            type?: string;
            event?: string;
            completed?: number;
            total?: number | null;
            passed?: boolean;
            seed?: number;
            schedule?: number;
            depth?: number;
            features?: number;
            new_features?: number;
            cluster_ns?: number;
            reason?: string | null;
          };
          if (ev.type === "progress") {
            return;
          }
          if (ev.event === "branch" && job.liveProgress) {
            const done = Number(ev.completed ?? job.liveProgress.completed + 1);
            const total = ev.total === undefined ? job.liveProgress.total : ev.total;
            job.liveProgress.completed = done;
            job.liveProgress.total = total;
            const finished = total != null && done >= total;
            job.liveProgress.phase = finished ? "finalizing" : "exploring";
            if (ev.passed) job.liveProgress.passed += 1;
            else job.liveProgress.failed += 1;
            if (typeof ev.features === "number") {
              job.liveProgress.latestFeatures = Math.max(job.liveProgress.latestFeatures, ev.features);
            }
            const vtMs = ((ev.cluster_ns ?? 0) / 1_000_000).toFixed(1);
            const verdictTag = ev.passed ? "PASS" : "FAIL";
            const featDelta = ev.new_features ? ` (+${ev.new_features} new)` : "";
            const reasonStr = ev.reason ? ` | ${ev.reason}` : "";
            job.progressLines.push(
              `[${done}/${total ?? "?"}] ${verdictTag} seed=${ev.seed ?? 0} sched=${ev.schedule ?? 0} d=${ev.depth ?? 0} @ ${vtMs}ms feat=${ev.features ?? 0}${featDelta}${reasonStr}`,
            );
            if (finished && (config.minimize || config.recordFailure)) {
              job.progressLines.push("[ui] All branches finished; running minimization & keyframe recording...");
            }
            if (job.progressLines.length > 200) job.progressLines.shift();
            this.persist(job);
            return;
          }
        } catch {
          // Fall through to raw stderr line.
        }
      }
      job.progressLines.push(cleaned);
      if (job.progressLines.length > 200) {
        job.progressLines.shift();
      }
    });

    child.on("error", (err) => {
      job.status = "failed";
      job.finishedAt = Date.now();
      job.error = err.message;
      this.running.delete(id);
      this.persist(job);
    });

    child.on("close", (code, signal) => {
      this.running.delete(id);
      job.finishedAt = Date.now();

      const trimmed = stdout.trim();
      if (trimmed) {
        try {
          const parsed = parseReportJson(trimmed, true) as ExploreReport;
          job.report = parsed;
          if (job.status !== "cancelled") {
            job.status = "completed";
          }
          this.persist(job);
          return;
        } catch (err) {
          job.error = `Failed to parse explore JSON output: ${String(err)}`;
        }
      }

      if (job.status !== "cancelled") {
        if (code === 0) {
          job.status = "completed";
        } else {
          job.status = "failed";
          const tail = job.progressLines.slice(-8).join("\n");
          job.error =
            job.error ??
            `falsim explore exited with code=${code} signal=${signal ?? "none"}\n${tail}`;
        }
      }
      this.persist(job);
    });

    return job;
  }
}

const globalForCampaigns = globalThis as unknown as {
  __falsimCampaignManager?: CampaignManager;
};

export function getCampaignManager(): CampaignManager {
  if (!globalForCampaigns.__falsimCampaignManager) {
    globalForCampaigns.__falsimCampaignManager = new CampaignManager();
  }
  return globalForCampaigns.__falsimCampaignManager;
}
