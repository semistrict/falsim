/**
 * 2-VM deterministic lossless video pixel-comparison for GitHub Markdown
 * scroll jank, loaded from `scroll_jank/compose.yaml` via typed codegen.
 *
 * Run with:
 *   npx falsim run examples/cluster/scroll_jank_video.ts
 *   npx falsim run examples/cluster/scroll_jank_video.ts --mode fixed --no-video
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { defineWorkload, type NodeHandle } from "falsim";
import { compose, type ServiceName } from "./scroll_jank/compose.falsim.ts";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "..", "..");
const ANALYZE_SCRIPT = path.join(THIS_DIR, "scroll_jank", "analyze_branch.py");

interface VideoSummary {
  frame_count: number;
  mean_ssim: number;
  p05_ssim: number;
  min_ssim: number;
  max_mae: number;
  max_diff32_pct: number;
  max_tile_mae: number;
  max_tile_diff32_pct: number;
  max_temporal_pct: number;
  max_tile_temporal_pct: number;
  max_stale_ghost_pct: number;
  stutter_frames: number;
  artifact_frames: number;
  worst_frame_index: number;
  worst_temporal_frame_index: number;
}

interface BranchResult {
  summary: VideoSummary;
  report: {
    meta: {
      actual_fps: number;
      sync: {
        acked_seq: number;
        req_seq: number;
        failed_syncs: number;
        final_srv_y: number;
        final_expected_y: number;
        missed_deadlines: number;
        max_tick_overrun_ms: number;
        max_wheel_interval_err_ms: number;
        wheel_dispatch_ms: number[];
      };
      server_sync: { server_seq: number; server_scroll_y: number };
    };
    artifacts: {
      worst_frames_png: string;
      comparison_mp4?: string;
      comparison_slowmo_mp4?: string;
    };
  };
}

function requireCond(cond: boolean, message: string): void {
  if (!cond) throw new Error(message);
}

function flagInt(flags: Record<string, string | boolean>, key: string, fallback: number): number {
  const v = flags[key];
  return typeof v === "string" ? Number.parseInt(v, 10) : fallback;
}

function flagFloat(flags: Record<string, string | boolean>, key: string, fallback: number): number {
  const v = flags[key];
  return typeof v === "string" ? Number.parseFloat(v) : fallback;
}

async function runBranch(
  server: NodeHandle<ServiceName>,
  client: NodeHandle<ServiceName>,
  opts: {
    mode: string;
    maxScrollY: number;
    branchDir: string;
    frames: number;
    fps: number;
    deltaY: number;
    cursorX: number;
    cursorY: number;
    preFrames: number;
    postFrames: number;
    latencyMs: number;
    jitterUs: number;
    panelScale: number;
    writeVideo: boolean;
  },
): Promise<BranchResult> {
  const t0 = performance.now();
  fs.mkdirSync(opts.branchDir, { recursive: true });

  const relDispatch = await client.release("dispatch", {
    mode: opts.mode,
    frames: opts.frames,
    fps: opts.fps,
    delta_y: opts.deltaY,
    cursor_x: opts.cursorX,
    cursor_y: opts.cursorY,
    pre_frames: opts.preFrames,
    post_frames: opts.postFrames,
    max_scroll_y: opts.maxScrollY,
  });
  requireCond(relDispatch.released === 1, `${opts.mode}: dispatch release missed client`);

  const clientDone = await client.waitBarrier("client_done", { timeout: "240s" });
  requireCond(clientDone !== null, `${opts.mode}: timed out waiting for client_done`);
  const clientInfo = clientDone!.json<{
    tar: string;
    offsets: unknown;
    sync: Record<string, unknown>;
  }>();

  await client.fs.copyToHost(clientInfo.tar, path.join(opts.branchDir, "client_frames.tar"));

  const relRefs = await server.release("render_refs", { offsets: clientInfo.offsets });
  requireCond(relRefs.released === 1, `${opts.mode}: render_refs release missed server`);

  const refsDone = await server.waitBarrier("refs_done", { timeout: "240s" });
  requireCond(refsDone !== null, `${opts.mode}: timed out waiting for refs_done`);
  const serverInfo = refsDone!.json<{ tar: string }>();

  await server.fs.copyToHost(serverInfo.tar, path.join(opts.branchDir, "server_frames.tar"));

  const metaJsonPath = path.join(opts.branchDir, "analyze_meta.json");
  fs.writeFileSync(
    metaJsonPath,
    JSON.stringify({
      mode: opts.mode,
      expected_frames: opts.frames,
      fps: opts.fps,
      latency_ms: opts.latencyMs,
      jitter_us: opts.jitterUs,
      panel_scale: opts.panelScale,
      write_video: opts.writeVideo,
      sync_info: clientInfo.sync,
      server_info: serverInfo,
    }),
    "utf8",
  );

  const raw = execFileSync(
    process.env.PYTHON || "python3",
    [ANALYZE_SCRIPT, "--branch-dir", opts.branchDir, "--meta-json", metaJsonPath],
    { encoding: "utf8" },
  );
  const parsed = JSON.parse(raw) as BranchResult;
  const s = parsed.summary;
  const wallS = (performance.now() - t0) / 1000;
  console.log(
    `\n=== [${opts.mode.toUpperCase()}] Video Fidelity Summary (${s.frame_count} frames @ ${parsed.report.meta.actual_fps}fps, ${wallS.toFixed(2)}s wall) ===`,
  );
  console.log(
    `  Spatial  : mean SSIM=${s.mean_ssim.toFixed(4)}  min SSIM=${s.min_ssim.toFixed(4)}  max MAE=${s.max_mae.toFixed(2)}`,
  );
  console.log(
    `  Localized: max 32x32 tile MAE=${s.max_tile_mae.toFixed(2)}  max tile >32px=${s.max_tile_diff32_pct.toFixed(2)}%`,
  );
  console.log(
    `  Temporal : max stale-scroll ghost=${s.max_stale_ghost_pct.toFixed(2)}%  stutter frames=${s.stutter_frames}  artifacts=${s.artifact_frames}/${s.frame_count}`,
  );
  return parsed;
}

function verifyGates(results: Record<string, BranchResult>, nominalFps: number): void {
  const cadenceTolMs = (1000 / nominalFps) * 0.1;
  for (const [mode, { report }] of Object.entries(results)) {
    const sync = report.meta.sync;
    const srv = report.meta.server_sync;
    requireCond(sync.final_expected_y > 0, `${mode}: no visible scroll travel`);
    requireCond(sync.failed_syncs === 0, `${mode}: scroll sync failures observed`);
    requireCond(sync.req_seq > 0, `${mode}: client sent zero /api/scroll requests`);
    requireCond(sync.acked_seq === sync.req_seq, `${mode}: unacknowledged scroll requests`);
    requireCond(Math.abs(sync.final_srv_y - sync.final_expected_y) <= 1, `${mode}: server scroll mismatch`);
    requireCond(srv.server_seq === sync.acked_seq, `${mode}: server seq mismatch`);
    requireCond(Math.abs(srv.server_scroll_y - sync.final_expected_y) <= 1, `${mode}: server scroll_y mismatch`);
    requireCond(sync.missed_deadlines === 0, `${mode}: missed wheel deadlines`);
    requireCond(sync.max_wheel_interval_err_ms <= cadenceTolMs, `${mode}: wheel interval drifted`);
  }
  if (results.buggy) {
    const b = results.buggy.summary;
    requireCond(b.artifact_frames > 0, "buggy mode should flag scroll jank artifacts");
    requireCond(b.max_tile_diff32_pct >= 20, "buggy mode should show localized tile error");
    requireCond(b.max_stale_ghost_pct >= 0.5, "buggy mode should show stale-scroll ghosting");
  }
  if (results.fixed) {
    const f = results.fixed.summary;
    requireCond(f.min_ssim >= 0.985, "fixed mode min SSIM regressed");
    requireCond(f.max_tile_diff32_pct < 5, "fixed mode tile diff regressed");
    requireCond(f.stutter_frames === 0, "fixed mode had stutter frames");
    requireCond(f.artifact_frames === 0, "fixed mode flagged artifact frames");
  }
}

export default defineWorkload({
  compose,
  autoStart: false,

  async run({ sim, nodes, args }) {
    const modeArg = typeof args.flags.mode === "string" ? args.flags.mode : "both";
    const width = flagInt(args.flags, "width", 960);
    const height = flagInt(args.flags, "height", 720);
    const frames = flagInt(args.flags, "frames", 36);
    const fps = flagInt(args.flags, "fps", 10);
    const deltaY = flagFloat(args.flags, "delta-y", 36);
    const cursorX = flagFloat(args.flags, "cursor-x", 560);
    const cursorY = flagFloat(args.flags, "cursor-y", 420);
    const preFrames = flagInt(args.flags, "pre-frames", 3);
    const postFrames = flagInt(args.flags, "post-frames", 8);
    const latencyMs = flagInt(args.flags, "latency-ms", 120);
    const jitterUs = flagInt(args.flags, "jitter-us", 500);
    const serverRenderDelayMs = flagInt(args.flags, "server-render-delay-ms", 0);
    const panelScale = flagInt(args.flags, "panel-scale", 2);
    const writeVideo = !args.flags["no-video"];
    const skipAssertions = Boolean(args.flags["skip-assertions"]);
    const display =
      !args.flags["no-display"] &&
      !["0", "false", "no", "off"].includes((process.env.FALSIM_DISPLAY ?? "1").toLowerCase());
    const outDir = path.resolve(
      typeof args.flags["out-dir"] === "string"
        ? args.flags["out-dir"]
        : path.join(REPO_ROOT, "target", "scroll-jank-video"),
    );
    fs.mkdirSync(outDir, { recursive: true });

    sim.setNetwork({ latencyMs, jitterUs });
    sim.configureNode("server", {
      env: {
        VIEWPORT_W: String(width),
        VIEWPORT_H: String(height),
        SERVER_RENDER_DELAY_MS: String(serverRenderDelayMs),
      },
    });
    sim.configureNode("client", {
      env: { VIEWPORT_W: String(width), VIEWPORT_H: String(height) },
      display: display ? { width, height } : false,
    });

    const t0 = performance.now();
    await sim.start();
    try {
      const srvReady = await nodes.server.waitSignal("server_ready", { timeout: "180s" });
      requireCond(srvReady !== null, "timed out waiting for server_ready");
      const maxScrollY = Number(srvReady!.json<{ max_scroll_y: number }>().max_scroll_y);
      await nodes.server.waitBarrier("render_refs", { timeout: "60s" });
      await nodes.client.waitBarrier("dispatch", { timeout: "180s" });

      const snap = modeArg === "both" ? await sim.snapshot("ready") : null;
      const modes = modeArg === "both" ? ["buggy", "fixed"] : [modeArg];
      const results: Record<string, BranchResult> = {};

      for (let i = 0; i < modes.length; i += 1) {
        const mode = modes[i];
        if (i > 0 && snap) {
          await snap.restore();
        }
        results[mode] = await runBranch(nodes.server, nodes.client, {
          mode,
          maxScrollY,
          branchDir: path.join(outDir, mode),
          frames,
          fps,
          deltaY,
          cursorX,
          cursorY,
          preFrames,
          postFrames,
          latencyMs,
          jitterUs,
          panelScale,
          writeVideo,
        });
      }

      await nodes.server.release("refs_done");
      await nodes.client.release("client_done");
      const clientExit = await nodes.client.waitExit({ timeout: "30s" });
      const serverExit = await nodes.server.waitExit({ timeout: "30s" });
      requireCond(clientExit.exit_code === 0 && serverExit.exit_code === 0, "VM exited non-zero");

      if (!skipAssertions) {
        verifyGates(results, fps);
      }
      const run = await sim.finish({ verdict: "passed" });
      console.log(
        `\nRecorded deterministic Falsim cluster ${run.id} (${run.verdict}) in ${((performance.now() - t0) / 1000).toFixed(2)}s wall`,
      );
    } catch (err) {
      if (sim.isStarted) {
        for (const h of [nodes.server, nodes.client]) {
          console.error(`\n=== ${h.name} output (tail) ===`);
          for (const line of (await h.logs()).slice(-40)) console.error(line);
        }
      }
      throw err;
    }
  },
});
