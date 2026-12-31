/**
 * 2-VM deterministic lossless video pixel-comparison for GitHub Markdown
 * scroll jank. Frame analysis and fidelity gates live in
 * `./videoHarness.ts`.
 *
 * Run with:
 *   npx falsim run examples/scroll-jank/index.ts
 *   npx falsim run examples/scroll-jank/index.ts --mode fixed --no-video
 */

import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { Cluster, defineWorkload, type ComposeWorkload } from "falsim";
import compose, { type ServiceName } from "./compose.yaml";
import {
  flagFloat,
  flagInt,
  requireCond,
  runScrollBranch,
  verifyVideoGates,
  type BranchResult,
} from "./videoHarness.ts";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

export default defineWorkload((args): ComposeWorkload<ServiceName> => {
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

  const t0 = performance.now();
  return {
    compose,
    keyframes: true,
    network: { latencyMs, jitterUs },
    services: {
      server: {
        env: {
          VIEWPORT_W: String(width),
          VIEWPORT_H: String(height),
          SERVER_RENDER_DELAY_MS: String(serverRenderDelayMs),
        },
      },
      client: {
        env: {
          VIEWPORT_W: String(width),
          VIEWPORT_H: String(height),
          SCROLL_CONFIG: JSON.stringify({
            modes: modeArg === "both" ? ["buggy", "fixed"] : [modeArg],
            frames,
            fps,
            delta_y: deltaY,
            cursor_x: cursorX,
            cursor_y: cursorY,
            pre_frames: preFrames,
            post_frames: postFrames,
          }),
        },
        display: display ? { width, height } : false,
      },
    },
    async afterRun(report) {
      await using sim = new Cluster<ServiceName>();
      requireCond(
        report.verdict === "passed" && report.branches.length > 0,
        JSON.stringify(report),
      );
      const results: Record<string, BranchResult> = {};
      for (const { branch, cluster_id, reports } of report.branches) {
        const mode = String(branch);
        requireCond(Boolean(cluster_id), "missing recording for " + mode);
        const steps = Object.fromEntries(
          (reports as Array<{ node: string; step: number }>).map((r) => [r.node, r.step]),
        );
        results[mode] = await runScrollBranch(sim, cluster_id!, steps, {
          mode,
          branchDir: path.join(outDir, mode),
          frames,
          fps,
          latencyMs,
          jitterUs,
          panelScale,
          writeVideo,
        });
      }
      if (!skipAssertions) verifyVideoGates(results, fps);
      console.log(
        `Recorded ${report.passed_leaves} modes in ${((performance.now() - t0) / 1000).toFixed(2)}s`,
      );
    },
  };
});
