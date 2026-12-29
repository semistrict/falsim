/**
 * 2-VM deterministic lossless video pixel-comparison for GitHub Markdown
 * scroll jank. Frame analysis and fidelity gates live in
 * `./scroll_jank/videoHarness.ts`.
 *
 * Run with:
 *   npx falsim run examples/cluster/scrollJankVideo.ts
 *   npx falsim run examples/cluster/scrollJankVideo.ts --mode fixed --no-video
 */

import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { defineWorkload } from "falsim";
import compose from "./scroll_jank/compose.yaml";
import {
  flagFloat,
  flagInt,
  requireCond,
  runScrollBranch,
  verifyVideoGates,
  type BranchResult,
} from "./scroll_jank/videoHarness.ts";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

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
        if (i > 0 && snap) await snap.restore();
        results[mode] = await runScrollBranch(nodes.server, nodes.client, {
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

      if (!skipAssertions) verifyVideoGates(results, fps);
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
