/**
 * Native Wayland Chromium demo driven purely by Falsim's deterministic
 * paravirtual HID devices (`/dev/input/event0` pointer + `/dev/input/event1`
 * keyboard) loaded from `wayland_hid/compose.yaml` via typed codegen.
 *
 * Run with:
 *   npx falsim run examples/cluster/wayland_hid_demo.ts
 */

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { defineWorkload } from "falsim";
import { compose } from "./wayland_hid/compose.falsim.ts";

export default defineWorkload({
  compose,

  async run({ sim, nodes }) {
    const t0 = performance.now();
    try {
      await nodes.desktop.waitSignal("chrome_launched", { timeout: "150s" });

      // Give Chromium virtual time to paint the Umami /login page.
      const tLaunch = await sim.advance("2500ms");
      console.log(
        `[desktop] Chromium painted /login at ${(Number(tLaunch.cluster_ns) / 1e6).toFixed(1)}ms VT`,
      );

      const userPos = [640, 250] as const;
      const passPos = [640, 325] as const;
      const btnPos = [640, 382] as const;

      // 1. Glide to Username input, click, and type "admin".
      await nodes.desktop.input.glideMouse([180, 140], userPos, { steps: 12, step: "20ms" });
      await sim.advance("80ms");
      await nodes.desktop.input.click(userPos[0], userPos[1], { moveMs: 20, holdMs: 45 });
      await sim.advance("120ms");
      await nodes.desktop.input.type("admin", { delayMs: 45 });
      await sim.advance("180ms");

      // 2. Glide to Password input, click, and type "umami".
      await nodes.desktop.input.glideMouse(userPos, passPos, { steps: 8, step: "20ms" });
      await sim.advance("80ms");
      await nodes.desktop.input.click(passPos[0], passPos[1], { moveMs: 20, holdMs: 45 });
      await sim.advance("120ms");
      await nodes.desktop.input.type("umami", { delayMs: 45 });
      await sim.advance("200ms");

      // 3. Glide to the Login button and click.
      await nodes.desktop.input.glideMouse(passPos, btnPos, { steps: 8, step: "20ms" });
      await sim.advance("80ms");
      await nodes.desktop.input.click(btnPos[0], btnPos[1], { moveMs: 20, holdMs: 50 });

      // Let Umami authenticate against PostgreSQL and render the dashboard.
      const tAfter = await sim.advance("3500ms");
      console.log(
        `[desktop] HID login sequence finished at ${(Number(tAfter.cluster_ns) / 1e6).toFixed(1)}ms VT`,
      );

      await nodes.desktop.waitBarrier("done", { timeout: "15s" });
      await nodes.desktop.release("done");
      await nodes.desktop.waitSignal("hid_done", { timeout: "15s" });
      const exitRes = await nodes.desktop.waitExit({ timeout: "15s" });
      assert.equal(exitRes.exit_code, 0, `desktop exited with ${JSON.stringify(exitRes)}`);
      const run = await sim.finish({ verdict: "passed" });
      console.log(
        `recorded HID cluster ${run.id} (${run.verdict}) in ${((performance.now() - t0) / 1000).toFixed(2)}s wall ` +
          `(${(Number(exitRes.cluster_ns) / 1e6).toFixed(1)}ms VT)`,
      );
    } catch (err) {
      if (sim.isStarted) {
        for (const h of [nodes.db, nodes.app, nodes.desktop]) {
          console.error(`\n=== ${h.name} output (tail) ===`);
          for (const line of (await h.logs()).slice(-30)) {
            console.error(line);
          }
        }
      }
      throw err;
    }
  },
});
