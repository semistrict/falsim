/**
 * Deterministic Jepsen (`jepsen 0.3.10` + `jepsen-io/nats`) scenarios against
 * unmodified NATS 2.12.1. Jepsen controls faults from the guest JVM.
 *
 * Run with:
 *   npx falsim run examples/jepsen-nats/index.ts --scenario healthy
 *   npx falsim run examples/jepsen-nats/index.ts --scenario crash-loss
 *   npx falsim run examples/jepsen-nats/index.ts --scenario ab --replay
 *   npx falsim run examples/jepsen-nats/index.ts --scenario chaos
 *   npx falsim run examples/jepsen-nats/index.ts --scenario all --replay
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { defineWorkload } from "falsim";
import { runJepsenScenario } from "./jepsenHarness.ts";

function buildJar() {
  const target = path.join(import.meta.dirname, "target");
  fs.mkdirSync(target, { recursive: true });
  const stage = fs.mkdtempSync(path.join(target, "export-"));
  const jar = "jepsen-nats.jar";
  try {
    execFileSync(
      process.env.FALSIM_DOCKER || "docker",
      ["build", "-f", "Dockerfile.jepsen", "--target", "jar", "--output", stage, "."],
      { cwd: import.meta.dirname, stdio: "inherit" },
    );
    fs.renameSync(path.join(stage, jar), path.join(target, jar));
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }
}

export default defineWorkload({
  name: "jepsen-nats",

  async run({ args }) {
    buildJar();
    const scenario = args.scenario ?? "ab";
    const syncInterval =
      typeof args.flags["sync-interval"] === "string" ? args.flags["sync-interval"] : "2m";
    const verifyReplay = Boolean(args.flags.replay);

    const summary: Record<string, unknown> = {};
    if (scenario === "healthy" || scenario === "all") {
      summary.healthy = await runJepsenScenario({
        label: "healthy",
        nemesis: "none",
        timeLimit: 10,
        finalTimeLimit: 8,
        syncInterval,
        expectValid: true,
        verifyReplay,
      });
    }
    if (scenario === "crash-loss" || scenario === "ab" || scenario === "all") {
      summary["crash-loss-2m"] = await runJepsenScenario({
        label: "sync-2m",
        nemesis: "kill",
        dbTargets: "all",
        timeLimit: 16,
        finalTimeLimit: 12,
        nemesisInterval: 4,
        syncInterval: scenario === "crash-loss" ? syncInterval : "2m",
        expectValid: scenario === "crash-loss" && syncInterval === "always",
        verifyReplay,
      });
    }
    if (scenario === "ab" || scenario === "all") {
      summary["crash-safe-always"] = await runJepsenScenario({
        label: "sync-always",
        nemesis: "kill",
        dbTargets: "all",
        timeLimit: 16,
        finalTimeLimit: 12,
        nemesisInterval: 4,
        syncInterval: "always",
        expectValid: true,
        verifyReplay,
      });
    }
    if (scenario === "chaos" || scenario === "all") {
      summary.chaos = await runJepsenScenario({
        label: "chaos",
        nemesis: "partition,pause,clock,kill",
        dbTargets: "one,majority,all",
        timeLimit: 22,
        finalTimeLimit: 12,
        nemesisInterval: 3,
        syncInterval,
        expectValid: syncInterval === "always",
        verifyReplay,
      });
    }

    console.log("\n=== SUMMARY ===");
    console.log(JSON.stringify(summary, null, 2));
    return summary;
  },
});
