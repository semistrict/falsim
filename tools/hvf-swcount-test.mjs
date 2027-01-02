#!/usr/bin/env node
/**
 * End-to-end Apple Silicon HVF verification for ARM64 software branch counting.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Cluster } from "../sdk/ts/sdk/dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..");

function runCli(falsimBin, args, { home, extraEnv = {}, check = true }) {
  const proc = spawnSync(falsimBin, args, {
    env: { ...process.env, FALSIM_HOME: home, ...extraEnv },
    encoding: "utf8",
  });
  if (check && proc.status !== 0) {
    throw new Error(
      `command failed (${proc.status}): ${[falsimBin, ...args].join(" ")}\nstdout:\n${proc.stdout}\nstderr:\n${proc.stderr}`,
    );
  }
  return proc;
}

function parseKv(text) {
  const out = {};
  for (const line of text.split("\n")) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      const k = line.slice(0, idx).trim();
      if (/^[A-Z0-9_]+$/.test(k)) {
        out[k] = line.slice(idx + 1).trim();
      }
    }
  }
  return out;
}

function testDoctor(falsimBin, home) {
  console.log("=== [1] falsim doctor (swcount auto vs off) ===");
  const pAuto = runCli(falsimBin, ["doctor"], { home, check: false });
  assert.ok(pAuto.stdout.includes("software branch counting"), pAuto.stdout);
  const pOff = runCli(falsimBin, ["doctor"], {
    home,
    extraEnv: { FALSIM_SWCOUNT: "off" },
    check: false,
  });
  assert.ok(pOff.stdout.includes("FALSIM_SWCOUNT=off"), pOff.stdout);
  console.log("PASS: doctor reports software branch counting (auto) and exit time (off)");
}

function testStandaloneClockAndOptOut(falsimBin, probeErofs, home) {
  console.log("=== [2] Standalone pure-CPU virtual clock (auto vs off) + replay ===");
  const pAuto = runCli(
    falsimBin,
    [
      "run",
      "--json",
      "--epoch",
      "1700000000",
      "--root",
      probeErofs,
      "--",
      "/swcount_compute_probe",
      "--clock",
    ],
    { home },
  );
  const runIdAuto = JSON.parse(pAuto.stdout).id;
  const outAuto = runCli(falsimBin, ["log", runIdAuto], { home }).stdout;
  const kvAuto = parseKv(outAuto);
  const deltaAuto = Number(kvAuto.DELTA_NS);
  assert.ok(
    deltaAuto >= 1_500_000,
    `expected >= 1.5ms pure-CPU virtual time, got ${deltaAuto}ns\n${outAuto}`,
  );
  runCli(falsimBin, ["replay", "--machine", "every", runIdAuto], { home });

  const pOff = runCli(
    falsimBin,
    [
      "run",
      "--json",
      "--swcount",
      "off",
      "--epoch",
      "1700000000",
      "--root",
      probeErofs,
      "--",
      "/swcount_compute_probe",
      "--clock",
    ],
    { home },
  );
  const runIdOff = JSON.parse(pOff.stdout).id;
  assert.notEqual(runIdOff, runIdAuto);
  const outOff = runCli(falsimBin, ["log", runIdOff], { home }).stdout;
  const kvOff = parseKv(outOff);
  const deltaOff = Number(kvOff.DELTA_NS);
  assert.ok(deltaOff < 100_000, `expected exit-time delta < 100us, got ${deltaOff}ns\n${outOff}`);
  assert.equal(kvAuto.ACC, kvOff.ACC);
  runCli(falsimBin, ["replay", "--machine", "every", runIdOff], { home });
  console.log(`PASS: pure-CPU virtual clock delta=${deltaAuto}ns (auto) vs ${deltaOff}ns (off)`);
}

function testStandalonePreempt(falsimBin, probeErofs, home) {
  console.log("=== [3] Standalone --preempt interrupts 0-syscall spin loop + replay ===");
  const p = runCli(
    falsimBin,
    [
      "run",
      "--json",
      "--preempt",
      "--epoch",
      "1700000000",
      "--root",
      probeErofs,
      "--",
      "/swcount_compute_probe",
      "--preempt",
    ],
    { home },
  );
  const runId = JSON.parse(p.stdout).id;
  const out = runCli(falsimBin, ["log", runId], { home }).stdout;
  const kv = parseKv(out);
  assert.equal(kv.PREEMPT_OK, "1", out);
  assert.ok(Number(kv.SPIN_ITERS) > 0, out);
  assert.ok(Number(kv.NAP_NS) >= 1_500_000, out);
  runCli(falsimBin, ["replay", "--machine", "every", runId], { home });
}

function testMultiprocessExecve(falsimBin, probeErofs, home) {
  console.log("=== [4] Multi-process execve re-wrapping (sh -> child probe) + replay ===");
  const p = runCli(
    falsimBin,
    [
      "run",
      "--json",
      "--epoch",
      "1700000000",
      "--root",
      probeErofs,
      "--",
      "/bin/sh",
      "-c",
      "/swcount_compute_probe --clock && echo CHILD_DONE=1",
    ],
    { home },
  );
  const runId = JSON.parse(p.stdout).id;
  const out = runCli(falsimBin, ["log", runId], { home }).stdout;
  const kv = parseKv(out);
  assert.equal(kv.CHILD_DONE, "1", out);
  assert.ok(Number(kv.DELTA_NS) >= 1_500_000, out);
  runCli(falsimBin, ["replay", "--machine", "every", runId], { home });
}

async function testClusterSdkSwcount(falsimBin, probeErofs, home) {
  console.log("=== [5] Multi-node SDK Cluster swcount=auto ===");
  process.env.FALSIM_HOME = home;
  const td = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-swc-snap-"));
  let delta = 0;
  try {
    const snapPath = path.join(td, "swcount-spin.rwcsnap");
    await using c = new Cluster({
      name: "hvf-swcount-cluster",
      seed: 7,
      epoch: 1_700_000_000,
      keyframes: true,
      swcount: "auto",
      falsimBin,
    });
    const spinner = c.addNode("spinner", ["/swcount_compute_probe", "--spin"], {
      root: probeErofs,
      role: "service",
      ip: "10.0.0.1",
      memMib: 128,
    });
    const worker = c.addNode("worker", ["/swcount_compute_probe", "--clock"], {
      root: probeErofs,
      role: "driver",
      ip: "10.0.0.2",
      memMib: 128,
    });
    await c.start();
    await c.advance({ ms: 30 });
    const cp = await c.checkpoint("mid-spin");
    await c.saveSnapshot(snapPath, { name: "mid-spin" });
    await c.advance({ ms: 20 });
    await c.rewind(cp.checkpoint);
    await c.advance({ ms: 20 });

    const workerOut = (await worker.logs()).join("\n");
    const spinnerOut = (await spinner.logs()).join("\n");
    assert.ok(spinnerOut.includes("SPIN_START=1"), spinnerOut);
    delta = Number(parseKv(workerOut).DELTA_NS ?? "0");
    assert.ok(delta >= 1_500_000, workerOut);

    await c.finish({ verdict: "passed" });
    const rep = await c.replay({ machine: "every" });
    assert.equal(rep.identical, true, JSON.stringify(rep));

    await using c2 = await Cluster.fromSnapshot(snapPath, {
      name: "hvf-swcount-reopen",
      keyframes: true,
      falsimBin,
    });
    await c2.advance({ ms: 20 });
    await c2.finish({ verdict: "passed" });
    const rep2 = await c2.replay({ machine: "every" });
    assert.equal(rep2.identical, true, JSON.stringify(rep2));
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }

  console.log("=== [6] Multi-node SDK Cluster swcount=off opt-out + replay ===");
  await using cOff = new Cluster({
    name: "hvf-swcount-off",
    seed: 7,
    epoch: 1_700_000_000,
    keyframes: true,
    swcount: "off",
    falsimBin,
  });
  const workerOff = cOff.addNode("worker", ["/swcount_compute_probe", "--clock"], {
    root: probeErofs,
    role: "driver",
    ip: "10.0.0.1",
    memMib: 128,
  });
  await cOff.start();
  await workerOff.waitExit({ timeout: "5s" });
  const deltaOff = Number(parseKv((await workerOff.logs()).join("\n")).DELTA_NS ?? "0");
  assert.ok(deltaOff < 100_000, `expected exit-time delta < 100us, got ${deltaOff}`);
  await cOff.finish({ verdict: "passed" });
  const repOff = await cOff.replay({ machine: "every" });
  assert.equal(repOff.identical, true, JSON.stringify(repOff));
  console.log(`PASS: Cluster SDK swcount=auto (${delta}ns) and swcount=off (${deltaOff}ns)`);
}

const falsimBin = process.env.FALSIM_BIN ?? path.join(REPO_ROOT, "target/debug/falsim");
const probeErofs = process.env.FALSIM_SWCOUNT_PROBE_EROFS;
assert.ok(probeErofs, "FALSIM_SWCOUNT_PROBE_EROFS is required");

const td = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-swcount-hvf-"));
try {
  const home = path.join(td, "home");
  fs.mkdirSync(home);
  testDoctor(falsimBin, home);
  testStandaloneClockAndOptOut(falsimBin, probeErofs, home);
  testStandalonePreempt(falsimBin, probeErofs, home);
  testMultiprocessExecve(falsimBin, probeErofs, home);
  await testClusterSdkSwcount(falsimBin, probeErofs, home);
  console.log("\nALL ARM64 HVF SWCOUNT END-TO-END TESTS PASSED!");
} finally {
  fs.rmSync(td, { recursive: true, force: true });
}
