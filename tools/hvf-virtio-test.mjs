#!/usr/bin/env node
/**
 * Apple Silicon HVF end-to-end VirtIO v2 and Nested L2 KVM test suite.
 *
 * Run via `./tools/test-hvf-virtio.sh` (not wired into CI).
 * Exercises L1 HVF VirtIO v2, standalone VirtIO, guest determinism probe,
 * non-zero schedule IRQ determinism, nested EL2 cache determinism, and
 * nested L2 VirtIO matrix.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Cluster } from "../sdk/ts/sdk/dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..");
const VIRTIO_V2_SCRIPT = path.join(
  REPO_ROOT,
  "crates",
  "falsim-core",
  "tests",
  "guest",
  "virtio_v2_e2e.sh",
);
const GUEST_DIR = path.join(HERE, "guest");

async function waitForLog(node, needle, cluster, maxSteps = 300) {
  for (let i = 0; i < maxSteps; i += 1) {
    const logs = await node.logs();
    if (logs.some((line) => line.includes(needle))) {
      return logs;
    }
    await cluster.advance({ ms: 100 });
  }
  const logs = await node.logs();
  throw new Error(
    `timed out waiting for ${JSON.stringify(needle)}; logs:\n${logs.slice(-40).join("\n")}`,
  );
}

async function runL1VirtioV2Once(falsimBin, tag, seed, snapPath) {
  const scriptText = fs.readFileSync(VIRTIO_V2_SCRIPT, "utf8");
  const peerText = fs.readFileSync(path.join(GUEST_DIR, "hvf_l1_net_peer.sh"), "utf8");

  await using c = new Cluster({
    name: tag,
    seed,
    epoch: 1_700_000_000,
    keyframes: true,
    falsimBin,
  });
  const n0 = c.addNode("n0", ["/bin/sh", "/tmp/virtio_v2_e2e.sh"], {
    role: "driver",
    ip: "10.0.0.1",
    memMib: 256,
    diskMib: 16,
    diskMount: "",
    files: { "/tmp/virtio_v2_e2e.sh": scriptText },
  });
  c.addNode("n1", ["/bin/sh", "/tmp/hvf_l1_net_peer.sh"], {
    role: "service",
    ip: "10.0.0.2",
    memMib: 128,
    files: { "/tmp/hvf_l1_net_peer.sh": peerText },
  });
  await c.start();
  await waitForLog(n0, "READY_FOR_CONSOLE", c);
  await n0.sendInput(Buffer.from("PING-VIRTIO-CONSOLE\n"));
  await waitForLog(n0, "READY_FOR_CRASH", c);

  const preStats = await n0.diskStats();
  assert.ok(
    preStats.dirty_sectors >= 8,
    `expected dirty sectors before crash: ${JSON.stringify(preStats)}`,
  );

  if (snapPath !== null) {
    await c.saveSnapshot(snapPath, { name: "pre-crash" });
  }

  await n0.crash();
  await n0.restart();
  await n0.waitExit({ timeout: "15s" });

  const out = (await n0.logs()).join("\n");
  assert.ok(out.includes("VIRTIO_BLK_SIZE=32768"), out);
  assert.ok(out.includes("VIRTIO_BLK_SERIAL=falsum-vda"), out);
  assert.ok(out.includes("CONSOLE_RX=PING-VIRTIO-CONSOLE"), out);
  assert.ok(out.includes("POST_CRASH_PERSISTED=durable-virtio-blk"), out);
  assert.ok(out.includes("POST_CRASH_UNFLUSHED=dropped"), out);

  const stats = await n0.diskStats();
  assert.ok(stats.flushes >= 1, JSON.stringify(stats));
  assert.equal(stats.power_losses, 1, JSON.stringify(stats));

  const rngLine = out.split("\n").find((line) => line.startsWith("VIRTIO_RNG_HEX="));
  assert.ok(rngLine, out);
  const rngHex = rngLine.slice("VIRTIO_RNG_HEX=".length).trim();
  assert.equal(rngHex.length, 64, rngHex);

  await c.finish({ verdict: "passed" });
  const replay = await c.replay({ machine: "every" });
  assert.equal(replay.identical, true, JSON.stringify(replay));
  return [rngHex, out];
}

async function testL1HvfVirtioV2(falsimBin) {
  console.log("=== [Suite 1] L1 HVF VirtIO v2 (blk/console/rng/net/fs + crash + replay) ===");
  const td = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-hvf-s1-"));
  try {
    const snapPath = path.join(td, "pre-crash.rwcsnap");
    const [rng1, out1] = await runL1VirtioV2Once(falsimBin, "hvf-v2-s42-a", 42, snapPath);
    const [rng2, out2] = await runL1VirtioV2Once(falsimBin, "hvf-v2-s42-b", 42, null);
    const [rng3] = await runL1VirtioV2Once(falsimBin, "hvf-v2-s99", 99, null);
    assert.ok(rng1 === rng2 && out1 === out2, "L1 HVF virtio-rng/output must be deterministic");
    assert.notEqual(rng1, rng3, "L1 HVF virtio-rng must differ across seeds");

    await using c2 = await Cluster.fromSnapshot(snapPath, {
      name: "hvf-v2-reopen",
      keyframes: true,
      falsimBin,
    });
    const n0Reopen = c2.node("n0");
    await n0Reopen.crash();
    await n0Reopen.restart();
    await n0Reopen.waitExit({ timeout: "15s" });
    const reopenOut = (await n0Reopen.logs()).join("\n");
    assert.ok(reopenOut.includes("POST_CRASH_PERSISTED=durable-virtio-blk"), reopenOut);
    assert.ok(reopenOut.includes("POST_CRASH_UNFLUSHED=dropped"), reopenOut);
    await c2.finish({ verdict: "passed" });
    const reopenReplay = await c2.replay({ machine: "every" });
    assert.equal(reopenReplay.identical, true, JSON.stringify(reopenReplay));

    const ext4Script = fs.readFileSync(path.join(GUEST_DIR, "hvf_l1_ext4_autoformat.sh"), "utf8");
    await using cExt4 = new Cluster({
      name: "hvf-mke2fs-autoformat",
      seed: 42,
      epoch: 1_700_000_000,
      keyframes: true,
      falsimBin,
    });
    const nExt4 = cExt4.addNode("n0", ["/bin/sh", "/tmp/hvf_l1_ext4_autoformat.sh"], {
      role: "driver",
      memMib: 192,
      diskMib: 32,
      diskMount: "/data",
      files: { "/tmp/hvf_l1_ext4_autoformat.sh": ext4Script },
    });
    await cExt4.start();
    await waitForLog(nExt4, "READY_FOR_DISK_EIO", cExt4);
    await nExt4.setDiskFaults({ seed: 177, ioErrorPpm: 1_000_000 });
    await nExt4.sendInput(Buffer.from("GO_EIO\n"));
    await waitForLog(nExt4, "DISK_EIO_OBSERVED", cExt4);
    await nExt4.setDiskFaults({ seed: 177, ioErrorPpm: 0 });
    await nExt4.sendInput(Buffer.from("GO_CLEAR\n"));
    await waitForLog(nExt4, "READY_FOR_EXT4_CRASH", cExt4);
    await nExt4.crash();
    await nExt4.restart();
    await nExt4.waitExit({ timeout: "15s" });
    const ext4Out = (await nExt4.logs()).join("\n");
    assert.ok(ext4Out.includes("POST_CRASH_EXT4=ext4-ok"), ext4Out);
    const ext4Stats = await nExt4.diskStats();
    assert.ok(ext4Stats.io_errors_injected >= 1, JSON.stringify(ext4Stats));
    await cExt4.finish({ verdict: "passed" });
    const ext4Replay = await cExt4.replay({ machine: "every" });
    assert.equal(ext4Replay.identical, true, JSON.stringify(ext4Replay));
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
  console.log("Suite 1 PASSED");
}

function cli(project, falsimBin, args, stdin) {
  return execFileSync(falsimBin, args, {
    cwd: project,
    env: { ...process.env, FALSIM_HOME: path.join(project, "oci") },
    input: stdin,
    encoding: "utf8",
  });
}

function testL1HvfStandalone(falsimBin, busyboxErofs) {
  console.log("=== [Suite 2] L1 HVF Standalone (virtio-console/rng + replay/cat/files/shell) ===");
  const project = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-hvf-s2-"));
  try {
    const output = cli(project, falsimBin, [
      "run",
      "--root",
      busyboxErofs,
      "--name",
      "hvf-standalone",
      "--",
      "/bin/sh",
      "-c",
      "set -eu; test -c /dev/hvc0; test -c /dev/hwrng; echo hello-hvf > /tmp/probe.txt; echo HVF_S2_OK",
    ]);
    assert.ok(output.includes("HVF_S2_OK"), output);
    const manifest = JSON.parse(cli(project, falsimBin, ["show", "hvf-standalone", "--json"]));
    const runId = manifest.id;
    assert.equal(manifest.nodes[0].spec.virtio_devices, true);
    const steps = String(manifest.outcome.nodes[0].steps);

    cli(project, falsimBin, ["replay", runId, "--machine", "every"]);
    const catOut = cli(project, falsimBin, ["cat", runId, steps, "/tmp/probe.txt"]).trim();
    assert.equal(catOut, "hello-hvf");

    const filesOut = cli(project, falsimBin, ["files", runId, steps, "/tmp"]);
    assert.ok(filesOut.includes("probe.txt"), filesOut);

    const shellOut = cli(
      project,
      falsimBin,
      ["shell", runId, steps],
      "cat /tmp/probe.txt\necho HVF_S2_SHELL_OK\nexit\n",
    );
    assert.ok(shellOut.includes("hello-hvf") && shellOut.includes("HVF_S2_SHELL_OK"), shellOut);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
  console.log("Suite 2 PASSED");
}

function testL1HvfDeterminismProbe(falsimBin, probeErofs) {
  console.log(
    "=== [Suite 2b] L1 HVF Guest Determinism Probe (EL0 counters, sysgenid reseed, UFFD WP, CMA) ===",
  );
  const td = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-hvf-det-"));
  try {
    const projectA = path.join(td, "project-a");
    const projectB = path.join(td, "project-b");
    fs.mkdirSync(projectA);
    fs.mkdirSync(projectB);

    const runIds = (project) =>
      new Set(
        cli(project, falsimBin, ["ls", "--json"])
          .split("\n")
          .filter(Boolean)
          .map((line) => JSON.parse(line).id),
      );

    const runProbe = (name, seed, project) => {
      const before = runIds(project);
      const out = cli(project, falsimBin, [
        "run",
        "--root",
        probeErofs,
        "--seed",
        String(seed),
        "--name",
        name,
        "--",
        "/determinism_probe",
      ]);
      const newIds = [...runIds(project)].filter((id) => !before.has(id));
      assert.equal(newIds.length, 1);
      return [newIds[0], out];
    };

    const field = (text, prefix) => {
      const line = text.split("\n").find((l) => l.startsWith(prefix));
      assert.ok(line, `missing ${prefix} in:\n${text}`);
      return line.slice(prefix.length).trim();
    };

    const [runA, outA] = runProbe("hvf-det-s42-a", 42, projectA);
    const [, outB] = runProbe("hvf-det-s42-b", 42, projectB);
    const [, outC] = runProbe("hvf-det-s99", 99, projectA);

    for (const marker of [
      "COUNTERS=",
      "PRE_FORK_GEN=0",
      "POST_FORK_GEN=0",
      "POST_FORK_WATCH=0,0,-1,4294967295,11,-1,11",
      "UFFD_WP_OK",
      "CMA_OK",
      "DETERMINISM_PROBE_OK",
    ]) {
      assert.ok(outA.includes(marker), `missing ${marker} in:\n${outA}`);
    }
    assert.equal(outA, outB);
    assert.notEqual(field(outA, "GETRANDOM="), field(outC, "GETRANDOM="));
    cli(projectA, falsimBin, ["replay", runA, "--machine", "every"]);

    const stepLog = cli(projectA, falsimBin, ["log", runA, "--steps"]);
    const preMatch = /^\s*(\d+)\s+.*PRE_FORK_GEN=0/m.exec(stepLog);
    assert.ok(preMatch, stepLog);
    const forkStep = Number(preMatch[1]) + 10;

    const beforeFork = runIds(projectA);
    const forkOut = cli(projectA, falsimBin, ["fork", runA, String(forkStep), "--seed", "999"]);
    const forkIds = [...runIds(projectA)].filter((id) => !beforeFork.has(id));
    assert.equal(forkIds.length, 1);

    assert.ok(forkOut.includes("POST_FORK_GEN=1"), forkOut);
    assert.ok(forkOut.includes("POST_FORK_WATCH=1,1,4,1,0,-1,11"), forkOut);
    assert.ok(forkOut.includes("UFFD_WP_OK") && forkOut.includes("CMA_OK"), forkOut);
    assert.ok(forkOut.includes("DETERMINISM_PROBE_OK"), forkOut);
    assert.notEqual(field(forkOut, "POST_GETRANDOM="), field(outA, "POST_GETRANDOM="));
    cli(projectA, falsimBin, ["replay", forkIds[0], "--machine", "every"]);
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
  console.log("Suite 2b PASSED");
}

async function testL1HvfScheduleIrqDeterminism(falsimBin) {
  console.log("=== [Suite 2c] L1 HVF Non-Zero Schedule & Deferred IRQ Keyframe Determinism ===");
  const scriptText = fs.readFileSync(path.join(GUEST_DIR, "hvf_schedule_irq.sh"), "utf8");
  for (const schedule of [1, 2]) {
    await using c = new Cluster({
      name: `hvf-sched-irq-${schedule}`,
      seed: 1,
      schedule,
      epoch: 1_700_000_000,
      keyframes: true,
      falsimBin,
    });
    const n0 = c.addNode("driver", ["/bin/sh", "/tmp/hvf_schedule_irq.sh"], {
      role: "driver",
      ip: "10.0.0.1",
      memMib: 64,
      files: { "/tmp/hvf_schedule_irq.sh": scriptText },
    });
    await c.start();
    await n0.waitExit({ timeout: "5s" });
    const logs = (await n0.logs()).join("\n");
    assert.ok(logs.includes("HVF_SCHEDULE_IRQ_OK"), logs);
    await c.finish({ verdict: "passed" });
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const replay = await c.replay({ machine: "every" });
      assert.equal(replay.identical, true, `schedule=${schedule} replay ${attempt}/5 diverged`);
    }
  }

  const peerText = fs.readFileSync(
    path.join(REPO_ROOT, "crates/falsim-core/tests/guest/schedule_irq_net_peer.sh"),
    "utf8",
  );
  const driverText = fs.readFileSync(
    path.join(REPO_ROOT, "crates/falsim-core/tests/guest/schedule_irq_net_driver.sh"),
    "utf8",
  );
  await using c = new Cluster({
    name: "hvf-sched-irq-net",
    seed: 1,
    schedule: 1,
    epoch: 1_700_000_000,
    latencyMs: 2,
    jitterMs: 1,
    keyframes: true,
    falsimBin,
  });
  c.addNode("svc", ["/bin/sh", "/tmp/schedule_irq_net_peer.sh"], {
    role: "service",
    ip: "10.0.0.1",
    memMib: 96,
    files: { "/tmp/schedule_irq_net_peer.sh": peerText },
  });
  const drv = c.addNode("driver", ["/bin/sh", "/tmp/schedule_irq_net_driver.sh"], {
    role: "driver",
    ip: "10.0.0.2",
    memMib: 96,
    files: { "/tmp/schedule_irq_net_driver.sh": driverText },
  });
  await c.start();
  await c.advance({ ms: 400 });
  const snap = await c.snapshot("mid-hvf-sched-net");
  await drv.waitExit({ timeout: "10s" });
  const out1 = await drv.logs();
  assert.ok(
    out1.some((line) => line.includes("SCHEDULE_IRQ_NET_OK")),
    out1.join("\n"),
  );
  await c.restore(snap);
  await drv.waitExit({ timeout: "10s" });
  const out2 = await drv.logs();
  assert.deepEqual(out1, out2);
  await c.finish({ verdict: "passed" });
  for (let attempt = 1; attempt <= 5; attempt += 1) {
    const replay = await c.replay({ machine: "every" });
    assert.equal(replay.identical, true, `2-node net schedule=1 replay ${attempt}/5 diverged`);
  }
  console.log("Suite 2c PASSED");
}

async function testL1HvfNestedCacheDeterminism(falsimBin) {
  console.log("=== [Suite 2d] L1 HVF Nested EL2 Concurrent Heterogeneous-Core Determinism ===");
  const driverText = fs.readFileSync(
    path.join(GUEST_DIR, "hvf_nested_cache_determinism.sh"),
    "utf8",
  );
  const peerText = fs.readFileSync(path.join(GUEST_DIR, "hvf_l1_net_peer.sh"), "utf8");

  async function runOne(idx) {
    await using c = new Cluster({
      name: `hvf-nested-cache-det-${idx}`,
      seed: 42,
      epoch: 1_700_000_000,
      keyframes: true,
      falsimBin,
    });
    const n0 = c.addNode("n0", ["/bin/sh", "/tmp/hvf_nested_cache_determinism.sh"], {
      role: "driver",
      ip: "10.0.0.1",
      memMib: 256,
      nestedKvm: true,
      files: { "/tmp/hvf_nested_cache_determinism.sh": driverText },
    });
    c.addNode("n1", ["/bin/sh", "/tmp/hvf_l1_net_peer.sh"], {
      role: "service",
      ip: "10.0.0.2",
      memMib: 128,
      files: { "/tmp/hvf_l1_net_peer.sh": peerText },
    });
    await c.start();
    await n0.waitExit({ timeout: "10s" });
    const out = (await n0.logs()).join("\n");
    assert.ok(out.includes("HVF_NESTED_CACHE_DETERMINISM_OK:"), out);
    await c.finish({ verdict: "passed" });
    const replay = await c.replay({ machine: "every" });
    assert.equal(replay.identical, true, `concurrent nested run ${idx} diverged`);
    return out;
  }

  const outputs = [];
  for (let batch = 0; batch < 2; batch += 1) {
    const batchOut = await Promise.all([0, 1, 2, 3].map((i) => runOne(batch * 4 + i)));
    outputs.push(...batchOut);
  }
  assert.equal(
    new Set(outputs).size,
    1,
    "concurrent nested_kvm=True runs produced different output",
  );
  console.log("Suite 2d PASSED");
}

function buildNestedPayloadTar(outPath, linuxFalsim, kernel, initrd, busyboxErofs) {
  const stage = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-hvf-tar-"));
  try {
    fs.copyFileSync(linuxFalsim, path.join(stage, "falsim"));
    fs.copyFileSync(kernel, path.join(stage, "Image"));
    fs.copyFileSync(initrd, path.join(stage, "initrd"));
    fs.copyFileSync(busyboxErofs, path.join(stage, "busybox.erofs"));
    execFileSync("tar", [
      "-cf",
      outPath,
      "-C",
      stage,
      "falsim",
      "Image",
      "initrd",
      "busybox.erofs",
    ]);
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }
  const size = fs.statSync(outPath).size;
  const pad = (4096 - (size % 4096)) % 4096;
  if (pad > 0) {
    fs.appendFileSync(outPath, Buffer.alloc(pad));
  }
}

async function testNestedL2VirtioMatrix(falsimBin, linuxFalsim, kernel, initrd, busyboxErofs) {
  console.log("=== [Suite 3] L1 HVF (nested_kvm=True) + L2 Nested Falsim VirtIO Matrix ===");
  const td = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-hvf-s3-"));
  try {
    const payloadTar = path.join(td, "nested-payload.tar");
    buildNestedPayloadTar(payloadTar, linuxFalsim, kernel, initrd, busyboxErofs);

    const l2ClusterSpec = JSON.parse(
      fs.readFileSync(path.join(GUEST_DIR, "l2_cluster.json"), "utf8"),
    );
    const nodeScripts = {
      a: [
        "/tmp/l2_cluster_node_a.sh",
        fs.readFileSync(path.join(GUEST_DIR, "l2_cluster_node_a.sh"), "utf8"),
      ],
      b: [
        "/tmp/l2_cluster_node_b.sh",
        fs.readFileSync(path.join(GUEST_DIR, "l2_cluster_node_b.sh"), "utf8"),
      ],
    };
    for (const nodeCfg of l2ClusterSpec.nodes) {
      const [scriptPath, scriptText] = nodeScripts[nodeCfg.name];
      nodeCfg.files = [{ path: scriptPath, contents: scriptText }];
    }

    const files = {
      "/tmp/nested_l2_virtio_matrix.sh": fs.readFileSync(
        path.join(GUEST_DIR, "nested_l2_virtio_matrix.sh"),
        "utf8",
      ),
      "/tmp/l2_cluster.json": JSON.stringify(l2ClusterSpec, null, 2),
    };
    const peerText = fs.readFileSync(path.join(GUEST_DIR, "hvf_l1_net_peer.sh"), "utf8");

    await using c = new Cluster({
      name: "nested-l2-virtio-matrix",
      seed: 42,
      epoch: 1_700_000_000,
      keyframes: true,
      falsimBin,
    });
    const n0 = c.addNode("n0", ["/bin/sh", "/tmp/nested_l2_virtio_matrix.sh"], {
      role: "driver",
      ip: "10.0.0.1",
      memMib: 1024,
      nestedKvm: true,
      diskImage: payloadTar,
      diskMount: "",
      files,
    });
    c.addNode("n1", ["/bin/sh", "/tmp/hvf_l1_net_peer.sh"], {
      role: "service",
      ip: "10.0.0.2",
      memMib: 128,
      files: { "/tmp/hvf_l1_net_peer.sh": peerText },
    });
    await c.start();
    await c.advance({ ms: 800 });
    const snap = await c.snapshot("mid-nested-l2");

    await n0.waitExit({ timeout: "180s" });
    const out1 = await n0.logs();
    const joined1 = out1.join("\n");
    for (const marker of [
      "L1_NESTED_DEVICES_OK",
      "L2_STANDALONE_RUN_OK",
      "L2_STANDALONE_ALL_OK",
      "L2_CLUSTER_NODE_A_OK",
      "L2_CLUSTER_ALL_OK",
      "NESTED_L2_VIRTIO_MATRIX_OK",
    ]) {
      assert.ok(joined1.includes(marker), `missing ${marker}:\n${joined1.slice(-4000)}`);
    }

    await c.restore(snap);
    await n0.waitExit({ timeout: "180s" });
    const out2 = await n0.logs();
    assert.deepEqual(out1, out2);

    await c.finish({ verdict: "passed" });
    const replay = await c.replay({ machine: "every" });
    assert.equal(replay.identical, true, JSON.stringify(replay));
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
  console.log("Suite 3 PASSED");
}

async function main() {
  const falsimBin = process.env.FALSIM_BIN;
  const kernel = process.env.FALSIM_KERNEL;
  const initrd = process.env.FALSIM_INITRD;
  const busyboxErofs = process.env.FALSIM_TEST_EROFS;
  const linuxFalsim = process.env.FALSIM_LINUX_BIN;
  const determinismProbeErofs = process.env.FALSIM_DETERMINISM_PROBE_EROFS;
  assert.ok(
    falsimBin && kernel && initrd && busyboxErofs && linuxFalsim && determinismProbeErofs,
    "missing required FALSIM_* environment variables",
  );

  await testL1HvfVirtioV2(falsimBin);
  testL1HvfStandalone(falsimBin, busyboxErofs);
  testL1HvfDeterminismProbe(falsimBin, determinismProbeErofs);
  await testL1HvfScheduleIrqDeterminism(falsimBin);
  await testL1HvfNestedCacheDeterminism(falsimBin);
  await testNestedL2VirtioMatrix(falsimBin, linuxFalsim, kernel, initrd, busyboxErofs);
  console.log("ALL HVF + NESTED L2 VIRTIO SUITES PASSED");
}

const project = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-hvf-project-"));
const prev = process.cwd();
try {
  process.chdir(project);
  await main();
} finally {
  process.chdir(prev);
  fs.rmSync(project, { recursive: true, force: true });
}
