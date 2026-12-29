/**
 * Deterministic FoundationDB 8.0.1 cluster simulation & real historical bug
 * repros (`stale-peer`, `globalconfig-crash`, `stale-coordinator-dns`,
 * `peek-timeout-clog`, `subnet-prefix-bypass`, `reboot-chaos`, `all`).
 *
 * Run with:
 *   npx falsim run examples/cluster/foundationdb_sim.ts --scenario stale-peer
 *   npx falsim run examples/cluster/foundationdb_sim.ts --scenario globalconfig-crash
 *   npx falsim run examples/cluster/foundationdb_sim.ts --scenario all --replay
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Cluster, defineWorkload } from "falsim";
import { compose, type ServiceName } from "./foundationdb/compose.falsim.ts";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "..", "..");
const GUEST_DIR = path.join(THIS_DIR, "foundationdb");
const PY_SDK_DIR = path.join(REPO_ROOT, "sdk", "python", "falsim");

function fdbGuestFiles(clientScript: string): Record<string, string> {
  const files: Record<string, string> = {
    "/build/run_fdb.sh": fs.readFileSync(path.join(GUEST_DIR, "run_fdb.sh"), "utf8"),
    [`/build/${clientScript}`]: fs.readFileSync(path.join(GUEST_DIR, clientScript), "utf8"),
  };
  for (const name of ["__init__.py", "cov.py", "guest.py", "types.py"]) {
    files[`/build/falsim__${name}`] = fs.readFileSync(path.join(PY_SDK_DIR, name), "utf8");
  }
  return files;
}

async function maybeReplay(sim: Cluster<string>, verifyReplay: boolean) {
  if (!verifyReplay) return null;
  const rep = await sim.replay({ machine: "none" });
  assert.equal(rep.identical, true);
  return {
    identical: true,
    total_events: rep.total_events,
    net_events: rep.net_events,
  };
}

async function runStalePeerTrial(mode: "buggy" | "fixed", verifyReplay: boolean) {
  await using sim = new Cluster<ServiceName>({ keyframes: false });
  await sim.loadCompose(compose.path, { name: `fdb-stale-peer-${mode}` });
  const client = sim.configureNode("client", {
    command: ["python3", "-u", "/build/stale_peer_client.py", mode],
  });

  await sim.start();
  const cfg = await sim.waitFor.signal(undefined, {
    names: ["configured", "configure-failed"],
    timeout: "30s",
  });
  assert.equal(cfg?.name, "configured");
  const warm = await sim.waitFor.signal("warmed-up", { timeout: "30s" });
  assert.ok(warm);
  await client.waitBarrier("ss-killed", { timeout: "10s" });

  const preEvents = ((await sim.network.events({ node: "client" })).events ?? []) as Array<{
    type?: string;
    summary?: string;
  }>;
  const candidates: Array<{ cnt: number; name: ServiceName; ip: string }> = (
    [
      ["fdb4", "10.0.0.4"],
      ["fdb5", "10.0.0.5"],
      ["fdb6", "10.0.0.6"],
    ] as const
  ).map(([name, ip]) => ({
    cnt: preEvents.filter((e) => e.type === "tx" && (e.summary ?? "").includes(`${ip}:4500`)).length,
    name,
    ip,
  }));
  candidates.sort((a, b) => b.cnt - a.cnt);
  const victim = candidates[0];
  assert.ok(victim.cnt > 0);
  console.log(
    `[stale-peer:${mode}] warmed up at ${warm.ms.toFixed(1)}ms VT; crashing active SS ${victim.name} (${victim.ip}:4500, ${victim.cnt} pre-kill TX frames)`,
  );

  const killRes = await sim.crash(victim.name);
  const killMs = Math.trunc(killRes.cluster_ns / 1_000_000);
  await sim.release("ss-killed", victim.ip);

  const done = await sim.waitFor.signal("done", { timeout: "120s" });
  assert.ok(done);
  await client.waitExit({ timeout: "10s" });

  const lateEvents = (
    (await sim.network.events({ node: "client", fromMs: killMs + 25_000 })).events ?? []
  ) as Array<{ type?: string; summary?: string }>;
  const lateToDead = lateEvents.filter(
    (e) => e.type === "tx" && (e.summary ?? "").includes(victim.ip),
  );
  const lateSyn = lateToDead.filter((e) => (e.summary ?? "").includes("[S]"));
  const lateReconnects = lateToDead.filter(
    (e) => (e.summary ?? "").includes("[S]") || (e.summary ?? "").includes("ARP"),
  );

  const run = await sim.finish({ verdict: "passed" });
  const info = done.json<{ evictions: number; connect_failed_victim: number }>();
  const replay = await maybeReplay(sim as Cluster<string>, verifyReplay);
  const outcome = run.outcome as { wall_ms: number; cluster_ns: number };
  console.log(
    `[stale-peer:${mode}] late_syn=${lateSyn.length} late_reconnects=${lateReconnects.length} ` +
      `(total_tx=${lateToDead.length}) evictions=${info.evictions} connect_failed=${info.connect_failed_victim} ` +
      `wall=${outcome.wall_ms}ms VT=${(outcome.cluster_ns / 1e6).toFixed(1)}ms` +
      (replay ? " replay=IDENTICAL" : ""),
  );

  return {
    mode,
    victim: `${victim.name} (${victim.ip})`,
    pre_to_victim: victim.cnt,
    late_syn_reconnects: lateSyn.length,
    late_reconnects: lateReconnects.length,
    late_to_dead_victim: lateToDead.length,
    evictions: info.evictions,
    connect_failed_victim: info.connect_failed_victim,
    cluster_id: run.id,
    wall_ms: outcome.wall_ms,
    replay,
  };
}

async function scenarioStalePeer(verifyReplay: boolean) {
  const buggy = await runStalePeerTrial("buggy", verifyReplay);
  const fixed = await runStalePeerTrial("fixed", verifyReplay);
  assert.ok(buggy.late_syn_reconnects > 0 && buggy.late_reconnects > 0 && buggy.evictions === 0);
  assert.ok(
    fixed.late_syn_reconnects === 0 &&
      fixed.evictions > 0 &&
      fixed.late_reconnects < buggy.late_reconnects,
  );
  assert.ok(fixed.connect_failed_victim < buggy.connect_failed_victim);
  return { buggy, fixed };
}

async function scenarioGlobalConfigCrash(verifyReplay: boolean) {
  const files = fdbGuestFiles("globalconfig_client.py");
  await using sim = new Cluster({
    name: "fdb-bug-f8e1e90a40",
    latencyMs: 1,
    memMib: 512,
    stopWhen: "driver",
    maxVirtual: "60s",
    sliceUs: 500,
    keyframes: false,
  });
  for (let i = 1; i <= 3; i += 1) {
    sim.addNode(`fdb${i}`, ["/bin/sh", "/build/run_fdb.sh", `10.0.0.${i}`, `az-${i}`, `fdb${i}`, "unset"], {
      ip: `10.0.0.${i}`,
      role: "service",
      zone: `az-${i}`,
      build: GUEST_DIR,
      files,
    });
  }
  const client = sim.addNode("client", ["python3", "-u", "/build/globalconfig_client.py"], {
    ip: "10.0.0.10",
    role: "driver",
    memMib: 256,
    build: GUEST_DIR,
    files,
  });

  await sim.start();
  const cfg = await sim.waitFor.signal(undefined, {
    names: ["configured", "configure-failed"],
    timeout: "30s",
  });
  assert.equal(cfg?.name, "configured");
  await sim.waitFor.signal("before-bug", { timeout: "20s" });
  await sim.waitFor.signal("wrote-corrupt-globalconfig", { timeout: "20s" });
  const after = await sim.waitFor.signal("after-bug-status", { timeout: "20s" });
  assert.ok(after);

  const st = await sim.status();
  const failedNodes: Array<Record<string, unknown>> = [];
  for (const n of st.nodes as Array<{ name: string; exited: boolean; exit_code: number }>) {
    if (!n.name.startsWith("fdb")) continue;
    const logs = (await sim.logs(n.name)).lines;
    const hits = logs.filter((ln) => ln.includes("Assertion !globalConfigHistory.empty() failed"));
    if (hits.length > 0 || (n.exited && n.exit_code !== 0)) {
      failedNodes.push({
        node: n.name,
        exited: n.exited,
        exit_code: n.exit_code,
        assertions: hits.length,
        sample: hits[0] ?? logs.at(-1) ?? "",
      });
    }
  }

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
  const replay = await maybeReplay(sim, verifyReplay);
  assert.ok(failedNodes.length > 0, "expected FDB 8.0.1 globalConfigHistory assertion failure");
  const outcome = run.outcome as { wall_ms: number };
  console.log(
    `[globalconfig-crash] caught assertion failure on ${failedNodes.length} fdbserver node(s): ` +
      `${failedNodes.map((x) => x.node).join(", ")} (cluster ${run.id})` +
      (replay ? " replay=IDENTICAL" : ""),
  );
  return {
    cluster_id: run.id,
    failed_nodes: failedNodes,
    after_status: after.json(),
    wall_ms: outcome.wall_ms,
    replay,
  };
}

async function scenarioRebootChaos(verifyReplay: boolean) {
  const files = fdbGuestFiles("reboot_chaos_client.py");
  await using sim = new Cluster({
    name: "fdb-reboot-chaos",
    latencyMs: 1,
    memMib: 512,
    stopWhen: "driver",
    maxVirtual: "120s",
    sliceUs: 500,
    keyframes: false,
  });
  const specs = [
    ["fdb1", "10.0.0.1", "az-1", "stateless"],
    ["fdb2", "10.0.0.2", "az-2", "log"],
    ["fdb3", "10.0.0.3", "az-3", "log"],
    ["fdb4", "10.0.0.4", "az-4", "storage"],
    ["fdb5", "10.0.0.5", "az-5", "storage"],
  ] as const;
  for (const [name, ip, zone, cls] of specs) {
    sim.addNode(
      name,
      ["/bin/sh", "/build/run_fdb.sh", ip, zone, name, cls, "--knob_peek_reply_timeout=2"],
      { ip, role: "service", zone, build: GUEST_DIR, files },
    );
  }
  const client = sim.addNode("client", ["python3", "-u", "/build/reboot_chaos_client.py"], {
    ip: "10.0.0.10",
    role: "driver",
    memMib: 256,
    build: GUEST_DIR,
    files,
  });

  await sim.start();
  const cfg = await sim.waitFor.signal(undefined, {
    names: ["configured", "configure-failed"],
    timeout: "30s",
  });
  assert.equal(cfg?.name, "configured");
  await sim.waitFor.signal("initial-kv", { timeout: "20s" });
  await client.waitBarrier("after-fault", { timeout: "10s" });

  await sim.network.clogLink("fdb2", "fdb4", "1500ms");
  await sim.pause("fdb5");
  await sim.stepClock("fdb4", { deltaMs: 250 });
  await sim.setClockDrift("fdb4", 500);
  await sim.advance("150ms");
  await sim.resume("fdb5");

  await sim.crash("fdb2");
  await sim.advance("50ms");
  await sim.restart("fdb2");
  await sim.network.unclog();

  await sim.release("after-fault");
  const post = await sim.waitFor.signal("post-fault-kv", { timeout: "60s" });
  assert.ok(post);
  const postData = post.json<{ k0_ok: boolean; results: Array<{ ok: boolean }> }>();
  assert.equal(postData.k0_ok, true);
  assert.ok(postData.results.some((r) => r.ok));

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
  const replay = await maybeReplay(sim, verifyReplay);
  const outcome = run.outcome as { wall_ms: number; cluster_ns: number };
  console.log(
    `[reboot-chaos] post-fault writes=${postData.results.filter((r) => r.ok).length}/5 ` +
      `k0_ok=${postData.k0_ok} wall=${outcome.wall_ms}ms VT=${(outcome.cluster_ns / 1e6).toFixed(1)}ms (cluster ${run.id})` +
      (replay ? " replay=IDENTICAL" : ""),
  );
  return { cluster_id: run.id, post_fault: postData, wall_ms: outcome.wall_ms, replay };
}

async function scenarioStaleCoordinatorDns(verifyReplay: boolean) {
  const files = fdbGuestFiles("stale_coord_dns_client.py");
  await using sim = new Cluster({
    name: "fdb-bug-1915da14fc",
    latencyMs: 1,
    memMib: 512,
    stopWhen: "driver",
    maxVirtual: "90s",
    sliceUs: 500,
    keyframes: false,
  });
  for (let i = 1; i <= 3; i += 1) {
    sim.addNode(`fdb${i}`, ["/bin/sh", "/build/run_fdb.sh", `10.0.0.${i}`, `az-${i}`, `fdb${i}`, "unset"], {
      ip: `10.0.0.${i}`,
      role: "service",
      zone: `az-${i}`,
      build: GUEST_DIR,
      files,
    });
  }
  const client = sim.addNode("client", ["python3", "-u", "/build/stale_coord_dns_client.py"], {
    ip: "10.0.0.10",
    role: "driver",
    memMib: 256,
    build: GUEST_DIR,
    files,
  });

  await sim.start();
  const cfg = await sim.waitFor.signal(undefined, {
    names: ["configured", "configure-failed"],
    timeout: "30s",
  });
  assert.equal(cfg?.name, "configured");
  const done = await sim.waitFor.signal("done", { timeout: "60s" });
  assert.ok(done);
  const info = done.json<{
    clean_err: number;
    stuck_timeout_1031: number;
    total_stale_dbs: number;
  }>();

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
  const replay = await maybeReplay(sim, verifyReplay);
  assert.equal(info.clean_err, 0);
  assert.ok(info.stuck_timeout_1031 > 0);
  const outcome = run.outcome as { wall_ms: number };
  console.log(
    `[stale-coordinator-dns] clean_err=${info.clean_err} stuck_timeout_1031=${info.stuck_timeout_1031}/${info.total_stale_dbs} ` +
      `wall=${outcome.wall_ms}ms (cluster ${run.id})` +
      (replay ? " replay=IDENTICAL" : ""),
  );
  return { cluster_id: run.id, ...info, wall_ms: outcome.wall_ms, replay };
}

async function runPeekTimeoutTrial(label: string, peekTimeout: number, verifyReplay: boolean) {
  const files = fdbGuestFiles("peek_timeout_client.py");
  await using sim = new Cluster({
    name: `fdb-bug-446079cc6a-${label}`,
    latencyMs: 1,
    memMib: 512,
    stopWhen: "driver",
    maxVirtual: "120s",
    sliceUs: 500,
    keyframes: false,
  });
  const specs = [
    ["fdb1", "10.0.0.1", "az-1", "stateless"],
    ["fdb2", "10.0.0.2", "az-2", "log"],
    ["fdb3", "10.0.0.3", "az-3", "log"],
    ["fdb4", "10.0.0.4", "az-4", "storage"],
    ["fdb5", "10.0.0.5", "az-5", "storage"],
  ] as const;
  for (const [name, ip, zone, cls] of specs) {
    sim.addNode(
      name,
      [
        "/bin/sh",
        "/build/run_fdb.sh",
        ip,
        zone,
        name,
        cls,
        "--knob_peek_using_streaming=0",
        `--knob_peek_reply_timeout=${peekTimeout}`,
      ],
      { ip, role: "service", zone, build: GUEST_DIR, files },
    );
  }
  const client = sim.addNode("client", ["python3", "-u", "/build/peek_timeout_client.py"], {
    ip: "10.0.0.10",
    role: "driver",
    memMib: 256,
    build: GUEST_DIR,
    files,
  });

  await sim.start();
  const cfg = await sim.waitFor.signal(undefined, {
    names: ["configured", "configure-failed"],
    timeout: "30s",
  });
  assert.equal(cfg?.name, "configured");
  await sim.waitFor.signal("warmed-up", { timeout: "20s" });
  await client.waitBarrier("clogged", { timeout: "10s" });

  const clogRes = await sim.network.clogLink("fdb2", "fdb4", "15s");
  await sim.network.clogLink("fdb3", "fdb4", "15s");
  const clogMs = Math.trunc(clogRes.cluster_ns / 1_000_000);
  await sim.release("clogged");

  await sim.waitFor.signal("clog-phase-done", { timeout: "45s" });
  await client.waitBarrier("unclogged", { timeout: "10s" });
  const unclogRes = await sim.network.unclog();
  const unclogMs = Math.trunc(unclogRes.cluster_ns / 1_000_000);
  await sim.release("unclogged");

  const done = await sim.waitFor.signal("done", { timeout: "30s" });
  assert.ok(done);

  const clogEvents = (
    (await sim.network.events({ node: "fdb4", fromMs: clogMs + 1_500, toMs: unclogMs + 200 }))
      .events ?? []
  ) as Array<{ type?: string; summary?: string; len?: number }>;
  const tlogTx = clogEvents.filter(
    (e) =>
      e.type === "tx" &&
      ((e.summary ?? "").includes("10.0.0.2:4500") ||
        (e.summary ?? "").includes("10.0.0.3:4500")),
  );
  const tlogTxBytes = tlogTx.reduce((sum, e) => sum + Number(e.len ?? 0), 0);

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
  const replay = await maybeReplay(sim, verifyReplay);
  const postOk = done.json<{ post_ok: boolean }>().post_ok;
  const outcome = run.outcome as { wall_ms: number };
  console.log(
    `[peek-timeout-clog:${label}] fdb4_tlog_tx_bytes=${tlogTxBytes} (frames=${tlogTx.length}) ` +
      `post_ok=${postOk} wall=${outcome.wall_ms}ms (cluster ${run.id})` +
      (replay ? " replay=IDENTICAL" : ""),
  );
  return {
    label,
    peek_reply_timeout_knob: peekTimeout,
    fdb4_tlog_tx_frames: tlogTx.length,
    fdb4_tlog_tx_bytes: tlogTxBytes,
    post_ok: postOk,
    cluster_id: run.id,
    wall_ms: outcome.wall_ms,
    replay,
  };
}

async function scenarioPeekTimeoutClog(verifyReplay: boolean) {
  const buggy = await runPeekTimeoutTrial("buggy-timeout0", 0, verifyReplay);
  const fixed = await runPeekTimeoutTrial("fixed-timeout2", 2, verifyReplay);
  assert.ok(fixed.fdb4_tlog_tx_bytes > buggy.fdb4_tlog_tx_bytes);
  assert.equal(fixed.post_ok, true);
  return {
    buggy,
    fixed,
    extra_retry_bytes: fixed.fdb4_tlog_tx_bytes - buggy.fdb4_tlog_tx_bytes,
  };
}

async function scenarioSubnetPrefixBypass(verifyReplay: boolean) {
  const files = fdbGuestFiles("subnet_prefix_client.py");
  await using sim = new Cluster({
    name: "fdb-bug-be737227dc",
    latencyMs: 1,
    memMib: 512,
    stopWhen: "driver",
    maxVirtual: "60s",
    sliceUs: 500,
    keyframes: false,
  });
  for (let i = 1; i <= 3; i += 1) {
    const extra = i === 1 ? ["--trusted-subnet-1=10.0.0.1/-1"] : [];
    sim.addNode(
      `fdb${i}`,
      ["/bin/sh", "/build/run_fdb.sh", `10.0.0.${i}`, `az-${i}`, `fdb${i}`, "unset", ...extra],
      { ip: `10.0.0.${i}`, role: "service", zone: `az-${i}`, build: GUEST_DIR, files },
    );
  }
  const client = sim.addNode("client", ["python3", "-u", "/build/subnet_prefix_client.py"], {
    ip: "10.0.0.10",
    role: "driver",
    memMib: 256,
    build: GUEST_DIR,
    files,
  });

  await sim.start();
  const cfg = await sim.waitFor.signal(undefined, {
    names: ["configured", "configure-failed"],
    timeout: "30s",
  });
  assert.equal(cfg?.name, "configured");
  const done = await sim.waitFor.signal("done", { timeout: "30s" });
  assert.ok(done);
  const info = done.json<{
    cluster_with_neg1_subnet_ok: boolean;
    probes: Array<{ subnet: string; accepted: boolean }>;
  }>();

  await client.waitExit({ timeout: "10s" });
  const run = await sim.finish({ verdict: "passed" });
  const replay = await maybeReplay(sim, verifyReplay);
  const accepted = info.probes.filter((p) => p.accepted).map((p) => p.subnet);
  assert.equal(info.cluster_with_neg1_subnet_ok, true);
  assert.equal(accepted.length, info.probes.length);
  const outcome = run.outcome as { wall_ms: number };
  console.log(
    `[subnet-prefix-bypass] fdb1 accepted --trusted-subnet-1=10.0.0.1/-1 & all ${accepted.length} invalid CIDRs accepted: ` +
      `${accepted.join(", ")} wall=${outcome.wall_ms}ms (cluster ${run.id})` +
      (replay ? " replay=IDENTICAL" : ""),
  );
  return { cluster_id: run.id, ...info, wall_ms: outcome.wall_ms, replay };
}

export default defineWorkload({
  name: "foundationdb-sim",

  async run({ args }) {
    const scenario = args.scenario ?? "stale-peer";
    const verifyReplay = Boolean(args.flags.replay);
    const summary: Record<string, unknown> = {};

    if (scenario === "stale-peer" || scenario === "all") {
      summary["stale-peer"] = await scenarioStalePeer(verifyReplay);
    }
    if (scenario === "globalconfig-crash" || scenario === "all") {
      summary["globalconfig-crash"] = await scenarioGlobalConfigCrash(verifyReplay);
    }
    if (scenario === "stale-coordinator-dns" || scenario === "all") {
      summary["stale-coordinator-dns"] = await scenarioStaleCoordinatorDns(verifyReplay);
    }
    if (scenario === "peek-timeout-clog" || scenario === "all") {
      summary["peek-timeout-clog"] = await scenarioPeekTimeoutClog(verifyReplay);
    }
    if (scenario === "subnet-prefix-bypass" || scenario === "all") {
      summary["subnet-prefix-bypass"] = await scenarioSubnetPrefixBypass(verifyReplay);
    }
    if (scenario === "reboot-chaos" || scenario === "all") {
      summary["reboot-chaos"] = await scenarioRebootChaos(verifyReplay);
    }

    console.log("\n=== SUMMARY ===");
    console.log(JSON.stringify(summary, null, 2));
    return summary;
  },
});
