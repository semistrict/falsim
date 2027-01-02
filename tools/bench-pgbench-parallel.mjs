#!/usr/bin/env node
/**
 * Run concurrent pgbench forks on shared and independent entry stores.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { Cluster } from "../sdk/ts/sdk/dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_BIN = path.resolve(
  process.env.FALSIM_BIN ?? path.join(HERE, "..", "target/release/falsim"),
);
const ENTRY = "bench.json";

function clusterFor(folder, mem, binary) {
  const prev = process.cwd();
  process.chdir(folder);
  try {
    const cluster = new Cluster({
      name: "pgbench",
      memMib: mem,
      seed: 42,
      epoch: 1780000000,
      entryPoint: ENTRY,
      falsimBin: binary,
      dedicated: true,
      clock: "exits",
      keyframes: false,
    });
    cluster.addNode("db", ["/bin/sh", "/bench.sh", "/data", "parallel"], {
      image: "docker-daemon:postgres:18-alpine",
      role: "driver",
      uid: 70,
      gid: 70,
      files: {
        "/bench.sh": fs.readFileSync(path.join(HERE, "bench-pgbench.sh"), "utf8"),
        "/worker.sh": fs.readFileSync(path.join(HERE, "bench-pgbench-worker.sh"), "utf8"),
      },
      mounts: [{ source: path.join(folder, "src"), target: "/data" }],
    });
    return cluster;
  } finally {
    process.chdir(prev);
  }
}

async function prepare(folder, mem, binary = DEFAULT_BIN) {
  fs.mkdirSync(folder);
  fs.writeFileSync(path.join(folder, ENTRY), "");
  fs.mkdirSync(path.join(folder, "src"));
  fs.writeFileSync(path.join(folder, "memory"), String(mem));
  const prev = process.cwd();
  process.chdir(folder);
  try {
    await using cluster = clusterFor(folder, mem, binary);
    const run = await cluster.runForkTree({ cacheKey: "initialized" });
    if (run.verdict !== "passed" || run.branches.length !== 1) {
      throw new Error(JSON.stringify(run));
    }
  } finally {
    process.chdir(prev);
  }
}

async function worker(cluster, mode, seed) {
  const start = process.hrtime.bigint();
  const run = await cluster.runForkTree({
    cacheKey: "initialized",
    branchesOverride: [`${mode}-${seed}`],
    maxDepth: 12,
  });
  const end = process.hrtime.bigint();
  if (!run.cache_hit || run.verdict !== "passed") {
    throw new Error(JSON.stringify(run));
  }
  let leaf = run.branches[0];
  while (leaf.children?.length) {
    leaf = leaf.children[0];
  }
  const logs = (leaf.driver_logs ?? []).join("\n");
  if (!logs.includes("VERIFIED")) {
    throw new Error(`missing guest verification in ${logs.slice(-1000)}`);
  }
  const match = /history=([0-9a-f]{32})/.exec(logs);
  if (mode !== "read" && !match) {
    throw new Error(`missing history checksum in ${logs.slice(-1000)}`);
  }
  return {
    start_ns: Number(start),
    end_ns: Number(end),
    seed,
    snapshots_ns: [],
    history: mode !== "read" ? match[1] : null,
  };
}

function resources() {
  const vm = Object.fromEntries(
    fs
      .readFileSync("/proc/vmstat", "utf8")
      .trim()
      .split("\n")
      .map((line) => line.split(/\s+/)),
  );
  const memLine = fs
    .readFileSync("/proc/meminfo", "utf8")
    .split("MemAvailable:")[1]
    .trim()
    .split(/\s+/)[0];
  return {
    swap_in: Number(vm.pswpin),
    swap_out: Number(vm.pswpout),
    free_mib: Math.floor(Number(memLine) / 1024),
  };
}

function findEntrySqlite(loc) {
  const base = path.join(loc, ".falsim");
  for (const name of fs.readdirSync(base)) {
    const cand = path.join(base, name, "falsim.sqlite");
    if (fs.existsSync(cand)) {
      return cand;
    }
  }
  throw new Error(`missing falsim.sqlite under ${base}`);
}

async function trial(out, template, binary, n, arm, pair, mode, logFd) {
  const folder = path.join(out, `${pair}-${mode}-${n}-${arm}`);
  fs.mkdirSync(folder);
  const locations = Array.from({ length: arm === "separate" ? n : 1 }, (_, i) =>
    path.join(folder, String(i)),
  );
  for (const location of locations) {
    fs.cpSync(template, location, { recursive: true });
  }
  const stores = locations.map((loc) => fs.statSync(findEntrySqlite(loc)).ino);
  if (new Set(stores).size !== locations.length) {
    throw new Error("entry stores alias one another");
  }
  const mem = Number(fs.readFileSync(path.join(template, "memory"), "utf8").trim());
  const before = resources();
  const clients = [];
  const start = performance.now();
  let forks;
  try {
    for (let i = 0; i < n; i += 1) {
      const location = locations[i % locations.length];
      const prev = process.cwd();
      process.chdir(location);
      try {
        const client = clusterFor(location, mem, binary);
        await client.ls();
        clients.push(client);
      } finally {
        process.chdir(prev);
      }
    }
    forks = await Promise.all(clients.map((c, i) => worker(c, mode, pair * 1000 + i + 42)));
  } finally {
    await Promise.all(clients.map((c) => c.close()));
  }
  const elapsed = (performance.now() - start) / 1000;
  const duration =
    (Math.max(...forks.map((f) => f.end_ns)) - Math.min(...forks.map((f) => f.start_ns))) / 1e9;
  const hashes = forks.map((f) => f.history);
  if (mode !== "read" && new Set(hashes).size !== n) {
    throw new Error("expected a distinct history in every fork");
  }
  for (const loc of [template, ...locations]) {
    if (fs.readdirSync(path.join(loc, "src")).length > 0) {
      throw new Error("a guest wrote to the host mount");
    }
  }
  const row = {
    pair,
    workers: n,
    arm,
    mode,
    seconds: duration,
    elapsed,
    tps: (n * 1000) / duration,
    all_tps: (n * 1000) / elapsed,
    stores,
    before,
    after: resources(),
    forks,
    hashes,
  };
  fs.writeSync(logFd, `${JSON.stringify(row)}\n`);
  console.log(`${n} ${arm} ${mode} ${duration.toFixed(3)}s ${row.tps.toFixed(1)} TPS`);
  return hashes;
}

const parsed = parseArgs({
  allowPositionals: true,
  options: {
    template: { type: "string" },
    baseline: { type: "string" },
    workers: { type: "string", multiple: true },
    modes: { type: "string", multiple: true },
    pairs: { type: "string", default: "1" },
    mem: { type: "string", default: "256" },
  },
});

if (parsed.positionals.length !== 1) {
  throw new Error(
    "usage: bench-pgbench-parallel.mjs <out> [--template DIR] [--baseline BIN] [--workers N ...] [--modes read|write|snapshot ...] [--pairs N] [--mem MIB]",
  );
}
const out = path.resolve(parsed.positionals[0]);
const workers = (
  parsed.values.workers?.length ? parsed.values.workers : ["1", "2", "4", "8", "16"]
).map(Number);
const modes = parsed.values.modes?.length ? parsed.values.modes : ["read", "write", "snapshot"];
const pairs = Number(parsed.values.pairs);
const mem = Number(parsed.values.mem);
if (pairs < 1 || Math.min(...workers) < 1 || new Set(workers).size !== workers.length) {
  throw new Error("pairs and unique worker counts must be positive");
}
fs.mkdirSync(out, { recursive: true });

const templates = {};
if (parsed.values.baseline) {
  if (parsed.values.template) {
    throw new Error("--baseline prepares both templates");
  }
  for (const [arm, binary] of [
    ["baseline", path.resolve(parsed.values.baseline)],
    ["candidate", DEFAULT_BIN],
  ]) {
    const folder = path.join(out, `template-${arm}`);
    await prepare(folder, mem, binary);
    templates[arm] = [binary, folder];
  }
} else {
  const template = parsed.values.template
    ? path.resolve(parsed.values.template)
    : path.join(out, "template");
  if (!parsed.values.template) {
    await prepare(template, mem);
  }
  templates.shared = [DEFAULT_BIN, template];
  templates.separate = [DEFAULT_BIN, template];
}

const logFd = fs.openSync(path.join(out, "samples.jsonl"), "w");
try {
  for (let pair = 1; pair <= pairs; pair += 1) {
    for (let i = 0; i < workers.length; i += 1) {
      const n = workers[i];
      for (let j = 0; j < modes.length; j += 1) {
        const mode = modes[j];
        const arms = Object.keys(templates);
        if ((pair + i + j) % 2 === 0) {
          arms.reverse();
        }
        const results = [];
        for (const arm of arms) {
          const [binary, template] = templates[arm];
          results.push(await trial(out, template, binary, n, arm, pair, mode, logFd));
        }
        if (JSON.stringify(results[0]) !== JSON.stringify(results[1])) {
          throw new Error("pgbench transaction histories differ between arms");
        }
      }
    }
  }
} finally {
  fs.closeSync(logFd);
}
