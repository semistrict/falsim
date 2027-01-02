/**
 * Fast surface-parity contract tests (zero KVM, zero daemon).
 *
 * Verifies that:
 * 1. `sdk/ts/sdk/proto/falsim/cluster/v1/cluster.proto` matches the canonical
 *    `proto/falsim/cluster/v1/cluster.proto` byte-for-byte.
 * 2. Every RPC in `cluster.proto` is wired into `sdk/ts/sdk/src/`.
 * 3. `Nemesis.toWire()`, `DiskFaults.toWire()`, and `BranchConfig.toWire()`
 *    match their authoritative Rust spec structs.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import { BranchConfig, Cluster, DiskFaults, Nemesis, defineSymbols } from "../dist/index.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "..", "..", "..", "..");
const PROTO_PATH = path.join(REPO_ROOT, "proto", "falsim", "cluster", "v1", "cluster.proto");
const STAGED_PROTO_PATH = path.join(
  REPO_ROOT,
  "sdk",
  "ts",
  "sdk",
  "proto",
  "falsim",
  "cluster",
  "v1",
  "cluster.proto",
);
const TS_SDK_SRC_DIR = path.join(REPO_ROOT, "sdk", "ts", "sdk", "src");
const TRACE_CLUSTER_RS = path.join(REPO_ROOT, "crates", "falsim-trace", "src", "cluster.rs");
const VMM_DISK_RS = path.join(REPO_ROOT, "crates", "falsim-vmm", "src", "disk.rs");
const VMM_NET_RS = path.join(REPO_ROOT, "crates", "falsim-vmm", "src", "net.rs");

const BRANCH_CONFIG_RUST_ONLY_FIELDS = new Set([
  "nemesis",
  "link_overrides",
  "force_buggify",
  "faults",
  "delayed_faults",
]);

function stripProtoComments(protoText: string): string {
  const withoutBlock = protoText.replace(/\/\*[\s\S]*?\*\//g, "");
  return withoutBlock
    .split("\n")
    .map((line) => line.split("//", 1)[0] ?? "")
    .join("\n");
}

function parseProtoRpcs(protoText: string): string[] {
  const clean = stripProtoComments(protoText);
  const rpcs: string[] = [];
  const re =
    /\brpc\s+(\w+)\s*\(\s*(?:stream\s+)?\w+\s*\)\s*returns\s*\(\s*(?:stream\s+)?\w+\s*\)\s*;/g;
  for (const match of clean.matchAll(re)) {
    if (match[1]) {
      rpcs.push(match[1]);
    }
  }
  return rpcs;
}

function parseRustStructFields(rsPath: string, structName: string): Set<string> {
  const text = fs.readFileSync(rsPath, "utf8");
  const headerRe = new RegExp(`pub\\s+struct\\s+${structName}\\s*\\{`);
  const m = headerRe.exec(text);
  assert.ok(m, `struct ${structName} not found in ${rsPath}`);
  let depth = 1;
  let i = m.index + m[0].length;
  while (i < text.length && depth > 0) {
    if (text[i] === "{") depth += 1;
    else if (text[i] === "}") depth -= 1;
    i += 1;
  }
  const body = text.slice(m.index + m[0].length, i - 1);
  const fields = new Set<string>();
  for (const line of body.split("\n")) {
    const code = (line.split("//", 1)[0] ?? "").trim();
    const fm = /^pub\s+(\w+)\s*:/.exec(code);
    if (fm?.[1]) {
      fields.add(fm[1]);
    }
  }
  return fields;
}

function tsSdkSourceText(): string {
  return fs
    .readdirSync(TS_SDK_SRC_DIR)
    .filter((f) => f.endsWith(".ts"))
    .sort()
    .map((f) => fs.readFileSync(path.join(TS_SDK_SRC_DIR, f), "utf8"))
    .join("\n");
}

describe("surface parity contract", () => {
  test("staged TS proto copy matches canonical proto/falsim/cluster/v1/cluster.proto", () => {
    const canonical = fs.readFileSync(PROTO_PATH, "utf8");
    const staged = fs.readFileSync(STAGED_PROTO_PATH, "utf8");
    assert.equal(staged, canonical, "run `pnpm run build:sdk` to sync cluster.proto");
  });

  test("every ClusterService RPC in cluster.proto is wired in sdk/ts/sdk/src/", () => {
    const protoText = fs.readFileSync(PROTO_PATH, "utf8");
    const rpcs = parseProtoRpcs(protoText);
    assert.ok(rpcs.length > 40, "expected full ClusterService RPC list");
    const src = tsSdkSourceText();
    const missing = rpcs.filter((rpc) => !new RegExp(`["']${rpc}["']|\\.${rpc}\\b`).test(src));
    assert.deepEqual(
      missing,
      [],
      `RPC(s) defined in cluster.proto but never called in sdk/ts/sdk/src/: ${missing.join(", ")}`,
    );
  });

  test("Nemesis wire fields match Rust NemesisSpecFile", () => {
    const rustFields = parseRustStructFields(TRACE_CLUSTER_RS, "NemesisSpecFile");
    const nem = new Nemesis({
      tickMs: 50,
      partitionProbPpm: 1,
      healProbPpm: 2,
      crashProbPpm: 3,
      restartProbPpm: 4,
      maxCrashed: 2,
      clogProbPpm: 5,
      pauseProbPpm: 6,
      asymmetricPartitionProbPpm: 7,
      clockStepProbPpm: 8,
      maxClockStepMs: 9,
      clockDriftProbPpm: 10,
      maxClockDriftPpm: 11,
      protectNodes: ["drv"],
      replaceProbPpm: 12,
      diskStallProbPpm: 13,
      maxDiskStallMs: 14,
      diskErrorProbPpm: 15,
      maxDiskErrorMs: 16,
      diskErrorIoPpm: 17,
    });
    assert.deepEqual(new Set(Object.keys(nem.toWire())), rustFields);
  });

  test("DiskFaults wire fields match Rust DiskFaultConfig", () => {
    const rustFields = parseRustStructFields(VMM_DISK_RS, "DiskFaultConfig");
    const df = new DiskFaults({
      seed: 1,
      readLatencyUs: 2,
      writeLatencyUs: 3,
      flushLatencyUs: 4,
      jitterUs: 5,
      partialFlushOnCrashPpm: 6,
      tornWriteOnCrashPpm: 7,
      ioErrorPpm: 8,
      armAfterMount: true,
      failWritesOnly: true,
    });
    assert.deepEqual(new Set(Object.keys(df.toWire())), rustFields);
  });

  test("BranchConfig wire fields match Rust BranchConfig", () => {
    const rustFields = parseRustStructFields(VMM_NET_RS, "BranchConfig");
    const bc = new BranchConfig({
      seed: 7,
      schedule: 11,
      faultWindowFromMs: 10,
      faultWindowUntilMs: 200,
      jitterNs: 5_000,
      buggifyEnabled: true,
      diskFaults: new DiskFaults({ seed: 1, ioErrorPpm: 100 }),
    });
    const combined = new Set([...Object.keys(bc.toWire()), ...BRANCH_CONFIG_RUST_ONLY_FIELDS]);
    assert.deepEqual(combined, rustFields);
  });

  test("Cluster symbols flow through toSpec and applySpec with fail-closed validation", () => {
    const SYM = defineSymbols({
      bootOk: "boot-ok",
      sentClogged: "sent-clogged",
    } as const);
    const c = new Cluster({ name: "sym-test", symbols: SYM });
    c.addNode("n1", ["/bin/true"]);
    const spec = c.toSpec();
    assert.deepEqual(spec.symbols, ["boot-ok", "sent-clogged"]);

    const c2 = new Cluster({ name: "sym-restore" });
    c2.applySpec(spec);
    assert.deepEqual(c2.toSpec().symbols, ["boot-ok", "sent-clogged"]);

    assert.throws(() => new Cluster({ name: "dup", symbols: ["a", "a"] }), /duplicate symbol/);
  });
});
