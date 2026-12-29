import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, test } from "node:test";
import { pathToFileURL } from "node:url";

import {
  BranchConfig,
  Cluster,
  ClusterError,
  DeadlockError,
  DiskFaults,
  Nemesis,
  ProbeEvent,
  SignalEvent,
  codegenComposeFile,
  defineBranch,
  defineCompose,
  defineDiskFaults,
  defineNemesis,
  defineNode,
  defineWorkload,
  durationToMs,
  durationToNs,
  durationToPositiveSecs,
  durationToUs,
  extractProbeSitesFromElf,
  hid,
  hostPath,
  isComposeRef,
  isDefinedWorkload,
  registerComposeImportHook,
  normalizeBuildSpec,
  normalizeOciImageRef,
  parseComposeMetadataFromString,
  parseDurationSecs,
  parseWorkloadArgs,
  rebaseOciImageRef,
  rebaseRelativePath,
  renderComposeCodegen,
  resolveLocalClusterSelector,
} from "../dist/index.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("paths & duration normalization", () => {
  test("hostPath preserves URIs, prefixes cwd without collapsing .., and keeps remote paths verbatim", () => {
    assert.equal(hostPath("nbd+unix:///tmp/a.sock", true), "nbd+unix:///tmp/a.sock");
    assert.equal(hostPath("cladefs-snap://s1", true), "cladefs-snap://s1");
    assert.equal(hostPath("https://example.com/a", true), "https://example.com/a");
    assert.equal(hostPath("/abs/path", true), "/abs/path");

    const rel = hostPath("sub/../file.txt", true);
    assert.ok(rel.startsWith(process.cwd()));
    assert.ok(rel.endsWith(`${path.sep}sub/../file.txt`));

    // Remote target must not prefix local cwd.
    assert.equal(hostPath("relative/out.pcap", false), "relative/out.pcap");
  });

  test("OCI image ref normalization and rebasing", () => {
    assert.equal(normalizeOciImageRef("alpine:3.21", true), "alpine:3.21");
    const norm = normalizeOciImageRef("oci-archive:./img.tar", true);
    assert.ok(norm.startsWith(`oci-archive:${process.cwd()}`));
    assert.equal(
      rebaseOciImageRef("oci-dir:../layout", "/work/dir"),
      "oci-dir:/work/dir/../layout",
    );
    assert.equal(rebaseRelativePath("./app", "/work/dir"), "/work/dir/app");
    assert.equal(rebaseRelativePath(".", "/work/dir"), "/work/dir");
  });

  test("resolveLocalClusterSelector distinguishes local cluster directories from symbolic names", () => {
    const dir = makeTempDir("falsim-sel-");
    const runDir = path.join(dir, "my-run");
    fs.mkdirSync(runDir);
    fs.writeFileSync(path.join(runDir, "cluster.json"), "{}");

    // Symbolic name with slash stays unchanged.
    assert.equal(resolveLocalClusterSelector("nightly/network", true), "nightly/network");

    const rel = path.relative(process.cwd(), runDir);
    if (!path.isAbsolute(rel)) {
      const resolved = resolveLocalClusterSelector(rel, true);
      assert.ok(path.isAbsolute(resolved));
    }
  });

  test("normalizeBuildSpec validates string and object inputs", () => {
    const strSpec = normalizeBuildSpec("./browser", false);
    assert.deepEqual(strSpec, { context: "./browser" });

    const objSpec = normalizeBuildSpec(
      { context: ".", dockerfile: "Dockerfile.dev", target: "runtime", args: ["A=1", "B=2"] },
      false,
    );
    assert.deepEqual(objSpec, {
      context: ".",
      dockerfile: "Dockerfile.dev",
      target: "runtime",
      args: { A: "1", B: "2" },
    });

    assert.throws(() => normalizeBuildSpec("   ", false), /must not be empty/);
    assert.throws(
      () => normalizeBuildSpec({ context: ".", args: ["NO_EQUALS"] }, false),
      /KEY=VALUE/,
    );
  });

  test("duration parsing handles template strings, compound strings, objects, and errors", () => {
    assert.equal(durationToNs("500ns"), 500);
    assert.equal(durationToUs("2ms"), 2000);
    assert.equal(durationToMs("2.5s"), 2500);
    assert.equal(durationToMs({ ms: 10, us: 500_000 }), 510);
    assert.equal(durationToPositiveSecs("7d"), 7 * 86_400);
    assert.equal(parseDurationSecs("1h30m"), 5400);
    assert.throws(() => parseDurationSecs(0), /greater than zero/);
    assert.throws(() => parseDurationSecs("0s"), /invalid duration/);
    assert.throws(() => parseDurationSecs("bad"), /invalid duration/);
  });
});

describe("types, HID, and transactional Cluster state", () => {
  test("Nemesis, DiskFaults, BranchConfig, SignalEvent, ProbeEvent, DeadlockError wire parity", () => {
    const nem = defineNemesis({ tickMs: 50, protectNodes: ["client"], clockStepProbPpm: 100 });
    assert.ok(nem instanceof Nemesis);
    assert.equal(nem.toWire().tick_ms, 50);
    assert.deepEqual(nem.toWire().protect_nodes, ["client"]);
    assert.equal(nem.toWire().clock_step_prob_ppm, 100);

    const df = defineDiskFaults({ ioErrorPpm: 500, tornWriteOnCrashPpm: 1000 });
    assert.ok(df instanceof DiskFaults);
    assert.equal(df.toWire().io_error_ppm, 500);
    assert.equal(df.toWire().torn_write_on_crash_ppm, 1000);

    const br = defineBranch({ seed: 7, schedule: 2, jitterUs: 400, buggifyEnabled: true });
    assert.ok(br instanceof BranchConfig);
    assert.equal(br.toWire().jitter_ns, 400_000);
    assert.equal(br.toWire().buggify_enabled, true);

    const sig = SignalEvent.fromWire({
      seq: 3,
      ns: 1_500_000,
      node: "n1",
      name: "ready",
      payload: '{"ok":true}',
      barrier: false,
    });
    assert.equal(sig.ms, 1.5);
    assert.deepEqual(sig.json(), { ok: true });

    const pr = ProbeEvent.fromWire({
      name: "commit",
      hits: 4,
      cluster_ns: 2_000_000,
      cluster_step: 99,
      node: "n2",
      node_hits: { n2: 4 },
    });
    assert.equal(pr.ms, 2);
    assert.deepEqual(pr.nodeHits, { n2: 4 });

    const dl = new DeadlockError({ message: "stuck", cluster_ns: 1000, cluster_step: 5 });
    assert.ok(dl instanceof ClusterError);
    assert.equal(dl.clusterStep, 5);
  });

  test("HID helpers encode pointer moves, keys, and shifted characters", () => {
    assert.deepEqual(hid.absMoveEvents(640, 360, 1280, 720), [
      [hid.EV_ABS, hid.ABS_X, Math.round((640 * 32767) / 1279)],
      [hid.EV_ABS, hid.ABS_Y, Math.round((360 * 32767) / 719)],
      [hid.EV_SYN, hid.SYN_REPORT, 0],
    ]);
    assert.equal(hid.buttonCode("left"), hid.BTN_LEFT);
    assert.equal(hid.keyCode("enter"), 28);
    const [press, release] = hid.charPressRelease("A");
    assert.equal(press[0][1], hid.KEY_LEFTSHIFT);
    assert.equal(release[1][1], hid.KEY_LEFTSHIFT);
    assert.throws(() => hid.buttonCode("bogus"), /unknown mouse button/);
  });

  test("Cluster.applySpec is transactional (rejects invalid spec without mutating prior state)", () => {
    const c = new Cluster({ name: "orig", memMib: 256 });
    c.addNode("n1", ["echo", "hi"], { ip: "10.0.0.1", role: "driver" });
    const specBefore = c.toSpec();

    // Duplicate node name must fail without clobbering `c`.
    assert.throws(
      () =>
        c.applySpec({
          name: "mutated",
          nodes: [
            { name: "dup", command: ["a"] },
            { name: "dup", command: ["b"] },
          ],
        }),
      /duplicate node name/,
    );
    assert.equal(c.name, "orig");
    assert.deepEqual(c.toSpec(), specBefore);

    // Empty nodes must fail without clobbering `c`.
    assert.throws(() => c.applySpec({ name: "empty", nodes: [] }), /defines no nodes/);
    assert.equal(c.name, "orig");
  });

  test("Cluster.addNode validates mutually exclusive root sources and structured options", () => {
    const c = new Cluster({ name: "struct-test" });
    c.addNode("db", ["postgres"], {
      ip: "10.0.0.1",
      image: "postgres:18-alpine",
      disk: { sizeMib: 32, mount: "/data" },
      display: { width: 1280, height: 720 },
      clock: { skewMs: 15, driftPpm: 200 },
      locality: { zone: "az-a", rack: "r1", dc: "us-east" },
    });
    const spec = c.toSpec();
    const node = (spec.nodes as Array<Record<string, unknown>>)[0];
    assert.equal(node.disk_mib, 32);
    assert.equal(node.disk_mount, "/data");
    assert.equal(node.display, true);
    assert.equal(node.display_width, 1280);
    assert.equal(node.clock_skew_ms, 15);
    assert.equal(node.clock_drift_ppm, 200);
    assert.equal(node.zone, "az-a");

    assert.throws(
      () => c.addNode("bad", ["sh"], { image: "alpine", root: "/tmp/r.erofs" }),
      /at most one/,
    );
    assert.throws(() => c.addNode("empty", null), /requires command/);
  });

  test("extractProbeSitesFromElf parses 64-bit LE ELF falsim_sites section", () => {
    const dir = makeTempDir("falsim-elf-");
    const elfPath = path.join(dir, "sample.elf");
    // Minimal 64-bit LE ELF with 3 section headers: null, .shstrtab, falsim_sites.
    const shstrtab = Buffer.from("\0.shstrtab\0falsim_sites\0", "utf8");
    const sitesData = Buffer.concat([
      Buffer.from([1]),
      Buffer.from("probe-alpha\0"),
      Buffer.from([2]),
      Buffer.from("bug-only\0"),
      Buffer.from([3]),
      Buffer.from("probe-and-bug\0"),
      Buffer.from([4]),
      Buffer.from("max-progress\0"),
    ]);
    const shoff = 64 + shstrtab.length + sitesData.length;
    const total = shoff + 3 * 64;
    const elf = Buffer.alloc(total);
    elf.set([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01], 0);
    elf.writeBigUInt64LE(BigInt(shoff), 0x28);
    elf.writeUInt16LE(64, 0x3a);
    elf.writeUInt16LE(3, 0x3c);
    elf.writeUInt16LE(1, 0x3e);
    shstrtab.copy(elf, 64);
    sitesData.copy(elf, 64 + shstrtab.length);

    // Section 1: .shstrtab
    const s1 = shoff + 64;
    elf.writeUInt32LE(1, s1);
    elf.writeBigUInt64LE(64n, s1 + 0x18);
    elf.writeBigUInt64LE(BigInt(shstrtab.length), s1 + 0x20);

    // Section 2: falsim_sites
    const s2 = shoff + 128;
    elf.writeUInt32LE(11, s2);
    elf.writeBigUInt64LE(BigInt(64 + shstrtab.length), s2 + 0x18);
    elf.writeBigUInt64LE(BigInt(sitesData.length), s2 + 0x20);

    fs.writeFileSync(elfPath, elf);
    assert.deepEqual(extractProbeSitesFromElf(elfPath), [
      "max-progress",
      "probe-alpha",
      "probe-and-bug",
    ]);
  });

  test("Nemesis encodes replaceProbPpm when set", () => {
    const base = new Nemesis({ tickMs: 50, replaceProbPpm: 25_000 }).toWire();
    assert.equal(base.tick_ms, 50);
    assert.equal(base.replace_prob_ppm, 25_000);
    assert.equal("replace_prob_ppm" in new Nemesis().toWire(), false);
  });
});

describe("Docker Compose codegen & declarative defineWorkload DSL", () => {
  test("parses YAML anchors/merge keys, extracts service names & ports, and generates typed module", () => {
    const yamlText = `
name: demo-stack
x-common: &common
  image: alpine:3.21
services:
  db:
    image: postgres:18-alpine
    networks:
      default:
        ipv4_address: 10.0.0.1
    ports:
      - "5432:5432"
    x-falsim:
      role: service
  api:
    <<: *common
    ports:
      - "127.0.0.1:8080:3000/tcp"
      - target: 9090
  worker:
    <<: *common
`;
    const meta = parseComposeMetadataFromString(yamlText, "/tmp/demo/compose.yaml");
    assert.equal(meta.name, "demo-stack");
    assert.deepEqual(
      meta.services.map((s) => s.name),
      ["db", "api", "worker"],
    );
    assert.equal(meta.services[0].ip, "10.0.0.1");
    assert.equal(meta.services[0].role, "service");
    assert.deepEqual(meta.services[0].ports, [5432]);
    assert.deepEqual(meta.services[1].ports, [3000, 9090]);
    assert.deepEqual(meta.services[2].ports, []);

    const rendered = renderComposeCodegen(meta);
    assert.equal(
      rendered,
      [
        "// Auto-generated by `falsim codegen`. Do not edit by hand.",
        'import type { ComposeFile } from "falsim";',
        "",
        'export declare const services: readonly ["db", "api", "worker"];',
        "export type ServiceName = (typeof services)[number];",
        "declare const compose: ComposeFile<ServiceName>;",
        "export default compose;",
        "",
      ].join("\n"),
    );
  });

  test("registerComposeImportHook loads .yaml files directly as ComposeFile modules", async () => {
    registerComposeImportHook();
    const dir = makeTempDir("falsim-yaml-import-");
    const composePath = path.join(dir, "compose.yaml");
    fs.writeFileSync(
      composePath,
      "services:\n  n1:\n    image: alpine:3.21\n  n2:\n    image: alpine:3.21\n",
    );
    const mod = (await import(pathToFileURL(composePath).href)) as {
      default: unknown;
      path: string;
      services: readonly string[];
    };
    assert.ok(isComposeRef(mod.default));
    assert.equal(fs.realpathSync(mod.path), fs.realpathSync(composePath));
    assert.deepEqual(mod.services, ["n1", "n2"]);
  });

  test("codegenComposeFile writes atomically and supports --check", () => {
    const dir = makeTempDir("falsim-codegen-");
    const composePath = path.join(dir, "compose.yaml");
    fs.writeFileSync(
      composePath,
      "services:\n  web:\n    image: nginx:alpine\n    ports: ['80']\n",
    );

    const first = codegenComposeFile(composePath);
    assert.equal(first.changed, true);
    assert.ok(fs.existsSync(first.outPath));

    const checkClean = codegenComposeFile(composePath, { check: true });
    assert.equal(checkClean.changed, false);

    // Modify compose -> check detects drift.
    fs.writeFileSync(
      composePath,
      "services:\n  web:\n    image: nginx:alpine\n  db:\n    image: postgres:18-alpine\n",
    );
    const checkDirty = codegenComposeFile(composePath, { check: true });
    assert.equal(checkDirty.changed, true);
  });

  test("defineWorkload supports single-node, multi-node, Compose, and factory shapes", () => {
    const single = defineWorkload({
      name: "solo",
      image: "alpine:3.21",
      command: ["echo", "ok"],
      disk: { sizeMib: 16, mount: "/data" },
    });
    assert.ok(isDefinedWorkload(single));

    const multi = defineWorkload({
      name: "kv",
      nodes: {
        s1: defineNode({ image: "alpine:3.21", role: "service" }),
        cli: defineNode({ image: "alpine:3.21", role: "driver" }),
      },
    });
    assert.ok(isDefinedWorkload(multi));

    const ref = defineCompose<"db" | "app">("./compose.yaml");
    assert.ok(isComposeRef(ref));

    const compWl = defineWorkload({ compose: ref });
    assert.ok(isDefinedWorkload(compWl));

    const parsed = parseWorkloadArgs(["--scenario", "ab", "--replay", "--branches=50", "pos1"]);
    assert.equal(parsed.scenario, "ab");
    assert.equal(parsed.flags.replay, true);
    assert.equal(parsed.flags.branches, "50");
    assert.deepEqual(parsed.positionals, ["pos1"]);

    // Named shorthand workload infers its custom node key on ctx.nodes (#8572).
    const namedShorthand = defineWorkload({
      name: "api" as const,
      image: "alpine:3.21",
      command: ["echo", "ok"],
      run({ nodes }) {
        return nodes.api.name;
      },
    });
    assert.ok(isDefinedWorkload(namedShorthand));
  });

  test("Cluster.fanOut rejects invalid maxWorkers and Hotbed runSpec rejects fork options", async () => {
    await assert.rejects(
      () =>
        Cluster.fanOut("/nonexistent.rwcsnap", ["a", "b"], async () => "ok", {
          maxWorkers: 0,
        }),
      /maxWorkers must be a positive integer/,
    );
    await assert.rejects(
      () =>
        Cluster.fanOut("/nonexistent.rwcsnap", ["a"], async () => "ok", {
          maxWorkers: -2,
        }),
      /maxWorkers must be a positive integer/,
    );
    const empty = await Cluster.fanOut("/nonexistent.rwcsnap", [], async () => "ok");
    assert.deepEqual(empty, []);

    const c = new Cluster({ name: "hb-test", backend: "hotbed" });
    c.addNode("n1", ["/bin/true"]);
    await assert.rejects(
      () => c.runSpec(undefined, { forkWorkers: 1 }),
      /not yet supported with backend='hotbed'/,
    );
    await assert.rejects(
      () => c.runSpec(undefined, { forkCacheKey: "k1" }),
      /not yet supported with backend='hotbed'/,
    );
    await assert.rejects(
      () => c.runForkTree({ maxWorkers: 2 }),
      /not yet supported with backend='hotbed'/,
    );
  });

  test("applySpec preserves exploration fields, snake_case fault inputs normalize losslessly, and uint64 signal seqs keep exact precision", () => {
    const c = new Cluster({
      name: "wire-check",
      nemesis: { crash_prob_ppm: 0 } as Record<string, unknown>,
    });
    c.applySpec(
      {
        name: "spec-roundtrip",
        sched_fuzz_ppm: 12_500,
        trigger_probes: ["p1", "p2"],
        corpus_in: "in.json",
        corpus_out: "out.json",
        nodes: [{ name: "n1", command: ["/bin/true"] }],
      },
      { baseDir: "/tmp/spec-dir" },
    );
    const out = c.toSpec();
    assert.equal(out.sched_fuzz_ppm, 12_500);
    assert.deepEqual(out.trigger_probes, ["p1", "p2"]);
    assert.equal(out.corpus_in, "/tmp/spec-dir/in.json");
    assert.equal(out.corpus_out, "/tmp/spec-dir/out.json");
    assert.equal((out.nemesis as Record<string, unknown>).crash_prob_ppm, 0);

    const exploreReq = c.toExploreRequest({
      diskFaults: { torn_write_on_crash_ppm: 1_000_000 } as Record<string, unknown>,
    });
    assert.equal(
      ((exploreReq.options as Record<string, unknown>).disk_faults as Record<string, unknown>)
        .torn_write_on_crash_ppm,
      1_000_000,
    );

    const s0 = SignalEvent.fromWire({
      seq: "4611686018427387904",
      ns: 10,
      node: "n1",
      name: "m",
      payload: "",
      barrier: false,
    });
    const s1 = SignalEvent.fromWire({
      seq: "4611686018427387905",
      ns: 20,
      node: "n1",
      name: "m",
      payload: "",
      barrier: false,
    });
    assert.equal(s0.seqBigInt, 4611686018427387904n);
    assert.equal(s1.seqBigInt, 4611686018427387905n);
    assert.notEqual(s0.seq, s1.seq);
  });
});
