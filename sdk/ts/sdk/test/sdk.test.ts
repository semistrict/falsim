import { parseReportJson } from "../dist/reportJson.js";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, test } from "node:test";
import { pathToFileURL } from "node:url";
import { AsyncGrpcClient } from "../dist/grpcClient.js";

import {
  BranchConfig,
  Cluster,
  ClusterError,
  DeadlockError,
  DiskFaults,
  HotbedBackend,
  Nemesis,
  SignalEvent,
  codegenComposeFile,
  configureClusterFromWorkload,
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
  emitHotbedProgress,
  executeWorkload,
  estimateHotbedMemBytes,
  extractProbeSitesFromElf,
  hid,
  hostPath,
  isComposeRef,
  isDefinedWorkload,
  normalizeBuildSpec,
  normalizeHotbedOverrides,
  normalizeOciImageRef,
  parseComposeMetadataFromString,
  parseDurationSecs,
  parseHotbedOverride,
  parseWorkloadArgs,
  rebaseOciImageRef,
  rebaseRelativePath,
  registerComposeImportHook,
  renderComposeCodegen,
  resolveLocalClusterSelector,
  type ClusterAdvanceResult,
  type ClusterRunResult,
  type ClusterSpecFile,
  type ClusterStartResult,
  type ClusterVerdict,
  type DiskFaultsSpec,
  type ExploreFailureGroup,
  type ExploreLineageStep,
  type ExploreOutcome,
  type ExploreReport,
  type ExploreWireOptions,
  type HotbedArtifactOverrides,
  type HotbedExploreOptions,
  type HotbedExploreRequest,
  type HotbedManagedArtifact,
  type HotbedProgressEvent,
  type HotbedRunOptions,
  type HotbedShardInfo,
  type HotbedStartedEvent,
  type NemesisSpecFile,
  type NetworkSpecFile,
  type NodeFileSpec,
  type NodeSpecFile,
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
    fs.writeFileSync(path.join(runDir, "falsim.sqlite"), "");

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
  test("Nemesis, DiskFaults, BranchConfig, SignalEvent, DeadlockError wire parity", () => {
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

  test("Compose and direct overrides replace env keys and guest files in place", async () => {
    const c = new Cluster();
    const app = {
      name: "app",
      env: ["WIDTH=960", "KEEP=a=b"],
      files: [{ path: "/config", contents: "old" }],
    };
    c.fromCompose = async () => ({ spec: { nodes: [app] } });
    await configureClusterFromWorkload(c, {
      compose: defineCompose("./compose.yaml", {
        overrides: { app: { env: ["WIDTH=800"], files: { "/config": "middle" } } },
      }),
      services: { app: { env: { WIDTH: "680" }, files: { "/config": ["new", 0o644] } } },
    });
    const node = c.toSpec().nodes[0]!;
    assert.deepEqual(node.env, ["WIDTH=680", "KEEP=a=b"]);
    assert.deepEqual(node.files, [{ path: "/config", contents: "new", mode: 0o644 }]);
    assert.equal(app.files[0]!.contents, "old");
    assert.throws(
      () => c.configureNode("app", { command: "bad", mounts: [{ source: "", target: "/app" }] }),
      /mount source/,
    );
    assert.deepEqual(c.toSpec().nodes[0], node);
    c.configureNode("app", { env: ["WIDTH=640"], files: { "/config": "last" } });
    assert.deepEqual(c.toSpec().nodes[0]!.env, ["WIDTH=640", "KEEP=a=b"]);
    assert.deepEqual(c.toSpec().nodes[0]!.files, [{ path: "/config", contents: "last" }]);
  });

  test("VirtioFS mounts rebase sources and preserve guest targets and access", () => {
    const c = new Cluster();
    c.addNode("app", ["true"], { mounts: [{ source: "src", target: "/app", readOnly: true }] });
    assert.deepEqual(c.toSpec().nodes[0]?.mounts, [
      { source: path.resolve("src"), target: "/app", read_only: true },
    ]);
    c.configureNode("app", { mounts: [{ source: "lib", target: "/lib" }] });
    assert.equal(c.toSpec().nodes[0]?.mounts?.[0]?.read_only, false);
    c.applySpec(
      {
        nodes: [
          {
            name: "app",
            command: ["true"],
            mounts: [{ source: "src", target: "/work", read_only: true }],
          },
        ],
      },
      { baseDir: "/project" },
    );
    assert.deepEqual(c.toSpec().nodes[0]?.mounts, [
      { source: "/project/src", target: "/work", read_only: true },
    ]);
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

    // Big-endian 64-bit ELF (ELFDATA2MSB) must produce identical results.
    const beElfPath = path.join(dir, "sample-be.elf");
    const beElf = Buffer.alloc(total);
    beElf.set([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x02, 0x01], 0);
    beElf.writeBigUInt64BE(BigInt(shoff), 0x28);
    beElf.writeUInt16BE(64, 0x3a);
    beElf.writeUInt16BE(3, 0x3c);
    beElf.writeUInt16BE(1, 0x3e);
    shstrtab.copy(beElf, 64);
    sitesData.copy(beElf, 64 + shstrtab.length);

    beElf.writeUInt32BE(1, s1);
    beElf.writeBigUInt64BE(64n, s1 + 0x18);
    beElf.writeBigUInt64BE(BigInt(shstrtab.length), s1 + 0x20);

    beElf.writeUInt32BE(11, s2);
    beElf.writeBigUInt64BE(BigInt(64 + shstrtab.length), s2 + 0x18);
    beElf.writeBigUInt64BE(BigInt(sitesData.length), s2 + 0x20);

    fs.writeFileSync(beElfPath, beElf);
    assert.deepEqual(extractProbeSitesFromElf(beElfPath), [
      "max-progress",
      "probe-alpha",
      "probe-and-bug",
    ]);

    // Corrupted shoff overflow and undersized shentsize must reject cleanly.
    const badShoffPath = path.join(dir, "bad-shoff.elf");
    const badShoff = Buffer.from(elf);
    badShoff.writeBigUInt64LE(0xffff_ffff_ffff_ffffn, 0x28);
    fs.writeFileSync(badShoffPath, badShoff);
    assert.throws(() => extractProbeSitesFromElf(badShoffPath), /extends past end/);

    const badEntPath = path.join(dir, "bad-ent.elf");
    const badEnt = Buffer.from(elf);
    badEnt.writeUInt16LE(16, 0x3a);
    fs.writeFileSync(badEntPath, badEnt);
    assert.throws(() => extractProbeSitesFromElf(badEntPath), /invalid ELF section header size/);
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
  });

  test("rejects old live workload handlers before booting a VM", async () => {
    const legacy = defineWorkload(() => ({ command: ["true"], run() {} }));
    await assert.rejects(executeWorkload(legacy, "run"), /inside the guest/);
  });

  test("node selection requires a name only when ambiguous", () => {
    const sim = new Cluster();
    assert.throws(() => sim.node(), /specify a node/);
    sim.addNode("db", ["true"]);
    assert.equal(sim.node().name, "db");
    sim.addNode("api", ["true"]);
    assert.throws(() => sim.node(), /specify a node/);
    assert.equal(sim.node("api").name, "api");
  });

  test("direct clusters default to the running script outside Vitest", () => {
    assert.equal(new Cluster({ dedicated: true }).entryPoint, process.argv[1]);
  });

  test("diagnose leaves the deadline to the server after replay", async (t) => {
    const invoke = t.mock.method(AsyncGrpcClient.prototype, "invoke", async () => ({}));
    const cluster = new Cluster({ dedicated: true, backend: "local" });
    await cluster.diagnose("output", {
      cluster: "example",
      step: 315,
      pid: 41,
      argv: ["jcmd", "41", "Thread.print"],
      timeoutMs: 900_000,
    });
    const [rpc, request, deadline] = invoke.mock.calls[0].arguments;
    assert.equal(rpc, "Diagnose");
    assert.equal(request?.timeout_ms, 900_000);
    assert.equal(deadline, null);
  });

  test("local reports stay tied to their request when output paths collide", async (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "report-test-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const transfers = new Set<string>();
    t.mock.method(
      AsyncGrpcClient.prototype,
      "invokeJson",
      async (rpc: string, req: Record<string, string>) => {
        const params = rpc === "Explore" ? JSON.parse(req.params_json) : req;
        const destination = params.report_out ?? params.out_path;
        transfers.add(params.report_transfer_path);
        fs.writeFileSync(params.report_transfer_path, JSON.stringify({ verdict: "failed" }));
        if (destination) fs.writeFileSync(destination, JSON.stringify({ verdict: "passed" }));
        return { report_written: true };
      },
    );
    const cluster = new Cluster({ entryPoint: "runner.ts", dedicated: true });
    for (const output of [undefined, path.join(dir, "shared.json")]) {
      const report = await cluster.explore({
        backend: "local",
        specPath: "spec.json",
        branches: 1,
        reportOut: output,
      });
      assert.equal(report.verdict, "failed");
      const merged = await cluster.mergeReports(["input.json"], { outPath: output });
      assert.equal(merged.verdict, "failed");
    }
    assert.equal(transfers.size, 4);
    for (const transfer of transfers) assert.ok(!fs.existsSync(transfer));
  });

  test("runSpec uses the resolved spec path as the recording entry point", async (t) => {
    const expected = path.join(process.cwd(), "suites", "cluster.json");
    const invoke = t.mock.method(AsyncGrpcClient.prototype, "invokeJson", async () => ({}));
    const cluster = new Cluster({ entryPoint: "runner.ts", dedicated: true });
    await cluster.runSpec("suites/cluster.json", { backend: "local" });
    assert.deepEqual(invoke.mock.calls[0].arguments, [
      "RunSpec",
      { path: expected, entry_point: expected, echo: false },
    ]);
  });

  test("cached snapshots fork by immutable ID and export only on request", async (t) => {
    const calls: Array<[string, Record<string, unknown>]> = [];
    const id = "9007199254740993";
    t.mock.method(
      AsyncGrpcClient.prototype,
      "invoke",
      async (rpc: string, req: Record<string, unknown>) => {
        calls.push([rpc, req]);
        if (rpc === "Start") return { json: JSON.stringify({ cache_hit: false }) };
        if (rpc === "Snapshot") return { snapshot: "ready", tree_snapshot_id: id };
        if (rpc === "SaveSnapshot") return { path: req.path };
        if (rpc === "StartFromSnapshot")
          return { json: JSON.stringify({ nodes: [{ name: "api" }] }) };
        throw new Error(`unexpected request ${rpc}`);
      },
    );
    const cluster = new Cluster({ entryPoint: "suites/api.ts", dedicated: true });
    cluster.addNode("api", ["/bin/true"]);
    await assert.rejects(() => cluster.start({ clearSnapshotCache: true }), /requires/);
    assert.equal(calls.length, 0);
    const status = await cluster.start({ snapshotCacheKey: "v1", clearSnapshotCache: true });
    assert.equal(status.cache_hit, false);
    const params = JSON.parse(String(calls[0][1].params_json));
    assert.equal(params.entry_point, path.join(process.cwd(), "suites", "api.ts"));
    assert.equal(params.snapshot_cache_key, "v1");
    assert.equal(params.clear_snapshot_cache, true);
    const snap = await cluster.snapshot("ready", { cacheKey: "v1" });
    assert.deepEqual(calls[1], ["Snapshot", { name: "ready", cache_key: "v1" }]);
    const fork = await snap.fork();
    assert.equal(fork.node().name, "api");
    assert.equal(calls[2][0], "StartFromSnapshot");
    assert.equal(calls[2][1].entry_point, params.entry_point);
    assert.equal(calls[2][1].tree_snapshot_id, id);
    assert.equal(calls[2][1].path, undefined);
    const out = await snap.save("out.rwcsnap");
    assert.equal(out, path.join(process.cwd(), "out.rwcsnap"));
    assert.deepEqual(calls[3], ["SaveSnapshot", { name: "ready", path: out }]);
  });

  test("concurrent snapshot users share publication and can retry after failure", async (t) => {
    const cluster = new Cluster({ dedicated: true });
    let saves = 0;
    t.mock.method(
      AsyncGrpcClient.prototype,
      "invoke",
      async (rpc: string, req: Record<string, unknown>) => {
        if (rpc === "Snapshot") return { snapshot: "ready" };
        assert.equal(rpc, "SaveSnapshot");
        assert.deepEqual(req, { name: "ready", persist: true });
        saves++;
        if (saves === 1) throw new Error("out of space");
        return { tree_snapshot_id: "73" };
      },
    );
    const snap = await cluster.snapshot("ready");
    await assert.rejects(() => snap.persist(), /out of space/);
    const refs = await Promise.all([snap.persist(), snap.persist()]);
    assert.equal(saves, 2);
    assert.equal(refs[0].treeSnapshotId, "73");
    assert.deepEqual(refs[0], refs[1]);
  });

  test("Hotbed runSpec rejects fork options", async () => {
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
    assert.equal(exploreReq.options.disk_faults?.torn_write_on_crash_ppm, 1_000_000);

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

describe("Hotbed L0 bridge parity & typed wire/report contracts", () => {
  const VALID_SHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

  test("parseHotbedOverride and normalizeHotbedOverrides support JSON, shorthands, and objects", () => {
    assert.equal(parseHotbedOverride(null, "--override-falsim"), null);
    assert.equal(parseHotbedOverride("   ", "--override-falsim"), null);

    const fromJson = parseHotbedOverride(
      JSON.stringify({ url: "https://example.test/falsim", sha256: VALID_SHA, version: "v0.3.0" }),
      "--override-falsim",
    );
    assert.deepEqual(fromJson, {
      url: "https://example.test/falsim",
      sha256: VALID_SHA,
      version: "v0.3.0",
    });

    const fromHash = parseHotbedOverride(
      `https://example.test/vmlinux#${VALID_SHA.toUpperCase()}`,
      "--override-kernel",
    );
    assert.deepEqual(fromHash, {
      url: "https://example.test/vmlinux",
      sha256: VALID_SHA,
    });

    const fromComma = parseHotbedOverride(
      `v0.3.0,https://example.test/initrd,${VALID_SHA}`,
      "--override-initrd",
    );
    assert.deepEqual(fromComma, {
      version: "v0.3.0",
      url: "https://example.test/initrd",
      sha256: VALID_SHA,
    });

    const artifact: HotbedManagedArtifact = {
      url: "https://example.test/falsim",
      sha256: VALID_SHA,
    };
    const normalized: HotbedArtifactOverrides | undefined = normalizeHotbedOverrides({
      falsim: artifact,
      kernel: `https://example.test/vmlinux#${VALID_SHA}`,
      initrd: null,
    });
    assert.deepEqual(normalized, {
      falsim: { url: "https://example.test/falsim", sha256: VALID_SHA },
      kernel: { url: "https://example.test/vmlinux", sha256: VALID_SHA },
    });
    assert.equal(normalizeHotbedOverrides({ falsim: null, kernel: undefined }), undefined);

    assert.throws(() => parseHotbedOverride("{bad json", "ov"), /invalid JSON/);
    assert.throws(() => parseHotbedOverride('{"url":"https://a"}', "ov"), /non-empty 'sha256'/);
    assert.throws(() => parseHotbedOverride("https://a#short", "ov"), /64-hex SHA-256/);
    assert.throws(() => parseHotbedOverride("bogus", "ov"), /must be JSON, URL#SHA256/);
  });

  test("estimateHotbedMemBytes clamps between 4 GiB and 32 GiB", () => {
    const MIB = 1024 * 1024;
    const GIB = 1024 * 1024 * 1024;

    const small: ClusterSpecFile = {
      name: "small",
      mem_mib: 128,
      nodes: [{ name: "n1", command: ["/bin/true"] }],
    };
    assert.equal(estimateHotbedMemBytes(small, 1), 4 * GIB);

    const medium: ClusterSpecFile = {
      name: "medium",
      mem_mib: 512,
      nodes: [
        { name: "n1", mem_mib: 1024, disk_mib: 512, command: ["/bin/true"] },
        { name: "n2", disk_mib: 256, command: ["/bin/true"] },
      ],
    };
    assert.equal(estimateHotbedMemBytes(medium, 4), 14_848 * MIB);

    const huge: ClusterSpecFile = {
      name: "huge",
      mem_mib: 4096,
      nodes: [
        { name: "n1", command: ["/bin/true"] },
        { name: "n2", command: ["/bin/true"] },
      ],
    };
    assert.equal(estimateHotbedMemBytes(huge, 8), 32 * GIB);
  });

  test("audit programs and results retain nested integer tokens in SDK and UI reports", () => {
    const raw =
      '{"observation":"read","request_hash":"a","variants":[{"operations":[9007199254740993,{"seq":9007199254740992},-9007199254740993],"result":{"value":[{"id":9007199254740993},"9007199254740993",9007199254740992]}}]}';
    assert.equal(JSON.stringify(parseReportJson(raw)), raw);
    const ui = parseReportJson(raw, true) as {
      variants: { operations: unknown[]; result: { value: unknown } }[];
    };
    assert.deepEqual(ui.variants[0]!.operations, [
      { u64: "9007199254740993" },
      { seq: { u64: "9007199254740992" } },
      { i64: "-9007199254740993" },
    ]);
    assert.deepEqual(ui.variants[0]!.result.value, [
      { id: { u64: "9007199254740993" } },
      "9007199254740993",
      { u64: "9007199254740992" },
    ]);
  });

  test("intervention evidence preserves adjacent u64 values and string IDs", () => {
    const raw =
      '{"driver_boot":1,"filter":{"id":9007199254740992},"hit":{"boot":1,"seq":1,"context":{"id":"9007199254740993","seq":9007199254740993}}}';
    const report = parseReportJson(raw);
    assert.equal(JSON.stringify(report), raw);
    assert.deepEqual(parseReportJson(raw, true), {
      driver_boot: 1,
      filter: { id: { u64: "9007199254740992" } },
      hit: {
        boot: 1,
        seq: 1,
        context: { id: "9007199254740993", seq: { u64: "9007199254740993" } },
      },
    });
  });

  test("HotbedBackend and Cluster.explore/runSpec match Hotbed L0 bridge contract end-to-end", async () => {
    const receivedRequests: Array<{ method: string; url: string; body: unknown }> = [];
    const progressPosts: Array<Record<string, unknown>> = [];

    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const rawBody = Buffer.concat(chunks).toString("utf8");
        const parsedBody = rawBody ? (JSON.parse(rawBody) as unknown) : null;
        receivedRequests.push({
          method: req.method ?? "GET",
          url: req.url ?? "",
          body: parsedBody,
        });

        if (req.url === "/progress-hook") {
          progressPosts.push(parsedBody as Record<string, unknown>);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end('{"ok":true}');
          return;
        }

        if (req.url === "/explore") {
          const report: ExploreReport = {
            interrupted_interventions: [
              parseReportJson(
                '{"driver":0,"driver_boot":1,"node":"db","site":"put","armed_at_ns":0,"filter":{"id":9007199254740993},"hit":null,"decision":null,"decided_at_ns":null}',
              ) as NonNullable<ExploreReport["interrupted_interventions"]>[number],
            ],
            name: "hb-parity",
            mode: "guided",
            workers: 4,
            warm_ms: 50,
            boot_ms: 15.0,
            elapsed_ms: 1200,
            branches_per_sec: 16.5,
            total_branches: 20,
            passed: 19,
            failed: 1,
            features: 88,
            points: 60,
            corpus_size: 7,
            probes: ["lease_ok"],
            unreached_probes: [],
            sancov: {
              sites_full: 0,
              names_full: 0,
              sancov_modules: 0,
              sancov_partial: 0,
              sancov_lost: 0,
              modules_full: 0,
              events_dropped: 0,
            },
            avg_rewind_ms: 1.1,
            first_failure: null,
            first_failure_ms: null,
            errors: 0,
            first_error: null,
            recorded_run_id: "abc",
            failure_groups: [
              {
                signature: "driver failed",
                count: 1,
                first_seed: 1,
                first_schedule: 0,
                first_depth: 1,
                first_cluster_ns: 10,
                failure_reasons: ["driver failed"],
                recorded_run_id: "abc",
                verification: {
                  status: "diverged",
                  keyframes_compared: 1,
                  node_diffs: [],
                  net_diff: null,
                  machine_diff: "keyframe 0 RAM mismatch",
                },
              },
            ],
            verdict: "failed",
            growth: [],
            corpus: [],
            outcomes: [],
          };
          const ndjson = [
            JSON.stringify({
              type: "started",
              run_id: "fsim-ts-1",
              shards: [{ shard: 0, node: "ubu1", state: "running" }],
            }),
            JSON.stringify({
              type: "progress",
              branches: 10,
              passed: 10,
              failed: 0,
              branches_per_sec: 14.2,
              features: 44,
              elapsed_ms: 600,
              status: "running",
            }),
            JSON.stringify({
              type: "result",
              run_id: "fsim-ts-1",
              report,
              artifacts: {
                "report.html": "runs/fsim-ts-1/artifacts/report.html",
                "repro.json": "repro.json",
              },
            }),
          ].join("\n");
          res.writeHead(200, { "Content-Type": "application/x-ndjson" });
          res.end(`${ndjson}\n`);
          return;
        }

        if (req.url === "/run") {
          const verdict: ClusterVerdict = { state: "passed" };
          const runResult: ClusterRunResult = {
            id: "cluster-ts-1",
            name: "hb-parity",
            verdict,
          };
          const ndjson = [
            JSON.stringify({
              type: "started",
              run_id: "fsim-run-1",
              shards: [{ shard: 0, node: "ubu1", state: "running" }],
            }),
            JSON.stringify({
              type: "result",
              run_id: "fsim-run-1",
              report: runResult,
              artifacts: {},
            }),
          ].join("\n");
          res.writeHead(200, { "Content-Type": "application/x-ndjson" });
          res.end(`${ndjson}\n`);
          return;
        }

        if (req.url === "/runs/fsim-ts-1/artifacts/report.html") {
          res.writeHead(200, { "Content-Type": "text/html" });
          res.end("<html>ts-scorecard</html>");
          return;
        }
        if (req.url === "/runs/fsim-ts-1/artifacts/repro.json") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end('{"version":1,"repro":true}');
          return;
        }
        res.writeHead(404);
        res.end("not found");
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr !== "string");
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const dir = makeTempDir("falsim-hb-ts-");
      const reproDir = path.join(dir, "repros");
      fs.mkdirSync(reproDir, { recursive: true });
      const htmlPath = path.join(dir, "scorecard.html");
      const reportPath = path.join(dir, "report.json");

      const c = new Cluster({
        name: "hb-parity",
        memMib: 512,
        backend: "hotbed",
        hotbedUrl: baseUrl,
      });
      c.addNode("n1", ["/bin/true"], { root: "cladefs-snap://fsnap-1", diskMib: 256 });

      const startedEvents: HotbedStartedEvent[] = [];
      const progressEvents: HotbedProgressEvent[] = [];

      const report = await c.explore({
        branches: 20,
        jobs: 4,
        shards: 2,
        arch: "amd64",
        node: "ubu1",
        timeoutSeconds: 900,
        knownProbes: ["lease_ok"],
        hotbedOverride: {
          falsim: `https://example.test/falsim#${VALID_SHA}`,
        },
        reportOut: reportPath,
        reportHtml: htmlPath,
        reproOut: reproDir,
        onStarted: (ev) => {
          startedEvents.push(ev);
        },
        onProgress: (ev) => {
          progressEvents.push(ev);
        },
        forwardProgress: {
          url: `${baseUrl}/progress-hook`,
          label: "suite-test",
          budgetMs: 2000,
          minIntervalMs: 0,
        },
      });

      assert.equal(
        JSON.stringify(report.interrupted_interventions?.[0].filter),
        '{"id":9007199254740993}',
      );
      assert.match(fs.readFileSync(reportPath, "utf8"), /"id": 9007199254740993/);
      assert.equal(report.total_branches, 20);
      assert.equal(report.failed, 1);
      const check = report.failure_groups?.[0].verification;
      assert.equal(check?.status, "diverged");
      assert.equal(check.machine_diff, "keyframe 0 RAM mismatch");
      assert.equal(startedEvents.length, 1);
      assert.equal(startedEvents[0].run_id, "fsim-ts-1");
      assert.deepEqual(startedEvents[0].shards, [{ shard: 0, node: "ubu1", state: "running" }]);
      assert.equal(progressEvents.length, 1);
      assert.equal(progressEvents[0].branches, 10);
      assert.equal(fs.readFileSync(htmlPath, "utf8"), "<html>ts-scorecard</html>");
      const expectedRepro = path.join(reproDir, "repro.json");
      assert.equal(fs.readFileSync(expectedRepro, "utf8"), '{"version":1,"repro":true}');
      assert.equal(report.reproducer_path, expectedRepro);
      assert.equal(report.report_html_path, htmlPath);
      assert.ok(fs.existsSync(reportPath));

      const explorePost = receivedRequests.find((r) => r.url === "/explore");
      assert.ok(explorePost);
      const exploreReq = explorePost.body as HotbedExploreRequest;
      assert.equal(exploreReq.arch, "amd64");
      assert.equal(exploreReq.node, "ubu1");
      assert.equal(exploreReq.cpus, 4);
      assert.equal(exploreReq.timeout_seconds, 900);
      assert.equal(exploreReq.want_report_html, true);
      assert.equal(exploreReq.want_repro, true);
      assert.equal(exploreReq.mem_bytes, estimateHotbedMemBytes(c.toSpec(), 4));
      assert.deepEqual(exploreReq.override, {
        falsim: { url: "https://example.test/falsim", sha256: VALID_SHA },
      });

      // Verify /run dispatch + typed ClusterRunResult with ClusterVerdict.
      const runRes = await c.runSpec(undefined, {
        seed: 7,
        arch: "amd64",
        node: "ubu1",
        timeoutSeconds: 300,
        hotbedOverride: {
          kernel: { url: "https://example.test/vmlinux", sha256: VALID_SHA },
        },
      });
      assert.equal(runRes.id, "cluster-ts-1");
      assert.deepEqual(runRes.verdict, { state: "passed" });

      const runPost = receivedRequests.find((r) => r.url === "/run");
      assert.ok(runPost);
      const runBody = runPost.body as Record<string, unknown>;
      assert.equal(runBody.arch, "amd64");
      assert.equal(runBody.node, "ubu1");
      assert.equal(runBody.cpus, 1);
      assert.equal(runBody.timeout_seconds, 300);
      assert.deepEqual(runBody.override, {
        kernel: { url: "https://example.test/vmlinux", sha256: VALID_SHA },
      });

      // Advisory progress telemetry forwarded to mock progress URL.
      await emitHotbedProgress("manual-check", 50, { url: `${baseUrl}/progress-hook` });
      assert.ok(progressPosts.length >= 1);

      // Direct HotbedBackend instantiation check + type coverage anchor.
      const hb = new HotbedBackend(baseUrl);
      const directExploreOpts: HotbedExploreOptions = { arch: "amd64" };
      const directRunOpts: HotbedRunOptions = { arch: "amd64" };
      assert.ok(hb.baseUrl === baseUrl && directExploreOpts.arch && directRunOpts.arch);

      // Compile-time assertions that all exported wire/report types are assignable.
      const _file: NodeFileSpec = { path: "/etc/a", contents: "ok" };
      const _node: NodeSpecFile = { name: "n1", files: [_file] };
      const _net: NetworkSpecFile = { latency_us: 100 };
      const _nem: NemesisSpecFile = { tick_ms: 50 };
      const _df: DiskFaultsSpec = { io_error_ppm: 10 };
      const _wireOpts: ExploreWireOptions = { mode: "guided", disk_faults: _df };
      const _step: ExploreLineageStep = {
        from_ns: 0,
        seed: 1,
        schedule: 0,
        buggify: false,
        nemesis: false,
        force_buggify: [],
        faults: [],
        delayed_faults: [],
      };
      const _outcome: ExploreOutcome = {
        seed: 1,
        schedule: 0,
        passed: true,
        stop: "completed",
        cluster_ns: 10,
        cluster_step: 2,
        wall_ms: 5,
        rewind_us: 100,
        pages_rewritten: 0,
        failure_reasons: [],
        depth: 0,
        lineage: [_step],
        features: 1,
        new_features: 1,
        corpus_entry: null,
        at_ms: 5,
        budget_cutoff: false,
        error: null,
        max_probes: {},
      };
      const _group: ExploreFailureGroup = {
        signature: "sig",
        count: 1,
        first_seed: 1,
        first_schedule: 0,
        first_depth: 0,
        first_cluster_ns: 10,
        failure_reasons: ["boom"],
      };
      const _shard: HotbedShardInfo = { shard: 0, node: "ubu1", state: "running" };
      const _startRes: ClusterStartResult | null = null;
      const _advRes: ClusterAdvanceResult | null = null;
      assert.ok(
        _node &&
          _net &&
          _nem &&
          _wireOpts &&
          _outcome &&
          _group &&
          _shard &&
          _startRes === null &&
          _advRes === null,
      );
    } finally {
      server.close();
    }
  });
});
