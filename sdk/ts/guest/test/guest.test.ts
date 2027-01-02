import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, test } from "node:test";

import {
  FAIL,
  PASS,
  SKIP,
  _setMarkDevicesForTest,
  always,
  alwaysId,
  guestTest,
  point,
  sometimes,
  sometimesId,
  testBegin,
  testEnd,
  unreachable,
  unreachableId,
} from "../dist/marks.js";
import { defineSymbols, normalizeSymbols } from "../dist/symbols.js";
import {
  CONTROL_LEN,
  CoverageRegion,
  EVENTS_OFFSET,
  EVENT_SIZE,
  EV_BUCKET,
  EV_FLAGS,
  EV_FLAG_SYMBOL_ID,
  EV_HASH,
  EV_TIME,
  FdRegionBacking,
  HDR_BUGGIFY_ACTIVATE_PPM,
  HDR_BUGGIFY_ENABLED,
  HDR_BUGGIFY_FIRE_PPM,
  HDR_BUGGIFY_SEED,
  HDR_EVENTS_USED,
  HDR_MAGIC,
  HDR_NAMES_USED,
  HDR_NODE_INCARNATION,
  HDR_NOW_NS,
  HDR_POINT_PROBES,
  HDR_POINT_PROBES_COUNT,
  HDR_POINT_SYM_BITMAP,
  HDR_STATE_ACTIVE,
  HDR_STATE_SLOTS,
  HDR_STATIC_SYMBOLS,
  HDR_VERSION,
  KIND_BUGGIFY,
  KIND_MAX,
  KIND_PROBE,
  MAGIC,
  NAMES_OFFSET,
  SITES,
  SITES_OFFSET,
  SITE_CALLS,
  SITE_HITS,
  SITE_KIND,
  SITE_NAME_LEN,
  SITE_NAME_OFF,
  SITE_SIZE,
  SITE_STATE,
  STATE_ACTIVE,
  STATE_INACTIVE,
  SYM_SITES_OFFSET,
  VERSION,
  _setCoverageRegionForTest,
  bucket,
  buggify,
  buggifyDraw,
  buggifyId,
  maxHash,
  nameHash,
  nodeIncarnation,
  probe,
  probeId,
  probeMax,
  probeMaxId,
  probeMin,
  probeMinId,
  stateClear,
  stateTag,
} from "../dist/cov.js";
import { GuestError, GuestSimClient, meta, signal, signalId } from "../dist/control.js";
import { Worker } from "node:worker_threads";
import {
  Assertion,
  Buggify,
  ObsKey,
  Probe,
  ResponseSite,
  Signal,
  _resetRegisteredSymbolsForTest,
  _setSyncControlUrlForTest,
  hasPendingSymbols,
} from "../dist/objects.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeInitializedCovBuffer(opts?: {
  buggifyEnabled?: boolean;
  activatePpm?: number;
  firePpm?: number;
  seed?: bigint;
  nowNs?: bigint;
  staticSymbols?: number;
}): Uint8Array {
  const buf = new Uint8Array(CONTROL_LEN);
  const view = new DataView(buf.buffer);
  view.setUint32(HDR_MAGIC, MAGIC, true);
  view.setUint32(HDR_VERSION, VERSION, true);
  view.setUint32(HDR_BUGGIFY_ENABLED, opts?.buggifyEnabled ? 1 : 0, true);
  view.setUint32(HDR_BUGGIFY_ACTIVATE_PPM, opts?.activatePpm ?? 250_000, true);
  view.setUint32(HDR_BUGGIFY_FIRE_PPM, opts?.firePpm ?? 250_000, true);
  view.setBigUint64(HDR_BUGGIFY_SEED, opts?.seed ?? 42n, true);
  view.setBigUint64(HDR_NOW_NS, opts?.nowNs ?? 123_456_789n, true);
  view.setUint32(HDR_STATIC_SYMBOLS, opts?.staticSymbols ?? 0, true);
  return buf;
}

afterEach(() => {
  _setMarkDevicesForTest(null);
  _setCoverageRegionForTest(null, null);
  _resetRegisteredSymbolsForTest();
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("in-guest /dev/falsim marks", () => {
  test("no-ops safely outside Falsim when devices do not exist", () => {
    const dir = makeTempDir("falsim-marks-absent-");
    _setMarkDevicesForTest([path.join(dir, "nope1"), path.join(dir, "nope2")]);

    assert.equal(always(true, "inv"), true);
    assert.equal(always(false, "inv", "failed"), false);
    assert.equal(sometimes(true, "rare"), true);
    assert.equal(sometimes(false, "rare"), false);
    unreachable("dead", "msg");
    point();
    testBegin("t1");
    testEnd("t1", PASS);
  });

  test("formats lines accurately, deduplicates pass/fail/hit/miss, and sanitizes newlines", async () => {
    const dir = makeTempDir("falsim-marks-");
    const devPath = path.join(dir, "mark");
    fs.writeFileSync(devPath, "");
    _setMarkDevicesForTest([path.join(dir, "missing"), devPath]);

    assert.equal(always(true, "bal"), true);
    assert.equal(always(true, "bal"), true); // deduped
    assert.equal(always(false, "bal", "line1\nline2"), false);
    assert.equal(always(false, "bal", "second-fail"), false); // deduped

    assert.equal(sometimes(false, "race"), false);
    assert.equal(sometimes(false, "race"), false); // deduped
    assert.equal(sometimes(true, "race"), true);
    assert.equal(sometimes(true, "race"), true); // deduped

    unreachable("bad-branch", "got\r\nboom");
    unreachable("bad-branch", "ignored-second");

    point(); // zero-byte write, produces no text line

    testBegin("suite one");
    testEnd("suite one", PASS);
    testEnd("suite one", SKIP);

    await guestTest("wrapped ok", () => 42);
    await assert.rejects(
      guestTest("wrapped fail", () => {
        throw new Error("boom");
      }),
      /boom/,
    );

    const lines = fs.readFileSync(devPath, "utf8").trim().split("\n");
    assert.deepEqual(lines, [
      "falsim-sdk 1 always pass bal",
      "falsim-sdk 1 always fail bal line1 line2",
      "falsim-sdk 1 sometimes miss race",
      "falsim-sdk 1 sometimes hit race",
      "falsim-sdk 1 unreachable bad-branch got  boom",
      "falsim-sdk 1 test-begin suite one",
      `falsim-sdk 1 test-end ${PASS} suite one`,
      `falsim-sdk 1 test-end ${SKIP} suite one`,
      "falsim-sdk 1 test-begin wrapped ok",
      `falsim-sdk 1 test-end ${PASS} wrapped ok`,
      "falsim-sdk 1 test-begin wrapped fail",
      `falsim-sdk 1 test-end ${FAIL} wrapped fail`,
    ]);
  });

  test("caps lines at MARK_LINE_MAX without splitting UTF-8 characters", () => {
    const dir = makeTempDir("falsim-marks-cap-");
    const devPath = path.join(dir, "mark");
    fs.writeFileSync(devPath, "");
    _setMarkDevicesForTest([devPath]);

    // 2000 4-byte emoji characters exceed 4000 bytes.
    always(false, "utf8-cap", "🚀".repeat(2000));
    const raw = fs.readFileSync(devPath);
    assert.ok(raw.length <= 4001);
    assert.equal(raw[raw.length - 1], 0x0a);
    // Must decode cleanly with no replacement characters.
    const text = raw.toString("utf8");
    assert.ok(!text.includes("\uFFFD"));
  });
});

describe("in-guest /dev/falsim-cov region", () => {
  test("nameHash, maxHash, bucket, and buggifyDraw match Rust/Python bit-for-bit", () => {
    // Exact bit-for-bit parity with `crates/falsim-vmm/src/coverage.rs` and Rust.
    assert.equal(nameHash(""), 0xcbf29ce484222325n);
    assert.equal(nameHash("a"), 0xaf63dc4c8601ec8cn);
    assert.equal(nameHash("boot-ok"), 0x2c039fa973096fcan);
    assert.equal(maxHash("boot-ok"), 0x6142c7f6235b2088n);
    assert.equal(buggifyDraw(42n, nameHash("site-a"), 0n), 0xcb633aae0606f2bdn);

    assert.equal(bucket(0), 0);
    assert.equal(bucket(1), 1);
    assert.equal(bucket(2), 2);
    assert.equal(bucket(3), 4);
    assert.equal(bucket(4), 8);
    assert.equal(bucket(7), 8);
    assert.equal(bucket(8), 16);
    assert.equal(bucket(16), 32);
    assert.equal(bucket(32), 64);
    assert.equal(bucket(127), 64);
    assert.equal(bucket(128), 128);
    assert.equal(bucket(99999), 128);

    // Deterministic SplitMix64 parity check.
    const d1 = buggifyDraw(42n, nameHash("site-a"), 0n);
    const d2 = buggifyDraw(42n, nameHash("site-a"), 0n);
    assert.equal(d1, d2);
    assert.notEqual(d1, buggifyDraw(42n, nameHash("site-a"), 1n));
  });

  test("no-ops safely when coverage device is absent", () => {
    const dir = makeTempDir("falsim-cov-absent-");
    _setCoverageRegionForTest(null, [path.join(dir, "no-cov")]);

    probe("boot-ok");
    probeMax("depth", 10);
    probeMin("latency", 5);
    stateTag(0, 123);
    stateClear(0);
    assert.equal(nodeIncarnation(), 0);
    assert.equal(buggify("drop-msg"), false);
  });

  test("writes probes, events, probeMax/probeMin, stateTag, and BUGGIFY into binary layout", () => {
    const buf = makeInitializedCovBuffer({
      buggifyEnabled: true,
      activatePpm: 500_000,
      firePpm: 250_000,
      seed: 777n,
      nowNs: 55_000_000n,
    });
    const view = new DataView(buf.buffer);
    const region = CoverageRegion.fromBuffer(buf);
    _setCoverageRegionForTest(region);

    // Probe hits and bucket transitions.
    probe("recovery-done");
    probe("recovery-done");
    probe("recovery-done");
    probe("recovery-done"); // hits=4 -> buckets 1, 2, 3, 4-7 => 4 events
    probe("recovery-done"); // hits=5 -> still bucket 4-7 => no new event

    const h = nameHash("recovery-done");
    const slot = Number(h % BigInt(SITES));
    const entryOff = SITES_OFFSET + slot * SITE_SIZE;
    assert.equal(view.getBigUint64(entryOff, true), h);
    assert.equal(buf[entryOff + SITE_KIND], KIND_PROBE);
    assert.equal(view.getBigUint64(entryOff + SITE_HITS, true), 5n);

    const nameOff = view.getUint32(entryOff + SITE_NAME_OFF, true);
    const nameLen = view.getUint16(entryOff + SITE_NAME_LEN, true);
    assert.equal(
      Buffer.from(buf.subarray(NAMES_OFFSET + nameOff, NAMES_OFFSET + nameOff + nameLen)).toString(
        "utf8",
      ),
      "recovery-done",
    );
    assert.equal(view.getUint32(HDR_NAMES_USED, true), "recovery-done".length);
    assert.equal(view.getUint32(HDR_EVENTS_USED, true), 4);
    assert.equal(view.getBigUint64(EVENTS_OFFSET + EV_HASH, true), h);
    assert.equal(view.getBigUint64(EVENTS_OFFSET + EV_TIME, true), 55_000_000n);
    assert.equal(buf[EVENTS_OFFSET + EV_BUCKET], 1);
    assert.equal(buf[EVENTS_OFFSET + 3 * EVENT_SIZE + EV_BUCKET], 8);

    // Dynamic synchronous probe points fire point() only when armed in header.
    const markPath = path.join(makeTempDir("falsim-pt-"), "mark");
    fs.writeFileSync(markPath, "");
    let pointWrites = 0;
    const origWriteSync = fs.writeSync;
    fs.writeSync = ((...args: Parameters<typeof fs.writeSync>) => {
      const bufArg: unknown = args[1];
      if (bufArg instanceof Uint8Array && bufArg.length === 0) {
        pointWrites += 1;
      }
      return origWriteSync(...args);
    }) as typeof fs.writeSync;
    try {
      _setMarkDevicesForTest([markPath]);
      probe("recovery-done");
      assert.equal(pointWrites, 0);

      view.setUint32(HDR_POINT_PROBES_COUNT, 1, true);
      view.setBigUint64(HDR_POINT_PROBES, h, true);
      probe("unarmed-probe");
      assert.equal(pointWrites, 0);
      probe("recovery-done");
      assert.equal(pointWrites, 1);

      view.setUint32(HDR_POINT_PROBES_COUNT, 0, true);
      probe("recovery-done");
      assert.equal(pointWrites, 1);
    } finally {
      fs.writeSync = origWriteSync;
      _setMarkDevicesForTest(null);
    }

    // Continuous progress probes (probeMax & probeMin).
    probeMax("streak", 3);
    probeMax("streak", 1); // smaller, ignored
    probeMax("streak", 7);
    const mh = maxHash("streak");
    const maxEntry = SITES_OFFSET + Number(mh % BigInt(SITES)) * SITE_SIZE;
    assert.equal(buf[maxEntry + SITE_KIND], KIND_MAX);
    assert.equal(view.getBigUint64(maxEntry + SITE_HITS, true), 7n);
    assert.equal(view.getBigUint64(maxEntry + SITE_CALLS, true), 55_000_000n);
    assert.equal(buf[maxEntry + SITE_STATE], 1);

    probeMin("min-gap", 100);
    probeMin("min-gap", 40);
    probeMin("min-gap", 80);
    const minEntry = SITES_OFFSET + Number(maxHash("min-gap") % BigInt(SITES)) * SITE_SIZE;
    assert.equal(view.getBigUint64(minEntry + SITE_HITS, true), (1n << 64n) - 1n - 40n);

    // Semantic state tags (slot payload + active byte).
    stateTag(3, 0x123456789abcdef0n);
    assert.equal(buf[HDR_STATE_ACTIVE + 3], 1);
    assert.equal(view.getBigUint64(HDR_STATE_SLOTS + 3 * 8, true), 0x123456789abcdef0n);
    stateClear(3);
    assert.equal(buf[HDR_STATE_ACTIVE + 3], 0);
    // Out-of-range slots are safely ignored.
    stateTag(-1, 1);
    stateTag(99, 1);

    // Two-stage BUGGIFY activation & firing (resolving linear probing slots).
    const findSiteOffset = (hash: bigint): number => {
      const start = Number(hash % BigInt(SITES));
      for (let i = 0; i < SITES; i += 1) {
        const off = SITES_OFFSET + ((start + i) % SITES) * SITE_SIZE;
        if (view.getBigUint64(off, true) === hash) return off;
      }
      throw new Error(`site hash ${hash} not found`);
    };
    let activeCount = 0;
    let inactiveCount = 0;
    for (let i = 0; i < 24; i += 1) {
      const name = `site-${i}`;
      buggify(name, 1.0);
      const be = findSiteOffset(nameHash(name));
      assert.ok((buf[be + SITE_KIND] & KIND_BUGGIFY) !== 0);
      if (buf[be + SITE_STATE] === STATE_ACTIVE) activeCount += 1;
      else if (buf[be + SITE_STATE] === STATE_INACTIVE) inactiveCount += 1;
    }
    assert.ok(activeCount > 0 && inactiveCount > 0);

    // Disabling BUGGIFY in header immediately stops firing.
    view.setUint32(HDR_BUGGIFY_ENABLED, 0, true);
    for (let i = 0; i < 24; i += 1) {
      assert.equal(buggify(`site-${i}`, 1.0), false);
    }

    // Node replacement incarnation counter in header.
    assert.equal(nodeIncarnation(), 0);
    view.setUint32(HDR_NODE_INCARNATION, 3, true);
    assert.equal(nodeIncarnation(), 3);
  });

  test("FdRegionBacking works against a real file on disk (DAX path)", () => {
    const dir = makeTempDir("falsim-cov-fd-");
    const covPath = path.join(dir, "cov");
    const init = makeInitializedCovBuffer({
      buggifyEnabled: true,
      activatePpm: 1_000_000,
      firePpm: 1_000_000,
    });
    fs.writeFileSync(covPath, init);

    _setCoverageRegionForTest(null, [covPath]);
    probe("fd-probe");
    assert.equal(buggify("fd-bug"), true);
    stateTag(0, 999);
    _setCoverageRegionForTest(null, null);

    const disk = fs.readFileSync(covPath);
    const view = new DataView(disk.buffer, disk.byteOffset, disk.byteLength);
    const slot = Number(nameHash("fd-probe") % BigInt(SITES));
    assert.equal(view.getBigUint64(SITES_OFFSET + slot * SITE_SIZE + SITE_HITS, true), 1n);
    assert.equal(disk[HDR_STATE_ACTIVE], 1);
    assert.equal(view.getBigUint64(HDR_STATE_SLOTS, true), 999n);

    // Also verify FdRegionBacking directly.
    const fd = fs.openSync(covPath, fs.constants.O_RDWR);
    const backing = new FdRegionBacking(fd);
    assert.equal(backing.readU32(HDR_MAGIC), MAGIC);
    assert.equal(backing.readU32(HDR_VERSION), VERSION);
    backing.close();
  });

  test("up-front canonical SymbolId probes, BUGGIFY, point bitmap, and marks avoid NAMES writes", () => {
    const SYM = defineSymbols({
      bootOk: "boot-ok",
      streak: "streak",
      minGap: "min-gap",
      dropMsg: "drop-msg",
      balInv: "balance-invariant",
      rareRace: "rare-race",
      deadBranch: "dead-branch",
    } as const);
    assert.deepEqual(normalizeSymbols(SYM), [
      "boot-ok",
      "streak",
      "min-gap",
      "drop-msg",
      "balance-invariant",
      "rare-race",
      "dead-branch",
    ]);
    assert.throws(() => defineSymbols({ a: "dup", b: "dup" }), /duplicate symbol/);
    assert.throws(() => normalizeSymbols(["ok", "ok"]), /duplicate symbol/);

    const buf = makeInitializedCovBuffer({
      buggifyEnabled: true,
      activatePpm: 1_000_000,
      firePpm: 1_000_000,
      seed: 99n,
      nowNs: 77_000_000n,
      staticSymbols: SYM.names.length,
    });
    const view = new DataView(buf.buffer);
    _setCoverageRegionForTest(CoverageRegion.fromBuffer(buf));

    const dir = makeTempDir("falsim-sym-marks-");
    const devPath = path.join(dir, "mark");
    fs.writeFileSync(devPath, "");
    _setMarkDevicesForTest([devPath]);

    probeId(SYM.bootOk);
    probeId(SYM.bootOk);
    probeMaxId(SYM.streak, 9);
    probeMinId(SYM.minGap, 12);
    assert.equal(buggifyId(SYM.dropMsg, 1.0), true);

    // Zero bytes written to NAMES for pre-registered static symbols.
    assert.equal(view.getUint32(HDR_NAMES_USED, true), 0);

    // Direct-indexed SYM_SITES entries.
    const bootOff = SYM_SITES_OFFSET + SYM.bootOk.id * SITE_SIZE;
    assert.equal(buf[bootOff + SITE_KIND], KIND_PROBE);
    assert.equal(view.getBigUint64(bootOff + SITE_HITS, true), 2n);

    const streakOff = SYM_SITES_OFFSET + SYM.streak.id * SITE_SIZE;
    assert.equal(buf[streakOff + SITE_KIND], KIND_MAX);
    assert.equal(view.getBigUint64(streakOff + SITE_HITS, true), 9n);

    const minOff = SYM_SITES_OFFSET + SYM.minGap.id * SITE_SIZE;
    assert.equal(buf[minOff + SITE_KIND], KIND_MAX);
    assert.equal(view.getBigUint64(minOff + SITE_HITS, true), (1n << 64n) - 1n - 12n);

    const bugOff = SYM_SITES_OFFSET + SYM.dropMsg.id * SITE_SIZE;
    assert.equal(buf[bugOff + SITE_KIND], KIND_BUGGIFY);
    assert.equal(buf[bugOff + SITE_STATE], STATE_ACTIVE);

    // Event ring records EV_FLAG_SYMBOL_ID with EV_HASH = id + 1.
    assert.equal(view.getUint32(HDR_EVENTS_USED, true), 2);
    assert.equal(view.getBigUint64(EVENTS_OFFSET + EV_HASH, true), BigInt(SYM.bootOk.id + 1));
    assert.equal(buf[EVENTS_OFFSET + EV_FLAGS], EV_FLAG_SYMBOL_ID);

    // Point symbol bitmap triggers point() for armed symbol ID.
    view.setBigUint64(HDR_POINT_SYM_BITMAP, 1n << BigInt(SYM.bootOk.id), true);
    let pointWrites = 0;
    const origWriteSync = fs.writeSync;
    fs.writeSync = ((...args: Parameters<typeof fs.writeSync>) => {
      const bufArg: unknown = args[1];
      if (bufArg instanceof Uint8Array && bufArg.length === 0) {
        pointWrites += 1;
      }
      return origWriteSync(...args);
    }) as typeof fs.writeSync;
    try {
      probeId(SYM.bootOk);
      assert.equal(pointWrites, 1);
    } finally {
      fs.writeSync = origWriteSync;
    }

    // Marks emit #<id> tokens when id < HDR_STATIC_SYMBOLS.
    alwaysId(true, SYM.balInv);
    alwaysId(false, SYM.balInv, "broke");
    sometimesId(true, SYM.rareRace);
    unreachableId(SYM.deadBranch, "oops");
    const lines = fs.readFileSync(devPath, "utf8").trim().split("\n");
    assert.deepEqual(lines, [
      `falsim-sdk 1 always pass #${SYM.balInv.id}`,
      `falsim-sdk 1 always fail #${SYM.balInv.id} broke`,
      `falsim-sdk 1 sometimes hit #${SYM.rareRace.id}`,
      `falsim-sdk 1 unreachable #${SYM.deadBranch.id} oops`,
    ]);
  });
});

describe("in-guest http://falsim control-plane client", () => {
  test("meta and signal encode and decode JSON", async () => {
    const received: Array<{ method: string; url: string; contentType: string; body: string }> = [];

    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const bodyBuf = Buffer.concat(chunks);
        received.push({
          method: req.method ?? "",
          url: req.url ?? "",
          contentType: String(req.headers["content-type"] ?? ""),
          body: bodyBuf.toString("utf8"),
        });

        if (req.url === "/meta") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ node: "n1", ip: "10.0.0.1", role: "driver" }));
          return;
        }
        if (req.url?.startsWith("/signal/")) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, seq: 1 }));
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
      const m = await meta({ baseUrl });
      assert.equal(m.node, "n1");
      assert.equal(m.ip, "10.0.0.1");

      const s = await signal("ready", { count: 3 }, { baseUrl });
      assert.equal(s.ok, true);

      assert.equal(received[1].method, "POST");
      assert.deepEqual(JSON.parse(received[1].body), { count: 3 });

      const sid = await signalId({ id: 4, name: "ready" }, { ok: 1 }, { baseUrl });
      assert.equal(sid.ok, true);
      assert.equal(received[2].url, "/signal/id/4");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test("GuestSimClient encodes /sim/* control calls, /fork, and preserves HTTP errors", async () => {
    const received: Array<{ url: string; body: Record<string, unknown> }> = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const parsed = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
        received.push({ url: req.url ?? "", body: parsed });

        if (req.url === "/sim/audit") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify(
              parsed.observation === "child"
                ? { index: 0, operations: [3] }
                : { results: [{ evidence: "read", value: null }] },
            ),
          );
          return;
        }
        if (req.url === "/sim/audit-return") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end("{}");
          return;
        }
        if (req.url === "/sim/intervention") {
          res.end(
            JSON.stringify({
              id: 3,
              hit: null,
              decision: parsed.site === "held" ? "suppress" : { delay_ms: 1 },
            }),
          );
          return;
        }
        if (req.url === "/sim/explore-alternatives") {
          res.end(JSON.stringify({ index: 1 }));
          return;
        }
        if (req.url === "/sim/partition") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, blocked_links: 2 }));
          return;
        }
        if (req.url === "/sim/heal") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (req.url === "/sim/set-disk-faults") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, node: parsed.node }));
          return;
        }
        if (req.url === "/sim/stall-disk") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, node: parsed.node, until_ns: 25_000_000 }));
          return;
        }
        if (req.url === "/sim/unstall-disk") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, node: parsed.node }));
          return;
        }
        if (req.url === "/sim/set-disk-error") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              ok: true,
              node: parsed.node,
              io_error_ppm: parsed.io_error_ppm,
              until_ns: 50_000_000,
            }),
          );
          return;
        }
        if (req.url === "/sim/cat") {
          res.writeHead(200, { "Content-Type": "application/octet-stream" });
          res.end(Buffer.from([0x6f, 0x6b, 0x00, 0xff]));
          return;
        }
        if (req.url === "/sim/files") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              ok: true,
              node: parsed.node,
              path: parsed.path,
              found: true,
              entries: [],
              error: null,
            }),
          );
          return;
        }
        if (req.url === "/sim/crash") {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, error: "unknown node" }));
          return;
        }
        if (req.url === "/fork") {
          res.writeHead(200, { "Content-Type": "application/json" });
          const branches = (parsed.branches as unknown[]) ?? [];
          res.end(
            JSON.stringify({
              ok: true,
              index: 0,
              total: branches.length,
              branch: branches[0],
              depth: 1,
            }),
          );
          return;
        }
        if (req.url === "/sim/report") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "not found" }));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr !== "string");
    const sim = new GuestSimClient(`http://127.0.0.1:${addr.port}`);

    try {
      const filter = { attempt: 2, cell: "A", committed: true };
      const observed = { evidence: "read", value: null };
      assert.deepEqual(await sim.audit("live", () => assert.fail()), observed);
      assert.deepEqual(received.at(-1), {
        url: "/sim/audit",
        body: {
          observation: "live",
          variants: [{ name: "live", operations: [], timeout_ms: 5000 }],
        },
      });
      const programs = [{ name: "now", operations: [1, 3], timeoutMs: 20 }];
      await assert.rejects(
        () =>
          sim.auditMap("child", programs, (name, ops) => {
            assert.equal(name, "now");
            assert.deepEqual(ops, [3]);
            return observed;
          }),
        /resumed/,
      );
      assert.deepEqual(received.at(-1), { url: "/sim/audit-return", body: observed });
      const messages = new Set<string>();
      for (const detail of ["lost value", "missing fixture"]) {
        await assert.rejects(
          () =>
            sim.auditMap("child", programs, () => {
              throw new Error("x".repeat(500) + detail);
            }),
          /resumed/,
        );
        const message = received.at(-1)?.body.error;
        assert.ok(typeof message === "string" && message.length <= 256);
        assert.match(message, /\[sha256:[0-9a-f]{64}\]$/);
        messages.add(message);
      }
      assert.equal(messages.size, 2);
      await assert.rejects(
        () => sim.auditMap("live", [...programs, ...programs], () => observed),
        /incomplete/,
      );
      const arm = await sim.armResponse("head", "held", filter);
      assert.equal(arm, 3);
      assert.deepEqual(received.at(-1), {
        url: "/sim/intervention",
        body: { action: "arm", node: "head", site: "held", filter },
      });
      assert.equal((await sim.pollResponse(arm)).hit, null);
      await sim.resolveResponse(arm, "suppress");
      assert.deepEqual(received.at(-1)?.body, { action: "resolve", id: 3, decision: "suppress" });
      assert.equal(await sim.responsePoint("held", filter), false);
      assert.equal(await sim.responsePoint("slow", filter), true);
      await assert.rejects(() => sim.responsePoint("held", { epoch: 2 ** 64 }), /use a string/);
      const choices = [{ move: 1 }, { move: 2 }];
      assert.equal(await sim.exploreAlternatives(choices), choices[1]);
      assert.deepEqual(received.at(-1), { url: "/sim/explore-alternatives", body: { choices } });
      await assert.rejects(() => sim.exploreAlternatives([1]), /invalid alternative/);
      await assert.rejects(() => sim.exploreAlternatives([]), /expected 1 to 256/);
      const part = await sim.network.partition(["db"], ["app", "browser"]);
      assert.equal(part.blocked_links, 2);

      const healed = await sim.network.heal();
      assert.equal(healed.ok, true);

      await sim.node("db").setDiskFaults({ readErrorPpm: 1000, dropUnflushedOnCrash: true });
      const diskReq = received.find((r) => r.url === "/sim/set-disk-faults");
      assert.deepEqual(diskReq?.body, {
        node: "db",
        faults: { read_error_ppm: 1000, drop_unflushed_on_crash: true },
      });

      await assert.rejects(
        () => sim.crash("db"),
        (err: unknown) =>
          err instanceof GuestError && err.status === 400 && err.message.includes("unknown node"),
      );

      await assert.rejects(() => new GuestSimClient("vsock://2:80").status(), /http:\/\/falsim/);
      await assert.rejects(() => sim.fork([]), GuestError);

      const forked = await sim.fork(["spec-a", "spec-b"], {
        name: "warm",
        maxWorkers: 2,
      });
      assert.deepEqual(forked, {
        ok: true,
        index: 0,
        total: 2,
        branch: "spec-a",
        depth: 1,
      });

      const rep = await sim.report({ passed: 1 });
      assert.equal(rep.ok, true);

      const stalled = await sim.node("db").stallDisk(25);
      assert.equal(stalled.until_ns, 25_000_000);
      assert.equal((await sim.node("db").unstallDisk()).ok, true);
      const diskErr = await sim.node("db").setDiskError(100_000, { durationMs: 50 });
      assert.equal(diskErr.io_error_ppm, 100_000);
      const file = await sim.node("db").cat("/etc/hostname");
      assert.deepEqual(file, Buffer.from([0x6f, 0x6b, 0x00, 0xff]));
      const dir = await sim.node("db").files("/etc");
      assert.equal(dir.found, true);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test("GuestSimClient reads the event feed and reports temporal properties", async () => {
    const calls: unknown[] = [];
    class RecordingClient extends GuestSimClient {
      override call<T>(
        op: string,
        payload: Record<string, unknown> = {},
        opts: { timeoutMs?: number | null } = {},
      ): Promise<T> {
        calls.push([op, payload, opts.timeoutMs]);
        return Promise.resolve({ ok: true } as T);
      }
    }
    const client = new RecordingClient();
    await client.feed();
    await client.feed({ sinceSeq: 4, waitUntilNs: 90_000_000_000, maxEvents: 2 });
    await client.observe("commit", undefined);
    await client.observe("commit", 7, { node: "db", id: "c1" });
    await client.observeId({ id: 2, name: "commit" }, 9, { node: "db" });
    await client.ltl({ action: "register", properties: [{ id: "p" }] });
    assert.deepEqual(calls, [
      ["feed", { since_seq: 0 }, 30_000],
      ["feed", { since_seq: 4, wait_until_ns: 90_000_000_000, max_events: 2 }, null],
      ["observe", { key: "commit", value: null }, undefined],
      ["observe", { key: "commit", value: 7, node: "db", id: "c1" }, undefined],
      ["observe", { key_id: 2, value: 9, node: "db" }, undefined],
      ["ltl", { action: "register", properties: [{ id: "p" }] }, undefined],
    ]);
  });

  test("GuestSimClient fails closed on truncated Content-Length, malformed chunk sizes, trailers, and bad PIDs", async () => {
    const net = await import("node:net");
    const responses = [
      "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 10\r\nConnection: close\r\n\r\nshort",
      "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0oops\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n",
    ];
    let idx = 0;
    const server = net.createServer((socket) => {
      socket.once("data", () => {
        const resp = responses[idx++] ?? responses[responses.length - 1];
        socket.end(resp);
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr !== "string");
    const sim = new GuestSimClient(`http://127.0.0.1:${addr.port}`);
    try {
      await assert.rejects(() => sim.node("db").cat("/data/wal.log"), /expected 10 bytes, got 5/);
      await assert.rejects(() => sim.node("db").cat("/data/bad-chunk"), /invalid chunk size/);
      const withTrailer = await sim.node("db").cat("/data/trailer");
      assert.deepEqual(withTrailer, Buffer.from("hello"));
      for (const badPid of [0, -1, 1.9, Number.NaN, Number.POSITIVE_INFINITY, 2_147_483_648]) {
        await assert.rejects(() => sim.node("db").cat("/etc/hosts", { pid: badPid }), GuestError);
        await assert.rejects(() => sim.node("db").files("/etc", { pid: badPid }), GuestError);
      }
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe("first-class simulation objects with transparent POST /symbols registration", () => {
  test("Probe, Buggify, Assertion, Signal, ObsKey, and ResponseSite auto-register via meta()", async () => {
    const table: string[] = [];
    const requests: Array<{ method: string; url: string; body: unknown }> = [];
    const buf = makeInitializedCovBuffer({
      buggifyEnabled: true,
      activatePpm: 1_000_000,
      firePpm: 1_000_000,
      seed: 77n,
      nowNs: 90_000_000n,
      staticSymbols: 0,
    });
    const view = new DataView(buf.buffer);
    _setCoverageRegionForTest(CoverageRegion.fromBuffer(buf));

    const dir = makeTempDir("falsim-obj-marks-");
    const devPath = path.join(dir, "mark");
    fs.writeFileSync(devPath, "");
    _setMarkDevicesForTest([devPath]);

    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const parsed = raw ? (JSON.parse(raw) as Record<string, unknown>) : null;
        requests.push({ method: req.method ?? "", url: req.url ?? "", body: parsed });

        if (req.url === "/symbols") {
          const names = (parsed?.symbols as string[]) ?? [];
          const ids = names.map((name) => {
            const idx = table.indexOf(name);
            if (idx >= 0) return idx;
            table.push(name);
            return table.length - 1;
          });
          // Simulate host VMM updating HDR_STATIC_SYMBOLS before HTTP 200 arrives.
          view.setUint32(HDR_STATIC_SYMBOLS, table.length, true);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, ids }));
          return;
        }
        if (req.url === "/meta") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ node: "driver", ip: "10.0.0.1", symbols: table }));
          return;
        }
        if (req.url?.startsWith("/signal/id/")) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, seq: 1 }));
          return;
        }
        if (req.url === "/sim/observe") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, seq: 2 }));
          return;
        }
        if (req.url === "/sim/intervention") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ id: 5, decision: "deliver" }));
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
    const sim = new GuestSimClient(baseUrl);

    try {
      const bootOk = new Probe("boot-ok");
      const streak = new Probe("streak");
      const dropReply = new Buggify("drop-reply", 1.0);
      const balanceOk = new Assertion("balance-ok");
      const readySig = new Signal("ready");
      const revKey = new ObsKey("committed_rev");
      const putReply = new ResponseSite("etcd.put.reply");
      assert.equal(hasPendingSymbols(), true);

      // meta() transparently flushes all pending objects in one POST /symbols call.
      const m = await meta({ baseUrl });
      assert.equal(hasPendingSymbols(), false);
      assert.deepEqual(m.symbols, [
        "boot-ok",
        "streak",
        "drop-reply",
        "balance-ok",
        "ready",
        "committed_rev",
        "etcd.put.reply",
      ]);
      assert.equal(requests[0].url, "/symbols");
      assert.equal(requests[1].url, "/meta");

      // Zero-exit probe/buggify/assertion calls use SYM_SITES and #<id> with zero NAMES writes.
      bootOk.hit();
      bootOk.hit();
      streak.max(11);
      assert.equal(dropReply.fire(), true);
      balanceOk.always(true);
      balanceOk.always(false, "drifted");
      assert.equal(requests.length, 2);

      assert.equal(view.getUint32(HDR_NAMES_USED, true), 0);
      assert.equal(view.getBigUint64(SYM_SITES_OFFSET + SITE_HITS, true), 2n);
      assert.equal(view.getBigUint64(SYM_SITES_OFFSET + SITE_SIZE + SITE_HITS, true), 11n);
      assert.equal(buf[SYM_SITES_OFFSET + 2 * SITE_SIZE + SITE_STATE], STATE_ACTIVE);
      assert.deepEqual(fs.readFileSync(devPath, "utf8").trim().split("\n"), [
        "falsim-sdk 1 always pass #3",
        "falsim-sdk 1 always fail #3 drifted",
      ]);

      // Control objects send canonical numeric IDs over HTTP.
      await readySig.send({ step: 1 }, { baseUrl });
      assert.equal(requests.at(-1)?.url, "/signal/id/4");
      await revKey.observe(42, { client: sim });
      assert.deepEqual(requests.at(-1)?.body, { key_id: 5, value: 42 });
      const armId = await putReply.arm("proxy", { key: "k" }, sim);
      assert.equal(armId, 5);
      assert.deepEqual(requests.at(-1)?.body, {
        action: "arm",
        node: "proxy",
        site_id: 6,
        filter: { key: "k" },
      });
      assert.equal(await putReply.point({ key: "k" }, sim), true);
      assert.deepEqual(requests.at(-1)?.body, {
        action: "point",
        site_id: 6,
        context: { key: "k" },
      });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test("first synchronous hit batches all outstanding objects in one POST /symbols call without meta()", async () => {
    const worker = new Worker(new URL("./symbolServerWorker.mjs", import.meta.url));
    const port = await new Promise<number>((resolve, reject) => {
      worker.once("message", (msg: { type: string; port: number }) => resolve(msg.port));
      worker.once("error", reject);
    });

    const buf = makeInitializedCovBuffer({
      buggifyEnabled: true,
      activatePpm: 1_000_000,
      firePpm: 1_000_000,
      seed: 123n,
      nowNs: 10_000_000n,
      staticSymbols: 3,
    });
    const view = new DataView(buf.buffer);
    _setCoverageRegionForTest(CoverageRegion.fromBuffer(buf));
    _setSyncControlUrlForTest(`http://127.0.0.1:${port}`);

    try {
      const p1 = new Probe("sync-probe-1");
      const p2 = new Probe("sync-probe-2");
      const b1 = new Buggify("sync-bug-1", 1.0);
      assert.equal(hasPendingSymbols(), true);

      // No meta() or registration call: first hit registers all 3 in one batch.
      p1.hit();
      assert.equal(hasPendingSymbols(), false);
      p2.hit();
      assert.equal(b1.fire(), true);

      assert.equal(view.getUint32(HDR_NAMES_USED, true), 0);
      assert.equal(view.getBigUint64(SYM_SITES_OFFSET + SITE_HITS, true), 1n);
      assert.equal(view.getBigUint64(SYM_SITES_OFFSET + SITE_SIZE + SITE_HITS, true), 1n);
      assert.equal(buf[SYM_SITES_OFFSET + 2 * SITE_SIZE + SITE_STATE], STATE_ACTIVE);

      worker.postMessage("stop", []);
      const summary = await new Promise<{
        requests: Array<{ method: string; url: string; body: unknown }>;
        table: string[];
      }>((resolve, reject) => {
        worker.once("message", resolve);
        worker.once("error", reject);
      });
      assert.equal(summary.requests.length, 1);
      assert.equal(summary.requests[0].url, "/symbols");
      assert.deepEqual(summary.table, ["sync-probe-1", "sync-probe-2", "sync-bug-1"]);
    } finally {
      await worker.terminate();
    }
  });

  test("duplicate object names fail immediately at construction time", () => {
    const p = new Probe("unique-probe");
    assert.equal(p.name, "unique-probe");
    assert.throws(() => new Probe("unique-probe"), /duplicate symbol/);
    assert.throws(() => new Buggify("unique-probe"), /duplicate symbol/);
    assert.throws(() => new Assertion("unique-probe"), /duplicate symbol/);
  });
});
