import assert from "node:assert/strict";
import { Assertion, Probe, sim } from "falsim/guest";

const scenarioDiskStall = new Probe("scenario-disk-stall");
const scenarioDiskIoError = new Probe("scenario-disk-io-error");
const scenarioCrashRecovery = new Probe("scenario-crash-recovery");
const writeBlocksWhileDiskStalled = new Assertion("write-blocks-while-disk-stalled");
const unstallCompletesBeforeAutoExpiry = new Assertion("unstall-completes-before-auto-expiry");
const eioSurfacedAs500 = new Assertion("eio-surfaced-as-500");
const clearDiskErrorHealsBeforeAutoExpiry = new Assertion(
  "clear-disk-error-heals-before-auto-expiry",
);

const STORE_URL = "http://10.0.0.1:8080";

async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitHealthy(): Promise<void> {
  for (let i = 0; i < 200; i += 1) {
    try {
      const res = await fetch(`${STORE_URL}/health`, {
        signal: AbortSignal.timeout(500),
      });
      if (res.ok) {
        return;
      }
    } catch {
      // Service is still booting or restarting.
    }
    await sleep(25);
  }
  throw new Error("store never became healthy");
}

async function appendRecord(
  value: string,
  file?: string,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${STORE_URL}/append`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(file ? { value, file } : { value }),
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body };
}

async function getRecords(): Promise<string[]> {
  const res = await fetch(`${STORE_URL}/records`);
  assert.equal(res.status, 200);
  const body = (await res.json()) as { records: string[] };
  return body.records;
}

const store = sim.node("store");

await waitHealthy();

// Seed a committed record before forking so every scenario shares the warm disk state.
const seeded = await appendRecord("genesis");
assert.equal(seeded.status, 200);

const seededDir = await store.files("/data");
assert.equal(seededDir.found, true);
assert.ok(seededDir.entries.some((e) => e.path === "wal.log"));

const seededWal = (await store.cat("/data/wal.log")).toString("utf8");
assert.equal(seededWal, "genesis\n");

// Fork three independent disk-fault scenarios in parallel from the seeded state.
const scenarios = await Promise.all([
  sim.fork(async () => {
    scenarioDiskStall.hit();
    const stallStartNs = Number((await sim.status()).cluster_ns ?? 0);
    await store.stallDisk(5_000);

    let finished = false;
    const pendingWrite = appendRecord("after-stall").then((res) => {
      finished = true;
      return res;
    });

    // While stalled, fsync stays blocked and the remote /health endpoint still answers.
    await sleep(150);
    writeBlocksWhileDiskStalled.always(!finished);
    assert.equal(finished, false);
    const health = await fetch(`${STORE_URL}/health`, {
      signal: AbortSignal.timeout(1_000),
    });
    assert.equal(health.status, 200);

    // Unstalling must drain the queued virtio-blk requests well before the 5s auto-expiry.
    await store.unstallDisk();
    const res = await pendingWrite;
    assert.equal(res.status, 200);
    const stallEndNs = Number((await sim.status()).cluster_ns ?? 0);
    unstallCompletesBeforeAutoExpiry.always(stallEndNs - stallStartNs < 2_000_000_000);
    assert.ok(
      stallEndNs - stallStartNs < 2_000_000_000,
      `expected unstall to complete well before 5s expiry, elapsed_ns=${stallEndNs - stallStartNs}`,
    );

    const wal = (await store.cat("/data/wal.log")).toString("utf8");
    assert.equal(wal, "genesis\nafter-stall\n");
    return "disk-stall";
  }),

  sim.fork(async () => {
    scenarioDiskIoError.hit();
    const errStartNs = Number((await sim.status()).cluster_ns ?? 0);
    await store.setDiskError(1_000_000, { durationMs: 5_000 });

    const failed = await appendRecord("rejected-during-eio", "eio-probe.txt");
    eioSurfacedAs500.always(failed.status === 500);
    assert.equal(failed.status, 500);
    assert.equal(failed.body.code, "EIO", `expected EIO error, got ${JSON.stringify(failed.body)}`);
    const errStats = (await store.diskStats()) as { stats?: { io_errors_injected?: number } };
    assert.ok(
      (errStats.stats?.io_errors_injected ?? 0) > 0,
      `expected io_errors_injected > 0, got ${JSON.stringify(errStats)}`,
    );

    // Clear the transient I/O error burst and verify subsequent writes succeed before 5s expiry.
    await store.setDiskError(0);
    const healed = await appendRecord("after-eio-heal", "healed.txt");
    assert.equal(healed.status, 200);
    const errEndNs = Number((await sim.status()).cluster_ns ?? 0);
    clearDiskErrorHealsBeforeAutoExpiry.always(errEndNs - errStartNs < 2_000_000_000);
    assert.ok(
      errEndNs - errStartNs < 2_000_000_000,
      `expected setDiskError(0) to heal well before 5s expiry, elapsed_ns=${errEndNs - errStartNs}`,
    );

    const healedFile = (await store.cat("/data/healed.txt")).toString("utf8");
    assert.equal(healedFile, "after-eio-heal\n");

    // Existing WAL stayed intact through the transient I/O error burst.
    const wal = (await store.cat("/data/wal.log")).toString("utf8");
    assert.equal(wal, "genesis\n");
    return "disk-io-error";
  }),

  sim.fork(async () => {
    scenarioCrashRecovery.hit();
    const second = await appendRecord("before-crash");
    assert.equal(second.status, 200);

    await store.crash();
    const stats = (await store.diskStats()) as { stats?: { power_losses?: number } };
    assert.equal(stats.stats?.power_losses, 1);

    await store.restart();
    await waitHealthy();

    const records = await getRecords();
    assert.deepEqual(records, ["genesis", "before-crash"]);

    const dir = await store.files("/data");
    assert.equal(dir.found, true);
    assert.ok(dir.entries.some((e) => e.path === "wal.log"));

    const wal = (await store.cat("/data/wal.log")).toString("utf8");
    assert.equal(wal, "genesis\nbefore-crash\n");
    return "crash-recovery";
  }),
]);

// Parent state is untouched by the disposable callback forks.
assert.deepEqual(await getRecords(), ["genesis"]);
await sim.report({ scenarios });
