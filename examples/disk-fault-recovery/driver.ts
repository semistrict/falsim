import assert from "node:assert/strict";
import { always, probe, sim } from "falsim/guest";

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

const seededWal = await store.cat("/data/wal.log");
assert.equal(seededWal.found, true);
assert.equal(seededWal.content, "genesis\n");

// Fork three independent disk-fault scenarios in parallel from the seeded state.
const scenarios = await Promise.all([
  sim.fork(async () => {
    probe("scenario.disk_stall");
    await store.stallDisk(5_000);

    let finished = false;
    const pendingWrite = appendRecord("after-stall").then((res) => {
      finished = true;
      return res;
    });

    // While stalled, fsync stays blocked and the remote /health endpoint still answers.
    await sleep(150);
    always(!finished, "write-blocks-while-disk-stalled");
    assert.equal(finished, false);
    const health = await fetch(`${STORE_URL}/health`);
    assert.equal(health.status, 200);

    // Unstalling drains the queued virtio-blk requests so the write finishes durably.
    await store.unstallDisk();
    const res = await pendingWrite;
    assert.equal(res.status, 200);

    const wal = await store.cat("/data/wal.log");
    assert.equal(wal.found, true);
    assert.equal(wal.content, "genesis\nafter-stall\n");
    return "disk-stall";
  }),

  sim.fork(async () => {
    probe("scenario.disk_io_error");
    await store.setDiskError(1_000_000, { durationMs: 5_000 });

    const failed = await appendRecord("rejected-during-eio", "eio-probe.txt");
    always(failed.status === 500, "eio-surfaced-as-500");
    assert.equal(failed.status, 500);

    // Clear the transient I/O error burst and verify subsequent writes succeed.
    await store.setDiskError(0);
    const healed = await appendRecord("after-eio-heal", "healed.txt");
    assert.equal(healed.status, 200);

    const healedFile = await store.cat("/data/healed.txt");
    assert.equal(healedFile.found, true);
    assert.equal(healedFile.content, "after-eio-heal\n");

    // Existing WAL stayed intact through the transient I/O error burst.
    const wal = await store.cat("/data/wal.log");
    assert.equal(wal.content, "genesis\n");
    return "disk-io-error";
  }),

  sim.fork(async () => {
    probe("scenario.crash_recovery");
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

    const wal = await store.cat("/data/wal.log");
    assert.equal(wal.content, "genesis\nbefore-crash\n");
    return "crash-recovery";
  }),
]);

// Parent state is untouched by the disposable callback forks.
assert.deepEqual(await getRecords(), ["genesis"]);
await sim.report({ scenarios });
