/**
 * In-guest concurrent Cassandra 6.0 (CEP-15 Accord) bank stress test.
 * CQLv4 framing and Accord query helpers live in `./cql.ts`.
 */

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { sim } from "falsim/guest";
import {
  CL_QUORUM,
  CqlConn,
  accordIdempotentTransfer,
  accordReadAll,
  connectWithRetry,
  runWithRetry,
  sleep,
  waitClusterReady,
} from "./cql.ts";

const NODES = ["10.0.0.1", "10.0.0.2", "10.0.0.3"] as const;
const ACCOUNTS = ["alice", "bob", "carol"] as const;
const TXS_PER_WORKER = 10; // 3 workers * 10 = 30 conflicting 3-partition Accord txns

function checkInvariant(label: string, balances: Record<string, number>, log = true): void {
  const total = Object.values(balances).reduce((a, b) => a + b, 0);
  if (log) console.log(`${label}: balances=${JSON.stringify(balances)} total=${total}`);
  for (const [acct, bal] of Object.entries(balances)) {
    assert.ok(bal >= 0, `OVERDRAFT on ${acct}: ${JSON.stringify(balances)}`);
  }
  assert.equal(
    total,
    3000,
    `CONSERVATION VIOLATION: total=${total} balances=${JSON.stringify(balances)}`,
  );
}

// 1. Wait for all 3 Cassandra nodes and initialize the Accord bank schema.
const deadlineMs = performance.now() + 240_000;
console.log("DRIVER_CONNECTING");
const conns: CqlConn[] = [];
for (const ip of NODES) conns.push(await connectWithRetry(ip, deadlineMs));
await waitClusterReady(conns, deadlineMs);

const [c1, c2] = conns;
await c1.query(
  "CREATE KEYSPACE IF NOT EXISTS bank " +
    "WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 3}",
  CL_QUORUM,
);
await c1.query(
  "CREATE TABLE IF NOT EXISTS bank.accounts (id text PRIMARY KEY, balance int) " +
    "WITH transactional_mode = 'full'",
  CL_QUORUM,
);
await c1.query(
  "CREATE TABLE IF NOT EXISTS bank.txlog (tx_id text PRIMARY KEY, applied int) " +
    "WITH transactional_mode = 'full'",
  CL_QUORUM,
);
await runWithRetry(() =>
  c1.query(
    "BEGIN TRANSACTION " +
      "  INSERT INTO bank.accounts (id, balance) VALUES ('alice', 1000); " +
      "  INSERT INTO bank.accounts (id, balance) VALUES ('bob', 1000); " +
      "  INSERT INTO bank.accounts (id, balance) VALUES ('carol', 1000); " +
      "COMMIT TRANSACTION",
    CL_QUORUM,
  ),
);
checkInvariant("INIT", await runWithRetry(() => accordReadAll(c2)));
for (const c of conns) c.close();

// 2. Each scenario resumes from the same seeded three-node cluster.
const { branch } = await sim.fork(["minority-partition", "asymmetric-crash"] as const, {
  name: "cluster-ready",
});
const crashNode3 = branch === "asymmetric-crash";

async function injectFaults(): Promise<void> {
  if (crashNode3) {
    await sim.network.partition("node1", "node2", { symmetric: false });
  } else {
    await sim.network.partition("node3", ["node1", "node2", "client"]);
    await sim.network.setLink("node1", "node2", {
      latencyMs: 8,
      jitterMs: 3,
      dropPpm: 50_000,
      duplicatePpm: 20_000,
    });
  }
}

async function healAndReconfigure(): Promise<void> {
  await sim.network.heal();
  if (crashNode3) {
    await sim.crash("node3");
  } else {
    await sim.network.setLink("node1", "node2", {
      latencyMs: 2,
      jitterUs: 300,
      dropPpm: 0,
      duplicatePpm: 0,
    });
  }
}

// 3. Run three concurrent transfer workers and a linearizable auditor.
let committed = 0;
let faultChange = Promise.resolve();
let audits = 0;
let stopAudit = false;
const errors: unknown[] = [];

async function worker(wid: number): Promise<void> {
  const hosts = [NODES[wid % 3], NODES[(wid + 1) % 3], NODES[(wid + 2) % 3]];
  let conn: CqlConn | null = null;
  let hostIdx = 0;
  try {
    for (let seq = 0; seq < TXS_PER_WORKER; seq += 1) {
      const txId = `w${wid}-${seq}`;
      const src = ACCOUNTS[(wid + seq) % 3];
      const dst = ACCOUNTS[(wid + seq + 1) % 3];
      const amt = 15 + ((wid * 7 + seq * 11) % 45);
      let ok = false;
      let lastErr: unknown;
      for (let attempt = 0; attempt < 24; attempt += 1) {
        if (conn === null) {
          try {
            conn = await CqlConn.connect(hosts[hostIdx % hosts.length], 9042, 3500);
          } catch (err) {
            lastErr = err;
            hostIdx += 1;
            await sleep(150);
            continue;
          }
        }
        try {
          await accordIdempotentTransfer(conn, txId, src, dst, amt);
          ok = true;
          break;
        } catch (err) {
          lastErr = err;
          conn.close();
          conn = null;
          hostIdx += 1;
          await sleep(200);
        }
      }
      if (!ok) throw new Error(`worker ${wid} tx ${txId} failed: ${String(lastErr)}`);

      committed += 1;
      // Other workers can finish in-flight transfers while the control request
      // is pending. Wait for the whole change before starting another transfer.
      if (committed === 3) faultChange = injectFaults();
      if (committed === 15) faultChange = healAndReconfigure();
      await faultChange;
    }
  } catch (err) {
    errors.push(err);
  } finally {
    conn?.close();
  }
}

async function auditor(): Promise<void> {
  let idx = 0;
  while (!stopAudit) {
    let conn: CqlConn | null = null;
    try {
      conn = await CqlConn.connect(NODES[idx++ % 3], 9042, 3000);
      checkInvariant("AUDIT", await accordReadAll(conn), false);
      audits += 1;
    } catch (err) {
      if (err instanceof assert.AssertionError) {
        errors.push(err);
        return;
      }
    } finally {
      conn?.close();
    }
    await sleep(150);
  }
}

const auditorTask = auditor();
await Promise.all([worker(0), worker(1), worker(2)]);
stopAudit = true;
await auditorTask;
if (errors.length > 0) throw errors[0];
console.log(`STORM_DONE committed=${committed} audits=${audits}`);

// 4. Verify linearizable convergence and exact-once txlog across reachable nodes.
await sleep(2000);
let balances: Record<string, number> | undefined;
let applied: number | undefined;
for (const ip of NODES) {
  if (crashNode3 && ip === NODES[2]) {
    await assert.rejects(
      CqlConn.connect(ip, 9042, 4000).then((conn) => conn.close()),
      "node3 still accepts CQL connections after crash",
    );
    continue;
  }
  const conn = await CqlConn.connect(ip, 9042, 4000);
  try {
    const bal = await runWithRetry(() => accordReadAll(conn), 6, 400);
    checkInvariant(`FINAL_${ip}`, bal);
    balances ??= bal;
    assert.deepEqual(bal, balances, `DIVERGENCE on ${ip}`);
    applied ??= (await conn.query("SELECT tx_id FROM bank.txlog", CL_QUORUM)).length;
  } finally {
    conn.close();
  }
}

assert.equal(applied, TXS_PER_WORKER * 3);
await sim.report({ applied, audits, balances });
