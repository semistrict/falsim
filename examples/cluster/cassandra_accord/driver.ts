/**
 * In-guest concurrent Cassandra 6.0 (CEP-15 Accord) bank stress test.
 * CQLv4 framing and Accord query helpers live in `./cql.ts`.
 */

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { barrier, signal } from "falsim/guest";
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
await signal("cluster_3_nodes_joined");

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

// 2. Park so the host snapshots the warm 3-node Accord cluster before branching.
await barrier("cluster_ready");

// 3. Run 3 concurrent transfer workers + 1 linearizable auditor under host faults.
let committed = 0;
let inFlightEmitted = false;
let midEmitted = false;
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
      if (committed >= 3 && !inFlightEmitted) {
        inFlightEmitted = true;
        await signal("storm_in_flight", String(committed));
      }
      if (committed >= 15 && !midEmitted) {
        midEmitted = true;
        await signal("storm_mid", String(committed));
      }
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
const observed: Record<string, Record<string, number>> = {};
let ledgerCount: number | null = null;
for (const ip of NODES) {
  let conn: CqlConn | null = null;
  try {
    conn = await CqlConn.connect(ip, 9042, 4000);
    const active = conn;
    const bal = await runWithRetry(() => accordReadAll(active), 6, 400);
    checkInvariant(`FINAL_${ip}`, bal);
    observed[ip] = bal;
    if (ledgerCount === null) {
      ledgerCount = (await active.query("SELECT tx_id FROM bank.txlog", CL_QUORUM)).length;
    }
  } catch (err) {
    console.log(`UNREACHABLE ${ip}: ${String(err)}`);
  } finally {
    conn?.close();
  }
}

const entries = Object.entries(observed);
assert.ok(entries.length >= 2, `expected >=2 reachable nodes, got ${JSON.stringify(observed)}`);
const firstBal = entries[0][1];
for (const [ip, bal] of entries) assert.deepEqual(bal, firstBal, `DIVERGENCE on ${ip}`);
assert.equal(ledgerCount, TXS_PER_WORKER * 3);

await signal("convergence", {
  nodes: entries.length,
  applied: ledgerCount,
  audits,
  balances: firstBal,
});
await signal("accord_all_ok");
