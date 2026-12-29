/**
 * In-guest concurrent CQLv4 client + Cassandra 6.0 (CEP-15 Accord) driver.
 *
 * Mounted into the `client` VM (`/build/driver.ts`) by
 * `cassandra_accord/compose.yaml`. Uses only Node.js built-ins and
 * `falsim/guest` (`signal`, `barrier`).
 */

import assert from "node:assert/strict";
import net from "node:net";
import { performance } from "node:perf_hooks";
import { barrier, signal } from "falsim/guest";

const NODES = ["10.0.0.1", "10.0.0.2", "10.0.0.3"] as const;
const ACCOUNTS = ["alice", "bob", "carol"] as const;
const TXS_PER_WORKER = 10; // 3 workers * 10 = 30 conflicting 3-partition Accord txns

// CQL Native Protocol v4 opcodes
const OP_ERROR = 0x00;
const OP_STARTUP = 0x01;
const OP_READY = 0x02;
const OP_QUERY = 0x07;
const OP_RESULT = 0x08;

const CL_ONE = 0x0001;
const CL_QUORUM = 0x0004;

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

class CqlError extends Error {
  public readonly code: number;
  public readonly detail: string;

  constructor(code: number, detail: string) {
    super(`CQL error 0x${code.toString(16).padStart(4, "0")}: ${detail}`);
    this.name = "CqlError";
    this.code = code;
    this.detail = detail;
  }
}

class CqlConn {
  private readonly host: string;
  private readonly sock: net.Socket;
  private readonly timeoutMs: number;
  private stream = 1;
  private pendingBuf: Buffer = Buffer.alloc(0);
  private closedErr: Error | null = null;
  private readWaiter: {
    need: number;
    resolve: (buf: Buffer) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  } | null = null;

  private constructor(host: string, sock: net.Socket, timeoutMs: number) {
    this.host = host;
    this.sock = sock;
    this.timeoutMs = timeoutMs;

    sock.on("data", (chunk: Buffer) => {
      this.pendingBuf =
        this.pendingBuf.length === 0 ? chunk : Buffer.concat([this.pendingBuf, chunk]);
      this.flushWaiter();
    });
    sock.on("error", (err) => this.fail(err));
    sock.on("close", () => this.fail(new Error(`EOF from ${this.host}`)));
  }

  static async connect(host: string, port = 9042, timeoutMs = 10_000): Promise<CqlConn> {
    const sock = await new Promise<net.Socket>((resolve, reject) => {
      const s = net.createConnection({ host, port });
      const timer = setTimeout(() => {
        s.destroy();
        reject(new Error(`connect timeout to ${host}:${port}`));
      }, timeoutMs);
      s.once("connect", () => {
        clearTimeout(timer);
        resolve(s);
      });
      s.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });

    const conn = new CqlConn(host, sock, timeoutMs);
    try {
      await conn.startup();
      return conn;
    } catch (err) {
      conn.close();
      throw err;
    }
  }

  close(): void {
    if (!this.closedErr) {
      this.closedErr = new Error(`connection to ${this.host} closed`);
    }
    this.sock.destroy();
  }

  private fail(err: Error): void {
    if (!this.closedErr) {
      this.closedErr = err;
    }
    if (this.readWaiter) {
      const w = this.readWaiter;
      this.readWaiter = null;
      clearTimeout(w.timer);
      w.reject(this.closedErr);
    }
  }

  private flushWaiter(): void {
    const w = this.readWaiter;
    if (!w || this.pendingBuf.length < w.need) {
      return;
    }
    this.readWaiter = null;
    clearTimeout(w.timer);
    const out = this.pendingBuf.subarray(0, w.need);
    this.pendingBuf = this.pendingBuf.subarray(w.need);
    w.resolve(out);
  }

  private recvExact(n: number): Promise<Buffer> {
    if (n === 0) return Promise.resolve(Buffer.alloc(0));
    if (this.pendingBuf.length >= n) {
      const out = this.pendingBuf.subarray(0, n);
      this.pendingBuf = this.pendingBuf.subarray(n);
      return Promise.resolve(out);
    }
    if (this.closedErr) {
      return Promise.reject(this.closedErr);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.readWaiter) {
          this.readWaiter = null;
          this.sock.destroy();
          reject(new Error(`read timeout from ${this.host}`));
        }
      }, this.timeoutMs);
      this.readWaiter = { need: n, resolve, reject, timer };
    });
  }

  private writeAll(buf: Buffer): Promise<void> {
    return new Promise((resolve, reject) => {
      if (this.closedErr) {
        reject(this.closedErr);
        return;
      }
      this.sock.write(buf, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  private async roundtrip(opcode: number, body: Buffer): Promise<[number, Buffer]> {
    const stream = this.stream;
    this.stream = (this.stream % 30000) + 1;
    const hdr = Buffer.alloc(9);
    hdr[0] = 0x04;
    hdr[1] = 0x00;
    hdr.writeInt16BE(stream, 2);
    hdr[4] = opcode;
    hdr.writeInt32BE(body.length, 5);

    await this.writeAll(Buffer.concat([hdr, body]));
    const rhdr = await this.recvExact(9);
    const ver = rhdr[0];
    const rop = rhdr[4];
    const rlen = rhdr.readInt32BE(5);
    assert.equal(ver, 0x84, `unexpected protocol response version 0x${ver.toString(16)}`);
    const rbody = await this.recvExact(rlen);
    if (rop === OP_ERROR) {
      const code = rbody.readInt32BE(0);
      const mlen = rbody.readUInt16BE(4);
      const msg = rbody.subarray(6, 6 + mlen).toString("utf8");
      throw new CqlError(code, msg);
    }
    return [rop, rbody];
  }

  private async startup(): Promise<void> {
    const key = Buffer.from("CQL_VERSION", "utf8");
    const val = Buffer.from("3.0.0", "utf8");
    const body = Buffer.alloc(2 + 2 + key.length + 2 + val.length);
    let off = 0;
    body.writeUInt16BE(1, off);
    off += 2;
    body.writeUInt16BE(key.length, off);
    off += 2;
    key.copy(body, off);
    off += key.length;
    body.writeUInt16BE(val.length, off);
    off += 2;
    val.copy(body, off);

    const [rop] = await this.roundtrip(OP_STARTUP, body);
    if (rop !== OP_READY) {
      throw new Error(`expected READY, got opcode 0x${rop.toString(16)}`);
    }
  }

  async query(cql: string, consistency = CL_QUORUM): Promise<Array<Array<Buffer | null>>> {
    const raw = Buffer.from(cql, "utf8");
    const body = Buffer.alloc(4 + raw.length + 3);
    body.writeInt32BE(raw.length, 0);
    raw.copy(body, 4);
    body.writeUInt16BE(consistency, 4 + raw.length);
    body[6 + raw.length] = 0;

    const [rop, rbody] = await this.roundtrip(OP_QUERY, body);
    if (rop !== OP_RESULT) {
      throw new Error(`expected RESULT, got opcode 0x${rop.toString(16)}`);
    }
    const kind = rbody.readInt32BE(0);
    if (kind !== 2) {
      return [];
    }
    return this.parseRows(rbody, 4);
  }

  private readShortStr(buf: Buffer, off: number): [string, number] {
    const n = buf.readUInt16BE(off);
    const start = off + 2;
    return [buf.subarray(start, start + n).toString("utf8"), start + n];
  }

  private skipType(buf: Buffer, startOff: number): number {
    let off = startOff;
    const tid = buf.readUInt16BE(off);
    off += 2;
    if (tid === 0x0000) {
      [, off] = this.readShortStr(buf, off);
    } else if (tid === 0x0020 || tid === 0x0022) {
      off = this.skipType(buf, off);
    } else if (tid === 0x0021) {
      off = this.skipType(buf, off);
      off = this.skipType(buf, off);
    } else if (tid === 0x0030) {
      [, off] = this.readShortStr(buf, off);
      [, off] = this.readShortStr(buf, off);
      const n = buf.readUInt16BE(off);
      off += 2;
      for (let i = 0; i < n; i += 1) {
        [, off] = this.readShortStr(buf, off);
        off = this.skipType(buf, off);
      }
    } else if (tid === 0x0031) {
      const n = buf.readUInt16BE(off);
      off += 2;
      for (let i = 0; i < n; i += 1) {
        off = this.skipType(buf, off);
      }
    }
    return off;
  }

  private parseRows(buf: Buffer, startOff: number): Array<Array<Buffer | null>> {
    let off = startOff;
    const flags = buf.readInt32BE(off);
    const colCount = buf.readInt32BE(off + 4);
    off += 8;
    if (flags & 0x0002) {
      const plen = buf.readInt32BE(off);
      off += 4 + Math.max(plen, 0);
    }
    if (!(flags & 0x0004)) {
      const globalSpec = Boolean(flags & 0x0001);
      if (globalSpec) {
        [, off] = this.readShortStr(buf, off);
        [, off] = this.readShortStr(buf, off);
      }
      for (let i = 0; i < colCount; i += 1) {
        if (!globalSpec) {
          [, off] = this.readShortStr(buf, off);
          [, off] = this.readShortStr(buf, off);
        }
        [, off] = this.readShortStr(buf, off);
        off = this.skipType(buf, off);
      }
    }
    const rowCount = buf.readInt32BE(off);
    off += 4;
    const rows: Array<Array<Buffer | null>> = [];
    for (let r = 0; r < rowCount; r += 1) {
      const row: Array<Buffer | null> = [];
      for (let c = 0; c < colCount; c += 1) {
        const vlen = buf.readInt32BE(off);
        off += 4;
        if (vlen < 0) {
          row.push(null);
        } else {
          row.push(buf.subarray(off, off + vlen));
          off += vlen;
        }
      }
      rows.push(row);
    }
    return rows;
  }
}

function decodeInt(cell: Buffer | null): number {
  assert.ok(cell !== null && cell.length === 4, `bad int cell: ${String(cell)}`);
  return cell.readInt32BE(0);
}

async function connectWithRetry(
  host: string,
  deadlineMs: number,
  timeoutMs = 15_000,
): Promise<CqlConn> {
  let lastErr: unknown;
  while (performance.now() < deadlineMs) {
    try {
      return await CqlConn.connect(host, 9042, timeoutMs);
    } catch (err) {
      lastErr = err;
      await sleep(500);
    }
  }
  throw new Error(`failed to connect to ${host}: ${String(lastErr)}`);
}

async function waitClusterReady(conns: CqlConn[], deadlineMs: number): Promise<void> {
  while (performance.now() < deadlineMs) {
    let ok = true;
    for (const c of conns) {
      try {
        const rows = await c.query("SELECT peer FROM system.peers_v2", CL_ONE);
        if (rows.length < 2) {
          ok = false;
          break;
        }
      } catch {
        ok = false;
        break;
      }
    }
    if (ok) return;
    await sleep(500);
  }
  throw new Error("timed out waiting for 3-node cluster membership");
}

async function accordReadAll(conn: CqlConn): Promise<Record<string, number>> {
  const cql = `
    BEGIN TRANSACTION
      LET a = (SELECT balance FROM bank.accounts WHERE id = 'alice');
      LET b = (SELECT balance FROM bank.accounts WHERE id = 'bob');
      LET c = (SELECT balance FROM bank.accounts WHERE id = 'carol');
      SELECT a.balance, b.balance, c.balance;
    COMMIT TRANSACTION
  `;
  const rows = await conn.query(cql, CL_QUORUM);
  assert.equal(rows.length, 1, `expected 1 row from Accord read, got ${rows.length}`);
  return {
    alice: decodeInt(rows[0][0]),
    bob: decodeInt(rows[0][1]),
    carol: decodeInt(rows[0][2]),
  };
}

async function accordIdempotentTransfer(
  conn: CqlConn,
  txId: string,
  src: string,
  dst: string,
  amount: number,
): Promise<void> {
  const cql = `
    BEGIN TRANSACTION
      LET seen = (SELECT applied FROM bank.txlog WHERE tx_id = '${txId}');
      LET s = (SELECT balance FROM bank.accounts WHERE id = '${src}');
      IF seen IS NULL AND s.balance >= ${amount} THEN
        INSERT INTO bank.txlog (tx_id, applied) VALUES ('${txId}', 1);
        UPDATE bank.accounts SET balance -= ${amount} WHERE id = '${src}';
        UPDATE bank.accounts SET balance += ${amount} WHERE id = '${dst}';
      END IF
    COMMIT TRANSACTION
  `;
  await conn.query(cql, CL_QUORUM);
}

function checkInvariant(label: string, balances: Record<string, number>, log = true): void {
  const total = Object.values(balances).reduce((a, b) => a + b, 0);
  if (log) {
    console.log(`${label}: balances=${JSON.stringify(balances)} total=${total}`);
  }
  for (const [acct, bal] of Object.entries(balances)) {
    if (bal < 0) {
      throw new assert.AssertionError({
        message: `OVERDRAFT on ${acct}: ${JSON.stringify(balances)}`,
      });
    }
  }
  if (total !== 3000) {
    throw new assert.AssertionError({
      message: `CONSERVATION VIOLATION: total=${total} balances=${JSON.stringify(balances)}`,
    });
  }
}

async function runWithRetry<T>(fn: () => Promise<T>, attempts = 10, delayMs = 500): Promise<T> {
  let lastErr: unknown;
  for (let i = 0; i < attempts; i += 1) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      await sleep(delayMs);
    }
  }
  throw new Error(`operation failed after ${attempts} attempts: ${String(lastErr)}`);
}

const deadlineMs = performance.now() + 240_000;
console.log("DRIVER_CONNECTING");
const conns: CqlConn[] = [];
for (const ip of NODES) {
  conns.push(await connectWithRetry(ip, deadlineMs));
}
await waitClusterReady(conns, deadlineMs);
await signal("cluster_3_nodes_joined");

const [c1, c2] = conns;
await c1.query(
  "CREATE KEYSPACE IF NOT EXISTS bank " +
    "WITH replication = {'class': 'SimpleStrategy', 'replication_factor': 3}",
  CL_QUORUM,
);
await c1.query(
  "CREATE TABLE IF NOT EXISTS bank.accounts (" +
    "  id text PRIMARY KEY," +
    "  balance int" +
    ") WITH transactional_mode = 'full'",
  CL_QUORUM,
);
await c1.query(
  "CREATE TABLE IF NOT EXISTS bank.txlog (" +
    "  tx_id text PRIMARY KEY," +
    "  applied int" +
    ") WITH transactional_mode = 'full'",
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

// Park at barrier so the host snapshots the warm 3-node Accord cluster cleanly.
await barrier("cluster_ready");

// Concurrent conflicting multi-partition Accord storm:
// 3 async workers targeting node1, node2, node3 simultaneously + 1 linearizable auditor.
let committedCount = 0;
let inFlightEmitted = false;
let midEmitted = false;
let auditCount = 0;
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
          const target = hosts[hostIdx % hosts.length];
          try {
            conn = await CqlConn.connect(target, 9042, 3500);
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
      if (!ok) {
        throw new Error(`worker ${wid} tx ${txId} failed: ${String(lastErr)}`);
      }
      committedCount += 1;
      const cur = committedCount;
      if (cur >= 3 && !inFlightEmitted) {
        inFlightEmitted = true;
        await signal("storm_in_flight", String(cur));
      }
      if (cur >= 15 && !midEmitted) {
        midEmitted = true;
        await signal("storm_mid", String(cur));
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
    const host = NODES[idx % 3];
    idx += 1;
    let conn: CqlConn | null = null;
    try {
      conn = await CqlConn.connect(host, 9042, 3000);
      const bal = await accordReadAll(conn);
      checkInvariant("AUDIT", bal, false);
      auditCount += 1;
    } catch (err) {
      if (err instanceof assert.AssertionError) {
        errors.push(err);
        return;
      }
      // Expected when probing a partitioned or crashed coordinator.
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

if (errors.length > 0) {
  throw errors[0];
}

console.log(`STORM_DONE committed=${committedCount} audits=${auditCount}`);

// Give any healed node a short catch-up window, then verify linearizable
// convergence across every reachable node.
await sleep(2000);
const observed: Record<string, Record<string, number>> = {};
let ledgerCount: number | null = null;
for (const ip of NODES) {
  let conn: CqlConn | null = null;
  try {
    conn = await CqlConn.connect(ip, 9042, 4000);
    const activeConn = conn;
    const bal = await runWithRetry(() => accordReadAll(activeConn), 6, 400);
    checkInvariant(`FINAL_${ip}`, bal);
    observed[ip] = bal;
    if (ledgerCount === null) {
      const rows = await activeConn.query("SELECT tx_id FROM bank.txlog", CL_QUORUM);
      ledgerCount = rows.length;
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
for (const [ip, bal] of entries) {
  assert.deepEqual(bal, firstBal, `DIVERGENCE on ${ip}`);
}
assert.equal(
  ledgerCount,
  TXS_PER_WORKER * 3,
  `expected ${TXS_PER_WORKER * 3} applied txns in txlog, got ${ledgerCount}`,
);

await signal("convergence", {
  nodes: entries.length,
  applied: ledgerCount,
  audits: auditCount,
  balances: firstBal,
});
await signal("accord_all_ok");
