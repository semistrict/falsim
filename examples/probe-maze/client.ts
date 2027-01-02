/**
 * Client for `examples/probe-maze/index.ts`.
 *
 * Each round it asks both replicas at once and notes which answered first. The
 * planted bug: if replica 2 wins `DEPTH` rounds in a row, the client exits 1.
 * Each streak level reached is marked with `probe("streak-N")` so guided
 * exploration forks right after the deepest streak reached so far.
 */

import dgram from "node:dgram";
import { Probe } from "falsim/guest";

const ROUNDS = 40;
const DEPTH = process.argv[2] ? Number.parseInt(process.argv[2], 10) : 12;
const roundProbe = new Probe("round");
const streakProbes = Array.from({ length: ROUNDS }, (_, i) => new Probe(`streak-${i + 1}`));
const REPLICAS: ReadonlyArray<readonly [string, number]> = [
  ["10.0.0.1", 9000],
  ["10.0.0.2", 9000],
];

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

const sock = dgram.createSocket("udp4");
const queue: Array<{ data: Buffer; address: string }> = [];
const waiters: Array<(pkt: { data: Buffer; address: string }) => void> = [];

sock.on("message", (data, rinfo) => {
  const pkt = { data, address: rinfo.address };
  const w = waiters.shift();
  if (w) w(pkt);
  else queue.push(pkt);
});

function recvWithTimeout(timeoutMs: number): Promise<{ data: Buffer; address: string }> {
  const queued = queue.shift();
  if (queued) return Promise.resolve(queued);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const idx = waiters.indexOf(onPacket);
      if (idx >= 0) waiters.splice(idx, 1);
      reject(new Error("udp recv timeout"));
    }, timeoutMs);
    const onPacket = (pkt: { data: Buffer; address: string }) => {
      clearTimeout(timer);
      resolve(pkt);
    };
    waiters.push(onPacket);
  });
}

function sendUdp(msg: Buffer, host: string, port: number): Promise<void> {
  return new Promise((resolve, reject) => {
    sock.send(msg, port, host, (err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

await new Promise<void>((resolve) => sock.bind(0, "0.0.0.0", () => resolve()));

let exitCode = 0;
try {
  let streak = 0;
  for (let rnd = 0; rnd < ROUNDS; rnd += 1) {
    const tag = `round-${rnd}`;
    const msg = Buffer.from(tag, "utf8");
    for (const [host, port] of REPLICAS) {
      await sendUdp(msg, host, port);
    }
    let first: string | null = null;
    for (let i = 0; i < REPLICAS.length; i += 1) {
      const pkt = await recvWithTimeout(1000);
      if (pkt.data.toString("utf8").startsWith(tag) && first === null) {
        first = pkt.address;
      }
    }
    roundProbe.hit();
    if (first === REPLICAS[1][0]) {
      streak += 1;
      streakProbes[streak - 1]?.hit();
    } else {
      streak = 0;
    }
    if (streak >= DEPTH) {
      console.log(`BUG: replica 2 won ${DEPTH} rounds in a row at round ${rnd}`);
      exitCode = 1;
      break;
    }
    await sleep(5);
  }
  if (exitCode === 0) {
    console.log("ok");
  }
} finally {
  sock.close();
}
process.exitCode = exitCode;
