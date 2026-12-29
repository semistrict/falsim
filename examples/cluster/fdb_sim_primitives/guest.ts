/**
 * In-guest workload for `examples/cluster/fdb_sim_primitives.ts`.
 *
 * Exercises fault-domain metadata (`meta`), clogged UDP burst delivery, vCPU
 * pause/resume and dynamic monotonic clock stepping via `http://falsim`, and
 * two-stage `BUGGIFY` (`buggify`) and `CODE_PROBE` (`probe`) via `/dev/falsim-cov`.
 */

import dgram from "node:dgram";
import { performance } from "node:perf_hooks";
import { barrier, buggify, meta, probe, signal } from "falsim/guest";

function sendUdp(sock: dgram.Socket, msg: string, port: number, host: string): Promise<void> {
  return new Promise((resolve, reject) => {
    sock.send(Buffer.from(msg, "utf8"), port, host, (err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

async function runN1(): Promise<void> {
  const m = await meta();
  probe("boot-ok");
  const sites: Record<string, boolean> = {};
  for (let i = 0; i < 24; i += 1) {
    sites[`site-${i}`] = buggify(`site-${i}`, 1.0);
  }
  await signal("n1-meta", { meta: m, sites });

  // Wait for host to disable buggify and send back one activated site to re-check.
  const checkSite = String(await barrier("check-buggify-off"));
  const afterOff = buggify(checkSite, 1.0);
  await signal("buggify-after-off", { site: checkSite, fire: afterOff });

  const sock = dgram.createSocket("udp4");
  try {
    // Send two UDP datagrams while link n1 -> n2 is clogged.
    await barrier("send-clogged");
    await sendUdp(sock, "msg-1", 9000, "10.0.0.2");
    await sendUdp(sock, "msg-2", 9000, "10.0.0.2");
    probe("sent-clogged");
    await signal("sent-clogged-ok");

    // Send one UDP datagram while n2's vCPU is paused.
    await barrier("send-while-paused");
    await sendUdp(sock, "while-paused", 9000, "10.0.0.2");
    await signal("sent-paused-ok");

    // Observe dynamic forward clock step + drift across barrier.
    const t0 = performance.now();
    await barrier("clock-step");
    const t1 = performance.now();
    await signal("clock-result", { dt_ms: t1 - t0 });
    await barrier("done");
  } finally {
    sock.close();
  }
}

async function runN2(): Promise<void> {
  const m = await meta();
  probe("boot-ok");
  await signal("n2-meta", { meta: m });

  const sock = dgram.createSocket("udp4");
  const queue: Buffer[] = [];
  const waiters: Array<(buf: Buffer) => void> = [];

  sock.on("message", (msg) => {
    const w = waiters.shift();
    if (w) w(msg);
    else queue.push(msg);
  });

  const nextPacket = (): Promise<Buffer> => {
    const queued = queue.shift();
    if (queued) return Promise.resolve(queued);
    return new Promise((resolve) => waiters.push(resolve));
  };

  await new Promise<void>((resolve, reject) => {
    sock.once("error", reject);
    sock.bind(9000, "0.0.0.0", () => {
      sock.off("error", reject);
      resolve();
    });
  });

  try {
    await signal("udp-listening");
    for (let i = 0; i < 3; i += 1) {
      const data = await nextPacket();
      const msg = data.toString("utf8");
      probe("udp-recv");
      await signal("udp-recv", { msg, mono_ms: performance.now() });
    }
    await barrier("done");
  } finally {
    sock.close();
  }
}

const info = await meta();
if (info.node === "n1") {
  await runN1();
} else {
  await runN2();
}
