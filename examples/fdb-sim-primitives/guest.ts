import assert from "node:assert/strict";
import dgram from "node:dgram";
import { on, once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { Buggify, Probe, meta, sim } from "falsim/guest";

const bootOk = new Probe("boot-ok");
const udpRecv = new Probe("udp-recv");
const sentClogged = new Probe("sent-clogged");
const buggifySites = Array.from({ length: 24 }, (_, i) => new Buggify(`site-${i}`, 1));

const info = await meta();
const socket = dgram.createSocket("udp4");
const deadline = AbortSignal.timeout(20_000);
bootOk.hit();

async function echo() {
  assert.equal(info.zone, "az-b");
  const packets = on(socket, "message", { signal: deadline });
  socket.bind(9000);
  for await (const [data, peer] of packets) {
    const msg = data.toString();
    if (msg === "done") return;
    if (msg !== "ready") udpRecv.hit();
    socket.send(data, peer.port, peer.address);
  }
}

async function receiver() {
  const { nodes } = await sim.status();
  assert.ok(Array.isArray(nodes));
  const peer = (nodes as { name: string; paused: boolean; step: number }[]).find(
    (n) => n.name === "n2",
  );
  assert.ok(peer);
  return peer;
}

async function testFaults() {
  assert.equal(info.zone, "az-a");
  assert.equal(info.rack, "r1");
  assert.equal(info.dc, "us-east");
  assert.equal(info.buggify, true);
  const { nodes } = await sim.status();
  assert.ok(Array.isArray(nodes));
  assert.deepEqual(
    nodes.map(({ name, zone, dc }) => [name, zone, dc]),
    [
      ["n1", "az-a", "us-east"],
      ["n2", "az-b", "us-east"],
    ],
  );
  const active = buggifySites.filter((site) => site.fire());
  assert.ok(active.length > 0 && active.length < buggifySites.length);
  assert.equal((await sim.setBuggify(false)).buggify_enabled, false);
  assert.equal(active[0].fire(), false);
  const { n1: coverage } = (await sim.coverage("n1")).nodes as Record<
    string,
    Record<string, unknown>
  >;
  assert.deepEqual(coverage.probes, { "boot-ok": 1 });
  assert.equal(Object.keys(coverage.buggify_sites as object).length, 24);
  assert.equal((coverage.buggify as { enabled: boolean }).enabled, false);

  const replies: string[] = [];
  socket.on("message", (data) => replies.push(data.toString()));
  const send = (msg: string) =>
    new Promise<void>((resolve, reject) => {
      socket.send(msg, 9000, "10.0.0.2", (err) => (err ? reject(err) : resolve()));
    });
  // UDP has no connection handshake. Retry the greeting until the peer answers.
  while (!replies.length) {
    deadline.throwIfAborted();
    await send("ready");
    await sleep(50);
  }
  assert.deepEqual(replies, ["ready"]);
  assert.equal((await sim.probes()).probes["boot-ok"], 2);

  await sim.network.clogLink("n1", "n2", 5000);
  await send("msg-1");
  await send("msg-2");
  sentClogged.hit();
  await sleep(200);
  assert.deepEqual(replies, ["ready"]);
  const stats = (await sim.status()).stats as { dropped_frames: number; clogs: number };
  assert.equal(stats.dropped_frames, 0);
  assert.ok(stats.clogs >= 1);
  await sim.network.unclogLink("n1", "n2");
  while (replies.length < 3) await once(socket, "message", { signal: deadline });
  assert.deepEqual(replies, ["ready", "msg-1", "msg-2"]);

  await sim.pause("n2");
  const paused = await receiver();
  assert.ok(paused.paused);
  await send("while-paused");
  await sleep(200);
  assert.equal((await receiver()).step, paused.step);
  assert.equal(replies.length, 3);
  await sim.resume("n2");
  if (replies.length === 3) await once(socket, "message", { signal: deadline });
  assert.equal(replies[3], "while-paused");

  const before = performance.now();
  await sim.stepClock("n1", 5000);
  await sim.setClockDrift("n1", Number(process.env.DRIFT_PPM ?? 50_000));
  assert.ok(performance.now() - before >= 4900);
  await sim.setNemesis(false);
  assert.equal((await sim.status()).nemesis_enabled, false);
  assert.equal((await sim.network.partitionZone("az-a")).blocked_links, 2);
  assert.equal(((await sim.status()).active_partitions as unknown[]).length, 2);
  await sim.network.heal();
  await send("done");
  assert.deepEqual((await sim.status()).active_partitions, []);
}

try {
  if (info.node === "n1") await testFaults();
  else await echo();
} finally {
  socket.close();
}
