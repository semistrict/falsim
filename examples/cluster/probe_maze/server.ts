/**
 * Replica for `examples/cluster/probe_maze.ts`: answers each UDP request after
 * a delay drawn from the guest kernel's RNG (reseeded on every branch), so
 * which of the two replicas answers first is a fresh race in every branch.
 */

import crypto from "node:crypto";
import dgram from "node:dgram";
import os from "node:os";

const PORT = 9000;
const name = os.hostname();
const sock = dgram.createSocket("udp4");

sock.on("message", (data, rinfo) => {
  const delayMs = crypto.randomBytes(1)[0] % 4;
  setTimeout(() => {
    const reply = Buffer.from(`${data.toString("utf8")} ${name}`, "utf8");
    sock.send(reply, rinfo.port, rinfo.address);
  }, delayMs);
});

sock.bind(PORT, "0.0.0.0");
