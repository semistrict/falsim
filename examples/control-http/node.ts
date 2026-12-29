/**
 * In-guest workload using `falsim/guest` (`meta`, `signal`, `barrier`).
 * Runs inside each `node:22-alpine` VM in `control-http/compose.yaml`.
 */

import { barrier, meta, signal } from "falsim/guest";

const info = await meta();
const name = info.node;
const ip = info.ip;
console.log(`META node=${name} ip=${ip} peers=${info.nodes.length}`);

// 1. One-way signal with structured JSON payload.
await signal("ready", { node: name, ip });

// 2. Synchronous barrier: blocks until host calls `sim.release("dispatch", {...})`.
const task = (await barrier("dispatch", { node: name })) as { cmd: string; ops: number };
console.log(`DISPATCHED node=${name} task=${JSON.stringify(task)}`);

// 3. Signal completion with the command we executed.
await signal("done", { node: name, cmd: task.cmd, ops: task.ops });
