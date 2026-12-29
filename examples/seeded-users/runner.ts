/**
 * In-VM HTTP client driver for `examples/seeded-users/index.test.ts`.
 * Loops on `http://falsim/barrier/cmd`, executing HTTP requests against the
 * `api` VM (`http://10.0.0.1:3000`) and returning the result via `signal("res")`.
 */

import { barrier, signal } from "falsim/guest";

interface ApiCommand {
  op: "request" | "exit";
  method?: string;
  path?: string;
  body?: unknown;
}

const API_BASE = "http://10.0.0.1:3000";

await signal("runner_ready");

while (true) {
  const cmd = (await barrier("cmd")) as ApiCommand;
  if (cmd.op === "exit") {
    break;
  }
  const resp = await fetch(`${API_BASE}${cmd.path ?? "/"}`, {
    method: cmd.method ?? "GET",
    headers: cmd.body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: cmd.body !== undefined ? JSON.stringify(cmd.body) : undefined,
  });
  const data = await resp.json();
  await signal("res", { status: resp.status, data });
}
