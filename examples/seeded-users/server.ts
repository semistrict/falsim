/**
 * Minimal in-VM user/account API server for `examples/seeded-users/index.test.ts`.
 * Runs inside the `api` VM and stores registered users + balances in memory
 * (captured automatically inside every Falsim VM snapshot).
 */

import http from "node:http";
import { signal } from "falsim/guest";

interface UserRecord {
  id: string;
  role: string;
  balance: number;
  token: string;
}

const users = new Map<string, UserRecord>();

function readJson(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? (JSON.parse(raw) as Record<string, unknown>) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  const payload = Buffer.from(JSON.stringify(body), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(payload.length),
  });
  res.end(payload);
}

const server = http.createServer(async (req, res) => {
  const url = req.url ?? "/";
  const method = req.method ?? "GET";

  try {
    if (method === "GET" && url === "/users") {
      sendJson(res, 200, { users: Array.from(users.values()) });
      return;
    }

    if (method === "POST" && url === "/users") {
      const body = await readJson(req);
      const id = String(body.id ?? "");
      if (!id) {
        sendJson(res, 400, { error: "missing id" });
        return;
      }
      const record: UserRecord = {
        id,
        role: String(body.role ?? "member"),
        balance: Number(body.balance ?? 100),
        token: `tok_${id}_v1`,
      };
      users.set(id, record);
      sendJson(res, 201, record);
      return;
    }

    if (method === "POST" && url === "/transfer") {
      const body = await readJson(req);
      const from = users.get(String(body.from ?? ""));
      const to = users.get(String(body.to ?? ""));
      const amount = Number(body.amount ?? 0);
      if (!from || !to) {
        sendJson(res, 404, { error: "unknown user" });
        return;
      }
      if (amount < 0 || from.balance < amount) {
        sendJson(res, 400, { error: "insufficient funds" });
        return;
      }
      if (from.id !== to.id) {
        from.balance -= amount;
        to.balance += amount;
      }
      sendJson(res, 200, { from, to });
      return;
    }

    if (url.startsWith("/users/")) {
      const id = decodeURIComponent(url.slice("/users/".length));
      if (method === "GET") {
        const u = users.get(id);
        if (!u) sendJson(res, 404, { error: "not found" });
        else sendJson(res, 200, u);
        return;
      }
      if (method === "PATCH") {
        const u = users.get(id);
        if (!u) {
          sendJson(res, 404, { error: "not found" });
          return;
        }
        const body = await readJson(req);
        if (typeof body.role === "string") u.role = body.role;
        if (typeof body.balance === "number") u.balance = body.balance;
        sendJson(res, 200, u);
        return;
      }
      if (method === "DELETE") {
        const existed = users.delete(id);
        sendJson(res, existed ? 200 : 404, { deleted: existed });
        return;
      }
    }

    sendJson(res, 404, { error: "not found" });
  } catch (err) {
    sendJson(res, 500, { error: String(err) });
  }
});

await new Promise<void>((resolve) => server.listen(3000, "0.0.0.0", resolve));
await signal("api_ready");
