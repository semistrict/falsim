// Standalone HTTP server worker used by guest.test.ts to test synchronous
// first-hit batch registration (`execFileSync(node, registerSync.js)`) without
// blocking the test's own event loop.

import http from "node:http";
import { parentPort } from "node:worker_threads";

const table = [];
const requests = [];

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const raw = Buffer.concat(chunks).toString("utf8");
    const parsed = raw ? JSON.parse(raw) : null;
    requests.push({ method: req.method, url: req.url, body: parsed });

    if (req.url === "/symbols") {
      const names = parsed?.symbols ?? [];
      const ids = names.map((name) => {
        const idx = table.indexOf(name);
        if (idx >= 0) return idx;
        table.push(name);
        return table.length - 1;
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, ids }));
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });
});

server.listen(0, "127.0.0.1", () => {
  const addr = server.address();
  parentPort?.postMessage({ type: "ready", port: addr.port }, []);
});

parentPort?.on("message", (msg) => {
  if (msg === "stop") {
    server.close(() => {
      parentPort?.postMessage({ type: "stopped", requests, table }, []);
    });
  }
});
