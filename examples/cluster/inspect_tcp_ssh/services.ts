/**
 * Guest TCP services (HTTP :8080 + interactive line protocol :2222) used by
 * `examples/cluster/inspect_tcp_ssh.ts`.
 */

import http from "node:http";
import net from "node:net";
import { barrier, signal } from "falsim/guest";

const httpServer = http.createServer((req, res) => {
  const body = Buffer.from(
    JSON.stringify({
      service: "guest-http",
      path: req.url ?? "/",
      payload: "X".repeat(8192),
    }),
    "utf8",
  );
  res.writeHead(200, {
    "Content-Type": "application/json",
    "Content-Length": String(body.length),
  });
  res.end(body);
});

const sshServer = net.createServer((socket) => {
  socket.write("SSH-2.0-RewindMock_1.0\r\n");
  let buf = "";
  socket.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    let nl = buf.indexOf("\n");
    while (nl !== -1) {
      const cmd = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (cmd === "quit") {
        socket.end("BYE\n");
        return;
      }
      socket.write(`EXEC_OK:${cmd}\n`);
      nl = buf.indexOf("\n");
    }
  });
});

await Promise.all([
  new Promise<void>((resolve) => httpServer.listen(8080, "0.0.0.0", resolve)),
  new Promise<void>((resolve) => sshServer.listen(2222, "0.0.0.0", resolve)),
]);

// Signal host that both services are listening, then park on a barrier.
await signal("ready");
await barrier("shutdown");

httpServer.close();
sshServer.close();
