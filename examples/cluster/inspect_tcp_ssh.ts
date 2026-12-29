/**
 * Zero-port network-protocol inspection on a read-only historical fork over
 * gRPC `Tunnel` bidirectional streams (HTTP + interactive TCP/SSH mock).
 *
 * Run with:
 *   npx falsim run examples/cluster/inspect_tcp_ssh.ts
 */

import assert from "node:assert/strict";
import { defineWorkload, inspect } from "falsim";
import { compose, type ServiceName } from "./inspect_tcp_ssh/compose.falsim.ts";

export default defineWorkload({
  compose,
  keyframes: true,

  async run({ sim, nodes }) {
    // 1. Record a cluster with HTTP (:8080) and interactive TCP/SSH-like (:2222).
    const sig = await nodes.svc.waitSignal("ready", { timeout: "15s" });
    assert.ok(sig);
    const readyMs = Math.trunc(sig.ms) + 50;
    await sim.advance("200ms");
    await sim.release("shutdown", "bye");
    await nodes.svc.waitExit({ timeout: "5s" });
    const run = await sim.finish({ verdict: "passed" });
    const clusterId = String(run.id);

    // 2. Open a read-only in-memory fork at `readyMs` with zero local TCP ports.
    await using session = await inspect<ServiceName>(clusterId, { atMs: readyMs });
    assert.deepEqual(session.forwards, []);

    // 2a. Multi-segment (>8 KiB) HTTP JSON request directly over gRPC Tunnel.
    let httpData: { service: string; path: string; payload: string };
    {
      await using httpConn = await session.connect("svc", 8080);
      await httpConn.send(
        "GET /inspect?from=grpc-stream HTTP/1.1\r\n" +
          "Host: svc\r\n" +
          "Connection: close\r\n\r\n",
      );
      const rawHttp = await httpConn.read();
      const sep = rawHttp.indexOf("\r\n\r\n");
      assert.ok(sep >= 0, "expected HTTP header/body separator");
      httpData = JSON.parse(rawHttp.subarray(sep + 4).toString("utf8")) as typeof httpData;
      assert.equal(httpData.service, "guest-http");
      assert.equal(httpData.path, "/inspect?from=grpc-stream");
      assert.equal(httpData.payload.length, 8192);
    }

    // 2b. Full-duplex interactive TCP / SSH-style session directly over gRPC Tunnel.
    await using tcpConn = await session.connect("svc", 2222);
    const banner = (await tcpConn.readLine()).toString("utf8").trim();
    assert.equal(banner, "SSH-2.0-RewindMock_1.0");

    await tcpConn.send("uname -a\n");
    const reply1 = (await tcpConn.readLine()).toString("utf8").trim();
    assert.equal(reply1, "EXEC_OK:uname -a");

    await tcpConn.send("quit\n");
    const reply2 = (await tcpConn.readLine()).toString("utf8").trim();
    assert.equal(reply2, "BYE");

    console.log(
      JSON.stringify(
        {
          cluster_id: clusterId,
          fork_at_ms: readyMs,
          local_tcp_ports_bound: 0,
          http_bytes: httpData.payload.length,
          ssh_banner: banner,
          ssh_replies: [reply1, reply2],
        },
        null,
        2,
      ),
    );
  },
});
