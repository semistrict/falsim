import asyncio
import unittest
from unittest import mock

from falsim import guest


class GuestTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_control_uses_one_http_connection_without_retry(self) -> None:
        with (
            mock.patch("socket.socket", side_effect=AssertionError("unexpected transport probe")),
            mock.patch.object(
                asyncio, "open_connection", side_effect=ConnectionRefusedError
            ) as connect,
        ):
            with self.assertRaises(ConnectionRefusedError):
                await guest.sim.network.heal()
            connect.assert_awaited_once_with("falsim", 80)

    async def test_guided_audits(self) -> None:
        value = {"evidence": "read", "value": None}
        callback = mock.AsyncMock(return_value=value)
        with mock.patch.object(guest.sim, "call", return_value={"results": [value]}) as call:
            self.assertEqual(await guest.sim.audit("live", callback), value)
            call.assert_awaited_once_with(
                "audit",
                {"observation": "live", "variants": [{"name": "live", "operations": [], "timeout_ms": 5000}]},
                timeout=None,
            )
            callback.assert_not_awaited()
            call.return_value = {"results": []}
            with self.assertRaisesRegex(guest.ClusterError, "incomplete"):
                await guest.sim.audit("live", callback)
            call.side_effect = [{"index": 0, "operations": [3]}, {"unexpected": True}]
            with self.assertRaisesRegex(guest.ClusterError, "resumed"):
                await guest.sim.audit_map("live", [{"name": "now", "operations": [1, 3]}], callback)
            callback.assert_awaited_once_with("now", [3])
            call.assert_awaited_with("audit-return", value, timeout=None)

            messages = set()
            for detail in ("lost value", "missing fixture"):
                call.side_effect = [{"index": 0, "operations": []}, {}]
                callback.side_effect = ValueError("x" * 500 + detail)
                with self.assertRaisesRegex(guest.ClusterError, "resumed"):
                    await guest.sim.audit("live", callback)
                message = call.await_args.args[1]["error"]
                self.assertLessEqual(len(message), 256)
                self.assertRegex(message, r"\[sha256:[0-9a-f]{64}\]$")
                messages.add(message)
            self.assertEqual(len(messages), 2)

    async def test_response_controls(self) -> None:
        fields = {"attempt": 1, "cell": "A", "committed": True}
        with mock.patch.object(guest.sim, "call", return_value={"id": 3}) as call:
            arm = await guest.sim.arm_response("head", "held", fields)
            call.assert_awaited_once_with(
                "intervention", {"action": "arm", "node": "head", "site": "held", "filter": fields}
            )
            call.return_value = {"hit": None, "decision": None}
            self.assertIsNone((await guest.sim.poll_response(arm))["hit"])
            await guest.sim.resolve_response(arm, "suppress")
            call.assert_awaited_with("intervention", {"action": "resolve", "id": 3, "decision": "suppress"})
            call.return_value = {"decision": "suppress"}
            self.assertFalse(await guest.sim.response_point("held", fields))
            call.assert_awaited_with(
                "intervention", {"action": "point", "site": "held", "context": fields}, timeout=None
            )
            call.return_value = {"decision": {"delay_ms": 1}}
            with mock.patch("asyncio.sleep") as sleep:
                self.assertTrue(await guest.sim.response_point("held", fields))
                sleep.assert_awaited_once_with(0.001)
            call.return_value = {"decision": "unexpected"}
            with self.assertRaises(guest.ClusterError):
                await guest.sim.response_point("held", fields)

    async def test_explore_alternatives(self) -> None:
        choices = [{"move": 1}, {"move": 2}]
        with mock.patch.object(guest.sim, "call", return_value={"index": 1}) as call:
            self.assertIs(await guest.sim.explore_alternatives(choices), choices[1])
            call.assert_awaited_once_with("explore-alternatives", {"choices": choices})
            for invalid in [-1, 2, True, None]:
                call.return_value = {"index": invalid}
                with self.assertRaises(guest.ClusterError):
                    await guest.sim.explore_alternatives(choices)
            with self.assertRaises(ValueError):
                await guest.sim.explore_alternatives([])

    async def test_unsupported_scheme_never_connects(self) -> None:
        with mock.patch.object(asyncio, "open_connection") as connect:
            with self.assertRaisesRegex(guest.ClusterError, "http://falsim"):
                await guest.meta(base_url="vsock://2:80")
            connect.assert_not_called()

    async def test_cancelling_response_closes_stream(self) -> None:
        reader = asyncio.StreamReader()
        writer = mock.Mock(spec=asyncio.StreamWriter)
        with mock.patch.object(
            asyncio, "open_connection", return_value=(reader, writer)
        ):
            task = asyncio.create_task(guest.sim.call("status", timeout=None))
            await asyncio.sleep(0)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        writer.close.assert_called_once()
        writer.wait_closed.assert_awaited_once()

    async def test_unified_marks_and_disk_file_control_methods(self) -> None:
        self.assertTrue(guest.always(True, "unified-mark"))
        self.assertEqual(guest.PASS, "pass")
        self.assertEqual(guest.FAIL, "fail")
        self.assertEqual(guest.SKIP, "skip")

        calls = []

        async def fake_call(op, payload=None, *, timeout=30.0):
            calls.append((op, payload))
            return {"ok": True}

        sim = guest.GuestSimClient("http://falsim")
        with mock.patch.object(sim, "call", side_effect=fake_call):
            await sim.node("db").stall_disk(duration_ms=50)
            await sim.node("db").unstall_disk()
            await sim.node("db").set_disk_error(250_000, duration_ms=100)
            await sim.node("db").files("/etc", pid=1)

        with mock.patch.object(
            guest,
            "_http_request",
            return_value=(200, {"content-type": "application/octet-stream"}, b"raw\x00bytes"),
        ) as http_mock:
            data = await sim.node("db").cat("/etc/hostname")
            self.assertEqual(data, b"raw\x00bytes")
            http_mock.assert_awaited_once()

        self.assertEqual(
            calls,
            [
                ("stall-disk", {"node": "db", "duration_ms": 50}),
                ("unstall-disk", {"node": "db"}),
                (
                    "set-disk-error",
                    {"node": "db", "io_error_ppm": 250_000, "duration_ms": 100},
                ),
                ("files", {"node": "db", "path": "/etc", "pid": 1}),
            ],
        )

    async def test_event_feed_and_temporal_property_reports(self) -> None:
        calls = []

        async def fake_call(op, payload=None, *, timeout=30.0):
            calls.append((op, payload, timeout))
            return {"ok": True}

        sim = guest.GuestSimClient("http://falsim")
        with mock.patch.object(sim, "call", side_effect=fake_call):
            await sim.feed()
            await sim.feed(since_seq=4, wait_until_ns=90_000_000_000, max_events=2)
            await sim.observe("commit", None)
            await sim.observe("commit", 7, node="db", id="c1")
            await sim.ltl({"action": "register", "properties": [{"id": "p"}]})

        self.assertEqual(
            calls,
            [
                ("feed", {"since_seq": 0}, 30.0),
                (
                    "feed",
                    {"since_seq": 4, "wait_until_ns": 90_000_000_000, "max_events": 2},
                    None,
                ),
                ("observe", {"key": "commit", "value": None}, 30.0),
                ("observe", {"key": "commit", "value": 7, "node": "db", "id": "c1"}, 30.0),
                ("ltl", {"action": "register", "properties": [{"id": "p"}]}, 30.0),
            ],
        )

    async def test_http_request_rejects_truncated_content_length(self) -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: 10\r\n\r\nshort"
        )
        reader.feed_eof()
        writer = mock.Mock(spec=asyncio.StreamWriter)
        writer.drain = mock.AsyncMock()
        writer.wait_closed = mock.AsyncMock()
        with mock.patch.object(
            asyncio, "open_connection", return_value=(reader, writer)
        ):
            with self.assertRaisesRegex(guest.ClusterError, "expected 10 bytes, got 5"):
                await guest.sim.node("db").cat("/data/wal.log")

    def test_mark_fork_child_clears_dedup_set(self) -> None:
        guest._mark_sent.add("always pass parent-only")
        guest._mark_before_fork()
        try:
            guest._mark_after_child()
            self.assertEqual(len(guest._mark_sent), 0)
        finally:
            guest._mark_sent.clear()

    async def test_chunked_trailers_and_pid_validation(self) -> None:
        self.assertEqual(
            guest._decode_chunked_body(
                b"5\r\nhello\r\n0\r\nX-Trailer: ok\r\n\r\n", "test"
            ),
            b"hello",
        )
        with self.assertRaises(guest.ClusterError):
            guest._decode_chunked_body(b"0oops\r\n\r\n", "test")
        with self.assertRaises(guest.ClusterError):
            guest._decode_chunked_body(b"+5\r\nhello\r\n0\r\n\r\n", "test")
        bad_pids: tuple[object, ...] = (0, -1, 1.9, True, False, 2**31)
        for bad_pid in bad_pids:
            with self.assertRaises(ValueError):
                await guest.sim.node("db").cat("/etc/hosts", pid=bad_pid)  # type: ignore[arg-type] -- intentionally passing invalid runtime PID types
            with self.assertRaises(ValueError):
                await guest.sim.node("db").files("/etc", pid=bad_pid)  # type: ignore[arg-type] -- intentionally passing invalid runtime PID types

    async def test_http_request_reuses_keep_alive_connection(self) -> None:
        accepted = 0
        handled = 0

        async def handle(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            nonlocal accepted, handled
            accepted += 1
            try:
                while True:
                    try:
                        await reader.readuntil(b"\r\n\r\n")
                    except asyncio.IncompleteReadError:
                        break
                    handled += 1
                    body = f'{{"seq":{handled}}}'.encode()
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + body
                    )
                    await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        base_url = f"http://127.0.0.1:{port}"
        try:
            for expected in (1, 2, 3):
                self.assertEqual(
                    await guest.meta(base_url=base_url), {"seq": expected}
                )
            self.assertEqual(accepted, 1)
            self.assertEqual(handled, 3)
        finally:
            entry = guest._HTTP_POOL.pop(
                ("127.0.0.1", port, guest.os.getpid(), id(asyncio.get_running_loop())),
                None,
            )
            if entry is not None:
                for _r, w in entry[1]:
                    w.close()
            server.close()
            await server.wait_closed()

    async def test_chunked_keep_alive_returns_without_waiting_for_eof(self) -> None:
        accepted = 0
        handled = 0

        async def handle(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            nonlocal accepted, handled
            accepted += 1
            try:
                while True:
                    try:
                        await reader.readuntil(b"\r\n\r\n")
                    except asyncio.IncompleteReadError:
                        break
                    handled += 1
                    body = f'{{"seq":{handled}}}'.encode()
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        b"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                        + f"{len(body):x}\r\n".encode()
                        + body
                        + b"\r\n0\r\n\r\n"
                    )
                    await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        base_url = f"http://127.0.0.1:{port}"
        try:
            for expected in (1, 2):
                self.assertEqual(
                    await guest.meta(base_url=base_url, timeout=2.0), {"seq": expected}
                )
            self.assertEqual(accepted, 1)
            self.assertEqual(handled, 2)
        finally:
            entry = guest._HTTP_POOL.pop(
                ("127.0.0.1", port, guest.os.getpid(), id(asyncio.get_running_loop())),
                None,
            )
            if entry is not None:
                for _r, w in entry[1]:
                    w.close()
            server.close()
            await server.wait_closed()

    async def test_os_fork_does_not_hang_parent_pooled_connection(self) -> None:
        if not hasattr(guest.os, "fork"):
            self.skipTest("requires os.fork")
        handled = 0

        async def handle(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            nonlocal handled
            try:
                while True:
                    try:
                        await reader.readuntil(b"\r\n\r\n")
                    except asyncio.IncompleteReadError:
                        break
                    handled += 1
                    body = f'{{"seq":{handled}}}'.encode()
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode()
                        + body
                    )
                    await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        base_url = f"http://127.0.0.1:{port}"
        try:
            self.assertEqual(await guest.meta(base_url=base_url, timeout=2.0), {"seq": 1})
            pid = guest.os.fork()
            if pid == 0:
                import gc

                gc.collect()
                guest.os._exit(0)
            _, status = guest.os.waitpid(pid, 0)
            self.assertEqual(status, 0)
            # Parent's pooled socket must still work without hanging on epoll.
            self.assertEqual(await guest.meta(base_url=base_url, timeout=2.0), {"seq": 2})
        finally:
            entry = guest._HTTP_POOL.pop(
                ("127.0.0.1", port, guest.os.getpid(), id(asyncio.get_running_loop())),
                None,
            )
            if entry is not None:
                for _r, w in entry[1]:
                    w.close()
            server.close()
            await server.wait_closed()

    def test_asyncio_run_prunes_closed_loop_sockets(self) -> None:
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            for _ in range(3):
                res = asyncio.run(guest.meta(base_url=f"http://127.0.0.1:{port}", timeout=2.0))
                self.assertEqual(res, {"ok": True})
            # Only the most recent closed loop can remain before the next prune.
            guest._prune_closed_http_pools()
            self.assertFalse(
                any(k[0] == "127.0.0.1" and k[1] == port for k in guest._HTTP_POOL)
            )
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
