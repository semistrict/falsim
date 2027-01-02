"""Guest-side client for a Falsim cluster, imported from *inside* a guest VM.

Any node can control the simulation through ``http://falsim``. Peer network
partitions leave the switch reachable, so the guest can heal them itself.
Use ``signal`` to annotate the trace or mark a warmup point for exploration.

Probes (``CODE_PROBE``) and ``BUGGIFY`` are plain, synchronous stores into
the node's coverage region (:mod:`falsim.cov`), with no exit, for hot paths::

    from falsim.guest import buggify, probe

    probe("recovery-complete")
    if buggify("slow-commit"):
        ...
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import pickle
import socket
import threading
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Literal, Mapping, Optional, Tuple, TypeVar, overload
from urllib.parse import quote, urlsplit

from .cov import (
    buggify,
    node_incarnation,
    probe,
    probe_max,
    probe_min,
    state_clear,
    state_tag,
)
from .types import ClusterError

# --- In-guest /dev/falsim assertion & test marks (pure stdlib, fork-safe) ---

_MARK_DEVICES = ("/dev/falsim", "/falsim/mark")
_MARK_PREFIX = "falsim-sdk 1"
_MARK_LINE_MAX = 4000

PASS = "pass"
FAIL = "fail"
SKIP = "skip"

_mark_lock = threading.Lock()
_mark_sent: set[str] = set()
_mark_fd: Optional[int] = None
_mark_opened = False


def _mark_before_fork() -> None:
    _mark_lock.acquire()


def _mark_after_parent() -> None:
    _mark_lock.release()


_HTTP_POOL: Dict[
    Tuple[str, int, int, int],
    Tuple[asyncio.AbstractEventLoop, List[Tuple[asyncio.StreamReader, asyncio.StreamWriter]]],
] = {}
# Keep inherited asyncio transports referenced in forked children so GC never
# runs their close path and unregisters sockets from the parent's shared epoll.
_FORKED_HTTP_ORPHANS: List[Any] = []


def _mark_after_child() -> None:
    global _mark_lock
    _mark_lock = threading.Lock()
    _mark_sent.clear()
    if _HTTP_POOL:
        _FORKED_HTTP_ORPHANS.extend(_HTTP_POOL.values())
        _HTTP_POOL.clear()


def _prune_closed_http_pools() -> None:
    pid = os.getpid()
    for key in list(_HTTP_POOL.keys()):
        entry = _HTTP_POOL.get(key)
        if entry is None:
            continue
        owner_loop, bucket = entry
        if key[2] != pid:
            _HTTP_POOL.pop(key, None)
            _FORKED_HTTP_ORPHANS.append(entry)
        elif owner_loop.is_closed():
            _HTTP_POOL.pop(key, None)
            for _r, w in bucket:
                sock = w.get_extra_info("socket")
                if sock is not None:
                    try:
                        fd = sock.fileno()
                        if fd >= 0:
                            os.close(fd)
                    except OSError:
                        pass
                try:
                    w.close()
                except Exception:
                    pass


if hasattr(os, "register_at_fork"):
    os.register_at_fork(
        before=_mark_before_fork,
        after_in_parent=_mark_after_parent,
        after_in_child=_mark_after_child,
    )


def _mark_device() -> Optional[int]:
    global _mark_fd, _mark_opened
    with _mark_lock:
        if not _mark_opened:
            fd: Optional[int] = None
            for path in _MARK_DEVICES:
                try:
                    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC)
                    break
                except OSError:
                    fd = None
            _mark_fd = fd
            _mark_opened = True
        return _mark_fd


def _mark_say(words: str) -> None:
    fd = _mark_device()
    if fd is None:
        return
    line = (
        f"{_MARK_PREFIX} {words}".replace("\r", " ").replace("\n", " ").encode()[:_MARK_LINE_MAX]
        + b"\n"
    )
    try:
        os.write(fd, line)
    except OSError:
        pass


def _mark_say_once(key: str, words: Callable[[], str]) -> None:
    if _mark_device() is None:
        return
    with _mark_lock:
        if key in _mark_sent:
            return
        _mark_sent.add(key)
    _mark_say(words())


def _mark_with(words: str, message: str) -> str:
    return f"{words} {message}" if message else words


def always(cond: bool, id: str, message: str = "") -> bool:
    """Assert that ``cond`` holds every time execution reaches this site."""
    if cond:
        _mark_say_once(f"always pass {id}", lambda: f"always pass {id}")
    else:
        _mark_say_once(f"always fail {id}", lambda: _mark_with(f"always fail {id}", message))
    return bool(cond)


def sometimes(cond: bool, id: str) -> bool:
    """Record that some run should make ``cond`` true at this site."""
    words = f"sometimes {'hit' if cond else 'miss'} {id}"
    _mark_say_once(words, lambda: words)
    return bool(cond)


def unreachable(id: str, message: str = "") -> None:
    """Mark a branch that no run should ever execute."""
    _mark_say_once(f"unreachable {id}", lambda: _mark_with(f"unreachable {id}", message))


def point() -> None:
    """Emit a zero-byte schedule point on ``/dev/falsim``."""
    fd = _mark_device()
    if fd is None:
        return
    try:
        os.write(fd, b"")
    except OSError:
        pass


def test_begin(name: str) -> None:
    """Mark the start of a named test."""
    _mark_say(f"test-begin {name}")


def test_end(name: str, result: str) -> None:
    """Mark the end of a named test with ``PASS``, ``FAIL``, or ``SKIP``."""
    _mark_say(f"test-end {result} {name}")

_T = TypeVar("_T")

__all__ = [
    "FAIL",
    "GuestClient",
    "GuestNetworkControl",
    "GuestNodeControl",
    "GuestSimClient",
    "PASS",
    "SKIP",
    "always",
    "buggify",
    "meta",
    "node_incarnation",
    "point",
    "probe",
    "probe_max",
    "probe_min",
    "signal",
    "sim",
    "sometimes",
    "state_clear",
    "state_tag",
    "test_begin",
    "test_end",
    "unreachable",
]

DEFAULT_CONTROL_URL = "http://falsim"


def _encode_payload(payload: Any) -> Tuple[bytes, str]:
    if payload is None:
        return b"", "text/plain; charset=utf-8"
    if isinstance(payload, bytes):
        return payload, "application/octet-stream"
    if isinstance(payload, str):
        return payload.encode("utf-8"), "text/plain; charset=utf-8"
    return json.dumps(payload).encode("utf-8"), "application/json"


async def _http_request(
    base_url: str,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    content_type: str = "text/plain; charset=utf-8",
    timeout: Optional[float] = 30.0,
) -> Tuple[int, Dict[str, str], bytes]:
    parsed = urlsplit(base_url)
    if parsed.scheme != "http":
        raise ClusterError("Guest control requires HTTP. Use http://falsim")
    host = parsed.hostname or "falsim"
    port = parsed.port or 80
    prefix = parsed.path.rstrip("/")
    target = f"{prefix}{path}"

    async def _exchange() -> Tuple[int, Dict[str, str], bytes]:
        _prune_closed_http_pools()
        loop = asyncio.get_running_loop()
        pool_key = (host, port, os.getpid(), id(loop))
        entry = _HTTP_POOL.get(pool_key)
        bucket = entry[1] if entry is not None else None
        reader: Optional[asyncio.StreamReader] = None
        writer: Optional[asyncio.StreamWriter] = None
        while bucket:
            cand_r, cand_w = bucket.pop()
            if not cand_w.is_closing() and not cand_r.at_eof():
                reader, writer = cand_r, cand_w
                break
            cand_w.close()
        if reader is None or writer is None:
            reader, writer = await asyncio.open_connection(host, port)
            sock = writer.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass

        reusable = False
        try:
            headers = [
                f"{method} {target} HTTP/1.1",
                f"Host: {host}",
                "Connection: keep-alive",
            ]
            if body:
                headers.append(f"Content-Type: {content_type}")
                headers.append(f"Content-Length: {len(body)}")
            raw_req = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body
            writer.write(raw_req)
            await writer.drain()

            try:
                raw_head = await reader.readuntil(b"\r\n\r\n")
            except asyncio.IncompleteReadError as exc:
                raise ClusterError(
                    f"malformed HTTP response from {base_url}{path}: {exc.partial!r}"
                ) from exc
            head = raw_head[:-4].decode("iso-8859-1")
            lines = head.split("\r\n")
            parts = lines[0].split(" ", 2)
            if len(parts) < 2:
                raise ClusterError(f"invalid HTTP status line: {lines[0]!r}")
            status = int(parts[1])
            resp_headers: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp_headers[k.strip().lower()] = v.strip()
            te = resp_headers.get("transfer-encoding", "").strip().lower()
            conn_hdr = resp_headers.get("connection", "").strip().lower()
            server_keep_alive = any(
                t.strip() == "keep-alive" for t in conn_hdr.split(",")
            )
            if te:
                if te != "chunked":
                    raise ClusterError(
                        f"unsupported Transfer-Encoding {te!r} from {base_url}{path}"
                    )
                resp_body = await _read_chunked_stream(reader, f"{base_url}{path}")
                reusable = server_keep_alive
            elif "content-length" in resp_headers:
                try:
                    expected = int(resp_headers["content-length"])
                except ValueError as exc:
                    raise ClusterError(
                        f"invalid Content-Length {resp_headers['content-length']!r} from {base_url}{path}"
                    ) from exc
                if expected < 0:
                    raise ClusterError(
                        f"invalid Content-Length {resp_headers['content-length']!r} from {base_url}{path}"
                    )
                try:
                    resp_body = await reader.readexactly(expected)
                except asyncio.IncompleteReadError as exc:
                    raise ClusterError(
                        f"incomplete HTTP response body from {base_url}{path}: "
                        f"expected {expected} bytes, got {len(exc.partial)}"
                    ) from exc
                reusable = server_keep_alive
            else:
                resp_body = await reader.read()
            if reusable:
                pool_entry = _HTTP_POOL.get(pool_key)
                if pool_entry is None:
                    pool_entry = (loop, [])
                    _HTTP_POOL[pool_key] = pool_entry
                if len(pool_entry[1]) < 8:
                    pool_entry[1].append((reader, writer))
                else:
                    reusable = False
            return status, resp_headers, resp_body
        finally:
            if not reusable:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    if timeout is None:
        return await _exchange()
    return await asyncio.wait_for(_exchange(), timeout=timeout)


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_MAX_GUEST_PID = 2_147_483_647


def _validate_pid(pid: Optional[int]) -> Optional[int]:
    if pid is None:
        return None
    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1 or pid > _MAX_GUEST_PID:
        raise ValueError(f"pid must be an integer between 1 and {_MAX_GUEST_PID}, got {pid!r}")
    return pid


async def _read_chunked_stream(reader: asyncio.StreamReader, target: str) -> bytes:
    parts: List[bytes] = []
    while True:
        try:
            line = await reader.readuntil(b"\r\n")
        except asyncio.IncompleteReadError as exc:
            raise ClusterError(f"truncated chunk header from {target}") from exc
        size_hex = line[:-2].decode("iso-8859-1").split(";", 1)[0].strip()
        if not size_hex or not all(ch in _HEX_DIGITS for ch in size_hex):
            raise ClusterError(f"invalid chunk size {size_hex!r} from {target}")
        size = int(size_hex, 16)
        if size == 0:
            while True:
                try:
                    trailer = await reader.readuntil(b"\r\n")
                except asyncio.IncompleteReadError as exc:
                    raise ClusterError(f"truncated final chunk trailer from {target}") from exc
                if trailer == b"\r\n":
                    return b"".join(parts)
        try:
            chunk = await reader.readexactly(size + 2)
        except asyncio.IncompleteReadError as exc:
            raise ClusterError(f"truncated chunk body from {target}") from exc
        if not chunk.endswith(b"\r\n"):
            raise ClusterError(f"missing CRLF after chunk body from {target}")
        parts.append(chunk[:-2])


def _decode_chunked_body(raw: bytes, target: str) -> bytes:
    parts = []
    offset = 0
    saw_end = False
    while offset < len(raw):
        line_end = raw.find(b"\r\n", offset)
        if line_end < 0:
            raise ClusterError(f"truncated chunk header from {target}")
        size_hex = raw[offset:line_end].decode("iso-8859-1").split(";", 1)[0].strip()
        if not size_hex or not all(ch in _HEX_DIGITS for ch in size_hex):
            raise ClusterError(f"invalid chunk size {size_hex!r} from {target}")
        size = int(size_hex, 16)
        offset = line_end + 2
        if size == 0:
            while True:
                trailer_end = raw.find(b"\r\n", offset)
                if trailer_end < 0:
                    raise ClusterError(f"truncated final chunk trailer from {target}")
                if trailer_end == offset:
                    saw_end = True
                    break
                offset = trailer_end + 2
            break
        if size > len(raw) - offset - 2 or raw[offset + size : offset + size + 2] != b"\r\n":
            raise ClusterError(f"truncated chunk body from {target}")
        parts.append(raw[offset : offset + size])
        offset += size + 2
    if not saw_end:
        raise ClusterError(f"unterminated chunked body from {target}")
    return b"".join(parts)


class GuestClient:
    """Async guest-side client talking HTTP/1.1 to ``http://falsim``."""

    def __init__(self, base_url: str = DEFAULT_CONTROL_URL) -> None:
        self.base_url = base_url.rstrip("/")

    async def meta(self, *, timeout: float = 30.0) -> Dict[str, Any]:
        """Fetches this node's identity and cluster peer list from ``GET /meta``."""
        status, _, body = await _http_request(
            self.base_url, "GET", "/meta", timeout=timeout
        )
        if status != 200:
            raise ClusterError(
                f"GET /meta failed ({status}): {body.decode('utf-8', errors='replace')}"
            )
        return json.loads(body.decode("utf-8"))

    async def wait_recovery(self, *, timeout: float = 30.0) -> int:
        """Wait for the switch's recovery boundary, independent of guest clock skew."""
        async def wait() -> int:
            while True:
                status, _, body = await _http_request(self.base_url, "GET", "/recovery")
                if status != 200:
                    raise ClusterError(f"GET /recovery failed ({status}), configure a recover fault")
                state = json.loads(body)
                if state["ready"]:
                    return int(state["at_ns"])
                await asyncio.sleep(min(0.05, (state["at_ns"] - state["now_ns"]) / 1e9))
        return await asyncio.wait_for(wait(), timeout)

    async def invoke(
        self, key: str, op: Literal["read", "write", "delete"],
        value: Optional[str] = None, *, deadline_ms: Optional[int] = None,
    ) -> int:
        """Begin an operation on a durable register. The switch assigns the ID."""
        event = await self.signal("falsim.invoke", {
            "key": key, "op": op, "value": value, "deadline_ms": deadline_ms,
        })
        return int(event["seq"])

    async def complete(
        self, operation: int, status: Literal["ok", "rejected", "unknown"],
        value: Optional[str] = None,
    ) -> None:
        """Complete an invocation. Supply the read result or None for absence."""
        await self.signal("falsim.return", {"id": operation, "status": status, "value": value})

    async def owner(self, key: str, owner: str, epoch: int) -> None:
        await self.signal("falsim.owner", {"key": key, "owner": owner, "epoch": epoch})

    async def observe(self, key: str, value: Optional[str]) -> None:
        """Report one final read after uncertain updates have settled."""
        await self.signal("falsim.observe", {"key": key, "value": value})

    async def verified(self) -> None:
        await self.signal("falsim.verified")

    async def signal(
        self,
        name: str,
        payload: Any = None,
        *,
        timeout: float = 30.0,
    ) -> Dict[str, Any]:
        """Emits a one-way signal via ``POST /signal/<name>``."""
        data, ctype = _encode_payload(payload)
        encoded = quote(name, safe="")
        status, _, body = await _http_request(
            self.base_url,
            "POST",
            f"/signal/{encoded}",
            body=data,
            content_type=ctype,
            timeout=timeout,
        )
        if status != 200:
            raise ClusterError(
                f"POST /signal/{name} failed ({status}): "
                f"{body.decode('utf-8', errors='replace')}"
            )
        return json.loads(body.decode("utf-8"))


async def meta(
    *, base_url: str = DEFAULT_CONTROL_URL, timeout: float = 30.0
) -> Dict[str, Any]:
    """Fetches this guest node's identity and peer list from ``http://falsim/meta``."""
    return await GuestClient(base_url).meta(timeout=timeout)


async def signal(
    name: str,
    payload: Any = None,
    *,
    base_url: str = DEFAULT_CONTROL_URL,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Emits a one-way signal from inside a guest via ``http://falsim/signal/<name>``."""
    return await GuestClient(base_url).signal(name, payload, timeout=timeout)


class GuestNetworkControl:
    """Network fault-injection sub-client on :class:`GuestSimClient`."""

    def __init__(self, client: "GuestSimClient") -> None:
        self._sim = client

    async def partition(
        self,
        a: Any,
        b: Any = None,
        *,
        symmetric: bool = True,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "a": [a] if isinstance(a, str) else list(a),
            "symmetric": bool(symmetric),
        }
        if b is not None:
            body["b"] = [b] if isinstance(b, str) else list(b)
        return await self._sim.call("partition", body)

    async def heal(self, a: Any = None, b: Any = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {}
        if a is not None:
            body["a"] = [a] if isinstance(a, str) else list(a)
        if b is not None:
            body["b"] = [b] if isinstance(b, str) else list(b)
        return await self._sim.call("heal", body)

    async def partition_zone(
        self, zone: str, *, symmetric: bool = True
    ) -> Dict[str, Any]:
        return await self._sim.call(
            "partition-zone", {"zone": zone, "symmetric": bool(symmetric)}
        )

    async def set_link(
        self,
        src: str,
        dst: str,
        *,
        latency_ms: Optional[int] = None,
        latency_us: Optional[int] = None,
        latency_ns: Optional[int] = None,
        jitter_ms: Optional[int] = None,
        jitter_us: Optional[int] = None,
        jitter_ns: Optional[int] = None,
        drop_ppm: Optional[int] = None,
        duplicate_ppm: Optional[int] = None,
        bidirectional: bool = True,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "from": src,
            "to": dst,
            "bidirectional": bool(bidirectional),
        }
        for key, val in (
            ("latency_ms", latency_ms),
            ("latency_us", latency_us),
            ("latency_ns", latency_ns),
            ("jitter_ms", jitter_ms),
            ("jitter_us", jitter_us),
            ("jitter_ns", jitter_ns),
            ("drop_ppm", drop_ppm),
            ("duplicate_ppm", duplicate_ppm),
        ):
            if val is not None:
                body[key] = int(val)
        return await self._sim.call("set-link", body)

    async def clog_link(
        self,
        src: str,
        dst: str,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
        bidirectional: bool = False,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "from": src,
            "to": dst,
            "bidirectional": bool(bidirectional),
        }
        if duration_ms is not None:
            body["duration_ms"] = int(duration_ms)
        if duration_us is not None:
            body["duration_us"] = int(duration_us)
        if duration_ns is not None:
            body["duration_ns"] = int(duration_ns)
        return await self._sim.call("clog-link", body)

    async def unclog_link(
        self, src: str, dst: str, *, bidirectional: bool = False
    ) -> Dict[str, Any]:
        return await self._sim.call(
            "unclog-link",
            {"from": src, "to": dst, "bidirectional": bool(bidirectional)},
        )

    async def clog_node(
        self,
        node: str,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
        mode: str = "all",
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"node": node, "mode": mode}
        if duration_ms is not None:
            body["duration_ms"] = int(duration_ms)
        if duration_us is not None:
            body["duration_us"] = int(duration_us)
        if duration_ns is not None:
            body["duration_ns"] = int(duration_ns)
        return await self._sim.call("clog-node", body)

    async def unclog(self, node: Optional[str] = None) -> Dict[str, Any]:
        return await self._sim.call("unclog", {"node": node} if node else {})


class GuestNodeControl:
    """Node-scoped helper returned by ``sim.node(name)``."""

    def __init__(self, client: "GuestSimClient", name: str) -> None:
        self._sim = client
        self.name = name

    async def crash(self) -> Dict[str, Any]:
        return await self._sim.crash(self.name)

    async def restart(self) -> Dict[str, Any]:
        return await self._sim.restart(self.name)

    async def replace(self) -> Dict[str, Any]:
        return await self._sim.replace(self.name)

    async def pause(self) -> Dict[str, Any]:
        return await self._sim.pause(self.name)

    async def resume(self) -> Dict[str, Any]:
        return await self._sim.resume(self.name)

    async def step_clock(
        self,
        *,
        delta_ms: Optional[int] = None,
        delta_us: Optional[int] = None,
        delta_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        return await self._sim.step_clock(
            self.name, delta_ms=delta_ms, delta_us=delta_us, delta_ns=delta_ns
        )

    async def set_clock_drift(self, drift_ppm: int) -> Dict[str, Any]:
        return await self._sim.set_clock_drift(self.name, drift_ppm)

    async def set_disk_faults(self, faults: Dict[str, Any]) -> Dict[str, Any]:
        return await self._sim.set_disk_faults(self.name, faults)

    async def stall_disk(
        self,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        return await self._sim.stall_disk(
            self.name,
            duration_ms=duration_ms,
            duration_us=duration_us,
            duration_ns=duration_ns,
        )

    async def unstall_disk(self) -> Dict[str, Any]:
        return await self._sim.unstall_disk(self.name)

    async def set_disk_error(
        self,
        io_error_ppm: int,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        return await self._sim.set_disk_error(
            self.name,
            io_error_ppm,
            duration_ms=duration_ms,
            duration_us=duration_us,
            duration_ns=duration_ns,
        )

    async def send_input(self, data: str) -> Dict[str, Any]:
        return await self._sim.send_input(self.name, data)

    async def logs(
        self,
        *,
        stream: Optional[str] = None,
        since: Optional[int] = None,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        return await self._sim.logs(
            self.name, stream=stream, since=since, limit=limit
        )

    async def ps(
        self, *, step: Optional[int] = None, all: bool = False
    ) -> Dict[str, Any]:
        return await self._sim.ps(self.name, step=step, all=all)

    async def events(
        self,
        *,
        from_step: Optional[int] = None,
        to_step: Optional[int] = None,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        return await self._sim.events(
            self.name, from_step=from_step, to_step=to_step, limit=limit
        )

    async def disk_stats(self) -> Dict[str, Any]:
        return await self._sim.disk_stats(self.name)

    async def cat(
        self, path: str, *, pid: Optional[int] = None
    ) -> bytes:
        return await self._sim.cat(self.name, path, pid=pid)

    async def files(
        self, path: str, *, pid: Optional[int] = None
    ) -> Dict[str, Any]:
        return await self._sim.files(self.name, path, pid=pid)


class GuestSimClient:
    """In-guest cluster control and whole-cluster ``fork()`` client."""

    def __init__(self, base_url: str = DEFAULT_CONTROL_URL) -> None:
        self.base_url = base_url.rstrip("/")
        self.network = GuestNetworkControl(self)
        self._pending = None

    def node(self, name: str) -> GuestNodeControl:
        return GuestNodeControl(self, name)

    async def call(
        self,
        op: str,
        payload: Optional[Dict[str, Any]] = None,
        *,
        timeout: Optional[float] = 30.0,
    ) -> Dict[str, Any]:
        body = json.dumps(payload or {}).encode("utf-8")
        status, _, resp_body = await _http_request(
            self.base_url,
            "POST",
            f"/sim/{op}",
            body=body,
            content_type="application/json",
            timeout=timeout,
        )
        text = resp_body.decode("utf-8", errors="replace")
        parsed: Any = json.loads(text) if text else {}
        if not (200 <= status < 300):
            err_msg = parsed.get("error", text) if isinstance(parsed, dict) else text
            raise ClusterError(f"POST /sim/{op} failed ({status}): {err_msg}")
        return parsed

    async def audit_map(
        self, observation: str, variants: Iterable[Mapping[str, Any]],
        callback: Callable[[str, list[Any]], Awaitable[Mapping[str, Any]]],
    ) -> list[Dict[str, Any]]:
        """Run named disposable programs in a guided driver and return evidence and values."""
        programs = [{"timeout_ms": 5000, **variant} for variant in variants]
        if not 1 <= len(programs) <= 8:
            raise ValueError("expected 1 to 8 audit variants")
        reply = await self.call(
            "audit", {"observation": observation, "variants": programs}, timeout=None
        )
        if "results" in reply:
            results = reply["results"]
            if not isinstance(results, list) or len(results) != len(programs):
                raise ClusterError("incomplete audit results")
            return results
        index = reply.get("index")
        if type(index) is not int or not 0 <= index < len(programs):
            raise ClusterError("invalid audit index")
        try:
            result = dict(await callback(programs[index]["name"], reply["operations"]))
            if len(json.dumps(result).encode()) > 32_768:
                raise ValueError("oversized audit result")
        except Exception as exc:
            message = str(exc)
            if len(message) > 256:
                digest = hashlib.sha256(message.encode("utf-8", errors="replace")).hexdigest()
                message = f"{message[:180]} [sha256:{digest}]"
            result = {"error": message}
        await self.call("audit-return", result, timeout=None)
        raise ClusterError("audit child resumed after returning")

    async def audit(
        self, name: str, callback: Callable[[], Awaitable[Mapping[str, Any]]],
    ) -> Dict[str, Any]:
        """Run one destructive check and resume at the original checkpoint."""
        results = await self.audit_map(
            name, [{"name": name, "operations": []}], lambda _name, _ops: callback()
        )
        return results[0]

    async def arm_response(
        self, node: str, site: str, match: Mapping[str, str | bool | int],
    ) -> int:
        """Hold one matching service reply in a guided branch."""
        reply = await self.call(
            "intervention", {"action": "arm", "node": node, "site": site, "filter": dict(match)}
        )
        arm = reply.get("id")
        if type(arm) is not int or arm < 0:
            raise ClusterError("invalid response arm")
        return arm

    async def poll_response(self, arm: int) -> Dict[str, Any]:
        """Return hit and decision. Both are initially None."""
        return await self.call("intervention", {"action": "poll", "id": arm})

    async def resolve_response(
        self, arm: int, decision: Literal["deliver", "suppress"] | Dict[str, int],
    ) -> None:
        """Choose delivery, suppression or a delay in guest milliseconds."""
        await self.call("intervention", {"action": "resolve", "id": arm, "decision": decision})

    async def response_point(self, site: str, context: Mapping[str, str | bool | int]) -> bool:
        """After committing the operation, send its reply only if this returns True."""
        reply = await self.call(
            "intervention", {"action": "point", "site": site, "context": dict(context)}, timeout=None
        )
        decision = reply.get("decision")
        if decision in ("deliver", "suppress"):
            return decision == "deliver"
        ms = decision.get("delay_ms") if isinstance(decision, dict) else None
        if type(ms) is not int or not 1 <= ms <= 60_000:
            raise ClusterError("invalid response decision")
        await asyncio.sleep(ms / 1000)
        return True

    async def explore_alternatives(self, values: Iterable[_T]) -> _T:
        """Explore every value from the same guided checkpoint."""
        choices = list(values)
        if not 1 <= len(choices) <= 256:
            raise ValueError("expected 1 to 256 alternatives")
        reply = await self.call("explore-alternatives", {"choices": choices})
        index = reply.get("index")
        if type(index) is not int or not 0 <= index < len(choices):
            raise ClusterError("invalid alternative index")
        return choices[index]

    async def compare_recovery(
        self, observe: Callable[[], Awaitable[_T]],
        variants: Mapping[str, Callable[[], Awaitable[Any]]],
        *, equivalent: Optional[Callable[[_T, _T], bool]] = None,
    ) -> _T:
        """Compare disposable forks of one checkpoint against an untouched fork."""
        if not variants:
            raise ValueError("supply at least one recovery variant")

        async def run(action: Callable[[], Awaitable[Any]]) -> _T:
            await action()
            return await observe()

        branches = [self.fork(observe)]
        for action in variants.values():
            branches.append(self.fork(lambda action=action: run(action)))
        baseline, *results = await asyncio.gather(*branches)
        for name, result in zip(variants, results):
            if not (equivalent(baseline, result) if equivalent else baseline == result):
                raise AssertionError(f"recovery variant {name!r} differs from baseline")
        return baseline

    @overload
    async def fork(self, branches: Callable[[], Awaitable[_T]]) -> _T: ...

    @overload
    async def fork(
        self, branches: Iterable[Any], *, name: Optional[str] = None,
        max_workers: Optional[int] = None, timeout: Optional[float] = None,
    ) -> Dict[str, Any]: ...

    async def fork(
        self,
        branches: Any,
        *,
        name: Optional[str] = None,
        max_workers: Optional[int] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        """Run an async callback in a disposable cluster, or create branch leaves."""
        if callable(branches):
            if self._pending is None:
                calls = []
                self._pending = calls, asyncio.create_task(self._run_callbacks(calls))
            calls, task = self._pending
            index = len(calls)
            calls.append(branches)
            item = (await asyncio.shield(task))[index]
            if "error" in item:
                raise ClusterError(item["error"])
            ok, value = pickle.loads(base64.b64decode(item["result"]))
            if not ok:
                raise value
            return value
        branch_list = list(branches)
        if not branch_list:
            raise ClusterError("sim.fork requires at least one branch")
        req: Dict[str, Any] = {"branches": branch_list}
        if name is not None:
            req["name"] = name
        if max_workers is not None:
            req["max_workers"] = int(max_workers)
        return await self._fork_request(req, timeout)

    async def _run_callbacks(self, calls):
        self._pending = None
        response = await self._fork_request({"callbacks": len(calls)})
        if "results" in response:
            return response["results"]
        try:
            result = pickle.dumps((True, await calls[response["index"]]()))
        except BaseException as exc:
            try:
                result = pickle.dumps((False, exc))
            except Exception:
                result = pickle.dumps((False, RuntimeError(str(exc))))
        if len(result) > 48_000:
            result = pickle.dumps((False, ValueError("fork result exceeds 48000 bytes")))
        await self._fork_request({"result": base64.b64encode(result).decode("ascii")})
        raise ClusterError("fork child resumed after returning")

    async def _fork_request(self, req, timeout=None):
        status, _, resp_body = await _http_request(
            self.base_url,
            "POST",
            "/fork",
            body=json.dumps(req).encode("utf-8"),
            content_type="application/json",
            timeout=timeout,
        )
        text = resp_body.decode("utf-8", errors="replace")
        parsed: Any = json.loads(text) if text else {}
        if not (200 <= status < 300):
            err_msg = parsed.get("error", text) if isinstance(parsed, dict) else text
            raise ClusterError(f"POST /fork failed ({status}): {err_msg}")
        return parsed

    async def crash(self, node: str) -> Dict[str, Any]:
        return await self.call("crash", {"node": node})

    async def restart(self, node: str) -> Dict[str, Any]:
        return await self.call("restart", {"node": node})

    async def replace(self, node: str) -> Dict[str, Any]:
        return await self.call("replace", {"node": node})

    async def pause(self, node: str) -> Dict[str, Any]:
        return await self.call("pause", {"node": node})

    async def resume(self, node: str) -> Dict[str, Any]:
        return await self.call("resume", {"node": node})

    async def step_clock(
        self,
        node: str,
        *,
        delta_ms: Optional[int] = None,
        delta_us: Optional[int] = None,
        delta_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"node": node}
        if delta_ms is not None:
            body["delta_ms"] = int(delta_ms)
        if delta_us is not None:
            body["delta_us"] = int(delta_us)
        if delta_ns is not None:
            body["delta_ns"] = int(delta_ns)
        return await self.call("step-clock", body)

    async def set_clock_drift(self, node: str, drift_ppm: int) -> Dict[str, Any]:
        return await self.call(
            "set-clock-drift", {"node": node, "drift_ppm": int(drift_ppm)}
        )

    async def set_disk_faults(
        self, node: str, faults: Dict[str, Any]
    ) -> Dict[str, Any]:
        return await self.call("set-disk-faults", {"node": node, "faults": faults})

    async def stall_disk(
        self,
        node: str,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"node": node}
        if duration_ms is not None:
            body["duration_ms"] = int(duration_ms)
        if duration_us is not None:
            body["duration_us"] = int(duration_us)
        if duration_ns is not None:
            body["duration_ns"] = int(duration_ns)
        return await self.call("stall-disk", body)

    async def unstall_disk(self, node: str) -> Dict[str, Any]:
        return await self.call("unstall-disk", {"node": node})

    async def set_disk_error(
        self,
        node: str,
        io_error_ppm: int,
        *,
        duration_ms: Optional[int] = None,
        duration_us: Optional[int] = None,
        duration_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"node": node, "io_error_ppm": int(io_error_ppm)}
        if duration_ms is not None:
            body["duration_ms"] = int(duration_ms)
        if duration_us is not None:
            body["duration_us"] = int(duration_us)
        if duration_ns is not None:
            body["duration_ns"] = int(duration_ns)
        return await self.call("set-disk-error", body)

    async def send_input(self, node: str, data: str) -> Dict[str, Any]:
        return await self.call("send-input", {"node": node, "data": data})

    async def set_nemesis(self, enabled: bool) -> Dict[str, Any]:
        return await self.call("set-nemesis", {"enabled": bool(enabled)})

    async def set_buggify(self, enabled: bool) -> Dict[str, Any]:
        return await self.call("set-buggify", {"enabled": bool(enabled)})

    async def status(self) -> Dict[str, Any]:
        return await self.call("status")

    async def coverage(self, node: Optional[str] = None) -> Dict[str, Any]:
        return await self.call("coverage", {"node": node} if node else {})

    async def probes(self) -> Dict[str, Any]:
        return await self.call("probes")

    async def buggify_sites(self) -> Dict[str, Any]:
        return await self.call("buggify-sites")

    async def net_events(
        self, *, since: Optional[int] = None, limit: Optional[int] = None
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {}
        if since is not None:
            body["since"] = int(since)
        if limit is not None:
            body["limit"] = int(limit)
        return await self.call("net-events", body)

    async def logs(
        self,
        node: str,
        *,
        stream: Optional[str] = None,
        since: Optional[int] = None,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"node": node}
        if stream is not None:
            body["stream"] = stream
        if since is not None:
            body["since"] = int(since)
        if limit is not None:
            body["limit"] = int(limit)
        return await self.call("logs", body)

    async def ps(
        self, node: str, *, step: Optional[int] = None, all: bool = False
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"node": node, "all": bool(all)}
        if step is not None:
            body["step"] = int(step)
        return await self.call("ps", body)

    async def events(
        self,
        node: str,
        *,
        from_step: Optional[int] = None,
        to_step: Optional[int] = None,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"node": node}
        if from_step is not None:
            body["from_step"] = int(from_step)
        if to_step is not None:
            body["to_step"] = int(to_step)
        if limit is not None:
            body["limit"] = int(limit)
        return await self.call("events", body)

    async def disk_stats(self, node: str) -> Dict[str, Any]:
        return await self.call("disk-stats", {"node": node})

    async def cat(
        self,
        node: str,
        path: str,
        *,
        pid: Optional[int] = None,
        timeout: Optional[float] = 30.0,
    ) -> bytes:
        payload: Dict[str, Any] = {"node": node, "path": path}
        validated_pid = _validate_pid(pid)
        if validated_pid is not None:
            payload["pid"] = validated_pid
        status, _, resp_body = await _http_request(
            self.base_url,
            "POST",
            "/sim/cat",
            body=json.dumps(payload).encode("utf-8"),
            content_type="application/json",
            timeout=timeout,
        )
        if not (200 <= status < 300):
            text = resp_body.decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text) if text else {}
            except ValueError:
                parsed = text
            err_msg = parsed.get("error", text) if isinstance(parsed, dict) else text
            raise ClusterError(f"POST /sim/cat failed ({status}): {err_msg}")
        return resp_body

    async def files(
        self, node: str, path: str, *, pid: Optional[int] = None
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"node": node, "path": path}
        validated_pid = _validate_pid(pid)
        if validated_pid is not None:
            body["pid"] = validated_pid
        return await self.call("files", body)

    async def signals(self, *, since_seq: Optional[int] = None) -> Dict[str, Any]:
        body = {"since_seq": int(since_seq)} if since_seq is not None else {}
        return await self.call("signals", body)

    async def report(self, data: Any) -> Dict[str, Any]:
        return await self.call("report", {"data": data})

    async def feed(
        self,
        *,
        since_seq: int = 0,
        wait_until_ns: Optional[int] = None,
        max_events: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Read faults, signals and observations after ``since_seq`` in order.

        Events are in time order, and nothing earlier than a page's
        ``cluster_ns`` arrives after it. With ``wait_until_ns`` the call parks
        until an event arrives or cluster time reaches it. Read again from ``next_seq`` while it is below
        ``latest_seq``. ``gap`` means the host no longer has older events.
        """
        body: Dict[str, Any] = {"since_seq": int(since_seq)}
        if wait_until_ns is not None:
            body["wait_until_ns"] = int(wait_until_ns)
        if max_events is not None:
            body["max_events"] = int(max_events)
        # A parked read lasts as long as the caller asked for.
        timeout = 30.0 if wait_until_ns is None else None
        return await self.call("feed", body, timeout=timeout)

    async def observe(
        self,
        key: str,
        value: Any,
        *,
        node: Optional[str] = None,
        id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Add one observation to the feed, attributed to ``node`` or this guest.

        Give it an ``id`` unique to this guest to make a retry safe. Repeating a
        recent ``id`` returns the first call's result and adds nothing.
        """
        body: Dict[str, Any] = {"key": key, "value": value}
        if id is not None:
            body["id"] = id
        if node is not None:
            body["node"] = node
        return await self.call("observe", body)

    async def ltl(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Send one temporal-property report from a monitor in this guest.

        ``action`` is ``register``, ``obligation_open``, ``obligation_close``,
        ``violation``, ``ack``, ``verdicts`` or ``finish``. ``register`` returns
        the ``monitor`` id that every later report must carry. Give it a ``registration``
        string to make a retry return the same id. After reporting on feed
        events, ``ack`` the last ``seq`` so the host can judge obligations that
        are still open when the run ends. ``verdicts`` sends some results ahead
        of ``finish`` when they do not fit in one request. A run fails if a registered monitor
        never finishes.
        """
        return await self.call("ltl", payload)


sim = GuestSimClient(DEFAULT_CONTROL_URL)
