"""Guest-side client for a Falsim cluster, imported from *inside* a guest VM.

Signals, barriers and metadata talk to the ``http://falsim`` virtual
coordinator, which takes exits and suits once-per-test coordination::

    import asyncio
    from falsim.guest import barrier, meta, signal

    async def main() -> None:
        info = await meta()
        await signal("ready", {"node": info["node"], "ip": info["ip"]})
        task = await barrier("dispatch")
        await signal("done", {"cmd": task["cmd"]})

    asyncio.run(main())

Probes (``CODE_PROBE``) and ``BUGGIFY`` are plain, synchronous stores into
the node's coverage region (:mod:`falsim.cov`), with no exit, for hot paths::

    from falsim.guest import buggify, probe

    probe("recovery-complete")
    if buggify("slow-commit"):
        ...
"""

from __future__ import annotations

import asyncio
import errno
import json
import socket
from typing import Any, Dict, Optional, Tuple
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

__all__ = [
    "GuestClient",
    "GuestNetworkControl",
    "GuestNodeControl",
    "GuestSimClient",
    "barrier",
    "buggify",
    "meta",
    "node_incarnation",
    "probe",
    "probe_max",
    "probe_min",
    "signal",
    "sim",
    "state_clear",
    "state_tag",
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


def _decode_response_body(content_type: str, body: bytes) -> Any:
    ctype = content_type.split(";", 1)[0].strip().lower()
    if ctype == "application/x-falsim-empty" and not body:
        return None
    if ctype == "application/json":
        return json.loads(body.decode("utf-8"))
    if ctype == "application/octet-stream":
        return body
    return body.decode("utf-8", errors="replace")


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
    host = parsed.hostname or "falsim"
    port = parsed.port or 80
    prefix = parsed.path.rstrip("/")
    target = f"{prefix}{path}"

    async def _open_control() -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if parsed.scheme == "vsock" and not hasattr(socket, "AF_VSOCK"):
            raise OSError(errno.EAFNOSUPPORT, "AF_VSOCK is not supported on this platform")
        if hasattr(socket, "AF_VSOCK") and (
            base_url == DEFAULT_CONTROL_URL or parsed.scheme == "vsock"
        ):
            sock: Optional[socket.socket] = None
            try:
                sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
                sock.setblocking(False)
                await asyncio.get_running_loop().sock_connect(sock, (2, port))
                return await asyncio.open_connection(sock=sock)
            except BaseException as exc:
                if sock is not None:
                    sock.close()
                if not isinstance(exc, OSError) or parsed.scheme == "vsock":
                    raise
        return await asyncio.open_connection(host, port)

    async def _exchange() -> Tuple[int, Dict[str, str], bytes]:
        reader, writer = await _open_control()
        try:
            headers = [
                f"{method} {target} HTTP/1.1",
                f"Host: {host}",
                "Connection: close",
            ]
            if body:
                headers.append(f"Content-Type: {content_type}")
                headers.append(f"Content-Length: {len(body)}")
            raw_req = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body
            writer.write(raw_req)
            await writer.drain()

            raw_resp = await reader.read()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        sep = raw_resp.find(b"\r\n\r\n")
        if sep < 0:
            raise ClusterError(
                f"malformed HTTP response from {base_url}{path}: {raw_resp!r}"
            )
        head = raw_resp[:sep].decode("iso-8859-1")
        resp_body = raw_resp[sep + 4 :]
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
        return status, resp_headers, resp_body

    if timeout is None:
        return await _exchange()
    return await asyncio.wait_for(_exchange(), timeout=timeout)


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

    async def barrier(
        self,
        name: str,
        payload: Any = None,
        *,
        timeout: Optional[float] = None,
    ) -> Any:
        """Blocks on ``/barrier/<name>`` until the host calls ``release(name, body)``.

        Decodes the host's response automatically based on ``Content-Type``
        (``application/json`` -> parsed JSON, ``application/octet-stream`` ->
        ``bytes``, empty release -> ``None``, otherwise UTF-8 ``str``).
        """
        data, ctype = _encode_payload(payload)
        method = "POST" if data else "GET"
        encoded = quote(name, safe="")
        status, headers, body = await _http_request(
            self.base_url,
            method,
            f"/barrier/{encoded}",
            body=data,
            content_type=ctype,
            timeout=timeout,
        )
        if not (200 <= status < 300):
            raise ClusterError(
                f"{method} /barrier/{name} failed ({status}): "
                f"{body.decode('utf-8', errors='replace')}"
            )
        return _decode_response_body(headers.get("content-type", ""), body)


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


async def barrier(
    name: str,
    payload: Any = None,
    *,
    base_url: str = DEFAULT_CONTROL_URL,
    timeout: Optional[float] = None,
) -> Any:
    """Blocks inside a guest on ``http://falsim/barrier/<name>`` until host release."""
    return await GuestClient(base_url).barrier(name, payload, timeout=timeout)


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


class GuestSimClient:
    """Privileged in-guest cluster control and whole-cluster ``fork()`` client."""

    def __init__(self, base_url: str = DEFAULT_CONTROL_URL) -> None:
        self.base_url = base_url.rstrip("/")
        self.network = GuestNetworkControl(self)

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

    async def fork(
        self,
        branches: Any,
        *,
        name: Optional[str] = None,
        max_workers: Optional[int] = None,
        stage: bool = False,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        branch_list = list(branches)
        if not branch_list:
            raise ClusterError("sim.fork requires at least one branch")
        req: Dict[str, Any] = {"branches": branch_list}
        if name is not None:
            req["name"] = name
        if max_workers is not None:
            req["max_workers"] = int(max_workers)
        if stage:
            req["stage"] = True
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

    async def signals(self, *, since_seq: Optional[int] = None) -> Dict[str, Any]:
        body = {"since_seq": int(since_seq)} if since_seq is not None else {}
        return await self.call("signals", body)

    async def release(
        self,
        name: str,
        *,
        node: Optional[str] = None,
        body: Any = None,
        status: Optional[int] = None,
    ) -> Dict[str, Any]:
        req: Dict[str, Any] = {"name": name}
        if node is not None:
            req["node"] = node
        if body is not None:
            req["body"] = body
        if status is not None:
            req["status"] = int(status)
        return await self.call("release", req)

    async def report(self, data: Any) -> Dict[str, Any]:
        return await self.call("report", {"data": data})


sim = GuestSimClient(DEFAULT_CONTROL_URL)
