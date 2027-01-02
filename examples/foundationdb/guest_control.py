"""Minimal stdlib http://falsim control client for FoundationDB guest clients."""

import asyncio
import json
from urllib.parse import quote, urlsplit

BASE_URL = "http://falsim"


async def _post(path: str, payload: object = None) -> dict:
    parsed = urlsplit(BASE_URL)
    host = parsed.hostname or "falsim"
    port = parsed.port or 80
    body = b"" if payload is None else json.dumps(payload).encode("utf-8")
    reader, writer = await asyncio.open_connection(host, port)
    try:
        headers = [
            f"POST {path} HTTP/1.1",
            f"Host: {host}",
            "Connection: close",
        ]
        if body:
            headers.append("Content-Type: application/json")
            headers.append(f"Content-Length: {len(body)}")
        writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body)
        await writer.drain()
        raw = await reader.read()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        raise RuntimeError(f"malformed HTTP response from {path}: {raw!r}")
    status = int(raw[:sep].split(b"\r\n", 1)[0].decode("iso-8859-1").split(" ", 2)[1])
    resp_body = raw[sep + 4 :]
    data = json.loads(resp_body.decode("utf-8")) if resp_body else {}
    if status >= 400:
        raise RuntimeError(data.get("error", f"HTTP {status} from {path}"))
    return data


async def signal(name: str, payload: object = None) -> dict:
    return await _post(f"/signal/{quote(name, safe='')}", payload)


class _Network:
    async def clog_link(self, src: str, dst: str, *, duration_ms: int) -> dict:
        return await _post(
            "/sim/clog-link",
            {"from": src, "to": dst, "duration_ms": int(duration_ms)},
        )

    async def unclog(self) -> dict:
        return await _post("/sim/unclog", {})


class _Sim:
    def __init__(self) -> None:
        self.network = _Network()

    async def status(self) -> dict:
        return await _post("/sim/status", {})

    async def net_events(self, *, since: int = 0, limit: int = 256) -> dict:
        return await _post("/sim/net-events", {"since": int(since), "limit": int(limit)})

    async def crash(self, node: str) -> dict:
        return await _post("/sim/crash", {"node": node})

    async def restart(self, node: str) -> dict:
        return await _post("/sim/restart", {"node": node})

    async def pause(self, node: str) -> dict:
        return await _post("/sim/pause", {"node": node})

    async def resume(self, node: str) -> dict:
        return await _post("/sim/resume", {"node": node})

    async def step_clock(self, node: str, *, delta_ms: int) -> dict:
        return await _post("/sim/step-clock", {"node": node, "delta_ms": int(delta_ms)})

    async def set_clock_drift(self, node: str, drift_ppm: int) -> dict:
        return await _post("/sim/set-clock-drift", {"node": node, "drift_ppm": int(drift_ppm)})

    async def report(self, data: object) -> dict:
        return await _post("/sim/report", {"data": data})


sim = _Sim()
