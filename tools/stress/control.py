"""Minimal stdlib http://falsim control client for stress benchmark guests."""

import asyncio
import base64
import json
import pickle
import sys
from urllib.parse import urlsplit

BASE_URL = "http://falsim"


async def _http_post(path: str, payload: dict) -> dict:
    parsed = urlsplit(BASE_URL)
    host = parsed.hostname or "falsim"
    port = parsed.port or 80
    body = json.dumps(payload).encode("utf-8")
    reader, writer = await asyncio.open_connection(host, port)
    try:
        req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(req)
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
    status_line = raw[:sep].split(b"\r\n", 1)[0].decode("iso-8859-1")
    status = int(status_line.split(" ", 2)[1])
    resp_body = raw[sep + 4 :]
    data = json.loads(resp_body.decode("utf-8")) if resp_body else {}
    if status >= 400:
        raise RuntimeError(data.get("error", f"HTTP {status} from {path}"))
    return data


class _Network:
    async def partition(self, a: str, b: str, *, symmetric: bool = True) -> dict:
        return await _http_post(
            "/sim/partition",
            {"a": [a], "b": [b], "symmetric": bool(symmetric)},
        )

    async def heal(self) -> dict:
        return await _http_post("/sim/heal", {})


class _Sim:
    def __init__(self) -> None:
        self.network = _Network()
        self._pending = None

    async def status(self) -> dict:
        return await _http_post("/sim/status", {})

    async def crash(self, node: str) -> dict:
        return await _http_post("/sim/crash", {"node": node})

    async def restart(self, node: str) -> dict:
        return await _http_post("/sim/restart", {"node": node})

    async def fork(self, fn):
        if self._pending is None:
            calls = []
            self._pending = (calls, asyncio.create_task(self._run_callbacks(calls)))
        calls, task = self._pending
        index = len(calls)
        calls.append(fn)
        item = (await asyncio.shield(task))[index]
        if "error" in item:
            raise RuntimeError(item["error"])
        ok, value = pickle.loads(base64.b64decode(item["result"]))
        if not ok:
            raise value
        return value

    async def _run_callbacks(self, calls):
        self._pending = None
        response = await _http_post("/fork", {"callbacks": len(calls)})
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
        await _http_post(
            "/fork",
            {"result": base64.b64encode(result).decode("ascii")},
        )
        raise RuntimeError("fork child resumed after returning")


sim = _Sim()
