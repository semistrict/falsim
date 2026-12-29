"""Async pure-stdlib HTTP NDJSON backend for Hotbed's L0 bare-metal Falsim bridge.

Activated when ``FALSIM_BACKEND=hotbed`` or ``backend="hotbed"`` is passed to
:class:`falsim.Cluster`. Submits self-contained declarative cluster specs to
``$HOTBED_FALSIM_URL/explore`` (or ``/run``), streams ``application/x-ndjson``
progress updates, downloads requested local artifacts (``repro.json``,
``report.html``) from ``GET /runs/<run_id>/artifacts/<name>``, and returns the
standard exploration report dict without spawning ``falsim cluster serve`` or
requiring local ``/dev/kvm``.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
from pathlib import Path
import struct
import tempfile
import threading
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.request

from .types import ClusterError

ENV_BACKEND = "FALSIM_BACKEND"
ENV_HOTBED_URL = "HOTBED_FALSIM_URL"

_KIND_PROBE = 1
_KIND_MAX = 4


def resolve_backend(explicit: Optional[str] = None) -> str:
    """Resolves the execution backend (``"local"`` or ``"hotbed"``)."""
    raw = explicit if explicit is not None and explicit.strip() else os.environ.get(ENV_BACKEND, "local")
    normalized = raw.strip().lower() or "local"
    if normalized not in ("local", "hotbed"):
        raise ClusterError(
            f"unknown Falsim backend {raw!r} (expected 'local' or 'hotbed')"
        )
    return normalized


def resolve_hotbed_url(explicit: Optional[str] = None) -> str:
    """Resolves Hotbed's in-VM Falsim bridge base URL."""
    raw = explicit if explicit is not None and explicit.strip() else os.environ.get(ENV_HOTBED_URL, "")
    trimmed = raw.strip().rstrip("/")
    if not trimmed:
        raise ClusterError(
            f"{ENV_HOTBED_URL} is not set (required when using backend='hotbed')"
        )
    return trimmed


def extract_probe_sites_from_elf(path: Union[str, os.PathLike[str]]) -> List[str]:
    """Reads probe site names from a 64-bit little-endian ELF's ``falsim_sites``
    section, matching ``falsim_core::coverage::sites_in_elf`` byte-for-byte."""
    elf_path = Path(path)
    data = elf_path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise ClusterError(f"{str(elf_path)!r}: not a little-endian 64-bit ELF")

    def _span(off: int, length: int) -> bytes:
        end = off + length
        if off < 0 or length < 0 or end > len(data):
            raise ClusterError(
                f"{str(elf_path)!r}: ELF section offset/size extends past end of file"
            )
        return data[off:end]

    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    shnum = struct.unpack_from("<H", data, 0x3C)[0]
    shstrndx = struct.unpack_from("<H", data, 0x3E)[0]

    def _section(index: int) -> Tuple[int, int, int]:
        at = shoff + index * shentsize
        hdr = _span(at, 0x28)
        name_off = struct.unpack_from("<I", hdr, 0)[0]
        off = struct.unpack_from("<Q", hdr, 0x18)[0]
        size = struct.unpack_from("<Q", hdr, 0x20)[0]
        return name_off, off, size

    if shstrndx >= shnum:
        raise ClusterError(f"{str(elf_path)!r}: invalid shstrndx {shstrndx}")
    _, strtab_off, strtab_len = _section(shstrndx)
    strtab = _span(strtab_off, strtab_len)

    probes: set[str] = set()
    for i in range(shnum):
        name_off, off, size = _section(i)
        if name_off >= len(strtab):
            continue
        nul = strtab.find(b"\x00", name_off)
        sec_name = strtab[name_off:] if nul == -1 else strtab[name_off:nul]
        if sec_name != b"falsim_sites":
            continue
        sec_data = _span(off, size)
        for record in sec_data.split(b"\x00"):
            if len(record) <= 1:
                continue
            kind = record[0]
            if kind & (_KIND_PROBE | _KIND_MAX):
                probes.add(record[1:].decode("utf-8", errors="replace"))
    return sorted(probes)


def collect_known_probes(
    *,
    known_probes: Optional[Sequence[str]] = None,
    sites_from: Optional[Sequence[Union[str, os.PathLike[str]]]] = None,
) -> List[str]:
    """Combines explicit ``known_probes`` with probe names extracted locally
    from ``sites_from`` ELF binaries."""
    merged: set[str] = set()
    if known_probes:
        for p in known_probes:
            s = str(p)
            if s:
                merged.add(s)
    if sites_from:
        for bin_path in sites_from:
            merged.update(extract_probe_sites_from_elf(bin_path))
    return sorted(merged)


def _artifact_url(base_url: str, run_id: str, artifact_ref: str) -> str:
    trimmed = artifact_ref.strip()
    if trimmed.startswith(("http://", "https://")):
        return trimmed
    clean = trimmed.lstrip("/")
    if clean.startswith("runs/"):
        return f"{base_url}/{clean}"
    return f"{base_url}/runs/{run_id}/artifacts/{clean}"


def _write_bytes_atomic(dest: Union[str, os.PathLike[str]], payload: bytes) -> str:
    dest_path = Path(dest)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest_path.name}.", suffix=".tmp", dir=str(dest_path.parent)
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return str(dest_path)


def _download_artifact_sync(url: str, dest: Union[str, os.PathLike[str]]) -> str:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            status = getattr(resp, "status", 200)
            if status < 200 or status >= 300:
                raise ClusterError(f"GET {url} returned HTTP {status}")
            payload = resp.read()
    except urllib.error.HTTPError as err:
        body = err.read(4096).decode("utf-8", errors="replace").strip()
        raise ClusterError(
            f"downloading Hotbed artifact {url} failed (HTTP {err.code}): {body}"
        ) from err
    except urllib.error.URLError as err:
        raise ClusterError(
            f"downloading Hotbed artifact {url} failed: {err.reason}"
        ) from err
    return _write_bytes_atomic(dest, payload)


class HotbedBackend:
    """Client for Hotbed's L0 bare-metal Falsim HTTP NDJSON bridge."""

    def __init__(self, base_url: Optional[str] = None) -> None:
        self.base_url = resolve_hotbed_url(base_url)

    async def _post_ndjson_stream(
        self,
        path: str,
        payload: Dict[str, Any],
        on_progress: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> Tuple[str, Dict[str, Any], Dict[str, Any]]:
        url = f"{self.base_url}/{path.lstrip('/')}"
        body = json.dumps(payload).encode("utf-8")
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[Tuple[str, Any]] = asyncio.Queue()
        cancel_event = threading.Event()

        def _reader() -> None:
            req = urllib.request.Request(
                url,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/x-ndjson",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=None) as resp:
                    status = getattr(resp, "status", 200)
                    if status < 200 or status >= 300:
                        err_text = resp.read(8192).decode("utf-8", errors="replace").strip()
                        loop.call_soon_threadsafe(
                            queue.put_nowait,
                            ("error", ClusterError(f"POST {url} returned HTTP {status}: {err_text}")),
                        )
                        return
                    while not cancel_event.is_set():
                        raw_line = resp.readline()
                        if not raw_line:
                            break
                        line = raw_line.decode("utf-8", errors="replace").strip()
                        if not line:
                            continue
                        try:
                            ev = json.loads(line)
                        except json.JSONDecodeError as exc:
                            loop.call_soon_threadsafe(
                                queue.put_nowait,
                                ("error", ClusterError(f"invalid NDJSON from {url}: {exc}: {line!r}")),
                            )
                            return
                        loop.call_soon_threadsafe(queue.put_nowait, ("event", ev))
                loop.call_soon_threadsafe(queue.put_nowait, ("eof", None))
            except urllib.error.HTTPError as err:
                err_body = err.read(8192).decode("utf-8", errors="replace").strip()
                err.close()
                loop.call_soon_threadsafe(
                    queue.put_nowait,
                    ("error", ClusterError(f"POST {url} returned HTTP {err.code}: {err_body}")),
                )
            except urllib.error.URLError as err:
                loop.call_soon_threadsafe(
                    queue.put_nowait,
                    ("error", ClusterError(f"POST {url} failed: {err.reason}")),
                )
            except Exception as err:
                loop.call_soon_threadsafe(
                    queue.put_nowait,
                    ("error", ClusterError(f"POST {url} failed: {err}")),
                )

        thread = threading.Thread(target=_reader, name="falsim-hotbed-ndjson", daemon=True)
        thread.start()

        run_id = ""
        final_report: Optional[Dict[str, Any]] = None
        final_artifacts: Dict[str, Any] = {}
        try:
            while True:
                kind, item = await queue.get()
                if kind == "error":
                    raise item
                if kind == "eof":
                    break
                ev = item
                ev_type = ev.get("type")
                if ev_type == "started":
                    rid = ev.get("run_id")
                    if isinstance(rid, str) and rid:
                        run_id = rid
                elif ev_type == "progress":
                    if on_progress is not None:
                        res = on_progress(ev)
                        if inspect.isawaitable(res):
                            await res
                elif ev_type == "result":
                    rid = ev.get("run_id")
                    if isinstance(rid, str) and rid:
                        run_id = rid
                    report = ev.get("report")
                    if not isinstance(report, dict):
                        raise ClusterError(f"Hotbed bridge result missing report dict: {ev!r}")
                    final_report = report
                    artifacts = ev.get("artifacts")
                    if isinstance(artifacts, dict):
                        final_artifacts = artifacts
                elif ev_type == "error":
                    code = ev.get("code")
                    msg = ev.get("message") or "unknown error"
                    prefix = f"[{code}] " if code else ""
                    raise ClusterError(f"Hotbed L0 execution failed: {prefix}{msg}")
        finally:
            cancel_event.set()

        if final_report is None:
            raise ClusterError(f"POST {url} stream ended without a terminal 'result' event")
        return run_id, final_report, final_artifacts

    async def explore(
        self,
        spec: Dict[str, Any],
        options: Dict[str, Any],
        *,
        known_probes: Sequence[str] = (),
        shards: int = 1,
        override: Optional[Dict[str, Optional[str]]] = None,
        report_out: Optional[Union[str, os.PathLike[str]]] = None,
        report_html: Optional[Union[str, os.PathLike[str]]] = None,
        repro_out: Optional[Union[str, os.PathLike[str]]] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> Dict[str, Any]:
        """Submits an exploration spec to ``POST /explore``, downloads
        requested local artifacts, and returns the ``ExploreReport`` dict."""
        override_payload = {
            "falsim": None,
            "kernel": None,
            "initrd": None,
        }
        if override:
            override_payload.update(override)
        request_payload: Dict[str, Any] = {
            "spec": spec,
            "options": dict(options),
            "known_probes": list(known_probes),
            "shards": max(1, int(shards)),
            "override": override_payload,
        }

        run_id, report, artifacts = await self._post_ndjson_stream(
            "/explore", request_payload, on_progress=on_progress
        )

        if report_html is not None:
            html_ref = artifacts.get("report_html")
            if isinstance(html_ref, str) and html_ref:
                url = _artifact_url(self.base_url, run_id, html_ref)
                local_path = await asyncio.to_thread(_download_artifact_sync, url, report_html)
                report["report_html_path"] = local_path

        if repro_out is not None:
            repro_ref = artifacts.get("repro_json")
            if isinstance(repro_ref, str) and repro_ref:
                url = _artifact_url(self.base_url, run_id, repro_ref)
                local_path = await asyncio.to_thread(_download_artifact_sync, url, repro_out)
                report["reproducer_path"] = local_path

        if report_out is not None:
            report_bytes = (json.dumps(report, indent=2) + "\n").encode("utf-8")
            await asyncio.to_thread(_write_bytes_atomic, report_out, report_bytes)

        return report

    async def run(
        self,
        spec: Dict[str, Any],
        options: Optional[Dict[str, Any]] = None,
        *,
        override: Optional[Dict[str, Optional[str]]] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> Dict[str, Any]:
        """Submits a single-branch cluster run to ``POST /run``."""
        override_payload = {
            "falsim": None,
            "kernel": None,
            "initrd": None,
        }
        if override:
            override_payload.update(override)
        request_payload: Dict[str, Any] = {
            "spec": spec,
            "options": dict(options or {}),
            "override": override_payload,
        }
        _, report, _ = await self._post_ndjson_stream(
            "/run", request_payload, on_progress=on_progress
        )
        return report
