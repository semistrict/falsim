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
import re
import struct
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.request

from .types import ClusterError

ENV_BACKEND = "FALSIM_BACKEND"
ENV_HOTBED_URL = "HOTBED_FALSIM_URL"
ENV_HOTBED_PROGRESS_URL = "HOTBED_PROGRESS_URL"

_KIND_PROBE = 1
_KIND_MAX = 4
_MIB = 1024 * 1024
_GIB = 1024 * 1024 * 1024
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


def resolve_backend(explicit: Optional[str] = None) -> str:
    """Resolves the execution backend (``"local"`` or ``"hotbed"``)."""
    raw = (
        explicit
        if explicit is not None and explicit.strip()
        else os.environ.get(ENV_BACKEND, "local")
    )
    normalized = raw.strip().lower() or "local"
    if normalized not in ("local", "hotbed"):
        raise ClusterError(
            f"unknown Falsim backend {raw!r} (expected 'local' or 'hotbed')"
        )
    return normalized


def resolve_hotbed_url(explicit: Optional[str] = None) -> str:
    """Resolves Hotbed's in-VM Falsim bridge base URL."""
    raw = (
        explicit
        if explicit is not None and explicit.strip()
        else os.environ.get(ENV_HOTBED_URL, "")
    )
    trimmed = raw.strip().rstrip("/")
    if not trimmed:
        raise ClusterError(
            f"{ENV_HOTBED_URL} is not set (required when using backend='hotbed')"
        )
    return trimmed


def parse_hotbed_override(
    raw: Optional[Union[str, Dict[str, Any]]],
    label: str = "override",
) -> Optional[Dict[str, str]]:
    """Parses a Hotbed ``ManagedArtifact`` override from a dict, JSON object
    string, ``URL#SHA256`` shorthand, or ``URL,SHA256`` / ``VERSION,URL,SHA256``."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        sha = str(raw.get("sha256") or "").strip()
        if not sha:
            raise ClusterError(f"{label} must include non-empty 'sha256'")
        out: Dict[str, str] = {
            "url": str(raw.get("url") or "").strip(),
            "sha256": sha,
        }
        ver = str(raw.get("version") or "").strip()
        if ver:
            out["version"] = ver
        return out
    if not isinstance(raw, str):
        raise ClusterError(f"{label} must be a ManagedArtifact dict or string")

    text = raw.strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ClusterError(f"invalid JSON for {label}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ClusterError(f"{label} JSON must be an object")
        return parse_hotbed_override(obj, label)

    if "#" in text:
        url_part, sha_part = text.rsplit("#", 1)
        url = url_part.strip()
        sha = sha_part.strip().lower()
        if not url or not _SHA256_HEX_RE.match(sha):
            raise ClusterError(
                f"{label} requires a valid URL and 64-hex SHA-256 (got {raw!r})"
            )
        return {"url": url, "sha256": sha}

    parts = [p.strip() for p in text.split(",")]
    if len(parts) == 2 and parts[0] and _SHA256_HEX_RE.match(parts[1]):
        return {"url": parts[0], "sha256": parts[1].lower()}
    if len(parts) == 3 and parts[0] and parts[1] and _SHA256_HEX_RE.match(parts[2]):
        return {"version": parts[0], "url": parts[1], "sha256": parts[2].lower()}

    raise ClusterError(
        f"{label} must be JSON, URL#SHA256, URL,SHA256, or VERSION,URL,SHA256 (got {raw!r})"
    )


def normalize_hotbed_overrides(
    override: Optional[Dict[str, Optional[Union[str, Dict[str, Any]]]]],
) -> Optional[Dict[str, Dict[str, str]]]:
    """Normalizes a caller override dict into Hotbed's structured wire schema."""
    if not override:
        return None
    out: Dict[str, Dict[str, str]] = {}
    for key in ("falsim", "kernel", "initrd"):
        parsed = parse_hotbed_override(override.get(key), f"override.{key}")
        if parsed is not None:
            out[key] = parsed
    return out or None


def estimate_hotbed_mem_bytes(spec: Dict[str, Any], jobs: int = 1) -> int:
    """Estimates cgroup v2 ``memory.high`` bytes for a Hotbed L0 Falsim shard."""
    default_mem = int(spec.get("mem_mib") or 256)
    per_worker_mib = 0
    for node in spec.get("nodes") or []:
        if isinstance(node, dict):
            node_mem = node.get("mem_mib")
            per_worker_mib += int(node_mem if node_mem is not None else default_mem)
            per_worker_mib += int(node.get("disk_mib") or 0)
    effective_jobs = max(1, int(jobs or 1))
    est_mib = (per_worker_mib * effective_jobs * 3) // 2 + 1024
    return max(4 * _GIB, min(32 * _GIB, est_mib * _MIB))


def _emit_hotbed_progress_sync(
    status: str,
    percent: Optional[int] = None,
    *,
    url: Optional[str] = None,
    timeout_s: float = 2.0,
) -> None:
    target = (url if url is not None else os.environ.get(ENV_HOTBED_PROGRESS_URL, "")).strip()
    if not target:
        return
    body_obj: Dict[str, Any] = {"status": status}
    if percent is not None:
        body_obj["percent"] = max(0, min(100, int(percent)))
    req = urllib.request.Request(
        target,
        data=json.dumps(body_obj).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s):
            pass
    except Exception:
        # Telemetry is advisory; never fail exploration on progress drops.
        return


async def emit_hotbed_progress(
    status: str,
    percent: Optional[int] = None,
    *,
    url: Optional[str] = None,
    timeout_s: float = 2.0,
) -> None:
    """Sends an advisory progress update to ``$HOTBED_PROGRESS_URL``."""
    await asyncio.to_thread(
        _emit_hotbed_progress_sync,
        status,
        percent,
        url=url,
        timeout_s=timeout_s,
    )


def extract_probe_sites_from_elf(path: Union[str, os.PathLike[str]]) -> List[str]:
    """Reads probe site names from a 64-bit ELF's ``falsim_sites`` section
    (little-endian or big-endian), matching ``falsim_core::coverage::sites_in_elf``."""
    elf_path = Path(path)
    data = elf_path.read_bytes()
    if len(data) < 64 or data[:5] != b"\x7fELF\x02" or data[5] not in (1, 2):
        raise ClusterError(f"{str(elf_path)!r}: not a 64-bit ELF")
    endian = ">" if data[5] == 2 else "<"

    def _span(off: int, length: int) -> bytes:
        end = off + length
        if off < 0 or length < 0 or end > len(data):
            raise ClusterError(
                f"{str(elf_path)!r}: ELF section offset/size extends past end of file"
            )
        return data[off:end]

    shoff = struct.unpack_from(f"{endian}Q", data, 0x28)[0]
    shentsize = struct.unpack_from(f"{endian}H", data, 0x3A)[0]
    shnum = struct.unpack_from(f"{endian}H", data, 0x3C)[0]
    shstrndx = struct.unpack_from(f"{endian}H", data, 0x3E)[0]

    if shentsize < 0x28:
        raise ClusterError(
            f"{str(elf_path)!r}: invalid ELF section header size {shentsize}"
        )
    if shstrndx >= shnum:
        raise ClusterError(f"{str(elf_path)!r}: invalid shstrndx {shstrndx}")

    def _section(index: int) -> Tuple[int, int, int]:
        at = shoff + index * shentsize
        hdr = _span(at, 0x28)
        name_off = struct.unpack_from(f"{endian}I", hdr, 0)[0]
        off = struct.unpack_from(f"{endian}Q", hdr, 0x18)[0]
        size = struct.unpack_from(f"{endian}Q", hdr, 0x20)[0]
        return name_off, off, size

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


def _resolve_artifact_ref(
    artifacts: Dict[str, Any],
    dotted_key: str,
    underscored_key: str,
) -> Optional[str]:
    for key in (dotted_key, underscored_key):
        val = artifacts.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _resolve_repro_dest(dest: Union[str, os.PathLike[str]]) -> Path:
    dest_path = Path(dest)
    if dest_path.is_dir():
        return dest_path / "repro.json"
    return dest_path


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
        *,
        on_started: Optional[Callable[[Dict[str, Any]], Any]] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], Any]] = None,
        forward_progress: Union[bool, Dict[str, Any]] = False,
        default_label: str = "falsim",
        default_budget_ms: Optional[int] = None,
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

        fwd_cfg: Optional[Dict[str, Any]] = (
            {}
            if forward_progress is True
            else (forward_progress if isinstance(forward_progress, dict) else None)
        )
        fwd_label = str((fwd_cfg or {}).get("label") or default_label)
        fwd_url = (fwd_cfg or {}).get("url")
        fwd_budget_ms = (fwd_cfg or {}).get("budget_ms", default_budget_ms)
        fwd_min_interval_s = max(0.0, float((fwd_cfg or {}).get("min_interval_ms", 10_000)) / 1000.0)
        last_fwd_t = 0.0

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
                    if fwd_cfg is not None:
                        await emit_hotbed_progress(
                            f"{fwd_label}: started ({run_id or 'pending'})", 0, url=fwd_url
                        )
                    if on_started is not None:
                        res = on_started(ev)
                        if inspect.isawaitable(res):
                            await res
                elif ev_type == "progress":
                    if fwd_cfg is not None:
                        now = time.monotonic()
                        if now - last_fwd_t >= fwd_min_interval_s:
                            last_fwd_t = now
                            elapsed_ms = float(ev.get("elapsed_ms") or 0)
                            pct = (
                                min(99, int((elapsed_ms / float(fwd_budget_ms)) * 100))
                                if fwd_budget_ms and float(fwd_budget_ms) > 0
                                else None
                            )
                            await emit_hotbed_progress(
                                f"{fwd_label}: {ev.get('branches', 0)} branches "
                                f"({float(ev.get('branches_per_sec') or 0):.1f}/s, "
                                f"{ev.get('features', 0)} feat)",
                                pct,
                                url=fwd_url,
                            )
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
                    if fwd_cfg is not None:
                        await emit_hotbed_progress(
                            f"{fwd_label}: completed ({run_id or 'done'})", 100, url=fwd_url
                        )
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
        arch: Optional[str] = None,
        node: Optional[str] = None,
        mem_bytes: Optional[int] = None,
        cpus: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        want_report_html: Optional[bool] = None,
        want_repro: Optional[bool] = None,
        override: Optional[Dict[str, Optional[Union[str, Dict[str, Any]]]]] = None,
        report_out: Optional[Union[str, os.PathLike[str]]] = None,
        report_html: Optional[Union[str, os.PathLike[str]]] = None,
        repro_out: Optional[Union[str, os.PathLike[str]]] = None,
        on_started: Optional[Callable[[Dict[str, Any]], Any]] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], Any]] = None,
        forward_progress: Union[bool, Dict[str, Any]] = False,
    ) -> Dict[str, Any]:
        """Submits an exploration spec to ``POST /explore``, downloads
        requested local artifacts, and returns the ``ExploreReport`` dict."""
        if any(n.get("mounts") for n in spec.get("nodes", [])):
            raise ClusterError("VirtioFS source mounts require backend='local'")
        request_payload: Dict[str, Any] = {
            "spec": spec,
            "options": dict(options),
            "known_probes": list(known_probes),
            "shards": max(1, int(shards)),
        }
        if arch is not None and arch.strip():
            request_payload["arch"] = arch.strip()
        if node is not None and node.strip():
            request_payload["node"] = node.strip()
        if mem_bytes is not None:
            request_payload["mem_bytes"] = int(mem_bytes)
        if cpus is not None:
            request_payload["cpus"] = int(cpus)
        if timeout_seconds is not None:
            request_payload["timeout_seconds"] = int(timeout_seconds)
        eff_want_html = (
            want_report_html
            if want_report_html is not None
            else (report_html is not None or bool(options.get("want_report_html")))
        )
        eff_want_repro = (
            want_repro
            if want_repro is not None
            else (repro_out is not None or bool(options.get("want_repro")))
        )
        if eff_want_html:
            request_payload["want_report_html"] = True
        if eff_want_repro:
            request_payload["want_repro"] = True
        normalized_override = normalize_hotbed_overrides(override)
        if normalized_override is not None:
            request_payload["override"] = normalized_override

        run_id, report, artifacts = await self._post_ndjson_stream(
            "/explore",
            request_payload,
            on_started=on_started,
            on_progress=on_progress,
            forward_progress=forward_progress,
            default_label=f"falsim {spec.get('name') or 'explore'}",
            default_budget_ms=options.get("time_budget_ms"),
        )

        if report_html is not None:
            html_ref = _resolve_artifact_ref(artifacts, "report.html", "report_html")
            if html_ref:
                url = _artifact_url(self.base_url, run_id, html_ref)
                local_path = await asyncio.to_thread(_download_artifact_sync, url, report_html)
                report["report_html_path"] = local_path

        if repro_out is not None:
            repro_ref = _resolve_artifact_ref(artifacts, "repro.json", "repro_json")
            if repro_ref:
                url = _artifact_url(self.base_url, run_id, repro_ref)
                resolved_dest = _resolve_repro_dest(repro_out)
                local_path = await asyncio.to_thread(_download_artifact_sync, url, resolved_dest)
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
        arch: Optional[str] = None,
        node: Optional[str] = None,
        mem_bytes: Optional[int] = None,
        cpus: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        override: Optional[Dict[str, Optional[Union[str, Dict[str, Any]]]]] = None,
        on_started: Optional[Callable[[Dict[str, Any]], Any]] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], Any]] = None,
        forward_progress: Union[bool, Dict[str, Any]] = False,
    ) -> Dict[str, Any]:
        """Submits a single-branch cluster run to ``POST /run``."""
        wire_opts = dict(options or {})
        if any(n.get("mounts") for n in spec.get("nodes", [])):
            raise ClusterError("VirtioFS source mounts require backend='local'")
        request_payload: Dict[str, Any] = {
            "spec": spec,
            "options": wire_opts,
        }
        if arch is not None and arch.strip():
            request_payload["arch"] = arch.strip()
        if node is not None and node.strip():
            request_payload["node"] = node.strip()
        if mem_bytes is not None:
            request_payload["mem_bytes"] = int(mem_bytes)
        if cpus is not None:
            request_payload["cpus"] = int(cpus)
        if timeout_seconds is not None:
            request_payload["timeout_seconds"] = int(timeout_seconds)
        normalized_override = normalize_hotbed_overrides(override)
        if normalized_override is not None:
            request_payload["override"] = normalized_override

        _, report, _ = await self._post_ndjson_stream(
            "/run",
            request_payload,
            on_started=on_started,
            on_progress=on_progress,
            forward_progress=forward_progress,
            default_label=f"falsim {spec.get('name') or 'run'}",
            default_budget_ms=wire_opts.get("wall_timeout_ms"),
        )
        return report
