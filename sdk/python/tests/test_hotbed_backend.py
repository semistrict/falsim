"""Unit tests for the self-contained spec builder and Hotbed L0 HTTP NDJSON backend."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import unittest

SDK_ROOT = Path(__file__).resolve().parents[1]
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from falsim import (
    Cluster,
    ClusterError,
    HotbedBackend,
    estimate_hotbed_mem_bytes,
    extract_probe_sites_from_elf,
    parse_hotbed_override,
)


def _build_minimal_elf_with_sites(records: bytes, *, big_endian: bool = False) -> bytes:
    """Builds a minimal 64-bit ELF containing a `falsim_sites` section."""
    endian = ">" if big_endian else "<"
    shstr = b"\x00.shstrtab\x00falsim_sites\x00"
    data_off = 64
    str_off = data_off + len(records)
    sh_off = (str_off + len(shstr) + 7) & ~7
    buf = bytearray(sh_off + 3 * 64)
    buf[0:6] = b"\x7fELF\x02\x02" if big_endian else b"\x7fELF\x02\x01"
    struct.pack_into(f"{endian}Q", buf, 0x28, sh_off)
    struct.pack_into(f"{endian}H", buf, 0x3A, 64)
    struct.pack_into(f"{endian}H", buf, 0x3C, 3)
    struct.pack_into(f"{endian}H", buf, 0x3E, 1)
    buf[data_off:str_off] = records
    buf[str_off : str_off + len(shstr)] = shstr

    def _hdr(idx: int, name_off: int, off: int, size: int) -> None:
        at = sh_off + idx * 64
        struct.pack_into(f"{endian}I", buf, at, name_off)
        struct.pack_into(f"{endian}Q", buf, at + 0x18, off)
        struct.pack_into(f"{endian}Q", buf, at + 0x20, size)

    _hdr(1, 1, str_off, len(shstr))
    _hdr(2, 11, data_off, len(records))
    return bytes(buf)


class _MockHotbedHandler(BaseHTTPRequestHandler):
    received_requests: list[tuple[str, dict]] = []
    mode: str = "ok"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 -- BaseHTTPRequestHandler signature uses built-in name format
        return

    def do_POST(self) -> None:  # noqa: N802 -- BaseHTTPRequestHandler dispatch requires uppercase HTTP verb method name
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        self.__class__.received_requests.append((self.path, payload))

        if self.__class__.mode == "http_error":
            body = b"bridge unavailable"
            self.send_response(503)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.__class__.mode == "stream_error":
            lines = [
                json.dumps({"type": "started", "run_id": "fsim-err"}),
                json.dumps({"type": "error", "code": "NO_WORKERS", "message": "no bare-metal node"}),
            ]
            body = ("\n".join(lines) + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/explore":
            report = {
                "name": payload["spec"]["name"],
                "mode": payload["options"]["mode"],
                "workers": 8,
                "warm_ms": 50,
                "boot_ms": 20.0,
                "elapsed_ms": 1500,
                "branches_per_sec": 20.0,
                "total_branches": 30,
                "passed": 29,
                "failed": 1,
                "features": 120,
                "points": 90,
                "corpus_size": 12,
                "probes": payload.get("known_probes", []),
                "unreached_probes": [],
                "verdict": "failed",
                "outcomes": [],
            }
            lines = [
                json.dumps({"type": "started", "run_id": "fsim-99", "shards": [{"shard": 0}]}),
                json.dumps({
                    "type": "progress",
                    "branches": 15,
                    "passed": 15,
                    "failed": 0,
                    "branches_per_sec": 18.5,
                    "features": 64,
                    "elapsed_ms": 750,
                }),
                json.dumps({
                    "type": "result",
                    "run_id": "fsim-99",
                    "report": report,
                    "artifacts": {
                        "report.html": "runs/fsim-99/artifacts/report.html",
                        "repro.json": "repro.json",
                    },
                }),
            ]
        elif self.path == "/run":
            lines = [
                json.dumps({"type": "started", "run_id": "fsim-run-1"}),
                json.dumps({
                    "type": "result",
                    "run_id": "fsim-run-1",
                    "report": {"id": "cluster-run-1", "verdict": "passed"},
                    "artifacts": {},
                }),
            ]
        else:
            self.send_response(404)
            self.end_headers()
            return

        body = ("\n".join(lines) + "\n").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 -- BaseHTTPRequestHandler dispatch requires uppercase HTTP verb method name
        if self.path == "/runs/fsim-99/artifacts/report.html":
            body = b"<html>hotbed-scorecard</html>"
        elif self.path == "/runs/fsim-99/artifacts/repro.json":
            body = b'{"version":1,"repro":true}'
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class HotbedBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        _MockHotbedHandler.received_requests = []
        _MockHotbedHandler.mode = "ok"
        self.server = HTTPServer(("127.0.0.1", 0), _MockHotbedHandler)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_uri_refs_preserved_and_to_spec_self_contained(self) -> None:
        c = Cluster("cladefs-suite", mem_mib=512, max_virtual_ms=120_000)
        c.add_node(
            "host1",
            ["/bin/sh", "/run/host.sh"],
            root="cladefs-snap://fsnap-abc123",
            root_hash="cladefs:t1/rootfs@7:deadbeef",
            disk_mib=256,
            files={"/run/host.sh": "#!/bin/sh\necho hi\n"},
        )
        c.add_node(
            "host2",
            ["/bin/sh", "/run/host.sh"],
            root="nbd+unix:///run/hotbed/falsim/r1/rootfs.nbd",
        )
        spec = c.to_spec()
        self.assertEqual(spec["name"], "cladefs-suite")
        self.assertEqual(spec["nodes"][0]["root"], "cladefs-snap://fsnap-abc123")
        self.assertEqual(spec["nodes"][0]["root_hash"], "cladefs:t1/rootfs@7:deadbeef")
        self.assertEqual(
            spec["nodes"][1]["root"], "nbd+unix:///run/hotbed/falsim/r1/rootfs.nbd"
        )

    def test_extract_probe_sites_from_elf_matches_section_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            elf_path = Path(tmp) / "guest-bin"
            # kind 1 = probe, kind 2 = buggify (excluded), kind 4 = max probe (included)
            elf_path.write_bytes(
                _build_minimal_elf_with_sites(
                    b"\x01alpha\x00\x02bug_site\x00\x04max_depth\x00\x01beta\x00\x01alpha\x00"
                )
            )
            self.assertEqual(
                extract_probe_sites_from_elf(elf_path),
                ["alpha", "beta", "max_depth"],
            )

            be_path = Path(tmp) / "guest-bin-be"
            be_path.write_bytes(
                _build_minimal_elf_with_sites(
                    b"\x01alpha\x00\x02bug_site\x00\x04max_depth\x00\x01beta\x00",
                    big_endian=True,
                )
            )
            self.assertEqual(
                extract_probe_sites_from_elf(be_path),
                ["alpha", "beta", "max_depth"],
            )

            bad_path = Path(tmp) / "not-elf"
            bad_path.write_bytes(b"#!/bin/sh\n")
            with self.assertRaises(ClusterError):
                extract_probe_sites_from_elf(bad_path)

    def test_parse_hotbed_override_and_estimate_mem_bytes(self) -> None:
        sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        self.assertEqual(
            parse_hotbed_override(f"https://example.test/falsim#{sha.upper()}", "ov"),
            {"url": "https://example.test/falsim", "sha256": sha},
        )
        self.assertEqual(
            parse_hotbed_override(
                json.dumps({"url": "https://example.test/k", "sha256": sha, "version": "v0.3.0"}),
                "ov",
            ),
            {"url": "https://example.test/k", "sha256": sha, "version": "v0.3.0"},
        )
        with self.assertRaises(ClusterError):
            parse_hotbed_override("https://example.test/falsim#short", "ov")

        gib = 1024 * 1024 * 1024
        mib = 1024 * 1024
        self.assertEqual(
            estimate_hotbed_mem_bytes({"mem_mib": 128, "nodes": [{"name": "n1"}]}, 1),
            4 * gib,
        )
        self.assertEqual(
            estimate_hotbed_mem_bytes(
                {
                    "mem_mib": 512,
                    "nodes": [
                        {"name": "n1", "mem_mib": 1024, "disk_mib": 512},
                        {"name": "n2", "disk_mib": 256},
                    ],
                },
                4,
            ),
            14_848 * mib,
        )

    def test_cluster_explore_hotbed_backend_streams_progress_and_downloads_artifacts(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                elf_path = Path(tmp) / "svc"
                elf_path.write_bytes(_build_minimal_elf_with_sites(b"\x01lease_ok\x00"))
                html_out = Path(tmp) / "out" / "scorecard.html"
                repro_dir = Path(tmp) / "repros"
                repro_dir.mkdir()
                report_out = Path(tmp) / "out" / "report.json"

                started_events: list[dict] = []
                progress_events: list[dict] = []
                sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                # Notice: falsim_bin points to a nonexistent path to prove the
                # Hotbed backend never spawns `falsim serve` locally.
                c = Cluster(
                    "remote-demo",
                    falsim_bin="/nonexistent/falsim",
                    backend="hotbed",
                    hotbed_url=self.base_url,
                )
                c.add_node("n1", ["/bin/true"], root="cladefs-snap://fsnap-1")
                report = await c.explore(
                    branches=30,
                    shards=4,
                    arch="amd64",
                    node="ubu1",
                    cpus=4,
                    timeout_seconds=900,
                    hotbed_override={"falsim": f"https://example.test/falsim#{sha}"},
                    sites_from=[elf_path],
                    known_probes=["manual_probe"],
                    report_html=html_out,
                    repro_out=repro_dir,
                    report_out=report_out,
                    on_started=started_events.append,
                    on_progress=progress_events.append,
                )
                self.assertEqual(report["total_branches"], 30)
                self.assertEqual(report["failed"], 1)
                self.assertEqual(report["probes"], ["lease_ok", "manual_probe"])
                self.assertEqual(len(started_events), 1)
                self.assertEqual(started_events[0]["run_id"], "fsim-99")
                self.assertEqual(len(progress_events), 1)
                self.assertEqual(progress_events[0]["branches"], 15)
                self.assertEqual(html_out.read_text(), "<html>hotbed-scorecard</html>")
                expected_repro = repro_dir / "repro.json"
                self.assertEqual(expected_repro.read_text(), '{"version":1,"repro":true}')
                self.assertEqual(json.loads(report_out.read_text())["total_branches"], 30)
                self.assertEqual(report["report_html_path"], str(html_out))
                self.assertEqual(report["reproducer_path"], str(expected_repro))

                path, req = _MockHotbedHandler.received_requests[0]
                self.assertEqual(path, "/explore")
                self.assertEqual(req["shards"], 4)
                self.assertEqual(req["arch"], "amd64")
                self.assertEqual(req["node"], "ubu1")
                self.assertEqual(req["cpus"], 4)
                self.assertEqual(req["timeout_seconds"], 900)
                self.assertTrue(req["want_report_html"])
                self.assertTrue(req["want_repro"])
                self.assertEqual(
                    req["override"],
                    {"falsim": {"url": "https://example.test/falsim", "sha256": sha}},
                )
                self.assertEqual(req["known_probes"], ["lease_ok", "manual_probe"])
                self.assertTrue(req["options"]["want_report_html"])
                self.assertTrue(req["options"]["want_repro"])

        asyncio.run(_run())

    def test_cluster_run_spec_hotbed_backend(self) -> None:
        async def _run() -> None:
            c = Cluster(
                "single-run",
                falsim_bin="/nonexistent/falsim",
                backend="hotbed",
                hotbed_url=self.base_url,
            )
            c.add_node("n1", ["/bin/true"], root="cladefs-snap://fsnap-2")
            res = await c.run_spec(seed=9, nemesis_enabled=True)
            self.assertEqual(res["id"], "cluster-run-1")
            self.assertEqual(res["verdict"], "passed")

        asyncio.run(_run())

    def test_hotbed_backend_surfaces_stream_and_http_errors(self) -> None:
        async def _run() -> None:
            hb = HotbedBackend(self.base_url)
            _MockHotbedHandler.mode = "stream_error"
            with self.assertRaises(ClusterError) as ctx:
                await hb.explore({"name": "x", "nodes": []}, {"mode": "guided"})
            self.assertIn("NO_WORKERS", str(ctx.exception))

            _MockHotbedHandler.mode = "http_error"
            with self.assertRaises(ClusterError) as ctx2:
                await hb.explore({"name": "x", "nodes": []}, {"mode": "guided"})
            self.assertIn("503", str(ctx2.exception))

        asyncio.run(_run())

    def test_reports_use_private_transfer_files_even_when_outputs_collide(self) -> None:
        from falsim._proto import cluster_pb2

        paths = []

        def respond(path, output):
            paths.append(path)
            Path(path).write_text(json.dumps({"verdict": "failed"}))
            if output:
                Path(output).write_text(json.dumps({"verdict": "passed"}))
            return cluster_pb2.JsonResponse(json=json.dumps({"report_written": True}))

        class Stub:
            async def Explore(self, req):
                params = json.loads(req.params_json)
                return respond(params["report_transfer_path"], params.get("report_out"))

            async def MergeReports(self, req):
                return respond(req.report_transfer_path, req.out_path)

        class Local:
            is_local_target = True

            async def invoke(self, fn):
                return await fn(Stub())

        async def run():
            c = Cluster("reports", entry_point=__file__)
            c._grpc = Local()
            with tempfile.TemporaryDirectory() as tmp:
                for output in (None, Path(tmp) / "shared.json"):
                    report = await c.explore(spec_path="spec.json", branches=1, report_out=output)
                    self.assertEqual(report["verdict"], "failed")
                    merged = await c.merge_reports(["a.json"], out_path=output)
                    self.assertEqual(merged["verdict"], "failed")

        asyncio.run(run())
        self.assertEqual(len(set(paths)), 4)
        self.assertFalse(any(Path(p).exists() for p in paths))

    def test_local_grpc_forwards_sharding_coverage_and_merge_reports(self) -> None:
        from falsim._proto import cluster_pb2

        seen: list[tuple[str, object]] = []

        class _FakeStub:
            async def Explore(self, req: object) -> object:
                seen.append(("Explore", req))
                return cluster_pb2.JsonResponse(json=json.dumps({"total_branches": 2}))

            async def MergeReports(self, req: object) -> object:
                seen.append(("MergeReports", req))
                return cluster_pb2.JsonResponse(json=json.dumps({"total_branches": 4}))

        class _FakeGrpc:
            is_local_target = True

            async def invoke(self, fn: object) -> object:
                return await fn(_FakeStub())

        c = Cluster.__new__(Cluster)
        c._grpc = _FakeGrpc()
        c._nodes = []
        c._links = []
        c._network = {}
        c._packages = []
        c._faults = []
        c._nemesis = None
        c._seed = 0
        c._epoch = None
        c._slice_us = None

        async def _run() -> None:
            res = await c.explore(
                spec_path="spec.json",
                known_probes=["p1", "p2"],
                shard_index=1,
                shard_count=4,
                report_out="r1.json",
                coverage_out="c1.json",
            )
            self.assertEqual(res["total_branches"], 2)
            explore_params = json.loads(seen[0][1].params_json)
            self.assertEqual(explore_params["known_probes"], ["p1", "p2"])
            self.assertEqual(explore_params["shard_index"], 1)
            self.assertEqual(explore_params["shard_count"], 4)
            self.assertTrue(explore_params["report_out"].endswith("r1.json"))
            self.assertTrue(explore_params["coverage_out"].endswith("c1.json"))

            merged = await c.merge_reports(
                ["r0.json", "r1.json"],
                coverage_paths=["c0.json", "c1.json"],
                repro_paths=["rep0.json"],
                out_path="merged.json",
                report_html="merged.html",
                repro_out="repro.json",
            )
            self.assertEqual(merged["total_branches"], 4)
            mreq = seen[1][1]
            self.assertEqual(len(mreq.report_paths), 2)
            self.assertEqual(len(mreq.coverage_paths), 2)
            self.assertEqual(len(mreq.repro_paths), 1)
            self.assertTrue(mreq.out_path.endswith("merged.json"))
            self.assertTrue(mreq.report_html.endswith("merged.html"))
            self.assertTrue(mreq.repro_out.endswith("repro.json"))

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
