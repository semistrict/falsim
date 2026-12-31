#!/usr/bin/env python3
"""Serve the viewer and render reference frames for offsets posted by the client."""

from __future__ import annotations

import json
import os
import queue
import shutil
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, "/build")
from guest_common import (
    bootstrap_playwright_env,
    chromium_launch_args,
    pack_dir_to_tar,
    report_capture,
)

bootstrap_playwright_env()
from playwright.sync_api import sync_playwright

OFFSETS = queue.Queue()
READY = threading.Event()
STATIC_FILES: dict[str, tuple[str, str]] = {
    "/": ("/build/markdown_page.html", "text/html; charset=utf-8"),
    "/reference": ("/build/markdown_page.html", "text/html; charset=utf-8"),
    "/client": ("/build/client_viewer.html", "text/html; charset=utf-8"),
    "/styles.css": ("/build/styles.css", "text/css; charset=utf-8"),
    "/reference_helper.js": ("/build/reference_helper.js", "application/javascript; charset=utf-8"),
    "/client_viewer.js": ("/build/client_viewer.js", "application/javascript; charset=utf-8"),
}

SCROLL_STATE = {"seq": 0, "scrollY": 0.0}
SCROLL_LOCK = threading.Lock()
SERVER_RENDER_DELAY_MS = int(os.environ.get("SERVER_RENDER_DELAY_MS", "0"))


class ScrollAppHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            if not READY.is_set():
                self._send_bytes(503, "text/plain", b"starting")
                return
            self._send_bytes(200, "application/json", json.dumps(self.server.max_scroll_y).encode())
            return
        entry = STATIC_FILES.get(parsed.path)
        if entry is not None:
            file_path, content_type = entry
            self._send_bytes(200, content_type, Path(file_path).read_bytes())
            return
        self._send_bytes(404, "text/plain; charset=utf-8", b"not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/offsets":
            offsets = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self._send_bytes(200, "application/json", b"{}")
            OFFSETS.put(offsets)
            return
        if parsed.path != "/api/scroll":
            self._send_bytes(404, "text/plain; charset=utf-8", b"not found")
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        seq = int(payload.get("seq", 0))
        scroll_y = float(payload.get("scrollY", 0.0))

        if SERVER_RENDER_DELAY_MS > 0:
            time.sleep(SERVER_RENDER_DELAY_MS / 1000.0)

        with SCROLL_LOCK:
            if seq >= SCROLL_STATE["seq"]:
                SCROLL_STATE["seq"] = seq
                SCROLL_STATE["scrollY"] = scroll_y
            reply = {
                "seq": SCROLL_STATE["seq"],
                "serverScrollY": SCROLL_STATE["scrollY"],
            }
        self._send_bytes(200, "application/json", json.dumps(reply).encode("utf-8"))


def main() -> None:
    port = int(os.environ.get("SERVER_PORT", "8000"))
    width = int(os.environ.get("VIEWPORT_W", "960"))
    height = int(os.environ.get("VIEWPORT_H", "720"))

    httpd = ThreadingHTTPServer(("0.0.0.0", port), ScrollAppHandler)
    httpd.daemon_threads = True
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()
    print(f"HTTP_READY:0.0.0.0:{port}", flush=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(
            channel="chromium",
            headless=True,
            args=chromium_launch_args(width, height, wayland=False),
        )
        context = browser.new_context(
            viewport={"width": width, "height": height},
            device_scale_factor=1,
        )
        page = context.new_page()
        page.goto(f"http://127.0.0.1:{port}/reference", wait_until="networkidle", timeout=30_000)
        page.evaluate("() => window.__scrollRef.waitReady()")
        max_scroll_y = int(page.evaluate("() => window.__scrollRef.maxScrollY()"))
        print(f"SERVER_CHROMIUM_READY:max_scroll_y={max_scroll_y}", flush=True)
        httpd.max_scroll_y = max_scroll_y
        READY.set()
        offsets = OFFSETS.get(timeout=240)

        out_dir = Path("/tmp/server_out")
        if out_dir.exists():
            shutil.rmtree(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        for ox, oy in offsets:
            ox_i = int(round(ox))
            oy_i = int(round(oy))
            page.evaluate("([x, y]) => window.__scrollRef.scrollToOffset(x, y)", [ox_i, oy_i])
            page.screenshot(path=str(out_dir / f"ref_{ox_i}_{oy_i}.png"), type="png")

        tar_path = Path("/tmp/server_frames.tar")
        pack_dir_to_tar(out_dir, tar_path)
        print(f"SERVER_REFS_CAPTURED:{len(offsets)}", flush=True)
        with SCROLL_LOCK:
            last_seq = SCROLL_STATE["seq"]
            last_scroll_y = SCROLL_STATE["scrollY"]
        Path("/tmp/server_info.json").write_text(json.dumps({
            "count": len(offsets), "tar": str(tar_path), "server_seq": last_seq,
            "server_scroll_y": last_scroll_y,
        }))
        report_capture("server")
        browser.close()

    httpd.shutdown()


if __name__ == "__main__":
    main()
