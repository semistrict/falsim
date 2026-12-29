#!/usr/bin/env python3
"""Zero-Playwright, zero-CDP native Wayland Chromium demo driven purely by
Falsim's deterministic paravirtual HID devices (`/dev/input/event0` pointer
+ `/dev/input/event1` keyboard).

Loads the 3-VM web stack from `examples/cluster/wayland_hid/compose.yaml`
(works on Apple Silicon HVF and Linux KVM with zero Nix or manual EROFS builds):
  - `db`:      `postgres:18-alpine`
  - `app`:     `ghcr.io/umami-software/umami:postgresql-latest`
  - `desktop`: `seatd` + `labwc` (`WLR_BACKENDS=drm,libinput`,
               `WLR_RENDERER=pixman`) + plain raw Chromium
               `--ozone-platform=wayland --incognito --kiosk`

Every mouse move, click, and keystroke is recorded as a deterministic cluster
fault so `falsim cluster replay` reproduces the exact pixel-for-pixel execution
and `falsim cluster video --show-input --timestamp` renders a screencast with
cursor, click ripples, and keycast HUD overlaid retroactively.
"""

import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))

from falsim import Cluster

COMPOSE_PATH = Path(__file__).with_name("wayland_hid") / "compose.yaml"


async def main() -> None:
    t0 = time.perf_counter()
    async with Cluster() as c:
        nodes = await c.load_compose(COMPOSE_PATH)
        db = nodes["db"]
        app = nodes["app"]
        desktop = nodes["desktop"]

        await c.start()
        try:
            await desktop.wait_signal("chrome_launched", timeout_ms=150_000)

            # Give Chromium virtual time to paint the Umami /login page.
            t_launch = await c.advance(ms=2500)
            print(
                f"[desktop] Chromium painted /login at {t_launch['cluster_ns']/1e6:.1f}ms VT",
                flush=True,
            )

            async def glide_mouse(
                x0: int, y0: int, x1: int, y1: int, steps: int = 10, step_ms: int = 20
            ) -> None:
                for step in range(1, steps + 1):
                    frac = step / float(steps)
                    eased = frac * frac * (3.0 - 2.0 * frac)
                    gx = int(round(x0 + (x1 - x0) * eased))
                    gy = int(round(y0 + (y1 - y0) * eased))
                    await desktop.mouse_move(gx, gy)
                    await c.advance(ms=step_ms)

            # 1. Glide to Username input (640, 250), click, and type "admin".
            ux, uy = 640, 250
            px, py = 640, 325
            bx, by = 640, 382
            await glide_mouse(180, 140, ux, uy, steps=12, step_ms=20)
            await c.advance(ms=80)
            await desktop.click(ux, uy, move_ms=20, hold_ms=45)
            await c.advance(ms=120)
            await desktop.type_text("admin", delay_ms=45)
            await c.advance(ms=180)

            # 2. Glide to Password input (640, 325), click, and type "umami".
            await glide_mouse(ux, uy, px, py, steps=8, step_ms=20)
            await c.advance(ms=80)
            await desktop.click(px, py, move_ms=20, hold_ms=45)
            await c.advance(ms=120)
            await desktop.type_text("umami", delay_ms=45)
            await c.advance(ms=200)

            # 3. Glide to the blue Login button (640, 382) and click!
            await glide_mouse(px, py, bx, by, steps=8, step_ms=20)
            await c.advance(ms=80)
            await desktop.click(bx, by, move_ms=20, hold_ms=50)

            # Let Umami authenticate against PostgreSQL and render the dashboard!
            t_after = await c.advance(ms=3500)
            print(
                f"[desktop] HID login sequence finished at {t_after['cluster_ns']/1e6:.1f}ms VT",
                flush=True,
            )

            await desktop.wait_signal("done", barrier=True, timeout_ms=15_000)
            await desktop.release("done")
            await desktop.wait_signal("hid_done", timeout_ms=15_000)
            exit_res = await desktop.wait_exit(timeout_ms=15_000)
            assert exit_res["exit_code"] == 0, f"desktop exited with {exit_res}"
            run = await c.finish(verdict="passed")
            print(
                f"recorded HID cluster {run['id']} ({run['verdict']}) in "
                f"{time.perf_counter() - t0:.2f}s wall ({exit_res['cluster_ns']/1e6:.1f}ms VT)",
                flush=True,
            )
        except Exception:
            if c._started:
                for name, h in [("db", db), ("app", app), ("desktop", desktop)]:
                    print(f"\n=== {name} output (tail) ===", file=sys.stderr)
                    for line in (await h.logs(stream="output"))[-30:]:
                        print(line, file=sys.stderr)
            raise


if __name__ == "__main__":
    asyncio.run(main())
