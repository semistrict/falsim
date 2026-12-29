#!/usr/bin/env python3
"""3-VM PostgreSQL + Umami (Next.js + Prisma) + Playwright snapshot-after-login demo.

Loads the 3-tier web stack directly from
`examples/cluster/umami_playwright/compose.yaml` using official multi-arch OCI
images (no Nix or manual EROFS builds required on Linux KVM or macOS HVF):
  - `db`:      `postgres:18-alpine`
  - `app`:     `ghcr.io/umami-software/umami:postgresql-latest`
  - `browser`: built from `examples/cluster/umami_playwright/browser/Dockerfile`
               (`mcr.microsoft.com/playwright/python:v1.58.0-noble` +
               `playwright==1.58.0` + `labwc` + `seatd` for Wayland capture)

Workflow:
  1. Boots Postgres, runs Umami's Prisma migrations + Next.js server, launches
     Chromium, and performs a real UI login (`admin` / `umami`).
  2. Captures ONE whole-cluster snapshot (`c.snapshot("logged-in")`) across all
     3 VMs + the virtual L2 switch while Chromium is already logged in on the
     authenticated dashboard.
  3. Runs 5 isolated Playwright E2E tests from that exact same snapshot using
     in-place dirty-page rollback (`c.restore("logged-in")`) + barrier dispatch
     (`browser.release("dispatch", spec)`), including a live `app <-> db`
     network partition + recovery test - with zero DB truncation scripts, zero
     re-login, and zero Chromium restarts.

Pass `--parallel` (or `FALSIM_PARALLEL_SPECS=1`) to save the logged-in snapshot
and fan out all 5 tests across parallel 3-VM clusters via `Cluster.fan_out`.
"""

import asyncio
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))

from falsim import Cluster

COMPOSE_PATH = Path(__file__).with_name("umami_playwright") / "compose.yaml"

SPECS = [
    "create_website",
    "track_pageview",
    "update_and_delete_website",
    "db_partition_and_recover",
    "clean_isolation",
]


async def run_one_spec(cluster: Cluster, spec: str) -> dict:
    t0 = time.perf_counter()
    browser = cluster.node("browser")
    await browser.release("dispatch", spec)

    if spec == "db_partition_and_recover":
        await browser.wait_signal("db_partition", barrier=True, timeout_ms=30_000)
        await cluster.partition(["db"], ["app", "browser"])
        await browser.release("db_partition")
        await browser.wait_signal("db_heal", barrier=True, timeout_ms=30_000)
        await cluster.heal()
        await browser.release("db_heal")

    done = await browser.wait_signal("pass", timeout_ms=60_000)
    assert done is not None and done.payload == spec, f"expected pass for {spec}, got {done}"
    exit_res = await browser.wait_exit(timeout_ms=30_000)
    assert exit_res["exit_code"] == 0, f"{spec}: browser exited with {exit_res}"
    run = await cluster.finish(verdict="passed")
    return {
        "spec": spec,
        "run_id": run["id"],
        "wall_s": time.perf_counter() - t0,
        "cluster_ms": exit_res["cluster_ns"] / 1e6,
    }


async def main() -> None:
    parallel_specs = "--parallel" in sys.argv or os.environ.get(
        "FALSIM_PARALLEL_SPECS", "0"
    ) in ("1", "true", "yes", "on")

    t0 = time.perf_counter()
    async with Cluster() as c:
        nodes = await c.load_compose(COMPOSE_PATH)
        db = nodes["db"]
        app = nodes["app"]
        browser = nodes["browser"]

        await c.start()
        try:
            await browser.wait_signal("dispatch", barrier=True, timeout_ms=180_000)
            t_boot = time.perf_counter()

            t_snap0 = time.perf_counter()
            snap = await c.snapshot("logged-in")
            t_snap = time.perf_counter() - t_snap0
            print(
                f"[setup] booted Postgres + Umami (Next.js) + Chromium login in "
                f"{t_boot - t0:.2f}s; snapshot={t_snap:.2f}s",
                flush=True,
            )

            if parallel_specs:
                with tempfile.TemporaryDirectory(prefix="falsim-umami-snap-") as tmp:
                    snap_path = Path(tmp) / "logged-in.rwcsnap"
                    t_save0 = time.perf_counter()
                    await c.save_snapshot(snap_path, name=snap)
                    t_save = time.perf_counter() - t_save0
                    await c.close()

                    t_fan0 = time.perf_counter()
                    results = await Cluster.fan_out(
                        snap_path,
                        SPECS,
                        run_one_spec,
                        max_workers=int(
                            os.environ.get("FALSIM_FANOUT_WORKERS", str(len(SPECS)))
                        ),
                        name_prefix="umami",
                    )
                    t_fan = time.perf_counter() - t_fan0
                    sum_s = sum(r["wall_s"] for _, r in results)
                    for spec, r in results:
                        print(
                            f"[parallel] {spec:26s} PASS  "
                            f"(run={r['wall_s']:5.2f}s, vtime={r['cluster_ms']:.1f}ms, id={r['run_id']})",
                            flush=True,
                        )
                    print(
                        f"fan-out {len(SPECS)} parallel 3-VM clusters ({len(SPECS)*3} VMs) "
                        f"finished in {t_fan:.2f}s wall (sum={sum_s:.2f}s, "
                        f"{sum_s / t_fan:.2f}x speedup, save_snapshot={t_save*1000:.1f}ms)",
                        flush=True,
                    )
                return

            restore_times = []
            for spec in SPECS:
                t_r0 = time.perf_counter()
                await c.restore(snap)
                t_restore = time.perf_counter() - t_r0
                restore_times.append(t_restore)

                t_test0 = time.perf_counter()
                await browser.release("dispatch", spec)

                if spec == "db_partition_and_recover":
                    await browser.wait_signal("db_partition", barrier=True, timeout_ms=30_000)
                    await c.partition(["db"], ["app", "browser"])
                    await browser.release("db_partition")
                    await browser.wait_signal("db_heal", barrier=True, timeout_ms=30_000)
                    await c.heal()
                    await browser.release("db_heal")

                done = await browser.wait_signal("pass", timeout_ms=60_000)
                assert done is not None and done.payload == spec, done
                t_test = time.perf_counter() - t_test0
                print(
                    f"[test] {spec:26s} PASS  (restore={t_restore*1000:6.1f}ms, run={t_test:5.2f}s)",
                    flush=True,
                )

            exit_res = await browser.wait_exit(timeout_ms=30_000)
            assert exit_res["exit_code"] == 0, f"browser exited with {exit_res}"
            run = await c.finish(verdict="passed")
            avg_restore = sum(restore_times) / len(restore_times) * 1000
            vtime_ms = exit_res["cluster_ns"] / 1e6
            print(
                f"recorded cluster {run['id']} ({run['verdict']}) at "
                f"{vtime_ms:.1f}ms virtual time "
                f"(avg restore={avg_restore:.1f}ms across {len(SPECS)} Playwright tests)",
                flush=True,
            )
        except Exception:
            if c._started:
                for name, h in [("db", db), ("app", app), ("browser", browser)]:
                    print(f"\n=== {name} output (tail) ===", file=sys.stderr)
                    for line in (await h.logs(stream="output"))[-30:]:
                        print(line, file=sys.stderr)
            raise


if __name__ == "__main__":
    asyncio.run(main())
