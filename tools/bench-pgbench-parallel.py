#!/usr/bin/env python3
"""Run concurrent pgbench forks on shared and independent entry stores."""

import argparse
import asyncio
import json
import os
import re
import shutil
import sqlite3
import time
from contextlib import chdir, closing
from pathlib import Path

from falsim import Cluster

HERE = Path(__file__).resolve().parent
BIN = Path(
    os.environ.get("FALSIM_BIN", HERE.parent / "target/release/falsim")
).resolve()
ENTRY = "bench.json"
OPTIONS = {
    "entry_point": ENTRY,
    "falsim_bin": str(BIN),
    "dedicated": True,
    "clock": "exits",
    "keyframes": False,
}


async def prepare(folder, mem, binary=BIN):
    folder.mkdir()
    with chdir(folder):
        Path(ENTRY).touch()
        Path("src").mkdir()
        cluster = Cluster(
            "pgbench",
            mem_mib=mem,
            seed=42,
            epoch=1780000000,
            echo=True,
            **dict(OPTIONS, falsim_bin=str(binary)),
        )
        cluster.add_node(
            "db",
            ["/bin/sh", "/bench.sh", "/data", "parallel"],
            image="docker-daemon:postgres:18-alpine",
            role="driver",
            uid=70,
            gid=70,
            files={
                "/bench.sh": (HERE / "bench-pgbench.sh").read_text(),
                "/worker.sh": (HERE / "bench-pgbench-worker.sh").read_text(),
            },
            mounts=[{"source": "src", "target": "/data"}],
        )
        try:
            await cluster.start()
            await cluster.wait_signal("start", barrier=True)
            snap = await cluster.snapshot("initialized", persist=True)
        finally:
            await cluster.close()
        (folder / "snap").write_text(snap)
        return snap


def check_store(folder, expected):
    (path,) = folder.glob(".falsim/*/falsim.sqlite")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        count, roots = db.execute(
            "SELECT count(*), count(distinct root) FROM source_heads"
        ).fetchone()
        if count != expected or roots != 1:
            raise RuntimeError(
                f"expected {expected} branches at one root, got {count} and {roots} in {path}"
            )
    return path.stat().st_ino


async def worker(c, mode, seed):
    snapshots = []
    start = time.monotonic_ns()
    await c.release("start", f"{mode}-{seed}")
    if mode == "snapshot":
        for i in range(1, 11):
            label = f"batch{i}"
            await c.wait_signal(label, barrier=True)
            before = time.monotonic_ns()
            await c.snapshot("latest")
            snapshots.append(time.monotonic_ns() - before)
            await c.release(label)
    await c.wait_signal("done", barrier=True)
    return {
        "start_ns": start,
        "end_ns": time.monotonic_ns(),
        "seed": seed,
        "snapshots_ns": snapshots,
    }


async def verify(c, mode):
    await c.release("done")
    await c.wait_signal("verified", barrier=True)
    logs = "\n".join((await c.logs("db"))["lines"])
    marker, count = ("100/100", 10) if mode == "snapshot" else ("1000/1000", 1)
    if logs.count(marker) != count:
        raise RuntimeError(f"missing {count} pgbench completions in {logs[-1000:]}")

    if mode != "read":
        match = re.search(r"history=([0-9a-f]{32})", logs)
        if not match:
            raise RuntimeError(f"missing history checksum in {logs[-1000:]}")
        return match[1]


def resources():
    vm = dict(line.split() for line in Path("/proc/vmstat").read_text().splitlines())
    mem = Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0]
    return {
        "swap_in": int(vm["pswpin"]),
        "swap_out": int(vm["pswpout"]),
        "free_mib": int(mem) // 1024,
    }


async def trial(out, template, n, arm, pair, modes, log):
    print(f"Restoring {n} forks for {arm} pair {pair}", flush=True)
    folder = out / f"{pair}-{n}-{arm}"
    folder.mkdir()
    locations = [folder / str(i) for i in range(1 if arm == "shared" else n)]
    for location in locations:
        shutil.copytree(template, location)
    snap = (template / "snap").read_text()
    clients = []
    try:
        for i in range(n):
            with chdir(locations[i % len(locations)]):
                c = await Cluster.from_snapshot(tree_snapshot_id=snap, **OPTIONS)
            clients.append(c)
        stores = [check_store(loc, n if arm == "shared" else 1) for loc in locations]
        if len(set(stores)) != len(locations):
            raise RuntimeError("entry stores alias one another")
        if len(modes) > 1:
            await asyncio.gather(*(c.snapshot("base") for c in clients))
        for step, mode in enumerate(modes):
            if step:
                await asyncio.gather(*(c.restore("base") for c in clients))
            before = resources()
            tasks = [
                worker(c, mode, pair * 1000 + i + 42) for i, c in enumerate(clients)
            ]
            rows = await asyncio.gather(*tasks)
            after = resources()
            await asyncio.gather(*(verify(c, mode) for c in clients))
            begin = min(r["start_ns"] for r in rows)
            end = max(r["end_ns"] for r in rows)
            duration = (end - begin) / 1e9
            row = {
                "pair": pair,
                "workers": n,
                "arm": arm,
                "mode": mode,
                "seconds": duration,
                "tps": n * 1000 / duration,
                "stores": stores,
                "before": before,
                "after": after,
                "forks": rows,
            }
            print(json.dumps(row), file=log, flush=True)
            print(
                f"{n} {arm} {mode} {duration:.3f}s {row['tps']:.1f} TPS {after}",
                flush=True,
            )
    except Exception:
        if clients:
            print((await clients[0].logs("db"))["lines"][-25:], flush=True)
        raise
    finally:
        await asyncio.gather(*(c.close() for c in clients))
    if any(any((loc / "src").iterdir()) for loc in [template, *locations]):
        raise RuntimeError("a guest wrote to the host mount")


async def compare(out, templates, args, log):
    # Both binaries restore concurrent VMs in a single entry. The storage
    # schema may differ, so each binary initializes its own matching template.
    async def run(pair, mode, n, arm):
        binary, template = templates[arm]
        folder = out / f"{pair}-{mode}-{n}-{arm}"
        shutil.copytree(template, folder)
        snap = (template / "snap").read_text()
        clients = []

        async def boot():
            c = await Cluster.from_snapshot(
                tree_snapshot_id=snap, **dict(OPTIONS, falsim_bin=str(binary))
            )
            clients.append(c)
            return c

        start = time.monotonic()
        try:
            with chdir(folder):
                ordered = await asyncio.gather(*(boot() for _ in range(n)))
            ready = time.monotonic()
            check_store(folder, n)
            before = resources()
            forks = await asyncio.gather(
                *(worker(c, mode, pair * 1000 + i + 42) for i, c in enumerate(ordered))
            )
            after = resources()
            hashes = await asyncio.gather(*(verify(c, mode) for c in ordered))
            if mode != "read" and len(set(hashes)) != n:
                raise RuntimeError("expected a distinct history in every fork")
        finally:
            await asyncio.gather(*(c.close() for c in clients))
        elapsed = time.monotonic() - start
        duration = (
            max(f["end_ns"] for f in forks) - min(f["start_ns"] for f in forks)
        ) / 1e9
        if any((folder / "src").iterdir()):
            raise RuntimeError("a fork modified the host mount")
        row = dict(
            pair=pair,
            workers=n,
            arm=arm,
            mode=mode,
            seconds=duration,
            setup=ready - start,
            elapsed=elapsed,
            tps=n * 1000 / duration,
            all_tps=n * 1000 / elapsed,
            before=before,
            after=after,
            forks=forks,
            hashes=hashes,
        )
        print(json.dumps(row), file=log, flush=True)
        print(
            f"{n} {arm} {mode} {duration:.3f}s {row['tps']:.1f} TPS total {elapsed:.3f}s",
            flush=True,
        )
        return hashes

    for pair in range(1, args.pairs + 1):
        for i, n in enumerate(args.workers):
            for j, mode in enumerate(args.modes):
                arms = list(templates)
                if (pair + i + j) % 2 == 0:
                    arms.reverse()
                a, b = [await run(pair, mode, n, arm) for arm in arms]
                if a != b:
                    raise RuntimeError(
                        "pgbench transaction histories differ across binaries"
                    )


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--template", type=Path)
    parser.add_argument(
        "--baseline",
        type=Path,
        help="compare a second binary with the same workload and entry layout",
    )
    parser.add_argument("--workers", type=int, nargs="+", default=[1, 2, 4, 8, 16])
    parser.add_argument(
        "--modes",
        nargs="+",
        choices=["read", "write", "snapshot"],
        default=["read", "write", "snapshot"],
    )
    parser.add_argument("--pairs", type=int, default=1)
    parser.add_argument("--mem", type=int, default=256)
    args = parser.parse_args()
    if args.pairs < 1 or min(args.workers) < 1:
        parser.error("pairs and worker counts must be positive")
    if len(set(args.workers)) != len(args.workers):
        parser.error("worker counts must be unique")
    out = args.out.resolve()
    out.mkdir(parents=True)
    if args.baseline:
        if args.template:
            parser.error("--baseline prepares both templates")
        templates = {}
        for arm, binary in [("baseline", args.baseline.resolve()), ("candidate", BIN)]:
            folder = out / f"template-{arm}"
            await prepare(folder, args.mem, binary)
            templates[arm] = (binary, folder)
        with (out / "samples.jsonl").open("w") as log:
            await compare(out, templates, args, log)
        return
    if args.template:
        if out.is_relative_to(args.template.resolve()):
            parser.error("output must be outside the template directory")
        template = args.template.resolve()
    else:
        template = out / "template"
        await prepare(template, args.mem)
    with (out / "samples.jsonl").open("w") as log:
        for pair in range(1, args.pairs + 1):
            for index, n in enumerate(args.workers):
                arms = ["shared", "separate"]
                if (index + pair) % 2 == 0:
                    arms.reverse()
                for arm in arms:
                    await trial(out, template, n, arm, pair, args.modes, log)


if __name__ == "__main__":
    asyncio.run(main())
