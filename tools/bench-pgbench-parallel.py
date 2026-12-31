#!/usr/bin/env python3
"""Run concurrent pgbench forks on shared and independent entry stores."""

import argparse
import asyncio
import json
import os
import re
import shutil
import time
from contextlib import AsyncExitStack, chdir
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


def cluster_for(folder, mem, binary):
    with chdir(folder):
        cluster = Cluster(
            "pgbench", mem_mib=mem, seed=42, epoch=1780000000,
            **dict(OPTIONS, falsim_bin=str(binary)),
        )
        cluster.add_node(
            "db", ["/bin/sh", "/bench.sh", "/data", "parallel"],
            image="docker-daemon:postgres:18-alpine", role="driver", uid=70, gid=70,
            files={
                "/bench.sh": (HERE / "bench-pgbench.sh").read_text(),
                "/worker.sh": (HERE / "bench-pgbench-worker.sh").read_text(),
            },
            mounts=[{"source": folder / "src", "target": "/data"}],
        )
    return cluster


async def prepare(folder, mem, binary=BIN):
    folder.mkdir()
    (folder / ENTRY).touch()
    (folder / "src").mkdir()
    (folder / "memory").write_text(str(mem))
    with chdir(folder):
        async with cluster_for(folder, mem, binary) as cluster:
            run = await cluster.run_fork_tree(cache_key="initialized")
            if run["verdict"] != "passed" or len(run["branches"]) != 1:
                raise RuntimeError(run)


async def worker(cluster, mode, seed):
    start = time.monotonic_ns()
    run = await cluster.run_fork_tree(
        cache_key="initialized", branches_override=[f"{mode}-{seed}"], max_depth=12,
    )
    end = time.monotonic_ns()
    if not run["cache_hit"] or run["verdict"] != "passed":
        raise RuntimeError(run)
    leaf, = run["branches"]
    while leaf.get("children"):
        leaf, = leaf["children"]
    logs = "\n".join(leaf["driver_logs"])
    if "VERIFIED" not in logs:
        raise RuntimeError(f"missing guest verification in {logs[-1000:]}")
    match = re.search(r"history=([0-9a-f]{32})", logs)
    if mode != "read" and not match:
        raise RuntimeError(f"missing history checksum in {logs[-1000:]}")
    return dict(start_ns=start, end_ns=end, seed=seed, snapshots_ns=[],
                history=match[1] if mode != "read" else None)


def resources():
    vm = dict(line.split() for line in Path("/proc/vmstat").read_text().splitlines())
    mem = Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0]
    return {
        "swap_in": int(vm["pswpin"]),
        "swap_out": int(vm["pswpout"]),
        "free_mib": int(mem) // 1024,
    }


async def trial(out, template, binary, n, arm, pair, mode, log):
    folder = out / f"{pair}-{mode}-{n}-{arm}"
    folder.mkdir()
    locations = [folder / str(i) for i in range(n if arm == "separate" else 1)]
    for location in locations:
        shutil.copytree(template, location)
    stores = [next(loc.glob(".falsim/*/falsim.sqlite")).stat().st_ino for loc in locations]
    if len(set(stores)) != len(locations):
        raise RuntimeError("entry stores alias one another")
    mem = int((template / "memory").read_text())
    before = resources()
    clients = []
    start = time.monotonic()
    async with AsyncExitStack() as stack:
        for i in range(n):
            location = locations[i % len(locations)]
            with chdir(location):
                client = cluster_for(location, mem, binary)
                await stack.enter_async_context(client)
                # Start the dedicated server in its own entry store before gather.
                await client.ls()
                clients.append(client)
        forks = await asyncio.gather(*(
            worker(c, mode, pair * 1000 + i + 42) for i, c in enumerate(clients)
        ))
    elapsed = time.monotonic() - start
    duration = (max(f["end_ns"] for f in forks) - min(f["start_ns"] for f in forks)) / 1e9
    hashes = [f["history"] for f in forks]
    if mode != "read" and len(set(hashes)) != n:
        raise RuntimeError("expected a distinct history in every fork")
    if any(any((loc / "src").iterdir()) for loc in [template, *locations]):
        raise RuntimeError("a guest wrote to the host mount")
    row = dict(
        pair=pair, workers=n, arm=arm, mode=mode, seconds=duration, elapsed=elapsed,
        tps=n * 1000 / duration, all_tps=n * 1000 / elapsed, stores=stores,
        before=before, after=resources(), forks=forks, hashes=hashes,
    )
    print(json.dumps(row), file=log, flush=True)
    print(f"{n} {arm} {mode} {duration:.3f}s {row['tps']:.1f} TPS", flush=True)
    return hashes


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
    else:
        template = args.template.resolve() if args.template else out / "template"
        if out.is_relative_to(template):
            parser.error("output must be outside the template directory")
        if not args.template:
            await prepare(template, args.mem)
        templates = {arm: (BIN, template) for arm in ("shared", "separate")}
    with (out / "samples.jsonl").open("w") as log:
        for pair in range(1, args.pairs + 1):
            for i, n in enumerate(args.workers):
                for j, mode in enumerate(args.modes):
                    arms = list(templates)
                    if (pair + i + j) % 2 == 0:
                        arms.reverse()
                    results = []
                    for arm in arms:
                        binary, template = templates[arm]
                        results.append(await trial(out, template, binary, n, arm, pair, mode, log))
                    if results[0] != results[1]:
                        raise RuntimeError("pgbench transaction histories differ between arms")


if __name__ == "__main__":
    asyncio.run(main())
