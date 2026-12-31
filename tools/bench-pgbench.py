#!/usr/bin/env python3
"""Compare PostgreSQL tables, indexes and WAL on guest ext4 and writable VirtioFS."""

import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import time

SCRIPT = Path(__file__).resolve().with_suffix(".sh")
BIN = Path(
    os.environ.get("FALSIM_BIN", SCRIPT.parents[1] / "target/release/falsim")
).resolve()
IMAGE = "postgres:18-alpine"


def command(path, arm):
    if arm == "docker":
        return [
            "docker",
            "run",
            "--rm",
            "--user",
            "70:70",
            "--network",
            "none",
            "-v",
            f"{SCRIPT}:/bench.sh:ro",
            "--entrypoint",
            "/bin/sh",
            IMAGE,
            "/bench.sh",
            "/tmp",
        ]
    node = dict(
        name="db",
        role="driver",
        uid=70,
        gid=70,
        image=f"docker-daemon:{IMAGE}",
        command=["/bin/sh", "/bench.sh", "/data"],
        files=[dict(path="/bench.sh", contents=SCRIPT.read_text())],
    )
    if arm == "ext4":
        node.update(disk_mib=256, disk_mount="/data")
    else:
        (path / "src").mkdir()
        node.update(mounts=[dict(source="src", target="/data", read_only=False)])
    spec = dict(name="pgbench", mem_mib=768, nodes=[node], max_virtual_ms=300000)
    (path / "spec.json").write_text(json.dumps(spec))
    return [
        BIN,
        "cluster",
        "run",
        "spec.json",
        "--clock",
        "exits",
        "--no-keyframes",
        "--seed",
        "42",
        "--epoch",
        "1780000000",
        "--timeout",
        "600",
    ]


def run(path, arm):
    path.mkdir()
    cmd = command(path, arm)
    print(f"Running {path}", flush=True)
    markers = {}
    start = time.monotonic()
    with (
        (path / "log").open("wb") as log,
        subprocess.Popen(
            cmd, cwd=path, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        ) as proc,
    ):
        for line in proc.stdout:
            for marker in (b"BENCH_START", b"BENCH_END"):
                if line.strip().endswith(marker):
                    markers[marker] = time.monotonic()
            log.write(line)
            log.flush()
        status = proc.wait()
    total = time.monotonic() - start
    output = (path / "log").read_text()
    if (
        status
        or len(markers) != 2
        or "1000/1000" not in output
        or (arm != "docker" and "verdict: passed" not in output)
    ):
        raise RuntimeError(f"pgbench failed, see {path}/log")
    if arm == "virtiofs" and any((path / "src").iterdir()):
        raise RuntimeError("branch changed the host directory")
    elapsed = markers[b"BENCH_END"] - markers[b"BENCH_START"]
    db_bytes = None
    if arm != "docker":
        (db,) = (path / ".falsim").glob("*/falsim.sqlite")
        db_bytes = db.stat().st_size + sum(
            layer.stat().st_size
            for layer in db.with_suffix(".sqlite.sources").glob("*.sqlite")
        )
    return dict(
        arm=arm,
        pid=proc.pid,
        start_monotonic=markers[b"BENCH_START"],
        end_monotonic=markers[b"BENCH_END"],
        seconds=elapsed,
        tps=1000 / elapsed,
        total_s=total,
        setup_s=markers[b"BENCH_START"] - start,
        recording_db_bytes=db_bytes,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="new output directory")
    parser.add_argument("--pairs", type=int, default=2)
    parser.add_argument(
        "--docker", action="store_true", help="include host Docker as a reference"
    )
    args = parser.parse_args()
    if args.pairs < 1:
        parser.error("pairs must be positive")
    out = args.out.resolve()
    out.mkdir(parents=True)
    images = subprocess.check_output(
        [BIN, "cluster", "pull", "--json", f"docker-daemon:{IMAGE}"]
    )
    (out / "images.json").write_bytes(images)
    changes = []
    with (out / "samples.jsonl").open("w") as samples:
        for pair in range(1, args.pairs + 1):
            times = {}
            arms = ["ext4", "virtiofs"]
            if pair % 2 == 0:
                arms.reverse()
            if args.docker:
                arms.append("docker")
            for arm in arms:
                row = run(out / f"{pair}-{arm}", arm)
                row["pair"] = pair
                print(json.dumps(row), file=samples, flush=True)
                print(f"{row['tps']:.1f} transactions per host second", flush=True)
                times[arm] = row["seconds"]
            changes.append(times["virtiofs"] / times["ext4"] - 1)
    print(f"Median change in transaction time {statistics.median(changes):+.2%}")


if __name__ == "__main__":
    main()
