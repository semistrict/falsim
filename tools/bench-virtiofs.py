#!/usr/bin/env python3
"""Compare inline files and read-only VirtioFS mounts in the Umami Playwright example."""

import argparse
from contextlib import closing
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import statistics
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/umami-playwright"
BIN = Path(os.environ.get("FALSIM_BIN", ROOT / "target/release/falsim")).resolve()


def cluster(*args):
    return json.loads(subprocess.check_output([BIN, "cluster", *args]))


def prepare(out, browser):
    spec = cluster("from-compose", EXAMPLE / "compose.yaml")
    sources = {}
    for node in spec["nodes"]:
        if node["name"] == "browser":
            del node["build"]
            node["display"] = False
            node["image"] = browser
        node["image"] = "docker-daemon:" + node["image"]
        for mount in node.get("mounts", []):
            path = (EXAMPLE / mount["source"]).resolve(strict=True)
            if not mount["read_only"]:
                raise ValueError(f"expected read-only mount at {path}")
            mount["source"] = str(path)
            for source in sorted(path.rglob("*")) if path.is_dir() else [path]:
                if source.is_file():
                    sources[source] = source.read_bytes()
    if not sources:
        raise ValueError("Compose did not produce any source mounts")
    inline = copy.deepcopy(spec)
    for node in inline["nodes"]:
        for mount in node.pop("mounts", []):
            path = Path(mount["source"])
            for source, data in sources.items():
                if not source.is_relative_to(path):
                    continue
                target = Path(mount["target"]) / source.relative_to(path)
                node["files"].append(
                    dict(
                        path=str(target),
                        contents=data.decode(),
                        mode=source.stat().st_mode & 0o7555,
                    )
                )
    images = cluster("pull", "--json", *(node["image"] for node in spec["nodes"]))
    metadata = dict(
        images=images["images"],
        binary=str(BIN),
        sources={
            str(p): hashlib.sha256(data).hexdigest() for p, data in sources.items()
        },
    )
    (out / "inputs.json").write_text(json.dumps(metadata, indent=2))
    return {"inline": inline, "virtiofs": spec}, sources


def run(directory, spec, arm, workers):
    directory.mkdir()
    (directory / "spec.json").write_text(json.dumps(spec))
    cmd = [
        BIN,
        "cluster",
        "run",
        "spec.json",
        "--json",
        "--seed",
        "42",
        "--clock",
        "exits",
        "--epoch",
        "1780000000",
        "--fork-workers",
        str(workers),
    ]
    print(f"Running {directory}", flush=True)
    with (
        (directory / "report.json").open("wb") as stdout,
        (directory / "run.log").open("wb") as stderr,
    ):
        start = time.perf_counter()
        result = subprocess.run(cmd, cwd=directory, stdout=stdout, stderr=stderr)
        elapsed = time.perf_counter() - start
    report = json.loads((directory / "report.json").read_bytes() or b"{}")
    branches = report.get("branches", [])
    if (
        result.returncode
        or report.get("verdict") != "passed"
        or report["cache_hit"]
        or not branches
        or len(branches) != report["total_leaves"]
        or report["passed_leaves"] != len(branches)
        or any(b["verdict"] != "passed" for b in branches)
    ):
        raise RuntimeError(
            f"invalid Playwright run in {directory}, see run.log and report.json"
        )
    (db,) = (directory / ".falsim").glob("*/falsim.sqlite")
    count = size = 0
    for layer in db.with_suffix(".sqlite.sources").glob("*.sqlite"):
        with closing(
            sqlite3.connect(layer.as_uri() + "?mode=ro&immutable=1", uri=True)
        ) as conn:
            objects, length = conn.execute(
                "SELECT count(*), coalesce(sum(length(data)),0) FROM source_objects"
            ).fetchone()
            count += objects
            size += length
    if (arm == "virtiofs") != bool(count):
        raise RuntimeError(f"unexpected source store in {directory}")
    return dict(
        arm=arm,
        seconds=elapsed,
        wall_ms=report["wall_ms"],
        source_objects=count,
        source_object_bytes=size,
        targets=sorted(b["branch"]["target"] for b in branches),
        branch_ms=[b["wall_ms"] for b in branches],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "out", type=Path, help="new output directory for reports and entry stores"
    )
    parser.add_argument("--pairs", type=int, default=2)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--browser", default="falsim-bench-playwright:local")
    args = parser.parse_args()
    if min(args.pairs, args.workers) < 1:
        parser.error("pairs and workers must be positive")
    out = args.out.resolve()
    out.mkdir(parents=True)
    specs, sources = prepare(out, args.browser)
    ratios = []
    targets = None
    with (out / "samples.jsonl").open("w") as samples:
        for pair in range(1, args.pairs + 1):
            times = {}
            for arm in list(specs) if pair % 2 else list(reversed(specs)):
                row = run(out / f"{pair}-{arm}", specs[arm], arm, args.workers)
                if any(p.read_bytes() != data for p, data in sources.items()):
                    raise RuntimeError("source changed during benchmark")
                if targets is not None and row["targets"] != targets:
                    raise RuntimeError("Playwright test selection changed")
                targets = row["targets"]
                times[arm] = row["seconds"]
                row.update(pair=pair, workers=args.workers)
                print(json.dumps(row), file=samples, flush=True)
                print(f"{len(targets)} passed in {times[arm]:.3f}s", flush=True)
            ratios.append(times["virtiofs"] / times["inline"])
    print(
        f"Median paired change {statistics.median(ratios) - 1:+.2%}, "
        f"range {min(ratios) - 1:+.2%} to {max(ratios) - 1:+.2%}"
    )


if __name__ == "__main__":
    main()
