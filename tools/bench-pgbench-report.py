#!/usr/bin/env python3
"""Summarize parallel pgbench samples and optional bpftrace events as CSV."""

import argparse
import csv
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path


def latencies(prefix, values):
    ordered = sorted(values)
    result = {f"{prefix}_count": len(ordered)}
    for p in (50, 95, 99):
        rank = math.ceil(p * len(ordered) / 100)
        result[f"{prefix}_p{p}_ms"] = (
            round(ordered[rank - 1] / 1e6, 3) if rank else None
        )
    return result


def read_events(path):
    events = []
    for line in path.read_text().splitlines():
        if line.startswith(("publish ", "busy ", "checkpoint ")):
            kind, timestamp, pid, elapsed, total = line.split()
            events.append((kind, int(timestamp), int(pid), int(elapsed), int(total)))
    return events


def timings(rows, events):
    forks = [f for row in rows for f in row["forks"]]
    snapshots = [ns for f in forks for ns in f["snapshots_ns"]]
    result = latencies("snapshot", snapshots)
    if events is None:
        return result
    waits, flushes, busy, checkpoints = [], [], [], []
    overlap_ns = 0
    for row in rows:
        start = min(f["start_ns"] for f in row["forks"])
        end = max(f["end_ns"] for f in row["forks"])
        writers = set()
        intervals = []
        wal = []
        for kind, stamp, pid, elapsed, total in events:
            if not start <= stamp <= end:
                continue
            if kind == "publish":
                waits.append(elapsed)
                flushes.append(total)
                writers.add(pid)
                intervals.append((stamp - total, stamp - total + elapsed, stamp, pid))
            elif kind == "busy":
                busy.append(elapsed)
            else:
                checkpoints.append(elapsed)
                wal.append((stamp - elapsed, stamp, pid))
        if row["mode"] != "read" and len(writers) != row["workers"]:
            raise ValueError(f"missing or unrelated writer events for {start}..{end}")
        # Count only checkpoints inside a writer's critical section. Hold
        # intervals for one lock cannot overlap. Each blocked worker counts
        # its own wait, just as it does in the denominator.
        if row["arm"] == "shared":
            for begin, finish, pid in wal:
                if any(
                    owner == pid and acquired <= begin and finish <= released
                    for _, acquired, released, owner in intervals
                ):
                    overlap_ns += sum(
                        max(0, min(acquired, finish) - max(request, begin))
                        for request, acquired, _, _ in intervals
                    )
    worker_ns = sum(f["end_ns"] - f["start_ns"] for f in forks)
    result["lock_wait_pct"] = round(100 * sum(waits) / worker_ns, 3)
    result["busy_pct"] = round(100 * sum(busy) / worker_ns, 3)
    result["wait_during_checkpoint_pct"] = (
        round(100 * overlap_ns / sum(waits), 1)
        if sum(waits) and rows[0]["arm"] == "shared"
        else None
    )
    result.update(latencies("lock_wait", waits))
    result.update(latencies("flush", flushes))
    result.update(latencies("checkpoint", checkpoints))
    return result


def report(samples, events):
    groups = defaultdict(list)
    for row in samples:
        groups[row["mode"], row["workers"], row["arm"]].append(row)
    rates = {k: statistics.median(r["tps"] for r in rows) for k, rows in groups.items()}
    for key, rows in sorted(groups.items()):
        mode, n, arm = key
        tps = rates[key]
        base = rates.get((mode, 1, arm))
        yield {
            "mode": mode,
            "workers": n,
            "arm": arm,
            "trials": len(rows),
            "tps": round(tps, 1),
            "end_to_end_tps": round(statistics.median(r["all_tps"] for r in rows), 1)
            if "all_tps" in rows[0]
            else None,
            "efficiency_pct": round(100 * tps / (base * n), 1) if base else None,
            **timings(rows, events),
            **{
                name: sum(row["after"][name] - row["before"][name] for row in rows)
                for name in ("swap_in", "swap_out")
            },
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("--trace", type=Path)
    args = parser.parse_args()
    events = read_events(args.trace) if args.trace else None
    with args.samples.open() as samples:
        rows = list(report(map(json.loads, samples), events))
    if not rows:
        parser.error("no samples")
    writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)


if __name__ == "__main__":
    main()
