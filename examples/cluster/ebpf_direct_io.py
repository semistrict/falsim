#!/usr/bin/env python3
"""Kernel-level `O_DIRECT` invariant monitoring with `libbpf-rs` and `/dev/falsim-cov` kfuncs.

Builds the standalone Rust crate in `examples/cluster/ebpf_direct_io`
(`libbpf-rs` + `libbpf-cargo` skeleton embedding `src/bpf/direct_io_guard.bpf.c`),
stages the binary (and its shared libraries, if dynamically linked) into a guest
rootfs, attaches the `fentry` eBPF programs once before `setup_complete`, and
runs `falsim cluster explore` from the warm root snapshot:

    # Catch the deterministic buffered-write violation:
    python3 examples/cluster/ebpf_direct_io.py --mode bug

    # Find the BUGGIFY-gated violation under guided exploration:
    python3 examples/cluster/ebpf_direct_io.py --mode buggify --branches 16

    # Confirm the fixed service passes with zero buffered writes:
    python3 examples/cluster/ebpf_direct_io.py --mode fix --branches 4

    # Or write a cluster spec JSON for the CLI:
    python3 examples/cluster/ebpf_direct_io.py --mode bug --write-spec /tmp/ebpf_direct_io.json
"""

import argparse
import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SDK_DIR = REPO_ROOT / "sdk" / "python"
EXAMPLE_DIR = Path(__file__).with_name("ebpf_direct_io")
sys.path.insert(0, str(SDK_DIR))

LDD_PATH_RE = re.compile(r"(?:=>\s+|^\s*)(/\S+)\s+\(0x[0-9a-fA-F]+\)")


def build_guest(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["cargo", "build", "--release"],
        cwd=EXAMPLE_DIR,
        check=True,
    )
    bin_src = EXAMPLE_DIR / "target" / "release" / "ebpf-direct-io"
    bin_dst = out_dir / "ebpf-direct-io"
    shutil.copy2(bin_src, bin_dst)

    # Copy dynamic shared libraries (if any) into the minimal guest rootfs so
    # the binary runs without requiring a full container base image.
    ldd = subprocess.run(
        ["ldd", str(bin_src)],
        capture_output=True,
        text=True,
        check=False,
    )
    if ldd.returncode == 0:
        for line in ldd.stdout.splitlines():
            m = LDD_PATH_RE.search(line)
            if not m:
                continue
            lib_path = Path(m.group(1))
            if not lib_path.exists():
                continue
            dest = out_dir / lib_path.relative_to("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.exists():
                shutil.copy2(lib_path.resolve(), dest)


def spec(root_dir: Path, mode: str, rounds: int) -> dict:
    """Cluster spec accepted by `falsim cluster explore`."""
    return {
        "name": f"ebpf-direct-io-{mode}",
        "mem_mib": 128,
        "cores": 1,
        "stop_when": "driver",
        "max_virtual_ms": 10_000,
        "slice_us": 5_000,
        "network": {"subnet": "10.0.0.0/24", "latency_us": 500},
        "nodes": [
            {
                "name": "storage",
                "ip": "10.0.0.1",
                "role": "driver",
                "root": str(root_dir),
                "command": ["/ebpf-direct-io", mode, str(rounds)],
                "disk_mib": 16,
                "disk_mount": "/data",
            }
        ],
    }


async def explore(args: argparse.Namespace, root_dir: Path) -> dict:
    from falsim import Cluster

    async with Cluster(
        f"ebpf-direct-io-{args.mode}",
        latency_us=500,
        mem_mib=128,
        stop_when="driver",
        max_virtual_ms=10_000,
        slice_us=5_000,
    ) as c:
        c.add_node(
            "storage",
            ["/ebpf-direct-io", args.mode, str(args.rounds)],
            ip="10.0.0.1",
            role="driver",
            root=root_dir,
            disk_mib=16,
            disk_mount="/data",
        )
        return await c.explore(
            mode="guided",
            warm_until_signal="setup_complete",
            sample_ms=10,
            branches=args.branches,
            seed=args.seed,
            jobs=args.jobs,
            buggify=(args.mode == "buggify"),
            trigger_probes=["ebpf_dio_*"],
            record_failure=True,
        )


def main() -> None:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--mode", choices=["bug", "buggify", "fix"], default="bug")
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--branches", type=int, default=4)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--jobs", type=int, default=1)
    p.add_argument(
        "--root-dir",
        type=Path,
        default=None,
        help="directory for staged guest rootfs (required to keep artifacts with --write-spec)",
    )
    p.add_argument(
        "--write-spec",
        type=Path,
        default=None,
        help="build guest artifacts, write the cluster spec JSON here, and exit",
    )
    args = p.parse_args()

    if args.write_spec:
        root_dir = (
            args.root_dir.resolve()
            if args.root_dir
            else (args.write_spec.resolve().parent / "ebpf_direct_io_root")
        )
        build_guest(root_dir)
        args.write_spec.write_text(
            json.dumps(spec(root_dir, args.mode, args.rounds), indent=2),
            encoding="utf-8",
        )
        print(f"wrote {args.write_spec} (guest rootfs: {root_dir})")
        return

    with tempfile.TemporaryDirectory(prefix="falsim-ebpf-dio-") as tmp:
        root_dir = args.root_dir.resolve() if args.root_dir else Path(tmp)
        build_guest(root_dir)
        report = asyncio.run(explore(args, root_dir))

    fail = report.get("first_failure")
    print(
        json.dumps(
            {
                "mode": args.mode,
                "branches": report["total_branches"],
                "failed": report["failed"],
                "trigger_forks": report.get("trigger_forks"),
                "probes": sorted(report["probes"]),
                "failure_reasons": fail["failure_reasons"] if fail else [],
                "recorded_run_id": report.get("recorded_run_id"),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
