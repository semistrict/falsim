#!/usr/bin/env python3
"""Nested Falsim: run Linux ARM64 `falsim` inside a Falsim L1 VM on Apple Silicon HVF.

Demonstrates two-level deterministic virtualization:
  - L0: macOS Apple Silicon HVF (`nested_kvm=True`, EL2 + platform GICv3).
  - L1: Deterministic ARM64 Linux KVM guest running the real static Linux
        `falsim` binary (`kvm_arm64` backend) against `/dev/kvm`.
  - L2: Falsims running the C examples (`stamp`, `bank`, `counter`,
        `philosophers`, `waiter`, `config`, `test_pool_basic`,
        `test_pool_shutdown`) with inner `falsim replay @ --machine every`.
  - Outer verification: mid-run L0 `snapshot()` / `restore()` and outer
    `c.replay(machine="every")` across the entire nested Falsim session.

Usage:
    FALSIM_KERNEL=target/arm64-guest/Image-nested \\
    FALSIM_INITRD=target/arm64-guest/initrd \\
    uv run --directory sdk/python python ../../examples/cluster/nested_falsim_hvf.py
"""

import asyncio
import json
import os
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from falsim import Cluster

DEFAULT_IMAGE = REPO_ROOT / "target" / "arm64-erofs" / "nested-falsim.erofs"
DEFAULT_BIN = REPO_ROOT / "target" / "release" / "falsim"
GUEST_SCRIPT = Path(__file__).resolve().parent / "nested_falsim" / "run_examples.sh"


async def main() -> None:
    image = os.environ.get("FALSIM_NESTED_FALSIM_IMAGE", str(DEFAULT_IMAGE))
    falsim_bin = os.environ.get("FALSIM_BIN") or (
        str(DEFAULT_BIN) if DEFAULT_BIN.exists() else "falsim"
    )

    async with Cluster(
        "nested-falsim-hvf-demo",
        seed=42,
        epoch=1700000000,
        keyframes=True,
        falsim_bin=falsim_bin,
    ) as c:
        n1 = c.add_node(
            "n1",
            ["/bin/sh", "/tmp/run_examples.sh"],
            role="driver",
            root=image,
            mem_mib=1024,
            nested_kvm=True,
            files={"/tmp/run_examples.sh": GUEST_SCRIPT.read_text()},
        )
        t0 = time.monotonic()
        await c.start()
        await c.advance(ms=800)
        snap = await c.snapshot("mid-nested-falsim")

        await n1.wait_exit(timeout_ms=120_000)
        out1 = await n1.logs()
        wall_s = time.monotonic() - t0

        await c.restore(snap)
        await n1.wait_exit(timeout_ms=120_000)
        out2 = await n1.logs()

        assert any("NESTED_FALSIM_ALL_OK" in line for line in out1), "\n".join(out1[-40:])
        assert out1 == out2, "mid-nested-falsim snapshot/restore output mismatch"

        run = await c.finish(verdict="passed")
        replay = await c.replay(machine="every")
        assert replay["identical"] is True, replay

        print(
            json.dumps(
                {
                    "id": run["id"],
                    "trace_hash": run["trace_hash"],
                    "wall_s": round(wall_s, 2),
                    "snapshot_restore_identical": out1 == out2,
                    "replay_identical": replay["identical"],
                    "keyframes_compared": replay["keyframes_compared"],
                    "tail": out1[-12:],
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    asyncio.run(main())
