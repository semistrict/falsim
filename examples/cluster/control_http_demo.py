#!/usr/bin/env python3
"""Demonstrates `http://falsim` virtual coordinator signaling, barriers,
partition-immunity, and snapshot branching using the async Python SDK.

Loads the 3-node Python stack from `examples/cluster/control_http/compose.yaml`
(`python:3.13-alpine`, works on both Linux KVM and macOS HVF with zero Nix).

Guest workloads talk plain HTTP to `http://falsim` (10.0.0.254):
  - `GET  http://falsim/meta`             -> node identity & peer list
  - `POST http://falsim/signal/<name>`    -> one-way structured signal
  - `GET  http://falsim/barrier/<name>`   -> synchronous host-released barrier

No character devices, no `/dev/falsim-console`, works for non-root processes,
stays reachable even across `c.partition(...)`, and replays bit-for-bit via
`falsim cluster replay`.
"""

import asyncio
import sys
from pathlib import Path

SDK_DIR = Path(__file__).resolve().parents[2] / "sdk" / "python"
sys.path.insert(0, str(SDK_DIR))

from falsim import Cluster

COMPOSE_PATH = Path(__file__).with_name("control_http") / "compose.yaml"


async def main() -> None:
    async with Cluster() as c:
        await c.load_compose(COMPOSE_PATH)
        await c.start()

        # 1. Wait until all 3 nodes report `ready` via `POST http://falsim/signal/ready`.
        ready_nodes = {}
        while len(ready_nodes) < 3:
            sig = await c.wait_signal("ready", timeout_ms=20_000)
            assert sig is not None
            ready_nodes[sig.node] = sig.json()
        print(f"[host] all 3 nodes signaled ready: {sorted(ready_nodes)}", flush=True)

        # 2. Partition n1 from n2/n3 BEFORE the barrier - prove http://falsim stays reachable!
        await c.partition(["n1"], ["n2", "n3"])

        waiting = set()
        while len(waiting) < 3:
            sig = await c.wait_signal("dispatch", barrier=True, timeout_ms=20_000)
            assert sig is not None
            waiting.add(sig.node)
        print(
            "[host] all 3 nodes blocked at /barrier/dispatch (even while n1 is partitioned!)",
            flush=True,
        )

        # 3. Snapshot while all 3 nodes are parked inside `GET http://falsim/barrier/dispatch`!
        snap = await c.snapshot("at-barrier")

        # Branch A: release with structured JSON payload
        rel_a = await c.release("dispatch", {"cmd": "alpha", "ops": 10})
        assert rel_a["released"] == 3, rel_a
        done_a = {}
        while len(done_a) < 3:
            sig = await c.wait_signal("done", timeout_ms=20_000)
            assert sig is not None
            done_a[sig.node] = sig.json()
        assert all(v["cmd"] == "alpha" and v["ops"] == 10 for v in done_a.values()), done_a
        print(f"[Branch A] all 3 nodes completed: {done_a}", flush=True)

        # 4. Restore back to `at-barrier` and release with a different JSON payload!
        await c.restore(snap)
        rel_b = await c.release("dispatch", {"cmd": "beta", "ops": 25})
        assert rel_b["released"] == 3, rel_b
        done_b = {}
        while len(done_b) < 3:
            sig = await c.wait_signal("done", timeout_ms=20_000)
            assert sig is not None
            done_b[sig.node] = sig.json()
        assert all(v["cmd"] == "beta" and v["ops"] == 25 for v in done_b.values()), done_b
        print(f"[Branch B] all 3 nodes completed: {done_b}", flush=True)

        # Wait for all 3 nodes to exit cleanly.
        exit_res = await c.wait_exit(timeout_ms=10_000)
        assert exit_res["exited"], exit_res
        run = await c.finish(verdict="passed")
        print(
            f"recorded control-http cluster {run['id']} ({run['verdict']}) at "
            f"{exit_res['cluster_ns'] / 1e6:.1f}ms VT",
            flush=True,
        )


if __name__ == "__main__":
    asyncio.run(main())
