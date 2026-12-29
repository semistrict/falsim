#!/usr/bin/env python3
"""Deterministic 3-node Apache Cassandra 6.0 (CEP-15 Accord) protocol stress test.

Loads the 4-VM cluster from `examples/cluster/cassandra_accord/compose.yaml`
(Apache Cassandra 6.0-alpha2 on Temurin 17 + `python:3.13-alpine` CQLv4 driver,
works on both Linux KVM and macOS HVF with zero Nix or manual EROFS builds).

Boots three real Apache Cassandra 6.0-alpha2 VMs with Accord enabled
(`accord.enabled: true`, `storage_compatibility_mode: NONE`, `RF=3`) and slight
inter-node clock skew (`0ms`, `+15ms`, `-10ms`) + clock drift (`0`, `+200ppm`,
`-200ppm`), plus a zero-dependency multi-threaded Python CQLv4 driver that
exercises strict-serializable, conflicting, 3-partition Accord transactions
across two tables (`bank.accounts` + `bank.txlog`):

  Setup (paid once, then snapshotted):
      Creates `bank.accounts` and `bank.txlog` with `transactional_mode = 'full'`,
      seeds alice/bob/carol = 1000 each, and captures a whole-cluster snapshot
      (`cluster-ready`) of all 3 JVMs, the driver VM, and the virtual L2 switch.

  Branch A (from `cluster-ready`) - Mid-flight minority partition + lossy link + heal:
      Isolates `node3` and injects 5% packet loss, 2% duplication, and 3 ms
      jitter on `node1 <-> node2` while transactions are actively in flight,
      verifies the 2-node slow-path quorum keeps committing, heals mid-storm,
      and verifies linearizable catch-up directly on `node3` (`nodes=3`).

  Branch B (`c.restore("cluster-ready")`, zero JVM reboot) - Mid-flight
      asymmetric partition -> hard coordinator crash:
      Rewinds all 3 JVMs and the virtual switch back to `cluster-ready`,
      injects an asymmetric partition (`node1 -> node2` blocked while
      `node2 -> node1` stays open) mid-storm, then hard-crashes `node3`
      mid-flight and verifies the surviving 2-node Accord quorum completes all
      transactions with exact conservation (`total == 3000`, `nodes=2`).

Run with:
    python3 examples/cluster/cassandra_accord.py

Or explore perturbed schedules/nemesis faults automatically:
    falsim cluster check --schedules 4 --nemesis -- python3 examples/cluster/cassandra_accord.py
"""

import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python"))

from falsim import Cluster

COMPOSE_PATH = Path(__file__).with_name("cassandra_accord") / "compose.yaml"


async def main() -> None:
    t0 = time.perf_counter()
    async with Cluster() as c:
        nodes = await c.load_compose(COMPOSE_PATH)
        node_handles = [nodes["node1"], nodes["node2"], nodes["node3"]]
        client = nodes["client"]

        await c.start()
        try:
            await client.wait_signal("cluster_3_nodes_joined", timeout_ms=240_000)
            await client.wait_signal("cluster_ready", barrier=True, timeout_ms=60_000)
            t_boot = time.perf_counter()

            snap_ready = await c.snapshot("cluster-ready")
            t_snap = time.perf_counter()

            # === Branch A: Mid-flight minority partition + lossy/jittery quorum link + heal ===
            await client.release("cluster_ready")
            await client.wait_signal("storm_in_flight", timeout_ms=60_000)
            await c.partition(["node3"], ["node1", "node2", "client"])
            await c.set_link(
                "node1",
                "node2",
                latency_ms=8,
                jitter_ms=3,
                drop_ppm=50_000,
                duplicate_ppm=20_000,
            )

            await client.wait_signal("storm_mid", timeout_ms=90_000)
            await c.heal()
            await c.set_link(
                "node1",
                "node2",
                latency_ms=2,
                jitter_us=300,
                drop_ppm=0,
                duplicate_ppm=0,
            )

            conv_a = await client.wait_signal("convergence", timeout_ms=90_000)
            assert conv_a is not None and conv_a.json()["nodes"] == 3, (
                f"Branch A expected 3 converged nodes: {conv_a}"
            )
            await client.wait_signal("accord_all_ok", timeout_ms=30_000)
            t_branch_a = time.perf_counter()
            print(f"[Branch A] {conv_a.payload} ({t_branch_a - t_snap:.2f}s wall)", flush=True)

            # === Rewind to `cluster-ready` (zero JVM reboot!) ===
            await c.restore(snap_ready)
            t_restore = time.perf_counter()

            # === Branch B: Mid-flight asymmetric partition -> hard crash of node3 ===
            await client.release("cluster_ready")
            await client.wait_signal("storm_in_flight", timeout_ms=60_000)
            await c.partition(["node1"], ["node2"], symmetric=False)

            await client.wait_signal("storm_mid", timeout_ms=90_000)
            await c.heal()
            await node_handles[2].crash()

            conv_b = await client.wait_signal("convergence", timeout_ms=90_000)
            assert conv_b is not None and conv_b.json()["nodes"] == 2, (
                f"Branch B expected 2 surviving nodes: {conv_b}"
            )
            await client.wait_signal("accord_all_ok", timeout_ms=30_000)
            res = await client.wait_exit(timeout_ms=10_000)
            assert res["exited"] and res["exit_code"] == 0, res
            t_branch_b = time.perf_counter()
            print(
                f"[Branch B] {conv_b.payload} ({t_branch_b - t_restore:.2f}s wall; "
                f"restore={t_restore - t_branch_a:.2f}s)",
                flush=True,
            )

            fin = await c.finish()
            print(
                f"recorded cluster {fin['id']} ({fin['verdict']}) "
                f"at {res['cluster_ns'] / 1e6:.1f}ms virtual time "
                f"(boot={t_boot - t0:.1f}s, branch_a={t_branch_a - t_snap:.1f}s, "
                f"branch_b={t_branch_b - t_restore:.1f}s)"
            )
        except Exception:
            for h in [*node_handles, client]:
                all_out = await h.logs(stream="output")
                errs = [l for l in all_out if "ERROR" in l or "Exception" in l or "WARN" in l][-15:]
                out = all_out[-25:]
                print(f"\n=== {h.name} errors/warns ===", file=sys.stderr)
                for line in errs:
                    print(line, file=sys.stderr)
                print(f"=== {h.name} output (tail) ===", file=sys.stderr)
                for line in out:
                    print(line, file=sys.stderr)
            raise


if __name__ == "__main__":
    asyncio.run(main())
