"""Driver verification through cluster serve."""

import os
import tempfile
import unittest
from pathlib import Path

from falsim import Cluster


@unittest.skipUnless(
    Path("/dev/kvm").exists()
    and all(os.environ.get(k) for k in ("FALSIM_BIN", "FALSIM_KERNEL", "FALSIM_INITRD")),
    "requires KVM and guest artifacts",
)
class RecoveryTest(unittest.IsolatedAsyncioTestCase):
    async def test_checked_readback(self):
        tests = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            entry = Path(tmp) / "test.py"
            entry.touch()
            for value, verdict in [("committed", "passed"), ("lost", "failed")]:
                async with Cluster(
                    "recovery", entry_point=str(entry), dedicated=True,
                    epoch=1_700_000_000, max_virtual_ms=15_000, faults=[{"kind": "recover", "at_ms": 3000}],
                ) as cluster:
                    cluster.add_node(
                        "driver", ["python3", "/build/check.py", value], role="driver",
                        image="python:3.13-alpine", mem_mib=256,
                        files={
                            "/build/check.py": (tests / "fixtures/recovery.py").read_text(),
                            **{
                                f"/build/falsim/{name}.py": (tests.parent / "falsim" / f"{name}.py").read_text()
                                for name in ("guest", "cov", "types")
                            },
                        },
                    )
                    run = await cluster.run_fork_tree()
                    self.assertEqual(run["verdict"], verdict, run)
                    replay = await cluster.replay(run["root_cluster_id"], machine="every")
                    self.assertTrue(replay["identical"], replay)

                    for cached in (False, True):
                        report = await cluster.explore(
                            branches=1, jobs=1, seed=42, warm_until_signal="falsim.owner",
                            warm_cache=True, sample_ms=100,
                        )
                        self.assertEqual(bool(report.get("warm_cache_hit")), cached, report)
                        self.assertEqual(report[verdict], 1, report)
