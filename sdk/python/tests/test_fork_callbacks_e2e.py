"""Guest callback isolation, ordered results, and replay through cluster serve."""

import os
import tempfile
import unittest
from pathlib import Path

from falsim import Cluster


class ForkCallbacksTest(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(
        Path("/dev/kvm").exists()
        and all(os.environ.get(k) for k in ("FALSIM_BIN", "FALSIM_KERNEL", "FALSIM_INITRD")),
        "requires KVM and guest artifacts",
    )
    async def test_run_and_replay(self):
        tests = Path(__file__).resolve().parent
        project = tempfile.TemporaryDirectory()
        self.addCleanup(project.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(project.name)
        ids, traces = [], []
        for entry, workers in [("first.py", 1), ("second.py", 2), ("first.py", 2)]:
            Path(entry).touch()
            async with Cluster(
                "callbacks", entry_point=entry, dedicated=True, stop_when="all",
                keyframes=True, epoch=1_700_000_000,
            ) as cluster:
                cluster.add_node("peer", ["/falsim/tools/bin/sleep", "1"], role="driver")
                cluster.add_node(
                    "svc", ["python3", "/build/check.py"], image="python:3.13-alpine",
                    role="service", mem_mib=256,
                    mounts=[dict(source=tests.parent / "falsim", target="/build/falsim", read_only=True)],
                    files={"/build/check.py": (tests / "fixtures/fork_callbacks.py").read_text()},
                )
                run = await cluster.run_fork_tree(max_workers=workers)
                self.assertEqual(run["verdict"], "passed", run)
                self.assertEqual(run["reports"], [[[2, 2], [0, 2]]])
                ids.append(run["root_cluster_id"])
                traces.append((await cluster.show(ids[-1]))["trace_hash"])
        self.assertNotEqual(ids[0], ids[1])
        self.assertEqual(ids[0], ids[2])
        self.assertTrue(traces[0])
        self.assertEqual(len(set(traces)), 1)
        async with Cluster(dedicated=True) as reader:
            for recording in set(ids):
                replay = await reader.replay(recording, machine="every")
                self.assertTrue(replay["identical"], replay)
