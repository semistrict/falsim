"""The guest event feed survives a saved snapshot and never disturbs replay."""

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
class EventFeedTest(unittest.IsolatedAsyncioTestCase):
    def files(self, script: str) -> dict:
        tests = Path(__file__).resolve().parent
        sdk = {
            f"/build/falsim/{name}.py": (tests.parent / "falsim" / f"{name}.py").read_text()
            for name in ("guest", "cov", "types")
        }
        return {"/build/check.py": (tests / "fixtures" / script).read_text(), **sdk}

    async def test_busy_peers_keep_feed_order_and_replay_exact(self) -> None:
        """A parked feed request must not change how running VMs are scheduled."""
        with tempfile.TemporaryDirectory() as tmp:
            entry = Path(tmp) / "test.py"
            entry.touch()
            async with Cluster(
                "event-feed-race", epoch=1_700_000_000, stop_when="driver",
                entry_point=str(entry), dedicated=True,
            ) as cluster:
                for name, role in [("driver", "driver"), ("peer1", "service"), ("peer2", "service")]:
                    cluster.add_node(
                        name, ["python3", "/build/check.py", name], role=role,
                        image="python:3.13-alpine", mem_mib=256,
                        files=self.files("event_feed_race.py"),
                    )
                await cluster.start()
                await cluster.wait_exit("driver", check=False)
                result = await cluster.finish()
                self.assertEqual(result["verdict"], "passed", result)
                replay = await cluster.replay(result["id"], machine="every")
                self.assertTrue(replay["identical"], replay)

    async def check(self, mode: str) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            entry = Path(tmp) / "test.py"
            entry.touch()
            opts = {"entry_point": str(entry), "dedicated": True}
            async with Cluster("event-feed", epoch=1_700_000_000, **opts) as cluster:
                cluster.add_node(
                    "driver", ["python3", "/build/check.py", mode], role="driver",
                    image="python:3.13-alpine", mem_mib=256,
                    files=self.files("event_feed.py"),
                )
                await cluster.start()
                while not any(s.name == "parked" for s in await cluster.signals()):
                    await cluster.advance(ms=10)
                # Let the guest drain the signal and park well before its deadline.
                await cluster.advance(ms=1000)
                path = await cluster.save_snapshot(Path(tmp) / "parked.sqlite")
                await cluster.wait_exit(check=False)
                original = await cluster.finish()
                replay = await cluster.replay(original["id"])
                self.assertTrue(replay["identical"], replay)

            async with await Cluster.from_snapshot(path, **opts) as restored:
                await restored.wait_exit(check=False)
                result = await restored.finish()
            self.assertEqual(result["verdict"], original["verdict"], result)
            self.assertEqual(result["trace_hash"], original["trace_hash"])
            return result

    async def test_parked_feed_resumes_at_its_deadline(self) -> None:
        result = await self.check("finish")
        self.assertEqual(result["verdict"], "passed", result)

    async def test_abandoned_monitor_fails_after_restore(self) -> None:
        result = await self.check("abandon")
        self.assertEqual(result["verdict"], "failed", result)
        self.assertIn("without finalizing registered properties", str(result))


if __name__ == "__main__":
    unittest.main()
