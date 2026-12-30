"""Exercise snapshot references through separate gRPC servers in one project."""

import asyncio
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class EntryStoreTest(unittest.TestCase):
    def test_cache_clear_preserves_recording_and_immutable_fork(self) -> None:
        if not Path("/dev/kvm").exists() or not all(
            os.environ.get(key) for key in ("FALSIM_BIN", "FALSIM_KERNEL", "FALSIM_INITRD")
        ):
            self.skipTest("requires KVM and guest artifacts")
        from falsim import Cluster

        async def exercise() -> None:
            entry = Path("suite.py")
            entry.touch()
            key = "input/a"
            opts = dict(entry_point=entry, dedicated=True)

            def fresh():
                cluster = Cluster(**opts)
                cluster.add_node("main", ["/bin/sh", "-c", "echo ready"], role="driver")
                return cluster

            async with fresh() as cold:
                self.assertFalse((await cold.start(snapshot_cache_key=key))["cache_hit"])
                await cold.advance(ms=1)
                snap = await cold.snapshot("ready", cache_key=key, persist=True)
                await cold.wait_exit()
                recording = await cold.finish()
                self.assertEqual(recording["verdict"], "passed")

            async with fresh() as warm:
                status = await warm.start(snapshot_cache_key=key)
                self.assertTrue(status["cache_hit"])
                self.assertEqual(status["tree_snapshot_id"], snap)
                await warm.wait_exit()
                self.assertEqual((await warm.finish())["trace_hash"], recording["trace_hash"])

            async with fresh() as reset:
                status = await reset.start(snapshot_cache_key=key, clear_snapshot_cache=True)
                self.assertFalse(status["cache_hit"])
                await reset.wait_exit()
                await reset.finish()
                self.assertTrue((await reset.replay(recording["id"]))["identical"])

            async with await Cluster.from_snapshot(tree_snapshot_id=snap, **opts) as fork:
                self.assertEqual(fork.node().name, "main")
                await fork.wait_exit()
                self.assertEqual((await fork.finish())["trace_hash"], recording["trace_hash"])

            stores = list(Path(".falsim").glob("suite.py-*"))
            self.assertEqual(len(stores), 1)
            store = stores[0]
            self.assertEqual({p.name for p in store.iterdir()}, {"falsim.sqlite", "chunks"})
            with closing(sqlite3.connect(store / "falsim.sqlite")) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM snapshot_cache").fetchone(), (0,))
                self.assertGreater(db.execute("SELECT count(*) FROM chunks").fetchone()[0], 0)
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertFalse(Path(".falsim-cache").exists())
            self.assertFalse(Path("oci").exists())

        with tempfile.TemporaryDirectory(prefix="falsim-entry-") as tmp:
            original = os.getcwd()
            try:
                os.chdir(tmp)
                with patch.dict(os.environ, FALSIM_HOME=str(Path(tmp) / "oci")):
                    asyncio.run(exercise())
            finally:
                os.chdir(original)


if __name__ == "__main__":
    unittest.main()
