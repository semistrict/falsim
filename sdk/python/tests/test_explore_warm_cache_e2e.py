"""End-to-end Python SDK test for Cluster.explore warm-root caching over
`falsim cluster serve`.

Skips cleanly unless `/dev/kvm`, `FALSIM_BIN`, `FALSIM_KERNEL`, and
`FALSIM_INITRD` are available.
"""

import asyncio
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _e2e_prereqs():
    if not os.path.exists("/dev/kvm"):
        return None
    falsim_bin = os.environ.get("FALSIM_BIN")
    kernel = os.environ.get("FALSIM_KERNEL")
    initrd = os.environ.get("FALSIM_INITRD")
    if not (falsim_bin and kernel and initrd):
        return None
    if not (os.path.isfile(falsim_bin) and os.path.isfile(kernel) and os.path.isfile(initrd)):
        return None
    return falsim_bin


class ExploreWarmCacheE2ETest(unittest.TestCase):
    def test_warm_cache_matches_cold_boot_end_to_end(self) -> None:
        falsim_bin = _e2e_prereqs()
        if falsim_bin is None:
            self.skipTest("requires /dev/kvm, FALSIM_BIN, FALSIM_KERNEL, FALSIM_INITRD")

        from falsim import Cluster

        falsim_bin = str(Path(falsim_bin).resolve())

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="falsim-sdk-warm-cache-") as tmp:
                prev_home = os.environ.get("FALSIM_HOME")
                prev_cwd = Path.cwd()
                os.environ["FALSIM_HOME"] = str(Path(tmp) / "images")
                try:
                    os.chdir(tmp)
                    c = Cluster(
                        "sdk-warm-cache",
                        entry_point="campaign.py",
                        mem_mib=128,
                        cores=1,
                        stop_when="driver",
                        max_virtual_ms=2000,
                        seed=42,
                        epoch=1_700_000_000,
                        falsim_bin=falsim_bin,
                    )
                    c.add_node(
                        "srv",
                        ip="10.0.0.1",
                        role="service",
                        command=["/bin/sh", "-c", "sleep 2"],
                    )
                    c.add_node(
                        "drv",
                        ip="10.0.0.2",
                        role="driver",
                        command=["/bin/sh", "-c", "sleep 0.2; echo drv-done"],
                    )

                    async with c:
                        # Genuinely cold baseline (`jobs=1`, `warm_cache=False`):
                        # no ephemeral sibling snapshot sharing and no cache write.
                        cold = await c.explore(
                            mode="guided",
                            branches=4,
                            warm_ms=100,
                            warm_cache=False,
                            sample_ms=50,
                            seed=42,
                            jobs=1,
                        )
                        self.assertFalse(cold.get("warm_cache_hit"))
                        def warm_count() -> int:
                            databases = list(Path(".falsim").glob("campaign.py-*/falsim.sqlite"))
                            if not databases:
                                return 0
                            self.assertEqual(len(databases), 1)
                            db = sqlite3.connect(f"file:{databases[0]}?mode=rw", uri=True)
                            try:
                                return db.execute("SELECT count(*) FROM warm_roots").fetchone()[0]
                            finally:
                                db.close()

                        self.assertEqual(warm_count(), 0)

                        # Compare identical `jobs=1` guided searches across cold
                        # (`warm_cache=False`), persistent cache populate, and
                        # persistent cache hit so `first_wave` and branch
                        # lineages match identically (#3028).
                        populate = await c.explore(
                            mode="guided",
                            branches=4,
                            warm_ms=100,
                            warm_cache=True,
                            sample_ms=50,
                            seed=42,
                            jobs=1,
                        )
                        self.assertFalse(populate.get("warm_cache_hit"))
                        self.assertEqual(warm_count(), 1)
                        entry = next(Path(".falsim").glob("campaign.py-*"))
                        self.assertTrue(any((entry / "chunks").glob("*.pack")))
                        self.assertFalse(any(path.is_dir() and path.name != "chunks" for path in entry.iterdir()))

                        cached = await c.explore(
                            mode="guided",
                            branches=4,
                            warm_ms=100,
                            warm_cache=True,
                            sample_ms=50,
                            seed=42,
                            jobs=1,
                        )
                        self.assertTrue(
                            cached.get("warm_cache_hit"),
                            f"expected persistent warm-root cache hit, got: {cached}",
                        )

                        # Also verify parallel multi-worker restore hits the
                        # persistent warm-root cache cleanly.
                        cached_multi = await c.explore(
                            mode="guided",
                            branches=4,
                            warm_ms=100,
                            warm_cache=True,
                            sample_ms=50,
                            seed=42,
                            jobs=2,
                        )
                        self.assertTrue(
                            cached_multi.get("warm_cache_hit"),
                            f"expected persistent warm-root cache hit for jobs=2, got: {cached_multi}",
                        )

                    self.assertEqual(warm_count(), 1)
                    self.assertEqual({p.name for p in entry.iterdir()}, {"falsim.sqlite", "chunks"})
                    for label, rep in (
                        ("cold", cold),
                        ("populate", populate),
                        ("cached", cached),
                        ("cached_multi", cached_multi),
                    ):
                        self.assertEqual(
                            rep.get("errors", 0),
                            0,
                            f"{label} run reported branch errors: {rep}",
                        )
                        self.assertEqual(
                            rep["failed"],
                            0,
                            f"{label} run reported failed branches: {rep}",
                        )
                        self.assertEqual(
                            rep["passed"],
                            4,
                            f"{label} run did not pass all 4 branches: {rep}",
                        )

                    cold_lineages = [o["lineage"] for o in cold["outcomes"]]
                    self.assertEqual(
                        cold_lineages,
                        [o["lineage"] for o in populate["outcomes"]],
                        "cold vs populate branch lineages diverged",
                    )
                    self.assertEqual(
                        cold_lineages,
                        [o["lineage"] for o in cached["outcomes"]],
                        "cold vs cached branch lineages diverged",
                    )

                    for key in (
                        "total_branches",
                        "passed",
                        "failed",
                        "features",
                        "points",
                        "corpus_size",
                        "switch_features",
                        "syscall_features",
                    ):
                        self.assertEqual(
                            cold[key],
                            populate[key],
                            f"cold vs populate mismatch on {key}: {cold} vs {populate}",
                        )
                        self.assertEqual(
                            cold[key],
                            cached[key],
                            f"cold vs cached mismatch on {key}: {cold} vs {cached}",
                        )
                finally:
                    os.chdir(prev_cwd)
                    if prev_home is None:
                        os.environ.pop("FALSIM_HOME", None)
                    else:
                        os.environ["FALSIM_HOME"] = prev_home

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
