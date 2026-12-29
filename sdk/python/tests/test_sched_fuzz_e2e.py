"""End-to-end Python SDK test for deterministic guest kernel sched_fuzz_ppm."""

import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

REPO_ROOT = Path(__file__).resolve().parents[3]


def _e2e_prereqs():
    if sys.platform != "linux" or not os.path.exists("/dev/kvm"):
        return None
    falsim_bin = os.environ.get("FALSIM_BIN")
    kernel = os.environ.get("FALSIM_KERNEL")
    initrd = os.environ.get("FALSIM_INITRD")
    if not (falsim_bin and kernel and initrd):
        return None
    if not (
        os.path.isfile(falsim_bin)
        and os.path.isfile(kernel)
        and os.path.isfile(initrd)
    ):
        return None
    return falsim_bin


class SchedFuzzSdkE2ETest(unittest.TestCase):
    def test_sdk_explore_sched_fuzz_ppm_e2e(self) -> None:
        falsim_bin = _e2e_prereqs()
        if not falsim_bin:
            self.skipTest(
                "requires Linux /dev/kvm, FALSIM_BIN, FALSIM_KERNEL, and FALSIM_INITRD"
            )
        cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
        if not cc:
            self.skipTest("requires a C compiler to build sched_fuzz_race.c")

        from falsim import Cluster

        with tempfile.TemporaryDirectory(prefix="falsim-sched-fuzz-sdk-") as td:
            tmp = Path(td)
            root_dir = tmp / "root"
            root_dir.mkdir(parents=True, exist_ok=True)
            guest_src = REPO_ROOT / "crates/falsim-core/tests/guest/sched_fuzz_race.c"
            guest_bin = root_dir / "sched_fuzz_race"
            subprocess.run(
                [cc, "-static", "-O2", "-pthread", "-o", str(guest_bin), str(guest_src)],
                check=True,
            )

            async def _run():
                base_cluster = Cluster(
                    "sdk-sched-fuzz",
                    mem_mib=128,
                    cores=2,
                    max_virtual_ms=15_000,
                    falsim_bin=falsim_bin,
                    dedicated=True,
                )
                base_cluster.add_node(
                    "driver",
                    command=["/sched_fuzz_race", "all"],
                    root=root_dir,
                    role="driver",
                )
                async with base_cluster:
                    base_report = await base_cluster.explore(
                        mode="flat",
                        warm_ms=0,
                        warm_cache=False,
                        branches=6,
                        jobs=1,
                        seed=42,
                        epoch=1_700_000_000,
                        sancov="none",
                        sched_fuzz_ppm=0,
                    )
                    self.assertEqual(base_report["failed"], 0, base_report)
                    self.assertEqual(base_report.get("errors", 0), 0, base_report)
                    self.assertEqual(base_report.get("sched_fuzz_events", 0), 0)

                    fuzz_report = await base_cluster.explore(
                        mode="flat",
                        warm_ms=0,
                        warm_cache=False,
                        branches=6,
                        jobs=1,
                        seed=42,
                        epoch=1_700_000_000,
                        sancov="none",
                        sched_fuzz_ppm=500_000,
                    )
                    self.assertEqual(fuzz_report.get("errors", 0), 0, fuzz_report)
                    self.assertGreaterEqual(fuzz_report["failed"], 1, fuzz_report)
                    self.assertGreater(fuzz_report.get("sched_fuzz_events", 0), 0)
                    groups = fuzz_report.get("failure_groups") or []
                    self.assertGreaterEqual(len(groups), 1, fuzz_report)
                    for grp in groups:
                        reasons = " ".join(grp.get("failure_reasons") or [])
                        self.assertIn(
                            "exited with code 1",
                            reasons,
                            f"expected RACE_CAUGHT exit 1 (not exit 2 / setup error): {grp}",
                        )

            asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
