"""End-to-end Python SDK test for Cluster.replace_node / NodeHandle.replace_node
and Nemesis(replace_prob_ppm=...) against a live `falsim cluster serve` daemon.

Skipped automatically when `/dev/kvm`, `FALSIM_BIN`, `FALSIM_KERNEL`, or
`FALSIM_INITRD` are not available.
"""

import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parents[1]
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_SRV = (
    REPO_ROOT
    / "crates"
    / "falsim-core"
    / "tests"
    / "fixtures"
    / "replace_node_srv.sh"
)
GUEST_MIXED_SRC = (
    REPO_ROOT
    / "crates"
    / "falsim-core"
    / "tests"
    / "guest"
    / "mixed_rootfs_node.c"
)


def _e2e_prereqs():
    if not os.path.exists("/dev/kvm"):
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


class ReplaceNodeE2ETest(unittest.TestCase):
    def test_replace_node_and_rewind_over_grpc(self) -> None:
        falsim_bin = _e2e_prereqs()
        if falsim_bin is None:
            self.skipTest("KVM / FALSIM_BIN / FALSIM_KERNEL / FALSIM_INITRD not set")

        from falsim import Cluster, Nemesis

        srv_script = FIXTURE_SRV.read_text(encoding="utf-8")

        async def _run() -> None:
            async with Cluster(
                "py-replace-node-e2e",
                falsim_bin=falsim_bin,
                mem_mib=128,
                cores=1,
                max_virtual_ms=6_000,
                seed=73,
                epoch=1_700_000_000,
                nemesis=Nemesis(replace_prob_ppm=50_000, max_crashed=1),
            ) as c:
                srv = c.add_node(
                    "srv",
                    ["/bin/sh", "-c", srv_script],
                    ip="10.0.0.1",
                    role="service",
                    disk_mib=32,
                    disk_mount="/data",
                )
                await c.start()
                await c.advance(ms=250)

                cp_before = (await c.checkpoint("before-replace"))["checkpoint"]

                res = await srv.replace_node()
                self.assertEqual(res["boot_count"], 2)
                self.assertEqual(res["incarnation"], 1)
                await c.advance(ms=250)

                lines = await srv.logs()
                boots = [l for l in lines if l.startswith("REP_BOOT ")]
                self.assertGreaterEqual(len(boots), 2, f"expected >=2 boots:\n{lines}")
                self.assertIn("sentinel=absent", boots[-1])
                self.assertIn("env_inc=1", boots[-1])
                self.assertIn("has_meta_inc=1", boots[-1])

                # Rewinding past replace_node restores pre-wipe disk & incarnation 0.
                await c.rewind(cp_before)
                await srv.crash()
                await srv.restart()
                await c.advance(ms=250)
                lines_rewound = await srv.logs()
                boots_rewound = [
                    l for l in lines_rewound if l.startswith("REP_BOOT ")
                ]
                self.assertIn("sentinel=inc-0-boot-1", boots_rewound[-1])
                self.assertIn("env_inc=0", boots_rewound[-1])

        asyncio.run(_run())

    def test_heterogeneous_mixed_version_explore_over_grpc(self) -> None:
        falsim_bin = _e2e_prereqs()
        cc = os.environ.get("CLANG") or shutil.which("clang") or os.environ.get("CC") or shutil.which("cc")
        if falsim_bin is None or cc is None:
            self.skipTest("KVM / FALSIM_BIN / FALSIM_KERNEL / FALSIM_INITRD / C compiler not set")

        from falsim import Cluster, Nemesis

        sdk_c = REPO_ROOT / "sdk" / "c"
        is_clang = "clang" in os.path.basename(cc)

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                roots = []
                bins = []
                for ver in (1, 2):
                    rdir = Path(tmp) / f"root-v{ver}"
                    (rdir / "etc").mkdir(parents=True)
                    (rdir / "etc" / "node-version").write_text(
                        f"rootfs-v{ver}\n", encoding="utf-8"
                    )
                    out_bin = rdir / "mixed_node"
                    cmd = [
                        cc,
                        "-static",
                        "-O2",
                        "-o",
                        str(out_bin),
                        f"-DMIXED_NODE_VER={ver}",
                        "-I",
                        str(sdk_c),
                        str(GUEST_MIXED_SRC),
                    ]
                    if is_clang:
                        cmd.extend(
                            [
                                "-fsanitize-coverage=inline-8bit-counters,pc-table",
                                "-fno-sanitize-link-runtime",
                                f"-Wl,-T,{sdk_c / 'falsim-cov.ld'}",
                                str(sdk_c / "falsim-cov.c"),
                            ]
                        )
                    subprocess.run(cmd, check=True)
                    roots.append(str(rdir))
                    bins.append(str(out_bin))

                async with Cluster(
                    "py-mixed-explore",
                    falsim_bin=falsim_bin,
                    mem_mib=128,
                    cores=1,
                    max_virtual_ms=1_500,
                    seed=17,
                    epoch=1_700_000_000,
                    nemesis=Nemesis(
                        tick_ms=80,
                        crash_prob_ppm=100_000,
                        restart_prob_ppm=300_000,
                        replace_prob_ppm=150_000,
                        max_crashed=1,
                    ),
                ) as c:
                    c.add_node("host-a", ["/mixed_node", "4"], root=roots[0], role="service", disk_mib=16, disk_mount="/data")
                    c.add_node("host-b", ["/mixed_node", "4"], root=roots[1], role="service", disk_mib=16, disk_mount="/data")
                    report = await c.explore(
                        branches=6,
                        jobs=2,
                        warm_ms=40,
                        warm_cache=False,
                        nemesis=True,
                        buggify=True,
                        sites_from=bins,
                    )
                    self.assertEqual(report.get("errors", 0), 0, f"explore errors: {report}")
                    self.assertGreaterEqual(report["total_branches"], 4)
                    probes = set(report.get("probes", []))
                    for expected in ("mixed.shared", "mixed.v1_only", "mixed.v2_only", "mixed.v1_max", "mixed.v2_max"):
                        self.assertIn(expected, probes, f"missing {expected} in {probes}")
                    self.assertGreater(report.get("features", 0), 0)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
