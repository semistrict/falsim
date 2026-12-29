import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from falsim.types import DiskFaults, Nemesis
from tests.test_cluster_paths import _import_cluster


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


class DiskAndTriggerFaultsUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cluster_mod, self._saved = _import_cluster()
        if self._saved is not None:
            self.addCleanup(self._restore_modules)

    def _restore_modules(self) -> None:
        assert self._saved is not None
        for name, prev in self._saved.items():
            if prev is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = prev

    def test_nemesis_omits_zero_disk_fields_and_emits_nonzero(self) -> None:
        base = Nemesis(tick_ms=50, protect_nodes=["drv"]).to_dict()
        self.assertNotIn("disk_stall_prob_ppm", base)
        self.assertNotIn("max_disk_stall_ms", base)
        self.assertNotIn("disk_error_prob_ppm", base)
        self.assertNotIn("max_disk_error_ms", base)
        self.assertNotIn("disk_error_io_ppm", base)

        active = Nemesis(
            tick_ms=50,
            disk_stall_prob_ppm=25_000,
            max_disk_stall_ms=300,
            disk_error_prob_ppm=15_000,
            max_disk_error_ms=200,
            disk_error_io_ppm=400_000,
        ).to_dict()
        self.assertEqual(active["disk_stall_prob_ppm"], 25_000)
        self.assertEqual(active["max_disk_stall_ms"], 300)
        self.assertEqual(active["disk_error_prob_ppm"], 15_000)
        self.assertEqual(active["max_disk_error_ms"], 200)
        self.assertEqual(active["disk_error_io_ppm"], 400_000)

        # Backwards compatibility: existing positional Nemesis(..., protect_nodes) calls keep working.
        pos = Nemesis(
            100,
            100_000,
            0,
            250_000,
            50_000,
            200_000,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            ["drv"],
        )
        self.assertEqual(pos.protect_nodes, ["drv"])
        self.assertEqual(pos.to_dict()["protect_nodes"], ["drv"])

    def test_disk_faults_and_trigger_probes_spec_and_rpc_wiring(self) -> None:
        df = DiskFaults(io_error_ppm=500_000, arm_after_mount=True, fail_writes_only=True)
        d = df.to_dict()
        self.assertTrue(d["arm_after_mount"])
        self.assertTrue(d["fail_writes_only"])

        captured: list[tuple[str, object]] = []

        class _FakeStub:
            async def SetDiskFaults(self, req):
                captured.append(("SetDiskFaults", req))
                return SimpleNamespace(cluster_ns=100_000_000, cluster_step=1)

            async def StallDisk(self, req):
                captured.append(("StallDisk", req))
                return SimpleNamespace(cluster_ns=100_000_000, cluster_step=2, until_ns=400_000_000)

            async def UnstallDisk(self, req):
                captured.append(("UnstallDisk", req))
                return SimpleNamespace(cluster_ns=100_000_000, cluster_step=3)

            async def SetDiskError(self, req):
                captured.append(("SetDiskError", req))
                return SimpleNamespace(cluster_ns=100_000_000, cluster_step=4, until_ns=400_000_000)

            async def Explore(self, req):
                captured.append(("Explore", json.loads(req.params_json)))
                return SimpleNamespace(json=json.dumps({"ok": True, "trigger_forks": 2}))

        class _FakeGrpc:
            is_local_target = True

            def __init__(self, *args, **kwargs):
                pass

            async def invoke(self, fn):
                return await fn(_FakeStub())

        orig_grpc = self.cluster_mod.AsyncGrpcClient
        pb2 = self.cluster_mod.cluster_pb2

        class _Msg:
            def __init__(self, **kwargs):
                for k, v in kwargs.items():
                    setattr(self, k, v)

        for name in (
            "SetDiskFaultsRequest",
            "StallDiskRequest",
            "NodeRequest",
            "SetDiskErrorRequest",
        ):
            if not hasattr(pb2, name):
                setattr(pb2, name, _Msg)
        self.cluster_mod.AsyncGrpcClient = _FakeGrpc
        try:
            c = self.cluster_mod.Cluster(
                "unit-disk-trigger",
                trigger_probes=["fdisk_*", "syscall:renameat*"],
            )
        finally:
            self.cluster_mod.AsyncGrpcClient = orig_grpc

        c._session_id = "sess-1"
        node = c.add_node("srv", command=["/bin/true"])
        spec = c.to_spec()
        self.assertEqual(spec["trigger_probes"], ["fdisk_*", "syscall:renameat*"])

        async def _exercise() -> dict:
            await node.set_disk_faults(
                io_error_ppm=250_000,
                arm_after_mount=True,
                fail_writes_only=True,
            )
            await node.stall_disk(duration_ms=300)
            await node.unstall_disk()
            await node.set_disk_error(750_000, duration_ms=300)
            return await c.explore(
                spec_path="cluster.json",
                trigger_probes=["wal_recover"],
                disk_faults=df,
            )

        report = asyncio.run(_exercise())
        self.assertEqual(report["trigger_forks"], 2)

        by_name = {name: req for name, req in captured}
        sdf = by_name["SetDiskFaults"]
        self.assertEqual(sdf.node, "srv")
        self.assertEqual(sdf.io_error_ppm, 250_000)
        self.assertTrue(sdf.arm_after_mount)
        self.assertTrue(sdf.fail_writes_only)

        sd = by_name["StallDisk"]
        self.assertEqual(sd.node, "srv")
        self.assertEqual(sd.duration_ms, 300)

        ud = by_name["UnstallDisk"]
        self.assertEqual(ud.node, "srv")

        sde = by_name["SetDiskError"]
        self.assertEqual(sde.node, "srv")
        self.assertEqual(sde.io_error_ppm, 750_000)
        self.assertEqual(sde.duration_ms, 300)

        exp = by_name["Explore"]
        assert isinstance(exp, dict)
        self.assertEqual(exp["trigger_probes"], ["wal_recover"])
        self.assertTrue(exp["disk_faults"]["arm_after_mount"])
        self.assertTrue(exp["disk_faults"]["fail_writes_only"])


class DiskAndTriggerFaultsE2ETests(unittest.TestCase):
    def test_interactive_stall_disk_and_set_disk_error_over_grpc(self) -> None:
        falsim_bin = _e2e_prereqs()
        if falsim_bin is None:
            self.skipTest("requires /dev/kvm, FALSIM_BIN, FALSIM_KERNEL, FALSIM_INITRD")

        from falsim import Cluster

        fixture = (
            Path(__file__).resolve().parents[3]
            / "crates"
            / "falsim-core"
            / "tests"
            / "fixtures"
            / "disk_stall_srv.sh"
        )
        script = fixture.read_text()

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="falsim-sdk-disk-faults-") as tmp:
                prev_home = os.environ.get("FALSIM_HOME")
                os.environ["FALSIM_HOME"] = tmp
                try:
                    c = Cluster(
                        "sdk-disk-stall-e2e",
                        mem_mib=128,
                        cores=1,
                        stop_when="driver",
                        max_virtual_ms=4_000,
                        seed=29,
                        epoch=1_700_000_000,
                        falsim_bin=falsim_bin,
                    )
                    srv = c.add_node(
                        "srv",
                        ip="10.0.0.1",
                        role="driver",
                        disk_mib=32,
                        disk_mount="/data",
                        command=["/bin/sh", "-c", script],
                    )
                    c.add_node(
                        "peer",
                        ip="10.0.0.2",
                        role="service",
                        command=["/bin/sh", "-c", "sleep 5"],
                    )
                    async with c:
                        await c.start()
                        await c.advance(ms=150)
                        await srv.stall_disk(duration_ms=300)
                        await c.advance(ms=400)
                        await srv.set_disk_error(1_000_000, duration_ms=300)
                        await c.advance(ms=1_500)
                        summary = await c.finish()
                        self.assertEqual(
                            summary["verdict"],
                            "passed",
                            f"interactive disk stall/error failed: {summary}",
                        )
                        out = "\n".join(await srv.logs())
                        self.assertIn("STALL_BASELINE_OK", out)
                        self.assertIn("STALL_DONE", out)
                        self.assertIn("TRANSIENT_EIO_OK", out)
                        self.assertIn("TRANSIENT_HEALED_OK", out)
                        replayed = await c.replay(summary["id"], machine="every")
                        self.assertTrue(
                            replayed["identical"],
                            f"interactive disk stall/error replay diverged: {replayed!r}",
                        )
                finally:
                    if prev_home is None:
                        os.environ.pop("FALSIM_HOME", None)
                    else:
                        os.environ["FALSIM_HOME"] = prev_home

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
