"""Unit and end-to-end SDK tests for pruning and safe run removal over gRPC.
"""

import asyncio
from contextlib import closing
from datetime import timedelta
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _find_falsim_bin() -> str | None:
    env = os.environ.get("FALSIM_BIN")
    if env and os.path.isfile(env):
        return os.path.abspath(env)
    repo_root = Path(__file__).resolve().parents[3]
    for rel in ("target/debug/falsim", "target/release/falsim"):
        candidate = repo_root / rel
        if candidate.is_file():
            return str(candidate)
    return None


def _minimal_cluster_manifest(
    cluster_id: str,
    name: str,
    created: int,
    verdict: object = None,
    version: int = 1,
) -> dict:
    if verdict is None:
        verdict = {"state": "passed"}
    return {
        "version": version,
        "id": cluster_id,
        "name": name,
        "created": created,
        "spec_source": "{}",
        "seed": 0,
        "schedule": 0,
        "fault_window_from_ns": 0,
        "fault_window_until_ns": 18446744073709551615,
        "epoch": 1_700_000_000,
        "cpu": "v3",
        "clock": "exits",
        "stop_when": "all",
        "max_virtual_ns": 1_000_000_000,
        "stop_at_step": None,
        "slice_ns": 1_000_000,
        "network_json": {
            "buggify_enabled": False,
            "control_ip": [10, 0, 0, 254],
            "control_nodes": [{"ip": "10.0.0.2", "name": "n0"}],
            "drop_ppm": 0,
            "duplicate_ppm": 0,
            "fault_window": {"end": 18446744073709551615, "start": 0},
            "faults": [],
            "jitter_ns": 0,
            "latency_ns": 1_000_000,
            "links": [],
            "nemesis": None,
            "node_count": 1,
            "seed": 0,
        },
        "nodes": [
            {
                "name": "n0",
                "ip": "10.0.0.2",
                "mac": [2, 0, 0, 0, 0, 1],
                "role": "service",
                "zone": None,
                "rack": None,
                "dc": None,
                "clock_skew_ns": 0,
                "clock_drift_ppm": 0,
                "display": False,
                "display_width": None,
                "display_height": None,
                "disk_mib": None,
                "disk_image": None,
                "disk_image_hash": None,
                "disk_mount": None,
                "nested_kvm": False,
                "x86_nested_kvm": False,
                "coverage": False,
                "virtio_devices": False,
                "virtio_devices_v2": False,
                "fast_cluster_exits": False,
                "spec": {
                    "kernel": "/dev/null",
                    "initrd": "/dev/null",
                    "kernel_debug": None,
                    "image": None,
                    "image_hash": None,
                    "layers": [],
                    "mem_mib": 64,
                    "cores": 1,
                    "seed": 0,
                    "epoch": 1_700_000_000,
                    "quantum": 5000,
                    "schedule": 0,
                    "schedule_from": 0,
                    "schedule_until": 18446744073709551615,
                    "stall_max_ns": 1_280_000,
                    "inherited_schedules": [],
                    "reseeds": [],
                    "cpu": "v3",
                    "clock": "exits",
                    "preemption": "at_exits",
                    "extras": "reserved",
                    "cmdline": "panic=-1 rdinit=/init",
                    "job": {
                        "program": None,
                        "argv": ["/bin/true"],
                        "env": [],
                        "cwd": "/",
                        "uid": 0,
                        "gid": 0,
                        "hostname": "n0",
                        "root": "initramfs",
                        "files": [],
                        "outputs": [],
                        "output": "plain",
                        "sandbox": "shared",
                        "layers": 0,
                        "boot": None,
                        "net": None,
                    },
                },
            }
        ],
        "parent": None,
        "outcome": None,
        "verdict": verdict,
        "trace_hash": None,
        "recorded_by": "0.18.0 (test)",
    }


class ClusterPruneSdkTest(unittest.TestCase):
    def test_parse_duration_secs(self) -> None:
        from falsim.cluster import _parse_duration_secs

        self.assertEqual(_parse_duration_secs("30s"), 30)
        self.assertEqual(_parse_duration_secs("15m"), 900)
        self.assertEqual(_parse_duration_secs("24h"), 86_400)
        self.assertEqual(_parse_duration_secs("7d"), 7 * 86_400)
        self.assertEqual(_parse_duration_secs("2w"), 14 * 86_400)
        self.assertEqual(_parse_duration_secs("1d12h"), 36 * 3600)
        self.assertEqual(_parse_duration_secs(timedelta(hours=2)), 7200)
        self.assertEqual(_parse_duration_secs(120), 120)

        for bad in ("", "0s", "7x", "12", "-5d", 0, -1, True, timedelta(0)):
            with self.assertRaises(ValueError, msg=f"expected ValueError for {bad!r}"):
                _parse_duration_secs(bad)

    def test_prune_and_remove_unreadable_end_to_end(self) -> None:
        falsim_bin = _find_falsim_bin()
        if falsim_bin is None:
            self.skipTest("requires built falsim binary or FALSIM_BIN")

        from falsim import Cluster, ClusterError

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="falsim-sdk-prune-") as tmp:
                clusters_dir = Path(tmp) / ".falsim"
                clusters_dir.mkdir(parents=True, exist_ok=True)
                now = int(time.time())

                def write_cluster(cid: str, name: str, created: int, verdict=None, version=1) -> Path:
                    cdir = clusters_dir / cid
                    cdir.mkdir(parents=True, exist_ok=True)
                    manifest = _minimal_cluster_manifest(cid, name, created, verdict, version)
                    crates = Path(__file__).resolve().parents[3] / "crates"
                    scripts = [
                        script
                        for package in ("falsim-core", "falsim-store")
                        for script in (crates / package / "migrations").glob("*/up.sql")
                    ]
                    with closing(sqlite3.connect(cdir / "falsim.sqlite")) as db, db:
                        db.execute(
                            "CREATE TABLE __diesel_schema_migrations (version TEXT PRIMARY KEY, run_on TEXT DEFAULT CURRENT_TIMESTAMP)"
                        )
                        for script in sorted(scripts, key=lambda s: s.parent.name):
                            db.executescript(script.read_text())
                            db.execute(
                                "INSERT INTO __diesel_schema_migrations(version) VALUES (?)",
                                (script.parent.name.split("_")[0],),
                            )
                        db.execute(
                            "INSERT INTO session(id, kind, cluster_id, manifest_json) VALUES (1, 'cluster', ?, ?)",
                            (cid, json.dumps(manifest)),
                        )
                    return cdir

                # Valid clusters.
                keep_new = write_cluster("1000000000000001", "app", now - 60)
                old_app = write_cluster("1000000000000002", "app", now - 10 * 86_400)
                fail_run = write_cluster(
                    "1000000000000003",
                    "other",
                    now - 3600,
                    verdict={"state": "failed", "reasons": ["boom"]},
                )

                # Check incomplete stores and keyframe format boundaries.
                no_manifest = clusters_dir / "example.py-0123456789abcdef"
                no_manifest.mkdir(parents=True, exist_ok=True)
                (no_manifest / "network.bin").write_bytes(b"partial")

                removable = write_cluster("2000000000000009", "removable", now)

                def insert_keyframe(cdir: Path, version: int) -> None:
                    payload = b"flckeyf\x00" + struct.pack("<I", version) + b"\x00" * 8
                    with closing(sqlite3.connect(cdir / "falsim.sqlite")) as db, db:
                        db.execute(
                            "INSERT INTO snapshots(kind, cluster_ns, cluster_step, payload) VALUES ('keyframe', 100, 1, ?)",
                            (payload,),
                        )

                legacy_v2 = write_cluster("2000000000000002", "legacy", now - 20 * 86_400)
                insert_keyframe(legacy_v2, 2)
                newer_v99 = write_cluster("3000000000000001", "future", now - 30)
                insert_keyframe(newer_v99, 99)

                prev_home = os.environ.get("FALSIM_HOME")
                prev_kernel = os.environ.get("FALSIM_KERNEL")
                prev_initrd = os.environ.get("FALSIM_INITRD")
                os.environ["FALSIM_HOME"] = str(Path(tmp) / "oci")
                if not prev_kernel:
                    dummy_kernel = Path(tmp) / "dummy-kernel"
                    dummy_kernel.write_bytes(b"")
                    os.environ["FALSIM_KERNEL"] = str(dummy_kernel)
                if not prev_initrd:
                    dummy_initrd = Path(tmp) / "dummy-initrd"
                    dummy_initrd.write_bytes(b"")
                    os.environ["FALSIM_INITRD"] = str(dummy_initrd)
                prev_cwd = os.getcwd()
                try:
                    os.chdir(tmp)
                    c = Cluster("sdk-prune-test", falsim_bin=falsim_bin, dedicated=True)
                    async with c:
                        # 1. An unreadable store cannot identify a run. Reject the
                        # entire batch and leave cleanup to explicit invalid pruning.
                        for selector in ("example", no_manifest.name):
                            with self.assertRaisesRegex(ClusterError, "no cluster run matching"):
                                await c.remove(removable.name, selector)
                            self.assertTrue(removable.exists())
                            self.assertEqual((no_manifest / "network.bin").read_bytes(), b"partial")
                        removed_ids = await c.remove(removable.name)
                        self.assertEqual(removed_ids, [removable.name])
                        self.assertFalse(removable.exists())

                        # 2. Dry-run prune(invalid=True) detects missing manifest + legacy v2
                        #    and skips newer v99.
                        dry = await c.prune(invalid=True, dry_run=True)
                        self.assertTrue(dry["dry_run"])
                        self.assertEqual(
                            [r["id"] for r in dry["removed"]],
                            ["2000000000000002", no_manifest.name],
                        )
                        self.assertEqual(
                            [s["id"] for s in dry["skipped_newer"]],
                            ["3000000000000001"],
                        )
                        self.assertTrue(no_manifest.exists())
                        self.assertTrue(legacy_v2.exists())
                        self.assertTrue(newer_v99.exists())

                        # 3. Actual prune(invalid=True) deletes invalid clusters, protects v99.
                        actual = await c.prune(invalid=True)
                        self.assertFalse(actual["dry_run"])
                        self.assertEqual(len(actual["removed"]), 2)
                        self.assertFalse(no_manifest.exists())
                        self.assertFalse(legacy_v2.exists())
                        self.assertTrue(newer_v99.exists())

                        # 4. Prune by name + keep + older_than.
                        app_prune = await c.prune(name="app", keep=1, older_than="5d")
                        self.assertEqual(
                            [r["id"] for r in app_prune["removed"]],
                            ["1000000000000002"],
                        )
                        self.assertTrue(keep_new.exists())
                        self.assertFalse(old_app.exists())

                        # 5. Prune by verdict.
                        fail_prune = await c.prune(verdict="failed")
                        self.assertEqual(
                            [r["id"] for r in fail_prune["removed"]],
                            ["1000000000000003"],
                        )
                        self.assertFalse(fail_run.exists())
                        self.assertTrue(keep_new.exists())
                finally:
                    os.chdir(prev_cwd)
                    for key, prev in (
                        ("FALSIM_HOME", prev_home),
                        ("FALSIM_KERNEL", prev_kernel),
                        ("FALSIM_INITRD", prev_initrd),
                    ):
                        if prev is None:
                            os.environ.pop(key, None)
                        else:
                            os.environ[key] = prev

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
