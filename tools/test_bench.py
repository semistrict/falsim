#!/usr/bin/env python3
"""Tests for the benchmark's guards against numbers that cannot be compared.

python3 -m unittest discover -s tools -p 'test_*.py'
"""

import argparse
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import bench
import bench_stress as stress

NOMINAL_MHZ = 2450
BOOSTED_MHZ = 3530


def record(label, host, clock_mhz, measured):
    # A history record with only the fields the clock guard reads.
    machine = {"host": host}
    if clock_mhz is not None:
        machine["clock_mhz"] = clock_mhz
    return {"label": label, "machine": machine, "measured": measured}


class ClockGuard(unittest.TestCase):
    # A run checks its measured clock against the newest record from the
    # same host that says its clock, so a machine that starts boosting, or
    # stops, cannot add records the page would draw beside the old ones.
    def test_a_boosting_machine_is_caught(self):
        # leviathan ran at its nominal clock for every release up to
        # 0.16.0 and came back from a reboot boosting 44% higher.
        records = [record("v0.15.0", "leviathan", NOMINAL_MHZ, "2026-11-10")]
        found = bench.clock_mismatch(records, "leviathan", BOOSTED_MHZ)
        self.assertEqual(found["label"], "v0.15.0")

    def test_a_clock_within_the_tolerance_is_the_same_clock(self):
        # A busy core reads a little under its nominal clock from one
        # moment to the next; that is the same machine.
        records = [record("v0.15.0", "leviathan", 2451, "2026-11-10")]
        self.assertIsNone(bench.clock_mismatch(records, "leviathan", 2420))

    def test_the_newest_record_with_a_clock_is_the_one_compared(self):
        # An older record at another clock does not matter once a newer
        # one at this clock was accepted.
        records = [
            record("v0.16.0", "leviathan", BOOSTED_MHZ, "2026-11-20"),
            record("v0.15.0", "leviathan", NOMINAL_MHZ, "2026-11-10"),
        ]
        self.assertIsNone(bench.clock_mismatch(records, "leviathan", BOOSTED_MHZ))

    def test_records_without_a_clock_or_from_elsewhere_are_not_compared(self):
        # Records from before the clock was measured, and records from
        # another host, say nothing about this host's clock.
        records = [
            record("v0.14.0", "leviathan", None, "2026-11-09"),
            record("v0.15.0", "nyx", NOMINAL_MHZ, "2026-11-10"),
        ]
        self.assertIsNone(bench.clock_mismatch(records, "leviathan", BOOSTED_MHZ))

    def test_a_host_without_a_clock_reading_is_not_compared(self):
        # A machine without cpufreq, such as a VM, cannot say its clock.
        records = [record("v0.15.0", "leviathan", NOMINAL_MHZ, "2026-11-10")]
        self.assertIsNone(bench.clock_mismatch(records, "leviathan", None))


class NodeChoice(unittest.TestCase):
    # --nodes keeps the benchmark on the NUMA nodes whose clock was pinned,
    # out of every node the machine has.
    NODES = ((0, "0-15,128-143"), (6, "96-111,224-239"), (7, "112-127,240-255"))

    def test_only_the_named_nodes_are_kept(self):
        # The nodes come back in the machine's order with their CPU lists.
        kept = bench.pick_nodes(self.NODES, "7,6")
        self.assertEqual(kept, [(6, "96-111,224-239"), (7, "112-127,240-255")])

    def test_no_choice_keeps_every_node(self):
        # Without --nodes the idlest of all the nodes is picked, as before.
        self.assertEqual(bench.pick_nodes(self.NODES, None), self.NODES)

    def test_a_node_the_machine_lacks_is_refused(self):
        # A typo must not quietly measure on fewer nodes than asked for.
        with self.assertRaises(SystemExit):
            bench.pick_nodes(self.NODES, "6,9")


class CpuChoice(unittest.TestCase):
    # --cpus keeps the benchmark on a list of CPUs that is no NUMA node of
    # the machine, by handing given_cpus the list and the machine's nodes.
    NODES = ((0, "0-63,128-191"), (1, "64-127,192-255"))
    QUARTER = "112-127,240-255"

    def test_a_cpu_list_is_the_one_place_to_measure(self):
        # The list stands where a node would, under the name GIVEN_CPUS.
        kept = bench.given_cpus(self.QUARTER, self.NODES)
        self.assertEqual(kept, [(bench.GIVEN_CPUS, self.QUARTER)])

    def test_a_cpu_the_machine_lacks_is_refused(self):
        # taskset would fail on every command, long after the run started.
        with self.assertRaises(SystemExit):
            bench.given_cpus("250-260", self.NODES)


class Stress(unittest.TestCase):
    @unittest.skipUnless(Path("/proc/loadavg").exists() and shutil.which("time"), "needs Linux time")
    def test_timeout_stops_the_monitor_and_leaves_the_worker_usable(self):
        worker = bench.Worker(None, None)
        monitor = stress.Monitor(None)
        with tempfile.TemporaryDirectory() as tmp:
            row, _, _ = bench.measure(
                ["sleep", "5"], worker, os.environ, tmp, timeout=0.05, monitor=monitor
            )
            self.assertIn("timeout", row["error"])
            self.assertFalse(monitor.thread.is_alive())
            row, _, out = bench.measure(["pwd"], worker, os.environ, tmp, cwd=tmp)
            self.assertNotIn("error", row)
            self.assertEqual(out.strip(), str(Path(tmp).resolve()))

    def plan(self, *args):
        parser = argparse.ArgumentParser()
        stress.arguments(parser)
        opts = parser.parse_args(["--falsim", "wip=test", *args])
        return list(stress.configs(opts, range(4)))

    def test_quick_runs_one_batch_and_pr_exercises_reuse(self):
        self.assertEqual(
            self.plan("--suite", "quick"),
            [
                ("empty", 32, 32, 1, 4),
                ("dirty", 32, 32, 1, 4),
                ("transaction", 32, 32, 2, 4),
            ],
        )
        self.assertEqual(
            self.plan("--suite", "quick", "--only", "dirty", "--batch", "16"),
            [("dirty", 32, 16, 1, 4)],
        )
        self.assertIn(("transaction", 8, 8, 2, 4), self.plan("--suite", "pr"))

    def test_nightly_limits_and_focused_overrides(self):
        plan = self.plan("--suite", "nightly")
        for mode in ("empty", "dirty"):
            self.assertEqual([c[2] for c in plan if c[:2] == (mode, 10_000)], [2**i for i in range(9)])
        self.assertEqual([c[3] for c in plan if c[0] == "scale"], [1, 4, 16, 64])
        self.assertIn(("property", 100_000, 256, 2, 4), plan)
        self.assertIn(("transaction", 10_000, 256, 2, 4), plan)
        self.assertIn(("nested", 1000, 256, 1, 4), plan)
        self.assertIn(("http", 100_000, 1, 2, 4), plan)
        self.assertEqual(
            self.plan("--only", "empty", "--cases", "5", "--cores", "1,4", "--batch", "3"),
            [("empty", 5, 3, 1, 1), ("empty", 5, 3, 1, 4)],
        )
        for option in (
            "--cores 5",
            "--only missing",
            "--only http,http",
            "--batch 257",
            "--workers 257",
            "--perf",
            "--warmups -1",
            "--nodes 65",
        ):
            with self.subTest(option=option), self.assertRaises(ValueError):
                self.plan(*option.split())

    def test_percentiles_keep_parallel_children_and_nested_batches_separate(self):
        log = [
            "falsim-bench batch 0 123000000",
            "falsim-bench batch 1 101000000",
            "falsim-bench child 2 900000000",
        ]
        log.extend(f"falsim-bench child 1 {i * 1000000}" for i in range(1, 101))
        data = stress.timings("\n".join(log), grouped=True)
        self.assertEqual(data["group_batch_p50_ms"], 123)
        self.assertEqual(data["batch_p95_ms"], 101)
        self.assertEqual(data["nested_child_p50_ms"], 900)
        self.assertEqual([data[f"child_p{p}_ms"] for p in (50, 95, 99)], [50, 95, 99])
        self.assertEqual(data["child_count"], 100)

    def test_growth_uses_quarter_medians(self):
        monitor = stress.Monitor(None)
        self.assertEqual(monitor.metrics(), {})
        monitor.points = [{"pss_mib": x} for x in [2, 4, 80, 81, 82, 83, 12, 14]]
        self.assertEqual(monitor.metrics()["pss_growth_mib"], 10)
        self.assertEqual(monitor.metrics()["peak_pss_mib"], 83)
        with self.assertRaisesRegex(RuntimeError, "20 PSS samples"):
            stress.check_growth(monitor.metrics(), 10)
        row = {"pss_samples": 20, "pss_growth_mib": 10}
        stress.check_growth(row, 10)
        with self.assertRaisesRegex(RuntimeError, "PSS grew"):
            stress.check_growth(row, 9)

    def test_compare_checks_inputs_and_noise_before_claiming_a_change(self):
        def run(rates):
            return {
                "stress": {"seed": 42},
                "rounds": len(rates),
                "workloads": {
                    "test": [
                        {
                            "tests_per_s": x,
                            "trace": "s",
                            "spec_sha256": "a",
                            "guest_sha256": {"kernel": ["k"], "initrd": ["i"]},
                        }
                        for x in rates
                    ]
                },
            }

        base = run([10, 11, 12])
        for rates, note in [
            ([20, 21, 22], "better"),
            ([1, 2, 3], "worse"),
            ([11, 14, 15], "same"),
            ([20], "too few rounds"),
        ]:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                stress.compare(base, run(rates))
            self.assertIn(note, output.getvalue())
        for field in ("error", "trace", "spec_sha256", "guest_sha256", "checksum"):
            head = run([12])
            head["workloads"]["test"][0][field] = "changed"
            with self.assertRaises(SystemExit):
                stress.compare(base, head)
        incomplete = run([12])
        del incomplete["workloads"]["test"][0]["spec_sha256"]
        with self.assertRaisesRegex(SystemExit, "incomplete"):
            stress.compare(base, incomplete)
        with self.assertRaises(SystemExit):
            stress.compare(base, {**base, "stress": {"seed": 7}})

    def test_mixed_merge_cannot_overwrite_the_original_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            history, other = (str(Path(tmp) / n) for n in ("site", "stress"))
            site = {"records": [{"label": "same"}]}
            bench.write_history(history, site)
            bench.write_history(other, {"records": [{"label": "same", "stress": {}}]})
            with self.assertRaises(SystemExit):
                bench.cmd_merge(argparse.Namespace(history=history, files=[other]))
            self.assertEqual(json.loads(Path(history).read_text()), site)

    def test_conflicting_shards_cannot_overwrite_the_original_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            history, other = (str(Path(tmp) / n) for n in ("first", "second"))
            original = {"records": [{"label": "sha", "stress": {}, "workloads": {"empty": []}}]}
            bench.write_history(history, original)
            bench.write_history(
                other, {"records": [{"label": "sha", "stress": {}, "workloads": {"dirty": []}}]}
            )
            with self.assertRaisesRegex(SystemExit, "conflicting stress records"):
                bench.cmd_merge(argparse.Namespace(history=history, files=[other]))
            self.assertEqual(json.loads(Path(history).read_text()), original)

    def test_compare_resolves_the_guest_from_the_run_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "kernel").write_bytes(b"linux")
            (root / "initrd").write_bytes(b"init")
            (root / "other").write_bytes(b"linux")

            def hashes(kernel):
                manifest = {"nodes": [{"spec": {"kernel": kernel, "initrd": "initrd"}}]}
                return stress.guest_hashes(manifest, root)

            local = hashes("kernel")
            self.assertEqual(local, hashes(root / "other"))
            (root / "other").write_bytes(b"another kernel")
            self.assertNotEqual(local, hashes(root / "other"))


if __name__ == "__main__":
    unittest.main()
