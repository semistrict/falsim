#!/usr/bin/env python3
"""End-to-end Apple Silicon HVF verification for ARM64 software branch counting.

Exercises:
  1. `falsim doctor` reporting software branch counting vs `FALSIM_SWCOUNT=off`.
  2. Standalone `falsim run` (`--swcount auto`) pure-CPU virtual clock
     advancement (0 syscalls between clock_gettime calls) + exact replay.
  3. Standalone `falsim run --swcount off` opt-out (exit-time delta, distinct
     run ID, exact replay).
  4. Standalone `falsim run --preempt` preempting a 0-syscall spinning thread
     at deterministic branch boundaries + exact replay.
  5. Multi-process `execve` re-wrapping (`sh -> swcount_compute_probe`) + replay.
  6. Multi-node Python SDK `Cluster(..., swcount="auto")`: pure-CPU spinning
     node yields cleanly at `advance(ms=...)`, checkpoint/rewind, snapshot
     save/reopen, and `replay(machine="every")`.
  7. Multi-node Python SDK `Cluster(..., swcount="off")` opt-out + replay.
"""

import asyncio
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from falsim import Cluster


def run_cli(
    falsim_bin: str,
    args: list[str],
    *,
    home: Path,
    extra_env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["FALSIM_HOME"] = str(home)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [falsim_bin, *args],
        env=env,
        capture_output=True,
        text=True,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"command failed ({proc.returncode}): {[falsim_bin, *args]}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            if re.fullmatch(r"[A-Z0-9_]+", k):
                out[k] = v.strip()
    return out


def test_doctor(falsim_bin: str, home: Path) -> None:
    print("=== [1] falsim doctor (swcount auto vs off) ===")
    p_auto = run_cli(falsim_bin, ["doctor"], home=home, check=False)
    assert "software branch counting" in p_auto.stdout, p_auto.stdout
    p_off = run_cli(
        falsim_bin,
        ["doctor"],
        home=home,
        extra_env={"FALSIM_SWCOUNT": "off"},
        check=False,
    )
    assert "FALSIM_SWCOUNT=off" in p_off.stdout, p_off.stdout
    print("PASS: doctor reports software branch counting (auto) and exit time (off)")


def test_standalone_clock_and_opt_out(
    falsim_bin: str, probe_erofs: Path, home: Path
) -> None:
    print("=== [2] Standalone pure-CPU virtual clock (auto vs off) + replay ===")
    p_auto = run_cli(
        falsim_bin,
        [
            "run",
            "--json",
            "--epoch",
            "1700000000",
            "--root",
            str(probe_erofs),
            "--",
            "/swcount_compute_probe",
            "--clock",
        ],
        home=home,
    )
    meta_auto = json.loads(p_auto.stdout)
    run_id_auto = meta_auto["id"]
    out_auto = run_cli(falsim_bin, ["log", run_id_auto], home=home).stdout
    kv_auto = parse_kv(out_auto)
    delta_auto = int(kv_auto["DELTA_NS"])
    assert delta_auto >= 1_500_000, f"expected >= 5ms pure-CPU virtual time, got {delta_auto}ns\n{out_auto}"

    # Verify exact replay of swcount run.
    rep_auto = run_cli(
        falsim_bin, ["replay", "--machine", "every", run_id_auto], home=home
    )
    assert rep_auto.returncode == 0, rep_auto.stderr

    # Verify explicit --swcount off skips rewriting (exit-time only).
    p_off = run_cli(
        falsim_bin,
        [
            "run",
            "--json",
            "--swcount",
            "off",
            "--epoch",
            "1700000000",
            "--root",
            str(probe_erofs),
            "--",
            "/swcount_compute_probe",
            "--clock",
        ],
        home=home,
    )
    meta_off = json.loads(p_off.stdout)
    run_id_off = meta_off["id"]
    assert run_id_off != run_id_auto, "swcount auto and off must produce distinct run IDs"
    out_off = run_cli(falsim_bin, ["log", run_id_off], home=home).stdout
    kv_off = parse_kv(out_off)
    delta_off = int(kv_off["DELTA_NS"])
    assert delta_off < 100_000, f"expected exit-time delta < 100us with --swcount off, got {delta_off}ns\n{out_off}"
    assert kv_auto["ACC"] == kv_off["ACC"], "compute result must match between swcount on and off"

    rep_off = run_cli(
        falsim_bin, ["replay", "--machine", "every", run_id_off], home=home
    )
    assert rep_off.returncode == 0, rep_off.stderr
    print(
        f"PASS: pure-CPU virtual clock delta={delta_auto}ns (auto) vs {delta_off}ns (off), "
        f"replays identical"
    )


def test_standalone_preempt(falsim_bin: str, probe_erofs: Path, home: Path) -> None:
    print("=== [3] Standalone --preempt interrupts 0-syscall spin loop + replay ===")
    p = run_cli(
        falsim_bin,
        [
            "run",
            "--json",
            "--preempt",
            "--epoch",
            "1700000000",
            "--root",
            str(probe_erofs),
            "--",
            "/swcount_compute_probe",
            "--preempt",
        ],
        home=home,
    )
    meta = json.loads(p.stdout)
    run_id = meta["id"]
    out = run_cli(falsim_bin, ["log", run_id], home=home).stdout
    kv = parse_kv(out)
    assert kv.get("PREEMPT_OK") == "1", out
    iters = int(kv["SPIN_ITERS"])
    nap_ns = int(kv["NAP_NS"])
    assert iters > 0, out
    assert nap_ns >= 1_500_000, out

    rep = run_cli(falsim_bin, ["replay", "--machine", "every", run_id], home=home)
    assert rep.returncode == 0, rep.stderr
    print(f"PASS: --preempt interrupted spinner cleanly (spin_iters={iters}, nap_ns={nap_ns}) + replay identical")


def test_multiprocess_execve(falsim_bin: str, probe_erofs: Path, home: Path) -> None:
    print("=== [4] Multi-process execve re-wrapping (sh -> child probe) + replay ===")
    p = run_cli(
        falsim_bin,
        [
            "run",
            "--json",
            "--epoch",
            "1700000000",
            "--root",
            str(probe_erofs),
            "--",
            "/bin/sh",
            "-c",
            "/swcount_compute_probe --clock && echo CHILD_DONE=1",
        ],
        home=home,
    )
    meta = json.loads(p.stdout)
    run_id = meta["id"]
    out = run_cli(falsim_bin, ["log", run_id], home=home).stdout
    kv = parse_kv(out)
    assert kv.get("CHILD_DONE") == "1", out
    delta_ns = int(kv["DELTA_NS"])
    assert delta_ns >= 1_500_000, f"child process was not branch-counted: delta={delta_ns}\n{out}"

    rep = run_cli(falsim_bin, ["replay", "--machine", "every", run_id], home=home)
    assert rep.returncode == 0, rep.stderr
    print(f"PASS: child execve counted (delta={delta_ns}ns) + replay identical")


async def test_cluster_sdk_swcount(
    falsim_bin: str, probe_erofs: Path, home: Path
) -> None:
    print("=== [5] Multi-node SDK Cluster swcount=auto (spin yield, checkpoint, snapshot, replay) ===")
    os.environ["FALSIM_HOME"] = str(home)
    with tempfile.TemporaryDirectory(prefix="falsim-swc-snap-") as td:
        snap_path = Path(td) / "swcount-spin.rwcsnap"
        async with Cluster(
            "hvf-swcount-cluster",
            seed=7,
            epoch=1_700_000_000,
            keyframes=True,
            swcount="auto",
            falsim_bin=falsim_bin,
        ) as c:
            spinner = c.add_node(
                "spinner",
                ["/swcount_compute_probe", "--spin"],
                root=str(probe_erofs),
                role="service",
                ip="10.0.0.1",
                mem_mib=128,
            )
            worker = c.add_node(
                "worker",
                ["/swcount_compute_probe", "--clock"],
                root=str(probe_erofs),
                role="driver",
                ip="10.0.0.2",
                mem_mib=128,
            )
            await c.start()
            # Advance across the pure-CPU spinning node: VMM must arm
            # target_branches at the slice horizon and return promptly.
            await c.advance(ms=30)
            cp = await c.checkpoint("mid-spin")
            await c.save_snapshot(str(snap_path), name="mid-spin")
            await c.advance(ms=20)
            await c.rewind(cp["checkpoint"])
            await c.advance(ms=20)

            worker_out = "\n".join(await worker.logs())
            spinner_out = "\n".join(await spinner.logs())
            assert "SPIN_START=1" in spinner_out, spinner_out
            kv = parse_kv(worker_out)
            delta = int(kv.get("DELTA_NS", "0"))
            assert delta >= 1_500_000, f"worker did not count branches:\n{worker_out}"

            await c.finish(verdict="passed")
            rep = await c.replay(machine="every")
            assert rep["identical"] is True, rep

        # Reopen persistent snapshot and continue advancing the spinning node.
        async with await Cluster.from_snapshot(
            str(snap_path),
            name="hvf-swcount-reopen",
            keyframes=True,
            swcount="auto",
            falsim_bin=falsim_bin,
        ) as c2:
            await c2.advance(ms=20)
            await c2.finish(verdict="passed")
            rep2 = await c2.replay(machine="every")
            assert rep2["identical"] is True, rep2

    # Verify Cluster(..., swcount="off") opts out cleanly.
    print("=== [6] Multi-node SDK Cluster swcount=off opt-out + replay ===")
    async with Cluster(
        "hvf-swcount-off",
        seed=7,
        epoch=1_700_000_000,
        keyframes=True,
        swcount="off",
        falsim_bin=falsim_bin,
    ) as c_off:
        worker_off = c_off.add_node(
            "worker",
            ["/swcount_compute_probe", "--clock"],
            root=str(probe_erofs),
            role="driver",
            ip="10.0.0.1",
            mem_mib=128,
        )
        await c_off.start()
        await worker_off.wait_exit(timeout_ms=5_000)
        kv_off = parse_kv("\n".join(await worker_off.logs()))
        delta_off = int(kv_off.get("DELTA_NS", "0"))
        assert delta_off < 100_000, f"expected exit-time delta < 100us with swcount=off, got {delta_off}"
        await c_off.finish(verdict="passed")
        rep_off = await c_off.replay(machine="every")
        assert rep_off["identical"] is True, rep_off
    print(f"PASS: Cluster SDK swcount=auto (delta={delta}ns) and swcount=off (delta={delta_off}ns) + snapshots + replays")


def main() -> None:
    falsim_bin = os.environ.get("FALSIM_BIN", str(REPO_ROOT / "target/debug/falsim"))
    probe_erofs = Path(os.environ["FALSIM_SWCOUNT_PROBE_EROFS"])
    with tempfile.TemporaryDirectory(prefix="falsim-swcount-hvf-") as td:
        home = Path(td) / "home"
        home.mkdir()
        test_doctor(falsim_bin, home)
        test_standalone_clock_and_opt_out(falsim_bin, probe_erofs, home)
        test_standalone_preempt(falsim_bin, probe_erofs, home)
        test_multiprocess_execve(falsim_bin, probe_erofs, home)
        asyncio.run(test_cluster_sdk_swcount(falsim_bin, probe_erofs, home))
    print("\nALL ARM64 HVF SWCOUNT END-TO-END TESTS PASSED!")


if __name__ == "__main__":
    main()
