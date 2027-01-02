#!/usr/bin/env python3
"""Guest driver for the FoundationDB multi-fault chaos & same-IP reboot scenario."""

import asyncio
import subprocess
from pathlib import Path

from guest_control import sim

CLUSTER_FILE = "/tmp/fdb.cluster"
Path(CLUSTER_FILE).write_text(
    "falsim:test1234@10.0.0.1:4500,10.0.0.2:4500,10.0.0.3:4500\n",
    encoding="utf-8",
)


def fdbcli(cmd: str, timeout: int = 8) -> tuple[int, str, str]:
    p = subprocess.run(
        [
            "/usr/local/bin/fdbcli",
            "-C",
            CLUSTER_FILE,
            "--timeout",
            str(timeout),
            "--exec",
            cmd,
        ],
        capture_output=True,
        text=True,
    )
    return p.returncode, p.stdout, p.stderr


async def main() -> None:
    for attempt in range(20):
        rc, out, err = fdbcli("configure new double memory", timeout=5)
        if rc == 0 and ("Database created" in out or "Configuration" in out):
            break
        await asyncio.sleep(0.5)
    else:
        raise RuntimeError((rc, out, err))

    rc, out, err = fdbcli("writemode on; set k0 v0; set k1 v1; get k1", timeout=10)
    assert rc == 0 and "`k1' is `v1'" in out, (rc, out, err)
    await sim.network.clog_link("fdb2", "fdb4", duration_ms=1500)
    await sim.pause("fdb5")
    await sim.step_clock("fdb4", delta_ms=250)
    await sim.set_clock_drift("fdb4", 500)
    await asyncio.sleep(0.15)
    await sim.resume("fdb5")
    await sim.crash("fdb2")
    await asyncio.sleep(0.05)
    await sim.restart("fdb2")
    await sim.network.unclog()

    results = []
    for i in range(5):
        rc, out, err = fdbcli(
            f"writemode on; set post_{i} ok_{i}; get post_{i}", timeout=8
        )
        ok = rc == 0 and f"`post_{i}' is `ok_{i}'" in out
        results.append({"i": i, "rc": rc, "ok": ok})
        if not ok:
            await asyncio.sleep(1.0)

    # Also verify pre-fault key survived recovery intact.
    rc_k0, out_k0, _ = fdbcli("get k0", timeout=8)
    assert rc_k0 == 0 and "`k0' is `v0'" in out_k0
    assert any(r["ok"] for r in results)
    await sim.report(
        {
            "results": results,
            "k0_ok": rc_k0 == 0 and "`k0' is `v0'" in out_k0,
        },
    )


if __name__ == "__main__":
    asyncio.run(main())
