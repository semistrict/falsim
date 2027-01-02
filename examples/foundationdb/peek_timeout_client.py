#!/usr/bin/env python3
"""Guest driver for FoundationDB commit 446079cc6a (PR #13248):
compares `--knob_peek_reply_timeout=0` (pre-fix wait-forever behavior) against
`--knob_peek_reply_timeout=2` (post-fix sender-side peek timeout) while the client
clogs all TLog -> Storage Server links.
"""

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

    # Seed initial keys so both Storage Servers (fdb4, fdb5) are actively peeking TLogs.
    rc, out, err = fdbcli("writemode on; set seed_k seed_v; get seed_k", timeout=10)
    assert rc == 0 and "`seed_k' is `seed_v'" in out, (rc, out, err)
    clog_ms = (await sim.status())["cluster_ns"] // 1_000_000
    for log in ("fdb2", "fdb3"):
        await sim.network.clog_link(log, "fdb4", duration_ms=15_000)

    # Keep writing new mutations while TLog <-> fdb4 is clogged for ~8s VT.
    # fdb4's ServerPeekCursor will have an in-flight TLogPeekRequest waiting on
    # the clogged TLog; with peek_reply_timeout=2 it fires PeekReplyTimeout every
    # ~2s, whereas with peek_reply_timeout=0 it sits stuck with 0 retries.
    for i in range(6):
        fdbcli(f"writemode on; set clog_{i} val_{i}", timeout=3)
        await asyncio.sleep(1.2)

    await sim.network.unclog()
    unclog_ms = (await sim.status())["cluster_ns"] // 1_000_000

    rc2, out2, _ = fdbcli("writemode on; set post_k post_v; get post_k", timeout=10)
    await sim.report({"clog_ms": clog_ms, "unclog_ms": unclog_ms, "post_ok": rc2 == 0 and "`post_k' is `post_v'" in out2})


if __name__ == "__main__":
    asyncio.run(main())
