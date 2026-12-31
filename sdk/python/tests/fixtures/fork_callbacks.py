"""Exercise disposable whole-cluster forks from inside a service VM."""

import asyncio
from pathlib import Path

from falsim.guest import sim


async def trial(delay):
    path = Path("/tmp/child")
    assert not path.exists()
    path.touch()
    assert not (await sim.status())["active_partitions"]
    await sim.network.partition("svc", "peer")
    await asyncio.sleep(delay)
    return delay, len((await sim.status())["active_partitions"])


async def fail():
    raise ValueError("child failed")


async def oversized():
    return b"x" * 48_000


async def main():
    before = (await sim.status())["cluster_ns"]
    values = await asyncio.gather(*(sim.fork(lambda d=d: trial(d)) for d in [2, 0]))
    assert values == [(2, 2), (0, 2)]
    after = await sim.status()
    assert after["cluster_ns"] - before < 1_000_000_000
    assert not after["active_partitions"]
    assert not Path("/tmp/child").exists()
    errors = await asyncio.gather(
        sim.fork(fail), sim.fork(lambda: trial(0)), sim.fork(oversized), return_exceptions=True
    )
    assert isinstance(errors[0], ValueError) and str(errors[0]) == "child failed"
    assert errors[1] == (0, 2)
    assert isinstance(errors[2], ValueError) and "48000 bytes" in str(errors[2])
    assert await sim.fork(lambda: sim.fork(lambda: trial(0))) == (0, 2)

    async def links():
        return len((await sim.status())["active_partitions"])

    assert await sim.compare_recovery(links, {"heal": sim.network.heal}) == 0
    try:
        await sim.compare_recovery(links, {"cut": lambda: sim.network.partition("svc", "peer")})
    except AssertionError as err:
        assert "cut" in str(err)
    else:
        raise AssertionError("missed inconsistent branch")
    assert await links() == 0
    await sim.report(values)


asyncio.run(main())
