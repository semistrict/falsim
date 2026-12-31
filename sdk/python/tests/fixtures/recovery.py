"""Exercise the guest recovery protocol through the real coordinator."""

import asyncio
import sys

from falsim.guest import GuestClient, sim
from falsim.types import ClusterError


async def main():
    client = GuestClient()
    operation = await client.invoke("key", "write", "committed")
    await client.complete(operation, "ok")
    await client.owner("key", "peer", 1)
    await client.wait_recovery()
    try:
        await sim.set_buggify(True)
    except ClusterError as error:
        assert "cannot inject faults during recovery" in str(error)
    else:
        raise AssertionError("guest re-enabled faults during recovery")
    await client.observe("key", sys.argv[1])
    await client.verified()


asyncio.run(main())
