"""Exercise the guest recovery protocol through the real coordinator."""

import asyncio
import sys

from falsim.guest import GuestClient


async def main():
    client = GuestClient()
    operation = await client.invoke("key", "write", "committed")
    await client.complete(operation, "ok")
    await client.owner("key", "peer", 1)
    await client.wait_recovery()
    await client.observe("key", sys.argv[1])
    await client.verified()


asyncio.run(main())
