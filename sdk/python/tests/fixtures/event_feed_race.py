"""Wait on feed deadlines while a busy peer signals around each of them."""

import asyncio
import socket
import sys

from falsim.guest import signal, sim

ROUNDS = 40


async def driver():
    cursor, now, expired, ticks = 0, 0, 0, 0
    for turn in range(ROUNDS):
        until = now + 1_250_000 + turn * 37_000
        while now < until:
            batch = await sim.feed(since_seq=cursor, wait_until_ns=until)
            for event in batch["events"]:
                # A page's clock promises that nothing earlier is still to come.
                assert event["cluster_ns"] >= expired, (event, expired)
                expired = event["cluster_ns"]
                ticks += event["payload"].get("name") == "tick"
            cursor, now = batch["next_seq"], batch["cluster_ns"]
            if cursor == batch["latest_seq"]:
                assert now >= expired, (now, expired)
                expired = now
    assert ticks > ROUNDS, ticks


async def peer():
    # Sending moves this VM's clock even where computing alone does not.
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    turn = 0
    while True:
        for size in range(20 + turn % 7 * 9):
            sock.sendto(b"x" * (size + 1), ("driver", 9))
        if turn % 3 == 0:
            await signal("tick", {"turn": turn})
        turn += 1


asyncio.run(driver() if sys.argv[1] == "driver" else peer())
