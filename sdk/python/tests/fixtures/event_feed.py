"""Read the event feed in pages, then park on it across a saved snapshot."""

import asyncio
import sys

from falsim.guest import signal, sim

WAIT_NS = 5_000_000_000


async def drain(cursor, **options):
    events = []
    while True:
        batch = await sim.feed(since_seq=cursor, **options)
        assert "gap" not in batch, batch
        events += batch["events"]
        cursor = batch["next_seq"]
        if cursor >= batch["latest_seq"]:
            return events, cursor, batch["cluster_ns"]


async def main():
    for value in [1, 1, 2, 3, 3]:
        await sim.observe("step", value)
    events, cursor, _ = await drain(0, max_events=2)
    seen = [e["payload"]["value"] for e in events if e["kind"] == "observe"]
    assert seen == [1, 1, 2, 3, 3], seen

    registered = await sim.ltl({"action": "register", "properties": [{"id": "feed"}]})
    await signal("parked")
    _, cursor, now = await drain(cursor)

    # The host saves and restores the cluster while this request is parked.
    woke = await sim.feed(since_seq=cursor, wait_until_ns=now + WAIT_NS)
    assert woke["woke_reason"] == "deadline", woke
    assert woke["cluster_ns"] >= now + WAIT_NS, woke
    observed = await sim.observe("step", 4)
    assert observed["seq"] == cursor + 1, (observed, cursor)

    if sys.argv[1] == "finish":
        result = {
            "id": "feed",
            "status": "pass",
            "has_implication": False,
            "antecedent_hits": 0,
            "steps_evaluated": 1,
            "end_ns": observed["cluster_ns"],
            "violations": [],
        }
        await sim.ltl(
            {"action": "finish", "monitor": registered["monitor"], "results": [result]}
        )


asyncio.run(main())
