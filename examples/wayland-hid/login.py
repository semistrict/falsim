"""Drive the display's paravirtual keyboard and pointer on guest time."""

import asyncio

from falsim import hid
from falsim.guest import sim


async def send(events):
    await sim.call("hid", {
        "node": "desktop",
        "events": [{"type": kind, "code": code, "value": value} for kind, code, value in events],
    })


async def main():
    await asyncio.sleep(2.5)
    x, y = 180, 140
    for target_y, steps, text in [(250, 12, "admin"), (325, 8, "umami"), (382, 8, "")]:
        for i in range(1, steps + 1):
            await send(hid.abs_move_events(
                round(x + (640 - x) * i / steps), round(y + (target_y - y) * i / steps)
            ))
            await asyncio.sleep(0.02)
        x, y = 640, target_y
        await asyncio.sleep(0.08)
        for pressed in (1, 0):
            await send([(hid.EV_KEY, hid.BTN_LEFT, pressed), (hid.EV_SYN, hid.SYN_REPORT, 0)])
            await asyncio.sleep(0.045 if pressed else 0.12)
        for char in text:
            for events in hid.char_press_release(char):
                await send(events)
                await asyncio.sleep(0.045)
        await asyncio.sleep(0.18)
    await asyncio.sleep(3.5)


asyncio.run(main())
