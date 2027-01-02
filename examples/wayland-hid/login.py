"""Drive the display's paravirtual keyboard and pointer on guest time."""

import asyncio
import json

EV_SYN = 0
EV_KEY = 1
EV_ABS = 3
SYN_REPORT = 0
ABS_X = 0
ABS_Y = 1
BTN_LEFT = 0x110
KEY_LEFTSHIFT = 42

_KEY_CODES = {
    "a": 30, "b": 48, "c": 46, "d": 32, "e": 18, "f": 33, "g": 34, "h": 35,
    "i": 23, "j": 36, "k": 37, "l": 38, "m": 50, "n": 49, "o": 24, "p": 25,
    "q": 16, "r": 19, "s": 31, "t": 20, "u": 22, "v": 47, "w": 17, "x": 45,
    "y": 21, "z": 44,
}


def abs_move_events(x: int, y: int, width: int = 1280, height: int = 720):
    ax = max(0, min(32767, round(x * 32767 / max(1, width - 1))))
    ay = max(0, min(32767, round(y * 32767 / max(1, height - 1))))
    return [(EV_ABS, ABS_X, ax), (EV_ABS, ABS_Y, ay), (EV_SYN, SYN_REPORT, 0)]


def char_press_release(ch: str):
    code = _KEY_CODES[ch.lower()]
    if ch.isupper():
        return [
            [(EV_KEY, KEY_LEFTSHIFT, 1), (EV_KEY, code, 1), (EV_SYN, SYN_REPORT, 0)],
            [(EV_KEY, code, 0), (EV_KEY, KEY_LEFTSHIFT, 0), (EV_SYN, SYN_REPORT, 0)],
        ]
    return [
        [(EV_KEY, code, 1), (EV_SYN, SYN_REPORT, 0)],
        [(EV_KEY, code, 0), (EV_SYN, SYN_REPORT, 0)],
    ]


async def send(events):
    body = json.dumps({
        "node": "desktop",
        "events": [{"type": kind, "code": code, "value": value} for kind, code, value in events],
    }).encode("utf-8")
    reader, writer = await asyncio.open_connection("falsim", 80)
    try:
        req = (
            "POST /sim/hid HTTP/1.1\r\nHost: falsim\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(req)
        await writer.drain()
        raw = await reader.read()
        if not raw:
            raise RuntimeError("empty HTTP response from http://falsim/sim/hid")
        head, _, resp_body = raw.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise RuntimeError(f"malformed HTTP response from /sim/hid: {status_line!r}")
        code = int(parts[1])
        if not (200 <= code < 300):
            detail = resp_body.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"POST /sim/hid failed with HTTP {code}: {detail}")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    await asyncio.sleep(2.5)
    x, y = 180, 140
    for target_y, steps, text in [(250, 12, "admin"), (325, 8, "umami"), (382, 8, "")]:
        for i in range(1, steps + 1):
            await send(abs_move_events(
                round(x + (640 - x) * i / steps), round(y + (target_y - y) * i / steps)
            ))
            await asyncio.sleep(0.02)
        x, y = 640, target_y
        await asyncio.sleep(0.08)
        for pressed in (1, 0):
            await send([(EV_KEY, BTN_LEFT, pressed), (EV_SYN, SYN_REPORT, 0)])
            await asyncio.sleep(0.045 if pressed else 0.12)
        for char in text:
            for events in char_press_release(char):
                await send(events)
                await asyncio.sleep(0.045)
        await asyncio.sleep(0.18)
    await asyncio.sleep(3.5)


asyncio.run(main())
