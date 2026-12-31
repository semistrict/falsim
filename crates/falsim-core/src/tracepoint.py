"""One host GDB per traced node. Only inspect stopped read-only targets."""

import json
import os
import socket

import gdb


def inspect_point(point):
    if point.get("when") and not bool(gdb.parse_and_eval(point["when"])):
        return None
    result = {
        "at": point["at"],
        "values": {
            expr: str(gdb.parse_and_eval(expr)) for expr in point.get("print", [])
        },
    }
    if point.get("assert"):
        result["assert"] = point["assert"]
        result["passed"] = bool(gdb.parse_and_eval(point["assert"]))
    if point.get("stack"):
        frames = []
        frame = gdb.newest_frame()
        while frame and len(frames) < point["stack"]:
            line = frame.find_sal()
            frames.append({
                "pc": hex(frame.pc()),
                "function": frame.name(),
                "file": line.symtab.filename if line.symtab else None,
                "line": line.line,
            })
            frame = frame.older()
        result["stack"] = frames
    return result


def trace():
    with open("target.json", encoding="utf-8") as source:
        target = json.load(source)
    if target["offset"]:
        gdb.execute("symbol-file -o %d program" % target["offset"], to_string=True)
    points = {}
    for point in target["points"]:
        bp = gdb.Breakpoint(point["at"], internal=True)
        locations = bp.locations
        if len(locations) != 1 or locations[0].address is None:
            raise ValueError("expected a unique location for " + point["at"])
        addr = int(locations[0].address)
        bp.delete()
        if addr in points:
            raise ValueError("duplicate tracepoint address " + hex(addr))
        points[addr] = point
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind("control")
        listener.listen()
        print(json.dumps(list(points)), flush=True)
        while True:
            conn, _ = listener.accept()
            with conn:
                try:
                    address = int(conn.makefile("rb").readline())
                    gdb.execute("target remote " + os.path.abspath("control.rsp"), to_string=True)
                    try:
                        result = inspect_point(points[address])
                    finally:
                        gdb.execute("detach", to_string=True)
                    conn.sendall(json.dumps(result).encode())
                except Exception as error:
                    conn.sendall(("error:" + str(error)).encode())


try:
    trace()
except Exception as error:
    print("error:" + str(error), flush=True)
