"""All workload generation, synchronization and application checks run in this VM."""

import asyncio
import hashlib
import http.client
import json
import random
import sys
import time

from falsim.guest import sim

if not __debug__:
    raise RuntimeError("stress workloads require Python assertions")

mode, size, width, seed, peers, dirty_mib, window = sys.argv[1:]
window = int(window)
size, width, seed, peers, dirty_mib = map(int, (size, width, seed, peers, dirty_mib))
baseline = (500, 500, 0)


def request(conn, op="read"):
    conn.request("POST", "/" + op, body=b"")
    response = conn.getresponse()
    assert response.status == 200, (op, response.status)
    return tuple(map(int, response.read().split(b",")))


async def connect(name="db1"):
    for _ in range(200):
        conn = http.client.HTTPConnection(name, 8080, timeout=2)
        try:
            assert request(conn) == baseline
            return conn
        except (OSError, http.client.HTTPException):
            conn.close()
            await asyncio.sleep(0.05)
    raise RuntimeError(f"{name} did not become ready")


async def partition(conn):
    await sim.network.partition("driver", "db1")
    blocked = http.client.HTTPConnection("db1", 8080, timeout=0.1)
    try:
        # An idle keep-alive could also delay an HTTP response on this single-threaded server.
        blocked.connect()
    except TimeoutError:
        pass
    else:
        raise AssertionError("partition allowed a connection")
    finally:
        blocked.close()
        await sim.network.heal()
    assert request(conn) == baseline


async def recover(conn):
    await partition(conn)
    assert request(conn, "begin") == (500, 500, 1)
    assert request(conn, "transfer/1") == (499, 501, 1)
    conn.close()
    await sim.crash("db1")
    await sim.restart("db1")
    return await connect()


async def properties(conn, index, amount, lose):
    assert request(conn) == baseline
    if index % 97 == 0:
        conn = await recover(conn)
    elif index % 13 == 0:
        await partition(conn)
    assert request(conn, "begin") == (500, 500, 1)
    op = "lose" if lose else "transfer"
    result = request(conn, f"{op}/{amount}")
    assert request(conn, "commit") == (*result[:2], 0)
    if sum(result[:2]) != 1000:
        assert lose and result == (500 - amount, 499 + amount, 1)
        raise ValueError("balance loss", amount)
    assert result == (500 - amount, 500 + amount, 1)
    return result


async def shrink(conn, amount):
    # Zero must pass. Every candidate starts from the same warm parent.
    lo, hi, attempts = 0, amount, 0
    while True:
        candidate = (lo + hi) // 2 if hi - lo > 1 else 0
        attempts += 1
        try:
            await sim.fork(lambda n=candidate: properties(conn, 1, n, True))
        except ValueError as exc:
            assert exc.args == ("balance loss", candidate) and candidate > 0
            hi = candidate
        else:
            assert candidate == 0 and hi == 1
            return attempts


async def forks(conn, first, end):
    rng = random.Random(seed + first)
    pages = bytearray(dirty_mib << 20) if mode == "dirty" else None
    digest = hashlib.sha256()
    failures = shrinks = 0
    if mode == "transaction":
        assert request(conn, "begin") == (500, 500, 1)
        assert request(conn, "transfer/1") == (499, 501, 1)

    async def trial(index, amount):
        if mode == "dirty":
            assert not any(pages[::4096])
            pages[::4096] = b"x" * (len(pages) // 4096)
            assert pages.count(120) == len(pages) // 4096
        elif mode == "nested":

            async def inner():
                return index

            assert await sim.fork(inner) == index
        elif mode == "transaction":
            assert request(conn) == (499, 501, 1)
            assert request(conn, f"transfer/{amount}") == (499 - amount, 501 + amount, 1)
            assert request(conn, "commit") == (499 - amount, 501 + amount, 0)
        elif mode == "property":
            return await properties(conn, index, amount, index % 1000 == 0)
        return index

    for start in range(first, end, width):
        cases = [(i, rng.randrange(2, 499)) for i in range(start, min(start + width, end))]
        results = await asyncio.gather(
            *(sim.fork(lambda i=i, n=n: trial(i, n)) for i, n in cases),
            return_exceptions=True,
        )
        for (index, amount), result in zip(cases, results, strict=True):
            if mode == "property" and index % 1000 == 0:
                assert isinstance(result, ValueError) and result.args == ("balance loss", amount), result
                failures += 1
                shrinks += await shrink(conn, amount)
                result = ("expected", amount)
            elif isinstance(result, BaseException):
                raise result
            elif mode == "property":
                assert result == (500 - amount, 500 + amount, 1)
            else:
                assert result == index
            digest.update(repr((index, result)).encode())
        if pages is not None:
            assert not any(pages[::4096])
        if conn:
            assert request(conn) == ((499, 501, 1) if mode == "transaction" else baseline)
        assert not (await sim.status())["active_partitions"]
    return {"checksum": digest.hexdigest(), "failures": failures, "shrinks": shrinks}


async def main():
    connections = [await connect(f"db{i + 1}") for i in range(peers)]
    conn = connections[0] if connections else None
    extra = {}
    if mode == "idle":
        start = time.monotonic()
        await asyncio.sleep(size)
        assert time.monotonic() - start >= size
    elif mode == "scale":
        for _ in range(size):
            status = await sim.status()
            assert len(status["nodes"]) == peers + 1
            assert not any(n["crashed"] or n["exited"] for n in status["nodes"])
    elif mode == "recovery":
        for _ in range(size):
            conn = await recover(conn)
    elif mode in ("http", "record"):
        samples = []
        for i in range(size):
            start = time.monotonic_ns()
            assert request(conn) == baseline
            samples.append(time.monotonic_ns() - start)
        samples.sort()
        extra = {f"request_virtual_p{p}_ms": samples[(p * size - 1) // 100] / 1e6 for p in (50, 95, 99)}
    elif size <= window:
        extra = await forks(conn, 0, size)
    else:
        # Keep long-lived runs bounded without rebooting the database.
        digest = hashlib.sha256()
        extra = {"failures": 0, "shrinks": 0}
        for first in range(0, size, window):
            end = min(first + window, size)
            part = await sim.fork(lambda a=first, b=end: forks(conn, a, b))
            digest.update(part["checksum"].encode())
            for key in ("failures", "shrinks"):
                extra[key] += part[key]
            if conn:
                assert request(conn) == baseline
        extra["checksum"] = digest.hexdigest()
    print("FALSIM_STRESS", json.dumps(dict(completed=size, **extra)), flush=True)


if __name__ == "__main__":
    asyncio.run(main())
