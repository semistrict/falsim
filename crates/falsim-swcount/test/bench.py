import hashlib
import json
import sys


def sieve(limit):
    flags = bytearray(b"\x01") * (limit + 1)
    flags[0] = flags[1] = 0
    p = 2
    while p * p <= limit:
        if flags[p]:
            flags[p * p : limit + 1 : p] = bytes(len(range(p * p, limit + 1, p)))
        p += 1
    return sum(i for i, v in enumerate(flags) if v)


def main():
    scale = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    prime_sum = 0
    for _ in range(scale):
        prime_sum ^= sieve(200000)
    records = [
        {"id": i, "name": f"node-{i % 17}", "vals": [i, (i * 3) % 97, i ^ 0x5A]}
        for i in range(4000 * scale)
    ]
    raw = json.dumps(records)
    parsed = json.loads(raw)
    total = sum(r["vals"][1] for r in parsed)
    digest = hashlib.sha256(raw.encode()).hexdigest()[:16]
    print(f"python3_ok primes={prime_sum} total={total} sha={digest}")


if __name__ == "__main__":
    main()
