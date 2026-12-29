#!/usr/bin/env python3
import math
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWC_EXEC = Path(
    os.environ.get(
        "SWC_BIN",
        str(ROOT / "target/aarch64-unknown-none-softfloat/release/falsim-swcount"),
    )
)
TEST_DIR = ROOT / "test"

STATS_RE = re.compile(
    r"\[swc\] mode=(\S+) elapsed_ms=(\d+) branches=(\d+) blocks=(\d+) "
    r"(?:ind_miss=(\d+) ch_miss=(\d+) )?"
    r"x(?:27|18)_(?:28|15)=(\d+) syscalls=(\d+) threads=(\d+) ic_ivau=(\d+) inv=(\d+) "
    r"sigs=(\d+) preempts=(\d+)"
)


def run_once(cmd, env=None, stdin_data=None):
    t0 = time.monotonic()
    p = subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    dt_ms = (time.monotonic() - t0) * 1000.0
    return p.returncode, p.stdout, p.stderr, dt_ms


def bench_app(name, cmd, stdin_data=None, trials=3, nat_trials=5):
    nat_times = []
    want_out = None
    for _ in range(nat_trials):
        rc, out, err, dt = run_once(cmd, stdin_data=stdin_data)
        if rc != 0:
            print(f"FAIL native {name}: rc={rc} stderr={err.decode(errors='replace')}")
            sys.exit(1)
        if want_out is None:
            want_out = out
        nat_times.append(dt)
    agg = min if os.environ.get("SWC_AGG") == "min" else statistics.median
    nat_ms = agg(nat_times)

    modes = [
        ("dbi_only", {"SWC_MODE": "dbi_only", "SWC_STATS": "1"}),
        ("backedge", {"SWC_MODE": "backedge", "SWC_STATS": "1"}),
        ("cond", {"SWC_MODE": "cond", "SWC_STATS": "1"}),
        ("cond+10M", {"SWC_MODE": "cond", "SWC_PREEMPT_EVERY": "10000000", "SWC_STATS": "1"}),
    ]

    ratios = {}
    med_ms = {}
    last_meta = {}
    for label, extra_env in modes:
        env = os.environ.copy()
        env.update(extra_env)
        times = []
        meta = None
        for _ in range(trials):
            rc, out, err, dt = run_once([str(SWC_EXEC)] + cmd, env=env, stdin_data=stdin_data)
            err_s = err.decode(errors="replace")
            if rc != 0:
                print(f"FAIL {name} ({label}): rc={rc}\nstderr:\n{err_s}")
                sys.exit(1)
            if out != want_out:
                print(
                    f"FAIL {name} ({label}) stdout mismatch:\n"
                    f"  got:  {out[:200]!r}\n  want: {want_out[:200]!r}"
                )
                sys.exit(1)
            times.append(dt)
            m = STATS_RE.search(err_s)
            if m:
                meta = {
                    "branches": int(m.group(3)),
                    "blocks": int(m.group(4)),
                    "ind_miss": int(m.group(5) or 0),
                    "ch_miss": int(m.group(6) or 0),
                    "x_rew": int(m.group(7)),
                    "threads": int(m.group(9)),
                    "ic_ivau": int(m.group(10)),
                    "inv": int(m.group(11)),
                    "sigs": int(m.group(12)),
                    "preempts": int(m.group(13)),
                }
        med_ms[label] = agg(times)
        ratios[label] = med_ms[label] / nat_ms
        if label == "cond+10M" and meta:
            last_meta = meta

    print(
        f"{name:<18} {nat_ms:7.1f}ms | "
        f"{ratios['dbi_only']:6.2f}x {ratios['backedge']:6.2f}x "
        f"{ratios['cond']:6.2f}x {ratios['cond+10M']:6.2f}x ({med_ms['cond+10M']:5.1f}ms) | "
        f"{last_meta.get('branches', 0):11d} {last_meta.get('blocks', 0):7d} "
        f"{last_meta.get('ind_miss', 0):7d} {last_meta.get('x_rew', 0):6d} "
        f"{last_meta.get('ic_ivau', 0):6d} {last_meta.get('inv', 0):3d} "
        f"{last_meta.get('sigs', 0):3d} {last_meta.get('preempts', 0):3d}",
        flush=True,
    )
    return ratios, nat_ms, med_ms


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        subprocess.run(
            ["/usr/lib/jvm/java-21-openjdk-arm64/bin/javac", "-d", tmp, str(TEST_DIR / "Bench.java")],
            check=True,
        )

        # 32 MiB pseudo-random semi-compressible payload for zstd (~60-100ms native).
        zstd_in = tmp_path / "payload.bin"
        zstd_out = tmp_path / "payload.zst"
        rng = 0x123456789ABCDEF0
        buf = bytearray()
        for i in range(65536):
            rng = (rng * 6364136223846793005 + 1) & 0xFFFFFFFFFFFFFFFF
            buf.extend(
                f'{{"i":{i},"k":"{rng:016x}","v":{(rng >> 16) & 0xFFFF},"ok":true}}\n'.encode()
            )
        zstd_in.write_bytes(bytes(buf) * 8)

        # 6 MiB JSON array for jq.
        jq_in = tmp_path / "data.json"
        items = ",".join(f'{{"id":{i},"v":{(i * 19) % 1000}}}' for i in range(200000))
        jq_in.write_text(f"[{items}]\n")

        sql_big = (TEST_DIR / "bench.sql").read_text().replace("40000", "250000").encode()

        print(
            f"{'application':<18} {'native':>9} | "
            f"{'dbi':>7} {'back':>7} {'cond':>7} {'c+10M':>7} {'(ms)':>9} | "
            f"{'branches':>11} {'blocks':>7} {'ind_ms':>7} {'x_rew':>6} {'ivau':>6} {'inv':>3} {'sig':>3} {'pre':>3}",
            flush=True,
        )
        print("-" * 134, flush=True)

        rows = [
            bench_app("python3 (steady)", ["/usr/bin/python3", str(TEST_DIR / "bench.py"), "12"]),
            bench_app("node V8+Wasm", ["/usr/bin/node", str(TEST_DIR / "bench.js"), "8"]),
            bench_app(
                "java HotSpot C2",
                ["/usr/lib/jvm/java-21-openjdk-arm64/bin/java", "-cp", tmp, "Bench", "10"],
            ),
            bench_app("sqlite3 (250k)", ["/usr/bin/sqlite3", ":memory:"], stdin_data=sql_big),
            bench_app("zstd -3 (32MB)", ["/usr/bin/zstd", "-q", "-f", "-3", str(zstd_in), "-o", str(zstd_out)]),
            bench_app("jq (200k rows)", ["/usr/bin/jq", "map(.v) | add", str(jq_in)]),
        ]
        all_r = [r for r, _, _ in rows]
        tot_nat = sum(n for _, n, _ in rows)
        tot_c10 = sum(m["cond+10M"] for _, _, m in rows)
        print("-" * 134, flush=True)
        gm = {
            k: math.exp(sum(math.log(r[k]) for r in all_r) / len(all_r))
            for k in ("dbi_only", "backedge", "cond", "cond+10M")
        }
        print(
            f"{'GEOMEAN / TOTAL':<18} {tot_nat:7.1f}ms | "
            f"{gm['dbi_only']:6.2f}x {gm['backedge']:6.2f}x "
            f"{gm['cond']:6.2f}x {gm['cond+10M']:6.2f}x ({tot_c10:5.1f}ms) |",
            flush=True,
        )


if __name__ == "__main__":
    main()
