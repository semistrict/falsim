#!/usr/bin/env python3
"""End-to-end correctness, determinism, 0-skid preemption, and softfloat audit suite."""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST_DIR = Path(__file__).resolve().parent
SWC_BIN = Path(
    os.environ.get(
        "SWC_BIN",
        str(ROOT / "target/aarch64-unknown-none-softfloat/release/falsim-swcount"),
    )
)

STATS_RE = re.compile(
    r"\[swc\] mode=(\S+) elapsed_ms=(\d+) branches=(\d+) blocks=(\d+) "
    r"ind_miss=(\d+) ch_miss=(\d+) x(?:18_15|18_28)=(\d+) syscalls=(\d+) threads=(\d+) "
    r"ic_ivau=(\d+) inv=(\d+) sigs=(\d+) preempts=(\d+)"
)


def run_cmd(cmd, env=None, stdin_data=None):
    p = subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    if p.returncode != 0:
        raise AssertionError(
            f"command failed (rc={p.returncode}): {cmd}\n"
            f"stderr:\n{p.stderr.decode(errors='replace')}"
        )
    return p.stdout, p.stderr.decode(errors="replace")


def parse_stats(stderr_text):
    m = STATS_RE.search(stderr_text)
    if not m:
        raise AssertionError(f"missing [swc] stats line in stderr:\n{stderr_text}")
    return {
        "mode": m.group(1),
        "branches": int(m.group(3)),
        "blocks": int(m.group(4)),
        "threads": int(m.group(9)),
        "sigs": int(m.group(12)),
        "preempts": int(m.group(13)),
    }


def check_softfloat_binary():
    out_bytes, _ = run_cmd(["objdump", "-d", str(SWC_BIN)])
    out = out_bytes.decode(errors="replace")
    bad = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        ops = parts[3].split("//")[0]
        if re.search(r"\b[qvdsbh][0-9]+\b", ops):
            mnem_ops = f"{parts[2].strip()} {ops.strip()}"
            if not re.match(r"^(stp|ldp)\s+q[0-9]+,\s+q[0-9]+,\s+\[sp,", mnem_ops):
                bad.append(line.strip())
    if bad:
        raise AssertionError(f"unexpected FP/NEON instructions in softfloat binary:\n" + "\n".join(bad[:10]))
    print("PASS: softfloat audit (0 unexpected FP/NEON instructions)")


def check_mt_stress(tmp_path):
    bin_path = tmp_path / "stress_mt"
    run_cmd(["gcc", "-O2", "-pthread", str(TEST_DIR / "stress_mt.c"), "-o", str(bin_path)])
    want_out, _ = run_cmd([str(bin_path)])

    for label, extra in [
        ("cond", {"SWC_MODE": "cond", "SWC_STATS": "1"}),
        ("backedge", {"SWC_MODE": "backedge", "SWC_STATS": "1"}),
        ("cond+1000", {"SWC_MODE": "cond", "SWC_PREEMPT_EVERY": "1000", "SWC_STATS": "1"}),
        ("cond+17", {"SWC_MODE": "cond", "SWC_PREEMPT_EVERY": "17", "SWC_STATS": "1"}),
    ]:
        env = {**os.environ, **extra}
        got_out, err = run_cmd([str(SWC_BIN), str(bin_path)], env=env)
        if got_out != want_out:
            raise AssertionError(f"stress_mt ({label}) mismatch: got={got_out!r} want={want_out!r}")
        st = parse_stats(err)
        if st["threads"] < 8 or st["sigs"] != 1:
            raise AssertionError(f"stress_mt ({label}) unexpected stats: {st}")
    print(f"PASS: stress_mt (8 threads, x18/x28, LL/SC, NEON, SIGSEGV, preempt=1000 & 17): {want_out.decode().strip()}")


def check_determinism_and_zero_skid(tmp_path):
    # Short SQLite workload for exact branch-count invariance including tiny prime interval=17.
    sql_short = (TEST_DIR / "bench.sql").read_text().replace("40000", "2000").encode()
    want_out, _ = run_cmd(["/usr/bin/sqlite3", ":memory:"], stdin_data=sql_short)

    baseline_branches = None
    for interval in (0, 0, 100_000, 10_000, 17):
        env = {
            **os.environ,
            "SWC_MODE": "cond",
            "SWC_PREEMPT_EVERY": f"{interval:010d}",
            "SWC_STATS": "1",
        }
        got_out, err = run_cmd([str(SWC_BIN), "/usr/bin/sqlite3", ":memory:"], env=env, stdin_data=sql_short)
        if got_out != want_out:
            raise AssertionError(f"sqlite3 stdout mismatch at interval={interval}")
        st = parse_stats(err)
        if baseline_branches is None:
            baseline_branches = st["branches"]
        elif st["branches"] != baseline_branches:
            raise AssertionError(
                f"branch count drift at interval={interval}: got={st['branches']} want={baseline_branches}"
            )
        want_pre = 0 if interval == 0 else baseline_branches // interval
        if st["preempts"] != want_pre:
            raise AssertionError(
                f"preemption skid at interval={interval}: got={st['preempts']} want={want_pre}"
            )
    print(f"PASS: sqlite3 exact 0-skid invariance (branches={baseline_branches}, intervals=0/100k/10k/17)")

    # Deterministic single-threaded C binary (x18/x28 + LL/SC + NEON + SIGSEGV):
    # exact branch count + exact 0-skid preemption across intervals 0/100k/10k/17.
    det_bin = tmp_path / "stress_mt"
    want_det, _ = run_cmd([str(det_bin), "--det"])
    det_branches = None
    for interval in (0, 0, 100_000, 10_000, 17):
        env = {
            **os.environ,
            "SWC_MODE": "cond",
            "SWC_PREEMPT_EVERY": f"{interval:010d}",
            "SWC_STATS": "1",
        }
        got_det, err = run_cmd([str(SWC_BIN), str(det_bin), "--det"], env=env)
        if got_det != want_det:
            raise AssertionError(f"stress_mt --det stdout mismatch at interval={interval}")
        st = parse_stats(err)
        if det_branches is None:
            det_branches = st["branches"]
        elif st["branches"] != det_branches:
            raise AssertionError(
                f"stress_mt --det branch drift at interval={interval}: {st['branches']} vs {det_branches}"
            )
        want_pre = 0 if interval == 0 else det_branches // interval
        if st["preempts"] != want_pre:
            raise AssertionError(
                f"stress_mt --det preempt skid at interval={interval}: {st['preempts']} vs {want_pre}"
            )
    print(f"PASS: stress_mt --det exact 0-skid invariance (branches={det_branches}, intervals=0/100k/10k/17)")

    # jq 0-skid preemption check (jq randomizes hash seeds via AT_RANDOM on host Linux,
    # so assert exact preempts == branches // interval on each run).
    jq_in = tmp_path / "jq_det.json"
    jq_in.write_text("[" + ",".join(f'{{"v":{i}}}' for i in range(5000)) + "]\n")
    want_jq, _ = run_cmd(["/usr/bin/jq", "map(.v) | add", str(jq_in)])
    for interval in (0, 500_000, 10_000):
        env = {
            **os.environ,
            "SWC_MODE": "cond",
            "SWC_PREEMPT_EVERY": f"{interval:010d}",
            "SWC_STATS": "1",
        }
        got_jq, err = run_cmd([str(SWC_BIN), "/usr/bin/jq", "map(.v) | add", str(jq_in)], env=env)
        if got_jq != want_jq:
            raise AssertionError(f"jq stdout mismatch at interval={interval}")
        st = parse_stats(err)
        want_pre = 0 if interval == 0 else st["branches"] // interval
        if st["preempts"] != want_pre:
            raise AssertionError(f"jq preempt skid at interval={interval}: {st['preempts']} vs {want_pre}")
    print("PASS: jq 0-skid preemption invariance (intervals=0/500k/10k)")


def check_cc1(tmp_path):
    cc1_out, _ = run_cmd(["gcc", "-print-prog-name=cc1"])
    cc1 = cc1_out.decode().strip()
    pre = tmp_path / "stress_mt.i"
    s_nat = tmp_path / "nat.s"
    s_swc = tmp_path / "swc.s"
    run_cmd(["gcc", "-E", str(TEST_DIR / "stress_mt.c"), "-o", str(pre)])
    run_cmd([cc1, "-fpreprocessed", "-quiet", "-O2", str(pre), "-o", str(s_nat)])
    env = {**os.environ, "SWC_MODE": "cond", "SWC_PREEMPT_EVERY": "10000000", "SWC_STATS": "1"}
    _, err = run_cmd([str(SWC_BIN), cc1, "-fpreprocessed", "-quiet", "-O2", str(pre), "-o", str(s_swc)], env=env)
    if s_nat.read_bytes() != s_swc.read_bytes():
        raise AssertionError("gcc cc1 -O2 assembly output mismatch")
    st = parse_stats(err)
    print(f"PASS: gcc cc1 -O2 bit-identical asm (branches={st['branches']}, blocks={st['blocks']})")


def check_edge_cases(tmp_path):
    bin_path = tmp_path / "edge_cases"
    run_cmd(["gcc", "-O2", "-pthread", str(TEST_DIR / "edge_cases.c"), "-o", str(bin_path)])
    for interval in (0, 17):
        env = {
            **os.environ,
            "SWC_REWRAP_EXEC": "1",
            "SWC_MODE": "cond",
            "SWC_PREEMPT_EVERY": str(interval),
            "SWC_STATS": "1",
        }
        out, _ = run_cmd([str(SWC_BIN), str(bin_path)], env=env)
        text = out.decode(errors="replace").strip()
        if text != "EDGE_CASES_OK":
            raise AssertionError(f"edge_cases unexpected output at interval={interval}: {text!r}")
    print("PASS: edge_cases (EFAULT, execveat memfd/NOFOLLOW/bad-interp, SA_ONSTACK, custom-stack clone, ic ivau, TLS reclaim)")


def check_llsc_retry_determinism(tmp_path):
    bin_path = tmp_path / "llsc_det"
    run_cmd(["gcc", "-O2", str(TEST_DIR / "llsc_det.c"), "-o", str(bin_path)])

    # Verify in-block `cbnz Ws, <ldaxr>` retry keeps BOTH branches AND block count identical.
    inline_base = None
    for retries in (0, 5):
        env = {**os.environ, "SWC_MODE": "cond", "SWC_PREEMPT_EVERY": "0", "SWC_STATS": "1"}
        out, err = run_cmd([str(SWC_BIN), str(bin_path), str(retries), "0", "1"], env=env)
        if out.decode(errors="replace").strip() != "LLSC_INLINE_OK 2000 2000":
            raise AssertionError(f"llsc_det inline unexpected output for retries={retries}: {out!r}")
        st = parse_stats(err)
        if inline_base is None:
            inline_base = st
        elif st["branches"] != inline_base["branches"] or st["blocks"] != inline_base["blocks"]:
            raise AssertionError(f"llsc_det inline drift (retries={retries}): {inline_base} vs {st}")

    # Verify exact branch invariance AND exact interval=1 preemption across ALL LL/SC shapes
    # (including clang `cbnz Ws, yield` before ldaxr, inverted `cbz Ws, done; b ldaxr`,
    # page-crossing pair, and free spinlock).
    baseline = None
    for interval in (0, 1):
        for retries in (0, 5):
            env = {
                **os.environ,
                "SWC_MODE": "cond",
                "SWC_PREEMPT_EVERY": str(interval),
                "SWC_STATS": "1",
            }
            out, err = run_cmd([str(SWC_BIN), str(bin_path), str(retries)], env=env)
            text = out.decode(errors="replace").strip()
            if text != "LLSC_DET_OK 2000 2000 200 1 200 500 500":
                raise AssertionError(
                    f"llsc_det unexpected output for interval={interval} retries={retries}: {text!r}"
                )
            st = parse_stats(err)
            if baseline is None:
                baseline = st
            elif st["branches"] != baseline["branches"]:
                raise AssertionError(
                    f"llsc_det branch drift (interval={interval}, retries={retries}): "
                    f"{baseline['branches']} vs {st['branches']}"
                )
            if interval == 1 and st["preempts"] != st["branches"]:
                raise AssertionError(
                    f"llsc_det exact-mode preempt drift (retries={retries}): "
                    f"preempts={st['preempts']} vs branches={st['branches']}"
                )
    # Verify genuine spin-before-STXR backward branch IS counted and preemptible.
    env = {**os.environ, "SWC_MODE": "cond", "SWC_PREEMPT_EVERY": "1", "SWC_STATS": "1"}
    _, err_s10 = run_cmd([str(SWC_BIN), str(bin_path), "0", "10"], env=env)
    _, err_s500 = run_cmd([str(SWC_BIN), str(bin_path), "0", "500"], env=env)
    st10 = parse_stats(err_s10)
    st500 = parse_stats(err_s500)
    if st500["branches"] - st10["branches"] < 400 or st500["preempts"] != st500["branches"]:
        raise AssertionError(f"genuine LL/SC spin loop was not counted/preempted: {st10} vs {st500}")
    print(
        f"PASS: llsc_det all 7 shapes + exact interval=1 + inline blocks "
        f"(branches={baseline['branches']}, inline_blocks={inline_base['blocks']}, retries=0 vs 5)"
    )


def main():
    if not SWC_BIN.is_file():
        print(f"missing binary: {SWC_BIN}", file=sys.stderr)
        sys.exit(1)
    if os.environ.get("SWC_SKIP_SOFTFLOAT") != "1":
        check_softfloat_binary()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        check_mt_stress(tmp_path)
        check_edge_cases(tmp_path)
        check_llsc_retry_determinism(tmp_path)
        check_determinism_and_zero_skid(tmp_path)
        check_cc1(tmp_path)
    print("ALL VERIFICATION CHECKS PASSED")


if __name__ == "__main__":
    main()
