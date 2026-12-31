"""Linux cluster workloads for the stress subcommand of bench.py."""

import datetime
import hashlib
import json
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import bench

HERE = Path(__file__).resolve().parent
# Pinned linux/amd64 Python 3.13 Alpine manifest. Override for other guest architectures.
IMAGE = "python@sha256:8f4d8ec8d5b2dfa4e337d6d8daf296a1f71203635ba2a1986873e3f617ec8391"
FORKS = {"empty", "dirty", "nested", "transaction", "property"}
SIZES = {
    # One full batch per workload. Smoke and PR runs also cover non-fork workloads.
    "quick": {"empty": 32, "dirty": 32, "transaction": 32},
    "smoke": {
        "empty": 3,
        "dirty": 3,
        "nested": 2,
        "transaction": 3,
        "property": 3,
        "http": 8,
        "recovery": 1,
        "scale": 2,
        "idle": 2,
        "record": 8,
    },
    "pr": {
        "empty": 16,
        "dirty": 8,
        "nested": 4,
        "transaction": 8,
        "property": 16,
        "http": 128,
        "recovery": 2,
        "scale": 4,
        "idle": 60,
        "record": 64,
    },
    "nightly": {
        "empty": 10_000,
        "dirty": 10_000,
        "nested": 1000,
        "transaction": 10_000,
        "property": 100_000,
        "http": 100_000,
        "recovery": 100,
        "scale": 128,
        "idle": 3600,
        "record": 10_000,
    },
}


def spec(mode, size, width, nodes, seed, dirty_mib, image, window):
    sdk = HERE.parent / "sdk/python/falsim"

    def guest(name, script, *args):
        files = [{"path": "/build/" + script, "contents": (HERE / "stress" / script).read_text()}]
        if name == "driver":
            files.extend(
                {"path": "/build/falsim/" + module, "contents": (sdk / module).read_text()}
                for module in ("__init__.py", "ebpf.py", "guest.py", "types.py", "cov.py")
            )
        return {
            "name": name,
            "role": "driver" if name == "driver" else "service",
            "image": image,
            "command": ["python3", "-u", "/build/" + script, *map(str, args)],
            "files": files,
        }

    driver = guest("driver", "driver.py", mode, size, width, seed, nodes - 1, dirty_mib, window)
    return {
        "name": "stress",
        "mem_mib": 160,
        "stop_when": "driver",
        "slice_us": 250,
        "max_virtual_ms": max(120_000, size * 2000),
        "network": {"latency_ms": 1},
        "nodes": [driver, *(guest(f"db{i}", "database.py") for i in range(1, nodes))],
    }


def percentiles(name, ns):
    ordered = sorted(ns)
    return {f"{name}_p{p}_ms": ordered[(p * len(ns) - 1) // 100] / 1e6 for p in (50, 95, 99)}


def timings(stderr, grouped=False):
    groups = {}
    for kind, depth, ns in re.findall(r"^falsim-bench (child|batch) (\d+) (\d+)$", stderr, re.MULTILINE):
        level = int(depth) - int(grouped)
        key = ("group_" if level < 0 else "nested_" if level else "") + kind
        groups.setdefault(key, []).append(int(ns))
    result = {}
    for key, times in groups.items():
        result.update(percentiles(key, times))
        result[key + "_count"] = len(times)
        result[key + "_s"] = sum(times) / 1e9
    return result


class Monitor:
    """Sample the timed process from outside its address space."""

    def __init__(self, profile, perf=False):
        self.perf = perf
        self.profile = profile
        self.done = threading.Event()
        self.points = []

    def start(self, pid):
        self.thread = threading.Thread(target=self.watch, args=(pid,))
        self.thread.start()

    def stop(self):
        self.done.set()
        self.thread.join()

    def watch(self, pid):
        start = time.monotonic()
        while not self.done.wait(0.05 if self.profile else 0.25):
            try:
                (child,) = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
                if self.perf:
                    (child,) = Path(f"/proc/{child}/task/{child}/children").read_text().split()
                proc = Path("/proc") / child
                rollup = (proc / "smaps_rollup").read_text()
                pss = next(
                    int(line.split()[1]) for line in rollup.splitlines() if line.startswith("Pss:")
                )
                point = {"s": time.monotonic() - start, "pss_mib": pss / 1024}
                if self.profile:
                    stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
                    point.update(
                        minor_faults=int(stat[7]),
                        major_faults=int(stat[9]),
                        threads=int(stat[17]),
                        cpu_ticks=int(stat[11]) + int(stat[12]),
                    )
                self.points.append(point)
            except (OSError, ValueError, StopIteration):
                continue

    def metrics(self):
        if not self.points:
            return {}
        pss = [p["pss_mib"] for p in self.points]
        n = max(1, len(pss) // 4)
        return {
            "peak_pss_mib": max(pss),
            "pss_samples": len(pss),
            "pss_growth_mib": statistics.median(pss[-n:]) - statistics.median(pss[:n]),
        }


def sample(build, worker, config, args, folder, profile=None):
    mode, size, width, nodes, cores = config
    project = Path(folder)
    window = min(args.window_batches, max(1, 1024 // width)) * width
    document = spec(mode, size, width, nodes, args.seed, args.dirty_mib, args.image, window)
    (project / "test.json").write_text(json.dumps(document))
    env = {**build.env, "FALSIM_PROGRESS": "off", "FALSIM_BENCH_CALLBACKS": "1"}
    cmd = [build.launcher]
    monitor = Monitor(profile, args.perf)
    workers = min(args.workers or cores, width)
    argv = [
        *cmd,
        "run",
        "--json",
        "--clock",
        "exits",
        "--epoch",
        bench.EPOCH,
        "--seed",
        str(args.seed),
        "--fork-workers",
        str(workers),
        "test.json",
    ]
    if mode != "record":
        argv.append("--no-keyframes")
    if profile and args.perf:
        argv = [
            "perf",
            "record",
            "-F",
            "99",
            "-g",
            "--call-graph",
            "dwarf",
            "-o",
            str(profile) + ".data",
            "--",
            *argv,
        ]
    row, err, out = bench.measure(
        argv, worker, env, folder, cwd=folder, timeout=args.timeout, monitor=monitor
    )
    if profile:
        Path(str(profile) + ".json").write_text(
            json.dumps(
                {
                    "resources": monitor.points,
                    "callbacks": [s for s in err.splitlines() if s.startswith("falsim-bench ")],
                }
            )
        )
    if "error" in row and not out.startswith("{"):
        raise RuntimeError(row["error"] + out[-500:])
    manifest = json.loads(out)
    recording = manifest["id"]
    logs = subprocess.check_output(
        [*cmd, "logs", recording, "driver"], env=env, cwd=folder, timeout=args.timeout, text=True
    )
    reports = [
        line.split("FALSIM_STRESS ", 1)[1] for line in logs.splitlines() if "FALSIM_STRESS " in line
    ]
    if "error" in row or len(reports) != 1 or manifest["verdict"]["state"] != "passed":
        raise RuntimeError(f"guest failed or missing completion report: {logs[-800:]}")
    report = json.loads(reports[0])
    if report["completed"] != size or not manifest["trace_hash"]:
        raise RuntimeError(f"incomplete sample: {report}")
    virtual = manifest["outcome"]["cluster_ns"] / 1e9
    row.update(
        report,
        **timings(err, size > window),
        **monitor.metrics(),
        virtual=virtual,
        trace=manifest["trace_hash"],
        recording=recording,
        workers=workers,
        spec_sha256=file_hash(project / "test.json"),
        guest_sha256=guest_hashes(manifest, project),
        recording_bytes=bench.tree_bytes(project / ".falsim"),
        simulated_per_s=virtual / row["wall"],
        cores=cores,
        nodes=nodes,
        batch=width,
    )
    if (
        mode in FORKS
        and "child_count" in row
        and (
            row["child_count"] != size + report["shrinks"]
            or row["batch_count"] != (size + width - 1) // width + report["shrinks"]
            or mode == "nested"
            and row.get("nested_child_count") != size
        )
    ):
        raise RuntimeError("incomplete callback timings")
    if mode != "idle":
        row.update(
            tests_per_s=size / row["wall"], cpu_ms_per_test=(row["user"] + row["sys"]) * 1000 / size
        )
    replay, _, out = bench.measure(
        [*cmd, "replay", "--machine", "every", "--json", recording],
        worker,
        env,
        folder,
        cwd=folder,
        timeout=args.timeout,
    )
    if "error" in replay or not json.loads(out)["identical"]:
        raise RuntimeError(f"replay failed: {replay} {out[-500:]}")
    row["replay_s"] = replay["wall"]
    return row


def positive(text):
    n = int(text)
    if n <= 0:
        raise ValueError("expected a positive integer")
    return n


def numbers(text):
    return list(dict.fromkeys(map(positive, text.split(","))))


def arguments(parser):
    parser.add_argument("--falsim", action="append", required=True, metavar="LABEL=PATH")
    parser.add_argument(
        "--suite",
        choices=SIZES,
        default="smoke",
        help="quick runs one batch each of empty, dirty and transaction for local tuning",
    )
    parser.add_argument("--only", help="comma-separated names: " + ", ".join(SIZES["smoke"]))
    parser.add_argument("--cases", type=positive, help="override size (virtual seconds for idle)")
    parser.add_argument("--batch", type=numbers, help="comma-separated sibling counts, 1..256")
    parser.add_argument(
        "--window-batches",
        type=positive,
        default=64,
        help="batches per disposable parent (up to 1024 cases)",
    )
    parser.add_argument("--nodes", type=numbers, help="cluster sizes for scale, including the driver")
    parser.add_argument(
        "--workers", type=positive, help="limit concurrent fork workers independently of CPU count"
    )
    parser.add_argument("--cores", type=numbers, help="CPU counts to sweep, e.g. 1,2,4")
    parser.add_argument("--cpus", help="ordered taskset CPU list for the sweep")
    parser.add_argument("--dirty-mib", type=positive, default=4)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--rounds", type=positive, default=1)
    parser.add_argument("--warmups", type=int, default=0, help="extra unmeasured validation rounds")
    parser.add_argument("--timeout", type=positive, help="wall seconds per run and replay")
    parser.add_argument("--history", default="target/stress.json")
    parser.add_argument("--new-clock", action="store_true")
    parser.add_argument(
        "--profile", type=Path, help="directory for raw callback timings and resource samples"
    )
    parser.add_argument(
        "--perf", action="store_true", help="also record perf stacks (requires --profile)"
    )
    parser.add_argument(
        "--max-growth-mib", type=positive, help="fail on excessive PSS growth in long runs"
    )


def configs(args, cpus):
    sizes = SIZES[args.suite]
    modes = args.only.split(",") if args.only else list(sizes)
    cores = args.cores or [min(len(cpus), 4)]
    if not cpus or max(cores) > len(cpus) or min(cores) < 1:
        raise ValueError("requested cores exceed the CPU set")
    if len(modes) != len(set(modes)):
        raise ValueError("duplicate workloads")
    if args.workers and args.workers > 256:
        raise ValueError("at most 256 workers")
    if args.batch and max(args.batch) > 256:
        raise ValueError("a batch cannot exceed 256 callbacks")
    if args.nodes and max(args.nodes) > 64:
        raise ValueError("scale supports 1..64 nodes")
    if args.warmups < 0 or args.seed < 0 or args.dirty_mib > 64:
        raise ValueError("warmups and seed must be nonnegative and dirty MiB at most 64")
    if args.perf and not args.profile:
        raise ValueError("--perf requires --profile")
    for mode in modes:
        if mode not in sizes:
            raise ValueError(f"unknown workload {mode!r}")
        counts = [1] if mode in ("empty", "dirty", "nested", "idle") else [2]
        if mode == "scale":
            counts = args.nodes or ([1, 4, 16, 64] if args.suite == "nightly" else [1, 4])
        widths = [1]
        if mode in FORKS:
            widths = args.batch or [{"quick": 32, "smoke": 2, "pr": 8, "nightly": 256}[args.suite]]
            if args.suite == "nightly" and mode in ("empty", "dirty") and not args.batch:
                widths = [2**i for i in range(9)]
        for n in counts:
            for width in widths:
                for count in cores:
                    yield mode, args.cases or sizes[mode], width, n, count


def key(config):
    mode, size, width, nodes, cores = config
    return f"{mode}-{size}-b{width}-n{nodes}-c{cores}"


def file_hash(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def guest_hashes(manifest, project):
    # The release launcher sets its own guest paths. Read what actually booted.
    specs = [node["spec"] for node in manifest["nodes"]]
    return {
        field: sorted({file_hash(project / path) for path in {s[field] for s in specs}})
        for field in ("kernel", "initrd")
    }


def check_growth(row, limit):
    if limit is None:
        return
    if row.get("pss_samples", 0) < 20:
        raise RuntimeError("need at least 20 PSS samples to check growth, increase --cases")
    if row["pss_growth_mib"] > limit:
        raise RuntimeError(f"PSS grew by {row['pss_growth_mib']:.1f} MiB")


def run(args):
    available = os.sched_getaffinity(0)
    cpus = bench.expand_cpulist(args.cpus) if args.cpus else sorted(available)
    if set(cpus) - available or len(set(cpus)) != len(cpus):
        sys.exit("CPU list must contain distinct CPUs available to this process")
    try:
        plan = list(configs(args, cpus))
    except ValueError as err:
        sys.exit(str(err))
    args.timeout = args.timeout or (18_000 if args.suite == "nightly" else 600)
    builds = []
    for option in args.falsim:
        label, _, path = option.partition("=")
        if not path or not re.fullmatch(r"[\w.-]+", label) or any(b.label == label for b in builds):
            sys.exit("specify distinct build names as LABEL=PATH")
        builds.append(bench.resolve(label, path))
    history = bench.load_history(args.history)
    if any("stress" not in r for r in history["records"]):
        sys.exit("use a separate history for cluster stress workloads")
    Path(args.history).parent.mkdir(parents=True, exist_ok=True)
    if args.profile:
        args.profile.mkdir(parents=True, exist_ok=True)
    clock = bench.measure_clock([("cpus", str(cpus[0]))])
    machine = bench.machine(clock)
    if not args.new_clock and bench.clock_mismatch(history["records"], machine["host"], clock):
        sys.exit("host clock changed, pin the original frequency or pass --new-clock")
    kept = [r for r in history["records"] if r["label"] not in {b.label for b in builds}]
    records = {}
    for build in builds:
        image = json.loads(
            subprocess.check_output(
                [build.launcher, "pull", "--json", args.image],
                env=build.env,
                timeout=args.timeout,
            )
        )["images"][0]
        inputs = {
            "seed": args.seed,
            "cpus": cpus[: max(c[-1] for c in plan)],
            "dirty_mib": args.dirty_mib,
            "image": image["digest"],
            "window_batches": args.window_batches,
            "profile": bool(args.profile),
            "perf": args.perf,
            "warmups": args.warmups,
            "workers": args.workers,
            "epoch": bench.EPOCH,
            "clock": "exits",
        }
        records[build.label] = {
            "label": build.label,
            "version": build.version,
            "machine": machine,
            "stress": inputs,
            "binary_sha256": file_hash(build.launcher),
            "measured": datetime.datetime.now(datetime.UTC).isoformat(),
            "rounds": args.rounds,
            "workloads": {key(c): [] for c in plan},
        }
    history = {"records": kept + list(records.values())}
    traces = {}
    shuffle = random.Random(args.seed)
    errors = 0
    for round_id in range(-args.warmups, args.rounds):
        for config in plan:
            name = key(config)
            order = builds.copy()
            shuffle.shuffle(order)
            worker = bench.Worker("cpus", ",".join(map(str, cpus[: config[-1]])))
            for build in order:
                record = records[build.label]
                profile = args.profile and args.profile / f"{build.label}-{name}-r{round_id}"
                print(f"{build.label} {name} round {round_id + 1}", end=" ", flush=True)
                row = {}
                try:
                    with tempfile.TemporaryDirectory(prefix="falsim-stress-") as folder:
                        row = sample(build, worker, config, args, folder, profile)
                    fingerprint = row["trace"], row.get("checksum"), row["guest_sha256"]
                    if traces.setdefault((build.label, config[:-1]), fingerprint) != fingerprint:
                        raise RuntimeError("different traces across rounds or CPU counts")
                    check_growth(row, args.max_growth_mib)
                    rate = f"{row['tests_per_s']:.2f} tests/s" if "tests_per_s" in row else ""
                    print(f"{row['wall']:.2f}s {rate} replay {row['replay_s']:.2f}s", flush=True)
                except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                    errors += 1
                    row["error"] = str(exc)
                    print(f"FAILED {exc}", flush=True)
                if round_id >= 0 or "error" in row:
                    record["workloads"][name].append(dict(row, round=round_id))
                    bench.write_history(args.history, history)
    if errors:
        sys.exit(f"{errors} stress samples failed, see {args.history}")


def compare(base, head):
    if base.get("stress") != head.get("stress"):
        sys.exit("stress inputs, CPU sets or profiling options differ")
    common = sorted(base["workloads"].keys() & head["workloads"].keys())
    if not common:
        sys.exit("no common workload sizes and configurations")
    for name in common:
        sides = [r["workloads"][name] for r in (base, head)]
        if any(
            len(rows) != record["rounds"]
            or any("error" in s or not s.get("trace") or not s.get("spec_sha256") for s in rows)
            for rows, record in zip(sides, (base, head))
        ):
            sys.exit(f"{name}: incomplete or failed samples")
        guest = sides[0][0].get("guest_sha256")
        if (
            not guest
            or any(s.get("guest_sha256") != guest for rows in sides for s in rows)
            or len({s["spec_sha256"] for rows in sides for s in rows}) > 1
        ):
            sys.exit(f"{name}: guest inputs differ")
        if len({(s["trace"], s.get("checksum")) for rows in sides for s in rows}) > 1:
            sys.exit(f"{name}: different traces, check correctness before comparing")
        print(name)
        for metric in (
            "tests_per_s",
            "simulated_per_s",
            "wall",
            "cpu_ms_per_test",
            "batch_p95_ms",
            "child_p95_ms",
            "peak_pss_mib",
            "recording_bytes",
            "replay_s",
        ):
            b, h = [bench.values(r, name, metric) for r in (base, head)]
            if not b or not h:
                continue
            change, verdict = bench.judge(b, h)
            if change is None:
                continue
            if metric in ("tests_per_s", "simulated_per_s") and verdict != bench.Verdict.SAME:
                verdict = bench.Verdict.FASTER if change > 0 else bench.Verdict.SLOWER
            note = verdict.value if min(len(b), len(h)) >= 3 else "too few rounds"
            print(
                f"  {metric:22} {statistics.median(b):10.3f} -> {statistics.median(h):10.3f} {change:+7.1%} {note}"
            )
