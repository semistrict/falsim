"""Check cooperative Java thread dumps and fork isolation through all host interfaces."""

import asyncio
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from falsim import Cluster

HERE = Path(__file__).resolve().parent
CLI = os.environ.get("FALSIM_BIN", "falsim")
DUMP = "/tmp/threads.json"
ENV = ["B=app-B", "pid=app-pid", "count=app-count", "dir=app-dir", "code=app-code"]
JDK = Path(shutil.which("javac")).resolve().parent.parent


def record(case):
    root = case / "root"
    # Keep the launcher, attach tool and their shared libraries at their JDK paths.
    for name in ["lib", "conf"]:
        src = JDK / name
        shutil.copytree(src, root / src.relative_to("/"),
                        ignore=shutil.ignore_patterns("src.zip"))
    java = JDK / "bin/java"
    for binary in [java, JDK / "bin/jcmd", JDK / "lib/server/libjvm.so",
                   JDK / "lib/libjava.so", JDK / "lib/libjli.so", JDK / "lib/libattach.so"]:
        deps = subprocess.check_output(["ldd", binary], text=True)
        for path in [binary, *map(Path, re.findall(r"(/[^\s]+) \(", deps))]:
            dest = root / path.relative_to("/")
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(path, dest)
    subprocess.run([JDK / "bin/javac", "-g", "-d", root, HERE / "Ledger.java"], check=True)
    command = [
        str(java), "-Xmx64m", "-Djdk.virtualThreadScheduler.parallelism=1",
        "-Djdk.virtualThreadScheduler.maxPoolSize=1", "-XX:ActiveProcessorCount=1",
        "-cp", "/", "Ledger",
    ]
    node = {"name": "ledger", "role": "driver", "root": "root", "command": command, "env": ENV}
    spec = case / "spec.json"
    spec.write_text(json.dumps({"name": "java", "nodes": [node], "max_virtual_ms": 90000}))
    result = subprocess.run([CLI, "run", spec, "--mem", "1024", "--seed", "91"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(result.stdout, flush=True)
    result.check_returncode()
    return re.search(r"^cluster ([a-f0-9]+) ", result.stdout, re.MULTILINE).group(1)


def check(directory, report):
    assert directory.stat().st_mode & 0o777 == 0o700
    assert report["observation"] == "resumed_fork" and report["exit_code"] == 0, report
    assert json.loads((directory / "result.json").read_bytes()) == report
    assert b"Created" in (directory / "stdout").read_bytes()
    assert (directory / "stderr").read_bytes() == b""
    data = json.loads((directory / "artifacts/threads.json").read_bytes())
    threads = [t for group in data["threadDump"]["threadContainers"] for t in group["threads"]]
    stack = next(t["stack"] for t in threads if t.get("name") == "parked-credit")
    assert any("VirtualThread.park(" in frame for frame in stack), stack
    assert any("Ledger.parkedCredit(" in frame for frame in stack), stack


async def verify(case, run):
    timeline = case / "timeline.jsonl"
    subprocess.run([CLI, "trace", run, "-o", timeline], check=True)
    events = (json.loads(row).get("event") for row in timeline.read_bytes().splitlines())
    event = next(e for e in events if e and e["kind"]["type"] == "output"
                 and b"ready to inspect" in bytes(e["kind"]["bytes"]))
    pid, step = str(event["pid"]), str(event["step"])
    cmd = [CLI, "diagnose", run, "--step", step, "--pid", pid]
    argv = [str(JDK / "bin/jcmd"), pid, "Thread.dump_to_file", "-format=json", DUMP]
    output = case / "cli"
    check(output, json.loads(subprocess.check_output([*cmd, "-o", output, "--export", DUMP,
                                                     "--", *argv])))
    other = case / "failed"
    error = subprocess.run([*cmd, "-o", other, "--export", DUMP, "--", "sh", "-c",
                            "echo out; echo err >&2; exit 23"], capture_output=True)
    assert error.returncode == 23, error
    assert (other / "stdout").read_bytes() == b"out\n"
    assert (other / "stderr").read_bytes() == b"err\n"
    assert json.loads(error.stdout)["exit_code"] == 23
    assert json.loads(error.stdout)["missing_artifacts"] == ["threads.json"]
    binary = case / "binary"
    subprocess.run([*cmd, "-o", binary, "--export", "/Ledger.class", "--export",
                    "/tmp/raw", "--", "sh", "-c", "cat /Ledger.class | tee /tmp/raw"], check=True)
    payload = (binary / "stdout").read_bytes()
    assert payload.startswith(bytes.fromhex("cafebabe"))
    for name in ("raw", "Ledger.class"):
        assert (binary / "artifacts" / name).read_bytes() == payload
    occupied = subprocess.run([*cmd, "-o", binary, "--", "false"], capture_output=True)
    assert occupied.returncode and b"already exists" in occupied.stderr
    assert (binary / "stdout").read_bytes() == payload
    # A command argument is data, including quotes, newlines and metacharacters.
    arg = "x'\n$(echo bad)\t$PATH"
    assert subprocess.check_output([*cmd, "--", "printf", "%s", arg]) == arg.encode()
    # The helper must not shadow a requested command with a shell function.
    absent = subprocess.run([*cmd, "--", "invoke", "true"], capture_output=True)
    assert absent.returncode == 127 and b"invoke" in absent.stderr, absent
    # Older recordings of this fixture had none of these variables.
    env = subprocess.check_output([*cmd, "--", "env"], text=True).splitlines()
    keys = {pair.split("=", 1)[0] for pair in ENV}
    actual = sorted(pair for pair in env if pair.split("=", 1)[0] in keys)
    assert actual == sorted(ENV) or (len(sys.argv) > 1 and not actual), actual
    for index, path in enumerate(["-", "./-"]):
        dest = case / f"dash-{index}"
        subprocess.run([*cmd, "-o", dest, f"--export={path}", "--", "sh", "-c",
                        "printf artifact > ./-"], check=True)
        assert (dest / "artifacts/-").read_bytes() == b"artifact"
    for extra, reason in [
        (["--timeout-ms", "250", "--", "sh", "-c", "while :; do :; done"], b"timed out"),
        (["--export", DUMP, "--", "true"], b"missing diagnostic file"),
    ]:
        rejected = case / "rejected"
        err = subprocess.run([*cmd, "-o", rejected, *extra], capture_output=True)
        assert err.returncode and reason in err.stderr and not rejected.exists(), err
    async with Cluster(dedicated=True) as sim:
        dest = case / "python"
        check(dest, await sim.diagnose(dest, step=int(step), pid=int(pid), cluster=run,
                                       argv=argv, artifacts=[DUMP]))
        assert (await sim.replay(run, machine="every"))["identical"]
    dest = case / "typescript"
    check(dest, json.loads(subprocess.check_output(
        ["node", HERE / "verify.mjs", run, step, pid, dest, DUMP, *argv])))
    frozen = subprocess.run([CLI, "cat", run, step, DUMP, "--pid", pid], capture_output=True)
    assert frozen.returncode == 3, frozen
    print(f"Verified parked-credit on recording {run}, PID {pid}, step {step}")


with tempfile.TemporaryDirectory(dir=".") as scratch:
    case = Path(scratch).resolve()
    asyncio.run(verify(case, sys.argv[1] if len(sys.argv) > 1 else record(case)))
