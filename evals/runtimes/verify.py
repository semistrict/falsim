"""Check the same two stopped process observations through CLI and host SDKs."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import subprocess

from falsim import Cluster

CASES = {
    "go": ("main.Balance", "main.credit"),
    "java": ("Ledger.balance", "Ledger.credit"),
    "node": ("credit[0]", "credit(this="),
}


async def verify(case, run):
    cli = os.environ.get("FALSIM_BIN", "falsim")
    expr, function = CASES[case.name]
    timeline = case / "events.jsonl"
    meta = json.loads(subprocess.check_output([cli, "trace", run, "-o", timeline]))
    run = meta["cluster"]
    events = [json.loads(line).get("event") for line in timeline.read_bytes().splitlines()]
    writes = [e for e in events if e and e["kind"]["type"] == "output"
              and bytes(e["kind"]["bytes"]).startswith(b"credit ")]
    assert len(writes) == 2 and writes[0]["pid"] == writes[1]["pid"]
    target = {
        "runtime": case.name, "program": "program", "pid": writes[0]["pid"],
        "steps": [e["step"] for e in writes], "watch": [expr],
    }
    plan = case / "snapshots.json"
    plan.write_text(json.dumps({"snapshots": [target]}))
    output = case / "snapshots.jsonl"
    command = [cli, "trace", run, "--plan", plan, "-o", output]
    summary = json.loads(subprocess.check_output(command))
    assert summary["identical"] and summary["rows"] == 2
    reference = output.read_bytes()
    rows = [json.loads(line) for line in reference.splitlines()]
    for index, (event, row) in enumerate(zip(writes, rows, strict=True)):
        assert row["type"] == "snapshot" and row["step"] == event["step"]
        assert row["runtime"] == case.name and row["node"] == "ledger"
        assert any(function in f for s in row["stacks"] for f in s["frames"]), row
        expected = ["325", "375"][index]
        value = row["values"][expr]
        if case.name == "node":
            assert f".balance=<Smi: {expected}>" in value, value
        else:
            assert value == expected, value
        assert row["changed"] == (None if index == 0 else [expr])

    # Reject a missing watch even if the debugger exits successfully.
    invalid = case / "missing.json"
    bad = dict(target, watch=["missing[0]" if case.name == "node" else "Missing.value"])
    invalid.write_text(json.dumps({"snapshots": [bad]}))
    result = subprocess.run([cli, "trace", run, "--plan", invalid, "-o", output],
                            capture_output=True)
    assert result.returncode and b"missing" in result.stderr.lower(), result
    assert output.read_bytes() == reference

    async with Cluster(dedicated=True) as cluster:
        other = case / "python.jsonl"
        assert await cluster.trace(other, cluster=run, plan=plan) == summary
        assert other.read_bytes() == reference
        assert (await cluster.replay(run))["identical"]
    ts = Path(__file__).parent.parent / "ledger-retry" / "verify.mjs"
    other = case / "typescript.jsonl"
    assert json.loads(subprocess.check_output(["node", ts, run, plan, other])) == summary
    assert other.read_bytes() == reference
    print(case.name, summary["cluster"], [row["values"] for row in rows], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case", type=Path)
    parser.add_argument("run")
    options = parser.parse_args()
    asyncio.run(verify(options.case, options.run))
