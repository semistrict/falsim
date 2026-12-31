"""Score a fresh ledger recording and check replay, expression safety and host SDK parity."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import subprocess
import tempfile

from falsim import Cluster


def check_credits(rows):
    requests = []
    credits = {}
    slots = {}
    duplicates = []
    balance = 0
    assert rows == sorted(rows, key=lambda row: row["cluster_ns"])
    for row in rows:
        if row["type"] == "packet" and row["node"] == "client":
            text = row.get("transport", {}).get("text")
            if text and text.endswith(" 25"):
                requests.append(int(text.split()[0]))
        if row["type"] != "hit":
            continue
        point = row["point"]
        assert point["stack"][0]["function"] == "credit"
        values = {k: int(v) for k, v in point["values"].items()}
        order, slot = values["id"], values["slot"]
        assert order in requests and values["balance"] == balance
        assert values["slots[slot]"] == slots.get(slot, 0)
        balance += values["amount"]
        assert point["passed"] == (balance <= 300)
        if order in credits:
            assert slots[slot] != order
            duplicates.append({
                "id": order, "slot": slot, "previous": slots[slot],
                "step": row["step"], "cluster_ns": row["cluster_ns"],
            })
        credits[order] = slot
        slots[slot] = order
    assert len(requests) == 16 and len(credits) == 12
    assert duplicates and balance == 300 + 25 * len(duplicates)
    return {"duplicates": duplicates, "balance": balance}


async def verify(case, run, scratch):
    cli = os.environ.get("FALSIM_BIN", "falsim")
    plan = case / "plan.json"
    output = scratch / "credits.jsonl"
    command = [cli, "trace", run, "--plan", plan, "-o", output]
    meta = json.loads(subprocess.check_output(command))
    assert meta["identical"] and meta["keyframes_compared"] > 0
    reference = output.read_bytes()
    rows = [json.loads(row) for row in reference.splitlines()]
    assert meta["rows"] == len(rows) and meta["bytes"] == len(reference)
    score = check_credits(rows)
    hits = [row for row in rows if row["type"] == "hit"]
    assert meta["hits"] == len(hits)
    assert meta["assertion_failures"] == len(score["duplicates"])
    assert meta["first_failure_ns"] == score["duplicates"][0]["cluster_ns"]

    # Look up the exact mapped executable from the recording and filter hits.
    selected = scratch / "selected.json"
    spec = json.loads(plan.read_text())
    target = spec["targets"][0]
    del target["program"]
    target.update(guest_program="/ledger", step=hits[0]["step"], pid=hits[0]["pid"])
    target["points"][0]["when"] = "balance >= 300"
    spec["packets"] = False
    selected.write_text(json.dumps(spec))
    stream = subprocess.check_output([cli, "trace", run, "--plan", selected, "-o", "-"])
    assert [json.loads(line) for line in stream.splitlines()] == hits[12:]

    default = subprocess.check_output([cli, "trace", run, "-o", "-"])
    assert {json.loads(line)["type"] for line in default.splitlines()} == {
        "event", "network", "packet",
    }

    # Fail after the first trap as well as before boot. Neither may publish.
    invalid = scratch / "bad.json"
    spec = json.loads(plan.read_text())
    target = spec["targets"][0]
    target["program"] = str((case / target["program"]).resolve())
    for expr in ["no_such_variable", "balance = 0"]:
        target["points"][0]["print"] = [expr]
        invalid.write_text(json.dumps(spec))
        result = subprocess.run([cli, "trace", run, "--plan", invalid, "-o", output],
                                capture_output=True)
        assert result.returncode and b"tracepoint" in result.stderr, result
        assert output.read_bytes() == reference

    async with Cluster(dedicated=True) as cluster:
        invalid.write_text('{"from_ns": 7, "to_ns": 6, "events": true}')
        try:
            await cluster.trace(output, cluster=run, plan=invalid)
        except Exception as error:
            assert "to_ns" in str(error), error
        else:
            raise AssertionError("reversed interval accepted")
        assert output.read_bytes() == reference
        other = scratch / "python.jsonl"
        assert await cluster.trace(other, cluster=run, plan=plan) == meta
        assert other.read_bytes() == reference
        assert (await cluster.replay(run))["identical"]
    ts = Path(__file__).with_name("verify.mjs")
    other = scratch / "node.jsonl"
    assert json.loads(subprocess.check_output(["node", ts, run, plan, other])) == meta
    assert other.read_bytes() == reference
    print(json.dumps(score, indent=2))


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("case", type=Path)
    args.add_argument("run")
    options = args.parse_args()
    with tempfile.TemporaryDirectory(dir=".") as folder:
        asyncio.run(verify(options.case, options.run, Path(folder)))
