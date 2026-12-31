# Investigate a reconciliation failure

A Python client submits credits to a C ledger and retries its first four
requests. The client reports only the expected and actual totals. The ledger
chooses a salt at runtime and logs no request IDs or cache state. Which
retries did it apply twice, and what was in each slot just before the retry?

Use a Debian or Ubuntu Linux host with Falsim, a matching kernel and initrd,
a static C toolchain, system Python 3.11 or newer and Python-enabled GDB
13 or newer. In a Hotbed workspace, run all commands in the same project
directory. Choose an unused case directory.

`prepare.py` compiles `server/ledger` on the host and builds a Python runtime for the driver.
The cluster mounts the executable and the case's `client.py` read-only.
The ledger reads its entire executable at startup so the recording includes the debug information for `guest_program` traces.

```sh
CASE=/work/ledger-case
python3 examples/ledger-retry/prepare.py "$CASE"
falsim explore "$CASE/cluster.json" --seed 91 --branches 1 --jobs 1 \
  --warm-ms 1 --record-failure --report-out "$CASE/report.json"
```

The reconciliation failure gives exit code 1. Copy the recorded cluster ID
from the report into `RUN`. The selector `@` also works if this is still
the latest recording. The example deliberately makes a failure easy to
find. The runtime state and exact failing requests can vary between builds.

```sh
RUN=@
falsim trace "$RUN" -o "$CASE/timeline.jsonl"
falsim trace "$RUN" --plan "$CASE/plan.json" -o "$CASE/credits.jsonl"
jq 'select(.type == "hit") | [.cluster_ns, .step, .point.values, .point.passed]' "$CASE/credits.jsonl"
```

Compare the client's transmitted IDs with the ledger's calls to `credit`.
Each hit shows the balance and old slot contents **before** the update.
Find the first ID credited twice, then follow the writes to its slot between
those calls. Use the repeated IDs to reconcile the total. Try changing the
trace plan to inspect `salt` or stop reporting credits below 300. Keep the
original recording and binaries for each investigation.

See [tracing](../../docs/tracing.md) for the plan format and
[debugging evals](../../evals/README.md) for a blinded exercise.
