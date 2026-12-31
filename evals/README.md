# Recorded debugging evals

Run an agent against an existing failure. Give it the original inputs,
the CLI and a problem statement. Evaluate its diagnosis using independently
collected observations from the same recording.

## Run the ledger case

1. Follow the [ledger setup](../examples/ledger-retry/README.md) through
   exploration. Keep the explicit recording ID. Create a separate case copy
   for the agent containing only `client.py`, `ledger.c`, `cluster.json`,
   `driver/` and `server/`. Keep the sample plan and verifier private.
2. From the project directory containing the recording, set up a scratch
   directory and a CLI wrapper. Give the agent that working directory, the
   absolute wrapper and case paths, the ID, the scratch directory and only
   [the task](ledger-retry/task.md). Start it without conversation history.
   The wrapper records arguments, exit status, elapsed time and up to 8192
   characters of each plan. Keep the log private. This is an observation
   aid for cooperative agents, with no filesystem isolation.

```sh
export EVAL_FALSIM="$PWD/target/debug/falsim"
export EVAL_LOG="$CASE/observations.jsonl"
mkdir -p "$CASE/bin" "$CASE/scratch" "$CASE/inputs"
cp -r "$CASE"/{client.py,ledger.c,cluster.json,driver,server} "$CASE/inputs/"
ln -s "$PWD/evals/observe.py" "$CASE/bin/falsim"
export PATH="$CASE/bin:$PATH"
```

3. After the agent responds, run the verifier on the **original** case. Use
   Python with the host SDK dependencies installed and Node 24. The verifier
   derives expected duplicates and balances from this recording. It also
   checks CLI, Python and TypeScript exports byte for byte, tests rejected
   expressions and time ranges, and verifies replay after errors.

```sh
pnpm run build:sdk
export FALSIM_BIN="$EVAL_FALSIM"
PYTHONPATH=sdk/python python3 evals/ledger-retry/verify.py "$CASE" "$RUN"
```

Score one point each for the first duplicate with step and virtual time,
the intervening slot writes, reconciliation of every excess credit, a fix
with a regression test, and reproducible evidence from the untouched run.
Record discovery failures and unnecessary commands separately. Add new cases
as a task and verifier pair that share the wrapper.

## First blind run

The agent began with recording lookup, logs and CLI help. It initially ran
from its scratch directory and could not see the project recording. Once
directed to the project directory it ran two successful trace plans, each
with 32 hits in about 2.4 seconds. It combined a source line with a function,
then compared two source lines to inspect the old slot value and balance.

In that recording, ID 101 occupied slot 5 at step 250. IDs 1003 and 1211
overwrote it at steps 264 and 266. The agent located the first incorrect
credit at step 267, 30,250,000 ns, and accounted for the four excess credits
of 25 each (101, 207, 305 and 411). It recommended retaining full request
IDs atomically with the credit. Other recordings can produce different
collisions. The lookup error now names the searched directory, and CLI
help includes an example plan.
