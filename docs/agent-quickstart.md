# Agent quickstart

Give a coding agent a small distributed system to investigate. In this example, a client expects five replies from a server. Can it finish when a network partition interrupts a request?

## Give your agent a task

Open a [falsim checkout](https://github.com/semistrict/falsim) in your agent's workspace. The agent needs a terminal, pnpm, jq and [a host with virtualization](installation.md). Copy this prompt into the session.

```prompt
Investigate examples/fragile-rpc from the repository root.
Read docs/agent-quickstart.md and follow the commands there.
Check the host, then run the baseline before injecting faults.
Explore up to 16 branches with seed 42 and one worker.
Keep the report and use its recorded_run_id for inspection.
Report the baseline, failing node, branch seed and schedule,
and the first relevant fault with its virtual timestamp.
Separate observations from hypotheses. If no failure is
recorded, say so. Propose a regression test before editing code.
```

## Establish a baseline

Run the commands below from the repository root in the same shell. The first run downloads a BusyBox image. If the host check fails, fix the environment before investigating the application.

```sh
pnpm dlx falsim doctor
pnpm dlx falsim run examples/fragile-rpc/compose.yaml
```

Expect five `ok` replies and a passing verdict. The [client](../examples/fragile-rpc/guest/client.sh) waits for the server to become ready, then makes five requests. It exits if a request fails or the reply changes.

## Search for a failure

The [Compose file](../examples/fragile-rpc/compose.yaml) defines how often the simulator can cut links, heal them, crash a node or restart it. The branch count is a ceiling. The search can stop at the first failure.

```sh
report=$(mktemp)
pnpm dlx falsim explore examples/fragile-rpc/compose.yaml \
  --nemesis --branches 16 --jobs 1 --seed 42 \
  --record-failure --report-out "$report"
```

A failing verdict produces a nonzero exit status. Let the agent inspect the report even if the command fails. An empty or unreadable report means the investigation is incomplete.

```sh
jq '{verdict, total_branches, failed, recorded_run_id, failure_groups}' "$report"
```

Check each group's `verification.status`. With `--record-failure`, Falsim records the first failure and replays it once from boot. A `verified` replay matched the node traces, network and fault events, and machine state at every recorded keyframe. The workload still failed. A `diverged` replay shows where the executions differed. It cannot tell you why. See [replay results](../sdk/README.md#exploration-replay-results) for other statuses and recording limits.

## Inspect the evidence

Continue only if the report contains a recording ID. Using the ID keeps another run from changing which recording you inspect. A failed cluster can also make `summary` return a nonzero status.

```sh
run=$(jq -er .recorded_run_id "$report")
pnpm dlx falsim summary "$run"
pnpm dlx falsim net "$run" --faults
pnpm dlx falsim log "$run" --node client
```

In one Linux x86_64 run with version 0.7.0, the first failing branch had seed 43 and schedule 1. The network split at 150 ms. At 213.645 ms the switch dropped a packet from client to server. The client exited with code 1. Your timing and IDs can differ.

A dropped packet alone does not prove the cause. Compare the fault timeline with the client log and the code that handles an unsuccessful request. The log can be empty if the command exits before printing its first reply.

## Apply this to your project

Pick one behavior your service promises, such as applying a retried payment only once. Run a client that checks that behavior and fails when the promise breaks. Keep the original recording, change one thing and repeat the search against the new build. A passing search covers only the branches it tried.

See [recovery testing](recovery.md) for durable writes, [SDK assertions](../sdk/README.md) for application properties and [tracing](tracing.md) for evidence from a recorded failure.
