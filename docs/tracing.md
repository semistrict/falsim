# Trace a recorded failure

Keep the failing **recording ID** from an exploration with `--record-failure`.
A seed alone can take a different path after a rebuild. Run these commands in
the project that holds the recording, on a host that can replay it. For a
Hotbed run, use that workspace and project directory.

```sh
falsim trace "$RUN" -o timeline.jsonl
falsim trace "$RUN" --plan plan.json -o details.jsonl
falsim trace "$RUN" --plan plan.json -o - | jq 'select(.point.passed == false)'
```

Each invocation replays the original recorded cluster, including a cluster with
one node. It compares node records, network events and every available machine
keyframe. A mismatch or debugger error leaves any existing output file intact.
Output to stdout also waits for verification, with the summary on stderr.
A successful replay verifies the execution. It cannot verify that you supplied
matching host symbols or that a condition ever matched. Check `hits`,
`assertion_failures` and `first_failure_ns` in the summary.

For a tool that needs a response from the application, [run a diagnostic
in a disposable fork](diagnose.md). Its output describes the resumed fork.

## Start with any guest language

Without a plan you get JSON Lines ordered by cluster virtual time
(`cluster_ns`, in nanoseconds). There is no guest library or debugger to install.
Use any host language to read the rows. The same observations work for Python,
JavaScript, Java, .NET, Go, Rust, C, C++ and other guest runtimes.

- `event` carries the node, boot and decoded guest event. Look for process
  execution, signals, stdout and stderr bytes, and recorded file operations.
  The event contains the node step, local time, PID and TID.
- `network` carries a switch event such as a delivery or drop.
- `packet` carries the transmitting node and base64 Ethernet frame. For
  supported IPv4 TCP and UDP packets, `transport` gives the protocol, ports and
  UTF-8 payload text (null for binary data). TCP segments can split messages.
  Traffic encrypted by the application stays encrypted.

For example, inspect a Python client's outgoing plaintext requests without
editing its source or attaching to its interpreter.

```sh
jq 'select(.type == "packet" and .node == "client" and .transport.destination_port == 5050) | [.cluster_ns, .transport.text]' timeline.jsonl
```

## Ask a question about state

A JSON plan opts into each row type separately. Save this one beside the
[ledger example](../examples/ledger-retry/README.md)'s generated cluster spec.

```json
{
  "packets": true,
  "targets": [{
    "node": "ledger",
    "program": "server/ledger",
    "points": [{
      "at": "credit",
      "when": "balance >= 300",
      "print": ["id", "amount", "slot", "slots[slot]", "balance"],
      "assert": "balance + amount <= 300",
      "stack": 3
    }]
  }]
}
```

Use `events`, `network` and `packets` to select boundary observations.
Optional `from_ns` and `to_ns` filter the output inclusively. The whole replay
still runs. Output is limited to 128 MiB. Treat exports as sensitive since they
can contain memory, file names, output and network traffic.

Targets require host GDB with Python and hardware breakpoint support. Supply
one executable or shared library per node, with one to four distinct locations
per replay. Use another plan to ask more questions. Each `at` must resolve to
one instruction, for example a function or `ledger.c:20`. GDB evaluates
`when` first. Matching hits contain expression values as strings, optional
stack frames, and an assertion result. A failed assertion is evidence and
does not abort replay. Hit coordinates include node, boot, step, local time,
cluster time, PID and TID. Several hits can share a step or timestamp.

- `program` names the matching host binary relative to the plan, or an absolute
  path. Supply a relocation `offset` in bytes for a relocated binary. Use
  `pid` to avoid observing unrelated processes at the same virtual address.
- To use a mapped guest binary, replace `program` with `guest_program` (exact
  path in the guest maps), `pid` and a node `step` when that mapping is live.
  Falsim reads the executable and its load address from the recording.
  For example, use `"/ledger"` and the PID and step from a previous hit.
  The step selects the mapping. It does not limit the trace to that step.
  Check the boot and PID if a process restarts or mappings change.

Hardware breakpoints leave guest code intact. The stopped target rejects
writes and cannot be resumed by GDB. Use trusted binaries and plans. GDB
can show native symbols and runtime entry points such as libc's `sendto`.
Source variables and stacks depend on debug information, optimization and
runtime support. Interpreter and JIT locals generally require runtime-specific
decoders. A native stack in a Python process can show C frames.

## Inspect Go, Java and Node.js at recorded steps

Find the PID and node steps of interest in a timeline. For example, take
two writes from the same process and look for the caller and a changing
balance. Use the matching **host** executable for the recorded process.
Paths are relative to the plan. Include `node` for a multi-node recording.

```json
{
  "snapshots": [{
    "node": "ledger",
    "runtime": "go",
    "program": "program",
    "pid": 41,
    "steps": [218, 219],
    "watch": ["main.Balance"]
  }]
}
```

```sh
falsim trace "$RUN" --plan snapshots.json -o snapshots.jsonl
jq 'select(.type == "snapshot") | [.step, .values, .changed]' snapshots.jsonl
jq -r '.stacks[]?.frames[] | select(contains("credit"))' snapshots.jsonl
```

Each snapshot contains `node`, `boot`, `step`, `pid`, `cluster_ns`, `local_ns`,
`runtime`, `stacks` (each with a thread description and frame strings),
`values` (watch names to rendered strings) and `changed`. The first sample
in each boot has `changed: null`. Subsequent samples list the watches whose
rendered values differ from the previous selected step in that plan entry.
A watch samples the listed steps in increasing order. It cannot see a write
that was undone between samples. Check for PID reuse and moves by a garbage
collector when interpreting changes.

| Runtime | Required host tools | Stacks and optional watches |
| --- | --- | --- |
| `go` | `dlv` and the unstripped Go binary | Goroutines up to 64 frames deep. Use a readable Go expression such as `main.Balance` or `main.Accounts[3].Balance`. Optimized locals can be unavailable. |
| `java` | Matching HotSpot JDK with `java`, `jhsdb` and the guest libraries at the recorded paths | Java threads. Use a fully qualified static field such as `Ledger.balance`. References display an address. Use the Java launcher as `program`. |
| `node` | Matching Node.js binary with V8 debug symbols, LLDB and a compatible LLNode plugin | JavaScript and native frames on the main thread. Use `credit[0]` for the first heap argument to the innermost `credit` frame, or a tagged address from a frame such as `0x64dcf9c039`. |

The frozen HotSpot reader can show virtual threads mounted on carrier
threads. To include parked, unmounted virtual threads on Java 21, use
[`falsim diagnose` with `jcmd`](diagnose.md). That dump describes the
resumed fork and may reflect progress after the selected step.

Set `FALSIM_LLNODE` to the host LLNode shared library and optionally
`FALSIM_LLDB` to the LLDB executable. LLNode 4 decoded the example on
Node 18 and 20. On Node 22 and 24 it returned only native frames, which
Falsim rejects. Named arguments resolve afresh at each step and require an
unambiguous LLNode argument list. Fixed addresses only inspect that address.
See the [three-runtime example](../evals/runtimes/README.md) for setup.

Falsim verifies the full recording, then seeks to each selected node step.
Disposable inspection runs read the process map and auxiliary vector.
A separate stopped machine supplies registers and resident memory for a
private Linux ELF core. The host tools read this file offline. They never
resume the guest. Each step costs additional replay work, so start with a
few steps. Use trusted recordings, plans, host symbols and tools on a
compatible replay host. The debugger may read libraries from the recorded
paths. The core is temporary and may contain sensitive process memory.

The reader scans up to 4 GiB of mappings, accepts up to 32 watches per
entry and limits each debugger invocation to 60 seconds and 8 MiB of
output. Missing memory, mismatched symbols or unsupported runtime versions
may prevent decoding. A failed reader leaves the previous export intact.

## Automate a trace

The host SDKs accept paths on the recording host. With a connected `Cluster`,
use `await sim.trace(output, cluster=run, plan=plan)` in Python or
`await sim.trace(output, { cluster: run, plan })` in TypeScript. The gRPC
`Trace` method takes the same paths and returns the small verification summary.
The server writes the JSON Lines file directly.
