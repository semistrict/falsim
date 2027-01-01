# Testing recovery

Use a driver to record what clients saw, disturb a service, then check its durable
state. The example below assumes a driver and a service named `db`. Add these
fields to a cluster spec, or put them under `x-falsim` in Compose.

```json
{
  "max_virtual_ms": 10000,
  "faults": [
    {"after_signal": "written", "at_ms": 0, "kind": "pause", "node": "db"},
    {"after_signal": "written", "at_ms": 20, "kind": "crash", "node": "db"},
    {"after_signal": "written", "at_ms": 200, "kind": "restart", "node": "db"},
    {"at_ms": 3000, "kind": "recover"}
  ]
}
```

Each ordinary guest signal named `written` schedules the sequence again.
Both `at_ms` and disk `until_ms` count from the signal's virtual timestamp.
Equal offsets run in spec order. A checkpoint includes pending actions. A
barrier with the same name does not trigger the sequence.

You can also trigger faults from a zero-exit named probe using `"after_probe"`
instead of `"after_signal"` (mutually exclusive on a fault entry). Both `at_ms`
and `until_ms` count from the committed slice end where the probe crossed a
bucket, using the same slice-probe observer as automatic ordering exploration
(see [docs/internals/probe-ordering.md](internals/probe-ordering.md)).

## Require verification

Use one absolute `recover` entry after warmup and before `max_virtual_ms`.
Leave exploration's `quiesce_ms` at zero or set it to the same recovery
duration. Absolute faults must start before recovery. Falsim skips relative
actions that would start at or after the boundary.

At the boundary Falsim heals partitions and clogs, resumes paused nodes,
restarts crashed services, restores configured clock drift, clears disk faults
and disables the nemesis, BUGGIFY and edge pauses. Drivers must stay alive.
A driver's wait ends when recovery starts. Allow time for applications to
restart and settle before reading back their state.

Each driver must call `verified()` after recovery starts. Exiting successfully
without it fails the run. For application-specific checks, run the assertions
before calling `verified()`. Register histories add a host check even when
the driver exits successfully.

Here is a Python driver fragment. The application supplies `store` and its
readiness check.

```python
from falsim.guest import GuestClient

client = GuestClient()
op = await client.invoke("k", "write", "v1", deadline_ms=500)
await store.put("k", "v1")
await client.complete(op, "ok")
await client.signal("written")
await client.wait_recovery()
await store.wait_until_ready()
await client.observe("k", await store.get("k"))
await client.verified()
```

The TypeScript guest uses the same signal protocol.

```ts
import { GuestClient } from "falsim/guest";

const client = new GuestClient();
const op = await client.invoke("k", "write", "v1", 500);
await store.put("k", "v1");
await client.complete(op, "ok");
await client.signal("written");
await client.waitRecovery();
await store.waitUntilReady();
await client.observe("k", await store.get("k"));
await client.verified();
```

The default wait timeout is 30 seconds. Python accepts `timeout` in seconds
and TypeScript accepts a positional timeout in milliseconds. Other clients
can poll `GET http://falsim/recovery` for `at_ns`, `now_ns` and `ready`.

### What the checker accepts

- Each key starts absent and behaves as an independent read/write/delete
  register. Use a string or digest for a value and `None` or `null` for absence.
  Wrap the real operation with `invoke` and `complete`. The switch assigns
  the operation ID, virtual timestamps and driver boot identity.
- Complete every call from its original driver boot. Use `ok` for success,
  `rejected` for a definite failure without effects, and `unknown` for a
  timeout where an update could still take effect. Pass the returned value
  as the third argument for successful reads. Deadlines measure elapsed
  virtual time between the two signals, including reporting overhead.
- Report exactly one final observation per touched key across all drivers,
  after every pending update has settled. Falsim checks that the reads and
  recovered value agree with some serial order respecting non-overlapping
  calls. An unknown update may take effect any time through the final read.
  The search fails closed above 63 connected overlapping calls or 100,000
  search steps per key. Cross-key transaction semantics need driver assertions.
- Use `owner(key, owner, epoch)` to report fencing decisions. Decreasing
  epochs and different owners at the same epoch fail verification.
- The reserved signals are `falsim.invoke`, `falsim.return`, `falsim.observe`,
  `falsim.owner` and `falsim.verified`. The checker runs only with `recover`.

## Inject syscall faults

Use a Falsim kernel and initrd built together with syscall fault support.
Set the target node's `FALSIM_SYSCALL_FAULTS` environment variable. For example,
the following rule makes the first matching write transfer at most two bytes.

```text
pwrite64 short=2 1 1000000 driver /tmp/wal
```

Enable BUGGIFY with `--buggify`, the SDK's `buggify` option, or scripted
`buggify_on` and `buggify_off` faults. These switches also affect application
BUGGIFY sites. A disabled rule consumes no occurrences.

Supply up to 32 rules separated by newlines or semicolons. Each rule has six
single-space-separated fields in the following order.

| Field | Accepted values |
| --- | --- |
| Syscall | `fsync`, `dirsync` for directory fsync, `fdatasync`, `openat`, `ftruncate`, `renameat2`, `unlinkat`, `pwrite64` |
| Action | `EIO`, `ENOSPC`, `EMFILE`, or `short=N` for a positive pwrite64 byte limit |
| Occurrence | One-based match number, or zero for every match |
| Probability | Parts per million from 0 through 1000000 |
| Process | Exact Linux process leader comm or `*` |
| Path | Exact path or `*`. File descriptors use the resolved path. Path arguments use the supplied spelling, including relative paths and the old name for renameat2. |

The first rule that fires wins. Error actions return before the syscall
has effects. A short write performs the reduced write. Counters live in guest
memory, rewind with snapshots and reset on reboot. A libc wrapper may select
a different syscall, so check the actual call used by the workload.

## Compare recovery branches

In a fork-tree run, call `sim.compare_recovery(read_state, {"restart": restart_db})`
in Python or `sim.compareRecovery(readState, { restart: restartDb })` in TypeScript.
Both callbacks are async. Each variant runs its action and then reads state in
a disposable fork of the same checkpoint. The baseline only reads state.
Wait for application readiness inside the callbacks. The helper returns the
baseline on success and raises with the variant name on a mismatch. Supply
an optional `equivalent` predicate to ignore irrelevant differences.

The parent resumes unchanged. Use this helper before strict recovery if an
action needs to inject faults. Callback forks require the interactive fork-tree
runner. Ordinary exploration can use the signal sequences and history checks.
