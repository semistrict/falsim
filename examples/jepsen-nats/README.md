# Running Real Jepsen on Falsim: NATS 2.12.1 (December 2025 Analysis)

Runs the **real Jepsen Clojure framework (`jepsen 0.3.10`)** and the JetStream
queue workload/checker from Kyle Kingsbury's **December 8, 2025 Jepsen analysis
of NATS 2.12.1** (`jepsen-io/nats`) inside a 4-VM deterministic Falsim cluster:

- `n1`, `n2`, `n3` (`10.0.0.1..3`): unmodified official **NATS 2.12.1** (`nats-server`)
  JetStream cluster (`replicas=3`, default `sync_interval: 2m`).
- `control` (`10.0.0.10`): OpenJDK 21 running the pre-built AOT Jepsen uberjar
  (`jepsen 0.3.10` + `io.nats/jnats 2.24.1` + `jepsen.falsim`).

## How `jepsen.falsim` Works

Instead of SSHing `iptables` / `tc` / `SIGKILL` / `adjtimex` into DB nodes,
[`src/jepsen/falsim.clj`](src/jepsen/falsim.clj) plugs directly into Jepsen's
standard Clojure protocols:

- `jepsen.net.proto/Net` & `PartitionAll` → Falsim's L2 virtual switch
  (`asymmetric_partition`, `heal`, `clog_link`, `set_link`)
- `jepsen.db/Process` & `Pause` → Falsim's hypervisor `crash`/`restart` and `pause`/`resume`
- `falsim/clock-package` → Falsim's hypervisor `step_clock` / `set_clock_drift`

The Jepsen JVM sends faults directly to `http://falsim/sim/` and reports
the operations and disk statistics with the test result. The switch stays
reachable during a partition. Replay includes each fault and response.

## 1. Run the Scenarios

The TypeScript runner uses Docker BuildKit to compile the workload once before running the selected scenarios.
The `jar` stage in [`Dockerfile.jepsen`](Dockerfile.jepsen) exports `target/jepsen-nats.jar` to the host.
[`compose.yaml`](compose.yaml) mounts it read-only on the control VM.
Editing the Clojure sources leaves the Java runtime image unchanged.

To run Compose directly, first run `docker build -f Dockerfile.jepsen --target jar --output target .` in this directory.
The commands below handle that step automatically from the repository root.

```bash
# Default A/B proof on persistent crash-consistent ext4 (/dev/rwd0 -> /data):
#   - sync_interval: "2m"     -> :valid? false (acknowledged writes lost on power loss)
#   - sync_interval: "always" -> :valid? true  (0 lost; ~3x REQ_OP_FLUSH / REQ_FUA barriers)
npx falsim run examples/jepsen-nats/index.ts --scenario ab --replay

# Healthy baseline (no faults): Jepsen queue checker passes (:valid? true, 0 lost)
npx falsim run examples/jepsen-nats/index.ts --scenario healthy

# Crash all replicas after the quiet period, then mix partition, pause, clock and kill faults.
npx falsim run examples/jepsen-nats/index.ts --scenario chaos

# Run all scenarios and verify deterministic bit-for-bit replay
npx falsim run examples/jepsen-nats/index.ts --scenario all --replay
```

## 2. Inspect a recorded cluster run

```bash
falsim show <cluster-id>
falsim net <cluster-id>
falsim open <cluster-id> --node n1
```

Each NATS node (`n1`, `n2`, `n3`) is backed by a deterministic 64 MiB paravirtual
`falsim-blk` (`/dev/rwd0`) disk formatted as `ext4` and mounted at `/data`.
`c.crash()` models sudden power loss by discarding uncommitted sectors in the
volatile write cache while preserving `fsync`ed (`REQ_OP_FLUSH` / `REQ_FUA`)
blocks across `c.restart()` and ext4 journal replay.
