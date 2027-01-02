# Find a double credit during recovery

A client credits an account once. A replica copies the journal. If recovery
adds every record in both journals, a credit of 20 becomes a balance of 40.

[The Rust test](tests/credits.rs) models two journals in memory in one
Falsim guest. It needs no external services. A separate model tracks one
amount per client request ID. Replication never changes that model.

## Run the passing cases

Use a Falsim CLI with structured operation support and matching guest images.
For a local build, set `FALSIM_KERNEL` and `FALSIM_INITRD` to absolute paths.
On Linux with KVM, start in the repository root and run

```sh
cargo build --locked -p falsim
export FALSIM_BIN="$PWD/target/debug/falsim"
cd examples/structured-operations-rust
cargo test --locked
```

If the matching CLI is already on `PATH`, start in this directory with
`cargo test --locked`. See the [Rust SDK guide](../../sdk/README.md#rust-tests-with-cargo-and-nextest)
for Apple Silicon guest builds.

- `seeds_miss_the_bug` runs the broken recovery code on just the two seed
  sequences. One never replicates. The other replicates an empty journal.
  Both pass.
- `recovers_once` explores 64 branches. It rebuilds the balance from both
  journals and counts each request ID once. Run just this case with
  `cargo nextest run --locked -E 'test(=recovers_once)'`.

## Find and replay the bug

The third test is ignored by default because it deliberately fails. It gives
the same broken code a budget of 64 branches to explore beyond the seeds.

```sh
cargo test --locked --test credits -- --ignored --exact double_counts --nocapture
```

With nextest, use
`cargo nextest run --locked --run-ignored only -E 'test(=double_counts)'`.

Look for `credit_counted_once`. The test prints a report path and a
`replay-repro` command. Run that command from this directory before rebuilding
the test binary. Expect `REPRODUCED` with the same assertion name.

To compare the original and minimized requests, set `REPORT` to the path
printed after `Falsim report` and run

```sh
jq '.first_failure.lineage[0].operations, .minimized_failure.outcome.lineage[0].operations' "$REPORT"
```

In one run with seed 42, Falsim found a credit, replication and a read.
Shrinking removed the read and left these two operations.

```json
[{"Credit":{"id":1,"amount":20}},"Replicate"]
```

## How the test explores

`sim::operations(&seeds())` checkpoints the guest after setup. Each restored
branch receives a concrete sequence of `Credit`, `Replicate` and `Read`
operations. The test reports how many records reached the replica and how
many are still pending. Falsim uses this feedback to choose which sequences
to mutate. A BUGGIFY site also lets it change which journal arrives first.

Every branch finishes by rebuilding the balance from the journals and
checking it against the model. To try the fix, change the last test to
`check(recover)` and rerun the same Cargo command. All 64 branches should pass.
