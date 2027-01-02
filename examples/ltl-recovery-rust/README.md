# Guest-side streaming LTL recovery example (Rust)

This example shows a `#[falsim_test::test]` driver checking a Bombadil-derived
temporal property in native Rust using `falsim_test::ltl::GuestMonitor`.

Because the property closures and captured write identifiers live in guest RAM,
opening an obligation before `sim::fork_map` or `sim::operations` checkpoints
and forks the pending obligation cleanly across both local and Hotbed workers
without closure serialization or string grammars.

## What it demonstrates

1. **Cross-time value capture**: `ack_write_recovers_after_writer_loss` captures
   the acknowledged commit ID (`42`) when writer loss occurs and requires that
   exact commit ID to recover within 300 ms of canonical cluster virtual time.
2. **Forking with an open obligation (`fork_with_pending_obligation`)**: forks
   into two isolated sibling branches while the 300 ms recovery obligation is
   pending. The recovering branch heals and passes (`PASS`); the violating
   branch heals, reports a lost write, wakes on the 300 ms quiet-interval
   deadline via `monitor.wait_next(...)`, and fails (`FAIL`) with structured
   onset/violation timestamps and accessed causal proof facts.
3. **Guided exploration, minimization, and `replay-repro`
   (`guided_recovery_failure`)**: warms a root with the recovery obligation
   pending before `sim::operations`, lets guided exploration find the post-heal
   write-loss failure, shrinks away irrelevant `Noop` operations using the
   stable `(property_id, scenario)` failure signature, and writes a `repro.json`
   that replays cleanly with `falsim replay-repro`.

## Running

```bash
cd examples/ltl-recovery-rust
cargo test --test recovery -- --nocapture
# Run the deliberately failing guided campaign to produce a minimized repro.json:
cargo test --test recovery guided_recovery_failure -- --ignored --nocapture
```
