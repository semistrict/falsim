# Zero-instrumentation uprobe invariants on shared libraries

This example runs an unmodified Python SQLite workload ([guest/ledger.py](guest/ledger.py))
inside `python:3.12-alpine` with zero Falsim guest SDK calls, attaching eBPF
uprobes directly to `/usr/lib/libsqlite3.so.0` and `/usr/lib/libpython3.12.so.1.0`
alongside a kernel `fexit` hook on `ext4_sync_file`.

The [integration tests](tests/sqlite_invariants.rs) cover four scenarios, each
replayed bit-for-bit with `Replay::Every`:

- **Cross-boundary passing durability check** (`sqlite_full_sync_satisfies_durability_invariant`):
  A `#[falsim_test::ebpf]` Aya module correlates userspace `sqlite3_step` calls
  with successful kernel `ext4_sync_file` returns (`ret == 0`) in BPF `HashMap`s
  and verifies on `sqlite3_close*` (a uprobe symbol glob) that no unsynced
  steps remain (`UNSYNCED_STEPS == 0` and `EXT4_FSYNCS > 0`).
- **Cross-boundary bug oracle** (`sqlite_synchronous_off_fails_durability_oracle_even_on_exit_zero`):
  Running with `PRAGMA synchronous = OFF` exits `0`, yet the Aya oracle fails
  the run with `always_fmt` (`sqlite_commit_durability`) and records zero
  `ext4_sync_file` hits.
- **Mixed-mode durability regression** (`sqlite_mixed_mode_dropping_sync_after_schema_fails_oracle`):
  Creates the schema with `PRAGMA synchronous = FULL` (recording a real
  `ext4_sync_file` hit) and then switches to `PRAGMA synchronous = OFF` before
  inserting rows, confirming that an earlier successful sync does not mask
  subsequent unsynced writes.
- **Declarative shared-library symbol globs** (`shared_library_uprobe_globs_resolve_individual_sqlite_symbols`):
  Uses `EbpfSpec::uprobes` with `sqlite3_open*`, `sqlite3_prepare_v*`,
  `sqlite3_step`, and `sqlite3_close*` on `/usr/lib/libsqlite3.so.0`, verifying
  that `falsim-init` expands each glob deterministically and records each
  matched symbol under its own resolved name.

## Run

Requires a Falsim CLI, matching guest kernel and initrd with BTF and eBPF
uprobe support, plus `bpf-linker` and `nightly-2026-10-12` (`rust-src`) for the
Aya `#[falsim_test::ebpf]` tests.

```sh
cargo test --locked
```
