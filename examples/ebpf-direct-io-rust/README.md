# Checking direct I/O with Rust eBPF and Tokio

The [Tokio tests and both Aya hooks](tests/direct_io.rs) live in the same
Rust file. They reuse the TypeScript example's
[Compose service](../ebpf-direct-io/compose.yaml) and read-only mounts for
the [Python worker](../ebpf-direct-io/guest/storage.py) and guest SDK.
The worker writes five page-aligned 4 KiB blocks to an ext4 disk.

- The entry hook on `ext4_sync_file` counts syncs by the Python worker.
  Both tests require five hits so a missing hook cannot silently pass.
- The exit hook on `generic_perform_write` uses Aya's `ctx.ret::<i64>()`
  to read the signed result via `bpf_get_func_ret`. This avoids guessing
  the return slot from the number of arguments in a particular kernel.
  A positive result records a buffered write, updates the maximum byte
  count for exploration and fails the `rust_direct_io` invariant.

One test uses `O_DIRECT` throughout. The other drops it on the third write
and expects exactly one assertion failure even though Python exits zero.
Both tests replay the recording with `Replay::Every`.

## Run

Use a current Falsim CLI and matching guest kernel and initrd with VirtioFS,
BTF and Falsim eBPF support. For local builds set `FALSIM_BIN`,
`FALSIM_KERNEL` and `FALSIM_INITRD` to absolute paths. Falsim pulls
`python:3.12-alpine` on first use.

Install [bpf-linker 0.13.0](https://github.com/aya-rs/bpf-linker/releases/tag/v0.13.0)
on `PATH` and install the kernel toolchain once.

```sh
rustup toolchain install nightly-2026-10-12 --profile minimal --component rust-src
```

From this directory, run either command on your usual host toolchain.

```sh
cargo nextest run --locked
cargo test --locked
```

## How the hooks reach the guest

`#[falsim_test::ebpf]` compiles the inline `guard` module for the BPF
target during the test build. The generated `guard()` function returns a
program ready for `.node_ebpf("storage", guard())`. Edit the hooks and
rerun the tests. Cargo handles the kernel build and the test executable
contains the compiled program.

Falsim records the program and stages it in the boot initramfs to attach
the hooks before starting the worker. The worker and SDK stay on directory
mounts. Replay uses the recorded program.

## Writing another hook

Keep the annotated module self-contained. It has access to `core`,
`aya_ebpf` and [`falsim_ebpf`](../../sdk/rust-ebpf/src/lib.rs). Use C string
literals for probe names, assertion IDs and messages. The guest loader
supports `fentry/`, `fexit/` and `raw_tp/` sections, global data and kernel
function calls. Keep helpers inline. Calls to local subprograms such as
`memset` are unsupported. The example uses `falsim_ebpf::current_comm`
to avoid that relocation.
