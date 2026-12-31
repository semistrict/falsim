# Checking direct I/O with Rust eBPF and Tokio

The [Tokio tests](tests/direct_io.rs) attach two [Aya hooks](hook/src/main.rs)
to a Falsim guest kernel. They reuse the TypeScript example's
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
on `PATH` and use a Rust nightly with the matching LLVM version. Run these
commands from this directory. Only the hook needs nightly.

```sh
rustup toolchain install nightly-2026-10-12 --profile minimal --component rust-src
cargo +nightly-2026-10-12 build --locked --release -Z build-std=core \
  --target bpfel-unknown-none --manifest-path hook/Cargo.toml --target-dir hook/target
cargo nextest run --locked
cargo test --locked
```

Rebuild the hook after changing its source. Set `FALSIM_EBPF_OBJECT` to
use a different compiled ELF. The tests read it asynchronously and pass
the bytes as `EbpfSpec::Object`. Falsim records the object and stages it
in the boot initramfs so the guest can attach the hooks before starting
the worker. The worker and SDK stay on directory mounts. No custom initrd
build is needed.

## Writing another hook

Use [falsim-ebpf](../../sdk/rust-ebpf/src/lib.rs) with `aya-ebpf` in a
separate `no_std` binary. Use C string literals for probe names, assertion
IDs and messages. The guest loader supports `fentry/`, `fexit/` and `raw_tp/`
sections, global data and kernel function calls. Keep helpers inline.
With `llvm-readelf -r hook/target/bpfel-unknown-none/release/direct-io-hook`,
check that call relocations reference kernel functions. Calls to local
subprograms such as `memset` are unsupported. The example uses
`falsim_ebpf::current_comm` to avoid that relocation.
