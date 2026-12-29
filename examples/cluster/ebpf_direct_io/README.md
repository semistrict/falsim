# eBPF `O_DIRECT` page-cache invariant example (`libbpf-rs`)

This example shows how to load a CO-RE eBPF program from Rust using
[`libbpf-rs`](https://github.com/libbpf/libbpf-rs) and `libbpf-cargo` inside a
Falsim guest VM, calling Falsim's `/dev/falsim-cov` BPF kfuncs
([`sdk/c/falsim-bpf.h`](../../../sdk/c/falsim-bpf.h)) to detect a
kernel-internal invariant violation during `falsim cluster explore`.

## What it tests

A small Rust storage service (`src/main.rs`) writes aligned 4 KiB blocks to
`/data/store.bin` on an ext4 VirtIO-blk disk using `O_DIRECT` so writes bypass
the Linux page cache.

- **`bug` mode**: on round 3, a fallback path omits `O_DIRECT` and writes
  through the Linux page cache. Userspace `write_all_at()` and `sync_all()`
  still return `Ok(())`, so userspace assertions miss it.
- **`buggify` mode**: uses `falsim_sdk::buggify!("buffered_fallback", 0.35)`
  so guided exploration searches branches until one trips the fallback.
- **`fix` mode**: every open uses `O_DIRECT`; zero buffered writes occur.

The eBPF monitor (`src/bpf/direct_io_guard.bpf.c`, embedded directly into the
Rust binary via `build.rs` and `libbpf_cargo::SkeletonBuilder`) attaches two
`fentry` hooks once during warmup (before emitting `setup_complete`, so the
exploration root snapshot already holds the JIT-compiled BPF programs with zero
per-branch load overhead):

- `fentry/ext4_sync_file`: records `bpf_falsim_probe("ebpf_dio_fsync")`,
  `bpf_falsim_probe_max("ebpf_dio_fsync_count", n)`, and
  `bpf_falsim_state_set(24, n)`.
- `fentry/generic_perform_write`: fires on buffered filesystem writes (not
  `O_DIRECT` / `iomap_dio_rw`). On a violation it records a probe and fails the
  branch synchronously with `bpf_falsim_fail_buf("ebpf_direct_io_page_cache", ...)`.

## Running

Requires Rust (`cargo`), `clang` (with BPF target), `libelf`/`zlib` headers
(for `libbpf-rs`), Linux KVM, and a Falsim guest kernel with eBPF/BTF enabled:

```console
# Catch the deterministic O_DIRECT violation and replay it bit-for-bit:
python3 examples/cluster/ebpf_direct_io.py --mode bug

# Find the fault-injected violation with guided exploration + --buggify:
python3 examples/cluster/ebpf_direct_io.py --mode buggify --branches 16

# Verify the fixed service passes with zero buffered writes and probe-triggered forks:
python3 examples/cluster/ebpf_direct_io.py --mode fix --branches 4

# Or write a cluster spec JSON to run directly with the CLI:
python3 examples/cluster/ebpf_direct_io.py --mode bug --write-spec /tmp/ebpf_direct_io.json
falsim cluster explore /tmp/ebpf_direct_io.json \
    --mode guided --warm-until-signal setup_complete \
    --trigger-probe 'ebpf_dio_*' --branches 4 --record-failure --json
```
