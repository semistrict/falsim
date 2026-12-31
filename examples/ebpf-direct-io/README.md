# Declarative eBPF `O_DIRECT` page-cache invariant example

This example demonstrates Falsim's built-in declarative eBPF tracing and
invariant detection inside `defineWorkload`, detecting a kernel-internal
`O_DIRECT` violation during `falsim explore` with **zero C eBPF code, zero
`clang`/LLVM, zero `libbpf`, and zero guest loader boilerplate**.

The [Rust version](../ebpf-direct-io-rust/README.md) runs this same worker
with Aya hooks and checks both verdicts from Tokio tests.

## What it tests

A small Python storage worker ([`storage.py`](guest/storage.py)) writes page-aligned
4 KiB blocks to `/data/store.bin` on an ext4 VirtIO-blk disk using `O_DIRECT`
so writes bypass the Linux page cache:

- **`bug` mode**: round 3 omits `O_DIRECT` and writes through the Linux page
  cache. Userspace `os.pwrite()` and `os.fsync()` both succeed, so userspace
  assertions miss it.
- **`buggify` mode**: uses `buggify("buffered_fallback", 0.35)` so guided
  exploration searches branches until one trips the fallback.
- **`fix` mode**: every open uses `O_DIRECT`; zero buffered writes occur.

The eBPF guard in [`index.ts`](index.ts) is declared inline with the typed
Drizzle-style `falsim/ebpf` builder (`defineEbpf`, `counter`, `fentry`,
`fexit`, `eq`, `gt`, `and`), compiled to Linux BPF ELF64 on the host in pure
Rust, and attached once by `falsim-init` before the guest process spawns (so
every exploration snapshot rewind restores the JIT-compiled trampolines with
zero reload overhead):

- `fentry("ext4_sync_file").where(eq(proc, "python3")).do(...)`: increments
  `counters.fsyncHits`, records `probe("ebpf_dio_fsync")` and
  `probeMax("ebpf_dio_fsync_count", counters.fsyncHits)`, and publishes
  `slots.fsync.set(counters.fsyncHits)`.
- `fexit("generic_perform_write").where(and(eq(proc, "python3"), gt(retval, 0))).do(...)`:
  fires only on buffered filesystem writes (never on `O_DIRECT` /
  `iomap_dio_rw`), records `probeMax("ebpf_dio_buffered_write_bytes", retval)`,
  and fails the branch synchronously via
  `fail("ebpf_direct_io_page_cache", ...)` with the exact PID, byte count, and
  hit count formatted via `bpf_snprintf`.

## Running

Requires Linux KVM (or macOS Apple Silicon HVF) and a Falsim guest kernel with
eBPF/BTF enabled (included in standard Falsim guest builds):

```console
# Catch the deterministic O_DIRECT violation in round 3:
npx falsim explore examples/ebpf-direct-io/index.ts --case bug

# Find the BUGGIFY-gated violation with guided exploration:
npx falsim explore examples/ebpf-direct-io/index.ts --case buggify --branches 16 --buggify

# Verify the fixed service passes with zero buffered writes:
npx falsim explore examples/ebpf-direct-io/index.ts --case fix --branches 4

# Or export a cluster spec with host mount paths to run with the Rust CLI:
npx falsim run examples/ebpf-direct-io/index.ts --case bug --write-spec /tmp/ebpf_direct_io.json
falsim cluster explore /tmp/ebpf_direct_io.json \
    --mode guided --warm-until-signal setup_complete \
    --trigger-probe 'ebpf_dio_*' --branches 4 --record-failure --json
```
