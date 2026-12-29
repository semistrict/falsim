/**
 * Kernel-level `O_DIRECT` page-cache invariant monitoring using Falsim's
 * built-in Drizzle-style eBPF DSL (`falsim/ebpf`) inside `defineWorkload`.
 *
 * Zero C code, zero `clang`, zero `libbpf`, and zero guest loader boilerplate:
 * Falsim compiles the typed eBPF program on the host in pure Rust and attaches
 * it inside `falsim-init` before the guest workload starts.
 *
 * Run with:
 *   # Catch the deterministic O_DIRECT violation in round 3:
 *   npx falsim explore examples/ebpf-direct-io/index.ts --case bug
 *
 *   # Find the BUGGIFY-gated violation under guided exploration:
 *   npx falsim explore examples/ebpf-direct-io/index.ts --case buggify --branches 16 --buggify
 *
 *   # Confirm the fixed service passes with zero buffered writes:
 *   npx falsim explore examples/ebpf-direct-io/index.ts --case fix --branches 4
 *
 *   # Or export a self-contained ClusterSpecFile JSON for the CLI:
 *   npx falsim run examples/ebpf-direct-io/index.ts --case bug --write-spec /tmp/ebpf_direct_io.json
 */

import { defineNode, defineWorkload, readRelativeFile } from "falsim";
import {
  and,
  counter,
  defineEbpf,
  eq,
  fail,
  fentry,
  fexit,
  gt,
  pid,
  probe,
  probeMax,
  proc,
  retval,
} from "falsim/ebpf";

const directIoGuard = defineEbpf(
  {
    name: "direct-io-guard",
    trackProc: "python3",
    counters: {
      fsyncHits: counter(),
      bufferedWrites: counter(),
    },
    slots: {
      fsync: 24,
      buffered: 25,
    },
  },
  ({ counters, slots }) => [
    // Track durable fsync progress on the ext4 data disk and publish slot 24
    // so guided exploration pairs kernel I/O progress with userspace state_tag(0).
    fentry("ext4_sync_file")
      .where(eq(proc, "python3"))
      .do(
        counters.fsyncHits.inc(),
        probe("ebpf_dio_fsync"),
        probeMax("ebpf_dio_fsync_count", counters.fsyncHits),
        slots.fsync.set(counters.fsyncHits),
      ),

    // generic_perform_write fires only on buffered filesystem writes (never on
    // O_DIRECT / iomap_dio_rw). Fail the branch synchronously with exact bytes.
    fexit("generic_perform_write")
      .where(and(eq(proc, "python3"), gt(retval, 0)))
      .do(
        counters.bufferedWrites.inc(),
        probe("ebpf_dio_buffered_write"),
        probeMax("ebpf_dio_buffered_write_bytes", retval),
        slots.buffered.set(counters.bufferedWrites),
        fail(
          "ebpf_direct_io_page_cache",
          "O_DIRECT invariant violated: pid=%lld bytes=%lld hits=%lld",
          pid,
          retval,
          counters.bufferedWrites,
        ),
      ),
  ],
);

export default defineWorkload((args) => {
  const variant =
    typeof args.flags.case === "string" ? args.flags.case : (args.positionals[0] ?? "bug");
  const rounds = typeof args.flags.rounds === "string" ? args.flags.rounds : "5";

  return {
    name: `ebpf-direct-io-${variant}`,
    memMib: 256,
    cores: 1,
    stopWhen: "driver",
    maxVirtual: "15s",
    sliceUs: 5_000,
    network: { subnet: "10.0.0.0/24", latencyUs: 500 },
    node: defineNode({
      name: "storage",
      ip: "10.0.0.1",
      role: "driver",
      image: "python:3.12-alpine",
      command: ["python3", "-B", "/build/storage.py", variant, rounds],
      disk: { sizeMib: 16, mount: "/data" },
      ebpf: directIoGuard,
      files: {
        "/build/storage.py": readRelativeFile(import.meta.url, "./storage.py"),
        "/build/cov.py": readRelativeFile(import.meta.url, "../../sdk/python/falsim/cov.py"),
      },
    }),
    explore: {
      mode: "guided",
      warmUntilSignal: "setup_complete",
      sampleMs: 10,
      branches: variant === "buggify" ? 16 : 4,
      seed: 1,
      jobs: 1,
      buggify: variant === "buggify",
      triggerProbes: ["ebpf_dio_*"],
      recordFailure: true,
    },
  };
});
