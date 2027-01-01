# Named probe ordering exploration

Mark an interesting event once with the existing probe API (`falsim_sdk::probe!("name")`,
`FALSIM_PROBE("name")`, `probe("name")`, or `bpf_falsim_probe("name")`).
Guided exploration uses those markers both for directed coverage and to discover
and exercise alternate orderings automatically, without handwritten fault scripts.

## Semantics

### Committed slice intervals vs. planned horizons

Before a cluster slice runs, the monitor writes the slice's planned horizon into
`HDR_NOW_NS` in `/dev/falsim-cov`. Guest probe events stamp that planned horizon
into `EV_TIME`, so two nodes executing in overlapping slices can record distinct
`EV_TIME` values without any causal order between them.

To avoid false orderings from tied timestamps or sampling artifacts, the cluster
coordinator captures only probe log slots claimed and published during each slice
(`Machine::probe_cursor` and `Machine::slice_probes`) and stamps them with the
slice's committed cluster virtual interval `[start_ns, end_ns]`, the node's
`boot_count`, and a monotonic per-node publication ordinal `seq`:

- **Cross-node pairs (`node_a != node_b`)**: count as strictly ordered `A -> B`
  only when `a.end_ns < b.start_ns` (disjoint committed slices) and no crash or
  restart reset either node within `[a.start_ns, max(a.end_ns, b.end_ns)]`.
  Overlapping slices produce no directed coverage and enqueue both `(A, B)` and
  `(B, A)` as tie-breaking candidates.
- **Same-node concurrent tasks (`node_a == node_b`, `boot_a == boot_b`, `hash_a != hash_b`)**:
  within a single-vCPU deterministic guest, atomic slot claim order in `EVENTS_OFFSET`
  (`a.seq < b.seq`) establishes exact linearization order. Same-node pairs use a
  tighter window (10 ms) and stay strictly lower priority than cross-node pairs.
- **Repeated occurrences and reboots**: each crossing key includes
  `(node, boot, hash, bucket)`. Distinct hit-count buckets (1, 2, 3, 4, 8, 16, 32,
  64, 128) and distinct boots across restarts track separate orderings.
- **Sliding window per node**: extraction retains up to 8 recent distinct probe
  sites per node within the 50 ms concurrent-pair window, so an unrelated periodic
  probe does not mask an adjacent race partner.

### Automatic alternate-ordering branches and dynamic synchronous scheduling

When guided exploration observes a nearby pair `(A, B)`, it queues the unseen
reverse direction `(B, A)` (and both directions for overlapping slices) in
`Search::orders`. Order jobs take at most every second guided slot after the
initial wave so they never starve ordinary coverage or explicit triggers.

For a target `(first, later)`:

1. **Early fork**: rewinds to a checkpoint slightly before `min(a.start, b.start)`
   (1 ms lead on the first attempt, expanding on retry, clamped to the root/window
   start) so the perturbation lands early enough to influence order.
2. **Dynamic synchronous probe points (`SetProbePoints`)**: when neither probe is
   already hot (`bucket <= 32`), the branch emits `BranchFault::SetProbePoints`
   for `[first.hash, later.hash]` at the fork point and clears it at `resume`.
   Guest SDKs check `HDR_POINT_PROBES_COUNT` (offset 416 in `/dev/falsim-cov`) at
   probe entry and invoke `point()` only when the hash is armed. Preempting at
   probe entry lets a runnable peer thread on the same node run and log first.
3. **Cross-node hold**: for `first.node != later.node`, if the workload's nemesis
   permits pauses on `later.node`, the branch adds a bounded `Pause`/`Resume`
   pair covering the pair window; if only network clogs are permitted on
   `later.node`, it adds a bounded `ClogNode`; otherwise it relies on the fresh
   schedule seed and dynamic probe points. Same-node pairs never pause the VM.
4. **Causality**: if `B` causally depends on `A`, holding `A` for the bounded
   window still observes `A -> B`. Retry caps (2 cross-node, 4 same-node) prevent
   wasted work on causal pairs without hanging the cluster.

Because `SetProbePoints` is a `FaultKind` / `BranchFault` variant, failing branches
record into `ClusterRun`, replay bit-for-bit across `CompareMachine::Every`, and
delta-debug minimize cleanly through `minimize_lineage_with_progress`.

### Explicit event-triggered fault control

Two secondary explicit controls reuse the same slice-probe path:

- **Declarative `after_probe`**: a `FaultSpecFile` entry with
  `"after_probe": "<name>"` schedules relative faults from the committed slice
  end whenever a slice publishes a matching probe crossing, mirroring
  `after_signal` without requiring an HTTP request from guest code.
- **Guided `trigger_probes`**: refines watched probe crossing timestamps with
  committed slice end times from the slice-probe trace instead of planned
  horizons.

## Overhead

- **Ordinary runs (no exploration, no `after_probe`)**: `watch_probes` is false,
  so the coordinator performs zero slice-probe reads. In the guest, `probe!()`
  adds one relaxed load of `HDR_POINT_PROBES_COUNT` (always 0) and a not-taken
  branch, with zero extra VM exits and zero dirty pages in the coverage header.
- **Guided exploration runs**: `probe_cursor()` reads one 4-byte integer per
  slice and scans slots only on slices where `HDR_EVENTS_USED` advanced.
  `SetProbePoints` is armed only for two hashes during the short `[at, resume]`
  window of a targeted ordering branch, and skipped for probes above bucket 32.

## Limits and follow-up

- **Bucket granularity**: probes log to `EVENTS_OFFSET` on AFL bucket transitions
  (hits 1, 2, 3, 4, 8, 16, 32, 64, 128), capping log volume at 8 entries per
  probe per boot. Between bucket transitions (for example hits 5 through 7),
  `SetProbePoints` still injects synchronous schedule points at every hit, but
  new orderings are only observed on bucket-crossing hits.
- **Per-entity scoping**: probe names are static string literals. Workloads that
  need same-entity correlation across concurrent objects (for example one storage
  cell among many in `cladefs`) should combine named probes with semantic state
  tags (`state_tag`) or entity-scoped workload inputs rather than encoding
  unbounded dynamic IDs into the 1024-entry site table.
- **Bounded tables**: up to 4096 slice-probe hits, 128 cross-node pairs, and 32
  same-node pairs per run; up to 1024 distinct directed orders tracked per
  search; up to 16 simultaneous hashes in `HDR_POINT_PROBES`.
- **Single-message precision follow-up**: `after_probe` triggers at committed
  slice boundaries and affects subsequent transmissions or in-flight deliveries
  (such as asymmetric partition dropping a reply whose delivery timestamp exceeds
  `slice_cns`). Dropping one specific RPC packet inside a multiplexed TCP stream
  without pausing or partitioning the direction remains future work.
