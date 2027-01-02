# Verifying a 3-node etcd cluster in Rust

This example tests an unmodified 3-node [`etcd` v3.5.21](https://etcd.io/) Raft
cluster (pinned by multi-arch OCI digest) backed by crash-consistent ext4
VirtIO-blk disks. Support boilerplate lives under `src/` so the test file stays
focused on Falsim verification:

- [`tests/etcd.rs`](tests/etcd.rs): the Falsim test suite, typed operations,
  held-reply recovery alternatives, disposable audits, LTL properties, and
  `replay-repro` verification.
- [`src/client.rs`](src/client.rs): async etcd v3 HTTP JSON gateway client
  (`EtcdClient`, quorum leader discovery, KV/maintenance calls, and proxied
  `PUT` handles).
- [`src/proxy.rs`](src/proxy.rs): async `hyper` HTTP/1.1 reverse proxy on the
  `proxy` node that parks committed `POST /v3/kv/put` replies at
  `sim::response_point_async`.
- [`src/cluster.rs`](src/cluster.rs): 3-node etcd + proxy + driver
  `ClusterSpecFile` topology and runtime directory lookup.

Together, [`tests/etcd.rs`](tests/etcd.rs) exercises all four guided
exploration capabilities:

1. **Typed operations (`sim::operations_async`)**: drives `Put`, `Delete`, and
   `Compact` against the warm, already-elected cluster and shrinks failing
   sequences.
2. **Held replies (`sim::arm_response_async` / `sim::response_point_async`)**:
   an async `hyper` reverse proxy on the `proxy` node forwards
   `POST /v3/kv/put` to the current `etcd` leader, parses the committed Raft
   revision from the `200 OK` body, and parks the reply *after* Raft commits
   and *before* the client receives any response bytes.
3. **Explicit checkpoint alternatives (`sim::explore_alternatives_async`)**: from
   that exact parked-reply checkpoint, branches across `Deliver`,
   `SuppressAndCrashLeader`, and `SuppressAndPartitionLeader`, asserting full
   alternative coverage in `check_coverage`.
4. **Disposable guided audits (`sim::audit_map_async`)**: without disturbing
   the live cluster, compares live linearizable reads against a disposable copy
   that compacts, defragments, and crashes and restarts the leader VM (with
   `partial_flush_on_crash_ppm` enabled).
5. **Temporal properties (`GuestMonitor`)**: checks two streaming LTL
   properties across operations, alternatives, held replies, and audits:
   - `committed_write_recovers_after_fault`: whenever a write commits and
     Falsim injects a real `node_crashed` or `net_partition` event, the
     surviving cluster serves that revision within 5 seconds of virtual time.
   - `monotonic_read_revision`: observed read revisions never move backwards
     across failovers or partitions.

## Running

Build a matching `falsim` CLI and point `FALSIM_KERNEL` and `FALSIM_INITRD` at
matching guest images (or rely on `falsim` on `PATH`):

```sh
cargo build --locked -p falsim
export FALSIM_BIN="$PWD/target/debug/falsim"
cd examples/etcd-rust
cargo test --locked -- --nocapture --test-threads=1
```

Two tests run by default:

- `linearizable_recovery`: runs with linearizable reads (`serializable: false`)
  and passes every alternative, held reply, compaction/restart audit, and LTL
  property.
- `serializable_stale_read_fails_and_replays`: runs the `#[ignore]`
  `serializable_stale_read` campaign (which flips only `serializable: true`),
  confirms that the isolated old leader serves a stale revision that violates
  `monotonic_read_revision`, checks that the recorded failure group is
  `verified`, and replays the minimized `repro.json` with `falsim replay-repro`.

To run the deliberately failing case directly and inspect its printed
`repro.json` and `replay-repro` command:

```sh
cargo test --locked --test etcd -- --ignored --exact serializable_stale_read --nocapture
```
