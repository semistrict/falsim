# HTTP partitions with Rust and nextest

The [two async Rust tests](tests/partitions.rs) run on Tokio as the driver in a
[three-node cluster](compose.yaml). The two HTTP services run the
`busybox:1.37.0` image. Each mounts its own directory, [east](east) or
[west](west), read-only at `/www` and serves its name at `/identity`.
Falsim pulls the image on first use. The Rust driver runs from a read-only
mount of the compiled test binary. This ports the [TypeScript control
example](../control-http/node.ts) and checks HTTP reachability across a
partition.

Run from this directory with a current Falsim CLI on `PATH`. For a local
build, set `FALSIM_BIN` to the absolute path of the built CLI and set
`FALSIM_KERNEL` and `FALSIM_INITRD` to matching guest artifacts. The
guest needs VirtioFS source mounts. See the
[Rust SDK guide](../../sdk/README.md#rust-tests-with-cargo-and-nextest)
for cross-compiling the test binary on Apple Silicon.

```sh
cargo nextest list --locked
cargo nextest run --locked
cargo test --locked
```

- `callback_partitions_are_discarded` uses `sim::fork_map_async` to isolate
  each peer in a disposable copy of the cluster. Each child leaves its
  links blocked. Both peers still answer the original driver's requests.
- `heal_restores_http` waits for both replies, then branches once per
  peer. Each branch uses `tokio::join!` to query both peers concurrently.
  Only the isolated request should time out. After healing the partition,
  the same client must receive the peer's name again.

Both tests verify replay with machine comparisons. The second caches
the snapshot after the first two successful requests under `.falsim/`.
To rerun only that test from a cold boot, use

```sh
FALSIM_NO_SNAPSHOT_CACHE=1 cargo nextest run --locked -E 'test(=heal_restores_http)'
```
