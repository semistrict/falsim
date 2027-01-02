# Examples

## Choosing what to mount

For local clusters, keep runtimes and dependencies in the image.
Give each node [read-only mounts](../docs/source-mounts.md) for the scripts, tests and fixtures it uses.
Build compiled programs for the guest's Linux architecture before starting the simulation and mount the resulting executables.
This lets you edit a test or rebuild a binary without rebuilding the guest image.

- [Ledger](ledger-retry/README.md) mounts a static C executable and a Python client.
- [Jepsen](jepsen-nats/README.md) compiles the test suite in a build container and mounts its JAR.
- [Quorum](quorum/index.ts) mounts the same Rust binary it uses for coverage and gets its runtime libraries from Nix.
  The remote Hotbed backend cannot use local mounts, so it keeps the full Nix package.

The standalone container tutorial needs a self-contained image for `falsim check` and source inspection in GDB.
The Nix build tutorials also keep their build inputs in the derivation because the build itself is under test.

## mylib

A small C thread pool with a shutdown race, for the Falsim tutorials.

`pool_shutdown` frees the job queue before joining the workers, and a worker
that has finished a job checks whether the pool is stopping without holding
the lock, then counts the job through the queue. When shutdown runs between
that check and the count, the worker writes through a null queue pointer and
`test_pool_shutdown` dies with SIGSEGV. On a 16 core laptop that happens in
roughly one build in twenty.

```console
$ make -C mylib check                           # plain, on the host
$ nix build github:semistrict/falsim#mylib     # as a derivation
$ docker build -t mylib -f mylib/Containerfile mylib   # as a container
```

The tutorials find the failing interleaving with `falsim check`, look at it
step by step, and check the fix:
[Nix](../docs/tutorial-nix.md) · [container](../docs/tutorial-container.md).

## philosophers

The dining philosophers. Five threads share five mutexes in a ring, and each
locks the one on its left, then the one on its right. When every thread holds
its left mutex at once, each waits for its neighbor forever. `make check`
gives dinner ten seconds and fails with timeout's status 124 when it
deadlocks. Locking the lower numbered fork first fixes it.

```console
$ make -C philosophers check                       # plain, on the host
$ nix build github:semistrict/falsim#philosophers  # as a derivation
```

## bank

Two tellers deposit into one account from two threads. A deposit reads the
balance, writes a line to the ledger, then stores the balance plus the
deposit, with no lock, so a teller that runs between the other's read and
store has its deposit written over. `make check` fails when the balance
comes up short. Holding a mutex across the read and the store fixes it.
It asserts with the Falsim SDK, through a copy of
[`sdk/c/falsim.h`](../sdk/c/falsim.h): the balance adds up, and some run
should have both tellers mid-deposit at once.

```console
$ make -C bank check                       # plain, on the host
$ nix build github:semistrict/falsim#bank  # as a derivation
```

## bank-java

`bank` in Java, as a JUnit 5 suite: one teller, two tellers, and a new
account. The two-tellers test loses a deposit the same way, and fails its
`assertEquals`. The suite is marked with its bundled JUnit extension
(`dev/falsim/sdk/`), so `falsim check` sees each
test's start and result, and JUnit writes its XML reports to `reports/`
for the `junit` property.

```console
$ make -C bank-java check JUNIT=junit-platform-console-standalone.jar  # plain, on the host
$ nix build github:semistrict/falsim#bank-java                         # as a derivation
```

## cassandra-accord

The [client VM](cassandra-accord/driver.ts) starts three bank accounts on a
three-node Cassandra 6.0 cluster. It calls `sim.fork()` once the accounts are
ready. Each copy runs 30 transfers while an auditor checks balances.

After three commits, one copy isolates node3 and adds loss and jitter to
the quorum link. The other cuts traffic from node1 to node2. After 15 commits,
the first copy restores the network and the second heals the partition and
crashes node3. The client checks that the surviving nodes agree, the balances
still total 3,000 and the ledger contains all 30 transfers.

Run either command from the repository root after `pnpm run build:sdk`.
Both use the same guest test. Vitest caches the seeded cluster between runs.

```console
$ node npm/falsim/bin/falsim.js run examples/cassandra-accord/index.ts
$ pnpm exec vp test run examples/cassandra-accord/index.test.ts
```

## seeded-users

The [runner](seeded-users/runner.ts) seeds a service over HTTP and forks four
example cases and a property test. Each generated sequence of transfers and
each fast-check shrink runs in a disposable copy of both VMs. Run the suite
with `pnpm exec vp test run examples/seeded-users/index.test.ts`.

## Cluster examples with directory mounts

[Ping-pong](ping-pong/compose.yaml), [fragile RPC](fragile-rpc/compose.yaml)
and [disk power loss](disk-power-loss/compose.yaml) run BusyBox from an OCI
image. Each Compose file mounts its local `guest/` directory read-only at
`/build`. Edit the scripts and rerun the TypeScript entry point from the
repository root. The boot image stays the same.

```console
$ node npm/falsim/bin/falsim.js run examples/ping-pong/index.ts
```

[Nix HTTP](nix-http/compose.yaml) gets its programs from Nix and mounts
the static site and client script separately. [Direct I/O](ebpf-direct-io/compose.yaml)
mounts both the Python worker and the guest SDK.

## etcd-rust

The [3-node etcd example](etcd-rust/README.md) tests an unmodified `etcd`
v3.5.21 Raft cluster (pinned by multi-arch OCI digest) on crash-consistent ext4
disks, separating the etcd HTTP client, proxy, and cluster setup under `src/`
from the Falsim tests in `tests/etcd.rs`. It combines typed `sim::operations`, a tiny
HTTP/1.1 proxy holding committed write replies at `sim::response_point`,
explicit recovery branching with `sim::explore_alternatives`, disposable
compact/defrag/restart checks with `sim::audit_map`, and streaming temporal
properties with `GuestMonitor`. Run `cargo test --locked -- --test-threads=1`
from `examples/etcd-rust` to run both the passing linearizable suite and the
failing `serializable: true` stale-read case with `replay-repro` verification.

## ltl-recovery-rust

The [guest-side LTL recovery example](ltl-recovery-rust/README.md) shows
`falsim_test::ltl::GuestMonitor` capturing a write identifier in a Rust closure,
opening a bounded 300 ms recovery obligation before `sim::fork_map` and
`sim::operations`, and minimizing and replaying a recovery violation. Run
`cargo test --test recovery` from `examples/ltl-recovery-rust`.

## todomvc-bombadil

The [TodoMVC Bombadil example](todomvc-bombadil/README.md) runs
[Bombadil](https://github.com/antithesishq/bombadil) and Chromium against
`tastejs/todomvc` on a two-VM cluster, checking 15 LTL properties with
`libvoidstar.so` browser JS coverage and deterministic replay. Run
`falsim run examples/todomvc-bombadil/compose.yaml`.

## structured-operations-rust

The [replicated credit journal](structured-operations-rust/README.md) shows
how a Rust test can explore typed requests. Two hand-written sequences
miss a recovery bug. Falsim finds it and shrinks the failure to a credit
followed by replication. Run `cargo test --locked` from
`examples/structured-operations-rust`, then follow the example to reproduce
the failure.

## control-http-rust

The [Rust port of control-http](control-http-rust/README.md) runs two
HTTP servers and a Tokio test driver. It checks partition isolation in
disposable copies, then records and replays a recovery scenario per peer.
Run `cargo nextest run --locked` or `cargo test --locked` from
`examples/control-http-rust`.

## disk-fault-recovery

A two-node durable write-ahead log (`store` with a 16 MiB VirtIO-blk disk
mounted at `/data`, plus an in-guest [driver](disk-fault-recovery/driver.ts)
using `falsim/guest`). After seeding an initial committed record, the driver
forks three isolated scenarios in parallel with `sim.fork(callback)`:

1. **Disk stall and unstall**: `sim.node("store").stallDisk()` holds `fsync`
   completions while `/health` stays responsive, then `unstallDisk()` drains
   the queued I/O and persists the record.
2. **Transient I/O error burst**: `sim.node("store").setDiskError(1_000_000)`
   forces `EIO` (`500`) without corrupting the existing WAL, then clearing the
   error lets subsequent writes succeed.
3. **Power-loss crash recovery**: `crash()`, `diskStats()`, and `restart()`
   verify committed records survive across reboot.

Every scenario verifies on-disk state non-destructively across VMs via
`sim.node("store").files("/data")` and `sim.node("store").cat(...)`. Run via:

```console
$ falsim test examples/disk-fault-recovery/compose.yaml --verify-replay every
$ node npm/falsim/bin/falsim.js run examples/disk-fault-recovery/index.ts
$ pnpm exec vp test run examples/disk-fault-recovery/index.test.ts
```

## counter

Two threads count hits on one counter. A hit reads the count and stores the
count plus one, with no lock and no system call between, so a thread that
runs between the other's read and store has its hit written over. `make
check` fails when the total comes up short. Falsim switches threads only
at system calls, so no schedule reaches this race until the schedule points
tutorial puts a `falsim_point()` between the read and the store. A compare
and exchange that reads again when the count has changed fixes it. It
asserts with the Falsim SDK, through a copy of
[`sdk/c/falsim.h`](../sdk/c/falsim.h), that the total adds up.

```console
$ make -C counter check                       # plain, on the host
$ nix build github:semistrict/falsim#counter  # as a derivation
```

## config-reload

One process rewrites a config file in place, truncating it and writing its
two lines one at a time, while another process rereads it. A read between
the truncate and the last write sees a config with a line missing, and
`make check` fails. On a multicore host that happens nearly every time;
on Falsim's one CPU only some schedules land the reader there. Writing
a temporary file and renaming it over the config fixes it.

```console
$ make -C config-reload check                       # plain, on the host
$ nix build github:semistrict/falsim#config-reload  # as a derivation
```

## waiter

A parent forks a worker and waits for it to exit: its SIGCHLD handler sets
a flag, and the parent checks the flag, logs that it is waiting, then calls
`pause`. A worker that exits after the check and before the `pause` sends
its signal into that gap, the parent pauses anyway, and nothing wakes it.
`make check` gives it ten seconds and fails with timeout's status 124.
Blocking SIGCHLD around the check and waiting with `sigsuspend` fixes it.

```console
$ make -C waiter check                       # plain, on the host
$ nix build github:semistrict/falsim#waiter  # as a derivation
```

## hash-order

A post's tags, each once and lowercased, collected through a Rust
`HashSet`, and a test that expects them in the order its author saw. A
`HashSet` keeps no order, and Rust seeds its hasher from the system's
randomness, so the test passes in some runs and fails in others. In Falsim
VM the randomness is the seed's, so `falsim check --seeds` finds a seed it
fails under. Sorting the tags fixes it.

```console
$ make -C hash-order check                       # plain, on the host
$ nix build github:semistrict/falsim#hash-order  # as a derivation
```

## tiles

The pkg-config file of a small library, written by a Python script that
collects the packages the library links against into a set. Python
iterates a set of strings in an order drawn from its hash seed, so the
`Requires.private` line comes out in another order from one build to the
next. nixpkgs pins the hash seed in builds with Python as an input, so the
derivation unsets it. `falsim check --seeds` builds different outputs, and
`falsim blame` names python3 as the program that wrote the differing bytes.
Sorting the packages fixes it.

```console
$ make -C tiles PREFIX=/tmp/tiles install   # plain, on the host
$ nix build github:semistrict/falsim#tiles  # as a derivation
```

## plugins

An index of the plugins a package ships, written by a Python script in the
order `os.listdir` returns them. In Falsim a directory lists in the same
order in every run, so seeds do not change the output; the guest kernel's
`falsum.dirents=N` key lists directories in another order, as ext4 on
another machine would, and the index changes with it. Sorting the names
fixes it.

```console
$ make -C plugins PREFIX=/tmp/plugins install  # plain, on the host
$ nix build github:semistrict/falsim#plugins   # as a derivation
```

The [reproducible builds tutorial](../docs/tutorial-repro.md) finds both.

## stamp

A program that prints the id and the time of its own build. The Makefile
reads a UUID from the kernel's random pool and the time from the clock as it
compiles, as release builds like to, so no two builds on an ordinary machine
make the same program, and `nix build --rebuild` says so. Inside Falsim
the pool's seed and the clock's start are inputs, and the flake's `inFalsim`
writes them into the derivation.

```console
$ make -C stamp && ./stamp/stamp            # plain, on the host
$ nix build github:semistrict/falsim#stamp  # as a derivation
```

The [deterministic derivations tutorial](../docs/tutorial-derivations.md)
builds it the same on every machine.

## ebpf-direct-io

A kernel-level `O_DIRECT` invariant checker written directly in TypeScript with
`defineWorkload` and Falsim's built-in Drizzle-style `falsim/ebpf` DSL
(`defineEbpf`, `fentry`, `fexit`, `eq`, `gt`, `and`, zero C eBPF code, zero
`clang`/LLVM, zero `libbpf`, and zero guest loader). A Python storage worker
writes page-aligned 4 KiB blocks to an ext4 VirtIO-blk disk with `O_DIRECT`; a
fallback bug omits `O_DIRECT` and writes through the Linux page cache. Falsim
compiles the declarative `fentry("ext4_sync_file")` and
`fexit("generic_perform_write")` hooks on the host in pure Rust and attaches
them in `falsim-init` before the guest process starts, tracking fsync progress
(`probe`, `probeMax`, state slots) and failing the branch synchronously via
`fail(...)` whenever a buffered write fires.

```console
$ npx falsim explore ebpf-direct-io/index.ts --case bug                   # catches the O_DIRECT violation
$ npx falsim explore ebpf-direct-io/index.ts --case buggify --branches 16 --buggify
$ npx falsim explore ebpf-direct-io/index.ts --case fix --branches 4
```

See [`ebpf-direct-io/README.md`](ebpf-direct-io/README.md).

## ebpf-direct-io-rust

The [Aya example](ebpf-direct-io-rust/README.md) uses the same Compose
service with two kernel hooks written in Rust. Tokio tests replay a clean
run and one where the third write reaches the page cache. The latter
must fail the kernel invariant even though the worker exits successfully.

## ebpf-uprobe-invariants-rust

The [shared-library uprobe example](ebpf-uprobe-invariants-rust/README.md)
attaches Aya `#[uprobe]` hooks to unmodified `/usr/lib/libsqlite3.so.0` and
`/usr/lib/libpython3.12.so.1.0` alongside a kernel `#[fentry]` hook on
`ext4_sync_file`, correlating userspace SQLite statement steps with kernel
ext4 fsyncs through BPF maps. Tokio tests verify passing `PRAGMA synchronous = FULL`,
bug-catching `PRAGMA synchronous = OFF` (failing the oracle even when Python
exits zero), and declarative shared-library symbol globs (`sqlite3_open*`,
`sqlite3_prepare_v*`, `sqlite3_close*`), all replayed with `Replay::Every`.
