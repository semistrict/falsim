# VirtioFS source mounts

Keep the interpreter and dependencies in an image. Mount the files you edit
on the host and start a new run after each change. For example, create a
directory named `src` containing `main.py` and an empty `generated` directory
beside this `compose.yaml`.

```yaml
services:
  app:
    image: python:3.13-alpine
    command: ["python", "/app/src/main.py"]
    volumes:
      - ./src:/app/src:ro
      - ./generated:/app/generated:rw
    x-falsim:
      role: driver
```

Run `falsim run compose.yaml`. After editing `main.py`, repeat that
command with the same image. The source mount uses VirtioFS directly,
without an OverlayFS layer.

## Access and lifetime

- `ro` rejects writes, even for guest root. Use it for code and fixtures.
- `rw` is the default. Writes, renames and deletes belong to that node in
  that branch. The host directory and sibling branches stay unchanged.
  Two nodes mounting the same input each have their own working tree.
- A checkpoint or snapshot preserves guest changes and the inputs seen
  so far. Use a named volume for data that must survive a simulated power
  loss.

**Mounting a directory does not scan its contents.** Falsim checks the
mount path and records a local binding. Each guest request determines
what becomes part of the snapshot.

- Looking up a name records its metadata or the fact that it was missing.
  A lookup leaves sibling names alone. It records a symlink target at
  lookup. Binding a single file can trigger a lookup during guest boot.
- Reading a directory records the immediate names, types, native order and
  page boundaries returned to the guest. Sequential reads reuse a live host
  cursor. Each device caches up to 16 directory cursors. After eviction,
  rewind, fork, reopen or a change to the directory, Falsim can start a
  new cursor and skip the recorded names using their SQLite index.
  It skips `.falsim` and does not descend into child directories. Removing
  a listed name on the host or changing its type can make its first lookup
  fail.
- Reading a file saves only the byte ranges requested through VirtioFS.
  Linux can request a page for a smaller application read. Falsim reads
  only the gaps left by earlier reads and guest writes.
- A write stores the bytes supplied by the guest. Truncating a file
  discards its tail without reading it.
- Host access, modification and change times are captured with the metadata.
  Guest reads leave access time unchanged. Guest mutations use the node’s
  virtual wall clock, and explicit access and modification times are honored
  at nanosecond precision. A host file can have a date later than the VM’s
  simulated date, which matters for timestamp-based build tools.

For example, take a snapshot after reading the first page of `config.py`
and before looking up `main.py`. Edit both files and restore the snapshot
in the original entry store. The guest sees the saved first page and
the new `main.py`. A first read of another page of `config.py` can see
the edited bytes. The size returned by the original lookup still applies.
If the host file has shrunk below an uncaptured range, that read fails.

**Replay uses only recorded observations.** Saving a snapshot never
fetches unread bytes. Branches from a live snapshot inherit observations
through the snapshot and record new ones independently. Restarting a node
drops guest writes and keeps the inputs already observed by that branch.

For a finished recording, `falsim fork` reruns the original schedule up
to the requested time. It rebuilds the fork’s input history from the
parent’s recorded answers to those requests. The new schedule and live
host access begin at the fork boundary. This replay costs time and can
copy captured bytes into the new recording. A live snapshot shares its
existing layers directly.

If the parent read `a.py` at 2 seconds and first read `b.py` at 8 seconds,
edit both files and fork at 5 seconds. The fork sees the recorded `a.py`
and the edited `b.py`. Replaying the original still returns both original
files. The same rule applies to missing names, partial directory listings
and byte ranges within a file.

Standalone snapshots and replayable exports carry captured ranges and
metadata. Only the original entry store has the host path bindings. An
imported recording can replay offline. If a new branch needs an uncaptured
name, listing or byte range, it needs the local binding and the host input.

## Other interfaces

In a JSON node spec, use the following `mounts` field. Relative sources are
resolved from the spec or Compose file's directory.

```json
{
  "mounts": [
    {"source": "./src", "target": "/app/src", "read_only": true},
    {"source": "./generated", "target": "/app/generated", "read_only": false}
  ]
}
```

With a Python `Cluster` named `cluster`, register the same node before
calling `await cluster.start()`.

```python
cluster.add_node(
    "app", ["python", "/app/src/main.py"], image="python:3.13-alpine", role="driver",
    mounts=[
        {"source": "./src", "target": "/app/src", "read_only": True},
        {"source": "./generated", "target": "/app/generated"},
    ],
)
```

The TypeScript SDK uses `readOnly` in node options.

```ts
cluster.addNode("app", ["python", "/app/src/main.py"], {
  image: "python:3.13-alpine",
  role: "driver",
  mounts: [
    { source: "./src", target: "/app/src", readOnly: true },
    { source: "./generated", target: "/app/generated" },
  ],
});
```

Local SDK calls resolve relative paths from the caller's working directory.
Studio offers the same fields under **VirtioFS source mounts**. Hotbed
rejects local mounts.

## Storage and limits

A cached setup can be reused after edits to unread files if directory
entries, permissions, mount bindings and sizes already seen by the guest
still match. Falsim checks the device, inode, size and modification and
change times of previously read files to detect edits.

The entry catalog keeps local host bindings and a pointer to each live
node's observed inputs. The device carries a second root for guest edits.
Each node in each fork writes private SQLite databases under
`falsim.sqlite.sources/`. Inputs and edits have separate lifetimes because
a restart keeps only the inputs. Inodes, directory entries, listing cookies
and extent mappings are indexed rows. Extents point to integer blob IDs
in the same layer or an ancestor. A split extent can reuse part of an older
piece without copying its bytes. Each blob holds up to 64 KiB and has a
separate checksum. Identical new writes can occupy separate rows.

Starting a filesystem branch inserts a pointer and copies no files or
metadata rows. On first use, the device attaches sealed parent databases
read-only. It checks the newest layer first. A deleted name or truncated
tail hides inherited data, including after a file grows again. A first
write to an inherited 64 KiB page copies just its extent mappings. Devices
reuse connections and prepared statements across requests.

Guest edits use a private transaction with a savepoint per request. Guest
`fsync` and `fsyncdir` acknowledge ordered writes without forcing a host
disk sync. Private SQLite writers use memory journals and disabled syncs.
Host failure can lose or damage these databases. A snapshot seals changed
layers and publishes them by hard link on the same filesystem. Recording
new input roots and creating branches still require short catalog writes.
With eight attached parents, sealing combines newer edits into a new
database. The boot layer and first snapshot stay shared. The cost of that
snapshot grows with the accumulated edits.
Existing snapshots retain their original files until garbage collection.

Reopening a local recording checks layer ancestry and mount entries.
It verifies each blob on access. Garbage collection, export and portable
restore check all referenced content and verify the directory graph with
a temporary SQLite index. VM restore and portable export have costs
separate from creating a filesystem branch. Standalone snapshots and
replayable exports copy selected layers into one SQLite database, without
local paths.
Replay reconstructs guest edits in temporary databases. Exploration reuses
the persistent warm-root cache for nodes with source mounts too, verifying
recorded input observations before restoring a cached root. Source files
use ordinary FUSE reads. Only the coverage device supports DAX.

Sources must be existing regular files or directories. Falsim preserves
symlinks inside directories for the guest to resolve by default. Internally,
`falsim-test` enables `follow_external_symlinks` on local directory mounts
(for trees such as Bazel runfiles) so symlinks whose targets escape the mount
root materialize as regular files or directories, falling back to raw symlinks
if a target is dangling or forms a directory cycle; host SDKs and Compose keep
the default raw-symlink behavior. It rejects a
symlink as the source itself. Falsim checks for unsupported special files,
non-UTF-8 names and paths deeper than 128 levels on demand. Inode numbers
use 62 bits so guest directory cookies fit in signed offsets. Deleted
inodes remain available to open handles and can still consume storage.
Guest targets must be absolute, have no symlink components and avoid
`/dev`, `/proc` and `/sys`.
Keep source targets, inline files and persistent disk mounts separate.
When a failing run exports a `repro.json`, Falsim freezes regular-file
mounts (`ro` and `rw`) under `$FALSIM_HOME/repro-inputs/<blake3>` (reported by
`falsim doctor`; `falsim gc` sweeps interrupted temporary files there, and
unused frozen copies can be removed manually when old reproducers are no
longer needed) and embeds self-contained input checks for directory mounts.

## Reusing startup before a fork

With a fork cache key and source mounts, Falsim tries the saved fork first.
If a guest read an input that changed, Falsim looks for an earlier snapshot
whose observations still match. It saves up to four checkpoints at driver
signals. If the driver sends ARP or IPv4 traffic to a peer before its
first signal, that transmission also creates a checkpoint. Place each
signal **before** the first read
of the next phase. A static import can read a file before the function
that uses it runs.

The [Umami driver](../examples/umami-playwright/entrypoint.ts) shows how to
use these boundaries. Run it with the normal fork cache enabled.

```sh
npx falsim run examples/umami-playwright/index.ts --cache
```

* Add a spec under `tests/specs/`. The driver resumes after login and
  discovers the new list before calling `sim.fork`. Every test still gets
  a private copy of the authenticated browser, app and database.
* Edit `tests/fixtures.ts`. The driver resumes after the service heartbeat,
  imports the changed setup and logs in again.
* Edit the app startup script. Falsim can reuse the browser through
  `browser-ready` while running the changed app from boot.

The first checkpoint also records each VM's scheduling and device inputs.
During partial reuse the scheduler runs normally. A cached VM supplies
its recorded outputs only while its time limits, idle advances and incoming
frames match. The switch handles every transmission.
A changed packet, including a broadcast, can cause another VM to run
from boot. The driver disables Chromium background discovery and waits
until Chromium is ready before polling the application.

Falsim checks the boot identity, session state, keyframes and trace before
reusing an intermediate checkpoint. It publishes the checkpoints and fork
together, so setup failures leave no saved checkpoints behind. When an
edit replaces a cache entry, `falsim gc` reclaims private checkpoints that
no cache entry, recording or saved snapshot still references.

If an input differs, Falsim discards the partial run and retries with
more VMs running from boot. The journal has a 16 MiB budget split across
the VMs. If it fills, whole
checkpoints remain usable. Sessions with scheduled faults or a nemesis
skip intermediate caching. The report sets `cache_hit` when the final
fork matches, including when all the leaves can reuse their results.

### Repeating a test

With a cache key, source mounts and normal keyframe recording, Falsim
can reuse a passing leaf without starting a VM. It checks the exact
fork state, the reply the guest received, the saved recording manifest
and the files the leaf observed. An edit to a file read by only one test
reruns that test. Adding a test changes the branch count visible to the
guest, so discovery and the branches run again from the login checkpoint.
Pruning the recording also removes the ability to reuse its result.

Reused leaves report zero execution time and keep their original recording
IDs. A branch override, a custom depth limit, a timeout or
`--verify-replay` requests fresh execution. Falsim also runs a leaf again
if it failed, forked recursively or inspected mounted files through a
separate inspection VM.

One host handle can keep a checkpointed worker for up to 15 idle seconds.
The next matching branch rewinds the VMs, switch, recorder and source
observations before releasing the fork barrier. The worker also keeps up
to four startup checkpoints. After an edit it can rewind directly to the
last checkpoint whose recorded inputs still match. The server can reuse the
worker across requests. A new CLI process can use saved results and
snapshots, but starts its own workers. Concurrent restores in one process
map private copies of an immutable RAM image for each distinct page layout.

## Benchmarks

### Check browser and service startup reuse

The [Playwright example](../crates/falsim-core/examples/independent/browser.mjs)
creates a user in a small [HTTP service](../crates/falsim-core/examples/independent/service.mjs)
and logs in once. It signals readiness before listing the test directory.
Each fork opens the protected page with the cookie from setup.

The [fork cache check](../crates/falsim-core/examples/bench_independent.rs)
uses fresh sessions and private source files. It adds a check, edits setup,
changes the service response and runs again without edits. It checks which
snapshots the new runs resumed from. Finally it moves the private sources
offline and compares every recorded keyframe during replay.
Set `FALSIM_KERNEL` and `FALSIM_INITRD` to guest artifacts with VirtioFS
support. The first command uses a shell client and needs no container image.

```sh
cargo test --locked -p falsim-core --test cluster_parallel -- independent_startup_reuse_and_offline_replay --nocapture
docker build -t falsim-bench-playwright:local examples/umami-playwright/browser
cargo run --locked -p falsim-core --example bench_independent -- --chrome
```

For wall-clock measurements, add `--release` before `--example` and
`--timing` after `--`. Omit `--chrome` for the shell client. Each CSV row
gives the operation, elapsed milliseconds from cache lookup through return,
runner milliseconds, the sum of branch milliseconds, the longest branch
and the sum of recorded session milliseconds. Branch time includes
any restore inside the branch and publishing the recording. The session
timer starts after worker creation or rewind and runs through the final
keyframe and store sync. The parallel row forces fresh recordings so it
exercises both workers. The three unchanged rows use the ordinary result
cache.

### Compare source mount costs

From the repository root, use a disk-backed temporary directory to include
the cost of SQLite commits. The request benchmark sends FUSE messages
directly to the production source handler. It checks the byte count captured
from a sparse 1 TiB file and measures directory pages, metadata, branch
creation and concurrent writes. The regular test suite also counts actual
SQLite connection attempts. Across 385 requests it expects exactly one
catalog connection, one input connection and one guest connection. A
second test overwrites and syncs a page 1,024 times and checks that the
final version survives a snapshot flush.

The sustained writer benchmark runs one, four and eight branches from
the same parent. Each branch commits 128 batches of sixteen distinct
4 KiB pages. Compare end-to-end flush latency and the elapsed time through
the last database close. Flushes include periodic consolidation.

```sh
mkdir -p target/bench-tmp
TMPDIR="$PWD/target/bench-tmp" cargo test --locked --release -p falsim-vmm --lib source_fs -- --include-ignored --nocapture --test-threads=1
```

The two guest benchmarks need Linux KVM, Docker, the guest kernel and
initrd. Set `FALSIM_KERNEL` and `FALSIM_INITRD` to absolute paths and use
a new output directory for each invocation. Each pair uses fresh recording
stores and the same seed. The next pair reverses the order. Reports, logs
and raw timings remain in the output directory. Image preparation happens
before timing begins.

```sh
cargo build --locked --release -p falsim
export FALSIM_BIN="$PWD/target/release/falsim"
docker pull postgres:18-alpine
python3 tools/bench-pgbench.py target/pgbench --pairs 2 --docker

pnpm run build:sdk
docker pull ghcr.io/umami-software/umami:postgresql-latest
docker build -t falsim-bench-playwright:local examples/umami-playwright/browser
python3 tools/bench-virtiofs.py target/playwright --pairs 2 --workers 2
```

- **pgbench** places the tables, indexes and write-ahead log on either
  the simulated ext4 data disk or a writable source mount. Each trial
  checks 1,000 transactions across four clients. Host time between guest
  markers includes client startup and excludes initialization and shutdown.
  Guest-reported TPS uses virtual time. The optional Docker reference runs
  the same workload in the container's writable layer. Its flush behavior
  differs from both the virtual disk and SQLite.
- **Umami Playwright** runs the example's three VMs and five test forks
  with headless Chromium. The control uses the former Compose inline-file
  behavior. The other arm uses the same files as read-only mounts. Timing
  covers the full cluster command, including boot, login, fork and recording.
  Both arms use prebuilt images and skip the optional setup cache.

### Measure contention between VM forks

Use the same PostgreSQL image and guest artifacts as above, with Node.js and
the built TypeScript SDK (`pnpm run build:sdk`). Run on Linux
with room for all the workers in memory. To compare two builds, save the
previous release binary as `target/pg-baseline` before rebuilding.

```sh
pnpm run build:sdk
export FALSIM_BIN="$PWD/target/release/falsim"
node tools/bench-pgbench-parallel.mjs target/pg-forks --baseline target/pg-baseline --workers 1 --workers 8 --workers 16 --pairs 3 --modes write
python3 tools/bench-pgbench-report.py target/pg-forks/samples.jsonl
```

Each build prepares its own PostgreSQL snapshot. Both arms restore
concurrent VMs from a single recording entry. The runner alternates order,
matches seeds across builds and checks transaction counts, distinct
histories across forks and identical history checksums for each matched
pair. Throughput includes restoring the guest fork and verifying its output.
End-to-end throughput also includes opening and closing the SDK sessions.
Both exclude template preparation. Swap counters are host-wide.

Use `--modes read write snapshot` to include read-only and snapshot controls.
Each VM runs 1,000 transactions across four clients. Snapshot mode runs
ten batches of 100 with a single-child guest fork after each. The runner
measures the whole trial, including ten pgbench launches and forks. Without `--baseline`, the runner
compares a shared recording entry with a separate copy per worker on one
build. The optional lock tracer targets the older shared WAL implementation.

### Profile the transaction phase

On a Linux machine with permission to sample the benchmark, record the
command with the same monotonic clock as the host markers. Select each
arm's process and time window from the samples. This excludes image
preparation, database initialization and teardown from the CPU profile.

```sh
perf record --clockid mono -F 997 -e cpu-clock -o target/pg.data -- python3 tools/bench-pgbench.py target/pg-profile --pairs 1
jq -r '[.pid, .start_monotonic, .end_monotonic] | @tsv' target/pg-profile/samples.jsonl |
while read -r pid begin end; do
    perf report -i target/pg.data --stdio --pid "$pid" --time "$begin,$end"
done
```

CPU sampling misses time spent asleep while waiting for another writer.
Use the sustained writer benchmark to measure that delay separately.
