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

Run `falsim cluster run compose.yaml`. After editing `main.py`, repeat that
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
- Reading a directory records its immediate names and types in sorted
  pages. Each new page scans immediate names to select the next sorted
  range with a bounded buffer. Falsim skips `.falsim` and does not descend
  into child directories. Removing a previously listed name on the host
  or changing its type can make the first lookup of that name fail.
- Reading a file saves only the byte ranges requested through VirtioFS.
  Linux can request a page for a smaller application read. Falsim reads
  only the gaps left by earlier reads and guest writes.
- A write stores the bytes supplied by the guest. Truncating a file
  discards its tail without reading it.

For example, take a snapshot after reading the first page of `config.py`
and before looking up `main.py`. Edit both files and restore the snapshot
in the original entry store. The guest sees the saved first page and
the new `main.py`. A first read of another page of `config.py` can see
the edited bytes. The size returned by the original lookup still applies.
If the host file has shrunk below an uncaptured range, that read fails.

**Replay uses only recorded observations.** Saving a snapshot never
fetches unread bytes. Branches from a live snapshot inherit observations
through the snapshot and record new ones independently. The separate `cluster fork` command
reruns a finished recording with the parent's full recorded input set,
including observations made after the requested time. Restarting a node
drops guest writes and keeps the inputs already observed by that branch.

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

Each branch keeps two root hashes in the entry's `falsim.sqlite`. One
tracks the original inputs the guest observed. The other tracks its
writable tree. New data goes into objects of up to 64 KiB without padding
short requests. Overwrites can reuse slices of an older object. A standalone
snapshot contains the objects needed by that snapshot in its own database.

Starting a filesystem branch adds a SQLite row that points at the saved
input root. The device carries the writable root. Neither step copies the
files. VM state capture, validation and standalone export have separate
costs. Exploration uses private in-memory checkpoints and skips the
persistent warm-root cache when nodes have source mounts.

The device reuses a SQLite connection and its prepared statements. It
caches up to 512 verified immutable objects or 2 MiB. It also keeps one
decoded bucket of up to 64 inodes when its encoded size fits in 2 MiB.
The cache key is the bucket hash from the active root. Rewinding to an
older version automatically selects the old metadata. Guest writes are
visible immediately in that branch. A separate buffer holds up to 512
objects or 2 MiB of private writes. When it fills, the device discards
superseded versions and commits a batch if space is still tight. Snapshots
and newly captured host inputs also commit pending writes.

Guest `fsync` and `fsyncdir` acknowledge ordered private writes without
forcing a host disk sync. Live devices use SQLite WAL with
`synchronous=NORMAL`. A host power loss can lose recent commits. Devices
verify batches in parallel, then take turns publishing through a file
lock next to the entry database. This keeps competing processes from
sleeping through SQLite retry intervals. Readers and buffered edits do
not take the lock. WAL checkpoints on the device connection start at
8,192 pages (normally 32 MiB). They can still delay queued writers.
Replay opens the recording read-only and reconstructs
guest writes in a private temporary database. Source files use ordinary
FUSE reads. Only the coverage device supports DAX.

Sources must be existing regular files or directories. Falsim preserves
symlinks inside directories for the guest to resolve. It rejects a symlink
as the source itself. Falsim checks for unsupported special files,
non-UTF-8 names and paths deeper than 128 levels on demand. Each node has
a limit of about one million inodes, including files created and then
deleted. Guest targets must be
absolute, have no symlink components and avoid `/dev`, `/proc` and `/sys`.
Keep source targets, inline files and persistent disk mounts separate.

## Benchmarks

From the repository root, use a disk-backed temporary directory to include
the cost of SQLite commits. The request benchmark sends FUSE messages
directly to the production source handler. It checks the byte count captured
from a sparse 1 TiB file and measures directory pages, metadata, branch
creation and concurrent writes. The regular test suite also counts actual
SQLite connection attempts. It fails if 385 requests on one device open
more than one connection. A second test overwrites and syncs a page 1,024
times and checks that the final version survives a snapshot flush.

The sustained writer benchmark runs one, four and eight branches against
the same database. Each branch commits 128 batches of sixteen distinct
4 KiB pages. Compare end-to-end flush latency and the elapsed time through
the last database close. The `begin` measurements cover SQLite's
`BEGIN IMMEDIATE` alone, a subset of a flush.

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

Use the same PostgreSQL image and guest artifacts as above, with Python
3.11 or newer and the Python SDK dependencies installed. Run on Linux
with room for all the workers in memory. To trace lock waits, use a
private copy of an unstripped release build with SQLite symbols. In a
separate terminal, start the optional tracer and wait for `ready` in
the trace file. Stop it with Ctrl-C after the run.

```sh
CARGO_PROFILE_RELEASE_LTO=false cargo build --locked --release -p falsim
cp target/release/falsim target/pg-falsim
sudo bpftrace -q -B line tools/bench-pgbench-locks.bt "$PWD/target/pg-falsim" > target/pg.trace
```

In the benchmark terminal, use the same binary. For an untraced run
keep the original `FALSIM_BIN` and omit `--trace target/pg.trace`.

```sh
export FALSIM_BIN="$PWD/target/pg-falsim"
PYTHONPATH=sdk/python python3 tools/bench-pgbench-parallel.py target/pg-forks --pairs 2
python3 tools/bench-pgbench-report.py target/pg-forks/samples.jsonl --trace target/pg.trace
```

Each worker restores a private PostgreSQL VM from the same initialized
snapshot. One arm shares a recording database across workers. The other
copies it per worker before timing. The runner checks the SQLite files,
branch counts and initial roots, then validates transaction counts in
every VM. Use `--workers 1 2 4` to limit memory use.

Each mode starts from the same guest state. The read and write modes
run 1,000 transactions per VM. Snapshot mode runs ten batches of 100,
each followed by a live snapshot. Its throughput includes ten pgbench
launches and barrier round trips. Compare arms within a mode. The report
uses median aggregate TPS and pools individual latency samples across
trials. Efficiency compares each arm to its own one-worker rate.

Flush timing starts at the source writer lock request and ends at release.
It excludes preparation before the lock and includes any SQLite checkpoint
inside the transaction path. Lock waits and SQLite busy callbacks are
reported as percentages of summed worker time and can overlap. The
checkpoint overlap column gives the fraction of shared lock wait time
that coincided with a checkpoint inside a writer's critical section.
Swap counts are host-wide pages during the timed windows.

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
