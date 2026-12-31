# Cluster performance and stress tests

Use `tools/bench.py stress` to measure a simulator change. The
[driver](../tools/stress/driver.py) generates inputs, injects faults and checks
the results inside the cluster. The host times one `falsim run` per sample,
reads the driver's completion report and verifies the recording with
`falsim replay RUN --machine every`.

## Run locally

Use Linux with writable KVM, Python 3.11 or newer, GNU time, taskset and
erofs-utils. Start with the smoke suite. These commands build the guest on
x86-64 with Nix. You can also set the two paths to existing artifacts.

```sh
cargo build --locked --release -p falsim
nix build .#kernel -o target/stress-kernel
nix build .#initrd -o target/stress-initrd
export FALSIM_KERNEL="$PWD/target/stress-kernel/vmlinux"
export FALSIM_INITRD="$PWD/target/stress-initrd/initrd"
python3 tools/bench.py stress --falsim local=target/release/falsim
```

The first run needs access to the pinned Linux amd64 Python 3.13 Alpine
image. On ARM64 use the kernel's `Image` and pass `--image` with an ARM64
Python image digest. The guest uses Python's standard library including
SQLite and requires assertions enabled. Pulling the image happens before
timing. Samples share the image cache and each gets a fresh temporary
project, removed after replay. History defaults to `target/stress.json`.

## Iterate on callback performance

With the guest paths set above, use `quick` during development. It runs one
batch of 32 empty callbacks, one that dirties memory and one with an open
SQLite transaction. Each workload verifies its results and replays on every
machine. Add `--only empty` to focus on the cost of starting and rewinding
workers.

```sh
cargo build --locked --profile iterate -p falsim
python3 tools/bench.py stress --suite quick --falsim wip=target/iterate/falsim
```

The first build compiles dependencies. Subsequent builds reuse optimized
code and skip link-time optimization. Use the same profile for both sides
of a comparison. Confirm gains with paired release builds before publishing
numbers. The nightly suite checks long runs, recovery and memory growth.

## Other suites

Run the PR checks or select one workload at a time. A size override applies
to every workload selected. For idle it counts simulated seconds.

```sh
python3 tools/bench.py stress --falsim pr=target/release/falsim --suite pr --rounds 2
python3 tools/bench.py stress --falsim db=target/release/falsim \
  --only property --seed 42 --cases 101 --batch 8 --window-batches 3
python3 tools/bench.py stress --falsim scale=target/release/falsim \
  --only empty,dirty --cases 256 --batch 1,16,256 --cores 1,2,4
python3 tools/bench.py stress --falsim long=target/release/falsim --suite nightly --only property
```

## Workloads

| Name | Smoke | PR | Nightly | Unit and check |
| --- | ---: | ---: | ---: | --- |
| empty | 3 | 16 | 10,000 | Callbacks returning their submission index in order |
| dirty | 3 | 8 | 10,000 | Callbacks writing one byte per 4 KiB page across 4 MiB, checking parent isolation |
| nested | 2 | 4 | 1,000 | Outer callbacks returning an inner callback's result |
| transaction | 3 | 8 | 10,000 | Forks with an open SQLite transaction, committed only in each child |
| property | 3 | 16 | 100,000 | Independent balance transfers, faults and expected failures |
| http | 8 | 128 | 100,000 | Requests over a persistent inter-guest HTTP connection |
| recovery | 1 | 2 | 100 | Partition, failed TCP connection, heal, crash during a transaction, restart and read |
| scale | 2 | 4 | 128 | Cluster status checks after contacting every service |
| idle | 2 | 60 | 3,600 | Seconds asleep on the guest clock |
| record | 8 | 64 | 10,000 | HTTP requests with periodic keyframes enabled |

The [service](../tools/stress/database.py) holds two accounts in an in-memory
SQLite database. Restarting it discards the open transaction and initializes
the accounts again. This checks service recovery. Testing durable recovery
would require a disk-backed workload.

Property cases start from one warm database. Indices divisible by 97 run
recovery, including a partition. Other multiples of 13 run a partition and
heal. Every thousandth case starting at zero deliberately loses one unit.
The driver checks the exact exception and tries smaller inputs in fresh
forks until one fails and zero passes. Unexpected failures fail the sample.
The driver checks the parent balances and network after each batch.

Fork batches default to 2 siblings for smoke, 8 for PR, 32 for quick and
256 for nightly. The PR size exercises worker reuse on a four-CPU runner.
Use `--batch 32` to reproduce earlier nightly transaction, nested and
property measurements.
Nightly runs empty and dirty at **each** power of two from 1 through 256.
Use `--dirty-mib` to change the working set. Long runs put up to
`--window-batches` batches (default 64, capped at 1,024 cases) in a
disposable outer fork. This limits snapshot history in each child while
keeping the original cluster alive. Scale uses 1 and 4 nodes including
the driver, adding 16 and 64 nightly. Override with `--nodes 1,4,16`.

`--cores` takes successive prefixes of the allowed CPU list or an explicit
`--cpus` list in taskset syntax. The default uses up to four logical CPUs.
`--batch` controls the number of siblings submitted together. The worker
limit defaults to the smaller of that width and the CPU count. Use
`--workers` to vary it independently, up to 256. Allow memory for concurrent
cluster copies and their snapshots. A batch of 256 can run with four workers.
Each worker restores one disposable cluster for the batch.
If there are more siblings than workers, it checkpoints the cluster before
sending the first index and rewinds to that point for each later sibling.
The worker drops the cluster at the end of the batch.

## Compare builds

Use a quiet machine, the same kernel and initrd, and two executables that
support the workloads. This example assumes you saved the earlier binary
as `target/baseline`. Measure both in one invocation to interleave them in
seeded random order. Warmups also run the checks and replay.

```sh
python3 tools/bench.py stress --only transaction --cases 64 --batch 8 \
  --warmups 1 --rounds 5 --history target/pair.json \
  --falsim before=target/baseline --falsim after=target/release/falsim
python3 tools/bench.py compare --history target/pair.json before after
```

Each label replaces its previous record. Keep distinct labels and use
`bench.py merge --history target/all.json target/pair.json target/other.json`
to collect records. Merge rejects conflicting stress records under one
label. Nightly labels include the workload group or a scaling suffix.
Keep stress history separate from the site benchmarks.
The runner records executable and guest input hashes, CPU affinity, seed,
machine, clock and profiling settings. It checks traces and result digests
across rounds and core counts. Comparison requires matching inputs and
traces for the shared configurations, complete samples and the same host.
Where CPU frequency is available, a change above 5% blocks comparison.
`--new-clock` lets you record a new frequency.

Compare reports medians. It labels a change better or worse only with at
least three samples per side, a change of at least 3% and non-overlapping
ranges. Repeat noisy results on an idle host. A single CI run checks
correctness and supplies measurements for investigation.

## Read a profile

```sh
python3 tools/bench.py stress --falsim profile=target/release/falsim \
  --only property --cases 256 --batch 8 --profile target/profiles
```

Each profile JSON contains raw callback times and a host timeline of
proportional set size (PSS), CPU ticks, threads and page faults. Add
`--perf` on a host that permits Linux perf sampling, then open the resulting
`.data` file with `perf report -i FILE`. Profiling adds overhead.

* `tests_per_s` counts completed cases divided by host wall seconds,
  including startup, checks, shrinking and recording. Shrinks are counted
  separately. `cpu_ms_per_test` uses user plus system CPU time.
* `simulated_per_s` uses elapsed parent virtual seconds. The parent clock
  stops while children execute. Replay has its own `replay_s` and consumes
  the recorded callback responses. Repeated live runs exercise the children.
* Host `child_p50_ms`, `child_p95_ms` and `child_p99_ms` measure worker
  time from restore or rewind through the callback result, excluding queueing.
  `batch_` includes the snapshot, all siblings and worker teardown.
  Child durations can overlap. `group_` and
  `nested_` separate outer windows and inner forks. HTTP
  `request_virtual_` percentiles use guest time.
* `rss_mb` is GNU time's peak RSS in MiB. PSS apportions shared pages and
  is sampled every 250 ms, or 50 ms with profiling. `pss_growth_mib`
  subtracts the first quarter's median from the last quarter's median.
  Check the timeline for startup costs and sustained growth before
  diagnosing a leak. `--max-growth-mib` rejects excessive growth and
  requires at least 20 readings per sample.
* `recording_bytes` sums logical file sizes in the project’s `.falsim`
  directory before replay. Only `record` enables periodic keyframes.

## Continuous runs

The SDK VM job runs two PR rounds and uploads `stress-pr`. The
[nightly workflow](../.github/workflows/stress.yml) runs at 03:24 UTC
or by manual dispatch. It builds a release binary, splits the workloads
across five runners and saves each group's history for 60 days. The
transaction job also measures empty and dirty callbacks on one CPU and
all available CPUs. Use a paired run on the same host for a verdict.
The default wall timeout per run and replay is 600 seconds, or 18,000
seconds nightly. Set `--timeout` to override it. CI limits each run and
replay in multi-workload jobs to one hour and reserves time for artifact upload.
