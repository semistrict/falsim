# The Falsim SDK

`falsim check` runs a job under many schedules and seeds and looks for one
that goes wrong. On its own it can only see how a run ended and what its
processes did. The SDK lets the program say what "wrong" means from the
inside: a balance that must add up, a cache that must never return a
stale value, which test is running.

Each call writes one line to `/dev/falsim`. The trace keeps the line with
the process, thread and step that wrote it, and `falsim check` judges
every run by them. Outside Falsim there is no `/dev/falsim` and every call
does nothing, so the calls can stay in production code.

## The calls

`always(condition, id)` says the condition holds every time the program
gets here. A run where it is false once violates the `sdk` property, at
the step it was false. Use it for invariants: the ledger balances, the
queue never holds more than its capacity.

`sometimes(condition, id)` says some run should make the condition true
here. It never fails a run. After the search, check counts the runs that made
each one true and lists each one no run made true. Use it to check the search itself, on a state that is legal but
risky: two tellers mid-deposit at once, a read racing a cache's
invalidation. `always` says the program handled that state, and
`sometimes` says the search reached it. If no run did, "no failure found"
says nothing about that case, and you need more schedules or a different
test. Mark the risky state rather than the bug: a condition true only when
the bug happens is never true once the bug is fixed.

`unreachable(id)` says no run should get here. A run that does violates
the `sdk` property at that step. Use it for branches that mean a bug: a
retry after shutdown, a fallback that should never trigger.

`test_begin(name)` and `test_end(name, result)` mark a test's boundaries
and result. A test that passed in schedule 0 and fails, or never
finishes, in another run violates the `sdk` property. The pytest plugin, the Rust
test attribute and the JUnit 5 extension make these calls for you.

`point()` is a schedule point. Falsim switches threads only where the
guest makes an exit, such as a system call it reports, so two threads that
race in pure computation, an atomic load and the store computed from it,
never interleave there. A point is an exit in the middle: `falsim check`
can switch to another thread at it, or hold this one up, as at any other
step. It writes nothing to the run's trace and fails no run, so put one at
each place a switch matters and judge the runs with `always` or the job's
own result. It is a write of nothing to `/dev/falsim`, which C, C++, Rust,
Go and Python make; Java's streams and the shell skip a write of nothing,
so their libraries have no `point`.

An id has no spaces. A message, where a call takes one, is shown when the
call fails. Each library writes a pass or a hit once, and a failure or a
miss once, per id and process, since every write costs the VM an exit.

`falsim check` judges the `sdk` property by itself when the job writes any
of these lines.

## Probes and BUGGIFY

Cluster nodes have a coverage region, `/dev/falsim-cov`: RAM every process
of the node maps shared, which the monitor reads straight from guest memory.
A probe or a BUGGIFY call is a few stores into it and makes no exit at all,
so unlike the calls above it moves no step and can go in a hot loop.

`probe(name)` (FoundationDB's `CODE_PROBE`) counts a hit of the probe named
`name` in its own 64-bit count in the region's site table. `falsim
explore` reads the counts to tell a run that reached something new from one
that did not, tracks directed orderings of nearby probes across nodes and
within a node, and automatically schedules targeted branches to explore
alternate orderings (including dynamically arming synchronous `point()` exits
at selected probes on targeted branches while keeping ordinary runs zero-exit;
see `docs/internals/probe-ordering.md` and `docs/design.md`).

`buggify(name)` is true only where the exploring host turned BUGGIFY on.
Then each site is active in a branch or not, a draw of the branch's seed and
the site's name, and an active site fires on a quarter of its calls, or on
`p` of them for `buggify(name, p)`. The host can force a site on or off.

| Language | Probe                       | BUGGIFY                                                 |
| -------- | --------------------------- | ------------------------------------------------------- |
| C, C++   | `FALSIM_PROBE("id")`        | `FALSIM_BUGGIFY("id")`, `FALSIM_BUGGIFY_WITH_PROB("id", p)` |
| Rust     | `falsim_sdk::probe!("id")`  | `falsim_sdk::buggify!("id")`, `buggify!("id", p)`       |
| Go       | `falsim.Probe("id")`        | `falsim.Buggify("id")`, `falsim.BuggifyWithProb("id", p)` |
| Python   | `falsim.guest.probe("id")`  | `falsim.guest.buggify("id", p=None)`                    |
| TypeScript | `probe("id")` (`falsim/guest`) | `buggify("id")`, `buggify("id", p)` (`falsim/guest`) |

C and Rust also keep each site's kind and name in the binary's
`falsim_sites` section, so a host can list a program's sites, the ones no
run reached included, from the binary alone. Outside Falsim there is no
`/dev/falsim-cov`: a probe does nothing and BUGGIFY is false.

### Kernel eBPF kfuncs (`sdk/c/falsim-bpf.h`)

The guest kernel ships with `CONFIG_BPF_JIT=y`, `CONFIG_DEBUG_INFO_BTF=y`
(`/sys/kernel/btf/vmlinux`), `CONFIG_BPF_EVENTS=y`, `CONFIG_KPROBES=y`,
`CONFIG_UPROBES=y`, and `CONFIG_FUNCTION_TRACER=y` (dynamic ftrace trampolines
for `fentry`/`fexit`), plus a lockless kernel-side `/dev/falsim-cov` kfunc
bridge callable from tracing, kprobe, uprobe, tracepoint, and raw tracepoint
eBPF programs.

Include [`c/falsim-bpf.h`](c/falsim-bpf.h) in your `.bpf.c` program to declare
the `__ksym` kfuncs:

- `bpf_falsim_probe(name)` / `bpf_falsim_probe_buf(buf, len)`: record a named
  probe hit in `/dev/falsim-cov` with zero VM exits, feeding directly into
  guided exploration and `trigger_probes`. Names longer than
  `FALSIM_BPF_NAME_MAX` (256 bytes) return `-ENAMETOOLONG` rather than
  truncating.
- `bpf_falsim_probe_max(name, val)` / `bpf_falsim_probe_max_buf(buf, len, val)`:
  record a continuous maximum `u64` progress value with zero VM exits.
- `bpf_falsim_state_set(slot, val)` / `bpf_falsim_state_clear(slot)`: update
  a semantic state slot (`0..31`) in `/dev/falsim-cov` with zero VM exits.
  Each active `(node, slot, val)` emits a per-node semantic state feature, and
  matching slot indices active across distinct nodes emit cross-node pair
  features (use disjoint slot ranges per node between kernel eBPF and userspace
  `StateScope`, and reuse the same kernel slot index across nodes for
  cross-node kernel state pairs).
- `bpf_falsim_fail(id, msg)` / `bpf_falsim_fail_buf(id, buf, len)`: emit a
  synchronous `always fail <id> <msg>` mark on a dedicated mark buffer so
  exploration and `falsim check` fail the branch immediately on kernel-detected
  invariant violations (IDs over 64 bytes keep a 47-byte prefix plus a 16-hex
  FNV-1a hash suffix; detail messages cap at 160 bytes).
- `bpf_falsim_point()`: take a synchronous zero-trace-record schedule point
  exit (matching userspace `falsim_point()`) for mid-syscall preemption or
  fault injection at rare kernel-internal windows.

All `/dev/falsim-cov` kfuncs use lockless hardware atomics matching the C,
Rust, Go, and `libvoidstar` userspace SDKs. Overlapping pure-Python
`falsim.guest` (`sdk/python/falsim/cov.py`) probe/event writers and BPF
probe/event kfuncs are unsupported even for disjoint names because Python uses
non-atomic read-modify-write on shared `NAMES_USED`/`EVENTS_USED` counters that
a kernel hook on a fault or allocation can interrupt; disjoint semantic state
slots remain safe alongside Python.

For most workloads, you do not need C eBPF source, `clang`, `libbpf`, or a
guest loader: declare hooks directly with the typed `falsim/ebpf` DSL
(`defineEbpf`, `fentry`, `fexit`, `rawTp`, `counter`, `eq`, `gt`, `and`) on
`defineWorkload`, `Cluster`, `ClusterSpecFile`, or Compose `x-falsim.ebpf`.
Falsim compiles the probes in pure Rust on the host and attaches them inside
`falsim-init` before the guest process starts, so every exploration snapshot
rewind restores the active JIT-compiled trampolines with zero reload cost and
stays bit-for-bit deterministic under `CompareMachine::Every` replay. Raw
precompiled `.bpf.o` objects remain supported as an escape hatch via
`ebpf.object(...)` / `ebpf.objectFile(...)` (or manual loading against
`sdk/c/falsim-bpf.h`).

For a complete runnable example that declares `fentry` and `fexit` hooks inline
with `defineWorkload` to detect an `O_DIRECT` page-cache violation under
`falsim explore`, see
[`examples/ebpf-direct-io`](../examples/ebpf-direct-io/README.md).

### Edge coverage

A program built with clang's or rustc's inline 8-bit sanitizer counters
counts every edge it takes in the region, with no change to its source:
link [`c/falsim-cov.c`](c/falsim-cov.c) (or enable `falsim-sdk`'s `sancov`
feature), which at start-up claims the binary's counter section a run of
the region's counter space and maps it over the section. The section needs
pages of its own, which [`c/falsim-cov.ld`](c/falsim-cov.ld) gives it:

```sh
clang -fsanitize-coverage=inline-8bit-counters,pc-table -fno-sanitize-link-runtime \
      -Wl,-T,sdk/c/falsim-cov.ld prog.c sdk/c/falsim-cov.c
```

Without the linker script only the section's whole pages are mapped, and
`falsim explore` warns how many counters it could not see. Each edge
has a counter of its own: edge `i` of a module counts at index `i` of the
module's run, and the binary's pc-table names it. The counter space holds
about four million edges.

For Go services (both `CGO_ENABLED=0` and `CGO_ENABLED=1`), build with
`go build -cover -covermode=atomic -coverpkg=./...` (so every package in
the module is instrumented alongside `main`) and add a single blank import
to `main`:

```go
import _ "github.com/semistrict/falsim/sdk/go/autocov"
```

`autocov` calls `falsim.StartCoverage(25 * time.Millisecond)` at startup,
reading Go's live basic-block counters via `runtime/coverage.WriteCounters`
and writing them straight into `/dev/falsim-cov` with no VM exits. Outside
Falsim or without `-cover -covermode=atomic`, it is a no-op.

### Universal Antithesis SDK runtime (`libvoidstar.so` & JSONL)

Falsim runs unmodified binaries instrumented with **any** official Antithesis
SDK (Rust, C, C++, Go, Python, Java, JS/TS, .NET) or the Antithesis JSONL
Fallback API:

- **Automatic `/usr/lib/libvoidstar.so` shim**: Every Falsim exposes a
  zero-dependency ELF shared library built from [`c/libvoidstar.c`](c/libvoidstar.c)
  at `/usr/lib/libvoidstar.so` (unless the guest image ships its own). It
  implements the Antithesis `libvoidstar` C ABI (`fuzz_json_data`,
  `fuzz_flush`, `fuzz_get_random`, `fuzz_getchar`, `init_coverage_module`, `notify_coverage`,
  `instrumentation_request_abi_version`, `coverage_lease_generation_addr`,
  `notify_coverage_v2`, and `__sanitizer_cov_trace_pc_guard*`), routing
  assertions and lifecycle events directly into `/dev/falsim`, randomness into
  Linux's deterministic `getrandom()`, and edge coverage directly into
  `/dev/falsim-cov` with zero VM exits. v2 coverage leases cache repeated hot
  edge hits in guest memory while preserving Falsim's hit-count buckets and
  revoking immediately when the monitor bumps `HDR_LEASE_GENERATION` on branch
  reset or post-fork counter clearing. Pass `--edge-pause-ppm <0..1000000>`
  (or `edge_pause_ppm=...` in Python, or `FALSIM_EDGE_PAUSE_PPM` in guest env)
  to inject deterministic, seed-keyed `sched_yield` pauses at sampled coverage
  edges (`ExploreReport.edge_pauses`), and `--edge-pause-mode adaptive` (or
  `edge_pause_mode="adaptive"`) to decay pause probability on hot loops while
  letting guided exploration mutate `SetEdgePause` across child forks. Because
  it uses direct Linux syscalls
  and links with `-nostdlib`, the same `.so` loads inside glibc, musl,
  distroless, and NixOS containers. Set `FALSIM_NO_LIBVOIDSTAR=1` (or point
  `ANTITHESIS_SDK_LOCAL_OUTPUT` at a file path other than `/dev/falsim`) to
  skip injecting `/usr/lib/libvoidstar.so`.
- **Native JSONL parsing in `/dev/falsim`**: Falsim decodes Antithesis JSONL
  marks directly:
  - `antithesis_assert` (`hit: true`) maps `always`, `sometimes`, `reachable`,
    and `unreachable` assertions into Falsim's judge and failure reports.
    Startup catalog declarations (`hit: false`) and evaluations aggregate across
    every explored branch into `ExploreReport.properties` and
    `unmet_properties` (pass `--strict-properties` or
    `strict_properties=True` to set `ExploreReport.properties_failed = true`,
    `ExploreReport.verdict = "failed"`, and a non-zero CLI exit code when a
    `Sometimes` / `Reachable` property was never true or a `must_hit` `Always`
    property was never reached). Pass `--report-html <path>` (or
    `report_html=...` in Python) to write a self-contained offline HTML
    campaign property scorecard, and `--minimize-max-trials <N>` /
    `--minimize-budget <secs>` (or `minimize_max_trials` / `minimize_budget_ms`)
    to bound inline `--minimize` after `--time-budget`.
  - `antithesis_guidance` (`numeric` and `boolean`, `hit: true`) feeds directly
    into `falsim explore`'s guided hill-climbing frontier so rich
    assertions (`always_less_than`, `always_greater_than`, `sometimes_all`,
    `always_some`, etc.) steer schedules and faults toward extreme values,
    reported in `ExploreReport.guidance`.
  - `antithesis_setup` (`status: "complete"`) emits the `setup_complete` signal
    for `falsim explore --warm-until-signal setup_complete`. Custom single-key `send_event` payloads emit named signals too.
- **Static `CGO_ENABLED=0` Go binaries, ARM64 Go binaries & Fallback JSONL API**:
  Set `ANTITHESIS_SDK_LOCAL_OUTPUT=/dev/falsim` in the node's `env` so binaries
  that cannot `dlopen` `/usr/lib/libvoidstar.so` (including upstream
  `antithesis-sdk-go`, whose `VoidstarHandler` build tag is `linux && amd64`)
  write JSONL straight to `/dev/falsim`. All other SDKs (Rust, C, C++, Python,
  Java, JS/TS, .NET) load `/usr/lib/libvoidstar.so` natively on both `x86_64`
  and `aarch64` Linux guests (including Apple Silicon HVF).
- **Standalone build**: Run `nix build .#libvoidstar` (or compile
  [`c/libvoidstar.c`](c/libvoidstar.c) directly with `cc -shared -fPIC -O2`,
  adding `-mno-outline-atomics` when using `-nostdlib` on `aarch64`) if you
  need the shared object outside a Falsim guest.

For Go repositories that prefer compile-time substitution without CGO or
`libvoidstar.so`, Falsim also provides a zero-dependency drop-in module at
[`go/antithesis-sdk-go`](go/antithesis-sdk-go):

```go
replace github.com/antithesishq/antithesis-sdk-go => /path/to/falsim/sdk/go/antithesis-sdk-go
```

## Exploration replay results

Use `--record-failure` in the CLI, `record_failure=True` in Python or
`recordFailure: true` in TypeScript to record the first failure group.
To record more groups, set `--record-max-groups`, `record_max_groups` or
`recordMaxGroups`. Zero selects all groups up to the limit of 16.
Falsim uses the minimized first failure when available. It replays each
recorded representative once from boot, including on Hotbed. Passing branches
and duplicates within a shard add no verification work. The `record_ms`
timing includes verification.

Check `failure_groups[i].verification.status` separately from the workload
`verdict`. The original failure reasons, exit status and any published
`recorded_run_id` survive a replay mismatch or error.

| Status | Meaning |
| --- | --- |
| `verified` | Every node trace, network and fault event, and recorded machine keyframe matched. `keyframes_compared` is positive. |
| `diverged` | Inspect `node_diffs`, `net_diff` and `machine_diff` for the first differences. A mismatch alone cannot identify the cause. |
| `did_not_reproduce` | Recreating the lineage for recording failed to reproduce the explored failure. Falsim published no recording for this attempt. |
| `error` | Recording or replay could not finish. See `message`. |
| `unverified` | Recording was disabled, the group exceeded the limit, or replay compared no machine keyframes. See `reason`. Treat a missing verification in an older report as unverified. |

When shards report the same signature, the merged group keeps the first
available recording and its verification together. Inspect
`additional_verifications` for other attempts and their recording IDs.
Merging reports never runs a VM.

## OCI images, Dockerfiles, and Docker Compose

Both single-node commands (`falsim run` / `falsim check`) and cluster nodes can
boot stock Linux OCI/Docker images directly with no Docker daemon required, use
locally built Docker images by name, or build Dockerfiles/Containerfiles via
`docker build --platform linux/<guest_arch>`. Set `"image"` or `"build"` (and
optional `"entrypoint"`) on any node in a JSON cluster spec, pass `image=` or
`build=` to `Cluster.add_node(...)` in Python, or point `falsim run`
and `falsim explore` straight at a `docker-compose.yml` /
`compose.yaml` file (including `services.<name>.build` shorthand strings and
`{ context, dockerfile, target, args }` objects):

```sh
falsim run --image mylib
falsim run --dockerfile Containerfile
falsim check --dockerfile Containerfile
falsim pull docker-compose.yml
falsim run docker-compose.yml
falsim explore docker-compose.yml --nemesis --warm-until-signal setup_complete
falsim from-compose docker-compose.yml -o cluster.json
```

Supported image and build sources:

- Local Docker daemon images by plain name (`mylib`, `my-app:dev`) when a
  matching `linux/<guest_arch>` image exists locally in Docker, or explicitly
  via `docker-daemon:my-app:dev` (set `FALSIM_DOCKER=podman` to use Podman).
- Registry references (`alpine:3.21`, `valkey/valkey:9.2`,
  `ghcr.io/org/app@sha256:...`, `localhost:5000/svc:dev`), pulled over HTTPS via
  OCI Distribution v2 with automatic `linux/amd64` / `linux/arm64` platform
  selection, SHA-256 verification, and `~/.docker/config.json` or
  `FALSIM_OCI_USERNAME` / `FALSIM_OCI_PASSWORD` (scoped to
  `FALSIM_OCI_REGISTRY`, defaulting to Docker Hub) auth. Set
  `FALSIM_OCI_OFFLINE=1` to fail closed on cache misses.
- Dockerfile/Containerfile builds (`--dockerfile`, `--context`, `--target`,
  `--build-arg` on `falsim run`/`check`, Compose `services.<name>.build`, JSON
  cluster node `"build"`, and Python `Cluster.add_node(..., build=...)`), built
  with `docker build --platform linux/<guest_arch>` and cached by image ID.
- Local OCI or `docker save` tarballs (`oci-archive:./img.tar`,
  `docker-archive:./saved.tar`) and unpacked OCI image layouts
  (`oci-dir:./layout`).

Falsim stores each OCI layer in its original compression and each EROFS
root as a whole file under `$FALSIM_HOME/blobs/sha256/<digest>`.
`$FALSIM_HOME/falsim.sqlite` maps tags and platform manifests to those
files. `falsim gc` can remove registry layers after 30 days without use.
It keeps locally imported layers and materialized roots because recordings
in other projects can still need them for replay.

Guests inherit OCI `Entrypoint`, `Cmd`, `Env`, `WorkingDir`, and `/etc/passwd`
`User` defaults plus Falsim's writable OverlayFS and auto-injected
`/usr/lib/libvoidstar.so`. In Compose files, named volumes map to
crash-consistent persistent ext4 disks, relative UTF-8 file bind mounts map to
node `files`, and `x-falsim` / `falsim.*` labels configure roles, disk sizes,
faults, and nemesis settings.

## Inside a VM on a node

A VM that runs on a cluster node with `nested_kvm`, in Firecracker, QEMU or
any other VMM, can use every library here too: its probes and BUGGIFY sites
are the node's, and so are its assertions and test marks. Neither the VMM nor
the VM's kernel needs a change.

The node has a small ext4 image at `/dev/falsim-sdk`. Give it to the VM as a
virtio-pmem device, as this part of a Firecracker configuration does:

```json
"pmem": [{ "id": "falsim", "path_on_host": "/dev/falsim-sdk" }]
```

In the VM, mount it with DAX at `/falsim`:

```sh
mkdir -p /falsim
mount -t ext4 -o dax /dev/pmem0 /falsim
```

The libraries find the region at `/falsim/cov` and write to `/falsim/mark`
where a VM has no `/dev/falsim-cov` and no `/dev/falsim`.

The VM's kernel needs `CONFIG_VIRTIO_PMEM`, `CONFIG_FS_DAX` and
`CONFIG_EXT4_FS`, which the kernels Firecracker publishes have. `-o dax` makes
the mount fail on a kernel without DAX, where the VM would write to its own
page cache and nothing would reach the node.

Each write to `/falsim/mark` must append, as the libraries' writes do (`>>` in a
shell), and is a mark for each line. It has reached the node when it returns,
so a crash of the VM right after it loses nothing. What the VM prints is the
VMM's to pass on: the image has no `/dev/falsim-stdout`. An empty write is no
schedule point there either, since every exit of the VM is one.

Each time a VMM opens `/dev/falsim-sdk` it gets a new image, so VMs do not
share one and a restarted VM starts with an empty one. A VM restored from a
snapshot goes on with a new image where it left the old one. An image has
room for 506 MiB of marks, and then a write fails with `ENOSPC`. The node takes
the memory of a mark back once it has read it, so a long log costs it nothing.
The VM's kernel needs 8 MiB of the VM's memory to map the image.

## The region's layout

A library for another language maps the first 64 KiB of `/dev/falsim-cov`
shared and follows the layout in `crates/falsim-vmm/src/coverage.rs`: a
header (magic `FCOV`, version 2, BUGGIFY's settings), a table of 64
instrumented modules, a table of 1024 sites of 32 bytes keyed by the name's
64-bit FNV-1a hash, and a name heap; the counter space the modules' edges
count in follows, to the region's end at 4 MiB. A BUGGIFY draw is splitmix64
of the seed, the hash and the call number.

## Getting a library

Each library is one or two files with no dependencies, under the MIT
license. Install it from this repository, or copy the file into your own.

| Language | Get it                                                                           | Use it                                                             |
| -------- | -------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| C, C++   | copy [`c/falsim.h`](c/falsim.h)                                                  | `FALSIM_ALWAYS(cond, "id", "fmt", ...)`                            |
| Rust     | `falsim-sdk = { git = "https://github.com/semistrict/falsim" }`                  | `falsim_sdk::always!(cond, "id", "fmt", ...)`                      |
| Go       | `go get github.com/semistrict/falsim/sdk/go`                                     | `falsim.Always(cond, "id", "fmt", ...)`, `falsim.Track(t)`         |
| Python   | `pip install "git+https://github.com/semistrict/falsim#subdirectory=sdk/python"` | `falsim_sdk.always(cond, "id")`; the pytest plugin loads by itself |
| TypeScript | `npm install falsim` (in-guest: `falsim/guest`, host: `falsim`)                | `always(cond, "id")`, `probe("id")`, `defineWorkload(...)`         |
| Java     | copy [`java/dev/falsim/sdk`](java/dev/falsim/sdk)                            | `Falsim.always(cond, "id")`, `@ExtendWith(FalsimExtension.class)`  |
| Shell    | copy [`sh/falsim.sh`](sh/falsim.sh)                                              | `falsim_always id "message" test "$x" -eq 3`                       |

## The lines

A library for another language writes these, each in a single `write`,
and makes a schedule point with a `write` of zero bytes:

```text
falsim-sdk 1 always pass <id>
falsim-sdk 1 always fail <id> <message>
falsim-sdk 1 sometimes hit <id>
falsim-sdk 1 sometimes miss <id>
falsim-sdk 1 unreachable <id> <message>
falsim-sdk 1 test-begin <name>
falsim-sdk 1 test-end pass|fail|skip <name>
```

A message and a test's name are the rest of the line. The device keeps a
write of up to 4096 bytes as one line.

## Rust tests with Cargo and nextest

Add the test runner to the crate that owns your tests.

```toml
[dev-dependencies]
falsim-test = "0.9"
tokio = { version = "1", features = ["macros", "rt", "time"] }
```

The runner re-exports `falsim-sdk` as `falsim_test::sdk` and includes the
attributes and inline eBPF SDK. Only inline eBPF tests need the BPF build
toolchain. The Falsim executable and guest images are installed separately.

Put a test like this in `tests/bank.rs`. Both runners discover it as one
ordinary Rust test. Listing, filtering and `#[ignore]` work before any VM
starts. Each local case gets its own `falsim serve` process,
including on a nextest retry.

```rust
use falsim_test::{Replay, Result, Suite, sim};

#[falsim_test::test(Suite::default().verify_replay(Replay::Every))]
async fn independent_deposits() -> Result<()> {
    let mut balance = 100;
    let totals = sim::fork_map_async(&[10, 20], async |deposit| {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        balance += deposit;
        balance
    }).await?;
    assert_eq!(totals, [110, 120]);
    assert_eq!(balance, 100);
    Ok(())
}
```

```sh
cargo test --test bank independent_deposits
cargo nextest list --test bank
cargo nextest run --test bank -E 'test(=independent_deposits)'
```

Use `#[falsim_test::test]` for the default single driver. The body can be a
zero-argument `fn` or `async fn` returning `()` or `Result`. Async bodies run
on a current-thread Tokio runtime in the guest. Use only the Falsim attribute
on guest functions. For a host-side `#[tokio::test]`, use `Suite::run_async`.
Assertions, panics and returned errors
reach the host harness. The SDK also marks the case in the recording.
For a test already running in a guest, wrap its body with
`falsim_sdk::guest_test(name, body)` and return the resulting `ExitCode`.

On Linux, the runner uses `ldd` and mounts the current test binary and its
shared libraries read-only through VirtioFS. Use a matching Falsim CLI,
kernel and initrd with source mounts. Set `FALSIM_BIN` to select a CLI
outside `PATH`. On Apple Silicon, build the same test target for
`aarch64-unknown-linux-musl` with `cargo test --no-run` and set
`FALSIM_TEST_BINARY` to the resulting static Linux test executable. The
override selects one binary, so run just its test target.

### Guided exploration of one Rust test

Use `Suite::explore` on a case that should search for failures. Cargo or
nextest runs the wrapper on the host. Falsim boots the test binary with
the exact case filter in the guest and searches from boot. The runner
reports one result for the whole search.

```rust
use falsim_test::{Explore, Suite, sdk};

#[falsim_test::test(Suite::default().seed(42).max_workers(2)
    .explore(Explore::new(100).time_budget_ms(30_000).buggify().minimize(20)))]
fn deposits() {
    let mut amounts = [20, 22];
    if sdk::buggify!("reverse-deposits") {
        amounts.reverse();
        sdk::probe!("reversed");
    }
    assert_eq!(amounts.iter().sum::<u32>(), 42);
}
```

Save this example in `tests/search.rs`. Choose either runner.

```sh
cargo test --test search deposits -- --exact --nocapture
cargo nextest run --test search -E 'test(=deposits)' --success-output immediate
```

The search stops at the first failure, 100 branches or 30 seconds of
search time. Minimization can take another 20 trials. The defaults are
seed zero, one worker, a branch limit supplied to `Explore::new` and no
wall budget. Use `Suite::timeout_ms` for the virtual time limit and
`wall_timeout_ms` for the per-run wall timeout. For a service topology
use `Suite::from_path`, with optional `Explore::nemesis()` and
`jitter_us(...)`. Probes and guest coverage guide later branches.

A failed search prints the case, seed, first failure and a report path.
When the engine exports a reproducer, run the printed replay command
in the same environment. Keep local binaries, libraries and guest images
unchanged. A seed alone cannot describe a guided lineage. Each attempt
uses a separate temporary directory. Successful attempts clean it up.
By default, a passing result requires at least one branch and a completion marker from the selected guest case in every branch.
For workloads with intentionally bounded virtual time, `Explore::allow_virtual_timeouts()` reports a branch as inconclusive if it started the selected case and its only failure was exhausting virtual time.
At least one branch must still complete successfully.
Guest failures, host timeouts, errors and aborted searches still fail the test.
The original report and reproducer are retained when using `artifacts(dir)`. The driver reserves its
`__falsim_test/` probe before running the body. Keep application probes
outside that namespace. If recording fails after export, the runner
keeps the reproducer and prints the original error.

Use ordinary tests for explicit guest forks, branch lists, snapshot cache
keys, fixed schedules and replay of every leaf. Guided tests reject
incompatible suite options and enabled `FALSIM_VERIFY_REPLAY`. They also
reject shared `corpus_out` paths. This adapter covers one search per case.
Use `Explore::corpus(path)` to reuse a local corpus dedicated to one test.
Use `Explore::artifacts(dir)` to retain each attempt under its own directory, including successful reports.

#### Start exploration after setup

Use a checkpoint when every branch should begin with the same initialized services.

```rust
use falsim_test::{Explore, Result, Suite, sim};

#[falsim_test::test(Suite::default().explore(Explore::new(10).from_checkpoint()))]
fn initialized() -> Result<()> {
    let node = sim::meta()?["node"].clone();
    sim::checkpoint()?;
    assert_eq!(sim::meta()?["node"], node);
    Ok(())
}
```

Wait for services and prepare state before the checkpoint.
Use `sim::checkpoint_async().await?` in an async test or `Explore::warm_until_signal(name)` if a service already signals readiness.
Enable fault injection with `buggify()`, `nemesis()` and `disk_faults(DiskFaults { .. })`.
Select instrumented nodes with `sanitizer_nodes` and watch application probes with `trigger_probes`.
Use `check_coverage` to assert on aggregate probe names and BUGGIFY site counts after all branches pass.

To run the test inside an existing node from the topology (keeping its image,
environment, network, disk, and nested virtualization settings), use
`Suite::new(spec).test_node("client")` and leave that node's command and
entrypoint empty. The default remains a separate driver node.

To ship application binaries and supporting files alongside the test executable
without repacking the guest OS image, attach a directory with
`Suite::runtime_dir(dir)` (or set `FALSIM_RUNTIME_DIR`). The runner bundles the
directory and test executable once as a deterministic archive (keeping safe
internal relative symlinks and materializing external symlinks such as Bazel
runfiles trees) and mounts it read-only at `/app`. For additional read-only or
writable file and directory mounts, use `Suite::mount` or `Suite::mount_on`.

#### Explore typed operations

Use `Explore::operations()` when a test should vary its requests along
with the schedule, faults and BUGGIFY choices. Try the
[replicated credit journal](../examples/structured-operations-rust/README.md)
to find, shrink and replay a recovery bug with Cargo or nextest.

```rust
use falsim_test::{Explore, Suite, sdk, sim};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
enum Op { Add(u32), Read }

#[falsim_test::test(Suite::default().seed(42)
    .explore(Explore::new(48).operations().buggify().minimize(32)))]
fn counter() -> falsim_test::Result<()> {
    let seeds = [vec![Op::Add(2), Op::Read], vec![Op::Add(7)]];
    let mut journal = Vec::new();
    let mut expected = 0;
    for op in sim::operations(&seeds)? {
        match op {
            Op::Add(n) => {
                journal.push(n);
                expected += n;
                sdk::state_tag(0, u64::from(expected));
            }
            Op::Read => assert_eq!(journal.iter().sum::<u32>(), expected),
        }
    }
    sdk::always!(journal.iter().sum::<u32>() == expected, "balance");
    Ok(())
}
```

Call `sim::operations` or `sim::operations_async` once after setup. This
call **is the checkpoint**. The test waits at a guest barrier while
Falsim snapshots the cluster. Each branch releases the waiting call
with a concrete `Vec<Op>`. Mutating that vector reruns from the checkpoint.
A later fork can reuse a saved prefix only with the same input.

Falsim tries the seeds in order within the branch budget. It then uses
the existing probe, state and coverage feedback to choose parents. It
can insert, remove, duplicate, swap or replace whole operations and
splice sequences. Supply alternative argument values in the seeds.
For example, replacing `Add(2)` with `Add(7)` keeps the type valid.
The engine does not invent new argument values or enforce protocol
preconditions. Define the expected response to invalid orders in your
model. Use a stable `sdk::always!` ID for each invariant so shrinking
can distinguish failures.

Use JSON-round-trippable Serde types. Each seed must contain 1 to 128
operations and fit in 16 KiB of compact JSON. The whole seed request
must also fit the guest control limit. A mutation or minimization can
return an empty vector. Always run the final recovery checks.

With a matching Falsim build and guest images, run the example from the
repository root. The first command checks correct recovery. The second
deliberately fails when two replicas each contribute the same credit.

```sh
cd examples/structured-operations-rust
cargo nextest run --locked -E 'test(=recovers_once)'
cargo test --locked --test credits -- --ignored --exact double_counts --nocapture
```

The two seeds pass. Exploration finds a failing sequence and shrinks it
to a credit followed by replication. Follow the printed replay command.
The report, reproducer and engine corpus store the actual
sequence in `lineage[0].operations` alongside the schedule and faults.
Imported corpus entries are eligible only if every operation still
occurs in the current seeds. Replay uses the exported sequence directly.
Hotbed requires a worker build with operation support and the same
immutable guest inputs. Keep the downloaded reproducer for remote replay.

#### Explore explicit alternatives

Use `sim::explore_alternatives` in a guided test when several actions must
start at exactly the same point. Call it after setup, including after
`sim::operations` or `sim::checkpoint` if configured. For example, once a
writer has acknowledged a commit and the bucket is unavailable, choose
the next action before changing the cluster.

```rust
#[derive(Clone, serde::Serialize)]
enum Action { Healthy, KillWriter, KillBackup, DrainBackup, PartitionPeers }

use Action::*;
let action = sim::explore_alternatives(&[
    Healthy, KillWriter, KillBackup, DrainBackup, PartitionPeers,
])?;
```

Match on the returned value, perform the action and check each acknowledged
commit against the driver's model. A permanent loss test should leave the
lost node unavailable throughout verification. Use `explore_alternatives_async`
in Tokio. Both functions accept 1 to 256 serializable, cloneable values.
The HTTP request must fit the usual guest control limit. Python has
`await sim.explore_alternatives(values)`, TypeScript has
`await sim.exploreAlternatives(values)`, and Rust's `SimClient` accepts JSON
values. They use `POST /sim/explore-alternatives` with a `choices` array
and receive a zero-based `index`. Ordinary runs and setup reject this
request. Guided runs still reject `/fork`.

The worker parks the HTTP request and checkpoints the whole cluster,
including in-flight traffic, the driver's heap and pending assertions.
It releases the first index immediately and visits siblings in list order
by rewinding that same checkpoint. Imported corpus seeds can start with
a previously saved index when the menu still matches. Each campaign
schedules the other indices again, even on a corpus hit. Identical
checkpoint keys share one report and one owner across workers.
Calls can nest to depth 16 and run
depth first. Every completed continuation enters the corpus even with
zero new features. Follow-up mutations can change the schedule and enabled
faults after the choice. They preserve prior operations and choices.

Each leaf costs one branch. Five actions need at least five branches per
prefix. Two successive lists of sizes five and three need fifteen. Allow
extra branches for mutations. Independent workers, shards and operation
seeds can reach separate checkpoints. Use one worker and one seed to spend
a small budget on one prefix. A deadline, failure limit or the default
stop on first failure can leave choices missing. Use `collect_failures`
with enough groups to continue after failures.

The report and `check_coverage` expose `alternatives` per checkpoint, with
the parent index path, ordered values, pass and fail counts including
descendants, and `missing` indices. A missing choice fails the campaign.
The virtual horizon counts as an endpoint with `stop_when = "all"`, even
for a failing branch. A campaign cutoff leaves unfinished choices missing.
If an assertion already failed, the report retains it. To record, export
or shrink that failure, Falsim runs the same prefix to completion outside
the search budget, using the per-branch wall timeout. If the failure or
selection cannot be confirmed, the failure remains unverified and has no
reproducer. The minimization budget includes this run when only shrinking
was requested. Set a per-branch wall timeout to bound recording and export.
A search with a positive branch allowance that completes no branch fails,
even if the last reply was already resolved when the budget ran out.
A call the driver never reaches cannot be counted. Assert the expected
checkpoint count in `check_coverage` when reaching it is a requirement.
The first lineage step carries the ordered selections. Shrinking may move
the request in virtual time, but must reproduce the same node, menu,
selection and failure. Replay checks the recorded prefix and timing.
Use matching worker and replay binaries, including on Hotbed.

Run the [two-node example and replay tests](../crates/falsim-test/tests/alternatives.rs)
from the repository root with matching guest images.

```sh
cargo build --locked -p falsim
FALSIM_BIN="$PWD/target/debug/falsim" cargo test --locked -p falsim-test --test alternatives -- --ignored --nocapture --test-threads=1
```

#### Hold a successful response

Use a response point when a specific change must commit before the driver
chooses the fate of its reply. The service cooperates at the application
boundary. Enable the hook for the guided test and call it after success,
after dropping shared locks and before sending any part of the reply.
For a Tokio handler, the key step looks like this.

```rust
let reply = head.replace(&request).await?;
let context = serde_json::json!({
    "request": request.id, "attempt": request.attempt, "cell": request.cell,
    "epoch": request.epoch, "backup": reply.backup,
});
if sim::response_point_async("head.replace.success", context).await? {
    stream.send(reply).await?;
}
```

Each handler needs its own task or thread. On suppression, withhold the
reply for that operation only. For a multiplexed protocol, keep unrelated
streams alive and avoid automatic success or error replies from the
framework. The service chooses how to finish the affected stream. The hook
does not reset connections or cancel the committed change. Other requests
can continue while one reply waits. Propagate control errors.

In the driver, arm the point after setup and before starting the request.
Keep the request in flight while polling. A driver waiting for the original
response before polling would deadlock. This example assumes a serializable
selector and a service context that can deserialize into `Move`.

```rust
use falsim_test::sim::{self, ResponseAction::*};

let arm = sim::arm_response("head", "head.replace.success",
    serde_json::json!({"request":17, "attempt":1, "cell":"A", "epoch":5}))?;
let pending = start_handoff()?;
let hit = loop {
    if let Some(hit) = arm.poll::<Move>()? {
        break hit;
    }
    std::thread::sleep(std::time::Duration::from_millis(5));
};
assert_eq!(hit.context.backup, "B2");
let action = sim::explore_alternatives(&[Deliver, DelayMs(50), Suppress])?;
arm.resolve(action)?;
check_handoff(pending, action)?;
```

The checkpoint includes the waiting service call, the driver's connection,
its pending checks and the matched context. Each continuation can resolve
the same arm once. `Deliver` resumes the handler immediately. `DelayMs`
resumes it with a guest sleep of 1 to 60,000 milliseconds before returning
true. `Suppress` returns false. Resolution records the decision. The
workload must still check what the client received. Use virtual deadlines
to bound the workload and the wait for a match. A point alone costs no
extra branches. The three choices above cost at least three branches.

- The driver names a service VM and an exact site. A filter is a subset of
  the context, with exact keys, types and values. An empty filter matches
  any context at that site. The first matching unused arm wins in arming
  order. Skip arms whose driver boot has ended. Subsequent calls pass
  through unless another arm matches.
- Each branch can arm up to 64 responses, counting resolved ones. A
  context or filter is a flat JSON object with up to 16 fields. Sites and
  keys are nonempty. Sites, keys and string values are at most 128 UTF-8
  bytes each. Values can also be booleans or unsigned 64-bit integers.
  Use strings for identifiers outside JavaScript's safe integer range.
  The TypeScript host and UI show larger integer fields as objects with
  a decimal `u64` string. The host writes their original numbers to JSON.
  Choose stable identifiers and omit secrets. Context appears in reports.
- Only the arming driver boot can poll or resolve an arm. An invalid
  decision or early resolve leaves the arm intact. A held reply cannot be
  released after its service restarts. A branch ending with an unmatched
  or unresolved arm fails and identifies the site and filter. A global
  time cutoff reports outstanding arms in `interrupted_interventions`
  and fails the campaign without manufacturing a guest failure.
  If a guest failure already occurred, Falsim reruns that prefix before
  recording, minimizing or exporting. If the rerun cannot confirm the
  failure and all observed decisions, the report keeps the failure as
  unverified and omits the reproducer.
  Check `alternatives[].missing` for unvisited choices.
- Each outcome's `interventions` lists arms in order. It records the full
  hit, service boot, switch sequence, cluster times and decision. The
  reproducer carries the same evidence. Shrinking permits time and sequence
  changes while keeping the selected alternatives, site, filter, matched
  context, boots, decision and failure identity. Replay checks the exact
  recorded evidence. Context values do not create coverage features.

The Rust test API has synchronous and `_async` variants. In Python use
`sim.arm_response`, `sim.poll_response`, `sim.resolve_response` and
`sim.response_point`. TypeScript has `armResponse`, `pollResponse`,
`resolveResponse` and `responsePoint`. Rust's standalone `SimClient` uses
the Python spellings. These clients use an integer arm ID and return a
poll object with nullable `hit` and `decision`. All clients use
`POST http://falsim/sim/intervention` in guided branches after setup.

| JSON action | Other fields | Result |
| --- | --- | --- |
| `arm` | `node`, `site`, `filter` | `id` |
| `point` | `site`, `context` | `decision`, held on a match |
| `poll` | `id` | `hit` and `decision` |
| `resolve` | `id`, `decision` | `ok` |

The wire decisions are `"deliver"`, `"suppress"` and `{"delay_ms":50}`.
Use matching engine, worker and replay binaries locally and on Hotbed.

Run the [two-VM Peer WAL example](../crates/falsim-test/tests/interventions.rs)
with the same guest images as the alternatives example.

```sh
FALSIM_BIN="$PWD/target/debug/falsim" cargo test --locked -p falsim-test --test interventions -- --ignored --nocapture --test-threads=1
```

The mock head holds the B1 to B2 update reply while the bucket lacks two
acknowledged commits. The driver reads the new head over another connection.
After a lost reply a rival takes the cell before the old writer retries.
The test checks each acknowledged ID and its exact bytes on the taker.
It also runs an intentionally unsafe cleanup that deletes B2 on the fenced
retry and checks that shrinking and replay preserve the failure.

This fixture models the protocol. To evaluate the live cladefs race, add
the hook to the real successful head update path, correlate the writer's
request and attempt with the cell and epoch, and drive a real drain and
takeover with the bucket unavailable. Observe whether the old writer
actually requests deletion and whether the backup accepts it. Preserve
real fencing and verify every acknowledged commit on the new owner.

#### Disposable audits in guided tests

Use `sim::audit` when you want to run a destructive check and keep driving
the original workload. Use `sim::audit_map` to compare several named
computations from the same live state. Call either in the driver after
guided setup, including after `sim::operations` or an explicit alternative.
Ordinary `sim::fork` and `sim::fork_map` keep their existing behavior.

```rust
use falsim_test::sim::{self, AuditVariant, Observation};

let programs = [
    AuditVariant::new("immediate", vec![Read]),
    AuditVariant::new("after-cleanup", vec![Cleanup, Read]).timeout_ms(2000),
];
let results = sim::audit_map("live-bytes", &programs, |name, ops| {
    let mut collected = false;
    for op in ops {
        match op {
            Cleanup => collected = run_collector_pass()?,
            Read => {
                anyhow::ensure!(name == "immediate" || collected, "collector skipped");
                let evidence = if collected { "collected-and-read" } else { "read" };
                return Ok(Observation::new(evidence, read_live_value()?));
            }
        }
    }
    anyhow::bail!("no read")
})?;
sdk::always!(results[0].value == results[1].value, "cleanup-preserves-live-bytes");
```

The callback runs once per copy. The parent receives a vector in input
order. The driver chooses the comparison and a stable assertion name.
For a single check, `sim::audit("live", || check_live())?` returns one
`Observation<T>`. Use `audit_async` or `audit_map_async` with async
callbacks. Operations and values must round-trip through JSON.

The worker parks the driver request and checkpoints all VMs and the
virtual switch. Each copy starts with the same model, pending faults,
random state, and virtual clock. After each callback the worker rewinds
the checkpoint, including on failure. The parent sees only its reply.
Child probes, coverage, and guidance earn no discovery credit. Child work
uses the current worker and counts against wall time. It consumes no
extra guided branches. Child virtual time stays local to each copy.

| Limit | Scope |
| --- | --- |
| 1–8 distinct variant names, 16 KiB JSON request | Per call |
| 32 children | Across calls on one branch, including its prefix |
| 64 operations and a 4 KiB JSON value | Per child |
| 1–60,000 virtual ms, default 5,000 | Per child, also subject to the cluster end time |
| 30 wall seconds | Per child or the remaining branch or campaign deadline, whichever comes first |
| 128 UTF-8 bytes each | Nonblank observation name, variant name, and evidence |

Virtual time starts at the request timestamp. The child must return before
its deadline. A campaign cutoff lists the interrupted observation and
variant in `interrupted_audits` and fails the campaign. A cutoff alone
does not count as a guest failure. Falsim keeps failures the child
reported before the cutoff. Worker errors stay separate from failed
observations.

A callback error, failed child assertion, missing return, invalid evidence
or child timeout fails the branch even if the parent catches the error. The
first failure stops the batch. Remaining variants show as unrun. Nested
audits, alternative points, and ordinary forks inside a child are unsupported.
Inspect `outcomes[].lineage[0].audits` for programs, named results, errors,
virtual elapsed nanoseconds and cluster step counts. A malformed request
records one terminal `rejection` with its input hash. Later requests on
that branch receive the same error without running more children.
A returned JSON `null` is a valid value and is distinct from an absent result.

An audit can resolve a copy of a parent response arm. An arm created
inside a child must match and be resolved before that child returns.
Child failures include new unsuccessful exits and all observed failed
assertions. Guest clients retain a digest when shortening long callback
errors. Use string panic messages or return an error in Rust. Non-string
panic payloads share one diagnostic. The TypeScript host and UI preserve
large integer tokens in nested operations and results as `{u64: "..."}`
or `{i64: "..."}`. The host writes the original numbers to exported JSON.
Elapsed time for a returned value uses the requesting driver's clock.

Shrinking tries whole-operation deletions from the shared history and
each child program under one minimization budget. Execute the supplied
`ops` slice, including when it is empty. Record evidence from work the
child actually completed. The reducer keeps the original request identity,
ordered variants, all evidence and exact observed values, and the same
failure. Keep incidental timing or counters out of the returned value.
`replay-repro` reruns the common prefix and all computations, then checks
the full log. Machine replay of a recorded parent follows the recorded
control reply. Use the reproducer to recheck both sides.

Python exposes `await sim.audit_map(label, variants, callback)` and
`await sim.audit(name, callback)`. TypeScript exposes `sim.auditMap` and
`sim.audit` with `timeoutMs`. The standalone Rust `SimClient` accepts
JSON through `audit_map` and `audit`. These clients send a guided driver
`POST /sim/audit` with `observation` and `variants` containing `name`,
`operations` and `timeout_ms`. Children receive `index` and `operations`,
then park at `POST /sim/audit-return` with either `{evidence, value}`
or `{error}`. Only the parent receives `{results}` or an HTTP error.
Use matching guest clients, workers and replay binaries on local and
Hotbed runs.

Run the [two-VM comparison](../crates/falsim-test/tests/audits.rs)
with the guest images from the alternatives example.

```sh
FALSIM_BIN="$PWD/target/debug/falsim" cargo test --locked -p falsim-test --test audits -- --ignored --nocapture --test-threads=1
```

The test checks a healthy cleanup and a deliberate lost value. It verifies
the minimized shared write and both reduced reads, replays the failure,
and checks that skipping cleanup invalidates the local reproducer.

#### Native Hotbed execution

With a signed-in Hotbed CLI, select a project and run the same test.

```sh
HOTBED_PROJECT=my-project FALSIM_BACKEND=hotbed cargo test --test search deposits -- --exact
```

The wrapper publishes each mounted directory or file (including `/app` with the
test executable) as a content-addressed archive via `hotbed falsim mount --tar`
on a workstation or `POST $HOTBED_FALSIM_URL/mounts` inside a Hotbed workspace.
The base OS snapshot stays independent of application binaries and test edits,
and replay pins the exact mount references. Inline and JSON topologies need no
local Falsim server. Compose conversion uses the local CLI. Keep the same
project selected for `hotbed falsim replay-repro`. Hotbed retains snapshots and
run artifacts. The wrapper prints the run ID on submission and requests
cancellation if it loses contact. If the harness is killed, the worker timeout
still applies. It defaults to the longer of one hour or the search budget plus
ten minutes. Set `FALSIM_HOTBED_TIMEOUT=15m` to override it or use `hotbed
falsim cancel <id>` to stop a run. The wrapper checks download sizes and JSON
before printing replay instructions.

Use whole seconds for both wall budgets. Services can use immutable
`cladefs-snap://fsnap-...` roots, and mounted files, directories, and disk
images are uploaded automatically as immutable snapshots. Build contexts, local
OCI archives, Docker daemon references, packages, and local corpora are
unsupported. A remote error fails the test.
With `FALSIM_BACKEND=hotbed`, the runner submits it through `HOTBED_FALSIM_URL` without credentials or a local CLI.
Set `FALSIM_HOTBED_SHARDS` for parallel shards or `FALSIM_HOTBED_NODE` for worker placement.
Both transports accept per-run `FALSIM_OVERRIDE_FALSIM`, `FALSIM_OVERRIDE_KERNEL` and `FALSIM_OVERRIDE_INITRD` as `URL#SHA256`.

### Cluster tests and replay

Pass `Suite::from_path("compose.yaml")` or a JSON cluster file to the
attribute to run alongside your services. The Rust test adds the
`falsim-test` driver and the cluster stops when it finishes. Use
`sim::meta()` for peer addresses, `sim::call(op, payload)` for guest control,
and `sim::report(value)` to attach JSON to the recording. The blocking
`sim::fork` and `sim::fork_map` return JSON-serializable results to the parent.
A batch accepts 1 to 256 inputs. Each encoded result must fit in 48,000 bytes.
The encoded request path and JSON body together must fit in 65,024 bytes.
The runner reserves the rest of the switch's 64 KiB buffer for HTTP headers.

Use `sim::signal(name, payload)` to send a named JSON event.
For Tokio use `meta_async`, `signal_async`, `call_async`, `report_async`, `branches_async`,
`fork_async` and `fork_map_async` in the same module. Control requests use
async HTTP on Tokio. Async callbacks run on the calling task and can
borrow local variables across awaits. Each copy gets its own runtime state.

For separate recordings use `sim::branches(&values)`. Each copy continues
with its own `branch`, `index`, `total` and `depth`. A failed leaf fails
the case. Set `FALSIM_VERIFY_REPLAY=every` or use
`verify_replay(Replay::Every)` to replay the root or every leaf and compare
machine state. This includes failed leaves. The runner reports replay errors
alongside the original workload failure. `Replay::Every` requires recorded
keyframes and rejects `FALSIM_KEYFRAMES=0`. `Replay::Trace` compares the trace alone.

If the workload already has a driver, check its report in a host test.
`Suite::new(spec)` takes a typed `ClusterSpecFile`. In a Tokio test,
use `run_async().await`. It returns an error if any branch fails.
For a single run with an expected failure, `record_async().await` returns
the recording's manifest with its verdict, node outcomes and probe counts.
It checks replay even for a failed verdict and rejects branch trees.

```rust
#[tokio::test]
async fn transfers() -> falsim_test::Result<()> {
    let report = falsim_test::Suite::from_path("compose.yaml")
        .seed(42)
        .max_workers(2)
        .cache_key("fixtures-v1")
        .run_async().await?;
    assert_eq!(report.passed_leaves, 5);
    Ok(())
}
```

Paths start at the Cargo package directory. File workloads run from the
spec directory, so relative binds and the project-local `.falsim` store
live there. The runner scopes recordings by source file and case name.
`cache_key` opts into reusing the first branch-list snapshot. The key
includes the resolved configuration, virtual timeout and maximum fork
depth. The server checks mounted inputs.
Change the salt when replacing external inputs such as an image tag,
build directory, kernel or CLI. Set `FALSIM_NO_SNAPSHOT_CACHE=1` for a cold run.

Run the [HTTP partition example](../examples/control-http-rust/README.md)
to exercise two real services. The [integration tests](../crates/falsim-test/tests/rust_suite.rs)
also cover async callbacks and failure handling.

### Rust eBPF hooks

Define an Aya module beside your test. The attribute gives the host a
function with the module's name. Pass its result to `node_ebpf`.

```rust
#[falsim_test::ebpf]
mod syncs {
    use aya_ebpf::{macros::fentry, programs::FEntryContext};

    #[fentry(function = "ext4_sync_file")]
    pub fn track_sync(_: FEntryContext) -> u32 {
        falsim_ebpf::probe(c"ext4_sync");
        0
    }
}

#[tokio::test]
async fn writes_are_synced() -> falsim_test::Result<()> {
    let run = falsim_test::Suite::from_path("compose.yaml")
        .node_ebpf("storage", syncs())
        .record_async().await?;
    assert!(run.verdict.passed());
    assert!(run.probes.contains_key("ext4_sync"));
    Ok(())
}
```

The [direct-I/O example](../examples/ebpf-direct-io-rust/README.md) covers
toolchain setup and both passing and failing runs. The host test only
needs the usual `falsim-test` and Tokio dependencies. By default,
`#[falsim_test::ebpf]` validates the self-contained module and emits
`EbpfSpec::RustSource` without running `rustup` or `bpf-linker` inside the
host build sandbox (hermetic for Bazel, Nix, offline CI, and macOS). Falsim
(or Hotbed L0) compiles the module against `core`, `aya_ebpf` and
[`falsim_ebpf`](../crates/falsim-ebpf/src/lib.rs) with content-hash caching
and records the compiled ELF64 object for replay. Set
`FALSIM_EBPF_COMPILE=eager` (or `#[falsim_test::ebpf(eager)]`) to compile
during macro expansion and emit `EbpfSpec::Object`, or use `FALSIM_BPF_TOOLCHAIN`
/ `FALSIM_BPF_TOOLCHAIN_DIR` to select a custom BPF toolchain. If you already
have a compiled ELF, you can still pass `EbpfSpec::Object` directly.

Give every hook an explicit target. The macro checks the linked program
sections and rejects unsupported hooks, including sleepable probes. Keep
constants in the module. Environment and file macros such as `env!`,
`option_env!` and `include_bytes!` would hide inputs from the host Cargo
build, so the inline compiler rejects them.

Inside a hook, `probe` counts hits, `probe_max` tracks a high-water mark
for exploration and `state_set` and `state_clear` share state slots with
userspace. Use `always` or `fail` to record an assertion failure at the
event that broke the invariant. These calls execute in the simulated
kernel. The host test can await the recording and inspect its verdict.

The [Rust eBPF types](../crates/falsim-trace/src/ebpf.rs) describe the
same hooks as the TypeScript and Python builders. Add a program to
`spec.ebpf` for every node, or to one node's `ebpf` list before passing the
spec to `Suite::new`. For example, this hook records a probe on each entry
to the guest kernel's `ext4_sync_file` function.

```rust
use falsim_test::ebpf::{EbpfAttach, EbpfHook, EbpfProgram, EbpfSpec, EbpfStmt};

fn trace_syncs(spec: &mut falsim_test::ClusterSpecFile) {
    spec.ebpf.push(EbpfSpec::Program(EbpfProgram {
        hooks: vec![EbpfHook {
            attach: EbpfAttach::Fentry { func: "ext4_sync_file".into() },
            filter: None,
            ops: vec![EbpfStmt::Probe { name: "ext4_sync".into() }],
        }],
        ..Default::default()
    }));
}
```

The host compiles the program to a BPF ELF object. Falsim records the
compiled bytes for replay and supplies them to the guest during boot.
`falsim-init` uses the kernel's BTF type information to attach the hooks
before the workload starts. Use `EbpfStmt::Fail` to fail a branch when a
kernel event violates an invariant.

## TypeScript SDK and Declarative Workloads

The `falsim` npm package (built from the pnpm monorepo packages under `sdk/ts/guest`
and `sdk/ts/sdk`) ships both the in-guest and host TypeScript SDKs:

- **`falsim/guest`** (zero third-party runtime dependencies): `/dev/falsim`
  assertions and schedule points (`always`, `sometimes`, `unreachable`, `point`,
  `testBegin`, `testEnd`, `guestTest`), `/dev/falsim-cov` probes and BUGGIFY
  (`probe`, `probeMax`, `probeMin`, `stateTag`, `stateClear`, `buggify`,
  `nodeIncarnation`), `http://falsim` control-plane calls (`meta`, `signal`,
  `GuestClient`), cluster control and whole-cluster branching (`sim.network.*`,
  `sim.node(...)`, `sim.status()`, `sim.report(...)`, `sim.fork(fn)`, `sim.fork(branches)`).
- **`falsim`** (host orchestrator and declarative workload DSL): `defineWorkload`,
  `defineNode`, `defineCompose`, `defineNemesis`, `defineDiskFaults`,
  `defineBranch`, `Cluster` / `Simulation` (including `runForkTree`),
  `NodeHandle`, `SnapshotHandle`, `CheckpointHandle`, zero-port `inspect`
  (`TunnelConnection` + `LocalTcpProxy`), `runs`, `hid`, and `HotbedBackend`.
- `falsim/vitest` runs a guest suite with `runFalsimForkSuite(...)` and can
  verify the replay of each recording. `falsim/vite` loads Compose files
  directly. `falsim/playwright` connects to historical inspection sessions.

### Running tests inside the cluster

Declare the topology on the host. Use the application's normal protocol
for readiness, requests and assertions inside the cluster. Any service or
driver can call `sim.network`, change a node's state, or fork the cluster.
The driver role determines completion with `stop_when: driver`.

The [seeded users runner](../examples/seeded-users/runner.ts) waits for HTTP,
registers the accounts once, then calls `sim.fork(branches)`. Each branch
continues independently and produces a recording. The property branch
uses fast-check directly in the guest. Every trial and every shrink runs
inside `sim.fork(async () => ...)` against a fresh copy of the entire cluster.

A callback fork returns its result or raises its exception in the original
guest. The parent clock stops while the children run. The request and reply
themselves use ordinary simulated I/O. Replay delivers the recorded reply.
Child writes, fault settings and reports are discarded.

```ts
const results = await Promise.all(inputs.map(input => sim.fork(() => runTest(input))));
```

```python
results = await asyncio.gather(*(sim.fork(lambda x=x: run_test(x)) for x in inputs))
```

The SDK batches calls submitted together on one client. Up to 256 siblings
share a snapshot and run within the configured worker limit. Results arrive
in submission order. Each value or exception must fit in 48,000 serialized
bytes. TypeScript uses Node's V8 serializer and Python uses pickle. Use
trusted guests and the built-in `http://falsim` endpoint. The switch stays
reachable even when the caller partitions itself.

For existing tests, replace `createFalsimTest`, host waits and barrier releases
with a guest driver and `runFalsimForkSuite`. Move runtime link changes from
the host to `sim.network` in that guest. A declared topology always runs
through the fork runner. Move `run({ sim })` test code into the VM, use a
workload factory for CLI options, and use `afterRun(report)` for recording
analysis. The runner rejects the old live handlers and `autoStart` so that
test code cannot silently go missing. Use `signal` for trace annotations and
exploration warmup. Replace explicit `vsock://` URLs with `http://falsim`.

### Temporal properties from inside a guest

A guest can check properties that span time, such as "an acknowledged write
is readable within 300 ms of losing its writer". Three operations are shared
by the Rust, Python and TypeScript guest SDKs:

| Operation     | Purpose                                                                                                    |
| ------------- | ---------------------------------------------------------------------------------------------------------- |
| `sim.feed`    | Read crashes, partitions, disk faults, signals and observations in one order, or park until a cluster time. |
| `sim.observe` | Add a value from the test to that order.                                                                   |
| `sim.ltl`     | Report pending obligations, violations and final verdicts to the host.                                     |

Rust tests normally use `falsim_test::ltl::GuestMonitor`, which drives all
three from properties written as closures. See the
[recovery example](../examples/ltl-recovery-rust/README.md). The host fails
a run whose registered monitor never finishes, so a dead driver cannot pass.

A monitor carries on through guided exploration. Each alternative continues
with its own copy of the pending obligations and reports its own verdict. An
audit's copy can use the monitor too. What it observes is discarded with it,
but a violation there fails the branch, as does a monitor that it starts and
never finishes. A campaign fails if every branch was cut off before a property
was decided.

### Snapshot reuse

`runFalsimForkSuite({ compose, cache: true })` caches the first branch-list fork.
Each test file has a project-local store under `.falsim/<filename>-<hash>/`.
New recording IDs include the entry point, so two tests running the same
simulation have distinct recording IDs. Moving the project preserves IDs for
entries inside it. Use the trace hash to compare executions across entries.
Existing recordings keep their IDs. Use `@N` for an ambiguous legacy ID.

The store's `falsim.sqlite` maps keys to snapshot IDs. Workers read the same `chunks/`
packs as recordings. Changing the workload or Compose inputs
invalidates the key. Use `cache: { inputs: ["fixtures"], key: "v2" }` to
include other inputs or force a new baseline. Set `FALSIM_NO_SNAPSHOT_CACHE=1`
to bypass reuse.

For direct use, `Cluster` defaults to the running script. Set `entryPoint`
(Python `entry_point`) when a launcher runs several workload files.
Pass a content key to `start({ snapshotCacheKey })` and check `cache_hit`.
On a miss, run setup and call `snapshot("ready", { cacheKey: snapshotCacheKey })`.
Pass `clearSnapshotCache: true` alongside the key to drop just its cache
reference before starting. In Python the corresponding arguments are
`snapshot_cache_key`, `cache_key`, and `clear_snapshot_cache`.

`SnapshotHandle.fork()` uses an immutable snapshot ID.
`await snapshot.persist()` returns a reference for `Cluster.fromSnapshot(ref)`.
In Python, `await cluster.persist_snapshot("ready")` returns an ID for
`await Cluster.from_snapshot(tree_snapshot_id=id)` in the same entry point.
Use `snapshot.save(path)` or `cluster.save_snapshot(path)` to export a copy.

Declare single-node, multi-node, or Docker Compose workloads and run them
directly via the CLI or Vitest:

```sh
# Generate a typed .d.yaml.ts declaration for direct `import compose from "./compose.yaml"`
npx falsim codegen examples/umami-playwright/compose.yaml

# Run a declarative TypeScript workload
npx falsim run examples/umami-playwright/index.ts

# Run the guest suite with a cached snapshot and fast-check properties
vp test run examples/seeded-users/index.test.ts

# Run coverage-guided exploration on a declarative workload
npx falsim explore examples/probe-maze/index.ts --mode guided --branches 2000
```
