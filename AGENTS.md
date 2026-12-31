# Falsim Agent Conventions

## Surface Parity

Read [docs/internals/surface-parity.md](docs/internals/surface-parity.md). Identify the groups affected by the change and ship parity within each in the same PR. Explain the scope in the **Surfaces** section of [the PR template](.github/pull_request_template.md).

- Host operations belong to the CLI, gRPC and Python and TypeScript host SDKs. Guest controls belong to `http://falsim` and the Python and TypeScript guest SDKs. Neither group needs a copy of the other's API. Language and framework integrations can stay specific to their ecosystem.
- Check declarative specs and Compose, local and Hotbed execution, existing Web UI views and engine behavior wherever affected. Never silently discard options or fall back to local execution. Preserve determinism and replay across x86_64 KVM, ARM64 KVM and macOS HVF.
- When changing `cluster.proto`, regenerate the Rust and Python bindings in the same commit. TypeScript loads the proto at runtime. Update affected handwritten clients and types and run `pnpm run build:sdk` to stage the proto for npm.

## File-Path Bulk I/O

Transfer binary artifacts (screenshots, videos, `.pcap` captures, snapshots, large guest file exports) by accepting host file paths and writing directly to disk in `falsim cluster serve`, returning only compact structured metadata over gRPC. Keep gRPC unary payloads small and structured instead of piping bulk blobs.

- **Centralized host path resolution**: Route every host path field in the Python SDK through `_host_path()` (`sdk/python/falsim/cluster.py`), every host path field in the TypeScript SDK through `hostPath()` (`sdk/ts/sdk/src/paths.ts`), and every relative path in `crates/falsim-core/src/cluster_grpc.rs` through the server's `resolve_path` workdir helper; never pass raw `os.fspath` or unnormalized `PathBuf` directly to `std::fs`.

## Python SDK Architecture

- Keep `sdk/python/falsim/` **async-only** (`asyncio` + pure-Python `grpclib`/`protobuf`; keep `falsim.guest` inside cluster VMs pure Python stdlib with zero third-party dependencies).
- Keep the package modular by concern (`cluster.py`, `node.py`, `grpc_client.py`, `hid.py`, `types.py`, `guest.py`, `_proto/`). Host callers import `from falsim import Cluster`. Guest code inside cluster VMs imports `from falsim.guest import meta, signal, sim`.
- Keep in-guest locks fork-safe (`os.register_at_fork`) so multithreaded guests that call `fork()` never inherit a locked probe or region mutex.
- Before finishing any CLI or SDK change, run Clippy as described below and exercise affected methods end-to-end through their actual interfaces. Test local host RPCs against `falsim cluster serve` and guest controls inside a running cluster.

## TypeScript SDK Architecture

- The repository root is a pnpm monorepo (`pnpm-workspace.yaml` with `catalog:` for shared tooling deps) with separate packages: `sdk/ts/guest` (zero third-party runtime dependencies, exported as `falsim/guest`), `sdk/ts/sdk` (host orchestrator, declarative `defineWorkload` DSL, Docker Compose `.d.yaml.ts` typed codegen, direct `.yaml` import hook, and workload CLI runner, exported as `falsim`), `npm/falsim`, `ui`, and `examples`.
- Keep `sdk/ts/guest` strictly zero-dependency (Node.js built-ins only). Marks and probes are safe no-ops outside Falsim. Guest control calls must report transport errors.
- Follow the shared `tsconfig.base.json` (`erasableSyntaxOnly`, `verbatimModuleSyntax`, `allowArbitraryExtensions`), `lowerCamelCase` TypeScript module filenames, and Vite+ (`vp fmt` / `vp lint` configured in `vite.config.ts`).
- Rebuild and stage SDK outputs with `pnpm run build:sdk`, format with `pnpm run fmt`, verify formatting/lint/types with `pnpm run check`, and run unit tests with `pnpm run test:sdk && pnpm run test:npm`.

## No Embedded Source Code

- **NEVER** embed multi-line source code (Python, shell, JS, SQL, HTML, etc.) as string literals or heredocs inside another source file (e.g., no `GUEST_SCRIPT = r"""..."""` in Python or `python3 - <<'PY'` in shell scripts).
- Put guest scripts and helper programs in standalone files with proper extensions and read them from disk (`Path(...).read_text()` / `files={...}`).

## Transactional State & Single Authority

- **Stage-then-commit**: For every fallible stateful operation (disk writes, flush, snapshot restore/save, multi-node cluster restore, checkpoint release, crash, worker handoff), finish all fallible I/O, validation, and remote probes into a staged value before mutating live state, then commit via an infallible swap or atomic rename.
- **Invalidation by `Option::take()`, not side-band flags**: Represent released checkpoints, dropped resources, and closed handles as `None` (dropping their full payload) rather than a `released: bool` flag that callers can forget to check or leak state behind.
- **Stamp canonical coordinates at creation**: Record immutable cluster virtual time and epoch/boot tags (such as `(boot_count, CheckpointId)` and `(hash, first_ns)`) when an event or handle is created instead of converting with mutable clock anchors later, discarding discovery times, or latching run-local observations onto worker-lifetime flags.
- **One authority per schema and dependency graph**: Share a single decoder/validator between restore paths and `falsim gc` (never duplicate `match version` blocks across restore and GC), and keep `gc` fail-closed on unreadable, truncated, trailing-byte, or malformed artifacts. Reuse an existing persistence format before introducing a second one, and do not retain unshipped mid-PR intermediate wire versions.
- **Compatibility triad for VM and recording changes**: Any change to guest memory layout or recording format must (1) include a discriminator in run/cluster ID hashing that preserves legacy IDs, (2) keep shipped legacy files decodable or explicitly rejected fail-closed, and (3) preserve replay behavior of legacy recordings.
- **Names recordings hold stay `falsum`**: The project was called Falsum, and replays boot the kernel and init a run was recorded with. Never rename the strings listed in `docs/design.md` ("Names that stay falsum"), and add none to them: new names say `falsim`.
- **Seal external inputs at open time**: Isolate mutable host files (such as read-only base disk images) into a private CoW clone or content-addressed copy when opened rather than relying on the external path staying unchanged.
- **Thin platform seams**: Keep cluster orchestration, slice-boundary hooks (such as stamping `HDR_NOW_NS`), restore phases, and validation in platform-neutral code; confine `#[cfg(target_os = ...)]` branches to the lowest transport or hypervisor seam so x86 KVM, arm64 KVM, and macOS HVF cannot drift.
- **Simplify before layering**: Whenever a bug fix would add a new file format, marker file, or IPC message, first check whether unifying or deleting an existing layer removes the bug class.

## Verification Before Review or Merge

- **Lint, rules, and prose (every change)**:
  - Run `cargo clippy --locked --workspace --lib --bins --tests --examples -- -D warnings` on macOS and Linux (`amd64` and `arm64` via `hotbed run --arch <arch>`).
  - When `crates/falsim-init` changes, also check its standalone workspace: `(cd crates/falsim-init && cargo clippy --locked --all-targets -- -D warnings)`.
  - Run `python3 tools/check-prose.py` on all modified and added files (enforced on docs, scripts, Rust comments, Python, and TypeScript).
  - Run `python3 tools/check-rules.py` to verify mechanical conventions (TS `lowerCamelCase` filenames, no embedded multi-line source strings/heredocs, centralized host path resolution, suppression reasons, and Python dataclass positional-order/kw-only guards).
- **Linux KVM verification (x86_64 and ARM64, via `hotbed run --arch amd64` and `--arch arm64`)**:
  - Build guest images when kernel patches, guest C code, or `falsim-init` change: `nix build .#kernel -o /work/kernel && nix build .#initrd -o /work/initrd`.
  - Export `FALSIM_INITRD=/work/initrd/initrd` and `FALSIM_KERNEL=/work/kernel/vmlinux` on x86_64 or `/work/kernel/Image` on ARM64 (the kernel output filename differs by architecture).
  - For nested KVM, also `nix build .#stock-vm -o /work/stock-vm` and export `FALSIM_STOCK_VM=/work/stock-vm` (an unpatched Firecracker and guest kernel, x86_64 only).
  - Run affected unit tests plus the KVM integration suites:
    - `cargo test --locked -p falsim-core --test formats -- --nocapture` (x86_64 recorded format parity)
    - `cargo test --locked -p falsim-core --test standalone_virtio -- --nocapture` (standalone VirtIO v2, replay, `cat`/`files`/`shell`)
    - `cargo test --locked -p falsim-core --test cluster_parallel -- --nocapture` (cluster VirtIO v2, snapshots, fault injection, replay)
  - Stage reusable Hotbed artifacts under `/work/` (persists across `hotbed run` calls; `/tmp` does not). Commands detach after 2 minutes; follow up with `hotbed output <id> --wait --timeout 900`.
- **macOS Apple Silicon HVF and nested L2 verification (local only; not in CI)**:
  - Codesign any local `falsim` binary before booting HVF VMs: `codesign --entitlements crates/falsim/entitlements.plist --force -s - target/debug/falsim`.
  - Run `./tools/test-hvf-virtio.sh` to verify L1 HVF VirtIO v2 (blk/console/rng/net/fs, crash/restart, v10 snapshot reopen, replay), L1 standalone (`virtio-console`/`rng`, `cat`/`files`/`shell`), and L1 `nested_kvm=True` + L2 standalone (vGICv3) + L2 2-node cluster + L0 snapshot/restore + `replay(machine="every")`. When `target/hvf-test-artifacts/` is missing artifacts, the script builds `Image`, `initrd`, static musl `falsim-linux-aarch64`, and `busybox.erofs` via `hotbed run --arch arm64` automatically (override paths with `FALSIM_KERNEL`, `FALSIM_INITRD`, `FALSIM_LINUX_BIN`, `FALSIM_TEST_EROFS`).
- **Determinism regression tests**: Whenever we discover anything that breaks determinism (untrapped host counters, unmasked CPU RNG/PMU/WFxT features, IRQ/timer jitter, or snapshot/restore drift), add automated regression tests for both the exact leak and related determinism surfaces across affected platforms (verifying multi-run equivalence and `replay(machine="every")`).
- **Adversarial and boundary tests**: Cover every new stateful path with fault-injection and boundary-crossing tests alongside happy-path tests: post-error usability (verify the live handle still works after a rejected release, crash, or restore), cross-boundary invariants (reboots, clock steps/drift, fork points, `os.fork()`), and restore-vs-`gc` rejection parity on truncated, 1-byte corrupted, trailing-garbage, and count-mismatched inputs.
