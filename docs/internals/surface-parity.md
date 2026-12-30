# Surface parity

Falsim is one simulation engine exposed across several surfaces. A recurring defect in this repository is a capability, spec field, or bug fix that lands on one surface and leaves the others behind: a CLI flag missing from gRPC and the SDKs, a `ClusterSpecFile` field silently dropped by Compose or `Cluster._apply_spec()`, or a hypervisor invariant enforced on Linux KVM while macOS HVF drifts. This document is the contract authors, reviewers, `AGENTS.md`, and the automated parity tests hold changes to.

## Surfaces

- **CLI** (`crates/falsim/src/cmd/cluster.rs` and `--node` cluster commands).
- **gRPC control plane** (`proto/falsim/cluster/v1/cluster.proto`, `crates/falsim-core/src/cluster_grpc.rs`).
- **Python SDK** (`sdk/python/falsim/`: `Cluster`, `NodeHandle`, `types.py`, `hotbed.py`, and regenerated `sdk/python/falsim/_proto/`).
- **TypeScript SDK** (`sdk/ts/` when present on the branch).
- **Declarative specs and Compose** (`ClusterSpecFile`, `NodeSpecFile`, `NemesisSpecFile`, `NetworkSpecFile`, `FaultSpecFile` in `crates/falsim-trace/src/cluster.rs`, `crates/falsim-core/src/compose.rs`, and SDK spec/Compose loaders).
- **Hotbed remote backend** (`crates/falsim-core/src/hotbed_backend.rs`, `sdk/python/falsim/hotbed.py`, and `Cluster.to_explore_request()`).
- **Web UI** (`ui/src/server/grpc-client.ts`, `ui/src/server/functions.ts`, `ui/src/routes/`).
- **Hypervisor backends** (Linux x86_64 KVM, Linux ARM64 KVM, and macOS Apple Silicon HVF in `crates/falsim-vmm/src/`).

A new programmatic capability, spec field, fault primitive, or hypervisor behavior ships on every applicable surface in the same PR. A follow-up, "deferred", "later", "separate PR", "next PR in the stack", or "out of scope" is not a way to leave a surface behind: if the work is too large for one PR, split the feature vertically rather than omitting surfaces.

## Allowed exemptions

Leaving a surface untouched requires a concrete reason in the PR's **Surfaces** section, and only these count:

- **CLI-only interactive or host-setup commands**: interactive TTY, GUI, host setup, and packaging commands (`shell`, `gdb`, `doctor`, `pmu`, `generate`, `bugreport`, `build`) stay CLI-only.
- **SDK/gRPC-only interactive orchestration**: reactive orchestration primitives (`signal`, `barrier`, live in-RAM checkpoints, fan-out, live screenshots, zero-port gRPC `Tunnel` inspection streams) may live in the gRPC server and SDKs without a CLI equivalent.
- **Local-only features on the Hotbed backend**: interactive stepping/session controls (`start`, `advance`, `checkpoint`, `rewind`, `inspect` tunnel) and local-host features that explicitly fail-closed when `backend="hotbed"` is selected (for example `corpus_in` / `corpus_out` until the L0 bridge supports them). Silent fallback or silent field drops are never allowed.
- **Platform-bound hypervisor seam**: hardware-specific register, MSR, GIC, VMX/SVM, or EL2 mechanics confined to the lowest `#[cfg(target_os = ...)]` or architecture seam. Cluster orchestration, slice-boundary hooks, restore phases, and validation stay in platform-neutral code so x86_64 KVM, ARM64 KVM, and macOS HVF cannot drift.
- **Web UI lacking the changed view**: a fix or addition for a feature that has no Web UI view yet. Name the missing UI surface explicitly; when a UI view already models the concept (for example forensics, exploration scorecards, or live cluster control), update it in the same PR.
- **Surface absent from the branch**: a surface that does not exist on the target branch (for example `sdk/ts/` prior to merging).
- **Unchanged surface**: the PR changes no user-facing command, proto/spec schema, SDK API, backend contract, UI behavior, or hypervisor behavior for that surface. Name why (for example "internal Rust refactor, no wire or spec change").

An exemption covers only the platform-bound or absent piece; the rest of the change still ships everywhere it applies.

## Single authority and automated parity checks

- **One schema authority**: share `ClusterSpecFile`, `NodeSpecFile`, `NemesisSpecFile`, and a single versioned decoder/validator across CLI, gRPC, Compose, Hotbed, restore, and `falsim gc`. Do not duplicate `match version` blocks or hand-copy field lists without parity test coverage.
- **Proto regeneration**: any edit to `proto/falsim/cluster/v1/cluster.proto` regenerates the checked-in Rust bindings (`crates/falsim-core/src/cluster_proto.rs`), `sdk/python/falsim/_proto/`, and TypeScript proto bindings (when present) in the same commit.
- **Automated parity tests**:
  - Rust unit tests (`crates/falsim-core/src/surface_parity_tests.rs`) verify that `ClusterSpecFile` and `NodeSpecFile` fields round-trip without silent drops through gRPC `StartParams` / `ExploreParams` (sharing the production option builder), Compose (`x-falsim` + native keys + URI export), and `HotbedExploreRequest`.
  - Python SDK unit tests (`sdk/python/tests/test_surface_parity.py`) verify that `cluster.proto` RPCs, streaming modes, and message field schemas stay in sync with `_proto/cluster_grpc.py`, `_proto/cluster_pb2.py`, and `sdk/python/falsim/`, that `Nemesis` / `DiskFaults` / `BranchConfig` match Rust spec structs, and that `Cluster._apply_spec()`, `Cluster.to_spec()`, and `Cluster.to_explore_request()` preserve every `ClusterSpecFile` field (including `corpus_in` / `corpus_out` and Hotbed fail-closed checks).
  - Mechanical convention checks (`tools/check-rules.py` and `tools/check-prose.py`) run in CI on every PR.

## The Surfaces section

Every PR that touches a command, proto/spec contract, SDK, backend, UI, or hypervisor fills in `.github/pull_request_template.md`'s **Surfaces** section: one line per surface saying "done" or naming the specific exemption from the list above. "N/A", a follow-up link, "deferred", or deleting the section for a multi-surface change is not a valid reason.

### Regenerating cluster bindings

Run `PATH=/work/protobuf/bin:$PATH cargo run --locked --manifest-path tools/protobuf/Cargo.toml` from the project root on Hotbed. The generator uses `protoc`, `grpcio-tools` and `grpclib` to write the Rust server and Python bindings. The TypeScript SDK stages the proto during `pnpm run build:sdk`.
