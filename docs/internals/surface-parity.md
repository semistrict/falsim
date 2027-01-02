# Surface parity

Ship a change across the interfaces that share its behavior in the same PR.
Start with where the operation runs and who calls it. A change can affect
several groups. Within each affected group, keep the meaning of inputs,
defaults, results and errors consistent. Each language can use its own idioms.
One way to perform an operation per interface is enough. For example,
an SDK that accepts a node on `Cluster` can offer a `NodeHandle` shortcut
when useful. Keep existing shortcuts consistent with the underlying operation.

## Which groups apply?

### Host orchestration

Programmatic host operations such as replay and recording inspection belong
in the CLI (`crates/falsim/src/cmd/`), the [cluster gRPC service](../../proto/falsim/cluster/v1/cluster.proto)
and the Python and TypeScript host SDKs (`sdk/python/falsim/` and `sdk/ts/sdk/`).
Keep the server in `crates/falsim-core/src/cluster_grpc.rs` and the affected
`Cluster` and `NodeHandle` methods in sync.

Interactive terminals, host setup and packaging can stay CLI-only. Live
checkpoints, screenshots and inspection tunnels can stay in gRPC and the
host SDKs without a CLI command. A host operation needs no guest equivalent.

### Guest orchestration

Tests inside the VM control the simulation through `http://falsim`. Keep
the [guest control handler](../../crates/falsim-core/src/guest_control.rs),
[Python guest SDK](../../sdk/python/falsim/guest.py) and
[TypeScript guest SDK](../../sdk/ts/guest/src/control.ts) in sync for shared
operations such as `sim.network` and `sim.fork`. Keep host paths private.

A guest control needs no matching CLI flag, host RPC, host SDK method or UI
button. For example, a guest can partition a link during a test. The host
can still launch the test and inspect the recorded events without a second
partition API. If a change also alters a scheduled fault or recorded event,
follow the rules for those consumers too.

Language and framework integrations can stay in their ecosystem. A Vitest
adapter needs no Python counterpart, and a pytest fixture needs no TypeScript
counterpart. This exception covers the adapter only. Apply the relevant
groups to any shared operation it introduces. For guest instrumentation,
check the [language libraries](../../sdk/README.md) that implement the
changed protocol.

### Declarative configuration

Use the spec types in `crates/falsim-trace/src/cluster.rs` as the authority
for cluster, node, network, nemesis and fault fields. Preserve each applicable
field through JSON, Compose (`crates/falsim-core/src/compose.rs`), SDK
loaders and exporters, TypeScript workload definitions and the operations
that consume it. Test round trips for hand-maintained mappings. For example,
exploration corpus paths apply to exploration. Interactive start does not
consume them. A live operation alone needs no spec field.

### Execution backends

For operations offered locally and on Hotbed, preserve the same options and
results through each supported entry point. Check the Rust CLI and
`crates/falsim-core/src/hotbed_backend.rs`, Python `hotbed.py` and
`Cluster.to_explore_request()`, and TypeScript `hotbed.ts` and
`Cluster.toExploreRequest()`. The Hotbed bridge accepts declarative run
and exploration requests. It does not need a remote implementation of
local session controls such as stepping, checkpointing or inspection tunnels.

When a caller selects Hotbed, explicitly reject unsupported operations and
local-only inputs such as host source mounts before dispatch. Never silently
discard a field or fall back to local execution.

### Web UI

Update existing views that expose the changed behavior, including their
server adapters in `ui/src/server/`. For example, a new node setting that
Studio edits must survive loading and saving a spec. A new API alone does
not require a new view. See the [view list](../../ui/README.md).

### Engine behavior

Keep shared simulation behavior, determinism and replay consistent across
Linux x86_64 KVM, Linux ARM64 KVM and macOS Apple Silicon HVF. Keep
orchestration, slice boundaries, validation and restore phases in common
code. Only hardware-specific mechanics belong in platform-specific code.
An internal engine fix needs no new public API.

Storage and snapshot formats are unstable and can change in incompatible
ways between versions. Share the single decoder and validator for each
persisted format between restore and `falsim gc`. Reject malformed artifacts
consistently. For determinism fixes, test the original failure and related
cases across affected platforms with repeated runs and `replay(machine="every")`.

## Changing the cluster proto

For any edit to `proto/falsim/cluster/v1/cluster.proto`, run
`PATH=/work/protobuf/bin:$PATH cargo run --locked --manifest-path tools/protobuf/Cargo.toml`
from the repository root on Hotbed. Commit the regenerated Rust server
(`crates/falsim-core/src/cluster_proto.rs`) and Python bindings
(`sdk/python/falsim/_proto/`) with the proto change.

The TypeScript SDK and Web UI load the proto at runtime. Update affected
handwritten methods, types and client mappings. Run `pnpm run build:sdk`
to stage the SDK and proto under `npm/falsim/` for packaging.

## Checking parity

- [Rust tests](../../crates/falsim-core/src/surface_parity_tests.rs) check
  start and exploration parameter decoding, Compose conversion and Hotbed
  request serialization.
- [Python tests](../../sdk/python/tests/test_surface_parity.py) compare
  protobuf descriptors, SDK references and selected Rust and Python types,
  and exercise spec round trips.
- [TypeScript tests](../../sdk/ts/sdk/test/sdk.test.ts) cover selected wire
  types, SDK calls and Hotbed requests. The [Python guest tests](../../sdk/python/tests/test_guest.py)
  and [TypeScript guest tests](../../sdk/ts/guest/test/guest.test.ts)
  exercise guest clients.

These checks cover specific paths. Exercise affected operations end-to-end,
including rejection of unsupported inputs. Follow the [repository verification
instructions](../../AGENTS.md#verification-before-review-or-merge) for lint,
platform and replay checks.

## Reporting scope

In the [PR template](../../.github/pull_request_template.md), keep one line
per affected group. Name the interfaces updated and explain exceptions within
that group, such as a CLI-only setup command. Omit the section when no group
changes, for example on a docs-only PR. A follow-up PR cannot substitute for
an applicable change. If necessary, split the feature into smaller changes
that each work across their affected interfaces.
