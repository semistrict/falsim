<!--
Solve one underlying problem per PR. Keep changes well-scoped and verify all
affected surfaces before requesting review.
-->

## Problem

<!-- Explain the problem or goal in a sentence or two. Include expected behavior
and reproduction steps or environment where relevant. -->

## Change

<!-- Explain how this fixes the problem or implements the change. If it spans
multiple surfaces, explain why they belong in the same PR. -->

## Surfaces

<!-- For each line, say "done", or name the specific exemption from
docs/internals/surface-parity.md ("CLI-only interactive command", "local-only;
Hotbed fails closed", "no Web UI view for X", "internal refactor only").
"N/A", "deferred", "separate PR", or a follow-up link is not a reason: every
applicable surface ships in this PR.
Delete this section only when the PR touches no CLI, proto/spec, SDK, backend,
UI, or hypervisor code (for example docs-only or CI-only changes). -->

- CLI (`crates/falsim/src/cmd/`):
- gRPC / proto (`proto/falsim/cluster/v1/cluster.proto`, `cluster_grpc.rs`):
- Python SDK (`sdk/python/falsim/`):
- TypeScript SDK (`sdk/ts/`, when present):
- Declarative spec & Compose (`ClusterSpecFile`, `compose.rs`):
- Hotbed backend (`hotbed_backend.rs`, `sdk/python/falsim/hotbed.py`):
- Web UI (`ui/`):
- Hypervisor backends (x86_64 KVM / ARM64 KVM / macOS HVF):

## Verification

<!-- Describe the focused tests, lint/rule checks, and VM/manual checks you ran
and the observed results for the changed behavior. State anything you could not
check (for example macOS HVF when working on Linux only). "Tests pass" alone is
insufficient. -->
