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

<!-- Follow docs/internals/surface-parity.md. Keep only affected groups.
Name the interfaces updated and explain any exceptions within each group
(e.g. Vitest adapter only, or Hotbed explicitly rejects a local path).
Ship all applicable changes together. Omit this section if no group changes. -->

- Host orchestration (CLI, gRPC, Python and TypeScript host SDKs)
- Guest orchestration (http://falsim, Python and TypeScript guest SDKs)
- Declarative configuration (specs, Compose, SDK loaders and workloads)
- Execution backends (local and Hotbed)
- Web UI (affected views)
- Engine behavior (x86_64 KVM, ARM64 KVM, macOS HVF, determinism and replay)

## Verification

<!-- Describe the focused tests, lint/rule checks, and VM/manual checks you ran
and the observed results for the changed behavior. State anything you could not
check (for example macOS HVF when working on Linux only). "Tests pass" alone is
insufficient. -->
