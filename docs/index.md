# Documentation

Falsim runs real Linux services in a deterministic cluster. Vary the timing of requests, interrupt a write or isolate a node to find bugs that ordinary tests miss.

## Start here

- [Installation](installation.md) · Set up the CLI and check your host.
- [Agent quickstart](agent-quickstart.md) · Give a coding agent a two-node cluster and a failure to investigate.

## Testing clusters

- [Recovery testing](recovery.md) · Check what survives a crash.
- [Trace a failure](tracing.md) · Add observations to a recorded execution.
- [Live diagnostics](diagnose.md) · Run a command in a disposable copy of a VM.
- [SDKs](../sdk/README.md) · Learn how to write assertions and control a cluster from code.
- [Source mounts](source-mounts.md) · Learn how to change code between runs and fork a writable working tree.

## Tutorials

- [A flaky container test](tutorial-container.md) · Find a race in a C thread pool built with Docker.
- [A flaky Nix build](tutorial-nix.md) · Find the same race in a Nix derivation.
- [Property-based testing](tutorial-properties.md) · Check assertions from inside a guest.
- [Schedule points](tutorial-points.md) · Expose a race between two system calls.
- [Reproducible builds](tutorial-repro.md) · Compare build outputs across seeds and directory orders.
- [Deterministic derivations](tutorial-derivations.md) · Pin a build environment with `inFalsim`.
- [Advanced techniques](tutorial-advanced.md) · Use watchpoints, thread scheduling and run comparisons.

## Case studies

- [Lost output in devenv](case-studies/devenv-task-output-race.md)
- [Nix schema migration hang](case-studies/nix-schema-migration-hang.md)
- [SIGPIPE in Nix](case-studies/nix-gc-closure-sigpipe.md)

## Reference

- [Design](design.md) · See how the VM records runs and explores alternative schedules.
- [Time inside the VM](pmu.md) · Understand virtual clocks and retired branch counters.
- [Nix builds](nix-builds.md) · Explore machine settings and exporting files.
- [Stress tests](stress.md) · Explore workloads, profiling and the nightly runs.
- [Releases](releases.md) · Check the archive formats and verification steps.
- [Probe ordering](internals/probe-ordering.md) · Learn how Falsim schedules guests to reverse the order of named probes.
- [Surface parity](internals/surface-parity.md) · Learn how to keep interfaces consistent when contributing.
