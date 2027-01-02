<p align="center">
  <img src="assets/icon.svg" width="80" height="80" alt="Falsim" />
</p>

<h1 align="center">Falsim</h1>

<p align="center">
  <b>Deterministic Linux VMs and multi-node clusters for simulation testing, replay, and branching exploration.</b><br />
  Catch a flaky build, race condition, or distributed-system bug once, then replay it bit-for-bit, inspect it, and branch it.
</p>

<p align="center">
  <a href="https://falsim.semistrict.com/docs/">Documentation</a> ·
  <a href="docs/agent-quickstart.md">Agent quickstart</a> ·
  <a href="docs/tutorial-nix.md">Nix tutorial</a> ·
  <a href="docs/tutorial-container.md">Container tutorial</a> ·
  <a href="docs/recovery.md">Recovery testing</a> ·
  <a href="docs/design.md">Design</a> ·
  <a href="sdk/README.md">SDKs</a> ·
  <a href="https://github.com/semistrict/falsim/releases">Releases</a>
</p>

Falsim runs Linux workloads and multi-node distributed clusters inside deterministic virtual machines on Linux KVM (`x86_64` and `arm64`) and macOS Apple Silicon (`Hypervisor.framework`, including nested KVM). Every run is a pure function of its inputs: the same seed, schedule, and fault plan produce the same execution every time.

## Features

- **Deterministic single-node and multi-node VMs**: runs real unmodified Linux binaries, containers, and Nix derivations on stock Linux KVM (`x86_64`/`arm64`) and macOS Apple Silicon HVF.
- **Multi-node cluster simulation**: virtual Ethernet switch with deterministic latency, jitter, packet drops, asymmetric partitions, clock skew/drift, crash/restart, VirtIO disk power-loss and torn writes, and nemesis fault injection.
- **Sub-10ms branching exploration**: in-RAM dirty-page checkpointing and parallel coverage-guided exploration (`falsim explore`) with automatic failure deduplication and delta-debugging reproducer minimization.
- **Antithesis SDK compatibility**: built-in universal zero-dependency `/usr/lib/libvoidstar.so` shim, JSONL assertion/property catalog, guidance hill-climbing, v2 coverage leases, and deterministic edge pausing.
- [Rust tests](sdk/README.md#rust-tests-with-cargo-and-nextest) run inside a simulated cluster with `#[falsim_test::test]`. Select cases with `cargo test` or `cargo nextest run`. Use [guided exploration](sdk/README.md#guided-exploration-of-one-rust-test) to search a case locally or on Hotbed.
- **gRPC control plane and TypeScript/Rust SDKs**: drive live clusters programmatically via `falsim serve`, TypeScript (`import { Cluster } from "falsim"`), and Rust (`falsim_test`), with guest libraries for TypeScript, Rust, and C.
- **Time-travel debugging**: exact replay, [retroactive tracing](docs/tracing.md), `falsim gdb` with reverse debugging, memory blame (`falsim blame`), process/file inspection (`ps`, `cat`, `files`, `shell`), and `.fls` run sharing.

## Install

### Falsim for Mac

On Apple Silicon, unzip `Falsim-arm64.zip` from a [native release](https://github.com/semistrict/falsim/releases), move Falsim.app to Applications and open it.
The app includes Studio, the VM server, Linux guest images and disk tools.
Add the bundled CLI to your shell path with

```sh
export PATH="/Applications/Falsim.app/Contents/Resources/bin:$PATH"
```

Run `falsim doctor` from a terminal. Closing the window leaves the server running.
Quitting Falsim stops its workers. The bundled CLI requires the app to be running.
The standalone Mac CLI connects automatically while the app is running.
Set `FALSIM_DESKTOP=1` to require a connection or `FALSIM_DESKTOP=0` to run independently.

Commands keep your terminal's working directory. Studio uses your home directory by default.
To see recordings from a project, quit the app and launch it with
`FALSIM_WORKDIR="$PWD" /Applications/Falsim.app/Contents/MacOS/Falsim` in that project.

### npm / npx

```console
$ npx falsim --help
$ npx falsim doctor
$ npx falsim ui
```

Supports macOS Apple Silicon (`darwin/arm64`) and Linux (`x86_64` and `arm64`).
On first run, `npx falsim` downloads and verifies the prebuilt binary, bundled Linux guest kernel and initramfs, and `erofs-utils` tools into your user cache.

### Nix

```console
$ nix run github:semistrict/falsim -- --help
$ nix profile install github:semistrict/falsim
```

### Prebuilt releases

Download stable platform archives from [GitHub Releases](https://github.com/semistrict/falsim/releases/latest).
Every push to `main` also publishes an immutable Linux (`x86_64` and `aarch64`) prerelease tagged `sha-<short12>` with flat `falsim`, guest kernel, `initrd`, tarballs, `SHA256SUMS`, and `manifest.json`; see [Prebuilt releases and commit snapshots](docs/releases.md) for the exact download URL and SHA-256 verification contract.
The v0.1.0 archives came out before the project was renamed, so their files and the binary in them are called `falsum`.

On Linux, `/dev/kvm` must be readable and writable by your user. On AMD Ryzen and EPYC, run `sudo falsim pmu enable` once after each boot so virtual time can follow retired branches; see [Time inside the VM](docs/pmu.md).

## Quick start

Every job runs as a cluster. A command has one node called `main`.
Use the same commands for a job, a JSON spec or a Compose file.
`falsim ls` lists all recordings together, newest first. Select one by
name, ID, unique ID prefix, or position (`@` for the first, `@2` for the second).
If you used the old CLI, drop the `cluster` word before the command.

```console
# Build and run a Dockerfile or Containerfile deterministically
$ falsim run --dockerfile examples/mylib/Containerfile
$ falsim check --dockerfile examples/mylib/Containerfile

# Run a local Docker image or registry OCI image directly (inherits Entrypoint/Cmd/Env/WorkingDir/User)
$ falsim run --image mylib
$ falsim run --image alpine:3.21 -- /bin/busybox echo hello

# Check a Nix derivation across thread schedules and find the deciding step
$ falsim check --epoch 1790985600 github:semistrict/falsim#mylib

# Run any command in a root filesystem (directory, erofs image, or tar)
$ falsim run --root mylib.tar --cwd /src -- make check

# Verify host capabilities (KVM/HVF, guest kernel/initrd, PMU)
$ falsim doctor

# Inspect, diff, fork, and replay recorded runs
$ falsim ls
$ falsim show <run>
$ falsim events <run> --from 4825 --to 4841
$ falsim cat <run> <step> /path/to/file
$ falsim fork <run> <step> --schedule 2
$ falsim replay <run>

# Run or explore a multi-node cluster from a JSON spec or compose.yaml (including `build:`)
$ falsim run compose.yaml
$ falsim log @                       # all nodes, with prefixes
$ falsim log @ --node api --tail 20
$ falsim events @ --node api
$ falsim net @ --faults
$ falsim replay @ --machine every
$ falsim fork @ --at-ms 200 --schedule 2
$ falsim explore cluster.json --jobs 4 --time-budget 60

# With no guest source, check runs a test script on the host for each trial
$ falsim check --schedules 4 --nemesis -- python3 test.py

# Start the gRPC cluster server (used by the TypeScript SDK and Rust tests)
$ falsim serve
```

## Web UI

A local web app builds clusters, steps live ones, follows explorations and takes failed runs apart. See [ui/README.md](ui/README.md) to run it.

## Develop

```console
$ nix develop                  # toolchain with FALSIM_KERNEL and FALSIM_INITRD set
$ cargo test --workspace
$ cargo clippy --locked --workspace --lib --bins --tests --examples -- -D warnings
$ python3 tools/check-prose.py
```

### Repository layout

- `crates/falsim/`: the `falsim` CLI.
- `crates/falsim-core/`: input images, Nix derivations, cluster orchestration, gRPC server, exploration, and seeking.
- `crates/falsim-vmm/`: deterministic virtual machine monitor (Linux KVM x86_64/ARM64 and macOS HVF), VirtIO devices, and checkpoints.
- `crates/falsim-trace/`: reading and querying run traces, verdicts, and properties.
- `crates/falsim-store/`: content-addressed page store for keyframes and snapshots.
- `crates/falsim-init/`: guest PID 1 initramfs binary (standalone workspace).
- `guest/linux/`: GPL-2.0-only Linux guest platform patches and configs.
- `proto/`: gRPC protobuf schema (`falsim.cluster.v1`).
- `sdk/`: TypeScript, Rust, and C SDKs plus `libvoidstar.so`.
- `nix/`: Nix derivations for the guest kernel, initrd, CLI, and checks.
- `docs/`: tutorials, time reference, and design notes.
- `ui/`: the local web UI (TypeScript, TanStack Start).

## Credits

Falsim is an independent open-source hard fork originally based on [Rewind VM](https://github.com/fzakaria/rewindvm) by Farid Zakaria (MIT-licensed engine and GPL-2.0-only Linux guest kernel patches). Falsim contains no proprietary or closed-source code.

## License

| Path            | License                                                                   |
| --------------- | ------------------------------------------------------------------------- |
| `guest/linux/`  | GPL-2.0-only, as Linux is, see [guest/linux/LICENSE](guest/linux/LICENSE) |
| everything else | MIT, see [LICENSE](LICENSE)                                               |
