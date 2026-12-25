<p align="center">
  <img src="assets/icon.svg" width="80" height="80" alt="Falsim" />
</p>

<h1 align="center">Falsim</h1>

<p align="center">
  <b>Deterministic Linux VMs and multi-node clusters for simulation testing, replay, and branching exploration.</b><br />
  Catch a flaky build, race condition, or distributed-system bug once, then replay it bit-for-bit, inspect it, and branch it.
</p>

<p align="center">
  <a href="docs/tutorial-nix.md">Nix tutorial</a> ·
  <a href="docs/tutorial-container.md">Container tutorial</a> ·
  <a href="docs/design.md">Design</a> ·
  <a href="sdk/README.md">SDKs</a> ·
  <a href="https://github.com/semistrict/falsim/releases">Releases</a>
</p>

Falsim runs Linux workloads and multi-node distributed clusters inside deterministic virtual machines on Linux KVM (`x86_64` and `arm64`) and macOS Apple Silicon (`Hypervisor.framework`, including nested KVM). Every run is a pure function of its inputs: the same seed, schedule, and fault plan produce the same execution every time.

## Features

- **Deterministic single-node and multi-node VMs**: runs real unmodified Linux binaries, containers, and Nix derivations on stock Linux KVM (`x86_64`/`arm64`) and macOS Apple Silicon HVF.
- **Multi-node cluster simulation**: virtual Ethernet switch with deterministic latency, jitter, packet drops, asymmetric partitions, clock skew/drift, crash/restart, VirtIO disk power-loss and torn writes, and nemesis fault injection.
- **Sub-10ms branching exploration**: in-RAM dirty-page checkpointing and parallel coverage-guided exploration (`falsim cluster explore`) with automatic failure deduplication and delta-debugging reproducer minimization.
- **Antithesis SDK compatibility**: built-in universal zero-dependency `/usr/lib/libvoidstar.so` shim, JSONL assertion/property catalog, guidance hill-climbing, v2 coverage leases, and deterministic edge pausing.
- **gRPC control plane and async Python SDK**: drive live clusters programmatically via `falsim cluster serve` and `from falsim import Cluster` (plus SDKs for C, Rust, Go, Python, Java, and shell).
- **Time-travel debugging**: exact replay, `falsim gdb` with reverse debugging, memory blame (`falsim blame`), process/file inspection (`ps`, `cat`, `files`, `shell`), and `.fls` run sharing.

## Install

### Nix

```console
$ nix run github:semistrict/falsim -- --help
$ nix profile install github:semistrict/falsim
```

### Prebuilt releases

Download the platform archive from [GitHub Releases](https://github.com/semistrict/falsim/releases/latest).
The v0.1.0 archives came out before the project was renamed, so their files and the binary in them are called `falsum`.

On Linux, `/dev/kvm` must be readable and writable by your user. On AMD Ryzen and EPYC, run `sudo falsim pmu enable` once after each boot so virtual time can follow retired branches; see [Time inside the VM](docs/pmu.md).

## Quick start

```console
# Check a derivation across thread schedules and find the deciding step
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

# Explore a multi-node cluster spec with coverage guidance and fault injection
$ falsim cluster explore cluster.json --jobs 4 --budget 60s

# Start the gRPC cluster server (used by the Python SDK)
$ falsim cluster serve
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
- `crates/falsim-mapped/`: read-only memory-mapped store index reader.
- `crates/falsim-init/`: guest PID 1 initramfs binary (standalone workspace).
- `guest/linux/`: GPL-2.0-only Linux guest platform patches and configs.
- `proto/`: gRPC protobuf schema (`falsim.cluster.v1`).
- `sdk/`: guest and host SDKs (Python, C, Rust, Go, Java, shell) and `libvoidstar.so`.
- `nix/`: Nix derivations for the guest kernel, initrd, CLI, and checks.
- `docs/`: tutorials, time reference, and design notes.
- `ui/`: the local web UI (TypeScript, TanStack Start).

## Credits

Falsim is an independent open-source hard fork originally based on [Rewind VM](https://github.com/fzakaria/rewindvm) by Farid Zakaria (MIT-licensed engine and GPL-2.0-only Linux guest kernel patches). Falsim contains no proprietary or closed-source code.

### Formerly Falsum

Falsim was called Falsum until December 2026.
To bring an existing setup along:

- To keep using old recordings, which still replay, set `FALSIM_HOME=~/.local/share/falsum`.
  Don't move that directory: runs hold absolute paths into it.
- Rename `FALSUM_*` environment variables to `FALSIM_*`, and `x-falsum` and `falsum.*` keys in Compose files to `x-falsim` and `falsim.*`.
- Rebuild guest programs against the renamed SDK, whose device is `/dev/falsim` and whose control host is `http://falsim`.
- On AMD, run `sudo falsim pmu enable` again.

A few names inside the guest stay `falsum`, because recordings hold them; [the design notes](docs/design.md#names-that-stay-falsum) list them.

## License

| Path            | License                                                                   |
| --------------- | ------------------------------------------------------------------------- |
| `guest/linux/`  | GPL-2.0-only, as Linux is, see [guest/linux/LICENSE](guest/linux/LICENSE) |
| everything else | MIT, see [LICENSE](LICENSE)                                               |
