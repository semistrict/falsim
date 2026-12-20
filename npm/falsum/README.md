<p align="center">
  <img src="https://raw.githubusercontent.com/semistrict/falsum/main/assets/icon.png" width="80" height="80" alt="Falsum" />
</p>

<h1 align="center">Falsum</h1>

<p align="center">
  <b>Deterministic Linux VMs and multi-node clusters for simulation testing, replay, and branching exploration.</b><br />
  Catch a flaky build, race condition, or distributed-system bug once, then replay it bit-for-bit, inspect it, and branch it.
</p>

<p align="center">
  <a href="https://github.com/semistrict/falsum/blob/main/docs/tutorial-nix.md">Nix tutorial</a> ·
  <a href="https://github.com/semistrict/falsum/blob/main/docs/tutorial-container.md">Container tutorial</a> ·
  <a href="https://github.com/semistrict/falsum/blob/main/docs/design.md">Design</a> ·
  <a href="https://github.com/semistrict/falsum/blob/main/sdk/README.md">SDKs</a> ·
  <a href="https://github.com/semistrict/falsum/releases">Releases</a>
</p>

Falsum runs Linux workloads and multi-node distributed clusters inside deterministic virtual machines on Linux KVM (`x86_64` and `arm64`) and macOS Apple Silicon (`Hypervisor.framework`, including nested KVM). Every run is a pure function of its inputs: the same seed, schedule, and fault plan produce the same execution every time.

## Features

- **Deterministic single-node and multi-node VMs**: runs real unmodified Linux binaries, containers, and Nix derivations on stock Linux KVM (`x86_64`/`arm64`) and macOS Apple Silicon HVF.
- **Multi-node cluster simulation**: virtual Ethernet switch with deterministic latency, jitter, packet drops, asymmetric partitions, clock skew/drift, crash/restart, VirtIO disk power-loss and torn writes, and nemesis fault injection.
- **Sub-10ms branching exploration**: in-RAM dirty-page checkpointing and parallel coverage-guided exploration (`falsum cluster explore`) with automatic failure deduplication and delta-debugging reproducer minimization.
- **Antithesis SDK compatibility**: built-in universal zero-dependency `/usr/lib/libvoidstar.so` shim, JSONL assertion/property catalog, guidance hill-climbing, v2 coverage leases, and deterministic edge pausing.
- **gRPC control plane and async Python SDK**: drive live clusters programmatically via `falsum cluster serve` and `from falsum import Cluster` (plus SDKs for C, Rust, Go, Python, Java, and shell).
- **Time-travel debugging**: exact replay, `falsum gdb` with reverse debugging, memory blame (`falsum blame`), process/file inspection (`ps`, `cat`, `files`, `shell`), and `.fls` run sharing.

## Install

### npm / npx (prebuilt binary + bundled guest)

```console
$ npx falsum --help
```

### Cargo (crates.io)

```console
$ cargo install falsum
```

### Nix

```console
$ nix run github:semistrict/falsum -- --help
$ nix profile install github:semistrict/falsum
```

### Prebuilt releases

Download the platform archive from [GitHub Releases](https://github.com/semistrict/falsum/releases/latest).

On Linux, `/dev/kvm` must be readable and writable by your user. On AMD Ryzen and EPYC, run `sudo falsum pmu enable` once after each boot so virtual time can follow retired branches; see [Time inside the VM](https://github.com/semistrict/falsum/blob/main/docs/pmu.md).

## Quick start

```console
# Check a derivation across thread schedules and find the deciding step
$ falsum check --epoch 1790985600 github:semistrict/falsum#mylib

# Run any command in a root filesystem (directory, erofs image, or tar)
$ falsum run --root mylib.tar --cwd /src -- make check

# Verify host capabilities (KVM/HVF, guest kernel/initrd, PMU)
$ falsum doctor

# Inspect, diff, fork, and replay recorded runs
$ falsum ls
$ falsum show <run>
$ falsum events <run> --from 4825 --to 4841
$ falsum cat <run> <step> /path/to/file
$ falsum fork <run> <step> --schedule 2
$ falsum replay <run>

# Explore a multi-node cluster spec with coverage guidance and fault injection
$ falsum cluster explore cluster.json --jobs 4 --budget 60s

# Start the gRPC cluster server (used by the Python SDK)
$ falsum cluster serve
```

## Develop

```console
$ nix develop                  # toolchain with FALSUM_KERNEL and FALSUM_INITRD set
$ cargo test --workspace
$ cargo clippy --locked --workspace --lib --bins --tests --examples -- -D warnings
$ python3 tools/check-prose.py
```

### Repository layout

- `crates/falsum/`: the `falsum` CLI.
- `crates/falsum-core/`: input images, Nix derivations, cluster orchestration, gRPC server, exploration, and seeking.
- `crates/falsum-vmm/`: deterministic virtual machine monitor (Linux KVM x86_64/ARM64 and macOS HVF), VirtIO devices, and checkpoints.
- `crates/falsum-trace/`: reading and querying run traces, verdicts, and properties.
- `crates/falsum-store/`: content-addressed page store for keyframes and snapshots.
- `crates/falsum-mapped/`: read-only memory-mapped store index reader.
- `crates/falsum-init/`: guest PID 1 initramfs binary (standalone workspace).
- `guest/linux/`: GPL-2.0-only Linux guest platform patches and configs.
- `proto/`: gRPC protobuf schema (`falsum.cluster.v1`).
- `sdk/`: guest and host SDKs (Python, C, Rust, Go, Java, shell) and `libvoidstar.so`.
- `nix/`: Nix derivations for the guest kernel, initrd, CLI, and checks.
- `docs/`: tutorials, time reference, and design notes.

## Credits

Falsum is an independent open-source hard fork originally based on [Rewind VM](https://github.com/fzakaria/rewindvm) by Farid Zakaria (MIT-licensed engine and GPL-2.0-only Linux guest kernel patches). Falsum contains no proprietary or closed-source code.

## License

| Path            | License                                                                                                          |
| --------------- | ---------------------------------------------------------------------------------------------------------------- |
| `guest/linux/`  | GPL-2.0-only, as Linux is, see [guest/linux/LICENSE](https://github.com/semistrict/falsum/blob/main/guest/linux/LICENSE) |
| everything else | MIT, see [LICENSE](https://github.com/semistrict/falsum/blob/main/LICENSE)                                       |
