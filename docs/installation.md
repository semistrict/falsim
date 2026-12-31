# Installation

Use an Apple Silicon Mac or a Linux host with KVM on x86_64 or ARM64. The code under test runs in Linux guests on either host.

## Check the host

With pnpm installed, run the CLI directly from the package registry. The first invocation downloads and verifies the binary, guest kernel, initramfs and disk tools.

```sh
pnpm dlx falsim doctor
```

On Linux, your user needs read and write access to `/dev/kvm`. If you are inside a VM, the host needs to expose nested virtualization. On AMD Ryzen and EPYC, see [Time inside the VM](pmu.md) for the counter setup after each boot.

## Run a Linux command

This downloads an Alpine image and runs a single node. Look for `hello` in its output.

```sh
pnpm dlx falsim run --image alpine:3.21 -- /bin/busybox echo hello
```

The other guides use `falsim` for a CLI on your path. You can substitute `pnpm dlx falsim` for it. Keep the same working directory when inspecting recordings.

## Other ways to install

- On Apple Silicon, download `Falsim-arm64.zip` from [GitHub Releases](https://github.com/semistrict/falsim/releases), move the app to Applications and open it. The bundled CLI needs the app running. See the [Mac setup](../README.md#falsim-for-mac) for the shell path.
- With Nix, run `nix profile install github:semistrict/falsim`.
- For offline use, see the [prebuilt archives and verification steps](releases.md).

## Try a cluster

The [agent quickstart](agent-quickstart.md) uses a client and server to investigate failures under network partitions and crashes. You can run the commands yourself or hand the investigation to a coding agent.
