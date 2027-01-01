# Prebuilt releases and commit snapshots

Falsim publishes prebuilt Linux binaries, guest kernels, and initramfs images
through GitHub Releases and Nix binary caches so downstream CI jobs and fleet
deployments can fetch pinned commits without compiling Rust or Linux from
source.

## Release channels

| Channel | Tag pattern | Trigger | Marked `latest` | Platforms |
| --- | --- | --- | --- | --- |
| Stable release | `v<VERSION>` (e.g. `v0.3.0`, `v0.3.1`) | Push tag `v*` matching `VERSION` or `npm/falsim/package.json` | Yes when native binaries are built; no when reusing previous binaries | Linux `x86_64`, Linux `aarch64`, Linux kernel debug symbols, macOS `aarch64`, npm (native builds skipped automatically when unchanged) |
| Commit snapshot | `sha-<short12>` (e.g. `sha-3bbcff25f8a6`) | Every push to `main` | No (prerelease) | Linux `x86_64`, Linux `aarch64` |
| Nix binary cache | `https://falsim.cachix.org` | Every push to `main` and `v*` | N/A | Linux `x86_64` and `aarch64` (`.#kernel`, `.#initrd`, `.#release`) |

`<short12>` is the first 12 lowercase hexadecimal characters of the 40-character
Git commit SHA (`${FALSIM_REV:0:12}`), matching the commit hash reported by
`falsim --version`.

## Download URL contract

Both stable releases and commit snapshots use the same GitHub Releases URL
pattern and asset filenames:

```text
https://github.com/semistrict/falsim/releases/download/<tag>/<asset>
```

Where `<tag>` is either `v<VERSION>` or `sha-${FALSIM_REV:0:12}`.

### Assets published on every `main` snapshot and full native `v*` release

Lightweight `v*` releases that reuse previous native binaries (`reused_binaries: true`
in `manifest.json`) upload only `checksums.json` and `manifest.json`; fetch the
binaries, guest images, BPF toolchain archive, and `SHA256SUMS` from the
`binary_release_tag` recorded in `manifest.json`.

| Asset | Arch | Contents |
| --- | --- | --- |
| `falsim-linux-amd64` | `x86_64` | Static musl `falsim` CLI binary (`0755`) |
| `vmlinux-linux-amd64` | `x86_64` | Falsim Linux guest kernel |
| `initrd-linux-amd64` | `x86_64` | Falsim Linux guest initramfs |
| `falsim-x86_64-linux.tar.gz` | `x86_64` | Self-contained bundle (`bin/falsim`, `libexec/falsim`, static `mkfs.erofs`/`dump.erofs`/`tar`, `share/falsim/{vmlinux,initrd}`, man pages, completions) |
| `falsim-bpf-toolchain-linux-amd64.tar.gz` | `x86_64` | Relocatable offline Rust BPF toolchain (`falsim-bpf-toolchain/{bin/{cargo,rustc,bpf-linker},lib/...,vendor/...}`) for `EbpfSpec::RustSource` |
| `falsim-linux-arm64` | `aarch64` | Static musl `falsim` CLI binary (`0755`) |
| `Image-linux-arm64` | `aarch64` | Falsim ARM64 bootable Linux guest kernel image |
| `initrd-linux-arm64` | `aarch64` | Falsim ARM64 Linux guest initramfs |
| `falsim-aarch64-linux.tar.gz` | `aarch64` | Self-contained bundle (`bin/falsim`, `libexec/falsim`, static `mkfs.erofs`/`dump.erofs`/`tar`, `share/falsim/{Image,initrd}`, man pages, completions) |
| `falsim-bpf-toolchain-linux-arm64.tar.gz` | `aarch64` | Relocatable offline Rust BPF toolchain (`falsim-bpf-toolchain/{bin/{cargo,rustc,bpf-linker},lib/...,vendor/...}`) for `EbpfSpec::RustSource` |
| `SHA256SUMS` | all | GNU `sha256sum` manifest covering every binary and archive asset |
| `manifest.json` | all | Machine-readable JSON metadata (`schema_version`, `mode`, `tag`, `version`, `commit`, `short_commit`, `assets: { <name>: { sha256, size } }`) |

Stable `v*` releases with new native builds also publish the Apple Silicon app
`Falsim-arm64.zip`, the standalone CLI `falsim-aarch64-darwin.tar.gz`,
`falsim-debug-x86_64-linux.tar.gz`, `falsim-debug-aarch64-linux.tar.gz`, and
`checksums.json` (used by `npx falsim`).

## Automatic release fetching and caching

Both `falsim-test` and `falsim-core` can download, SHA-256-verify, and cache
matching prebuilt GitHub Release artifacts automatically without custom
download scripts.

### Engine auto-fetch in `falsim-test`

When starting a local `falsim serve` process, `falsim-test` resolves the engine
in this order:

1. `FALSIM_BIN` when set (used verbatim; never touches the network).
2. A `falsim` executable on `PATH` whose `--version` matches `falsim-test`'s
   crate version and that has guest images available (via `FALSIM_KERNEL` /
   `FALSIM_INITRD` or bundled `../share/falsim/{vmlinux|Image,initrd}`).
3. The verified versioned cache at
   `${FALSIM_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/falsim}/releases/v<VERSION>/rust-<platform>/`
   (separate from npm's platform subdirectories so Rust and npm installs and
   cross-architecture CI caches coexist safely).
4. On a cache miss: fetches `manifest.json`, `SHA256SUMS`, and the host
   platform assets from
   `${FALSIM_RELEASE_BASE_URL:-https://github.com/semistrict/falsim/releases/download}/v<VERSION>/`
   (following `reused_binaries: true` -> `binary_release_tag` automatically and
   keeping HTTPS transfers on HTTPS across redirects),
   verifies file sizes and SHA-256 digests against both `manifest.json` and
   `SHA256SUMS`, safely extracts archives on macOS `aarch64`, and promotes the
   staged directory atomically so concurrent test processes share one download.

Supported platforms are Linux `x86_64` (`falsim-linux-amd64`,
`vmlinux-linux-amd64`, `initrd-linux-amd64`), Linux `aarch64`
(`falsim-linux-arm64`, `Image-linux-arm64`, `initrd-linux-arm64`), and macOS
`aarch64` (`falsim-aarch64-darwin.tar.gz`). Explicit `FALSIM_KERNEL` or
`FALSIM_INITRD` overrides remain intact.

### On-demand BPF toolchain auto-fetch in `falsim-core`

When compiling `EbpfSpec::RustSource` (from `falsim-test` or the `falsim` CLI),
`falsim-core` resolves the compiler in this order:

1. `FALSIM_BPF_TOOLCHAIN_DIR` when set (never touches the network).
2. Bundled `<bin>/../share/falsim/bpf-toolchain` when present.
3. Local `rustup` with the pinned nightly, `rust-src`, and `bpf-linker`.
4. On Linux `x86_64` and `aarch64`, the verified cache at
   `${FALSIM_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/falsim}/bpf-toolchain/<tag>/<arch>/`
   (using `v<VERSION>` for tagged releases and `sha-<short12>` for newer
   commit snapshots), fetching and safely extracting
   `falsim-bpf-toolchain-linux-{amd64,arm64}.tar.gz` on cache miss after
   SHA-256 verification.

Recorded replays (`CompareMachine::Every` / `falsim replay`) load persisted
compiled eBPF objects and never invoke the compiler or touch the network.

### Unified cache layout and offline mode

When `FALSIM_EBPF_CACHE_DIR` is unset and `FALSIM_CACHE_DIR` is set (or no
explicit `FALSIM_HOME` is configured), compiled eBPF objects default to
`${FALSIM_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/falsim}/ebpf`, so caching
a single directory (`$FALSIM_CACHE_DIR` or `~/.cache/falsim`) in CI preserves
engine binaries, the BPF toolchain, and compiled eBPF objects together.

Set `FALSIM_OFFLINE=1` to forbid all network downloads (including in `falsim-test`,
`falsim-core`'s Cargo invocation, and the npm launcher); warm caches continue to
verify and run offline, while cold cache misses fail with an actionable error.

## Verification contract

Every release is staged as an invisible GitHub draft until all assets,
`SHA256SUMS`, and `manifest.json` finish uploading, then published atomically.
Once published, a `sha-<short12>` prerelease is immutable and never overwritten
by subsequent workflow runs.

### Shell download and SHA-256 verification (Linux `x86_64`)

Downstream repositories pinning a full commit SHA (such as `PINNED_FALSIM_REV`
in `cladefs`) can fetch and verify the exact commit build directly:

```sh
set -euo pipefail

FALSIM_REV="3bbcff25f8a615534fd0df42b4025972bbe6f1df"
TAG="sha-${FALSIM_REV:0:12}"
BASE_URL="https://github.com/semistrict/falsim/releases/download/${TAG}"
DEST="/work/.hotbed/falsim/${TAG}"

mkdir -p "$DEST"
cd "$DEST"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
curl -fsSLO "${BASE_URL}/falsim-linux-amd64"
curl -fsSLO "${BASE_URL}/vmlinux-linux-amd64"
curl -fsSLO "${BASE_URL}/initrd-linux-amd64"

sha256sum -c --ignore-missing SHA256SUMS
chmod 0755 falsim-linux-amd64

export FALSIM_BIN="${DEST}/falsim-linux-amd64"
export FALSIM_KERNEL="${DEST}/vmlinux-linux-amd64"
export FALSIM_INITRD="${DEST}/initrd-linux-amd64"
```

On Linux `aarch64`, replace the three flat asset names with
`falsim-linux-arm64`, `Image-linux-arm64`, and `initrd-linux-arm64`.
If your caller also needs bundled `mkfs.erofs` and `dump.erofs`, download and
verify `falsim-x86_64-linux.tar.gz` (or `falsim-aarch64-linux.tar.gz`) against
`SHA256SUMS` instead.

To compile `EbpfSpec::RustSource` offline without `rustup`, download and verify
`falsim-bpf-toolchain-linux-amd64.tar.gz` (or `-arm64.tar.gz`), extract it
anywhere (even under a read-only mount), and set `FALSIM_BPF_TOOLCHAIN_DIR` to
the extracted directory (with or without `--strip-components=1`) plus a writable
`FALSIM_EBPF_CACHE_DIR`. Falsim discovers `bin/cargo`, `bin/rustc`,
`bin/bpf-linker`, and `vendor/` automatically with no `LD_LIBRARY_PATH`,
`RUSTUP_HOME`, or `CARGO_HOME` overrides. Cold-cache builds require a system C
linker (`cc` on `PATH`, such as `/usr/bin/cc` from `gcc` or `clang`) to link
host build scripts and proc-macros (`aya-ebpf-macros`); warm cache hits skip
Cargo builds and `cc` (while still probing the toolchain for its cache
fingerprint), and recorded replays use the persisted ELF without either. For a lightweight `v*` release
with `reused_binaries: true`, download both the archive and `SHA256SUMS` from
its `binary_release_tag` in `manifest.json`.

### Structured lookup via `manifest.json` (Hotbed L0 overrides and fleet upgrades)

Tools that pass explicit `(version, url, sha256)` tuples (such as Hotbed L0
overrides or R2 staging scripts) can read `manifest.json`:

```sh
set -euo pipefail

TAG="sha-${FALSIM_REV:0:12}"
BASE_URL="https://github.com/semistrict/falsim/releases/download/${TAG}"
MANIFEST="$(curl -fsSL "${BASE_URL}/manifest.json")"

FALSIM_SHA="$(printf '%s\n' "$MANIFEST" | jq -r '.assets["falsim-linux-amd64"].sha256')"
KERNEL_SHA="$(printf '%s\n' "$MANIFEST" | jq -r '.assets["vmlinux-linux-amd64"].sha256')"
INITRD_SHA="$(printf '%s\n' "$MANIFEST" | jq -r '.assets["initrd-linux-amd64"].sha256')"

hotbed falsim explore --spec spec.json \
  --falsim-override "${TAG},${BASE_URL}/falsim-linux-amd64,${FALSIM_SHA}" \
  --kernel-override "${TAG},${BASE_URL}/vmlinux-linux-amd64,${KERNEL_SHA}" \
  --initrd-override "${TAG},${BASE_URL}/initrd-linux-amd64,${INITRD_SHA}"
```

`manifest.json` also records the full 40-character `commit` so callers can
verify that the tag resolves to the expected full SHA before using the assets.

## Decoupled npm/Rust versions and automatic binary reuse

The npm package (`npm/falsim`, `ui`, `sdk/ts/*`) and the Rust crates
(`VERSION`, `Cargo.toml`, `crates/*`, `sdk/python`) have independent versions:

```sh
./tools/set-version --npm 0.3.1   # bump only npm/UI/TS manifests
./tools/set-version --rust 0.4.0  # bump only VERSION, Cargo, and Python SDK
./tools/set-version 0.4.0         # bump both in lockstep
```

When you push any `v*` tag (matching `VERSION` or `npm/falsim/package.json`),
the `release` workflow automatically finds the latest published full native
`v*` GitHub Release and diffs it against `HEAD`:

1. If no native binary, kernel/initrd, Nix, or protobuf files changed (ignoring
   pure version-string bumps in `VERSION`, `Cargo.toml`, and `Cargo.lock`):
   - `linux-x86_64`, `linux-aarch64`, and `macos-aarch64` are skipped.
   - `publish` fetches and verifies `checksums.json` from that previous native
     release, stamps `"releaseTag"` with the previous tag (for example
     `"v0.3.0"`), and creates a lightweight GitHub Release (`--latest=false` so
     `releases/latest` stays on the release with full platform archives).
   - `publish-npm` builds the Web UI and TypeScript SDK and publishes `falsim`
     to npm via OIDC Trusted Publishing with that `checksums.json`.
2. If any native or protocol file changed (or `force_native_build=true` is set
   on `workflow_dispatch`), the workflow runs the full Linux + macOS build and
   marks the new release `latest`.

At runtime, `npm/falsim/bin/falsim.js` resolves `releaseTag` from
`checksums.json` (falling back to `v<pkg.version>` for older packages), so
users upgrading from `0.3.0` to `0.3.1` reuse their cached `v0.3.0` native
binaries instead of downloading them again.

## Rust packages on crates.io

Install the CLI with `cargo install --locked falsim`. The crate builds the
host executable. Use the matching GitHub release for the guest kernel and
initrd.

Pushing a tag that matches `v<VERSION>` publishes the Rust crates after
the GitHub release succeeds. Snapshots, npm-only tags and manual workflow
runs skip crates.io. The workflow checks all three workspaces before uploading.
The dry run resolves guest init and the Rust SDK locally because their new
versions may still be missing from crates.io. It publishes `falsim-init` and
`falsim-sdk` from their own workspaces first. Cargo then publishes the main
workspace in dependency order, including `falsim-test-macros` and `falsim-test`.

For each new crate, the first upload requires a verified crates.io account
and a token scoped to publishing that crate. In the crate's settings, add
a [trusted publisher](https://crates.io/docs/trusted-publishing) for GitHub
repository `semistrict/falsim`, workflow `release.yml`, with no environment.
Configure this for `falsim-init`, `falsim-store`, `falsim-trace`, `falsim-vmm`,
`falsim-core`, `falsim-ebpf`, `falsim`, `falsim-sdk`, `falsim-test-macros` and `falsim-test`. Later releases use a temporary OIDC token.

## Retention and manual backfill

- **Retention**: Automatic pruning runs after each `main` snapshot publish and
  only deletes `sha-<short12>` prereleases (and their backing `sha-*` tags)
  that are **both** older than **60 days** and outside the **50 newest**
  `sha-*` prereleases. Stable `v*` releases and other tags are never pruned.
- **Manual backfill or dry run**: Trigger the `release` workflow via
  `workflow_dispatch` with `mode=snapshot` (Linux `x86_64` and `aarch64` only)
  or `mode=release` (auto-reuses previous native binaries when unchanged, with
  `force_native_build=true` to rebuild unconditionally) and `publish=false`
  (build and smoke-test only) or `publish=true`.
- **Fallback for unbuilt commits**: Commits from before snapshot publishing was
  enabled, or feature-branch commits not yet on `main`, return HTTP 404 for
  `sha-<short12>`; callers that accept arbitrary commits can fall back to
  building from source and fetching guest artifacts from
  `https://falsim.cachix.org`.
