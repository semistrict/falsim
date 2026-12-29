# Prebuilt releases and commit snapshots

Falsim publishes prebuilt Linux binaries, guest kernels, and initramfs images
through GitHub Releases and Nix binary caches so downstream CI jobs and fleet
deployments can fetch pinned commits without compiling Rust or Linux from
source.

## Release channels

| Channel | Tag pattern | Trigger | Marked `latest` | Platforms |
| --- | --- | --- | --- | --- |
| Stable release | `v<VERSION>` (e.g. `v0.2.0`) | Push tag `v*` matching `VERSION` | Yes | Linux `x86_64`, Linux `aarch64`, Linux kernel debug symbols, macOS `aarch64`, npm |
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

### Assets published on every `main` snapshot and `v*` release

| Asset | Arch | Contents |
| --- | --- | --- |
| `falsim-linux-amd64` | `x86_64` | Static musl `falsim` CLI binary (`0755`) |
| `vmlinux-linux-amd64` | `x86_64` | Falsim Linux guest kernel |
| `initrd-linux-amd64` | `x86_64` | Falsim Linux guest initramfs |
| `falsim-x86_64-linux.tar.gz` | `x86_64` | Self-contained bundle (`bin/falsim`, `libexec/falsim`, static `mkfs.erofs`/`dump.erofs`/`tar`, `share/falsim/{vmlinux,initrd}`, man pages, completions) |
| `falsim-linux-arm64` | `aarch64` | Static musl `falsim` CLI binary (`0755`) |
| `Image-linux-arm64` | `aarch64` | Falsim ARM64 bootable Linux guest kernel image |
| `initrd-linux-arm64` | `aarch64` | Falsim ARM64 Linux guest initramfs |
| `falsim-aarch64-linux.tar.gz` | `aarch64` | Self-contained bundle (`bin/falsim`, `libexec/falsim`, static `mkfs.erofs`/`dump.erofs`/`tar`, `share/falsim/{Image,initrd}`, man pages, completions) |
| `SHA256SUMS` | all | GNU `sha256sum` manifest covering every binary and archive asset |
| `manifest.json` | all | Machine-readable JSON metadata (`schema_version`, `mode`, `tag`, `version`, `commit`, `short_commit`, `assets: { <name>: { sha256, size } }`) |

Stable `v*` releases additionally publish `falsim-aarch64-darwin.tar.gz`,
`falsim-debug-x86_64-linux.tar.gz`, `falsim-debug-aarch64-linux.tar.gz`, and
`checksums.json` (used by `npx falsim`).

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

## Retention and manual backfill

- **Retention**: Automatic pruning runs after each `main` snapshot publish and
  only deletes `sha-<short12>` prereleases (and their backing `sha-*` tags)
  that are **both** older than **60 days** and outside the **50 newest**
  `sha-*` prereleases. Stable `v*` releases and other tags are never pruned.
- **Manual backfill or dry run**: Trigger the `release` workflow via
  `workflow_dispatch` with `mode=snapshot` (Linux `x86_64` and `aarch64` only)
  or `mode=release` (full Linux + macOS + npm) and `publish=false` (build and
  smoke-test only) or `publish=true`.
- **Fallback for unbuilt commits**: Commits from before snapshot publishing was
  enabled, or feature-branch commits not yet on `main`, return HTTP 404 for
  `sha-<short12>`; callers that accept arbitrary commits can fall back to
  building from source and fetching guest artifacts from
  `https://falsim.cachix.org`.
