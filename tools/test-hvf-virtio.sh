#!/usr/bin/env bash
# One-command Apple Silicon HVF + Nested L2 VirtIO verification runner.
# Not wired into CI because CI runners lack Apple Silicon HVF hardware.
#
# Usage:
#   ./tools/test-hvf-virtio.sh
#
# Optional overrides (skip hotbed artifact preparation when already present):
#   FALSUM_KERNEL=/path/to/Image
#   FALSUM_INITRD=/path/to/initrd
#   FALSUM_LINUX_BIN=/path/to/falsum-linux-aarch64
#   FALSUM_TEST_EROFS=/path/to/busybox.erofs
#   FALSUM_DETERMINISM_PROBE_EROFS=/path/to/determinism_probe.erofs
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
  echo "error: test-hvf-virtio.sh requires Apple Silicon macOS (HVF)" >&2
  exit 1
fi

ARTIFACT_DIR="$REPO_ROOT/target/hvf-test-artifacts"
mkdir -p "$ARTIFACT_DIR"

echo "=== Building and signing macOS falsum binary ==="
cargo build --locked -p falsum
FALSUM_BIN="$REPO_ROOT/target/debug/falsum"
codesign --entitlements "$REPO_ROOT/crates/falsum/entitlements.plist" --force -s - "$FALSUM_BIN"

FALSUM_KERNEL="${FALSUM_KERNEL:-$ARTIFACT_DIR/Image}"
FALSUM_INITRD="${FALSUM_INITRD:-$ARTIFACT_DIR/initrd}"
FALSUM_LINUX_BIN="${FALSUM_LINUX_BIN:-$ARTIFACT_DIR/falsum-linux-aarch64}"
FALSUM_TEST_EROFS="${FALSUM_TEST_EROFS:-$ARTIFACT_DIR/busybox.erofs}"
FALSUM_DETERMINISM_PROBE_EROFS="${FALSUM_DETERMINISM_PROBE_EROFS:-$ARTIFACT_DIR/determinism_probe.erofs}"

if [ ! -f "$FALSUM_KERNEL" ] || [ ! -f "$FALSUM_INITRD" ] || [ ! -f "$FALSUM_LINUX_BIN" ] || [ ! -f "$FALSUM_TEST_EROFS" ] || [ ! -f "$FALSUM_DETERMINISM_PROBE_EROFS" ]; then
  if ! command -v hotbed >/dev/null 2>&1; then
    echo "error: missing ARM64 guest artifacts in $ARTIFACT_DIR and hotbed is not on PATH" >&2
    exit 1
  fi
  echo "=== Building ARM64 guest artifacts (Image, initrd, static Linux falsum, busybox.erofs, determinism_probe.erofs) via hotbed ==="
  hotbed run --arch arm64 -- bash -c '
    set -euo pipefail
    nix build .#kernel -o /work/hvf-arm64-kernel
    nix build .#initrd -o /work/hvf-arm64-initrd
    cargo build --locked --release -p falsum --target aarch64-unknown-linux-musl 2>/dev/null || {
      rustup target add aarch64-unknown-linux-musl
      cargo build --locked --release -p falsum --target aarch64-unknown-linux-musl
    }
    rm -rf /work/hvf-busybox-root /work/hvf-busybox.erofs
    mkdir -p /work/hvf-busybox-root/{bin,dev,proc,sys,tmp}
    (cd /work/hvf-busybox-root && cpio -id --quiet < /work/hvf-arm64-initrd/initrd "falsum/tools/busybox" "./falsum/tools/busybox" 2>/dev/null || true)
    mv /work/hvf-busybox-root/falsum/tools/busybox /work/hvf-busybox-root/bin/busybox
    rm -rf /work/hvf-busybox-root/falsum
    for cmd in sh cat echo test ls stat dd od tr ping mkdir rm grep sed sleep basename; do
      ln -sf busybox /work/hvf-busybox-root/bin/$cmd
    done
    mkfs.erofs /work/hvf-busybox.erofs /work/hvf-busybox-root >/dev/null 2>&1
    TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
    cp "$TARGET_DIR/aarch64-unknown-linux-musl/release/falsum" /work/falsum-linux-aarch64
    strip /work/falsum-linux-aarch64 2>/dev/null || true
    rm -rf /work/hvf-det-root /work/determinism_probe.erofs
    mkdir -p /work/hvf-det-root/{dev,proc,sys,tmp}
    cc -O2 -static crates/falsum-core/tests/guest/determinism_probe.c -o /work/hvf-det-root/determinism_probe
    chmod 0755 /work/hvf-det-root/determinism_probe
    mkfs.erofs /work/determinism_probe.erofs /work/hvf-det-root >/dev/null 2>&1
    tar -chzf /work/hvf-artifacts.tar.gz \
      -C /work/hvf-arm64-kernel Image \
      -C /work/hvf-arm64-initrd initrd \
      -C /work falsum-linux-aarch64 hvf-busybox.erofs determinism_probe.erofs
  '
  hotbed run --arch arm64 -- cat /work/hvf-artifacts.tar.gz > "$ARTIFACT_DIR/hvf-artifacts.tar.gz"
  tar -xzf "$ARTIFACT_DIR/hvf-artifacts.tar.gz" -C "$ARTIFACT_DIR"
  mv "$ARTIFACT_DIR/hvf-busybox.erofs" "$FALSUM_TEST_EROFS"
  rm -f "$ARTIFACT_DIR/hvf-artifacts.tar.gz"
fi

export FALSUM_BIN FALSUM_KERNEL FALSUM_INITRD FALSUM_LINUX_BIN FALSUM_TEST_EROFS FALSUM_DETERMINISM_PROBE_EROFS
echo "=== Running Apple Silicon HVF + Nested L2 VirtIO suites ==="
uv run --directory "$REPO_ROOT/sdk/python" python "$REPO_ROOT/tools/hvf_virtio_test.py"
