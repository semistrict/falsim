#!/usr/bin/env bash
# One-command Apple Silicon HVF + Nested L2 VirtIO verification runner.
# Not wired into CI because CI runners lack Apple Silicon HVF hardware.
#
# Usage:
#   ./tools/test-hvf-virtio.sh
#
# Optional overrides (skip hotbed artifact preparation when already present):
#   FALSIM_KERNEL=/path/to/Image
#   FALSIM_INITRD=/path/to/initrd
#   FALSIM_LINUX_BIN=/path/to/falsim-linux-aarch64
#   FALSIM_TEST_EROFS=/path/to/busybox.erofs
#   FALSIM_DETERMINISM_PROBE_EROFS=/path/to/determinism_probe.erofs
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
  echo "error: test-hvf-virtio.sh requires Apple Silicon macOS (HVF)" >&2
  exit 1
fi

ARTIFACT_DIR="$REPO_ROOT/target/hvf-test-artifacts"
mkdir -p "$ARTIFACT_DIR"

echo "=== Building and signing macOS falsim binary ==="
cargo build --locked -p falsim
FALSIM_BIN="$REPO_ROOT/target/debug/falsim"
codesign --entitlements "$REPO_ROOT/crates/falsim/entitlements.plist" --force -s - "$FALSIM_BIN"

FALSIM_KERNEL="${FALSIM_KERNEL:-$ARTIFACT_DIR/Image}"
FALSIM_INITRD="${FALSIM_INITRD:-$ARTIFACT_DIR/initrd}"
FALSIM_LINUX_BIN="${FALSIM_LINUX_BIN:-$ARTIFACT_DIR/falsim-linux-aarch64}"
FALSIM_TEST_EROFS="${FALSIM_TEST_EROFS:-$ARTIFACT_DIR/busybox.erofs}"
FALSIM_DETERMINISM_PROBE_EROFS="${FALSIM_DETERMINISM_PROBE_EROFS:-$ARTIFACT_DIR/determinism_probe.erofs}"

if [ ! -f "$FALSIM_KERNEL" ] || [ ! -f "$FALSIM_INITRD" ] || [ ! -f "$FALSIM_LINUX_BIN" ] || [ ! -f "$FALSIM_TEST_EROFS" ] || [ ! -f "$FALSIM_DETERMINISM_PROBE_EROFS" ]; then
  if ! command -v hotbed >/dev/null 2>&1; then
    echo "error: missing ARM64 guest artifacts in $ARTIFACT_DIR and hotbed is not on PATH" >&2
    exit 1
  fi
  echo "=== Building ARM64 guest artifacts (Image, initrd, static Linux falsim, busybox.erofs, determinism_probe.erofs) via hotbed ==="
  hotbed run --arch arm64 -- bash -c '
    set -euo pipefail
    nix build .#kernel -o /work/hvf-arm64-kernel
    nix build .#initrd -o /work/hvf-arm64-initrd
    cargo build --locked --release -p falsim --target aarch64-unknown-linux-musl 2>/dev/null || {
      rustup target add aarch64-unknown-linux-musl
      cargo build --locked --release -p falsim --target aarch64-unknown-linux-musl
    }
    rm -rf /work/hvf-busybox-root /work/hvf-busybox.erofs
    mkdir -p /work/hvf-busybox-root/{bin,dev,proc,sys,tmp}
    (cd /work/hvf-busybox-root && cpio -id --quiet < /work/hvf-arm64-initrd/initrd "falsim/tools/busybox" "./falsim/tools/busybox" 2>/dev/null || true)
    mv /work/hvf-busybox-root/falsim/tools/busybox /work/hvf-busybox-root/bin/busybox
    rm -rf /work/hvf-busybox-root/falsim
    for cmd in sh cat echo test ls stat dd od tr ping mkdir rm grep sed sleep basename; do
      ln -sf busybox /work/hvf-busybox-root/bin/$cmd
    done
    mkfs.erofs -b4096 /work/hvf-busybox.erofs /work/hvf-busybox-root >/dev/null 2>&1
    TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
    cp "$TARGET_DIR/aarch64-unknown-linux-musl/release/falsim" /work/falsim-linux-aarch64
    strip /work/falsim-linux-aarch64 2>/dev/null || true
    rm -rf /work/hvf-det-root /work/determinism_probe.erofs
    mkdir -p /work/hvf-det-root/{dev,proc,sys,tmp}
    cc -O2 -static crates/falsim-core/tests/guest/determinism_probe.c -o /work/hvf-det-root/determinism_probe
    chmod 0755 /work/hvf-det-root/determinism_probe
    mkfs.erofs -b4096 /work/determinism_probe.erofs /work/hvf-det-root >/dev/null 2>&1
    tar -chzf /work/hvf-artifacts.tar.gz \
      -C /work/hvf-arm64-kernel Image \
      -C /work/hvf-arm64-initrd initrd \
      -C /work falsim-linux-aarch64 hvf-busybox.erofs determinism_probe.erofs
  '
  hotbed run --arch arm64 -- cat /work/hvf-artifacts.tar.gz > "$ARTIFACT_DIR/hvf-artifacts.tar.gz"
  tar -xzf "$ARTIFACT_DIR/hvf-artifacts.tar.gz" -C "$ARTIFACT_DIR"
  mv "$ARTIFACT_DIR/hvf-busybox.erofs" "$FALSIM_TEST_EROFS"
  rm -f "$ARTIFACT_DIR/hvf-artifacts.tar.gz"
fi

export FALSIM_BIN FALSIM_KERNEL FALSIM_INITRD FALSIM_LINUX_BIN FALSIM_TEST_EROFS FALSIM_DETERMINISM_PROBE_EROFS
echo "=== Building TypeScript SDK and running Apple Silicon HVF + Nested L2 VirtIO suites ==="
pnpm run build:sdk
node "$REPO_ROOT/tools/hvf-virtio-test.mjs"
