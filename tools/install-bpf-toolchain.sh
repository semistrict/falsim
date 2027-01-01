#!/usr/bin/env bash
# Install Falsim's pinned Rust BPF toolchain (nightly + rust-src + bpf-linker)
# and an offline Cargo vendor cache for `EbpfSpec::RustSource` compilation.
#
# Usage:
#   tools/install-bpf-toolchain.sh [--vendor-dir /path/to/bpf-vendor]
#
# Environment overrides:
#   FALSIM_BPF_TOOLCHAIN  Nightly toolchain name (default: nightly-2026-10-12)
#   BPF_LINKER_VERSION    bpf-linker crates.io version (default: 0.13.0)
#   FALSIM_BPF_VENDOR_DIR Destination for vendored aya-ebpf/falsim-ebpf crates
set -euo pipefail

TOOLCHAIN="${FALSIM_BPF_TOOLCHAIN:-nightly-2026-10-12}"
LINKER_VERSION="${BPF_LINKER_VERSION:-0.13.0}"
VENDOR_DIR="${FALSIM_BPF_VENDOR_DIR:-}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --vendor-dir)
      VENDOR_DIR="$2"
      shift 2
      ;;
    --toolchain)
      TOOLCHAIN="$2"
      shift 2
      ;;
    --linker-version)
      LINKER_VERSION="$2"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

rustup toolchain install "$TOOLCHAIN" --profile minimal --component rust-src
SYSROOT="$(rustc +"$TOOLCHAIN" --print sysroot)"

# Link bpf-linker against the same LLVM that emits BPF bitcode, with rpath set
# so callers do not need LD_LIBRARY_PATH / DYLD_LIBRARY_PATH overrides.
LLVM_PREFIX="${TMPDIR:-/tmp}/falsim-bpf-llvm-$$"
cleanup() {
  rm -rf "$LLVM_PREFIX"
}
trap cleanup EXIT

mkdir -p "$LLVM_PREFIX/lib"
shopt -s nullglob
case "$(uname -s)" in
  Darwin)
    llvm_libs=("$SYSROOT"/lib/libLLVM*.dylib)
    ;;
  *)
    # Prefer the real shared library (`libLLVM.so.*-rust-*`) over the
    # `libLLVM-*-rust-*.so` linker script stub (`INPUT(libLLVM.so.*)`).
    llvm_libs=("$SYSROOT"/lib/libLLVM.so.*-rust-*)
    if [[ ${#llvm_libs[@]} -eq 0 ]]; then
      llvm_libs=("$SYSROOT"/lib/libLLVM.so.*)
    fi
    ;;
esac
shopt -u nullglob
if [[ ${#llvm_libs[@]} -eq 0 ]]; then
  echo "could not locate libLLVM in $SYSROOT/lib" >&2
  exit 1
fi
case "$(uname -s)" in
  Darwin)
    ln -sfn "${llvm_libs[0]}" "$LLVM_PREFIX/lib/libLLVM.dylib"
    RPATH_FLAG="-C link-arg=-Wl,-rpath,$SYSROOT/lib"
    ;;
  *)
    ln -sfn "${llvm_libs[0]}" "$LLVM_PREFIX/lib/libLLVM.so"
    RPATH_FLAG="-C link-arg=-Wl,-rpath,$SYSROOT/lib"
    ;;
esac

have_linker=0
if command -v bpf-linker >/dev/null 2>&1; then
  linker_ver="$(LD_LIBRARY_PATH="$SYSROOT/lib:${LD_LIBRARY_PATH:-}" bpf-linker --version 2>/dev/null || true)"
  if [[ "$linker_ver" == *" $LINKER_VERSION"* ]]; then
    have_linker=1
  fi
fi

if [[ "$have_linker" -eq 0 ]]; then
  LLVM_PREFIX="$LLVM_PREFIX" RUSTFLAGS="$RPATH_FLAG" \
    cargo +"$TOOLCHAIN" install --locked --debug bpf-linker --version "=$LINKER_VERSION"
fi

if [[ -n "$VENDOR_DIR" ]]; then
  # Resolve relative destination paths before changing directory into STAGE_DIR.
  mkdir -p "$VENDOR_DIR"
  VENDOR_DIR="$(cd "$VENDOR_DIR" && pwd)"
  STAGE_DIR="${TMPDIR:-/tmp}/falsim-bpf-stage-$$"
  mkdir -p "$STAGE_DIR/src" "$STAGE_DIR/falsim-ebpf/src"
  cp "$REPO_ROOT/crates/falsim-core/bpf/Cargo.toml.in" "$STAGE_DIR/Cargo.toml"
  cp "$REPO_ROOT/crates/falsim-core/bpf/Cargo.lock.in" "$STAGE_DIR/Cargo.lock"
  cp "$REPO_ROOT/crates/falsim-core/bpf/src/inline.rs" "$STAGE_DIR/src/inline.rs"
  cp "$REPO_ROOT/crates/falsim-core/bpf/falsim-ebpf/Cargo.toml.in" "$STAGE_DIR/falsim-ebpf/Cargo.toml"
  cp "$REPO_ROOT/crates/falsim-ebpf/src/lib.rs" "$STAGE_DIR/falsim-ebpf/src/lib.rs"
  SYSROOT_MANIFEST="$SYSROOT/lib/rustlib/src/rust/library/Cargo.toml"
  vendor_args=(--locked)
  if [[ -f "$SYSROOT_MANIFEST" ]]; then
    vendor_args+=(--sync "$SYSROOT_MANIFEST")
  fi
  (cd "$STAGE_DIR" && cargo +"$TOOLCHAIN" vendor "${vendor_args[@]}" "$VENDOR_DIR" >/dev/null)
  rm -rf "$STAGE_DIR"
fi

echo "BPF toolchain ready: $TOOLCHAIN (sysroot=$SYSROOT, bpf-linker=$LINKER_VERSION)"
if [[ -n "$VENDOR_DIR" ]]; then
  echo "BPF offline vendor cache ready: $VENDOR_DIR"
fi
