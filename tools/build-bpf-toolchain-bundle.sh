#!/usr/bin/env bash
# Build a self-contained, relocatable Rust BPF toolchain bundle (directory
# and/or `.tar.gz` archive) for offline `EbpfSpec::RustSource` compilation
# without `rustup`, network access, or `LD_LIBRARY_PATH` overrides.
#
# Host prerequisite for cold-cache compilations: a system C linker (`cc` on
# `PATH`, such as `/usr/bin/cc` from `gcc` or `clang`) to link host build
# scripts and proc-macros (`aya-ebpf-macros`). Warm `FALSIM_EBPF_CACHE_DIR`
# hits skip Cargo builds and `cc` (while still probing the toolchain for its
# cache fingerprint); recorded replays use the persisted ELF without either.
#
# Archive layout (single top-level directory `falsim-bpf-toolchain/`):
#   falsim-bpf-toolchain/.falsim-bpf-toolchain
#   falsim-bpf-toolchain/bin/{cargo,rustc,bpf-linker}
#   falsim-bpf-toolchain/lib/{libLLVM*,librustc_driver*,rustlib/...}
#   falsim-bpf-toolchain/vendor/...
#
# Usage:
#   tools/build-bpf-toolchain-bundle.sh --out-tar dist/falsim-bpf-toolchain-linux-amd64.tar.gz [--verify]
#   tools/build-bpf-toolchain-bundle.sh --out-dir /path/to/bpf-toolchain [--verify]
#
# Environment overrides:
#   FALSIM_BPF_TOOLCHAIN  Pinned nightly toolchain (default: nightly-2026-10-12)
#   BPF_LINKER_VERSION    bpf-linker crates.io version (default: 0.13.0)
set -euo pipefail

TOOLCHAIN="${FALSIM_BPF_TOOLCHAIN:-nightly-2026-10-12}"
LINKER_VERSION="${BPF_LINKER_VERSION:-0.13.0}"
OUT_DIR=""
OUT_TAR=""
PREBUILT_VENDOR_DIR=""
SKIP_INSTALL=0
VERIFY=0
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
BUNDLE_MARKER=".falsim-bpf-toolchain"

usage() {
  cat >&2 <<'EOF'
Usage: tools/build-bpf-toolchain-bundle.sh [options]

Options:
  --out-dir DIR          Write the unpacked relocatable toolchain to DIR
  --out-tar PATH         Write a .tar.gz archive (top-level falsim-bpf-toolchain/) to PATH
  --toolchain NAME       Pinned nightly toolchain (default: nightly-2026-10-12)
  --linker-version VER   bpf-linker version (default: 0.13.0)
  --vendor-dir DIR       Reuse an existing offline vendor directory instead of running cargo vendor
  --skip-install         Do not run rustup toolchain install (assume toolchain + rust-src exist)
  --verify               Relocate the built bundle to a fresh read-only dir and compile aya_full_detector.rs offline
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      OUT_DIR="${2:?--out-dir requires a path}"
      shift 2
      ;;
    --out-tar)
      OUT_TAR="${2:?--out-tar requires a path}"
      shift 2
      ;;
    --toolchain)
      TOOLCHAIN="${2:?--toolchain requires a value}"
      shift 2
      ;;
    --linker-version)
      LINKER_VERSION="${2:?--linker-version requires a value}"
      shift 2
      ;;
    --vendor-dir)
      PREBUILT_VENDOR_DIR="${2:?--vendor-dir requires a path}"
      shift 2
      ;;
    --skip-install)
      SKIP_INSTALL=1
      shift
      ;;
    --verify)
      VERIFY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [[ -z "$OUT_DIR" && -z "$OUT_TAR" ]]; then
  echo "at least one of --out-dir or --out-tar is required" >&2
  usage
  exit 2
fi

resolve_abs() {
  local target="$1"
  if [[ -z "$target" || "$target" == "/" ]]; then
    echo "refusing unsafe output path: '$target'" >&2
    return 1
  fi
  while [[ "$target" == */ ]]; do
    target="${target%/}"
  done
  if [[ -z "$target" ]]; then
    echo "refusing unsafe output path: '/'" >&2
    return 1
  fi
  local parent base abs_parent
  parent="$(dirname "$target")"
  base="$(basename "$target")"
  if [[ -z "$base" || "$base" == "." || "$base" == ".." ]]; then
    echo "refusing unsafe output path: '$1'" >&2
    return 1
  fi
  mkdir -p "$parent"
  abs_parent="$(cd "$parent" && pwd -P)"
  if [[ -z "$abs_parent" || "$abs_parent" != /* ]]; then
    echo "failed to resolve parent directory for '$1'" >&2
    return 1
  fi
  if [[ "$abs_parent" == "/" ]]; then
    printf '/%s\n' "$base"
  else
    printf '%s/%s\n' "$abs_parent" "$base"
  fi
}

if [[ -n "$OUT_DIR" ]]; then
  OUT_DIR="$(resolve_abs "$OUT_DIR")"
fi
if [[ -n "$OUT_TAR" ]]; then
  OUT_TAR="$(resolve_abs "$OUT_TAR")"
fi

# Validate both destinations up front before touching either path.
if [[ -n "$OUT_DIR" && -n "$OUT_TAR" ]]; then
  if [[ "$OUT_TAR" == "$OUT_DIR" || "$OUT_TAR" == "$OUT_DIR/"* || "$OUT_DIR" == "$OUT_TAR/"* ]]; then
    echo "refusing overlapping --out-dir ($OUT_DIR) and --out-tar ($OUT_TAR)" >&2
    exit 1
  fi
fi

if [[ -n "$OUT_TAR" && -d "$OUT_TAR" ]]; then
  echo "--out-tar points to an existing directory: $OUT_TAR" >&2
  exit 1
fi

if [[ -n "$OUT_DIR" && ( -e "$OUT_DIR" || -L "$OUT_DIR" ) ]]; then
  if [[ -L "$OUT_DIR" || ! -d "$OUT_DIR" ]]; then
    echo "refusing to overwrite non-directory --out-dir: $OUT_DIR" >&2
    exit 1
  fi
  if [[ ! -f "$OUT_DIR/$BUNDLE_MARKER" ]]; then
    out_dir_entries="$(ls -Aq "$OUT_DIR")"
    if [[ -n "$out_dir_entries" ]]; then
      echo "refusing to overwrite populated unmanaged directory --out-dir: $OUT_DIR" >&2
      exit 1
    fi
  fi
fi

if [[ -n "$PREBUILT_VENDOR_DIR" ]]; then
  if [[ ! -d "$PREBUILT_VENDOR_DIR" ]]; then
    echo "--vendor-dir does not exist: $PREBUILT_VENDOR_DIR" >&2
    exit 1
  fi
  PREBUILT_VENDOR_DIR="$(cd "$PREBUILT_VENDOR_DIR" && pwd -P)"
fi

if [[ "$SKIP_INSTALL" -eq 0 ]]; then
  rustup toolchain install "$TOOLCHAIN" --profile minimal --component rust-src
fi

SYSROOT="$(rustc +"$TOOLCHAIN" --print sysroot)"
HOST_TRIPLE="$(rustc +"$TOOLCHAIN" -vV | awk '/^host:/ { print $2 }')"
if [[ -z "$HOST_TRIPLE" ]]; then
  echo "could not determine rustc host triple for $TOOLCHAIN" >&2
  exit 1
fi
if [[ ! -d "$SYSROOT/lib/rustlib/src/rust/library/core" ]]; then
  echo "missing rust-src component in $SYSROOT" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/falsim-bpf-bundle.XXXXXX")"
OUT_DIR_TMP=""
OUT_DIR_BACKUP=""
OUT_DIR_BACKUP_KIND=""
OUT_DIR_SWAPPED=0
COMMIT_COMPLETE=0
OUT_TAR_TMP=""
cleanup() {
  # Roll back --out-dir if interrupted or if a subsequent --out-tar commit fails.
  if [[ "$COMMIT_COMPLETE" -eq 0 && "$OUT_DIR_SWAPPED" -eq 1 && -n "$OUT_DIR" ]]; then
    if [[ -d "$OUT_DIR" && -f "$OUT_DIR/$BUNDLE_MARKER" ]]; then
      chmod -R u+w "$OUT_DIR" 2>/dev/null || true
      rm -rf "$OUT_DIR" 2>/dev/null || true
    fi
    if [[ -n "$OUT_DIR_BACKUP" && -e "$OUT_DIR_BACKUP" && ! -e "$OUT_DIR" ]]; then
      mv "$OUT_DIR_BACKUP" "$OUT_DIR" 2>/dev/null || true
      OUT_DIR_BACKUP=""
      OUT_DIR_BACKUP_KIND=""
    fi
  elif [[ "$COMMIT_COMPLETE" -eq 0 && -n "$OUT_DIR_BACKUP" && -e "$OUT_DIR_BACKUP" && -n "$OUT_DIR" && ! -e "$OUT_DIR" ]]; then
    mv "$OUT_DIR_BACKUP" "$OUT_DIR" 2>/dev/null || true
    OUT_DIR_BACKUP=""
    OUT_DIR_BACKUP_KIND=""
  fi
  # Restore write bits on any read-only verify copy before deleting temp paths.
  chmod -R u+w "$WORK_DIR" 2>/dev/null || true
  rm -rf "$WORK_DIR"
  if [[ -n "$OUT_DIR_TMP" && -e "$OUT_DIR_TMP" ]]; then
    chmod -R u+w "$OUT_DIR_TMP" 2>/dev/null || true
    rm -rf "$OUT_DIR_TMP"
  fi
  if [[ "$COMMIT_COMPLETE" -eq 1 && -n "$OUT_DIR_BACKUP" && -e "$OUT_DIR_BACKUP" ]]; then
    if [[ "$OUT_DIR_BACKUP_KIND" == "managed" && -f "$OUT_DIR_BACKUP/$BUNDLE_MARKER" ]]; then
      chmod -R u+w "$OUT_DIR_BACKUP" 2>/dev/null || true
      rm -rf "$OUT_DIR_BACKUP"
    elif [[ "$OUT_DIR_BACKUP_KIND" == "empty" ]]; then
      rmdir "$OUT_DIR_BACKUP" 2>/dev/null || true
    fi
  fi
  if [[ -n "$OUT_TAR_TMP" && -e "$OUT_TAR_TMP" ]]; then
    rm -f "$OUT_TAR_TMP"
  fi
}
trap cleanup EXIT

BUNDLE_ROOT="$WORK_DIR/falsim-bpf-toolchain"
mkdir -p \
  "$BUNDLE_ROOT/bin" \
  "$BUNDLE_ROOT/lib/rustlib/$HOST_TRIPLE/lib" \
  "$BUNDLE_ROOT/lib/rustlib/src"

cat > "$BUNDLE_ROOT/$BUNDLE_MARKER" <<EOF
toolchain=$TOOLCHAIN
host=$HOST_TRIPLE
bpf_linker=$LINKER_VERSION
EOF

# 1. Copy cargo and rustc binaries (already linked with $ORIGIN/../lib / @loader_path/../lib).
cp -pL "$SYSROOT/bin/cargo" "$BUNDLE_ROOT/bin/cargo"
cp -pL "$SYSROOT/bin/rustc" "$BUNDLE_ROOT/bin/rustc"
chmod 0755 "$BUNDLE_ROOT/bin/cargo" "$BUNDLE_ROOT/bin/rustc"

# 2. Copy shared runtime libraries (libLLVM and librustc_driver).
OS_NAME="$(uname -s)"
LLVM_PREFIX="$WORK_DIR/llvm-prefix"
mkdir -p "$LLVM_PREFIX/lib"

shopt -s nullglob
case "$OS_NAME" in
  Darwin)
    llvm_libs=("$SYSROOT"/lib/libLLVM*.dylib)
    driver_libs=("$SYSROOT"/lib/librustc_driver*.dylib)
    if [[ ${#llvm_libs[@]} -eq 0 ]]; then
      echo "could not locate libLLVM*.dylib in $SYSROOT/lib" >&2
      exit 1
    fi
    ln -sfn "${llvm_libs[0]}" "$LLVM_PREFIX/lib/libLLVM.dylib"
    RPATH_ARG="-Wl,-rpath,@loader_path/../lib"
    ;;
  *)
    llvm_libs=("$SYSROOT"/lib/libLLVM.so.*-rust-*)
    if [[ ${#llvm_libs[@]} -eq 0 ]]; then
      llvm_libs=("$SYSROOT"/lib/libLLVM.so.*)
    fi
    driver_libs=("$SYSROOT"/lib/librustc_driver*.so)
    if [[ ${#llvm_libs[@]} -eq 0 ]]; then
      echo "could not locate libLLVM.so.* in $SYSROOT/lib" >&2
      exit 1
    fi
    ln -sfn "${llvm_libs[0]}" "$LLVM_PREFIX/lib/libLLVM.so"
    RPATH_ARG="-Wl,-rpath,\$ORIGIN/../lib"
    ;;
esac
shopt -u nullglob

if [[ ${#driver_libs[@]} -eq 0 ]]; then
  echo "could not locate librustc_driver in $SYSROOT/lib" >&2
  exit 1
fi

for lib in "${llvm_libs[@]}" "${driver_libs[@]}"; do
  cp -pL "$lib" "$BUNDLE_ROOT/lib/$(basename "$lib")"
done

# 3. Build stripped, relocatable bpf-linker with `no-llvm-linking` so its
#    build script never bakes a temporary build path into DT_RUNPATH / LC_RPATH.
LINKER_ROOT="$WORK_DIR/linker-install"
mkdir -p "$LINKER_ROOT"
US=$'\x1f'
ENCODED_FLAGS="-L${US}native=${LLVM_PREFIX}/lib${US}-l${US}dylib=LLVM${US}-C${US}link-arg=${RPATH_ARG}${US}-C${US}strip=symbols"
(
  unset RUSTFLAGS
  CARGO_ENCODED_RUSTFLAGS="$ENCODED_FLAGS" \
    cargo +"$TOOLCHAIN" install \
      --locked \
      --target "$HOST_TRIPLE" \
      --features no-llvm-linking \
      bpf-linker \
      --version "=$LINKER_VERSION" \
      --root "$LINKER_ROOT"
)
cp -pL "$LINKER_ROOT/bin/bpf-linker" "$BUNDLE_ROOT/bin/bpf-linker"
chmod 0755 "$BUNDLE_ROOT/bin/bpf-linker"

# 4. Copy host target libraries for proc-macros and build scripts (omitting
#    sanitizer runtime archives) and self-contained lld helpers when present.
for f in "$SYSROOT/lib/rustlib/$HOST_TRIPLE/lib/"*; do
  base="$(basename "$f")"
  case "$base" in
    librustc-*_rt.*.a)
      continue
      ;;
  esac
  cp -pL "$f" "$BUNDLE_ROOT/lib/rustlib/$HOST_TRIPLE/lib/$base"
done

if [[ -d "$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin" ]]; then
  mkdir -p "$BUNDLE_ROOT/lib/rustlib/$HOST_TRIPLE/bin"
  if [[ -f "$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/rust-lld" ]]; then
    cp -pL "$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/rust-lld" \
      "$BUNDLE_ROOT/lib/rustlib/$HOST_TRIPLE/bin/rust-lld"
  fi
  if [[ -d "$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/gcc-ld" ]]; then
    cp -pRL "$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/gcc-ld" \
      "$BUNDLE_ROOT/lib/rustlib/$HOST_TRIPLE/bin/gcc-ld"
  fi
fi

# 5. Copy rust-src for `-Z build-std=core`.
cp -pR "$SYSROOT/lib/rustlib/src/rust" "$BUNDLE_ROOT/lib/rustlib/src/rust"

# 6. Populate offline Cargo vendor cache matching `crates/falsim-core/src/ebpf/rust_compile.rs`.
if [[ -n "$PREBUILT_VENDOR_DIR" ]]; then
  mkdir -p "$BUNDLE_ROOT/vendor"
  cp -pRL "$PREBUILT_VENDOR_DIR/." "$BUNDLE_ROOT/vendor/"
else
  VENDOR_STAGE="$WORK_DIR/vendor-stage"
  mkdir -p "$VENDOR_STAGE/src" "$VENDOR_STAGE/falsim-ebpf/src" "$BUNDLE_ROOT/vendor"
  cp "$REPO_ROOT/crates/falsim-core/bpf/Cargo.toml.in" "$VENDOR_STAGE/Cargo.toml"
  cp "$REPO_ROOT/crates/falsim-core/bpf/Cargo.lock.in" "$VENDOR_STAGE/Cargo.lock"
  cp "$REPO_ROOT/crates/falsim-core/bpf/src/inline.rs" "$VENDOR_STAGE/src/inline.rs"
  cp "$REPO_ROOT/crates/falsim-core/bpf/falsim-ebpf/Cargo.toml.in" "$VENDOR_STAGE/falsim-ebpf/Cargo.toml"
  cp "$REPO_ROOT/crates/falsim-ebpf/src/lib.rs" "$VENDOR_STAGE/falsim-ebpf/src/lib.rs"
  SYSROOT_MANIFEST="$SYSROOT/lib/rustlib/src/rust/library/Cargo.toml"
  vendor_args=(--locked)
  if [[ -f "$SYSROOT_MANIFEST" ]]; then
    vendor_args+=(--sync "$SYSROOT_MANIFEST")
  fi
  (cd "$VENDOR_STAGE" && cargo +"$TOOLCHAIN" vendor "${vendor_args[@]}" "$BUNDLE_ROOT/vendor" >/dev/null)
fi

# Reject any symlink in the staged bundle that is absolute, dangles, or escapes BUNDLE_ROOT.
BUNDLE_ROOT_REAL="$(cd "$BUNDLE_ROOT" && pwd -P)"
while IFS= read -r -d '' link_path; do
  link_target="$(readlink "$link_path")"
  if [[ "$link_target" == /* ]]; then
    echo "staged bundle contains absolute symlink: $link_path -> $link_target" >&2
    exit 1
  fi
  link_dir="$(dirname "$link_path")"
  if [[ ! -e "$link_path" ]]; then
    echo "staged bundle contains dangling symlink: $link_path -> $link_target" >&2
    exit 1
  fi
  if [[ -d "$link_path" ]]; then
    resolved_target="$(cd "$link_path" && pwd -P)"
  else
    resolved_dir="$(cd "$link_dir" && cd "$(dirname "$link_target")" && pwd -P)"
    resolved_target="$resolved_dir/$(basename "$link_target")"
  fi
  if [[ "$resolved_target" != "$BUNDLE_ROOT_REAL" && "$resolved_target" != "$BUNDLE_ROOT_REAL/"* ]]; then
    echo "staged bundle symlink escapes bundle root: $link_path -> $resolved_target" >&2
    exit 1
  fi
done < <(find "$BUNDLE_ROOT" -type l -print0)

# Normalize permissions so extracted bundles work under read-only mounts.
chmod -R a+rX "$BUNDLE_ROOT"

# 7. Stage outputs before optional verification and final atomic commit.
if [[ -n "$OUT_DIR" ]]; then
  OUT_DIR_TMP="$(mktemp -d "$(dirname "$OUT_DIR")/.falsim-bpf-dir.XXXXXX")"
  rm -rf "$OUT_DIR_TMP"
  cp -pR "$BUNDLE_ROOT" "$OUT_DIR_TMP"
fi

if [[ -n "$OUT_TAR" ]]; then
  OUT_TAR_TMP="$(mktemp "$(dirname "$OUT_TAR")/.falsim-bpf-tar.XXXXXX")"
  if [[ "$(tar --version 2>/dev/null || true)" == *"GNU tar"* ]]; then
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@1 \
      -C "$WORK_DIR" -cf - falsim-bpf-toolchain | gzip -n > "$OUT_TAR_TMP"
  else
    COPYFILE_DISABLE=1 tar -C "$WORK_DIR" -cf - falsim-bpf-toolchain | gzip -n > "$OUT_TAR_TMP"
  fi
fi

# 8. Optional verification: relocate to a brand-new read-only path and compile
#    `aya_full_detector.rs` completely offline under `env -i`.
if [[ "$VERIFY" -eq 1 ]]; then
  VERIFY_DIR="$WORK_DIR/verify-reloc"
  mkdir -p "$VERIFY_DIR/moved" "$VERIFY_DIR/project/src" "$VERIFY_DIR/project/falsim-ebpf/src" \
    "$VERIFY_DIR/project/.cargo" "$VERIFY_DIR/cargo-home" "$VERIFY_DIR/target"

  if [[ -n "$OUT_TAR_TMP" ]]; then
    tar -xzf "$OUT_TAR_TMP" -C "$VERIFY_DIR/moved"
    MOVED_TC="$VERIFY_DIR/moved/falsim-bpf-toolchain"
  else
    cp -pR "$OUT_DIR_TMP" "$VERIFY_DIR/moved/falsim-bpf-toolchain"
    MOVED_TC="$VERIFY_DIR/moved/falsim-bpf-toolchain"
  fi

  # Lock the relocated toolchain read-only to match systemd ReadOnlyPaths.
  chmod -R a-w "$VERIFY_DIR/moved"

  # Check relocatable rpath on bpf-linker.
  case "$OS_NAME" in
    Darwin)
      rpath_info="$(otool -l "$MOVED_TC/bin/bpf-linker" | awk '/LC_RPATH/{getline; getline; print $2}')"
      if [[ "$rpath_info" != "@loader_path/../lib" ]]; then
        echo "unexpected macOS LC_RPATH on bpf-linker: $rpath_info" >&2
        exit 1
      fi
      ;;
    *)
      if command -v readelf >/dev/null 2>&1; then
        rpath_lines="$(readelf -d "$MOVED_TC/bin/bpf-linker" | grep -E 'RPATH|RUNPATH' || true)"
        if [[ "$rpath_lines" != *'[$ORIGIN/../lib]'* ]]; then
          echo "unexpected ELF RUNPATH on bpf-linker: $rpath_lines" >&2
          exit 1
        fi
        if [[ "$rpath_lines" == *"/tmp/"* || "$rpath_lines" == *"/work/"* || "$rpath_lines" == *"/home/"* ]]; then
          echo "non-relocatable build path leaked into bpf-linker RUNPATH: $rpath_lines" >&2
          exit 1
        fi
      fi
      ;;
  esac

  # Confirm binaries run with zero LD_LIBRARY_PATH, RUSTUP_HOME, or CARGO_HOME.
  env -i PATH=/usr/bin:/bin "$MOVED_TC/bin/rustc" --version
  env -i PATH=/usr/bin:/bin "$MOVED_TC/bin/cargo" --version
  env -i PATH=/usr/bin:/bin "$MOVED_TC/bin/bpf-linker" --version

  # Compile the full Aya detector (maps + CO-RE + is_tracked_proc) completely offline.
  cp "$REPO_ROOT/crates/falsim-core/bpf/Cargo.toml.in" "$VERIFY_DIR/project/Cargo.toml"
  cp "$REPO_ROOT/crates/falsim-core/bpf/Cargo.lock.in" "$VERIFY_DIR/project/Cargo.lock"
  cp "$REPO_ROOT/crates/falsim-core/bpf/src/inline.rs" "$VERIFY_DIR/project/src/inline.rs"
  cp "$REPO_ROOT/crates/falsim-core/bpf/falsim-ebpf/Cargo.toml.in" "$VERIFY_DIR/project/falsim-ebpf/Cargo.toml"
  cp "$REPO_ROOT/crates/falsim-ebpf/src/lib.rs" "$VERIFY_DIR/project/falsim-ebpf/src/lib.rs"
  cat > "$VERIFY_DIR/project/.cargo/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "$MOVED_TC/vendor"
EOF

  case "$(uname -m)" in
    x86_64|amd64) AYA_ARCH="x86_64" ;;
    aarch64|arm64) AYA_ARCH="aarch64" ;;
    *) AYA_ARCH="$(uname -m)" ;;
  esac

  (
    cd "$VERIFY_DIR/project"
    env -i \
      PATH="$MOVED_TC/bin:/usr/bin:/bin" \
      CARGO_HOME="$VERIFY_DIR/cargo-home" \
      CARGO_NET_OFFLINE=true \
      RUSTC="$MOVED_TC/bin/rustc" \
      FALSIM_INLINE_MODULE="$REPO_ROOT/crates/falsim-core/tests/guest/aya_full_detector.rs" \
      AYA_BPF_TARGET_ARCH="$AYA_ARCH" \
      CARGO_ENCODED_RUSTFLAGS="-Clinker=$MOVED_TC/bin/bpf-linker" \
      SOURCE_DATE_EPOCH=0 \
      "$MOVED_TC/bin/cargo" build \
        --locked \
        --release \
        --offline \
        --manifest-path "$VERIFY_DIR/project/Cargo.toml" \
        --config 'build.rustc-wrapper=""' \
        --config 'build.rustc-workspace-wrapper=""' \
        -Z build-std=core \
        --target bpfel-unknown-none \
        --bin falsim-inline \
        --target-dir "$VERIFY_DIR/target"
  )

  OUT_ELF="$VERIFY_DIR/target/bpfel-unknown-none/release/falsim-inline"
  if [[ ! -s "$OUT_ELF" ]]; then
    echo "offline BPF compile did not produce $OUT_ELF" >&2
    exit 1
  fi
  if command -v readelf >/dev/null 2>&1; then
    sections="$(readelf -SW "$OUT_ELF")"
    for expected_sec in "fentry/ksys_sync" "fexit/vfs_write"; do
      if [[ "$sections" != *"$expected_sec"* ]]; then
        echo "compiled BPF ELF missing expected section $expected_sec" >&2
        exit 1
      fi
    done
  fi
  echo "Verified relocated read-only BPF toolchain offline compile: $OUT_ELF ($(wc -c < "$OUT_ELF") bytes)"
fi

# 9. Commit staged outputs atomically: re-validate --out-dir at commit time and
#    retain any backup until --out-tar has also committed so failures roll back.
if [[ -n "$OUT_DIR" ]]; then
  if [[ -e "$OUT_DIR" || -L "$OUT_DIR" ]]; then
    if [[ -L "$OUT_DIR" || ! -d "$OUT_DIR" ]]; then
      echo "refusing to overwrite non-directory --out-dir at commit time: $OUT_DIR" >&2
      exit 1
    fi
    OUT_DIR_BACKUP="$(mktemp -d "$(dirname "$OUT_DIR")/.falsim-bpf-old.XXXXXX")"
    rm -rf "$OUT_DIR_BACKUP"
    if [[ -f "$OUT_DIR/$BUNDLE_MARKER" ]]; then
      OUT_DIR_BACKUP_KIND="managed"
      mv "$OUT_DIR" "$OUT_DIR_BACKUP"
      if [[ ! -f "$OUT_DIR_BACKUP/$BUNDLE_MARKER" ]]; then
        echo "moved-aside --out-dir lost bundle marker; aborting and restoring" >&2
        exit 1
      fi
    else
      # Move the unmarked directory aside so rollback preserves its original
      # inode, permissions, ownership, and ACLs, then verify it is still empty.
      OUT_DIR_BACKUP_KIND="empty"
      mv "$OUT_DIR" "$OUT_DIR_BACKUP"
      backup_entries="$(ls -Aq "$OUT_DIR_BACKUP")"
      if [[ -n "$backup_entries" ]]; then
        echo "refusing to overwrite populated unmanaged directory --out-dir: $OUT_DIR" >&2
        exit 1
      fi
    fi
  fi
  if [[ "$(mv --version 2>/dev/null || true)" == *"GNU coreutils"* ]]; then
    mv -T "$OUT_DIR_TMP" "$OUT_DIR"
  else
    mv "$OUT_DIR_TMP" "$OUT_DIR"
  fi
  OUT_DIR_TMP=""
  OUT_DIR_SWAPPED=1
fi

if [[ -n "$OUT_TAR" ]]; then
  if [[ -d "$OUT_TAR" ]]; then
    echo "--out-tar points to an existing directory at commit time: $OUT_TAR" >&2
    exit 1
  fi
  if [[ "$(mv --version 2>/dev/null || true)" == *"GNU coreutils"* ]]; then
    mv -T "$OUT_TAR_TMP" "$OUT_TAR"
  else
    mv "$OUT_TAR_TMP" "$OUT_TAR"
  fi
  OUT_TAR_TMP=""
fi

COMMIT_COMPLETE=1

if [[ -n "$OUT_DIR_BACKUP" && -e "$OUT_DIR_BACKUP" ]]; then
  if [[ "$OUT_DIR_BACKUP_KIND" == "managed" && -f "$OUT_DIR_BACKUP/$BUNDLE_MARKER" ]]; then
    chmod -R u+w "$OUT_DIR_BACKUP" 2>/dev/null || true
    rm -rf "$OUT_DIR_BACKUP"
  elif [[ "$OUT_DIR_BACKUP_KIND" == "empty" ]]; then
    rmdir "$OUT_DIR_BACKUP"
  fi
  OUT_DIR_BACKUP=""
  OUT_DIR_BACKUP_KIND=""
fi

if [[ -n "$OUT_DIR" ]]; then
  echo "Relocatable BPF toolchain directory ready: $OUT_DIR"
fi
if [[ -n "$OUT_TAR" ]]; then
  echo "Relocatable BPF toolchain archive ready: $OUT_TAR ($(du -h "$OUT_TAR" | awk '{print $1}'))"
fi
