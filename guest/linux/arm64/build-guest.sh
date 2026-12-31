#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
LINUX_VERSION="$(cat "$REPO_ROOT/guest/linux/version")"
LINUX_SRC="${1:-/work/linux-build/linux-$LINUX_VERSION}"
OUT_DIR="${2:-/work/linux-build/arm64-out}"

mkdir -p "$OUT_DIR"

echo "=== 1. Patching Linux tree at $LINUX_SRC ==="
for p in \
  falsim-guest.patch \
  falsim-dirents.patch \
  falsim-switch.patch \
  falsim-trace.patch \
  falsim-time.patch \
  falsim-cpus.patch \
  falsim-sched-fuzz.patch \
  falsim-io.patch \
  falsim-arm64.patch \
  falsim-arm64-nested-kvm.patch; do
  if ! patch -p1 -d "$LINUX_SRC" --dry-run -R -s -f < "$REPO_ROOT/guest/linux/$p" >/dev/null 2>&1; then
    patch -p1 -d "$LINUX_SRC" -N < "$REPO_ROOT/guest/linux/$p"
  fi
done
cp "$REPO_ROOT/guest/linux/arm64/hypervisor.h" "$LINUX_SRC/arch/arm64/include/asm/falsim.h"
cp "$REPO_ROOT/guest/linux/falsim_sdk.h" "$LINUX_SRC/include/linux/falsim_sdk.h"
cp "$REPO_ROOT/guest/linux/falsim_sdk.c" "$LINUX_SRC/fs/ext4/falsim_sdk.c"
cp "$REPO_ROOT/guest/linux/falsim_common.h" "$LINUX_SRC/arch/arm64/kernel/falsim_common.h"
cp "$REPO_ROOT/guest/linux/falsim_common.c" "$LINUX_SRC/arch/arm64/kernel/falsim_common.c"
cp "$REPO_ROOT/guest/linux/falsim_bpf.c" "$LINUX_SRC/arch/arm64/kernel/falsim_bpf.c"
cp "$REPO_ROOT/guest/linux/falsim_io.c" "$LINUX_SRC/arch/arm64/kernel/falsim_io.c"
cp "$REPO_ROOT/guest/linux/arm64/falsim.c" "$LINUX_SRC/arch/arm64/kernel/falsim.c"

echo "=== 2. Configuring & building ARM64 Linux $LINUX_VERSION Image ==="
if ! command -v pahole >/dev/null 2>&1; then
  echo "error: pahole (>= 1.22) is required to build ARM64 guest kernel with CONFIG_DEBUG_INFO_BTF=y" >&2
  exit 1
fi
cd "$LINUX_SRC"
export KBUILD_BUILD_USER=falsim
export KBUILD_BUILD_HOST=falsim
export KBUILD_BUILD_TIMESTAMP="1970-01-01"
if [ ! -f .config ] || ! grep -qxF "CONFIG_FALSIM_GUEST=y" .config || ! grep -qxF "CONFIG_EVENT_TRACING=y" .config || ! grep -qxF "CONFIG_DEBUG_INFO_BTF=y" .config || ! grep -qxF "CONFIG_BPF_JIT=y" .config || grep -q "^CONFIG_WLAN=y" .config; then
  make allnoconfig
  scripts/kconfig/merge_config.sh -m .config "$REPO_ROOT/guest/linux/config-arm64"
fi
# Always refresh .config against the current toolchain and pahole version so a
# cached .config from another builder cannot mask a missing/older pahole.
make olddefconfig
check_arm64_config() {
  local cfg="$1"
  for sym in \
    CONFIG_FALSIM_GUEST=y \
    CONFIG_OF_PMEM=y \
    CONFIG_EVENT_TRACING=y \
    CONFIG_BPF_SYSCALL=y \
    CONFIG_BPF_JIT=y \
    CONFIG_DEBUG_INFO_BTF=y \
    CONFIG_BPF_EVENTS=y \
    CONFIG_KPROBES=y \
    CONFIG_KPROBE_EVENTS=y \
    CONFIG_UPROBES=y \
    CONFIG_UPROBE_EVENTS=y \
    CONFIG_FUNCTION_TRACER=y \
    CONFIG_DYNAMIC_FTRACE=y; do
    if ! grep -qxF "$sym" "$cfg"; then
      echo "error: ARM64 kernel $cfg missing required $sym (check pahole >= 1.22 and toolchain)" >&2
      exit 1
    fi
  done
}
check_arm64_config .config
make -j"$(nproc)" Image
check_arm64_config include/config/auto.conf
cp arch/arm64/boot/Image "$OUT_DIR/Image"
cp System.map "$OUT_DIR/System.map"
ls -lh "$OUT_DIR/Image"

echo "=== 3. Building static aarch64 falsim-init, falsim-swcount & initrd ==="
cd "$REPO_ROOT"
(cd "$REPO_ROOT/crates/falsim-init" && cargo build --release --target aarch64-unknown-linux-musl) 2>/dev/null || {
  rustup target add aarch64-unknown-linux-musl
  (cd "$REPO_ROOT/crates/falsim-init" && cargo build --release --target aarch64-unknown-linux-musl)
}
(cd "$REPO_ROOT/crates/falsim-swcount" && cargo build --release --target aarch64-unknown-linux-musl --features linux-exec)

INITRD_ROOT="$OUT_DIR/initrd-root"
rm -rf "$INITRD_ROOT"
mkdir -p "$INITRD_ROOT"/{dev,proc,sys,tmp,build,etc,bin,nix,falsim/tools/bin}
cp "$REPO_ROOT/crates/falsim-init/target/aarch64-unknown-linux-musl/release/falsim-init" "$INITRD_ROOT/init"
cp "$REPO_ROOT/crates/falsim-swcount/target/aarch64-unknown-linux-musl/release/falsim-swcount" "$INITRD_ROOT/falsim/tools/falsim-swcount"
chmod 0755 "$INITRD_ROOT/falsim/tools/falsim-swcount"
cp /bin/busybox "$INITRD_ROOT/falsim/tools/busybox"
cp /bin/busybox "$INITRD_ROOT/bin/sh"
for mke2fs in /sbin/mke2fs /usr/sbin/mke2fs /bin/mke2fs; do
  if [ -x "$mke2fs" ]; then
    cp "$mke2fs" "$INITRD_ROOT/falsim/tools/mke2fs"
    # Bundle any shared libraries (and dynamic linker) required by mke2fs so it
    # executes cleanly inside the standalone initramfs.
    ldd "$mke2fs" 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i}' | sort -u | while read -r lib; do
      if [ -e "$lib" ]; then
        mkdir -p "$INITRD_ROOT$(dirname "$lib")"
        cp -L "$lib" "$INITRD_ROOT$lib"
      fi
    done
    break
  fi
done
for applet in $(/bin/busybox --list); do
  ln -sf ../busybox "$INITRD_ROOT/falsim/tools/bin/$applet"
done
cat > "$INITRD_ROOT/etc/passwd" <<'EOF'
root:x:0:0:Nix build user:/build:/noshell
nixbld:x:1000:100:Nix build user:/build:/noshell
nobody:x:65534:65534:Nobody:/:/noshell
EOF
cat > "$INITRD_ROOT/etc/group" <<'EOF'
root:x:0:
nixbld:!:100:
nogroup:x:65534:
EOF
cat > "$INITRD_ROOT/etc/hosts" <<'EOF'
127.0.0.1 localhost
::1 localhost
EOF
chmod 1777 "$INITRD_ROOT/tmp"
find "$INITRD_ROOT" -exec touch -h -d @1 {} +
(cd "$INITRD_ROOT" && find . | LC_ALL=C sort | cpio -o -H newc --reproducible -R 0:0 --quiet) > "$OUT_DIR/initrd"
ls -lh "$OUT_DIR/Image" "$OUT_DIR/initrd"
echo "=== ARM64 GUEST BUILD COMPLETE ==="
