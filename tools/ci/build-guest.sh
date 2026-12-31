#!/usr/bin/env bash
# Builds only the missing native guest artifacts via Nix and stages
# dereferenced copies under .ci-guest/ for actions/cache.
set -euo pipefail

targets=()
names=()

if [ "${NEED_KERNEL:-false}" = "true" ]; then
  targets+=(".#kernel")
  names+=("kernel")
fi
if [ "${NEED_INITRD:-false}" = "true" ]; then
  targets+=(".#initrd")
  names+=("initrd")
fi
if [ "${NEED_STOCK_VM:-false}" = "true" ]; then
  targets+=(".#stock-vm")
  names+=("stock-vm")
fi

if [ "${#targets[@]}" -eq 0 ]; then
  echo "All guest artifacts hit actions/cache; skipping Nix build."
  exit 0
fi

outputs_json="$(mktemp)"
trap 'rm -f "$outputs_json"' EXIT

echo "Building guest targets: ${targets[*]}"
nix build -L --no-link --json "${targets[@]}" > "$outputs_json"

for i in "${!names[@]}"; do
  name="${names[$i]}"
  out="$(jq -r ".[$i].outputs.out" "$outputs_json")"
  case "$name" in
    kernel)
      kernel=vmlinux
      if [ "$(uname -m)" = aarch64 ]; then
        kernel=Image
      fi
      install -Dm644 "$out/$kernel" ".ci-guest/kernel/$kernel"
      ;;
    initrd)
      install -Dm644 "$out/initrd" .ci-guest/initrd/initrd
      ;;
    stock-vm)
      install -Dm755 "$out/firecracker" .ci-guest/stock-vm/firecracker
      install -Dm644 "$out/vmlinux" .ci-guest/stock-vm/vmlinux
      install -Dm755 "$out/l2_linux_sdk" .ci-guest/stock-vm/l2_linux_sdk
      ;;
    *)
      echo "Unknown guest target: $name" >&2
      exit 1
      ;;
  esac
done

ls -lh .ci-guest/*/*
