#!/usr/bin/env bash
# Launch the local renderer and the same desktop server as the Mac bundle.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -sm) == "Darwin arm64" ]]
if [[ ! -x target/electron-dev/Electron.app/Contents/MacOS/Electron ]]; then
  bash desktop/runtime.sh target/electron-dev
fi
if [[ -z ${FALSIM_BIN:-} ]]; then
  cargo build --locked -p falsim
  codesign --entitlements crates/falsim/entitlements.plist --force -s - target/debug/falsim
  export FALSIM_BIN="$PWD/target/debug/falsim"
fi
export FALSIM_KERNEL="${FALSIM_KERNEL:-$PWD/target/hvf-test-artifacts/Image}"
export FALSIM_INITRD="${FALSIM_INITRD:-$PWD/target/hvf-test-artifacts/initrd}"
export FALSIM_WORKDIR="${FALSIM_WORKDIR:-$HOME}"
export FALSIM_PROTO_PATH="$PWD/proto/falsim/cluster/v1/cluster.proto"
export FALSIM_UI_ASSETS_DIR="$PWD/ui"
export FALSIM_DESKTOP=1 VITE_FALSIM_DESKTOP=1
unset ELECTRON_RUN_AS_NODE
cd ui
exec node desktopDev.mjs
