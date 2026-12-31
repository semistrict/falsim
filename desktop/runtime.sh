#!/usr/bin/env bash
set -euo pipefail
work=${1:?destination}
mkdir -p "$work"
zip=${ELECTRON_ZIP:-$work/electron.zip}
if [[ ! -f "$zip" ]]; then
  curl -fLsS --retry 3 https://github.com/electron/electron/releases/download/v44.13.3/electron-v44.13.3-darwin-arm64.zip -o "$zip"
fi
echo "ec1389a42e478861756d7d5d3ff57c32ae91ba925d364d6e3df1719fdef56ca6  $zip" | shasum -a 256 -c -
ditto -xk "$zip" "$work"
