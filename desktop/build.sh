#!/usr/bin/env bash
# Run from the checkout root after building the Darwin CLI archive and Studio.
set -euo pipefail
archive=${1:?path to the signed Darwin CLI tarball}
ui=${2:?directory containing dist and production node_modules}
out=${3:?output directory}
[[ $(uname -sm) == "Darwin arm64" ]]
mkdir -p "$out"
work=$(mktemp -d "$out/.desktop.XXXXXX")
trap 'rm -rf "$work"' EXIT
zip=${ELECTRON_ZIP:-$work/electron.zip}
if [[ ! -f "$zip" ]]; then
  mkdir -p "$(dirname "$zip")"
  tmp_zip="$work/electron.zip.download"
  curl -fLsS --retry 3 https://github.com/electron/electron/releases/download/v44.13.3/electron-v44.13.3-darwin-arm64.zip -o "$tmp_zip"
  echo "ec1389a42e478861756d7d5d3ff57c32ae91ba925d364d6e3df1719fdef56ca6  $tmp_zip" | shasum -a 256 -c -
  mv "$tmp_zip" "$zip"
else
  echo "ec1389a42e478861756d7d5d3ff57c32ae91ba925d364d6e3df1719fdef56ca6  $zip" | shasum -a 256 -c -
fi
ditto -xk "$zip" "$work"
app="$work/Falsim.app"
mv "$work/Electron.app" "$app"
contents="$app/Contents"
resources="$contents/Resources"
mv "$contents/MacOS/Electron" "$contents/MacOS/Falsim"
info="$contents/Info.plist"
for key in CFBundleName CFBundleDisplayName CFBundleExecutable; do
  plutil -replace "$key" -string Falsim "$info"
done
plutil -replace CFBundleIdentifier -string com.semistrict.falsim "$info"
for key in CFBundleVersion CFBundleShortVersionString; do
  plutil -replace "$key" -string "$(cat VERSION)" "$info"
done
plutil -remove ElectronAsarIntegrity "$info"
rm "$resources/default_app.asar"
mkdir "$work/Falsim.iconset"
for n in 16 32 128 256 512; do
  sips -z "$n" "$n" assets/icon.png --out "$work/Falsim.iconset/icon_${n}x$n.png" >/dev/null
  sips -z "$((2*n))" "$((2*n))" assets/icon.png --out "$work/Falsim.iconset/icon_${n}x$n@2x.png" >/dev/null
done
iconutil -c icns "$work/Falsim.iconset" -o "$resources/electron.icns"

tar -xzf "$archive" -C "$work"
cp -R "$work/falsim-aarch64-darwin/"{bin,libexec,share,LICENSE} "$resources/"
cp "$work/LICENSE" "$resources/LICENSE.electron"
cp "$work/LICENSES.chromium.html" "$resources/"
mkdir "$resources/app"
cp desktop/{main.mjs,package.json} "$resources/app/"
cp -R "$ui/dist" "$ui/node_modules" "$resources/app/"
# pnpm links the source workspace outside the deployment tree.
rm -f "$resources/app/node_modules/.pnpm/node_modules/falsim-ui"
cp -R ui/presets proto "$resources/"

identity=${FALSIM_MAC_SIGN_IDENTITY:--}
sign=(codesign --force --sign "$identity")
if [[ "$identity" != "-" ]]; then sign+=(--options runtime --timestamp); fi
frameworks="$contents/Frameworks"
sign_pids=()
while IFS= read -r -d '' file; do
  if file -b "$file" | grep 'Mach-O' >/dev/null; then
    "${sign[@]}" "$file" &
    sign_pids+=("$!")
    if [[ ${#sign_pids[@]} -ge 8 ]]; then
      wait "${sign_pids[0]}"
      sign_pids=("${sign_pids[@]:1}")
    fi
  fi
done < <(find "$frameworks" "$resources/app" -type f \( -perm -111 -o -name '*.dylib' -o -name '*.node' \) -print0)
for pid in "${sign_pids[@]}"; do
  wait "$pid"
done
for framework in "$frameworks/"*.framework; do "${sign[@]}" "$framework"; done
helper_pids=()
for helper in "$frameworks/"*.app; do
  mkdir -p "$helper/Contents/Resources"
  "${sign[@]}" --entitlements desktop/jit.plist "$helper" &
  helper_pids+=("$!")
done
for pid in "${helper_pids[@]}"; do
  wait "$pid"
done
cp desktop/jit.plist "$work/app.plist"
plutil -insert 'com\.apple\.security\.hypervisor' -bool YES "$work/app.plist"
"${sign[@]}" --entitlements "$work/app.plist" "$app"
codesign --verify --deep --strict "$app"
for target in "$app" "$resources/libexec/falsim"; do
  codesign -d --entitlements - "$target" | grep com.apple.security.hypervisor >/dev/null
done
if [[ "$identity" != "-" && -n "${APPLE_API_KEY:-}" ]]; then
  ditto -c -k --keepParent "$app" "$work/notary.zip"
  xcrun notarytool submit "$work/notary.zip" --key "$APPLE_API_KEY" \
    --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER" --wait
  xcrun stapler staple "$app"
fi
ditto -c -k --keepParent "$app" "$work/Falsim-arm64.zip"
mv "$work/Falsim-arm64.zip" "$out/"
