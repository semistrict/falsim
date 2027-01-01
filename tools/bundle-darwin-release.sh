#!/usr/bin/env bash
# Bundles the macOS Apple Silicon release archive (`falsim-aarch64-darwin.tar.gz`)
# containing the signed `falsim` binary, bundled `mkfs.erofs`/`dump.erofs` with
# relocatable dylibs, ARM64 Linux guest `Image` and `initrd`, man pages, and
# shell completions. When FALSIM_MAC_SIGN_IDENTITY and APPLE_API_KEY* are set,
# signs with Developer ID + hardened runtime and notarizes with Apple.
#
# Usage:
#   tools/bundle-darwin-release.sh --bin PATH --guest-dir DIR --out PATH [--skip-notarize]
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
bin_path=""
guest_dir=""
out_path=""
skip_notarize=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      bin_path=${2:?--bin requires a path}
      shift 2
      ;;
    --guest-dir)
      guest_dir=${2:?--guest-dir requires a directory}
      shift 2
      ;;
    --out)
      out_path=${2:?--out requires a path}
      shift 2
      ;;
    --skip-notarize)
      skip_notarize=1
      shift
      ;;
    *)
      echo "usage: tools/bundle-darwin-release.sh --bin PATH --guest-dir DIR --out PATH [--skip-notarize]" >&2
      exit 2
      ;;
  esac
done

[[ -x "$bin_path" ]] || { echo "missing executable --bin: $bin_path" >&2; exit 1; }
[[ -f "$guest_dir/Image" ]] || { echo "missing $guest_dir/Image" >&2; exit 1; }
[[ -f "$guest_dir/initrd" ]] || { echo "missing $guest_dir/initrd" >&2; exit 1; }
[[ -n "$out_path" ]] || { echo "--out is required" >&2; exit 1; }

entitlements="$repo_root/crates/falsim/entitlements.plist"
[[ -f "$entitlements" ]] || { echo "missing $entitlements" >&2; exit 1; }

mkfs_erofs=$(command -v mkfs.erofs || true)
dump_erofs=$(command -v dump.erofs || true)
if [[ -z "$mkfs_erofs" && -x /opt/homebrew/bin/mkfs.erofs ]]; then
  mkfs_erofs=/opt/homebrew/bin/mkfs.erofs
fi
if [[ -z "$dump_erofs" && -x /opt/homebrew/bin/dump.erofs ]]; then
  dump_erofs=/opt/homebrew/bin/dump.erofs
fi
[[ -x "$mkfs_erofs" ]] || { echo "mkfs.erofs not found (install erofs-utils)" >&2; exit 1; }
[[ -x "$dump_erofs" ]] || { echo "dump.erofs not found (install erofs-utils)" >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/falsim-darwin-bundle.XXXXXX")
trap 'rm -rf "$work"' EXIT

stage="$work/falsim-aarch64-darwin"
mkdir -p \
  "$stage/bin" \
  "$stage/libexec/falsim-tools/lib" \
  "$stage/share/falsim" \
  "$stage/share/man/man1" \
  "$stage/share/bash-completion/completions" \
  "$stage/share/zsh/site-functions" \
  "$stage/share/fish/vendor_completions.d"

cp "$bin_path" "$stage/libexec/falsim"
chmod 755 "$stage/libexec/falsim"
cp "$mkfs_erofs" "$stage/libexec/falsim-tools/mkfs.erofs"
cp "$dump_erofs" "$stage/libexec/falsim-tools/dump.erofs"
chmod 755 "$stage/libexec/falsim-tools/mkfs.erofs" "$stage/libexec/falsim-tools/dump.erofs"

cp "$guest_dir/Image" "$stage/share/falsim/Image"
cp "$guest_dir/initrd" "$stage/share/falsim/initrd"
cp "$repo_root/LICENSE" "$stage/LICENSE"

install -m 755 "$repo_root/tools/darwin-launcher.sh" "$stage/bin/falsim"

resolve_dylib() {
  local ref="$1"
  local source_dir="$2"
  if [[ "$ref" == /* && -f "$ref" ]]; then
    echo "$ref"
    return 0
  fi
  if [[ "$ref" == @rpath/* ]]; then
    local name="${ref#@rpath/}"
    for candidate in \
      "$source_dir/$name" \
      "/opt/homebrew/lib/$name" \
      /opt/homebrew/opt/*/lib/"$name" \
      "/usr/local/lib/$name"; do
      if [[ -f "$candidate" ]]; then
        echo "$candidate"
        return 0
      fi
    done
  fi
  if [[ "$ref" == @loader_path/* ]]; then
    local rel="${ref#@loader_path/}"
    if [[ -f "$source_dir/$rel" ]]; then
      echo "$source_dir/$rel"
      return 0
    fi
  fi
  return 1
}

bundle_deps_for() {
  local target="$1"
  local target_kind="$2" # tool or dylib
  local orig_source_dir="$3"
  local dep
  while IFS= read -r dep; do
    [[ -n "$dep" ]] || continue
    case "$dep" in
      /usr/lib/*|/System/Library/*|@loader_path/*)
        continue
        ;;
    esac
    local resolved
    resolved=$(resolve_dylib "$dep" "$orig_source_dir") || {
      echo "failed to resolve dylib dependency $dep for $target" >&2
      exit 1
    }
    local base
    base=$(basename "$resolved")
    local dest="$stage/libexec/falsim-tools/lib/$base"
    if [[ ! -f "$dest" ]]; then
      cp -L "$resolved" "$dest"
      chmod 755 "$dest"
      install_name_tool -id "@loader_path/$base" "$dest"
      bundle_deps_for "$dest" "dylib" "$(dirname "$resolved")"
    fi
    if [[ "$target_kind" == "tool" ]]; then
      install_name_tool -change "$dep" "@loader_path/lib/$base" "$target"
    else
      install_name_tool -change "$dep" "@loader_path/$base" "$target"
    fi
  done < <(otool -L "$target" | tail -n +2 | awk '{print $1}')
}

bundle_deps_for "$stage/libexec/falsim-tools/mkfs.erofs" "tool" "$(dirname "$mkfs_erofs")"
bundle_deps_for "$stage/libexec/falsim-tools/dump.erofs" "tool" "$(dirname "$dump_erofs")"

# Remove empty lib/ if erofs-utils happened to be statically linked.
rmdir "$stage/libexec/falsim-tools/lib" 2>/dev/null || true

# Verify zero non-system absolute library paths remain in bundled Mach-O files.
for mach_o in \
  "$stage/libexec/falsim" \
  "$stage/libexec/falsim-tools/mkfs.erofs" \
  "$stage/libexec/falsim-tools/dump.erofs" \
  "$stage/libexec/falsim-tools/lib/"*.dylib; do
  [[ -f "$mach_o" ]] || continue
  bad=$(otool -L "$mach_o" | tail -n +2 | awk '{print $1}' | grep -vE '^(/usr/lib/|/System/Library/|@loader_path/)' || true)
  if [[ -n "$bad" ]]; then
    echo "unexpected non-relocatable dylib reference in $mach_o:" >&2
    echo "$bad" >&2
    exit 1
  fi
done

sign_identity="${FALSIM_MAC_SIGN_IDENTITY:--}"
require_notarization="${FALSIM_REQUIRE_NOTARIZATION:-0}"

if [[ "$require_notarization" == "1" ]]; then
  if [[ "$sign_identity" == "-" || -z "${APPLE_API_KEY:-}" || -z "${APPLE_API_KEY_ID:-}" || -z "${APPLE_API_ISSUER:-}" ]]; then
    echo "FALSIM_REQUIRE_NOTARIZATION=1 requires FALSIM_MAC_SIGN_IDENTITY and APPLE_API_KEY*" >&2
    exit 1
  fi
fi

sign_mach_o() {
  local target="$1"
  local use_entitlements="$2"
  local args=(--force --sign "$sign_identity")
  if [[ "$sign_identity" != "-" ]]; then
    args+=(--options runtime --timestamp)
  fi
  if [[ "$use_entitlements" == "1" ]]; then
    args+=(--entitlements "$entitlements")
  fi
  codesign "${args[@]}" "$target"
  codesign --verify --strict --verbose=2 "$target"
}

# Sign dylibs first, then helper tools, then the main falsim binary.
for dylib in "$stage/libexec/falsim-tools/lib/"*.dylib; do
  [[ -f "$dylib" ]] || continue
  sign_mach_o "$dylib" 0
done
sign_mach_o "$stage/libexec/falsim-tools/mkfs.erofs" 0
sign_mach_o "$stage/libexec/falsim-tools/dump.erofs" 0
sign_mach_o "$stage/libexec/falsim" 1

entitlements_dump=$("$stage/libexec/falsim" --version >/dev/null && codesign -d --entitlements - "$stage/libexec/falsim" 2>&1)
if ! printf '%s\n' "$entitlements_dump" | grep "com.apple.security.hypervisor" >/dev/null; then
  echo "missing com.apple.security.hypervisor entitlement on $stage/libexec/falsim" >&2
  exit 1
fi

# Generate man pages and shell completions using the signed binary.
"$stage/libexec/falsim" generate man "$stage/share/man/man1"
"$stage/libexec/falsim" generate completions bash > "$stage/share/bash-completion/completions/falsim"
"$stage/libexec/falsim" generate completions zsh > "$stage/share/zsh/site-functions/_falsim"
"$stage/libexec/falsim" generate completions fish > "$stage/share/fish/vendor_completions.d/falsim.fish"

# Notarize all signed Mach-O binaries in libexec/ when credentials are present.
# Callers that immediately bundle libexec/ unmodified into Falsim.app and
# notarize the app (desktop/build.sh) can pass --skip-notarize so Apple
# notarizes every Mach-O CDHash in a single submission.
if [[ "$skip_notarize" -eq 1 ]]; then
  echo "Skipping standalone CLI notarization (--skip-notarize; covered by outer app notarization)"
elif [[ "$sign_identity" != "-" ]]; then
  if [[ -n "${APPLE_API_KEY:-}" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER:-}" ]]; then
    notarize_zip="$work/falsim-libexec-notarize.zip"
    ditto -c -k --keepParent "$stage/libexec" "$notarize_zip"
    submit_json="$work/notary-result.json"
    set +e
    xcrun notarytool submit "$notarize_zip" \
      --key "$APPLE_API_KEY" \
      --key-id "$APPLE_API_KEY_ID" \
      --issuer "$APPLE_API_ISSUER" \
      --wait \
      --output-format json > "$submit_json"
    submit_rc=$?
    set -e
    cat "$submit_json"
    status=$(plutil -extract status raw "$submit_json" 2>/dev/null || true)
    sub_id=$(plutil -extract id raw "$submit_json" 2>/dev/null || true)
    if [[ "$submit_rc" -ne 0 || "$status" != "Accepted" ]]; then
      if [[ -n "$sub_id" ]]; then
        xcrun notarytool log "$sub_id" \
          --key "$APPLE_API_KEY" \
          --key-id "$APPLE_API_KEY_ID" \
          --issuer "$APPLE_API_ISSUER" || true
      fi
      echo "Apple notarization failed (status=${status:-unknown}, id=${sub_id:-none})" >&2
      exit 1
    fi
    echo "Apple notarization accepted (id=$sub_id)"
  else
    echo "Developer ID signed but skipped notarization (APPLE_API_KEY* unset)"
  fi
else
  echo "Ad-hoc signed macOS archive (FALSIM_MAC_SIGN_IDENTITY unset)"
fi

mkdir -p "$(dirname "$out_path")"
COPYFILE_DISABLE=1 tar -czf "$out_path" -C "$work" falsim-aarch64-darwin

# Smoke-test the packaged tarball from a fresh directory.
smoke_dir="$work/smoke"
mkdir -p "$smoke_dir/root"
echo "hello" > "$smoke_dir/root/hello.txt"
tar -xzf "$out_path" -C "$smoke_dir"
"$smoke_dir/falsim-aarch64-darwin/bin/falsim" --version
"$smoke_dir/falsim-aarch64-darwin/libexec/falsim-tools/mkfs.erofs" \
  --quiet --all-root --ignore-mtime -x-1 -b4096 -zlz4 -T1 \
  -U00000000-0000-0000-0000-000000000000 \
  "$smoke_dir/test.erofs" "$smoke_dir/root"
erofs_ls=$("$smoke_dir/falsim-aarch64-darwin/libexec/falsim-tools/dump.erofs" \
  --ls --path=/ "$smoke_dir/test.erofs")
if ! printf '%s\n' "$erofs_ls" | grep "hello.txt" >/dev/null; then
  echo "expected hello.txt in test.erofs listing" >&2
  exit 1
fi

echo "Bundled and verified $out_path"
