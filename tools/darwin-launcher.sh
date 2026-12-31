#!/bin/sh
set -eu
here=$(dirname "$(readlink -f "$0")")
if [ -f "$here/../app/main.mjs" ]; then
  : "${FALSIM_DESKTOP:=1}"
  export FALSIM_DESKTOP
fi
PATH="$here/../libexec/falsim-tools:$PATH"
export PATH
: "${FALSIM_KERNEL:=$here/../share/falsim/Image}"
: "${FALSIM_INITRD:=$here/../share/falsim/initrd}"
export FALSIM_KERNEL FALSIM_INITRD
exec "$here/../libexec/falsim" "$@"
