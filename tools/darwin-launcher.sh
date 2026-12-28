#!/bin/sh
set -eu
here=$(dirname "$(readlink -f "$0")")
PATH="$here/../libexec/falsim-tools:$PATH"
export PATH
: "${FALSIM_KERNEL:=$here/../share/falsim/Image}"
: "${FALSIM_INITRD:=$here/../share/falsim/initrd}"
export FALSIM_KERNEL FALSIM_INITRD
exec "$here/../libexec/falsim" "$@"
