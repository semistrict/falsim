#!/bin/sh
set -eu

export HOME=/tmp
export TMPDIR=/tmp
export FALSIM_STORE=/tmp/falsim-store
export FALSIM_KERNEL=/opt/falsim/Image
export FALSIM_INITRD=/opt/falsim/initrd
mkdir -p "$FALSIM_STORE"

run_one() {
    name="$1"
    shift
    echo "=== [nested-falsim] $name ==="
    out=$(/usr/local/bin/falsim run \
        --root /opt/falsim/examples.erofs \
        --mem 128 \
        --epoch 1700000000 \
        --seed 42 \
        --clock exits \
        --cpu host \
        --json \
        -- "$@")
    echo "$out"
    echo "--- [nested-falsim] replay $name (--machine every) ---"
    rep=$(/usr/local/bin/falsim replay @ --machine every --json)
    echo "$rep"
    case "$rep" in *'"identical":true'*) ;; *) false ;; esac
    rm -rf "$HOME/.local/share/falsim/runs"
}

run_one stamp /usr/local/bin/stamp
run_one bank /usr/local/bin/bank
run_one counter /usr/local/bin/counter
run_one philosophers /usr/local/bin/philosophers
run_one waiter /usr/local/bin/waiter
run_one config /usr/local/bin/config
run_one test_pool_basic /usr/local/bin/test_pool_basic
run_one test_pool_shutdown /usr/local/bin/test_pool_shutdown

echo "NESTED_FALSIM_ALL_OK"
