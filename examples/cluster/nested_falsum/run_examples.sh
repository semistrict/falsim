#!/bin/sh
set -eu

export HOME=/tmp
export TMPDIR=/tmp
export FALSUM_STORE=/tmp/falsum-store
export FALSUM_KERNEL=/opt/falsum/Image
export FALSUM_INITRD=/opt/falsum/initrd
mkdir -p "$FALSUM_STORE"

run_one() {
    name="$1"
    shift
    echo "=== [nested-falsum] $name ==="
    out=$(/usr/local/bin/falsum run \
        --root /opt/falsum/examples.erofs \
        --mem 128 \
        --epoch 1700000000 \
        --seed 42 \
        --clock exits \
        --cpu host \
        --json \
        -- "$@")
    echo "$out"
    echo "--- [nested-falsum] replay $name (--machine every) ---"
    rep=$(/usr/local/bin/falsum replay @ --machine every --json)
    echo "$rep"
    case "$rep" in *'"identical":true'*) ;; *) false ;; esac
    rm -rf "$HOME/.local/share/falsum/runs"
}

run_one stamp /usr/local/bin/stamp
run_one bank /usr/local/bin/bank
run_one counter /usr/local/bin/counter
run_one philosophers /usr/local/bin/philosophers
run_one waiter /usr/local/bin/waiter
run_one config /usr/local/bin/config
run_one test_pool_basic /usr/local/bin/test_pool_basic
run_one test_pool_shutdown /usr/local/bin/test_pool_shutdown

echo "NESTED_FALSUM_ALL_OK"
