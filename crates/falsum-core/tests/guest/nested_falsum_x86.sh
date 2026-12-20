#!/bin/sh
set -eu

export PATH=/bin:/usr/bin:/falsum/tools/bin
export HOME=/tmp
export TMPDIR=/tmp
export FALSUM_HOME=/tmp/l2-falsum-home
mkdir -p "$FALSUM_HOME"

test -c /dev/kvm
test -c /dev/hvc0
test -c /dev/hwrng

export FALSUM_KERNEL=/opt/nested/vmlinux
export FALSUM_INITRD=/opt/nested/initrd

/opt/nested/falsum run \
    --root /opt/nested/busybox.erofs \
    --mem 128 \
    --epoch 1700000000 \
    --seed 42 \
    --clock exits \
    --cpu "${FALSUM_L2_CPU:-v3}" \
    --name l2-x86-standalone \
    -- /bin/sh -c 'set -eu; echo "L2_UNAME=$(uname -m)"; test -c /dev/hvc0; test -c /dev/hwrng; sleep 1; echo L2_LINUX_KERNEL_OK'

L2_RUN_ID=""
for d in "$FALSUM_HOME/runs"/*; do
    L2_RUN_ID=$(basename "$d")
    break
done
test -n "$L2_RUN_ID"
/opt/nested/falsum replay "$L2_RUN_ID" --machine every
echo "L2_NESTED_FALSUM_X86_OK"
