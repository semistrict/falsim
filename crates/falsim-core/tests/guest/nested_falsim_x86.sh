#!/bin/sh
set -eu

export PATH=/bin:/usr/bin:/falsim/tools/bin
export HOME=/tmp
export TMPDIR=/tmp
export FALSIM_HOME=/tmp/l2-falsim-home
mkdir -p "$FALSIM_HOME"

test -c /dev/kvm
test -c /dev/hvc0
test -c /dev/hwrng

export FALSIM_KERNEL=/opt/nested/vmlinux
export FALSIM_INITRD=/opt/nested/initrd

/opt/nested/falsim run \
    --root /opt/nested/busybox.erofs \
    --mem 128 \
    --epoch 1700000000 \
    --seed 42 \
    --clock exits \
    --cpu "${FALSIM_L2_CPU:-v3}" \
    --name l2-x86-standalone \
    -- /bin/sh -c 'set -eu; echo "L2_UNAME=$(uname -m)"; test -c /dev/hvc0; test -c /dev/hwrng; sleep 1; echo L2_LINUX_KERNEL_OK'

L2_RUN_ID=""
for d in "$FALSIM_HOME/runs"/*; do
    L2_RUN_ID=$(basename "$d")
    break
done
test -n "$L2_RUN_ID"
/opt/nested/falsim replay "$L2_RUN_ID" --machine every
echo "L2_NESTED_FALSIM_X86_OK"
