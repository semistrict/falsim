#!/bin/sh
# Process 1 of a stock Linux in a stock Firecracker on a node with nested KVM.
# The node's /dev/falsim-sdk is its virtio-pmem device.
set -eu
export PATH=/bin

fail() {
  echo "L2_LINUX_FAILED: $*"
  exec reboot -f
}
trap 'fail "status $?"' EXIT

mount -t proc proc /proc
mount -t devtmpfs dev /dev
uname -r

mount -t ext4 -o dax /dev/pmem0 /sdk
ln -s /sdk/cov /dev/falsim-cov
ln -s /sdk/mark /dev/falsim
. /falsim.sh

/l2_linux_sdk 1000
falsim_sometimes l2-linux-sh-mark true
# A write that does not append would lose marks, so it is refused.
if (echo overwritten > /dev/falsim) 2>/dev/null; then fail "/dev/falsim was overwritten"; fi

# Unmounted and mounted again, it is the same.
rm /dev/falsim /dev/falsim-cov
umount /sdk
mount -t ext4 -o dax /dev/pmem0 /sdk
ln -s /sdk/cov /dev/falsim-cov
ln -s /sdk/mark /dev/falsim
/l2_linux_sdk 24
echo L2_LINUX_OK

# The kernel crashes right after the last mark, which counts all the same.
falsim_sometimes l2-linux-last-words true
echo c > /proc/sysrq-trigger
