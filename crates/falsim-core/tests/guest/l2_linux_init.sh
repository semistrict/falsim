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
cpus=0
while read -r field _; do
  if [ "$field" = processor ]; then cpus=$((cpus + 1)); fi
done < /proc/cpuinfo
[ "$cpus" = 2 ] || fail "$cpus CPUs came up, not 2"

mount -t ext4 -o dax /dev/pmem0 /falsim

/l2_linux_sdk 1000
printf 'falsim-sdk 1 sometimes hit l2-linux-sh-mark\n' >> /falsim/mark
# A write that does not append would lose marks, so it is refused.
if (echo overwritten > /falsim/mark) 2>/dev/null; then fail "the marks were overwritten"; fi

# Unmounted and mounted again, it is the same.
umount /falsim
mount -t ext4 -o dax /dev/pmem0 /falsim
/l2_linux_sdk 24
printf 'falsim-sdk 1 sometimes hit l2-linux-again\n' >> /falsim/mark
echo L2_LINUX_OK

# The kernel crashes right after the last marks, at the very end of the log,
# which count all the same.
/l2_linux_sdk full
echo c > /proc/sysrq-trigger
