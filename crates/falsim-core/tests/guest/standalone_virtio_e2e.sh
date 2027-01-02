#!/bin/sh
set -eu

# Verify standard VirtIO devices exposed to standalone runs (virtio_devices=true)
# and that legacy /dev/falsim-console is backed by /dev/hvc0.
test -c /dev/hvc0
test -c /dev/hwrng
test -c /dev/falsim-console
test -c /dev/sysgenid
test -c /dev/userfaultfd

# Linux can register /dev/vsock without a transport. Check the actual bus
# for VIRTIO_ID_VSOCK (19), including devices with no matching guest driver.
for device in /sys/bus/virtio/devices/*/device; do
    read -r id < "$device"
    if [ "$((id))" -eq 19 ]; then
        echo "FAIL: unexpected virtio-vsock at $device"
        exit 1
    fi
done

URAND_HEX=$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
echo "STANDALONE_URAND_HEX=$URAND_HEX"
test "${#URAND_HEX}" -eq 64

RNG_HEX=$(dd if=/dev/hwrng bs=32 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
echo "STANDALONE_RNG_HEX=$RNG_HEX"
if [ "${#RNG_HEX}" -ne 64 ] || [ "$RNG_HEX" = "0000000000000000000000000000000000000000000000000000000000000000" ]; then
    echo "FAIL: invalid /dev/hwrng output: $RNG_HEX" >&2
    exit 1
fi

printf 'hello-standalone-virtio\n' > /tmp/probe.txt
printf 'second-file-payload\n' > /tmp/second.txt
echo "STANDALONE_VIRTIO_OK"
