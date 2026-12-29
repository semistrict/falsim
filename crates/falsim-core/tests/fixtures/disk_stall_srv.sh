#!/bin/sh
set -eu

# Baseline write before stall must succeed cleanly.
dd if=/dev/zero of=/data/seed.bin bs=4096 count=1 oflag=direct 2>/dev/null
echo "STALL_BASELINE_OK"

# Wait until scheduled StallDisk (at 150ms..450ms) is active.
sleep 0.16

now_ms() {
    awk '{print int($1 * 1000)}' /proc/uptime
}

T0=$(now_ms)
dd if=/dev/zero of=/data/stalled.bin bs=4096 count=1 oflag=direct 2>/dev/null
T1=$(now_ms)
ELAPSED=$((T1 - T0))
echo "STALL_DONE elapsed_ms=$ELAPSED"
if [ "$ELAPSED" -lt 150 ]; then
    echo "STALL_TOO_SHORT=$ELAPSED"
    exit 10
fi

# Wait until scheduled SetDiskError (at 550ms..850ms) is active.
sleep 0.15
if dd if=/dev/zero of=/data/err.bin bs=4096 count=1 oflag=direct 2>/dev/null; then
    echo "TRANSIENT_EIO_MISSED"
    exit 11
fi
echo "TRANSIENT_EIO_OK"

# Wait past SetDiskError expiry (850ms) and verify disk heals cleanly.
sleep 0.35
dd if=/dev/zero of=/data/healed.bin bs=4096 count=1 oflag=direct 2>/dev/null
echo "TRANSIENT_HEALED_OK"
