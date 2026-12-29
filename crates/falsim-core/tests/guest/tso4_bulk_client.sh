#!/bin/sh
set -eu
export PATH=/falsim/tools/bin:/bin:/usr/bin
# Build a deterministic 2 MiB payload on the virtio-blk disk and flush it.
dd if=/dev/urandom of=/data/send.bin bs=65536 count=32 2>/dev/null
sync
want_sum=$(sha256sum /data/send.bin | awk '{print $1}')
want="OK 2097152 $want_sum"

# Wait for the server's TCP listener, then stream 2 MiB twice (exercising TSO4
# super-frames, mergeable RX buffers, EVENT_IDX, and virtio-blk sync writes).
round=1
while [ "$round" -le 2 ]; do
    attempt=0
    resp=""
    while [ "$attempt" -lt 20 ]; do
        resp=$( (cat /data/send.bin; usleep 200000) | nc -w 5 10.0.0.1 7100 2>/dev/null || true )
        if [ "$resp" = "$want" ]; then
            break
        fi
        usleep 50000
        attempt=$((attempt + 1))
    done
    if [ "$resp" != "$want" ]; then
        echo "MISMATCH round=$round want=[$want] got=[$resp]" >&2
        exit 1
    fi
    round=$((round + 1))
done
echo "TSO4_BULK_OK $want_sum"
