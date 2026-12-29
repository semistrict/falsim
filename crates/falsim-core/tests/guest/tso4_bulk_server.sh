#!/bin/sh
set -eu
export PATH=/falsim/tools/bin:/bin:/usr/bin
if [ "${1:-}" = "--handle" ]; then
    head -c 2097152 > /data/recv.bin
    sync
    sz=$(wc -c < /data/recv.bin)
    sum=$(sha256sum /data/recv.bin | awk '{print $1}')
    echo "OK $sz $sum"
    exit 0
fi
exec tcpsvd -E 0.0.0.0 7100 /bin/sh "$0" --handle
