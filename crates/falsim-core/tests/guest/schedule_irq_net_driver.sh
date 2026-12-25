#!/bin/sh
set -eu
export PATH=/falsim/tools/bin:/bin:/usr/bin
i=0
until [ -n "$(echo READY | nc -w 1 10.0.0.1 7000 2>/dev/null)" ] || [ "$i" -ge 40 ]; do
    usleep 20000
    i=$((i + 1))
done
k=1
while [ "$k" -le 20 ]; do
    resp=$(echo "PING-$k" | nc -w 1 10.0.0.1 7000 2>/dev/null || true)
    if [ "$resp" != "PONG PING-$k" ]; then
        echo "MISMATCH k=$k resp=$resp" >&2
        exit 1
    fi
    usleep 30000
    k=$((k + 1))
done
echo "SCHEDULE_IRQ_NET_OK"
