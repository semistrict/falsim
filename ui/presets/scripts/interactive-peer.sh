#!/bin/sh
set -eu

export PATH=/falsum/tools/bin:/bin:/usr/bin
mkdir -p /data
BOOT_LOG=/data/boots.txt
echo "boot-pid=$$" >> "$BOOT_LOG"
sync
echo "PEER_READY boots=$(wc -l < "$BOOT_LOG" | tr -d ' ')"

tick=0
while true; do
    tick=$((tick + 1))
    echo "PEER_TICK=$tick"
    sleep 0.5
done
