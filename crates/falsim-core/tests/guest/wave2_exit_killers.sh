#!/bin/sh
set -eu
export PATH=/falsim/tools/bin:/bin:/usr/bin

# Exercise shared-page timer arming, sync virtio-blk I/O, and buffered file/process
# trace events (OPEN, CLOSE, RENAME, UNLINK, FORK, EXIT) inside one cluster run.
i=0
while [ "$i" -lt 24 ]; do
    f="/data/w2_${i}.tmp"
    d="/data/w2_${i}.dat"
    printf 'wave2-payload-%04d\n' "$i" > "$f"
    mv "$f" "$d"
    if [ "$i" -ge 8 ]; then
        prev=$((i - 8))
        rm -f "/data/w2_${prev}.dat"
    fi
    i=$((i + 1))
done
sync
sleep 0.02
count=$(ls /data/w2_*.dat | wc -l)
echo "WAVE2_FILES_OK count=$count"
