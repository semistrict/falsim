#!/bin/sh
set -e
n=0
[ -f /data/boots ] && n=$(wc -l < /data/boots)
prev_unflushed=absent
if [ -f /data/unflushed ]; then
    prev_unflushed=$(cat /data/unflushed)
fi
n=$((n + 1))
echo "boot-$n" >> /data/boots
sync
echo "dirty-$n" > /data/unflushed
now_s=$(date +%s)
rnd=$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')
hwrng=$(od -An -N8 -tx8 /dev/hwrng | tr -d ' ')
echo "SRV_BOOT n=$n now=$now_s prev_unflushed=$prev_unflushed rnd=$rnd hwrng=$hwrng"
while true; do
    printf 'srv-b%s-r%s\n' "$n" "$rnd" | /falsim/tools/bin/nc -l -p 7100 >/dev/null 2>&1
done
