#!/bin/sh
set -e
sentinel=absent
if [ -f /data/sentinel ]; then
    sentinel=$(cat /data/sentinel)
fi
env_inc="${FALSIM_NODE_INCARNATION:-unset}"
cov_inc="none"
if [ -e /dev/falsim-cov ]; then
    cov_inc=$(od -An -j116 -N4 -tu4 /dev/falsim-cov 2>/dev/null | tr -d ' \n')
fi
meta_body=$(printf 'GET /meta HTTP/1.0\r\nHost: falsim\r\n\r\n' | /falsim/tools/bin/nc -w 1 falsim 80 2>/dev/null | tr -d '\r\n' || true)
has_meta_inc=0
case "$meta_body" in
    *'"incarnation":'*) has_meta_inc=1 ;;
esac
n=0
[ -f /data/boots ] && n=$(wc -l < /data/boots)
n=$((n + 1))
echo "boot-$n" >> /data/boots
echo "inc-$env_inc-boot-$n" > /data/sentinel
sync
echo "REP_BOOT n=$n sentinel=$sentinel env_inc=$env_inc cov_inc=$cov_inc has_meta_inc=$has_meta_inc"
while true; do
    printf 'srv-inc%s-b%s-prev:%s\n' "$env_inc" "$n" "$sentinel" | /falsim/tools/bin/nc -l -p 7100 >/dev/null 2>&1
done
