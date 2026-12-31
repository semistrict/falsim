#!/bin/sh
set -eu
export PATH=/falsim/tools/bin:/bin:/usr/bin

body='{"ready":true}'
len=$(printf '%s' "$body" | wc -c | tr -d ' ')
printf 'POST /signal/svc_ready HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \
    "$len" "$body" | nc 10.0.0.254 80 >/dev/null
sleep 1
