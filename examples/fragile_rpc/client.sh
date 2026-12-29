#!/bin/sh
set -eu
sig() {
  printf 'POST /signal/%s HTTP/1.1\r\nHost: falsim\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "$1" "${#2}" "$2" | /falsim/tools/bin/nc falsim 80 >/dev/null
}
bar() {
  printf 'GET /barrier/%s HTTP/1.1\r\nHost: falsim\r\nConnection: close\r\n\r\n' \
    "$1" | /falsim/tools/bin/nc falsim 80 >/dev/null
}
bar start
for i in 1 2 3 4 5; do
  resp=$(/falsim/tools/bin/nc -w 1 server 7001)
  echo "rpc $i -> $resp"
  [ "$resp" = "ok" ]
  sleep 0.2
done
sig client_ok passed
