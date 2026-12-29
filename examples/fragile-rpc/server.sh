#!/bin/sh
set -eu
sig() {
  printf 'POST /signal/%s HTTP/1.1\r\nHost: falsim\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "$1" "${#2}" "$2" | /falsim/tools/bin/nc falsim 80 >/dev/null
}
(while true; do /falsim/tools/bin/nc -l -p 7001 -e /bin/sh -c 'echo ok'; done) &
until grep -q ':1B59 ' /proc/net/tcp /proc/net/tcp6 2>/dev/null; do sleep 0.01; done
sig ready ok
wait
