#!/bin/sh
set -eu
sig() {
  printf 'POST /signal/%s HTTP/1.1\r\nHost: falsim\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "$1" "${#2}" "$2" | /falsim/tools/bin/nc falsim 80 >/dev/null
}
NODE_NAME="$1"
echo "hello-from-${NODE_NAME}" > /tmp/reply
(while true; do /falsim/tools/bin/nc -l -p 7000 -e /bin/sh -c 'cat /tmp/reply'; done) &
until grep -q ':1B58 ' /proc/net/tcp /proc/net/tcp6 2>/dev/null; do sleep 0.01; done
sig ready "$NODE_NAME"
wait
