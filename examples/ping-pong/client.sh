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
probe() {
  /falsim/tools/bin/nc -w 1 "$1" 7000 2>/dev/null || echo "blocked"
}
bar start
sig phase1 "n1=$(probe node1) n2=$(probe node2)"
bar phase2
sig phase2 "n1=$(probe node1) n2=$(probe node2)"
bar phase3
sig phase3 "n1=$(probe node1) n2=$(probe node2)"
sig done ok
