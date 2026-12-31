#!/bin/sh
set -eu
control() {
  printf 'POST /sim/%s HTTP/1.1\r\nHost: falsim\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{"node":"n1"}' \
    "$1" | /falsim/tools/bin/nc falsim 80 | grep '"ok":true'
}
read_state() {
  until state=$(/falsim/tools/bin/nc -w 1 n1 7000); do sleep 0.01; done
  [ "$state" = "$1" ]
}
read_state written
control disk-stats | grep -E '"flushes":[1-9]'
control crash
control disk-stats | grep '"power_losses":1'
control restart
read_state recovered
