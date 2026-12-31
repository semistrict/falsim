#!/bin/sh
set -eu
if [ ! -f /data/durable.txt ]; then
  printf 'HELLO_DURABLE\n' > /data/durable.txt
  sync
  printf 'SHOULD_BE_LOST\n' > /data/volatile.txt
  echo written > /tmp/state
else
  [ "$(cat /data/durable.txt)" = HELLO_DURABLE ]
  echo recovered > /tmp/state
fi
while true; do /falsim/tools/bin/nc -l -p 7000 -e /bin/sh -c 'cat /tmp/state'; done
