#!/bin/sh
set -eu
if [ ! -f /data/durable.txt ]; then
  echo "BOOT1: writing durable + volatile"
  printf 'HELLO_DURABLE\n' > /data/durable.txt
  sync
  printf 'SHOULD_BE_LOST\n' > /data/volatile.txt
  wget -qO- "http://falsim/signal/written" >/dev/null 2>&1 || true
  sleep 30
else
  durable=$(cat /data/durable.txt 2>/dev/null || echo MISSING)
  volatile=$(cat /data/volatile.txt 2>/dev/null || echo LOST)
  echo "BOOT2: durable=$durable"
  echo "BOOT2: volatile=$volatile"
  wget -qO- "http://falsim/signal/recovered?durable=${durable}&volatile=${volatile}" >/dev/null 2>&1 || true
fi
