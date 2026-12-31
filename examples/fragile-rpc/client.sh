#!/bin/sh
set -eu
until [ "$(/falsim/tools/bin/nc -w 1 server 7001)" = ok ]; do sleep 0.01; done
for i in 1 2 3 4 5; do
  sleep 0.2
  resp=$(/falsim/tools/bin/nc -w 1 server 7001)
  echo "rpc $i -> $resp"
  [ "$resp" = "ok" ]
done
