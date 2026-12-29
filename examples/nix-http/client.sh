#!/bin/sh
set -eu
curl -sf http://falsim/barrier/start >/dev/null
r1=$(curl -sf --max-time 1 http://api:8000/greeting.txt || echo blocked)
curl -sf -X POST -d "$r1" http://falsim/signal/r1 >/dev/null
curl -sf http://falsim/barrier/r2 >/dev/null
r2=$(curl -sf --max-time 1 http://api:8000/greeting.txt || echo blocked)
curl -sf -X POST -d "$r2" http://falsim/signal/r2 >/dev/null
curl -sf http://falsim/barrier/r3 >/dev/null
r3=$(curl -sf --max-time 1 http://api:8000/greeting.txt || echo blocked)
curl -sf -X POST -d "$r3" http://falsim/signal/r3 >/dev/null
curl -sf -X POST -d "ok" http://falsim/signal/done >/dev/null
