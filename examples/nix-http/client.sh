#!/bin/sh
set -eu
greeting() {
  curl -sf --max-time 1 http://api:8000/greeting.txt
}
until greeting >/dev/null; do sleep 0.05; done
[ "$(greeting)" = hello-from-nix ]
curl -fsS --json '{"a":["api"],"b":["client"]}' http://falsim/sim/partition
if greeting; then exit 1; fi
curl -fsS --json '{}' http://falsim/sim/heal
[ "$(greeting)" = hello-from-nix ]
