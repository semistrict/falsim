#!/bin/sh
set -eu
probe() {
  /falsim/tools/bin/nc -w 1 "$1" 7000 2>/dev/null || echo blocked
}
ready() {
  until [ "$(probe "$1")" = "hello-from-$1" ]; do sleep 0.01; done
}
control() {
  printf 'POST /%s HTTP/1.1\r\nHost: falsim\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
    "$1" "${#2}" "$2" | /falsim/tools/bin/nc falsim 80 | grep '"ok":true'
}
ready node1
ready node2
case "$(control fork '{"branches":["node1","node2"]}')" in
  *node1*)
    control sim/partition '{"a":["node1"]}'
    control sim/set-link '{"from":"client","to":"node2","latency_ms":10}'
    [ "$(probe node1)" = blocked ]
    [ "$(probe node2)" = hello-from-node2 ] ;;
  *node2*)
    control sim/partition '{"a":["node2"]}'
    [ "$(probe node1)" = hello-from-node1 ]
    [ "$(probe node2)" = blocked ] ;;
  *) exit 1 ;;
esac
control sim/heal '{}'
control sim/crash '{"node":"node2"}'
sleep 0.15
control sim/restart '{"node":"node2"}'
ready node2
[ "$(probe node1)" = hello-from-node1 ]
