#!/bin/sh
set -eu
request() {
    /falsim/tools/bin/nc -w 1 srv 7000 2>/dev/null
}
report() {
    printf 'POST /signal/reply HTTP/1.1\r\nHost: falsim\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' "${#1}" "$1" |
        /falsim/tools/bin/nc falsim 80 >/dev/null
}
until first=$(request) && [ "$first" = pong ]; do
    /falsim/tools/bin/sleep 0.01
done
report "$first"
/falsim/tools/bin/sleep 2
report "$(request || echo blocked)"
