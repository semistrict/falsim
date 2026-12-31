#!/bin/sh
set -eu

post_json() {
    body=$2
    printf 'POST %s HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
        "$1" "${#body}" "$body" | /falsim/tools/bin/nc falsim 80
}

mode=${MODE:-fast}
resp=$(post_json /fork '{"callbacks":2}')
case "$resp" in
    *'"index":'*)
        if [ "$mode" = slow ]; then
            i=0
            while [ "$i" -lt 100000 ]; do
                i=$((i + 1))
            done
        fi
        post_json /fork '{"result":"ok"}' >/dev/null
        exit 99
        ;;
    *'"ok"'*'"ok"'*)
        exit 0
        ;;
    *)
        echo "unexpected callback response: $resp" >&2
        exit 1
        ;;
esac
