#!/bin/sh
set -eu

post_json() {
    body=$2
    printf 'POST %s HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
        "$1" "${#body}" "$body" | /falsim/tools/bin/nc falsim 80
}

wait_srv() {
    until [ "$(/falsim/tools/bin/nc -w 1 srv 7000 2>/dev/null || true)" = pong ]; do
        /falsim/tools/bin/sleep 0.01
    done
}

run_callbacks() {
    tag=$1
    resp=$(post_json /fork '{"callbacks":2}')
    case "$resp" in
        *'"index":0'*)
            [ ! -f /tmp/child ]
            touch /tmp/child
            wait_srv
            # A later sibling on this worker must see the original live server.
            post_json /sim/crash '{"node":"srv"}' | grep '"ok":true' >/dev/null
            post_json /fork "{\"result\":\"${tag}-0\"}" >/dev/null
            exit 99
            ;;
        *'"index":1'*)
            [ ! -f /tmp/child ]
            touch /tmp/child
            wait_srv
            post_json /fork "{\"result\":\"${tag}-1\"}" >/dev/null
            exit 99
            ;;
        *"\"${tag}-0\""*"\"${tag}-1\""*)
            [ ! -f /tmp/child ]
            ;;
        *)
            echo "unexpected callback response: $resp" >&2
            exit 1
            ;;
    esac
}

wait_srv
run_callbacks pre

# Cross a reboot boundary between callback batches.
post_json /sim/crash '{"node":"srv"}' | grep '"ok":true' >/dev/null
post_json /sim/restart '{"node":"srv"}' | grep '"ok":true' >/dev/null
wait_srv
/falsim/tools/bin/sleep 0.6

run_callbacks post

if [ "${BRANCH:-}" = 1 ]; then
    branch_resp=$(post_json /fork '{"branches":["a","b"]}')
    case "$branch_resp" in
        *'"branch":"a"'*|*'"branch":"b"'*)
            wait_srv
            ;;
        *)
            echo "unexpected branch response: $branch_resp" >&2
            exit 1
            ;;
    esac
fi
