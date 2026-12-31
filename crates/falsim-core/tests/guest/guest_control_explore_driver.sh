#!/bin/sh
set -eu
export PATH=/falsim/tools/bin:/bin:/usr/bin

post_json() {
    path="$1"
    body="$2"
    len=$(printf '%s' "$body" | wc -c | tr -d ' ')
    printf 'POST %s HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \
        "$path" "$len" "$body" | nc 10.0.0.254 80
}

# Wait until svc posts its readiness signal by polling /sim/signals.
matched=0
i=0
while [ "$i" -lt 40 ]; do
    sig_resp=$(post_json "/sim/signals" '{}')
    case "$sig_resp" in
        *'"name":"svc_ready"'*)
            matched=1
            break
            ;;
    esac
    sleep 0.05
    i=$((i + 1))
done
if [ "$matched" -ne 1 ]; then
    echo "SIGNAL_POLL_FAIL $sig_resp" >&2
    exit 1
fi

part_resp=$(post_json "/sim/partition" '{"a":["driver"],"b":["svc"],"symmetric":true}')
case "$part_resp" in
    *'"ok":true'*) ;;
    *)
        echo "PARTITION_FAIL $part_resp" >&2
        exit 1
        ;;
esac

heal_resp=$(post_json "/sim/heal" '{}')
case "$heal_resp" in
    *'"ok":true'*) ;;
    *)
        echo "HEAL_FAIL $heal_resp" >&2
        exit 1
        ;;
esac

stall_resp=$(post_json "/sim/stall-disk" '{"node":"svc","duration_ms":10}')
case "$stall_resp" in
    *'"ok":true'*) ;;
    *)
        echo "STALL_DISK_FAIL $stall_resp" >&2
        exit 1
        ;;
esac

unstall_resp=$(post_json "/sim/unstall-disk" '{"node":"svc"}')
case "$unstall_resp" in
    *'"ok":true'*) ;;
    *)
        echo "UNSTALL_DISK_FAIL $unstall_resp" >&2
        exit 1
        ;;
esac

fork_resp=$(post_json "/fork" '{"branches":["only"]}')
case "$fork_resp" in
    *'409'*) ;;
    *)
        echo "EXPLORE_FORK_EXPECTED_409 $fork_resp" >&2
        exit 1
        ;;
esac

echo "EXPLORE_GUEST_CONTROL_OK"
