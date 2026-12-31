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

fork_resp=$(post_json "/fork" '{"branches":["alpha","beta"]}')
case "$fork_resp" in
    *'"branch":"alpha"'*) branch="alpha" ;;
    *'"branch":"beta"'*) branch="beta" ;;
    *)
        echo "FORK_FAIL $fork_resp" >&2
        exit 1
        ;;
esac

printf 'branch-%s\n' "$branch" > /tmp/branch.txt

cat_resp=$(post_json "/sim/cat" '{"node":"driver","path":"/tmp/branch.txt"}')
case "$cat_resp" in
    *'Content-Type: application/octet-stream'*'branch-'"$branch"*) ;;
    *)
        echo "CAT_FAIL $cat_resp" >&2
        exit 1
        ;;
esac

files_resp=$(post_json "/sim/files" '{"node":"driver","path":"/tmp"}')
case "$files_resp" in
    *'branch.txt'*'"found":true'*) ;;
    *)
        echo "FILES_FAIL $files_resp" >&2
        exit 1
        ;;
esac

rep_resp=$(post_json "/sim/report" "{\"branch\":\"$branch\"}")
case "$rep_resp" in
    *'"ok":true'*) ;;
    *)
        echo "REPORT_FAIL $rep_resp" >&2
        exit 1
        ;;
esac

echo "FORK_BRANCH_OK $branch"
