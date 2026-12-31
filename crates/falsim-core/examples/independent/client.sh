#!/bin/sh
set -eu
post_json() {
    printf 'POST %s HTTP/1.1\r\nHost: falsim\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
        "$1" "${#2}" "$2" | /falsim/tools/bin/nc falsim 80
}
sleep 0.2
echo "BROWSER READY"
post_json /signal/browser-ready '{}' >/dev/null
setup=$(cat /src/setup)
[ "$setup" != fail ] || exit 1
version=$(printf 'GET / HTTP/1.0\r\n\r\n' | /falsim/tools/bin/nc -w 2 app 8080 | tail -1)
post_json /signal/logged-in '{}' >/dev/null
branches='"first"'
if [ -f /src/tests/response.mjs ]; then
    branches="$branches,\"response.mjs\""
fi
reply=$(post_json /fork "{\"branches\":[$branches]}")
case "$reply" in
    *response.mjs*) cat /src/leaf ;;
esac
echo "RESULT $setup $version"
