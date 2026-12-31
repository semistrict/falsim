#!/bin/sh
set -eu
version=v1
echo "READY app $version"
if [ "$version" = v3 ]; then
    /falsim/tools/bin/nc -w 1 browser 9090 </dev/null || true
fi
while true
do
    printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s\n' "$version" | /falsim/tools/bin/nc -l -p 8080 >/dev/null
done
