#!/bin/sh
set -eu
version=v1
echo "READY app $version"
while true
do
    printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s\n' "$version" | /falsim/tools/bin/nc -l -p 8080 >/dev/null
done
