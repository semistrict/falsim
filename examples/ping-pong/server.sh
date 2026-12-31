#!/bin/sh
set -eu
echo "hello-from-$1" > /tmp/reply
while true; do /falsim/tools/bin/nc -l -p 7000 -e /bin/sh -c 'cat /tmp/reply'; done
