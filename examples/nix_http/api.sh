#!/bin/sh
set -eu
echo 'hello-from-nix' > /build/greeting.txt
python3 -m http.server 8000 --directory /build &
until grep -q ':1F40 ' /proc/net/tcp /proc/net/tcp6 2>/dev/null; do sleep 0.01; done
python3 -c 'import urllib.request; urllib.request.urlopen("http://falsim/signal/ready")'
wait
