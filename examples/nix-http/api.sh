#!/bin/sh
set -eu
echo 'hello-from-nix' > /build/greeting.txt
exec python3 -m http.server 8000 --directory /build
