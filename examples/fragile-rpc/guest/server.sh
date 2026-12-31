#!/bin/sh
set -eu
while true; do nc -l -p 7001 -e /bin/sh -c 'echo ok'; done
