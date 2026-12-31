#!/bin/sh
set -eu
while true; do /falsim/tools/bin/nc -l -p 7001 -e /bin/sh -c 'echo ok'; done
