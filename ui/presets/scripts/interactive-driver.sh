#!/bin/sh
set -eu

export PATH=/falsim/tools/bin:/bin:/usr/bin
echo "DRIVER_READY ip=10.0.0.2"
echo "state=initial" > /tmp/driver-state.txt

tick=0
while true; do
    tick=$((tick + 1))
    if ping -c 1 -W 1 10.0.0.1 >/dev/null 2>&1; then
        echo "DRIVER_TICK=$tick peer=reachable"
        echo "tick=$tick peer=reachable" > /tmp/driver-state.txt
    else
        echo "DRIVER_TICK=$tick peer=unreachable"
        echo "tick=$tick peer=unreachable" > /tmp/driver-state.txt
    fi
    sleep 0.4
done
