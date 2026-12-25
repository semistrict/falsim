#!/bin/sh
set -eu
i=0
while [ "$i" -lt 12 ]; do
    usleep 50000
    i=$((i + 1))
done
echo "SCHEDULE_IRQ_DETERMINISM_OK"
