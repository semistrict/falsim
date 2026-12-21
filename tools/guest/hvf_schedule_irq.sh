#!/bin/sh
set -eu
i=0
while [ "$i" -lt 12 ]; do
    usleep 50000
    i=$((i + 1))
done
echo "HVF_SCHEDULE_IRQ_OK"
