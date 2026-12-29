#!/bin/sh
set -e
sleep 0.12
r1=$(/falsim/tools/bin/nc -w 1 srv 7100 2>/dev/null || echo miss)
echo "DRV_R1=$r1"
sleep 0.55
r2=$(/falsim/tools/bin/nc -w 1 srv 7100 2>/dev/null || echo miss)
echo "DRV_R2=$r2"
sleep 0.65
r3=$(/falsim/tools/bin/nc -w 1 srv 7100 2>/dev/null || echo miss)
echo "DRV_R3=$r3"
sleep 0.65
r4=$(/falsim/tools/bin/nc -w 1 srv 7100 2>/dev/null || echo miss)
echo "DRV_R4=$r4"
