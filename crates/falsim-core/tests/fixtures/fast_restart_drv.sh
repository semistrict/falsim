#!/bin/sh
set -e
sleep 0.12
r1=$(/falsim/tools/bin/nc -w 1 srv 7100 2>/dev/null || echo miss)
echo "CLI_R1=$r1"
sleep 1.40
r2=$(/falsim/tools/bin/nc -w 1 srv 7100 2>/dev/null || echo miss)
echo "CLI_R2=$r2"
sleep 1.38
r3=$(/falsim/tools/bin/nc -w 1 srv 7100 2>/dev/null || echo miss)
echo "CLI_R3=$r3"
