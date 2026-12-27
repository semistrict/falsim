#!/bin/sh
set -eu

export PATH=/falsim/tools/bin:/bin:/usr/bin

# Verify canonical 3-leaf cache topology (L1 Data, L1 Instruction, L2 Unified)
# with no heterogeneous host-core L3 leaf leaking through EL1 CLIDR_EL1.
test "$(cat /sys/devices/system/cpu/cpu0/cache/index0/level)" = "1"
test "$(cat /sys/devices/system/cpu/cpu0/cache/index0/type)" = "Data"
test "$(cat /sys/devices/system/cpu/cpu0/cache/index1/level)" = "1"
test "$(cat /sys/devices/system/cpu/cpu0/cache/index1/type)" = "Instruction"
test "$(cat /sys/devices/system/cpu/cpu0/cache/index2/level)" = "2"
test "$(cat /sys/devices/system/cpu/cpu0/cache/index2/type)" = "Unified"
test ! -e /sys/devices/system/cpu/cpu0/cache/index3

RNG=$(dd if=/dev/hwrng bs=32 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
test "${#RNG}" -eq 64
ping -c 1 -W 2 10.0.0.2 >/dev/null
echo "HVF_NESTED_CACHE_DETERMINISM_OK:$RNG"
