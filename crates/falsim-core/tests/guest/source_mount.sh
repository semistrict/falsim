#!/bin/sh
set -eu
export PATH=/falsim/tools/bin
test "$(stat -c %Y /source/sub/input)" = 1234567890
test "$(cat /source/sub/input)" = initial
if echo change > /fixed; then exit 21; fi
test "$(cat /fixed)" = fixed
test "$(wc -c < /source/binary)" -eq 131073
printf abcd | dd of=/source/binary bs=1 seek=65534 conv=notrunc 2>/dev/null
test "$(dd if=/source/binary bs=1 skip=65534 count=4 2>/dev/null)" = abcd
test ! -e /source/missing
test "$(ls -1 /source/listed)" = first
test -f /source/unused
: < /source/unused
echo fresh > /source/discard
test "$(cat /source/discard)" = fresh
mkdir /source/generated
echo before > /source/generated/temp
mv /source/generated/temp /source/generated/result
test "$(stat -c %Y /source/generated/result)" -gt 0
touch -d @1234567890 /source/generated/result
test "$(stat -c %X:%Y /source/generated/result)" = 1234567890:1234567890
rm /source/sub/input
sleep 1
test ! -e /source/missing
test "$(ls -1 /source/listed)" = first
test "$(cat /source/unvisited/new)" = "created after snapshot"
test "$(wc -c < /source/binary)" -eq 131073
test "$(dd if=/source/binary bs=1 skip=65534 count=4 2>/dev/null)" = abcd
echo x > /source/binary
test "$(wc -c < /source/binary)" -eq 2
test ! -e /source/sub/input
test "$(cat /source/generated/result)" = before
test "$(stat -c %X:%Y /source/generated/result)" = 1234567890:1234567890
echo after >> /source/generated/result
test "$(stat -c %Y /source/generated/result)" != 1234567890
test "$(wc -l < /source/generated/result)" -eq 2
later=$(cat /source/later)
echo "observed=$later"
case "$later" in
    later|other) ;;
    *) exit 22 ;;
esac
