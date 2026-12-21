#!/bin/sh
set -eu
export PATH=/falsum/tools/bin:/bin:/usr/bin
exec tcpsvd -E 0.0.0.0 7000 /bin/sh -c 'IFS= read -r line && echo "PONG $line"'
