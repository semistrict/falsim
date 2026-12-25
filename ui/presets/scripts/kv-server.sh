#!/bin/sh
set -eu

export PATH=/falsim/tools/bin:/bin:/usr/bin
mkdir -p /data
STATE_FILE=/data/store.log
touch "$STATE_FILE"

echo "KV_SERVER_BOOT pid=$$ host=$(hostname)"

# Serve newline-delimited SET/GET/PING commands over TCP port 8080 using nc.
while true; do
    if command -v nc >/dev/null 2>&1; then
        nc -l -p 8080 -e /bin/sh -c '
            while IFS= read -r line; do
                case "$line" in
                    PING)
                        echo "PONG"
                        ;;
                    SET\ *)
                        rest=${line#SET }
                        echo "$rest" >> /data/store.log
                        sync
                        echo "OK"
                        ;;
                    COUNT)
                        wc -l < /data/store.log | tr -d " "
                        ;;
                    *)
                        echo "ERR"
                        ;;
                esac
            done
        ' 2>/dev/null || sleep 0.05
    else
        sleep 0.2
    fi
done
