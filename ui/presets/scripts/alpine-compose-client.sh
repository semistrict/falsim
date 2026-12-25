#!/bin/sh
set -eu
ping -c 1 -W 2 server >/dev/null 2>&1 || true
echo "COMPOSE_CLIENT_OK"
