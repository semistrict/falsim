#!/bin/sh
set -eu

until nc -z db 5432 2>/dev/null; do
  sleep 0.25
done
echo DB_PORT_OPEN
exec sh scripts/start-docker.sh
