#!/bin/sh
set -eu
PREV_HOST="$1"
until nc -z "$PREV_HOST" 9042 2>/dev/null; do
  sleep 0.5
done
exec cassandra-node /build /build/data
