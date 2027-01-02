#!/bin/sh
set -eu

APP_URL="${APP_URL:-http://app:8000}"
TIME_LIMIT="${BOMBADIL_TIME_LIMIT:-3s}"
SPEC_PATH="${BOMBADIL_SPEC:-/spec/todomvc.ts}"

# Wait for the static TodoMVC server on the app VM.
i=0
while [ "$i" -lt 100 ]; do
  if curl -fsS "$APP_URL/" >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 0.1
done

mkdir -p "$XDG_CACHE_HOME" "$XDG_CONFIG_HOME" /tmp/bombadil

# Signal ready so `falsim explore --warm-until-signal app-ready` snapshots here.
curl -fsS -X POST http://falsim/signal/app-ready >/dev/null 2>&1 || true

exec bombadil browser test \
  --headless \
  --no-sandbox \
  --no-screenshots \
  --time-limit "$TIME_LIMIT" \
  --output-path /tmp/bombadil/trace.bin \
  --output-path-overwrite \
  --coverage-symbols /tmp/bombadil/coverage-symbols.jsonl \
  "$APP_URL" \
  "$SPEC_PATH"
