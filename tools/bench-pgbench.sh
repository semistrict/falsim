#!/bin/sh
# Run the same fixed amount of work on every filesystem. The host times
# the markers because guest time is virtual.
set -eu
export PGDATA=/tmp/pg PGHOST=/tmp LC_ALL=C
initdb --waldir="$1/wal" --no-locale --auth=trust --no-sync --no-data-checksums >/dev/null
pg_ctl -l /tmp/postgres.log -o "-k /tmp -c listen_addresses='' -c shared_buffers=32MB" -w start || {
    cat /tmp/postgres.log
    exit 1
}
trap 'pg_ctl -m fast -w stop' EXIT
mkdir "$1/tables"
psql -X -v ON_ERROR_STOP=1 -d postgres -c "CREATE TABLESPACE bench LOCATION '$1/tables'"
pgbench -i -s 1 --tablespace=bench --index-tablespace=bench postgres
psql -X -v ON_ERROR_STOP=1 -d postgres -c CHECKPOINT
if [ "${2:-}" = parallel ]; then
    /bin/sh /worker.sh
    exit 0
fi
echo BENCH_START
pgbench --random-seed=42 -c 4 -j 1 -t 250 -n postgres
echo BENCH_END
test "$(psql -XAt -d postgres -c 'SELECT count(*) FROM pgbench_history')" = 1000
