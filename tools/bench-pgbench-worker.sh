#!/bin/sh
# Wait for every restored VM to be ready before starting its own workload.
set -eu
barrier() {
    wget -qO- "http://falsim/barrier/$1"
}
trial=$(barrier start)
mode=${trial%-*}
seed=${trial##*-}
run_batch() {
    pgbench --random-seed="$seed" -c 4 -j 1 -n "$@" postgres
    seed=$((seed + 1))
}
expected=1000
case "$mode" in
    read) run_batch -S -t 250; expected=0 ;;
    write) run_batch -t 250 ;;
    snapshot)
        for batch in 1 2 3 4 5 6 7 8 9 10; do
            run_batch -t 25
            barrier "batch$batch" >/dev/null
        done ;;
    *) exit 2 ;;
esac
barrier "done" >/dev/null
test "$(psql -XAt -d postgres -c 'SELECT count(*) FROM pgbench_history')" = "$expected"
psql -XAt -v ON_ERROR_STOP=1 -d postgres -c "select 'history=' || md5(string_agg(concat_ws(',',aid,bid,tid,delta),'|' order by aid,bid,tid,delta)) from pgbench_history"
barrier verified >/dev/null
