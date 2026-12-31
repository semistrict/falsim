#!/bin/sh
# The host selects the trial from the cached, initialized PostgreSQL fork.
set -eu
fork_trial() {
    wget -qO- --post-data='{"branches":["prepare"]}' http://falsim/fork
}
trial=$(fork_trial | sed -n 's/.*"branch":"\([^"]*\)".*/\1/p')
if [ "$trial" = prepare ]; then exit 0; fi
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
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            run_batch -t 25
            fork_trial >/dev/null
        done ;;
    *) exit 2 ;;
esac
test "$(psql -XAt -d postgres -c 'SELECT count(*) FROM pgbench_history')" = "$expected"
psql -XAt -v ON_ERROR_STOP=1 -d postgres -c "select 'history=' || md5(string_agg(concat_ws(',',aid,bid,tid,delta),'|' order by aid,bid,tid,delta)) from pgbench_history"
echo VERIFIED
