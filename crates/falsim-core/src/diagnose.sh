# The host supplies positional arguments (pid, file count, paths, command).
# All output except our framed archive stays off the inspection console.
set -eu
pid=$1
count=$2
shift 2
dir=$("$B" mktemp -d /tmp/falsim-diagnose.XXXXXX)
# Shift off the paths only in the subshell that runs the command.
(
    shift "$count"
    kill -CONT "$pid"
    code=0
    ("$@") </dev/null >"$dir/stdout" 2>"$dir/stderr" || code=$?
    printf '%s\n' "$code" >"$dir/status"
)
i=0
while [ "$i" -lt "$count" ]; do
    if [ -f "$1" ]; then
        "$B" cat -- "$1" >"$dir/file-$i"
    else
        : >"$dir/missing-$i"
    fi
    shift
    i=$((i + 1))
done
cd "$dir"
set -- status stdout stderr
i=0
while [ "$i" -lt "$count" ]; do
    if [ -f "file-$i" ]; then
        set -- "$@" "file-$i"
    else
        set -- "$@" "missing-$i"
    fi
    i=$((i + 1))
done
printf '\036falsim-diagnose\n'
"$B" tar -cf - "$@"
printf '\036falsim-done\n'
