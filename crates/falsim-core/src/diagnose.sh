# The host supplies BusyBox, pid, file count, paths and command.
# All output except our framed archive stays off the inspection console.
set -eu
# Keep helper state in positional parameters until the command finishes.
# Assigning an inherited shell variable would also change its exported value.
set -- "$("$1" mktemp -d /tmp/falsim-diagnose.XXXXXX)" "$@"
[ -n "$1" ] || exit 1
kill -CONT "$3"
(
    shift "$((4 + $4))"
    "$@"
) </dev/null >"$1/stdout" 2>"$1/stderr" && code=0 || code=$?
dir=$1
B=$2
count=$4
shift 4
printf '%s\n' "$code" >"$dir/status"
i=0
while [ "$i" -lt "$count" ]; do
    if [ -f "$1" ]; then
        "$B" cat <"$1" >"$dir/file-$i"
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
