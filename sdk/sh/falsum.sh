# SPDX-License-Identifier: MIT
#
# The Falsum SDK for shell scripts: assertions and test marks a script
# writes to /dev/falsum, which `falsum check` judges on every run it
# tries. Outside Falsum there is no /dev/falsum and every call does
# nothing but run its command. sdk/README.md says what each one means.
#
#   . ./falsum.sh
#   rows=$(sqlite3 "$db" 'select count(*) from users')
#   falsum_always users-kept "rows=$rows" test "$rows" -eq 3
#   falsum_sometimes cache-was-warm test -s "$cache"
#   falsum_test_begin "migration keeps users"
#   falsum_test_end pass "migration keeps users"
#
# An id has no spaces. falsum_always and falsum_sometimes run the command
# after the id (and the message) and return its status. Each id writes a
# pass or a hit once, and a failure or a miss once, per shell, since every
# write costs the VM an exit.

FALSUM_DEVICE=/dev/falsum
# The lines written once already, by key. Every variable this file sets
# starts with FALSUM_ or rewind_, so a script's own are left alone.
FALSUM_SENT=" "

# Writes one line to the device, when there is one.
falsum_say() {
  [ -w "$FALSUM_DEVICE" ] || return 0
  printf 'falsum-sdk 1 %s\n' "$*" > "$FALSUM_DEVICE"
}

# falsum_say_once KEY WORDS...: writes WORDS the first time KEY is seen.
falsum_say_once() {
  case "$FALSUM_SENT" in
    *" $1 "*) return 0 ;;
  esac
  FALSUM_SENT="$FALSUM_SENT$1 "
  shift
  falsum_say "$@"
}

# falsum_always ID MESSAGE COMMAND...: COMMAND succeeds every time.
falsum_always() {
  falsum_id=$1 falsum_message=$2
  shift 2
  if "$@"; then
    falsum_say_once "always-pass:$falsum_id" always pass "$falsum_id"
    return 0
  else
    falsum_status=$?
    falsum_say_once "always-fail:$falsum_id" always fail "$falsum_id" "$falsum_message"
    return $falsum_status
  fi
}

# falsum_sometimes ID COMMAND...: some run makes COMMAND succeed.
falsum_sometimes() {
  falsum_id=$1
  shift
  if "$@"; then
    falsum_say_once "sometimes-hit:$falsum_id" sometimes hit "$falsum_id"
    return 0
  else
    falsum_status=$?
    falsum_say_once "sometimes-miss:$falsum_id" sometimes miss "$falsum_id"
    return $falsum_status
  fi
}

# falsum_unreachable ID [MESSAGE]: no run gets here.
falsum_unreachable() {
  falsum_say_once "unreachable:$1" unreachable "$@"
}

# falsum_test_begin NAME: a test starts.
falsum_test_begin() {
  falsum_say test-begin "$*"
}

# falsum_test_end pass|fail|skip NAME: the test ended.
falsum_test_end() {
  falsum_say test-end "$@"
}
