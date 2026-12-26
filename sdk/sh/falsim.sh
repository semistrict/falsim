# SPDX-License-Identifier: MIT
#
# The Falsim SDK for shell scripts: assertions and test marks a script
# writes to /dev/falsim, which `falsim check` judges on every run it
# tries. Outside Falsim there is no /dev/falsim and every call does
# nothing but run its command. sdk/README.md says what each one means.
#
#   . ./falsim.sh
#   rows=$(sqlite3 "$db" 'select count(*) from users')
#   falsim_always users-kept "rows=$rows" test "$rows" -eq 3
#   falsim_sometimes cache-was-warm test -s "$cache"
#   falsim_test_begin "migration keeps users"
#   falsim_test_end pass "migration keeps users"
#
# An id has no spaces. falsim_always and falsim_sometimes run the command
# after the id (and the message) and return its status. Each id writes a
# pass or a hit once, and a failure or a miss once, per shell, since every
# write costs the VM an exit.

FALSIM_DEVICE=/dev/falsim
# In a VM on a node, which mounts the node's image at /falsim.
[ -e "$FALSIM_DEVICE" ] || FALSIM_DEVICE=/falsim/mark
# The lines written once already, by key. Every variable this file sets
# starts with FALSIM_ or rewind_, so a script's own are left alone.
FALSIM_SENT=" "

# Writes one line to the device, when there is one.
falsim_say() {
  [ -w "$FALSIM_DEVICE" ] || return 0
  printf 'falsim-sdk 1 %s\n' "$*" >> "$FALSIM_DEVICE"
}

# falsim_say_once KEY WORDS...: writes WORDS the first time KEY is seen.
falsim_say_once() {
  case "$FALSIM_SENT" in
    *" $1 "*) return 0 ;;
  esac
  FALSIM_SENT="$FALSIM_SENT$1 "
  shift
  falsim_say "$@"
}

# falsim_always ID MESSAGE COMMAND...: COMMAND succeeds every time.
falsim_always() {
  falsim_id=$1 falsim_message=$2
  shift 2
  if "$@"; then
    falsim_say_once "always-pass:$falsim_id" always pass "$falsim_id"
    return 0
  else
    falsim_status=$?
    falsim_say_once "always-fail:$falsim_id" always fail "$falsim_id" "$falsim_message"
    return $falsim_status
  fi
}

# falsim_sometimes ID COMMAND...: some run makes COMMAND succeed.
falsim_sometimes() {
  falsim_id=$1
  shift
  if "$@"; then
    falsim_say_once "sometimes-hit:$falsim_id" sometimes hit "$falsim_id"
    return 0
  else
    falsim_status=$?
    falsim_say_once "sometimes-miss:$falsim_id" sometimes miss "$falsim_id"
    return $falsim_status
  fi
}

# falsim_unreachable ID [MESSAGE]: no run gets here.
falsim_unreachable() {
  falsim_say_once "unreachable:$1" unreachable "$@"
}

# falsim_test_begin NAME: a test starts.
falsim_test_begin() {
  falsim_say test-begin "$*"
}

# falsim_test_end pass|fail|skip NAME: the test ended.
falsim_test_end() {
  falsim_say test-end "$@"
}
