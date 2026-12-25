# The shell SDK's calls, for checks.sdk-languages.
. "$1"
falsim_test_begin "sh demo"
falsim_always sh-holds "" true
for i in 1 2; do falsim_always sh-fails "sh said so" false || true; done
falsim_sometimes sh-sometimes false || true
falsim_unreachable sh-unreachable reached
falsim_test_end fail "sh demo"
