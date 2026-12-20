# The shell SDK's calls, for checks.sdk-languages.
. "$1"
falsum_test_begin "sh demo"
falsum_always sh-holds "" true
for i in 1 2; do falsum_always sh-fails "sh said so" false || true; done
falsum_sometimes sh-sometimes false || true
falsum_unreachable sh-unreachable reached
falsum_test_end fail "sh demo"
