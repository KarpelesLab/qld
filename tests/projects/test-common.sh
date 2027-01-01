#!/bin/sh
# Exercise the project scripts' ELF marker checks with two real linkers.
# Usage: tests/projects/test-common.sh target/release/qld
set -eu
QLD=$1
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT
. "$(dirname "$0")/common.sh"
cd "$SCRATCH"
mkdir -p 'output files'
echo 'int main(void) { return 0; }' > main.c
"$QLD_BIN/qcc" -o 'output files/program' main.c
gcc -fuse-ld=bfd -o 'copied tool' main.c
check_linked_by_qld 'output files'

expect_failure() {
  if check_linked_by_qld "$@" > markers.log 2>&1; then
    cat markers.log >&2
    echo "unexpectedly accepted $*" >&2
    exit 1
  fi
}
is_copy() {
  [ "$1" = 'output files/foreign tool' ] && cmp -s "$1" 'copied tool'
}

cp 'copied tool' 'output files/foreign tool'
expect_failure 'output files'
grep -qF 'not linked by qld: output files/foreign tool' markers.log
check_linked_by_qld --allow-unmarked is_copy 'output files'
# A different unmarked file at the same path must still fail.
printf 'changed' >> 'output files/foreign tool'
expect_failure --allow-unmarked is_copy 'output files'
# No qld output remains. A copy alone cannot certify a successful build.
cp 'copied tool' 'output files/foreign tool'
rm 'output files/program'
expect_failure --allow-unmarked is_copy 'output files'
rm 'output files/foreign tool'
expect_failure 'output files'
