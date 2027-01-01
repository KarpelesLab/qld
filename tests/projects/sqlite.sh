#!/bin/sh
# Exercise upstream SQLite Tcl tests with qld on a native Linux host.
# Usage: tests/projects/sqlite.sh QLD SCRATCH [SQLite source directory]
# The source distribution includes testfixture and the full Tcl test suite.
# Set SQLITE_RELR=1 for packed relocations on a host with DT_RELR support.
set -eu
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: $0 QLD SCRATCH [SQLite source directory]" >&2
    exit 2
fi
QLD=$1
SCRATCH=$2
. "$(dirname "$0")/common.sh"

if [ "$#" -eq 3 ]; then
    src=$(cd "$3" && pwd)
else
    name="sqlite-src-${SQLITE_VERSION:-3530300}"
    src="$SCRATCH/src/$name"
    if [ ! -d "$src" ]; then
        zip=$(fetch "https://www.sqlite.org/${SQLITE_YEAR:-2026}/$name.zip")
        unzip -qo "$zip" -d "$SCRATCH/src"
    fi
fi
if [ ! -f "$src/test/testrunner.tcl" ]; then
    echo "Missing test/testrunner.tcl in $src. Use the SQLite source distribution." >&2
    exit 1
fi
jobs=${JOBS:-8}
suite=${SQLITE_SUITE:-veryquick}
case "$suite" in
    veryquick|full) ;;
    *) echo "SQLITE_SUITE must be veryquick or full" >&2; exit 2 ;;
esac

build=$(mktemp -d "$SCRATCH/build/sqlite.XXXXXXXX")
echo "SQLite build in $build"
cd "$build"
export QLD_LINK_LOG="$build/links.log"
# Point the build-time C tools and the test programs at the same linker.
export CC="$QLD_BIN/qcc" CXX="$QLD_BIN/qc++" CC_FOR_BUILD="$QLD_BIN/qcc"
if [ "${SQLITE_RELR:-0}" = 1 ]; then
    export LDFLAGS="${LDFLAGS:-} -Wl,-z,pack-relative-relocs"
fi
"$src/configure" > configure.log 2>&1 || { tail -40 configure.log; exit 1; }
make -j"$jobs" testprogs > build.log 2>&1 || { tail -40 build.log; exit 1; }
./sqlite3 --version
check_linked_by_qld .
if [ "${SQLITE_RELR:-0}" = 1 ]; then
    for exe in sqlite3 testfixture; do
        if ! readelf -Wd "$exe" | grep -q '(RELR)'; then
            echo "Missing DT_RELR in $exe" >&2
            exit 1
        fi
    done
fi
status=0
./testfixture "$src/test/testrunner.tcl" --jobs "$jobs" "$suite" > test.log 2>&1 || status=$?
tr '\r' '\n' < test.log | tail -n 10
exit "$status"
