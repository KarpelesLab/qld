#!/bin/sh
# Link one SQLite amalgamation with both linkers, directly into a PIE and
# as a shared library used by a PIE. The optional runner may include arguments.
# Set SQLITE_RELR=1 to also test a qld link with packed relative
# relocations. This requires a runtime loader that handles DT_RELR.
# Usage: CC=powerpc64le-linux-gnu-gcc tests/projects/sqlite-cross.sh \
#   /path/to/qld SCRATCH /path/to/sqlite3.c qemu-ppc64le -L /usr/powerpc64le-linux-gnu
set -eu
if [ "$#" -lt 3 ]; then
    echo "Usage: $0 QLD SCRATCH /path/to/sqlite3.c [RUNNER [ARGS...]]" >&2
    exit 2
fi
qld=$(realpath "$1")
scratch=$2
source_file=$(realpath "$3")
shift 3
cc=${CC:-gcc}
mkdir -p "$scratch"
dir=$(mktemp -d "$scratch/sqlite.XXXXXXXX")
echo "SQLite build in $dir"
cd "$dir"
mkdir -p driver qld bfd
ln -s "$qld" driver/ld

cat > check.c <<'EOF'
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

static int check_row(void *seen, int n, char **values, char **columns) {
    static const char *expected[] = {
        "9223372036854775807", "-9223372036854775808", "real", "500500", "ok"
    };
    if (n != 5 || *(int *)seen) return 1;
    for (int i = 0; i < n; i++) {
        if (!values[i] || strcmp(expected[i], values[i])) {
            fprintf(stderr, "%s: expected %s, got %s\n", columns[i],
                    expected[i], values[i] ? values[i] : "NULL");
            return 1;
        }
    }
    *(int *)seen = 1;
    return 0;
}

int main(void) {
    sqlite3 *db = NULL;
    int seen = 0;
    const char *sql =
        "CREATE TABLE t(n INTEGER PRIMARY KEY);"
        "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<1000)"
        " INSERT INTO t SELECT n FROM seq;"
        "BEGIN; DELETE FROM t; ROLLBACK;"
        "SELECT 9223372036854775807, -9223372036854775808,"
        " typeof(9223372036854775808), sum(n),"
        " (SELECT integrity_check FROM pragma_integrity_check) FROM t;";
    if (sqlite3_open(":memory:", &db) != SQLITE_OK ||
        sqlite3_exec(db, sql, check_row, &seen, NULL) != SQLITE_OK || !seen) {
        fprintf(stderr, "SQLite check failed: %s\n", sqlite3_errmsg(db));
        return 1;
    }
    if (sqlite3_close(db) != SQLITE_OK) return 1;
    puts(sqlite3_libversion());
    return strcmp(sqlite3_sourceid(), SQLITE_SOURCE_ID) != 0;
}
EOF

"$cc" -O1 -fPIC -c "$source_file" -o sqlite.o
"$cc" -O1 -fPIE -I"$(dirname "$source_file")" -c check.c -o check.o
linkers="bfd qld"
if [ "${SQLITE_RELR:-0}" = 1 ]; then
    linkers="$linkers relr"
    mkdir -p relr
fi
for linker in $linkers; do
    expected=qld
    flag="-B$PWD/driver/"
    pack=
    case "$linker" in
        bfd) expected=bfd; flag=-fuse-ld=bfd ;;
        relr) pack=-Wl,-z,pack-relative-relocs ;;
    esac
    "$cc" "$flag" ${pack:+"$pack"} -Wl,--fatal-warnings -shared -Wl,-soname,libsqlite-test.so \
        -o "$linker/libsqlite-test.so" sqlite.o -lm -ldl -pthread
    "$cc" "$flag" ${pack:+"$pack"} -Wl,--fatal-warnings -pie -o "$linker/direct" check.o sqlite.o -lm -ldl -pthread
    "$cc" "$flag" ${pack:+"$pack"} -Wl,--fatal-warnings -pie -o "$linker/shared" check.o \
        -L"$linker" -lsqlite-test -Wl,-rpath,'$ORIGIN'
    for output in libsqlite-test.so direct shared; do
        if readelf -p .comment "$linker/$output" | grep -q 'Linker: qld'; then
            actual=qld
        else
            actual=bfd
        fi
        if [ "$linker" = relr ] && ! readelf -Wd "$linker/$output" | grep -q '(RELR)'; then
            echo "$linker/$output: expected packed relative relocations" >&2
            exit 1
        fi
        if [ "$expected" != "$actual" ]; then
            echo "$linker/$output: unexpected linker marker" >&2
            exit 1
        fi
    done
    for program in direct shared; do
        "$@" "./$linker/$program" > "$linker/$program.log"
        cmp bfd/direct.log "$linker/$program.log"
    done
done
echo "PASS: $("$cc" -dumpmachine) SQLite $(cat qld/shared.log), direct and shared ($linkers)"
