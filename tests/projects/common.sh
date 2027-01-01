# Shared setup for the real-project build scripts in tests/projects/.
#
# Source it from a project script after setting:
#   QLD      absolute path of the qld binary to test
#   SCRATCH  absolute path of a scratch directory (sources, builds, logs)
#
# It creates $SCRATCH/bin with `ld`, `ld.qld`, `ld.bfd`, `ld.gold`, `ld.lld`
# and `ld.mold` wrappers that all run qld, so that gcc's `-B` and clang's
# `-fuse-ld=` lookups cannot fall back to another linker, plus `qcc`,
# `qc++`, `qclang` and `qclang++` compiler wrappers that point the drivers
# at them. When QLD_LINK_LOG is set, every link is appended to it (working
# directory and argv), which is what reproducing a failing link needs.
# When QLD_LINK_COMPARE names a directory, every link is also done with GNU
# ld from the same inputs and timed (see ldcompare.py), for links whose
# inputs do not outlive the build (rustc's).
#
# These scripts are for manual and nightly runs; `cargo test` never runs them.

set -eu

: "${QLD:?set QLD to the qld binary}"
: "${SCRATCH:?set SCRATCH to a scratch directory}"

case "$QLD" in /*) ;; *) QLD="$(pwd)/$QLD" ;; esac
case "$SCRATCH" in /*) ;; *) SCRATCH="$(pwd)/$SCRATCH" ;; esac
mkdir -p "$SCRATCH/bin" "$SCRATCH/src" "$SCRATCH/build"
QLD_BIN="$SCRATCH/bin"
QLD_PROJECTS=${QLD_PROJECTS:-$(cd "$(dirname "$0")" && pwd)}

# Wrappers are written to a temporary file and renamed into place, so that
# concurrent builds sharing $SCRATCH never see a missing or partial `ld`
# (gcc would silently fall back to the system linker), and so that an
# existing symlink is replaced rather than written through.
put_script() {
  cat > "$1.tmp.$$"
  chmod +x "$1.tmp.$$"
  mv -f "$1.tmp.$$" "$1"
}

put_script "$QLD_BIN/ld" <<EOF
#!/bin/sh
if [ -n "\${QLD_LINK_LOG:-}" ]; then
  # One write per line, so that parallel links do not interleave.
  line="cd '\$(pwd)' &&"
  for a in "\$@"; do
    # Compiler drivers pass long command lines in temporary response files;
    # keep a copy so that the link can be replayed.
    case "\$a" in
      @*)
        if [ -f "\${a#@}" ]; then
          mkdir -p "\${QLD_LINK_LOG}.rsp"
          copy="\${QLD_LINK_LOG}.rsp/\$\$-\$(basename "\${a#@}")"
          cp "\${a#@}" "\$copy" && a="@\$copy"
        fi
        ;;
    esac
    line="\$line '\$a'"
  done
  tmp="\${QLD_LINK_LOG}.\$\$"
  printf '%s\n' "\$line" > "\$tmp" && cat "\$tmp" >> "\$QLD_LINK_LOG"
  rm -f "\$tmp"
fi
# libtool probes the linker's own target list. Do not compare a help
# request as if it were a link.
case " \$* " in *" --help "*) exec "$QLD" "\$@" ;; esac
if [ -n "\${RUST_DRIVER_SPECS:-}" ]; then
  prev=
  for arg in "\$@"; do
    case "\$prev:\$arg" in
      -o:*librustc_driver-*.so)
        python3 "$QLD_PROJECTS/../../benches/capture.py" "\$RUST_DRIVER_SPECS" librustc_driver \\
          --smoke "LD_PRELOAD={out} LD_BIND_NOW=1 python3 -c 'import ctypes,os,sys; ctypes.CDLL(sys.argv[1], mode=os.RTLD_NOW)' {out}" \\
          live -- "\$@" || exit
        break
        ;;
    esac
    prev=\$arg
  done
fi
if [ -n "\${QLD_LINK_COMPARE:-}" ]; then
  exec python3 "$QLD_PROJECTS/ldcompare.py" "$QLD" "\$@"
fi
exec "$QLD" "\$@"
EOF
for n in ld.qld ld.bfd ld.gold ld.lld ld.mold; do
  [ -L "$QLD_BIN/$n" ] || ln -s ld "$QLD_BIN/$n"
done

# gcc finds `ld` through -B; clang through --ld-path. Wrapper scripts make
# the choice survive build systems that drop CFLAGS/LDFLAGS for some links.
put_script "$QLD_BIN/qcc" <<EOF
#!/bin/sh
exec gcc -B"$QLD_BIN" "\$@"
EOF
put_script "$QLD_BIN/qc++" <<EOF
#!/bin/sh
exec g++ -B"$QLD_BIN" "\$@"
EOF
put_script "$QLD_BIN/qclang" <<EOF
#!/bin/sh
exec clang --ld-path="$QLD_BIN/ld" "\$@"
EOF
put_script "$QLD_BIN/qclang++" <<EOF
#!/bin/sh
exec clang++ --ld-path="$QLD_BIN/ld" "\$@"
EOF

# Download $1 into $SCRATCH/src unless it is already there; print the path.
fetch() {
  f="$SCRATCH/src/$(basename "$1")"
  if [ ! -f "$f" ]; then
    curl -fsSL --retry 3 -o "$f.part" "$1"
    mv "$f.part" "$f"
  fi
  printf '%s\n' "$f"
}

# Lists the executables and shared objects under the given directories that
# were not linked by qld (no "Linker: qld" in .comment). Require at
# least one ELF file to verify.
# A bootstrap may copy tools built elsewhere. With --allow-unmarked,
# call the supplied predicate for each ELF file lacking the marker.
# An accepted copy does not count toward the required qld outputs.
check_linked_by_qld() (
  allow=
  if [ "${1:-}" = --allow-unmarked ]; then
    allow=$2
    shift 2
  fi
  [ "$#" -gt 0 ] || return 1
  bad=0
  skipped=0
  total=0
  # Keep paths containing spaces and shell metacharacters intact. The
  # loop must run in this shell so that its counters survive.
  list=$(mktemp "$SCRATCH/.linked.XXXXXXXX") || return 1
  if ! find "$@" -type f \( -perm -u+x -o -name '*.so' -o -name '*.so.*' \) > "$list"; then
    rm -f "$list"
    return 1
  fi
  while IFS= read -r f; do
    LC_ALL=C readelf -h "$f" 2>/dev/null | grep -Eq 'Type: +(EXEC|DYN)' || continue
    if ! LC_ALL=C readelf -p .comment "$f" 2>/dev/null | grep -Eq 'Linker: qld([[:space:]]|$)'; then
      if [ -n "$allow" ] && "$allow" "$f"; then
        skipped=$((skipped + 1))
        continue
      fi
      echo "not linked by qld: $f"
      bad=$((bad + 1))
    fi
    total=$((total + 1))
  done < "$list"
  rm -f "$list"
  if [ "$skipped" -gt 0 ]; then
    echo "linked-by-qld check: skipped $skipped external tools and compiler probes"
  fi
  echo "linked-by-qld check: $total ELF outputs, $bad not linked by qld"
  [ "$total" -gt 0 ] && [ "$bad" -eq 0 ]
)

now() { date +%s; }
