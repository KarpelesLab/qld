#!/bin/sh
# Bootstrap rustc (stage 1) with qld as the host linker, then run a subset of
# the test suite with the stage 1 compiler (which also links with qld).
# Usage: tests/projects/rust.sh /path/to/qld /path/to/scratch [test paths...]
# Default test paths: tests/ui library/std. Set RUST_CLEAN=1 to rebuild
# stage 1 from scratch (a rerun is otherwise incremental). Set LLVM_CONFIG to use an
# external LLVM (default: the system LLVM 22, to avoid building LLVM).
# Set RUST_DRIVER_SPECS to a benchmark directory to capture the stage 1
# librustc_driver link, including rustc's temporary inputs.
QLD=$1
SCRATCH=$2
shift 2
VERSION=${RUST_VERSION:-1.98.1}
. "$(dirname "$0")/common.sh"
if [ -n "${RUST_DRIVER_SPECS:-}" ]; then
  mkdir -p "$RUST_DRIVER_SPECS"
  RUST_DRIVER_SPECS=$(cd "$RUST_DRIVER_SPECS" && pwd)
  export RUST_DRIVER_SPECS
fi

tarball=$(fetch "https://static.rust-lang.org/dist/rustc-$VERSION-src.tar.xz")
dir="$SCRATCH/build/rustc-$VERSION-src"
if [ ! -d "$dir" ]; then
  tar -xf "$tarball" -C "$SCRATCH/build"
fi
cd "$dir"
export QLD_LINK_LOG="$dir/links.log"
llvm_config=${LLVM_CONFIG:-/usr/lib/llvm/22/bin/llvm-config}
jobs=${JOBS:-$(nproc)}

# rust.lld = false and default-linker-linux-override = "off" keep rust-lld
# out; the target linker is a clang wrapper whose --ld-path (which wins over
# any -fuse-ld=lld rustc adds) is qld.
cat > bootstrap.toml <<EOF
change-id = "ignore"

[build]
jobs = $jobs
extended = false
docs = false

[rust]
lld = false
bootstrap-override-lld = false
debuginfo-level = 0
channel = "stable"

[llvm]
# The system LLVM ships as a shared libLLVM only.
link-shared = true

[target.x86_64-unknown-linux-gnu]
llvm-config = "$llvm_config"
cc = "clang"
cxx = "clang++"
linker = "$QLD_BIN/qclang"
default-linker-linux-override = "off"
EOF

# RUST_CLEAN=1 rebuilds (and relinks) stage 1 from scratch.
if [ "${RUST_CLEAN:-0}" = 1 ]; then
  rm -rf build/x86_64-unknown-linux-gnu/stage1 build/x86_64-unknown-linux-gnu/stage1-*
fi
: > "$QLD_LINK_LOG"

t0=$(now)
python3 x.py build --stage 1 > build.log 2>&1
t1=$(now)
# The sysroot ships tools copied from LLVM. Verify the actual bytes of
# each copy, and exempt only the cc crate's separate compiler flag probes.
host=x86_64-unknown-linux-gnu
stage=build/$host/stage1
llvm_bin=$("$llvm_config" --bindir)
bootstrap_tool() {
  case "$1" in
    "$stage/lib/rustlib/$host/bin/rust-objcopy")
      cmp -s "$1" "$llvm_bin/llvm-objcopy" ||
        cmp -s "$1" "build/$host/stage0/lib/rustlib/$host/bin/rust-objcopy" ;;
    "$stage/lib/rustlib/$host/bin/"*)
      cmp -s "$1" "$llvm_bin/${1##*/}" ;;
    "$stage-rustc/$host/release/build/"*/out/flag_check) return 0 ;;
    *) return 1 ;;
  esac
}
check_linked_by_qld --allow-unmarked bootstrap_tool "$stage" "$stage-rustc"
set +e
if [ $# -eq 0 ]; then set -- tests/ui library/std; fi
python3 x.py test --stage 1 --no-fail-fast "$@" > test.log 2>&1
status=$?
t2=$(now)
grep -E '^test result:|^failures:$|^    \[ui\]|^Build completed|^Build failed' test.log | head -60
echo "build $((t1 - t0))s, test $((t2 - t1))s, test exit $status"
exit $status
