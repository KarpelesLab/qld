# Real-project builds

Build scripts and notes for the M2, M3 and M6 exit criteria (`ROADMAP.md`):
large projects built and tested with qld as the system linker. They download
release tarballs, need a host toolchain and network access, and take
minutes to an hour, so they are for manual and nightly runs only;
`cargo test` never runs them.

The project scripts take the qld binary and a scratch directory. Check
each script's usage for additional arguments.

```sh
cargo build --release
mkdir -p ~/.cache/qld-projects
cp target/release/qld ~/.cache/qld-projects/qld   # a copy a rebuild cannot change mid-build
tests/projects/coreutils.sh ~/.cache/qld-projects/qld ~/.cache/qld-projects
```

| Script | Project | Notes |
| --- | --- | --- |
| `coreutils.sh` | GNU coreutils | [coreutils.md](coreutils.md) |
| `curl.sh` | curl, shared libcurl | [curl.md](curl.md) |
| `openssl.sh` | OpenSSL 3.x | [openssl.md](openssl.md) |
| `python.sh` | CPython, `--enable-shared` and default | [python.md](python.md) |
| `llvm.sh` | LLVM, clang, lld; static and `BUILD_SHARED_LIBS` | [llvm.md](llvm.md) |
| `rust.sh` | rustc stage 1 bootstrap, `tests/ui`, `library/std` | [rust.md](rust.md) |
| `musl.sh` | musl `ld.so` loading qld's shared objects | [musl.md](musl.md) |
| `sqlite.sh` | SQLite upstream Tcl tests on Linux | [SQLite test runner](#sqlite-test-runner) |
| `sqlite-cross.sh` | SQLite amalgamation, linked directly and through a DSO | [Native and emulated SQLite checks](#native-and-emulated-sqlite-checks) |
| `lto.sh` | M6: zlib, lua, curl, OpenSSL, coreutils or Python with `gcc -flto`, `clang -flto` or `-flto=thin` | [lto.md](lto.md) |
| `rust-lto.sh` | M6: `-C linker-plugin-lto` (Rust and C, and qld's unit tests) through LLVMgold | [lto.md](lto.md) |
| `kernel.sh` | M3: the Linux kernel, built with a shim, compared with GNU ld and booted in QEMU | [kernel.md](kernel.md) |
| `bench-capture.sh` | M5: captures the benchmark corpus (clang, clang with debug info, `libclang-cpp.so`, `vmlinux`, qld's debug binary) for `benches/run.py` | [bench.md](bench.md) |
| `packaging.sh` | M9: installs qld into a temporary prefix and links hello world with `gcc -B…/libexec/qld` and `clang -fuse-ld=qld` | [packaging.md](packaging.md) |
| `macos-suite.sh` | M8: zlib, Lua, SQLite and {fmt} built with `-fuse-ld=qld` on macOS, running their own tests | [macos-suite.md](macos-suite.md) |
| `debian.sh` | Ubuntu 24.04 source packages built with qld as `/usr/bin/ld`, native with their test suites and cross, compared with the archive's packages (`debian-compare.py`); Debian sid for loong64, m68k and ppc64 | [testing.md](../../docs/testing.md#a-distributions-packages) |
| `baremetal.sh` | M3: a firmware image from a linker script, compared with GNU ld down to the raw bytes | [baremetal.md](baremetal.md) |

`coreutils.sh`, `curl.sh`, `openssl.sh` and `python.sh` take a third
argument, `gnu`, to build the same tree with the system GNU ld for
comparison. `kernel.sh` and `baremetal.sh` compare with GNU ld themselves,
and need it installed (`GNU_LD=` to name it); `kernel.sh` also wants
`qemu-system-x86_64` and `cpio` for the boot, and skips it without them.

## How qld is put in the build

`sqlite-cross.sh` uses a private `-B` directory for the cross compiler.
For the other builds, `common.sh` writes wrappers into `$SCRATCH/bin`:

- `ld` runs qld; `ld.bfd`, `ld.gold`, `ld.lld`, `ld.mold` and `ld.qld` are
  links to it, so neither gcc's `-B` lookup nor clang's `-fuse-ld=` can fall
  back to another linker;
- `qcc`, `qc++` (`gcc -B$SCRATCH/bin`) and `qclang`, `qclang++`
  (`clang --ld-path=$SCRATCH/bin/ld`) are the compilers the scripts pass to
  configure, CMake and `x.py`;
- every script checks `readelf -p .comment` for `Linker: qld` on the
  executables and shared objects it built (`check_linked_by_qld`).

For curl, OpenSSL, CPython and the LTO builds, a missing linker marker
now fails the project run even when the upstream tests pass. At least
one qld-linked ELF output must be present. LTO runs also require at
least one object containing IR. The GNU ld reference mode skips the
qld marker check. Run `sh tests/projects/test-common.sh target/release/qld`
to test both the successful and failed marker checks without downloading
project sources.

`kernel.sh` is the exception: the kernel is built with `LD=` pointing at its
own shim (`$SCRATCH/bin/ld-kernel`), which logs each call, sends version
probes to GNU ld and uses qld for all output links by default. See [kernel.md](kernel.md).

The `ld` wrapper also:

- appends each link's working directory and argv to `$QLD_LINK_LOG`,
  copying response files, so a failing link can be replayed;
- with `QLD_LINK_COMPARE=DIR`, links each output again with GNU ld from the
  same inputs (`ldcompare.py`) and records both times, both sizes and the
  `elfdiff.py` differences in `DIR`;
- passes `--help` through to qld so libtool can check its supported
  targets directly (see [curl.md](curl.md)).

## Comparison tools

| Tool | What it does |
| --- | --- |
| `elfdiff.py REF CAND [--relocs] [--sections]` | Dynamic symbols (name, version, type, binding, visibility, defined or not) and `DT_*` entries of two ELF files, normalized as in `tests/differential.rs` |
| `elfdiff-tree.sh GNU_TREE QLD_TREE` | `elfdiff.py` over every executable and shared object two build trees share |
| `linktime.py LOG OUTPUT QLD [--keep DIR]` | Replays a logged link with qld and GNU ld: best-of-N wall time and output size |
| `output-backing.py QLD --outdir DIR WORKLOAD...` | Times each output backing (`QLD_OUTPUT_BACKING`) on logged links or a synthetic debug-info link, per file system and thread count, and checks the outputs are identical; results in [output-backing.md](output-backing.md) |
| `ldcompare.py` | The wrapper's `QLD_LINK_COMPARE` mode, for inputs that do not outlive the build |
| `gcdiff.py LOG OUTPUT QLD` | Sections only one of the linkers removed with `--gc-sections` |
| `relocdiff.py REF CAND [TYPE]` | Dynamic relocations named by the symbol they patch |

## Results

See each project's notes. Summary of the last full run (qld at the head of
`W16`):

| Project | Version | Result |
| --- | --- | --- |
| coreutils | 9.11 | `make check`: same results as with GNU ld (1 environment failure in both) |
| curl | 8.22.0 | `make test`: 1629/1629 OK |
| OpenSSL | 3.6.4 | `make test`: PASS (4555 tests in 355 files) |
| Python | 3.14.7 | `python -m test`: 467 OK, 3 environment failures, same as GNU ld; shared and static |
| LLVM | 23.1.1 | `check-llvm`, `check-clang`, `check-lld`: all pass (static); 1 path-name failure (shared) |
| Rust | 1.98.1 | stage 1 builds; `tests/ui` 21288 passed, `library/std` passed |
| musl | 1.2.5 | shared libraries, PIE, non-PIE and zlib's tests run under musl's `ld.so` |
| LTO (M6, W18) | as above | zlib, lua, curl, OpenSSL: tests pass with gcc, clang and ThinLTO; coreutils and Python: same results as GNU ld; see [lto.md](lto.md) |
| Linux kernel (M3) | 7.2.5 | defconfig `bzImage` links with qld and boots in QEMU; 43 allocated sections and all 238897 symbols have GNU ld's addresses; see [kernel.md](kernel.md) |
| Bare metal (M3) | — | MEMORY/`AT>`/PHDRS images match GNU ld's addresses, and the binary, ihex and srec files are byte-identical; see [baremetal.md](baremetal.md) |

### Additional Linux runs

The following builds used the test scripts above during development of
the unreleased changes. The version overrides allow rerunning the same
sources independently of the scripts' defaults.

| Project | ELF outputs checked | Result |
| --- | ---: | --- |
| `COREUTILS_VERSION=9.11` | 104 | 605 coreutils and 528 gnulib tests passed, 177 skipped |
| `CURL_VERSION=8.21.0` | 7 | All 1,600 selected tests passed |
| `OPENSSL_VERSION=3.5.7` | 355 | All 4,499 tests passed in 344 files |
| `PYTHON_VERSION=3.14.7`, shared | 84 | 470 test files passed under Xvfb, 50,508 tests run and 1,818 skipped |
| musl 1.2.5 | 17 programs and libraries, 7 zlib outputs | Static, static PIE, PIE, non-PIE and loader checks passed |
| `KERNEL_VERSION=7.2` | 9 qld links | Booted in QEMU, 43 allocated section addresses and sizes and all 238,849 symbol addresses matched GNU ld |

The first Python run had a Tk display grab failure and a timeout in
`RDSTest.testPeek`. With a private Xvfb display the Tk tests passed.
The socket case passed 12 repetitions with each linker before the
successful full rerun. The [bare-metal checks](baremetal.md) also passed.
See [LLVM 22.1.8](llvm.md#llvm-2218-rerun), [Rust](rust.md#additional-rust-1981-bootstrap)
and [LTO](lto.md#additional-gcc-and-clang-runs) for the larger builds and
their reruns.

### SQLite test runner

Run upstream SQLite tests with GCC, GNU Make, `readelf`, Tcl and its
development headers. The default build uses the 3.53.3 source zip
from sqlite.org and needs `curl` and `unzip`. To use a local source tree,
pass its directory as a third argument. It must contain
`test/testrunner.tcl`. The standalone amalgamation works with the
[cross-target checks](#native-and-emulated-sqlite-checks) below.

```sh
JOBS=6 tests/projects/sqlite.sh target/release/qld /tmp/qld-sqlite
SQLITE_RELR=1 tests/projects/sqlite.sh target/release/qld /tmp/qld-sqlite
```

Each invocation creates a fresh build directory, builds `testprogs`
with the qld compiler wrappers and checks every ELF output for the qld
marker. The second command also requires `DT_RELR` in both `sqlite3`
and `testfixture` and needs a compatible runtime loader. The default
`veryquick` suite runs with eight workers unless `JOBS` is set.
`SQLITE_SUITE=full` selects SQLite's full Tcl suite. See `test.log`,
`testrunner.log` and `testrunner.db` in the printed build directory
for results.

On x86-64 Linux, qld at `0d49132` linked 14 ELF outputs per build of
SQLite 3.53.3. The default and packed builds each passed 330,346
checks across 1,236 Tcl scripts in the `veryquick` suite.

### Native and emulated SQLite checks

Supply the SQLite amalgamation with its matching `sqlite3.h` in the same
directory. Use a GCC driver with GNU ld.bfd available, host `readelf` and
an optional runner command. The script keeps each build in a fresh
directory below the scratch directory.

```sh
tests/projects/sqlite-cross.sh target/release/qld /tmp/qld-sqlite /path/to/sqlite3.c
CC=powerpc64le-linux-gnu-gcc tests/projects/sqlite-cross.sh \
  target/release/qld /tmp/qld-sqlite /path/to/sqlite3.c \
  qemu-ppc64le -L /usr/powerpc64le-linux-gnu
```

The script compiles the sources once. Each linker builds a PIE containing
SQLite and another PIE using a separate shared library. Each run checks
signed 64-bit integer boundaries, a recursive query, rollback, integrity
and the library source ID. The script checks the qld markers and compares
the version output across all four runs. It enables `--fatal-warnings`
to catch issues such as mismatched Arm optimization goals.

Set `SQLITE_RELR=1` to add two more runs using qld with
`-z pack-relative-relocs`. This mode requires a loader that supports
`DT_RELR`. The script checks that the dynamic tag is present in both
executables and the shared library. It compares all six runs against
the direct GNU ld build. SQLite 3.46.0 and 3.53.3 passed these checks on all ten
targets listed below, using the same object files for all three links.

SQLite 3.53.2 and 3.53.3 ran successfully on x86-64 and under QEMU on i386, Arm
hard-float, AArch64, LoongArch64, m68k, PowerPC64 (both byte orders),
RISC-V 64 and s390x. These are targeted execution checks. They do not
run SQLite's upstream test suite.

A separate PowerPC64 LE comparison of the shared object showed why
the integer boundaries matter. GCC 13 emitted a TOC relocation for
`.LC27 - 1` in `sqlite3Atoi64`. An `lbzu` increments the pointer before
loading the first digit. The string started at the beginning of qld's
`.rodata`, so the test's address classifier could not name the initial
pointer. With an eight-byte constant before the string, the instruction
comparison against lld passed. In that link GNU ld emitted 1,161
`R_PPC64_RELATIVE` records and qld and lld emitted 1,214 each. The
additional 53 records were in table slots. The strict GNU comparison
still reports this difference.

## Performance

Link time against GNU ld 2.46.1 (`ld.bfd`), replaying the logged links with
`linktime.py` (best of 5; qld without `--threads`; 64-core host shared with
other jobs; outputs on btrfs). Sizes in bytes.

| Output | qld | GNU ld | Speedup | qld size | GNU ld size |
| --- | --- | --- | --- | --- | --- |
| clang (static LLVM libs) | 0.26 s | 2.00 s | 7.7x | 137677264 | 137544040 |
| lld | 0.16 s | 1.08 s | 6.9x | 75497536 | 75492960 |
| opt | 0.16 s | 0.97 s | 6.2x | 67297832 | 67242816 |
| libclang-cpp.so | 0.39 s | 2.20 s | 5.6x | 134891496 | 134746368 |
| libLTO.so | 0.16 s | 0.95 s | 5.9x | 57830080 | 57790832 |
| libclangSema.so (shared build) | 0.06 s | 0.28 s | 4.5x | 17148576 | 17148560 |
| libLLVMCodeGen.so (shared build) | 0.04 s | 0.18 s | 4.6x | 9046128 | 9052008 |
| librustc_driver.so (timed during the build) | 0.38 s | 3.03 s | 8.0x | 143914408 | 141226872 |
| libpython3.14.so | 0.07 s | 0.22 s | 3.2x | 34423480 | 34366440 |
| python (static libpython) | 0.07 s | 0.20 s | 2.8x | 35723832 | 35662720 |
| libcrypto.so.3 | 0.03 s | 0.10 s | 3.0x | 7471008 | 7425264 |
| libssl.so.3 | 0.01 s | 0.03 s | 2.0x | 1317744 | 1311328 |

qld's outputs are up to 2% larger. libLLVM was not built as one shared
library (`LLVM_BUILD_LLVM_DYLIB` is off in both configurations).

`libcrypto.so.3` (849 objects) first took 82 ms, barely faster than GNU ld:
the first parallel stage started rayon's global pool of 64 threads, and
mapping 849 files on 64 threads took 50 ms (`QLD_TIMING=1`). Inputs are now
mapped in a pool of at most 16 threads, and the rest of the link gets one
thread per 4 MiB of input, at most 16 (commit `elf: map inputs in a small
pool and size link pools from 4 MiB per thread`).
