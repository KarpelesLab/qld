# Testing and benchmarking

## Reproducing a link

When reporting an ELF or MinGW link problem, please include the target,
qld version, diagnostics and a small example. If the original build is
hard to reconstruct, the GNU driver can capture the inputs in one tar file.
Use `--reproduce=case.tar` on the qld command line or pass it through the
compiler when qld is the selected linker.

```sh
gcc -Wl,--reproduce=case.tar main.o -o app
mkdir replay
tar -xf case.tar -C replay
(cd replay/repro && qld @response.txt)
```

For mold-style automatic naming, `gcc -Wl,--repro main.o -o app`
creates `app.repro.tar`. Without an explicit output name the archive is
`a.out.repro.tar`. If both options appear, the last one wins.

**Review the contents before sharing.** The tar can contain private
libraries, debug information, absolute paths and command-line arguments.
Inspect other people's examples before running them. A response file can
load plugins, read local files and write outputs.

The archive holds `version.txt`, the expanded command in `response.txt`
and copies of inputs qld opened, including scripts and thin archive
members. Replay uses `--remap-inputs` to preserve logical names, puts the
main output in the replay directory and omits paths for auxiliary reports.
A link error can still produce an archive of the inputs read so far.
Errors during argument parsing or setup can prevent capture altogether.

Capture costs roughly one extra in-memory copy of the inputs. Use a
matching host and toolchain for replay. Response quoting is host-specific,
input names containing `=` cannot be mapped, and environment variables,
external plugins and their own inputs are outside the archive. Changes to
library search results, timestamps, generated names or random build IDs
can affect replay.

## Test tiers

| Tier | What | Where | Runs |
| --- | --- | --- | --- |
| Unit | Parsers, expression evaluator, relocation math, hash tables | `#[cfg(test)]` beside the code | every commit |
| Option corpus | Real argv captured from gcc/clang/rustc/cargo/meson/cmake builds, parsed and checked against the expected `LinkOptions` | `tests/corpus/` | every commit |
| Fixtures | Small C/C++/asm/Rust programs compiled with the host toolchain, linked by qld, **executed**, and their output checked | `tests/fixtures/` | every commit |
| Differential | The same link done by qld and GNU ld (and lld where available); normalized `readelf`/`objdump` output compared | `tests/differential.rs` | every commit |
| Cross-arch | Fixtures cross-compiled and run under `qemu-user` | `tests/fixtures/` + CI matrix | every commit (x86-64, aarch64, riscv64); nightly (others) |
| Real projects | Build and test suites of external projects with qld as the linker, with `.dynsym`/`DT_*` comparison against GNU ld relinks | `tests/projects/*.sh` (see `tests/projects/README.md`) | manual / nightly |
| Corruption | Every committed fixture mutated by a seeded generator and fed back to the readers and the link drivers; nothing may panic, hang or grow without bound | `tests/corrupt.rs` | every commit (short), nightly (long) |
| Fuzzing | `cargo fuzz` targets for every parser and the linker script evaluator | `fuzz/` | deferred: needs a second crate (see below) |
| Determinism | Fixture checks and a debug qld self-link at 1, 2 and 4 threads | fixture harness and `benches/ci.py` | Linux CI, larger corpus manually |
| Diagnostics | The rendered shape of an error, a warning and a note, compared with GNU ld and lld | `tests/diag.rs`, `src/diag.rs` unit tests | every commit |

### Fixture format

Each fixture is a directory holding source files and a `test.toml`:

```toml
# tests/fixtures/tls-gd-to-le/test.toml
compile = ["cc -O2 -fPIC -c tls.c", "cc -O2 -c main.c"]
driver  = "cc"                          # link through the compiler driver,
link    = "-static -o out main.o tls.o" # which adds crt files and libc
run     = "./out"
expect.stdout = "42\n"
expect.readelf = ["PT_TLS"]                       # must / must-not ("!") appear
expect.readelf_arch.x86_64 = ["!R_X86_64_TPOFF64"] # only when linking for x86-64
targets = ["x86_64-linux-gnu", "aarch64-linux-gnu"]
```

Without `driver`, `link` is passed to the linker as raw arguments, which only
suits programs that need no libc. With `driver = "cc"`, the compiler driver is
pointed at the linker under test (`-B` for gcc, `--ld-path=` for clang). The
complete key list, environment variables (`QLD_FIXTURE`,
`QLD_FIXTURE_LINKER`, `QLD_TEST_*`) and skip rules are in
[`tests/README.md`](../tests/README.md).

When running cross-compiled C and C++ fixtures under QEMU, the harness
asks the target compiler for `libc.so.6` and, for C++, `libstdc++.so.6`
and `libgcc_s.so.1`. It passes their directories to the guest via
`-E LD_LIBRARY_PATH=...`, including directories inside the sysroot.
A fixture's explicit `LD_LIBRARY_PATH` or a user-supplied `QEMU_SET_ENV`
takes precedence.

Every fixture is validated against GNU ld:
`cargo test --test fixtures -- --ignored` runs them all with it. A fixture
where qld intentionally differs from GNU ld is marked `gnu_ld = "fail"`.

Use `expect.readelf` for simple substring checks. For ordered patterns,
captures or regular expressions, supply LLVM FileCheck directives in
`expect.filecheck.readelf` or `expect.filecheck.llvm_readobj`. The runner
invokes FileCheck only for fixtures that request it. See the
[examples and tool overrides](../tests/README.md#ordered-and-regular-expression-checks).

### Cross-target differential comparisons

Use the same compiler and QEMU setup as the fixtures. Each job compiles
the inputs once, then links a separate copy with each linker. The default
differential run stays on the host. These commands include cross targets.

```sh
QLD_DIFF_CROSS=runtime cargo test --test differential -- --nocapture
QLD_DIFF_CROSS=1 cargo test --test differential -- --nocapture
QLD_DIFF_CROSS=1 cargo test --test differential -- --ignored --nocapture
```

The first checks each executable against the fixture's exit status and
expected stdout and compares stdout byte for byte, including line order
and the final newline. The second also compares normalized ELF properties,
including outputs with no run command. It reports differences even when
both programs work. The third uses GNU ld on both sides to check the
comparison itself. Use `QLD_FIXTURE=ppc64le-` to isolate a family.

GNU ld before 2.46 uses only GNU property notes for AArch64 features.
When comparing against those versions, the runner compares the actual
feature words and accepts an extra unallocated `.ARM.attributes` only
when its entire contents repeat the BTI, PAC and GCS bits from the note
(all zero when absent). An additional vendor subsection, an unknown tag
or a conflicting bit remains a difference. With newer GNU ld the section
itself is compared as usual.

A Linux run with cross GCC 13, 15 and 16, GNU binutils 2.42 and 2.46, and
QEMU user mode 8.2 and 10.2 originally matched 76 jobs and found 52
strict differences across 135 jobs. With the ELF changes through
`0d49132` and three additional jobs, all 138 fixture jobs passed for
each linker. The runtime comparison passed 129 jobs. Seven fixtures
opt out of differential testing or intentionally fail with GNU ld, and
two have no run command. GNU ld matched itself in all 131 comparable
jobs. The strict comparison with qld matched 105 jobs and
reported the following 26 differences, including intentional layout
and relaxation choices described in [compatibility.md](compatibility.md).

| Target | Jobs differing | Examples |
| --- | ---: | --- |
| AArch64 | 1 | GNU ld retains an unused TLS PLT slot |
| Arm | 2 | separate `.got.plt` in a shared library, `R_ARM_NONE` padding in a PIE |
| LoongArch64 | 1 | `STATIC_TLS` flag after initial-exec TLS relaxation |
| PowerPC64 BE | 8 | PLT storage, relative relocation counts, TLS resolver version |
| PowerPC64 LE | 11 | PLT storage, `.branch_lt`, TLS resolver version |
| RISC-V 64 | 3 | GOT layout and `R_RISCV_NONE` padding |

Since `82e22a5`, the mixed AArch64 LTO fixture passes with the
version-aware feature comparison above. The RISC-V executable export
fixture now matches after the changes to small-data boundary symbols.
The strict command still exits with a failure for the differences in
the table. The runtime comparison exercises the programs independently.

Repeated i386 TLS runs used to receive signal 11 intermittently under
both QEMU versions with both linkers. QEMU's syscall trace showed the
guest loader opening the host's `/etc/ld.so.cache` and selecting the
host's 32-bit libc. With the compiler's libc directory passed to the
guest, both TLS dialects passed 128 runs per linker per QEMU version
(1,024 executions). The same binaries also passed with the target's
32-bit loader directly on the x86-64 host.

### Corruption testing instead of `cargo fuzz`

`cargo fuzz` needs a second crate, and qld is one crate
([CLAUDE.md](../CLAUDE.md)), so `tests/corrupt.rs` stands in for it. It reads
every binary fixture under `tests/data/` — ELF objects and shared objects,
`ar` archives, PE/COFF objects, import libraries and a DLL, Mach-O objects,
dylibs and fat files, `.tbd` stubs, linker and version scripts — classifies
each by its magic, mutates it with a seeded xorshift generator and runs the
result back through the readers and the link drivers, in memory, writing
nothing.

The mutations are bit flips, single bytes, absurd little- and big-endian
counts, lengths and offsets, truncation, zeroed ranges, and one range copied
over another (which produces overlapping and cyclic structures). Every
mutation must come back as `Ok` or an [`qld::Error`]; a panic fails the test
with the seed, the fixture and the list of mutations, so it reproduces
exactly. A watchdog thread aborts the process, naming the case, if one case
takes longer than two minutes or the process outgrows 4 GiB, because a test
harness cannot kill a thread that is stuck.

| Variable | Meaning |
| --- | --- |
| `QLD_CORRUPT_SEEDS` | Comma-separated seeds (decimal or `0x…`), replacing the fixed set |
| `QLD_CORRUPT_ITERS` | Mutations per fixture per seed (default 24) |
| `QLD_CORRUPT_LIST` | Print the corpus and how each file was classified |

A long local run:

```sh
QLD_CORRUPT_ITERS=4000 QLD_CORRUPT_SEEDS=101,202,303,404,505,606,707,808 \
  cargo test --release --all-features --test corrupt -- --test-threads=2
```

Each format also has its own corruption test beside its reader
(`tests/elf_read.rs`, `tests/coff_read.rs`, `tests/macho_read.rs`,
`tests/script.rs`, `tests/debug.rs`); `tests/corrupt.rs` is the cross-cutting
one that also covers the link drivers.

### Diagnostics

`src/diag.rs`'s unit tests pin the rendering — the `>>>` lines, the aligned
source position, the colours, the error limit — and `tests/diag.rs` runs the
`qld` binary and checks the shape of an undefined symbol, a duplicate symbol,
a missing library, an unknown option and a malformed input against what GNU
ld 2.46 and lld 23 print. `docs/compatibility.md` records the differences
that are on purpose.

Because `Stderr` sorts by `Diagnostic::order`, it renders nothing until it is
flushed, so a test that reads qld's standard error sees everything at once,
after the link map and anything else written to standard output.

### Borrowing upstream test suites

- **mold** (MIT): its shell test scripts cover most GNU ld behaviors and
  translate directly into fixtures.
- **lld** (Apache-2.0 WITH LLVM-exception): `lld/test/ELF` and friends are
  lit/FileCheck tests. They can be run against qld with a small lit shim,
  keeping their license headers.
- **binutils `ld-*` testsuite** (GPL): used only as an **external** test
  runner. Its files are not copied into this repository.

### A distribution's packages

`tests/projects/debian.sh` makes qld the system linker of an Ubuntu 24.04
root and builds the distribution's own source packages in it, with
`dpkg-buildpackage` and nothing changed in them. It needs no privileges:

```sh
tests/projects/debian.sh setup target/release/qld /scratch/noble
tests/projects/debian.sh deps  /scratch/noble bzip2 coreutils
HIDE=/usr/bin/valgrind tests/projects/debian.sh build /scratch/noble bzip2 coreutils
LINKER=gnu tests/projects/debian.sh build /scratch/noble bzip2       # control
tests/projects/debian.sh cross /scratch/noble arm64
ARCH=arm64 tests/projects/debian.sh deps  /scratch/noble bzip2
ARCH=arm64 tests/projects/debian.sh build /scratch/noble bzip2
tests/projects/debian.sh smoke /scratch/noble arm64                  # qemu-user
```

Every linker name a compiler driver can ask for (`ld`, `ld.bfd`, `ld.gold`,
native and cross) is one wrapper that logs each link, so `links.log` shows
whether another linker was used. `debian-compare.py` then compares each
package with the one in the archive, which GNU ld 2.42 linked: file lists,
dependencies, `symbols` and `shlibs` files, `.dynsym` with versions, `st_other`
and types, `DT_*` entries, hardening properties, and the detached debug files
that `dh_strip` and `dwz` make, whose `.comment` must name qld.

The run of 2026-12-31, `parallel=2`, all links by qld. It turned up the bugs
that were fixed along the way; packages that had passed were not all built
again after the last fix. In the packages without a remark the comparison
finds no difference. Only systemd fails to build when its tests may stop it,
with GNU ld as well. "None run" means that the package's build runs no test
suite.

| Package | Version | Test suite (amd64) | Remarks |
|---|---|---|---|
| zlib | 1:1.3.dfsg-3.1ubuntu2.3 | pass, also for i386 and x32 | |
| bzip2 | 1.0.8-5.1ubuntu0.1 | pass | |
| xz-utils | 5.6.1+really5.4.5-1ubuntu0.4 | pass | |
| libzstd | 1.5.5+dfsg2-2ubuntu0.1 | pass | |
| hello | 2.10-3build1 | pass | |
| sed | 4.9-2ubuntu0.24.04.1 | pass | |
| grep | 3.11-4build1 | pass | |
| gzip | 1.12-1ubuntu3.2 | pass | |
| tar | 1.35+dfsg-3ubuntu0.5 | pass (228, 23 skipped) | |
| findutils | 4.9.0-5build1 | pass | `find` needs `libm.so.6` (as-needed libraries under LTO) |
| diffutils | 1:3.10-1ubuntu0.1 | pass | |
| coreutils | 9.4-3ubuntu6.3 | pass | with valgrind hidden, see below; `expr` and `factor` contain `obstack.o` (archive order) |
| dash | 0.5.12-6ubuntu5 | none run | |
| bash | 5.2.21-2ubuntu4 | 83 scripts; the package does not check the result, and the only differences come from having no terminal, few locales and an ignored `SIGHUP` | |
| less | 590-2ubuntu2.1 | none run | |
| file | 1:5.45-3build1 | pass | uses libzstd when its header is installed, with either linker |
| make-dfsg | 4.3-4.1build2 | pass (694 and 686) | |
| ncurses | 6.4+20240113-1ubuntu2.2 | none run | `demo_termcap` differs, the same way with GNU ld |
| readline | 8.2-4build1 | none run | |
| expat | 2.6.1-2ubuntu0.10 | none run | |
| libffi | 3.4.6-1build1 | pass | needs a `--version` note, see below |
| pcre2 | 10.42-4ubuntu2.2 | pass | |
| gmp | 2:6.3.0+dfsg-2ubuntu6.1 | pass | |
| sqlite3 | 3.45.1-1ubuntu2.15 | none run | |
| openssl | 3.0.13-0ubuntu3.18 | pass (3375 and 2943) | |
| curl | 8.5.0-2ubuntu10.18 | pass (1491 and 1489) | |
| e2fsprogs | 1.47.0-2.4~exp1ubuntu4.1 | pass (371) | |
| procps | 2:4.0.4-4ubuntu3.3 | pass | |
| util-linux | 2.39.3-9ubuntu6.7 | pass (261) | |
| glib2.0 | 2.80.0-6ubuntu3.10 | pass (378, 6 skipped) | |
| perl | 5.38.2-3.2ubuntu0.9 | pass (2624 scripts) | two more generated headers (`stubs-32.ph`), from the multilib headers in the root |
| python3.12 | 3.12.3-1ubuntu0.19 | 10 test files fail, the same with GNU ld | `_decimal.so` records `libm.so.6`, which GNU ld leaves out (archive order) |
| systemd | 255.4-1ubuntu8.19 | 1224 pass, 3 fail, the same with GNU ld | built with `nocheck` for the packages; `libcap.so.2` is no longer needed where LTO removed its users, and some programs use `libsystemd-shared` instead of static copies |

Cross builds from amd64, with `nocheck`, as Debian does them:

| Architecture | Packages | Under qemu |
|---|---|---|
| arm64 | 19: bash, bzip2, coreutils, expat, file, findutils, gmp, grep, hello, less, libffi, libzstd, make-dfsg, ncurses, openssl, pcre2, sed, tar, xz-utils | 20 pass |
| armhf | 15: bash, bzip2, dash, expat, file, gmp, grep, hello, libffi, libzstd, make-dfsg, openssl, pcre2, sed, xz-utils | 14 pass |
| ppc64el | 15: bash, bzip2, dash, expat, file, gmp, grep, hello, libffi, libzstd, make-dfsg, openssl, pcre2, sed, xz-utils | 14 pass |
| riscv64 | 15: bash, bzip2, dash, expat, file, gmp, grep, hello, libffi, libzstd, make-dfsg, openssl, pcre2, sed, xz-utils | 14 pass |
| s390x | 14: bash, bzip2, expat, file, gmp, grep, hello, libffi, libzstd, make-dfsg, openssl, pcre2, sed, xz-utils | 13 pass |

The last column counts the rebuilt programs `debian-smoke.sh` ran with their
rebuilt libraries. The differences from the archive in the cross builds are
the ones GNU ld makes in the same root, wherever that was checked (arm64:
hello, sed, grep, findutils, tar, coreutils, ncurses, openssl, bash; hello and
grep on armhf, riscv64 and s390x): configure scripts guess instead of running
programs, and gnulib then uses its replacements. The exceptions are the archive order and
as-needed differences above, and that GNU ld exports the program's own `main`
and similar symbols from executables on riscv64 and s390x. zlib (minizip runs
a native compiler with the target's flags) and dash on arm64 and s390x (it
builds host tools with the target's flags) stop at a compiler error.

Ubuntu does not have LoongArch64, m68k or big-endian PowerPC64. For those,
`DIST=debian` makes the root from Debian sid, which has LoongArch64 as an
official architecture and the other two in Debian ports, and cross-builds the
same way. Every index is checked against the archives' keys. Each architecture
gets its own root, because ports are behind sid by different amounts:

```sh
DIST=debian tests/projects/debian.sh setup target/release/qld /scratch/m68k
tests/projects/debian.sh cross /scratch/m68k m68k                    # or loong64, ppc64
ARCH=m68k tests/projects/debian.sh deps  /scratch/m68k lzip
ARCH=m68k LINKER=gnu tests/projects/debian.sh build /scratch/m68k lzip
ARCH=m68k tests/projects/debian.sh build /scratch/m68k lzip
tests/projects/debian.sh smoke /scratch/m68k m68k
```

sid's packages were built over years by different compilers, so the archive's
are a poor reference. When the package was built with `LINKER=gnu` before, the
qld build is also compared with that one (`compare-gnu.txt`): the same source,
compiler and root with GNU ld 2.47.50. The run of 2026-12-31, all links by qld:

| Architecture | Packages | Differences from GNU ld's build | Under qemu |
|---|---|---|---|
| loong64 | 16: bash, bzip2, coreutils, expat, file, gmp, grep, hello, libzstd, lzip, make-dfsg, openssl, pcre2, sed, xz-utils, zlib | `DT_PLTGOT` in bash's `truefalse`, which has no PLT | 17 pass |
| m68k | the same 16 | `.dynsym` of executables: GNU ld also has the program's `main` (and similar symbols) and unused `_ITM_*` entries, qld also has `_environ` next to its aliases | 17 pass |
| ppc64 | the same 16, with the `nobiarch` profile: zlib's `lib32z1` is 32-bit PowerPC, which is not a qld target | `PT_GNU_STACK`, which GNU ld leaves out ([compatibility.md](compatibility.md)) | 17 pass |

lzip, `pzstd` and `libgmpxx` are C++. The packages are bash 5.3-4, bzip2 1.0.8-7,
coreutils 9.12-0.3, expat 2.11.0-2, file 1:5.47-4, gmp 2:6.3.0+dfsg-6,
grep 3.12-1, hello 2.12.3-1, libzstd 1.6.0+dfsg-1, lzip 1.26-2,
make-dfsg 4.4.1-3, openssl 4.0.4-2, pcre2 10.49-1, sed 4.9-3, xz-utils 5.8.5-2
and zlib 1:1.3.dfsg+really1.3.2-4. `libmagic` uses libzstd in the qld builds
only because another package's build dependencies had installed its header by
then. The run found two bugs, both fixed: calls to
local functions in C++ objects reached the wrong function on ppc64 (lzip
crashed), and every m68k executable had `DT_TEXTREL`.

What to know when reading a failure:

- Build it with `LINKER=gnu` first. Most failures were the root's: no `/sys`,
  no `/etc/hosts`, `SIGINT` ignored, a package's tests finding a tool that
  another package's build dependencies installed (coreutils fails one test
  when valgrind is there: `HIDE`).
- libffi's `configure` turns symbol versions off unless `ld --version` shows
  a GNU ld version or the string `LLD `. `debian.sh` makes the wrapper print
  one; see "Version probing" in [compatibility.md](compatibility.md).
- Some build dependencies cannot be installed for a foreign architecture next
  to the native ones (`less`, `locales`); `NODEPS=1` skips the check.

Not covered: test suites on any architecture but amd64.
binutils was not built, because it conflicts with libelf-dev.

### Differential testing normalization

Addresses, section order and padding legitimately differ between linkers, so
the comparison looks at:

- the set of dynamic symbols, their binding, visibility and version
- `DT_*` entries (values compared symbolically where they are addresses)
- the multiset of dynamic relocation types against their symbols
- program behavior: exit code and stdout of the executed binary
- section flags and presence, but not addresses

## Host platforms in CI

| Host | Purpose |
| --- | --- |
| Linux x86-64 | Primary: all tiers |
| Linux aarch64 | Native AArch64 ELF fixtures |
| macOS arm64 / x86-64 | Mach-O fixtures (M8), host build of qld |
| Windows x86-64 | PE fixtures (M7), host build of qld |

The MSRV job uses Rust 1.95 to check all targets and run the library unit
tests with all features enabled and the checked-in lockfile.
Integration tiers run on current stable.

## What CI runs, and when

Every push to master runs the whole matrix. A pull request runs the core
jobs only — the three-platform `test` matrix, the GNU ld fixture
validation, `lint`, `msrv` and `deny`, plus the macOS, Windows and arm64
platform jobs — while the thirteen cross-architecture comparison jobs
(i386, x32, RV32/RV64, PowerPC64 LE and BE, LoongArch, s390x, 32-bit Arm,
the relocatable and debug-index suites and the long corruption pass) are
gated on `github.event_name == 'push'`.

The `m68k` job installs `gcc-m68k-linux-gnu`, `binutils-m68k-linux-gnu`
and `qemu-user-static` for the oracle half of `tests/m68k.rs`
(`tests/m68k/oracle.rs`): C programs linked through the compiler driver
with GNU ld and with qld, their dynamic relocations compared and every
executable run with every library; and objects the suite builds itself,
linked by both to compare the PLT of every processor, the `--got=` models
and the merged `e_flags`. Without the compiler those tests print
`SKIPPED:` and pass (`QLD_REQUIRE_M68K_TOOLS=1` makes them fail instead,
`QLD_REQUIRE_M68K_RUN=1` insists on qemu); the rest of the suite needs no
tool.

The reason is runner capacity: with release-plz open, each master push
produces both a push run and a pull-request run of the same workflow, which
is roughly fifty jobs at once. A `concurrency` group per ref also cancels
the runs a newer push supersedes.

## Matching CI locally

A local `cargo test` should fail exactly where CI would. Two things used to
make it differ: the version of the reference linker, and scratch
directories shared between tests.

### Reference linker versions

The comparison tests pin what a particular lld release emits, and lld
changes what it relaxes and what it accepts between releases. CI installs
lld 22 from apt.llvm.org for the cross-architecture jobs (`QLD_TEST_LLD` /
`QLD_LLD` = `ld.lld-22`); some expectations were written against lld 23.
A test whose expectation needs a newer lld than the one it finds calls
`common::oracle::lld_at_least`, which asks `ld.lld --version` once per
binary and process, and when it is too old prints

```text
static_pie_matches_lld: skipped: needs ld.lld >= 21, found 20.1.8 (/usr/lib/llvm/20/bin/ld.lld)
```

to standard error (shown with `--nocapture`) and passes. A version it
cannot read does not skip. With `QLD_REQUIRE_TOOLS=1` a too-old lld fails
the test instead, so a job that pins a version cannot quietly stop
comparing.

| Test | Needs | Why |
| --- | --- | --- |
| `aarch64::adrp_relaxations_match_lld` (the lld part) | lld 23 | lld 23 decides ADRP+LDR GOT relaxation per symbol, all or nothing (llvm-project #208396), as qld does; older lld relaxes each pair on its own |
| `loongarch::`: `static_executable_matches_lld`, `static_pie_matches_lld`, `executables_against_a_library_match_lld`, `tls_relaxation_in_executables_matches_lld`, `alignment_padding_is_trimmed_like_lld`, `relaxation_shrinks_sections_as_lld_does` | lld 21 | LoongArch relaxation (`call36` to `bl`, PC-relative pairs to `pcaddi`, TLS LE) and GOT-to-PC-relative rewriting arrived in lld 21 (#122209, #123600, #123743) |
| `loongarch::relocatable_output_synthesizes_alignment` | lld 22 | `-r` synthesizes `R_LARCH_ALIGN` from lld 22 (#153935) |
| `x32::compared_with_lld` | lld 22 | before 22, lld used `R_X86_64_64` as x32's symbolic relocation and rejected `R_X86_64_32` data words in a PIE ("recompile with -fPIC") |

The lld 21 minimum is read from lld's sources; the LoongArch tests are run
in CI only against lld 22. What those comparisons cover is also checked on
qld's output alone, with any lld: `loongarch::relaxation_deletes_what_it_frees`,
`tls_sequences_and_tail_calls_shrink` and
`relocatable_output_keeps_and_synthesizes_alignment` decode the linked
code and the `-r` relocations. The LoongArch thunk tests
(`out_of_range_branches_get_thunks`, `thunks_under_a_linker_script`,
`thunks_reach_the_plt`, `an_input_section_longer_than_a_branch_reaches`)
have no reference linker to compare with, since lld and GNU ld reject
such links: they follow every branch through its thunk to the symbol it
names. The aarch64 lld comparison runs only where
`ld.lld` is in `PATH` (or `QLD_TEST_LLD` names one), which is not the case
on the CI runners.

The `QLD_TEST_LLD` / `QLD_LLD` variables point a suite at a specific lld,
for example a newer one installed beside the system's.

### Scratch directories

Integration tests that write files get their directory from
`common::scratch::scratch_dir(suite, name)`:
`$CARGO_TARGET_TMPDIR/<suite>/<name>-<pid>-<seq>` (`target/tmp/...` by
default), new and empty on every call. Two tests passing the same name, in
one process or in two (`cargo nextest`, two runs sharing a target
directory), never share or delete each other's files, and a test that asks
twice gets two directories.
The per-process tool probes and `gcc -B` shim directories of the
architecture suites (`i386`, `x32`, `s390x`) come from it too, as do the
directories of `hints.rs`, `input.rs`, `elf_read.rs` and `macho_read.rs`.

Nothing is removed when a test ends, so a failed test's files stay there to
be inspected; `ls -t target/tmp/<suite>` lists the newest first. The first
time a process uses a suite, it prunes that suite's directories that are
at least ten minutes old and belong to a process that has exited (on Linux,
where `/proc` tells; elsewhere age alone decides), and directories left by
the helpers this replaced. The fixture and differential runners keep their
own layout (`target/tmp/qld-tests/<suite>/<fixture>/`, below).
A CI step that runs what a test produced (the Windows PE jobs) looks the
directory up by `<name>-<pid>-<seq>` and takes the newest one.

`CARGO_TARGET_DIR` may be anywhere: no test assumes the target directory is
under the checkout.

## Benchmarks

`benches/` contains drivers that capture a link once and replay it (the full
method, corpus and latest results are in
[tests/projects/bench.md](../tests/projects/bench.md)):

1. `benches/capture.py` records a link's command line and working directory
   from a ninja target, a cargo build or a raw argv
   (`tests/projects/bench-capture.sh` recaptures the whole corpus).
2. `benches/run.py SPECS` replays each link with every linker at several
   thread counts, interleaving runs so load changes affect all linkers
   alike. It records wall time, CPU time and peak RSS (`wait4`), output size
   and load average, and smoke-checks every output.
3. `benches/run.py SPECS --determinism QLD` checks that qld's output is
   identical across thread counts; `benches/report.py` renders tables.

Linux CI runs a small subset after the release build. Use the same commands
from the crate root on x86-64 Linux with GNU binutils, Python 3 and Rust.

```sh
cargo build --release --locked
python3 benches/test_capture.py
python3 benches/ci.py target/release/qld /tmp/qld-measurements
```

The script asks Cargo to relink the debug qld binary with a temporary
capture shim. It replays the link with qld and GNU ld, runs the resulting
binaries and verifies qld's output hashes at 1, 2 and 4 threads. It also
measures `-r` on 4,000 to 32,000 distinct code and data sections, tests
which COMDAT groups survive GC and checks exact export versions with
`--no-undefined-version`. The Linux job summary includes the tables. Its `linux-link-benchmarks`
artifact contains Markdown, timings, hashes and section measurements.
A link, execution or determinism failure fails the step. No wall-time
threshold applies on shared runners.

The larger manual corpus includes release and debug Clang, libclang-cpp,
LLVM count, GNU gold, Rust's compiler driver, the Linux kernel and qld.
See [the benchmark notes](../tests/projects/bench.md) for linker versions,
input preparation and exclusions.
