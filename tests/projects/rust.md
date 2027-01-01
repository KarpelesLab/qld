# Rust compiler bootstrap

- **Version:** rustc 1.98.1 source tarball
  (`https://static.rust-lang.org/dist/rustc-1.98.1-src.tar.xz`); stage 0 is
  the downloaded 1.97.1 beta toolchain
- **Script:** `tests/projects/rust.sh QLD SCRATCH [test paths...]`
  (`RUST_CLEAN=1` rebuilds stage 1 from scratch, `RUST_CLEAN=0` keeps it)
- **LLVM:** the system LLVM 22.1.8 (`llvm-config`, `link-shared = true`),
  to avoid building LLVM a second time

`bootstrap.toml`:

```toml
change-id = "ignore"
[build]
jobs = 64
extended = false
docs = false
[rust]
lld = false
bootstrap-override-lld = false
debuginfo-level = 0
channel = "stable"
[llvm]
link-shared = true
[target.x86_64-unknown-linux-gnu]
llvm-config = "/usr/lib/llvm/22/bin/llvm-config"
cc = "clang"
cxx = "clang++"
linker = "$SCRATCH/bin/qclang"   # clang --ld-path=<qld wrapper>
default-linker-linux-override = "off"
```

`qclang` passes `--ld-path`, which wins over the `-fuse-ld=lld` rustc adds
for its self-contained linker, so both the stage 0 compiler (build scripts,
stage 1 compiler and std) and the stage 1 compiler (UI tests) link with qld.

Set `RUST_DRIVER_SPECS` to a directory to save the compiler driver's link
for replay. See the [benchmark instructions](bench.md#capturing-gnu-gold-and-the-rust-compiler).
The library link is still performed with qld.

## Commands and result

| Step | Result | Time |
| --- | --- | --- |
| `python3 x.py build --stage 1` | builds | 107 s |
| `python3 x.py test --stage 1 --no-fail-fast tests/ui library/std` | pass | 88 s |
| `tests/ui` (compiletest, 21552 tests) | 21288 passed, 0 failed, 264 ignored | 46 s |
| `library/std` unit, integration and doc-less tests | all pass (563 + 337 + 1405 + smaller suites) | |

About 7,100 links went through qld during the build and tests. The
script fails if an executable or shared library lacks the `Linker: qld`
marker, with two exceptions. It checks the copied sysroot tools
byte for byte against the configured LLVM installation, including
`rust-objcopy` against `llvm-objcopy` or the stage 0 copy. It also
allows the `cc` crate's `flag_check` compiler probes, which use the
compiler default.

## Additional Rust 1.98.1 bootstrap

With system LLVM 22, the stage 1 compiler passed 21,288 UI tests with
264 ignored. Of 73 ELF files checked, the 17 copied tools and compiler
probes described above lacked the qld marker. The stage 1 compiler
driver replayed with GNU ld had the same normalized dynamic symbols
and tags as the qld output.

The initial standard library build received SIGSEGV in LLVM's
`JumpThreadingPass`. Repeating `x.py test --stage 1 library/std` with
`RUST_MIN_STACK=33554432` passed 2,469 tests with 29 ignored. Replaying
the failing compile directly with each linker’s compiler driver also
succeeded without that override. A subsequent stage 1 bootstrap and
standard library run with the default stack passed 2,470 tests with
29 ignored. The original crash has no confirmed cause.

With qld at `0d49132`, a fresh stage 1 build and forced test run
recorded 7,098 linker invocations. The UI suite passed 21,288 cases
with 264 ignored. The standard library passed 2,470 with 29 ignored.
An incremental check verified 56 marked outputs, 15 byte-identical LLVM
tool copies and two compiler probes. It rebuilt the hello-world UI case
without changing the compiler's modification time.

To exercise the linker again on an existing tree, force compiletest
to rebuild the UI cases. With qld at `d463af2`, `82e22a5` and
`0d49132`, the following command passed 21,288 tests
with 264 ignored. The wrapper recorded 6,056 linker invocations per run.

```sh
python3 x.py test --stage 1 --no-fail-fast --force-rerun tests/ui
```

### Run-make checks

Some upstream run-make cases invoke `cc` directly. Put a link to
`$SCRATCH/bin/qclang` named `cc` in a separate directory at the front
of `PATH` to cover these calls too. Run from the bootstrap source tree.

```sh
mkdir -p "$SCRATCH/run-make-bin"
ln -sf "$SCRATCH/bin/qclang" "$SCRATCH/run-make-bin/cc"
PATH="$SCRATCH/run-make-bin:$PATH" python3 x.py test --stage 1 \
  --no-fail-fast --set rust.debuginfo-level-std=1 --force-rerun tests/run-make
```

With the standard library's debug level set to 1, this passed 359
cases, failed one and ignored 128. The default debug level of zero also
fails `remap-path-prefix-std`, which checks debug paths in the library.

The remaining `embed-source-dwarf` case checks for exactly one embedded
source file. With the bootstrap sysroot's source link present, the
unmodified test counted seven with each of qld, GNU ld and lld.
Using a separate sysroot containing only `lib/rustlib/$TARGET` from
stage 1 made the same test pass with all three linkers.

## Dynamic symbol tables against GNU ld

With `QLD_LINK_COMPARE`, every output over 1 MiB (91, including
`librustc_driver.so`, `libstd.so`, `rustdoc`, proc-macro crates and UI test
binaries) was linked again with GNU ld; all identical after the fix below.

## Bugs found

1. **`rust_metadata_*` symbols became `SHN_ABS` in `.dynsym`** (fixed,
   commit `elf: dynamic symbols in non-allocated sections keep their
   section`). Every Rust dylib exports `rust_metadata_<crate>_<hash>`
   defined in the non-allocated `.rustc` section; qld derived the section
   index from the address, found none, and wrote `ABS`. GNU ld keeps the
   `.rustc` section index. Test:
   `dynamic_symbols_in_non_allocated_sections_keep_their_section`.

`librustc_driver.so` links in 0.38 s with qld and 3.03 s with GNU ld
(143914408 and 141226872 bytes), measured during the build.
