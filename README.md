# qld

[![CI](https://github.com/KarpelesLab/qld/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/qld/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/qld.svg)](https://crates.io/crates/qld)
[![docs.rs](https://img.shields.io/docsrs/qld)](https://docs.rs/qld)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**qld** is a fast, parallel linker (link editor) written in pure Rust. It is
designed as a drop-in replacement for GNU ld, gold, lld and mold: it accepts
their command lines, so compiler drivers (`gcc`, `clang`, `rustc`) and build
systems can use it with no other changes. It is also a Rust library, so tools
can link programs in-process.

> **Alpha.** This checkout is version 0.2.1. See
> [crates.io](https://crates.io/crates/qld) for the latest published
> version and the [changelog](CHANGELOG.md) for changes since release.
> Please report unexpected results with the target and a
> [reproducer](docs/testing.md#reproducing-a-link).
>
> **Formats:** ELF, PE/COFF (MinGW), Mach-O (`ld64` flavor), AmigaOS Hunk,
> and raw `binary`/`ihex`/`srec`.
>
> **ELF architectures:** x86-64, i386, x32, AArch64, 32-bit Arm, RISC-V 64
> and 32, PowerPC64 little-endian (ELFv2) and big-endian (ELFv1),
> LoongArch64, s390x and m68k. Both word sizes and both byte orders.
>
> **Features:** static and dynamic executables, PIE and static PIE, shared
> libraries, relocatable (`-r`) and `--emit-relocs` output for every class,
> symbol versioning, RELRO, `DT_RELR`, `--gc-sections`, `--icf`,
> `--gdb-index`, `--debug-names`, `--separate-debug-file`, section ordering,
> compressed debug sections, `--build-id`, linker-script layout (`-T`,
> `MEMORY`, `PHDRS`), and LTO through the compiler's plugin (`gcc -flto`,
> `clang -flto`/`-flto=thin`) or `libLTO` on macOS.
>
> **Verification.** [CI](.github/workflows/ci.yml) runs unit, integration,
> differential, cross-target and packaging checks. The
> [project test reports](tests/projects/README.md) also cover separate
> builds of the Linux kernel, coreutils, curl, OpenSSL, CPython, LLVM and
> Rust. The kernel harness compares the link layout with GNU ld and boots
> the resulting image in QEMU. See each report for its configuration,
> results and known test failures.
>
> Linking clang and `libclang-cpp.so` on a 32-core machine (minimum wall
> time of interleaved runs, each linker at its own default thread count):
>
> | Link | qld | GNU ld | lld | mold | wild |
> | --- | --- | --- | --- | --- | --- |
> | clang | 0.13 s | 2.17 s | 0.35 s | 0.19 s | 0.10 s |
> | libclang-cpp.so | 0.09 s | 1.43 s | 0.22 s | 0.13 s | 0.07 s |
>
> qld uses the least CPU of the five and less memory than lld or mold.
> [wild](https://github.com/davidlattimore/wild) is still ahead on wall
> time; the gap and what is left to close it are in
> [tests/projects/bench.md](tests/projects/bench.md).

## Goals

- **Command-line compatibility.** Accepts the GNU ld / gold / lld argv,
  including positional state flags (`--whole-archive`, `--as-needed`,
  `-Bstatic`), response files, `-z` keywords, linker scripts and the LTO plugin
  interface. Mach-O links use an `ld64`-compatible flavor. PE links use the
  MinGW GNU ld flavor.
- **Speed.** Parallel at every stage: input parsing, symbol resolution, garbage
  collection, string merging, relocation and output writing. The linker
  can map input files and write output with positional writes, a memory
  mapping or an in-memory buffer.
- **Deterministic output.** With the same inputs and seeds, thread count
  and scheduling leave the output byte-for-byte identical. When testing
  section order, pass a fixed seed such as `--shuffle-sections='.text.*=42'`
  or capture the chosen seed with `--reproduce=case.tar`.
- **Many output formats.**
  - ELF: executables, PIE, shared objects and relocatable (`-r`) output, on
    multiple architectures
  - PE32 / PE32+: EXE and DLL, MinGW style
  - Mach-O: executables, dylibs and bundles, including universal (fat) binaries
  - Raw binary: `--oformat binary` / `OUTPUT_FORMAT(binary)` for firmware and
    bare-metal work
  - DWARF debug information handled correctly in all of the above: relocation,
    compression, and index generation
- **Link-time optimizations.** Section garbage collection (tree shaking),
  identical code folding, string tail merging, relocation relaxation, compact
  relative relocations (`DT_RELR`), and LTO through the GCC/LLVM linker plugin
  API.
- **Intelligent library symbol matching.** Archive resolution does not depend
  on input order. When a symbol is undefined, qld suggests the library that
  defines it (`did you forget -lm?`), matches symbol versions, and names the
  closest mangled or unmangled candidates.
- **Usable as a crate.** The [library API](docs/library-api.md) supports
  in-memory inputs and outputs, structured diagnostics and per-link reports.
  It can change between minor versions until 1.0.
- **Pure Rust.** Building qld needs no C toolchain. The only foreign code is
  what the user's compiler supplies: LTO plugins, loaded at run time and only
  when requested.

## Documentation

| Document | Contents |
| --- | --- |
| [ROADMAP.md](ROADMAP.md) | What is still to do |
| [docs/workstreams.md](docs/workstreams.md) | Parallel work areas, file ownership, how to launch work |
| [docs/architecture.md](docs/architecture.md) | Link pipeline, module layout, data model, parallelism |
| [docs/compatibility.md](docs/compatibility.md) | Command-line flavors, option parsing rules, behavioral differences |
| [docs/formats.md](docs/formats.md) | Input/output formats and architectures, per-format scope |
| [docs/optimizations.md](docs/optimizations.md) | GC, ICF, merging, relaxation, LTO, symbol matching |
| [docs/library-api.md](docs/library-api.md) | Rust library API and in-memory linking |
| [packaging/README.md](packaging/README.md) | Installation, distribution recipes and compiler drivers |
| [docs/testing.md](docs/testing.md) | Test strategy, differential testing, benchmarks |
| [docs/development.md](docs/development.md) | Toolchain, coding rules, dependency and `unsafe` policy |

## Usage

For a [packaged installation](packaging/README.md) under `/opt/qld` on
x86-64 Linux, the following examples link `hello.c` and a Cargo project.
Adjust the prefix for your installation.

```sh
gcc -B/opt/qld/libexec/qld hello.c -o hello
clang --ld-path=/opt/qld/bin/ld.qld hello.c -o hello

# With /opt/qld/bin on PATH, Clang can also select qld by name.
clang -fuse-ld=qld hello.c -o hello

# On x86-64 Linux, disable rustc's bundled lld and use the packaged GCC shim.
RUSTFLAGS="-C linker=gcc -C linker-features=-lld -C link-arg=-B/opt/qld/libexec/qld" \
  cargo build --release
```

To verify the selection, check the path GCC reports and look for
`Linker: qld` in the ELF output.

```sh
gcc -B/opt/qld/libexec/qld -print-prog-name=ld
readelf -p .comment hello | grep 'Linker: qld'
```

To run a local build directly, try a partial link with two object files.

```sh
cargo build --release --locked
target/release/qld -r -Map=combined.map -o combined.o first.o second.o
```

## Requirements

- Rust **1.95** or newer (MSRV), edition 2024

## License

MIT. See [LICENSE](LICENSE).
