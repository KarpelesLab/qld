# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Fixtures can run LLVM FileCheck on `readelf` and `llvm-readobj`
  output, including checks on individual files from a multi-output link.
- ELF version scripts support `--version-exports-section`,
  `--default-imported-symver` and PowerPC64 `--[no-]dotsyms`. Explicit
  version rules can coexist with a default soname version.
- `--strip-debug-gdb` removes legacy lookup tables from ELF and PE.
  On final ELF links, `--strip-debug-non-line` keeps source line lookup
  with smaller DWARF compilation units.
- AArch64 links preserve pointer authentication ABI declarations and
  support `-z pauth-report`. x86 links honor `-z indirect-extern-access`
  and its inverse. ELF also supports `-z wxneeded` and `--warn-ifunc-textrel`.
- `-Ur` preserves ELF constructor entries and builds MinGW constructor
  and destructor lists for consumers of prebuilt tables.
- GNU-style links accept `--repro` for automatic archive names and
  `--[no-]mmap-output-file` to select the output backing. ELF scripts
  support `LINKER_VERSION` and the linker version switches.
- Capture Clang links from GN or CMake Ninja trees, replay long argument
  lists through response files and report page faults and kernel time.
  Benchmark reports can compare saved results with `--baseline`.
  Linux CI publishes stage timings and checks dynamic lists, version
  rules, COMDAT groups, hash styles and deep call chains.
- The native SQLite test runner exercises upstream Tcl tests with
  regular or packed relative relocations.
- Mach-O final links can fold identical functions with `-deduplicate`,
  `--icf=all` or the more conservative `--icf=safe`.
- ELF links can import symbol addresses with `--just-symbols` or `-R`,
  reserve slots with `--spare-program-headers`, and request a read-only
  dynamic table with `-z rodynamic`.
- ELF symbol controls include gold's `--weak-unresolved-symbols`,
  `-z unique-symbol` and `-z common`. Partial links support
  `--force-group-allocation` and the script command `FORCE_GROUP_ALLOCATION`.
- `--warn-section-align` reports alignment padding after layout settles.
  `-z report-relative-reloc` reports dynamic relative relocations,
  including GOT slots and packed RELR entries.
- x86 links support `-z call-nop=MODE` and `-z force-ibt`. x86-64 links
  also support linear address masking properties and diagnostics.
- AArch64 Android links can request heap and stack memory tagging
  and select synchronous or asynchronous mode.
- `--no-gnu-unique` converts GNU unique symbols to ordinary globals in
  final ELF images.
- The ELF reader recognizes Android RELR sections. The linker accepts
  `--use-android-relr-tags` for loaders using the pre-standard tags.
- ELF dynamic links support `--audit`, `--depaudit`, `-P` and
  `-z globalaudit`.
- `--shuffle-sections` and `--reverse-sections` vary ELF input section
  order. Reproducers retain the seed for an unseeded shuffle.
  `--randomize-section-padding` varies offsets with a repeatable seed.
- `--reproduce=FILE` records an ELF or MinGW link in a tar archive
  with a response file for replay, including on link errors.
- GNU-flavor links support `--remap-inputs`, `--remap-inputs-file` and
  `--chroot` for input path substitution.
- AArch64 links merge BTI, PAC and GCS declarations from build attributes
  and GNU property notes, including partial links and linker script discards.
- `LinkOptions::link_with_report` and `link_to_memory_with_report` return
  timings, section layouts, input dependencies, archive extractions and
  symbol counts. Callers can capture separate debug and PE side outputs.
- ELF, PE/COFF and Mach-O support `--why-extract`, `--print-archive-stats`,
  `--print-symbol-counts` and `--print-dependencies`. PE and Mach-O also
  support timing traces, statistics and cross-reference tables.
- Maps for ELF partial links, PE/COFF and Mach-O, Make dependencies for
  PE/COFF and ld64 dependency records for Mach-O, including universal links.
- PE/COFF and Mach-O read thin archives. COFF supports `-r --gc-sections`,
  `--why-live`, `--undefined-glob` and unique sections in partial links.
  Darwin supports `-t`, `-why_load` and `-why_live`.
- Benchmark capture for GNU gold and the Rust compiler driver, Linux CI
  benchmarks, scaling tests and cross-target differential comparisons.

### Fixed

- RISC-V relaxation and final `__global_pointer$` values use the same
  GNU data window. s390x relaxes reachable static GOT loads and retains
  indirect loads when the target is out of range.
- ELF symbol imports share a dynamic entry when plain and explicitly
  versioned references bind to the same definition. Version indices
  for definitions and imports are checked together.
- ELF dynamic lists treat quoted wildcard characters literally, including
  the brackets in C++ `operator[]`. Partial links respect explicit fills
  around aligned code. `-R` handles common and absolute symbols correctly.
- ELF partial links retain distinct members with the same name within a
  COMDAT group and preserve addresses assigned by linker scripts.
- Thread-local common symbols get aligned TLS storage. An archive search
  root from `-u` alone no longer creates a shared library import.
- On x86, `--emit-relocs` describes the instructions after call relaxation.
- The default Arm and LoongArch static IFUNC layouts use `.iplt` and
  startup relocations in `.rel.dyn` or `.rela.dyn`. Static Arm links
  also reserve the three ABI header words at the start of the GOT.
- ELF links preserve a standalone `.eh_frame` terminator from startup
  files even when there are no unwind records to index.
- Partial ELF links initialize discarded COMDAT symbol information per
  object without waiting for parallel tasks inside a shared initializer.
- AArch64 reserves the three PLT GOT words in static links with GOT entries
  and writes the dynamic section address in the first word of `.got`.
- Dynamic executables honor local rules and named versions from version
  scripts. RISC-V and s390x export public symbols referenced through
  address GOT entries in executables, as GNU ld does.
- In-memory ELF links keep the main image separate from its debug file.
  ELF waits for side outputs and fatal warning checks before publishing
  the executable. Library time traces respect the caller's output sink.
- ELF preserves the largest COMMON size and alignment independently,
  retains unconditional requests for repeated shared libraries, parses
  GNU export lists and preserves script library attributes on LTO replay.
- Target inference follows input providers, scripts and thin archives.
  Control files use the configured provider and appear in dependencies.
  Orphan placement preserves trailing location-counter assignments before
  `/DISCARD/`, including the kernel's `_end`.
- Required definitions, garbage collection roots, unreachable references
  and Darwin export lists are checked consistently across link modes.
- Arm keeps the first object's optimization goals. Mixing optimization
  levels no longer fails a final link under `--fatal-warnings`.

### Performance

- Propagate late ICF splits through incoming relocations, index extra
  garbage collection edges and use local mark bits for single-thread links.
- Index exact dynamic list and version rules, reuse interned symbols
  in strict version checks and plan exports in bounded batches.
  Dynamic string tables reuse hash ordering and cache name suffixes.
- Merge GNU properties and attach relocation headers during ELF section
  classification, streamline x86-64 GOTPCREL decisions and stream partial
  link output in file order.
- Partial ELF links stream ordered relocations, cache symbol indices,
  construct group lists in linear time and validate mergeable records
  without hashing each one.
- Final ELF links plan dynamic entries once, index copy relocation aliases
  by address and handle local ELF64 pointers directly. RELR planning
  stores offsets and avoids rebuilding packed records in the RELA writer.
- Cache ELF orphan positions and avoid repeated scans of output sections.
  Reduce work in debug relocations, symbol names and garbage collection.
- Index PE imports, ARM64X pairs and unwind entries, and stream COFF
  relocations. Borrow universal Mach-O slices and compact the graph used
  by dead stripping. See the [measurements](tests/projects/bench.md).

## [0.2.1](https://github.com/KarpelesLab/qld/compare/v0.2.0...v0.2.1) - 2026-12-31

### Added

- *(arm)* ARMv8-M secure gateway veneers and import libraries; CI runs the Arm programs
- *(arm)* thunks, PLT entries and calls follow the processor and GNU ld's options
- *(elf)* GNU ld's -r layout on every architecture but m68k, and mixed SHT_REL/SHT_RELA inputs
- *(coff)* link ARM64X images; honour -entry: directives
- *(coff)* link ARM64EC images
- *(macho)* export lists and N_INDR symbols with -r
- *(elf)* several TOC pointers for PowerPC64 ELFv1, --no-multi-toc, --non-overlapping-opd
- *(hunk)* link small data: base-relative relocations, one a4 hunk, _LinkerDB
- *(debug)* --debug-names indexes units without an index from their DIEs
- *(macho)* stubs of weak definitions load __la_symbol_ptr
- *(macho)* link arm64_32 (watchOS, 32-bit pointers)
- *(hunk)* Hunk objects and libraries as input, Hunk objects from -r
- *(hunk)* one hunk per section name, memory attributes, short relocations
- *(m68k)* PLT forms for CPU32 and ColdFire, --got= models, R_68K_PLT*O
- *(elf)* several TOC pointers for PowerPC64 LE small-model code
- *(elf)* remove dead ELFv1 function descriptors from .opd
- *(elf)* PowerPC64 inline PLT calls (-fno-plt, -mlongcall)
- *(api)* LinkOptions::notice_output and args::usage_for; tests and docs for the new options
- *(diag)* value and range of relocation overflows, source columns, why a duplicate's archive member was extracted
- *(elf)* --unique, --execute-only, --no-define-common, --[no-]fortran-common and --no-warn-search-mismatch

### Fixed

- *(coff)* import libraries stay together in the import tables; -s and -S drop debugging sections
- *(script)* the built-in script defines __rel_iplt_* and __exidx_* on Arm
- *(elf)* LoongArch64 -mno-relax thread-local access, PowerPC64 P9NOTOC calls; run every fixture with qld in CI
- *(debug)* debug indexes read every .debug_info section of an object
- *(debug)* --gdb-index does not list Clang's nameless holders of statics
- *(debug)* --debug-names has no entries for enumerators
- *(elf)* .toc is part of .got with --section-start and -Ttext too
- *(elf)* plan thunks for calls to functions --icf folded
- *(elf)* PowerPC64 LE function addresses do not depend on the caller's r2
- *(hunk)* the hunk order ignores PowerPC64 TOC groups
- *(elf)* the overflow message uses the file's own TOC pointer

### Other

- *(coff)* run the default script comparison on Windows too
- *(arm)* fix links in the module documentation
- *(coff)* binutils 2.47 places the orphan .reloc last
- *(elf)* -r comparisons hold with GNU ld 2.42, clang 18 and the s390x GCC
- *(s390x)* compare the addresses after -r again, and the .data.rel shift with the reference
- *(coff)* run the ARM64X runtime list test instead of skipping it
- *(coff)* describe ARM64X images; drop the PE leftovers from the roadmap
- *(coff)* link ARM64X programs and DLLs, compare with lld, run them in CI
- *(coff)* describe ARM64EC images; leave ARM64X on the roadmap
- *(coff)* link an ARM64EC program and DLL, compare with lld, run them in CI
- *(coff)* compare linker script layouts with GNU ld; document PE scripts
- link with linker scripts
- *(macho)* LTO of arm64_32, and an oracle that reads the bitcode
- *(roadmap)* the 0.2.0 Linux binaries are fullrust builds linked by qld
- *(elf)* compare expanded ELFv1 descriptors with a GNU ld output without .got
- *(elf)* make the PowerPC64 LE function address fixture independent of the compiler
- *(hunk)* list the -r hook
- *(hunk)* no links to a private item
- *(hunk)* small data
- *(hunk)* small data programs, symbols, errors and a corruption fixture
- --debug-names covers units without an index
- *(debug)* .debug_names built from DIEs
- *(debug)* share the DIE reader of --gdb-index between index builders
- *(macho)* arm64_32 links, fixtures and corruption corpus
- *(hunk)* placement, memory attributes, objects; overlays are a non-goal
- *(elf)* satisfy clippy in the overflow and placement code

## [0.2.0](https://github.com/KarpelesLab/qld/compare/v0.1.1...v0.2.0) - 2026-12-30

### Added

- *(api)* [**breaking**] settle the type promises before 0.2.0
- *(elf)* -b binary and linker scripts as in-memory inputs
- *(args)* re-export Arch and PackedVersion from args::darwin
- *(symbols)* [**breaking**] resolution times go to the link's timing output
- *(args)* [**breaking**] InputKind::Bytes names its input with a PathBuf
- *(error)* [**breaking**] Error's struct variants are non-exhaustive
- *(script)* [**breaking**] ScriptError is non-exhaustive
- *(args)* [**breaking**] parse warnings and ignored options move to Parsed

### Other

- *(api)* record the semver pass in library-api.md and api-review.md
- [**breaking**] make test-only internals of args and arch crate-private
- -l skips scripts for another target, and judges archives by their first member
- Arm RWPI relocations and 32-bit Thumb TLS descriptor sequences
- range-extension thunks to linker-defined symbols
- the binary's allocator is off by default, QLD_ALLOC=qld turns it on
- eight size classes per power of two; document the allocator
- large blocks from a coalescing free-range arena
- a global allocator on oscall in place of glibc's mallopt
- *(coff,macho)* no doc links to the crate-private link functions
- the breaking API pass in the review, the roadmap and the API docs
- *(api)* [**breaking**] the backends' link entry points are crate-private
- *(api)* the crate docs use Parsed; Parsed is re-exported at the root
- the RELR-reserving .dynamic size comparison needs GNU ld 2.46
- GNU ld's .dynamic size and the PLT entry of an unbound PIE call
- the built-in data segment starts where GNU ld's does without RELRO
- the dynamic tag comparison names its hash style
- the Hunk job checks with amitools, vasm and vlink being withdrawn
- tail-merged .dynstr and GNU ld's dynamic tag order
- the data segment starts on a page boundary after separate code
- the in-memory script paths of the PE format test, on Windows
- the -r layout comparisons need the GNU ld they were written against
- 32-bit fields wrap at 2^32
- match the kept copy of a COMDAT member by its symbols
- no section group member matches a wildcard under -r -T
- built-in -r layouts for i386, x32 and 32-bit Arm
- section addresses from the command line, in GNU ld's order
- tests, docs: built-in layout against GNU ld and the script engine
- leave an unused _GLOBAL_OFFSET_TABLE_ out of x86 outputs
- the built-in layout places RELRO, .tbss and empty sections as GNU ld does
- fix what the second full run found
- reserve the GOT header in static output, as GNU ld does
- tests, m68kelf emulation, docs and CI for dynamic output
- dynamic output, TLS through the GOT, 68020 PLT
- API review, library-api and roadmap after the M9 pass
- rustdoc examples for the entry points of the library API
- hide the internal parts of args, mark the Darwin options non-exhaustive
- Target is non-exhaustive, with Target::new
- Diagnostic, Location and SourceLocation are non-exhaustive, with constructors
- probe, shim and hints/input scratch directories come from scratch_dir
- the script engine differences are settled; what the round trip still finds
- the link takes the first OUTPUT_FORMAT of the -T scripts
- --enable-auto-image-base as a PeArgs field; OUTPUT_FORMAT(pei-...) selects PE
- the target's separate-code default, and layout again when the headers shrink
- NEXT_SECTION by position, PT_TLS alignment, the place of an absent GOT
- unit test for the .eh_frame offset map
- docs for the -r leftovers
- GNU ld's built-in -r layout on i386 and x32
- ignore section ordering options with -r, as lld does
- drop the FDEs of functions that are not in the output
- --compress-debug-sections with -r
- SHT_RELA output for all-RELA inputs on REL architectures; REL tests against GNU ld
- keep section groups that are not COMDAT
- big-endian Arm links now, so the refusal test goes
- PowerPC64 BE dynamic output, .opd in --gc-sections, attributes
- merge .gnu.attributes
- save and restore routines for ELFv1
- --gc-sections follows ELFv1 function descriptors
- dynamic output for ELFv1 (PLT of descriptors, .glink, JMP_IREL)
- fix what the first full run found
- -r writes the debug map entries Apple's ld -r writes
- find selector stubs and missing selector references in one attempt
- bind stubs lazily in LC_DYLD_INFO_ONLY output
- -v with inputs prints the version and the search paths on stderr
- the test SDK exports readdir, which Rust's std imports now
- -r writes a debug map and carries data-in-code and optimization hints
- what is left for 32-bit Arm
- link the static-base and LDC group relocations
- link GNU TLS descriptors
- -EB and -EL pick the byte order of an Arm emulation
- link big-endian Arm, as BE32 and with --be8 as BE8
- LoongArch thunks, shrinking and the constants are done
- keep relaxation edits out of the other architectures' relocation loop
- range-extension thunks for R_LARCH_B26
- R_LARCH_* and EF_LOONGARCH_* constants in elf/read/consts
- wildcard arm for the non-exhaustive ParseOutcome
- ParseOutcome is non-exhaustive
- print once under --fork; docs, example and corpus for ParseOutcome::Print
- --print-sysroot, --print-output-format and --verbose print and exit
- docs for the PE leftovers; formatting
- test BRANCH26 thunks past 128 MiB on ARM64, both directions
- export hints and __nm_ symbols as GNU ld writes them; side outputs through the output machinery
- --enable-auto-image-base, GNU ld's hashed DLL image base
- --oformat with a PE target name selects PE output without -m
- place orphan sections as GNU ld does, and keep their flags
- $x and names for thunks and erratum patches, pools around long input sections
- STO_AARCH64_VARIANT_PCS in .dynsym and DT_AARCH64_VARIANT_PCS
- s390x is complete, W45 is merged
- test -r, --emit-relocs, --gdb-index and R_390_PLTOFF* against a reference linker
- link R_390_PLTOFF16/32/64
- a riscv32 host links RV32 by default
- tests and docs for the M4 leftovers
- emit DT_RISCV_VARIANT_CC and keep STO_RISCV_VARIANT_CC in .dynsym
- emit PT_RISCV_ATTRIBUTES under linker scripts without PHDRS
- place .sbss next to .sdata
- end symbols keep their own section index
- build for fullrust on every push; release: link the fullrust binaries with qld
- the roadmap lists only what is left
- move the relax tests after the items (clippy items_after_test_module)
- map files through oscall, raise the MSRV to 1.95, release fullrust binaries
- find the PE images in the per-call scratch directories
- roadmap and workstreams for W57–W60
- disambiguate the print module link for rustdoc
- Merge W59: PowerPC64 LE save/restore routines, R_PPC64_TOC, ADDR64_LOCAL, GOT_DTPREL, DT_PPC64_OPT
- use the shared scratch directories in the W58 and W60 suites
- record the PowerPC64 LE save/restore and relocation differences
- Merge W60: GNU ld wording for unknown options and unrecognized inputs, incompatible-library handling, extern "C++" version patterns
- write DT_PPC64_OPT into ELFv2 dynamic outputs
- Merge W58: range-extension thunks and Cortex-A53 erratum patches under linker scripts
- add a GOT entry kind for module-relative TLS offsets
- compute what --print-sysroot and --print-output-format print
- thunks and erratum patches under linker scripts
- range-extension thunks and erratum patches under -T
- fill the erratum patch block of every thunk pool
- link R_PPC64_TOC and R_PPC64_ADDR64_LOCAL on ELFv2
- oracle version requirements and scratch directories
- race-safe scratch directories and lld version gates
- run the relative -L Mach-O check in its scratch directory
- match extern "C++" version patterns against demangled names
- provide the ELFv2 register save and restore routines
- GNU wording and timing for incompatible and unrecognized inputs
- word unknown options as GNU ld does
- bring the roadmap in line with what is done
- compile cleanly on Rust 1.99 with -D warnings

## [0.1.1](https://github.com/KarpelesLab/qld/compare/v0.1.0...v0.1.1) - 2026-09-29

### Other

- record the scratch-directory race in the test harness
- probe the big-endian compiler once
- run the multilib tests; docs for W56
- skip an incompatible plugin-requested library too
- skip an incompatible library and keep searching, as GNU ld does
- alpha, not pre-alpha; the status block matches what qld does now
- AmigaOS Hunk job with the vasm/vlink oracle; docs for W55
- make the Hunk corpus reproducible
- reach the backend from a BinaryFormat::Hunk target too
- m68k ELF output, and an out-of-range PC-relative case
- an AmigaOS Hunk corpus with vlink as the oracle
- m68k and AmigaOS Hunk: link 68000 objects into load files
- a MinGW image's DWARF comes from the runtime, not from -g
- read the long-section-name rule out of the image
- one run per ref, and the cross-architecture jobs on master pushes only
- diagnostics behaviour and W51 follow-ups
- corruption and diagnostics jobs; docs for W51
- --fatal-warnings must fail a link that forks
- PE long section names (W54); corruption tests close the M0 fuzz item
- Merge W54: PE images truncate long section names, as GNU ld does
- lld 22's spare LoongArch TLS GOT entries
- W53 merged; the x86-64 differences settled, exported linker symbols, TLS ABI tags
- Merge W53: linker-defined symbols exported from shared objects, __ehdr_start section-relative, ELFOSABI_GNU, TLS ABI tags and the option gaps
- W48 (PowerPC64 BE) and the four instantiated ELF formats
- W48 merged (PowerPC64 BE, all four ELF formats instantiated)
- Merge W48: PowerPC64 big-endian ELFv1 (static), Elf32Be instantiated, .gnu.attributes fix
- Merge W47: allocator tuning, cheaper relocation decisions, placement index, packed definitions
- resolve a file's relocation targets through one view
- keep a symbol's definition in one cell, not five vectors
- one section ID lookup per relocation target address
- index the placement rules by section name prefix
- read a relocation's target once per decision
- widen glibc's malloc thresholds in the binary
- workstreams W47-W53 (round 6, closing the remaining gaps)
