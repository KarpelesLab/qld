# Roadmap

What is still to do. An item is **deleted from this file when it is done**
(what qld does is described in `docs/`, and differences from GNU ld in
[compatibility.md](docs/compatibility.md)); when nothing is left, this file
is deleted too.

Done and no longer listed: M0 (foundations), M1 (static ELF on x86-64), M2
(dynamic ELF on x86-64), M3 (linker scripts, raw binary, embedded), M6 (LTO),
M7 (PE/COFF, MinGW flavor) and M8 (Mach-O, ld64 flavor), and the finished
parts of M4, M5 and M9.

---

## M3 leftover

- `--verbose` does not dump the effective default linker script.
- `--print-sysroot` / `--print-output-format`: the text is computed in
  `src/args/print.rs`; they need a print-and-exit `ParseOutcome` and an arm
  in `src/main.rs`. `OUTPUT_FORMAT` from `-T` is not reported.

## M4: More ELF architectures

- **AArch64:** `$x` and `__CortexA53843419_*` symbols for erratum patches;
  an input section longer than a branch's reach; check
  `DT_AARCH64_VARIANT_PCS`.
- **RISC-V:** `DT_RISCV_VARIANT_CC`; `PT_RISCV_ATTRIBUTES` under linker
  scripts; `.sbss` next to `.sdata` for `--relax-gp`; `__rela_iplt_end`
  takes the following section's index at a boundary; no riscv32 host case
  in `target.rs::default_target()`.
- **ARM (32-bit):** BE8 (big-endian ELF32 exists now), GNU TLS descriptors,
  group relocations past G0.
- **PowerPC64 LE:** inline PLT sequences (`-fno-plt`/`-mlongcall`:
  `PLTSEQ`/`PLTCALL`/`PLT16_*`; GNU ld is the only oracle), multi-TOC.
- **PowerPC64 BE (ELFv1):** dynamic output (ELFv1's `.plt` of descriptors
  with the code in `.glink`; refused with a clear error today), `.opd`
  splitting for `--gc-sections`, taking an IFUNC's address,
  `.gnu.attributes` merging, `.toc` folded into `.got`, the save/restore
  routines.
- **LoongArch64:** B26 thunks; check that shrinking relaxation
  (`R_LARCH_ALIGN`, deleting `nop`s) and ALIGN synthesis in `-r` are
  complete; move the `R_LARCH_*` constants to `src/elf/read/consts/`.
- **s390x:** `-r`, `--gdb-index`, `R_390_PLTOFF*`.
- **m68k:** range thunks, dynamic output, TLS beyond local-exec, IFUNC.
- `-l` should skip libraries for another machine in every case GNU ld does.

**Exit criteria:** For each architecture, the fixture suite passes under
`qemu-user`, and a Debian or Alpine userland package set builds with qld as
its linker.

### AmigaOS Hunk output

- A Hunk-specific section→hunk placement rule (vlink gives each input
  section name its own hunk).
- Hunk object output (`HUNK_UNIT`/`HUNK_EXT`), overlays, Hunk input,
  chip/fast memory attributes, `HUNK_RELOC32SHORT` selection.

## M5: Performance

- Benchmark suite: chromium, gold, `librustc_driver` and per-commit
  publishing are missing ([bench.md](tests/projects/bench.md)).
- Thread scaling: qld stops scaling at 12–16 threads. Not met against mold
  at 8 threads or on one thread; wild leads on every large link. What is
  left, in order: kernel time (page faults and `mprotect` calls), the write
  at its backing's floor, slimmer `ObjectInput`/`InputSection`,
  single-threaded relocation work, the per-relocation lookahead cost the
  LoongArch and RISC-V hooks added on x86-64/AArch64.

**Exit criteria:** On the benchmark suite, qld's wall-clock time is at or
below mold's and wild's on x86-64, on both 8-core and 64-core machines, with
peak RSS no higher than lld's. Output is identical across 1, 2 and N threads
for every benchmark.

## ELF leftovers

- `-r`: non-COMDAT section groups, `SHT_REL` inputs,
  `--compress-debug-sections`, `.eh_frame` editing, section ordering, a
  built-in layout for architectures other than x86-64.
- `.dynstr` tail merging; GNU's spare `.dynamic` slots and tag order;
  version-definition symbols in `.symtab`.
- `.debug_names` built from DIEs for objects with no index.
- Options left unsupported: `--unique`, `--execute-only`,
  `--no-define-common`, `--no-fortran-common`.
- Diagnostics: lld's `is not in [min, max]` for relocation overflows;
  `SourceLocation::column`; duplicate-definition explanations (which
  reference extracted which member).

## PE/COFF leftovers

- Orphan sections are placed differently from GNU ld.
- A BRANCH26 thunk test past ±128 MB; GNU's automatic DLL image base;
  `__nm_` symbols in qld-written import libraries; export hints;
  `--oformat pe-i386` without `-m` still selects ELF; import libraries and
  `--output-def` bypass the output buffer.
- ARM64EC/ARM64X are refused.

## Mach-O leftovers

- `-r`: DWARF sections, data-in-code and LOHs are not carried over.
- `-force_flat_namespace`, `-alias_list`; undefined symbols reported before
  dead stripping; legacy dyld-info output binds everything at load time;
  `-v` with inputs prints a note instead of the version.
- Relative method lists add a second link attempt when a method name has no
  selector reference. arm64_32.

## Releases and fullrust

- The Linux release binaries are fullrust builds (static, no libc). Open:
  verify the build in the Release workflow, build it in CI on every push,
  and link the release binaries with qld itself again (dogfooding).
- Test-harness scratch directories: the per-process probe and shim
  directories still use fixed names.

## M9: Library API stabilization and 1.0

- The smaller items at the end of
  [api-review.md](tests/projects/api-review.md).
- Complete rustdoc with examples.
- **Exit criteria:** every milestone's exit criteria still pass, and the API
  has had no breaking changes for one release cycle.

---

## Later / under consideration

These are not scheduled. Each needs a concrete use case before it moves up.

- MSVC `link.exe` / `lld-link` flavor with CodeView and PDB output
- WebAssembly (`wasm-ld` flavor)
- Incremental relinking (reusing layout from a previous link)
- Profile-guided function layout from perf/`propeller` data
- Mach-O chained-fixup-aware ICF
- More `-m` emulations in `target.rs` (FreeBSD, MIPS, PowerPC32, …)

## Non-goals

- Being a runtime dynamic loader (`ld.so`/`dyld`); qld is a build-time linker
- Byte-identical output to GNU ld. qld aims for compatible *behavior*, and every
  intentional difference is documented in [compatibility.md](docs/compatibility.md).
- Legacy formats GNU ld supports through BFD (a.out, XCOFF, ECOFF, SOM, …)
