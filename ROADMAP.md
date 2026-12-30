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

- Built-in layout against GNU ld, without RELRO (`-z norelro`, or no
  RELRO section): GNU ld starts the data segment on the page boundary
  itself when that saves a page of memory (`lang_size_segment`, which the
  script engine follows); the built-in layout always keeps the offset in
  the page. In `src/elf/layout.rs`.

- `.dynamic` spare entries: `--spare-dynamic-tags` adds that many
  entries after the null tag, but GNU ld's section size does not follow
  from its default of five in every case (one `-shared -Bsymbolic -f -F`
  link has one entry fewer than qld's). In `src/elf/dynsym.rs`; the
  comparison is in `tests/elf_link.rs` `dynamic_tags_follow_gnu_ld_order`.
- `-pie` with undefined symbols left by `--unresolved-symbols=ignore-all`:
  GNU ld writes `DT_PLTGOT`, `DT_PLTRELSZ`, `DT_PLTREL` and `DT_JMPREL`
  where qld writes none (the case is left out of
  `dynamic_tags_follow_gnu_ld_order`).

## M4: More ELF architectures

- **ARM (32-bit):** `R_ARM_THM_TLS_DESCSEQ32`, `R_ARM_SBREL32` and the
  `MOVW_BREL` family; `--emit-relocs` with `--be8`; nothing big-endian has
  been run under qemu yet.
- **PowerPC64 LE:** inline PLT sequences (`-fno-plt`/`-mlongcall`:
  `PLTSEQ`/`PLTCALL`/`PLT16_*`; GNU ld is the only oracle), multi-TOC.
- **PowerPC64 BE (ELFv1):** running the dynamic output under qemu and
  comparing it with `powerpc64-linux-gnu-ld` (CI's `ppc64be` job does; no
  ELFv1 toolchain was at hand when it was written), removing dead `.opd`
  entries rather than zeroing them.
- **s390x:** with GNU `as` objects, a shared object linked from `-r`
  output places some data four bytes away from a direct link's (seen in
  CI; `tests/s390x.rs` compares the code without those addresses).
- **m68k:** comparing the dynamic output with `m68k-linux-gnu-ld` and
  running it under qemu (CI's `amiga-hunk` job does, in `tests/m68k.rs`;
  no m68k toolchain was at hand when it was written, so the PLT and TLS
  were checked by decoding qld's own output); the CPU32 and ColdFire PLT
  forms; GNU ld's multi-GOT (`--got=`); `R_68K_PLT*O`.
- `-l` should skip libraries for another machine in every case GNU ld does.
- A range-extension thunk for a branch to a linker-defined symbol
  (`--defsym`, a script assignment), on every architecture with thunks:
  layout plans them before such symbols have values.

**Exit criteria:** For each architecture, the fixture suite passes under
`qemu-user`, and a Debian or Alpine userland package set builds with qld as
its linker.

### AmigaOS Hunk output

- The `hunk` CI job cannot build its oracle any more: vasm's and vlink's
  authors withdrew the public source archives (2026-11), and send them by
  email on request only. Needs a decision on where the tools come from.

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
  single-threaded relocation work.

**Exit criteria:** On the benchmark suite, qld's wall-clock time is at or
below mold's and wild's on x86-64, on both 8-core and 64-core machines, with
peak RSS no higher than lld's. Output is identical across 1, 2 and N threads
for every benchmark.

## ELF leftovers

- `-r`: a built-in layout for AArch64, RISC-V, PowerPC64, s390x and
  LoongArch (GNU ld's per-emulation `.xr` scripts; the x86 family and
  32-bit Arm have theirs, compared with `ld.bfd` and `arm-none-eabi-ld`);
  inputs that mix `SHT_REL` and `SHT_RELA`.
- `.dynstr` tail merging; GNU's spare `.dynamic` slots and tag order;
  version-definition symbols in `.symtab`.
- `.debug_names` built from DIEs for objects with no index.
- Options left unsupported: `--unique`, `--execute-only`,
  `--no-define-common`, `--no-fortran-common`.
- Diagnostics: lld's `is not in [min, max]` for relocation overflows;
  `SourceLocation::column`; duplicate-definition explanations (which
  reference extracted which member).

## PE/COFF leftovers

- ARM64EC/ARM64X are refused.
- Linker scripts: the PE driver refuses a `-T` script that holds more than
  `OUTPUT_FORMAT`/`OUTPUT_ARCH` (`src/coff/inputs.rs`).

## Mach-O leftovers

- arm64_32.

## Releases and fullrust

- The Linux release binaries are fullrust builds (static, no libc). Open:
  confirm the `fullrust` CI job and that the release binaries are linked by
  qld itself (the second build in `release.yml`).

## M9: Library API stabilization and 1.0

- The decisions listed under "Open decisions" in
  [api-review.md](tests/projects/api-review.md): parse warnings as a parse
  result rather than a `LinkOptions` field, `InputKind::Bytes::name` as a
  path, symbol resolution reading `QLD_TIMING` on its own, and the types of
  hidden modules in the Darwin options.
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
