# Formats and targets

This document covers the input and output formats qld plans to support, the
scope of each, and the order in which they arrive. Milestone numbers refer to
[ROADMAP.md](../ROADMAP.md).

## Input formats

| Input | Recognized by | Milestone |
| --- | --- | --- |
| ELF relocatable (`ET_REL`) | `\x7fELF` | M1 |
| ELF shared object (`ET_DYN`) | `\x7fELF` | M2 |
| `ar` archives: GNU, BSD, COFF, thin; with and without symbol index | `!<arch>\n`, `!<thin>\n` | M0 |
| GNU linker scripts as inputs (`GROUP`, `INPUT`, `AS_NEEDED`) | text | M2 |
| Raw binary (`-b binary`) | option | M3 |
| LLVM bitcode (`.o` / archive members) | `BC\xC0\xDE`, bitcode wrapper | M6 |
| GCC LTO IR (ELF with `.gnu.lto_*`) | ELF + section names | M6 |
| COFF objects, regular and bigobj (x86-64, i386, ARM64, ARM64EC, ARM64X; ARMNT is read but not linked) | machine field + heuristics | M7 (reader done) |
| COFF short import libraries | `IMPORT_OBJECT_HEADER` sig `0000 FFFF` | M7 (reader done) |
| PE DLLs (link directly against `.dll`) | `MZ` … `PE\0\0` | M7 (export reader done) |
| Module-definition files (`.def`) | extension / text | M7 (parser done) |
| Mach-O objects and dylibs | `MH_MAGIC_64` etc. | M8 (reader done) |
| Apple text-based stubs (`.tbd` v1–v5) | text (YAML / JSON) | M8 (reader done) |
| Universal (fat) inputs: select a slice | `FAT_MAGIC`, `FAT_MAGIC_64` | M8 (reader done) |

Archive variant notes:

- **BSD/Darwin** archives (`__.SYMDEF`, `#1/<len>` names) pad member data to
  8 bytes with `\n` and count the padding in the member size. A member's
  byte range can therefore run past the object's real end; parsers take the
  size from the object's own headers.
- **COFF** archives (MSVC, `llvm-ar --format=coff`) have a second `/` linker
  member with a sorted index, and NUL-terminated long names.
- **Thin** archives store member paths relative to the archive's directory.
  The ELF, COFF and Mach-O readers resolve external members through the
  input provider first. Dependency files record both the archive and
  external members read from disk. Mach-O supports native objects and
  mixed bitcode archives with full LTO or ThinLTO. Its map, STABS debug
  records and load trace use `archive(member)` for either storage format.

Compressed input sections (`SHF_COMPRESSED` with zlib or zstd, and the legacy
`.zdebug_*`) are decompressed on demand, in parallel, only for sections that
survive GC.

## ELF output

### Output kinds

| Kind | Options | Milestone |
| --- | --- | --- |
| Static executable | `-static` | M1 |
| Static PIE | `-static-pie` / `-static -pie` | M2 |
| Dynamic executable | default | M2 |
| PIE | `-pie` | M2 |
| Shared object | `-shared` | M2 |
| Relocatable | `-r` | M2 |

### Architectures

| Architecture | Emulation(s) | Milestone | Notable work |
| --- | --- | --- | --- |
| x86-64 | `elf_x86_64` | M1–M2 | GOTPCRELX relaxation, TLS relaxation, CET/IBT PLT |
| AArch64 | `aarch64linux`, `aarch64elf` | M4 | range thunks, TLSDESC, BTI, ADRP relaxations, Cortex-A53 erratum workarounds, Android memory tagging notes, 64 KiB default max page size, TLS variant I |
| RISC-V 64/32 | `elf64lriscv`, `elf32lriscv` | M4 | size-changing relaxation, GP relaxation, attributes |
| i386 | `elf_i386` | M4 | GOT-relative relocations |
| Arm | `armelf_linux_eabi`, `armelfb_linux_eabi`, `armelf`, `armelfb` | M4 | interworking, veneers, `.ARM.exidx`, BE32 |
| x32 | `elf32_x86_64` | M4 | ILP32 on x86-64 |
| PowerPC64 LE | `elf64lppc` | M4 | ELFv2 local entry points, multiple TOCs, long-branch stubs |
| PowerPC64 BE | `elf64ppc` | M4 | ELFv1 `.opd`, dynamic function descriptors, lazy binding, multiple TOCs |
| LoongArch64 | `elf64loongarch` | M4 | relaxation with section shrinking, `R_LARCH_B26` range thunks |
| s390x | `elf64_s390` | M4 | big-endian 64-bit |
| m68k | `m68kelf` | M4 | big-endian 32-bit; static, `-shared`, PIE and dynamic executables with the PLT of the 68020, CPU32 or ColdFire ISA B/C; `--got=single`, `negative` and `multigot`; TLS through the GOT (no relaxation, as GNU ld); no range thunks and no IFUNC, which the ABI lacks; also the input of AmigaOS Hunk output |

### DWARF and debug information

DWARF is not an output format of its own. qld handles debug sections inside
every output format:

- `.debug_*` sections are concatenated and relocated in parallel, split by
  input file. Debug sections are usually the largest part of a big link, so
  this path is heavily optimized. Relocations that point into GC'ed code
  resolve to tombstone values, following lld: `1` in `.debug_ranges` and
  `.debug_loc` (where `0` would end a list), `-1` in `.debug_names`, and `0`
  elsewhere. GNU ld differs for `.debug_loc`; see
  [compatibility.md](compatibility.md). Rules can be overridden with
  `-z dead-reloc-in-nonalloc=<glob>=<value>`.
- Compressed inputs (`SHF_COMPRESSED` zlib/zstd and legacy `.zdebug_*`) and
  compressed outputs (`--compress-debug-sections=zlib|zlib-gnu|zstd`) use
  codecs implemented in-crate. Compression splits a section into chunks
  compressed in parallel; the output is identical for any thread count.
- `.debug_str` and `.debug_line_str` go through the parallel string merger.
- Output compression: `--compress-debug-sections=none|zlib|zstd`.
- Index generation: `--gdb-index`, `--debug-names`. Both read the DIEs of
  units the compiler wrote no index for (`src/debug/gdb_index/dies.rs` is the
  shared reader, for DWARF 2 to 5). A name `.debug_names` needs that is in no
  input `.debug_str` goes to the end of the output's.
- Split DWARF: skeleton units are linked normally. The `.dwo` files are not
  touched; building a `.dwp` is `dwp`'s job.
- `-S`/`--strip-debug` drops debug information and `-s`/`--strip-all`
  also strips the symbol table. For ELF and PE, `--strip-debug-gdb`
  removes legacy DWARF lookup tables such as `.debug_aranges`,
  `.debug_pubnames` and `.debug_gnu_pubtypes` while keeping line and
  type information. This includes compressed inputs. The strongest strip
  option wins regardless of order. Unlike gold 2.42, qld preserves
  DWARF 5 tables such as `.debug_line_str` needed by `addr2line`.
- For final ELF links, `--strip-debug-non-line` keeps source lines,
  compilation unit headers and the string, address and range tables
  needed for lookup. It removes child entries for types, functions,
  inlined calls and variables. Use the usual `.debug_info` and
  `.debug_abbrev` output section names. This can be combined with
  `--compress-debug-sections` and `--separate-debug-file`. The linker
  rejects `-r`, `--emit-relocs`, `--gdb-index` and `--debug-names` with
  this option because their offsets would refer to the original units.
  `-S` and `-s` take precedence.
- Separate debug files: `--separate-debug-file` plus `.gnu_debuglink` (M5).
- PE (MinGW): DWARF in named PE sections (M7). CodeView/PDB belongs to the
  future MSVC flavor.
- Mach-O: DWARF is not copied into the output. qld emits the STABS debug map
  (`N_OSO`, `N_FUN`, …) so that `dsymutil` can find it (M8). `-r` output
  gets the map too, and an input that has a map instead of DWARF (a `-r`
  output) passes it through.

## Raw binary and embedded outputs (M3)

- `--oformat binary` / `OUTPUT_FORMAT(binary)` writes the loadable sections at
  their load addresses (LMA), relative to the lowest LMA, and fills gaps with
  the `FILL` value or zeros.
- `--oformat ihex`, `--oformat srec`: Intel HEX and Motorola S-record.
- All three are byte-identical to GNU ld's output for the bare-metal images in
  `tests/projects/baremetal.sh` and the `raw-*` fixtures.
- `-b binary` inputs become a `.data` section with `_binary_<name>_start`,
  `_end` and `_size` symbols, using GNU's path mangling.
- Linker scripts with `MEMORY` regions, `AT>` load regions and
  `ASSERT` checks.
- An ELF file can be written next to the raw image (as `objcopy -O binary`
  workflows would produce) for debugging. The option name is still to be
  decided.

## PE/COFF output (M7, MinGW flavor)

| Item | Scope |
| --- | --- |
| Formats | PE32+ (x86-64, ARM64, ARM64EC, ARM64X), PE32 (i386) |
| Kinds | EXE (console/windows subsystems), DLL, with `--out-implib`; relocatable objects (`-r`) |
| Imports | short and long import libraries, direct `.dll` linking, delay-loaded DLLs (`--delayload`) |
| Exports | `.def` files, `__declspec(dllexport)` via `.drectve`, `--export-all-symbols` |
| Runtime support | base relocations, TLS directory, load config, SEH (`.pdata`/`.xdata`), SafeSEH (i386), Control Flow Guard (`--guard-cf`) |
| MinGW specifics | auto-import with runtime pseudo relocations, `__CTOR_LIST__`/`__DTOR_LIST__` |
| Headers | subsystem, OS/image versions, `--dynamicbase`, `--nxcompat`, `--high-entropy-va`, `--no-seh`, `--image-base`, `--enable-auto-image-base` |
| Determinism | fixed timestamp unless `--insert-timestamp` is given |
| Garbage collection | `--gc-sections`, with unwind data following its code ([compatibility.md](compatibility.md#pe-section-garbage-collection)) |
| Identical code folding | `--icf=safe` and `--icf=all`, with unwind data taken into account |
| Linker scripts | `SECTIONS` and the rest of GNU ld's language, except what has no meaning in an image ([compatibility.md](compatibility.md#pe-linker-scripts)) |
| Resources | `.rsrc` from GNU windres objects, `.rsrc$01`/`.rsrc$02` from `cvtres`/`llvm-windres` |

## AmigaOS Hunk (`--oformat amigahunk`)

A load file rendered from the finished ELF image, as `--oformat binary` is,
or with `-r` a Hunk object file. Hunk objects and libraries are also inputs,
next to ELF m68k ones and to any output; they are converted to ELF as they
are loaded (`src/hunk/object.rs`).

| Item | Scope |
| --- | --- |
| Load file blocks | `HUNK_HEADER`, `HUNK_CODE`, `HUNK_DATA`, `HUNK_BSS`, `HUNK_RELOC32`, `HUNK_SYMBOL`, `HUNK_END` |
| Hunks | one per input section name, or per output section with a linker script, and one for small data; code, data, then bss, each in order of first appearance |
| Relocations | `HUNK_RELOC32`, hunk-relative, grouped by target hunk; with `--hunk-short-relocs`, 16-bit entries in block 1015 (AmigaOS 2.04 and later) for offsets that fit |
| Sizes | longwords; a block omits trailing all-zero longwords, except one a relocation names |
| Symbols | `HUNK_SYMBOL`: globals first, then locals, each in address order |
| Small data | `__MERGED`, `.sdata`, `.sbss` and all sections base-relative relocations (`HUNK_DREL32`/`16`/`8`, `EXT_DEXT32`/`16`/`8`) refer to: one hunk, data then bss, addressed from 0x7ffe bytes into it; `_LinkerDB` and the SAS/C and DICE startup symbols |
| Memory | chip, fast or any `MEMF_*` mask, from section names (`.data_chip`, `data_c`, `.data.MEMF_CHIP`) or `--hunkattr SECTION=MASK` |
| Object output (`-r`) | one `HUNK_UNIT`: `HUNK_NAME`, contents, `HUNK_RELOC32`/`16`/`8`, `HUNK_RELRELOC32`, `HUNK_ABSRELOC16`, `HUNK_DREL32`/`16`/`8`, `HUNK_EXT`, `HUNK_SYMBOL`; data and bss of one name stay separate hunks |
| Object input | `HUNK_UNIT` files; several units in one file, `HUNK_LIB` with `HUNK_INDEX`, and Hunk members of `ar` archives link like an archive |
| Not supported | resident programs (`_RESLEN`), base-relative relocations in an output that is not Hunk, PowerPC hunks, overlays |

Validated against vlink 0.18a with objects from vasm 2.0f: the whole load
file, including relocated code and data bytes, is compared byte for byte
(`tests/data/hunk/`). In CI, amitools checks what qld writes as well:
`hunktool` validates and relocates every load file, and a program built
with GNU as runs under `vamos` to the exit status it computes
(`tests/data/hunk-run/`). Placement, memory attributes, short relocations,
`-r` and Hunk input came after vasm and vlink were withdrawn: they follow
vlink's and vasm's manuals and are checked with amitools, on object files
the tests write themselves (`tests/hunk/`), and by relinking the vlink
corpus through Hunk objects. Small data follows the vlink, vasm, SAS/C and
DICE manuals, and `vamos` runs a program that uses it.

## Relocatable output

`-r` writes records in the output's class and byte order, with the
architecture's relocation form (`SHT_REL` for i386 and 32-bit Arm,
`SHT_RELA` elsewhere, and for output sections whose inputs all use it).
Sections are in the order of GNU ld's `-r` script for the emulation. Code gaps
between members are padded with NOPs, as GNU ld does. Section groups stay
groups, COMDAT or not; `.eh_frame` loses the FDEs of functions that are
not in the output; `--compress-debug-sections` applies.

## ELF32 output

Emulations: `elf_i386`, `armelf_linux_eabi` (32-bit Arm: `SHT_REL`, a
20 + 12-byte PLT, variant-I TLS with an 8-byte TCB, 64 KiB max page, base
`0x10000`, 4 KiB maximum page as in GNU ld, interpreter
`/lib/ld-linux-armhf.so.3`), `elf32lriscv` (and the `_ilp32`, `_ilp32f`,
`_ilp32d` spellings) and `elf32_x86_64` (x32: ILP32 on x86-64, with 12-byte
`Elf32_Rela` records, 8-byte GOT and `.got.plt` entries, and `R_X86_64_32`
as the pointer relocation). i386 writes REL relocations: `.rel.dyn` and `.rel.plt` with
`DT_REL`, `DT_RELSZ`, `DT_RELENT` and `DT_PLTREL = DT_REL`, with addends
stored in the patched words. The class and byte order are a type parameter
of the whole ELF pipeline (`ElfFormat`), chosen once per link, so the 64-bit
path carries no run-time checks.

## Mach-O output (M8, ld64 flavor)

| Item | Scope |
| --- | --- |
| Architectures | arm64, arm64e, arm64_32, x86_64 |
| Kinds | `MH_EXECUTE`, `MH_DYLIB`, `MH_BUNDLE`, `-r` |
| Dynamic info | `LC_DYLD_CHAINED_FIXUPS` + `LC_DYLD_EXPORTS_TRIE` (default for new deployment targets), legacy `LC_DYLD_INFO_ONLY` |
| Linking | two-level namespace, re-exports, `-undefined dynamic_lookup`, weak imports, `-exported_symbols_list` |
| Dead stripping | `-dead_strip` using `.subsections_via_symbols` atoms |
| Identical code folding | `--icf=safe` and `--icf=all` for functions in `__TEXT,__text` |
| Unwinding | `__unwind_info` synthesized from `__compact_unwind`, `__eh_frame` fallback |
| Signing | ad-hoc `LC_CODE_SIGNATURE` (required for arm64 executables to run) |
| Platform | `LC_BUILD_VERSION` from `-platform_version` |
| ObjC/Swift | correct section handling. `__objc_imageinfo` merging. |

### Implementation notes

- **Dynamic info:** chained fixups (pointer format `DYLD_CHAINED_PTR_64`)
  are used when the deployment target is at least macOS 12, iOS/tvOS 15 or
  watchOS 8, as ld64 does; older targets get `LC_DYLD_INFO_ONLY`, with
  lazily bound stubs (`__la_symbol_ptr`, `__stub_helper`).
  `-fixup_chains` and `-no_fixup_chains` override the choice.
- **arm64_32** has arm64's code and relocations with 4-byte pointers, so it
  shares the arm64 paths; `Config::is64` selects the 32-bit forms of the
  header, `LC_SEGMENT`, `LC_ROUTINES` and `nlist`, and the size of pointer
  slots. Stubs load them with `ldr w16`. Its chained pointer format is
  `DYLD_CHAINED_PTR_32`, whose `next` reaches 124 bytes: a page can have
  several chains, listed after the page starts.
- **arm64 thunks:** a code section larger than 120 MiB gets islands every
  100 MiB. A branch beyond `bl` range (±128 MiB) goes through an
  `adrp`/`add`/`br x16` thunk in the island nearest its caller, one thunk
  per far target per island. Layout repeats until the thunk sets stop
  growing.
- **Identical code folding** runs after dead stripping and unwind analysis.
  It compares instruction bytes, alignment, compact unwind encoding and length,
  and relocation targets. Direct branches can match through other folded
  functions. When an order file names an alias, the earliest position wins.
  The symbol table, exports, chained fixups and legacy rebases all use the
  representative's final address, including after arm64 thunk placement.
- **Literals:** `S_CSTRING_LITERALS` and 4/8/16-byte literal sections are
  deduplicated; the first occurrence in input order is kept.
- **Local GOT slots:** `__got` entries are also created for local symbols
  (`POINTER_TO_GOT` in C++ exception tables for internal-linkage types).
- **`-init`** writes `LC_ROUTINES_64` (`LC_ROUTINES` on arm64_32). **`-flat_namespace`** drops
  `MH_TWOLEVEL` and binds with flat lookup. **`-bundle_loader`** binds the
  host executable's symbols with the main-executable ordinal.
- **`-r`** writes an `MH_OBJECT` with one segment, sections in input order,
  relocations rewritten against output symbols, and labels for symbol-less
  atoms so `.subsections_via_symbols` stays valid. `LC_DATA_IN_CODE` and
  `LC_LINKER_OPTIMIZATION_HINT` are rewritten for the new addresses.
- **Determinism:** `LC_UUID` is an MD5 of the output (version-3 UUID). The
  ad-hoc code signature is computed last, over the finished image.

### Universal (fat) binaries

- **Output:** each `-arch` value produces a complete, independent link. The
  links run in parallel and share the parsed state of inputs that are
  themselves fat. The slices are assembled under a `fat_header` with
  page-aligned offsets (2^14 for arm64 slices, 2^12 for x86_64).
  `FAT_MAGIC_64` is used only when an offset exceeds 4 GiB.
- **Input:** fat objects, archives and dylibs are accepted. qld picks the slice
  that matches the architecture being linked, and reports an error that lists
  the available architectures when none matches. Selected slices borrow
  the file mapping or the caller's bytes, including archive members
  inside a universal file. Without `-arch`, qld uses the first ordinary
  Mach-O file. If only archives or universal files are named, they must
  identify one architecture unambiguously.
