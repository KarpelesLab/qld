# Architecture

This document describes the planned internal design of qld. It will be updated
as implementation decisions are made. When the code and this document
disagree, fix one of them.

## Design principles

1. **Never copy input data.** Inputs are memory-mapped. Section contents,
   symbol names and relocations are read directly from the mapping through
   typed, zero-copy views, and bytes are copied only into the output file.
2. **Parallel by default, deterministic always.** Every stage whose work
   divides by file, section or symbol runs on a work-stealing thread pool
   (rayon). Any result that depends on ordering is decided by input order
   (command-line position, then position in the file), never by which thread
   finished first.
3. **Indices, not pointers.** Files, sections and symbols are identified by
   dense `u32` newtypes (`FileId`, `SectionId`, `SymbolId`). Per-entity data
   lives in vectors indexed by those IDs, in struct-of-arrays form where a hot
   loop touches only one field. This keeps data cache-friendly, lets it be
   shared across threads without reference counting, and avoids lifetime
   tangles.
4. **Do work lazily and only once.** An archive member is parsed only when it
   is extracted. Garbage collection follows relocations from reachable
   sections. The relocation scan plans GOT and PLT entries for live code. DWARF line tables are parsed only to render a
   diagnostic.
5. **Monomorphize the hot paths.** ELF class and endianness (`Elf64Le`,
   `Elf32Be`, …) and the target architecture are type parameters. The inner
   loops that apply relocations never branch on format at run time. (The
   COFF and Mach-O readers use runtime flags instead: their inputs are
   effectively always 64-bit little-endian, and a non-generic file type is
   simpler for the linker to store.)
6. **Share infrastructure, not semantics.** ELF, PE/COFF and Mach-O disagree
   on symbol precedence, COMDAT/weak semantics, namespaces and layout. lld
   showed that forcing one format-neutral symbol model on all of them costs
   more than it saves. qld shares the machinery (arenas, interning, a
   concurrent symbol table, the GC and ICF engines, merging, output writing,
   archives, diagnostics) in modules that know nothing about any format. Each
   format backend owns its own resolution rules and layout.
7. **Malformed input is an error, not a panic.** Input files are untrusted.
   Every offset and size is bounds-checked, and a parse failure becomes a
   diagnostic that names the file and offset.

## Link pipeline

```mermaid
flowchart TD
    A[argv / Config] --> B[Parse options<br/>flavor-specific]
    B --> C[Resolve inputs<br/>search paths, -l, scripts, groups]
    C --> D[Map & identify files<br/>parallel]
    D --> E[Parse objects<br/>parallel, zero-copy]
    E --> F[Symbol resolution<br/>+ archive extraction to fixpoint]
    F --> LTO{IR inputs?}
    LTO -- yes --> P[LTO plugin<br/>compile & re-add objects] --> F
    LTO -- no --> G[Garbage collection<br/>parallel mark]
    G --> H[Relocation scan<br/>GOT/PLT/TLS needs]
    H --> I[Merge sections, then ICF<br/>parallel]
    I --> J[Synthesize sections<br/>GOT, PLT, dynamic, eh_frame_hdr, ...]
    J --> K[Layout<br/>output sections, segments, addresses, thunks, relaxation]
    K --> L[Write output<br/>parallel copy + relocate in place]
    L --> M[Post-write<br/>build-id, code signature, fat header]
```

### 1. Option parsing

A flavor-specific front end turns argv into a `LinkOptions` value. The flavors
are GNU (ld/gold/lld/mold), ld64 and later possibly lld-link. `LinkOptions` is
plain data with no file-system access, so library users can build it directly.
Positional flags (`--whole-archive`, `--as-needed`, `-Bstatic`, groups) become
attributes on each input entry, not global state. See
[compatibility.md](compatibility.md).

### 2. Input resolution

qld expands `-l` names and `-l:file` against `-L` paths and the sysroot, reads
response files, and follows linker scripts used as inputs (for example
glibc's `libc.so`, which is a text `GROUP(...)`). The result is an ordered
list of `InputSpec { path, attrs, position }`. This stage is sequential and
cheap; the expensive work is in the next stages.

### 3. Mapping and identification

All inputs are mapped in parallel (`oscall::mem`; small files may be read into a
buffer instead). Each file's format is identified by its magic: ELF, COFF,
Mach-O, fat, `!<arch>`, `!<thin>`, LLVM bitcode, GCC LTO IR (an ELF with
`.gnu.lto_*` sections), or text (a linker script or `.tbd`). A target mismatch,
such as an i386 object in an x86-64 link, is reported here.

### 4. Object parsing

Each object is parsed in parallel into a per-file structure. It holds the
section headers, a local symbol table that maps each entry to a global
`SymbolId` once names are interned, and relocation slices that stay unparsed
until they are needed. Symbol names are hashed during this parallel pass, so
the resolution phase never hashes a string twice.

During section classification, the ELF linker merges GNU property notes,
records group header indices and attaches each relocation section to its
target. If a target appears later in the file, the linker revisits the
remaining relocation headers in order once all targets exist. This keeps
duplicate checks deterministic and lets a relocation turn a mergeable
section into an ordinary one before the linker splits it.

Mergeable sections (`SHF_MERGE`) are split into pieces here too, with each
piece's hash computed on the same pass. The relocation scan (stage 6) needs
pieces to exist so it can express a reference into a merge section as
(piece, addend within piece); deduplication waits until after GC. ELF partial links copy the records
unchanged, so they validate the section size and trailing terminator without
building the piece index or hashing individual records.

Archives start as a symbol index (the armap, or a scan of members when there
is none). A member is parsed only when resolution extracts it. `--whole-archive`
members are parsed eagerly.

### 5. Symbol resolution

The global symbol table is a sharded concurrent hash map, keyed by interned
name plus version where the format has versions, with the precomputed hash
selecting the shard. Each symbol records its current best definition. Each
format backend supplies a precedence function for "which definition wins"
(ELF: strong > common > weak > shared > lazy, where the larger of two common
symbols wins). COMDAT groups are claimed before their definitions are
inserted, through a per-round hook: the earliest round wins, then the lowest
input position within the round, and claims from earlier rounds are final.
Definitions in discarded group copies are never inserted. After resolution
the ELF backend marks the discarded groups’ sections dead.

Symbol IDs never depend on thread scheduling. Names are interned in batches:
new names are collected in parallel, then numbered in order of first
occurrence (input position, then symbol index), so a parallel run assigns the
same IDs as a single-threaded one.

Archive extraction proceeds in rounds until nothing changes:

0. Load the files that became live in this round (in parallel), then run the
   backend's round hook on them in input order (COMDAT claims).
1. Intern the new files' names and insert their definitions and references,
   in one parallel pass over the new files only. Rounds under a few thousand
   symbols run on the calling thread, where splitting work costs more than
   it saves.
2. Collect the symbols that became referenced in this round (or whose best
   definition only just became lazy) and that some archive's lazy index can
   satisfy. Symbols handled in earlier rounds are not examined again.
3. Extract the chosen members. When several archives can satisfy a symbol,
   the one earliest on the command line wins. Parse the members in parallel
   and go back to step 1.

Because of this, input order does not affect *whether* a symbol resolves (as
in lld and mold). It still decides *which* definition wins, so GNU order
behavior is kept where it matters. See
[compatibility.md](compatibility.md#archive-resolution-order).

When LTO inputs exist, their symbol tables (supplied by the plugin) take part
in resolution. Once resolution settles, the plugin compiles the IR, the
resulting native objects replace the IR inputs, and resolution runs a second
time from a fresh symbol table (exactly twice, not a loop). See
[optimizations.md](optimizations.md#lto).

### 6. Garbage collection

`--gc-sections` runs a parallel graph mark. It starts from the roots: the entry
point, `-u`/`--undefined`, exported and dynamic symbols, `KEEP` sections,
init/fini arrays, `SHF_GNU_RETAIN`, and non-allocated sections. The ELF mark
reads relocations as it visits sections. It sorts and deduplicates
group, link-order and unwind edges and indexes them in blocks by source
section. Block width grows with sparsity to bound the offset table.
Only `--why-live` needs a full graph. Parallel workers claim mark bits
atomically. A single worker walking the inputs uses an ordinary bit set.

Unmarked sections are removed, along with their FDEs in `.eh_frame`. Symbols
that are then no longer referenced are dropped from GOT/PLT and from the
dynamic symbol table. See [optimizations.md](optimizations.md#garbage-collection-tree-shaking).

### 7. Relocation scan

Relocations of all live sections are scanned once, in parallel. The scan does
two things:

- It sets per-symbol flags: needs GOT, needs PLT, needs copy relocation, needs
  TLS GOT/descriptor, address-taken. The flags are atomic bit sets, so threads
  can OR them in without locks.
- It counts the dynamic relocations each output section will need.

The scan and writer use the same relocation decisions. On x86-64, a
`GOTPCREL` reference to a section definition has a short path for ordinary
symbols. It uses the instruction decoder to distinguish address loads
that can become `lea` from references that need a GOT slot. IFUNCs go
through the full relocation decision.

### 8. Merging, then folding

Order matters: merging runs first, because ICF must compare references into
merge sections by the piece they land on, not by input section and offset.

1. **Mergeable sections**: the live pieces split in stage 4 are inserted into
   a sharded deduplicating map and assigned output offsets in first-occurrence
   order.
2. **ICF** hashes section contents together with their relocation targets
   (references into merge sections resolved to merged pieces) and refines
   equivalence classes in parallel. If the sixth hash round still splits
   classes, a queue propagates the remaining splits through incoming
   references until the classes are stable. `safe` mode uses the
   address-significance tables.

### 9. Synthetic sections

The format backend creates its linker-generated content: GOT, PLT, `.dynamic`,
`.dynsym`/`.dynstr`, hash tables, `.rela.dyn`/`.relr.dyn`, version sections,
`.eh_frame_hdr`, `.note.gnu.build-id`, the PE import/export tables and base
relocations, Mach-O stubs, fixups and `__unwind_info`. At this point each one
knows its size, or at least an upper bound.

The ELF dynamic symbol table keeps imports first. For GNU hash output,
the bucket order of the exports also determines the order of the hash
chains. The writer reuses the hash and bucket from the sort. SysV-only
output keeps exports in input order. Version definitions and requirements
share 15 bits of each version index. The planner checks their combined
count and emits the requirements in runs grouped by library.

ELF relocation writers look up global GOT and PLT entries by symbol ID.
These tables and the `--emit-relocs` symbol lists share a reverse index.
Dense lists use direct offsets, sparser lists use a base and presence mask
per 32 IDs. Small lists and those that would cost more than eight extra
bytes per entry use binary search.

### 10. Layout

- **Output section assignment** uses the default rules, or the linker script
  when one is given. For ELF the default layout matches GNU ld's built-in
  script semantics, for example `.text.hot.*` grouping and `.rodata` placement.
  A script (or a command-line address option such as `-Ttext`) switches layout
  to `elf::script_layout`, which follows GNU ld's own algorithms: plan
  (flatten the script, expand `OVERLAY`, apply `INSERT`) → placement (match
  input sections, place orphans) → engine (the size and assignment fixpoint
  with `MEMORY` regions and `DATA_SEGMENT_*`) → segments. Plain links keep the
  simpler `elf::layout` path, and the default script is expressed in the same
  engine. `--enable-non-contiguous-regions` repeats the stages from
  placement to layout, with the sections that did not fit moved on
  (`script_layout::refit`), until all of them do. `--section-order` rewrites
  the default script's statements after placement and has its own segment
  rules (`script_layout::order`).
- **Sorting**: `SORT_BY_*`, init priorities, and `--symbol-ordering-file`.
- **Address assignment**, then segment construction (`PT_LOAD` and friends,
  PE sections, Mach-O segments).
- **Thunks and relaxation** (for architectures with limited branch range, or
  size-changing relaxation such as RISC-V) repeat address assignment until
  the result stops changing. Each iteration is incremental, and the number of
  iterations is capped.
- **Debug sections** can change size after relocation. For ELF,
  `--strip-debug-non-line` rebuilds the root entries of compilation units
  and their abbreviations after their line, address and range references
  have been resolved. Output compression follows this step. Both automatic
  and script layouts account for the new sizes before the writer copies
  these sections into the file.

### 11. Output writing

The final file size is known before any byte is written. The writer then:

1. Creates the output as a temporary file next to the final path and sets
   its length. On Unix and Windows, regular files use positional writes
   by default. `--mmap-output-file` requests a writable mapping and
   `--no-mmap-output-file` selects positional writes. The last flag wins.
   The binary uses `QLD_OUTPUT_BACKING=write|mmap|memory` as a fallback.
   Library callers can set `LinkOptions::output_backing` directly.
   On btrfs, mapped writes slow down as threads are added (page-fault
   contention), while positional writes do not: clang-23's 137 MB link takes
   0.29 s written versus 0.34–0.38 s mapped, with identical bytes; on tmpfs
   the two tie. Reserving space with `fallocate` was measured and does not
   help. Pipes and devices (including anything under `/dev` and `/proc`) are
   written into directly, never replaced.
   On commit, the old output is unlinked and the temporary file renamed into
   place. This avoids `ETXTBSY` when the old output is running, leaves the old
   output intact if the link fails, and avoids the data flush that btrfs and
   ext4 trigger when a rename replaces an existing file (measured: 45 ms
   versus 270–550 ms for a 1 GiB output). `--atomic-output` chooses a
   single rename over the previous output. Both strategies require a
   temporary file. Failure to create it leaves the previous output intact.
   The ELF driver commits its main image only after the requested side
   files, diagnostic checks and LTO cleanup have succeeded.
2. Groups the output chunks into regions of about 1 MiB. For ELF partial
   links, each section's contents and relocation chunks are already in file
   order. The writer interleaves data commands and fills with the input
   members by following the script's location counter in a single pass.
   Each region gets a zeroed buffer, and its chunks receive disjoint
   `&mut [u8]` slices of it
   (with the mapped backing, slices of the mapping itself).
3. Writes the chunks in parallel. Each chunk copies its input sections and
   applies relocations in place, reading relocation entries straight from the
   input mapping; a finished region goes out in one positional write.
4. Runs the post-write steps: a build-id hash computed over fixed-size blocks
   in parallel and then combined — hashed from the region buffers as they are
   written, so nothing is read back in the common case, with the same value
   as the mapped backing — the Mach-O code signature, and the fat header.

Removing a large old output file can run on a background thread so that it
doesn't hold up the link.

### Mach-O pipeline

`macho::link` follows the same stages with Mach-O semantics. With bitcode
inputs, `macho::lto` runs first: resolution with stand-in objects decides
what LTO preserves, libLTO (`plugin::liblto`) generates native objects, and
the link proceeds with them. Each `-arch`
value is an independent link; several run in parallel and `fat.rs` joins
them into a universal binary. Per architecture:

1. `inputs`: search paths, objects, archives, dylibs, `.tbd` stubs and
   frameworks, selecting universal slices;
2. symbol resolution with Mach-O precedence rules;
3. relocations loaded in parallel, undefined symbols reported, `-undefined`
   applied;
4. weak definition coalescing and `-dead_strip` over
   `.subsections_via_symbols` atoms;
5. `scan`: stubs, `__got`, `__thread_ptrs`, imports and dylib ordinals;
6. layout in lld's section order (`-order_file`, arm64 thunk islands), with
   `__unwind_info` sized before addresses are assigned and built after;
7. section contents and relocations, collecting pointer fixups;
8. `__LINKEDIT` (chained fixups or rebase/bind opcodes, export trie, symbol
   tables, STABS debug map), then the header, `LC_UUID` and the ad-hoc code
   signature.

### ELF class and byte order

The ELF pipeline is generic over `F: ElfFormat` (class and byte order).
`elf::link` picks the format once from the target (`elf::target` infers it
from the first input that names one: ELF headers, GCC LTO objects, or an LLVM
bitcode triple). All four class and byte-order combinations are
instantiated: ELF64 little- and big-endian and ELF32 little-endian have
architectures, while `Elf32Be` decodes input but no architecture selects it
for output yet. So ELF64 and ELF32
little-endian are two monomorphized copies of the pipeline. Run-time
dispatch on the format in readers cost 5.8% on the clang link, and
target-only checks inside the hottest relocation code cost up to 8%, so
both are kept out of the per-relocation paths.

i386, RV32, x32 and 32-bit Arm are the architectures on the ELF32 path so
far; Arm and i386 are the `SHT_REL` ones, with the addend stored in the
field being patched. Arm, like RISC-V, has its own section writer, and its
thunk keys carry the caller's instruction state and the form of the thunk,
which the merged build attributes decide (`elf::arch::arm::isa`). The stubs
of the Cortex-A8 workaround (`cortex_a8`) are thunks too, and ARMv8-M secure
gateway veneers (`cmse`) are one more input object, after which symbols are
resolved again. Big-endian Arm is the
same backend as `Arch::ArmBe`, on the ELF32 big-endian path: fields are
read and patched in the objects' byte order (`arch::arm::Order`), and
`--be8` byte-swaps the code of each input section once it is relocated,
by its mapping symbols (`elf::arch::arm::be8`). An
architecture's GOT entry size is `Arch::got_entry_size`, not the class word:
x32 is ELF32 with 8-byte GOT entries. The RISC-V
backend serves both widths: the word size is a parameter of the few
functions whose output depends on it, not a second copy of the backend.

## Module layout

qld is a **single crate**. It builds as one library plus one binary, and the
modules follow the pipeline above.

```
qld/
├── Cargo.toml              # rust-version = "1.95", edition = "2024"
├── src/
│   ├── lib.rs              # public API, module tree, `link()`
│   ├── main.rs             # the `qld` binary: a thin wrapper over the library
│   ├── bin_alloc.rs        # the binary's global allocator (not the library's)
│   ├── error.rs            # fatal errors
│   ├── diag.rs             # diagnostics and sinks
│   ├── ids.rs              # FileId / SectionId / SymbolId
│   ├── target.rs           # format + architecture + ABI
│   ├── args/               # LinkOptions and the GNU / ld64 argv front ends
│   ├── input/              # mmap, format identification, ar archives
│   ├── symbols/            # interning and the concurrent symbol table
│   ├── passes/             # GC, ICF, merge sections (format-neutral)
│   ├── script/             # GNU linker script lexer, parser, evaluator
│   ├── output/             # output file writer, build-id, post-write steps
│   ├── elf/                # ELF backend (read, layout, synth, arch/)
│   ├── coff/               # PE/COFF backend (shares elf/script_layout's script loader)
│   ├── hunk/              # AmigaOS Hunk: load files and objects rendered from
│   │                      # ELF output, Hunk inputs converted to ELF
│   ├── macho/              # Mach-O backend, .tbd, fat binaries, code signing
│   ├── arch/               # instruction-level helpers shared across formats
│   ├── debug/              # DWARF: compression, indexes, line lookup
│   └── plugin/             # LTO plugin host (feature `plugin`)
├── tests/                  # integration tests and fixtures
├── fuzz/                   # cargo-fuzz targets
├── benches/                # benchmark drivers (see testing.md)
└── docs/
```

Boundaries are enforced by review rather than by the compiler: the shared
modules (`input`, `symbols`, `passes`, `output`) must not reference a format
backend. Only the root re-exports in `lib.rs` are a public, semver-stable API;
everything else is `pub` for convenience and may change.

Who works where, and which files each task owns, is in
[workstreams.md](workstreams.md).

## Memory model

- **Input mappings** live in an `Arc`-owned file table for the whole link.
  Parsed structures borrow from them with the link's lifetime `'a`.
- **Arenas**: per-thread bump allocation for intermediate data with the link's
  lifetime (merged-string pieces, thunk records). Nothing is freed individually.
- **Large flat vectors** indexed by ID hold per-section and per-symbol state.
  Where threads write concurrently, that state uses atomic fields.
- **Interned strings** are `&'a [u8]` slices into the input mapping, not
  owned `String`s. Symbol names are raw bytes and are never assumed to be UTF-8.
- **Teardown**: the CLI exits without dropping the link state, as mold and
  lld do. The library API frees everything in the normal way.

Layout reserves thunk pools at fixed content offsets of each output
section (every `thunk_pool_spacing` bytes, on both sides of an input
section longer than that, and at the end), so a pool's place does not move
as the pools grow, and it can grow `.symtab` and `.strtab` for symbols a
backend generates (32-bit Arm's mapping symbols; AArch64's `$x` for thunks
and Cortex-A53 erratum patches, and the patches' names). AArch64, Arm,
PowerPC64 and LoongArch64 share the pools (`src/elf/arch/thunk.rs`). On
LoongArch the thunk fixpoint runs inside each pass of the
shrinking-relaxation fixpoint (`src/elf/arch/shrink.rs`), so thunks are
planned from the addresses that pass's deletions give. A branch to a
linker-defined symbol is planned from the value that symbol has in the
round being planned for: a script assignment's from the round's
`script_symbols`, a `--defsym` evaluated against the round's addresses
(`defined::early_defsym_value`), since symbol values are only final
after layout.

### Stages that run side by side

Measured overlaps (W42): the GOT/PLT entry plan, the scan for non-empty
outputs and `ehframe::finalize` are one join; `symtab::plan` runs beside
`dynsym::plan_chosen`, while `dynsym::choose` stays sequential because it
writes the symbol flags the symbol-table plan reads; `place::place` runs
beside `dso::plan_needed`; the hash tables are built beside the `.dynstr`
batch insertion; and `ehframe::split` joins the relocation scan unless
`--gc-sections` needs the records first.

The input walk may re-enter the search: when a `-l` candidate turns out to
be for another architecture, class or byte order (an archive by its
first member, a linker script by its `OUTPUT_FORMAT`), it is skipped with
a warning and the next candidate in search order is loaded.

## In-memory inputs and outputs

The file table (`src/input/table.rs`) asks `LinkOptions::input_provider` for
a path before reading the disk, and `InputKind::Bytes` inputs skip mapping
entirely. An in-memory input is otherwise a file of that name: the ELF
driver's script pass (`src/elf/script_layout/load.rs`) reads one that is a
linker script with layout commands as an implicit script, and wraps one
under `-b binary` (`InputAttrs::format`) in an object. `OutputOptions::for_link` (`src/output/file.rs`) carries the
optional `OutputBuffer` capture and the `CancelToken`: with a capture, the
finished image is handed to the buffer instead of being written to a file.
`LinkOptions::check_cancelled` runs between stages, per file while loading
inputs, and per chunk while writing.

## Process model

The `qld` binary forks by default on Unix (`src/main.rs`): the parent parses
argv, starts the same executable as a child, relays pipes, and exits with
the status the child reports through a socket on its stdin. The child links
with an `OutputCompleteHook` (`LinkOptions::on_output_complete`) that the
ELF driver runs once the output is committed, before it frees its data and
unmaps the inputs. Maps and LTO cleanup precede that commit.
`qld::link` runs the hook on success if the driver did not. The library
never forks.

### The binary's allocator

The `qld` binary has its own global allocator (`src/bin_alloc.rs`, a
module of the binary only: the library allocates with whatever allocator
its caller's process has). It takes memory from the system through `oscall`
in large steps, which is what a linker's burst of allocations from every
thread wants and what glibc's defaults are not made for (each thread's
arena growing 128 KiB at a time, one `mprotect` per step):

- one reservation of address space (64 GiB on 64-bit targets, smaller if
  refused), committed 64 MiB at a time; more reservations when it is
  full, kept in a fixed table so that a pointer's owner is known by its
  address;
- large blocks, above 256 KiB, are whole pages of it; freed, they become
  free ranges merged with their neighbours and reused by best fit, and a
  growing block extends into the free range after it where it can. Free
  ranges keep up to 2 MiB of memory plus 1 MiB per thread (16 MiB at most);
  beyond that, what was freed first goes back to the system;
- medium blocks, above 1 KiB, are cut from 4 MiB segments in steps of 64
  bytes, with free neighbours merged: a linker's per-object vectors have
  every size, and rounding them to size classes cost 5–11 % of peak RSS;
- small blocks come from slabs, 64 KiB of blocks of one size class
  (multiples of 16 bytes); an empty slab goes back to a pool for any class.

Segments and slabs belong to one of 64 shards. A thread finds its shard in
a table by its stack address (no thread-local storage, which may allocate
on some targets). A block is freed into the shard it came from, or, if that
is locked, pushed on its lock-free inbox.

Blocks need no header: class and length come from the `Layout`. When the
system refuses memory, or on a target `oscall` cannot reserve memory on,
the request goes to `std::alloc::System`, and blocks go back to whichever
allocator made them. Output does not depend on the allocator (allocation
addresses never reach it).

It is off by default: `QLD_ALLOC=qld` in the environment turns it on. The
condition for making it the default, a peak RSS at or below glibc's at 1, 8
and 16 threads, is missed by less than 1 % on one thread; the numbers are in
[bench.md](../tests/projects/bench.md).

Linux is told not to back the arena with huge pages: when qld asked for
them, system time on a one-thread link went from 0.3 s to 4.6 s.

## Concurrency toolkit

| Need | Approach |
| --- | --- |
| Data-parallel loops over files/sections | `rayon` parallel iterators |
| Graph traversal (GC, archive rounds) | `rayon::scope` with work-stealing; atomic visited bits |
| Global symbol table | sharded `hashbrown` tables behind per-shard locks, shard chosen by precomputed hash |
| Per-symbol flags | `AtomicU32` bitsets |
| Deduplication (merge sections, ICF) | pieces bucketed by shard in parallel, one task per shard fills its table in input order (lock-free); ties broken by input order |
| Output writing | disjoint mutable slices of ~1 MiB region buffers, written with `pwrite` (or of one writable mapping) |

Library users can run qld inside their own rayon pool
(`ThreadPool::install`). Parallel stages run on whatever pool is current, so a
call made outside `install` uses (and lazily creates) rayon's global pool. The
`link()` entry point will install a pool sized by `--threads` for its
duration, so the CLI and library callers who don't bring a pool get the
configured thread count.

Scaling rules found by measurement (W24, W26; `tests/projects/bench.md`):
- The default pool has one thread per 4 MiB of input, at most 16.
- When the pool is larger than 16 threads, every stage except the
  relocation scan and section merging runs in a nested 16-thread pool:
  beyond that, idle stealing and system time cost more than they gain.
- `src/elf/arch/shrink.rs` runs the shrinking-relaxation fixpoint for both
  RISC-V and LoongArch; each supplies only its per-section decisions
  (`src/elf/arch/{riscv,loongarch}/relax.rs`).
- Links with at least 4 Mi merge pieces (large debug links) merge on every
  core; section merging runs alongside the relocation scan.
- Archive members are discovered in parallel before the input walk, and a
  path named several times is mapped and indexed once.
- A one-thread link interns symbols in order, without the batch machinery.

## Error handling and diagnostics

- The library returns `Result<_, qld::Error>`. Errors and warnings go to a
  `DiagnosticSink` trait object. The CLI renders them in GNU style
  (`qld: error: …`), and library users can collect them as structured values.
- Errors from parallel stages are collected rather than stopping at the first
  one. They are sorted by input position before reporting, so the output is
  deterministic.
- Location info is `file(member):(section+offset)`, and source file:line is
  added when DWARF is available (`debug::dwarf::LineLookup`). It is computed
  lazily, only when a diagnostic is actually emitted.
- Undefined-symbol errors get hints from `hints::Hinter` (missing `-l`,
  version mismatches, near-miss names), built only after the link has
  already failed. Names are shown demangled through `demangle`.
