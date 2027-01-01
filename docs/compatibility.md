# Command-line compatibility

qld takes the command lines that compiler drivers already pass to existing
linkers. This document defines how argv is interpreted, and lists every place
where qld *intentionally* behaves differently from the linker it replaces.

## Flavors

A flavor is a command-line dialect together with its default target family.

| Flavor | Emulates | Selected by |
| --- | --- | --- |
| `gnu` | GNU ld (BFD), gold, lld (ELF), mold | `argv[0]` = `qld`, `ld`, `ld.qld`, `ld.*`; default |
| `gnu` + PE emulation | GNU ld for MinGW (`i386pep`, `i386pe`, `arm64pe`), and lld's `arm64ecpe` and `arm64xpe` | `gnu` flavor with `-m i386pep`/`i386pe`/`arm64pe`/`arm64ecpe`/`arm64xpe`, or a COFF first input |
| `darwin` | Apple ld64 / ld-prime | `argv[0]` = `ld64`, `ld64.qld`; `-flavor darwin` |
| `msvc` *(future)* | `link.exe` / `lld-link` | `argv[0]` = `lld-link`, `link.exe`; `-flavor link` |

The priority order is: an explicit `-flavor <name>` as the first argument,
then the basename of `argv[0]`, then `gnu`.

## Target selection (GNU flavor)

1. `-m <emulation>`, if given (`elf_x86_64`, `elf_i386`, `elf32_x86_64`,
   `aarch64linux`, `aarch64elf`, `elf64lriscv`, `elf32lriscv`,
   `armelf_linux_eabi`, `armelfb_linux_eabi`, `elf64lppc`, `elf64ppc`, `elf64loongarch`, `elf64_s390`,
   `m68kelf`,
   `i386pep`, `i386pe`, `arm64pe`, `arm64ecpe`, `arm64xpe`, …)
2. The first input that names a target, including library searches, regular
   and thin archive members, nested `INPUT` and `GROUP` lists, and LLVM
   bitcode. The probe uses the link's input provider. Raw binary inputs
   never select the target.
3. An ELF `--oformat`, `OUTPUT_FORMAT` or `OUTPUT_ARCH` from a linker script
4. The host target

When an ELF output format names a different architecture, class or byte
order from the selected target, qld reports the mismatch. Big-endian
AArch64 and RISC-V output are unsupported. IAMCU uses the i386 relocation
backend and writes the distinct `EM_IAMCU` machine ID.

`--oformat` with a PE BFD name (`pei-i386`/`pe-i386`, `pei-x86-64`/
`pe-x86-64`, `pei-aarch64-little`/`pe-aarch64-little`) and no `-m` selects
the matching PE emulation (`i386pe`, `i386pep`, `arm64pe`). GNU ld would keep
its default emulation and only change the container; with `-m`, the two
must agree.

The first `OUTPUT_FORMAT` of the `-T` scripts does the same when it names a
PE format and neither `-m` nor `--oformat` chose the output. The command
line parser reads the `-T` scripts for this (through the file reader of
`parse_gnu_with`; a script it cannot find, read or parse is left for the
link to report). A script that holds only `OUTPUT_FORMAT` and
`OUTPUT_ARCH` is then dropped from the inputs; any other script is read by
the PE driver (see [PE linker scripts](#pe-linker-scripts)).

An input whose machine type conflicts with the selected target is an error.

## Option syntax (GNU flavor)

These rules follow GNU ld's parser:

- A multi-letter option can take one or two dashes: `-soname` = `--soname`.
  **Exception:** a multi-letter option starting with `o` needs two dashes
  (`--omagic`, `--output`), because `-omagic` means `-o magic`.
- Values can be joined or separate: `-Lpath` / `-L path`, `-lc` / `-l c`,
  `--library-path=path` / `--library-path path`. `-l:libfoo.a` searches for
  the exact file name.
- `-z keyword` and `-zkeyword` are equivalent. Unknown `-z` keywords produce a
  warning (as in GNU ld), not an error.
- `@file` response files are expanded recursively, with GNU quoting rules.
  On Windows hosts, and for the `msvc` flavor, Windows quoting rules apply.
- Paths given to `-L`, `-T` and `-rpath-link` whose *value* starts with `=`
  or `$SYSROOT` are resolved relative to `--sysroot` (`-L=/usr/lib`,
  `-L =/usr/lib`, `-rpath-link =/x`). In `--rpath-link=/x` the `=` is the
  value separator, not a sysroot prefix. With no `--sysroot`, the prefix is
  simply removed. The parser records the prefix; resolution is a pure string
  step before any file is opened.
- GNU-flavor links accept `--remap-inputs=FROM=TO` and
  `--remap-inputs-file=FILE`. A file contains one mapping per line.
  Blank lines and lines starting with `#` are ignored. Exact names win
  over wildcard patterns. The last exact match or first matching pattern
  wins, with inline mappings processed before files. Mappings apply once
  to the whole path. Dependencies use the replacement paths. Script
  matching, binary symbol names and diagnostics keep the logical path.
- `--reproduce=FILE` saves a tar archive of the expanded GNU command
  and inputs for ELF and MinGW replay. Mold's `--repro` derives the
  archive name by appending `.repro.tar` to the last `-o` path. See
  [Reproducing a link](testing.md#reproducing-a-link) for the procedure,
  limitations and what to check before sharing.
- `--chroot=DIR` prefixes absolute input paths before remapping. This
  option changes file lookup only. It provides no isolation. Argument
  expansion, mapping files, plugin loading and output paths are unaffected.
- `--` ends option parsing; everything after it is an input file.
- **Single-dash long names win over short options with joined values**, as in
  lld: `-export-dynamic` is `--export-dynamic`, not `-e xport-dynamic` as GNU
  ld's getopt would read it.
- **Not supported:** GNU's unique-prefix abbreviations (`--whole-arch` for
  `--whole-archive`) and clustered short options (`-sS`). Both are
  error-prone and no compiler driver emits them.
- **A missing response file is an error.** GNU ld keeps `@file` as a literal
  file name when it doesn't exist.

### Positional options

These options change the state that applies to the input files *after* them
on the command line. qld records them as attributes on each input.

`--whole-archive`/`--no-whole-archive`, `--as-needed`/`--no-as-needed`,
`-Bstatic` (aliases `-dn`, `-non_shared`, `-static`) / `-Bdynamic` (aliases
`-dy`, `-call_shared`), `--start-group`/`--end-group` (`-(`/`-)`),
`--push-state`/`--pop-state`, `--copy-dt-needed-entries`, `-b`/`--format`,
`--start-lib`/`--end-lib` (lld). Unbalanced groups, lib markers and
`--pop-state` are errors.

### Importing symbol values

`-R FILE` and `--just-symbols=FILE` read global definitions from an ELF
object or executable without linking its contents. For example,
`qld -R bootloader.elf application.o -o application.elf` can resolve
calls to fixed firmware addresses. Section definitions become absolute
symbols. A relocatable object contributes its section address plus the
symbol offset. Absolute definitions keep their values. Imported common
symbols retain their size and alignment during resolution, so a strong
definition or a larger common can override them. They stay common under
`-r`. A winning imported common has absolute value zero in a final link.

qld uses the regular symbol table, skips local and undefined symbols and
keeps the source binding, visibility, type and size. Like GNU ld, qld
accepts repeated absolute definitions with the same value. If a definition
came from a section imported with `-R`, the first strong definition wins
even when the values differ. Use `--disable-multiple-abs-defs` to report
such duplicates, including two imports of the same section definition.
Conflicting values that were already absolute in the original input
remain errors. `--allow-multiple-definition` permits all these conflicts.

The default executable layout assigns its own `_end`, `_edata` and `__bss_start`. Shared objects and PIEs
are rejected. As in GNU ld, a directory or a path that does not exist at
link time adds a runtime search path, in order with explicit `-rpath`
options. Use `-rpath` to request that meaning unconditionally.

### Output kind

- The last of `-shared` and `-pie`/`-no-pie` wins, as in GNU ld. `-r`
  combined with either is an error.
- `-Ur` requests the last partial link with constructor tables. On ELF
  the result is the same as `-r`. The constructor entries and their
  relocations stay in the object for the final link. On MinGW see
  the constructor table behavior below. The last of `-r`, `-i`,
  `--relocatable` and `-Ur` wins.
- Whether the output is static is decided by the `-Bstatic`/`-Bdynamic` state
  at the **end** of the command line, as in mold. rustc's
  `-Bstatic … -Bdynamic` sequence therefore still produces a dynamic PIE, and
  gcc's `-static -pie --no-dynamic-linker` produces a static PIE.
- When combining strip flags, qld uses the strongest mode regardless of
  argument order. From weakest to strongest these are `--strip-debug-gdb`,
  `--strip-debug-non-line`, `-S` and `-s`. GNU ld uses the last of
  `-S` and `-s` given.

### Option handling policy

The option table lists every option from GNU ld, gold, lld and mold, and gives
each one a status:

| Status | Behavior |
| --- | --- |
| **implemented** | Works as documented upstream |
| **accepted-ignored** | Parsed and ignored with no diagnostic. Only for options that have no observable effect for qld (e.g. `--no-keep-memory`, `--reduce-memory-overheads`, `--hash-size`) |
| **unsupported** | An error that names the option and the reason (`unsupported option: --incremental (incremental linking is not supported)`). Used when silently ignoring it could produce a wrong binary |

**Options of one target only** follow the same policy: qld is one linker for
every target, and the target may be known only once the inputs are read, so
an option that only some GNU ld emulations have is accepted for all of them,
and has no effect where it means nothing (`--no-wchar-size-warning`,
`--no-enum-size-warning` and `--fix-cortex-a8` on x86, `--plt-align` outside
PowerPC). GNU ld rejects it as unrecognized there. A configure script that
asks whether the linker knows such an option for this target gets a yes.
The exceptions say so in the section of their architecture.

The table lives in `src/args/table.rs` (about 600 options and 100 `-z`
keywords), and `qld --help` is generated from it.

An option that appears in no table is an error worded as GNU ld words it,
usage hint included:

```
qld: error: unrecognized option '--foo'
qld: use the --help option for usage information
```

#### Accepted, but without the effect

These options are parsed, and do not do what their documentation says. Those
above `--warn-*` are in `qld --help` too.

| Option | What qld does instead |
| --- | --- |
| `--warn-constructors`, `--warn-multiple-gp`, `--warn-alternate-em` | Nothing: they are about targets and formats qld does not have |
| `--warn-once` | Nothing: an undefined symbol is always reported once, with its references |
| `--error-handling-script`, `--qmagic`, `-z noreloc-overflow` | Nothing |
| `--toc-optimize`, `--tls-get-addr-optimize`, `--power10-stubs`, `--pcrel-optimize` and their `no-` forms | qld chooses by itself |
| `--lto-*`, `--thinlto-*`, `--opt-remarks-*`, `-mllvm`, `--save-temps`, `--load-pass-plugin` | The LTO plugin takes its options from `-plugin-opt` |

`--warn-ifunc-textrel` adds one diagnostic for a dynamic ELF image with
text relocations and a locally resolved or exported IFUNC. Some loaders
temporarily disable execution on pages they must modify. Importing an
IFUNC alone does not trigger the warning. The last of this switch and
`--no-warn-ifunc-textrel` wins. The separate `DT_TEXTREL` diagnostic
and `-z text` still apply.

Options for one PowerPC or RISC-V linker that are still errors:

- PowerPC64: `--emit-stub-syms`, `--tls-get-addr-regsave` and
  `--no-inline-optimize`. Stubs have no symbols, there is no
  `__tls_get_addr` stub and TOC sections stay in input order.
- 32-bit PowerPC, which qld does not link for: `--bss-plt`, `--sdata-got`,
  `--ppc476-workaround`, `--no-ppc476-workaround`, `--no-pic-fixup` and
  `--vle-reloc-fixup` are unrecognized options.

## Version probing

Build systems detect the linker by its version output, so qld prints:

```
$ qld -v
qld 0.2.0 (compatible with GNU linkers)
```

- libtool and autoconf treat a linker as GNU ld when `$LD -v` contains `GNU`,
  and qld's string contains it.
- `--version` prints the same line.
- Meson and CMake identify a linker from `-Wl,--version` output. Upstream
  detection will need to recognize qld; until then it is detected as a
  generic GNU-compatible linker.
- Configure scripts with the linker check from GCC's own libraries (libffi
  3.4.6 has it) parse a version out of `GNU ld ... 2.x`, and besides that
  know only gold (`GNU gold`) and lld (`LLD `) by name. They read qld's own
  version as "too old" and build the shared library **without symbol
  versions**; `--enable-symvers=gnu` does not override it. Until they know
  qld, configure those packages with an `ld` whose `--version` output
  mentions `LLD `.

## Using qld from compiler drivers

| Driver | Method |
| --- | --- |
| clang | `-fuse-ld=qld` (looks up `ld.qld` in `PATH`), or `--ld-path=/path/to/qld` |
| gcc | `-B<dir>`, where `<dir>/ld` is a symlink to qld. Newer GCC versions may accept `-fuse-ld=` values other than bfd/gold/lld/mold; check your version. |
| rustc | `-C linker=clang -C link-arg=--ld-path=/path/to/qld`. On targets where rustc links with its bundled `rust-lld` by default (x86-64 Linux on recent stable), also pass `-C linker-features=-lld`, otherwise rustc's own `-fuse-ld=lld` wins over a later `-B` or `-fuse-ld` |
| Apple clang | `-fuse-ld=/path/to/ld64.qld` or `--ld-path=` |

## Intentional behavioral differences

Any change to this list needs a matching entry in the changelog.

### Archive resolution order

**GNU ld:** an archive is scanned only at its position on the command line.
A member that defines a symbol referenced only by a *later* object is not
extracted, unless `--start-group` is used.

**qld:** order does not matter, as in lld and mold. A lazy archive member is
extracted whenever any live object references a symbol it defines, wherever
that object appears. `--start-group`/`--end-group` are accepted and have no
further effect.

**What is kept:** when several archives or objects can satisfy a symbol, the
one that appears *first on the command line* wins, which is the same choice
GNU ld makes in all of the links it accepts. `--warn-backrefs`, as in lld,
reports the members that GNU ld would not have extracted, once each, and
`--warn-backrefs-exclude=GLOB` leaves out those whose `lib.a(member.o)`
matches. lld's answer depends on the order in which it extracted members;
qld reports a member when nothing at its place on the command line or before
it refers to it.

**Shared library versus archive member:** as in GNU ld, an archive listed
before a shared library that defines the same symbol has its member
extracted (gcc's `-lgcc --as-needed -lgcc_s` relies on this); a symbol only
referenced weakly still binds to the shared library. The one remaining
difference is the order-independence above: a member of an earlier archive
is also extracted when only a later object refers to it.

One visible effect: `libcoreutils.a -lgmp` puts gnulib's `obstack.o` in the
output, because `libgmp.so` refers to `_obstack_newchunk`; GNU ld has passed
the archive by then, and the reference binds to the C library. Another is
`-lm libmpdec.a`, with which GNU ld leaves `ceil` in Python's `_decimal`
module undefined and without a version; qld records `libm.so.6`.

### `--as-needed` libraries under LTO

When only LTO IR refers to a symbol that two shared libraries define, such as
`modf` with `-lm -lc`, GNU ld does not count the reference for the first,
`--as-needed` library and binds the symbol to the next one; without LTO it
binds to the first and records it in `DT_NEEDED`. qld does the latter in both
cases, so an LTO link of `find` keeps `libm.so.6`.

The same happens between a shared library with versioned symbols and a later
static archive: under LTO GNU ld takes the archive's copy, without LTO the
library's. qld uses the library in both cases. systemd's `coredumpctl`,
`systemd-coredump` and udev unit tests then use `libsystemd-shared` instead
of static copies of the same code.

### Default library search paths

GNU ld has built-in `SEARCH_DIR`s from its default linker script. qld, like
lld, has **none**: compiler drivers always pass `-L` for the system
directories. A bare `qld -lc` without `-L` therefore fails where GNU ld would
succeed. The error message names the missing search path.

### Other differences

- **Unknown `-z` keywords** produce a warning, not an error (same as GNU ld).
- **Output file replacement.** The output is written to a temporary file and
  renamed over the old one, rather than truncated in place. As with gold, lld
  and mold, hard links to the old output are not updated, and a symlink at
  the output path is replaced rather than followed. Paths that are pipes or
  devices (anything under `/dev` or `/proc`, such as `-o /dev/stdout`) are
  written into directly. For regular files, qld normally unlinks the old
  output immediately before renaming the completed file. Use
  `--atomic-output` to replace it in a single rename so concurrent readers
  always see a complete file. This can trigger a synchronous flush on
  btrfs and ext4. `--no-atomic-output` restores the default. The ELF
  driver completes maps, dependency files, traces and debug companions
  before publishing the main output. Each file is committed separately.
- **Linker identification.** qld adds its version to `.comment` by default
  on final ELF links and honors `LINKER_VERSION` in explicit scripts.
  The built-in `-r` script omits the identification by default.
  Use `--enable-linker-version` or `--disable-linker-version` to control
  the insertion in either kind of link. The last flag wins. Comments from
  input files survive either setting. GNU ld's default depends on how
  binutils was configured.
- **Build ID values.** `--build-id=md5` and `--build-id=sha1` produce digests
  of the right length and kind, but not the same values as GNU ld: qld hashes
  1 MiB blocks in parallel and then hashes the block digests.
  `--build-id=fast` is an 8-byte xxHash64 tree hash. Values are stable
  across platforms and thread counts.
- **Compiler drivers.** `clang -fuse-ld=qld` finds `ld.qld` (and
  `ld64.qld` for Darwin targets). gcc accepts only `bfd`, `gold`, `lld`,
  `mold` and (gcc 16) `wild` for `-fuse-ld`, so gcc users pass
  `-B<prefix>/libexec/qld`, a directory whose `ld` is qld; the packages
  install it. On macOS, qld invoked as plain `ld` parses a GNU command line,
  so gcc on macOS cannot use it yet.
- **Threads.** Parallel by default. `--threads=N`, `--no-threads` and
  `--thread-count=N` (gold) are honored. Without them, inputs are mapped
  with at most 16 threads and the rest of the link uses one thread per 4 MiB
  of input (counting compressed debug sections at their inflated size), at
  most 16, because small links run faster on few threads. A
  library caller's own rayon pool is respected. Output never depends on the
  thread count. With more than 16 threads, every stage except the
  relocation scan and section merging runs on a 16-thread pool, which is
  faster on large machines.
- **`--fork` (default on Unix).** As in mold and wild, `qld` links in a
  child process (the same executable, started again with `QLD_FORK_CHILD`
  in its environment) and returns as soon as the output is complete; the
  child then frees memory and unmaps inputs. Output written to pipes is
  relayed so callers see end of file at once. The child's stdin reads as end
  of file. A link whose arguments name a path under `/dev` or `/proc` (such
  as `-Map=/dev/stdout`) stays in process. A signal sent to the parent alone
  lets the child finish; one sent to the process group stops both. If the
  child dies before reporting, the parent exits with its status (128 + the
  signal number when killed). `--no-fork` links in process; the library
  never forks.
- **TLS relaxation in executables.** Initial-exec accesses to thread-local
  symbols that the executable defines and exports are relaxed to local-exec;
  GNU ld keeps `R_X86_64_TPOFF64` dynamic relocations for them.
- **`--help`** lists `supported targets` and `supported emulations` only for
  what qld links today (libtool reads the first line to enable shared
  libraries).
- **Executable stack.** An object without a `.note.GNU-stack` section does not
  make the stack executable (lld's choice); GNU ld treats such objects as
  needing one. Use `-z execstack` to request it. On big-endian PowerPC64,
  where GCC writes no such section, GNU ld writes no `PT_GNU_STACK` at all;
  qld always writes one, not executable there.
- **Hidden symbols in `.symtab`.** Hidden global symbols are written as
  `LOCAL`, as lld does; GNU ld keeps them `GLOBAL` in static executables.
- **No tail merging of `.debug_str` by default.** GNU ld tail-merges mergeable
  strings at every level; qld, like lld, does it only at `-O2`, so debug-heavy
  outputs can be a few percent larger.
- **`--dependency-file`** lists each file once, where GNU ld repeats one that
  is named twice, and escapes spaces, `#` and `$` for make, as lld does.
- **`--why-extract=FILE`** and **`--print-archive-stats=FILE`** write
  tab-separated tables with lld's column names. Use `-` for standard
  output (the library uses `LinkOptions::map_output`). The first table
  names the referring file, extracted input and triggering symbol, including
  lazy `--start-lib` objects. The second counts members and extractions for
  each occurrence of a lazy archive, including empty and unused archives.
  `--whole-archive` inputs are live from the start and appear in neither
  table. qld lists members in input order within each resolution pass.
  With several references, qld reports the first strong reference from an
  earlier round, falling back to a common definition. A linker root such as
  `-u` appears as `<internal>`. LTO and dependent libraries can add passes.
- **`--print-dependencies`** prints a mold-style table to standard output
  (the library's `map_output` sink). Each tab-separated row names the
  referring input section, defining input section, reference type (`u`
  for regular, `w` for weak) and symbol. A shared library or absolute
  definition has only a file name. Common definitions use `.common`.
  qld prints one row per symbol per referring section in relocation order,
  excluding same-file and unresolved references. For shared libraries,
  undefined dynamic symbols supply the references. The report precedes
  section GC and also works with `-r`. Use `-ffunction-sections` when
  compiling for function-level detail. Use `--dependency-file` for make rules.
- **`--print-symbol-counts=FILE`** writes GNU gold's input statistics,
  or sends them to the text output with `-`. A `symbols NAME DEFINED SELECTED`
  line reports global definitions offered by a live input and the number
  selected from that input. Commons count toward the first number only.
  These counts describe the last resolution pass, before section GC and
  stripping. Each `archive NAME MEMBERS LOADED` line precedes its live
  members and includes forced loads. qld reports each archive occurrence
  separately, even for repeated paths. The selected counts reflect qld's
  symbol resolution. An earlier lazy definition can take precedence over
  a later shared-library definition even when the member stays unloaded.
- **`--retain-symbols-file`** has no effect together with `--emit-relocs`,
  whose relocations need their symbols, and in relocatable output.
- **`--package-metadata`** does not check that the text is JSON; GNU ld built
  with jansson drops invalid text with a warning.
- **`--warn-section-align`** reports the alignment padding before each
  nonempty output section whose start address changes. This includes
  scripted partial links. qld reports only the settled layout and omits
  warnings for empty sections that GNU ld can produce during sizing.
- **`--print-gc-sections` and `--print-icf-sections`** write their lines as
  `qld: note: …` diagnostics.
- **`--why-live=PATTERN`** with `--gc-sections` reports each matching
  defined global symbol's section as a root, shows the referring sections
  on a path back to a root, or reports that GC removed it. Repeat the
  option or use shell-style wildcards to inspect more than one symbol.
  The library sends these notes to the diagnostic sink.
- **`-u NAME`** requests archive extraction and keeps an unresolved name
  in the regular symbol table, even with `--gc-sections`. On its own it
  neither keeps an `--as-needed` library nor adds an undefined dynamic
  symbol. A real reference to the same name still counts.
- **`--weak-unresolved-symbols`** follows gold. Ordinary references still
  extract archive members and keep libraries under `--as-needed`. Remaining
  undefined references become weak, including in `-r` output. Final links
  use the target's rules for weak references and retain them in the regular
  symbol table even when bound to zero. `--require-defined` still requires
  a definition.
- **`--undefined-glob=PATTERN`** requests each matching symbol from
  archives. Matching definitions in ordinary objects are GC roots too.
  Repeat the option for more patterns. A pattern that matches nothing
  is harmless unless a partial link needs a root and has none.
- **Debug tombstones.** A relocation in `.debug_loc` whose target was
  discarded gets `1` (lld's value), so the location list is not cut short.
  GNU ld 2.46 writes `0` there, which ends the list early. `.debug_ranges`
  gets `1` in both linkers; `.debug_names` gets `-1` as in lld; everything
  else gets `0`. Override with `-z dead-reloc-in-nonalloc=<glob>=<value>`.
- **Compressed debug output bytes** differ from GNU ld's (different zlib
  implementation and chunked parallel compression); the decompressed contents
  are the same.

### Common symbols, `--unique` and `--execute-only`

- When a strong absolute definition wins over a common declaration,
  qld preserves the winner's type and size. If the winner has no type
  and size zero, GNU ld 2.46 can take both from the common declaration.
  Both linkers use the strong definition's value.
- **`-z common`** and **`-z nocommon`** select `STT_COMMON` or
  `STT_OBJECT` for ordinary common symbols in `-r` output. By default the
  input type is preserved. Thread-local commons retain `STT_TLS`, and
  allocating ordinary commons with `-d` or a final link yields `STT_OBJECT`.
- **Thread-local commons** join `.tbss` after ordinary TLS inputs. Scripts
  can place and retain the block with `*(.tcommon)` and `KEEP(*(.tcommon))`
  independently of `*(COMMON)`. For `-r -d`, qld also allocates these
  symbols in `.tbss` so the next link sees their TLS storage. GNU ld
  2.46 on x86-64 puts them in ordinary `.bss` for this combination.
- **`--fortran-common`** is the default, as in GNU ld: a common symbol
  extracts a later archive member that holds a global data definition of it
  (not a weak one, a function, or another common). lld defaults to
  `--no-fortran-common`, and its `--fortran-common` takes functions too.
- **`--no-define-common`** (and a script's `INHIBIT_COMMON_ALLOCATION`)
  leaves the common symbols of a shared library undefined, and is an error
  without `-shared`, as in GNU ld 2.46. The undefined symbol has type
  `NOTYPE` like every other one qld writes, where GNU ld keeps `OBJECT`.
  The script command works; GNU ld 2.46 aborts on it with `-shared`.
- **`--unique[=SECTION]`** follows GNU ld: alone it gives every orphan input
  section its own output section, and with a pattern the matching sections
  are kept apart whatever the script says, `/DISCARD/` included. `.eh_frame`
  is always merged into one section.
- **`--execute-only`** (lld, AArch64) has lld's errors. Where a `-T` script
  puts code on the same page as something else, the shared segment stays
  readable; lld starts a new segment there.

### Dynamic linking and `-r`

- **`--apply-dynamic-relocs`** writes the addends of `Elf_Rela` dynamic
  relocations into their places, for every architecture, as in lld.
  `--no-apply-dynamic-relocs` leaves the places zero, which is lld's
  default and an AArch64 option of GNU ld. Without either, qld does what
  GNU ld does: the place of a relative relocation holds its address, the
  others hold zero.
- **`--dependent-libraries`** links the libraries that objects name in
  `.deplibs` sections (Clang's `#pragma comment(lib, …)`), looked up and
  placed as lld does it. lld does this by default; qld, like GNU ld, only
  when asked, and otherwise copies the section to the output. The names in
  LLVM bitcode are read from the objects LTO makes of it.
- **`-z unique-symbol`** appends `.0`, `.1`, … to named input locals in
  `.symtab`, including in `-r` output. Each spelling has its own hexadecimal
  counter in input order, even if it occurs only once. File and section symbols,
  globals, and globals made local by the linker keep their names. As with
  GNU ld, a numbered local can have the same name as a global.
  `-z nounique-symbol` restores the default.
- **`--no-gnu-unique`** changes `STB_GNU_UNIQUE` to `STB_GLOBAL` in
  the final ELF symbol table and dynamic symbol table. `--gnu-unique`
  restores the default. As in lld, a partial link keeps the original
  binding so the final link can choose.
- **`-z report-relative-reloc`** sends a note to the diagnostic sink
  for each dynamic relative relocation, including packed RELR entries.
  Notes give the final offset, relocation type, symbol and source section.
  RELA targets include the addend. qld identifies linker-created GOT
  slots as `.got` whether or not the output uses packing.
- **`--use-android-relr-tags`** with `--pack-dyn-relocs=relr` or
  `-z pack-relative-relocs` writes `SHT_ANDROID_RELR` and the
  `DT_ANDROID_RELR`, `DT_ANDROID_RELRSZ` and `DT_ANDROID_RELRENT` tags.
  The encoded words are identical to standard RELR. Use this only with
  a loader that recognizes the pre-standard Android tags.
  `--no-use-android-relr-tags` restores the standard ELF identifiers.
  Packing remains opt-in. The separate Android APS2 formats
  (`--pack-dyn-relocs=android` or `android+relr`) are unsupported.
- **`--audit=LIB` and `--depaudit=LIB`** build colon-separated
  `DT_AUDIT` and `DT_DEPAUDIT` strings. `-P LIB` is another spelling of
  `--depaudit`. As in GNU ld, a named shared object's `DT_AUDIT` also
  contributes to the link's `DT_DEPAUDIT` even if `--as-needed` omits
  that object's `DT_NEEDED`. An input's `DT_DEPAUDIT` stays local to it.
  `-z globalaudit` sets `DF_1_GLOBAUDIT`. These options affect dynamic
  metadata only. The runtime loader handles the libraries.
- **`--copy-dt-needed-entries`** makes the dependencies of the libraries
  after it, and their dependencies in turn, inputs that come after every
  other one, found as GNU ld finds them (`-rpath-link`, `-rpath`, the
  libraries' run paths, …). A dependency gets a `DT_NEEDED` entry when a
  regular object uses what only it defines.
- **Protected symbols** are always bound within the library that defines
  them, which is what `-z noextern-protected-data` asks for and what GNU ld
  does by default on x86. An executable therefore cannot have a copy of
  protected data: an error on x86, as in GNU ld and lld, and a warning
  elsewhere, as in GNU ld (lld: an error). On x86, a non-PIC address of a
  protected function is an error too, except, as in GNU ld, a PC-relative
  one in a position-dependent executable; the function then has two
  addresses. lld's `--ignore-data-address-equality` and
  `--ignore-function-address-equality` allow both.
- **`-z mark-plt`** on x86-64 writes `DT_X86_64_PLT`, `DT_X86_64_PLTSZ` and
  `DT_X86_64_PLTENT`, and the address of each PLT entry's jump into its
  `JUMP_SLOT` relocation, as GNU ld does: glibc's
  `glibc.cpu.plt_rewrite` tunable reads them.
- **Executable stacks and writable code** are reported only when an option
  asks: `--warn-execstack`, `--warn-execstack-objects`, `--error-execstack`,
  `--warn-rwx-segments` or `--error-rwx-segments`. GNU ld warns about both
  by default, unless it was configured otherwise; lld and mold do not.
- **`-z …-report=` keywords** of all linkers are accepted for every target,
  and report nothing where the property does not exist (lld: an error).
- **`-O0`** copies mergeable sections as they are, except into relocatable
  output, as lld and GNU ld 2.47 do. GNU ld 2.46 and older merge them.
- **`--sort-common`** sorts by alignment as GNU ld does, which tells
  alignments of 16 and more apart no better; symbols of one alignment stay in
  input order, where GNU ld has its hash table's.
- **`--stats`** prints the time that has passed after each stage of an ELF
  link to standard error, and at the end GNU ld's `total time in link` line,
  with elapsed instead of CPU time. `QLD_TIMING=1` in the environment does the
  same. **`--time-trace`** writes the stages in lld's JSON format, with qld's
  own stage names and without events for single files.
- **The link map** has lld's format. `--print-map-locals` adds the local
  symbols, except those of merged sections, and `--print-map-discarded` a
  list of the sections left out, which GNU ld prints by default.
  Relocatable ELF maps add each section's script address to its offsets.
  The built-in script uses zero for these addresses. A requested
  `--cref` table follows the map in both final and relocatable links.
- **RISC-V `R_RISCV_SUB_ULEB128`** has its addend ignored, as in GNU ld since
  2.42: GNU as 2.41 wrote a wrong one. lld subtracts it. `--check-uleb128`
  warns about such objects.
- **PowerPC64 `--no-tls-optimize`** keeps the calls of `__tls_get_addr` and
  the loads of offsets in executables. `--save-restore-funcs` with `-r` puts
  the register save and restore routines into `.text` as hidden weak
  functions, where GNU ld makes them local ones in `.sfpr`.
- **COMDAT selection** takes the earliest resolution round, then the lowest
  input position. GNU ld keeps the first copy it loads; the two differ only
  when an archive member extracted for a later file's reference carries the
  group (GNU keeps the member's copy, qld the later object's). The copies are
  interchangeable by definition.
- **Static executables get `PT_GNU_RELRO`**, as with dynamic ones.
- **GNU quirks kept on purpose:** a `.plt` header is emitted even when only
  `.plt.got` entries exist, and calls to undefined weak symbols in static PIEs
  go through `.plt.got`; copy-relocated aliases share one copy (lld style).
- Imports appear in `.symtab` as `name@VERSION`.
- Of a copy-relocated variable, every alias the library defines is exported.
  GNU ld leaves out some weak ones: a program that uses only `environ` has
  `__environ` but not `_environ` in its `.dynsym`.
- **COMMON symbols.** Size and alignment use independent maxima across
  live declarations. In final links, `--gc-sections` discards unused
  commons individually as lld does. GNU ld can keep every common in a
  file when one is referenced. `KEEP(*(COMMON))` retains the common block.
- **`-r`:** `SHF_MERGE` sections are concatenated, not deduplicated; with `--gc-sections`, unreferenced
  common symbols are kept; `--defsym x=sym+off` makes `x` relative to
  `sym`'s section (GNU makes it absolute).
- **`-r` and `.eh_frame`:** as in GNU ld, the input sections are kept
  record for record (CIEs are not merged), minus the FDEs of functions
  that are not in the output (discarded COMDAT copies, garbage-collected
  sections) and the CIEs left without an FDE; the section's bytes are GNU
  ld's. GNU ld leaves an `R_*_NONE` behind for each relocation of a
  removed record; qld removes the relocation. lld keeps those FDEs. A
  section is copied whole when it cannot be split into records, when a
  removed record's size is not a multiple of the section alignment, and in
  a `-T` script output that has data commands or symbols inside it. An
  addend that points into an edited `.eh_frame` section from elsewhere is
  not adjusted (symbols are).
- **`-r` and `.data.rel`:** a section such as `.data.rel`, which GCC gives
  position-independent data, stays apart from `.data`, so that a link of
  the combined object places data in another order than a link of the
  original objects, a few bytes away. GNU ld and lld do the same. The
  `.rodata.cst8` and `.rodata` of one object change places too, as with
  GNU ld.
- **`-r` and section groups:** groups that are not COMDAT are kept, one
  per input, as in GNU ld and lld, and `--gc-sections` keeps or drops a
  group as a whole (in final links too). By default each retained group
  member stays separate, even when two members have the same name and
  type, and can only match `/DISCARD/`.
  `--force-group-allocation` or `FORCE_GROUP_ALLOCATION` in a script places
  the surviving members like ordinary sections, including wildcard matches,
  and drops `SHT_GROUP` and `SHF_GROUP`. COMDAT selection still applies.
- **`-r` and `SHF_LINK_ORDER`** follow GNU ld's target placement order.
  A metadata section that precedes its target cannot join an earlier
  orphan until the target has an output section. `--unique` applies to
  the metadata and to its target. When a script combines metadata, qld
  sorts it by the target's script address and offset.
- **`-r` and discarded COMDAT copies:** a reference to a section of a
  discarded copy is pointed at the member of the kept copy that defines
  the same symbols and has the same size, as GNU ld does (not from
  `.eh_frame` or `.gcc_except_table`); a section that defines no symbol
  (only `.L` labels) matches none, and the relocation becomes `R_*_NONE`,
  or goes in a section that is not allocated.
- **`-r --compress-debug-sections`** compresses the non-allocated
  `.debug_*` sections as final links do (`zlib`, `zlib-gnu`, `zstd`); the
  headers and the decoded DWARF match GNU ld's.
- **`--emit-relocs`:** relocations to discarded COMDAT copies become
  `R_*_NONE` (GNU redirects debug relocations to the kept copy).
- **`--cref`** leaves out symbols mentioned only by shared libraries; **`-y`**
  prints `qld: note: main.o: reference to puts`.
- **Compressed debug output** uses zlib level 1 below `-O2`, so a section
  that barely compresses can end up stored uncompressed where GNU ld
  compresses it, or the reverse.

- **`-z keep-text-section-prefix`** gives `.text.hot`, `.text.unknown`,
  `.text.unlikely`, `.text.startup`, `.text.exit` and `.text.split`
  sections output sections of their own after `.text`, as in lld and gold.
  GNU ld ignores it with a warning. It has no effect on a `-T` script or on
  relocatable output, where qld follows the script or GNU ld.

### LTO plugins

- qld reports GNU ld version 2.44 to plugins and sends no gold version (GCC's
  plugin changes behaviour when it believes it runs under gold). It
  negotiates plugin API level 1, which GNU ld 2.46 does not offer.
- Plugins are not `dlclose`d, and a plugin library serves one link per
  process.
- The plugin `message` callback formats integer and string arguments;
  floating-point arguments are shown unformatted.
- A fatal plugin message ends the link with an error. Used as a library, qld
  returns the error instead of exiting, and the plugin is not called again.

### LTO links

- Plugins are loaded only when an IR input appears, so a `-plugin` path that
  does not exist is not an error for a link with no IR (compiler drivers pass
  `-plugin` unconditionally).
- Archives of IR members **without** a symbol index are accepted (members are
  claimed to learn their symbols); GNU ld rejects them.
- Libraries a plugin asks for that are not found are skipped, and none are
  added for `-r`.
- IR that only the code generated by LTO needs is an error: it cannot be
  compiled after code generation.
- A fatal plugin message ends the link. The `qld` binary exits inside the
  plugin's callback as GNU ld does; a library caller gets an error instead.

### AArch64

- TLSDESC is bound eagerly through `.rela.dyn`, as lld does; GNU ld uses a
  lazy TLSDESC PLT (`DT_TLSDESC_PLT`/`DT_TLSDESC_GOT`). Both work under glibc.
- A preemptible function that also has a GOT entry goes through `.plt.got`,
  which GNU ld's AArch64 port does not have, so `.plt` has one fewer entry.
- Only the PLT header gets a `bti c` landing pad, as in GNU ld: entries are
  reached by direct branches.
- `-z separate-code` is off by default, matching GNU ld.
- `-z gcs=` follows lld and GNU ld 2.44: `always` marks the output and
  warns about each object, and each shared library, without the mark;
  `never` takes the mark away; `implicit` keeps it when every object has
  it. For another architecture it is an error, as in lld.
- Range-extension thunks and Cortex-A53 erratum patches go in pools every
  64 MiB of an output section's content plus one at its end, and a caller
  (or patched instruction) uses the nearest. Pools go only between input
  sections, as GNU ld's stub groups and lld's thunk sections do. An input
  section of 64 MiB or more gets a pool right before it and one right
  after it, so every branch within 128 MiB of either end of it is linked:
  any input section up to 256 MiB, and the two ends of a longer one. lld
  does the same (a thunk section right before or right after the caller's
  section); GNU ld only has the stubs after it, and fails for a branch at
  the start of a section longer than 128 MiB. A branch in the middle of a
  longer section has no place for a thunk in any of the three: qld
  reports `relocation R_AARCH64_CALL26 out of range: the branch needs a
  range-extension thunk, and the nearest place for one is … bytes away`,
  where lld says `InputSection too large for range extension thunk` and
  GNU ld `relocation truncated to fit`.
- Thunks and erratum patches are marked with `$x`, one each, as in both
  linkers. Thunks have no name of their own (GNU ld's `__NAME_veneer`,
  lld's `__AArch64ADRPThunk_NAME`), because one thunk serves every symbol
  at its target address. An 843419 patch is named as lld names it,
  `__CortexA53843419_ADDR` with the address of the instruction it
  replaces, and an 835769 patch as GNU ld names it,
  `__erratum_835769_veneer_N`, numbered in address order (GNU ld numbers
  them in the order it finds them). The names sit in fixed 40-byte slots
  of `.strtab`, so that table is a few bytes larger than it needs to be.
  The PLT has no `$x` (GNU ld gives it one, lld does not).
- `STO_AARCH64_VARIANT_PCS` is merged as GNU ld merges it: a `.dynsym`
  entry is marked when any input marks the symbol, a reference included,
  and `DT_AARCH64_VARIANT_PCS` is written when a `.plt` entry belongs to
  a marked symbol. lld takes the mark from the definition alone when
  there is one. `.symtab` shows the mark only on symbols the output
  defines.
- Under a linker script, a section's last pool goes after its last input
  section description that placed anything, before the script's own
  assignments that follow it (`_etext = .` covers the thunks), as lld
  places its thunk sections; GNU ld puts its stubs in the same place.

### Linker scripts

qld's script parser follows GNU ld's grammar and tokenization (including its
surprises: `foo=1` at top level is a single name, and `INPUT(a.o, b.o)` names
a file `a.o,`). Deliberate differences:

- **More lenient** where GNU ld rejects: a stray `;` inside `SECTIONS`
  (including after `ASSERT(...)`), an empty `INPUT()`, output section
  attributes in any order, a keyword used as a symbol name where no keyword
  could appear, and in version scripts `local:` before `global:` and an
  optional `;` before `}`.
- **Short-circuit evaluation**: `&&` and `||` do not evaluate their right
  operand when the result is already known. GNU ld evaluates both, which only
  matters when the right side would be an error.
- **Stricter**: invalid characters are errors (GNU ld warns); division or
  modulo by zero is always an error; `i64::MIN / -1` yields `i64::MIN`
  (GNU ld crashes with `SIGFPE`).
- **Nesting limits**: expressions 128 levels deep, `INCLUDE` 10 (as GNU ld),
  `AS_NEEDED` and version `extern` blocks 32.
- **Not supported**: MRI scripts (`-c`).
- `OVERWRITE_SECTIONS` is an lld extension and follows lld's semantics.

Errors are reported GNU-style as `file:line:column: message`.

Layout from scripts follows GNU ld's algorithms, including orphan placement
and the address fixpoint ("address assignment did not converge after 12
passes" when it cannot settle). Among them: `NEXT_SECTION` is the first
output section after the statement that names it; the first thread-local
section takes the alignment of `PT_TLS`; a section given an address keeps
no more alignment than the address has; the layout is done again when
the program header table does not have the size `SIZEOF_HEADERS`
estimated; and without `PHDRS`, code gets segments of its own only where
`-z separate-code` is GNU ld's default (x86). With
`--enable-non-contiguous-regions`, an input section that does not fit the
memory region of its output section goes, with every later one, to the
next output section it matches, and is discarded when there is none
(`--enable-non-contiguous-regions-warnings` reports both). qld repeats
the layout until every section fits; the result is GNU ld's. Known
differences:

- `_GLOBAL_OFFSET_TABLE_` in a link with no GOT. When an input names it
  without using it (the assembler adds it to every object with a GOT
  relocation, and the linker may relax them all away), the symbol is left
  out of the x86 outputs' symbol tables, as by GNU ld. When code does use
  the GOT base, GNU ld keeps a `.got.plt` of three words for it; qld
  keeps none in a static link, and the symbol and the code take the place
  `.got.plt` would have: its statement's in a script, else `.got`'s, else
  the end of the last writable section with contents.

- **`-Ttext`, `-Tdata`, `-Tbss` and `--section-start`** with a `-T`
  script: GNU ld creates the section where the option stands on the
  command line, so the section is first in the section header table when
  the option precedes the `-T` and in the script's order when it follows.
  qld does not keep the order of the two and always takes the script to
  come first (addresses are the same either way). Under the built-in
  script the sections named come first, as in GNU ld, and an orphan
  section given an address goes after the script's sections.
- **`--verbose`** prints, like GNU ld, the version line, the supported
  emulations and the linker script in use between two lines of `=`, then
  links if there are input files. The built-in script is not GNU ld's
  text: it is qld's own layout (the rule table of `src/elf/rules.rs` and
  the address assignment of `src/elf/layout.rs`) written as a script by
  `src/elf/default_script.rs`, for the `-m` emulation (or the default
  target: the inputs are not looked at) and the options that change the
  layout (`-shared`, `-pie`, `-r`, `-N`, `-n`, `-z separate-code`,
  `-z relro`, `-z now`, `--image-base`). Passed back with `-T` it gives
  the same section addresses, segments and symbol values as the default
  link (tested for x86-64), and GNU ld reads it too. Where it differs
  from GNU ld's script, it is because the built-in layout does:
  - `DATA_SEGMENT_RELRO_END (0, .)` follows `.got`, so `.got.plt` is
    outside the RELRO region unless `-z now` moves it into `.got`. The
    place of the RELRO region is GNU ld's (`lang_size_relro_segment`) in
    the built-in layout as under a script.
  - `_end` follows `.lbss`, `.lrodata` and `.ldata`; `.bss` is not padded
    to a word; `__executable_start` and the array bounds are
    `PROVIDE_HIDDEN` in every output kind; `etext` ends the read-only
    data without `-z separate-code`.
  - There are no `ONLY_IF_RO`/`ONLY_IF_RW` pairs, no `SEARCH_DIR`, and
    `ENTRY(_start)` only for executables.
  - A known gap of the round trip, where the built-in layout and the
    script agree and GNU ld differs: with no writable section at all,
    GNU ld's x86-64 script moves `_edata`, `__bss_start` and `_end` to
    the page boundary (the address of the empty `.ldata` counts when it
    sizes the data segment); qld keeps the page offset of
    `DATA_SEGMENT_ALIGN`.
  - For `-r` the script is GNU ld's section order (the output section
    statements of GNU ld's `.xr` script of the emulation, in its order). PE/COFF and Mach-O
    emulations print no script. The lines GNU ld adds while
    linking (`attempt to open ...`) are not printed, and a command line
    with only `-T` scripts and `--verbose` or `--print-output-format`
    prints and exits without reading `INPUT` commands.
- **`--print-output-format`** prints the `--oformat` name, else the first
  `OUTPUT_FORMAT` of the `-T` scripts (`-EB`/`-EL` choosing among its
  three names), else the emulation's BFD name, then links if there are
  inputs. GNU ld applies `-EB`/`-EL` only if they precede the `-T`; qld
  applies them wherever they are. The link takes the same format: the
  first `OUTPUT_FORMAT` of the `-T` scripts, and never that of a script
  named as an input, which GNU ld reads after it opened the output.
- **`--print-sysroot`** prints the last `--sysroot=DIR` and exits where
  GNU ld does, at the option; nothing is printed without one, as by a GNU
  ld configured without a sysroot.
- **`-r` with `-T`** runs the script for relocatable output, with GNU's rules:
  orphans follow the script's sections and `. = ALIGN(n)` pads as GNU does.
  Section headers retain script addresses. Symbol values and relocation
  offsets remain relative to their sections. Without a script, `-r` uses GNU's
  built-in section order (the `.xr` script of the emulation; `-m armelf`
  and `-m armelfb` take the bare-metal one, with `.persistent`, `.noinit`
  and `.stack`, and `-m aarch64elf` one with `.stack`). The order is that of GNU ld 2.46 for the x86
  family and of 2.47 elsewhere. The two differ in one statement: 2.47
  places `.note.GNU-stack` before the debug sections, where 2.46 has it
  among the orphans. Older versions also put `.interp` first, and
  LoongArch's `.got` after `.data1`.
- **`--defsym`** takes full linker-script expressions (`ADDR`, `SIZEOF`,
  `ALIGN`, `LOADADDR`, `MAX`, `DEFINED`, `CONSTANT`, forward references).
  Arithmetic gives an absolute symbol and a lone symbol keeps its section, as
  in GNU ld.
- **Symbol tables** follow GNU ld: hidden input symbols stay GLOBAL in
  executables and become local in shared objects; linker and script symbols
  that are hidden are local without visibility; each input contributes a
  `FILE` symbol.
- In PIEs, hidden functions called through `PLT32` stay `GLOBAL HIDDEN`.
- Other known differences, with the reason for each:
  - `.dynamic` with `--spare-dynamic-tags=0` still ends with a null tag
    when `DT_RELACOUNT` is written: GNU ld sizes the section before it
    knows that count, and the tag takes the place of the terminator.
  - No empty `.got.plt` is kept.
- **Linker-defined symbols in a shared object are exported**, as in GNU ld
  and lld: `_end`, `_edata`, `__bss_start`, `_etext` and `--defsym` symbols
  with default visibility, and `__start_SEC` / `__stop_SEC` protected
  (`-z start-stop-visibility=` overrides). The per-module ones
  (`__ehdr_start`, `__executable_start`, `_DYNAMIC`,
  `_GLOBAL_OFFSET_TABLE_`, `_TLS_MODULE_BASE_`) stay hidden.
  `__executable_start` follows lld, since GNU ld's shared-object script
  does not define it at all.
- **`GLIBC_ABI_GNU_TLS` and `GLIBC_ABI_GNU2_TLS`** version dependencies are
  added when the output keeps GNU TLS or TLS descriptors and a needed
  library defines the version, as GNU ld 2.46 does; `--no-gnu-tls-tag` and
  `--no-gnu2-tls-tag` turn them off. lld has neither option.
- **`--dynamic-list` and `--export-dynamic-symbol-list`** treat quoted
  names literally, as GNU ld does. This includes `*`, `?` and `[` in a
  name such as `extern "C++" { "ns::Array::operator[](int)"; };`.
  Leave a wildcard unquoted to select multiple symbols. Exact names in
  these files and repeated `--export-dynamic-symbol` arguments are indexed
  separately from wildcard patterns.
- **`--dotsyms`** is the PowerPC64 default on both byte orders. A
  version rule for `foo` also matches `.foo`, and `foo*` also matches
  `.foo*`. This works for local and global rules, dynamic lists and
  `--export-dynamic-symbol`. Names starting with a dot keep their
  literal prefix. `--no-undefined-version` checks only the names written
  in the script. Use **`--no-dotsyms`** before a script or export option
  to disable this expansion. The final setting applies to embedded
  `VERSION` blocks. Other architectures use only the written patterns.
- **`--dynamic-list-cpp-new` and `--dynamic-list-cpp-typeinfo`** match the
  mangled prefixes `_Znw*`, `_Zna*`, `_Zdl*`, `_Zda*`, `_ZTI*` and `_ZTS*`.
  GNU ld matches the demangled names through `extern "C++"`; under Itanium
  mangling the two sets are the same.
- **`-z rodynamic`** makes the synthetic `.dynamic` table read-only and
  omits the executable's loader-written `DT_DEBUG` slot, as in lld.
  The default layout places the table with read-only lookup data.
  Explicit linker scripts still control placement and segment flags.
  Use this with a loader that supports read-only dynamic tables. Debuggers
  that rely on `DT_DEBUG` may lose track of loaded libraries.
- **`-z force-ibt`** marks x86 output for IBT and enables IBT PLT
  entries, as `-z ibt` does. It also warns for each live input object
  missing IBT, as in lld. With `-z cet-report=warning` or
  `-z cet-report=error`, that report supplies the diagnostic instead.
- **`-z lam-u48`** marks x86-64 output for LAM_U48 and LAM_U57.
  **`-z lam-u57`** sets just the latter bit. A forced bit suppresses
  the corresponding missing-property report, as in GNU ld.
- **`-z indirect-extern-access`** sets the x86 indirect external access
  bit in `GNU_PROPERTY_1_NEEDED` and disables copy relocations.
  Regular objects propagate this requirement through partial and final
  links. Shared libraries do not. **`-z noindirect-extern-access`** clears
  the bit, leaving any explicit `-z nocopyreloc` in effect. The last
  indirect access option wins. With copies disabled, full-width pointers
  to imported data can use a dynamic relocation in a read-only section
  unless `-z text` forbids it. Use PIC for direct references that cannot
  be resolved without a copy. qld rejects narrow absolute references
  and PC-relative data loads even when GNU ld would defer their range
  checks to the loader.
- **`-z rewrite-endbr`** is mold's: in x86-64 output, the `endbr64` at the
  start of a function whose address nothing takes becomes a `nop`. A
  function counts as taken when anything but a direct branch refers to it,
  when it is exported from a dynamic output, and when it is an entry point.
  Other architectures ignore it, as in mold.
- **`-z wxneeded`** adds an empty, execute-only `PT_OPENBSD_WXNEEDED`
  header to request writable executable mappings on OpenBSD. It leaves
  stack and load permissions unchanged. As in lld, `-r` emits no marker
  and an explicit `PHDRS` block controls the entire table. In a block,
  use `wx PT_OPENBSD_WXNEEDED FLAGS(1);` to request the header explicitly.
- **`--spare-program-headers=COUNT`** reserves trailing zero-filled
  `PT_NULL` entries for post-link tools, as in mold. They count toward
  `SIZEOF_HEADERS` and the size of `PT_PHDR`, including with an explicit
  `PHDRS` script. The total must fit in 65,534 entries. ELF partial links
  ignore the option. Raw formats and PE do not support spare slots.
- **`--section-order=LIST`** and **`--physical-image-base=ADDRESS`** are
  mold's, for ELF output only (an error for the other formats, and without
  effect on `-r`). The list holds output section names, the groups `TEXT`,
  `DATA`, `RODATA` and `BSS` for the sections it does not name, `EHDR` and
  `PHDR`, and between them `=ADDRESS`, `%ALIGN` and `!SYMBOL`. The option
  implies `-z separate-loadable-segments` and `-z norelro`. As in mold, a
  list without `PHDR` gives an image whose program headers are not loaded,
  which a hosted C library does not start from, and `-z noseparate-code`
  packs sections of different permissions into one page. Physical addresses
  equal virtual ones while the segments start at `ADDRESS` and follow each
  other closely, and are packed from there on; `__phys_start_SEC` and
  `__phys_stop_SEC` are defined for sections named like C identifiers.
  Differences from mold:
  - `.tbss` goes with `.tdata`, in the `DATA` group: `PT_TLS` has to cover
    both, wherever `BSS` is.
  - Within a group, sections keep the order of qld's usual layout.
  - `-z relro` is a separate request in mold; with `--section-order` qld
    writes no `PT_GNU_RELRO` even when it is given.
  - It is an error with a linker script, `--section-ordering-file` and the
    `-T*-segment` options too, not only with `--section-start`.
- **`--optimize-bb-jumps`** is an error: it deletes jumps between the
  sections of `-fbasic-block-sections`, which qld has no other support for.
- **`--version-exports-section=VERSION`** reads NUL-separated symbol
  names and wildcard patterns from `.exports` in selected input objects.
  It appends a version node with those globals and a `local: *;` rule.
  Without any matching names this hides all otherwise unversioned
  definitions. A partial link preserves the sections for the final link,
  which consumes them before garbage collection. With LTO, qld defers
  localization by version scripts until the plugin has produced its
  objects. This can preserve an export that GNU ld 2.46 and GCC LTO
  remove when another script contains `local: *;`.
- When `name` and `name@VERSION` reference the same default definition
  in a needed library, qld emits a single import and shares its PLT and
  GOT entries. If the two names resolve to different libraries, qld keeps
  the two imports distinct. GNU ld 2.46 can collapse them in this case.
- **`--default-imported-symver`** gives imports from a library without
  a symbol version table the library's `DT_NEEDED` name as their version.
  For example, if the library has soname `libapi.so.1`, either `api` or
  `api@libapi.so.1` can bind to it. A library with a `.gnu.version` table
  retains all its own versions, including unversioned globals.
- **`--default-symver`** assigns the soname (or output basename) to
  unmatched exports in a shared library. Explicit versions and local
  rules take precedence. qld combines `--version-script` files in
  argument order followed by linker script `VERSION` blocks. Duplicate
  names and combinations with an anonymous node are errors.
- **`--no-undefined-version`** checks exact global patterns against
  regular, weak and common definitions. A versioned definition can
  supply its base name. Local patterns and globs need no matching
  definition. qld looks up ordinary names directly, then checks
  unresolved entries against versioned or demangled names. Missing
  entries are diagnosed in script order.
- **`extern "C++"` patterns** in version scripts and dynamic lists match
  the demangled name (`ns::f(int)`, as `c++filt` prints it), or the name
  itself when it is not mangled, as in GNU ld. The language name is
  compared without regard to case. `extern "Java"` patterns match the name
  as it is; GNU ld demangles them as Java, which no current compiler emits.

### Diagnostics

- Diagnostics are held back and sorted by input position, so they read the
  same however the link was scheduled. They therefore appear after anything
  qld writes to stdout, such as the link map; GNU ld and lld stream theirs.
- The rendering follows lld: `>>> referenced by` with the source position,
  and the object reference aligned under it. A note attached to a
  diagnostic renders `>>> note: …`, where lld writes a bare `>>>`. The
  source position includes the column when the compiler recorded one
  (`main.c:3:9`); lld leaves it out.
- A relocation that does not fit its field says so in lld's words, without
  the input position up front: `relocation R_X86_64_32 out of range:
  8589934591 is not in [0, 4294967295]; references 'big'`. The value is
  printed signed, where lld prints it unsigned for an unsigned field, and
  the range is what the field's encoder takes: the high half of an address
  pair that rounds has a range shifted by half its low part. A value in range
  but misaligned `is not a multiple of 4`. A few PowerPC64 and Arm cases
  whose value is not known where they are reported leave the detail out.
- A `duplicate symbol` that comes from an archive member says why the
  member is in the link: `>>> note: libx.a(b.o) was extracted for helper,
  referenced by main.o`, followed by a note for that input if it was
  extracted itself. Up to 5 notes per diagnostic; neither GNU ld nor lld
  prints them. After LTO the members the plugin's link extracted are not
  explained.
- No `N errors` summary is printed, matching both linkers.
- `--error-limit` defaults to 20 with lld's message and its
  `--error-limit=0` escape hatch; GNU ld has no such option.
- `--color-diagnostics` uses lld's colours exactly, and `auto` means stderr
  is a terminal.
- `--fatal-warnings` promotes warnings to errors and fails the link, as in
  both linkers; `-w` drops warnings and cancels it.
- An input section whose contents lie outside the file is rejected, as GNU
  ld rejects it (lld accepts). An `sh_addralign` above `UINT32_MAX` is
  rejected, as in lld; on a non-allocated section it is capped at 64 KiB,
  since there it only pads the file.

### Demangled names

Diagnostics, map files and `--print-*` output demangle names unless
`--no-demangle` is given.

- In a sweep of 6,071 files, Itanium C++ output matched GNU `c++filt`
  2.46.1 on all 924,204 names it accepted. qld also demangled 76,918
  additional names. Examples include Mach-O `__Z`/`__R`
  prefixes, clone suffixes on data symbols (`_ZL3foo.llvm.123`),
  `_GLOBAL__sub_I_<file>` (shown as "global constructors keyed to"), and
  Clang's template-parameter declarations in template arguments.
- Rust names hide the legacy `17h<hash>E` suffix by default, as
  `rustfilt` does. Verbose output matched all 52,449 legacy names and
  2,092,662 of the 2,092,740 Rust v0 names GNU accepted in the same sweep.
  In all 78 differences qld preserved the full hexadecimal constant wider
  than 64 bits. GNU dropped the first digit and included the trailing
  underscore from the mangled name.
- Not yet demangled (left as-is): C++20 `requires` clauses and a few other
  recent Itanium extensions that `llvm-cxxfilt` handles.

### PE/COFF output (MinGW flavor)

- `-Map` and `-M` use the same columns as ELF. PE images report virtual
  addresses with the image base included. COFF partial links report
  offsets in each output section. Input contributions precede the symbols
  in that section. `--print-map-locals` adds local symbols, and
  `--print-map-discarded` lists omitted input sections.
- `--cref` lists symbols of live input objects, with the defining file
  first. It follows the map, or goes to standard output on its own.
  Internal references and synthesized import records are omitted.
- `--stats` and `--time-trace` include the PE or COFF resolution and
  writing stages. Auto-import and ARM64EC retries can repeat stages.
- `--dependency-file` writes a make rule for objects, archives, scripts,
  included scripts and module definitions read during the link.
- `--why-extract`, `--print-archive-stats` and `--print-symbol-counts`
  use the same formats as ELF.
- `--print-dependencies` reports cross-object references before GC
  in the ELF report format. It follows weak and alternate names and
  excludes linker-generated inputs.
- Thin COFF archives work with and without a symbol index. qld reads
  member headers up front to recognize import libraries, including
  delay-load helpers. All referenced files must therefore be available,
  even if their sections are ultimately unused. The dependency writer
  lists external member paths, while the map and extraction reports
  use `archive(member)`.
  A COFF short import contributes to the archive size. qld generates its
  import tables separately, so only lazy object extractions count.
- Input sections are ordered inside an output section by archive-member
  position; GNU ld uses extraction order. Addresses stay self-consistent.
- `IMAGE_COMDAT_SELECT_LARGEST` picks the largest copy within one resolution
  round; an earlier round's claim is final.
- The output symbol table carries globals and section symbols, not locals.
- MSVC import-library helper objects (`__IMPORT_DESCRIPTOR_*`,
  `__NULL_IMPORT_DESCRIPTOR`, `*_NULL_THUNK_DATA`) are dropped and the import
  directory is synthesized instead.
- `.pdata` is always sorted by address.
- `.drectve` `-defaultlib:`/`-include:`/`-entry:` are honoured from
  command-line objects but not from archive members extracted later.
- `-entry:NAME` in `.drectve` names the entry point, as for lld; GNU ld
  ignores it. `-e` and a script's `ENTRY` go first, and the last object's
  directive wins. `NAME` is a C name, so i386 looks for `_NAME`.
- The default entry point of a DLL is the MinGW runtime's
  `DllMainCRTStartup` (`_DllMainCRTStartup@12` on i386), as with GNU ld and
  lld's MinGW driver, and not `link.exe`'s `_DllMainCRTStartup`. This is
  intentional: qld has no `link.exe` flavor. Name the other one with `-e`.
- `--out-implib` writes the long `dlltool` form of an import library. Its
  members and helper symbols are named after the library file
  (`_head_libfoo_dll_a`), where GNU ld names them after the DLL; hints and
  the `__nm_` symbols of data exports are GNU's. `--output-def` writes the
  entries without GNU's indentation.
- `-e` takes an address as GNU ld does, and 0 for no entry point. A symbol
  that is not defined is an error, as for lld; GNU ld warns.
- `--wrap` follows GNU ld: references an object cannot resolve itself are
  redirected, and explicit imports (`__imp_sym`) are not. lld redirects
  those too. `--wrap` and `--defsym` are refused for ARM64EC and ARM64X.
- `--pdb` and `--Xlink` are refused, and so is `--just-symbols` for PE.
- `--force-exe-suffix` writes a second file, `NAME.exe`, as GNU ld does.
- `--base-file` has 8 bytes for each address, as the GNU ld of a 64-bit host
  writes, in the order of the addresses. Those in debugging sections, which
  no image is rebased for, are left out.
- `--dependent-load-flag` and `--functionpadmin` are lld's. The first needs a
  `_load_config_used` in the inputs with room for the flags, and warns
  without one; lld fails if there is one without room. The second leaves
  room only in objects that say in their CodeView information that their
  code can be patched, which GCC's never do.
- `--guard-cf` and `--guard-longjmp` are lld's, with its tables. As with lld,
  the load configuration has to come from the C runtime, which MinGW builds
  only with `--enable-cfguard`; without one, qld warns that the option has no
  effect. In an object without tables of its own, functions of an import
  library made by `dlltool` count too, which lld leaves out.
- `-t` names each file and library once, as GNU ld does; `-t -t`, which
  adds the archive members, is the same as `-t`.
- `--compat-implib`, `--base-file`, `--dependent-load-flag`,
  `--functionpadmin`, `--guard-cf` and `--leading-underscore` are refused for
  ARM64EC and ARM64X.
- `--delayload=DLL` is lld's; GNU ld has no such option, and has
  `dlltool --output-delaylib` make a delay import library instead. Both
  work. qld writes the tables with the sections and the symbols
  (`__DELAY_IMPORT_DIRECTORY_start__`, `_end__`) binutils 2.45 and later use,
  so the address tables are in `.didat`, where lld has them in `.data`.
  - The code that loads the DLL has unwind data on ARM64 too; lld writes
    none there.
  - A DLL's name is compared without regard to case. A DLL nothing is
    imported from is a warning, and so is a reference to its data, which
    cannot be delay-loaded.
  - `__delayLoadHelper2` comes from `-ldelayimp`, as for lld.
  - The delay import libraries of `dlltool` before 2.45 have their
    descriptor among the code and their address table in `.idata`. The
    section is writable in an image that uses one, as it is in every image of
    the GNU ld of that time, and the image works; but its header does not
    point at the descriptor, as with GNU ld.
  - `--delayload` is refused for ARM64EC and ARM64X.
- `--icf` folds functions, unwind data and read-only COMDAT data, as lld
  does (GNU ld has no such option). Differences from lld:
  - Functions of a MinGW compiler's `-ffunction-sections` fold too. lld wants
    COMDAT sections, which GCC does not make of them, of one name, where a
    MinGW target has `.text$f` and `.text$g`: in practice it folds only
    objects made for MSVC.
  - `safe` works on objects without an `.llvm_addrsig` table (GCC's): what
    anything but a branch or unwind data refers to is taken to have its
    address compared. lld folds nothing of such an object.
  - Two functions fold only if their unwind data is the same, on i386 too,
    where that is part of one `.eh_frame` section; the entries of a folded
    function no longer describe any code.
  - `--print-icf-sections` works for PE, in the words lld has for ELF.
  - `--icf` is refused for ARM64EC and ARM64X.
- MinGW `-Ur` gathers `.ctors`, `.ctor` and name-sorted `.ctors.*` inputs
  in `.rdata`, then the corresponding destructor sections. Each list has
  a pointer-sized -1 header and zero terminator. Both the two- and
  three-underscore forms of `__CTOR_LIST__` and `__DTOR_LIST__` name the
  headers. Use this for consumers of prebuilt tables only. The default
  MinGW final link defines its own list symbols, overriding the partial
  link's definitions as in GNU ld. Use `-r` for ordinary multi-step links
  so that constructors are collected by the final link.
- `-r` writes what GNU ld's does, and further:
  - There is one section symbol for each output section; those of the inputs
    are kept where their contents are not at its start.
  - Tables of symbol indices (`.sxdata`, `.gfids$y`, `.llvm_addrsig` and the
    like) are translated; GNU ld copies them as they are. `@feat.00` has the
    bits that all objects have.
  - An output with more than 65279 sections is a `/bigobj` file, which GNU ld
    writes only for `--oformat pe-bigobj-x86-64`.
  - `-r --gc-sections` needs a defined section root named by `-e`, `-u`,
    `--undefined-glob` or `--require-defined`. Each can pull a member
    from an archive.
    qld preserves targets of `.drectve` exports and includes for the
    final link, and omits undefined references used only by discarded
    code. A live relocation to an undefined symbol can still be resolved
    in a later link.
  - `-r --unique=PATTERN` keeps matching input sections separate,
    including sections the built-in script would merge. With bare
    `--unique` only orphan sections stay separate. For example, two
    `.text$fn` sections stay separate and two `.text` sections merge.
    COMDATs keep their normal selection rules.
  - `-T` and `--defsym` are refused with `-r`,
    and so is `-r` for ARM64EC and ARM64X. `--icf`, `--delayload`,
    `--out-implib`, `--output-def` and `--base-file` are an error.
- The import library and the `.def` file are written only once the link
  can no longer fail on its inputs.
- Orphan sections go where GNU ld's `place_orphan` puts them. A section with
  no contents flag at all (GNU ld fails on it: "section below image base")
  goes last.
- `--enable-auto-image-base` reproduces GNU ld's hash of the output name
  (`0x61500000` + 1024 slots of 256 KiB for `i386pe`, `0x1C0000000` + 131072
  slots of 64 KiB for `i386pep`). Differences:
  - the `=ADDRESS` form is accepted for every machine (GNU: `i386pe` only),
    and the resulting base must be a multiple of 64 KiB;
  - ARM64 uses the `i386pep` rule, unverified against a GNU ld for ARM64;
  - the hash is computed in 64 bits, as on a 64-bit Unix host; a GNU ld
    running on Windows (32-bit `long`) differs for output names of roughly
    100 bytes and more.

### PE/COFF inputs (MinGW flavor)

What the readers do where GNU ld, lld and MSVC differ:

- **`.drectve` quoting**: values are split outside quotes first, so
  `-export:"a,b"` is one name (GNU ld's reading; lld splits it).
- **`.def` files** accept the union of GNU dlltool/ld and lld syntax:
  `NONAME`, `DATA`, `PRIVATE`, `CONSTANT` in any case, commas between flags,
  `DESCRIPTION`, `SECTIONS`, `IMPORTS`, `CODE`/`DATA`, and `NONAME` without an
  ordinal (lld rejects these). Numbers may be `0x` hex; a leading `0` is
  decimal, not octal as in GNU. `EXPORTAS` is a keyword (GNU dlltool 2.4x
  reads it as two more exports).
- **Section alignment** with no `IMAGE_SCN_ALIGN_*` flag is left for the
  linker to choose (lld uses 1, MSVC and GNU ld use 16).
- **A DLL linked directly is the last choice for a symbol**, as in GNU ld:
  an object or archive member that defines `f` wins over the DLL's export
  without an error, wherever it is on the command line, and `__imp_f` stays
  the DLL's. Of several DLLs that export `f`, the last one is used. When code
  reads such a variable without `__declspec(dllimport)`, GNU ld fails with
  "multiple definition of `__imp_f`"; qld takes the last DLL there too. The
  members of import libraries, long or short, are ordinary archive members.
- **Data exports of a DLL linked directly** are recognized from the section's
  code/execute flags; GNU ld looks at the section name.

## Debug indexes and section ordering

- Gold's `--strip-debug-non-line` reduces DWARF 2 through 5 compilation
  units on final ELF links. qld retains address and range lists and
  indexed strings for DWARF 5 producers. Debug string tables can still
  contain unreferenced strings. See [debug output](formats.md) for
  incompatible options.

- **`--compress-sections=GLOB={none,zlib,zstd}[:LEVEL]`** follows lld: the
  last rule that matches a section counts, over `--compress-debug-sections`
  too, and an allocated section is an error. The level is used for zlib;
  qld's zstd encoder has one level. Linker-made tables (`.symtab`,
  `.strtab`, `.shstrtab`) are never compressed.
- **`--section-ordering-file`** is GNU ld's (2.43), not gold's: the file
  holds output section statements, and theirs go before the first input
  section description of the output section of that name in the layout,
  given by `-T` or built in. The last file named counts, with a warning.

- **`--shuffle-sections=GLOB=SEED`** permutes matching ELF input sections
  to help detect dependencies on link order. For example,
  `--shuffle-sections='.text.*=42'` uses lld's seeded permutation for
  the same ordered inputs. Repeated patterns act in command-line order.
  Use `-1` for reverse order and `0` for a new seed on each link.
  `--shuffle-sections=SEED` applies to all eligible sections and a bare
  `--shuffle-sections` picks a fresh seed. `--reverse-sections` is
  equivalent to `--shuffle-sections='*=-1'`. A
  [replay archive](testing.md#reproducing-a-link) records the chosen seed.
  Placement groups, explicit sorts, constructor priorities and symbol
  ordering take precedence. The final link keeps `.init`, `.fini`,
  link-order sections, merged data and unwind records in their normal
  order. As with other symbol ordering options, `-r` leaves this to
  the final link.
- **`--randomize-section-padding=SEED`** varies offsets within allocated
  `.text*`, `.rodata`, `.data`, `.data.rel.ro`, `.bss`, `.ltext`, `.lrodata`,
  `.ldata` and `.lbss` outputs. All 32-bit unsigned seeds, including zero,
  are repeatable. The first eligible output in a load gets less than one
  maximum page of leading padding before alignment. Each member has a
  1-in-16 chance of an extra alignment unit. qld uses lld's random number
  sequence and its own output order, alignment and fill rules. Empty-only
  outputs consume no draws. qld uses explicit `PHDRS` load assignments or
  changes in load permissions, so a script that splits loads by address
  alone can give different padding. Partial links leave this to the final
  link.
- **`--symbol-ordering-file`** follows lld, including its warnings and
  `--no-warn-symbol-ordering`. Ties keep input order, where lld's order is
  unspecified.
- **`--call-graph-profile-sort`** implements lld's hfsort/C3 and cdsort, from
  `.llvm.call-graph-profile` or `--call-graph-ordering-file`. qld sorts only
  when asked; lld sorts by default when the inputs carry a profile.
- **`--gdb-index`** writes version 8 (lld writes 7) and is otherwise
  byte-identical to lld's. Objects without `.debug_gnu_pub*` have their DIEs
  scanned, so the index covers them too.
- **Objects with several `.debug_info` sections outside groups**
  (`ld.lld -r --unique`, or groups removed by `objcopy`) have all their units
  in both indexes, `--gdb-index` and `--debug-names`. lld reads the last
  section only and leaves the other units out silently.
- **`--debug-names`** merges the inputs' DWARF 5 indexes as lld 18+ does. It
  also merges type unit lists, which lld drops with a warning (entries of a
  type unit whose group was discarded go with it), and it is
  compressed with the other debug sections. String offsets follow qld's own
  `.debug_str`.
- **`--debug-names` also indexes units that have no index** (GCC's, Clang's
  without `-gpubnames`) by reading their DIEs, DWARF 2 to 5. lld only merges:
  it leaves those units out, and writes no section when no input has one.
  There is no option for it, because a link whose units are all indexed does
  not change. The entries follow DWARF 5 section 6.1.1.1 and are the ones
  Clang's `-gpubnames` writes, plus the `DW_ATE_*` base types Clang makes for
  expressions and forgets. Enumerators have no entries, as the standard and
  Clang have it.
  - Units that cannot be read are left out with a warning. Split DWARF
    skeletons, units with nothing to index, and DWARF 4 type units
    (`.debug_types`, which the format cannot refer to) are left out silently.
    Debuggers index what the table does not list themselves.
  - `llvm-dwarfdump --verify --debug-names` (LLVM 22) asks for entries for
    `DW_TAG_GNU_call_site` (optimized DWARF 4, also in Clang's own indexes)
    and `DW_TAG_GNU_formal_parameter_pack` (GCC, C++ variadic templates). The
    standard lists neither, and qld writes none.
  - GDB uses only indexes it wrote itself: it ignores this one, like
    Clang's, with a warning. Use `--gdb-index` for GDB.
- **`--separate-debug-file[=FILE]`** follows mold, since GNU ld has no such
  option: the output keeps `.gnu_debuglink` and loses its debug sections,
  `.symtab` and `.strtab`; the debug file defaults to `OUTPUT.dbg`.
- `-r` with `--gdb-index` or `--debug-names` is an error.
  `--symbol-ordering-file` and the call graph options order nothing with
  `-r`, as with lld (which still reads the files and warns about them;
  qld does not read them).

## AArch64 ELF

- **Android memory tagging** follows lld 22. `--android-memtag-mode=sync`
  or `async` emits the allocated `.note.android.memtag` note and, for a
  dynamic output, the three `DT_AARCH64_MEMTAG_*` mode, heap and stack
  tags. `--android-memtag-heap` and `--android-memtag-stack` set those
  requests. Their `--no-` forms clear them. Without a mode qld warns and
  ignores the requests. Mode `none` explicitly disables them.
  Partial links and other architectures emit no request. These options
  communicate with the Android loader. They do not instrument code.
  Enabling a request with memory-tagged globals is unsupported. Use a
  loader that supports the requested features, especially stack tagging.

- **Build attributes** in `.ARM.attributes` and `.note.gnu.property`
  both contribute to the BTI, PAC and GCS feature intersection. Missing
  bits count as zero. If both encodings occur in one input and disagree,
  qld keeps only the bits set in both. Final and partial links emit
  `aeabi_feature_and_bits` and translate enabled bits to the GNU property.
  `-z force-bti` and `-z gcs=` apply to both encodings. qld retains an
  all-zero attributes section when a marked object is combined with an
  unmarked one, independent of input order. Unknown optional subsections
  are copied once per distinct byte sequence. Unknown mandatory subsections
  produce an error.

- **Pointer authentication ABI metadata** comes from the required
  `aeabi_pauthabi` subsection or `GNU_PROPERTY_AARCH64_FEATURE_PAUTH`.
  Both the platform and the 64-bit schema must agree across live
  objects. This check is independent of the PAC instruction feature bit.
  Partial and final links preserve the pair in the output property note.
  When emitting build attributes, qld translates the reserved property
  pair `(0, 0)` to the incompatible attribute pair `(0, 1)`. Attribute
  values `(0, 0)` mean unspecified.
  With `-z pauth-report=warning` or `error`, qld diagnoses each unmarked
  object if another object declares the ABI. The default `none` still
  rejects conflicting declarations. As with the other property reports,
  shared libraries and unextracted members do not participate. This
  metadata does not enable `-z pac-plt` or add authenticated relocation
  support.

- **ADRP relaxations** (ADRP+LDR→ADRP+ADD, ADRP+ADD→NOP+ADR) are on by
  default, as in lld. GNU ld does neither; `--no-relax` gives GNU ld's code.
- **Cortex-A53 843419** is always fixed through a veneer, as in lld. GNU ld
  rewrites the ADRP to ADR when the target is in range. The
  `--fix-cortex-a53-843419=adr|adrp|full` values are not accepted.
- **Cortex-A53 835769** uses GNU ld's detection and veneers (lld has no fix).
- Both erratum options work under a linker script too: the patches share
  the range-extension thunk pools, which a `-T` layout places as the
  default one does.
- **`.plt.got` entries** are never authenticated: they jump through GOT
  slots filled by `GLOB_DAT`, which nothing signs.
- **`-z pac-plt`** sets no PAC property and gives no warning, as GNU ld does
  (lld does both).
- **TLSDESC** is bound eagerly: there is no `DT_TLSDESC_PLT` or
  `DT_TLSDESC_GOT`.
- **BTI:** executables' PLT entries start with `bti c` when the output has the
  BTI property.
- **`__bss_start__`, `_bss_end__`, `__bss_end__`, `__end__`** are defined as
  in GNU ld's AArch64 default script (when referenced, and under
  `-rdynamic`).
- **Absolute symbols in PIEs:** a GOT slot for an absolute symbol (such as
  static glibc's `_nl_current_LC_CTYPE_used`) keeps the constant; GNU ld adds
  the load base with an `R_AARCH64_RELATIVE`.

## PE long section names

- An image truncates a section name longer than eight bytes, as the
  PE/COFF specification requires, **unless** the link is unstripped and the
  output carries `.debug_*` sections. Then GNU ld's extension writes every
  long name through the string table so GDB can find the DWARF, and qld
  does the same. `--enable-long-section-names` and
  `--disable-long-section-names` override the choice.
- lld is stricter: it truncates even in a `-g` link and keeps long names
  only for discardable debug sections.
- Whether a MinGW link carries DWARF depends on how the runtime was built,
  not on `-g`: MSYS2's runtime has debugging information, so its images keep
  long section names even without `-g`, while a runtime built without it
  truncates them.

## PE linker scripts

`-T`, `--default-script`, `INSERT` and scripts named as inputs work for PE as
in GNU ld, whose own `i386pep` and `i386pe` scripts (`ld --verbose`, binutils
2.44) give exactly the built-in layout. `-Ttext`, `-Tdata`, `-Tbss` and
`--section-start` place sections of the built-in layout. Addresses include
the image base, as in GNU ld. Differences:

- An output section without an address starts at a multiple of the section
  alignment. GNU ld puts it right after the previous one, which gives an
  image Windows refuses.
- An address that is not a multiple of the section alignment, or that is
  inside the headers, is an error. A gap between sections gets a warning,
  since Windows does not load such an image.
- A relocation against a section the script discards keeps its addend, as in
  GNU ld, but gets a warning unless it is in `.pdata`, `.xdata`, `.eh_frame`
  or debugging information.
- `.edata`, `.reloc`, the import directory and the import address table are
  found by their contents, so they may be merged into other sections; GNU ld
  looks for output sections of those names. The exception and resource
  directories do need `.pdata` and `.rsrc`.
- An output section holding only the script's own data is marked as
  initialized data; GNU ld sets no contents flag.
- With `--gc-sections`, `KEEP` makes roots, except of unwind data
  ([below](#pe-section-garbage-collection)).
- `--defsym` works with a script and without one. As in GNU ld, only
  `--defsym=a=b` with a plain symbol follows the image when it is loaded
  elsewhere: `--defsym=a=b+4` is a constant.
- The i386 SafeSEH table is an input section named `.rdata$zzz_safeseh`.
- Refused, by name: `MEMORY`, `PHDRS`, `OVERLAY`, `VERSION`, `NOCROSSREFS`,
  `AT`, `>REGION`, `:PHDR`, `ALIGN_WITH_INPUT`, `ONLY_IF_RO`/`ONLY_IF_RW`,
  `TYPE=` and `INPUT_SECTION_FLAGS`. GNU ld supports `MEMORY`, and ignores
  load addresses in an image.

## PE section garbage collection

`--gc-sections` starts from the entry point, the exports, `-u` and
`--require-defined` names, `.drectve` `-include:` symbols, the TLS directory
and the load configuration, and from every section that something finds by
its place and not by a reference. An unresolved `-u` alone requests archive
extraction. With GC, an undefined reference from discarded code does not
make that request mandatory. Use `--require-defined` to require a definition.

Differences from GNU ld:

- **Unwind data follows its code**, whatever the layout says. GNU ld's
  scripts have `KEEP` around `.pdata`, which refers to every function, so on
  x86-64 GNU ld drops hardly any code that has unwind data. qld drops the
  function with its `.pdata`, `.xdata` and `.gcc_except_table`. In
  `.eh_frame`, the entry of a dropped function gets the address 0, which
  unwinders skip; the section does not shrink.
- **Sections with names of their own are kept.** qld drops only `.text`,
  `.data`, `.rdata`, `.rodata` and `.bss` (with any `$suffix`),
  `.gnu.linkonce.*` sections, and COMDAT sections of any name. GNU ld drops
  any section nothing refers to, which breaks a list that a program collects
  in a section of its own.
- An executable whose entry point is not defined, or is a number, keeps
  everything.
- Common symbols, and the import tables of every DLL named, are kept.
- `--undefined-glob` extracts matching archive members and roots
  matching definitions, as on ELF. Use the decorated symbol names
  that appear in the COFF symbol table.
- With a `-T` script, sections it places without `KEEP` can go, of whatever
  name; orphans follow the rules above. What `/DISCARD/` takes keeps nothing
  alive.
- For ARM64EC, a function keeps its entry thunk, and an import its exit
  thunk. For ARM64X, each half has roots of its own.
- A reference solely from removed code no longer requires a definition.
  `--print-gc-sections` and `--why-live=PATTERN` use the ELF diagnostic
  format. For example, `--why-live='init*'` explains all matching global
  definitions in one traversal.

## PE/COFF: i386 and ARM64

- **SafeSEH** is a qld addition; GNU ld has none. It follows link.exe:
  - `.sxdata` becomes a sorted handler table;
  - a default link builds the table only when every object is SafeSEH-compatible;
  - `--no-seh` sets `NO_SEH`;
  - the library-only `PeOptions::safe_seh` rejects incompatible objects.
- **Load-config directory size** follows GNU: the structure's own size, or 64
  for i386 images with subsystem version 5.01 or older.
- **ARM64 defaults** follow lld's MinGW driver: OS and subsystem version 6.0.
  `--disable-dynamicbase` is refused on ARM64.
- **Import libraries:** for a `.def` export bound to a stdcall-decorated
  symbol by stdcall fixup (`StdFunc` → `_StdFunc@8`), qld's import library
  names `_StdFunc`, where GNU writes `_StdFunc@8`.
- **Pseudo-relocations** are also accepted for PC-relative x86 references
  (REL32 auto-import).
- **Debug sections** follow GNU:
  - `.stab` and `.debug_*` sections come after `.reloc`, in the order GNU's
    PE scripts give;
  - no base relocations are written for addresses in debug sections;
  - `IMAGE_FILE_DEBUG_STRIPPED` is set only when the image has no debug
    sections.
- **Linking:**
  - archive members for another machine are skipped;
  - x86 code padding is `nop`.

## PE/COFF: ARM64EC

GNU ld has no such target. `-m arm64ecpe` follows `ld.lld -m arm64ecpe`: it
links ARM64EC and x86-64 objects into an image whose header says x86-64.
ARM64EC objects are never linked without the option, whatever comes first on
the command line.

- **Layout** is qld's MinGW one (`.idata`, `.edata` and `.xdata` have
  sections of their own, where lld merges them into `.rdata`), except that:
  - ARM64EC code comes before x86-64 code in every section, on pages of its
    own;
  - the import address table starts `.rdata`, and the auxiliary one ends it;
  - the ARM64 half of `.pdata` comes first, and only the x86-64 half is the
    exception directory.
- **Extra symbols:** the symbol table names the export thunks (`EXP+#f`), the
  import checkers (`__impchk_f`) and the entries of the import address
  tables (`__imp_aux_f`, `__auximpcopy_f`).
- **DLLs with no exports named** export what they define, as for the other
  machines, functions under their plain names. lld does so too, but also
  exports `_load_config_used`.
- **`--out-implib`** writes a library of short import objects, as
  `llvm-lib -machine:arm64ec` does, not GNU's long form. The long form
  cannot describe an import of an ARM64EC image: it has no auxiliary import
  address table and no checker. An object with import tables of its own is
  therefore refused, intentionally. No such library is known for ARM64EC:
  GNU `dlltool` does not have the machine, and the `dlltool` of llvm-mingw's
  `arm64ec` toolchain is `llvm-dlltool`, which writes short import objects.
  A function whose exported name has no ARM64EC form (`?func`, which starts
  like a C++ name and is none) is an error there, as for `lld-link`. The
  image alone may have such an export.
- **Linker scripts** (`-T`, or as an input) are refused for ARM64EC and
  ARM64X images, intentionally. The loader needs a map of the image in which
  each kind of code has whole pages, the entries of the two import address
  tables side by side, and `.pdata` in two halves; a script orders input
  sections by name and file, and can say none of it. lld takes no scripts
  for PE either.

## PE/COFF: ARM64X

`-m arm64xpe` links a native ARM64 image and an ARM64EC one into the same
file, as `lld-link /machine:arm64x` and lld's `-m arm64xpe` do. A native
process loads the file as it is; for an x86-64 process the loader first
applies the dynamic relocations at the end of `.reloc`, which change the
headers, the hybrid metadata and the import tables.

- ARM64 objects are the native half, all others the ARM64EC half. The halves
  do not see each other's symbols. A message about an undefined symbol ends
  in `(native symbol)` or `(EC symbol)`.
- `-e` and `-entry:` directives name the entry point of both halves.
  `-u`, `--export`, `--exclude-symbols` and `.def` files are about the
  ARM64EC half, and `--native-def FILE` gives the exports of the native one.
  The directives of an object apply to its own half. Without `--native-def`,
  `--export` or anything else that names an export, each half of a DLL
  exports what it defines.
- `--out-implib` writes short import objects for both halves: the ordinary
  indexes of the archive name the native ones, `/<ECSYMBOLS>/` the others.
- An ARM64X DLL can be linked directly. A native link reads the exports of
  the file, and an ARM64EC one those of the image it becomes.
- Both halves need a `_load_config_used` from their C runtime; there is a
  warning if one is missing, as from lld, since the loader will not find the
  other half.
- **Differences from lld:** the thread-local directory and the extra
  exception table have dynamic relocations, which lld 20 lacks; the import
  tables get their new addresses as values and not as differences from the
  old ones; and the native members of the import library come before the
  ARM64EC ones.

## RISC-V 32 and 64

- **Relaxation follows lld**, not GNU ld. gp-relative relaxation is off
  unless `--relax-gp` is given; GNU ld does it by default.
- The default executable layout defines `__DATA_BEGIN__`, `__SDATA_BEGIN__`
  and `__BSS_END__` and exports them with `-E`. The absolute symbol
  `__global_pointer$` is the smaller of `__SDATA_BEGIN__ + 0x800` and
  `MAX(__DATA_BEGIN__ + 0x800, __BSS_END__ - 0x800)`, as in GNU ld.
  Relaxation and final symbol values use the same calculation. With a
  custom linker script, the script controls these definitions.
- **Small data:** `.sdata` and `.sbss` are adjacent, between `.data1` and
  `.bss`, as in GNU ld and lld. `.srodata` stays a read-only section of
  its own, as in lld; GNU ld's script folds it into `.sdata`.
- **`DT_RISCV_VARIANT_CC`** is written when a symbol with a lazy PLT entry
  is marked `STO_RISCV_VARIANT_CC`, and `.dynsym` keeps the mark, as in
  both. A symbol counts as marked when its definition or any object's
  reference to it is.
- **`PT_RISCV_ATTRIBUTES`** is also written under a linker script without
  `PHDRS`, with its memory size equal to its file size, as lld writes it
  (GNU ld leaves the memory size 0). With `PHDRS`, the script's segments
  are all there are, as in GNU ld; lld adds the segment anyway.
- **Output bytes:**
  - code gaps are zero-filled;
  - `.got[0]` does not hold `_DYNAMIC`.
- **Attributes:**
  - the merged architecture string does not add implied extensions;
  - attribute conflicts are warnings;
  - a floating-point ABI mismatch is an error.
- **Relocations:**
  - section-symbol offsets into relaxed code are mapped to the moved code
    (lld leaves them);
  - `-r` does not synthesize `R_RISCV_ALIGN` as lld does.
- **`-z zicfilp=`** and **`-z zicfiss=`** set or clear the output's
  `GNU_PROPERTY_RISCV_FEATURE_1_AND` bits, warn about objects marked with
  the other landing pad scheme, and are errors for other architectures, as
  in lld. An output marked with unlabeled landing pads gets lld's PLT with
  `lpad 0`; one marked `func-sig` keeps the plain PLT, as in lld. The
  options `-z zicfiss-report=`, `-z zicfilp-unlabeled-report=` and
  `-z zicfilp-func-sig-report=` accept `none`, `warning` or `error` to
  diagnose unmarked objects.
- **Endianness:** big-endian RISC-V (`elf64briscv`) is rejected.

## s390x

qld can replace a GOT load with `larl` in a fixed-address executable
as well as in position-independent code. GNU ld 2.46 also relaxes the
static case. GNU ld 2.42 can keep the indirect load. The symbol must
bind locally and the instruction must address the start of its GOT slot.
Odd or out-of-range targets keep the original load, as does `--no-relax`.
The GOT slot remains available in either case.

In a fixed-address executable qld initializes the GOT entry for `main`
at link time. GNU ld 2.46 may also leave an `R_390_RELATIVE` relocation
with the same value as its addend.

## x32

- The interpreter is `/libx32/ld-linux-x32.so.2`; GNU ld's built-in default
  is `/lib/ldx32.so.1`.
- TLS descriptors are resolved eagerly, so there is no `DT_TLSDESC_PLT` or
  `DT_TLSDESC_GOT`, as on x86-64 and AArch64.
- A `GOTPCRELX` load with no REX prefix whose preceding byte could be one
  relaxes to a `lea` rather than an immediate.
- A `__tls_get_addr` call removed by a relaxation keeps its PLT entry only
  when the symbol is preemptible.
- Binutils before 2.46 puts TLS descriptor relocations in `.rela.plt`; 2.46
  and qld put them in `.rela.dyn`.
- **GNU ld 2.46 corrupts the x32 local-dynamic sequence** when the
  `__tls_get_addr` call is indirect: it writes the 12-byte form over 13
  bytes, leaving a stray byte. qld writes the intended 13-byte sequence.
- lld rejects x32's `GOTTPOFF` and TLSDESC instruction forms, so it is only
  compared on position-independent output.

## x86-64 differences settled against GNU ld and lld

- **`-z call-nop=`** selects the spare byte when a GOT-indirect call
  becomes a direct call on x86-64, x32 and i386. The default `prefix-addr`
  writes the address-size prefix. `suffix-nop` writes a trailing NOP.
  `prefix-N` and `suffix-N` use the low byte of the given number, as in
  GNU ld. A custom byte can change instruction semantics. A relaxed jump
  always ends with a NOP. `--emit-relocs` follows the new displacement
  position and removes the PC-relative bias from relaxed immediates.
- **`GOTPCRELX` in position-dependent output:** GNU ld rewrites a GOT load
  of a non-preemptible symbol to `mov $addr, %reg`; qld writes
  `lea addr(%rip), %reg`, as lld does. Same address, same length.
- **A data pointer to an IFUNC** gets a `RELATIVE` relocation to the
  canonical PLT stub, as in lld, so `&f == f` holds. GNU ld writes an
  `IRELATIVE` there, which stores the resolved address and makes the
  comparison false — C requires it to be true.
- **`SHF_GNU_RETAIN` does not make the output `ELFOSABI_GNU`.** GNU ld drops
  the flag and leaves `ELFOSABI_NONE`; lld sets `ELFOSABI_GNU`. qld follows
  GNU ld, and stamps `ELFOSABI_GNU` for an `STT_GNU_IFUNC` or
  `STB_GNU_UNIQUE` symbol, as both linkers do.
- `__ehdr_start` and `__executable_start` are relative to the first
  allocated section, as in GNU ld and lld. They used to be `SHN_ABS`, which
  also left their GOT slots unrelocated in a PIE.

## Relocatable output and the debug indexes

- `-r` and `--emit-relocs` work for every ELF class and byte order. The
  records are the output's class and byte order, and the relocations keep
  the architecture's form: `SHT_REL` in `.rel<name>` for i386 and 32-bit
  Arm, `SHT_RELA` elsewhere, as GNU ld chooses. A `SHT_REL` entry has no
  addend field, so the offset a redirected section reference needs is added
  to the field being patched, as BFD does.
- On i386 and Arm, an output section whose inputs all use `SHT_RELA` gets
  a `SHT_RELA` relocation section, as with GNU ld and lld. When its inputs
  mix the two forms, qld writes `SHT_REL` for all of them and stores the
  `SHT_RELA` addends in the fields; an addend its field cannot hold is an
  error. lld refuses the mix, and GNU ld writes both a `.rel` and a
  `.rela` section but adds the member offsets of the `SHT_RELA` ones to
  the fields, where nothing reads them. `SHT_REL` on an architecture that
  uses `SHT_RELA` is refused, in final links too.
- The in-place addends of `SHT_REL` output are GNU ld's on i386 (fields
  of 8, 16 and 32 bits) and lld's on Arm (Arm and Thumb branches,
  `movw`/`movt`, data), except that the offset added to a `movt` against a
  section symbol is GNU ld's (lld drops it). GNU ld also appends an `EXIDX_CANTUNWIND` entry to
  each `.ARM.exidx` section in `-r`; qld and lld do not.
- `--emit-relocs` keeps `.ARM.exidx` relocations that lld drops, and on
  RISC-V keeps debug-section relocations lld drops.
- `.gdb_index` is little-endian on every target, as in GDB's format and
  lld's output; `.debug_names` follows the output's byte order. Both work
  for big-endian output.
- Still open: `-r` with `--gdb-index` or `--debug-names`.

## x86 family (i386, x32, x86-64)

- `-z nodynamic-undefined-weak` binds undefined weak symbols to zero in
  shared objects and executables: no `.dynsym` entry, no dynamic relocation.
  `-z dynamic-undefined-weak` puts every one an object refers to in
  `.dynsym`, those an executable has already resolved to zero included. Both
  as in GNU ld, which has them for x86 and PowerPC only; for another target
  qld warns `-z … ignored` as GNU ld does. A GOT load of a symbol bound this
  way still loads a (zero) GOT entry, where GNU ld rewrites the instruction.
- An undefined weak symbol is zero in **every** executable, position
  independent ones included: no dynamic relocation and no `.dynsym` entry, as
  GNU ld's `UNDEFINED_WEAK_RESOLVED_TO_ZERO` does. Shared objects keep the
  relocation. GNU additionally keeps a relocation when the symbol has a GOT
  or PLT relocation and no other reference in code; qld does not track that
  distinction and resolves to zero there too.

## 32-bit Arm

- With the default layout, a static executable puts IFUNC stubs in
  `.iplt`, their startup relocations in `.rel.dyn` and their slots in the
  single `.got` after its three reserved words. The function symbol names
  the stub as in lld. The relocation addend retains the resolver address
  including its Thumb bit. A lazy dynamic link keeps
  `.got.plt` separate so that ordinary GOT entries can use RELRO while
  lazy slots remain writable. GNU ld combines the two on Arm.
- Exception-index entries are merged per input section, as lld does, rather
  than per entry as GNU ld does (`--no-merge-exidx-entries` turns it off).
  qld always writes the trailing sentinel and aligns `.ARM.exidx` to 4, as
  lld does; GNU ld drops a sentinel that repeats the last
  `EXIDX_CANTUNWIND` and aligns to 1.
- Thunks carry the caller's instruction state, so a Thumb `bl` gets a Thumb
  thunk where lld reuses an A32 thunk through `blx`.
- A branch to a symbol that is not a function (no `STT_FUNC`: an absolute
  `--defsym` number, a label without `.type`) keeps the state its
  instruction has, through a thunk too; GNU ld and lld keep it when the
  branch reaches, but give a thunk the state bit 0 of the address says.
  A `--defsym` or script assignment that names a function (`alias =
  func;`) is a function, as in both.
- Mapping symbols are written for qld's own code: the PLT is marked
  `$a`/`$d`/`$a` exactly where GNU ld marks the same PLT, and every thunk
  carries its instruction state plus `$d` for its padding. `-x` and `-s`
  drop them. Script-driven layout writes them too.
- Thunk pools sit every 8 MiB of an output section's content (64 MiB on
  AArch64, 16 MiB on PowerPC64) plus one at the end, and a caller uses the
  nearest. Pools can only go between input sections, so a single input
  section longer than a branch's reach still fails, as do the short Thumb
  branches (`R_ARM_THM_JUMP19`, `THM_JUMP8`) when the nearest pool is
  further than they reach. A `-T` layout places pools the same way.
- Big-endian Arm (`armelfb_linux_eabi`, or big-endian objects) is linked
  as BE32 — code and data big-endian, as the objects have them — and with
  `--be8` as BE8: the code is turned little-endian after relocation,
  following the mapping symbols, and `e_flags` gets `EF_ARM_BE8`, as in GNU
  ld and lld. Bytes before a section's first mapping symbol are left as
  data, as in GNU ld. The PLT and the thunks follow the same rule.
- `--be8` in a little-endian link is an error. GNU ld prints "BE8 images
  only valid in big-endian mode" and still exits with success; lld sets
  `EF_ARM_BE8` on a little-endian file.
- `-EB` and `-EL` pick the byte order of an Arm emulation, as in GNU ld
  (`gcc -mbig-endian` passes `-EB -m armelf_linux_eabi`).
- GNU TLS descriptors (`-mtls-dialect=gnu2`: `R_ARM_TLS_GOTDESC`,
  `TLS_CALL`, `THM_TLS_CALL`, `TLS_DESCSEQ`, `THM_TLS_DESCSEQ`) are linked,
  with GNU ld's instruction rewrites, and these differences:
  - A shared object's descriptors are in `.got` with their
    `R_ARM_TLS_DESC` relocations in `.rel.dyn`, bound at load time. GNU ld
    puts them in `.got.plt` after the PLT slots, binds them lazily from
    `.rel.plt` unless `-z now` is given, and adds a lazy resolver stub to
    `.plt` with `DT_TLSDESC_PLT` and `DT_TLSDESC_GOT`; qld writes neither.
  - The trampoline a `bl sym(tlscall)` calls is in the thunk pool of its
    output section, marked `$a`, rather than in `.plt`.
  - In an executable every variable the executable defines is relaxed to
    local-exec. GNU ld does that for local symbols only and relaxes its
    own global variables to initial-exec, through a GOT entry that holds a
    constant.
  - A relaxed Thumb `bl sym(tlscall)` becomes `nop.w`; GNU ld writes two
    16-bit `nop`s when the build attributes say the target has no Thumb-2.
  - `R_ARM_THM_TLS_DESCSEQ32`, which neither GNU ld nor lld links, is
    linked on the 32-bit `ldr.w rX, [rY, #4]` of a Thumb sequence: it
    becomes `nop.w` for local-exec and `ldr.w rX, [rY]` for
    initial-exec, as the 16-bit `ldr` does.
- **Processor:** as in GNU ld, the merged `Tag_CPU_arch` and
  `Tag_CPU_arch_profile` decide what the linker may use. Before ARMv6T2
  calls keep their `bl` and change state in a thunk, because the ARM1176
  mispredicts `blx <label>` (`--no-fix-arm1176` uses it from ARMv5T on,
  `--use-blx` always), a Thumb `bl` reaches 4 MiB, and thunks load a
  literal instead of using `movw`/`movt`. ARMv6-M gets Thumb-only thunks.
  An output without `Tag_CPU_arch` is taken to be ARMv7-A; GNU ld takes it
  to be older than ARMv4. A processor without A32 gets no PLT of its own:
  qld writes the A32 one.
- **PLT from Thumb code:** without `blx`, a Thumb call reaches its PLT entry
  through a thunk; GNU ld puts `bx pc; nop` before the entry.
- **`--fix-cortex-a8`** (erratum 657417) is on by default for an ARMv7-A
  output, as in GNU ld, and patches the same branches with the same kind
  of stub, with two additions: qld also finds them in big-endian objects,
  whose code GNU ld 2.42 reads in the wrong byte order, and a branch right
  after a call that becomes a `nop` (to an undefined weak symbol) is
  patched too. lld patches nothing unless the option is given. Code is
  recognized by its `$t` mapping symbols. A stub that a branch does not
  reach is an error.
- **`--fix-v4bx`, `--fix-v4bx-interworking`, `--vfp11-denorm-fix=` and
  `--fix-stm32l4xx-629360`** change the instructions GNU ld changes, with
  its replacements. Differences:
  - The veneers are in the thunk pools, after the code, and have no symbols.
  - `vldmdb rN!` of more than eight words loads the last registers first.
    GNU ld 2.47 starts with the first ones, which get the wrong words.
  - A multiple load in an `it` block that goes on after it is an error; GNU
    ld prints the error and still exits with status 0. An unknown value of
    either option is an error too.
  - Multiple loads the architecture calls unpredictable stay as they are.
  - An `fsqrt` is not taken to have the operands of the instruction before
    it, so there can be fewer VFP11 veneers.
- **`--stub-group-size=N`** makes thunk pools at most `N` bytes of content
  apart, on every architecture with thunks. Values above the default
  spacing, 1 and -1 give the default spacing. A negative value also puts
  the thunks of 32-bit Arm after their callers; the other architectures use
  the nearest pool.
- **`--pic-veneer`, `--long-plt`, `--target1-rel`, `--target1-abs` and
  `--target2=`** are GNU ld's. `R_ARM_TARGET2` is `got-rel` unless the
  emulation is `armelf` or `armelfb`, which have no operating system and
  make it `rel`.
- **`--thumb-entry=SYMBOL`** also keeps `SYMBOL` as `-e` does: it extracts
  archive members and is a root of `--gc-sections`. GNU ld only looks the
  symbol up at the end. A missing one gives the usual warning and default.
- **ARMv8-M entry functions:** secure gateway veneers are made whenever an
  input has `__acle_se_` symbols, with GNU ld's checks. `.gnu.sgstubs`
  needs an address or a linker script that places it; GNU ld also wants an
  assignment such as `. = ALIGN(32);` in that output section statement.
  New veneers are in input order, not in the order of a hash table. In a
  BE8 image they are little-endian as all code is, where GNU ld 2.42
  leaves them big-endian. `--in-implib` takes addresses that are at most
  16 MiB apart.
- **`--out-implib`** writes, for 32-bit Arm, GNU ld's ELF import library:
  the global symbols as absolute ones, or with `--cmse-implib` only the
  entry functions. The other ELF architectures ignore the option.
- A branch to an undefined weak symbol without a PLT entry is a `nop`
  whatever its addend, as in GNU ld.
- Group relocations (the `ALU`, `LDR`, `LDRS` and `LDC` forms, groups 0 to
  2), `THM_PC8`, `THM_JUMP6` and the 12-bit GOT and TLS forms are linked; a
  checked group form reports an overflow when a residual is left. The
  static-base group relocations (`R_ARM_ALU_SB_G0_NC` … `R_ARM_LDC_SB_G2`)
  take the address of the symbol's output section as the base, as GNU ld
  does (0 for an absolute or undefined weak symbol), and are an error
  against a shared object's symbol.
- The RWPI relocations, `R_ARM_SBREL32` and the `MOVW_BREL` family
  (`MOVW_BREL_NC`, `MOVT_BREL`, `MOVW_BREL` and the Thumb forms), take
  the address of the first section of the segment that holds the symbol
  as the base, as lld does; they are an error against a symbol outside
  any section (absolute, undefined or in a shared object), as in lld. GNU
  ld refuses `SBREL32` ("dangerous relocation: unsupported relocation")
  and links the `MOVW_BREL` family with a base of 0, as if it were
  `MOVW_ABS`. lld does not link the checked `MOVW_BREL` and
  `THM_MOVW_BREL`; qld reports a value that does not fit in 16 bits, as
  GNU ld does.

## AmigaOS Hunk and m68k

vlink is the reference for the output format, GNU ld for the command line.

- **Section to hunk:** every distinct input section name gets a hunk of its
  own, as with vlink, so `.text.late` is not merged into `.text` as GNU
  ld's rules would. Code compiled with `-ffunction-sections` thus needs
  absolute calls between functions or a linker script, which takes over the
  placement: one hunk per output section.
- **Entry point:** AmigaDOS starts the first hunk, which is the first code
  section of the first object. A missing `_start` is not reported, that
  section is a `--gc-sections` root, and `-e` naming another place gives a
  warning.
- **Memory attributes** come from section names, since ELF has no flag for
  them: `elf2hunk`'s suffixes `.MEMF_CHIP`, `.MEMF_FAST`, `.MEMF_LOCAL` and
  `.MEMF_KICK`, qld's own `.MEMF_0x<mask>`, and vasm's `data_c`, `bss_f` and
  the like, also spelled `.data_chip` or `.datachip`. vlink takes them from
  its Hunk inputs and from `-hunkattr`, which qld has as `--hunkattr`.
- **Short relocations:** `--hunk-short-relocs` is vlink's `-Rshort`, which
  GNU ld's `-R` option would swallow. An offset or hunk number that does
  not fit 16 bits gets a long entry.
- **Hunk input:** an object with several units is a library, whose units are
  linked only when needed. Hunk objects are taken as they are found, without
  an option, and hunks named `CODE` and `.text` are different hunks. An 8-
  or 16-bit PC-relative field holds its addend relative to the field, as in
  ELF. An absolute definition over 16 bits that only `HUNK_INDEX` holds is
  left undefined.
- **Hunk objects written by `-r`** have no weak symbols, visibility or
  symbol types, and no alignment above a longword; a weak definition or
  reference becomes an ordinary one. Sections that are not loaded, such as
  debugging information, are left out.
- **Small data** (`HUNK_DREL*`, `EXT_DEXT*`) is linked as the vlink, SAS/C
  and DICE manuals describe it: `__MERGED`, and all sections base-relative
  relocations refer to (with the others of their name), are one hunk, and
  the base pointer is 0x7ffe bytes into it. `.sdata` and `.sbss` belong to
  it too, so that ELF objects can use it, and so do all common symbols once
  a base-relative reference names one. A linker script places the sections
  itself; the first output section with small data is then the one that can
  be addressed.
  - A displacement that does not fit its field is an error that names the
    symbol, as are base-relative references to code, to absolute symbols and
    to other hunks. The hunk is limited to 16 MiB.
  - The offset a field holds into a hunk of its own module is unsigned, as
    in vlink, unless it is past the end of that hunk; then it is negative
    (vlink's `-sdoffs-signed`). One in an `EXT_DEXT*` reference is signed.
  - Defined when an input refers to them: `_LinkerDB`; `__BSSBAS` and
    `__BSSLEN` (SAS/C, also with three underscores); `__DATA_BAS`,
    `__ABSOLUTE_BAS`, `__DATA_LEN`, `__BSS_LEN` and `__RESIDENT`, which is 0
    (DICE). Lengths are in longwords. Without small data all are 0. vlink's
    others are left undefined: PhxAss's `_DATA_BAS_`, `_DATA_LEN_` and
    `_BSS_LEN_`, whose unit is not documented, and `_RESLEN`, `_RESBASE` and
    `_NEWDATAL`, which are for resident programs.
  - ELF has no base-relative relocation for m68k, and the vasm and vlink
    manuals name none, so ELF objects can only use `_LinkerDB`. Other
    outputs than Hunk ones refuse the relocations.
- **Overlays** (`HUNK_OVERLAY`) are a non-goal. The overlay table is only
  half of the scheme: the program has to carry the overlay supervisor that
  reads it, and which symbols go through it is chosen by the overlay tree of
  the original Amiga linkers' control files. vlink documents no option for
  them, and GNU ld's `OVERLAY` script command describes sections that share
  an address, not a load file's tree, so there are no semantics to follow.
- **Out-of-range PC-relative branches are an error**, where vlink silently
  truncates a `bsr.w` that cannot reach. There are no range-extension
  thunks, and none are planned: GNU ld's m68k backend has no stubs either
  ("relocation truncated to fit"); the remedy is a long branch in the
  source (`bsr.l` on a 68020, `jsr` on a 68000).
- Gaps in m68k code are zero-filled in final links, as vlink leaves them.
  GNU ld's built-in script fills those of `.init`, `.text` and `.fini` with
  `nop`s, which qld does in `-r` output.

### m68k Linux ELF (`m68kelf`)

GNU ld (`elf32-m68k.c`) is the reference; lld has no m68k backend.

- **PLT:** the inputs' merged `e_flags` pick one of GNU ld's four forms:
  the 68020's (20-byte entries), and 24-byte ones for CPU32, ColdFire
  ISA B and ColdFire ISA C. Two processor families differ from GNU ld:
  - **Fido** gets the CPU32 form. GNU ld gives it the 68020 one, whose
    memory-indirect `jmp` a Fido, which runs CPU32 code, does not have.
  - **ColdFire ISA A and A+** get the 68020 form, as in GNU ld, but qld
    warns ("cannot execute the PLT"): neither linker has a form that
    these can run.
- **Mixed processors:** `e_flags` are merged by GNU ld's rules, for `-r`
  too, and objects that no processor covers (CPU32 or 68000 code with
  ColdFire code, ISA B with ISA A+ or ISA C, MAC with EMAC) are an error.
  GNU ld's warning for CPU32 code linked with Fido code is not given.
- **GOT layout:** `.got` (symbol and TLS entries) comes before `.got.plt`
  (three reserved words, then the PLT's slots), and
  `_GLOBAL_OFFSET_TABLE_` is the start of `.got.plt`, as on i386; `GOT*O`
  offsets of ordinary entries are therefore negative. GNU ld's script puts
  `.got.plt` first inside one `.got` output section, so its offsets are
  positive. Both are what `(d16,%a5)` code and glibc expect: the GOT
  pointer is `_GLOBAL_OFFSET_TABLE_`, whose first word is `_DYNAMIC` (0
  in a static executable, which keeps the three words, as GNU ld does).
- **`--got=`** has GNU ld's `single` (the default, also called `target`),
  `negative` and `multigot` models. An object that overflows its GOT is
  reported per relocation (`R_68K_GOT16O … out of range`) rather than
  once. Within a GOT, qld puts the entries that 8- and 16-bit offsets
  name nearest to the GOT pointer, on both sides of it in the last two
  models, without the holes GNU ld leaves. With `multigot`, objects join
  the current GOT in link order; GNU ld takes them in the order of a hash
  table, so the two may group them differently.
- **`_GLOBAL_OFFSET_TABLE_@GOTPC`** (`R_68K_GOT32/16/8` against that
  symbol) is the PC-relative address of the table (of the object's own
  GOT with `--got=negative` or `multigot`), as in GNU ld, which
  also goes by the symbol's name; against any other symbol those types
  are the PC-relative address of its GOT entry. `GOT*O` add their addend
  to the entry's offset; GNU ld ignores it (compilers emit none).
- **`R_68K_PLT32O/16O/8O`** hold the offset of the symbol's PLT entry in
  `.plt`; the addend is ignored, as in GNU ld. A symbol the output binds
  itself has no PLT entry in qld, so such a relocation against it is an
  error ("which has no PLT entry in this output"), where GNU ld makes an
  entry in a dynamic output and fails an assertion in a static one.
- **TLS** is not relaxed, as in GNU ld: general-dynamic, local-dynamic and
  initial-exec accesses keep their GOT entries in every output, and an
  executable's entries are filled at link time (module 1, offsets biased
  by 0x8000, thread pointer offsets by 0x7000). A PIE's entries for its
  own variables are filled the same way, where GNU ld leaves them to
  dynamic relocations (`R_68K_TLS_DTPMOD32`, `R_68K_TLS_TPREL32`).
- **IFUNC does not exist on m68k.** The psABI has no `R_68K_IRELATIVE`
  (the relocation numbers end at `R_68K_TLS_TPREL32`), and glibc's m68k
  port has no IFUNC support. GNU ld links an `STT_GNU_IFUNC` symbol as if
  it were the function, so calls run the resolver; qld refuses the object
  ("m68k has no IFUNC").
- **Text relocations for non-PIC code in a shared object:** a
  PC-relative or 8/16-bit absolute reference to a preemptible symbol from
  `-shared` output is an error ("recompile with -fPIC"), where GNU ld
  emits dynamic `R_68K_PC32`/`R_68K_16`/… relocations in the text.
- **Undefined weak symbols** are 0 in a position-dependent executable, with
  no dynamic relocation (`_ITM_*` in crtbegin.o, whose text would need
  `DT_TEXTREL`), as in GNU ld, which may still list them, unused, in
  `.dynsym`. GOT entries for them keep their relocation.
- **Canonical PLT entries:** in an executable GNU ld gives every PLT
  symbol the address of its entry in `.dynsym`; qld does so only when
  the function's address is taken or it is referenced other than through
  `@PLTPC` (the absolute `jsr` and PC-relative `jbsr` of non-PIC code
  count), as on the other architectures.

## PowerPC64 BE (ELFv1)

- **Dynamic output** follows the ELFv1 ABI and glibc's `dl-machine.h`, with
  qld's section names: the array of function descriptors the dynamic
  linker fills (`DT_PLTGOT`, `R_PPC64_JMP_SLOT`; GNU ld's `.plt`) is
  `.got.plt`, three words a slot after the three reserved for the dynamic
  linker; the lazy resolution code (GNU ld's `.glink`, `DT_PPC64_GLINK`) is
  `.plt`; and the call stubs GNU ld puts in stub sections inside `.text`
  are `.plt.sec`. `.got.plt` is `SHT_PROGBITS` zeros where GNU ld's `.plt`
  is `SHT_NOBITS`, and is present (with `DT_PLTGOT`) in every dynamic
  output, with or without PLT entries.
- Call stubs are by default GNU ld's thread-safe form (the one that compares
  the entry point with zero is not needed: `xor r2,r12,r12; add r11,r11,r2`
  orders the loads), always with the `addis`; GNU ld drops the
  `addis` when the PLT is within 32 KiB of the TOC pointer and the
  thread-safe part when it finds no use of threads (it looks for calls of
  `pthread_create` and the like). `--no-plt-thread-safe` drops that part in
  qld too, `--plt-static-chain` loads the static chain (`r11`), and
  `--plt-align=N` aligns stubs to 2^N bytes (or, negative, keeps them from
  crossing such a boundary when they need not). All stubs of an output
  take the space of the largest, where GNU ld packs them.
- **"Dot" symbols** (`.name`, the code of `name`, which only compilers
  before GCC 4 wrote) are bound as by GNU ld: a call to `.name` uses the
  object's own code or the descriptor `name`, and a call to a function of
  a shared library gets a PLT entry whose `JMP_SLOT` names `name`. Two
  differences: an archive member that defines only `name` is not extracted
  for a reference to `.name`, and a data word with the address of a
  `.name` that only a shared library has is a dynamic relocation against
  `.name`, which fails at load time, where GNU ld silently writes 0.
- There are no canonical PLT entries: a function's address is the address
  of its descriptor, so a pointer to a function of a shared library is an
  `R_PPC64_ADDR64` dynamic relocation against the symbol. In read-only
  data or non-PIC code of an executable that is an error asking for
  `-fPIC`/`-fPIE`; GNU ld copy-relocates the descriptor into `.dynbss`
  with a warning.
- An IFUNC's PLT entry is filled by `R_PPC64_JMP_IREL`, as GNU ld's
  `.iplt` entries are (in `.rela.plt` of a static executable, in
  `.rela.dyn` of a dynamic one), and has an unused lazy entry in `.plt`.
  The address of an IFUNC is the address of that entry, a descriptor
  filled before any code runs; GNU ld resolves an address taken in data
  with an `R_PPC64_IRELATIVE` on the word instead, so the two give
  different (equally callable) pointers, the same one throughout a
  module.
- `--gc-sections` does not take liveness from `.opd`, which holds the
  descriptors of all of an object's functions: a reference to a descriptor
  keeps the function it is for. A reference that names no
  one descriptor (into the middle of one, or from `.eh_frame`, whose
  edges are kept by section) keeps every function that `.opd` describes.
- The descriptors of functions that are not in the output, collected or
  discarded with their COMDAT group, are taken out of `.opd`, as GNU ld's
  `ppc64_elf_edit_opd` does. They stay as three zero words, without
  relocations or a symbol, with `--no-opd-optimize` and in a `.opd` that
  is not a plain list of descriptors. With `--emit-relocs` their two
  relocations are left as `R_PPC64_NONE`, where GNU ld drops them.
  `--non-overlapping-opd` expands 16-byte descriptors, which current
  compilers do not write, to 24 bytes, as in GNU ld (there too
  `--no-opd-optimize` turns it off). Without it GNU ld still pads the last
  descriptor of the output, which qld leaves as it is.
- Several TOC pointers serve small-model code as on PowerPC64 LE (below).
  A call into another TOC group loads the callee's TOC pointer from its
  function descriptor, in a thunk shared by all callers, where GNU ld's
  stubs add the distance between the two groups to `r2`; the PLT call stubs
  of such a link find the PLT entry from their own address (48 bytes).
- `.gnu.attributes` is merged as GNU ld merges it for
  `Tag_GNU_Power_ABI_FP` (PowerPC64 LE too): the float ABI and the
  `long double` format each come from the first object stating one, and
  hard with soft float, 64-bit with 128-bit and IBM with IEEE
  `long double` are errors with GNU ld's messages. For
  `Tag_GNU_Power_ABI_Vector` a specific ABI replaces "generic"; for every
  other tag the first value stated is kept without a diagnostic. Only the
  `gnu` vendor's file attributes are kept. `-r` merges without
  diagnosing.
- The register save and restore routines are provided as for PowerPC64 LE
  (below): the same code, as code symbols without function descriptors.

## RISC-V 32

- The backend is shared with RV64; only the width-dependent parts (GOT and
  TLS entry size, the PLT's `lw` and slot shift, the dynamic relocation
  types, `c.jal` relaxation) differ.
- IFUNC stubs go in `.plt` before `.text`, as in GNU ld, where lld uses
  `.iplt` after it; an address-taken IFUNC symbol keeps its resolver's
  address, where lld redirects it to the canonical PLT entry.
- A dynamic output with no PLT entries still reserves `.got.plt` and emits
  `DT_PLTGOT`, as GNU ld does; lld emits neither.
- A dynamic output with no PLT entries still reserves `.got.plt` and emits
  `DT_PLTGOT`, as GNU ld does; lld emits neither.

## i386 ELF

- Relaxing TLS general-dynamic or descriptor code to initial-exec uses a
  negative TPOFF entry, as lld does; GNU ld uses a positive `TPOFF32` with
  `subl`/`negl`.
- `R_386_TLS_LE` in a shared object is an error; GNU ld accepts it with text
  relocations.
- A library found through `-l`, `-l:` or a script's `GROUP(-l…)` that was
  built for another machine, class or byte order is skipped with
  `skipping incompatible <path> when searching for -l<name>` and the search
  continues, as in GNU ld. As there, an archive is judged by its first
  member alone (one that starts with a text member is not skipped), and a
  linker script found by the search (a multilib `libc.so`) is skipped
  when an `OUTPUT_FORMAT` in it, as `-EB`/`-EL` choose, names another
  target. Differences in the detail:
  - GNU ld compares a script's `OUTPUT_FORMAT` name with its output
    target's; qld compares the class, byte order and architecture the
    name stands for, and a name it does not know as an ELF target (an OS
    variant such as `elf64-x86-64-freebsd`) does not skip the script.
  - `--no-warn-search-mismatch` silences the message, as in GNU ld; qld
    also takes the positive form, to undo it.
  - qld prefixes it `warning:`, and `-w` suppresses it; GNU ld has no `-w`.
  - GNU ld replays the whole search after `cannot find -lfoo`, repeating
    every message, and prints the message twice for `-l:name`; qld prints
    each once.
  - qld's `cannot find -lfoo` has no `: No such file or directory` suffix.
  - A thin archive found by search is pre-checked by its first member, as
    a regular one is.
  - A file named **directly** on the command line is still an error. For a
    shared object qld gives the architecture wording, where GNU ld says
    `error adding symbols: file in wrong format`.
  - A directly named incompatible **archive** is accepted until one of its
    members is extracted, as in GNU ld; the error then names the member
    (`lib.a(f.o)`, or a thin member's own path).
- Initial-exec TLS uses GNU's `addl` form, and GOT32X relaxations are done
  as in GNU ld (lld does neither).
- Inputs for another machine, class or byte order are rejected with GNU's
  wording and BFD's architecture names: `i386 architecture of input file
  `a.o' is incompatible with i386:x86-64 output`; an input that differs
  only in byte order gets `a.o: compiled for a big endian system and target
  is little endian`. GNU ld built without a target for the input's machine
  says `Relocations in generic ELF (EM: 183)` and `file in wrong format`
  instead; qld always names the architecture.
- An input no backend recognizes is `junk.o: file not recognized: file
  format not recognized`, as in BFD. GNU ld first tries a binary file as a
  linker script and then reports a syntax error; qld does that only for
  text. A truncated object keeps qld's more precise `malformed …` message.
- Without `-m`, the target is that of the first input that names one (ELF
  objects, shared libraries, GCC LTO objects, LLVM bitcode), else the host's,
  as GNU ld's default emulation would be.
- `-b binary` wrappers are machine-neutral (`EM_NONE`) objects of the
  link's class and byte order. A `-b binary` input never chooses the
  target, even when its bytes look like an object.
- A library caller's in-memory input (`InputKind::Bytes`) is treated as a
  file of that name on the command line would be: `-b binary`
  (`InputAttrs::format`) wraps it as data, and a linker script with layout
  commands is an implicit script that adds to the built-in layout.

## PowerPC64 LE

- Call stubs for PLT calls are in `.plt.sec`, not placed near callers (lld)
  or in `.text` (GNU ld). `.plt` holds the glink code and `.got.plt` the
  slots; GNU ld and lld call these `.glink` and `.plt`.
- A `bl` to an undefined weak symbol becomes a `nop`, as in GNU ld (lld
  branches to itself).
- Thunks never use Power10 instructions (no `--power10-stubs`).
- The address of a function reached through the PLT (an IFUNC, or a shared
  library's function in a position-dependent executable) is that of a
  global entry stub after the call stubs, which finds the PLT word from
  `r12`, as GNU ld's stubs in `.glink` do, so that code of another module
  can call it. GNU ld gives a pointer to an IFUNC in data an `IRELATIVE`
  relocation of its own instead. lld uses the lazy-binding entry for a
  library's function and, up to version 20 at least, a stub that depends on
  `r2` for an IFUNC.
- **Several TOC pointers.** Small-model objects (`-mcmodel=small`) whose
  16-bit TOC offsets do not all reach from one TOC pointer are split into
  groups of at most 64 KiB, each with its own `.TOC.`, as in GNU ld; lld
  reports the overflow. Links that one TOC pointer serves, which are all
  those without small-model code, are not affected.
  - Medium-model objects always use the first TOC pointer; GNU ld puts
    them in the group of their neighbors in link order.
  - Calls between groups go through range-extension thunks that save `r2`
    and enter the callee at its global entry point, not GNU ld's
    TOC-adjusting stubs, and PLT call stubs address their slot
    PC-relatively. As in GNU ld, a call without a `nop` after it (a tail
    call) cannot reach another group.
  - A single object with more than 64 KiB of small-model TOC entries,
    most likely `ld -r` output, is an error, as in GNU ld, which does not
    split input files either. The message says so and suggests
    `-mcmodel=medium`.
  - `--no-multi-toc` allows only one TOC pointer, as in GNU ld; offsets
    that do not reach from it are errors.
- Under a linker script the linker's GOT entries, from which the TOC
  pointer counts, come before the first object's `.toc`, as the pointer
  could not reach it otherwise.
- Inline PLT calls (`-fno-plt`, `-mlongcall`) to a function of the output
  always become a `bl`, through a range-extension thunk when it is far;
  GNU ld keeps the indirect call when a `bl` may not reach. ELFv1 objects
  with such relocations are rejected (GCC emits them for ELFv2).
- In dynamic outputs, IFUNC `IRELATIVE` relocations go to `.rela.dyn`, as
  GNU ld does: glibc's loader does not apply them from `.rela.plt`.
- `.toc` goes into the output `.got`, as GNU ld's `elf64lppc` script does
  (`*(.got .toc)`), so both stay within ±32 KiB of the TOC pointer; lld
  keeps `.toc` a separate orphan. `.got` is 8-aligned, where GNU ld aligns
  it to 256.
- **Register save and restore routines** (`_savegpr0_*`, `_restgpr0_*`,
  `_savegpr1_*`, `_restgpr1_*`, `_savefpr_*`, `_restfpr_*`, `._savef*`,
  `._restf*`, `_savevr_*`, `_restvr_*`) are provided when called and not
  defined elsewhere, as by GNU ld (lld provides only the GPR ones). Each
  family is linked whole (at most 100 bytes), where GNU ld and lld start
  at the lowest entry called; the entry points are hidden weak functions,
  so an input that defines some of them keeps its own. An archive member
  defining them is preferred, as in lld, and a shared library's definition
  is used (lld and GNU ld define their own regardless).
- `R_PPC64_ADDR64_LOCAL` refers to this output's definition even of a
  preemptible symbol, so it becomes a relative relocation; against a
  symbol defined elsewhere it is an error. lld does not support it.
- `R_PPC64_GOT_DTPREL16_*` against a preemptible variable get an
  `R_PPC64_DTPREL64` for their GOT entry, as GNU ld gives them; lld
  writes the link-time offset.
- `R_PPC64_TOC` in position-independent output becomes a relative
  relocation of `.TOC.`; lld 20 writes `.TOC. + 0x8000`.
- `DT_PPC64_OPT` is in every dynamic output, as lld writes it, with
  `PPC64_OPT_MULTI_TOC` when there are several TOC pointers, or when
  PC-relative code calls through the PLT or a
  function that needs its TOC pointer; lld also sets it for PC-relative
  calls that only need a range-extension thunk. `PPC64_OPT_TLS` (GNU ld's
  `__tls_get_addr_opt`) is never set, so `--no-tls-get-addr-optimize` is
  accepted and changes nothing.
- **`--plt-localentry`** leaves out the save of the TOC pointer in calls to
  functions the shared library marks `localentry:0`, and sets
  `PPC64_OPT_LOCALENTRY`, as GNU ld does. The output is also marked
  `BIND_NOW`: glibc's lazy resolver changes `r2`, so GNU ld's output
  crashes on the first such call unless it is linked with `-z now`. GNU
  ld's warning about a glibc before 2.26 is not given. The option does
  nothing on ELFv1, as in GNU ld.
- `--plt-align`, `--plt-static-chain` and `--plt-thread-safe` work as on
  PowerPC64 BE (above); an ELFv2 stub has no static chain to load and needs
  no ordering, so the last two change nothing there, as in GNU ld.

## LoongArch64

- The default static IFUNC layout uses `.iplt` and `.rela.dyn` as GNU ld
  does. Startup relocations have zero `sh_info` and no `SHF_INFO_LINK`.
- As in lld, qld can rewrite adjacent initial-exec TLS instructions to
  local-exec even without `R_LARCH_RELAX` markers. In a PIE, GNU ld can
  keep a GOT load and `DF_STATIC_TLS` for such an input.
- The maximum page size is 64 KiB and the common one 16 KiB, as in GNU ld
  2.44 and later; older releases have 16 KiB for both. lld has 64 KiB and
  4 KiB.
- **Relaxation shrinks sections**, as lld does: the `nop`s that relaxed
  sequences leave are deleted, and `R_LARCH_ALIGN` padding is trimmed to
  `(2^n − 4) − needed`, or dropped entirely past its max-bytes limit.
- `-r` synthesizes `R_LARCH_ALIGN` before each input section that follows
  relaxable code, so a later relaxing link keeps the alignment, as lld does.
- **Range-extension thunks.** A `b`/`bl` (`R_LARCH_B26`) whose target is
  more than 128 MiB away goes through a thunk, `pcaddu18i $t0, …; jirl
  $zero, $t0, …`, which reaches ±128 GiB. lld (through 23) and GNU ld
  have no LoongArch thunks and report `relocation R_LARCH_B26 out of
  range` (GNU ld: `relocation truncated to fit`); mold inserts the same
  two instructions. The pools are the AArch64 ones (above): every 64 MiB
  of an output section, at its end, and right before an input section of
  64 MiB or more; a branch in the middle of an input section longer than
  256 MiB is still an error, which says so. Thunks clobber `$t0`, as the
  PLT header does, and have no symbols. Conditional branches
  (`R_LARCH_B16`/`B21`) get none, and neither does a target beyond a
  thunk's reach or one that is not word-aligned: those stay errors.
  Compilers reach farther with `-mcmodel=medium`, whose `pcaddu18i` +
  `jirl` calls never need a thunk and are relaxed to `bl` when in reach.
- lld 22 reserves an unused initial-exec GOT entry for each thread-local
  symbol in the extreme code model; lld 23 and qld do not. The comparison
  tests tolerate lld's extra entries but never qld's.
- **GOT relaxation:**
  - only adjacent instruction pairs are relaxed;
  - the GOT entry that becomes unused is dropped (lld keeps it);
  - `--no-relax` also turns GOT relaxation off.
- **Undefined weak branches:** a `b`/`bl` to an undefined weak symbol
  branches to itself.
- **`.got.plt[0]`** holds `_DYNAMIC`, where lld writes 0.

## ld64 flavor notes

- With `-dead_strip`, public dylib and bundle exports are roots after
  applying the export and unexport lists. Executables keep explicitly
  exported symbols and, with `-export_dynamic`, all visible exports.
  Exact names on an export list can extract archive members. Wildcard
  patterns (`*`, `?`, bracket classes) select definitions already loaded.
  An empty positive list exports no symbols.
- `-map FILE` lists the object files, segment and section addresses, and
  symbols of an image or relocatable object in ld64 text format.
  Dead-stripped symbols appear separately. A universal binary writes a
  complete map per slice in command-line architecture order to one file.
- `-t` prints loaded objects, archive members and dylibs in input order.
  `-why_load` (also `-whyload`) names the symbol or flag that loaded
  each archive member. Both describe the last native resolution pass,
  after any LTO, autolinking or Objective-C retries.
- With `-dead_strip`, `-why_live NAME` prints each matching live symbol
  and the referring symbols and file names on a shortest path back to
  a root. Local symbols are eligible. Repeat the option or use shell-style
  patterns to query several symbols in one traversal. Missing and stripped
  symbols produce no output. The option warns without `-dead_strip`.
- `--why-extract=FILE` and `--print-archive-stats=FILE` write the same
  tables as ELF. Only lazy native members of the selected architecture
  count. A universal link appends rows in requested slice order with
  one header. The library report also tags each row with its architecture.
- `--print-symbol-counts=FILE` reports global definitions and loaded
  members from the last native resolution pass in each slice. This
  report includes eager loads, including `-ObjC` and `-all_load`.
- `--print-dependencies` lists references between input sections before
  dead stripping, in the same tab-separated format as ELF. qld names
  sections by segment and section and prints an architecture comment
  at the start of each slice's table.
- `--print-map` sends the ld64 map to standard output. `--cref` adds a
  GNU-style cross-reference table per slice, or prints just the tables if
  no map was requested. These options also work with `-r`.
- `-print_statistics` and `--stats` print stage timings and the total time
  through report generation to standard error.
- `--time-trace[=FILE]` writes a JSON trace in the same format as ELF.
  The default name appends `.time-trace` to the output path.
  `--time-trace-granularity=US` sets a minimum stage length. The
  `link slices` interval includes all architectures of a universal link.
- `-dependency_info FILE` writes ld64 binary records. Each starts with a
  byte tag followed by a NUL-terminated string. The tags are `0x00` for the
  linker version, `0x10` for a disk input, `0x11` for a missing search
  candidate and `0x40` for the logical output path. A universal link
  combines the dependencies of all slices, sorted and deduplicated by path
  within each category. In-memory inputs and generated objects are omitted.
- Apple options use one dash (`-dylib`, `-framework Foo`, `-arch arm64`).
- Identical code folding is off by default (`-no_deduplicate` or
  `--icf=none`). On final links, `--icf=safe` considers local functions
  whose addresses are never taken. It preserves all external symbols,
  including private externs. `-deduplicate` and `--icf=all` also allow
  address-taken and global functions to share an address, which can
  change the result of function pointer comparisons. The last mode wins.
  `-verbose_deduplicate` or `--print-icf-sections` lists folded functions
  and the total bytes removed before padding.
  - qld needs `.subsections_via_symbols` and matching unwind information.
    It leaves weak definitions, alternate entries, functions with retained
    DWARF frames, personalities or exception tables, and objects with
    data-in-code records alone. It also leaves functions with subtractor
    pairs, authenticated pointer fields or local non-branch relocations
    separate. `-r` preserves function boundaries.
- `-arch` may be given several times. qld then links each architecture
  (in parallel) and writes a universal binary. This is an extension:
  ld-prime requires `lipo` for this.
- **Atomization** for `-dead_strip` follows lld: `N_ALT_ENTRY` symbols don't
  start atoms, and ld64's special handling of `L`/`l` labels is not
  reproduced (clang does not put those labels in the symbol table).
- Selecting `x86_64` from a universal input also accepts a lone `x86_64h`
  slice.
- `@file` arguments stay literal when no such file exists, so `@rpath/...`
  and `@executable_path/...` pass through.
- References to exported weak definitions bind through weak lookup, as ld64
  does. Implicit re-exports (a public sub-library such as `libc++abi` under
  `libc++`) are followed.
- `ZERO_AR_DATE` in the environment (read by the `qld` binary, not by a
  library link; the same holds for `LD_RUN_PATH` and `LD_LIBRARY_PATH`)
  zeroes the debug-map (`N_OSO`)
  timestamps.
- `-order_file` accepts ld64's syntax: one symbol per line, optional
  `arch:` and `object.o:` prefixes, `#` comments.
- Known differences:
  - unused CIEs in `__eh_frame` are dropped;
  - in legacy (`LC_DYLD_INFO_ONLY`) output, which binds stubs lazily as
    ld64's and lld's does (`__la_symbol_ptr`, `__stub_helper`,
    `dyld_stub_binder` and the lazy binding stream), the slots of weak
    definitions, bound at load time, come after the lazily bound ones;
  - `-bind_at_load` makes every stub load from `__got`, bound at load
    time, with no lazy binding sections and no reference to
    `dyld_stub_binder`. ld64 only sets `MH_BINDATLOAD`, which dyld ignores,
    and lld ignores the option.
- With `-dead_strip`, only undefined symbols that live code reaches are
  errors, as in ld64. Symbols named on the command line are always reported:
  the entry point, `-u`, and `-alias` targets.
- Objective-C:
  - Method lists are relative by default from macOS 11 / iOS 14, as in ld64
    and lld.
  - Category merging needs `-objc_category_merging`; it is off by default,
    as in lld.
- The compiler optimization level that clang passes to a linker named with
  `-fuse-ld=<path>` (`-O`, `-O<n>`, `-Os`, `-Oz`, `-Ofast`) is accepted and
  ignored. So are obsolete ld64 options: `-single_module`, `-prebind`,
  `-noprebind`, `-seglinkedit`.
- Relative `-L` and `-F` paths are not looked up under `-syslibroot`; only
  absolute ones are, as in ld64.
- Weak definitions marked "can be hidden" in every object are hidden, as in
  ld64 and lld.
- `-r` keeps `.subsections_via_symbols`, compact unwind, `__eh_frame`,
  linker options, data-in-code entries and linker optimization hints, and
  merges weak definitions and literals. ld64.lld has no `-r`; qld's output
  is compared with Apple's `ld -r` in CI.
- `-r` and visibility, as in ld64:
  - Globals the export lists (`-exported_symbol(s_list)`,
    `-unexported_symbol(s_list)`, `-no_exported_symbols`) leave out are
    treated as private externs: local symbols in the output, or private
    externs with `-keep_private_externs`. Common symbols always stay
    global, marked private extern. A name listed for export (not a
    wildcard) that is undefined or a private extern is an error, and takes
    its definition out of an archive. ld64 applies that error to wildcard
    matches too; qld lets wildcards select among the visible definitions.
  - Aliases of undefined symbols (`N_INDR`, which assemblers write for
    `.set _alias, _undefined`) are written through. When the target becomes
    a local symbol in the same `-r`, the alias is written as a second symbol
    at its address, because no later link could find the target by name
    (ld64 leaves a dangling alias).
  - `-alias` defines a strong global symbol, whatever its target is.
- In a final link, an `N_INDR` symbol is a second name of its target's
  definition with a visibility of its own, or, when a dylib defines the
  target, a re-export under another name (ld64.lld has no support for the
  latter). An alias of a private extern made with `-alias` is global, as in
  ld64; ld64.lld hides it.
- `-r` and debug information: as in ld64, DWARF sections are not copied.
  The output gets a STABS debug map (`N_OSO` and friends) naming the input
  objects, which a later link passes through, so `dsymutil` and debuggers
  read the DWARF from the original objects; those must still exist then.
  (Darwin assemblers write the offsets between DWARF sections without
  relocations, so concatenated DWARF sections would not be valid.) The
  map of a `-r` output has ld64's entries (`N_BNSYM`/`N_ENSYM` around the
  `N_FUN` pair, `N_GSYM` without an address); an image's own entries keep
  lld's form, and entries passed through keep the form they came in.
  ld64.lld ignores the STABS of its inputs, so it loses the debug map of a
  `-r` output.
- `-v` with inputs prints the version line, `Library search paths:` and
  `Framework search paths:` (the directories that exist) on standard error
  and then links, as ld64 and ld64.lld do. `-v` alone prints the version
  line on standard output and exits (ld64 writes it to standard error).
- `-init` is an error unless `-dylib`, as in ld64 (ld64.lld ignores it).
- `-force_flat_namespace` (executables only) and `-alias_list` are
  supported.
- arm64e: authenticated pointers keep their key, address diversity and
  discriminator; chained fixups use `DYLD_CHAINED_PTR_ARM64E` up to macOS 11
  and `_USERLAND24` from macOS 12, as ld64 chooses; imports go through
  `__auth_stubs`/`__auth_got`; `-no_fixup_chains` is an error. arm64e
  selector stubs use a plain `br`.
- arm64_32 (watchOS, 32-bit pointers):
  - `__PAGEZERO` is one 16 KiB page, as in lld.
  - The output is signed only with `-adhoc_codesign`, as in ld64 and lld;
    Xcode signs watchOS code itself.
  - Chained fixups (`DYLD_CHAINED_PTR_32`) are the default from watchOS 8,
    as in ld64; ld64.lld always writes rebase and bind opcodes. The format
    cannot reach pointer targets past 64 MiB: such a link is an error that
    suggests `-no_fixup_chains`.
  - A page whose pointers are more than 124 bytes apart gets several chains
    (`DYLD_CHAINED_PTR_START_MULTI`); no other data is made part of a chain.
  - ld64.lld (LLVM 20) drops the compact unwind entries of functions with a
    frame, writes the last lazy pointer over the start of the next section
    and has no selector stubs for this architecture. qld follows ld64
    there.
  - Without `-platform_version` or an object that names one, the platform
    is watchOS 5.
- Merged Objective-C categories keep the first category's slot in
  `__objc_catlist` (lld moves it first), and qld reuses existing selector
  references where lld makes new ones.
- **LTO** goes through the libLTO C API, as ld64 does, not through the GNU
  plugin API.
  - **Finding libLTO:** `-lto_library`, then the libLTO next to the clang
    that `xcrun` or `PATH` finds, then Xcode's.
  - **Options:** `-object_path_lto`, `-cache_path_lto`, the ThinLTO cache
    pruning options, `-mllvm`, `-mcpu` and `-flto-codegen-only` are honored.
  - **Differences from ld64:**
    - Dead stripping runs after LTO, not before, so references from native
      code that would have been stripped still keep their bitcode targets.
    - The LTO objects, and the native members of archives that held
      bitcode, are placed after the command-line inputs.
    - `-hidden-l` is not applied to archives containing bitcode (a warning
      says so).
    - `linkonce_odr unnamed_addr` symbols are not preserved in dylibs, as in
      lld.
    - A mix of ThinLTO and full-LTO modules is compiled as full LTO.
    - `-object_path_lto` gets an `.<arch>` suffix in multi-arch links.
    - LLVM reads `-mllvm` options once per process per libLTO.
    - ThinLTO errors inside LLVM end the process, because the C API cannot
      return them.
    - Bitcode reached only through `LC_LINKER_OPTION` auto-linking, or passed
      as an in-memory input, is not supported yet.
