# Library API

The `qld` crate exposes the linker as a library for build tools, compilers,
JIT/AOT pipelines, test harnesses and packagers. The API can still change
between minor versions until 1.0. This document records its shape; the
rustdoc (`cargo doc --no-deps`) is the reference, and its examples run as
doctests.

**Status:**
- **Documented surface:** the crate root, `args`, `diag`, `error` and
  `target`. Every other module (`elf`, `coff`, `macho`, `hunk`, `input`,
  `output`, `symbols`, `passes`, `script`, `debug`, `demangle`, `hints`,
  `ids`, `plugin`) is `#[doc(hidden)]`: it is public for qld's own tests,
  and is not covered by semantic versioning. So are the items of `args`
  only the `qld` binary uses for `--fork` (`OutputCompleteHook`,
  `LinkOptions::{fork, exit_on_plugin_fatal, on_output_complete}`,
  `LinkOptions::output_complete`). What nothing outside the crate needs is
  crate-private: `arch`, `args::table`, `args::emulation`, the ld64
  option table and the response-file tokenizer. The crate docs' Stability
  section is the policy; it is summarized below.
- **One way to build options:** `LinkOptions::default()` is
  `LinkOptions::new()`.
- **Room to grow:** every struct and enum that will gain fields or variants
  is `#[non_exhaustive]`: `LinkOptions`, `InputSpec`, `InputAttrs`,
  `PeArgs`, `DarwinArgs`, `Diagnostic`, `Location`, `SourceLocation`,
  `LinkReport`, `LinkSection`, `StageTiming`, `ArchiveStats`, `ArchiveExtraction`,
  `Target`, `Error` and its struct variants (`Malformed`, `Io`,
  `Reported`), `ScriptError`, `ParseOutcome`, `Parsed` and the option
  enums. They are built with a constructor (`LinkOptions::new`,
  `Diagnostic::error`, `Location::file`, `Target::new`,
  `Error::reported`, `ScriptError::new`, …) and field assignment or
  builder methods, never with a struct literal, and a `match` on such an
  enum or variant has a wildcard arm or `..`. Every public enum is
  `#[non_exhaustive]` except `Endianness`, a closed set; the structs
  that stay exhaustive mirror a fixed encoding (`PlatformVersion`, `Arch`,
  `PackedVersion`) or hold no state (`FsReader`, `NoFiles`). `Error`'s
  tuple variants carry only a message and keep that shape.
- **Auto traits and derives are promises:** every public type is `Send`,
  `Sync` and `Unpin`; the traits callers implement (`DiagnosticSink`,
  `InputProvider`, `FileReader`) require `Send + Sync`, and a method added
  to one later has a default body. `Copy` stays on the plain values
  (`Target` and its parts, `Severity`, `Relation`, the data-free option
  enums, the flag structs, `PlatformVersion`, `Arch`, `PackedVersion`);
  `InputAttrs` and `InputFormat` are not `Copy`, so that they can hold
  text later. `UnwindSafe` is not promised.
- **Public dependencies:** only `std` and `rayon` (a link joins the rayon
  pool it is called in; re-exported as `qld::rayon`). `oscall`,
  `hashbrown` and `foldhash` appear nowhere in the API.
- **No hidden types in the option model:** the Mach-O `Arch` and
  `PackedVersion` that `DarwinArgs` holds are re-exported from `args`.
- **Parse results beside the options:** `ParseOutcome::Link` carries a
  `Parsed`: the `LinkOptions`, and the warnings and ignored options of the
  command line, which the caller reports (`Parsed::warnings`).
- **Sinks are one method:** `DiagnosticSink::emit`. `error_count` and
  `flush` have bodies.
- **Typed options:** ICF mode, orphan handling, section sorting, debug
  compression, start-stop visibility and `--oformat` are enums, not strings.
- **Hermetic by default:** a `LinkOptions::new()` link prints nothing and
  reads no environment variable. Map, `--cref`, `--trace`,
  `--print-dependencies` and `--time-trace=-` text goes to
  `LinkOptions::map_output`, stage timings (symbol resolution's included)
  to `LinkOptions::timing`, what `-v` asks of a Mach-O link and the late
  messages of an LTO plugin's threads to `LinkOptions::notice_output`, and
  `env_run_path`, `env_library_path`, `zero_ar_date` and `output_backing`
  carry what the `qld` binary reads from the environment.
  `LinkOptions::use_process_defaults()` is the documented opt-in, applied by
  `parse_gnu` and `parse_darwin` (not by `parse_gnu_with` /
  `parse_darwin_with`).
- **Threading:** a rayon pool you install is used as it is, whatever its
  size; the driver creates none of its own.
- **In-memory I/O and cancellation (ELF, PE and Mach-O):**
  - `InputKind::bytes(name, data)` passes an input as bytes. It is treated
    as a file of that name would be: `-b binary` (`InputAttrs::format`)
    applies to it, and a linker script passed this way is read like one
    named on the command line.
  - `MemoryFiles` / `InputProvider` (`LinkOptions::input_provider`) serve
    files by path, ahead of the disk. This covers `-l` search, scripts and
    thin archive members. The provider also supplies ELF version scripts,
    dynamic and export lists, ordering and retention files, PE module
    definitions and Mach-O order and export lists. Argument expansion,
    including response files, uses the parser's file reader.
    `--dependency-file` lists disk inputs, including external thin archive
    members and libraries discovered through `.deplibs`. Paths served from
    memory and temporary objects from LTO are omitted.
  - `link_to_memory` or `OutputBuffer` (`LinkOptions::output_buffer`) return
    the output image. With ELF `--separate-debug-file`, set
    `LinkOptions::separate_debug_buffer` to another `OutputBuffer` to
    capture the companion too. Otherwise the companion is written to its
    named path. Its basename goes into `.gnu_debuglink` in either case.
    On PE, set `options.pe.implib_buffer` and `options.pe.def_buffer` to
    capture an import library and a module definition. Request each with
    `options.pe.out_implib` or `options.pe.output_def` as usual. The logical
    filenames are used for archive members and symbols.
  - A `CancelToken` (`LinkOptions::cancel`) makes the link return
    `Error::Cancelled`, leaving no output behind.
  - One input list serves every format: the ld64 front end fills
    `LinkOptions::inputs` too, so `InputKind::Bytes` links on Mach-O.
- **Examples:** `examples/` has `link_argv`, `in_memory`, `custom_sink`,
  `rayon_pool`, `cancel` and `link_map`.
- **Review:** [tests/projects/api-review.md](../tests/projects/api-review.md)
  lists every public item, the semver policy, and the decisions still open
  before 1.0.
- **Pinned by tests:** `tests/api.rs` asserts at compile time that every
  public type stays `Send + Sync + Unpin` and keeps each standard trait it
  implements (`Clone`, `Copy`, `Debug`, `Default`, `Eq`, `Ord`, `Hash`,
  `Display`, `Error`), and exercises every constructor.

## Requirements

- **No global state.** Several links can run concurrently in one process.
  The only exception is LTO through the GNU plugin API, whose C interface is
  process-global; a second concurrent plugin link fails with an error.
- **No `process::exit`, no printing.** Errors are returned. Diagnostics go
  to a caller-supplied sink.
- **Caller-controlled threading.** Links run in the current rayon pool, so
  callers can wrap a link in their own `ThreadPool::install`.
- **Inputs and outputs can live in memory.** No temporary files are needed.
- **Cancellation.** A cancellation token is checked between pipeline stages
  and inside long parallel loops.
- **Same behavior as the CLI.** The binary is a thin wrapper around this
  crate. There are no CLI-only features.

## Sketch

The types below are defined in `src/args/`, `src/diag.rs` and
`src/input/source.rs`.

```rust
use qld::{InputAttrs, InputKind, LinkOptions, OutputKind};
use qld::diag::Collect;

// Parse a GNU-style command line, exactly as the `qld` binary does.
// The outcome is a link, `Help`, `Version`, or `Print`: text for the caller
// to print (`--verbose`, `--print-output-format`, `--print-sysroot`) and
// the link to run after it, if any. The library itself prints nothing.
let outcome = qld::parse_gnu(&["qld", "-o", "hello", "crt1.o", "hello.o", "-lc"])?;

// Or build the options programmatically.
let mut options = LinkOptions::new();
options.kind = OutputKind::Pie;
options.output = Some("hello".into());
options.search_paths.push("/usr/lib64".into());
options.gc_sections = true;
options.push_input(InputKind::File("crt1.o".into()), InputAttrs::default());
options.push_input(
    InputKind::bytes("hello.o", object_bytes), // in-memory input
    InputAttrs::default(),
);
options.push_input(InputKind::Library("c".into()), InputAttrs::default());

let diagnostics = Collect::new();
qld::link(&options, &diagnostics)?;          // writes `hello`
let image = qld::link_to_memory(&options, &diagnostics)?; // or returns it

// Fatal errors are returned; everything else is in the sink.
for diagnostic in diagnostics.take_sorted() {
    eprint!("{}", diagnostic.render("my-tool", false));
}
```

### Main types

| Type | Role |
| --- | --- |
| `LinkOptions` | All link options. Plain data, no I/O; built by hand or by an argv front end |
| `ParseOutcome` | What a command line asked for: a link (`Parsed`: the options, the parse warnings and the ignored options), help, the version, or text to print and then perhaps a link |
| `Target` | Format + architecture + endianness + pointer width + OS; `Target::new` or a constant |
| `InputKind` | `File`, `Library`, `LibraryExact`, `Framework`, `Script`, `JustSymbols`, or `Bytes` (a `PathBuf` name and an `Arc<[u8]>`) for in-memory inputs |
| `InputAttrs` | Positional state per input: whole-archive, as-needed, static-only, in-group, `-b` format, Mach-O load mode |
| `MemoryFiles`, `InputProvider` | Files served by path from memory, ahead of the disk |
| `OutputBuffer` | Receives the output image instead of the output file |
| `CancelToken` | Stops a link from another thread |
| `TextOutput` | Receives the link map, stage timings and notices, which are otherwise dropped |
| `DiagnosticSink` | Trait receiving each `Diagnostic` (severity, message, `Location`s, details, notes, order); `Collect` and `Stderr` implement it |
| `Error` | Non-exhaustive enum. Fatal errors only; warnings go to the sink |
| `args::LinkReport` | Output name and byte count, wall time, stage timings, dependencies and section map |
| `args::StageTiming` | Stage name and elapsed wall time |
| `args::ArchiveStats` | Member and extraction counts per occurrence of a lazy archive |
| `args::ArchiveExtraction` | Referring file, activated member and symbol name bytes |
| `args::LinkSection` | Section name, address, size, byte alignment and Mach-O slice and segment where applicable |

### Structured link reports

```rust
let (image, report) = options.link_to_memory_with_report(&diagnostics)?;
assert_eq!(report.output_size, image.len() as u64);
for section in &report.sections {
    println!("{:#x} {} {}", section.address, section.size,
             String::from_utf8_lossy(&section.name));
}
```

Use `options.link_with_report(&diagnostics)?` to write the configured
file or buffer. Both methods collect the report only for that call.
Concurrent calls may share options. A failed call returns the usual
error, and diagnostics still go to the supplied sink. An ordinary
`qld::link` or `qld::link_to_memory` allocates no recorder.

Section names retain their original bytes. The sections follow the link
map, including zero-fill sections, before splitting ELF debug information
or converting to a raw or Hunk image. The byte count covers the main
output only. In universal Mach-O links, sections follow the requested
architecture order. The slice work runs in parallel and is timed as one
interval. Stage names and boundaries vary by link and release.

`report.archives` includes even an unused lazy archive. Each entry in
`report.extractions` names a referencing input, the member it brought in
and the triggering symbol. Both lists are collected without requesting
side files. Members loaded by `--whole-archive`, `-force_load`,
`-all_load` or `-ObjC` are live from the start. Mach-O reports the
native resolution pass after LTO, in the requested architecture order.
The `arch` field distinguishes slices and is absent for ELF and COFF.
Darwin's `-t`, `-why_load` and `-why_live` use the same `map_output` sink as ELF
and COFF traces.

`report.symbol_counts` contains the rows of `--print-symbol-counts`
without requiring a side file. Match on `qld::args::SymbolCount::File`
for the number of global definitions offered and selected in each input,
or `SymbolCount::Archive` for the member total and number loaded. This
includes forced loads. Counts reflect the final symbol resolution pass
before garbage collection. A definition can therefore appear here even
if its section was removed from the output.

Dependencies follow the backend's dependency writer even when no
dependency file was requested. They are paths without make escaping.
In-memory inputs are excluded. Darwin also records missing library
search candidates. Explicit map, dependency and debug file requests
still apply. See [in_memory.rs](../examples/in_memory.rs) for a runnable
example.

### Extension points (post-1.0 candidates)

- Symbol resolution hooks for tools that inspect or override resolution
- Access to the final layout (addresses of symbols and sections) without
  writing an output, for tools that only need a map file or for incremental
  build systems
