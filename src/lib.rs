//! qld is a fast, parallel linker that accepts GNU ld, gold, lld and mold
//! command lines (and Apple ld64's), and can also be driven as a library.
//!
//! It links ELF, PE/COFF (MinGW flavor), Mach-O, AmigaOS Hunk and raw binary
//! output. What each format and architecture supports, and every intended
//! difference from GNU ld, is described in `docs/compatibility.md` in the
//! source repository.
//!
//! # Quick start
//!
//! Build [`LinkOptions`] by hand or from a command line ([`parse_gnu`]), and
//! call [`link`] or [`link_to_memory`]. Diagnostics go to a
//! [`DiagnosticSink`] of your choice.
//!
//! This links without touching the file system: a linker script that lives
//! in memory lays out four bytes of data, and the raw image (`--oformat
//! binary`) comes back as bytes.
//!
//! ```
//! use std::sync::Arc;
//!
//! use qld::args::OutputFormat;
//! use qld::diag::Collect;
//! use qld::{InputAttrs, InputKind, LinkOptions, MemoryFiles, OutputKind, Target};
//!
//! let script = "SECTIONS { .data 0x1000 : { LONG(0x646c71) } }"; // "qld\0"
//!
//! let mut options = LinkOptions::new();
//! options.kind = OutputKind::StaticExecutable; // -static
//! options.target = Some(Target::X86_64_LINUX); // -m elf_x86_64
//! options.output_format = Some(OutputFormat::Binary); // --oformat binary
//! options.output = Some("image.bin".into()); // only a name: nothing is written
//! // -T image.ld, served from memory rather than from the disk:
//! options.input_provider = Some(Arc::new(MemoryFiles::new().with("image.ld", script.as_bytes())));
//! options.push_input(InputKind::Script("image.ld".into()), InputAttrs::default());
//!
//! let diagnostics = Collect::new();
//! let image: Vec<u8> = qld::link_to_memory(&options, &diagnostics)?;
//!
//! assert_eq!(image, b"qld\0");
//! # Ok::<(), qld::Error>(())
//! ```
//!
//! An ordinary link names its inputs as files, most easily as the command
//! line a compiler driver would pass:
//!
//! ```no_run
//! use qld::diag::{Diagnostic, DiagnosticSink, Stderr};
//!
//! let argv = ["ld", "-static", "-o", "hello", "crt1.o", "hello.o", "-lc"];
//! if let qld::ParseOutcome::Link(parsed) = qld::parse_gnu(&argv)? {
//!     let diagnostics = Stderr::new(qld::PROGRAM_NAME);
//!     diagnostics.configure(parsed.options());
//!     // What parsing found to warn about (an unknown `-z` keyword, say).
//!     for warning in parsed.warnings() {
//!         diagnostics.emit(Diagnostic::warning(warning.as_str()));
//!     }
//!     let result = qld::link(parsed.options(), &diagnostics);
//!     diagnostics.flush();
//!     result?;
//! }
//! # Ok::<(), qld::Error>(())
//! ```
//!
//! # What a library link can do
//!
//! - **Inputs in memory.** [`InputKind::bytes`] passes one input as bytes;
//!   [`MemoryFiles`] (an [`InputProvider`]) serves files by path, ahead of
//!   the disk, which covers `-l` search, scripts and thin archive members.
//! - **Output in memory.** [`link_to_memory`] returns the image;
//!   [`OutputBuffer`] does the same for a link you run with [`link`].
//! - **Cancellation.** A [`CancelToken`] stops a link from another thread;
//!   the link returns [`Error::Cancelled`] and leaves no output behind.
//! - **Your thread pool.** Called inside [`rayon::ThreadPool::install`], a
//!   link runs in that pool as it is. Otherwise [`LinkOptions::threads`]
//!   sizes a pool for the link, and without either the link chooses.
//! - **No global state.** Several links can run at once in one process.
//!   The one exception is LTO through a GNU linker plugin (`-plugin`),
//!   whose C interface is process-wide.
//! - **Deterministic output**, whatever the thread count.
//!
//! A link built with [`LinkOptions::new`] is hermetic and silent: the
//! process never exits, nothing is written to its standard output or
//! standard error, and no environment variable is read.
//! [`LinkOptions::use_process_defaults`] opts into what the `qld` binary
//! does (the link map on standard output, `LD_LIBRARY_PATH` and its
//! relatives), and [`parse_gnu`] applies it, because it describes the link
//! the binary runs; [`parse_gnu_with`] does not.
//!
//! The `examples/` directory has complete programs: `link_argv`,
//! `in_memory`, `custom_sink`, `rayon_pool`, `cancel` and `link_map`.
//!
//! # Errors and diagnostics
//!
//! Only what stops a link is returned, as an [`Error`]. Everything a link
//! can report and continue past (undefined symbols, warnings, notes) goes to
//! the [`DiagnosticSink`], and a link that reported errors there returns
//! [`Error::Reported`]. [`diag::Collect`] stores diagnostics for you to
//! inspect, [`diag::Stderr`] renders them the way the binary does, and a
//! sink of your own implements one method.
//!
//! # Stability
//!
//! The documented API is this crate root and the modules [`args`],
//! [`diag`], [`error`] and [`target`]; semantic versioning covers exactly
//! that. Until 1.0 it can still change between minor versions.
//!
//! Structs and enums that will grow are `#[non_exhaustive]`: build
//! [`LinkOptions`] with [`LinkOptions::new`] and assign fields, build a
//! [`Diagnostic`] or a [`Target`] with its constructor, and give a `match`
//! on such an enum a wildcard arm. Adding a field or a variant is then a
//! minor change; changing a field's type or default is a major one. The
//! bytes a given link produces may change in a minor release (layout
//! improvements).
//!
//! Every other module (`elf`, `coff`, `macho`, `hunk`, `input`, `output`,
//! `symbols`, `passes`, `script`, `debug`, `demangle`, `hints`, `arch`,
//! `ids`, `plugin`) is public for qld's own tests and tools, hidden from
//! this documentation, and may change in any release. They follow the link
//! pipeline described in `docs/architecture.md`.
//!
//! # Features
//!
//! - `plugin` (default): LTO through the GNU linker plugin API. It is the
//!   only part of qld that uses FFI: it loads the plugin the compiler
//!   toolchain provides.

#![deny(unsafe_code)]

#[doc(hidden)]
pub mod arch;
pub mod args;
#[doc(hidden)]
pub mod coff;
#[doc(hidden)]
pub mod debug;
#[doc(hidden)]
pub mod demangle;
pub mod diag;
#[doc(hidden)]
pub mod elf;
pub mod error;
#[doc(hidden)]
pub mod hints;
#[doc(hidden)]
pub mod hunk;
#[doc(hidden)]
pub mod ids;
#[doc(hidden)]
pub mod input;
#[doc(hidden)]
pub mod macho;
#[doc(hidden)]
pub mod output;
#[doc(hidden)]
pub mod passes;
#[cfg(feature = "plugin")]
#[doc(hidden)]
pub mod plugin;
#[doc(hidden)]
pub mod script;
#[doc(hidden)]
pub mod symbols;
pub mod target;

pub use args::{
    CancelToken, InputAttrs, InputKind, InputSpec, LinkOptions, OutputBuffer, OutputKind,
    ParseOutcome, Parsed, TextOutput, parse_gnu, parse_gnu_with,
};
pub use diag::{Diagnostic, DiagnosticSink, Severity};
pub use error::{Error, Result};
pub use input::source::{InputProvider, MemoryFiles};
pub use script::ScriptError;
pub use target::{Architecture, BinaryFormat, Endianness, OperatingSystem, PointerWidth, Target};

/// Program name used to prefix diagnostics: what
/// [`diag::Stderr::new`] and [`Diagnostic::render`] are given by the `qld`
/// binary.
pub const PROGRAM_NAME: &str = "qld";

/// Version string, printed by `--version` and `-v`.
///
/// Build systems detect a GNU-compatible linker by looking for `GNU` in this
/// output, so the wording must not change. See `docs/compatibility.md`.
///
/// ```
/// let line = qld::version_line();
/// assert!(line.starts_with("qld "));
/// assert!(line.contains("GNU"));
/// ```
#[must_use]
pub fn version_line() -> String {
    format!(
        "qld {} (compatible with GNU linkers)",
        env!("CARGO_PKG_VERSION")
    )
}

/// Runs a link described by `options`.
///
/// With [`LinkOptions::threads`] (`--threads`), parallel stages run in a
/// rayon pool of that size, created for the duration of the link. Without
/// it, the format driver chooses: outside any pool the ELF driver sizes one
/// from the input, because small links run faster on few threads. To run in
/// a pool you already own, call `link` inside your pool's `install`: that
/// pool is then used as it is, whatever its size, and the driver creates
/// none of its own.
///
/// The output is written to [`LinkOptions::output`] (`a.out` when it is
/// `None`), or handed to [`LinkOptions::output_buffer`] when that is set. A
/// link that fails leaves no output file behind.
///
/// # Example
///
/// ```no_run
/// use qld::diag::Stderr;
///
/// let args = ["ld", "-o", "hello", "crt1.o", "hello.o", "-lc"];
/// if let qld::ParseOutcome::Link(parsed) = qld::parse_gnu(&args)? {
///     qld::link(parsed.options(), &Stderr::new(qld::PROGRAM_NAME))?;
/// }
/// # Ok::<(), qld::Error>(())
/// ```
///
/// Options built by hand, with the diagnostics kept for inspection:
///
/// ```no_run
/// use qld::diag::{Collect, Severity};
/// use qld::{InputAttrs, InputKind, LinkOptions, OutputKind};
///
/// let mut options = LinkOptions::new();
/// options.kind = OutputKind::Shared;
/// options.output = Some("libfoo.so".into());
/// options.soname = Some("libfoo.so.1".into());
/// options.push_input(InputKind::File("foo.o".into()), InputAttrs::default());
///
/// let diagnostics = Collect::new();
/// let result = qld::link(&options, &diagnostics);
/// for diagnostic in diagnostics.take_sorted() {
///     if diagnostic.severity >= Severity::Warning {
///         eprint!("{}", diagnostic.render("my-tool", false));
///     }
/// }
/// result?;
/// # Ok::<(), qld::Error>(())
/// ```
///
/// # Errors
///
/// Returns any fatal error from the link, including
/// [`Error::Unimplemented`] for targets and features not supported yet,
/// [`Error::Reported`] when errors were reported to `diagnostics`, and
/// [`Error::Cancelled`] when [`LinkOptions::cancel`] was cancelled.
pub fn link(options: &LinkOptions, diagnostics: &dyn DiagnosticSink) -> Result<()> {
    options.check_cancelled()?;
    let format = options.target.map(|target| target.format);
    if options.output_buffer.is_some()
        && !matches!(
            format,
            None | Some(BinaryFormat::Elf | BinaryFormat::Pe | BinaryFormat::MachO)
        )
    {
        return Err(Error::Unimplemented(format!(
            "in-memory output for {format:?} links"
        )));
    }
    let run = || match format {
        None | Some(BinaryFormat::Elf) => elf::link(options, diagnostics),
        Some(BinaryFormat::Pe) => coff::link(options, diagnostics),
        Some(BinaryFormat::MachO) => macho::link(options, diagnostics),
        Some(BinaryFormat::Hunk) => hunk::link(options, diagnostics),
        Some(format) => Err(Error::Unimplemented(format!(
            "{format:?} output as a link target"
        ))),
    };
    match options.threads {
        Some(threads) => rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .map_err(|error| Error::Internal(format!("cannot create thread pool: {error}")))?
            .install(run),
        None => run(),
    }
    .inspect(|()| options.output_complete())
}

/// Runs a link described by `options` and returns the output image instead
/// of writing [`LinkOptions::output`], which then only names the output.
///
/// This is [`link`] with a fresh [`OutputBuffer`] in
/// [`LinkOptions::output_buffer`]. Side outputs (`-Map`,
/// `--dependency-file`) are still written as files.
///
/// # Example
///
/// A command line run entirely in memory: the `-T` script comes from
/// [`MemoryFiles`], and the raw image (`--oformat binary`) comes back as
/// bytes.
///
/// ```
/// use std::sync::Arc;
///
/// use qld::diag::Collect;
/// use qld::{MemoryFiles, ParseOutcome};
///
/// let files = MemoryFiles::new().with(
///     "image.ld",
///     &b"SECTIONS { .data 0x1000 : { BYTE(1) BYTE(2) SHORT(0x0403) } }"[..],
/// );
/// let argv = ["ld", "-m", "elf_x86_64", "--oformat", "binary", "-T", "image.ld"];
/// let ParseOutcome::Link(parsed) = qld::parse_gnu(&argv)? else {
///     unreachable!("a link command line");
/// };
/// let mut options = parsed.into_options();
/// options.input_provider = Some(Arc::new(files));
///
/// let image = qld::link_to_memory(&options, &Collect::new())?;
/// assert_eq!(image, [1, 2, 3, 4]);
/// # Ok::<(), qld::Error>(())
/// ```
///
/// With real objects, the image is the executable or shared library; see
/// `examples/in_memory.rs`.
///
/// # Errors
///
/// As [`link`].
pub fn link_to_memory(options: &LinkOptions, diagnostics: &dyn DiagnosticSink) -> Result<Vec<u8>> {
    let buffer = OutputBuffer::new();
    let mut options = options.clone();
    options.output_buffer = Some(buffer.clone());
    link(&options, diagnostics)?;
    buffer
        .take()
        .ok_or_else(|| Error::Internal("the link driver wrote no in-memory output".into()))
}
