//! argv front ends.
//!
//! [`parse_gnu`] selects the flavor from `argv[0]` or a leading `-flavor`,
//! expands `@response` files and then interprets the GNU ld / gold / lld /
//! mold command line using the option table in `crate::args::table`.
//!
//! The rules — single- versus double-dash long options, the `-o` exception,
//! joined and separate values, `-z` keywords, response files, `=`/`$SYSROOT`
//! prefixes, positional state, and the implemented/ignored/unsupported
//! policy — are specified in `docs/compatibility.md`.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::args::emulation;
use crate::args::options::{
    ArmOptions, ArmTarget2, CallGraphSort, Flavor, SectionGroup, SectionOrder, Stm32l4xxFix,
    Vfp11Fix,
};
use crate::args::options::{
    AutoImageBase, BuildId, ColorChoice, CompressSections, DebugCompression, FeatureMark,
    FunctionPad, GotType, HashStyle, IcfMode, InputAttrs, InputFormat, InputKind, LandingPads,
    LinkOptions, OrphanHandling, OutputFormat, OutputKind, ReportLevel, SortCommon, SortSection,
    UnresolvedSymbols, Visibility,
};
use crate::args::print::{self, PrintRequest};
use crate::args::response::{self, FileReader, FsReader};
use crate::args::table::{
    self, Action, ArgKind, ArmAction, DynFlag, OptionDef, PeAction, PeFlag, Status, ZAction, ZArg,
};
use crate::error::{Error, Result};

/// What a command line asked for.
///
/// More requests may be added: match with a wildcard arm.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ParseOutcome {
    /// Perform a link with these options; the [`Parsed`] also carries the
    /// warnings to report and the options that had no effect.
    Link(Box<Parsed>),
    /// Print usage and exit successfully.
    Help,
    /// Print the version line and exit successfully.
    Version,
    /// Print [`PrintRequest::text`] to standard output, then perform the
    /// link [`PrintRequest::into_link`] returns, or exit successfully when
    /// it returns none (`--print-sysroot`, `--print-output-format`,
    /// `--verbose`).
    Print(Box<PrintRequest>),
}

/// A command line that asks for a link: the options, and what parsing
/// found to report.
///
/// The warnings and the ignored options are results of parsing, not
/// options of the link, so they are kept beside the [`LinkOptions`] rather
/// than in them. A caller reports [`warnings`](Self::warnings) to its
/// diagnostic sink before it links, as the `qld` binary does; `-w` and
/// `--fatal-warnings` apply to them as to link-time warnings when the sink
/// was [configured](crate::diag::Stderr::configure) from the options.
///
/// ```
/// use qld::args::{NoFiles, ParseOutcome, parse_gnu_with};
///
/// let argv = ["ld", "-z", "no-such-keyword", "--no-keep-memory", "a.o"];
/// let ParseOutcome::Link(parsed) = parse_gnu_with(&argv, &NoFiles)? else {
///     unreachable!("a link command line");
/// };
/// assert_eq!(parsed.warnings(), ["-z no-such-keyword ignored"]);
/// assert_eq!(parsed.ignored(), ["--no-keep-memory"]);
/// assert_eq!(parsed.options().inputs.len(), 1);
/// let options = parsed.into_options();
/// # let _ = options;
/// # Ok::<(), qld::Error>(())
/// ```
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Parsed {
    pub(crate) options: LinkOptions,
    pub(crate) warnings: Vec<String>,
    pub(crate) ignored: Vec<OsString>,
}

impl Parsed {
    /// Wraps options built by hand, with nothing to report.
    #[must_use]
    pub fn new(options: LinkOptions) -> Self {
        Self {
            options,
            warnings: Vec::new(),
            ignored: Vec::new(),
        }
    }

    /// The options of the link.
    #[must_use]
    pub fn options(&self) -> &LinkOptions {
        &self.options
    }

    /// The options of the link, to change before linking (an
    /// [`input_provider`](LinkOptions::input_provider), say).
    pub fn options_mut(&mut self) -> &mut LinkOptions {
        &mut self.options
    }

    /// The options of the link, dropping the warnings and the ignored
    /// options.
    #[must_use]
    pub fn into_options(self) -> LinkOptions {
        self.options
    }

    /// Warnings produced while parsing the command line (for example an
    /// unknown `-z` keyword), in command-line order, for the caller to
    /// report.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Options that were recognized but have no effect, in command-line
    /// order: the option, then its value when it was a separate argument.
    #[must_use]
    pub fn ignored(&self) -> &[OsString] {
        &self.ignored
    }
}

/// Parses a GNU ld / gold / lld / mold command line.
///
/// `args` includes `argv[0]`, which also selects the flavor when it is a name
/// such as `ld64.qld` (see [`select_flavor`]). Response files are read with
/// [`std::fs::read`]; use [`parse_gnu_with`] to supply them another way.
///
/// The options describe a link run the way the `qld` binary runs one:
/// [`LinkOptions::use_process_defaults`] is applied, so the link map goes to
/// standard output and `LD_LIBRARY_PATH` and the other variables GNU ld
/// reads are taken from the environment. [`parse_gnu_with`] parses the same
/// command line into a hermetic, silent link.
///
/// Warnings found while parsing, such as unknown `-z` keywords, are returned
/// in [`Parsed::warnings`] for the caller to report.
///
/// # Example
///
/// What the `qld` binary does with its arguments, in outline:
///
/// ```no_run
/// use qld::diag::{Diagnostic, DiagnosticSink, Stderr};
/// use qld::ParseOutcome;
///
/// let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
/// let diagnostics = Stderr::new(qld::PROGRAM_NAME);
/// match qld::parse_gnu(&args)? {
///     ParseOutcome::Link(parsed) => {
///         diagnostics.configure(parsed.options());
///         for warning in parsed.warnings() {
///             diagnostics.emit(Diagnostic::warning(warning.as_str()));
///         }
///         qld::link(parsed.options(), &diagnostics)?;
///     }
///     ParseOutcome::Help => {
///         let (flavor, _) = qld::args::select_flavor(&args)?;
///         print!("{}", qld::args::usage_for(flavor));
///     }
///     ParseOutcome::Version => println!("{}", qld::version_line()),
///     ParseOutcome::Print(request) => {
///         use std::io::Write as _;
///         std::io::stdout().write_all(&request.text()?)?;
///         if let Some(parsed) = request.into_link() {
///             qld::link(parsed.options(), &diagnostics)?;
///         }
///     }
///     // `ParseOutcome` is non-exhaustive.
///     _ => {}
/// }
/// # Ok::<(), qld::Error>(())
/// ```
///
/// The outcome can be inspected without linking anything:
///
/// ```
/// use qld::{OutputKind, ParseOutcome};
///
/// let args = ["ld", "-shared", "-soname", "libfoo.so.1", "-o", "libfoo.so", "foo.o"];
/// let ParseOutcome::Link(parsed) = qld::parse_gnu(&args)? else {
///     unreachable!("a link command line");
/// };
/// let options = parsed.options();
/// assert_eq!(options.kind, OutputKind::Shared);
/// assert_eq!(options.soname.as_deref(), Some("libfoo.so.1"));
/// assert_eq!(options.output_path(), std::path::Path::new("libfoo.so"));
///
/// assert!(matches!(qld::parse_gnu(&["ld", "--version"])?, ParseOutcome::Version));
/// assert!(matches!(
///     qld::parse_gnu(&["ld", "--no-such-option"]),
///     Err(qld::Error::Option(_)),
/// ));
/// # Ok::<(), qld::Error>(())
/// ```
///
/// # Errors
///
/// Returns [`Error::Option`] for an unknown, unsupported or malformed option,
/// [`Error::Io`] for an unreadable response file, and
/// [`Error::Unimplemented`] for a flavor qld does not parse yet.
pub fn parse_gnu<S: AsRef<OsStr>>(args: &[S]) -> Result<ParseOutcome> {
    process_defaults(parse_gnu_with(args, &FsReader)?)
}

/// Applies [`LinkOptions::use_process_defaults`] to a parsed link, which is
/// what makes [`parse_gnu`] and [`parse_darwin`] describe the binary's link
/// rather than a hermetic one.
fn process_defaults(outcome: ParseOutcome) -> Result<ParseOutcome> {
    Ok(match outcome {
        ParseOutcome::Link(mut parsed) => {
            parsed.options.use_process_defaults();
            ParseOutcome::Link(parsed)
        }
        ParseOutcome::Print(mut request) => {
            request.options_mut().use_process_defaults();
            ParseOutcome::Print(request)
        }
        other => other,
    })
}

/// Like [`parse_gnu`], but reads `@response` files through `reader`.
///
/// The `-T` scripts are read through it too, when neither `-m` nor
/// `--oformat` chose the output, to see whether an `OUTPUT_FORMAT` selects
/// PE. This performs no other I/O, so it is suitable for hermetic tests, and
/// the options it returns describe a hermetic, silent link
/// ([`LinkOptions::use_process_defaults`] is not applied).
///
/// # Example
///
/// A response file served from memory:
///
/// ```
/// use std::path::Path;
///
/// use qld::args::{FileReader, ParseOutcome, parse_gnu_with};
///
/// struct OneFile;
///
/// impl FileReader for OneFile {
///     fn read_file(&self, path: &Path) -> std::io::Result<Vec<u8>> {
///         if path == Path::new("link.rsp") {
///             Ok(b"-o out --gc-sections a.o".to_vec())
///         } else {
///             Err(std::io::ErrorKind::NotFound.into())
///         }
///     }
/// }
///
/// let ParseOutcome::Link(parsed) = parse_gnu_with(&["ld", "@link.rsp"], &OneFile)? else {
///     unreachable!("a link command line");
/// };
/// let options = parsed.options();
/// assert!(options.gc_sections);
/// assert_eq!(options.inputs.len(), 1);
/// # Ok::<(), qld::Error>(())
/// ```
///
/// # Errors
///
/// As for [`parse_gnu`].
pub fn parse_gnu_with<S: AsRef<OsStr>>(
    args: &[S],
    reader: &dyn FileReader,
) -> Result<ParseOutcome> {
    let (flavor, first) = select_flavor(args)?;
    match flavor {
        Flavor::Darwin => parse_darwin_with(args, reader),
        Flavor::Gnu => {
            let raw: Vec<Vec<u8>> = args
                .get(first..)
                .unwrap_or_default()
                .iter()
                .map(|arg| arg.as_ref().as_encoded_bytes().to_vec())
                .collect();
            let quoting = response::quoting_from_args(&raw)?;
            let expanded = response::expand(raw, reader, quoting)?;
            let mut outcome = GnuParser::new().run(expanded)?;
            select_script_format(&mut outcome, reader);
            Ok(outcome)
        }
    }
}

/// `OUTPUT_FORMAT(pei-x86-64)` and the other PE names in a `-T` script
/// select PE output as `--oformat` does, when neither `-m` nor `--oformat`
/// chose the output: the scripts are read here, through `reader`, because
/// the target decides which driver links. A script with nothing else in it
/// has then done its work and leaves the inputs (the PE driver takes no
/// linker script).
fn select_script_format(outcome: &mut ParseOutcome, reader: &dyn FileReader) {
    let options = match outcome {
        ParseOutcome::Link(parsed) => parsed.options(),
        ParseOutcome::Print(request) => request.options(),
        _ => return,
    };
    if options.target.is_some() || options.output_format.is_some() {
        return;
    }
    if !options
        .inputs
        .iter()
        .any(|input| matches!(input.kind, InputKind::Script(_)))
    {
        return;
    }
    let Some(found) = print::script_format(options, reader) else {
        return;
    };
    let Some(target) = emulation::pe_for_bfd_name(found.format.name()) else {
        return;
    };
    match outcome {
        ParseOutcome::Link(parsed) => {
            parsed.options.target = Some(target);
            print::drop_scripts(&mut parsed.options, &found.format_only);
        }
        ParseOutcome::Print(request) => {
            request.options_mut().target = Some(target);
            request.consume_scripts(found.format_only);
        }
        _ => {}
    }
}

/// Parses an Apple ld64 command line.
///
/// `args` includes `argv[0]` (and may start with `-flavor darwin`).
/// Response files and `-filelist` files are read with [`std::fs::read`];
/// see [`crate::args::darwin`] for the option table. As in [`parse_gnu`],
/// the options carry [`LinkOptions::use_process_defaults`].
///
/// # Errors
///
/// Returns [`Error::Option`] for unknown, unsupported or malformed options
/// and [`Error::Io`] for unreadable response files.
pub fn parse_darwin<S: AsRef<OsStr>>(args: &[S]) -> Result<ParseOutcome> {
    process_defaults(parse_darwin_with(args, &FsReader)?)
}

/// Like [`parse_darwin`], but reads `@response` and `-filelist` files through
/// `reader`.
///
/// # Errors
///
/// As for [`parse_darwin`].
pub fn parse_darwin_with<S: AsRef<OsStr>>(
    args: &[S],
    reader: &dyn FileReader,
) -> Result<ParseOutcome> {
    let first = match args.get(1) {
        Some(arg) if arg.as_ref() == "-flavor" => 3,
        _ => 1,
    };
    let rest: Vec<&OsStr> = args
        .get(first..)
        .unwrap_or_default()
        .iter()
        .map(AsRef::as_ref)
        .collect();
    crate::args::darwin::parse(&rest, reader)
}

/// Chooses the command-line flavor.
///
/// An explicit `-flavor <name>` as the first argument wins; then the basename
/// of `argv[0]` (`ld64`, `ld64.*` select Darwin); then GNU. Returns the flavor
/// and the index of the first argument after `argv[0]` and any `-flavor`.
///
/// # Errors
///
/// Returns [`Error::Option`] for an unknown `-flavor` value, and
/// [`Error::Unimplemented`] for the MSVC (`link`, `lld-link`) and wasm
/// flavors.
pub fn select_flavor<S: AsRef<OsStr>>(args: &[S]) -> Result<(Flavor, usize)> {
    if let Some(first) = args.get(1)
        && first.as_ref() == "-flavor"
    {
        let Some(name) = args.get(2) else {
            return Err(Error::Option("missing argument to -flavor".into()));
        };
        let flavor = match name.as_ref().to_str() {
            Some("gnu" | "ld" | "elf") => Flavor::Gnu,
            Some("darwin" | "ld64" | "darwinnew") => Flavor::Darwin,
            Some("link" | "lld-link" | "msvc") => return Err(msvc_unimplemented()),
            Some("wasm" | "wasm-ld") => return Err(wasm_unimplemented()),
            _ => {
                return Err(Error::Option(format!(
                    "unknown flavor: {}",
                    name.as_ref().to_string_lossy()
                )));
            }
        };
        return Ok((flavor, 3));
    }

    let Some(argv0) = args.first() else {
        return Ok((Flavor::Gnu, 1));
    };
    let base = Path::new(argv0.as_ref())
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    if base == "ld64" || base.starts_with("ld64.") {
        return Ok((Flavor::Darwin, 1));
    }
    if base == "lld-link" || base == "link" {
        return Err(msvc_unimplemented());
    }
    if base == "wasm-ld" {
        return Err(wasm_unimplemented());
    }
    Ok((Flavor::Gnu, 1))
}

fn msvc_unimplemented() -> Error {
    Error::Unimplemented("the link.exe / lld-link command line (not scheduled)".into())
}

fn wasm_unimplemented() -> Error {
    Error::Unimplemented("the wasm-ld command line (not scheduled)".into())
}

/// Returns the help text of the command line that `flavor` stands for: the
/// `-help` text of ld64's options for [`Flavor::Darwin`], and [`usage`] for
/// the others.
///
/// [`ParseOutcome::Help`] does not say which command line asked;
/// [`select_flavor`] does.
///
/// ```
/// use qld::args::{select_flavor, usage_for};
///
/// let (flavor, _) = select_flavor(&["ld64.qld", "-help"])?;
/// assert!(usage_for(flavor).contains("-platform_version"));
/// # Ok::<(), qld::Error>(())
/// ```
#[must_use]
pub fn usage_for(flavor: Flavor) -> String {
    match flavor {
        Flavor::Darwin => super::darwin::darwin_usage(),
        _ => usage(),
    }
}

/// Returns the GNU `--help` text: every implemented option and `-z`
/// keyword. See [`usage_for`] for the other command lines.
#[must_use]
pub fn usage() -> String {
    let mut text = format!(
        "Usage: qld [options] file...\n\
         \n\
         qld is a linker compatible with the GNU ld, gold, lld and mold command lines.\n\
         This is {version}.\n\
         \n\
         Multi-letter options take one or two dashes, except those starting with\n\
         'o', which need two. Options not listed here are either accepted and\n\
         ignored because they have no effect for qld, or rejected with an error.\n\
         \n\
         Options:\n",
        version = crate::version_line()
    );
    for def in table::GNU_OPTIONS {
        if def.status != Status::Implemented || def.help.is_empty() {
            continue;
        }
        let mut spellings = vec![spell(def)];
        spellings.extend(
            table::GNU_OPTIONS
                .iter()
                .filter(|other| {
                    other.status == Status::Implemented
                        && other.help.is_empty()
                        && other.action == def.action
                })
                .map(spell),
        );
        let mut left = spellings.join(", ");
        if !def.meta.is_empty() {
            match def.arg {
                ArgKind::OptionalValue => left.push_str(&format!("[={}]", def.meta)),
                ArgKind::EqualsValue => left.push_str(&format!("={}", def.meta)),
                ArgKind::JoinedValue => left.push_str(def.meta),
                _ => left.push_str(&format!(" {}", def.meta)),
            }
        }
        push_help_line(&mut text, &left, def.help);
    }
    text.push_str("\n-z keywords:\n");
    for keyword in table::Z_KEYWORDS {
        if keyword.status != Status::Implemented {
            continue;
        }
        let left = match keyword.arg {
            ZArg::Flag => format!("-z {}", keyword.name),
            ZArg::Value => format!("-z {}=VALUE", keyword.name),
        };
        push_help_line(&mut text, &left, keyword.help);
    }
    text.push_str("\n  @FILE                       Read options from FILE\n");
    // libtool decides whether the linker can build shared libraries by
    // looking for ": supported targets:.* elf" in `ld --help`. List only what
    // qld links.
    text.push_str(
        "qld: supported targets: elf64-x86-64 elf32-x86-64 elf32-i386 \
         elf64-littleaarch64 elf32-littlearm elf64-littleriscv elf32-littleriscv \
         elf64-powerpcle elf64-powerpc elf64-loongarch elf64-s390 elf32-m68k \
         pei-x86-64 pei-i386 pei-aarch64-little\n",
    );
    text.push_str(
        "qld: supported emulations: elf_x86_64 elf32_x86_64 elf_i386 \
         aarch64linux armelf_linux_eabi elf64lriscv elf32lriscv elf64lppc elf64ppc \
         elf64loongarch elf64_s390 m68kelf i386pep i386pe arm64pe arm64ecpe \
         arm64xpe\n",
    );
    text
}

fn push_help_line(text: &mut String, left: &str, help: &str) {
    const COLUMN: usize = 30;
    if left.len() + 2 < COLUMN {
        text.push_str(&format!("  {left:<width$}{help}\n", width = COLUMN - 2));
    } else {
        text.push_str(&format!("  {left}\n{:COLUMN$}{help}\n", ""));
    }
}

/// How an option is conventionally written in documentation.
fn spell(def: &OptionDef) -> String {
    const SINGLE_DASH: &[&str] = &[
        "soname",
        "rpath",
        "rpath-link",
        "dynamic-linker",
        "static",
        "shared",
        "pie",
        "no-pie",
        "plugin",
        "plugin-opt",
        "init",
        "fini",
        "nostdlib",
        "dT",
        "dn",
        "dy",
        "dc",
        "dp",
        "call_shared",
        "non_shared",
    ];
    let name = def.name;
    let single = name.len() == 1
        || name.starts_with(|c: char| c.is_ascii_uppercase())
        || SINGLE_DASH.contains(&name);
    if single {
        format!("-{name}")
    } else {
        format!("--{name}")
    }
}

/// Converts argument bytes back to an `OsString`, losslessly on Unix.
pub(crate) fn bytes_to_os(bytes: Vec<u8>) -> OsString {
    #[cfg(any(unix, target_os = "fullrust"))]
    {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(bytes)
    }
    #[cfg(not(any(unix, target_os = "fullrust")))]
    {
        match String::from_utf8(bytes) {
            Ok(text) => OsString::from(text),
            Err(error) => OsString::from(String::from_utf8_lossy(error.as_bytes()).into_owned()),
        }
    }
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A matched option and its value.
struct Matched {
    def: &'static OptionDef,
    /// The option as written, without its value (`--soname`, `-l`).
    spelling: String,
    value: Option<Vec<u8>>,
    /// Whether the value was taken from the following argument.
    separate: bool,
}

/// Preserve the original spelling and separate values. Replay supplies
/// its own output path and input substitutions. Do not rewrite reports
/// at their original locations or recursively create the same archive.
fn replay_option(out: &mut Vec<Vec<u8>>, arg: &[u8], m: &Matched) {
    match m.def.action {
        Action::Reproduce
        | Action::ShuffleSections
        | Action::ReverseSections
        | Action::Output
        | Action::RemapInputs
        | Action::RemapInputsFile
        | Action::Chroot
        | Action::RspQuoting
        | Action::MapFile
        | Action::DependencyFile
        | Action::PrintSymbolOrder
        | Action::TimeTrace
        | Action::WhyExtract
        | Action::PrintArchiveStats
        | Action::PrintSymbolCounts
        | Action::Pe(PeAction::OutImplib | PeAction::OutputDef | PeAction::BaseFile) => {}
        Action::SeparateDebugFile(true) => out.push(b"--separate-debug-file".to_vec()),
        _ => {
            out.push(arg.to_vec());
            if m.separate
                && let Some(value) = &m.value
            {
                out.push(value.clone());
            }
        }
    }
}

/// The value of a `-z *-report=` keyword.
fn report_level(value: &str) -> Option<ReportLevel> {
    Some(match value {
        "none" => ReportLevel::None,
        "warning" => ReportLevel::Warning,
        "error" => ReportLevel::Error,
        _ => return None,
    })
}

struct GnuParser {
    options: LinkOptions,
    /// [`Parsed::warnings`].
    warnings: Vec<String>,
    /// [`Parsed::ignored`].
    ignored: Vec<OsString>,
    attrs: InputAttrs,
    saved: Vec<InputAttrs>,
    /// `--time-trace-granularity`, which alone writes no trace.
    time_trace_granularity: Option<u64>,
    /// Resolve mold's --repro after the last -o has been parsed.
    auto_repro: bool,
    /// The number of the last [`InputAttrs::group`].
    groups: u32,
    shared: bool,
    pie: Option<bool>,
    relocatable: bool,
    /// `--print-output-format`.
    print_output_format: bool,
    /// What `--print-sysroot` prints for this command line.
    sysroot: Vec<u8>,
}

impl GnuParser {
    fn new() -> Self {
        Self {
            options: LinkOptions::new(),
            warnings: Vec::new(),
            ignored: Vec::new(),
            attrs: InputAttrs::default(),
            saved: Vec::new(),
            time_trace_granularity: None,
            auto_repro: false,
            groups: 0,
            shared: false,
            pie: None,
            relocatable: false,
            print_output_format: false,
            sysroot: Vec::new(),
        }
    }

    /// Before `--start-group` or `--start-lib` takes effect: one inside the
    /// other starts no new [`InputAttrs::group`].
    fn enter_group(&mut self) {
        if !self.attrs.in_group && !self.attrs.lazy {
            self.groups = self.groups.saturating_add(1);
            self.attrs.group = self.groups;
        }
    }

    /// After `--end-group` or `--end-lib` took effect.
    fn leave_group(&mut self) {
        if !self.attrs.in_group && !self.attrs.lazy {
            self.attrs.group = 0;
        }
    }

    fn run(mut self, args: Vec<Vec<u8>>) -> Result<ParseOutcome> {
        // GNU ld finds the sysroot before it parses anything.
        self.sysroot = print::sysroot_text(&args);
        // Retain the expanded argv only for a requested reproducer. Use
        // the normal option matcher to distinguish option values (including
        // positional-looking values) from filenames and flags.
        let mut replay = args
            .iter()
            .any(|arg| arg.starts_with(b"--repro") || arg.starts_with(b"-repro"))
            .then(Vec::new);
        let mut args = args.into_iter();
        let mut only_inputs = false;
        while let Some(arg) = args.next() {
            if only_inputs || arg == b"--" || arg.len() < 2 || !arg.starts_with(b"-") {
                if let Some(words) = &mut replay {
                    words.push(arg.clone());
                }
                if !only_inputs && arg == b"--" {
                    only_inputs = true;
                } else {
                    self.push_file(arg)?;
                }
                continue;
            }
            let matched = match_option(&arg, &mut args)?;
            if let Some(words) = &mut replay {
                replay_option(words, &arg, &matched);
            }
            match matched.def.status {
                Status::Implemented => {
                    if let Some(outcome) = self.apply(&matched)? {
                        return Ok(outcome);
                    }
                }
                Status::Ignored => {
                    let value = matched.value.filter(|_| matched.separate);
                    self.ignored.push(bytes_to_os(arg));
                    if let Some(value) = value {
                        self.ignored.push(bytes_to_os(value));
                    }
                }
                Status::Unsupported(why) => {
                    return Err(Error::Option(format!(
                        "unsupported option: {} ({why})",
                        matched.spelling
                    )));
                }
            }
        }
        if self.auto_repro {
            let mut archive = self.options.output_path().into_os_string();
            archive.push(".repro.tar");
            self.options.reproduce = Some(archive.into());
        }
        if self.options.reproduce.is_some() {
            self.options.reproduce_args = replay.map(Into::into);
        }
        self.finish()
    }

    /// Records a positional input.
    ///
    /// A file named `*.def` is a module-definition file rather than an
    /// object, as in GNU ld's PE emulations: it names the exports and the
    /// DLL, so it is kept aside instead of being handed to the input reader.
    fn push_file(&mut self, arg: Vec<u8>) -> Result<()> {
        let path = PathBuf::from(bytes_to_os(arg));
        if is_def_file(&path) {
            if let Some(first) = &self.options.pe.def_file {
                return Err(Error::Option(format!(
                    "only one .def file may be given: {} and {}",
                    first.display(),
                    path.display()
                )));
            }
            self.options.pe.def_file = Some(path);
            return Ok(());
        }
        self.options
            .push_input(InputKind::File(path), self.attrs.clone());
        Ok(())
    }

    fn finish(mut self) -> Result<ParseOutcome> {
        if let (Some(trace), Some(granularity)) =
            (&mut self.options.time_trace, self.time_trace_granularity)
        {
            trace.granularity = granularity;
        }
        let prints = self.print_output_format || self.options.verbose;
        // Scripts count as inputs here, but not for GNU ld, which exits
        // after printing when no file is to be linked.
        let links = self
            .options
            .inputs
            .iter()
            .any(|input| !matches!(input.kind, InputKind::Script(_)));
        if self.options.inputs.is_empty() && !prints {
            return Err(Error::Option("no input files".into()));
        }
        let static_at_end = self.attrs.static_only;
        self.options.kind = if self.relocatable {
            if self.shared {
                return Err(Error::Option(
                    "-r and -shared may not be used together".into(),
                ));
            }
            if self.pie == Some(true) {
                return Err(Error::Option("-r and -pie may not be used together".into()));
            }
            OutputKind::Relocatable
        } else if self.shared {
            OutputKind::Shared
        } else if self.pie == Some(true) {
            if static_at_end || self.options.no_dynamic_linker {
                OutputKind::StaticPie
            } else {
                OutputKind::Pie
            }
        } else if static_at_end {
            OutputKind::StaticExecutable
        } else {
            OutputKind::Executable
        };
        if self.options.no_define_common && self.options.kind != OutputKind::Shared {
            return Err(Error::Option(
                "--no-define-common may not be used without -shared".into(),
            ));
        }
        let aarch64 = self.options.aarch64;
        if aarch64.memtag_mode.is_none() && (aarch64.memtag_stack || aarch64.memtag_heap) {
            let option = if aarch64.memtag_stack {
                "stack"
            } else {
                "heap"
            };
            self.warnings.push(format!(
                "--android-memtag-mode is unspecified, leaving --android-memtag-{option} a no-op"
            ));
        }
        if let Some(symbol) = &self.options.arm.thumb_entry
            && let Some(entry) = self.options.entry.replace(symbol.clone())
        {
            self.warnings.push(format!(
                "'--thumb-entry {symbol}' is overriding '-e {entry}'"
            ));
        }
        // `--oformat pe-i386` and its relatives select PE output when no
        // `-m` chose an emulation; with one, the PE driver checks that the
        // two agree.
        if self.options.target.is_none()
            && let Some(format) = &self.options.output_format
            && let Some(target) = emulation::pe_for_bfd_name(format.name())
        {
            self.options.target = Some(target);
        }
        let format = self.options.target.map(|t| t.format);
        if let Some(format) = format.filter(|f| *f != crate::target::BinaryFormat::Elf) {
            let given = if !self.options.section_order.is_empty() {
                Some("--section-order")
            } else {
                let physical = self.options.physical_image_base;
                physical.map(|_| "--physical-image-base")
            };
            if let Some(option) = given {
                return Err(Error::Option(format!(
                    "{option} is for ELF output only, not {format:?}"
                )));
            }
        }
        let parsed = Parsed {
            options: self.options,
            warnings: self.warnings,
            ignored: self.ignored,
        };
        if prints {
            return Ok(ParseOutcome::Print(Box::new(PrintRequest::new(
                parsed,
                self.print_output_format,
                links,
            ))));
        }
        Ok(ParseOutcome::Link(Box::new(parsed)))
    }

    #[allow(clippy::too_many_lines)]
    fn apply(&mut self, m: &Matched) -> Result<Option<ParseOutcome>> {
        let o = &mut self.options;
        match m.def.action {
            Action::None | Action::RspQuoting => {}
            Action::Help => return Ok(Some(ParseOutcome::Help)),
            Action::Version => return Ok(Some(ParseOutcome::Version)),

            Action::Library => {
                let name = text(m)?;
                if name.is_empty() {
                    return Err(Error::Option(format!(
                        "{}: missing library name",
                        m.spelling
                    )));
                }
                let kind = match name.strip_prefix(':') {
                    Some(exact) => InputKind::LibraryExact(exact.to_owned()),
                    None => InputKind::Library(name),
                };
                o.push_input(kind, self.attrs.clone());
            }
            Action::LibraryPath => o.search_paths.push(path(m)?),
            Action::Script => {
                let script = path(m)?;
                o.push_input(InputKind::Script(script), self.attrs.clone());
            }
            Action::JustSymbols => {
                let file = path(m)?;
                o.push_input(InputKind::JustSymbols(file), self.attrs.clone());
            }
            Action::Sysroot => o.sysroot = Some(path(m)?),
            Action::Nostdlib => o.nostdlib = true,
            Action::DefaultScript => o.default_script = Some(path(m)?),

            Action::WholeArchive(on) => self.attrs.whole_archive = on,
            Action::AsNeeded(on) => self.attrs.as_needed = on,
            Action::Static(on) => self.attrs.static_only = on,
            Action::HpuxLinkMode => {
                self.attrs.static_only = match text(m)?.as_str() {
                    "archive" => true,
                    "shared" | "default" => false,
                    other => {
                        return Err(Error::Option(format!(
                            "{}: unknown keyword: {other}",
                            m.spelling
                        )));
                    }
                };
            }
            Action::StartGroup => {
                if self.attrs.in_group {
                    return Err(Error::Option("nested --start-group".into()));
                }
                self.enter_group();
                self.attrs.in_group = true;
            }
            Action::EndGroup => {
                if !self.attrs.in_group {
                    return Err(Error::Option("--end-group without --start-group".into()));
                }
                self.attrs.in_group = false;
                self.leave_group();
            }
            Action::StartLib => {
                if self.attrs.lazy {
                    return Err(Error::Option("nested --start-lib".into()));
                }
                self.enter_group();
                self.attrs.lazy = true;
            }
            Action::EndLib => {
                if !self.attrs.lazy {
                    return Err(Error::Option("--end-lib without --start-lib".into()));
                }
                self.attrs.lazy = false;
                self.leave_group();
            }
            Action::PushState => self.saved.push(self.attrs.clone()),
            Action::PopState => {
                let Some(saved) = self.saved.pop() else {
                    return Err(Error::Option("--pop-state without --push-state".into()));
                };
                self.attrs = InputAttrs {
                    in_group: self.attrs.in_group,
                    group: self.attrs.group,
                    lazy: self.attrs.lazy,
                    ..saved
                };
            }
            Action::CopyDtNeeded(on) => self.attrs.copy_dt_needed = on,
            Action::Format => {
                let name = text(m)?;
                self.attrs.format = match name.as_str() {
                    "binary" => InputFormat::Binary,
                    "default" | "elf" => InputFormat::Auto,
                    other if other.starts_with("elf") || other.starts_with("pe") => {
                        InputFormat::Auto
                    }
                    other => {
                        return Err(Error::Option(format!(
                            "unsupported input format for {}: {other}",
                            m.spelling
                        )));
                    }
                };
            }

            Action::Output => o.output = Some(path(m)?),
            Action::Emulation => {
                let name = text(m)?;
                match emulation::lookup(&name) {
                    Some(target) => {
                        o.target = Some(target);
                        o.pe.hybrid = emulation::pe_hybrid(&name);
                    }
                    None => {
                        let supported: Vec<&str> = emulation::EMULATIONS
                            .iter()
                            .map(|(name, _)| *name)
                            .collect();
                        return Err(Error::Option(format!(
                            "unrecognised emulation mode: {name} (supported: {})",
                            supported.join(" ")
                        )));
                    }
                }
            }
            Action::Endian(endian) => o.endian = Some(endian),
            Action::OutputFormat => o.output_format = Some(OutputFormat::from_name(&text(m)?)),
            Action::Shared => {
                self.shared = true;
                if self.pie == Some(true) {
                    self.pie = None;
                }
            }
            Action::Pie(on) => {
                self.pie = Some(on);
                if on {
                    self.shared = false;
                }
            }
            Action::Relocatable(constructors) => {
                self.relocatable = true;
                o.build_constructors = constructors;
            }
            Action::DynamicLinker => o.dynamic_linker = Some(path(m)?),
            Action::NoDynamicLinker => o.no_dynamic_linker = true,
            Action::Entry => o.entry = Some(text(m)?),
            Action::Soname => o.soname = Some(text(m)?),
            Action::Rpath => o.rpaths.push(path(m)?),
            Action::RpathLink => o.rpath_links.push(path(m)?),
            Action::NewDtags(on) => o.new_dtags = Some(on),
            Action::Init => o.init = Some(text(m)?),
            Action::Fini => o.fini = Some(text(m)?),
            Action::Auxiliary => o.auxiliary.push(text(m)?),
            Action::Audit => o.audit.push(text(m)?),
            Action::Depaudit => o.depaudit.push(text(m)?),
            Action::Filter => o.filter.push(text(m)?),
            Action::SpareDynamicTags => o.spare_dynamic_tags = Some(integer(m)?),
            Action::SpareProgramHeaders => {
                let count = integer(m)?;
                o.spare_program_headers =
                    u16::try_from(count).map_err(|_| bad_value(m, &count.to_string()))?;
            }

            Action::Undefined => o.undefined.push(text(m)?),
            Action::UndefinedGlob => o.undefined_glob.push(text(m)?),
            Action::RequireDefined => o.require_defined.push(text(m)?),
            Action::Defsym => {
                let assignment = text(m)?;
                match assignment.split_once('=') {
                    Some((symbol, expr)) if !symbol.trim().is_empty() => o
                        .defsym
                        .push((symbol.trim().to_owned(), expr.trim().to_owned())),
                    _ => {
                        return Err(Error::Option(format!(
                            "{}: expected SYMBOL=EXPRESSION, got: {assignment}",
                            m.spelling
                        )));
                    }
                }
            }
            Action::Wrap => o.wrap.push(text(m)?),
            Action::TraceSymbol => o.trace_symbols.push(text(m)?),
            Action::ExportDynamic(on) => o.export_dynamic = on,
            Action::ExportDynamicSymbol => o.export_dynamic_symbols.push(text(m)?),
            Action::ExportDynamicSymbolList => o.export_dynamic_symbol_lists.push(path(m)?),
            Action::DynamicList => o.dynamic_lists.push(path(m)?),
            Action::DynamicListData => o.dynamic_list_data = true,
            Action::DynamicListCppNew => o.dynamic_list_cpp_new = true,
            Action::DynamicListCppTypeinfo => o.dynamic_list_cpp_typeinfo = true,
            Action::BGroup => {
                // GNU ld: a group must be self-contained, so `-Bgroup`
                // also turns undefined symbols into errors.
                o.dynamic_flags.group = true;
                o.no_undefined = Some(true);
            }
            Action::ExcludeLibs => o.exclude_libs.extend(
                text(m)?
                    .split([',', ':'])
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned),
            ),
            Action::VersionScript => o.version_scripts.push(path(m)?),
            Action::VersionExportsSection => o.version_exports_section = Some(text(m)?),
            Action::UndefinedVersion(on) => o.undefined_version = Some(on),
            Action::DefaultSymver => o.default_symver = true,
            Action::DefaultImportedSymver => o.default_imported_symver = true,
            Action::Symbolic(mode) => o.symbolic = mode,
            Action::NoUndefined => o.no_undefined = Some(true),
            Action::AllowShlibUndefined(on) => o.allow_shlib_undefined = Some(on),
            Action::UnresolvedSymbols => {
                o.unresolved_symbols = Some(match text(m)?.as_str() {
                    "ignore-all" => UnresolvedSymbols::IgnoreAll,
                    "report-all" => UnresolvedSymbols::ReportAll,
                    "ignore-in-object-files" => UnresolvedSymbols::IgnoreInObjectFiles,
                    "ignore-in-shared-libs" => UnresolvedSymbols::IgnoreInSharedLibs,
                    other => return Err(bad_value(m, other)),
                });
            }
            Action::WarnUnresolvedSymbols(on) => o.warn_unresolved_symbols = on,
            Action::WeakUnresolvedSymbols => o.weak_unresolved_symbols = true,
            Action::IgnoreUnresolvedSymbol => o.ignore_unresolved_symbols.push(text(m)?),
            Action::AllowMultipleDefinition(on) => o.allow_multiple_definition = on,
            Action::DisableMultipleAbsDefs => o.disable_multiple_abs_defs = true,
            // GNU ld keeps the two apart: `-d` does not undo
            // `--no-define-common`.
            Action::DefineCommon(true) => o.define_common = true,
            Action::DefineCommon(false) => o.no_define_common = true,
            Action::ForceGroupAllocation => o.force_group_allocation = true,
            Action::FortranCommon(on) => o.fortran_common = on,
            Action::RetainSymbolsFile => o.retain_symbols_file = Some(path(m)?),

            Action::GcSections(on) => o.gc_sections = on,
            Action::PrintGcSections(on) => o.print_gc_sections = on,
            Action::GcKeepExported => o.gc_keep_exported = true,
            Action::WhyLive => o.why_live.push(text(m)?),
            Action::Icf => {
                o.icf = match text(m)?.as_str() {
                    "none" => IcfMode::None,
                    "safe" => IcfMode::Safe,
                    "all" => IcfMode::All,
                    other => return Err(bad_value(m, other)),
                };
            }
            Action::PrintIcfSections(on) => o.print_icf_sections = on,
            Action::KeepUnique => o.keep_unique.push(text(m)?),
            Action::IgnoreDataAddressEquality => o.ignore_data_address_equality = true,
            Action::IgnoreFunctionAddressEquality => o.ignore_function_address_equality = true,
            Action::Strip(mode) => o.strip = o.strip.max(mode),
            Action::Discard(mode) => o.discard = mode,
            Action::EmitRelocs => o.emit_relocs = true,
            Action::Magic(mode) => o.magic = mode,
            Action::Relax(on) => o.relax = on,
            Action::GnuTlsTag(on) => o.gnu_tls_tag = on,
            Action::Gnu2TlsTag(on) => o.gnu2_tls_tag = on,
            Action::RelaxGp(on) => o.relax_gp = on,
            Action::MergeExidx(on) => o.merge_exidx_entries = on,
            Action::NoOpdOptimize => o.opd_optimize = false,
            Action::NonOverlappingOpd => o.non_overlapping_opd = true,
            Action::NoTlsOptimize => o.no_tls_optimize = true,
            Action::DotSyms(on) => o.set_dotsyms(on),
            Action::SaveRestoreFuncs(on) => o.save_restore_funcs = Some(on),
            Action::CheckUleb128(on) => o.riscv.check_uleb128 = on,
            Action::NoMultiToc => o.multi_toc = false,
            Action::PltAlign(on) => {
                o.ppc64_plt.align = match (&m.value, on) {
                    (_, false) => 0,
                    // GNU ld's own default: 32-byte cache sublines.
                    (None, true) => 5,
                    (Some(_), true) => {
                        let value = text(m)?;
                        // GNU ld takes -8 to 8.
                        value
                            .parse::<i8>()
                            .ok()
                            .filter(|align| (-8..=8).contains(align))
                            .ok_or_else(|| {
                                Error::Option(format!("invalid --plt-align `{value}'"))
                            })?
                    }
                };
            }
            Action::PltLocalEntry(on) => o.ppc64_plt.localentry = on,
            Action::PltStaticChain(on) => o.ppc64_plt.static_chain = on,
            Action::PltThreadSafe(on) => o.ppc64_plt.thread_unsafe = !on,
            Action::Be8 => o.be8 = true,
            Action::Arm(action) => apply_arm(&mut o.arm, action, m)?,
            Action::StubGroupSize => {
                let value = text(m)?;
                let (sign, digits) = match value.strip_prefix('-') {
                    Some(digits) => (-1, digits),
                    None => (1, value.as_str()),
                };
                let size = parse_int(digits)
                    .and_then(|size| i64::try_from(size).ok())
                    .ok_or_else(|| bad_value(m, &value))?;
                o.stub_group_size = Some(size.saturating_mul(sign));
            }
            Action::Got => {
                let value = text(m)?;
                o.got_type = match value.as_str() {
                    // The linker's own default for the target.
                    "target" | "single" => GotType::Single,
                    "negative" => GotType::Negative,
                    "multigot" => GotType::MultiGot,
                    other => return Err(bad_value(m, other)),
                };
            }
            Action::HunkAttribute => {
                let spec = text(m)?;
                let value = spec
                    .rsplit_once('=')
                    .and_then(|(section, mask)| Some((section, parse_int(mask)?)))
                    .and_then(|(section, mask)| Some((section, u32::try_from(mask).ok()?)));
                let Some((section, mask)) = value else {
                    return Err(Error::Option(format!(
                        "{}: expected SECTION=MASK, got: {spec}",
                        m.spelling
                    )));
                };
                o.hunk_attributes.push((section.to_owned(), mask));
            }
            Action::HunkShortRelocs(on) => o.hunk_short_relocs = on,
            Action::ImageBase => o.image_base = Some(integer(m)?),
            Action::SectionStart => {
                let spec = text(m)?;
                let Some((section, address)) = spec.split_once('=') else {
                    return Err(Error::Option(format!(
                        "{}: expected SECTION=ADDRESS, got: {spec}",
                        m.spelling
                    )));
                };
                let address = parse_hex(address).ok_or_else(|| bad_value(m, &spec))?;
                o.section_starts.push((section.to_owned(), address));
            }
            Action::SectionOrder => {
                let spec = text(m)?;
                o.section_order = parse_section_order(&spec)
                    .map_err(|why| Error::Option(format!("{}: {why}", m.spelling)))?;
            }
            Action::PhysicalImageBase => o.physical_image_base = Some(integer(m)?),
            Action::SectionStartNamed(section) => {
                let address = hex(m)?;
                o.section_starts.push((section.to_owned(), address));
            }
            Action::TextSegment => o.text_segment = Some(hex(m)?),
            Action::RodataSegment => o.rodata_segment = Some(hex(m)?),
            Action::LdataSegment => o.ldata_segment = Some(hex(m)?),
            Action::OrphanHandling => {
                o.orphan_handling =
                    match one_of(m, &["place", "warn", "error", "discard"])?.as_str() {
                        "warn" => OrphanHandling::Warn,
                        "error" => OrphanHandling::Error,
                        "discard" => OrphanHandling::Discard,
                        _ => OrphanHandling::Place,
                    };
            }
            Action::Unique => match &m.value {
                Some(_) => o.unique_sections.push(text(m)?),
                None => o.unique_orphans = true,
            },
            Action::ShuffleSections => {
                let spec = m.value.as_ref().map(|_| text(m)).transpose()?;
                let spec = spec.as_deref().unwrap_or("0");
                let (pattern, seed) = spec.split_once('=').unwrap_or(("*", spec));
                if pattern.is_empty()
                    || crate::debug::tombstone::Glob::new(pattern.as_bytes()).is_none()
                {
                    return Err(bad_value(m, spec));
                }
                let seed = if seed == "-1" {
                    u32::MAX
                } else {
                    parse_int(seed)
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| {
                            Error::Option(format!(
                                "{}: expected [GLOB=]SEED, got {spec}",
                                m.spelling
                            ))
                        })?
                };
                o.shuffle_sections.push((pattern.to_owned(), seed));
            }
            Action::RandomizeSectionPadding => {
                let seed = integer(m)?;
                o.randomize_section_padding =
                    Some(u32::try_from(seed).map_err(|_| bad_value(m, &seed.to_string()))?);
            }
            Action::ReverseSections => o.shuffle_sections.push(("*".into(), u32::MAX)),
            Action::SortSection => {
                o.sort_section = match one_of(m, &["name", "alignment"])?.as_str() {
                    "alignment" => SortSection::Alignment,
                    _ => SortSection::Name,
                };
            }
            Action::Rosegment(on) => o.rosegment = Some(on),
            Action::ExecuteOnly(on) => o.execute_only = on,
            Action::EhFrameHdr(on) => o.eh_frame_hdr = on,
            Action::BuildId => o.build_id = build_id(m)?,
            Action::LinkerVersion(value) => o.linker_version = Some(value),
            Action::HashStyle => {
                o.hash_style = match text(m)?.as_str() {
                    "sysv" => HashStyle::Sysv,
                    "gnu" => HashStyle::Gnu,
                    "both" => HashStyle::Both,
                    other => return Err(bad_value(m, other)),
                };
            }
            Action::CompressDebugSections => {
                o.compress_debug_sections =
                    match one_of(m, &["none", "zlib", "zlib-gnu", "zlib-gabi", "zstd"])?.as_str() {
                        "zlib" => DebugCompression::Zlib,
                        "zlib-gnu" => DebugCompression::ZlibGnu,
                        "zlib-gabi" => DebugCompression::ZlibGabi,
                        "zstd" => DebugCompression::Zstd,
                        _ => DebugCompression::None,
                    };
            }
            Action::CompressSections => {
                let spec = text(m)?;
                o.compress_sections.push(compress_rule(&spec).ok_or_else(|| {
                    Error::Option(format!(
                        "{}: expected GLOB=none, GLOB=zlib[:LEVEL] or GLOB=zstd[:LEVEL], got: {spec}",
                        m.spelling
                    ))
                })?);
            }
            Action::SectionOrderingFile => o.section_ordering_files.push(path(m)?),
            Action::NonContiguousRegions => o.non_contiguous_regions = true,
            Action::NonContiguousRegionsWarnings => o.non_contiguous_regions_warnings = true,
            Action::PackageMetadata => {
                o.package_metadata = match &m.value {
                    Some(_) => Some(text(m)?),
                    None => None,
                };
            }
            Action::SymbolOrderingFile => o.symbol_ordering_file = Some(path(m)?),
            Action::WarnSymbolOrdering(on) => o.no_warn_symbol_ordering = !on,
            Action::CallGraphProfileSort => {
                o.call_graph_profile_sort = Some(match &m.value {
                    // The flag alone (lld 16 and older) meant hfsort.
                    None => CallGraphSort::Hfsort,
                    Some(_) => match text(m)?.as_str() {
                        "none" => CallGraphSort::None,
                        "hfsort" => CallGraphSort::Hfsort,
                        "cdsort" => CallGraphSort::Cdsort,
                        other => return Err(bad_value(m, other)),
                    },
                });
            }
            Action::NoCallGraphProfileSort => o.call_graph_profile_sort = Some(CallGraphSort::None),
            Action::CallGraphOrderingFile => o.call_graph_ordering_file = Some(path(m)?),
            Action::PrintSymbolOrder => o.print_symbol_order = Some(path(m)?),
            Action::GdbIndex(on) => o.gdb_index = on,
            Action::S390Pgste => o.s390_pgste = true,
            Action::DebugNames(on) => o.debug_names = on,
            Action::SeparateDebugFile(on) => {
                o.separate_debug_file = match (&m.value, on) {
                    (_, false) => None,
                    (None, true) => Some(None),
                    (Some(_), true) => Some(Some(path(m)?)),
                };
            }
            Action::AndroidRelrTags(on) => o.android_relr_tags = on,
            Action::AndroidMemtagHeap(on) => o.aarch64.memtag_heap = on,
            Action::AndroidMemtagStack(on) => o.aarch64.memtag_stack = on,
            Action::AndroidMemtagMode => {
                use super::AndroidMemtagMode;
                o.aarch64.memtag_mode = Some(match text(m)?.as_str() {
                    "none" => AndroidMemtagMode::Disabled,
                    "sync" => AndroidMemtagMode::Sync,
                    "async" => AndroidMemtagMode::Async,
                    other => return Err(bad_value(m, other)),
                });
            }
            Action::GnuUnique(on) => o.no_gnu_unique = !on,
            Action::PackDynRelocs => {
                o.pack_relative_relocs = match text(m)?.as_str() {
                    "none" => false,
                    "relr" => true,
                    other @ ("android" | "android+relr") => {
                        return Err(Error::Option(format!(
                            "unsupported option: {}={other} (Android packed relocations are not supported)",
                            m.spelling
                        )));
                    }
                    other => return Err(bad_value(m, other)),
                };
            }
            Action::ApplyDynamicRelocs(on) => {
                o.apply_dynamic_relocs = on;
                o.no_apply_dynamic_relocs = !on;
            }
            Action::FixCortexA53Erratum843419 => o.fix_cortex_a53_843419 = true,
            Action::FixCortexA53Erratum835769 => o.aarch64.fix_cortex_a53_835769 = true,
            Action::Z => {
                let keyword = required(m)?.to_vec();
                self.apply_z(&keyword)?;
            }

            Action::Optimize => {
                let level = text(m)?;
                let level: u64 = level.parse().map_err(|_| bad_value(m, &level))?;
                o.optimize = u8::try_from(level).unwrap_or(u8::MAX);
                o.no_merge = level == 0;
            }
            Action::Threads => {
                o.threads = match &m.value {
                    None => None,
                    Some(_) => {
                        let count = integer(m)?;
                        match usize::try_from(count) {
                            Ok(count) if count > 0 => Some(count),
                            _ => return Err(bad_value(m, &text(m)?)),
                        }
                    }
                };
            }
            Action::NoThreads => o.threads = Some(1),
            Action::Fork(on) => o.fork = on,
            Action::MapFile => o.map_file = Some(path(m)?),
            Action::PrintMap => o.print_map = true,
            Action::PrintMapDiscarded(on) => o.print_map_discarded = on,
            Action::PrintMapLocals(on) => o.print_map_locals = on,
            Action::Stats(on) => o.stats = on,
            Action::SortCommon => {
                let order = m.value.is_some().then(|| text(m)).transpose()?;
                o.sort_common = Some(match order.as_deref() {
                    None | Some("descending") => SortCommon::Descending,
                    Some("ascending") => SortCommon::Ascending,
                    Some(other) => return Err(bad_value(m, other)),
                });
            }
            Action::TimeTrace => {
                let path = m.value.is_some().then(|| text(m)).transpose()?;
                let trace = o.time_trace.get_or_insert_default();
                trace.path = path.filter(|path| !path.is_empty()).map(PathBuf::from);
            }
            Action::TimeTraceGranularity => {
                self.time_trace_granularity = Some(integer(m)?);
            }
            Action::Cref => o.cref = true,
            Action::WhyExtract => o.why_extract = Some(path(m)?),
            Action::PrintArchiveStats => o.print_archive_stats = Some(path(m)?),
            Action::PrintSymbolCounts => o.print_symbol_counts = Some(path(m)?),
            Action::Reproduce => {
                self.auto_repro = m.value.is_none();
                if !self.auto_repro {
                    o.reproduce = Some(path(m)?);
                }
            }
            Action::RemapInputs => o
                .remap_inputs
                .push(crate::input::remap::rule(required(m)?, &m.spelling)?),
            Action::RemapInputsFile => o.remap_inputs_files.push(path(m)?),
            Action::Chroot => o.chroot = Some(path(m)?),
            Action::PrintDependencies => o.print_dependencies = true,
            Action::Trace => o.trace = true,
            Action::Verbose => o.verbose = true,
            Action::PrintOutputFormat => self.print_output_format = true,
            Action::PrintSysroot => {
                return Ok(Some(ParseOutcome::Print(Box::new(PrintRequest::sysroot(
                    std::mem::take(&mut self.sysroot),
                )))));
            }
            Action::Demangle(on) => o.demangle = on,
            Action::FatalWarnings(on) => o.fatal_warnings = on,
            Action::NoWarnings => o.no_warnings = true,
            Action::ErrorLimit => o.error_limit = Some(integer(m)?),
            Action::Color => {
                o.color = match &m.value {
                    None => ColorChoice::Always,
                    Some(_) => match text(m)?.as_str() {
                        "auto" => ColorChoice::Auto,
                        "always" => ColorChoice::Always,
                        "never" => ColorChoice::Never,
                        other => return Err(bad_value(m, other)),
                    },
                };
            }
            Action::NoColor => o.color = ColorChoice::Never,
            Action::WarnCommon(on) => o.warn_common = on,
            Action::WarnSearchMismatch(on) => o.warn_search_mismatch = on,
            Action::WarnBackrefs(on) => o.warn_backrefs = on,
            Action::WarnBackrefsExclude => o.warn_backrefs_exclude.push(text(m)?),
            Action::WarnTextrel => o.warn_textrel = true,
            Action::WarnIfuncTextrel(on) => o.warn_ifunc_textrel = on,
            Action::WarnExecStack(which) => o.warn_execstack = which,
            Action::WarnSectionAlign => o.warn_section_align = true,
            Action::ErrorExecStack(on) => o.error_execstack = on,
            Action::WarnRwxSegments(on) => o.warn_rwx_segments = Some(on),
            Action::ErrorRwxSegments(on) => o.error_rwx_segments = on,
            Action::NoinhibitExec => o.noinhibit_exec = true,
            Action::AtomicOutput(value) => o.atomic_output = value,
            Action::OutputBacking(backing) => o.output_backing = Some(backing),
            Action::DependencyFile => o.dependency_file = Some(path(m)?),
            Action::PrintMemoryUsage => o.print_memory_usage = true,
            Action::CheckSections(on) => o.no_check_sections = !on,
            Action::DiscardSframe => o.discard_sframe = true,
            Action::DependentLibraries(on) => o.dependent_libraries = on,
            Action::Plugin => o.plugins.push((path(m)?, Vec::new())),
            Action::PluginSaveTemps => o.plugin_save_temps = true,
            Action::PluginOpt => {
                let option = text(m)?;
                match o.plugins.last_mut() {
                    Some((_, plugin_options)) => plugin_options.push(option),
                    None => {
                        self.warnings
                            .push(format!("{} {option} ignored: no -plugin given", m.spelling));
                        self.ignored
                            .push(OsString::from(format!("{}={option}", m.spelling)));
                    }
                }
            }

            Action::Pe(action) => self.apply_pe(m, action)?,
        }
        Ok(None)
    }

    /// Applies one PE/COFF option.
    ///
    /// These are per-emulation options in GNU ld: they parse whatever the
    /// target is, and only a PE link reads them.
    fn apply_pe(&mut self, m: &Matched, action: PeAction) -> Result<()> {
        let pe = &mut self.options.pe;
        // Options whose default depends on the emulation.
        match action {
            PeAction::Flag(PeFlag::LargeAddressAware, _) => pe.explicit.large_address_aware = true,
            PeAction::MajorOsVersion | PeAction::MinorOsVersion => pe.explicit.os_version = true,
            PeAction::MajorImageVersion | PeAction::MinorImageVersion => {
                pe.explicit.image_version = true;
            }
            PeAction::MajorSubsystemVersion | PeAction::MinorSubsystemVersion => {
                pe.explicit.subsystem_version = true;
            }
            _ => {}
        }
        match action {
            PeAction::Flag(flag, on) => match flag {
                PeFlag::Dynamicbase => pe.dynamicbase = on,
                PeFlag::Nxcompat => pe.nxcompat = on,
                PeFlag::HighEntropyVa => pe.high_entropy_va = on,
                PeFlag::Tsaware => pe.tsaware = on,
                PeFlag::NoSeh => pe.no_seh = on,
                PeFlag::AppContainer => pe.appcontainer = on,
                PeFlag::ForceInteg => pe.forceinteg = on,
                PeFlag::NoIsolation => pe.no_isolation = on,
                PeFlag::NoBind => pe.no_bind = on,
                PeFlag::WdmDriver => pe.wdmdriver = on,
                PeFlag::LargeAddressAware => pe.large_address_aware = on,
                PeFlag::RelocSection => pe.reloc_section = on,
                PeFlag::InsertTimestamp => pe.insert_timestamp = on,
                PeFlag::ExportAllSymbols => pe.export_all_symbols = on,
                PeFlag::ExcludeAllSymbols => pe.exclude_all_symbols = on,
                PeFlag::KillAt => pe.kill_at = on,
                PeFlag::CompatImplib => pe.compat_implib = on,
                PeFlag::LeadingUnderscore => pe.leading_underscore = Some(on),
                PeFlag::ForceExeSuffix => pe.force_exe_suffix = on,
                PeFlag::GuardCf => pe.guard_cf = on,
                PeFlag::GuardLongjmp => pe.guard_longjmp = Some(on),
                PeFlag::AddStdcallAlias => pe.add_stdcall_alias = on,
                PeFlag::StdcallFixup => pe.stdcall_fixup = Some(on),
                PeFlag::LongSectionNames => pe.long_section_names = Some(on),
                PeFlag::AutoImport => pe.auto_import = on,
                PeFlag::RuntimePseudoReloc => pe.runtime_pseudo_reloc = on,
                PeFlag::WarnDuplicateExports => pe.warn_duplicate_exports = on,
            },
            PeAction::Subsystem => {
                let value = text(m)?;
                let (subsystem, version) = crate::coff::options::parse_subsystem(&value)?;
                pe.subsystem = Some(subsystem);
                if let Some(version) = version {
                    pe.explicit.subsystem_version = true;
                    pe.major_subsystem_version = version.major;
                    pe.minor_subsystem_version = version.minor;
                }
            }
            PeAction::SectionAlignment => pe.section_alignment = alignment(m)?,
            PeAction::FileAlignment => pe.file_alignment = alignment(m)?,
            PeAction::Stack => pe.stack = reserve_and_commit(m, pe.stack)?,
            PeAction::Heap => pe.heap = reserve_and_commit(m, pe.heap)?,
            PeAction::MajorImageVersion => pe.major_image_version = version_field(m)?,
            PeAction::MinorImageVersion => pe.minor_image_version = version_field(m)?,
            PeAction::MajorOsVersion => pe.major_os_version = version_field(m)?,
            PeAction::MinorOsVersion => pe.minor_os_version = version_field(m)?,
            PeAction::MajorSubsystemVersion => pe.major_subsystem_version = version_field(m)?,
            PeAction::MinorSubsystemVersion => pe.minor_subsystem_version = version_field(m)?,
            PeAction::OutImplib => pe.out_implib = Some(path(m)?),
            PeAction::OutputDef => pe.output_def = Some(path(m)?),
            PeAction::NativeDef => pe.native_def = Some(path(m)?),
            PeAction::ExcludeSymbols => pe.exclude_symbols.extend(comma_list(m)?),
            PeAction::ExcludeModulesForImplib => {
                pe.exclude_modules_for_implib.extend(comma_list(m)?);
            }
            PeAction::Export => pe.exports.push(text(m)?),
            PeAction::DelayLoad => pe.delay_load.push(text(m)?),
            PeAction::DllSearchPrefix => pe.dll_search_prefix = Some(text(m)?),
            PeAction::BaseFile => pe.base_file = Some(path(m)?),
            PeAction::DependentLoadFlag => pe.dependent_load_flags = version_field(m)?,
            PeAction::FunctionPadMin => {
                pe.function_pad = match m.value.as_deref() {
                    None | Some([]) => FunctionPad::Machine,
                    Some(_) => FunctionPad::Bytes(alignment(m)?),
                };
            }
            PeAction::AutoImageBase(false) => pe.auto_image_base = AutoImageBase::Disabled,
            PeAction::AutoImageBase(true) => {
                // GNU ld reads the address with `strtoul`: no value, or an
                // empty one, is the emulation's default start.
                pe.auto_image_base = match m.value.as_deref() {
                    None | Some([]) => AutoImageBase::Enabled,
                    Some(value) => AutoImageBase::From(crate::coff::options::parse_c_unsigned(
                        &String::from_utf8_lossy(value),
                    )),
                };
            }
        }
        Ok(())
    }

    fn apply_z(&mut self, keyword: &[u8]) -> Result<()> {
        let written = lossy(keyword);
        let (name, value) = match written.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (written.as_str(), None),
        };
        let found = table::find_z(name).filter(|z| match z.arg {
            ZArg::Flag => value.is_none(),
            ZArg::Value => value.is_some(),
        });
        let Some(z) = found else {
            self.warnings.push(format!("-z {written} ignored"));
            return Ok(());
        };
        if std::str::from_utf8(keyword).is_err() {
            return Err(Error::Option(format!(
                "-z {written}: value is not valid UTF-8"
            )));
        }
        match z.status {
            Status::Implemented => {}
            Status::Ignored => {
                self.ignored.push(OsString::from("-z"));
                self.ignored.push(OsString::from(written.clone()));
                return Ok(());
            }
            Status::Unsupported(why) => {
                return Err(Error::Option(format!(
                    "unsupported option: -z {name} ({why})"
                )));
            }
        }
        let value = value.unwrap_or_default();
        let bad = || Error::Option(format!("invalid value for -z {name}: {value}"));
        let o = &mut self.options;
        match z.action {
            ZAction::None => {}
            ZAction::Now(on) => o.bind_now = on,
            ZAction::ReadOnlyDynamic => o.read_only_dynamic = true,
            ZAction::UniqueSymbol(on) => o.unique_symbol = on,
            ZAction::CommonType(on) => o.common_type = Some(on),
            ZAction::Relro(on) => o.relro = on,
            ZAction::Defs(on) => o.no_undefined = Some(on),
            ZAction::Muldefs => o.allow_multiple_definition = true,
            ZAction::ExecStack(mode) => o.exec_stack = mode,
            ZAction::GnuStack(on) => o.gnu_stack = on,
            ZAction::SeparateCode(mode) => o.separate_code = Some(mode),
            ZAction::MaxPageSize => {
                o.max_page_size = Some(
                    parse_int(value)
                        .filter(|v| v.is_power_of_two())
                        .ok_or_else(bad)?,
                );
            }
            ZAction::CommonPageSize => {
                o.common_page_size = Some(
                    parse_int(value)
                        .filter(|v| v.is_power_of_two())
                        .ok_or_else(bad)?,
                );
            }
            ZAction::CallNop => {
                use super::CallNop;
                // GNU ld uses the low byte of a numeric padding value.
                o.x86.call_nop = match value {
                    "prefix-addr" => CallNop::default(),
                    "suffix-nop" => CallNop::Suffix(0x90),
                    _ => {
                        let (where_, number) = value.split_once('-').ok_or_else(bad)?;
                        let byte = parse_int(number).ok_or_else(bad)? as u8;
                        match where_ {
                            "prefix" => CallNop::Prefix(byte),
                            "suffix" => CallNop::Suffix(byte),
                            _ => return Err(bad()),
                        }
                    }
                };
            }
            ZAction::WxNeeded => o.wxneeded = true,
            ZAction::StackSize => {
                let size = parse_int(value).ok_or_else(bad)?;
                o.stack_size = Some(size);
                // PE has no PT_GNU_STACK; the reserve in the optional header
                // is what `-z stack-size` means there, and `--stack` sets the
                // same field, so the last one written wins.
                o.pe.stack.0 = size;
            }
            ZAction::CopyReloc(on) => o.copy_relocs = on,
            ZAction::CombReloc(on) => o.combine_relocs = on,
            ZAction::PackRelativeRelocs(on) => o.pack_relative_relocs = on,
            ZAction::ReportRelativeReloc => o.report_relative_reloc = true,
            ZAction::Text(on) => o.error_textrel = on,
            ZAction::DynFlag(flag) => {
                let flags = &mut o.dynamic_flags;
                match flag {
                    DynFlag::Nodelete => flags.nodelete = true,
                    DynFlag::Nodlopen => flags.nodlopen = true,
                    DynFlag::Nodump => flags.nodump = true,
                    DynFlag::Initfirst => flags.initfirst = true,
                    DynFlag::Interpose => flags.interpose = true,
                    DynFlag::Global => flags.global = true,
                    DynFlag::GlobalAudit => flags.global_audit = true,
                    DynFlag::Nodefaultlib => flags.nodefaultlib = true,
                    DynFlag::Loadfltr => flags.loadfltr = true,
                    DynFlag::Origin => flags.origin = true,
                    DynFlag::Singleton(on) => flags.singleton = on,
                }
            }
            ZAction::StartStopGc(on) => o.start_stop_gc = Some(on),
            ZAction::StartStopVisibility => {
                o.start_stop_visibility = Some(match value.to_ascii_lowercase().as_str() {
                    "default" => Visibility::Default,
                    "internal" => Visibility::Internal,
                    "hidden" => Visibility::Hidden,
                    "protected" => Visibility::Protected,
                    _ => return Err(bad()),
                });
            }
            ZAction::KeepTextSectionPrefix(on) => o.keep_text_section_prefix = on,
            ZAction::Ibt => o.x86.ibt = true,
            ZAction::ForceIbt => o.x86.force_ibt = true,
            ZAction::IndirectExternAccess(on) => o.x86.indirect_extern_access = Some(on),
            ZAction::LamU48 => o.x86.lam_u48 = true,
            ZAction::LamU57 => o.x86.lam_u57 = true,
            ZAction::Shstk => o.x86.shstk = true,
            ZAction::IbtPlt => o.x86.ibtplt = true,
            ZAction::ForceBti => o.aarch64.force_bti = true,
            ZAction::PacPlt => o.aarch64.pac_plt = true,
            ZAction::Gcs => o.aarch64.gcs = feature_mark(value).ok_or_else(bad)?,
            ZAction::Zicfiss => o.riscv.zicfiss = feature_mark(value).ok_or_else(bad)?,
            ZAction::Zicfilp => {
                o.riscv.zicfilp = match value {
                    "implicit" => LandingPads::Implicit,
                    "never" => LandingPads::Never,
                    "unlabeled" => LandingPads::Unlabeled,
                    "func-sig" => LandingPads::FuncSig,
                    _ => return Err(bad()),
                };
            }
            ZAction::RewriteEndbr(on) => o.rewrite_endbr = on,
            ZAction::CetReport => o.x86.cet_report = report_level(value).ok_or_else(bad)?,
            ZAction::PropertyReport(properties) => {
                let level = report_level(value).ok_or_else(bad)?;
                o.property_reports.retain(|(p, _)| !properties.contains(p));
                if level != ReportLevel::None {
                    let reports = properties.iter().map(|&property| (property, level));
                    o.property_reports.extend(reports);
                }
            }
            ZAction::IsaLevelReport => {
                o.isa_level_report = match value {
                    "none" => [false, false],
                    "all" => [true, true],
                    "needed" => [true, false],
                    "used" => [false, true],
                    _ => return Err(bad()),
                };
            }
            ZAction::IsaLevel(level) => o.x86.isa_level = level,
            ZAction::DynamicUndefinedWeak(on) => o.dynamic_undefined_weak = Some(on),
            ZAction::ExternProtectedData(on) => o.extern_protected_data = on,
            ZAction::MarkPlt(on) => o.mark_plt = on,
            ZAction::SectionHeader(on) => o.section_header = on,
            ZAction::MemorySeal(on) => o.memory_seal = on,
            ZAction::DeadRelocInNonalloc => {
                let (glob, value) = crate::debug::tombstone::parse_rule(value).ok_or_else(bad)?;
                o.dead_reloc_in_nonalloc.push((glob.to_owned(), value));
            }
        }
        Ok(())
    }
}

/// The value of `-z gcs=` and `-z zicfiss=`.
fn feature_mark(value: &str) -> Option<FeatureMark> {
    match value {
        "implicit" => Some(FeatureMark::Implicit),
        "never" => Some(FeatureMark::Never),
        "always" => Some(FeatureMark::Always),
        _ => None,
    }
}

/// The value of `--compress-sections`: `GLOB=TYPE[:LEVEL]`.
fn compress_rule(spec: &str) -> Option<CompressSections> {
    let (glob, value) = spec.split_once('=')?;
    crate::debug::tombstone::Glob::new(glob.as_bytes())?;
    let (format, level) = match value.split_once(':') {
        Some((format, level)) => (format, Some(level.parse::<u32>().ok()?)),
        None => (value, None),
    };
    let format = match format {
        "none" => DebugCompression::None,
        "zlib" => DebugCompression::Zlib,
        "zstd" => DebugCompression::Zstd,
        _ => return None,
    };
    let mut rule = CompressSections::new(glob, format);
    rule.level = match (format, level) {
        // lld hands the level to zlib, which knows 0 to 9.
        (DebugCompression::Zlib, Some(level)) => {
            Some(u8::try_from(level).ok().filter(|level| *level <= 9)?)
        }
        (_, level) => level.map(|level| u8::try_from(level).unwrap_or(u8::MAX)),
    };
    Some(rule)
}

/// Matches `arg` (which starts with `-` and is at least two bytes long)
/// against the option table, taking a separate value from `rest` if needed.
fn match_option(arg: &[u8], rest: &mut impl Iterator<Item = Vec<u8>>) -> Result<Matched> {
    let (body, two_dashes) = match arg.strip_prefix(b"--") {
        Some(body) => (body, true),
        None => (arg.get(1..).unwrap_or_default(), false),
    };
    let dashes = if two_dashes { "--" } else { "-" };
    // GNU ld's two lines; the second carries the program name that `main`
    // puts in front of the first.
    let unknown = || {
        Error::Option(format!(
            "unrecognized option '{}'\n{}: use the --help option for usage information",
            lossy(arg),
            crate::PROGRAM_NAME
        ))
    };

    // Long options: one or two dashes, but two for names starting with 'o'.
    if two_dashes || (body.len() > 1 && !body.starts_with(b"o")) {
        let (key, inline) = match body.iter().position(|&b| b == b'=') {
            Some(eq) => (
                body.get(..eq).unwrap_or_default(),
                body.get(eq + 1..).map(<[u8]>::to_vec),
            ),
            None => (body, None),
        };
        if key.len() > 1
            && let Some(def) = table::find_bytes(key)
        {
            let spelling = format!("{dashes}{}", def.name);
            return take_value(def, spelling, inline, rest);
        }
        if let Some(def) = table::joined_options()
            .filter(|def| body.starts_with(def.name.as_bytes()) && body.len() > def.name.len())
            .max_by_key(|def| def.name.len())
        {
            return Ok(Matched {
                def,
                spelling: format!("{dashes}{}", def.name),
                value: body.get(def.name.len()..).map(<[u8]>::to_vec),
                separate: false,
            });
        }
        if two_dashes {
            return Err(unknown());
        }
    }

    // Short options: `-x`, `-xVALUE`, `-x VALUE`.
    let Some((&first, joined)) = body.split_first() else {
        return Err(unknown());
    };
    let def = table::find_bytes(&[first]).ok_or_else(unknown)?;
    let spelling = format!("-{}", def.name);
    match def.arg {
        ArgKind::Flag if joined.is_empty() => Ok(Matched {
            def,
            spelling,
            value: None,
            separate: false,
        }),
        ArgKind::Value if !joined.is_empty() => Ok(Matched {
            def,
            spelling,
            value: Some(joined.to_vec()),
            separate: false,
        }),
        ArgKind::Value => take_value(def, spelling, None, rest),
        _ => Err(unknown()),
    }
}

fn take_value(
    def: &'static OptionDef,
    spelling: String,
    inline: Option<Vec<u8>>,
    rest: &mut impl Iterator<Item = Vec<u8>>,
) -> Result<Matched> {
    let (value, separate) = match (def.arg, inline) {
        (ArgKind::Flag, None) | (ArgKind::OptionalValue, None) => (None, false),
        (ArgKind::Flag, Some(_)) => {
            return Err(Error::Option(format!(
                "option does not take a value: {spelling}"
            )));
        }
        (ArgKind::Value, None) => match rest.next() {
            Some(value) => (Some(value), true),
            None => return Err(missing(&spelling)),
        },
        (ArgKind::EqualsValue | ArgKind::JoinedValue, None) => return Err(missing(&spelling)),
        (_, Some(value)) => (Some(value), false),
    };
    Ok(Matched {
        def,
        spelling,
        value,
        separate,
    })
}

/// Whether `path` names a module-definition file (`*.def`, in any case).
fn is_def_file(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.as_encoded_bytes().eq_ignore_ascii_case(b"def"))
}

fn missing(spelling: &str) -> Error {
    Error::Option(format!("missing argument to {spelling}"))
}

fn bad_value(m: &Matched, value: &str) -> Error {
    Error::Option(format!("invalid value for {}: {value}", m.spelling))
}

fn required(m: &Matched) -> Result<&[u8]> {
    m.value.as_deref().ok_or_else(|| missing(&m.spelling))
}

fn text(m: &Matched) -> Result<String> {
    String::from_utf8(required(m)?.to_vec())
        .map_err(|_| Error::Option(format!("{}: value is not valid UTF-8", m.spelling)))
}

fn path(m: &Matched) -> Result<PathBuf> {
    Ok(response::bytes_to_path(required(m)?))
}

fn integer(m: &Matched) -> Result<u64> {
    let value = text(m)?;
    parse_int(&value).ok_or_else(|| bad_value(m, &value))
}

fn hex(m: &Matched) -> Result<u64> {
    let value = text(m)?;
    parse_hex(&value).ok_or_else(|| bad_value(m, &value))
}

/// Applies a 32-bit Arm option.
fn apply_arm(arm: &mut ArmOptions, action: ArmAction, m: &Matched) -> Result<()> {
    match action {
        ArmAction::Target1Rel(on) => arm.target1_rel = on,
        ArmAction::Target2 => {
            arm.target2 = Some(match text(m)?.as_str() {
                "rel" => ArmTarget2::Rel,
                "abs" => ArmTarget2::Abs,
                "got-rel" => ArmTarget2::GotRel,
                other => return Err(bad_value(m, other)),
            });
        }
        ArmAction::LongPlt => arm.long_plt = true,
        ArmAction::PicVeneer => arm.pic_veneer = true,
        ArmAction::UseBlx => arm.use_blx = true,
        ArmAction::FixArm1176(on) => arm.fix_arm1176 = on,
        ArmAction::FixCortexA8(on) => arm.fix_cortex_a8 = Some(on),
        ArmAction::FixV4bx(fix) => arm.fix_v4bx = fix,
        ArmAction::Vfp11Fix => {
            arm.vfp11_denorm_fix = match text(m)?.as_str() {
                "none" => Vfp11Fix::None,
                "scalar" => Vfp11Fix::Scalar,
                "vector" => Vfp11Fix::Vector,
                other => return Err(bad_value(m, other)),
            };
        }
        ArmAction::Stm32l4xxFix => {
            arm.fix_stm32l4xx = match m.value.is_some().then(|| text(m)).transpose()?.as_deref() {
                None | Some("default") => Stm32l4xxFix::Default,
                Some("none") => Stm32l4xxFix::None,
                Some("all") => Stm32l4xxFix::All,
                Some(other) => return Err(bad_value(m, other)),
            };
        }
        ArmAction::ThumbEntry => arm.thumb_entry = Some(text(m)?),
        ArmAction::CmseImplib => arm.cmse_implib = true,
        ArmAction::InImplib => arm.in_implib = Some(path(m)?),
    }
    Ok(())
}

/// A PE alignment: a `strtoul`-style integer that fits in 32 bits.
fn alignment(m: &Matched) -> Result<u32> {
    let value = integer(m)?;
    u32::try_from(value).map_err(|_| bad_value(m, &text(m).unwrap_or_default()))
}

/// A PE version field: a `strtoul`-style integer that fits in 16 bits.
fn version_field(m: &Matched) -> Result<u16> {
    let value = integer(m)?;
    u16::try_from(value).map_err(|_| bad_value(m, &text(m).unwrap_or_default()))
}

/// `--stack` and `--heap`: `RESERVE[,COMMIT]`, keeping `current`'s commit
/// size when only a reserve is given, as GNU ld's PE emulations do.
fn reserve_and_commit(m: &Matched, current: (u64, u64)) -> Result<(u64, u64)> {
    let value = text(m)?;
    let (reserve, commit) = match value.split_once(',') {
        Some((reserve, commit)) => (reserve, Some(commit)),
        None => (value.as_str(), None),
    };
    let reserve = parse_int(reserve).ok_or_else(|| bad_value(m, &value))?;
    let commit = match commit {
        Some(commit) => parse_int(commit).ok_or_else(|| bad_value(m, &value))?,
        None => current.1,
    };
    Ok((reserve, commit))
}

/// A comma-separated list of names, as `--exclude-symbols` takes.
fn comma_list(m: &Matched) -> Result<Vec<String>> {
    Ok(text(m)?
        .split([',', ' '])
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect())
}

fn one_of(m: &Matched, allowed: &[&str]) -> Result<String> {
    let value = text(m)?;
    if allowed.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(bad_value(m, &value))
    }
}

/// Parses an integer the way `strtoul(s, 0)` does: `0x` hex, leading-`0`
/// octal, otherwise decimal.
fn parse_section_order(list: &str) -> std::result::Result<Vec<SectionOrder>, String> {
    let mut order: Vec<SectionOrder> = Vec::new();
    for token in list.split_ascii_whitespace() {
        let number = |digits: &str| {
            parse_int(digits).ok_or_else(|| format!("parse error: '{token}' has no valid number"))
        };
        let entry = if let Some(address) = token.strip_prefix('=') {
            SectionOrder::Address(number(address)?)
        } else if let Some(align) = token.strip_prefix('%') {
            let align = number(align)?;
            if !align.is_power_of_two() {
                return Err(format!("parse error: '{token}' is not a power of two"));
            }
            SectionOrder::Align(align)
        } else if let Some(name) = token.strip_prefix('!') {
            if name.is_empty() {
                return Err("parse error: '!' has no symbol name".into());
            }
            SectionOrder::Symbol(name.to_owned())
        } else {
            match token.to_ascii_uppercase().as_str() {
                "TEXT" => SectionOrder::Group(SectionGroup::Text),
                "DATA" => SectionOrder::Group(SectionGroup::Data),
                "RODATA" => SectionOrder::Group(SectionGroup::Rodata),
                "BSS" => SectionOrder::Group(SectionGroup::Bss),
                _ if token.starts_with(|c: char| c.is_ascii_alphanumeric() || "_.".contains(c)) => {
                    SectionOrder::Section(token.to_owned())
                }
                _ => return Err(format!("parse error: {token}")),
            }
        };
        let sections =
            |e: &SectionOrder| matches!(e, SectionOrder::Section(_) | SectionOrder::Group(_));
        if entry == SectionOrder::Section("EHDR".into()) && order.iter().any(sections) {
            return Err("EHDR must be the first section".into());
        }
        order.push(entry);
    }
    if order.is_empty() {
        return Err("the list is empty".into());
    }
    Ok(order)
}

fn parse_int(value: &str) -> Option<u64> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if value.len() > 1
        && let Some(octal) = value.strip_prefix('0')
    {
        u64::from_str_radix(octal, 8).ok()
    } else {
        value.parse().ok()
    }
}

/// Parses a hexadecimal address, with or without `0x`, as GNU ld does for
/// `-Ttext` and `--section-start`.
fn parse_hex(value: &str) -> Option<u64> {
    let value = value.trim();
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    u64::from_str_radix(digits, 16).ok()
}

fn build_id(m: &Matched) -> Result<BuildId> {
    if m.value.is_none() {
        return Ok(BuildId::Sha1);
    }
    let style = text(m)?;
    Ok(match style.as_str() {
        "none" => BuildId::None,
        "fast" => BuildId::Fast,
        "md5" => BuildId::Md5,
        "sha1" | "tree" => BuildId::Sha1,
        "uuid" => BuildId::Uuid,
        other => {
            let digits = other
                .strip_prefix("0x")
                .or_else(|| other.strip_prefix("0X"))
                .ok_or_else(|| bad_value(m, other))?;
            decode_hex(digits).ok_or_else(|| bad_value(m, other))?
        }
    })
}

fn decode_hex(digits: &str) -> Option<BuildId> {
    let digits: Vec<u8> = digits.bytes().filter(|&b| b != b'-' && b != b':').collect();
    let (pairs, odd) = digits.as_chunks::<2>();
    if pairs.is_empty() || !odd.is_empty() {
        return None;
    }
    let bytes = pairs
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        })
        .collect::<Option<Vec<u8>>>()?;
    Some(BuildId::Hex(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(args: &[&str]) -> LinkOptions {
        let mut argv = vec!["ld"];
        argv.extend_from_slice(args);
        match parse_gnu_with(&argv, &response::NoFiles) {
            Ok(ParseOutcome::Link(parsed)) => parsed.into_options(),
            other => panic!("{args:?}: {other:?}"),
        }
    }

    #[test]
    fn recognizes_help_and_version() {
        assert!(matches!(
            parse_gnu(&["qld", "--help"]).unwrap(),
            ParseOutcome::Help
        ));
        assert!(matches!(
            parse_gnu(&["qld", "--version"]).unwrap(),
            ParseOutcome::Version
        ));
        assert!(matches!(
            parse_gnu(&["qld", "-v"]).unwrap(),
            ParseOutcome::Version
        ));
    }

    #[test]
    fn version_line_is_detected_as_gnu_compatible() {
        // autoconf and libtool look for "GNU" in `ld -v` output.
        assert!(crate::version_line().contains("GNU"));
    }

    #[test]
    fn empty_command_line_is_an_error() {
        assert!(parse_gnu(&["qld"]).is_err());
    }

    #[test]
    fn integers_follow_strtoul() {
        assert_eq!(parse_int("0x1000"), Some(0x1000));
        assert_eq!(parse_int("010"), Some(8));
        assert_eq!(parse_int("0"), Some(0));
        assert_eq!(parse_int("4096"), Some(4096));
        assert_eq!(parse_int("09"), None);
        assert_eq!(parse_int("x"), None);
        assert_eq!(parse_hex("1000"), Some(0x1000));
        assert_eq!(parse_hex("0x400000"), Some(0x40_0000));
        assert_eq!(parse_hex("g"), None);
    }

    #[test]
    fn short_option_values_and_long_equals() {
        let o = link(&["-soname=libx.so", "-hliby.so", "a.o"]);
        assert_eq!(o.soname.as_deref(), Some("liby.so"));
        let o = link(&["-omagic", "a.o"]);
        assert_eq!(o.output, Some(PathBuf::from("magic")));
    }

    #[test]
    fn usage_lists_implemented_options_only() {
        let help = usage();
        assert!(help.contains("--gc-sections"));
        assert!(help.contains("-Bstatic, -static, -dn, -non_shared"));
        assert!(help.contains("-z now"));
        assert!(!help.contains("--incremental"));
    }
}
