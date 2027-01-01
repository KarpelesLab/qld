//! Command-line option model and the argv front ends that fill it in.
//!
//! [`LinkOptions`] is plain data: it performs no I/O, resolves no paths and
//! opens no files. Library users can build one directly instead of going
//! through argv. Path resolution happens later, in the driver.
//!
//! - [`options`]: the option model.
//! - [`parse`]: flavor selection and the GNU parser.
//! - [`darwin`]: the Apple ld64 options and parser.
//! - [`response`]: `@file` expansion, through a [`FileReader`] so tests stay
//!   hermetic.
//! - [`print`](mod@print): what `--print-output-format` and `--print-sysroot` print.
//!
//! Parsing rules, flavors and the option table policy are specified in
//! `docs/compatibility.md`.
//!
//! # Building options
//!
//! Every type a caller needs is re-exported here, and the common ones at
//! the crate root. Structs and enums that will grow are
//! `#[non_exhaustive]`: start from [`LinkOptions::new`] (or
//! `Default::default()`, which is the same) and assign fields, and match
//! enums with a wildcard arm.
//!
//! ```
//! use qld::args::{BuildId, InputAttrs, InputKind, LinkOptions, OutputKind, StripMode};
//!
//! let mut options = LinkOptions::new();
//! options.kind = OutputKind::Pie;
//! options.output = Some("hello".into());
//! options.search_paths.push("/usr/lib64".into());
//! options.gc_sections = true;
//! options.strip = StripMode::Debug;
//! options.build_id = BuildId::Sha1;
//! options.push_input(InputKind::File("crt1.o".into()), InputAttrs::default());
//! options.push_input(InputKind::File("hello.o".into()), InputAttrs::default());
//! // `-lc` after `--as-needed`:
//! let mut attrs = InputAttrs::default();
//! attrs.as_needed = true;
//! options.push_input(InputKind::Library("c".into()), attrs);
//!
//! assert_eq!(options.inputs.len(), 3);
//! assert_eq!(options.inputs[2].position, 2);
//! ```
//!
//! The same options come out of a command line:
//!
//! ```
//! use qld::args::{NoFiles, OutputKind, ParseOutcome, parse_gnu_with};
//!
//! let argv = ["ld", "-pie", "--gc-sections", "-o", "hello", "hello.o", "-lc"];
//! // `parse_gnu_with` reads no response file from disk and no environment
//! // variable; `parse_gnu` is what the `qld` binary calls.
//! match parse_gnu_with(&argv, &NoFiles)? {
//!     ParseOutcome::Link(parsed) => {
//!         let options = parsed.options();
//!         assert_eq!(options.kind, OutputKind::Pie);
//!         assert!(options.gc_sections);
//!         assert_eq!(options.inputs.len(), 2);
//!     }
//!     _ => unreachable!("no --help, --version or --print-* here"),
//! }
//! # Ok::<(), qld::Error>(())
//! ```

pub mod darwin;
pub(crate) mod emulation;
pub mod options;
pub mod parse;
pub mod print;
mod report;
pub mod response;
pub(crate) mod table;

pub use darwin::{
    Arch, DarwinArgs, DarwinLto, LoadMode, MachOutputType, PackedVersion, PlatformVersion,
    UndefinedTreatment, UuidMode,
};
pub use options::{
    Aarch64Features, AndroidMemtagMode, ArmOptions, ArmTarget2, AutoImageBase, BuildId,
    CallGraphSort, CallNop, CancelToken, ColorChoice, CompressSections, DebugCompression,
    DiscardMode, DynamicFlags, ExecStack, FeatureMark, Flavor, FunctionPad, GotType, HashStyle,
    IcfMode, InputAttrs, InputFormat, InputKind, InputSpec, LandingPads, LinkOptions, MagicMode,
    OrphanHandling, OutputBacking, OutputBuffer, OutputCompleteHook, OutputFormat, OutputKind,
    PeArgs, PeExplicit, PeHybrid, Ppc64PltOptions, PropertyReport, ReportLevel, RiscvFeatures,
    SectionGroup, SectionOrder, SeparateCode, SortCommon, SortSection, Stm32l4xxFix, StripMode,
    SymbolicMode, TextOutput, TimeTrace, UnresolvedSymbols, V4bxFix, Vfp11Fix, Visibility,
    WarnExecStack, X86Features,
};
pub use parse::{
    ParseOutcome, Parsed, parse_darwin, parse_darwin_with, parse_gnu, parse_gnu_with,
    select_flavor, usage, usage_for,
};
pub use print::PrintRequest;
pub use report::{
    ArchiveExtraction, ArchiveStats, LinkReport, LinkSection, StageTiming, SymbolCount,
};
pub use response::{FileReader, FsReader, NoFiles};
