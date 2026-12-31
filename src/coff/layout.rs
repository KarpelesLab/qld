//! Output sections, grouped-section ordering and addresses.
//!
//! The placement rules reproduce the default script of GNU `ld`'s `i386pep`
//! emulation (`ld -m i386pep --verbose`), which is what MinGW expects:
//!
//! | Output | Inputs, in order |
//! | --- | --- |
//! | `.text` | `.init`, `.text`, `.text$*`, `.text.*`, `.gnu.linkonce.t.*`, `.glue_7t`, `.glue_7`, `.fini`, `.gcc_exc`, `.gcc_except_table` |
//! | `.data` | `.data`, `.data2`, `.data$*`, `.jcr`, `.data_cygwin_nocopy` |
//! | `.rdata` | `.rdata`, `.rdata$*`, the pseudo-relocation list, `.didat$2`, `.didat$3`, a null delay import descriptor, `.didat$4`, `.didat$6`, `.didat$7`, `.ctors*`, `.dtors*`, `.CRT$*` |
//! | `.didat` | `.didat$5` |
//! | `.eh_frame`, `.pdata`, `.xdata` | `.eh_frame*`, `.pdata*`, `.xdata*` |
//! | `.bss` | `.bss`, `.bss$*`, common symbols |
//! | `.edata` | `.edata` |
//! | `.idata` | `.idata$2`, `.idata$3`, a null directory entry, `.idata$4`, `.idata$5`, `.idata$6`, `.idata$7` |
//! | `.tls` | `.tls$AAA`, `.tls`, `.tls$*`, `.tls$ZZZ` |
//! | `.rsrc` | `.rsrc`, `.rsrc$*` |
//! | `.reloc` | the base relocations |
//! | `.stab`, `.debug_*` | after `.reloc`, in the script's order |
//!
//! Sections with a `$` in their name are *grouped sections*: the output name
//! is the part before the `$`, and the contributions are ordered by the whole
//! name. The `.idata$N` groups are ordered by the contributing file name
//! instead (GNU `ld`'s `SORT(*)`), which is what makes a `dlltool` import
//! library's head, symbol and tail members land in the right order. The
//! `.didat$N` of delay import libraries are those of binutils 2.47's script;
//! older ones have no rule for them.
//!
//! Anything a rule does not match is an orphan: it gets an output section
//! named after the part before its `$`, placed where GNU `ld`'s
//! `place_orphan` (`pe.em`, `pep.em`) puts it, by the flags of the first
//! input section of that name: code after `.text`, writable data after
//! `.data`, read-only data after `.rdata` and uninitialized data after
//! `.bss`, each in the order the orphans are first seen. Debugging sections
//! follow `.reloc`, and a section with no contents flag closes the image.
//!
//! `i386pe`'s script differs in three places, which the recipe follows for
//! PE32 images: the constructor lists start and end with 4-byte rather than
//! 8-byte words, and `.text`, `.rdata` and `.idata` have no 8-byte
//! alignments. The i386 SafeSEH table goes at the end of `.rdata`, and an
//! ARM64 input section may be followed by its range-extension thunks.
//!
//! An ARM64EC image ([`super::ec`]) has another recipe for three sections.
//! `.text` and every other section of code holds its ARM64EC code first and
//! its x86-64 code after it, on pages of its own; `.wowthk$*` and
//! `.hexpthk`, the thunks, are code. `.rdata` starts with the import
//! address table, on pages of its own, and ends with the metadata tables
//! and the auxiliary import address table. `.pdata` holds the ARM64 entries
//! first. In an ARM64X image ([`super::ec::hybrid`]) native ARM64 code
//! comes before the ARM64EC code, on pages of its own too, and the lists of
//! the C runtime and the thread-local template are laid out twice.
//!
//! A linker script replaces all of this; see [`super::script`], which
//! produces the same [`Layout`]. [`default_script`] is the recipe as a
//! script, for the scripts that add to the built-in layout.

#![deny(clippy::arithmetic_side_effects)]

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::error::{Error, Result};

use super::arm64::Thunks;
use super::inputs::CoffInput;
use super::machine::Machine;
use super::options::PeOptions;
use super::read::consts::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_SHARED, IMAGE_SCN_MEM_WRITE,
};

/// How the contributions matched by a rule are ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    /// Input order.
    None,
    /// By section name, so `.text$a` precedes `.text$b`.
    ByName,
    /// By the contributing file's name, then input order: GNU `ld`'s
    /// `SORT(*)(.idata$N)`.
    ByFile,
}

/// How a rule matches an input section name.
#[derive(Clone, Copy, Debug)]
enum Match {
    /// The name is exactly this.
    Exact(&'static [u8]),
    /// The name starts with this.
    Prefix(&'static [u8]),
}

impl Match {
    fn matches(self, name: &[u8]) -> bool {
        match self {
            Self::Exact(text) => name == text,
            Self::Prefix(text) => name.starts_with(text),
        }
    }
}

/// One placement rule: where a set of input section names goes.
#[derive(Clone, Copy, Debug)]
struct Rule {
    output: &'static [u8],
    pattern: Match,
    sort: Sort,
    half: Half,
}

/// The inputs a rule takes: those of either half of an ARM64X image, or all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Half {
    All,
    Native,
    Ec,
}

impl Rule {
    fn matches(&self, name: &[u8], native: bool) -> bool {
        let half = match self.half {
            Half::All => true,
            Half::Native => native,
            Half::Ec => !native,
        };
        half && self.pattern.matches(name)
    }
}

const fn rule(output: &'static [u8], pattern: Match, sort: Sort) -> Rule {
    Rule {
        output,
        pattern,
        sort,
        half: Half::All,
    }
}

/// A position in an output section the linker names, and the bytes (if any)
/// it inserts there. Most markers only record where a linker-defined symbol
/// goes; see [`super::defined`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    /// `etext`, after the last `.text` contribution.
    Etext,
    /// `__data_start__`.
    DataStart,
    /// `__data_end__`.
    DataEnd,
    /// `__rt_psrelocs_start`, the MinGW pseudo-relocation list.
    PseudoStart,
    /// `__rt_psrelocs_end`.
    PseudoEnd,
    /// `__CTOR_LIST__`: `LONG(-1); LONG(-1);` before the `.ctors` inputs.
    CtorHead,
    /// `LONG(0); LONG(0);` after them.
    CtorTail,
    /// `__DTOR_LIST__`.
    DtorHead,
    /// The `.dtors` terminator.
    DtorTail,
    /// `___crt_xc_start__`, before the C initializers.
    CrtXcStart,
    /// `___crt_xc_end__`.
    CrtXcEnd,
    /// `___crt_xi_start__`, before the C++ initializers.
    CrtXiStart,
    /// `___crt_xi_end__`.
    CrtXiEnd,
    /// `___crt_xl_start__`, before the TLS callbacks.
    CrtXlStart,
    /// `___crt_xp_start__`, before the pre-termination routines.
    CrtXpStart,
    /// `___crt_xp_end__`.
    CrtXpEnd,
    /// `___crt_xt_start__`, before the termination routines.
    CrtXtStart,
    /// `___crt_xt_end__`.
    CrtXtEnd,
    /// `___crt_xd_start__`, before the dynamic TLS initializers.
    CrtXdStart,
    /// `___crt_xd_end__`.
    CrtXdEnd,
    /// The null import directory entry after `.idata$3`.
    IdataNull,
    /// `__DELAY_IMPORT_DIRECTORY_start__`, before the delay import
    /// descriptors.
    DelayStart,
    /// `__DELAY_IMPORT_DIRECTORY_end__`, and a null descriptor if there are
    /// any before it.
    DelayEnd,
    /// `__IAT_start__`, before the import address table.
    IatStart,
    /// `__IAT_end__`.
    IatEnd,
    /// `___tls_start__`.
    TlsStart,
    /// `___tls_end__`.
    TlsEnd,
    /// The i386 SafeSEH handler table, `___safe_se_handler_table`, at the
    /// end of `.rdata`.
    SafeSehTable,
    /// The ARM64EC code map.
    CodeMap,
    /// The ARM64EC table of export thunks.
    CodeRanges,
    /// The auxiliary import address table of an ARM64EC image.
    AuxIat,
    /// The copy of it.
    AuxIatCopy,
    /// The ARM64 entries of an ARM64EC image's `.pdata`.
    ArmPdata,
    /// The x86-64 entries after them.
    X64Pdata,
}

/// One step of the output section recipe: a rule, a marker or an alignment.
#[derive(Clone, Copy, Debug)]
enum Step {
    Place(Rule),
    Insert(&'static [u8], Marker),
    Align(&'static [u8], u32),
    /// An alignment only the PE32+ scripts (`i386pep`, `arm64pe`) have;
    /// `i386pe` packs these places to 4 bytes.
    AlignWide(&'static [u8], u32),
    /// An alignment for the inputs of the next rule, if there are any.
    AlignNext(&'static [u8], u32),
    /// The alignment of the output section.
    AlignSelf(&'static [u8]),
    /// [`Insert`](Self::Insert), for the native half of an ARM64X image.
    InsertNative(&'static [u8], Marker),
}

impl Step {
    /// The output section the step builds.
    fn output(&self) -> &'static [u8] {
        match self {
            Self::Place(rule) => rule.output,
            Self::Insert(name, _)
            | Self::InsertNative(name, _)
            | Self::AlignSelf(name)
            | Self::Align(name, _)
            | Self::AlignWide(name, _)
            | Self::AlignNext(name, _) => name,
        }
    }
}

/// The recipe, in output order. Output sections appear in the order their
/// first step does.
const RECIPE: &[Step] = &[
    Step::Place(rule(b".text", Match::Exact(b".init"), Sort::None)),
    Step::Place(rule(b".text", Match::Exact(b".text"), Sort::None)),
    Step::Place(rule(b".text", Match::Prefix(b".text$"), Sort::ByName)),
    Step::Place(rule(b".text", Match::Prefix(b".text."), Sort::None)),
    Step::Place(rule(
        b".text",
        Match::Prefix(b".gnu.linkonce.t."),
        Sort::None,
    )),
    Step::Place(rule(b".text", Match::Exact(b".glue_7t"), Sort::None)),
    Step::Place(rule(b".text", Match::Exact(b".glue_7"), Sort::None)),
    Step::AlignWide(b".text", 8),
    Step::Place(rule(b".text", Match::Exact(b".fini"), Sort::None)),
    Step::Place(rule(b".text", Match::Exact(b".gcc_exc"), Sort::None)),
    Step::Place(rule(
        b".text",
        Match::Exact(b".gcc_except_table"),
        Sort::None,
    )),
    Step::Insert(b".text", Marker::Etext),
    Step::Insert(b".data", Marker::DataStart),
    Step::Place(rule(b".data", Match::Exact(b".data"), Sort::None)),
    Step::Place(rule(b".data", Match::Exact(b".data2"), Sort::None)),
    Step::Place(rule(b".data", Match::Prefix(b".data$"), Sort::ByName)),
    Step::Place(rule(b".data", Match::Prefix(b".data."), Sort::None)),
    Step::Place(rule(
        b".data",
        Match::Prefix(b".gnu.linkonce.d."),
        Sort::None,
    )),
    Step::Place(rule(b".data", Match::Exact(b".jcr"), Sort::None)),
    Step::Insert(b".data", Marker::DataEnd),
    Step::Place(rule(
        b".data",
        Match::Exact(b".data_cygwin_nocopy"),
        Sort::None,
    )),
    Step::Place(rule(b".rdata", Match::Exact(b".rdata"), Sort::None)),
    Step::Place(rule(b".rdata", Match::Prefix(b".rdata$"), Sort::ByName)),
    Step::Place(rule(b".rdata", Match::Prefix(b".rdata."), Sort::None)),
    Step::Place(rule(b".rdata", Match::Exact(b".rodata"), Sort::None)),
    Step::Place(rule(b".rdata", Match::Prefix(b".rodata."), Sort::None)),
    Step::Place(rule(
        b".rdata",
        Match::Prefix(b".gnu.linkonce.r."),
        Sort::None,
    )),
    Step::Align(b".rdata", 4),
    Step::Insert(b".rdata", Marker::PseudoStart),
    Step::Place(rule(
        b".rdata",
        Match::Exact(b".rdata_runtime_pseudo_reloc"),
        Sort::None,
    )),
    Step::Insert(b".rdata", Marker::PseudoEnd),
    Step::AlignWide(b".rdata", 8),
    Step::Insert(b".rdata", Marker::DelayStart),
    Step::Place(rule(b".rdata", Match::Exact(b".didat$2"), Sort::ByFile)),
    Step::Place(rule(b".rdata", Match::Exact(b".didat$3"), Sort::ByFile)),
    Step::Insert(b".rdata", Marker::DelayEnd),
    Step::AlignWide(b".rdata", 8),
    Step::Place(rule(b".rdata", Match::Exact(b".didat$4"), Sort::ByFile)),
    Step::Place(rule(b".rdata", Match::Exact(b".didat$6"), Sort::ByFile)),
    Step::Place(rule(b".rdata", Match::Exact(b".didat$7"), Sort::ByFile)),
    Step::AlignWide(b".rdata", 8),
    Step::Insert(b".rdata", Marker::CtorHead),
    Step::Place(rule(b".rdata", Match::Exact(b".ctors"), Sort::None)),
    Step::Place(rule(b".rdata", Match::Exact(b".ctor"), Sort::None)),
    Step::Place(rule(b".rdata", Match::Prefix(b".ctors."), Sort::ByName)),
    Step::Insert(b".rdata", Marker::CtorTail),
    Step::Insert(b".rdata", Marker::DtorHead),
    Step::Place(rule(b".rdata", Match::Exact(b".dtors"), Sort::None)),
    Step::Place(rule(b".rdata", Match::Exact(b".dtor"), Sort::None)),
    Step::Place(rule(b".rdata", Match::Prefix(b".dtors."), Sort::ByName)),
    Step::Insert(b".rdata", Marker::DtorTail),
    Step::Insert(b".rdata", Marker::CrtXcStart),
    Step::Place(rule(b".rdata", Match::Prefix(b".CRT$XC"), Sort::ByName)),
    Step::Insert(b".rdata", Marker::CrtXcEnd),
    Step::Insert(b".rdata", Marker::CrtXiStart),
    Step::Place(rule(b".rdata", Match::Prefix(b".CRT$XI"), Sort::ByName)),
    Step::Insert(b".rdata", Marker::CrtXiEnd),
    Step::Insert(b".rdata", Marker::CrtXlStart),
    Step::Place(rule(b".rdata", Match::Prefix(b".CRT$XL"), Sort::ByName)),
    Step::Insert(b".rdata", Marker::CrtXpStart),
    Step::Place(rule(b".rdata", Match::Prefix(b".CRT$XP"), Sort::ByName)),
    Step::Insert(b".rdata", Marker::CrtXpEnd),
    Step::Insert(b".rdata", Marker::CrtXtStart),
    Step::Place(rule(b".rdata", Match::Prefix(b".CRT$XT"), Sort::ByName)),
    Step::Insert(b".rdata", Marker::CrtXtEnd),
    Step::Insert(b".rdata", Marker::CrtXdStart),
    Step::Place(rule(b".rdata", Match::Prefix(b".CRT$XD"), Sort::ByName)),
    Step::Insert(b".rdata", Marker::CrtXdEnd),
    Step::Place(rule(b".rdata", Match::Prefix(b".CRT$"), Sort::ByName)),
    Step::Align(b".rdata", 4),
    Step::Insert(b".rdata", Marker::SafeSehTable),
    Step::Place(rule(b".didat", Match::Exact(b".didat$5"), Sort::ByFile)),
    Step::Place(rule(b".eh_frame", Match::Prefix(b".eh_frame"), Sort::None)),
    Step::Place(rule(b".pdata", Match::Prefix(b".pdata"), Sort::None)),
    Step::Place(rule(b".xdata", Match::Prefix(b".xdata"), Sort::None)),
    Step::Place(rule(b".bss", Match::Exact(b".bss"), Sort::None)),
    Step::Place(rule(b".bss", Match::Prefix(b".bss$"), Sort::ByName)),
    Step::Place(rule(b".bss", Match::Prefix(b".bss."), Sort::None)),
    Step::Place(rule(
        b".bss",
        Match::Prefix(b".gnu.linkonce.b."),
        Sort::None,
    )),
    Step::Place(rule(b".edata", Match::Exact(b".edata"), Sort::None)),
    Step::Place(rule(b".idata", Match::Exact(b".idata$2"), Sort::ByFile)),
    Step::Place(rule(b".idata", Match::Exact(b".idata$3"), Sort::ByFile)),
    Step::Insert(b".idata", Marker::IdataNull),
    Step::AlignWide(b".idata", 8),
    Step::Place(rule(b".idata", Match::Exact(b".idata$4"), Sort::ByFile)),
    Step::Insert(b".idata", Marker::IatStart),
    Step::Place(rule(b".idata", Match::Exact(b".idata$5"), Sort::ByFile)),
    Step::Insert(b".idata", Marker::IatEnd),
    Step::Place(rule(b".idata", Match::Exact(b".idata$6"), Sort::ByFile)),
    Step::Place(rule(b".idata", Match::Exact(b".idata$7"), Sort::ByFile)),
    Step::Insert(b".tls", Marker::TlsStart),
    Step::Place(rule(b".tls", Match::Exact(b".tls$AAA"), Sort::None)),
    Step::Place(rule(b".tls", Match::Exact(b".tls"), Sort::None)),
    Step::Place(rule(b".tls", Match::Exact(b".tls$"), Sort::None)),
    Step::Place(rule(b".tls", Match::Prefix(b".tls$"), Sort::ByName)),
    Step::Insert(b".tls", Marker::TlsEnd),
];

/// [`RECIPE`], with what differs in an ARM64EC image.
fn recipe(machine: Machine) -> Cow<'static, [Step]> {
    if !machine.is_ec() {
        return Cow::Borrowed(RECIPE);
    }
    const RDATA: &[u8] = b".rdata";
    let iat = |name: &'static [u8]| Step::Place(rule(RDATA, Match::Exact(name), Sort::ByFile));
    let is_iat = |step: &Step| match step {
        Step::Place(rule) => matches!(rule.pattern, Match::Exact(b".idata$5")),
        Step::Insert(_, marker) => matches!(marker, Marker::IatStart | Marker::IatEnd),
        _ => false,
    };
    let mut steps = Vec::with_capacity(RECIPE.len().saturating_add(16));
    let mut last = None;
    for step in RECIPE.iter().filter(|step| !is_iat(step)) {
        let name = step.output();
        if last != Some(name) {
            if last == Some(RDATA) {
                steps.extend([
                    Step::Align(RDATA, 8),
                    Step::Insert(RDATA, Marker::CodeMap),
                    Step::Insert(RDATA, Marker::CodeRanges),
                    Step::Align(RDATA, 8),
                    Step::Insert(RDATA, Marker::AuxIatCopy),
                    iat(b".idata$a"),
                    Step::AlignNext(RDATA, EC_PAGE),
                    Step::Insert(RDATA, Marker::AuxIat),
                    iat(b".idata$9"),
                ]);
            }
            if name == RDATA {
                steps.extend([
                    Step::Insert(RDATA, Marker::IatStart),
                    iat(b".idata$5"),
                    Step::Align(RDATA, EC_PAGE),
                    Step::Insert(RDATA, Marker::IatEnd),
                ]);
            }
            last = Some(name);
        }
        steps.push(*step);
        if let Step::Place(rule) = step
            && matches!(rule.pattern, Match::Prefix(b".text$"))
        {
            steps.push(Step::Place(self::rule(
                b".text",
                Match::Prefix(b".wowthk"),
                Sort::ByName,
            )));
        }
    }
    if machine.is_hybrid() {
        // What the runtime finds between two symbols, each half has for
        // itself: the lists in `.rdata`, and the thread-local template.
        let is = |pattern: &'static [u8]| {
            move |step: &Step| {
                matches!(step, Step::Place(rule)
                    if matches!(rule.pattern, Match::Prefix(name) if name == pattern))
            }
        };
        let starts = |step: &Step| matches!(step, Step::Insert(_, Marker::PseudoStart));
        split(&mut steps, starts, is(b".CRT$"), Step::Align(RDATA, 8));
        let starts = |step: &Step| matches!(step, Step::Insert(_, Marker::TlsStart));
        let ends = |step: &Step| matches!(step, Step::Insert(_, Marker::TlsEnd));
        split(&mut steps, starts, ends, Step::AlignSelf(b".tls"));
    }
    Cow::Owned(steps)
}

/// Repeats the steps from the first that `starts` to the one that `ends`:
/// once for the native inputs and once for the others, with `between` in
/// the middle.
fn split(
    steps: &mut Vec<Step>,
    starts: impl Fn(&Step) -> bool,
    ends: impl Fn(&Step) -> bool,
    between: Step,
) {
    let (Some(start), Some(end)) = (steps.iter().position(starts), steps.iter().position(ends))
    else {
        return;
    };
    let mut native = Vec::new();
    for step in steps.get_mut(start..=end).unwrap_or_default() {
        native.push(match *step {
            Step::Place(rule) => Step::Place(Rule {
                half: Half::Native,
                ..rule
            }),
            Step::Insert(name, marker) => Step::InsertNative(name, marker),
            other => other,
        });
        if let Step::Place(rule) = step {
            rule.half = Half::Ec;
        }
    }
    native.push(between);
    steps.splice(start..start, native);
}

/// Code of different kinds, and the import address tables, never share a
/// page of an ARM64EC image: the loader and the emulator treat whole pages.
const EC_PAGE: u32 = 0x1000;

/// Output sections created after the orphans, in this order.
const TRAILING: &[&[u8]] = &[b".rsrc", b".reloc"];

/// One piece of an output section.
#[derive(Clone, Debug)]
pub enum Piece {
    /// An input section's contents.
    Input {
        /// Index into the input file list.
        file: u32,
        /// The 1-based COFF section number.
        section: u32,
    },
    /// Bytes the linker generates.
    Fill(Vec<u8>),
    /// Zero bytes (padding, `.bss`, common symbols).
    Zero,
    /// Padding filled with a repeated pattern (a script's `=fill`).
    Pattern(Vec<u8>),
    /// A section the linker generates (`.edata`, `.reloc`), whose bytes are
    /// known by this name once the image is laid out.
    Generated(Vec<u8>),
    /// The ARM64 range-extension thunks for the branches of an input
    /// section, placed right after it.
    Thunks {
        /// Index into the input file list.
        file: u32,
        /// The 1-based COFF section number.
        section: u32,
    },
    /// The four bytes before an ARM64EC function that say where its entry
    /// thunk is.
    EntryThunk {
        /// Index into the input file list.
        file: u32,
        /// The 1-based COFF section number of the function.
        section: u32,
    },
}

/// A placed piece of an output section.
#[derive(Clone, Debug)]
pub struct Chunk {
    /// Offset in the output section.
    pub offset: u32,
    /// Size in bytes.
    pub size: u32,
    /// Where the bytes come from.
    pub piece: Piece,
}

/// One output section of the image.
#[derive(Clone, Debug, Default)]
pub struct OutSection {
    /// The section name, as written in the header.
    pub name: Vec<u8>,
    /// `Characteristics`.
    pub characteristics: u32,
    /// RVA of the section.
    pub rva: u32,
    /// Size in memory.
    pub virtual_size: u32,
    /// Size in the file, rounded up to the file alignment.
    pub raw_size: u32,
    /// File offset of the contents, or 0 for `.bss`.
    pub file_offset: u32,
    /// The pieces, in order.
    pub chunks: Vec<Chunk>,
    /// Highest alignment any contribution requires.
    pub align: u32,
}

impl OutSection {
    /// Whether the section has no file contents.
    #[must_use]
    pub fn is_bss(&self) -> bool {
        self.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
            && self.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA == 0
    }
}

/// The `Characteristics` GNU `ld` gives each known output section.
#[must_use]
pub fn characteristics_for(name: &[u8]) -> u32 {
    const R: u32 = IMAGE_SCN_MEM_READ;
    const W: u32 = IMAGE_SCN_MEM_WRITE;
    const X: u32 = IMAGE_SCN_MEM_EXECUTE;
    const DATA: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA;
    const BSS: u32 = IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    const CODE: u32 = IMAGE_SCN_CNT_CODE;
    match name {
        b".text" => CODE | X | R,
        b".data" | b".didat" | b".tls" => DATA | R | W,
        b".bss" => BSS | R | W,
        b".reloc" => DATA | IMAGE_SCN_MEM_DISCARDABLE | R,
        _ if name.starts_with(b".debug") || name == b".stab" || name == b".stabstr" => {
            DATA | IMAGE_SCN_MEM_DISCARDABLE | R
        }
        _ => DATA | R,
    }
}

/// Where a live input section is placed, and how its group is ordered.
#[derive(Clone, Copy, Debug)]
struct Placed {
    step: u32,
    sort: Sort,
    file: u32,
    section: u32,
}

/// The plan for the whole image.
#[derive(Debug, Default)]
pub struct Layout {
    /// The output sections, in image order.
    pub sections: Vec<OutSection>,
    /// RVA of each input section: `rvas[file][section - 1]`.
    pub rvas: Vec<Vec<u32>>,
    /// Which output section each input section landed in, or `u32::MAX`.
    pub outputs: Vec<Vec<u32>>,
    /// Size of the headers, rounded to the file alignment.
    pub size_of_headers: u32,
    /// Size of the image, rounded to the section alignment.
    pub size_of_image: u32,
    /// Total file size.
    pub file_size: u64,
    /// Offset of each marker in its output section, by [`Marker`].
    pub markers: Vec<(Marker, u32, u32)>,
    /// Those of the native half of an ARM64X image, where it has its own.
    pub native_markers: Vec<(Marker, u32, u32)>,
    /// The output section of the thread-local template of an ARM64X image,
    /// and the RVAs where the native template and the other one start.
    pub native_tls: Option<(u32, u32, u32)>,
    /// The range-extension thunks laid out, as planned.
    pub thunks: Thunks,
    /// RVA of each thunk block, by `(file, section)`.
    pub thunk_rvas: BTreeMap<(u32, u32), u32>,
    /// The machine the image is for.
    pub machine: Machine,
    /// Where each of [`LayoutInput::commons`] went, as an output section
    /// (or `u32::MAX`) and an offset.
    pub commons: Vec<(u32, u32)>,
    /// What a linker script layout found besides; `None` for the built-in
    /// layout.
    pub script: Option<super::script::Outcome>,
}

/// The value in [`Layout::outputs`] of an input section a script's
/// `/DISCARD/` or `--gc-sections` took. `u32::MAX` is one that was never part of the link.
pub const DISCARDED: u32 = u32::MAX - 1;

impl Layout {
    /// The output section with this name.
    #[must_use]
    pub fn by_name(&self, name: &[u8]) -> Option<&OutSection> {
        self.sections.iter().find(|section| section.name == name)
    }

    /// The index of the output section with this name.
    #[must_use]
    pub fn index_of(&self, name: &[u8]) -> Option<u32> {
        self.sections
            .iter()
            .position(|section| section.name == name)
            .and_then(|index| u32::try_from(index).ok())
    }

    /// The RVA of input section `section` (1-based) of `file`.
    #[must_use]
    pub fn rva_of(&self, file: usize, section: u32) -> Option<u32> {
        let index = usize::try_from(section.checked_sub(1)?).ok()?;
        self.rvas.get(file)?.get(index).copied()
    }

    /// The output section, RVA and size of a section the linker generates.
    #[must_use]
    pub fn generated(&self, name: &[u8]) -> Option<(u32, u32, u32)> {
        self.sections
            .iter()
            .enumerate()
            .find_map(|(index, section)| {
                let chunk = section
                    .chunks
                    .iter()
                    .find(|chunk| matches!(&chunk.piece, Piece::Generated(made) if made == name))?;
                Some((
                    u32::try_from(index).ok()?,
                    section.rva.wrapping_add(chunk.offset),
                    chunk.size,
                ))
            })
    }

    /// The section index and offset of a marker, for the native half of an
    /// ARM64X image if `native`.
    #[must_use]
    pub fn place(&self, marker: Marker, native: bool) -> Option<(u32, u32)> {
        let find = |markers: &[(Marker, u32, u32)]| {
            markers
                .iter()
                .find(|&&(kind, _, _)| kind == marker)
                .map(|&(_, section, offset)| (section, offset))
        };
        native
            .then(|| find(&self.native_markers))
            .flatten()
            .or_else(|| find(&self.markers))
    }

    /// The RVA and section index of a marker.
    #[must_use]
    pub fn marker(&self, marker: Marker) -> Option<u32> {
        self.markers
            .iter()
            .find(|&&(kind, _, _)| kind == marker)
            .and_then(|&(_, section, offset)| {
                Some(
                    self.sections
                        .get(section as usize)?
                        .rva
                        .wrapping_add(offset),
                )
            })
    }

    /// The end RVA of an output section, aligned up to the section
    /// alignment.
    #[must_use]
    pub fn end_of(&self, name: &[u8], alignment: u32) -> Option<u32> {
        let section = self.by_name(name)?;
        Some(align_up32(
            section.rva.wrapping_add(section.virtual_size),
            alignment,
        ))
    }
}

/// The offsets in `section` between which the non-empty input sections
/// named `name` lie, if it has any.
#[must_use]
pub fn input_range(
    files: &[CoffInput<'_>],
    section: &OutSection,
    name: &[u8],
) -> Option<(u32, u32)> {
    section
        .chunks
        .iter()
        .filter(|chunk| {
            chunk.size > 0
                && matches!(chunk.piece, Piece::Input { file, section }
                    if files
                        .get(file as usize)
                        .and_then(CoffInput::object)
                        .and_then(|parsed| parsed.section(section))
                        .is_some_and(|input| &*input.name == name))
        })
        .map(|chunk| (chunk.offset, chunk.offset.saturating_add(chunk.size)))
        .reduce(|(start, end), (from, to)| (start.min(from), end.max(to)))
}

/// Rounds `value` up to a multiple of `align` (a power of two).
#[must_use]
pub fn align_up32(value: u32, align: u32) -> u32 {
    if align <= 1 {
        return value;
    }
    let mask = align.wrapping_sub(1);
    value.checked_add(mask).map_or(value, |sum| sum & !mask)
}

/// Rounds `value` up to a multiple of `align` (a power of two).
#[must_use]
pub fn align_up64(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    let mask = align.wrapping_sub(1);
    value.checked_add(mask).map_or(value, |sum| sum & !mask)
}

/// A common symbol to allocate in `.bss`.
#[derive(Clone, Copy, Debug)]
pub struct CommonSymbol {
    /// The symbol's ID.
    pub symbol: crate::ids::SymbolId,
    /// Size in bytes.
    pub size: u32,
    /// Alignment in bytes.
    pub align: u32,
}

/// Everything the layout pass needs besides the inputs.
#[derive(Debug)]
pub struct LayoutInput<'i, 'a> {
    /// The inputs.
    pub files: &'i [CoffInput<'a>],
    /// The PE options.
    pub options: &'i PeOptions,
    /// Common symbols, in symbol ID order.
    pub commons: &'i [CommonSymbol],
    /// Extra sections the linker generates, as `(name, size, align)`; their
    /// contents are filled in later.
    pub synthetic: &'i [(Vec<u8>, u32, u32)],
    /// Bytes to reserve for the MinGW runtime pseudo-relocation list, which
    /// sits between the `__RUNTIME_PSEUDO_RELOC_LIST__` bounds in `.rdata`.
    pub pseudo_reloc_size: u32,
    /// The same for the native half of an ARM64X image.
    pub native_pseudo_reloc_size: u32,
    /// ARM64 range-extension thunks, each block placed after the input
    /// section whose branches need it.
    pub thunks: &'i Thunks,
    /// Bytes to reserve for the i386 SafeSEH handler table.
    pub safe_seh_size: u32,
    /// Room to leave before functions (`--functionpadmin`).
    pub function_pad: Option<&'i FunctionPadding>,
    /// What an ARM64EC image needs besides; `None` for any other.
    pub ec: Option<&'i super::ec::Reservation>,
}

/// `--functionpadmin`: how many bytes to leave before a section of code, for
/// an object whose code can be patched.
#[derive(Clone, Debug)]
pub struct FunctionPadding {
    bytes: u32,
    /// Whether that is so of each file.
    files: Vec<bool>,
}

impl FunctionPadding {
    /// Finds the objects that say in their CodeView information that their
    /// code can be patched (`cl /hotpatch`, `clang -fms-hotpatch
    /// -gcodeview`, and any ARM64 object of clang's).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Option`] if the option needs a number for this
    /// machine.
    pub fn new(options: &PeOptions, files: &[CoffInput<'_>]) -> Result<Option<Self>> {
        use super::machine::Machine;
        let bytes = match (options.function_pad, options.target()) {
            (crate::args::FunctionPad::Bytes(bytes), _) => bytes,
            (crate::args::FunctionPad::Machine, Machine::I386) => 5,
            (crate::args::FunctionPad::Machine, Machine::Amd64) => 6,
            (crate::args::FunctionPad::Machine, _) => {
                return Err(Error::Option(
                    "--functionpadmin needs a number for this machine".into(),
                ));
            }
            _ => return Ok(None),
        };
        let is_patchable = |file: &CoffInput<'_>| {
            let sections = file
                .object()
                .into_iter()
                .flat_map(|parsed| &parsed.sections);
            sections
                .filter(|section| &*section.name == b".debug$S")
                .any(|section| is_hotpatchable(&section.data))
        };
        Ok(Some(Self {
            bytes,
            files: files.iter().map(is_patchable).collect(),
        }))
    }

    /// The room to leave before `section` of `file`.
    pub(super) fn before(&self, file: u32, section: &super::object::InputSection<'_>) -> u32 {
        let patchable = self.files.get(file as usize) == Some(&true);
        if patchable && section.header.is_code() {
            self.bytes
        } else {
            0
        }
    }
}

/// Whether the `S_COMPILE3` record of a `.debug$S` section says that the code
/// can be patched.
fn is_hotpatchable(data: &[u8]) -> bool {
    const SIGNATURE_C13: u32 = 4;
    const SUBSECTION_SYMBOLS: u32 = 0xf1;
    const S_COMPILE3: u16 = 0x113c;
    const HOT_PATCH: u32 = 0x4000;
    let word = |at: usize| {
        let bytes = data.get(at..)?.first_chunk::<4>()?;
        Some(u32::from_le_bytes(*bytes))
    };
    let half = |at: usize| {
        let bytes = data.get(at..)?.first_chunk::<2>()?;
        Some(u16::from_le_bytes(*bytes))
    };
    if word(0) != Some(SIGNATURE_C13) {
        return false;
    }
    let mut at = 4usize;
    while let (Some(kind), Some(size)) = (word(at), word(at.saturating_add(4))) {
        let start = at.saturating_add(8);
        let end = start.saturating_add(size as usize);
        let mut record = start;
        while kind == SUBSECTION_SYMBOLS && record < end {
            let (Some(size), Some(kind)) = (half(record), half(record.saturating_add(2))) else {
                break;
            };
            if kind == S_COMPILE3 {
                return word(record.saturating_add(4)).is_some_and(|flags| flags & HOT_PATCH != 0);
            }
            record = record.saturating_add(2).saturating_add(size as usize);
        }
        at = end.saturating_add(3) & !3;
    }
    false
}

/// Assigns every live input section to an output section and gives each one
/// an RVA and a file offset.
///
/// # Errors
///
/// Returns [`Error::Limit`] if the image does not fit in 32 bits.
pub fn layout(input: &LayoutInput<'_, '_>) -> Result<Layout> {
    let options = input.options;
    let recipe = recipe(options.target());
    let mut build = Builder::default();

    // Reserve the known output sections in recipe order, so the image keeps
    // GNU ld's section order even when a rule matches nothing.
    let mut step_output: Vec<usize> = Vec::with_capacity(recipe.len());
    for (index, step) in recipe.iter().enumerate() {
        step_output.push(build.section(step.output(), recipe_rank(index)));
    }
    for (offset, name) in TRAILING.iter().enumerate() {
        let rank = RANK_TRAILING.saturating_add(u32::try_from(offset).unwrap_or(0));
        build.section(name, rank);
    }

    // Assign each live input section to a step, or to an orphan output.
    let mut placements: Vec<Vec<u32>> = Vec::with_capacity(input.files.len());
    for (file_index, file) in input.files.iter().enumerate() {
        let file_index = u32::try_from(file_index).unwrap_or(u32::MAX);
        let Some(parsed) = file.object() else {
            placements.push(Vec::new());
            continue;
        };
        let mut per_section = vec![u32::MAX; parsed.sections.len()];
        for section in &parsed.sections {
            if !section.is_live() {
                if !section.live
                    && let Some(slot) = per_section.get_mut(section.number.wrapping_sub(1) as usize)
                {
                    *slot = DISCARDED;
                }
                continue;
            }
            let name: &[u8] = &section.name;
            let step = recipe.iter().position(|step| match step {
                Step::Place(rule) => rule.matches(name, file.native),
                _ => false,
            });
            let (at, sort, step_index) = match step {
                Some(step) => {
                    let Some(Step::Place(rule)) = recipe.get(step) else {
                        continue;
                    };
                    (
                        step_output.get(step).copied().unwrap_or(0),
                        rule.sort,
                        u32::try_from(step).unwrap_or(u32::MAX),
                    )
                }
                None => {
                    let base = orphan_name(name);
                    let flags = section.header.characteristics;
                    // `.rsrc` from the inputs is no orphan: it goes into the
                    // section that closes the image, wherever its flags
                    // would have put an orphan.
                    let rank = match TRAILING.iter().position(|known| *known == base) {
                        Some(offset) => {
                            RANK_TRAILING.saturating_add(u32::try_from(offset).unwrap_or(0))
                        }
                        None => orphan_rank(&recipe, base, flags),
                    };
                    let at = build.orphan(base, rank);
                    // An orphan's flags are the union of its inputs', as
                    // GNU ld makes them: a writable one must stay writable.
                    if build.orphans.get(at) == Some(&true)
                        && let Some(out) = build.sections.get_mut(at)
                    {
                        out.characteristics |= flags & ORPHAN_FLAGS;
                    }
                    let sort = if base.len() == name.len() {
                        Sort::None
                    } else {
                        Sort::ByName
                    };
                    (at, sort, u32::MAX)
                }
            };
            if let Some(slot) = per_section.get_mut(section.number.wrapping_sub(1) as usize) {
                *slot = u32::try_from(at).unwrap_or(u32::MAX);
            }
            if let Some(list) = build.order.get_mut(at) {
                list.push(Placed {
                    step: step_index,
                    sort,
                    file: file_index,
                    section: section.number,
                });
            }
            if let Some(out) = build.sections.get_mut(at) {
                out.align = out.align.max(section.align);
                if section.header.is_code() {
                    out.characteristics |= IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE;
                }
                // GNU ld's output flags are the union of the inputs': code
                // that also claims initialized data (some i386 runtime
                // objects) makes `.text` count as both.
                if out.characteristics & IMAGE_SCN_CNT_CODE != 0
                    && section.header.is_initialized_data()
                {
                    out.characteristics |= IMAGE_SCN_CNT_INITIALIZED_DATA;
                }
            }
        }
        placements.push(per_section);
    }

    // Sections the linker generates (.reloc, .edata, .rsrc, the import
    // tables); their bytes are filled in after layout.
    for (name, size, align) in input.synthetic {
        let rank = if TRAILING.contains(&name.as_slice()) {
            RANK_TRAILING
        } else {
            RANK_ORPHAN
        };
        let at = build.section(name, rank);
        if let Some(out) = build.sections.get_mut(at) {
            out.align = out.align.max(*align);
            build.pending[at].push(*size);
        }
    }

    // Order the contributions of each output section and place them.
    let pointer = options.target().pointer_size();
    let wide = !options.target().is_pe32();
    let mut markers = Vec::new();
    let mut native_markers = Vec::new();
    let mut common_places: Vec<(u32, u32)> = Vec::with_capacity(input.commons.len());
    for at in 0..build.sections.len() {
        let mut list = std::mem::take(&mut build.order[at]);
        sort_contributions(&mut list, input.files);
        let pending = std::mem::take(&mut build.pending[at]);
        let mut chunks: Vec<Chunk> = Vec::with_capacity(list.len());
        let name = build.sections[at].name.clone();
        let align = build.sections[at].align;
        let mut offset = 0u32;
        let mut cursor = 0usize;
        let kinds =
            input.ec.is_some() && build.sections[at].characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
        if kinds {
            // Code of one kind together; the recipe's steps come second.
            let kind_of = |placed: &Placed| kind_of(input.files, placed);
            list.sort_by_key(kind_of);
            let mut last = None;
            for placed in &list {
                let kind = kind_of(placed);
                if kind.is_some() && last.is_some_and(|last| last != kind) {
                    offset = align_up32(offset, EC_PAGE);
                }
                if kind.is_some() {
                    last = Some(kind);
                }
                offset = push_input(&mut chunks, input, *placed, offset);
            }
            cursor = list.len();
        } else if input.ec.is_some() && name == b".pdata" {
            list.sort_by_key(|placed| kind_of_file(input.files, placed));
        }
        for (step_index, step) in recipe.iter().enumerate() {
            let step_index = u32::try_from(step_index).unwrap_or(u32::MAX);
            match step {
                Step::Align(step_name, step_align) if *step_name == name.as_slice() => {
                    offset = align_up32(offset, *step_align);
                }
                Step::AlignWide(step_name, step_align) if wide && *step_name == name.as_slice() => {
                    offset = align_up32(offset, *step_align);
                }
                Step::AlignSelf(step_name) if *step_name == name.as_slice() => {
                    offset = align_up32(offset, align.max(1));
                }
                Step::Insert(step_name, marker) | Step::InsertNative(step_name, marker)
                    if *step_name == name.as_slice() =>
                {
                    let native = matches!(step, Step::InsertNative(..));
                    let bytes = marker_bytes(*marker, pointer);
                    let markers = if native {
                        &mut native_markers
                    } else {
                        &mut markers
                    };
                    markers.push((*marker, u32::try_from(at).unwrap_or(u32::MAX), offset));
                    let delayed = *marker == Marker::DelayEnd
                        && markers
                            .iter()
                            .any(|&(kind, _, start)| kind == Marker::DelayStart && start < offset);
                    if !bytes.is_empty() {
                        let size = u32::try_from(bytes.len()).unwrap_or(0);
                        chunks.push(Chunk {
                            offset,
                            size,
                            piece: Piece::Fill(bytes),
                        });
                        offset = offset.saturating_add(size);
                    }
                    // The pseudo-relocation list the linker generates goes
                    // where GNU ld's script puts the input sections of the
                    // same name: inside the `__RUNTIME_PSEUDO_RELOC_LIST__`
                    // bounds. Its bytes are patched in after layout.
                    let reserved = match marker {
                        Marker::PseudoStart if native => input.native_pseudo_reloc_size,
                        Marker::PseudoStart => input.pseudo_reloc_size,
                        Marker::SafeSehTable => input.safe_seh_size,
                        Marker::DelayEnd if delayed => super::delay::DESCRIPTOR_SIZE,
                        Marker::CodeMap => input.ec.map_or(0, |ec| ec.code_map),
                        Marker::CodeRanges => input.ec.map_or(0, |ec| ec.code_ranges),
                        _ => 0,
                    };
                    let piece = match marker {
                        Marker::CodeMap => Piece::Generated(super::ec::CODE_MAP.to_vec()),
                        Marker::CodeRanges => Piece::Generated(super::ec::CODE_RANGES.to_vec()),
                        _ => Piece::Zero,
                    };
                    if reserved > 0 {
                        chunks.push(Chunk {
                            offset,
                            size: reserved,
                            piece,
                        });
                        offset = offset.saturating_add(reserved);
                    }
                }
                Step::Place(_) => {
                    while let Some(placed) = list.get(cursor).copied() {
                        if placed.step != step_index {
                            break;
                        }
                        cursor = cursor.saturating_add(1);
                        note_pdata(&mut markers, input, &name, at, placed, offset);
                        offset = push_input(&mut chunks, input, placed, offset);
                    }
                }
                Step::AlignNext(step_name, step_align) if *step_name == name.as_slice() => {
                    // The rule comes after a marker.
                    let next = list.get(cursor).map(|placed| placed.step);
                    if next == step_index.checked_add(2) {
                        offset = align_up32(offset, *step_align);
                    }
                }
                _ => {}
            }
        }
        while let Some(placed) = list.get(cursor).copied() {
            cursor = cursor.saturating_add(1);
            offset = push_input(&mut chunks, input, placed, offset);
        }
        if input.ec.is_some() && name == b".pdata" {
            let at = u32::try_from(at).unwrap_or(u32::MAX);
            if !markers.iter().any(|&(kind, _, _)| kind == Marker::X64Pdata) {
                markers.push((Marker::X64Pdata, at, offset));
            }
            if offset > 0 {
                markers.push((Marker::ArmPdata, at, 0));
            }
        }
        if name == b".bss" {
            for common in input.commons {
                let common_align = common.align.max(1);
                offset = align_up32(offset, common_align);
                build.sections[at].align = build.sections[at].align.max(common_align);
                common_places.push((u32::try_from(at).unwrap_or(u32::MAX), offset));
                chunks.push(Chunk {
                    offset,
                    size: common.size,
                    piece: Piece::Zero,
                });
                offset = offset.saturating_add(common.size);
            }
        }
        for size in pending {
            offset = align_up32(offset, align.max(1));
            chunks.push(Chunk {
                offset,
                size,
                piece: Piece::Generated(name.clone()),
            });
            offset = offset.saturating_add(size);
        }
        build.sections[at].virtual_size = offset;
        build.sections[at].chunks = chunks;
    }

    // Drop the empty sections and put the rest in image order.
    let mut keep: Vec<usize> = (0..build.sections.len())
        .filter(|&at| build.sections[at].virtual_size > 0)
        .collect();
    keep.sort_by_key(|&at| (build.ranks[at], at));
    let mut remap = vec![u32::MAX; build.sections.len()];
    for (new, &old) in keep.iter().enumerate() {
        remap[old] = u32::try_from(new).unwrap_or(u32::MAX);
    }
    let mut sections: Vec<OutSection> = Vec::with_capacity(keep.len());
    for &old in &keep {
        sections.push(std::mem::take(&mut build.sections[old]));
    }
    for per_section in &mut placements {
        for slot in per_section.iter_mut() {
            if *slot != DISCARDED {
                *slot = remap.get(*slot as usize).copied().unwrap_or(u32::MAX);
            }
        }
    }
    let remapped = |markers: Vec<(Marker, u32, u32)>| -> Vec<(Marker, u32, u32)> {
        markers
            .into_iter()
            .filter_map(|(marker, at, offset)| {
                let at = remap.get(at as usize).copied()?;
                (at != u32::MAX).then_some((marker, at, offset))
            })
            .collect()
    };
    let markers = remapped(markers);
    let native_markers = remapped(native_markers);

    let commons = common_places
        .into_iter()
        .map(|(at, offset)| (remap.get(at as usize).copied().unwrap_or(u32::MAX), offset))
        .collect();

    // Headers, then the sections, at the section and file alignments.
    let header_size = u64::try_from(super::write::header_size(sections.len(), options.target()))
        .map_err(|_| Error::Limit("too many output sections".into()))?;
    let file_alignment = u64::from(options.file_alignment);
    let section_alignment = options.section_alignment;
    let size_of_headers = u32::try_from(align_up64(header_size, file_alignment))
        .map_err(|_| Error::Limit("PE headers too large".into()))?;
    let mut rva = align_up32(size_of_headers, section_alignment);
    let mut file_offset = u64::from(size_of_headers);
    for section in &mut sections {
        section.rva = rva;
        if section.is_bss() {
            section.raw_size = 0;
            section.file_offset = 0;
        } else {
            section.raw_size =
                u32::try_from(align_up64(u64::from(section.virtual_size), file_alignment))
                    .map_err(|_| Error::Limit("output section too large".into()))?;
            section.file_offset = u32::try_from(file_offset)
                .map_err(|_| Error::Limit("output file too large".into()))?;
            file_offset = file_offset.saturating_add(u64::from(section.raw_size));
        }
        rva = rva
            .checked_add(section.virtual_size)
            .map(|end| align_up32(end, section_alignment))
            .ok_or_else(|| Error::Limit("image larger than 4 GiB".into()))?;
    }

    // Record where the thunk blocks ended up.
    let mut thunk_rvas = BTreeMap::new();
    for section in &sections {
        for chunk in &section.chunks {
            if let Piece::Thunks {
                file,
                section: number,
            } = chunk.piece
            {
                thunk_rvas.insert((file, number), section.rva.wrapping_add(chunk.offset));
            }
        }
    }

    // Record where every input section ended up.
    let mut rvas: Vec<Vec<u32>> = Vec::with_capacity(input.files.len());
    for (file_index, per_section) in placements.iter().enumerate() {
        let mut file_rvas = vec![0u32; per_section.len()];
        for (index, &at) in per_section.iter().enumerate() {
            let Some(section) = sections.get(at as usize) else {
                continue;
            };
            let number = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
            let offset = section
                .chunks
                .iter()
                .find(|chunk| {
                    matches!(chunk.piece, Piece::Input { file, section }
                        if file as usize == file_index && section == number)
                })
                .map_or(0, |chunk| chunk.offset);
            if let Some(slot) = file_rvas.get_mut(index) {
                *slot = section.rva.wrapping_add(offset);
            }
        }
        rvas.push(file_rvas);
    }

    let tls_start = |markers: &[(Marker, u32, u32)]| {
        let &(_, section, offset) = markers.iter().find(|m| m.0 == Marker::TlsStart)?;
        let rva = sections.get(section as usize)?.rva.wrapping_add(offset);
        Some((section, rva))
    };
    let native_tls = tls_start(&native_markers)
        .and_then(|(section, native)| Some((section, native, tls_start(&markers)?.1)));

    Ok(Layout {
        size_of_image: rva,
        size_of_headers,
        file_size: file_offset,
        sections,
        rvas,
        outputs: placements,
        markers,
        native_markers,
        native_tls,
        thunks: input.thunks.clone(),
        thunk_rvas,
        machine: options.target(),
        commons,
        script: None,
    })
}

/// The recipe as a linker script: the layout that `INSERT`, a script named
/// as an input, and `-Ttext` and its kin build on.
#[must_use]
pub fn default_script(machine: Machine) -> String {
    use std::fmt::Write;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let mut out = String::from(
        "SECTIONS\n{\n  . = ALIGN (SIZEOF_HEADERS, __file_alignment__);\n  \
         . = ALIGN (__section_alignment__);\n",
    );
    let symbols = |out: &mut String, marker| {
        for (name, provide) in super::defined::at_marker(marker) {
            let name = text(name);
            let _ = if provide {
                writeln!(out, "    PROVIDE ({name} = .);")
            } else {
                writeln!(out, "    {name} = .;")
            };
        }
    };
    const PAGE: &str = "BLOCK (__section_alignment__)";
    let mut open: Option<&[u8]> = None;
    for step in RECIPE {
        let name = step.output();
        if open != Some(name) {
            if open == Some(b".bss") {
                let _ = writeln!(out, "    *(COMMON)\n    __bss_end__ = .;");
            }
            let address = match open {
                None => "__image_base__ + .",
                Some(_) => PAGE,
            };
            if open.is_some() {
                let _ = writeln!(out, "  }}");
            }
            let _ = writeln!(out, "  {} {address} :\n  {{", text(name));
            if name == b".bss" {
                let _ = writeln!(out, "    __bss_start__ = .;");
            }
            open = Some(name);
        }
        match step {
            Step::Place(rule) => {
                let pattern = match rule.pattern {
                    Match::Exact(name) => text(name),
                    Match::Prefix(name) => format!("{}*", text(name)),
                };
                let input = match rule.sort {
                    Sort::None => format!("*({pattern})"),
                    Sort::ByName => format!("*(SORT ({pattern}))"),
                    Sort::ByFile => format!("SORT (*)({pattern})"),
                };
                let (Match::Exact(section) | Match::Prefix(section)) = rule.pattern;
                let _ = if super::gc::is_found_by_place(section) {
                    writeln!(out, "    KEEP ({input})")
                } else {
                    writeln!(out, "    {input}")
                };
            }
            Step::Align(_, align) | Step::AlignNext(_, align) => {
                let _ = writeln!(out, "    . = ALIGN ({align});");
            }
            Step::AlignWide(_, align) => {
                if !machine.is_pe32() {
                    let _ = writeln!(out, "    . = ALIGN ({align});");
                }
            }
            // Only the recipe of an ARM64X image has these.
            Step::AlignSelf(_) | Step::InsertNative(..) => {}
            Step::Insert(_, marker) => {
                symbols(&mut out, *marker);
                for word in marker_bytes(*marker, machine.pointer_size()).chunks(4) {
                    let value = if word.first() == Some(&0) { "0" } else { "-1" };
                    let _ = writeln!(out, "    LONG ({value});");
                }
                if *marker == Marker::DelayEnd {
                    let _ = writeln!(
                        out,
                        "    . += (__DELAY_IMPORT_DIRECTORY_end__ - \
                         __DELAY_IMPORT_DIRECTORY_start__) ? {} : 0;",
                        super::delay::DESCRIPTOR_SIZE
                    );
                }
            }
        }
    }
    let _ = writeln!(
        out,
        "  }}\n  .endjunk {PAGE} :\n  {{\n    PROVIDE (end = .);\n    PROVIDE (_end = .);\n    \
         PROVIDE (__end__ = .);\n  }}\n  \
         .rsrc {PAGE} :\n  {{\n    KEEP (*(.rsrc))\n    KEEP (*(SORT (.rsrc$*)))\n  }}\n  \
         .reloc {PAGE} :\n  {{\n    *(.reloc)\n  }}"
    );
    for name in DEBUG_ORDER {
        let name = text(name);
        let _ = writeln!(out, "  {name} {PAGE} (NOLOAD) : {{ *({name}) }}");
        if let Some(rest) = name.strip_prefix(".debug") {
            let _ = writeln!(
                out,
                "  .zdebug{rest} {PAGE} (NOLOAD) : {{ *(.zdebug{rest}) }}"
            );
        }
    }
    out.push_str("}\n");
    out
}

/// Rank of a synthetic output section the recipe does not name: after
/// everything it does. Ranks below this are [`recipe_rank`]s.
const RANK_ORPHAN: u32 = 1000;
/// Rank of the sections in [`TRAILING`], which close the image.
const RANK_TRAILING: u32 = 2000;
/// Rank of the debugging sections, which follow `.reloc` in the order of
/// [`DEBUG_ORDER`].
const RANK_DEBUG: u32 = 3000;
/// Rank of an orphan that is not allocated and is not debugging
/// information: GNU `ld` appends it to the image.
const RANK_UNALLOCATED: u32 = 4000;

/// The rank of the output section whose first recipe step is `step`. Ranks
/// are even, which leaves the odd one after each section for the orphans
/// placed behind it.
fn recipe_rank(step: usize) -> u32 {
    u32::try_from(step).unwrap_or(0).saturating_mul(2)
}

/// The rank that follows the recipe's output section `name` and precedes
/// the next one.
fn rank_after(recipe: &[Step], name: &[u8]) -> u32 {
    recipe
        .iter()
        .position(|step| step.output() == name)
        .map_or(RANK_ORPHAN, |step| recipe_rank(step).saturating_add(1))
}

/// The non-loaded sections GNU `ld`'s PE scripts place after `.reloc`, in
/// the scripts' order. A debugging section not listed follows them.
const DEBUG_ORDER: &[&[u8]] = &[
    b".stab",
    b".stabstr",
    b".debug_aranges",
    b".debug_pubnames",
    b".debug_info",
    b".debug_abbrev",
    b".debug_line",
    b".debug_frame",
    b".debug_str",
    b".debug_loc",
    b".debug_macinfo",
    b".debug_weaknames",
    b".debug_funcnames",
    b".debug_typenames",
    b".debug_varnames",
    b".debug_pubtypes",
    b".debug_ranges",
    b".debug_types",
    b".debug_addr",
    b".debug_line_str",
    b".debug_loclists",
    b".debug_macro",
    b".debug_names",
    b".debug_rnglists",
    b".debug_str_offsets",
    b".debug_sup",
    b".debug_gdb_scripts",
];

/// Whether an output section holds debugging information (DWARF or
/// STABS), which the loader does not map.
#[must_use]
pub fn is_debug_section(name: &[u8]) -> bool {
    name.starts_with(b".debug") || name.starts_with(b".zdebug") || name.starts_with(b".stab")
}

/// The rank of an orphan output section, from its name and the
/// `Characteristics` of the first input section that creates it.
///
/// Debugging sections go after `.reloc` in GNU `ld`'s order (`.zdebug_*`
/// next to its `.debug_*`). The rest follow `place_orphan` in GNU `ld`'s
/// `pe.em`: a section with no contents flag is not allocated and goes
/// last; uninitialized data goes after `.bss`, anything writable after
/// `.data`, other data after `.rdata` and code after `.text`. Orphans that
/// share a place keep the order they were first seen in.
fn orphan_rank(recipe: &[Step], name: &[u8], characteristics: u32) -> u32 {
    let plain = match name.strip_prefix(b".z") {
        Some(rest) if rest.starts_with(b"debug") => [b".".as_slice(), rest].concat(),
        _ => name.to_vec(),
    };
    if let Some(index) = DEBUG_ORDER
        .iter()
        .position(|known| *known == plain.as_slice())
    {
        return RANK_DEBUG.saturating_add(u32::try_from(index).unwrap_or(0));
    }
    if plain.starts_with(b".debug") {
        return RANK_DEBUG.saturating_add(u32::try_from(DEBUG_ORDER.len()).unwrap_or(0));
    }
    let has = |flags: u32| characteristics & flags != 0;
    if !has(IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA) {
        return if has(IMAGE_SCN_CNT_UNINITIALIZED_DATA) {
            rank_after(recipe, b".bss")
        } else {
            RANK_UNALLOCATED
        };
    }
    if has(IMAGE_SCN_MEM_WRITE) {
        rank_after(recipe, b".data")
    } else if has(IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) {
        rank_after(recipe, b".text")
    } else {
        rank_after(recipe, b".rdata")
    }
}

/// The `Characteristics` an orphan output section takes from its inputs.
pub(super) const ORPHAN_FLAGS: u32 = IMAGE_SCN_CNT_CODE
    | IMAGE_SCN_CNT_INITIALIZED_DATA
    | IMAGE_SCN_CNT_UNINITIALIZED_DATA
    | IMAGE_SCN_MEM_DISCARDABLE
    | IMAGE_SCN_MEM_SHARED
    | IMAGE_SCN_MEM_EXECUTE
    | IMAGE_SCN_MEM_READ
    | IMAGE_SCN_MEM_WRITE;

/// The output sections under construction, with their ordering keys.
#[derive(Default)]
struct Builder {
    sections: Vec<OutSection>,
    /// Whether the section was created for an orphan that is not debugging
    /// information, so that its flags come from its inputs.
    orphans: Vec<bool>,
    order: Vec<Vec<Placed>>,
    pending: Vec<Vec<u32>>,
    ranks: Vec<u32>,
}

impl Builder {
    /// The index of the output section named `name`, creating it with `rank`
    /// if it does not exist. An existing section keeps its lower rank.
    fn section(&mut self, name: &[u8], rank: u32) -> usize {
        if let Some(at) = self.sections.iter().position(|out| out.name == name) {
            self.ranks[at] = self.ranks[at].min(rank);
            return at;
        }
        self.sections.push(OutSection {
            name: name.to_vec(),
            characteristics: characteristics_for(name),
            rva: 0,
            virtual_size: 0,
            raw_size: 0,
            file_offset: 0,
            chunks: Vec::new(),
            align: 1,
        });
        self.order.push(Vec::new());
        self.pending.push(Vec::new());
        self.ranks.push(rank);
        self.orphans.push(false);
        self.sections.len().saturating_sub(1)
    }

    /// [`section`](Self::section) for an orphan input section. A new
    /// output section that is not debugging information starts with no
    /// flags, and collects them from the input sections placed in it.
    fn orphan(&mut self, name: &[u8], rank: u32) -> usize {
        let known = self.sections.len();
        let at = self.section(name, rank);
        if at == known
            && !is_debug_section(name)
            && let (Some(out), Some(orphan)) = (self.sections.get_mut(at), self.orphans.get_mut(at))
        {
            out.characteristics = 0;
            *orphan = true;
        }
        at
    }
}

/// Appends an input section's chunk to `chunks`, aligned, followed by its
/// thunk block if it has one, and returns the new offset.
fn push_input(
    chunks: &mut Vec<Chunk>,
    input: &LayoutInput<'_, '_>,
    placed: Placed,
    offset: u32,
) -> u32 {
    let Some(section) = input
        .files
        .get(placed.file as usize)
        .and_then(CoffInput::object)
        .and_then(|parsed| parsed.section(placed.section))
    else {
        return offset;
    };
    let padding = input
        .function_pad
        .map_or(0, |pad| pad.before(placed.file, section));
    let offset = offset.saturating_add(padding);
    let entry_thunk = input
        .ec
        .is_some_and(|ec| ec.entry_thunks.contains(&(placed.file, placed.section)));
    let offset = if entry_thunk {
        let offset = align_up32(offset.saturating_add(4), section.align.max(4));
        chunks.push(Chunk {
            offset: offset.saturating_sub(4),
            size: 4,
            piece: Piece::EntryThunk {
                file: placed.file,
                section: placed.section,
            },
        });
        offset
    } else {
        align_up32(offset, section.align.max(1))
    };
    chunks.push(Chunk {
        offset,
        size: section.size,
        piece: Piece::Input {
            file: placed.file,
            section: placed.section,
        },
    });
    let end = offset.saturating_add(section.size);
    let thunks = input.thunks.block_size(placed.file, placed.section);
    if thunks == 0 {
        return end;
    }
    let at = align_up32(end, 4);
    chunks.push(Chunk {
        offset: at,
        size: thunks,
        piece: Piece::Thunks {
            file: placed.file,
            section: placed.section,
        },
    });
    at.saturating_add(thunks)
}

/// The kind of code an input section adds to an ARM64EC image, `None` for
/// an empty one.
fn kind_of(files: &[CoffInput<'_>], placed: &Placed) -> Option<super::ec::CodeType> {
    let parsed = files.get(placed.file as usize)?.object()?;
    parsed
        .section(placed.section)
        .filter(|section| section.size > 0)?;
    super::ec::code_type(parsed, placed.section)
}

/// Whether an input section comes from an x86-64 object.
fn kind_of_file(files: &[CoffInput<'_>], placed: &Placed) -> bool {
    files
        .get(placed.file as usize)
        .and_then(CoffInput::object)
        .is_some_and(|parsed| parsed.machine() == IMAGE_FILE_MACHINE_AMD64)
}

/// Records where the x86-64 entries of an ARM64EC image's `.pdata` start:
/// at the first contribution of an x86-64 object.
fn note_pdata(
    markers: &mut Vec<(Marker, u32, u32)>,
    input: &LayoutInput<'_, '_>,
    name: &[u8],
    at: usize,
    placed: Placed,
    offset: u32,
) {
    if input.ec.is_some()
        && name == b".pdata"
        && kind_of_file(input.files, &placed)
        && !markers.iter().any(|&(kind, _, _)| kind == Marker::X64Pdata)
    {
        let offset = align_up32(offset, 4);
        markers.push((
            Marker::X64Pdata,
            u32::try_from(at).unwrap_or(u32::MAX),
            offset,
        ));
    }
}

/// Sorts the contributions of one output section: by recipe step, then by
/// the step's sort mode, then by input order.
fn sort_contributions(list: &mut [Placed], files: &[CoffInput<'_>]) {
    let name_of = |placed: &Placed| -> Vec<u8> {
        files
            .get(placed.file as usize)
            .and_then(CoffInput::object)
            .and_then(|parsed| parsed.section(placed.section))
            .map_or_else(Vec::new, |section| section.name.to_vec())
    };
    let file_of = |placed: &Placed| -> (Vec<u8>, Vec<u8>) {
        files
            .get(placed.file as usize)
            .map_or_else(Default::default, |file| {
                let (path, member) = file.sort_name();
                (path.to_vec(), member.to_vec())
            })
    };
    list.sort_by_cached_key(|placed| {
        let key = match placed.sort {
            Sort::None => Default::default(),
            Sort::ByName => (name_of(placed), Vec::new()),
            Sort::ByFile => file_of(placed),
        };
        // A group of an ARM64X image is a list for each half.
        let ec = placed.sort == Sort::ByName
            && files
                .get(placed.file as usize)
                .is_some_and(|file| !file.native);
        (placed.step, ec, key, placed.file, placed.section)
    });
}

/// The output section name of an orphan: the part before the first `$`.
pub(super) fn orphan_name(name: &[u8]) -> &[u8] {
    match name.iter().position(|&byte| byte == b'$') {
        Some(at) => name.get(..at).unwrap_or(name),
        None => name,
    }
}

/// The bytes a marker inserts, for an image whose pointers are `pointer`
/// bytes wide: the constructor lists hold one pointer-sized `-1` head and
/// a null tail (`LONG (-1); LONG (-1);` in `i386pep`, `LONG (-1);` in
/// `i386pe`).
fn marker_bytes(marker: Marker, pointer: u32) -> Vec<u8> {
    match marker {
        Marker::CtorHead | Marker::DtorHead => vec![0xffu8; pointer as usize],
        Marker::CtorTail | Marker::DtorTail => vec![0u8; pointer as usize],
        // A null `IMAGE_IMPORT_DESCRIPTOR` ends the import directory.
        Marker::IdataNull => vec![0u8; 20],
        // Position-only markers for linker-defined symbols.
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_helpers() {
        assert_eq!(align_up32(0, 16), 0);
        assert_eq!(align_up32(1, 16), 16);
        assert_eq!(align_up32(16, 16), 16);
        assert_eq!(align_up32(u32::MAX, 16), u32::MAX);
        assert_eq!(align_up64(513, 512), 1024);
    }

    #[test]
    fn debugging_sections_follow_reloc_in_gnu_order() {
        let rank = |name: &[u8]| orphan_rank(RECIPE, name, characteristics_for(name));
        assert!(rank(b".debug_aranges") < rank(b".debug_info"));
        assert!(rank(b".debug_line_str") < rank(b".debug_rnglists"));
        assert_eq!(rank(b".zdebug_info"), rank(b".debug_info"));
        assert!(rank(b".debug_info") > RANK_TRAILING);
        assert!(rank(b".debug_unknown") > rank(b".debug_gdb_scripts"));
    }

    /// The rank of the recipe's output section `name`.
    fn rank_of(name: &[u8]) -> u32 {
        rank_after(RECIPE, name).saturating_sub(1)
    }

    #[test]
    fn orphans_follow_the_section_of_their_kind() {
        const R: u32 = IMAGE_SCN_MEM_READ;
        const W: u32 = IMAGE_SCN_MEM_WRITE;
        const X: u32 = IMAGE_SCN_MEM_EXECUTE;
        const DATA: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA;
        const BSS: u32 = IMAGE_SCN_CNT_UNINITIALIZED_DATA;
        const CODE: u32 = IMAGE_SCN_CNT_CODE;
        // The recipe's sections keep even ranks below the synthetic ones.
        assert!(recipe_rank(RECIPE.len()) < RANK_ORPHAN);
        for (flags, after, before) in [
            (CODE | X | R, b".text".as_slice(), b".data".as_slice()),
            (DATA | R | W, b".data", b".rdata"),
            // Writable wins over executable, as in `place_orphan`.
            (CODE | X | R | W, b".data", b".rdata"),
            (DATA | R, b".rdata", b".eh_frame"),
            (BSS | R | W, b".bss", b".edata"),
        ] {
            let rank = orphan_rank(RECIPE, b".mysection", flags);
            assert_eq!(rank, rank_after(RECIPE, after), "{flags:#x}");
            assert!(
                rank_of(after) < rank && rank < rank_of(before),
                "{flags:#x}"
            );
        }
        // No contents flag: not allocated, after everything else.
        assert_eq!(orphan_rank(RECIPE, b".mysection", R), RANK_UNALLOCATED);
        assert!(RANK_UNALLOCATED > orphan_rank(RECIPE, b".debug_unknown", DATA | R));
    }

    #[test]
    fn orphan_names_drop_the_group_suffix() {
        assert_eq!(orphan_name(b".CRT$XCA"), b".CRT");
        assert_eq!(orphan_name(b".mysection"), b".mysection");
    }

    #[test]
    fn known_characteristics_match_gnu_ld() {
        assert_eq!(characteristics_for(b".text"), 0x6000_0020);
        assert_eq!(characteristics_for(b".data"), 0xC000_0040);
        assert_eq!(characteristics_for(b".rdata"), 0x4000_0040);
        assert_eq!(characteristics_for(b".bss"), 0xC000_0080);
        assert_eq!(characteristics_for(b".reloc"), 0x4200_0040);
        assert_eq!(characteristics_for(b".tls"), 0xC000_0040);
    }
}
