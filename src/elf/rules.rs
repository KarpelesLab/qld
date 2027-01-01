//! Output section assignment rules.
//!
//! The default layout is GNU ld's built-in `elf_x86_64` script for static
//! executables (`ld --verbose`), expressed as data: an ordered list of output
//! sections, each with input section descriptions (name patterns, `KEEP`,
//! sorting, file exclusions). An input section goes to the first description
//! that matches it, in rule order, exactly like a `SECTIONS` command; a
//! section that matches nothing is an *orphan*, placed after the output
//! section whose flags it resembles, as GNU ld does.
//!
//! Patterns use the linker script matcher ([`crate::script::Pattern`]), so
//! both layouts match names alike. A link with a `SECTIONS` command places
//! its sections through [`crate::elf::script_layout`] instead.

#![deny(clippy::arithmetic_side_effects)]

use crate::elf::read::consts::{
    SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_NOTE,
};
use crate::script::{Pattern, init_priority};
use std::collections::HashMap;

/// How many bytes of a pattern's literal prefix key [`RuleSet::place`]'s
/// index. Four is enough to tell the section name families apart
/// (`.text`, `.rodata`, `.data`, `.bss`, `.eh_frame`, …) while every
/// pattern of the built-in rules still has a prefix that long.
const KEY: usize = 4;

/// One pattern in a bucket of [`RuleSet::index`], with the next eight bytes
/// of its literal prefix so that a name can be rejected by one masked word
/// comparison, without calling the matcher.
///
/// A bucket holds a whole family of names (`.text` keys twelve of the
/// default rules' patterns), and inside it the patterns differ in the bytes
/// just after the key.
#[derive(Clone, Copy, Debug)]
struct Candidate {
    /// Position in [`RuleSet::patterns`], which is match order.
    position: u32,
    /// Bytes `KEY..KEY + 8` of the literal prefix, little-endian, zero
    /// where the prefix ends.
    word: u64,
    /// The bytes of `word` the prefix reaches, all ones.
    mask: u64,
}

/// Bytes `KEY..KEY + 8` of `name` as a little-endian word, zero-padded, and
/// a mask of the bytes the name reaches.
fn tail_word(name: &[u8]) -> (u64, u64) {
    let tail = name.get(KEY..).unwrap_or_default();
    let mut bytes = [0u8; 8];
    let len = tail.len().min(8);
    if let (Some(head), Some(from)) = (bytes.get_mut(..len), tail.get(..len)) {
        head.copy_from_slice(from);
    }
    let mask = match len {
        8 => u64::MAX,
        // `len < 8`, so the shift is in range.
        _ => (1u64 << (len.wrapping_mul(8))).wrapping_sub(1),
    };
    (u64::from_le_bytes(bytes), mask)
}

/// How the input sections matched by one description are ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortMode {
    /// Input order.
    None,
    /// `SORT_BY_NAME`.
    Name,
    /// `SORT_BY_INIT_PRIORITY`.
    InitPriority,
}

/// Which files a description applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileFilter {
    /// Every file.
    Any,
    /// Every file, except that `.ctors` and `.dtors` sections of
    /// `crtbegin*.o` and `crtend*.o` do not match: GNU ld's
    /// `*(.init_array EXCLUDE_FILE (*crtbegin.o …) .ctors)`, where the
    /// exclusion applies to the patterns after it only.
    NotCrtBeginEnd,
    /// Only `crtbegin.o` and `crtbegin?.o`.
    CrtBegin,
}

/// One input section description.
#[derive(Clone, Copy, Debug)]
pub struct InputRule {
    /// Section name patterns.
    pub patterns: &'static [&'static str],
    /// Ordering.
    pub sort: SortMode,
    /// Files it applies to.
    pub files: FileFilter,
}

/// What synthetic content an output section may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Synthetic {
    /// No synthetic content.
    None,
    /// `.note.gnu.build-id`.
    BuildId,
    /// Android heap and stack tagging note.
    AndroidMemtag,
    /// `.interp`: the program interpreter path.
    Interp,
    /// `.hash`: the System V symbol hash table.
    Hash,
    /// `.gnu.hash`: the GNU symbol hash table.
    GnuHash,
    /// `.dynsym`.
    DynSym,
    /// `.dynstr`.
    DynStr,
    /// `.gnu.version`: the version of each dynamic symbol.
    VerSym,
    /// `.gnu.version_d`: version definitions.
    VerDef,
    /// `.gnu.version_r`: version requirements.
    VerNeed,
    /// `.rela.dyn`.
    RelaDyn,
    /// `.rela.plt`: `JUMP_SLOT` relocations of a dynamic output, and the
    /// `IRELATIVE` relocations of IFUNC PLT entries (all a static
    /// executable has).
    RelaPlt,
    /// `.relr.dyn`: packed relative relocations.
    RelrDyn,
    /// `.plt`: the lazy PLT of a dynamic output, or the IFUNC stubs of a
    /// static executable.
    Plt,
    /// `.plt.got`: PLT entries that jump through a GOT entry.
    PltGot,
    /// `.plt.sec`: the IBT-enabled second PLT.
    PltSec,
    /// `.eh_frame_hdr`.
    EhFrameHdr,
    /// `.note.gnu.property`.
    GnuProperty,
    /// AArch64 `.ARM.attributes`.
    Aarch64Attributes,
    /// Space for copy relocations of read-only data, in `.data.rel.ro`.
    DynRelro,
    /// `.dynamic`.
    Dynamic,
    /// The GOT.
    Got,
    /// `.got.plt`: the dynamic linker's reserved words and the PLT slots.
    GotPlt,
    /// Space for copy relocations, at the start of `.bss`.
    DynBss,
    /// Common symbols, at the end of `.bss`.
    Common,
    /// Thread-local common symbols at the end of `.tbss`.
    TlsCommon,
    /// Linker identification appended to `.comment`.
    Comment,
    /// The zero terminator at the end of `.eh_frame`.
    EhFrameEnd,
}

/// Where a class of orphan sections goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrphanClass {
    /// Allocated notes.
    Note,
    /// Executable code.
    Text,
    /// Read-only data.
    Rodata,
    /// TLS data.
    Tdata,
    /// TLS zero-initialized data.
    Tbss,
    /// Writable data.
    Data,
    /// Zero-initialized data.
    Bss,
    /// Not allocated.
    NonAlloc,
}

/// One output section of the default layout.
#[derive(Clone, Copy, Debug)]
pub struct OutputRule {
    /// Output section name.
    pub name: &'static str,
    /// Input section descriptions, in order.
    pub inputs: &'static [InputRule],
    /// Matched sections are GC roots (`KEEP`).
    pub keep: bool,
    /// Synthetic content, placed before (or, for `Common`, `TlsCommon`, `Comment` and
    /// `EhFrameEnd`, after) the input sections.
    pub synthetic: Synthetic,
    /// Orphans of this class go right after this output section.
    pub hold: Option<OrphanClass>,
    /// The section is read-only after relocation (`PT_GNU_RELRO`).
    pub relro: bool,
}

const fn plain(patterns: &'static [&'static str]) -> InputRule {
    InputRule {
        patterns,
        sort: SortMode::None,
        files: FileFilter::Any,
    }
}

const fn rule(name: &'static str, inputs: &'static [InputRule]) -> OutputRule {
    OutputRule {
        name,
        inputs,
        keep: false,
        synthetic: Synthetic::None,
        hold: None,
        relro: false,
    }
}

const fn relro(mut rule: OutputRule) -> OutputRule {
    rule.relro = true;
    rule
}

const fn synthetic_only(name: &'static str, synthetic: Synthetic) -> OutputRule {
    synth(rule(name, &[]), synthetic)
}

const fn keep(mut rule: OutputRule) -> OutputRule {
    rule.keep = true;
    rule
}

const fn synth(mut rule: OutputRule, synthetic: Synthetic) -> OutputRule {
    rule.synthetic = synthetic;
    rule
}

const fn hold(mut rule: OutputRule, class: OrphanClass) -> OutputRule {
    rule.hold = Some(class);
    rule
}

/// GNU ld's default layout, as rules; `$dyn`, `$plt` and `$iplt` name the
/// dynamic relocation sections, which are `SHT_RELA` or `SHT_REL`, and
/// `$unwind` holds the output sections an architecture puts after
/// `.rodata1` (Arm's exception index).
macro_rules! default_rules {
    ($dyn:literal, $plt:literal, $iplt:literal) => {
        default_rules!($dyn, $plt, $iplt, [])
    };
    ($dyn:literal, $plt:literal, $iplt:literal, [$($unwind:expr),* $(,)?]) => {
        default_rules!($dyn, $plt, $iplt, [$($unwind),*], [])
    };
    // `$small` holds the output sections an architecture puts between
    // `.data1` and `.bss` (RISC-V's small data).
    (
        $dyn:literal, $plt:literal, $iplt:literal,
        [$($unwind:expr),* $(,)?],
        [$($small:expr),* $(,)?]
    ) => {
        &[
            hold(
                synth(
                    rule(".note.gnu.build-id", &[plain(&[".note.gnu.build-id"])]),
                    Synthetic::BuildId,
                ),
                OrphanClass::Note,
            ),
            synth(
                rule(".note.android.memtag", &[plain(&[".note.android.memtag"])]),
                Synthetic::AndroidMemtag,
            ),
            synthetic_only(".interp", Synthetic::Interp),
            synthetic_only(".hash", Synthetic::Hash),
            synthetic_only(".gnu.hash", Synthetic::GnuHash),
            synthetic_only(".dynsym", Synthetic::DynSym),
            synthetic_only(".dynstr", Synthetic::DynStr),
            synthetic_only(".gnu.version", Synthetic::VerSym),
            synthetic_only(".gnu.version_d", Synthetic::VerDef),
            synthetic_only(".gnu.version_r", Synthetic::VerNeed),
            synthetic_only($dyn, Synthetic::RelaDyn),
            synth(
                rule($plt, &[plain(&[$plt]), plain(&[$iplt])]),
                Synthetic::RelaPlt,
            ),
            synthetic_only(".relr.dyn", Synthetic::RelrDyn),
            keep(rule(".init", &[plain(&[".init"])])),
            synth(rule(".plt", &[plain(&[".plt", ".iplt"])]), Synthetic::Plt),
            synth(rule(".plt.got", &[plain(&[".plt.got"])]), Synthetic::PltGot),
            synth(rule(".plt.sec", &[plain(&[".plt.sec"])]), Synthetic::PltSec),
            hold(
                rule(
                    ".text",
                    &[
                        plain(&[".text.unlikely", ".text.*_unlikely", ".text.unlikely.*"]),
                        plain(&[".text.exit", ".text.exit.*"]),
                        plain(&[".text.startup", ".text.startup.*"]),
                        plain(&[".text.hot", ".text.hot.*"]),
                        InputRule {
                            patterns: &[".text.sorted.*"],
                            sort: SortMode::Name,
                            files: FileFilter::Any,
                        },
                        plain(&[".text", ".stub", ".text.*", ".gnu.linkonce.t.*"]),
                        plain(&[".gnu.warning"]),
                    ],
                ),
                OrphanClass::Text,
            ),
            keep(rule(".fini", &[plain(&[".fini"])])),
            hold(
                rule(
                    ".rodata",
                    &[plain(&[".rodata", ".rodata.*", ".gnu.linkonce.r.*"])],
                ),
                OrphanClass::Rodata,
            ),
            rule(".rodata1", &[plain(&[".rodata1"])]),
            $($unwind,)*
            synth(
                rule(
                    ".eh_frame_hdr",
                    &[
                        plain(&[".eh_frame_hdr"]),
                        plain(&[".eh_frame_entry", ".eh_frame_entry.*"]),
                    ],
                ),
                Synthetic::EhFrameHdr,
            ),
            synth(
                keep(rule(
                    ".eh_frame",
                    &[plain(&[".eh_frame"]), plain(&[".eh_frame.*"])],
                )),
                Synthetic::EhFrameEnd,
            ),
            rule(".sframe", &[plain(&[".sframe"]), plain(&[".sframe.*"])]),
            rule(
                ".gcc_except_table",
                &[plain(&[".gcc_except_table", ".gcc_except_table.*"])],
            ),
            rule(".gnu_extab", &[plain(&[".gnu_extab*"])]),
            rule(".exception_ranges", &[plain(&[".exception_ranges*"])]),
            rule(".note.build-id", &[plain(&[".note.build-id"])]),
            synth(
                rule(".note.gnu.property", &[plain(&[".note.gnu.property"])]),
                Synthetic::GnuProperty,
            ),
            rule(".note.ABI-tag", &[plain(&[".note.ABI-tag"])]),
            rule(".note.package", &[plain(&[".note.package"])]),
            rule(".note.dlopen", &[plain(&[".note.dlopen"])]),
            rule(".note.netbsd.ident", &[plain(&[".note.netbsd.ident"])]),
            rule(".note.openbsd.ident", &[plain(&[".note.openbsd.ident"])]),
            relro(hold(
                rule(
                    ".tdata",
                    &[plain(&[".tdata", ".tdata.*", ".gnu.linkonce.td.*"])],
                ),
                OrphanClass::Tdata,
            )),
            relro(hold(
                synth(
                    rule(
                        ".tbss",
                        &[
                            plain(&[".tbss", ".tbss.*", ".gnu.linkonce.tb.*"]),
                            plain(&[".tcommon"]),
                        ],
                    ),
                    Synthetic::TlsCommon,
                ),
                OrphanClass::Tbss,
            )),
            relro(keep(rule(".preinit_array", &[plain(&[".preinit_array"])]))),
            relro(keep(rule(
                ".init_array",
                &[
                    InputRule {
                        patterns: &[".init_array.*", ".ctors.*"],
                        sort: SortMode::InitPriority,
                        files: FileFilter::Any,
                    },
                    InputRule {
                        patterns: &[".init_array", ".ctors"],
                        sort: SortMode::None,
                        files: FileFilter::NotCrtBeginEnd,
                    },
                ],
            ))),
            relro(keep(rule(
                ".fini_array",
                &[
                    InputRule {
                        patterns: &[".fini_array.*", ".dtors.*"],
                        sort: SortMode::InitPriority,
                        files: FileFilter::Any,
                    },
                    InputRule {
                        patterns: &[".fini_array", ".dtors"],
                        sort: SortMode::None,
                        files: FileFilter::NotCrtBeginEnd,
                    },
                ],
            ))),
            relro(keep(rule(
                ".ctors",
                &[
                    InputRule {
                        patterns: &[".ctors"],
                        sort: SortMode::None,
                        files: FileFilter::CrtBegin,
                    },
                    plain(&[".ctors"]),
                ],
            ))),
            relro(keep(rule(
                ".dtors",
                &[
                    InputRule {
                        patterns: &[".dtors"],
                        sort: SortMode::None,
                        files: FileFilter::CrtBegin,
                    },
                    plain(&[".dtors"]),
                ],
            ))),
            relro(keep(rule(".jcr", &[plain(&[".jcr"])]))),
            relro(synth(
                rule(
                    ".data.rel.ro",
                    &[
                        plain(&[".data.rel.ro.local*", ".gnu.linkonce.d.rel.ro.local.*"]),
                        plain(&[".data.rel.ro", ".data.rel.ro.*", ".gnu.linkonce.d.rel.ro.*"]),
                    ],
                ),
                Synthetic::DynRelro,
            )),
            relro(synth(
                rule(".dynamic", &[plain(&[".dynamic"])]),
                Synthetic::Dynamic,
            )),
            // PowerPC64: GNU ld's `elf64lppc` script puts `.toc` in `.got`
            // (`*(.got .toc)`), so both are within reach of the TOC
            // pointer; no other target emits `.toc`.
            relro(synth(
                rule(".got", &[plain(&[".got", ".toc"]), plain(&[".igot"])]),
                Synthetic::Got,
            )),
            synth(
                rule(".got.plt", &[plain(&[".got.plt"]), plain(&[".igot.plt"])]),
                Synthetic::GotPlt,
            ),
            hold(
                rule(
                    ".data",
                    &[plain(&[".data", ".data.*", ".gnu.linkonce.d.*"])],
                ),
                OrphanClass::Data,
            ),
            rule(".data1", &[plain(&[".data1"])]),
            $($small,)*
            hold(
                synth(
                    rule(
                        ".bss",
                        &[
                            plain(&[".dynbss"]),
                            plain(&[".bss", ".bss.*", ".gnu.linkonce.b.*"]),
                        ],
                    ),
                    Synthetic::DynBss,
                ),
                OrphanClass::Bss,
            ),
            rule(
                ".lbss",
                &[
                    plain(&[".dynlbss"]),
                    plain(&[".lbss", ".lbss.*", ".gnu.linkonce.lb.*"]),
                ],
            ),
            rule(
                ".lrodata",
                &[plain(&[".lrodata", ".lrodata.*", ".gnu.linkonce.lr.*"])],
            ),
            rule(
                ".ldata",
                &[plain(&[".ldata", ".ldata.*", ".gnu.linkonce.l.*"])],
            ),
            synth(
                rule(".comment", &[plain(&[".comment"])]),
                Synthetic::Comment,
            ),
            synth(rule(".ARM.attributes", &[]), Synthetic::Aarch64Attributes),
            rule(
                ".gnu.build.attributes",
                &[plain(&[".gnu.build.attributes", ".gnu.build.attributes.*"])],
            ),
            rule(".debug", &[plain(&[".debug"])]),
            rule(".line", &[plain(&[".line"])]),
            rule(".debug_srcinfo", &[plain(&[".debug_srcinfo"])]),
            rule(".debug_sfnames", &[plain(&[".debug_sfnames"])]),
            rule(".debug_aranges", &[plain(&[".debug_aranges"])]),
            rule(".debug_pubnames", &[plain(&[".debug_pubnames"])]),
            rule(
                ".debug_info",
                &[plain(&[".debug_info", ".gnu.linkonce.wi.*"])],
            ),
            rule(".debug_abbrev", &[plain(&[".debug_abbrev"])]),
            rule(
                ".debug_line",
                &[plain(&[".debug_line", ".debug_line.*", ".debug_line_end"])],
            ),
            rule(".debug_frame", &[plain(&[".debug_frame"])]),
            rule(".debug_str", &[plain(&[".debug_str"])]),
            rule(".debug_loc", &[plain(&[".debug_loc"])]),
            rule(".debug_macinfo", &[plain(&[".debug_macinfo"])]),
            rule(".debug_weaknames", &[plain(&[".debug_weaknames"])]),
            rule(".debug_funcnames", &[plain(&[".debug_funcnames"])]),
            rule(".debug_typenames", &[plain(&[".debug_typenames"])]),
            rule(".debug_varnames", &[plain(&[".debug_varnames"])]),
            rule(".debug_pubtypes", &[plain(&[".debug_pubtypes"])]),
            rule(".debug_ranges", &[plain(&[".debug_ranges"])]),
            rule(".debug_addr", &[plain(&[".debug_addr"])]),
            rule(".debug_line_str", &[plain(&[".debug_line_str"])]),
            rule(".debug_loclists", &[plain(&[".debug_loclists"])]),
            rule(".debug_macro", &[plain(&[".debug_macro"])]),
            rule(".debug_names", &[plain(&[".debug_names"])]),
            rule(".debug_rnglists", &[plain(&[".debug_rnglists"])]),
            rule(".debug_str_offsets", &[plain(&[".debug_str_offsets"])]),
            hold(
                rule(".debug_sup", &[plain(&[".debug_sup"])]),
                OrphanClass::NonAlloc,
            ),
        ]
    };
}

/// GNU ld's default x86-64 layout, as rules.
pub static DEFAULT_RULES: &[OutputRule] = default_rules!(".rela.dyn", ".rela.plt", ".rela.iplt");

/// The same layout for architectures whose dynamic relocations are
/// `SHT_REL` (i386).
pub static REL_RULES: &[OutputRule] = default_rules!(".rel.dyn", ".rel.plt", ".rel.iplt");

/// GNU ld's Arm layout: `SHT_REL` dynamic relocations, and the exception
/// index and its tables after the read-only data, where
/// `PROVIDE_HIDDEN (__exidx_start = .)` and `__exidx_end` surround them.
pub static ARM_RULES: &[OutputRule] = default_rules!(
    ".rel.dyn",
    ".rel.plt",
    ".rel.iplt",
    [
        rule(
            ".ARM.extab",
            &[plain(&[".ARM.extab*", ".gnu.linkonce.armextab.*"])],
        ),
        rule(
            ".ARM.exidx",
            &[plain(&[".ARM.exidx*", ".gnu.linkonce.armexidx.*"])],
        ),
    ]
);

/// The RISC-V layout: the small data and the small zero-initialized data
/// side by side between `.data1` and `.bss`, as in GNU ld's `elf64lriscv`
/// script and in lld, so that one `gp` (0x800 past the start of `.sdata`)
/// reaches both. `.srodata` stays a read-only section of its own, as in
/// lld; GNU ld's script folds it into `.sdata`.
pub static RISCV_RULES: &[OutputRule] = default_rules!(
    ".rela.dyn",
    ".rela.plt",
    ".rela.iplt",
    [],
    [
        rule(
            ".sdata",
            &[plain(&[".sdata", ".sdata.*", ".gnu.linkonce.s.*"])],
        ),
        rule(
            ".sbss",
            &[
                plain(&[".dynsbss"]),
                plain(&[".sbss", ".sbss.*", ".gnu.linkonce.sb.*"]),
                plain(&[".scommon"]),
            ],
        ),
    ]
);

/// A compiled rule set: patterns ready for matching.
///
/// With a linker script, [`RuleSet::script`] holds the layout plan and the
/// script engine ([`crate::elf::script_layout`]) replaces the default
/// rules in placement and layout.
pub struct RuleSet<'r> {
    /// The output rules.
    pub outputs: &'static [OutputRule],
    /// `(output, input description, pattern)` in match order.
    patterns: Vec<(u16, u16, Pattern)>,
    /// [`patterns`](Self::patterns) indexed by the first [`KEY`] bytes of
    /// each pattern's literal prefix; see [`RuleSet::place`].
    index: HashMap<[u8; KEY], Vec<Candidate>, foldhash::fast::FixedState>,
    /// Whether every pattern is in [`index`](Self::index): none of them has
    /// a literal prefix shorter than [`KEY`].
    indexed: bool,
    /// For each orphan class, the output rule it follows.
    holds: Vec<(OrphanClass, u16)>,
    /// Every input section name gets an output section of its own: a rule
    /// applies only to the sections named like its output, and the others
    /// are orphans. vlink's placement, for AmigaOS Hunk output
    /// ([`crate::hunk`]).
    pub by_name: bool,
    /// The linker script plan, when scripts drive layout.
    pub script: Option<&'r crate::elf::script_layout::LayoutScript>,
    /// Where layout reports script problems (region overflows, failed
    /// assertions, orphans).
    pub diagnostics: Option<&'r dyn crate::diag::DiagnosticSink>,
    /// `--enable-non-contiguous-regions`: the sections that did not fit
    /// their memory region.
    pub refit: Option<&'r crate::elf::script_layout::Refit>,
}

impl std::fmt::Debug for RuleSet<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleSet")
            .field("outputs", &self.outputs.len())
            .field("script", &self.script.is_some())
            .finish_non_exhaustive()
    }
}

/// Where the rules put one input section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    /// Index of the output rule.
    pub output: u16,
    /// Index of the input description within it.
    pub input: u16,
}

impl<'r> RuleSet<'r> {
    /// Compiles the default rules.
    #[must_use]
    pub fn default_rules() -> Self {
        Self::new(DEFAULT_RULES)
    }

    /// The default rules of an architecture: [`REL_RULES`] where dynamic
    /// relocations are `SHT_REL`, else [`DEFAULT_RULES`].
    #[must_use]
    pub fn default_rules_for(arch: crate::elf::arch::Arch) -> Self {
        Self::new(match arch {
            crate::elf::arch::Arch::Arm | crate::elf::arch::Arch::ArmBe => ARM_RULES,
            arch if arch.is_riscv() => RISCV_RULES,
            arch if arch.uses_rel() => REL_RULES,
            _ => DEFAULT_RULES,
        })
    }

    /// The rules of a link: the script engine's plan when there is one,
    /// else the default rules.
    #[must_use]
    pub fn for_link(
        script: Option<&'r crate::elf::script_layout::LayoutScript>,
        arch: crate::elf::arch::Arch,
    ) -> Self {
        let mut rules = Self::default_rules_for(arch);
        rules.script = script;
        rules
    }

    /// Compiles a rule list.
    #[must_use]
    pub fn new(outputs: &'static [OutputRule]) -> Self {
        let mut patterns = Vec::new();
        let mut holds = Vec::new();
        for (output_index, output) in outputs.iter().enumerate() {
            let output_index = u16::try_from(output_index).unwrap_or(u16::MAX);
            for (input_index, input) in output.inputs.iter().enumerate() {
                let input_index = u16::try_from(input_index).unwrap_or(u16::MAX);
                for pattern in input.patterns {
                    patterns.push((
                        output_index,
                        input_index,
                        Pattern::section(pattern.as_bytes()),
                    ));
                }
            }
            if let Some(class) = output.hold {
                holds.push((class, output_index));
            }
        }
        // Index by the first KEY bytes every match must start with. A
        // pattern with a shorter literal prefix (`*`, `*suffix`) could match
        // a name in any bucket, so it turns the index off rather than
        // joining every bucket; the built-in rules have none.
        let mut index: HashMap<[u8; KEY], Vec<Candidate>, foldhash::fast::FixedState> =
            HashMap::default();
        let mut indexed = true;
        for (position, (.., pattern)) in patterns.iter().enumerate() {
            let prefix = pattern.literal_prefix();
            let Some(key) = prefix.first_chunk::<KEY>() else {
                indexed = false;
                continue;
            };
            let (word, mask) = tail_word(prefix);
            index.entry(*key).or_default().push(Candidate {
                position: u32::try_from(position).unwrap_or(u32::MAX),
                word,
                mask,
            });
        }
        Self {
            outputs,
            patterns,
            index,
            indexed,
            holds,
            by_name: false,
            script: None,
            diagnostics: None,
            refit: None,
        }
    }

    /// Finds the first description matching section `name` of a file whose
    /// base name is `file_name`.
    ///
    /// A section name and a rule pattern can only match when the name starts
    /// with the pattern's literal prefix. Only the patterns indexed under the
    /// name's first [`KEY`] bytes are considered — a dozen instead of all
    /// hundred-odd, for the `.text.*` and `.rodata.*` names that are most of
    /// a large link's sections — and of those, only the ones whose next
    /// eight prefix bytes are the name's are matched in full. Both lists are
    /// in rule order, so the first match is the one the whole list gives.
    #[must_use]
    pub fn place(&self, name: &[u8], file_name: &[u8]) -> Option<Placement> {
        match name.first_chunk::<KEY>() {
            Some(key) if self.indexed => {
                let bucket = self.index.get(key)?;
                let (tail, _) = tail_word(name);
                bucket
                    .iter()
                    .filter(|candidate| tail & candidate.mask == candidate.word)
                    .find_map(|c| self.try_at(c.position as usize, name, file_name))
            }
            // A name shorter than the key, or rules with a pattern the index
            // cannot hold: test every pattern.
            _ => (0..self.patterns.len()).find_map(|p| self.try_at(p, name, file_name)),
        }
    }

    /// The placement pattern `position` gives `name`, if it matches and its
    /// description applies to the file.
    fn try_at(&self, position: usize, name: &[u8], file_name: &[u8]) -> Option<Placement> {
        let (output, input, pattern) = self.patterns.get(position)?;
        if !pattern.matches(name) {
            return None;
        }
        let output_rule = self.outputs.get(usize::from(*output))?;
        if self.by_name && output_rule.name.as_bytes() != name {
            return None;
        }
        let rule = output_rule.inputs.get(usize::from(*input))?;
        let applies = match rule.files {
            FileFilter::Any => true,
            FileFilter::NotCrtBeginEnd => {
                !(matches!(name, b".ctors" | b".dtors") && is_crt_begin_end(file_name))
            }
            FileFilter::CrtBegin => is_crt_begin(file_name),
        };
        applies.then_some(Placement {
            output: *output,
            input: *input,
        })
    }

    /// The output rule orphans of `class` follow.
    #[must_use]
    pub fn hold(&self, class: OrphanClass) -> u16 {
        self.holds
            .iter()
            .find(|(c, _)| *c == class)
            .map_or(u16::MAX, |(_, output)| *output)
    }
}

/// The orphan class of a section with these flags and type.
#[must_use]
pub fn orphan_class(flags: u64, sh_type: u32) -> OrphanClass {
    if flags & SHF_ALLOC == 0 {
        OrphanClass::NonAlloc
    } else if sh_type == SHT_NOTE {
        OrphanClass::Note
    } else if flags & SHF_TLS != 0 {
        if sh_type == SHT_NOBITS {
            OrphanClass::Tbss
        } else {
            OrphanClass::Tdata
        }
    } else if flags & SHF_EXECINSTR != 0 {
        OrphanClass::Text
    } else if flags & SHF_WRITE == 0 {
        OrphanClass::Rodata
    } else if sh_type == SHT_NOBITS {
        OrphanClass::Bss
    } else {
        OrphanClass::Data
    }
}

/// The init priority used by `SORT_BY_INIT_PRIORITY` for a section name.
/// Sections without a numeric suffix sort as 65536, after numbered ones.
#[must_use]
pub fn priority(name: &[u8]) -> u32 {
    init_priority(name).unwrap_or(65536)
}

fn base_name(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(at) => path.get(at.saturating_add(1)..).unwrap_or(path),
        None => path,
    }
}

/// `crtbegin.o` or `crtbegin?.o`.
#[must_use]
pub fn is_crt_begin(file: &[u8]) -> bool {
    let name = base_name(file);
    name == b"crtbegin.o"
        || (name.len() == 11 && name.starts_with(b"crtbegin") && name.ends_with(b".o"))
}

/// `crtbegin*.o` or `crtend*.o`, as `EXCLUDE_FILE (*crtbegin.o *crtbegin?.o
/// *crtend.o *crtend?.o)` matches.
#[must_use]
pub fn is_crt_begin_end(file: &[u8]) -> bool {
    let name = base_name(file);
    is_crt_begin(file)
        || name == b"crtend.o"
        || (name.len() == 9 && name.starts_with(b"crtend") && name.ends_with(b".o"))
}

/// Whether `name` is a valid C identifier, so that `__start_name` and
/// `__stop_name` are defined for it.
#[must_use]
pub fn is_c_identifier(name: &[u8]) -> bool {
    match name.split_first() {
        Some((first, rest)) => {
            (first.is_ascii_alphabetic() || *first == b'_')
                && rest.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output_of(rules: &RuleSet, name: &str, file: &str) -> Option<&'static str> {
        rules
            .place(name.as_bytes(), file.as_bytes())
            .and_then(|p| rules.outputs.get(usize::from(p.output)))
            .map(|o| o.name)
    }

    #[test]
    fn places_the_arm_exception_index() {
        let rules = RuleSet::new(ARM_RULES);
        assert_eq!(
            output_of(&rules, ".ARM.exidx.text.f", "a.o"),
            Some(".ARM.exidx")
        );
        assert_eq!(output_of(&rules, ".ARM.extab", "a.o"), Some(".ARM.extab"));
        assert_eq!(output_of(&rules, ".text", "a.o"), Some(".text"));
        // The index follows the read-only data and precedes `.tdata`.
        let position = |name: &str| ARM_RULES.iter().position(|r| r.name == name);
        assert!(position(".rodata") < position(".ARM.exidx"));
        assert!(position(".ARM.extab") < position(".ARM.exidx"));
        assert!(position(".ARM.exidx") < position(".tdata"));
    }

    #[test]
    fn places_the_riscv_small_data() {
        let rules = RuleSet::new(RISCV_RULES);
        assert_eq!(output_of(&rules, ".sdata.x", "a.o"), Some(".sdata"));
        assert_eq!(output_of(&rules, ".sbss", "a.o"), Some(".sbss"));
        assert_eq!(output_of(&rules, ".sbss.x", "a.o"), Some(".sbss"));
        assert_eq!(output_of(&rules, ".srodata.cst8", "a.o"), None);
        // The two are adjacent, after the data and before `.bss`.
        let position = |name: &str| RISCV_RULES.iter().position(|r| r.name == name);
        assert!(position(".data1") < position(".sdata"));
        assert_eq!(
            position(".sdata").map(|p| p + 1),
            position(".sbss"),
            "`.sbss` follows `.sdata`"
        );
        assert!(position(".sbss") < position(".bss"));
        // Other architectures leave them to the orphan placement.
        assert_eq!(output_of(&RuleSet::default_rules(), ".sdata", "a.o"), None);
    }

    #[test]
    fn places_like_gnu_ld() {
        let rules = RuleSet::default_rules();
        assert_eq!(output_of(&rules, ".text", "a.o"), Some(".text"));
        assert_eq!(output_of(&rules, ".text.hot.foo", "a.o"), Some(".text"));
        assert_eq!(output_of(&rules, ".rodata.str1.1", "a.o"), Some(".rodata"));
        assert_eq!(
            output_of(&rules, ".init_array.00100", "a.o"),
            Some(".init_array")
        );
        assert_eq!(output_of(&rules, ".ctors", "x/crtbegin.o"), Some(".ctors"));
        assert_eq!(output_of(&rules, ".ctors", "main.o"), Some(".init_array"));
        assert_eq!(output_of(&rules, ".ctors", "crtend.o"), Some(".ctors"));
        assert_eq!(output_of(&rules, ".tbss.x", "a.o"), Some(".tbss"));
        assert_eq!(
            output_of(&rules, ".data.rel.ro.local", "a.o"),
            Some(".data.rel.ro")
        );
        assert_eq!(output_of(&rules, "rodata.cst32", "a.o"), None);
        assert_eq!(output_of(&rules, "qld_items", "a.o"), None);
        let unlikely = rules.place(b".text.unlikely.x", b"a.o").unwrap();
        let normal = rules.place(b".text.x", b"a.o").unwrap();
        assert!(unlikely.input < normal.input);
    }

    /// Every name the rules can see must be placed where a scan of all the
    /// patterns in order would place it, whether or not the index is used.
    #[test]
    fn the_prefix_index_agrees_with_a_full_scan() {
        // A short pattern (shorter than the key) turns the index off.
        static SHORT: &[OutputRule] = &[
            rule(".x", &[plain(&[".x", ".x.*"])]),
            rule(".text", &[plain(&["*.text", ".text*"])]),
        ];
        let mut names: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b".".to_vec(),
            b".x".to_vec(),
            b".xy".to_vec(),
            b".x.1".to_vec(),
            b"a.text".to_vec(),
            b"rodata".to_vec(),
            b".gnu.linkonce.t.f".to_vec(),
        ];
        for rules in [DEFAULT_RULES, REL_RULES, ARM_RULES, RISCV_RULES, SHORT] {
            for output in rules {
                for input in output.inputs {
                    for pattern in input.patterns {
                        let text = pattern.replace('*', "z");
                        names.push(text.into_bytes());
                        names.push(pattern.trim_end_matches('*').as_bytes().to_vec());
                    }
                }
            }
        }
        for rules in [DEFAULT_RULES, REL_RULES, ARM_RULES, RISCV_RULES, SHORT] {
            let set = RuleSet::new(rules);
            for name in &names {
                for file in [&b"a.o"[..], b"crtbegin.o", b"crtend.o"] {
                    let scan = (0..set.patterns.len()).find_map(|p| set.try_at(p, name, file));
                    assert_eq!(
                        set.place(name, file),
                        scan,
                        "{}",
                        String::from_utf8_lossy(name)
                    );
                }
            }
        }
    }

    #[test]
    fn classes_and_names() {
        assert_eq!(orphan_class(SHF_ALLOC, 1), OrphanClass::Rodata);
        assert_eq!(orphan_class(SHF_ALLOC | SHF_WRITE, 1), OrphanClass::Data);
        assert_eq!(
            orphan_class(SHF_ALLOC | SHF_WRITE, SHT_NOBITS),
            OrphanClass::Bss
        );
        assert_eq!(orphan_class(0, 1), OrphanClass::NonAlloc);
        assert!(is_c_identifier(b"qld_items"));
        assert!(!is_c_identifier(b".text"));
        assert!(is_crt_begin(b"/usr/lib/gcc/crtbeginT.o"));
        assert!(is_crt_begin_end(b"crtendS.o"));
        assert!(!is_crt_begin_end(b"main.o"));
        assert_eq!(priority(b".init_array.00150"), 150);
        assert_eq!(priority(b".init_array"), 65536);
    }
}
