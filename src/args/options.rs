//! The option model: everything a link is configured by.
//!
//! This is the interface between the argv front ends, the library API and the
//! link driver. Adding a field here is how a new option becomes visible to the
//! rest of qld.
//!
//! Every field is plain data. Paths are stored exactly as they were written:
//! a path starting with `=` or `$SYSROOT` keeps that prefix, and
//! [`LinkOptions::resolve_sysroot`] turns it into a real path when the driver
//! needs one. Nothing here touches the file system.

use std::path::{Path, PathBuf};

use crate::target::{Endianness, Target};

/// Which command-line dialect an argv is written in.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Flavor {
    /// GNU ld, gold, lld and mold (ELF, and PE in MinGW mode).
    #[default]
    Gnu,
    /// Apple ld64.
    Darwin,
}

/// What kind of file the link produces.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OutputKind {
    /// A dynamically linked, non-position-independent executable.
    #[default]
    Executable,
    /// A position-independent executable (`-pie`).
    Pie,
    /// A shared library (`-shared`).
    Shared,
    /// A statically linked executable (`-static`).
    StaticExecutable,
    /// A statically linked position-independent executable (`-static-pie`).
    StaticPie,
    /// Relocatable output (`-r`).
    Relocatable,
}

/// How much debug and symbol information to strip from the output.
///
/// Modes compare by stripping strength: `None < Gdb < Lines < Debug < All`.
/// The numeric discriminants preserve the published API independently of
/// that ordering.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StripMode {
    /// Keep everything (default).
    #[default]
    None = 0,
    /// Drop debug sections (`-S`, `--strip-debug`).
    Debug = 1,
    /// Drop debug sections and the symbol table (`-s`, `--strip-all`).
    All = 2,
    /// Drop legacy DWARF lookup tables unused by GDB (`--strip-debug-gdb`).
    Gdb = 3,
    /// Retain source lines and their compilation units in final ELF output.
    Lines = 4,
}

impl StripMode {
    fn strength(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Gdb => 1,
            Self::Lines => 2,
            Self::Debug => 3,
            Self::All => 4,
        }
    }
}

impl Ord for StripMode {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.strength().cmp(&other.strength())
    }
}

impl PartialOrd for StripMode {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Which local symbols are dropped from the output symbol table.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiscardMode {
    /// The linker's default: drop compiler-generated temporary locals
    /// (`.L*`), keep the rest.
    #[default]
    Default,
    /// `-X`, `--discard-locals`: drop temporary locals.
    Locals,
    /// `-x`, `--discard-all`: drop every local symbol.
    All,
    /// `--discard-none`: keep every local symbol.
    None,
}

/// Build ID generation (`--build-id`).
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum BuildId {
    /// No build ID note (default).
    #[default]
    None,
    /// A fast non-cryptographic hash of the output.
    Fast,
    /// SHA-1 of the output.
    Sha1,
    /// MD5 of the output.
    Md5,
    /// UUID version 4, which is random rather than derived from the output.
    Uuid,
    /// A caller-supplied value (`--build-id=0x…`).
    Hex(Vec<u8>),
}

/// Which symbol hash tables the dynamic output carries (`--hash-style`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HashStyle {
    /// `.hash` only.
    Sysv,
    /// `.gnu.hash` only (default).
    #[default]
    Gnu,
    /// Both.
    Both,
}

/// `--got=`: how an m68k output arranges its GOT around the GOT pointer,
/// from which code has offsets of 8, 16 or 32 bits.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GotType {
    /// `single` (default): one GOT, whose pointer is
    /// `_GLOBAL_OFFSET_TABLE_`.
    #[default]
    Single,
    /// `negative`: one GOT, whose pointer is in its middle.
    Negative,
    /// `multigot`: as many GOTs with such a pointer as the inputs need.
    MultiGot,
}

/// `-Bsymbolic` and its variants: which default-visibility definitions in a
/// shared library bind locally.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SymbolicMode {
    /// `-Bno-symbolic` (default): nothing binds locally.
    #[default]
    None,
    /// `-Bsymbolic`: every definition binds locally.
    All,
    /// `-Bsymbolic-functions`: function definitions bind locally.
    Functions,
    /// `-Bsymbolic-non-weak`: non-weak definitions bind locally.
    NonWeak,
    /// `-Bsymbolic-non-weak-functions`: non-weak function definitions bind
    /// locally.
    NonWeakFunctions,
}

/// `--unresolved-symbols=<method>`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnresolvedSymbols {
    /// `ignore-all`: report nothing.
    IgnoreAll,
    /// `report-all`: report undefined symbols from objects and shared
    /// libraries.
    ReportAll,
    /// `ignore-in-object-files`: report only those from shared libraries.
    IgnoreInObjectFiles,
    /// `ignore-in-shared-libs`: report only those from object files.
    IgnoreInSharedLibs,
}

/// Colored diagnostics (`--color-diagnostics`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ColorChoice {
    /// Color when stderr is a terminal (default).
    #[default]
    Auto,
    /// Always color.
    Always,
    /// Never color.
    Never,
}

/// Page alignment mode (`-n`, `-N`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MagicMode {
    /// Normal demand-paged output (default).
    #[default]
    Normal,
    /// `-n`, `--nmagic`: do not page-align sections.
    Nmagic,
    /// `-N`, `--omagic`: do not page-align, and make text writable.
    Omagic,
}

/// `-z separate-code` and related segment layout choices.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeparateCode {
    /// `-z noseparate-code`: code may share a segment with other read-only
    /// data.
    None,
    /// `-z separate-code`: code gets its own segment, padded to page
    /// boundaries.
    Code,
    /// `-z separate-loadable-segments`: every loadable segment is padded to
    /// page boundaries.
    Loadable,
}

/// `-z execstack` / `-z noexecstack` / `-z execstack-if-needed`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExecStack {
    /// No option given: decided from the inputs' `.note.GNU-stack` sections
    /// (default).
    #[default]
    FromInputs,
    /// `-z execstack`.
    Executable,
    /// `-z noexecstack`.
    NonExecutable,
}

/// `--call-graph-profile-sort=`: the algorithm that orders sections by call
/// graph profile.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CallGraphSort {
    /// `none`: no ordering by profile.
    None,
    /// `hfsort`: the C3 heuristic (Ottoni and Maher, CGO 2017).
    Hfsort,
    /// `cdsort`: cache-directed sort, lld's default.
    #[default]
    Cdsort,
}

/// Dynamic section flags set by `-z` keywords (`DT_FLAGS` / `DT_FLAGS_1`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DynamicFlags {
    /// `-z nodelete` (`DF_1_NODELETE`).
    pub nodelete: bool,
    /// `-z nodlopen` (`DF_1_NOOPEN`).
    pub nodlopen: bool,
    /// `-z nodump` (`DF_1_NODUMP`).
    pub nodump: bool,
    /// `-z initfirst` (`DF_1_INITFIRST`).
    pub initfirst: bool,
    /// `-z interpose` (`DF_1_INTERPOSE`).
    pub interpose: bool,
    /// `-z global` (`DF_1_GLOBAL`).
    pub global: bool,
    /// `-z globalaudit` (`DF_1_GLOBAUDIT`).
    pub global_audit: bool,
    /// `-z nodefaultlib` (`DF_1_NODEFLIB`).
    pub nodefaultlib: bool,
    /// `-z loadfltr` (`DF_1_LOADFLTR`).
    pub loadfltr: bool,
    /// `-z origin` (`DF_ORIGIN` and `DF_1_ORIGIN`).
    pub origin: bool,
    /// `-z unique` (`DF_1_SINGLETON`).
    pub singleton: bool,
    /// `-Bgroup` (`DF_1_GROUP`): resolve references within this object's
    /// dependency group first.
    pub group: bool,
}

/// One byte of padding for an x86 GOT call relaxed to a direct call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallNop {
    /// The byte precedes the direct call. The default is the address-size prefix.
    Prefix(u8),
    /// The byte follows the direct call.
    Suffix(u8),
}

impl Default for CallNop {
    fn default() -> Self {
        Self::Prefix(0x67)
    }
}

/// x86 branch relaxation and control-flow enforcement options.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X86Features {
    /// `-z call-nop=` selects the padding byte and position.
    pub call_nop: CallNop,
    /// `-z ibt`: mark the output as IBT-compatible.
    pub ibt: bool,
    /// `-z force-ibt`: also diagnose live inputs missing the IBT property.
    pub force_ibt: bool,
    /// `-z [no]indirect-extern-access`: override the input property and
    /// disable copy relocations when indirect access is required.
    pub indirect_extern_access: Option<bool>,
    /// `-z lam-u48`: mark x86-64 output compatible with both LAM widths.
    pub lam_u48: bool,
    /// `-z lam-u57`: mark x86-64 output compatible with LAM_U57.
    pub lam_u57: bool,
    /// `-z shstk`: mark the output as shadow-stack-compatible.
    pub shstk: bool,
    /// `-z ibtplt`: generate IBT-enabled PLT entries.
    pub ibtplt: bool,
    /// `-z cet-report=`: how to report inputs missing IBT or SHSTK.
    pub cet_report: ReportLevel,
    /// `-z x86-64-baseline` (1) … `-z x86-64-v4` (4): the ISA level marked
    /// as needed. 0 means none was requested.
    pub isa_level: u8,
}

/// Android's initial memory tagging mode for AArch64.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AndroidMemtagMode {
    /// Explicitly disable the memory tagging request.
    Disabled,
    /// Report tag check faults synchronously.
    Sync,
    /// Report tag check faults asynchronously.
    Async,
}

/// AArch64 branch protection, memory tagging and erratum options.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aarch64Features {
    /// `--android-memtag-mode=`, absent when unspecified.
    pub memtag_mode: Option<AndroidMemtagMode>,
    /// Ask Android to tag heap allocations.
    pub memtag_heap: bool,
    /// Ask Android to prepare for stack instrumentation.
    pub memtag_stack: bool,
    /// `-z force-bti`: BTI landing pads in the PLT, and the output marked
    /// BTI-compatible, even when an input is not.
    pub force_bti: bool,
    /// `-z pac-plt`: PLT entries authenticate the address they load.
    pub pac_plt: bool,
    /// `-z gcs=`: whether the output is marked compatible with the guarded
    /// control stack.
    pub gcs: FeatureMark,
    /// `--fix-cortex-a53-835769`.
    pub fix_cortex_a53_835769: bool,
}

/// `--target2=`: what the Arm relocation `R_ARM_TARGET2` means, which the
/// platform's C++ exception tables define.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmTarget2 {
    /// `rel`: `R_ARM_REL32`.
    Rel,
    /// `abs`: `R_ARM_ABS32`.
    Abs,
    /// `got-rel`: `R_ARM_GOT_PREL`.
    GotRel,
}

/// An entry of `--section-order`, mold's list of output sections.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SectionOrder {
    /// `=ADDRESS`: what follows starts at this address.
    Address(u64),
    /// `%ALIGN`: what follows starts at a multiple of this power of two.
    Align(u64),
    /// `!NAME`: a symbol for the address at this point.
    Symbol(String),
    /// The output section of this name. `EHDR` and `PHDR` are the ELF
    /// header and the program headers.
    Section(String),
    /// `TEXT`, `DATA`, `RODATA` or `BSS`: the output sections of a kind that
    /// have no entry of their own.
    Group(SectionGroup),
}

/// The kinds of allocated output sections in `--section-order`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionGroup {
    /// Code.
    Text,
    /// Writable data, and thread-local data.
    Data,
    /// Read-only data.
    Rodata,
    /// Sections without contents in the file.
    Bss,
}

/// What becomes of the `bx rN` instructions `R_ARM_V4BX` marks, which
/// ARMv4 does not have.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum V4bxFix {
    /// They stay (default).
    #[default]
    Keep,
    /// `--fix-v4bx`: they become `mov pc, rN`.
    Mov,
    /// `--fix-v4bx-interworking`: they go through a veneer that uses `bx`
    /// only to change to Thumb state.
    Veneer,
}

/// `--vfp11-denorm-fix=`: which instruction sequences are kept from the
/// VFP11's denormal erratum.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Vfp11Fix {
    /// `none` (default).
    #[default]
    None,
    /// `scalar`: those that matter to code without short vectors.
    Scalar,
    /// `vector`: those of code that uses short vectors too.
    Vector,
}

/// `--fix-stm32l4xx-629360`: which multiple loads are split for the
/// STM32L4xx erratum.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stm32l4xxFix {
    /// `none`: none (default without the option).
    #[default]
    None,
    /// `default`: those of more than eight words.
    Default,
    /// `all`: all of them go to a veneer, which is for testing.
    All,
}

/// Options of 32-bit Arm links.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmOptions {
    /// `--target1-rel`: `R_ARM_TARGET1` is `R_ARM_REL32`, not
    /// `R_ARM_ABS32` (`--target1-abs`, the default).
    pub target1_rel: bool,
    /// `--target2=`. `None` is `rel` for the bare-metal emulations
    /// (`-m armelf`, `-m armelfb`) and `got-rel` for every other link.
    pub target2: Option<ArmTarget2>,
    /// `--long-plt`: 16-byte PLT entries, which reach a `.got.plt` more
    /// than 256 MiB away.
    pub long_plt: bool,
    /// `--pic-veneer`: thunks are position-independent in every output.
    pub pic_veneer: bool,
    /// `--use-blx`: `blx <label>` may be used whatever the build
    /// attributes say.
    pub use_blx: bool,
    /// `--fix-arm1176` (default) / `--no-fix-arm1176`: no `blx <label>` in
    /// an output for a processor before ARMv6T2, where the ARM1176
    /// mispredicts it.
    pub fix_arm1176: bool,
    /// `--fix-cortex-a8` / `--no-fix-cortex-a8`: route 32-bit Thumb
    /// branches that span two pages around the Cortex-A8 erratum. `None`
    /// does so for an ARMv7-A output.
    pub fix_cortex_a8: Option<bool>,
    /// `--fix-v4bx` and `--fix-v4bx-interworking`.
    pub fix_v4bx: V4bxFix,
    /// `--vfp11-denorm-fix=`.
    pub vfp11_denorm_fix: Vfp11Fix,
    /// `--fix-stm32l4xx-629360`.
    pub fix_stm32l4xx: Stm32l4xxFix,
    /// `--thumb-entry=SYMBOL`: the entry point, entered in Thumb state. It
    /// is also in [`LinkOptions::entry`].
    pub thumb_entry: Option<String>,
    /// `--cmse-implib`: the `--out-implib` file is a CMSE secure gateway
    /// import library.
    pub cmse_implib: bool,
    /// `--in-implib=FILE`: the import library of an earlier link, whose
    /// secure gateway veneers keep their addresses.
    pub in_implib: Option<PathBuf>,
}

impl Default for ArmOptions {
    fn default() -> Self {
        Self {
            target1_rel: false,
            target2: None,
            long_plt: false,
            pic_veneer: false,
            use_blx: false,
            fix_arm1176: true,
            fix_cortex_a8: None,
            fix_v4bx: V4bxFix::Keep,
            vfp11_denorm_fix: Vfp11Fix::None,
            fix_stm32l4xx: Stm32l4xxFix::None,
            thumb_entry: None,
            cmse_implib: false,
            in_implib: None,
        }
    }
}

/// How an output is marked as supporting a hardware feature that needs
/// every object's cooperation (`-z gcs=`, `-z zicfiss=`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FeatureMark {
    /// `implicit`: marked when every input object is (default).
    #[default]
    Implicit,
    /// `never`: not marked, whatever the inputs say.
    Never,
    /// `always`: marked, whatever the inputs say.
    Always,
}

/// `-z zicfilp=`: the RISC-V landing pad scheme the output is marked with.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LandingPads {
    /// `implicit`: the one every input object is marked with (default).
    #[default]
    Implicit,
    /// `never`: none.
    Never,
    /// `unlabeled`: landing pads without labels, in the PLT too.
    Unlabeled,
    /// `func-sig`: landing pads labeled with the function's signature.
    FuncSig,
}

/// RISC-V control-flow integrity options.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RiscvFeatures {
    /// `-z zicfilp=`: the landing pads the output is marked with.
    pub zicfilp: LandingPads,
    /// `-z zicfiss=`: whether the output is marked compatible with the
    /// shadow stack.
    pub zicfiss: FeatureMark,
    /// `--check-uleb128`: warn about `R_RISCV_SUB_ULEB128` relocations with
    /// an addend, which is ignored.
    pub check_uleb128: bool,
}

/// GNU ld applies --[no-]dotsyms when it reads a script or a symbol
/// option. Save the lengths at a change so we can parse files later.
#[derive(Clone, Debug)]
pub(crate) struct DotPatternChange {
    pub(crate) versions: usize,
    pub(crate) dynamic: usize,
    pub(crate) exports: usize,
    pub(crate) symbols: usize,
    enabled: bool,
}

/// The shape of PowerPC64 PLT call stubs.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ppc64PltOptions {
    /// `--plt-align=N`: a positive N aligns each stub to 2^N bytes, a
    /// negative one pads stubs so that none crosses a 2^-N boundary it need
    /// not cross; 0 (default, `--no-plt-align`) packs them.
    pub align: i8,
    /// `--plt-localentry` (ELFv2): a call through the PLT to a function
    /// that keeps `r2` (`.localentry` 0) does not save and restore it.
    pub localentry: bool,
    /// `--plt-static-chain` (ELFv1): stubs load the third word of the
    /// callee's descriptor into `r11`.
    pub static_chain: bool,
    /// `--no-plt-thread-safe` (ELFv1): stubs do not order the loads of the
    /// descriptor's words, which is safe only when no other thread runs
    /// while a function is bound lazily.
    pub thread_unsafe: bool,
}

/// One `--compress-sections` rule.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressSections {
    /// The names of the output sections it is for, as a glob pattern.
    pub glob: String,
    /// The format; [`DebugCompression::None`] leaves the sections
    /// uncompressed.
    pub format: DebugCompression,
    /// The zlib level, 0 to 9 (qld's Zstandard encoder has one). `None`
    /// takes the default.
    pub level: Option<u8>,
}

impl CompressSections {
    /// A rule for the output sections `glob` matches, at the default level.
    #[must_use]
    pub fn new(glob: impl Into<String>, format: DebugCompression) -> Self {
        Self {
            glob: glob.into(),
            format,
            level: None,
        }
    }
}

/// Severity for the `-z *-report=` keywords.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReportLevel {
    /// Report nothing (default).
    #[default]
    None,
    /// Report as a warning.
    Warning,
    /// Report as an error.
    Error,
}

/// What a `-z *-report=` keyword looks for in every input.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PropertyReport {
    /// `-z lam-u48-report=`, `-z lam-report=` (x86-64): `LAM_U48`.
    LamU48,
    /// `-z lam-u57-report=`, `-z lam-report=` (x86-64): `LAM_U57`.
    LamU57,
    /// `-z bti-report=` (AArch64): branch target identification.
    Bti,
    /// `-z pauth-report=` (AArch64): missing pointer authentication ABI metadata.
    PAuth,
    /// `-z gcs-report=` (AArch64): the guarded control stack.
    Gcs,
    /// `-z zicfilp-unlabeled-report=` (RISC-V): unlabeled landing pads.
    ZicfilpUnlabeled,
    /// `-z zicfilp-func-sig-report=` (RISC-V): landing pads labeled with
    /// the function's signature.
    ZicfilpFuncSig,
    /// `-z zicfiss-report=` (RISC-V): the shadow stack.
    Zicfiss,
    /// `-z execute-only-report=` (AArch64): `SHF_AARCH64_PURECODE` on
    /// every section with code.
    ExecuteOnly,
}

/// `--warn-execstack` and its relatives: which causes of an executable
/// stack are reported.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WarnExecStack {
    /// No option was given: none, unless `--error-execstack` asks for
    /// errors.
    #[default]
    Default,
    /// `--no-warn-execstack`: none, not even as errors.
    None,
    /// `--warn-execstack-objects`: an input that asks for one.
    Objects,
    /// `--warn-execstack`: also `-z execstack`.
    All,
}

/// `--sort-common=`: the order of common symbols. Alignments of 16 and more
/// count as one, as in GNU ld.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortCommon {
    /// The largest alignment first (the default order).
    Descending,
    /// The smallest alignment first.
    Ascending,
}

/// `--time-trace` and `--time-trace-granularity`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeTrace {
    /// The file to write; `None` is the output's name with `.time-trace`
    /// appended, and `-` standard output.
    pub path: Option<PathBuf>,
    /// Stages shorter than this many microseconds are left out.
    pub granularity: u64,
}

impl Default for TimeTrace {
    fn default() -> Self {
        Self {
            path: None,
            granularity: 500,
        }
    }
}

/// `--icf=`: which identical sections are folded together.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IcfMode {
    /// `--icf=none` (default): nothing is folded.
    #[default]
    None,
    /// `--icf=safe`: fold only sections whose addresses cannot be observed.
    Safe,
    /// `--icf=all`: fold every identical section.
    All,
}

/// `--orphan-handling=`: what happens to an input section that no output
/// section description of a linker script claims.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OrphanHandling {
    /// `place` (default): place it next to a section of the same kind.
    #[default]
    Place,
    /// `warn`: place it and warn.
    Warn,
    /// `error`: report an error.
    Error,
    /// `discard`: drop it.
    Discard,
}

/// `--sort-section=`: how the input sections of a wildcard are ordered.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortSection {
    /// Not given (default): only the script's own `SORT_*` keywords sort.
    #[default]
    None,
    /// `name`: sort by input section name.
    Name,
    /// `alignment`: sort by decreasing alignment.
    Alignment,
}

/// `--compress-debug-sections=`: the compression applied to the output's
/// `.debug_*` sections.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DebugCompression {
    /// `none` (default): the debug sections are written uncompressed.
    #[default]
    None,
    /// `zlib`: deflate, in the ELF gABI `SHF_COMPRESSED` form.
    Zlib,
    /// `zlib-gnu`: deflate, in the older `.zdebug_*` form.
    ZlibGnu,
    /// `zlib-gabi`: the same thing as `zlib`, spelled the way GNU ld spells
    /// it.
    ZlibGabi,
    /// `zstd`: Zstandard, in the `SHF_COMPRESSED` form.
    Zstd,
}

impl DebugCompression {
    /// The spelling `--compress-debug-sections` takes.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zlib => "zlib",
            Self::ZlibGnu => "zlib-gnu",
            Self::ZlibGabi => "zlib-gabi",
            Self::Zstd => "zstd",
        }
    }
}

/// An ELF symbol visibility, as `-z start-stop-visibility=` names one.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Visibility {
    /// `default`: `STV_DEFAULT`.
    #[default]
    Default,
    /// `internal`: `STV_INTERNAL`.
    Internal,
    /// `hidden`: `STV_HIDDEN`.
    Hidden,
    /// `protected`: `STV_PROTECTED`.
    Protected,
}

/// `--oformat=`, or a script's `OUTPUT_FORMAT`: the BFD target name of the
/// output.
///
/// The three raw formats have their own variants because the drivers act on
/// them; every other BFD name, such as `elf64-x86-64`, is an
/// [`OutputFormat::Bfd`], which the format driver checks against its own
/// target.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    /// `binary`: the loadable image with no headers.
    Binary,
    /// `ihex`: Intel HEX text.
    Ihex,
    /// `srec`: Motorola S-records.
    Srec,
    /// A BFD target name, such as `elf64-x86-64` or `pei-x86-64`.
    Bfd(String),
}

impl OutputFormat {
    /// The format a BFD target name names. Unknown names become
    /// [`OutputFormat::Bfd`]; the driver reports the ones it cannot write.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        match name {
            "binary" => Self::Binary,
            "ihex" => Self::Ihex,
            "srec" => Self::Srec,
            other => Self::Bfd(other.to_owned()),
        }
    }

    /// The BFD target name, as it was written.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Binary => "binary",
            Self::Ihex => "ihex",
            Self::Srec => "srec",
            Self::Bfd(name) => name,
        }
    }

    /// Whether this is one of the raw formats, which carry no ELF headers
    /// and no symbol table.
    #[must_use]
    pub fn is_raw(&self) -> bool {
        !matches!(self, Self::Bfd(_))
    }
}

/// How the inputs that follow `-b` / `--format` are interpreted.
///
/// Not `Copy`: like [`OutputFormat`], a later version may keep the BFD
/// target an ELF or PE name selects as text.
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum InputFormat {
    /// Identify the format from the file contents (default).
    #[default]
    Auto,
    /// `-b binary`: wrap raw bytes in a data section with
    /// `_binary_<name>_start`/`_end`/`_size` symbols.
    Binary,
}

/// Attributes that positional options attach to the input files that follow
/// them on the command line.
///
/// Build one with [`InputAttrs::default`] and set the fields you need: the
/// struct is `#[non_exhaustive]`, because new positional options are added
/// to it. It is not `Copy`, so that one of those may carry text (and
/// [`InputFormat`] is not `Copy` either).
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InputAttrs {
    /// `--whole-archive` was in effect. On a Mach-O link this is
    /// `-force_load`, which `-all_load` sets for every input.
    pub whole_archive: bool,
    /// `--as-needed` was in effect.
    pub as_needed: bool,
    /// `-Bstatic` was in effect, so only archives may satisfy this input.
    pub static_only: bool,
    /// The input is inside `--start-group` / `--end-group`.
    pub in_group: bool,
    /// Which `--start-group` or `--start-lib` the input is inside, counting
    /// from 1; 0 outside of both.
    pub group: u32,
    /// `--copy-dt-needed-entries` was in effect.
    pub copy_dt_needed: bool,
    /// The input is inside `--start-lib` / `--end-lib`: object files are
    /// treated as lazily extracted archive members.
    pub lazy: bool,
    /// The `-b` / `--format` in effect, for files and in-memory inputs
    /// alike.
    pub format: InputFormat,
    /// How a Mach-O link loads this input (`-weak-l`, `-reexport_library`,
    /// `-needed_framework`, `-hidden-l`). Other formats ignore it.
    pub load: crate::args::darwin::LoadMode,
    /// Only for the temporary ELF object made from a `-R` file. Which
    /// global definitions originally belonged to sections, in symbol order.
    pub(crate) imported_sections: Option<std::sync::Arc<[bool]>>,
}

/// What an input entry refers to.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum InputKind {
    /// A file named directly on the command line.
    File(PathBuf),
    /// `-lfoo`: search for `libfoo.so` and `libfoo.a` in the search paths.
    /// On a Mach-O link, `libfoo.tbd`, `libfoo.dylib` and `libfoo.a`.
    Library(String),
    /// `-framework Foo[,suffix]`: `Foo.framework/Foo` in the framework
    /// search paths. Mach-O links only.
    Framework {
        /// The framework name.
        name: String,
        /// The optional suffix (`-framework Foo,_debug`).
        suffix: Option<String>,
    },
    /// `-l:libfoo.a`: search for that exact file name.
    LibraryExact(String),
    /// `-T script`, or a script named as an input file.
    Script(PathBuf),
    /// `-R file` / `--just-symbols=file`: take only the symbol values from
    /// this object. GNU ld treats `-R <directory>` as `-rpath`; the driver
    /// makes that distinction, since it needs the file system.
    JustSymbols(PathBuf),
    /// In-memory input, used by library callers. It is treated as a file
    /// named on the command line would be: identified by its contents
    /// (an object, an archive, a shared library, or a linker script, which
    /// is an *implicit* script when it has layout commands such as
    /// `SECTIONS`), or wrapped as data when [`InputAttrs::format`] is
    /// [`InputFormat::Binary`]. A script that should replace the built-in
    /// layout, as `-T` does, is passed as [`InputKind::Script`] and served
    /// by an [`input_provider`](LinkOptions::input_provider).
    Bytes {
        /// Name to show in diagnostics, as the path of a file would be. It
        /// names no file: nothing is read from it.
        name: PathBuf,
        /// File contents.
        data: std::sync::Arc<[u8]>,
    },
}

impl InputKind {
    /// An in-memory input ([`InputKind::Bytes`]) named `name` in
    /// diagnostics.
    ///
    /// `data` is anything that converts into an `Arc<[u8]>`: an
    /// `Arc<[u8]>` is shared as is, a `Vec<u8>` or a `&'static [u8]` is
    /// copied once.
    ///
    /// ```
    /// use qld::args::InputKind;
    ///
    /// static OBJECT: &[u8] = b"\x7fELF...";
    /// let input = InputKind::bytes("embedded.o", OBJECT);
    /// assert!(matches!(input, InputKind::Bytes { .. }));
    /// ```
    #[must_use]
    pub fn bytes(name: impl Into<PathBuf>, data: impl Into<std::sync::Arc<[u8]>>) -> Self {
        Self::Bytes {
            name: name.into(),
            data: data.into(),
        }
    }
}

/// One input, with the positional state that applied to it.
///
/// [`LinkOptions::push_input`] is how an input joins a link;
/// [`InputSpec::new`] builds one on its own.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputSpec {
    /// What the input is.
    pub kind: InputKind,
    /// Positional attributes in effect at this point in the command line.
    pub attrs: InputAttrs,
    /// Zero-based position on the command line. Used for precedence decisions
    /// and to order diagnostics deterministically.
    ///
    /// [`LinkOptions::push_input`] assigns it; setting it by hand only makes
    /// sense for a spec that is not in a [`LinkOptions::inputs`] list.
    pub position: usize,
}

impl InputSpec {
    /// One input at position 0, outside any input list.
    #[must_use]
    pub fn new(kind: InputKind, attrs: InputAttrs) -> Self {
        Self {
            kind,
            attrs,
            position: 0,
        }
    }
}

/// The ARM64 images that also hold x86-64 or ARM64EC code
/// ([`PeArgs::hybrid`]).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeHybrid {
    /// `-m arm64ecpe`: ARM64EC and x86-64 code, for x86-64 processes.
    Arm64Ec,
    /// `-m arm64xpe`: an ARM64EC image that native ARM64 processes load
    /// too.
    Arm64X,
}

/// The PE/COFF options of GNU ld's MinGW emulations (`i386pep`, `i386pe`,
/// `arm64pe`).
///
/// Every field starts at the `i386pep` default, so a command line that names
/// none of these options still describes the image
/// `x86_64-w64-mingw32-gcc` expects. The PE backend reads them through
/// [`PeOptions::from_link_options`](crate::coff::PeOptions::from_link_options);
/// ELF and Mach-O links ignore them, which is why GNU ld's per-emulation
/// options are accepted whatever the target is.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeArgs {
    /// `-m arm64ecpe` and `-m arm64xpe`: an ARM64 hybrid image, whose
    /// target is otherwise that of `-m arm64pe`.
    pub hybrid: Option<PeHybrid>,
    /// `--subsystem NAME[,MAJOR[.MINOR]]`, as an `IMAGE_SUBSYSTEM_*` value.
    /// `None` infers it from the entry point.
    pub subsystem: Option<u16>,
    /// `--section-alignment`.
    pub section_alignment: u32,
    /// `--file-alignment`.
    pub file_alignment: u32,
    /// `--stack RESERVE[,COMMIT]`. `-z stack-size` also sets the reserve.
    pub stack: (u64, u64),
    /// `--heap RESERVE[,COMMIT]`.
    pub heap: (u64, u64),
    /// `--major-image-version`.
    pub major_image_version: u16,
    /// `--minor-image-version`.
    pub minor_image_version: u16,
    /// `--major-os-version`.
    pub major_os_version: u16,
    /// `--minor-os-version`.
    pub minor_os_version: u16,
    /// `--major-subsystem-version`, which `--subsystem NAME,MAJOR` also sets.
    pub major_subsystem_version: u16,
    /// `--minor-subsystem-version`, which `--subsystem NAME,MAJOR.MINOR`
    /// also sets.
    pub minor_subsystem_version: u16,
    /// `--dynamicbase` (default) / `--disable-dynamicbase`.
    pub dynamicbase: bool,
    /// `--nxcompat` (default) / `--disable-nxcompat`.
    pub nxcompat: bool,
    /// `--high-entropy-va` (default) / `--disable-high-entropy-va`.
    pub high_entropy_va: bool,
    /// `--tsaware` / `--disable-tsaware` (default).
    pub tsaware: bool,
    /// `--no-seh` / `--disable-no-seh` (default).
    pub no_seh: bool,
    /// `--appcontainer`: the image runs in an AppContainer.
    pub appcontainer: bool,
    /// `--forceinteg` / `--disable-forceinteg` (default).
    pub forceinteg: bool,
    /// `--no-isolation` / `--disable-no-isolation` (default).
    pub no_isolation: bool,
    /// `--no-bind` / `--disable-no-bind` (default).
    pub no_bind: bool,
    /// `--wdmdriver` / `--disable-wdmdriver` (default).
    pub wdmdriver: bool,
    /// `--large-address-aware` (default) / `--disable-large-address-aware`.
    pub large_address_aware: bool,
    /// `--enable-reloc-section` (default) / `--disable-reloc-section`.
    pub reloc_section: bool,
    /// `--insert-timestamp` / `--no-insert-timestamp` (default, so that the
    /// output is reproducible).
    pub insert_timestamp: bool,
    /// `--out-implib FILE`: write an import library for the exports.
    pub out_implib: Option<PathBuf>,
    /// `--output-def FILE`: write a module-definition file for the exports.
    pub output_def: Option<PathBuf>,
    /// Capture the import library in memory. Set [`out_implib`](Self::out_implib)
    /// as well to request it and give the archive its logical filename.
    pub implib_buffer: Option<OutputBuffer>,
    /// Capture the module definition requested by [`output_def`](Self::output_def).
    pub def_buffer: Option<OutputBuffer>,
    /// A module-definition file named as a positional input, as GNU ld's PE
    /// emulations accept it.
    pub def_file: Option<PathBuf>,
    /// `--native-def FILE`: a module-definition file for the native half of
    /// an ARM64X image, as lld's MinGW driver takes it.
    /// [`def_file`](Self::def_file) is for the ARM64EC half.
    pub native_def: Option<PathBuf>,
    /// `--export-all-symbols`.
    pub export_all_symbols: bool,
    /// `--exclude-all-symbols`.
    pub exclude_all_symbols: bool,
    /// `--exclude-symbols SYM,SYM,…`: names `--export-all-symbols` skips.
    pub exclude_symbols: Vec<String>,
    /// `--exclude-modules-for-implib MOD,MOD,…`: objects and archives whose
    /// symbols the import library omits.
    pub exclude_modules_for_implib: Vec<String>,
    /// `--kill-at`: drop the `@N` suffix of stdcall names in exports.
    pub kill_at: bool,
    /// `--add-stdcall-alias`: also export the undecorated name.
    pub add_stdcall_alias: bool,
    /// `--enable-stdcall-fixup` (`Some(true)`) / `--disable-stdcall-fixup`
    /// (`Some(false)`). `None` means the linker decides.
    pub stdcall_fixup: Option<bool>,
    /// `--enable-long-section-names` (`Some(true)`) /
    /// `--disable-long-section-names` (`Some(false)`). `None` means the
    /// linker decides: an image keeps long names only when it carries
    /// debugging sections, which is what GNU `ld` does.
    pub long_section_names: Option<bool>,
    /// `--enable-auto-import` (default) / `--disable-auto-import`.
    pub auto_import: bool,
    /// `--enable-runtime-pseudo-reloc` (default) /
    /// `--disable-runtime-pseudo-reloc`.
    pub runtime_pseudo_reloc: bool,
    /// `--export SPEC`: an export specification in `.drectve` `-export:`
    /// syntax. This spelling is a qld extension; GNU ld takes exports from
    /// `.def` files, `.drectve` sections and `--export-all-symbols`.
    pub exports: Vec<String>,
    /// `--warn-duplicate-exports`.
    pub warn_duplicate_exports: bool,
    /// `--delayload DLL`: DLLs to load only when one of their functions is
    /// first called.
    pub delay_load: Vec<String>,
    /// `--dll-search-prefix PREFIX`: `-lNAME` takes `PREFIXNAME.dll` before
    /// `libNAME.dll`.
    pub dll_search_prefix: Option<String>,
    /// `--compat-implib`: the import library also defines `___imp_NAME`.
    pub compat_implib: bool,
    /// `--leading-underscore` (`Some(true)`) / `--no-leading-underscore`
    /// (`Some(false)`): whether C names have a leading underscore. `None`
    /// is the machine's convention.
    pub leading_underscore: Option<bool>,
    /// `--force-exe-suffix`: also write the image to a file whose name ends
    /// in `.exe`, unless its own ends in that or in `.dll`.
    pub force_exe_suffix: bool,
    /// `--base-file FILE`: write the addresses of the base relocations, for
    /// `dlltool --base-file`.
    pub base_file: Option<PathBuf>,
    /// `--dependent-load-flag FLAGS`: the load configuration's
    /// `DependentLoadFlags`.
    pub dependent_load_flags: u16,
    /// `--functionpadmin[=N]`: room before each function that can be
    /// patched.
    pub function_pad: FunctionPad,
    /// `--guard-cf` / `--no-guard-cf` (default): the tables of Control Flow
    /// Guard.
    pub guard_cf: bool,
    /// `--guard-longjmp` / `--no-guard-longjmp`: whether
    /// [`guard_cf`](Self::guard_cf) covers `longjmp`. `None` means that it
    /// does.
    pub guard_longjmp: Option<bool>,
    /// `--enable-auto-image-base[=ADDRESS]` / `--disable-auto-image-base`
    /// (default).
    pub auto_image_base: AutoImageBase,
    /// Which options with a per-emulation default the command line set.
    ///
    /// The fields above start at the `i386pep` defaults; `i386pe` and
    /// `arm64pe` differ in a few of them, and the PE backend applies the
    /// target's own default where the command line said nothing.
    pub explicit: PeExplicit,
}

/// Whether a DLL with no `--image-base` gets a base computed from its
/// output name, so that the DLLs of one program rarely collide
/// (`--enable-auto-image-base`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AutoImageBase {
    /// `--disable-auto-image-base`, the default: the emulation's DLL base.
    #[default]
    Disabled,
    /// `--enable-auto-image-base`: bases start at the emulation's own
    /// address (`0x61500000` for `i386pe`, `0x1C0000000` for `i386pep`).
    Enabled,
    /// `--enable-auto-image-base=ADDRESS`: bases start at `ADDRESS`.
    From(u64),
}

/// How many bytes are free before each function that can be patched while the
/// program runs (`--functionpadmin`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FunctionPad {
    /// None, the default.
    #[default]
    None,
    /// `--functionpadmin`: 5 on i386 and 6 on x86-64.
    Machine,
    /// `--functionpadmin=N`.
    Bytes(u32),
}

/// The PE options whose default depends on the emulation, and whether the
/// command line set each of them.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeExplicit {
    /// `--large-address-aware` or `--disable-large-address-aware`.
    pub large_address_aware: bool,
    /// `--major-os-version` or `--minor-os-version`.
    pub os_version: bool,
    /// `--major-image-version` or `--minor-image-version`.
    pub image_version: bool,
    /// `--major-subsystem-version`, `--minor-subsystem-version`, or a
    /// version in `--subsystem`.
    pub subsystem_version: bool,
}

impl Default for PeArgs {
    fn default() -> Self {
        use crate::coff::options as pe;
        Self {
            hybrid: None,
            subsystem: None,
            section_alignment: pe::DEFAULT_SECTION_ALIGNMENT,
            file_alignment: pe::DEFAULT_FILE_ALIGNMENT,
            stack: (pe::DEFAULT_STACK_RESERVE, pe::DEFAULT_STACK_COMMIT),
            heap: (pe::DEFAULT_HEAP_RESERVE, pe::DEFAULT_HEAP_COMMIT),
            major_image_version: 0,
            minor_image_version: 0,
            major_os_version: 4,
            minor_os_version: 0,
            major_subsystem_version: 5,
            minor_subsystem_version: 2,
            dynamicbase: true,
            nxcompat: true,
            high_entropy_va: true,
            tsaware: false,
            no_seh: false,
            appcontainer: false,
            forceinteg: false,
            no_isolation: false,
            no_bind: false,
            wdmdriver: false,
            large_address_aware: true,
            reloc_section: true,
            insert_timestamp: false,
            out_implib: None,
            output_def: None,
            implib_buffer: None,
            def_buffer: None,
            def_file: None,
            native_def: None,
            export_all_symbols: false,
            exclude_all_symbols: false,
            exclude_symbols: Vec::new(),
            exclude_modules_for_implib: Vec::new(),
            kill_at: false,
            add_stdcall_alias: false,
            stdcall_fixup: None,
            long_section_names: None,
            auto_import: true,
            runtime_pseudo_reloc: true,
            exports: Vec::new(),
            warn_duplicate_exports: false,
            delay_load: Vec::new(),
            dll_search_prefix: None,
            compat_implib: false,
            leading_underscore: None,
            force_exe_suffix: false,
            base_file: None,
            dependent_load_flags: 0,
            function_pad: FunctionPad::None,
            guard_cf: false,
            guard_longjmp: None,
            auto_image_base: AutoImageBase::Disabled,
            explicit: PeExplicit::default(),
        }
    }
}

/// A callback for the moment a successful link's output is complete, set in
/// [`LinkOptions::on_output_complete`].
///
/// When it runs, the output file (and a link map, if one was asked for) is
/// written, closed and in place under its final name; everything the link
/// prints on stdout has been printed; every diagnostic has been emitted; and
/// LTO plugins have been cleaned up. The link then returns `Ok` without
/// emitting anything else: what remains is freeing memory and unmapping the
/// inputs, which takes a while for large links (150 ms for a 1.2 GiB output
/// with debug information).
///
/// It runs at most once per link, and never for a link that fails. Clones
/// share the "already called" state, so the copies a driver makes of the
/// options do not call it twice. It may run on any thread, including a
/// worker of the link's thread pool.
///
/// The `qld` binary uses it for `--fork`: the child process that runs the
/// link tells its parent to exit with success, then cleans up on its own.
#[doc(hidden)]
#[derive(Clone)]
pub struct OutputCompleteHook {
    callback: std::sync::Arc<dyn Fn() + Send + Sync>,
    called: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl OutputCompleteHook {
    /// Wraps `callback`.
    #[must_use]
    pub fn new(callback: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            callback: std::sync::Arc::new(callback),
            called: std::sync::Arc::default(),
        }
    }

    /// Runs the callback, unless this hook or a clone of it already did.
    pub fn call(&self) {
        if !self.called.swap(true, std::sync::atomic::Ordering::AcqRel) {
            (self.callback)();
        }
    }
}

impl std::fmt::Debug for OutputCompleteHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputCompleteHook")
            .field(
                "called",
                &self.called.load(std::sync::atomic::Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

/// Receives the output image of a link instead of the output file, set in
/// [`LinkOptions::output_buffer`].
///
/// A link with an output buffer writes nothing at [`LinkOptions::output`]:
/// the image is built in memory and handed to the buffer when the link
/// succeeds. The output path still names the output where a name is needed
/// (the default `DT_SONAME`, the symbols of `-b binary`-style raw outputs).
/// Side outputs such as `-Map` and `--dependency-file` are still files.
///
/// Clones share the image, so keep a clone and read it with
/// [`OutputBuffer::take`] after the link returns `Ok`. The image is stored
/// as soon as it is complete, so a link that fails later (writing a map
/// file, say) can leave one behind; a cancelled link never does.
///
/// The ELF (including `-r` and raw formats such as `--oformat binary`), PE
/// and Mach-O drivers support it; [`link`](crate::link) refuses a buffer
/// for a format whose driver does not.
///
/// # Example
///
/// ```no_run
/// use qld::args::{LinkOptions, OutputBuffer};
///
/// # fn main() -> qld::Result<()> {
/// let mut options = LinkOptions::new();
/// // ... inputs ...
/// let buffer = OutputBuffer::new();
/// options.output_buffer = Some(buffer.clone());
/// qld::link(&options, &qld::diag::Collect::new())?;
/// let image: Vec<u8> = buffer.take().expect("the link succeeded");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Default)]
pub struct OutputBuffer {
    image: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl OutputBuffer {
    /// Creates an empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn same_buffer(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.image, &other.image)
    }

    /// Stores the output image, replacing any earlier one. Link drivers call
    /// this when the output is complete.
    pub fn store(&self, image: Vec<u8>) {
        match self.image.lock() {
            Ok(mut slot) => *slot = Some(image),
            Err(poisoned) => *poisoned.into_inner() = Some(image),
        }
    }

    /// Takes the output image, leaving the buffer empty. `None` until a link
    /// using this buffer has succeeded.
    #[must_use]
    pub fn take(&self) -> Option<Vec<u8>> {
        match self.image.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        }
    }

    /// Whether an image is waiting to be taken.
    #[must_use]
    pub fn is_filled(&self) -> bool {
        match self.image.lock() {
            Ok(slot) => slot.is_some(),
            Err(poisoned) => poisoned.into_inner().is_some(),
        }
    }
}

impl PartialEq for OutputBuffer {
    /// Two buffers are equal when they are clones of each other.
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.image, &other.image)
    }
}

impl Eq for OutputBuffer {}

impl std::fmt::Debug for OutputBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputBuffer")
            .field("filled", &self.is_filled())
            .finish()
    }
}

/// Cancels a running link from another thread, set in
/// [`LinkOptions::cancel`].
///
/// Clones share one flag: keep a clone, hand the other to the link, and call
/// [`CancelToken::cancel`] from any thread. The link checks the flag between
/// pipeline stages and inside the long parallel loops (loading inputs,
/// writing the output), and returns the error [`CancelToken::error`] makes;
/// [`CancelToken::is_cancellation`] recognizes it. A cancelled link leaves
/// no output behind: a previous output file at the same path is untouched,
/// and an [`OutputBuffer`] stays empty.
///
/// Cancelling a link that already finished has no effect. A token cannot
/// be reset; use a new one for the next link.
///
/// # Example
///
/// ```
/// use qld::args::{CancelToken, LinkOptions};
///
/// let token = CancelToken::new();
/// let mut options = LinkOptions::new();
/// options.cancel = Some(token.clone());
/// token.cancel(); // from any thread, at any time
/// let error = qld::link(&options, &qld::diag::Collect::new()).unwrap_err();
/// assert!(CancelToken::is_cancellation(&error));
/// ```
#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl PartialEq for CancelToken {
    /// Two tokens are equal when they are clones of each other.
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.cancelled, &other.cancelled)
    }
}

impl Eq for CancelToken {}

impl CancelToken {
    /// Creates a token that is not cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks every link using this token (or a clone) to stop.
    pub fn cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether [`CancelToken::cancel`] was called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns [`CancelToken::error`] if the token was cancelled.
    ///
    /// # Errors
    ///
    /// The cancellation error, once [`CancelToken::cancel`] was called.
    pub fn check(&self) -> crate::Result<()> {
        if self.is_cancelled() {
            Err(Self::error())
        } else {
            Ok(())
        }
    }

    /// The error a cancelled link returns, [`Error::Cancelled`](crate::Error::Cancelled).
    #[must_use]
    pub fn error() -> crate::Error {
        crate::Error::Cancelled
    }

    /// Whether `error` is the error of a cancelled link.
    #[must_use]
    pub fn is_cancellation(error: &crate::Error) -> bool {
        matches!(error, crate::Error::Cancelled)
    }
}

/// Receives text a link would otherwise print, set in
/// [`LinkOptions::map_output`], [`LinkOptions::timing`] and
/// [`LinkOptions::notice_output`].
///
/// A link never writes to the process's standard output or standard error
/// on its own: the options above are the only text it produces outside
/// its [`DiagnosticSink`](crate::DiagnosticSink), and all are `None` by
/// default, which drops the text. [`LinkOptions::use_process_defaults`]
/// sets them the way the `qld` binary does.
///
/// The callback may run on any thread, including a worker of the link's
/// thread pool, and is called with whole lines or larger pieces.
///
/// # Example
///
/// ```
/// use std::sync::{Arc, Mutex};
/// use qld::args::{LinkOptions, TextOutput};
///
/// let map = Arc::new(Mutex::new(String::new()));
/// let collected = Arc::clone(&map);
/// let mut options = LinkOptions::new();
/// options.print_map = true;
/// options.map_output = Some(TextOutput::new(move |text| {
///     collected.lock().unwrap().push_str(text);
/// }));
/// ```
#[derive(Clone)]
pub struct TextOutput {
    write: std::sync::Arc<dyn Fn(&str) + Send + Sync>,
    what: &'static str,
}

impl TextOutput {
    /// Sends the text to `write`.
    #[must_use]
    pub fn new(write: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self {
            write: std::sync::Arc::new(write),
            what: "callback",
        }
    }

    /// Sends the text to the process's standard output, as GNU ld does.
    #[must_use]
    pub fn stdout() -> Self {
        Self {
            write: std::sync::Arc::new(|text: &str| {
                use std::io::Write as _;
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(text.as_bytes());
            }),
            what: "stdout",
        }
    }

    /// Sends the text to the process's standard error.
    #[must_use]
    pub fn stderr() -> Self {
        Self {
            write: std::sync::Arc::new(|text: &str| {
                use std::io::Write as _;
                let mut out = std::io::stderr().lock();
                let _ = out.write_all(text.as_bytes());
            }),
            what: "stderr",
        }
    }

    /// Writes `text`.
    pub fn write(&self, text: &str) {
        (self.write)(text);
    }

    /// Writes `text` followed by a newline.
    pub fn write_line(&self, text: &str) {
        (self.write)(&format!("{text}\n"));
    }
}

impl std::fmt::Debug for TextOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TextOutput").field(&self.what).finish()
    }
}

/// How the output image is held while the link writes it
/// (`QLD_OUTPUT_BACKING`).
///
/// A benchmarking knob: every backing writes the same bytes. `None` in
/// [`LinkOptions::output_backing`] lets the writer choose.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputBacking {
    /// `mmap`: map the output file writable.
    Mapped,
    /// `write`: write the chunks with positional writes.
    Written,
    /// `memory`: build the image in a heap buffer and write it on commit.
    Buffered,
}

impl OutputBacking {
    /// Parses a `QLD_OUTPUT_BACKING` value. `auto` and unknown values give
    /// `None`, which leaves the choice to the writer.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "mmap" | "mapped" => Some(Self::Mapped),
            "write" | "written" | "pwrite" => Some(Self::Written),
            "memory" | "buffer" | "buffered" => Some(Self::Buffered),
            _ => None,
        }
    }
}

/// Everything a link is configured by.
///
/// Construct one with [`LinkOptions::new`] and the builder methods, or parse
/// argv with [`crate::args::parse_gnu`].
///
/// Fields typed `Option<bool>` distinguish "not given" (`None`, meaning the
/// target's or output kind's default applies) from an explicit choice.
///
/// [`LinkOptions::default`] is [`LinkOptions::new`]: both describe the link
/// GNU ld performs when the command line says nothing, so the ten options
/// GNU ld has on by default (`-z relro`, `--demangle`, `--relax`, …) are on
/// in both.
///
/// The struct is `#[non_exhaustive]`: qld adds fields as it implements more
/// options, so build one with [`LinkOptions::new`] and assign the fields you
/// need.
///
/// # Example
///
/// The options of `ld -pie --gc-sections -L/usr/lib64 -o hello crt1.o
/// hello.o -lc`:
///
/// ```
/// use qld::{InputAttrs, InputKind, LinkOptions, OutputKind};
///
/// let mut options = LinkOptions::new();
/// options.kind = OutputKind::Pie;
/// options.gc_sections = true;
/// options.search_paths.push("/usr/lib64".into());
/// options.output = Some("hello".into());
/// options.push_input(InputKind::File("crt1.o".into()), InputAttrs::default());
/// options.push_input(InputKind::File("hello.o".into()), InputAttrs::default());
/// options.push_input(InputKind::Library("c".into()), InputAttrs::default());
///
/// assert!(options.is_pic());
/// assert!(options.is_dynamic());
/// assert_eq!(options.output_path(), std::path::Path::new("hello"));
/// // GNU ld's defaults are on, and nothing touches the process:
/// assert!(options.relro);
/// assert!(options.map_output.is_none());
/// ```
///
/// A link needs a [`DiagnosticSink`](crate::DiagnosticSink) as well; see
/// [`link`](crate::link).
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct LinkOptions {
    /// Command-line dialect this was parsed from.
    pub flavor: Flavor,
    /// Target, when it was given explicitly (`-m`). Otherwise it is inferred
    /// from the first object input.
    pub target: Option<Target>,
    /// Endianness forced with `-EB` / `-EL`.
    pub endian: Option<Endianness>,
    /// Output path (`-o`). `None` means the flavor's default (`a.out`).
    pub output: Option<PathBuf>,
    /// Output format (`--oformat`), such as `binary` or `elf64-x86-64`.
    pub output_format: Option<OutputFormat>,
    /// What kind of output to produce.
    pub kind: OutputKind,
    /// Inputs, in command-line order.
    pub inputs: Vec<InputSpec>,
    /// Library search paths (`-L`), in order.
    pub search_paths: Vec<PathBuf>,
    /// `-nostdlib`: ignore `SEARCH_DIR` commands in linker scripts.
    pub nostdlib: bool,
    /// `--sysroot`.
    pub sysroot: Option<PathBuf>,
    /// `--default-script` / `-dT`: used when no `-T` script is given.
    pub default_script: Option<PathBuf>,
    /// Entry point (`-e`).
    pub entry: Option<String>,
    /// `-soname` / `-install_name`.
    pub soname: Option<String>,
    /// Program interpreter (`--dynamic-linker`).
    pub dynamic_linker: Option<PathBuf>,
    /// `--no-dynamic-linker`: omit `PT_INTERP` (used for static PIE).
    pub no_dynamic_linker: bool,
    /// `-rpath` entries, in order.
    pub rpaths: Vec<PathBuf>,
    /// Number of explicit runtime paths preceding each `-R`. The ELF
    /// driver determines which of those inputs are paths at link time.
    pub(crate) rpaths_before_symbols: Vec<usize>,
    /// `-rpath-link` entries, in order.
    pub rpath_links: Vec<PathBuf>,
    /// `--enable-new-dtags` (`Some(true)`, `DT_RUNPATH`) or
    /// `--disable-new-dtags` (`Some(false)`, `DT_RPATH`).
    pub new_dtags: Option<bool>,
    /// Symbols required to be defined (`-u`, `--undefined`).
    pub undefined: Vec<String>,
    /// `--undefined-glob` patterns.
    pub undefined_glob: Vec<String>,
    /// `--require-defined` symbols: like `-u`, but an error if undefined.
    pub require_defined: Vec<String>,
    /// `--defsym` assignments, in order.
    pub defsym: Vec<(String, String)>,
    /// `--wrap` symbols.
    pub wrap: Vec<String>,
    /// `-init` symbol (`DT_INIT`).
    pub init: Option<String>,
    /// `-fini` symbol (`DT_FINI`).
    pub fini: Option<String>,
    /// `-f` / `--auxiliary` names (`DT_AUXILIARY`).
    pub auxiliary: Vec<String>,
    /// `--audit` libraries named in `DT_AUDIT`.
    pub audit: Vec<String>,
    /// `--depaudit` / `-P` libraries named in `DT_DEPAUDIT`.
    pub depaudit: Vec<String>,
    /// `-F` / `--filter` names (`DT_FILTER`).
    pub filter: Vec<String>,
    /// Remove unreferenced sections (`--gc-sections`).
    pub gc_sections: bool,
    /// `--print-gc-sections`.
    pub print_gc_sections: bool,
    /// `--gc-keep-exported`: exported symbols are GC roots.
    pub gc_keep_exported: bool,
    /// `--why-live` symbol patterns.
    pub why_live: Vec<String>,
    /// Identical code folding (`--icf`).
    pub icf: IcfMode,
    /// `--print-icf-sections`.
    pub print_icf_sections: bool,
    /// `--keep-unique` symbols, never folded by ICF.
    pub keep_unique: Vec<String>,
    /// `--ignore-data-address-equality`.
    pub ignore_data_address_equality: bool,
    /// `--ignore-function-address-equality`.
    pub ignore_function_address_equality: bool,
    /// Strip level.
    pub strip: StripMode,
    /// Local symbol discarding (`-x`, `-X`, `--discard-none`).
    pub discard: DiscardMode,
    /// `--retain-symbols-file`.
    pub retain_symbols_file: Option<PathBuf>,
    /// Build ID generation.
    pub build_id: BuildId,
    /// `--enable-linker-version` or `--disable-linker-version` controls
    /// `LINKER_VERSION`. By default qld emits its name on a final ELF link
    /// and in explicit scripts, and omits it from the built-in `-r` layout.
    pub linker_version: Option<bool>,
    /// Dynamic symbol hash tables to emit.
    pub hash_style: HashStyle,
    /// `--eh-frame-hdr`: create `.eh_frame_hdr` and `PT_GNU_EH_FRAME`.
    pub eh_frame_hdr: bool,
    /// Export all symbols from an executable (`--export-dynamic`).
    pub export_dynamic: bool,
    /// `--export-dynamic-symbol` patterns.
    pub export_dynamic_symbols: Vec<String>,
    /// `--export-dynamic-symbol-list` files.
    pub export_dynamic_symbol_lists: Vec<PathBuf>,
    /// `--dynamic-list` files.
    pub dynamic_lists: Vec<PathBuf>,
    /// `--dynamic-list-data`: add every defined data symbol to the dynamic
    /// list.
    pub dynamic_list_data: bool,
    /// `--dynamic-list-cpp-new`: add `operator new` and `operator delete`
    /// to the dynamic list.
    pub dynamic_list_cpp_new: bool,
    /// `--dynamic-list-cpp-typeinfo`: add the C++ type information symbols
    /// to the dynamic list.
    pub dynamic_list_cpp_typeinfo: bool,
    /// `--exclude-libs` archive names (`ALL` is kept as a name).
    pub exclude_libs: Vec<String>,
    /// `--version-script` files.
    pub version_scripts: Vec<PathBuf>,
    /// `--dotsyms` (default): include an implicit dotted spelling of PowerPC64
    /// version and dynamic list patterns.
    pub ppc64_dotsyms: bool,
    pub(crate) dot_pattern_changes: Vec<DotPatternChange>,
    /// `--version-exports-section=VERSION`: collect export patterns from
    /// the input objects' `.exports` sections.
    pub version_exports_section: Option<String>,
    /// `--undefined-version` (`Some(true)`) or `--no-undefined-version`
    /// (`Some(false)`).
    pub undefined_version: Option<bool>,
    /// `--default-symver`: version exported symbols with the soname.
    pub default_symver: bool,
    /// `--default-imported-symver`: version imports from unversioned
    /// libraries with their `DT_NEEDED` name.
    pub default_imported_symver: bool,
    /// `-Bsymbolic` and variants.
    pub symbolic: SymbolicMode,
    /// `--no-undefined` / `-z defs` (`Some(true)`) or `-z undefs`
    /// (`Some(false)`): whether undefined symbols in regular objects are
    /// errors even for shared output.
    pub no_undefined: Option<bool>,
    /// `--allow-shlib-undefined` (`Some(true)`) or
    /// `--no-allow-shlib-undefined` (`Some(false)`).
    pub allow_shlib_undefined: Option<bool>,
    /// `--unresolved-symbols=`.
    pub unresolved_symbols: Option<UnresolvedSymbols>,
    /// `--warn-unresolved-symbols`: report unresolved symbols as warnings.
    pub warn_unresolved_symbols: bool,
    /// Convert remaining undefined references to weak references after
    /// archive and shared-library resolution (`--weak-unresolved-symbols`).
    pub weak_unresolved_symbols: bool,
    /// `--ignore-unresolved-symbol` names.
    pub ignore_unresolved_symbols: Vec<String>,
    /// `--allow-multiple-definition` / `-z muldefs`.
    pub allow_multiple_definition: bool,
    /// `--disable-multiple-abs-defs`: diagnose conflicts with section
    /// symbols imported by `-R` even though their values are now absolute.
    pub disable_multiple_abs_defs: bool,
    /// `--warn-common`.
    pub warn_common: bool,
    /// `--warn-search-mismatch` (default) / `--no-warn-search-mismatch`:
    /// whether a `-l` search says which libraries for another target it
    /// skips.
    pub warn_search_mismatch: bool,
    /// `--warn-backrefs`.
    pub warn_backrefs: bool,
    /// `--warn-backrefs-exclude` patterns.
    pub warn_backrefs_exclude: Vec<String>,
    /// `--warn-textrel`: warn when the output needs `DT_TEXTREL`.
    pub warn_textrel: bool,
    /// Warn when an ELF image combines IFUNC resolvers and text relocations.
    pub warn_ifunc_textrel: bool,
    /// `--warn-execstack`, `--no-warn-execstack` and
    /// `--warn-execstack-objects`.
    pub warn_execstack: WarnExecStack,
    /// Warn when alignment moves an output section's start address.
    pub warn_section_align: bool,
    /// `--error-execstack`: what `warn_execstack` reports is an error.
    pub error_execstack: bool,
    /// `--[no-]warn-rwx-segments`: report a loadable segment that is
    /// readable, writable and executable. `None` without an option: only
    /// with [`error_rwx_segments`](Self::error_rwx_segments).
    pub warn_rwx_segments: Option<bool>,
    /// `--error-rwx-segments`: such a segment is an error.
    pub error_rwx_segments: bool,
    /// The `-z *-report=` keywords given, except `cet-report`, each with
    /// its last level.
    pub property_reports: Vec<(PropertyReport, ReportLevel)>,
    /// `-z isa-level-report=`: print the x86 ISA levels each input needs
    /// and uses.
    pub isa_level_report: [bool; 2],
    /// `-z text`: make `DT_TEXTREL` an error.
    pub error_textrel: bool,
    /// Resolve all dynamic symbols at load time (`-z now`).
    pub bind_now: bool,
    /// `-z rodynamic`: request a read-only ELF dynamic table without
    /// the loader-written DT_DEBUG entry.
    pub read_only_dynamic: bool,
    /// `-z unique-symbol` numbers retained ELF local symbol names.
    pub unique_symbol: bool,
    /// Override unallocated common symbols' type in ELF partial links.
    /// `-z common` selects STT_COMMON and `-z nocommon` selects STT_OBJECT.
    pub common_type: Option<bool>,
    /// `-z relro` (default) / `-z norelro`.
    pub relro: bool,
    /// `-z separate-code` and friends. `None` means the target default.
    pub separate_code: Option<SeparateCode>,
    /// `--rosegment` (`Some(true)`) / `--no-rosegment` (`Some(false)`).
    pub rosegment: Option<bool>,
    /// `--execute-only`: AArch64 executable segments without read
    /// permission.
    pub execute_only: bool,
    /// `-z execstack` / `-z noexecstack`.
    pub exec_stack: ExecStack,
    /// `-z nognustack` clears this: omit `PT_GNU_STACK`.
    pub gnu_stack: bool,
    /// `-z wxneeded`: emit OpenBSD's `PT_OPENBSD_WXNEEDED` marker.
    pub wxneeded: bool,
    /// `-z stack-size=`: the `PT_GNU_STACK` size.
    pub stack_size: Option<u64>,
    /// `-z max-page-size=`.
    pub max_page_size: Option<u64>,
    /// `-z common-page-size=`.
    pub common_page_size: Option<u64>,
    /// `-z copyreloc` (default) / `-z nocopyreloc`.
    pub copy_relocs: bool,
    /// `-z combreloc` (default) / `-z nocombreloc`.
    pub combine_relocs: bool,
    /// `-z pack-relative-relocs` or `--pack-dyn-relocs=relr`: emit `DT_RELR`.
    pub pack_relative_relocs: bool,
    /// Report each dynamic relative relocation (`-z report-relative-reloc`).
    pub report_relative_reloc: bool,
    /// Use the original Android ELF section type and tags for RELR.
    /// Independent of whether relative relocation packing is enabled.
    pub android_relr_tags: bool,
    /// `--gnu-tls-tag` (default) / `--no-gnu-tls-tag`: add the
    /// `GLIBC_ABI_GNU_TLS` version dependency to an output that keeps GNU
    /// general-dynamic or local-dynamic TLS, when a needed library defines
    /// that version.
    pub gnu_tls_tag: bool,
    /// `--gnu2-tls-tag` (default) / `--no-gnu2-tls-tag`: the same for
    /// `GLIBC_ABI_GNU2_TLS` and TLS descriptors.
    pub gnu2_tls_tag: bool,
    /// `--apply-dynamic-relocs`: also write the addends of `Elf_Rela`
    /// dynamic relocations into their places.
    pub apply_dynamic_relocs: bool,
    /// `--no-apply-dynamic-relocs`: leave the places of `Elf_Rela` dynamic
    /// relocations zero, those of relative ones included. Without either
    /// option these hold their link-time address, as in GNU ld.
    pub no_apply_dynamic_relocs: bool,
    /// `DT_FLAGS` / `DT_FLAGS_1` bits from `-z` keywords.
    pub dynamic_flags: DynamicFlags,
    /// `-z start-stop-gc` (`Some(true)`) / `-z nostart-stop-gc`.
    pub start_stop_gc: Option<bool>,
    /// `-z start-stop-visibility=`. `None` when the keyword was not given,
    /// which leaves the linker's own default.
    pub start_stop_visibility: Option<Visibility>,
    /// `-z keep-text-section-prefix`.
    pub keep_text_section_prefix: bool,
    /// `-z dynamic-undefined-weak` (`Some(true)`) /
    /// `-z nodynamic-undefined-weak`.
    pub dynamic_undefined_weak: Option<bool>,
    /// `-z noextern-protected-data` clears this.
    pub extern_protected_data: bool,
    /// `-z mark-plt`.
    pub mark_plt: bool,
    /// `-z sectionheader` (default) / `-z nosectionheader`.
    pub section_header: bool,
    /// `-z memory-seal`.
    pub memory_seal: bool,
    /// `-z dead-reloc-in-nonalloc=<glob>=<value>` rules, in command-line
    /// order: the value written for a relocation in a non-allocated section
    /// whose name matches the glob, when its target section was discarded.
    /// Later rules take precedence.
    pub dead_reloc_in_nonalloc: Vec<(String, u64)>,
    /// x86 CET and ISA-level options.
    pub x86: X86Features,
    /// `--fix-cortex-a53-843419`.
    pub fix_cortex_a53_843419: bool,
    /// AArch64 BTI, PAC and erratum options.
    pub aarch64: Aarch64Features,
    /// 32-bit Arm options.
    pub arm: ArmOptions,
    /// `--stub-group-size=N`: how much code one pool of range-extension
    /// thunks serves, at most. A negative value also puts the thunks of
    /// 32-bit Arm after their callers. `None` (and 1 and -1) is the
    /// default of the architecture, which larger values do not exceed.
    pub stub_group_size: Option<i64>,
    /// RISC-V landing pad and shadow stack options.
    pub riscv: RiscvFeatures,
    /// `-z rewrite-endbr` (x86-64): the landing pad a global function starts
    /// with becomes a `nop` when its address is not taken and it is not
    /// exported.
    pub rewrite_endbr: bool,
    /// `--spare-dynamic-tags`.
    pub spare_dynamic_tags: Option<u64>,
    /// `--spare-program-headers`: trailing empty PT_NULL entries in
    /// final ELF files, for post-link tools.
    pub spare_program_headers: u16,
    /// `-q` / `--emit-relocs`: keep relocations in the output.
    pub emit_relocs: bool,
    /// `-d`, `-dc`, `-dp`: allocate common symbols even for `-r`.
    pub define_common: bool,
    /// `--force-group-allocation`: in a partial link, turn members of
    /// retained section groups into ordinary input sections.
    pub force_group_allocation: bool,
    /// `-Ur`: build constructor and destructor tables in the last partial
    /// link on targets that need them (MinGW).
    pub build_constructors: bool,
    /// `--no-define-common`: a shared object leaves its common symbols
    /// undefined, for another module to define. An error in any other kind
    /// of output.
    pub no_define_common: bool,
    /// `--fortran-common` (default) / `--no-fortran-common`: whether an
    /// archive member that defines a symbol is extracted when the link has
    /// only a common definition of it, which the member's then replaces.
    pub fortran_common: bool,
    /// `--unique` with no value: every input section no layout rule names
    /// gets an output section of its own.
    pub unique_orphans: bool,
    /// `--unique=SECTION`: name patterns of input sections that each get an
    /// output section of their own, whatever the layout says.
    pub unique_sections: Vec<String>,
    /// `-n` / `-N`.
    pub magic: MagicMode,
    /// `--relax` (default) / `--no-relax`.
    pub relax: bool,
    /// Arm `--merge-exidx-entries` (default) / `--no-merge-exidx-entries`:
    /// drop `.ARM.exidx` entries that repeat the one before.
    pub merge_exidx_entries: bool,
    /// PowerPC64 ELFv1 `--no-opd-optimize` clears this: descriptors of
    /// functions that are not in the output stay in `.opd`, zeroed.
    pub opd_optimize: bool,
    /// PowerPC64 ELFv1 `--non-overlapping-opd`: function descriptors of 16
    /// bytes, whose unused third word is the next one's first, get one of
    /// their own (unless `--no-opd-optimize`).
    pub non_overlapping_opd: bool,
    /// PowerPC64 `--no-multi-toc` clears this: the output has one TOC
    /// pointer, even when the 16-bit TOC offsets of small-model code do not
    /// all reach from it, which is then an error.
    pub multi_toc: bool,
    /// The shape of PowerPC64 PLT call stubs (`--plt-align`,
    /// `--plt-localentry`, `--plt-static-chain`, `--no-plt-thread-safe`).
    pub ppc64_plt: Ppc64PltOptions,
    /// `--no-tls-optimize` (PowerPC64): executables access thread-local
    /// variables as the compiler wrote it, without relaxation.
    pub no_tls_optimize: bool,
    /// `--save-restore-funcs` and `--no-save-restore-funcs` (PowerPC64):
    /// whether the linker provides the routines that save and restore
    /// registers. `None`: except in relocatable output.
    pub save_restore_funcs: Option<bool>,
    /// Arm `--be8`: a big-endian output has its code in little-endian
    /// byte order (ARMv6 and later's BE8); data stays big-endian.
    pub be8: bool,
    /// m68k `--got=`: how the GOT is arranged around the GOT pointer.
    pub got_type: GotType,
    /// `--hunkattr SECTION=MASK` for AmigaOS Hunk output: the `MEMF_*` mask
    /// of the input sections of that name, in order. vlink's `-hunkattr`.
    pub hunk_attributes: Vec<(String, u32)>,
    /// `--hunk-short-relocs` for AmigaOS Hunk output: 16-bit relocation
    /// offsets where they fit, which AmigaOS 2.04 and later load. vlink's
    /// `-Rshort`, a spelling GNU ld's `-R` takes.
    pub hunk_short_relocs: bool,
    /// RISC-V `--relax-gp`: relax absolute accesses within 2 KiB of
    /// `__global_pointer$` to `gp`-relative ones (off by default, as in
    /// lld).
    pub relax_gp: bool,
    /// `--image-base`.
    pub image_base: Option<u64>,
    /// `--section-start`, `-Ttext`, `-Tdata`, `-Tbss`: section addresses, in
    /// order.
    pub section_starts: Vec<(String, u64)>,
    /// `--section-order=`: the order and the addresses of the output
    /// sections of an ELF output (empty: the usual ones). It implies
    /// separate segments for each kind of section unless
    /// [`LinkOptions::separate_code`] says otherwise, and no RELRO.
    pub section_order: Vec<SectionOrder>,
    /// `--physical-image-base=`: the physical address of the first load
    /// segment of an ELF output, after which the others go.
    pub physical_image_base: Option<u64>,
    /// `-Ttext-segment`.
    pub text_segment: Option<u64>,
    /// `-Trodata-segment`.
    pub rodata_segment: Option<u64>,
    /// `-Tldata-segment`.
    pub ldata_segment: Option<u64>,
    /// `--orphan-handling=`.
    pub orphan_handling: OrphanHandling,
    /// `--sort-section=`.
    pub sort_section: SortSection,
    /// GNU ELF section shuffles as (input section glob, seed), in command
    /// line order. Zero requests a fresh seed. `u32::MAX` reverses the
    /// matched sections. Applies at the final link.
    pub shuffle_sections: Vec<(String, u32)>,
    /// `--randomize-section-padding=SEED`: vary input offsets in final ELF
    /// links. Every seed, including zero, gives a repeatable layout.
    pub randomize_section_padding: Option<u32>,
    /// `--compress-debug-sections=`.
    pub compress_debug_sections: DebugCompression,
    /// `--compress-sections`: compression of the non-allocated output
    /// sections each rule's glob matches, in command-line order. The last
    /// rule that matches wins, over `--compress-debug-sections` too.
    pub compress_sections: Vec<CompressSections>,
    /// `--section-ordering-file`: scripts whose `SECTIONS` command places
    /// input sections at the start of output sections of the layout.
    pub section_ordering_files: Vec<PathBuf>,
    /// `--enable-non-contiguous-regions`: an input section its output
    /// section's memory region has no room for goes to the next output
    /// section that matches it.
    pub non_contiguous_regions: bool,
    /// `--enable-non-contiguous-regions-warnings`: warn about the input
    /// sections that moves may surprise with.
    pub non_contiguous_regions_warnings: bool,
    /// `--package-metadata=`: contents of `.note.package`.
    pub package_metadata: Option<String>,
    /// `--symbol-ordering-file`: order input sections by the symbols listed
    /// in this file (lld).
    pub symbol_ordering_file: Option<PathBuf>,
    /// `--no-warn-symbol-ordering`: do not warn about symbols of the
    /// ordering file that cannot be ordered.
    pub no_warn_symbol_ordering: bool,
    /// Write GNU unique bindings as ordinary globals on final ELF links
    /// (`--no-gnu-unique`). Partial links retain the input binding.
    pub no_gnu_unique: bool,
    /// `--call-graph-profile-sort=`: how to order sections by call graph
    /// profile. `None` when not given: qld then orders only with
    /// `--call-graph-ordering-file` (lld also sorts by default when an
    /// input has a `.llvm.call-graph-profile` section).
    pub call_graph_profile_sort: Option<CallGraphSort>,
    /// `--call-graph-ordering-file`: call graph edges (`from to weight`).
    pub call_graph_ordering_file: Option<PathBuf>,
    /// `--print-symbol-order=`: write the symbol order the call graph sort
    /// chose to this file.
    pub print_symbol_order: Option<PathBuf>,
    /// `--gdb-index`: write a `.gdb_index` section.
    pub gdb_index: bool,
    /// `--s390-pgste`: add an empty `PT_S390_PGSTE` segment, which tells
    /// the Linux kernel to allocate page tables with the guest storage
    /// extension (s390x only).
    pub s390_pgste: bool,
    /// `--debug-names`: write a merged `.debug_names` section.
    pub debug_names: bool,
    /// `--separate-debug-file[=FILE]`: write the debug sections to FILE
    /// (`Some(None)`: the output path plus `.dbg`) and link it from the
    /// output with `.gnu_debuglink`, as mold does.
    pub separate_debug_file: Option<Option<PathBuf>>,
    /// Capture the ELF debug companion in memory when
    /// [`separate_debug_file`](Self::separate_debug_file) is enabled.
    /// Its file name still appears in `.gnu_debuglink`. Use a different
    /// buffer from [`output_buffer`](Self::output_buffer).
    pub separate_debug_buffer: Option<OutputBuffer>,
    /// `--dependency-file`.
    pub dependency_file: Option<PathBuf>,
    /// `--print-memory-usage`: print how full each `MEMORY` region is.
    pub print_memory_usage: bool,
    /// `--no-check-sections`: allow output sections whose addresses
    /// overlap.
    pub no_check_sections: bool,
    /// `--discard-sframe`: leave the `.sframe` sections out.
    pub discard_sframe: bool,
    /// `--dependent-libraries` / `--no-dependent-libraries` (default, as in
    /// GNU ld, which does not know the sections): the libraries that objects
    /// name in `SHT_LLVM_DEPENDENT_LIBRARIES` sections are linked.
    pub dependent_libraries: bool,
    /// Optimization level (`-O`).
    pub optimize: u8,
    /// `-O0`, given explicitly: the contents of mergeable sections are not
    /// merged, except in relocatable output.
    pub no_merge: bool,
    /// `--sort-common`: the order of common symbols, by alignment.
    pub sort_common: Option<SortCommon>,
    /// `--stats`: have [`use_process_defaults`](Self::use_process_defaults)
    /// send [`timing`](Self::timing) to standard error.
    pub stats: bool,
    /// `--time-trace`: write the time each stage took as a Chrome trace.
    pub time_trace: Option<TimeTrace>,
    /// `--print-map-discarded`: list the sections the link dropped in the
    /// link map.
    pub print_map_discarded: bool,
    /// `--print-map-locals`: list local symbols in the link map too.
    pub print_map_locals: bool,
    /// Thread count (`--threads`). `Some(n)` runs the link in a pool of
    /// `n` threads that [`crate::link`] creates for it.
    ///
    /// `None`, the default, leaves the choice to the format driver: the ELF
    /// driver sizes a pool from the input (small links run faster on few
    /// threads), at most 16 threads and at most the available parallelism.
    /// Called inside a rayon pool of your own
    /// ([`rayon::ThreadPool::install`]), a link with `None` runs in that
    /// pool and creates none, however large it is.
    pub threads: Option<usize>,
    /// Write a link map to this path (`-Map`).
    pub map_file: Option<PathBuf>,
    /// `-M` / `--print-map`: write the link map to stdout.
    pub print_map: bool,
    /// `--cref`: add a cross-reference table to the map.
    pub cref: bool,
    /// `--why-extract=FILE`: list references that extracted lazy members.
    /// With `-` the table goes to [`Self::map_output`].
    pub why_extract: Option<PathBuf>,
    /// `--print-archive-stats=FILE`: count members and extractions per
    /// archive occurrence. With `-` the table goes to [`Self::map_output`].
    pub print_archive_stats: Option<PathBuf>,
    /// `--print-symbol-counts=FILE`: global definitions per file and member
    /// counts per archive. With `-` the report goes to [`Self::map_output`].
    pub print_symbol_counts: Option<PathBuf>,
    /// `--print-dependencies`: write cross-file symbol dependencies per
    /// input section to [`Self::map_output`] before garbage collection.
    pub print_dependencies: bool,
    /// `-t` / `--trace`: print each input file as it is processed.
    pub trace: bool,
    /// `-y` / `--trace-symbol` names.
    pub trace_symbols: Vec<String>,
    /// `--verbose`.
    pub verbose: bool,
    /// Demangle symbol names in diagnostics (`--demangle`, on by default).
    pub demangle: bool,
    /// `--fatal-warnings`.
    pub fatal_warnings: bool,
    /// `-w` / `--no-warnings`.
    pub no_warnings: bool,
    /// `--error-limit`. `Some(0)` means no limit.
    pub error_limit: Option<u64>,
    /// `--color-diagnostics`.
    pub color: ColorChoice,
    /// `--noinhibit-exec`: write the output even after errors.
    pub noinhibit_exec: bool,
    /// `--atomic-output`: replace a regular output with one rename, so
    /// concurrent readers always see a complete file. This can cause a
    /// synchronous flush on some file systems. Off by default.
    pub atomic_output: bool,
    /// The PE/COFF options of GNU ld's MinGW emulations. Only PE links read
    /// them.
    pub pe: PeArgs,
    /// The Apple ld64 options that have no GNU equivalent. Only Mach-O
    /// links read them.
    pub darwin: crate::args::darwin::DarwinArgs,
    /// LTO plugin paths (`-plugin`) and their options (`-plugin-opt`).
    pub plugins: Vec<(PathBuf, Vec<String>)>,
    /// `-plugin-save-temps`: keep the files an LTO plugin generates.
    pub plugin_save_temps: bool,
    /// Exit the process when an LTO plugin reports a fatal error, as GNU ld
    /// does. The `qld` binary sets this; library callers get an error
    /// instead, and accept that a plugin may not expect to be called again.
    #[doc(hidden)]
    pub exit_on_plugin_fatal: bool,
    /// `--fork` (the default) / `--no-fork`: whether the `qld` binary runs
    /// the link in a child process and returns as soon as the output is
    /// complete, leaving the child to free memory and unmap the inputs.
    /// Only the binary reads it (on Unix); the library never forks.
    #[doc(hidden)]
    pub fork: bool,
    /// Called once when a successful link's output is complete; see
    /// [`OutputCompleteHook`]. `None` by default. The `qld` binary sets it
    /// in the child process of `--fork` to let its parent exit early.
    #[doc(hidden)]
    pub on_output_complete: Option<OutputCompleteHook>,
    pub(crate) report: Option<super::report::Recorder>,
    /// Files that exist only in memory, looked up by path before the file
    /// system: inputs named by path, `-l` libraries found in the search
    /// directories, `INPUT`/`GROUP` entries of input scripts, and thin
    /// archive members. `None` by default (only the file system). See
    /// [`MemoryFiles`](crate::input::source::MemoryFiles) and
    /// [`InputProvider`](crate::input::source::InputProvider).
    ///
    /// ELF, PE and Mach-O input files use this overlay. It also supplies
    /// ELF scripts and INCLUDEs, version, export and dynamic lists, symbol
    /// ordering and retention files, PE module definitions, and Mach-O
    /// order files and export lists. Files expanded during argument parsing
    /// (such as response files) use the parser's file reader.
    pub input_provider: Option<std::sync::Arc<dyn crate::input::source::InputProvider>>,
    /// `--reproduce=FILE` or `--repro` archives the expanded GNU command and files
    /// opened by the linker. Set by the GNU argument parser, which saves
    /// the command line for replay. The archive can include private data.
    pub reproduce: Option<PathBuf>,
    pub(crate) reproduce_args: Option<std::sync::Arc<[Vec<u8>]>>,
    /// GNU `--remap-inputs=FROM=TO`. Exact names take priority over globs.
    pub remap_inputs: Vec<(PathBuf, PathBuf)>,
    /// GNU `--remap-inputs-file` paths, read in order after inline mappings.
    pub remap_inputs_files: Vec<PathBuf>,
    /// GNU `--chroot` prefix for absolute input paths. This is path
    /// substitution only and provides no filesystem isolation.
    pub chroot: Option<PathBuf>,
    pub(crate) input_paths: Option<std::sync::Arc<crate::input::remap::Paths>>,
    /// Hand the output image to this buffer instead of writing the output
    /// file; see [`OutputBuffer`]. `None` by default.
    pub output_buffer: Option<OutputBuffer>,
    /// Stop the link with an error once this token is cancelled; see
    /// [`CancelToken`]. `None` by default.
    pub cancel: Option<CancelToken>,
    /// Receives the link map of `-M` / `--print-map`, and the `--cref`
    /// table when no `-Map` file was named. Also receives `--trace` input
    /// names and `--time-trace=-` JSON. `None` by default, which drops
    /// that text: a library link writes nothing to the process's standard
    /// output. See [`LinkOptions::use_process_defaults`].
    pub map_output: Option<TextOutput>,
    /// Receives one line per pipeline stage with the time it took, the way
    /// `QLD_TIMING` asks the `qld` binary for. `None` by default, which
    /// measures nothing. See [`LinkOptions::use_process_defaults`].
    pub timing: Option<TextOutput>,
    /// Receives what is neither a diagnostic nor a result: the version line
    /// and search directories that `-v` asks of a Mach-O link, and the
    /// messages an LTO plugin's threads still send after the link, when its
    /// [`DiagnosticSink`](crate::DiagnosticSink) is gone. `None` by default,
    /// which drops them. See [`LinkOptions::use_process_defaults`].
    pub notice_output: Option<TextOutput>,
    /// `LD_RUN_PATH`, split into directories: searched for the dependencies
    /// of shared libraries when no `-rpath` was given, as GNU ld does.
    /// Empty by default; a library link reads no environment of its own.
    /// See [`LinkOptions::use_process_defaults`].
    pub env_run_path: Vec<PathBuf>,
    /// `LD_LIBRARY_PATH`, split into directories: searched for the
    /// dependencies of shared libraries, as GNU ld does. Empty by default.
    /// See [`LinkOptions::use_process_defaults`].
    pub env_library_path: Vec<PathBuf>,
    /// Record zero modification times in a Mach-O debug map, for
    /// reproducible output; `ZERO_AR_DATE` in the environment asks ld64,
    /// lld and the `qld` binary for it. Off by default. See
    /// [`LinkOptions::use_process_defaults`].
    pub zero_ar_date: bool,
    /// How the output image is held while it is written. `None`, the
    /// default, leaves the choice to the writer. `--mmap-output-file` and
    /// `--no-mmap-output-file` take precedence over `QLD_OUTPUT_BACKING`.
    /// See [`LinkOptions::use_process_defaults`].
    pub output_backing: Option<OutputBacking>,
}

impl Default for LinkOptions {
    /// Identical to [`LinkOptions::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl LinkOptions {
    pub(crate) fn set_dotsyms(&mut self, enabled: bool) {
        if enabled != self.ppc64_dotsyms {
            self.dot_pattern_changes.push(DotPatternChange {
                versions: self.version_scripts.len(),
                dynamic: self.dynamic_lists.len(),
                exports: self.export_dynamic_symbol_lists.len(),
                symbols: self.export_dynamic_symbols.len(),
                enabled: self.ppc64_dotsyms,
            });
            self.ppc64_dotsyms = enabled;
        }
    }

    pub(crate) fn dotsyms_at(
        &self,
        index: usize,
        count: impl Fn(&DotPatternChange) -> usize,
    ) -> bool {
        let changes = &self.dot_pattern_changes;
        let next = changes.partition_point(|change| count(change) <= index);
        changes.get(next).map_or(self.ppc64_dotsyms, |c| c.enabled)
    }

    /// Creates the options of a link whose command line said nothing: every
    /// field at the default GNU ld uses.
    #[must_use]
    pub fn new() -> Self {
        Self {
            demangle: true,
            relro: true,
            gnu_stack: true,
            copy_relocs: true,
            combine_relocs: true,
            extern_protected_data: true,
            section_header: true,
            relax: true,
            merge_exidx_entries: true,
            opd_optimize: true,
            ppc64_dotsyms: true,
            multi_toc: true,
            be8: false,
            gnu_tls_tag: true,
            gnu2_tls_tag: true,
            relax_gp: false,
            fork: true,
            ..Self::blank()
        }
    }

    /// Every field at its own type's default, which is not the same thing:
    /// the options GNU ld has on by default are off here. Only
    /// [`LinkOptions::new`] uses it, and it is private so that no caller can
    /// build the half-off options a derived `Default` would have given.
    ///
    /// A new field has to be listed here, which is where its default is
    /// decided; add it to `new` above as well when GNU ld has it on.
    fn blank() -> Self {
        Self {
            flavor: Default::default(),
            target: Default::default(),
            endian: Default::default(),
            output: Default::default(),
            output_format: Default::default(),
            kind: Default::default(),
            inputs: Default::default(),
            search_paths: Default::default(),
            nostdlib: Default::default(),
            sysroot: Default::default(),
            default_script: Default::default(),
            entry: Default::default(),
            soname: Default::default(),
            dynamic_linker: Default::default(),
            no_dynamic_linker: Default::default(),
            rpaths: Default::default(),
            rpaths_before_symbols: Vec::new(),
            rpath_links: Default::default(),
            new_dtags: Default::default(),
            undefined: Default::default(),
            undefined_glob: Default::default(),
            require_defined: Default::default(),
            defsym: Default::default(),
            wrap: Default::default(),
            init: Default::default(),
            fini: Default::default(),
            auxiliary: Default::default(),
            audit: Vec::new(),
            depaudit: Vec::new(),
            filter: Default::default(),
            gc_sections: Default::default(),
            print_gc_sections: Default::default(),
            gc_keep_exported: Default::default(),
            why_live: Default::default(),
            icf: Default::default(),
            print_icf_sections: Default::default(),
            keep_unique: Default::default(),
            ignore_data_address_equality: Default::default(),
            ignore_function_address_equality: Default::default(),
            strip: Default::default(),
            discard: Default::default(),
            retain_symbols_file: Default::default(),
            build_id: Default::default(),
            linker_version: None,
            hash_style: Default::default(),
            eh_frame_hdr: Default::default(),
            export_dynamic: Default::default(),
            export_dynamic_symbols: Default::default(),
            export_dynamic_symbol_lists: Default::default(),
            dynamic_lists: Default::default(),
            dynamic_list_data: Default::default(),
            dynamic_list_cpp_new: Default::default(),
            dynamic_list_cpp_typeinfo: Default::default(),
            exclude_libs: Default::default(),
            version_scripts: Default::default(),
            ppc64_dotsyms: Default::default(),
            dot_pattern_changes: Vec::new(),
            version_exports_section: None,
            undefined_version: Default::default(),
            default_symver: Default::default(),
            default_imported_symver: false,
            symbolic: Default::default(),
            no_undefined: Default::default(),
            allow_shlib_undefined: Default::default(),
            unresolved_symbols: Default::default(),
            warn_unresolved_symbols: Default::default(),
            weak_unresolved_symbols: Default::default(),
            ignore_unresolved_symbols: Default::default(),
            allow_multiple_definition: Default::default(),
            disable_multiple_abs_defs: false,
            warn_common: Default::default(),
            warn_search_mismatch: true,
            warn_backrefs: Default::default(),
            warn_backrefs_exclude: Default::default(),
            warn_textrel: Default::default(),
            warn_ifunc_textrel: Default::default(),
            warn_execstack: Default::default(),
            warn_section_align: Default::default(),
            error_execstack: Default::default(),
            warn_rwx_segments: Default::default(),
            error_rwx_segments: Default::default(),
            property_reports: Default::default(),
            isa_level_report: Default::default(),
            error_textrel: Default::default(),
            bind_now: Default::default(),
            read_only_dynamic: false,
            unique_symbol: false,
            common_type: None,
            relro: Default::default(),
            separate_code: Default::default(),
            rosegment: Default::default(),
            execute_only: Default::default(),
            exec_stack: Default::default(),
            gnu_stack: Default::default(),
            wxneeded: false,
            stack_size: Default::default(),
            max_page_size: Default::default(),
            common_page_size: Default::default(),
            copy_relocs: Default::default(),
            combine_relocs: Default::default(),
            pack_relative_relocs: Default::default(),
            report_relative_reloc: Default::default(),
            android_relr_tags: false,
            gnu_tls_tag: Default::default(),
            gnu2_tls_tag: Default::default(),
            apply_dynamic_relocs: Default::default(),
            no_apply_dynamic_relocs: Default::default(),
            dynamic_flags: Default::default(),
            start_stop_gc: Default::default(),
            start_stop_visibility: Default::default(),
            keep_text_section_prefix: Default::default(),
            dynamic_undefined_weak: Default::default(),
            extern_protected_data: Default::default(),
            mark_plt: Default::default(),
            section_header: Default::default(),
            memory_seal: Default::default(),
            dead_reloc_in_nonalloc: Default::default(),
            x86: Default::default(),
            fix_cortex_a53_843419: Default::default(),
            aarch64: Default::default(),
            arm: Default::default(),
            stub_group_size: Default::default(),
            riscv: Default::default(),
            rewrite_endbr: Default::default(),
            spare_dynamic_tags: Default::default(),
            spare_program_headers: 0,
            emit_relocs: Default::default(),
            define_common: Default::default(),
            force_group_allocation: false,
            build_constructors: false,
            no_define_common: Default::default(),
            fortran_common: true,
            unique_orphans: Default::default(),
            unique_sections: Default::default(),
            magic: Default::default(),
            relax: Default::default(),
            merge_exidx_entries: Default::default(),
            opd_optimize: Default::default(),
            non_overlapping_opd: Default::default(),
            multi_toc: Default::default(),
            ppc64_plt: Default::default(),
            no_tls_optimize: Default::default(),
            save_restore_funcs: Default::default(),
            be8: Default::default(),
            got_type: Default::default(),
            hunk_attributes: Default::default(),
            hunk_short_relocs: Default::default(),
            relax_gp: Default::default(),
            image_base: Default::default(),
            section_starts: Default::default(),
            section_order: Default::default(),
            physical_image_base: Default::default(),
            text_segment: Default::default(),
            rodata_segment: Default::default(),
            ldata_segment: Default::default(),
            orphan_handling: Default::default(),
            sort_section: Default::default(),
            shuffle_sections: Vec::new(),
            randomize_section_padding: None,
            compress_debug_sections: Default::default(),
            compress_sections: Default::default(),
            section_ordering_files: Default::default(),
            non_contiguous_regions: Default::default(),
            non_contiguous_regions_warnings: Default::default(),
            package_metadata: Default::default(),
            symbol_ordering_file: Default::default(),
            no_warn_symbol_ordering: Default::default(),
            no_gnu_unique: false,
            call_graph_profile_sort: Default::default(),
            call_graph_ordering_file: Default::default(),
            print_symbol_order: Default::default(),
            gdb_index: Default::default(),
            s390_pgste: Default::default(),
            debug_names: Default::default(),
            separate_debug_file: Default::default(),
            separate_debug_buffer: None,
            dependency_file: Default::default(),
            print_memory_usage: Default::default(),
            no_check_sections: Default::default(),
            discard_sframe: Default::default(),
            dependent_libraries: Default::default(),
            optimize: Default::default(),
            no_merge: Default::default(),
            sort_common: Default::default(),
            stats: Default::default(),
            time_trace: Default::default(),
            print_map_discarded: Default::default(),
            print_map_locals: Default::default(),
            threads: Default::default(),
            map_file: Default::default(),
            print_map: Default::default(),
            cref: Default::default(),
            why_extract: None,
            print_archive_stats: None,
            print_symbol_counts: None,
            print_dependencies: false,
            trace: Default::default(),
            trace_symbols: Default::default(),
            verbose: Default::default(),
            demangle: Default::default(),
            fatal_warnings: Default::default(),
            no_warnings: Default::default(),
            error_limit: Default::default(),
            color: Default::default(),
            noinhibit_exec: Default::default(),
            atomic_output: false,
            pe: Default::default(),
            darwin: Default::default(),
            plugins: Default::default(),
            plugin_save_temps: Default::default(),
            exit_on_plugin_fatal: Default::default(),
            fork: Default::default(),
            on_output_complete: Default::default(),
            report: None,
            input_provider: Default::default(),
            reproduce: Default::default(),
            reproduce_args: Default::default(),
            remap_inputs: Default::default(),
            remap_inputs_files: Default::default(),
            chroot: Default::default(),
            input_paths: Default::default(),
            output_buffer: Default::default(),
            cancel: Default::default(),
            map_output: Default::default(),
            notice_output: Default::default(),
            timing: Default::default(),
            env_run_path: Default::default(),
            env_library_path: Default::default(),
            zero_ar_date: Default::default(),
            output_backing: Default::default(),
        }
    }

    /// Makes these options describe a link run the way the `qld` binary
    /// runs one, by taking from the process what a library link must be
    /// told explicitly.
    ///
    /// Nothing else in qld reads the environment or writes to standard
    /// output or standard error, so a `LinkOptions` that never went through
    /// this method describes a hermetic, silent link. [`parse_gnu`] and
    /// [`parse_darwin`] call it, because they parse a command line the way
    /// the binary does; [`parse_gnu_with`], [`parse_darwin_with`] and
    /// [`LinkOptions::new`] do not.
    ///
    /// It sets:
    ///
    /// - [`map_output`](Self::map_output) to standard output, where GNU ld
    ///   writes the map of `-M` and a `--cref` table with no `-Map` file;
    /// - [`timing`](Self::timing) to standard error with `--stats` or when `QLD_TIMING` is
    ///   set in the environment;
    /// - [`notice_output`](Self::notice_output) to standard error, where
    ///   ld64 prints what `-v` asks for;
    /// - [`env_run_path`](Self::env_run_path) from `LD_RUN_PATH` and
    ///   [`env_library_path`](Self::env_library_path) from
    ///   `LD_LIBRARY_PATH`, which GNU ld also searches;
    /// - [`zero_ar_date`](Self::zero_ar_date) from `ZERO_AR_DATE`, which
    ///   ld64 and lld also read;
    /// - [`output_backing`](Self::output_backing) from
    ///   `QLD_OUTPUT_BACKING` if no backing was selected.
    ///
    /// [`parse_gnu`]: crate::args::parse_gnu
    /// [`parse_darwin`]: crate::args::parse_darwin
    /// [`parse_gnu_with`]: crate::args::parse_gnu_with
    /// [`parse_darwin_with`]: crate::args::parse_darwin_with
    pub fn use_process_defaults(&mut self) {
        self.map_output = Some(TextOutput::stdout());
        self.notice_output = Some(TextOutput::stderr());
        if self.stats || std::env::var_os("QLD_TIMING").is_some() {
            self.timing = Some(TextOutput::stderr());
        }
        if let Some(run_path) = std::env::var_os("LD_RUN_PATH") {
            self.env_run_path = std::env::split_paths(&run_path).collect();
        }
        if let Some(library_path) = std::env::var_os("LD_LIBRARY_PATH") {
            self.env_library_path = std::env::split_paths(&library_path).collect();
        }
        self.zero_ar_date =
            std::env::var_os("ZERO_AR_DATE").is_some_and(|v| !v.is_empty() && v != "0");
        if self.output_backing.is_none() {
            self.output_backing = std::env::var("QLD_OUTPUT_BACKING")
                .ok()
                .and_then(|value| OutputBacking::from_name(value.trim()));
        }
    }

    /// Read a small auxiliary input through the same overlay as objects.
    pub(crate) fn read_input(&self, path: &Path) -> crate::Result<Vec<u8>> {
        self.check_cancelled()?;
        let physical = self.input_path(path);
        let data = match self.input_provider.as_ref().and_then(|p| p.read(&physical)) {
            Some(bytes) => bytes.to_vec(),
            None => std::fs::read(&physical).map_err(|e| crate::Error::io(physical.as_ref(), e))?,
        };
        if let Some(paths) = &self.input_paths {
            paths.record(path, &data);
        }
        Ok(data)
    }

    /// Writes `text` to [`map_output`](Self::map_output), if there is one.
    pub(crate) fn print_text(&self, text: &str) {
        if let Some(output) = &self.map_output {
            output.write(text);
        }
    }

    /// Runs the [`on_output_complete`](Self::on_output_complete) hook, if
    /// there is one and it has not run yet.
    ///
    /// Link drivers call this once the output of a successful link is
    /// complete, and [`crate::link`] calls it before returning `Ok` for
    /// drivers that did not.
    #[doc(hidden)]
    pub fn output_complete(&self) {
        if let Some(hook) = &self.on_output_complete {
            hook.call();
        }
    }

    /// Returns an error if the link was cancelled through
    /// [`LinkOptions::cancel`]. Link drivers call this between stages.
    ///
    /// # Errors
    ///
    /// [`CancelToken::error`] once the token is cancelled.
    #[inline]
    pub fn check_cancelled(&self) -> crate::Result<()> {
        match &self.cancel {
            Some(token) => token.check(),
            None => Ok(()),
        }
    }

    /// Returns the output path, or the flavor's default.
    #[must_use]
    pub fn output_path(&self) -> PathBuf {
        self.output
            .clone()
            .unwrap_or_else(|| PathBuf::from("a.out"))
    }

    /// Whether the output is position-independent.
    #[must_use]
    pub fn is_pic(&self) -> bool {
        matches!(
            self.kind,
            OutputKind::Pie | OutputKind::Shared | OutputKind::StaticPie
        )
    }

    /// Whether the output links against shared libraries at run time.
    #[must_use]
    pub fn is_dynamic(&self) -> bool {
        matches!(
            self.kind,
            OutputKind::Executable | OutputKind::Pie | OutputKind::Shared
        )
    }

    /// Appends an input with the given attributes.
    pub fn push_input(&mut self, kind: InputKind, attrs: InputAttrs) {
        let position = self.inputs.len();
        if matches!(kind, InputKind::JustSymbols(_)) {
            self.rpaths_before_symbols.push(self.rpaths.len());
        }
        self.inputs.push(InputSpec {
            kind,
            attrs,
            position,
        });
    }

    /// Resolves a path that may start with `=` or `$SYSROOT` against
    /// [`LinkOptions::sysroot`], as GNU ld does for `-L`, `-T`, `-rpath-link`
    /// and script `INPUT`s.
    ///
    /// Paths without the prefix are returned unchanged. When there is no
    /// sysroot the prefix is simply removed. This is a pure string operation;
    /// it does not touch the file system.
    #[must_use]
    pub fn resolve_sysroot(&self, path: &Path) -> PathBuf {
        match sysroot_relative(path) {
            Some(rest) => match &self.sysroot {
                Some(root) => {
                    let mut joined = root.clone().into_os_string();
                    joined.push(rest);
                    PathBuf::from(joined)
                }
                None => PathBuf::from(rest),
            },
            None => path.to_path_buf(),
        }
    }
}

/// If `path` starts with `=` or `$SYSROOT`, returns the rest of it (which
/// normally starts with a separator).
#[must_use]
pub(crate) fn sysroot_relative(path: &Path) -> Option<&std::ffi::OsStr> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let prefix_len = if bytes.starts_with(b"=") {
        1
    } else if bytes.starts_with(b"$SYSROOT") {
        8
    } else {
        return None;
    };
    // The prefix is ASCII, so splitting right after it is on a valid
    // boundary. Go through `to_str` (and a lossless fallback on Unix) so no
    // unsafe conversion is needed.
    split_after_ascii_prefix(path.as_os_str(), prefix_len)
}

#[cfg(any(unix, target_os = "fullrust"))]
fn split_after_ascii_prefix(s: &std::ffi::OsStr, len: usize) -> Option<&std::ffi::OsStr> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().get(len..).map(std::ffi::OsStr::from_bytes)
}

#[cfg(not(any(unix, target_os = "fullrust")))]
fn split_after_ascii_prefix(s: &std::ffi::OsStr, len: usize) -> Option<&std::ffi::OsStr> {
    s.to_str()
        .and_then(|s| s.get(len..))
        .map(std::ffi::OsStr::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_gnu_ld() {
        let options = LinkOptions::new();
        assert_eq!(options.output_path(), PathBuf::from("a.out"));
        assert_eq!(options.kind, OutputKind::Executable);
        assert!(!options.gc_sections);
        assert!(options.demangle);
        assert!(options.relro);
        assert!(options.relax);
        assert!(options.is_dynamic());
        assert!(!options.is_pic());
    }

    /// `Default` must not be a second, half-configured constructor: a
    /// caller who writes `LinkOptions::default()` gets the same link as one
    /// who writes `LinkOptions::new()`.
    #[test]
    fn default_is_new() {
        assert_eq!(
            format!("{:?}", LinkOptions::default()),
            format!("{:?}", LinkOptions::new())
        );
        let options = LinkOptions::default();
        assert!(options.relro);
        assert!(options.demangle);
        assert!(options.relax);
        assert!(options.gnu_stack);
        assert!(options.copy_relocs);
        assert!(options.combine_relocs);
        assert!(options.extern_protected_data);
        assert!(options.section_header);
        assert!(!options.dependent_libraries);
        assert!(options.fork);
    }

    #[test]
    fn inputs_keep_command_line_positions() {
        let mut options = LinkOptions::new();
        options.push_input(InputKind::File("a.o".into()), InputAttrs::default());
        options.push_input(InputKind::Library("c".into()), InputAttrs::default());
        assert_eq!(options.inputs[1].position, 1);
    }

    #[test]
    fn sysroot_prefixes_resolve_without_io() {
        let mut options = LinkOptions::new();
        assert_eq!(
            options.resolve_sysroot(Path::new("=/usr/lib")),
            PathBuf::from("/usr/lib")
        );
        options.sysroot = Some("/sys".into());
        assert_eq!(
            options.resolve_sysroot(Path::new("=/usr/lib")),
            PathBuf::from("/sys/usr/lib")
        );
        assert_eq!(
            options.resolve_sysroot(Path::new("$SYSROOT/lib")),
            PathBuf::from("/sys/lib")
        );
        assert_eq!(
            options.resolve_sysroot(Path::new("/lib")),
            PathBuf::from("/lib")
        );
    }
}
