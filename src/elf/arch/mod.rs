//! Per-architecture relocation handling.
//!
//! Each architecture module classifies relocation types, rewrites relaxable
//! instruction sequences and writes linker-generated stubs. The rest of the
//! ELF backend never names a relocation constant: it asks [`Arch`], which is
//! chosen once per link ([`Arch::of`]) and dispatches to the module for
//! x86-64 (and x32), AArch64, RISC-V (RV64 and RV32), LoongArch64,
//! PowerPC64, i386 or s390x.
//!
//! The vocabulary is shared, so the relocation scan and the writer run one
//! loop for every architecture:
//!
//! - [`Kind`] says what a relocation computes (`S + A`, `Page(S + A) -
//!   Page(P)`, a GOT slot's address, a thread pointer offset, …) and
//!   [`GotKind`] which GOT entry it goes through;
//! - [`Width`] says how the result is stored: a data field (in the
//!   output's byte order, [`write_value_as`]), or an AArch64, RISC-V,
//!   LoongArch, PowerPC64 or s390x instruction field
//!   (`crate::arch::aarch64::Field`, `crate::arch::riscv::Field`,
//!   `crate::arch::loongarch::Field`, `crate::arch::ppc64::Field`,
//!   `crate::arch::s390x::Field`);
//! - [`DynKind`] names the dynamic relocation a GOT slot, a PLT slot or a
//!   copy needs, without naming its number.

pub mod aarch64;
pub(crate) mod aarch64_attributes;
pub mod aarch64_errata;
pub mod aarch64_mapping;
pub mod arm;
pub mod i386;
pub mod loongarch;
pub mod m68k;
pub mod m68k_got;
pub mod overflow;
pub mod ppc64;
pub mod ppc64_attributes;
pub mod ppc64_dot;
pub mod ppc64_elfv1;
pub mod ppc64_toc;
pub mod riscv;
pub mod s390x;
pub mod shrink;
pub mod thunk;
pub mod x86_64;

use crate::args::{FeatureMark, LandingPads, LinkOptions};
use crate::elf::read::consts::{
    EM_AARCH64, EM_LOONGARCH, EM_PPC64, EM_RISCV, EM_X86_64, SHF_EXECINSTR, reloc_name,
};
use crate::elf::read::{Big, Little, Relocation};
use crate::target::{Architecture, Target};

/// The architecture an ELF link targets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Arch {
    /// x86-64.
    #[default]
    X86_64,
    /// AArch64 (LP64, little-endian).
    AArch64,
    /// RISC-V 64 (LP64, little-endian).
    RiscV64,
    /// LoongArch64 (LP64D, little-endian).
    LoongArch64,
    /// PowerPC64, little-endian, ELFv2 ABI.
    Ppc64,
    /// PowerPC64, big-endian, ELFv1 ABI (`elf64ppc`): the same relocations
    /// and instruction encodings, in big-endian words, with function
    /// descriptors in `.opd` ([`ppc64_elfv1`]).
    Ppc64Be,
    /// s390x (z/Architecture, 64-bit, big-endian).
    S390x,
    /// i386 (32-bit x86).
    ///
    /// The ELF32 architectures are last, so that the checks for them are
    /// one comparison ([`Arch::is_word`], [`Arch::kind`]).
    I386,
    /// x32: x86-64 with 32-bit pointers (ILP32), in ELF32 objects.
    X32,
    /// RISC-V 32 (ILP32, little-endian): the RV64 code with 4-byte words.
    RiscV32,
    /// 32-bit Arm (ARMv7-A, little-endian, EABI).
    Arm,
    /// 32-bit Arm, big-endian (`armelfb_linux_eabi`): the same backend
    /// ([`arm`]) with instructions and data read and written most
    /// significant byte first; `--be8` turns the code little-endian at the
    /// end ([`arm::be8`]).
    ArmBe,
    /// Motorola 68000 (ELF32 big-endian), for AmigaOS Hunk output
    /// ([`crate::hunk`]).
    M68k,
}

/// What a relocation computes.
///
/// `S` is the symbol's address, `A` the addend, `P` the place being
/// relocated, `G` the address of the symbol's GOT entry (of the
/// relocation's [`GotKind`]), `GOT` the GOT base, `TP` the thread pointer
/// and `Page(x)` the address with its low 12 bits cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Nothing to do.
    None,
    /// `S + A`.
    Abs,
    /// `S + A - P`.
    Pc,
    /// `Page(S + A) - Page(P)`.
    Page,
    /// `G + A - P`.
    Got,
    /// `Page(G + A) - Page(P)`.
    GotPage,
    /// `G + A`.
    GotAbs,
    /// `G + A - Page(GOT)`.
    GotPageOff,
    /// `G + A - GOT`.
    GotSlotRel,
    /// A load through a GOT entry that is kept, which the architecture
    /// turns into a direct address computation once it knows the symbol's
    /// address ([`Arch::relax_got_load`]; s390x: `lgrl` and `lg` through
    /// `%r12` become `larl`). Otherwise `G + A - P` or `G + A - GOT`.
    GotRelax,
    /// `S + A - GOT`.
    GotRel,
    /// `GOT + A - P`.
    GotBasePc,
    /// `GOT + A`: the GOT base itself (PowerPC64 ELFv1 `R_PPC64_TOC`,
    /// which fills the TOC word of a function descriptor).
    GotBase,
    /// `Z + A`, the symbol's size.
    Size,
    /// `S + A - TP`.
    TpOff,
    /// `S + A - TLS block start` in non-allocated sections, `S + A - TP` in
    /// allocated ones (local-dynamic code relaxed to local-exec).
    DtpOff,
    /// x86-64: a relaxed `GOTPCRELX`, `S + A - P` with the instruction
    /// rewritten.
    RelaxGotPc,
    /// x86-64: a relaxed `REX_GOTPCRELX` to an immediate operand, `S`; i386:
    /// a relaxed `GOT32X` load without a base register, `S + A`.
    RelaxGotPcNoPic,
    /// i386: a relaxed `GOT32X` load through a base register, turned into
    /// a `lea` of `S + A - GOT`.
    RelaxGotOff,
    /// General-dynamic → local-exec.
    GdToLe,
    /// Local-dynamic → local-exec.
    LdToLe,
    /// Initial-exec → local-exec.
    IeToLe,
    /// TLS descriptor → local-exec.
    DescToLe,
    /// A TLS descriptor call that becomes a no-op.
    DescCallToLe,
    /// General-dynamic → initial-exec.
    GdToIe,
    /// TLS descriptor → initial-exec.
    DescToIe,
    /// `S + A` added to the field's current contents (a label difference
    /// assembled as a pair of relocations: LoongArch `ADD*`).
    Add,
    /// `S + A` subtracted from the field's current contents (the other half
    /// of the pair: LoongArch `SUB*`).
    Sub,
    /// The low bits of `S + A` that complete a page-relative pair
    /// (LoongArch `pcalau12i` + `addi.d`): the same wherever the output is
    /// loaded, so it needs no dynamic relocation even in a PIE.
    PageOff,
    /// An instruction pair the architecture rewrites once it knows both
    /// `S + A` and the place ([`Arch::relax`]; LoongArch: a GOT load turned
    /// into an address computation, or linker relaxation to `pcaddi`).
    Relax,
    /// `L - .plt`: the offset of the symbol's PLT entry in `.plt` (m68k
    /// `R_68K_PLT*O`). GNU ld ignores the addend.
    PltOff,
    /// `S + A - B`, `B` being the base pointer of AmigaOS small data
    /// ([`crate::hunk::small_data`]).
    SmallData,
    /// `A` alone: a hint whose addend locates a related instruction
    /// (PowerPC64 `R_PPC64_PCREL_OPT`).
    Addend,
    /// `L + A - GOT`, `L` being the address of the word the symbol's PLT
    /// entry jumps through (PowerPC64 inline PLT calls, `R_PPC64_PLT16_*`).
    PltSlotRel,
    /// `L + A - P` for that word (PowerPC64 `R_PPC64_PLT_PCREL34`).
    PltSlot,
    /// An instruction of an inline PLT call that became a direct one: it
    /// becomes a no-op ([`Arch::nop_inline_plt`]).
    PltNop,
}

/// What a GOT entry holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum GotKind {
    /// The symbol's address (one word).
    #[default]
    Address,
    /// TLS module ID and offset (two words).
    TlsGd,
    /// The thread pointer offset (one word).
    TpOff,
    /// A TLS descriptor (two words).
    TlsDesc,
    /// The module-local TLS module ID and a zero offset (two words).
    TlsLd,
    /// The variable's offset in its module's TLS block, as the second word
    /// of a [`GotKind::TlsGd`] pair holds it (one word; PowerPC64
    /// `R_PPC64_GOT_DTPREL16_*`).
    DtpOff,
}

/// How the computed value is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    /// Nothing is written.
    None,
    /// 8 bytes.
    W64,
    /// 4 bytes, zero-extended by the processor.
    U32,
    /// 4 bytes, sign-extended.
    I32,
    /// 4 bytes, signed or unsigned.
    Any32,
    /// 2 bytes, signed or unsigned.
    Any16,
    /// 2 bytes, signed.
    I16,
    /// 1 byte, signed or unsigned.
    Any8,
    /// 1 byte, signed.
    I8,
    /// An AArch64 instruction (or data) field.
    Field(crate::arch::aarch64::Field),
    /// A RISC-V instruction or data field, including the label arithmetic
    /// fields that combine with their contents.
    RiscV(crate::arch::riscv::Field),
    /// A LoongArch instruction (or data) field.
    LoongArch(crate::arch::loongarch::Field),
    /// A PowerPC64 instruction (or data) field.
    Ppc(crate::arch::ppc64::Field),
    /// An s390x instruction field.
    S390(crate::arch::s390x::Field),
    /// A 32-bit Arm or Thumb instruction field.
    Arm(crate::arch::arm::Field),
}

/// A classified relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Class {
    /// What to compute.
    pub kind: Kind,
    /// How to store it.
    pub width: Width,
    /// Which GOT entry the `Got*` kinds use.
    pub slot: GotKind,
    /// The relocation that follows is part of this one's sequence and must
    /// not be processed again (the call a TLS relaxation removes).
    pub skip_next: bool,
}

impl Class {
    /// A classification with no GOT entry and no skipped successor.
    #[must_use]
    pub const fn new(kind: Kind, width: Width) -> Self {
        Self {
            kind,
            width,
            slot: GotKind::Address,
            skip_next: false,
        }
    }

    /// The same classification through GOT entry `slot`.
    #[must_use]
    pub const fn through(mut self, slot: GotKind) -> Self {
        self.slot = slot;
        self
    }

    /// The same classification, consuming the relocation that follows.
    #[must_use]
    pub const fn skipping(mut self) -> Self {
        self.skip_next = true;
        self
    }

    /// Whether the relocation reads a GOT entry, and so needs one.
    #[must_use]
    pub fn needs_got(self) -> bool {
        matches!(
            self.kind,
            Kind::Got
                | Kind::GotPage
                | Kind::GotAbs
                | Kind::GotPageOff
                | Kind::GotSlotRel
                | Kind::GotRelax
        )
    }

    /// Whether the relocation uses the GOT base, so `_GLOBAL_OFFSET_TABLE_`
    /// must exist.
    #[must_use]
    pub fn uses_got_base(self) -> bool {
        matches!(
            self.kind,
            Kind::GotSlotRel
                | Kind::GotRel
                | Kind::GotBasePc
                | Kind::GotBase
                | Kind::GotPageOff
                | Kind::GotRelax
                | Kind::PltSlotRel
        )
    }

    /// Whether the relocation is an initial-exec access through a GOT entry
    /// holding the thread pointer offset.
    #[must_use]
    pub fn needs_gottpoff(self) -> bool {
        matches!(self.kind, Kind::GdToIe | Kind::DescToIe)
            || (self.needs_got() && self.slot == GotKind::TpOff)
    }

    /// Whether the relocation is a TLS access.
    #[must_use]
    pub fn is_tls(self) -> bool {
        matches!(
            self.kind,
            Kind::TpOff
                | Kind::DtpOff
                | Kind::GdToLe
                | Kind::LdToLe
                | Kind::IeToLe
                | Kind::DescToLe
                | Kind::DescCallToLe
                | Kind::GdToIe
                | Kind::DescToIe
        ) || (self.needs_got() && self.slot != GotKind::Address)
    }
}

/// How TLS accesses to one variable are linked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    /// The variable is in the executable being linked: relax to local-exec.
    LocalExec,
    /// An executable accessing a shared library's variable: relax
    /// general-dynamic and descriptors to initial-exec.
    InitialExec,
    /// A shared object: keep the dynamic models.
    Dynamic,
}

/// What [`Arch::classify`] needs to know besides the relocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassifyContext {
    /// GOT-indirect accesses may be rewritten into direct ones.
    pub relax_got: bool,
    /// The output is position-independent, so an address cannot become an
    /// immediate operand.
    pub pic: bool,
    /// How TLS accesses to the relocation's symbol are linked.
    pub tls: TlsMode,
    /// How local-dynamic accesses are linked: by the kind of output, not
    /// the variable.
    pub tls_ld: TlsMode,
    /// The relocated section holds code (`SHF_EXECINSTR`).
    pub code: bool,
    /// The relocation's symbol is a thread-local variable (`STT_TLS`).
    /// LoongArch's extreme code model reuses the GOT relocations of an
    /// ordinary address for a general-dynamic access, and only the symbol
    /// tells the two apart.
    pub tls_symbol: bool,
    /// Calls to the symbol go through a PLT entry: it is preemptible, or
    /// an IFUNC. PowerPC64's inline PLT calls become direct ones otherwise.
    pub through_plt: bool,
}

impl ClassifyContext {
    /// The context of a static executable: everything relaxes.
    #[must_use]
    pub const fn static_exec(relax_got: bool) -> Self {
        Self {
            relax_got,
            pic: false,
            tls: TlsMode::LocalExec,
            tls_ld: TlsMode::LocalExec,
            code: false,
            tls_symbol: false,
            through_plt: false,
        }
    }
}

/// Why a relocation cannot be handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassifyError {
    /// The type is unknown or not valid in a relocatable object.
    Unsupported,
    /// A TLS relaxation found an instruction it cannot rewrite.
    BadTlsInstruction,
}

/// Why a relocation could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyError {
    /// The value does not fit the field.
    Overflow,
    /// The field lies outside the section.
    OutOfBounds,
    /// A relaxation found an instruction it cannot rewrite.
    BadInstruction,
}

/// The role of a dynamic relocation, without naming its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynKind {
    /// The load base is added to the addend.
    Relative,
    /// The load base is added and the result called to get the value.
    Irelative,
    /// A lazily bound PLT slot.
    JumpSlot,
    /// A GOT slot holding a symbol's address.
    GlobDat,
    /// A copy of a shared library's data.
    Copy,
    /// A 64-bit absolute address of a symbol.
    Abs64,
    /// The TLS module ID of a symbol's module.
    DtpMod,
    /// A symbol's offset in its module's TLS block.
    DtpOff,
    /// A symbol's offset from the thread pointer.
    TpOff,
    /// A TLS descriptor.
    TlsDesc,
}

/// The values a relaxation may need, all computed by the writer.
#[derive(Clone, Copy, Debug, Default)]
pub struct RelaxValues {
    /// `S + A - TP`, the thread pointer offset of the target.
    pub tpoff: i64,
    /// The address of the GOT entry the relaxed sequence reads, if it keeps
    /// one (initial-exec).
    pub got: u64,
    /// `G + A - P` for that entry.
    pub got_pc: i64,
    /// The place being relocated.
    pub place: u64,
    /// The GOT base, which i386 initial-exec code addresses the entry from.
    pub got_base: u64,
}

/// A direct branch, as range-extension thunk planning and the writer both
/// see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Branch {
    /// The relocation type.
    pub r_type: u32,
    /// The address of the branch instruction.
    pub place: u64,
    /// The symbol's address plus addend, or the stub's when the branch
    /// goes through one.
    pub target: u64,
    /// The callee's `st_other` (0 when unknown).
    pub st_other: u8,
    /// The branch goes to a PLT or IFUNC stub.
    pub via_stub: bool,
    /// The GOT word that stub jumps through, for calls that need a stub of
    /// their own (PowerPC64 code without a TOC pointer). In the PowerPC64
    /// ELFv1 ABI, when `toc_switch`, the callee's function descriptor.
    pub slot: Option<u64>,
    /// The callee is in another TOC group than the caller, so it needs its
    /// own `r2` ([`ppc64_toc`]).
    pub toc_switch: bool,
    /// The callee is reached through a stub that does not save `r2`, as it
    /// keeps it ([`ppc64::keeps_toc`]).
    pub keeps_toc: bool,
}

/// Options that change the shape of PLT entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PltFlags {
    /// The PLT header starts with a landing pad: x86-64 `endbr64`, or
    /// AArch64 `bti c` because PLT entries reach the header through
    /// `br x17`. On RISC-V, the entries have one (`lpad 0`), which changes
    /// the registers they and the header use.
    pub landing_pad: bool,
    /// PLT entries start with one too. On x86-64 that is IBT (and the
    /// jumps move to `.plt.sec`); on AArch64 it is an executable's BTI PLT,
    /// whose entries may be a function's canonical address and so the
    /// target of an indirect call (GNU ld gives a shared object's entries
    /// none).
    pub entry_landing_pad: bool,
    /// AArch64 `-z pac-plt`: entries authenticate the address they loaded
    /// (`autia1716`) before branching to it.
    pub authenticate: bool,
    /// The output is position-independent: i386 PLT entries address the
    /// GOT through `%ebx` rather than absolutely.
    pub pic: bool,
    /// PowerPC64 with several TOC groups ([`ppc64_toc`]): call stubs
    /// address their slot PC-relatively, not from the caller's `r2`.
    pub pc_relative: bool,
    /// PowerPC64: what the command line says about call stubs.
    pub ppc64: crate::args::Ppc64PltOptions,
    /// PowerPC64 ELFv2 `--plt-localentry`: this call stub is for a function
    /// that keeps `r2` ([`ppc64::keeps_toc`]).
    pub keeps_toc: bool,
    /// m68k: the form the output's processor executes.
    pub m68k: m68k::PltForm,
    /// Arm `--long-plt`: four-instruction entries.
    pub long: bool,
}

/// The m68k objects of `files`, with their `e_flags`.
fn m68k_flags<'f, 'd, F: crate::elf::read::ElfFormat>(
    files: &'f [super::inputs::ElfInput<'d, F>],
) -> impl Iterator<Item = (&'f super::inputs::ElfInput<'d, F>, u32)> {
    files.iter().filter_map(|file| {
        let header = file.object.as_ref()?.elf.elf().header();
        (header.e_machine == crate::elf::read::consts::EM_68K).then_some((file, header.e_flags))
    })
}

impl Arch {
    /// The architecture of ELF machine `e_machine`, if qld links it.
    #[must_use]
    pub fn from_machine(e_machine: u16) -> Option<Self> {
        match e_machine {
            EM_X86_64 => Some(Self::X86_64),
            EM_AARCH64 => Some(Self::AArch64),
            EM_RISCV => Some(Self::RiscV64),
            EM_LOONGARCH => Some(Self::LoongArch64),
            EM_PPC64 => Some(Self::Ppc64),
            crate::elf::read::consts::EM_386 | crate::elf::read::consts::EM_IAMCU => {
                Some(Self::I386)
            }
            crate::elf::read::consts::EM_S390 => Some(Self::S390x),
            crate::elf::read::consts::EM_ARM => Some(Self::Arm),
            crate::elf::read::consts::EM_68K => Some(Self::M68k),
            _ => None,
        }
    }

    /// The architecture of `target`, if qld links it.
    #[must_use]
    pub fn from_target(target: Target) -> Option<Self> {
        match target.arch {
            Architecture::X86_64 => Some(Self::X86_64),
            Architecture::Aarch64 => Some(Self::AArch64),
            // Only little-endian RISC-V: `elf64briscv` needs big-endian ELF.
            Architecture::Riscv64 if target.endian == crate::target::Endianness::Little => {
                Some(Self::RiscV64)
            }
            Architecture::Riscv32 if target.endian == crate::target::Endianness::Little => {
                Some(Self::RiscV32)
            }
            Architecture::LoongArch64 => Some(Self::LoongArch64),
            Architecture::X86 => Some(Self::I386),
            Architecture::X86_64X32 => Some(Self::X32),
            Architecture::Arm => Some(match target.endian {
                crate::target::Endianness::Little => Self::Arm,
                crate::target::Endianness::Big => Self::ArmBe,
            }),
            Architecture::PowerPc64 => Some(match target.endian {
                crate::target::Endianness::Little => Self::Ppc64,
                crate::target::Endianness::Big => Self::Ppc64Be,
            }),
            Architecture::S390x => Some(Self::S390x),
            // Only big-endian m68k: there is no little-endian 68000.
            Architecture::M68k if target.endian == crate::target::Endianness::Big => {
                Some(Self::M68k)
            }
            _ => None,
        }
    }

    /// Apply the byte order selected by `-EB` or `-EL` consistently
    /// with `--print-output-format` on bi-endian architectures.
    pub fn apply_byte_order(options: &mut LinkOptions) {
        if let (Some(target), Some(endian)) = (options.target.as_mut(), options.endian)
            && crate::args::print::bi_endian(target.arch)
        {
            target.endian = endian;
        }
    }

    /// The architecture of a link: the emulation (`-m`) when one was given,
    /// otherwise the first relocatable object's machine, otherwise the
    /// default target's ([`crate::elf::target::default_target`]).
    #[must_use]
    pub fn of<F: crate::elf::read::ElfFormat>(
        options: &LinkOptions,
        files: &[super::inputs::ElfInput<'_, F>],
    ) -> Self {
        options
            .target
            .and_then(Self::from_target)
            .or_else(|| Self::of_files(files))
            .or_else(|| Self::from_target(crate::elf::target::default_target()))
            .unwrap_or_default()
    }

    /// The architecture of the first relocatable object among `files`.
    #[must_use]
    pub fn of_files<F: crate::elf::read::ElfFormat>(
        files: &[super::inputs::ElfInput<'_, F>],
    ) -> Option<Self> {
        files.iter().find_map(|file| {
            let object = file.object.as_ref()?;
            Self::from_machine(object.elf.elf().header().e_machine)
                .map(|arch| arch.for_kind(F::KIND))
        })
    }

    /// The variant of `self` for ELF class and byte order `kind`: RISC-V is
    /// one machine in both classes, and so are x86-64 and x32, while
    /// PowerPC64's byte order also picks its ABI (`EM_PPC64` is ELFv2
    /// little-endian or ELFv1 big-endian).
    #[must_use]
    pub fn for_kind(self, kind: crate::elf::read::ElfKind) -> Self {
        let word_size = kind.word_size();
        match self {
            Self::RiscV64 if word_size == 4 => Self::RiscV32,
            // An ELF32 x86-64 object is x32.
            Self::X86_64 if word_size == 4 => Self::X32,
            Self::Ppc64 if kind.endianness() == crate::target::Endianness::Big => Self::Ppc64Be,
            Self::Arm if kind.endianness() == crate::target::Endianness::Big => Self::ArmBe,
            _ => self,
        }
    }

    /// Whether this is RISC-V, of either width: both share one backend
    /// ([`riscv`]), relaxation and `.riscv.attributes` included.
    #[must_use]
    #[inline]
    pub fn is_riscv(self) -> bool {
        matches!(self, Self::RiscV64 | Self::RiscV32)
    }

    /// Whether this is 32-bit Arm, of either byte order: both share one
    /// backend ([`arm`]).
    #[must_use]
    #[inline]
    pub fn is_arm(self) -> bool {
        matches!(self, Self::Arm | Self::ArmBe)
    }

    /// Why object `file` cannot be linked with the others, if it cannot
    /// (RISC-V: a floating-point ABI other than the first object's; m68k:
    /// an IFUNC symbol, which that ABI has no relocation for).
    #[must_use]
    pub fn incompatible<F: crate::elf::read::ElfFormat>(
        self,
        files: &[super::inputs::ElfInput<'_, F>],
        file: usize,
    ) -> Option<String> {
        if self == Self::M68k {
            let this = files.get(file)?;
            let symbols = this.object.as_ref()?.elf.symbols();
            let (index, raw) = symbols
                .iter_raw()
                .enumerate()
                .find(|(_, raw)| raw.kind() == crate::elf::read::consts::STT_GNU_IFUNC)?;
            let name = symbols.name(index, &raw).unwrap_or_default();
            return Some(format!(
                "{}: STT_GNU_IFUNC symbol '{}': m68k has no IFUNC (the ABI defines no \
                 R_68K_IRELATIVE and glibc's m68k port does not resolve one)",
                this.display(),
                String::from_utf8_lossy(name)
            ));
        }
        if !self.is_riscv() {
            return None;
        }
        // RISC-V objects only: not `-b binary` inputs, which are `EM_NONE`.
        let flags = |f: &super::inputs::ElfInput<'_, F>| {
            let header = f.object.as_ref()?.elf.elf().header();
            (header.e_machine == crate::elf::read::consts::EM_RISCV).then_some(header.e_flags)
        };
        let (first_index, first) = files
            .iter()
            .enumerate()
            .find_map(|(i, f)| Some((i, flags(f)?)))?;
        let this = files.get(file)?;
        let what = riscv::incompatible_flags(first, flags(this)?)?;
        let first_name = files
            .get(first_index)
            .map(|f| f.display())
            .unwrap_or_default();
        Some(format!(
            "{}: cannot link object files with different {what} from {first_name}",
            this.display()
        ))
    }

    /// Whether the output keeps one `.gnu.attributes` section rather than
    /// every input's: the section is a single vendor section, not a list of
    /// them, so concatenating them leaves something no reader can parse.
    /// PowerPC64 is the architecture whose compilers always emit one
    /// (`Tag_GNU_Power_ABI_FP`); the inputs' are merged
    /// ([`ppc64_attributes`]).
    #[must_use]
    pub fn one_gnu_attributes(self) -> bool {
        matches!(self, Self::Ppc64 | Self::Ppc64Be)
    }

    /// Problems with the processors the link's objects are for, judged for
    /// all of them at once (m68k: `e_flags` that no processor covers, and a
    /// PLT that the output's processor cannot execute).
    #[must_use]
    pub fn check_flags<F: crate::elf::read::ElfFormat>(
        self,
        dynamic: bool,
        files: &[super::inputs::ElfInput<'_, F>],
    ) -> Vec<crate::diag::Diagnostic> {
        use crate::diag::Diagnostic;
        if self != Self::M68k {
            return Vec::new();
        }
        let objects: Vec<_> = m68k_flags(files).collect();
        let (merged, conflicts) = m68k::merge_all(objects.iter().map(|&(_, flags)| flags));
        let mut problems: Vec<Diagnostic> = conflicts
            .into_iter()
            .filter_map(|(index, before)| {
                let &(file, flags) = objects.get(index)?;
                Some(
                    Diagnostic::error(format!(
                        "{}: {} code cannot be linked with the {} code of the inputs before it",
                        file.display(),
                        m68k::cpu_name(flags),
                        m68k::cpu_name(before),
                    ))
                    .order(file.position.raw()),
                )
            })
            .collect();
        if problems.is_empty() && dynamic && m68k::has_no_plt_form(merged) {
            problems.push(Diagnostic::warning(format!(
                "{} processors cannot execute the PLT of a dynamic output, which is the 68020 \
                 form, as in GNU ld",
                m68k::cpu_name(merged)
            )));
        }
        problems
    }

    /// The PLT form of an output with `files`
    /// ([`PltFlags::m68k`]; other architectures have no such choice).
    #[must_use]
    pub fn plt_form<F: crate::elf::read::ElfFormat>(
        self,
        files: &[super::inputs::ElfInput<'_, F>],
    ) -> m68k::PltForm {
        if self == Self::M68k {
            m68k::plt_form(self.output_flags(files))
        } else {
            m68k::PltForm::default()
        }
    }

    /// The symbol whose GOT relocations name the GOT itself rather than an
    /// entry of it, when the architecture has such relocations: m68k's
    /// `_GLOBAL_OFFSET_TABLE_` ([`m68k::got_pointer`]). GNU ld's backend
    /// goes by the name too.
    #[must_use]
    pub fn got_pointer_symbol(
        self,
        symbols: &crate::symbols::SymbolTable<'_>,
    ) -> Option<crate::ids::SymbolId> {
        if self != Self::M68k {
            return None;
        }
        symbols.lookup(&crate::symbols::SymbolName::new(b"_GLOBAL_OFFSET_TABLE_"))
    }

    /// The ELF class and byte order of the output.
    ///
    /// Every encoder and decoder in the ELF backend is generic over the
    /// matching [`ElfFormat`](crate::elf::read::ElfFormat), so the choice is
    /// made once per link and the loops that follow never branch on it.
    #[must_use]
    pub fn kind(self) -> crate::elf::read::ElfKind {
        match self {
            Self::I386 | Self::X32 | Self::RiscV32 | Self::Arm => {
                crate::elf::read::ElfKind::Elf32Le
            }
            Self::ArmBe | Self::M68k => crate::elf::read::ElfKind::Elf32Be,
            Self::S390x | Self::Ppc64Be => crate::elf::read::ElfKind::Elf64Be,
            Self::X86_64 | Self::AArch64 | Self::RiscV64 | Self::LoongArch64 | Self::Ppc64 => {
                crate::elf::read::ElfKind::Elf64Le
            }
        }
    }

    /// The addend of `SHT_REL` relocation `r_type` at `offset` in section
    /// `data`: the contents of the field it patches (i386). Architectures
    /// that use `SHT_RELA` never store one there.
    #[must_use]
    #[inline]
    pub fn implicit_addend(self, r_type: u32, data: &[u8], offset: u64) -> i64 {
        match self {
            Self::I386 => i386::implicit_addend(r_type, data, offset),
            Self::Arm => arm::implicit_addend(r_type, data, offset, arm::Order::Little),
            Self::ArmBe => arm::implicit_addend(r_type, data, offset, arm::Order::Big),
            _ => 0,
        }
    }

    /// Whether dynamic relocations are `SHT_REL`, their addends stored in
    /// the words they relocate (i386), rather than `SHT_RELA`.
    #[must_use]
    pub fn uses_rel(self) -> bool {
        matches!(self, Self::I386 | Self::Arm | Self::ArmBe)
    }

    /// Whether a field of `width` holds a whole address, so a dynamic
    /// relocation can fill it: 64 bits in ELF64, 32 in ELF32.
    #[must_use]
    #[inline]
    pub fn is_word(self, width: Width) -> bool {
        match self {
            Self::I386 | Self::Arm | Self::ArmBe | Self::M68k => {
                matches!(width, Width::Any32 | Width::U32 | Width::I32)
            }
            // `R_X86_64_32`, GNU ld's pointer relocation for x32.
            Self::X32 => width == Width::U32,
            Self::RiscV32 => width == Width::RiscV(crate::arch::riscv::Field::Word32),
            _ => width == Width::W64,
        }
    }

    /// Size of one GOT or `.got.plt` entry: the class's word, except on
    /// x32, whose GOT entries are 8 bytes as on x86-64 (indirect calls and
    /// jumps read 64 bits, and TLS entries hold 64-bit offsets).
    #[must_use]
    #[inline]
    pub fn got_entry_size(self) -> u64 {
        if self == Self::X32 {
            8
        } else {
            self.kind().word_size()
        }
    }

    /// Size of one dynamic relocation entry.
    #[must_use]
    pub fn dyn_reloc_size(self) -> u64 {
        if self.uses_rel() {
            self.kind().rel_size()
        } else {
            self.kind().rela_size()
        }
    }

    /// IAMCU uses i386 relocations but names a separate ELF machine.
    pub(crate) fn output_machine(self, options: &LinkOptions) -> u16 {
        if self == Self::I386
            && options
                .target
                .is_some_and(|t| t.os == crate::target::OperatingSystem::None)
        {
            crate::elf::read::consts::EM_IAMCU
        } else {
            self.machine()
        }
    }

    /// The `e_machine` of the output.
    #[must_use]
    pub fn machine(self) -> u16 {
        match self {
            Self::I386 => crate::elf::read::consts::EM_386,
            Self::Arm | Self::ArmBe => crate::elf::read::consts::EM_ARM,
            Self::M68k => crate::elf::read::consts::EM_68K,
            Self::X86_64 | Self::X32 => EM_X86_64,
            Self::AArch64 => EM_AARCH64,
            Self::RiscV64 | Self::RiscV32 => EM_RISCV,
            Self::LoongArch64 => EM_LOONGARCH,
            Self::Ppc64 | Self::Ppc64Be => EM_PPC64,
            Self::S390x => crate::elf::read::consts::EM_S390,
        }
    }

    /// The GNU ld emulation name, for diagnostics.
    #[must_use]
    pub fn emulation(self) -> &'static str {
        match self {
            Self::I386 => "elf_i386",
            Self::Arm => "armelf_linux_eabi",
            Self::ArmBe => "armelfb_linux_eabi",
            Self::M68k => "m68kelf",
            Self::X86_64 => "elf_x86_64",
            Self::X32 => "elf32_x86_64",
            Self::AArch64 => "aarch64linux",
            Self::RiscV64 => "elf64lriscv",
            Self::RiscV32 => "elf32lriscv",
            Self::LoongArch64 => "elf64loongarch",
            Self::Ppc64 => "elf64lppc",
            Self::Ppc64Be => "elf64ppc",
            Self::S390x => "elf64_s390",
        }
    }

    /// The name of relocation type `r_type`, as `readelf` prints it.
    #[must_use]
    pub fn reloc_name(self, r_type: u32) -> Option<&'static str> {
        match self {
            Self::LoongArch64 => loongarch::reloc_name(r_type),
            Self::S390x => s390x::reloc_name(r_type),
            Self::Arm | Self::ArmBe => arm::reloc_name(r_type),
            Self::M68k => m68k::reloc_name(r_type),
            _ => reloc_name(self.machine(), r_type),
        }
    }

    /// That name, or the number when the type is unknown.
    #[must_use]
    pub fn reloc_label(self, r_type: u32) -> String {
        let r_type = match self {
            Self::LoongArch64 => loongarch::base_type(r_type),
            Self::Ppc64 | Self::Ppc64Be => ppc64::base_type(r_type),
            _ => r_type,
        };
        self.reloc_name(r_type)
            .map_or_else(|| r_type.to_string(), str::to_owned)
    }

    /// The default maximum page size: what segment alignment assumes when
    /// `-z max-page-size` is not given.
    #[must_use]
    pub fn default_max_page(self) -> u64 {
        match self {
            // Arm Linux has 4 KiB pages and GNU ld's Arm backend assumes
            // them; lld assumes 64 KiB there, which pads every segment.
            Self::I386
            | Self::S390x
            | Self::X86_64
            | Self::X32
            | Self::RiscV64
            | Self::RiscV32
            | Self::Arm
            | Self::ArmBe => 0x1000,
            // GNU ld's `m68kelf` (binutils `MAXPAGESIZE`).
            Self::M68k => 0x2000,
            // LoongArch: as GNU ld 2.44 and lld have it; earlier releases of
            // GNU ld assumed 16 KiB.
            Self::AArch64 | Self::Ppc64 | Self::Ppc64Be | Self::LoongArch64 => 0x1_0000,
        }
    }

    /// Whether GNU ld's emulations for this architecture know `-z
    /// mark-plt`.
    #[must_use]
    pub fn has_mark_plt(self) -> bool {
        matches!(self, Self::X86_64 | Self::X32)
    }

    /// Whether GNU ld's emulations for this architecture know `-z
    /// dynamic-undefined-weak` and `-z nodynamic-undefined-weak`.
    #[must_use]
    pub fn has_undefined_weak_options(self) -> bool {
        matches!(
            self,
            Self::I386 | Self::X32 | Self::X86_64 | Self::Ppc64 | Self::Ppc64Be
        )
    }

    /// The default common page size (GNU ld's `COMMONPAGESIZE`).
    #[must_use]
    pub fn default_common_page(self) -> u64 {
        match self {
            Self::M68k => self.default_max_page(),
            Self::LoongArch64 => 0x4000,
            _ => crate::elf::layout::DEFAULT_PAGE,
        }
    }

    /// The address a non-PIE executable is linked at by default (GNU ld's
    /// text start, headers included).
    #[must_use]
    pub fn default_base(self) -> u64 {
        match self {
            Self::I386 => 0x0804_8000,
            Self::X86_64 | Self::X32 | Self::AArch64 => super::layout::DEFAULT_BASE,
            Self::RiscV64 | Self::RiscV32 | Self::Arm | Self::ArmBe => 0x1_0000,
            Self::LoongArch64 => 0x1_2000_0000,
            // The first 256 MiB segment boundary.
            Self::Ppc64 | Self::Ppc64Be => 0x1000_0000,
            Self::S390x => 0x100_0000,
            // GNU ld's `m68kelf` text start. Hunk output overrides it
            // ([`crate::hunk`]): its hunks are relocated at load time.
            Self::M68k => 0x8000_0000,
        }
    }

    /// The number of words `.got.plt` reserves for the dynamic linker:
    /// `_DYNAMIC`, the link map and the resolver on x86-64 and AArch64; the
    /// resolver and the link map on RISC-V, LoongArch and PowerPC64.
    #[must_use]
    pub fn got_plt_reserved(self) -> u64 {
        match self {
            Self::I386 | Self::S390x | Self::Arm | Self::ArmBe | Self::M68k => 3,
            Self::X86_64 | Self::X32 | Self::AArch64 => 3,
            Self::RiscV64 | Self::RiscV32 | Self::LoongArch64 | Self::Ppc64 => 2,
            // One function descriptor: the resolver's entry point and TOC
            // pointer, and the link map.
            Self::Ppc64Be => ppc64_elfv1::PLT_SLOT_WORDS,
        }
    }

    /// Words in one `.got.plt` slot: one, the address the PLT entry jumps
    /// to, except in the PowerPC64 ELFv1 ABI, whose PLT entries are
    /// function descriptors the dynamic linker fills (and whose `.got.plt`
    /// is therefore what that ABI calls `.plt`).
    #[must_use]
    pub fn got_plt_slot_words(self) -> u64 {
        match self {
            Self::Ppc64Be => ppc64_elfv1::PLT_SLOT_WORDS,
            _ => 1,
        }
    }

    /// The size of the first `count` lazy `.plt` entries after the header:
    /// `count` entries of [`Arch::plt_entry_size`], except in the
    /// PowerPC64 ELFv1 ABI, whose lazy entries grow by an instruction from
    /// PLT index 0x8000 on.
    #[must_use]
    pub fn plt_entries_size(self, count: u64, flags: PltFlags) -> u64 {
        match self {
            Self::Ppc64Be => ppc64_elfv1::glink_entries_size(count),
            _ => count.saturating_mul(self.plt_entry_size(flags)),
        }
    }

    /// The `e_flags` of the output, from the input objects: the LoongArch
    /// ABI and object ABI version, or the PowerPC64 ABI version (2); zero
    /// elsewhere.
    #[must_use]
    pub fn output_flags<F: crate::elf::read::ElfFormat>(
        self,
        files: &[super::inputs::ElfInput<'_, F>],
    ) -> u32 {
        if self == Self::Ppc64 {
            return ppc64::ABI_VERSION;
        }
        if self == Self::Ppc64Be {
            return ppc64_elfv1::ABI_VERSION;
        }
        if self.is_arm() {
            return arm::output_flags(arm::attributes::hard_float(files));
        }
        if self == Self::M68k {
            return m68k::merge_all(m68k_flags(files).map(|(_, flags)| flags)).0;
        }
        if self.is_riscv() {
            return riscv::output_flags(
                files
                    .iter()
                    .filter_map(|f| f.object.as_ref())
                    .map(|o| o.elf.elf().header().e_flags),
            );
        }
        if self != Self::LoongArch64 {
            return 0;
        }
        loongarch::output_flags(files.iter().filter_map(|file| {
            let object = file.object.as_ref()?;
            let header = object.elf.elf().header();
            if header.e_machine != EM_LOONGARCH {
                return None;
            }
            let code = object
                .sections
                .iter()
                .any(|section| section.header.sh_flags & SHF_EXECINSTR != 0);
            Some((header.e_flags, code))
        }))
    }

    /// Whether [`Arch::annotate`] changes anything on this architecture, so
    /// relocation loops must look one relocation ahead
    /// ([`for_each_relocation!`]).
    #[must_use]
    pub fn annotates(self) -> bool {
        matches!(self, Self::LoongArch64 | Self::Ppc64 | Self::Ppc64Be)
    }

    /// `rel` with what the architecture needs to know about the relocation
    /// that follows it (`next`) folded into its type: on LoongArch, whether
    /// an `R_LARCH_RELAX` allows the instructions to be relaxed
    /// ([`loongarch::RELAX_HINT`]); on PowerPC64, whether a
    /// `__tls_get_addr` marker is on a PC-relative call
    /// ([`ppc64::PCREL_CALL_HINT`]). Other architectures get `rel` back.
    #[must_use]
    pub fn annotate(self, rel: Relocation, next: Option<&Relocation>) -> Relocation {
        if matches!(self, Self::Ppc64 | Self::Ppc64Be) {
            return ppc64::annotate(rel, next);
        }
        if self == Self::LoongArch64
            && let Some(next) = next
            && next.r_type == loongarch::R_LARCH_RELAX
            && next.offset == rel.offset
        {
            return Relocation {
                r_type: rel.r_type | loongarch::RELAX_HINT,
                ..rel
            };
        }
        rel
    }

    /// The page delta a page-relative relocation `r_type` at `place`
    /// computes to `target`: `Page(target) - Page(place)`, adjusted on
    /// LoongArch for the sign of the low part that completes it.
    #[must_use]
    pub fn page_delta(self, target: u64, place: u64, r_type: u32) -> u64 {
        match self {
            Self::I386 | Self::S390x | Self::Arm | Self::ArmBe | Self::M68k => {
                crate::arch::aarch64::page(target).wrapping_sub(crate::arch::aarch64::page(place))
            }
            Self::LoongArch64 => loongarch::page_delta(target, place, r_type),
            Self::X86_64
            | Self::X32
            | Self::AArch64
            | Self::RiscV64
            | Self::RiscV32
            | Self::Ppc64
            | Self::Ppc64Be => {
                let page = crate::arch::aarch64::page;
                page(target).wrapping_sub(page(place))
            }
        }
    }

    /// Rewrites an instruction pair classified [`Kind::Relax`], given the
    /// value `target` (`S + A`) and the `place` of the relocation.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when the rewrite does not apply.
    pub fn relax(
        self,
        out: &mut [u8],
        offset: u64,
        r_type: u32,
        target: u64,
        place: u64,
    ) -> Result<(), ApplyError> {
        match self {
            Self::I386 | Self::S390x | Self::Arm | Self::ArmBe | Self::M68k => {
                Err(ApplyError::BadInstruction)
            }
            Self::LoongArch64 => loongarch::relax(out, offset, r_type, target, place),
            Self::X86_64
            | Self::X32
            | Self::AArch64
            | Self::RiscV64
            | Self::RiscV32
            | Self::Ppc64
            | Self::Ppc64Be => Err(ApplyError::BadInstruction),
        }
    }

    /// Whether layout shrinks code sections by linker relaxation, so it
    /// iterates through [`shrink::layout`].
    #[must_use]
    pub fn relaxes(self) -> bool {
        shrink::applies(self)
    }

    /// Whether the entries of `.hash` are eight bytes wide rather than
    /// four: the s390x ABI's odd choice, which GNU ld implements in
    /// `s390_elf64_size_info`.
    #[must_use]
    pub fn wide_sysv_hash(self) -> bool {
        self == Self::S390x
    }

    /// Whether `.got.plt[0]` holds the address of `_DYNAMIC`.
    #[must_use]
    pub fn got_plt_holds_dynamic(self) -> bool {
        self != Self::AArch64 && self.got_plt_reserved() == 3
    }

    /// Rejects options whose effect is not implemented, rather than
    /// silently producing a binary that does not have it.
    ///
    /// # Errors
    ///
    /// [`crate::error::Error::Option`] for `--be8` in a little-endian Arm
    /// link, which GNU ld refuses too ("BE8 images only valid in
    /// big-endian mode").
    pub fn check_options(self, options: &LinkOptions) -> crate::error::Result<()> {
        if options.be8 && self == Self::Arm {
            return Err(crate::error::Error::Option(
                "--be8: BE8 images are only valid in big-endian mode".to_owned(),
            ));
        }
        if options.execute_only && self != Self::AArch64 {
            return Err(crate::error::Error::Option(
                "--execute-only is only supported on AArch64 targets".to_owned(),
            ));
        }
        // The features of other architectures, as lld refuses them.
        let gcs = options.aarch64.gcs != FeatureMark::Implicit;
        let zicfilp = options.riscv.zicfilp != LandingPads::Implicit;
        let zicfiss = options.riscv.zicfiss != FeatureMark::Implicit;
        let misplaced = if gcs && self != Self::AArch64 {
            Some("-z gcs only supported on AArch64")
        } else if zicfilp && !self.is_riscv() {
            Some("-z zicfilp is only supported on RISC-V targets")
        } else if zicfiss && !self.is_riscv() {
            Some("-z zicfiss is only supported on RISC-V targets")
        } else {
            None
        };
        if let Some(message) = misplaced {
            return Err(crate::error::Error::Option(message.to_owned()));
        }
        if options.execute_only && options.rosegment == Some(false) {
            return Err(crate::error::Error::Option(
                "--execute-only and --no-rosegment cannot be used together".to_owned(),
            ));
        }
        Ok(())
    }

    /// Whether calls can fall out of range, so layout has to insert
    /// range-extension thunks.
    #[must_use]
    pub fn needs_thunks(self) -> bool {
        matches!(
            self,
            Self::AArch64
                | Self::Ppc64
                | Self::Ppc64Be
                | Self::Arm
                | Self::ArmBe
                | Self::LoongArch64
        )
    }

    /// How many bytes of an output section's content one thunk pool
    /// serves: layout puts a pool every `thunk_pool_spacing` bytes, plus
    /// one at the end, so that every caller has one within reach
    /// ([`thunk::Pool`]). Half the shortest reach a thunked branch has
    /// leaves room for the pools themselves; 0 where no thunks are needed.
    #[must_use]
    pub fn thunk_pool_spacing(self) -> u64 {
        match self {
            // `b`/`bl` reach ±128 MiB.
            Self::AArch64 => 64 << 20,
            // Thumb-2 `b.w`/`bl` reach ±16 MiB.
            Self::Arm | Self::ArmBe => 8 << 20,
            // `bl` reaches ±32 MiB.
            Self::Ppc64 | Self::Ppc64Be => 16 << 20,
            // `b`/`bl` reach ±128 MiB.
            Self::LoongArch64 => 64 << 20,
            _ => 0,
        }
    }

    /// Number of bytes one range-extension thunk occupies.
    #[must_use]
    pub fn thunk_size(self) -> u64 {
        match self {
            Self::Ppc64 => crate::arch::ppc64::THUNK_SIZE,
            Self::Ppc64Be => ppc64_elfv1::THUNK_SIZE,
            Self::Arm | Self::ArmBe => crate::arch::arm::THUNK_SIZE,
            Self::LoongArch64 => crate::arch::loongarch::THUNK_SIZE,
            _ => crate::arch::aarch64::THUNK_SIZE,
        }
    }

    /// Number of bytes the thunk of key `key` ([`Arch::branch_thunk`])
    /// occupies: [`Arch::thunk_size`] but for a few of Arm's.
    #[must_use]
    pub fn thunk_size_of(self, key: u64) -> u64 {
        match self {
            Self::Arm | Self::ArmBe => arm::thunk_size(key),
            _ => self.thunk_size(),
        }
    }

    /// Writes the range-extension thunk at address `address` for thunk key
    /// `key` ([`Arch::branch_thunk`]) into `out` at `at`.
    ///
    /// # Errors
    ///
    /// [`ApplyError::Overflow`] when the target is out of the thunk's reach.
    pub fn write_thunk(
        self,
        out: &mut [u8],
        at: u64,
        address: u64,
        key: u64,
    ) -> Result<(), ApplyError> {
        match self {
            Self::Ppc64 => crate::arch::ppc64::write_thunk::<Little>(out, at, address, key)
                .map_err(|_| ApplyError::Overflow),
            Self::Ppc64Be => ppc64_elfv1::write_thunk(out, at, address, key),
            Self::Arm | Self::ArmBe => arm::write_thunk(out, at, address, key),
            Self::LoongArch64 => crate::arch::loongarch::write_thunk(out, at, address, key)
                .map_err(|_| ApplyError::Overflow),
            _ => crate::arch::aarch64::write_thunk(out, at, address, key)
                .map_err(|_| ApplyError::Overflow),
        }
    }

    /// Whether relocation `r_type` is a direct branch that range-extension
    /// thunks serve.
    #[must_use]
    pub fn is_thunk_branch(self, r_type: u32) -> bool {
        use crate::elf::read::consts::aarch64 as a64;
        match self {
            Self::I386 | Self::S390x | Self::M68k => false,
            Self::Arm | Self::ArmBe => arm::is_thunk_branch(r_type),
            Self::X86_64 | Self::X32 | Self::RiscV64 | Self::RiscV32 => false,
            Self::LoongArch64 => loongarch::is_thunk_branch(r_type),
            Self::AArch64 => matches!(r_type, a64::R_AARCH64_CALL26 | a64::R_AARCH64_JUMP26),
            Self::Ppc64 | Self::Ppc64Be => ppc64::is_thunk_branch(r_type),
        }
    }

    /// What an absolute relocation adds to the symbol's address: PowerPC64
    /// `R_PPC64_ADDR64_LOCAL` names the local entry point
    /// ([`ppc64::entry_offset`]). `st_other` reads the symbol's, which is
    /// asked for only there.
    #[must_use]
    pub fn entry_offset(self, r_type: u32, st_other: impl FnOnce() -> u8) -> u64 {
        match self {
            Self::Ppc64 => ppc64::entry_offset(r_type, st_other()),
            _ => 0,
        }
    }

    /// Whether a call of type `r_type` (through the PLT when `via_plt`) to
    /// a function with `st_other` comes from code without a TOC pointer
    /// and needs a stub that sets one up ([`ppc64::multi_toc_call`]).
    #[must_use]
    pub fn multi_toc_call(self, r_type: u32, via_plt: bool, st_other: impl FnOnce() -> u8) -> bool {
        match self {
            Self::Ppc64 => ppc64::multi_toc_call(r_type, via_plt, st_other()),
            _ => false,
        }
    }

    /// Whether relocation `r_type` refers to this output's definition even
    /// of a preemptible symbol ([`ppc64::binds_locally`]).
    #[must_use]
    pub fn binds_locally(self, r_type: u32) -> bool {
        match self {
            Self::Ppc64 => ppc64::binds_locally(r_type),
            _ => false,
        }
    }

    /// The address a direct branch jumps to, before any thunk: PowerPC64
    /// enters a function of this output at its local entry point.
    #[must_use]
    pub fn branch_destination(self, branch: Branch) -> u64 {
        match self {
            Self::Ppc64 | Self::Ppc64Be => ppc64::branch_destination(branch),
            _ => branch.target,
        }
    }

    /// The key of the range-extension thunk `branch` goes through, if it
    /// needs one: its destination (thunks are shared by key), on PowerPC64
    /// with the kind of thunk in the low bits.
    #[must_use]
    pub fn branch_thunk(self, branch: Branch) -> Option<u64> {
        match self {
            Self::I386 | Self::S390x | Self::Arm | Self::ArmBe | Self::M68k => None,
            // Arm branches are planned by `arm::thunks`, which knows the
            // instruction set of both ends.
            Self::X86_64 | Self::X32 | Self::RiscV64 | Self::RiscV32 => None,
            Self::LoongArch64 => loongarch::branch_thunk(branch),
            Self::AArch64 => (self.is_thunk_branch(branch.r_type)
                && !crate::arch::aarch64::branch_in_range(branch.place, branch.target))
            .then_some(branch.target),
            Self::Ppc64 => ppc64::branch_thunk(branch),
            Self::Ppc64Be => ppc64_elfv1::branch_thunk(branch),
        }
    }

    /// Rewrites what a direct call at `offset` needs besides its
    /// displacement: on PowerPC64, the `nop` after a call through a stub
    /// becomes the reload of the TOC pointer.
    ///
    /// # Errors
    ///
    /// [`ApplyError::BadInstruction`] for calls the architecture cannot
    /// link.
    pub fn finish_call(
        self,
        out: &mut [u8],
        offset: u64,
        branch: Branch,
    ) -> Result<(), ApplyError> {
        match self {
            Self::Ppc64 => ppc64::finish_call::<Little>(out, offset, branch),
            Self::Ppc64Be => ppc64_elfv1::finish_call(out, offset, branch),
            _ => Ok(()),
        }
    }

    /// Turns an instruction of an inline PLT call that became a direct one
    /// into a no-op ([`Kind::PltNop`]).
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when the instruction is outside the section, or the
    /// architecture has no such calls.
    pub fn nop_inline_plt(
        self,
        out: &mut [u8],
        offset: u64,
        r_type: u32,
    ) -> Result<(), ApplyError> {
        match self {
            Self::Ppc64 => ppc64::nop_inline_plt::<Little>(out, offset, r_type),
            _ => Err(ApplyError::BadInstruction),
        }
    }

    /// Whether `-z separate-code` is the default, as it is for GNU ld's
    /// x86 targets but not for AArch64.
    #[must_use]
    pub fn separate_code_by_default(self) -> bool {
        matches!(self, Self::X86_64 | Self::X32 | Self::I386)
    }

    /// The default program interpreter on Linux.
    #[must_use]
    pub fn default_interpreter(self) -> &'static str {
        match self {
            Self::I386 => "/lib/ld-linux.so.2",
            Self::Arm | Self::ArmBe => arm::INTERPRETER,
            Self::X86_64 => "/lib64/ld-linux-x86-64.so.2",
            Self::X32 => "/libx32/ld-linux-x32.so.2",
            Self::AArch64 => "/lib/ld-linux-aarch64.so.1",
            Self::RiscV64 | Self::RiscV32 => {
                riscv::interpreter(riscv::EF_RISCV_FLOAT_ABI, self.kind().word_size())
            }
            Self::LoongArch64 => "/lib64/ld-linux-loongarch-lp64d.so.1",
            Self::Ppc64 => "/lib64/ld64.so.2",
            Self::Ppc64Be => "/lib64/ld64.so.1",
            Self::S390x => "/lib/ld64.so.1",
            Self::M68k => "/lib/ld.so.1",
        }
    }

    /// Whether TLS uses variant I (the thread pointer is below the block,
    /// after a two-word thread control block) rather than variant II.
    #[must_use]
    pub fn tls_variant1(self) -> bool {
        matches!(
            self,
            Self::AArch64
                | Self::RiscV64
                | Self::RiscV32
                | Self::LoongArch64
                | Self::Ppc64
                | Self::Ppc64Be
                | Self::Arm
                | Self::ArmBe
        )
    }

    /// The size of the thread control block variant I reserves below the
    /// TLS block.
    #[must_use]
    pub fn tcb_size(self) -> u64 {
        match self {
            Self::I386 | Self::S390x | Self::M68k => 0,
            Self::X86_64
            | Self::X32
            | Self::RiscV64
            | Self::RiscV32
            | Self::LoongArch64
            | Self::Ppc64
            | Self::Ppc64Be => 0,
            Self::AArch64 => 16,
            Self::Arm | Self::ArmBe => 8,
        }
    }

    /// Where the thread pointer is relative to the start of the TLS block,
    /// when the ABI fixes it there (PowerPC64 and m68k: 0x7000 bytes past it)
    /// rather than past a thread control block.
    #[must_use]
    pub fn tp_past_tls_start(self) -> Option<u64> {
        match self {
            Self::Ppc64 | Self::Ppc64Be => Some(crate::arch::ppc64::TP_OFFSET),
            Self::M68k => Some(m68k::TP_OFFSET),
            _ => None,
        }
    }

    /// How far past the start of a module's TLS block the dynamic thread
    /// vector points (PowerPC64 and m68k: 0x8000, RISC-V: 0x800), which biases
    /// `@dtprel` values.
    #[must_use]
    pub fn dtv_offset(self) -> u64 {
        match self {
            Self::Ppc64 | Self::Ppc64Be => crate::arch::ppc64::DTV_OFFSET,
            Self::RiscV64 | Self::RiscV32 => crate::arch::riscv::DTP_OFFSET,
            Self::M68k => m68k::DTV_OFFSET,
            _ => 0,
        }
    }

    /// Where the GOT base that GOT-relative relocations use is, from the
    /// start of `.got`, when it is not `.got.plt` (PowerPC64: the TOC
    /// pointer, `.got + 0x8000`).
    #[must_use]
    pub fn toc_bias(self) -> Option<u64> {
        match self {
            Self::Ppc64 | Self::Ppc64Be => Some(crate::arch::ppc64::TOC_BIAS),
            _ => None,
        }
    }

    /// Words reserved at the start of `.got` (PowerPC64 keeps the TOC
    /// pointer's link-time value there).
    #[must_use]
    pub fn got_header_words(self) -> u64 {
        match self {
            Self::Ppc64 | Self::Ppc64Be => 1,
            _ => 0,
        }
    }

    /// The `DT_PPC64_GLINK` value, as an offset from the start of `.plt`:
    /// 32 bytes before the first lazy entry, where glibc expects it.
    #[must_use]
    pub fn glink_offset(self) -> Option<u64> {
        match self {
            Self::Ppc64 => Some(crate::arch::ppc64::GLINK_HEADER_SIZE.wrapping_sub(32)),
            Self::Ppc64Be => Some(ppc64_elfv1::GLINK_HEADER_SIZE.wrapping_sub(32)),
            _ => None,
        }
    }

    /// Whether a dynamic output calls PLT entries through `.plt.sec`:
    /// x86-64 with IBT, and PowerPC64 always, its call stubs being there
    /// while `.plt` holds the lazy-binding entries (the ABI's `.glink`).
    #[must_use]
    pub fn has_plt_sec(self, ibt: bool) -> bool {
        match self {
            Self::I386 | Self::X86_64 | Self::X32 => ibt,
            Self::AArch64
            | Self::RiscV64
            | Self::RiscV32
            | Self::LoongArch64
            | Self::S390x
            | Self::Arm
            | Self::ArmBe
            | Self::M68k => false,
            Self::Ppc64 | Self::Ppc64Be => true,
        }
    }

    /// Size of one `.plt.sec` entry.
    #[must_use]
    pub fn plt_sec_entry_size(self, flags: PltFlags) -> u64 {
        match self {
            Self::Ppc64 => ppc64::call_stub_size(flags),
            Self::Ppc64Be => ppc64_elfv1::call_stub_size(flags),
            _ => self.plt_entry_size(flags),
        }
    }

    /// Whether a TLS descriptor's argument is its first word and the
    /// resolver its second (Arm's `struct tlsdesc`), rather than the
    /// resolver first.
    #[must_use]
    pub fn tlsdesc_argument_first(self) -> bool {
        self.is_arm()
    }

    /// Whether a preemptible function that also has a GOT entry is called
    /// through `.plt.got` (jumping through that entry) rather than getting
    /// a PLT slot. PowerPC64 linkers give every called function a slot, and
    /// so do GNU ld's AArch64, s390x and m68k backends, which have no
    /// `.plt.got`.
    #[must_use]
    pub fn uses_plt_got(self) -> bool {
        !matches!(
            self,
            Self::Ppc64
                | Self::Ppc64Be
                | Self::AArch64
                | Self::S390x
                | Self::Arm
                | Self::ArmBe
                | Self::M68k
        )
    }

    /// Whether a dynamic output's `IRELATIVE` relocations go to
    /// `.rela.plt`, with the lazy PLT relocations. PowerPC64's dynamic
    /// linker sets the lazy slots up itself and never applies `.rela.plt`
    /// entries one by one, so GNU ld puts them in `.rela.dyn` there.
    #[must_use]
    pub fn irelative_in_rela_plt(self) -> bool {
        !matches!(self, Self::Ppc64 | Self::Ppc64Be)
    }

    /// The plain absolute relocation of pointer width. Also the number
    /// written for a symbolic dynamic relocation of that width.
    #[inline]
    pub(crate) fn pointer_reloc(self) -> u32 {
        use crate::elf::read::consts::{
            aarch64 as a64, i386, ppc64 as p64, riscv as rv, x86_64 as x64,
        };
        match self {
            Self::X86_64 => x64::R_X86_64_64,
            Self::AArch64 => a64::R_AARCH64_ABS64,
            Self::RiscV64 => rv::R_RISCV_64,
            Self::LoongArch64 => loongarch::R_LARCH_64,
            Self::Ppc64 | Self::Ppc64Be => p64::R_PPC64_ADDR64,
            Self::S390x => s390x::R_390_64,
            Self::I386 => i386::R_386_32,
            Self::X32 => x64::R_X86_64_32,
            Self::RiscV32 => rv::R_RISCV_32,
            Self::Arm | Self::ArmBe => arm::R_ARM_ABS32,
            Self::M68k => m68k::R_68K_32,
        }
    }

    /// The number written for dynamic relocation `kind`.
    #[must_use]
    pub fn dyn_reloc(self, kind: DynKind) -> u32 {
        use crate::elf::read::consts::{aarch64 as a64, ppc64 as p64, riscv as rv, x86_64 as x64};
        match self {
            Self::I386 => {
                use crate::elf::read::consts::i386 as x86;
                match kind {
                    DynKind::Relative => x86::R_386_RELATIVE,
                    DynKind::Irelative => x86::R_386_IRELATIVE,
                    DynKind::JumpSlot => x86::R_386_JUMP_SLOT,
                    DynKind::GlobDat => x86::R_386_GLOB_DAT,
                    DynKind::Copy => x86::R_386_COPY,
                    DynKind::Abs64 => self.pointer_reloc(),
                    DynKind::DtpMod => x86::R_386_TLS_DTPMOD32,
                    DynKind::DtpOff => x86::R_386_TLS_DTPOFF32,
                    DynKind::TpOff => x86::R_386_TLS_TPOFF,
                    DynKind::TlsDesc => x86::R_386_TLS_DESC,
                }
            }
            Self::M68k => match kind {
                DynKind::Relative => m68k::R_68K_RELATIVE,
                // m68k has neither IFUNC nor TLS descriptors: the psABI
                // defines no relocation for them.
                DynKind::Irelative | DynKind::TlsDesc => m68k::R_68K_NONE,
                DynKind::JumpSlot => m68k::R_68K_JMP_SLOT,
                DynKind::GlobDat => m68k::R_68K_GLOB_DAT,
                DynKind::Copy => m68k::R_68K_COPY,
                DynKind::Abs64 => self.pointer_reloc(),
                DynKind::DtpMod => m68k::R_68K_TLS_DTPMOD32,
                DynKind::DtpOff => m68k::R_68K_TLS_DTPREL32,
                DynKind::TpOff => m68k::R_68K_TLS_TPREL32,
            },
            Self::Arm | Self::ArmBe => match kind {
                DynKind::Relative => arm::R_ARM_RELATIVE,
                DynKind::Irelative => arm::R_ARM_IRELATIVE,
                DynKind::JumpSlot => arm::R_ARM_JUMP_SLOT,
                DynKind::GlobDat => arm::R_ARM_GLOB_DAT,
                DynKind::Copy => arm::R_ARM_COPY,
                DynKind::Abs64 => self.pointer_reloc(),
                DynKind::DtpMod => arm::R_ARM_TLS_DTPMOD32,
                DynKind::DtpOff => arm::R_ARM_TLS_DTPOFF32,
                DynKind::TpOff => arm::R_ARM_TLS_TPOFF32,
                DynKind::TlsDesc => arm::R_ARM_TLS_DESC,
            },
            Self::X86_64 | Self::X32 => match kind {
                DynKind::Relative => x64::R_X86_64_RELATIVE,
                DynKind::Irelative => x64::R_X86_64_IRELATIVE,
                DynKind::JumpSlot => x64::R_X86_64_JUMP_SLOT,
                DynKind::GlobDat => x64::R_X86_64_GLOB_DAT,
                DynKind::Copy => x64::R_X86_64_COPY,
                DynKind::Abs64 => self.pointer_reloc(),
                DynKind::DtpMod => x64::R_X86_64_DTPMOD64,
                DynKind::DtpOff => x64::R_X86_64_DTPOFF64,
                DynKind::TpOff => x64::R_X86_64_TPOFF64,
                DynKind::TlsDesc => x64::R_X86_64_TLSDESC,
            },
            Self::AArch64 => match kind {
                DynKind::Relative => a64::R_AARCH64_RELATIVE,
                DynKind::Irelative => a64::R_AARCH64_IRELATIVE,
                DynKind::JumpSlot => a64::R_AARCH64_JUMP_SLOT,
                DynKind::GlobDat => a64::R_AARCH64_GLOB_DAT,
                DynKind::Copy => a64::R_AARCH64_COPY,
                DynKind::Abs64 => self.pointer_reloc(),
                DynKind::DtpMod => a64::R_AARCH64_TLS_DTPMOD64,
                DynKind::DtpOff => a64::R_AARCH64_TLS_DTPREL64,
                DynKind::TpOff => a64::R_AARCH64_TLS_TPREL64,
                DynKind::TlsDesc => a64::R_AARCH64_TLSDESC,
            },
            Self::RiscV64 => match kind {
                DynKind::Relative => rv::R_RISCV_RELATIVE,
                DynKind::Irelative => rv::R_RISCV_IRELATIVE,
                DynKind::JumpSlot => rv::R_RISCV_JUMP_SLOT,
                DynKind::GlobDat | DynKind::Abs64 => self.pointer_reloc(),
                DynKind::Copy => rv::R_RISCV_COPY,
                DynKind::DtpMod => rv::R_RISCV_TLS_DTPMOD64,
                DynKind::DtpOff => rv::R_RISCV_TLS_DTPREL64,
                DynKind::TpOff => rv::R_RISCV_TLS_TPREL64,
                DynKind::TlsDesc => rv::R_RISCV_TLSDESC,
            },
            // RV32 has no 64-bit dynamic relocations: a word is 32 bits.
            Self::RiscV32 => match kind {
                DynKind::Relative => rv::R_RISCV_RELATIVE,
                DynKind::Irelative => rv::R_RISCV_IRELATIVE,
                DynKind::JumpSlot => rv::R_RISCV_JUMP_SLOT,
                DynKind::GlobDat | DynKind::Abs64 => self.pointer_reloc(),
                DynKind::Copy => rv::R_RISCV_COPY,
                DynKind::DtpMod => rv::R_RISCV_TLS_DTPMOD32,
                DynKind::DtpOff => rv::R_RISCV_TLS_DTPREL32,
                DynKind::TpOff => rv::R_RISCV_TLS_TPREL32,
                DynKind::TlsDesc => rv::R_RISCV_TLSDESC,
            },
            // LoongArch has no GLOB_DAT: a GOT slot takes the symbolic
            // 64-bit relocation.
            Self::LoongArch64 => match kind {
                DynKind::Relative => loongarch::R_LARCH_RELATIVE,
                DynKind::Irelative => loongarch::R_LARCH_IRELATIVE,
                DynKind::JumpSlot => loongarch::R_LARCH_JUMP_SLOT,
                DynKind::GlobDat | DynKind::Abs64 => self.pointer_reloc(),
                DynKind::Copy => loongarch::R_LARCH_COPY,
                DynKind::DtpMod => loongarch::R_LARCH_TLS_DTPMOD64,
                DynKind::DtpOff => loongarch::R_LARCH_TLS_DTPREL64,
                DynKind::TpOff => loongarch::R_LARCH_TLS_TPREL64,
                DynKind::TlsDesc => loongarch::R_LARCH_TLS_DESC64,
            },
            Self::Ppc64 | Self::Ppc64Be => match kind {
                DynKind::Relative => p64::R_PPC64_RELATIVE,
                // ELFv1: an IFUNC's PLT entry is a function descriptor,
                // which `JMP_IREL` copies from the one the resolver
                // returns.
                DynKind::Irelative if self == Self::Ppc64Be => p64::R_PPC64_JMP_IREL,
                DynKind::Irelative => p64::R_PPC64_IRELATIVE,
                DynKind::JumpSlot => p64::R_PPC64_JMP_SLOT,
                DynKind::GlobDat => p64::R_PPC64_GLOB_DAT,
                DynKind::Copy => p64::R_PPC64_COPY,
                DynKind::Abs64 => self.pointer_reloc(),
                DynKind::DtpMod => p64::R_PPC64_DTPMOD64,
                DynKind::DtpOff => p64::R_PPC64_DTPREL64,
                DynKind::TpOff => p64::R_PPC64_TPREL64,
                // PowerPC64 has no TLS descriptors.
                DynKind::TlsDesc => p64::R_PPC64_NONE,
            },
            Self::S390x => match kind {
                DynKind::Relative => s390x::R_390_RELATIVE,
                DynKind::Irelative => s390x::R_390_IRELATIVE,
                DynKind::JumpSlot => s390x::R_390_JMP_SLOT,
                DynKind::GlobDat => s390x::R_390_GLOB_DAT,
                DynKind::Copy => s390x::R_390_COPY,
                DynKind::Abs64 => self.pointer_reloc(),
                DynKind::DtpMod => s390x::R_390_TLS_DTPMOD,
                DynKind::DtpOff => s390x::R_390_TLS_DTPOFF,
                DynKind::TpOff => s390x::R_390_TLS_TPOFF,
                // s390x has no TLS descriptors.
                DynKind::TlsDesc => s390x::R_390_NONE,
            },
        }
    }

    /// Whether relocation `r_type` is a call or jump that goes through the
    /// PLT when its symbol is preemptible, and does not take the symbol's
    /// address (so `--icf=safe` may fold its target).
    #[must_use]
    #[inline(always)]
    pub fn is_branch(self, r_type: u32) -> bool {
        use crate::elf::read::consts::{aarch64 as a64, ppc64 as p64, x86_64 as x64};
        // x86-64 first, so that it pays for no other architecture.
        if self == Self::X86_64 {
            return matches!(r_type, x64::R_X86_64_PLT32 | x64::R_X86_64_PLT32_BND);
        }
        match self {
            Self::I386 => r_type == crate::elf::read::consts::i386::R_386_PLT32,
            Self::Arm | Self::ArmBe => arm::is_branch(r_type),
            Self::M68k => m68k::is_branch(r_type),
            Self::X86_64 => false, // answered above
            Self::X32 => matches!(r_type, x64::R_X86_64_PLT32 | x64::R_X86_64_PLT32_BND),
            Self::Ppc64 | Self::Ppc64Be => {
                matches!(
                    r_type,
                    p64::R_PPC64_REL24
                        | p64::R_PPC64_REL24_NOTOC
                        | p64::R_PPC64_REL24_P9NOTOC
                        | p64::R_PPC64_PLTCALL
                        | p64::R_PPC64_PLTCALL_NOTOC
                )
            }
            Self::AArch64 => matches!(
                r_type,
                a64::R_AARCH64_CALL26 | a64::R_AARCH64_JUMP26 | a64::R_AARCH64_PLT32
            ),
            Self::RiscV64 | Self::RiscV32 => riscv::is_branch(r_type),
            Self::LoongArch64 => loongarch::is_branch(r_type),
            Self::S390x => s390x::is_branch(r_type),
        }
    }

    /// Classifies relocation `r_type` at `offset` in section `data`.
    ///
    /// # Errors
    ///
    /// [`ClassifyError`] for unsupported types and unrecognized TLS code.
    // Only a dispatch: each architecture's classifier stays out of line.
    #[inline(always)]
    pub fn classify(
        self,
        r_type: u32,
        addend: i64,
        data: &[u8],
        offset: u64,
        context: ClassifyContext,
    ) -> Result<Class, ClassifyError> {
        match self {
            Self::I386 => i386::classify(r_type, addend, data, offset, context),
            Self::Arm | Self::ArmBe => arm::classify(r_type, context),
            Self::M68k => m68k::classify(r_type, context),
            Self::X86_64 => x86_64::classify(r_type, addend, data, offset, context),
            Self::X32 => x86_64::classify_x32(r_type, addend, data, offset, context),
            Self::AArch64 => aarch64::classify(r_type, context),
            Self::RiscV64 | Self::RiscV32 => riscv::classify(r_type, context),
            Self::LoongArch64 => loongarch::classify(r_type, addend, data, offset, context),
            Self::Ppc64 => ppc64::classify::<Little>(r_type, data, offset, context),
            Self::Ppc64Be => ppc64_elfv1::classify(r_type, data, offset, context),
            Self::S390x => {
                let mut context = context;
                // An extra displacement selects a different location in
                // the GOT. Only the ordinary load addresses the symbol.
                if (r_type == s390x::R_390_GOTENT && addend != 2)
                    || (r_type == s390x::R_390_GOT20 && addend != 0)
                {
                    context.relax_got = false;
                }
                s390x::classify(r_type, data, offset, context)
            }
        }
    }

    /// Rewrites a relaxed GOT-indirect instruction with default x86 padding.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when the instruction is not one that was classified as
    /// relaxable.
    pub fn relax_got(
        self,
        out: &mut [u8],
        offset: u64,
        kind: Kind,
        value: i64,
    ) -> Result<(), ApplyError> {
        self.relax_got_with_padding(out, offset, kind, value, crate::args::CallNop::default())
    }

    pub(crate) fn relax_got_with_padding(
        self,
        out: &mut [u8],
        offset: u64,
        kind: Kind,
        value: i64,
        padding: crate::args::CallNop,
    ) -> Result<(), ApplyError> {
        match self {
            Self::I386 => i386::relax_got_with_padding(out, offset, kind, value, padding),
            Self::X32 if kind == Kind::RelaxGotPcNoPic => {
                x86_64::relax_got_x32(out, offset, kind, value)
            }
            Self::X32 | Self::X86_64 => {
                x86_64::relax_got_with_padding(out, offset, kind, value, padding)
            }
            Self::AArch64
            | Self::RiscV64
            | Self::RiscV32
            | Self::LoongArch64
            | Self::Ppc64
            | Self::Ppc64Be
            | Self::S390x
            | Self::Arm
            | Self::ArmBe
            | Self::M68k => Err(ApplyError::BadInstruction),
        }
    }

    /// Writes a GOT load classified [`Kind::GotRelax`], given the symbol's
    /// address and, in `values`, the GOT entry's address plus the addend
    /// ([`RelaxValues::got`]), the place and the GOT base.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when a field does not fit.
    #[inline(never)]
    pub fn relax_got_load(
        self,
        out: &mut [u8],
        offset: u64,
        r_type: u32,
        symbol: u64,
        values: RelaxValues,
    ) -> Result<(), ApplyError> {
        match self {
            Self::S390x => s390x::relax_got(out, offset, r_type, symbol, values),
            _ => Err(ApplyError::BadInstruction),
        }
    }

    /// Rewrites a relaxed TLS access.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] for unrecognized instruction sequences.
    pub fn relax_tls(
        self,
        out: &mut [u8],
        offset: u64,
        kind: Kind,
        r_type: u32,
        values: RelaxValues,
    ) -> Result<(), ApplyError> {
        match self {
            Self::I386 => i386::relax_tls(out, offset, kind, r_type, values),
            Self::X86_64 => x86_64::relax_tls(out, offset, kind, values),
            Self::X32 => x86_64::relax_tls_x32(out, offset, kind, values),
            Self::AArch64 => aarch64::relax_tls(out, offset, kind, r_type, values),
            // RISC-V and Arm sections are written by their own writers.
            Self::RiscV64 | Self::RiscV32 | Self::Arm | Self::ArmBe => {
                Err(ApplyError::BadInstruction)
            }
            // GNU ld relaxes no m68k TLS access, and neither does qld.
            Self::M68k => Err(ApplyError::BadInstruction),
            Self::LoongArch64 => loongarch::relax_tls(out, offset, kind, r_type, values),
            Self::Ppc64 => ppc64::relax_tls::<Little>(out, offset, kind, r_type, values),
            Self::Ppc64Be => ppc64::relax_tls::<Big>(out, offset, kind, r_type, values),
            Self::S390x => s390x::relax_tls(out, offset, kind, r_type, values),
        }
    }

    /// Size of the PLT header (`.plt` starts with it in a dynamic output).
    #[must_use]
    pub fn plt_header_size(self, flags: PltFlags) -> u64 {
        match self {
            Self::I386 => 16,
            Self::Arm | Self::ArmBe => arm::PLT_HEADER_SIZE,
            Self::X86_64 | Self::X32 => 16,
            Self::AArch64 => {
                let _ = flags;
                32
            }
            Self::RiscV64 | Self::RiscV32 => riscv::PLT_HEADER_SIZE,
            Self::LoongArch64 => loongarch::PLT_HEADER_SIZE,
            Self::Ppc64 => crate::arch::ppc64::GLINK_HEADER_SIZE,
            Self::Ppc64Be => ppc64_elfv1::GLINK_HEADER_SIZE,
            Self::S390x => s390x::PLT_HEADER_SIZE,
            Self::M68k => flags.m68k.entry_size(),
        }
    }

    /// Size of one `.plt` entry.
    #[must_use]
    pub fn plt_entry_size(self, flags: PltFlags) -> u64 {
        match self {
            Self::I386 => i386::PLT_ENTRY_SIZE,
            Self::Arm | Self::ArmBe => arm::plt_entry_size(flags),
            Self::X86_64 | Self::X32 => 16,
            Self::AArch64 => aarch64::plt_entry_size(flags),
            Self::RiscV64 | Self::RiscV32 => riscv::PLT_ENTRY_SIZE,
            Self::LoongArch64 => loongarch::PLT_ENTRY_SIZE,
            Self::Ppc64 => 4,
            // From PLT index 0x8000 on, 12 ([`Arch::plt_entries_size`]).
            Self::Ppc64Be => ppc64_elfv1::GLINK_ENTRY_SIZE,
            Self::S390x => s390x::PLT_ENTRY_SIZE,
            Self::M68k => flags.m68k.entry_size(),
        }
    }

    /// Size of one `.plt.got` entry.
    #[must_use]
    pub fn plt_got_entry_size(self, flags: PltFlags) -> u64 {
        match self {
            Self::I386 => {
                if flags.landing_pad {
                    i386::PLT_ENTRY_SIZE
                } else {
                    i386::PLT_GOT_ENTRY_SIZE
                }
            }
            Self::Arm | Self::ArmBe => arm::plt_entry_size(flags),
            Self::X86_64 | Self::X32 if flags.landing_pad => 16,
            Self::X86_64 | Self::X32 => 8,
            Self::AArch64 => aarch64::plt_entry_size(aarch64::plt_got_flags(flags)),
            Self::RiscV64 | Self::RiscV32 => riscv::PLT_ENTRY_SIZE,
            Self::LoongArch64 => loongarch::PLT_ENTRY_SIZE,
            Self::Ppc64 => ppc64::call_stub_size(flags),
            Self::Ppc64Be => ppc64_elfv1::call_stub_size(flags),
            // No `.plt.got` (see `uses_plt_got`).
            Self::S390x => s390x::PLT_ENTRY_SIZE,
            Self::M68k => flags.m68k.entry_size(),
        }
    }

    /// Alignment of `.plt`, `.plt.sec` and `.plt.got`: GNU ld aligns the
    /// s390x, Arm and m68k `.plt` to 4.
    #[must_use]
    pub fn plt_align(self) -> u64 {
        if matches!(self, Self::S390x | Self::Arm | Self::ArmBe | Self::M68k) {
            4
        } else {
            16
        }
    }

    /// Alignment of the part call stubs are in: as `align`, the part's own,
    /// or more for PowerPC64 `--plt-align`.
    #[must_use]
    pub fn stub_align(self, align: u64, flags: PltFlags) -> u64 {
        match self {
            Self::Ppc64 | Self::Ppc64Be => align.max(ppc64::stub_boundary(flags)),
            _ => align,
        }
    }

    /// Alignment of a static executable's `.plt`, which holds only IFUNC
    /// stubs: GNU ld's i386 stubs are 8 bytes and aligned to 8.
    #[must_use]
    pub fn iplt_align(self) -> u64 {
        match self {
            Self::I386 => 8,
            Self::S390x | Self::Arm | Self::ArmBe => 4,
            _ => 16,
        }
    }

    /// Size of an IFUNC stub in a static executable.
    #[must_use]
    pub fn iplt_entry_size(self, flags: PltFlags) -> u64 {
        match self {
            Self::I386 => i386::IPLT_ENTRY_SIZE,
            Self::Arm | Self::ArmBe => arm::plt_entry_size(flags),
            Self::X86_64 | Self::X32 => 16,
            Self::AArch64 => aarch64::plt_entry_size(flags),
            Self::RiscV64 | Self::RiscV32 => riscv::PLT_ENTRY_SIZE,
            Self::LoongArch64 => loongarch::PLT_ENTRY_SIZE,
            Self::Ppc64 => ppc64::call_stub_size(flags),
            Self::Ppc64Be => ppc64_elfv1::call_stub_size(flags),
            Self::S390x => s390x::PLT_ENTRY_SIZE,
            Self::M68k => flags.m68k.entry_size(),
        }
    }

    /// The value a lazy `.got.plt` slot holds before the dynamic linker
    /// binds it: the code that pushes the relocation index and jumps to the
    /// resolver.
    #[must_use]
    pub fn lazy_slot_value(self, plt: u64, entry: u64, flags: PltFlags) -> u64 {
        match self {
            Self::I386 => {
                // The `push` after the jump, or the whole entry with IBT.
                if flags.landing_pad {
                    entry
                } else {
                    entry.wrapping_add(6)
                }
            }
            // The `push` after the jump, or the whole entry with IBT.
            Self::X86_64 | Self::X32 if flags.landing_pad => entry,
            Self::X86_64 | Self::X32 => entry.wrapping_add(6),
            // The header pushes and jumps; entries do not. On LoongArch the
            // header finds the index from the entry's return address.
            Self::AArch64
            | Self::RiscV64
            | Self::RiscV32
            | Self::LoongArch64
            | Self::Arm
            | Self::ArmBe => plt,
            // The dynamic linker points every slot at its lazy entry.
            Self::Ppc64 | Self::Ppc64Be => 0,
            // The second half of the entry.
            Self::S390x => entry.wrapping_add(crate::arch::s390x::PLT_LAZY_OFFSET),
            // The `move.l #offset,-(%sp)` after the jump.
            Self::M68k => entry.wrapping_add(flags.m68k.lazy_offset()),
        }
    }

    /// Writes the PLT header at address `plt`, which jumps to the resolver
    /// through `.got.plt` (at `got_plt`).
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when out of range.
    pub fn write_plt_header(
        self,
        out: &mut [u8],
        plt: u64,
        got_plt: u64,
        flags: PltFlags,
    ) -> Result<(), ApplyError> {
        match self {
            Self::I386 => i386::write_plt_header(out, got_plt, flags.pic),
            Self::Arm | Self::ArmBe => arm::write_plt_header(out, plt, got_plt),
            Self::X86_64 | Self::X32 => x86_64::write_plt_header(out, plt, got_plt),
            Self::AArch64 => aarch64::write_plt_header(out, plt, got_plt, flags),
            Self::RiscV64 | Self::RiscV32 if flags.landing_pad => {
                riscv::write_landing_plt_header(out, plt, got_plt, self.kind().word_size())
            }
            Self::RiscV64 | Self::RiscV32 => {
                riscv::write_plt_header(out, plt, got_plt, self.kind().word_size())
            }
            Self::LoongArch64 => loongarch::write_plt_header(out, plt, got_plt),
            Self::Ppc64 => ppc64::write_plt_header::<Little>(out, plt, got_plt),
            Self::Ppc64Be => ppc64_elfv1::write_glink_header(out, plt, got_plt),
            // `got_plt` is the GOT pointer on s390x (see `write_plt`).
            Self::S390x => s390x::write_plt_header(out, plt, got_plt),
            Self::M68k => m68k::write_plt_header(out, plt, got_plt, flags.m68k),
        }
    }

    /// Writes `.plt` entry `index` at `entry`, which jumps through its
    /// `.got.plt` slot at `slot`.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when out of range.
    pub fn write_plt_entry(
        self,
        out: &mut [u8],
        entry: u64,
        slot: u64,
        index: u32,
        plt: u64,
        flags: PltFlags,
    ) -> Result<(), ApplyError> {
        match self {
            Self::I386 => {
                // `.got.plt` slot `index` follows the three reserved words,
                // which start at the GOT base.
                let got = slot.wrapping_sub(u64::from(index).wrapping_add(3).wrapping_mul(4));
                i386::write_plt_entry(
                    out,
                    entry,
                    slot,
                    index,
                    plt,
                    got,
                    flags.pic,
                    flags.landing_pad,
                )
            }
            Self::Arm | Self::ArmBe => arm::write_plt_entry(out, entry, slot, flags.long),
            Self::X86_64 | Self::X32 => {
                x86_64::write_plt_entry(out, entry, slot, index, plt, flags.landing_pad)
            }
            Self::AArch64 => aarch64::write_plt_entry(out, entry, slot, flags),
            Self::RiscV64 | Self::RiscV32 if flags.landing_pad => {
                riscv::write_landing_plt_entry(out, entry, slot, self.kind().word_size())
            }
            Self::RiscV64 | Self::RiscV32 => {
                riscv::write_plt_entry(out, entry, slot, self.kind().word_size())
            }
            Self::LoongArch64 => loongarch::write_plt_entry(out, entry, slot),
            Self::Ppc64 => ppc64::write_plt_entry::<Little>(out, entry, plt),
            Self::Ppc64Be => ppc64_elfv1::write_glink_entry(out, entry, plt, u64::from(index)),
            Self::S390x => s390x::write_plt_entry(out, entry, slot, index, plt),
            Self::M68k => m68k::write_plt_entry(out, entry, slot, index, plt, flags.m68k),
        }
    }

    /// Writes a `.plt.sec` or `.plt.got` entry at `entry` that jumps through
    /// the GOT word at `slot`. `got_base` is the GOT base
    /// ([`crate::elf::values::Addresses::got_base`]), from which PowerPC64
    /// stubs address the slot.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when out of range.
    pub fn write_plt_jump(
        self,
        out: &mut [u8],
        entry: u64,
        slot: u64,
        flags: PltFlags,
        got_base: u64,
    ) -> Result<(), ApplyError> {
        match self {
            Self::I386 => i386::write_plt_jump(out, slot, got_base, flags.pic, flags.landing_pad),
            Self::Arm | Self::ArmBe => arm::write_plt_entry(out, entry, slot, flags.long),
            Self::X86_64 | Self::X32 => x86_64::write_plt_jump(out, entry, slot, flags.landing_pad),
            Self::AArch64 => {
                aarch64::write_plt_entry(out, entry, slot, aarch64::plt_got_flags(flags))
            }
            Self::RiscV64 | Self::RiscV32 if flags.landing_pad => {
                riscv::write_landing_plt_entry(out, entry, slot, self.kind().word_size())
            }
            Self::RiscV64 | Self::RiscV32 => {
                riscv::write_plt_entry(out, entry, slot, self.kind().word_size())
            }
            Self::LoongArch64 => loongarch::write_plt_entry(out, entry, slot),
            Self::Ppc64 => ppc64::write_stub(out, entry, slot, got_base, flags),
            Self::Ppc64Be => ppc64_elfv1::write_stub(out, entry, slot, got_base, flags),
            // No `.plt.sec` or `.plt.got`.
            Self::S390x | Self::M68k => Err(ApplyError::BadInstruction),
        }
    }

    /// Writes an IFUNC stub at `stub` that jumps through the GOT slot at
    /// `slot_address`; `got_base` as for [`Arch::write_plt_jump`].
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when out of range.
    pub fn write_iplt(
        self,
        out: &mut [u8],
        stub: u64,
        slot_address: u64,
        flags: PltFlags,
        got_base: u64,
    ) -> Result<(), ApplyError> {
        match self {
            Self::I386 => i386::write_iplt(out, slot_address, got_base, flags.pic),
            Self::Arm | Self::ArmBe => arm::write_plt_entry(out, stub, slot_address, flags.long),
            Self::X86_64 | Self::X32 => x86_64::write_iplt(out, stub, slot_address),
            // GNU ld writes IFUNC stubs as ordinary PLT entries, landing
            // pad and authentication included.
            Self::AArch64 => aarch64::write_plt_entry(out, stub, slot_address, flags),
            Self::RiscV64 | Self::RiscV32 if flags.landing_pad => {
                riscv::write_landing_plt_entry(out, stub, slot_address, self.kind().word_size())
            }
            Self::RiscV64 | Self::RiscV32 => {
                riscv::write_plt_entry(out, stub, slot_address, self.kind().word_size())
            }
            Self::LoongArch64 => loongarch::write_plt_entry(out, stub, slot_address),
            Self::Ppc64 => ppc64::write_stub(out, stub, slot_address, got_base, flags),
            Self::Ppc64Be => ppc64_elfv1::write_stub(out, stub, slot_address, got_base, flags),
            Self::S390x => s390x::write_iplt(out, stub, slot_address),
            // No IFUNC on m68k: there is no `R_68K_IRELATIVE`.
            Self::M68k => Err(ApplyError::BadInstruction),
        }
    }

    /// Size of a global entry stub, the address of a function reached
    /// through the PLT where the call stub cannot be: PowerPC64 ELFv2,
    /// whose call stubs need the caller's TOC pointer. 0 elsewhere.
    #[must_use]
    pub fn global_entry_size(self) -> u64 {
        match self {
            Self::Ppc64 => crate::arch::ppc64::GLOBAL_ENTRY_STUB_SIZE,
            _ => 0,
        }
    }

    /// Writes the global entry stub at `stub`, which jumps through the PLT
    /// word at `slot` ([`Arch::global_entry_size`]).
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when out of range, or without such stubs.
    pub fn write_global_entry(
        self,
        out: &mut [u8],
        stub: u64,
        slot: u64,
    ) -> Result<(), ApplyError> {
        match self {
            Self::Ppc64 => ppc64::write_global_entry::<Little>(out, stub, slot),
            _ => Err(ApplyError::BadInstruction),
        }
    }

    /// Whether PC-relative relocation `class` takes the address of its
    /// target rather than branching to it, where the two differ for a
    /// function reached through the PLT: PowerPC64's call stubs are no
    /// function addresses.
    #[must_use]
    pub fn takes_address(self, class: Class) -> bool {
        use crate::arch::ppc64::Field;
        matches!(self, Self::Ppc64 | Self::Ppc64Be)
            && !matches!(class.width, Width::Ppc(Field::Rel24 | Field::Rel14))
    }

    /// Replaces a branch to an undefined weak symbol, which has no address
    /// to branch to, with the instruction GNU ld writes there (AArch64: a
    /// `nop`; LoongArch: a branch to itself, since address 0 is out of
    /// reach). Returns `false` when the architecture keeps the branch.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when the instruction is outside the section.
    pub fn nop_undefined_branch(
        self,
        out: &mut [u8],
        offset: u64,
        r_type: u32,
    ) -> Result<bool, ApplyError> {
        match self {
            Self::I386 | Self::S390x | Self::Arm | Self::ArmBe | Self::M68k => Ok(false),
            // Arm undefined weak branches are written by `arm::apply`.
            Self::X86_64 | Self::X32 | Self::RiscV64 | Self::RiscV32 => Ok(false),
            Self::LoongArch64 => loongarch::undefined_weak_branch(out, offset, r_type),
            Self::AArch64 => aarch64::nop_undefined_branch(out, offset, r_type),
            Self::Ppc64 => ppc64::nop_undefined_branch::<Little>(out, offset, r_type),
            Self::Ppc64Be => ppc64::nop_undefined_branch::<Big>(out, offset, r_type),
        }
    }

    /// Fills `out` with no-op instructions, as the architecture's default
    /// fill does for gaps in executable sections.
    pub fn write_nops(self, out: &mut [u8]) {
        match self {
            Self::I386 => x86_64::write_nops(out),
            // GNU ld fills gaps in Arm code with zeros: no one instruction
            // is a `nop` in both A32 and Thumb.
            Self::Arm | Self::ArmBe => out.fill(0),
            // GNU ld's m68k backend pads with zeros, as vlink does; only its
            // built-in scripts name a fill, which `-r` output follows.
            Self::M68k => out.fill(0),
            Self::X86_64 | Self::X32 => x86_64::write_nops(out),
            Self::AArch64 => aarch64::write_nops(out),
            Self::RiscV64 | Self::RiscV32 => riscv::write_nops(out),
            Self::LoongArch64 => loongarch::write_nops(out),
            Self::Ppc64 => ppc64::write_nops::<Little>(out),
            Self::Ppc64Be => ppc64::write_nops::<Big>(out),
            Self::S390x => s390x::write_nops(out),
        }
    }
}

fn slot<const N: usize>(out: &mut [u8], at: u64) -> Result<&mut [u8; N], ApplyError> {
    let start = usize::try_from(at).map_err(|_| ApplyError::OutOfBounds)?;
    out.get_mut(start..)
        .and_then(|rest| rest.first_chunk_mut::<N>())
        .ok_or(ApplyError::OutOfBounds)
}

/// Writes `value` into the field of width `width` at `offset`, checking that
/// it fits, in little-endian byte order ([`write_value_as`]).
///
/// # Errors
///
/// [`ApplyError::Overflow`] or [`ApplyError::OutOfBounds`].
pub fn write_value(
    out: &mut [u8],
    offset: u64,
    width: Width,
    value: u64,
) -> Result<(), ApplyError> {
    write_value_as::<crate::elf::read::Little>(out, offset, width, value)
}

/// Writes `value` into the field of width `width` at `offset`, checking that
/// it fits. Data fields are stored in byte order `E`; instruction fields
/// in their architecture's.
///
/// # Errors
///
/// [`ApplyError::Overflow`] or [`ApplyError::OutOfBounds`].
pub fn write_value_as<E: crate::elf::read::Endian>(
    out: &mut [u8],
    offset: u64,
    width: Width,
    value: u64,
) -> Result<(), ApplyError> {
    let signed = value as i64;
    match width {
        Width::None => {}
        Width::W64 => *slot::<8>(out, offset)? = E::put_u64(value),
        Width::U32 => {
            let v = u32::try_from(value).map_err(|_| ApplyError::Overflow)?;
            *slot::<4>(out, offset)? = E::put_u32(v);
        }
        Width::I32 => {
            let v = i32::try_from(signed).map_err(|_| ApplyError::Overflow)?;
            *slot::<4>(out, offset)? = E::put_u32(v as u32);
        }
        Width::Any32 => {
            if i32::try_from(signed).is_err() && u32::try_from(value).is_err() {
                return Err(ApplyError::Overflow);
            }
            *slot::<4>(out, offset)? = E::put_u32(value as u32);
        }
        Width::Any16 => {
            if i16::try_from(signed).is_err() && u16::try_from(value).is_err() {
                return Err(ApplyError::Overflow);
            }
            *slot::<2>(out, offset)? = E::put_u16(value as u16);
        }
        Width::I16 => {
            let v = i16::try_from(signed).map_err(|_| ApplyError::Overflow)?;
            *slot::<2>(out, offset)? = E::put_u16(v as u16);
        }
        Width::Any8 => {
            if i8::try_from(signed).is_err() && u8::try_from(value).is_err() {
                return Err(ApplyError::Overflow);
            }
            *slot::<1>(out, offset)? = [value as u8];
        }
        Width::I8 => {
            let v = i8::try_from(signed).map_err(|_| ApplyError::Overflow)?;
            *slot::<1>(out, offset)? = [v as u8];
        }
        Width::RiscV(field) => riscv::write_field(out, offset, field, value)?,
        Width::Field(field) => {
            if field.bytes() == 2 {
                let word = slot::<2>(out, offset)?;
                let encoded = field
                    .encode(u32::from(u16::from_le_bytes(*word)), signed)
                    .map_err(|_| ApplyError::Overflow)?;
                *word = (encoded as u16).to_le_bytes();
            } else {
                let word = slot::<4>(out, offset)?;
                let encoded = field
                    .encode(u32::from_le_bytes(*word), signed)
                    .map_err(|_| ApplyError::Overflow)?;
                *word = encoded.to_le_bytes();
            }
        }
        Width::LoongArch(field) => loongarch::write_field(out, offset, field, value)?,
        Width::Ppc(field) => write_ppc64::<E>(out, offset, field, signed)?,
        Width::S390(field) => s390x::write_field(out, offset, field, value)?,
        Width::Arm(field) => write_arm::<E>(out, offset, field, signed)?,
    }
    Ok(())
}

/// Writes Arm field `field` at `offset`. Out of line, so that
/// [`write_value`] stays small for the other architectures.
#[inline(never)]
fn write_arm<E: crate::elf::read::Endian>(
    out: &mut [u8],
    offset: u64,
    field: crate::arch::arm::Field,
    value: i64,
) -> Result<(), ApplyError> {
    let order = crate::arch::arm::Order::new(E::ENDIANNESS == crate::target::Endianness::Big);
    let at = usize::try_from(offset).map_err(|_| ApplyError::OutOfBounds)?;
    let insn = field
        .read_as(out, at, order)
        .ok_or(ApplyError::OutOfBounds)?;
    let encoded = field
        .encode(insn, value)
        .map_err(|_| ApplyError::Overflow)?;
    field
        .write_as(out, at, encoded, order)
        .ok_or(ApplyError::OutOfBounds)
}

/// Writes PowerPC64 field `field` at `offset`. Out of line, so that
/// [`write_value`] stays small for the other architectures.
#[inline(never)]
fn write_ppc64<E: crate::elf::read::Endian>(
    out: &mut [u8],
    offset: u64,
    field: crate::arch::ppc64::Field,
    value: i64,
) -> Result<(), ApplyError> {
    use crate::arch::ppc64::EncodeError;
    let error = |e: EncodeError| match e {
        EncodeError::Overflow => ApplyError::Overflow,
        EncodeError::BadInstruction => ApplyError::BadInstruction,
    };
    if field == crate::arch::ppc64::Field::PcrelOpt {
        // Rewrites two instructions, `value` bytes apart.
        return ppc64::relax_pcrel_opt::<E>(out, offset, value);
    }
    match field.bytes() {
        2 => {
            let half = slot::<2>(out, offset)?;
            *half = E::put_u16(field.encode16(E::u16(*half), value).map_err(error)?);
        }
        8 => {
            let words = slot::<8>(out, offset)?;
            let (prefix, suffix) = words.split_at_mut(4);
            let old = (u64::from(E::u32([prefix[0], prefix[1], prefix[2], prefix[3]])) << 32)
                | u64::from(E::u32([suffix[0], suffix[1], suffix[2], suffix[3]]));
            let encoded = field.encode64(old, value).map_err(error)?;
            prefix.copy_from_slice(&E::put_u32((encoded >> 32) as u32));
            suffix.copy_from_slice(&E::put_u32(encoded as u32));
        }
        _ => {
            // A field that rewrites the instruction but is named by a
            // relocation on its low halfword starts `d_offset` earlier.
            let offset = if field.rewrites_from_half() {
                offset.wrapping_sub(crate::arch::ppc64::d_offset::<E>())
            } else {
                offset
            };
            let word = slot::<4>(out, offset)?;
            *word = E::put_u32(field.encode32(E::u32(*word), value).map_err(error)?);
        }
    }
    Ok(())
}

/// Adds `delta` to the field of width `width` at `offset`, wrapping as the
/// label-difference relocations do ([`Kind::Add`]; [`Kind::Sub`] passes
/// the negated value), in little-endian byte order ([`add_value_as`]).
///
/// # Errors
///
/// [`ApplyError::OutOfBounds`], or [`ApplyError::BadInstruction`] for a
/// width that is not data.
pub fn add_value(out: &mut [u8], offset: u64, width: Width, delta: u64) -> Result<(), ApplyError> {
    add_value_as::<crate::elf::read::Little>(out, offset, width, delta)
}

/// [`add_value`] for data fields in byte order `E`.
///
/// # Errors
///
/// [`ApplyError::OutOfBounds`], or [`ApplyError::BadInstruction`] for a
/// width that is not data.
pub fn add_value_as<E: crate::elf::read::Endian>(
    out: &mut [u8],
    offset: u64,
    width: Width,
    delta: u64,
) -> Result<(), ApplyError> {
    match width {
        Width::W64 => {
            let word = slot::<8>(out, offset)?;
            *word = E::put_u64(E::u64(*word).wrapping_add(delta));
        }
        Width::U32 | Width::I32 | Width::Any32 => {
            let word = slot::<4>(out, offset)?;
            *word = E::put_u32(E::u32(*word).wrapping_add(delta as u32));
        }
        Width::Any16 | Width::I16 => {
            let word = slot::<2>(out, offset)?;
            *word = E::put_u16(E::u16(*word).wrapping_add(delta as u16));
        }
        Width::Any8 | Width::I8 => {
            let [byte] = slot::<1>(out, offset)?;
            *byte = byte.wrapping_add(delta as u8);
        }
        Width::LoongArch(field) => loongarch::add_field(out, offset, field, delta)?,
        Width::None
        | Width::Field(_)
        | Width::RiscV(_)
        | Width::Ppc(_)
        | Width::S390(_)
        | Width::Arm(_) => {
            return Err(ApplyError::BadInstruction);
        }
    }
    Ok(())
}

/// Runs `$body` for every relocation of `$relocations` (the
/// [`Relocations`](crate::elf::read::Relocations) of one section, whose
/// contents are `$data`), with `$rel` bound to it, as a `for` loop does
/// (`continue` and `break` work).
///
/// `SHT_REL` relocations get the addend stored in the field they patch
/// ([`Arch::implicit_addend`]). On architectures that [`Arch::annotates`],
/// `$rel` is [`Arch::annotate`]d with the relocation that follows it. Each
/// choice is made once, and the body is expanded into one loop per case,
/// so an architecture pays per relocation only for what it uses.
///
/// With a second name, `|rel, annotated|`, the body also gets a `bool`
/// that is a constant in each of those loops: `true` in the one for
/// architectures that annotate. Work only they need (LoongArch's linker
/// relaxation edits in the writer) is tested against it first, so the
/// compiler drops it from the other loops instead of testing for it on
/// every relocation.
macro_rules! for_each_relocation {
    ($arch:expr, $relocations:expr, $data:expr, |$rel:ident| $body:block) => {
        $crate::elf::arch::for_each_relocation!($arch, $relocations, $data, |$rel, _annotated| {
            $body
        })
    };
    ($arch:expr, $relocations:expr, $data:expr, |$rel:ident, $annotated:ident| $body:block) => {{
        let arch: $crate::elf::arch::Arch = $arch;
        match $relocations {
            $crate::elf::read::Relocations::Rela(relas) => {
                if arch.annotates() {
                    let mut relocations = relas.iter().peekable();
                    while let Some(current) = relocations.next() {
                        let $rel = arch.annotate(current, relocations.peek());
                        let $annotated = true;
                        $body
                    }
                } else {
                    for $rel in relas.iter() {
                        let $annotated = false;
                        $body
                    }
                }
            }
            $crate::elf::read::Relocations::Rel(rels) => {
                let data: &[u8] = $data;
                for current in rels.iter() {
                    let $rel = $crate::elf::read::Relocation {
                        addend: arch.implicit_addend(current.r_type, data, current.offset),
                        ..current
                    };
                    let $annotated = false;
                    $body
                }
            }
        }
    }};
}
pub(crate) use for_each_relocation;

/// The byte width of a relocation field.
#[must_use]
pub fn width_bytes(width: Width) -> usize {
    match width {
        Width::None => 0,
        Width::W64 => 8,
        Width::U32 | Width::I32 | Width::Any32 => 4,
        Width::Any16 | Width::I16 => 2,
        Width::Any8 | Width::I8 => 1,
        Width::Field(field) => field.bytes(),
        Width::RiscV(field) => field.bytes(),
        Width::LoongArch(field) => field.bytes(),
        Width::Ppc(field) => field.bytes(),
        Width::S390(field) => field.bytes(),
        Width::Arm(field) => field.bytes(),
    }
}
