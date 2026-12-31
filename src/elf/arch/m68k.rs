//! Motorola 68000 (`EM_68K`, ELF32 big-endian) relocations and PLT.
//!
//! **Workstream W55.** The backend serves two outputs: AmigaOS Hunk load
//! files ([`crate::hunk`]), which need only the absolute and PC-relative
//! fields, and Linux ELF (`m68kelf`), static or dynamic.
//!
//! Every field is a plain big-endian data field, so
//! [`super::write_value_as`] writes all of them; there are no instruction
//! encodings to rewrite and, as in GNU ld, no relaxation of any kind (no
//! GOT relaxation, no TLS transitions, no range-extension stubs: a `bsr.w`
//! that cannot reach is an overflow error). Displacements are measured
//! from the field itself (`S + A - P`), which is how GAS and vasm emit
//! their addends, so the shared `S + A - P` computation applies unchanged.
//!
//! Relocations are `SHT_RELA` on m68k, as in the psABI, so no addend is
//! read from the field being patched.
//!
//! **The GOT pointer** is `_GLOBAL_OFFSET_TABLE_`, the start of
//! `.got.plt`, which PIC code keeps in `%a5`. Its three reserved words
//! are `_DYNAMIC`, the link map and the resolver, as on i386. The
//! `GOT*O`, `TLS_GD*`, `TLS_LDM*` and `TLS_IE*` fields hold the offset of
//! a GOT entry from that pointer (`move.l foo@GOT(%a5),%a0`); `GOT32/16/8`
//! are the PC-relative address of the entry, except against
//! `_GLOBAL_OFFSET_TABLE_` itself, where they are the PC-relative address
//! of the table (`lea (_GLOBAL_OFFSET_TABLE_@GOTPC,%pc),%a5`:
//! [`got_pointer`]). With `--got=negative` or `--got=multigot` an object's
//! GOT pointer is not `_GLOBAL_OFFSET_TABLE_` but a point inside the
//! entries it uses ([`super::m68k_got`]).
//!
//! **The PLT** has GNU ld's four forms ([`PltForm`]), all PC-relative, so
//! that one form serves executables and shared objects: the 68020's, whose
//! memory-indirect `jmp` CPU32 and ColdFire processors lack, and one each
//! for CPU32, ColdFire ISA B and ColdFire ISA C. The merged `e_flags` of
//! the inputs choose ([`plt_form`]).
//!
//! **`e_flags`** name the processor an object was assembled for. The
//! output's are merged as GNU ld merges them, and objects no processor
//! runs together (CPU32 code with ColdFire code) are refused
//! ([`merge_flags`]).
//!
//! **TLS** follows glibc's m68k layout: the thread pointer is 0x7000 past
//! the start of the executable's TLS block and `@tldo` offsets are biased
//! by 0x8000 ([`TP_OFFSET`], [`DTV_OFFSET`]). General-dynamic,
//! local-dynamic and initial-exec accesses always go through the GOT
//! entries their relocations name; in an executable the entries are
//! filled in at link time (module 1, the offsets), as GNU ld does.
//!
//! **IFUNC** does not exist on m68k: the psABI has no `R_68K_IRELATIVE`
//! and glibc's m68k port has no IFUNC support, so there is nothing to
//! write (see `docs/compatibility.md`).

#![deny(clippy::arithmetic_side_effects)]

use super::{ApplyError, Class, ClassifyContext, ClassifyError, GotKind, Kind, Width};

/// Declares the relocation type constants and their name lookup.
macro_rules! m68k_relocations {
    ($($name:ident = $value:expr,)*) => {
        $(
            #[doc = concat!("Relocation type `", stringify!($name), "`.")]
            pub const $name: u32 = $value;
        )*

        /// Returns the name of an m68k relocation type `r_type`, as
        /// `readelf` prints it.
        #[must_use]
        pub fn reloc_name(r_type: u32) -> Option<&'static str> {
            match r_type {
                $($name => Some(stringify!($name)),)*
                _ => None,
            }
        }
    };
}

m68k_relocations! {
    R_68K_NONE = 0,
    R_68K_32 = 1,
    R_68K_16 = 2,
    R_68K_8 = 3,
    R_68K_PC32 = 4,
    R_68K_PC16 = 5,
    R_68K_PC8 = 6,
    R_68K_GOT32 = 7,
    R_68K_GOT16 = 8,
    R_68K_GOT8 = 9,
    R_68K_GOT32O = 10,
    R_68K_GOT16O = 11,
    R_68K_GOT8O = 12,
    R_68K_PLT32 = 13,
    R_68K_PLT16 = 14,
    R_68K_PLT8 = 15,
    R_68K_PLT32O = 16,
    R_68K_PLT16O = 17,
    R_68K_PLT8O = 18,
    R_68K_COPY = 19,
    R_68K_GLOB_DAT = 20,
    R_68K_JMP_SLOT = 21,
    R_68K_RELATIVE = 22,
    R_68K_GNU_VTINHERIT = 23,
    R_68K_GNU_VTENTRY = 24,
    R_68K_TLS_GD32 = 25,
    R_68K_TLS_GD16 = 26,
    R_68K_TLS_GD8 = 27,
    R_68K_TLS_LDM32 = 28,
    R_68K_TLS_LDM16 = 29,
    R_68K_TLS_LDM8 = 30,
    R_68K_TLS_LDO32 = 31,
    R_68K_TLS_LDO16 = 32,
    R_68K_TLS_LDO8 = 33,
    R_68K_TLS_IE32 = 34,
    R_68K_TLS_IE16 = 35,
    R_68K_TLS_IE8 = 36,
    R_68K_TLS_LE32 = 37,
    R_68K_TLS_LE16 = 38,
    R_68K_TLS_LE8 = 39,
    R_68K_TLS_DTPMOD32 = 40,
    R_68K_TLS_DTPREL32 = 41,
    R_68K_TLS_TPREL32 = 42,
    // Not ELF: base-relative fields of AmigaOS Hunk objects, which
    // [`crate::hunk::object`] reads and only Hunk output links.
    R_HUNK_DREL32 = 240,
    R_HUNK_DREL16 = 241,
    R_HUNK_DREL8 = 242,
}

/// Alignment of `.plt`: GNU ld's default `plt_alignment` of 2².
pub const PLT_ALIGN: u64 = 4;

/// Size of an `Elf32_Rela`, the unit of the offset a PLT entry pushes.
const RELA_SIZE: u32 = 12;

/// Where the thread pointer is, from the start of the executable's TLS
/// block (glibc's `TLS_TP_OFFSET`, GNU ld's `tpoff_base`).
pub const TP_OFFSET: u64 = 0x7000;

/// The bias of `@tldo` values and of the offsets in general-dynamic GOT
/// entries (glibc's `TLS_DTV_OFFSET`, GNU ld's `dtpoff_base`).
pub const DTV_OFFSET: u64 = 0x8000;

/// `EF_M68K_CPU32`: the object is CPU32 code.
const EF_M68K_CPU32: u32 = 0x0081_0000;
/// `EF_M68K_M68000`: the object is plain 68000 code.
const EF_M68K_M68000: u32 = 0x0100_0000;
/// `EF_M68K_CFV4E`: ColdFire V4e code.
const EF_M68K_CFV4E: u32 = 0x0000_8000;
/// `EF_M68K_FIDO`: Fido code.
const EF_M68K_FIDO: u32 = 0x0200_0000;
/// `EF_M68K_ARCH_MASK`: the bits that name a processor family.
const EF_M68K_ARCH_MASK: u32 = EF_M68K_M68000 | EF_M68K_CPU32 | EF_M68K_CFV4E | EF_M68K_FIDO;
/// `EF_M68K_CF_ISA_MASK`: the ColdFire instruction set, when no 680x0
/// architecture bit is set.
const EF_M68K_CF_ISA_MASK: u32 = 0x0f;
/// `EF_M68K_CF_MAC_MASK`: the ColdFire multiply-accumulate unit.
const EF_M68K_CF_MAC_MASK: u32 = 0x30;
/// `EF_M68K_CF_MAC`: the plain one; the other values are kinds of EMAC.
const EF_M68K_CF_MAC: u32 = 0x10;

/// The ColdFire instruction set revisions, which are not a sequence: ISA B
/// and ISA C both extend ISA A, and not each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Isa {
    A,
    APlus,
    B,
    C,
}

/// The processor family an object's `e_flags` name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    /// No processor in particular: GAS leaves the flags 0 for the 68020
    /// and up.
    Any,
    M68000,
    Cpu32,
    Fido,
    ColdFire(Isa),
}

impl Family {
    fn of(e_flags: u32) -> Self {
        match e_flags & EF_M68K_ARCH_MASK {
            EF_M68K_M68000 => return Self::M68000,
            EF_M68K_CPU32 => return Self::Cpu32,
            EF_M68K_FIDO => return Self::Fido,
            _ => {}
        }
        match e_flags & EF_M68K_CF_ISA_MASK {
            1 | 2 => Self::ColdFire(Isa::A),
            3 => Self::ColdFire(Isa::APlus),
            4 | 5 => Self::ColdFire(Isa::B),
            6 | 7 => Self::ColdFire(Isa::C),
            // ColdFire V4e is ISA B.
            _ if e_flags & EF_M68K_CFV4E != 0 => Self::ColdFire(Isa::B),
            _ => Self::Any,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Any => "680x0",
            Self::M68000 => "68000",
            Self::Cpu32 => "CPU32",
            Self::Fido => "Fido",
            Self::ColdFire(Isa::A) => "ColdFire ISA A",
            Self::ColdFire(Isa::APlus) => "ColdFire ISA A+",
            Self::ColdFire(Isa::B) => "ColdFire ISA B",
            Self::ColdFire(Isa::C) => "ColdFire ISA C",
        }
    }
}

/// The processor an object's `e_flags` name, for messages.
#[must_use]
pub fn cpu_name(e_flags: u32) -> &'static str {
    Family::of(e_flags).name()
}

/// The `e_flags` of an output with the code of objects whose flags are
/// `out` and `new`, or `None` when no processor runs both.
///
/// The rules are GNU ld's (`bfd_m68k_compatible` in `cpu-m68k.c` and
/// `elf32_m68k_merge_private_bfd_data`): flags of 0 go with everything,
/// CPU32 and Fido code together is Fido code, the higher ColdFire ISA
/// number wins, and the other bits are collected.
#[must_use]
pub fn merge_flags(out: u32, new: u32) -> Option<u32> {
    let (a, b) = (Family::of(out), Family::of(new));
    let compatible = match (a, b) {
        (Family::Any, _) | (_, Family::Any) => true,
        (Family::Cpu32 | Family::Fido, Family::Cpu32 | Family::Fido) => true,
        (Family::ColdFire(x), Family::ColdFire(y)) => {
            let (x_mac, y_mac) = (out & EF_M68K_CF_MAC_MASK, new & EF_M68K_CF_MAC_MASK);
            let macs =
                x_mac == 0 || y_mac == 0 || (x_mac == EF_M68K_CF_MAC) == (y_mac == EF_M68K_CF_MAC);
            macs && !matches!(
                (x, y),
                (Isa::APlus | Isa::C, Isa::B) | (Isa::B, Isa::APlus | Isa::C)
            )
        }
        _ => a == b,
    };
    if !compatible {
        return None;
    }
    if matches!(
        (a, b),
        (Family::Cpu32, Family::Fido) | (Family::Fido, Family::Cpu32)
    ) {
        return Some(EF_M68K_FIDO);
    }
    let isa = (out & EF_M68K_CF_ISA_MASK).max(new & EF_M68K_CF_ISA_MASK);
    Some(((out | new) & !EF_M68K_CF_ISA_MASK) | isa)
}

/// Merges the `e_flags` of the link's objects, in order: the output's
/// flags, and for each object that cannot be linked with those before it
/// its index in `flags` and the flags merged up to there.
#[must_use]
pub fn merge_all(flags: impl Iterator<Item = u32>) -> (u32, Vec<(usize, u32)>) {
    let mut out = 0;
    let mut conflicts = Vec::new();
    for (index, new) in flags.enumerate() {
        match merge_flags(out, new) {
            Some(merged) => out = merged,
            None => conflicts.push((index, out)),
        }
    }
    (out, conflicts)
}

/// The shape of the PLT, one of the four in GNU ld's `elf32-m68k.c`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PltForm {
    /// The 68020's: 20-byte entries that jump through memory
    /// (`jmp ([%pc,slot])`).
    #[default]
    M68020,
    /// CPU32's, which loads `%a1` with a 32-bit PC displacement.
    Cpu32,
    /// ColdFire ISA B's: a 32-bit displacement goes through `%d0`.
    IsaB,
    /// ColdFire ISA C's: as ISA B's, but the lazy half calls the header
    /// (`bsr.l`), which overwrites the return address.
    IsaC,
}

impl PltForm {
    /// Size of a `.plt` entry, and of the PLT header.
    #[must_use]
    pub fn entry_size(self) -> u64 {
        match self {
            Self::M68020 => 20,
            Self::Cpu32 | Self::IsaB | Self::IsaC => 24,
        }
    }

    /// Offset in a PLT entry of the lazy-binding half
    /// (`move.l #offset,-(%sp)`), which the entry's `.got.plt` slot points
    /// at until the symbol is bound (GNU ld's `symbol_resolve_entry`).
    #[must_use]
    pub fn lazy_offset(self) -> u64 {
        match self {
            Self::M68020 => 8,
            Self::Cpu32 => 10,
            Self::IsaB | Self::IsaC => 12,
        }
    }
}

/// The PLT form for an output with `e_flags`.
///
/// Fido executes CPU32 code and not the 68020's memory-indirect `jmp`, so
/// it gets the CPU32 form (GNU ld gives it the 68020 one, which it cannot
/// run). GNU ld has no form for ColdFire ISA A and A+, which have no
/// 32-bit branch, and gives them the 68020 one; see [`has_no_plt_form`].
#[must_use]
pub fn plt_form(e_flags: u32) -> PltForm {
    match Family::of(e_flags) {
        Family::Any | Family::M68000 => PltForm::M68020,
        Family::Cpu32 | Family::Fido => PltForm::Cpu32,
        Family::ColdFire(Isa::A | Isa::APlus) => PltForm::M68020,
        Family::ColdFire(Isa::B) => PltForm::IsaB,
        Family::ColdFire(Isa::C) => PltForm::IsaC,
    }
}

/// Whether an output with `e_flags` runs on processors that no PLT form
/// serves: the 68020 form GNU ld (and qld) writes for ColdFire ISA A and
/// A+ is not valid code there.
#[must_use]
pub fn has_no_plt_form(e_flags: u32) -> bool {
    matches!(Family::of(e_flags), Family::ColdFire(Isa::A | Isa::APlus))
}

/// A classification with no GOT entry.
const fn class(kind: Kind, width: Width) -> Class {
    Class::new(kind, width)
}

/// A classification that reads GOT entry `slot`.
const fn got(kind: Kind, width: Width, slot: GotKind) -> Class {
    Class::new(kind, width).through(slot)
}

/// Whether `r_type` is a call that goes through the PLT when its symbol is
/// preemptible (`jbsr foo@PLTPC`), or names that PLT entry
/// (`R_68K_PLT*O`). `R_68K_PC*` are not: the same types
/// load addresses (`lea foo(%pc),%a0`).
#[must_use]
pub fn is_branch(r_type: u32) -> bool {
    matches!(
        r_type,
        R_68K_PLT32 | R_68K_PLT16 | R_68K_PLT8 | R_68K_PLT32O | R_68K_PLT16O | R_68K_PLT8O
    )
}

/// The classification of a relocation against `_GLOBAL_OFFSET_TABLE_`
/// whose own classification is `class`.
///
/// `R_68K_GOT32/16/8` name the PC-relative address of a symbol's GOT
/// entry, but GAS also emits them for `_GLOBAL_OFFSET_TABLE_@GOTPC`, the
/// sequence that loads the GOT pointer, and there GNU ld computes the
/// PC-relative address of the table itself (`elf_m68k_relocate_section`
/// compares the symbol's name): that of the object's own part of it, with
/// several GOTs. The table gets no entry for itself.
#[must_use]
pub fn got_pointer(class: Class) -> Class {
    if class.kind == Kind::Got && class.slot == GotKind::Address {
        Class::new(Kind::GotBasePc, class.width)
    } else {
        class
    }
}

/// Classifies m68k relocation `r_type`.
///
/// # Errors
///
/// [`ClassifyError::Unsupported`] for a type that is unknown, or that only
/// a dynamic linker may see.
pub fn classify(r_type: u32, context: ClassifyContext) -> Result<Class, ClassifyError> {
    use Kind as K;
    use Width as W;
    // GNU ld's m68k backend relaxes nothing, so the context does not
    // change any classification.
    let _ = context;
    Ok(match r_type {
        R_68K_NONE | R_68K_GNU_VTINHERIT | R_68K_GNU_VTENTRY => class(K::None, W::None),
        R_68K_32 => class(K::Abs, W::Any32),
        R_68K_16 => class(K::Abs, W::Any16),
        R_68K_8 => class(K::Abs, W::Any8),
        // `PLT*` reach the PLT entry of a preemptible symbol
        // ([`is_branch`]), and the symbol itself otherwise.
        R_68K_PC32 | R_68K_PLT32 => class(K::Pc, W::Any32),
        R_68K_PC16 | R_68K_PLT16 => class(K::Pc, W::I16),
        R_68K_PC8 | R_68K_PLT8 => class(K::Pc, W::I8),
        // The offset of the symbol's PLT entry in `.plt`.
        R_68K_PLT32O => class(K::PltOff, W::Any32),
        R_68K_PLT16O => class(K::PltOff, W::I16),
        R_68K_PLT8O => class(K::PltOff, W::I8),
        // `G + A - P`: the GOT entry addressed from the field.
        R_68K_GOT32 => class(K::Got, W::Any32),
        R_68K_GOT16 => class(K::Got, W::I16),
        R_68K_GOT8 => class(K::Got, W::I8),
        // `G + A - GOT`: the entry's offset in the GOT, which `(d16,a5)`
        // addressing adds to the GOT pointer.
        R_68K_GOT32O => class(K::GotSlotRel, W::Any32),
        R_68K_GOT16O => class(K::GotSlotRel, W::I16),
        R_68K_GOT8O => class(K::GotSlotRel, W::I8),
        // The same offset, of the module/offset pair `__tls_get_addr`
        // takes.
        R_68K_TLS_GD32 => got(K::GotSlotRel, W::Any32, GotKind::TlsGd),
        R_68K_TLS_GD16 => got(K::GotSlotRel, W::I16, GotKind::TlsGd),
        R_68K_TLS_GD8 => got(K::GotSlotRel, W::I8, GotKind::TlsGd),
        // Of the module-local pair (module, zero offset).
        R_68K_TLS_LDM32 => got(K::GotSlotRel, W::Any32, GotKind::TlsLd),
        R_68K_TLS_LDM16 => got(K::GotSlotRel, W::I16, GotKind::TlsLd),
        R_68K_TLS_LDM8 => got(K::GotSlotRel, W::I8, GotKind::TlsLd),
        // The variable's offset in its module's block, less `DTV_OFFSET`.
        R_68K_TLS_LDO32 => class(K::DtpOff, W::Any32),
        R_68K_TLS_LDO16 => class(K::DtpOff, W::I16),
        R_68K_TLS_LDO8 => class(K::DtpOff, W::I8),
        // Of the entry holding the thread pointer offset.
        R_68K_TLS_IE32 => got(K::GotSlotRel, W::Any32, GotKind::TpOff),
        R_68K_TLS_IE16 => got(K::GotSlotRel, W::I16, GotKind::TpOff),
        R_68K_TLS_IE8 => got(K::GotSlotRel, W::I8, GotKind::TpOff),
        R_68K_TLS_LE32 => class(K::TpOff, W::Any32),
        R_68K_TLS_LE16 => class(K::TpOff, W::I16),
        R_68K_TLS_LE8 => class(K::TpOff, W::I8),
        R_HUNK_DREL32 => class(K::SmallData, W::Any32),
        R_HUNK_DREL16 => class(K::SmallData, W::I16),
        R_HUNK_DREL8 => class(K::SmallData, W::I8),
        _ => return Err(ClassifyError::Unsupported),
    })
}

/// Stores big-endian `bytes` at `at` in `out`.
fn put(out: &mut [u8], at: usize, bytes: &[u8]) -> Result<(), ApplyError> {
    let end = at.checked_add(bytes.len()).ok_or(ApplyError::OutOfBounds)?;
    out.get_mut(at..end)
        .ok_or(ApplyError::OutOfBounds)?
        .copy_from_slice(bytes);
    Ok(())
}

/// Stores at `at` the 32-bit displacement from its own field, at address
/// `field`, to `target`, plus `bias`: 2 for a `(bd,%pc)` operand, whose
/// program counter is the extension word before the field, 0 for a branch
/// and for the displacements ColdFire code adds to its own program
/// counter.
fn put_displacement(
    out: &mut [u8],
    at: usize,
    base: u64,
    target: u64,
    bias: u64,
) -> Result<(), ApplyError> {
    let field = base.wrapping_add(at as u64);
    let value = target.wrapping_sub(field).wrapping_add(bias) as u32;
    put(out, at, &value.to_be_bytes())
}

/// Writes the PLT header at address `plt`: it pushes the link map
/// (`.got.plt[1]`) and jumps to the resolver (`.got.plt[2]`).
///
/// # Errors
///
/// [`ApplyError::OutOfBounds`] when `out` is shorter than the header.
pub fn write_plt_header(
    out: &mut [u8],
    plt: u64,
    got_plt: u64,
    form: PltForm,
) -> Result<(), ApplyError> {
    let link_map = got_plt.wrapping_add(4);
    let resolver = got_plt.wrapping_add(8);
    match form {
        PltForm::M68020 => {
            // move.l (%pc,.got.plt+4),-(%sp)
            put(out, 0, &[0x2f, 0x3b, 0x01, 0x70])?;
            put_displacement(out, 4, plt, link_map, 2)?;
            // jmp ([%pc,.got.plt+8])
            put(out, 8, &[0x4e, 0xfb, 0x01, 0x71])?;
            put_displacement(out, 12, plt, resolver, 2)?;
            // Padding to the size of an entry.
            put(out, 16, &[0; 4])
        }
        PltForm::Cpu32 => {
            // move.l (%pc,.got.plt+4),-(%sp)
            put(out, 0, &[0x2f, 0x3b, 0x01, 0x70])?;
            put_displacement(out, 4, plt, link_map, 2)?;
            // movea.l (%pc,.got.plt+8),%a1
            put(out, 8, &[0x22, 0x7b, 0x01, 0x70])?;
            put_displacement(out, 12, plt, resolver, 2)?;
            // jmp (%a1), and padding
            put(out, 16, &[0x4e, 0xd1, 0, 0, 0, 0, 0, 0])
        }
        PltForm::IsaB | PltForm::IsaC => {
            // move.l #.got.plt+4-.,%d0
            put(out, 0, &[0x20, 0x3c])?;
            put_displacement(out, 2, plt, link_map, 0)?;
            // move.l (-6,%pc,%d0:l),-(%sp): `(%sp)` in ISA C, where the
            // lazy half's `bsr` pushed a return address.
            let push = if form == PltForm::IsaB {
                0x2f3b
            } else {
                0x2ebb
            };
            put(out, 6, &u16::to_be_bytes(push))?;
            put(out, 8, &[0x08, 0xfa])?;
            // move.l #.got.plt+8-.,%d0
            put(out, 10, &[0x20, 0x3c])?;
            put_displacement(out, 12, plt, resolver, 0)?;
            // movea.l (-6,%pc,%d0:l),%a0; jmp (%a0); nop
            put(out, 16, &[0x20, 0x7b, 0x08, 0xfa, 0x4e, 0xd0, 0x4e, 0x71])
        }
    }
}

/// Writes PLT entry `index` at `entry`: a jump through its `.got.plt` slot
/// at `slot`, then the lazy-binding half the slot first points at, which
/// pushes the byte offset of the entry's `R_68K_JMP_SLOT` in `.rela.plt`
/// and branches to the header at `plt`.
///
/// # Errors
///
/// [`ApplyError::Overflow`] when the relocation offset does not fit 32
/// bits, [`ApplyError::OutOfBounds`] when `out` is shorter than an entry.
pub fn write_plt_entry(
    out: &mut [u8],
    entry: u64,
    slot: u64,
    index: u32,
    plt: u64,
    form: PltForm,
) -> Result<(), ApplyError> {
    let offset = index.checked_mul(RELA_SIZE).ok_or(ApplyError::Overflow)?;
    let offset = offset.to_be_bytes();
    match form {
        PltForm::M68020 => {
            // jmp ([%pc,slot])
            put(out, 0, &[0x4e, 0xfb, 0x01, 0x71])?;
            put_displacement(out, 4, entry, slot, 2)?;
            // move.l #offset,-(%sp)
            put(out, 8, &[0x2f, 0x3c])?;
            put(out, 10, &offset)?;
            // bra.l .plt
            put(out, 14, &[0x60, 0xff])?;
            put_displacement(out, 16, entry, plt, 0)
        }
        PltForm::Cpu32 => {
            // movea.l (%pc,slot),%a1; jmp (%a1)
            put(out, 0, &[0x22, 0x7b, 0x01, 0x70])?;
            put_displacement(out, 4, entry, slot, 2)?;
            put(out, 8, &[0x4e, 0xd1])?;
            // move.l #offset,-(%sp)
            put(out, 10, &[0x2f, 0x3c])?;
            put(out, 12, &offset)?;
            // bra.l .plt, and padding
            put(out, 16, &[0x60, 0xff])?;
            put_displacement(out, 18, entry, plt, 0)?;
            put(out, 22, &[0, 0])
        }
        PltForm::IsaB | PltForm::IsaC => {
            // move.l #slot-.,%d0
            put(out, 0, &[0x20, 0x3c])?;
            put_displacement(out, 2, entry, slot, 0)?;
            // movea.l (-6,%pc,%d0:l),%a0; jmp (%a0)
            put(out, 6, &[0x20, 0x7b, 0x08, 0xfa, 0x4e, 0xd0])?;
            // move.l #offset,-(%sp)
            put(out, 12, &[0x2f, 0x3c])?;
            put(out, 14, &offset)?;
            // bra.l .plt, or bsr.l .plt
            let branch = if form == PltForm::IsaB { 0x60 } else { 0x61 };
            put(out, 18, &[branch, 0xff])?;
            put_displacement(out, 20, entry, plt, 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(reloc_name(R_68K_PC32), Some("R_68K_PC32"));
        assert_eq!(reloc_name(R_68K_TLS_TPREL32), Some("R_68K_TLS_TPREL32"));
        assert_eq!(reloc_name(9999), None);
    }

    #[test]
    fn widths() {
        let context = ClassifyContext::static_exec(false);
        assert_eq!(
            classify(R_68K_32, context),
            Ok(Class::new(Kind::Abs, Width::Any32))
        );
        assert_eq!(
            classify(R_68K_PC16, context),
            Ok(Class::new(Kind::Pc, Width::I16))
        );
        // A dynamic linker's own types are not valid in an object.
        for r_type in [
            R_68K_COPY,
            R_68K_GLOB_DAT,
            R_68K_JMP_SLOT,
            R_68K_RELATIVE,
            R_68K_TLS_DTPMOD32,
            R_68K_TLS_DTPREL32,
            R_68K_TLS_TPREL32,
        ] {
            assert_eq!(
                classify(r_type, context),
                Err(ClassifyError::Unsupported),
                "{r_type}"
            );
        }
    }

    #[test]
    fn got_and_tls_entries() {
        // No relaxation: the classification is the same in every output.
        let shared = ClassifyContext {
            pic: true,
            tls: super::super::TlsMode::Dynamic,
            tls_ld: super::super::TlsMode::Dynamic,
            ..ClassifyContext::static_exec(true)
        };
        for context in [ClassifyContext::static_exec(true), shared] {
            for (r_type, kind, width, slot) in [
                (R_68K_GOT32, Kind::Got, Width::Any32, GotKind::Address),
                (R_68K_GOT16O, Kind::GotSlotRel, Width::I16, GotKind::Address),
                (
                    R_68K_TLS_GD32,
                    Kind::GotSlotRel,
                    Width::Any32,
                    GotKind::TlsGd,
                ),
                (R_68K_TLS_GD16, Kind::GotSlotRel, Width::I16, GotKind::TlsGd),
                (
                    R_68K_TLS_LDM16,
                    Kind::GotSlotRel,
                    Width::I16,
                    GotKind::TlsLd,
                ),
                (R_68K_TLS_IE8, Kind::GotSlotRel, Width::I8, GotKind::TpOff),
                (R_68K_TLS_LDO16, Kind::DtpOff, Width::I16, GotKind::Address),
                (R_68K_TLS_LE32, Kind::TpOff, Width::Any32, GotKind::Address),
            ] {
                assert_eq!(
                    classify(r_type, context),
                    Ok(Class::new(kind, width).through(slot)),
                    "{r_type}"
                );
            }
        }
    }

    #[test]
    fn calls_and_the_got_pointer() {
        assert!(is_branch(R_68K_PLT32) && is_branch(R_68K_PLT16) && is_branch(R_68K_PLT8));
        // `lea foo(%pc),%a0` is a `PC16` too: the address escapes.
        assert!(!is_branch(R_68K_PC32) && !is_branch(R_68K_PC16));
        // `_GLOBAL_OFFSET_TABLE_@GOTPC` is the table, not an entry of it.
        let entry = Class::new(Kind::Got, Width::Any32);
        assert_eq!(
            got_pointer(entry),
            Class::new(Kind::GotBasePc, Width::Any32)
        );
        // The other GOT forms keep their meaning against that symbol.
        let offset = Class::new(Kind::GotSlotRel, Width::I16);
        assert_eq!(got_pointer(offset), offset);
        let tls = Class::new(Kind::GotSlotRel, Width::I16).through(GotKind::TlsGd);
        assert_eq!(got_pointer(tls), tls);
    }

    #[test]
    fn plt_header_addresses_the_reserved_words() {
        let mut out = [0xaa_u8; 20];
        write_plt_header(&mut out, 0x1a4, 0x4000, PltForm::M68020).expect("fits");
        // GNU ld's `elf_m68k_plt0_entry`, relocated: both operands are
        // `(bd,%pc)`, whose program counter is the extension word.
        assert_eq!(
            out,
            [
                0x2f, 0x3b, 0x01, 0x70, 0x00, 0x00, 0x3e, 0x5e, // move.l (%pc,GOT+4),-(%sp)
                0x4e, 0xfb, 0x01, 0x71, 0x00, 0x00, 0x3e, 0x5a, // jmp ([%pc,GOT+8])
                0x00, 0x00, 0x00, 0x00,
            ]
        );
        assert_eq!(0x1a6 + 0x3e5e, 0x4004);
        assert_eq!(0x1ae + 0x3e5a, 0x4008);
        assert_eq!(
            write_plt_header(&mut [0; 19], 0, 0, PltForm::M68020),
            Err(ApplyError::OutOfBounds)
        );
    }

    #[test]
    fn plt_entry_pushes_its_relocation_offset() {
        let mut out = [0xaa_u8; 20];
        // The second entry: at 0x1cc, slot `.got.plt[4]`, header at 0x1a4.
        write_plt_entry(&mut out, 0x1cc, 0x4010, 1, 0x1a4, PltForm::M68020).expect("fits");
        assert_eq!(
            out,
            [
                0x4e, 0xfb, 0x01, 0x71, 0x00, 0x00, 0x3e, 0x42, // jmp ([%pc,slot])
                0x2f, 0x3c, 0x00, 0x00, 0x00, 0x0c, // move.l #12,-(%sp)
                0x60, 0xff, 0xff, 0xff, 0xff, 0xc8, // bra.l .plt
            ]
        );
        assert_eq!(0x1ce + 0x3e42, 0x4010);
        assert_eq!(0x1dc_u32.wrapping_add(0xffff_ffc8), 0x1a4);
        // The offset is in bytes of `.rela.plt` and must fit the operand.
        assert_eq!(
            write_plt_entry(&mut out, 0, 0, u32::MAX / 12 + 1, 0, PltForm::M68020),
            Err(ApplyError::Overflow)
        );
        assert_eq!(
            write_plt_entry(&mut [0; 19], 0, 0, 0, 0, PltForm::M68020),
            Err(ApplyError::OutOfBounds)
        );
    }

    /// Every form's displacements, followed from the processor's point of
    /// view: `(field, program counter)` of each.
    #[test]
    fn plt_forms_reach_their_targets() {
        let (plt, got_plt, slot) = (0x1000_u64, 0x5000_u64, 0x5010_u64);
        let read = |out: &[u8], at: usize| {
            u32::from_be_bytes(out[at..at + 4].try_into().expect("four bytes"))
        };
        for (form, header, jump, push, branch) in [
            (PltForm::M68020, [(4, 2), (12, 10)], (4, 2), 10, 16),
            (PltForm::Cpu32, [(4, 2), (12, 10)], (4, 2), 12, 18),
            // `(-6,%pc,%d0:l)`: the extension word less 6.
            (PltForm::IsaB, [(2, 2), (12, 12)], (2, 2), 14, 20),
            (PltForm::IsaC, [(2, 2), (12, 12)], (2, 2), 14, 20),
        ] {
            let size = usize::try_from(form.entry_size()).expect("small");
            let mut out = vec![0xaa; size];
            write_plt_header(&mut out, plt, got_plt, form).expect("fits");
            for ((field, pc), target) in header.into_iter().zip([0x5004, 0x5008]) {
                assert_eq!(0x1000 + pc + read(&out, field), target, "{form:?} header");
            }
            if matches!(form, PltForm::IsaB | PltForm::IsaC) {
                // The extension words are at 8 and 18.
                assert_eq!((8 - 6, 18 - 6), (2, 12));
                assert_eq!((out[9] as i8, out[19] as i8), (-6, -6));
            }
            let entry = plt + 2 * form.entry_size();
            write_plt_entry(&mut out, entry, slot, 1, plt, form).expect("fits");
            let base = u32::try_from(entry).expect("small");
            assert_eq!(base + jump.1 + read(&out, jump.0), 0x5010, "{form:?} jump");
            assert_eq!(read(&out, push), 12, "{form:?}");
            assert_eq!(
                (base + branch).wrapping_add(read(&out, branch as usize)),
                0x1000,
                "{form:?} branch"
            );
            let lazy = usize::try_from(form.lazy_offset()).expect("small");
            assert_eq!(out[lazy..lazy + 2], [0x2f, 0x3c], "{form:?} lazy half");
            assert_eq!(
                write_plt_entry(&mut vec![0; size - 1], entry, slot, 0, plt, form),
                Err(ApplyError::OutOfBounds)
            );
        }
    }

    #[test]
    fn flags_merge_and_choose_the_plt() {
        // CPU32 and Fido; ColdFire A+, B and C; V4e.
        assert_eq!(plt_form(0), PltForm::M68020);
        assert_eq!(plt_form(EF_M68K_M68000), PltForm::M68020);
        assert_eq!(plt_form(EF_M68K_CPU32), PltForm::Cpu32);
        assert_eq!(plt_form(EF_M68K_FIDO), PltForm::Cpu32);
        assert_eq!(plt_form(0x03), PltForm::M68020);
        assert!(has_no_plt_form(0x03) && has_no_plt_form(0x02) && !has_no_plt_form(0x05));
        assert_eq!(plt_form(0x05), PltForm::IsaB);
        assert_eq!(plt_form(EF_M68K_CFV4E | 0x65), PltForm::IsaB);
        assert_eq!(plt_form(0x06), PltForm::IsaC);

        assert_eq!(merge_flags(0, 0x25), Some(0x25));
        assert_eq!(merge_flags(EF_M68K_CPU32, 0), Some(EF_M68K_CPU32));
        assert_eq!(merge_flags(EF_M68K_CPU32, EF_M68K_FIDO), Some(EF_M68K_FIDO));
        assert_eq!(merge_flags(0x02, 0x25), Some(0x25));
        assert_eq!(merge_flags(0x45, 0x04), Some(0x45));
        for (a, b) in [
            (EF_M68K_M68000, EF_M68K_CPU32),
            (EF_M68K_CPU32, 0x05),
            (EF_M68K_M68000, 0x02),
            (0x03, 0x05),
            (0x05, 0x06),
            (0x12, 0x22),
        ] {
            assert_eq!(merge_flags(a, b), None, "{a:#x} {b:#x}");
            assert_eq!(merge_flags(b, a), None, "{b:#x} {a:#x}");
        }
        assert_eq!(
            merge_all([0, 0x05, EF_M68K_CPU32, 0x25].into_iter()),
            (0x25, vec![(2, 0x05)])
        );
    }
}
