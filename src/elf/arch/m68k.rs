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
//! [`got_pointer`]).
//!
//! **The PLT** is GNU ld's for the 68020 and up (`elf_m68k_plt_info` in
//! `elf32-m68k.c`): a 20-byte header and 20-byte entries, all PC-relative,
//! so one form serves executables and shared objects. GNU ld has three
//! more forms, chosen by the inputs' `e_flags` (CPU32, ColdFire ISA A+ and
//! ISA B/C), whose processors lack the memory-indirect `jmp`; qld does not
//! write those and refuses dynamic output for such objects
//! ([`unsupported_cpu`]).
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
}

/// Size of a `.plt` entry, and of the PLT header (`PLT_ENTRY_SIZE` in GNU
/// ld's `elf32-m68k.c`, for the 68020 form).
pub const PLT_ENTRY_SIZE: u64 = 20;

/// Offset in a PLT entry of the lazy-binding half (`move.l #offset,-(%sp)`),
/// which the entry's `.got.plt` slot points at until the symbol is bound
/// (GNU ld's `symbol_resolve_entry`).
pub const PLT_LAZY_OFFSET: u64 = 8;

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
/// `EF_M68K_CF_ISA_MASK`: the ColdFire instruction set, when no 680x0
/// architecture bit is set.
const EF_M68K_CF_ISA_MASK: u32 = 0x0f;

/// The processor family an object's `e_flags` name whose PLT form qld does
/// not write, if they name one: GNU ld gives CPU32 and ColdFire outputs
/// PLT entries of their own, because those processors cannot execute the
/// 68020 form's memory-indirect jump.
#[must_use]
pub fn unsupported_cpu(e_flags: u32) -> Option<&'static str> {
    if e_flags & EF_M68K_CPU32 == EF_M68K_CPU32 {
        Some("CPU32")
    } else if e_flags & EF_M68K_FIDO != 0 {
        Some("Fido")
    } else if e_flags & EF_M68K_CFV4E != 0
        || (e_flags & EF_M68K_M68000 == 0 && e_flags & EF_M68K_CF_ISA_MASK != 0)
    {
        Some("ColdFire")
    } else {
        None
    }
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
/// preemptible (`jbsr foo@PLTPC`). `R_68K_PC*` are not: the same types
/// load addresses (`lea foo(%pc),%a0`).
#[must_use]
pub fn is_branch(r_type: u32) -> bool {
    matches!(r_type, R_68K_PLT32 | R_68K_PLT16 | R_68K_PLT8)
}

/// The classification of a relocation against `_GLOBAL_OFFSET_TABLE_`
/// whose own classification is `class`.
///
/// `R_68K_GOT32/16/8` name the PC-relative address of a symbol's GOT
/// entry, but GAS also emits them for `_GLOBAL_OFFSET_TABLE_@GOTPC`, the
/// sequence that loads the GOT pointer, and there GNU ld computes the
/// PC-relative address of the table itself (`elf_m68k_relocate_section`
/// compares the symbol's name). The table gets no entry for itself.
#[must_use]
pub fn got_pointer(class: Class) -> Class {
    if class.kind == Kind::Got && class.slot == GotKind::Address {
        Class::new(Kind::Pc, class.width)
    } else {
        class
    }
}

/// Classifies m68k relocation `r_type`.
///
/// # Errors
///
/// [`ClassifyError::Unsupported`] for a type that is unknown, or that only
/// a dynamic linker may see, and for `R_68K_PLT*O` (the offset of a PLT
/// entry in `.plt`, which no assembler output needs).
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

/// The 32-bit base displacement that reaches `target` from a `(bd,%pc)`
/// operand whose displacement field is at `field`: the program counter of
/// such an operand is its extension word, two bytes before the field.
fn pc_displacement(target: u64, field: u64) -> [u8; 4] {
    (target.wrapping_sub(field).wrapping_add(2) as u32).to_be_bytes()
}

/// Writes the PLT header at address `plt`: it pushes the link map
/// (`.got.plt[1]`) and jumps to the resolver (`.got.plt[2]`).
///
/// # Errors
///
/// [`ApplyError::OutOfBounds`] when `out` is shorter than the header.
pub fn write_plt_header(out: &mut [u8], plt: u64, got_plt: u64) -> Result<(), ApplyError> {
    // move.l (%pc,.got.plt+4),-(%sp)
    put(out, 0, &[0x2f, 0x3b, 0x01, 0x70])?;
    put(
        out,
        4,
        &pc_displacement(got_plt.wrapping_add(4), plt.wrapping_add(4)),
    )?;
    // jmp ([%pc,.got.plt+8])
    put(out, 8, &[0x4e, 0xfb, 0x01, 0x71])?;
    put(
        out,
        12,
        &pc_displacement(got_plt.wrapping_add(8), plt.wrapping_add(12)),
    )?;
    // Padding to the size of an entry.
    put(out, 16, &[0; 4])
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
) -> Result<(), ApplyError> {
    let offset = index.checked_mul(RELA_SIZE).ok_or(ApplyError::Overflow)?;
    // jmp ([%pc,slot])
    put(out, 0, &[0x4e, 0xfb, 0x01, 0x71])?;
    put(out, 4, &pc_displacement(slot, entry.wrapping_add(4)))?;
    // move.l #offset,-(%sp)
    put(out, 8, &[0x2f, 0x3c])?;
    put(out, 10, &offset.to_be_bytes())?;
    // bra.l .plt: the displacement is measured from its own field.
    put(out, 14, &[0x60, 0xff])?;
    let displacement = plt.wrapping_sub(entry.wrapping_add(16)) as u32;
    put(out, 16, &displacement.to_be_bytes())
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
            // The offset of a PLT entry in `.plt`: not implemented.
            R_68K_PLT32O,
            R_68K_PLT16O,
            R_68K_PLT8O,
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
        assert_eq!(got_pointer(entry), Class::new(Kind::Pc, Width::Any32));
        // The other GOT forms keep their meaning against that symbol.
        let offset = Class::new(Kind::GotSlotRel, Width::I16);
        assert_eq!(got_pointer(offset), offset);
        let tls = Class::new(Kind::GotSlotRel, Width::I16).through(GotKind::TlsGd);
        assert_eq!(got_pointer(tls), tls);
    }

    #[test]
    fn plt_header_addresses_the_reserved_words() {
        let mut out = [0xaa_u8; 20];
        write_plt_header(&mut out, 0x1a4, 0x4000).expect("fits");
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
            write_plt_header(&mut [0; 19], 0, 0),
            Err(ApplyError::OutOfBounds)
        );
    }

    #[test]
    fn plt_entry_pushes_its_relocation_offset() {
        let mut out = [0xaa_u8; 20];
        // The second entry: at 0x1cc, slot `.got.plt[4]`, header at 0x1a4.
        write_plt_entry(&mut out, 0x1cc, 0x4010, 1, 0x1a4).expect("fits");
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
            write_plt_entry(&mut out, 0, 0, u32::MAX / 12 + 1, 0),
            Err(ApplyError::Overflow)
        );
        assert_eq!(
            write_plt_entry(&mut [0; 19], 0, 0, 0, 0),
            Err(ApplyError::OutOfBounds)
        );
    }

    #[test]
    fn cpu_variants_with_their_own_plt() {
        assert_eq!(unsupported_cpu(0), None);
        assert_eq!(unsupported_cpu(EF_M68K_M68000), None);
        assert_eq!(unsupported_cpu(EF_M68K_CPU32), Some("CPU32"));
        assert_eq!(unsupported_cpu(EF_M68K_FIDO), Some("Fido"));
        assert_eq!(unsupported_cpu(0x02), Some("ColdFire"));
        assert_eq!(unsupported_cpu(EF_M68K_CFV4E | 0x05), Some("ColdFire"));
    }
}
