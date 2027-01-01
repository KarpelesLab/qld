//! AArch64 relocations: classification, TLS and ADRP relaxation, and the
//! PLT entry encodings.
//!
//! [`classify`] turns a relocation type into a [`Class`]: what the ABI says
//! to compute ([`Kind`]), which GOT entry it reads ([`GotKind`]) and which
//! instruction field holds the result (`Field`). The relocation scan and
//! the writer both use it, so they always agree.
//!
//! TLS follows the psABI and GNU ld: in an executable, general-dynamic,
//! local-dynamic and descriptor accesses to a variable of the executable
//! become local-exec, accesses to a shared library's variable become
//! initial-exec, and initial-exec becomes local-exec. The sequences are
//! rewritten instruction by instruction, each one identified by its own
//! relocation, except the `bl __tls_get_addr` of a general-dynamic access
//! (and the `nop` after it), which the `ADD_LO12_NC` of the sequence
//! rewrites and which is then skipped.
//!
//! The ADRP relaxations are lld's, which GNU ld does not have: a GOT load
//! of a non-preemptible symbol becomes `adrp; add`, and `adrp; add` becomes
//! `nop; adr` when the target is within 1 MiB ([`relax_adrp_pairs`]). They
//! need the next relocation, so the writer runs them over the relocated
//! section afterwards; they never change a size, so layout is unaffected.
//!
//! The PLT is GNU ld's: a 32-byte header that saves `x16`/`x30` and jumps
//! through `.got.plt[2]`, then one 16-byte entry per symbol. With BTI (every
//! input marked, or `-z force-bti`) the header starts with `bti c`, because
//! the entries reach it through `br x17`; in an executable the entries do
//! too, since an entry may be a function's canonical address, and grow to
//! 24 bytes, while a shared object's keep their 16-byte form. `-z pac-plt`
//! adds `autia1716` before the `br x17` of every entry (24 bytes). IFUNC
//! stubs are ordinary entries.

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::arch::aarch64::{self as insn, Field, MovwCheck, NOP, page, read_insn, write_insn};
use crate::elf::read::Relocation;
use crate::elf::read::consts::aarch64::*;

use super::{
    ApplyError, Class, ClassifyContext, ClassifyError, GotKind, Kind, PltFlags, RelaxValues,
    TlsMode, Width,
};

const fn class(kind: Kind, width: Width) -> Class {
    Class::new(kind, width)
}

const fn got(kind: Kind, width: Width, slot: GotKind) -> Class {
    Class::new(kind, width).through(slot)
}

const fn field(f: Field) -> Width {
    Width::Field(f)
}

const fn ldst(scale: u8, checked: bool) -> Width {
    Width::Field(Field::LdSt { scale, checked })
}

const fn movw(shift: u8, check: MovwCheck) -> Width {
    Width::Field(Field::Movw { shift, check })
}

/// The `MOVW` group of a `_G<n>` relocation, unchecked.
const fn movw_nc(shift: u8) -> Width {
    movw(shift, MovwCheck::None)
}

/// Classifies AArch64 relocation `r_type`.
///
/// # Errors
///
/// [`ClassifyError::Unsupported`] for types qld does not link, including
/// the dynamic-only types and the pointer-authentication (`AUTH_*`) set.
#[allow(clippy::too_many_lines)]
pub fn classify(r_type: u32, context: ClassifyContext) -> Result<Class, ClassifyError> {
    use Kind as K;
    use Width as W;
    // How a TLS access to this symbol is linked.
    let tls = context.tls;
    let tls_ld = context.tls_ld;
    Ok(match r_type {
        R_AARCH64_NONE | R_AARCH64_NULL => class(K::None, W::None),

        // Data.
        R_AARCH64_ABS64 => class(K::Abs, W::W64),
        R_AARCH64_ABS32 => class(K::Abs, field(Field::Data32)),
        R_AARCH64_ABS16 => class(K::Abs, field(Field::Data16)),
        R_AARCH64_PREL64 => class(K::Pc, W::W64),
        R_AARCH64_PREL32 => class(K::Pc, field(Field::Data32)),
        R_AARCH64_PREL16 => class(K::Pc, field(Field::Data16)),
        R_AARCH64_PLT32 => class(K::Pc, field(Field::Data32Signed)),

        // Absolute MOVW groups.
        R_AARCH64_MOVW_UABS_G0 => class(K::Abs, movw(0, MovwCheck::Unsigned)),
        R_AARCH64_MOVW_UABS_G0_NC => class(K::Abs, movw_nc(0)),
        R_AARCH64_MOVW_UABS_G1 => class(K::Abs, movw(16, MovwCheck::Unsigned)),
        R_AARCH64_MOVW_UABS_G1_NC => class(K::Abs, movw_nc(16)),
        R_AARCH64_MOVW_UABS_G2 => class(K::Abs, movw(32, MovwCheck::Unsigned)),
        R_AARCH64_MOVW_UABS_G2_NC => class(K::Abs, movw_nc(32)),
        R_AARCH64_MOVW_UABS_G3 => class(K::Abs, movw_nc(48)),
        R_AARCH64_MOVW_SABS_G0 => class(K::Abs, movw(0, MovwCheck::Signed)),
        R_AARCH64_MOVW_SABS_G1 => class(K::Abs, movw(16, MovwCheck::Signed)),
        R_AARCH64_MOVW_SABS_G2 => class(K::Abs, movw(32, MovwCheck::Signed)),

        // PC-relative MOVW groups.
        R_AARCH64_MOVW_PREL_G0 => class(K::Pc, movw(0, MovwCheck::Signed)),
        R_AARCH64_MOVW_PREL_G0_NC => class(K::Pc, movw_nc(0)),
        R_AARCH64_MOVW_PREL_G1 => class(K::Pc, movw(16, MovwCheck::Signed)),
        R_AARCH64_MOVW_PREL_G1_NC => class(K::Pc, movw_nc(16)),
        R_AARCH64_MOVW_PREL_G2 => class(K::Pc, movw(32, MovwCheck::Signed)),
        R_AARCH64_MOVW_PREL_G2_NC => class(K::Pc, movw_nc(32)),
        R_AARCH64_MOVW_PREL_G3 => class(K::Pc, movw_nc(48)),

        // PC-relative addressing and branches.
        R_AARCH64_LD_PREL_LO19 => class(K::Pc, field(Field::Branch19)),
        R_AARCH64_ADR_PREL_LO21 => class(K::Pc, field(Field::Adr21)),
        R_AARCH64_ADR_PREL_PG_HI21 => class(K::Page, field(Field::Adrp21)),
        R_AARCH64_ADR_PREL_PG_HI21_NC => class(K::Page, field(Field::Adrp21Nc)),
        R_AARCH64_ADD_ABS_LO12_NC => class(K::Abs, field(Field::Add12)),
        R_AARCH64_LDST8_ABS_LO12_NC => class(K::Abs, ldst(0, false)),
        R_AARCH64_LDST16_ABS_LO12_NC => class(K::Abs, ldst(1, false)),
        R_AARCH64_LDST32_ABS_LO12_NC => class(K::Abs, ldst(2, false)),
        R_AARCH64_LDST64_ABS_LO12_NC => class(K::Abs, ldst(3, false)),
        R_AARCH64_LDST128_ABS_LO12_NC => class(K::Abs, ldst(4, false)),
        R_AARCH64_TSTBR14 => class(K::Pc, field(Field::Branch14)),
        R_AARCH64_CONDBR19 => class(K::Pc, field(Field::Branch19)),
        R_AARCH64_JUMP26 | R_AARCH64_CALL26 => class(K::Pc, field(Field::Branch26)),

        // GOT.
        R_AARCH64_GOT_LD_PREL19 => class(K::Got, field(Field::Branch19)),
        R_AARCH64_ADR_GOT_PAGE => class(K::GotPage, field(Field::Adrp21)),
        R_AARCH64_LD64_GOT_LO12_NC => class(K::GotAbs, ldst(3, false)),
        R_AARCH64_LD64_GOTPAGE_LO15 => class(K::GotPageOff, field(Field::LdSt15)),
        R_AARCH64_GOTPCREL32 => class(K::Got, field(Field::Data32Signed)),
        R_AARCH64_GOTREL64 => class(K::GotRel, W::W64),
        R_AARCH64_GOTREL32 => class(K::GotRel, field(Field::Data32)),
        R_AARCH64_LD64_GOTOFF_LO15 => class(K::GotSlotRel, field(Field::LdSt15)),
        R_AARCH64_MOVW_GOTOFF_G0 => class(K::GotSlotRel, movw(0, MovwCheck::Unsigned)),
        R_AARCH64_MOVW_GOTOFF_G0_NC => class(K::GotSlotRel, movw_nc(0)),
        R_AARCH64_MOVW_GOTOFF_G1 => class(K::GotSlotRel, movw(16, MovwCheck::Unsigned)),
        R_AARCH64_MOVW_GOTOFF_G1_NC => class(K::GotSlotRel, movw_nc(16)),
        R_AARCH64_MOVW_GOTOFF_G2 => class(K::GotSlotRel, movw(32, MovwCheck::Unsigned)),
        R_AARCH64_MOVW_GOTOFF_G2_NC => class(K::GotSlotRel, movw_nc(32)),
        R_AARCH64_MOVW_GOTOFF_G3 => class(K::GotSlotRel, movw_nc(48)),

        // Local-exec TLS: always a thread pointer offset.
        R_AARCH64_TLSLE_MOVW_TPREL_G2 => class(K::TpOff, movw(32, MovwCheck::Signed)),
        R_AARCH64_TLSLE_MOVW_TPREL_G1 => class(K::TpOff, movw(16, MovwCheck::Signed)),
        R_AARCH64_TLSLE_MOVW_TPREL_G1_NC => class(K::TpOff, movw_nc(16)),
        R_AARCH64_TLSLE_MOVW_TPREL_G0 => class(K::TpOff, movw(0, MovwCheck::Signed)),
        R_AARCH64_TLSLE_MOVW_TPREL_G0_NC => class(K::TpOff, movw_nc(0)),
        R_AARCH64_TLSLE_ADD_TPREL_HI12 => class(K::TpOff, field(Field::AddHi12)),
        R_AARCH64_TLSLE_ADD_TPREL_LO12 => class(K::TpOff, field(Field::Add12Checked)),
        R_AARCH64_TLSLE_ADD_TPREL_LO12_NC => class(K::TpOff, field(Field::Add12)),
        R_AARCH64_TLSLE_LDST8_TPREL_LO12 => class(K::TpOff, ldst(0, true)),
        R_AARCH64_TLSLE_LDST8_TPREL_LO12_NC => class(K::TpOff, ldst(0, false)),
        R_AARCH64_TLSLE_LDST16_TPREL_LO12 => class(K::TpOff, ldst(1, true)),
        R_AARCH64_TLSLE_LDST16_TPREL_LO12_NC => class(K::TpOff, ldst(1, false)),
        R_AARCH64_TLSLE_LDST32_TPREL_LO12 => class(K::TpOff, ldst(2, true)),
        R_AARCH64_TLSLE_LDST32_TPREL_LO12_NC => class(K::TpOff, ldst(2, false)),
        R_AARCH64_TLSLE_LDST64_TPREL_LO12 => class(K::TpOff, ldst(3, true)),
        R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC => class(K::TpOff, ldst(3, false)),
        R_AARCH64_TLSLE_LDST128_TPREL_LO12 => class(K::TpOff, ldst(4, true)),
        R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC => class(K::TpOff, ldst(4, false)),

        // Local-dynamic offsets inside the module's TLS block.
        R_AARCH64_TLSLD_MOVW_DTPREL_G2 => class(K::DtpOff, movw(32, MovwCheck::Signed)),
        R_AARCH64_TLSLD_MOVW_DTPREL_G1 => class(K::DtpOff, movw(16, MovwCheck::Signed)),
        R_AARCH64_TLSLD_MOVW_DTPREL_G1_NC => class(K::DtpOff, movw_nc(16)),
        R_AARCH64_TLSLD_MOVW_DTPREL_G0 => class(K::DtpOff, movw(0, MovwCheck::Signed)),
        R_AARCH64_TLSLD_MOVW_DTPREL_G0_NC => class(K::DtpOff, movw_nc(0)),
        R_AARCH64_TLSLD_ADD_DTPREL_HI12 => class(K::DtpOff, field(Field::AddHi12)),
        R_AARCH64_TLSLD_ADD_DTPREL_LO12 => class(K::DtpOff, field(Field::Add12Checked)),
        R_AARCH64_TLSLD_ADD_DTPREL_LO12_NC => class(K::DtpOff, field(Field::Add12)),
        R_AARCH64_TLSLD_LDST8_DTPREL_LO12 => class(K::DtpOff, ldst(0, true)),
        R_AARCH64_TLSLD_LDST8_DTPREL_LO12_NC => class(K::DtpOff, ldst(0, false)),
        R_AARCH64_TLSLD_LDST16_DTPREL_LO12 => class(K::DtpOff, ldst(1, true)),
        R_AARCH64_TLSLD_LDST16_DTPREL_LO12_NC => class(K::DtpOff, ldst(1, false)),
        R_AARCH64_TLSLD_LDST32_DTPREL_LO12 => class(K::DtpOff, ldst(2, true)),
        R_AARCH64_TLSLD_LDST32_DTPREL_LO12_NC => class(K::DtpOff, ldst(2, false)),
        R_AARCH64_TLSLD_LDST64_DTPREL_LO12 => class(K::DtpOff, ldst(3, true)),
        R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC => class(K::DtpOff, ldst(3, false)),
        R_AARCH64_TLSLD_LDST128_DTPREL_LO12 => class(K::DtpOff, ldst(4, true)),
        R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC => class(K::DtpOff, ldst(4, false)),

        // General-dynamic.
        R_AARCH64_TLSGD_ADR_PAGE21 => match tls {
            TlsMode::Dynamic => got(K::GotPage, field(Field::Adrp21), GotKind::TlsGd),
            TlsMode::LocalExec => class(K::GdToLe, W::None),
            TlsMode::InitialExec => class(K::GdToIe, W::None),
        },
        R_AARCH64_TLSGD_ADD_LO12_NC => match tls {
            TlsMode::Dynamic => got(K::GotAbs, field(Field::Add12), GotKind::TlsGd),
            TlsMode::LocalExec => class(K::GdToLe, W::None).skipping(),
            TlsMode::InitialExec => class(K::GdToIe, W::None).skipping(),
        },
        R_AARCH64_TLSGD_ADR_PREL21 => match tls {
            TlsMode::Dynamic => got(K::Got, field(Field::Adr21), GotKind::TlsGd),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_AARCH64_TLSGD_MOVW_G1 => match tls {
            TlsMode::Dynamic => got(K::GotSlotRel, movw(16, MovwCheck::Signed), GotKind::TlsGd),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_AARCH64_TLSGD_MOVW_G0_NC => match tls {
            TlsMode::Dynamic => got(K::GotSlotRel, movw_nc(0), GotKind::TlsGd),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },

        // Local-dynamic addressing of the module's TLS pair.
        R_AARCH64_TLSLD_ADR_PAGE21 => match tls_ld {
            TlsMode::Dynamic => got(K::GotPage, field(Field::Adrp21), GotKind::TlsLd),
            _ => class(K::LdToLe, W::None),
        },
        R_AARCH64_TLSLD_ADD_LO12_NC => match tls_ld {
            TlsMode::Dynamic => got(K::GotAbs, field(Field::Add12), GotKind::TlsLd),
            _ => class(K::LdToLe, W::None).skipping(),
        },
        R_AARCH64_TLSLD_ADR_PREL21 => match tls_ld {
            TlsMode::Dynamic => got(K::Got, field(Field::Adr21), GotKind::TlsLd),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_AARCH64_TLSLD_LD_PREL19 => match tls_ld {
            TlsMode::Dynamic => got(K::Got, field(Field::Branch19), GotKind::TlsLd),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_AARCH64_TLSLD_MOVW_G1 => match tls_ld {
            TlsMode::Dynamic => got(K::GotSlotRel, movw(16, MovwCheck::Signed), GotKind::TlsLd),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_AARCH64_TLSLD_MOVW_G0_NC => match tls_ld {
            TlsMode::Dynamic => got(K::GotSlotRel, movw_nc(0), GotKind::TlsLd),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },

        // Initial-exec.
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 => match tls {
            TlsMode::LocalExec => class(K::IeToLe, W::None),
            _ => got(K::GotPage, field(Field::Adrp21), GotKind::TpOff),
        },
        R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC => match tls {
            TlsMode::LocalExec => class(K::IeToLe, W::None),
            _ => got(K::GotAbs, ldst(3, false), GotKind::TpOff),
        },
        R_AARCH64_TLSIE_LD_GOTTPREL_PREL19 => match tls {
            TlsMode::LocalExec => class(K::IeToLe, W::None),
            _ => got(K::Got, field(Field::Branch19), GotKind::TpOff),
        },
        R_AARCH64_TLSIE_MOVW_GOTTPREL_G1 => match tls {
            TlsMode::LocalExec => class(K::IeToLe, W::None),
            _ => got(K::GotSlotRel, movw(16, MovwCheck::Signed), GotKind::TpOff),
        },
        R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC => match tls {
            TlsMode::LocalExec => class(K::IeToLe, W::None),
            _ => got(K::GotSlotRel, movw_nc(0), GotKind::TpOff),
        },

        // TLS descriptors.
        R_AARCH64_TLSDESC_ADR_PAGE21 => match tls {
            TlsMode::Dynamic => got(K::GotPage, field(Field::Adrp21), GotKind::TlsDesc),
            TlsMode::LocalExec => class(K::DescToLe, W::None),
            TlsMode::InitialExec => class(K::DescToIe, W::None),
        },
        R_AARCH64_TLSDESC_LD64_LO12 => match tls {
            TlsMode::Dynamic => got(K::GotAbs, ldst(3, false), GotKind::TlsDesc),
            TlsMode::LocalExec => class(K::DescToLe, W::None),
            TlsMode::InitialExec => class(K::DescToIe, W::None),
        },
        R_AARCH64_TLSDESC_ADD_LO12 => match tls {
            TlsMode::Dynamic => got(K::GotAbs, field(Field::Add12), GotKind::TlsDesc),
            TlsMode::LocalExec => class(K::DescToLe, W::None),
            TlsMode::InitialExec => class(K::DescToIe, W::None),
        },
        R_AARCH64_TLSDESC_CALL => match tls {
            TlsMode::Dynamic => class(K::None, W::None),
            _ => class(K::DescCallToLe, W::None),
        },
        R_AARCH64_TLSDESC_ADR_PREL21 => match tls {
            TlsMode::Dynamic => got(K::Got, field(Field::Adr21), GotKind::TlsDesc),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_AARCH64_TLSDESC_LD_PREL19 => match tls {
            TlsMode::Dynamic => got(K::Got, field(Field::Branch19), GotKind::TlsDesc),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_AARCH64_TLSDESC_OFF_G1 => match tls {
            TlsMode::Dynamic => got(K::GotSlotRel, movw(16, MovwCheck::Signed), GotKind::TlsDesc),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_AARCH64_TLSDESC_OFF_G0_NC => match tls {
            TlsMode::Dynamic => got(K::GotSlotRel, movw_nc(0), GotKind::TlsDesc),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        // Optimization hints, not relocations of a field.
        R_AARCH64_TLSDESC_LDR | R_AARCH64_TLSDESC_ADD => class(K::None, W::None),

        _ => return Err(ClassifyError::Unsupported),
    })
}

fn word(out: &mut [u8], at: u64) -> Result<usize, ApplyError> {
    let at = usize::try_from(at).map_err(|_| ApplyError::OutOfBounds)?;
    if read_insn(out, at).is_none() {
        return Err(ApplyError::OutOfBounds);
    }
    Ok(at)
}

fn put(out: &mut [u8], at: u64, value: u32) -> Result<(), ApplyError> {
    let at = word(out, at)?;
    write_insn(out, at, value).ok_or(ApplyError::OutOfBounds)
}

fn get(out: &[u8], at: u64) -> Result<u32, ApplyError> {
    let at = usize::try_from(at).map_err(|_| ApplyError::OutOfBounds)?;
    read_insn(out, at).ok_or(ApplyError::OutOfBounds)
}

fn patch(out: &mut [u8], at: u64, insn: u32, field: Field, value: i64) -> Result<(), ApplyError> {
    let encoded = field
        .encode(insn, value)
        .map_err(|_| ApplyError::Overflow)?;
    put(out, at, encoded)
}

/// `add x0, x1, x0`: the thread pointer plus the offset a relaxed
/// general-dynamic sequence computed.
const ADD_X0_X1_X0: u32 = 0x8b00_0020;

/// Whether a general-dynamic sequence whose `add` is at `at` is followed by
/// `bl __tls_get_addr; nop`, the form GCC and clang emit and the one GNU ld
/// relaxes into four instructions.
fn gd_tail_is_call_nop(out: &[u8], at: u64) -> bool {
    let call = at.checked_add(4).and_then(|o| get(out, o).ok());
    let nop = at.checked_add(8).and_then(|o| get(out, o).ok());
    call.is_some_and(|c| c & 0xfc00_0000 == 0x9400_0000) && nop == Some(NOP)
}

/// Rewrites one instruction of a relaxed TLS sequence.
///
/// # Errors
///
/// [`ApplyError`] for sequences qld cannot rewrite, and for offsets that
/// do not fit the replacement instructions.
#[allow(clippy::too_many_lines)]
pub fn relax_tls(
    out: &mut [u8],
    offset: u64,
    kind: Kind,
    r_type: u32,
    values: RelaxValues,
) -> Result<(), ApplyError> {
    let tpoff = values.tpoff;
    let hi16 = |v: i64| ((v as u64) >> 16) as u32 & 0xffff;
    let lo16 = |v: i64| (v as u64) as u32 & 0xffff;
    let page_delta = |target: u64| (page(target) as i64).wrapping_sub(page(values.place) as i64);
    match kind {
        Kind::IeToLe => {
            if !insn::fits_unsigned(tpoff, 32) {
                return Err(ApplyError::Overflow);
            }
            let register = insn::destination_register(get(out, offset)?);
            match r_type {
                R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 => {
                    put(out, offset, insn::movz(register, hi16(tpoff), 16))
                }
                R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC => {
                    put(out, offset, insn::movk(register, lo16(tpoff), 0))
                }
                R_AARCH64_TLSIE_MOVW_GOTTPREL_G1 => {
                    let insn = get(out, offset)?;
                    patch(
                        out,
                        offset,
                        insn,
                        Field::Movw {
                            shift: 16,
                            check: MovwCheck::None,
                        },
                        tpoff,
                    )
                }
                R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC => {
                    let insn = get(out, offset)?;
                    patch(
                        out,
                        offset,
                        insn,
                        Field::Movw {
                            shift: 0,
                            check: MovwCheck::None,
                        },
                        tpoff,
                    )
                }
                _ => Err(ApplyError::BadInstruction),
            }
        }
        Kind::DescToLe | Kind::DescCallToLe => {
            if !insn::fits_unsigned(tpoff, 32) {
                return Err(ApplyError::Overflow);
            }
            match r_type {
                R_AARCH64_TLSDESC_ADR_PAGE21 => put(out, offset, insn::movz(0, hi16(tpoff), 16)),
                R_AARCH64_TLSDESC_LD64_LO12 => put(out, offset, insn::movk(0, lo16(tpoff), 0)),
                R_AARCH64_TLSDESC_ADD_LO12 | R_AARCH64_TLSDESC_CALL => put(out, offset, NOP),
                _ => Err(ApplyError::BadInstruction),
            }
        }
        Kind::DescToIe => match r_type {
            R_AARCH64_TLSDESC_ADR_PAGE21 => patch(
                out,
                offset,
                insn::adrp(0),
                Field::Adrp21,
                page_delta(values.got),
            ),
            R_AARCH64_TLSDESC_LD64_LO12 => patch(
                out,
                offset,
                insn::ldr_offset(0, 0),
                Field::LdSt {
                    scale: 3,
                    checked: false,
                },
                values.got as i64,
            ),
            R_AARCH64_TLSDESC_ADD_LO12 | R_AARCH64_TLSDESC_CALL => put(out, offset, NOP),
            _ => Err(ApplyError::BadInstruction),
        },
        Kind::GdToLe => match r_type {
            R_AARCH64_TLSGD_ADR_PAGE21 => {
                if gd_tail_is_call_nop(out, offset.wrapping_add(4)) {
                    if !insn::fits_unsigned(tpoff, 32) {
                        return Err(ApplyError::Overflow);
                    }
                    put(out, offset, insn::movz(0, hi16(tpoff), 16))
                } else {
                    put(out, offset, insn::MRS_TPIDR_X0)
                }
            }
            R_AARCH64_TLSGD_ADD_LO12_NC => {
                if gd_tail_is_call_nop(out, offset) {
                    if !insn::fits_unsigned(tpoff, 32) {
                        return Err(ApplyError::Overflow);
                    }
                    put(out, offset, insn::movk(0, lo16(tpoff), 0))?;
                    put(out, offset.wrapping_add(4), insn::MRS_TPIDR_X0 | 1)?;
                    put(out, offset.wrapping_add(8), ADD_X0_X1_X0)
                } else {
                    // Without the trailing `nop` there are only three slots:
                    // `mrs; add hi12; add lo12`, which needs a 24-bit offset.
                    if !insn::fits_unsigned(tpoff, 24) {
                        return Err(ApplyError::Overflow);
                    }
                    patch(out, offset, insn::add_imm(0, 0), Field::AddHi12, tpoff)?;
                    patch(
                        out,
                        offset.wrapping_add(4),
                        insn::add_imm(0, 0),
                        Field::Add12,
                        tpoff,
                    )
                }
            }
            _ => Err(ApplyError::BadInstruction),
        },
        Kind::GdToIe => match r_type {
            R_AARCH64_TLSGD_ADR_PAGE21 => patch(
                out,
                offset,
                insn::adrp(0),
                Field::Adrp21,
                page_delta(values.got),
            ),
            R_AARCH64_TLSGD_ADD_LO12_NC => {
                if !gd_tail_is_call_nop(out, offset) {
                    return Err(ApplyError::BadInstruction);
                }
                patch(
                    out,
                    offset,
                    insn::ldr_offset(0, 0),
                    Field::LdSt {
                        scale: 3,
                        checked: false,
                    },
                    values.got as i64,
                )?;
                put(out, offset.wrapping_add(4), insn::MRS_TPIDR_X0 | 1)?;
                put(out, offset.wrapping_add(8), ADD_X0_X1_X0)
            }
            _ => Err(ApplyError::BadInstruction),
        },
        Kind::LdToLe => match r_type {
            // `tpoff` is the distance from the thread pointer to the start
            // of the module's TLS block, which local-dynamic code uses as
            // its base.
            R_AARCH64_TLSLD_ADR_PAGE21 => put(out, offset, insn::MRS_TPIDR_X0),
            R_AARCH64_TLSLD_ADD_LO12_NC => {
                patch(out, offset, insn::add_imm(0, 0), Field::Add12Checked, tpoff)?;
                put(out, offset.wrapping_add(4), NOP)
            }
            _ => Err(ApplyError::BadInstruction),
        },
        _ => Err(ApplyError::BadInstruction),
    }
}

/// Whether the relocated `adrp`/`ldr` pair at `adrp` and `adrp + 4` loads the
/// GOT entry of a symbol at `target` in a way lld relaxes: the two
/// relocations are adjacent, name the same symbol without an addend, and
/// the instructions are `adrp xn` and a 64-bit `ldr xn, [xn, …]`, with
/// `target` within ±4 GiB of the `adrp`.
fn got_pair_is_relaxable(
    out: &[u8],
    base: u64,
    adrp: &Relocation,
    ldr: &Relocation,
    target: u64,
) -> bool {
    if adrp.offset.checked_add(4) != Some(ldr.offset)
        || adrp.symbol != ldr.symbol
        || adrp.addend != 0
        || ldr.addend != 0
    {
        return false;
    }
    let (Ok(first), Ok(second)) = (get(out, adrp.offset), get(out, ldr.offset)) else {
        return false;
    };
    let register = insn::destination_register(first);
    if !insn::is_adrp(first)
        || !insn::is_load_store_unsigned(second)
        || second >> 31 == 0
        || insn::destination_register(second) != register
        || insn::base_register(second) != register
    {
        return false;
    }
    let place = base.wrapping_add(adrp.offset);
    let delta = (page(target) as i64).wrapping_sub(page(place) as i64);
    insn::fits_signed(delta, 33)
}

/// Rewrites the `adrp xn; add xn, xn, …` at `offset` (`place` is its
/// address) into `nop; adr xn, target` when `target` is within the ±1 MiB
/// `adr` reaches from the second instruction.
fn relax_adrp_add(out: &mut [u8], offset: u64, place: u64, target: u64) -> bool {
    let Some(add_offset) = offset.checked_add(4) else {
        return false;
    };
    let delta = (target as i64).wrapping_sub(place.wrapping_add(4) as i64);
    if !(-insn::ADR_REACH..insn::ADR_REACH).contains(&delta) {
        return false;
    }
    let Ok(first) = get(out, offset) else {
        return false;
    };
    let Ok(adr) = Field::Adr21.encode(insn::adr(insn::destination_register(first)), delta) else {
        return false;
    };
    put(out, offset, NOP).is_ok() && put(out, add_offset, adr).is_ok()
}

/// The ADRP relaxations lld performs, applied to `out`, the already
/// relocated contents of a section at address `base` whose relocations
/// `relocs` yields in order:
///
/// - `adrp xn, :got:sym; ldr xn, [xn, :got_lo12:sym]` becomes
///   `adrp xn, sym; add xn, xn, :lo12:sym` when `got_target` gives the
///   symbol's address (it is defined, not preemptible and not an IFUNC,
///   and an absolute symbol only outside PIC). As in lld this is all or
///   nothing for a symbol within a section, because a branch may target
///   the `ldr` of a pair: one GOT access that cannot be relaxed keeps them
///   all. The GOT entry itself stays, as in lld.
/// - `adrp xn, sym; add xn, xn, :lo12:sym`, including one the first
///   relaxation produced, becomes `nop; adr xn, sym` when the symbol is
///   within 1 MiB. The address is read back from the relocated pair.
///
/// Both need the relocations of the pair to be adjacent, name the same
/// symbol with a zero addend, and the instructions to use one register.
/// A relocation at an offset in `patched` (sorted) no longer applies there,
/// because a Cortex-A53 erratum patch moved its instruction: as in lld it
/// counts as a branch, not as half of a pair.
///
/// GNU ld does neither; `--no-relax` turns both off, so the caller only
/// runs this under `--relax`.
pub fn relax_adrp_pairs(
    out: &mut [u8],
    relocs: impl Iterator<Item = Relocation>,
    base: u64,
    patched: &[u64],
    got_target: &dyn Fn(u32) -> Option<u64>,
) {
    let kind = |r: &Relocation| {
        if !patched.is_empty() && patched.binary_search(&r.offset).is_ok() {
            R_AARCH64_JUMP26
        } else {
            r.r_type
        }
    };
    // GOT pairs found relaxable, and symbols with a GOT access that is not:
    // the pairs are rewritten once the whole section has been seen.
    let mut pairs: Vec<(Relocation, u64)> = Vec::new();
    let mut unrelaxable: Vec<u32> = Vec::new();
    let mut relocs = relocs.peekable();
    while let Some(rel) = relocs.next() {
        match kind(&rel) {
            R_AARCH64_ADR_GOT_PAGE => {
                if let Some(next) = relocs.peek()
                    && kind(next) == R_AARCH64_LD64_GOT_LO12_NC
                    && let Some(target) = got_target(rel.symbol)
                    && got_pair_is_relaxable(out, base, &rel, next, target)
                {
                    pairs.push((rel, target));
                    relocs.next();
                } else {
                    unrelaxable.push(rel.symbol);
                }
            }
            R_AARCH64_LD64_GOT_LO12_NC => unrelaxable.push(rel.symbol),
            R_AARCH64_ADR_PREL_PG_HI21 => {
                let Some(next) = relocs.peek() else { continue };
                if kind(next) != R_AARCH64_ADD_ABS_LO12_NC
                    || rel.offset.checked_add(4) != Some(next.offset)
                    || rel.symbol != next.symbol
                    || rel.addend != 0
                    || next.addend != 0
                {
                    continue;
                }
                let (Ok(first), Ok(second)) = (get(out, rel.offset), get(out, next.offset)) else {
                    continue;
                };
                let register = insn::destination_register(first);
                if !insn::is_adrp(first)
                    || !insn::is_add_imm64(second)
                    || insn::destination_register(second) != register
                    || insn::base_register(second) != register
                {
                    continue;
                }
                // The pair was relocated: `adrp` holds Page(S) - Page(P) and
                // `add` the low 12 bits of S.
                let place = base.wrapping_add(rel.offset);
                let target = page(place)
                    .wrapping_add_signed(insn::adrp_offset(first))
                    .wrapping_add(insn::add_immediate(second));
                if relax_adrp_add(out, rel.offset, place, target) {
                    relocs.next();
                }
            }
            _ => {}
        }
    }
    if pairs.is_empty() {
        return;
    }
    unrelaxable.sort_unstable();
    for (rel, target) in pairs {
        if unrelaxable.binary_search(&rel.symbol).is_ok() {
            continue;
        }
        let Ok(first) = get(out, rel.offset) else {
            continue;
        };
        let register = insn::destination_register(first);
        let place = base.wrapping_add(rel.offset);
        let delta = (page(target) as i64).wrapping_sub(page(place) as i64);
        let add_offset = rel.offset.wrapping_add(4);
        if patch(out, rel.offset, insn::adrp(register), Field::Adrp21, delta).is_err()
            || patch(
                out,
                add_offset,
                insn::add_imm(register, register),
                Field::Add12,
                target as i64,
            )
            .is_err()
        {
            continue;
        }
        relax_adrp_add(out, rel.offset, place, target);
    }
}

/// Replaces a `bl`/`b` to an undefined weak symbol with a `nop`, as GNU ld
/// does: the symbol has no address, so the call is skipped rather than
/// branching to zero.
///
/// # Errors
///
/// [`ApplyError::OutOfBounds`] when the instruction is outside the section.
pub fn nop_undefined_branch(out: &mut [u8], offset: u64, r_type: u32) -> Result<bool, ApplyError> {
    if !matches!(r_type, R_AARCH64_CALL26 | R_AARCH64_JUMP26) {
        return Ok(false);
    }
    put(out, offset, NOP)?;
    Ok(true)
}

/// Fills `out` with `nop` instructions; a partial word is zeroed.
pub fn write_nops(out: &mut [u8]) {
    let (words, rest) = out.as_chunks_mut::<4>();
    for word in words {
        *word = NOP.to_le_bytes();
    }
    rest.fill(0);
}

/// `stp x16, x30, [sp, #-16]!`.
const STP_X16_X30: u32 = 0xa9bf_7bf0;

/// Writes the sequence that loads `.got.plt` slot `slot` into `x17` and
/// branches to it (authenticating it first when `authenticate`), at
/// address `at` in `out` starting at `start`, then pads with `nop` up to
/// `end`.
fn write_got_jump(
    out: &mut [u8],
    start: u64,
    at: u64,
    slot: u64,
    end: u64,
    authenticate: bool,
) -> Result<(), ApplyError> {
    let delta = (page(slot) as i64).wrapping_sub(page(at) as i64);
    patch(out, start, insn::adrp(16), Field::Adrp21, delta)?;
    patch(
        out,
        start.wrapping_add(4),
        insn::ldr_offset(17, 16),
        Field::LdSt {
            scale: 3,
            checked: false,
        },
        slot as i64,
    )?;
    patch(
        out,
        start.wrapping_add(8),
        insn::add_imm(16, 16),
        Field::Add12,
        slot as i64,
    )?;
    let mut next = start.wrapping_add(12);
    if authenticate {
        put(out, next, insn::AUTIA1716)?;
        next = next.wrapping_add(4);
    }
    put(out, next, insn::BR_X17)?;
    let mut pad = next.wrapping_add(4);
    while pad < end {
        put(out, pad, NOP)?;
        pad = pad.wrapping_add(4);
    }
    Ok(())
}

/// Writes the PLT header at address `plt`: save `x16`/`x30`, then jump to
/// the resolver through `.got.plt[2]`.
///
/// # Errors
///
/// [`ApplyError`] when `.got.plt` is more than 4 GiB from `.plt`.
pub fn write_plt_header(
    out: &mut [u8],
    plt: u64,
    got_plt: u64,
    flags: PltFlags,
) -> Result<(), ApplyError> {
    let mut at = 0u64;
    if flags.landing_pad {
        put(out, at, insn::BTI_C)?;
        at = at.wrapping_add(4);
    }
    put(out, at, STP_X16_X30)?;
    at = at.wrapping_add(4);
    let slot = got_plt.wrapping_add(16);
    // The header jumps to the resolver unauthenticated, as in GNU ld: the
    // `.got.plt` slot it reads is written by the dynamic linker unsigned.
    write_got_jump(out, at, plt.wrapping_add(at), slot, 32, false)
}

/// The size of a `.plt`, `.plt.got` or IFUNC entry: 16 bytes, or GNU ld's
/// 24 when it starts with `bti c` or authenticates with `autia1716`.
#[must_use]
pub fn plt_entry_size(flags: PltFlags) -> u64 {
    if flags.entry_landing_pad || flags.authenticate {
        24
    } else {
        16
    }
}

/// The shape of a `.plt.got` entry. It jumps through an ordinary GOT
/// entry, which `GLOB_DAT` fills with an unsigned address, so it never
/// authenticates; only `.got.plt` slots are signed under `-z pac-plt`.
#[must_use]
pub fn plt_got_flags(flags: PltFlags) -> PltFlags {
    PltFlags {
        authenticate: false,
        ..flags
    }
}

/// Android's legacy note and the newer dynamic tags describe the same
/// loader request. The two formats assign different numbers to the modes.
#[derive(Clone, Copy, Debug)]
pub struct Memtag {
    asynchronous: bool,
    heap: bool,
    stack: bool,
}

impl Memtag {
    /// The loader request for this ELF output, if enabled.
    #[must_use]
    pub fn request(arch: super::Arch, options: &crate::args::LinkOptions) -> Option<Self> {
        use crate::args::AndroidMemtagMode;
        if arch != super::Arch::AArch64
            || options
                .output_format
                .as_ref()
                .is_some_and(crate::args::OutputFormat::is_raw)
        {
            return None;
        }
        let flags = options.aarch64;
        let asynchronous = match flags.memtag_mode? {
            AndroidMemtagMode::Disabled => return None,
            AndroidMemtagMode::Sync => false,
            AndroidMemtagMode::Async => true,
        };
        Some(Self {
            asynchronous,
            heap: flags.memtag_heap,
            stack: flags.memtag_stack,
        })
    }

    pub(crate) fn dynamic_tags(self) -> [(i64, u64); 3] {
        const DT_AARCH64_MEMTAG_MODE: i64 = 0x7000_0009;
        const DT_AARCH64_MEMTAG_HEAP: i64 = 0x7000_000b;
        const DT_AARCH64_MEMTAG_STACK: i64 = 0x7000_000c;
        [
            (DT_AARCH64_MEMTAG_MODE, u64::from(self.asynchronous)),
            (DT_AARCH64_MEMTAG_HEAP, u64::from(self.heap)),
            (DT_AARCH64_MEMTAG_STACK, u64::from(self.stack)),
        ]
    }

    pub(crate) const NOTE_SIZE: u64 = 24;

    pub(crate) fn write_note<E: crate::elf::read::Endian>(self, out: &mut [u8]) {
        const NT_ANDROID_TYPE_MEMTAG: u32 = 4;
        let level = if self.asynchronous { 1 } else { 2 };
        let descriptor = level | (u32::from(self.heap) << 2) | (u32::from(self.stack) << 3);
        let words = [
            E::put_u32(8),
            E::put_u32(4),
            E::put_u32(NT_ANDROID_TYPE_MEMTAG),
            *b"Andr",
            *b"oid\0",
            E::put_u32(descriptor),
        ];
        for (part, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            part.copy_from_slice(&word);
        }
    }
}

/// `DT_AARCH64_BTI_PLT`: the PLT has BTI landing pads.
pub const DT_AARCH64_BTI_PLT: i64 = 0x7000_0001;
/// `DT_AARCH64_PAC_PLT`: PLT entries authenticate what they load.
pub const DT_AARCH64_PAC_PLT: i64 = 0x7000_0003;

/// The dynamic tags that describe a PLT of shape `flags` to the dynamic
/// linker, as GNU ld writes them after `DT_RELAENT` when there is a PLT.
pub fn plt_dynamic_tags(arch: super::Arch, flags: PltFlags) -> impl Iterator<Item = i64> {
    let aarch64 = arch == super::Arch::AArch64;
    [
        (flags.landing_pad, DT_AARCH64_BTI_PLT),
        (flags.authenticate, DT_AARCH64_PAC_PLT),
    ]
    .into_iter()
    .filter(move |&(on, _)| on && aarch64)
    .map(|(_, tag)| tag)
}

/// The error for a branch (relocation `label` against `symbol`) that needs
/// a range-extension thunk when the nearest one is `distance` bytes away,
/// which is out of reach too. Thunk pools go between input sections
/// ([`super::thunk`]), so this happens only in the middle of an input
/// section of more than a branch's reach, `section_size` bytes long; GNU
/// ld and lld cannot link such a branch either.
#[must_use]
pub fn thunk_out_of_reach(label: &str, symbol: &str, distance: u64, section_size: usize) -> String {
    format!(
        "relocation {label} out of range: the branch needs a range-extension thunk, and the \
         nearest place for one is {distance:#x} bytes away, beyond the 128 MiB a branch reaches; \
         thunks go between input sections, and this one is {section_size:#x} bytes long; \
         references '{symbol}'"
    )
}

/// `DT_AARCH64_VARIANT_PCS`: a `.plt` relocation is against a symbol
/// marked [`STO_AARCH64_VARIANT_PCS`], which the dynamic linker must bind
/// before the first call.
pub const DT_AARCH64_VARIANT_PCS: i64 = 0x7000_0005;
/// `STO_AARCH64_VARIANT_PCS` in `st_other`: the function may not follow
/// the base procedure call standard (a vector or SVE function, say), so
/// the lazy binding trampoline, which preserves only what that standard
/// passes arguments in, must not run in a call to it.
pub const STO_AARCH64_VARIANT_PCS: u8 = 0x80;

/// The architecture's `st_other` bits of each `.dynsym` entry in `entries`
/// (`None` for an entry that is not a symbol): [`STO_AARCH64_VARIANT_PCS`]
/// for a symbol any input marks with it, whether it defines the symbol or
/// only refers to it, as GNU ld merges the mark. Empty when the output is
/// not AArch64 or no entry is marked.
#[must_use]
pub fn variant_pcs_marks<F: crate::elf::read::ElfFormat>(
    refs: &crate::elf::refs::Refs<'_, '_, F>,
    arch: super::Arch,
    entries: &[Option<crate::ids::SymbolId>],
) -> Vec<u8> {
    if arch != super::Arch::AArch64 || entries.is_empty() {
        return Vec::new();
    }
    let mut marked: Vec<crate::ids::SymbolId> = refs
        .files
        .par_iter()
        .enumerate()
        .flat_map_iter(|(file, input)| {
            let object = input.object.as_ref();
            let symbols = object.map(|object| {
                let globals = object.elf.symbols().iter_raw().skip(object.first_global);
                let ids = refs.resolution.symbol_ids(crate::ids::FileId::new(file));
                globals.zip(ids)
            });
            symbols
                .into_iter()
                .flatten()
                .filter(|(raw, _)| raw.st_other & STO_AARCH64_VARIANT_PCS != 0)
                .map(|(_, &id)| id)
        })
        .collect();
    marked.sort_unstable();
    marked.dedup();
    let marks: Vec<u8> = entries
        .iter()
        .map(|entry| {
            let Some(id) = *entry else {
                return 0;
            };
            // A shared library's definition carries the mark in its own
            // symbol table.
            let marked = marked.binary_search(&id).is_ok()
                || refs
                    .global_target(id, true)
                    .raw
                    .is_some_and(|raw| raw.st_other & STO_AARCH64_VARIANT_PCS != 0);
            if marked { STO_AARCH64_VARIANT_PCS } else { 0 }
        })
        .collect();
    if marks.iter().all(|&mark| mark == 0) {
        Vec::new()
    } else {
        marks
    }
}

/// Writes a `.plt`, `.plt.got` or IFUNC entry at address `entry` that jumps
/// through the GOT word at `slot`: GNU ld's `adrp x16; ldr x17; add x16;
/// br x17`, preceded by `bti c` in an executable's BTI PLT and with
/// `autia1716` before the branch under `-z pac-plt`, padded to
/// [`plt_entry_size`] with `nop`.
///
/// # Errors
///
/// [`ApplyError`] when the slot is more than 4 GiB from the entry.
pub fn write_plt_entry(
    out: &mut [u8],
    entry: u64,
    slot: u64,
    flags: PltFlags,
) -> Result<(), ApplyError> {
    let mut at = 0u64;
    if flags.entry_landing_pad {
        put(out, at, insn::BTI_C)?;
        at = at.wrapping_add(4);
    }
    write_got_jump(
        out,
        at,
        entry.wrapping_add(at),
        slot,
        plt_entry_size(flags),
        flags.authenticate,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec() -> ClassifyContext {
        ClassifyContext::static_exec(true)
    }

    fn shared() -> ClassifyContext {
        ClassifyContext {
            relax_got: false,
            pic: true,
            tls: TlsMode::Dynamic,
            tls_ld: TlsMode::Dynamic,
            code: true,
            tls_symbol: false,
            through_plt: false,
        }
    }

    #[test]
    fn data_and_branch_types_are_classified() {
        assert_eq!(
            classify(R_AARCH64_ABS64, exec()).unwrap(),
            Class::new(Kind::Abs, Width::W64)
        );
        assert_eq!(
            classify(R_AARCH64_CALL26, exec()).unwrap().width,
            Width::Field(Field::Branch26)
        );
        assert_eq!(
            classify(R_AARCH64_ADR_PREL_PG_HI21, exec()).unwrap().kind,
            Kind::Page
        );
        assert_eq!(
            classify(R_AARCH64_LDST64_ABS_LO12_NC, exec())
                .unwrap()
                .width,
            Width::Field(Field::LdSt {
                scale: 3,
                checked: false
            })
        );
    }

    #[test]
    fn unsupported_types_are_rejected() {
        for r_type in [
            R_AARCH64_COPY,
            R_AARCH64_GLOB_DAT,
            R_AARCH64_JUMP_SLOT,
            R_AARCH64_RELATIVE,
            R_AARCH64_IRELATIVE,
            R_AARCH64_AUTH_ABS64,
            0xdead,
        ] {
            assert_eq!(
                classify(r_type, exec()),
                Err(ClassifyError::Unsupported),
                "type {r_type:#x}"
            );
        }
    }

    #[test]
    fn got_and_tls_use_the_right_slot() {
        let got = classify(R_AARCH64_ADR_GOT_PAGE, exec()).unwrap();
        assert_eq!(got.kind, Kind::GotPage);
        assert_eq!(got.slot, GotKind::Address);
        assert!(got.needs_got());
        let ie = classify(R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, shared()).unwrap();
        assert_eq!(ie.slot, GotKind::TpOff);
        assert!(ie.needs_gottpoff());
        let gd = classify(R_AARCH64_TLSGD_ADR_PAGE21, shared()).unwrap();
        assert_eq!(gd.slot, GotKind::TlsGd);
        let desc = classify(R_AARCH64_TLSDESC_LD64_LO12, shared()).unwrap();
        assert_eq!(desc.slot, GotKind::TlsDesc);
        assert!(desc.is_tls());
    }

    #[test]
    fn executables_relax_tls() {
        assert_eq!(
            classify(R_AARCH64_TLSGD_ADR_PAGE21, exec()).unwrap().kind,
            Kind::GdToLe
        );
        let add = classify(R_AARCH64_TLSGD_ADD_LO12_NC, exec()).unwrap();
        assert_eq!(add.kind, Kind::GdToLe);
        assert!(add.skip_next);
        assert_eq!(
            classify(R_AARCH64_TLSDESC_CALL, exec()).unwrap().kind,
            Kind::DescCallToLe
        );
        assert_eq!(
            classify(R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, exec())
                .unwrap()
                .kind,
            Kind::IeToLe
        );
    }

    /// The instruction sequences GNU ld 2.45 produces for the same inputs.
    #[test]
    fn tls_relaxation_matches_gnu_ld() {
        let values = RelaxValues {
            tpoff: 0x48,
            ..RelaxValues::default()
        };
        // adrp x0, :tlsgd:v; add x0, x0, :tlsgd_lo12:v; bl __tls_get_addr; nop
        let mut code = Vec::new();
        for word in [0x9000_0000u32, 0x9100_0000, 0x9400_0000, NOP] {
            code.extend_from_slice(&word.to_le_bytes());
        }
        relax_tls(
            &mut code,
            0,
            Kind::GdToLe,
            R_AARCH64_TLSGD_ADR_PAGE21,
            values,
        )
        .unwrap();
        relax_tls(
            &mut code,
            4,
            Kind::GdToLe,
            R_AARCH64_TLSGD_ADD_LO12_NC,
            values,
        )
        .unwrap();
        let words: Vec<u32> = code
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        assert_eq!(
            words,
            [0xd2a0_0000, 0xf280_0900, 0xd53b_d041, 0x8b00_0020],
            "movz x0, #0, lsl #16; movk x0, #0x48; mrs x1, tpidr_el0; add x0, x1, x0"
        );

        // adrp x0, :tlsdesc:v; ldr x1, [x0]; add x0, x0, #0; blr x1
        let mut code = Vec::new();
        for word in [0x9000_0000u32, 0xf940_0001, 0x9100_0000, 0xd63f_0020] {
            code.extend_from_slice(&word.to_le_bytes());
        }
        for (offset, r_type) in [
            (0, R_AARCH64_TLSDESC_ADR_PAGE21),
            (4, R_AARCH64_TLSDESC_LD64_LO12),
            (8, R_AARCH64_TLSDESC_ADD_LO12),
            (12, R_AARCH64_TLSDESC_CALL),
        ] {
            relax_tls(&mut code, offset, Kind::DescToLe, r_type, values).unwrap();
        }
        let words: Vec<u32> = code
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        assert_eq!(words, [0xd2a0_0000, 0xf280_0900, NOP, NOP]);

        // adrp x0, :gottprel:v; ldr x0, [x0, #:gottprel_lo12:v]
        let mut code = Vec::new();
        for word in [0x9000_0000u32, 0xf940_0000] {
            code.extend_from_slice(&word.to_le_bytes());
        }
        relax_tls(
            &mut code,
            0,
            Kind::IeToLe,
            R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
            values,
        )
        .unwrap();
        relax_tls(
            &mut code,
            4,
            Kind::IeToLe,
            R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
            values,
        )
        .unwrap();
        let words: Vec<u32> = code
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        assert_eq!(words, [0xd2a0_0000, 0xf280_0900]);
    }

    fn insn_words(code: &[u8]) -> Vec<u32> {
        code.as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect()
    }

    fn rel(offset: u64, r_type: u32, symbol: u32) -> Relocation {
        Relocation {
            offset,
            symbol,
            r_type,
            addend: 0,
        }
    }

    /// The ADRP relaxations produce what lld 23 does for the same pairs.
    #[test]
    fn adrp_pairs_relax_like_lld() {
        // At 0x10000: adrp x0, :got:a; ldr x0, [x0, #0x10] (GOT at 0x20010),
        // adrp x1, b; add x1, x1, #0x40 (b at 0x20040),
        // adrp x2, :got:c; ldr x2, [x2, #0x18] (c at 0x50_0000).
        let mut code = Vec::new();
        for word in [
            0x9000_0080u32, // adrp x0, 0x20000
            0xf940_0800,    // ldr x0, [x0, #0x10]
            0x9000_0081,    // adrp x1, 0x20000
            0x9101_0021,    // add x1, x1, #0x40
            0x9000_0082,    // adrp x2, 0x20000
            0xf940_0c42,    // ldr x2, [x2, #0x18]
        ] {
            code.extend_from_slice(&word.to_le_bytes());
        }
        let relocs = [
            rel(0, R_AARCH64_ADR_GOT_PAGE, 1),
            rel(4, R_AARCH64_LD64_GOT_LO12_NC, 1),
            rel(8, R_AARCH64_ADR_PREL_PG_HI21, 2),
            rel(12, R_AARCH64_ADD_ABS_LO12_NC, 2),
            rel(16, R_AARCH64_ADR_GOT_PAGE, 3),
            rel(20, R_AARCH64_LD64_GOT_LO12_NC, 3),
        ];
        let target = |symbol: u32| match symbol {
            1 => Some(0x2_0100),
            3 => Some(0x50_0000),
            _ => None,
        };
        let mut relaxed = code.clone();
        relax_adrp_pairs(&mut relaxed, relocs.into_iter(), 0x1_0000, &[], &target);
        let words = insn_words(&relaxed);
        // nop; adr x0, 0x20100 (from 0x10004).
        assert_eq!(words[0], NOP);
        assert_eq!(
            words[1],
            Field::Adr21
                .encode(insn::adr(0), 0x2_0100 - 0x1_0004)
                .unwrap()
        );
        // nop; adr x1, 0x20040.
        assert_eq!(words[2], NOP);
        assert_eq!(
            words[3],
            Field::Adr21
                .encode(insn::adr(1), 0x2_0040 - 0x1_000c)
                .unwrap()
        );
        // Out of `adr` range: adrp x2, 0x500000; add x2, x2, #0.
        assert_eq!(
            words[4],
            Field::Adrp21
                .encode(insn::adrp(2), 0x50_0000 - 0x1_0000)
                .unwrap()
        );
        assert_eq!(words[5], insn::add_imm(2, 2));

        // A patched `ldr` is not half of a pair, and makes its symbol's
        // other GOT accesses in the section stay too.
        let mut relocs = relocs;
        relocs[4].symbol = 1;
        relocs[5].symbol = 1;
        let mut kept = code.clone();
        relax_adrp_pairs(&mut kept, relocs.into_iter(), 0x1_0000, &[20], &target);
        let kept_words = insn_words(&kept);
        assert_eq!(kept_words[..2], insn_words(&code)[..2]);
        assert_eq!(kept_words[2], NOP, "ADRP+ADD is independent");
        assert_eq!(kept_words[4..], insn_words(&code)[4..]);
    }

    /// The PLT GNU ld 2.45 writes for a dynamic executable whose `.plt` is
    /// at 0x5f0 and `.got.plt` at 0x1ffe8.
    #[test]
    fn plt_matches_gnu_ld() {
        let mut header = [0u8; 32];
        write_plt_header(&mut header, 0x5f0, 0x1ffe8, PltFlags::default()).unwrap();
        let words: Vec<u32> = header
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        assert_eq!(
            words,
            [
                0xa9bf_7bf0, // stp x16, x30, [sp, #-16]!
                0xf000_00f0, // adrp x16, 1f000
                0xf947_fe11, // ldr x17, [x16, #4088]
                0x913f_e210, // add x16, x16, #0xff8
                0xd61f_0220, // br x17
                NOP,
                NOP,
                NOP,
            ]
        );
        let mut entry = [0u8; 16];
        write_plt_entry(&mut entry, 0x610, 0x20000, PltFlags::default()).unwrap();
        let words: Vec<u32> = entry
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        assert_eq!(words, [0x9000_0110, 0xf940_0211, 0x9100_0210, 0xd61f_0220]);
        // With BTI the entry grows to 24 bytes and starts with `bti c`.
        let mut entry = [0u8; 24];
        write_plt_entry(
            &mut entry,
            0x6a0,
            0x20000,
            PltFlags {
                landing_pad: true,
                entry_landing_pad: true,
                authenticate: false,
                pic: false,
                ..PltFlags::default()
            },
        )
        .unwrap();
        let words: Vec<u32> = entry
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        assert_eq!(
            words,
            [
                0xd503_245f,
                0x9000_0110,
                0xf940_0211,
                0x9100_0210,
                0xd61f_0220,
                NOP
            ]
        );
        // `-z pac-plt`: `autia1716` before the branch, with or without BTI.
        for (landing, expected) in [
            (
                false,
                [
                    0x9000_0110,
                    0xf940_0211,
                    0x9100_0210,
                    0xd503_219f,
                    0xd61f_0220,
                    NOP,
                ],
            ),
            (
                true,
                [
                    0xd503_245f,
                    0x9000_0110,
                    0xf940_0211,
                    0x9100_0210,
                    0xd503_219f,
                    0xd61f_0220,
                ],
            ),
        ] {
            let flags = PltFlags {
                landing_pad: landing,
                entry_landing_pad: landing,
                authenticate: true,
                pic: false,
                ..PltFlags::default()
            };
            assert_eq!(plt_entry_size(flags), 24);
            let mut entry = [0u8; 24];
            write_plt_entry(&mut entry, 0x6a0, 0x20000, flags).unwrap();
            assert_eq!(insn_words(&entry), expected, "bti: {landing}");
        }
    }
}
