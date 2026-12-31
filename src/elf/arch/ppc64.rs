//! PowerPC64 little-endian (ELFv2) relocations: classification, the TOC,
//! call stubs, the TLS relaxations and the PLT.
//!
//! [`classify`] turns a relocation type into a [`Class`]: what the ABI
//! says to compute ([`Kind`]), which GOT entry it reads ([`GotKind`]) and
//! which instruction field holds the result (`Field`). The relocation
//! scan and the writer both use it, so they always agree.
//!
//! **The TOC.** Code addresses data relative to `r2`, the TOC pointer,
//! which is `.got + 0x8000` (the symbol `.TOC.`); the first `.got` word
//! holds that value. TOC-relative relocations (`TOC16*`) compute
//! `S + A - .TOC.` and GOT-indirect ones (`GOT16*`) `G + A - .TOC.`, which
//! is what [`Kind::GotRel`] and [`Kind::GotSlotRel`] compute on this
//! architecture, whose GOT base is the TOC pointer. As in GNU ld and lld,
//! an `addis rT, r2, x@ha` whose `#ha` is zero becomes a `nop`, and the
//! instruction that used `rT` uses `r2` instead (`Field::HaToc` and its
//! companions). An access through a compiler-generated `.toc` entry that
//! holds the address of a non-preemptible symbol reads the symbol's address
//! TOC-relative instead of loading it ([`toc_indirection`]).
//!
//! **Calls.** A function has a global entry point, which computes `r2`
//! from `r12`, and a local entry point after it (`st_other` bits 5-7). A
//! `bl` to a function of the same output enters it at the local entry
//! point, since `r2` is already right. A call to a preemptible function
//! goes through a PLT call stub in `.plt.sec` that saves `r2` in the
//! caller's frame and loads the target from its `.got.plt` slot; the `nop`
//! after the `bl` becomes `ld r2, 24(r1)` to restore it. `bl` reaches
//! ±32 MiB; farther branches go through the range-extension thunks of
//! [`crate::elf::arch::thunk`], which compute their target from the program
//! counter and so also serve Power10 callers that do not maintain `r2`
//! (`R_PPC64_REL24_NOTOC`): through one they call a function needing the
//! TOC at its global entry point, or a PLT entry by loading its word
//! PC-relatively. A caller that keeps `r2` calls a function that clobbers
//! it (`st_other` 1) through a thunk that saves `r2` first, restored by
//! the `nop` after the call as for PLT calls. Every called preemptible
//! function gets its own PLT slot (no `.plt.got`), and a dynamic output's
//! `IRELATIVE` relocations go to `.rela.dyn`, as with GNU ld.
//!
//! **Function addresses.** The address of an IFUNC, or of a shared
//! library's function in an executable that is not position-independent, is
//! not that of a call stub, which finds the PLT word from the caller's
//! `r2`: a pointer can be called from another module, whose `r2` differs.
//! It is that of a *global entry stub* of its own
//! ([`crate::elf::synth::Synth::global_entries`], after the call stubs),
//! which finds the word from `r12`, as the ABI's global entry points do.
//!
//! **Several TOC pointers** serve small-model code whose entries are out of
//! reach of one; see [`super::ppc64_toc`].
//!
//! **Inline PLT calls.** `-fno-plt` and `-mlongcall` code saves `r2`, loads
//! the function's PLT word itself and calls through `ctr`; relocations on
//! each instruction say so ([`is_inline_plt`]). The sequence stays for a
//! function reached through the PLT, reading its `.got.plt` slot. For any
//! other it becomes a direct call, as with GNU ld: the `bctrl` a `bl`, the
//! rest `nop`s, whatever the distance, since thunks serve the `bl`.
//!
//! **The PLT.** `.plt` is the lazy-binding code the ABI calls `.glink`: a
//! 60-byte resolver, then one `b` back to it per PLT slot. `.got.plt` holds
//! the slots after two words the dynamic linker fills (the resolver and the
//! link map), and `DT_PPC64_GLINK` points 32 bytes before the first lazy
//! entry, as glibc expects. The dynamic linker initializes every slot
//! itself, so the slots are left zero.
//!
//! **TLS** follows the ELFv2 ABI and lld: in an executable,
//! general-dynamic and local-dynamic accesses to the executable's own
//! variables become local-exec, general-dynamic accesses to a shared
//! library's variables become initial-exec, and initial-exec becomes
//! local-exec. The `R_PPC64_TLSGD`/`R_PPC64_TLSLD` marker on the
//! `bl __tls_get_addr` rewrites the call, whose own relocation is then
//! skipped. The thread pointer (`r13`) is 0x7000 bytes past the start of
//! the TLS block, and `@dtprel` offsets are biased by 0x8000.
//! `R_PPC64_GOT_DTPREL16_*` load such an offset from a GOT entry of its
//! own ([`GotKind::DtpOff`]), which is never relaxed.
//!
//! **Linker-provided code.** GCC's `-Os` code calls out-of-line register
//! save and restore routines (`_savegpr0_14`, …) that the linker defines
//! when nothing else does ([`save_restore_objects`]), in both ABIs.

#![deny(clippy::arithmetic_side_effects)]

use crate::arch::ppc64::{
    self as insn, ADD_R3_R3_R13, ADDI_R3_R3, ADDI_R3_R3_4096, ADDIS_R3_R13, ADDIS_R13, Field,
    LD_R2_24_R1, NOP, PADDI_R3_R13, PADDI_R3_R13_4096, PADDI_R13, d_offset, read_insn,
    read_prefixed, write_insn, write_prefixed,
};
use crate::elf::read::consts::ppc64::*;
use crate::elf::read::{Endian, Relocation, Relocations};

use super::{
    ApplyError, Branch, Class, ClassifyContext, ClassifyError, GotKind, Kind, RelaxValues, TlsMode,
    Width,
};

const fn class(kind: Kind, field: Field) -> Class {
    Class::new(kind, Width::Ppc(field))
}

const fn got(kind: Kind, field: Field, slot: GotKind) -> Class {
    Class::new(kind, Width::Ppc(field)).through(slot)
}

const fn relax(kind: Kind) -> Class {
    Class::new(kind, Width::None)
}

/// Whether the prefixed instruction at `offset` of `data` is a `pld`,
/// which a GOT-indirect access can turn into a `paddi`.
fn is_pld<E: Endian>(data: &[u8], offset: u64) -> bool {
    usize::try_from(offset)
        .ok()
        .and_then(|at| read_prefixed::<E>(data, at))
        .is_some_and(|insn| insn & 0xfc00_0000 == 0xe400_0000)
}

/// Classifies PowerPC64 relocation `r_type` at `offset` in section `data`.
///
/// # Errors
///
/// [`ClassifyError::Unsupported`] for types qld does not link: the
/// dynamic-only types, the section-relative and 34-bit absolute forms,
/// and, in ELFv1 code, the inline PLT sequences, which compilers emit only
/// for ELFv2; [`ClassifyError::BadTlsInstruction`] for a TLS access
/// in a form that cannot be relaxed (the `_HI` halves).
#[allow(clippy::too_many_lines)]
// Out of line: large, and not to be inlined into the other architectures'
// relocation loops.
#[inline(never)]
pub fn classify<E: Endian>(
    r_type: u32,
    data: &[u8],
    offset: u64,
    context: ClassifyContext,
) -> Result<Class, ClassifyError> {
    use Field as F;
    use Kind as K;
    let tls = context.tls;
    let tls_ld = context.tls_ld;
    let r_type = base_type(r_type);
    Ok(match r_type {
        R_PPC64_NONE
        | R_PPC64_TOCSAVE
        | R_PPC64_ENTRY
        | R_PPC64_GNU_VTINHERIT
        | R_PPC64_GNU_VTENTRY => Class::new(K::None, Width::None),

        // Absolute data and instruction fields.
        R_PPC64_ADDR64 | R_PPC64_UADDR64 => Class::new(K::Abs, Width::W64),
        // `S + A` with `S` the function's local entry point
        // ([`entry_offset`]), which only a definition in this output has
        // ([`binds_locally`]).
        R_PPC64_ADDR64_LOCAL => Class::new(K::Abs, Width::W64),
        // The TOC pointer, `.TOC. + A`: the second doubleword of an ELFv1
        // function descriptor, or `.quad .TOC.@tocbase`.
        R_PPC64_TOC => Class::new(K::GotBase, Width::W64),
        R_PPC64_ADDR32 | R_PPC64_UADDR32 => Class::new(K::Abs, Width::Any32),
        R_PPC64_ADDR16 | R_PPC64_UADDR16 => class(K::Abs, F::Half16),
        R_PPC64_ADDR16_LO => class(K::Abs, F::Lo),
        R_PPC64_ADDR16_HI => class(K::Abs, F::Hi),
        R_PPC64_ADDR16_HA => class(K::Abs, F::Ha),
        R_PPC64_ADDR16_HIGH => class(K::Abs, F::High),
        R_PPC64_ADDR16_HIGHA => class(K::Abs, F::Higha),
        R_PPC64_ADDR16_HIGHER => class(K::Abs, F::Higher),
        R_PPC64_ADDR16_HIGHERA => class(K::Abs, F::Highera),
        R_PPC64_ADDR16_HIGHEST => class(K::Abs, F::Highest),
        R_PPC64_ADDR16_HIGHESTA => class(K::Abs, F::Highesta),
        R_PPC64_ADDR16_DS => class(K::Abs, F::Ds),
        R_PPC64_ADDR16_LO_DS => class(K::Abs, F::LoDs),
        R_PPC64_ADDR24 => class(K::Abs, F::Addr24),
        R_PPC64_ADDR14 | R_PPC64_ADDR14_BRTAKEN | R_PPC64_ADDR14_BRNTAKEN => {
            class(K::Abs, F::Addr14)
        }

        // PC-relative data, halves and branches.
        R_PPC64_REL64 => Class::new(K::Pc, Width::W64),
        R_PPC64_REL32 => Class::new(K::Pc, Width::I32),
        R_PPC64_REL16 => class(K::Pc, F::Half16Signed),
        R_PPC64_REL16_LO => class(K::Pc, F::Lo),
        R_PPC64_REL16_HI => class(K::Pc, F::Hi),
        R_PPC64_REL16_HA => class(K::Pc, F::Ha),
        R_PPC64_REL16_HIGH => class(K::Pc, F::High),
        R_PPC64_REL16_HIGHA => class(K::Pc, F::Higha),
        R_PPC64_REL16_HIGHER => class(K::Pc, F::Higher),
        R_PPC64_REL16_HIGHERA => class(K::Pc, F::Highera),
        R_PPC64_REL16_HIGHEST => class(K::Pc, F::Highest),
        R_PPC64_REL16_HIGHESTA => class(K::Pc, F::Highesta),
        R_PPC64_REL24 | R_PPC64_REL24_NOTOC | R_PPC64_REL24_P9NOTOC => class(K::Pc, F::Rel24),
        R_PPC64_REL14 | R_PPC64_REL14_BRTAKEN | R_PPC64_REL14_BRNTAKEN => class(K::Pc, F::Rel14),
        R_PPC64_PCREL34 => class(K::Pc, F::Prefixed34),
        R_PPC64_REL16DX_HA => class(K::Pc, F::RelDxHa),

        // TOC-relative: `S + A - .TOC.`.
        R_PPC64_TOC16 => class(K::GotRel, F::Half16),
        R_PPC64_TOC16_LO => class(K::GotRel, F::LoToc),
        R_PPC64_TOC16_HI => class(K::GotRel, F::Hi),
        R_PPC64_TOC16_HA => class(K::GotRel, F::HaToc),
        R_PPC64_TOC16_DS => class(K::GotRel, F::Ds),
        R_PPC64_TOC16_LO_DS => class(K::GotRel, F::LoDsToc),

        // GOT-indirect: `G + A - .TOC.`, or PC-relative.
        R_PPC64_GOT16 => got(K::GotSlotRel, F::Half16, GotKind::Address),
        R_PPC64_GOT16_LO => got(K::GotSlotRel, F::Lo, GotKind::Address),
        R_PPC64_GOT16_HI => got(K::GotSlotRel, F::Hi, GotKind::Address),
        R_PPC64_GOT16_HA => got(K::GotSlotRel, F::HaToc, GotKind::Address),
        R_PPC64_GOT16_DS => got(K::GotSlotRel, F::Ds, GotKind::Address),
        R_PPC64_GOT16_LO_DS => got(K::GotSlotRel, F::LoDsToc, GotKind::Address),
        R_PPC64_GOT_PCREL34 => {
            if context.relax_got && is_pld::<E>(data, offset) {
                class(K::Pc, F::PldToPaddi)
            } else {
                got(K::Got, F::Prefixed34, GotKind::Address)
            }
        }
        // A hint on the `pld` of a relaxable GOT access: the load or store
        // that uses the address (`A` bytes on) becomes PC-relative.
        // It has no symbol: it applies when that relocation relaxed.
        R_PPC64_PCREL_OPT => class(K::Addend, F::PcrelOpt),

        // Local-exec and local-dynamic offsets.
        R_PPC64_TPREL64 => Class::new(K::TpOff, Width::W64),
        R_PPC64_TPREL16 => class(K::TpOff, F::Half16Signed),
        R_PPC64_TPREL16_LO => class(K::TpOff, F::Lo),
        R_PPC64_TPREL16_HI => class(K::TpOff, F::Hi),
        R_PPC64_TPREL16_HA => class(K::TpOff, F::Ha),
        R_PPC64_TPREL16_HIGH => class(K::TpOff, F::High),
        R_PPC64_TPREL16_HIGHA => class(K::TpOff, F::Higha),
        R_PPC64_TPREL16_HIGHER => class(K::TpOff, F::Higher),
        R_PPC64_TPREL16_HIGHERA => class(K::TpOff, F::Highera),
        R_PPC64_TPREL16_HIGHEST => class(K::TpOff, F::Highest),
        R_PPC64_TPREL16_HIGHESTA => class(K::TpOff, F::Highesta),
        R_PPC64_TPREL16_DS => class(K::TpOff, F::Ds),
        R_PPC64_TPREL16_LO_DS => class(K::TpOff, F::LoDs),
        R_PPC64_TPREL34 => class(K::TpOff, F::Prefixed34),
        R_PPC64_DTPREL64 => Class::new(K::DtpOff, Width::W64),
        R_PPC64_DTPREL16 => class(K::DtpOff, F::Half16Signed),
        R_PPC64_DTPREL16_LO => class(K::DtpOff, F::Lo),
        R_PPC64_DTPREL16_HI => class(K::DtpOff, F::Hi),
        R_PPC64_DTPREL16_HA => class(K::DtpOff, F::Ha),
        R_PPC64_DTPREL16_HIGH => class(K::DtpOff, F::High),
        R_PPC64_DTPREL16_HIGHA => class(K::DtpOff, F::Higha),
        R_PPC64_DTPREL16_HIGHER => class(K::DtpOff, F::Higher),
        R_PPC64_DTPREL16_HIGHERA => class(K::DtpOff, F::Highera),
        R_PPC64_DTPREL16_HIGHEST => class(K::DtpOff, F::Highest),
        R_PPC64_DTPREL16_HIGHESTA => class(K::DtpOff, F::Highesta),
        R_PPC64_DTPREL16_DS => class(K::DtpOff, F::Ds),
        R_PPC64_DTPREL16_LO_DS => class(K::DtpOff, F::LoDs),
        R_PPC64_DTPREL34 => class(K::DtpOff, F::Prefixed34),
        // A load of the offset from a GOT entry, local-dynamic code's way
        // of reaching a variable farther than 2 GiB into the block. Kept as
        // it is in every output, as lld does.
        R_PPC64_GOT_DTPREL16_HA => got(K::GotSlotRel, F::HaToc, GotKind::DtpOff),
        R_PPC64_GOT_DTPREL16_HI => got(K::GotSlotRel, F::Hi, GotKind::DtpOff),
        R_PPC64_GOT_DTPREL16_DS => got(K::GotSlotRel, F::Ds, GotKind::DtpOff),
        R_PPC64_GOT_DTPREL16_LO_DS => got(K::GotSlotRel, F::LoDsToc, GotKind::DtpOff),

        // General-dynamic.
        R_PPC64_GOT_TLSGD16 | R_PPC64_GOT_TLSGD16_LO => match tls {
            TlsMode::Dynamic => {
                let field = if r_type == R_PPC64_GOT_TLSGD16 {
                    F::Half16
                } else {
                    F::Lo
                };
                got(K::GotSlotRel, field, GotKind::TlsGd)
            }
            TlsMode::LocalExec => relax(K::GdToLe),
            TlsMode::InitialExec => got(K::GotSlotRel, F::LdR3LoDs, GotKind::TpOff),
        },
        R_PPC64_GOT_TLSGD16_HA => match tls {
            TlsMode::Dynamic => got(K::GotSlotRel, F::Ha, GotKind::TlsGd),
            TlsMode::LocalExec => relax(K::GdToLe),
            TlsMode::InitialExec => got(K::GotSlotRel, F::Ha, GotKind::TpOff),
        },
        R_PPC64_GOT_TLSGD16_HI => match tls {
            TlsMode::Dynamic => got(K::GotSlotRel, F::Hi, GotKind::TlsGd),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_PPC64_GOT_TLSGD_PCREL34 => match tls {
            TlsMode::Dynamic => got(K::Got, F::Prefixed34, GotKind::TlsGd),
            TlsMode::LocalExec => relax(K::GdToLe),
            TlsMode::InitialExec => got(K::Got, F::PldR3, GotKind::TpOff),
        },
        R_PPC64_TLSGD => match tls {
            TlsMode::Dynamic => Class::new(K::None, Width::None),
            TlsMode::LocalExec => relax(K::GdToLe).skipping(),
            TlsMode::InitialExec => relax(K::GdToIe).skipping(),
        },

        // Local-dynamic.
        R_PPC64_GOT_TLSLD16 | R_PPC64_GOT_TLSLD16_LO | R_PPC64_GOT_TLSLD16_HA => match tls_ld {
            TlsMode::Dynamic => {
                let field = match r_type {
                    R_PPC64_GOT_TLSLD16 => F::Half16,
                    R_PPC64_GOT_TLSLD16_LO => F::Lo,
                    _ => F::Ha,
                };
                got(K::GotSlotRel, field, GotKind::TlsLd)
            }
            _ => relax(K::LdToLe),
        },
        R_PPC64_GOT_TLSLD16_HI => match tls_ld {
            TlsMode::Dynamic => got(K::GotSlotRel, F::Hi, GotKind::TlsLd),
            _ => return Err(ClassifyError::BadTlsInstruction),
        },
        R_PPC64_GOT_TLSLD_PCREL34 => match tls_ld {
            TlsMode::Dynamic => got(K::Got, F::Prefixed34, GotKind::TlsLd),
            _ => relax(K::LdToLe),
        },
        R_PPC64_TLSLD => match tls_ld {
            TlsMode::Dynamic => Class::new(K::None, Width::None),
            _ => relax(K::LdToLe).skipping(),
        },

        // Initial-exec.
        R_PPC64_GOT_TPREL16_HA => match tls {
            TlsMode::LocalExec => relax(K::IeToLe),
            _ => got(K::GotSlotRel, F::Ha, GotKind::TpOff),
        },
        R_PPC64_GOT_TPREL16_LO_DS => match tls {
            TlsMode::LocalExec => relax(K::IeToLe),
            _ => got(K::GotSlotRel, F::LoDs, GotKind::TpOff),
        },
        R_PPC64_GOT_TPREL16_DS => match tls {
            TlsMode::LocalExec => relax(K::IeToLe),
            _ => got(K::GotSlotRel, F::Ds, GotKind::TpOff),
        },
        R_PPC64_GOT_TPREL16_HI => match tls {
            TlsMode::LocalExec => return Err(ClassifyError::BadTlsInstruction),
            _ => got(K::GotSlotRel, F::Hi, GotKind::TpOff),
        },
        R_PPC64_GOT_TPREL_PCREL34 => match tls {
            TlsMode::LocalExec => relax(K::IeToLe),
            _ => got(K::Got, F::Prefixed34, GotKind::TpOff),
        },
        R_PPC64_TLS => match tls {
            TlsMode::LocalExec => relax(K::IeToLe),
            _ => Class::new(K::None, Width::None),
        },

        // Inline PLT calls, which ELFv1 compilers do not emit.
        _ if is_inline_plt(r_type)
            && matches!(E::ENDIANNESS, crate::target::Endianness::Little) =>
        {
            classify_inline_plt(r_type, context.through_plt)
        }

        _ => return Err(ClassifyError::Unsupported),
    })
}

/// Whether `r_type` marks an instruction of an inline PLT call.
#[must_use]
pub const fn is_inline_plt(r_type: u32) -> bool {
    matches!(
        r_type,
        R_PPC64_PLT16_LO
            | R_PPC64_PLT16_HI
            | R_PPC64_PLT16_HA
            | R_PPC64_PLT16_LO_DS
            | R_PPC64_PLT_PCREL34
            | R_PPC64_PLT_PCREL34_NOTOC
            | R_PPC64_PLTSEQ
            | R_PPC64_PLTSEQ_NOTOC
            | R_PPC64_PLTCALL
            | R_PPC64_PLTCALL_NOTOC
    )
}

/// [`classify`] for the relocations of an inline PLT call
/// ([`is_inline_plt`]): when the callee is reached `through_plt`, the
/// sequence stays and loads the PLT entry's word; otherwise the `bctrl` is
/// classified as the `bl` it becomes ([`finish_call`]) and the rest as
/// no-ops.
fn classify_inline_plt(r_type: u32, through_plt: bool) -> Class {
    let field = match r_type {
        R_PPC64_PLTCALL | R_PPC64_PLTCALL_NOTOC if !through_plt => {
            return class(Kind::Pc, Field::Rel24);
        }
        _ if !through_plt => return relax(Kind::PltNop),
        R_PPC64_PLT16_HA => Field::Ha,
        R_PPC64_PLT16_HI => Field::Hi,
        R_PPC64_PLT16_LO => Field::Lo,
        R_PPC64_PLT16_LO_DS => Field::LoDs,
        R_PPC64_PLT_PCREL34 | R_PPC64_PLT_PCREL34_NOTOC => {
            return class(Kind::PltSlot, Field::Prefixed34);
        }
        // The markers on the `std r2`, the `mtctr` and the `bctrl`.
        _ => return relax(Kind::None),
    };
    class(Kind::PltSlotRel, field)
}

fn at(offset: u64) -> Result<usize, ApplyError> {
    usize::try_from(offset).map_err(|_| ApplyError::OutOfBounds)
}

fn get<E: Endian>(out: &[u8], offset: u64) -> Result<u32, ApplyError> {
    read_insn::<E>(out, at(offset)?).ok_or(ApplyError::OutOfBounds)
}

fn put<E: Endian>(out: &mut [u8], offset: u64, value: u32) -> Result<(), ApplyError> {
    write_insn::<E>(out, at(offset)?, value).ok_or(ApplyError::OutOfBounds)
}

fn get_prefixed<E: Endian>(out: &[u8], offset: u64) -> Result<u64, ApplyError> {
    read_prefixed::<E>(out, at(offset)?).ok_or(ApplyError::OutOfBounds)
}

fn put_prefixed<E: Endian>(out: &mut [u8], offset: u64, value: u64) -> Result<(), ApplyError> {
    write_prefixed::<E>(out, at(offset)?, value).ok_or(ApplyError::OutOfBounds)
}

fn encode_error(error: insn::EncodeError) -> ApplyError {
    match error {
        insn::EncodeError::Overflow => ApplyError::Overflow,
        insn::EncodeError::BadInstruction => ApplyError::BadInstruction,
    }
}

/// Writes `field` of the instruction at `offset` with `value`. `offset` is
/// the instruction word's, not the relocation's: the callers have already
/// subtracted [`d_offset`] where the relocation names a halfword.
fn patch<E: Endian>(
    out: &mut [u8],
    offset: u64,
    insn: u32,
    field: Field,
    value: i64,
) -> Result<(), ApplyError> {
    let encoded = if field.bytes() == 2 {
        let half = field.encode16(insn as u16, value).map_err(encode_error)?;
        (insn & 0xffff_0000) | u32::from(half)
    } else {
        field.encode32(insn, value).map_err(encode_error)?
    };
    put::<E>(out, offset, encoded)
}

/// The ABI version the output's `e_flags` records: ELFv2.
pub const ABI_VERSION: u32 = 2;

/// Set in the type of an `R_PPC64_TLSGD`/`R_PPC64_TLSLD` marker (by
/// [`annotate`]) whose `__tls_get_addr` call is PC-relative
/// (`R_PPC64_REL24_NOTOC`): that call has no `nop` after it to rewrite.
pub const PCREL_CALL_HINT: u32 = 1 << 31;

/// Set in the type of such a marker on an instruction before the `bctrl`
/// of an inline PLT call of `__tls_get_addr`: relaxing the access removes
/// the instruction.
pub const PLT_INSN_HINT: u32 = 1 << 30;

/// [`PLT_INSN_HINT`] for a prefixed instruction (the `pld` of
/// `R_PPC64_PLT_PCREL34`).
pub const PLT_PREFIXED_HINT: u32 = 1 << 29;

/// The type without the hints [`annotate`] sets.
#[must_use]
pub const fn base_type(r_type: u32) -> u32 {
    r_type & !(PCREL_CALL_HINT | PLT_INSN_HINT | PLT_PREFIXED_HINT)
}

/// `rel` with, when it is a `__tls_get_addr` marker, a hint about the
/// instruction it is on, which the relocation that follows (`next`)
/// tells: [`PCREL_CALL_HINT`], [`PLT_INSN_HINT`] or [`PLT_PREFIXED_HINT`].
#[must_use]
pub fn annotate(rel: Relocation, next: Option<&Relocation>) -> Relocation {
    if !matches!(rel.r_type, R_PPC64_TLSGD | R_PPC64_TLSLD) {
        return rel;
    }
    let hint = match next.map(|next| next.r_type) {
        Some(R_PPC64_REL24_NOTOC | R_PPC64_REL24_P9NOTOC | R_PPC64_PLTCALL_NOTOC) => {
            PCREL_CALL_HINT
        }
        Some(R_PPC64_PLT_PCREL34 | R_PPC64_PLT_PCREL34_NOTOC) => PLT_PREFIXED_HINT,
        Some(R_PPC64_PLTCALL) | None => 0,
        Some(next) if is_inline_plt(next) => PLT_INSN_HINT,
        _ => 0,
    };
    Relocation {
        r_type: rel.r_type | hint,
        ..rel
    }
}

/// Rewrites one instruction of a relaxed TLS sequence.
///
/// # Errors
///
/// [`ApplyError`] for sequences qld cannot rewrite, and for offsets that
/// do not fit the replacement instructions.
#[allow(clippy::too_many_lines)]
pub fn relax_tls<E: Endian>(
    out: &mut [u8],
    offset: u64,
    kind: Kind,
    r_type: u32,
    values: RelaxValues,
) -> Result<(), ApplyError> {
    let tpoff = values.tpoff;
    let pcrel = r_type & PCREL_CALL_HINT != 0;
    // The `*16*` types name a halfword, so their instruction word starts
    // [`d_offset`] bytes earlier; the markers on a `bl` or on an X-form
    // access name the whole instruction and need no adjustment.
    let half = offset.wrapping_sub(d_offset::<E>());
    // The instructions that set up an inline PLT call go; the marker on the
    // `bctrl` is handled as one on a `bl` is, since the `ld r2, 24(r1)`
    // after it is where the `nop` after a `bl` is.
    if r_type & PLT_INSN_HINT != 0 {
        return put::<E>(out, offset, NOP);
    }
    if r_type & PLT_PREFIXED_HINT != 0 {
        put::<E>(out, offset, NOP)?;
        return put::<E>(out, offset.wrapping_add(4), NOP);
    }
    match (kind, base_type(r_type)) {
        (Kind::GdToLe, R_PPC64_GOT_TLSGD16_HA)
        | (Kind::LdToLe, R_PPC64_GOT_TLSLD16_HA)
        | (Kind::IeToLe, R_PPC64_GOT_TPREL16_HA) => put::<E>(out, half, NOP),
        // addi r3, r3, x@got@tlsgd@l -> addis r3, r13, x@tprel@ha
        (Kind::GdToLe, R_PPC64_GOT_TLSGD16 | R_PPC64_GOT_TLSGD16_LO) => {
            patch::<E>(out, half, ADDIS_R3_R13, Field::Ha, tpoff)
        }
        // addi r3, r3, x@got@tlsld@l -> addis r3, r13, 0
        (Kind::LdToLe, R_PPC64_GOT_TLSLD16 | R_PPC64_GOT_TLSLD16_LO) => {
            put::<E>(out, half, ADDIS_R3_R13)
        }
        // paddi r3, 0, x@got@tlsgd@pcrel, 1 -> paddi r3, r13, x@tprel, 0
        (Kind::GdToLe, R_PPC64_GOT_TLSGD_PCREL34) => {
            let insn = insn::prefixed34(PADDI_R3_R13, tpoff).map_err(encode_error)?;
            put_prefixed::<E>(out, offset, insn)
        }
        // paddi r3, 0, x@got@tlsld@pcrel, 1 -> paddi r3, r13, 0x1000, 0
        (Kind::LdToLe, R_PPC64_GOT_TLSLD_PCREL34) => {
            put_prefixed::<E>(out, offset, PADDI_R3_R13_4096)
        }
        // bl __tls_get_addr(x@tlsgd); nop -> nop; addi r3, r3, x@tprel@l
        (Kind::GdToLe, R_PPC64_TLSGD) => {
            put::<E>(out, offset, NOP)?;
            if pcrel {
                return Ok(());
            }
            patch::<E>(out, offset.wrapping_add(4), ADDI_R3_R3, Field::Lo, tpoff)
        }
        // bl __tls_get_addr(x@tlsld); nop -> nop; addi r3, r3, 4096
        (Kind::LdToLe, R_PPC64_TLSLD) => {
            put::<E>(out, offset, NOP)?;
            if pcrel {
                return Ok(());
            }
            put::<E>(out, offset.wrapping_add(4), ADDI_R3_R3_4096)
        }
        // bl __tls_get_addr(x@tlsgd); nop -> nop; add r3, r3, r13
        (Kind::GdToIe, R_PPC64_TLSGD) => {
            if pcrel {
                return put::<E>(out, offset, ADD_R3_R3_R13);
            }
            put::<E>(out, offset, NOP)?;
            put::<E>(out, offset.wrapping_add(4), ADD_R3_R3_R13)
        }
        // ld rT, x@got@tprel@l(rA) -> addis rT, r13, x@tprel@ha
        (Kind::IeToLe, R_PPC64_GOT_TPREL16_LO_DS | R_PPC64_GOT_TPREL16_DS) => {
            let rt = get::<E>(out, half)? & 0x03e0_0000;
            patch::<E>(out, half, ADDIS_R13 | rt, Field::Ha, tpoff)
        }
        // pld rT, x@got@tprel@pcrel -> paddi rT, r13, x@tprel, 0
        (Kind::IeToLe, R_PPC64_GOT_TPREL_PCREL34) => {
            let rt = get_prefixed::<E>(out, offset)? & 0x03e0_0000;
            let insn = insn::prefixed34(PADDI_R13 | rt, tpoff).map_err(encode_error)?;
            put_prefixed::<E>(out, offset, insn)
        }
        (Kind::IeToLe, R_PPC64_TLS) => relax_tls_marker::<E>(out, offset, tpoff),
        _ => Err(ApplyError::BadInstruction),
    }
}

/// The initial-exec → local-exec rewrite of the instruction an
/// `R_PPC64_TLS` marks: the X-form access that adds `r13` becomes the
/// D-form one with `x@tprel@l` as its displacement. The PC-relative form
/// marks the instruction one byte before it, and needs no displacement
/// because the `paddi` before it computed the whole address.
fn relax_tls_marker<E: Endian>(out: &mut [u8], offset: u64, tpoff: i64) -> Result<(), ApplyError> {
    match offset & 3 {
        0 => {
            let (d_form, ds) =
                insn::x_to_d_form(get::<E>(out, offset)?).ok_or(ApplyError::BadInstruction)?;
            let field = if ds { Field::LoDs } else { Field::Lo };
            patch::<E>(out, offset, d_form, field, tpoff)
        }
        1 => {
            let offset = offset.wrapping_sub(1);
            let old = get::<E>(out, offset)?;
            if insn::primary_opcode(old) == 31 && (old >> 1) & 0x3ff == 266 {
                // add rT, rA, r13: the address is already in rA.
                let rt = (old >> 21) & 0x1f;
                let ra = (old >> 16) & 0x1f;
                let replacement = if rt == ra {
                    NOP
                } else {
                    // mr rT, rA
                    0x7c00_0378 | (rt << 16) | (ra << 21) | (ra << 11)
                };
                return put::<E>(out, offset, replacement);
            }
            let (d_form, _) = insn::x_to_d_form(old).ok_or(ApplyError::BadInstruction)?;
            put::<E>(out, offset, d_form)
        }
        _ => Err(ApplyError::BadInstruction),
    }
}

/// Relaxes an `R_PPC64_PCREL_OPT` pair at `offset`, after the
/// `R_PPC64_GOT_PCREL34` there turned its `pld` into `paddi rX, sym`: the
/// load or store `addend` bytes on that used `rX` becomes the prefixed
/// PC-relative access of `sym` in its place, and itself a `nop`. When the
/// GOT access was not relaxed, or the displacement does not fit, both stay
/// as they are.
///
/// # Errors
///
/// [`ApplyError::BadInstruction`] when the second instruction has no
/// PC-relative form.
pub fn relax_pcrel_opt<E: Endian>(
    out: &mut [u8],
    offset: u64,
    addend: i64,
) -> Result<(), ApplyError> {
    let paddi = get_prefixed::<E>(out, offset)?;
    // paddi rX, 0, sym@pcrel, 1
    if paddi & 0xff10_0000_fc1f_0000 != 0x0610_0000_3800_0000 {
        return Ok(());
    }
    let access_at = offset.wrapping_add_signed(addend);
    let access = get::<E>(out, access_at)?;
    let form = insn::pcrel_form(access).ok_or(ApplyError::BadInstruction)?;
    let total = insn::total_displacement(paddi, access);
    let Ok(relaxed) = insn::prefixed34(form, total) else {
        return Ok(());
    };
    put_prefixed::<E>(out, offset, relaxed)?;
    put::<E>(out, access_at, NOP)
}

/// The type of the direct call an inline PLT call becomes when its callee
/// is not reached through the PLT: that of the `bl` to it. Other types stay,
/// except that `R_PPC64_REL24_P9NOTOC`, which only forbids a stub to use
/// Power10 instructions, is `R_PPC64_REL24_NOTOC`: qld's stubs never do.
#[must_use]
pub const fn call_type(r_type: u32) -> u32 {
    match r_type {
        R_PPC64_PLTCALL => R_PPC64_REL24,
        R_PPC64_PLTCALL_NOTOC | R_PPC64_REL24_P9NOTOC => R_PPC64_REL24_NOTOC,
        _ => r_type,
    }
}

/// Whether `branch` is a call from code with one TOC pointer to a function
/// that needs another ([`super::ppc64_toc`]). (Code without one always
/// calls such functions at their global entry point.)
fn switches_toc(branch: Branch) -> bool {
    branch.toc_switch
        && !branch.via_stub
        && call_type(branch.r_type) == R_PPC64_REL24
        && insn::local_entry_offset(branch.st_other) != 0
}

/// The address a direct branch jumps to: a `bl` from code that keeps the
/// TOC pointer enters a function of this output at its local entry point.
#[must_use]
pub fn branch_destination(branch: Branch) -> u64 {
    if call_type(branch.r_type) == R_PPC64_REL24 && !branch.via_stub && !switches_toc(branch) {
        return branch
            .target
            .wrapping_add(insn::local_entry_offset(branch.st_other));
    }
    branch.target
}

/// Whether a call of type `r_type`, through the PLT when `via_plt`, to a
/// function with `st_other` is from code without a TOC pointer
/// (`R_PPC64_REL24_NOTOC`) and goes through a stub that sets one up: then
/// the output may run with several TOC pointers, which `DT_PPC64_OPT`
/// tells the dynamic linker (`PPC64_OPT_MULTI_TOC`), as lld does. lld
/// also counts calls that only need a thunk for their range.
#[must_use]
pub fn multi_toc_call(r_type: u32, via_plt: bool, st_other: u8) -> bool {
    call_type(r_type) == R_PPC64_REL24_NOTOC && (via_plt || insn::local_entry_offset(st_other) != 0)
}

/// The bits of `st_other` that locate a function's local entry point
/// (`STO_PPC64_LOCAL_MASK`), which the `.dynsym` entry of a symbol the
/// output defines keeps, as in GNU ld and lld.
pub const STO_PPC64_LOCAL_MASK: u8 = 0xe0;

/// What an absolute relocation of type `r_type` adds to the address of a
/// symbol with `st_other`: its local entry point offset for
/// `R_PPC64_ADDR64_LOCAL`, nothing for the others.
#[must_use]
pub fn entry_offset(r_type: u32, st_other: u8) -> u64 {
    if r_type == R_PPC64_ADDR64_LOCAL {
        insn::local_entry_offset(st_other)
    } else {
        0
    }
}

/// Whether relocation `r_type` refers to the definition in this output
/// even when the symbol is preemptible: `R_PPC64_ADDR64_LOCAL`, whose
/// local entry point a dynamic relocation could not name. As in GNU ld,
/// it becomes a relative relocation.
#[must_use]
pub fn binds_locally(r_type: u32) -> bool {
    r_type == R_PPC64_ADDR64_LOCAL
}

/// Whether relocation `r_type` is a branch that range-extension thunks
/// serve.
#[must_use]
pub fn is_thunk_branch(r_type: u32) -> bool {
    matches!(call_type(r_type), R_PPC64_REL24 | R_PPC64_REL24_NOTOC)
}

/// The key of the thunk a branch needs, if it needs one
/// (`crate::arch::ppc64::thunk`): a branch out of range; a call from
/// code without a TOC pointer to a function that needs one, which the
/// thunk enters at its global entry point with `r12` set, or through the
/// PLT, which it reaches by loading the PLT word PC-relatively; or a call
/// from code with a TOC pointer to a function that clobbers it, which the
/// thunk saves first.
#[must_use]
pub fn branch_thunk(branch: Branch) -> Option<u64> {
    if !is_thunk_branch(branch.r_type) {
        return None;
    }
    // An inline PLT call that stays one branches through `ctr`.
    if branch.via_stub && is_inline_plt(branch.r_type) {
        return None;
    }
    let notoc = call_type(branch.r_type) == R_PPC64_REL24_NOTOC;
    if notoc && branch.via_stub {
        return branch.slot.map(|slot| slot | insn::THUNK_VIA_SLOT);
    }
    let destination = branch_destination(branch);
    if switches_toc(branch) || (!notoc && !branch.via_stub && insn::clobbers_toc(branch.st_other)) {
        return Some(destination | insn::THUNK_SAVE_TOC);
    }
    let needs_toc = notoc && !branch.via_stub && insn::local_entry_offset(branch.st_other) != 0;
    (needs_toc || !insn::branch24_in_range(branch.place, destination)).then_some(destination)
}

/// Finishes a direct call written at `offset`: a call through a stub that
/// saves the TOC pointer (a PLT or IFUNC stub, or the thunk of a call to a
/// function that clobbers `r2`) gets the `nop` after it turned into the
/// `ld r2, 24(r1)` that restores it.
///
/// A recursive call without the `nop` is accepted, as GCC once emitted
/// those and the function is not really preempted in practice (lld does
/// the same).
///
/// An inline PLT call to a function of this output becomes a direct one
/// first (`direct_call`).
///
/// # Errors
///
/// [`ApplyError::BadInstruction`] for a PLT call from code without a TOC
/// pointer whose PLT word is unknown, and for an inline PLT call that is
/// not a `bctrl` or `bctr`.
pub fn finish_call<E: Endian>(
    out: &mut [u8],
    offset: u64,
    branch: Branch,
) -> Result<(), ApplyError> {
    if is_inline_plt(branch.r_type) {
        direct_call::<E>(out, offset, branch.r_type)?;
    }
    if switches_toc(branch) {
        // `r2` has to be restored; a tail call has no place to do that, nor
        // does a call the compiler took for a local one. GNU ld refuses
        // them too ("lacks nop, can't restore toc").
        let next = offset.wrapping_add(4);
        let call = get::<E>(out, offset)? & 1 != 0;
        if !call || !matches!(get::<E>(out, next).ok(), Some(NOP | LD_R2_24_R1)) {
            return Err(ApplyError::BadInstruction);
        }
        return put::<E>(out, next, LD_R2_24_R1);
    }
    match call_type(branch.r_type) {
        // Nothing to restore, and a tail call is fine.
        R_PPC64_REL24 if branch.via_stub && branch.keeps_toc => Ok(()),
        R_PPC64_REL24 if branch.via_stub || insn::clobbers_toc(branch.st_other) => {
            let next = offset.wrapping_add(4);
            if get::<E>(out, next).ok() == Some(NOP) {
                put::<E>(out, next, LD_R2_24_R1)?;
            }
            Ok(())
        }
        R_PPC64_REL24_NOTOC if branch.via_stub && branch.slot.is_none() => {
            Err(ApplyError::BadInstruction)
        }
        _ => Ok(()),
    }
}

/// Turns the `bctrl` of an inline PLT call (`R_PPC64_PLTCALL`) into a `bl`,
/// or a `bctr` into a `b`, as GNU ld does, and the `ld r2, 24(r1)` after it
/// into the `nop` an ordinary call has there: the `std r2, 24(r1)` before
/// the call is gone ([`nop_inline_plt`]), and a direct call that needs `r2`
/// restored gets the load back from [`finish_call`].
fn direct_call<E: Endian>(out: &mut [u8], offset: u64, r_type: u32) -> Result<(), ApplyError> {
    let insn = get::<E>(out, offset)?;
    if insn & !1 != insn::BCTR {
        return Err(ApplyError::BadInstruction);
    }
    put::<E>(out, offset, insn::B | (insn & 1))?;
    let next = offset.wrapping_add(4);
    if r_type == R_PPC64_PLTCALL && get::<E>(out, next).ok() == Some(LD_R2_24_R1) {
        put::<E>(out, next, NOP)?;
    }
    Ok(())
}

/// Turns the instruction relocation `r_type` marks in an inline PLT call
/// into a `nop`: the call is direct (`direct_call`).
///
/// # Errors
///
/// [`ApplyError::OutOfBounds`] when the instruction is outside the section.
pub fn nop_inline_plt<E: Endian>(
    out: &mut [u8],
    offset: u64,
    r_type: u32,
) -> Result<(), ApplyError> {
    match r_type {
        R_PPC64_PLT_PCREL34 | R_PPC64_PLT_PCREL34_NOTOC => {
            put::<E>(out, offset, NOP)?;
            put::<E>(out, offset.wrapping_add(4), NOP)
        }
        R_PPC64_PLTSEQ | R_PPC64_PLTSEQ_NOTOC => put::<E>(out, offset, NOP),
        _ => put::<E>(out, offset.wrapping_sub(d_offset::<E>()), NOP),
    }
}

/// Replaces a `bl` to an undefined weak symbol with a `nop`, as GNU ld
/// does: the symbol has no address, so the call is skipped.
///
/// # Errors
///
/// [`ApplyError::OutOfBounds`] when the instruction is outside the section.
pub fn nop_undefined_branch<E: Endian>(
    out: &mut [u8],
    offset: u64,
    r_type: u32,
) -> Result<bool, ApplyError> {
    if !is_thunk_branch(r_type) {
        return Ok(false);
    }
    if is_inline_plt(r_type) {
        direct_call::<E>(out, offset, r_type)?;
    }
    put::<E>(out, offset, NOP)?;
    Ok(true)
}

/// Fills `out` with `nop` instructions; a partial word is zeroed.
pub fn write_nops<E: Endian>(out: &mut [u8]) {
    let (words, rest) = out.as_chunks_mut::<4>();
    for word in words {
        *word = E::put_u32(NOP);
    }
    rest.fill(0);
}

/// Writes the lazy-binding resolver at address `plt` (the start of
/// `.plt`, the ABI's `.glink`), which reaches `.got.plt` at `got_plt`.
///
/// # Errors
///
/// [`ApplyError::OutOfBounds`] when `out` is too short.
pub fn write_plt_header<E: Endian>(
    out: &mut [u8],
    plt: u64,
    got_plt: u64,
) -> Result<(), ApplyError> {
    let delta = got_plt.wrapping_sub(plt.wrapping_add(8)) as i64;
    let (words, tail) = insn::glink_header(delta);
    insn::write_words::<E>(out, 0, &words).map_err(encode_error)?;
    let slot = out.get_mut(52..60).ok_or(ApplyError::OutOfBounds)?;
    slot.copy_from_slice(&E::put_u64(tail));
    Ok(())
}

/// Writes the lazy `.plt` entry at address `entry`: a branch back to the
/// resolver at `plt`.
///
/// # Errors
///
/// [`ApplyError`] when the resolver is out of reach.
pub fn write_plt_entry<E: Endian>(out: &mut [u8], entry: u64, plt: u64) -> Result<(), ApplyError> {
    let word = insn::glink_entry(entry.wrapping_sub(plt)).map_err(encode_error)?;
    put::<E>(out, 0, word)
}

/// The boundary `--plt-align` is about, in bytes; 1 without it.
#[must_use]
pub fn stub_boundary(flags: super::PltFlags) -> u64 {
    1u64.checked_shl(u32::from(flags.ppc64.align.unsigned_abs()))
        .unwrap_or(1)
}

/// The distance between PLT call stubs of `size` bytes: `size`, rounded up
/// to the boundary for a positive `--plt-align`, or as far as it takes for
/// no stub to cross more boundaries than it must for a negative one. (GNU
/// ld pads each stub for itself; stubs of one size at equal distances are
/// found by their index.)
#[must_use]
pub fn stub_pitch(size: u64, flags: super::PltFlags) -> u64 {
    let boundary = stub_boundary(flags);
    if flags.ppc64.align < 0 && size < boundary {
        return size.checked_next_power_of_two().unwrap_or(size);
    }
    size.checked_next_multiple_of(boundary).unwrap_or(size)
}

/// The size of a PLT call stub, padding included.
#[must_use]
pub fn call_stub_size(flags: super::PltFlags) -> u64 {
    let size = if flags.pc_relative {
        insn::THUNK_SIZE
    } else {
        insn::PLT_CALL_STUB_SIZE
    };
    stub_pitch(size, flags)
}

/// Whether the function `target` keeps the caller's TOC pointer: its
/// `st_other` says that it has one entry point and leaves `r2` alone
/// (`.localentry` 0). With `--plt-localentry`, a call to it through the PLT
/// need not save `r2`. An IFUNC is not one, as what it resolves to is not
/// known, nor is an undefined function.
#[must_use]
pub fn keeps_toc(target: &crate::elf::refs::Target) -> bool {
    use crate::elf::refs::Def;
    matches!(target.def, Def::Section { .. } | Def::Shared(_))
        && target.raw.is_some_and(|raw| {
            raw.kind() == crate::elf::read::consts::STT_FUNC && raw.st_other >> 5 == 0
        })
}

/// Writes the PLT call stub at `address` that jumps through the GOT word at
/// `slot`, in the form `flags` ask for; `toc` is the TOC pointer.
///
/// # Errors
///
/// [`ApplyError`] when the slot is out of reach, or `out` is too short.
pub fn write_stub(
    out: &mut [u8],
    address: u64,
    slot: u64,
    toc: u64,
    flags: super::PltFlags,
) -> Result<(), ApplyError> {
    type E = crate::elf::read::Little;
    write_nops::<E>(out);
    if flags.pc_relative {
        return write_pcrel_stub(out, address, slot, flags.keeps_toc);
    }
    if flags.keeps_toc {
        let words = insn::plt_call_stub(slot.wrapping_sub(toc) as i64).map_err(encode_error)?;
        // All but the `std r2, 24(r1)`.
        let rest = words.get(1..).unwrap_or_default();
        return insn::write_words::<E>(out, 0, rest).map_err(encode_error);
    }
    write_call_stub::<E>(out, slot, toc)
}

/// Writes a PLT call stub that jumps through the GOT word at `slot`,
/// addressed from the TOC pointer `toc`.
///
/// # Errors
///
/// [`ApplyError`] when the slot is more than 2 GiB from the TOC pointer.
pub fn write_call_stub<E: Endian>(out: &mut [u8], slot: u64, toc: u64) -> Result<(), ApplyError> {
    let words = insn::plt_call_stub(slot.wrapping_sub(toc) as i64).map_err(encode_error)?;
    insn::write_words::<E>(out, 0, &words).map_err(encode_error)
}

/// Writes the PLT call stub at `address` that jumps through `slot` in a
/// link with several TOC pointers ([`super::ppc64_toc`]): it saves `r2` too
/// (unless the callee `keeps_toc`), but finds the slot from its own address,
/// in the words of a thunk.
///
/// # Errors
///
/// [`ApplyError::Overflow`] when the slot is out of reach.
pub fn write_pcrel_stub(
    out: &mut [u8],
    address: u64,
    slot: u64,
    keeps_toc: bool,
) -> Result<(), ApplyError> {
    let save = if keeps_toc { 0 } else { insn::THUNK_SAVE_TOC };
    let key = slot | insn::THUNK_VIA_SLOT | save;
    insn::write_thunk::<crate::elf::read::Little>(out, 0, address, key).map_err(encode_error)
}

/// Writes the global entry stub at `address` for the PLT word at `slot`
/// (`insn::global_entry_stub`).
///
/// # Errors
///
/// [`ApplyError::Overflow`] when the slot is out of reach.
pub fn write_global_entry<E: Endian>(
    out: &mut [u8],
    address: u64,
    slot: u64,
) -> Result<(), ApplyError> {
    let words = insn::global_entry_stub(address, slot).map_err(encode_error)?;
    insn::write_words::<E>(out, 0, &words).map_err(encode_error)
}

/// The TOC entries a section addresses with `R_PPC64_TOC16_LO` (an `addi`
/// taking the entry's address rather than loading it): the `addis` of such
/// a pair must keep addressing the entry, so accesses to these entries are
/// not relaxed ([`toc_indirection`]). Each is `(.toc section index, offset
/// in it)`, sorted.
#[must_use]
pub fn pinned_toc_entries<F: crate::elf::read::ElfFormat>(
    refs: &crate::elf::refs::Refs<'_, '_, F>,
    file: usize,
    relocations: Relocations<'_, F>,
) -> Vec<(u32, u64)> {
    let Relocations::Rela(relas) = relocations else {
        return Vec::new();
    };
    let mut pinned: Vec<(u32, u64)> = relas
        .iter()
        .filter(|rel| rel.r_type == R_PPC64_TOC16_LO)
        .filter_map(|rel| toc_entry(refs, file, &rel))
        .collect();
    pinned.sort_unstable();
    pinned.dedup();
    pinned
}

/// The `.toc` entry a relocation against a `.toc` section symbol names:
/// `(section index, offset)`.
fn toc_entry<F: crate::elf::read::ElfFormat>(
    refs: &crate::elf::refs::Refs<'_, '_, F>,
    file: usize,
    rel: &Relocation,
) -> Option<(u32, u64)> {
    let target = refs.target(file, rel.symbol as usize)?;
    let crate::elf::refs::Def::Section {
        file: owner,
        section,
        value,
    } = target.def
    else {
        return None;
    };
    if owner != file || !target.is_section_symbol() || rel.addend < 0 {
        return None;
    }
    let object = refs.files.get(file)?.object.as_ref()?;
    (object.section(section)?.name == b".toc")
        .then(|| Some((section, value.checked_add_signed(rel.addend)?)))
        .flatten()
}

/// The TOC-relative address to use instead of a TOC-indirect load: when
/// `rel` (an `R_PPC64_TOC16_HA` or `R_PPC64_TOC16_LO_DS`) addresses a
/// `.toc` entry that holds the address of a symbol defined in this output
/// and not preemptible, within 2 GiB of the TOC pointer, returns that
/// address and the field that packs it (the `ld` becomes an `addi`).
/// `pinned` comes from [`pinned_toc_entries`].
#[must_use]
pub fn toc_indirection<F: crate::elf::read::ElfFormat>(
    addresses: &crate::elf::values::Addresses<'_, '_, F>,
    file: usize,
    rel: &Relocation,
    pinned: &[(u32, u64)],
    pic: bool,
    toc_base: u64,
) -> Option<(u64, Field)> {
    use crate::elf::refs::Def;
    let field = match rel.r_type {
        R_PPC64_TOC16_HA => Field::HaToc,
        R_PPC64_TOC16_LO_DS => Field::LoDsToAddi,
        _ => return None,
    };
    let refs = &addresses.refs;
    let entry = toc_entry(refs, file, rel)?;
    if pinned.binary_search(&entry).is_ok() {
        return None;
    }
    let object = refs.files.get(file)?.object.as_ref()?;
    let toc = object.section(entry.0)?;
    let Relocations::Rela(relas) = object
        .elf
        .relocation_section(toc.relocs, &object.section(toc.relocs)?.header)
        .ok()??
        .relocations
    else {
        return None;
    };
    // `.rela.toc` holds one `R_PPC64_ADDR64` per 8-byte entry, sorted, so
    // the entry is usually at index offset / 8; entries holding constants
    // have none, so search down from there.
    let mut index = usize::try_from(entry.1 / 8)
        .ok()?
        .min(relas.len().checked_sub(1)?);
    let slot = loop {
        let candidate = relas.get(index)?;
        if candidate.offset == entry.1 {
            break candidate;
        }
        if candidate.offset < entry.1 {
            return None;
        }
        index = index.checked_sub(1)?;
    };
    if slot.r_type != R_PPC64_ADDR64 {
        return None;
    }
    let target = refs.target(file, slot.symbol as usize)?;
    let flags = target
        .global
        .map_or(crate::symbols::SymbolFlags::EMPTY, |id| {
            refs.symbols.flags(id)
        });
    if flags.contains(crate::elf::export::PREEMPTIBLE) || target.is_ifunc() {
        return None;
    }
    match target.def {
        Def::Section { .. } | Def::Common(_) | Def::Linker(_) => {}
        Def::Absolute(_) if !pic => {}
        _ => return None,
    }
    if flags.contains(crate::elf::defined::ABSOLUTE) && pic {
        return None;
    }
    let (s, a) = addresses.symbol_address(&target, slot.addend)?;
    let address = s.wrapping_add_signed(a);
    let relative = address.wrapping_sub(toc_base) as i64;
    insn::fits_signed(relative, 32).then_some((address, field))
}

/// The out-of-line register save and restore routines
/// (`insn::save_restore_routines`), each family wrapped in a relocatable
/// object of format `F` that defines its entry points: `(name, object)`.
///
/// The linker provides these, as GNU ld and lld do, when something calls
/// them and nothing else defines them. The objects are added after every
/// other input as lazy members ([`crate::elf::inputs`]), so one is linked
/// only when it is the only definition of a referenced routine, and an
/// archive on the command line (libgcc's `crtsavevr.o`, say) wins over it.
/// The entry points are hidden, so each output gets its own copy, and weak,
/// so an input that defines some of a family's entries itself keeps them.
///
/// Unlike lld and GNU ld, the whole family is linked, not only the entries
/// from the lowest referenced register on: at most 100 bytes.
///
/// # Errors
///
/// [`crate::error::Error::Limit`] only if the format cannot hold the
/// objects, which cannot happen for these sizes.
pub fn save_restore_objects<F: crate::elf::read::ElfFormat>()
-> crate::error::Result<Vec<(String, Vec<u8>)>> {
    insn::save_restore_routines()
        .iter()
        .map(|routine| {
            let object = save_restore_object::<F>(routine)?;
            Ok((format!("<internal>:{}", routine.prefix), object))
        })
        .collect()
}

/// One family of [`save_restore_objects`] as an object: `.text` with the
/// code, and a hidden weak function symbol per entry point.
fn save_restore_object<F: crate::elf::read::ElfFormat>(
    routine: &insn::SaveRestore,
) -> crate::error::Result<Vec<u8>> {
    use crate::elf::read::consts::{
        EM_PPC64, ET_REL, SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, STB_WEAK,
        STT_FUNC, STV_HIDDEN,
    };
    use crate::elf::read::{FileHeader, RawRecord, RawSymbol, SectionHeader};
    let limit = || crate::error::Error::Limit("PowerPC64 save/restore routine".into());
    let len = |n: usize| u64::try_from(n).map_err(|_| limit());
    let name_at = |n: usize| u32::try_from(n).map_err(|_| limit());

    let mut text = Vec::with_capacity(routine.words.len().saturating_mul(4));
    for word in &routine.words {
        text.extend_from_slice(&<F::Endian as crate::elf::read::Endian>::put_u32(*word));
    }
    let mut strtab = vec![0u8];
    let mut symbols = vec![RawSymbol::default()];
    for (index, register) in (routine.first..32).enumerate() {
        let st_name = name_at(strtab.len())?;
        strtab.extend_from_slice(routine.prefix.as_bytes());
        strtab.extend_from_slice(register.to_string().as_bytes());
        strtab.push(0);
        let words = len(index)?.saturating_mul(u64::from(routine.stride));
        symbols.push(RawSymbol {
            st_name,
            st_info: (STB_WEAK << 4) | STT_FUNC,
            st_other: STV_HIDDEN,
            st_shndx: 1,
            st_value: words.saturating_mul(4),
            st_size: 0,
        });
    }
    let shstrtab = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";

    let ehdr_size = <F::Ehdr as RawRecord>::SIZE;
    let align = F::WORD_SIZE;
    let pad = |out: &mut Vec<u8>| {
        while !out.len().is_multiple_of(align) {
            out.push(0);
        }
    };
    let mut out = vec![0u8; ehdr_size];
    let text_offset = out.len();
    out.extend_from_slice(&text);
    pad(&mut out);
    let symtab_offset = out.len();
    for symbol in &symbols {
        out.extend_from_slice(F::encode_sym(symbol).as_bytes());
    }
    let symtab_size = out.len().saturating_sub(symtab_offset);
    let strtab_offset = out.len();
    out.extend_from_slice(&strtab);
    let shstrtab_offset = out.len();
    out.extend_from_slice(shstrtab);
    pad(&mut out);
    let shoff = out.len();
    let headers = [
        SectionHeader::default(),
        SectionHeader {
            sh_name: 1,
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC | SHF_EXECINSTR,
            sh_offset: len(text_offset)?,
            sh_size: len(text.len())?,
            sh_addralign: 4,
            ..SectionHeader::default()
        },
        SectionHeader {
            sh_name: 7,
            sh_type: SHT_SYMTAB,
            sh_offset: len(symtab_offset)?,
            sh_size: len(symtab_size)?,
            sh_link: 3,
            sh_info: 1,
            sh_addralign: len(align)?,
            sh_entsize: len(<F::Sym as RawRecord>::SIZE)?,
            ..SectionHeader::default()
        },
        SectionHeader {
            sh_name: 15,
            sh_type: SHT_STRTAB,
            sh_offset: len(strtab_offset)?,
            sh_size: len(strtab.len())?,
            sh_addralign: 1,
            ..SectionHeader::default()
        },
        SectionHeader {
            sh_name: 23,
            sh_type: SHT_STRTAB,
            sh_offset: len(shstrtab_offset)?,
            sh_size: len(shstrtab.len())?,
            sh_addralign: 1,
            ..SectionHeader::default()
        },
    ];
    for header in &headers {
        out.extend_from_slice(F::encode_shdr(header).as_bytes());
    }
    let file_header = FileHeader {
        ident_version: 1,
        e_type: ET_REL,
        e_machine: EM_PPC64,
        e_version: 1,
        // ELFv2, or ELFv1 for a big-endian link: the code is the same, and
        // in ELFv1 too the entry points are code, not function
        // descriptors (GNU ld's `.sfpr`).
        e_flags: match <F::Endian as Endian>::ENDIANNESS {
            crate::target::Endianness::Little => ABI_VERSION,
            crate::target::Endianness::Big => super::ppc64_elfv1::ABI_VERSION,
        },
        e_shoff: len(shoff)?,
        e_shnum: 5,
        e_shstrndx: 4,
        ..FileHeader::default()
    };
    if let Some(slot) = out.get_mut(..ehdr_size) {
        slot.copy_from_slice(F::encode_ehdr(&file_header).as_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::read::Little;

    #[test]
    fn save_restore_objects_define_every_entry() {
        use crate::elf::read::{Elf64Le, ObjectFile, Source};
        let objects = save_restore_objects::<Elf64Le>().unwrap();
        assert_eq!(objects.len(), 10);
        let (name, bytes) = &objects[0];
        assert_eq!(name, "<internal>:_savegpr0_");
        let object = ObjectFile::<Elf64Le>::parse(bytes, Source::new(std::path::Path::new(name)))
            .expect("a valid object");
        let symbols: Vec<(Vec<u8>, u64)> = object
            .symbols()
            .globals()
            .map(|s| {
                let s = s.unwrap();
                (s.name.to_vec(), s.value)
            })
            .collect();
        assert_eq!(symbols.len(), 18);
        assert_eq!(symbols[0], (b"_savegpr0_14".to_vec(), 0));
        assert_eq!(symbols[17], (b"_savegpr0_31".to_vec(), 68));
        // The vector routines take two words per register.
        let (_, vr) = &objects[8];
        let object =
            ObjectFile::<Elf64Le>::parse(vr, Source::new(std::path::Path::new("vr"))).unwrap();
        let last = object.symbols().globals().last().unwrap().unwrap();
        assert_eq!((last.name, last.value), (&b"_savevr_31"[..], 88));
    }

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

    fn words(code: &[u8]) -> Vec<u32> {
        code.as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect()
    }

    fn bytes(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// An inline PLT call stays when the callee is reached through the PLT,
    /// and becomes a direct one otherwise.
    #[test]
    fn inline_plt_calls_are_classified() {
        let classify_with = |r_type, through_plt| {
            let context = ClassifyContext {
                through_plt,
                ..exec()
            };
            classify::<Little>(r_type, &[0; 8], 0, context).unwrap()
        };
        assert_eq!(
            classify_with(R_PPC64_PLT16_LO_DS, true).kind,
            Kind::PltSlotRel
        );
        assert_eq!(classify_with(R_PPC64_PLTCALL, true).kind, Kind::None);
        assert_eq!(classify_with(R_PPC64_PLT16_LO_DS, false).kind, Kind::PltNop);
        assert_eq!(classify_with(R_PPC64_PLTCALL, false).kind, Kind::Pc);
        // Only a `bctr` or `bctrl` can become a branch.
        let mut code = [0u8; 8];
        assert_eq!(
            direct_call::<Little>(&mut code, 0, R_PPC64_PLTCALL),
            Err(ApplyError::BadInstruction)
        );
        code[..4].copy_from_slice(&0x4e80_0420u32.to_le_bytes());
        code[4..].copy_from_slice(&LD_R2_24_R1.to_le_bytes());
        direct_call::<Little>(&mut code, 0, R_PPC64_PLTCALL).unwrap();
        assert_eq!(code[..4], 0x4800_0000u32.to_le_bytes());
        assert_eq!(code[4..], NOP.to_le_bytes());
        // Truncated after the call: the missing `ld r2` is no error.
        code[..4].copy_from_slice(&0x4e80_0421u32.to_le_bytes());
        direct_call::<Little>(&mut code[..4], 0, R_PPC64_PLTCALL).unwrap();
        assert!(nop_inline_plt::<Little>(&mut code, 6, R_PPC64_PLT_PCREL34).is_err());
    }

    #[test]
    fn toc_and_got_types_are_classified() {
        let toc = classify::<Little>(R_PPC64_TOC16_HA, &[], 0, exec()).unwrap();
        assert_eq!(toc.kind, Kind::GotRel);
        assert!(toc.uses_got_base());
        let got_lo = classify::<Little>(R_PPC64_GOT16_LO_DS, &[], 0, exec()).unwrap();
        assert_eq!(got_lo.kind, Kind::GotSlotRel);
        assert!(got_lo.needs_got());
        assert_eq!(
            classify::<Little>(R_PPC64_REL24, &[], 0, exec())
                .unwrap()
                .width,
            Width::Ppc(Field::Rel24)
        );
        assert_eq!(
            classify::<Little>(R_PPC64_TOC, &[], 0, shared())
                .unwrap()
                .kind,
            Kind::GotBase
        );
        assert_eq!(entry_offset(R_PPC64_ADDR64_LOCAL, 3 << 5), 8);
        assert_eq!(entry_offset(R_PPC64_ADDR64, 3 << 5), 0);
        for r_type in [R_PPC64_JMP_SLOT, R_PPC64_PLT32, 0xdead] {
            assert_eq!(
                classify::<Little>(r_type, &[], 0, exec()),
                Err(ClassifyError::Unsupported),
                "type {r_type}"
            );
        }
    }

    #[test]
    fn got_pcrel_relaxes_only_a_pld() {
        let pld = bytes(&[0x0410_0000, 0xe460_0000]);
        let paddi = bytes(&[0x0610_0000, 0x3860_0000]);
        let relaxed = classify::<Little>(R_PPC64_GOT_PCREL34, &pld, 0, exec()).unwrap();
        assert_eq!(relaxed.kind, Kind::Pc);
        let kept = classify::<Little>(R_PPC64_GOT_PCREL34, &paddi, 0, exec()).unwrap();
        assert_eq!(kept.kind, Kind::Got);
        let shared = classify::<Little>(R_PPC64_GOT_PCREL34, &pld, 0, shared()).unwrap();
        assert!(shared.needs_got());
    }

    #[test]
    fn tls_models_follow_the_output() {
        let gd = classify::<Little>(R_PPC64_GOT_TLSGD16_HA, &[], 0, shared()).unwrap();
        assert_eq!(gd.slot, GotKind::TlsGd);
        assert_eq!(
            classify::<Little>(R_PPC64_TLSGD, &[], 0, shared())
                .unwrap()
                .kind,
            Kind::None
        );
        let marker = classify::<Little>(R_PPC64_TLSGD, &[], 0, exec()).unwrap();
        assert_eq!(marker.kind, Kind::GdToLe);
        assert!(marker.skip_next);
        let ie = ClassifyContext {
            tls: TlsMode::InitialExec,
            ..exec()
        };
        let lo = classify::<Little>(R_PPC64_GOT_TLSGD16_LO, &[], 0, ie).unwrap();
        assert_eq!(lo.slot, GotKind::TpOff);
        assert!(lo.needs_gottpoff());
        assert_eq!(
            classify::<Little>(R_PPC64_GOT_TPREL16_HI, &[], 0, exec()),
            Err(ClassifyError::BadTlsInstruction)
        );
    }

    /// The sequences lld 23 writes for the same inputs.
    #[test]
    fn tls_relaxation_matches_lld() {
        let values = RelaxValues {
            tpoff: -0x6ff8,
            ..RelaxValues::default()
        };
        // addis r3, r2, x@got@tlsgd@ha; addi r3, r3, x@got@tlsgd@l;
        // bl __tls_get_addr(x@tlsgd); nop
        let mut code = bytes(&[0x3c62_0000, 0x3863_0000, 0x4800_0001, NOP]);
        relax_tls::<Little>(&mut code, 0, Kind::GdToLe, R_PPC64_GOT_TLSGD16_HA, values).unwrap();
        relax_tls::<Little>(&mut code, 4, Kind::GdToLe, R_PPC64_GOT_TLSGD16_LO, values).unwrap();
        relax_tls::<Little>(&mut code, 8, Kind::GdToLe, R_PPC64_TLSGD, values).unwrap();
        assert_eq!(
            words(&code),
            [NOP, 0x3c6d_0000, NOP, 0x3863_9008],
            "nop; addis r3, r13, 0; nop; addi r3, r3, -0x6ff8"
        );

        // To initial-exec: the pair loads the offset, the call adds r13.
        let mut code = bytes(&[0x4800_0001, NOP]);
        relax_tls::<Little>(&mut code, 0, Kind::GdToIe, R_PPC64_TLSGD, values).unwrap();
        assert_eq!(words(&code), [NOP, ADD_R3_R3_R13]);

        // addis r9, r2, x@got@tprel@ha; ld r9, x@got@tprel@l(r9);
        // lwzx r3, r9, x@tls
        let mut code = bytes(&[0x3d22_0000, 0xe929_0000, 0x7c69_682e]);
        relax_tls::<Little>(&mut code, 0, Kind::IeToLe, R_PPC64_GOT_TPREL16_HA, values).unwrap();
        relax_tls::<Little>(
            &mut code,
            4,
            Kind::IeToLe,
            R_PPC64_GOT_TPREL16_LO_DS,
            values,
        )
        .unwrap();
        relax_tls::<Little>(&mut code, 8, Kind::IeToLe, R_PPC64_TLS, values).unwrap();
        assert_eq!(
            words(&code),
            [NOP, 0x3d2d_0000, 0x8069_9008],
            "nop; addis r9, r13, 0; lwz r3, -0x6ff8(r9)"
        );

        // The local-dynamic call: addi r3, r3, 4096 after it.
        let mut code = bytes(&[0x4800_0001, NOP]);
        relax_tls::<Little>(&mut code, 0, Kind::LdToLe, R_PPC64_TLSLD, values).unwrap();
        assert_eq!(words(&code), [NOP, ADDI_R3_R3_4096]);

        // The PC-relative call has no nop after it to rewrite.
        let marker = Relocation {
            offset: 0,
            symbol: 1,
            r_type: R_PPC64_TLSGD,
            addend: 0,
        };
        let call = Relocation {
            r_type: R_PPC64_REL24_NOTOC,
            ..marker
        };
        let pcrel = annotate(marker, Some(&call)).r_type;
        assert_eq!(base_type(pcrel), R_PPC64_TLSGD);
        let mut code = bytes(&[0x4800_0001, 0x7c63_1a14]);
        relax_tls::<Little>(&mut code, 0, Kind::GdToLe, pcrel, values).unwrap();
        assert_eq!(words(&code), [NOP, 0x7c63_1a14]);
    }

    #[test]
    fn calls_enter_at_the_local_entry_point() {
        let call = Branch {
            r_type: R_PPC64_REL24,
            place: 0x1000_0000,
            target: 0x1000_0100,
            st_other: 3 << 5,
            via_stub: false,
            slot: None,
            toc_switch: false,
            keeps_toc: false,
        };
        assert_eq!(branch_destination(call), 0x1000_0108);
        assert_eq!(branch_thunk(call), None);
        let far = Branch {
            target: 0x1400_0000,
            ..call
        };
        assert_eq!(branch_thunk(far), Some(0x1400_0008));
        let notoc = Branch {
            r_type: R_PPC64_REL24_NOTOC,
            ..call
        };
        assert_eq!(branch_destination(notoc), 0x1000_0100);
        assert_eq!(branch_thunk(notoc), Some(0x1000_0100));
        let stub = Branch {
            via_stub: true,
            ..call
        };
        assert_eq!(branch_destination(stub), 0x1000_0100);
        let mut code = bytes(&[0x4800_0001, NOP]);
        finish_call::<Little>(&mut code, 0, stub).unwrap();
        assert_eq!(words(&code), [0x4800_0001, LD_R2_24_R1]);

        // PC-relative code calls through the PLT with a stub of its own
        // that loads the PLT word.
        let pcrel_plt = Branch {
            r_type: R_PPC64_REL24_NOTOC,
            via_stub: true,
            slot: Some(0x1002_0010),
            ..call
        };
        assert_eq!(
            branch_thunk(pcrel_plt),
            Some(0x1002_0010 | insn::THUNK_VIA_SLOT)
        );
        // A callee that clobbers r2 is called through a thunk saving it,
        // and the caller's nop restores it.
        let clobbers = Branch {
            st_other: 1 << 5,
            ..call
        };
        assert_eq!(
            branch_thunk(clobbers),
            Some(0x1000_0100 | insn::THUNK_SAVE_TOC)
        );
        let mut code = bytes(&[0x4800_0001, NOP]);
        finish_call::<Little>(&mut code, 0, clobbers).unwrap();
        assert_eq!(words(&code), [0x4800_0001, LD_R2_24_R1]);
        let thunk = insn::thunk(0x1000_0200, 0x1000_0100 | insn::THUNK_SAVE_TOC).unwrap();
        assert_eq!(thunk[0], insn::STD_R2_24_R1);
        let thunk = insn::thunk(0x1000_0200, 0x1002_0010 | insn::THUNK_VIA_SLOT).unwrap();
        assert_eq!(thunk[5] >> 16, 0xe98c, "ld r12, lo(r12)");

        // `DT_PPC64_OPT`: PC-relative calls through the PLT, or to a
        // function that sets up its TOC pointer.
        assert!(multi_toc_call(R_PPC64_REL24_NOTOC, true, 0));
        assert!(multi_toc_call(R_PPC64_REL24_NOTOC, false, 3 << 5));
        assert!(!multi_toc_call(R_PPC64_REL24_NOTOC, false, 1 << 5));
        assert!(!multi_toc_call(R_PPC64_REL24, true, 3 << 5));
    }

    /// The `.glink` lld 23 writes for a PIE whose `.glink` is at 0x10310
    /// and `.plt` at 0x20450.
    #[test]
    fn glink_matches_lld() {
        let mut header = [0u8; 60];
        write_plt_header::<Little>(&mut header, 0x10310, 0x20450).unwrap();
        assert_eq!(&words(&header)[..2], [0x7c08_02a6, 0x429f_0005]);
        assert_eq!(
            u64::from_le_bytes(header[52..60].try_into().unwrap()),
            0x20450 - 0x10318
        );
        let mut entry = [0u8; 4];
        write_plt_entry::<Little>(&mut entry, 0x10310 + 64, 0x10310).unwrap();
        assert_eq!(words(&entry), [0x4bff_ffc0]);
    }
}
