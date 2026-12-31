//! 32-bit Arm (`armelf_linux_eabi`, `armelfb_linux_eabi`: ARMv7-A)
//! relocations.
//!
//! Both byte orders share this backend: a big-endian object is big-endian
//! throughout, so every field is read and patched in the object's order
//! ([`order_of`]), and `--be8` turns the code little-endian at the end
//! ([`be8`]).
//!
//! Arm objects use `SHT_REL`: a relocation's addend is in the field it
//! patches, which for most relocations is an instruction field
//! ([`implicit_addend`], `crate::arch::arm::Field::decode`); dynamic
//! relocations are `SHT_REL` too, as on i386.
//!
//! Code comes in two instruction sets, A32 ("Arm") and Thumb, which call
//! each other. A Thumb function's symbol has bit 0 of its value set, so `S`
//! of a relocation against it carries the Thumb bit that the ABI's `T`
//! stands for. Besides [`classify`], the backend has its own section
//! writer ([`apply`]), because of what Arm branches need:
//!
//! - **Interworking.** A `bl` to a function in the other state becomes a
//!   `blx` (and back), in both A32 and Thumb, as GNU ld and lld do for
//!   `R_ARM_CALL` and `R_ARM_THM_CALL` against `STT_FUNC` symbols and PLT
//!   entries (which are A32). A branch that cannot change state (`b`,
//!   `b.w`, `bl<cond>`) goes through an interworking thunk.
//! - **Range extension.** A32 branches reach ±32 MiB, Thumb-2 `bl`/`b.w`
//!   ±16 MiB and `b<cond>.w` ±1 MiB. Farther branches go through a thunk
//!   placed by the shared thunk framework ([`super::thunk`]); [`thunks`]
//!   decides which branches need one. A thunk is in its callers' state and
//!   loads the destination with `movw`/`movt` (position-independent in a
//!   PIE or shared object) and `bx`s to it.
//! - **The processor** the build attributes name ([`isa`]) may lack `blx`,
//!   `movw` or A32: calls then change state in a thunk, and thunks load a
//!   literal. ARMv7-A outputs also avoid Cortex-A8 erratum 657417
//!   ([`cortex_a8`]).
//! - **ARMv8-M** entry functions get secure gateway veneers ([`cmse`]).
//! - **Undefined weak** branch targets without a PLT entry become `nop`s,
//!   as in GNU ld.
//! - **Group relocations** (`ALU_PC_G0` … `LDC_SB_G2`) build an address
//!   one instruction at a time, each taking the most significant eight
//!   bits of what is left (`crate::arch::arm::group_residual`): from the
//!   PC, or from a static base register ([`is_static_base`]). Only the GNU
//!   assembler writes them.
//! - **RWPI** (`SBREL32`, `MOVW_BREL`): a symbol's offset from the start
//!   of its segment, which the static base register of read-write
//!   position-independent code points at ([`is_segment_base`]).
//!
//! Input mapping symbols (`$a`, `$t`, `$d`) are kept as they are, and the
//! code qld writes itself — the PLT and the thunk pools — gets its own
//! ([`mapping`]), so a disassembler never decodes it in the state the
//! previous function left.
//!
//! The exception index (`.ARM.exidx`, [`exidx`]) is rebuilt as one table
//! sorted by code address, with `EXIDX_CANTUNWIND` entries for code
//! without unwind information and a terminating sentinel, and
//! `.ARM.attributes` sections are merged into one ([`attributes`]), which
//! also gives the float ABI of `e_flags`.
//!
//! **TLS** follows lld: general-dynamic, local-dynamic, initial-exec and
//! local-exec accesses are linked as they are, without relaxation (the
//! code sequences are not fixed enough to rewrite); GOT pairs and entries
//! are link-time constants in an executable. GNU TLS descriptors
//! (`-mtls-dialect=gnu2`) are the exception, since their relocations mark
//! every instruction: a shared object keeps them, calling the
//! descriptor's resolver through a trampoline that sits with the thunks,
//! and an executable relaxes them to initial-exec or local-exec with GNU
//! ld's rewrites ([`apply`]).
//!
//! **The PLT** is GNU ld's: a 20-byte header that jumps to the resolver
//! through `.got.plt[2]` and 12-byte A32 entries (`add ip, pc; add ip, ip;
//! ldr pc, [ip]!`), or 16-byte ones with `--long-plt`. Thumb callers reach
//! it with `blx`.

#![deny(clippy::arithmetic_side_effects)]

pub mod apply;
pub mod attributes;
pub mod be8;
pub mod cmse;
pub mod cortex_a8;
pub mod errata;
pub mod exidx;
pub mod isa;
pub mod mapping;
pub mod thunks;

pub use crate::arch::arm::Order;
use crate::arch::arm::{self as insn, Field};
pub use isa::Isa;

use super::{ApplyError, Class, ClassifyContext, ClassifyError, GotKind, Kind, TlsMode, Width};

/// No relocation.
pub const R_ARM_NONE: u32 = 0;
/// A32 `b`/`bl` (deprecated form of `CALL`/`JUMP24`).
pub const R_ARM_PC24: u32 = 1;
/// `S + A | T`, 32 bits.
pub const R_ARM_ABS32: u32 = 2;
/// `(S + A | T) - P`, 32 bits.
pub const R_ARM_REL32: u32 = 3;
/// A32 `ldr` from a literal, `S + A - P`.
pub const R_ARM_LDR_PC_G0: u32 = 4;
/// `S + A`, 16 bits.
pub const R_ARM_ABS16: u32 = 5;
/// `S + A`, 8 bits.
pub const R_ARM_ABS8: u32 = 8;
/// Thumb `bl`/`blx`.
pub const R_ARM_THM_CALL: u32 = 10;
/// Thumb-1 `ldr`/`add` from the word-aligned PC.
pub const R_ARM_THM_PC8: u32 = 11;
/// Dynamic: a TLS descriptor.
pub const R_ARM_TLS_DESC: u32 = 13;
/// Dynamic: the TLS module ID.
pub const R_ARM_TLS_DTPMOD32: u32 = 17;
/// Dynamic: the offset in the module's TLS block.
pub const R_ARM_TLS_DTPOFF32: u32 = 18;
/// Dynamic: the offset from the thread pointer.
pub const R_ARM_TLS_TPOFF32: u32 = 19;
/// Dynamic: copy relocation.
pub const R_ARM_COPY: u32 = 20;
/// Dynamic: a GOT entry.
pub const R_ARM_GLOB_DAT: u32 = 21;
/// Dynamic: a PLT slot.
pub const R_ARM_JUMP_SLOT: u32 = 22;
/// Dynamic: the load base plus the addend.
pub const R_ARM_RELATIVE: u32 = 23;
/// `S + A - GOT_ORG`.
pub const R_ARM_GOTOFF32: u32 = 24;
/// `GOT_ORG + A - P`.
pub const R_ARM_BASE_PREL: u32 = 25;
/// `(S + A | T) - B(S)`, 32 bits: a word relative to the static base.
pub const R_ARM_SBREL32: u32 = 9;
/// `GOT(S) + A - GOT_ORG`.
pub const R_ARM_GOT_BREL: u32 = 26;
/// A32 `bl` (deprecated).
pub const R_ARM_PLT32: u32 = 27;
/// A32 `bl`/`blx`.
pub const R_ARM_CALL: u32 = 28;
/// A32 `b`, `bl<cond>`.
pub const R_ARM_JUMP24: u32 = 29;
/// Thumb-2 `b.w`.
pub const R_ARM_THM_JUMP24: u32 = 30;
/// `GOT_ORG + A`.
pub const R_ARM_BASE_ABS: u32 = 31;
/// `R_ARM_ABS32` on Linux (`.init_array`), or `R_ARM_REL32` with
/// `--target1-rel`.
pub const R_ARM_TARGET1: u32 = 38;
/// Marks a `bx` for `--fix-v4bx`.
pub const R_ARM_V4BX: u32 = 40;
/// `R_ARM_GOT_PREL` on Linux (exception tables' type information).
pub const R_ARM_TARGET2: u32 = 41;
/// `(S + A | T) - P`, 31 bits (`.ARM.exidx`, `.ARM.extab`).
pub const R_ARM_PREL31: u32 = 42;
/// A32 `movw` of `S + A | T`.
pub const R_ARM_MOVW_ABS_NC: u32 = 43;
/// A32 `movt` of `S + A`.
pub const R_ARM_MOVT_ABS: u32 = 44;
/// A32 `movw` of `(S + A | T) - P`.
pub const R_ARM_MOVW_PREL_NC: u32 = 45;
/// A32 `movt` of `S + A - P`.
pub const R_ARM_MOVT_PREL: u32 = 46;
/// Thumb `movw` of `S + A | T`.
pub const R_ARM_THM_MOVW_ABS_NC: u32 = 47;
/// Thumb `movt` of `S + A`.
pub const R_ARM_THM_MOVT_ABS: u32 = 48;
/// Thumb `movw` of `(S + A | T) - P`.
pub const R_ARM_THM_MOVW_PREL_NC: u32 = 49;
/// Thumb `movt` of `S + A - P`.
pub const R_ARM_THM_MOVT_PREL: u32 = 50;
/// Thumb-2 `b<cond>.w`.
pub const R_ARM_THM_JUMP19: u32 = 51;
/// Thumb-1 `cbz`/`cbnz`.
pub const R_ARM_THM_JUMP6: u32 = 52;
/// Thumb-2 `adr.w`.
pub const R_ARM_THM_ALU_PREL_11_0: u32 = 53;
/// Thumb-2 `ldr.w` from a literal.
pub const R_ARM_THM_PC12: u32 = 54;
/// `S + A`, 32 bits, not to be turned into an interworking address.
pub const R_ARM_ABS32_NOI: u32 = 55;
/// `S + A - P`, 32 bits, likewise.
pub const R_ARM_REL32_NOI: u32 = 56;
/// A32 `add`/`sub` from the PC, group 0, unchecked.
pub const R_ARM_ALU_PC_G0_NC: u32 = 57;
/// A32 `add`/`sub` from the PC, group 0.
pub const R_ARM_ALU_PC_G0: u32 = 58;
/// A32 `add`/`sub` from the PC, group 1, unchecked.
pub const R_ARM_ALU_PC_G1_NC: u32 = 59;
/// A32 `add`/`sub` from the PC, group 1.
pub const R_ARM_ALU_PC_G1: u32 = 60;
/// A32 `add`/`sub` from the PC, group 2.
pub const R_ARM_ALU_PC_G2: u32 = 61;
/// A32 `ldr`/`str` from the PC, after one group.
pub const R_ARM_LDR_PC_G1: u32 = 62;
/// A32 `ldr`/`str` from the PC, after two groups.
pub const R_ARM_LDR_PC_G2: u32 = 63;
/// A32 `ldrd`/`ldrh`/`ldrsb` from the PC, group 0.
pub const R_ARM_LDRS_PC_G0: u32 = 64;
/// A32 `ldrd`/`ldrh`/`ldrsb` from the PC, after one group.
pub const R_ARM_LDRS_PC_G1: u32 = 65;
/// A32 `ldrd`/`ldrh`/`ldrsb` from the PC, after two groups.
pub const R_ARM_LDRS_PC_G2: u32 = 66;
/// A32 `ldc` from the PC, group 0.
pub const R_ARM_LDC_PC_G0: u32 = 67;
/// A32 `ldc` from the PC, after one group.
pub const R_ARM_LDC_PC_G1: u32 = 68;
/// A32 `ldc` from the PC, after two groups.
pub const R_ARM_LDC_PC_G2: u32 = 69;
/// A32 `add`/`sub` from the static base, group 0, unchecked.
pub const R_ARM_ALU_SB_G0_NC: u32 = 70;
/// A32 `add`/`sub` from the static base, group 0.
pub const R_ARM_ALU_SB_G0: u32 = 71;
/// A32 `add`/`sub` from the static base, group 1, unchecked.
pub const R_ARM_ALU_SB_G1_NC: u32 = 72;
/// A32 `add`/`sub` from the static base, group 1.
pub const R_ARM_ALU_SB_G1: u32 = 73;
/// A32 `add`/`sub` from the static base, group 2.
pub const R_ARM_ALU_SB_G2: u32 = 74;
/// A32 `ldr`/`str` from the static base, group 0.
pub const R_ARM_LDR_SB_G0: u32 = 75;
/// A32 `ldr`/`str` from the static base, after one group.
pub const R_ARM_LDR_SB_G1: u32 = 76;
/// A32 `ldr`/`str` from the static base, after two groups.
pub const R_ARM_LDR_SB_G2: u32 = 77;
/// A32 `ldrd`/`ldrh`/`ldrsb` from the static base, group 0.
pub const R_ARM_LDRS_SB_G0: u32 = 78;
/// A32 `ldrd`/`ldrh`/`ldrsb` from the static base, after one group.
pub const R_ARM_LDRS_SB_G1: u32 = 79;
/// A32 `ldrd`/`ldrh`/`ldrsb` from the static base, after two groups.
pub const R_ARM_LDRS_SB_G2: u32 = 80;
/// A32 `ldc` from the static base, group 0.
pub const R_ARM_LDC_SB_G0: u32 = 81;
/// A32 `ldc` from the static base, after one group.
pub const R_ARM_LDC_SB_G1: u32 = 82;
/// A32 `ldc` from the static base, after two groups.
pub const R_ARM_LDC_SB_G2: u32 = 83;
/// A32 `movw` of `(S + A | T) - B(S)`, from the static base.
pub const R_ARM_MOVW_BREL_NC: u32 = 84;
/// A32 `movt` of `S + A - B(S)`.
pub const R_ARM_MOVT_BREL: u32 = 85;
/// A32 `movw` of `(S + A | T) - B(S)`, checked to fit 16 bits.
pub const R_ARM_MOVW_BREL: u32 = 86;
/// Thumb `movw` of `(S + A | T) - B(S)`.
pub const R_ARM_THM_MOVW_BREL_NC: u32 = 87;
/// Thumb `movt` of `S + A - B(S)`.
pub const R_ARM_THM_MOVT_BREL: u32 = 88;
/// Thumb `movw` of `(S + A | T) - B(S)`, checked to fit 16 bits.
pub const R_ARM_THM_MOVW_BREL: u32 = 89;
/// A TLS descriptor's GOT entry (GNU descriptors).
pub const R_ARM_TLS_GOTDESC: u32 = 90;
/// A32 call to a TLS descriptor's resolver.
pub const R_ARM_TLS_CALL: u32 = 91;
/// A32 TLS descriptor sequence marker.
pub const R_ARM_TLS_DESCSEQ: u32 = 92;
/// Thumb call to a TLS descriptor's resolver.
pub const R_ARM_THM_TLS_CALL: u32 = 93;
/// `GOT(S) + A`.
pub const R_ARM_GOT_ABS: u32 = 95;
/// `GOT(S) + A - P`.
pub const R_ARM_GOT_PREL: u32 = 96;
/// `GOT(S) + A - GOT_ORG`, in an A32 `ldr`'s 12-bit offset.
pub const R_ARM_GOT_BREL12: u32 = 97;
/// `S + A - GOT_ORG`, in an A32 `ldr`'s 12-bit offset.
pub const R_ARM_GOTOFF12: u32 = 98;
/// `GOT(S) + A - GOT_ORG`, marked as relaxable (qld links it as it is,
/// like `R_ARM_GOT_BREL`, which is what GNU ld does).
pub const R_ARM_GOTRELAX: u32 = 99;
/// C++ virtual table garbage collection marker.
pub const R_ARM_GNU_VTENTRY: u32 = 100;
/// C++ virtual table garbage collection marker.
pub const R_ARM_GNU_VTINHERIT: u32 = 101;
/// Thumb `b`.
pub const R_ARM_THM_JUMP11: u32 = 102;
/// Thumb `b<cond>`.
pub const R_ARM_THM_JUMP8: u32 = 103;
/// `GOT_TLSGD(S) + A - P`: general-dynamic.
pub const R_ARM_TLS_GD32: u32 = 104;
/// `GOT_TLSLDM + A - P`: local-dynamic.
pub const R_ARM_TLS_LDM32: u32 = 105;
/// `S + A - TLS`: the offset in the module's block.
pub const R_ARM_TLS_LDO32: u32 = 106;
/// `GOT_TPOFF(S) + A - P`: initial-exec.
pub const R_ARM_TLS_IE32: u32 = 107;
/// `S + A - TP`: local-exec.
pub const R_ARM_TLS_LE32: u32 = 108;
/// `S + A - TLS`, in an A32 `ldr`'s 12-bit offset.
pub const R_ARM_TLS_LDO12: u32 = 109;
/// `S + A - TP`, in an A32 `ldr`'s 12-bit offset.
pub const R_ARM_TLS_LE12: u32 = 110;
/// `GOT_TPOFF(S) + A - GOT_ORG`, in an A32 `ldr`'s 12-bit offset.
pub const R_ARM_TLS_IE12GP: u32 = 111;
/// `GOT(S) + A - GOT_ORG`, in a Thumb-2 `ldr.w`'s 12-bit offset.
pub const R_ARM_THM_GOT_BREL12: u32 = 131;
/// Thumb TLS descriptor sequence marker (16-bit instructions;
/// `R_ARM_THM_TLS_DESCSEQ`).
pub const R_ARM_THM_TLS_DESCSEQ16: u32 = 129;
/// Thumb TLS descriptor sequence marker (32-bit).
pub const R_ARM_THM_TLS_DESCSEQ32: u32 = 130;
/// Dynamic: an IFUNC resolved at startup.
pub const R_ARM_IRELATIVE: u32 = 160;

/// Section type of `.ARM.exidx`.
pub const SHT_ARM_EXIDX: u32 = 0x7000_0001;
/// Section type of `.ARM.attributes`.
pub const SHT_ARM_ATTRIBUTES: u32 = 0x7000_0003;
/// `p_type` of the segment that covers `.ARM.exidx`.
pub const PT_ARM_EXIDX: u32 = 0x7000_0001;
/// `e_flags`: EABI version 5.
pub const EF_ARM_EABI_VER5: u32 = 0x0500_0000;
/// `e_flags`: the EABI version field.
pub const EF_ARM_EABIMASK: u32 = 0xff00_0000;
/// `e_flags`: the base procedure call standard (floating-point arguments
/// in core registers).
pub const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
/// `e_flags`: floating-point arguments in VFP registers.
pub const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;

/// Size of the PLT header.
pub const PLT_HEADER_SIZE: u64 = 20;
/// Size of one PLT entry (and IFUNC stub).
pub const PLT_ENTRY_SIZE: u64 = 12;

/// The name of relocation type `r_type`, as `readelf` prints it.
#[must_use]
pub fn reloc_name(r_type: u32) -> Option<&'static str> {
    Some(match r_type {
        R_ARM_NONE => "R_ARM_NONE",
        R_ARM_PC24 => "R_ARM_PC24",
        R_ARM_ABS32 => "R_ARM_ABS32",
        R_ARM_REL32 => "R_ARM_REL32",
        R_ARM_LDR_PC_G0 => "R_ARM_LDR_PC_G0",
        R_ARM_ABS16 => "R_ARM_ABS16",
        6 => "R_ARM_ABS12",
        7 => "R_ARM_THM_ABS5",
        R_ARM_ABS8 => "R_ARM_ABS8",
        R_ARM_SBREL32 => "R_ARM_SBREL32",
        R_ARM_THM_CALL => "R_ARM_THM_CALL",
        R_ARM_THM_PC8 => "R_ARM_THM_PC8",
        12 => "R_ARM_BREL_ADJ",
        R_ARM_TLS_DESC => "R_ARM_TLS_DESC",
        R_ARM_TLS_DTPMOD32 => "R_ARM_TLS_DTPMOD32",
        R_ARM_TLS_DTPOFF32 => "R_ARM_TLS_DTPOFF32",
        R_ARM_TLS_TPOFF32 => "R_ARM_TLS_TPOFF32",
        R_ARM_COPY => "R_ARM_COPY",
        R_ARM_GLOB_DAT => "R_ARM_GLOB_DAT",
        R_ARM_JUMP_SLOT => "R_ARM_JUMP_SLOT",
        R_ARM_RELATIVE => "R_ARM_RELATIVE",
        R_ARM_GOTOFF32 => "R_ARM_GOTOFF32",
        R_ARM_BASE_PREL => "R_ARM_BASE_PREL",
        R_ARM_GOT_BREL => "R_ARM_GOT_BREL",
        R_ARM_PLT32 => "R_ARM_PLT32",
        R_ARM_CALL => "R_ARM_CALL",
        R_ARM_JUMP24 => "R_ARM_JUMP24",
        R_ARM_THM_JUMP24 => "R_ARM_THM_JUMP24",
        R_ARM_BASE_ABS => "R_ARM_BASE_ABS",
        R_ARM_TARGET1 => "R_ARM_TARGET1",
        39 => "R_ARM_SBREL31",
        R_ARM_V4BX => "R_ARM_V4BX",
        R_ARM_TARGET2 => "R_ARM_TARGET2",
        R_ARM_PREL31 => "R_ARM_PREL31",
        R_ARM_MOVW_ABS_NC => "R_ARM_MOVW_ABS_NC",
        R_ARM_MOVT_ABS => "R_ARM_MOVT_ABS",
        R_ARM_MOVW_PREL_NC => "R_ARM_MOVW_PREL_NC",
        R_ARM_MOVT_PREL => "R_ARM_MOVT_PREL",
        R_ARM_THM_MOVW_ABS_NC => "R_ARM_THM_MOVW_ABS_NC",
        R_ARM_THM_MOVT_ABS => "R_ARM_THM_MOVT_ABS",
        R_ARM_THM_MOVW_PREL_NC => "R_ARM_THM_MOVW_PREL_NC",
        R_ARM_THM_MOVT_PREL => "R_ARM_THM_MOVT_PREL",
        R_ARM_THM_JUMP19 => "R_ARM_THM_JUMP19",
        R_ARM_THM_JUMP6 => "R_ARM_THM_JUMP6",
        R_ARM_THM_ALU_PREL_11_0 => "R_ARM_THM_ALU_PREL_11_0",
        R_ARM_THM_PC12 => "R_ARM_THM_PC12",
        R_ARM_ABS32_NOI => "R_ARM_ABS32_NOI",
        R_ARM_REL32_NOI => "R_ARM_REL32_NOI",
        R_ARM_ALU_PC_G0_NC => "R_ARM_ALU_PC_G0_NC",
        R_ARM_ALU_PC_G0 => "R_ARM_ALU_PC_G0",
        R_ARM_ALU_PC_G1_NC => "R_ARM_ALU_PC_G1_NC",
        R_ARM_ALU_PC_G1 => "R_ARM_ALU_PC_G1",
        R_ARM_ALU_PC_G2 => "R_ARM_ALU_PC_G2",
        R_ARM_LDR_PC_G1 => "R_ARM_LDR_PC_G1",
        R_ARM_LDR_PC_G2 => "R_ARM_LDR_PC_G2",
        R_ARM_LDRS_PC_G0 => "R_ARM_LDRS_PC_G0",
        R_ARM_LDRS_PC_G1 => "R_ARM_LDRS_PC_G1",
        R_ARM_LDRS_PC_G2 => "R_ARM_LDRS_PC_G2",
        R_ARM_LDC_PC_G0 => "R_ARM_LDC_PC_G0",
        R_ARM_LDC_PC_G1 => "R_ARM_LDC_PC_G1",
        R_ARM_LDC_PC_G2 => "R_ARM_LDC_PC_G2",
        R_ARM_ALU_SB_G0_NC => "R_ARM_ALU_SB_G0_NC",
        R_ARM_ALU_SB_G0 => "R_ARM_ALU_SB_G0",
        R_ARM_ALU_SB_G1_NC => "R_ARM_ALU_SB_G1_NC",
        R_ARM_ALU_SB_G1 => "R_ARM_ALU_SB_G1",
        R_ARM_ALU_SB_G2 => "R_ARM_ALU_SB_G2",
        R_ARM_LDR_SB_G0 => "R_ARM_LDR_SB_G0",
        R_ARM_LDR_SB_G1 => "R_ARM_LDR_SB_G1",
        R_ARM_LDR_SB_G2 => "R_ARM_LDR_SB_G2",
        R_ARM_LDRS_SB_G0 => "R_ARM_LDRS_SB_G0",
        R_ARM_LDRS_SB_G1 => "R_ARM_LDRS_SB_G1",
        R_ARM_LDRS_SB_G2 => "R_ARM_LDRS_SB_G2",
        R_ARM_LDC_SB_G0 => "R_ARM_LDC_SB_G0",
        R_ARM_LDC_SB_G1 => "R_ARM_LDC_SB_G1",
        R_ARM_LDC_SB_G2 => "R_ARM_LDC_SB_G2",
        R_ARM_MOVW_BREL_NC => "R_ARM_MOVW_BREL_NC",
        R_ARM_MOVT_BREL => "R_ARM_MOVT_BREL",
        R_ARM_MOVW_BREL => "R_ARM_MOVW_BREL",
        R_ARM_THM_MOVW_BREL_NC => "R_ARM_THM_MOVW_BREL_NC",
        R_ARM_THM_MOVT_BREL => "R_ARM_THM_MOVT_BREL",
        R_ARM_THM_MOVW_BREL => "R_ARM_THM_MOVW_BREL",
        R_ARM_TLS_GOTDESC => "R_ARM_TLS_GOTDESC",
        R_ARM_TLS_CALL => "R_ARM_TLS_CALL",
        R_ARM_TLS_DESCSEQ => "R_ARM_TLS_DESCSEQ",
        R_ARM_THM_TLS_CALL => "R_ARM_THM_TLS_CALL",
        94 => "R_ARM_PLT32_ABS",
        R_ARM_GOT_ABS => "R_ARM_GOT_ABS",
        R_ARM_GOT_PREL => "R_ARM_GOT_PREL",
        R_ARM_GOT_BREL12 => "R_ARM_GOT_BREL12",
        R_ARM_GOTOFF12 => "R_ARM_GOTOFF12",
        R_ARM_GOTRELAX => "R_ARM_GOTRELAX",
        R_ARM_GNU_VTENTRY => "R_ARM_GNU_VTENTRY",
        R_ARM_GNU_VTINHERIT => "R_ARM_GNU_VTINHERIT",
        R_ARM_THM_JUMP11 => "R_ARM_THM_JUMP11",
        R_ARM_THM_JUMP8 => "R_ARM_THM_JUMP8",
        R_ARM_TLS_GD32 => "R_ARM_TLS_GD32",
        R_ARM_TLS_LDM32 => "R_ARM_TLS_LDM32",
        R_ARM_TLS_LDO32 => "R_ARM_TLS_LDO32",
        R_ARM_TLS_IE32 => "R_ARM_TLS_IE32",
        R_ARM_TLS_LE32 => "R_ARM_TLS_LE32",
        R_ARM_TLS_LDO12 => "R_ARM_TLS_LDO12",
        R_ARM_TLS_LE12 => "R_ARM_TLS_LE12",
        R_ARM_TLS_IE12GP => "R_ARM_TLS_IE12GP",
        R_ARM_THM_GOT_BREL12 => "R_ARM_THM_GOT_BREL12",
        R_ARM_THM_TLS_DESCSEQ16 => "R_ARM_THM_TLS_DESCSEQ16",
        R_ARM_THM_TLS_DESCSEQ32 => "R_ARM_THM_TLS_DESCSEQ32",
        R_ARM_IRELATIVE => "R_ARM_IRELATIVE",
        _ => return None,
    })
}

/// `e_flags`: the code is little-endian in a big-endian file (BE8).
pub const EF_ARM_BE8: u32 = 0x0080_0000;

/// The byte order of the objects of ELF format `F`, which is the order
/// their instructions are read and relocated in.
#[must_use]
pub fn order_of<F: crate::elf::read::ElfFormat>() -> Order {
    Order::new(F::KIND.endianness() == crate::target::Endianness::Big)
}

/// What a relocation patches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Patch {
    /// Nothing.
    None,
    /// A data field of this many bytes, in the object's byte order.
    Data(u8),
    /// An instruction field.
    Insn(Field),
}

/// The field relocation `r_type` patches.
#[must_use]
pub fn patch_of(r_type: u32) -> Patch {
    match r_type {
        R_ARM_ABS32 | R_ARM_REL32 | R_ARM_TARGET1 | R_ARM_TARGET2 | R_ARM_ABS32_NOI
        | R_ARM_REL32_NOI | R_ARM_GOTOFF32 | R_ARM_BASE_PREL | R_ARM_GOT_BREL | R_ARM_BASE_ABS
        | R_ARM_GOT_ABS | R_ARM_GOT_PREL | R_ARM_TLS_GD32 | R_ARM_TLS_LDM32 | R_ARM_TLS_LDO32
        | R_ARM_TLS_IE32 | R_ARM_TLS_LE32 | R_ARM_TLS_GOTDESC | R_ARM_SBREL32 => Patch::Data(4),
        R_ARM_ABS16 => Patch::Data(2),
        R_ARM_ABS8 => Patch::Data(1),
        R_ARM_PREL31 => Patch::Insn(Field::Prel31),
        R_ARM_PC24 | R_ARM_PLT32 | R_ARM_CALL | R_ARM_JUMP24 => Patch::Insn(Field::Branch24),
        R_ARM_THM_CALL | R_ARM_THM_JUMP24 => Patch::Insn(Field::ThumbBranch24),
        R_ARM_THM_JUMP19 => Patch::Insn(Field::ThumbBranch19),
        R_ARM_THM_JUMP11 => Patch::Insn(Field::ThumbBranch11),
        R_ARM_THM_JUMP8 => Patch::Insn(Field::ThumbBranch8),
        R_ARM_MOVW_ABS_NC | R_ARM_MOVW_PREL_NC | R_ARM_MOVW_BREL_NC | R_ARM_MOVW_BREL => {
            Patch::Insn(Field::Movw)
        }
        R_ARM_MOVT_ABS | R_ARM_MOVT_PREL | R_ARM_MOVT_BREL => Patch::Insn(Field::Movt),
        R_ARM_THM_MOVW_ABS_NC
        | R_ARM_THM_MOVW_PREL_NC
        | R_ARM_THM_MOVW_BREL_NC
        | R_ARM_THM_MOVW_BREL => Patch::Insn(Field::ThumbMovw),
        R_ARM_THM_MOVT_ABS | R_ARM_THM_MOVT_PREL | R_ARM_THM_MOVT_BREL => {
            Patch::Insn(Field::ThumbMovt)
        }
        R_ARM_THM_ALU_PREL_11_0 => Patch::Insn(Field::ThumbAdr),
        R_ARM_THM_PC12 | R_ARM_THM_GOT_BREL12 => Patch::Insn(Field::ThumbLdrLiteral),
        R_ARM_THM_PC8 => Patch::Insn(Field::ThumbPc8),
        R_ARM_THM_JUMP6 => Patch::Insn(Field::ThumbJump6),
        _ => match group_field(r_type) {
            Some(field) => Patch::Insn(field),
            None => Patch::None,
        },
    }
}

/// The field of a group relocation, of the 12-bit GOT and TLS forms, or
/// of anything else that uses an A32 `add` or `ldr` immediate.
#[must_use]
fn group_field(r_type: u32) -> Option<Field> {
    Some(match r_type {
        R_ARM_ALU_PC_G0_NC | R_ARM_ALU_SB_G0_NC => Field::AluGroup {
            group: 0,
            checked: false,
        },
        R_ARM_ALU_PC_G0 | R_ARM_ALU_SB_G0 => Field::AluGroup {
            group: 0,
            checked: true,
        },
        R_ARM_ALU_PC_G1_NC | R_ARM_ALU_SB_G1_NC => Field::AluGroup {
            group: 1,
            checked: false,
        },
        R_ARM_ALU_PC_G1 | R_ARM_ALU_SB_G1 => Field::AluGroup {
            group: 1,
            checked: true,
        },
        R_ARM_ALU_PC_G2 | R_ARM_ALU_SB_G2 => Field::AluGroup {
            group: 2,
            checked: true,
        },
        // The 12-bit GOT and TLS forms are a plain `ldr` offset, which is
        // what group 0 of an `ldr` is.
        R_ARM_LDR_PC_G0 | R_ARM_GOT_BREL12 | R_ARM_GOTOFF12 | R_ARM_TLS_LDO12 | R_ARM_TLS_LE12
        | R_ARM_TLS_IE12GP => Field::LdrGroup { group: 0 },
        R_ARM_LDR_SB_G0 => Field::LdrGroup { group: 0 },
        R_ARM_LDR_PC_G1 | R_ARM_LDR_SB_G1 => Field::LdrGroup { group: 1 },
        R_ARM_LDR_PC_G2 | R_ARM_LDR_SB_G2 => Field::LdrGroup { group: 2 },
        R_ARM_LDRS_PC_G0 | R_ARM_LDRS_SB_G0 => Field::LdrsGroup { group: 0 },
        R_ARM_LDRS_PC_G1 | R_ARM_LDRS_SB_G1 => Field::LdrsGroup { group: 1 },
        R_ARM_LDRS_PC_G2 | R_ARM_LDRS_SB_G2 => Field::LdrsGroup { group: 2 },
        R_ARM_LDC_PC_G0 | R_ARM_LDC_SB_G0 => Field::LdcGroup { group: 0 },
        R_ARM_LDC_PC_G1 | R_ARM_LDC_SB_G1 => Field::LdcGroup { group: 1 },
        R_ARM_LDC_PC_G2 | R_ARM_LDC_SB_G2 => Field::LdcGroup { group: 2 },
        _ => return None,
    })
}

/// The addend of `SHT_REL` relocation `r_type` at `offset` in section
/// `data`, whose object is in byte order `order`: the contents of the
/// field it patches, decoded.
#[must_use]
pub fn implicit_addend(r_type: u32, data: &[u8], offset: u64, order: Order) -> i64 {
    let Ok(at) = usize::try_from(offset) else {
        return 0;
    };
    match patch_of(r_type) {
        Patch::None => 0,
        Patch::Data(4) => order.read32(data, at).map_or(0, |w| i64::from(w as i32)),
        Patch::Data(2) => order.read16(data, at).map_or(0, |h| i64::from(h as i16)),
        Patch::Data(_) => data.get(at).map_or(0, |&b| i64::from(b as i8)),
        Patch::Insn(field) => field
            .read_as(data, at, order)
            .map_or(0, |i| field.decode(i)),
    }
}

const fn class(kind: Kind, width: Width) -> Class {
    Class::new(kind, width)
}

const fn field(kind: Kind, field: Field) -> Class {
    Class::new(kind, Width::Arm(field))
}

const fn got(kind: Kind, slot: GotKind) -> Class {
    Class::new(kind, Width::Any32).through(slot)
}

/// The 12-bit offset of an A32 `ldr`, which the `…12` forms patch.
const LDR12: Field = Field::LdrGroup { group: 0 };

const fn ldr(kind: Kind) -> Class {
    Class::new(kind, Width::Arm(LDR12))
}

const fn ldr_got(kind: Kind, slot: GotKind) -> Class {
    Class::new(kind, Width::Arm(LDR12)).through(slot)
}

/// Classifies relocation `r_type`.
///
/// # Errors
///
/// [`ClassifyError::Unsupported`] for types qld does not link: the
/// dynamic ones and the obsolete ones.
pub fn classify(r_type: u32, context: ClassifyContext) -> Result<Class, ClassifyError> {
    use Kind as K;
    use Width as W;
    Ok(match r_type {
        R_ARM_NONE | R_ARM_V4BX | R_ARM_GNU_VTENTRY | R_ARM_GNU_VTINHERIT => {
            class(K::None, W::None)
        }
        R_ARM_ABS32 | R_ARM_TARGET1 | R_ARM_ABS32_NOI => class(K::Abs, W::Any32),
        R_ARM_ABS16 => class(K::Abs, W::Any16),
        R_ARM_ABS8 => class(K::Abs, W::Any8),
        R_ARM_REL32 | R_ARM_REL32_NOI => class(K::Pc, W::Any32),
        R_ARM_PREL31 => field(K::Pc, Field::Prel31),
        R_ARM_PC24 | R_ARM_PLT32 | R_ARM_CALL | R_ARM_JUMP24 => field(K::Pc, Field::Branch24),
        R_ARM_THM_CALL | R_ARM_THM_JUMP24 => field(K::Pc, Field::ThumbBranch24),
        R_ARM_THM_JUMP19 => field(K::Pc, Field::ThumbBranch19),
        R_ARM_THM_JUMP11 => field(K::Pc, Field::ThumbBranch11),
        R_ARM_THM_JUMP8 => field(K::Pc, Field::ThumbBranch8),
        R_ARM_MOVW_ABS_NC => field(K::Abs, Field::Movw),
        R_ARM_MOVT_ABS => field(K::Abs, Field::Movt),
        R_ARM_MOVW_PREL_NC => field(K::Pc, Field::Movw),
        R_ARM_MOVT_PREL => field(K::Pc, Field::Movt),
        R_ARM_THM_MOVW_ABS_NC => field(K::Abs, Field::ThumbMovw),
        R_ARM_THM_MOVT_ABS => field(K::Abs, Field::ThumbMovt),
        R_ARM_THM_MOVW_PREL_NC => field(K::Pc, Field::ThumbMovw),
        R_ARM_THM_MOVT_PREL => field(K::Pc, Field::ThumbMovt),
        R_ARM_THM_ALU_PREL_11_0 => field(K::Pc, Field::ThumbAdr),
        R_ARM_THM_PC12 => field(K::Pc, Field::ThumbLdrLiteral),
        R_ARM_THM_PC8 => field(K::Pc, Field::ThumbPc8),
        R_ARM_THM_JUMP6 => field(K::Pc, Field::ThumbJump6),
        // Group relocations: `S + A - P` split over several instructions,
        // each taking the next eight bits ([`insn::group_residual`]).
        R_ARM_LDR_PC_G0 | R_ARM_LDR_PC_G1 | R_ARM_LDR_PC_G2 | R_ARM_LDRS_PC_G0
        | R_ARM_LDRS_PC_G1 | R_ARM_LDRS_PC_G2 | R_ARM_ALU_PC_G0 | R_ARM_ALU_PC_G0_NC
        | R_ARM_ALU_PC_G1 | R_ARM_ALU_PC_G1_NC | R_ARM_ALU_PC_G2 | R_ARM_LDC_PC_G0
        | R_ARM_LDC_PC_G1 | R_ARM_LDC_PC_G2 => field(
            K::Pc,
            group_field(r_type).ok_or(ClassifyError::Unsupported)?,
        ),
        // The static-base group relocations: `S + A - B(S)`, the
        // symbol's offset in its output section ([`is_static_base`]),
        // which the writer computes. A difference of two addresses of
        // the output needs nothing at run time, which is what
        // [`Kind::PageOff`] tells the scan.
        R_ARM_ALU_SB_G0_NC..=R_ARM_LDC_SB_G2 => field(
            K::PageOff,
            group_field(r_type).ok_or(ClassifyError::Unsupported)?,
        ),
        // The RWPI forms: `S + A - B(S)`, from the start of the segment
        // that defines the symbol ([`is_segment_base`]).
        R_ARM_SBREL32 => class(K::PageOff, W::Any32),
        R_ARM_MOVW_BREL_NC | R_ARM_MOVW_BREL => field(K::PageOff, Field::Movw),
        R_ARM_MOVT_BREL => field(K::PageOff, Field::Movt),
        R_ARM_THM_MOVW_BREL_NC | R_ARM_THM_MOVW_BREL => field(K::PageOff, Field::ThumbMovw),
        R_ARM_THM_MOVT_BREL => field(K::PageOff, Field::ThumbMovt),
        R_ARM_BASE_PREL => class(K::GotBasePc, W::Any32),
        R_ARM_GOTOFF32 => class(K::GotRel, W::Any32),
        R_ARM_GOT_BREL => got(K::GotSlotRel, GotKind::Address),
        R_ARM_GOT_PREL | R_ARM_TARGET2 => got(K::Got, GotKind::Address),
        R_ARM_GOT_ABS => got(K::GotAbs, GotKind::Address),
        // `R_ARM_GOTRELAX` marks a GOT load that could be relaxed to a
        // direct reference; GNU ld links it as `R_ARM_GOT_BREL`.
        R_ARM_GOTRELAX => got(K::GotSlotRel, GotKind::Address),
        R_ARM_TLS_GD32 => got(K::Got, GotKind::TlsGd),
        R_ARM_TLS_LDM32 => got(K::Got, GotKind::TlsLd),
        R_ARM_TLS_IE32 => got(K::Got, GotKind::TpOff),
        R_ARM_TLS_LDO32 => class(K::DtpOff, W::Any32),
        R_ARM_TLS_LE32 => class(K::TpOff, W::Any32),
        // GNU TLS descriptors. The word that locates the descriptor says
        // what the access needs: a descriptor in a shared object, the
        // variable's GOT entry when relaxed to initial-exec, nothing when
        // relaxed to local-exec. The writer computes all three itself
        // ([`apply`]), because the word is relative to the instruction
        // that uses it.
        R_ARM_TLS_GOTDESC => match context.tls {
            TlsMode::Dynamic => got(K::Got, GotKind::TlsDesc),
            TlsMode::InitialExec => got(K::Got, GotKind::TpOff),
            TlsMode::LocalExec => class(K::TpOff, W::Any32),
        },
        // The instructions of the access, which need nothing of their
        // own; the writer rewrites them when the access is relaxed.
        R_ARM_TLS_CALL
        | R_ARM_THM_TLS_CALL
        | R_ARM_TLS_DESCSEQ
        | R_ARM_THM_TLS_DESCSEQ16
        | R_ARM_THM_TLS_DESCSEQ32 => class(K::None, W::None),
        // The 12-bit forms of the same, in an `ldr` offset.
        R_ARM_GOT_BREL12 => ldr_got(K::GotSlotRel, GotKind::Address),
        R_ARM_THM_GOT_BREL12 => {
            Class::new(K::GotSlotRel, W::Arm(Field::ThumbLdrLiteral)).through(GotKind::Address)
        }
        R_ARM_TLS_IE12GP => ldr_got(K::GotSlotRel, GotKind::TpOff),
        R_ARM_GOTOFF12 => ldr(K::GotRel),
        R_ARM_TLS_LDO12 => ldr(K::DtpOff),
        R_ARM_TLS_LE12 => ldr(K::TpOff),
        _ => return Err(ClassifyError::Unsupported),
    })
}

/// Whether relocation `r_type` is a call or jump that goes through the PLT
/// when its symbol is preemptible (lld's `R_PLT_PC` types; a `PREL31`
/// personality routine reference in `.ARM.extab` is one too).
#[must_use]
pub fn is_branch(r_type: u32) -> bool {
    matches!(
        r_type,
        R_ARM_PC24
            | R_ARM_PLT32
            | R_ARM_CALL
            | R_ARM_JUMP24
            | R_ARM_THM_CALL
            | R_ARM_THM_JUMP24
            | R_ARM_THM_JUMP19
            | R_ARM_PREL31
    )
}

/// Whether relocation `r_type` is one of the static-base group
/// relocations (`R_ARM_ALU_SB_G0_NC` … `R_ARM_LDC_SB_G2`).
///
/// The ABI defines them as `S + A - B(S)`, with `B(S)` the addressing
/// origin of the segment that defines `S`, for code that addresses its
/// data from a static base register. GNU ld takes the address of the
/// symbol's output section for `B(S)` (0 for an absolute symbol), and
/// qld does the same.
#[must_use]
pub fn is_static_base(r_type: u32) -> bool {
    (R_ARM_ALU_SB_G0_NC..=R_ARM_LDC_SB_G2).contains(&r_type)
}

/// Whether relocation `r_type` is one of the RWPI static-base forms
/// (`R_ARM_SBREL32` and the `MOVW_BREL` family), `(S + A | T) - B(S)`.
///
/// lld takes for `B(S)` the address of the first section of the segment
/// that holds the symbol, which is what the ABI's "addressing origin of
/// the output segment" means and what the static base register of RWPI
/// code points at; qld does the same. GNU ld refuses `R_ARM_SBREL32` and
/// links the `MOVW_BREL` family with a `B(S)` of 0.
#[must_use]
pub fn is_segment_base(r_type: u32) -> bool {
    matches!(
        r_type,
        R_ARM_SBREL32
            | R_ARM_MOVW_BREL_NC
            | R_ARM_MOVT_BREL
            | R_ARM_MOVW_BREL
            | R_ARM_THM_MOVW_BREL_NC
            | R_ARM_THM_MOVT_BREL
            | R_ARM_THM_MOVW_BREL
    )
}

/// Whether relocation `r_type` is a `movw` whose value must fit its 16
/// bits (`R_ARM_MOVW_BREL`, `R_ARM_THM_MOVW_BREL`).
#[must_use]
pub fn is_checked_movw(r_type: u32) -> bool {
    matches!(r_type, R_ARM_MOVW_BREL | R_ARM_THM_MOVW_BREL)
}

/// Whether relocation `r_type` belongs to a GNU TLS descriptor access
/// (`-mtls-dialect=gnu2`), which the writer links by type.
#[must_use]
pub fn is_tls_descriptor(r_type: u32) -> bool {
    matches!(
        r_type,
        R_ARM_TLS_GOTDESC
            | R_ARM_TLS_CALL
            | R_ARM_THM_TLS_CALL
            | R_ARM_TLS_DESCSEQ
            | R_ARM_THM_TLS_DESCSEQ16
            | R_ARM_THM_TLS_DESCSEQ32
    )
}

/// 32-bit Thumb instruction `word` (first halfword in the high half) of
/// an inline TLS descriptor sequence (`R_ARM_THM_TLS_DESCSEQ32`), relaxed
/// as the 16-bit forms are (`insn::relax_thumb_tls_descseq`). The one
/// instruction of the sequence with a 32-bit form is the load of the
/// resolver, `ldr.w rX, [rY, #4]`, needed when a register is above `r7`:
/// it becomes `ldr.w rX, [rY]` for initial-exec, which loads the offset
/// from the GOT entry the word now locates, and `nop.w` for local-exec.
/// `None` for any other instruction.
///
/// Neither GNU ld nor lld links this relocation; this is the ABI's
/// sequence (AAELF32, "TLS descriptor relaxation") with the 32-bit
/// encoding of the same `ldr`.
#[must_use]
pub fn relax_thumb32_tls_descseq(word: u32, relax: insn::TlsRelax) -> Option<u32> {
    // `ldr.w rX, [rY, #imm12]` (T3) with an offset of 4.
    if word & 0xfff0_0fff != 0xf8d0_0004 {
        return None;
    }
    Some(match relax {
        insn::TlsRelax::LocalExec => insn::THUMB_NOP_W,
        insn::TlsRelax::InitialExec => word & !0xfff,
    })
}

/// Whether relocation `r_type` is the call of a TLS descriptor access
/// (`bl sym(tlscall)`), which goes to the TLS trampoline when the access
/// is not relaxed ([`tls_trampoline_key`]).
#[must_use]
pub fn is_tls_call(r_type: u32) -> bool {
    matches!(r_type, R_ARM_TLS_CALL | R_ARM_THM_TLS_CALL)
}

/// Whether relocation `r_type` is a branch that thunks serve (range
/// extension and interworking).
#[must_use]
pub fn is_thunk_branch(r_type: u32) -> bool {
    matches!(
        r_type,
        R_ARM_PC24
            | R_ARM_PLT32
            | R_ARM_CALL
            | R_ARM_JUMP24
            | R_ARM_THM_CALL
            | R_ARM_THM_JUMP24
            | R_ARM_THM_JUMP19
    )
}

/// Whether branch relocation `r_type` is in Thumb code.
#[must_use]
pub fn is_thumb_branch(r_type: u32) -> bool {
    matches!(
        r_type,
        R_ARM_THM_CALL | R_ARM_THM_JUMP24 | R_ARM_THM_JUMP19 | R_ARM_THM_JUMP11 | R_ARM_THM_JUMP8
    )
}

/// How far the PC reads ahead of the instruction relocation `r_type`
/// patches: 4 in Thumb code, 8 in A32.
#[must_use]
pub fn pc_bias(r_type: u32) -> u64 {
    if is_thumb_branch(r_type) {
        insn::THUMB_PC_BIAS
    } else {
        insn::ARM_PC_BIAS
    }
}

/// A direct branch, as thunk planning and the writer both see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Branch {
    /// The relocation type ([`is_thunk_branch`]).
    pub r_type: u32,
    /// The instruction as the input has it (to tell `bl` from `blx`).
    pub insn: u32,
    /// The address of the instruction.
    pub place: u64,
    /// Where the branch goes: `S + A` plus the PC bias, bit 0 set for a
    /// Thumb function.
    pub destination: u64,
    /// The destination is a function (`STT_FUNC` or `STT_GNU_IFUNC`), so
    /// bit 0 of its address gives its state; otherwise the branch keeps
    /// the state its instruction has.
    pub function: bool,
    /// The branch goes to a PLT entry or IFUNC stub, which is A32.
    pub via_stub: bool,
    /// What the output's processor can execute.
    pub isa: Isa,
}

/// How a branch is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchPlan {
    /// The destination is Thumb code.
    pub thumb_target: bool,
    /// The branch cannot reach its destination directly (range, or a
    /// change of state its instruction cannot make): it goes through the
    /// thunk of [`thunk_key`].
    pub thunk: bool,
}

impl Branch {
    /// Whether the branch is in Thumb code.
    #[must_use]
    pub fn thumb_caller(&self) -> bool {
        is_thumb_branch(self.r_type)
    }

    /// Where the destination is and whether it can be reached directly.
    #[must_use]
    pub fn plan(&self) -> BranchPlan {
        let caller = self.thumb_caller();
        let thumb_target = if self.via_stub {
            false
        } else if self.function {
            self.destination & 1 != 0
        } else {
            match self.r_type {
                R_ARM_CALL => insn::is_arm_blx(self.insn),
                R_ARM_THM_CALL => !insn::is_thumb_blx(self.insn),
                _ => caller,
            }
        };
        let can_switch = self.isa.blx && matches!(self.r_type, R_ARM_CALL | R_ARM_THM_CALL);
        let thunk = (thumb_target != caller && !can_switch)
            || !self.in_range(self.destination, thumb_target);
        BranchPlan {
            thumb_target,
            thunk,
        }
    }

    /// Whether the branch reaches `destination` (a Thumb one when
    /// `thumb_target`) directly.
    #[must_use]
    pub fn in_range(&self, destination: u64, thumb_target: bool) -> bool {
        let mut source = self.place.wrapping_add(pc_bias(self.r_type));
        let destination = if thumb_target {
            destination & !1
        } else {
            // `blx` from Thumb branches relative to the aligned PC.
            source &= !3;
            destination
        };
        let offset = i64::from(destination.wrapping_sub(source) as u32 as i32);
        let bits = match self.r_type {
            R_ARM_THM_JUMP19 => 21,
            R_ARM_THM_CALL if !self.isa.long_bl => 23,
            R_ARM_THM_CALL | R_ARM_THM_JUMP24 => 25,
            _ => 26,
        };
        crate::arch::aarch64::fits_signed(offset, bits)
    }
}

/// What the relocations the ABI leaves to the platform stand for
/// (`--target1-rel`, `--target2=`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Targets {
    /// `R_ARM_TARGET1`.
    target1: u32,
    /// `R_ARM_TARGET2`.
    target2: u32,
}

impl Targets {
    /// What the options of a link make of them. `R_ARM_TARGET2`, the type
    /// information of exception tables, is a GOT reference on Linux and
    /// the BSDs and `R_ARM_REL32` without an operating system, as in GNU
    /// ld's emulations.
    #[must_use]
    pub fn new(options: &crate::args::LinkOptions) -> Self {
        use crate::args::ArmTarget2;
        let target2 = options.arm.target2.unwrap_or_else(|| {
            let bare = options
                .target
                .is_some_and(|t| t.os == crate::target::OperatingSystem::None);
            if bare {
                ArmTarget2::Rel
            } else {
                ArmTarget2::GotRel
            }
        });
        Self {
            target1: if options.arm.target1_rel {
                R_ARM_REL32
            } else {
                R_ARM_ABS32
            },
            target2: match target2 {
                ArmTarget2::Rel => R_ARM_REL32,
                ArmTarget2::Abs => R_ARM_ABS32,
                ArmTarget2::GotRel => R_ARM_GOT_PREL,
            },
        }
    }

    /// The relocation type `r_type` stands for.
    #[must_use]
    pub fn resolve(self, r_type: u32) -> u32 {
        match r_type {
            R_ARM_TARGET1 => self.target1,
            R_ARM_TARGET2 => self.target2,
            other => other,
        }
    }
}

/// What the thunk of a key is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThunkUse {
    /// Range extension and interworking ([`thunk_key`]).
    Branch(insn::ThunkKind),
    /// The TLS descriptor trampoline (`insn::TLS_TRAMPOLINE`), which every
    /// unrelaxed `bl sym(tlscall)` near a pool shares. It is A32; Thumb
    /// callers reach it with `blx`.
    TlsTrampoline,
    /// The same, entered in Thumb state by processors without `blx`.
    ThumbTlsTrampoline,
    /// Cortex-A8 ([`cortex_a8`]): `b.w destination`.
    Jump,
    /// Cortex-A8: A32 `b destination`, for a `blx`.
    ArmJump,
    /// Cortex-A8: `b<cond>.n 1f; b.w after; 1: b.w destination`, with the
    /// condition, where `after` is what follows the `b<cond>.w` at the end
    /// of the destination's page.
    Conditional(u8),
    /// `--fix-v4bx-interworking` ([`errata::bx_veneer`]): `bx` to what the
    /// register holds, which every `bx` of that register near a pool
    /// shares.
    Bx(u8),
    /// An erratum workaround ([`errata`]): the instruction of a kind with
    /// these operands ([`errata::Moved::pack`]) and a branch back to the
    /// destination, which is what follows the instruction.
    Moved(errata::Moved, u32),
}

/// The thunk key of a branch to `destination` (bit 0 set for Thumb) from
/// code in the state `kind` names: thunks are shared by destination and
/// caller state. `code` is the byte order its instructions are written in
/// (big-endian in a big-endian output that is not BE8) and `data` that of
/// a literal. The key is what [`write_thunk`] decodes:
///
/// | bits | |
/// |---|---|
/// | 0–31 | the destination |
/// | 32 | Thumb callers |
/// | 33 | position-independent |
/// | 34 | big-endian code |
/// | 35 | big-endian literal |
/// | 36–39 | the [`ThunkUse`] and form |
/// | 40–63 | the condition, register or operands |
#[must_use]
pub fn thunk_key(destination: u64, kind: insn::ThunkKind, code: Order, data: Order) -> u64 {
    let form = match kind.form {
        insn::ThunkForm::MovwMovt => 0,
        insn::ThunkForm::Literal => 1,
        insn::ThunkForm::ThumbLiteral => 2,
    };
    (destination & 0xffff_ffff)
        | (u64::from(kind.thumb) << 32)
        | (u64::from(kind.pic) << 33)
        | (u64::from(code == Order::Big) << THUNK_BIG_CODE)
        | (u64::from(data == Order::Big && form != 0) << THUNK_BIG_DATA)
        | (form << THUNK_USE)
}

/// The bit of a thunk key that says its instructions are big-endian.
const THUNK_BIG_CODE: u32 = 34;
/// The bit of a thunk key that says its literal is big-endian.
const THUNK_BIG_DATA: u32 = 35;
/// The first bit of the [`ThunkUse`] in a thunk key.
const THUNK_USE: u32 = 36;
/// The first bit of what a [`ThunkUse`] holds in a thunk key.
const THUNK_CONDITION: u32 = 40;
/// The bit of the key of a TLS descriptor trampoline that says it goes on
/// with `mov pc, r1`, for an ARMv4 without `bx` (`--fix-v4bx`).
const TRAMPOLINE_MOV: u64 = 1 << THUNK_CONDITION;

/// The key of a thunk that does not come in several forms; `kind` is not
/// [`ThunkUse::Branch`].
#[must_use]
pub fn special_key(destination: u64, kind: ThunkUse, code: Order) -> u64 {
    let (number, condition) = match kind {
        ThunkUse::Branch(kind) => return thunk_key(destination, kind, code, code),
        ThunkUse::TlsTrampoline => (3, 0),
        ThunkUse::ThumbTlsTrampoline => (4, 0),
        ThunkUse::Jump => (5, 0),
        ThunkUse::ArmJump => (6, 0),
        ThunkUse::Conditional(condition) => (7, u64::from(condition & 0xf)),
        ThunkUse::Bx(register) => (8, u64::from(register & 0xf)),
        ThunkUse::Moved(errata::Moved::Vfp, operands) => (9, u64::from(operands)),
        ThunkUse::Moved(errata::Moved::Load, operands) => (10, u64::from(operands)),
        ThunkUse::Moved(errata::Moved::VfpLoad, operands) => (11, u64::from(operands)),
    };
    (destination & 0xffff_ffff)
        | (u64::from(code == Order::Big) << THUNK_BIG_CODE)
        | (number << THUNK_USE)
        | (condition << THUNK_CONDITION)
}

/// What the thunk of key `key` is.
#[must_use]
pub fn thunk_use(key: u64) -> ThunkUse {
    let kind = |form| {
        ThunkUse::Branch(insn::ThunkKind {
            thumb: key & (1 << 32) != 0,
            pic: key & (1 << 33) != 0,
            form,
        })
    };
    let held = ((key >> THUNK_CONDITION) & 0xff_ffff) as u32;
    match (key >> THUNK_USE) & 0xf {
        1 => kind(insn::ThunkForm::Literal),
        2 => kind(insn::ThunkForm::ThumbLiteral),
        3 => ThunkUse::TlsTrampoline,
        4 => ThunkUse::ThumbTlsTrampoline,
        5 => ThunkUse::Jump,
        6 => ThunkUse::ArmJump,
        7 => ThunkUse::Conditional((held & 0xf) as u8),
        8 => ThunkUse::Bx((held & 0xf) as u8),
        9 => ThunkUse::Moved(errata::Moved::Vfp, held),
        10 => ThunkUse::Moved(errata::Moved::Load, held),
        11 => ThunkUse::Moved(errata::Moved::VfpLoad, held),
        _ => kind(insn::ThunkForm::MovwMovt),
    }
}

/// The thunk key of the TLS descriptor trampoline for callers that enter
/// it in Thumb state when `thumb_entry`. `mov` is whether it does without
/// `bx`.
#[must_use]
pub fn tls_trampoline_key(thumb_entry: bool, mov: bool, code: Order) -> u64 {
    let kind = if thumb_entry {
        ThunkUse::ThumbTlsTrampoline
    } else {
        ThunkUse::TlsTrampoline
    };
    special_key(0, kind, code) | if mov { TRAMPOLINE_MOV } else { 0 }
}

/// The bytes the thunk of key `key` occupies, a multiple of 4.
#[must_use]
pub fn thunk_size(key: u64) -> u64 {
    match thunk_use(key) {
        ThunkUse::Branch(kind) => kind.size(),
        ThunkUse::TlsTrampoline | ThunkUse::ThumbTlsTrampoline => insn::THUNK_SIZE,
        ThunkUse::Jump | ThunkUse::ArmJump => 4,
        ThunkUse::Conditional(_) | ThunkUse::Bx(_) => 12,
        ThunkUse::Moved(kind, _) => kind.veneer_size(),
    }
}

/// Writes the thunk of key `key` ([`thunk_key`]) at address `address` into
/// `out` at `at`.
///
/// # Errors
///
/// [`ApplyError`] when out of bounds, or when a stub does not reach its
/// destination.
pub fn write_thunk(out: &mut [u8], at: u64, address: u64, key: u64) -> Result<(), ApplyError> {
    let start = usize::try_from(at).map_err(|_| ApplyError::OutOfBounds)?;
    let size = usize::try_from(thunk_size(key)).map_err(|_| ApplyError::OutOfBounds)?;
    let slot = out
        .get_mut(start..)
        .and_then(|rest| rest.get_mut(..size))
        .ok_or(ApplyError::OutOfBounds)?;
    slot.fill(0);
    let destination = key & 0xffff_ffff;
    let arm_jump = |at: u64| {
        let pc = address.wrapping_add(at).wrapping_add(insn::ARM_PC_BIAS);
        let offset = destination.wrapping_sub(pc) as u32 as i32;
        Field::Branch24
            .encode(insn::ARM_B, i64::from(offset))
            .map_err(|_| ApplyError::Overflow)
    };
    let thumb_jump = |slot: &mut [u8], at: usize, to: u64| {
        let pc = address
            .wrapping_add(at as u64)
            .wrapping_add(insn::THUMB_PC_BIAS);
        let offset = i64::from((to & !1).wrapping_sub(pc) as u32 as i32);
        let word = Field::ThumbBranch24
            .encode(insn::THUMB_B_W, offset)
            .map_err(|_| ApplyError::Overflow)?;
        insn::write_thumb32(slot, at, word).ok_or(ApplyError::OutOfBounds)
    };
    let trampoline = || {
        insn::TLS_TRAMPOLINE.map(|word| {
            if key & TRAMPOLINE_MOV != 0 {
                errata::bx_to_mov(word)
            } else {
                word
            }
        })
    };
    let mut literal = None;
    match thunk_use(key) {
        ThunkUse::Branch(kind) => {
            literal = kind.literal();
            insn::write_thunk(slot, address, destination, kind)
                .map_err(|_| ApplyError::Overflow)?;
        }
        ThunkUse::TlsTrampoline => put_words(slot, &trampoline())?,
        ThunkUse::ThumbTlsTrampoline => {
            let words = slot
                .split_first_chunk_mut::<4>()
                .ok_or(ApplyError::OutOfBounds)?;
            insn::write16(words.0, 0, insn::THUMB_BX_PC).ok_or(ApplyError::OutOfBounds)?;
            insn::write16(words.0, 2, insn::THUMB_B_BACK).ok_or(ApplyError::OutOfBounds)?;
            put_words(words.1, &trampoline())?;
        }
        ThunkUse::Jump => thumb_jump(slot, 0, destination)?,
        ThunkUse::ArmJump => put_words(slot, &[arm_jump(0)?])?,
        ThunkUse::Bx(register) => put_words(slot, &errata::bx_veneer(register))?,
        ThunkUse::Moved(kind @ errata::Moved::Vfp, operands) => {
            put_words(slot, &[kind.unpack(operands), arm_jump(4)?])?;
        }
        ThunkUse::Moved(kind, operands) => {
            let split = errata::split_load(kind, kind.unpack(operands))
                .ok_or(ApplyError::BadInstruction)?;
            let put = |slot: &mut [u8], at: usize, word: u32| {
                match u16::try_from(word) {
                    Ok(half) => insn::write16(slot, at, half).map(|()| at.saturating_add(2)),
                    Err(_) => insn::write_thumb32(slot, at, word).map(|()| at.saturating_add(4)),
                }
                .ok_or(ApplyError::OutOfBounds)
            };
            let mut at = 0;
            for word in split.code {
                at = put(slot, at, word)?;
            }
            if !split.returns {
                thumb_jump(slot, at, destination)?;
                at = at.saturating_add(4);
            }
            // The rest is never reached.
            while at < slot.len() {
                let trap = if at & 3 == 0 { 0xf7f0_a000 } else { 0xde00 };
                at = put(slot, at, trap)?;
            }
        }
        ThunkUse::Conditional(condition) => {
            // `b<cond>.n` over the first `b.w`: 6 bytes on, 2 past its PC.
            let skip = 0xd001 | (u16::from(condition) << 8);
            insn::write16(slot, 0, skip).ok_or(ApplyError::OutOfBounds)?;
            thumb_jump(slot, 2, (destination & !0xfff).wrapping_add(0x1002))?;
            thumb_jump(slot, 6, destination)?;
        }
    }
    if key & (1 << THUNK_BIG_CODE) != 0 {
        insn::swap_code(
            slot,
            mapping::thunk(key).map(|(offset, name)| (offset, mapping::content(name))),
        );
    }
    if key & (1 << THUNK_BIG_DATA) != 0
        && let Some(word) = literal
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| slot.get_mut(at..))
            .and_then(|rest| rest.first_chunk_mut::<4>())
    {
        word.reverse();
    }
    Ok(())
}

fn put_words(out: &mut [u8], words: &[u32]) -> Result<(), ApplyError> {
    for (index, &word) in words.iter().enumerate() {
        let at = index.checked_mul(4).ok_or(ApplyError::OutOfBounds)?;
        insn::write32(out, at, word).ok_or(ApplyError::OutOfBounds)?;
    }
    Ok(())
}

/// Writes the PLT header at `plt`, which jumps to the resolver through
/// `.got.plt` at `got_plt`.
///
/// # Errors
///
/// [`ApplyError::OutOfBounds`] when `out` is too small.
pub fn write_plt_header(out: &mut [u8], plt: u64, got_plt: u64) -> Result<(), ApplyError> {
    put_words(out, &insn::plt_header(plt, got_plt))
}

/// Writes a PLT entry (or IFUNC stub) at `entry` that jumps through the
/// GOT word at `slot`.
///
/// # Errors
///
/// [`ApplyError::Overflow`] when the slot is out of the entry's reach.
///
/// `long` is `--long-plt`: four instructions that reach any slot.
pub fn write_plt_entry(
    out: &mut [u8],
    entry: u64,
    slot: u64,
    long: bool,
) -> Result<(), ApplyError> {
    if long {
        return put_words(out, &insn::plt_entry_long(entry, slot));
    }
    let words = insn::plt_entry(entry, slot).map_err(|_| ApplyError::Overflow)?;
    put_words(out, &words)
}

/// The size of a PLT entry or IFUNC stub.
#[must_use]
pub fn plt_entry_size(flags: super::PltFlags) -> u64 {
    if flags.long { 16 } else { PLT_ENTRY_SIZE }
}

/// The `e_flags` of the output: EABI version 5, with the float ABI of the
/// merged attributes (hard when arguments go in VFP registers).
#[must_use]
pub fn output_flags(hard_float: bool) -> u32 {
    EF_ARM_EABI_VER5
        | if hard_float {
            EF_ARM_ABI_FLOAT_HARD
        } else {
            EF_ARM_ABI_FLOAT_SOFT
        }
}

/// The program interpreter: glibc's hard-float dynamic linker.
pub const INTERPRETER: &str = "/lib/ld-linux-armhf.so.3";

/// What the Arm backend builds before layout, because it changes the size
/// of input sections: the merged `.ARM.attributes` and the exception
/// index, each of which takes the place of the first input section of its
/// kind ([`apply::member_size`]).
#[derive(Clone, Debug, Default)]
pub struct Prepared {
    /// The merged `.ARM.attributes`.
    pub attributes: Option<attributes::Output>,
    /// The exception index.
    pub exidx: Option<exidx::Table>,
    /// Where the inputs' code is, for what needs to know: a BE8 output,
    /// whose code the writer turns little-endian, and the workarounds for
    /// processor errata ([`Prepared::cortex_a8`], [`errata`]).
    pub code: Option<be8::CodeMap>,
    /// The output is BE8.
    pub be8: bool,
    /// What the output's processor can execute.
    pub isa: Isa,
}

impl Prepared {
    /// The code map, when branches need the Cortex-A8 workaround.
    #[must_use]
    pub fn cortex_a8(&self) -> Option<&be8::CodeMap> {
        self.code.as_ref().filter(|_| self.isa.fix_cortex_a8)
    }
}

/// Builds them. `merge_exidx` drops exception index entries that repeat
/// the one before, which is only safe when layout will place the code in
/// the order [`exidx::plan`] assumes.
#[must_use]
pub fn prepare<F: crate::elf::read::ElfFormat>(
    refs: &crate::elf::refs::Refs<'_, '_, F>,
    placement: &crate::elf::place::Placement<'_>,
    merge_exidx: bool,
    options: &crate::args::LinkOptions,
) -> Prepared {
    let mut attributes = attributes::collect(refs);
    let fixes = errata::Fixes::new(&options.arm);
    if let Some(attributes) = &mut attributes
        && let Some(cpu_arch) = attributes.cpu_arch
    {
        let needless = fixes.needless(cpu_arch, attributes.profile);
        attributes.problems.extend(needless);
    }
    let isa = Isa::new(
        attributes.as_ref().and_then(|a| a.cpu_arch),
        attributes.as_ref().map_or(0, |a| a.profile),
        &options.arm,
    );
    // `--be8` matters in a big-endian link only.
    let be8 = options.be8 && order_of::<F>() == Order::Big;
    Prepared {
        attributes,
        exidx: exidx::plan(refs, placement, merge_exidx),
        code: (be8 || isa.fix_cortex_a8 || fixes.scans()).then(|| be8::CodeMap::collect(refs)),
        be8,
        isa,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> ClassifyContext {
        ClassifyContext::static_exec(true)
    }

    #[test]
    fn classifies_the_common_relocations() {
        let c = |r| classify(r, context()).unwrap();
        assert_eq!(c(R_ARM_ABS32), class(Kind::Abs, Width::Any32));
        assert_eq!(c(R_ARM_TARGET1), class(Kind::Abs, Width::Any32));
        assert_eq!(c(R_ARM_TARGET2).kind, Kind::Got);
        assert_eq!(c(R_ARM_TLS_GD32).slot, GotKind::TlsGd);
        assert_eq!(c(R_ARM_TLS_IE32).slot, GotKind::TpOff);
        assert_eq!(c(R_ARM_V4BX).kind, Kind::None);
        assert_eq!(c(R_ARM_THM_CALL).width, Width::Arm(Field::ThumbBranch24));
        // GNU TLS descriptors follow the access model.
        let desc = |tls| {
            let context = ClassifyContext { tls, ..context() };
            classify(R_ARM_TLS_GOTDESC, context).unwrap()
        };
        assert_eq!(desc(TlsMode::Dynamic).slot, GotKind::TlsDesc);
        assert_eq!(desc(TlsMode::InitialExec).slot, GotKind::TpOff);
        assert_eq!(desc(TlsMode::LocalExec).kind, Kind::TpOff);
        for r_type in [
            R_ARM_TLS_CALL,
            R_ARM_THM_TLS_CALL,
            R_ARM_TLS_DESCSEQ,
            R_ARM_THM_TLS_DESCSEQ16,
            R_ARM_THM_TLS_DESCSEQ32,
        ] {
            assert_eq!(c(r_type).kind, Kind::None);
            assert!(is_tls_descriptor(r_type));
        }
        // ldr.w r8, [r9, #4]
        let ldr = 0xf8d9_8004;
        assert_eq!(
            relax_thumb32_tls_descseq(ldr, insn::TlsRelax::InitialExec),
            Some(0xf8d9_8000)
        );
        assert_eq!(
            relax_thumb32_tls_descseq(ldr, insn::TlsRelax::LocalExec),
            Some(insn::THUMB_NOP_W)
        );
        // ldr.w r8, [r9, #8], and an `add.w`.
        assert_eq!(
            relax_thumb32_tls_descseq(0xf8d9_8008, insn::TlsRelax::LocalExec),
            None
        );
        assert_eq!(
            relax_thumb32_tls_descseq(0xeb00_000f, insn::TlsRelax::LocalExec),
            None
        );
        assert!(classify(R_ARM_RELATIVE, context()).is_err());
        assert_eq!(reloc_name(R_ARM_THM_JUMP24), Some("R_ARM_THM_JUMP24"));
    }

    #[test]
    fn classifies_the_group_and_twelve_bit_relocations() {
        let c = |r| classify(r, context()).unwrap();
        let alu = |group, checked| Width::Arm(Field::AluGroup { group, checked });
        assert_eq!(c(R_ARM_ALU_PC_G0_NC).width, alu(0, false));
        assert_eq!(c(R_ARM_ALU_PC_G0).width, alu(0, true));
        assert_eq!(c(R_ARM_ALU_PC_G1_NC).width, alu(1, false));
        assert_eq!(c(R_ARM_ALU_PC_G1).width, alu(1, true));
        assert_eq!(c(R_ARM_ALU_PC_G2).width, alu(2, true));
        for (r_type, group) in [
            (R_ARM_LDR_PC_G0, 0),
            (R_ARM_LDR_PC_G1, 1),
            (R_ARM_LDR_PC_G2, 2),
        ] {
            assert_eq!(c(r_type).width, Width::Arm(Field::LdrGroup { group }));
        }
        for (r_type, group) in [
            (R_ARM_LDRS_PC_G0, 0),
            (R_ARM_LDRS_PC_G1, 1),
            (R_ARM_LDRS_PC_G2, 2),
        ] {
            assert_eq!(c(r_type).width, Width::Arm(Field::LdrsGroup { group }));
        }
        assert!(c(R_ARM_ALU_PC_G2).kind == Kind::Pc);
        // The group relocations patch the fields the writer reads the
        // implicit addend from.
        assert_eq!(
            patch_of(R_ARM_LDRS_PC_G2),
            Patch::Insn(Field::LdrsGroup { group: 2 })
        );
        // Thumb-1 `ldr`/`add` and `cbz`.
        assert_eq!(c(R_ARM_THM_PC8).width, Width::Arm(Field::ThumbPc8));
        assert_eq!(c(R_ARM_THM_JUMP6).width, Width::Arm(Field::ThumbJump6));
        // The 12-bit GOT and TLS forms go through the same GOT slots as
        // their 32-bit counterparts.
        assert_eq!(c(R_ARM_GOT_BREL12).kind, c(R_ARM_GOT_BREL).kind);
        assert_eq!(c(R_ARM_GOT_BREL12).slot, GotKind::Address);
        assert_eq!(c(R_ARM_GOTRELAX).kind, c(R_ARM_GOT_BREL).kind);
        assert_eq!(c(R_ARM_TLS_IE12GP).slot, GotKind::TpOff);
        assert_eq!(c(R_ARM_GOTOFF12).kind, Kind::GotRel);
        assert_eq!(c(R_ARM_TLS_LDO12).kind, Kind::DtpOff);
        assert_eq!(c(R_ARM_TLS_LE12).kind, Kind::TpOff);
        assert_eq!(
            c(R_ARM_THM_GOT_BREL12).width,
            Width::Arm(Field::ThumbLdrLiteral)
        );
        // The static-base groups patch the same fields as the PC ones,
        // and need nothing at run time.
        for (sb, pc) in [
            (R_ARM_ALU_SB_G0_NC, R_ARM_ALU_PC_G0_NC),
            (R_ARM_ALU_SB_G0, R_ARM_ALU_PC_G0),
            (R_ARM_ALU_SB_G1_NC, R_ARM_ALU_PC_G1_NC),
            (R_ARM_ALU_SB_G1, R_ARM_ALU_PC_G1),
            (R_ARM_ALU_SB_G2, R_ARM_ALU_PC_G2),
            (R_ARM_LDR_SB_G0, R_ARM_LDR_PC_G0),
            (R_ARM_LDR_SB_G1, R_ARM_LDR_PC_G1),
            (R_ARM_LDR_SB_G2, R_ARM_LDR_PC_G2),
            (R_ARM_LDRS_SB_G0, R_ARM_LDRS_PC_G0),
            (R_ARM_LDRS_SB_G1, R_ARM_LDRS_PC_G1),
            (R_ARM_LDRS_SB_G2, R_ARM_LDRS_PC_G2),
            (R_ARM_LDC_SB_G0, R_ARM_LDC_PC_G0),
            (R_ARM_LDC_SB_G1, R_ARM_LDC_PC_G1),
            (R_ARM_LDC_SB_G2, R_ARM_LDC_PC_G2),
        ] {
            assert!(is_static_base(sb) && !is_static_base(pc));
            assert_eq!(c(sb).width, c(pc).width, "{sb}");
            assert_eq!(c(sb).kind, Kind::PageOff);
            assert_eq!(c(pc).kind, Kind::Pc);
            assert!(reloc_name(sb).is_some_and(|name| name.contains("_SB_G")));
        }
        assert_eq!(
            c(R_ARM_LDC_PC_G1).width,
            Width::Arm(Field::LdcGroup { group: 1 })
        );
        // The obsolete static-base forms are not linked.
        for r_type in [39, 35, 36, 37] {
            assert!(classify(r_type, context()).is_err(), "{r_type}");
        }
        // The RWPI forms are, from the segment's base.
        for (r_type, width) in [
            (R_ARM_SBREL32, Width::Any32),
            (R_ARM_MOVW_BREL_NC, Width::Arm(Field::Movw)),
            (R_ARM_MOVT_BREL, Width::Arm(Field::Movt)),
            (R_ARM_MOVW_BREL, Width::Arm(Field::Movw)),
            (R_ARM_THM_MOVW_BREL_NC, Width::Arm(Field::ThumbMovw)),
            (R_ARM_THM_MOVT_BREL, Width::Arm(Field::ThumbMovt)),
            (R_ARM_THM_MOVW_BREL, Width::Arm(Field::ThumbMovw)),
        ] {
            assert!(is_segment_base(r_type) && !is_static_base(r_type));
            assert_eq!(c(r_type).kind, Kind::PageOff, "{r_type}");
            assert_eq!(c(r_type).width, width, "{r_type}");
            assert!(reloc_name(r_type).is_some_and(|name| name.contains("BREL")));
        }
        assert!(is_checked_movw(R_ARM_THM_MOVW_BREL) && !is_checked_movw(R_ARM_MOVW_BREL_NC));
    }

    #[test]
    fn reads_implicit_addends() {
        let mut data = vec![0u8; 16];
        insn::write32(&mut data, 0, 0xebff_fffe);
        insn::write_thumb32(&mut data, 4, 0xf7ff_fffe);
        insn::write32(&mut data, 8, 0xffff_fffc);
        insn::write32(&mut data, 12, 0x7fff_fff0);
        let implicit_addend = |r, d: &[u8], o| implicit_addend(r, d, o, Order::Little);
        assert_eq!(implicit_addend(R_ARM_CALL, &data, 0), -8);
        assert_eq!(implicit_addend(R_ARM_THM_CALL, &data, 4), -4);
        assert_eq!(implicit_addend(R_ARM_ABS32, &data, 8), -4);
        assert_eq!(implicit_addend(R_ARM_PREL31, &data, 12), -16);
        assert_eq!(implicit_addend(R_ARM_ABS32, &data, 14), 0);
    }

    fn branch(r_type: u32, insn: u32, destination: u64, function: bool) -> Branch {
        Branch {
            r_type,
            insn,
            place: 0x1_0000,
            destination,
            function,
            via_stub: false,
            isa: Isa::default(),
        }
    }

    #[test]
    fn plans_interworking() {
        // bl to a Thumb function: blx, no thunk.
        let plan = branch(R_ARM_CALL, 0xebff_fffe, 0x2_0001, true).plan();
        assert!(plan.thumb_target && !plan.thunk);
        // b to a Thumb function: thunk.
        let plan = branch(R_ARM_JUMP24, 0xeaff_fffe, 0x2_0001, true).plan();
        assert!(plan.thumb_target && plan.thunk);
        // Thumb bl to an A32 function: blx.
        let plan = branch(R_ARM_THM_CALL, 0xf7ff_fffe, 0x2_0000, true).plan();
        assert!(!plan.thumb_target && !plan.thunk);
        // Thumb b.w to a PLT entry: thunk.
        let mut via_plt = branch(R_ARM_THM_JUMP24, 0xf7ff_bffe, 0x2_0000, false);
        via_plt.via_stub = true;
        assert!(via_plt.plan().thunk);
        // A label without a type keeps the instruction's state.
        let plan = branch(R_ARM_THM_CALL, 0xf7ff_effe, 0x2_0000, false).plan();
        assert!(!plan.thumb_target && !plan.thunk);
        // Out of range.
        let plan = branch(R_ARM_CALL, 0xebff_fffe, 0x300_0000, true).plan();
        assert!(plan.thunk);
        let plan = branch(R_ARM_THM_CALL, 0xf7ff_fffe, 0x102_0001, true).plan();
        assert!(plan.thunk);
        let plan = branch(R_ARM_THM_CALL, 0xf7ff_fffe, 0x100_0001, true).plan();
        assert!(!plan.thunk);
    }

    fn movw_key(destination: u64, thumb: bool, pic: bool, code: Order) -> u64 {
        let kind = insn::ThunkKind {
            thumb,
            pic,
            form: insn::ThunkForm::MovwMovt,
        };
        thunk_key(destination, kind, code, code)
    }

    #[test]
    fn thunk_keys_carry_the_state() {
        let key = movw_key(0x2_0001, true, false, Order::Little);
        let mut out = [0u8; 16];
        write_thunk(&mut out, 0, 0x1000, key).unwrap();
        assert_eq!(insn::read16(&out, 8), Some(insn::THUMB_BX_IP));
        let key = movw_key(0x2_0000, false, true, Order::Little);
        write_thunk(&mut out, 0, 0x1000, key).unwrap();
        assert_eq!(insn::read32(&out, 12), Some(insn::BX_IP));
        // The TLS descriptor trampoline is a thunk of its own key.
        let mut tramp = [0xffu8; 16];
        let key = tls_trampoline_key(false, false, Order::Little);
        assert_eq!(thunk_use(key), ThunkUse::TlsTrampoline);
        write_thunk(&mut tramp, 0, 0x1000, key).unwrap();
        assert_eq!(insn::read32(&tramp, 0), Some(0xe08e_0000));
        assert_eq!(insn::read32(&tramp, 8), Some(0xe12f_ff11));
        assert_eq!(tramp[12..], [0; 4]);
        write_thunk(
            &mut tramp,
            0,
            0x1000,
            tls_trampoline_key(false, false, Order::Big),
        )
        .unwrap();
        assert_eq!(Order::Big.read32(&tramp, 4), Some(0xe590_1004));
        // An ARMv4 has no `bx`.
        let key = tls_trampoline_key(false, true, Order::Little);
        assert_eq!(thunk_use(key), ThunkUse::TlsTrampoline);
        write_thunk(&mut tramp, 0, 0x1000, key).unwrap();
        assert_eq!(insn::read32(&tramp, 8), Some(0xe1a0_f001));
        // Big-endian code: the same instructions, most significant byte
        // first, and the padding untouched.
        let mut big = [0u8; 16];
        let key = movw_key(0x2_0000, false, true, Order::Big);
        write_thunk(&mut big, 0, 0x1000, key).unwrap();
        assert_eq!(Order::Big.read32(&big, 12), Some(insn::BX_IP));
        let little = out;
        assert!(
            big.chunks(4)
                .zip(little.chunks(4))
                .all(|(b, l)| b.iter().eq(l.iter().rev()))
        );
        let key = movw_key(0x2_0001, true, false, Order::Big);
        write_thunk(&mut big, 0, 0x1000, key).unwrap();
        assert_eq!(Order::Big.read16(&big, 8), Some(insn::THUMB_BX_IP));
        assert_eq!(big[10..], [0; 6]);
        // Big-endian objects keep their addends most significant byte
        // first, in data and in instructions.
        let data = [0xeb, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xfc];
        assert_eq!(implicit_addend(R_ARM_CALL, &data, 0, Order::Big), -8);
        assert_eq!(implicit_addend(R_ARM_ABS32, &data, 4, Order::Big), -4);
    }
}
