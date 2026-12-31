//! 32-bit Arm (A32) and Thumb (T32) instruction encoding.
//!
//! Everything here works on little-endian instructions and knows nothing
//! about relocation types: the ELF backend maps a relocation to a
//! [`Field`], computes the value the ABI prescribes, and asks this module to
//! pack it into the instruction, or to read the addend a `SHT_REL`
//! relocation keeps there ([`Field::decode`]).
//!
//! An A32 instruction is one 32-bit word. A 32-bit Thumb instruction is two
//! 16-bit halfwords, the first at the lower address; this module handles it
//! as one `u32` holding the first halfword in its upper half
//! ([`Order::read_thumb32`], [`write_thumb32`]).
//!
//! Branches that change instruction set go through `blx`: the A32 form
//! takes bit 1 of the offset in its H bit, the Thumb form branches
//! relative to the word-aligned PC. Range-extension and interworking
//! thunks ([`write_thunk`]) load the destination into `ip` and `bx` to it,
//! so bit 0 of the destination selects the state.

#![deny(clippy::arithmetic_side_effects)]

use super::Overflow;

/// A32 `nop` (the ARMv6K hint), with the condition in the top four bits.
pub const NOP: u32 = 0xe320_f000;
/// Thumb-2 `nop.w`.
pub const THUMB_NOP_W: u32 = 0xf3af_8000;
/// Thumb `bx ip`.
pub const THUMB_BX_IP: u16 = 0x4760;
/// Thumb `add ip, pc`.
pub const THUMB_ADD_IP_PC: u16 = 0x44fc;
/// A32 `bx ip`.
pub const BX_IP: u32 = 0xe12f_ff1c;
/// A32 `add ip, ip, pc`.
pub const ADD_IP_IP_PC: u32 = 0xe08c_c00f;
/// A32 `add ip, pc, ip`.
pub const ADD_IP_PC_IP: u32 = 0xe08f_c00c;
/// Thumb `bx pc`, which continues in A32 code at the next word.
pub const THUMB_BX_PC: u16 = 0x4778;
/// Thumb `b.w .+4`, with a zero offset.
pub const THUMB_B_W: u32 = 0xf000_9000;
/// A32 `b .+8`, with a zero offset.
pub const ARM_B: u32 = 0xea00_0000;
/// Thumb `b .-2`, which GNU ld puts after `bx pc`.
pub const THUMB_B_BACK: u16 = 0xe7fd;
/// A32 `mov r0, r0`, the `nop` GNU ld writes over a relaxed TLS
/// descriptor call (valid on every architecture version).
pub const MOV_R0_R0: u32 = 0xe1a0_0000;
/// A32 `ldr r0, [pc, r0]`: loads the GOT word a relaxed TLS descriptor
/// call reads the thread-pointer offset from.
pub const LDR_R0_PC_R0: u32 = 0xe79f_0000;
/// Thumb `add r0, pc; ldr r0, [r0]`, the same in two 16-bit instructions.
pub const THUMB_ADD_R0_PC_LDR_R0: u32 = 0x4478_6800;
/// Thumb `mov r8, r8`, the 16-bit `nop`.
pub const THUMB_NOP: u16 = 0x46c0;
/// The TLS descriptor trampoline (GNU ld's `elf32_arm_tls_trampoline`):
/// a `bl sym(tlscall)` enters it with the descriptor's offset from the
/// return address in `r0`, and it calls the descriptor's resolver:
///
/// ```text
/// add r0, lr, r0
/// ldr r1, [r0, #4]
/// bx  r1
/// ```
pub const TLS_TRAMPOLINE: [u32; 3] = [0xe08e_0000, 0xe590_1004, 0xe12f_ff11];

/// What a TLS descriptor access is relaxed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsRelax {
    /// Initial-exec: the offset from the thread pointer is loaded from
    /// the GOT.
    InitialExec,
    /// Local-exec: the offset is a link-time constant, already in `r0`.
    LocalExec,
}

/// A32 instruction `insn` of an inline TLS descriptor sequence
/// (`R_ARM_TLS_DESCSEQ`: `add rX, pc, rY`; `ldr rX, [rY, #4]`; `blx rX`),
/// relaxed as GNU ld relaxes it. `None` when it is none of the three.
#[must_use]
pub fn relax_tls_descseq(insn: u32, relax: TlsRelax) -> Option<u32> {
    let local = relax == TlsRelax::LocalExec;
    if insn & 0xffff_0ff0 == 0xe08f_0000 {
        // add rX, pc, rY: the address of the GOT word, or `mov rX, rY`
        // of the offset itself.
        Some(if local {
            MOV_R0_R0 | (insn & 0xffff)
        } else {
            insn
        })
    } else if insn & 0xfff0_0fff == 0xe590_0004 {
        // ldr rX, [rY, #4]: `ldr rX, [rY]`, the offset.
        Some(if local { MOV_R0_R0 } else { insn & 0xffff_f000 })
    } else if insn & 0xffff_fff0 == 0xe12f_ff30 {
        // blx rX: `mov r0, rX`.
        Some(if local {
            MOV_R0_R0
        } else {
            MOV_R0_R0 | (insn & 0xf)
        })
    } else {
        None
    }
}

/// 16-bit Thumb instruction `insn` of an inline TLS descriptor sequence
/// (`R_ARM_THM_TLS_DESCSEQ`: `add rX, pc`; `ldr rX, [rY, #4]`; `blx rX`),
/// relaxed as GNU ld relaxes it. `None` when it is none of the three.
#[must_use]
pub fn relax_thumb_tls_descseq(insn: u16, relax: TlsRelax) -> Option<u16> {
    let local = relax == TlsRelax::LocalExec;
    if insn & 0xff78 == 0x4478 {
        // add rX, pc
        Some(if local { THUMB_NOP } else { insn })
    } else if insn & 0xffc0 == 0x6840 {
        // ldr rX, [rY, #4]: `ldr rX, [rY]`.
        Some(if local { THUMB_NOP } else { insn & 0xf83f })
    } else if insn & 0xff87 == 0x4780 {
        // blx rX: `mov r0, rX`.
        Some(if local {
            THUMB_NOP
        } else {
            0x4600 | (insn & 0x78)
        })
    } else {
        None
    }
}

/// What a `R_ARM_TLS_GOTDESC` word is off by, given the instruction its
/// addend points back at: the word holds the descriptor's address
/// relative to what that instruction adds to it — the return address of a
/// `bl sym(tlscall)` (which the trampoline adds), or the PC an inline
/// `add rX, pc` reads. `insn` is the A32 word, or a Thumb instruction
/// as [`Field::read`] reads it (16-bit ones in the low half) when
/// `thumb`. `None` for any other instruction.
#[must_use]
pub fn tls_gotdesc_bias(insn: u32, thumb: bool) -> Option<i64> {
    if thumb {
        if insn & 0xf800_c000 == 0xf000_c000 {
            // bl, blx: the return address is 4 ahead, with bit 0 set.
            Some(-6)
        } else if insn & 0xffff_ff00 == 0x4400 {
            // add rX, pc
            Some(-5)
        } else {
            None
        }
    } else {
        match insn >> 24 {
            // bl, blx
            0xeb | 0xfa => Some(-4),
            // add
            0xe0 => Some(-8),
            _ => None,
        }
    }
}

/// `EXIDX_CANTUNWIND`: an exception index entry for code that cannot be
/// unwound.
pub const EXIDX_CANTUNWIND: u32 = 1;

/// Size of one range-extension or interworking thunk: the largest form
/// (position-independent A32) is four instructions.
pub const THUNK_SIZE: u64 = 16;

/// How far the PC reads ahead of an A32 instruction.
pub const ARM_PC_BIAS: u64 = 8;
/// How far the PC reads ahead of a Thumb instruction.
pub const THUMB_PC_BIAS: u64 = 4;

/// A relocatable field of one instruction (or data word).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Field {
    /// A32 `b`, `bl` and `blx`: a signed 24-bit word offset (±32 MiB).
    Branch24,
    /// Thumb-2 `bl`, `blx` and `b.w`: ±16 MiB.
    ThumbBranch24,
    /// Thumb-2 `b<cond>.w`: ±1 MiB.
    ThumbBranch19,
    /// Thumb `b`: ±2 KiB.
    ThumbBranch11,
    /// Thumb `b<cond>`: ±256 bytes.
    ThumbBranch8,
    /// A32 `movw`: the low 16 bits of the value.
    Movw,
    /// A32 `movt`: the high 16 bits of the value.
    Movt,
    /// Thumb-2 `movw`.
    ThumbMovw,
    /// Thumb-2 `movt`.
    ThumbMovt,
    /// A 31-bit PC-relative word whose top bit is kept (`.ARM.exidx`).
    Prel31,
    /// Thumb-2 `adr.w` (`addw`/`subw` from the PC): ±4095 from the
    /// word-aligned PC.
    ThumbAdr,
    /// Thumb-2 `ldr.w` from a literal: ±4095 from the word-aligned PC.
    ThumbLdrLiteral,
    /// A32 `ldr`/`str` taking what is left of the value after `group`
    /// groups (`LDR_PC_G0` … `LDR_PC_G2`): a 12-bit offset and a sign.
    LdrGroup {
        /// How many groups the instructions before it took.
        group: u8,
    },
    /// A32 `ldrd`/`ldrh`/`ldrsb` taking what is left after `group` groups
    /// (`LDRS_PC_G0` … `LDRS_PC_G2`): an 8-bit offset in two nibbles.
    LdrsGroup {
        /// How many groups the instructions before it took.
        group: u8,
    },
    /// A32 `ldc`/`stc` (coprocessor and VFP loads) taking what is left
    /// after `group` groups (`LDC_PC_G0` … `LDC_SB_G2`): an 8-bit word
    /// offset, 0 to 1020, and a sign.
    LdcGroup {
        /// How many groups the instructions before it took.
        group: u8,
    },
    /// A32 `add`/`sub` taking group `group` of the value as a rotated
    /// 8-bit immediate (`ALU_PC_G0` … `ALU_PC_G2`); `checked` forms leave
    /// nothing behind ([`group_residual`]).
    AluGroup {
        /// Which group of the value it takes.
        group: u8,
        /// Whether nothing may be left after it.
        checked: bool,
    },
    /// Thumb-1 `ldr`/`add` from the word-aligned PC (`THM_PC8`): an 8-bit
    /// word offset, 0 to 1020.
    ThumbPc8,
    /// Thumb-1 `cbz`/`cbnz` (`THM_JUMP6`): a 6-bit halfword offset
    /// forward, 0 to 126.
    ThumbJump6,
}

impl Field {
    /// The size of the field's instruction in bytes.
    #[must_use]
    pub fn bytes(self) -> usize {
        match self {
            Self::ThumbBranch11 | Self::ThumbBranch8 | Self::ThumbPc8 | Self::ThumbJump6 => 2,
            _ => 4,
        }
    }

    /// Whether the instruction is a 32-bit Thumb one, two halfwords.
    #[must_use]
    pub fn is_thumb32(self) -> bool {
        matches!(
            self,
            Self::ThumbBranch24
                | Self::ThumbBranch19
                | Self::ThumbMovw
                | Self::ThumbMovt
                | Self::ThumbAdr
                | Self::ThumbLdrLiteral
        )
    }

    /// Whether the value is computed from the word-aligned place (the
    /// ABI's `Pa`) rather than the place itself.
    #[must_use]
    pub fn uses_aligned_place(self) -> bool {
        matches!(
            self,
            Self::ThumbAdr | Self::ThumbLdrLiteral | Self::ThumbPc8
        )
    }

    /// Reads the field's little-endian instruction at `at` in `data` (a
    /// 32-bit Thumb instruction as [`Order::read_thumb32`] does).
    #[must_use]
    pub fn read(self, data: &[u8], at: usize) -> Option<u32> {
        self.read_as(data, at, Order::Little)
    }

    /// Writes `insn` back as [`Field::read`] read it.
    pub fn write(self, data: &mut [u8], at: usize, insn: u32) -> Option<()> {
        self.write_as(data, at, insn, Order::Little)
    }

    /// Reads the field's instruction at `at` in `data`, stored in byte
    /// order `order` (a 32-bit Thumb instruction is two halfwords in that
    /// order, the first at the lower address either way).
    #[must_use]
    pub fn read_as(self, data: &[u8], at: usize, order: Order) -> Option<u32> {
        match self.bytes() {
            2 => order.read16(data, at).map(u32::from),
            _ if self.is_thumb32() => order.read_thumb32(data, at),
            _ => order.read32(data, at),
        }
    }

    /// Writes `insn` back as [`Field::read_as`] read it.
    pub fn write_as(self, data: &mut [u8], at: usize, insn: u32, order: Order) -> Option<()> {
        match self.bytes() {
            2 => order.write16(data, at, insn as u16),
            _ if self.is_thumb32() => order.write_thumb32(data, at, insn),
            _ => order.write32(data, at, insn),
        }
    }

    /// The addend a `SHT_REL` relocation keeps in instruction `insn`.
    #[must_use]
    pub fn decode(self, insn: u32) -> i64 {
        let (hi, lo) = (insn >> 16, insn & 0xffff);
        match self {
            Self::Branch24 => sign_extend((insn & 0x00ff_ffff) << 2, 26),
            Self::ThumbBranch24 => {
                let s = (hi >> 10) & 1;
                let i1 = !((lo >> 13) ^ s) & 1;
                let i2 = !((lo >> 11) ^ s) & 1;
                let value = (s << 24)
                    | (i1 << 23)
                    | (i2 << 22)
                    | ((hi & 0x3ff) << 12)
                    | ((lo & 0x7ff) << 1);
                sign_extend(value, 25)
            }
            Self::ThumbBranch19 => {
                let value = (((hi >> 10) & 1) << 20)
                    | (((lo >> 11) & 1) << 19)
                    | (((lo >> 13) & 1) << 18)
                    | ((hi & 0x3f) << 12)
                    | ((lo & 0x7ff) << 1);
                sign_extend(value, 21)
            }
            Self::ThumbBranch11 => sign_extend((insn & 0x7ff) << 1, 12),
            Self::ThumbBranch8 => sign_extend((insn & 0xff) << 1, 9),
            Self::Movw | Self::Movt => sign_extend(((insn >> 4) & 0xf000) | (insn & 0x0fff), 16),
            Self::ThumbMovw | Self::ThumbMovt => {
                let imm =
                    ((hi & 0xf) << 12) | ((hi & 0x400) << 1) | ((lo & 0x7000) >> 4) | (lo & 0xff);
                sign_extend(imm, 16)
            }
            Self::Prel31 => sign_extend(insn & 0x7fff_ffff, 31),
            Self::ThumbAdr => {
                let imm = i64::from(((hi & 0x400) << 1) | ((lo & 0x7000) >> 4) | (lo & 0xff));
                if hi & 0xf0 != 0 {
                    imm.wrapping_neg()
                } else {
                    imm
                }
            }
            Self::ThumbLdrLiteral => {
                let imm = i64::from(lo & 0xfff);
                if hi & 0x80 != 0 {
                    imm
                } else {
                    imm.wrapping_neg()
                }
            }
            Self::LdrGroup { .. } => {
                let imm = i64::from(insn & 0xfff);
                if insn & 0x0080_0000 != 0 {
                    imm
                } else {
                    imm.wrapping_neg()
                }
            }
            Self::LdrsGroup { .. } => {
                let imm = i64::from(((insn >> 4) & 0xf0) | (insn & 0xf));
                if insn & 0x0080_0000 != 0 {
                    imm
                } else {
                    imm.wrapping_neg()
                }
            }
            Self::LdcGroup { .. } => {
                let imm = i64::from((insn & 0xff) << 2);
                if insn & 0x0080_0000 != 0 {
                    imm
                } else {
                    imm.wrapping_neg()
                }
            }
            // The ABI forms the signed addend of an unsigned field as
            // `((imm8:00 + 4) & 0x3ff) - 4`, so that `imm8 = 0xff` can
            // encode the PC bias of -4.
            Self::ThumbPc8 => {
                let imm = ((insn & 0xff) << 2).wrapping_add(4) & 0x3ff;
                i64::from(imm as i32).wrapping_sub(4)
            }
            Self::ThumbJump6 => i64::from((((insn >> 9) & 1) << 6) | (((insn >> 3) & 0x1f) << 1)),
            Self::AluGroup { .. } => {
                let rotate = ((insn >> 8) & 0xf).wrapping_mul(2);
                let imm = i64::from((insn & 0xff).rotate_right(rotate));
                if insn & 0x0040_0000 != 0 {
                    imm.wrapping_neg()
                } else {
                    imm
                }
            }
        }
    }

    /// Packs `value` into instruction `insn` (read as [`Field::read`]
    /// does).
    ///
    /// # Errors
    ///
    /// [`Overflow`] when the value does not fit.
    pub fn encode(self, insn: u32, value: i64) -> Result<u32, Overflow> {
        let v = value as u32;
        match self {
            Self::Branch24 => {
                check_signed(value, 26)?;
                Ok((insn & 0xff00_0000) | ((v >> 2) & 0x00ff_ffff))
            }
            Self::ThumbBranch24 => {
                check_signed(value, 25)?;
                let hi = 0xf000 | ((v >> 14) & 0x0400) | ((v >> 12) & 0x03ff);
                let lo = ((insn & 0xffff) & 0xd000)
                    | ((!(v >> 10) ^ (v >> 11)) & 0x2000)
                    | ((!(v >> 11) ^ (v >> 13)) & 0x0800)
                    | ((v >> 1) & 0x07ff);
                Ok((hi << 16) | lo)
            }
            Self::ThumbBranch19 => {
                check_signed(value, 21)?;
                let hi = ((insn >> 16) & 0xfbc0) | ((v >> 10) & 0x0400) | ((v >> 12) & 0x003f);
                let lo = 0x8000 | ((v >> 8) & 0x0800) | ((v >> 5) & 0x2000) | ((v >> 1) & 0x07ff);
                Ok((hi << 16) | lo)
            }
            Self::ThumbBranch11 => {
                check_signed(value, 12)?;
                Ok((insn & 0xf800) | ((v >> 1) & 0x07ff))
            }
            Self::ThumbBranch8 => {
                check_signed(value, 9)?;
                Ok((insn & 0xff00) | ((v >> 1) & 0x00ff))
            }
            Self::Movw => Ok(arm_mov(insn, v & 0xffff)),
            Self::Movt => Ok(arm_mov(insn, v >> 16)),
            Self::ThumbMovw => Ok(thumb_mov(insn, v & 0xffff)),
            Self::ThumbMovt => Ok(thumb_mov(insn, v >> 16)),
            Self::Prel31 => {
                check_signed(value, 31)?;
                Ok((insn & 0x8000_0000) | (v & 0x7fff_ffff))
            }
            Self::ThumbAdr => {
                let (imm, sub) = magnitude(value, 12)?;
                let hi =
                    ((insn >> 16) & 0xfb0f) | if sub { 0x00a0 } else { 0 } | ((imm & 0x800) >> 1);
                let lo = (insn & 0x8f00) | ((imm & 0x700) << 4) | (imm & 0xff);
                Ok((hi << 16) | lo)
            }
            Self::ThumbLdrLiteral => {
                let (imm, negative) = magnitude(value, 12)?;
                let hi = ((insn >> 16) & !0x0080) | if negative { 0 } else { 0x0080 };
                let lo = (insn & 0xf000) | imm;
                Ok((hi << 16) | lo)
            }
            Self::LdrGroup { group } => {
                let (magnitude, negative) = split_sign(value)?;
                let imm = group_residual(magnitude, group);
                if imm > 0xfff {
                    return Err(Overflow);
                }
                let up = if negative { 0 } else { 0x0080_0000 };
                Ok((insn & 0xff7f_f000) | up | imm)
            }
            Self::LdrsGroup { group } => {
                let (magnitude, negative) = split_sign(value)?;
                let imm = group_residual(magnitude, group);
                if imm > 0xff {
                    return Err(Overflow);
                }
                let up = if negative { 0 } else { 0x0080_0000 };
                Ok((insn & 0xff7f_f0f0) | up | ((imm & 0xf0) << 4) | (imm & 0xf))
            }
            Self::LdcGroup { group } => {
                let (magnitude, negative) = split_sign(value)?;
                let imm = group_residual(magnitude, group);
                if imm > 0x3fc || imm & 3 != 0 {
                    return Err(Overflow);
                }
                let up = if negative { 0 } else { 0x0080_0000 };
                Ok((insn & 0xff7f_ff00) | up | (imm >> 2))
            }
            Self::ThumbPc8 => {
                if !(0..=1020).contains(&value) || value % 4 != 0 {
                    return Err(Overflow);
                }
                Ok((insn & 0xff00) | ((v >> 2) & 0xff))
            }
            Self::ThumbJump6 => {
                if !(0..=126).contains(&value) || value % 2 != 0 {
                    return Err(Overflow);
                }
                Ok((insn & !0x02f8) | ((v << 3) & 0x0200) | ((v << 2) & 0x00f8))
            }
            Self::AluGroup { group, checked } => {
                let (magnitude, negative) = split_sign(value)?;
                let residual = group_residual(magnitude, group);
                let (imm, rotate) = group_immediate(residual);
                if checked && next_residual(residual) != 0 {
                    return Err(Overflow);
                }
                let opcode = if negative { 0x0040_0000 } else { 0x0080_0000 };
                Ok((insn & 0xff3f_f000) | opcode | (rotate << 8) | imm)
            }
        }
    }
}

/// `value` sign-extended from `bits` bits.
fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 32u32.saturating_sub(bits);
    i64::from(((value << shift) as i32) >> shift)
}

fn check_signed(value: i64, bits: u32) -> Result<(), Overflow> {
    if super::aarch64::fits_signed(value, bits) {
        Ok(())
    } else {
        Err(Overflow)
    }
}

/// The magnitude of `value`, which must fit `bits` bits, and whether it is
/// negative.
fn magnitude(value: i64, bits: u32) -> Result<(u32, bool), Overflow> {
    let magnitude = value.unsigned_abs();
    if magnitude >> bits != 0 {
        return Err(Overflow);
    }
    Ok((magnitude as u32, value < 0))
}

fn arm_mov(insn: u32, imm: u32) -> u32 {
    (insn & !0x000f_0fff) | ((imm & 0xf000) << 4) | (imm & 0x0fff)
}

fn thumb_mov(insn: u32, imm: u32) -> u32 {
    let hi = ((insn >> 16) & !0x040f) | ((imm >> 1) & 0x0400) | ((imm >> 12) & 0x000f);
    let lo = (insn & !0x70ff & 0xffff) | ((imm << 4) & 0x7000) | (imm & 0x00ff);
    (hi << 16) | lo
}

/// The magnitude of `value` and whether it is negative; group
/// relocations encode the sign in the instruction's opcode.
fn split_sign(value: i64) -> Result<(u32, bool), Overflow> {
    let magnitude = u32::try_from(value.unsigned_abs()).map_err(|_| Overflow)?;
    Ok((magnitude, value < 0))
}

/// What is left of `value` after the `group` groups before it took their
/// share.
///
/// A group is the most significant eight bits of what is left, starting
/// at an even bit position, which is what an A32 rotated immediate can
/// hold: `add rN, pc, #G0; add rN, rN, #G1; ldr rD, [rN, #G2]` builds an
/// address one group at a time.
#[must_use]
pub fn group_residual(value: u32, group: u8) -> u32 {
    let mut left = value;
    for _ in 0..group {
        left = next_residual(left);
    }
    left
}

/// What is left of `value` once its most significant group is taken.
fn next_residual(value: u32) -> u32 {
    // The group starts at an even bit position, so round the leading
    // zeros down; a zero value leaves nothing.
    let lz = value.leading_zeros() & !1;
    if lz >= 24 {
        0
    } else {
        value & (0x00ff_ffff >> lz)
    }
}

/// The most significant group of `value` as an A32 rotated immediate:
/// the eight bits and the rotation (in units of two bits).
fn group_immediate(value: u32) -> (u32, u32) {
    let lz = value.leading_zeros() & !1;
    if lz >= 24 {
        (value & 0xff, 0)
    } else {
        (
            (value >> (24u32.saturating_sub(lz))) & 0xff,
            lz.saturating_add(8) / 2,
        )
    }
}

/// Whether A32 instruction `insn` is `blx <label>` (the unconditional
/// encoding that switches to Thumb).
#[must_use]
pub fn is_arm_blx(insn: u32) -> bool {
    insn & 0xfe00_0000 == 0xfa00_0000
}

/// A32 `blx <label>` for an offset of `value` bytes from the PC.
///
/// # Errors
///
/// [`Overflow`] beyond ±32 MiB.
pub fn arm_blx(value: i64) -> Result<u32, Overflow> {
    check_signed(value, 26)?;
    let v = value as u32;
    Ok(0xfa00_0000 | ((v & 2) << 23) | ((v >> 2) & 0x00ff_ffff))
}

/// A32 `bl <label>` (unconditional) with the offset of `insn`.
#[must_use]
pub fn arm_bl(insn: u32) -> u32 {
    0xeb00_0000 | (insn & 0x00ff_ffff)
}

/// Whether 32-bit Thumb instruction `insn` is `blx <label>` rather than
/// `bl <label>` (bit 12 of its second halfword is clear).
#[must_use]
pub fn is_thumb_blx(insn: u32) -> bool {
    insn & 0x1000 == 0
}

/// `insn`, a Thumb `bl` or `blx`, turned into `blx` (`true`) or `bl`.
#[must_use]
pub fn thumb_set_blx(insn: u32, blx: bool) -> u32 {
    if blx { insn & !0x1000 } else { insn | 0x1000 }
}

/// The byte order instructions and data are stored in.
///
/// Arm objects are little-endian or big-endian throughout: a big-endian
/// object holds its A32 words and Thumb halfwords most significant byte
/// first, like its data. A BE8 output (`--be8`) is linked that way and
/// has its code swapped to little-endian at the end (`swap_code`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Order {
    /// Least significant byte first.
    #[default]
    Little,
    /// Most significant byte first.
    Big,
}

impl Order {
    /// The byte order for a big-endian object when `big`.
    #[must_use]
    pub fn new(big: bool) -> Self {
        if big { Self::Big } else { Self::Little }
    }

    /// Decodes a 32-bit word.
    #[must_use]
    pub fn word(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    /// Encodes a 32-bit word.
    #[must_use]
    pub fn put_word(self, word: u32) -> [u8; 4] {
        match self {
            Self::Little => word.to_le_bytes(),
            Self::Big => word.to_be_bytes(),
        }
    }

    /// Reads a 16-bit halfword.
    #[must_use]
    pub fn read16(self, data: &[u8], at: usize) -> Option<u16> {
        let half = read16(data, at)?;
        Some(match self {
            Self::Little => half,
            Self::Big => half.swap_bytes(),
        })
    }

    /// Writes a 16-bit halfword.
    pub fn write16(self, data: &mut [u8], at: usize, half: u16) -> Option<()> {
        match self {
            Self::Little => write16(data, at, half),
            Self::Big => write16(data, at, half.swap_bytes()),
        }
    }

    /// Reads a 32-bit word (an A32 instruction or data).
    #[must_use]
    pub fn read32(self, data: &[u8], at: usize) -> Option<u32> {
        let word = read32(data, at)?;
        Some(match self {
            Self::Little => word,
            Self::Big => word.swap_bytes(),
        })
    }

    /// Writes a 32-bit word.
    pub fn write32(self, data: &mut [u8], at: usize, word: u32) -> Option<()> {
        match self {
            Self::Little => write32(data, at, word),
            Self::Big => write32(data, at, word.swap_bytes()),
        }
    }

    /// Reads a 32-bit Thumb instruction: the first halfword in the upper
    /// half.
    #[must_use]
    pub fn read_thumb32(self, data: &[u8], at: usize) -> Option<u32> {
        let hi = self.read16(data, at)?;
        let lo = self.read16(data, at.checked_add(2)?)?;
        Some((u32::from(hi) << 16) | u32::from(lo))
    }

    /// Writes a 32-bit Thumb instruction as [`Order::read_thumb32`] reads
    /// it.
    pub fn write_thumb32(self, data: &mut [u8], at: usize, insn: u32) -> Option<()> {
        let second = at.checked_add(2)?;
        if data.len() < second.checked_add(2)? {
            return None;
        }
        self.write16(data, at, (insn >> 16) as u16)?;
        self.write16(data, second, insn as u16)
    }
}

/// What a run of bytes in a code section holds, as its mapping symbol
/// says: `$a`, `$t` or `$d`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Content {
    /// A32 instructions: 4-byte words.
    Arm,
    /// Thumb instructions: 2-byte halfwords.
    Thumb,
    /// Data, which keeps the output's byte order.
    Data,
}

impl Content {
    /// The content mapping symbol `name` starts (`$a`, `$t`, `$d`, or one
    /// of them followed by `.` and anything), if it is one.
    #[must_use]
    pub fn of_mapping_symbol(name: &[u8]) -> Option<Self> {
        let content = match name.get(..2)? {
            b"$a" => Self::Arm,
            b"$t" => Self::Thumb,
            b"$d" => Self::Data,
            _ => return None,
        };
        matches!(name.get(2), None | Some(b'.')).then_some(content)
    }
}

/// Reverses the byte order of the instructions in `out`, a section or a
/// piece of one, leaving data alone: `marks` are its mapping symbols as
/// `(offset, content)`, sorted by offset, each one covering the bytes up
/// to the next (the last up to the end). Bytes before the first mark are
/// data, as in GNU ld. A trailing piece shorter than an instruction is
/// left as it is.
///
/// This is what turns big-endian code into BE8's little-endian code, and
/// little-endian linker-generated code into big-endian.
pub fn swap_code(out: &mut [u8], marks: impl IntoIterator<Item = (u64, Content)>) {
    let len = out.len();
    let clamp = |offset: u64| usize::try_from(offset).map_or(len, |o| o.min(len));
    let mut marks = marks.into_iter().peekable();
    while let Some((start, content)) = marks.next() {
        let start = clamp(start);
        let end = marks.peek().map_or(len, |&(next, _)| clamp(next));
        let Some(run) = out.get_mut(start..end.max(start)) else {
            continue;
        };
        match content {
            Content::Arm => run
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .for_each(|w| w.reverse()),
            Content::Thumb => run
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .for_each(|h| h.reverse()),
            Content::Data => {}
        }
    }
}

/// Reads a 16-bit halfword.
#[must_use]
pub fn read16(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..)
        .and_then(|rest| rest.first_chunk::<2>())
        .map(|half| u16::from_le_bytes(*half))
}

/// Writes a 16-bit halfword.
pub fn write16(data: &mut [u8], at: usize, half: u16) -> Option<()> {
    let slot = data
        .get_mut(at..)
        .and_then(|rest| rest.first_chunk_mut::<2>())?;
    *slot = half.to_le_bytes();
    Some(())
}

/// Reads a 32-bit word (an A32 instruction or data).
#[must_use]
pub fn read32(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..)
        .and_then(|rest| rest.first_chunk::<4>())
        .map(|word| u32::from_le_bytes(*word))
}

/// Writes a 32-bit word.
pub fn write32(data: &mut [u8], at: usize, word: u32) -> Option<()> {
    let slot = data
        .get_mut(at..)
        .and_then(|rest| rest.first_chunk_mut::<4>())?;
    *slot = word.to_le_bytes();
    Some(())
}

/// Reads a 32-bit Thumb instruction: the first halfword in the upper half.
#[cfg(test)]
#[must_use]
pub fn read_thumb32(data: &[u8], at: usize) -> Option<u32> {
    let hi = read16(data, at)?;
    let lo = read16(data, at.checked_add(2)?)?;
    Some((u32::from(hi) << 16) | u32::from(lo))
}

/// Writes a 32-bit Thumb instruction as `read_thumb32` reads it.
pub fn write_thumb32(data: &mut [u8], at: usize, insn: u32) -> Option<()> {
    let second = at.checked_add(2)?;
    if data.len() < second.checked_add(2)? {
        return None;
    }
    write16(data, at, (insn >> 16) as u16)?;
    write16(data, second, insn as u16)
}

/// A32 `movw ip, #imm` of the low half of `value`.
#[must_use]
pub fn movw_ip(value: u32) -> u32 {
    arm_mov(0xe300_c000, value & 0xffff)
}

/// A32 `movt ip, #imm` of the high half of `value`.
#[must_use]
pub fn movt_ip(value: u32) -> u32 {
    arm_mov(0xe340_c000, value >> 16)
}

/// Thumb-2 `movw ip, #imm` of the low half of `value`.
#[must_use]
pub fn thumb_movw_ip(value: u32) -> u32 {
    thumb_mov(0xf240_0c00, value & 0xffff)
}

/// Thumb-2 `movt ip, #imm` of the high half of `value`.
#[must_use]
pub fn thumb_movt_ip(value: u32) -> u32 {
    thumb_mov(0xf2c0_0c00, value >> 16)
}

/// How a thunk loads its destination, which depends on the processor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThunkForm {
    /// `movw` and `movt` (ARMv6T2 and later).
    #[default]
    MovwMovt,
    /// A32 code and a literal; a Thumb thunk changes state first (GNU
    /// ld's ARMv4T stubs).
    Literal,
    /// Thumb code and a literal, for processors without A32 or `movw`
    /// (ARMv6-M; GNU ld's `long_branch_thumb_only` stubs).
    ThumbLiteral,
}

/// What a thunk's code needs to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThunkKind {
    /// Its callers are Thumb code, so the thunk is too.
    pub thumb: bool,
    /// The output is position-independent: the destination is computed
    /// from the PC rather than loaded as an absolute address.
    pub pic: bool,
    /// The instructions it is made of.
    pub form: ThunkForm,
}

impl ThunkKind {
    /// The bytes the thunk occupies, a multiple of 4.
    #[must_use]
    pub fn size(self) -> u64 {
        match (self.form, self.thumb, self.pic) {
            // `bx pc; b .-2` and the A32 thunk.
            (ThunkForm::Literal, true, true) => 20,
            _ => THUNK_SIZE,
        }
    }

    /// Where the thunk's literal is.
    #[must_use]
    pub fn literal(self) -> Option<u64> {
        match (self.form, self.thumb, self.pic) {
            (ThunkForm::MovwMovt, ..) => None,
            (ThunkForm::Literal, false, false) => Some(8),
            (ThunkForm::Literal, true, true) => Some(16),
            _ => Some(12),
        }
    }
}

/// Writes the thunk at `address`, which branches to `destination` (bit 0
/// set for a Thumb destination), into `out`, 16 bytes.
///
/// A32: `movw ip; movt ip; bx ip`, or with `pic`
/// `movw ip; movt ip; add ip, ip, pc; bx ip` from the PC of the `add`.
/// Thumb: the same with Thumb-2 `movw`/`movt` and 16-bit `add`/`bx`.
/// The rest of the 16 bytes is zero.
///
/// [`ThunkForm::Literal`]: `ldr ip, 1f; bx ip; 1: .word destination`, or
/// with `pic` `ldr ip, 1f; add ip, pc, ip; bx ip; 1: .word offset`, after
/// `bx pc; b .-2` in Thumb; to an A32 destination `ldr pc, 1f` or
/// `add pc, pc, ip` branch without the `bx`. [`ThunkForm::ThumbLiteral`]: `push {r0};
/// ldr r0, 1f; mov ip, r0; pop {r0}; bx ip; nop; 1: .word destination`.
///
/// # Errors
///
/// [`Overflow`] when `out` is too small or the destination is beyond the
/// 32-bit address space.
pub fn write_thunk(
    out: &mut [u8],
    address: u64,
    destination: u64,
    kind: ThunkKind,
) -> Result<(), Overflow> {
    let destination = u32::try_from(destination).map_err(|_| Overflow)?;
    let address = u32::try_from(address).map_err(|_| Overflow)?;
    let size = usize::try_from(kind.size()).map_err(|_| Overflow)?;
    let out = out.get_mut(..size).ok_or(Overflow)?;
    out.fill(0);
    let fail = |r: Option<()>| r.ok_or(Overflow);
    match kind.form {
        ThunkForm::MovwMovt => {}
        ThunkForm::Literal => {
            let start: u32 = if kind.thumb {
                fail(write16(out, 0, THUMB_BX_PC))?;
                fail(write16(out, 2, THUMB_B_BACK))?;
                4
            } else {
                0
            };
            let address = address.wrapping_add(start);
            // The `add` at +4 reads the PC as +12.
            let words = if kind.pic {
                let value = destination.wrapping_sub(address.wrapping_add(12));
                if value & 1 == 0 {
                    [0xe59f_c004, 0xe08f_f00c, MOV_R0_R0, value]
                } else {
                    [0xe59f_c004, ADD_IP_PC_IP, BX_IP, value]
                }
            } else if destination & 1 == 0 {
                // `ldr pc` does without `bx`, which ARMv4 does not have.
                [0xe59f_f000, MOV_R0_R0, destination, 0]
            } else {
                [0xe59f_c000, BX_IP, destination, 0]
            };
            for (word, at) in words.into_iter().zip((start as usize..size).step_by(4)) {
                fail(write32(out, at, word))?;
            }
            return Ok(());
        }
        ThunkForm::ThumbLiteral => {
            // The literal is at +12, and `mov ip, pc` at +4 reads +8.
            let (code, value): ([u16; 6], u32) = if kind.pic {
                (
                    [0xb401, 0x4802, 0x46fc, 0x4484, 0xbc01, THUMB_BX_IP],
                    destination.wrapping_sub(address.wrapping_add(8)),
                )
            } else {
                (
                    [0xb401, 0x4802, 0x4684, 0xbc01, THUMB_BX_IP, 0xbf00],
                    destination,
                )
            };
            for (half, at) in code.into_iter().zip((0..12).step_by(2)) {
                fail(write16(out, at, half))?;
            }
            fail(write32(out, 12, value))?;
            return Ok(());
        }
    }
    match (kind.thumb, kind.pic) {
        (false, false) => {
            fail(write32(out, 0, movw_ip(destination)))?;
            fail(write32(out, 4, movt_ip(destination)))?;
            fail(write32(out, 8, BX_IP))?;
        }
        (false, true) => {
            // The `add` at +8 reads the PC as +16.
            let value = destination.wrapping_sub(address.wrapping_add(16));
            fail(write32(out, 0, movw_ip(value)))?;
            fail(write32(out, 4, movt_ip(value)))?;
            fail(write32(out, 8, ADD_IP_IP_PC))?;
            fail(write32(out, 12, BX_IP))?;
        }
        (true, false) => {
            fail(write_thumb32(out, 0, thumb_movw_ip(destination)))?;
            fail(write_thumb32(out, 4, thumb_movt_ip(destination)))?;
            fail(write16(out, 8, THUMB_BX_IP))?;
        }
        (true, true) => {
            // The Thumb `add` at +8 reads the PC as +12.
            let value = destination.wrapping_sub(address.wrapping_add(12));
            fail(write_thumb32(out, 0, thumb_movw_ip(value)))?;
            fail(write_thumb32(out, 4, thumb_movt_ip(value)))?;
            fail(write16(out, 8, THUMB_ADD_IP_PC))?;
            fail(write16(out, 10, THUMB_BX_IP))?;
        }
    }
    Ok(())
}

/// The first PLT entry (GNU ld's `elf32_arm_plt0_entry`): pushes `lr` and
/// jumps to the resolver in `.got.plt[2]`, leaving `lr` pointing at it:
///
/// ```text
/// str lr, [sp, #-4]!
/// ldr lr, [pc, #4]
/// add lr, pc, lr
/// ldr pc, [lr, #8]!
/// .word .got.plt - (. + 16)
/// ```
#[must_use]
pub fn plt_header(plt: u64, got_plt: u64) -> [u32; 5] {
    let offset = got_plt.wrapping_sub(plt.wrapping_add(16)) as u32;
    [0xe52d_e004, 0xe59f_e004, 0xe08f_e00e, 0xe5be_f008, offset]
}

/// A PLT entry at `entry` jumping through the `.got.plt` slot at `slot`
/// (GNU ld's `elf32_arm_plt_entry_short`), leaving the slot's address in
/// `ip` for the resolver:
///
/// ```text
/// add ip, pc, #0xNN00000
/// add ip, ip, #0xNN000
/// ldr pc, [ip, #0xNNN]!
/// ```
///
/// # Errors
///
/// [`Overflow`] when the slot is not within 256 MiB after the entry.
pub fn plt_entry(entry: u64, slot: u64) -> Result<[u32; 3], Overflow> {
    let offset = slot.wrapping_sub(entry.wrapping_add(8));
    let offset = u32::try_from(offset).map_err(|_| Overflow)?;
    if offset >> 28 != 0 {
        return Err(Overflow);
    }
    Ok([
        0xe28f_c600 | ((offset >> 20) & 0xff),
        0xe28c_ca00 | ((offset >> 12) & 0xff),
        0xe5bc_f000 | (offset & 0xfff),
    ])
}

/// The long form of [`plt_entry`] (GNU ld's `elf32_arm_plt_entry_long`,
/// `--long-plt`), which reaches a slot anywhere:
///
/// ```text
/// add ip, pc, #0xN0000000
/// add ip, ip, #0xNN00000
/// add ip, ip, #0xNN000
/// ldr pc, [ip, #0xNNN]!
/// ```
#[must_use]
pub fn plt_entry_long(entry: u64, slot: u64) -> [u32; 4] {
    let offset = slot.wrapping_sub(entry.wrapping_add(8)) as u32;
    [
        0xe28f_c200 | (offset >> 28),
        0xe28c_c600 | ((offset >> 20) & 0xff),
        0xe28c_ca00 | ((offset >> 12) & 0xff),
        0xe5bc_f000 | (offset & 0xfff),
    ]
}

/// Whether the halfword `half` starts a 32-bit Thumb instruction.
#[must_use]
pub fn is_wide_thumb(half: u16) -> bool {
    half & 0xe000 == 0xe000 && half & 0x1800 != 0
}

/// A 32-bit Thumb branch to a label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbBranch {
    /// `b.w`.
    Jump,
    /// `bl`.
    Call,
    /// `blx`, to A32 code.
    CallArm,
    /// `b<cond>.w`, with its condition.
    Conditional(u8),
}

impl ThumbBranch {
    /// What branch the 32-bit Thumb instruction `insn` is, if it is one,
    /// told apart as GNU ld's Cortex-A8 scan does.
    #[must_use]
    pub fn of(insn: u32) -> Option<Self> {
        match insn & 0xf800_d000 {
            0xf000_9000 => Some(Self::Jump),
            0xf000_d000 => Some(Self::Call),
            0xf000_c000 => Some(Self::CallArm),
            // Conditions 14 and 15 are other instructions (`msr`, `dsb`).
            0xf000_8000 if insn & 0x0380_0000 != 0x0380_0000 => {
                Some(Self::Conditional(((insn >> 22) & 0xf) as u8))
            }
            _ => None,
        }
    }

    /// The address `insn` at `place` branches to, bit 0 clear.
    #[must_use]
    pub fn target(self, insn: u32, place: u64) -> u64 {
        let pc = place.wrapping_add(THUMB_PC_BIAS);
        let (pc, field) = match self {
            Self::Conditional(_) => (pc, Field::ThumbBranch19),
            Self::CallArm => (pc & !3, Field::ThumbBranch24),
            Self::Jump | Self::Call => (pc, Field::ThumbBranch24),
        };
        pc.wrapping_add_signed(field.decode(insn)) & 0xffff_fffe
    }
}

/// Finds the branches the Cortex-A8 erratum 657417 concerns in the Thumb
/// code at `start..end` of a section whose contents are `code`, at address
/// `base`: 32-bit branches whose two halfwords are in different 4 KiB
/// pages, right after a 32-bit instruction. Each is passed to `found` as
/// its offset, the instruction and whether the one before is a branch,
/// which avoids the erratum; whether it goes to its own first page, which
/// is what makes the processor fetch the wrong address, is for the caller
/// to tell.
pub fn scan_cortex_a8(
    code: &[u8],
    order: Order,
    base: u64,
    start: usize,
    end: usize,
    found: &mut dyn FnMut(usize, u32, bool),
) {
    let end = end.min(code.len());
    // Where instructions start is known only from the start of the run,
    // but few pages end in what could be such a branch at all.
    let into_page = usize::try_from(base.wrapping_add(start as u64) & 0xfff).unwrap_or(0);
    let mut page_end = start.saturating_add(0xffe_usize.wrapping_sub(into_page) & 0xfff);
    let (mut at, mut last_wide, mut last_branch) = (start, false, false);
    while page_end.saturating_add(4) <= end {
        let site = page_end;
        page_end = page_end.saturating_add(0x1000);
        let Some(insn) = order.read_thumb32(code, site) else {
            return;
        };
        if ThumbBranch::of(insn).is_none() {
            continue;
        }
        while at < site {
            let Some(half) = order.read16(code, at) else {
                return;
            };
            last_wide = is_wide_thumb(half);
            last_branch = last_wide
                && order
                    .read_thumb32(code, at)
                    .is_some_and(|insn| ThumbBranch::of(insn).is_some());
            at = at.saturating_add(if last_wide { 4 } else { 2 });
        }
        if at == site && last_wide {
            found(site, insn, last_branch);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm_branches_round_trip() {
        // bl . (addend -8)
        let bl = 0xebff_fffe;
        assert_eq!(Field::Branch24.decode(bl), -8);
        let bl = Field::Branch24.encode(bl, 0x20).unwrap();
        assert_eq!(bl, 0xeb00_0008);
        assert_eq!(Field::Branch24.decode(bl), 0x20);
        assert!(Field::Branch24.encode(bl, 1 << 25).is_err());
        assert_eq!(arm_blx(0x22).unwrap(), 0xfb00_0008);
        assert!(is_arm_blx(0xfa00_0000));
        assert_eq!(arm_bl(0xfa12_3456), 0xeb12_3456);
    }

    #[test]
    fn thumb_branches_round_trip() {
        // bl . (addend -4), as `llvm-mc` writes it
        let bl = 0xf7ff_fffe;
        assert_eq!(Field::ThumbBranch24.decode(bl), -4);
        for value in [-4i64, 0x7c, -0x44, 0x00ff_fffe, -0x0100_0000] {
            let insn = Field::ThumbBranch24.encode(bl, value).unwrap();
            assert_eq!(Field::ThumbBranch24.decode(insn), value, "{value:#x}");
            assert!(!is_thumb_blx(insn));
        }
        assert!(Field::ThumbBranch24.encode(bl, 0x0100_0000).is_err());
        // blx from lld's output: f000 e83e is +0x7c
        assert_eq!(Field::ThumbBranch24.decode(0xf000_e83e), 0x7c);
        assert!(is_thumb_blx(0xf000_e83e));
        for value in [-2i64, 0x40, -0x10_0000, 0xf_fffe] {
            let insn = Field::ThumbBranch19.encode(0xf000_8000, value).unwrap();
            assert_eq!(Field::ThumbBranch19.decode(insn), value, "{value:#x}");
        }
        let b = Field::ThumbBranch11.encode(0xe7fe, 0x40).unwrap();
        assert_eq!(Field::ThumbBranch11.decode(b), 0x40);
        let b = Field::ThumbBranch8.encode(0xd0fe, -0x20).unwrap();
        assert_eq!(Field::ThumbBranch8.decode(b), -0x20);
        assert!(Field::ThumbBranch8.encode(0xd0fe, 0x100).is_err());
    }

    #[test]
    fn moves_round_trip() {
        let movw = Field::Movw.encode(0xe300_0000, 0x1234_5678).unwrap();
        assert_eq!(movw, 0xe305_0678);
        assert_eq!(Field::Movw.decode(movw), 0x5678);
        let movt = Field::Movt.encode(0xe340_0000, 0x1234_5678).unwrap();
        assert_eq!(movt, 0xe341_0234);
        let movw = Field::ThumbMovw.encode(0xf240_0000, 0xabcd).unwrap();
        assert_eq!(Field::ThumbMovw.decode(movw), -0x5433);
        assert_eq!(thumb_movw_ip(0xabcd) & 0x0f00, 0x0c00);
        let movt = Field::ThumbMovt.encode(0xf2c0_0000, 0x7fff_0000).unwrap();
        assert_eq!(Field::ThumbMovt.decode(movt), 0x7fff);
    }

    #[test]
    fn pc_relative_data_and_literals() {
        let prel = Field::Prel31.encode(0x8000_0000, -8).unwrap();
        assert_eq!(prel, 0xffff_fff8);
        assert_eq!(Field::Prel31.decode(prel), -8);
        assert!(Field::Prel31.encode(0, 1 << 30).is_err());
        let adr = Field::ThumbAdr.encode(0xf20f_0000, -0x123).unwrap();
        assert_eq!(Field::ThumbAdr.decode(adr), -0x123);
        let adr = Field::ThumbAdr.encode(adr, 0x7ff).unwrap();
        assert_eq!(Field::ThumbAdr.decode(adr), 0x7ff);
        let ldr = Field::ThumbLdrLiteral.encode(0xf8df_0000, -4).unwrap();
        assert_eq!(Field::ThumbLdrLiteral.decode(ldr), -4);
        let ldr = Field::LdrGroup { group: 0 }
            .encode(0xe59f_0000, -0x10)
            .unwrap();
        assert_eq!(Field::LdrGroup { group: 0 }.decode(ldr), -0x10);
        let alu0 = Field::AluGroup {
            group: 0,
            checked: true,
        };
        let add = alu0.encode(0xe28f_0000, 0x3f0).unwrap();
        assert_eq!(alu0.decode(add), 0x3f0);
        assert!(alu0.encode(0xe28f_0000, 0x101).is_err());
        let alu0_nc = Field::AluGroup {
            group: 0,
            checked: false,
        };
        let sub = alu0_nc.encode(0xe28f_0000, -0x8).unwrap();
        assert_eq!(alu0_nc.decode(sub), -0x8);
    }

    /// The instructions GNU ld 2.42 writes for the sequences in
    /// `tests/arm32.rs`, byte for byte.
    #[test]
    fn group_relocations_match_gnu_ld() {
        let alu = |group, checked| Field::AluGroup { group, checked };
        // add rD, pc, #:pc_g0_nc:; add rD, rD, #:pc_g1_nc:;
        // ldr rD, [rD, #:pc_g2:] for a value of 0xabcdef.
        assert_eq!(
            alu(0, false).encode(0xe28f_0000, 0x00ab_cdef),
            Ok(0xe28f_08ab)
        );
        assert_eq!(
            alu(1, false).encode(0xe280_0000, 0x00ab_cdeb),
            Ok(0xe280_0ccd)
        );
        assert_eq!(
            Field::LdrGroup { group: 2 }.encode(0xe590_1000, 0x00ab_cde7),
            Ok(0xe590_10e7)
        );
        // … with `add rD, rN, #:pc_g2:` as the last instruction.
        assert_eq!(
            alu(2, true).encode(0xe282_3000, 0x00ab_cde7),
            Ok(0xe282_30e7)
        );
        // add rD, pc, #:pc_g0_nc:; ldrh rD, [rD, #:pc_g1:] for 0xabcd.
        assert_eq!(alu(0, false).encode(0xe28f_4000, 0xabcd), Ok(0xe28f_4cab));
        assert_eq!(
            Field::LdrsGroup { group: 1 }.encode(0xe1d4_50b0, 0xabc9),
            Ok(0xe1d4_5cb9)
        );
        // One instruction on its own: the checked forms leave nothing.
        assert_eq!(alu(0, true).encode(0xe28f_6000, 0xab00), Ok(0xe28f_6cab));
        assert_eq!(alu(0, true).encode(0xe28f_6000, 0xab08), Err(Overflow));
        assert_eq!(
            Field::LdrGroup { group: 0 }.encode(0xe59f_7000, 0xabc),
            Ok(0xe59f_7abc)
        );
        assert_eq!(
            Field::LdrsGroup { group: 0 }.encode(0xe1df_80b0, 0xab),
            Ok(0xe1df_8abb)
        );
        assert_eq!(alu(1, true).encode(0xe289_9000, 0xabc9), Ok(0xe289_90c9));
        // A group relocation with nothing left to place writes a zero.
        assert_eq!(alu(1, true).encode(0xe289_9000, 0xab00), Ok(0xe289_9000));
        // ldc p5, c0, [rN, #:sb_g0:]: a word offset; and after one group.
        assert_eq!(
            Field::LdcGroup { group: 0 }.encode(0xed99_0500, 0x3f8),
            Ok(0xed99_05fe)
        );
        assert_eq!(
            Field::LdcGroup { group: 1 }.encode(0xed96_0500, 0x103fc),
            Ok(0xed96_05ff)
        );
        assert_eq!(Field::LdcGroup { group: 0 }.decode(0xed99_05fe), 0x3f8);
        assert_eq!(Field::LdcGroup { group: 0 }.decode(0xed19_05fe), -0x3f8);
        assert_eq!(
            Field::LdcGroup { group: 0 }.encode(0xed99_0500, -0x10),
            Ok(0xed19_0504)
        );
        assert_eq!(
            Field::LdcGroup { group: 0 }.encode(0xed99_0500, 0x3fa),
            Err(Overflow)
        );
        assert_eq!(
            Field::LdcGroup { group: 0 }.encode(0xed99_0500, 0x400),
            Err(Overflow)
        );
        // The residual of a 12-bit or 8-bit field must fit it.
        assert_eq!(
            Field::LdrGroup { group: 0 }.encode(0xe59f_7000, 0x1abc),
            Err(Overflow)
        );
        assert_eq!(
            Field::LdrsGroup { group: 0 }.encode(0xe1df_80b0, 0x1ab),
            Err(Overflow)
        );
    }

    /// The rewrites GNU ld 2.47 makes, instruction for instruction.
    #[test]
    fn tls_descriptor_sequences_relax_as_in_gnu_ld() {
        use TlsRelax::{InitialExec, LocalExec};
        // add r0, pc, r0; ldr r1, [r0, #4]; blx r1
        assert_eq!(
            relax_tls_descseq(0xe08f_0000, InitialExec),
            Some(0xe08f_0000)
        );
        assert_eq!(
            relax_tls_descseq(0xe590_1004, InitialExec),
            Some(0xe590_1000)
        );
        assert_eq!(
            relax_tls_descseq(0xe12f_ff31, InitialExec),
            Some(0xe1a0_0001)
        );
        assert_eq!(relax_tls_descseq(0xe08f_0000, LocalExec), Some(0xe1a0_0000));
        assert_eq!(relax_tls_descseq(0xe590_1004, LocalExec), Some(MOV_R0_R0));
        assert_eq!(relax_tls_descseq(0xe12f_ff31, LocalExec), Some(MOV_R0_R0));
        assert_eq!(relax_tls_descseq(0xe12f_ff1e, LocalExec), None);
        // add r0, pc; ldr r1, [r0, #4]; blx r1
        assert_eq!(relax_thumb_tls_descseq(0x4478, InitialExec), Some(0x4478));
        assert_eq!(relax_thumb_tls_descseq(0x6841, InitialExec), Some(0x6801));
        assert_eq!(relax_thumb_tls_descseq(0x4788, InitialExec), Some(0x4608));
        for insn in [0x4478, 0x6841, 0x4788] {
            assert_eq!(relax_thumb_tls_descseq(insn, LocalExec), Some(THUMB_NOP));
        }
        assert_eq!(relax_thumb_tls_descseq(0x4770, LocalExec), None);
        // What the descriptor word is relative to.
        assert_eq!(tls_gotdesc_bias(0xebff_fffe, false), Some(-4));
        assert_eq!(tls_gotdesc_bias(0xfaff_fffe, false), Some(-4));
        assert_eq!(tls_gotdesc_bias(0xe08f_0000, false), Some(-8));
        assert_eq!(tls_gotdesc_bias(0xe59f_0000, false), None);
        assert_eq!(tls_gotdesc_bias(0xf7ff_fffe, true), Some(-6));
        assert_eq!(tls_gotdesc_bias(0xf7ff_effe, true), Some(-6));
        assert_eq!(tls_gotdesc_bias(0x4478, true), Some(-5));
        assert_eq!(tls_gotdesc_bias(0x4770, true), None);
    }

    #[test]
    fn big_endian_instructions_round_trip() {
        let mut data = [0u8; 8];
        Order::Big.write32(&mut data, 0, 0xe12f_ff1e).unwrap();
        assert_eq!(data[..4], [0xe1, 0x2f, 0xff, 0x1e]);
        assert_eq!(Order::Big.read32(&data, 0), Some(0xe12f_ff1e));
        // A 32-bit Thumb instruction is two big-endian halfwords, the
        // first one first.
        Field::ThumbBranch24
            .write_as(&mut data, 4, 0xf000_e818, Order::Big)
            .unwrap();
        assert_eq!(data[4..], [0xf0, 0x00, 0xe8, 0x18]);
        assert_eq!(
            Field::ThumbBranch24.read_as(&data, 4, Order::Big),
            Some(0xf000_e818)
        );
        assert_eq!(Field::ThumbBranch24.read(&data, 4), Some(0x00f0_18e8));
        assert_eq!(Order::Big.read16(&data, 7), None);
        assert_eq!(Order::Big.write_thumb32(&mut data, 6, 0), None);
    }

    #[test]
    fn swap_code_follows_the_mapping_symbols() {
        assert_eq!(Content::of_mapping_symbol(b"$a"), Some(Content::Arm));
        assert_eq!(Content::of_mapping_symbol(b"$t.12"), Some(Content::Thumb));
        assert_eq!(
            Content::of_mapping_symbol(b"$d.realdata"),
            Some(Content::Data)
        );
        assert_eq!(Content::of_mapping_symbol(b"$ab"), None);
        assert_eq!(Content::of_mapping_symbol(b"$x"), None);
        assert_eq!(Content::of_mapping_symbol(b"$"), None);
        let mut out: Vec<u8> = (0u8..19).collect();
        swap_code(
            &mut out,
            [
                (2, Content::Arm),
                (10, Content::Data),
                (12, Content::Thumb),
                (16, Content::Arm),
                (400, Content::Thumb),
            ],
        );
        assert_eq!(
            out,
            [
                0, 1, // before the first mark: data
                5, 4, 3, 2, 9, 8, 7, 6, // $a
                10, 11, // $d
                13, 12, 15, 14, // $t
                16, 17, 18, // $a, too short for a word
            ]
        );
    }

    #[test]
    fn thumb_pc8_and_jump6_round_trip() {
        // ldr r0, [pc, #0x1fc]
        let ldr = Field::ThumbPc8.encode(0x4800, 0x1fc).unwrap();
        assert_eq!(Field::ThumbPc8.decode(ldr), 0x1fc);
        assert_eq!(ldr, 0x487f);
        // `imm8 = 0xff` is the PC bias of -4, not +0x3fc.
        assert_eq!(Field::ThumbPc8.decode(0x48ff), -4);
        assert!(Field::ThumbPc8.encode(0x4800, 0x3fc + 4).is_err());
        assert!(Field::ThumbPc8.encode(0x4800, 2).is_err());
        assert!(Field::ThumbPc8.encode(0x4800, -4).is_err());
        // cbz r0, . + 0x42
        let cbz = Field::ThumbJump6.encode(0xb100, 0x42).unwrap();
        assert_eq!(Field::ThumbJump6.decode(cbz), 0x42);
        assert_eq!(
            Field::ThumbJump6.encode(0xb100, 126).map(|i| i & !0x2f8),
            Ok(0xb100)
        );
        assert!(Field::ThumbJump6.encode(0xb100, 128).is_err());
        assert!(Field::ThumbJump6.encode(0xb100, -2).is_err());
        assert!(Field::ThumbJump6.encode(0xb100, 3).is_err());
    }

    #[test]
    fn thunks_and_plt() {
        let mut out = [0u8; 16];
        write_thunk(
            &mut out,
            0x1000,
            0x1234_5679,
            ThunkKind {
                thumb: false,
                pic: false,
                form: ThunkForm::MovwMovt,
            },
        )
        .unwrap();
        assert_eq!(read32(&out, 0), Some(0xe305_c679));
        assert_eq!(read32(&out, 4), Some(0xe341_c234));
        assert_eq!(read32(&out, 8), Some(BX_IP));
        write_thunk(
            &mut out,
            0x1000,
            0x2000,
            ThunkKind {
                thumb: true,
                pic: true,
                form: ThunkForm::MovwMovt,
            },
        )
        .unwrap();
        // movw ip, #0xff4 (0x2000 - 0x100c)
        assert_eq!(read_thumb32(&out, 0), Some(thumb_movw_ip(0xff4)));
        assert_eq!(read16(&out, 8), Some(THUMB_ADD_IP_PC));
        assert_eq!(read16(&out, 10), Some(THUMB_BX_IP));
        assert_eq!(
            plt_header(0x102f0, 0x303c4),
            [
                0xe52d_e004,
                0xe59f_e004,
                0xe08f_e00e,
                0xe5be_f008,
                0x303c4 - 0x10300
            ]
        );
        // lld's entry at 0x10310 for slot 0x303d0: add ip, pc, #0, #12;
        // add ip, ip, #32, #20; ldr pc, [ip, #0xb8]!
        assert_eq!(
            plt_entry(0x10310, 0x303d0).unwrap(),
            [0xe28f_c600, 0xe28c_ca20, 0xe5bc_f0b8]
        );
        assert!(plt_entry(0x1000, 0x2000_1000).is_err());
    }
}
