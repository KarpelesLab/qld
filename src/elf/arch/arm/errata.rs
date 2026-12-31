//! Workarounds for processor errata that move one instruction to a veneer
//! (`--vfp11-denorm-fix=`, `--fix-stm32l4xx-629360`), and ARMv4's missing
//! `bx` (`--fix-v4bx`, `--fix-v4bx-interworking`). All are GNU ld's.
//!
//! - **VFP11 denormals:** a VFP11 may use the wrong value of a register
//!   that an instruction soon after a multiply-accumulate overwrites. The
//!   first instruction of such a pair (`vfp11_sites`, GNU ld's scan)
//!   goes to a veneer, whose branches keep the two apart.
//! - **STM32L4xx 629360:** a multiple load of more than eight words may
//!   return wrong data. The veneer loads the registers in groups of up to
//!   eight words ([`split_load`]).
//! - **ARMv4 `bx`:** `R_ARM_V4BX` marks each `bx rN`. It becomes
//!   `mov pc, rN`, or a branch to a veneer that returns with `bx` only to
//!   Thumb code, which a processor without it cannot be in.
//!
//! The veneers are thunks ([`super::special_key`]). The key of one that
//! replaces an instruction holds the address after the instruction and its
//! operands (`pack`), none of which a relocation changes, so planning
//! and the writer agree by finding the same instructions in the input's
//! code. Mapping symbols tell that code from data.

#![deny(clippy::arithmetic_side_effects)]

use crate::arch::arm::{Content, is_wide_thumb};
use crate::args::{ArmOptions, Stm32l4xxFix, V4bxFix, Vfp11Fix};

use super::be8::CodeMap;
use super::{Order, ThunkUse, special_key};

/// `bx rN`, any condition, without the register.
const BX: u32 = 0x012f_ff10;

/// Which workarounds a link asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fixes {
    /// `--fix-v4bx`, `--fix-v4bx-interworking`.
    pub v4bx: V4bxFix,
    /// `--vfp11-denorm-fix=`.
    pub vfp11: Vfp11Fix,
    /// `--fix-stm32l4xx-629360`.
    pub stm32l4xx: Stm32l4xxFix,
}

impl Fixes {
    /// Those `options` choose.
    #[must_use]
    pub fn new(options: &ArmOptions) -> Self {
        Self {
            v4bx: options.fix_v4bx,
            vfp11: options.vfp11_denorm_fix,
            stm32l4xx: options.fix_stm32l4xx,
        }
    }

    /// Whether instructions are looked for in the input's code.
    #[must_use]
    pub fn scans(&self) -> bool {
        self.vfp11 != Vfp11Fix::None || self.stm32l4xx != Stm32l4xxFix::None
    }

    /// What GNU ld says of workarounds a processor with these merged
    /// attributes has no use for.
    #[must_use]
    pub fn needless(&self, cpu_arch: u64, profile: u64) -> Vec<String> {
        use super::isa::arch;
        let mut found = Vec::new();
        let mut note = |name: &str| {
            found.push(format!(
                "selected {name} erratum workaround is not necessary for target architecture"
            ));
        };
        if self.vfp11 != Vfp11Fix::None && cpu_arch >= arch::V7 {
            note("VFP11");
        }
        if self.stm32l4xx != Stm32l4xxFix::None
            && (cpu_arch != arch::V7E_M || profile != u64::from(b'M'))
        {
            note("STM32L4XX");
        }
        found
    }
}

/// The register of the `bx` `insn`, unless it is the PC or another
/// instruction.
#[must_use]
pub fn bx_register(insn: u32) -> Option<u8> {
    let register = (insn & 0xf) as u8;
    (insn & 0x0fff_fff0 == BX && register != 15).then_some(register)
}

/// `mov pc, rN` for the `bx rN` `insn`, with its condition; other
/// instructions stay as they are.
#[must_use]
pub fn bx_to_mov(insn: u32) -> u32 {
    if insn & 0x0fff_fff0 == BX {
        (insn & 0xf000_000f) | 0x01a0_f000
    } else {
        insn
    }
}

/// The veneer of `bx rN`: `tst rN, #1; moveq pc, rN; bx rN`.
#[must_use]
pub fn bx_veneer(register: u8) -> [u32; 3] {
    let register = u32::from(register & 0xf);
    [
        0xe310_0001 | (register << 16),
        0x01a0_f000 | register,
        0xe12f_ff10 | register,
    ]
}

/// An instruction that goes to a veneer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site {
    /// Its offset in the input section.
    pub offset: u64,
    /// The instruction.
    pub insn: u32,
    /// What its veneer is.
    pub kind: Moved,
}

/// The kinds of instruction a veneer replaces. The operands of each fit
/// in 24 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moved {
    /// A32 VFP data processing.
    Vfp,
    /// T32 `ldmia`, `ldmdb` and `pop`.
    Load,
    /// T32 `vldm` and `vpop`.
    VfpLoad,
}

impl Moved {
    /// The instruction without its operands, and which bits those are.
    fn encoding(self) -> (u32, u32) {
        match self {
            Self::Vfp => (0x0e00_0a00, 0xf0ff_f1ef),
            Self::Load => (0xe810_0000, 0x01af_ffff),
            Self::VfpLoad => (0xec10_0a00, 0x01ef_f1ff),
        }
    }

    /// The operands of `insn`, side by side.
    #[must_use]
    pub fn pack(self, insn: u32) -> u32 {
        let (_, mut mask) = self.encoding();
        let (mut out, mut at) = (0, 0u32);
        while mask != 0 {
            let bit = mask.trailing_zeros();
            out |= (insn.wrapping_shr(bit) & 1).wrapping_shl(at);
            at = at.saturating_add(1);
            mask &= mask.wrapping_sub(1);
        }
        out
    }

    /// The instruction [`Moved::pack`] made `packed` of.
    #[must_use]
    pub fn unpack(self, packed: u32) -> u32 {
        let (mut insn, mut mask) = self.encoding();
        let mut rest = packed;
        while mask != 0 {
            insn |= (rest & 1).wrapping_shl(mask.trailing_zeros());
            rest >>= 1;
            mask &= mask.wrapping_sub(1);
        }
        insn
    }

    /// The bytes its veneer takes, as in GNU ld.
    #[must_use]
    pub fn veneer_size(self) -> u64 {
        match self {
            Self::Vfp => 8,
            Self::Load => 16,
            Self::VfpLoad => 24,
        }
    }
}

impl Site {
    /// The key of its veneer, where `base` is the address of the section
    /// and `code` the byte order of the output's code.
    #[must_use]
    pub fn key(&self, base: u64, code: Order) -> u64 {
        let after = base.wrapping_add(self.offset).wrapping_add(4);
        special_key(
            after,
            ThunkUse::Moved(self.kind, self.kind.pack(self.insn)),
            code,
        )
    }
}

/// What the workarounds find in one section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// The instructions to move, in order.
    pub sites: Vec<Site>,
    /// Multiple loads that need a veneer but cannot have one, because the
    /// `it` block they are in goes on after them.
    pub inside_it: Vec<u64>,
}

/// Looks for what `fixes` moves in section `section` of file `file`, which
/// has the contents `data`.
#[must_use]
pub fn scan(
    fixes: &Fixes,
    code: &CodeMap,
    file: usize,
    section: u32,
    data: &[u8],
    order: Order,
) -> Found {
    let mut found = Found::default();
    let mut marks = code.marks(file, section).peekable();
    while let Some((start, content)) = marks.next() {
        let end = marks.peek().map_or(data.len(), |&(next, _)| {
            usize::try_from(next).unwrap_or(usize::MAX).min(data.len())
        });
        let Ok(start) = usize::try_from(start) else {
            continue;
        };
        match content {
            Content::Arm => vfp11_sites(fixes.vfp11, data, order, start, end, &mut found),
            Content::Thumb => load_sites(fixes.stm32l4xx, data, order, start, end, &mut found),
            Content::Data => {}
        }
    }
    found
}

// ---- VFP11 ----

/// The pipeline of the VFP11 an instruction uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pipe {
    /// Multiply-accumulate.
    Fmac,
    /// Load and store.
    LoadStore,
    /// Divide and square root.
    DivideSqrt,
}

/// What the erratum needs to know of a VFP instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Vfp {
    pipe: Pipe,
    /// The single-precision registers it writes, a bit each; a double
    /// counts as its two halves.
    writes: u32,
    /// Those it reads, as far as a denormal in them could make it bounce.
    reads: u32,
}

/// The registers a register field names: `field` is where its four bits
/// start and `extra` its fifth. Registers past `d15` do not exist here.
fn register(insn: u32, double: bool, field: u32, extra: u32) -> u32 {
    let number = insn.wrapping_shr(field) & 0xf;
    let extra = insn.wrapping_shr(extra) & 1;
    if !double {
        1u32.wrapping_shl(number.wrapping_mul(2) | extra)
    } else if extra == 0 {
        3u32.wrapping_shl(number.wrapping_mul(2))
    } else {
        0
    }
}

/// Reads an A32 instruction as GNU ld's `bfd_arm_vfp11_insn_decode` does.
fn decode_vfp(insn: u32) -> Option<Vfp> {
    let double = insn & 0xf00 == 0xb00;
    let destination = register(insn, double, 12, 22);
    let fm = register(insn, double, 0, 5);
    let vfp = |pipe, writes, reads| {
        Some(Vfp {
            pipe,
            writes,
            reads,
        })
    };
    if insn & 0x0f00_0e10 == 0x0e00_0a00 {
        // Data processing.
        let fn_ = register(insn, double, 16, 7);
        let operation = (insn >> 20) & 8 | (insn >> 19) & 6 | (insn >> 6) & 1;
        return match operation {
            // The accumulating ones read their destination.
            0..=3 => vfp(Pipe::Fmac, destination, destination | fn_ | fm),
            4..=7 => vfp(Pipe::Fmac, destination, fn_ | fm),
            8 => vfp(Pipe::DivideSqrt, destination, fn_ | fm),
            15 => match (insn >> 15) & 0x1e | (insn >> 7) & 1 {
                // Copies, comparisons and conversions of integers never
                // bounce.
                0 | 1 | 2 | 8 | 9 | 10 | 11 | 16 | 17 | 24 | 25 | 26 | 27 => vfp(Pipe::Fmac, 0, 0),
                // `fsqrt` cannot underflow, but what it writes counts. (GNU
                // ld uses the operands of an instruction before it.)
                3 => vfp(Pipe::DivideSqrt, destination, 0),
                // Of the conversions of precision only the one to single
                // can.
                15 => {
                    let reads = if insn & 0x100 != 0 { fm } else { 0 };
                    vfp(Pipe::Fmac, destination, reads)
                }
                _ => None,
            },
            _ => None,
        };
    }
    if insn & 0x0fe0_0ed0 == 0x0c40_0a10 {
        // Transfers of two registers; those to the VFP write.
        let writes = if insn & 0x10_0000 != 0 {
            0
        } else if double {
            fm
        } else {
            fm | fm.wrapping_shl(1)
        };
        return vfp(Pipe::LoadStore, writes, 0);
    }
    if insn & 0x0e10_0e00 == 0x0c10_0a00 {
        // Loads, by the P, U and W bits.
        return match (insn >> 21) & 1 | (insn >> 22) & 6 {
            2 | 3 | 5 => {
                let words = (insn & 0xff).min(32);
                let mut writes = 0;
                let mut next = if destination == 0 {
                    32
                } else {
                    destination.trailing_zeros()
                };
                for _ in 0..words & if double { !1 } else { !0 } {
                    writes |= 1u32.checked_shl(next).unwrap_or(0);
                    next = next.saturating_add(1);
                }
                vfp(Pipe::LoadStore, writes, 0)
            }
            4 | 6 => vfp(Pipe::LoadStore, destination, 0),
            _ => None,
        };
    }
    if insn & 0x0f10_0e10 == 0x0e00_0a10 {
        // Transfers of one register to the VFP: half a double counts as
        // all of it.
        let writes = match (insn >> 21) & 7 {
            0 | 1 => register(insn, double, 16, 7),
            _ => 0,
        };
        return vfp(Pipe::LoadStore, writes, 0);
    }
    None
}

/// The instructions of A32 code whose operands one of the next
/// instructions overwrites: the very next one, or with short vectors
/// ([`Vfp11Fix::Vector`]) one of the next two.
fn vfp11_sites(
    fix: Vfp11Fix,
    data: &[u8],
    order: Order,
    start: usize,
    end: usize,
    found: &mut Found,
) {
    let window = match fix {
        Vfp11Fix::None => return,
        Vfp11Fix::Scalar => 1usize,
        Vfp11Fix::Vector => 2,
    };
    let read = |at: usize| {
        let end_of = at.checked_add(4)?;
        (end_of <= end).then(|| order.read32(data, at)).flatten()
    };
    let mut at = start;
    while let Some(insn) = read(at) {
        let next = at.saturating_add(4);
        at = next;
        let Some(first) = decode_vfp(insn) else {
            continue;
        };
        if first.pipe == Pipe::LoadStore {
            continue;
        }
        let mut place = next;
        for _ in 0..window {
            let Some(other) = read(place) else { break };
            place = place.saturating_add(4);
            if decode_vfp(other).is_some_and(|other| other.writes & first.reads != 0) {
                found.sites.push(Site {
                    offset: next.saturating_sub(4) as u64,
                    insn,
                    kind: Moved::Vfp,
                });
                // GNU ld goes on after the pair.
                at = place;
                break;
            }
        }
    }
}

// ---- STM32L4xx ----

/// The most words the processor loads correctly at once.
const SAFE_WORDS: u32 = 8;

/// What multiple load `insn` is, and how many words it loads.
fn multiple_load(insn: u32) -> Option<(Moved, u32)> {
    // `ldmia` and `ldmdb`.
    if insn & 0xffd0_2000 == 0xe890_0000 || insn & 0xffd0_2000 == 0xe910_0000 {
        return Some((Moved::Load, (insn & 0xffff).count_ones()));
    }
    // `vldm`, by the P, U and W bits: neither a `vldr` nor a transfer.
    if insn & 0xfe10_0e00 == 0xec10_0a00 && matches!((insn >> 21) & 0xd, 4 | 5 | 9) {
        return Some((Moved::VfpLoad, insn & 0xff));
    }
    None
}

/// The multiple loads of T32 code that need a veneer.
fn load_sites(
    fix: Stm32l4xxFix,
    data: &[u8],
    order: Order,
    start: usize,
    end: usize,
    found: &mut Found,
) {
    if fix == Stm32l4xxFix::None {
        return;
    }
    let mut at = start;
    // How many instructions the `it` block at hand still has.
    let mut in_block = 0u32;
    while at < end {
        let Some(half) = order.read16(data, at) else {
            return;
        };
        let offset = at as u64;
        let more_in_block = in_block > 1;
        in_block = in_block.saturating_sub(1);
        if !is_wide_thumb(half) {
            if half & 0xff00 == 0xbf00 && half & 0xf != 0 {
                in_block = 4u32.saturating_sub((half & 0xf).trailing_zeros());
            }
            at = at.saturating_add(2);
            continue;
        }
        let Some(insn) = order.read_thumb32(data, at) else {
            return;
        };
        at = at.saturating_add(4);
        let Some((kind, words)) = multiple_load(insn) else {
            continue;
        };
        if (fix == Stm32l4xxFix::Default && words <= SAFE_WORDS) || split_load(kind, insn).is_none()
        {
            continue;
        }
        if more_in_block {
            found.inside_it.push(offset);
        } else {
            found.sites.push(Site { offset, insn, kind });
        }
    }
}

/// T32 instructions, 16-bit ones in the low half.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Split {
    /// The instructions.
    pub code: Vec<u32>,
    /// The last one loads the PC, so nothing has to go back.
    pub returns: bool,
}

/// `ldmia rn(!), {list}`.
fn ldmia(rn: u32, writeback: bool, list: u32) -> u32 {
    0xe890_0000 | u32::from(writeback) << 21 | rn << 16 | list
}

/// `ldmdb rn(!), {list}`.
fn ldmdb(rn: u32, writeback: bool, list: u32) -> u32 {
    0xe910_0000 | u32::from(writeback) << 21 | rn << 16 | list
}

/// `mov rd, rm`, 16 bits.
fn mov(rd: u32, rm: u32) -> u32 {
    0x4600 | (rd & 7) | (rd & 8) << 4 | rm << 3
}

/// `sub.w rd, rn, #bytes`, with `bytes` at most 255.
fn sub(rd: u32, rn: u32, bytes: u32) -> u32 {
    0xf1a0_0000 | rd << 8 | rn << 16 | (bytes & 0xff)
}

/// Loads equivalent to the multiple load `insn` that take at most eight
/// words each, GNU ld's sequences. `None` for one the architecture calls
/// unpredictable, which has no equivalent.
#[must_use]
pub fn split_load(kind: Moved, insn: u32) -> Option<Split> {
    match kind {
        Moved::Vfp => None,
        Moved::VfpLoad => split_vldm(insn),
        Moved::Load => split_ldm(insn),
    }
}

fn split_ldm(insn: u32) -> Option<Split> {
    let list = insn & 0xffff;
    let returns = list & 0x8000 != 0;
    let count = list.count_ones();
    if count <= SAFE_WORDS {
        return Some(Split {
            code: vec![insn],
            returns,
        });
    }
    let rn = (insn >> 16) & 0xf;
    let decrement = insn & 0xffd0_0000 == 0xe910_0000;
    let writeback = insn & 0x20_0000 != 0;
    let loads_base = list & (1 << rn) != 0;
    if list & 0x2000 != 0 || list & 0xc000 == 0xc000 || rn == 15 || (writeback && loads_base) {
        return None;
    }
    // Two groups of two to seven registers each.
    let (low, high) = (list & 0x007f, list & 0xdf80);
    // A register of `group` to use as the base, since it is loaded last;
    // never the SP, LR or PC.
    let spare = |group: u32| (group & 0x1fff & !(1 << rn)).trailing_zeros();
    let has_base = |group: u32| group & (1 << rn) != 0;
    let bytes = count.saturating_mul(4);
    let mut code = Vec::with_capacity(4);
    match (decrement, writeback) {
        (false, true) => code.extend([ldmia(rn, true, low), ldmia(rn, true, high)]),
        (false, false) => {
            let mut base = rn;
            if !has_base(high) {
                base = spare(high);
                code.push(mov(base, rn));
            }
            code.extend([ldmia(base, true, low), ldmia(base, false, high)]);
        }
        // The group with the PC comes last, so these load upwards.
        (true, writeback) if returns => {
            let mut base = rn;
            if writeback {
                base = spare(high);
                code.extend([sub(rn, rn, bytes), mov(base, rn)]);
            } else {
                if !has_base(high) {
                    base = spare(high);
                }
                code.push(sub(base, rn, bytes));
            }
            code.extend([ldmia(base, true, low), ldmia(base, false, high)]);
        }
        (true, true) => code.extend([ldmdb(rn, true, high), ldmdb(rn, true, low)]),
        (true, false) => {
            let mut base = rn;
            if !has_base(low) {
                base = spare(low);
                code.push(mov(base, rn));
            }
            code.extend([ldmdb(base, true, high), ldmdb(base, false, low)]);
        }
    }
    Some(Split { code, returns })
}

fn split_vldm(insn: u32) -> Option<Split> {
    let words = insn & 0xff;
    let split = |code| {
        Some(Split {
            code,
            returns: false,
        })
    };
    if words <= SAFE_WORDS {
        return split(vec![insn]);
    }
    let rn = (insn >> 16) & 0xf;
    let double = insn & 0x100 != 0;
    // The number of the first register in words, as the fields give it.
    let first = (insn >> 11) & 0x1e | (insn >> 22) & 1;
    // `fldmx` has an odd number of words; more registers than there are
    // and the PC as the base do not go together either.
    let odd = double && (words & 1 != 0 || first & 1 != 0);
    if odd || rn == 15 || first.saturating_add(words) > 32 {
        return None;
    }
    let decrement = insn & 0x0100_0000 != 0;
    let writeback = insn & 0x20_0000 != 0;
    let chunk = |from: u32| {
        let register = first.saturating_add(from);
        let count = words.saturating_sub(from).min(SAFE_WORDS);
        // `vldmdb rn!` or `vldmia rn!`.
        let form = if decrement { 0xed30_0a00 } else { 0xecb0_0a00 };
        form | u32::from(double) << 8
            | rn << 16
            | (register >> 1) << 12
            | (register & 1) << 22
            | count
    };
    let mut code: Vec<u32> = (0..words).step_by(SAFE_WORDS as usize).map(chunk).collect();
    if decrement {
        // The last registers are at the highest addresses, which a
        // decrementing load comes to first.
        code.reverse();
    }
    if !writeback {
        code.push(sub(rn, rn, words.saturating_mul(4)));
    }
    split(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operands_survive_packing() {
        for (kind, insns) in [
            (Moved::Vfp, &[0xee01_0a02, 0x0e4f_7b6f, 0xeeb1_0bc3][..]),
            (Moved::Load, &[0xe8bd_83ff, 0xe917_5fff, 0xe890_03fe]),
            (Moved::VfpLoad, &[0xecf0_0a10, 0xed3d_8b20, 0xec90_0aff]),
        ] {
            for &insn in insns {
                let packed = kind.pack(insn);
                assert!(packed < 1 << 24, "{insn:#x}");
                assert_eq!(kind.unpack(packed), insn, "{insn:#x}");
            }
        }
    }

    fn sites(fix: Vfp11Fix, words: &[u32]) -> Vec<u64> {
        let data: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut found = Found::default();
        vfp11_sites(fix, &data, Order::Little, 0, data.len(), &mut found);
        found.sites.iter().map(|s| s.offset).collect()
    }

    #[test]
    fn vfp11_pairs() {
        // `fmacs s0, s1, s2`, `flds s1, [r0]`, `nop`.
        let (mac, load, nop) = (0xee00_0a81, 0xedd0_0a00, 0xe1a0_0000);
        assert_eq!(sites(Vfp11Fix::Scalar, &[mac, load]), [0]);
        assert_eq!(sites(Vfp11Fix::Scalar, &[mac, nop, load]), [] as [u64; 0]);
        assert_eq!(sites(Vfp11Fix::Vector, &[nop, mac, nop, load]), [4]);
        assert_eq!(
            sites(Vfp11Fix::Vector, &[mac, nop, nop, load]),
            [] as [u64; 0]
        );
        assert_eq!(sites(Vfp11Fix::None, &[mac, load]), [] as [u64; 0]);
        assert_eq!(sites(Vfp11Fix::Scalar, &[mac]), [] as [u64; 0]);
        // `fsqrts s1, s3` overwrites an operand, but has none that counts.
        let square_root = 0xeef1_0ae1;
        assert_eq!(sites(Vfp11Fix::Scalar, &[mac, square_root]), [0]);
        assert_eq!(sites(Vfp11Fix::Scalar, &[square_root, mac]), [] as [u64; 0]);
    }

    #[test]
    fn unpredictable_loads_are_left_alone() {
        // The SP in the list, the base written back and loaded, `fldmx`
        // and more registers than there are.
        assert_eq!(split_load(Moved::Load, 0xe890_3fff), None);
        assert_eq!(split_load(Moved::Load, 0xe8b0_03ff), None);
        assert_eq!(split_load(Moved::VfpLoad, 0xecb0_0b21), None);
        assert_eq!(split_load(Moved::VfpLoad, 0xecb0_0aff), None);
    }

    /// Every split loads the same registers from the same words, and
    /// leaves the base register alike.
    #[test]
    fn splits_load_the_same_words() {
        for insn in [
            // ldmia r0, r0!, r3 (in the list), r9 (in the list).
            0xe890_03fe,
            0xe8b0_83fe,
            0xe893_5fff,
            0xe899_1fff,
            // ldmdb likewise, with and without the PC.
            0xe910_03fe,
            0xe930_03fe,
            0xe910_83fe,
            0xe930_83fe,
            0xe913_9fff,
            0xe919_9fff,
            0xe919_5fff,
        ] {
            let split = split_load(Moved::Load, insn).expect("a split");
            assert_eq!(run(&[insn]), run(&split.code), "{insn:#x}: {split:x?}");
        }
        for insn in [
            0xec90_0a20,
            0xecb0_1a10,
            0xecfd_0a0b,
            0xed30_0a20,
            0xed30_1b12,
            0xec90_0b20,
        ] {
            let split = split_load(Moved::VfpLoad, insn).expect("a split");
            assert_eq!(run(&[insn]), run(&split.code), "{insn:#x}: {split:x?}");
        }
    }

    /// Runs loads, `mov` and `sub` from registers holding 0x1000 times
    /// their number, with every word of memory holding its own address.
    #[allow(clippy::arithmetic_side_effects)]
    fn run(code: &[u32]) -> ([u32; 16], [u32; 32]) {
        let mut core: [u32; 16] = std::array::from_fn(|i| 0x1000 * (i as u32 + 1));
        let mut vfp = [0u32; 32];
        for &insn in code {
            let rn = (insn >> 16 & 0xf) as usize;
            if insn < 0x1_0000 {
                core[((insn & 7) | (insn >> 4 & 8)) as usize] = core[(insn >> 3 & 0xf) as usize];
                continue;
            }
            if insn >> 20 == 0xf1a {
                core[(insn >> 8 & 0xf) as usize] = core[rn] - (insn & 0xff);
                continue;
            }
            let (kind, words) = multiple_load(insn).expect("a load");
            assert!(code.len() == 1 || words <= SAFE_WORDS);
            let base = core[rn];
            let down = insn & 1 << 24 != 0;
            let mut at = if down { base - 4 * words } else { base };
            let last = if down { at } else { base + 4 * words };
            if insn & 1 << 21 != 0 {
                core[rn] = last;
            }
            let first = (insn >> 11 & 0x1e | insn >> 22 & 1) as usize;
            for i in 0..32 {
                let slot = match kind {
                    Moved::Load if i < 16 && insn & 1 << i != 0 => &mut core[i],
                    Moved::VfpLoad if (first..first + words as usize).contains(&i) => &mut vfp[i],
                    _ => continue,
                };
                *slot = at;
                at += 4;
            }
        }
        (core, vfp)
    }

    #[test]
    fn it_blocks_and_thresholds() {
        let half =
            |halves: &[u16]| -> Vec<u8> { halves.iter().flat_map(|h| h.to_le_bytes()).collect() };
        let find = |fix, data: &[u8]| {
            let mut found = Found::default();
            load_sites(fix, data, Order::Little, 0, data.len(), &mut found);
            let sites: Vec<u64> = found.sites.iter().map(|s| s.offset).collect();
            (sites, found.inside_it)
        };
        // it eq; ldmiaeq; ite ne; ldmiane; moveq; ldmia of two registers.
        let data = half(&[
            0xbf08, 0xe890, 0x03fe, 0xbf14, 0xe890, 0x03fe, 0x4611, 0xe890, 0x0006,
        ]);
        assert_eq!(find(Stm32l4xxFix::Default, &data), (vec![2], vec![8]));
        assert_eq!(find(Stm32l4xxFix::All, &data), (vec![2, 14], vec![8]));
        assert_eq!(find(Stm32l4xxFix::None, &data), (vec![], vec![]));
    }
}
