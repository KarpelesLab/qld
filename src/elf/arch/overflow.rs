//! Explains relocation overflows: the value that did not fit and the range
//! its field takes, as lld's `V is not in [min, max]`.
//!
//! The writers report an overflow as a bare [`ApplyError::Overflow`], to
//! keep the relocation loop small. The numbers are found here, when the
//! message is made: the range by asking the field's own encoder which
//! values it takes, so that it cannot disagree with the check that failed.
//!
//! [`ApplyError::Overflow`]: super::ApplyError::Overflow

#![deny(clippy::arithmetic_side_effects)]

use std::fmt::Write;

use super::{Arch, Kind, RelaxValues, Width, write_value_as};
use crate::elf::read::Endian;

/// The longest run of instructions a field spreads over.
const FIELD_BYTES: usize = 16;

/// The values a field takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    /// The least value.
    pub min: i64,
    /// The greatest value, counting the bits an aligned field drops: a
    /// branch in words of 4 bytes takes up to `4n + 3`.
    pub max: i64,
    /// What the value must be a multiple of.
    pub align: i64,
}

impl Range {
    /// The range from `min` to `max`, without an alignment.
    #[must_use]
    pub const fn new(min: i64, max: i64) -> Self {
        Self { min, max, align: 1 }
    }

    /// Why `value` was refused: `V is not in [min, max]`, or `V is not a
    /// multiple of N`. `None` when the range does not explain it.
    #[must_use]
    pub fn explain(&self, value: i64) -> Option<String> {
        let mut text = String::new();
        if value < self.min || value > self.max {
            let _ = write!(text, "{value} is not in [{}, {}]", self.min, self.max);
        } else if value.checked_rem(self.align).unwrap_or(0) != 0 {
            let _ = write!(text, "{value} is not a multiple of {}", self.align);
        } else {
            return None;
        }
        Some(text)
    }
}

/// The range of the field of width `width` at `offset` in `out`. `None` for
/// a field that takes any value, or that cannot be written there.
#[cold]
#[must_use]
pub fn range<E: Endian>(out: &[u8], offset: u64, width: Width) -> Option<Range> {
    let start = usize::try_from(offset).ok()?;
    let mut field = [0u8; FIELD_BYTES];
    for (to, from) in field.iter_mut().zip(out.get(start..)?) {
        *to = *from;
    }
    // Every probe starts from the original bytes: a relaxation may rewrite
    // the instruction.
    let accepts = |value: i64| {
        let mut bytes = field;
        write_value_as::<E>(&mut bytes, 0, width, value as u64).is_ok()
    };
    // Powers of two find the field's size, whatever its alignment.
    let mut above = (0..63).filter(|&k| accepts(1 << k));
    let mut below = (0..64).filter(|&k| accepts(i64::MIN >> (63u32.saturating_sub(k))));
    let align = above.clone().chain(below.clone()).min()?;
    let step = 1i64.checked_shl(align).filter(|&step| step > 0)?;
    let max = match above.next_back() {
        None => 0,
        Some(62) => i64::MAX,
        Some(k) => {
            let (mut low, mut high) = (1i64 << k, 2i64 << k);
            while high.saturating_sub(low) > step {
                let middle = middle(low, high, align);
                if accepts(middle) {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            low.saturating_add(step.saturating_sub(1))
        }
    };
    let min = match below.next_back() {
        None => 0,
        Some(63) => i64::MIN,
        Some(k) => {
            let (mut high, mut low) = ((-1i64) << k, (-2i64) << k);
            while high.saturating_sub(low) > step {
                let middle = middle(low, high, align);
                if accepts(middle) {
                    high = middle;
                } else {
                    low = middle;
                }
            }
            high
        }
    };
    if min == i64::MIN && max == i64::MAX && step == 1 {
        return None;
    }
    Some(Range {
        min,
        max,
        align: step,
    })
}

/// The multiple of `2^align` halfway between two of them.
fn middle(low: i64, high: i64, align: u32) -> i64 {
    let half = (high.saturating_sub(low) >> 1) >> align;
    low.saturating_add(half << align)
}

/// The detail of an overflow message for `value` in the field of width
/// `width` at `offset` in `out`: `: V is not in [min, max]`, or nothing
/// where the field does not say.
#[cold]
#[must_use]
pub fn detail<E: Endian>(out: &[u8], offset: u64, width: Width, value: u64) -> String {
    range::<E>(out, offset, width)
        .and_then(|range| range.explain(value as i64))
        .map(|text| format!(": {text}"))
        .unwrap_or_default()
}

/// The same detail for a relaxed TLS access or GOT load, whose value and
/// range depend on the sequence written.
#[cold]
#[must_use]
pub fn relaxed(arch: Arch, kind: Kind, values: &RelaxValues) -> String {
    const S32: Range = Range::new(i32::MIN as i64, i32::MAX as i64);
    let local_exec = matches!(
        kind,
        Kind::GdToLe | Kind::LdToLe | Kind::IeToLe | Kind::DescToLe | Kind::DescCallToLe
    );
    let (value, range) = match arch {
        // The addend counts the 4 bytes from the field to the next
        // instruction, which an absolute offset does not.
        Arch::X86_64 | Arch::X32 if local_exec => (values.tpoff.wrapping_add(4), S32),
        Arch::X86_64 | Arch::X32 if kind == Kind::GdToIe => (values.got_pc.wrapping_sub(8), S32),
        Arch::X86_64 | Arch::X32 => (values.got_pc, S32),
        Arch::AArch64 if local_exec => {
            let u32_range = Range::new(0, u32::MAX as i64);
            let range = if u32_range.explain(values.tpoff).is_some() {
                u32_range
            } else {
                // The three-instruction form of general-dynamic code.
                Range::new(0, 0xff_ffff)
            };
            (values.tpoff, range)
        }
        Arch::LoongArch64 if local_exec => (values.tpoff, S32),
        _ => return String::new(),
    };
    range
        .explain(value)
        .map(|text| format!(": {text}"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::read::Little;

    fn of(width: Width, insn: u32) -> Option<Range> {
        let mut bytes = [0u8; 16];
        bytes[..4].copy_from_slice(&insn.to_le_bytes());
        range::<Little>(&bytes, 0, width)
    }

    #[test]
    fn data_fields() {
        let range = |min, max| Some(Range::new(min, max));
        assert_eq!(of(Width::U32, 0), range(0, 0xffff_ffff));
        assert_eq!(of(Width::I32, 0), range(-0x8000_0000, 0x7fff_ffff));
        assert_eq!(of(Width::Any32, 0), range(-0x8000_0000, 0xffff_ffff));
        assert_eq!(of(Width::Any16, 0), range(-0x8000, 0xffff));
        assert_eq!(of(Width::I8, 0), range(-0x80, 0x7f));
        assert_eq!(of(Width::W64, 0), None);
    }

    #[test]
    fn instruction_fields() {
        use crate::arch::{aarch64, riscv};
        // lld prints the same numbers for these.
        assert_eq!(
            of(Width::Field(aarch64::Field::Branch26), 0x9400_0000),
            Some(Range {
                min: -(1 << 27),
                max: (1 << 27) - 1,
                align: 4,
            })
        );
        // `lui` rounds, so the top of the range is short of 2 GiB.
        assert_eq!(
            of(Width::RiscV(riscv::Field::Hi20), 0x37),
            Some(Range::new(-0x8000_0800, 0x7fff_f7ff))
        );
    }

    #[test]
    fn explanations() {
        let branch = Range {
            min: -8,
            max: 7,
            align: 4,
        };
        assert_eq!(branch.explain(8).as_deref(), Some("8 is not in [-8, 7]"));
        assert_eq!(
            branch.explain(2).as_deref(),
            Some("2 is not a multiple of 4")
        );
        assert_eq!(branch.explain(4), None);
    }

    #[test]
    fn a_field_past_the_end_has_no_range() {
        assert_eq!(range::<Little>(&[0; 4], 5, Width::I32), None);
        assert_eq!(range::<Little>(&[0; 4], u64::MAX, Width::I32), None);
    }
}
