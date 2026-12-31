//! Big-endian Arm output: BE32 and BE8.
//!
//! A big-endian Arm object is big-endian throughout, instructions
//! included, and the backend links it that way: every field is read and
//! patched in the object's byte order ([`super::order_of`]). What comes
//! out is the old BE32 layout, which is what a big-endian link without
//! `--be8` writes.
//!
//! ARMv6 and later run big-endian programs as **BE8**: data is big-endian
//! and code little-endian. `--be8` asks for that, and it is a rewrite at
//! the very end, after relocation, as in GNU ld and lld: the mapping
//! symbols of each input section (`$a`, `$t`, `$d`) say what is A32 code
//! (4-byte words), Thumb code (2-byte halfwords) and data, and the code is
//! byte-swapped in place ([`CodeMap`], `crate::arch::arm::swap_code`).
//! The output's `e_flags` then carry `EF_ARM_BE8`.
//!
//! The code qld generates itself is written little-endian by the shared
//! PLT and thunk writers. Thunks get the byte order their key names
//! ([`super::thunk_key`]); the PLT is fixed up after it is written
//! ([`finish_plt`]): everything is swapped in a BE32 output, and only the
//! header's data word in a BE8 one.

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::arch::arm::{Content, swap_code};
use crate::args::LinkOptions;
use crate::elf::read::consts::STT_NOTYPE;
use crate::elf::refs::Refs;

use super::{EF_ARM_BE8, Order, mapping, order_of};

/// The mapping symbols of every input object: what each run of bytes of a
/// section holds.
#[derive(Clone, Debug, Default)]
pub struct CodeMap {
    /// Per file, `(section index, offset, content)` sorted by section and
    /// offset.
    files: Vec<Vec<(u32, u64, Content)>>,
}

impl CodeMap {
    /// Reads the mapping symbols of the objects of `refs`.
    #[must_use]
    pub fn collect<F: crate::elf::read::ElfFormat>(refs: &Refs<'_, '_, F>) -> Self {
        let files = refs
            .files
            .par_iter()
            .map(|file| {
                let Some(object) = &file.object else {
                    return Vec::new();
                };
                let symbols = object.elf.symbols();
                let mut marks: Vec<(u32, u64, Content)> = symbols
                    .iter_raw()
                    .enumerate()
                    .take(object.first_global)
                    .filter(|(_, raw)| raw.kind() == STT_NOTYPE)
                    .filter_map(|(index, raw)| {
                        let content = Content::of_mapping_symbol(symbols.name(index, &raw).ok()?)?;
                        let section = symbols.section_of(index, &raw)?.section()?;
                        Some((section, raw.st_value, content))
                    })
                    .collect();
                // Stable: of two marks at one offset the later symbol
                // wins, the run of the earlier one being empty.
                marks.sort_by_key(|&(section, value, _)| (section, value));
                marks
            })
            .collect();
        Self { files }
    }

    /// The marks of section `section` of file `file`, by offset.
    pub fn marks(&self, file: usize, section: u32) -> impl Iterator<Item = (u64, Content)> + '_ {
        let marks = self.files.get(file).map_or(&[][..], Vec::as_slice);
        let from = marks.partition_point(|&(s, ..)| s < section);
        marks
            .get(from..)
            .unwrap_or_default()
            .iter()
            .take_while(move |&&(s, ..)| s == section)
            .map(|&(_, offset, content)| (offset, content))
    }

    /// Turns the code of section `section` of file `file`, relocated into
    /// `out`, little-endian.
    pub fn swap_section(&self, file: usize, section: u32, out: &mut [u8]) {
        swap_code(out, self.marks(file, section));
    }
}

/// The byte order the code of a link of format `F` is written in: the
/// objects', unless a big-endian link asks for BE8.
#[must_use]
pub fn code_order<F: crate::elf::read::ElfFormat>(options: &LinkOptions) -> Order {
    if options.be8 {
        Order::Little
    } else {
        order_of::<F>()
    }
}

/// Fixes the byte order of a `.plt` that was written little-endian, for a
/// big-endian output: data words become big-endian, and so do the
/// instructions unless the output is BE8. `dynamic` is whether the PLT
/// has the lazy header ([`mapping::plt`]).
pub fn finish_plt<F: crate::elf::read::ElfFormat>(
    out: &mut [u8],
    dynamic: bool,
    options: &LinkOptions,
) {
    if order_of::<F>() == Order::Little {
        return;
    }
    let be8 = options.be8;
    // Every run is 4-byte words, A32 or data; a run is swapped as A32
    // code is.
    swap_code(
        out,
        mapping::plt(dynamic).iter().map(|&(offset, name)| {
            let swap = match mapping::content(name) {
                Content::Data => true,
                Content::Arm | Content::Thumb => !be8,
            };
            (offset, if swap { Content::Arm } else { Content::Data })
        }),
    );
}

/// The `e_flags` bits of a link of format `F` beyond the ABI version and
/// float ABI: `EF_ARM_BE8` for a big-endian output with `--be8`.
#[must_use]
pub fn output_flags<F: crate::elf::read::ElfFormat>(options: &LinkOptions) -> u32 {
    if options.be8 && order_of::<F>() == Order::Big {
        EF_ARM_BE8
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::read::{Elf32Be, Elf32Le};

    fn plt() -> Vec<u8> {
        // The header (four instructions and a word) and one entry, as the
        // shared writer leaves them: little-endian.
        let mut out = vec![0u8; 32];
        super::super::write_plt_header(&mut out, 0x1000, 0x2000).unwrap();
        super::super::write_plt_entry(&mut out[20..], 0x1014, 0x200c, false).unwrap();
        out
    }

    #[test]
    fn a_little_endian_plt_is_left_alone() {
        let mut out = plt();
        finish_plt::<Elf32Le>(&mut out, true, &LinkOptions::new());
        assert_eq!(out, plt());
    }

    #[test]
    fn a_be32_plt_is_big_endian_throughout() {
        let mut out = plt();
        let options = LinkOptions::new();
        finish_plt::<Elf32Be>(&mut out, true, &options);
        let little = plt();
        for (big, little) in out.chunks(4).zip(little.chunks(4)) {
            assert!(big.iter().eq(little.iter().rev()));
        }
        assert_eq!(output_flags::<Elf32Be>(&options), 0);
        assert_eq!(code_order::<Elf32Be>(&options), Order::Big);
    }

    #[test]
    fn a_be8_plt_keeps_its_code_and_swaps_its_data() {
        let mut out = plt();
        let mut options = LinkOptions::new();
        options.be8 = true;
        finish_plt::<Elf32Be>(&mut out, true, &options);
        let little = plt();
        assert_eq!(out[..16], little[..16]);
        assert_eq!(Order::Big.read32(&out, 16), Some(0x2000 - 0x1010));
        assert_eq!(out[20..], little[20..]);
        assert_eq!(output_flags::<Elf32Be>(&options), EF_ARM_BE8);
        assert_eq!(code_order::<Elf32Be>(&options), Order::Little);
        // `--be8` means nothing in a little-endian link.
        assert_eq!(output_flags::<Elf32Le>(&options), 0);
        // A static executable's `.plt` is IFUNC stubs only: all code.
        let mut stubs = plt();
        finish_plt::<Elf32Be>(&mut stubs, false, &options);
        assert_eq!(stubs, little);
    }
}
