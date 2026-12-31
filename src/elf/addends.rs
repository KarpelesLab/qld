//! What the places of dynamic relocations hold in the file, for
//! `--apply-dynamic-relocs` and `--no-apply-dynamic-relocs`.
//!
//! With `Elf_Rela` relocations the dynamic linker does not read the place.
//! By default qld leaves the link-time address in the place of a relative
//! relocation and zero in the others, as GNU ld does.
//! `--apply-dynamic-relocs` writes every addend into its place, for a
//! loader that reads it there; `--no-apply-dynamic-relocs` writes zeros
//! everywhere, which compresses better. Both are done on the finished
//! output, chunk by chunk, so a link without either option pays nothing.
//! Places that `.relr.dyn` lists and those of `Elf_Rel` relocations always
//! hold the addend.

use crate::elf::read::{ElfFormat, RawRecord};
use crate::output::ChunkRange;

use super::arch::DynKind;
use super::write::{WriteInput, collect_dyn_relocs};

/// The words to write into the output, sorted by file offset.
pub(super) struct PlaceValues {
    /// File offset and value.
    words: Vec<(u64, u64)>,
}

impl PlaceValues {
    /// The words `--apply-dynamic-relocs` or `--no-apply-dynamic-relocs`
    /// asks for; `None` without either.
    pub(super) fn new<F: ElfFormat>(input: &WriteInput<'_, '_, '_, F>) -> Option<Self> {
        let apply = input.options.apply_dynamic_relocs;
        let synth = input.addresses.synth;
        let arch = synth.arch;
        if !apply && !input.options.no_apply_dynamic_relocs || arch.uses_rel() {
            return None;
        }
        // Loaded sections that are in the file: address, end, file offset.
        let mut sections: Vec<(u64, u64, u64)> = input
            .addresses
            .layout
            .sections
            .iter()
            .filter(|s| s.has_file_bytes() && s.addr != 0 && s.size != 0)
            .map(|s| (s.addr, s.addr.saturating_add(s.size), s.offset))
            .collect();
        sections.sort_unstable();
        let offset_of = |address: u64| {
            let after = sections.partition_point(|&(start, ..)| start <= address);
            let &(start, end, offset) = sections.get(after.checked_sub(1)?)?;
            (address < end).then(|| offset.saturating_add(address.wrapping_sub(start)))
        };
        let relative = arch.dyn_reloc(DynKind::Relative);
        let copy = arch.dyn_reloc(DynKind::Copy);
        let descriptor = arch.dyn_reloc(DynKind::TlsDesc);
        let word = arch.kind().word_size();
        let mut words: Vec<(u64, u64)> =
            collect_dyn_relocs(input.addresses, &input.context, input.dynamic, input.scan)
                .into_iter()
                .filter(|reloc| !(synth.relr && reloc.packable) && reloc.r_type != copy)
                .filter_map(|reloc| {
                    if !apply {
                        return (reloc.r_type == relative)
                            .then(|| Some((offset_of(reloc.offset)?, 0)))?;
                    }
                    // The addend belongs to the argument of a TLS
                    // descriptor, its second word.
                    let second = reloc.r_type == descriptor && !arch.tlsdesc_argument_first();
                    let place = reloc.offset.wrapping_add(if second { word } else { 0 });
                    Some((offset_of(place)?, reloc.addend as u64))
                })
                .collect();
        words.sort_unstable();
        Some(Self { words })
    }

    /// Writes the words that lie in `range` into its contents, `out`.
    pub(super) fn apply<F: ElfFormat>(&self, range: ChunkRange, out: &mut [u8]) {
        let first = self.words.partition_point(|&(at, _)| at < range.offset);
        for &(at, value) in self.words.get(first..).unwrap_or_default() {
            let within = at.saturating_sub(range.offset);
            if within >= range.size {
                break;
            }
            let value = F::encode_word(value);
            let bytes = value.as_bytes();
            if let Some(slot) = usize::try_from(within)
                .ok()
                .and_then(|start| out.get_mut(start..start.checked_add(bytes.len())?))
            {
                slot.copy_from_slice(bytes);
            }
        }
    }
}
