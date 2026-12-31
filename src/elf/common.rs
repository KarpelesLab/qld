//! Common symbol allocation.
//!
//! A common symbol that wins resolution gets space at the end of `.bss`,
//! with the size of the largest tentative definition (resolution already
//! picked it) and the alignment its `st_value` gives. Symbols are laid out
//! in input order of their winning definitions, so the layout does not
//! depend on symbol IDs or threads.

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::args::SortCommon;
use crate::ids::{FileId, SymbolId};
use crate::symbols::{Definition, DefinitionKind, Resolution, SymbolFlags, SymbolTable, SymbolUse};

use super::inputs::ElfInput;
use super::refs::Refs;
use super::resolve::AUX_COMDAT;

/// Allocated common symbols.
#[derive(Debug, Default)]
pub struct Commons {
    /// `(symbol, offset in the common block)`, sorted by symbol.
    pub entries: Vec<(SymbolId, u64)>,
    /// Total size.
    pub size: u64,
    /// Largest alignment.
    pub align: u64,
}

impl Commons {
    /// Offset of `id` in the common block.
    #[must_use]
    pub fn offset(&self, id: SymbolId) -> Option<u64> {
        let at = self.entries.binary_search_by_key(&id, |(i, _)| *i).ok()?;
        self.entries.get(at).map(|(_, offset)| *offset)
    }
}

/// Turns the common symbols that won resolution into undefined ones, for
/// `--no-define-common`: the shared object being linked then refers to a
/// definition in another module. Every common symbol of a live file becomes
/// a reference.
///
/// Only after resolution: until then a common symbol is a definition as far
/// as archives are concerned (an archive member that also has it as a common
/// symbol is not extracted).
pub fn undefine<F: crate::elf::read::ElfFormat>(
    files: &mut [ElfInput<'_, F>],
    symbols: &SymbolTable<'_>,
    resolution: &Resolution<'_>,
) {
    let is_common = |use_: &SymbolUse| {
        matches!(
            use_,
            SymbolUse::Definition {
                kind: DefinitionKind::Common,
                ..
            }
        )
    };
    files.par_iter_mut().enumerate().for_each(|(index, file)| {
        let file_id = FileId::new(index);
        let Some(object) = file.object.as_mut().filter(|_| resolution.is_live(file_id)) else {
            return;
        };
        for (use_, &id) in object.uses.iter_mut().zip(resolution.symbol_ids(file_id)) {
            if is_common(use_) {
                *use_ = SymbolUse::Reference { weak: false };
                symbols.set_flags(id, SymbolFlags::REFERENCED);
            }
        }
    });
    symbols
        .ids()
        .collect::<Vec<_>>()
        .into_par_iter()
        .filter(|&id| symbols.definition_kind(id) == DefinitionKind::Common)
        .for_each(|id| symbols.replace_definition(id, &Definition::undefined()));
}

/// Lays out the common symbols that won resolution, in input order or, with
/// `--sort-common`, by alignment first.
#[must_use]
pub fn allocate<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    sort: Option<SortCommon>,
) -> Commons {
    let symbols = refs.symbols;
    let mut winners: Vec<(u64, u32, SymbolId, u64, u64)> = symbols
        .ids()
        .collect::<Vec<_>>()
        .into_par_iter()
        .filter_map(|id| {
            let def = symbols.definition(id);
            if def.kind != DefinitionKind::Common {
                return None;
            }
            let object = refs.files.get(def.file.index())?.object.as_ref()?;
            let index = (def.index as usize).checked_add(object.first_global)?;
            let raw = object.elf.symbols().get_raw(index)?;
            let align = raw.st_value.max(1);
            let align = if align.is_power_of_two() { align } else { 1 };
            Some((
                def.position.raw(),
                def.index,
                id,
                def.aux & !AUX_COMDAT,
                align,
            ))
        })
        .collect();
    winners.sort_unstable();
    if let Some(sort) = sort {
        // GNU ld (`lang_common`) goes through the powers of two up to 8,
        // and takes the rest together.
        winners.sort_by_key(|&(.., align)| {
            let power = align.trailing_zeros().min(4);
            match sort {
                SortCommon::Ascending => power,
                SortCommon::Descending => 4u32.saturating_sub(power),
            }
        });
    }
    let mut commons = Commons {
        entries: Vec::with_capacity(winners.len()),
        size: 0,
        align: 1,
    };
    for (_, _, id, size, align) in winners {
        let Some(offset) = commons
            .size
            .checked_add(align.wrapping_sub(1))
            .map(|v| v & !align.wrapping_sub(1))
        else {
            continue;
        };
        commons.size = offset.saturating_add(size);
        commons.align = commons.align.max(align);
        commons.entries.push((id, offset));
    }
    commons.entries.sort_unstable();
    commons
}
