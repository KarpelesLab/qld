//! Common symbol allocation.
//!
//! A winning common symbol gets space at the end of `.bss` or, for TLS, `.tbss`,
//! with the size of the largest tentative definition (resolution already
//! picked it) and the largest alignment any live declaration needs.
//! Symbols are laid out
//! in input order of their winning definitions, so the layout does not
//! depend on symbol IDs or threads.

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::args::SortCommon;
use crate::ids::{FileId, SymbolId};
use crate::symbols::{Definition, DefinitionKind, Resolution, SymbolFlags, SymbolTable, SymbolUse};

use super::inputs::ElfInput;
use super::layout::{Layout, Member};
use super::read::consts::{SHN_ABS, STT_OBJECT, STT_TLS};
use super::refs::Refs;
use super::resolve::AUX_COMDAT;
use super::rules::Synthetic;

/// Allocated common symbols.
#[derive(Debug, Default)]
pub struct Commons {
    /// `(symbol, offset in the common block)`, sorted by symbol.
    pub entries: Vec<(SymbolId, u64)>,
    /// Total size of the ordinary block.
    pub size: u64,
    /// Largest alignment in the ordinary block.
    pub align: u64,
    /// IDs whose offsets are relative to the TLS block, sorted.
    pub tls: Vec<SymbolId>,
    /// Size of the TLS block.
    pub tls_size: u64,
    /// Largest alignment in the TLS block.
    pub tls_align: u64,
}

impl Commons {
    /// Whether a common symbol requires thread-local storage.
    pub(super) fn is_tls(&self, id: SymbolId) -> bool {
        self.tls.binary_search(&id).is_ok()
    }

    /// Find both section indices once per symbol table. A NOBITS TLS
    /// section can share its address with an ordinary section, so a
    /// lookup by symbol value alone would be ambiguous.
    pub(super) fn symbol_info(&self, layout: &Layout<'_>) -> impl Fn(SymbolId) -> (u8, u16) + '_ {
        let section = |kind, present: bool| {
            if !present {
                return SHN_ABS;
            }
            layout
                .sections
                .iter()
                .position(|s| {
                    s.members
                        .iter()
                        .rev()
                        .any(|m| m.member == Member::Synthetic(kind))
                })
                .and_then(|i| u16::try_from(i.saturating_add(1)).ok())
                .unwrap_or(SHN_ABS)
        };
        let ordinary = section(Synthetic::Common, self.entries.len() > self.tls.len());
        let tls = section(Synthetic::TlsCommon, !self.tls.is_empty());
        move |id| {
            if self.is_tls(id) {
                (STT_TLS, tls)
            } else {
                (STT_OBJECT, ordinary)
            }
        }
    }

    /// Offset of `id` in its common block.
    #[must_use]
    pub fn offset(&self, id: SymbolId) -> Option<u64> {
        let at = self.entries.binary_search_by_key(&id, |(i, _)| *i).ok()?;
        self.entries.get(at).map(|(_, offset)| *offset)
    }
}

/// The ELF parser records TLS symbol indices relative to the first global.
pub(super) fn is_tls<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    def: &Definition,
) -> bool {
    refs.files
        .get(def.file.index())
        .and_then(|f| f.object.as_ref())
        .is_some_and(|o| o.tls.binary_search(&def.index).is_ok())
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

/// Maximum alignment across *all* live common declarations, independent
/// of the size winner. Most files have none, so skip their symbol tables.
pub(crate) fn alignments<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
) -> hashbrown::HashMap<SymbolId, u64, foldhash::fast::FixedState> {
    let mut alignments = hashbrown::HashMap::with_hasher(foldhash::fast::FixedState::default());
    for (index, file) in refs.files.iter().enumerate() {
        let file = match file.object.as_ref() {
            Some(object) if object.has_common => object,
            _ => continue,
        };
        let id = FileId::new(index);
        if !refs.resolution.is_live(id) {
            continue;
        }
        let ids = refs.resolution.symbol_ids(id);
        let table = file.elf.symbols();
        for (local, (use_, &symbol)) in file.uses.iter().zip(ids).enumerate() {
            if !matches!(
                use_,
                SymbolUse::Definition {
                    kind: DefinitionKind::Common,
                    ..
                }
            ) {
                continue;
            }
            let Some(raw) = local
                .checked_add(file.first_global)
                .and_then(|i| table.get_raw(i))
            else {
                continue;
            };
            let align = if raw.st_value.is_power_of_two() {
                raw.st_value
            } else {
                1
            };
            let max = alignments.entry(symbol).or_insert(1u64);
            *max = (*max).max(align);
        }
    }
    alignments
}

/// Lays out the common symbols that won resolution, in input order or, with
/// `--sort-common`, by alignment first.
#[must_use]
pub fn allocate<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    sort: Option<SortCommon>,
    gc: bool,
) -> Commons {
    let symbols = refs.symbols;
    let mut winners: Vec<_> = alignments(refs)
        .into_iter()
        .filter_map(|(id, align)| {
            let def = symbols.definition(id);
            if def.kind != DefinitionKind::Common
                || (gc && !symbols.flags(id).contains(super::scan::REF_LIVE))
            {
                return None;
            }
            Some((
                def.position.raw(),
                def.index,
                id,
                def.aux & !AUX_COMDAT,
                is_tls(refs, &def),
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
        align: 1,
        tls_align: 1,
        ..Commons::default()
    };
    for (_, _, id, size, tls, align) in winners {
        let (total, max_align) = if tls {
            (&mut commons.tls_size, &mut commons.tls_align)
        } else {
            (&mut commons.size, &mut commons.align)
        };
        let Some(offset) = total
            .checked_add(align.wrapping_sub(1))
            .map(|v| v & !align.wrapping_sub(1))
        else {
            continue;
        };
        *total = offset.saturating_add(size);
        *max_align = (*max_align).max(align);
        if tls {
            commons.tls.push(id);
        }
        commons.entries.push((id, offset));
    }
    commons.entries.sort_unstable();
    commons.tls.sort_unstable();
    commons
}
