//! References and definitions that disagree on whether a symbol is
//! thread-local.
//!
//! An object that declares `extern int errno;` reads `errno` at an ordinary
//! address, while the C library defines it with type `STT_TLS`, whose value
//! is an offset in the thread's block: whatever the linker makes of the
//! reference is wrong. The reverse is as bad. The assembler gives every
//! symbol it sees in a thread-local relocation the type `STT_TLS`, also
//! undefined ones, so the symbol types tell the two apart without looking
//! at relocations. GNU ld makes a mismatch an error, and configure scripts
//! rely on it to find out how to declare `errno`.

use rayon::prelude::*;

use super::inputs::ElfInput;
use super::resolve::definition_site;
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::elf::read::ElfFormat;
use crate::ids::{FileId, SymbolId};
use crate::symbols::{DefinitionKind, Resolution, SymbolFlags, SymbolTable, SymbolUse};

/// The indices of `file`'s thread-local names.
fn tls_names<'f, F: ElfFormat>(file: &'f ElfInput<'_, F>) -> &'f [u32] {
    match (&file.object, &file.shared) {
        (Some(object), _) => &object.tls,
        (None, Some(shared)) => &shared.tls,
        (None, None) => &[],
    }
}

/// Whether `symbols` binds `id` to a definition in an ELF file, which has a
/// type.
fn is_defined<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    symbols: &SymbolTable<'_>,
    id: SymbolId,
) -> bool {
    let def = symbols.definition(id);
    matches!(
        def.kind,
        DefinitionKind::Regular
            | DefinitionKind::Weak
            | DefinitionKind::Common
            | DefinitionKind::Shared
    ) && files
        .get(def.file.index())
        .is_some_and(|f| f.object.is_some() || f.shared.is_some())
}

/// Reports every reference from a live object to a symbol whose definition
/// is thread-local while the reference is not, or the other way around.
/// Returns the number of errors.
///
/// References of shared objects and of LTO IR, which has no symbol types,
/// are not looked at.
pub fn report<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    symbols: &SymbolTable<'_>,
    resolution: &Resolution<'_>,
    demangle: bool,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let referenced = SymbolFlags::REFERENCED | SymbolFlags::WEAK_REFERENCED;
    // One bit per symbol: something refers to it, and its definition is
    // thread-local.
    let mut defined_tls: Vec<u64> = Vec::new();
    let place = |id: SymbolId| (id.index() / 64, 1u64 << (id.index() % 64));
    let is_tls = |bits: &[u64], id: SymbolId| {
        let (word, bit) = place(id);
        bits.get(word).is_some_and(|w| w & bit != 0)
    };
    for (index, file) in files.iter().enumerate() {
        let file_id = FileId::new(index);
        let names = tls_names(file);
        if names.is_empty() || !resolution.is_live(file_id) {
            continue;
        }
        let ids = resolution.symbol_ids(file_id);
        for &local in names {
            let Some(&id) = ids.get(local as usize) else {
                continue;
            };
            let def = symbols.definition(id);
            // The C library defines thread-local symbols in every link, but
            // few programs refer to one: without a reference there is
            // nothing to compare, and the walk over every object's symbols
            // below is not needed.
            if symbols.flags(id).intersects(referenced)
                && is_defined(files, symbols, id)
                && def.file == file_id
                && def.index == local
            {
                let (word, bit) = place(id);
                if defined_tls.len() <= word {
                    defined_tls.resize(word.saturating_add(1), 0);
                }
                if let Some(word) = defined_tls.get_mut(word) {
                    *word |= bit;
                }
            }
        }
    }

    let mismatches: Vec<(usize, SymbolId, bool)> = files
        .par_iter()
        .enumerate()
        .flat_map_iter(|(index, file)| {
            let file_id = FileId::new(index);
            let object = file.object.as_ref().filter(|_| resolution.is_live(file_id));
            let refers = |local: usize| {
                object.is_some_and(|object| {
                    matches!(object.uses.get(local), Some(SymbolUse::Reference { .. }))
                })
            };
            let ids = object.map_or(&[][..], |_| resolution.symbol_ids(file_id));
            let tls = object.map_or(&[][..], |object| object.tls.as_slice());
            let mut found = Vec::new();
            for &local in tls {
                if let Some(&id) = ids.get(local as usize)
                    && refers(local as usize)
                    && is_defined(files, symbols, id)
                    && !is_tls(&defined_tls, id)
                {
                    found.push((index, id, true));
                }
            }
            if !defined_tls.is_empty() {
                for (local, &id) in ids.iter().enumerate() {
                    if is_tls(&defined_tls, id)
                        && refers(local)
                        && u32::try_from(local).is_ok_and(|l| tls.binary_search(&l).is_err())
                    {
                        found.push((index, id, false));
                    }
                }
            }
            found
        })
        .collect();

    for &(index, id, tls_reference) in &mismatches {
        let def = symbols.definition(id);
        let name = crate::hints::display_symbol(symbols.name(id).bytes(), demangle);
        let from = files.get(index).map_or_else(String::new, ElfInput::display);
        let site = definition_site(files, &def);
        let (reference, definition) = if tls_reference {
            ("TLS", "non-TLS")
        } else {
            ("non-TLS", "TLS")
        };
        diagnostics.emit(
            Diagnostic::error(format!(
                "{name}: {definition} definition in {site} mismatches {reference} reference in {from}"
            ))
            .order(u64::try_from(index).unwrap_or(u64::MAX)),
        );
    }
    mismatches.len()
}
