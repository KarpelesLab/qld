//! GNU-style symbol cross-reference tables, shared by ELF and COFF.

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;
use std::fmt::Write as _;

use crate::args::LinkOptions;
use crate::ids::SymbolId;
use crate::symbols::{DefinitionKind, Resolution, ResolveFile, SymbolTable, SymbolUse};

/// Width of the symbol column of the cross-reference table.
const CREF_COLUMN: usize = 50;

/// The input selector skips internal files and marks regular objects.
/// Omit symbols mentioned only in shared libraries.
pub(crate) fn render<'a, F: ResolveFile<'a>>(
    files: &[F],
    symbols: &SymbolTable<'_>,
    resolution: &Resolution<'_>,
    options: &LinkOptions,
    regular: impl Fn(&F) -> Option<bool>,
    display: impl Fn(&F) -> String,
) -> Option<String> {
    if !options.cref {
        return None;
    }
    // (symbol, file) for every mention.
    let mut mentions: Vec<(SymbolId, usize, bool)> = resolution
        .live_files()
        .filter_map(|id| {
            let file = files.get(id.index())?;
            Some((id, file, regular(file)?))
        })
        .collect::<Vec<_>>()
        .into_par_iter()
        .flat_map_iter(|(id, file, regular)| {
            resolution
                .symbol_ids(id)
                .iter()
                .enumerate()
                .filter(move |&(local, _)| {
                    matches!(
                        file.symbol_use(local),
                        SymbolUse::Reference { .. } | SymbolUse::Definition { .. }
                    )
                })
                .map(move |(_, &symbol)| (symbol, id.index(), regular))
        })
        .collect();
    mentions.par_sort_unstable();
    mentions.dedup_by_key(|(id, file, _)| (*id, *file));

    let mut rows: Vec<(&[u8], SymbolId, Vec<usize>)> = mentions
        .chunk_by(|a, b| a.0 == b.0)
        .filter(|group| group.iter().any(|&(_, _, regular)| regular))
        .filter_map(|group| {
            let id = group.first()?.0;
            let name = symbols.name(id);
            if name.version().is_some() {
                return None;
            }
            let definer = symbols.definition(id);
            let defined = !matches!(
                definer.kind,
                DefinitionKind::Undefined | DefinitionKind::Lazy
            );
            let mut list: Vec<usize> = Vec::with_capacity(group.len());
            if defined && group.iter().any(|&(_, f, _)| f == definer.file.index()) {
                list.push(definer.file.index());
            }
            list.extend(
                group
                    .iter()
                    .map(|&(_, f, _)| f)
                    .filter(|&f| !(defined && f == definer.file.index())),
            );
            Some((name.bytes(), id, list))
        })
        .collect();
    rows.par_sort_unstable_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(&b.1)));

    // Format each input name once even if thousands of symbols name it.
    let names: Vec<_> = files.iter().map(|_| std::cell::OnceCell::new()).collect();
    let mut text = String::from("\nCross Reference Table\n\nSymbol");
    text.push_str(&" ".repeat(CREF_COLUMN.saturating_sub(6)));
    text.push_str("File\n");
    for (name, _, list) in rows {
        let name = String::from_utf8_lossy(name);
        for (position, file) in list.iter().enumerate() {
            let Some((slot, input)) = names.get(*file).zip(files.get(*file)) else {
                continue;
            };
            let display = slot.get_or_init(|| display(input));
            if position == 0 {
                text.push_str(&name);
                if name.len() >= CREF_COLUMN {
                    text.push('\n');
                    text.push_str(&" ".repeat(CREF_COLUMN));
                } else {
                    text.push_str(&" ".repeat(CREF_COLUMN.saturating_sub(name.len())));
                }
            } else {
                text.push_str(&" ".repeat(CREF_COLUMN));
            }
            let _ = writeln!(text, "{display}");
        }
    }
    Some(text)
}
