//! `--warn-backrefs`: archive members a linker that reads its inputs once,
//! in order, as GNU `ld` does, would not have extracted, because everything
//! that refers to them comes later on the command line.
//!
//! The warning is about the finished resolution, so it does not depend on
//! the order members were extracted in: a member is reported when no live
//! input of its own group or an earlier one refers to a symbol it defines.
//! As in lld, a symbol that a later input defines too is not reported
//! (`-ldef1 -lref -ldef2` links with GNU `ld`), and
//! `--warn-backrefs-exclude` patterns are matched with the member's name in
//! the message.

#![deny(clippy::arithmetic_side_effects)]

use hashbrown::HashSet;

use crate::args::LinkOptions;
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::ids::{FileId, SymbolId};
use crate::script::Pattern;
use crate::symbols::{InputPosition, Resolution, ResolveFile, SymbolTable, SymbolUse};

use super::inputs::Inputs;
use super::read::ElfFormat;

/// The first strong reference to a symbol: the group and position of the
/// input that has it, and its index.
type Reference = (usize, InputPosition, usize);

/// Emits the warnings, if `--warn-backrefs` asks for them.
pub fn warn<F: ElfFormat>(
    options: &LinkOptions,
    inputs: &Inputs<'_, F>,
    symbols: &SymbolTable<'_>,
    resolution: &Resolution<'_>,
    diagnostics: &dyn DiagnosticSink,
) {
    if !options.warn_backrefs {
        return;
    }
    let files = &inputs.files;
    let group = |position: InputPosition| {
        inputs
            .group_ends
            .partition_point(|&end| end < position.input())
    };
    let ids = |index: usize| resolution.symbol_ids(FileId::new(index));

    let mut references: Vec<Option<Reference>> = vec![None; symbols.len()];
    for file in resolution.live_files() {
        let Some(input) = files.get(file.index()) else {
            continue;
        };
        let found = (group(input.position), input.position, file.index());
        for (index, id) in ids(file.index()).iter().enumerate() {
            if input.symbol_use(index) == (SymbolUse::Reference { weak: false })
                && let Some(first) = references.get_mut(id.index())
                && first.is_none_or(|first| found < first)
            {
                *first = Some(found);
            }
        }
    }

    // The members only later inputs refer to, with each symbol that does.
    let mut found: Vec<(usize, SymbolId, Reference)> = Vec::new();
    for member in resolution.extracted().iter().flatten() {
        let Some(input) = files.get(member.index()) else {
            continue;
        };
        let referenced = || {
            ids(member.index())
                .iter()
                .filter(|&&id| symbols.definition_file(id) == Some(*member))
                .filter_map(|&id| Some((id, (*references.get(id.index())?)?)))
        };
        let own = group(input.position);
        if referenced().all(|(_, (from, _, _))| from > own) {
            found.extend(referenced().map(|(id, reference)| (member.index(), id, reference)));
        }
    }

    // Leave out what a later input defines as well.
    let names: HashSet<&[u8]> = found
        .iter()
        .map(|&(_, id, _)| symbols.name(id).bytes())
        .collect();
    let mut last_definition: hashbrown::HashMap<&[u8], usize> = hashbrown::HashMap::new();
    if !names.is_empty() {
        for (index, input) in files.iter().enumerate() {
            let own = group(input.position);
            let mut define = |name: &[u8]| {
                if let Some(&name) = names.get(name) {
                    let last = last_definition.entry(name).or_default();
                    *last = own.max(*last);
                }
            };
            input
                .lazy_names()
                .iter()
                .for_each(|name| define(name.bytes()));
            if resolution.is_live(FileId::new(index)) {
                for (index, name) in input.symbol_names().iter().enumerate() {
                    if matches!(input.symbol_use(index), SymbolUse::Definition { .. }) {
                        define(name.bytes());
                    }
                }
            }
        }
    }
    found.retain(|&(_, id, (from, _, _))| {
        last_definition
            .get(symbols.name(id).bytes())
            .is_none_or(|&last| last < from)
    });

    // One warning for a member: its first reference's.
    found.sort_unstable_by_key(|&(member, id, reference)| (member, reference, id));
    found.dedup_by_key(|&mut (member, _, _)| member);
    let excluded: Vec<Pattern> = options
        .warn_backrefs_exclude
        .iter()
        .map(|glob| Pattern::section(glob.as_bytes()))
        .collect();
    for (member, id, (_, position, from)) in found {
        let (Some(member), Some(from)) = (files.get(member), files.get(from)) else {
            continue;
        };
        let name = member.display();
        if excluded.iter().any(|glob| glob.matches(name.as_bytes())) {
            continue;
        }
        let symbol = crate::hints::display_symbol(symbols.name(id).bytes(), options.demangle);
        diagnostics.emit(
            Diagnostic::warning(format!(
                "backward reference detected: {symbol} in {} refers to {name}",
                from.display()
            ))
            .order(position.raw()),
        );
    }
}
