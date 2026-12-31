//! ld64 `-why_live`: print the symbol, followed by the referring atoms
//! along a shortest path back to an export, entry point or other root.

#![deny(clippy::arithmetic_side_effects)]

use std::fmt::Write as _;

use crate::ids::SectionId;
use crate::output::liveness::Selectors;
use crate::passes::ReferenceTree;

use super::state::Link;

fn owner(link: &Link<'_>, atom: SectionId) -> Option<(usize, usize)> {
    let file = link
        .atom_base
        .partition_point(|&base| base <= atom.as_u32())
        .checked_sub(1)?;
    let local = atom.as_u32().checked_sub(*link.atom_base.get(file)?)?;
    Some((file, local as usize))
}

/// Prefer a named symbol, then a local label, then the section and
/// offset for unnamed code, literals or unwind records.
fn label(link: &Link<'_>, file: usize, atom: usize) -> Option<String> {
    let object = link.object(file)?;
    let table = object.file.symbols();
    let mut local = None;
    for &index in object.atoms.atom_symbols(atom) {
        let Ok(symbol) = table.get(index) else {
            continue;
        };
        if symbol.is_stab() || symbol.name.is_empty() {
            continue;
        }
        if symbol.is_external() {
            return Some(String::from_utf8_lossy(symbol.name).into_owned());
        }
        local.get_or_insert(symbol.name);
    }
    if let Some(name) = local {
        return Some(String::from_utf8_lossy(name).into_owned());
    }
    let info = object.atoms.atoms().get(atom)?;
    let section = object.file.sections().get(info.section as usize)?;
    Some(format!(
        "{},{}+{:#x}",
        String::from_utf8_lossy(section.segname),
        String::from_utf8_lossy(section.sectname),
        info.offset
    ))
}

pub(super) fn render(
    text: &mut String,
    link: &Link<'_>,
    names: &[String],
    tree: &ReferenceTree,
    order: &[SectionId],
) {
    let selectors = Selectors::new(names);
    for &id in order {
        let Some((file, atom)) = owner(link, id) else {
            continue;
        };
        let Some(object) = link.object(file) else {
            continue;
        };
        let Some(input) = link.files.get(file) else {
            continue;
        };
        let table = object.file.symbols();
        for &index in object.atoms.atom_symbols(atom) {
            let Ok(symbol) = table.get(index) else {
                continue;
            };
            if symbol.is_stab() || symbol.name.is_empty() || !selectors.matches(symbol.name) {
                continue;
            }
            if symbol.is_external()
                && !object
                    .global_of_symbol
                    .get(index as usize)
                    .is_some_and(|&global| link.global_wins(file, global as usize))
            {
                continue;
            }
            let _ = writeln!(
                text,
                "{} from {}",
                String::from_utf8_lossy(symbol.name),
                input.display()
            );
            if let Some(chain) = tree.chain(id) {
                for (depth, &parent) in chain.iter().rev().enumerate().skip(1) {
                    let Some((file, atom)) = owner(link, parent) else {
                        break;
                    };
                    let Some(input) = link.files.get(file) else {
                        break;
                    };
                    let name = label(link, file, atom).unwrap_or_else(|| "<anonymous>".to_owned());
                    let indent = depth.saturating_mul(2);
                    let _ = writeln!(text, "{:indent$}{name} from {}", "", input.display());
                }
            }
        }
    }
}
