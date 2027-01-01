//! Optional identical code folding for final links. Use the global atom
//! numbering as the shared ICF pass's section numbering. Keep aliases live
//! for symbol, export and pointer lookup, but place and relocate only the
//! chosen representative of each class.

#![deny(clippy::arithmetic_side_effects)]

use std::fmt::Write;

use hashbrown::HashMap;

use crate::args::{IcfMode, LinkOptions};
use crate::error::{Error, Result};
use crate::ids::SectionId;
use crate::macho::read::AtomKind;
use crate::macho::read::consts::{
    ARM64_RELOC_BRANCH26, S_REGULAR, SECTION_TYPE, X86_64_RELOC_BRANCH,
};
use crate::passes::{self, CsrBuilder, IcfInput, IcfReloc, IcfResult, IcfSection, IcfTarget};

use super::buf::{to_u64, to_usize};
use super::layout::{atom_location, is_consumed};
use super::reloc::{self, Place, Referent};
use super::scan::Synthetic;
use super::state::Link;
use super::unwind::{self, Entries};

const INELIGIBLE: IcfSection<'static> = IcfSection {
    contents: &[],
    key: 0,
    foldable: false,
    address_significant: false,
};

/// Require a single start and an identical compact unwind record. FDEs
/// and exception tables would need a separate equivalence comparison.
fn candidates<'a>(link: &Link<'a>, unwind: &Entries) -> Result<Vec<IcfSection<'a>>> {
    let mut sections = vec![INELIGIBLE; link.atom_count];
    let mut keys = HashMap::new();
    for file in 0..link.files.len() {
        let Some(object) = link.object(file) else {
            continue;
        };
        if !object.file.subsections_via_symbols() || object.file.data_in_code().len() != 0 {
            continue;
        }
        let Some((index, header)) = object.file.find_section(b"__TEXT", b"__text") else {
            continue;
        };
        if header.flags & SECTION_TYPE != S_REGULAR
            || !unwind::is_code(header.segname, header.sectname, header.flags)
        {
            continue;
        }
        let data = object.file.section_data(index)?;
        let Some(range) = object.atoms.section_range(index) else {
            continue;
        };
        for local in range {
            let id = link.atom_id(file, local);
            let Some(atom) = object.atoms.atoms().get(local) else {
                continue;
            };
            if atom.kind != AtomKind::Regular
                || atom.size == 0
                || !link.is_live(file, local)
                || link.objc.rewrite(id).is_some()
            {
                continue;
            }
            let Some(entry) = unwind
                .by_place
                .get(&(id, 0))
                .and_then(|&i| unwind.entries.get(i))
            else {
                continue;
            };
            if entry.lsda.is_some() || entry.fde.is_some() || entry.personality.is_some() {
                continue;
            }
            let Some(contents) = data.get(to_usize(atom.offset)..to_usize(atom.range().end)) else {
                continue;
            };
            let mut candidate = IcfSection {
                contents,
                foldable: true,
                ..INELIGIBLE
            };
            for &i in object.atoms.atom_symbols(local) {
                let symbol = object.file.symbols().get(i)?;
                if symbol.is_alt_entry()
                    || symbol.is_weak_def()
                    || symbol.is_symbol_resolver()
                    || symbol.is_referenced_dynamically()
                {
                    candidate.foldable = false;
                    break;
                }
                // Safe mode is conservative even for private externs: a
                // global definition can acquire another exported alias.
                candidate.address_significant |= symbol.is_external() || symbol.is_no_dead_strip();
            }
            let key = (header.flags, atom.align, entry.encoding, entry.length);
            let next = to_u64(keys.len());
            candidate.key = *keys.entry(key).or_insert(next);
            if let Some(slot) = sections.get_mut(id) {
                *slot = candidate;
            }
        }
    }
    for entry in &unwind.entries {
        if let Place::Atom { atom, offset } = entry.function
            && offset != 0
            && let Some(slot) = sections.get_mut(atom)
        {
            slot.foldable = false;
        }
    }
    Ok(sections)
}

/// Compare direct calls by destination class, so callers can fold even
/// when their callees have different names. Keep GOT, TLV, interposable
/// and other symbol-specific references distinct.
fn relocations(
    link: &Link<'_>,
    synthetic: &Synthetic,
    sections: &mut [IcfSection<'_>],
    safe: bool,
) -> Result<passes::Csr<IcfReloc>> {
    let mut builder = CsrBuilder::new(sections.len());
    let branch = if link.config.is_arm64() {
        ARM64_RELOC_BRANCH26
    } else {
        X86_64_RELOC_BRANCH
    };
    for file in 0..link.files.len() {
        let Some(object) = link.object(file) else {
            continue;
        };
        for (index, relocs) in object.relocations.iter().enumerate() {
            let Some(header) = object.file.sections().get(index) else {
                continue;
            };
            if relocs.is_empty() || is_consumed(header.segname, header.sectname, header.flags) {
                continue;
            }
            let data = object.file.section_data(index)?;
            for r in relocs {
                let id = link.atom_id(file, r.atom);
                let eligible = sections.get(id).is_some_and(|s| s.foldable);
                if !(eligible || safe && link.is_live(file, r.atom)) {
                    continue;
                }
                let d = reloc::decode(link, file, object, index, data, &r.relocation)?;
                let direct = d.r_type == branch && d.pcrel && d.subtrahend.is_none();
                let place = reloc::place(link, file, object, d.referent, d.addend)?;
                if safe && !direct {
                    if let Place::Atom { atom, .. } = place
                        && let Some(slot) = sections.get_mut(atom)
                    {
                        slot.address_significant = true;
                    }
                    if let Some(sub) = d.subtrahend
                        && let Place::Atom { atom, .. } = reloc::place(link, file, object, sub, 0)?
                        && let Some(slot) = sections.get_mut(atom)
                    {
                        slot.address_significant = true;
                    }
                }
                if !eligible {
                    continue;
                }
                let Some(atom) = object.atoms.atoms().get(r.atom) else {
                    continue;
                };
                let Some(slot) = sections.get_mut(id) else {
                    continue;
                };
                if d.subtrahend.is_some()
                    || d.auth.is_some()
                    || d.offset < atom.offset
                    || d.offset.saturating_add(1u64 << d.length) > atom.range().end
                {
                    slot.foldable = false;
                    continue;
                }
                let target = match (d.referent, place) {
                    (Referent::Global(sym), _)
                        if !direct || synthetic.weak_bound.get(sym.index()) == Some(&true) =>
                    {
                        IcfTarget::Symbol(sym)
                    }
                    (_, Place::Atom { atom, offset }) if direct => IcfTarget::Section {
                        section: SectionId::new(atom),
                        offset: offset as u64,
                    },
                    (Referent::Global(sym), _) => IcfTarget::Symbol(sym),
                    _ => {
                        slot.foldable = false;
                        continue;
                    }
                };
                builder.push(
                    id,
                    IcfReloc {
                        offset: d.offset.saturating_sub(atom.offset),
                        kind: u32::from(d.r_type)
                            | u32::from(d.length) << 8
                            | u32::from(d.pcrel) << 16,
                        addend: d.addend,
                        target,
                    },
                );
            }
        }
    }
    builder
        .build()
        .map_err(|e| Error::Limit(format!("Mach-O ICF relocations: {e}")))
}

fn describe(link: &Link<'_>, id: SectionId) -> (String, u64) {
    let (file, local) = atom_location(link, id.index());
    let Some(object) = link.object(file) else {
        return (String::new(), 0);
    };
    let name = object
        .atoms
        .atom_symbols(local)
        .iter()
        .filter_map(|&i| object.file.symbols().get(i).ok())
        .min_by_key(|s| {
            (
                !s.is_external(),
                matches!(s.name.first(), Some(b'l' | b'L')),
            )
        })
        .map_or(&[][..], |s| s.name);
    let size = object.atoms.atoms().get(local).map_or(0, |a| a.size);
    (
        format!(
            "{}({})",
            link.files
                .get(file)
                .map_or_else(String::new, |f| f.display()),
            String::from_utf8_lossy(name)
        ),
        size,
    )
}

pub(super) fn fold(
    link: &Link<'_>,
    options: &LinkOptions,
    synthetic: &Synthetic,
    unwind: &Entries,
    trace: &mut String,
) -> Result<Option<IcfResult>> {
    let mode = match options.icf {
        IcfMode::None => return Ok(None),
        IcfMode::All => passes::IcfMode::All,
        IcfMode::Safe => passes::IcfMode::Safe,
    };
    let mut sections = candidates(link, unwind)?;
    let relocs = relocations(link, synthetic, &mut sections, options.icf == IcfMode::Safe)?;
    let input = IcfInput::new(sections, relocs)
        .map_err(|e| Error::Internal(format!("Mach-O ICF input: {e}")))?;
    let result = passes::fold_identical(&input, mode);
    if options.print_icf_sections {
        let mut saved = 0u64;
        for group in result.report().groups() {
            let (name, _) = describe(link, group.kept);
            let _ = writeln!(trace, "selected function {name}");
            for &folded in group.folded {
                let (name, size) = describe(link, folded);
                saved = saved.saturating_add(size);
                let _ = writeln!(trace, "removing identical function {name}");
            }
        }
        let _ = writeln!(trace, "{saved} bytes of duplicate code removed");
    }
    Ok((result.num_folded() != 0).then_some(result))
}
