//! Link maps in ld64's text format. Addresses come from the same atom
//! layout as relocations, so stripped images still have a useful map.

use std::fmt::Write as _;

use super::buf::to_u64;
use super::layout::{Layout, SectionKind};
use super::scan::Synthetic;
use super::state::{Link, SymbolDef};
use crate::args::LinkOptions;

#[derive(PartialOrd, Ord, PartialEq, Eq)]
struct Entry<'a> {
    address: u64,
    file: usize,
    name: &'a [u8],
    size: u64,
    prefix: &'static str,
}

/// The symbols of one object, with sizes bounded by the next symbol in
/// the atom or the end of the atom. As in ld64.lld, only the last alias
/// at one address accounts for its bytes.
fn object_symbols<'a>(
    link: &Link<'a>,
    layout: &Layout,
    file: usize,
    ordinal: usize,
    live: &mut Vec<Entry<'a>>,
    dead: &mut Vec<Entry<'a>>,
) {
    let Some(object) = link.object(file) else {
        return;
    };
    let table = object.file.symbols();
    for (atom, info) in object.atoms.atoms().iter().enumerate() {
        let Some(header) = object.file.sections().get(info.section as usize) else {
            continue;
        };
        let start = header.addr.saturating_add(info.offset);
        let base = layout.atom_address(link.atom_id(file, atom));
        let mut end = info.size;
        for &index in object.atoms.atom_symbols(atom).iter().rev() {
            let Ok(symbol) = table.get(index) else {
                continue;
            };
            if symbol.name.is_empty() || symbol.is_stab() {
                continue;
            }
            if symbol.is_external() {
                let Some(&global) = object.global_of_symbol.get(index as usize) else {
                    continue;
                };
                if !link.global_wins(file, global as usize) {
                    continue;
                }
            } else if matches!(symbol.name.first(), Some(b'l' | b'L')) {
                continue;
            }
            let offset = symbol.n_value.saturating_sub(start);
            let entry = Entry {
                address: base.unwrap_or_default().saturating_add(offset),
                file: ordinal,
                name: symbol.name,
                size: end.saturating_sub(offset),
                prefix: "",
            };
            end = offset;
            if base.is_some() {
                live.push(entry);
            } else if link.config.dead_strip && !link.is_live(file, atom) {
                dead.push(entry);
            }
        }
    }
}

fn synthetic_symbols<'a>(
    link: &Link<'a>,
    layout: &Layout,
    synthetic: &Synthetic,
    ordinals: &[usize],
    live: &mut Vec<Entry<'a>>,
) {
    if let Some(common) = layout.find(SectionKind::Common) {
        for (&id, &offset) in synthetic.commons.iter().zip(&layout.common_offset) {
            if let Some(SymbolDef::Common { file, size, .. }) = link.defs.get(id.index()) {
                live.push(Entry {
                    address: common.addr.saturating_add(offset),
                    file: ordinals.get(*file as usize).copied().unwrap_or(0),
                    name: link.symbols.name(id).bytes(),
                    size: *size,
                    prefix: "",
                });
            }
        }
    }
    let word = link.config.word_size();
    for (kind, ids, size, prefix) in [
        (
            SectionKind::Stubs,
            &synthetic.stubs,
            link.config.stub_size(),
            "stub for: ",
        ),
        (
            SectionKind::Got,
            &synthetic.got,
            word,
            "non-lazy-pointer to: ",
        ),
        (
            SectionKind::LazyPointers,
            &synthetic.lazy,
            word,
            "lazy-pointer to: ",
        ),
        (
            SectionKind::ThreadPtrs,
            &synthetic.thread_ptrs,
            word,
            "thread-local-pointer to: ",
        ),
        (
            SectionKind::AuthGot,
            &synthetic.auth_got,
            word,
            "authenticated-pointer to: ",
        ),
    ] {
        if let Some(section) = layout.find(kind) {
            for (index, &id) in ids.iter().enumerate() {
                live.push(Entry {
                    address: section
                        .addr
                        .saturating_add(to_u64(index).saturating_mul(size)),
                    file: 0,
                    name: link.symbols.name(id).bytes(),
                    size,
                    prefix,
                });
            }
        }
    }
}

pub(super) fn render(
    out: &mut String,
    options: &LinkOptions,
    link: &Link<'_>,
    layout: &Layout,
    synthetic: Option<&Synthetic>,
) {
    if let Some(report) = &options.report {
        report.sections(layout.sections.iter().map(|s| crate::args::LinkSection {
            name: s.sectname.clone(),
            address: s.addr,
            size: s.size,
            alignment: 1u64.checked_shl(s.align).unwrap_or(1),
            segment: Some(s.segname.clone()),
            arch: Some(link.config.arch),
        }));
    }
    if options.map_file.is_none() && !options.print_map {
        return;
    }
    let _ = writeln!(out, "# Path: {}", options.output_path().display());
    let _ = writeln!(
        out,
        "# Arch: {}",
        link.config.arch.name().unwrap_or("unknown")
    );
    out.push_str("# Object files:\n[  0] linker synthesized\n");
    let mut live = Vec::new();
    let mut dead = Vec::new();
    let mut ordinals = vec![0; link.files.len()];
    let mut ordinal = 0usize;
    for (file, (input, slot)) in link.files.iter().zip(&mut ordinals).enumerate() {
        if link.object(file).is_none() {
            continue;
        }
        ordinal = ordinal.saturating_add(1);
        *slot = ordinal;
        let _ = writeln!(out, "[{ordinal:>3}] {}", input.display());
        object_symbols(link, layout, file, ordinal, &mut live, &mut dead);
    }
    if let Some(synthetic) = synthetic {
        synthetic_symbols(link, layout, synthetic, &ordinals, &mut live);
    }

    out.push_str("# Sections:\n# Address\tSize    \tSegment\tSection\n");
    for section in &layout.sections {
        let _ = writeln!(
            out,
            "0x{:08X}\t0x{:08X}\t{}\t{}",
            section.addr,
            section.size,
            String::from_utf8_lossy(&section.segname),
            String::from_utf8_lossy(&section.sectname)
        );
    }
    out.push_str("# Symbols:\n# Address\tSize    \tFile  Name\n");
    live.sort_unstable();
    for entry in live {
        let _ = writeln!(
            out,
            "0x{:08X}\t0x{:08X}\t[{:>3}] {}{}",
            entry.address,
            entry.size,
            entry.file,
            entry.prefix,
            String::from_utf8_lossy(entry.name)
        );
    }
    if !dead.is_empty() {
        out.push_str("# Dead Stripped Symbols:\n#        \tSize    \tFile  Name\n");
        for entry in dead {
            let _ = writeln!(
                out,
                "<<dead>>\t0x{:08X}\t[{:>3}] {}",
                entry.size,
                entry.file,
                String::from_utf8_lossy(entry.name)
            );
        }
    }
}

/// Render a table for each architecture, including a dylib only for
/// symbols that at least one input object mentions.
pub(super) fn cross_reference(text: &mut String, options: &LinkOptions, link: &Link<'_>) {
    use super::inputs::InputKind;

    let table = crate::output::cref::render(
        &link.files,
        &link.symbols,
        &link.resolution,
        options,
        |file| match file.kind {
            InputKind::Internal => None,
            InputKind::Object => Some(true),
            InputKind::Dylib(_) => Some(false),
        },
        |file| match file.kind {
            InputKind::Dylib(index) => link
                .dylibs
                .get(index)
                .map_or_else(|| file.display(), |lib| lib.path.display().to_string()),
            _ => file.display(),
        },
    );
    if let Some(table) = table {
        let _ = writeln!(
            text,
            "# Arch: {}",
            link.config.arch.name().unwrap_or("unknown")
        );
        text.push_str(&table);
    }
}

/// Print dependencies into this slice's trace so that parallel universal
/// links keep the command line's architecture order.
pub(super) fn print_dependencies(text: &mut String, link: &Link<'_>) {
    use super::read::RelocationTarget;
    use crate::ids::FileId;

    let _ = writeln!(
        text,
        "# architecture {}",
        link.config.arch.name().unwrap_or("unknown")
    );
    let names = link
        .files
        .iter()
        .enumerate()
        .map(|(index, file)| link.object(index).map(|_| file.display()))
        .chain(
            link.dylibs
                .iter()
                .map(|lib| Some(lib.path.display().to_string())),
        );
    let mut report =
        crate::output::cref::Dependencies::new(|chunk| text.push_str(chunk), &link.symbols, names);
    // Section names alone are ambiguous in Mach-O. Format each input
    // section's segment and name once, even for many references to it.
    let sections: Vec<Vec<Vec<u8>>> = (0..link.files.len())
        .map(|file| {
            link.object(file)
                .into_iter()
                .flat_map(|object| object.file.sections())
                .map(|section| [section.segname, b",", section.sectname].concat())
                .collect()
        })
        .collect();
    let target = |id, _| {
        let id = link.follow(id);
        match *link.defs.get(id.index())? {
            SymbolDef::Object { file, symbol } => {
                let file = file as usize;
                let object = link.object(file)?;
                let section = object
                    .atoms
                    .symbol_atom(symbol)
                    .and_then(|atom| object.atoms.atoms().get(atom))
                    .and_then(|info| sections.get(file)?.get(info.section as usize));
                Some((file, section.map(Vec::as_slice)))
            }
            SymbolDef::Common { file, .. } => Some((file as usize, Some(&b"__DATA,__common"[..]))),
            SymbolDef::Dylib { dylib, .. } => {
                Some((link.files.len().checked_add(dylib as usize)?, None))
            }
            _ => None,
        }
    };
    for (file, names) in sections.iter().enumerate() {
        let Some(object) = link.object(file) else {
            continue;
        };
        let ids = link.resolution.symbol_ids(FileId::new(file));
        for (name, relocations) in names.iter().zip(&object.relocations) {
            if relocations.is_empty() {
                continue;
            }
            let uses = relocations
                .iter()
                .flat_map(|entry| {
                    let r = &entry.relocation;
                    r.subtractor.into_iter().chain([r.relocation]).chain(r.pair)
                })
                .filter_map(|rel| {
                    let RelocationTarget::Symbol(index) = rel.target else {
                        return None;
                    };
                    let slot = *object.global_of_symbol.get(index as usize)? as usize;
                    Some((*ids.get(slot)?, *object.uses.get(slot)?))
                });
            report.section(file, Some(name), uses, target);
        }
    }
    report.finish();
}
