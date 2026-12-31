//! GNU-style maps for PE images and COFF partial links.

use super::inputs::CoffInput;
use super::layout::Piece;
use super::object::{RecordTarget, SectionKind};
use super::reloc::{Addresses, Value};
use crate::args::LinkOptions;
use crate::ids::FileId;
use crate::output::map::Map;
use crate::symbols::Resolution;

pub(super) fn cross_reference(
    files: &[CoffInput<'_>],
    symbols: &crate::symbols::SymbolTable<'_>,
    resolution: &Resolution<'_>,
    options: &LinkOptions,
) -> Option<String> {
    crate::output::cref::render(
        files,
        symbols,
        resolution,
        options,
        |file| (file.role != super::inputs::InputRole::Internal && !file.generated).then_some(true),
        CoffInput::display,
    )
}

/// Output section index, address (offset for -r), name, local binding.
pub(super) type Symbol<'a> = (usize, u64, &'a [u8], bool);

/// A section's symbols, in address order.
pub(super) fn print_symbols(map: &mut Map, symbols: &[Symbol<'_>], index: usize) {
    let start = symbols.partition_point(|&(s, ..)| s < index);
    let end = symbols.partition_point(|&(s, ..)| s <= index);
    for &(_, value, name, local) in symbols.get(start..end).unwrap_or_default() {
        map.symbol(value, name, local);
    }
}

/// Describe each input contribution using its archive-qualified name.
pub(super) fn member(
    map: &mut Map,
    inputs: &[CoffInput<'_>],
    (file, number): (usize, u32),
    address: u64,
    size: Option<u32>,
) {
    if let Some(input) = inputs.get(file)
        && let Some(section) = input.object().and_then(|o| o.section(number))
    {
        map.input(
            address,
            u64::from(size.unwrap_or(section.size)),
            u64::from(section.align),
            format_args!(
                "{}:({})",
                input.display(),
                String::from_utf8_lossy(&section.name)
            ),
        );
    }
}

pub(super) fn discarded(
    map: &mut Map,
    files: &[CoffInput<'_>],
    resolution: &Resolution<'_>,
    omitted: impl Fn(usize, u32) -> bool,
) {
    map.start_discarded();
    for (file, input) in files.iter().enumerate() {
        if !resolution.is_live(FileId::new(file)) {
            continue;
        }
        let Some(object) = input.object() else {
            continue;
        };
        for section in &object.sections {
            if section.kind == SectionKind::Regular
                && (!section.is_live() || omitted(file, section.number))
            {
                map.discarded(
                    u64::from(section.size),
                    u64::from(section.align),
                    format_args!(
                        "{}:({})",
                        input.display(),
                        String::from_utf8_lossy(&section.name)
                    ),
                );
            }
        }
    }
}

fn symbols<'a>(addresses: &Addresses<'_, 'a>, locals: bool) -> Vec<Symbol<'a>> {
    let mut symbols = Vec::new();
    let mut add = |value, name, local| {
        if let Some(Value::Address { rva, section }) = value {
            symbols.push((
                section as usize,
                addresses.image_base.wrapping_add(u64::from(rva)),
                name,
                local,
            ));
        }
    };
    for id in addresses.symbols.ids() {
        let name = addresses.symbols.name(id).bytes();
        if !addresses.is_dropped(id) && !name.starts_with(super::ec::EXIT_PREFIX) {
            add(addresses.value(id), name, false);
        }
    }
    if locals {
        for (file, input) in addresses.files.iter().enumerate() {
            let Some(parsed) = input.object() else {
                continue;
            };
            let Some(object) = &parsed.object else {
                continue;
            };
            if !addresses.resolution.is_live(FileId::new(file)) {
                continue;
            }
            for symbol in object.symbols().iter().flatten() {
                if !symbol.is_section_symbol()
                    && let Some(RecordTarget::Local { section, .. }) =
                        parsed.targets.get(symbol.index as usize)
                    && parsed.section(*section).is_some_and(|s| s.is_live())
                    && !addresses.is_discarded(file, *section)
                {
                    add(
                        addresses.record_value(file, symbol.index),
                        symbol.name,
                        true,
                    );
                }
            }
        }
    }
    symbols.sort_unstable();
    symbols
}

pub(super) fn render(addresses: &Addresses<'_, '_>, options: &LinkOptions) -> String {
    let mut map = Map::new();
    let symbols = symbols(addresses, options.print_map_locals);
    for (index, out) in addresses.layout.sections.iter().enumerate() {
        let base = addresses.image_base.wrapping_add(u64::from(out.rva));
        map.section(
            base,
            u64::from(out.virtual_size),
            u64::from(out.align),
            String::from_utf8_lossy(&out.name),
        );
        for chunk in &out.chunks {
            let at = base.wrapping_add(u64::from(chunk.offset));
            match &chunk.piece {
                Piece::Input { file, section } => member(
                    &mut map,
                    addresses.files,
                    (*file as usize, *section),
                    at,
                    Some(chunk.size),
                ),
                Piece::Generated(name) => map.input(
                    at,
                    u64::from(chunk.size),
                    1,
                    format_args!("<internal>:({})", String::from_utf8_lossy(name)),
                ),
                Piece::Thunks { .. } | Piece::EntryThunk { .. } => {
                    map.input(at, u64::from(chunk.size), 1, "<internal>:(thunk)")
                }
                Piece::Zero | Piece::Pattern(_) | Piece::Fill(_) => {}
            }
        }
        print_symbols(&mut map, &symbols, index);
    }
    if options.print_map_discarded {
        discarded(&mut map, addresses.files, addresses.resolution, |f, s| {
            addresses.is_discarded(f, s)
        });
    }
    map.finish()
}

/// Report cross-object relocations after import and alias resolution,
/// while the referring sections are still present.
pub(super) fn print_dependencies(
    files: &[CoffInput<'_>],
    symbols: &crate::symbols::SymbolTable<'_>,
    resolution: &Resolution<'_>,
    aliases: &hashbrown::HashMap<crate::ids::SymbolId, crate::ids::SymbolId>,
    options: &LinkOptions,
) {
    use super::object::GlobalKind;
    use crate::symbols::{DefinitionKind, ResolveFile};

    let names = files.iter().enumerate().map(|(index, file)| {
        (!file.generated && file.object().is_some() && resolution.is_live(FileId::new(index)))
            .then(|| file.display())
    });
    let mut report =
        crate::output::cref::Dependencies::new(|text| options.print_text(text), symbols, names);
    let target = |mut id, _| {
        for _ in 0..16 {
            let def = symbols.definition(id);
            if matches!(def.kind, DefinitionKind::Undefined | DefinitionKind::Lazy) {
                id = *aliases.get(&id)?;
                continue;
            }
            let file = def.file.index();
            let object = files.get(file)?.object()?;
            let section: Option<&[u8]> = match object.globals.get(def.index as usize)?.kind {
                GlobalKind::Defined { section, .. } => Some(&object.section(section)?.name),
                GlobalKind::Absolute(_) => None,
                GlobalKind::Common(_) => Some(b".common"),
                _ => return None,
            };
            return Some((file, section));
        }
        None
    };
    for index in resolution.live_files() {
        let Some(file) = files.get(index.index()).filter(|file| !file.generated) else {
            continue;
        };
        let Some(object) = file.object() else {
            continue;
        };
        let ids = resolution.symbol_ids(index);
        for section in object.sections.iter().filter(|s| s.is_live()) {
            let uses = super::gc::relocations(object, section).filter_map(|(_, _, record)| {
                let &RecordTarget::Global(slot) = object.targets.get(record as usize)? else {
                    return None;
                };
                Some((*ids.get(slot as usize)?, file.symbol_use(slot as usize)))
            });
            report.section(index.index(), Some(&section.name), uses, target);
        }
    }
    report.finish();
}
