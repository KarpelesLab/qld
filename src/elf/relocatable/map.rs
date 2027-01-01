//! An ET_REL map adds the script's output section address to each offset.

use super::{Def, ElfFormat, Place, Plan, RelocatableInput, member_size};
use crate::elf::read::consts::{STT_FILE, STT_SECTION};
use crate::ids::SectionId;
use crate::output::map::Map;

/// Most symbols follow their input section. Linker-defined symbols and
/// allocated commons have only an output section to attach to.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Owner {
    Output(usize),
    Input(SectionId),
}

pub(super) fn render<'a, F: ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    plan: &Plan<'a>,
) -> String {
    let refs = &input.refs;
    let mut symbols = Vec::new();
    for global in &plan.globals {
        let Place::Out(out) = global.place else {
            continue;
        };
        let id = match refs.global_target(global.id, false).def {
            Def::Section { file, section, .. } => refs.sections.id(file, section),
            _ => None,
        };
        symbols.push((
            id.map_or(Owner::Output(out as usize), Owner::Input),
            global.value,
            refs.symbols.name(global.id).bytes(),
            false,
        ));
    }
    if input.options.print_map_locals {
        let context = plan.context(refs);
        for (file, input) in refs.files.iter().enumerate() {
            let Some(object) = &input.object else {
                continue;
            };
            for index in 1..object.first_global {
                let Ok(symbol) = object.elf.symbols().get(index) else {
                    continue;
                };
                if symbol.name.is_empty()
                    || symbol.name.starts_with(b".L")
                    || matches!(symbol.info & 0xf, STT_SECTION | STT_FILE)
                {
                    continue;
                }
                if let Some(Def::Section { section, value, .. }) =
                    refs.target(file, index).map(|t| t.def)
                    && let Some((_, base)) = context.placed(file, section)
                    && let Some(id) = refs.sections.id(file, section)
                {
                    let offset = base.wrapping_add(context.moved(file, section, value));
                    symbols.push((Owner::Input(id), offset, symbol.name, true));
                }
            }
        }
    }
    symbols.sort_unstable();
    let print_symbols = |map: &mut Map, owner, address: u64| {
        let start = symbols.partition_point(|&(s, ..)| s < owner);
        let end = symbols.partition_point(|&(s, ..)| s <= owner);
        for &(_, value, name, local) in symbols.get(start..end).unwrap_or_default() {
            map.symbol(address.wrapping_add(value), name, local);
        }
    };
    let mut map = Map::new();
    for (index, out) in plan.outs.iter().enumerate() {
        let address = out.address(input.script);
        map.section(
            address,
            out.size,
            out.align,
            format_args!(
                "{}{}",
                String::from_utf8_lossy(out.name_prefix),
                String::from_utf8_lossy(out.name)
            ),
        );
        print_symbols(&mut map, Owner::Output(index), address);
        for member in &out.members {
            let file = member.file as usize;
            let Some(input) = refs.files.get(file) else {
                continue;
            };
            let Some(section) = input
                .object
                .as_ref()
                .and_then(|o| o.section(member.section))
            else {
                continue;
            };
            let id = refs.sections.id(file, member.section);
            let size = member_size(plan.attributes.as_ref(), &plan.eh_edits, id, section);
            map.input(
                address.wrapping_add(member.offset),
                size,
                section.alignment(),
                format_args!(
                    "{}:({})",
                    input.display(),
                    String::from_utf8_lossy(section.name)
                ),
            );
            if let Some(id) = id {
                print_symbols(&mut map, Owner::Input(id), address);
            }
        }
    }
    if input.options.print_map_discarded {
        crate::elf::map::discarded(refs, &mut map);
    }
    map.finish()
}
