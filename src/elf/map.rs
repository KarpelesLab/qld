//! Link maps (`-Map`, `-M`).
//!
//! The format is lld's: one line per output section, per input section, and
//! per global symbol defined in it, with address, size and alignment
//! columns:
//!
//! ```text
//!              VMA     Size Align Out     In      Symbol
//!           401000       a0    16 .text
//!           401000       20     1         start.o:(.text)
//!           401000        0     0                 _start
//! ```

#![deny(clippy::arithmetic_side_effects)]

use std::fmt::Write as _;

use crate::args::LinkOptions;
use crate::error::{Error, Result};
use crate::ids::SectionId;

use super::layout::{Member, Trailer};
use super::object::SectionKind;
use super::read::consts::{STT_FILE, STT_SECTION};
use super::refs::Def;
use super::symtab::SymtabPlan;
use super::values::Addresses;

/// Renders the link map.
#[must_use]
pub fn render<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    plan: &SymtabPlan,
    options: &LinkOptions,
) -> String {
    let refs = &addresses.refs;
    let layout = addresses.layout;

    // Global symbols by defining section.
    let mut symbols: Vec<(SectionId, u64, &[u8], bool)> = plan
        .globals
        .iter()
        .chain(&plan.hidden)
        .filter_map(|&id| {
            let target = refs.global_target(id, true);
            let Def::Section { file, section, .. } = target.def else {
                return None;
            };
            let section = refs.sections.id(file, section)?;
            let address = addresses.globals.get(id.index()).copied()?;
            Some((section, address, refs.symbols.name(id).bytes(), false))
        })
        .collect();
    if options.print_map_locals {
        locals(addresses, &mut symbols);
    }
    symbols.sort_unstable();

    let mut text = String::new();
    let _ = writeln!(
        text,
        "{:>16} {:>8} {:>5} Out     In      Symbol",
        "VMA", "Size", "Align"
    );
    for section in &layout.sections {
        if section.trailer != Trailer::None && section.trailer != Trailer::Shstrtab {
            continue;
        }
        let _ = writeln!(
            text,
            "{:>16x} {:>8x} {:>5} {}",
            section.addr,
            section.size,
            section.align,
            String::from_utf8_lossy(section.name)
        );
        for placed in &section.members {
            let address = section.addr.saturating_add(placed.offset);
            let what = match placed.member {
                Member::Input(id) => describe(addresses, id),
                Member::Merge(_) => "<merged sections>".to_string(),
                Member::Synthetic(kind) => format!("<internal>:({kind:?})"),
                Member::TocGot(group) => format!("<internal>:(Got, TOC group {group})"),
            };
            let _ = writeln!(
                text,
                "{:>16x} {:>8x} {:>5}         {what}",
                address, placed.size, 1
            );
            if let Member::Input(id) = placed.member {
                let start = symbols.partition_point(|(s, ..)| *s < id);
                let end = symbols.partition_point(|(s, ..)| *s <= id);
                for &(_, value, name, local) in symbols.get(start..end).unwrap_or_default() {
                    let _ = writeln!(
                        text,
                        "{:>16x} {:>8x} {:>5}                 {}{}",
                        value,
                        0,
                        0,
                        if local { "(local) " } else { "" },
                        String::from_utf8_lossy(name)
                    );
                }
            }
        }
    }
    if options.print_map_discarded {
        discarded(addresses, &mut text);
    }
    text
}

/// `--print-map-locals`: the local symbols of live sections, but not those
/// of merged ones, which the map does not list one by one. Names an
/// assembler leaves out of its objects (`.L…`) are left out, as in GNU ld.
fn locals<'a, F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, 'a, F>,
    symbols: &mut Vec<(SectionId, u64, &'a [u8], bool)>,
) {
    let refs = &addresses.refs;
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
            let Some(target) = refs.target(file, index) else {
                continue;
            };
            let Def::Section { file, section, .. } = target.def else {
                continue;
            };
            if let Some(id) = refs.sections.id(file, section)
                && refs.sections.is_live(id)
                && let Some((address, _)) = addresses.symbol_address(&target, 0)
            {
                symbols.push((id, address, symbol.name, true));
            }
        }
    }
}

/// `--print-map-discarded`: the sections with contents of live inputs that
/// are not in the output: garbage, copies of COMDAT groups and folded
/// sections, and what a script discards.
fn discarded<F: crate::elf::read::ElfFormat>(addresses: &Addresses<'_, '_, F>, text: &mut String) {
    let refs = &addresses.refs;
    text.push_str("\nDiscarded input sections\n\n");
    let _ = writeln!(text, "{:>8} {:>5} In", "Size", "Align");
    for id in (0..refs.sections.len()).map(SectionId::new) {
        if refs.sections.is_live(id) {
            continue;
        }
        let section = refs
            .sections
            .locate(id)
            .and_then(|(file, index)| refs.files.get(file)?.object.as_ref()?.section(index));
        if let Some(section) = section
            && section.kind != SectionKind::Ignored
        {
            let size = section.header.sh_size;
            let _ = writeln!(
                text,
                "{:>8x} {:>5} {}",
                size,
                section.alignment(),
                describe(addresses, id)
            );
        }
    }
}

fn describe<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    id: SectionId,
) -> String {
    let refs = &addresses.refs;
    let Some((file, index)) = refs.sections.locate(id) else {
        return String::new();
    };
    let Some(input) = refs.files.get(file) else {
        return String::new();
    };
    let name = input
        .object
        .as_ref()
        .and_then(|o| o.section(index))
        .map_or_else(String::new, |s| {
            String::from_utf8_lossy(s.name).into_owned()
        });
    format!("{}:({name})", input.display())
}

/// Writes the map requested by `-Map` or `-M`, followed by the `--cref`
/// table when there is one (which goes to [`LinkOptions::map_output`]
/// without a map).
///
/// # Errors
///
/// Returns [`Error::Io`] if the map file cannot be written.
pub fn write<F: crate::elf::read::ElfFormat>(
    options: &LinkOptions,
    addresses: &Addresses<'_, '_, F>,
    plan: &SymtabPlan,
    cref: Option<&str>,
) -> Result<()> {
    if options.map_file.is_none() && !options.print_map {
        return write_cref(options, cref);
    }
    let mut text = render(addresses, plan, options);
    if let Some(cref) = cref {
        text.push_str(cref);
    }
    if let Some(path) = &options.map_file {
        std::fs::write(path, &text).map_err(|e| Error::io(path, e))?;
    }
    if options.print_map {
        options.print_text(&text);
    }
    Ok(())
}

/// Prints how full each `MEMORY` region of the script is
/// (`--print-memory-usage`), in GNU ld's format.
pub fn print_memory_usage(options: &LinkOptions, layout: &super::layout::Layout<'_>) {
    if options.print_memory_usage {
        options.print_text(&memory_usage(&layout.memory_usage));
    }
}

/// The table of [`print_memory_usage`].
fn memory_usage(regions: &[(Vec<u8>, u64, u64)]) -> String {
    let size = |bytes: u64| {
        let unit = [(30, "GB"), (20, "MB"), (10, "KB")]
            .into_iter()
            .find(|&(shift, _)| bytes != 0 && bytes.trailing_zeros() >= shift);
        match unit {
            Some((shift, unit)) => format!("{:>10} {unit}", bytes >> shift),
            None => format!(" {bytes:>10} B"),
        }
    };
    let mut text = String::from("Memory region         Used Size  Region Size  %age Used\n");
    for (name, used, length) in regions {
        let _ = write!(
            text,
            "{:>16}: {}{}",
            String::from_utf8_lossy(name),
            size(*used),
            size(*length)
        );
        if *length != 0 {
            #[allow(
                clippy::cast_precision_loss,
                clippy::arithmetic_side_effects,
                reason = "a percentage with two decimals"
            )]
            let percent = *used as f64 * 100.0 / *length as f64;
            let _ = write!(text, "    {percent:>6.2}%");
        }
        text.push('\n');
    }
    text
}

/// Writes the `--cref` table alone: into the `-Map` file if one was named,
/// otherwise to [`LinkOptions::map_output`]. Used when no map is rendered
/// (relocatable output, or no `-Map`/`-M`).
///
/// # Errors
///
/// Returns [`Error::Io`] if the map file cannot be written.
pub fn write_cref(options: &LinkOptions, cref: Option<&str>) -> Result<()> {
    let Some(cref) = cref else {
        return Ok(());
    };
    match &options.map_file {
        Some(path) => std::fs::write(path, cref).map_err(|e| Error::io(path, e)),
        None => {
            options.print_text(cref);
            Ok(())
        }
    }
}
