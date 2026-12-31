//! Writing a Hunk object file (`-r` with Hunk output).
//!
//! The ELF backend does the relocatable link in memory; [`render`] turns
//! the ELF object it writes into one [`HUNK_UNIT`]:
//!
//! - Every allocated section becomes a hunk of its name, with a `.MEMF_*`
//!   suffix turned back into the memory attribute it stands for. Sections
//!   that are not allocated (debugging information) are left out.
//! - A relocation against something in the unit names its hunk, and one
//!   against an undefined or common symbol becomes a reference in
//!   [`HUNK_EXT`]. Either way the field holds the addend. PC-relative
//!   fields that reach their own hunk are resolved.
//! - Hunk files have no weak symbols, visibility, sizes or types: weak
//!   definitions become ordinary ones, and so do weak references.
//!
//! Relocations with no Hunk equivalent (GOT, PLT offsets, TLS) are errors.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::path::Path;

use crate::elf::arch::m68k::{
    R_68K_8, R_68K_16, R_68K_32, R_68K_GNU_VTENTRY, R_68K_GNU_VTINHERIT, R_68K_NONE, R_68K_PC8,
    R_68K_PC16, R_68K_PC32, R_68K_PLT8, R_68K_PLT16, R_68K_PLT32, R_HUNK_DREL8, R_HUNK_DREL16,
    R_HUNK_DREL32, reloc_name,
};
use crate::elf::read::consts::{SHF_EXECINSTR, STB_LOCAL, STT_FILE, STT_SECTION};
use crate::elf::read::{Elf32Be, ObjectFile, SectionIndex, Source};
use crate::error::{Error, Result};

use super::format::{
    HUNK_ABSRELOC16, HUNK_DREL8, HUNK_DREL16, HUNK_DREL32, HUNK_END, HUNK_EXT, HUNK_NAME,
    HUNK_RELOC8, HUNK_RELOC16, HUNK_RELOC32, HUNK_RELRELOC32, HUNK_SYMBOL, HUNK_UNIT, Kind, put,
    put_name, write_long_relocs,
};
use super::memory;
use super::object::{
    EXT_ABS, EXT_ABSCOMMON, EXT_ABSREF8, EXT_ABSREF16, EXT_ABSREF32, EXT_DEF, EXT_DEXT8,
    EXT_DEXT16, EXT_DEXT32, EXT_RELCOMMON, EXT_RELREF8, EXT_RELREF16, EXT_RELREF32, hunk_block,
};
use super::small_data::is_base_relative;

/// What a relocated field is, whatever it refers to.
#[derive(Clone, Copy)]
struct Field {
    /// Width in bytes.
    width: usize,
    /// Whether the value is relative to the field.
    pc_relative: bool,
    /// Relocation block for a target in the unit, if there is one.
    block: Option<u32>,
    /// `HUNK_EXT` type of a reference to a symbol.
    reference: u32,
}

impl Field {
    fn of(r_type: u32) -> Option<Self> {
        let (width, pc_relative, block, reference) = match r_type {
            R_68K_32 => (4, false, Some(HUNK_RELOC32), EXT_ABSREF32),
            R_68K_16 => (2, false, Some(HUNK_ABSRELOC16), EXT_ABSREF16),
            R_68K_8 => (1, false, None, EXT_ABSREF8),
            R_68K_PC32 | R_68K_PLT32 => (4, true, Some(HUNK_RELRELOC32), EXT_RELREF32),
            R_68K_PC16 | R_68K_PLT16 => (2, true, Some(HUNK_RELOC16), EXT_RELREF16),
            R_68K_PC8 | R_68K_PLT8 => (1, true, Some(HUNK_RELOC8), EXT_RELREF8),
            R_HUNK_DREL32 => (4, false, Some(HUNK_DREL32), EXT_DEXT32),
            R_HUNK_DREL16 => (2, false, Some(HUNK_DREL16), EXT_DEXT16),
            R_HUNK_DREL8 => (1, false, Some(HUNK_DREL8), EXT_DEXT8),
            _ => return None,
        };
        Some(Self {
            width,
            pc_relative,
            block,
            reference,
        })
    }

    /// Whether `value` fits the field, signed or, unless it is
    /// PC-relative, unsigned.
    fn holds(self, value: i64) -> bool {
        let (min, max) = match self.width {
            1 => (-0x80, if self.pc_relative { 0x7f } else { 0xff }),
            2 => (-0x8000, if self.pc_relative { 0x7fff } else { 0xffff }),
            _ => return true,
        };
        (min..=max).contains(&value)
    }
}

/// One hunk being written.
struct Output<'a> {
    name: &'a [u8],
    kind: Kind,
    memory: u32,
    size: u64,
    data: Vec<u8>,
    /// Offsets by relocation block and target hunk.
    relocs: BTreeMap<(u32, u32), Vec<u32>>,
    /// Offsets by symbol and reference type.
    references: BTreeMap<(usize, u32), Vec<u32>>,
    /// Definitions: `HUNK_EXT` type, name and value.
    definitions: Vec<(u32, &'a [u8], u32)>,
    locals: Vec<(&'a [u8], u32)>,
}

/// Turns ELF m68k relocatable object `elf` into a Hunk object file.
/// `output` is the output's path, whose file name becomes the unit's name;
/// `attributes` are the `--hunkattr` options.
///
/// # Errors
///
/// [`Error::Option`] for a relocation that Hunk object files cannot hold,
/// and [`Error::Limit`] when something is larger than its field.
pub fn render(elf: &[u8], output: &Path, attributes: &[(String, u32)]) -> Result<Vec<u8>> {
    let object = ObjectFile::<Elf32Be>::parse(elf, Source::new(output))?;
    let limit = || Error::Limit("a Hunk object with a hunk larger than 1 GiB".into());

    // Sections to hunks.
    let mut hunks: Vec<Output<'_>> = Vec::new();
    let mut number_of: Vec<Option<u32>> = vec![None; object.section_count()];
    for (index, slot) in number_of.iter_mut().enumerate() {
        let header = object.section_header(u32::try_from(index).map_err(|_| limit())?)?;
        if !header.is_alloc() {
            continue;
        }
        let name = object.section_name(&header)?;
        let kind = if header.is_nobits() {
            Kind::Bss
        } else if header.sh_flags & SHF_EXECINSTR != 0 {
            Kind::Code
        } else {
            Kind::Data
        };
        let mut data = if header.is_nobits() {
            Vec::new()
        } else {
            object.section_data(&header)?.to_vec()
        };
        data.resize(data.len().next_multiple_of(4), 0);
        *slot = Some(u32::try_from(hunks.len()).map_err(|_| limit())?);
        hunks.push(Output {
            name: memory::split_suffix(name).0,
            kind,
            memory: memory::of_section(name, attributes),
            size: header.sh_size,
            data,
            relocs: BTreeMap::new(),
            references: BTreeMap::new(),
            definitions: Vec::new(),
            locals: Vec::new(),
        });
    }
    let hunk_of = |section: u32| number_of.get(section as usize).copied().flatten();

    // Relocations.
    let symbols = object.symbols();
    for section in object.relocation_sections() {
        let section = section?;
        let Some(number) = hunk_of(section.target) else {
            continue;
        };
        for i in 0..section.relocations.len() {
            let Some(rel) = section.relocations.get(i) else {
                continue;
            };
            if matches!(
                rel.r_type,
                R_68K_NONE | R_68K_GNU_VTENTRY | R_68K_GNU_VTINHERIT
            ) {
                continue;
            }
            let hunk = hunks
                .get_mut(number as usize)
                .ok_or_else(|| Error::Internal("Hunk object section".into()))?;
            let section_name = hunk.name;
            let reject = |why: &str| {
                let name = reloc_name(rel.r_type)
                    .map_or_else(|| format!("relocation {}", rel.r_type), str::to_owned);
                Error::Option(format!(
                    "{}: {name} at offset {:#x} of section `{}' {why}",
                    output.display(),
                    rel.offset,
                    String::from_utf8_lossy(section_name)
                ))
            };
            let field =
                Field::of(rel.r_type).ok_or_else(|| reject("has no AmigaOS Hunk equivalent"))?;
            let offset = u32::try_from(rel.offset).map_err(|_| limit())?;
            let symbol_index = rel.symbol as usize;
            let symbol = symbols.get(symbol_index)?;
            let value = match symbol.section {
                _ if rel.symbol == 0 => rel.addend,
                SectionIndex::Section(target) => {
                    let to = hunk_of(target)
                        .ok_or_else(|| reject("refers to a section that is not loaded"))?;
                    let value = rel.addend.wrapping_add_unsigned(symbol.value);
                    if is_base_relative(rel.r_type)
                        && !field.holds(value)
                        && symbol.binding() != STB_LOCAL
                        && !symbol.name.is_empty()
                    {
                        // The offset in the hunk is no displacement: it can
                        // be too large where that is not.
                        hunk.references
                            .entry((symbol_index, field.reference))
                            .or_default()
                            .push(offset);
                        rel.addend
                    } else if field.pc_relative && to == number {
                        value.wrapping_sub_unsigned(rel.offset)
                    } else {
                        let block = field.block.ok_or_else(|| {
                            reject("refers to a hunk of the unit, which only a symbol can name")
                        })?;
                        hunk.relocs.entry((block, to)).or_default().push(offset);
                        value
                    }
                }
                SectionIndex::Absolute if !field.pc_relative => {
                    rel.addend.wrapping_add_unsigned(symbol.value)
                }
                SectionIndex::Absolute | SectionIndex::Reserved(_) => {
                    return Err(reject("is PC-relative to an absolute address"));
                }
                SectionIndex::Undefined | SectionIndex::Common => {
                    let common = symbol.section == SectionIndex::Common;
                    let kind = match (common, field.reference) {
                        (true, EXT_ABSREF32) => EXT_ABSCOMMON,
                        (true, EXT_RELREF32) => EXT_RELCOMMON,
                        (_, kind) => kind,
                    };
                    hunk.references
                        .entry((symbol_index, kind))
                        .or_default()
                        .push(offset);
                    rel.addend
                }
            };
            if !field.holds(value) {
                return Err(reject(&format!(
                    "is out of range: {value} does not fit in {} bits",
                    field.width.saturating_mul(8)
                )));
            }
            let bytes = value.to_be_bytes();
            let bytes = bytes
                .get(8usize.saturating_sub(field.width)..)
                .unwrap_or(&bytes);
            let at = offset as usize;
            hunk.data
                .get_mut(at..at.saturating_add(field.width))
                .ok_or_else(|| reject("lies outside the section"))?
                .copy_from_slice(bytes);
        }
    }

    // Symbols.
    let mut commons: Vec<(usize, &[u8])> = Vec::new();
    let mut absolutes: Vec<(u32, &[u8], u32)> = Vec::new();
    for index in 1..symbols.len() {
        let symbol = symbols.get(index)?;
        let local = symbol.binding() == STB_LOCAL;
        if symbol.name.is_empty() || matches!(symbol.kind(), STT_SECTION | STT_FILE) {
            continue;
        }
        let value = u32::try_from(symbol.value).map_err(|_| limit())?;
        match symbol.section {
            SectionIndex::Section(section) => {
                let Some(hunk) = hunk_of(section).and_then(|n| hunks.get_mut(n as usize)) else {
                    continue;
                };
                if local {
                    hunk.locals.push((symbol.name, value));
                } else {
                    hunk.definitions.push((EXT_DEF, symbol.name, value));
                }
            }
            SectionIndex::Absolute if !local => absolutes.push((EXT_ABS, symbol.name, value)),
            SectionIndex::Common => commons.push((index, symbol.name)),
            _ => {}
        }
    }
    // Absolute symbols and common ones that no 32-bit field refers to
    // belong to no hunk; the first one takes them.
    commons.retain(|(index, _)| {
        !hunks.iter().any(|hunk| {
            hunk.references.contains_key(&(*index, EXT_ABSCOMMON))
                || hunk.references.contains_key(&(*index, EXT_RELCOMMON))
        })
    });
    if hunks.is_empty() {
        hunks.push(Output {
            name: b"",
            kind: Kind::Code,
            memory: 0,
            size: 0,
            data: Vec::new(),
            relocs: BTreeMap::new(),
            references: BTreeMap::new(),
            definitions: Vec::new(),
            locals: Vec::new(),
        });
    }
    if let Some(first) = hunks.first_mut() {
        first.definitions.append(&mut absolutes);
        for (index, _) in commons {
            first.references.entry((index, EXT_ABSCOMMON)).or_default();
        }
    }

    // The file.
    let mut out = Vec::new();
    put(&mut out, HUNK_UNIT);
    let unit = output.file_name().unwrap_or_default();
    put_name(&mut out, unit.as_encoded_bytes())?;
    for hunk in &hunks {
        put(&mut out, HUNK_NAME);
        put_name(&mut out, hunk.name)?;
        let (block, extra) = hunk_block(hunk.kind, hunk.memory);
        put(&mut out, block);
        if let Some(mask) = extra {
            put(&mut out, mask);
        }
        let longs = u32::try_from(hunk.size.div_ceil(4))
            .ok()
            .filter(|longs| longs & super::format::HUNKF_MEMTYPE == 0)
            .ok_or_else(limit)?;
        put(&mut out, longs);
        out.extend_from_slice(&hunk.data);
        let mut blocks: BTreeMap<u32, Vec<(u32, Vec<u32>)>> = BTreeMap::new();
        for ((block, target), offsets) in &hunk.relocs {
            let mut offsets = offsets.clone();
            offsets.sort_unstable();
            blocks.entry(*block).or_default().push((*target, offsets));
        }
        for (block, relocs) in &blocks {
            write_long_relocs(&mut out, *block, relocs)?;
        }
        write_ext(&mut out, hunk, |index| {
            let symbol = symbols.get(index)?;
            Ok((
                symbol.name,
                u32::try_from(symbol.size).map_err(|_| limit())?,
            ))
        })?;
        if !hunk.locals.is_empty() {
            put(&mut out, HUNK_SYMBOL);
            for (name, value) in &hunk.locals {
                put_name(&mut out, name)?;
                put(&mut out, *value);
            }
            put(&mut out, 0);
        }
        put(&mut out, HUNK_END);
    }
    Ok(out)
}

/// Writes a hunk's definitions and references. `symbol` gives the name and
/// size of a symbol.
fn write_ext<'a>(
    out: &mut Vec<u8>,
    hunk: &Output<'a>,
    symbol: impl Fn(usize) -> Result<(&'a [u8], u32)>,
) -> Result<()> {
    if hunk.definitions.is_empty() && hunk.references.is_empty() {
        return Ok(());
    }
    put(out, HUNK_EXT);
    for (kind, name, value) in &hunk.definitions {
        put_tagged_name(out, *kind, name)?;
        put(out, *value);
    }
    for ((index, kind), offsets) in &hunk.references {
        let (name, size) = symbol(*index)?;
        put_tagged_name(out, *kind, name)?;
        if matches!(*kind, EXT_ABSCOMMON | EXT_RELCOMMON) {
            put(out, size);
        }
        let mut offsets = offsets.clone();
        offsets.sort_unstable();
        let count = u32::try_from(offsets.len())
            .map_err(|_| Error::Limit("too many references to a symbol".into()))?;
        put(out, count);
        for offset in offsets {
            put(out, offset);
        }
    }
    put(out, 0);
    Ok(())
}

/// Writes a name whose length longword has a type in its high byte.
fn put_tagged_name(out: &mut Vec<u8>, kind: u32, name: &[u8]) -> Result<()> {
    let at = out.len();
    put_name(out, name)?;
    match out.get_mut(at) {
        Some(high) if *high == 0 => *high = kind.to_be_bytes().last().copied().unwrap_or(0),
        _ => return Err(Error::Limit("a Hunk symbol name is too long".into())),
    }
    Ok(())
}
