//! ARM64X images: an ARM64EC image and a native ARM64 one in the same file.
//!
//! The file is the native image. Its load configuration points at a table
//! of *dynamic value relocations* ([`Fixup`]), which the loader applies to
//! give an x86-64 process the ARM64EC image: they change the machine, the
//! entry point and the data directories in the headers, two fields of the
//! hybrid metadata, and the import tables. The rest is there twice, or is
//! shared.
//!
//! - **Symbols.** The native objects have a namespace of their own. Their
//!   names are interned with a version ([`symbol`]), so that the symbol
//!   table, and the COMDAT groups, keep them apart from the ARM64EC ones of
//!   the same spelling. Archives hold members of both, and each index names
//!   the symbols of one namespace.
//! - **Lists.** What the C runtime finds between two symbols (constructors,
//!   `.CRT$*`, pseudo-relocations, the thread-local template) is laid out
//!   once for each half.
//! - **Imports.** One table serves both halves ([`super::super::imports`]):
//!   the entries for the native half alone, those for both, and those for
//!   the ARM64EC half alone. The native table ends at a null entry, which a
//!   relocation replaces by the first of the last kind; the other
//!   relocations move the start.
//! - **Exports** are two tables.
//! - **Exceptions.** The native exception directory is the ARM64 part of
//!   `.pdata`, for both kinds of ARM64 code, and the other is the x86-64
//!   part. The metadata gives each the part its directory does not.
//!
//! The table of dynamic relocations follows the base relocations in
//! `.reloc`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use crate::diag::Diagnostic;
use crate::error::Result;
use crate::ids::FileId;
use crate::symbols::{Resolution, SymbolName};

use crate::coff::edata::Exports;
use crate::coff::imports::{Part, Uses};
use crate::coff::inputs::CoffInput;
use crate::coff::layout::{Layout, Marker, align_up32};
use crate::coff::read::consts::{
    IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_EXCEPTION, IMAGE_DIRECTORY_ENTRY_EXPORT,
    IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, IMAGE_FILE_MACHINE_AMD64,
};
use crate::coff::read::{PeImage, Source};
use crate::coff::reloc::{Addresses, BaseReloc, IMAGE_REL_BASED_DIR64, Value};
use crate::coff::write::{self, DATA_DIRECTORIES, Directory};

/// What a symbol of an object the linker writes starts with when it is of
/// the native namespace and the object is not.
pub const MARK: &[u8] = b"__qld_native$";

/// The version the names of the native namespace are interned with.
const NATIVE: &[u8] = b"native";

/// `name` in the native namespace of an ARM64X link, or in the only one of
/// any other.
#[must_use]
pub fn symbol(name: &[u8], native: bool) -> SymbolName<'_> {
    SymbolName::with_version(name, native.then_some(NATIVE))
}

/// The name a symbol of an object the linker wrote stands for.
#[must_use]
pub fn marked(name: &[u8]) -> SymbolName<'_> {
    match name.strip_prefix(MARK) {
        Some(name) => symbol(name, true),
        None => symbol(name, false),
    }
}

/// Whether a name is in the native namespace.
#[must_use]
pub fn is_native(name: &SymbolName<'_>) -> bool {
    name.version().is_some()
}

/// The imports the live objects use, and those already `known`.
#[must_use]
pub fn uses(files: &[CoffInput<'_>], resolution: &Resolution<'_>, known: &Uses) -> Uses {
    let mut uses = known.clone();
    for (index, file) in files.iter().enumerate() {
        let Some(part) = &file.part else {
            continue;
        };
        if !resolution.is_live(FileId::new(index)) {
            continue;
        }
        if let Some(symbol) = &part.native {
            uses.native.insert((part.dll.clone(), symbol.clone()));
        }
        if let Some(symbol) = &part.ec {
            uses.ec.insert((part.dll.clone(), symbol.clone()));
        }
    }
    uses
}

/// `IMAGE_DYNAMIC_RELOCATION_ARM64X`.
const DYNAMIC_RELOCATION_ARM64X: u64 = 6;
/// Size of `IMAGE_DYNAMIC_RELOCATION_TABLE`.
const TABLE_HEADER: usize = 8;
/// Size of `IMAGE_DYNAMIC_RELOCATION64` without the relocations.
const ENTRY_HEADER: usize = 12;
/// The kinds of `IMAGE_DVRT_ARM64X_FIXUP_RECORD`, in bits 12 and 13. Bits 14
/// and 15 are the size of the value, as a power of two. For a delta they
/// are its unit, 4 or 8, and its sign.
const ZERO_FILL: u16 = 0;
const VALUE: u16 = 1;
const DELTA: u16 = 2;

/// A dynamic relocation: what the ARM64EC image has at an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fixup {
    /// Where, as an RVA.
    pub rva: u32,
    /// Size of the value: 2, 4 or 8.
    pub size: u8,
    /// The value.
    pub value: u64,
}

/// Encodes the dynamic relocation table: a block for each page, as in the
/// base relocations, of records of two bytes with the value after them.
#[must_use]
pub fn encode(fixups: &[Fixup]) -> Vec<u8> {
    let mut sorted = fixups.to_vec();
    sorted.sort_unstable();
    sorted.dedup_by_key(|fixup| fixup.rva);
    let mut blocks = Vec::new();
    for page in sorted.chunk_by(|a, b| a.rva & !0xfff == b.rva & !0xfff) {
        let mut records = Vec::new();
        for fixup in page {
            let kind = if fixup.value == 0 { ZERO_FILL } else { VALUE };
            let log2 = u16::try_from(fixup.size.trailing_zeros()).unwrap_or(0);
            let offset = u16::try_from(fixup.rva & 0xfff).unwrap_or(0);
            records.extend_from_slice(&(offset | kind << 12 | log2 << 14).to_le_bytes());
            if kind == VALUE {
                let value = fixup.value.to_le_bytes();
                records.extend_from_slice(value.get(..fixup.size.into()).unwrap_or_default());
            }
        }
        if !records.len().is_multiple_of(4) {
            records.extend_from_slice(&[0; 2]);
        }
        let rva = page.first().map_or(0, |fixup| fixup.rva & !0xfff);
        blocks.extend_from_slice(&rva.to_le_bytes());
        let size = u32::try_from(records.len().saturating_add(8)).unwrap_or(u32::MAX);
        blocks.extend_from_slice(&size.to_le_bytes());
        blocks.append(&mut records);
    }
    let size = |len: usize| u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes();
    let mut out = 1u32.to_le_bytes().to_vec();
    out.extend_from_slice(&size(blocks.len().saturating_add(ENTRY_HEADER)));
    out.extend_from_slice(&DYNAMIC_RELOCATION_ARM64X.to_le_bytes());
    out.extend_from_slice(&size(blocks.len()));
    out.append(&mut blocks);
    out
}

/// Fields of `IMAGE_LOAD_CONFIG_DIRECTORY64`: the pointer to the hybrid
/// metadata, and where the dynamic relocations are.
const CHPE_POINTER: u32 = 0xc8;
const DYNAMIC_OFFSET: u32 = 0xe0;
const DYNAMIC_SECTION: u32 = 0xe4;
/// The size of the structure up to the last of them.
const LOAD_CONFIG_SIZE: u32 = 0xe6;
/// Fields of the hybrid metadata, `IMAGE_ARM64EC_METADATA`.
const ALTERNATE_ENTRY: u32 = 0x28;
const EXTRA_RFE_TABLE: u32 = 0x40;
const EXTRA_RFE_SIZE: u32 = 0x44;

/// One of the two images.
#[derive(Clone, Copy, Debug, Default)]
pub struct Half {
    /// RVA of the entry point.
    pub entry: u32,
    /// The data directories.
    pub directories: [Directory; DATA_DIRECTORIES],
}

/// The sizes of the two export tables, which `.edata` has one after the
/// other, the ARM64EC one first.
#[must_use]
pub fn export_tables(exports: &Exports, native: &Exports) -> (u32, u32) {
    (align_up32(exports.size(), 4), native.size())
}

/// Turns the directories of the ARM64EC image into those of the native one,
/// where no symbol of either namespace says where they are.
pub fn native_directories(
    layout: &Layout,
    (ec_exports, native_exports): (u32, u32),
    base_relocs: u32,
    ec: &mut [Directory; DATA_DIRECTORIES],
) -> [Directory; DATA_DIRECTORIES] {
    let mut set = |index: usize, ec_value: Directory, native_value: Directory| {
        if let Some(slot) = ec.get_mut(index) {
            *slot = ec_value;
        }
        (index, native_value)
    };
    let directory = |rva: u32, size: u32| {
        if size == 0 {
            Directory::default()
        } else {
            Directory { rva, size }
        }
    };
    let mut natives = Vec::new();
    if let Some((_, rva, _)) = layout.generated(b".edata") {
        natives.push(set(
            IMAGE_DIRECTORY_ENTRY_EXPORT,
            directory(rva, ec_exports),
            directory(rva.wrapping_add(ec_exports), native_exports),
        ));
    }
    if let Some((_, rva, _)) = layout.generated(b".reloc") {
        let base = directory(rva, base_relocs);
        natives.push(set(IMAGE_DIRECTORY_ENTRY_BASERELOC, base, base));
    }
    let (arm, x64) = exception_tables(layout);
    natives.push(set(IMAGE_DIRECTORY_ENTRY_EXCEPTION, x64, arm));
    let mut out = *ec;
    for (index, value) in natives {
        if let Some(slot) = out.get_mut(index) {
            *slot = value;
        }
    }
    out
}

/// The ARM64 and x86-64 parts of `.pdata`.
#[must_use]
pub fn exception_tables(layout: &Layout) -> (Directory, Directory) {
    let (Some(section), Some(middle)) =
        (layout.by_name(b".pdata"), layout.marker(Marker::X64Pdata))
    else {
        return Default::default();
    };
    let end = section.rva.wrapping_add(section.virtual_size);
    let directory = |start: u32, end: u32| match end.wrapping_sub(start) {
        0 => Directory::default(),
        size => Directory { rva: start, size },
    };
    (directory(section.rva, middle), directory(middle, end))
}

/// The contents of the image, by RVA.
struct Memory<'m> {
    layout: &'m Layout,
    contents: &'m mut [Vec<u8>],
}

impl Memory<'_> {
    fn slot<const N: usize>(&mut self, rva: u32) -> Option<&mut [u8; N]> {
        let (index, section) = self
            .layout
            .sections
            .iter()
            .enumerate()
            .find(|(_, section)| {
                rva.checked_sub(section.rva)
                    .is_some_and(|offset| offset < section.virtual_size)
            })?;
        let offset = rva.checked_sub(section.rva)? as usize;
        self.contents
            .get_mut(index)?
            .get_mut(offset..)?
            .first_chunk_mut()
    }

    fn read32(&mut self, rva: u32) -> Option<u32> {
        self.slot(rva).map(|bytes| u32::from_le_bytes(*bytes))
    }
}

/// Completes the contents of the native image, and finds what the ARM64EC
/// one has instead. `base_relocs` is the size of the base relocation table.
///
/// The base relocations of `sites` get the one for the pointer the native
/// load configuration is given. Problems go to `warnings`.
#[must_use]
pub fn finish(
    addresses: &Addresses<'_, '_>,
    contents: &mut [Vec<u8>],
    (native, ec): (&Half, &Half),
    base_relocs: u32,
    sites: &mut Vec<BaseReloc>,
    warnings: &mut Vec<Diagnostic>,
) -> Vec<Fixup> {
    let layout = addresses.layout;
    let mut memory = Memory { layout, contents };
    let mut fixups = vec![Fixup {
        rva: write::MACHINE_OFFSET,
        size: 2,
        value: IMAGE_FILE_MACHINE_AMD64.into(),
    }];
    let mut header = |rva: u32, native: u32, ec: u32| {
        if native != ec {
            fixups.push(Fixup {
                rva,
                size: 4,
                value: ec.into(),
            });
        }
    };
    header(write::ENTRY_OFFSET, native.entry, ec.entry);
    let mut at = write::DIRECTORIES_OFFSET;
    for (native, ec) in native.directories.iter().zip(&ec.directories) {
        header(at, native.rva, ec.rva);
        header(at.wrapping_add(4), native.size, ec.size);
        at = at.wrapping_add(8);
    }

    // The load configurations.
    let config = |half: &Half| {
        half.directories
            .get(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
            .copied()
            .unwrap_or_default()
    };
    let (native_config, ec_config) = (config(native), config(ec));
    let pointer = ec_config.rva.wrapping_add(CHPE_POINTER);
    if native_config.size >= CHPE_POINTER.saturating_add(8)
        && ec_config.size >= CHPE_POINTER.saturating_add(8)
        && sites.iter().any(|site| site.rva == pointer)
        && let Some(&mut metadata) = memory.slot::<8>(pointer)
    {
        let copy = native_config.rva.wrapping_add(CHPE_POINTER);
        if let Some(slot) = memory.slot(copy) {
            *slot = metadata;
            sites.push(BaseReloc {
                rva: copy,
                kind: IMAGE_REL_BASED_DIR64,
            });
        }
    }
    let section = layout
        .index_of(b".reloc")
        .and_then(|index| u16::try_from(index.wrapping_add(1)).ok())
        .unwrap_or(0);
    for config in [native_config, ec_config] {
        if config.rva == 0 {
            continue;
        }
        if config.size < LOAD_CONFIG_SIZE {
            warnings.push(Diagnostic::warning(
                "'_load_config_used' structure too small to include dynamic relocations"
                    .to_string(),
            ));
            continue;
        }
        if let Some(slot) = memory.slot(config.rva.wrapping_add(DYNAMIC_OFFSET)) {
            *slot = base_relocs.to_le_bytes();
        }
        if let Some(slot) = memory.slot(config.rva.wrapping_add(DYNAMIC_SECTION)) {
            *slot = section.to_le_bytes();
        }
    }

    // The metadata, where the symbols it refers to have the values for the
    // native image.
    if let Some(metadata) = addresses.by_name(b"__chpe_metadata").and_then(Value::rva) {
        let (arm, _) = exception_tables(layout);
        for (field, value) in [
            (ALTERNATE_ENTRY, native.entry),
            (EXTRA_RFE_TABLE, arm.rva),
            (EXTRA_RFE_SIZE, arm.size),
        ] {
            let rva = metadata.wrapping_add(field);
            if memory.read32(rva).is_some_and(|native| native != value) {
                fixups.push(Fixup {
                    rva,
                    size: 4,
                    value: value.into(),
                });
            }
        }
    }

    imports(addresses, &mut memory, &mut fixups);
    fixups.sort_unstable();
    fixups
}

/// The relocations for the import tables, and the null entries that end the
/// native ones.
fn imports(addresses: &Addresses<'_, '_>, memory: &mut Memory<'_>, fixups: &mut Vec<Fixup>) {
    /// What the tables of one DLL are made of.
    #[derive(Default)]
    struct Tables {
        /// RVA of the directory entry.
        head: Option<u32>,
        /// How many entries are for the native half alone.
        native: u32,
        /// The first entry for the ARM64EC half alone, in each table.
        ec: Option<[u32; 2]>,
    }
    let mut groups: BTreeMap<usize, Tables> = BTreeMap::new();
    for (index, file) in addresses.files.iter().enumerate() {
        let (Some(part), Some(parsed)) = (&file.part, file.object()) else {
            continue;
        };
        if !addresses.resolution.is_live(FileId::new(index)) {
            continue;
        }
        let place = |name: &[u8]| {
            let section = parsed
                .sections
                .iter()
                .find(|section| &*section.name == name)?;
            addresses.layout.rva_of(index, section.number)
        };
        let tables = groups.entry(part.group).or_default();
        match part {
            Part {
                native: None,
                ec: None,
                ..
            } => tables.head = place(b".idata$2"),
            Part { ec: None, .. } => tables.native = tables.native.saturating_add(1),
            Part { native: None, .. } => {
                if let (Some(lookup), Some(address)) = (place(b".idata$4"), place(b".idata$5"))
                    && tables.ec.is_none_or(|[first, _]| lookup < first)
                {
                    tables.ec = Some([lookup, address]);
                }
            }
            Part { .. } => {}
        }
    }
    for tables in groups.values() {
        let skip = tables.native.wrapping_mul(8);
        // `OriginalFirstThunk` and `FirstThunk`.
        for field in [0, 16] {
            if let Some(head) = tables.head
                && skip > 0
                && let rva = head.wrapping_add(field)
                && let Some(table) = memory.read32(rva)
            {
                fixups.push(Fixup {
                    rva,
                    size: 4,
                    value: table.wrapping_add(skip).into(),
                });
            }
        }
        for rva in tables.ec.into_iter().flatten() {
            if let Some(slot) = memory.slot::<8>(rva) {
                fixups.push(Fixup {
                    rva,
                    size: 8,
                    value: u64::from_le_bytes(*slot),
                });
                *slot = [0; 8];
            }
        }
    }
}

/// The ARM64EC image an ARM64X one becomes: a copy of the file with the
/// dynamic relocations applied. `None` for any other image.
///
/// # Errors
///
/// Returns [`Error::Malformed`](crate::Error::Malformed) when the relocation
/// table is truncated, or changes what is not in the file.
pub fn ec_view(data: &[u8], source: Source<'_>) -> Result<Option<Vec<u8>>> {
    fn word<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
        data.get(at..)?.first_chunk().copied()
    }
    let image = PeImage::parse(data, source)?;
    let read = |at: usize| word(data, at).map(u32::from_le_bytes);
    let Some(config) = image.data_directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) else {
        return Ok(None);
    };
    // The structure says how large it is; the directory need not.
    let Some((config, _)) = image
        .rva_to_file_offset(config.virtual_address)
        .filter(|&(_, size)| size >= LOAD_CONFIG_SIZE.into())
    else {
        return Ok(None);
    };
    let config = usize::try_from(config).unwrap_or(usize::MAX);
    if read(config).is_none_or(|size| size < LOAD_CONFIG_SIZE) {
        return Ok(None);
    }
    let field = |at: u32| config.saturating_add(at as usize);
    let section = word(data, field(DYNAMIC_SECTION)).map_or(0, u16::from_le_bytes);
    let offset = read(field(DYNAMIC_OFFSET)).unwrap_or(0) as usize;
    if section == 0 {
        return Ok(None);
    }
    let bad = || source.malformed(0, "dynamic relocation table");
    let header = image.section(section.into())?.header;
    let table = image.section_data(&header)?.get(offset..).ok_or_else(bad)?;
    let read = |at: usize| word(table, at).map(u32::from_le_bytes);
    if read(0) != Some(1) {
        return Ok(None);
    }
    let end = read(4).ok_or_else(bad)? as usize;
    let end = end.checked_add(TABLE_HEADER).ok_or_else(bad)?;
    let mut out = None;
    let mut at = TABLE_HEADER;
    while at < end {
        let kind = word(table, at).map(u64::from_le_bytes).ok_or_else(bad)?;
        let size = read(at.saturating_add(8)).ok_or_else(bad)? as usize;
        let start = at.saturating_add(ENTRY_HEADER);
        at = start.checked_add(size).ok_or_else(bad)?;
        let blocks = table.get(start..at).ok_or_else(bad)?;
        if kind == DYNAMIC_RELOCATION_ARM64X {
            let view = out.get_or_insert_with(|| data.to_vec());
            apply(&image, blocks, view).ok_or_else(bad)?;
        }
    }
    Ok(out)
}

/// Applies the ARM64X relocations of `blocks` to `view`, a copy of `image`.
fn apply(image: &PeImage<'_>, blocks: &[u8], view: &mut [u8]) -> Option<()> {
    let mut blocks = blocks;
    while !blocks.is_empty() {
        let page = u32::from_le_bytes(*blocks.first_chunk()?);
        let size = u32::from_le_bytes(*blocks.get(4..)?.first_chunk()?) as usize;
        let mut records = blocks.get(8..size)?;
        blocks = blocks.get(size..)?;
        while let Some((record, rest)) = records.split_first_chunk() {
            records = rest;
            let record = u16::from_le_bytes(*record);
            // Padding.
            if record == 0 && rest.is_empty() {
                break;
            }
            let kind = record >> 12 & 3;
            let mut take = |len: usize| {
                let (value, rest) = records.split_at_checked(len)?;
                records = rest;
                Some(value)
            };
            let rva = page.checked_add(u32::from(record & 0xfff))?;
            let len = if kind == DELTA {
                4
            } else {
                1usize << (record >> 14)
            };
            let (offset, available) = image.rva_to_file_offset(rva)?;
            if available < u64::try_from(len).ok()? {
                return None;
            }
            let start = usize::try_from(offset).ok()?;
            let slot = view.get_mut(start..start.checked_add(len)?)?;
            match kind {
                ZERO_FILL => slot.fill(0),
                VALUE => slot.copy_from_slice(take(len)?),
                DELTA => {
                    let count = u16::from_le_bytes(*take(2)?.first_chunk()?);
                    let unit = if record & 0x8000 != 0 { 8 } else { 4 };
                    let delta = u32::from(count).wrapping_mul(unit);
                    let slot: &mut [u8; 4] = slot.first_chunk_mut()?;
                    let old = u32::from_le_bytes(*slot);
                    let new = if record & 0x4000 != 0 {
                        old.wrapping_sub(delta)
                    } else {
                        old.wrapping_add(delta)
                    };
                    *slot = new.to_le_bytes();
                }
                _ => return None,
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table lld 20 writes for these relocations.
    #[test]
    fn encodes_as_lld_does() {
        let fixup = |rva, size, value| Fixup { rva, size, value };
        let table = encode(&[
            fixup(0x2020, 8, 0),
            fixup(0x7c, 2, 0x8664),
            fixup(0x150, 4, 0x3148),
            fixup(0x154, 4, 0x140),
            fixup(0x2018, 8, 0x3378),
        ]);
        let expected: [&[u8]; 7] = [
            b"\x01\0\0\0\x38\0\0\0\x06\0\0\0\0\0\0\0\x2c\0\0\0",
            b"\0\0\0\0\x18\0\0\0\x7c\x50\x64\x86",
            b"\x50\x91\x48\x31\0\0\x54\x91\x40\x01\0\0",
            b"\0\x20\0\0\x14\0\0\0",
            b"\x18\xd0\x78\x33\0\0\0\0\0\0",
            b"\x20\xc0",
            b"",
        ];
        assert_eq!(table, expected.concat());
    }
}
