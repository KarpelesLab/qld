//! Reading Hunk object files and libraries.
//!
//! An object file is a list of *units*, each starting with
//! [`HUNK_UNIT`]: the hunks of one module, with relocations that name hunks
//! of the same unit and [`HUNK_EXT`] blocks that name symbols. A library is
//! either several units in one file or [`HUNK_LIB`], which holds the units'
//! hunks, followed by [`HUNK_INDEX`], which names them and what they
//! define.
//!
//! # Into the ELF pipeline
//!
//! The ELF backend links m68k, so [`convert`] turns the file into what that
//! backend reads: one unit becomes an ELF32 m68k relocatable object, and a
//! library an `ar` archive with one such member per unit, which is then
//! linked like any archive. The file table
//! ([`crate::input::FileTable`]) does this as it loads a file, so nothing
//! after it knows about the format, and Hunk files and ELF m68k objects mix
//! freely, inside `ar` archives too.
//!
//! - A hunk becomes a section of its name, `.text`, `.data` or `.bss` when
//!   it has none, aligned to a longword. A memory attribute that the name
//!   does not tell is added to it ([`super::memory::with_suffix`]).
//! - Hunk relocations are of the `REL` kind: the addend is in the field.
//!   It becomes the `RELA` addend, sign-extended from the field's width. A
//!   PC-relative field holds `S + A - P` with `P` the address of the field
//!   itself, as in ELF, so that an 8-bit branch has an addend of -1.
//! - `EXT_DEF` and `EXT_ABS` are global symbols, `EXT_COMMON` a common
//!   symbol aligned to a longword, and `HUNK_SYMBOL` and `EXT_SYMB` entries
//!   local symbols. `HUNK_DEBUG` is dropped.
//! - Base-relative relocations (`HUNK_DREL*`, `EXT_DEXT*`) have no ELF
//!   counterpart. They get private relocation numbers
//!   ([`R_HUNK_DREL32`] …) that the ELF backend applies in Hunk output only
//!   ([`super::small_data`]). The offset into a hunk that such a field holds
//!   is unsigned, as vasm writes it and vlink reads it, unless it lies
//!   outside the hunk.
//! - PowerPC hunks, `EXT_RES` and overlaid or plain load files are errors.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::path::Path;

use crate::elf::arch::m68k::{
    R_68K_8, R_68K_16, R_68K_32, R_68K_PC8, R_68K_PC16, R_68K_PC32, R_HUNK_DREL8, R_HUNK_DREL16,
    R_HUNK_DREL32,
};
use crate::elf::read::consts::{
    EM_68K, SHF_ALLOC, SHF_EXECINSTR, SHF_INFO_LINK, SHF_WRITE, SHN_ABS, SHN_COMMON, SHN_UNDEF,
    SHT_NOBITS, SHT_PROGBITS, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STB_LOCAL, STT_NOTYPE,
    STT_OBJECT, STT_SECTION,
};
use crate::elf::read::{
    Elf32Be, ElfFormat, FileHeader, RawRecord, RawSymbol, Relocation, SectionHeader,
};
use crate::error::{Error, Result};

use super::format::{
    HUNK_ABSRELOC16, HUNK_BSS, HUNK_CODE, HUNK_DATA, HUNK_DEBUG, HUNK_DREL8, HUNK_DREL16,
    HUNK_DREL32, HUNK_END, HUNK_EXT, HUNK_HEADER, HUNK_INDEX, HUNK_LIB, HUNK_NAME, HUNK_RELOC8,
    HUNK_RELOC16, HUNK_RELOC32, HUNK_RELOC32SHORT, HUNK_RELRELOC32, HUNK_SYMBOL, HUNK_UNIT,
    HUNKF_MEMTYPE, Kind, MemFlags, Reader,
};
use super::memory;
use super::small_data::is_base_relative;

/// `EXT_SYMB`: a symbol table entry (what `HUNK_SYMBOL` holds).
pub const EXT_SYMB: u32 = 0;
/// `EXT_DEF`: a definition, relative to its hunk.
pub const EXT_DEF: u32 = 1;
/// `EXT_ABS`: an absolute definition.
pub const EXT_ABS: u32 = 2;
/// `EXT_ABSREF32`: references from 32-bit absolute fields.
pub const EXT_ABSREF32: u32 = 129;
/// `EXT_ABSCOMMON`: a common symbol, referenced from 32-bit fields.
pub const EXT_ABSCOMMON: u32 = 130;
/// `EXT_RELREF16`: references from 16-bit PC-relative fields.
pub const EXT_RELREF16: u32 = 131;
/// `EXT_RELREF8`: references from 8-bit PC-relative fields.
pub const EXT_RELREF8: u32 = 132;
/// `EXT_DEXT32`: references from 32-bit base-relative fields.
pub const EXT_DEXT32: u32 = 133;
/// `EXT_DEXT16`: references from 16-bit base-relative fields.
pub const EXT_DEXT16: u32 = 134;
/// `EXT_DEXT8`: references from 8-bit base-relative fields.
pub const EXT_DEXT8: u32 = 135;
/// `EXT_RELREF32`: references from 32-bit PC-relative fields.
pub const EXT_RELREF32: u32 = 136;
/// `EXT_RELCOMMON`: a common symbol, referenced from 32-bit PC-relative
/// fields.
pub const EXT_RELCOMMON: u32 = 137;
/// `EXT_ABSREF16`: references from 16-bit absolute fields.
pub const EXT_ABSREF16: u32 = 138;
/// `EXT_ABSREF8`: references from 8-bit absolute fields.
pub const EXT_ABSREF8: u32 = 139;

/// The bits of a block number: the two above them hold the memory
/// attribute.
const BLOCK_MASK: u32 = !HUNKF_MEMTYPE;

/// Alignment of a hunk's section: hunks are made of longwords.
const ALIGN: u64 = 4;

/// What a relocation refers to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    /// Hunk number in the unit.
    Hunk(u32),
    /// Symbol name.
    Symbol(Vec<u8>),
}

/// One relocated field.
#[derive(Clone, Debug)]
struct Fixup {
    offset: u32,
    r_type: u32,
    target: Target,
}

/// One hunk of a unit.
#[derive(Clone, Debug)]
struct ObjectHunk<'b> {
    name: &'b [u8],
    kind: Kind,
    memory: u32,
    /// Size in bytes.
    size: u32,
    /// Contents; empty for [`Kind::Bss`].
    data: &'b [u8],
    fixups: Vec<Fixup>,
    /// Local symbols: name and offset.
    locals: Vec<(&'b [u8], u32)>,
}

/// How a unit uses a global symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Global {
    Undefined,
    /// Size.
    Common(u32),
    /// Hunk and offset.
    Defined(u32, u32),
    Absolute(u32),
}

/// One module.
#[derive(Clone, Debug, Default)]
struct Unit<'b> {
    name: &'b [u8],
    hunks: Vec<ObjectHunk<'b>>,
    /// In name order, which keeps the result independent of hash seeds.
    globals: BTreeMap<&'b [u8], Global>,
}

impl<'b> Unit<'b> {
    /// Records a use of a global symbol: a definition overrides a common
    /// symbol and the largest common symbol wins. `false` for a second
    /// definition.
    fn global(&mut self, name: &'b [u8], use_: Global) -> bool {
        let slot = self.globals.entry(name).or_insert(Global::Undefined);
        *slot = match (*slot, use_) {
            (old, Global::Undefined) => old,
            (Global::Undefined, new) => new,
            (Global::Common(a), Global::Common(b)) => Global::Common(a.max(b)),
            (Global::Common(_), new) => new,
            (old, Global::Common(_)) => old,
            (old, new) => {
                if old != new {
                    return false;
                }
                old
            }
        };
        true
    }
}

/// Converts Hunk object file or library `data`, read from `file`, into an
/// ELF object or an `ar` archive of them; see the [module
/// documentation](self).
///
/// # Errors
///
/// [`Error::Malformed`] when the file is truncated or does not follow the
/// format, [`Error::Unimplemented`] for what qld does not link, and
/// [`Error::Limit`] for more hunks than ELF sections.
pub fn convert(data: &[u8], file: &Path) -> Result<Vec<u8>> {
    let mut r = Reader { data, at: 0, file };
    let first = r.long()? & BLOCK_MASK;
    r.at = 0;
    let (units, library) = match first {
        HUNK_UNIT => {
            let units = read_units(&mut r)?;
            let library = units.len() != 1;
            (units, library)
        }
        HUNK_LIB => (read_libraries(&mut r)?, true),
        HUNK_HEADER => {
            return Err(Error::Unimplemented(format!(
                "{}: an AmigaOS load file as input (only Hunk objects and libraries link)",
                file.display()
            )));
        }
        _ => return Err(r.bad("Hunk file type (expected HUNK_UNIT or HUNK_LIB)".into())),
    };
    if !library && let Some(unit) = units.first() {
        return elf_object(unit, file);
    }
    let mut members = Vec::with_capacity(units.len());
    for (index, unit) in units.iter().enumerate() {
        let name = if unit.name.is_empty() {
            format!("unit{index}").into_bytes()
        } else {
            // A long name in an archive ends at a newline.
            unit.name
                .iter()
                .map(|&b| if b == b'\n' { b'_' } else { b })
                .collect()
        };
        members.push((name, elf_object(unit, file)?));
    }
    archive(&members)
}

/// Reads a file of `HUNK_UNIT`s.
fn read_units<'b>(r: &mut Reader<'b>) -> Result<Vec<Unit<'b>>> {
    let mut units = Vec::new();
    while !r.at_end() {
        if r.long()? & BLOCK_MASK != HUNK_UNIT {
            return Err(r.bad("Hunk block (expected HUNK_UNIT)".into()));
        }
        let mut unit = Unit {
            name: r.name()?.unwrap_or_default(),
            ..Unit::default()
        };
        while r
            .peek()
            .is_some_and(|block| block & BLOCK_MASK != HUNK_UNIT)
        {
            read_hunk(r, &mut unit)?;
        }
        check(r, &unit)?;
        units.push(unit);
    }
    Ok(units)
}

/// Reads a file of `HUNK_LIB` and `HUNK_INDEX` pairs.
fn read_libraries<'b>(r: &mut Reader<'b>) -> Result<Vec<Unit<'b>>> {
    let mut units = Vec::new();
    while !r.at_end() {
        if r.long()? & BLOCK_MASK != HUNK_LIB {
            return Err(r.bad("Hunk block (expected HUNK_LIB)".into()));
        }
        let longs = r.long()?;
        let mut hunks = r.sub(longs)?;
        if r.long()? & BLOCK_MASK != HUNK_INDEX {
            return Err(r.bad("Hunk block (expected HUNK_INDEX after HUNK_LIB)".into()));
        }
        let longs = r.long()?;
        let mut index = r.sub(longs)?;
        read_index(&mut index, &mut hunks, &mut units)?;
    }
    Ok(units)
}

/// Reads one `HUNK_INDEX` and the units it describes, whose hunks are in
/// `hunks`.
fn read_index<'b>(
    index: &mut Reader<'b>,
    hunks: &mut Reader<'b>,
    units: &mut Vec<Unit<'b>>,
) -> Result<()> {
    let strings_size = usize::from(index.word()?);
    let strings = index.bytes(strings_size)?;
    let string = |index: &Reader<'b>, offset: u16| -> Result<&'b [u8]> {
        let tail = strings
            .get(usize::from(offset)..)
            .ok_or_else(|| index.bad("HUNK_INDEX string offset".into()))?;
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        Ok(tail.get(..end).unwrap_or(tail))
    };
    let library = hunks.at;
    // One word can be left as padding.
    while index.remaining() >= 6 {
        let name = index.word()?;
        let mut unit = Unit {
            name: string(index, name)?,
            ..Unit::default()
        };
        let begin = usize::from(index.word()?).saturating_mul(4);
        let count = index.word()?;
        let begin = library.saturating_add(begin);
        // Units follow each other. Two that shared hunks could make a
        // small file ask for a lot of memory.
        if begin < hunks.at {
            return Err(index.bad("HUNK_INDEX unit offset (units overlap)".into()));
        }
        hunks.at = begin;
        for number in 0..u32::from(count) {
            let name = index.word()?;
            let name = string(index, name)?;
            // The size and the type are those of the hunk itself.
            let _ = (index.word()?, index.word()?);
            read_hunk(hunks, &mut unit)?;
            let Some(hunk) = unit.hunks.get_mut(number as usize) else {
                return Err(index.bad("HUNK_INDEX unit with fewer hunks than it names".into()));
            };
            if hunk.name.is_empty() {
                hunk.name = name;
            }
            // References are in the hunk's own HUNK_EXT, with their
            // offsets.
            let references = index.word()?;
            let _ = index.bytes(usize::from(references).saturating_mul(2))?;
            for _ in 0..index.word()? {
                let name = index.word()?;
                let value = u32::from(index.word()?);
                let kind = index.word()?;
                let name = string(index, name)?;
                if unit
                    .globals
                    .get(name)
                    .is_some_and(|g| !matches!(g, Global::Undefined | Global::Common(_)))
                {
                    // The hunk's own HUNK_EXT has it already, in full.
                    continue;
                }
                let global = match (u32::from(kind & 0xff), kind >> 8) {
                    (EXT_DEF, _) => Global::Defined(number, value),
                    (EXT_ABS, 0) => Global::Absolute(value),
                    // The high byte extends an absolute value past 16
                    // bits. Left undefined rather than guessed.
                    _ => continue,
                };
                if name.is_empty() || !unit.global(name, global) {
                    return Err(index.bad("HUNK_INDEX definition".into()));
                }
            }
        }
        check(hunks, &unit)?;
        units.push(unit);
    }
    Ok(())
}

/// Checks what needs the whole unit: hunk numbers and definitions.
fn check(r: &Reader<'_>, unit: &Unit<'_>) -> Result<()> {
    let hunks = unit.hunks.len();
    let known = |hunk: u32| (hunk as usize) < hunks;
    let fixups = unit.hunks.iter().flat_map(|hunk| &hunk.fixups);
    for fixup in fixups {
        if let Target::Hunk(hunk) = fixup.target
            && !known(hunk)
        {
            return Err(r.bad(format!(
                "Hunk relocation against hunk {hunk} of a unit with {hunks} hunks"
            )));
        }
    }
    Ok(())
}

/// Reads one hunk, up to and including its `HUNK_END`, and adds it to
/// `unit`. Blocks that belong to no hunk are skipped.
fn read_hunk<'b>(r: &mut Reader<'b>, unit: &mut Unit<'b>) -> Result<()> {
    let mut name: &[u8] = b"";
    let (kind, flags) = loop {
        let word = r.long()?;
        let block = word & BLOCK_MASK;
        match block {
            HUNK_NAME => name = r.name()?.unwrap_or_default(),
            HUNK_DEBUG => skip_debug(r)?,
            _ => match Kind::from_block(block) {
                Some(kind) => break (kind, memory_flags(r, word)?),
                None => return Err(unexpected(r, block, "where a hunk starts")),
            },
        }
        // A trailing name or debug block starts no hunk.
        if r.peek().is_none_or(|word| word & BLOCK_MASK == HUNK_UNIT) {
            return Ok(());
        }
    };
    let size = r.long()?;
    let memory = flags | memory_flags(r, size)?;
    let longs = size & !HUNKF_MEMTYPE;
    let bytes = longs.wrapping_mul(4);
    let data = if kind == Kind::Bss {
        &[]
    } else {
        r.bytes(bytes as usize)?
    };
    let number = u32::try_from(unit.hunks.len())
        .map_err(|_| Error::Limit("a Hunk unit has too many hunks".into()))?;
    let mut hunk = ObjectHunk {
        name,
        kind,
        memory,
        size: bytes,
        data,
        fixups: Vec::new(),
        locals: Vec::new(),
    };
    loop {
        let block = r.long()? & BLOCK_MASK;
        match block {
            HUNK_END => break,
            HUNK_RELOC32 => long_fixups(r, &mut hunk, R_68K_32)?,
            HUNK_RELOC16 => long_fixups(r, &mut hunk, R_68K_PC16)?,
            HUNK_RELOC8 => long_fixups(r, &mut hunk, R_68K_PC8)?,
            HUNK_DREL32 => long_fixups(r, &mut hunk, R_HUNK_DREL32)?,
            HUNK_DREL16 => long_fixups(r, &mut hunk, R_HUNK_DREL16)?,
            HUNK_DREL8 => long_fixups(r, &mut hunk, R_HUNK_DREL8)?,
            HUNK_RELOC32SHORT => short_fixups(r, &mut hunk, R_68K_32)?,
            HUNK_RELRELOC32 => either_fixups(r, &mut hunk, R_68K_PC32)?,
            HUNK_ABSRELOC16 => either_fixups(r, &mut hunk, R_68K_16)?,
            HUNK_SYMBOL => {
                while let Some((_, name)) = tagged_name(r)? {
                    hunk.locals.push((name, r.long()?));
                }
            }
            HUNK_EXT => read_ext(r, unit, &mut hunk, number)?,
            HUNK_DEBUG => skip_debug(r)?,
            other => return Err(unexpected(r, other, "inside a hunk")),
        }
    }
    unit.hunks.push(hunk);
    Ok(())
}

/// The memory attribute in the high bits of `word`. Both bits set mean that
/// the mask is the longword after it.
fn memory_flags(r: &mut Reader<'_>, word: u32) -> Result<u32> {
    match MemFlags::from_bits(word) {
        MemFlags::Explicit(_) => r.long(),
        flags => Ok(memory::mask(flags)),
    }
}

fn unexpected(r: &Reader<'_>, block: u32, place: &str) -> Error {
    match block {
        // HUNK_PPC_CODE and HUNK_RELRELOC26.
        1257 | 1260 => Error::Unimplemented(format!(
            "{}: PowerPC code in a Hunk object (only m68k is linked)",
            r.file.display()
        )),
        block => r.bad(format!("unexpected Hunk block {block} {place}")),
    }
}

fn skip_debug(r: &mut Reader<'_>) -> Result<()> {
    let longs = r.long()?;
    r.sub(longs).map(|_| ())
}

/// A longword with a type in its high byte and a name length in the rest,
/// then the name. `None` at a zero longword, which ends the list.
fn tagged_name<'b>(r: &mut Reader<'b>) -> Result<Option<(u32, &'b [u8])>> {
    let tag = r.long()?;
    if tag == 0 {
        return Ok(None);
    }
    let bytes = r.sub(tag & 0x00ff_ffff)?.data_from_here();
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Ok(Some((tag >> 24, bytes.get(..end).unwrap_or(bytes))))
}

/// The width in bytes of a relocated field.
fn width(r_type: u32) -> u32 {
    match r_type {
        R_68K_8 | R_68K_PC8 | R_HUNK_DREL8 => 1,
        R_68K_16 | R_68K_PC16 | R_HUNK_DREL16 => 2,
        _ => 4,
    }
}

/// Adds a relocated field, which must lie inside the hunk.
fn add_fixup(
    r: &Reader<'_>,
    hunk: &mut ObjectHunk<'_>,
    offset: u32,
    r_type: u32,
    target: Target,
) -> Result<()> {
    let end = (offset as usize).checked_add(width(r_type) as usize);
    if end.is_none_or(|end| end > hunk.data.len()) {
        return Err(r.bad(format!(
            "Hunk relocation at offset {offset:#x} of a hunk with {:#x} bytes",
            hunk.data.len()
        )));
    }
    hunk.fixups.push(Fixup {
        offset,
        r_type,
        target,
    });
    Ok(())
}

/// A relocation block with longword counts, targets and offsets.
fn long_fixups(r: &mut Reader<'_>, hunk: &mut ObjectHunk<'_>, r_type: u32) -> Result<()> {
    loop {
        let count = r.long()?;
        if count == 0 {
            return Ok(());
        }
        let target = r.long()?;
        for offset in r.longs(count)? {
            add_fixup(r, hunk, offset, r_type, Target::Hunk(target))?;
        }
    }
}

/// A relocation block with 16-bit counts, targets and offsets, padded to a
/// longword.
fn short_fixups(r: &mut Reader<'_>, hunk: &mut ObjectHunk<'_>, r_type: u32) -> Result<()> {
    let start = r.at;
    loop {
        let count = r.word()?;
        if count == 0 {
            break;
        }
        let target = u32::from(r.word()?);
        for _ in 0..count {
            let offset = u32::from(r.word()?);
            add_fixup(r, hunk, offset, r_type, Target::Hunk(target))?;
        }
    }
    if !r.at.wrapping_sub(start).is_multiple_of(4) {
        let _ = r.word()?;
    }
    Ok(())
}

/// A relocation block that some tools write with longwords and some with
/// words. The first count tells: a longword one starts with a zero word,
/// which as a word count would end the block.
fn either_fixups(r: &mut Reader<'_>, hunk: &mut ObjectHunk<'_>, r_type: u32) -> Result<()> {
    if r.peek().is_some_and(|word| word >> 16 != 0) {
        short_fixups(r, hunk, r_type)
    } else {
        long_fixups(r, hunk, r_type)
    }
}

/// A `HUNK_EXT` block.
fn read_ext<'b>(
    r: &mut Reader<'b>,
    unit: &mut Unit<'b>,
    hunk: &mut ObjectHunk<'b>,
    number: u32,
) -> Result<()> {
    while let Some((kind, name)) = tagged_name(r)? {
        let mut define = |r: &mut Reader<'b>, global| {
            if name.is_empty() {
                return Err(r.bad("HUNK_EXT entry without a name".into()));
            }
            if unit.global(name, global) {
                return Ok(());
            }
            Err(r.bad(format!(
                "second definition of `{}' in a Hunk unit",
                String::from_utf8_lossy(name)
            )))
        };
        let r_type = match kind {
            EXT_SYMB => {
                hunk.locals.push((name, r.long()?));
                continue;
            }
            EXT_DEF | EXT_ABS => {
                let value = r.long()?;
                let global = if kind == EXT_DEF {
                    Global::Defined(number, value)
                } else {
                    Global::Absolute(value)
                };
                define(r, global)?;
                continue;
            }
            EXT_ABSCOMMON | EXT_RELCOMMON => {
                let size = r.long()?;
                define(r, Global::Common(size))?;
                if kind == EXT_ABSCOMMON {
                    R_68K_32
                } else {
                    R_68K_PC32
                }
            }
            EXT_ABSREF32 => R_68K_32,
            EXT_RELREF16 => R_68K_PC16,
            EXT_RELREF8 => R_68K_PC8,
            EXT_DEXT32 => R_HUNK_DREL32,
            EXT_DEXT16 => R_HUNK_DREL16,
            EXT_DEXT8 => R_HUNK_DREL8,
            EXT_RELREF32 => R_68K_PC32,
            EXT_ABSREF16 => R_68K_16,
            EXT_ABSREF8 => R_68K_8,
            other => {
                return Err(Error::Unimplemented(format!(
                    "{}: HUNK_EXT entry of type {other} for `{}'",
                    r.file.display(),
                    String::from_utf8_lossy(name)
                )));
            }
        };
        define(r, Global::Undefined)?;
        let count = r.long()?;
        for offset in r.longs(count)? {
            add_fixup(r, hunk, offset, r_type, Target::Symbol(name.to_vec()))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ELF and ar output
// ---------------------------------------------------------------------------

fn too_large() -> Error {
    Error::Limit("a Hunk object is too large for an ELF object".into())
}

/// A growing string table.
struct Strings(Vec<u8>);

impl Strings {
    fn add(&mut self, name: &[u8]) -> Result<u32> {
        let at = u32::try_from(self.0.len()).map_err(|_| too_large())?;
        self.0.extend_from_slice(name);
        self.0.push(0);
        Ok(at)
    }
}

/// The addend a field holds, sign-extended.
fn field_addend(data: &[u8], offset: u32, r_type: u32) -> i64 {
    let field = |len: usize| data.get(offset as usize..)?.get(..len);
    match width(r_type) {
        1 => field(1)
            .and_then(<[u8]>::first)
            .map(|&b| i64::from(b as i8)),
        2 => field(2)
            .and_then(<[u8]>::first_chunk)
            .map(|b| i64::from(i16::from_be_bytes(*b))),
        _ => field(4)
            .and_then(<[u8]>::first_chunk)
            .map(|b| i64::from(i32::from_be_bytes(*b))),
    }
    .unwrap_or(0)
}

/// `addend` of a base-relative field that points into hunk `target`, whose
/// offset may be up to 64 KiB although the field is a signed displacement.
fn hunk_offset(unit: &Unit<'_>, target: u32, r_type: u32, addend: i64) -> i64 {
    let bias = match width(r_type) {
        1 => 0x100,
        2 => 0x1_0000,
        _ => return addend,
    };
    let unsigned = addend.saturating_add(bias);
    let fits = unit
        .hunks
        .get(target as usize)
        .is_some_and(|hunk| unsigned <= i64::from(hunk.size));
    if addend < 0 && fits { unsigned } else { addend }
}

/// `unit` as an ELF32 m68k relocatable object.
fn elf_object(unit: &Unit<'_>, file: &Path) -> Result<Vec<u8>> {
    type F = Elf32Be;
    let count = |n: usize| u32::try_from(n).map_err(|_| too_large());
    let hunks = count(unit.hunks.len())?;
    let relocated = unit.hunks.iter().filter(|h| !h.fixups.is_empty()).count();
    // The null section, the hunks, their relocations, .symtab, .strtab and
    // .shstrtab.
    let sections = unit.hunks.len().saturating_add(relocated).saturating_add(4);
    // Indices from SHN_LORESERVE on need another table.
    let sections = u16::try_from(sections)
        .ok()
        .filter(|&n| n < 0xff00)
        .ok_or_else(|| {
            Error::Limit(format!(
                "{}: a Hunk unit has too many hunks ({hunks})",
                file.display()
            ))
        })?;
    let symtab_index = sections.saturating_sub(3);

    let mut shstrtab = Strings(vec![0]);
    let mut strtab = Strings(vec![0]);
    let mut out = vec![0u8; <<F as ElfFormat>::Ehdr as RawRecord>::SIZE];
    let mut headers = vec![SectionHeader::default()];
    let pad = |out: &mut Vec<u8>| {
        out.resize(out.len().next_multiple_of(4), 0);
    };

    // Symbols: the sections', the locals, then the globals.
    let mut symbols = vec![RawSymbol::default()];
    let index_of = |hunk: usize| u16::try_from(hunk.saturating_add(1)).map_err(|_| too_large());
    for index in 0..unit.hunks.len() {
        symbols.push(RawSymbol {
            st_info: (STB_LOCAL << 4) | STT_SECTION,
            st_shndx: index_of(index)?,
            ..RawSymbol::default()
        });
    }
    for (index, hunk) in unit.hunks.iter().enumerate() {
        for (name, value) in &hunk.locals {
            let global = unit.globals.get(name);
            let same = count(index).is_ok_and(|i| global == Some(&Global::Defined(i, *value)));
            if name.is_empty() || same {
                // `HUNK_SYMBOL` lists the exported symbols again.
                continue;
            }
            symbols.push(RawSymbol {
                st_name: strtab.add(name)?,
                st_info: (STB_LOCAL << 4) | STT_NOTYPE,
                st_shndx: index_of(index)?,
                st_value: u64::from(*value),
                ..RawSymbol::default()
            });
        }
    }
    let first_global = count(symbols.len())?;
    let mut numbers: BTreeMap<&[u8], u32> = BTreeMap::new();
    for (&name, &global) in &unit.globals {
        numbers.insert(name, count(symbols.len())?);
        let (st_shndx, st_value, st_size, kind) = match global {
            Global::Undefined => (SHN_UNDEF, 0, 0, STT_NOTYPE),
            Global::Common(size) => (SHN_COMMON, ALIGN, u64::from(size), STT_OBJECT),
            Global::Defined(hunk, value) => {
                (index_of(hunk as usize)?, u64::from(value), 0, STT_NOTYPE)
            }
            Global::Absolute(value) => (SHN_ABS, u64::from(value), 0, STT_NOTYPE),
        };
        symbols.push(RawSymbol {
            st_name: strtab.add(name)?,
            st_info: (STB_GLOBAL << 4) | kind,
            st_other: 0,
            st_shndx,
            st_value,
            st_size,
        });
    }

    let mut names = Vec::with_capacity(unit.hunks.len());
    for hunk in &unit.hunks {
        let (default, sh_type, flags) = match hunk.kind {
            Kind::Code => (b".text".as_slice(), SHT_PROGBITS, SHF_EXECINSTR),
            Kind::Data => (b".data".as_slice(), SHT_PROGBITS, SHF_WRITE),
            Kind::Bss => (b".bss".as_slice(), SHT_NOBITS, SHF_WRITE),
        };
        let name = if hunk.name.is_empty() {
            default
        } else {
            hunk.name
        };
        let name = memory::with_suffix(name, hunk.memory);
        headers.push(SectionHeader {
            sh_name: shstrtab.add(&name)?,
            sh_type,
            sh_flags: SHF_ALLOC | flags,
            sh_offset: u64::from(count(out.len())?),
            sh_size: u64::from(hunk.size),
            sh_addralign: ALIGN,
            ..SectionHeader::default()
        });
        names.push(name);
        out.extend_from_slice(hunk.data);
        pad(&mut out);
    }
    for (index, (hunk, name)) in unit.hunks.iter().zip(&names).enumerate() {
        if hunk.fixups.is_empty() {
            continue;
        }
        let offset = out.len();
        for fixup in &hunk.fixups {
            let symbol = match &fixup.target {
                Target::Hunk(hunk) => hunk.saturating_add(1),
                Target::Symbol(name) => numbers.get(name.as_slice()).copied().unwrap_or(0),
            };
            let mut addend = field_addend(hunk.data, fixup.offset, fixup.r_type);
            if let Target::Hunk(target) = fixup.target
                && is_base_relative(fixup.r_type)
            {
                addend = hunk_offset(unit, target, fixup.r_type, addend);
            }
            let rela = F::encode_rela(&Relocation {
                offset: u64::from(fixup.offset),
                symbol,
                r_type: fixup.r_type,
                addend,
            });
            out.extend_from_slice(rela.as_bytes());
        }
        headers.push(SectionHeader {
            sh_name: shstrtab.add(&[b".rela".as_slice(), name].concat())?,
            sh_type: SHT_RELA,
            sh_flags: SHF_INFO_LINK,
            sh_offset: u64::from(count(offset)?),
            sh_size: u64::from(count(out.len().saturating_sub(offset))?),
            sh_link: u32::from(symtab_index),
            sh_info: u32::from(index_of(index)?),
            sh_addralign: 4,
            sh_entsize: <<F as ElfFormat>::Rela as RawRecord>::SIZE as u64,
            ..SectionHeader::default()
        });
    }

    let offset = out.len();
    for symbol in &symbols {
        out.extend_from_slice(F::encode_sym(symbol).as_bytes());
    }
    headers.push(SectionHeader {
        sh_name: shstrtab.add(b".symtab")?,
        sh_type: SHT_SYMTAB,
        sh_offset: u64::from(count(offset)?),
        sh_size: u64::from(count(out.len().saturating_sub(offset))?),
        sh_link: u32::from(symtab_index.saturating_add(1)),
        sh_info: first_global,
        sh_addralign: 4,
        sh_entsize: <<F as ElfFormat>::Sym as RawRecord>::SIZE as u64,
        ..SectionHeader::default()
    });
    let strtab_name = shstrtab.add(b".strtab")?;
    let shstrtab_name = shstrtab.add(b".shstrtab")?;
    for (sh_name, table) in [(strtab_name, &strtab.0), (shstrtab_name, &shstrtab.0)] {
        headers.push(SectionHeader {
            sh_name,
            sh_type: SHT_STRTAB,
            sh_offset: u64::from(count(out.len())?),
            sh_size: u64::from(count(table.len())?),
            sh_addralign: 1,
            ..SectionHeader::default()
        });
        out.extend_from_slice(table);
    }
    pad(&mut out);
    let e_shoff = u64::from(count(out.len())?);
    for header in &headers {
        out.extend_from_slice(F::encode_shdr(header).as_bytes());
    }
    let header = F::encode_ehdr(&FileHeader {
        ident_version: 1,
        e_type: 1, // ET_REL
        e_machine: EM_68K,
        e_version: 1,
        e_shoff,
        e_shnum: sections,
        e_shstrndx: sections.saturating_sub(1),
        ..FileHeader::default()
    });
    let header = header.as_bytes();
    out.get_mut(..header.len())
        .ok_or_else(too_large)?
        .copy_from_slice(header);
    Ok(out)
}

/// A regular GNU `ar` archive, without a symbol index: the input stage
/// reads the members instead.
fn archive(members: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut names = Vec::new();
    let mut offsets = Vec::with_capacity(members.len());
    for (name, _) in members {
        offsets.push(names.len());
        names.extend_from_slice(name);
        names.extend_from_slice(b"/\n");
    }
    let mut out = b"!<arch>\n".to_vec();
    let mut add = |name: String, data: &[u8]| {
        let header = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            644,
            data.len()
        );
        if header.len() != 60 {
            return Err(too_large());
        }
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(data);
        if !out.len().is_multiple_of(2) {
            out.push(b'\n');
        }
        Ok(())
    };
    add("//".into(), &names)?;
    for ((_, data), offset) in members.iter().zip(offsets) {
        add(format!("/{offset}"), data)?;
    }
    Ok(out)
}

/// Whether `block`, a file's first longword, starts a Hunk file.
#[must_use]
pub fn is_hunk(block: u32) -> bool {
    matches!(block, HUNK_UNIT | HUNK_LIB | HUNK_HEADER)
}

/// The number of the block that starts a hunk with memory attribute `mask`,
/// and the longword that follows it when the attribute needs one.
#[must_use]
pub(super) fn hunk_block(kind: Kind, mask: u32) -> (u32, Option<u32>) {
    let flags = memory::flags(mask);
    let block = match kind {
        Kind::Code => HUNK_CODE,
        Kind::Data => HUNK_DATA,
        Kind::Bss => HUNK_BSS,
    };
    let extra = matches!(flags, MemFlags::Explicit(_)).then_some(mask);
    (block | flags.bits(), extra)
}
