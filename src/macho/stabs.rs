//! The STABS debug map.
//!
//! Mach-O executables do not carry DWARF: it stays in the object files, and
//! `dsymutil` (or the debugger) finds it through a debug map of STABS
//! entries in the symbol table. For each object with a compile unit, as lld
//! writes it:
//!
//! - `N_SO` with the source file path (compilation directory joined with the
//!   unit's name);
//! - `N_OSO` with the object's absolute path (`archive(member)` for archive
//!   members, minus `-oso_prefix`), `n_sect` = the CPU subtype, `n_desc` = 1
//!   and the object's modification time as the value;
//! - for each of its symbols in the output: `N_FUN` with the address, then
//!   `N_FUN` with the size, for code; `N_GSYM` (external) or `N_STSYM`
//!   (local) for data;
//! - `N_SO` with an empty name and `n_sect` = 1 to close the file.
//!
//! A relocatable object (`-r`) gets the entries Apple's `ld -r` writes
//! instead: `N_BNSYM` and `N_ENSYM` (with the size) around the two `N_FUN`
//! entries, and `N_GSYM` without an address or a section (the symbol of
//! that name has them).
//!
//! Only the compile unit's name and directory are read from the DWARF.
//!
//! An object without DWARF that has a debug map of its own (the output of
//! `-r`, which describes the objects that went into it) passes it through:
//! its entries follow the code and data they describe, as in ld64, and
//! those of code and data that are not in the output are dropped.

#![deny(clippy::arithmetic_side_effects)]

use crate::macho::read::bytes::{read_sleb, read_uleb};
use crate::macho::read::consts::{N_BNSYM, N_ENSYM, N_FUN, N_GSYM, N_OSO, N_SECT, N_SO, N_STSYM};

use super::addr::Addresses;
use super::buf::{get32, get64, to_u64, to_usize};
use super::object::LinkObject;
use super::reloc::Value;
use super::state::NONE;
use super::symtab::Nlist;
use super::unwind::is_code;

const DW_AT_NAME: u64 = 0x03;
const DW_AT_COMP_DIR: u64 = 0x1b;
const DW_AT_STR_OFFSETS_BASE: u64 = 0x72;

/// A string attribute before the string sections are consulted.
#[derive(Clone, Copy)]
enum StringValue {
    Inline(usize, usize),
    Strp(u64),
    LineStrp(u64),
    Strx(u64),
}

fn section<'a>(object: &LinkObject<'a>, name: &[u8]) -> Option<&'a [u8]> {
    let (index, _) = object.file.find_section(b"__DWARF", name)?;
    object.file.section_data(index).ok()
}

fn cstring(data: &[u8], offset: u64) -> Option<&[u8]> {
    let rest = data.get(to_usize(offset)..)?;
    rest.get(..rest.iter().position(|&b| b == 0)?)
}

/// Skips (or reads) one attribute value of `form` at `*pos`. Returns the
/// value for integer forms and the string for string forms.
#[allow(clippy::too_many_lines)]
fn read_form(
    info: &[u8],
    pos: &mut usize,
    form: u64,
    address_size: usize,
    offset_size: usize,
    implicit: i64,
) -> Option<(u64, Option<StringValue>)> {
    let take = |pos: &mut usize, n: usize| -> Option<usize> {
        let start = *pos;
        *pos = pos.checked_add(n)?;
        (*pos <= info.len()).then_some(start)
    };
    let uint = |at: usize, n: usize| -> Option<u64> {
        let bytes = info.get(at..at.checked_add(n)?)?;
        let mut value = 0u64;
        for (i, &b) in bytes.iter().enumerate() {
            value |= u64::from(b).checked_shl(u32::try_from(i.checked_mul(8)?).ok()?)?;
        }
        Some(value)
    };
    Some(match form {
        0x01 => (uint(take(pos, address_size)?, address_size)?, None), // addr
        0x0b | 0x11 | 0x0c | 0x29 => (uint(take(pos, 1)?, 1)?, None),  // data1 ref1 flag addrx1
        0x25 => {
            let v = uint(take(pos, 1)?, 1)?;
            (v, Some(StringValue::Strx(v)))
        }
        0x05 | 0x12 | 0x2a => (uint(take(pos, 2)?, 2)?, None), // data2 ref2 addrx2
        0x26 => {
            let v = uint(take(pos, 2)?, 2)?;
            (v, Some(StringValue::Strx(v)))
        }
        0x2b => (uint(take(pos, 3)?, 3)?, None), // addrx3
        0x27 => {
            let v = uint(take(pos, 3)?, 3)?;
            (v, Some(StringValue::Strx(v)))
        }
        0x06 | 0x13 | 0x2c | 0x1c => (uint(take(pos, 4)?, 4)?, None), // data4 ref4 addrx4 ref_sup4
        0x28 => {
            let v = uint(take(pos, 4)?, 4)?;
            (v, Some(StringValue::Strx(v)))
        }
        0x07 | 0x14 | 0x20 => (uint(take(pos, 8)?, 8)?, None), // data8 ref8 ref_sig8
        0x1e => {
            take(pos, 16)?;
            (0, None)
        }
        0x0f | 0x15 | 0x1b | 0x22 | 0x23 => (read_uleb(info, pos)?, None), // udata ref_udata addrx loclistx rnglistx
        0x0d => (read_sleb(info, pos)? as u64, None),
        0x1a => {
            let v = read_uleb(info, pos)?;
            (v, Some(StringValue::Strx(v)))
        }
        0x08 => {
            let start = *pos;
            let len = info.get(start..)?.iter().position(|&b| b == 0)?;
            *pos = start.checked_add(len)?.checked_add(1)?;
            (0, Some(StringValue::Inline(start, len)))
        }
        0x0e => {
            let v = uint(take(pos, offset_size)?, offset_size)?;
            (v, Some(StringValue::Strp(v)))
        }
        0x1f => {
            let v = uint(take(pos, offset_size)?, offset_size)?;
            (v, Some(StringValue::LineStrp(v)))
        }
        0x10 | 0x17 | 0x1d => (uint(take(pos, offset_size)?, offset_size)?, None), // ref_addr sec_offset strp_sup
        0x0a => {
            let n = usize::from(*info.get(take(pos, 1)?)?);
            take(pos, n)?;
            (0, None)
        }
        0x03 => {
            let n = to_usize(uint(take(pos, 2)?, 2)?);
            take(pos, n)?;
            (0, None)
        }
        0x04 => {
            let n = to_usize(uint(take(pos, 4)?, 4)?);
            take(pos, n)?;
            (0, None)
        }
        0x09 | 0x18 => {
            let n = to_usize(read_uleb(info, pos)?);
            take(pos, n)?;
            (0, None)
        }
        0x19 => (1, None),
        0x21 => (implicit as u64, None),
        0x16 => {
            let form = read_uleb(info, pos)?;
            return read_form(info, pos, form, address_size, offset_size, implicit);
        }
        _ => return None,
    })
}

/// The source file of `object`'s first compile unit: its `DW_AT_name`,
/// joined to `DW_AT_comp_dir` unless absolute.
#[must_use]
pub fn source_file(object: &LinkObject<'_>) -> Option<Vec<u8>> {
    let info = section(object, b"__debug_info")?;
    let abbrev = section(object, b"__debug_abbrev")?;
    let mut pos = 0usize;
    let mut length = u64::from(get32(info, 0)?);
    let offset_size = if length == 0xffff_ffff {
        length = get64(info, 4)?;
        pos = 12;
        8
    } else {
        pos = pos.checked_add(4)?;
        4
    };
    let _ = length;
    let version = u16::from_le_bytes([*info.get(pos)?, *info.get(pos.checked_add(1)?)?]);
    pos = pos.checked_add(2)?;
    let read_offset = |at: usize| -> Option<u64> {
        if offset_size == 8 {
            get64(info, at)
        } else {
            get32(info, at).map(u64::from)
        }
    };
    let (abbrev_offset, address_size) = if version >= 5 {
        let _unit_type = *info.get(pos)?;
        let address_size = usize::from(*info.get(pos.checked_add(1)?)?);
        let abbrev_offset = read_offset(pos.checked_add(2)?)?;
        pos = pos.checked_add(2)?.checked_add(offset_size)?;
        (abbrev_offset, address_size)
    } else {
        let abbrev_offset = read_offset(pos)?;
        pos = pos.checked_add(offset_size)?;
        let address_size = usize::from(*info.get(pos)?);
        pos = pos.checked_add(1)?;
        (abbrev_offset, address_size)
    };
    let code = read_uleb(info, &mut pos)?;

    // Find the abbreviation.
    let mut apos = to_usize(abbrev_offset);
    let specs = loop {
        let this = read_uleb(abbrev, &mut apos)?;
        if this == 0 {
            return None;
        }
        let _tag = read_uleb(abbrev, &mut apos)?;
        apos = apos.checked_add(1)?;
        let mut specs = Vec::new();
        loop {
            let name = read_uleb(abbrev, &mut apos)?;
            let form = read_uleb(abbrev, &mut apos)?;
            if name == 0 && form == 0 {
                break;
            }
            let implicit = if form == 0x21 {
                read_sleb(abbrev, &mut apos)?
            } else {
                0
            };
            specs.push((name, form, implicit));
        }
        if this == code {
            break specs;
        }
    };

    let mut name = None;
    let mut dir = None;
    let mut str_offsets_base = None;
    for (attribute, form, implicit) in specs {
        let (value, string) = read_form(info, &mut pos, form, address_size, offset_size, implicit)?;
        match attribute {
            DW_AT_NAME => name = string,
            DW_AT_COMP_DIR => dir = string,
            DW_AT_STR_OFFSETS_BASE => str_offsets_base = Some(value),
            _ => {}
        }
    }
    let resolve = |value: StringValue| -> Option<Vec<u8>> {
        Some(match value {
            StringValue::Inline(start, len) => info.get(start..start.checked_add(len)?)?.to_vec(),
            StringValue::Strp(offset) => {
                cstring(section(object, b"__debug_str")?, offset)?.to_vec()
            }
            StringValue::LineStrp(offset) => {
                cstring(section(object, b"__debug_line_str")?, offset)?.to_vec()
            }
            StringValue::Strx(index) => {
                let offsets = section(object, b"__debug_str_offs")?;
                let base = str_offsets_base.unwrap_or(8);
                let at = base.checked_add(index.checked_mul(to_u64(offset_size))?)?;
                let offset = if offset_size == 8 {
                    get64(offsets, to_usize(at))?
                } else {
                    u64::from(get32(offsets, to_usize(at))?)
                };
                cstring(section(object, b"__debug_str")?, offset)?.to_vec()
            }
        })
    };
    let name = resolve(name?)?;
    if name.starts_with(b"/") {
        return Some(name);
    }
    let mut path = match dir {
        Some(dir) => resolve(dir)?,
        None => Vec::new(),
    };
    if !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(&name);
    Some(path)
}

/// The `N_OSO` path of file `file`.
fn object_path(addresses: &Addresses<'_, '_>, file: usize) -> Vec<u8> {
    let Some(input) = addresses.link.files.get(file).and_then(|f| f.file) else {
        return Vec::new();
    };
    let path = input.container_path();
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let mut bytes = path.as_os_str().as_encoded_bytes().to_vec();
    if let Some(member) = input.member() {
        bytes.push(b'(');
        bytes.extend_from_slice(member.as_bytes());
        bytes.push(b')');
    }
    if let Some(prefix) = &addresses.link.config.oso_prefix {
        let prefix = prefix.as_os_str().as_encoded_bytes();
        if !prefix.is_empty()
            && let Some(rest) = bytes.strip_prefix(prefix)
        {
            bytes = rest.to_vec();
        }
    }
    bytes
}

/// Builds the debug map for the object symbols `symbols` (file and symbol
/// table index) that the symbol table contains. Objects without DWARF that
/// carry a debug map of their own (the output of `-r`) pass it through.
#[must_use]
pub fn build(addresses: &Addresses<'_, '_>, symbols: &[(usize, u32)]) -> Vec<Nlist> {
    let link = addresses.link;
    let mut ordered: Vec<(usize, u32)> = symbols.to_vec();
    ordered.sort_by_key(|&(file, _)| file);
    let cpu_subtype = u8::try_from(link.config.arch.cpu_subtype & 0xff).unwrap_or(0);
    let mut out = Vec::new();
    let mut rest = ordered.as_slice();
    for file in 0..link.files.len() {
        let count = rest.iter().take_while(|&&(f, _)| f == file).count();
        let (mine, later) = rest.split_at(count);
        rest = later;
        let Some(object) = link.object(file) else {
            continue;
        };
        match source_file(object) {
            Some(source) => describe(addresses, file, object, source, cpu_subtype, mine, &mut out),
            None => carry(addresses, file, object, &mut out),
        }
    }
    out
}

fn stab(n_type: u8, name: Vec<u8>, n_sect: u8, n_desc: u16, n_value: u64) -> Nlist {
    Nlist {
        name,
        n_type,
        n_sect,
        n_desc,
        n_value,
    }
}

/// The ordinal of the output section holding `address`, which is in atom
/// `atom` (global numbering).
fn section_ordinal(addresses: &Addresses<'_, '_>, atom: usize, address: u64) -> u8 {
    let layout = addresses.layout;
    let index = match layout.atom_section.get(atom) {
        Some(&section) if section != NONE => Some(to_usize(u64::from(section))),
        _ => layout
            .sections
            .iter()
            .position(|s| address >= s.addr && address < s.end().max(s.addr.saturating_add(1))),
    };
    index
        .and_then(|i| u8::try_from(i.saturating_add(1)).ok())
        .unwrap_or(0)
}

/// The debug map entries of an object with DWARF: `symbols` are its symbols
/// in the output.
fn describe(
    addresses: &Addresses<'_, '_>,
    file: usize,
    object: &LinkObject<'_>,
    source: Vec<u8>,
    cpu_subtype: u8,
    symbols: &[(usize, u32)],
    out: &mut Vec<Nlist>,
) {
    let link = addresses.link;
    // A relocatable object gets the entries Apple's `ld -r` writes, which
    // is what Apple's linker reads back.
    let ld64_form = link.config.is_relocatable();
    let mut source = Some(source);
    for &(_, symbol) in symbols {
        let Ok(entry) = object.file.symbols().get(symbol) else {
            continue;
        };
        if entry.n_type & 0x0e != N_SECT {
            continue;
        }
        let Some(Value::Address(address)) = addresses.object_symbol(file, symbol) else {
            continue;
        };
        let Some(atom) = object.atoms.symbol_atom(symbol) else {
            continue;
        };
        let Some(section) = object.file.section_by_ordinal(u32::from(entry.n_sect)) else {
            continue;
        };
        if let Some(source) = source.take() {
            out.push(stab(N_SO, source, 0, 0, 0));
            let mtime = link.files.get(file).map_or(0, |f| f.mtime);
            out.push(stab(
                N_OSO,
                object_path(addresses, file),
                cpu_subtype,
                1,
                mtime,
            ));
        }
        let n_sect = section_ordinal(addresses, link.atom_id(file, atom), address);
        let external = entry.is_external() && !entry.is_private_external();
        if is_code(section.segname, section.sectname, section.flags) {
            let size = symbol_size(object, symbol);
            if ld64_form {
                out.push(stab(N_BNSYM, Vec::new(), n_sect, 0, address));
            }
            out.push(stab(N_FUN, entry.name.to_vec(), n_sect, 0, address));
            out.push(stab(N_FUN, Vec::new(), 0, 0, size));
            if ld64_form {
                out.push(stab(N_ENSYM, Vec::new(), n_sect, 0, size));
            }
        } else if external && ld64_form {
            out.push(stab(N_GSYM, entry.name.to_vec(), 0, 0, 0));
        } else {
            let kind = if external { N_GSYM } else { N_STSYM };
            out.push(stab(kind, entry.name.to_vec(), n_sect, 0, address));
        }
    }
    if source.is_none() {
        out.push(stab(N_SO, Vec::new(), 1, 0, 0));
    }
}

/// Where the address `value` of input section ordinal `n_sect` of `object`
/// went: the output section ordinal and address, or `None` when what was
/// there is not in the output.
fn moved(
    addresses: &Addresses<'_, '_>,
    file: usize,
    object: &LinkObject<'_>,
    n_sect: u8,
    value: u64,
) -> Option<(u8, u64)> {
    let link = addresses.link;
    let index = usize::from(n_sect).checked_sub(1)?;
    let section = object.file.sections().get(index)?;
    let offset = value.checked_sub(section.addr)?;
    let atom = super::state::atom_containing(object, index, offset)?;
    if !link.is_live(file, atom) {
        return None;
    }
    let info = object.atoms.atoms().get(atom)?;
    let id = link.atom_id(file, atom);
    let address = addresses
        .layout
        .atom_address(id)?
        .checked_add(offset.checked_sub(info.offset)?)?;
    Some((section_ordinal(addresses, id, address), address))
}

/// Passes the debug map of an object without DWARF through (the output of
/// an earlier `-r`): `N_SO` and `N_OSO` entries are copied, entries with an
/// address follow what they describe, and those of functions and data that
/// are not in the output are dropped, along with files left empty.
fn carry(
    addresses: &Addresses<'_, '_>,
    file: usize,
    object: &LinkObject<'_>,
    out: &mut Vec<Nlist>,
) {
    // Where the current source file's entries start in `out`, and whether
    // it has any entry besides `N_SO` and `N_OSO`.
    let mut group: Option<(usize, bool)> = None;
    // Inside the entries of a function that was dropped: up to its
    // `N_ENSYM` (2) or, without `N_BNSYM`, the size after its `N_FUN` (1).
    let mut dropped = 0u8;
    // The output section of the last entry with an address.
    let mut function_sect = 0u8;
    // The section symbols by name, once an `N_GSYM` asks.
    let mut names: Option<hashbrown::HashMap<&[u8], (u8, u64)>> = None;
    for symbol in object.file.symbols().iter_all().flatten() {
        if !symbol.is_stab() {
            continue;
        }
        let n_type = symbol.n_type;
        let copy = |n_sect: u8, n_value: u64| {
            stab(n_type, symbol.name.to_vec(), n_sect, symbol.n_desc, n_value)
        };
        match n_type {
            N_SO if symbol.name.is_empty() => {
                // The end of a source file.
                match group.take() {
                    Some((start, false)) => out.truncate(start),
                    _ => out.push(copy(symbol.n_sect, symbol.n_value)),
                }
                dropped = 0;
            }
            N_SO => {
                // A directory and a file name may come as two entries.
                if group.is_none() {
                    group = Some((out.len(), false));
                }
                out.push(copy(symbol.n_sect, symbol.n_value));
            }
            N_OSO => out.push(copy(symbol.n_sect, symbol.n_value)),
            N_GSYM if symbol.n_sect == 0 => {
                // ld64's form: found by name.
                let named = names.get_or_insert_with(|| {
                    object
                        .file
                        .symbols()
                        .iter()
                        .flatten()
                        .filter(|s| s.n_type & 0x0e == N_SECT)
                        .map(|s| (s.name, (s.n_sect, s.n_value)))
                        .collect()
                });
                let kept = named.get(symbol.name).is_none_or(|&(n_sect, value)| {
                    moved(addresses, file, object, n_sect, value).is_some()
                });
                if kept {
                    out.push(copy(0, symbol.n_value));
                    if let Some(group) = &mut group {
                        group.1 = true;
                    }
                }
            }
            N_BNSYM | N_STSYM | N_FUN | N_GSYM
                if symbol.n_sect != 0 && !(n_type == N_FUN && symbol.name.is_empty()) =>
            {
                match moved(addresses, file, object, symbol.n_sect, symbol.n_value) {
                    Some((n_sect, address)) => {
                        dropped = 0;
                        function_sect = n_sect;
                        out.push(copy(n_sect, address));
                        if let Some(group) = &mut group {
                            group.1 = true;
                        }
                    }
                    None if n_type == N_BNSYM => dropped = 2,
                    None if n_type == N_FUN => dropped = dropped.max(1),
                    None => {}
                }
            }
            N_FUN | N_ENSYM => {
                // The size of the function before it.
                if dropped == 0 {
                    // `N_ENSYM` names its function's section.
                    let n_sect = if n_type == N_ENSYM && symbol.n_sect != 0 {
                        function_sect
                    } else {
                        symbol.n_sect
                    };
                    out.push(copy(n_sect, symbol.n_value));
                }
                if n_type == N_ENSYM || dropped == 1 {
                    dropped = 0;
                }
            }
            _ => {
                out.push(copy(symbol.n_sect, symbol.n_value));
                if let Some(group) = &mut group {
                    group.1 = true;
                }
            }
        }
    }
    if let Some((start, false)) = group {
        out.truncate(start);
    }
}

/// The size of a symbol: up to the next symbol of its atom, or the atom's
/// end.
fn symbol_size(object: &LinkObject<'_>, symbol: u32) -> u64 {
    let Some(atom) = object.atoms.symbol_atom(symbol) else {
        return 0;
    };
    let Ok(entry) = object.file.symbols().get(symbol) else {
        return 0;
    };
    let Some(section) = object.file.section_by_ordinal(u32::from(entry.n_sect)) else {
        return 0;
    };
    let Some(info) = object.atoms.atoms().get(atom) else {
        return 0;
    };
    let end = section
        .addr
        .saturating_add(info.offset)
        .saturating_add(info.size);
    let next = object
        .atoms
        .atom_symbols(atom)
        .iter()
        .filter_map(|&s| object.file.symbols().get(s).ok())
        .map(|s| s.n_value)
        .filter(|&v| v > entry.n_value)
        .min()
        .unwrap_or(end);
    next.min(end).saturating_sub(entry.n_value)
}
