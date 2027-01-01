//! Line-only DWARF for final ELF links. A line program alone is not
//! sufficient for consumers such as addr2line: they find it through a
//! compilation unit's DW_AT_stmt_list and address ranges. Rebuild those
//! units after relocation, before output compression.

use super::debug_names::push_uleb;
use super::gdb_index::input::{Malformed, Reader};
use super::gdb_index::unit::{self, AbbrevTable};
use crate::error::{Error, Result};

/// Keep the line programs, the units to reduce, and the tables needed
/// by DWARF 2–5 string, address and range attributes.
pub(crate) fn discard(name: &[u8]) -> bool {
    if let Some(suffix) = name
        .strip_prefix(b".debug_")
        .or_else(|| name.strip_prefix(b".zdebug_"))
    {
        return !matches!(
            suffix,
            b"info"
                | b"abbrev"
                | b"line"
                | b"line_str"
                | b"str"
                | b"str_offsets"
                | b"addr"
                | b"ranges"
                | b"rnglists"
        );
    }
    name == b".gdb_index" || name.starts_with(b".stab") || name.starts_with(b".gnu.debuglto_")
}

fn keep_attribute(at: u64) -> bool {
    matches!(
        at,
        unit::DW_AT_NAME | unit::DW_AT_LANGUAGE | unit::DW_AT_LOW_PC | unit::DW_AT_HIGH_PC
        | unit::DW_AT_ENTRY_PC | unit::DW_AT_RANGES
        | 0x10 // DW_AT_stmt_list
        | 0x1b // DW_AT_comp_dir
        | 0x25 // DW_AT_producer
        | 0x72 // DW_AT_str_offsets_base
        | 0x73 // DW_AT_addr_base
        | 0x74 // DW_AT_rnglists_base
        | 0x2132 // DW_AT_GNU_ranges_base
        | 0x2133 // DW_AT_GNU_addr_base
    )
}

fn push_sleb(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn put_offset(out: &mut [u8], at: usize, size: usize, value: usize, big: bool) -> Result<()> {
    let dest = out
        .get_mut(at..at.saturating_add(size))
        .ok_or_else(|| Error::Internal("reduced DWARF header size".into()))?;
    if size == 4 {
        let word = u32::try_from(value)
            .map_err(|_| Error::Limit("reduced DWARF32 offset exceeds 4 GiB".into()))?;
        dest.copy_from_slice(&if big {
            word.to_be_bytes()
        } else {
            word.to_le_bytes()
        });
    } else {
        let word = value as u64;
        dest.copy_from_slice(&if big {
            word.to_be_bytes()
        } else {
            word.to_le_bytes()
        });
    }
    Ok(())
}

/// Rebuild the two sections in unit order. All retained attribute values
/// already point into their final tables. No retained attribute refers to
/// another DIE, so a unit can move without fixing up any references.
pub(crate) fn reduce(info: &[u8], abbrev: &[u8], big: bool) -> Result<(Vec<u8>, Vec<u8>)> {
    let bad_info = |e: Malformed| Error::malformed(".debug_info", e.offset as u64, e.what);
    let mut units = Vec::new();
    let mut tables = Vec::new();
    let mut offsets = hashbrown::HashMap::<Vec<u8>, usize>::new();
    let mut cached = None;
    let mut at = 0;
    while at < info.len() {
        let header =
            unit::read_header(info, big, 0, at, false, |_, raw| (raw, None)).map_err(bad_info)?;
        at = header.end;
        if header.is_type_unit() {
            continue;
        }
        let mut r = Reader::at(&info[..header.end], header.first_die, big);
        let code = r.uleb().map_err(bad_info)?;
        let offset = header.abbrev.0;
        if !matches!(cached, Some((old, _)) if old == offset) {
            let table = AbbrevTable::parse(abbrev, offset, big)
                .map_err(|e| Error::malformed(".debug_abbrev", e.offset as u64, e.what))?;
            cached = Some((offset, table));
        }
        let root = cached
            .as_ref()
            .and_then(|(_, table)| table.get(code))
            .ok_or_else(|| bad_info(r.error("unknown root abbreviation")))?;
        let start = units.len();
        units.extend_from_slice(&info[header.offset..header.first_die]);
        units.push(1); // Each table has just one abbreviation.
        let mut definition = vec![1];
        push_uleb(&mut definition, root.tag);
        definition.push(0); // DW_CHILDREN_no
        for &(attr, form, implicit) in &root.attrs {
            let pos = r.pos();
            unit::skip_value(&mut r, form, &header).map_err(bad_info)?;
            if keep_attribute(attr) {
                push_uleb(&mut definition, attr);
                push_uleb(&mut definition, form);
                if form == 0x21 {
                    // DW_FORM_implicit_const
                    push_sleb(&mut definition, implicit);
                }
                units.extend_from_slice(&info[pos..r.pos()]);
            }
        }
        definition.extend_from_slice(&[0, 0, 0]); // end of attributes and table
        let abbrev_offset = *offsets.entry_ref(definition.as_slice()).or_insert_with(|| {
            let offset = tables.len();
            tables.extend_from_slice(&definition);
            offset
        });
        // DWARF64's length follows a four-byte escape word. In DWARF 5
        // the unit type and address size precede the abbreviation offset.
        let size = header.offset_size;
        let length_at = start.saturating_add(if size == 8 { 4 } else { 0 });
        let body = length_at.saturating_add(size);
        let length = units.len().saturating_sub(body);
        put_offset(&mut units, length_at, size, length, big)?;
        let field = body.saturating_add(if header.version >= 5 { 4 } else { 2 });
        put_offset(&mut units, field, size, abbrev_offset, big)?;
    }
    Ok((units, tables))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_units_keep_implicit_constants_and_share_abbreviations() {
        // A root with DW_AT_language (implicit -7), DW_AT_stmt_list and
        // DW_AT_macros. Drop the macro pointer and a child subprogram.
        let abbrev = [
            1, 17, 1, 0x13, 0x21, 0x79, 0x10, 0x17, 0x79, 0x17, 0, 0, 2, 46, 0, 0, 0, 0,
        ];
        for big in [false, true] {
            for size in [4usize, 8] {
                let length_at = if size == 4 { 0usize } else { 4 };
                let body = length_at + size;
                let mut info = vec![0xff; length_at];
                info.resize(body, 0);
                info.extend_from_slice(if big { &[0, 5] } else { &[5, 0] });
                info.extend_from_slice(&[1, 8]);
                info.resize(info.len() + size, 0);
                info.push(1);
                info.resize(info.len() + size, 3);
                let end = info.len();
                info.resize(end + size, 7);
                info.extend_from_slice(&[2, 0]);
                let length = info.len() - body;
                put_offset(&mut info, length_at, size, length, big).unwrap();
                for cut in 1..info.len() {
                    assert!(reduce(&info[..cut], &abbrev, big).is_err());
                }
                let (units, tables) = reduce(&info.repeat(2), &abbrev, big).unwrap();
                assert_eq!(tables, [1, 17, 0, 0x13, 0x21, 0x79, 0x10, 0x17, 0, 0, 0]);
                info.truncate(end);
                put_offset(&mut info, length_at, size, end - body, big).unwrap();
                assert_eq!(units, info.repeat(2));
                assert_eq!(reduce(&units, &tables, big).unwrap(), (units, tables));
            }
        }
    }

    #[test]
    fn malformed_headers_and_root_attributes_are_errors() {
        // DWARF 4, one root DIE. Its DW_AT_name string never terminates.
        let info = [9, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1, b'x'];
        let abbrev = [1, 17, 0, 3, 8, 0, 0, 0];
        assert!(reduce(&info, &abbrev, false).is_err());
        assert!(reduce(&info, &abbrev[..6], false).is_err());
        assert!(reduce(&info, &[0], false).is_err());
        let mut short = info;
        short[0] = 2;
        assert!(reduce(&short, &abbrev, false).is_err());
    }
}
