//! PowerPC64 `.gnu.attributes`: the object attributes GCC records in every
//! object (`Tag_GNU_Power_ABI_FP` and friends), merged into one section.
//!
//! The section is `'A'`, then vendor subsections (a length, the vendor's
//! name, then tagged sub-subsections, of which the file-level one holds
//! the attributes). It is one such structure, not a list of them, so the
//! inputs' sections cannot be concatenated: the output has one section,
//! holding the `gnu` vendor's file attributes merged as GNU ld's
//! `_bfd_elf_ppc_merge_fp_attributes` merges them:
//!
//! - `Tag_GNU_Power_ABI_FP` (4) is two fields. The float ABI (bits 0-1:
//!   hard double, soft, hard single) and the `long double` format (bits
//!   2-3: IBM, 64-bit, IEEE) are each taken from the first object that
//!   states one; an object that states another is an error, as it is to
//!   GNU ld.
//! - `Tag_GNU_Power_ABI_Vector` (8) is the first stated one, a specific
//!   ABI replacing "generic".
//! - Every other tag keeps the first value stated.
//!
//! Attributes of the default value 0 are not written, and the lengths are
//! in the byte order of the output.

use std::collections::BTreeMap;

use crate::elf::read::consts::SHT_GNU_ATTRIBUTES;
use crate::elf::read::{ElfFormat, Endian};
use crate::elf::refs::Refs;
use crate::ids::SectionId;

/// The sub-subsection tag of file-level attributes.
const TAG_FILE: u8 = 1;
/// `Tag_GNU_Power_ABI_FP`.
const ABI_FP: u64 = 4;
/// `Tag_GNU_Power_ABI_Vector`.
const ABI_VECTOR: u64 = 8;
/// `Tag_compatibility`: a number and a string.
const COMPATIBILITY: u64 = 32;
/// The vendor of the attributes merged here.
const VENDOR: &[u8] = b"gnu";

/// A value of one attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Int(u64),
    Text(Vec<u8>),
    Both(u64, Vec<u8>),
}

fn uleb(data: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*at)?;
        *at = at.checked_add(1)?;
        if shift < 64 {
            value |= u64::from(byte & 0x7f).checked_shl(shift).unwrap_or(0);
        }
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift = shift.saturating_add(7);
    }
}

fn push_uleb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// A NUL-terminated string at `at`, which is moved past it.
fn text<'a>(data: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let rest = data.get(*at..)?;
    let len = rest.iter().position(|&b| b == 0)?;
    *at = at.checked_add(len)?.checked_add(1)?;
    rest.get(..len)
}

/// The block of `data` whose length field is at `at`: the length counts
/// the field itself and the `at` bytes before it (a sub-subsection's tag).
fn block<E: Endian>(data: &[u8], at: usize) -> Option<&[u8]> {
    let field = data.get(at..at.checked_add(4)?)?;
    let len = usize::try_from(E::u32(field.try_into().ok()?)).ok()?;
    if len < at.checked_add(4)? {
        return None;
    }
    data.get(..len)
}

/// Parses the `gnu` vendor's file-level attributes of a section.
///
/// # Errors
///
/// A description of the first malformation found.
fn parse<E: Endian>(data: &[u8]) -> Result<Vec<(u64, Value)>, &'static str> {
    let mut out = Vec::new();
    let Some((&version, mut rest)) = data.split_first() else {
        return Ok(out);
    };
    if version != b'A' {
        return Err("unknown .gnu.attributes format version");
    }
    while !rest.is_empty() {
        let vendor = block::<E>(rest, 0).ok_or("truncated .gnu.attributes subsection")?;
        rest = rest.get(vendor.len()..).unwrap_or_default();
        let mut at = 4usize;
        let name = text(vendor, &mut at).ok_or("unterminated .gnu.attributes vendor name")?;
        if name != VENDOR {
            continue;
        }
        let mut subs = vendor.get(at..).unwrap_or_default();
        while !subs.is_empty() {
            let sub = block::<E>(subs, 1).ok_or("truncated .gnu.attributes sub-subsection")?;
            subs = subs.get(sub.len()..).unwrap_or_default();
            if sub.first() != Some(&TAG_FILE) {
                continue;
            }
            let mut at = 5usize;
            while at < sub.len() {
                let bad = "truncated .gnu.attributes attribute";
                let tag = uleb(sub, &mut at).ok_or(bad)?;
                // The GNU vendor's rule: `Tag_compatibility` is both, an
                // odd tag a string, an even one a number.
                let value = if tag == COMPATIBILITY {
                    let number = uleb(sub, &mut at).ok_or(bad)?;
                    Value::Both(number, text(sub, &mut at).ok_or(bad)?.to_vec())
                } else if tag & 1 == 1 {
                    Value::Text(text(sub, &mut at).ok_or(bad)?.to_vec())
                } else {
                    Value::Int(uleb(sub, &mut at).ok_or(bad)?)
                };
                out.push((tag, value));
            }
        }
    }
    Ok(out)
}

/// One field of `Tag_GNU_Power_ABI_FP`, as merged so far.
#[derive(Default)]
struct Field {
    value: u64,
    /// Index of the section that stated it.
    from: usize,
}

/// What two values of a field of `Tag_GNU_Power_ABI_FP` that differ are
/// called, the one that comes first in GNU ld's message first; `None` when
/// the two may be linked together.
fn conflict(shift: u32, a: u64, b: u64) -> Option<(&'static str, &'static str, bool)> {
    // `(first, second, whether a is the first)`. In both fields 2 is the
    // value that goes with no other: soft float, 64-bit long double.
    if (a == 2) != (b == 2) {
        return Some(if shift == 0 {
            ("hard float", "soft float", a != 2)
        } else {
            ("64-bit long double", "128-bit long double", a == 2)
        });
    }
    match (shift, a, b) {
        (0, 1, 3) => Some((
            "double-precision hard float",
            "single-precision hard float",
            true,
        )),
        (0, 3, 1) => Some((
            "double-precision hard float",
            "single-precision hard float",
            false,
        )),
        (_, 1, 3) if shift != 0 => Some(("IBM long double", "IEEE long double", true)),
        (_, 3, 1) if shift != 0 => Some(("IBM long double", "IEEE long double", false)),
        _ => None,
    }
}

/// The result of merging attribute sections.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Merged {
    /// The merged section; empty when no attribute is set.
    pub bytes: Vec<u8>,
    /// Sections that could not be read, reported as warnings.
    pub warnings: Vec<String>,
    /// ABIs that cannot be linked together, reported as errors.
    pub errors: Vec<String>,
}

/// Merges the contents of the input `.gnu.attributes` sections, named by
/// `(file, contents)` for diagnostics.
#[must_use]
pub fn merge<E: Endian>(sections: &[(String, &[u8])]) -> Merged {
    let mut merged = Merged::default();
    let mut values: BTreeMap<u64, Value> = BTreeMap::new();
    let mut fp = [Field::default(), Field::default()];
    for (index, (name, data)) in sections.iter().enumerate() {
        let attributes = match parse::<E>(data) {
            Ok(attributes) => attributes,
            Err(what) => {
                merged.warnings.push(format!("{name}: {what}"));
                continue;
            }
        };
        for (tag, value) in attributes {
            match (tag, value) {
                (ABI_FP, Value::Int(new)) => {
                    for (field, shift) in fp.iter_mut().zip([0u32, 2]) {
                        let new = (new >> shift) & 3;
                        if new == 0 || new == field.value {
                            continue;
                        }
                        if field.value == 0 {
                            *field = Field {
                                value: new,
                                from: index,
                            };
                            continue;
                        }
                        let Some((first, second, old_first)) = conflict(shift, field.value, new)
                        else {
                            continue;
                        };
                        let old = sections.get(field.from).map_or("", |s| s.0.as_str());
                        let (a, b) = if old_first {
                            (old, name.as_str())
                        } else {
                            (name.as_str(), old)
                        };
                        merged
                            .errors
                            .push(format!("{a} uses {first}, {b} uses {second}"));
                    }
                }
                (ABI_VECTOR, Value::Int(new)) => {
                    let old = values.entry(tag).or_insert(Value::Int(0));
                    // "Generic" (1) gives way to a specific vector ABI.
                    if new != 0 && matches!(old, Value::Int(0 | 1)) {
                        *old = Value::Int(new);
                    }
                }
                (_, Value::Int(0)) => {}
                (_, value) => {
                    values.entry(tag).or_insert(value);
                }
            }
        }
    }
    let fp = fp[0].value | (fp[1].value << 2);
    if fp != 0 {
        values.insert(ABI_FP, Value::Int(fp));
    }
    let mut body = Vec::new();
    for (tag, value) in &values {
        match value {
            Value::Int(0) => {}
            Value::Int(number) => {
                push_uleb(&mut body, *tag);
                push_uleb(&mut body, *number);
            }
            Value::Text(string) => {
                push_uleb(&mut body, *tag);
                body.extend_from_slice(string);
                body.push(0);
            }
            Value::Both(number, string) => {
                push_uleb(&mut body, *tag);
                push_uleb(&mut body, *number);
                body.extend_from_slice(string);
                body.push(0);
            }
        }
    }
    if body.is_empty() {
        return merged;
    }
    // 'A', the vendor's length, "gnu\0", the file tag, its length.
    let file_len = body.len().saturating_add(5);
    let vendor_len = file_len
        .saturating_add(4)
        .saturating_add(VENDOR.len())
        .saturating_add(1);
    let (Ok(file_len), Ok(vendor_len)) = (u32::try_from(file_len), u32::try_from(vendor_len))
    else {
        merged
            .warnings
            .push(".gnu.attributes is too large to write".into());
        return merged;
    };
    let mut bytes = vec![b'A'];
    bytes.extend_from_slice(&E::put_u32(vendor_len));
    bytes.extend_from_slice(VENDOR);
    bytes.push(0);
    bytes.push(TAG_FILE);
    bytes.extend_from_slice(&E::put_u32(file_len));
    bytes.extend_from_slice(&body);
    merged.bytes = bytes;
    merged
}

/// The merged `.gnu.attributes` of a link.
#[derive(Debug)]
pub struct Output {
    /// The input section whose place the merged section takes.
    pub first: SectionId,
    /// The merged contents and what was wrong with the inputs.
    pub merged: Merged,
}

/// Merges the live `SHT_GNU_ATTRIBUTES` sections of every object, in
/// input order; `None` when there are none.
#[must_use]
pub fn collect<F: ElfFormat>(refs: &Refs<'_, '_, F>) -> Option<Output> {
    let mut first = None;
    let mut sections: Vec<(String, &[u8])> = Vec::new();
    for (file_index, file) in refs.files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        for (index, section) in object.sections.iter().enumerate() {
            let Ok(index) = u32::try_from(index) else {
                break;
            };
            if section.header.sh_type != SHT_GNU_ATTRIBUTES
                || !refs.sections.is_live_in(file_index, index)
            {
                continue;
            }
            let Some(id) = refs.sections.id(file_index, index) else {
                continue;
            };
            first.get_or_insert(id);
            let data = object.section_data(section).unwrap_or_default();
            sections.push((file.display(), data));
        }
    }
    Some(Output {
        first: first?,
        merged: merge::<F::Endian>(&sections),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::read::{Big, Little};

    fn section<E: Endian>(body: &[u8]) -> Vec<u8> {
        let mut out = vec![b'A'];
        out.extend_from_slice(&E::put_u32(
            u32::try_from(body.len().saturating_add(13)).unwrap(),
        ));
        out.extend_from_slice(b"gnu\0");
        out.push(TAG_FILE);
        out.extend_from_slice(&E::put_u32(
            u32::try_from(body.len().saturating_add(5)).unwrap(),
        ));
        out.extend_from_slice(body);
        out
    }

    fn named(sections: &[Vec<u8>]) -> Vec<(String, &[u8])> {
        sections
            .iter()
            .enumerate()
            .map(|(index, data)| (format!("{index}.o"), data.as_slice()))
            .collect()
    }

    /// The fields of the FP tag come from the first object stating each;
    /// the output is one well-formed section in the output's byte order.
    #[test]
    fn fields_are_merged() {
        // Hard double, then IBM long double with no float ABI, then both
        // again, and a vector ABI going from generic to AltiVec.
        let inputs = [
            section::<Big>(&[4, 1, 8, 1]),
            section::<Big>(&[4, 4, 12, 2]),
            section::<Big>(&[4, 5, 8, 2]),
        ];
        let merged = merge::<Big>(&named(&inputs));
        assert_eq!(merged.errors, Vec::<String>::new());
        assert_eq!(merged.warnings, Vec::<String>::new());
        assert_eq!(merged.bytes, section::<Big>(&[4, 5, 8, 2, 12, 2]));
        assert_eq!(parse::<Big>(&merged.bytes).unwrap().len(), 3);

        let inputs = [section::<Little>(&[4, 5]), section::<Little>(&[4, 5])];
        let merged = merge::<Little>(&named(&inputs));
        assert_eq!(merged.bytes, inputs[0]);
        assert_eq!(merged.bytes[1..5], [15, 0, 0, 0]);
    }

    /// GNU ld's messages, with the files in its order.
    #[test]
    fn conflicting_abis_are_errors() {
        let check = |a: u8, b: u8, expected: &str| {
            let inputs = [section::<Big>(&[4, a]), section::<Big>(&[4, b])];
            let merged = merge::<Big>(&named(&inputs));
            assert_eq!(merged.errors, [expected.to_string()], "{a} then {b}");
            // The first object's ABI stays.
            assert_eq!(merged.bytes, inputs[0]);
        };
        check(1, 2, "0.o uses hard float, 1.o uses soft float");
        check(2, 1, "1.o uses hard float, 0.o uses soft float");
        check(3, 2, "0.o uses hard float, 1.o uses soft float");
        check(
            1,
            3,
            "0.o uses double-precision hard float, 1.o uses single-precision hard float",
        );
        check(
            3,
            1,
            "1.o uses double-precision hard float, 0.o uses single-precision hard float",
        );
        check(
            4,
            8,
            "1.o uses 64-bit long double, 0.o uses 128-bit long double",
        );
        check(
            8,
            12,
            "0.o uses 64-bit long double, 1.o uses 128-bit long double",
        );
        check(4, 12, "0.o uses IBM long double, 1.o uses IEEE long double");
        check(12, 4, "1.o uses IBM long double, 0.o uses IEEE long double");
    }

    /// Strings, `Tag_compatibility`, other vendors and zero values.
    #[test]
    fn other_attributes_keep_the_first_value() {
        let mut other = vec![b'A'];
        other.extend_from_slice(&Big::put_u32(12));
        other.extend_from_slice(b"vendor\0");
        other.push(9);
        let mut first = other.clone();
        first.extend_from_slice(&section::<Big>(&[32, 7, b'x', 0, 5, b'a', b'b', 0, 6, 0])[1..]);
        let inputs = [first, section::<Big>(&[5, b'c', 0, 6, 3, 32, 1, b'y', 0])];
        let merged = merge::<Big>(&named(&inputs));
        assert_eq!(merged.errors, Vec::<String>::new());
        assert_eq!(merged.warnings, Vec::<String>::new());
        assert_eq!(
            merged.bytes,
            section::<Big>(&[5, b'a', b'b', 0, 6, 3, 32, 7, b'x', 0])
        );
        // Nothing set: no section.
        let inputs = [section::<Big>(&[4, 0]), Vec::new()];
        assert_eq!(merge::<Big>(&named(&inputs)), Merged::default());
    }

    /// Malformed sections are skipped with a warning, never a panic.
    #[test]
    fn malformed_sections_are_skipped() {
        let good = section::<Big>(&[4, 1]);
        let mut truncated = good.clone();
        truncated.pop();
        let mut long = good.clone();
        long[4] = 0xff;
        let mut short = good.clone();
        short[1..5].copy_from_slice(&[0, 0, 0, 2]);
        let mut open = good.clone();
        *open.last_mut().unwrap() = 0x80;
        for bad in [vec![b'B'], truncated, long, short, open, vec![b'A', 0]] {
            let inputs = [bad, good.clone()];
            let merged = merge::<Big>(&named(&inputs));
            assert_eq!(merged.warnings.len(), 1, "{:?}", inputs[0]);
            assert!(merged.warnings[0].starts_with("0.o: "));
            assert_eq!(merged.bytes, good);
        }
    }
}
