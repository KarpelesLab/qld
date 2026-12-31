//! Name index entries made from DIEs, for the units no input
//! `.debug_names` covers: GCC writes no index, nor does Clang without
//! `-gpubnames`. (lld merges the indexes there are, and leaves the other
//! units out.)
//!
//! What is indexed is what DWARF 5 section 6.1.1.1 says, of DIEs that are
//! not declarations (`DW_AT_declaration`):
//!
//! - subprograms, inlined subroutines and labels with an address attribute;
//! - variables with a static location (`location`);
//! - named types, wherever they are nested;
//! - namespaces, unnamed ones as `(anonymous namespace)`;
//! - with their linkage name as a second name, when they have another one.
//!
//! An attribute a DIE lacks is taken from the DIE its
//! `DW_AT_abstract_origin` or `DW_AT_specification` refers to. As Clang
//! does, namespace aliases, constants (`DW_AT_const_value`) outside
//! functions, the linkage names of variables and the selectors of
//! Objective-C methods are listed too. Enumerators, which neither the
//! standard nor Clang lists, are also entries: debuggers look them up by
//! name, and a unit that is in the index is not searched otherwise.
//!
//! Call sites and parameter packs are not listed, whatever `llvm-dwarfdump
//! --verify` says of the GNU tags for them.
//!
//! `DW_IDX_parent` follows LLVM: the parent's entry if it has one, a flag
//! if it has none, and no attribute when the parent is a declaration.
//!
//! # Stages
//!
//! 1. [`scan`], in parallel per object, reads the DIEs of the units to
//!    index. Its candidates may lack names that are in another unit or
//!    another object, which link-time optimization causes (GCC's
//!    `DW_FORM_ref_addr` to the early debug information).
//! 2. [`resolve`] looks those up, grouped by the object they are in.
//! 3. [`index`] makes the units of an object an [`InputIndex`], which is
//!    merged like the indexes that were read.
//!
//! Units that cannot be read are left out, with the problem reported; a
//! debugger indexes units the table does not list itself. So are units with
//! nothing to index, and the skeletons of split DWARF, whose DIEs are in
//! `.dwo` files. DWARF 4 type units (`.debug_types`) have no place in a
//! name index, whose type units are in `.debug_info`.

use rayon::prelude::*;

use crate::debug::gdb_index::dies::{
    DW_AT_ABSTRACT_ORIGIN, DW_AT_DECLARATION, DW_AT_LOCATION, DW_AT_SPECIFICATION, DieRecord, NONE,
    Shape, read_die_at, read_dies,
};
use crate::debug::gdb_index::input::{DebugObject, Malformed, Section, string_at};
use crate::debug::gdb_index::unit::{
    self, Abbrevs, Bases, DW_AT_NAME, UnitHeader, UnitInfo, Value,
};
use crate::elf::object::ObjectInput;
use crate::error::Result;

use super::location::{self, Sizes};
use super::{
    DW_FORM_DATA4, DW_FORM_FLAG_PRESENT, DW_FORM_REF4, DW_IDX_COMPILE_UNIT, DW_IDX_DIE_OFFSET,
    DW_IDX_PARENT, DW_IDX_TYPE_UNIT, Field, InputAbbrev, InputEntry, InputIndex, InputName, hash,
};

const DW_AT_LINKAGE_NAME: u64 = 0x6e;
const DW_AT_MIPS_LINKAGE_NAME: u64 = 0x2007;

// Tags.
const DW_TAG_ENTRY_POINT: u64 = 0x03;
const DW_TAG_FORMAL_PARAMETER: u64 = 0x05;
const DW_TAG_IMPORTED_DECLARATION: u64 = 0x08;
const DW_TAG_LABEL: u64 = 0x0a;
const DW_TAG_LEXICAL_BLOCK: u64 = 0x0b;
const DW_TAG_MEMBER: u64 = 0x0d;
const DW_TAG_INLINED_SUBROUTINE: u64 = 0x1d;
const DW_TAG_ENUMERATOR: u64 = 0x28;
const DW_TAG_SUBPROGRAM: u64 = 0x2e;
const DW_TAG_VARIABLE: u64 = 0x34;
const DW_TAG_NAMESPACE: u64 = 0x39;
const DW_TAG_IMPORTED_MODULE: u64 = 0x3a;

/// The type tags.
const TYPES: [u64; 31] = [
    0x01,   // array_type
    0x02,   // class_type
    0x04,   // enumeration_type
    0x0f,   // pointer_type
    0x10,   // reference_type
    0x12,   // string_type
    0x13,   // structure_type
    0x15,   // subroutine_type
    0x16,   // typedef
    0x17,   // union_type
    0x1f,   // ptr_to_member_type
    0x20,   // set_type
    0x21,   // subrange_type
    0x24,   // base_type
    0x26,   // const_type
    0x2a,   // file_type
    0x2d,   // packed_type
    0x31,   // thrown_type
    0x35,   // volatile_type
    0x37,   // restrict_type
    0x38,   // interface_type
    0x3b,   // unspecified_type
    0x40,   // shared_type
    0x42,   // rvalue_reference_type
    0x43,   // template_alias
    0x44,   // coarray_type
    0x45,   // generic_subrange
    0x46,   // dynamic_type
    0x47,   // atomic_type
    0x4b,   // immutable_type
    0x4300, // LLVM_ptrauth_type
];

/// How many references a DIE's name is followed through.
const MAX_HOPS: usize = 8;

/// What a DIE's tag makes of it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Code: indexed if it has an address.
    Code,
    /// A variable: indexed if its location is static.
    Variable,
    Namespace,
    /// A type, an enumerator or a namespace alias: indexed if it has a
    /// name.
    Named,
    /// Not indexed.
    Other,
}

fn class(tag: u64) -> Class {
    match tag {
        DW_TAG_SUBPROGRAM | DW_TAG_INLINED_SUBROUTINE | DW_TAG_LABEL | DW_TAG_ENTRY_POINT => {
            Class::Code
        }
        DW_TAG_VARIABLE => Class::Variable,
        DW_TAG_NAMESPACE => Class::Namespace,
        DW_TAG_ENUMERATOR | DW_TAG_IMPORTED_DECLARATION | DW_TAG_IMPORTED_MODULE => Class::Named,
        tag if TYPES.contains(&tag) => Class::Named,
        _ => Class::Other,
    }
}

/// A name, and where it is in the output `.debug_str`: `None` if the
/// producer put it elsewhere (in the DIE itself or in `.debug_line_str`).
#[derive(Clone, Copy, Debug)]
struct Text<'a> {
    bytes: &'a [u8],
    field: Option<Field>,
}

/// A DIE by its place in the inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    file: usize,
    section: u32,
    offset: u64,
}

/// What is known of a DIE's inherited attributes.
#[derive(Clone, Copy, Debug, Default)]
struct Known<'a> {
    name: Option<Text<'a>>,
    linkage: Option<Text<'a>>,
    address: bool,
    /// The DIE outside the unit that may have the others.
    next: Option<Place>,
}

impl<'a> Known<'a> {
    /// Adds what the DIE at `next` gives.
    fn extend(&mut self, other: Option<&Known<'a>>) {
        self.next = None;
        if let Some(other) = other {
            self.name = self.name.or(other.name);
            self.linkage = self.linkage.or(other.linkage);
            self.address |= other.address;
            self.next = other.next;
        }
    }
}

/// The parent of a candidate.
#[derive(Clone, Copy, Debug)]
enum Parent {
    /// A declaration.
    Declaration,
    /// Not a candidate: the unit DIE, a block, ...
    Unindexed,
    /// A candidate of the same unit, by index.
    Candidate(u32),
}

/// A DIE to index, if it turns out to have a name.
#[derive(Debug)]
struct Candidate<'a> {
    /// Offset in the unit.
    offset: u64,
    tag: u64,
    parent: Parent,
    known: Known<'a>,
}

/// A unit to index.
#[derive(Debug)]
struct Unit<'a> {
    section: u32,
    offset: u64,
    type_unit: bool,
    candidates: Vec<Candidate<'a>>,
}

/// The units [`scan`] read in one object.
#[derive(Debug, Default)]
pub(super) struct Scanned<'a> {
    file: usize,
    units: Vec<Unit<'a>>,
}

/// A problem found: (file, section, what).
pub(super) type Problem = (usize, u32, Malformed);

/// The definition of symbol `symbol` of file `file`: (file, section,
/// value).
pub(super) type Definition<'r> = dyn Fn(usize, u32) -> Option<(usize, u32, u64)> + Sync + 'r;

/// Where an attribute reference leads.
#[derive(Clone, Copy)]
enum Origin {
    /// An offset in the same section.
    Local(u64),
    /// An offset in another section of the object.
    Section(u32, u64),
    /// The field at `.0` holds `.1`; its relocation, if any, is against
    /// a symbol the object does not define.
    Symbol(usize, u64),
}

/// A variable's location, when the DIE alone does not tell whether it is
/// static.
#[derive(Clone, Copy)]
enum List {
    Offset(u64, Option<u32>),
    Index(u64),
}

/// What the scan keeps of a DIE.
struct Die<'a> {
    offset: usize,
    parent: u32,
    tag: u64,
    name: Option<Value<'a>>,
    linkage: Option<Value<'a>>,
    origin: Option<Origin>,
    list: Option<List>,
    declaration: bool,
    address: bool,
    static_location: bool,
    const_value: bool,
}

impl<'a> DieRecord<'a> for Die<'a> {
    fn wants(tag: u64, at: u64) -> bool {
        match at {
            DW_AT_NAME => !matches!(tag, DW_TAG_FORMAL_PARAMETER | 0x2f | 0x30),
            DW_AT_LINKAGE_NAME | DW_AT_MIPS_LINKAGE_NAME => {
                class(tag) != Class::Other || tag == DW_TAG_MEMBER
            }
            DW_AT_SPECIFICATION | DW_AT_ABSTRACT_ORIGIN => class(tag) != Class::Other,
            DW_AT_LOCATION => tag == DW_TAG_VARIABLE,
            _ => false,
        }
    }

    fn start(offset: usize, parent: u32, shape: &Shape) -> Self {
        Self {
            offset,
            parent,
            tag: shape.tag,
            name: None,
            linkage: None,
            origin: None,
            list: None,
            declaration: shape.declaration,
            address: shape.address,
            static_location: false,
            const_value: shape.const_value,
        }
    }

    fn attribute(&mut self, at: u64, value: Value<'a>, pos: usize, unit: &UnitHeader) {
        match (at, value) {
            (DW_AT_NAME, _) => self.name = Some(value),
            (DW_AT_LINKAGE_NAME | DW_AT_MIPS_LINKAGE_NAME, _) => self.linkage = Some(value),
            (DW_AT_SPECIFICATION | DW_AT_ABSTRACT_ORIGIN, Value::Ref(o)) => {
                self.origin = (unit.offset as u64).checked_add(o).map(Origin::Local);
            }
            (DW_AT_SPECIFICATION | DW_AT_ABSTRACT_ORIGIN, Value::RefAddr(o, section)) => {
                self.origin = Some(match section {
                    Some(section) => Origin::Section(section, o),
                    None => Origin::Symbol(pos, o),
                });
            }
            (DW_AT_LOCATION, Value::Block(block)) => {
                // Byte order does not matter: no operand's value is used.
                let r = crate::debug::gdb_index::input::Reader::at(block, 0, false);
                self.static_location = location::is_static(r, sizes(unit));
            }
            (DW_AT_LOCATION, Value::Unsigned(offset, section)) => {
                self.list = Some(List::Offset(offset, section));
            }
            (DW_AT_LOCATION, Value::Loclistx(index)) => self.list = Some(List::Index(index)),
            (DW_AT_DECLARATION, _) => {
                self.declaration = value.unsigned().is_some_and(|v| v != 0);
            }
            _ => {}
        }
    }

    fn keep(&self) -> bool {
        // Declarations of static members (`DW_TAG_member` before DWARF 5)
        // are referred to by the variables that define them. Any other
        // declaration matters to its children, as a block does.
        self.declaration || self.tag == DW_TAG_LEXICAL_BLOCK || class(self.tag) != Class::Other
    }
}

fn sizes(unit: &UnitHeader) -> Sizes {
    Sizes {
        address: unit.address_size,
        offset: unit.offset_size,
    }
}

/// Reads the units of `obj` (file `file`) for which `indexed(section,
/// offset)` is false.
pub(super) fn scan<'a, F: crate::elf::read::ElfFormat>(
    obj: &DebugObject<'_, 'a, F>,
    file: usize,
    indexed: &dyn Fn(u32, u64) -> bool,
    definition: &Definition<'_>,
    problems: &mut Vec<Problem>,
) -> Scanned<'a> {
    let mut out = Scanned {
        file,
        units: Vec::new(),
    };
    let mut abbrevs = Abbrevs::default();
    let mut lists = Lists {
        sections: Vec::new(),
        budget: 0,
    };
    let sections = obj
        .info
        .iter()
        .chain(obj.type_units.iter().filter(|(_, v4)| !v4).map(|(s, _)| s));
    for section in sections {
        let (headers, error) = unit::unit_headers(obj, section, false);
        for header in headers {
            if header.is_split() || indexed(section.index, header.offset as u64) {
                continue;
            }
            let unit = scan_unit(
                obj,
                file,
                section,
                &header,
                &mut abbrevs,
                &mut lists,
                definition,
            );
            match unit {
                Ok(candidates) if candidates.is_empty() => {}
                Ok(candidates) => out.units.push(Unit {
                    section: section.index,
                    offset: header.offset as u64,
                    type_unit: header.is_type_unit(),
                    candidates,
                }),
                Err(e) => problems.push((file, section.index, e)),
            }
        }
        if let Some(error) = error {
            problems.push((file, section.index, error));
        }
    }
    out
}

fn scan_unit<'a, F: crate::elf::read::ElfFormat>(
    obj: &DebugObject<'_, 'a, F>,
    file: usize,
    section: &Section<'a, F>,
    header: &UnitHeader,
    abbrevs: &mut Abbrevs,
    lists: &mut Lists<'a, F>,
    definition: &Definition<'_>,
) -> core::result::Result<Vec<Candidate<'a>>, Malformed> {
    let table = abbrevs.get(obj, header)?;
    let Some(info) = unit::unit_bases(obj, section, header, table)? else {
        return Ok(Vec::new());
    };
    if info.dwo || !info.children {
        return Ok(Vec::new());
    }
    let dies = read_dies(obj, section, header, table, info.children_at)?;
    let scan = Scan {
        obj,
        file,
        section,
        header,
        info: &info,
        dies: &dies.list,
        definition,
    };
    scan.candidates(lists)
}

/// A unit being scanned.
struct Scan<'s, 'o, 'a, F: crate::elf::read::ElfFormat> {
    obj: &'s DebugObject<'o, 'a, F>,
    file: usize,
    section: &'s Section<'a, F>,
    header: &'s UnitHeader,
    info: &'s UnitInfo,
    dies: &'s [Die<'a>],
    definition: &'s Definition<'s>,
}

impl<'a, F: crate::elf::read::ElfFormat> Scan<'_, '_, 'a, F> {
    fn candidates(
        &self,
        lists: &mut Lists<'a, F>,
    ) -> core::result::Result<Vec<Candidate<'a>>, Malformed> {
        let mut out: Vec<Candidate<'a>> = Vec::new();
        // The candidate each DIE is.
        let mut candidate_of = vec![NONE; self.dies.len()];
        for (i, die) in self.dies.iter().enumerate() {
            if die.declaration {
                continue;
            }
            let class = class(die.tag);
            let wanted = match class {
                Class::Other => false,
                Class::Variable => {
                    die.static_location
                        || (die.const_value && !self.in_function(die))
                        || die.list.is_some_and(|list| lists.is_static(self, list))
                }
                Class::Code | Class::Namespace | Class::Named => true,
            };
            if !wanted {
                continue;
            }
            let Some(known) = self.known(die, class)? else {
                continue;
            };
            let parent = match self.get(die.parent) {
                None => Parent::Unindexed,
                Some(parent) if parent.declaration => Parent::Declaration,
                Some(_) => match candidate_of.get(die.parent as usize) {
                    Some(&c) if c != NONE => Parent::Candidate(c),
                    _ => Parent::Unindexed,
                },
            };
            if let Some(slot) = candidate_of.get_mut(i) {
                *slot = u32::try_from(out.len()).unwrap_or(NONE);
            }
            out.push(Candidate {
                offset: die.offset.saturating_sub(self.header.offset) as u64,
                tag: die.tag,
                parent,
                known,
            });
        }
        Ok(out)
    }

    fn get(&self, index: u32) -> Option<&Die<'a>> {
        self.dies.get(usize::try_from(index).ok()?)
    }

    /// Whether a variable is in a function or a block of one.
    fn in_function(&self, die: &Die<'a>) -> bool {
        self.get(die.parent)
            .is_some_and(|p| class(p.tag) == Class::Code || p.tag == DW_TAG_LEXICAL_BLOCK)
    }

    /// Follows the references of `die` within the unit. `None` if it has
    /// nothing to index.
    fn known(
        &self,
        die: &Die<'a>,
        class: Class,
    ) -> core::result::Result<Option<Known<'a>>, Malformed> {
        let (mut name, mut linkage, mut address) = (None, None, false);
        let mut next = None;
        let mut current = die;
        for _ in 0..MAX_HOPS {
            name = name.or(current.name);
            linkage = linkage.or(current.linkage);
            address |= current.address;
            let Some(origin) = current.origin else {
                break;
            };
            if let Origin::Local(offset) = origin
                && let Ok(at) = usize::try_from(offset)
                && let Ok(at) = self.dies.binary_search_by_key(&at, |d| d.offset)
                && let Some(die) = self.dies.get(at)
            {
                current = die;
                continue;
            }
            next = place(self.obj, self.file, self.section, origin, self.definition);
            break;
        }
        if class == Class::Code && !address && next.is_none() {
            return Ok(None);
        }
        let text = |value: Option<Value<'a>>| {
            text(self.obj, self.file, self.header, &self.info.bases, value).map_err(|what| {
                Malformed {
                    offset: die.offset,
                    what,
                }
            })
        };
        let known = Known {
            name: text(name)?,
            linkage: text(linkage)?,
            address,
            next,
        };
        let named = known.name.is_some()
            || known.linkage.is_some()
            || known.next.is_some()
            || class == Class::Namespace;
        Ok(named.then_some(known))
    }
}

/// The DIE `origin` refers to.
fn place<F: crate::elf::read::ElfFormat>(
    obj: &DebugObject<'_, '_, F>,
    file: usize,
    section: &Section<'_, F>,
    origin: Origin,
    definition: &Definition<'_>,
) -> Option<Place> {
    let (file, section, offset) = match origin {
        Origin::Local(offset) => (file, section.index, offset),
        Origin::Section(section, offset) => (file, section, offset),
        Origin::Symbol(pos, raw) => match obj.relocation_symbol(section, pos, raw) {
            Some((symbol, addend)) => {
                let (file, section, value) = definition(file, symbol)?;
                (file, section, value.wrapping_add(addend))
            }
            None => (file, section.index, raw),
        },
    };
    Some(Place {
        file,
        section,
        offset,
    })
}

/// A string attribute; `None` if it is empty or in a supplementary file.
fn text<'a, F: crate::elf::read::ElfFormat>(
    obj: &DebugObject<'_, 'a, F>,
    file: usize,
    header: &UnitHeader,
    bases: &Bases,
    value: Option<Value<'a>>,
) -> core::result::Result<Option<Text<'a>>, &'static str> {
    let Some(value) = value else {
        return Ok(None);
    };
    let (offset, target) = match value {
        Value::Strp(offset, target) => (offset, target),
        Value::Strx(index) => {
            unit::str_offset(obj, index, header, bases).ok_or("string index (out of range)")?
        }
        Value::Str(_) | Value::LineStrp(..) => {
            let bytes =
                unit::string(obj, value, header, bases).ok_or("string offset (out of range)")?;
            return Ok((!bytes.is_empty()).then_some(Text { bytes, field: None }));
        }
        _ => return Ok(None),
    };
    let strings = obj.str.as_ref();
    let section = target
        .or_else(|| strings.map(|s| s.index))
        .ok_or("string offset (no .debug_str)")?;
    let data = match strings.filter(|s| s.index == section) {
        Some(strings) => Some(strings.data),
        None => obj.data_of(section),
    };
    let bytes = data
        .and_then(|data| string_at(data, offset))
        .ok_or("string offset (out of range)")?;
    let field = obj
        .object
        .section(section)
        .is_some_and(|s| s.name == b".debug_str")
        .then_some(Field {
            file,
            section: Some(section),
            value: offset,
        });
    Ok((!bytes.is_empty()).then_some(Text { bytes, field }))
}

/// The location list sections of an object, loaded when a variable has a
/// list.
struct Lists<'a, F: crate::elf::read::ElfFormat> {
    sections: Vec<Section<'a, F>>,
    /// How many list entries may still be read, over all units. Lists are
    /// not shared, so real ones never come near one entry per byte.
    budget: usize,
}

impl<'a, F: crate::elf::read::ElfFormat> Lists<'a, F> {
    /// Whether a location in `list` is static; lists that cannot be read
    /// are not.
    fn is_static(&mut self, scan: &Scan<'_, '_, 'a, F>, list: List) -> bool {
        self.read(scan, list).unwrap_or(false)
    }

    fn read(&mut self, scan: &Scan<'_, '_, 'a, F>, list: List) -> Option<bool> {
        let name: &[u8] = if scan.header.version >= 5 {
            b".debug_loclists"
        } else {
            b".debug_loc"
        };
        let target = match list {
            List::Offset(_, target) => target,
            List::Index(_) => scan.info.bases.loclists.and_then(|(_, target)| target),
        };
        let index = match target {
            Some(target) => target,
            None => {
                let mut sections = scan.obj.object.sections.iter();
                u32::try_from(sections.position(|s| s.name == name)?).ok()?
            }
        };
        let at = match self.sections.iter().position(|s| s.index == index) {
            Some(at) => at,
            None => {
                let section = scan.obj.load(index).ok()?;
                self.budget = self.budget.saturating_add(section.data.len());
                self.sections.push(section);
                self.sections.len().saturating_sub(1)
            }
        };
        let section = self.sections.get(at)?;
        let offset = match list {
            List::Offset(offset, _) => offset,
            List::Index(i) => {
                let (base, _) = scan.info.bases.loclists?;
                let entry = i
                    .checked_mul(scan.header.offset_size as u64)?
                    .checked_add(base)?;
                section
                    .reader(usize::try_from(entry).ok()?)
                    .uint(scan.header.offset_size)
                    .ok()?
                    .checked_add(base)?
            }
        };
        let mut r = section.reader(usize::try_from(offset).ok()?);
        let sizes = sizes(scan.header);
        if scan.header.version >= 5 {
            return location::list_is_static(&mut r, sizes, &mut self.budget).ok();
        }
        // `.debug_loc`: pairs of addresses, each followed by an expression
        // unless it selects a base address or ends the list.
        let max = match sizes.address {
            8 => u64::MAX,
            4 => u64::from(u32::MAX),
            2 => u64::from(u16::MAX),
            _ => u64::from(u8::MAX),
        };
        while let Some(left) = self.budget.checked_sub(1) {
            self.budget = left;
            let pos = r.pos();
            let low = scan.obj.relocate(section, pos, r.uint(sizes.address).ok()?);
            let pos = r.pos();
            let high = scan.obj.relocate(section, pos, r.uint(sizes.address).ok()?);
            if low == (0, None) && high == (0, None) {
                return Some(false);
            }
            if low == (max, None) {
                continue;
            }
            let len = usize::from(r.u16().ok()?);
            let expression = r.bytes(len).ok()?;
            if location::is_static(r.like(expression, 0), sizes) {
                return Some(true);
            }
        }
        Some(false)
    }
}

/// Finds the names that are in other units or objects. `object(file)` is
/// a live object of the link.
pub(super) fn resolve<'x, 'a: 'x, F: crate::elf::read::ElfFormat>(
    scanned: &mut [Scanned<'a>],
    object: &(dyn Fn(usize) -> Option<&'x ObjectInput<'a, F>> + Sync),
    live: &(dyn Fn(usize, u32) -> bool + Sync),
    definition: &Definition<'_>,
    problems: &mut Vec<Problem>,
) -> Result<()> {
    for _ in 0..MAX_HOPS {
        let mut places: Vec<Place> = scanned
            .par_iter()
            .flat_map_iter(|s| &s.units)
            .flat_map_iter(|u| &u.candidates)
            .filter_map(|c| c.known.next)
            .collect();
        if places.is_empty() {
            return Ok(());
        }
        places.par_sort_unstable();
        places.dedup();
        let by_file: Vec<&[Place]> = places.chunk_by(|a, b| a.file == b.file).collect();
        let looked_up: Vec<Result<LookedUp<'a>>> = by_file
            .par_iter()
            .map(|places| {
                let file = places.first().map_or(usize::MAX, |p| p.file);
                match object(file) {
                    Some(object) => look_up(file, object, places, live, definition),
                    None => Ok((vec![None; places.len()], Vec::new())),
                }
            })
            .collect();
        let mut found: Vec<Option<Known<'a>>> = Vec::with_capacity(places.len());
        for result in looked_up {
            let (known, errors) = result?;
            found.extend(known);
            problems.extend(errors);
        }
        scanned.par_iter_mut().for_each(|scanned| {
            for unit in &mut scanned.units {
                for candidate in &mut unit.candidates {
                    if let Some(next) = candidate.known.next {
                        let known = places
                            .binary_search(&next)
                            .ok()
                            .and_then(|at| found.get(at)?.as_ref());
                        candidate.known.extend(known);
                    }
                }
            }
        });
    }
    Ok(())
}

/// What [`look_up`] finds: the DIE at each place, and the problems.
type LookedUp<'a> = (Vec<Option<Known<'a>>>, Vec<Problem>);

/// Reads the DIEs at `places` (sorted), all in `file`.
fn look_up<'a, F: crate::elf::read::ElfFormat>(
    file: usize,
    object: &ObjectInput<'a, F>,
    places: &[Place],
    live: &(dyn Fn(usize, u32) -> bool + Sync),
    definition: &Definition<'_>,
) -> Result<LookedUp<'a>> {
    let obj = DebugObject::new(object, &|section| live(file, section))?;
    let mut abbrevs = Abbrevs::default();
    let mut out = Vec::with_capacity(places.len());
    let mut problems = Vec::new();
    for places in places.chunk_by(|a, b| a.section == b.section) {
        let index = places.first().map_or(u32::MAX, |p| p.section);
        if object
            .section(index)
            .is_none_or(|s| s.name != b".debug_info")
        {
            out.extend(places.iter().map(|_| None));
            continue;
        }
        let section = obj.load(index)?;
        let (headers, _) = unit::unit_headers(&obj, &section, false);
        // The unit of the last place, with its unit DIE.
        let mut current: Option<(usize, Option<UnitInfo>)> = None;
        for place in places {
            let mut read = || -> core::result::Result<Option<Known<'a>>, Malformed> {
                let Ok(offset) = usize::try_from(place.offset) else {
                    return Ok(None);
                };
                let at = headers.partition_point(|h| h.end <= offset);
                let Some(header) = headers.get(at).filter(|h| h.first_die <= offset) else {
                    return Ok(None);
                };
                let table = abbrevs.get(&obj, header)?;
                if current.as_ref().is_none_or(|(i, _)| *i != at) {
                    current = Some((at, unit::unit_bases(&obj, &section, header, table)?));
                }
                let Some((_, Some(info))) = &current else {
                    return Ok(None);
                };
                let die: Option<Die<'a>> = read_die_at(&obj, &section, header, table, offset)?;
                let Some(die) = die else {
                    return Ok(None);
                };
                let text = |value| {
                    text(&obj, file, header, &info.bases, value)
                        .map_err(|what| Malformed { offset, what })
                };
                Ok(Some(Known {
                    name: text(die.name)?,
                    linkage: text(die.linkage)?,
                    address: die.address,
                    next: die
                        .origin
                        .and_then(|origin| self::place(&obj, file, &section, origin, definition)),
                }))
            };
            match read() {
                Ok(known) => out.push(known),
                Err(e) => {
                    out.push(None);
                    problems.push((file, index, e));
                }
            }
        }
    }
    Ok((out, problems))
}

/// The names of a candidate, its own first.
fn names<'a>(candidate: &Candidate<'a>) -> impl Iterator<Item = Text<'a>> + use<'a> {
    let known = &candidate.known;
    let class = class(candidate.tag);
    let indexed = class != Class::Code || known.address;
    let name = known.name.or((class == Class::Namespace).then_some(Text {
        bytes: b"(anonymous namespace)",
        field: None,
    }));
    let linkage = known.linkage.filter(|linkage| {
        matches!(class, Class::Code | Class::Variable)
            && name.is_none_or(|name| name.bytes != linkage.bytes)
    });
    // `-[Class(Category) selector:]` is also `selector:`.
    let selector = name.filter(|_| class == Class::Code).and_then(|name| {
        let rest = name
            .bytes
            .strip_prefix(b"-[")
            .or_else(|| name.bytes.strip_prefix(b"+["))?;
        let space = rest.iter().position(|&b| b == b' ')?;
        let selector = rest.get(space.checked_add(1)?..)?.strip_suffix(b"]")?;
        Some(Text {
            bytes: selector,
            field: None,
        })
        .filter(|s| !s.bytes.is_empty())
    });
    [name, linkage, selector]
        .into_iter()
        .flatten()
        .filter(move |_| indexed)
}

/// The scanned units of an object as an index, or `None` without any entry.
pub(super) fn index<'a>(scanned: &Scanned<'a>) -> Option<InputIndex<'a>> {
    let mut index = InputIndex::default();
    let mut codes: hashbrown::HashMap<(u64, bool, u8), u64, foldhash::fast::FixedState> =
        hashbrown::HashMap::with_hasher(foldhash::fast::FixedState::default());
    // Entries are numbered from 1, for parents.
    let mut number = 0u64;
    for unit in &scanned.units {
        let list = if unit.type_unit {
            &index.local_types
        } else {
            &index.units
        };
        let unit_index = list.len() as u64;
        let before = number;
        // The number of each candidate's first entry; 0 for none.
        let mut first: Vec<u64> = Vec::with_capacity(unit.candidates.len());
        for candidate in &unit.candidates {
            let parent = match candidate.parent {
                Parent::Declaration => None,
                Parent::Unindexed => Some(0),
                Parent::Candidate(at) => Some(first.get(at as usize).copied().unwrap_or(0)),
            };
            let shape = match parent {
                None => 0u8,
                Some(0) => 1,
                Some(_) => 2,
            };
            let mut own = 0u64;
            for text in names(candidate) {
                number = number.saturating_add(1);
                if own == 0 {
                    own = number;
                }
                let next = (index.abbrevs.len() as u64).saturating_add(1);
                let code = *codes
                    .entry((candidate.tag, unit.type_unit, shape))
                    .or_insert_with(|| {
                        let mut attrs = Vec::with_capacity(3);
                        attrs.push(if unit.type_unit {
                            (DW_IDX_TYPE_UNIT, DW_FORM_DATA4)
                        } else {
                            (DW_IDX_COMPILE_UNIT, DW_FORM_DATA4)
                        });
                        attrs.push((DW_IDX_DIE_OFFSET, DW_FORM_REF4));
                        match shape {
                            0 => {}
                            1 => attrs.push((DW_IDX_PARENT, DW_FORM_FLAG_PRESENT)),
                            _ => attrs.push((DW_IDX_PARENT, DW_FORM_REF4)),
                        }
                        index.abbrevs.push(InputAbbrev {
                            code: next,
                            tag: candidate.tag,
                            attrs,
                        });
                        next
                    });
                let mut values = Vec::with_capacity(3);
                values.push(Some((unit_index, 4)));
                values.push(Some((candidate.offset, 4)));
                match shape {
                    0 => {}
                    1 => values.push(None),
                    _ => values.push(Some((0, 4))),
                }
                index.names.push(InputName {
                    name: text.bytes,
                    hash: hash::hash(text.bytes),
                    string: text.field,
                    entries: vec![InputEntry {
                        id: 0,
                        offset: number,
                        code,
                        values,
                        parent: parent.filter(|&p| p != 0),
                        parent_id: None,
                    }],
                });
            }
            first.push(own);
        }
        if number == before {
            continue;
        }
        let field = Field {
            file: scanned.file,
            section: Some(unit.section),
            value: unit.offset,
        };
        if unit.type_unit {
            index.local_types.push(field);
        } else {
            index.units.push(field);
        }
    }
    (number != 0).then_some(index)
}
