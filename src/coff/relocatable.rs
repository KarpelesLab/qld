//! `-r`: one relocatable COFF object made of the inputs.
//!
//! As GNU `ld -r` does with its built-in script:
//!
//! - Sections of one name merge unless selected by `--unique`. A COMDAT stays a
//!   section of its own, with its selection, so that a later link can still
//!   drop it; of several copies the usual one is kept.
//! - With `-Ur`, constructor and destructor inputs are gathered into two
//!   pointer lists in `.rdata`, with the GNU script's four public aliases.
//! - Relocations stay as they are but for the place and the symbol. A symbol
//!   that is local to an object, its section symbols included, keeps a
//!   symbol of its own, so that no field has to change.
//! - Undefined and common symbols stay undefined and common, the latter
//!   unless `-d` allocates them; a weak external keeps its fallback.
//! - `.drectve` sections are joined; what they ask for is left to the final
//!   link. CodeView is dropped.
//!
//! Tables of symbol indices (`.sxdata`, `.gfids$y` and its like, and
//! `.llvm_addrsig`) are translated. An `.llvm_addrsig` table says that what
//! it does not list is not significant, so there is one only if every object
//! has one; and the bits of `@feat.00` are those all objects have.
//!
//! An object with more sections than fit in 16 bits is written in the
//! `/bigobj` format.

#![deny(clippy::arithmetic_side_effects)]

use hashbrown::HashMap;
use hashbrown::hash_map::Entry;

use crate::args::{DiscardMode, LinkOptions, StripMode};
use crate::error::{Error, Result};
use crate::ids::{FileId, SymbolId};
use crate::output::{FileMode, OutputFile, OutputOptions};
use crate::symbols::{DefinitionKind, Resolution, SymbolTable};

use super::gc;
use super::inputs::{CoffInput, InputRole};
use super::layout::{CommonSymbol, align_up32};
use super::machine::Machine;
use super::object::{
    GUARD_TABLES, GlobalKind, InputSection, ParsedObject, RecordTarget, SXDATA_SECTION, SectionKind,
};
use super::read::consts::{
    IMAGE_COMDAT_SELECT_ANY, IMAGE_FILE_32BIT_MACHINE, IMAGE_FILE_LINE_NUMS_STRIPPED,
    IMAGE_SCN_ALIGN_MASK, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_LNK_NRELOC_OVFL,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_FILE,
    IMAGE_SYM_CLASS_FUNCTION, IMAGE_SYM_CLASS_STATIC, IMAGE_SYM_CLASS_WEAK_EXTERNAL,
    MAX_NUMBER_OF_SECTIONS_16,
};
use super::read::{ADDRSIG_SECTION, AddrsigIter, DRECTVE_SECTION, Symbol};

/// Whether a section's words are symbol table indices.
fn is_index_table(name: &[u8]) -> bool {
    name == SXDATA_SECTION || GUARD_TABLES.contains(&name)
}

/// The sections GNU `ld`'s script for `-r` names, which come first.
const FIRST: &[&[u8]] = &[
    b".text",
    b".data",
    b".rdata",
    b".eh_frame",
    b".pdata",
    b".xdata",
    b".bss",
];

/// Exact names in the built-in PE partial-link script. In particular a
/// grouped subsection like `.text$fn` is an orphan, even though it lands
/// next to `.text` in the object and joins it in a final image.
fn is_orphan(name: &[u8], machine: Machine) -> bool {
    if name == b".xdata" && machine == Machine::I386 {
        return true;
    }
    !FIRST.contains(&name)
        && !matches!(name, b".jcr" | b".edata" | b".tls" | b".rsrc" | b".reloc")
        && !super::layout::is_debug_section(name)
}

const FEAT00: &[u8] = b"@feat.00";

/// No symbol, or no section.
const NONE: u32 = u32::MAX;

/// What [`write`] works on.
#[derive(Debug)]
pub struct Request<'r, 'a> {
    /// The inputs.
    pub files: &'r [CoffInput<'a>],
    /// The global symbol table.
    pub symbols: &'r SymbolTable<'a>,
    /// The resolution result.
    pub resolution: &'r Resolution<'a>,
    /// The common symbols to allocate (`-d`).
    pub commons: &'r [CommonSymbol],
    /// The command line.
    pub options: &'r LinkOptions,
    /// The machine of the output.
    pub machine: Machine,
}

/// An input section: the index of its file, and its 1-based number.
type Section = (usize, u32);

/// Script rank, name, input, alignment and size.
type Constructor<'a> = (u8, &'a [u8], Section, u32, u32);

fn constructor_order(name: &[u8]) -> Option<(usize, u8)> {
    match name {
        b".ctors" => Some((0, 0)),
        b".ctor" => Some((0, 1)),
        b".dtors" => Some((1, 0)),
        b".dtor" => Some((1, 1)),
        _ if name.starts_with(b".ctors.") => Some((0, 2)),
        _ if name.starts_with(b".dtors.") => Some((1, 2)),
        _ => None,
    }
}

/// A section of the output.
#[derive(Debug, Default)]
struct Out<'a> {
    name: &'a [u8],
    flags: u32,
    align: u32,
    size: u32,
    /// The input sections, and where each is.
    parts: Vec<(Section, u32)>,
    /// For a COMDAT section, its selection, and the section it goes with.
    comdat: Option<(u8, Option<Section>)>,
    /// Whether text that ends in the middle of a line was last added.
    unfinished: bool,
    check_sum: u32,
    /// The length a COMDAT section's symbol gave, which other copies are
    /// compared by: that of the contents, without the padding.
    length: Option<u32>,
    relocs: Vec<(u32, u32, u16)>,
}

impl Out<'_> {
    fn is_bss(&self) -> bool {
        self.flags & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
    }
}

/// An auxiliary symbol record.
#[derive(Clone, Copy, Debug)]
enum Aux<'a> {
    /// Of a section of the output.
    Section(usize),
    /// The fallback of a weak external: a symbol record of a file, and the
    /// search type.
    Weak(usize, u32, u32),
    File(&'a [u8]),
}

/// A symbol of the output.
#[derive(Clone, Debug)]
struct OutSymbol<'a> {
    name: &'a [u8],
    value: u32,
    section: i32,
    symbol_type: u16,
    class: u8,
    aux: Option<Aux<'a>>,
}

struct Object<'r, 'a> {
    request: &'r Request<'r, 'a>,
    outs: Vec<Out<'a>>,
    /// The output section and the offset in it of each input section.
    places: HashMap<Section, (usize, u32)>,
    symbols: Vec<OutSymbol<'a>>,
    /// How many symbol records there are, and how long one is.
    records: u32,
    record_size: usize,
    /// The output's record for each record of each file.
    maps: Vec<Vec<u32>>,
    globals: HashMap<SymbolId, u32>,
    /// -Ur: output section index and offsets of the two -1 markers.
    lists: Option<(usize, [u32; 2])>,
}

fn too_large(what: &str) -> Error {
    Error::Limit(format!("{what} of the relocatable output"))
}

fn checked_u32(value: usize, what: &str) -> Result<u32> {
    u32::try_from(value).map_err(|_| too_large(what))
}

/// Writes the relocatable object.
///
/// # Errors
///
/// Returns [`Error::Limit`] if the object does not fit the COFF format, and
/// the errors of reading the inputs' symbols and writing the output.
pub fn write(request: &Request<'_, '_>) -> Result<OutputFile> {
    write_after_gc(request, None)
}

pub(super) fn write_after_gc(
    request: &Request<'_, '_>,
    gc: Option<&gc::Outcome>,
) -> Result<OutputFile> {
    let mut object = Object {
        request,
        outs: Vec::new(),
        places: HashMap::default(),
        symbols: Vec::new(),
        records: 0,
        record_size: 18,
        maps: request
            .files
            .iter()
            .map(|file| vec![NONE; file.object().map_or(0, |parsed| parsed.targets.len())])
            .collect(),
        globals: HashMap::default(),
        lists: None,
    };
    let addrsig = object.place_sections()?;
    let commons = object.place_commons()?;
    if object.section_count() > u32::from(MAX_NUMBER_OF_SECTIONS_16) {
        object.record_size = 20;
    }
    object.add_symbols(&commons, gc)?;
    object.add_relocations();
    let bytes = object.render(addrsig)?;
    let options = OutputOptions {
        mode: FileMode::Regular,
        ..OutputOptions::for_link(request.options)
    };
    let size = u64::try_from(bytes.len()).map_err(|_| too_large("size"))?;
    let mut file = OutputFile::create(&request.options.output_path(), size, &options)?;
    file.write_at(0, &bytes)?;
    let cref = super::map::cross_reference(
        request.files,
        request.symbols,
        request.resolution,
        request.options,
    );
    crate::output::map::write(request.options, cref.as_deref(), || object.render_map())?;
    if let Some(report) = &request.options.report {
        report.sections(object.outs.iter().map(|s| {
            crate::args::LinkSection::new(s.name.to_vec(), 0, u64::from(s.size), u64::from(s.align))
        }));
    }
    Ok(file)
}

impl<'a> Object<'_, 'a> {
    fn render_map(&self) -> String {
        let mut map = crate::output::map::Map::new();
        let mut symbols = Vec::new();
        for symbol in &self.symbols {
            if matches!(symbol.aux, Some(Aux::Section(_))) {
                continue;
            }
            let local = symbol.class != IMAGE_SYM_CLASS_EXTERNAL;
            if (!local || self.request.options.print_map_locals)
                && let Ok(section) = usize::try_from(symbol.section)
                && let Some(index) = section.checked_sub(1)
            {
                symbols.push((index, u64::from(symbol.value), symbol.name, local));
            }
        }
        symbols.sort_unstable();
        for (index, out) in self.outs.iter().enumerate() {
            map.section(
                0,
                u64::from(out.size),
                u64::from(out.align),
                String::from_utf8_lossy(out.name),
            );
            for &(section, offset) in &out.parts {
                super::map::member(
                    &mut map,
                    self.request.files,
                    section,
                    u64::from(offset),
                    None,
                );
            }
            super::map::print_symbols(&mut map, &symbols, index);
        }
        if self.request.options.print_map_discarded {
            super::map::discarded(
                &mut map,
                self.request.files,
                self.request.resolution,
                |f, s| !self.places.contains_key(&(f, s)),
            );
        }
        map.finish()
    }

    /// The live objects, in the order of the command line.
    fn objects<'r>(
        request: &'r Request<'r, 'a>,
    ) -> impl Iterator<Item = (usize, &'r ParsedObject<'a>)> + 'r {
        let mut order: Vec<usize> = (0..request.files.len())
            .filter(|&index| request.resolution.is_live(FileId::new(index)))
            .collect();
        order.sort_by_key(|&index| {
            let position = request.files.get(index).map(|file| file.position.raw());
            (position, index)
        });
        order.into_iter().filter_map(|index| {
            let file = request.files.get(index)?;
            let parsed = file.object().filter(|_| file.role != InputRole::Internal)?;
            Some((index, parsed))
        })
    }

    fn section_count(&self) -> u32 {
        // One more for `.llvm_addrsig`.
        u32::try_from(self.outs.len())
            .unwrap_or(u32::MAX)
            .saturating_add(1)
    }

    /// Makes the output sections. Returns whether there is to be an
    /// `.llvm_addrsig` section.
    fn place_sections(&mut self) -> Result<bool> {
        let request = self.request;
        let mut merged: HashMap<&'a [u8], usize> = HashMap::default();
        let unique = crate::script::PatternSet::sections(&request.options.unique_sections);
        let separate = |name: &[u8]| {
            (request.options.unique_orphans && is_orphan(name, request.machine))
                || (!request.options.unique_sections.is_empty() && unique.matches(name))
        };
        // COMDAT sections with no symbol but the section's (GCC's `.pdata$f`)
        // are known by their names.
        let mut anonymous: HashMap<&'a [u8], usize> = HashMap::default();
        let mut addrsig = None;
        let mut constructors = [Vec::new(), Vec::new()];
        for (file, parsed) in Self::objects(request) {
            let has = parsed
                .sections
                .iter()
                .any(|section| &*section.name == ADDRSIG_SECTION);
            let has_code = parsed
                .sections
                .iter()
                .any(|section| section.is_live() && section.size > 0);
            if has || has_code {
                addrsig = Some(addrsig.unwrap_or(true) && has);
            }
            for section in &parsed.sections {
                let name = match &section.name {
                    std::borrow::Cow::Borrowed(name) => *name,
                    std::borrow::Cow::Owned(_) => {
                        return Err(Error::Internal("a renamed section with -r".into()));
                    }
                };
                let is_table = is_index_table(name) || name == DRECTVE_SECTION;
                if section.discarded
                    || !section.live
                    || !(section.kind == SectionKind::Regular || is_table)
                {
                    continue;
                }
                let own = (file, section.number);
                if request.options.build_constructors
                    && let Some((list, rank)) = constructor_order(name)
                {
                    constructors[list].push((rank, name, own, section.align, section.size));
                    continue;
                }
                let mut comdat = section
                    .comdat
                    .map(|comdat| (comdat.selection, comdat.associative, comdat.check_sum));
                if comdat.is_none() && section.header.is_comdat() {
                    match anonymous.entry(name) {
                        Entry::Occupied(first) if *first.get() != file => continue,
                        Entry::Occupied(_) => {}
                        Entry::Vacant(slot) => {
                            slot.insert(file);
                        }
                    }
                    comdat = Some(anonymous_comdat(parsed, section));
                }
                let at = if let Some((selection, associative, check_sum)) = comdat {
                    self.outs.push(Out {
                        name,
                        comdat: Some((
                            selection,
                            (associative != 0).then_some((file, associative)),
                        )),
                        check_sum,
                        length: section.comdat.map(|comdat| comdat.length),
                        ..Out::default()
                    });
                    self.outs.len().wrapping_sub(1)
                } else {
                    let mut add = || {
                        let at = self.outs.len();
                        self.outs.push(Out {
                            name,
                            ..Out::default()
                        });
                        at
                    };
                    if separate(name) {
                        add()
                    } else {
                        *merged.entry(name).or_insert_with(add)
                    }
                };
                let Some(out) = self.outs.get_mut(at) else {
                    continue;
                };
                let flags = section.header.characteristics
                    & !(IMAGE_SCN_ALIGN_MASK | IMAGE_SCN_LNK_NRELOC_OVFL);
                // `.bss` that is joined with data has contents.
                out.flags = if out.parts.is_empty() {
                    flags
                } else if (out.flags ^ flags) & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                    (out.flags | flags) & !IMAGE_SCN_CNT_UNINITIALIZED_DATA
                } else {
                    out.flags | flags
                };
                // A space keeps directives apart that nothing else does.
                let is_text = name == DRECTVE_SECTION;
                let align = if is_text { 1 } else { section.align.max(1) };
                let separates = |byte: Option<&u8>| matches!(byte, None | Some(0 | b' '));
                let gap = is_text && out.unfinished && !separates(section.data.first());
                out.unfinished = !separates(section.data.last());
                let gap = u32::from(gap);
                out.align = out.align.max(align);
                let offset = align_up32(out.size.saturating_add(gap), align);
                out.size = offset
                    .checked_add(section.size)
                    .ok_or_else(|| too_large("a section"))?;
                out.parts.push((own, offset));
            }
        }
        // The sections the linker script names, then the others, those of
        // each kind (`.text$f`) after it.
        let mut order: Vec<usize> = (0..self.outs.len()).collect();
        order.sort_by_key(|&at| {
            let name = self.outs.get(at).map_or(&b""[..], |out| out.name);
            let base = name.split(|&byte| byte == b'$').next().unwrap_or(name);
            let rank = FIRST.iter().position(|known| *known == base);
            (rank.unwrap_or(FIRST.len()), base.len() != name.len(), at)
        });
        let mut outs: Vec<Option<Out<'a>>> = std::mem::take(&mut self.outs)
            .into_iter()
            .map(Some)
            .collect();
        self.outs = order
            .into_iter()
            .filter_map(|at| outs.get_mut(at)?.take())
            .collect();
        if request.options.build_constructors {
            self.place_constructors(constructors)?;
        }
        for (at, out) in self.outs.iter().enumerate() {
            for &(section, offset) in &out.parts {
                self.places.insert(section, (at, offset));
            }
        }
        Ok(addrsig == Some(true))
    }

    /// GNU's -Ur script appends the lists even when both are empty.
    /// Normal section placement below then remaps all symbols and
    /// relocations in the gathered entries using the new offsets.
    fn place_constructors(&mut self, lists: [Vec<Constructor<'a>>; 2]) -> Result<()> {
        let width = self.request.machine.pointer_size();
        let index = self
            .outs
            .iter()
            .position(|out| out.name == b".rdata" && out.comdat.is_none())
            .unwrap_or_else(|| {
                let i = self.outs.partition_point(|out| {
                    matches!(
                        out.name.split(|&b| b == b'$').next(),
                        Some(b".text" | b".data")
                    )
                });
                self.outs.insert(
                    i,
                    Out {
                        name: b".rdata",
                        ..Out::default()
                    },
                );
                i
            });
        let out = &mut self.outs[index];
        out.flags &= !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
        out.flags |= super::read::consts::IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        // GNU's PE32+ script gives even a new .rdata 16-byte alignment.
        // The lists inside it only require pointer alignment.
        out.align = out.align.max(if width == 8 { 16 } else { 4 });
        out.size = align_up32(out.size, width);
        let mut heads = [0; 2];
        let limit = || too_large("constructor or destructor list");
        for (head, mut inputs) in heads.iter_mut().zip(lists) {
            *head = out.size;
            out.size = out.size.checked_add(width).ok_or_else(limit)?;
            // Stable for same-name sections: preserve command-line order.
            inputs.sort_by_key(|&(rank, name, ..)| (rank, name));
            for (_, _, own, align, size) in inputs {
                out.align = out.align.max(align);
                let offset = align_up32(out.size, align.max(1));
                out.size = offset.checked_add(size).ok_or_else(limit)?;
                out.parts.push((own, offset));
            }
            out.size = out.size.checked_add(width).ok_or_else(limit)?;
        }
        out.size = align_up32(out.size, out.align);
        if out.size == u32::MAX {
            return Err(limit());
        }
        self.lists = Some((index, heads));
        Ok(())
    }

    /// Puts the common symbols in `.bss`, and returns where each is.
    fn place_commons(&mut self) -> Result<HashMap<SymbolId, (usize, u32)>> {
        let mut places = HashMap::default();
        if self.request.commons.is_empty() {
            return Ok(places);
        }
        let is_bss = |out: &Out<'_>| out.name == b".bss" && out.is_bss() && out.comdat.is_none();
        let at = match self.outs.iter().position(is_bss) {
            Some(at) => at,
            None => {
                self.outs.push(Out {
                    name: b".bss",
                    flags: IMAGE_SCN_CNT_UNINITIALIZED_DATA
                        | IMAGE_SCN_MEM_READ
                        | IMAGE_SCN_MEM_WRITE,
                    ..Out::default()
                });
                self.outs.len().wrapping_sub(1)
            }
        };
        let Some(out) = self.outs.get_mut(at) else {
            return Ok(places);
        };
        for common in self.request.commons {
            let offset = align_up32(out.size, common.align);
            out.align = out.align.max(common.align);
            out.size = offset
                .checked_add(common.size)
                .ok_or_else(|| too_large(".bss"))?;
            places.insert(common.symbol, (at, offset));
        }
        Ok(places)
    }

    /// Adds a symbol and returns the number of its first record.
    fn push(&mut self, symbol: OutSymbol<'a>) -> u32 {
        let index = self.records;
        let count = self.aux_records(&symbol).saturating_add(1);
        self.records = index.saturating_add(u32::from(count));
        self.symbols.push(symbol);
        index
    }

    fn aux_records(&self, symbol: &OutSymbol<'_>) -> u8 {
        match symbol.aux {
            None => 0,
            Some(Aux::File(name)) => {
                u8::try_from(name.len().div_ceil(self.record_size).max(1)).unwrap_or(u8::MAX)
            }
            Some(_) => 1,
        }
    }

    /// The section number and value of a place in an input section.
    fn at(&self, section: Section, value: u32) -> Option<(i32, u32)> {
        let &(out, offset) = self.places.get(&section)?;
        let number = i32::try_from(out.checked_add(1)?).ok()?;
        Some((number, offset.wrapping_add(value)))
    }

    fn map(&mut self, file: usize, record: u32, index: u32) {
        if let Some(slot) = self
            .maps
            .get_mut(file)
            .and_then(|map| map.get_mut(record as usize))
        {
            *slot = index;
        }
    }

    fn add_symbols(
        &mut self,
        commons: &HashMap<SymbolId, (usize, u32)>,
        gc: Option<&gc::Outcome>,
    ) -> Result<()> {
        let request = self.request;
        // The section symbols: a COMDAT section's has to be its first.
        let mut section_symbols = Vec::with_capacity(self.outs.len());
        for at in 0..self.outs.len() {
            let name = self.outs.get(at).map_or(&b""[..], |out| out.name);
            let section = i32::try_from(at.saturating_add(1)).unwrap_or(0);
            section_symbols.push(self.push(OutSymbol {
                name,
                value: 0,
                section,
                symbol_type: 0,
                class: IMAGE_SYM_CLASS_STATIC,
                aux: Some(Aux::Section(at)),
            }));
        }
        if let Some((at, heads)) = self.lists {
            let section =
                i32::try_from(at.saturating_add(1)).map_err(|_| too_large("section number"))?;
            let aliases: [[&[u8]; 2]; 2] = [
                [b"__CTOR_LIST__", b"___CTOR_LIST__"],
                [b"__DTOR_LIST__", b"___DTOR_LIST__"],
            ];
            for (value, names) in heads.into_iter().zip(aliases) {
                for name in names {
                    let index = self.push(OutSymbol {
                        name,
                        value,
                        section,
                        symbol_type: 0,
                        class: IMAGE_SYM_CLASS_EXTERNAL,
                        aux: None,
                    });
                    if let Some(id) = request
                        .symbols
                        .lookup(&crate::symbols::SymbolName::new(name))
                    {
                        self.globals.insert(id, index);
                    }
                }
            }
        }
        if let Some(value) = features(request) {
            self.push(OutSymbol {
                name: FEAT00,
                value,
                section: -1,
                symbol_type: 0,
                class: IMAGE_SYM_CLASS_STATIC,
                aux: None,
            });
        }
        let discard = if request.options.strip >= StripMode::All {
            DiscardMode::All
        } else {
            request.options.discard
        };
        for (file, parsed) in Self::objects(request) {
            let Some(object) = &parsed.object else {
                continue;
            };
            let used = match discard {
                DiscardMode::All | DiscardMode::Locals => self.used(file, parsed),
                _ => Vec::new(),
            };
            let ids = request.resolution.symbol_ids(FileId::new(file));
            for symbol in object.symbols().iter() {
                let symbol: Symbol<'a> = symbol?;
                if symbol.is_file() {
                    if request.options.strip < StripMode::All {
                        self.push(OutSymbol {
                            name: symbol.name,
                            value: 0,
                            section: -2,
                            symbol_type: 0,
                            class: IMAGE_SYM_CLASS_FILE,
                            aux: Some(Aux::File(symbol.file_name().unwrap_or_default())),
                        });
                    }
                    continue;
                }
                let target = parsed.targets.get(symbol.index as usize).copied();
                let (section, value) = match target {
                    Some(RecordTarget::Local { section, value }) => {
                        let Some(place) = self.at((file, section), value) else {
                            continue;
                        };
                        place
                    }
                    Some(RecordTarget::Absolute(value)) if symbol.name != FEAT00 => (-1, value),
                    Some(RecordTarget::Global(slot)) => {
                        let global = parsed.globals.get(slot as usize);
                        let id = ids.get(slot as usize);
                        if let (Some(global), Some(&id)) = (global, id) {
                            if matches!(global.kind, GlobalKind::Weak { .. })
                                && gc.is_some_and(|outcome| !outcome.referenced(id))
                            {
                                continue;
                            }
                            self.add_global(file, slot, global, id, &symbol, commons);
                        }
                        continue;
                    }
                    _ => continue,
                };
                // `.bf` and the like, for line numbers.
                if symbol.storage_class == IMAGE_SYM_CLASS_FUNCTION {
                    continue;
                }
                if symbol.is_section_symbol() && value == 0 {
                    let at = usize::try_from(section).ok().and_then(|n| n.checked_sub(1));
                    if let Some(&index) = at.and_then(|at| section_symbols.get(at)) {
                        self.map(file, symbol.index, index);
                        continue;
                    }
                }
                let droppable = match discard {
                    DiscardMode::All => true,
                    DiscardMode::Locals => {
                        symbol.name.starts_with(b".L") || symbol.name.starts_with(b"L")
                    }
                    _ => false,
                };
                if droppable && used.get(symbol.index as usize) != Some(&true) {
                    continue;
                }
                let index = self.push(OutSymbol {
                    name: symbol.name,
                    value,
                    section,
                    symbol_type: symbol.symbol_type,
                    class: symbol.storage_class,
                    aux: None,
                });
                self.map(file, symbol.index, index);
            }
        }
        // References name the one symbol there is, wherever it came from.
        for (file, parsed) in Self::objects(request) {
            let ids = request.resolution.symbol_ids(FileId::new(file));
            for (global, id) in parsed.globals.iter().zip(ids) {
                let index = match self.globals.get(id) {
                    Some(&index) => index,
                    None => {
                        // A discarded definition must not reappear as an
                        // undefined external. Only surviving references can
                        // require an unresolved symbol in the output.
                        if gc.is_some_and(|outcome| !outcome.referenced(*id)) {
                            continue;
                        }
                        let name = request.symbols.name(*id).bytes();
                        let symbol_type = parsed
                            .object
                            .as_ref()
                            .and_then(|object| object.symbol(global.record).ok())
                            .map_or(0, |symbol| symbol.symbol_type);
                        let index = self.push(OutSymbol {
                            name,
                            value: 0,
                            section: 0,
                            symbol_type,
                            class: IMAGE_SYM_CLASS_EXTERNAL,
                            aux: None,
                        });
                        self.globals.insert(*id, index);
                        index
                    }
                };
                self.map(file, global.record, index);
            }
        }
        Ok(())
    }

    /// Adds the symbol for a global of `file`, if this is where it is
    /// defined, or the fallback this gives an undefined one is the first.
    fn add_global(
        &mut self,
        file: usize,
        slot: u32,
        global: &super::object::Global<'a>,
        id: SymbolId,
        symbol: &Symbol<'a>,
        commons: &HashMap<SymbolId, (usize, u32)>,
    ) {
        if self.globals.contains_key(&id) {
            return;
        }
        let definition = self.request.symbols.definition(id);
        let is_definition = definition.file.index() == file && definition.index == slot;
        let external = |section: i32, value: u32| (section, value, IMAGE_SYM_CLASS_EXTERNAL, None);
        let (section, value, class, aux) = match definition.kind {
            DefinitionKind::Regular if self.request.resolution.is_live(definition.file) => {
                match global.kind {
                    _ if !is_definition => return,
                    GlobalKind::Defined { section, value } => {
                        match self.at((file, section), value) {
                            Some((section, value)) => external(section, value),
                            None => return,
                        }
                    }
                    GlobalKind::Absolute(value) => external(-1, value),
                    _ => return,
                }
            }
            DefinitionKind::Common if self.request.resolution.is_live(definition.file) => {
                if !is_definition {
                    return;
                }
                match commons.get(&id) {
                    Some(&(at, offset)) => {
                        external(i32::try_from(at.saturating_add(1)).unwrap_or(0), offset)
                    }
                    None => external(0, u32::try_from(definition.aux).unwrap_or(u32::MAX)),
                }
            }
            _ => match global.kind {
                GlobalKind::Weak {
                    tag,
                    characteristics,
                } => (
                    0,
                    0,
                    IMAGE_SYM_CLASS_WEAK_EXTERNAL,
                    Some(Aux::Weak(file, tag, characteristics)),
                ),
                _ => return,
            },
        };
        let index = self.push(OutSymbol {
            name: self.request.symbols.name(id).bytes(),
            value,
            section,
            symbol_type: symbol.symbol_type,
            class,
            aux,
        });
        self.globals.insert(id, index);
    }

    /// The records of a file that something refers to.
    fn used(&self, file: usize, parsed: &ParsedObject<'_>) -> Vec<bool> {
        let mut used = vec![false; parsed.targets.len()];
        let mut mark = |record: u32| {
            if let Some(slot) = used.get_mut(record as usize) {
                *slot = true;
            }
        };
        for section in &parsed.sections {
            if !self.places.contains_key(&(file, section.number)) {
                continue;
            }
            if is_index_table(&section.name) {
                words(&section.data).for_each(&mut mark);
            }
            for (_, _, record) in gc::relocations(parsed, section) {
                mark(record);
            }
        }
        for global in &parsed.globals {
            if let GlobalKind::Weak { tag, .. } = global.kind {
                mark(tag);
            }
        }
        used
    }

    fn translate(&self, file: usize, record: u32) -> Option<u32> {
        let index = *self.maps.get(file)?.get(record as usize)?;
        (index != NONE).then_some(index)
    }

    fn add_relocations(&mut self) {
        let mut outs = std::mem::take(&mut self.outs);
        for out in &mut outs {
            for &((file, number), offset) in &out.parts {
                let Some(parsed) = self.request.files.get(file).and_then(CoffInput::object) else {
                    continue;
                };
                let Some(section) = parsed.section(number) else {
                    continue;
                };
                for (at, r_type, record) in gc::relocations(parsed, section) {
                    // What it refers to went with a discarded copy: only
                    // debugging information does that.
                    if let Some(symbol) = self.translate(file, record) {
                        out.relocs.push((offset.wrapping_add(at), symbol, r_type));
                    }
                }
            }
        }
        self.outs = outs;
    }

    /// The contents of an output section.
    fn contents(&self, out: &Out<'_>) -> Vec<u8> {
        let is_code = out.flags & super::read::consts::IMAGE_SCN_CNT_CODE != 0;
        let fill = if out.name == DRECTVE_SECTION {
            b' '
        } else if is_code && !matches!(self.request.machine, Machine::Arm64) {
            0x90
        } else {
            0
        };
        let mut bytes = vec![fill; out.size as usize];
        for &((file, number), offset) in &out.parts {
            let section = self
                .request
                .files
                .get(file)
                .and_then(CoffInput::object)
                .and_then(|parsed| parsed.section(number));
            let Some(section) = section else {
                continue;
            };
            let start = offset as usize;
            let end = start.saturating_add(section.size as usize);
            let Some(slot) = bytes.get_mut(start..end) else {
                continue;
            };
            slot.fill(0);
            if is_index_table(out.name) {
                let words = words(&section.data).map(|record| self.translate(file, record));
                for (slot, word) in slot.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                    // Symbol 0 is a section's, which no such table lists.
                    *slot = word.unwrap_or(0).to_le_bytes();
                }
            } else if let Some(slot) = slot.get_mut(..section.data.len()) {
                slot.copy_from_slice(&section.data);
            }
        }
        bytes
    }

    /// The contents of the `.llvm_addrsig` section.
    fn addrsig(&self) -> Vec<u8> {
        let mut symbols = Vec::new();
        for (file, parsed) in Self::objects(self.request) {
            for section in &parsed.sections {
                if &*section.name == ADDRSIG_SECTION {
                    let records =
                        AddrsigIter::new(&section.data).map_while(core::result::Result::ok);
                    symbols.extend(records.filter_map(|record| self.translate(file, record)));
                }
            }
        }
        symbols.sort_unstable();
        symbols.dedup();
        let mut bytes = Vec::new();
        for mut value in symbols {
            loop {
                let low = u8::try_from(value & 0x7f).unwrap_or(0);
                value >>= 7;
                if value == 0 {
                    bytes.push(low);
                    break;
                }
                bytes.push(low | 0x80);
            }
        }
        bytes
    }

    fn render(&mut self, addrsig: bool) -> Result<Vec<u8>> {
        let bigobj = self.record_size == 20;
        let mut contents: Vec<Vec<u8>> = Vec::with_capacity(self.outs.len());
        for out in &self.outs {
            contents.push(if out.is_bss() {
                Vec::new()
            } else {
                self.contents(out)
            });
        }
        if let Some((at, heads)) = self.lists {
            let width = self.request.machine.pointer_size() as usize;
            // The zero-filled allocation already contains both terminators.
            for head in heads {
                let start = head as usize;
                contents
                    .get_mut(at)
                    .and_then(|data| data.get_mut(start..start.saturating_add(width)))
                    .ok_or_else(|| Error::Internal("constructor list head outside .rdata".into()))?
                    .fill(0xff);
            }
        }
        if addrsig {
            let bytes = self.addrsig();
            self.outs.push(Out {
                name: ADDRSIG_SECTION,
                flags: super::read::consts::IMAGE_SCN_LNK_REMOVE,
                align: 1,
                size: checked_u32(bytes.len(), "the address-significance table")?,
                ..Out::default()
            });
            contents.push(bytes);
        }
        let mut strings = Strings::default();
        let header_size = if bigobj { 56usize } else { 20 };
        let mut offset = self
            .outs
            .len()
            .saturating_mul(40)
            .saturating_add(header_size);
        let mut headers = Vec::new();
        for (out, bytes) in self.outs.iter().zip(&contents) {
            let data = if bytes.is_empty() { 0 } else { offset };
            offset = offset.saturating_add(bytes.len());
            // A count that does not fit is in a relocation of its own.
            let overflow = out.relocs.len() >= 0xffff;
            let count = out.relocs.len().saturating_add(usize::from(overflow));
            let relocs = if count == 0 { 0 } else { offset };
            offset = offset.saturating_add(count.saturating_mul(10));
            headers.extend_from_slice(&strings.section_name(out.name)?);
            headers.extend_from_slice(&[0; 8]);
            headers.extend_from_slice(&out.size.to_le_bytes());
            headers.extend_from_slice(&checked_u32(data, "the size")?.to_le_bytes());
            headers.extend_from_slice(&checked_u32(relocs, "the size")?.to_le_bytes());
            headers.extend_from_slice(&[0; 4]);
            let short = u16::try_from(count).unwrap_or(u16::MAX);
            headers.extend_from_slice(&if overflow { u16::MAX } else { short }.to_le_bytes());
            headers.extend_from_slice(&[0; 2]);
            let log2 = out.align.max(1).trailing_zeros().min(13).saturating_add(1);
            let overflow = if overflow {
                IMAGE_SCN_LNK_NRELOC_OVFL
            } else {
                0
            };
            headers.extend_from_slice(&(out.flags | (log2 << 20) | overflow).to_le_bytes());
        }
        let symbol_table = checked_u32(offset, "the size")?;
        let mut file = self.header(bigobj, symbol_table)?;
        file.extend_from_slice(&headers);
        for (out, bytes) in self.outs.iter().zip(&contents) {
            file.extend_from_slice(bytes);
            if out.relocs.len() >= 0xffff {
                let count = checked_u32(out.relocs.len().saturating_add(1), "the relocations")?;
                file.extend_from_slice(&count.to_le_bytes());
                file.extend_from_slice(&[0; 6]);
            }
            for (at, symbol, r_type) in &out.relocs {
                file.extend_from_slice(&at.to_le_bytes());
                file.extend_from_slice(&symbol.to_le_bytes());
                file.extend_from_slice(&r_type.to_le_bytes());
            }
        }
        for symbol in &self.symbols {
            self.render_symbol(symbol, &mut strings, &mut file)?;
        }
        let size = checked_u32(strings.bytes.len().saturating_add(4), "the string table")?;
        file.extend_from_slice(&size.to_le_bytes());
        file.extend_from_slice(&strings.bytes);
        Ok(file)
    }

    fn header(&self, bigobj: bool, symbol_table: u32) -> Result<Vec<u8>> {
        /// `ANON_OBJECT_HEADER_BIGOBJ`'s class ID.
        const CLASS_ID: [u8; 16] = [
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4,
            0xdc, 0xb8,
        ];
        let machine = self.request.machine.coff().to_le_bytes();
        let sections = checked_u32(self.outs.len(), "the sections")?;
        let mut header = Vec::new();
        if bigobj {
            header.extend_from_slice(&[0, 0, 0xff, 0xff, 2, 0]);
            header.extend_from_slice(&machine);
            header.extend_from_slice(&[0; 4]);
            header.extend_from_slice(&CLASS_ID);
            header.extend_from_slice(&[0; 16]);
            header.extend_from_slice(&sections.to_le_bytes());
            header.extend_from_slice(&symbol_table.to_le_bytes());
            header.extend_from_slice(&self.records.to_le_bytes());
            return Ok(header);
        }
        let sections = u16::try_from(sections).map_err(|_| too_large("the sections"))?;
        let mut flags = IMAGE_FILE_LINE_NUMS_STRIPPED;
        if self.request.machine.is_pe32() {
            flags |= IMAGE_FILE_32BIT_MACHINE;
        }
        header.extend_from_slice(&machine);
        header.extend_from_slice(&sections.to_le_bytes());
        header.extend_from_slice(&[0; 4]);
        header.extend_from_slice(&symbol_table.to_le_bytes());
        header.extend_from_slice(&self.records.to_le_bytes());
        header.extend_from_slice(&[0; 2]);
        header.extend_from_slice(&flags.to_le_bytes());
        Ok(header)
    }

    fn render_symbol(
        &self,
        symbol: &OutSymbol<'_>,
        strings: &mut Strings,
        file: &mut Vec<u8>,
    ) -> Result<()> {
        file.extend_from_slice(&strings.symbol_name(symbol.name)?);
        file.extend_from_slice(&symbol.value.to_le_bytes());
        if self.record_size == 20 {
            file.extend_from_slice(&symbol.section.to_le_bytes());
        } else {
            // The special numbers are negative; the others are unsigned.
            let [low, high, ..] = symbol.section.to_le_bytes();
            file.extend_from_slice(&[low, high]);
        }
        file.extend_from_slice(&symbol.symbol_type.to_le_bytes());
        file.push(symbol.class);
        file.push(self.aux_records(symbol));
        let start = file.len();
        match symbol.aux {
            None => return Ok(()),
            Some(Aux::File(name)) => {
                let len = usize::from(self.aux_records(symbol)).saturating_mul(self.record_size);
                file.extend_from_slice(name.get(..name.len().min(len)).unwrap_or(name));
                file.resize(start.saturating_add(len), 0);
                return Ok(());
            }
            Some(Aux::Weak(from, tag, characteristics)) => {
                let tag = self.translate(from, tag).unwrap_or(0);
                file.extend_from_slice(&tag.to_le_bytes());
                file.extend_from_slice(&characteristics.to_le_bytes());
            }
            Some(Aux::Section(at)) => {
                let Some(out) = self.outs.get(at) else {
                    return Err(Error::Internal("a section symbol without a section".into()));
                };
                let relocs = u16::try_from(out.relocs.len()).unwrap_or(u16::MAX);
                let (selection, associative) = out.comdat.unwrap_or_default();
                let number = associative
                    .and_then(|section| self.at(section, 0))
                    .map_or(0, |(number, _)| number);
                let [a, b, c, d] = number.to_le_bytes();
                file.extend_from_slice(&out.length.unwrap_or(out.size).to_le_bytes());
                file.extend_from_slice(&relocs.to_le_bytes());
                file.extend_from_slice(&[0; 2]);
                file.extend_from_slice(&out.check_sum.to_le_bytes());
                file.extend_from_slice(&[a, b, selection, 0]);
                if self.record_size == 20 {
                    file.extend_from_slice(&[c, d]);
                }
            }
        }
        file.resize(start.saturating_add(self.record_size), 0);
        Ok(())
    }
}

/// The selection of a COMDAT section that no external symbol names, the
/// section it goes with, and its checksum.
fn anonymous_comdat(parsed: &ParsedObject<'_>, section: &InputSection<'_>) -> (u8, u32, u32) {
    let definition = parsed.object.as_ref().and_then(|object| {
        let symbols = object.symbols();
        symbols
            .iter()
            .map_while(core::result::Result::ok)
            .filter(|symbol| symbol.section().section() == Some(section.number))
            .find_map(|symbol| symbol.section_definition())
    });
    match definition {
        Some(definition) if definition.selection != 0 => (
            definition.selection,
            definition.associative_section().unwrap_or(0),
            definition.check_sum,
        ),
        _ => (IMAGE_COMDAT_SELECT_ANY, 0, 0),
    }
}

/// The value of `@feat.00`: what every object that has code declares.
/// `None` if none declares anything.
fn features(request: &Request<'_, '_>) -> Option<u32> {
    let mut features = None;
    let mut lacking = false;
    for (_, parsed) in Object::objects(request) {
        let own = parsed
            .object
            .as_ref()
            .and_then(|object| object.feat00().ok()?);
        match own {
            Some(own) => features = Some(features.unwrap_or(u32::MAX) & own.0),
            None => lacking |= !parsed.safe_seh_compatible(),
        }
    }
    features.map(|value| if lacking { 0 } else { value })
}

fn words(data: &[u8]) -> impl Iterator<Item = u32> {
    data.as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_le_bytes(*word))
}

/// The string table, without its size.
#[derive(Default)]
struct Strings {
    bytes: Vec<u8>,
    known: HashMap<Vec<u8>, u32>,
}

impl Strings {
    fn add(&mut self, name: &[u8]) -> Result<u32> {
        if let Some(&offset) = self.known.get(name) {
            return Ok(offset);
        }
        let offset = checked_u32(self.bytes.len().saturating_add(4), "the string table")?;
        self.bytes.extend_from_slice(name);
        self.bytes.push(0);
        self.known.insert(name.to_vec(), offset);
        Ok(offset)
    }

    fn short(name: &[u8]) -> Option<[u8; 8]> {
        let mut field = [0; 8];
        field.get_mut(..name.len())?.copy_from_slice(name);
        Some(field)
    }

    fn symbol_name(&mut self, name: &[u8]) -> Result<[u8; 8]> {
        if let Some(field) = Self::short(name) {
            return Ok(field);
        }
        let [a, b, c, d] = self.add(name)?.to_le_bytes();
        Ok([0, 0, 0, 0, a, b, c, d])
    }

    /// `/` and the offset, or `//` and it in base 64 when that is too long.
    fn section_name(&mut self, name: &[u8]) -> Result<[u8; 8]> {
        const DIGITS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        if let Some(field) = Self::short(name) {
            return Ok(field);
        }
        let offset = self.add(name)?;
        if let Some(field) = Self::short(format!("/{offset}").as_bytes()) {
            return Ok(field);
        }
        let mut field = *b"//AAAAAA";
        let mut rest = offset;
        for slot in field.iter_mut().skip(2).rev() {
            if let Some(&digit) = DIGITS.get((rest & 63) as usize) {
                *slot = digit;
            }
            rest >>= 6;
        }
        Ok(field)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_shared_and_long_ones_go_in_the_string_table() {
        let mut strings = Strings::default();
        assert_eq!(strings.symbol_name(b"12345678").unwrap(), *b"12345678");
        assert_eq!(strings.section_name(b".text").unwrap(), *b".text\0\0\0");
        let long = strings.symbol_name(b"123456789").unwrap();
        assert_eq!(long, [0, 0, 0, 0, 4, 0, 0, 0]);
        assert_eq!(
            strings.section_name(b"123456789").unwrap(),
            *b"/4\0\0\0\0\0\0"
        );
        assert_eq!(strings.bytes, b"123456789\0");
        strings.bytes.resize(10_000_000, 0);
        let field = strings.section_name(b".text$another").unwrap();
        // 10000004 in base 64.
        assert_eq!(field, *b"//AAmJaE");
    }
}
