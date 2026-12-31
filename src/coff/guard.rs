//! Control Flow Guard (`--guard-cf`): the tables of what an indirect call or
//! a `longjmp` may go to.
//!
//! An object compiled with `-mguard=cf` lists the functions whose address it
//! takes in `.gfids$y`, the imports whose address it takes in `.giats$y` and
//! the places `setjmp` returns to in `.gljmp$y`, all as symbol indices, and
//! says so in `@feat.00`. For any other object, each function that a
//! relocation refers to counts as one whose address is taken, as for lld.
//! The entry point, the exports, and the code that loads a delay-loaded DLL,
//! which its address table points at to begin with, are added.
//!
//! The load configuration (`_load_config_used`, of the C runtime) refers to
//! the tables through symbols the linker defines. They are all 0 without
//! `--guard-cf`, but for `__guard_flags`, which still says whether any
//! object is instrumented.
//!
//! | Symbols | Table |
//! | --- | --- |
//! | `__guard_fids_table`, `__guard_fids_count` | functions |
//! | `__guard_iat_table`, `__guard_iat_count` | import address table entries |
//! | `__guard_longjmp_table`, `__guard_longjmp_count` | `longjmp` targets |
//! | `__guard_eh_cont_table`, `__guard_eh_cont_count` | none: `/guard:ehcont` is not an option of the MinGW flavor |
//!
//! The tables follow the SafeSEH table in `.rdata`: sorted RVAs, four bytes
//! each.

#![deny(clippy::arithmetic_side_effects)]

use hashbrown::HashMap;

use crate::ids::{FileId, SymbolId};
use crate::symbols::{DefinitionKind, Resolution, SymbolName, SymbolTable};

use super::edata::Exports;
use super::gc;
use super::inputs::CoffInput;
use super::machine::Names;
use super::object::{GlobalKind, ParsedObject, RecordTarget};
use super::options::PeOptions;
use super::read::Feat00;
use super::read::consts::{
    IMAGE_FILE_MACHINE_I386, IMAGE_SCN_MEM_EXECUTE, IMAGE_SYM_DTYPE_FUNCTION,
    i386::IMAGE_REL_I386_REL32,
};
use super::reloc::{Addresses, Value};

const CF_INSTRUMENTED: u32 = 0x100;
const CF_FUNCTION_TABLE_PRESENT: u32 = 0x400;
const CF_LONGJUMP_TABLE_PRESENT: u32 = 0x1_0000;

/// The alignment of a function in the table: the loader keeps a bit for each
/// 16 bytes.
const FUNCTION_ALIGNMENT: u32 = 16;

/// The symbols, as i386 has them: elsewhere they have one underscore less.
const SYMBOLS: [&[u8]; 9] = [
    b"___guard_fids_table",
    b"___guard_fids_count",
    b"___guard_iat_table",
    b"___guard_iat_count",
    b"___guard_longjmp_table",
    b"___guard_longjmp_count",
    b"___guard_eh_cont_table",
    b"___guard_eh_cont_count",
    b"___guard_flags",
];

/// The symbols the linker defines, however C names are written.
pub fn symbol_names() -> impl Iterator<Item = &'static [u8]> {
    SYMBOLS
        .iter()
        .flat_map(|name| [*name, name.get(1..).unwrap_or(name)])
}

/// Something with an address in a table.
#[derive(Clone, Copy, Debug)]
enum Target {
    /// A symbol record of a file.
    Record(usize, u32),
    Symbol(SymbolId),
}

/// What the tables hold: functions, import address table entries, and
/// `longjmp` targets.
#[derive(Debug, Default)]
pub struct Plan {
    tables: [Vec<Target>; 3],
    flags: u32,
}

/// What [`plan`] works on.
#[derive(Debug)]
pub struct Request<'r, 'a> {
    /// The global symbol table.
    pub symbols: &'r SymbolTable<'a>,
    /// The resolution result.
    pub resolution: &'r Resolution<'a>,
    /// What undefined symbols stand for.
    pub aliases: &'r HashMap<SymbolId, SymbolId>,
    /// The exports of the image.
    pub exports: &'r Exports,
    /// The names the entry point may have.
    pub entries: &'r [Vec<u8>],
}

impl Request<'_, '_> {
    /// The input section and the symbol record, in the file that defines
    /// it, of what a target stands for.
    fn locate(&self, files: &[CoffInput<'_>], target: Target) -> Option<(usize, u32, u32)> {
        let mut id = match target {
            Target::Symbol(id) => id,
            Target::Record(file, record) => {
                let parsed = files.get(file)?.object()?;
                match *parsed.targets.get(record as usize)? {
                    RecordTarget::Local { section, .. } => return Some((file, section, record)),
                    RecordTarget::Global(slot) => *self
                        .resolution
                        .symbol_ids(FileId::new(file))
                        .get(slot as usize)?,
                    _ => return None,
                }
            }
        };
        for _ in 0..16u32 {
            let definition = self.symbols.definition(id);
            if definition.kind == DefinitionKind::Regular {
                let file = definition.file.index();
                let parsed = files.get(file)?.object()?;
                let global = parsed.globals.get(definition.index as usize)?;
                return match global.kind {
                    GlobalKind::Defined { section, .. } => Some((file, section, global.record)),
                    _ => None,
                };
            }
            id = *self.aliases.get(&id)?;
        }
        None
    }

    /// Whether a target is a function: one the compiler says is, or the
    /// thunk of an import.
    fn is_function(&self, files: &[CoffInput<'_>], target: Target) -> bool {
        let found = self
            .locate(files, target)
            .and_then(|(file, section, record)| {
                let parsed = files.get(file)?.object()?;
                let section = parsed.section(section)?;
                if section.header.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
                    return None;
                }
                let symbol = parsed.object.as_ref()?.symbol(record).ok()?;
                Some(symbol.complex_type() == IMAGE_SYM_DTYPE_FUNCTION || is_import(parsed))
            });
        found == Some(true)
    }
}

/// Whether an object is a member of an import library.
fn is_import(parsed: &ParsedObject<'_>) -> bool {
    parsed
        .sections
        .iter()
        .any(|section| section.name.starts_with(b".idata$") || section.name.starts_with(b".didat$"))
}

fn indices<'p>(parsed: &'p ParsedObject<'_>, name: &'p [u8]) -> impl Iterator<Item = u32> + 'p {
    parsed
        .sections
        .iter()
        .filter(move |section| *section.name == *name && !section.discarded)
        .flat_map(|section| section.data.as_chunks::<4>().0)
        .map(|word| u32::from_le_bytes(*word))
}

/// Finds what goes into the tables, and aligns the functions among it.
#[must_use]
pub fn plan(pe: &PeOptions, files: &mut [CoffInput<'_>], request: &Request<'_, '_>) -> Plan {
    let mut plan = Plan::default();
    let feature = |parsed: &ParsedObject<'_>| {
        let object = parsed.object.as_ref();
        object
            .and_then(|object| object.feat00().ok()?)
            .is_some_and(Feat00::guard_cf)
    };
    let is_live = |index: usize| request.resolution.is_live(FileId::new(index));
    let objects = || {
        let files = files
            .iter()
            .enumerate()
            .filter(|&(index, _)| is_live(index));
        files.filter_map(|(index, file)| Some((index, file, file.object()?)))
    };
    if !pe.guard_cf {
        if objects().any(|(_, _, parsed)| feature(parsed)) {
            plan.flags = CF_INSTRUMENTED;
        }
        return plan;
    }
    plan.flags = CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT;
    if pe.guard_longjmp {
        plan.flags |= CF_LONGJUMP_TABLE_PRESENT;
    }
    let [functions, imports, jumps] = &mut plan.tables;
    for (index, file, parsed) in objects() {
        let record = |record: u32| Target::Record(index, record);
        if feature(parsed) {
            functions.extend(indices(parsed, b".gfids$y").map(record));
            imports.extend(indices(parsed, b".giats$y").map(record));
            if pe.guard_longjmp {
                jumps.extend(indices(parsed, b".gljmp$y").map(record));
            }
            continue;
        }
        for section in parsed.sections.iter().filter(|section| section.is_live()) {
            let is_table = &*section.name == b".didat$5";
            if file.generated && !is_table {
                continue;
            }
            for (_, r_type, target) in gc::relocations(parsed, section) {
                if parsed.machine() == IMAGE_FILE_MACHINE_I386 && r_type == IMAGE_REL_I386_REL32 {
                    continue;
                }
                if is_table || request.is_function(files, record(target)) {
                    functions.push(record(target));
                }
            }
        }
    }
    let exported = request.exports.entries.iter();
    let names = exported
        .filter_map(|export| export.symbol.as_ref())
        .chain(request.entries);
    for name in names {
        if let Some(id) = request.symbols.lookup(&SymbolName::new(name))
            && request.is_function(files, Target::Symbol(id))
        {
            functions.push(Target::Symbol(id));
        }
    }
    let places: Vec<(usize, u32)> = functions
        .iter()
        .filter_map(|&target| request.locate(files, target))
        .map(|(file, section, _)| (file, section))
        .collect();
    for (file, number) in places {
        if let Some(section) = files
            .get_mut(file)
            .and_then(|file| gc::section_mut(file, number))
        {
            section.align = section.align.max(FUNCTION_ALIGNMENT);
        }
    }
    plan
}

impl Plan {
    /// Bytes to reserve for the tables: an upper bound, since two entries may
    /// have one address.
    #[must_use]
    pub fn reserved_size(&self) -> u32 {
        let count = self
            .tables
            .iter()
            .fold(0usize, |count, table| count.saturating_add(table.len()));
        u32::try_from(count).unwrap_or(u32::MAX).saturating_mul(4)
    }

    /// The tables' bytes, and the values of the symbols; `place` is where the
    /// tables are, an RVA and the index of the output section.
    #[must_use]
    pub fn render(
        &self,
        addresses: &Addresses<'_, '_>,
        names: Names,
        place: Option<(u32, u32)>,
    ) -> (Vec<u8>, HashMap<SymbolId, Value>) {
        let mut bytes = Vec::new();
        let mut values = Vec::new();
        for table in &self.tables {
            let mut rvas: Vec<u32> = table
                .iter()
                .filter_map(|&target| match target {
                    // `--gc-sections` may have dropped it.
                    Target::Record(file, record) => addresses
                        .record_discarded(file, record)
                        .is_none()
                        .then(|| addresses.record_value(file, record))?,
                    Target::Symbol(id) => {
                        (!addresses.is_dropped(id)).then(|| addresses.value(id))?
                    }
                })
                .filter_map(Value::rva)
                .collect();
            rvas.sort_unstable();
            rvas.dedup();
            let offset = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            values.push(match place {
                Some((rva, section)) if !rvas.is_empty() => Value::Address {
                    rva: rva.wrapping_add(offset),
                    section,
                },
                _ => Value::Absolute(0),
            });
            let count = u64::try_from(rvas.len()).unwrap_or(0);
            values.push(Value::Absolute(count));
            bytes.extend(rvas.iter().flat_map(|rva| rva.to_le_bytes()));
        }
        values.push(Value::Absolute(0));
        values.push(Value::Absolute(0));
        values.push(Value::Absolute(u64::from(self.flags)));
        let mut map = HashMap::default();
        for (name, value) in SYMBOLS.iter().zip(values) {
            let name = names.decorate(name.get(1..).unwrap_or(name));
            if let Some(id) = addresses.symbols.lookup(&SymbolName::new(&name))
                && !addresses.symbols.definition(id).is_defined()
            {
                map.insert(id, value);
            }
        }
        (bytes, map)
    }
}
