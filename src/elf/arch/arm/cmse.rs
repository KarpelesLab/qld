//! ARMv8-M Security Extensions (CMSE): secure gateway veneers and import
//! libraries.
//!
//! Secure code marks a function that non-secure code may call with a
//! second symbol, `__acle_se_<name>`. When both symbols have the same
//! value, the function does not start with the `sg` instruction the
//! processor requires at such an entry, and the linker makes a *secure
//! gateway veneer* for it, as GNU ld does: `sg; b.w __acle_se_<name>` in
//! `.gnu.sgstubs`, a section the program puts in memory the security
//! attribution unit calls non-secure callable, so it has to be given an
//! address (`--section-start` or a linker script). `<name>` then is the
//! veneer.
//!
//! The veneers are one more input object, which [`gateways`] writes after
//! symbol resolution has found the functions; what the other objects call
//! `<name>` becomes `__acle_se_<name>` ([`redirect`]), and the symbols are
//! resolved again.
//!
//! `--out-implib` writes the *import library*, a relocatable object of
//! absolute symbols that non-secure code links with ([`write_implib`]):
//! with `--cmse-implib` the entry functions, otherwise every global symbol
//! of the output. `--in-implib` is the import library of the previous
//! link, whose veneers stay where they were ([`Slots`]).

#![deny(clippy::arithmetic_side_effects)]

use std::path::Path;
use std::sync::Arc;

use hashbrown::HashMap;

use crate::arch::arm::Order;
use crate::args::LinkOptions;
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::elf::inputs::{ElfInput, Inputs};
use crate::elf::read::consts::{
    ELFMAG, EM_ARM, ET_REL, SHF_ALLOC, SHF_EXECINSTR, SHF_GNU_RETAIN, SHN_ABS, SHT_PROGBITS,
    SHT_REL, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STB_WEAK, STT_FUNC, STT_NOTYPE,
};
use crate::elf::read::{ElfFormat, RawSymbol};
use crate::elf::script_layout::LayoutScript;
use crate::elf::values::Addresses;
use crate::error::{Error, Result};
use crate::ids::{FileId, SymbolId};
use crate::input::FileTable;
use crate::symbols::{DefinitionKind, Resolution, SymbolName, SymbolTable, SymbolUse};

use super::{EF_ARM_EABI_VER5, R_ARM_THM_JUMP24, attributes};

/// What the name of an entry function's special symbol starts with.
const PREFIX: &[u8] = b"__acle_se_";
/// The section of the veneers.
pub const SECTION: &[u8] = b".gnu.sgstubs";
/// The bytes of one veneer.
const VENEER: u32 = 8;
/// `Tag_CPU_arch` of ARMv8-M baseline, the first with the extension.
const V8M_BASE: u64 = 16;

/// What the rest of the link needs to know of the veneers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gateways {
    /// Where the previous link had `.gnu.sgstubs` (`--in-implib`).
    pub start: Option<u64>,
    /// Inputs changed: the symbols must be resolved again.
    pub added: bool,
}

impl Gateways {
    /// Checks that the veneers of the previous link are where they were.
    ///
    /// # Errors
    ///
    /// [`Error::Option`] when the section moved.
    pub fn check(&self, layout: &crate::elf::layout::Layout<'_>) -> Result<()> {
        let Some(start) = self.start else {
            return Ok(());
        };
        match layout.by_name(SECTION) {
            Some(section) if section.addr == start => Ok(()),
            _ => Err(Error::Option(
                "start address of '.gnu.sgstubs' is different from previous link".to_owned(),
            )),
        }
    }
}

/// One veneer to make.
struct Veneer {
    /// The entry function.
    name: Vec<u8>,
    /// The file that defines it.
    file: usize,
    raw: RawSymbol,
}

/// Collects what is wrong.
struct Report<'d> {
    diagnostics: &'d dyn DiagnosticSink,
    errors: usize,
}

impl Report<'_> {
    fn error(&mut self, message: String) {
        self.diagnostics.emit(Diagnostic::error(message));
        self.errors = self.errors.saturating_add(1);
    }

    fn warning(&self, message: String) {
        self.diagnostics.emit(Diagnostic::warning(message));
    }

    fn finish(&self) -> Result<()> {
        if self.errors > 0 {
            return Err(Error::Reported {
                errors: self.errors,
            });
        }
        Ok(())
    }
}

/// Where global symbol `name` is defined by an object: the file, the
/// symbol's index in it and the symbol.
fn defined_in<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    symbols: &SymbolTable<'_>,
    id: SymbolId,
) -> Option<(usize, usize, RawSymbol)> {
    let definition = symbols.definition(id);
    if !matches!(
        definition.kind,
        DefinitionKind::Regular | DefinitionKind::Weak
    ) {
        return None;
    }
    let file = definition.file.index();
    let object = files.get(file)?.object.as_ref()?;
    let index = usize::try_from(definition.index)
        .ok()?
        .checked_add(object.first_global)?;
    Some((file, index, object.elf.symbols().get_raw(index)?))
}

/// The section symbol `index` of `file` is defined in.
fn section_of<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    file: usize,
    index: usize,
    raw: &RawSymbol,
) -> Option<u32> {
    let object = files.get(file)?.object.as_ref()?;
    object.elf.symbols().section_of(index, raw)?.section()
}

/// Finds the entry functions that need a veneer, in input order, with GNU
/// ld's checks.
fn entry_functions<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    symbols: &SymbolTable<'_>,
    resolution: &Resolution<'_>,
    report: &mut Report<'_>,
) -> Vec<Veneer> {
    let (cpu_arch, profile) = attributes::processor(files);
    let mut special: Vec<(SymbolId, &[u8])> = symbols
        .ids()
        .map(|id| (id, symbols.name(id)))
        .filter_map(|(id, name)| Some((id, name.bytes().strip_prefix(PREFIX)?)))
        .filter(|&(id, _)| {
            !matches!(
                symbols.definition(id).kind,
                DefinitionKind::Undefined | DefinitionKind::Lazy
            )
        })
        .collect();
    if special.is_empty() {
        return Vec::new();
    }
    special.sort_by_key(|&(id, _)| {
        let definition = symbols.definition(id);
        (definition.file, definition.index)
    });
    let display = |file: usize| files.get(file).map(ElfInput::display).unwrap_or_default();
    let text = |name: &[u8]| String::from_utf8_lossy(name).into_owned();
    if cpu_arch < V8M_BASE || profile != u64::from(b'M') {
        if let Some(&(id, name)) = special.first() {
            report.error(format!(
                "{}: special symbol '__acle_se_{}' only allowed for ARMv8-M architecture or later",
                display(symbols.definition(id).file.index()),
                text(name)
            ));
        }
        return Vec::new();
    }
    let mut veneers = Vec::new();
    for (id, name) in special {
        let found = defined_in(files, symbols, id).filter(|(.., raw)| raw.kind() == STT_FUNC);
        let Some((file, index, raw)) = found else {
            report.error(format!(
                "{}: invalid special symbol '__acle_se_{}'; it must be a global or weak \
                 function symbol",
                display(symbols.definition(id).file.index()),
                text(name)
            ));
            continue;
        };
        let standard = symbols.lookup(&SymbolName::new(name)).filter(|&id| {
            !matches!(
                symbols.definition(id).kind,
                DefinitionKind::Undefined | DefinitionKind::Lazy
            )
        });
        let Some(standard) = standard else {
            report.error(format!(
                "{}: absent standard symbol '{}'",
                display(file),
                text(name)
            ));
            continue;
        };
        let found = defined_in(files, symbols, standard).filter(|(.., raw)| raw.kind() == STT_FUNC);
        let Some((standard_file, symbol, standard)) = found else {
            report.error(format!(
                "{}: invalid standard symbol '{}'; it must be a global or weak function symbol",
                display(file),
                text(name)
            ));
            continue;
        };
        if standard_file != file
            || section_of(files, file, index, &raw) != section_of(files, file, symbol, &standard)
        {
            report.error(format!(
                "{}: '{}' and its special symbol are in different sections",
                display(file),
                text(name)
            ));
            continue;
        }
        if standard.st_value != raw.st_value {
            // The function starts with an `sg` of its own.
            continue;
        }
        if standard.st_size == 0 {
            report.error(format!(
                "{}: entry function '{}' is empty",
                display(file),
                text(name)
            ));
            continue;
        }
        veneers.push(Veneer {
            name: name.to_vec(),
            file,
            raw: standard,
        });
    }
    // A local special symbol marks nothing.
    for (file, input) in files.iter().enumerate() {
        let Some(object) = &input.object else {
            continue;
        };
        if !resolution.is_live(FileId::new(file)) {
            continue;
        }
        let table = object.elf.symbols();
        for (index, raw) in table.iter_raw().enumerate().take(object.first_global) {
            if let Ok(name) = table.name(index, &raw)
                && name.starts_with(PREFIX)
            {
                report.error(format!(
                    "{}: invalid special symbol '{}'; it must be a global or weak function \
                     symbol",
                    display(file),
                    text(name)
                ));
            }
        }
    }
    veneers
}

/// Where the veneers go in their section.
#[derive(Debug, Default)]
struct Slots {
    /// The veneers of the previous link, by name: the offset of each.
    kept: HashMap<Vec<u8>, u32>,
    /// The address of the first of them.
    start: Option<u64>,
    /// The first offset after them, where new ones go.
    next: u32,
}

/// Reads the import library `path` of the previous link: `veneers` are the
/// functions that need one in this link, and `is_entry` tells whether a
/// defined function is an entry function that has its own `sg`, or is not
/// defined at all (`None`).
fn read_in_implib<F: ElfFormat>(
    path: &Path,
    table: &FileTable,
    veneers: &[Veneer],
    is_entry: &dyn Fn(&[u8]) -> Option<bool>,
    report: &mut Report<'_>,
) -> Result<Slots> {
    let id = table.load_path(path)?;
    let display = path.display();
    let object = crate::elf::read::ObjectFile::<F>::parse(
        table.data(id),
        crate::elf::read::Source::new(path),
    )?;
    let table = object.symbols();
    let mut entries: Vec<(Vec<u8>, u64, u8)> = Vec::new();
    for (index, raw) in table.iter_raw().enumerate().skip(1) {
        let name = table.name(index, &raw)?;
        let shown = String::from_utf8_lossy(name);
        if raw.st_shndx != SHN_ABS
            || !matches!(raw.binding(), STB_GLOBAL | STB_WEAK)
            || raw.kind() != STT_FUNC
            || raw.st_value & 1 == 0
        {
            report.error(format!(
                "{display}: invalid import library entry: '{shown}'; symbol should be \
                 absolute, global and refer to Thumb functions"
            ));
            continue;
        }
        let veneer = veneers.iter().any(|veneer| veneer.name == name);
        if !veneer {
            match is_entry(name) {
                Some(true) => continue,
                Some(false) => {
                    report.error(format!("'{shown}' refers to a non entry function"));
                    continue;
                }
                // Its place stays empty.
                None => report.warning(format!(
                    "entry function '{shown}' disappeared from secure code"
                )),
            }
        }
        if raw.st_size != u64::from(VENEER) {
            report.error(format!("{display}: incorrect size for symbol '{shown}'"));
            continue;
        }
        entries.push((name.to_vec(), raw.st_value & !1, raw.binding()));
    }
    let Some(start) = entries.iter().map(|&(_, address, _)| address).min() else {
        return Ok(Slots::default());
    };
    let mut slots = Slots {
        start: Some(start),
        ..Slots::default()
    };
    for (name, address, binding) in entries {
        let shown = String::from_utf8_lossy(&name).into_owned();
        // A gateway region of 16 MiB holds two million functions.
        let offset = address
            .checked_sub(start)
            .and_then(|offset| u32::try_from(offset).ok())
            .filter(|&offset| offset < 1 << 24);
        let Some(offset) = offset else {
            report.error(format!(
                "{display}: the veneer of '{shown}' is too far from the others"
            ));
            continue;
        };
        if offset % VENEER != 0 {
            report.error(format!(
                "offset of veneer for entry function '{shown}' not a multiple of its size"
            ));
            continue;
        }
        if veneers
            .iter()
            .any(|veneer| veneer.name == name && veneer.raw.binding() != binding)
        {
            report.warning(format!(
                "{display}: visibility of symbol '{shown}' has changed"
            ));
        }
        slots.next = slots.next.max(offset.saturating_add(VENEER));
        slots.kept.insert(name, offset);
    }
    Ok(slots)
}

/// Adds the secure gateway veneers the live objects of `inputs` need as an
/// object of their own, and applies `--in-implib`. When it returns
/// [`Gateways::added`], symbols have to be resolved again.
///
/// # Errors
///
/// [`Error::Reported`] for special symbols that do not mark an entry
/// function, veneers without an address and an import library that does
/// not match; errors reading the import library.
pub fn gateways<F: ElfFormat>(
    options: &LinkOptions,
    script: Option<&LayoutScript>,
    diagnostics: &dyn DiagnosticSink,
    inputs: &mut Inputs<'_, F>,
    symbols: &SymbolTable<'_>,
    resolution: &Resolution<'_>,
) -> Result<Gateways> {
    let mut report = Report {
        diagnostics,
        errors: 0,
    };
    let files = &inputs.files;
    let veneers = entry_functions(files, symbols, resolution, &mut report);
    report.finish()?;
    let table = files
        .first()
        .map(ElfInput::table)
        .ok_or_else(|| Error::Internal("no internal input file".into()))?;
    let slots = match &options.arm.in_implib {
        None => Slots::default(),
        Some(path) if !options.arm.cmse_implib => {
            report.error(format!(
                "{}: --in-implib only supported for Secure Gateway import libraries",
                path.display()
            ));
            Slots::default()
        }
        Some(path) => {
            let is_entry = |name: &[u8]| {
                let id = symbols.lookup(&SymbolName::new(name))?;
                defined_in(files, symbols, id)?;
                Some(is_entry_function(files, symbols, name))
            };
            read_in_implib::<F>(path, table, &veneers, &is_entry, &mut report)?
        }
    };
    report.finish()?;
    if veneers.is_empty() {
        return Ok(Gateways::default());
    }
    let named = |name: &str| name.as_bytes() == SECTION;
    // The built-in layout has the section, but only a script of the user's
    // knows where it belongs.
    let scripted = script.is_some_and(|script| {
        let statements = script
            .outputs
            .iter()
            .filter(|output| output.name == SECTION);
        statements.count() > usize::from(script.addresses_first)
    });
    if !scripted && !options.section_starts.iter().any(|(name, _)| named(name)) {
        report.error("no address assigned to the veneers output section .gnu.sgstubs".to_owned());
    }
    // Every veneer, at its offset: those of the previous link, then new
    // ones in input order.
    let mut next = slots.next;
    let mut placed: Vec<(u32, &Veneer)> = Vec::new();
    let mut new = Vec::new();
    for veneer in &veneers {
        let offset = slots.kept.get(&veneer.name).copied().unwrap_or_else(|| {
            let offset = next;
            next = next.saturating_add(VENEER);
            new.push(String::from_utf8_lossy(&veneer.name).into_owned());
            offset
        });
        placed.push((offset, veneer));
    }
    if slots.start.is_some() && !new.is_empty() && options.pe.out_implib.is_none() {
        report.warning(format!(
            "new entry function(s) introduced but no output import library specified: {}",
            new.join(", ")
        ));
    }
    report.finish()?;
    placed.sort_by_key(|&(offset, _)| offset);

    let order = super::order_of::<F>();
    let Some(flags) = veneers
        .first()
        .and_then(|veneer| files.get(veneer.file)?.object.as_ref())
        .map(|object| object.elf.elf().header().e_flags)
    else {
        return Ok(Gateways::default());
    };
    let object = veneer_object(order, flags, next, &placed);
    let object = table.add_bytes("<secure gateway veneers>", Arc::from(object))?;

    for (index, input) in inputs.files.iter_mut().enumerate() {
        input.keep_live(resolution.is_live(FileId::new(index)));
    }
    redirect(&mut inputs.files, &veneers);
    if let (Some(last), Some(object)) = (inputs.files.last(), table.get(object)) {
        let input = last.lto_object(object, last.position);
        inputs.files.push(input);
    }
    Ok(Gateways {
        start: slots.start,
        added: true,
    })
}

/// Whether defined function `name` has a special symbol, so that
/// non-secure code may call it.
fn is_entry_function<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    symbols: &SymbolTable<'_>,
    name: &[u8],
) -> bool {
    let special = [PREFIX, name].concat();
    symbols
        .lookup(&SymbolName::new(&special))
        .and_then(|id| defined_in(files, symbols, id))
        .is_some_and(|(.., raw)| raw.kind() == STT_FUNC)
}

/// Makes every object refer to the entry functions themselves, by their
/// special names, and none define them by their ordinary ones, which the
/// veneers take. Secure code thus calls them directly, as in GNU ld.
fn redirect<F: ElfFormat>(files: &mut [ElfInput<'_, F>], veneers: &[Veneer]) {
    let mut special = HashMap::new();
    for veneer in veneers {
        let wanted = [PREFIX, &veneer.name].concat();
        let name = files
            .get(veneer.file)
            .and_then(|file| file.object.as_ref())
            .and_then(|object| object.names.iter().find(|name| name.bytes() == wanted));
        if let Some(name) = name {
            special.insert(veneer.name.clone(), *name);
        }
    }
    for object in files.iter_mut().filter_map(|file| file.object.as_mut()) {
        for (name, usage) in object.names.iter_mut().zip(&mut object.uses) {
            if let Some(entry) = special.get(name.bytes()) {
                *name = *entry;
                *usage = SymbolUse::Reference { weak: false };
            }
        }
    }
}

/// The object holding `veneers`, each at its offset in a `.gnu.sgstubs` of
/// `size` bytes. What the previous link had in a gap is left zero, which
/// is no `sg`: calling it is a fault.
fn veneer_object(order: Order, flags: u32, size: u32, veneers: &[(u32, &Veneer)]) -> Vec<u8> {
    let mut code = vec![0u8; usize::try_from(size).unwrap_or(0)];
    let mut names = Strings::new();
    let mut symbols = vec![
        Symbol::default(),
        // One mapping symbol for BE8 and for disassemblers.
        Symbol {
            name: names.add(b"$t"),
            section: 1,
            ..Symbol::default()
        },
    ];
    let mut relocations = Vec::new();
    for &(offset, veneer) in veneers {
        let at = usize::try_from(offset).unwrap_or(usize::MAX);
        let _ = order.write_thumb32(&mut code, at, 0xe97f_e97f);
        let _ = order.write_thumb32(&mut code, at.saturating_add(4), 0xf7ff_bffe);
        symbols.push(Symbol {
            name: names.add(&veneer.name),
            value: offset | 1,
            size: VENEER,
            info: (veneer.raw.binding() << 4) | STT_FUNC,
            other: veneer.raw.st_other,
            section: 1,
        });
        let target = u32::try_from(symbols.len()).unwrap_or(0);
        symbols.push(Symbol {
            name: names.add(&[PREFIX, &veneer.name].concat()),
            info: (STB_GLOBAL << 4) | STT_NOTYPE,
            ..Symbol::default()
        });
        relocations.extend(order.put_word(offset.saturating_add(4)));
        relocations.extend(order.put_word((target << 8) | R_ARM_THM_JUMP24));
    }
    let flags_of_code = (SHF_ALLOC | SHF_EXECINSTR | SHF_GNU_RETAIN) as u32;
    object_file(
        order,
        flags,
        vec![
            Section {
                name: SECTION,
                kind: SHT_PROGBITS,
                flags: flags_of_code,
                align: 32,
                data: code,
                ..Section::default()
            },
            Section {
                name: b".rel.gnu.sgstubs",
                kind: SHT_REL,
                link: 4,
                info: 1,
                align: 4,
                entry_size: 8,
                data: relocations,
                ..Section::default()
            },
            Section {
                name: b".note.GNU-stack",
                kind: SHT_PROGBITS,
                align: 1,
                ..Section::default()
            },
        ],
        2,
        &symbols,
        names,
    )
}

/// Writes the `--out-implib` import library at `path`: the entry functions
/// with `--cmse-implib`, and otherwise every global symbol an input file
/// defines, as absolute symbols of a relocatable object.
///
/// # Errors
///
/// Errors writing the file, and [`Error::Option`] when there is nothing to
/// write.
pub fn write_implib<F: ElfFormat>(
    path: &Path,
    options: &LinkOptions,
    addresses: &Addresses<'_, '_, F>,
    flags: u32,
) -> Result<()> {
    let refs = &addresses.refs;
    let mut found: Vec<(FileId, u32, SymbolId)> = refs
        .symbols
        .ids()
        .map(|id| (refs.symbols.definition(id), id))
        .filter(|(definition, _)| {
            matches!(
                definition.kind,
                DefinitionKind::Regular | DefinitionKind::Weak | DefinitionKind::Common
            )
        })
        .map(|(definition, id)| (definition.file, definition.index, id))
        .collect();
    found.sort_unstable();
    let mut names = Strings::new();
    let mut symbols = vec![Symbol::default()];
    for (.., id) in found {
        let name = refs.symbols.name(id);
        let definition = refs.symbols.definition(id);
        let raw = match definition.kind {
            // A common symbol is allocated by the link.
            DefinitionKind::Common => refs
                .files
                .get(definition.file.index())
                .and_then(|file| file.object.as_ref())
                .and_then(|object| {
                    let index = usize::try_from(definition.index).ok()?;
                    object
                        .elf
                        .symbols()
                        .get_raw(index.checked_add(object.first_global)?)
                }),
            _ => defined_in(refs.files, refs.symbols, id)
                .filter(|&(file, index, raw)| {
                    raw.st_shndx == SHN_ABS
                        || section_of(refs.files, file, index, &raw)
                            .is_some_and(|section| refs.sections.is_live_in(file, section))
                })
                .map(|(.., raw)| raw),
        };
        let Some(raw) = raw else { continue };
        if options.arm.cmse_implib
            && (raw.kind() != STT_FUNC
                || !is_entry_function(refs.files, refs.symbols, name.bytes()))
        {
            continue;
        }
        let kind = match raw.kind() {
            crate::elf::read::consts::STT_COMMON => crate::elf::read::consts::STT_OBJECT,
            kind => kind,
        };
        symbols.push(Symbol {
            name: names.add(name.bytes()),
            value: addresses.globals.get(id.index()).copied().unwrap_or(0) as u32,
            size: raw.st_size as u32,
            info: (raw.binding() << 4) | kind,
            other: raw.st_other,
            section: SHN_ABS,
        });
    }
    if symbols.len() == 1 {
        return Err(Error::Option(format!(
            "{}: no symbol found for import library",
            path.display()
        )));
    }
    let bytes = object_file(
        super::order_of::<F>(),
        flags,
        Vec::new(),
        1,
        &symbols,
        names,
    );
    let output = crate::output::OutputOptions {
        capture: None,
        ..crate::output::OutputOptions::for_link(options)
    };
    crate::coff::implib::write_side_output(path, &bytes, &output)
}

/// The `e_flags` of an import library: the output's.
#[must_use]
pub fn implib_flags<F: ElfFormat>(files: &[ElfInput<'_, F>]) -> u32 {
    if files.is_empty() {
        return EF_ARM_EABI_VER5;
    }
    super::output_flags(attributes::hard_float(files))
}

/// A string table being built.
struct Strings(Vec<u8>);

impl Strings {
    fn new() -> Self {
        Self(vec![0])
    }

    /// Adds `name` and returns its offset.
    fn add(&mut self, name: &[u8]) -> u32 {
        let at = u32::try_from(self.0.len()).unwrap_or(0);
        self.0.extend_from_slice(name);
        self.0.push(0);
        at
    }
}

/// An `Elf32_Sym`.
#[derive(Clone, Copy, Debug, Default)]
struct Symbol {
    name: u32,
    value: u32,
    size: u32,
    info: u8,
    other: u8,
    section: u16,
}

/// A section of [`object_file`].
#[derive(Clone, Debug, Default)]
struct Section<'n> {
    name: &'n [u8],
    kind: u32,
    flags: u32,
    link: u32,
    info: u32,
    align: u32,
    entry_size: u32,
    data: Vec<u8>,
}

/// An ELF32 relocatable object for Arm: `sections`, then `.symtab` (whose
/// first `locals` symbols are local), `.strtab` and `.shstrtab`.
fn object_file<'n>(
    order: Order,
    flags: u32,
    mut sections: Vec<Section<'n>>,
    locals: u32,
    symbols: &[Symbol],
    names: Strings,
) -> Vec<u8> {
    let half = |value: u16| match order {
        Order::Little => value.to_le_bytes(),
        Order::Big => value.to_be_bytes(),
    };
    let count = |len: usize| u32::try_from(len).unwrap_or(0);
    let mut table = Vec::new();
    for symbol in symbols {
        table.extend(order.put_word(symbol.name));
        table.extend(order.put_word(symbol.value));
        table.extend(order.put_word(symbol.size));
        table.extend([symbol.info, symbol.other]);
        table.extend(half(symbol.section));
    }
    // Section 0 is null: these are one further on.
    let strtab = count(sections.len()).saturating_add(2);
    sections.push(Section {
        name: b".symtab",
        kind: SHT_SYMTAB,
        link: strtab,
        info: locals,
        align: 4,
        entry_size: 16,
        data: table,
        ..Section::default()
    });
    sections.push(Section {
        name: b".strtab",
        kind: SHT_STRTAB,
        align: 1,
        data: names.0,
        ..Section::default()
    });
    let mut section_names = Strings::new();
    let mut name_offsets: Vec<u32> = sections
        .iter()
        .map(|section| section_names.add(section.name))
        .collect();
    name_offsets.push(section_names.add(b".shstrtab"));
    sections.push(Section {
        name: b".shstrtab",
        kind: SHT_STRTAB,
        align: 1,
        data: section_names.0,
        ..Section::default()
    });

    let mut body = vec![0u8; 52];
    let mut headers = vec![0u8; 40];
    for (section, name) in sections.iter().zip(&name_offsets) {
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        let offset = count(body.len());
        body.extend_from_slice(&section.data);
        for word in [
            *name,
            section.kind,
            section.flags,
            0,
            offset,
            count(section.data.len()),
            section.link,
            section.info,
            section.align,
            section.entry_size,
        ] {
            headers.extend(order.put_word(word));
        }
    }
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    let section_headers = count(body.len());
    let sections = u16::try_from(sections.len().saturating_add(1)).unwrap_or(0);
    let mut header = Vec::with_capacity(52);
    header.extend(ELFMAG);
    header.extend([1, if order == Order::Big { 2 } else { 1 }, 1]);
    header.resize(16, 0);
    header.extend(half(ET_REL));
    header.extend(half(EM_ARM));
    header.extend(order.put_word(1));
    header.extend([0u8; 8]);
    header.extend(order.put_word(section_headers));
    header.extend(order.put_word(flags));
    for value in [52, 0, 0, 40, sections, sections.saturating_sub(1)] {
        header.extend(half(value));
    }
    if let Some(slot) = body.get_mut(..header.len()) {
        slot.copy_from_slice(&header);
    }
    body.extend(headers);
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::read::{Elf32Be, Elf32Le, ObjectFile, Source};

    fn check<F: ElfFormat>(order: Order) {
        let veneer = Veneer {
            name: b"entry".to_vec(),
            file: 0,
            raw: RawSymbol {
                st_name: 0,
                st_info: (STB_WEAK << 4) | STT_FUNC,
                st_other: 0,
                st_shndx: 1,
                st_value: 1,
                st_size: 4,
            },
        };
        let bytes = veneer_object(order, EF_ARM_EABI_VER5, 16, &[(8, &veneer)]);
        let object = ObjectFile::<F>::parse(&bytes, Source::new(Path::new("veneers"))).unwrap();
        let table = object.symbols();
        assert_eq!(table.first_global(), 2);
        let entry = table.get_raw(2).unwrap();
        assert_eq!(table.name(2, &entry).unwrap(), b"entry");
        assert_eq!((entry.st_value, entry.st_size), (9, 8));
        assert_eq!((entry.binding(), entry.kind()), (STB_WEAK, STT_FUNC));
        let special = table.get_raw(3).unwrap();
        assert_eq!(table.name(3, &special).unwrap(), b"__acle_se_entry");
        assert_eq!(special.st_shndx, 0);
        let code = object.section_header(1).unwrap();
        let start = usize::try_from(code.sh_offset).unwrap();
        // The gap a function that disappeared left.
        let code = &bytes[start..];
        assert_eq!(code[..8], [0; 8]);
        assert_eq!(order.read_thumb32(code, 8), Some(0xe97f_e97f));
    }

    #[test]
    fn the_veneer_object_is_well_formed() {
        check::<Elf32Le>(Order::Little);
        check::<Elf32Be>(Order::Big);
    }
}
