//! ARM64EC images: ARM64 code that lives in an x86-64 process.
//!
//! An ARM64EC image mixes ARM64EC objects with ordinary x86-64 ones, and
//! says x86-64 in its headers; its load configuration points at the
//! *hybrid metadata* (CHPE) that tells the loader and the emulator which
//! code is which. The formats are Microsoft's, as Clang and lld read and
//! write them. What the linker does beyond an ordinary link:
//!
//! - **Names.** The ARM64EC version of `f` is `#f` ([`mangle`]). An object
//!   that wants either one says so with *anti-dependency* weak externals:
//!   `f`, falling back to `#f`, falling back to an exit thunk. Such
//!   fallbacks do not chain ([`View::resolve`]). An x86-64 object knows
//!   nothing of this, so the linker makes the fallback for it
//!   ([`prepare_object`]).
//! - **Entry and exit thunks.** The compiler writes them and lists them in
//!   `.hybmp$x`. The offset of a function's entry thunk goes in the four
//!   bytes before the function; exit thunks matter only for imports.
//! - **Export thunks.** A small x86-64 function in `.hexpthk`, `EXP+#f`,
//!   stands for each exported ARM64EC function, so that x86-64 code can
//!   patch it; the redirection metadata maps it back to `#f`.
//! - **Two import address tables** ([`super::imports`]): x86-64 code calls
//!   through the regular one, and ARM64EC code through the auxiliary one,
//!   whose entries point at the DLL's function when that is ARM64EC, and
//!   otherwise at a checker that goes through the exit thunk.
//! - **Code ranges.** ARM64EC and x86-64 code never share a page, and the
//!   code map lists the ranges.
//! - **Two exception tables**: the exception directory is the x86-64 one,
//!   and the ARM64 one is found through the metadata.
//!
//! Export thunks, and the pointers an `__imp_` reference to a local
//! function goes through, are objects the linker writes. They are known
//! only once symbols are resolved, so the link resolves again with them as
//! inputs ([`missing`]), as it does for the archive members auto-import
//! asks for.
//!
//! An ARM64X image is this and a native ARM64 image in one: see [`hybrid`].

#![deny(clippy::arithmetic_side_effects)]

pub mod hybrid;
pub mod implib;
pub mod mangle;

use std::collections::BTreeMap;
use std::sync::Arc;

use hashbrown::{HashMap, HashSet};

use crate::diag::{Diagnostic, DiagnosticSink, Location, Relation};
use crate::error::Result;
use crate::ids::{FileId, SymbolId};
use crate::input::FileTable;
use crate::symbols::{DefinitionKind, Resolution, SymbolFlags, SymbolName, SymbolTable, SymbolUse};

use super::directives::{Directives, ExportRequest};
use super::edata::Exports;
use super::inputs::{CoffInput, InternalNames};
use super::layout::{Layout, Marker, Piece};
use super::object::{Global, GlobalKind, ParsedObject, RecordTarget, SectionKind};
use super::read::IMP_PREFIX;
use super::read::consts::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARM64EC,
    IMAGE_FILE_MACHINE_ARM64X, IMAGE_SCN_MEM_EXECUTE, IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY,
};
use super::reloc::{Addresses, Value};

/// The section listing the thunks of an ARM64EC object.
const HYBMP_SECTION: &[u8] = b".hybmp$x";
/// The section of the redirection metadata.
pub const REDIRECTION_SECTION: &[u8] = b".a64xrm";
/// The generated code map, in `.rdata`.
pub const CODE_MAP: &[u8] = b"__hybrid_code_map";
/// The generated table of export thunks, in `.rdata`.
pub const CODE_RANGES: &[u8] = b"__x64_code_ranges_to_entry_points";
/// What the name of an export thunk starts with.
const EXP_PREFIX: &[u8] = b"EXP+";
/// What the name of a patchable function's own code ends with.
const PATCH_TARGET: &[u8] = b"$hp_target";
/// The import checker of `f` is `__impchk_f`.
pub(super) const CHECK_PREFIX: &[u8] = b"__impchk_";
/// The symbol an import checker reads the exit thunk's address from, which
/// [`exit_values`] defines.
pub(super) const EXIT_PREFIX: &[u8] = b"__qld_exit_thunk$";
/// The load configuration, which holds the pointer to the metadata.
const LOAD_CONFIG: &[u8] = b"_load_config_used";

/// What loading an input of an ARM64EC link needs.
#[derive(Debug)]
pub struct Context<'a> {
    /// Where the bytes of the names the linker makes up are kept.
    pub table: &'a FileTable,
    /// The names archive members define.
    pub lazy: HashSet<&'a [u8]>,
}

/// The kind of code in a section, in the order the image has them. The
/// values are the `type` bits of a code map entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodeType {
    /// Native ARM64.
    Arm64 = 0,
    /// ARM64EC.
    Arm64Ec = 1,
    /// x86-64.
    Amd64 = 2,
}

/// The kind of code section `number` of an object holds, if it holds any.
#[must_use]
pub fn code_type(parsed: &ParsedObject<'_>, number: u32) -> Option<CodeType> {
    let section = parsed.section(number)?;
    if section.header.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
        return None;
    }
    Some(match parsed.machine() {
        IMAGE_FILE_MACHINE_AMD64 => CodeType::Amd64,
        IMAGE_FILE_MACHINE_ARM64EC => CodeType::Arm64Ec,
        _ => CodeType::Arm64,
    })
}

/// Whether an object holds ARM64EC code.
fn is_ec_object(parsed: &ParsedObject<'_>) -> bool {
    matches!(
        parsed.machine(),
        IMAGE_FILE_MACHINE_ARM64EC | IMAGE_FILE_MACHINE_ARM64X
    )
}

/// Adjusts a freshly parsed object to an ARM64EC link.
///
/// An undefined `f` of an x86-64 object also refers to `#f`, which is its
/// fallback, unless an archive defines `f` itself. In an ARM64EC object the
/// anti-dependency externals are searched for in archives, unless they only
/// give a function the object defines its plain name.
///
/// # Errors
///
/// Fails when the file table is full.
pub fn prepare_object<'a>(parsed: &mut ParsedObject<'a>, context: &Context<'a>) -> Result<()> {
    for section in &mut parsed.sections {
        // The thunk map is the linker's to read; the others list control
        // flow guard data, which the image has none of.
        let name: &[u8] = &section.name;
        if section.kind == SectionKind::Regular
            && matches!(
                name,
                HYBMP_SECTION | b".gfids$y" | b".giats$y" | b".gljmp$y" | b".gehcont$y"
            )
        {
            section.kind = SectionKind::Dropped;
        }
    }
    if is_ec_object(parsed) {
        for index in 0..parsed.globals.len() {
            let Some(global) = parsed.globals.get(index).copied() else {
                break;
            };
            let GlobalKind::Weak {
                tag,
                characteristics: IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY,
            } = global.kind
            else {
                continue;
            };
            let target = match parsed.targets.get(tag as usize) {
                Some(&RecordTarget::Global(target)) => parsed.globals.get(target as usize),
                _ => None,
            };
            let plain_name = target.is_some_and(|target| {
                matches!(target.kind, GlobalKind::Defined { .. })
                    && mangle::mangle(global.name.bytes()).as_deref() == Some(target.name.bytes())
            });
            if let Some(slot) = parsed.uses.get_mut(index) {
                *slot = SymbolUse::Reference { weak: plain_name };
            }
        }
        return Ok(());
    }
    if parsed.machine() != IMAGE_FILE_MACHINE_AMD64 {
        return Ok(());
    }
    let mut names: Vec<u8> = Vec::new();
    let mut places: Vec<(u32, usize, usize)> = Vec::new();
    for (index, global) in parsed.globals.iter().enumerate() {
        let name = global.name.bytes();
        if global.kind != GlobalKind::Undefined || context.lazy.contains(name) {
            continue;
        }
        let Some(mangled) = mangle::mangle(name) else {
            continue;
        };
        let start = names.len();
        names.extend_from_slice(&mangled);
        let index = u32::try_from(index).unwrap_or(u32::MAX);
        places.push((index, start, names.len()));
    }
    if places.is_empty() {
        return Ok(());
    }
    let id = context
        .table
        .add_bytes("<arm64ec names>", Arc::from(names))?;
    let Some(file) = context.table.get(id) else {
        return Ok(());
    };
    for (from, start, end) in places {
        let name = SymbolName::new(file.data().get(start..end).unwrap_or_default());
        let to = u32::try_from(parsed.globals.len()).unwrap_or(u32::MAX);
        parsed.globals.push(Global {
            name,
            record: u32::MAX,
            kind: GlobalKind::Undefined,
            align_log2: 0,
            discarded: false,
        });
        parsed.names.push(name);
        parsed.uses.push(SymbolUse::Reference { weak: false });
        parsed.implicit.push((from, to));
    }
    Ok(())
}

/// What undefined symbols fall back to, in an ARM64EC link.
#[derive(Debug, Default)]
pub struct Aliases {
    /// Each symbol and its fallback.
    pub map: HashMap<SymbolId, SymbolId>,
    /// The symbols whose fallback is an anti-dependency, which no other
    /// fallback may go through.
    pub anti: HashSet<SymbolId>,
}

/// Collects the fallbacks: weak externals, the ones made for x86-64
/// objects, and `-alternatename:`. `native` has the directives of the
/// native inputs of an ARM64X link.
#[must_use]
pub fn aliases(
    symbols: &SymbolTable<'_>,
    files: &[CoffInput<'_>],
    resolution: &Resolution<'_>,
    directives: &Directives,
    native: &Directives,
    requests: &[ExportRequest],
    internal: &InternalNames,
) -> Aliases {
    let mut out = Aliases::default();
    let undefined = |id: SymbolId| {
        matches!(
            symbols.definition_kind(id),
            DefinitionKind::Undefined | DefinitionKind::Lazy
        )
    };
    let live = |index: usize| resolution.is_live(FileId::new(index));
    for anti_pass in [false, true] {
        for (index, file) in files.iter().enumerate() {
            let Some(parsed) = file.object().filter(|_| live(index)) else {
                continue;
            };
            let ids = resolution.symbol_ids(FileId::new(index));
            for (slot, global) in parsed.globals.iter().enumerate() {
                let GlobalKind::Weak {
                    tag,
                    characteristics,
                } = global.kind
                else {
                    continue;
                };
                let anti = characteristics == IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY;
                let Some(&RecordTarget::Global(target)) = parsed.targets.get(tag as usize) else {
                    continue;
                };
                let (Some(&id), Some(&target)) = (ids.get(slot), ids.get(target as usize)) else {
                    continue;
                };
                if anti == anti_pass && undefined(id) && !out.map.contains_key(&id) {
                    out.map.insert(id, target);
                    if anti {
                        out.anti.insert(id);
                    }
                }
            }
        }
    }
    let mut implicit = |id: SymbolId, target: SymbolId| {
        if undefined(id) && !out.map.contains_key(&id) {
            out.map.insert(id, target);
            out.anti.insert(id);
        }
    };
    // An exported function goes by either of its names.
    let exported = requests
        .iter()
        .filter(|request| !request.data && request.forwarder.is_none())
        .filter_map(|request| {
            let name = &request.given;
            match mangle::mangle(name) {
                Some(mangled) => Some((name.clone(), mangled)),
                None => Some((mangle::demangle(name)?, name.clone())),
            }
        });
    for (from, to) in internal.aliases.iter().cloned().chain(exported) {
        if let (Some(from), Some(to)) = (
            symbols.lookup(&SymbolName::new(&from)),
            symbols.lookup(&SymbolName::new(&to)),
        ) {
            implicit(from, to);
        }
    }
    for (index, file) in files.iter().enumerate() {
        let Some(parsed) = file.object().filter(|_| live(index)) else {
            continue;
        };
        let ids = resolution.symbol_ids(FileId::new(index));
        for &(from, to) in &parsed.implicit {
            if let (Some(&from), Some(&to)) = (ids.get(from as usize), ids.get(to as usize)) {
                implicit(from, to);
            }
        }
    }
    let alternates = [(directives, false), (native, true)]
        .into_iter()
        .flat_map(|(from, native)| from.alternate_names.iter().map(move |pair| (pair, native)));
    for ((alias, target), native) in alternates {
        let (Some(from), Some(to)) = (
            symbols.lookup(&hybrid::symbol(alias, native)),
            symbols.lookup(&hybrid::symbol(target, native)),
        ) else {
            continue;
        };
        if !undefined(from) {
            continue;
        }
        if let Some(&current) = out.map.get(&from) {
            // An alternate name replaces a guest exit thunk, or the plain
            // name of a function that is not there, but nothing stronger.
            if !out.anti.contains(&from) || (!undefined(current) && mangle::mangle(alias).is_some())
            {
                continue;
            }
        }
        out.anti.remove(&from);
        out.map.insert(from, to);
    }
    out
}

/// A resolved link, for the questions ARM64EC asks of it.
#[derive(Clone, Copy, Debug)]
pub struct View<'v, 'a> {
    /// The global symbol table.
    pub symbols: &'v SymbolTable<'a>,
    /// The inputs.
    pub files: &'v [CoffInput<'a>],
    /// The resolution result.
    pub resolution: &'v Resolution<'a>,
    /// The fallbacks.
    pub aliases: &'v Aliases,
    /// Whether to look names up in the native namespace of an ARM64X link.
    pub native: bool,
}

/// The symbol through which x86-64 code calls an exported function.
#[derive(Debug, Default)]
struct Callable {
    /// The symbol.
    symbol: Vec<u8>,
    /// For an ARM64EC function with no export thunk yet, the function.
    target: Option<Vec<u8>>,
    /// Whether an archive member defines the thunk.
    lazy: bool,
}

impl<'v, 'a> View<'v, 'a> {
    fn is_defined(&self, id: SymbolId) -> bool {
        let definition = self.symbols.definition(id);
        matches!(
            definition.kind,
            DefinitionKind::Regular | DefinitionKind::Common
        ) && self.resolution.is_live(definition.file)
    }

    /// The defined symbol `id` stands for: itself, or its fallback. A
    /// fallback may have an ordinary fallback of its own, but not an
    /// anti-dependency one.
    #[must_use]
    pub fn resolve(&self, id: SymbolId) -> Option<SymbolId> {
        let mut id = id;
        for hop in 0..16u32 {
            if self.is_defined(id) {
                return Some(id);
            }
            if hop > 0 && self.aliases.anti.contains(&id) {
                return None;
            }
            id = *self.aliases.map.get(&id)?;
        }
        None
    }

    fn lookup(&self, name: &[u8]) -> Option<SymbolId> {
        self.symbols.lookup(&hybrid::symbol(name, self.native))
    }

    /// The defined symbol `name` stands for.
    #[must_use]
    pub fn find(&self, name: &[u8]) -> Option<SymbolId> {
        self.resolve(self.lookup(name)?)
    }

    /// [`find`](Self::find) for `name`, or else for its ARM64EC name.
    #[must_use]
    pub fn find_function(&self, name: &[u8]) -> Option<SymbolId> {
        self.find(name)
            .or_else(|| self.find(&mangle::mangle(name)?))
    }

    /// Whether only an archive member that is not in the link defines
    /// `name`.
    fn is_lazy(&self, name: &[u8]) -> bool {
        self.lookup(name)
            .is_some_and(|id| self.symbols.definition_kind(id) == DefinitionKind::Lazy)
    }

    /// The input section a defined symbol is in, and its offset there.
    fn place(&self, id: SymbolId) -> Option<(&'v ParsedObject<'a>, usize, u32, u32)> {
        let definition = self.symbols.definition(id);
        let file = definition.file.index();
        let parsed = self.files.get(file)?.object()?;
        match parsed.globals.get(definition.index as usize)?.kind {
            GlobalKind::Defined { section, value } => Some((parsed, file, section, value)),
            _ => None,
        }
    }

    fn code_type(&self, id: SymbolId) -> Option<CodeType> {
        let (parsed, _, section, _) = self.place(id)?;
        code_type(parsed, section)
    }

    /// How x86-64 code calls the function `symbol` that is known outside
    /// as `given`: an ARM64EC function through its export thunk.
    fn callable(&self, given: &[u8], symbol: &[u8]) -> Callable {
        let Some(id) = self.find_function(symbol) else {
            return Callable {
                symbol: symbol.to_vec(),
                ..Callable::default()
            };
        };
        let own = self.symbols.name(id).bytes();
        if self.code_type(id) != Some(CodeType::Arm64Ec) {
            return Callable {
                symbol: own.to_vec(),
                ..Callable::default()
            };
        }
        let mangled = mangle::mangle(given).unwrap_or_else(|| given.to_vec());
        let thunk = [EXP_PREFIX, &mangled].concat();
        let lazy = self.is_lazy(&thunk);
        let there = lazy
            || self
                .lookup(&thunk)
                .is_some_and(|id| self.is_defined(id) || self.aliases.map.contains_key(&id));
        Callable {
            symbol: thunk,
            target: (!there).then(|| own.to_vec()),
            lazy,
        }
    }

    /// The name of the symbol the entry point is at.
    #[must_use]
    pub fn entry(&self, name: &[u8]) -> Vec<u8> {
        self.callable(name, name).symbol
    }

    /// Points the exports of ARM64EC functions at their export thunks.
    pub fn bind_exports(&self, exports: &mut Exports) {
        for export in &mut exports.entries {
            if let Some(symbol) = export.symbol.take() {
                let symbol = symbol.as_slice();
                export.symbol = Some(if export.data {
                    match self.find(symbol) {
                        Some(id) => self.symbols.name(id).bytes().to_vec(),
                        None => symbol.to_vec(),
                    }
                } else {
                    self.callable(&export.given, symbol).symbol
                });
            }
        }
    }

    /// Whether a live file says it needs `undefined`, rather than the
    /// linker on its behalf.
    fn explicit<'u>(
        &self,
        undefined: &'u crate::symbols::UndefinedSymbol<'a>,
        internal: &InternalNames,
    ) -> Vec<&'u crate::symbols::SymbolReference> {
        undefined
            .references
            .iter()
            .filter(|reference| !internal.optional(reference))
            .filter(|reference| {
                match self
                    .files
                    .get(reference.file.index())
                    .and_then(CoffInput::object)
                {
                    Some(parsed) => !parsed.implicit.iter().any(|&(_, to)| to == reference.index),
                    None => !internal
                        .aliases
                        .iter()
                        .any(|(_, to)| to == undefined.name.bytes()),
                }
            })
            .collect()
    }
}

/// What a link attempt found it needs before it can go on.
#[derive(Debug, Default)]
pub struct Extras {
    /// Symbols to resolve from the start, and whether each is in the native
    /// namespace of an ARM64X link.
    pub roots: Vec<(Vec<u8>, bool)>,
    /// Objects to add, by name.
    pub objects: Vec<(String, Vec<u8>)>,
    /// The function each new export thunk stands for, by the thunk's name.
    pub thunk_targets: Vec<(Vec<u8>, Vec<u8>)>,
    /// The imports each half of an ARM64X image uses, if more than were
    /// known.
    pub uses: Option<super::imports::Uses>,
}

impl Extras {
    /// Whether nothing is missing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty() && self.objects.is_empty() && self.uses.is_none()
    }

    fn thunk(&mut self, name: &[u8], target: &[u8]) -> Result<()> {
        if self.thunk_targets.iter().any(|(known, _)| known == name) {
            return Ok(());
        }
        let file = format!("<export thunk {}>", String::from_utf8_lossy(name));
        self.objects
            .push((file, super::implib::export_thunk(name, target)?));
        self.thunk_targets.push((name.to_vec(), target.to_vec()));
        Ok(())
    }

    fn root(&mut self, name: &[u8], native: bool) {
        let root = (name.to_vec(), native);
        if !self.roots.contains(&root) {
            self.roots.push(root);
        }
    }

    /// Adds what the other half of an ARM64X link lacks.
    pub fn append(&mut self, mut other: Self) {
        self.roots.append(&mut other.roots);
        self.objects.append(&mut other.objects);
        self.thunk_targets.append(&mut other.thunk_targets);
    }
}

/// Finds the archive members, export thunks and import pointers the link
/// lacks, in the namespace of `view`.
///
/// # Errors
///
/// Returns [`Error::Limit`](crate::Error::Limit) when an object does not
/// fit the COFF format.
pub fn missing(
    view: &View<'_, '_>,
    internal: &InternalNames,
    directives: &Directives,
    requests: &[ExportRequest],
    exports: &Exports,
    entry: Option<&[u8]>,
) -> Result<Extras> {
    let mut extras = Extras::default();
    // Members that would define what an option names.
    if view.is_lazy(LOAD_CONFIG) {
        extras.root(LOAD_CONFIG, view.native);
    }
    for (alias, target) in &directives.alternate_names {
        let wanted = view.lookup(alias).is_some_and(|id| {
            view.symbols
                .flags(id)
                .intersects(SymbolFlags::REFERENCED | SymbolFlags::WEAK_REFERENCED)
                && view.resolve(id).is_none()
        });
        if wanted && view.is_lazy(target) {
            extras.root(target, view.native);
        }
    }
    for request in requests.iter().filter(|r| r.forwarder.is_none()) {
        let symbol = request.symbol();
        if view.is_lazy(symbol) {
            extras.root(symbol, view.native);
        } else if view.find(symbol).is_none()
            && let Some(mangled) = mangle::mangle(symbol)
            && view.is_lazy(&mangled)
        {
            extras.root(&mangled, view.native);
        }
    }

    // `__imp_f` where `f` is in the image: a pointer to it.
    for undefined in view.resolution.undefined() {
        let name = undefined.name.bytes();
        let Some(local) = name.strip_prefix(IMP_PREFIX) else {
            continue;
        };
        if hybrid::is_native(&undefined.name) != view.native {
            continue;
        }
        if view.resolve(undefined.symbol).is_some() || view.explicit(undefined, internal).is_empty()
        {
            continue;
        }
        let target = view
            .find_function(local)
            .or_else(|| view.find_function(local.strip_prefix(b"aux_")?));
        if let Some(target) = target {
            extras.objects.push((
                format!("<import pointer {}>", String::from_utf8_lossy(name)),
                super::implib::import_pointer(
                    if view.native {
                        IMAGE_FILE_MACHINE_ARM64
                    } else {
                        IMAGE_FILE_MACHINE_ARM64EC
                    },
                    name,
                    view.symbols.name(target).bytes(),
                )?,
            ));
        }
    }

    // Export thunks the inputs refer to: those of patchable functions.
    for id in ec_symbols(view.symbols) {
        let name = view.symbols.name(id).bytes();
        let Some(function) = name.strip_prefix(EXP_PREFIX).filter(|_| !view.native) else {
            continue;
        };
        if view.symbols.definition_kind(id) != DefinitionKind::Undefined
            || view.aliases.map.contains_key(&id)
        {
            continue;
        }
        if let Some(target) = view.find(&[function, PATCH_TARGET].concat()) {
            extras.thunk(name, view.symbols.name(target).bytes())?;
        }
    }
    // Those of the entry point and of the exported functions.
    let mut callable = |given: &[u8], symbol: &[u8]| -> Result<()> {
        let callable = view.callable(given, symbol);
        if callable.lazy {
            extras.root(&callable.symbol, view.native);
        } else if let Some(target) = &callable.target {
            extras.thunk(&callable.symbol, target)?;
        }
        Ok(())
    };
    if let Some(entry) = entry {
        callable(entry, entry)?;
    }
    for export in exports.entries.iter().filter(|export| !export.data) {
        if let Some(symbol) = &export.symbol {
            callable(&export.given, symbol)?;
        }
    }
    Ok(extras)
}

/// The symbols that are not in the native namespace of an ARM64X link.
fn ec_symbols(symbols: &SymbolTable<'_>) -> impl Iterator<Item = SymbolId> {
    symbols
        .ids()
        .filter(|&id| !hybrid::is_native(&symbols.name(id)))
}

/// Whether `--export-all-symbols` leaves `name` out: thunks are no part of
/// the interface.
#[must_use]
pub fn is_thunk_name(name: &[u8]) -> bool {
    name.starts_with(EXP_PREFIX)
        || name.starts_with(CHECK_PREFIX)
        || name.starts_with(b"$ientry_thunk$")
        || name.starts_with(b"$iexit_thunk$")
        || [&b"$entry_thunk"[..], b"$exit_thunk", PATCH_TARGET]
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

/// Reports the symbols nothing defines, saying which half of an ARM64X
/// image lacks them if it is one. Returns the number of errors.
pub fn report_undefined(
    view: &View<'_, '_>,
    internal: &InternalNames,
    linker_defined: &dyn Fn(&SymbolName<'_>) -> bool,
    is_hybrid: bool,
    demangle: bool,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let mut errors = 0usize;
    for undefined in view.resolution.undefined() {
        let name = undefined.name.bytes();
        let native = hybrid::is_native(&undefined.name);
        if linker_defined(&undefined.name)
            || symbols_for(native).any(|(known, _)| known == name)
            || name.starts_with(EXIT_PREFIX)
            || view.resolve(undefined.symbol).is_some()
        {
            continue;
        }
        // A fallback to a symbol only the linker defines.
        if let Some(target) = view.aliases.map.get(&undefined.symbol)
            && linker_defined(&view.symbols.name(*target))
        {
            continue;
        }
        let references = view.explicit(undefined, internal);
        if references.is_empty() {
            continue;
        }
        let shown = crate::hints::display_symbol(name, demangle);
        let half = match (is_hybrid, native) {
            (false, _) => "",
            (true, false) => " (EC symbol)",
            (true, true) => " (native symbol)",
        };
        let mut diagnostic = Diagnostic::error(format!("undefined symbol: {shown}{half}"));
        for reference in references.iter().take(3) {
            let file = view
                .files
                .get(reference.file.index())
                .map_or_else(|| "<unknown>".to_string(), CoffInput::display);
            diagnostic = diagnostic.at(Location {
                relation: Relation::ReferencedBy,
                file: file.into(),
                ..Location::default()
            });
        }
        diagnostics.emit(diagnostic);
        errors = errors.saturating_add(1);
    }
    errors
}

/// Rejects a live object that brings an import address table of its own,
/// as the long import libraries of GNU `dlltool` do: the entries would have
/// no counterpart in the auxiliary table, which must match the regular one.
///
/// # Errors
///
/// Returns [`Error::Unimplemented`](crate::Error::Unimplemented) naming the
/// object.
pub fn check_import_tables(view: &View<'_, '_>) -> Result<()> {
    for (index, file) in view.files.iter().enumerate() {
        if file.generated || !view.resolution.is_live(FileId::new(index)) {
            continue;
        }
        let table = file.object().is_some_and(|parsed| {
            parsed.sections.iter().any(|section| {
                section.is_live() && section.size > 0 && &*section.name == b".idata$5"
            })
        });
        if table {
            return Err(crate::Error::Unimplemented(format!(
                "{} in an ARM64EC or ARM64X image: it holds part of an import address table, as the \
                 import libraries of GNU dlltool do, and has no ARM64EC half (use a short \
                 import library, as llvm-dlltool and llvm-lib write, or the DLL itself)",
                file.display()
            )));
        }
    }
    Ok(())
}

/// A thunk as `.hybmp$x` names it: a symbol record of a file.
pub type RecordRef = (usize, u32);

/// The thunks of the inputs.
#[derive(Debug, Default)]
pub struct HybridMap {
    /// The entry thunk of each function that has one, by the function's
    /// input section.
    pub entries: BTreeMap<(u32, u32), RecordRef>,
    /// The exit thunk for each import, by symbol name.
    pub exits: HashMap<Vec<u8>, RecordRef>,
}

impl HybridMap {
    /// The exit thunk through which ARM64EC code calls the imported
    /// `function`.
    #[must_use]
    pub fn exit_thunk(&self, function: &[u8]) -> Option<RecordRef> {
        self.exits
            .get(function)
            .or_else(|| self.exits.get([IMP_PREFIX, function].concat().as_slice()))
            .copied()
    }
}

/// Reads the `.hybmp$x` sections of the live objects. Problems go to
/// `diagnostics`; the number of errors is returned with the map.
pub fn hybrid_map(view: &View<'_, '_>, diagnostics: &dyn DiagnosticSink) -> (HybridMap, usize) {
    let mut map = HybridMap::default();
    let mut errors = 0usize;
    for (index, file) in view.files.iter().enumerate() {
        let Some(parsed) = file
            .object()
            .filter(|parsed| is_ec_object(parsed) && view.resolution.is_live(FileId::new(index)))
        else {
            continue;
        };
        let mut problem = |message: String, error: bool| {
            let diagnostic = if error {
                Diagnostic::error(message)
            } else {
                Diagnostic::warning(message)
            };
            diagnostics.emit(diagnostic.at(Location {
                relation: Relation::Bare,
                file: file.display().into(),
                section: Some(".hybmp$x".into()),
                ..Location::default()
            }));
            if error {
                errors = errors.saturating_add(1);
            }
        };
        let ids = view.resolution.symbol_ids(FileId::new(index));
        // The symbol a record refers to, and the name it has.
        let symbol = |record: u32| match parsed.targets.get(record as usize) {
            Some(&RecordTarget::Global(slot)) => ids.get(slot as usize).copied(),
            _ => None,
        };
        for section in &parsed.sections {
            if &*section.name != HYBMP_SECTION || section.discarded {
                continue;
            }
            let (entries, rest) = section.data.as_chunks::<12>();
            if !rest.is_empty() {
                problem(
                    format!("invalid .hybmp section size {}", section.data.len()),
                    true,
                );
                continue;
            }
            for entry in entries {
                let word = |at: usize| {
                    entry
                        .get(at..)
                        .and_then(<[u8]>::first_chunk::<4>)
                        .map_or(0, |bytes| u32::from_le_bytes(*bytes))
                };
                let (source, target, kind) = (word(0), word(4), word(8));
                let there = match parsed.targets.get(target as usize) {
                    Some(&RecordTarget::Local { section, .. }) => {
                        parsed.section(section).is_some_and(|s| s.is_live())
                    }
                    Some(RecordTarget::Global(_)) => {
                        symbol(target).is_some_and(|id| view.resolve(id).is_some())
                    }
                    _ => false,
                };
                match kind {
                    // A guest exit thunk is reached by its name alone.
                    0 => {}
                    1 if there => {
                        let place = match parsed.targets.get(source as usize) {
                            // A static function, if its copy was kept.
                            Some(&RecordTarget::Local { section, value }) => {
                                if !parsed.section(section).is_some_and(|s| s.is_live()) {
                                    continue;
                                }
                                Some((parsed, index, section, value))
                            }
                            _ => symbol(source)
                                .and_then(|id| view.resolve(id))
                                .and_then(|id| view.place(id)),
                        };
                        match place {
                            Some((parsed, file, number, 0))
                                if parsed.section(number).is_some_and(|s| s.header.is_comdat()) =>
                            {
                                let file = u32::try_from(file).unwrap_or(u32::MAX);
                                map.entries.insert((file, number), (index, target));
                            }
                            _ => {
                                let name = symbol(source).map_or_else(
                                    || format!("record {source}"),
                                    |id| {
                                        String::from_utf8_lossy(view.symbols.name(id).bytes())
                                            .into_owned()
                                    },
                                );
                                problem(format!("non COMDAT symbol '{name}' in hybrid map"), true);
                            }
                        }
                    }
                    1 => {}
                    4 => {
                        if let Some(id) = symbol(source).filter(|_| there) {
                            map.exits
                                .insert(view.symbols.name(id).bytes().to_vec(), (index, target));
                        }
                    }
                    other => problem(format!("ignoring unknown EC thunk type {other}"), false),
                }
            }
        }
    }
    (map, errors)
}

/// The references of x86-64 code to `__imp_f`, which must go to the regular
/// import address table: `__imp_f` mapped to `__imp_aux_f` for the imported
/// functions.
#[must_use]
pub fn x64_imports(symbols: &SymbolTable<'_>) -> HashMap<SymbolId, SymbolId> {
    let mut map = HashMap::default();
    for id in ec_symbols(symbols) {
        let Some(function) = symbols.name(id).bytes().strip_prefix(CHECK_PREFIX) else {
            continue;
        };
        let lookup = |prefix: &[u8]| symbols.lookup(&SymbolName::new(&[prefix, function].concat()));
        if symbols.definition_kind(id) == DefinitionKind::Regular
            && let (Some(auxiliary), Some(regular)) = (lookup(b"__imp_"), lookup(b"__imp_aux_"))
        {
            map.insert(auxiliary, regular);
        }
    }
    map
}

/// An export thunk of the image: a section of x86-64 code.
#[derive(Clone, Copy, Debug)]
pub struct ExportThunk {
    file: usize,
    section: u32,
    target: SymbolId,
}

/// Every export thunk in the image: the linker's, and those an object
/// defines under the same names.
#[must_use]
pub fn export_thunks(view: &View<'_, '_>, internal: &InternalNames) -> Vec<ExportThunk> {
    let mut out = Vec::new();
    for id in ec_symbols(view.symbols) {
        let name = view.symbols.name(id).bytes();
        let Some(function) = name.strip_prefix(EXP_PREFIX) else {
            continue;
        };
        if !view.is_defined(id) || view.code_type(id) != Some(CodeType::Amd64) {
            continue;
        }
        let known = internal
            .thunk_targets
            .iter()
            .find(|(thunk, _)| thunk == name)
            .and_then(|(_, target)| view.find(target));
        let target = known
            .or_else(|| view.find(&[function, PATCH_TARGET].concat()))
            .or_else(|| view.find(function));
        if let (Some((parsed, file, section, _)), Some(target)) = (view.place(id), target)
            && parsed.section(section).is_some_and(|input| input.live)
            && view.code_type(target) == Some(CodeType::Arm64Ec)
        {
            out.push(ExportThunk {
                file,
                section,
                target,
            });
        }
    }
    out
}

/// What the layout needs to know about an ARM64EC image.
#[derive(Clone, Debug, Default)]
pub struct Reservation {
    /// The input sections with an entry thunk offset before them.
    pub entry_thunks: std::collections::BTreeSet<(u32, u32)>,
    /// Size of the code map, which a layout pass tells the next one.
    pub code_map: u32,
    /// Size of the table of export thunks.
    pub code_ranges: u32,
}

impl Reservation {
    /// The reservation for the first layout pass.
    #[must_use]
    pub fn new(map: &HybridMap, thunks: &[ExportThunk]) -> Self {
        Self {
            entry_thunks: map.entries.keys().copied().collect(),
            code_map: 0,
            code_ranges: u32::try_from(thunks.len().saturating_mul(12)).unwrap_or(u32::MAX),
        }
    }
}

/// Size of the redirection metadata for `thunks` thunks: a zero entry ends
/// it.
#[must_use]
pub fn redirection_size(thunks: usize) -> u32 {
    u32::try_from(thunks.saturating_add(1).saturating_mul(8)).unwrap_or(u32::MAX)
}

/// The code map: for each run of code of one kind, its RVA with the kind in
/// the low bits, and its length.
#[must_use]
pub fn code_map(layout: &Layout, files: &[CoffInput<'_>]) -> Vec<(u32, u32)> {
    let mut map: Vec<(u32, u32)> = Vec::new();
    let mut open: Option<CodeType> = None;
    for section in &layout.sections {
        for chunk in &section.chunks {
            let kind = match chunk.piece {
                // The offset before a function is part of the padding.
                Piece::EntryThunk { .. } => continue,
                Piece::Input { file, section } | Piece::Thunks { file, section } => files
                    .get(file as usize)
                    .and_then(CoffInput::object)
                    .and_then(|parsed| code_type(parsed, section)),
                _ => None,
            };
            if chunk.size == 0 {
                continue;
            }
            let start = section.rva.wrapping_add(chunk.offset);
            let end = start.wrapping_add(chunk.size);
            match (kind, map.last_mut()) {
                (Some(kind), Some(last)) if open == Some(kind) => {
                    last.1 = end.wrapping_sub(last.0 & !3);
                }
                (Some(kind), _) => map.push((start | kind as u32, chunk.size)),
                (None, _) => {}
            }
            open = kind;
        }
    }
    map
}

/// The metadata tables of an image, encoded.
#[derive(Debug, Default)]
pub struct Tables {
    /// [`CODE_MAP`].
    pub code_map: Vec<u8>,
    /// [`CODE_RANGES`].
    pub code_ranges: Vec<u8>,
    /// [`REDIRECTION_SECTION`].
    pub redirection: Vec<u8>,
}

/// Encodes the metadata tables.
#[must_use]
pub fn tables(addresses: &Addresses<'_, '_>, thunks: &[ExportThunk]) -> Tables {
    let mut out = Tables::default();
    let put = |out: &mut Vec<u8>, words: &[u32]| {
        for word in words {
            out.extend_from_slice(&word.to_le_bytes());
        }
    };
    for (start, length) in code_map(addresses.layout, addresses.files) {
        put(&mut out.code_map, &[start, length]);
    }
    let mut ranges: Vec<(u32, u32, u32)> = thunks
        .iter()
        .map(|thunk| {
            let start = addresses
                .layout
                .rva_of(thunk.file, thunk.section)
                .unwrap_or(0);
            let size = addresses
                .files
                .get(thunk.file)
                .and_then(CoffInput::object)
                .and_then(|parsed| parsed.section(thunk.section))
                .map_or(0, |section| section.size);
            let target = addresses
                .value(thunk.target)
                .and_then(Value::rva)
                .unwrap_or(0);
            (start, start.wrapping_add(size), target)
        })
        .collect();
    ranges.sort_unstable();
    for (start, end, target) in ranges {
        put(&mut out.code_ranges, &[start, end, start]);
        put(&mut out.redirection, &[start, target]);
    }
    put(&mut out.redirection, &[0, 0]);
    out
}

/// Where the value of a symbol of the metadata comes from.
#[derive(Clone, Copy, Debug)]
enum Source {
    /// A position the layout recorded, or RVA 0.
    At(Marker),
    /// Such a position, if there are input sections with this name.
    Table(Marker, &'static [u8]),
    /// The start of [`REDIRECTION_SECTION`].
    Redirection,
    /// The number of entries in the code map.
    CodeMapCount,
    /// The number of export thunks.
    ThunkCount,
    /// The size of the ARM64 exception table.
    ArmPdataSize,
    /// RVA 0: something the image does not have.
    Nowhere,
    /// The number 0.
    Zero,
}

/// The symbols of the metadata, which the C runtime's load configuration
/// and `__chpe_metadata` refer to.
const SYMBOLS: &[(&[u8], Source)] = &[
    (CODE_MAP, Source::At(Marker::CodeMap)),
    (b"__hybrid_code_map_count", Source::CodeMapCount),
    (CODE_RANGES, Source::At(Marker::CodeRanges)),
    (
        b"__x64_code_ranges_to_entry_points_count",
        Source::ThunkCount,
    ),
    (b"__arm64x_redirection_metadata", Source::Redirection),
    (b"__arm64x_redirection_metadata_count", Source::ThunkCount),
    (b"__arm64x_extra_rfe_table", Source::At(Marker::ArmPdata)),
    (b"__arm64x_extra_rfe_table_size", Source::ArmPdataSize),
    (
        b"__hybrid_auxiliary_iat",
        Source::Table(Marker::AuxIat, b".idata$9"),
    ),
    (
        b"__hybrid_auxiliary_iat_copy",
        Source::Table(Marker::AuxIatCopy, b".idata$a"),
    ),
    (b"__hybrid_auxiliary_delayload_iat", Source::Nowhere),
    (b"__hybrid_auxiliary_delayload_iat_copy", Source::Nowhere),
    (b"__hybrid_image_info_bitfield", Source::Zero),
    (b"__guard_check_icall_a64n_fptr", Source::Nowhere),
    (b"__arm64x_native_entrypoint", Source::Nowhere),
    (b"__guard_fids_table", Source::Zero),
    (b"__guard_fids_count", Source::Zero),
    (b"__guard_flags", Source::Zero),
    (b"__guard_iat_table", Source::Zero),
    (b"__guard_iat_count", Source::Zero),
    (b"__guard_longjmp_table", Source::Zero),
    (b"__guard_longjmp_count", Source::Zero),
    (b"__guard_eh_cont_table", Source::Zero),
    (b"__guard_eh_cont_count", Source::Zero),
    (b"__enclave_config", Source::Zero),
];

/// The symbols a namespace has: the native one has those that stand for what
/// no image has, and none of the metadata.
fn symbols_for(native: bool) -> impl Iterator<Item = (&'static [u8], Source)> {
    SYMBOLS
        .iter()
        .copied()
        .filter(move |(_, source)| !native || matches!(source, Source::Zero))
}

/// The values of the metadata's symbols, for the ones the link refers to
/// and does not define.
#[must_use]
pub fn symbol_values(
    layout: &Layout,
    files: &[CoffInput<'_>],
    symbols: &SymbolTable<'_>,
    thunks: usize,
) -> Vec<(SymbolId, Value)> {
    let nowhere = Value::Address {
        rva: 0,
        section: u32::MAX,
    };
    let at = |marker: Marker| {
        layout
            .markers
            .iter()
            .find(|&&(kind, _, _)| kind == marker)
            .and_then(|&(_, section, offset)| {
                Some((
                    layout
                        .sections
                        .get(section as usize)?
                        .rva
                        .wrapping_add(offset),
                    section,
                ))
            })
    };
    let count = |count: usize| Value::Absolute(u64::try_from(count).unwrap_or(0));
    let mut out = Vec::new();
    let names = [false, true]
        .into_iter()
        .flat_map(|native| symbols_for(native).map(move |(name, source)| (name, source, native)));
    let extra_rfe = layout
        .machine
        .is_hybrid()
        .then(|| hybrid::exception_tables(layout).1);
    for (name, source, native) in names {
        let Some(id) = symbols.lookup(&hybrid::symbol(name, native)) else {
            continue;
        };
        if matches!(
            symbols.definition_kind(id),
            DefinitionKind::Regular | DefinitionKind::Common
        ) {
            continue;
        }
        let value = match source {
            // An ARM64X image has these for its native half; the dynamic
            // relocations change them for the other.
            Source::At(Marker::ArmPdata) if let Some(table) = extra_rfe => Value::Address {
                rva: table.rva,
                section: u32::MAX,
            },
            Source::ArmPdataSize if let Some(table) = extra_rfe => {
                Value::Absolute(table.size.into())
            }
            Source::At(marker) => {
                at(marker).map_or(nowhere, |(rva, section)| Value::Address { rva, section })
            }
            Source::Table(marker, name) => match at(marker) {
                Some((rva, section))
                    if layout.sections.get(section as usize).is_some_and(|out| {
                        super::layout::input_range(files, out, name).is_some()
                    }) =>
                {
                    Value::Address { rva, section }
                }
                _ => nowhere,
            },
            Source::Redirection => match layout.generated(REDIRECTION_SECTION) {
                Some((section, rva, _)) => Value::Address { rva, section },
                None => nowhere,
            },
            Source::CodeMapCount => count(code_map(layout, files).len()),
            Source::ThunkCount => count(thunks),
            Source::ArmPdataSize => match (at(Marker::ArmPdata), at(Marker::X64Pdata)) {
                (Some((start, _)), Some((end, _))) => {
                    Value::Absolute(u64::from(end.wrapping_sub(start)))
                }
                _ => Value::Absolute(0),
            },
            Source::Nowhere => nowhere,
            Source::Zero => Value::Absolute(0),
        };
        out.push((id, value));
    }
    out
}

/// The addresses the import checkers pass on: the exit thunk of each
/// imported function, or RVA 0 when no ARM64EC code calls it, so that the
/// checker never runs.
#[must_use]
pub fn exit_values(addresses: &Addresses<'_, '_>, map: &HybridMap) -> Vec<(SymbolId, Value)> {
    let mut out = Vec::new();
    for id in ec_symbols(addresses.symbols) {
        let name = addresses.symbols.name(id).bytes();
        let Some(function) = name.strip_prefix(EXIT_PREFIX) else {
            continue;
        };
        let value = map
            .exit_thunk(function)
            .and_then(|(file, record)| addresses.record_value(file, record))
            .unwrap_or(Value::Address {
                rva: 0,
                section: u32::MAX,
            });
        out.push((id, value));
    }
    out
}
