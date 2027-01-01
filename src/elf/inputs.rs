//! Input resolution and loading: from `InputSpec`s to the file list that
//! symbol resolution works on.
//!
//! Command-line files are mapped in parallel ([`FileTable::load_all`]).
//! Then a sequential pass, in command-line order, turns each one into link
//! inputs:
//!
//! - an ELF relocatable object becomes one live [`ElfInput`];
//! - an archive becomes one lazy [`ElfInput`] per member, whose lazy names
//!   come from the archive symbol index (or, without one, from parsing the
//!   member); `--whole-archive` members are live from the start;
//! - a text file is parsed as a linker script, and its `INPUT`, `GROUP` and
//!   `LIB` entries are resolved and expanded in place.
//!
//! A PowerPC64 LE link then gets the linker's register save and restore
//! routines as lazy objects after every other input
//! ([`super::arch::ppc64::save_restore_objects`]).
//!
//! Every input gets an [`InputPosition`] from this walk, so positions (and
//! [`FileId`]s, which are indices into the list) follow command-line order,
//! with archive members numbered within their archive. File 0 is the
//! linker's own internal file, holding the entry point and `-u` references.

#![deny(clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};

use rayon::prelude::*;

use crate::args::{InputAttrs, InputKind, LinkOptions};
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::elf::read::consts::{
    ET_DYN, ET_REL, SHT_LLVM_DEPENDENT_LIBRARIES, STB_GLOBAL, STT_FUNC, STT_GNU_IFUNC,
};
use crate::elf::read::{Elf64Le, ElfFormat, ObjectFile, SectionIndex, Source as ElfSource};
use crate::error::{Error, Result};
use crate::ids::FileId;
use crate::input::archive::Member;
use crate::input::identify::{ElfIdent, FileFormat};
use crate::input::{
    FileTable, InputFile, LibraryNaming, MemberEntry, SearchContext, SearchedLibrary, Source,
};
use crate::script::{self, CommandKind, InputName};
use crate::symbols::{DefinitionKind, InputPosition, ResolveFile, SymbolName, SymbolUse};
use crate::target::Target;

use super::dso::SharedInput;
use super::lto::{self, IrKind, IrSymbols};
use super::object::{GccLto, ObjectInput, ParseConfig, WrapTable};

/// What kind of link input an [`ElfInput`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputRole {
    /// The linker's internal file (entry point, `-u`, `--defsym`).
    Internal,
    /// An object named on the command line (or in a script).
    Object,
    /// An archive member.
    Member,
    /// A shared object.
    Shared,
}

/// Symbols the linker itself references or defines.
#[derive(Debug, Default)]
pub struct InternalSymbols<'a> {
    /// Names, in order.
    pub names: Vec<SymbolName<'a>>,
    /// How each is used.
    pub uses: Vec<SymbolUse>,
}

impl<'a> InternalSymbols<'a> {
    fn push(&mut self, name: &'a [u8], use_: SymbolUse) {
        self.names.push(SymbolName::new(name));
        self.uses.push(use_);
    }
}

/// How a link treats inputs that carry compiler IR (LTO).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LtoMode {
    /// No `-plugin` was given: IR inputs are errors.
    NoPlugin,
    /// `-plugin` was given, but qld was built without the `plugin` feature.
    Unsupported,
    /// IR inputs are claimed through the plugins as resolution loads them
    /// (the [`super::lto`] module).
    Claim,
    /// The resolution after LTO code generation: IR inputs that were not
    /// part of LTO are errors.
    AfterLto,
    /// An object an LTO plugin generated. GCC IR in it (GCC's incremental
    /// `-r` output is IR again) is linked as a regular object.
    Generated,
}

impl LtoMode {
    /// The mode for a link with `options`.
    #[must_use]
    pub fn for_options(options: &LinkOptions) -> Self {
        if options.plugins.is_empty() {
            Self::NoPlugin
        } else if cfg!(feature = "plugin") {
            Self::Claim
        } else {
            Self::Unsupported
        }
    }
}

/// A member of a thin archive, loaded from disk when it is extracted.
#[derive(Debug)]
struct ThinMember<'a> {
    archive: FileId,
    member: Member<'a>,
    /// The link's target when the archive was added, which the member is
    /// checked against once it is loaded (see [`Walker::mismatch`]).
    target: Option<Target>,
}

/// One input as symbol resolution sees it.
#[derive(Debug)]
pub struct ElfInput<'a, F: ElfFormat = Elf64Le> {
    /// Where the input sits on the command line.
    pub position: InputPosition,
    /// What kind of input this is.
    pub role: InputRole,
    /// The loaded file (for thin archive members, once extracted).
    pub file: Option<&'a InputFile>,
    /// Live from the start (objects, `--whole-archive` members).
    pub live_at_start: bool,
    /// Names a lazy member would define.
    pub lazy_names: Vec<SymbolName<'a>>,
    /// Global section definitions converted to absolute symbols by `-R`.
    pub imported_sections: Option<std::sync::Arc<[bool]>>,
    /// The parsed object, once loaded.
    pub object: Option<ObjectInput<'a, F>>,
    /// For the internal file, its symbols.
    pub internal: InternalSymbols<'a>,
    /// For shared objects, the parsed library.
    pub shared: Option<SharedInput<'a, F>>,
    /// Synthetic default for a DSO without a symbol version table.
    pub(super) import_version: Option<&'a [u8]>,
    /// For IR inputs an LTO plugin claimed, the symbols it reported.
    pub ir: Option<Box<IrSymbols<'a>>>,
    thin: Option<ThinMember<'a>>,
    table: &'a FileTable,
    config: ParseConfig<'a>,
    relocatable: bool,
    strip_gdb: bool,
    lto: LtoMode,
    /// A lazy IR member whose defined names the archive index does not
    /// list: the plugin must claim it before resolution to learn them.
    needs_claim: bool,
    /// For an archive member built for another architecture, the error
    /// that extracting it reports. GNU `ld` accepts such an archive until a
    /// member is pulled in.
    incompatible: Option<String>,
}

impl<'a, F: ElfFormat> ElfInput<'a, F> {
    /// Make the implicit version available before resolution, so a
    /// reference spelled `foo@lib.so` can extract the same definition
    /// as `foo`. A library with version indices keeps its own policy,
    /// even for symbols with the unversioned global index.
    fn set_shared(&mut self, shared: SharedInput<'a, F>, default_version: bool) -> Result<()> {
        if default_version && !shared.elf.has_versym() {
            // Symbol names borrow for the whole link. A library without
            // a soname uses the spelling it was found under, which may
            // differ from its path after a search or remapping.
            self.import_version = Some(match shared.elf.soname() {
                Some(soname) => soname,
                None => {
                    let id = self.table.add_bytes(
                        "<import version>",
                        std::sync::Arc::from(shared.needed_name.as_slice()),
                    )?;
                    self.table.data(id)
                }
            });
        }
        self.shared = Some(shared);
        Ok(())
    }

    /// A display name for diagnostics: `path` or `path(member)`.
    #[must_use]
    pub fn display(&self) -> String {
        match self.file {
            None if self.role == InputRole::Internal => "<internal>".to_string(),
            None => "<unloaded>".to_string(),
            Some(file) => match file.member() {
                Some(member) => format!("{}({member})", file.path().display()),
                None => file.path().display().to_string(),
            },
        }
    }

    /// The file path (the archive path for members).
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.file
            .map_or_else(|| PathBuf::from("<internal>"), |f| f.path().to_path_buf())
    }

    /// The archive member name, for members.
    #[must_use]
    pub fn member(&self) -> Option<String> {
        self.file.and_then(|f| f.member()).map(str::to_owned)
    }

    /// The file table the link's inputs live in.
    #[must_use]
    pub fn table(&self) -> &'a FileTable {
        self.table
    }

    /// The `--wrap` table.
    #[must_use]
    pub fn wrap(&self) -> &'a WrapTable {
        self.config.wrap
    }

    /// How this input treats IR.
    #[must_use]
    pub fn lto_mode(&self) -> LtoMode {
        self.lto
    }

    /// Whether this is a lazy IR member the plugins must claim before
    /// resolution, because the archive index does not name its symbols.
    #[must_use]
    pub fn needs_claim(&self) -> bool {
        self.needs_claim && !self.live_at_start
    }

    /// The kind of IR a loaded input carries and no plugin has claimed yet:
    /// LLVM bitcode, or a GCC object with `.gnu.lto_*` sections (slim or
    /// fat). `None` for claimed inputs and ordinary ones.
    #[must_use]
    pub fn pending_ir(&self) -> Option<IrKind> {
        if self.ir.is_some() {
            return None;
        }
        if let Some(object) = &self.object {
            return match object.gcc_lto {
                GccLto::None => None,
                GccLto::Slim => Some(IrKind::GccSlim),
                GccLto::Fat => Some(IrKind::GccFat),
            };
        }
        if self.shared.is_some() {
            return None;
        }
        match self.file?.format() {
            FileFormat::LlvmBitcode(_) => Some(IrKind::LlvmBitcode),
            FileFormat::GccLtoIr(_) => Some(IrKind::GccSlim),
            _ => None,
        }
    }

    /// Records that no plugin claimed this input: a fat GCC object is
    /// linked from its native code; any other IR is an error.
    ///
    /// # Errors
    ///
    /// Returns an error naming the file for IR without native code.
    pub fn claim_declined(&self) -> Result<()> {
        match self.pending_ir() {
            None | Some(IrKind::GccFat) => Ok(()),
            Some(kind) => Err(lto::ir_error(&self.display(), kind, self.lto)),
        }
    }

    /// Learns the defined names of a lazy member that no plugin claimed
    /// from its native symbol table (a fat GCC object).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] if the member cannot be parsed.
    pub fn use_native_lazy_names(&mut self) -> Result<()> {
        if let Some(file) = self.file
            && matches!(file.format(), FileFormat::Elf(ident) if ident.is_relocatable())
        {
            self.lazy_names = defined_names::<F>(file)?.0;
        }
        Ok(())
    }

    /// Prepares an input of the first resolution for the resolution after
    /// LTO: inputs that were live stay live (archive extractions are kept),
    /// discarded COMDAT groups stay discarded (as in GNU ld, the first
    /// copy loaded wins even when it was IR), and IR can no longer be
    /// claimed.
    pub fn prepare_after_lto(&mut self, live: bool) {
        self.live_at_start |= live;
        self.ir = None;
        self.lto = LtoMode::AfterLto;
        self.needs_claim = false;
    }

    /// Makes the input live from the start, for a second resolution, if
    /// the first one found it `live`.
    pub fn keep_live(&mut self, live: bool) {
        self.live_at_start |= live;
    }

    /// A live input for `file`, an object an LTO plugin produced, placed at
    /// `position`.
    #[must_use]
    pub fn lto_object(&self, file: &'a InputFile, position: InputPosition) -> Self {
        ElfInput {
            position,
            role: InputRole::Object,
            file: Some(file),
            live_at_start: true,
            lazy_names: Vec::new(),
            imported_sections: None,
            object: None,
            internal: InternalSymbols::default(),
            shared: None,
            import_version: None,
            ir: None,
            thin: None,
            table: self.table,
            config: self.config,
            relocatable: self.relocatable,
            strip_gdb: self.strip_gdb,
            lto: LtoMode::Generated,
            needs_claim: false,
            incompatible: None,
        }
    }
}

impl<'a, F: ElfFormat> ResolveFile<'a> for ElfInput<'a, F> {
    fn position(&self) -> InputPosition {
        self.position
    }

    fn is_live_at_start(&self) -> bool {
        self.live_at_start
    }

    fn lazy_names(&self) -> &[SymbolName<'a>] {
        &self.lazy_names
    }

    fn load(&mut self) -> Result<()> {
        if let Some(shared) = &mut self.shared {
            return shared.load_symbols_with_default(self.import_version);
        }
        if self.role == InputRole::Internal || self.object.is_some() {
            return Ok(());
        }
        if let Some(message) = &self.incompatible {
            return Err(Error::Option(message.clone()));
        }
        if let Some(thin) = self.thin.take() {
            let id = self.table.add_member(thin.archive, &thin.member)?;
            self.file = self.table.get(id);
            if let Some(file) = self.file
                && let FileFormat::Elf(ident) | FileFormat::GccLtoIr(ident) = file.format()
                && mismatch::<F>(&ident, thin.target)
            {
                return Err(incompatible(
                    &file.path().display().to_string(),
                    &ident,
                    thin.target,
                ));
            }
        }
        let Some(file) = self.file else {
            return Err(Error::Internal("input file missing at load".into()));
        };
        let source = match file.member() {
            Some(member) => ElfSource::member(file.path(), member),
            None => ElfSource::new(file.path()),
        };
        match file.format() {
            FileFormat::Elf(ident) if ident.is_relocatable() => {}
            FileFormat::Elf(ident) if ident.file_type == ET_DYN => {
                return Err(Error::Unimplemented(format!(
                    "linking against shared object {} as an object",
                    self.display()
                )));
            }
            format if format.is_ir() => {
                // Claimed once the round's files are loaded, in input order
                // (the round hook in `lto`).
                return match self.lto {
                    LtoMode::Claim => Ok(()),
                    mode => Err(lto::ir_error(&self.display(), IrKind::LlvmBitcode, mode)),
                };
            }
            _ => {
                return Err(source.malformed(0, "archive member (not an ELF relocatable object)"));
            }
        }
        let object = ObjectInput::parse_for_link(
            file.data(),
            source,
            &self.config,
            self.relocatable,
            self.strip_gdb,
        )?;
        if object.gcc_lto == GccLto::Slim
            && !matches!(self.lto, LtoMode::Claim | LtoMode::Generated)
        {
            return Err(lto::ir_error(&self.display(), IrKind::GccSlim, self.lto));
        }
        self.object = Some(object);
        Ok(())
    }

    fn symbol_names(&self) -> &[SymbolName<'a>] {
        if let Some(ir) = &self.ir {
            return &ir.names;
        }
        match (&self.object, &self.shared) {
            (Some(object), _) => &object.names,
            (None, Some(shared)) => &shared.names,
            (None, None) => &self.internal.names,
        }
    }

    fn symbol_use(&self, index: usize) -> SymbolUse {
        let uses = match (&self.ir, &self.object, &self.shared) {
            (Some(ir), _, _) => &ir.uses,
            (None, Some(object), _) => &object.uses,
            (None, None, Some(shared)) => &shared.uses,
            (None, None, None) => &self.internal.uses,
        };
        uses.get(index).copied().unwrap_or(SymbolUse::Ignore)
    }

    /// Members of regular archives: parsing one only fills `object`, and
    /// maybe adds decompressed sections to the file table, which nothing
    /// reads unless the member is extracted. (Loading a thin member adds
    /// the member itself to the table, so it waits for extraction.)
    fn can_load_early(&self) -> bool {
        self.role == InputRole::Member
            && self.thin.is_none()
            && self.incompatible.is_none()
            && self.object.is_none()
            && self.ir.is_none()
    }

    fn unload(&mut self) {
        self.object = None;
    }

    /// Whether this member defines `name` as GNU `ld` wants it before it
    /// replaces a common symbol (`elf_link_is_defined_archive_symbol`): a
    /// global definition, not weak, not itself common, and not a function.
    fn overrides_common(&self, name: &SymbolName<'a>) -> bool {
        if self.incompatible.is_some() {
            return false;
        }
        let defines = |data: &[u8], format: FileFormat| -> bool {
            if !matches!(format, FileFormat::Elf(ident) if ident.is_relocatable()) {
                return false;
            }
            let source = ElfSource::new(Path::new(""));
            let Ok(object) = ObjectFile::<F>::parse(data, source) else {
                return false;
            };
            // The first symbol of that name decides, as it does there.
            object
                .symbols()
                .globals()
                .filter_map(core::result::Result::ok)
                .find(|symbol| symbol.name == name.bytes())
                .is_some_and(|symbol| {
                    symbol.binding() == STB_GLOBAL
                        && !matches!(symbol.kind(), STT_FUNC | STT_GNU_IFUNC)
                        && !matches!(
                            symbol.section,
                            SectionIndex::Undefined | SectionIndex::Common
                        )
                })
        };
        if let Some(thin) = &self.thin {
            // Looked at without being added to the table.
            return self
                .table
                .member_entry(thin.archive, &thin.member)
                .is_ok_and(|entry| defines(entry.data(), entry.format()));
        }
        self.file
            .is_some_and(|file| defines(file.data(), file.format()))
    }
}

/// Everything collected from the command line.
#[derive(Debug)]
pub struct Inputs<'a, F: crate::elf::read::ElfFormat = crate::elf::read::Elf64Le> {
    /// All inputs, file 0 being the internal file.
    pub files: Vec<ElfInput<'a, F>>,
    /// The target: from `-m`, or inferred from the first input that names
    /// one (see [`super::target`]). `None` when nothing did, and
    /// [`super::target::default_target`] applies.
    pub target: Option<Target>,
    /// With `--warn-backrefs`, the inputs a one-pass linker searches
    /// together: the last [`InputPosition`] number of each group, in order.
    /// An input outside `--start-group` and `--start-lib` is its own group,
    /// with what a linker script it is names.
    pub group_ends: Vec<u32>,
}

impl<'a, F: ElfFormat> Inputs<'a, F> {
    pub(super) fn record_extractions(
        &self,
        options: &LinkOptions,
        symbols: &crate::symbols::SymbolTable<'a>,
        resolution: &crate::symbols::Resolution<'a>,
    ) {
        if let Some(input) = self.files.first() {
            crate::output::archive::record(
                options,
                input.table(),
                &self.files,
                symbols,
                resolution,
                |input| input.file,
            );
        }
    }
}

/// Owned strings the internal file borrows.
#[derive(Debug, Default)]
pub struct InternalNames {
    /// Entry point, `-u`, `--require-defined` and `--defsym` names.
    pub names: Vec<(Vec<u8>, SymbolUse)>,
}

impl InternalNames {
    /// Collects the linker-created references and definitions for `options`.
    #[must_use]
    pub fn new(options: &LinkOptions) -> Self {
        let mut names = Vec::new();
        let reference = SymbolUse::Reference { weak: false };
        match &options.entry {
            Some(entry) if parse_number(entry).is_none() => {
                names.push((entry.as_bytes().to_vec(), reference));
            }
            Some(_) => {}
            // Shared objects and relocatable output have no entry point
            // unless one is named.
            None if matches!(
                options.kind,
                crate::args::OutputKind::Shared | crate::args::OutputKind::Relocatable
            ) => {}
            None => names.push((b"_start".to_vec(), reference)),
        }
        for name in options.undefined.iter().chain(&options.require_defined) {
            names.push((name.as_bytes().to_vec(), reference));
        }
        for (name, expr) in &options.defsym {
            for target in super::defined::defsym_references(name, expr) {
                names.push((target, reference));
            }
            names.push((
                name.as_bytes().to_vec(),
                SymbolUse::Definition {
                    kind: DefinitionKind::Regular,
                    aux: 0,
                },
            ));
        }
        Self { names }
    }
}

/// Parses a GNU-style number: decimal, `0x` hex, or octal with a leading 0.
#[must_use]
pub fn parse_number(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    if let Some(hex) = text.strip_suffix('h').or_else(|| text.strip_suffix('H')) {
        return u64::from_str_radix(hex, 16).ok();
    }
    if text.len() > 1
        && let Some(octal) = text.strip_prefix('0')
    {
        return u64::from_str_radix(octal, 8).ok();
    }
    text.parse().ok()
}

/// A `--defsym` expression qld understands: `number`, `symbol`,
/// `symbol+number` or `symbol-number`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DefsymExpr {
    /// An absolute value.
    Absolute(u64),
    /// A symbol plus an offset.
    Symbol(String, i64),
}

/// Parses a `--defsym` right-hand side.
#[must_use]
pub fn parse_defsym(expr: &str) -> Option<DefsymExpr> {
    let expr = expr.trim();
    if let Some(value) = parse_number(expr) {
        return Some(DefsymExpr::Absolute(value));
    }
    let split = expr.rfind(['+', '-']).filter(|&at| at > 0);
    let (symbol, offset) = match split {
        Some(at) => {
            let (symbol, rest) = expr.split_at(at);
            let negative = rest.starts_with('-');
            let value = i64::try_from(parse_number(rest.get(1..)?)?).ok()?;
            (
                symbol.trim(),
                if negative {
                    value.checked_neg()?
                } else {
                    value
                },
            )
        }
        None => (expr, 0),
    };
    let valid = !symbol.is_empty()
        && symbol
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b'@'));
    valid.then(|| DefsymExpr::Symbol(symbol.to_string(), offset))
}

/// One entry of the expanded input list, before loading.
struct Pending {
    source: Source,
    attrs: InputAttrs,
    what: String,
    /// The name a shared object found this way is recorded by in
    /// `DT_NEEDED` when it has no `DT_SONAME`.
    found_as: Vec<u8>,
    /// Set when the source came out of the library search path, so that an
    /// incompatible candidate can be skipped for the next one.
    searched: Option<SearchedLibrary>,
}

/// The `DT_NEEDED` fallback name of a library found by `-l`: its file name.
fn base_name_of(path: &Path) -> Vec<u8> {
    path.file_name()
        .map_or_else(Vec::new, |n| n.as_encoded_bytes().to_vec())
}

/// Resolves, loads and expands every input.
///
/// # Errors
///
/// Returns [`Error::NotFound`] for missing libraries, [`Error::Io`] for files
/// that cannot be read, [`Error::Unimplemented`] for inputs qld
/// does not support, and parse errors for malformed archives and scripts.
pub fn collect<'a, F: crate::elf::read::ElfFormat>(
    options: &LinkOptions,
    table: &'a FileTable,
    internal: &'a InternalNames,
    config: ParseConfig<'a>,
    diagnostics: &dyn DiagnosticSink,
) -> Result<Inputs<'a, F>> {
    // The file table looks in `options.input_provider` first.
    let fs = table;
    let search = SearchContext {
        search_paths: &options.search_paths,
        sysroot: options.sysroot.as_deref(),
        naming: LibraryNaming::Elf,
        fs: &fs,
    };

    let mut pending = Vec::with_capacity(options.inputs.len());
    for spec in &options.inputs {
        match &spec.kind {
            InputKind::JustSymbols(path) => {
                return Err(Error::Unimplemented(format!(
                    "--just-symbols={} as an input",
                    path.display()
                )));
            }
            InputKind::Script(path) => {
                // `-T`: a script that may drive layout. Input-only scripts
                // are expanded below.
                let source = search.resolve(spec)?;
                pending.push(Pending {
                    source,
                    attrs: spec.attrs.clone(),
                    what: format!("-T {}", path.display()),
                    found_as: Vec::new(),
                    searched: None,
                });
            }
            kind => {
                let source = search.resolve(spec)?;
                let found_as = match (kind, &source) {
                    (InputKind::Library(_), Source::Path(path)) => base_name_of(path),
                    (InputKind::LibraryExact(name), _) => name.as_bytes().to_vec(),
                    (InputKind::File(path), _) => path.as_os_str().as_encoded_bytes().to_vec(),
                    _ => Vec::new(),
                };
                let searched = SearchedLibrary::of(kind, spec.attrs.static_only);
                pending.push(Pending {
                    source,
                    attrs: spec.attrs.clone(),
                    what: String::new(),
                    found_as,
                    searched,
                });
            }
        }
    }
    let sources: Vec<Source> = pending.iter().map(|p| p.source.clone()).collect();
    let loaded = table.load_all(&sources);
    // The members of the archives on the command line are found and
    // described in parallel (reading every member header is most of the
    // walk); the walk below adds them in order.
    let mut prepared: Vec<Option<Result<Vec<PreparedMember<'a>>>>> = loaded
        .par_iter()
        .map(|id| {
            let file = table.get(*id.as_ref().ok()?)?;
            (file.format() == FileFormat::Archive).then(|| prepare_members(table, file, id))
        })
        .collect();

    let mut files = Vec::new();
    let mut internal_symbols = InternalSymbols::default();
    for (name, use_) in &internal.names {
        internal_symbols.push(name, *use_);
    }
    files.push(ElfInput {
        position: InputPosition::new(0, 0),
        role: InputRole::Internal,
        file: None,
        live_at_start: true,
        lazy_names: Vec::new(),
        imported_sections: None,
        object: None,
        internal: internal_symbols,
        shared: None,
        import_version: None,
        ir: None,
        thin: None,
        table,
        config,
        relocatable: options.kind == crate::args::OutputKind::Relocatable,
        strip_gdb: options.strip == crate::args::StripMode::Gdb,
        lto: LtoMode::for_options(options),
        needs_claim: false,
        incompatible: None,
    });

    let mut walker = Walker {
        table,
        search,
        config,
        relocatable: options.kind == crate::args::OutputKind::Relocatable,
        strip_gdb: options.strip == crate::args::StripMode::Gdb,
        diagnostics,
        warn_search_mismatch: options.warn_search_mismatch,
        default_imported_symver: options.default_imported_symver,
        files,
        ordinal: 0,
        target: options.target,
        endian: options.endian,
        depth: 0,
        sonames: Vec::new(),
        static_output: matches!(
            options.kind,
            crate::args::OutputKind::StaticExecutable | crate::args::OutputKind::StaticPie
        ),
        lto: LtoMode::for_options(options),
        deferred: Vec::new(),
    };
    let mut group_ends: Vec<u32> = Vec::new();
    let mut last_group = 0;
    for ((entry, id), members) in pending.iter().zip(loaded).zip(prepared.iter_mut()) {
        // An archive index read later still reports its error before this
        // input's.
        let added = id.and_then(|id| {
            walker.add_found(
                id,
                entry.attrs.clone(),
                &entry.what,
                &entry.found_as,
                members.take(),
                entry.searched.as_ref(),
            )
        });
        if let Err(error) = added {
            walker.finish()?;
            return Err(error);
        }
        if options.warn_backrefs {
            match group_ends.last_mut() {
                Some(end) if last_group == entry.attrs.group && last_group != 0 => {
                    *end = walker.ordinal;
                }
                _ => group_ends.push(walker.ordinal),
            }
            last_group = entry.attrs.group;
        }
    }
    // PowerPC64's register save and restore routines, which the linker
    // provides when nothing else defines them: lazy objects after every
    // other input.
    if options
        .save_restore_funcs
        .unwrap_or(options.kind != crate::args::OutputKind::Relocatable)
        && walker
            .target
            .is_some_and(|target| target.arch == crate::target::Architecture::PowerPc64)
    {
        let lazy = InputAttrs {
            lazy: true,
            ..InputAttrs::default()
        };
        for (name, object) in super::arch::ppc64::save_restore_objects::<F>()? {
            let id = table.add_bytes(name, std::sync::Arc::from(object))?;
            walker.add(id, lazy.clone(), "", b"", None)?;
        }
    }
    walker.finish()?;
    if options
        .inputs
        .iter()
        .any(|input| input.attrs.copy_dt_needed)
        && options.kind != crate::args::OutputKind::Relocatable
    {
        walker.add_dependencies(options)?;
    }
    let target = walker.target.unwrap_or_else(super::target::default_target);
    if super::arch::Arch::from_target(target).is_none() {
        return Err(Error::Unimplemented(format!(
            "linking for {:?}",
            target.arch
        )));
    }
    refer_to_globs(&mut walker.files, &options.undefined_glob);
    Ok(Inputs {
        files: walker.files,
        target: walker.target,
        group_ends,
    })
}

/// `--undefined-glob`: the linker's own file refers to every name an
/// archive member defines that matches, so the members are extracted.
fn refer_to_globs<F: ElfFormat>(files: &mut [ElfInput<'_, F>], globs: &[String]) {
    if globs.is_empty() {
        return;
    }
    let globs = crate::script::PatternSet::files(globs);
    let names = crate::symbols::resolve::matching_lazy_names(files, |name| globs.matches(name));
    if let Some(internal) = files.first_mut().map(|file| &mut file.internal) {
        for name in names {
            internal.names.push(name);
            internal.uses.push(SymbolUse::Reference { weak: false });
        }
    }
}

/// `file` as GNU `ld` names it in messages: `path`, or `path(member)` for
/// an archive member.
fn display_name(file: &InputFile) -> String {
    match file.member() {
        Some(member) => format!("{}({member})", file.path().display()),
        None => file.path().display().to_string(),
    }
}

/// Whether an ELF file with `ident` is built for another machine, class or
/// byte order than a link for `target` in format `F`.
///
/// The class and byte order are settled before any input is read
/// ([`super::link::input_kind`]), so `F` answers for them even before an
/// input has named a target: a 32-bit file in a 64-bit link is an
/// incompatible input, not a malformed one.
fn mismatch<F: ElfFormat>(ident: &ElfIdent, target: Option<Target>) -> bool {
    if ident.class != F::KIND.pointer_width() || ident.endian != F::KIND.endianness() {
        return true;
    }
    let Some(target) = target else {
        return false;
    };
    if ident.machine == crate::elf::read::consts::EM_NONE {
        // Machine-neutral: `-b binary` inputs (`binary_input`).
        return false;
    }
    ident.architecture() != Some(target.arch) || ident.endian != target.endian
}

/// The architecture, class and byte order of the ELF target that BFD
/// calls `name` (`elf32-i386`, `elf64-littleaarch64`), as a linker script's
/// `OUTPUT_FORMAT` names it; `None` for any other name.
pub(super) fn elf_format(
    name: &[u8],
) -> Option<(
    crate::target::Architecture,
    crate::target::PointerWidth,
    crate::target::Endianness,
)> {
    use crate::target::Architecture as A;
    use crate::target::Endianness::{Big, Little};
    use crate::target::PointerWidth::{Bits32, Bits64};
    Some(match name {
        b"elf64-x86-64" | b"elf64-x86_64" => (A::X86_64, Bits64, Little),
        b"elf32-x86-64" => (A::X86_64X32, Bits32, Little),
        b"elf32-i386" | b"elf32-iamcu" => (A::X86, Bits32, Little),
        b"elf64-littleaarch64" => (A::Aarch64, Bits64, Little),
        b"elf64-bigaarch64" => (A::Aarch64, Bits64, Big),
        b"elf32-littlearm" => (A::Arm, Bits32, Little),
        b"elf32-bigarm" => (A::Arm, Bits32, Big),
        b"elf64-littleriscv" => (A::Riscv64, Bits64, Little),
        b"elf64-bigriscv" => (A::Riscv64, Bits64, Big),
        b"elf32-littleriscv" => (A::Riscv32, Bits32, Little),
        b"elf32-bigriscv" => (A::Riscv32, Bits32, Big),
        b"elf64-powerpcle" => (A::PowerPc64, Bits64, Little),
        b"elf64-powerpc" => (A::PowerPc64, Bits64, Big),
        b"elf64-loongarch" => (A::LoongArch64, Bits64, Little),
        b"elf64-s390" => (A::S390x, Bits64, Big),
        b"elf32-m68k" => (A::M68k, Bits32, Big),
        _ => return None,
    })
}

/// The error for an input built for another architecture than `target`,
/// worded as GNU `ld` words it.
///
/// The architectures carry BFD's names (`i386:x86-64`), and an input that
/// differs only in byte order gets BFD's endianness message.
///
/// `path` names the file: `lib.a(member.o)` for a member of a regular
/// archive, the member's own path for one of a thin archive, as in GNU `ld`.
fn incompatible(path: &str, ident: &ElfIdent, target: Option<Target>) -> Error {
    use crate::input::identify::bfd_architecture_name;
    let target = target.unwrap_or_else(super::target::default_target);
    let arch = ident.architecture();
    if arch == Some(target.arch) && ident.endian != target.endian {
        let name = |endian| match endian {
            crate::target::Endianness::Little => "little",
            crate::target::Endianness::Big => "big",
        };
        return Error::Option(format!(
            "{path}: compiled for a {} endian system and target is {} endian",
            name(ident.endian),
            name(target.endian),
        ));
    }
    let found = arch.map_or_else(
        || format!("machine {:#x}", ident.machine),
        |arch| bfd_architecture_name(arch).to_owned(),
    );
    Error::Option(format!(
        "{found} architecture of input file `{path}' is incompatible with {} output",
        bfd_architecture_name(target.arch),
    ))
}

struct Walker<'a, 's, F: crate::elf::read::ElfFormat = crate::elf::read::Elf64Le> {
    table: &'a FileTable,
    search: SearchContext<'s>,
    config: ParseConfig<'a>,
    relocatable: bool,
    strip_gdb: bool,
    /// Where `skipping incompatible …` goes.
    diagnostics: &'s dyn DiagnosticSink,
    /// `--warn-search-mismatch`: whether it goes there at all.
    warn_search_mismatch: bool,
    files: Vec<ElfInput<'a, F>>,
    ordinal: u32,
    target: Option<Target>,
    /// `-EB`/`-EL`, which choose among a script's `OUTPUT_FORMAT` names.
    endian: Option<crate::target::Endianness>,
    depth: u32,
    /// `DT_NEEDED` names of the shared objects added so far.
    sonames: Vec<Vec<u8>>,
    /// The output is a static executable or static PIE.
    static_output: bool,
    default_imported_symver: bool,
    /// How new inputs treat IR.
    lto: LtoMode,
    /// Archives whose symbol index is read by [`Walker::finish`].
    deferred: Vec<DeferredIndex<'a>>,
}

/// An archive member found before the walk: the member and its file table
/// entry, not added yet.
struct PreparedMember<'a> {
    member: Member<'a>,
    entry: MemberEntry,
}

/// Finds the members of the (regular) archive `file`, whose ID is `id`, and
/// describes each as a file table entry, as [`Walker`] would one by one.
fn prepare_members<'a>(
    table: &FileTable,
    file: &'a InputFile,
    id: &Result<FileId>,
) -> Result<Vec<PreparedMember<'a>>> {
    let id = *id
        .as_ref()
        .map_err(|_| Error::Internal("archive not loaded".into()))?;
    let archive = file.archive()?;
    archive
        .members()
        .map(|member| {
            let member = member?;
            let entry = table.member_entry(id, &member)?;
            Ok(PreparedMember { member, entry })
        })
        .collect()
}

/// An indexed archive whose symbol index is read after the walk, in
/// parallel with the other archives' ([`Walker::finish`]).
struct DeferredIndex<'a> {
    file: &'a InputFile,
    /// Index in `files` of the archive's first member.
    first: usize,
    /// Member header offset and index in `files`, for every member, sorted.
    by_offset: Vec<(u64, usize)>,
}

impl<'a, F: crate::elf::read::ElfFormat> Walker<'a, '_, F> {
    /// Reads the symbol indexes of the archives added so far, in parallel:
    /// each gives its members their lazy names (and, with a plugin, marks
    /// the IR members the index does not describe). On failure, returns the
    /// error of the first such archive in input order.
    fn finish(&mut self) -> Result<()> {
        let deferred = std::mem::take(&mut self.deferred);
        if deferred.is_empty() {
            return Ok(());
        }
        let mut slices: Vec<&mut [ElfInput<'a, F>]> = Vec::with_capacity(deferred.len());
        let mut rest: &mut [ElfInput<'a, F>] = &mut self.files;
        let mut consumed = 0usize;
        let layout = || Error::Internal("archive members out of order".into());
        for archive in &deferred {
            let skip = archive.first.checked_sub(consumed).ok_or_else(layout)?;
            let count = archive.by_offset.len();
            if skip.checked_add(count).is_none_or(|end| end > rest.len()) {
                return Err(layout());
            }
            let (_, tail) = std::mem::take(&mut rest).split_at_mut(skip);
            let (members, tail) = tail.split_at_mut(count);
            slices.push(members);
            rest = tail;
            consumed = archive.first.saturating_add(count);
        }
        let lto = self.lto;
        let results: Vec<Result<()>> = deferred
            .par_iter()
            .zip(slices)
            .map(|(archive, members)| read_symbol_index(archive, members, lto))
            .collect();
        results.into_iter().collect()
    }

    fn next_position(&mut self) -> Result<u32> {
        self.ordinal = self
            .ordinal
            .checked_add(1)
            .ok_or_else(|| Error::Limit("too many inputs".into()))?;
        Ok(self.ordinal)
    }

    fn input(&self, position: InputPosition, role: InputRole) -> ElfInput<'a, F> {
        ElfInput {
            position,
            role,
            file: None,
            live_at_start: false,
            lazy_names: Vec::new(),
            imported_sections: None,
            object: None,
            internal: InternalSymbols::default(),
            shared: None,
            import_version: None,
            ir: None,
            thin: None,
            table: self.table,
            config: self.config,
            relocatable: self.relocatable,
            strip_gdb: self.strip_gdb,
            lto: self.lto,
            needs_claim: false,
            incompatible: None,
        }
    }

    /// Takes the target from `file` if none is known yet: from the ELF
    /// header of an object, a shared library or a GCC LTO object, or from
    /// the triple of LLVM bitcode.
    fn infer_target(&mut self, file: &InputFile) {
        if self.target.is_some() {
            return;
        }
        self.target = object_target(file.format(), file.data());
    }

    /// Whether an ELF file with `ident` is built for another machine, class
    /// or byte order than the link ([`mismatch`]).
    fn mismatch(&self, ident: &ElfIdent) -> bool {
        mismatch::<F>(ident, self.target)
    }

    /// Rejects an ELF object built for another machine, class or byte order
    /// than the target, as GNU `ld` does, instead of linking its
    /// relocations as the target's (an x32 object read as i386).
    fn check_machine(&self, file: &InputFile) -> Result<()> {
        match self.machine_error(file) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// The error [`Walker::check_machine`] would return for `file`.
    fn machine_error(&self, file: &InputFile) -> Option<Error> {
        let (FileFormat::Elf(ident) | FileFormat::GccLtoIr(ident)) = file.format() else {
            return None;
        };
        self.mismatch(&ident)
            .then(|| incompatible(&display_name(file), &ident, self.target))
    }

    /// Whether a file found by searching the library path is built for
    /// another architecture and so must be skipped, as GNU `ld` decides it
    /// (`ldfile_try_open_bfd`): an ELF file whose header disagrees with the
    /// link's, an archive whose first member does, or a linker script
    /// whose `OUTPUT_FORMAT` names another ELF target
    /// ([`Walker::script_mismatch`]) — how a multilib `libc.so` script
    /// for the other word size is passed over.
    ///
    /// Only an archive's first member counts, whatever the others are: an
    /// archive that starts with something other than an ELF file (a text
    /// member, bitcode) is not skipped, and its incompatible members are
    /// reported when they are loaded. Anything else (an import library,
    /// bitcode, a script without `OUTPUT_FORMAT`) is left to the walk,
    /// which reports its own errors.
    fn searched_mismatch(&self, id: FileId, file: &InputFile) -> bool {
        let elf = |format| match format {
            FileFormat::Elf(ident) | FileFormat::GccLtoIr(ident) => Some(ident),
            _ => None,
        };
        match file.format() {
            FileFormat::Elf(ident) | FileFormat::GccLtoIr(ident) => self.mismatch(&ident),
            FileFormat::Archive => file.archive().ok().is_some_and(|archive| {
                archive
                    .members()
                    .next()
                    .and_then(core::result::Result::ok)
                    .and_then(|member| elf(crate::input::identify(member.bytes()?)))
                    .is_some_and(|ident| self.mismatch(&ident))
            }),
            // A thin archive's members are separate files: the first is
            // looked at here without being added to the table.
            FileFormat::ThinArchive => file.archive().ok().is_some_and(|archive| {
                archive
                    .members()
                    .next()
                    .and_then(core::result::Result::ok)
                    .and_then(|member| {
                        let entry = self.table.member_entry(id, &member).ok()?;
                        elf(entry.format())
                    })
                    .is_some_and(|ident| self.mismatch(&ident))
            }),
            FileFormat::Text(crate::input::identify::TextKind::Other) => {
                self.script_mismatch(file.data())
            }
            _ => false,
        }
    }

    /// Whether linker script `data` names, in an `OUTPUT_FORMAT`, an ELF
    /// target other than the link's: another class or byte order, or once
    /// the link's architecture is known, another architecture. The name
    /// taken is the one `-EB` or `-EL` chooses, as in GNU `ld`.
    ///
    /// GNU `ld` compares the name with its output target's; qld compares
    /// what the name stands for ([`elf_format`]), so a name it does not
    /// know (a non-ELF format, an OS variant) does not skip the script. A
    /// script that does not parse is not skipped either: the walk reports
    /// its error.
    fn script_mismatch(&self, data: &[u8]) -> bool {
        let mut reader = script::NoIncludes;
        let Ok(parsed) = script::parse_script(data, Path::new(""), &mut reader) else {
            return false;
        };
        parsed.commands.iter().any(|command| {
            let CommandKind::OutputFormat {
                default,
                big,
                little,
            } = &command.kind
            else {
                return false;
            };
            let chosen = match self.endian {
                Some(crate::target::Endianness::Big) => big.as_ref().unwrap_or(default),
                Some(crate::target::Endianness::Little) => little.as_ref().unwrap_or(default),
                None => default,
            };
            let Some((arch, class, endian)) = elf_format(chosen) else {
                return false;
            };
            class != F::KIND.pointer_width()
                || endian != F::KIND.endianness()
                || self.target.is_some_and(|target| target.arch != arch)
        })
    }

    /// Adds `id`, which `searched` describes when it came out of the library
    /// search path.
    ///
    /// An incompatible candidate found that way is skipped, with a message,
    /// and the search goes on to the next one, as GNU `ld` does; when none
    /// is left the library counts as not found. A file named directly on the
    /// command line is an error instead, in [`Walker::add`].
    fn add_found(
        &mut self,
        id: FileId,
        attrs: InputAttrs,
        what: &str,
        found_as: &[u8],
        prepared: Option<Result<Vec<PreparedMember<'a>>>>,
        searched: Option<&SearchedLibrary>,
    ) -> Result<()> {
        let Some(searched) = searched else {
            return self.add(id, attrs, what, found_as, prepared);
        };
        let (mut id, mut prepared) = (id, prepared);
        let mut found_as = found_as.to_vec();
        let mut index = 0usize;
        loop {
            let Some(file) = self.table.get(id) else {
                return Err(Error::Internal("loaded file missing from table".into()));
            };
            if !self.searched_mismatch(id, file) {
                return self.add(id, attrs, what, &found_as, prepared);
            }
            if self.warn_search_mismatch {
                self.diagnostics.emit(Diagnostic::warning(format!(
                    "skipping incompatible {} when searching for {}",
                    file.path().display(),
                    searched.label(),
                )));
            }
            index = index.saturating_add(1);
            let Some(path) = searched.nth(&self.search, index) else {
                return Err(Error::NotFound(format!("cannot find {}", searched.label())));
            };
            // For `-l:name` the file name is `name` itself, so the base name
            // answers for both forms.
            found_as = base_name_of(&path);
            id = self.table.load(&Source::Path(path))?;
            prepared = None;
        }
    }

    /// Adds input `id`. `prepared` holds its members if it is an archive
    /// whose members were found before the walk ([`prepare_members`]).
    fn add(
        &mut self,
        id: FileId,
        attrs: InputAttrs,
        what: &str,
        found_as: &[u8],
        prepared: Option<Result<Vec<PreparedMember<'a>>>>,
    ) -> Result<()> {
        let Some(file) = self.table.get(id) else {
            return Err(Error::Internal("loaded file missing from table".into()));
        };
        match file.format() {
            FileFormat::Elf(ident) if ident.file_type == ET_REL => {
                self.infer_target(file);
                self.check_machine(file)?;
                let input_number = self.next_position()?;
                let mut input = self.input(InputPosition::new(input_number, 0), InputRole::Object);
                input.file = Some(file);
                input.imported_sections = attrs.imported_sections;
                if attrs.lazy {
                    let (names, gcc_lto) = defined_names::<F>(file)?;
                    if gcc_lto && self.lto == LtoMode::Claim {
                        // IR names come from the plugin: link it eagerly.
                        input.live_at_start = true;
                    } else {
                        input.lazy_names = names;
                    }
                } else {
                    input.live_at_start = true;
                }
                self.files.push(input);
                Ok(())
            }
            FileFormat::Elf(ident) if ident.file_type == ET_DYN => {
                self.add_shared(file, attrs, found_as)
            }
            FileFormat::Elf(_) => {
                self.check_machine(file)?;
                Err(Error::malformed(
                    file.path(),
                    16,
                    "ELF file type (expected a relocatable object)",
                ))
            }
            FileFormat::Archive | FileFormat::ThinArchive => {
                self.add_archive(id, file, attrs, prepared)
            }
            FileFormat::Text(_) => self.add_script(file, attrs, what),
            FileFormat::Empty => Ok(()),
            format if format.is_ir() => {
                if self.lto != LtoMode::Claim {
                    return Err(lto::ir_error(
                        &file.path().display().to_string(),
                        IrKind::LlvmBitcode,
                        self.lto,
                    ));
                }
                self.infer_target(file);
                self.check_machine(file)?;
                // Claimed when resolution loads it. `--start-lib` IR is
                // linked eagerly: only the plugin knows what it defines.
                let input_number = self.next_position()?;
                let mut input = self.input(InputPosition::new(input_number, 0), InputRole::Object);
                input.file = Some(file);
                input.live_at_start = true;
                self.files.push(input);
                Ok(())
            }
            _ => Err(crate::input::identify::not_recognized(file.path())),
        }
    }

    fn add_shared(
        &mut self,
        file: &'a InputFile,
        attrs: InputAttrs,
        found_as: &[u8],
    ) -> Result<()> {
        if attrs.static_only || self.static_output {
            return Err(Error::Option(format!(
                "attempted static link of dynamic object {}",
                file.path().display()
            )));
        }
        // Checked before the target is taken from it: a shared library never
        // decides the link's class and byte order (`link::input_kind` looks
        // only at the command-line files), so one that disagrees with them is
        // incompatible, not a target of its own.
        self.check_machine(file)?;
        self.infer_target(file);
        let found_as = if found_as.is_empty() {
            file.path().as_os_str().as_encoded_bytes()
        } else {
            found_as
        };
        let shared = SharedInput::parse(
            file.data(),
            ElfSource::new(file.path()),
            found_as,
            attrs.as_needed,
        )?;
        let mut shared = shared;
        shared.copy_needed = attrs.copy_dt_needed;
        if self.sonames.contains(&shared.needed_name) {
            // `--copy-dt-needed-entries` counts if any mention has it.
            // A library so far found only as a dependency is now named.
            if let Some(known) = self
                .files
                .iter_mut()
                .filter_map(|f| f.shared.as_mut())
                .find(|known| known.needed_name == shared.needed_name)
            {
                known.copy_needed |= shared.copy_needed;
                if known.is_indirect() {
                    known.needed_by.clear();
                    known.as_needed = shared.as_needed;
                } else {
                    // Any unconditional direct mention retains this SONAME.
                    known.as_needed &= shared.as_needed;
                }
            }
            return Ok(());
        }
        self.sonames.push(shared.needed_name.clone());
        let input_number = self.next_position()?;
        let mut input = self.input(InputPosition::new(input_number, 0), InputRole::Shared);
        input.file = Some(file);
        input.live_at_start = true;
        input.set_shared(shared, self.default_imported_symver)?;
        self.files.push(input);
        Ok(())
    }

    /// `--copy-dt-needed-entries`: adds the dependencies of the shared
    /// libraries it was given for, after every other input.
    fn add_dependencies(&mut self, options: &LinkOptions) -> Result<()> {
        let parents: Vec<(usize, PathBuf, &SharedInput<'a, F>)> = self
            .files
            .iter()
            .enumerate()
            .filter_map(|(index, file)| Some((index, file.path(), file.shared.as_ref()?)))
            .filter(|(_, _, shared)| shared.copy_needed)
            .collect();
        let parent_files: Vec<usize> = parents.iter().map(|&(index, ..)| index).collect();
        let libraries: Vec<(PathBuf, &SharedInput<'a, F>)> = parents
            .into_iter()
            .map(|(_, path, shared)| (path, shared))
            .collect();
        let found =
            super::dso::copied_dependencies::<F>(&libraries, &self.sonames, options, self.table);
        let first = self.files.len();
        for dependency in found {
            let Some(file) = self.table.get(dependency.file) else {
                return Err(Error::Internal("loaded file missing from table".into()));
            };
            let mut shared = SharedInput::parse(
                file.data(),
                ElfSource::new(file.path()),
                &dependency.name,
                true,
            )?;
            shared.copy_needed = true;
            shared.needed_by = dependency
                .needed_by
                .iter()
                .filter_map(|&by| match by.checked_sub(parent_files.len()) {
                    None => parent_files.get(by).copied(),
                    Some(slot) => first.checked_add(slot),
                })
                .collect();
            self.sonames.push(shared.needed_name.clone());
            let input_number = self.next_position()?;
            let mut input = self.input(InputPosition::new(input_number, 0), InputRole::Shared);
            input.file = Some(file);
            input.live_at_start = true;
            input.set_shared(shared, self.default_imported_symver)?;
            self.files.push(input);
        }
        Ok(())
    }

    fn add_archive(
        &mut self,
        id: FileId,
        file: &'a InputFile,
        attrs: InputAttrs,
        prepared: Option<Result<Vec<PreparedMember<'a>>>>,
    ) -> Result<()> {
        let archive = file.archive()?;
        let input_number = self.next_position()?;
        let first = self.files.len();
        // Header offset -> index into `files`, for the symbol index.
        let mut by_offset: Vec<(u64, usize)> = Vec::new();
        let mut add = |walker: &mut Self, ordinal: usize, member: Member<'a>, entry| {
            let ordinal = u32::try_from(ordinal)
                .map_err(|_| Error::Limit("too many archive members".into()))?;
            let mut input =
                walker.input(InputPosition::new(input_number, ordinal), InputRole::Member);
            match entry {
                None => {
                    input.thin = Some(ThinMember {
                        archive: id,
                        member,
                        target: walker.target,
                    });
                }
                Some(entry) => {
                    let member_id = walker.table.push_member(entry)?;
                    let member_file = walker.table.get(member_id);
                    if let Some(member_file) = member_file {
                        walker.infer_target(member_file);
                        // An error only if the member is extracted.
                        input.incompatible = walker
                            .machine_error(member_file)
                            .map(|error| error.to_string());
                    }
                    input.file = member_file;
                }
            }
            input.live_at_start = attrs.whole_archive;
            by_offset.push((member.header_offset, walker.files.len()));
            walker.files.push(input);
            Ok::<(), Error>(())
        };
        match prepared {
            Some(members) => {
                for (ordinal, prepared) in members?.into_iter().enumerate() {
                    add(self, ordinal, prepared.member, Some(prepared.entry))?;
                }
            }
            None => {
                for (ordinal, member) in archive.members().enumerate() {
                    let member = member?;
                    let entry = if archive.is_thin() {
                        None
                    } else {
                        Some(self.table.member_entry(id, &member)?)
                    };
                    add(self, ordinal, member, entry)?;
                }
            }
        }
        let total = by_offset.len();
        self.table
            .record_archive(id, total, (!attrs.whole_archive).then_some(total));
        if attrs.whole_archive {
            return Ok(());
        }
        match archive.symbol_index() {
            Some(_) => {
                by_offset.sort_unstable();
                self.deferred.push(DeferredIndex {
                    file,
                    first,
                    by_offset,
                });
                Ok(())
            }
            None => {
                // No index: learn what each member defines by reading it.
                // IR members are claimed before resolution instead.
                let claim = self.lto == LtoMode::Claim;
                let members = self.files.get_mut(first..).unwrap_or_default();
                members.par_iter_mut().try_for_each(|input| -> Result<()> {
                    let Some(member_file) = input.file else {
                        return Ok(());
                    };
                    if input.incompatible.is_some() {
                        // Defines nothing the link can use.
                        return Ok(());
                    }
                    match member_file.format() {
                        FileFormat::Elf(i) if i.is_relocatable() => {
                            let (names, gcc_lto) = defined_names::<F>(member_file)?;
                            if gcc_lto && claim {
                                input.needs_claim = true;
                            } else {
                                input.lazy_names = names;
                            }
                        }
                        format if format.is_ir() => input.needs_claim = claim,
                        _ => {}
                    }
                    Ok(())
                })?;
                Ok(())
            }
        }
    }

    fn add_script(&mut self, file: &'a InputFile, attrs: InputAttrs, what: &str) -> Result<()> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > 16 {
            return Err(Error::Limit(format!(
                "linker scripts nested too deeply at {}",
                file.path().display()
            )));
        }
        let mut reader = script::NoIncludes;
        let parsed = script::parse_script(file.data(), file.path(), &mut reader)?;
        let mut entries: Vec<(Source, InputAttrs, Vec<u8>, Option<SearchedLibrary>)> = Vec::new();
        for command in &parsed.commands {
            let (list, lazy) = match &command.kind {
                CommandKind::Input(list) | CommandKind::Group(list) => (list, false),
                CommandKind::Lib(list) => (list, true),
                CommandKind::OutputFormat { .. }
                | CommandKind::OutputArch(_)
                | CommandKind::SearchDir(_)
                | CommandKind::Target(_) => continue,
                _ => {
                    return Err(Error::Unimplemented(format!(
                        "linker script {}{} with commands beyond INPUT and GROUP here",
                        file.path().display(),
                        if what.is_empty() {
                            String::new()
                        } else {
                            format!(" ({what})")
                        }
                    )));
                }
            };
            for entry in list {
                let mut entry_attrs = attrs.clone();
                entry_attrs.lazy |= lazy;
                entry_attrs.as_needed |= entry.as_needed;
                let source = resolve_script_input(
                    &self.search,
                    &entry.name,
                    file.path(),
                    entry_attrs.static_only,
                )?;
                let found_as = match (&entry.name, &source) {
                    (InputName::Library(_), Source::Path(path)) => base_name_of(path),
                    (InputName::Path(path), _) => path.clone(),
                    _ => Vec::new(),
                };
                // `GROUP ( -lfoo )` searches the library path, so an
                // incompatible match is skipped there too.
                let searched = match &entry.name {
                    InputName::Library(lib) => Some(SearchedLibrary::library(
                        String::from_utf8_lossy(lib),
                        entry_attrs.static_only,
                    )),
                    InputName::Path(_) => None,
                };
                entries.push((source, entry_attrs, found_as, searched));
            }
        }
        for (source, entry_attrs, found_as, searched) in entries {
            let id = self.table.load(&source)?;
            self.add_found(id, entry_attrs, "", &found_as, None, searched.as_ref())?;
        }
        self.depth = self.depth.saturating_sub(1);
        Ok(())
    }
}

/// Resolve a script member identically during target selection and input loading.
fn resolve_script_input(
    search: &SearchContext<'_>,
    name: &InputName,
    script: &Path,
    static_only: bool,
) -> Result<Source> {
    match name {
        InputName::Library(lib) => {
            let lib = String::from_utf8_lossy(lib).into_owned();
            search
                .find_library(&lib, static_only)
                .map(Source::Path)
                .ok_or_else(|| Error::NotFound(format!("cannot find -l{lib}")))
        }
        InputName::Path(path) => {
            let path = PathBuf::from(String::from_utf8_lossy(path).into_owned());
            let fs = search.fs;
            // GNU ld: an absolute path in a script that itself lies in
            // the sysroot is looked up under the sysroot. Without this a
            // cross link picks up the host's `/lib64/libc.so.6`.
            if path.is_absolute()
                && let Some(sysroot) = search.sysroot
                && script.starts_with(sysroot)
            {
                let mut inside = sysroot.to_path_buf();
                inside.extend(path.components().skip(1));
                if fs.is_file(&inside) {
                    return Ok(Source::Path(inside));
                }
            }
            let resolved = crate::input::search::apply_sysroot(&path, search.sysroot);
            if fs.is_file(&resolved) {
                return Ok(Source::Path(resolved));
            }
            if path.is_relative() {
                if let Some(dir) = script.parent() {
                    let beside = dir.join(&path);
                    if fs.is_file(&beside) {
                        return Ok(Source::Path(beside));
                    }
                }
                if let Some(found) = search.find_exact(&path.to_string_lossy()) {
                    return Ok(Source::Path(found));
                }
            }
            Err(Error::NotFound(format!(
                "cannot find {} (named in {})",
                path.display(),
                script.display()
            )))
        }
    }
}

/// Target of a single object, including a compiler's IR wrapper.
fn object_target(format: FileFormat, data: &[u8]) -> Option<Target> {
    match format {
        FileFormat::Elf(ident) | FileFormat::GccLtoIr(ident) => Some(Target {
            arch: ident.architecture()?,
            endian: ident.endian,
            pointer_width: ident.class,
            os: if ident.machine == crate::elf::read::consts::EM_IAMCU {
                crate::target::OperatingSystem::None
            } else {
                crate::target::OperatingSystem::Linux
            },
            ..Target::X86_64_LINUX
        }),
        FileFormat::LlvmBitcode(_) => super::target::of_bitcode(data),
        _ => None,
    }
}

/// Probe just enough inputs to select the pipeline's ELF class and byte
/// order. Use the normal provider, mapping, thin member and search rules.
/// The input pass reports any errors, with its full path context.
pub(crate) fn infer_target(options: &LinkOptions) -> Option<Target> {
    if let Some(target) = options.target {
        return Some(target);
    }
    let table = FileTable::for_link(options);
    let fs = &table;
    let search = SearchContext {
        search_paths: &options.search_paths,
        sysroot: options.sysroot.as_deref(),
        naming: LibraryNaming::Elf,
        fs: &fs,
    };
    options
        .inputs
        .iter()
        .filter(|spec| spec.attrs.format != crate::args::InputFormat::Binary)
        .find_map(|spec| {
            let source = search.resolve(spec).ok()?;
            probe_target(&table, &search, &source, spec.attrs.static_only, 0)
        })
}

fn probe_target(
    table: &FileTable,
    search: &SearchContext<'_>,
    source: &Source,
    static_only: bool,
    depth: u32,
) -> Option<Target> {
    if depth > 16 {
        return None;
    }
    let id = table.load(source).ok()?;
    let file = table.get(id)?;
    match file.format() {
        FileFormat::Archive | FileFormat::ThinArchive => file
            .archive()
            .ok()?
            .members()
            .filter_map(Result::ok)
            .find_map(|member| {
                let entry = table.member_entry(id, &member).ok()?;
                object_target(entry.format(), entry.data())
            }),
        FileFormat::Text(_) => {
            let script =
                script::parse_script(file.data(), file.path(), &mut script::NoIncludes).ok()?;
            script.commands.iter().find_map(|command| {
                let (CommandKind::Input(list) | CommandKind::Group(list) | CommandKind::Lib(list)) =
                    &command.kind
                else {
                    return None;
                };
                list.iter().find_map(|entry| {
                    let source =
                        resolve_script_input(search, &entry.name, file.path(), static_only).ok()?;
                    probe_target(table, search, &source, static_only, depth.saturating_add(1))
                })
            })
        }
        format => object_target(format, file.data()),
    }
}

/// The global symbols an object defines, for lazy objects and archives
/// without an index, and whether the object carries GCC LTO IR (only
/// checked when it defines GCC's slim-object marker or nothing).
fn defined_names<F: ElfFormat>(file: &InputFile) -> Result<(Vec<SymbolName<'_>>, bool)> {
    let source = match file.member() {
        Some(member) => ElfSource::member(file.path(), member),
        None => ElfSource::new(file.path()),
    };
    let object = ObjectFile::<F>::parse(file.data(), source)?;
    let symbols = object.symbols();
    let mut names = Vec::new();
    for symbol in symbols.globals() {
        let symbol = symbol?;
        if symbol.is_local() || matches!(symbol.section, SectionIndex::Undefined) {
            continue;
        }
        names.push(SymbolName::new(symbol.name));
    }
    // Fat LTO objects define their real symbols and are linkable natively,
    // but the IR is what a plugin wants: look for it in every object.
    let gcc_lto = object.has_gcc_lto_ir().unwrap_or(false);
    Ok((names, gcc_lto))
}

/// Adds the inputs an LTO plugin asked for after code generation: `objects`
/// (already in the file table) that are not relocatable objects, which the
/// caller places itself, and the `-l` `libraries`, searched in
/// `library_paths` and then the `-L` paths. They must be for `target`,
/// the target the first walk found ([`Inputs::target`]).
/// Libraries already in the link, and libraries not found, are skipped, and
/// relocatable output takes no libraries. The new inputs come after every
/// existing one, with the `-Bstatic`/`--as-needed` state of the last
/// command-line input.
///
/// # Errors
///
/// Errors loading the new inputs.
pub fn add_after_lto<'a, F: crate::elf::read::ElfFormat>(
    files: &mut Vec<ElfInput<'a, F>>,
    options: &LinkOptions,
    target: Option<Target>,
    objects: &[FileId],
    libraries: &[std::ffi::OsString],
    library_paths: &[PathBuf],
    diagnostics: &dyn DiagnosticSink,
) -> Result<()> {
    let search_paths: Vec<PathBuf> = library_paths
        .iter()
        .chain(&options.search_paths)
        .cloned()
        .collect();
    let table = table_of(files)?;
    let (mut walker, attrs) =
        later_walker(files, options, target, &search_paths, &table, diagnostics)?;
    let result = (|| -> Result<()> {
        for &id in objects {
            let found_as = table.get(id).map(|f| base_name_of(f.path()));
            walker.add(id, attrs.clone(), "", &found_as.unwrap_or_default(), None)?;
        }
        if options.kind == crate::args::OutputKind::Relocatable {
            // Undefined symbols stay undefined in relocatable output.
            return Ok(());
        }
        for library in libraries {
            let name = library.to_string_lossy();
            let searched = SearchedLibrary::library(name.as_ref(), attrs.static_only);
            // GCC's plugin hands back every library the driver named
            // (`-pass-through=-lgcc_s` even for -static); one that is not
            // found — or found only for another architecture, in a multilib
            // search path — cannot have been needed by the original link
            // either, so the search simply runs out here rather than failing.
            let mut index = 0usize;
            while let Some(path) = searched.nth(&walker.search, index) {
                let present = walker.files.iter().any(|file| {
                    file.file
                        .is_some_and(|f| f.parent().is_none() && f.path() == path)
                });
                // An input script expands into objects rather than
                // occupying a slot in walker.files. Replaying GCC's
                // libgcc_s.so GROUP here would lose its --as-needed
                // state by reading it with the last input's attributes.
                let script_present = || {
                    table.iter().any(|(_, file)| {
                        file.parent().is_none()
                            && file.path() == path
                            && matches!(file.format(), FileFormat::Text(_))
                            && !walker.script_mismatch(file.data())
                    })
                };
                if present || script_present() {
                    break;
                }
                let id = table.load_path(&path)?;
                if table
                    .get(id)
                    .is_some_and(|file| walker.searched_mismatch(id, file))
                {
                    index = index.saturating_add(1);
                    continue;
                }
                walker.add(id, attrs.clone(), "", &base_name_of(&path), None)?;
                break;
            }
        }
        Ok(())
    })();
    // The archives added before a failure still report their errors first.
    let result = walker.finish().and(result);
    *files = walker.files;
    result
}

/// The file table of the link `files` belong to.
fn table_of<'a, F: ElfFormat>(files: &[ElfInput<'a, F>]) -> Result<&'a FileTable> {
    let first = files.first();
    first
        .map(ElfInput::table)
        .ok_or_else(|| Error::Internal("no internal input file".into()))
}

/// A walker that adds inputs after all of `files`, which it takes, once
/// they have been resolved: IR is an error. Also returns the attributes the
/// new inputs get: those of the last command-line input, without
/// `--whole-archive` and `--start-lib`.
fn later_walker<'a, 's, F: crate::elf::read::ElfFormat>(
    files: &mut Vec<ElfInput<'a, F>>,
    options: &'s LinkOptions,
    target: Option<Target>,
    search_paths: &'s [PathBuf],
    fs: &'s &'a FileTable,
    diagnostics: &'s dyn DiagnosticSink,
) -> Result<(Walker<'a, 's, F>, InputAttrs)> {
    let Some(config) = files.first().map(|file| file.config) else {
        return Err(Error::Internal("no internal input file".into()));
    };
    let static_output = matches!(
        options.kind,
        crate::args::OutputKind::StaticExecutable | crate::args::OutputKind::StaticPie
    );
    let mut attrs = options
        .inputs
        .last()
        .map(|spec| spec.attrs.clone())
        .unwrap_or_default();
    attrs.whole_archive = false;
    attrs.lazy = false;
    attrs.static_only |= static_output;
    let ordinal = files
        .iter()
        .map(|file| file.position.input())
        .max()
        .unwrap_or(0);
    let walker = Walker {
        table: fs,
        search: SearchContext {
            search_paths,
            sysroot: options.sysroot.as_deref(),
            naming: LibraryNaming::Elf,
            fs,
        },
        config,
        relocatable: options.kind == crate::args::OutputKind::Relocatable,
        strip_gdb: options.strip == crate::args::StripMode::Gdb,
        diagnostics,
        warn_search_mismatch: options.warn_search_mismatch,
        default_imported_symver: options.default_imported_symver,
        sonames: files
            .iter()
            .filter_map(|file| Some(file.shared.as_ref()?.needed_name.clone()))
            .collect(),
        files: std::mem::take(files),
        ordinal,
        // What the first walk found; if nothing named a target, the
        // generated objects and libraries do.
        target,
        endian: options.endian,
        depth: 0,
        static_output,
        lto: LtoMode::AfterLto,
        deferred: Vec::new(),
    };
    Ok((walker, attrs))
}

/// `--dependent-libraries`: adds the libraries that the `live` objects name
/// in `SHT_LLVM_DEPENDENT_LIBRARIES` sections, after every other input, and
/// returns whether there were any that `seen` does not have yet.
///
/// A name is looked up as lld does it: as `-l` would, then as a file in the
/// library search path, then as a path.
///
/// # Errors
///
/// A name that nothing is found for, and errors loading the libraries.
pub fn add_dependent_libraries<'a, F: ElfFormat>(
    inputs: &mut Inputs<'a, F>,
    options: &LinkOptions,
    live: impl Fn(FileId) -> bool,
    seen: &mut std::collections::HashSet<&'a [u8]>,
    diagnostics: &dyn DiagnosticSink,
) -> Result<bool> {
    let mut wanted: Vec<(&'a [u8], String)> = Vec::new();
    for (index, file) in inputs.files.iter().enumerate() {
        let Some(object) = file.object.as_ref().filter(|_| live(FileId::new(index))) else {
            continue;
        };
        for section in object
            .sections
            .iter()
            .filter(|s| s.header.sh_type == SHT_LLVM_DEPENDENT_LIBRARIES)
        {
            let names = object.elf.section_data(&section.header)?;
            let names = names.split(|&byte| byte == 0).filter(|n| !n.is_empty());
            wanted.extend(
                names
                    .filter(|&name| seen.insert(name))
                    .map(|name| (name, file.display())),
            );
        }
    }
    if wanted.is_empty() {
        return Ok(false);
    }
    let table = table_of(&inputs.files)?;
    let target = inputs.target;
    let (mut walker, attrs) = later_walker(
        &mut inputs.files,
        options,
        target,
        &options.search_paths,
        &table,
        diagnostics,
    )?;
    let result = wanted.iter().try_for_each(|(name, from)| {
        let name = String::from_utf8_lossy(name);
        let searched = SearchedLibrary::library(name.as_ref(), attrs.static_only);
        let (path, searched) = if let Some(path) = searched.nth(&walker.search, 0) {
            (path, Some(searched))
        } else if let Some(path) = walker.search.find_exact(&name) {
            (path, None)
        } else if Path::new(name.as_ref()).is_file() {
            (PathBuf::from(name.as_ref()), None)
        } else {
            return Err(Error::NotFound(format!(
                "{from}: unable to find library from dependent library specifier: {name}"
            )));
        };
        let id = table.load_path(&path)?;
        let found_as = base_name_of(&path);
        walker.add_found(id, attrs.clone(), "", &found_as, None, searched.as_ref())
    });
    let result = walker.finish().and(result);
    inputs.files = walker.files;
    inputs.target = inputs.target.or(walker.target);
    result.map(|()| true)
}

/// Reads one deferred archive symbol index into its `members` (the
/// archive's entries of `files`, in member order); see [`Walker::finish`].
fn read_symbol_index<'a, F: crate::elf::read::ElfFormat>(
    archive: &DeferredIndex<'a>,
    members: &mut [ElfInput<'a, F>],
    lto: LtoMode,
) -> Result<()> {
    let file = archive.file;
    let parsed = file.archive()?;
    let Some(index) = parsed.symbol_index() else {
        return Ok(());
    };
    let by_offset = &archive.by_offset;
    for symbol in index.iter() {
        let symbol = symbol?;
        let found = by_offset
            .binary_search_by_key(&symbol.member_offset, |&(offset, _)| offset)
            .ok()
            .and_then(|at| by_offset.get(at))
            .and_then(|&(_, slot)| members.get_mut(slot.checked_sub(archive.first)?));
        match found {
            Some(input) => input.lazy_names.push(SymbolName::new(symbol.name)),
            None => {
                return Err(Error::malformed(
                    file.path(),
                    symbol.member_offset,
                    "archive symbol index (member offset)",
                ));
            }
        }
    }
    // `ar` knows no Hunk objects, so its index may not describe them.
    for input in members.iter_mut() {
        if let Some(member_file) = input.file
            && member_file.is_converted()
            && input.lazy_names.is_empty()
            && matches!(member_file.format(), FileFormat::Elf(_))
        {
            input.lazy_names = defined_names::<F>(member_file)?.0;
        }
    }
    if lto == LtoMode::Claim {
        // IR members the index does not describe (an archive built
        // without the plugin lists at most GCC's marker symbol) are
        // claimed before resolution to learn their symbols.
        members.par_iter_mut().for_each(|input| {
            let Some(member_file) = input.file else {
                return;
            };
            let undescribed = input.lazy_names.iter().all(|name| {
                name.bytes() == super::object::GCC_LTO_SLIM_MARKER
                    || name.bytes() == b"__gnu_lto_v1"
            });
            if !undescribed {
                return;
            }
            let ir = match member_file.format() {
                FileFormat::Elf(i) if i.is_relocatable() => {
                    defined_names::<F>(member_file).is_ok_and(|(_, gcc_lto)| gcc_lto)
                }
                format => format.is_ir(),
            };
            if ir {
                input.needs_claim = true;
                input.lazy_names = Vec::new();
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_defsym_expressions() {
        assert_eq!(parse_number("0x1234"), Some(0x1234));
        assert_eq!(parse_number("42"), Some(42));
        assert_eq!(parse_number("010"), Some(8));
        assert_eq!(parse_number("0"), Some(0));
        assert_eq!(parse_number("foo"), None);
        assert_eq!(parse_defsym("0x10"), Some(DefsymExpr::Absolute(16)));
        assert_eq!(
            parse_defsym("table+8"),
            Some(DefsymExpr::Symbol("table".into(), 8))
        );
        assert_eq!(
            parse_defsym("real_function"),
            Some(DefsymExpr::Symbol("real_function".into(), 0))
        );
        assert_eq!(
            parse_defsym("x - 0x4"),
            Some(DefsymExpr::Symbol("x".into(), -4))
        );
        assert_eq!(parse_defsym("a * 2"), None);
    }
}
