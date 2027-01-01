//! Input resolution for a PE link: from [`InputSpec`](crate::args::InputSpec)s to the file list
//! symbol resolution works on.
//!
//! The walk mirrors [`crate::elf::inputs`]: command-line files are mapped in
//! parallel, then a sequential pass in command-line order turns each one into
//! [`CoffInput`]s. A COFF object becomes one live input; an archive becomes
//! one lazy input per member, with lazy names from the archive symbol index;
//! `--whole-archive` members are live from the start. File 0 is the linker's
//! own internal file, holding the entry point and `-u` references.
//!
//! MinGW import libraries (`libfoo.dll.a`, `libfoo.a` from `dlltool`) are
//! ordinary archives of ordinary COFF objects whose `.idata$N` sections build
//! the import directory, so they need no special handling here: grouped
//! section ordering in [`layout`](super::layout) does the rest, exactly as
//! GNU `ld`'s default script does.

#![deny(clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hashbrown::HashMap;
use rayon::prelude::*;

use crate::args::{InputAttrs, InputKind, LinkOptions};
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::error::{Error, Result};
use crate::ids::FileId;
use crate::input::identify::FileFormat;
use crate::input::{FileTable, InputFile, LibraryNaming, SearchContext, SearchedLibrary, Source};
use crate::script::{CommandKind, InputName};
use crate::symbols::{InputPosition, ResolveFile, SymbolName, SymbolUse};

use super::delay;
use super::ec;
use super::imports::{self, Groups, Uses};
use super::machine::{Machine, Names};
use super::object::{ParsedObject, SectionKind};
use super::options::PeOptions;
use super::read::consts::IMAGE_FILE_MACHINE_ARM64;
use super::read::{CoffObject, PeImage, ShortImport, Source as CoffSource};

/// What kind of input a [`CoffInput`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputRole {
    /// The linker's internal file: the entry point and `-u` references.
    Internal,
    /// An object named on the command line.
    Object,
    /// An archive member.
    Member,
}

/// Symbols the linker itself references.
#[derive(Debug, Default)]
pub struct InternalSymbols<'a> {
    /// Names, in order.
    pub names: Vec<SymbolName<'a>>,
    /// How each is used.
    pub uses: Vec<SymbolUse>,
}

/// The names the linker itself references, owned for the link's duration.
#[derive(Debug, Default)]
pub struct InternalNames {
    /// Name and use of each linker-created symbol.
    pub names: Vec<(Vec<u8>, SymbolUse)>,
    /// References from `-u` force archive extraction but may remain unresolved.
    pub(super) optional: std::ops::Range<usize>,
    /// In an ARM64X link, names of the native namespace the link must have.
    pub native: Vec<Vec<u8>>,
    /// In an ARM64X link, the imports each half uses, once known.
    pub uses: Uses,
    /// In an ARM64EC link, names among these whose fallback is another one:
    /// the entry point's ARM64EC name.
    pub aliases: Vec<(Vec<u8>, Vec<u8>)>,
    /// Objects the linker wrote for an ARM64EC image, by name.
    pub objects: Vec<(String, std::sync::Arc<[u8]>)>,
    /// The function each export thunk among them stands for, by the
    /// thunk's name.
    pub thunk_targets: Vec<(Vec<u8>, Vec<u8>)>,
    /// What `--wrap` makes of the names inputs refer to.
    pub wrap: HashMap<Vec<u8>, Vec<u8>>,
}

impl InternalNames {
    /// The references a PE link makes on its own: the entry point, `-u` and
    /// `--require-defined`.
    #[must_use]
    pub fn new(options: &LinkOptions, entry: Option<&[u8]>) -> Self {
        let reference = SymbolUse::Reference { weak: false };
        let mut names = Vec::new();
        if let Some(entry) = entry {
            names.push((entry.to_vec(), reference));
        }
        let first = names.len();
        for name in &options.undefined {
            names.push((name.as_bytes().to_vec(), reference));
        }
        let optional = first..names.len();
        for name in &options.require_defined {
            names.push((name.as_bytes().to_vec(), reference));
        }
        Self {
            names,
            optional,
            ..Self::default()
        }
    }

    /// A reference introduced solely to trigger archive extraction.
    pub fn optional(&self, reference: &crate::symbols::SymbolReference) -> bool {
        reference.file.index() == 0 && self.optional.contains(&(reference.index as usize))
    }

    /// Adds a name the link must keep, such as a `.drectve` `-include:`.
    pub fn push(&mut self, name: &[u8]) {
        self.push_for(name, false);
    }

    /// [`push`](Self::push), for the native namespace of an ARM64X link if
    /// `native`.
    pub fn push_for(&mut self, name: &[u8], native: bool) {
        if native {
            if !self.native.iter().any(|existing| existing == name) {
                self.native.push(name.to_vec());
            }
        } else if !self
            .names
            .iter()
            .enumerate()
            .any(|(index, (existing, _))| existing == name && !self.optional.contains(&index))
        {
            self.names
                .push((name.to_vec(), SymbolUse::Reference { weak: false }));
        }
    }
}

/// One input as symbol resolution sees it.
#[derive(Debug)]
pub struct CoffInput<'a> {
    /// Where the input sits on the command line.
    pub position: InputPosition,
    /// What kind of input this is.
    pub role: InputRole,
    /// The mapped file.
    pub file: Option<&'a InputFile>,
    /// Live from the start (objects, `--whole-archive` members).
    pub live_at_start: bool,
    /// Names a lazy member would define.
    pub lazy_names: Vec<SymbolName<'a>>,
    /// The parsed object, once loaded.
    pub parsed: Option<Box<ParsedObject<'a>>>,
    /// For the internal file, its symbols.
    pub internal: InternalSymbols<'a>,
    /// Whether this input's symbols are excluded from `--out-implib`.
    pub exclude_from_implib: bool,
    /// Whether the linker wrote the object itself.
    pub generated: bool,
    /// What loading takes in an ARM64EC link; `None` in any other.
    pub ec: Option<Arc<ec::Context<'a>>>,
    /// Whether the input is a native ARM64 one of an ARM64X link, whose
    /// symbols are in a namespace of their own.
    pub native: bool,
    /// What a generated object holds of the import tables of an ARM64X
    /// image.
    pub part: Option<imports::Part>,
    /// What a generated object holds of the tables of a delay-loaded DLL.
    pub delay: Option<delay::Part>,
    /// What `--wrap` makes of the names the input refers to.
    pub wrap: Option<&'a HashMap<Vec<u8>, Vec<u8>>>,
}

impl<'a> CoffInput<'a> {
    /// A display name for diagnostics: `path` or `path(member)`.
    #[must_use]
    pub fn display(&self) -> String {
        match self.file {
            None if self.role == InputRole::Internal => "<internal>".to_string(),
            None => "<unloaded>".to_string(),
            Some(file) => match file.member() {
                Some(member) => format!("{}({member})", file.container_path().display()),
                None => file.path().display().to_string(),
            },
        }
    }

    /// What GNU `ld`'s `SORT(*)` orders files by: the path of the file or of
    /// its archive, then the member name. The import tables rely on it: the
    /// members of one import library have to stay together, and two
    /// libraries may use the same member names.
    #[must_use]
    pub fn sort_name(&self) -> (&[u8], &[u8]) {
        self.file.map_or((b"", b""), |file| {
            (
                file.container_path().as_os_str().as_encoded_bytes(),
                file.member().map_or(b"", |member| member.as_bytes()),
            )
        })
    }

    /// Leaves the debugging sections out of the image (`-S`, `-s`).
    pub fn drop_debug_sections(&mut self) {
        self.strip_debug(crate::args::StripMode::Debug);
    }

    pub(super) fn strip_debug(&mut self, strip: crate::args::StripMode) {
        for section in self.parsed.iter_mut().flat_map(|p| &mut p.sections) {
            if section.kind == SectionKind::Regular
                && match strip {
                    crate::args::StripMode::None => false,
                    crate::args::StripMode::Gdb => {
                        crate::debug::section::legacy_lookup_table(&section.name)
                    }
                    _ => super::layout::is_debug_section(&section.name),
                }
            {
                section.kind = SectionKind::Dropped;
            }
        }
    }

    /// The parsed object, if this input is a loaded object.
    #[must_use]
    pub fn object(&self) -> Option<&ParsedObject<'a>> {
        self.parsed.as_deref()
    }
}

impl<'a> ResolveFile<'a> for CoffInput<'a> {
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
        if self.role == InputRole::Internal || self.parsed.is_some() {
            return Ok(());
        }
        let Some(file) = self.file else {
            return Ok(());
        };
        let object = CoffObject::parse(file.data(), source_of(file))?;
        let mut parsed = Box::new(ParsedObject::parse(object)?);
        if let Some(table) = self.wrap {
            parsed.wrap(table);
        }
        if let Some(context) = &self.ec {
            if self.native {
                parsed.make_native();
            } else if self.generated {
                parsed.split_marked();
            }
            ec::prepare_object(&mut parsed, context)?;
        }
        self.parsed = Some(parsed);
        Ok(())
    }

    fn symbol_names(&self) -> &[SymbolName<'a>] {
        match &self.parsed {
            Some(parsed) => &parsed.names,
            None => &self.internal.names,
        }
    }

    fn symbol_use(&self, index: usize) -> SymbolUse {
        let uses = match &self.parsed {
            Some(parsed) => &parsed.uses,
            None => &self.internal.uses,
        };
        uses.get(index).copied().unwrap_or(SymbolUse::Ignore)
    }
}

/// The reader's file identity for `file`.
#[must_use]
pub fn source_of(file: &InputFile) -> CoffSource<'_> {
    match file.member() {
        Some(member) => CoffSource::member(file.container_path(), member),
        None => CoffSource::new(file.path()),
    }
}

/// The collected inputs of a link.
#[derive(Debug)]
pub struct Inputs<'a> {
    /// Every input, file 0 being the linker's internal file.
    pub files: Vec<CoffInput<'a>>,
}

/// One entry of the expanded input list, before loading.
struct Pending {
    source: Source,
    attrs: InputAttrs,
    /// Set when the source came out of the library search path, so that an
    /// incompatible candidate can be skipped for the next one.
    searched: Option<SearchedLibrary>,
}

/// Resolves, loads and expands every input for an image of `machine`.
///
/// An object named on the command line must be for `machine` (or for no
/// machine in particular); archive members and import objects for another
/// machine are skipped, as GNU `ld` skips an incompatible library, so that
/// a multilib search path can list both 32- and 64-bit directories.
///
/// # Errors
///
/// Returns [`Error::NotFound`] for missing libraries, [`Error::Io`] for files
/// that cannot be read, [`Error::Unimplemented`] for inputs a later milestone
/// covers, [`Error::Option`] for an object of another machine, and parse
/// errors for malformed archives.
pub fn collect<'a>(
    options: &LinkOptions,
    table: &'a FileTable,
    internal: &'a InternalNames,
    pe: &PeOptions,
    diagnostics: &dyn DiagnosticSink,
) -> Result<Inputs<'a>> {
    let machine = pe.machine;
    // The file table looks in `options.input_provider` first.
    let fs = table;
    let search = SearchContext {
        search_paths: &options.search_paths,
        sysroot: options.sysroot.as_deref(),
        naming: match &pe.dll_search_prefix {
            Some(prefix) => LibraryNaming::MinGwPrefixed(prefix),
            None => LibraryNaming::MinGw,
        },
        fs: &fs,
    };

    let mut pending = Vec::with_capacity(options.inputs.len());
    for spec in &options.inputs {
        match &spec.kind {
            InputKind::JustSymbols(path) => {
                return Err(Error::Unimplemented(format!(
                    "--just-symbols={} for PE/COFF",
                    path.display()
                )));
            }
            InputKind::Script(path) => {
                // The driver has read them ([`super::script::prepare`]).
                return Err(Error::Internal(format!(
                    "linker script {} was not read before the inputs",
                    path.display()
                )));
            }
            kind => pending.push(Pending {
                source: search.resolve(spec)?,
                attrs: spec.attrs.clone(),
                searched: SearchedLibrary::of(kind, spec.attrs.static_only),
            }),
        }
    }
    let sources: Vec<Source> = pending.iter().map(|entry| entry.source.clone()).collect();
    let loaded = table.load_all(&sources);

    let mut internal_symbols = InternalSymbols::default();
    for (name, use_) in &internal.names {
        internal_symbols.names.push(SymbolName::new(name));
        internal_symbols.uses.push(*use_);
    }
    for name in &internal.native {
        internal_symbols.names.push(ec::hybrid::symbol(name, true));
        internal_symbols
            .uses
            .push(SymbolUse::Reference { weak: false });
    }
    let mut walker = Walker {
        table,
        search,
        diagnostics,
        groups: Groups::new(),
        machine,
        delay_load: &pe.delay_load,
        names: pe.names(),
        files: vec![CoffInput {
            position: InputPosition::new(0, 0),
            role: InputRole::Internal,
            file: None,
            live_at_start: true,
            lazy_names: Vec::new(),
            parsed: None,
            internal: internal_symbols,
            exclude_from_implib: true,
            generated: false,
            ec: None,
            native: false,
            part: None,
            delay: None,
            wrap: None,
        }],
        ordinal: 0,
        depth: 0,
    };
    for (entry, id) in pending.iter().zip(loaded) {
        walker.add_found(id?, entry.attrs.clone(), entry.searched.as_ref())?;
    }
    walker.add_generated_imports(&internal.uses)?;
    if Machine::or_default(machine).is_ec() {
        walker.add_objects(&internal.objects)?;
        drop_lazy_twins(&mut walker.files)?;
        let lazy = walker
            .files
            .iter()
            .filter(|file| !file.live_at_start)
            .flat_map(|file| file.lazy_names.iter())
            .filter(|name| !ec::hybrid::is_native(name))
            .map(SymbolName::bytes)
            .collect();
        let context = Arc::new(ec::Context { table, lazy });
        for file in &mut walker.files {
            file.ec = Some(Arc::clone(&context));
        }
    }
    if !internal.wrap.is_empty() {
        for file in &mut walker.files {
            file.wrap = Some(&internal.wrap);
        }
    }
    Ok(Inputs {
        files: walker.files,
    })
}

/// One entry per member, in archive order. A member that becomes an
/// import or is skipped has no resolver slot, but is still a valid
/// target of a symbol index. This avoids a second, linear search through
/// all the imports for every symbol of a large import library.
struct ArchiveInput<'a> {
    offset: u64,
    file: &'a InputFile,
    delayed: bool,
    slot: Option<usize>,
}

struct Walker<'a, 's> {
    table: &'a FileTable,
    /// The library search path, for skipping an incompatible `-l` match.
    search: SearchContext<'s>,
    /// Where `skipping incompatible …` goes.
    diagnostics: &'s dyn DiagnosticSink,
    files: Vec<CoffInput<'a>>,
    ordinal: u32,
    /// Imports collected from short import libraries and from DLLs named on
    /// the command line, turned into objects once the walk is over.
    groups: Groups,
    /// The machine of the image, which the inputs must be for.
    machine: u16,
    /// The DLLs to delay-load.
    delay_load: &'s [Vec<u8>],
    /// How the DLLs' C names are written.
    names: Names,
    /// How many input scripts are open, each named by the one before.
    depth: u32,
}

/// How deeply `INPUT` and `GROUP` lists may name other scripts.
const MAX_SCRIPT_DEPTH: u32 = 16;

impl<'a> Walker<'a, '_> {
    /// Whether an input for `machine` can go into the image.
    fn compatible(&self, machine: u16) -> bool {
        Machine::or_default(self.machine).accepts(machine)
    }

    /// Whether an input for `machine` is a native one of an ARM64X link.
    fn is_native(&self, machine: u16) -> bool {
        Machine::or_default(self.machine).is_hybrid() && machine == IMAGE_FILE_MACHINE_ARM64
    }

    /// The ARM64EC half of an ARM64X DLL, for a link that can use it.
    fn ec_view(&self, file: &InputFile) -> Result<Option<Vec<u8>>> {
        if !Machine::or_default(self.machine).is_ec() {
            return Ok(None);
        }
        ec::hybrid::ec_view(file.data(), source_of(file))
    }

    fn next_position(&mut self) -> Result<u32> {
        self.ordinal = self
            .ordinal
            .checked_add(1)
            .ok_or_else(|| Error::Limit("too many inputs".into()))?;
        Ok(self.ordinal)
    }

    fn input(&self, position: InputPosition, role: InputRole) -> CoffInput<'a> {
        CoffInput {
            position,
            role,
            file: None,
            live_at_start: false,
            lazy_names: Vec::new(),
            parsed: None,
            internal: InternalSymbols::default(),
            exclude_from_implib: false,
            generated: false,
            ec: None,
            native: false,
            part: None,
            delay: None,
            wrap: None,
        }
    }

    /// Whether a file found by searching the library path is built for
    /// another machine and so must be skipped: a COFF object, import object
    /// or image whose machine disagrees with the image's, or an archive
    /// whose first such member does.
    fn searched_mismatch(&self, file: &InputFile) -> bool {
        let machine = |format: FileFormat| match format {
            FileFormat::Coff(ident) => Some(ident.machine),
            FileFormat::CoffImport(ident) => Some(ident.machine),
            FileFormat::Pe(ident) => Some(ident.machine),
            _ => None,
        };
        match file.format() {
            // As GNU `ld` does, the first member speaks for the archive. An
            // ARM64EC library starts with native ARM64 members, so there
            // any member that fits will do.
            FileFormat::Archive | FileFormat::ThinArchive => {
                file.archive().ok().is_some_and(|archive| {
                    let mut machines = archive
                        .members()
                        .filter_map(core::result::Result::ok)
                        .filter_map(|member| machine(self.table.member_format(&member).ok()?));
                    if Machine::or_default(self.machine).is_ec() {
                        let mut machines = machines.peekable();
                        return machines.peek().is_some()
                            && !machines.any(|found| self.compatible(found));
                    }
                    machines.next().is_some_and(|found| !self.compatible(found))
                })
            }
            format => {
                machine(format).is_some_and(|found| !self.compatible(found))
                    && !(matches!(format, FileFormat::Pe(_))
                        && self.ec_view(file).is_ok_and(|view| view.is_some()))
            }
        }
    }

    /// Adds `id`, which `searched` describes when it came out of the library
    /// search path.
    ///
    /// An incompatible candidate found that way is skipped, with a message,
    /// and the search goes on to the next one, as GNU `ld` does; when none is
    /// left the library counts as not found. A file named directly on the
    /// command line is an error instead, in [`Walker::add`].
    fn add_found(
        &mut self,
        id: FileId,
        attrs: InputAttrs,
        searched: Option<&SearchedLibrary>,
    ) -> Result<()> {
        let Some(searched) = searched else {
            return self.add(id, attrs);
        };
        let mut id = id;
        let mut index = 0usize;
        loop {
            let Some(file) = self.table.get(id) else {
                return Err(Error::Internal("loaded file missing from table".into()));
            };
            if !self.searched_mismatch(file) {
                return self.add(id, attrs);
            }
            self.diagnostics.emit(Diagnostic::warning(format!(
                "skipping incompatible {} when searching for {}",
                file.path().display(),
                searched.label(),
            )));
            index = index.saturating_add(1);
            let Some(path) = searched.nth(&self.search, index) else {
                return Err(Error::NotFound(format!("cannot find {}", searched.label())));
            };
            id = self.table.load(&Source::Path(path))?;
        }
    }

    fn add(&mut self, id: FileId, attrs: InputAttrs) -> Result<()> {
        let Some(file) = self.table.get(id) else {
            return Err(Error::Internal("loaded file missing from table".into()));
        };
        match file.format() {
            FileFormat::Coff(ident) => {
                if !self.compatible(ident.machine) {
                    return Err(incompatible(file, ident.machine, self.machine));
                }
                let number = self.next_position()?;
                let mut input = self.input(InputPosition::new(number, 0), InputRole::Object);
                input.file = Some(file);
                input.native = self.is_native(ident.machine);
                if attrs.lazy {
                    input.lazy_names = defined_names(file, input.native)?;
                } else {
                    input.live_at_start = true;
                }
                self.files.push(input);
                Ok(())
            }
            FileFormat::Archive | FileFormat::ThinArchive => self.add_archive(id, file, attrs),
            FileFormat::Empty => Ok(()),
            FileFormat::CoffImport(ident) => {
                if !self.compatible(ident.machine) {
                    return Err(incompatible(file, ident.machine, self.machine));
                }
                let number = self.next_position()?;
                let import = ShortImport::parse(file.data(), source_of(file))?;
                self.groups
                    .add_short_import(&import, number, Machine::or_default(self.machine));
                Ok(())
            }
            FileFormat::Pe(ident) => {
                let view = self.ec_view(file)?;
                if view.is_none() && !self.compatible(ident.machine) {
                    return Err(incompatible(file, ident.machine, self.machine));
                }
                let number = self.next_position()?;
                let fallback = file
                    .path()
                    .file_name()
                    .map_or(b"".as_slice(), |name| name.as_encoded_bytes());
                let names = self.names;
                if self.compatible(ident.machine) {
                    let image = PeImage::parse(file.data(), source_of(file))?;
                    let native = self.is_native(ident.machine);
                    self.groups
                        .add_dll(&image, number, fallback, names, native)?;
                }
                if let Some(view) = view {
                    let image = PeImage::parse(&view, source_of(file))?;
                    self.groups
                        .add_dll(&image, number, fallback, names, false)?;
                }
                Ok(())
            }
            FileFormat::Text(_) => self.add_script(file, &attrs),
            _ => Err(crate::input::identify::not_recognized(file.path())),
        }
    }

    /// Adds the files the `INPUT`, `GROUP` and `LIB` lists of a text input
    /// name. Resolution already searches every archive for every symbol, so
    /// a group needs no more than its members. Scripts that say more than
    /// that were read by [`super::script::prepare`], which leaves their
    /// input lists here.
    fn add_script(&mut self, file: &'a InputFile, attrs: &InputAttrs) -> Result<()> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_SCRIPT_DEPTH {
            return Err(Error::Limit(format!(
                "linker scripts nested too deeply at {}",
                file.path().display()
            )));
        }
        // A text file that is not a script is most likely a mistake about
        // what the file is.
        let parsed =
            crate::script::parse_script(file.data(), file.path(), &mut crate::script::NoIncludes)?;
        for command in &parsed.commands {
            let (list, lazy) = match &command.kind {
                CommandKind::Input(list) | CommandKind::Group(list) => (list, false),
                CommandKind::Lib(list) => (list, true),
                _ => continue,
            };
            for entry in list {
                let mut attrs = attrs.clone();
                attrs.lazy |= lazy;
                attrs.as_needed |= entry.as_needed;
                let (source, searched) =
                    self.script_input(&entry.name, file.path(), attrs.static_only)?;
                let id = self.table.load(&source)?;
                self.add_found(id, attrs, searched.as_ref())?;
            }
        }
        self.depth = self.depth.saturating_sub(1);
        Ok(())
    }

    /// Finds a file an input list names: `-l` in the search path, a path as
    /// written, beside the script, or in the search path.
    fn script_input(
        &self,
        name: &InputName,
        script: &Path,
        static_only: bool,
    ) -> Result<(Source, Option<SearchedLibrary>)> {
        let path = match name {
            InputName::Library(library) => {
                let library = String::from_utf8_lossy(library).into_owned();
                let found = self
                    .search
                    .find_library(&library, static_only)
                    .ok_or_else(|| Error::NotFound(format!("cannot find -l{library}")))?;
                return Ok((
                    Source::Path(found),
                    Some(SearchedLibrary::library(library, static_only)),
                ));
            }
            InputName::Path(path) => PathBuf::from(String::from_utf8_lossy(path).into_owned()),
        };
        let fs = self.table;
        let mut candidates = vec![crate::input::search::apply_sysroot(
            &path,
            self.search.sysroot,
        )];
        if path.is_relative() {
            candidates.extend(script.parent().map(|dir| dir.join(&path)));
        }
        candidates
            .into_iter()
            .find(|candidate| crate::input::FileSystem::is_file(&fs, candidate))
            .or_else(|| {
                path.is_relative()
                    .then(|| self.search.find_exact(&path.to_string_lossy()))
                    .flatten()
            })
            .map(|found| (Source::Path(found), None))
            .ok_or_else(|| {
                Error::NotFound(format!(
                    "cannot find {} (named in {})",
                    path.display(),
                    script.display()
                ))
            })
    }

    /// Delay loading needs a first pass over the same members. Reuse the
    /// mappings, including the external files of a thin archive.
    fn add_delayed(&mut self, members: &mut [ArchiveInput<'a>], number: u32) -> Result<()> {
        if self.delay_load.is_empty() {
            return Ok(());
        }
        let mut objects = Vec::new();
        let mut positions = Vec::new();
        for (index, member) in members.iter().enumerate() {
            let file = member.file;
            if let FileFormat::Coff(ident) = file.format()
                && self.compatible(ident.machine)
            {
                objects.push(CoffObject::parse(file.data(), source_of(file))?);
                positions.push(index);
            }
        }
        for (index, dll, imports) in delay::library_imports(&objects, self.delay_load)? {
            if let Some(member) = positions.get(index).and_then(|&i| members.get_mut(i)) {
                member.delayed = true;
            }
            for import in imports {
                self.groups.add(dll, number, import);
            }
        }
        Ok(())
    }

    fn add_archive(&mut self, id: FileId, file: &'a InputFile, attrs: InputAttrs) -> Result<()> {
        let archive = file.archive()?;
        let number = self.next_position()?;
        let first = self.files.len();
        let mut members = Vec::new();
        for member in archive.members() {
            let member = member?;
            let member_id = self.table.add_member(id, &member)?;
            let member_file = self
                .table
                .get(member_id)
                .ok_or_else(|| Error::Internal("archive member missing from file table".into()))?;
            members.push(ArchiveInput {
                offset: member.header_offset,
                file: member_file,
                delayed: false,
                slot: None,
            });
        }
        self.add_delayed(&mut members, number)?;
        for (ordinal, member) in members.iter_mut().enumerate() {
            if member.delayed {
                continue;
            }
            let ordinal = u32::try_from(ordinal)
                .map_err(|_| Error::Limit("too many archive members".into()))?;
            let member_file = member.file;
            // A short import member becomes a generated `.idata$N` object,
            // not a link input of its own.
            if let FileFormat::CoffImport(ident) = member_file.format() {
                if !self.compatible(ident.machine) {
                    continue;
                }
                let import = ShortImport::parse(member_file.data(), source_of(member_file))?;
                self.groups
                    .add_short_import(&import, number, Machine::or_default(self.machine));
                continue;
            }
            if let FileFormat::Coff(ident) = member_file.format() {
                if !self.compatible(ident.machine) {
                    continue;
                }
                // The helper objects an MSVC-style import library carries
                // (`__IMPORT_DESCRIPTOR_*`, `__NULL_IMPORT_DESCRIPTOR`,
                // `*_NULL_THUNK_DATA`) describe the same import directory
                // qld generates from the short import objects, so they are
                // dropped rather than linked twice.
                if is_import_helper(member_file)? {
                    continue;
                }
            }
            let mut input = self.input(InputPosition::new(number, ordinal), InputRole::Member);
            input.file = Some(member_file);
            input.native = matches!(member_file.format(), FileFormat::Coff(ident)
                if self.is_native(ident.machine));
            input.live_at_start = attrs.whole_archive;
            member.slot = Some(self.files.len());
            self.files.push(input);
        }
        let total = members.len();
        self.table
            .record_archive(id, total, (!attrs.whole_archive).then_some(total));
        if attrs.whole_archive {
            return Ok(());
        }
        let lookup = |offset| {
            members
                .binary_search_by_key(&offset, |member| member.offset)
                .ok()
                .and_then(|index| members.get(index))
        };
        // An archive with an ARM64EC index names in it all that an ARM64EC
        // image may link, but for the native half of an ARM64X image. For
        // that, and in any other archive, the ordinary index has the names.
        let ec_index = if !archive.is_thin() && Machine::or_default(self.machine).is_ec() {
            super::read::ecsymbols::ec_symbols(file.data(), source_of(file))?
        } else {
            None
        };
        let has_ec_index = ec_index.is_some();
        if let Some(index) = ec_index {
            for (name, offset) in index {
                if let Some(slot) = lookup(offset).and_then(|member| member.slot)
                    && let Some(input) = self.files.get_mut(slot)
                    && !input.native
                {
                    input.lazy_names.push(SymbolName::new(name));
                }
            }
            if !Machine::or_default(self.machine).is_hybrid() {
                return Ok(());
            }
        }
        match archive.symbol_index() {
            Some(index) => {
                for symbol in index.iter() {
                    let symbol = symbol?;
                    let member = lookup(symbol.member_offset).ok_or_else(|| {
                        Error::malformed(
                            file.path(),
                            symbol.member_offset,
                            "archive symbol index (member offset)",
                        )
                    })?;
                    if let Some(input) = member.slot.and_then(|slot| self.files.get_mut(slot))
                        && (!has_ec_index || input.native)
                    {
                        input
                            .lazy_names
                            .push(ec::hybrid::symbol(symbol.name, input.native));
                    }
                }
            }
            None => {
                let members = self.files.get_mut(first..).unwrap_or_default();
                members.par_iter_mut().try_for_each(|input| -> Result<()> {
                    if let Some(member) = input.file
                        && matches!(member.format(), FileFormat::Coff(_))
                    {
                        input.lazy_names = defined_names(member, input.native)?;
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }
}

impl<'a> Walker<'a, '_> {
    /// Turns the collected import groups into lazy COFF objects.
    fn add_generated_imports(&mut self, uses: &Uses) -> Result<()> {
        if self.groups.is_empty() {
            return Ok(());
        }
        let machine = self.machine;
        imports::check_machine(machine)?;
        for generated in
            imports::generate(self.table, &self.groups, machine, uses, self.delay_load)?
        {
            let Some(file) = self.table.get(generated.id) else {
                continue;
            };
            let mut input = self.input(
                InputPosition::new(generated.position, generated.ordinal),
                InputRole::Member,
            );
            input.file = Some(file);
            input.exclude_from_implib = true;
            input.generated = true;
            input.lazy_names = generated
                .defines
                .iter()
                .filter_map(|name| {
                    // The names live in the generated object's own string
                    // table, so they last as long as the link.
                    let name = find_name(file.data(), name)?;
                    Some(if generated.native {
                        ec::hybrid::symbol(name, true)
                    } else {
                        ec::hybrid::marked(name)
                    })
                })
                .collect();
            input.native = generated.native;
            input.part = generated.part;
            input.delay = generated.delay;
            self.files.push(input);
        }
        Ok(())
    }
}

impl Walker<'_, '_> {
    /// Adds the objects the linker wrote after resolving once.
    fn add_objects(&mut self, objects: &[(String, Arc<[u8]>)]) -> Result<()> {
        for (name, bytes) in objects {
            let id = self.table.add_bytes(name.as_str(), Arc::clone(bytes))?;
            let position = self.next_position()?;
            let mut input = self.input(InputPosition::new(position, 0), InputRole::Object);
            input.file = self.table.get(id);
            input.native = matches!(
                input.file.map(InputFile::format),
                Some(FileFormat::Coff(ident)) if self.is_native(ident.machine)
            );
            input.live_at_start = true;
            input.exclude_from_implib = true;
            input.generated = true;
            self.files.push(input);
        }
        Ok(())
    }
}

/// Keeps one library from adding the ARM64EC version of a function another
/// one has the x86-64 version of, or the other way around: both would be
/// extracted, as an x86-64 reference searches for either. An archive
/// symbol goes when an earlier archive, or an object, has its twin. The
/// members of one archive are taken to belong together.
fn drop_lazy_twins(files: &mut [CoffInput<'_>]) -> Result<()> {
    use hashbrown::HashMap;
    // The input that has each name first; objects are input 0.
    let mut first: HashMap<Vec<u8>, u32> = HashMap::default();
    for file in files.iter().filter(|f| f.live_at_start && !f.native) {
        if let Some(object) = file.file
            && matches!(object.format(), FileFormat::Coff(_))
        {
            for name in defined_names(object, false)? {
                first.insert(name.bytes().to_vec(), 0);
            }
        }
    }
    let mut order: Vec<usize> = (0..files.len()).collect();
    order.sort_by_key(|&at| files.get(at).map(|file| file.position));
    for at in order {
        let Some(file) = files.get_mut(at).filter(|file| !file.live_at_start) else {
            continue;
        };
        let input = file.position.input();
        file.lazy_names.retain(|name| {
            let native = ec::hybrid::is_native(name);
            let name = name.bytes();
            if native || name.starts_with(super::read::IMP_PREFIX) {
                return true;
            }
            let twin = ec::mangle::mangle(name).or_else(|| ec::mangle::demangle(name));
            if twin.is_some_and(|twin| first.get(&twin).is_some_and(|&have| have != input)) {
                return false;
            }
            first.entry(name.to_vec()).or_insert(input);
            true
        });
    }
    Ok(())
}

/// The error for an input built for another machine, worded as GNU `ld`
/// words it, with BFD's architecture names (`i386:x86-64`).
fn incompatible(file: &InputFile, found: u16, wanted: u16) -> Error {
    use crate::input::identify::{bfd_architecture_name, coff_machine_architecture};
    // Two machines of one architecture (ARM64 and ARM64EC, say) keep their
    // own names, which tell them apart.
    let same = coff_machine_architecture(found) == coff_machine_architecture(wanted);
    let name = |machine: u16| match coff_machine_architecture(machine) {
        Some(arch) if !same => bfd_architecture_name(arch).to_owned(),
        _ => super::read::consts::machine_name(machine).map_or_else(
            || format!("machine {machine:#06x}"),
            |name| {
                name.trim_start_matches("IMAGE_FILE_MACHINE_")
                    .to_ascii_lowercase()
            },
        ),
    };
    Error::Option(format!(
        "{} architecture of input file `{}' is incompatible with {} output",
        name(found),
        file.path().display(),
        name(wanted)
    ))
}

/// Whether an archive member is one of the helper objects an MSVC-style
/// short import library carries alongside its import objects.
///
/// They hold the null import descriptor and the null thunk terminators that
/// qld generates itself from the short import objects, so linking them as
/// well would produce the directory twice.
fn is_import_helper(file: &InputFile) -> Result<bool> {
    let object = CoffObject::parse(file.data(), source_of(file))?;
    let mut helper = false;
    for symbol in object.symbols().iter() {
        let symbol = symbol?;
        if !symbol.is_defined_external() {
            continue;
        }
        let name = symbol.name;
        if name.starts_with(b"__IMPORT_DESCRIPTOR_")
            || name == b"__NULL_IMPORT_DESCRIPTOR"
            || name.ends_with(b"_NULL_THUNK_DATA")
        {
            helper = true;
        } else {
            return Ok(false);
        }
    }
    Ok(helper)
}

/// Finds `name` inside `data`, returning the slice with the file's lifetime.
///
/// The generated objects hold every symbol name in their own string table,
/// so the lazy name list can borrow from the mapped bytes rather than from a
/// temporary.
fn find_name<'a>(data: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let end = name.len();
    data.windows(end.saturating_add(1))
        .position(|window| window.get(..end) == Some(name) && window.get(end) == Some(&0))
        .and_then(|at| data.get(at..at.saturating_add(end)))
}

/// The external symbols a COFF object defines, for an archive without a
/// symbol index.
fn defined_names(file: &InputFile, native: bool) -> Result<Vec<SymbolName<'_>>> {
    let object = CoffObject::parse(file.data(), source_of(file))?;
    let mut names = Vec::new();
    for symbol in object.symbols().iter() {
        let symbol = symbol?;
        if symbol.is_defined_external() {
            names.push(ec::hybrid::symbol(symbol.name, native));
        }
    }
    Ok(names)
}
