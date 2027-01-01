//! What the dynamic linker sees of each global symbol: the output mode,
//! merged visibility, export to `.dynsym`, preemptibility, and version
//! assignment from version scripts.
//!
//! Runs after resolution, before garbage collection and the relocation
//! scan, and records its answers as backend [`SymbolFlags`] so every later
//! stage can read them lock-free:
//!
//! - **Visibility** is the most restrictive `st_other` visibility any
//!   regular object gives the symbol (internal > hidden > protected >
//!   default), as the ELF specification requires. `--exclude-libs` makes
//!   definitions from the named archives hidden.
//! - **Exported** ([`SymbolFlags::EXPORTED`]): a definition in a regular
//!   object (or a linker-defined symbol) that goes into `.dynsym`. In a
//!   shared object, every default or protected definition that no version
//!   script makes local; in an executable, definitions referenced by a
//!   needed shared library, also defined by one (so the library binds to
//!   the executable's copy), named by `--dynamic-list` or
//!   `--export-dynamic-symbol`, or every definition with `--export-dynamic`.
//! - **Preemptible** ([`PREEMPTIBLE`]): references must go through the GOT
//!   or PLT with symbolic dynamic relocations, because the definition can be
//!   replaced at run time. Definitions in shared libraries, undefined weak
//!   symbols of dynamic outputs (not with `-z nodynamic-undefined-weak`), and exported default-visibility definitions
//!   of a shared object that `-Bsymbolic` (or a `--dynamic-list`) does not
//!   bind locally.
//!
//! Version scripts (`--version-script`) follow GNU ld: a definition named
//! `name@@VERSION` or `name@VERSION` keeps its version; otherwise the first
//! exact `global:` pattern, then the first exact `local:` pattern, then the
//! first wildcard `global:`, then wildcard `local:` decides. Patterns in
//! an `extern "C++"` block, there and in dynamic lists, match the
//! demangled name.

#![deny(clippy::arithmetic_side_effects)]

use hashbrown::{HashSet, HashTable};

use rayon::prelude::*;

use crate::args::{LinkOptions, OutputKind, SymbolicMode};
use crate::elf::read::consts::{
    STB_LOCAL, STB_WEAK, STT_COMMON, STT_FUNC, STT_GNU_IFUNC, STT_OBJECT, STV_DEFAULT, STV_HIDDEN,
    STV_INTERNAL, STV_PROTECTED, VERSYM_HIDDEN,
};
use crate::error::{Error, Result};
use crate::ids::{FileId, SymbolId};
use crate::script::{Pattern, PatternSet, VersionNode, VersionPattern};
use crate::symbols::{DefinitionKind, Resolution, SymbolFlags, SymbolName, SymbolTable, SymbolUse};

use super::defined::LinkerSymbols;
use super::dso::{Needed, REF_DYNAMIC};
use super::inputs::{ElfInput, InputRole};
use super::refs::LINKER_FILE;

/// Backend flag: references to the symbol can be preempted at run time.
pub const PREEMPTIBLE: SymbolFlags = SymbolFlags::backend(1);
/// Backend flag: some regular object gives the symbol protected visibility.
pub const VIS_PROTECTED: SymbolFlags = SymbolFlags::backend(12);
/// Backend flag: some regular object gives the symbol hidden visibility.
pub const VIS_HIDDEN: SymbolFlags = SymbolFlags::backend(13);
/// Backend flag: some regular object gives the symbol internal visibility.
pub const VIS_INTERNAL: SymbolFlags = SymbolFlags::backend(14);
/// Backend flag: a version script or `--exclude-libs` makes the symbol
/// local to the output.
pub const FORCED_LOCAL: SymbolFlags = SymbolFlags::backend(15);

/// What kind of image the link produces, from the dynamic linker's point of
/// view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    /// The output kind from the options.
    pub kind: OutputKind,
    /// Position-independent: loaded at an arbitrary base (PIE, shared
    /// object, static PIE).
    pub pic: bool,
    /// The output has a `.dynamic` section.
    pub dynamic: bool,
    /// A shared object.
    pub shared: bool,
    /// The output asks for a program interpreter (`PT_INTERP`).
    pub interp: bool,
    /// `-z dynamic-undefined-weak` (`Some(true)`) or `-z
    /// nodynamic-undefined-weak` (`Some(false)`) where the target has them
    /// ([`Mode::weak_undefined`]).
    pub weak_undefined: Option<bool>,
}

impl Mode {
    /// Decides the mode. An executable that links no shared object is
    /// static, as with GNU ld.
    #[must_use]
    pub fn new(options: &LinkOptions, has_shared_inputs: bool) -> Self {
        let kind = options.kind;
        let (pic, dynamic, shared) = match kind {
            OutputKind::Pie => (true, true, false),
            OutputKind::Shared => (true, true, true),
            OutputKind::StaticPie => (true, true, false),
            OutputKind::Executable => (false, has_shared_inputs, false),
            OutputKind::StaticExecutable | OutputKind::Relocatable => (false, false, false),
        };
        let interp =
            dynamic && !shared && kind != OutputKind::StaticPie && !options.no_dynamic_linker;
        Self {
            kind,
            pic,
            dynamic,
            shared,
            interp,
            weak_undefined: None,
        }
    }

    /// The mode with what the options say about undefined weak symbols for
    /// `arch`. Only GNU ld's x86 and PowerPC emulations have the two `-z`
    /// keywords; for the others they are unknown. An executable without a dynamic linker binds every undefined
    /// weak symbol to zero on every target, whatever the keyword.
    #[must_use]
    pub fn weak_undefined(mut self, options: &LinkOptions, arch: super::arch::Arch) -> Self {
        self.weak_undefined = if self.executable() && options.no_dynamic_linker {
            Some(false)
        } else if arch.has_undefined_weak_options() {
            options.dynamic_undefined_weak
        } else {
            None
        };
        self
    }

    /// Whether the output is an executable (not a shared object).
    #[must_use]
    pub fn executable(&self) -> bool {
        !self.shared
    }
}

/// One version definition of a shared object output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionDef {
    /// The version name.
    pub name: Vec<u8>,
    /// Names of the versions it inherits from.
    pub parents: Vec<Vec<u8>>,
}

/// A compiled version script.
///
/// Patterns in an `extern "C++"` block match the demangled name, as
/// libiberty's `cplus_demangle` with `DMGL_PARAMS | DMGL_ANSI` writes it
/// (`ns::f(int)`), or the name itself when it is not mangled, as in GNU ld
/// (`lang_vers_match`). Other languages (`extern "C"`, `extern "Java"`)
/// match the name as it is.
#[derive(Debug, Default)]
pub struct VersionScript {
    /// Named version nodes, in script order; index `i` is version index
    /// `i + 2`.
    pub defs: Vec<VersionDef>,
    /// Version for unmatched globals under `--default-symver`.
    fallback: Option<u16>,
    /// All exact patterns in script order, including shadowed rules
    /// whose names --no-undefined-version must still check.
    exact: Vec<Exact>,
    /// Winning rule per (name, language), by index into `exact`.
    exact_index: HashTable<usize>,
    /// `(pattern, C++, version index, local)`, in script order.
    globs: Vec<(Pattern, bool, u16, bool)>,
    /// Whether any pattern is in an `extern "C++"` block, so that names
    /// have to be demangled.
    cxx: bool,
}

/// An exact version-script pattern.
#[derive(Debug)]
struct Exact {
    name: Vec<u8>,
    /// Matched against the demangled name.
    cxx: bool,
    /// Version index, 0 for the anonymous node.
    index: u16,
    local: bool,
    /// PowerPC64's implicit second spelling is optional even under
    /// --no-undefined-version.
    implicit: bool,
}

fn dotted(name: &[u8]) -> Option<Vec<u8>> {
    (!name.starts_with(b".") && name != b"*").then(|| [b".".as_slice(), name].concat())
}

/// Whether `language` (from `extern "lang"`) is C++, which GNU ld compares
/// without regard to case.
fn is_cxx(language: Option<&[u8]>) -> bool {
    language.is_some_and(|lang| lang.eq_ignore_ascii_case(b"C++"))
}

impl VersionScript {
    /// Compiles parsed version nodes.
    ///
    /// # Errors
    ///
    /// Returns an error for duplicate or conflicting nodes or too many versions.
    pub fn new(nodes: &[VersionNode]) -> Result<Self> {
        Self::compile(nodes.to_vec(), None, &[])
    }

    /// Gives every exported definition the same version.
    ///
    /// # Errors
    ///
    /// As for [`VersionScript::new`].
    pub fn default_version(name: Vec<u8>) -> Result<Self> {
        Self::compile(Vec::new(), Some(name), &[])
    }

    /// Compile owned nodes so exact names move into the lookup table.
    /// The implicit soname node precedes explicit nodes, but only applies
    /// after both global and local patterns have had a chance to match.
    fn compile(
        nodes: Vec<VersionNode>,
        default_name: Option<Vec<u8>>,
        dots: &[bool],
    ) -> Result<Self> {
        let mut script = Self::default();
        if nodes.len() > 1 && nodes.iter().any(|n| n.name.is_none()) {
            return Err(Error::Option(
                "anonymous version tag cannot be combined with other version tags".into(),
            ));
        }
        if let Some(name) = &default_name
            && !nodes.iter().any(|n| n.name.as_ref() == Some(name))
        {
            script.defs.push(VersionDef {
                name: name.clone(),
                parents: Vec::new(),
            });
        }
        if nodes.len() > 1 {
            let mut names = HashSet::with_capacity(nodes.len());
            for name in nodes.iter().filter_map(|n| n.name.as_deref()) {
                if !names.insert(name) {
                    return Err(Error::Option(format!(
                        "duplicate version tag `{}'",
                        String::from_utf8_lossy(name)
                    )));
                }
            }
        }
        for (position, node) in nodes.into_iter().enumerate() {
            let add_dots = dots.get(position) == Some(&true);
            let index = match node.name {
                Some(name) => {
                    script.defs.push(VersionDef {
                        name,
                        parents: node.dependencies,
                    });
                    u16::try_from(script.defs.len())
                        .ok()
                        .and_then(|n| n.checked_add(1))
                        .filter(|&n| n < VERSYM_HIDDEN)
                        .ok_or_else(|| Error::Limit("too many symbol versions".into()))?
                }
                None => 0,
            };
            for (patterns, local) in [(node.globals, false), (node.locals, true)] {
                for pattern in patterns {
                    let cxx = is_cxx(pattern.language.as_deref());
                    script.cxx |= cxx;
                    let wildcard = !pattern.literal
                        && pattern
                            .pattern
                            .iter()
                            .any(|b| matches!(b, b'*' | b'?' | b'['));
                    let name = pattern.pattern;
                    let extra = if add_dots { dotted(&name) } else { None };
                    if wildcard {
                        script.globs.push((Pattern::file(&name), cxx, index, local));
                        if let Some(extra) = extra {
                            script
                                .globs
                                .push((Pattern::file(&extra), cxx, index, local));
                        }
                    } else {
                        script.exact.push(Exact {
                            name,
                            cxx,
                            index,
                            local,
                            implicit: false,
                        });
                        if let Some(name) = extra {
                            script.exact.push(Exact {
                                name,
                                cxx,
                                index,
                                local,
                                implicit: true,
                            });
                        }
                    }
                }
            }
        }
        script.fallback = default_name
            .as_deref()
            .and_then(|name| script.index_of(name));
        // Store indices only. The first global always overrides a local
        // and the first of two equally visible rules wins.
        let rules = &script.exact;
        let hash = |i: &usize| SymbolName::new(&rules[*i].name).hash();
        script.exact_index = HashTable::with_capacity(rules.len());
        for (i, rule) in rules.iter().enumerate() {
            let key = hash(&i);
            if let Some(winner) = script.exact_index.find_mut(key, |&j| {
                rules[j].cxx == rule.cxx && rules[j].name == rule.name
            }) {
                if rules[*winner].local && !rule.local {
                    *winner = i;
                }
            } else {
                script.exact_index.insert_unique(key, i, hash);
            }
        }
        Ok(script)
    }

    /// The names the script gives a version, as `(name, version)`, that
    /// nothing in `symbols` defines (`--no-undefined-version`), in the
    /// order of the script. Wildcards do not count.
    #[must_use]
    pub fn undefined_names(&self, symbols: &SymbolTable<'_>) -> Vec<(&[u8], &[u8])> {
        let defined = |id| {
            matches!(
                symbols.definition_kind(id),
                DefinitionKind::Regular | DefinitionKind::Weak | DefinitionKind::Common
            )
        };
        // Most compiler-generated scripts name existing, unversioned
        // symbols. Use their interned definitions directly, without
        // allocating or hashing a second copy of every definition.
        let mut missing: Vec<&Exact> = self
            .exact
            .iter()
            .filter(|e| !e.local && !e.implicit)
            .filter(|e| {
                !symbols
                    .lookup(&SymbolName::new(&e.name))
                    .is_some_and(defined)
            })
            .collect();
        if missing.is_empty() {
            return Vec::new();
        }

        // A non-default version can still satisfy its base name. Only
        // demangle while unresolved C++ patterns remain, keeping the
        // working set bounded by the number of unmatched script entries.
        let mut plain = HashSet::new();
        let mut cxx = HashSet::new();
        for e in &missing {
            if !e.cxx {
                plain.insert(e.name.as_slice());
            } else if std::str::from_utf8(&e.name).is_ok() {
                cxx.insert(e.name.as_slice());
            }
        }
        for id in symbols.ids() {
            if plain.is_empty() && cxx.is_empty() {
                return Vec::new();
            }
            let name = symbols.name(id);
            if (name.version().is_none() && cxx.is_empty()) || !defined(id) {
                continue;
            }
            if name.version().is_some() {
                plain.remove(name.bytes());
                cxx.remove(name.bytes());
            }
            if !cxx.is_empty()
                && let Some(text) = crate::demangle::try_demangle(name.bytes())
            {
                cxx.remove(text.as_bytes());
            }
        }
        missing.retain(|e| {
            if e.cxx {
                cxx.contains(e.name.as_slice())
            } else {
                plain.contains(e.name.as_slice())
            }
        });
        missing
            .into_iter()
            .map(|e| {
                let version = usize::from(e.index)
                    .checked_sub(2)
                    .and_then(|index| self.defs.get(index))
                    .map_or(&[][..], |def| def.name.as_slice());
                (e.name.as_slice(), version)
            })
            .collect()
    }

    /// The index of the version named `name`, if the script defines it.
    #[must_use]
    pub fn index_of(&self, name: &[u8]) -> Option<u16> {
        self.defs
            .iter()
            .position(|d| d.name == name)
            .and_then(|p| u16::try_from(p).ok())
            .and_then(|p| p.checked_add(2))
    }

    fn exact(&self, key: SymbolName<'_>, cxx: bool) -> Option<usize> {
        self.exact_index
            .find(key.hash(), |&i| {
                let entry = &self.exact[i];
                entry.cxx == cxx && entry.name == key.bytes()
            })
            .copied()
    }

    /// Looks `name` up: `(version index, local)`.
    #[must_use]
    pub fn lookup(&self, name: &[u8]) -> Option<(u16, bool)> {
        self.lookup_symbol(SymbolName::new(name))
    }

    fn lookup_symbol(&self, name: SymbolName<'_>) -> Option<(u16, bool)> {
        match self.match_pattern(name) {
            None | Some((0, false)) if self.fallback.is_some() => self.fallback.map(|v| (v, false)),
            result => result,
        }
    }

    fn match_pattern(&self, symbol: SymbolName<'_>) -> Option<(u16, bool)> {
        let name = symbol.bytes();
        let demangled = if self.cxx {
            crate::demangle::try_demangle(name)
        } else {
            None
        };
        let cxx_name = demangled.as_deref().map_or(name, str::as_bytes);
        let plain = self.exact(symbol, false);
        let winner = if self.cxx {
            let demangled = self.exact(SymbolName::new(cxx_name), true);
            plain
                .into_iter()
                .chain(demangled)
                .min_by_key(|&i| (self.exact[i].local, i))
        } else {
            plain
        };
        if let Some(i) = winner {
            let entry = &self.exact[i];
            return Some((entry.index, entry.local));
        }
        let mut local_glob = None;
        for (pattern, cxx, index, local) in &self.globs {
            if pattern.matches(if *cxx { cxx_name } else { name }) {
                if !local {
                    return Some((*index, false));
                }
                local_glob.get_or_insert((*index, true));
            }
        }
        local_glob
    }
}

/// The result of export planning.
#[derive(Debug, Default)]
pub struct Exports {
    /// The version script for the dynamic output.
    pub script: Option<VersionScript>,
    /// Version index of every symbol (with [`VERSYM_HIDDEN`] for
    /// non-default versions); 0 when none was assigned. Empty when no
    /// symbol has a version.
    pub versions: Vec<u16>,
}

impl Exports {
    /// The version index assigned to `id`.
    #[must_use]
    pub fn version(&self, id: SymbolId) -> u16 {
        self.versions.get(id.index()).copied().unwrap_or(0)
    }
}

/// Reads the `--version-script` and `--dynamic-list` files.
///
/// # Errors
///
/// Returns I/O and script errors.
pub fn read_scripts(options: &LinkOptions) -> Result<(Option<VersionScript>, DynamicList)> {
    scripts_for_link(
        options,
        &[],
        None,
        options.target.and_then(super::arch::Arch::from_target),
    )
}

/// GNU `--version-exports-section` creates a node even if no object
/// supplies a name. Consume the sections after archive and COMDAT
/// selection but before placement or GC can treat them as ordinary data.
pub(super) fn collect_exports<F: crate::elf::read::ElfFormat>(
    version: &str,
    files: &[ElfInput<'_, F>],
    sections: &mut super::sections::Sections,
) -> Result<VersionNode> {
    let pattern = |name: &[u8]| VersionPattern {
        pattern: name.to_vec(),
        language: None,
        literal: false,
    };
    let mut node = VersionNode {
        name: (!version.is_empty()).then(|| version.as_bytes().to_vec()),
        locals: vec![pattern(b"*")],
        ..VersionNode::default()
    };
    for (file_index, file) in files.iter().enumerate() {
        let Some(object) = &file.object else { continue };
        for (index, section) in object.sections.iter().enumerate() {
            if section.name != b".exports" {
                continue;
            }
            let live = u32::try_from(index)
                .ok()
                .and_then(|i| sections.id(file_index, i))
                .and_then(|id| sections.live.get_mut(id.index()));
            if let Some(live) = live
                && *live
            {
                *live = false;
                let data = object.section_data(section)?;
                node.globals.extend(
                    data.split(|&b| b == 0)
                        .filter(|name| !name.is_empty())
                        .map(pattern),
                );
            }
        }
    }
    Ok(node)
}

pub(super) fn scripts_for_link(
    options: &LinkOptions,
    embedded: &[VersionNode],
    exports: Option<VersionNode>,
    arch: Option<super::arch::Arch>,
) -> Result<(Option<VersionScript>, DynamicList)> {
    use super::arch::Arch;
    let powerpc = matches!(arch, Some(Arch::Ppc64 | Arch::Ppc64Be));
    let mut nodes = Vec::new();
    let mut dots = Vec::new();
    for (i, path) in options.version_scripts.iter().enumerate() {
        let data = options.read_input(path)?;
        nodes.extend(
            crate::script::parse_version_script(&data, path)
                .map_err(|e| Error::Script(Box::new(e)))?,
        );
        if powerpc {
            dots.resize(nodes.len(), options.dotsyms_at(i, |c| c.versions));
        }
    }
    nodes.extend_from_slice(embedded);
    nodes.extend(exports);
    if powerpc {
        dots.resize(nodes.len(), options.ppc64_dotsyms);
    }
    let default_name = (options.default_symver && options.kind == OutputKind::Shared).then(|| {
        options
            .soname
            .clone()
            .unwrap_or_else(|| {
                options
                    .output_path()
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .into_bytes()
    });
    let script = if nodes.is_empty() && default_name.is_none() {
        None
    } else {
        Some(VersionScript::compile(nodes, default_name, &dots)?)
    };
    let mut list = DynamicList::default();
    for (i, name) in options.export_dynamic_symbols.iter().enumerate() {
        let dots = powerpc && options.dotsyms_at(i, |c| c.symbols);
        add_dynamic_pattern(&mut list.plain, name.as_bytes().to_vec(), false, dots);
    }
    // The two options use the same grammar. Only --dynamic-list changes
    // binding of symbols outside the list (see has_dynamic_list).
    let dynamic = options
        .dynamic_lists
        .iter()
        .enumerate()
        .map(|(i, path)| (path, powerpc && options.dotsyms_at(i, |c| c.dynamic)));
    let exports = options
        .export_dynamic_symbol_lists
        .iter()
        .enumerate()
        .map(|(i, path)| (path, powerpc && options.dotsyms_at(i, |c| c.exports)));
    for (path, dots) in dynamic.chain(exports) {
        let data = options.read_input(path)?;
        for node in crate::script::parse_version_script(&data, path)
            .map_err(|e| Error::Script(Box::new(e)))?
        {
            for pattern in node.globals {
                let set = if is_cxx(pattern.language.as_deref()) {
                    &mut list.cxx
                } else {
                    &mut list.plain
                };
                add_dynamic_pattern(set, pattern.pattern, pattern.literal, dots);
            }
        }
    }
    // GNU ld's built-in C++ lists are `extern "C++"` patterns matched
    // against demangled names (`operator new*`, `typeinfo for*`); under
    // Itanium mangling the two sets are exactly these mangled prefixes,
    // which need no demangling.
    for (enabled, patterns) in [
        (options.dynamic_list_cpp_new, CPP_NEW),
        (options.dynamic_list_cpp_typeinfo, CPP_TYPEINFO),
    ] {
        if enabled {
            for p in patterns {
                list.plain.insert_symbol(p.to_vec(), false);
            }
        }
    }
    Ok((script, list))
}

fn add_dynamic_pattern(set: &mut PatternSet, name: Vec<u8>, literal: bool, dots: bool) {
    if dots && let Some(extra) = dotted(&name) {
        set.insert_symbol(extra, literal);
    }
    set.insert_symbol(name, literal);
}

/// The symbols `--dynamic-list`, `--export-dynamic-symbol` and their
/// relatives name. Patterns in an `extern "C++"` block of a dynamic list
/// match the demangled name, as in [`VersionScript`].
#[derive(Debug, Default)]
pub struct DynamicList {
    plain: PatternSet,
    cxx: PatternSet,
}

impl DynamicList {
    /// Whether the list names nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plain.is_empty() && self.cxx.is_empty()
    }

    /// Whether the list names `name`.
    #[must_use]
    pub fn matches(&self, name: &[u8]) -> bool {
        if self.plain.matches(name) {
            return true;
        }
        if self.cxx.is_empty() {
            return false;
        }
        let demangled = crate::demangle::try_demangle(name);
        let name = demangled.as_deref().map_or(name, str::as_bytes);
        self.cxx.matches(name)
    }
}

/// `--dynamic-list-cpp-new`: `operator new`, `operator new[]`,
/// `operator delete` and `operator delete[]`, in every overload.
const CPP_NEW: &[&[u8]] = &[b"_Znw*", b"_Zna*", b"_Zdl*", b"_Zda*"];

/// `--dynamic-list-cpp-typeinfo`: "typeinfo for" and "typeinfo name for".
const CPP_TYPEINFO: &[&[u8]] = &[b"_ZTI*", b"_ZTS*"];

/// Whether a dynamic list is in effect, which in a shared object binds
/// every symbol not on it, as `-Bsymbolic` would.
#[must_use]
fn has_dynamic_list(options: &LinkOptions) -> bool {
    !options.dynamic_lists.is_empty()
        || options.dynamic_list_data
        || options.dynamic_list_cpp_new
        || options.dynamic_list_cpp_typeinfo
}

/// The most restrictive visibility recorded in `flags`.
#[must_use]
pub fn merged_visibility(flags: SymbolFlags) -> u8 {
    if flags.contains(VIS_INTERNAL) {
        STV_INTERNAL
    } else if flags.contains(VIS_HIDDEN) || flags.contains(FORCED_LOCAL) {
        STV_HIDDEN
    } else if flags.contains(VIS_PROTECTED) {
        STV_PROTECTED
    } else {
        STV_DEFAULT
    }
}

/// Plans exports and preemptibility; see the [module documentation](self).
///
/// # Errors
///
/// Returns an error when a symbol names a version the script does not
/// define.
#[allow(clippy::too_many_arguments)]
pub fn plan<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    symbols: &SymbolTable<'_>,
    resolution: &Resolution<'_>,
    needed: &Needed,
    options: &LinkOptions,
    mode: Mode,
    script: Option<VersionScript>,
    dynamic_patterns: &DynamicList,
    linker: &LinkerSymbols,
) -> Result<Exports> {
    // Merged visibility, and definitions also made by needed libraries.
    files
        .par_iter()
        .enumerate()
        .filter(|(index, _)| resolution.is_live(FileId::new(*index)))
        .for_each(|(index, file)| {
            let ids = resolution.symbol_ids(FileId::new(index));
            if let Some(object) = &file.object {
                let table = object.elf.symbols();
                for (local, &id) in ids.iter().enumerate() {
                    let Some(raw) = local
                        .checked_add(object.first_global)
                        .and_then(|i| table.get_raw(i))
                    else {
                        continue;
                    };
                    let flag = match raw.visibility() {
                        STV_PROTECTED => VIS_PROTECTED,
                        STV_HIDDEN => VIS_HIDDEN,
                        STV_INTERNAL => VIS_INTERNAL,
                        _ => continue,
                    };
                    if raw.binding() != STB_LOCAL {
                        symbols.set_flags(id, flag);
                    }
                }
            } else if let Some(shared) = &file.shared
                && mode.dynamic
                && !mode.shared
                && needed.is_needed(index)
            {
                for (local, &id) in ids.iter().enumerate() {
                    if matches!(shared.uses.get(local), Some(SymbolUse::Definition { .. }))
                        && symbols.definition_kind(id) != DefinitionKind::Shared
                    {
                        symbols.set_flags(id, REF_DYNAMIC);
                    }
                }
            }
        });

    let exclude_all = options.exclude_libs.iter().any(|l| l == "ALL");
    let excluded = |file: &ElfInput<'_, F>| -> bool {
        if options.exclude_libs.is_empty() || file.role != InputRole::Member {
            return false;
        }
        if exclude_all {
            return true;
        }
        let archive = file.path();
        let base = archive
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        options.exclude_libs.contains(&base)
    };

    let any_explicit_version = script.is_none()
        && mode.shared
        && files
            .iter()
            .filter_map(|f| f.object.as_ref())
            .any(|o| o.names.iter().any(|n| n.version().is_some()) || o.has_default_versions);
    // Executables can export definitions too, via -E, a reference from
    // a DSO, a dynamic list or a target's GOT. Apply local patterns and
    // assign version indices to those definitions as for a shared object.
    let assign_versions = mode.dynamic && (script.is_some() || any_explicit_version);

    let plan_symbol = |id: SymbolId| -> Result<u16> {
        let def = symbols.definition(id);
        let flags = symbols.flags(id);
        let mut visibility = merged_visibility(flags);
        let mut set = SymbolFlags::EMPTY;
        let mut version = 0u16;
        match def.kind {
            DefinitionKind::Shared => {
                // A library retained independently can supply a -u
                // symbol. Its import keeps the strong binding.
                if flags.contains(SymbolFlags::FORCED_UNDEFINED) {
                    set |= super::dso::REF_REGULAR | super::dso::REF_REGULAR_STRONG;
                }
                if mode.dynamic {
                    set |= PREEMPTIBLE;
                }
            }
            DefinitionKind::Undefined | DefinitionKind::Lazy => {
                // gold weakens unresolved references only after archive
                // extraction, --as-needed and linker definitions have
                // had a chance to supply a strong definition.
                let weaken = options.weak_unresolved_symbols
                    && flags
                        .intersects(super::dso::REF_REGULAR_STRONG | SymbolFlags::FORCED_UNDEFINED);
                if weaken {
                    symbols
                        .clear_flags(id, SymbolFlags::REFERENCED | super::dso::REF_REGULAR_STRONG);
                    set |= SymbolFlags::WEAK_REFERENCED | SymbolFlags::WEAKENED;
                } else if flags.contains(SymbolFlags::FORCED_UNDEFINED) {
                    set |= super::dso::REF_REGULAR_STRONG;
                }
                let weak_only = weaken || !flags.contains(SymbolFlags::REFERENCED);
                let bound = if weak_only {
                    mode.weak_undefined == Some(false)
                } else {
                    !mode.shared
                };
                if mode.dynamic
                    && visibility == STV_DEFAULT
                    && !bound
                    && mode.kind != OutputKind::StaticPie
                {
                    set |= PREEMPTIBLE;
                }
            }
            DefinitionKind::Regular | DefinitionKind::Weak | DefinitionKind::Common => {
                if !mode.dynamic {
                    return Ok(0);
                }
                let name = symbols.name(id);
                let file = files.get(def.file.index());
                let linker_defined = def.file == LINKER_FILE || def.file.index() == 0;
                let raw = file.and_then(|f| {
                    let object = f.object.as_ref()?;
                    object
                        .elf
                        .symbols()
                        .get_raw((def.index as usize).checked_add(object.first_global)?)
                });
                if file.is_some_and(excluded) && !linker_defined {
                    set |= FORCED_LOCAL;
                    visibility = STV_HIDDEN;
                }
                // `_GLOBAL_OFFSET_TABLE_`, `_DYNAMIC`, `__ehdr_start` and the
                // other PROVIDE_HIDDEN symbols are per-module: never exported,
                // not even with --export-dynamic (as in GNU ld and lld).
                // `__start_SEC`/`__stop_SEC` are protected, so the module's
                // own references to them are not preempted.
                if def.file == LINKER_FILE
                    && let Some((_, value)) = linker.get(def.index)
                {
                    visibility = super::defined::visibility(value, options);
                    if visibility == STV_PROTECTED {
                        set |= VIS_PROTECTED;
                    }
                }
                // Explicit versions from `name@VERSION` and
                // `name@@VERSION`.
                let explicit = file
                    .and_then(|f| f.object.as_ref())
                    .and_then(|o| o.default_version(def.index as usize))
                    .map(|v| (v, false))
                    .or_else(|| name.version().map(|v| (v, true)));
                if assign_versions && visibility != STV_HIDDEN && visibility != STV_INTERNAL {
                    match (explicit, &script) {
                        (Some((v, hidden)), Some(script)) => {
                            let index = script.index_of(v).ok_or_else(|| {
                                Error::Option(format!(
                                    "version node not found for symbol {}@{}",
                                    String::from_utf8_lossy(name.bytes()),
                                    String::from_utf8_lossy(v)
                                ))
                            })?;
                            version = if hidden { index | VERSYM_HIDDEN } else { index };
                        }
                        (Some(_), None) => {}
                        (None, Some(script)) => match script.lookup_symbol(name) {
                            Some((_, true)) => {
                                set |= FORCED_LOCAL;
                                visibility = STV_HIDDEN;
                            }
                            Some((index, false)) => version = index,
                            None => {}
                        },
                        (None, None) => {}
                    }
                }
                let local_visibility = matches!(visibility, STV_HIDDEN | STV_INTERNAL);
                let kind = raw.map_or(0, |r| r.kind());
                let function = kind == STT_FUNC || kind == STT_GNU_IFUNC;
                // `--dynamic-list-data` puts every defined data symbol
                // on the dynamic list, as GNU ld does: objects and
                // commons, not functions and not `STT_NOTYPE`.
                let data =
                    matches!(kind, STT_OBJECT | STT_COMMON) || def.kind == DefinitionKind::Common;
                let listed = (name.version().is_none()
                    && !dynamic_patterns.is_empty()
                    && dynamic_patterns.matches(name.bytes()))
                    || (options.dynamic_list_data && data);
                let exported = !local_visibility
                    && (mode.shared
                        || (options.export_dynamic && mode.kind != OutputKind::StaticPie)
                        || flags.contains(REF_DYNAMIC)
                        || listed);
                if exported {
                    set |= SymbolFlags::EXPORTED;
                    if mode.shared && visibility == STV_DEFAULT {
                        let weak = raw.is_some_and(|r| r.binding() == STB_WEAK);
                        let symbolic = match options.symbolic {
                            SymbolicMode::None => false,
                            SymbolicMode::All => true,
                            SymbolicMode::Functions => function,
                            SymbolicMode::NonWeak => !weak,
                            SymbolicMode::NonWeakFunctions => function && !weak,
                        };
                        let bound_by_list = has_dynamic_list(options) && !listed;
                        let absolute =
                            raw.is_some_and(|r| r.st_shndx == crate::elf::read::consts::SHN_ABS);
                        // A symbol on the dynamic list stays
                        // preemptible even under `-Bsymbolic`, as GNU
                        // ld's `h->dynamic` does.
                        if (listed || (!symbolic && !bound_by_list)) && !absolute {
                            set |= PREEMPTIBLE;
                        }
                    }
                }
            }
        }
        if !set.is_empty() {
            symbols.set_flags(id, set);
        }
        Ok(version)
    };

    // IDs are dense. Each worker writes its own version slots, so we
    // never materialize an ID list or a Result (including space for a
    // full linker error) for every symbol. Keep error order independent
    // of which worker encounters an unknown version first.
    let mut versions = Vec::new();
    if assign_versions {
        versions.resize(symbols.len(), 0);
        // Search for errors by chunk. A parallel find per symbol would
        // repeatedly consult shared cancellation state in the hot loop.
        const CHUNK: usize = 256;
        let first_error = versions
            .par_chunks_mut(CHUNK)
            .enumerate()
            .map(|(chunk, slots)| -> Result<()> {
                let base = chunk.saturating_mul(CHUNK);
                for (i, slot) in slots.iter_mut().enumerate() {
                    *slot = plan_symbol(SymbolId::new(base.saturating_add(i)))?;
                }
                Ok(())
            })
            .find_first(Result::is_err);
        if let Some(result) = first_error {
            result?;
        }
    } else {
        (0..symbols.len())
            .into_par_iter()
            .try_for_each(|index| plan_symbol(SymbolId::new(index)).map(drop))?;
    }
    Ok(Exports { script, versions })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn script(text: &str) -> VersionScript {
        let nodes =
            crate::script::parse_version_script(text.as_bytes(), std::path::Path::new("v.map"))
                .unwrap();
        VersionScript::new(&nodes).unwrap()
    }

    #[test]
    fn cxx_patterns_match_demangled_names() {
        let versions = script(
            r#"V1 {
                global:
                    extern "C++" { "ns::f(int)"; ns::S::*; plain*; };
                    cfunc;
                local: *;
            };
            V2 { global: extern "c++" { ns::g*; }; } V1;"#,
        );
        assert_eq!(versions.lookup(b"_ZN2ns1fEi"), Some((2, false)));
        assert_eq!(versions.lookup(b"_ZN2ns1fEd"), Some((2, true)), "f(double)");
        assert_eq!(versions.lookup(b"_ZN2ns1S1mEv"), Some((2, false)));
        assert_eq!(versions.lookup(b"_Z5plaini"), Some((2, false)));
        assert_eq!(versions.lookup(b"_ZN2ns1gEv"), Some((3, false)));
        assert_eq!(versions.lookup(b"cfunc"), Some((2, false)));
        // A name that is not mangled is matched as it is.
        assert_eq!(versions.lookup(b"ns::f(int)"), Some((2, false)));

        // A C pattern does not see the demangled name, nor a C++ one the
        // mangled name.
        let versions = script(r#"{ global: "ns::f(int)"; extern "C++" { _Z1gv; }; local: *; };"#);
        assert_eq!(versions.lookup(b"_ZN2ns1fEi"), Some((0, true)));
        assert_eq!(versions.lookup(b"_Z1gv"), Some((0, true)));
    }

    #[test]
    fn the_first_exact_pattern_wins_across_languages() {
        let versions = script(
            r#"V1 { global: extern "C++" { "f()"; }; };
               V2 { global: _Z1fv; };"#,
        );
        assert_eq!(versions.lookup(b"_Z1fv"), Some((2, false)));
        let versions = script(
            r#"V1 { global: _Z1fv; };
               V2 { global: extern "C++" { "f()"; }; };"#,
        );
        assert_eq!(versions.lookup(b"_Z1fv"), Some((2, false)));
    }

    #[test]
    fn exact_globals_override_locals_without_losing_shadowed_rules() {
        let versions = script(
            r#"A { local: item; other; _Z1fv; extern "C++" { "g()"; }; };
               B { global: item; extern "C++" { "f()"; }; _Z1gv; local: other; };
               C { global: item; _Z1fv; extern "C++" { "g()"; }; };"#,
        );
        for name in [&b"item"[..], b"_Z1fv", b"_Z1gv"] {
            assert_eq!(versions.lookup(name), Some((3, false)));
        }
        assert_eq!(versions.lookup(b"other"), Some((2, true)));
        assert_eq!(
            versions.undefined_names(&SymbolTable::new()),
            [
                (&b"item"[..], &b"B"[..]),
                (b"f()", b"B"),
                (b"_Z1gv", b"B"),
                (b"item", b"C"),
                (b"_Z1fv", b"C"),
                (b"g()", b"C"),
            ]
        );
    }

    #[test]
    fn undefined_versions_check_exact_names_in_script_order() {
        use crate::symbols::Definition;

        let mut symbols = SymbolTable::new();
        for (name, version, kind) in [
            (&b"plain"[..], None, DefinitionKind::Regular),
            (b"weak", None, DefinitionKind::Weak),
            (b"common", None, DefinitionKind::Common),
            (b"legacy", None, DefinitionKind::Undefined),
            (b"legacy", Some(&b"Old"[..]), DefinitionKind::Regular),
            (b"_ZN2ns1fEi", None, DefinitionKind::Regular),
            (b"_ZN2ns1gEv", Some(b"Old"), DefinitionKind::Regular),
            (b"from_dso", None, DefinitionKind::Shared),
            (b"from_archive", None, DefinitionKind::Lazy),
        ] {
            let id = symbols.intern(SymbolName::with_version(name, version));
            symbols.replace_definition(
                id,
                &Definition {
                    kind,
                    ..Definition::undefined()
                },
            );
        }
        for text in [
            "V { global: plain; weak; common; local: *; };",
            "V { global: legacy; local: missing; };",
            r#"V { global: extern "C++" { "ns::f(int)"; "ns::g()"; }; };"#,
            "V { global: not_found*; local: local_ignored; };",
        ] {
            assert!(script(text).undefined_names(&symbols).is_empty(), "{text}");
        }
        let map = script(
            r#"
            V1 { global: z; plain; legacy; extern "C++" { "ns::f(int)"; "ns::h()"; }; };
            V2 { global: from_dso; a; from_archive; "ns::f(int)"; z; } V1;
        "#,
        );
        assert_eq!(
            map.undefined_names(&symbols),
            [
                (&b"z"[..], &b"V1"[..]),
                (b"ns::h()", b"V1"),
                (b"from_dso", b"V2"),
                (b"a", b"V2"),
                (b"from_archive", b"V2"),
                (b"ns::f(int)", b"V2"),
                (b"z", b"V2"),
            ]
        );
    }

    #[test]
    fn dynamic_lists_match_cxx_patterns_demangled() {
        let mut list = DynamicList::default();
        assert!(list.is_empty());
        list.cxx.insert_symbol(b"ns::f(double)".to_vec(), true);
        list.plain.insert_symbol(b"cfunc".to_vec(), false);
        assert!(list.matches(b"_ZN2ns1fEd"));
        assert!(list.matches(b"cfunc"));
        assert!(!list.matches(b"_ZN2ns1fEi"));
    }
}
