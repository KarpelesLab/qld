//! The PE/COFF link driver: the pipeline of `docs/architecture.md` for a
//! Windows target, from resolved options to a written image.
//!
//! 1. [`inputs::collect`]: search paths, objects and archives. MinGW import
//!    libraries are ordinary archives of ordinary objects, so they need no
//!    special case.
//! 2. a pre-pass over the command line's `.drectve` sections, which may add
//!    `-defaultlib:` inputs and `-include:` roots;
//! 3. [`resolve_symbols_with`] with [`CoffRules`] and [`ComdatHook`], which
//!    claims COMDAT groups before each round's symbols are inserted;
//! 4. `--alternatename` and weak-external aliases, then common symbols;
//!    With `--gc-sections`, [`super::gc`] then drops the sections nothing
//!    needs;
//! 5. [`super::layout`]: output sections, grouped-section ordering,
//!    RVAs and file offsets;
//! 6. [`super::defined`]: the symbols MinGW's C runtime expects;
//! 7. [`super::write`](mod@super::write): relocations, base relocations and the image.
//!
//! Base relocations are found while relocating, so `.reloc` is sized in a
//! second layout pass. It is the last section, so no address moves and the
//! pass converges immediately.

#![deny(clippy::arithmetic_side_effects)]

use hashbrown::HashMap;

use crate::args::{FunctionPad, LinkOptions, OutputKind, StripMode};
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::error::{Error, Result};
use crate::ids::{FileId, SymbolId};
use crate::input::FileTable;
use crate::symbols::{
    DefinitionKind, ResolveFile, SymbolFlags, SymbolName, SymbolTable, SymbolUse,
    resolve_symbols_with,
};

use super::arm64::Thunks;
use super::defined;
use super::delay;
use super::directives::{Directives, ExportRequest};
use super::ec;
use super::edata;
use super::gc;
use super::guard;
use super::icf;
use super::implib;
use super::inputs::{self, CoffInput, InternalNames};
use super::layout::{self, CommonSymbol, LayoutInput};
use super::object::GlobalKind;
use super::options::AutoImport;
use super::options::PeOptions;
use super::read::consts::{
    IMAGE_SCN_MEM_WRITE, IMAGE_SUBSYSTEM_WINDOWS_CUI, IMAGE_SUBSYSTEM_WINDOWS_GUI,
    IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY,
};
use super::reloc::{self, Addresses, Value};
use super::resolve::{CoffRules, ComdatHook};
use super::safeseh;
use super::script::{self, Prepared, ScriptInput};
use super::write::{self, WriteInput};

/// Largest alignment a common symbol gets without `-aligncomm:`.
const MAX_COMMON_ALIGN: u32 = 16;

/// How many times the image is laid out before the driver gives up on the
/// generated sizes and thunks settling. lld allows ten thunk passes.
const MAX_LAYOUT_PASSES: u32 = 12;

/// How many times an ARM64EC link resolves its symbols. Archive members it
/// finds it needs may bring others, but few links take more than three.
const MAX_EC_ATTEMPTS: u32 = 10;

/// Links a PE/COFF output described by `options`.
///
/// Called by [`crate::link`] when the target's format is
/// [`BinaryFormat::Pe`](crate::BinaryFormat::Pe).
///
/// # Errors
///
/// Returns [`Error::Unimplemented`] for options a later milestone covers,
/// [`Error::Reported`] when errors were reported to `diagnostics`, and any
/// I/O or parse error.
pub(crate) fn link(options: &LinkOptions, diagnostics: &dyn DiagnosticSink) -> Result<()> {
    let pe = PeOptions::from_link_options(options);
    link_with(options, &pe, diagnostics)
}

/// Links with explicit PE options.
///
/// [`crate::link`] derives the [`PeOptions`] from [`LinkOptions::pe`].
/// This entry point also takes backend settings such as the import
/// library's DLL name.
///
/// # Errors
///
/// As for [`crate::link`].
pub fn link_with(
    options: &LinkOptions,
    pe: &PeOptions,
    diagnostics: &dyn DiagnosticSink,
) -> Result<()> {
    options.with_inputs(|options| link_command(options, pe, diagnostics))
}

fn link_command(
    options: &LinkOptions,
    pe: &PeOptions,
    diagnostics: &dyn DiagnosticSink,
) -> Result<()> {
    check_supported(options, pe)?;
    // `--enable-auto-image-base` picks a DLL's base from its output name.
    let based;
    let pe = match pe.auto_dll_image_base(&options.output_path()) {
        Some(base) => {
            based = PeOptions {
                image_base: Some(base),
                ..pe.clone()
            };
            &based
        }
        None => pe,
    };
    pe.validate()?;
    // The scripts' commands come before everything else: they set the entry
    // point, add search directories and inputs, and may name the format.
    let prepared = script::prepare(options, pe.target())?;
    let options = prepared.options();
    let timer = crate::output::timing::Timer::new(options);
    check_supported(options, pe)?;
    let relocatable = options.kind == OutputKind::Relocatable;
    if relocatable && prepared.script().is_some() {
        return Err(Error::Unimplemented(
            "-r with a linker script for PE/COFF".into(),
        ));
    }
    if pe.target().is_ec() && prepared.script().is_some() {
        return Err(Error::Unimplemented(
            "linker scripts for ARM64EC and ARM64X images for PE/COFF".into(),
        ));
    }

    // A first pass reads the `.drectve` sections of the objects on the
    // command line: they may add `-defaultlib:` inputs and `-include:` roots,
    // both of which change what resolution must find.
    let prescan = {
        let empty = InternalNames::default();
        let table = FileTable::for_link(options);
        // The link below reports the warnings this pass would repeat —
        // unless this pass is where the link stops, and they are all there is.
        let quiet = crate::diag::Collect::new();
        let scan = match inputs::collect(options, &table, &empty, pe, &quiet) {
            Ok(scan) => scan,
            Err(error) => {
                for warning in quiet.take_sorted() {
                    diagnostics.emit(warning);
                }
                return Err(error);
            }
        };
        let mut directives = Halves::default();
        let mut files = scan.files;
        for file in &mut files {
            if file.live_at_start {
                crate::symbols::ResolveFile::load(file)?;
                directives.add_from(file)?;
            }
        }
        directives
    };
    // An object may name the entry point, a C name as in `link.exe`'s
    // option of that name; `-e` and a script's `ENTRY` go first.
    let named;
    let options = match prescan.entry.as_deref().map(std::str::from_utf8) {
        Some(Ok(entry)) if options.entry.is_none() => {
            let symbol = pe.names().decorate(entry.as_bytes());
            named = LinkOptions {
                entry: Some(String::from_utf8_lossy(&symbol).into_owned()),
                ..options.clone()
            };
            &named
        }
        Some(Err(_)) if options.entry.is_none() => {
            return Err(Error::Unimplemented(
                "an entry point whose name is not UTF-8 for PE/COFF".into(),
            ));
        }
        _ => options,
    };
    let entry_root = entry_symbol(options, pe);
    // An entry point that is a number needs no symbol.
    let need_entry = !relocatable || (options.gc_sections && options.entry.is_some());
    let entry_reference = (need_entry && entry_address(options).is_none()).then_some(&*entry_root);
    let mut internal = InternalNames::new(options, entry_reference);
    internal.wrap = wrap_names(&options.wrap, pe.names());
    let ec = pe.target().is_ec();
    if ec && let Some(mangled) = entry_reference.and_then(ec::mangle::mangle) {
        internal.push(&mangled);
        internal.aliases.push((entry_root.clone(), mangled));
    }
    if pe.target().is_hybrid() && entry_reference.is_some() {
        internal.push_for(&entry_root, true);
    }
    for name in &prescan.ec.includes {
        internal.push(name);
    }
    for name in &prescan.native.includes {
        internal.push_for(name, true);
    }
    for (name, use_) in prepared.internal_names() {
        if !internal.names.iter().any(|(known, _)| *known == name) {
            internal.names.push((name, use_));
        }
    }
    // The directives go into the output of `-r`, for the final link.
    let no_libraries = pe.no_default_lib || relocatable;
    let extra_libraries = prescan.libraries().wanted_libraries(no_libraries);
    let options = if extra_libraries.is_empty() {
        options.clone()
    } else {
        with_libraries(options, &extra_libraries)
    };
    let options = &options;

    // MinGW auto-import may need `__imp_` symbols that nothing referred to,
    // so their import library members were never extracted. The first
    // attempt finds them; the second links with them as roots.
    // An ARM64EC image also needs thunks that depend on the symbols, which
    // the next attempt has as inputs.
    let attempts = if ec { MAX_EC_ATTEMPTS } else { 2 };
    for attempt in 0..attempts {
        let table = FileTable::for_link(options);
        let trace = options.trace && attempt == 0;
        let extra = link_once(
            options,
            pe,
            diagnostics,
            &table,
            &internal,
            &prepared,
            trace,
            &timer,
        )?;
        if extra.is_empty() {
            return Ok(());
        }
        if attempt.saturating_add(1) == attempts {
            return Err(Error::Internal(format!(
                "the inputs did not settle after {attempts} resolution passes"
            )));
        }
        for (name, native) in &extra.roots {
            internal.push_for(name, *native);
        }
        if let Some(uses) = extra.uses {
            internal.uses = uses;
        }
        for (name, bytes) in extra.objects {
            internal.objects.push((name, bytes.into()));
        }
        internal.thunk_targets.extend(extra.thunk_targets);
    }
    Ok(())
}

/// The `.drectve` directives of the inputs. The native inputs of an ARM64X
/// link are apart: their names are in another namespace.
#[derive(Debug, Default)]
struct Halves {
    ec: Directives,
    native: Directives,
    /// The last `-entry:`, which is for both.
    entry: Option<Vec<u8>>,
}

impl Halves {
    fn add_from(&mut self, file: &CoffInput<'_>) -> Result<()> {
        let half = if file.native {
            &mut self.native
        } else {
            &mut self.ec
        };
        half.add_from(file)?;
        if let Some(entry) = half.entry.take() {
            self.entry = Some(entry);
        }
        Ok(())
    }

    /// What both ask for of libraries.
    fn libraries(&self) -> Directives {
        let mut all = Directives {
            default_libs: self.ec.default_libs.clone(),
            no_default_libs: self.ec.no_default_libs.clone(),
            no_default_lib: self.ec.no_default_lib || self.native.no_default_lib,
            ..Directives::default()
        };
        for name in &self.native.default_libs {
            if !all.default_libs.contains(name) {
                all.default_libs.push(name.clone());
            }
        }
        all.no_default_libs
            .extend(self.native.no_default_libs.iter().cloned());
        all
    }
}

/// One resolution and link attempt.
///
/// Returns what another attempt must have besides: the `__imp_` symbols
/// auto-import needs, as roots, and what [`ec::missing`] finds. It is empty
/// when the image was written.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn link_once<'a>(
    options: &LinkOptions,
    pe: &PeOptions,
    diagnostics: &dyn DiagnosticSink,
    table: &'a FileTable,
    internal: &'a InternalNames,
    prepared: &Prepared,
    trace: bool,
    timer: &crate::output::timing::Timer<'_>,
) -> Result<ec::Extras> {
    let complete = |output: crate::output::OutputFile| -> Result<()> {
        timer.stage("write");
        timer.write()?;
        crate::output::reproduce::write(options)?;
        let finished = output.finish()?;
        options.report_output(finished.stats().bytes);
        Ok(())
    };
    let mut inputs = inputs::collect(options, table, internal, pe, diagnostics)?;
    timer.stage("inputs");
    if trace {
        crate::output::depfile::trace(options, table);
    }
    // Delay dependencies until resolution and generation have settled.
    // A retry may use a different set of inputs.
    let dependencies = || -> Result<()> {
        crate::diag::check_errors(options, diagnostics)?;
        crate::output::archive::write(options, table)?;
        let definitions = pe
            .def_file
            .iter()
            .chain(&pe.native_def)
            .filter(|_| options.kind != OutputKind::Relocatable);
        let named = prepared.files().iter().chain(definitions);
        if let Some(deps) =
            crate::output::depfile::DependencyFile::from_paths(options, named, table)
        {
            deps.write()?;
        }
        Ok(())
    };
    let files = &mut inputs.files;
    let globs = crate::script::PatternSet::files(&options.undefined_glob);
    if !options.undefined_glob.is_empty() {
        let names = crate::symbols::resolve::matching_lazy_names(files, |name| globs.matches(name));
        if let Some(internal) = files.first_mut().map(|file| &mut file.internal) {
            for name in names {
                internal.names.push(name);
                internal.uses.push(SymbolUse::Reference { weak: false });
            }
        }
    }

    let rules = CoffRules {
        allow_multiple_definition: options.allow_multiple_definition,
    };
    let mut symbols = SymbolTable::new();
    let mut hook = ComdatHook::new(options.timing.clone());
    let resolution = resolve_symbols_with(&mut symbols, &rules, files, &mut hook)?;
    crate::output::archive::record(options, table, files, &symbols, &resolution, |input| {
        input.file
    });
    timer.stage("resolution");
    let mut glob_roots = Vec::new();
    if options.gc_sections && !options.undefined_glob.is_empty() {
        glob_roots.extend(symbols.ids().filter(|&id| {
            symbols.definition_kind(id) == DefinitionKind::Regular
                && globs.matches(symbols.name(id).bytes())
        }));
    }
    if options.strip == StripMode::Lines {
        return Err(Error::Option(
            "--strip-debug-non-line requires ELF output".into(),
        ));
    }
    if options.strip != StripMode::None {
        for file in files.iter_mut() {
            file.strip_debug(options.strip);
        }
    }
    let files = &inputs.files;
    options.check_cancelled()?;

    let mut errors = super::resolve::report_conflicts(&hook.table.conflicts, files, diagnostics);
    errors = errors.saturating_add(report_duplicates(&resolution, files, options, diagnostics));

    // `.drectve` directives from every live file: exports, aligncomm and
    // alternate names.
    let mut directives = Halves::default();
    for file in files {
        directives.add_from(file)?;
    }
    if options.kind == OutputKind::Relocatable {
        for name in &options.require_defined {
            let defined = symbols
                .lookup(&SymbolName::new(name.as_bytes()))
                .is_some_and(|id| {
                    !matches!(
                        symbols.definition_kind(id),
                        DefinitionKind::Undefined | DefinitionKind::Lazy
                    )
                });
            if !defined {
                diagnostics.emit(Diagnostic::error(format!(
                    "required symbol '{name}' is not defined"
                )));
                errors = errors.saturating_add(1);
            }
        }
        if errors > 0 && !options.noinhibit_exec {
            return Err(Error::Reported { errors });
        }
        trace_symbols(files, &resolution, options, diagnostics);
        let aliases = if options.gc_sections || options.print_dependencies {
            alias_table(&symbols, files, &resolution, &directives.ec)
        } else {
            HashMap::default()
        };
        if options.print_dependencies {
            super::map::print_dependencies(files, &symbols, &resolution, &aliases, options);
        }
        let gc = if options.gc_sections {
            // Directives are copied for the final link. Keep their targets
            // even if no code in this partial link refers to them yet.
            let mut roots: Vec<_> = directives
                .ec
                .includes
                .iter()
                .map(|name| (name.clone(), false))
                .collect();
            if !directives.ec.exports.is_empty() {
                let exports = edata::plan(
                    &directives.ec.exports,
                    &symbols,
                    files,
                    &resolution,
                    pe,
                    b"",
                    (false, false),
                    diagnostics,
                );
                roots.extend(
                    exports
                        .entries
                        .into_iter()
                        .filter_map(|e| e.symbol.map(|name| (name, false))),
                );
            }
            let request = gc::Request {
                symbols: &symbols,
                files,
                resolution: &resolution,
                aliases: &aliases,
                x64_imports: &HashMap::default(),
                hybrid: &ec::HybridMap::default(),
                roots: &roots,
                verdicts: &HashMap::default(),
            };
            if !request.has_root(options, &glob_roots) {
                return Err(Error::Option(
                    "--gc-sections requires a defined symbol root specified by -e or -u".into(),
                ));
            }
            let outcome = gc::mark_with_reasons(
                &request,
                &options.why_live,
                &glob_roots,
                internal.optional.clone(),
            );
            gc::sweep(
                &mut inputs.files,
                &outcome,
                options.print_gc_sections,
                diagnostics,
            );
            timer.stage("garbage collection");
            Some(outcome)
        } else {
            None
        };
        let files = &inputs.files;
        let commons = if options.define_common {
            let directives = [&directives.ec, &directives.native];
            allocate_commons(&symbols, files, &resolution, directives)
        } else {
            Vec::new()
        };
        dependencies()?;
        let output = super::relocatable::write_after_gc(
            &super::relocatable::Request {
                files,
                symbols: &symbols,
                resolution: &resolution,
                commons: &commons,
                options,
                machine: pe.target(),
            },
            gc.as_ref(),
        )?;
        complete(output)?;
        return Ok(ec::Extras::default());
    }
    let Halves {
        ec: directives,
        native: native_directives,
        ..
    } = directives;
    let is_ec = pe.target().is_ec();
    let is_hybrid = pe.target().is_hybrid();
    // The exports of an ARM64X image's native half; those the command line
    // and the `.def` file name are the ARM64EC half's.
    let mut native_requests = native_directives.exports.clone();
    if is_hybrid && let Some(path) = &pe.native_def {
        native_requests.extend(def_exports(options, path)?);
    }
    let mut requests = directives.exports.clone();
    if is_ec {
        requests.extend(command_line_exports(pe, &crate::diag::Collect::new()));
        if let Some(path) = &pe.def_file {
            requests.extend(def_exports(options, path)?);
        }
    }
    let ec_aliases = if is_ec {
        ec::aliases(
            &symbols,
            files,
            &resolution,
            &directives,
            &native_directives,
            &requests,
            internal,
        )
    } else {
        ec::Aliases::default()
    };
    let view = ec::View {
        symbols: &symbols,
        files,
        resolution: &resolution,
        aliases: &ec_aliases,
        native: false,
    };
    let native_view = ec::View {
        native: true,
        ..view
    };
    if is_ec {
        ec::check_import_tables(&view)?;
        let quiet = crate::diag::Collect::new();
        let plan = |requests: &[ExportRequest], others: &[ExportRequest], native: bool| {
            let half = (native, !others.is_empty());
            edata::plan(
                requests,
                &symbols,
                files,
                &resolution,
                pe,
                b"",
                half,
                &quiet,
            )
        };
        let exports = plan(&requests, &native_requests, false);
        let entry = options
            .entry
            .clone()
            .map_or_else(|| entry_symbol(options, pe), String::into_bytes);
        let mut extras = ec::missing(
            &view,
            internal,
            &directives,
            &requests,
            &exports,
            Some(&entry),
        )?;
        if is_hybrid {
            extras.append(ec::missing(
                &native_view,
                internal,
                &native_directives,
                &native_requests,
                &plan(&native_requests, &requests, true),
                Some(&entry),
            )?);
        }
        if !extras.is_empty() {
            return Ok(extras);
        }
        requests.clone_from(&directives.exports);
    }
    let mut aliases = if is_ec {
        // A fallback that leads nowhere is none: auto-import may still
        // find the symbol.
        let mut map = ec_aliases.map.clone();
        map.retain(|&id, _| !ec_aliases.anti.contains(&id) || view.resolve(id).is_some());
        map
    } else {
        alias_table(&symbols, files, &resolution, &directives)
    };
    // GNU ld's stdcall fixup binds `_foo@8` to `_foo` and back on i386,
    // before auto-import looks at what is left.
    let fixups = stdcall_fixups(&symbols, pe, &mut aliases);
    // Auto-import must be decided before undefined symbols are reported: it
    // is what binds a reference to a DLL's data that was compiled without
    // `__declspec(dllimport)`.
    let auto_imported = if pe.auto_import == AutoImport::Enabled {
        let pending = pending_auto_imports(&symbols, &aliases);
        if !pending.is_empty() {
            return Ok(ec::Extras {
                roots: pending,
                ..ec::Extras::default()
            });
        }
        auto_import_table(&symbols, &mut aliases)
    } else {
        HashMap::default()
    };
    if is_hybrid {
        // The order of the entries in the import tables is that of who uses
        // them.
        let uses = ec::hybrid::uses(files, &resolution, &internal.uses);
        if uses != internal.uses {
            return Ok(ec::Extras {
                uses: Some(uses),
                ..ec::Extras::default()
            });
        }
    }
    if pe.enable_stdcall_fixup.is_none() {
        let mut warned = false;
        for (from, to) in &fixups {
            edata::warn_fixup(from, to, &mut warned, diagnostics);
        }
    }
    // A relocation in a discarded function cannot require a definition.
    // Check immediately on links without GC, otherwise use the set of
    // symbols reached by the marker before dropping any sections.
    let unresolved = |gc: Option<&gc::Outcome>| {
        if is_ec {
            let names = linker_defined(prepared.script());
            let defined = |name: &SymbolName<'_>| {
                names.contains(&name.bytes())
                    || symbols.lookup(name).is_some_and(|id| {
                        auto_imported.contains_key(&id)
                            || gc.is_some_and(|outcome| !outcome.referenced(id))
                    })
            };
            ec::report_undefined(
                &view,
                internal,
                &defined,
                is_hybrid,
                options.demangle,
                diagnostics,
            )
        } else {
            report_undefined(
                internal,
                &symbols,
                &resolution,
                &aliases,
                files,
                options,
                prepared.script(),
                gc,
                diagnostics,
            )
        }
    };
    if !options.gc_sections {
        errors = errors.saturating_add(unresolved(None));
        if errors > 0 && !options.noinhibit_exec {
            return Err(Error::Reported { errors });
        }
    }
    let (hybrid, hybrid_errors) = if is_ec {
        ec::hybrid_map(&view, diagnostics)
    } else {
        (ec::HybridMap::default(), 0)
    };
    errors = errors.saturating_add(hybrid_errors);
    if errors > 0 && !options.noinhibit_exec {
        return Err(Error::Reported { errors });
    }

    if options.print_dependencies {
        super::map::print_dependencies(files, &symbols, &resolution, &aliases, options);
    }
    warn_delayed(pe, files, &resolution, diagnostics);
    trace_symbols(files, &resolution, options, diagnostics);
    let commons = allocate_commons(
        &symbols,
        files,
        &resolution,
        [&directives, &native_directives],
    );
    let seh = safeseh::plan(pe, &symbols, files, &resolution)?;
    let emit_relocs = pe.dynamicbase && !pe.disable_reloc_section;
    let output_path = options.output_path();

    // Exports: a `.def` file, `-export:` directives and the command line,
    // or everything a DLL defines.
    requests.extend(command_line_exports(pe, diagnostics));
    if let Some(path) = &pe.def_file {
        requests.extend(def_exports(options, path)?);
    }
    let dll_name = pe
        .implib_dll_name
        .clone()
        .unwrap_or_else(|| edata::default_dll_name(&output_path));
    let mut exports = edata::plan(
        &requests,
        &symbols,
        files,
        &resolution,
        pe,
        &dll_name,
        (false, !native_requests.is_empty()),
        diagnostics,
    );
    let mut native_exports = is_hybrid.then(|| {
        edata::plan(
            &native_requests,
            &symbols,
            files,
            &resolution,
            pe,
            &dll_name,
            (true, !requests.is_empty()),
            diagnostics,
        )
    });
    let mut x64_imports = HashMap::default();
    if is_ec {
        view.bind_exports(&mut exports);
        if let Some(exports) = &mut native_exports {
            native_view.bind_exports(exports);
        }
        x64_imports = ec::x64_imports(&symbols);
    }
    if options.gc_sections {
        let mut entries: Vec<(Vec<u8>, bool)> = Vec::new();
        for name in entry_names(options, pe, pe.subsystem) {
            if is_ec {
                entries.push((view.entry(&name), false));
            }
            if is_hybrid {
                entries.push((name.clone(), true));
            }
            entries.push((name, false));
        }
        let exported = |exports: &edata::Exports, native: bool| {
            let names = exports.entries.iter().filter_map(|e| e.symbol.clone());
            names.map(|name| (name, native)).collect::<Vec<_>>()
        };
        let mut roots = entries.clone();
        roots.extend(exported(&exports, false));
        if let Some(exports) = &native_exports {
            roots.extend(exported(exports, true));
        }
        for (directives, native) in [(&directives, false), (&native_directives, true)] {
            roots.extend(
                directives
                    .includes
                    .iter()
                    .map(|name| (name.clone(), native)),
            );
        }
        for name in gc::structures(pe.names()) {
            roots.push((name.clone(), false));
            roots.push((name, true));
        }
        if is_ec {
            // The native code's metadata, and the function a native process
            // starts at in the other half.
            roots.push((b"__chpe_metadata".to_vec(), false));
            if let Some(id) = view.find_function(&entry_symbol(options, pe)) {
                roots.push((symbols.name(id).bytes().to_vec(), false));
            }
        }
        let verdicts = match prepared.script() {
            Some(script) => script::place::verdicts(files, script, options.orphan_handling),
            None => HashMap::default(),
        };
        let request = gc::Request {
            symbols: &symbols,
            files,
            resolution: &resolution,
            aliases: &aliases,
            x64_imports: &x64_imports,
            hybrid: &hybrid,
            roots: &roots,
            verdicts: &verdicts,
        };
        // An executable without its entry point starts at the first code
        // there is, whichever that may be: then all of it stays.
        let outcome = (pe.dll || gc::is_any_defined(&request, &entries)).then(|| {
            gc::mark_with_reasons(
                &request,
                &options.why_live,
                &glob_roots,
                internal.optional.clone(),
            )
        });
        errors = errors.saturating_add(unresolved(outcome.as_ref()));
        if errors > 0 && !options.noinhibit_exec {
            return Err(Error::Reported { errors });
        }
        if let Some(outcome) = outcome {
            gc::sweep(
                &mut inputs.files,
                &outcome,
                options.print_gc_sections,
                diagnostics,
            );
        }
        timer.stage("garbage collection");
    }
    let icf_mode = match options.icf {
        crate::args::IcfMode::Safe => Some(crate::passes::IcfMode::Safe),
        crate::args::IcfMode::All => Some(crate::passes::IcfMode::All),
        _ => None,
    };
    if let Some(mode) = icf_mode {
        let request = icf::Request {
            symbols: &symbols,
            resolution: &resolution,
            aliases: &aliases,
            auto_imported: &auto_imported,
            exports: &exports,
            places: &match prepared.script() {
                Some(script) => script::place::places(&inputs.files, script),
                None => HashMap::default(),
            },
            names: pe.names(),
            mode,
        };
        icf::fold(
            &mut inputs.files,
            &request,
            options.print_icf_sections,
            diagnostics,
        )?;
    }
    let guarded = if is_ec {
        guard::Plan::default()
    } else {
        let request = guard::Request {
            symbols: &symbols,
            resolution: &resolution,
            aliases: &aliases,
            exports: &exports,
            entries: &entry_names(options, pe, pe.subsystem),
        };
        guard::plan(pe, &mut inputs.files, &request)
    };
    let files = &inputs.files;
    let view = ec::View {
        symbols: &symbols,
        files,
        resolution: &resolution,
        aliases: &ec_aliases,
        native: false,
    };
    let native_view = ec::View {
        native: true,
        ..view
    };
    let export_sizes = match &native_exports {
        Some(native) => ec::hybrid::export_tables(&exports, native),
        None => (exports.size(), 0),
    };
    let export_size = export_sizes.0.saturating_add(export_sizes.1);
    let mut reservation = None;
    let mut export_thunks = Vec::new();
    if is_ec {
        export_thunks = ec::export_thunks(&view, internal);
        reservation = Some(ec::Reservation::new(&hybrid, &export_thunks));
        let warn = |text: &str| diagnostics.emit(Diagnostic::warning(text.to_owned()));
        if is_hybrid && native_view.find(b"_load_config_used").is_none() {
            warn("native version of '_load_config_used' is missing for ARM64X target");
        }
        if view.find(b"_load_config_used").is_none() {
            warn("EC version of '_load_config_used' is missing");
        } else if is_hybrid && view.find(b"__chpe_metadata").is_none() {
            warn("'__chpe_metadata' is missing for ARM64X target");
        }
    }

    timer.stage("scan");
    // Lay out, relocate, then lay out again with the real `.reloc` and
    // pseudo-relocation sizes, and with the ARM64 range-extension thunks the
    // relocation pass asked for. The two sizes only grow the end of a
    // section, so they settle in two rounds; thunks move code, and may push
    // another branch out of range, so they take as many rounds as it takes
    // for no branch to ask for a new one.
    let mut reloc_size = 0u32;
    let mut pseudo_size = 0u32;
    let mut native_pseudo_size = 0u32;
    let mut fixup_size = 0u32;
    let mut thunks = Thunks::default();
    let function_pad = layout::FunctionPadding::new(pe, files)?;
    let mut attempt = 0u32;
    loop {
        options.check_cancelled()?;
        let mut synthetic: Vec<(Vec<u8>, u32, u32)> = Vec::new();
        if export_size > 0 {
            synthetic.push((b".edata".to_vec(), export_size, 4));
        }
        if is_ec {
            let size = ec::redirection_size(export_thunks.len());
            synthetic.push((ec::REDIRECTION_SECTION.to_vec(), size, 4));
        }
        if emit_relocs && reloc_size > 0 {
            let size = reloc_size.saturating_add(fixup_size);
            synthetic.push((b".reloc".to_vec(), size, 4));
        }
        let request = LayoutInput {
            files,
            options: pe,
            commons: &commons,
            synthetic: &synthetic,
            pseudo_reloc_size: pseudo_size,
            native_pseudo_reloc_size: native_pseudo_size,
            thunks: &thunks,
            // The Control Flow Guard tables follow the SafeSEH table.
            safe_seh_size: seh.reserved_size().saturating_add(guarded.reserved_size()),
            function_pad: function_pad.as_ref(),
            ec: reservation.as_ref(),
        };
        let mut plan = match prepared.script() {
            Some(script) => script::layout(
                &request,
                &ScriptInput {
                    script,
                    link: options,
                    symbols: &symbols,
                    resolution: &resolution,
                },
            )?,
            None => layout::layout(&request)?,
        };
        if icf_mode.is_some() {
            icf::redirect(files, &mut plan);
        }
        if delay::writes_to_idata(files, &resolution) {
            let idata = plan.sections.iter_mut();
            for section in idata.filter(|section| section.name == b".idata") {
                section.characteristics |= IMAGE_SCN_MEM_WRITE;
            }
        }
        let mut linker = defined::option_values(pe, &symbols, false);
        linker.extend(match &plan.script {
            Some(outcome) => defined::script_values(outcome, &symbols),
            None => defined::values(&plan, &symbols, pe.section_alignment, false),
        });
        if is_hybrid {
            linker.extend(defined::option_values(pe, &symbols, true));
            linker.extend(defined::values(&plan, &symbols, pe.section_alignment, true));
        }
        let mut addresses = Addresses {
            files,
            symbols: &symbols,
            resolution: &resolution,
            layout: &plan,
            image_base: pe.effective_image_base(),
            linker,
            commons: common_values(&plan, &commons),
            aliases: aliases.clone(),
            auto_imported: auto_imported.clone(),
            anti: ec_aliases.anti.clone(),
            x64_imports: x64_imports.clone(),
        };
        if is_ec {
            let values = ec::symbol_values(&plan, files, &symbols, export_thunks.len());
            addresses.linker.extend(values);
            let values = ec::exit_values(&addresses, &hybrid);
            addresses.linker.extend(values);
            // For a native process, the entry point of the other half.
            if is_hybrid
                && let Some(id) = symbols.lookup(&SymbolName::new(b"__arm64x_native_entrypoint"))
                && let Some(value) = view
                    .find_function(&entry_symbol(options, pe))
                    .and_then(|entry| addresses.value(entry))
            {
                addresses.linker.insert(id, value);
            }
        }
        // The SafeSEH table's symbols must be known before relocating the
        // load configuration that refers to them.
        let seh_table = match &seh {
            safeseh::Plan::Nothing => None,
            safeseh::Plan::Zero => {
                addresses
                    .linker
                    .extend(safeseh::symbol_values(&symbols, None, 0));
                None
            }
            safeseh::Plan::Table(handlers) => {
                let rvas = safeseh::handler_rvas(&addresses, handlers);
                let at = plan.markers.iter().find_map(|&(marker, section, offset)| {
                    (marker == layout::Marker::SafeSehTable).then_some((section, offset))
                });
                let table = at.and_then(|(section, offset)| {
                    Some(Value::Address {
                        rva: plan
                            .sections
                            .get(section as usize)?
                            .rva
                            .wrapping_add(offset),
                        section,
                    })
                });
                addresses
                    .linker
                    .extend(safeseh::symbol_values(&symbols, table, rvas.len()));
                at.map(|(section, offset)| (section, offset, safeseh::encode(&rvas)))
            }
        };
        let guard_at = plan.markers.iter().find_map(|&(marker, section, offset)| {
            (marker == layout::Marker::SafeSehTable)
                .then_some((section, offset.saturating_add(seh.reserved_size())))
        });
        let guard_place = guard_at.and_then(|(section, offset)| {
            let rva = plan.sections.get(section as usize)?.rva;
            Some((rva.wrapping_add(offset), section))
        });
        let mut guard_bytes = Vec::new();
        if !is_ec {
            let (bytes, values) = guarded.render(&addresses, pe.names(), guard_place);
            guard_bytes = bytes;
            addresses.linker.extend(values);
        }
        let mut generated: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        // Export problems are reported once, from the final pass.
        let export_diagnostics = crate::diag::Collect::new();
        if export_size > 0
            && let Some((_, rva, _)) = plan.generated(b".edata")
        {
            let mut tables = exports.render(&addresses, rva, &export_diagnostics);
            if let Some(native) = &native_exports {
                tables.resize(export_sizes.0 as usize, 0);
                let rva = rva.wrapping_add(export_sizes.0);
                tables.extend(native.render(&addresses, rva, &export_diagnostics));
            }
            generated.push((b".edata".to_vec(), tables));
        }
        let mut code_map_size = 0;
        if is_ec {
            let tables = ec::tables(&addresses, &export_thunks);
            code_map_size = u32::try_from(tables.code_map.len()).unwrap_or(u32::MAX);
            generated.push((ec::CODE_MAP.to_vec(), tables.code_map));
            generated.push((ec::CODE_RANGES.to_vec(), tables.code_ranges));
            generated.push((ec::REDIRECTION_SECTION.to_vec(), tables.redirection));
        }
        let (mut contents, mut applied) = write::render(&addresses, &generated, &hybrid.entries);
        let half = |contents: &[Vec<u8>], native: bool, diagnostics: &dyn DiagnosticSink| {
            let subsystem = subsystem(&addresses, pe);
            let entry_name = |name: &[u8]| match is_ec && !native {
                true => view.entry(name),
                false => name.to_vec(),
            };
            let entry = entry_rva(
                &addresses,
                options,
                pe,
                subsystem,
                &entry_name,
                native,
                diagnostics,
            );
            let mut directories = write::section_directories(files, &plan);
            if is_hybrid {
                let other = ec::hybrid::native_directories(
                    &plan,
                    export_sizes,
                    reloc_size,
                    &mut directories,
                );
                if native {
                    directories = other;
                }
            }
            write::symbol_directories(&addresses, pe, native, &mut directories);
            write::load_config_size(&plan, pe, subsystem, contents, &mut directories);
            ec::hybrid::Half { entry, directories }
        };
        // Completes the native image, and finds what the other has instead.
        let finish = |contents: &mut [Vec<u8>], applied: &mut reloc::Applied| {
            if !is_hybrid {
                return Vec::new();
            }
            let quiet = crate::diag::Collect::new();
            let native = half(contents, true, &quiet);
            let ec = half(contents, false, &quiet);
            ec::hybrid::encode(&ec::hybrid::finish(
                &addresses,
                contents,
                (&native, &ec),
                reloc_size,
                &mut applied.base_relocs,
                &mut applied.warnings,
            ))
        };
        let mut fixups = finish(&mut contents, &mut applied);
        // The loader never maps the debugging sections, so their addresses
        // are not rebased (GNU ld writes none for them).
        let loaded: Vec<reloc::BaseReloc> = applied
            .base_relocs
            .iter()
            .copied()
            .filter(|site| {
                !plan.sections.iter().any(|section| {
                    layout::is_debug_section(&section.name)
                        && site.rva >= section.rva
                        && site.rva.wrapping_sub(section.rva) < section.virtual_size
                })
            })
            .collect();
        let mut encoded = if emit_relocs {
            reloc::encode_base_relocs(&loaded)
        } else {
            Vec::new()
        };
        let pseudo = reloc::encode_pseudo_relocs(&applied.pseudo_relocs);
        let native_pseudo = reloc::encode_pseudo_relocs(&applied.native_pseudo_relocs);
        let wanted = u32::try_from(encoded.len()).unwrap_or(u32::MAX);
        let wanted_pseudo = u32::try_from(pseudo.len()).unwrap_or(u32::MAX);
        let wanted_native_pseudo = u32::try_from(native_pseudo.len()).unwrap_or(u32::MAX);
        let wanted_fixups = u32::try_from(fixups.len()).unwrap_or(u32::MAX);
        attempt = attempt.saturating_add(1);
        let more_thunks = thunks.add(&applied.thunk_requests);
        let map_grew = reservation
            .as_ref()
            .is_some_and(|ec| ec.code_map != code_map_size);
        if (emit_relocs && wanted != reloc_size)
            || wanted_pseudo != pseudo_size
            || wanted_native_pseudo != native_pseudo_size
            || wanted_fixups != fixup_size
            || more_thunks
            || map_grew
        {
            if attempt > MAX_LAYOUT_PASSES {
                return Err(Error::Internal(
                    "the generated section sizes did not converge".into(),
                ));
            }
            reloc_size = wanted;
            pseudo_size = wanted_pseudo;
            native_pseudo_size = wanted_native_pseudo;
            fixup_size = wanted_fixups;
            if let Some(ec) = &mut reservation {
                ec.code_map = code_map_size;
            }
            continue;
        }

        // Of all the layouts, only this one counts for what is wrong with
        // the script.
        if let Some(outcome) = &plan.script {
            for warning in &outcome.warnings {
                diagnostics.emit(Diagnostic::warning(warning.clone()));
            }
            for error in &outcome.errors {
                diagnostics.emit(Diagnostic::error(error.to_string()));
            }
            let errors = outcome.errors.len();
            if errors > 0 && !options.noinhibit_exec {
                return Err(Error::Reported { errors });
            }
        }
        for warning in &applied.warnings {
            diagnostics.emit(warning.clone());
        }
        for diagnostic in export_diagnostics.take_sorted() {
            diagnostics.emit(diagnostic);
        }
        let errors = write::report(&applied.errors, diagnostics);
        if errors > 0 && !options.noinhibit_exec {
            return Err(Error::Reported { errors });
        }
        let has_relocs = !encoded.is_empty();
        encoded.append(&mut fixups);
        generated.push((b".reloc".to_vec(), encoded));
        let mut contents = if has_relocs {
            let (mut contents, mut applied) =
                write::render(&addresses, &generated, &hybrid.entries);
            finish(&mut contents, &mut applied);
            contents
        } else {
            contents
        };
        // The pseudo-relocation list sits inside `.rdata`, between the
        // bounds `__RUNTIME_PSEUDO_RELOC_LIST__` names.
        for (pseudo, native) in [(&pseudo, false), (&native_pseudo, true)] {
            if !pseudo.is_empty()
                && let Some((section, offset)) = plan.place(layout::Marker::PseudoStart, native)
                && let Some(bytes) = contents.get_mut(section as usize)
            {
                let start = offset as usize;
                let end = start.saturating_add(pseudo.len());
                if let Some(slot) = bytes.get_mut(start..end) {
                    slot.copy_from_slice(pseudo);
                }
            }
        }

        if let Some((section, offset)) = guard_at
            && let Some(data) = contents.get_mut(section as usize)
        {
            let start = offset as usize;
            if let Some(slot) = data.get_mut(start..start.saturating_add(guard_bytes.len())) {
                slot.copy_from_slice(&guard_bytes);
            }
        }
        if pe.guard_cf
            && addresses
                .by_name(&pe.names().decorate(b"_load_config_used"))
                .is_none()
        {
            diagnostics.emit(Diagnostic::warning(
                "--guard-cf has no effect: there is no _load_config_used",
            ));
        }
        if let Some((section, offset, bytes)) = &seh_table
            && let Some(data) = contents.get_mut(*section as usize)
        {
            let start = *offset as usize;
            if let Some(slot) = data.get_mut(start..start.saturating_add(bytes.len())) {
                slot.copy_from_slice(bytes);
            }
        }

        if pe.dependent_load_flags != 0
            && !write::set_dependent_load_flags(&addresses, pe, &mut contents)
        {
            diagnostics.emit(Diagnostic::warning(
                "--dependent-load-flag has no effect: there is no _load_config_used with room \
                 for the flags",
            ));
        }

        let symbols = if options.strip >= StripMode::All {
            super::symtab::SymbolTable::default()
        } else {
            let long_names = super::symtab::long_section_names(options, pe, &plan);
            super::symtab::build(&addresses, &plan, long_names)
        };
        let subsystem = subsystem(&addresses, pe);
        // An ARM64X file is the native image.
        let ec::hybrid::Half { entry, directories } = half(&contents, is_hybrid, diagnostics);
        if is_hybrid {
            let _ = half(&contents, false, diagnostics);
        }
        dependencies()?;
        timer.stage("layout and relocation");
        if let Some(report) = &options.report {
            report.sections(addresses.layout.sections.iter().map(|s| {
                let base = addresses.image_base.wrapping_add(u64::from(s.rva));
                crate::args::LinkSection::new(
                    s.name.to_vec(),
                    base,
                    u64::from(s.virtual_size),
                    u64::from(s.align),
                )
            }));
        }
        let cref = super::map::cross_reference(files, addresses.symbols, &resolution, options);
        crate::output::map::write(options, cref.as_deref(), || {
            super::map::render(&addresses, options)
        })?;
        // The import library and the `.def` file are written once the
        // link can no longer fail on its inputs, through the same output
        // machinery as the image: a cancelled link leaves neither, and a
        // caller's buffer receives them instead of a file.
        let side_output =
            |capture: &Option<crate::args::OutputBuffer>| crate::output::OutputOptions {
                capture: capture.clone(),
                ..crate::output::OutputOptions::for_link(options)
            };
        if let Some(path) = &pe.out_implib {
            implib::write(
                path,
                &exports,
                native_exports.as_ref(),
                pe,
                &side_output(&pe.implib_buffer),
            )?;
        }
        if let Some(path) = &pe.base_file {
            let sites = loaded.iter();
            let bytes: Vec<u8> = sites
                .flat_map(|site| u64::from(site.rva).to_le_bytes())
                .collect();
            implib::write_side_output(path, &bytes, &side_output(&None))?;
        }
        if let Some(path) = &pe.output_def {
            implib::write_def(path, &exports, &side_output(&pe.def_buffer))?;
        }
        let output = write::write(
            &WriteInput {
                addresses: &addresses,
                options: pe,
                path: &output_path,
                entry,
                subsystem,
                directories,
                generated: &generated,
                emit_base_relocs: emit_relocs,
                symbols: &symbols,
                output: crate::output::OutputOptions::for_link(options),
            },
            &contents,
        )?;
        complete(output)?;
        if pe.force_exe_suffix && options.output_buffer.is_none() {
            add_exe_suffix(&output_path)?;
        }
        return Ok(ec::Extras::default());
    }
}

/// `--force-exe-suffix`: copies an image whose name does not end in `.exe` or
/// `.dll` to one that does.
fn add_exe_suffix(path: &std::path::Path) -> Result<()> {
    let has_suffix = path.extension().is_some_and(|extension| {
        extension.eq_ignore_ascii_case("exe") || extension.eq_ignore_ascii_case("dll")
    });
    if has_suffix {
        return Ok(());
    }
    let mut copy = path.as_os_str().to_os_string();
    copy.push(".exe");
    std::fs::copy(path, &copy).map_err(|error| Error::io(&copy, error))?;
    Ok(())
}

/// `-y`: names each input that defines or refers to a symbol.
fn trace_symbols(
    files: &[CoffInput<'_>],
    resolution: &crate::symbols::Resolution<'_>,
    options: &LinkOptions,
    diagnostics: &dyn DiagnosticSink,
) {
    if options.trace_symbols.is_empty() {
        return;
    }
    for (index, file) in files.iter().enumerate() {
        if file.role == inputs::InputRole::Internal || !resolution.is_live(FileId::new(index)) {
            continue;
        }
        for (local, name) in file.symbol_names().iter().enumerate() {
            let traced = |wanted: &String| wanted.as_bytes() == name.bytes();
            if !options.trace_symbols.iter().any(traced) {
                continue;
            }
            let what = match file.symbol_use(local) {
                SymbolUse::Reference { .. } => "reference to",
                SymbolUse::Definition { .. } => "definition of",
                _ => continue,
            };
            let text = format!("{}: {what} {}", file.display(), name.display());
            diagnostics.emit(
                Diagnostic::new(crate::diag::Severity::Note, text).order(file.position.raw()),
            );
        }
    }
}

/// Warns about a `--delayload` that has no effect, and about variables of a
/// DLL that is not loaded yet when the program uses them.
fn warn_delayed(
    pe: &PeOptions,
    files: &[CoffInput<'_>],
    resolution: &crate::symbols::Resolution<'_>,
    diagnostics: &dyn DiagnosticSink,
) {
    let live = |index: usize| resolution.is_live(FileId::new(index));
    let parts = || {
        let files = files.iter().enumerate().filter(|&(index, _)| live(index));
        files.filter_map(|(_, file)| file.delay.as_ref())
    };
    for dll in &pe.delay_load {
        if !parts().any(|part| part.dll.eq_ignore_ascii_case(dll)) {
            diagnostics.emit(Diagnostic::warning(format!(
                "--delayload={} has no effect: nothing is imported from that DLL",
                String::from_utf8_lossy(dll)
            )));
        }
    }
    for part in parts() {
        if let Some(data) = &part.data {
            diagnostics.emit(Diagnostic::warning(format!(
                "`{}' is data in the import library for {}, and data cannot be delay-loaded",
                String::from_utf8_lossy(data),
                String::from_utf8_lossy(&part.dll)
            )));
        }
    }
}

/// The `-export:` specifications given on the command line.
fn command_line_exports(pe: &PeOptions, diagnostics: &dyn DiagnosticSink) -> Vec<ExportRequest> {
    let mut requests = Vec::new();
    for text in &pe.exports {
        match super::read::directives::parse_export(text) {
            Ok(spec) => requests.push(ExportRequest::from_spec(&spec)),
            Err(problem) => diagnostics.emit(Diagnostic::error(format!(
                "invalid export `{}`: {problem}",
                String::from_utf8_lossy(text)
            ))),
        }
    }
    requests
}

/// The `EXPORTS` entries of a module-definition file.
fn def_exports(options: &LinkOptions, path: &std::path::Path) -> Result<Vec<ExportRequest>> {
    let text = options.read_input(path)?;
    let definition = super::read::parse_module_definition(&text, super::read::Source::new(path))?;
    Ok(definition
        .exports
        .iter()
        .map(ExportRequest::from_spec)
        .collect())
}

/// Rejects options whose effect is not implemented for PE yet, rather than
/// silently producing a different binary.
fn check_supported(options: &LinkOptions, pe: &PeOptions) -> Result<()> {
    let unimplemented = |what: &str| Err(Error::Unimplemented(format!("{what} for PE/COFF")));
    let machine = super::machine::Machine::from_coff(pe.machine)?;
    if options.kind == OutputKind::Relocatable {
        for (given, name) in [
            (options.icf != crate::args::IcfMode::None, "--icf"),
            (!pe.delay_load.is_empty(), "--delayload"),
            (pe.out_implib.is_some(), "--out-implib"),
            (pe.output_def.is_some(), "--output-def"),
            (pe.base_file.is_some(), "--base-file"),
        ] {
            if given {
                return Err(Error::Option(format!("{name} may not be used with -r")));
            }
        }
        for (given, name) in [
            (!options.defsym.is_empty(), "-r with --defsym"),
            (machine.is_ec(), "-r for ARM64EC and ARM64X"),
        ] {
            if given {
                return unimplemented(name);
            }
        }
    }
    // `--oformat` names a BFD target, which must be this machine's.
    if let Some(format) = &options.output_format
        && !machine.bfd_names().contains(&format.name())
    {
        return Err(Error::Option(format!(
            "--oformat {} does not match the {} emulation ({})",
            format.name(),
            match machine {
                super::machine::Machine::Amd64 => "i386pep",
                super::machine::Machine::I386 => "i386pe",
                super::machine::Machine::Arm64 => "arm64pe",
                super::machine::Machine::Arm64Ec => "arm64ecpe",
                super::machine::Machine::Arm64X => "arm64xpe",
            },
            match machine.bfd_names() {
                [] => "BFD has no name for its format".to_owned(),
                names => format!("expected {}", names.join(" or ")),
            }
        )));
    }
    for (given, name) in [
        (!pe.delay_load.is_empty(), "--delayload"),
        (options.icf != crate::args::IcfMode::None, "--icf"),
        (pe.dependent_load_flags != 0, "--dependent-load-flag"),
        (pe.compat_implib, "--compat-implib"),
        (pe.leading_underscore == Some(true), "--leading-underscore"),
        (pe.base_file.is_some(), "--base-file"),
        (pe.function_pad != FunctionPad::None, "--functionpadmin"),
        (pe.guard_cf, "--guard-cf"),
    ] {
        if given && machine.is_ec() {
            return unimplemented(&format!("{name} for ARM64EC and ARM64X"));
        }
    }
    if !options.wrap.is_empty() && machine.is_ec() {
        // Each function has two names there, which refer to one another.
        return unimplemented("--wrap for ARM64EC and ARM64X");
    }
    if !options.defsym.is_empty() && machine.is_ec() {
        return unimplemented("--defsym for ARM64EC and ARM64X");
    }
    // Options that only an ELF output can honor. Accepting them silently
    // would give a PE image that quietly lacks the index, the ordering or
    // the separate debug file the caller asked for.
    for (given, name) in [
        (options.gdb_index, "--gdb-index"),
        (options.debug_names, "--debug-names"),
        (
            options.separate_debug_file.is_some(),
            "--separate-debug-file",
        ),
        (
            options.symbol_ordering_file.is_some(),
            "--symbol-ordering-file",
        ),
        (
            options.call_graph_profile_sort.is_some(),
            "--call-graph-profile-sort",
        ),
        (
            options.call_graph_ordering_file.is_some(),
            "--call-graph-ordering-file",
        ),
        (!options.shuffle_sections.is_empty(), "--shuffle-sections"),
        (
            options.randomize_section_padding.is_some(),
            "--randomize-section-padding",
        ),
        (
            options.spare_program_headers != 0,
            "--spare-program-headers",
        ),
        (options.force_group_allocation, "--force-group-allocation"),
        (options.dynamic_flags.global_audit, "-z globalaudit"),
        (!options.audit.is_empty(), "--audit"),
        (!options.depaudit.is_empty(), "--depaudit"),
        (options.android_relr_tags, "--use-android-relr-tags"),
        (options.report_relative_reloc, "-z report-relative-reloc"),
        (options.warn_section_align, "--warn-section-align"),
        (
            options.aarch64.memtag_mode.is_some(),
            "--android-memtag-mode",
        ),
        (options.aarch64.memtag_heap, "--android-memtag-heap"),
        (options.aarch64.memtag_stack, "--android-memtag-stack"),
        (options.no_gnu_unique, "--no-gnu-unique"),
        (options.weak_unresolved_symbols, "--weak-unresolved-symbols"),
        (options.read_only_dynamic, "-z rodynamic"),
        (options.unique_symbol, "-z unique-symbol"),
        (options.common_type == Some(true), "-z common"),
        (options.s390_pgste, "--s390-pgste"),
    ] {
        if given {
            return unimplemented(name);
        }
    }
    Ok(())
}

/// A copy of `options` with `-l` entries appended for `-defaultlib:` names.
fn with_libraries(options: &LinkOptions, libraries: &[Vec<u8>]) -> LinkOptions {
    use crate::args::{InputKind, InputSpec};
    let mut options = options.clone();
    for name in libraries {
        let Ok(name) = std::str::from_utf8(name) else {
            continue;
        };
        let position = options.inputs.len();
        options.inputs.push(InputSpec {
            kind: InputKind::Library(name.to_string()),
            attrs: crate::args::InputAttrs::default(),
            position,
        });
    }
    options
}

/// What `--wrap` makes of references: `sym` is `__wrap_sym`, and
/// `__real_sym` is `sym`, each written as `style` says.
fn wrap_names(names: &[String], style: super::machine::Names) -> HashMap<Vec<u8>, Vec<u8>> {
    let mut table = HashMap::default();
    for name in names {
        let name = name.as_bytes();
        let plain = style.decorate(name);
        let real = style.decorate(&[b"__real_", name].concat());
        table.insert(real, plain.clone());
        table.insert(plain, style.decorate(&[b"__wrap_", name].concat()));
    }
    table
}

/// The symbol the link starts from, used as a resolution root.
///
/// `-e` names a COFF symbol as written (`-e _start` on i386); the default
/// is a C name, decorated for the machine.
fn entry_symbol(options: &LinkOptions, pe: &PeOptions) -> Vec<u8> {
    if let Some(entry) = &options.entry {
        return entry.as_bytes().to_vec();
    }
    let gui = pe.subsystem == Some(IMAGE_SUBSYSTEM_WINDOWS_GUI);
    pe.target().default_entry(pe.names(), pe.dll, gui)
}

/// The address `-e` gives in place of a symbol, which starts with a digit.
fn entry_address(options: &LinkOptions) -> Option<u64> {
    let entry = options.entry.as_deref()?;
    entry
        .starts_with(|first: char| first.is_ascii_digit())
        .then_some(())?;
    if let Some(digits) = entry.strip_prefix("0x").or(entry.strip_prefix("0X")) {
        u64::from_str_radix(digits, 16).ok()
    } else if let Some(digits) = entry.strip_prefix('0').filter(|rest| !rest.is_empty()) {
        u64::from_str_radix(digits, 8).ok()
    } else {
        entry.parse().ok()
    }
}

/// The subsystem of the image: `--subsystem` if given, otherwise inferred
/// from the entry points the link defines, and console by default.
fn subsystem(addresses: &Addresses<'_, '_>, pe: &PeOptions) -> u16 {
    if let Some(subsystem) = pe.subsystem {
        return subsystem;
    }
    let names = pe.names();
    let defined = |name: &[u8]| addresses.by_name(&names.decorate(name)).is_some();
    // `WinMain` is `__stdcall`: `_WinMain@16` on i386.
    let gui = defined(b"WinMain")
        || defined(b"wWinMain")
        || defined(b"WinMain@16")
        || defined(b"wWinMain@16");
    let console = defined(b"main") || defined(b"wmain");
    if gui && !console {
        IMAGE_SUBSYSTEM_WINDOWS_GUI
    } else {
        IMAGE_SUBSYSTEM_WINDOWS_CUI
    }
}

/// The names the entry point may have, the first defined one being it, in an
/// image for `subsystem`, or for either one when that is not known.
fn entry_names(options: &LinkOptions, pe: &PeOptions, subsystem: Option<u16>) -> Vec<Vec<u8>> {
    let default = |dll: bool, gui: bool| pe.target().default_entry(pe.names(), dll, gui);
    if let Some(entry) = &options.entry {
        return vec![entry.as_bytes().to_vec()];
    }
    if pe.dll {
        return vec![default(true, false)];
    }
    match subsystem {
        None | Some(IMAGE_SUBSYSTEM_WINDOWS_GUI) => {
            vec![default(false, true), default(false, false)]
        }
        Some(_) => vec![default(false, false)],
    }
}

/// The entry point's RVA. `symbol` names the symbol an entry point is at,
/// and says whether that is of the native half of an ARM64X image.
fn entry_rva(
    addresses: &Addresses<'_, '_>,
    options: &LinkOptions,
    pe: &PeOptions,
    subsystem: u16,
    symbol: &dyn Fn(&[u8]) -> Vec<u8>,
    native: bool,
    diagnostics: &dyn DiagnosticSink,
) -> u32 {
    let candidates = entry_names(options, pe, Some(subsystem));
    for name in &candidates {
        if let Some(Value::Address { rva, .. }) = addresses.by_name_in(&symbol(name), native) {
            return rva;
        }
    }
    // As GNU ld computes it: 0 is no entry point, and an address outside
    // of the image wraps around.
    if let Some(address) = entry_address(options) {
        return match address {
            0 => 0,
            _ => address.wrapping_sub(addresses.image_base) as u32,
        };
    }
    let shown = candidates
        .first()
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .unwrap_or_default();
    let text = addresses
        .layout
        .by_name(b".text")
        .map_or(0, |section| section.rva);
    diagnostics.emit(Diagnostic::warning(format!(
        "cannot find entry symbol {shown}; defaulting to {text:#x}"
    )));
    text
}

/// The alias table: `--alternatename` and the weak externals that stayed
/// undefined.
fn alias_table<'a>(
    symbols: &SymbolTable<'a>,
    files: &[CoffInput<'a>],
    resolution: &crate::symbols::Resolution<'a>,
    directives: &Directives,
) -> HashMap<SymbolId, SymbolId> {
    let mut aliases = HashMap::default();
    for (alias, target) in &directives.alternate_names {
        let (Some(alias), Some(target)) = (
            symbols.lookup(&SymbolName::new(alias)),
            symbols.lookup(&SymbolName::new(target)),
        ) else {
            continue;
        };
        if is_unresolved(symbols, alias) {
            aliases.insert(alias, target);
        }
    }
    for (index, file) in files.iter().enumerate() {
        let Some(parsed) = file.object() else {
            continue;
        };
        if !resolution.is_live(FileId::new(index)) {
            continue;
        }
        let ids = resolution.symbol_ids(FileId::new(index));
        for (slot, global) in parsed.globals.iter().enumerate() {
            let GlobalKind::Weak { tag, .. } = global.kind else {
                continue;
            };
            let Some(&id) = ids.get(slot) else {
                continue;
            };
            if !is_unresolved(symbols, id) {
                continue;
            }
            // The tag is a symbol record index; map it to a global.
            let Some(super::object::RecordTarget::Global(target)) =
                parsed.targets.get(tag as usize).copied()
            else {
                continue;
            };
            if let Some(&target) = ids.get(target as usize) {
                aliases.entry(id).or_insert(target);
            }
        }
    }
    aliases
}

/// GNU `ld`'s stdcall fixup: an undefined `_foo@N` (or `@foo@N`) binds to
/// a defined `_foo`, and an undefined `_foo` to a defined `_foo@N`.
///
/// Only i386 decorates names this way. `--disable-stdcall-fixup` turns
/// the fixup off; without `--enable-stdcall-fixup` the caller warns about
/// each one. Returns the `(from, to)` pairs, in symbol order.
fn stdcall_fixups(
    symbols: &SymbolTable<'_>,
    pe: &PeOptions,
    aliases: &mut HashMap<SymbolId, SymbolId>,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut fixed = Vec::new();
    if !pe.target().underscores() || pe.enable_stdcall_fixup == Some(false) {
        return fixed;
    }
    let defined = |name: &[u8]| {
        symbols
            .lookup(&SymbolName::new(name))
            .is_some_and(|id| symbols.definition_kind(id) == DefinitionKind::Regular)
    };
    for id in symbols.ids() {
        if !is_unresolved(symbols, id)
            || aliases.contains_key(&id)
            || !symbols
                .flags(id)
                .intersects(SymbolFlags::REFERENCED | SymbolFlags::WEAK_REFERENCED)
        {
            continue;
        }
        let name = symbols.name(id).bytes();
        let Some(twin) = edata::stdcall_twin(symbols, name, &defined) else {
            continue;
        };
        if let Some(target) = symbols.lookup(&SymbolName::new(&twin)) {
            aliases.insert(id, target);
            fixed.push((name.to_vec(), twin));
        }
    }
    fixed
}

/// The `__imp_` symbols auto-import needs but that resolution left lazy,
/// because nothing referred to them: an import library member defines them,
/// and only an extra root pulls it in.
///
/// Returning a non-empty list makes the driver resolve again with these
/// names as roots.
fn pending_auto_imports(
    symbols: &SymbolTable<'_>,
    aliases: &HashMap<SymbolId, SymbolId>,
) -> Vec<(Vec<u8>, bool)> {
    let mut pending = Vec::new();
    for id in symbols.ids() {
        if symbols.definition_kind(id) != DefinitionKind::Undefined
            || aliases.contains_key(&id)
            || !symbols
                .flags(id)
                .intersects(SymbolFlags::REFERENCED | SymbolFlags::WEAK_REFERENCED)
        {
            continue;
        }
        let name = symbols.name(id).bytes();
        if name.starts_with(super::read::IMP_PREFIX) {
            continue;
        }
        let imp = [super::read::IMP_PREFIX, name].concat();
        let native = ec::hybrid::is_native(&symbols.name(id));
        if symbols
            .lookup(&ec::hybrid::symbol(&imp, native))
            .is_some_and(|slot| symbols.definition_kind(slot) == DefinitionKind::Lazy)
        {
            pending.push((imp, native));
        }
    }
    pending.sort_unstable();
    pending.dedup();
    pending
}

/// The symbols MinGW auto-import binds to an import address table slot.
///
/// A reference to a DLL's *data* that was compiled without
/// `__declspec(dllimport)` leaves `<name>` undefined while `__imp_<name>` is
/// defined by the import library. `--enable-auto-import` binds `<name>` to
/// the slot's address and records a runtime pseudo-relocation, which
/// `_pei386_runtime_relocator` turns into the slot's contents at startup.
fn auto_import_table(
    symbols: &SymbolTable<'_>,
    aliases: &mut HashMap<SymbolId, SymbolId>,
) -> HashMap<SymbolId, SymbolId> {
    let mut table = HashMap::default();
    for id in symbols.ids() {
        if !is_unresolved(symbols, id) || aliases.contains_key(&id) {
            continue;
        }
        if !symbols
            .flags(id)
            .intersects(SymbolFlags::REFERENCED | SymbolFlags::WEAK_REFERENCED)
        {
            continue;
        }
        let name = symbols.name(id).bytes();
        if name.starts_with(super::read::IMP_PREFIX) {
            continue;
        }
        let imp = [super::read::IMP_PREFIX, name].concat();
        let native = ec::hybrid::is_native(&symbols.name(id));
        let Some(slot) = symbols.lookup(&ec::hybrid::symbol(&imp, native)) else {
            continue;
        };
        if is_unresolved(symbols, slot) {
            continue;
        }
        aliases.insert(id, slot);
        table.insert(id, slot);
    }
    table
}

/// Whether a symbol ends the link without a definition in the image.
///
/// A [`DefinitionKind::Lazy`] best definition means the only candidate is an
/// archive member nothing extracted, which is what a COFF weak external with
/// `IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY` leaves behind: the fallback applies,
/// and the member stays out of the link, as GNU `ld` does.
fn is_unresolved(symbols: &SymbolTable<'_>, id: SymbolId) -> bool {
    matches!(
        symbols.definition_kind(id),
        DefinitionKind::Undefined | DefinitionKind::Lazy
    )
}

/// Common symbols, in symbol ID order so the `.bss` layout is deterministic.
/// The directives are those of the inputs, and of the native ones of an
/// ARM64X link.
fn allocate_commons<'a>(
    symbols: &SymbolTable<'a>,
    files: &[CoffInput<'a>],
    resolution: &crate::symbols::Resolution<'a>,
    directives: [&Directives; 2],
) -> Vec<CommonSymbol> {
    let mut requested: HashMap<SymbolName<'_>, u32> = HashMap::default();
    for (directives, native) in directives.into_iter().zip([false, true]) {
        for (name, log2) in &directives.align_comm {
            let name = ec::hybrid::symbol(name, native);
            let entry = requested.entry(name).or_insert(0);
            *entry = (*entry).max(*log2);
        }
    }
    let mut commons = Vec::new();
    for id in symbols.ids() {
        let definition = symbols.definition(id);
        if definition.kind != DefinitionKind::Common {
            continue;
        }
        if !resolution.is_live(definition.file) {
            continue;
        }
        let size = u32::try_from(definition.aux).unwrap_or(u32::MAX);
        let name = symbols.name(id);
        let declared = files
            .get(definition.file.index())
            .and_then(CoffInput::object)
            .and_then(|parsed| parsed.globals.get(definition.index as usize))
            .map_or(0, |global| global.align_log2);
        let from_directive = requested.get(&name).copied().unwrap_or(0);
        let log2 = declared.max(from_directive);
        let align = if log2 == 0 {
            size.next_power_of_two().clamp(1, MAX_COMMON_ALIGN)
        } else {
            1u32.checked_shl(log2.min(13)).unwrap_or(1)
        };
        commons.push(CommonSymbol {
            symbol: id,
            size,
            align,
        });
    }
    commons
}

/// The address of each common symbol, from where the layout put it.
fn common_values(plan: &layout::Layout, commons: &[CommonSymbol]) -> HashMap<SymbolId, Value> {
    commons
        .iter()
        .zip(&plan.commons)
        .filter_map(|(common, &(section, offset))| {
            let base = plan.sections.get(section as usize)?.rva;
            let value = Value::Address {
                rva: base.wrapping_add(offset),
                section,
            };
            Some((common.symbol, value))
        })
        .collect()
}

/// Reports duplicate definitions. Returns the number of errors.
fn report_duplicates(
    resolution: &crate::symbols::Resolution<'_>,
    files: &[CoffInput<'_>],
    options: &LinkOptions,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let mut errors = 0usize;
    for duplicate in resolution.duplicates() {
        let name = crate::hints::display_symbol(duplicate.name.bytes(), options.demangle);
        let where_ = |file: FileId| {
            files
                .get(file.index())
                .map_or_else(|| "<unknown>".to_string(), CoffInput::display)
        };
        let mut diagnostic = Diagnostic::error(format!("duplicate symbol: {name}"))
            .detail(format!("defined at {}", where_(duplicate.winner.file)));
        for other in &duplicate.others {
            diagnostic = diagnostic.detail(format!("defined at {}", where_(other.file)));
        }
        diagnostics.emit(diagnostic);
        errors = errors.saturating_add(1);
    }
    errors
}

/// The names of the symbols the linker, or its script, may define.
fn linker_defined(script: Option<&crate::elf::script_layout::plan::LayoutScript>) -> Vec<&[u8]> {
    let mut names: Vec<&[u8]> = script::option_symbols()
        .map(|name| -> &[u8] { name })
        .chain([safeseh::TABLE_SYMBOL, safeseh::COUNT_SYMBOL])
        .chain(guard::symbol_names().map(|name| -> &[u8] { name }))
        .collect();
    // A script replaces the symbols of the built-in layout with its own.
    match script {
        Some(script) => {
            names.extend(script.defined.iter().map(Vec::as_slice));
            names.extend(script.provided.iter().map(Vec::as_slice));
        }
        None => names.extend(defined::names().map(|name| -> &[u8] { name })),
    }
    names
}

/// Reports symbols that stayed undefined after aliases are applied. Returns
/// the number of errors.
#[allow(clippy::too_many_arguments)]
fn report_undefined(
    internal: &InternalNames,
    symbols: &SymbolTable<'_>,
    resolution: &crate::symbols::Resolution<'_>,
    aliases: &HashMap<SymbolId, SymbolId>,
    files: &[CoffInput<'_>],
    options: &LinkOptions,
    script: Option<&crate::elf::script_layout::plan::LayoutScript>,
    gc: Option<&gc::Outcome>,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let linker_defined = linker_defined(script);
    let mut errors = 0usize;
    for undefined in resolution.undefined() {
        if gc.is_some_and(|outcome| !outcome.referenced(undefined.symbol))
            || undefined.references.iter().all(|r| internal.optional(r))
        {
            continue;
        }
        let name = undefined.name.bytes();
        if aliases.contains_key(&undefined.symbol) || linker_defined.contains(&name) {
            continue;
        }
        // Only the script reads it: the layout reports it, if the
        // expression is evaluated at all.
        if script.is_some_and(|script| script.value_reads.iter().any(|read| read == name))
            && undefined.references.iter().all(|r| r.file.index() == 0)
        {
            continue;
        }
        // An anti-dependency weak external is a hint, not a requirement.
        if symbols
            .flags(undefined.symbol)
            .contains(SymbolFlags::WEAK_REFERENCED)
            && !symbols
                .flags(undefined.symbol)
                .contains(SymbolFlags::REFERENCED)
        {
            continue;
        }
        let shown = crate::hints::display_symbol(name, options.demangle);
        let mut diagnostic = Diagnostic::error(format!("undefined symbol: {shown}"));
        for reference in undefined
            .references
            .iter()
            .filter(|r| !internal.optional(r))
            .take(3)
        {
            let file = files
                .get(reference.file.index())
                .map_or_else(|| "<unknown>".to_string(), CoffInput::display);
            diagnostic = diagnostic.at(crate::diag::Location {
                relation: crate::diag::Relation::ReferencedBy,
                file: file.into(),
                ..crate::diag::Location::default()
            });
        }
        diagnostics.emit(diagnostic);
        errors = errors.saturating_add(1);
    }
    let _ = IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY;
    errors
}
