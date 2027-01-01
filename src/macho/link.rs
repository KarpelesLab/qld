//! The Mach-O link driver: the pipeline of `docs/architecture.md` for Apple
//! targets, from resolved options to a written (and signed) image.
//!
//! For each architecture (in parallel when several `-arch` values ask for a
//! universal binary):
//!
//! 0. [`lto::prepare`](super::lto::prepare): bitcode inputs are compiled
//!    through libLTO, and the objects it produces join the inputs;
//! 1. [`inputs::collect`]: search paths, objects, archives, dylibs and text
//!    stubs, with universal slices selected;
//! 2. [`resolve_symbols`] with [`MachRules`];
//! 3. [`Link::new`]: what every symbol resolved to, undefined symbol
//!    reports, `-undefined` handling; relocations are loaded in parallel;
//! 4. [`Link::mark_live`]: weak definition coalescing and `-dead_strip`
//!    (after which undefined symbols only dead code refers to are dropped);
//! 5. [`scan::scan`]: stubs, `__got`, `__thread_ptrs`, imports and dylib
//!    ordinals;
//! 6. [`layout::plan`] and [`Layout::assign_addresses`], with
//!    [`unwind`](super::unwind) sized before and built after;
//! 7. [`sections::write`]: atoms, relocations and synthetic sections,
//!    collecting pointer fixups;
//! 8. `__LINKEDIT`: fixups ([`fixups`]), the export trie, symbol tables;
//!    then the header, `LC_UUID` and the code signature.
//!
//! With `-r`, steps 1–4 run (without dead stripping) and
//! [`relocatable::write`](super::relocatable::write) writes an `MH_OBJECT`
//! instead of steps 5–8.

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::args::darwin::PlatformVersion;
use crate::args::{InputKind, LinkOptions};
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::error::{Error, Result};
use crate::input::{FileTable, InputFile};
use crate::macho::read::consts::{
    EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION, MH_BINDS_TO_WEAK, MH_WEAK_DEFINES,
};
use crate::macho::read::{Arch, FatFile, MachOFile, ObjectFile, Source};
use crate::output::hash::Md5;
use crate::output::{FileMode, OutputFile, OutputOptions};
use crate::symbols::{SymbolTable, resolve_symbols};

use super::addr::Addresses;
use super::buf::{align_up, to_u64, to_usize};
use super::codesign::{self, SignatureInput};
use super::config::Config;
use super::fat::{self, Slice};
use super::fixups;
use super::inputs::{self, InternalNames};
use super::layout::{self, Layout, SyntheticSizes};
use super::resolve::{MachRules, report_duplicates};
use super::scan;
use super::sections;
use super::state::{Link, SymbolDef};
use super::symtab;
use super::trie;
use super::write::{self, Commands, DylibLoad, HeaderInput, Linkedit};

/// Links a Mach-O output described by `options`.
///
/// Called by [`crate::link`] when the target's format is
/// [`BinaryFormat::MachO`](crate::BinaryFormat::MachO). The library options
/// apply: inputs are read from [`LinkOptions::input_provider`] before the
/// file system, the image goes to [`LinkOptions::output_buffer`] instead of
/// the output file when one is set, and [`LinkOptions::cancel`] is checked
/// between stages.
///
/// # Errors
///
/// Returns [`Error::Reported`] when errors were reported to `diagnostics`,
/// [`Error::Unimplemented`] for features a later step covers,
/// [`Error::Cancelled`] once the link is cancelled, and any I/O or parse
/// error.
pub(crate) fn link(options: &LinkOptions, diagnostics: &dyn DiagnosticSink) -> Result<()> {
    let timer = crate::output::timing::Timer::new(options);
    if !options.why_live.is_empty()
        && (!options.gc_sections || options.kind == crate::args::OutputKind::Relocatable)
    {
        diagnostics.emit(Diagnostic::warning(
            "-why_live has no effect without -dead_strip, ignoring",
        ));
    }
    let search = inputs::SearchPaths::new(options);
    timer.stage("search paths");
    let mut reports = Reports::default();
    let bytes = link_to_bytes(options, diagnostics, &search, &mut reports)?;
    timer.stage("link slices");
    options.report_output(to_u64(bytes.len()));
    crate::diag::check_errors(options, diagnostics)?;
    options.check_cancelled()?;
    search.dependencies.write(options)?;
    if !reports.trace.is_empty() {
        options.print_text(&reports.trace);
    }
    reports.archives.write(options)?;
    let cref = options.cref.then_some(reports.cref.as_str());
    crate::output::map::write(options, cref, || reports.map)?;
    timer.stage("reports");
    timer.write()?;
    options.check_cancelled()?;
    if let Some(buffer) = &options.output_buffer {
        buffer.store(bytes);
        return Ok(());
    }
    let path = options.output_path();
    let mut output = OutputFile::create(
        &path,
        to_u64(bytes.len()),
        &OutputOptions {
            mode: FileMode::Executable,
            ..OutputOptions::for_link(options)
        },
    )?;
    output.write_at(0, &bytes)?;
    output.finish()?;
    Ok(())
}

/// `-v` with a link: the version line, then the library and framework
/// search directories that exist, as ld64 and ld64.lld print them, to
/// [`LinkOptions::notice_output`].
fn print_version(options: &LinkOptions, search: &inputs::SearchPaths) {
    let Some(output) = &options.notice_output else {
        return;
    };
    use std::fmt::Write as _;
    let mut text = crate::version_line();
    text.push_str("\nLibrary search paths:\n");
    for directory in search.libraries.iter().filter(|d| d.is_dir()) {
        let _ = writeln!(text, "\t{}", directory.display());
    }
    text.push_str("Framework search paths:\n");
    for directory in search.frameworks.iter().filter(|d| d.is_dir()) {
        let _ = writeln!(text, "\t{}", directory.display());
    }
    output.write(&text);
}

/// Each worker fills its own buffers and never opens the shared files.
#[derive(Default)]
struct Reports {
    map: String,
    cref: String,
    trace: String,
    archives: crate::output::archive::Summary,
}

/// Links and returns the output bytes instead of writing a file: a thin
/// Mach-O image for one architecture, or a universal binary for several.
///
/// # Errors
///
/// As for [`link`].
fn link_to_bytes(
    options: &LinkOptions,
    diagnostics: &dyn DiagnosticSink,
    search: &inputs::SearchPaths,
    reports: &mut Reports,
) -> Result<Vec<u8>> {
    if options.darwin.print_version {
        print_version(options, search);
    }
    let archs = match options.darwin.archs.as_slice() {
        [] => vec![infer_arch(options)?],
        archs => archs.to_vec(),
    };
    if archs.len() == 1 {
        let arch = archs.first().copied().unwrap_or(Arch::ARM64);
        return link_arch(options, arch, diagnostics, search, reports);
    }
    let slices: Vec<Result<(Slice, Reports)>> = archs
        .par_iter()
        .map(|&arch| {
            let mut slice_reports = Reports::default();
            let data = link_arch(options, arch, diagnostics, search, &mut slice_reports)?;
            let cpu_subtype = MachOFile::parse(&data, Source::new(&options.output_path()))
                .map_or(0, |f| f.header().cpu_subtype);
            Ok((
                Slice {
                    arch,
                    cpu_subtype,
                    data,
                },
                slice_reports,
            ))
        })
        .collect();
    // Keep the command line's architecture order regardless of which
    // rayon worker finishes first.
    let slices = slices
        .into_iter()
        .map(|slice| {
            let (slice, part) = slice?;
            reports.map.push_str(&part.map);
            reports.cref.push_str(&part.cref);
            reports.trace.push_str(&part.trace);
            reports.archives.append(part.archives);
            Ok(slice)
        })
        .collect::<Result<Vec<_>>>()?;
    fat::assemble(slices)
}

/// Borrow headers from the file mapping or caller-owned data. A
/// universal input can be much larger than the selected slice.
fn named_file<'a>(table: &'a FileTable, kind: &InputKind) -> Option<&'a InputFile> {
    let id = match kind {
        InputKind::File(path) => table.load_path(path),
        InputKind::Bytes { name, data } => table.add_bytes(name, std::sync::Arc::clone(data)),
        _ => return None,
    };
    table.get(id.ok()?)
}

/// Prefer the first ordinary object on the command line. An archive
/// or universal file alone also works when its CPU is unambiguous.
fn infer_arch(options: &LinkOptions) -> Result<Arch> {
    let table = FileTable::for_link(options);
    let mut containers = Vec::new();
    for spec in &options.inputs {
        let Some(file) = named_file(&table, &spec.kind) else {
            continue;
        };
        if let Ok(object) = MachOFile::parse(file.data(), inputs::source_of(file)) {
            return Ok(object.header().arch());
        }
        containers.push(file);
    }
    let mut found = None;
    let mut note = |arch| -> Result<()> {
        if found.is_some_and(|prior| prior != arch) {
            return Err(Error::Option(
                "more than one Mach-O architecture found, specify -arch".into(),
            ));
        }
        found = Some(arch);
        Ok(())
    };
    for file in containers {
        if FatFile::is_fat(file.data()) {
            for slice in FatFile::parse(file.data(), inputs::source_of(file))?.slices() {
                note(slice.arch)?;
            }
        } else if matches!(
            file.format(),
            crate::input::FileFormat::Archive | crate::input::FileFormat::ThinArchive
        ) {
            for member in file.archive()?.members() {
                if let crate::input::FileFormat::MachO(ident) = table.member_format(&member?)?
                    && ident.file_type == crate::macho::read::consts::MH_OBJECT
                {
                    note(Arch::new(ident.cpu_type, ident.cpu_subtype))?;
                }
            }
        }
    }
    found
        .ok_or_else(|| Error::Option("no -arch given and no Mach-O object to infer it from".into()))
}

/// The build version of the first matching object that has one.
fn infer_platform(options: &LinkOptions, arch: Arch) -> Option<PlatformVersion> {
    if options.darwin.platform.is_some() {
        return None;
    }
    let table = FileTable::for_link(options);
    for spec in &options.inputs {
        let Some(file) = named_file(&table, &spec.kind) else {
            continue;
        };
        let source = inputs::source_of(file);
        let slice = if FatFile::is_fat(file.data()) {
            let Ok(fat) = FatFile::parse(file.data(), source) else {
                continue;
            };
            let Ok(slice) = fat.select(arch) else {
                continue;
            };
            slice.data
        } else {
            file.data()
        };
        if let Ok(object) = ObjectFile::parse(slice, source)
            && object.header().arch().cpu_type == arch.cpu_type
            && let Some(version) = object.build_version()
        {
            return Some(PlatformVersion {
                platform: version.platform,
                min: version.minos,
                sdk: version.sdk,
            });
        }
    }
    None
}

/// Links one architecture into an in-memory image.
#[allow(clippy::too_many_lines)]
fn link_arch(
    options: &LinkOptions,
    arch: Arch,
    diagnostics: &dyn DiagnosticSink,
    search: &inputs::SearchPaths,
    reports: &mut Reports,
) -> Result<Vec<u8>> {
    // Archive members extracted during resolution may ask for more
    // libraries with LC_LINKER_OPTION; link again with them.
    // Selector stubs (`_objc_msgSend$sel`) left undefined, and selector
    // references relative method lists need, are generated in an extra
    // object; link again with it. One attempt finds both.
    // Bitcode inputs are compiled by LTO first; its objects follow the
    // command line.
    let lto = super::lto::prepare(options, arch, diagnostics, search)?;
    let mut options = lto.options;
    // Later attempts only add inferred libraries and generated objects.
    let config = Config::new(&options, arch, infer_platform(&options, arch))?;
    let mut selectors: Vec<Vec<u8>> = Vec::new();
    let mut selrefs: Vec<Vec<u8>> = Vec::new();
    for _ in 0..8 {
        let mut generated = lto.inputs.clone();
        if !selectors.is_empty() || !selrefs.is_empty() {
            let only: Vec<Vec<u8>> = selrefs
                .iter()
                .filter(|name| selectors.binary_search(name).is_err())
                .cloned()
                .collect();
            generated.push((
                std::path::PathBuf::from("<objc selector stubs>"),
                std::sync::Arc::from(super::objc_stubs::object(arch, &selectors, &only)),
            ));
        }
        match link_arch_once(
            &options,
            &config,
            diagnostics,
            &generated,
            &selrefs,
            search,
            reports,
        )? {
            Attempt::Done(bytes) => return Ok(bytes),
            Attempt::MoreInputs(more) => {
                let options = options.to_mut();
                for input in &more {
                    input.push_onto(options);
                }
            }
            Attempt::Selectors {
                stubs,
                selrefs: more,
            } => {
                selectors.extend(stubs);
                selectors.sort();
                selectors.dedup();
                selrefs.extend(more);
                selrefs.sort();
                selrefs.dedup();
            }
        }
    }
    Err(Error::Internal(
        "LC_LINKER_OPTION requests and selector stubs did not settle".into(),
    ))
}

/// Loads the relocations of the live objects.
fn load_relocations(
    files: &mut [inputs::MachInput<'_>],
    resolution: &crate::symbols::Resolution,
) -> Result<()> {
    files
        .par_iter_mut()
        .enumerate()
        .try_for_each(|(index, file)| {
            if resolution.is_live(crate::ids::FileId::new(index))
                && let Some(object) = file.object.as_deref_mut()
            {
                object.load_relocations()?;
            }
            Ok(())
        })
}

enum Attempt {
    Done(Vec<u8>),
    MoreInputs(Vec<inputs::DarwinInput>),
    /// Generate these selector stubs, and selector references for these
    /// method names.
    Selectors {
        stubs: Vec<Vec<u8>>,
        selrefs: Vec<Vec<u8>>,
    },
}

/// One link attempt with the fixed slice configuration.
#[allow(clippy::too_many_lines)]
fn link_arch_once(
    options: &LinkOptions,
    config: &Config,
    diagnostics: &dyn DiagnosticSink,
    generated: &[(std::path::PathBuf, std::sync::Arc<[u8]>)],
    requested_selrefs: &[Vec<u8>],
    search: &inputs::SearchPaths,
    reports: &mut Reports,
) -> Result<Attempt> {
    let arch = config.arch;
    let table = FileTable::for_link(options);
    let collected = inputs::collect(options, config, &table, diagnostics, generated, search)?;
    let internal = InternalNames::new(options, config)?;
    let mut files = collected.files(&internal)?;

    options.check_cancelled()?;
    let mut symbols = SymbolTable::new();
    let resolution = resolve_symbols(&mut symbols, &MachRules, &mut files)?;
    // `-r` leaves both to the final link.
    if !config.is_relocatable() {
        let more = inputs::missing_linker_options(search, &collected, &files, |index| {
            resolution.is_live(crate::ids::FileId::new(index))
        });
        if !more.is_empty() {
            return Ok(Attempt::MoreInputs(more));
        }
        let stubs: Vec<Vec<u8>> = resolution
            .undefined()
            .iter()
            .filter_map(|u| u.name.bytes().strip_prefix(super::objc_stubs::PREFIX))
            .filter(|selector| !selector.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        if !stubs.is_empty() {
            // Relative method lists may need selector references too: find
            // them now, so that one more attempt has both. Whatever this
            // attempt would report, the next one reports.
            let selrefs = if config.relative_method_lists {
                load_relocations(&mut files, &resolution)
                    .and_then(|()| {
                        Link::new(
                            config,
                            options,
                            files,
                            symbols,
                            resolution,
                            &collected.dylibs,
                            &internal,
                            &crate::diag::Collect::new(),
                        )
                    })
                    .and_then(|link| super::objc::missing_selrefs(&link))
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|name| requested_selrefs.binary_search(name).is_err())
                    .collect()
            } else {
                Vec::new()
            };
            return Ok(Attempt::Selectors { stubs, selrefs });
        }
    }
    let duplicates = report_duplicates(
        resolution.duplicates(),
        &files,
        options.demangle,
        diagnostics,
    );
    if duplicates > 0 && !options.noinhibit_exec {
        return Err(Error::Reported { errors: duplicates });
    }
    load_relocations(&mut files, &resolution)?;

    let mut link = Link::new(
        config,
        options,
        files,
        symbols,
        resolution,
        &collected.dylibs,
        &internal,
        diagnostics,
    )?;
    if !config.is_relocatable() {
        let missing: Vec<Vec<u8>> = super::objc::missing_selrefs(&link)?
            .into_iter()
            .filter(|name| requested_selrefs.binary_search(name).is_err())
            .collect();
        if !missing.is_empty() {
            return Ok(Attempt::Selectors {
                stubs: Vec::new(),
                selrefs: missing,
            });
        }
    }
    collected.trace(&mut reports.trace, options, &link);
    if options.cref {
        super::map::cross_reference(&mut reports.cref, options, &link);
    }
    if options.print_dependencies {
        super::map::print_dependencies(&mut reports.trace, &link);
    }
    link.mark_and_explain(options, &mut reports.trace)?;
    link.report_live_undefined(options, diagnostics)?;
    super::objc::plan(&mut link)?;
    options.check_cancelled()?;
    crate::output::archive::record(
        options,
        &table,
        &link.files,
        &link.symbols,
        &link.resolution,
        |input| input.file,
    );
    reports.archives.collect(&table, Some(arch));
    if config.is_relocatable() {
        return super::relocatable::write(&link, options, &mut reports.map).map(Attempt::Done);
    }
    let filter = &internal.filter;
    let synthetic = scan::scan(&link, options, filter)?;
    if synthetic.lazily_bound > 0 && synthetic.stub_binder.is_none() {
        diagnostics.emit(
            Diagnostic::error("undefined symbol: dyld_stub_binder")
                .detail("referenced by lazy binding (normally in libSystem.dylib)"),
        );
        return Err(Error::Reported { errors: 1 });
    }

    let entry_id = config
        .entry
        .as_ref()
        .and_then(|entry| link.symbols.lookup(&crate::symbols::SymbolName::new(entry)))
        .map(|id| link.follow(id));
    if config.is_exec() {
        let defined = entry_id
            .is_some_and(|id| matches!(link.defs.get(id.index()), Some(SymbolDef::Object { .. })));
        if !defined {
            return Err(Error::Option(format!(
                "entry point {} is not defined",
                String::from_utf8_lossy(config.entry.as_deref().unwrap_or_default())
            )));
        }
    }

    let mut unwind_entries = super::unwind::collect(&link)?;
    let eh_frame_plan = super::eh_frame::plan(&link, &mut unwind_entries)?;
    link.icf = super::icf::fold(
        &link,
        options,
        &synthetic,
        &unwind_entries,
        &mut reports.trace,
    )?;
    let unwind_plan = super::unwind::plan(&link, unwind_entries);
    let sizes = SyntheticSizes {
        stubs: to_u64(synthetic.stubs.len()),
        lazy: to_u64(synthetic.lazy.len()),
        lazily_bound: to_u64(synthetic.lazily_bound),
        got: to_u64(synthetic.got_slots()),
        auth_got: to_u64(synthetic.auth_got.len()),
        thread_ptrs: to_u64(synthetic.thread_ptrs.len()),
        unwind_info: unwind_plan.size(),
        eh_frame: eh_frame_plan.size(),
    };
    let commons: Vec<(u64, u32)> = synthetic
        .commons
        .iter()
        .map(|id| match link.defs.get(id.index()) {
            Some(SymbolDef::Common { size, align, .. }) => (*size, *align),
            _ => (0, 0),
        })
        .collect();
    let mut sectcreate_data = Vec::new();
    let mut sectcreate = Vec::new();
    for (segment, section, path) in &options.darwin.sectcreate {
        let data = inputs::read_input(options.input_provider.as_deref(), path)?;
        sectcreate.push((
            segment.as_bytes().to_vec(),
            section.as_bytes().to_vec(),
            to_u64(data.len()),
        ));
        sectcreate_data.push(data);
    }
    let order = match &options.darwin.order_file {
        Some(path) => layout::read_order_file(options, path, arch.name().unwrap_or(""))?,
        None => hashbrown::HashMap::new(),
    };
    let mut layout = layout::plan(&link, &sizes, &commons, &sectcreate, &order)?;

    // Load commands.
    let mut commands = Commands {
        rpaths: options
            .rpaths
            .iter()
            .map(|p| p.as_os_str().as_encoded_bytes().to_vec())
            .collect(),
        function_starts: options.darwin.function_starts,
        data_in_code: options.darwin.data_in_code,
        stack_size: options.darwin.stack_size.unwrap_or(0),
        ..Commands::default()
    };
    for &index in &synthetic.loaded_dylibs {
        let Some(dylib) = collected.dylibs.get(index) else {
            continue;
        };
        commands.dylibs.push(DylibLoad {
            cmd: DylibLoad::command(
                dylib.mode,
                synthetic
                    .dylib_all_weak
                    .get(index)
                    .copied()
                    .unwrap_or(false),
            ),
            name: dylib.install_name.clone(),
            current_version: dylib.current_version.0,
            compatibility_version: dylib.compatibility_version.0,
        });
    }
    // Two-level namespace images set MH_NOUNDEFS even with flat lookups
    // (`-undefined dynamic_lookup`), as ld64 and lld do.
    commands.no_undefs = !config.flat_namespace;
    // `-init`: LC_ROUTINES_64, its address filled in once known.
    commands.init_address = options.init.as_ref().map(|_| 0);
    let (_, commands_size) = write::commands_size(config, &layout, &commands);
    let header_size = config
        .mach_header_size()
        .saturating_add(commands_size)
        .saturating_add(write::headerpad(config, &commands));
    layout.assign_addresses(&link, header_size)?;
    fill_section_indices(&mut layout, &synthetic);
    let thunks = super::thunks::plan(&link, &mut layout, &synthetic, header_size)?;

    // `__unwind_info` was sized with an upper bound; its exact size is known
    // once the code has addresses (which it does not change: it follows all
    // code), so shrink it and lay out the rest again.
    let mut unwind_info = Vec::new();
    if unwind_plan.size() > 0 {
        for _ in 0..2 {
            unwind_info = super::unwind::build(
                &Addresses {
                    link: &link,
                    layout: &layout,
                    synthetic: &synthetic,
                    thunks: &thunks,
                },
                &unwind_plan,
            )?;
            let exact = to_u64(unwind_info.len());
            let Some(section) = layout
                .sections
                .iter_mut()
                .find(|s| s.kind == layout::SectionKind::UnwindInfo)
            else {
                break;
            };
            if section.size == exact {
                break;
            }
            section.size = exact;
            layout.assign_addresses(&link, header_size)?;
        }
    }

    let addresses = Addresses {
        link: &link,
        layout: &layout,
        synthetic: &synthetic,
        thunks: &thunks,
    };
    if let Some(id) = entry_id
        && let Some(crate::macho::reloc::Value::Address(address)) = addresses.symbol(id)
    {
        commands.entry_offset = address.saturating_sub(addresses.header_address());
    }
    if let Some(init) = &options.init {
        let address = link
            .symbols
            .lookup(&crate::symbols::SymbolName::new(init.as_bytes()))
            .and_then(|id| addresses.symbol(id));
        match address {
            Some(crate::macho::reloc::Value::Address(address)) => {
                commands.init_address = Some(address);
            }
            _ => {
                return Err(Error::Option(format!(
                    "-init: {init} is not defined in the output"
                )));
            }
        }
    }

    options.check_cancelled()?;
    let linkedit_start = layout.segment(b"__LINKEDIT").map_or(0, |s| s.fileoff);
    let mut image = vec![0u8; to_usize(linkedit_start)];
    // The lazy binding stream: `__stub_helper` holds the offsets into it.
    let lazy_slots: Vec<(u64, &scan::Import)> = synthetic
        .lazy
        .iter()
        .take(synthetic.lazily_bound)
        .filter_map(|&id| {
            let import = *synthetic.import_index.get(id.index())?;
            Some((
                addresses.lazy_pointer(id)?,
                synthetic.imports.get(to_usize(u64::from(import)))?,
            ))
        })
        .collect();
    if lazy_slots.len() != synthetic.lazily_bound {
        return Err(Error::Internal(
            "lazily bound stub without an import".into(),
        ));
    }
    let (lazy_bind, lazy_bind_offsets) = fixups::lazy_bind(&layout, &lazy_slots)?;
    let pointer_fixups =
        sections::write(&addresses, &sectcreate_data, &lazy_bind_offsets, &mut image)?;
    super::unwind::write(&layout, &unwind_info, &mut image)?;
    super::eh_frame::write(&addresses, &eh_frame_plan, &mut image)?;

    // __LINKEDIT.
    let mut linkedit = Linkedit::default();
    let base = addresses.header_address();
    if config.chained_fixups {
        linkedit.chained_fixups = fixups::chained(
            &layout,
            base,
            config.page_size,
            config.pointer_format,
            &pointer_fixups,
            &synthetic.imports,
            &mut image,
        )?;
    } else {
        let weak_targets: Vec<Option<u64>> = synthetic
            .imports
            .iter()
            .map(|i| addresses.weak_definition(i.symbol))
            .collect();
        let opcodes = fixups::opcodes(
            &layout,
            &pointer_fixups,
            &synthetic.imports,
            &weak_targets,
            config.is64(),
            &mut image,
        )?;
        linkedit.rebase = opcodes.rebase;
        linkedit.bind = opcodes.bind;
        linkedit.weak_bind = opcodes.weak_bind;
        linkedit.lazy_bind = lazy_bind;
    }
    let tables = symtab::build(&addresses, options, filter, config.debug_map);
    linkedit.exports = trie::build(&tables.exports);
    super::buf::pad_to(&mut linkedit.exports, 8);
    if commands.function_starts {
        linkedit.function_starts = symtab::function_starts(&addresses);
    }
    if commands.data_in_code {
        linkedit.data_in_code = symtab::data_in_code(&addresses);
    }
    linkedit.symbols = tables.symbols;
    linkedit.symbol_counts = (tables.count, tables.locals, tables.extdefs, tables.undefs);
    linkedit.indirect = tables.indirect;
    linkedit.indirect_count = tables.indirect_count;
    linkedit.strings = tables.strings;
    if tables
        .exports
        .iter()
        .any(|e| e.flags & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION != 0)
    {
        commands.extra_flags |= MH_WEAK_DEFINES;
    }
    if synthetic.imports.iter().any(|i| {
        i.ordinal == crate::macho::read::consts::BIND_SPECIAL_DYLIB_WEAK_LOOKUP
            || matches!(
                link.defs.get(i.symbol.index()),
                Some(SymbolDef::Dylib { weak: true, .. })
            )
    }) {
        commands.extra_flags |= MH_BINDS_TO_WEAK;
    }

    let offsets = linkedit.offsets(linkedit_start, config);
    let signature_size = if config.sign {
        codesign::signature_size(&config.identifier, offsets.signature)
    } else {
        0
    };
    let end = if config.sign {
        offsets.signature.saturating_add(signature_size)
    } else {
        offsets.signature
    };
    if let Some(segment) = layout.segments.iter_mut().find(|s| s.name == b"__LINKEDIT") {
        segment.filesize = end.saturating_sub(segment.fileoff);
        segment.vmsize = align_up(segment.filesize, config.page_size);
    }
    image.resize(to_usize(end), 0);
    linkedit.copy_into(&mut image, &offsets)?;
    let uuid_at = write::write_header(
        &HeaderInput {
            config,
            layout: &layout,
            commands: &commands,
            linkedit: &linkedit,
            offsets: &offsets,
            signature_size,
        },
        &mut image,
    )?;
    if let Some(at) = uuid_at {
        let hashed = image.get(..to_usize(offsets.signature)).unwrap_or(&image);
        let mut uuid = Md5::digest(hashed);
        uuid[6] = (uuid[6] & 0x0f) | 0x30;
        uuid[8] = (uuid[8] & 0x3f) | 0x80;
        if let Some(slot) = image.get_mut(at..at.saturating_add(16)) {
            slot.copy_from_slice(&uuid);
        }
    }
    if config.sign {
        let text = layout.segment(b"__TEXT");
        codesign::write_signature(
            &mut image,
            &SignatureInput {
                identifier: &config.identifier,
                code_limit: offsets.signature,
                exec_seg_base: text.map_or(0, |s| s.fileoff),
                exec_seg_limit: text.map_or(0, |s| s.filesize),
                main_binary: config.is_exec(),
            },
        )?;
    }
    super::map::render(&mut reports.map, options, &link, &layout, Some(&synthetic));
    Ok(Attempt::Done(image))
}

/// Sets `reserved1` of the sections the indirect symbol table indexes.
fn fill_section_indices(layout: &mut Layout, synthetic: &scan::Synthetic) {
    let got = u32::try_from(synthetic.got_slots()).unwrap_or(0);
    let auth_got = u32::try_from(synthetic.auth_got.len()).unwrap_or(0);
    let tlv = u32::try_from(synthetic.thread_ptrs.len()).unwrap_or(0);
    for section in &mut layout.sections {
        section.reserved1 = match section.kind {
            layout::SectionKind::Got => 0,
            layout::SectionKind::AuthGot => got,
            layout::SectionKind::ThreadPtrs => got.saturating_add(auth_got),
            layout::SectionKind::Stubs => got.saturating_add(auth_got).saturating_add(tlv),
            layout::SectionKind::LazyPointers => got
                .saturating_add(auth_got)
                .saturating_add(tlv)
                .saturating_add(u32::try_from(synthetic.stubs.len()).unwrap_or(0)),
            _ => section.reserved1,
        };
    }
}
