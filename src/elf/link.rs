//! The ELF link driver: runs the pipeline in `docs/architecture.md` for an ELF
//! target, from resolved options to a written output file.
//!
//! Each stage lives in its own module; this file only sequences them and
//! turns problems into diagnostics:
//!
//! 1. [`inputs`]: search paths, archives, input scripts; then the thread
//!    pool is sized from the input size unless `--threads` was given (in a
//!    pool of more than 16 threads, every stage but the relocation scan and
//!    section merging runs in a pool of 16: see `Narrow`);
//! 2. [`resolve_symbols_with`] with [`ElfRules`], claiming COMDAT groups as
//!    rounds load files ([`resolve::ComdatHook`]), then dropping the
//!    discarded copies' sections;
//! 3. [`place`]: output section assignment;
//! 4. linker-defined symbols ([`defined`]);
//! 5. `.eh_frame` splitting, `--gc-sections` and `--why-live` ([`gc`]);
//! 6. the relocation scan ([`scan`]) and undefined symbols;
//! 7. common symbols, merged sections, `--icf` ([`icf`]), live `.eh_frame`
//!    records;
//! 8. synthetic sections and the symbol table plan;
//! 9. [`layout`], symbol addresses, [`write`](mod@write), and the link map
//!    ([`map`]).
//!
//! Relocatable output (`-r`) leaves after step 2: optional `--gc-sections`
//! (which then needs `-e` or `-u` roots), then [`relocatable`].

use rayon::prelude::*;

use crate::args::{LinkOptions, OutputKind, StripMode};
use crate::debug::tombstone::{Style as TombstoneStyle, Tombstones};
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::elf::read::consts::{SHF_EXECINSTR, SHT_LLVM_DEPENDENT_LIBRARIES};
use crate::elf::read::{Elf32Be, Elf32Le, Elf64Be, Elf64Le, ElfKind};
use crate::error::{Error, Result};
use crate::input::FileTable;
use crate::output::OutputFile;
use crate::passes::IcfMode;
#[cfg(doc)]
use crate::symbols::resolve_symbols_with;
use crate::symbols::{Resolution, SymbolName, SymbolTable};

use super::arch::arm::cmse;
use super::common;
use super::defined;
use super::depfile;
use super::dso;
use super::dynsym;
use super::ehframe;
use super::export::{self, Mode};
use super::gc;
use super::icf;
use super::inputs::{self, InternalNames, parse_number};
use super::layout::{self, LayoutInput, TrailerSizes};
use super::map;
use super::merge;
use super::object::{ParseConfig, SectionKind, WrapTable};
use super::place;
use super::refs::{Def, Refs};
use super::reloc;
use super::relocatable;
use super::reports;
use super::resolve::{self, ElfRules};
use super::rules::RuleSet;
use super::scan::{self, UndefinedRef};
use super::sections::Sections;
use super::symtab;
use super::synth::{self, Synth};
use super::values::Addresses;
use super::write::{self, WriteInput};
use super::xref;

/// At most this many references are listed per undefined symbol.
const MAX_REFERENCES: usize = 3;

/// Links an ELF output described by `options`.
///
/// Called by [`crate::link`] inside a rayon pool sized by `--threads`.
///
/// # Errors
///
/// Returns [`Error::Unimplemented`] for output formats qld does not write,
/// [`Error::Reported`] when errors were reported to `diagnostics`, and any
/// I/O or parse error.
pub(crate) fn link(options: &LinkOptions, diagnostics: &dyn DiagnosticSink) -> Result<()> {
    // `-plugin` needs no check here: compiler drivers always pass it, and
    // an IR input that no plugin claims is reported when it is loaded.
    options.with_inputs(|options| link_command(options, diagnostics))
}

fn link_command(options: &LinkOptions, diagnostics: &dyn DiagnosticSink) -> Result<()> {
    let mut prepared = super::script_layout::prepare(options)?;
    for warning in &prepared.warnings {
        diagnostics.emit(Diagnostic::warning(warning.clone()));
    }
    check_supported(&prepared.options)?;
    add_package_note(&mut prepared.options, diagnostics)?;
    if prepared.options.kind == OutputKind::Relocatable && crate::hunk::wanted(&prepared.options) {
        // A Hunk object is the ELF one in another container.
        let elf = crate::args::OutputBuffer::new();
        let options = crate::hunk::object_options(&prepared.options, &elf);
        let wanted = std::mem::replace(&mut prepared.options, options);
        link_prepared(&prepared, diagnostics)?;
        return crate::hunk::write_object(&wanted, &elf);
    }
    link_prepared(&prepared, diagnostics)
}

/// `--package-metadata`: adds the object with the note after the inputs.
fn add_package_note(options: &mut LinkOptions, diagnostics: &dyn DiagnosticSink) -> Result<()> {
    let Some(json) = &options.package_metadata else {
        return Ok(());
    };
    if json.is_empty() {
        diagnostics.emit(Diagnostic::warning(
            "--package-metadata is empty, ignoring".to_owned(),
        ));
        return Ok(());
    }
    let object = crate::elf::read::format::with_format!(input_kind(options), |F| {
        super::binary_input::package_note::<F>(json)?
    });
    let position = options
        .inputs
        .last()
        .map_or(0, |input| input.position.saturating_add(1));
    options.inputs.push(crate::args::InputSpec {
        kind: crate::args::InputKind::Bytes {
            name: super::binary_input::PACKAGE_NOTE.into(),
            data: object.into(),
        },
        attrs: crate::args::InputAttrs::default(),
        position,
    });
    Ok(())
}

/// [`link`], with the scripts read and the options settled.
fn link_prepared(
    prepared: &super::script_layout::Prepared,
    diagnostics: &dyn DiagnosticSink,
) -> Result<()> {
    // The class and byte order are chosen once, here: everything below is
    // generic over them, so the pipeline is monomorphized and never checks
    // either at run time. Only the combinations some architecture uses are
    // instantiated.
    match input_kind(&prepared.options) {
        ElfKind::Elf64Le => link_as::<Elf64Le>(prepared, diagnostics),
        ElfKind::Elf32Le => link_as::<Elf32Le>(prepared, diagnostics),
        ElfKind::Elf64Be => link_as::<Elf64Be>(prepared, diagnostics),
        ElfKind::Elf32Be => link_as::<Elf32Be>(prepared, diagnostics),
    }
}

/// The ELF class and byte order after scripts and inputs selected a target.
pub(crate) fn input_kind(options: &LinkOptions) -> ElfKind {
    super::arch::Arch::from_target(options.target.unwrap_or_else(super::target::default_target))
        .map_or(ElfKind::Elf64Le, super::arch::Arch::kind)
}

fn link_as<F: crate::elf::read::ElfFormat>(
    prepared: &super::script_layout::Prepared,
    diagnostics: &dyn DiagnosticSink,
) -> Result<()> {
    let options = &prepared.options;
    let timer = crate::output::timing::Timer::new(options);
    let lap = |what: &str| timer.stage(what);
    let report_times = || timer.write();

    let wrap = WrapTable::new(&options.wrap);
    let mut internal = InternalNames::new(options);
    prepared.add_internal_names(&mut internal.names);
    let mut script = prepared.script.as_ref();
    let table = FileTable::for_link(options);
    let config = ParseConfig {
        strip_debug: options.strip >= StripMode::Debug,
        no_merge: options.no_merge && options.kind != OutputKind::Relocatable,
        wrap: &wrap,
        table: &table,
    };
    // Running inside a pool the caller installed, without `--threads`:
    // that pool is the caller's to size, so the link uses it as it is and
    // builds none of its own. `--threads` means the pool around this call
    // is one qld built for this link (see `crate::link`), which qld may
    // narrow.
    let caller_pool = options.threads.is_none() && rayon::current_thread_index().is_some();
    // Without `--threads` and outside a caller's pool, the link runs in
    // pools of its own and never starts rayon's global pool (one thread per
    // core): mapping the inputs gains nothing from more than a few threads,
    // and 849 objects took 50 ms on 64 threads against 10 ms on 16.
    let own_pools = options.threads.is_none() && !caller_pool;
    // With `--threads` above MAX_DEFAULT_THREADS, the stages that get
    // slower with more threads run in a pool of MAX_DEFAULT_THREADS; see
    // `Narrow`.
    let mut narrow = Narrow {
        pool: (options.threads.is_some() && rayon::current_num_threads() > MAX_DEFAULT_THREADS)
            .then(|| thread_pool(MAX_DEFAULT_THREADS))
            .transpose()?,
        widen: None,
    };
    let mut inputs = if own_pools {
        let threads = available_threads().min(INPUT_THREADS);
        thread_pool(threads)?
            .install(|| inputs::collect::<F>(options, &table, &internal, config, diagnostics))?
    } else {
        narrow.run(|| inputs::collect::<F>(options, &table, &internal, config, diagnostics))?
    };
    lap("inputs");
    // Relocatable output follows GNU ld's built-in `-r` layout of the
    // architecture, where qld has it (all but m68k).
    let relocatable_default =
        prepared.relocatable_default(super::arch::Arch::of(options, &inputs.files))?;
    if let Some(default) = &relocatable_default {
        script = Some(default);
    }
    options.check_cancelled()?;
    let threads = input_sized_threads::<F>(options, &table, own_pools);
    if own_pools
        && threads == Some(MAX_DEFAULT_THREADS)
        && available_threads() > MAX_DEFAULT_THREADS
    {
        narrow.widen = Some(available_threads());
    }
    match threads {
        Some(threads) => thread_pool(threads)?.install(|| {
            link_inputs(
                options,
                diagnostics,
                &mut inputs,
                &internal,
                script,
                &table,
                &prepared.files,
                &lap,
                &report_times,
                &narrow,
            )
        }),
        None => link_inputs(
            options,
            diagnostics,
            &mut inputs,
            &internal,
            script,
            &table,
            &prepared.files,
            &lap,
            &report_times,
            &narrow,
        ),
    }
}

/// A pool of [`MAX_DEFAULT_THREADS`] threads for the stages that do not
/// scale past it, when `--threads` asked for a larger pool; `None`
/// otherwise, including in a pool the caller installed, which is the
/// caller's to size.
///
/// Past 16 threads, most stages get slower on the 32-core development
/// machine, not faster: idle rayon workers spin looking for work between
/// the many short parallel steps, share cores with the busy ones, and page
/// faults and `mmap` contend in the kernel. Measured at 16 and 64 threads
/// (clang, `libclang-cpp`, clang with debug information): mapping the
/// inputs took 5 ms against 28-53 ms (1,014 objects), resolution 50
/// against 62 ms, the dynamic symbol plan 15 against 24 ms, layout 9
/// against 15 ms, and the write of a 1.2 GiB output 353 against 451 ms.
/// The relocation scan and section merging still gain from the larger pool
/// (merging clang's 18 million debug strings: 182 ms on 16 threads, 153 on
/// 64), so they keep it. With this, `--threads=64` links as fast as 16
/// threads or faster: clang 155 ms against 203 before, clang with debug
/// information 670 against 771, `libclang-cpp` 121 against 189.
///
/// The other way round, a large link in qld's own pool of 16 threads merges
/// sections in a pool of one thread per core when there are many pieces
/// (`widen`, see [`merge::merge`]).
struct Narrow {
    pool: Option<rayon::ThreadPool>,
    /// Threads for section merging, when they are more than the link's.
    widen: Option<usize>,
}

impl Narrow {
    /// Runs `op` in the narrow pool, if there is one.
    fn run<R: Send>(&self, op: impl FnOnce() -> R + Send) -> R {
        match &self.pool {
            Some(pool) => pool.install(op),
            None => op(),
        }
    }
}

/// Threads used to map and index the inputs when `--threads` is not given.
const INPUT_THREADS: usize = 16;

/// The number of threads this process may run: the available parallelism.
fn available_threads() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// A rayon pool of `threads` threads.
fn thread_pool(threads: usize) -> Result<rayon::ThreadPool> {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|e| Error::Internal(format!("cannot create thread pool: {e}")))
}

/// The names in the `--retain-symbols-file`: words separated by white
/// space, as in GNU ld.
fn read_retained(options: &LinkOptions) -> Result<Option<std::collections::HashSet<Vec<u8>>>> {
    let Some(path) = &options.retain_symbols_file else {
        return Ok(None);
    };
    let text = options.read_input(path)?;
    Ok(Some(
        text.split(u8::is_ascii_whitespace)
            .filter(|name| !name.is_empty())
            .map(<[u8]>::to_vec)
            .collect(),
    ))
}

/// Rejects options whose effect is not implemented yet, rather than
/// silently producing a different binary.
fn check_supported(options: &LinkOptions) -> Result<()> {
    if let Some(path) = super::separate_debug::debug_path(options) {
        if options.separate_debug_buffer.is_none() && path == options.output_path() {
            return Err(Error::Option(
                "the separate debug file must differ from the output".into(),
            ));
        }
        if let (Some(main), Some(debug)) = (&options.output_buffer, &options.separate_debug_buffer)
            && main.same_buffer(debug)
        {
            return Err(Error::Option(
                "the main and separate debug buffers must be distinct".into(),
            ));
        }
    }
    let target = options.target.unwrap_or_else(super::target::default_target);
    let kind = input_kind(options);
    if kind.endianness() != target.endian
        || kind.pointer_width() != target.pointer_width
        || super::arch::Arch::from_target(target).is_none()
    {
        return Err(Error::Unimplemented(format!(
            "ELF output for {}",
            crate::args::print::bfd_target_name(target)
        )));
    }
    if let Some(crate::args::OutputFormat::Bfd(name)) = &options.output_format
        && name != crate::hunk::FORMAT_NAME
    {
        let Some(requested) = super::target::from_format(name) else {
            return Err(Error::Unimplemented(format!("--oformat {name}")));
        };
        if requested.arch != target.arch
            || requested.endian != target.endian
            || requested.pointer_width != target.pointer_width
            || crate::args::print::bfd_target_name(requested)
                != crate::args::print::bfd_target_name(target)
        {
            return Err(Error::Option(format!(
                "output format {name} is incompatible with {}",
                crate::args::print::bfd_target_name(target)
            )));
        }
    }
    if options.strip == StripMode::Lines {
        for (enabled, flag) in [
            (options.kind == OutputKind::Relocatable, "-r"),
            (options.emit_relocs, "--emit-relocs"),
            (options.gdb_index, "--gdb-index"),
            (options.debug_names, "--debug-names"),
        ] {
            if enabled {
                return Err(Error::Option(format!(
                    "--strip-debug-non-line and {flag} may not be used together"
                )));
            }
        }
    }
    if options.no_define_common && options.kind != OutputKind::Shared {
        // Also `INHIBIT_COMMON_ALLOCATION` in a script.
        return Err(Error::Option(
            "--no-define-common may not be used without -shared".into(),
        ));
    }
    if options.kind == OutputKind::Relocatable {
        if options.gdb_index {
            return Err(Error::Option(
                "-r and --gdb-index may not be used together".into(),
            ));
        }
        if options.debug_names {
            return Err(Error::Option(
                "-r and --debug-names may not be used together".into(),
            ));
        }
        // `--symbol-ordering-file` and the call graph options order
        // nothing in relocatable output, as with lld: the final link
        // orders the sections.
    }
    if options.spare_program_headers != 0
        && options
            .output_format
            .as_ref()
            .is_some_and(crate::args::OutputFormat::is_raw)
    {
        return Err(Error::Option(
            "--spare-program-headers needs ELF output".into(),
        ));
    }
    if options.separate_debug_file.is_some()
        && (options.kind == OutputKind::Relocatable
            || options
                .output_format
                .as_ref()
                .is_some_and(crate::args::OutputFormat::is_raw))
    {
        return Err(Error::Option(
            "--separate-debug-file needs an ELF executable or shared object output".into(),
        ));
    }
    for (name, expr) in &options.defsym {
        defined::defsym_assignment(name, expr)?;
    }
    Ok(())
}

/// Input bytes per worker thread when `--threads` is not given.
const BYTES_PER_THREAD: u64 = 4 << 20;
/// Most threads used when `--threads` is not given.
const MAX_DEFAULT_THREADS: usize = 16;

/// The thread count for a link whose thread count was not set explicitly:
/// one thread per [`BYTES_PER_THREAD`] of input, at most
/// [`MAX_DEFAULT_THREADS`] and the available parallelism. `None` keeps the
/// current pool, which is what a link inside a caller's pool always gets:
/// that pool is the caller's to size.
///
/// Small links are dominated by the fixed cost of spreading tiny tasks over
/// many threads (a static "hello world" takes 10 ms on one thread and 28 ms
/// on 64). The output does not depend on the thread count.
fn input_sized_threads<F: crate::elf::read::ElfFormat>(
    options: &LinkOptions,
    table: &FileTable,
    own_pools: bool,
) -> Option<usize> {
    if options.threads.is_some() {
        return None;
    }
    let top_level = || table.iter().filter(|(_, file)| file.parent().is_none());
    let mut bytes: u64 = top_level()
        .map(|(_, file)| u64::try_from(file.data().len()).unwrap_or(u64::MAX))
        .fold(0u64, u64::saturating_add);
    // Compressed debug sections count at their uncompressed size: inflating
    // them and writing them out is the work (256 objects whose 320 MiB of
    // debug information compress to under a megabyte linked on one thread).
    // Only links that would get fewer than the most threads look, and only
    // at section headers.
    let most = BYTES_PER_THREAD.saturating_mul(MAX_DEFAULT_THREADS as u64);
    if bytes < most {
        for (_, file) in top_level() {
            bytes = bytes.saturating_add(compressed_growth::<F>(file));
            if bytes >= most {
                break;
            }
        }
    }
    let wanted = usize::try_from(bytes.div_ceil(BYTES_PER_THREAD))
        .unwrap_or(usize::MAX)
        .clamp(1, MAX_DEFAULT_THREADS);
    own_pools.then(|| wanted.min(available_threads()))
}

/// How many bytes the compressed sections of a relocatable ELF input grow
/// by when inflated (0 for anything else, and for malformed files, which
/// parsing reports later).
fn compressed_growth<F: crate::elf::read::ElfFormat>(file: &crate::input::InputFile) -> u64 {
    use crate::elf::read::{ObjectFile, Source};
    use crate::input::FileFormat;
    if !matches!(file.format(), FileFormat::Elf(ident) if ident.is_relocatable()) {
        return 0;
    }
    let Ok(object) = ObjectFile::<F>::parse(file.data(), Source::new(file.path())) else {
        return 0;
    };
    object
        .elf()
        .sections()
        .iter()
        .filter(|header| header.is_compressed())
        .filter_map(|header| {
            let (chdr, _) = object.compressed_data(&header).ok()??;
            Some(chdr.ch_size.saturating_sub(header.sh_size))
        })
        .fold(0u64, u64::saturating_add)
}

/// Drops every input section that `drop` picks.
fn discard_where<F: crate::elf::read::ElfFormat>(
    files: &[inputs::ElfInput<'_, F>],
    sections: &mut Sections,
    drop: impl Fn(&super::object::InputSection<'_>) -> bool,
) {
    for (file_index, file) in files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        for (index, _) in object
            .sections
            .iter()
            .enumerate()
            .filter(|(_, section)| drop(section))
        {
            let id = u32::try_from(index)
                .ok()
                .and_then(|index| sections.id(file_index, index));
            if let Some(slot) = id.and_then(|id| sections.live.get_mut(id.index())) {
                *slot = false;
            }
        }
    }
}

/// Warns as GNU ld does when `-z dynamic-undefined-weak` or `-z
/// nodynamic-undefined-weak` cannot be honored: on a target that does not
/// have them, and the first of them in an executable without a dynamic
/// linker.
fn warn_undefined_weak(
    options: &LinkOptions,
    arch: super::arch::Arch,
    diagnostics: &dyn DiagnosticSink,
) {
    let Some(dynamic) = options.dynamic_undefined_weak else {
        return;
    };
    let executable = !matches!(options.kind, OutputKind::Shared | OutputKind::Relocatable);
    if !arch.has_undefined_weak_options() || dynamic && executable && options.no_dynamic_linker {
        let no = if dynamic { "" } else { "no" };
        diagnostics.emit(Diagnostic::warning(format!(
            "-z {no}dynamic-undefined-weak ignored"
        )));
    }
}

/// Everything after input collection, run in the link's thread pool.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn link_inputs<'a, F: crate::elf::read::ElfFormat>(
    options: &LinkOptions,
    diagnostics: &'a dyn DiagnosticSink,
    inputs: &mut inputs::Inputs<'a, F>,
    internal: &InternalNames,
    script: Option<&'a super::script_layout::LayoutScript>,
    table: &FileTable,
    scripts: &[std::path::PathBuf],
    lap: &(dyn Fn(&str) + Sync),
    report_times: &(dyn Fn() -> Result<()> + Sync),
    narrow: &Narrow,
) -> Result<()> {
    // Before the hook that tells the caller the output is complete.
    let complete = |output: OutputFile, debug: Option<OutputFile>| -> Result<()> {
        crate::diag::check_errors(options, diagnostics)?;
        if let Some(dependencies) = depfile::DependencyFile::new(options, scripts, table) {
            dependencies.write()?;
        }
        crate::output::archive::write(options, table)?;
        report_times()?;
        crate::output::reproduce::write(options)?;
        if let Some(debug) = debug {
            debug.finish()?;
        }
        let finished = output.finish()?;
        options.report_output(finished.stats().bytes);
        options.output_complete();
        Ok(())
    };
    let rules = ElfRules {
        allow_multiple_definition: options.allow_multiple_definition,
        fortran_common: options.fortran_common,
    };
    // Resolution, and LTO when a plugin claims IR inputs (`lto` module).
    let (mut symbols, mut resolution, lto) =
        narrow.run(|| super::lto::resolve(options, diagnostics, &rules, inputs))?;
    if options.dependent_libraries && options.kind != OutputKind::Relocatable {
        // Members the libraries bring in may name further libraries.
        let mut seen = std::collections::HashSet::new();
        let mut before = inputs.files.len();
        while inputs::add_dependent_libraries(
            inputs,
            options,
            |file| resolution.is_live(file),
            &mut seen,
            diagnostics,
        )? {
            for (index, file) in inputs.files.iter_mut().enumerate() {
                // Files added just now start as they are.
                let live = index < before && resolution.is_live(crate::ids::FileId::new(index));
                file.prepare_after_lto(live);
            }
            before = inputs.files.len();
            (symbols, resolution) =
                narrow.run(|| super::lto::resolve_again(options, &rules, inputs))?;
        }
    }
    // Trace the complete set, including libraries requested by .deplibs.
    depfile::trace(options, table);
    // ARMv8-M entry functions get their secure gateway veneers.
    let mut gateways = cmse::Gateways::default();
    if F::WORD_SIZE == 4
        && options.kind != OutputKind::Relocatable
        && super::arch::Arch::of(options, &inputs.files).is_arm()
    {
        gateways = cmse::gateways(options, script, diagnostics, inputs, &symbols, &resolution)?;
        if gateways.added {
            (symbols, resolution) =
                narrow.run(|| super::lto::resolve_again(options, &rules, inputs))?;
        }
    }
    let files = &inputs.files;
    narrow.run(|| dso::bind_unextracted(files, &symbols, &resolution));
    // PowerPC64 ELFv1: `.name` stands for the code of `name`.
    let dot_symbols = if options.kind != OutputKind::Relocatable
        && super::arch::Arch::of(options, files) == super::arch::Arch::Ppc64Be
    {
        super::arch::ppc64_dot::bind(files, &mut symbols)
    } else {
        Vec::new()
    };
    lap("resolution");
    options.check_cancelled()?;

    let mut sections = narrow.run(|| Sections::new(files, &resolution))?;
    if options.discard_sframe {
        discard_where(files, &mut sections, |section| section.name == b".sframe");
    }
    if options.dependent_libraries && options.kind != OutputKind::Relocatable {
        discard_where(files, &mut sections, |section| {
            section.header.sh_type == SHT_LLVM_DEPENDENT_LIBRARIES
        });
    }
    if options.mark_plt && !super::arch::Arch::of(options, files).has_mark_plt() {
        diagnostics.emit(Diagnostic::warning("-z mark-plt ignored".to_owned()));
    }
    warn_undefined_weak(options, super::arch::Arch::of(options, files), diagnostics);
    let relocatable = options.kind == OutputKind::Relocatable;
    if relocatable {
        relocatable::revive_sections(files, &mut sections, options);
    } else if options.emit_relocs {
        // GNU ld keeps `.note.GNU-stack` as an output section with -q.
        relocatable::revive_named(files, &mut sections, b".note.GNU-stack");
    }
    if options
        .output_format
        .as_ref()
        .is_some_and(crate::args::OutputFormat::is_raw)
    {
        // Raw formats link through BFD's generic linker, which copies
        // property notes rather than merging them.
        relocatable::revive_named(files, &mut sections, b".note.gnu.property");
    }
    let (mut errors, cref) = narrow.run(|| {
        resolve::deduplicate_comdat(files, &mut sections);
        let errors =
            resolve::report_duplicates(files, &resolution, &sections, options, diagnostics)
                .saturating_add(super::tls_mismatch::report(
                    files,
                    &symbols,
                    &resolution,
                    options.demangle,
                    diagnostics,
                ));
        report_gnu_warnings(files, &symbols, diagnostics);
        xref::trace_symbols(files, &resolution, options, diagnostics);
        xref::warn_common(files, &resolution, options, diagnostics);
        if options.print_dependencies {
            xref::print_dependencies(
                &Refs {
                    files,
                    symbols: &symbols,
                    resolution: &resolution,
                    sections: &sections,
                },
                options,
            );
        }
        let cref = xref::cross_reference(files, &symbols, &resolution, options);
        (errors, cref)
    });
    if options.no_define_common {
        narrow.run(|| common::undefine(&mut inputs.files, &symbols, &resolution));
    }
    let files = &inputs.files;

    if relocatable {
        let arch = super::arch::Arch::of(options, files);
        errors = errors.saturating_add(check_flags(arch, false, files, diagnostics));
        errors = errors.saturating_add(reports::inputs(
            files,
            &resolution,
            options,
            arch,
            diagnostics,
        ));
        if errors > 0 && !options.noinhibit_exec {
            return Err(Error::Reported { errors });
        }
        let output = link_relocatable(
            options,
            diagnostics,
            files,
            &symbols,
            &resolution,
            sections,
            internal,
            script,
            cref.as_deref(),
            lap,
        )?;
        lto.finish(diagnostics)?;
        return complete(output, None);
    }

    if options
        .inputs
        .iter()
        .any(|spec| spec.attrs.imported_sections.is_some())
    {
        super::just_symbols::finalize_commons(files, &symbols, &resolution);
    }
    let mut placed = Placed {
        options,
        files,
        symbols: &mut symbols,
        resolution: &mut resolution,
        rules: &rules,
        dot_symbols: &dot_symbols,
        gateways: &gateways,
        internal,
        script,
        errors,
        cref: cref.as_deref(),
        lap,
        narrow,
    };
    let (output, debug) = if options.non_contiguous_regions && script.is_some() {
        let mut refit = super::script_layout::Refit::default();
        loop {
            let result = link_placed(&mut placed, sections.clone(), &refit, Some(&refit));
            if result.is_err() && refit.advance() {
                options.check_cancelled()?;
                continue;
            }
            refit.report(diagnostics);
            break result?;
        }
    } else {
        link_placed(&mut placed, sections, diagnostics, None)?
    };
    lto.finish(diagnostics)?;
    // Freeing the link's data and unmapping the inputs come after this.
    complete(output, debug)
}

/// What [`link_placed`] works on: the inputs with their symbols resolved.
struct Placed<'p, 'a, F: crate::elf::read::ElfFormat> {
    options: &'p LinkOptions,
    files: &'p [inputs::ElfInput<'a, F>],
    symbols: &'p mut SymbolTable<'a>,
    resolution: &'p mut Resolution<'a>,
    rules: &'p ElfRules,
    /// PowerPC64 ELFv1 dot symbols ([`super::arch::ppc64_dot`]).
    dot_symbols: &'p [super::arch::ppc64_dot::Pair],
    /// The secure gateway veneers of an ARMv8-M link.
    gateways: &'p cmse::Gateways,
    internal: &'p InternalNames,
    script: Option<&'a super::script_layout::LayoutScript>,
    /// Errors reported so far.
    errors: usize,
    /// The cross reference table for the map.
    cref: Option<&'p str>,
    lap: &'p (dyn Fn(&str) + Sync),
    narrow: &'p Narrow,
}

/// The link from placement to the written output. With
/// `--enable-non-contiguous-regions` this runs again, with what `refit`
/// noted, while layout finds sections that do not fit
/// ([`super::script_layout::refit`]).
#[allow(clippy::too_many_lines)]
fn link_placed<F: crate::elf::read::ElfFormat>(
    placed: &mut Placed<'_, '_, F>,
    mut sections: Sections,
    diagnostics: &dyn DiagnosticSink,
    refit: Option<&super::script_layout::Refit>,
) -> Result<(OutputFile, Option<OutputFile>)> {
    let Placed {
        options,
        files,
        ref mut symbols,
        ref mut resolution,
        rules,
        dot_symbols,
        gateways,
        internal,
        script,
        mut errors,
        cref,
        lap,
        narrow,
    } = *placed;
    let arch = super::arch::Arch::of(options, files);
    let mode =
        Mode::new(options, files.iter().any(|f| f.shared.is_some())).weak_undefined(options, arch);
    let section_exports = options
        .version_exports_section
        .as_deref()
        .map(|name| export::collect_exports(name, files, &mut sections))
        .transpose()?;
    let mut rule_set = RuleSet::for_link(script, arch);
    rule_set.by_name = script.is_none() && crate::hunk::wanted(options);
    dso::mark_forced_undefined(symbols, options);
    // Which shared objects the output needs and where input sections go are
    // independent passes; neither keeps every thread busy.
    let (needed, mut placement) = narrow.run(|| {
        rayon::join(
            || dso::plan_needed(files, symbols, rules, resolution),
            || place::place(&rule_set, files, &sections, options, refit),
        )
    });
    if mode.dynamic {
        dso::merge_imports(files, symbols, resolution, &needed);
    }
    let resolution: &Resolution<'_> = resolution;
    // Layout reports to the sinks of this round.
    let mut rule_set: RuleSet<'_> = rule_set;
    rule_set.diagnostics = Some(diagnostics);
    rule_set.refit = refit;
    if mode.dynamic && !mode.shared {
        narrow.run(|| dso::mark_dependency_symbols(files, symbols, &needed, options));
    }
    let always = defined::always_defined(mode, script.is_some(), files);
    for name in &always {
        symbols.intern(SymbolName::new(name.as_bytes()));
    }
    let always = always.as_slice();
    let symbols: &SymbolTable<'_> = symbols;

    if let (Some(refit), Some(script), Some(placed)) = (refit, script, &placement.script)
        && options.non_contiguous_regions_warnings
    {
        for warning in super::script_layout::matching::refit_warnings(
            script,
            placed,
            files,
            &sections,
            &placement.discarded,
            refit,
        ) {
            diagnostics.emit(Diagnostic::warning(warning));
        }
    }
    for id in &placement.discarded {
        if let Some(slot) = sections.live.get_mut(id.index()) {
            *slot = false;
        }
    }
    if crate::hunk::wanted(options) {
        let refs = Refs {
            files,
            symbols,
            resolution,
            sections: &sections,
        };
        crate::hunk::small_data::place(&refs, &mut placement, script.is_none())?;
    }
    let linker =
        narrow.run(|| defined::register(symbols, files, &placement, options, mode.dynamic, always));
    super::absolute::mark(
        symbols, files, &sections, &placement, script, options, &linker,
    );
    let (version_script, dynamic_patterns) = export::scripts_for_link(
        options,
        script.map_or(&[], |s| s.version.as_slice()),
        section_exports,
        Some(arch),
    )?;
    let retained = read_retained(options)?;
    let exports = narrow.run(|| {
        export::plan(
            files,
            symbols,
            resolution,
            &needed,
            options,
            mode,
            version_script,
            &dynamic_patterns,
            &linker,
        )
    })?;
    super::arch::ppc64_dot::settle(symbols, dot_symbols);
    if options.undefined_version == Some(false)
        && let Some(script) = &exports.script
    {
        for (name, version) in script.undefined_names(symbols) {
            diagnostics.emit(Diagnostic::error(format!(
                "{}: undefined version: {}",
                crate::hints::display_symbol(name, options.demangle),
                String::from_utf8_lossy(version)
            )));
            errors = errors.saturating_add(1);
        }
    }
    errors = errors.saturating_add(reports::inputs(
        files,
        resolution,
        options,
        arch,
        diagnostics,
    ));
    lap("placement");
    options.check_cancelled()?;

    // `--gc-sections` needs the `.eh_frame` records to follow the graph, so
    // they are split here; without it the split runs beside the relocation
    // scan (below), which needs nothing from it.
    let mut eh_frames = if options.gc_sections {
        Some(narrow.run(|| ehframe::split(files, &sections))?)
    } else {
        None
    };
    if let Some(eh_frames) = eh_frames.as_mut() {
        let refs = Refs {
            files,
            symbols,
            resolution,
            sections: &sections,
        };
        let (removed, graph) =
            narrow.run(|| gc::collect(&refs, &placement, eh_frames, &linker, internal, options))?;
        if options.print_gc_sections {
            gc::print_removed(&refs, &removed, diagnostics);
        }
        if let Some(graph) = &graph {
            gc::report_why_live(&refs, graph, &options.why_live, diagnostics);
        }
        for id in &removed {
            if let Some(slot) = sections.live.get_mut(id.index()) {
                *slot = false;
            }
        }
        eh_frames
            .sections
            .retain(|s| sections.live.get(s.id.index()).copied().unwrap_or(false));
        narrow.run(|| placement.compute_flags(files, &sections));
        lap("gc");
        options.check_cancelled()?;
    }

    let refs = Refs {
        files,
        symbols,
        resolution,
        sections: &sections,
    };
    if arch.kind() != F::KIND {
        // x32 (ELF32 x86-64) and the other ELF32 or big-endian variants of
        // a 64-bit architecture.
        return Err(Error::Unimplemented(format!(
            "linking {:?} objects for {}",
            F::KIND,
            arch.emulation()
        )));
    }
    errors = errors.saturating_add(check_flags(arch, mode.dynamic, files, diagnostics));
    let context = reloc::Context {
        mode,
        relax: options.relax,
        copy_relocs: options.copy_relocs && !synth::indirect_extern_access(arch, files, options),
        split_addresses: [
            options.ignore_function_address_equality,
            options.ignore_data_address_equality,
        ],
        keep_tls: options.no_tls_optimize
            && matches!(arch, super::arch::Arch::Ppc64 | super::arch::Arch::Ppc64Be),
        arch,
        weak_zero: reloc::Context::weak_zero(arch, mode),
        got_pointer: arch.got_pointer_symbol(symbols),
        arm_targets: super::arch::arm::Targets::new(options),
    };
    // Section merging needs neither the scan's results nor anything it
    // changes (symbol flags), and neither stage keeps every thread busy on
    // its own: they run side by side. A merge error counts only if the scan
    // reports none, as when the merge ran after it.
    // The debug indexes only read the inputs: they are built alongside.
    let ((scan, split), (merged, debug_indexes)) = rayon::join(
        || {
            rayon::join(
                || scan::scan(&refs, &context),
                || match eh_frames {
                    Some(eh_frames) => Ok(eh_frames),
                    None => ehframe::split(files, &sections),
                },
            )
        },
        || {
            rayon::join(
                || {
                    merge::merge(
                        files,
                        &sections,
                        &placement,
                        options.optimize >= 2,
                        narrow.widen,
                    )
                },
                || crate::debug::gdb_index::elf::DebugIndexes::build(&refs, options),
            )
        },
    );
    let mut eh_frames = split?;
    for file in &scan.files {
        for error in &file.errors {
            diagnostics.emit(error.clone());
            if error.severity == crate::diag::Severity::Error {
                errors = errors.saturating_add(1);
            }
        }
    }
    errors = errors.saturating_add(report_required(&refs, options, None, diagnostics));
    errors = errors.saturating_add(report_undefined(
        &refs,
        &scan,
        options,
        mode,
        &needed,
        diagnostics,
    ));
    errors = errors.saturating_add(dso::check_shlib_undefined(
        files,
        symbols,
        resolution,
        &needed,
        options,
        diagnostics,
    ));
    if scan.text_relocs() && mode.dynamic {
        let message = if mode.shared {
            "creating DT_TEXTREL in a shared object"
        } else if mode.pic {
            "creating DT_TEXTREL in a PIE"
        } else {
            "creating DT_TEXTREL in an executable"
        };
        if options.error_textrel {
            diagnostics.emit(Diagnostic::error(message.to_string()));
            errors = errors.saturating_add(1);
        } else if options.warn_textrel || mode.pic {
            diagnostics.emit(Diagnostic::warning(message.to_string()));
        }
    }
    if errors > 0 && !options.noinhibit_exec {
        return Err(Error::Reported { errors });
    }
    lap("scan");
    options.check_cancelled()?;

    let commons = narrow.run(|| common::allocate(&refs, options.sort_common, options.gc_sections));
    let mut merged = merged?;
    lap("merge");
    options.check_cancelled()?;
    let icf_mode = match options.icf {
        crate::args::IcfMode::All => Some(IcfMode::All),
        crate::args::IcfMode::Safe => Some(IcfMode::Safe),
        _ => None,
    };
    if let Some(icf_mode) = icf_mode {
        let fold_into = icf::fold(
            &refs,
            &placement,
            &merged,
            icf_mode,
            context.arch,
            options,
            diagnostics,
        )?;
        sections.apply_folding(fold_into);
        lap("icf");
        options.check_cancelled()?;
    }
    let mut debug_indexes = debug_indexes?;
    debug_indexes.apply(files, resolution, &mut sections, diagnostics);
    merged.debug_strings = debug_indexes.debug_strings().to_vec();
    let refs = Refs {
        files,
        symbols,
        resolution,
        sections: &sections,
    };
    let order = super::ordering::for_link(&refs, &placement, options, diagnostics)?;

    let mut synth = Synth {
        arch: context.arch,
        bind_now: options.bind_now,
        no_gnu_unique: options.no_gnu_unique,
        got_type: options.got_type,
        m68k_plt: arch.plt_form(files),
        long_plt: options.arm.long_plt,
        ppc64_plt: options.ppc64_plt,
        ..Synth::default()
    };
    // The live `.eh_frame` records, the GOT/PLT entries and the non-empty
    // output sections are three independent passes over the inputs, and
    // none of them keeps every thread busy on its own: they run side by
    // side.
    let nonempty_outputs = narrow.run(|| {
        let (nonempty, ()) = rayon::join(
            || {
                synth.plan_entries(&refs, &scan, mode);
                nonempty_outputs(files, &sections, &placement)
            },
            || eh_frames.finalize(&refs),
        );
        nonempty
    });
    if options.multi_toc
        && matches!(
            context.arch,
            super::arch::Arch::Ppc64 | super::arch::Arch::Ppc64Be
        )
    {
        narrow.run(|| synth.plan_toc(&refs, &context, &placement));
    }
    {
        use super::rules::Synthetic::{Got, GotPlt, Plt};
        defined::drop_unused_got_base(
            symbols,
            &linker,
            context.arch,
            scan.uses_got_base()
                || [Got, GotPlt, Plt]
                    .iter()
                    .any(|&kind| synth.size_align(kind).0 != 0),
        );
    }
    if context.arch.is_arm() {
        // Entries that repeat the one before are dropped only when the
        // order the exception index is planned in is the one layout will
        // place the code in.
        let default_order = script.is_none() && order.as_ref().is_none_or(|o| o.is_empty());
        synth.arm = Some(Box::new(super::arch::arm::prepare(
            &refs,
            &placement,
            default_order && options.merge_exidx_entries,
            options,
        )));
    }
    // DT_RELR is for position-independent output; GNU ld ignores the
    // option otherwise.
    synth.relr = options.pack_relative_relocs && mode.pic;
    synth.android_relr_tags = synth.relr && options.android_relr_tags;
    synth.relr_size = synth
        .relr_count()
        .div_ceil(32)
        .saturating_add(8)
        .saturating_mul(context.arch.kind().word_size());
    synth.ibt = synth::plan_ibt(files, options);
    synth.pac_plt = synth::plan_pac_plt(files, options);
    for warning in synth::force_bti_warnings(files, options)
        .into_iter()
        .chain(synth::feature_warnings(files, options))
    {
        diagnostics.emit(warning);
    }
    synth.build_id = synth::plan_build_id(options);
    synth.memtag = super::arch::aarch64::Memtag::request(synth.arch, options);
    if synth.memtag.is_some() {
        for (index, file) in files.iter().enumerate() {
            if resolution.is_live(crate::ids::FileId::new(index))
                && let Some(object) = &file.object
                && object.sections.iter().any(|s| {
                    s.header.sh_type == super::read::consts::SHT_AARCH64_MEMTAG_GLOBALS_STATIC
                        && s.header.sh_size != 0
                })
            {
                return Err(Error::Unimplemented(format!(
                    "{}: AArch64 memory-tagged globals",
                    file.display()
                )));
            }
        }
    }
    synth.property_note = synth::plan_property_note(files, options);
    synth.aarch64_attributes = super::arch::aarch64_attributes::plan(files, options)?;
    synth.interp = synth::plan_interp(options, mode, context.arch);
    synth.fde_count = u64::try_from(eh_frames.live_fdes()).unwrap_or(0);
    synth.eh_frame_hdr = options.eh_frame_hdr && synth.fde_count > 0;
    // crtend can supply just a zero terminator, especially on Arm where
    // the unwind tables normally live in .ARM.exidx. Keep exactly one
    // terminator even when there are no live FDEs to index.
    synth.eh_frame_end = eh_frames
        .sections
        .iter()
        .any(|s| s.size > 0 || s.data.starts_with(&[0; 4]));
    synth.common = (commons.size, commons.align);
    synth.tls_common = (commons.tls_size, commons.tls_align);

    let has_output = |name: &[u8]| {
        placement
            .outputs
            .iter()
            .zip(&nonempty_outputs)
            .any(|(output, &nonempty)| nonempty && output.name == name)
    };
    let soname = options
        .soname
        .as_ref()
        .map(|s| s.as_bytes().to_vec())
        .or_else(|| {
            options
                .output_path()
                .file_name()
                .map(|n| n.as_encoded_bytes().to_vec())
        });
    let input = dynsym::PlanInput {
        refs: &refs,
        needed: &needed,
        mode,
        options,
        synth: &synth,
        exports: &exports,
        scan: &scan,
        has_output: &has_output,
        soname,
    };
    // Choosing the dynamic symbols sets reference flags on strong aliases
    // of weak imports (`environ`), which the symbol table plan reads, so it
    // comes first; the rest of the dynamic plan changes nothing the symbol
    // table plan reads, and the two run side by side.
    let chosen = narrow.run(|| dynsym::choose(&input));
    // A loader can temporarily remove execute permission from text
    // pages while applying relocations. An IFUNC resolver in this image
    // may run during that window. Count exported resolvers and those
    // called via local IRELATIVE slots, excluding imports and dead code.
    if options.warn_ifunc_textrel
        && mode.dynamic
        && scan.text_relocs()
        && (!synth.iplt.is_empty()
            || chosen
                .iter()
                .any(|&(id, defined)| defined && refs.global_target(id, false).is_ifunc()))
    {
        diagnostics.emit(Diagnostic::warning(
            "IFUNC resolvers may run while text relocations make code non-executable".to_owned(),
        ));
    }
    // Each version definition gets a symbol in both tables.
    let version_names: Vec<Vec<u8>> = exports
        .script
        .as_ref()
        .filter(|_| mode.dynamic)
        .map(|script| script.defs.iter().map(|def| def.name.clone()).collect())
        .unwrap_or_default();
    let (dynamic, plan) = narrow.run(|| {
        rayon::join(
            || dynsym::plan_chosen(&input, chosen),
            || {
                symtab::plan(
                    &refs,
                    &linker,
                    options,
                    mode,
                    context.arch.kind(),
                    version_names,
                    retained.as_ref(),
                )
            },
        )
    });
    let dynamic = dynamic?;
    synth.dynamic_sizes = dynamic.sizes();
    synth.verneed_count = dynamic.verneed_count;
    synth.verdef_count = dynamic.verdef_count;
    lap("dynamic");
    options.check_cancelled()?;

    let mut trailers = TrailerSizes {
        symtab: plan.symtab_size(),
        strtab: if plan.is_empty() {
            0
        } else {
            u64::try_from(plan.strtab_size).unwrap_or(u64::MAX)
        },
        first_global: u32::try_from(plan.first_global).unwrap_or(0),
        debug_names: debug_indexes.debug_names_size(),
        gdb_index: debug_indexes.gdb_index_size(),
        ..TrailerSizes::default()
    };
    let exec_stack = files
        .iter()
        .filter_map(|f| f.object.as_ref())
        .any(|o| o.exec_stack);
    let mut layout = narrow.run(|| {
        layout::layout(&LayoutInput {
            options,
            refs,
            rules: &rule_set,
            files,
            sections: &sections,
            placement: &placement,
            merged: &merged,
            eh_frames: &eh_frames,
            synth: &synth,
            trailers,
            exec_stack,
            mode,
            compressed: &[],
            order: order.as_ref(),
            relax: None,
        })
    })?;
    let reported = reports::execute_only(&refs, options, context.arch, diagnostics)
        .saturating_add(reports::segments(&layout, options, diagnostics));
    if reported > 0 && !options.noinhibit_exec {
        return Err(Error::Reported { errors: reported });
    }
    if options.execute_only {
        let errors = report_unreadable_data(&refs, &layout, diagnostics);
        if errors > 0 && !options.noinhibit_exec {
            return Err(Error::Reported { errors });
        }
    }
    // `.relr.dyn`'s size depends on the addresses it encodes: lay out with an
    // estimate, and again with the real size while it does not fit (growth
    // rarely moves anything, as the next segment starts on a page boundary).
    let mut relr = Vec::new();
    if synth.relr_count() > 0 {
        // Shrinking to the exact size is tried once; after that a smaller
        // encoding is padded with empty bitmaps.
        let mut shrunk = false;
        for attempt in 0..8 {
            let addresses = Addresses::new(
                refs, &layout, &merged, &eh_frames, &synth, &commons, &placement, &linker, options,
            );
            let places = write::relr_addresses(&addresses, &context, &dynamic, &scan);
            relr = write::encode_relr(&places, context.arch.kind());
            let size = u64::try_from(relr.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(context.arch.kind().word_size());
            if size == synth.relr_size || (size < synth.relr_size && shrunk) {
                break;
            }
            if attempt == 7 {
                if size <= synth.relr_size {
                    break;
                }
                return Err(Error::Internal(".relr.dyn size did not converge".into()));
            }
            shrunk |= size < synth.relr_size;
            synth.relr_size = size;
            layout = layout::layout(&LayoutInput {
                options,
                refs,
                rules: &rule_set,
                files,
                sections: &sections,
                placement: &placement,
                merged: &merged,
                eh_frames: &eh_frames,
                synth: &synth,
                trailers,
                exec_stack,
                mode,
                compressed: &[],
                order: order.as_ref(),
                relax: None,
            })?;
        }
    }
    if !options.no_check_sections {
        for message in &layout.overlaps {
            diagnostics.emit(Diagnostic::error(message.clone()));
        }
        let errors = layout.overlaps.len();
        if errors > 0 && !options.noinhibit_exec {
            return Err(Error::Reported { errors });
        }
    }
    lap("layout");
    options.check_cancelled()?;

    let mut plan = plan;
    plan.add_section_symbols(layout.section_symbols as usize);
    plan.add_mapping_symbols(layout.mapping_symbols.len(), &layout.mapping_names);
    let tombstones = Tombstones::new(TombstoneStyle::Lld)
        .with_rules(
            options
                .dead_reloc_in_nonalloc
                .iter()
                .map(|(glob, value)| (glob.as_bytes(), *value)),
        )
        .map_err(|e| Error::Option(e.0))?;

    // --compress-debug-sections and --compress-sections: render and
    // compress the sections with the final addresses, then lay out again with their new sizes
    // (they follow every allocated section, so no address moves).
    let compression = crate::debug::section::CompressionRules::new(options);
    let mut prerendered = Vec::new();
    if !compression.is_empty() || options.strip == StripMode::Lines {
        let addresses = Addresses::new(
            refs, &layout, &merged, &eh_frames, &synth, &commons, &placement, &linker, options,
        );
        prerendered = write::prerender_debug_sections(
            &WriteInput {
                options,
                addresses: &addresses,
                symtab: &plan,
                linker: &linker,
                dynamic: &dynamic,
                scan: &scan,
                context,
                tombstones: &tombstones,
                relr: &relr,
                entry: 0,
                prerendered: &[],
                diagnostics,
            },
            &compression,
        )?;
        let resized: Vec<_> = prerendered
            .iter()
            .filter(|p| !p.compressed)
            .filter_map(|p| {
                let section = layout.sections.get(p.position as usize)?;
                let size = u64::try_from(p.bytes.len()).ok()?;
                (section.size != size).then_some((section.output, size))
            })
            .collect();
        let sizes: Vec<layout::CompressedOutput> = prerendered
            .iter()
            .filter(|p| p.compressed)
            .filter_map(|p| {
                let section = layout.sections.get(p.position as usize)?;
                Some(layout::CompressedOutput {
                    output: section.output,
                    size: u64::try_from(p.bytes.len()).ok()?,
                    gnu: p.gnu,
                })
            })
            .collect();
        // The merged `.debug_names` is compressed too.
        if let Some(compression) = compression.of(b".debug_names", false)?
            && let Some(gnu) = debug_indexes.compress(&addresses, compression)?
        {
            trailers.debug_names = debug_indexes.debug_names_size();
            trailers.debug_names_compressed = Some(gnu);
        }
        drop(addresses);
        if !resized.is_empty() || !sizes.is_empty() || trailers.debug_names_compressed.is_some() {
            layout = layout::layout_resized(
                &LayoutInput {
                    options,
                    refs,
                    rules: &rule_set,
                    files,
                    sections: &sections,
                    placement: &placement,
                    merged: &merged,
                    eh_frames: &eh_frames,
                    synth: &synth,
                    trailers,
                    exec_stack,
                    mode,
                    compressed: &sizes,
                    order: order.as_ref(),
                    relax: None,
                },
                &resized,
            )?;
        }
        lap("compress");
        options.check_cancelled()?;
    }

    let addresses = narrow.run(|| {
        Addresses::new(
            refs, &layout, &merged, &eh_frames, &synth, &commons, &placement, &linker, options,
        )
    });
    if let Some(small_data) = addresses.small_data {
        small_data.check()?;
    }
    if context.arch.is_arm() {
        gateways.check(&layout)?;
        if let Some(path) = &options.pe.out_implib {
            cmse::write_implib(path, options, &addresses, cmse::implib_flags(files))?;
        }
    }
    if options.report_relative_reloc && mode.dynamic {
        write::report_relative(&addresses, &context, &dynamic, &scan, options, diagnostics);
    }
    let entry = entry_address(&addresses, options, mode, diagnostics);
    narrow.run(|| debug_indexes.render(&addresses, &mut prerendered))?;
    let debug_path = super::separate_debug::debug_path(options);
    let outputs = if let Some(debug_path) = &debug_path {
        // `--separate-debug-file`: the output is laid out again without
        // the debug sections (allocated sections do not move), written,
        // and the complete layout becomes the debug file's.
        narrow.run(|| map::write(options, &addresses, &plan, cref))?;
        map::print_memory_usage(options, &layout);
        drop(addresses);
        let stripped = super::separate_debug::stripped_sections(&sections, &placement);
        let stripped_refs = Refs {
            sections: &stripped,
            ..refs
        };
        let main_layout = narrow.run(|| {
            layout::layout(&LayoutInput {
                options,
                refs: stripped_refs,
                rules: &rule_set,
                files,
                sections: &stripped,
                placement: &placement,
                merged: &merged,
                eh_frames: &eh_frames,
                synth: &synth,
                trailers: TrailerSizes {
                    debuglink: super::separate_debug::debuglink_size(debug_path),
                    ..TrailerSizes::default()
                },
                exec_stack,
                mode,
                compressed: &[],
                order: order.as_ref(),
                relax: None,
            })
        })?;
        let link = main_layout
            .sections
            .iter()
            .position(|s| s.name == b".gnu_debuglink")
            .and_then(|p| u32::try_from(p).ok())
            .map(|position| write::Prerendered {
                position,
                bytes: super::separate_debug::debuglink_contents(debug_path),
                compressed: false,
                gnu: false,
            });
        let main_addresses = Addresses::new(
            stripped_refs,
            &main_layout,
            &merged,
            &eh_frames,
            &synth,
            &commons,
            &placement,
            &linker,
            options,
        );
        let mut output = narrow.run(|| {
            write::write(&WriteInput {
                options,
                addresses: &main_addresses,
                symtab: &plan,
                linker: &linker,
                dynamic: &dynamic,
                scan: &scan,
                context,
                tombstones: &tombstones,
                relr: &relr,
                entry,
                prerendered: link.as_slice(),
                diagnostics,
            })
        })?;
        let (crc, build_id) =
            super::separate_debug::finish_output::<F>(&mut output, &main_layout, options)?;
        drop(main_addresses);
        super::separate_debug::to_debug_file(&mut layout)?;
        let mut debug_options = options.clone();
        debug_options.output = Some(debug_path.clone());
        debug_options.output_buffer = options.separate_debug_buffer.clone();
        debug_options.build_id = crate::args::BuildId::None;
        let debug_addresses = Addresses::new(
            refs,
            &layout,
            &merged,
            &eh_frames,
            &synth,
            &commons,
            &placement,
            &linker,
            &debug_options,
        );
        let mut debug = narrow.run(|| {
            write::write(&WriteInput {
                options: &debug_options,
                addresses: &debug_addresses,
                symtab: &plan,
                linker: &linker,
                dynamic: &dynamic,
                scan: &scan,
                context,
                tombstones: &tombstones,
                relr: &relr,
                entry,
                prerendered: &prerendered,
                diagnostics,
            })
        })?;
        super::separate_debug::finish_debug_file(&mut debug, &layout, build_id.as_deref(), crc)?;
        (output, Some(debug))
    } else {
        let output = narrow.run(|| {
            write::write(&WriteInput {
                options,
                addresses: &addresses,
                symtab: &plan,
                linker: &linker,
                dynamic: &dynamic,
                scan: &scan,
                context,
                tombstones: &tombstones,
                relr: &relr,
                entry,
                prerendered: &prerendered,
                diagnostics,
            })
        })?;
        narrow.run(|| map::write(options, &addresses, &plan, cref))?;
        map::print_memory_usage(options, &layout);
        (output, None)
    };
    lap("write");
    Ok(outputs)
}

/// Reports the problems with the processors `files` are for
/// ([`super::arch::Arch::check_flags`]), and returns how many are errors.
fn check_flags<F: crate::elf::read::ElfFormat>(
    arch: super::arch::Arch,
    dynamic: bool,
    files: &[inputs::ElfInput<'_, F>],
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let mut errors = 0usize;
    for problem in arch.check_flags(dynamic, files) {
        if problem.severity == crate::diag::Severity::Error {
            errors = errors.saturating_add(1);
        }
        diagnostics.emit(problem);
    }
    errors
}

/// The rest of a relocatable (`-r`) link: `--gc-sections` when asked (GNU
/// ld requires `-e` or `-u` roots for it), then [`relocatable::write`].
#[allow(clippy::too_many_arguments)]
fn link_relocatable<'a, F: crate::elf::read::ElfFormat>(
    options: &LinkOptions,
    diagnostics: &dyn DiagnosticSink,
    files: &[inputs::ElfInput<'a, F>],
    symbols: &SymbolTable<'a>,
    resolution: &crate::symbols::Resolution<'a>,
    mut sections: Sections,
    internal: &InternalNames,
    script: Option<&'a super::script_layout::LayoutScript>,
    cref: Option<&str>,
    lap: &(dyn Fn(&str) + Sync),
) -> Result<OutputFile> {
    crate::hunk::check_elf_output(options, files)?;
    // A linker script places sections (`/DISCARD/` removes them) before
    // garbage collection, whose `KEEP` roots it gives.
    let script_placement =
        script.map(|s| super::script_layout::relocatable::place(s, files, &mut sections, options));
    if script.is_some() {
        lap("script placement");
    }
    if options.gc_sections {
        let rule_set = RuleSet::default_rules_for(super::arch::Arch::of(options, files));
        let default_placement;
        let placement = match &script_placement {
            Some(placement) => placement,
            None => {
                default_placement = place::place(&rule_set, files, &sections, options, None);
                &default_placement
            }
        };
        let eh_frames = ehframe::split(files, &sections)?;
        let refs = Refs {
            files,
            symbols,
            resolution,
            sections: &sections,
        };
        // Naming a nonexistent symbol (or an absolute value) roots no
        // section. Require at least one definition that survived /DISCARD/.
        let is_root = |id| {
            refs.target_section(&refs.global_target(id, false))
                .is_some_and(|section| sections.is_live(section))
        };
        let named_root = options
            .entry
            .iter()
            .chain(&options.undefined)
            .chain(&options.require_defined)
            .any(|name| {
                symbols
                    .lookup(&SymbolName::new(name.as_bytes()))
                    .is_some_and(is_root)
                    || placement.script.as_ref().is_some_and(|p| {
                        p.symbol_names
                            .iter()
                            .any(|symbol| symbol == name.as_bytes())
                    })
            });
        let globs = crate::script::PatternSet::files(&options.undefined_glob);
        if !named_root
            && (options.undefined_glob.is_empty()
                || !symbols
                    .ids()
                    .any(|id| globs.matches(symbols.name(id).bytes()) && is_root(id)))
        {
            return Err(Error::Option(
                "--gc-sections requires a defined symbol root specified by -e or -u".into(),
            ));
        }
        let linker = defined::LinkerSymbols::default();
        let (removed, graph) =
            gc::collect(&refs, placement, &eh_frames, &linker, internal, options)?;
        if options.print_gc_sections {
            gc::print_removed(&refs, &removed, diagnostics);
        }
        if let Some(graph) = &graph {
            gc::report_why_live(&refs, graph, &options.why_live, diagnostics);
        }
        for &id in &removed {
            // Sections only relocatable output copies (`.note.GNU-stack`,
            // non-allocated `SHF_EXCLUDE` sections) are not layout rules'
            // roots, but GNU ld keeps them.
            let consumed = sections
                .locate(id)
                .and_then(|(file, index)| files.get(file)?.object.as_ref()?.section(index))
                .is_some_and(|s| s.kind == SectionKind::Ignored && !s.is_alloc());
            if !consumed && let Some(slot) = sections.live.get_mut(id.index()) {
                *slot = false;
            }
        }
        lap("gc");
        options.check_cancelled()?;
    }
    let refs = Refs {
        files,
        symbols,
        resolution,
        sections: &sections,
    };
    let commons = options
        .define_common
        .then(|| common::allocate(&refs, options.sort_common, false));
    let script_layout = match (script, &script_placement) {
        (Some(script), Some(placement)) => {
            Some(super::script_layout::relocatable::layout_with_warnings(
                script,
                placement,
                files,
                &sections,
                symbols,
                options,
                Some(diagnostics),
            )?)
        }
        _ => None,
    };
    if script_layout.is_some() {
        lap("script layout");
    }
    let errors = report_required(&refs, options, script_layout.as_ref(), diagnostics);
    if errors > 0 && !options.noinhibit_exec {
        return Err(Error::Reported { errors });
    }
    let output = relocatable::write(&relocatable::RelocatableInput {
        options,
        cref,
        refs,
        commons: commons.as_ref(),
        script: script_layout.as_ref(),
    })?;
    lap("write");
    Ok(output)
}

/// Whether each placement output receives a non-empty live input section.
fn nonempty_outputs<F: crate::elf::read::ElfFormat>(
    files: &[super::inputs::ElfInput<'_, F>],
    sections: &Sections,
    placement: &place::Placement<'_>,
) -> Vec<bool> {
    let outputs = placement.outputs.len();
    // Per file in parallel (a bit set per file would be as large as the
    // output list, so each file lists what it fills), then combined.
    let filled: Vec<Vec<u32>> = files
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| {
            let mut filled = Vec::new();
            let Some(object) = &file.object else {
                return filled;
            };
            for (index, section) in object.sections.iter().enumerate() {
                let Some(id) = sections.id(file_index, u32::try_from(index).unwrap_or(u32::MAX))
                else {
                    continue;
                };
                if section.header.sh_size == 0 || !sections.is_live(id) {
                    continue;
                }
                if let Some(output) = placement.output_of(id)
                    && filled.last() != Some(&output)
                {
                    filled.push(output);
                }
            }
            filled
        })
        .collect();
    let mut nonempty = vec![false; outputs];
    for output in filled.into_iter().flatten() {
        if let Some(slot) = nonempty.get_mut(output as usize) {
            *slot = true;
        }
    }
    nonempty
}

/// A symbol name for diagnostics: demangled when `demangle` is set, with
/// its `@VERSION`.
fn symbol_display(name: SymbolName<'_>, demangle: bool) -> String {
    let base = crate::hints::display_symbol(name.bytes(), demangle);
    match name.version() {
        Some(version) => format!("{base}@{}", String::from_utf8_lossy(version)),
        None => base.into_owned(),
    }
}

/// Library and near-miss hints ([`crate::hints`]) for each group of
/// undefined references. Runs only when a link has undefined symbols.
fn undefined_hints<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    groups: &[&[UndefinedRef]],
    options: &LinkOptions,
    needed: &dso::Needed,
) -> Vec<Vec<crate::hints::Hint>> {
    use crate::hints::{Hinter, LinkedLibrary, SearchScope, Undefined};
    let mut linked: Vec<LinkedLibrary> = Vec::new();
    for (index, file) in refs.files.iter().enumerate() {
        let library = match file.role {
            inputs::InputRole::Shared => LinkedLibrary {
                path: file.path(),
                dropped_as_needed: !needed.is_needed(index),
                static_only: false,
            },
            inputs::InputRole::Member => LinkedLibrary::new(file.path()),
            _ => continue,
        };
        if !linked.iter().any(|l| l.path == library.path) {
            linked.push(library);
        }
    }
    let undefined: Vec<Undefined<'_>> = groups
        .iter()
        .filter_map(|g| g.first())
        .map(|r| {
            let name = refs.symbols.name(r.symbol);
            match name.version() {
                Some(version) => Undefined::versioned(name.bytes(), version),
                None => Undefined::new(name.bytes()),
            }
        })
        .collect();
    let defined: Vec<&[u8]> = refs
        .symbols
        .ids()
        .filter(|&id| {
            matches!(
                refs.symbols.definition_kind(id),
                crate::symbols::DefinitionKind::Regular
                    | crate::symbols::DefinitionKind::Weak
                    | crate::symbols::DefinitionKind::Common
                    | crate::symbols::DefinitionKind::Shared
            ) && refs.symbols.name(id).version().is_none()
        })
        .map(|id| refs.symbols.name(id).bytes())
        .collect();
    Hinter::new(SearchScope::from_options(options), linked).hints(&undefined, &defined)
}

/// `--execute-only`: reports the input sections that are not code but were
/// placed in an executable output section, where nothing could read them.
/// Returns the number of errors.
fn report_unreadable_data<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    layout: &layout::Layout<'_>,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let mut errors = 0usize;
    for output in &layout.sections {
        if output.flags & SHF_EXECINSTR == 0 {
            continue;
        }
        for placed in &output.members {
            let layout::Member::Input(id) = placed.member else {
                continue;
            };
            let Some((file, index)) = refs.sections.locate(id) else {
                continue;
            };
            let Some(file) = refs.files.get(file) else {
                continue;
            };
            let Some(section) = file.object.as_ref().and_then(|o| o.section(index)) else {
                continue;
            };
            if section.header.sh_flags & SHF_EXECINSTR != 0 {
                continue;
            }
            diagnostics.emit(
                Diagnostic::error(format!(
                    "cannot place {}:({}) into {}: --execute-only does not support \
                     intermingling data and code",
                    file.display(),
                    String::from_utf8_lossy(section.name),
                    String::from_utf8_lossy(output.name),
                ))
                .order(file.position.raw()),
            );
            errors = errors.saturating_add(1);
        }
    }
    errors
}

/// Enforce explicit requirements even when this output can contain
/// unresolved symbols. A partial link may also define names in its script.
fn report_required<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    options: &LinkOptions,
    script: Option<&super::script_layout::relocatable::RelocatableScript<'_>>,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    let mut errors = 0usize;
    for name in &options.require_defined {
        let defined = refs
            .symbols
            .lookup(&SymbolName::new(name.as_bytes()))
            .is_some_and(|id| {
                if script.is_some_and(|script| script.symbol(id).is_some()) {
                    return true;
                }
                match refs.global_target(id, false).def {
                    Def::Undefined { .. } => false,
                    Def::Section { file, section, .. } => {
                        refs.sections.is_present_in(file, section)
                    }
                    Def::Common(_) => {
                        options.kind != OutputKind::Relocatable || options.define_common
                    }
                    _ => true,
                }
            });
        if !defined {
            diagnostics.emit(Diagnostic::error(format!(
                "required symbol '{name}' is not defined"
            )));
            errors = errors.saturating_add(1);
        }
    }
    errors
}

/// Reports undefined symbols, lld-style. Returns the number of errors.
fn report_undefined<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    scan: &scan::ScanResult,
    options: &LinkOptions,
    mode: Mode,
    needed: &dso::Needed,
    diagnostics: &dyn DiagnosticSink,
) -> usize {
    // A shared object may leave symbols for the dynamic linker to find,
    // unless `--no-undefined` or `-z defs`.
    if mode.shared && options.no_undefined != Some(true) {
        return 0;
    }
    let mut all: Vec<UndefinedRef> = scan
        .files
        .iter()
        .flat_map(|f| f.undefined.iter().copied())
        .collect();
    all.sort_unstable_by_key(|r| (r.symbol, r.file, r.section, r.offset));
    let mut errors = 0usize;
    let mut line_tables: std::collections::BTreeMap<
        usize,
        Option<crate::debug::dwarf::LineLookup>,
    > = std::collections::BTreeMap::new();
    let mut groups: Vec<&[UndefinedRef]> = all.chunk_by(|a, b| a.symbol == b.symbol).collect();
    groups.sort_by_key(|group| group.first().map(|r| (r.file, r.section, r.offset)));
    let ignore = matches!(
        options.unresolved_symbols,
        Some(
            crate::args::UnresolvedSymbols::IgnoreAll
                | crate::args::UnresolvedSymbols::IgnoreInObjectFiles
        )
    );
    // Symbols that a library's own dependency defines: that library is
    // missing from the command line.
    let names: Vec<&[u8]> = groups
        .iter()
        .filter_map(|g| g.first())
        .map(|r| refs.symbols.name(r.symbol).bytes())
        .collect();
    let in_dependencies = if names.is_empty() || ignore {
        Vec::new()
    } else {
        dso::defined_in_dependencies(refs.files, needed, options, &names)
    };
    let hints = if names.is_empty() || ignore {
        Vec::new()
    } else {
        undefined_hints(refs, &groups, options, needed)
    };
    for (group_index, group) in groups.into_iter().enumerate() {
        let Some(first) = group.first() else {
            continue;
        };
        let name = refs.symbols.name(first.symbol);
        if ignore
            || options
                .ignore_unresolved_symbols
                .iter()
                .any(|s| s.as_bytes() == name.bytes())
        {
            continue;
        }
        let order = refs.files.get(first.file).map_or(0, |f| f.position.raw());
        let shown = symbol_display(name, options.demangle);
        let mut diagnostic = if options.warn_unresolved_symbols {
            Diagnostic::warning(format!("undefined symbol: {shown}"))
        } else {
            Diagnostic::error(format!("undefined symbol: {shown}"))
        };
        diagnostic = diagnostic.order(order);
        for reference in group.iter().take(MAX_REFERENCES) {
            let mut location =
                scan::location(refs, reference.file, reference.section, reference.offset);
            // The source line, from the object's DWARF line table, parsed
            // once per file and only when an error is reported.
            let lookup = line_tables.entry(reference.file).or_insert_with(|| {
                refs.files
                    .get(reference.file)
                    .and_then(|f| f.object.as_ref())
                    .and_then(|o| crate::debug::dwarf::LineLookup::parse(&o.elf).ok())
            });
            if let Some(lookup) = lookup {
                location.source = lookup.find(reference.section, reference.offset);
            }
            diagnostic = diagnostic.at(location);
        }
        if group.len() > MAX_REFERENCES {
            diagnostic = diagnostic.note(format!(
                "referenced {} more times",
                group.len().saturating_sub(MAX_REFERENCES)
            ));
        }
        if let Some(Some((library, needed_by))) = in_dependencies.get(group_index) {
            diagnostic = diagnostic.note(format!(
                "'{shown}' is defined in {}, which {} needs but which is not in the link \
                 (DSO missing from command line); add it to the command line",
                library.display(),
                needed_by.display()
            ));
        }
        if let Some(hints) = hints.get(group_index) {
            diagnostic = crate::hints::attach(diagnostic, hints, options.demangle);
        }
        diagnostics.emit(diagnostic);
        if !options.warn_unresolved_symbols {
            errors = errors.saturating_add(1);
        }
    }
    errors
}

/// Emits the messages of `.gnu.warning.SYM` sections whose symbol is
/// referenced (and of plain `.gnu.warning` sections), as GNU ld does.
fn report_gnu_warnings<F: crate::elf::read::ElfFormat>(
    files: &[super::inputs::ElfInput<'_, F>],
    symbols: &SymbolTable<'_>,
    diagnostics: &dyn DiagnosticSink,
) {
    for file in files {
        let Some(object) = &file.object else {
            continue;
        };
        for &index in &object.warnings {
            let Some(section) = object.section(index) else {
                continue;
            };
            let symbol = section.name.strip_prefix(b".gnu.warning.");
            let used = match symbol {
                Some(name) => symbols.lookup(&SymbolName::new(name)).is_some_and(|id| {
                    symbols
                        .flags(id)
                        .contains(crate::symbols::SymbolFlags::REFERENCED)
                }),
                None => section.name == b".gnu.warning",
            };
            if !used {
                continue;
            }
            let text = object.elf.section_data(&section.header).unwrap_or_default();
            let text = text.split(|&b| b == 0).next().unwrap_or_default();
            diagnostics.emit(
                Diagnostic::warning(String::from_utf8_lossy(text).into_owned())
                    .order(file.position.raw()),
            );
        }
    }
}

fn entry_address<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    options: &LinkOptions,
    mode: Mode,
    diagnostics: &dyn DiagnosticSink,
) -> u64 {
    if mode.shared && options.entry.is_none() {
        return 0;
    }
    let name = options.entry.as_deref().unwrap_or("_start");
    if let Some(value) = parse_number(name) {
        return value;
    }
    let found = addresses
        .refs
        .symbols
        .lookup(&SymbolName::new(name.as_bytes()))
        .filter(|&id| {
            !matches!(
                addresses.refs.global_target(id, false).def,
                Def::Undefined { .. }
            )
        })
        .and_then(|id| addresses.globals.get(id.index()).copied());
    // Arm `--thumb-entry`: bit 0 of the entry point is the Thumb state.
    let thumb = addresses.synth.arch.is_arm() && options.arm.thumb_entry.is_some();
    match found {
        Some(value) => value | u64::from(thumb),
        // AmigaDOS starts the first hunk, whatever its symbols are called.
        None if options.entry.is_none() && crate::hunk::wanted(options) => 0,
        None => {
            let text = addresses.layout.by_name(b".text").map_or(0, |s| s.addr);
            diagnostics.emit(Diagnostic::warning(format!(
                "cannot find {}entry symbol {name}; defaulting to {text:#x}",
                if thumb { "Thumb " } else { "" }
            )));
            text
        }
    }
}
