//! The library API (workstream W36): in-memory inputs and outputs, input
//! providers, cancellation, diagnostic sinks and caller-owned thread pools.
//!
//! The inputs are x86-64 ELF objects built in memory by
//! `examples/support/objects.rs`, so these tests need no toolchain. Running
//! the linked program is only possible on x86-64 Linux; elsewhere the tests
//! check the image without running it.

#[path = "../examples/support/objects.rs"]
mod objects;

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use qld::args::{CancelToken, InputAttrs, InputKind, LinkOptions, OutputBuffer, OutputKind};
use qld::diag::{Collect, Diagnostic, DiagnosticSink, Severity};
use qld::{InputProvider, MemoryFiles};

/// A fresh, empty directory for one test.
fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("api-tests", name)
}

/// Static executable options linking `main.o` and `answer.o` from memory.
fn in_memory_options(value: u8) -> LinkOptions {
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.push_input(
        InputKind::bytes("main.o", objects::main_object()),
        InputAttrs::default(),
    );
    options.push_input(
        InputKind::bytes("answer.o", objects::answer_object(value)),
        InputAttrs::default(),
    );
    options
}

/// Links `options` into a new output buffer and returns the image.
fn link_to_memory(options: &mut LinkOptions) -> qld::Result<Vec<u8>> {
    let buffer = OutputBuffer::new();
    options.output_buffer = Some(buffer.clone());
    qld::link(options, &Collect::new())?;
    Ok(buffer.take().expect("a successful link fills the buffer"))
}

/// Writes `image` to `dir/name`, runs it where the host can, and returns its
/// exit status (`None` when it cannot run here).
fn run_image(dir: &Path, name: &str, image: &[u8]) -> Option<i32> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return None;
    }
    let path = dir.join(name);
    std::fs::write(&path, image).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::process::Command::new(&path).status().unwrap().code()
}

#[test]
fn in_memory_objects_link_to_memory() {
    let dir = scratch("in-memory");
    let mut options = in_memory_options(42);
    // Only a name: nothing is written there.
    let output = dir.join("never-written");
    options.output = Some(output.clone());
    let image = link_to_memory(&mut options).unwrap();
    assert!(
        !output.exists(),
        "an output buffer replaces the output file"
    );
    assert_eq!(image.get(16..18), Some(&2u16.to_le_bytes()[..]), "ET_EXEC");
    assert!(objects::entry_point(&image).is_some_and(|entry| entry != 0));
    if let Some(status) = run_image(&dir, "answer", &image) {
        assert_eq!(status, 42);
    }
}

#[test]
fn memory_output_matches_the_file_output() {
    let dir = scratch("memory-matches-file");
    let mut options = in_memory_options(7);
    options.output = Some(dir.join("a.out"));
    qld::link(&options, &Collect::new()).unwrap();
    let file = std::fs::read(dir.join("a.out")).unwrap();
    let memory = link_to_memory(&mut options).unwrap();
    assert_eq!(file, memory);
}

#[test]
fn relocatable_output_to_memory() {
    let dir = scratch("relocatable");
    let mut options = in_memory_options(1);
    options.kind = OutputKind::Relocatable;
    options.output = Some(dir.join("combined.o"));
    let image = link_to_memory(&mut options).unwrap();
    assert!(!dir.join("combined.o").exists());
    assert_eq!(image.get(16..18), Some(&1u16.to_le_bytes()[..]), "ET_REL");

    // The combined object links on its own.
    let mut again = LinkOptions::new();
    again.kind = OutputKind::StaticExecutable;
    again.push_input(InputKind::bytes("combined.o", image), InputAttrs::default());
    let program = link_to_memory(&mut again).unwrap();
    if let Some(status) = run_image(&dir, "combined", &program) {
        assert_eq!(status, 1);
    }
}

#[test]
fn raw_binary_output_to_memory() {
    let dir = scratch("raw");
    let mut options = in_memory_options(3);
    options.output_format = Some(qld::args::OutputFormat::Binary);
    options.output = Some(dir.join("image.bin"));
    let image = link_to_memory(&mut options).unwrap();
    assert!(!dir.join("image.bin").exists());
    // `.text` of main.o, padding, then answer.o's `mov eax, 3; ret`.
    assert!(image.starts_with(&[0xe8]), "{image:02x?}");
    assert!(image.ends_with(&[0xb8, 3, 0, 0, 0, 0xc3]), "{image:02x?}");
}

/// `InputAttrs::format` applies to in-memory inputs: `-b binary` bytes are
/// data, not identified by their contents.
#[test]
fn binary_format_applies_to_memory_inputs() {
    let script = "SECTIONS { .data 0x1000 : { *(.data) LONG(_binary_blob_bin_size) } }";
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.target = Some(qld::Target::X86_64_LINUX);
    options.output_format = Some(qld::args::OutputFormat::Binary);
    options.input_provider = Some(Arc::new(
        MemoryFiles::new().with("image.ld", script.as_bytes()),
    ));
    options.push_input(InputKind::Script("image.ld".into()), InputAttrs::default());
    let mut attrs = InputAttrs::default();
    attrs.format = qld::args::InputFormat::Binary;
    // Bytes that look like an ELF header are still data under `-b binary`.
    let blob: &[u8] = b"\x7fELF";
    options.push_input(InputKind::bytes("blob.bin", blob), attrs);
    let image = link_to_memory(&mut options).unwrap();
    assert_eq!(image, b"\x7fELF\x04\0\0\0");

    // Without `-b binary`, the same bytes are an input to identify.
    let mut options = options.clone();
    options.inputs.pop();
    options.push_input(InputKind::bytes("blob.bin", blob), InputAttrs::default());
    assert!(link_to_memory(&mut options).is_err());
}

/// An in-memory linker script with layout commands is an implicit script,
/// as the same text in a file named on the command line would be.
#[test]
fn a_memory_input_can_be_a_linker_script() {
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.target = Some(qld::Target::X86_64_LINUX);
    options.output_format = Some(qld::args::OutputFormat::Binary);
    let script = "ENTRY(start) SECTIONS { .data 0x1000 : { LONG(0x646c71) } }";
    options.push_input(
        InputKind::bytes("image.ld", script.as_bytes()),
        InputAttrs::default(),
    );
    let image = link_to_memory(&mut options).unwrap();
    assert_eq!(image, b"qld\0");

    // Its errors name it.
    let mut options = options.clone();
    options.inputs.clear();
    options.push_input(
        InputKind::bytes("broken.ld", &b"SECTIONS { .data : { LONG(1 }"[..]),
        InputAttrs::default(),
    );
    let error = link_to_memory(&mut options).unwrap_err().to_string();
    assert!(error.contains("broken.ld"), "{error}");
}

#[test]
fn a_command_line_runs_against_memory_files() {
    let dir = scratch("argv-memory-files");
    let answer = objects::answer_object(9);
    let library = objects::archive(&[("answer.o", &answer, &["answer"])]);
    let files = MemoryFiles::new()
        .with("main.o", objects::main_object())
        .with("/virtual/lib/libanswer.a", library);
    let output = dir.join("prog");
    let argv = [
        "ld",
        "-static",
        "-o",
        output.to_str().unwrap(),
        "-L/virtual/lib",
        "main.o",
        "-lanswer",
    ];
    let qld::ParseOutcome::Link(parsed) = qld::parse_gnu(&argv).unwrap() else {
        panic!("not a link");
    };
    let mut options = parsed.into_options();
    options.input_provider = Some(Arc::new(files));
    let image = link_to_memory(&mut options).unwrap();
    if let Some(status) = run_image(&dir, "prog", &image) {
        assert_eq!(status, 9);
    }
}

#[test]
fn input_scripts_find_memory_files() {
    let files = MemoryFiles::new()
        .with("/virtual/main.o", objects::main_object())
        .with("/virtual/answer.o", objects::answer_object(5))
        .with("/virtual/libgroup.a", &b"GROUP(main.o answer.o)\n"[..]);
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.search_paths.push("/virtual".into());
    options.input_provider = Some(Arc::new(files));
    options.push_input(InputKind::Library("group".into()), InputAttrs::default());
    let image = link_to_memory(&mut options).unwrap();
    assert!(objects::entry_point(&image).is_some());
}

#[test]
fn a_missing_memory_library_is_reported_as_not_found() {
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.search_paths.push("/virtual/nowhere".into());
    options.input_provider = Some(Arc::new(MemoryFiles::new()));
    options.push_input(
        InputKind::Library("qld-api-test-missing".into()),
        InputAttrs::default(),
    );
    let error = link_to_memory(&mut options).unwrap_err();
    assert!(matches!(error, qld::Error::NotFound(_)), "{error}");
}

#[test]
fn a_cancelled_link_fails_and_leaves_no_output() {
    let dir = scratch("cancelled");
    let output = dir.join("a.out");
    std::fs::write(&output, b"previous output").unwrap();
    let mut options = in_memory_options(1);
    options.output = Some(output.clone());
    let token = CancelToken::new();
    options.cancel = Some(token.clone());
    token.cancel();
    let error = qld::link(&options, &Collect::new()).unwrap_err();
    assert!(CancelToken::is_cancellation(&error), "{error}");
    assert_eq!(error.to_string(), "link cancelled");
    assert_eq!(std::fs::read(&output).unwrap(), b"previous output");

    let buffer = OutputBuffer::new();
    options.output_buffer = Some(buffer.clone());
    assert!(qld::link(&options, &Collect::new()).is_err());
    assert!(!buffer.is_filled());
}

/// An input provider that cancels the link when it is first asked for a
/// file, which makes cancellation in the middle of a link deterministic.
#[derive(Debug)]
struct CancelOnRead {
    files: MemoryFiles,
    token: CancelToken,
}

impl InputProvider for CancelOnRead {
    fn read(&self, path: &Path) -> Option<Arc<[u8]>> {
        self.token.cancel();
        self.files.read(path)
    }
}

#[test]
fn cancelling_during_a_link_stops_it() {
    let token = CancelToken::new();
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.cancel = Some(token.clone());
    options.input_provider = Some(Arc::new(CancelOnRead {
        files: MemoryFiles::new()
            .with("main.o", objects::main_object())
            .with("answer.o", objects::answer_object(2)),
        token: token.clone(),
    }));
    options.push_input(InputKind::File("main.o".into()), InputAttrs::default());
    options.push_input(InputKind::File("answer.o".into()), InputAttrs::default());
    let buffer = OutputBuffer::new();
    options.output_buffer = Some(buffer.clone());
    let error = qld::link(&options, &Collect::new()).unwrap_err();
    assert!(CancelToken::is_cancellation(&error), "{error}");
    assert!(!buffer.is_filled());
}

#[test]
fn an_unused_token_changes_nothing() {
    let mut plain = in_memory_options(4);
    let mut with_token = in_memory_options(4);
    with_token.cancel = Some(CancelToken::new());
    assert_eq!(
        link_to_memory(&mut plain).unwrap(),
        link_to_memory(&mut with_token).unwrap()
    );
}

/// A sink that counts diagnostics by severity and keeps the messages.
#[derive(Default)]
struct Counting {
    warnings: AtomicUsize,
    errors: AtomicUsize,
    messages: std::sync::Mutex<Vec<String>>,
}

impl DiagnosticSink for Counting {
    fn emit(&self, diagnostic: Diagnostic) {
        match diagnostic.severity {
            Severity::Error => &self.errors,
            _ => &self.warnings,
        }
        .fetch_add(1, Ordering::Relaxed);
        self.messages.lock().unwrap().push(diagnostic.message);
    }

    fn error_count(&self) -> usize {
        self.errors.load(Ordering::Relaxed)
    }
}

#[test]
fn a_custom_sink_receives_the_errors() {
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.output_buffer = Some(OutputBuffer::new());
    options.push_input(
        InputKind::bytes("main.o", objects::main_object()),
        InputAttrs::default(),
    );
    let sink = Counting::default();
    let error = qld::link(&options, &sink).unwrap_err();
    assert!(
        matches!(error, qld::Error::Reported { errors: 1, .. }),
        "{error}"
    );
    assert_eq!(sink.error_count(), 1);
    let messages = sink.messages.lock().unwrap();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("undefined symbol: answer")),
        "{messages:?}"
    );
}

#[test]
fn links_run_in_the_callers_pool_and_concurrently() {
    use rayon::prelude::*;
    let expected = link_to_memory(&mut in_memory_options(11)).unwrap();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(3)
        .build()
        .unwrap();
    let images: Vec<Vec<u8>> = pool.install(|| {
        (0..6)
            .into_par_iter()
            .map(|_| {
                assert!(rayon::current_thread_index().is_some());
                link_to_memory(&mut in_memory_options(11)).unwrap()
            })
            .collect()
    });
    assert!(images.iter().all(|image| *image == expected));
}

/// An input provider that records the size of the rayon pool the link is
/// reading its inputs in.
#[derive(Debug)]
struct PoolSize {
    files: MemoryFiles,
    threads: AtomicUsize,
}

impl InputProvider for PoolSize {
    fn read(&self, path: &Path) -> Option<Arc<[u8]>> {
        self.threads
            .store(rayon::current_num_threads(), Ordering::Relaxed);
        self.files.read(path)
    }
}

/// A pool the caller installed is the caller's to size: the driver runs in
/// it as it is, however large, and creates no pool of its own. With
/// `--threads` (`LinkOptions::threads`) the pool belongs to the link, and
/// the driver may still narrow the stages that do not scale.
#[test]
fn a_large_caller_pool_is_used_as_it_is() {
    // One more than the 16 threads the ELF driver would otherwise narrow to.
    const THREADS: usize = 17;
    let provider = Arc::new(PoolSize {
        files: MemoryFiles::new()
            .with("main.o", objects::main_object())
            .with("answer.o", objects::answer_object(7)),
        threads: AtomicUsize::new(0),
    });
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.input_provider = Some(provider.clone());
    options.push_input(InputKind::File("main.o".into()), InputAttrs::default());
    options.push_input(InputKind::File("answer.o".into()), InputAttrs::default());
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(THREADS)
        .build()
        .unwrap();
    let image = pool.install(|| link_to_memory(&mut options)).unwrap();
    assert!(objects::entry_point(&image).is_some());
    assert_eq!(provider.threads.load(Ordering::Relaxed), THREADS);
}

/// Nothing a link produces reaches the process's standard output on its
/// own: `-M` goes where [`LinkOptions::map_output`] says, and a
/// `LinkOptions` that never went through `use_process_defaults` names no
/// destination at all.
#[test]
fn the_link_map_goes_to_a_caller_supplied_writer() {
    use qld::args::TextOutput;

    let mut options = in_memory_options(4);
    options.print_map = true;
    options.cref = true;
    assert!(options.map_output.is_none(), "silent by default");
    let map = Arc::new(std::sync::Mutex::new(String::new()));
    let collected = Arc::clone(&map);
    options.map_output = Some(TextOutput::new(move |text| {
        collected.lock().unwrap().push_str(text);
    }));
    link_to_memory(&mut options).unwrap();
    let text = map.lock().unwrap();
    assert!(text.contains("VMA     Size Align Out"), "{text}");
    assert!(text.contains("Cross Reference Table"), "{text}");
    assert!(text.contains("main.o"), "{text}");
}

/// Stage timings, those of symbol resolution included, go to
/// `LinkOptions::timing` and nowhere else.
#[test]
fn stage_timings_go_to_a_caller_supplied_writer() {
    use qld::args::TextOutput;

    let mut options = in_memory_options(5);
    let laps = Arc::new(std::sync::Mutex::new(String::new()));
    let collected = Arc::clone(&laps);
    options.timing = Some(TextOutput::new(move |text| {
        collected.lock().unwrap().push_str(text);
    }));
    link_to_memory(&mut options).unwrap();
    let text = laps.lock().unwrap();
    assert!(text.contains("qld-lap: resolve round 0 load: "), "{text}");
    assert!(
        text.contains("qld-lap: resolve rounds (count): 1 ms"),
        "{text}"
    );
    assert!(text.lines().any(|line| line.starts_with("qld: ")), "{text}");
}

/// `use_process_defaults` is the only door to the environment and to the
/// process's streams, and options that did not go through it have neither.
#[test]
fn process_defaults_are_opt_in() {
    let hermetic = LinkOptions::new();
    assert!(hermetic.map_output.is_none());
    assert!(hermetic.timing.is_none());
    assert!(hermetic.env_run_path.is_empty());
    assert!(hermetic.env_library_path.is_empty());
    assert!(!hermetic.zero_ar_date);
    assert!(hermetic.output_backing.is_none());

    let mut binary_like = LinkOptions::new();
    binary_like.use_process_defaults();
    assert!(binary_like.map_output.is_some());

    // The GNU front end describes the link the `qld` binary runs, the
    // hermetic one does not.
    let argv = ["ld", "-o", "out", "a.o"];
    let parsed = |outcome| match outcome {
        Ok(qld::ParseOutcome::Link(parsed)) => parsed.into_options(),
        other => panic!("{other:?}"),
    };
    let hermetic = parsed(qld::parse_gnu_with(&argv, &|path: &Path| {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("unexpected read of {}", path.display()),
        ))
    }));
    assert!(hermetic.map_output.is_none());
    assert!(parsed(qld::parse_gnu(&argv)).map_output.is_some());
}

#[test]
fn output_buffers_and_tokens_compare_by_identity() {
    let buffer = OutputBuffer::new();
    assert_eq!(buffer, buffer.clone());
    assert_ne!(buffer, OutputBuffer::new());
    assert!(buffer.take().is_none());
    buffer.store(vec![1, 2]);
    assert!(buffer.clone().is_filled());
    assert_eq!(buffer.take(), Some(vec![1, 2]));
    assert!(!buffer.is_filled());

    let token = CancelToken::new();
    assert_eq!(token, token.clone());
    assert_ne!(token, CancelToken::new());
    assert!(token.check().is_ok());
    token.clone().cancel();
    assert!(token.is_cancelled());
    assert!(!CancelToken::is_cancellation(&qld::Error::Internal(
        "link cancelled".into()
    )));
}

// ---------------------------------------------------------------------------
// The shape of the 1.0 surface
// ---------------------------------------------------------------------------

/// What a caller may assume of the types it holds across threads and keeps
/// in its own data structures. Removing one of these is a breaking change.
#[test]
fn the_public_types_keep_their_auto_and_derived_traits() {
    fn send_sync<T: Send + Sync>() {}
    fn clone_debug<T: Clone + std::fmt::Debug>() {}
    fn value<T: Copy + Eq + std::hash::Hash + std::fmt::Debug>() {}

    send_sync::<LinkOptions>();
    send_sync::<qld::ParseOutcome>();
    send_sync::<qld::args::Parsed>();
    send_sync::<qld::Error>();
    send_sync::<qld::ScriptError>();
    send_sync::<Diagnostic>();
    send_sync::<Collect>();
    send_sync::<qld::diag::Stderr>();
    send_sync::<MemoryFiles>();
    send_sync::<CancelToken>();
    send_sync::<OutputBuffer>();
    send_sync::<qld::TextOutput>();
    send_sync::<Arc<dyn InputProvider>>();
    send_sync::<Box<dyn DiagnosticSink>>();

    clone_debug::<LinkOptions>();
    clone_debug::<qld::ParseOutcome>();
    clone_debug::<qld::args::Parsed>();
    clone_debug::<qld::InputSpec>();
    clone_debug::<InputKind>();
    clone_debug::<Diagnostic>();
    clone_debug::<qld::diag::Location>();
    clone_debug::<qld::diag::SourceLocation>();
    clone_debug::<MemoryFiles>();
    clone_debug::<CancelToken>();
    clone_debug::<OutputBuffer>();
    clone_debug::<qld::TextOutput>();
    clone_debug::<qld::ScriptError>();

    value::<qld::Target>();
    value::<qld::BinaryFormat>();
    value::<qld::Architecture>();
    value::<qld::Endianness>();
    value::<qld::PointerWidth>();
    value::<qld::OperatingSystem>();
    value::<Severity>();
    value::<qld::diag::Relation>();
    value::<InputAttrs>();

    // `Error` is an error other libraries can box and carry.
    fn error<T: std::error::Error + Send + Sync + 'static>() {}
    error::<qld::Error>();
    error::<qld::ScriptError>();
}

/// `Diagnostic`, `Location`, `SourceLocation` and `Target` are
/// `#[non_exhaustive]`: everything a struct literal could say, the
/// constructors and builder methods say.
#[test]
fn non_exhaustive_types_are_built_with_constructors() {
    use qld::diag::{Location, Relation, SourceLocation};
    use qld::{Architecture, BinaryFormat, Endianness, OperatingSystem, PointerWidth, Target};

    let location = Location::file("libfoo.a")
        .member("bar.o")
        .section(".text")
        .offset(0x12)
        .source(SourceLocation::new("/src/bar.c", 7).column(3))
        .relation(Relation::DefinedAt);
    assert_eq!(location.file, Path::new("libfoo.a"));
    assert_eq!(location.member.as_deref(), Some("bar.o"));
    assert_eq!(location.section.as_deref(), Some(".text"));
    assert_eq!(location.offset, Some(0x12));
    assert_eq!(location.relation, Relation::DefinedAt);
    assert_eq!(location.object(), "libfoo.a(bar.o):(.text+0x12)");
    assert_eq!(
        location.source_text().as_deref(),
        Some("bar.c:7:3 (/src/bar.c:7:3)")
    );
    assert_eq!(Location::file("a.o").to_string(), "a.o");
    assert_eq!(Location::file("a.o").relation, Relation::ReferencedBy);

    let diagnostic = Diagnostic::error("duplicate symbol: foo")
        .at(location.clone())
        .detail("defined at a.o:(.text+0x0)")
        .note("first definition wins with --allow-multiple-definition")
        .order(4);
    assert_eq!(diagnostic.severity, Severity::Error);
    assert_eq!(diagnostic.locations, [location]);
    assert_eq!(diagnostic.order, 4);
    assert_eq!(diagnostic.clone(), diagnostic);
    assert_eq!(
        diagnostic.render("qld", false),
        "qld: error: duplicate symbol: foo\n\
         >>> defined at bar.c:7:3 (/src/bar.c:7:3)\n\
         >>>            libfoo.a(bar.o):(.text+0x12)\n\
         >>> defined at a.o:(.text+0x0)\n\
         >>> note: first definition wins with --allow-multiple-definition\n\n"
    );

    let target = Target::new(
        BinaryFormat::Elf,
        Architecture::X86_64,
        Endianness::Little,
        PointerWidth::Bits64,
        OperatingSystem::Linux,
    );
    assert_eq!(target, Target::X86_64_LINUX);
    let mut x32 = target;
    x32.arch = Architecture::X86_64X32;
    x32.pointer_width = PointerWidth::Bits32;
    assert!(!x32.is_64bit());
    const BARE_METAL_ARM: Target = Target::new(
        BinaryFormat::Elf,
        Architecture::Arm,
        Endianness::Little,
        PointerWidth::Bits32,
        OperatingSystem::None,
    );
    assert_eq!(BARE_METAL_ARM.to_string(), "Arm-None-Elf");
}

/// `Error`'s struct variants and `ScriptError` are `#[non_exhaustive]`:
/// they are built with constructors and matched with `..`.
#[test]
fn errors_are_built_with_constructors() {
    let error = qld::Error::reported(3);
    assert!(matches!(error, qld::Error::Reported { errors: 3, .. }));
    assert_eq!(error.to_string(), "3 errors");
    assert_eq!(qld::Error::reported(1).to_string(), "1 error");

    let error = qld::Error::malformed_member("libx.a", "a.o", 0x10, "symbol table");
    let qld::Error::Malformed {
        file,
        member,
        offset,
        ..
    } = &error
    else {
        panic!("{error:?}");
    };
    assert_eq!(file, Path::new("libx.a"));
    assert_eq!(member.as_deref(), Some("a.o"));
    assert_eq!(*offset, 0x10);
    assert!(matches!(
        qld::Error::malformed("a.o", 0, "header"),
        qld::Error::Malformed { member: None, .. }
    ));

    let source = std::io::Error::from(std::io::ErrorKind::NotFound);
    assert!(matches!(
        qld::Error::io("x", source),
        qld::Error::Io { path: Some(_), .. }
    ));
    let source = std::io::Error::from(std::io::ErrorKind::NotFound);
    assert!(matches!(
        qld::Error::from(source),
        qld::Error::Io { path: None, .. }
    ));

    let script = qld::ScriptError::new("link.ld", 2, 7, 30, "syntax error");
    assert_eq!(script.to_string(), "link.ld:2:7: syntax error");
    let qld::ScriptError { line, column, .. } = &script;
    assert_eq!((*line, *column), (2, 7));
}

/// Parse warnings and ignored options come back beside the options, in a
/// `Parsed`.
#[test]
fn parse_results_are_beside_the_options() {
    use qld::args::{NoFiles, ParseOutcome, Parsed, parse_gnu_with};

    let argv = [
        "ld",
        "-z",
        "bogus",
        "--no-warn-rwx-segments",
        "-o",
        "out",
        "a.o",
    ];
    let Ok(ParseOutcome::Link(parsed)) = parse_gnu_with(&argv, &NoFiles) else {
        panic!("a link");
    };
    assert_eq!(parsed.warnings(), ["-z bogus ignored"]);
    assert_eq!(parsed.ignored(), ["--no-warn-rwx-segments"]);
    assert_eq!(parsed.options().output.as_deref(), Some(Path::new("out")));
    let mut parsed = *parsed;
    parsed.options_mut().gc_sections = true;
    let options = parsed.into_options();
    assert!(options.gc_sections);

    let parsed = Parsed::new(LinkOptions::new());
    assert!(parsed.warnings().is_empty() && parsed.ignored().is_empty());
}

/// The Mach-O value types the option model holds are reachable from
/// `qld::args`, without the hidden `macho` module.
#[test]
fn darwin_option_types_are_in_args() {
    use qld::args::{Arch, NoFiles, PackedVersion, ParseOutcome, parse_darwin_with};

    let argv = [
        "ld64.qld",
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "14.0",
        "14.2",
        "-dylib",
        "-current_version",
        "1.2.3",
        "a.o",
    ];
    let Ok(ParseOutcome::Link(parsed)) = parse_darwin_with(&argv, &NoFiles) else {
        panic!("a link");
    };
    let darwin = &parsed.options().darwin;
    assert_eq!(darwin.archs, [Arch::ARM64]);
    assert_eq!(Arch::from_name("x86_64"), Some(Arch::X86_64));
    let platform = darwin.platform.expect("-platform_version");
    assert_eq!(platform.min, PackedVersion::new(14, 0, 0));
    assert_eq!(platform.sdk.to_string(), "14.2");
    assert_eq!(darwin.current_version, PackedVersion::parse("1.2.3"));
}

/// A sink is one method: `error_count` and `flush` have bodies.
#[test]
fn a_sink_needs_only_emit() {
    #[derive(Default)]
    struct Messages(std::sync::Mutex<Vec<String>>);

    impl DiagnosticSink for Messages {
        fn emit(&self, diagnostic: Diagnostic) {
            self.0.lock().unwrap().push(diagnostic.message);
        }
    }

    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.output_buffer = Some(OutputBuffer::new());
    options.push_input(
        InputKind::bytes("main.o", objects::main_object()),
        InputAttrs::default(),
    );
    let sink = Messages::default();
    // The link counts its own errors; it does not ask the sink.
    let error = qld::link(&options, &sink).unwrap_err();
    assert!(
        matches!(error, qld::Error::Reported { errors: 1, .. }),
        "{error}"
    );
    assert_eq!(sink.error_count(), 0);
    sink.flush();
    assert_eq!(sink.0.lock().unwrap().len(), 1);
}

/// A thread that panics while a `Collect` is being used does not turn
/// every later use into a panic.
#[test]
fn collect_survives_a_panicking_thread() {
    struct PanicOnDrop;
    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                panic!("a sink user panics");
            }
        }
    }

    let sink = Arc::new(Collect::new());
    sink.emit(Diagnostic::warning("before").order(1));
    let shared = Arc::clone(&sink);
    let joined = std::thread::spawn(move || {
        shared.emit(Diagnostic::error("from the thread").order(2));
        let _guard = PanicOnDrop;
    })
    .join();
    assert!(joined.is_err());
    sink.emit(Diagnostic::warning("after").order(0));
    assert_eq!(sink.error_count(), 1);
    let messages: Vec<String> = sink.take_sorted().into_iter().map(|d| d.message).collect();
    assert_eq!(messages, ["after", "before", "from the thread"]);
    assert!(sink.take_sorted().is_empty());
}
