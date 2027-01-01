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

#[test]
fn time_trace_to_dash_uses_the_callers_writer() {
    let mut options = in_memory_options(5);
    let mut trace = qld::args::TimeTrace::default();
    trace.path = Some("-".into());
    trace.granularity = 0;
    options.time_trace = Some(trace);
    let text = Arc::new(std::sync::Mutex::new(String::new()));
    let collected = Arc::clone(&text);
    options.map_output = Some(qld::args::TextOutput::new(move |part| {
        collected.lock().unwrap().push_str(part);
    }));
    link_to_memory(&mut options).unwrap();
    let text = text.lock().unwrap();
    assert!(text.starts_with(r#"{"traceEvents":["#), "{text}");
    assert!(text.contains(r#""name":"link""#), "{text}");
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

/// `-v` with a Mach-O link prints its search directories to
/// `LinkOptions::notice_output`, before the inputs are read.
#[test]
fn mach_o_search_paths_go_to_a_caller_supplied_writer() {
    use qld::args::{NoFiles, TextOutput, parse_darwin_with};

    let argv = ["ld64.qld", "-v", "-arch", "arm64", "/no/such/qld-input.o"];
    let mut options = match parse_darwin_with(&argv, &NoFiles) {
        Ok(qld::ParseOutcome::Link(parsed)) => parsed.into_options(),
        other => panic!("{other:?}"),
    };
    let notices = Arc::new(std::sync::Mutex::new(String::new()));
    let collected = Arc::clone(&notices);
    options.notice_output = Some(TextOutput::new(move |text| {
        collected.lock().unwrap().push_str(text);
    }));
    assert!(qld::link(&options, &Collect::new()).is_err());
    let text = notices.lock().unwrap();
    assert_eq!(text.lines().next(), Some(qld::version_line().as_str()));
    assert!(text.contains("\nLibrary search paths:\n"), "{text}");
    assert!(text.contains("\nFramework search paths:\n"), "{text}");
}

#[test]
fn explicit_output_backing_survives_process_defaults() {
    use qld::args::{NoFiles, OutputBacking, parse_gnu_with};

    let map = "--mmap-output-file";
    let write = "--no-mmap-output-file";
    for (flags, expected) in [
        ([write, map], OutputBacking::Mapped),
        ([map, write], OutputBacking::Written),
    ] {
        let argv = ["ld", flags[0], flags[1], "a.o"];
        let Ok(qld::ParseOutcome::Link(parsed)) = parse_gnu_with(&argv, &NoFiles) else {
            panic!("cannot parse {argv:?}");
        };
        let mut options = parsed.into_options();
        assert_eq!(options.output_backing, Some(expected));
        options.use_process_defaults();
        assert_eq!(options.output_backing, Some(expected));
    }
}

/// `use_process_defaults` is the only door to the environment and to the
/// process's streams, and options that did not go through it have neither.
#[test]
fn process_defaults_are_opt_in() {
    let hermetic = LinkOptions::new();
    assert!(hermetic.map_output.is_none());
    assert!(hermetic.timing.is_none());
    assert!(hermetic.notice_output.is_none());
    assert!(hermetic.env_run_path.is_empty());
    assert!(hermetic.env_library_path.is_empty());
    assert!(!hermetic.zero_ar_date);
    assert!(hermetic.output_backing.is_none());

    let mut binary_like = LinkOptions::new();
    binary_like.use_process_defaults();
    assert!(binary_like.map_output.is_some());
    assert!(binary_like.notice_output.is_some());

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

/// What a caller may assume of the public types: every one is `Send`,
/// `Sync` and `Unpin`, and keeps the standard traits it implements today.
/// Removing one of these is a breaking change, so losing one fails the
/// build of this file rather than a test. `UnwindSafe` is not promised.
const _: () = {
    const fn send_sync<T: Send + Sync + Unpin + 'static>() {}
    const fn clone<T: Clone>() {}
    const fn copy<T: Copy>() {}
    const fn debug<T: std::fmt::Debug>() {}
    const fn default<T: Default>() {}
    const fn eq<T: Eq>() {}
    const fn ord<T: Ord>() {}
    const fn hash<T: std::hash::Hash>() {}
    const fn display<T: std::fmt::Display>() {}
    const fn error<T: std::error::Error + Send + Sync + 'static>() {}

    const fn reported<T: Send + Sync + Unpin + 'static + Clone + std::fmt::Debug + Eq>() {}
    reported::<qld::args::ArchiveStats>();
    reported::<qld::args::ArchiveExtraction>();
    reported::<qld::args::LinkReport>();
    reported::<qld::args::LinkSection>();
    reported::<qld::args::StageTiming>();
    // Every public type.
    send_sync::<qld::Architecture>();
    send_sync::<qld::BinaryFormat>();
    send_sync::<qld::CancelToken>();
    send_sync::<qld::Diagnostic>();
    send_sync::<qld::Endianness>();
    send_sync::<qld::Error>();
    send_sync::<qld::InputAttrs>();
    send_sync::<qld::InputKind>();
    send_sync::<qld::InputSpec>();
    send_sync::<qld::LinkOptions>();
    send_sync::<qld::MemoryFiles>();
    send_sync::<qld::OperatingSystem>();
    send_sync::<qld::OutputBuffer>();
    send_sync::<qld::OutputKind>();
    send_sync::<qld::ParseOutcome>();
    send_sync::<qld::Parsed>();
    send_sync::<qld::PointerWidth>();
    send_sync::<qld::ScriptError>();
    send_sync::<qld::Severity>();
    send_sync::<qld::Target>();
    send_sync::<qld::TextOutput>();
    send_sync::<qld::args::Aarch64Features>();
    send_sync::<qld::args::ArmOptions>();
    send_sync::<qld::args::ArmTarget2>();
    send_sync::<qld::args::Arch>();
    send_sync::<qld::args::AutoImageBase>();
    send_sync::<qld::args::BuildId>();
    send_sync::<qld::args::CallGraphSort>();
    send_sync::<qld::args::ColorChoice>();
    send_sync::<qld::args::DarwinArgs>();
    send_sync::<qld::args::DarwinLto>();
    send_sync::<qld::args::DebugCompression>();
    send_sync::<qld::args::DiscardMode>();
    send_sync::<qld::args::DynamicFlags>();
    send_sync::<qld::args::ExecStack>();
    send_sync::<qld::args::Flavor>();
    send_sync::<qld::args::FsReader>();
    send_sync::<qld::args::HashStyle>();
    send_sync::<qld::args::IcfMode>();
    send_sync::<qld::args::InputFormat>();
    send_sync::<qld::args::LoadMode>();
    send_sync::<qld::args::MachOutputType>();
    send_sync::<qld::args::MagicMode>();
    send_sync::<qld::args::NoFiles>();
    send_sync::<qld::args::OrphanHandling>();
    send_sync::<qld::args::OutputBacking>();
    send_sync::<qld::args::OutputFormat>();
    send_sync::<qld::args::PackedVersion>();
    send_sync::<qld::args::PeArgs>();
    send_sync::<qld::args::PeExplicit>();
    send_sync::<qld::args::PlatformVersion>();
    send_sync::<qld::args::PrintRequest>();
    send_sync::<qld::args::ReportLevel>();
    send_sync::<qld::args::SeparateCode>();
    send_sync::<qld::args::SortSection>();
    send_sync::<qld::args::StripMode>();
    send_sync::<qld::args::SymbolicMode>();
    send_sync::<qld::args::UndefinedTreatment>();
    send_sync::<qld::args::UnresolvedSymbols>();
    send_sync::<qld::args::UuidMode>();
    send_sync::<qld::args::Visibility>();
    send_sync::<qld::args::X86Features>();
    send_sync::<qld::diag::Collect>();
    send_sync::<qld::diag::Location>();
    send_sync::<qld::diag::Relation>();
    send_sync::<qld::diag::SourceLocation>();
    send_sync::<qld::diag::Stderr>();
    // The traits a caller implements require `Send + Sync`, so the
    // objects that hold them are too.
    send_sync::<Arc<dyn qld::InputProvider>>();
    send_sync::<Box<dyn qld::DiagnosticSink>>();
    send_sync::<&dyn qld::args::FileReader>();

    // Clone.
    clone::<qld::Architecture>();
    clone::<qld::BinaryFormat>();
    clone::<qld::CancelToken>();
    clone::<qld::Diagnostic>();
    clone::<qld::Endianness>();
    clone::<qld::InputAttrs>();
    clone::<qld::InputKind>();
    clone::<qld::InputSpec>();
    clone::<qld::LinkOptions>();
    clone::<qld::MemoryFiles>();
    clone::<qld::OperatingSystem>();
    clone::<qld::OutputBuffer>();
    clone::<qld::OutputKind>();
    clone::<qld::ParseOutcome>();
    clone::<qld::Parsed>();
    clone::<qld::PointerWidth>();
    clone::<qld::ScriptError>();
    clone::<qld::Severity>();
    clone::<qld::Target>();
    clone::<qld::TextOutput>();
    clone::<qld::args::Aarch64Features>();
    clone::<qld::args::ArmOptions>();
    clone::<qld::args::ArmTarget2>();
    clone::<qld::args::Arch>();
    clone::<qld::args::AutoImageBase>();
    clone::<qld::args::BuildId>();
    clone::<qld::args::CallGraphSort>();
    clone::<qld::args::ColorChoice>();
    clone::<qld::args::DarwinArgs>();
    clone::<qld::args::DarwinLto>();
    clone::<qld::args::DebugCompression>();
    clone::<qld::args::DiscardMode>();
    clone::<qld::args::DynamicFlags>();
    clone::<qld::args::ExecStack>();
    clone::<qld::args::Flavor>();
    clone::<qld::args::FsReader>();
    clone::<qld::args::HashStyle>();
    clone::<qld::args::IcfMode>();
    clone::<qld::args::InputFormat>();
    clone::<qld::args::LoadMode>();
    clone::<qld::args::MachOutputType>();
    clone::<qld::args::MagicMode>();
    clone::<qld::args::NoFiles>();
    clone::<qld::args::OrphanHandling>();
    clone::<qld::args::OutputBacking>();
    clone::<qld::args::OutputFormat>();
    clone::<qld::args::PackedVersion>();
    clone::<qld::args::PeArgs>();
    clone::<qld::args::PeExplicit>();
    clone::<qld::args::PlatformVersion>();
    clone::<qld::args::PrintRequest>();
    clone::<qld::args::ReportLevel>();
    clone::<qld::args::SeparateCode>();
    clone::<qld::args::SortSection>();
    clone::<qld::args::StripMode>();
    clone::<qld::args::SymbolicMode>();
    clone::<qld::args::UndefinedTreatment>();
    clone::<qld::args::UnresolvedSymbols>();
    clone::<qld::args::UuidMode>();
    clone::<qld::args::Visibility>();
    clone::<qld::args::X86Features>();
    clone::<qld::diag::Location>();
    clone::<qld::diag::Relation>();
    clone::<qld::diag::SourceLocation>();
    // Copy.
    copy::<qld::Architecture>();
    copy::<qld::BinaryFormat>();
    copy::<qld::Endianness>();
    copy::<qld::OperatingSystem>();
    copy::<qld::OutputKind>();
    copy::<qld::PointerWidth>();
    copy::<qld::Severity>();
    copy::<qld::Target>();
    copy::<qld::args::Aarch64Features>();
    copy::<qld::args::ArmTarget2>();
    copy::<qld::args::Arch>();
    copy::<qld::args::AutoImageBase>();
    copy::<qld::args::CallGraphSort>();
    copy::<qld::args::ColorChoice>();
    copy::<qld::args::DebugCompression>();
    copy::<qld::args::DiscardMode>();
    copy::<qld::args::DynamicFlags>();
    copy::<qld::args::ExecStack>();
    copy::<qld::args::Flavor>();
    copy::<qld::args::FsReader>();
    copy::<qld::args::HashStyle>();
    copy::<qld::args::IcfMode>();
    copy::<qld::args::LoadMode>();
    copy::<qld::args::MachOutputType>();
    copy::<qld::args::MagicMode>();
    copy::<qld::args::NoFiles>();
    copy::<qld::args::OrphanHandling>();
    copy::<qld::args::OutputBacking>();
    copy::<qld::args::PackedVersion>();
    copy::<qld::args::PeExplicit>();
    copy::<qld::args::PlatformVersion>();
    copy::<qld::args::ReportLevel>();
    copy::<qld::args::SeparateCode>();
    copy::<qld::args::SortSection>();
    copy::<qld::args::StripMode>();
    copy::<qld::args::SymbolicMode>();
    copy::<qld::args::UndefinedTreatment>();
    copy::<qld::args::UnresolvedSymbols>();
    copy::<qld::args::UuidMode>();
    copy::<qld::args::Visibility>();
    copy::<qld::args::X86Features>();
    copy::<qld::diag::Relation>();
    // Debug.
    debug::<qld::Architecture>();
    debug::<qld::BinaryFormat>();
    debug::<qld::CancelToken>();
    debug::<qld::Diagnostic>();
    debug::<qld::Endianness>();
    debug::<qld::Error>();
    debug::<qld::InputAttrs>();
    debug::<qld::InputKind>();
    debug::<qld::InputSpec>();
    debug::<qld::LinkOptions>();
    debug::<qld::MemoryFiles>();
    debug::<qld::OperatingSystem>();
    debug::<qld::OutputBuffer>();
    debug::<qld::OutputKind>();
    debug::<qld::ParseOutcome>();
    debug::<qld::Parsed>();
    debug::<qld::PointerWidth>();
    debug::<qld::ScriptError>();
    debug::<qld::Severity>();
    debug::<qld::Target>();
    debug::<qld::TextOutput>();
    debug::<qld::args::Aarch64Features>();
    debug::<qld::args::ArmOptions>();
    debug::<qld::args::ArmTarget2>();
    debug::<qld::args::Arch>();
    debug::<qld::args::AutoImageBase>();
    debug::<qld::args::BuildId>();
    debug::<qld::args::CallGraphSort>();
    debug::<qld::args::ColorChoice>();
    debug::<qld::args::DarwinArgs>();
    debug::<qld::args::DarwinLto>();
    debug::<qld::args::DebugCompression>();
    debug::<qld::args::DiscardMode>();
    debug::<qld::args::DynamicFlags>();
    debug::<qld::args::ExecStack>();
    debug::<qld::args::Flavor>();
    debug::<qld::args::FsReader>();
    debug::<qld::args::HashStyle>();
    debug::<qld::args::IcfMode>();
    debug::<qld::args::InputFormat>();
    debug::<qld::args::LoadMode>();
    debug::<qld::args::MachOutputType>();
    debug::<qld::args::MagicMode>();
    debug::<qld::args::NoFiles>();
    debug::<qld::args::OrphanHandling>();
    debug::<qld::args::OutputBacking>();
    debug::<qld::args::OutputFormat>();
    debug::<qld::args::PackedVersion>();
    debug::<qld::args::PeArgs>();
    debug::<qld::args::PeExplicit>();
    debug::<qld::args::PlatformVersion>();
    debug::<qld::args::PrintRequest>();
    debug::<qld::args::ReportLevel>();
    debug::<qld::args::SeparateCode>();
    debug::<qld::args::SortSection>();
    debug::<qld::args::StripMode>();
    debug::<qld::args::SymbolicMode>();
    debug::<qld::args::UndefinedTreatment>();
    debug::<qld::args::UnresolvedSymbols>();
    debug::<qld::args::UuidMode>();
    debug::<qld::args::Visibility>();
    debug::<qld::args::X86Features>();
    debug::<qld::diag::Collect>();
    debug::<qld::diag::Location>();
    debug::<qld::diag::Relation>();
    debug::<qld::diag::SourceLocation>();
    debug::<qld::diag::Stderr>();
    // Default.
    default::<qld::CancelToken>();
    default::<qld::InputAttrs>();
    default::<qld::LinkOptions>();
    default::<qld::MemoryFiles>();
    default::<qld::OutputBuffer>();
    default::<qld::OutputKind>();
    default::<qld::Parsed>();
    default::<qld::args::Aarch64Features>();
    default::<qld::args::ArmOptions>();
    default::<qld::args::AutoImageBase>();
    default::<qld::args::BuildId>();
    default::<qld::args::CallGraphSort>();
    default::<qld::args::ColorChoice>();
    default::<qld::args::DarwinArgs>();
    default::<qld::args::DarwinLto>();
    default::<qld::args::DebugCompression>();
    default::<qld::args::DiscardMode>();
    default::<qld::args::DynamicFlags>();
    default::<qld::args::ExecStack>();
    default::<qld::args::Flavor>();
    default::<qld::args::FsReader>();
    default::<qld::args::HashStyle>();
    default::<qld::args::IcfMode>();
    default::<qld::args::InputFormat>();
    default::<qld::args::LoadMode>();
    default::<qld::args::MachOutputType>();
    default::<qld::args::MagicMode>();
    default::<qld::args::NoFiles>();
    default::<qld::args::OrphanHandling>();
    default::<qld::args::PackedVersion>();
    default::<qld::args::PeArgs>();
    default::<qld::args::PeExplicit>();
    default::<qld::args::ReportLevel>();
    default::<qld::args::SortSection>();
    default::<qld::args::StripMode>();
    default::<qld::args::SymbolicMode>();
    default::<qld::args::UndefinedTreatment>();
    default::<qld::args::UuidMode>();
    default::<qld::args::Visibility>();
    default::<qld::args::X86Features>();
    default::<qld::diag::Collect>();
    default::<qld::diag::Location>();
    default::<qld::diag::Relation>();
    // Eq.
    eq::<qld::Architecture>();
    eq::<qld::BinaryFormat>();
    eq::<qld::CancelToken>();
    eq::<qld::Diagnostic>();
    eq::<qld::Endianness>();
    eq::<qld::InputAttrs>();
    eq::<qld::InputKind>();
    eq::<qld::InputSpec>();
    eq::<qld::OperatingSystem>();
    eq::<qld::OutputBuffer>();
    eq::<qld::OutputKind>();
    eq::<qld::PointerWidth>();
    eq::<qld::ScriptError>();
    eq::<qld::Severity>();
    eq::<qld::Target>();
    eq::<qld::args::Aarch64Features>();
    eq::<qld::args::ArmOptions>();
    eq::<qld::args::ArmTarget2>();
    eq::<qld::args::Arch>();
    eq::<qld::args::AutoImageBase>();
    eq::<qld::args::BuildId>();
    eq::<qld::args::CallGraphSort>();
    eq::<qld::args::ColorChoice>();
    eq::<qld::args::DarwinArgs>();
    eq::<qld::args::DarwinLto>();
    eq::<qld::args::DebugCompression>();
    eq::<qld::args::DiscardMode>();
    eq::<qld::args::DynamicFlags>();
    eq::<qld::args::ExecStack>();
    eq::<qld::args::Flavor>();
    eq::<qld::args::HashStyle>();
    eq::<qld::args::IcfMode>();
    eq::<qld::args::InputFormat>();
    eq::<qld::args::LoadMode>();
    eq::<qld::args::MachOutputType>();
    eq::<qld::args::MagicMode>();
    eq::<qld::args::OrphanHandling>();
    eq::<qld::args::OutputBacking>();
    eq::<qld::args::OutputFormat>();
    eq::<qld::args::PackedVersion>();
    eq::<qld::args::PeArgs>();
    eq::<qld::args::PeExplicit>();
    eq::<qld::args::PlatformVersion>();
    eq::<qld::args::ReportLevel>();
    eq::<qld::args::SeparateCode>();
    eq::<qld::args::SortSection>();
    eq::<qld::args::StripMode>();
    eq::<qld::args::SymbolicMode>();
    eq::<qld::args::UndefinedTreatment>();
    eq::<qld::args::UnresolvedSymbols>();
    eq::<qld::args::UuidMode>();
    eq::<qld::args::Visibility>();
    eq::<qld::args::X86Features>();
    eq::<qld::diag::Location>();
    eq::<qld::diag::Relation>();
    eq::<qld::diag::SourceLocation>();
    // Ord.
    ord::<qld::Severity>();
    ord::<qld::args::Arch>();
    ord::<qld::args::PackedVersion>();
    ord::<qld::args::StripMode>();
    // Hash.
    hash::<qld::Architecture>();
    hash::<qld::BinaryFormat>();
    hash::<qld::Endianness>();
    hash::<qld::InputAttrs>();
    hash::<qld::InputKind>();
    hash::<qld::OperatingSystem>();
    hash::<qld::PointerWidth>();
    hash::<qld::Severity>();
    hash::<qld::Target>();
    hash::<qld::args::Arch>();
    hash::<qld::args::InputFormat>();
    hash::<qld::args::LoadMode>();
    hash::<qld::args::PackedVersion>();
    hash::<qld::diag::Relation>();
    // Display.
    display::<qld::Error>();
    display::<qld::ScriptError>();
    display::<qld::Severity>();
    display::<qld::Target>();
    display::<qld::args::Arch>();
    display::<qld::args::PackedVersion>();
    display::<qld::diag::Location>();
    // Error.
    error::<qld::Error>();
    error::<qld::ScriptError>();
};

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

    let argv = ["ld", "-z", "bogus", "--no-keep-memory", "-o", "out", "a.o"];
    let Ok(ParseOutcome::Link(parsed)) = parse_gnu_with(&argv, &NoFiles) else {
        panic!("a link");
    };
    assert_eq!(parsed.warnings(), ["-z bogus ignored"]);
    assert_eq!(parsed.ignored(), ["--no-keep-memory"]);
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

#[test]
fn separate_debug_images_have_independent_destinations() {
    use qld::args::BuildId;
    use std::fs;

    let dir = scratch("separate-debug-images");
    let path = dir.join("prog");
    let debug = dir.join("prog.dbg");
    for id in [BuildId::None, BuildId::Fast, BuildId::Sha1] {
        let mut options = in_memory_options(42);
        options.output = Some(path.clone());
        options.separate_debug_file = Some(None);
        options.build_id = id;
        qld::link(&options, &Collect::new()).unwrap();
        let executable = fs::read(&path).unwrap();
        let symbols = fs::read(&debug).unwrap();
        assert_ne!(executable, symbols);
        fs::remove_file(&path).unwrap();
        fs::remove_file(&debug).unwrap();

        for (have_main, have_debug) in [(false, false), (true, false), (true, true)] {
            if have_main {
                fs::write(&path, b"previous executable").unwrap();
            }
            if have_debug {
                fs::write(&debug, b"previous debug file").unwrap();
            }
            let image = qld::link_to_memory(&options, &Collect::new()).unwrap();
            assert_eq!(image, executable);
            assert_eq!(fs::read(&debug).unwrap(), symbols);
            assert_eq!(path.exists(), have_main);
            if have_main {
                assert_eq!(fs::read(&path).unwrap(), b"previous executable");
            }
            fs::remove_file(&debug).unwrap();
        }

        let buffer = OutputBuffer::new();
        options.separate_debug_buffer = Some(buffer.clone());
        let image = qld::link_to_memory(&options, &Collect::new()).unwrap();
        assert_eq!(image, executable);
        assert_eq!(buffer.take().unwrap(), symbols);
        assert!(!debug.exists());
        assert_eq!(fs::read(&path).unwrap(), b"previous executable");
        if let Some(status) = run_image(&dir, "answer", &image) {
            assert_eq!(status, 42);
        }
    }
}

#[test]
fn failed_links_leave_previous_outputs_untouched() {
    let dir = scratch("preserve-existing");
    let path = dir.join("prog");
    for kind in [OutputKind::StaticExecutable, OutputKind::Relocatable] {
        let mut options = in_memory_options(7);
        options.kind = kind;
        options.output = Some(path.clone());
        options.dependency_file = Some(dir.join("missing/prog.d"));
        std::fs::write(&path, b"previous").unwrap();
        assert!(qld::link(&options, &Collect::new()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        let buffer = OutputBuffer::new();
        options.output_buffer = Some(buffer.clone());
        assert!(qld::link(&options, &Collect::new()).is_err());
        assert!(!buffer.is_filled());
    }
}

#[test]
fn promoted_warnings_fail_only_the_current_link() {
    let mut options = in_memory_options(23);
    options.entry = Some("missing".into());
    options.fatal_warnings = true;
    let sink = Collect::new();
    assert!(matches!(
        qld::link_to_memory(&options, &sink),
        Err(qld::Error::Reported { .. })
    ));
    assert_eq!(sink.error_count(), 1);
    options.no_warnings = true;
    qld::link_to_memory(&options, &sink).unwrap();
    assert_eq!(sink.error_count(), 1);
}

#[test]
fn elf_control_files_respect_the_input_provider() {
    let dir = scratch("control-files");
    let version = dir.join("exports.ver");
    std::fs::write(&version, b"bad on-disk version script").unwrap();
    let files = MemoryFiles::new()
        .with(version.clone(), &b"{ global: answer; local: *; };"[..])
        .with("exports.list", &b"{ answer; };"[..])
        .with("dynamic.list", &b"{ answer; };"[..])
        .with("keep.list", &b"_start\nanswer\n"[..])
        .with("order.list", &b"answer\n_start\n"[..])
        .with("calls.list", &b"_start answer 1\n"[..]);
    let mut options = in_memory_options(7);
    options.input_provider = Some(Arc::new(files));
    options.version_scripts.push(version);
    options
        .export_dynamic_symbol_lists
        .push("exports.list".into());
    options.dynamic_lists.push("dynamic.list".into());
    options.retain_symbols_file = Some("keep.list".into());
    options.symbol_ordering_file = Some("order.list".into());
    let deps = dir.join("out.d");
    options.dependency_file = Some(deps.clone());
    qld::link_to_memory(&options, &Collect::new()).unwrap();
    assert_eq!(std::fs::read_to_string(&deps).unwrap(), "a.out:\n");
    options.symbol_ordering_file = None;
    options.call_graph_ordering_file = Some("calls.list".into());
    qld::link_to_memory(&options, &Collect::new()).unwrap();
}

#[test]
fn print_output_format_follows_provider_includes() {
    let argv = ["ld", "--print-output-format", "-Lvirtual", "-T", "main.ld"];
    let qld::args::ParseOutcome::Print(mut request) =
        qld::parse_gnu_with(&argv, &qld::args::NoFiles).unwrap()
    else {
        panic!("expected a print request");
    };
    request.options_mut().input_provider = Some(Arc::new(
        MemoryFiles::new()
            .with("main.ld", &b"INCLUDE target.ld"[..])
            .with("virtual/target.ld", &b"OUTPUT_FORMAT(elf32-i386)"[..]),
    ));
    assert_eq!(request.text().unwrap(), b"elf32-i386\n");
}

#[test]
fn dependency_paths_follow_the_source_of_the_bytes() {
    let dir = scratch("input-sources");
    let disk = dir.join("misc.ld");
    let shadowed = dir.join("image.ld");
    let object = dir.join("object.o");
    std::fs::write(&disk, "ENTRY(_start)").unwrap();
    std::fs::write(&shadowed, "irrelevant").unwrap();
    std::fs::write(&object, "irrelevant").unwrap();
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.push_input(
        InputKind::bytes(
            shadowed,
            format!(
                "INCLUDE \"{}\"\nSECTIONS {{ .text 0x1000 : {{ *(.text) }} }}",
                disk.display()
            )
            .into_bytes(),
        ),
        InputAttrs::default(),
    );
    options.push_input(
        InputKind::bytes(object, objects::main_object()),
        InputAttrs::default(),
    );
    options.push_input(
        InputKind::bytes("answer.o", objects::answer_object(7)),
        InputAttrs::default(),
    );
    let deps = dir.join("out.d");
    options.dependency_file = Some(deps.clone());
    qld::link_to_memory(&options, &Collect::new()).unwrap();
    let text = std::fs::read_to_string(deps).unwrap();
    options.dependency_file = None;
    let (image, report) = options.link_to_memory_with_report(&Collect::new()).unwrap();
    assert_eq!(report.dependencies, [disk]);
    assert_eq!(
        report
            .sections
            .iter()
            .find(|s| s.name == b".text")
            .unwrap()
            .address,
        objects::entry_point(&image).unwrap()
    );
    assert!(text.contains("misc.ld"), "{text}");
    assert!(
        !text.contains("image.ld") && !text.contains("object.o"),
        "{text}"
    );
}

#[test]
fn report_tracks_each_link_and_preserves_the_output_contract() {
    use std::time::Duration;
    let dir = scratch("link-report");
    let output = dir.join("hello");
    let mut options = in_memory_options(11);
    options.output = Some(output.clone());
    let sink = Collect::new();
    let expected = qld::link_to_memory(&options, &sink).unwrap();
    let (bytes, report) = options.link_to_memory_with_report(&sink).unwrap();
    assert_eq!(bytes, expected);
    assert_eq!(report.output_size, bytes.len() as u64);
    assert_eq!(report.output, output);
    assert!(!output.exists());
    assert_eq!(
        report.stages.iter().map(|s| s.elapsed).sum::<Duration>(),
        report.elapsed
    );
    assert!(report.stages.iter().any(|s| s.name == "layout"));
    assert!(report.stages.iter().any(|s| s.name == "write"));
    assert!(report.dependencies.is_empty());
    assert!(report.missing.is_empty());
    let text = report.sections.iter().find(|s| s.name == b".text").unwrap();
    assert_ne!(text.address, 0);
    assert!(text.size > 0);
    assert_eq!(text.address % text.alignment, 0);
    assert_eq!(text.segment, None);
    assert_eq!(text.arch, None);

    let disk = options.link_with_report(&sink).unwrap();
    assert_eq!(disk.output, output);
    assert_eq!(disk.output_size, report.output_size);
    assert_eq!(disk.sections, report.sections);
    assert_eq!(std::fs::read(output).unwrap(), expected);

    let buffer = OutputBuffer::new();
    options.output_buffer = Some(buffer.clone());
    options.kind = OutputKind::Relocatable;
    let partial = options.link_with_report(&sink).unwrap();
    assert_eq!(partial.output_size, buffer.take().unwrap().len() as u64);
    assert!(
        partial
            .sections
            .iter()
            .any(|s| s.name == b".text" && s.size != 0)
    );
    assert!(partial.sections.iter().all(|s| s.address == 0));
    assert!(partial.stages.iter().any(|s| s.name == "script placement"));

    options.push_input(
        InputKind::bytes(
            "partial.ld",
            &b"SECTIONS { .text 0x4500 : { *(.text) } }"[..],
        ),
        InputAttrs::default(),
    );
    let scripted = options.link_with_report(&sink).unwrap();
    let text = scripted
        .sections
        .iter()
        .find(|s| s.name == b".text")
        .unwrap();
    assert_eq!(text.address, 0x4500);
}

#[test]
fn reports_are_local_to_concurrent_links_and_cancelled_calls() {
    let mut options = in_memory_options(12);
    let sink = Collect::new();
    let link = || options.link_to_memory_with_report(&sink).unwrap();
    let ((a, first), (b, second)) = qld::rayon::join(link, link);
    assert_eq!(a, b);
    assert_eq!(first.sections, second.sections);
    assert_eq!(
        first.stages.iter().map(|s| &s.name).collect::<Vec<_>>(),
        second.stages.iter().map(|s| &s.name).collect::<Vec<_>>()
    );
    assert_eq!(first.stages.iter().filter(|s| s.name == "write").count(), 1);
    let token = CancelToken::new();
    token.cancel();
    options.cancel = Some(token);
    assert!(matches!(
        options.link_with_report(&sink),
        Err(qld::Error::Cancelled)
    ));
    options.cancel = None;
    assert_eq!(link_to_memory(&mut options).unwrap(), a);
}

#[test]
fn archive_reports_match_the_reference_chain_and_preserve_duplicate_paths() {
    let archive = objects::archive(&[
        ("answer.o", &objects::answer_object(42), &["answer"]),
        ("main.o", &objects::main_object(), &["_start"]),
    ]);
    let mut options = LinkOptions::new();
    options.kind = OutputKind::Relocatable;
    options.undefined.push("_start".into());
    for _ in 0..2 {
        options.push_input(
            InputKind::bytes("lib.a", archive.clone()),
            InputAttrs::default(),
        );
    }
    let log = Arc::new(std::sync::Mutex::new(String::new()));
    let copy = Arc::clone(&log);
    options.map_output = Some(qld::TextOutput::new(move |s| {
        copy.lock().unwrap().push_str(s)
    }));
    options.why_extract = Some("-".into());
    options.print_archive_stats = Some("-".into());
    let (bytes, report) = options.link_to_memory_with_report(&Collect::new()).unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        concat!(
            "members\textracted\tarchive\n2\t2\tlib.a\n2\t0\tlib.a\n",
            "reference\textracted\tsymbol\n",
            "lib.a(main.o)\tlib.a(answer.o)\tanswer\n",
            "<internal>\tlib.a(main.o)\t_start\n",
        )
    );
    assert_eq!(report.archives.len(), 2);
    assert_eq!(report.archives[0].members, 2);
    assert_eq!(report.archives[0].extracted, 2);
    assert_eq!(report.archives[1].extracted, 0);
    assert_eq!(report.extractions.len(), 2);
    assert_eq!(report.extractions[0].symbol, b"answer");
    assert_eq!(report.extractions[0].reference, "lib.a(main.o)");
    assert_eq!(report.extractions[1].reference, "<internal>");
    options.map_output = None;
    options.why_extract = None;
    options.print_archive_stats = None;
    let (again, silent) = options.link_to_memory_with_report(&Collect::new()).unwrap();
    assert_eq!(bytes, again);
    assert_eq!(report.archives, silent.archives);
    assert_eq!(report.extractions, silent.extractions);
}

#[test]
fn just_symbols_uses_the_input_provider() {
    use qld::elf::read::{Elf64Le, ElfFile, SectionIndex, Source};
    let mut options = LinkOptions::new();
    options.kind = OutputKind::Relocatable;
    options.input_provider = Some(Arc::new(
        MemoryFiles::new().with("virtual.rom", objects::answer_object(17)),
    ));
    options.push_input(
        InputKind::JustSymbols("virtual.rom".into()),
        InputAttrs::default(),
    );
    options.push_input(
        InputKind::bytes("main.o", objects::main_object()),
        InputAttrs::default(),
    );
    let image = link_to_memory(&mut options).unwrap();
    let elf = ElfFile::<Elf64Le>::parse(&image, Source::new(Path::new("image"))).unwrap();
    let (index, _) = elf.section_by_name(b".symtab").unwrap();
    let table = elf.symbol_table(index).unwrap();
    let answer = table
        .globals()
        .map(Result::unwrap)
        .find(|s| s.name == b"answer")
        .unwrap();
    assert_eq!(answer.section, SectionIndex::Absolute);
    assert_eq!(elf.section_by_name(b".text").unwrap().1.sh_size, 14);
}
