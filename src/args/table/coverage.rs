//! Table-driven coverage of the GNU option table: every option and every
//! `-z` keyword in every spelling it accepts, through the public parser.
//!
//! These walk [`GNU_OPTIONS`] and [`Z_KEYWORDS`], which are crate-private,
//! so they are unit tests rather than integration tests.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use super::{ArgKind, GNU_OPTIONS, Status, Z_KEYWORDS, ZArg};
use crate::args::{LinkOptions, ParseOutcome, Parsed, parse_gnu_with};
use crate::error::Error;

/// A reader with no files: parsing must not touch the file system.
fn no_files(path: &Path) -> io::Result<Vec<u8>> {
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("unexpected read of {}", path.display()),
    ))
}

fn parse(args: &[&str]) -> crate::Result<ParseOutcome> {
    let mut argv = vec!["ld"];
    argv.extend_from_slice(args);
    parse_gnu_with(&argv, &no_files)
}

/// A parsed link: dereferences to its options, with the parse results
/// beside them.
struct Linked(Box<Parsed>);

impl std::ops::Deref for Linked {
    type Target = LinkOptions;

    fn deref(&self) -> &LinkOptions {
        self.0.options()
    }
}

impl Linked {
    fn warnings(&self) -> &[String] {
        self.0.warnings()
    }

    fn ignored(&self) -> &[OsString] {
        self.0.ignored()
    }
}

fn link(args: &[&str]) -> Linked {
    match parse(args) {
        Ok(ParseOutcome::Link(parsed)) => Linked(parsed),
        Ok(other) => panic!("{args:?}: expected a link, got {other:?}"),
        Err(error) => panic!("{args:?}: {error}"),
    }
}

fn error(args: &[&str]) -> String {
    match parse(args) {
        Err(Error::Option(message)) => message,
        Err(other) => panic!("{args:?}: expected an option error, got {other:?}"),
        Ok(outcome) => panic!("{args:?}: expected an error, got {outcome:?}"),
    }
}

/// `Debug` rendering of the options alone (not the ignored options), to
/// compare parse results that differ only in spelling.
fn render(options: &LinkOptions) -> String {
    format!("{options:?}")
}

// ---------------------------------------------------------------------------
// Table-driven coverage of every option
// ---------------------------------------------------------------------------

/// A valid value for options that validate theirs.
fn sample(name: &str) -> &'static str {
    match name {
        "remap-inputs" => "from=to",
        "shuffle-sections" => ".text.*=42",
        "randomize-section-padding" => "46",
        "sort-common" => "ascending",
        "time-trace-granularity" => "10",
        "m" => "elf_x86_64",
        "b" | "format" => "binary",
        "a" => "archive",
        "build-id" => "md5",
        "hash-style" => "both",
        "icf" => "all",
        "got" => "multigot",
        "hunkattr" => ".data=2",
        "O" | "lto-O" | "lto-CGO" => "2",
        "threads"
        | "thread-count"
        | "error-limit"
        | "spare-dynamic-tags"
        | "spare-program-headers" => "4",
        "image-base" => "0x400000",
        "Ttext" | "Tdata" | "Tbss" | "Ttext-segment" | "Trodata-segment" | "Tldata-segment" => {
            "1000"
        }
        "stub-group-size" => "4096",
        "target2" => "got-rel",
        "section-order" => "EHDR PHDR RODATA TEXT DATA BSS",
        "physical-image-base" => "0x800000",
        "vfp11-denorm-fix" => "scalar",
        "fix-stm32l4xx-629360" => "all",
        "section-start" => ".foo=0x1000",
        "defsym" => "sym=0x10",
        "unresolved-symbols" => "ignore-all",
        "orphan-handling" => "warn",
        "sort-section" => "alignment",
        "compress-debug-sections" => "zlib",
        "compress-sections" => ".foo=zstd",
        "plt-align" => "4",
        "call-graph-profile-sort" => "hfsort",
        "color-diagnostics" => "never",
        "pack-dyn-relocs" => "relr",
        "android-memtag-mode" => "sync",
        "z" => "now",
        "rsp-quoting" => "posix",
        "demangle" => "auto",
        "subsystem" => "windows",
        "stack" => "0x100000,0x1000",
        "heap" => "0x200000,0x2000",
        "section-alignment" => "0x2000",
        "file-alignment" => "0x400",
        "dependent-load-flag" => "0x800",
        "functionpadmin" => "16",
        "major-image-version"
        | "minor-image-version"
        | "major-os-version"
        | "minor-os-version"
        | "major-subsystem-version"
        | "minor-subsystem-version" => "3",
        _ => "value",
    }
}

/// Arguments that must precede an option for it to be valid.
fn prefix(name: &str) -> &'static [&'static str] {
    match name {
        "end-group" | ")" => &["--start-group"],
        "end-lib" => &["--start-lib"],
        "pop-state" => &["--push-state"],
        "no-define-common" => &["-shared"],
        "no-use-android-relr-tags" => &["--use-android-relr-tags"],
        "android-memtag-heap" | "android-memtag-stack" => &["--android-memtag-mode=async"],
        "no-android-memtag-heap" => &["--android-memtag-mode=sync", "--android-memtag-heap"],
        "no-android-memtag-stack" => &["--android-memtag-mode=sync", "--android-memtag-stack"],
        "gnu-unique" => &["--no-gnu-unique"],
        "plugin-opt" => &["-plugin", "plugin.so"],
        _ => &[],
    }
}

/// Implemented options whose sample use leaves `LinkOptions` at its default.
const SETS_DEFAULT: &[&str] = &[
    "no-atomic-output",
    "no-check-uleb128",
    "no-print-map-discarded",
    "no-print-map-locals",
    "no-stats",
    // Changes `--time-trace`.
    "time-trace-granularity",
    "no-error-execstack",
    "no-error-rwx-segments",
    "no-hunk-short-relocs",
    "rsp-quoting",
    "no-whole-archive",
    "no-as-needed",
    "Bdynamic",
    "dy",
    "call_shared",
    "no-copy-dt-needed-entries",
    "no-add-needed",
    "push-state",
    "pop-state",
    "end-group",
    ")",
    "end-lib",
    "no-pie",
    "no-eh-frame-hdr",
    "error-unresolved-symbols",
    "no-allow-multiple-definition",
    "fortran-common",
    "no-execute-only",
    "warn-search-mismatch",
    "check-sections",
    "no-gc-sections",
    "no-relax-gp",
    "no-print-gc-sections",
    "no-print-icf-sections",
    "no-omagic",
    "no-nmagic",
    "relax",
    "merge-exidx-entries",
    "gnu-tls-tag",
    "gnu2-tls-tag",
    "Bno-symbolic",
    "no-export-dynamic",
    "no-warn-common",
    "no-warn-ifunc-textrel",
    "dotsyms",
    "no-warn-backrefs",
    "no-fatal-warnings",
    "demangle",
    "no-dependent-libraries",
    "fork",
    "no-call-graph-profile-sort",
    "warn-symbol-ordering",
    "no-gdb-index",
    "no-debug-names",
    "no-separate-debug-file",
    "fix-arm1176",
    "target1-abs",
    "no-plt-align",
    "no-plt-localentry",
    "no-plt-static-chain",
    "plt-thread-safe",
    // PE/COFF options whose value is the GNU ld `i386pep` default.
    "dynamicbase",
    "nxcompat",
    "high-entropy-va",
    "large-address-aware",
    "disable-tsaware",
    "disable-no-seh",
    "disable-forceinteg",
    "disable-no-isolation",
    "disable-no-bind",
    "disable-wdmdriver",
    "enable-reloc-section",
    "no-insert-timestamp",
    "enable-auto-import",
    "enable-runtime-pseudo-reloc",
    "enable-runtime-pseudo-reloc-v2",
    "disable-auto-image-base",
    "no-guard-cf",
];

/// Every way an option can be written, each as a list of argv entries.
fn spellings(name: &str, arg: ArgKind) -> Vec<Vec<String>> {
    let value = sample(name);
    let mut dashes = vec!["--"];
    if name.len() == 1 {
        dashes = vec!["-"];
    } else if !name.starts_with('o') {
        dashes.push("-");
    }
    let mut forms = Vec::new();
    for dash in dashes {
        let opt = format!("{dash}{name}");
        match (arg, name.len()) {
            (ArgKind::Flag, _) => forms.push(vec![opt]),
            (ArgKind::Value, 1) => {
                forms.push(vec![format!("{opt}{value}")]);
                forms.push(vec![opt, value.to_owned()]);
            }
            (ArgKind::Value, _) => {
                forms.push(vec![format!("{opt}={value}")]);
                forms.push(vec![opt, value.to_owned()]);
            }
            (ArgKind::OptionalValue, _) => {
                forms.push(vec![opt.clone()]);
                forms.push(vec![format!("{opt}={value}")]);
            }
            (ArgKind::EqualsValue, _) => forms.push(vec![format!("{opt}={value}")]),
            (ArgKind::JoinedValue, _) => forms.push(vec![format!("{opt}{value}")]),
        }
    }
    forms
}

#[test]
fn every_option_in_every_spelling() {
    for def in GNU_OPTIONS {
        let before: Vec<&str> = prefix(def.name).to_vec();
        let mut baseline_args = before.clone();
        baseline_args.push("in.o");
        let baseline = render(&link(&baseline_args));

        let forms = spellings(def.name, def.arg);
        assert!(!forms.is_empty(), "{}", def.name);
        let mut first_result: Option<String> = None;
        for form in &forms {
            let mut args = before.clone();
            args.extend(form.iter().map(String::as_str));
            args.push("in.o");
            let what = format!("{args:?}");
            match def.status {
                Status::Implemented => match parse(&args) {
                    Ok(ParseOutcome::Link(parsed)) => {
                        let options = Linked(parsed);
                        let rendered = render(&options);
                        // The optional-value form without a value may differ
                        // from the form with one; everything else must agree.
                        if def.arg != ArgKind::OptionalValue {
                            match &first_result {
                                Some(first) => assert_eq!(first, &rendered, "{what}"),
                                None => first_result = Some(rendered.clone()),
                            }
                        }
                        if def.arg != ArgKind::OptionalValue && !SETS_DEFAULT.contains(&def.name) {
                            assert_ne!(rendered, baseline, "{what} had no effect");
                        }
                        assert!(
                            options.warnings().is_empty(),
                            "{what}: {:?}",
                            options.warnings()
                        );
                        assert!(
                            options.ignored().is_empty(),
                            "{what}: {:?}",
                            options.ignored()
                        );
                    }
                    Ok(_) => {}
                    Err(error) => panic!("{what}: {error}"),
                },
                Status::Ignored => {
                    let options = link(&args);
                    assert_eq!(render(&options), baseline, "{what} must have no effect");
                    let written: Vec<OsString> = form.iter().map(OsString::from).collect();
                    assert_eq!(options.ignored(), written, "{what}");
                }
                Status::Unsupported(why) => {
                    let message = error(&args);
                    assert!(
                        message.contains(def.name) && message.contains(why),
                        "{what}: {message}"
                    );
                }
            }
        }

        if def.name.len() == 1 {
            // Single-letter options never take two dashes.
            let message = error(&[&format!("--{}", def.name), "in.o"]);
            assert!(message.starts_with("unrecognized option"), "{message}");
        } else if def.name.starts_with('o') && def.arg == ArgKind::Flag {
            // `-omagic` is `-o magic`.
            let options = link(&[&format!("-{}", def.name), "in.o"]);
            assert_eq!(options.output, Some(PathBuf::from(&def.name[1..])));
        }
    }
}

fn z_sample(name: &str) -> &'static str {
    match name {
        "max-page-size" | "common-page-size" => "0x1000",
        "stack-size" => "0x100000",
        "call-nop" => "suffix-nop",
        "start-stop-visibility" => "hidden",
        "isa-level-report" => "all",
        _ if name.ends_with("-report") => "error",
        "dead-reloc-in-nonalloc" => ".debug_*=0xffffffff",
        "gcs" | "zicfiss" => "always",
        "zicfilp" => "unlabeled",
        _ => "value",
    }
}

const Z_SETS_DEFAULT: &[&str] = &[
    "lazy",
    "relro",
    "copyreloc",
    "combreloc",
    "nopack-relative-relocs",
    "notext",
    "textoff",
    "nounique",
    "nounique-symbol",
    "nokeep-text-section-prefix",
    "nomark-plt",
    "sectionheader",
    "nomemory-seal",
    "execstack-if-needed",
    "norewrite-endbr",
];

#[test]
fn every_z_keyword_in_both_spellings() {
    let baseline = render(&link(&["in.o"]));
    for z in Z_KEYWORDS {
        let keyword = match z.arg {
            ZArg::Flag => z.name.to_owned(),
            ZArg::Value => format!("{}={}", z.name, z_sample(z.name)),
        };
        let joined = format!("-z{keyword}");
        let forms: [Vec<&str>; 2] = [vec!["-z", &keyword, "in.o"], vec![&joined, "in.o"]];
        for args in &forms {
            let what = format!("{args:?}");
            match z.status {
                Status::Implemented => {
                    let options = link(args);
                    assert!(
                        options.warnings().is_empty(),
                        "{what}: {:?}",
                        options.warnings()
                    );
                    assert!(options.ignored().is_empty(), "{what}");
                    if !Z_SETS_DEFAULT.contains(&z.name) {
                        assert_ne!(render(&options), baseline, "{what} had no effect");
                    }
                }
                Status::Ignored => {
                    let options = link(args);
                    assert_eq!(render(&options), baseline, "{what}");
                    assert_eq!(
                        options.ignored(),
                        [OsString::from("-z"), keyword.clone().into()]
                    );
                }
                Status::Unsupported(why) => {
                    let message = error(args);
                    assert!(
                        message.contains(&format!("-z {}", z.name)) && message.contains(why),
                        "{what}: {message}"
                    );
                }
            }
        }
        // The wrong value shape is an unknown keyword, which only warns.
        let wrong = match z.arg {
            ZArg::Flag => format!("{}=1", z.name),
            ZArg::Value => z.name.to_owned(),
        };
        let options = link(&["-z", &wrong, "in.o"]);
        assert_eq!(options.warnings(), [format!("-z {wrong} ignored")]);
    }
}

#[test]
fn table_lookup_functions() {
    assert_eq!(super::find("soname").map(|d| d.arg), Some(ArgKind::Value));
    assert!(super::find("no-such-option").is_none());
    assert_eq!(super::find_z("now").map(|z| z.arg), Some(ZArg::Flag));
    assert!(super::find_z("no-such-keyword").is_none());
}

#[test]
fn help_lists_every_implemented_option() {
    let help = crate::args::usage();
    for def in GNU_OPTIONS {
        let listed = help.contains(&format!("-{}", def.name));
        if def.status == Status::Implemented {
            assert!(listed, "--help is missing {}", def.name);
        }
    }
    for z in Z_KEYWORDS
        .iter()
        .filter(|z| z.status == Status::Implemented)
    {
        assert!(help.contains(&format!("-z {}", z.name)), "-z {}", z.name);
    }
}

// ---------------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------------

/// A small deterministic generator, so failures reproduce.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap()
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.next() % items.len()]
    }
}

#[test]
fn random_command_lines_never_panic() {
    let mut fragments: Vec<&str> = vec![
        "-", "--", "-z", "=", "@", "@r", "@", "a.o", "", "'", "\"", "\\", "-(", "-)", "-l:", "=x",
        "0x", "$SYSROOT", "-flavor", "gnu", "darwin",
    ];
    fragments.extend(GNU_OPTIONS.iter().map(|def| def.name));
    fragments.extend(Z_KEYWORDS.iter().map(|z| z.name));
    let reader = |path: &Path| -> io::Result<Vec<u8>> {
        match path.to_str() {
            Some("r") => Ok(b"-o 'x y' @r2 \"unterminated".to_vec()),
            Some("r2") => Ok(b"--start-group -lc @r".to_vec()),
            _ => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    };
    let mut rng = Lcg(0x5eed);
    for _ in 0..20_000 {
        let count = rng.next() % 8;
        let mut argv = vec!["ld".to_owned()];
        for _ in 0..count {
            let mut arg = String::new();
            match rng.next() % 4 {
                0 => arg.push('-'),
                1 => arg.push_str("--"),
                _ => {}
            }
            for _ in 0..=rng.next() % 3 {
                arg.push_str(rng.pick(&fragments));
            }
            argv.push(arg);
        }
        let _ = parse_gnu_with(&argv, &reader);
    }
}

#[test]
fn arm_options() {
    use crate::args::ArmTarget2;
    let arm = |args: &[&str]| {
        let mut all = args.to_vec();
        all.push("in.o");
        link(&all).arm.clone()
    };
    assert_eq!(arm(&[]), crate::args::ArmOptions::default());
    assert!(arm(&["--target1-rel"]).target1_rel);
    assert!(!arm(&["--target1-rel", "--target1-abs"]).target1_rel);
    for (value, target2) in [
        ("rel", ArmTarget2::Rel),
        ("abs", ArmTarget2::Abs),
        ("got-rel", ArmTarget2::GotRel),
    ] {
        assert_eq!(arm(&["--target2", value]).target2, Some(target2));
    }
    assert!(error(&["--target2=pcrel", "in.o"]).contains("pcrel"));
    assert_eq!(arm(&["--fix-cortex-a8"]).fix_cortex_a8, Some(true));
    assert_eq!(arm(&["--no-fix-cortex-a8"]).fix_cortex_a8, Some(false));
    assert!(!arm(&["--no-fix-arm1176"]).fix_arm1176);
    use crate::args::{Stm32l4xxFix, V4bxFix, Vfp11Fix};
    assert_eq!(arm(&["--fix-v4bx"]).fix_v4bx, V4bxFix::Mov);
    let interworking = arm(&["--fix-v4bx-interworking"]);
    assert_eq!(interworking.fix_v4bx, V4bxFix::Veneer);
    for (value, fix) in [
        ("none", Vfp11Fix::None),
        ("scalar", Vfp11Fix::Scalar),
        ("vector", Vfp11Fix::Vector),
    ] {
        assert_eq!(arm(&["--vfp11-denorm-fix", value]).vfp11_denorm_fix, fix);
    }
    assert!(error(&["--vfp11-denorm-fix=x", "in.o"]).contains("vfp11-denorm-fix"));
    for (value, fix) in [
        ("--fix-stm32l4xx-629360", Stm32l4xxFix::Default),
        ("--fix-stm32l4xx-629360=default", Stm32l4xxFix::Default),
        ("--fix-stm32l4xx-629360=all", Stm32l4xxFix::All),
        ("--fix-stm32l4xx-629360=none", Stm32l4xxFix::None),
    ] {
        assert_eq!(arm(&[value]).fix_stm32l4xx, fix);
    }
    assert!(error(&["--fix-stm32l4xx-629360=x", "in.o"]).contains("629360"));
    // The Thumb entry point replaces `-e`, with GNU ld's warning.
    let entry = link(&["-e", "start", "--thumb-entry=begin", "in.o"]);
    assert_eq!(entry.entry.as_deref(), Some("begin"));
    assert_eq!(
        entry.warnings(),
        ["'--thumb-entry begin' is overriding '-e start'"]
    );
    for (value, size) in [("-1", -1), ("0x1000", 0x1000), ("-4096", -4096)] {
        let option = format!("--stub-group-size={value}");
        assert_eq!(link(&[&option, "in.o"]).stub_group_size, Some(size));
    }
    assert!(error(&["--stub-group-size=many", "in.o"]).contains("many"));
}
