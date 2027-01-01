//! `-r` for COFF.

use super::*;

/// A template, an inline function with a static variable, an exception, a
/// constructor, an export and a common symbol.
const FIRST: &str = r#"
#include <cstdio>
#include <string>
static int counter = 4;
inline int shared(int x) { static int total; return total += x; }
extern int other(int);
extern "C" int c_function(void);
__declspec(dllexport) int exported(int x) { return x + counter; }
template <class T> T twice(T x) { return x + x; }
struct Init { Init() { std::puts("init"); } } init_object;
int main() {
    try {
        if (other(1)) throw std::string("caught");
    } catch (std::string &text) {
        std::printf("%s %d\n", text.c_str(), shared(2));
    }
    std::printf("%d %d %d\n", twice(3), exported(1), c_function());
}
"#;

const SECOND: &str = r#"
static int counter = 30;
inline int shared(int x) { static int total; return total += x; }
template <class T> T twice(T x) { return x + x; }
extern "C" int c_common;
__attribute__((weak)) int weak_function() { return counter; }
int other(int x) { c_common = 7; return shared(x) + twice(1) + weak_function(); }
"#;

/// Commons, by `-fcommon`, one of them also in no other file.
const THIRD: &str = "int c_common; int c_only[8];\n\
                     int c_function(void) { return c_common + c_only[2]; }\n";

const EXPECTED: &[&str] = &["init", "caught 3", "6 5 7"];

/// Links `inputs` with `-r` into `output`.
fn combine(dir: &Path, emulation: &str, target: Target, inputs: &[&str], output: &str) {
    let mut argv: Vec<String> = ["-r", "-m", emulation]
        .iter()
        .chain(inputs)
        .map(|word| (*word).to_owned())
        .collect();
    for word in &mut argv {
        if word.ends_with(".o") || word.ends_with(".a") {
            *word = dir.join(&*word).to_str().unwrap().to_owned();
        }
    }
    let options = options_for(&argv, &dir.join(output), target);
    let pe = PeOptions::from_link_options(&options);
    let messages = qld_link(&options, &pe).unwrap_or_else(|error| panic!("{output}: {error}"));
    assert!(messages.is_empty(), "{messages}");
}

/// `nm`'s type and name of each global symbol, or of each symbol.
fn names(dir: &Path, file: &str, all: bool) -> Option<Vec<String>> {
    let output = run(&mingw("nm"), &["-p", file], dir)?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut names: Vec<String> = text
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [.., kind, name] = words.as_slice() else {
                return None;
            };
            let global = kind.chars().all(|c| c.is_ascii_uppercase()) || *kind == "w";
            (all || global).then(|| format!("{kind} {name}"))
        })
        .collect();
    names.sort();
    names.dedup();
    Some(names)
}

/// The name, size and relocation count of each section, but for the empty
/// ones.
fn sections(dir: &Path, file: &str) -> Option<Vec<(String, String, String)>> {
    let text = readobj(dir, file, &["--sections"])?;
    let mut found = Vec::new();
    for entry in text.split("Section {").skip(1) {
        let field = |name: &str| {
            let line = entry
                .lines()
                .find_map(|line| line.trim().strip_prefix(name));
            line.unwrap().trim().to_owned()
        };
        let name = field("Name:").split(" (").next().unwrap().to_owned();
        if field("RawDataSize:") != "0" {
            found.push((name, field("RawDataSize:"), field("RelocationCount:")));
        }
    }
    found.sort();
    Some(found)
}

fn check(gxx: &str, target: Target, is_64: bool, name: &str) {
    let dir = scratch(name);
    let emulation = if is_64 { "i386pep" } else { "i386pe" };
    std::fs::write(dir.join("first.cpp"), FIRST).unwrap();
    std::fs::write(dir.join("second.cpp"), SECOND).unwrap();
    std::fs::write(dir.join("third.c"), THIRD).unwrap();
    for flags in [&["-O1", "-g"][..], &["-O2", "-ffunction-sections"]] {
        for source in ["first.cpp", "second.cpp", "third.c"] {
            let object = format!("{}.o", source.split('.').next().unwrap());
            let mut args = vec!["-c", source, "-o", &object];
            if source == "third.c" {
                args.extend(["-x", "none", "-fcommon"]);
                // g++ reads a `.c` file as C++.
                args.splice(0..2, ["-c", "-x", "c", source]);
            }
            args.extend(flags);
            if run(gxx, &args, &dir).is_none() {
                return;
            }
        }
        let inputs = ["first.o", "second.o", "third.o"];
        combine(&dir, emulation, target, &inputs, "all.o");
        let args = [&["-r", "-m", emulation][..], &inputs, &["-o", "gnu-all.o"]].concat();
        if run(&mingw("ld"), &args, &dir).is_some() {
            let ours = names(&dir, "all.o", false);
            assert_eq!(ours, names(&dir, "gnu-all.o", false));
            assert!(ours.is_none_or(|names| names.iter().any(|n| n.starts_with("C "))));
            assert_eq!(sections(&dir, "all.o"), sections(&dir, "gnu-all.o"));
        }
        // Step by step, and with the options that drop symbols.
        combine(&dir, emulation, target, &["second.o", "third.o"], "some.o");
        combine(&dir, emulation, target, &["first.o", "some.o"], "steps.o");
        combine(
            &dir,
            emulation,
            target,
            &["-x", "-S", "-d", "first.o", "second.o", "third.o"],
            "small.o",
        );
        let small = names(&dir, "small.o", true).unwrap_or_default();
        assert!(
            small.iter().all(|name| !name.starts_with("C ")),
            "{small:?}"
        );
        for object in ["all", "steps", "small"] {
            let input = dir.join(format!("{object}.o"));
            let file = format!("{object}.exe");
            let args = [input.to_str().unwrap(), "-static", "-o", &file, "-fno-lto"];
            let Some(argv) = link_argv_via(gxx, &dir, &args) else {
                return;
            };
            let options = options_for(&argv, &dir.join(&file), target);
            let pe = PeOptions::from_link_options(&options);
            qld_link(&options, &pe).unwrap_or_else(|error| panic!("{file}: {error}"));
            if is_64 {
                check_pdata(&dir.join(&file));
            }
            check_output(&dir, &file, is_64, EXPECTED);
            // GNU ld reads what qld writes.
            let gnu = format!("gnu-{object}.exe");
            let args = [input.to_str().unwrap(), "-static", "-o", &gnu, "-fno-lto"];
            if run(gxx, &args, &dir).is_some() {
                check_output(&dir, &gnu, is_64, EXPECTED);
            }
        }
    }
}

/// RUN ON WINDOWS: each executable prints `EXPECTED`.
#[test]
fn relocatable() {
    let gxx = mingw("g++");
    if tool(&gxx).is_none() {
        skip(&format!("{gxx} not found"));
        return;
    }
    check(&gxx, pe_target(), true, "relocatable");
}

/// RUN ON WINDOWS: each executable prints `EXPECTED`.
#[test]
fn i386_relocatable() {
    let gxx = mingw32("g++");
    if i386_gcc().is_none() || tool(&gxx).is_none() {
        skip(&format!("{gxx} not found"));
        return;
    }
    check(&gxx, i386_target(), false, "i386-relocatable");
}

/// Archive members are taken as for an image, and what stays undefined is no
/// error.
#[test]
fn relocatable_takes_archive_members() {
    let gcc = mingw("gcc");
    if tool(&gcc).is_none() {
        skip(&format!("{gcc} not found"));
        return;
    }
    let dir = scratch("relocatable-archive");
    for (name, source) in [
        (
            "user",
            "int member(void); int use(void) { return member(); }",
        ),
        (
            "member",
            "int missing(void); int member(void) { return missing(); }",
        ),
        ("unused", "int unused(void) { return 1; }"),
    ] {
        if compile_via(&gcc, &dir, name, source, &[]).is_none() {
            return;
        }
    }
    let args = ["rcs", "library.a", "member.o", "unused.o"];
    if run(&mingw("ar"), &args, &dir).is_none() {
        return;
    }
    combine(
        &dir,
        "i386pep",
        pe_target(),
        &["user.o", "library.a"],
        "all.o",
    );
    if let Some(names) = names(&dir, "all.o", false) {
        assert_eq!(names, ["T member", "T use", "U missing"]);
    }
}

/// More sections than 16 bits can number: the output is a `/bigobj` file.
#[test]
fn relocatable_with_many_sections() {
    let gcc = mingw("gcc");
    if tool(&gcc).is_none() {
        skip(&format!("{gcc} not found"));
        return;
    }
    let dir = scratch("relocatable-many");
    // Some MinGW assemblers cap ordinary objects at 32,767 sections.
    // Cross the bigobj threshold in the linker, not in the assembler.
    for part in ["a", "b", "c"] {
        let mut source = String::new();
        for number in 0..22_000 {
            source += &format!(".section .data${part}{number}\n.long {number}\n");
        }
        source += &format!(".globl last_{part}\nlast_{part}: .long last_{part}\n");
        std::fs::write(dir.join(format!("{part}.s")), source).unwrap();
        let (source, object) = (format!("{part}.s"), format!("{part}.o"));
        if run(&gcc, &["-c", &source, "-o", &object], &dir).is_none() {
            return;
        }
    }
    combine(
        &dir,
        "i386pep",
        pe_target(),
        &["a.o", "b.o", "c.o"],
        "all.o",
    );
    let path = dir.join("all.o");
    let bytes = std::fs::read(&path).unwrap();
    let object =
        qld::coff::read::CoffObject::parse(&bytes, qld::coff::read::Source::new(&path)).unwrap();
    assert!(object.is_bigobj());
    assert!(object.section_count() >= 66_000);
    let Some(headers) = readobj(&dir, "all.o", &["--file-headers"]) else {
        return;
    };
    assert!(
        headers.contains(&format!("SectionCount: {}", object.section_count())),
        "{headers}"
    );
    let symbols = readobj(&dir, "all.o", &["--symbols"]).unwrap();
    let (_, last) = symbols.split_once("Name: last_c\n").unwrap();
    assert!(
        last.lines().nth(1).unwrap().contains(".data$c21999 ("),
        "{}",
        last.lines().nth(1).unwrap()
    );
}

/// What makes no sense with `-r` is an error.
#[test]
fn relocatable_refuses_options() {
    let dir = scratch("relocatable-refuses");
    for (option, message) in [
        ("--icf=all", "--icf may not be used with -r"),
        ("--out-implib=x.a", "--out-implib may not be used with -r"),
    ] {
        let argv = ["-r", "-m", "i386pep", "none.o", option].map(str::to_owned);
        let options = options_for(&argv, &dir.join("out.o"), pe_target());
        let pe = PeOptions::from_link_options(&options);
        let error = qld_link(&options, &pe).unwrap_err();
        assert!(error.contains(message), "{error}");
    }
}

/// The same archive is the only input of a partial and a final link.
/// Directives remain effective after the partial link. A definition
/// reached through two relocations has the same explanation in both.
#[test]
fn gc_roots_extract_archive_members_and_explain_references() {
    let dir = scratch("gc-archive");
    let asm = r#"
.section .text$root,"x"
.globl root
root: call helper
ret
.section .text$helper,"x"
.globl helper
helper: call leaf
ret
.section .text$leaf,"x"
.globl leaf
leaf: ret
.section .text$unused,"x"
.globl unused
unused: call absent
ret
.section .text$exported,"x"
.globl exported
exported: ret
.section .text$included,"x"
.globl included
included: ret
.section .drectve,"yn"
.ascii " -export:exported -include:included"
"#;
    std::fs::write(dir.join("start.s"), asm).unwrap();
    if run(&mingw("gcc"), &["-c", "start.s", "-o", "start.o"], &dir).is_none()
        || run(&mingw("ar"), &["rcs", "cases.a", "start.o"], &dir).is_none()
    {
        return;
    }
    let archive = dir.join("cases.a");
    let archive = archive.to_str().unwrap();
    for (option, output) in [
        (Some("-e"), "entry.o"),
        (Some("-u"), "undefined.o"),
        (Some("--require-defined"), "required.o"),
        (None, "direct.exe"),
    ] {
        let mut args = vec![
            "-m",
            "i386pep",
            "--gc-sections",
            "--print-gc-sections",
            "--why-live=*",
            "--why-live=leaf",
            // Only discarded code refers to this extraction request.
            "-u",
            "absent",
        ];
        if let Some(option) = option {
            args.extend(["-r", option]);
        } else {
            args.push("-e");
        }
        args.extend(["root", archive]);
        let args: Vec<_> = args.into_iter().map(str::to_owned).collect();
        let options = options_from(&args, &dir.join(output));
        let sink = Collect::new();
        let result = qld::coff::link_with(&options, &PeOptions::from_link_options(&options), &sink);
        let messages = sink.take_sorted();
        assert!(result.is_ok(), "{result:?} {messages:?}");
        let notes = |name: &str| {
            let matching: Vec<_> = messages
                .iter()
                .filter(|d| d.message == format!("live symbol: {name}"))
                .collect();
            assert_eq!(matching.len(), 1, "{name}: {messages:?}");
            &matching[0].notes
        };
        for name in ["root", "included", "exported"] {
            assert_eq!(notes(name), &["is a GC root"]);
        }
        let chain = notes("leaf");
        assert_eq!(chain.len(), 2);
        assert!(
            chain[0].ends_with("cases.a(start.o):(.text$helper)"),
            "{chain:?}"
        );
        assert!(
            chain[1].ends_with("cases.a(start.o):(.text$root)"),
            "{chain:?}"
        );
        assert!(
            messages
                .iter()
                .any(|d| d.message == "symbol unused is removed by --gc-sections")
        );
        assert!(
            messages
                .iter()
                .any(|d| d.message.contains("removing unused section '.text$unused'"))
        );
        if option.is_some() {
            let Some(symbols) = names(&dir, output, false) else {
                return;
            };
            assert_eq!(
                symbols,
                ["T exported", "T helper", "T included", "T leaf", "T root"]
            );
            let args = [
                "-m",
                "i386pep",
                "-e",
                "root",
                dir.join(output).to_str().unwrap(),
            ]
            .map(str::to_owned);
            let options = options_from(&args, &dir.join("again.exe"));
            qld_link(&options, &PeOptions::from_link_options(&options)).unwrap();
        }
    }
    let object = dir.join("start.o");
    for root in [
        &[][..],
        &["-e", "missing"],
        &["-u", "missing"],
        &["-e", "0x1000"],
    ] {
        let mut args = vec!["-r", "--gc-sections", object.to_str().unwrap()];
        args.extend_from_slice(root);
        let args: Vec<_> = args.into_iter().map(str::to_owned).collect();
        let options = options_from(&args, &dir.join("bad.o"));
        let error = qld_link(&options, &PeOptions::from_link_options(&options)).unwrap_err();
        assert!(error.contains("requires a defined symbol root"), "{error}");
        assert!(!dir.join("bad.o").exists());
    }
    // A partial link can retain undefined references. The final link
    // must diagnose them if the referring code is itself live.
    combine(
        &dir,
        "i386pep",
        pe_target(),
        &["-e", "unused", "--gc-sections", "cases.a"],
        "unresolved.o",
    );
    for input in ["unresolved.o", "start.o"] {
        let args = [
            "-e",
            "unused",
            "-u",
            "absent",
            "--gc-sections",
            dir.join(input).to_str().unwrap(),
        ]
        .map(str::to_owned);
        let options = options_from(&args, &dir.join("bad.exe"));
        let error = qld_link(&options, &PeOptions::from_link_options(&options)).unwrap_err();
        assert!(error.contains("undefined symbol: absent"), "{error}");
    }
}

#[test]
fn partial_gc_preserves_live_relocations_across_machines() {
    let dir = scratch("gc-partial");
    std::fs::write(
        dir.join("roots.c"),
        r#"
extern int missing(void);
extern int later(void);
int common;
int unused(void) { return missing(); }
int callee(void) { return common + later(); }
int start(void) { return callee(); }
"#,
    )
    .unwrap();
    std::fs::write(dir.join("later.c"), "int later(void) { return 42; }").unwrap();
    let arm64 = Target::new(
        BinaryFormat::Pe,
        Architecture::Aarch64,
        Endianness::Little,
        PointerWidth::Bits64,
        OperatingSystem::Windows,
    );
    for (triple, emulation, target, start) in [
        ("x86_64", "i386pep", pe_target(), "start"),
        ("i686", "i386pe", i386_target(), "_start"),
        ("aarch64", "arm64pe", arm64, "start"),
    ] {
        let triple = format!("--target={triple}-w64-windows-gnu");
        if run(
            "clang",
            &[
                &triple,
                "-g",
                "-ffreestanding",
                "-ffunction-sections",
                "-fcommon",
                "-funwind-tables",
                "-c",
                "roots.c",
                "later.c",
            ],
            &dir,
        )
        .is_none()
        {
            continue;
        }
        combine(
            &dir,
            emulation,
            target,
            &["--gc-sections", "-e", start, "roots.o"],
            "gc.o",
        );
        let Some(symbols) = readobj(&dir, "gc.o", &["--symbols"]) else {
            continue;
        };
        let prefix = if emulation == "i386pe" { "_" } else { "" };
        for name in ["common", "callee", "later", "start"] {
            assert!(
                symbols.contains(&format!("Name: {prefix}{name}\n")),
                "{triple}: {name}"
            );
        }
        for name in ["missing", "unused"] {
            assert!(
                !symbols.contains(&format!("Name: {prefix}{name}\n")),
                "{triple}: {name}"
            );
        }
        let args = [
            "-m",
            emulation,
            "-e",
            start,
            dir.join("gc.o").to_str().unwrap(),
            dir.join("later.o").to_str().unwrap(),
        ]
        .map(str::to_owned);
        let options = options_for(&args, &dir.join("again.exe"), target);
        qld_link(&options, &PeOptions::from_link_options(&options)).unwrap();
    }
}

#[test]
fn partial_unique_preserves_subsections_and_relocations() {
    let dir = scratch("partial-unique");
    for stem in ["a", "b"] {
        let asm = format!(
            r#"
.text
.globl entry_{stem}
entry_{stem}: call fn_{stem}
ret
.section .text$fn,"x"
.globl fn_{stem}
fn_{stem}: ret
.section .other,"dr"
.long fn_{stem}@imgrel
.section .data,"dw"
.long entry_{stem}@imgrel
"#
        );
        let file = format!("{stem}.s");
        std::fs::write(dir.join(&file), asm).unwrap();
        if run(
            &mingw("gcc"),
            &["-c", &file, "-o", &format!("{stem}.o")],
            &dir,
        )
        .is_none()
        {
            return;
        }
    }
    for (options, counts) in [
        (&[][..], [1, 1, 1, 1]),
        (&["--unique"], [1, 2, 2, 1]),
        (&["--unique=.text*"], [2, 2, 1, 1]),
        (&["--unique=.ot?er", "--unique=.data"], [1, 1, 2, 2]),
        (&["--unique=*"], [2, 2, 2, 2]),
    ] {
        let mut args = options.to_vec();
        args.extend(["a.o", "b.o"]);
        combine(&dir, "i386pep", pe_target(), &args, "both.o");
        let Some(placed) = sections(&dir, "both.o") else {
            return;
        };
        let got = [".text", ".text$fn", ".other", ".data"]
            .map(|name| placed.iter().filter(|(n, ..)| n == name).count());
        assert_eq!(got, counts, "{options:?}: {placed:?}");
        let args = ["-e", "entry_b", dir.join("both.o").to_str().unwrap()].map(str::to_owned);
        let options = options_from(&args, &dir.join("final.exe"));
        qld_link(&options, &PeOptions::from_link_options(&options)).unwrap();
        let Some(symbols) = names(&dir, "both.o", false) else {
            return;
        };
        assert_eq!(symbols, ["T entry_a", "T entry_b", "T fn_a", "T fn_b"]);
        let mut args = vec!["-e", "entry_b", "both.o", "-o", "gnu.exe"];
        args.push("--no-insert-timestamp");
        if run(&mingw("ld"), &args, &dir).is_none() {
            return;
        }
    }
}

#[test]
fn undefined_globs_extract_and_retain_only_matching_symbols() {
    let dir = scratch("coff-undefined-glob");
    for name in ["hook_a", "hook_b", "other", "direct"] {
        let asm = format!(
            r#"
.section .text${name},"x"
.globl {name}
{name}: ret
.section .text$discard,"x"
.globl discard_{name}
discard_{name}: ret
"#
        );
        let file = format!("{name}.s");
        std::fs::write(dir.join(&file), asm).unwrap();
        if run(
            &mingw("gcc"),
            &["-c", &file, "-o", &format!("{name}.o")],
            &dir,
        )
        .is_none()
        {
            return;
        }
    }
    for (flags, archive) in [("rcs", "with.a"), ("rcS", "without.a")] {
        if run(
            &mingw("ar"),
            &[flags, archive, "hook_a.o", "other.o", "hook_b.o"],
            &dir,
        )
        .is_none()
        {
            return;
        }
        let options = [
            "--gc-sections",
            "--undefined-glob=hook_[ab]",
            "--undefined-glob=hook_a",
            "--undefined-glob=dir?ct",
            "--undefined-glob=none*",
            "direct.o",
            archive,
        ];
        combine(&dir, "i386pep", pe_target(), &options, "hooks.o");
        let Some(symbols) = names(&dir, "hooks.o", false) else {
            return;
        };
        assert_eq!(symbols, ["T direct", "T hook_a", "T hook_b"]);
        let archive_path = dir.join(archive);
        let args = [
            "--gc-sections",
            "--undefined-glob=hook_*",
            "-e",
            "direct",
            dir.join("direct.o").to_str().unwrap(),
            archive_path.to_str().unwrap(),
        ]
        .map(str::to_owned);
        let options = options_from(&args, &dir.join("final.exe"));
        let report = options.link_with_report(&Collect::new()).unwrap();
        assert_eq!(report.archives[0].extracted, 2);
        let Some(symbols) = names(&dir, "final.exe", false) else {
            return;
        };
        for name in ["T direct", "T hook_a", "T hook_b"] {
            assert!(symbols.iter().any(|s| s == name), "{symbols:?}");
        }
        assert!(
            !symbols
                .iter()
                .any(|s| s.contains("discard_") || s.ends_with(" other"))
        );
    }
    let args = [
        "-r",
        "--gc-sections",
        "--undefined-glob=none*",
        dir.join("direct.o").to_str().unwrap(),
    ]
    .map(str::to_owned);
    let options = options_from(&args, &dir.join("bad.o"));
    let error = qld_link(&options, &PeOptions::from_link_options(&options)).unwrap_err();
    assert!(error.contains("requires a defined symbol root"), "{error}");
}

#[test]
fn last_partial_link_collects_constructor_tables() {
    use qld::coff::read::{CoffObject, Source};

    for (arch, emulation, target, width, word) in [
        ("i686", "i386pe", i386_target(), 4, ".long"),
        ("x86_64", "i386pep", pe_target(), 8, ".quad"),
    ] {
        let dir = scratch(&format!("ur-{arch}"));
        let asm = format!(
            r#"
.section .ctors.200,"dr"
{word} later
.section .ctors.100,"dr"
{word} earlier
.section .ctor,"dr"
{word} second
.section .ctors,"dr"
{word} first
.section .dtors,"dr"
{word} last
.data
{word} __CTOR_LIST__
{word} ___DTOR_LIST__
"#
        );
        std::fs::write(dir.join("init.s"), asm).unwrap();
        let triple = format!("--target={arch}-w64-windows-gnu");
        if run("clang", &[&triple, "-c", "init.s", "-o", "init.o"], &dir).is_none() {
            continue;
        }
        combine(&dir, emulation, target, &["-Ur", "init.o"], "tables.o");
        let path = dir.join("tables.o");
        let bytes = std::fs::read(&path).unwrap();
        let object = CoffObject::parse(&bytes, Source::new(&path)).unwrap();
        assert!(object.sections_named(b".ctors").next().is_none());
        let section = object.sections_named(b".rdata").next().unwrap().unwrap();
        let data = object.section_data(&section.header).unwrap();
        assert_eq!(data.len(), if width == 8 { 80 } else { 36 });
        for pos in [0, 6] {
            assert!(
                data[pos * width..(pos + 1) * width]
                    .iter()
                    .all(|&v| v == 0xff)
            );
        }
        for pos in [5, 8] {
            assert!(data[pos * width..(pos + 1) * width].iter().all(|&v| v == 0));
        }
        let relocs = object.relocations(&section.header).unwrap();
        assert_eq!(relocs.len(), 5);
        for (i, (pos, name)) in [
            (1, "first"),
            (2, "second"),
            (3, "earlier"),
            (4, "later"),
            (7, "last"),
        ]
        .iter()
        .enumerate()
        {
            let rel = relocs.get(i).unwrap();
            assert_eq!(rel.virtual_address as usize, pos * width);
            assert_eq!(
                object.symbol(rel.symbol_table_index).unwrap().name,
                name.as_bytes()
            );
        }
        for (name, pos) in [
            ("__CTOR_LIST__", 0),
            ("___CTOR_LIST__", 0),
            ("__DTOR_LIST__", 6),
            ("___DTOR_LIST__", 6),
        ] {
            let symbols: Vec<_> = object
                .symbols()
                .iter()
                .map(Result::unwrap)
                .filter(|s| s.name == name.as_bytes())
                .collect();
            assert_eq!(symbols.len(), 1);
            assert_eq!(symbols[0].value as usize, pos * width);
            assert_eq!(symbols[0].section().section(), Some(section.number));
        }
    }
}
