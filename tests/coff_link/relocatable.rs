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
    for part in ["a", "b"] {
        let mut source = String::new();
        for number in 0..33_000 {
            source += &format!(".section .data${part}{number}\n.long {number}\n");
        }
        source += &format!(".globl last_{part}\nlast_{part}: .long last_{part}\n");
        std::fs::write(dir.join(format!("{part}.s")), source).unwrap();
        let (source, object) = (format!("{part}.s"), format!("{part}.o"));
        if run(&gcc, &["-c", &source, "-o", &object], &dir).is_none() {
            return;
        }
    }
    combine(&dir, "i386pep", pe_target(), &["a.o", "b.o"], "all.o");
    let Some(headers) = readobj(&dir, "all.o", &["--file-headers"]) else {
        return;
    };
    assert!(headers.contains("SectionCount: 6600"), "{headers}");
    let symbols = readobj(&dir, "all.o", &["--symbols"]).unwrap();
    let (_, last) = symbols.split_once("Name: last_b\n").unwrap();
    assert!(
        last.lines().nth(1).unwrap().contains(".data$b32999 ("),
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
        ("--gc-sections", "-r with --gc-sections"),
    ] {
        let argv = ["-r", "-m", "i386pep", "none.o", option].map(str::to_owned);
        let options = options_for(&argv, &dir.join("out.o"), pe_target());
        let pe = PeOptions::from_link_options(&options);
        let error = qld_link(&options, &pe).unwrap_err();
        assert!(error.contains(message), "{error}");
    }
}
