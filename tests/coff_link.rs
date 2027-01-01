//! Integration tests for the PE/COFF link driver (workstreams W21 and W33).
//!
//! Inputs are compiled with the MinGW-w64 cross toolchains (x86-64, and
//! i686 for the `i386_*` tests), linked with qld's
//! library API (`qld::coff::link_with`), and inspected with `llvm-readobj`,
//! `llvm-objdump` or the MinGW `objdump`. Where GNU `ld` can link the same
//! inputs, the two images are compared.
//!
//! Windows binaries cannot run on the test host, so the checks are on the
//! image structure. The fixtures marked `RUN ON WINDOWS` in their doc comment
//! are the ones a `windows-latest` CI job should also execute.
//!
//! A test prints `SKIPPED:` and passes when a tool it needs is missing,
//! unless `QLD_REQUIRE_COFF_TOOLS` is set.

mod common;
#[path = "coff_link/delay.rs"]
mod delay;
#[path = "coff_link/guard.rs"]
mod guard;
#[path = "coff_link/icf.rs"]
mod icf;
#[path = "coff_link/relocatable.rs"]
mod relocatable;
#[path = "coff_link/small.rs"]
mod small;

use std::path::{Path, PathBuf};
use std::process::Command;

use qld::args::{InputAttrs, InputKind, LinkOptions};
use qld::coff::PeOptions;
use qld::diag::Collect;
use qld::target::{Architecture, BinaryFormat, Endianness, OperatingSystem, PointerWidth, Target};

/// Reports a skipped check, or fails when `QLD_REQUIRE_COFF_TOOLS` is set.
fn skip(reason: &str) {
    if std::env::var_os("QLD_REQUIRE_COFF_TOOLS").is_some_and(|v| !v.is_empty() && v != "0") {
        panic!("required tool unavailable: {reason}");
    }
    println!("SKIPPED: {reason}");
}

/// Finds `name` in `PATH`, trying the `.exe` spelling on Windows.
fn tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let names = [name.to_owned(), format!("{name}.exe")];
    std::env::split_paths(&path)
        .flat_map(|dir| names.clone().map(|name| dir.join(name)))
        .find(|candidate| candidate.is_file())
}

/// The name to invoke a MinGW tool by. Cross toolchains prefix every tool
/// with the target triple; MSYS2's MINGW64 (the Windows CI job) prefixes
/// only the compilers, and has `nm`, `windres`, `ar` and `objdump`
/// unprefixed, so each tool is resolved on its own. `QLD_MINGW_PREFIX`
/// forces a prefix.
fn mingw(base: &str) -> String {
    let forced = std::env::var_os("QLD_MINGW_PREFIX").map(|p| p.to_string_lossy().into_owned());
    if let Some(prefix) = forced {
        return format!("{prefix}{base}");
    }
    let prefixed = format!("x86_64-w64-mingw32-{base}");
    let is_compiler = base == "gcc" || base == "g++";
    if tool(&prefixed).is_some() && (!is_compiler || targets_mingw(&prefixed)) {
        return prefixed;
    }
    // The unprefixed compiler must target Windows: on Linux and macOS `gcc`
    // builds ELF and Mach-O, and these tests would link the wrong format
    // instead of skipping.
    if tool(base).is_some() && (!is_compiler || targets_mingw(base)) {
        return base.to_owned();
    }
    prefixed
}

/// Whether `compiler` exists and builds Windows objects (`-dumpmachine`
/// reports a `mingw` or `windows-gnu` target).
fn targets_mingw(compiler: &str) -> bool {
    let Ok(output) = Command::new(compiler).arg("-dumpmachine").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let target = String::from_utf8_lossy(&output.stdout);
    target.contains("mingw") || target.contains("windows-gnu")
}

/// A fresh, empty directory for one test.
fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("coff-link", name)
}

/// Runs a command, returning its output on success.
fn run(program: &str, args: &[&str], dir: &Path) -> Option<std::process::Output> {
    // Windows does not append .exe to names such as ld.lld.
    let executable = tool(program).unwrap_or_else(|| PathBuf::from(program));
    let output = match Command::new(executable)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            skip(&format!("{program} unavailable: {error}"));
            return None;
        }
    };
    if !output.status.success() {
        skip(&format!(
            "`{program} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
        return None;
    }
    Some(output)
}

/// The linker command line `gcc` would use for `args`, with the LTO plugin
/// options and the `collect2` program name removed.
fn link_argv(dir: &Path, args: &[&str]) -> Option<Vec<String>> {
    link_argv_via(&mingw("gcc"), dir, args)
}

/// The linker command line `driver` (a MinGW `gcc` or `g++`) would use.
fn link_argv_via(driver: &str, dir: &Path, args: &[&str]) -> Option<Vec<String>> {
    let mut full = vec!["-###"];
    full.extend_from_slice(args);
    let output = run(driver, &full, dir)?;
    let text = String::from_utf8_lossy(&output.stderr).into_owned();
    let line = text
        .lines()
        .rfind(|line| line.contains("collect2") || line.contains("/ld"))?;
    let mut argv = Vec::new();
    // The first word is the program name. Dropping it before filtering
    // matters: without `-fno-lto` the next word is `-plugin`, and removing
    // "the first word" after filtering would drop `-m` on toolchains that
    // pass no `--sysroot`.
    for word in split_words(line).into_iter().skip(1) {
        if word.starts_with("-plugin") || word.contains("liblto") {
            continue;
        }
        argv.push(word);
    }
    Some(argv)
}

/// Splits a `gcc -###` line, which quotes words with `"`.
fn split_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    words.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }
    if started {
        words.push(current);
    }
    words
}

/// The PE target qld links for.
fn pe_target() -> Target {
    Target::new(
        BinaryFormat::Pe,
        Architecture::X86_64,
        Endianness::Little,
        PointerWidth::Bits64,
        OperatingSystem::Windows,
    )
}

/// Parses `argv` — the whole MinGW link line, PE options included — into
/// [`LinkOptions`], with the output redirected to `output` because the test
/// process does not run in the scratch directory.
fn options_from(argv: &[String], output: &Path) -> LinkOptions {
    options_for(argv, output, pe_target())
}

/// [`options_from`] for another PE target.
fn options_for(argv: &[String], output: &Path, target: Target) -> LinkOptions {
    let words: Vec<std::ffi::OsString> = std::iter::once("qld".into())
        .chain(argv.iter().map(std::ffi::OsString::from))
        .collect();
    let mut options = match qld::parse_gnu(&words) {
        Ok(qld::ParseOutcome::Link(parsed)) => parsed.into_options(),
        other => panic!("cannot parse the MinGW link line: {other:?}"),
    };
    options.target = Some(target);
    options.output = Some(output.to_path_buf());
    options
}

/// Links with qld and returns the diagnostics it emitted.
fn qld_link(options: &LinkOptions, pe: &PeOptions) -> Result<String, String> {
    let sink = Collect::new();
    let result = qld::coff::link_with(options, pe, &sink);
    let messages: Vec<String> = sink
        .take_sorted()
        .iter()
        .map(|diagnostic| format!("{}: {}", diagnostic.severity, diagnostic.message))
        .collect();
    match result {
        Ok(()) => Ok(messages.join("\n")),
        Err(error) => Err(format!("{error}\n{}", messages.join("\n"))),
    }
}

/// Runs `llvm-readobj` (or the MinGW `objdump`) on a file.
fn readobj(dir: &Path, file: &str, args: &[&str]) -> Option<String> {
    let mut full: Vec<&str> = args.to_vec();
    full.push(file);
    let output = run("llvm-readobj", &full, dir)?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Compiles `source` to an object in `dir`.
fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> Option<String> {
    compile_via(&mingw("gcc"), dir, name, source, flags)
}

/// Compiles `source` to an object in `dir` with `compiler`.
fn compile_via(
    compiler: &str,
    dir: &Path,
    name: &str,
    source: &str,
    flags: &[&str],
) -> Option<String> {
    let file = format!("{name}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    let object = format!("{name}.o");
    let mut args = vec!["-c", "-fno-lto", file.as_str(), "-o", object.as_str()];
    args.extend_from_slice(flags);
    run(compiler, &args, dir)?;
    // An absolute path, so the linker can be run from any directory.
    Some(dir.join(&object).to_str()?.to_string())
}

const HELLO: &str = r#"
#include <stdio.h>
int global_counter;
const char message[] = "hello from qld\n";
int main(void) {
    global_counter += 1;
    fputs(message, stdout);
    return global_counter - 1;
}
"#;

/// A console hello world, linked through the full MinGW runtime.
///
/// RUN ON WINDOWS: the image should print `hello from qld` and exit 0.
#[test]
fn console_hello_world() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("console-hello-world");
    let Some(object) = compile(&dir, "hello", HELLO, &[]) else {
        return;
    };
    let Some(argv) = link_argv(&dir, &[object.as_str(), "-o", "gnu.exe", "-fno-lto"]) else {
        return;
    };
    // GNU ld's own image, as the reference.
    let gnu = run(
        &mingw("gcc"),
        &[object.as_str(), "-o", "gnu.exe", "-fno-lto"],
        &dir,
    );
    if gnu.is_none() {
        return;
    }

    let options = options_from(&argv, &dir.join("qld.exe"));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the MinGW hello world:\n{error}");
    }

    let Some(headers) = readobj(&dir, "qld.exe", &["--file-headers"]) else {
        return;
    };
    assert!(headers.contains("IMAGE_FILE_MACHINE_AMD64"), "{headers}");
    assert!(headers.contains("IMAGE_SUBSYSTEM_WINDOWS_CUI"), "{headers}");
    assert!(headers.contains("ImageBase: 0x140000000"), "{headers}");
    assert!(
        headers.contains("IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE"),
        "{headers}"
    );
    assert!(
        headers.contains("IMAGE_DLL_CHARACTERISTICS_NX_COMPAT"),
        "{headers}"
    );
    // The entry point, the imports and the base relocations must all exist.
    assert!(!headers.contains("AddressOfEntryPoint: 0x0"), "{headers}");
    assert!(!headers.contains("ImportTableRVA: 0x0"), "{headers}");
    assert!(
        !headers.contains("BaseRelocationTableRVA: 0x0"),
        "{headers}"
    );

    let Some(imports) = readobj(&dir, "qld.exe", &["--coff-imports"]) else {
        return;
    };
    assert!(
        imports.to_ascii_lowercase().contains("msvcrt.dll")
            || imports.to_ascii_lowercase().contains("kernel32.dll"),
        "{imports}"
    );

    // `qld::link` takes the PE options from `LinkOptions` (`coff::link`):
    // it must produce the same image as `link_with` does with the derived
    // options.
    let mut plain = options.clone();
    plain.output = Some(dir.join("plain.exe"));
    let sink = Collect::new();
    qld::link(&plain, &sink).expect("qld::link");
    assert_eq!(
        std::fs::read(dir.join("plain.exe")).unwrap().len(),
        std::fs::read(dir.join("qld.exe")).unwrap().len(),
        "coff::link and link_with disagree"
    );
}

/// The output section set and their characteristics match GNU `ld`'s.
#[test]
fn sections_match_gnu_ld() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("sections-match-gnu-ld");
    let Some(object) = compile(&dir, "hello", HELLO, &[]) else {
        return;
    };
    let Some(argv) = link_argv(&dir, &[object.as_str(), "-o", "gnu.exe", "-fno-lto"]) else {
        return;
    };
    if run(
        &mingw("gcc"),
        &[object.as_str(), "-o", "gnu.exe", "-fno-lto"],
        &dir,
    )
    .is_none()
    {
        return;
    }
    let options = options_from(&argv, &dir.join("qld.exe"));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link:\n{error}");
    }
    let names = |file: &str| -> Vec<String> {
        readobj(&dir, file, &["--sections"])
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: "))
            .map(|name| name.split_whitespace().next().unwrap_or("").to_string())
            .collect()
    };
    let mut gnu = names("gnu.exe");
    let mut ours = names("qld.exe");
    if gnu.is_empty() || ours.is_empty() {
        return;
    }
    // Allocated sections must match in order; the order of the non-allocated
    // debug sections relative to `.reloc` differs between binutils versions,
    // so compare those as sets.
    let split = |list: &mut Vec<String>| {
        let at = list
            .iter()
            .position(|name| name.starts_with(".debug") || name == ".reloc")
            .unwrap_or(list.len());
        let mut rest: Vec<String> = list.split_off(at);
        rest.sort();
        rest
    };
    let gnu_rest = split(&mut gnu);
    let ours_rest = split(&mut ours);
    assert_eq!(ours, gnu, "allocated section names differ from GNU ld");
    assert_eq!(
        ours_rest, gnu_rest,
        "trailing section names differ from GNU ld"
    );
}

/// Sections no rule of GNU `ld`'s script names: code, writable and
/// read-only data (one of them grouped with `$`) and uninitialized data.
const ORPHANS: &str = r#"
int __attribute__((section(".averylongname"))) writable = 1;
const int __attribute__((section(".rorph"))) constant = 2;
int __attribute__((section(".xorph"))) code(void) { return 3; }
int __attribute__((section(".worph2"))) writable2 = 4;
const int __attribute__((section(".rorph2$b"))) grouped_b = 5;
const int __attribute__((section(".rorph2$a"))) grouped_a = 6;
__asm__(".section .borph,\"b\"\n.globl zeroed\nzeroed: .space 16\n.text\n");
extern int zeroed;
int main(void) {
    writable += zeroed;
    return writable + constant + code() + writable2 + grouped_b + grouped_a - 21;
}
"#;

/// Orphan sections land where GNU `ld`'s `place_orphan` puts them — code
/// after `.text`, writable data after `.data`, read-only data after
/// `.rdata`, uninitialized data after `.bss` — and keep their inputs'
/// flags, so a writable orphan is writable in the image.
///
/// RUN ON WINDOWS: `orphans-qld.exe` should exit 0.
#[test]
fn orphan_sections_match_gnu_ld() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("orphan-sections");
    let Some(object) = compile(&dir, "orphans", ORPHANS, &[]) else {
        return;
    };
    let args = [object.as_str(), "-o", "orphans-gnu.exe", "-fno-lto"];
    let Some(argv) = link_argv(&dir, &args) else {
        return;
    };
    let options = options_from(&argv, &dir.join("orphans-qld.exe"));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link:\n{error}");
    }
    // Each section's name, flags and whether it has file contents.
    let sections = |file: &str| -> Option<Vec<(String, String, bool)>> {
        let text = readobj(&dir, file, &["--sections"])?;
        let mut list: Vec<(String, String, bool)> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if let Some(name) = line.strip_prefix("Name: ") {
                let name = name.split_whitespace().next().unwrap_or("").to_owned();
                list.push((name, String::new(), false));
            } else if let Some(size) = line.strip_prefix("RawDataSize: ")
                && let Some(last) = list.last_mut()
            {
                last.2 = size != "0";
            } else if let Some(flags) = line.strip_prefix("Characteristics [ (")
                && let Some(last) = list.last_mut()
            {
                last.1 = flags.trim_end_matches(')').to_owned();
            }
        }
        Some(list)
    };
    let Some(ours) = sections("orphans-qld.exe") else {
        return;
    };
    let names: Vec<&str> = ours.iter().map(|(name, _, _)| name.as_str()).collect();
    let at = |name: &str| {
        names
            .iter()
            .position(|candidate| *candidate == name)
            .unwrap_or_else(|| panic!("{name} missing from {names:?}"))
    };
    // Section names are truncated to eight bytes without DWARF.
    let long = if names.contains(&".averylongname") {
        ".averylongname"
    } else {
        ".averylo"
    };
    assert_eq!(at(".xorph"), at(".text") + 1, "{names:?}");
    assert_eq!(at(long), at(".data") + 1, "{names:?}");
    assert_eq!(at(".worph2"), at(".data") + 2, "{names:?}");
    assert_eq!(at(".rorph"), at(".rdata") + 1, "{names:?}");
    assert_eq!(at(".rorph2"), at(".rdata") + 2, "{names:?}");
    assert_eq!(at(".borph"), at(".bss") + 1, "{names:?}");
    let flags = |name: &str| ours[at(name)].1.as_str();
    assert_eq!(flags(long), "0xC0000040", "a writable orphan");
    assert_eq!(flags(".xorph"), "0x60000020");
    assert_eq!(flags(".rorph"), "0x40000040");
    assert_eq!(flags(".borph"), "0xC0000080");
    assert!(
        !ours[at(".borph")].2,
        "an uninitialized orphan has no bytes"
    );

    if run(&mingw("gcc"), &args, &dir).is_none() {
        return;
    }
    let Some(gnu) = sections("orphans-gnu.exe") else {
        return;
    };
    assert_eq!(ours, gnu, "sections differ from GNU ld");
}

/// `--enable-auto-image-base`, which gcc's `-shared` passes: a DLL's base
/// comes from a hash of its output name, exactly as GNU `ld` computes it,
/// and `--image-base` or `--disable-auto-image-base` turn that off.
#[test]
fn auto_image_base_matches_gnu_ld() {
    let image_base = |dir: &Path, file: &str| -> Option<String> {
        let headers = readobj(dir, file, &["--file-headers"])?;
        header_field(&headers, "ImageBase").map(str::to_owned)
    };
    for (gcc, target, fixed) in [
        (Some(mingw("gcc")), pe_target(), "0x180000000"),
        (Some(mingw32("gcc")), i386_target(), "0x10000000"),
    ] {
        let Some(gcc) = gcc.filter(|gcc| tool(gcc).is_some()) else {
            skip("no MinGW gcc for this target");
            continue;
        };
        let bits = if target.arch == Architecture::X86 {
            "32"
        } else {
            "64"
        };
        let dir = scratch(&format!("auto-image-base-{bits}"));
        let source = "__declspec(dllexport) int answer(void) { return 42; }\n";
        let Some(object) = compile_via(&gcc, &dir, "answer", source, &[]) else {
            continue;
        };
        // The hash covers the output name as written, so both linkers are
        // given the same absolute path, one after the other.
        let output = dir.join("answer.dll");
        let output_name = output.to_str().unwrap();
        for (variant, extra, expect_fixed) in [
            ("auto", &[] as &[&str], false),
            ("disabled", &["-Wl,--disable-auto-image-base"], true),
        ] {
            let mut args = vec!["-shared", object.as_str(), "-o", output_name, "-fno-lto"];
            args.extend_from_slice(extra);
            let Some(argv) = link_argv_via(&gcc, &dir, &args) else {
                continue;
            };
            assert!(
                argv.iter().any(|word| word == "--enable-auto-image-base"),
                "gcc -shared no longer passes --enable-auto-image-base: {argv:?}"
            );
            let options = options_for(&argv, &output, target);
            let pe = PeOptions::from_link_options(&options);
            if let Err(error) = qld_link(&options, &pe) {
                panic!("qld failed to link the {variant} DLL:\n{error}");
            }
            let Some(ours) = image_base(&dir, "answer.dll") else {
                continue;
            };
            assert_eq!(
                ours == fixed,
                expect_fixed,
                "{variant} ({bits}-bit): {ours}"
            );
            if run(&gcc, &args, &dir).is_none() {
                continue;
            }
            let Some(gnu) = image_base(&dir, "answer.dll") else {
                continue;
            };
            assert_eq!(ours, gnu, "{variant} ({bits}-bit): image base differs");
        }
        // `--image-base` wins over the automatic one.
        let args = [
            "-shared",
            object.as_str(),
            "-o",
            output_name,
            "-fno-lto",
            "-Wl,--image-base=0x30000000",
        ];
        let Some(argv) = link_argv_via(&gcc, &dir, &args) else {
            continue;
        };
        let options = options_for(&argv, &output, target);
        let pe = PeOptions::from_link_options(&options);
        if let Err(error) = qld_link(&options, &pe) {
            panic!("qld failed to link the based DLL:\n{error}");
        }
        assert_eq!(
            image_base(&dir, "answer.dll").as_deref(),
            Some("0x30000000")
        );
    }
}

/// `--oformat` with a PE BFD name selects PE output when no `-m` names an
/// emulation, through [`qld::link`]'s own dispatch.
#[test]
fn oformat_selects_pe_output() {
    let parse = |args: &[&str]| -> LinkOptions {
        let words: Vec<std::ffi::OsString> = std::iter::once("qld")
            .chain(args.iter().copied())
            .map(std::ffi::OsString::from)
            .collect();
        match qld::parse_gnu(&words) {
            Ok(qld::ParseOutcome::Link(parsed)) => parsed.into_options(),
            other => panic!("cannot parse {args:?}: {other:?}"),
        }
    };
    for (name, arch, width) in [
        ("pe-i386", Architecture::X86, PointerWidth::Bits32),
        ("pei-i386", Architecture::X86, PointerWidth::Bits32),
        ("pe-x86-64", Architecture::X86_64, PointerWidth::Bits64),
        ("pei-x86-64", Architecture::X86_64, PointerWidth::Bits64),
        (
            "pei-aarch64-little",
            Architecture::Aarch64,
            PointerWidth::Bits64,
        ),
    ] {
        let target = parse(&["--oformat", name, "a.o"])
            .target
            .unwrap_or_else(|| panic!("--oformat {name} selected no target"));
        assert_eq!(target.format, BinaryFormat::Pe, "{name}");
        assert_eq!(target.arch, arch, "{name}");
        assert_eq!(target.pointer_width, width, "{name}");
        assert_eq!(target.os, OperatingSystem::Windows, "{name}");
    }
    // `-m` decides when both are given, wherever it stands; an ELF name
    // or a raw format selects nothing.
    let both = parse(&["--oformat", "pe-i386", "-m", "i386pep", "a.o"]);
    assert_eq!(both.target.map(|t| t.arch), Some(Architecture::X86_64));
    assert_eq!(parse(&["--oformat", "elf64-x86-64", "a.o"]).target, None);
    assert_eq!(parse(&["--oformat", "binary", "a.o"]).target, None);

    // A whole link: an i386 object, no `-m`, and a PE32 image comes out.
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let dir = scratch("oformat-pe");
    let source = "int start(void) { return 0; }\n";
    let Some(object) = compile_via(&gcc, &dir, "start", source, &[]) else {
        return;
    };
    let output = dir.join("start.exe");
    let options = parse(&[
        "--oformat",
        "pe-i386",
        "-e",
        "_start",
        "-nostdlib",
        object.as_str(),
        "-o",
        output.to_str().unwrap(),
    ]);
    let sink = Collect::new();
    if let Err(error) = qld::link(&options, &sink) {
        panic!("qld failed to link: {error}\n{:?}", sink.take_sorted());
    }
    let image = std::fs::read(&output).unwrap();
    assert!(image.starts_with(b"MZ"), "not a PE image");
    let Some(headers) = readobj(&dir, "start.exe", &["--file-headers"]) else {
        return;
    };
    assert!(headers.contains("IMAGE_FILE_MACHINE_I386"), "{headers}");
}

/// `OUTPUT_FORMAT` with a PE BFD name in a `-T` script selects PE output
/// as `--oformat` does, and a script that says nothing else is not handed
/// to the PE driver.
#[test]
fn output_format_in_a_script_selects_pe_output() {
    let dir = scratch("script-format-pe");
    let parse = |args: &[&str]| -> LinkOptions {
        let words: Vec<std::ffi::OsString> = std::iter::once("qld")
            .chain(args.iter().copied())
            .map(std::ffi::OsString::from)
            .collect();
        match qld::parse_gnu(&words) {
            Ok(qld::ParseOutcome::Link(parsed)) => parsed.into_options(),
            other => panic!("cannot parse {args:?}: {other:?}"),
        }
    };
    let script = |name: &str, text: &str| -> String {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_owned()
    };
    for (name, arch) in [
        ("pe-i386", Architecture::X86),
        ("pei-i386", Architecture::X86),
        ("pe-x86-64", Architecture::X86_64),
        ("pei-x86-64", Architecture::X86_64),
        ("pei-aarch64-little", Architecture::Aarch64),
    ] {
        let file = script("format.ld", &format!("OUTPUT_FORMAT({name})\n"));
        let options = parse(&["-T", &file, "a.o"]);
        let target = options
            .target
            .unwrap_or_else(|| panic!("OUTPUT_FORMAT({name}) selected no target"));
        assert_eq!(target.format, BinaryFormat::Pe, "{name}");
        assert_eq!(target.arch, arch, "{name}");
        // The script has been applied.
        assert_eq!(options.inputs.len(), 1, "{name}: {:?}", options.inputs);
    }
    let pe = script(
        "pe.ld",
        "OUTPUT_FORMAT(\"pei-x86-64\")\nOUTPUT_ARCH(i386:x86-64)\n",
    );
    let elf = script("elf.ld", "OUTPUT_FORMAT(elf64-x86-64)\n");
    // The first OUTPUT_FORMAT counts, as in GNU ld; `-m` and `--oformat`
    // decide when they are given.
    assert_eq!(
        parse(&["-T", &pe, "-T", &elf, "a.o"])
            .target
            .map(|t| t.format),
        Some(BinaryFormat::Pe)
    );
    assert_eq!(parse(&["-T", &elf, "-T", &pe, "a.o"]).target, None);
    let both = parse(&["-T", &pe, "-m", "elf_x86_64", "a.o"]);
    assert_eq!(both.target.map(|t| t.format), Some(BinaryFormat::Elf));
    assert_eq!(both.inputs.len(), 2);
    assert_eq!(
        parse(&["-T", &pe, "--oformat", "binary", "a.o"]).target,
        None
    );
    // A script with a layout stays among the inputs, for the driver to
    // report.
    let layout = script(
        "layout.ld",
        "OUTPUT_FORMAT(pei-x86-64)\nSECTIONS { .text : { *(.text) } }\n",
    );
    let options = parse(&["-T", &layout, "a.o"]);
    assert_eq!(options.target.map(|t| t.format), Some(BinaryFormat::Pe));
    assert_eq!(options.inputs.len(), 2);
    // The script is found in a `-L` directory, and a missing one is the
    // link's error, not the parser's.
    let found = parse(&["-L", dir.to_str().unwrap(), "-T", "pe.ld", "a.o"]);
    assert_eq!(found.target.map(|t| t.format), Some(BinaryFormat::Pe));
    assert_eq!(parse(&["-T", "no-such-script.ld", "a.o"]).target, None);

    // `--print-output-format` reports it, and the link that follows the
    // printing is the same one.
    let words: Vec<std::ffi::OsString> = ["qld", "-T", &pe, "--print-output-format", "a.o"]
        .iter()
        .map(std::ffi::OsString::from)
        .collect();
    match qld::parse_gnu(&words) {
        Ok(qld::ParseOutcome::Print(request)) => {
            assert_eq!(request.text().unwrap(), b"pei-x86-64\n");
            let parsed = request.into_link().expect("a link");
            let options = parsed.options();
            assert_eq!(options.target.map(|t| t.format), Some(BinaryFormat::Pe));
            assert_eq!(options.inputs.len(), 1);
        }
        other => panic!("{other:?}"),
    }

    // A whole link: an i386 object, no `-m`, and a PE32 image comes out.
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let source = "int start(void) { return 0; }\n";
    let Some(object) = compile_via(&gcc, &dir, "start", source, &[]) else {
        return;
    };
    let i386 = script("i386.ld", "OUTPUT_FORMAT(pei-i386)\n");
    let output = dir.join("start.exe");
    let options = parse(&[
        "-T",
        &i386,
        "-e",
        "_start",
        "-nostdlib",
        object.as_str(),
        "-o",
        output.to_str().unwrap(),
    ]);
    let sink = Collect::new();
    if let Err(error) = qld::link(&options, &sink) {
        panic!("qld failed to link: {error}\n{:?}", sink.take_sorted());
    }
    let image = std::fs::read(&output).unwrap();
    assert!(image.starts_with(b"MZ"), "not a PE image");
    let Some(headers) = readobj(&dir, "start.exe", &["--file-headers"]) else {
        return;
    };
    assert!(headers.contains("IMAGE_FILE_MACHINE_I386"), "{headers}");
}

#[test]
fn image_base_and_alignment_options_are_validated() {
    let mut pe = PeOptions::default();
    pe.file_alignment = 511;
    assert!(pe.validate().is_err());
    pe = PeOptions::default();
    pe.image_base = Some(0x1234);
    assert!(pe.validate().is_err());
    pe = PeOptions::default();
    pe.image_base = Some(0x1_0000_0000);
    pe.validate().unwrap();
}

#[test]
fn missing_symbols_are_reported() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("missing-symbols");
    let Some(object) = compile(
        &dir,
        "orphan",
        "extern int nowhere(void);\nint mainCRTStartup(void) { return nowhere(); }\n",
        &[],
    ) else {
        return;
    };
    let mut options = LinkOptions::new();
    options.target = Some(pe_target());
    options.output = Some(dir.join("out.exe"));
    options.push_input(InputKind::File(dir.join(&object)), InputAttrs::default());
    let pe = PeOptions::from_link_options(&options);
    let error = qld_link(&options, &pe).unwrap_err();
    assert!(error.contains("nowhere"), "{error}");
}

const LIBRARY: &str = r#"
#include <stdio.h>
__declspec(dllexport) int exported_data = 41;
__declspec(dllexport) int add_one(int value) { return value + 1; }
__declspec(dllexport) void greet(void) { fputs("hello from the dll\n", stdout); }
int not_exported(void) { return 7; }
"#;

const CLIENT: &str = r#"
#include <stdio.h>
__declspec(dllimport) extern int exported_data;
__declspec(dllimport) int add_one(int value);
__declspec(dllimport) void greet(void);
int main(void) {
    greet();
    printf("%d\n", add_one(exported_data));
    return 0;
}
"#;

/// A DLL with `__declspec(dllexport)` exports and an import library, and an
/// executable linked against it.
///
/// RUN ON WINDOWS: the executable should print `hello from the dll` then
/// `42`, and exit 0.
#[test]
fn dll_with_import_library() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("dll-with-import-library");
    let Some(library_object) = compile(&dir, "library", LIBRARY, &[]) else {
        return;
    };
    // The DLL: gcc's `-shared` line, with qld producing the import library.
    let Some(argv) = link_argv(
        &dir,
        &[
            "-shared",
            library_object.as_str(),
            "-o",
            "sample.dll",
            "-fno-lto",
        ],
    ) else {
        return;
    };
    let mut options = options_from(&argv, &dir.join("sample.dll"));
    options.kind = qld::args::OutputKind::Shared;
    let mut pe = PeOptions::from_link_options(&options);
    pe.out_implib = Some(dir.join("libsample.dll.a"));
    pe.output_def = Some(dir.join("sample.def"));
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the DLL:\n{error}");
    }

    let Some(exports) = readobj(&dir, "sample.dll", &["--coff-exports"]) else {
        return;
    };
    for name in ["add_one", "greet", "exported_data"] {
        assert!(exports.contains(name), "{name} missing from:\n{exports}");
    }
    assert!(
        !exports.contains("not_exported"),
        "a non-dllexport symbol leaked:\n{exports}"
    );
    let Some(headers) = readobj(&dir, "sample.dll", &["--file-headers"]) else {
        return;
    };
    assert!(headers.contains("IMAGE_FILE_DLL"), "{headers}");
    assert!(!headers.contains("ExportTableRVA: 0x0"), "{headers}");
    // gcc's `-shared` passes `--enable-auto-image-base`, so the base is
    // GNU ld's hash of the output name rather than the fixed default.
    let base = pe
        .auto_dll_image_base(&options.output_path())
        .expect("gcc -shared enables the automatic image base");
    assert_ne!(base, 0x1_8000_0000);
    assert!(
        headers.contains(&format!("ImageBase: {base:#X}")),
        "{base:#x}\n{headers}"
    );

    let def = std::fs::read_to_string(dir.join("sample.def")).unwrap();
    assert!(def.starts_with("EXPORTS\n"), "{def}");
    assert!(def.contains("add_one @"), "{def}");

    // The executable, linked against the import library qld just wrote.
    let Some(client_object) = compile(&dir, "client", CLIENT, &[]) else {
        return;
    };
    let Some(argv) = link_argv(
        &dir,
        &[client_object.as_str(), "-o", "client.exe", "-fno-lto"],
    ) else {
        return;
    };
    let mut options = options_from(&argv, &dir.join("client.exe"));
    let implib = dir.join("libsample.dll.a");
    options.push_input(InputKind::File(implib.clone()), InputAttrs::default());
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link against its own import library:\n{error}");
    }
    let Some(imports) = readobj(&dir, "client.exe", &["--coff-imports"]) else {
        return;
    };
    assert!(imports.contains("sample.dll"), "{imports}");
    assert!(imports.contains("add_one"), "{imports}");
    assert!(imports.contains("exported_data"), "{imports}");

    // GNU ld must accept the same import library, and bind the same
    // symbols to the same DLL.
    let gnu_args = [
        client_object.as_str(),
        implib.to_str().unwrap(),
        "-o",
        "gnu-client.exe",
        "-fno-lto",
    ];
    if run(&mingw("gcc"), &gnu_args, &dir).is_some() {
        let Some(theirs) = readobj(&dir, "gnu-client.exe", &["--coff-imports"]) else {
            return;
        };
        let ours = imports;
        // The DLL's place on the command line decides its table addresses,
        // so compare the symbols it binds rather than the RVAs.
        let entry = |text: &str| -> Vec<String> {
            text.lines()
                .skip_while(|line| !line.contains("sample.dll"))
                .skip(1)
                .skip_while(|line| !line.trim().starts_with("Symbol:"))
                .take_while(|line| line.trim().starts_with("Symbol:"))
                .map(|line| line.trim().to_string())
                .collect()
        };
        assert_eq!(
            entry(&ours),
            entry(&theirs),
            "GNU ld read qld's import library differently"
        );
    }
}

/// A DLL whose exports sort differently from their source order, with a
/// data export among them.
const HINTS_LIBRARY: &str = r#"
__declspec(dllexport) int zeta(void) { return 1; }
__declspec(dllexport) int alpha(void) { return 2; }
__declspec(dllexport) int Beta = 3;
__declspec(dllexport) int _under(void) { return 4; }
__declspec(dllexport) int mid(void) { return 5; }
"#;

const HINTS_CLIENT: &str = r#"
int zeta(void);
int mid(void);
extern __declspec(dllimport) int Beta;
int main(void) { return zeta() + mid() + Beta - 9; }
"#;

/// The `(hint, name)` pairs of the imports from `dll`, read from
/// `objdump -p`, whose import listing shows the hints.
fn import_hints(dir: &Path, file: &str, dll: &str) -> Option<Vec<(String, String)>> {
    let output = run(&mingw("objdump"), &["-p", file], dir)?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let marker = format!("DLL Name: {dll}");
    Some(
        text.lines()
            .skip_while(|line| !line.contains(&marker))
            .skip(2)
            .take_while(|line| !line.trim().is_empty())
            .filter_map(|line| {
                let mut words = line.split_whitespace().skip(2);
                Some((words.next()?.to_owned(), words.next()?.to_owned()))
            })
            .collect(),
    )
}

/// `-S` and `-s` leave out the debugging sections, as GNU `ld` does; only
/// `-s` drops the symbol table.
#[test]
fn stripping_drops_debugging_sections() {
    let dir = scratch("strip-debug");
    let source = "int start(void) { return 0; }";
    let Some(object) = compile(&dir, "main", source, &["-gdwarf-4", "-gpubnames"]) else {
        return;
    };
    let link = |flag: Option<&str>| {
        let mut words = vec!["-e".to_owned(), "start".to_owned(), object.clone()];
        words.extend(flag.map(str::to_owned));
        let output = dir.join("main.exe");
        let options = options_from(&words, &output);
        if let Err(error) = qld_link(&options, &PeOptions::from_link_options(&options)) {
            panic!("qld failed to link with {flag:?}:\n{error}");
        }
        let image = std::fs::read(&output).unwrap();
        let pe = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
        let symbols = u32::from_le_bytes(image[pe + 16..pe + 20].try_into().unwrap());
        // Names over eight bytes are `/offset` into the string table.
        let debug = section_table(&output)
            .iter()
            .any(|section| section.0.starts_with(".debug") || section.0.starts_with('/'));
        let has_name = |name: &[u8]| image.windows(name.len()).any(|s| s == name);
        (
            debug,
            symbols > 0,
            has_name(b".debug_pubnames\0"),
            has_name(b".debug_info\0"),
        )
    };
    assert_eq!(link(None), (true, true, true, true));
    assert_eq!(link(Some("--strip-debug-gdb")), (true, true, false, true));
    assert_eq!(link(Some("-S")), (false, true, false, false));
    assert_eq!(link(Some("-s")), (false, false, false, false));
}

/// Two import libraries whose members have the same names: each DLL's import
/// table holds its own functions only, as GNU `ld`'s `SORT(*)` makes it by
/// ordering by archive first.
#[test]
fn import_libraries_with_the_same_member_names_stay_apart() {
    let dlltool = mingw("dlltool");
    if tool(&dlltool).is_none() {
        skip(&format!("{dlltool} not found"));
        return;
    }
    let dir = scratch("same-members");
    for (dll, names) in [("one", "a1\n a2"), ("two", "b1\n b2")] {
        let (def, library) = (format!("{dll}.def"), format!("lib{dll}.a"));
        std::fs::write(
            dir.join(&def),
            format!("LIBRARY {dll}.dll\nEXPORTS\n {names}\n"),
        )
        .unwrap();
        let args = ["-d", &def, "-l", &library, "--temp-prefix", "t"];
        assert!(run(&dlltool, &args, &dir).is_some());
    }
    let source = "int a1(void), a2(void), b1(void), b2(void);
        int start(void) { return a1() + a2() + b1() + b2(); }";
    let Some(object) = compile(&dir, "main", source, &[]) else {
        return;
    };
    let words = ["-e", "start", &object].map(str::to_owned);
    let mut options = options_from(&words, &dir.join("main.exe"));
    for input in ["libone.a", "libtwo.a"] {
        options.push_input(InputKind::File(dir.join(input)), InputAttrs::default());
    }
    if let Err(error) = qld_link(&options, &PeOptions::from_link_options(&options)) {
        panic!("qld failed to link:\n{error}");
    }
    let output = run(&mingw("objdump"), &["-p", "main.exe"], &dir);
    let text = String::from_utf8_lossy(&output.unwrap().stdout).into_owned();
    for (dll, own) in [("one.dll", ["a1", "a2"]), ("two.dll", ["b1", "b2"])] {
        let names: Vec<&str> = text
            .lines()
            .skip_while(|line| !line.contains(&format!("DLL Name: {dll}")))
            .skip(2)
            .take_while(|line| !line.trim().is_empty())
            .filter_map(|line| line.split_whitespace().last())
            .collect();
        assert_eq!(names, own, "{dll}");
    }
}

/// The global symbols a file defines.
fn defined_symbols(dir: &Path, file: &str) -> Option<Vec<String>> {
    let output = run("llvm-nm", &["--defined-only", "--extern-only", file], dir)?;
    let mut names: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(2))
        .map(str::to_owned)
        .collect();
    names.sort();
    Some(names)
}

/// The `__nm_` symbols an import library defines.
fn nm_symbols(dir: &Path, file: &str) -> Option<Vec<String>> {
    let mut names = defined_symbols(dir, file)?;
    names.retain(|name| name.starts_with("__nm_"));
    Some(names)
}

/// Import hints are the export's index in the DLL's name table — in the
/// import library qld writes and when linking the DLL directly — and a
/// data export gets GNU `ld`'s `__nm_` symbol. The import library and the
/// `.def` file go through the output machinery: a buffer receives them.
///
/// RUN ON WINDOWS: `client-qld.exe` and `client-direct.exe` should exit 0.
#[test]
fn import_hints_and_nm_symbols_match_gnu_ld() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("import-hints");
    let Some(library) = compile(&dir, "library", HINTS_LIBRARY, &[]) else {
        return;
    };
    let Some(argv) = link_argv(
        &dir,
        &["-shared", library.as_str(), "-o", "hints.dll", "-fno-lto"],
    ) else {
        return;
    };
    let options = options_from(&argv, &dir.join("hints.dll"));
    let mut pe = PeOptions::from_link_options(&options);
    pe.out_implib = Some(dir.join("libhints.dll.a"));
    pe.output_def = Some(dir.join("hints.def"));
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the DLL:\n{error}");
    }
    let implib = std::fs::read(dir.join("libhints.dll.a")).unwrap();
    let def = std::fs::read(dir.join("hints.def")).unwrap();

    // The same link into buffers: nothing is written, and the buffers
    // hold what the files held.
    let image = qld::args::OutputBuffer::new();
    let mut buffered = options.clone();
    buffered.output = Some(dir.join("buffered.dll"));
    buffered.output_buffer = Some(image.clone());
    let mut buffered_pe = PeOptions::from_link_options(&buffered);
    // The library's member names come from its file name, so keep it.
    let unwritten = dir.join("unwritten");
    buffered_pe.out_implib = Some(unwritten.join("libhints.dll.a"));
    buffered_pe.output_def = Some(unwritten.join("hints.def"));
    buffered_pe.implib_buffer = Some(qld::args::OutputBuffer::new());
    buffered_pe.def_buffer = Some(qld::args::OutputBuffer::new());
    buffered_pe.implib_dll_name = Some(b"hints.dll".to_vec());
    if let Err(error) = qld_link(&buffered, &buffered_pe) {
        panic!("qld failed to link the DLL into buffers:\n{error}");
    }
    assert!(image.is_filled());
    assert!(!dir.join("buffered.dll").exists() && !unwritten.exists());
    assert_eq!(
        buffered_pe.implib_buffer.as_ref().and_then(|b| b.take()),
        Some(implib)
    );
    assert_eq!(
        buffered_pe.def_buffer.as_ref().and_then(|b| b.take()),
        Some(def)
    );

    // A link that fails writes neither side output.
    let mut failing = options.clone();
    failing.output = Some(dir.join("failing.dll"));
    failing.push_input(
        InputKind::File(dir.join("no-such-object.o")),
        InputAttrs::default(),
    );
    let mut failing_pe = PeOptions::from_link_options(&failing);
    failing_pe.out_implib = Some(dir.join("libfailing.dll.a"));
    failing_pe.output_def = Some(dir.join("failing.def"));
    assert!(qld_link(&failing, &failing_pe).is_err());
    assert!(!dir.join("libfailing.dll.a").exists() && !dir.join("failing.def").exists());

    let Some(ours) = nm_symbols(&dir, "libhints.dll.a") else {
        return;
    };
    assert_eq!(ours, ["__nm_Beta"], "only the data export has one");

    // Clients: through qld's import library, and against the DLL itself.
    let Some(client) = compile(&dir, "client", HINTS_CLIENT, &[]) else {
        return;
    };
    let expected: Vec<(String, String)> = [("0000", "Beta"), ("0003", "mid"), ("0004", "zeta")]
        .iter()
        .map(|(hint, name)| ((*hint).to_owned(), (*name).to_owned()))
        .collect();
    for (output, input) in [
        ("client-qld.exe", "libhints.dll.a"),
        ("client-direct.exe", "hints.dll"),
    ] {
        let Some(argv) = link_argv(&dir, &[client.as_str(), "-o", output, "-fno-lto"]) else {
            return;
        };
        let mut options = options_from(&argv, &dir.join(output));
        options.push_input(InputKind::File(dir.join(input)), InputAttrs::default());
        let pe = PeOptions::from_link_options(&options);
        if let Err(error) = qld_link(&options, &pe) {
            panic!("qld failed to link {output}:\n{error}");
        }
        let Some(hints) = import_hints(&dir, output, "hints.dll") else {
            return;
        };
        assert_eq!(hints, expected, "{output}");
    }

    // GNU ld reads the hints out of qld's library, and writes the same
    // ones and the same `__nm_` symbols into its own.
    let implib = dir.join("libhints.dll.a");
    let args = [
        client.as_str(),
        implib.to_str().unwrap(),
        "-o",
        "client-gnu.exe",
        "-fno-lto",
    ];
    if run(&mingw("gcc"), &args, &dir).is_some()
        && let Some(hints) = import_hints(&dir, "client-gnu.exe", "hints.dll")
    {
        assert_eq!(hints, expected, "GNU ld with qld's import library");
    }
    let args = [
        "-shared",
        library.as_str(),
        "-o",
        "gnu/hints.dll",
        "-fno-lto",
        "-Wl,--out-implib,libhints-gnu.dll.a",
    ];
    std::fs::create_dir_all(dir.join("gnu")).unwrap();
    if run(&mingw("gcc"), &args, &dir).is_none() {
        return;
    }
    assert_eq!(nm_symbols(&dir, "libhints-gnu.dll.a"), Some(ours));
    let args = [
        client.as_str(),
        "libhints-gnu.dll.a",
        "-o",
        "client-gnu-own.exe",
        "-fno-lto",
    ];
    if run(&mingw("gcc"), &args, &dir).is_some()
        && let Some(hints) = import_hints(&dir, "client-gnu-own.exe", "hints.dll")
    {
        assert_eq!(hints, expected, "GNU ld with its own import library");
    }
}

/// The same DLL and client, driven entirely by qld's command line: the
/// options come from `gcc -shared`'s own link line plus `--out-implib` and
/// `--output-def`, and no [`PeOptions`] is built by hand.
///
/// RUN ON WINDOWS: the executable should print `hello from the dll` then
/// `42`, and exit 0.
#[test]
fn command_line_builds_a_dll_and_an_executable() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("command-line-dll");
    let Some(library_object) = compile(&dir, "library", LIBRARY, &[]) else {
        return;
    };
    let implib = dir.join("libargv.dll.a");
    let def = dir.join("argv.def");
    let Some(mut argv) = link_argv(
        &dir,
        &[
            "-shared",
            library_object.as_str(),
            "-o",
            "argv.dll",
            "-fno-lto",
        ],
    ) else {
        return;
    };
    argv.push("--out-implib".to_owned());
    argv.push(implib.to_str().unwrap().to_owned());
    argv.push("--output-def".to_owned());
    argv.push(def.to_str().unwrap().to_owned());
    argv.push("--major-image-version=3".to_owned());
    argv.push("--minor-image-version=1".to_owned());
    argv.push("--disable-high-entropy-va".to_owned());

    // `--shared` and the MinGW options all come from the command line.
    let options = options_from(&argv, &dir.join("argv.dll"));
    assert_eq!(options.kind, qld::args::OutputKind::Shared);
    assert_eq!(options.pe.out_implib, Some(implib.clone()));
    let sink = Collect::new();
    qld::link(&options, &sink).expect("qld::link with a MinGW -shared command line");

    let Some(headers) = readobj(&dir, "argv.dll", &["--file-headers"]) else {
        return;
    };
    assert!(headers.contains("IMAGE_FILE_DLL"), "{headers}");
    assert!(headers.contains("MajorImageVersion: 3"), "{headers}");
    assert!(headers.contains("MinorImageVersion: 1"), "{headers}");
    assert!(
        !headers.contains("IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA"),
        "--disable-high-entropy-va was ignored:\n{headers}"
    );
    let Some(exports) = readobj(&dir, "argv.dll", &["--coff-exports"]) else {
        return;
    };
    assert!(exports.contains("add_one"), "{exports}");
    assert!(
        std::fs::read_to_string(&def).unwrap().contains("add_one @"),
        "--output-def wrote no export list"
    );

    // The executable, linked against that import library, again from argv.
    let Some(client_object) = compile(&dir, "client", CLIENT, &[]) else {
        return;
    };
    let Some(mut argv) = link_argv(
        &dir,
        &[client_object.as_str(), "-o", "argv-client.exe", "-fno-lto"],
    ) else {
        return;
    };
    argv.push(implib.to_str().unwrap().to_owned());
    argv.push("--subsystem".to_owned());
    argv.push("console,6.1".to_owned());
    argv.push("--stack".to_owned());
    argv.push("0x100000,0x2000".to_owned());
    let options = options_from(&argv, &dir.join("argv-client.exe"));
    let sink = Collect::new();
    qld::link(&options, &sink).expect("qld::link with a MinGW executable command line");

    let Some(headers) = readobj(&dir, "argv-client.exe", &["--file-headers"]) else {
        return;
    };
    assert!(headers.contains("IMAGE_SUBSYSTEM_WINDOWS_CUI"), "{headers}");
    assert!(headers.contains("MajorSubsystemVersion: 6"), "{headers}");
    assert!(headers.contains("MinorSubsystemVersion: 1"), "{headers}");
    assert!(headers.contains("SizeOfStackReserve: 1048576"), "{headers}");
    assert!(headers.contains("SizeOfStackCommit: 8192"), "{headers}");
    let Some(imports) = readobj(&dir, "argv-client.exe", &["--coff-imports"]) else {
        return;
    };
    assert!(imports.contains("argv.dll"), "{imports}");
    assert!(imports.contains("add_one"), "{imports}");
}

const CXX: &str = r#"
#include <cstdio>
#include <stdexcept>
#include <string>
struct Guard {
    const char* what;
    explicit Guard(const char* w) : what(w) {}
    ~Guard() { std::printf("unwound %s\n", what); }
};
static int deep(int n) {
    Guard g("deep");
    if (n == 0) throw std::runtime_error("boom");
    return deep(n - 1) + 1;
}
int main() {
    try {
        Guard g("main");
        return deep(3);
    } catch (const std::exception& e) {
        std::printf("caught %s\n", e.what());
    }
    return 0;
}
"#;

/// A C++ program with exceptions: the SEH unwind data (`.pdata`/`.xdata`)
/// must be present, and `.pdata` sorted by address.
///
/// RUN ON WINDOWS: the image should print three `unwound deep` lines, then
/// `unwound main`, then `caught boom`, and exit 0.
#[test]
fn cxx_exceptions_and_seh_unwind_data() {
    if tool(&mingw("g++")).is_none() {
        skip(&format!("{} not found", mingw("g++")));
        return;
    }
    let dir = scratch("cxx-exceptions");
    std::fs::write(dir.join("throw.cpp"), CXX).unwrap();
    if run(
        &mingw("g++"),
        &["-c", "-fno-lto", "throw.cpp", "-o", "throw.o"],
        &dir,
    )
    .is_none()
    {
        return;
    }
    let object = dir.join("throw.o").to_str().unwrap().to_string();
    let Some(argv) = gxx_link_argv(&dir, &[object.as_str(), "-o", "gnu.exe", "-fno-lto"]) else {
        return;
    };
    let options = options_from(&argv, &dir.join("qld.exe"));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link a C++ program with exceptions:\n{error}");
    }
    let Some(headers) = readobj(&dir, "qld.exe", &["--file-headers"]) else {
        return;
    };
    assert!(!headers.contains("ExceptionTableRVA: 0x0"), "{headers}");
    let Some(sections) = readobj(&dir, "qld.exe", &["--sections"]) else {
        return;
    };
    assert!(sections.contains(".pdata"), "{sections}");
    assert!(sections.contains(".xdata"), "{sections}");
    assert!(pdata_is_sorted(&dir, "qld.exe"), ".pdata is not sorted");
}

/// The `RUNTIME_FUNCTION` table of `file`, checked for ascending
/// `BeginAddress`, which the Windows unwinder's binary search needs.
fn pdata_is_sorted(dir: &Path, file: &str) -> bool {
    let Some(text) = readobj(dir, file, &["--sections"]) else {
        return true;
    };
    let mut offset = 0usize;
    let mut size = 0usize;
    let mut in_pdata = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("Name: .pdata") {
            in_pdata = true;
        } else if in_pdata {
            if let Some(value) = line.strip_prefix("RawDataSize: ") {
                size = value.trim().parse().unwrap_or(0);
            } else if let Some(value) = line.strip_prefix("PointerToRawData: 0x") {
                offset = usize::from_str_radix(value.trim(), 16).unwrap_or(0);
                break;
            }
        }
    }
    if size == 0 {
        return true;
    }
    let Ok(bytes) = std::fs::read(dir.join(file)) else {
        return true;
    };
    let table = bytes
        .get(offset..offset.saturating_add(size))
        .unwrap_or(&[]);
    let mut previous = 0u32;
    for record in table.as_chunks::<12>().0 {
        let begin = u32::from_le_bytes([record[0], record[1], record[2], record[3]]);
        if begin == 0 {
            break;
        }
        if begin < previous {
            return false;
        }
        previous = begin;
    }
    true
}

/// The linker command line `g++` would use.
fn gxx_link_argv(dir: &Path, args: &[&str]) -> Option<Vec<String>> {
    link_argv_via(&mingw("g++"), dir, args)
}

const TLS: &str = r#"
#include <stdio.h>
__thread int tls_counter = 7;
int main(void) {
    tls_counter += 1;
    printf("%d\n", tls_counter);
    return tls_counter - 8;
}
"#;

/// Thread-local storage: the TLS data directory must point at `_tls_used`.
///
/// RUN ON WINDOWS: the image should print `8` and exit 0.
#[test]
fn thread_local_storage() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("thread-local-storage");
    let Some(object) = compile(&dir, "tls", TLS, &[]) else {
        return;
    };
    let Some(argv) = link_argv(&dir, &[object.as_str(), "-o", "gnu.exe", "-fno-lto"]) else {
        return;
    };
    let options = options_from(&argv, &dir.join("qld.exe"));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link a TLS program:\n{error}");
    }
    let Some(headers) = readobj(&dir, "qld.exe", &["--file-headers"]) else {
        return;
    };
    assert!(!headers.contains("TLSTableRVA: 0x0"), "{headers}");
    let Some(sections) = readobj(&dir, "qld.exe", &["--sections"]) else {
        return;
    };
    assert!(sections.contains(".tls"), "{sections}");
}

const RESOURCE: &str = r#"
STRINGTABLE
BEGIN
  1 "hello resource"
END
"#;

/// A resource object from `windres`: the `.rsrc` section and the resource
/// data directory must survive the link.
///
/// RUN ON WINDOWS: `LoadString` should find string 1.
#[test]
fn windres_resources() {
    if tool(&mingw("windres")).is_none() {
        skip(&format!("{} not found", mingw("windres")));
        return;
    }
    let dir = scratch("windres-resources");
    std::fs::write(dir.join("app.rc"), RESOURCE).unwrap();
    if run(
        &mingw("windres"),
        &["app.rc", "-O", "coff", "-o", "app-rc.o"],
        &dir,
    )
    .is_none()
    {
        return;
    }
    let Some(object) = compile(&dir, "res", HELLO, &[]) else {
        return;
    };
    let resource = dir.join("app-rc.o").to_str().unwrap().to_string();
    let Some(argv) = link_argv(
        &dir,
        &[
            object.as_str(),
            resource.as_str(),
            "-o",
            "gnu.exe",
            "-fno-lto",
        ],
    ) else {
        return;
    };
    let options = options_from(&argv, &dir.join("qld.exe"));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link a resource object:\n{error}");
    }
    let Some(headers) = readobj(&dir, "qld.exe", &["--file-headers"]) else {
        return;
    };
    assert!(!headers.contains("ResourceTableRVA: 0x0"), "{headers}");
    let Some(sections) = readobj(&dir, "qld.exe", &["--sections"]) else {
        return;
    };
    assert!(sections.contains(".rsrc"), "{sections}");
    // `.rsrc` closes the image, with only `.reloc` after it, as in GNU ld's
    // layout: it is not placed as an orphan after `.rdata`.
    let names: Vec<&str> = sections
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(|name| name.split_whitespace().next().unwrap_or(""))
        .collect();
    let rsrc = names.iter().position(|name| *name == ".rsrc");
    let idata = names.iter().position(|name| *name == ".idata");
    assert!(rsrc > idata, "{names:?}");
    assert!(
        names
            .iter()
            .skip(rsrc.unwrap_or(0) + 1)
            .all(|name| *name == ".reloc" || name.starts_with(".debug")),
        "{names:?}"
    );
}

const DEF_LIBRARY: &str = r#"
int by_def(int value) { return value * 2; }
int also_by_def(void) { return 3; }
int hidden(void) { return 4; }
"#;

/// Exports named by a `.def` file, with an explicit ordinal.
#[test]
fn def_file_exports() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("def-file-exports");
    std::fs::write(
        dir.join("sample.def"),
        "LIBRARY defsample.dll\nEXPORTS\n  by_def @7\n  also_by_def\n",
    )
    .unwrap();
    let Some(object) = compile(&dir, "deflib", DEF_LIBRARY, &[]) else {
        return;
    };
    let Some(argv) = link_argv(
        &dir,
        &[
            "-shared",
            object.as_str(),
            "-o",
            "defsample.dll",
            "-fno-lto",
        ],
    ) else {
        return;
    };
    let mut options = options_from(&argv, &dir.join("defsample.dll"));
    options.kind = qld::args::OutputKind::Shared;
    let mut pe = PeOptions::from_link_options(&options);
    pe.def_file = Some(dir.join("sample.def"));
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link with a .def file:\n{error}");
    }
    let Some(exports) = readobj(&dir, "defsample.dll", &["--coff-exports"]) else {
        return;
    };
    assert!(exports.contains("by_def"), "{exports}");
    assert!(exports.contains("also_by_def"), "{exports}");
    assert!(
        !exports.contains("hidden"),
        "a .def file must limit the exports:\n{exports}"
    );
    assert!(exports.contains("Ordinal: 7"), "{exports}");
}

/// A short (MSVC-style) import library from `llvm-dlltool`, and a DLL named
/// directly on the command line: both become the same `.idata$N` objects a
/// `dlltool` library holds.
#[test]
fn short_import_library_and_direct_dll() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    if tool("llvm-dlltool").is_none() {
        skip("llvm-dlltool not found");
        return;
    }
    let dir = scratch("short-import-library");
    // A DLL to import from, built with qld.
    let Some(library_object) = compile(&dir, "library", LIBRARY, &[]) else {
        return;
    };
    let Some(argv) = link_argv(
        &dir,
        &[
            "-shared",
            library_object.as_str(),
            "-o",
            "sample.dll",
            "-fno-lto",
        ],
    ) else {
        return;
    };
    let mut options = options_from(&argv, &dir.join("sample.dll"));
    options.kind = qld::args::OutputKind::Shared;
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the DLL:\n{error}");
    }

    // A short import library for the same DLL.
    std::fs::write(
        dir.join("short.def"),
        "LIBRARY sample.dll\nEXPORTS\n  add_one\n  greet\n  exported_data DATA\n",
    )
    .unwrap();
    if run(
        "llvm-dlltool",
        &[
            "-m",
            "i386:x86-64",
            "-d",
            "short.def",
            "-l",
            "sample-short.lib",
        ],
        &dir,
    )
    .is_none()
    {
        return;
    }

    let Some(client_object) = compile(&dir, "client", CLIENT, &[]) else {
        return;
    };
    let Some(argv) = link_argv(&dir, &[client_object.as_str(), "-o", "out.exe", "-fno-lto"]) else {
        return;
    };
    for (name, input) in [
        ("short import library", dir.join("sample-short.lib")),
        ("the DLL itself", dir.join("sample.dll")),
    ] {
        let output = dir.join(format!("client-{}.exe", name.replace(' ', "-")));
        let mut options = options_from(&argv, &output);
        options.push_input(InputKind::File(input), InputAttrs::default());
        let pe = PeOptions::from_link_options(&options);
        if let Err(error) = qld_link(&options, &pe) {
            panic!("qld failed to link against {name}:\n{error}");
        }
        let file = output.file_name().unwrap().to_str().unwrap();
        let Some(imports) = readobj(&dir, file, &["--coff-imports"]) else {
            return;
        };
        let entry: Vec<String> = imports
            .lines()
            .skip_while(|line| !line.contains("sample.dll"))
            .skip(1)
            .skip_while(|line| !line.trim().starts_with("Symbol:"))
            .take_while(|line| line.trim().starts_with("Symbol:"))
            .map(|line| line.trim().to_string())
            .collect();
        assert!(
            entry.iter().any(|line| line.contains("add_one"))
                && entry.iter().any(|line| line.contains("exported_data"))
                && entry.iter().any(|line| line.contains("greet")),
            "{name}: {imports}"
        );
    }
}

/// The image carries a COFF symbol table, and the symbols it shares with GNU
/// `ld`'s image sit at the same addresses.
#[test]
fn symbol_table_matches_gnu_ld() {
    if tool(&mingw("gcc")).is_none() || tool(&mingw("nm")).is_none() {
        skip("the MinGW toolchain is not available");
        return;
    }
    let dir = scratch("symbol-table");
    let Some(object) = compile(&dir, "hello", HELLO, &[]) else {
        return;
    };
    let Some(argv) = link_argv(&dir, &[object.as_str(), "-o", "gnu.exe", "-fno-lto"]) else {
        return;
    };
    if run(
        &mingw("gcc"),
        &[object.as_str(), "-o", "gnu.exe", "-fno-lto"],
        &dir,
    )
    .is_none()
    {
        return;
    }
    let options = options_from(&argv, &dir.join("qld.exe"));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link:\n{error}");
    }
    let symbols = |file: &str| -> Vec<(String, String)> {
        let Some(output) = run(&mingw("nm"), &[file], &dir) else {
            return Vec::new();
        };
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let address = parts.next()?.to_string();
                let kind = parts.next()?;
                let name = parts.next()?.to_string();
                // Only global definitions; `U` entries have no address.
                "TtDdBbRr".contains(kind).then_some((name, address))
            })
            .collect()
    };
    let ours = symbols("qld.exe");
    let theirs: std::collections::HashMap<String, String> =
        symbols("gnu.exe").into_iter().collect();
    if ours.is_empty() || theirs.is_empty() {
        return;
    }
    assert!(
        ours.len() > 50,
        "qld wrote no useful symbol table: {} entries",
        ours.len()
    );
    // The entry point, `main` and a global live where GNU ld puts them.
    for name in ["main", "mainCRTStartup", "global_counter", "message"] {
        let ours = ours
            .iter()
            .find(|(symbol, _)| symbol == name)
            .map(|(_, address)| address.clone());
        let Some(theirs) = theirs.get(name) else {
            continue;
        };
        assert_eq!(
            ours.as_deref(),
            Some(theirs.as_str()),
            "{name} is not where GNU ld puts it"
        );
    }
}

const AUTO_IMPORT_CLIENT: &str = r#"
#include <stdio.h>
/* No __declspec(dllimport): the reference is direct, and MinGW auto-import
   has to bind it through the import address table at startup. */
extern int exported_data;
int *data_pointer = &exported_data;
__declspec(dllimport) void greet(void);
int main(void) {
    greet();
    printf("%d\n", *data_pointer);
    return 0;
}
"#;

/// MinGW auto-import: a pointer to a DLL's data that was compiled without
/// `__declspec(dllimport)` binds through the import address table, and the
/// image carries a runtime pseudo-relocation list for it.
///
/// RUN ON WINDOWS: the executable should print `hello from the dll` then
/// `41`, and exit 0.
#[test]
fn auto_import_and_runtime_pseudo_relocs() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("auto-import");
    let Some(library_object) = compile(&dir, "library", LIBRARY, &[]) else {
        return;
    };
    let Some(argv) = link_argv(
        &dir,
        &[
            "-shared",
            library_object.as_str(),
            "-o",
            "sample.dll",
            "-fno-lto",
        ],
    ) else {
        return;
    };
    let mut options = options_from(&argv, &dir.join("sample.dll"));
    options.kind = qld::args::OutputKind::Shared;
    let mut pe = PeOptions::from_link_options(&options);
    pe.out_implib = Some(dir.join("libsample.dll.a"));
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the DLL:\n{error}");
    }

    let Some(client_object) = compile(&dir, "client", AUTO_IMPORT_CLIENT, &[]) else {
        return;
    };
    let Some(argv) = link_argv(&dir, &[client_object.as_str(), "-o", "out.exe", "-fno-lto"]) else {
        return;
    };
    let mut options = options_from(&argv, &dir.join("auto.exe"));
    options.push_input(
        InputKind::File(dir.join("libsample.dll.a")),
        InputAttrs::default(),
    );
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to auto-import a DLL's data:\n{error}");
    }
    // The pseudo-relocation list must be non-empty and bracketed by the
    // symbols the MinGW runtime walks.
    let Some(symbols) = run(&mingw("nm"), &["auto.exe"], &dir) else {
        return;
    };
    let text = String::from_utf8_lossy(&symbols.stdout).into_owned();
    let address = |name: &str| -> Option<u64> {
        text.lines().find_map(|line| {
            let mut parts = line.split_whitespace();
            let value = parts.next()?;
            let _kind = parts.next()?;
            (parts.next()? == name).then(|| u64::from_str_radix(value, 16).ok())?
        })
    };
    let (Some(start), Some(end)) = (
        address("__RUNTIME_PSEUDO_RELOC_LIST__"),
        address("__RUNTIME_PSEUDO_RELOC_LIST_END__"),
    ) else {
        panic!("the pseudo-relocation list bounds are missing:\n{text}");
    };
    assert!(
        end > start,
        "the pseudo-relocation list is empty ({start:#x}..{end:#x})"
    );
    // A version 2 header plus one 12-byte entry.
    assert_eq!(end - start, 24, "unexpected pseudo-relocation list size");

    // `--disable-auto-import` must refuse the same link rather than produce
    // an image that crashes.
    let mut pe = PeOptions::from_link_options(&options);
    pe.auto_import = qld::coff::options::AutoImport::Disabled;
    let error = qld_link(&options, &pe).unwrap_err();
    assert!(error.contains("exported_data"), "{error}");
}

/// A `-g` build keeps its DWARF sections, which is what MinGW debugging
/// needs: PE carries no separate debug directory here.
#[test]
fn dwarf_sections_survive() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("dwarf-sections");
    let Some(object) = compile(&dir, "debuggable", HELLO, &["-g"]) else {
        return;
    };
    let Some(argv) = link_argv(&dir, &[object.as_str(), "-o", "gnu.exe", "-g", "-fno-lto"]) else {
        return;
    };
    let options = options_from(&argv, &dir.join("qld.exe"));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link a -g build:\n{error}");
    }
    let Some(sections) = readobj(&dir, "qld.exe", &["--sections"]) else {
        return;
    };
    for name in [".debug_info", ".debug_line", ".debug_abbrev"] {
        assert!(sections.contains(name), "{name} missing:\n{sections}");
    }
    // Debug sections must be discardable, so the loader does not map them.
    assert!(sections.contains("IMAGE_SCN_MEM_DISCARDABLE"), "{sections}");
}

/// A section name longer than the eight bytes of the header field.
///
/// `.eh_frame` is an ordinary allocated section -- it is the one a MinGW
/// C++ program brings in -- so an image truncates it to `.eh_fram`. It
/// keeps its full name once the link carries DWARF, because GNU `ld` then
/// turns on long section names for the whole image, which is how GDB finds
/// `.debug_*` in a PE image. Reading the name back therefore says which of
/// the two rules the linker applied.
const LONG_SECTION: &str = r#"
int __attribute__((section(".eh_frame"))) tagged = 0x5678;
int main(void) { return tagged - 0x5678; }
"#;

/// Whether long section names are on or off in a section-name list, judged
/// by the name of the fixture's `.eh_frame`. `None` means neither spelling
/// is there, which the caller reports as a broken image.
fn long_names_on(names: &[String]) -> Option<bool> {
    match (
        names.iter().any(|name| name == ".eh_frame"),
        names.iter().any(|name| name == ".eh_fram"),
    ) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

/// The section-table `Name` field is eight bytes and a PE image has no
/// string table of its own, so long names are truncated -- unless the image
/// carries DWARF, where GNU `ld` writes them through the symbol table's
/// string table for GDB's sake. qld follows GNU `ld` in both directions,
/// and `--enable`/`--disable-long-section-names` decide when given.
///
/// Whether a link carries DWARF is a property of the toolchain, not of the
/// `-g` on the command line: MSYS2's MinGW ships a C runtime built with
/// debugging information, so even a `-g`-less link has `.debug_*` sections
/// and keeps its long names, while a cross toolchain's does not. The test
/// reads which rule applied out of the image rather than assuming one.
#[test]
fn long_section_names_match_gnu_ld() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("long-section-names");
    let names = |file: &str| -> Option<Vec<String>> {
        Some(
            readobj(&dir, file, &["--sections"])?
                .lines()
                .filter_map(|line| line.trim().strip_prefix("Name: "))
                .map(|name| name.split_whitespace().next().unwrap_or("").to_owned())
                .collect(),
        )
    };
    // `flags` go to both the compiler and the link line, so each case
    // compares qld with the GNU ld the same command line would have run.
    // `extra` names objects to link in that were built another way.
    let case = |name: &str, flags: &[&str], extra: &[&str]| -> Option<(Vec<String>, bool)> {
        let object = compile(&dir, name, LONG_SECTION, flags)?;
        let gnu = format!("{name}-gnu.exe");
        let qld = format!("{name}-qld.exe");
        let mut args = vec![object.as_str(), "-o", gnu.as_str(), "-fno-lto"];
        args.extend_from_slice(extra);
        args.extend_from_slice(flags);
        let argv = link_argv(&dir, &args)?;
        let options = options_from(&argv, &dir.join(&qld));
        let pe = PeOptions::from_link_options(&options);
        if let Err(error) = qld_link(&options, &pe) {
            panic!("qld failed to link {name}:\n{error}");
        }
        run(&mingw("gcc"), &args, &dir)?;
        let (qld, gnu) = (names(&qld)?, names(&gnu)?);
        // The real invariant: whatever the toolchain does, qld spells the
        // section table the way the GNU ld of the same command line did.
        assert_eq!(
            qld, gnu,
            "{name}: sections differ from GNU ld\n  qld: {qld:?}\n  gnu: {gnu:?}"
        );
        let on = long_names_on(&qld).unwrap_or_else(|| {
            panic!("{name}: neither .eh_frame nor .eh_fram in the image\n  qld: {qld:?}")
        });
        Some((qld, on))
    };
    // A `.debug` prefix survives truncation (`.debug_info` becomes
    // `.debug_i`), so this sees the DWARF either way.
    let has_dwarf = |names: &[String]| names.iter().any(|name| name.starts_with(".debug"));

    // A `-g` object nothing on the command line asked for: this is what
    // MSYS2's MinGW runtime looks like to the link, and it is the case
    // where GNU ld's input-side rule and qld's output-side rule could see
    // different things.
    let Some(object) = compile(&dir, "library", "int helper(void) { return 7; }\n", &["-g"]) else {
        return;
    };
    let library: &[&str] = &[object.as_str()];
    // Without an explicit choice, long names follow the debugging
    // information, wherever in the link it came from.
    for (variant, flags, extra) in [
        ("plain", &[] as &[&str], &[] as &[&str]),
        ("debug", &["-g"], &[]),
        ("borrowed", &[], library),
    ] {
        let Some((names, on)) = case(variant, flags, extra) else {
            continue;
        };
        if variant != "plain" {
            assert!(
                has_dwarf(&names),
                "{variant}: no DWARF in the image: {names:?}"
            );
        }
        assert_eq!(
            on,
            has_dwarf(&names),
            "{variant}: long section names {}, DWARF {}: {names:?}",
            if on { "on" } else { "off" },
            if has_dwarf(&names) {
                "present"
            } else {
                "absent"
            }
        );
    }
    // An explicit choice does not depend on the toolchain. Truncation
    // applies to every long name, the DWARF sections included.
    if let Some((names, on)) = case("off", &["-g", "-Wl,--disable-long-section-names"], &[]) {
        assert!(
            !on,
            "--disable-long-section-names kept long names: {names:?}"
        );
        let long: Vec<&String> = names.iter().filter(|name| name.len() > 8).collect();
        assert!(long.is_empty(), "names left untruncated: {long:?}");
    }
    if let Some((names, on)) = case("on", &["-Wl,--enable-long-section-names"], &[]) {
        assert!(on, "--enable-long-section-names truncated: {names:?}");
    }
}

/// The image is byte-identical across repeated links and thread counts.
#[test]
fn output_is_deterministic() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("determinism");
    let Some(object) = compile(&dir, "hello", HELLO, &[]) else {
        return;
    };
    let Some(argv) = link_argv(&dir, &[object.as_str(), "-o", "gnu.exe", "-fno-lto"]) else {
        return;
    };
    let mut first: Option<Vec<u8>> = None;
    for threads in [Some(1), Some(8), None] {
        for run in 0..2 {
            let name = format!("out-{}-{run}.exe", threads.unwrap_or(0));
            let mut options = options_from(&argv, &dir.join(&name));
            options.threads = threads;
            let pe = PeOptions::from_link_options(&options);
            if let Err(error) = qld_link(&options, &pe) {
                panic!("qld failed to link:\n{error}");
            }
            let bytes = std::fs::read(dir.join(&name)).unwrap();
            match &first {
                None => first = Some(bytes),
                Some(expected) => {
                    assert_eq!(
                        bytes.len(),
                        expected.len(),
                        "{name} differs in length from the first link"
                    );
                    assert!(
                        &bytes == expected,
                        "{name} is not byte-identical to the first link"
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// i386 (PE32): workstream W33
// ---------------------------------------------------------------------------

/// MSYS2 installs prefixed compilers alongside unprefixed binutils.
/// Look beside the i686 compiler, since PATH also contains 64-bit tools.
fn mingw32(base: &str) -> String {
    if let Ok(prefix) = std::env::var("QLD_MINGW32_PREFIX") {
        return format!("{prefix}{base}");
    }
    let prefixed = format!("i686-w64-mingw32-{base}");
    if cfg!(windows)
        && tool(&prefixed).is_none()
        && let Some(gcc) = tool("i686-w64-mingw32-gcc")
    {
        let sibling = gcc.with_file_name(format!("{base}.exe"));
        if sibling.is_file() {
            return sibling.to_string_lossy().into_owned();
        }
    }
    prefixed
}

/// The i686 MinGW compiler, or `None` (after [`skip`]) when it is missing.
fn i386_gcc() -> Option<String> {
    let gcc = mingw32("gcc");
    if tool(&gcc).is_none() {
        skip(&format!("{gcc} not found"));
        return None;
    }
    Some(gcc)
}

/// GNU ld's `i386pe` target.
fn i386_target() -> Target {
    Target::new(
        BinaryFormat::Pe,
        Architecture::X86,
        Endianness::Little,
        PointerWidth::Bits32,
        OperatingSystem::Windows,
    )
}

/// A prebuilt fixture from `tests/data/coff_link`.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/coff_link")
        .join(name)
}

/// The value of `field` in `llvm-readobj --file-headers` output.
fn header_field<'t>(headers: &'t str, field: &str) -> Option<&'t str> {
    headers.lines().find_map(|line| {
        line.trim()
            .strip_prefix(field)
            .and_then(|rest| rest.strip_prefix(": "))
    })
}

/// The disassembly of `symbol`, with addresses and numbers erased so that
/// two images laid out differently compare equal when their code refers to
/// the same symbols.
fn normalized_disassembly(dir: &Path, file: &str, symbol: &str) -> Option<Vec<String>> {
    let option = format!("--disassemble-symbols={symbol}");
    let output = run(
        "llvm-objdump",
        &[
            option.as_str(),
            "--no-show-raw-insn",
            "--no-leading-addr",
            file,
        ],
        dir,
    )?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut lines = Vec::new();
    for line in text
        .lines()
        .skip_while(|line| !line.contains(&format!("<{symbol}>:")))
    {
        let mut normalized = String::new();
        let mut chars = line.trim().chars().peekable();
        while let Some(c) = chars.next() {
            if c == '0' && chars.peek() == Some(&'x') {
                chars.next();
                while chars.peek().is_some_and(char::is_ascii_hexdigit) {
                    chars.next();
                }
                normalized.push('N');
            } else if c == '+' {
                // `<symbol+0x10>`: offsets inside functions move too.
                while chars.peek().is_some_and(|&c| c != '>') {
                    chars.next();
                }
            } else {
                normalized.push(c);
            }
        }
        if !normalized.is_empty() {
            lines.push(normalized);
        }
    }
    // The padding after the function depends on what follows it.
    while lines.last().is_some_and(|line| line == "nop") {
        lines.pop();
    }
    Some(lines)
}

/// The export names of a DLL, in table order.
fn export_names(dir: &Path, file: &str) -> Option<Vec<String>> {
    Some(
        readobj(dir, file, &["--coff-exports"])?
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: "))
            .map(str::to_owned)
            .collect(),
    )
}

/// The external symbols an import library defines, sorted, without the
/// helper symbols GNU and qld name differently (`_head_`, `_iname`,
/// `__nm_`).
fn implib_symbols(dir: &Path, file: &str) -> Option<Vec<String>> {
    let output = run("llvm-nm", &["--defined-only", "--extern-only", file], dir)?;
    let mut names: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(2))
        .filter(|name| {
            !name.contains("_head_") && !name.ends_with("_iname") && !name.starts_with("__nm_")
        })
        .map(str::to_owned)
        .collect();
    names.sort();
    names.dedup();
    Some(names)
}

/// A console program linked through the whole i686 MinGW runtime: the PE32
/// header fields must be GNU ld's `i386pe` defaults.
///
/// RUN ON WINDOWS: the image should print `hello from qld` and exit 0.
#[test]
fn i386_console_hello_world() {
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let dir = scratch("i386-hello");
    let Some(object) = compile_via(&gcc, &dir, "hello", HELLO, &[]) else {
        return;
    };
    let args = [object.as_str(), "-o", "gnu.exe", "-fno-lto"];
    let Some(argv) = link_argv_via(&gcc, &dir, &args) else {
        return;
    };
    if run(&gcc, &args, &dir).is_none() {
        return;
    }
    let options = options_for(&argv, &dir.join("qld.exe"), i386_target());
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the i386 hello world:\n{error}");
    }

    let Some(ours) = readobj(&dir, "qld.exe", &["--file-headers"]) else {
        return;
    };
    let Some(theirs) = readobj(&dir, "gnu.exe", &["--file-headers"]) else {
        return;
    };
    assert!(ours.contains("IMAGE_FILE_MACHINE_I386"), "{ours}");
    assert!(ours.contains("IMAGE_FILE_32BIT_MACHINE"), "{ours}");
    assert!(!ours.contains("LARGE_ADDRESS_AWARE"), "{ours}");
    assert!(!ours.contains("HIGH_ENTROPY_VA"), "{ours}");
    for field in [
        "Magic",
        "ImageBase",
        "SectionAlignment",
        "FileAlignment",
        "MajorOperatingSystemVersion",
        "MinorOperatingSystemVersion",
        "MajorImageVersion",
        "MinorImageVersion",
        "MajorSubsystemVersion",
        "MinorSubsystemVersion",
        "Subsystem",
        "SizeOfStackReserve",
        "SizeOfHeapReserve",
        "SizeOfHeaders",
        "BaseOfCode",
        "AddressOfEntryPoint",
        "TLSTableSize",
        "OptionalHeaderSize",
    ] {
        assert_eq!(
            header_field(&ours, field),
            header_field(&theirs, field),
            "{field} differs from GNU ld"
        );
    }
    let flags = |text: &str| -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|line| line.starts_with("IMAGE_"))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(flags(&ours), flags(&theirs), "header flags differ");

    // The user's code refers to the same symbols in both images.
    let (Some(mine), Some(gnu)) = (
        normalized_disassembly(&dir, "qld.exe", "_main"),
        normalized_disassembly(&dir, "gnu.exe", "_main"),
    ) else {
        return;
    };
    assert!(!mine.is_empty(), "no disassembly for _main");
    assert_eq!(mine, gnu, "_main differs from GNU ld's");

    // `--large-address-aware` is off by default on i386, and can be asked for.
    let mut argv = argv;
    argv.push("--large-address-aware".into());
    let options = options_for(&argv, &dir.join("laa.exe"), i386_target());
    let pe = PeOptions::from_link_options(&options);
    qld_link(&options, &pe).expect("qld --large-address-aware");
    let Some(laa) = readobj(&dir, "laa.exe", &["--file-headers"]) else {
        return;
    };
    assert!(laa.contains("IMAGE_FILE_LARGE_ADDRESS_AWARE"), "{laa}");
}

const LIBRARY32: &str = r#"
__declspec(dllexport) int __stdcall add_std(int a, int b) { return a + b; }
__declspec(dllexport) int __fastcall twice_fast(int a) { return a * 2; }
__declspec(dllexport) int plus_one(int a) { return a + 1; }
__declspec(dllexport) int exported_value = 3;
__declspec(dllexport) int auto_value = 99;
int __stdcall not_exported(int a) { return a; }
"#;

const CLIENT32: &str = r#"
#include <stdio.h>
__declspec(dllimport) int __stdcall add_std(int, int);
__declspec(dllimport) int __fastcall twice_fast(int);
int plus_one(int);              /* called through the import thunk */
__declspec(dllimport) extern int exported_value;
extern int auto_value;          /* no dllimport: MinGW auto-import */
int main(void) {
    printf("%d %d %d %d %d\n", add_std(3, 4), twice_fast(5), plus_one(4),
           exported_value, auto_value);
    return 0;
}
"#;

/// The exports of an i386 DLL with `__stdcall`, `__fastcall`, cdecl and
/// data exports, and the symbols of its import library, match GNU ld's
/// under `--kill-at`, `--add-stdcall-alias` and `--export-all-symbols`.
#[test]
fn i386_dll_exports_match_gnu_ld() {
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let dir = scratch("i386-exports");
    let Some(object) = compile_via(&gcc, &dir, "library", LIBRARY32, &["-O2"]) else {
        return;
    };
    for (index, extra) in [
        &[][..],
        &["-Wl,--kill-at"],
        &["-Wl,--add-stdcall-alias"],
        &["-Wl,--export-all-symbols"],
        &["-Wl,--kill-at,--export-all-symbols"],
    ]
    .iter()
    .enumerate()
    {
        let gnu_dll = format!("gnu{index}.dll");
        let gnu_lib = format!("-Wl,--out-implib,libgnu{index}.a");
        let mut args = vec!["-shared", object.as_str(), "-o", gnu_dll.as_str()];
        args.extend_from_slice(extra);
        args.push(gnu_lib.as_str());
        if run(&gcc, &args, &dir).is_none() {
            return;
        }
        let ours_dll = format!("qld{index}.dll");
        let ours_lib = format!("-Wl,--out-implib,libqld{index}.a");
        let mut args = vec!["-shared", object.as_str(), "-o", ours_dll.as_str()];
        args.extend_from_slice(extra);
        args.push(ours_lib.as_str());
        let Some(argv) = link_argv_via(&gcc, &dir, &args) else {
            return;
        };
        let mut options = options_for(&argv, &dir.join(&ours_dll), i386_target());
        // The link line names the import library relative to `dir`.
        options.pe.out_implib = Some(dir.join(format!("libqld{index}.a")));
        let pe = PeOptions::from_link_options(&options);
        if let Err(error) = qld_link(&options, &pe) {
            panic!("qld failed to link the i386 DLL ({extra:?}):\n{error}");
        }
        assert_eq!(
            export_names(&dir, &ours_dll),
            export_names(&dir, &gnu_dll),
            "exports differ from GNU ld with {extra:?}"
        );
        assert_eq!(
            implib_symbols(&dir, &format!("libqld{index}.a")),
            implib_symbols(&dir, &format!("libgnu{index}.a")),
            "import library symbols differ from GNU ld with {extra:?}"
        );
    }
}

/// An i386 DLL and a client that calls its stdcall, fastcall and cdecl
/// functions and reads its data through `__declspec(dllimport)` and through
/// auto-import, linked against qld's own import library.
///
/// RUN ON WINDOWS: `client.exe` should print `7 10 5 3 99` and exit 0.
#[test]
fn i386_dll_and_client() {
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let dir = scratch("i386-dll");
    let Some(library) = compile_via(&gcc, &dir, "library", LIBRARY32, &[]) else {
        return;
    };
    let Some(argv) = link_argv_via(
        &gcc,
        &dir,
        &["-shared", library.as_str(), "-o", "sample.dll", "-fno-lto"],
    ) else {
        return;
    };
    let mut options = options_for(&argv, &dir.join("sample.dll"), i386_target());
    options.kind = qld::args::OutputKind::Shared;
    let mut pe = PeOptions::from_link_options(&options);
    pe.out_implib = Some(dir.join("libsample.dll.a"));
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the i386 DLL:\n{error}");
    }
    let Some(headers) = readobj(&dir, "sample.dll", &["--file-headers"]) else {
        return;
    };
    let base = pe
        .auto_dll_image_base(&options.output_path())
        .expect("gcc -shared enables the automatic image base");
    assert!(
        headers.contains(&format!("ImageBase: {base:#X}")),
        "{base:#x}\n{headers}"
    );
    assert!(headers.contains("IMAGE_FILE_DLL"), "{headers}");

    let Some(client) = compile_via(&gcc, &dir, "client", CLIENT32, &[]) else {
        return;
    };
    let Some(argv) = link_argv_via(&gcc, &dir, &[client.as_str(), "-o", "gnu.exe", "-fno-lto"])
    else {
        return;
    };
    let mut options = options_for(&argv, &dir.join("client.exe"), i386_target());
    let implib = dir.join("libsample.dll.a");
    options.push_input(InputKind::File(implib.clone()), InputAttrs::default());
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the i386 client:\n{error}");
    }
    let Some(imports) = readobj(&dir, "client.exe", &["--coff-imports"]) else {
        return;
    };
    for name in [
        "add_std@8",
        "@twice_fast@4",
        "plus_one",
        "exported_value",
        "auto_value",
    ] {
        assert!(imports.contains(name), "{name} is not imported:\n{imports}");
    }
    // One 32-bit runtime pseudo-relocation, for `auto_value`.
    // MSYS2's MINGW32 environment has no prefixed `nm`; Windows runners
    // have LLVM's.
    let nm = if tool("llvm-nm").is_some() {
        "llvm-nm".to_owned()
    } else {
        mingw32("nm")
    };
    let Some(symbols) = run(&nm, &["client.exe"], &dir) else {
        return;
    };
    let text = String::from_utf8_lossy(&symbols.stdout).into_owned();
    let address = |name: &str| -> Option<u64> {
        text.lines().find_map(|line| {
            let mut parts = line.split_whitespace();
            let value = parts.next()?;
            let _kind = parts.next()?;
            (parts.next()? == name).then(|| u64::from_str_radix(value, 16).ok())?
        })
    };
    let (Some(start), Some(end)) = (
        address("___RUNTIME_PSEUDO_RELOC_LIST__"),
        address("___RUNTIME_PSEUDO_RELOC_LIST_END__"),
    ) else {
        panic!("the pseudo-relocation list bounds are missing:\n{text}");
    };
    assert_eq!(end - start, 24, "expected a header and one entry");

    // GNU ld must read qld's import library the same way.
    let gnu_args = [
        client.as_str(),
        implib.to_str().unwrap(),
        "-o",
        "gnu-client.exe",
        "-fno-lto",
    ];
    if run(&gcc, &gnu_args, &dir).is_some() {
        let Some(theirs) = readobj(&dir, "gnu-client.exe", &["--coff-imports"]) else {
            return;
        };
        let symbols_of = |text: &str| -> Vec<String> {
            let mut names: Vec<String> = text
                .lines()
                .skip_while(|line| !line.contains("sample.dll"))
                .filter_map(|line| line.trim().strip_prefix("Symbol: "))
                .take(5)
                .map(str::to_owned)
                .collect();
            names.sort();
            names
        };
        assert_eq!(
            symbols_of(&imports),
            symbols_of(&theirs),
            "GNU ld read qld's i386 import library differently"
        );
    }
}

/// GNU ld's stdcall fixup: a reference to `_foo@4` binds to a cdecl `_foo`
/// with a warning, silently with `--enable-stdcall-fixup`, and not at all
/// with `--disable-stdcall-fixup`.
#[test]
fn i386_stdcall_fixup() {
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let dir = scratch("i386-stdcall-fixup");
    let Some(caller) = compile_via(
        &gcc,
        &dir,
        "caller",
        "int __stdcall foo(int);\nint main(void) { return foo(0); }\n",
        &[],
    ) else {
        return;
    };
    let Some(callee) = compile_via(&gcc, &dir, "callee", "int foo(int x) { return x; }\n", &[])
    else {
        return;
    };
    let base = [
        caller.as_str(),
        callee.as_str(),
        "-o",
        "gnu.exe",
        "-fno-lto",
    ];
    let link = |flag: Option<&str>| -> Result<String, String> {
        let mut args = base.to_vec();
        args.extend(flag);
        let Some(argv) = link_argv_via(&gcc, &dir, &args) else {
            return Ok("SKIPPED".into());
        };
        let options = options_for(&argv, &dir.join("qld.exe"), i386_target());
        let pe = PeOptions::from_link_options(&options);
        qld_link(&options, &pe)
    };
    let warned = link(None).expect("the default fixes the reference up");
    assert!(
        warned.contains("resolving _foo@4 by linking to _foo") || warned == "SKIPPED",
        "{warned}"
    );
    let quiet = link(Some("-Wl,--enable-stdcall-fixup")).expect("--enable-stdcall-fixup");
    assert!(!quiet.contains("resolving"), "{quiet}");
    let error = link(Some("-Wl,--disable-stdcall-fixup")).unwrap_err();
    assert!(error.contains("_foo@4"), "{error}");
}

const NATIVE_TLS_MAIN: &str = r#"
#include <stdio.h>
int bump_native_tls(void);
int main(void) {
    printf("%d\n", bump_native_tls());
    return 0;
}
"#;

/// Native i386 TLS, as Clang compiles it: `__tls_index`, a `SECREL` into
/// `.tls`, and the runtime's 24-byte TLS directory.
///
/// RUN ON WINDOWS: the image should print `8` and exit 0.
#[test]
fn i386_thread_local_storage() {
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let dir = scratch("i386-tls");
    let Some(main) = compile_via(&gcc, &dir, "main", NATIVE_TLS_MAIN, &[]) else {
        return;
    };
    let tls = fixture("tls-native-i386.o");
    let tls = tls.to_str().unwrap();
    let args = [main.as_str(), tls, "-o", "gnu.exe", "-fno-lto"];
    let Some(argv) = link_argv_via(&gcc, &dir, &args) else {
        return;
    };
    let options = options_for(&argv, &dir.join("qld.exe"), i386_target());
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link native i386 TLS:\n{error}");
    }
    let Some(headers) = readobj(&dir, "qld.exe", &["--file-headers"]) else {
        return;
    };
    assert_eq!(
        header_field(&headers, "TLSTableSize"),
        Some("0x18"),
        "{headers}"
    );
    if run(&gcc, &args, &dir).is_some() {
        assert_eq!(
            normalized_disassembly(&dir, "qld.exe", "_bump_native_tls"),
            normalized_disassembly(&dir, "gnu.exe", "_bump_native_tls"),
        );
        // The SECREL displacement is the variable's offset in `.tls`, which
        // both linkers place at the same offset.
        let tls_of = |file: &str| -> Option<String> {
            let output = run(
                "llvm-objdump",
                &["--disassemble-symbols=_bump_native_tls", file],
                &dir,
            )?;
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.lines()
                .find(|line| line.contains("(%ecx), %eax"))
                .map(|line| line.rsplit('\t').next().unwrap_or("").to_owned())
        };
        assert_eq!(
            tls_of("qld.exe"),
            tls_of("gnu.exe"),
            "SECREL encodings differ"
        );
    }
}

/// i386 C++ exceptions, which MinGW unwinds with SJLJ or DWARF data.
///
/// RUN ON WINDOWS: the image should print `caught boom` and exit 0.
#[test]
fn i386_cxx_exceptions() {
    let gxx = mingw32("g++");
    if tool(&gxx).is_none() {
        skip(&format!("{gxx} not found"));
        return;
    }
    let dir = scratch("i386-cxx");
    std::fs::write(dir.join("throw.cpp"), CXX).unwrap();
    if run(
        &gxx,
        &["-c", "-fno-lto", "throw.cpp", "-o", "throw.o"],
        &dir,
    )
    .is_none()
    {
        return;
    }
    let object = dir.join("throw.o").to_str().unwrap().to_string();
    let Some(argv) = link_argv_via(&gxx, &dir, &[object.as_str(), "-o", "gnu.exe", "-fno-lto"])
    else {
        return;
    };
    let options = options_for(&argv, &dir.join("qld.exe"), i386_target());
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link an i386 C++ program:\n{error}");
    }
    // The i686 toolchain may unwind with SJLJ or with DWARF `.eh_frame`;
    // either way the image has GNU ld's sections.
    if run(&gxx, &[object.as_str(), "-o", "gnu.exe", "-fno-lto"], &dir).is_none() {
        return;
    }
    let names = |file: &str| -> Vec<String> {
        readobj(&dir, file, &["--sections"])
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: "))
            .map(|name| name.split_whitespace().next().unwrap_or("").to_string())
            .collect()
    };
    assert_eq!(
        names("qld.exe"),
        names("gnu.exe"),
        "sections differ from GNU ld"
    );
}

/// Links the SafeSEH fixture `object` into `output` with `pe` tweaks.
fn link_safeseh(
    dir: &Path,
    kernel32: &Path,
    object: &str,
    output: &str,
    tweak: impl FnOnce(&mut PeOptions),
) -> Result<String, String> {
    let mut options = LinkOptions::new();
    options.target = Some(i386_target());
    options.output = Some(dir.join(output));
    options.entry = Some("_start".into());
    for path in [fixture(object), kernel32.to_path_buf()] {
        options.push_input(InputKind::File(path), InputAttrs::default());
    }
    let mut pe = PeOptions::from_link_options(&options);
    tweak(&mut pe);
    qld_link(&options, &pe)
}

/// SafeSEH: an object that registers its handler in `.sxdata` and a load
/// configuration that refers to `___safe_se_handler_table` get a sorted
/// handler table; `/SAFESEH`-style strictness rejects an object without
/// `@feat.00`.
///
/// RUN ON WINDOWS: `registered.exe` and `registered-win6.exe` exit with 42
/// (the handler resumed after the access violation); `unregistered.exe`,
/// which registers a decoy instead, must die of the access violation.
#[test]
fn i386_safeseh() {
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let dir = scratch("i386-safeseh");
    let Some(output) = run(&gcc, &["-print-file-name=libkernel32.a"], &dir) else {
        return;
    };
    let kernel32 = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    if !kernel32.is_file() {
        skip("libkernel32.a not found for i686");
        return;
    }
    link_safeseh(&dir, &kernel32, "safeseh-i386.o", "registered.exe", |_| {})
        .expect("qld failed to link the SafeSEH program");
    // The same with a subsystem version past Windows XP, where the data
    // directory holds the structure's real size.
    link_safeseh(
        &dir,
        &kernel32,
        "safeseh-i386.o",
        "registered-win6.exe",
        |pe| {
            pe.subsystem_version = qld::coff::options::Version::new(6, 0);
        },
    )
    .expect("qld failed to link the SafeSEH program for Windows 6.0");
    link_safeseh(
        &dir,
        &kernel32,
        "safeseh-i386-unregistered.o",
        "unregistered.exe",
        |_| {},
    )
    .expect("qld failed to link the decoy SafeSEH program");

    let Some(config) = readobj(
        &dir,
        "registered.exe",
        &["--coff-load-config", "--file-headers"],
    ) else {
        return;
    };
    assert!(config.contains("SEHandlerCount: 1"), "{config}");
    assert_eq!(
        header_field(&config, "LoadConfigTableSize"),
        Some("0x40"),
        "Windows XP compatibility wants 64 for subsystem 4.0:\n{config}"
    );
    let entry = header_field(&config, "AddressOfEntryPoint")
        .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .expect("entry point");
    // `_handler` is 0x2b bytes into `_start`'s section, the decoy 0x3c.
    let handler = 0x40_0000 + entry + 0x2b;
    assert!(
        config.contains(&format!("{handler:#X}").replace("0X", "0x")),
        "the handler {handler:#x} is not registered:\n{config}"
    );
    let Some(win6) = readobj(&dir, "registered-win6.exe", &["--file-headers"]) else {
        return;
    };
    assert_eq!(header_field(&win6, "LoadConfigTableSize"), Some("0x48"));
    let Some(decoy) = readobj(&dir, "unregistered.exe", &["--coff-load-config"]) else {
        return;
    };
    let decoy_address = 0x40_0000 + entry + 0x3c;
    assert!(
        decoy.contains(&format!("{decoy_address:#X}").replace("0X", "0x")),
        "the decoy {decoy_address:#x} is not registered:\n{decoy}"
    );

    // `/SAFESEH` strictness: GCC does not mark its objects compatible.
    let Some(object) = compile_via(&gcc, &dir, "plain", "int plain(void) { return 1; }\n", &[])
    else {
        return;
    };
    let mut options = LinkOptions::new();
    options.target = Some(i386_target());
    options.output = Some(dir.join("strict.exe"));
    options.entry = Some("_start".into());
    for path in [
        fixture("safeseh-i386.o"),
        PathBuf::from(&object),
        kernel32.clone(),
    ] {
        options.push_input(InputKind::File(path), InputAttrs::default());
    }
    let mut pe = PeOptions::from_link_options(&options);
    pe.safe_seh = Some(true);
    let error = qld_link(&options, &pe).unwrap_err();
    assert!(error.contains("plain.o"), "{error}");
    // Without strictness the same link succeeds with no table.
    pe.safe_seh = None;
    qld_link(&options, &pe).expect("a non-SafeSEH object only drops the table");
    let Some(config) = readobj(&dir, "strict.exe", &["--coff-load-config"]) else {
        return;
    };
    assert!(config.contains("SEHandlerCount: 0"), "{config}");
}

/// The emulation and `--oformat` must agree, and an object for another
/// machine is refused with GNU ld's wording.
#[test]
fn i386_target_checks() {
    let parse = |args: &[&str]| -> LinkOptions {
        let words: Vec<std::ffi::OsString> = std::iter::once("qld")
            .chain(args.iter().copied())
            .map(std::ffi::OsString::from)
            .collect();
        match qld::parse_gnu(&words) {
            Ok(qld::ParseOutcome::Link(parsed)) => parsed.into_options(),
            other => panic!("cannot parse {args:?}: {other:?}"),
        }
    };
    let dir = scratch("i386-target-checks");
    let options = parse(&[
        "-m",
        "i386pe",
        "--oformat",
        "pe-x86-64",
        "unused.o",
        "-o",
        "x.exe",
    ]);
    let error = qld_link(&options, &PeOptions::from_link_options(&options)).unwrap_err();
    assert!(error.contains("pei-i386"), "{error}");

    // An x86-64 object in an i386 link.
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let Some(object) = compile(&dir, "x64", "int x64(void) { return 64; }\n", &[]) else {
        return;
    };
    let output = dir.join("mixed.exe");
    let options = parse(&[
        "-m",
        "i386pe",
        object.as_str(),
        "-o",
        output.to_str().unwrap(),
    ]);
    let error = qld_link(&options, &PeOptions::from_link_options(&options)).unwrap_err();
    assert!(
        error.contains("i386:x86-64 architecture of input file `"),
        "{error}"
    );
}

// ---- linker scripts ----

/// One section header: name, RVA, virtual size, raw size, flags.
type SectionHeader = (String, u32, u32, u32, u32);

/// The section table of an image, read directly.
fn section_table(path: &Path) -> Vec<SectionHeader> {
    let image = std::fs::read(path).unwrap();
    let u16_at = |at: usize| u16::from_le_bytes(image[at..at + 2].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let pe = u32_at(0x3c) as usize;
    let count = usize::from(u16_at(pe + 6));
    let first = pe + 24 + usize::from(u16_at(pe + 20));
    (0..count)
        .map(|index| {
            let at = first + index * 40;
            let name = String::from_utf8_lossy(&image[at..at + 8]);
            (
                name.trim_end_matches('\0').to_owned(),
                u32_at(at + 12),
                u32_at(at + 8),
                u32_at(at + 16),
                u32_at(at + 36),
            )
        })
        .collect()
}

/// Fails with the first bytes that differ, not with both images.
fn assert_same_image(left: &[u8], right: &[u8], what: &str) {
    let differing: Vec<String> = left
        .iter()
        .zip(right)
        .enumerate()
        .filter(|(_, (l, r))| l != r)
        .map(|(at, (l, r))| format!("{at:#x}: {l:02x} {r:02x}"))
        .collect();
    assert!(
        differing.is_empty() && left.len() == right.len(),
        "{what}: {} and {} bytes, {} differ: {}",
        left.len(),
        right.len(),
        differing.len(),
        differing[..differing.len().min(32)].join(", ")
    );
}

/// The bytes of section `name` of an image.
fn section_bytes(path: &Path, name: &str) -> Vec<u8> {
    let image = std::fs::read(path).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap()) as usize;
    let pe = u32_at(0x3c);
    let first = pe + 24 + usize::from(u16::from_le_bytes([image[pe + 20], image[pe + 21]]));
    let index = section_table(path)
        .iter()
        .position(|section| section.0 == name)
        .unwrap_or_else(|| panic!("no {name} in {}", path.display()));
    let at = first + index * 40;
    let (size, offset) = (u32_at(at + 8), u32_at(at + 20));
    image[offset..offset + size].to_vec()
}

/// Links `objects` with the script `text` and the given extra arguments.
fn script_link(
    dir: &Path,
    name: &str,
    text: &str,
    args: &[&str],
) -> (PathBuf, Result<String, String>) {
    let script = dir.join(format!("{name}.ld"));
    std::fs::write(&script, text).unwrap();
    let output = dir.join(format!("{name}.exe"));
    let mut argv = vec!["-T".to_owned(), script.to_str().unwrap().to_owned()];
    argv.extend(args.iter().map(|&arg| arg.to_owned()));
    let options = options_from(&argv, &output);
    let result = qld_link(&options, &PeOptions::from_link_options(&options));
    (output, result)
}

/// The same link with GNU `ld`; `None` when it is not there. The outer
/// result is whether GNU `ld` accepted it.
fn gnu_script_link(dir: &Path, name: &str, args: &[&str]) -> Option<Result<PathBuf, String>> {
    let ld = mingw("ld");
    tool(&ld)?;
    let output = format!("{name}-gnu.exe");
    let script = format!("{name}.ld");
    let mut full = vec!["-m", "i386pep", "-T", &script, "-o", &output];
    full.extend_from_slice(args);
    let result = Command::new(&ld)
        .args(&full)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    Some(if result.status.success() {
        Ok(dir.join(output))
    } else {
        Err(String::from_utf8_lossy(&result.stderr).into_owned())
    })
}

/// GNU `ld`'s own script, as `ld --verbose` prints it.
fn gnu_default_script(emulation: &str) -> Option<String> {
    let ld = mingw("ld");
    if tool(&ld).is_none() {
        skip(&format!("{ld} not found"));
        return None;
    }
    let output = run(&ld, &["-m", emulation, "--verbose"], &std::env::temp_dir())?;
    // On Windows the lines end with CR LF.
    let text = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
    let mut parts = text.split("==================================================\n");
    let script = parts.nth(1).map(str::to_owned);
    assert!(script.is_some(), "no script in what {ld} --verbose prints");
    script
}

/// Whether the script GNU `ld` prints is the one the built-in layout
/// reproduces, binutils 2.44's.
fn gnu_script_is_ours() -> bool {
    tool(&mingw("ld"))
        .and_then(|ld| common::fixture::binutils_version(&ld))
        .is_some_and(|version| version == (2, 44))
}

/// Linking with GNU `ld`'s printed script gives the image the built-in
/// layout gives, and the section table GNU `ld` gives with that script.
///
/// RUN ON WINDOWS: `scripted.exe` should print `hello from qld`.
#[test]
fn gnu_default_script_gives_the_built_in_layout() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let Some(script) = gnu_default_script("i386pep") else {
        return;
    };
    let dir = scratch("default-script");
    let source = format!(
        "{HELLO}\n{}",
        r#"
static __thread int local = 3;
int *local_address(void) { return &local; }
__attribute__((constructor)) static void before(void) { global_counter = 0; }
int __attribute__((section(".worph"))) writable = 1;
"#
    );
    let Some(object) = compile(&dir, "hello", &source, &[]) else {
        return;
    };
    let Some(argv) = link_argv(&dir, &[object.as_str(), "-o", "gnu.exe", "-fno-lto"]) else {
        return;
    };
    std::fs::write(dir.join("default.ld"), &script).unwrap();
    // INSERT adds to the built-in layout, which is then a script too.
    std::fs::write(
        dir.join("insert.ld"),
        "SECTIONS { .absent ALIGN(__section_alignment__) : { *(.absent) } } INSERT AFTER .data;",
    )
    .unwrap();
    let link = |name: &str, script: Option<&str>| -> PathBuf {
        let mut argv = argv.clone();
        if let Some(script) = script {
            argv.push("-T".into());
            argv.push(dir.join(script).to_str().unwrap().to_owned());
        }
        // The symbol tables differ: a script defines its symbols whether or
        // not something refers to them.
        argv.push("-s".into());
        let output = dir.join(name);
        let options = options_from(&argv, &output);
        if let Err(error) = qld_link(&options, &PeOptions::from_link_options(&options)) {
            panic!("qld failed to link {name}:\n{error}");
        }
        output
    };
    let built_in = link("plain.exe", None);
    let scripted = link("scripted.exe", Some("default.ld"));
    let inserted = link("inserted.exe", Some("insert.ld"));
    let table = section_table(&built_in);
    let shape = |table: &[SectionHeader]| -> Vec<(String, u32)> {
        table.iter().map(|s| (s.0.clone(), s.4)).collect()
    };
    assert_eq!(section_table(&inserted), table);
    assert_eq!(shape(&section_table(&scripted)), shape(&table));
    // Not only the table: the images are the same. The built-in layout is
    // binutils 2.44's script; another version may pad differently.
    let reference = std::fs::read(&built_in).unwrap();
    assert_same_image(&reference, &std::fs::read(&inserted).unwrap(), "INSERT");
    if gnu_script_is_ours() {
        assert_eq!(section_table(&scripted), table);
        assert_same_image(&reference, &std::fs::read(&scripted).unwrap(), "-T");
    }

    // GNU ld with the same script: same sections, in the same order, with
    // the same flags. Sizes differ by what each linker pads.
    let mut gnu: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut position = None;
    for (index, word) in gnu.iter().enumerate() {
        if *word == "-o" {
            position = Some(index);
        }
    }
    if let Some(at) = position {
        gnu.drain(at..at + 2);
    }
    gnu.push("-s");
    // Meant for collect2, which does not pass it on.
    gnu.retain(|word| *word != "-fno-lto");
    let image = match gnu_script_link(&dir, "default", &gnu) {
        Some(Ok(image)) => image,
        Some(Err(error)) => {
            skip(&format!("GNU ld cannot link with its own script:\n{error}"));
            return;
        }
        None => return,
    };
    assert_eq!(
        shape(&section_table(&scripted)),
        shape(&section_table(&image))
    );
}

const SCRIPT_SOURCE: &str = r#"
int d = 1;
const int r = 2;
int b;
int __attribute__((section(".orph"))) o = 5;
int __attribute__((section(".grp$b"))) gb = 6;
int __attribute__((section(".grp$a"))) ga = 7;
int __attribute__((section(".junk"))) junk = 8;
extern char text_end[], provided[];
void *use(void) { return text_end + (long long)provided; }
int start(void) { return d + r + b + o + gb + ga; }
"#;

/// A script of one's own: symbols, `PROVIDE`, `KEEP`, sorting, data,
/// fills, `/DISCARD/`, `NOLOAD`, orphans and `ENTRY`, against GNU `ld`.
#[test]
fn custom_script_matches_gnu_ld() {
    let dir = scratch("custom-script");
    let Some(object) = compile(&dir, "a", SCRIPT_SOURCE, &["-O1", "-fno-ident"]) else {
        return;
    };
    let text = r#"
ENTRY(start)
number = 0x1234;
SECTIONS {
  .text __image_base__ + __section_alignment__ : {
    KEEP(*(.text)) text_end = .; PROVIDE(provided = .); PROVIDE(unused = 5);
  }
  .rdata ALIGN(__section_alignment__) : {
    *(SORT(.rdata*)) *(.xdata) *(.grp$b) table = .;
    LONG(d) QUAD(SIZEOF(.data)) SHORT(DEFINED(absent) ? absent : 7) ASCIZ "hi"
    BYTE(__subsystem__)
  }
  .pdata ALIGN(__section_alignment__) : { *(.pdata) }
  .data ALIGN(__section_alignment__) : SUBALIGN(32) {
    *(.orph) *(.data) *(.bss COMMON) . = ALIGN(64);
  } =0x9091
  .late ALIGN(__section_alignment__) (NOLOAD) : { LONG(1) *(.none) }
  /DISCARD/ : { *(.junk) }
  distance = ADDR(.late) - ADDR(.text);
  ASSERT(SIZEOF(.data) > 0, "no data")
}
"#;
    let (ours, result) = script_link(&dir, "custom", text, &[&object]);
    if let Err(error) = result {
        panic!("qld failed to link:\n{error}");
    }
    let table = section_table(&ours);
    let names: Vec<&str> = table.iter().map(|section| section.0.as_str()).collect();
    // The orphans `.grp$a` and `.reloc` go after `.data`.
    let expected = [
        ".text", ".rdata", ".pdata", ".data", ".grp", ".reloc", ".late",
    ];
    assert_eq!(names, expected);
    let image = std::fs::read(&ours).unwrap();
    assert_eq!(&image[..2], b"MZ");
    let Some(symbols) = run("llvm-nm", &["custom.exe"], &dir) else {
        return;
    };
    let symbols = String::from_utf8_lossy(&symbols.stdout).into_owned();
    let has = |name: &str| {
        symbols
            .lines()
            .any(|line| line.ends_with(&format!(" {name}")))
    };
    assert!(has("number") && has("table") && has("distance") && has("provided"));
    assert!(!has("unused"), "{symbols}");

    let Some(gnu) = gnu_script_link(&dir, "custom", &[&object]) else {
        skip("GNU ld for PE not found");
        return;
    };
    let gnu = gnu.unwrap_or_else(|error| panic!("GNU ld refused the script:\n{error}"));
    let gnu_table = section_table(&gnu);
    // GNU ld gives a section holding only the script's data no contents
    // flag (`.late`); qld says it is initialized data.
    let shape = |table: &[SectionHeader]| -> Vec<SectionHeader> {
        table
            .iter()
            .cloned()
            .map(|mut section| {
                if section.0 == ".late" {
                    section.4 &= !0x40;
                }
                section
            })
            .collect()
    };
    if gnu_script_is_ours() {
        assert_eq!(shape(&table), shape(&gnu_table));
    } else {
        // binutils 2.47 puts the orphan `.reloc` last, after `.late`.
        let by_name = |table: &[SectionHeader]| {
            let mut sections = shape(table);
            sections.sort();
            for section in &mut sections {
                if matches!(section.0.as_str(), ".reloc" | ".late") {
                    section.1 = 0;
                }
            }
            sections
        };
        assert_eq!(by_name(&table), by_name(&gnu_table));
    }
    for name in &names {
        assert_eq!(
            section_bytes(&ours, name),
            section_bytes(&gnu, name),
            "{name}"
        );
    }
}

/// `INPUT`, `GROUP` and `SEARCH_DIR`, in a `-T` script and in a text file
/// named as an input.
#[test]
fn scripts_name_inputs() {
    let dir = scratch("script-inputs");
    let main = "int f(void); int start(void) { return f(); }";
    if compile(&dir, "main", main, &[]).is_none()
        || compile(&dir, "f", "int g(void); int f(void) { return g(); }", &[]).is_none()
        || compile(&dir, "g", "int g(void) { return 3; }", &[]).is_none()
        || run(&mingw("ar"), &["rcs", "libf.a", "f.o"], &dir).is_none()
        || run(&mingw("ar"), &["rcs", "libg.a", "g.o"], &dir).is_none()
    {
        return;
    }
    let search = format!("SEARCH_DIR(\"{}\")", dir.display()).replace('\\', "/");
    // Beside the script, and in the search path.
    let text = format!("ENTRY(start)\n{search}\nINPUT(main.o)\nGROUP(-lf libg.a)\n");
    let (output, result) = script_link(&dir, "inputs", &text, &[]);
    // No SECTIONS: as in GNU ld, every section is then an orphan, at 0.
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("outside the image")),
        "{result:?}"
    );
    drop(output);
    let layout = "SECTIONS { . = __image_base__ + __section_alignment__; }\n";
    let (output, result) = script_link(&dir, "inputs", &format!("{text}{layout}"), &[]);
    result.unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(section_table(&output)[0].0, ".text");

    // An implicit script adds to the built-in layout.
    let list = dir.join("list.ld");
    std::fs::write(&list, format!("GROUP(-lf -lg)\n{search}\n")).unwrap();
    let argv: Vec<String> = [
        "-e",
        "start",
        dir.join("main.o").to_str().unwrap(),
        "-L",
        dir.to_str().unwrap(),
        list.to_str().unwrap(),
    ]
    .iter()
    .map(|&word| word.to_owned())
    .collect();
    let options = options_from(&argv, &dir.join("implicit.exe"));
    if let Err(error) = qld_link(&options, &PeOptions::from_link_options(&options)) {
        panic!("{error}");
    }
    // A list that names itself ends in an error.
    std::fs::write(&list, format!("INPUT({})\n", list.display())).unwrap();
    let options = options_from(&argv, &dir.join("loop.exe"));
    let error = qld_link(&options, &PeOptions::from_link_options(&options)).unwrap_err();
    assert!(error.contains("nested too deeply"), "{error}");
}

/// What a script gets wrong is reported with its place, and what PE output
/// does not support is refused by name.
#[test]
fn script_errors_and_refusals() {
    let dir = scratch("script-errors");
    let source = "int d = 1; extern int other; int start(void) { return d; }";
    let Some(object) = compile(&dir, "a", source, &[]) else {
        return;
    };
    let text_section = ".text __image_base__ + 0x1000 : { *(.text) }";
    for (name, script, message) in [
        (
            "assert",
            format!("SECTIONS {{ {text_section} ASSERT(0, \"no good\") }}"),
            "assert.ld:1:",
        ),
        (
            "undefined",
            format!("SECTIONS {{ {text_section} x = nowhere; }}"),
            "undefined symbol `nowhere' referenced in expression",
        ),
        (
            "below",
            "SECTIONS { .text : { *(.text) } }".to_owned(),
            "outside the image",
        ),
        (
            "unaligned",
            "SECTIONS { .text __image_base__ + 0x1010 : { *(.text) } }".to_owned(),
            "not a multiple of the section alignment",
        ),
        (
            "headers",
            "SECTIONS { .text __image_base__ : { *(.text) } }".to_owned(),
            "overlaps the headers",
        ),
        (
            "overlap",
            format!("SECTIONS {{ {text_section} .data ADDR(.text) : {{ *(.data) }} }}"),
            "overlaps section `.text'",
        ),
        (
            "backwards",
            "SECTIONS { .text __image_base__ + 0x1000 : { *(.text) . = 1; } }".to_owned(),
            "cannot move location counter backwards",
        ),
        (
            "unsettled",
            format!(
                "SECTIONS {{ {text_section} .data ALIGN(0x1000) : \
                 {{ *(.data) . = . + (SIZEOF(.data) < 0x100000 ? SIZEOF(.data) : 0) + 1; }} }}"
            ),
            "do not settle",
        ),
        (
            "memory",
            format!("MEMORY {{ r : ORIGIN = 0, LENGTH = 1 }} SECTIONS {{ {text_section} }}"),
            "memory.ld:1: MEMORY in a linker script for PE/COFF",
        ),
        (
            "phdrs",
            format!("PHDRS {{ t PT_LOAD; }} SECTIONS {{ {text_section} }}"),
            "PHDRS in a linker script for PE/COFF",
        ),
        (
            "at",
            "SECTIONS { .text __image_base__ + 0x1000 : AT(0) { *(.text) } }".to_owned(),
            "AT (a load address)",
        ),
        (
            "overlay",
            format!("SECTIONS {{ {text_section} OVERLAY : {{ .a {{ *(.a) }} }} }}"),
            "OVERLAY",
        ),
        (
            "version",
            format!("VERSION {{ V {{ global: *; }}; }} SECTIONS {{ {text_section} }}"),
            "VERSION",
        ),
        (
            "nocrossrefs",
            format!("NOCROSSREFS(.text .data) SECTIONS {{ {text_section} }}"),
            "NOCROSSREFS",
        ),
    ] {
        let (_, result) = script_link(&dir, name, &script, &["-e", "start", &object]);
        let error = result.expect_err(name);
        assert!(error.contains(message), "{name}: {error}");
        assert!(!dir.join(format!("{name}.exe")).exists(), "{name}");
    }
}

/// References into discarded sections are 0, with a warning except from
/// unwind and debugging information; sections with a gap between them,
/// which GNU `ld` writes too, get a warning.
#[test]
fn script_warnings() {
    let dir = scratch("script-warnings");
    let source = "static int __attribute__((section(\".gone\"))) gone = 1;\n\
                  int *start(void) { return &gone; }";
    let Some(object) = compile(&dir, "a", source, &[]) else {
        return;
    };
    let (_, result) = script_link(
        &dir,
        "gap",
        "SECTIONS { .text __image_base__ + 0x1000 : { *(.text) }\n\
         .xdata __image_base__ + 0x9000 : { *(.xdata) } /DISCARD/ : { *(.gone) } }",
        &["-e", "start", &object],
    );
    let warnings = result.unwrap_or_else(|error| panic!("{error}"));
    assert!(
        warnings.contains("reference to section `.gone' of"),
        "{warnings}"
    );
    assert!(warnings.contains("gap of 0x7000 bytes"), "{warnings}");
}

/// `-Ttext` and `--section-start` place the sections of the built-in
/// layout, and the rest follows.
#[test]
fn section_start_options() {
    let dir = scratch("section-start");
    let source = "int d = 1; int start(void) { return d; }";
    let Some(object) = compile(&dir, "a", source, &[]) else {
        return;
    };
    let argv: Vec<String> = ["-e", "start", "-Ttext", "0x140003000", &object]
        .iter()
        .map(|&word| word.to_owned())
        .collect();
    let output = dir.join("ttext.exe");
    let options = options_from(&argv, &output);
    let warnings = qld_link(&options, &PeOptions::from_link_options(&options))
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(warnings.contains("gap of 0x2000 bytes"), "{warnings}");
    let table = section_table(&output);
    assert_eq!((table[0].0.as_str(), table[0].1), (".text", 0x3000));
    assert_eq!((table[1].0.as_str(), table[1].1), (".data", 0x4000));
}

/// A DLL whose script merges the generated and import sections into
/// `.rdata`: the data directories follow them.
#[test]
fn script_merges_generated_sections() {
    let dir = scratch("script-merge");
    let source = r#"
__declspec(dllimport) void __stdcall Sleep(unsigned long);
int value = 4;
int *address = &value;
__declspec(dllexport) int exported(void) { Sleep(1); return *address; }
"#;
    let Some(object) = compile(&dir, "a", source, &[]) else {
        return;
    };
    let Some(library) = run(&mingw("gcc"), &["-print-file-name=libkernel32.a"], &dir) else {
        return;
    };
    let library = String::from_utf8_lossy(&library.stdout).trim().to_owned();
    let script = "SECTIONS {\n\
        .text __image_base__ + 0x1000 : { *(.text*) }\n\
        .rdata ALIGN(0x1000) : { *(.rdata*) *(.xdata) *(.edata)\n\
          SORT(*)(.idata$2) SORT(*)(.idata$3) LONG(0) LONG(0) LONG(0) LONG(0) LONG(0)\n\
          . = ALIGN(8); SORT(*)(.idata$4) SORT(*)(.idata$5) SORT(*)(.idata$6)\n\
          SORT(*)(.idata$7) . = ALIGN(4); *(.reloc) }\n\
        .data ALIGN(0x1000) : { *(.data*) *(.bss*) } }";
    let (output, result) = script_link(
        &dir,
        "merge",
        script,
        &["--shared", "-e", "exported", &object, &library],
    );
    if let Err(error) = result {
        panic!("{error}");
    }
    let names: Vec<String> = section_table(&output).into_iter().map(|s| s.0).collect();
    assert_eq!(names, [".text", ".rdata", ".pdata", ".data"]);
    let read = |args: &[&str]| readobj(&dir, "merge.exe", args);
    let (Some(imports), Some(exports), Some(relocs)) = (
        read(&["--coff-imports"]),
        read(&["--coff-exports"]),
        read(&["--coff-basereloc"]),
    ) else {
        return;
    };
    assert!(imports.contains("Sleep"), "{imports}");
    assert!(exports.contains("exported"), "{exports}");
    assert!(relocs.contains("DIR64"), "{relocs}");
}

/// GNU `ld`'s `i386pe` script gives the built-in PE32 layout.
#[test]
fn i386_default_script_gives_the_built_in_layout() {
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let Some(script) = gnu_default_script("i386pe") else {
        return;
    };
    let dir = scratch("i386-default-script");
    let Some(object) = compile_via(&gcc, &dir, "hello", HELLO, &[]) else {
        return;
    };
    let args = [object.as_str(), "-o", "gnu.exe", "-fno-lto"];
    let Some(mut argv) = link_argv_via(&gcc, &dir, &args) else {
        return;
    };
    argv.push("-s".into());
    let path = dir.join("default.ld");
    std::fs::write(&path, script).unwrap();
    let mut images = Vec::new();
    for name in ["plain.exe", "scripted.exe"] {
        if name == "scripted.exe" {
            argv.push("-T".into());
            argv.push(path.to_str().unwrap().to_owned());
        }
        let options = options_for(&argv, &dir.join(name), i386_target());
        if let Err(error) = qld_link(&options, &PeOptions::from_link_options(&options)) {
            panic!("qld failed to link {name}:\n{error}");
        }
        images.push(std::fs::read(dir.join(name)).unwrap());
    }
    let names = |name: &str| -> Vec<String> {
        section_table(&dir.join(name))
            .into_iter()
            .map(|section| section.0)
            .collect()
    };
    assert_eq!(names("plain.exe"), names("scripted.exe"));
    if gnu_script_is_ours() {
        assert!(images[0] == images[1]);
    }
}

/// Runs a linked image and checks what it prints. On Windows it must run;
/// elsewhere Wine runs a 64-bit one, where there is a Wine.
fn check_output(dir: &Path, file: &str, is_64: bool, expected: &[&str]) {
    let path = dir.join(file);
    let mut command = if cfg!(windows) {
        Command::new(&path)
    } else {
        let wine = Command::new("wine")
            .arg("--version")
            .env("WINEDEBUG", "-all")
            .output();
        if !is_64 || !wine.is_ok_and(|output| output.status.success()) {
            println!("SKIPPED: {file} was linked but not run: there is no Wine for it");
            return;
        }
        let mut command = Command::new("wine");
        command.arg(&path).env("WINEDEBUG", "-all");
        command
    };
    let output = command.current_dir(dir).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    assert_eq!(lines, expected, "{file}: {output:?}");
    assert!(output.status.success(), "{file}: {output:?}");
}

/// The sections `--print-gc-sections` names, in a line of any linker, for
/// input file `object`.
fn removed_sections(messages: &str, object: &str) -> Vec<String> {
    let mut names: Vec<String> = messages
        .lines()
        .filter(|line| line.contains(object))
        .filter_map(|line| line.split_once("removing unused section '"))
        .filter_map(|(_, rest)| Some(rest.split_once('\'')?.0.to_owned()))
        .collect();
    names.sort();
    names
}

/// Checks that every entry of the exception table is in order, and
/// describes code with unwind data that is there.
fn check_pdata(path: &Path) {
    let sections = section_table(path);
    // (name, characteristics..) of the tables: the header fields themselves.
    let image = std::fs::read(path).unwrap();
    let word = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let header = word(0x3c) as usize;
    let optional = usize::from(u16::from_le_bytes(
        image[header + 20..header + 22].try_into().unwrap(),
    ));
    let place = |name: &str| {
        let index = sections.iter().position(|section| section.0 == name)?;
        let at = header + 24 + optional + index * 40;
        Some((word(at + 12), word(at + 12) + word(at + 8)))
    };
    let (Some(text), Some(xdata)) = (place(".text"), place(".xdata")) else {
        panic!("{sections:?}");
    };
    let table = section_bytes(path, ".pdata");
    let (records, rest) = table.as_chunks::<12>();
    assert!(rest.is_empty() && !records.is_empty());
    let mut previous = 0;
    for record in records {
        let field = |at: usize| u32::from_le_bytes(record[at..at + 4].try_into().unwrap());
        let (begin, end, unwind) = (field(0), field(4), field(8));
        // `begin == end`: GCC 16's libraries describe an empty function.
        assert!(begin >= previous, "{begin:#x} after {previous:#x}");
        assert!(
            text.0 <= begin && begin <= end && end <= text.1,
            "{begin:#x}"
        );
        assert!(xdata.0 <= unwind && unwind < xdata.1, "{unwind:#x}");
        previous = end;
    }
}

const GC_SOURCE: &str = r#"
#include <stdio.h>
__thread volatile int counter = 5;
int unused_data = 3;
int unused_bss;
const char unused_rodata[] = "nobody reads this";
volatile int used_data = 4;
int unused_leaf(void) { return unused_data + unused_bss + unused_rodata[1]; }
int unused_root(void) { puts("never"); return unused_leaf(); }
static void __attribute__((constructor)) starts(void) { puts("constructor"); }
static void __attribute__((destructor)) ends(void) { puts("destructor"); }
extern const int *const list_start[], *const list_end[];
static const int listed = 8;
__attribute__((section("list$a"))) const int *const list_start[1] = { 0 };
__attribute__((section("list$m"), used)) static const int *const item = &listed;
__attribute__((section("list$z"))) const int *const list_end[1] = { 0 };
int main(void) {
    const int *const *volatile start = list_start, *const *volatile end = list_end;
    int sum = 0;
    for (const int *const *at = start; at != end; at++)
        if (*at) sum += **at;
    counter += used_data;
    printf("%d %d\n", counter, sum);
    fflush(stdout);
    return 0;
}
"#;

/// `--gc-sections`: what nothing refers to goes, with its unwind data and
/// symbols, and what the runtime finds by its place stays: constructors,
/// thread-local data and lists in sections of their own.
///
/// This runs the image on Windows, or with Wine.
#[test]
fn gc_sections_drops_what_nothing_needs() {
    if tool(&mingw("gcc")).is_none() {
        skip(&format!("{} not found", mingw("gcc")));
        return;
    }
    let dir = scratch("gc-sections");
    let flags = ["-O1", "-ffunction-sections", "-fdata-sections"];
    let Some(object) = compile(&dir, "gc", GC_SOURCE, &flags) else {
        return;
    };
    let arguments = |output: &'static str| {
        [
            object.clone(),
            "-o".to_owned(),
            output.to_owned(),
            "-fno-lto".to_owned(),
            "-static".to_owned(),
            "-Wl,--gc-sections,--print-gc-sections".to_owned(),
        ]
    };
    let words = arguments("gnu.exe");
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let argv = link_argv(&dir, &words).expect("the compiler's link line");
    let options = options_from(&argv, &dir.join("qld.exe"));
    assert!(options.gc_sections && options.print_gc_sections);
    let pe = PeOptions::from_link_options(&options);
    let messages = qld_link(&options, &pe).unwrap_or_else(|error| panic!("{error}"));
    let removed = removed_sections(&messages, "gc.o");
    for name in ["unused_leaf", "unused_root"] {
        for prefix in [".text", ".pdata", ".xdata"] {
            let section = format!("{prefix}${name}");
            assert!(removed.contains(&section), "{section}: {messages}");
        }
    }
    for name in ["unused_data", "unused_bss", "unused_rodata"] {
        assert!(
            removed.iter().any(|section| section.ends_with(name)),
            "{name}: {messages}"
        );
    }
    for name in ["main", "starts", "ends", "used_data", "list", ".ctors"] {
        let kept = |section: &String| {
            section.starts_with(name) || section.split_once('$').is_some_and(|(_, s)| s == name)
        };
        assert!(!removed.iter().any(kept), "{name}: {messages}");
    }
    check_pdata(&dir.join("qld.exe"));
    let expected = ["constructor", "9 8", "destructor"];
    check_output(&dir, "qld.exe", true, &expected);
    if let Some(symbols) = defined_symbols(&dir, "qld.exe") {
        assert!(symbols.iter().any(|name| name == "used_data"));
        assert!(
            !symbols.iter().any(|name| name.starts_with("unused_")),
            "{symbols:?}"
        );
    }

    // Without the option everything is there, whatever comes before it.
    let mut whole = options.clone();
    whole.gc_sections = false;
    whole.output = Some(dir.join("whole.exe"));
    let messages = qld_link(&whole, &pe).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(removed_sections(&messages, "gc.o"), [""; 0]);
    if let Some(symbols) = defined_symbols(&dir, "whole.exe") {
        assert!(symbols.iter().any(|name| name == "unused_leaf"));
    }

    // GNU ld removes less, as every function is in `.pdata`, but what it
    // removes goes here too. It drops the program's own lists as well,
    // which it finds no reference to.
    let gnu = Command::new(mingw("gcc"))
        .args(&words)
        .current_dir(&dir)
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(gnu.status.success(), "{gnu:?}");
    let theirs = removed_sections(&String::from_utf8_lossy(&gnu.stderr), "gc.o");
    assert!(!theirs.is_empty(), "{gnu:?}");
    let own = |name: &&String| name.starts_with("list$") || name.ends_with("$listed");
    for section in theirs.iter().filter(|name| !own(name)) {
        assert!(removed.contains(section), "GNU ld removes {section}");
    }
}

const GC_CXX: &str = r#"
#include <stdio.h>
#include <stdexcept>
int unused_thrower(int x) { if (x) throw 5; return 1; }
int unused_catcher(int x) { try { return unused_thrower(x); } catch (int) { return 2; } }
template <class T> T unused_template(T a) { if (a > 3) throw a; return a; }
int unused_user() { return unused_template(4); }
template <class T> T used_template(T a) {
    if (a > 3) throw std::runtime_error("boom");
    return a;
}
struct Scope { ~Scope() { puts("unwound"); } };
__attribute__((noinline)) int thrower(int a) { Scope scope; return used_template(a); }
struct Global { Global() { puts("global"); } } global;
int main() {
    try { thrower(7); } catch (std::exception &error) { puts(error.what()); }
    fflush(stdout);
    return 0;
}
"#;

/// C++ exceptions after `--gc-sections`: the unwind data of the functions
/// that stay, their personality and the type information.
///
/// This runs the images on Windows, or the 64-bit one with Wine.
#[test]
fn gc_sections_keeps_unwind_data() {
    for (gxx, target, is_64) in [
        (mingw("g++"), pe_target(), true),
        (mingw32("g++"), i386_target(), false),
    ] {
        if tool(&gxx).is_none() {
            skip(&format!("{gxx} not found"));
            continue;
        }
        let dir = scratch(if is_64 { "gc-cxx" } else { "gc-cxx-i386" });
        std::fs::write(dir.join("gc.cpp"), GC_CXX).unwrap();
        let compile = [
            "-c",
            "-O1",
            "-fno-lto",
            "-ffunction-sections",
            "-fdata-sections",
            "gc.cpp",
            "-o",
            "gc.o",
        ];
        if run(&gxx, &compile, &dir).is_none() {
            continue;
        }
        let object = dir.join("gc.o").to_str().unwrap().to_owned();
        let link = [
            &object,
            "-o",
            "gnu.exe",
            "-fno-lto",
            "-static",
            "-Wl,--gc-sections,--print-gc-sections",
        ];
        let argv = link_argv_via(&gxx, &dir, &link).expect("the compiler's link line");
        let options = options_for(&argv, &dir.join("qld.exe"), target);
        let pe = PeOptions::from_link_options(&options);
        let messages = qld_link(&options, &pe).unwrap_or_else(|error| panic!("{error}"));
        let removed = removed_sections(&messages, "gc.o");
        for name in ["unused_thrower", "unused_catcher", "unused_user"] {
            let dropped = |section: &String| section.starts_with(".text") && section.contains(name);
            assert!(removed.iter().any(dropped), "{name}: {messages}");
        }
        if is_64 {
            check_pdata(&dir.join("qld.exe"));
        }
        check_output(&dir, "qld.exe", is_64, &["global", "unwound", "boom"]);
    }
}

const GC_LIBRARY: &str = r#"
#include <windows.h>
static int hidden = 3;
int unused_function(int x) { return x * (int)GetTickCount(); }
__declspec(dllexport) int exported_function(int x) { return x + hidden; }
__declspec(dllexport) int exported_data = 11;
BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved) {
    hidden += reason == DLL_PROCESS_ATTACH;
    return TRUE;
}
"#;

const GC_CLIENT: &str = r#"
#include <stdio.h>
__declspec(dllimport) int exported_function(int);
extern int exported_data;
int unused_client(void) { return exported_data + 1; }
int main(void) {
    printf("%d %d\n", exported_function(1), exported_data);
    fflush(stdout);
    return 0;
}
"#;

/// The exports of a DLL are what `--gc-sections` starts from, and its user
/// reaches its data through runtime pseudo-relocations, of which code that
/// is dropped leaves none.
///
/// This runs the client on Windows, or with Wine.
#[test]
fn gc_sections_in_a_dll_and_its_user() {
    for (gcc, target, is_64) in [
        (mingw("gcc"), pe_target(), true),
        (mingw32("gcc"), i386_target(), false),
    ] {
        if tool(&gcc).is_none() {
            skip(&format!("{gcc} not found"));
            continue;
        }
        let dir = scratch(if is_64 { "gc-dll" } else { "gc-dll-i386" });
        let flags = ["-O1", "-ffunction-sections", "-fdata-sections"];
        let (Some(library), Some(client)) = (
            compile_via(&gcc, &dir, "library", GC_LIBRARY, &flags),
            compile_via(&gcc, &dir, "client", GC_CLIENT, &flags),
        ) else {
            continue;
        };
        let implib = dir.join("libsample.dll.a").to_str().unwrap().to_owned();
        let link = |words: &[&str], output: &str| {
            let mut full = words.to_vec();
            let gc = "-Wl,--gc-sections,--print-gc-sections";
            full.extend(["-o", output, "-fno-lto", "-static", gc]);
            let argv = link_argv_via(&gcc, &dir, &full).expect("the compiler's link line");
            let options = options_for(&argv, &dir.join(output), target);
            let mut pe = PeOptions::from_link_options(&options);
            if pe.dll {
                pe.out_implib = Some(implib.clone().into());
            }
            qld_link(&options, &pe).unwrap_or_else(|error| panic!("{output}: {error}"))
        };
        let messages = link(&["-shared", &library], "sample.dll");
        let removed = removed_sections(&messages, "library.o");
        assert!(
            removed.iter().any(|name| name.ends_with("unused_function")),
            "{messages}"
        );
        assert!(!removed.iter().any(|name| name.contains("exported_")));
        if let Some(exports) = export_names(&dir, "sample.dll") {
            assert_eq!(exports, ["exported_data", "exported_function"]);
        }

        let messages = link(&[&client, &implib], "client.exe");
        let removed = removed_sections(&messages, "client.o");
        assert!(
            removed.iter().any(|name| name.ends_with("unused_client")),
            "{messages}"
        );
        check_output(&dir, "client.exe", is_64, &["5 11"]);
        // The list is the three words of its header and one entry of three
        // for the reference that is left.
        let Some(nm) = run("llvm-nm", &["client.exe"], &dir) else {
            continue;
        };
        let nm = String::from_utf8_lossy(&nm.stdout).into_owned();
        let bound = |name: &str| {
            let underscore = if is_64 { "" } else { "_" };
            let name = format!(" {underscore}{name}");
            let line = nm.lines().find(|line| line.trim_end().ends_with(&name));
            let value = line.and_then(|line| line.split_whitespace().next());
            u64::from_str_radix(value.unwrap_or_else(|| panic!("{name}: {nm}")), 16).unwrap()
        };
        let start = bound("__RUNTIME_PSEUDO_RELOC_LIST__");
        assert_eq!(bound("__RUNTIME_PSEUDO_RELOC_LIST_END__") - start, 24);
    }
}

/// `--gc-sections` with a script: `KEEP` makes roots, other sections the
/// script names may go, and unwind data follows its code even in `KEEP`.
#[test]
fn gc_sections_with_a_script() {
    let dir = scratch("gc-script");
    let source = r#"
__attribute__((section("keep"))) int kept = 1;
__attribute__((section("place"))) int placed = 2;
__attribute__((section("orphan"))) int orphaned = 3;
int read_by_script = 4;
int unused = 5;
int helper(void) { return 6; }
__attribute__((section("keep$f"))) int (*pointer)(void) = helper;
int unused_function(void) { return unused; }
int start(void) { return 0; }
"#;
    let flags = [
        "-O1",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-ident",
    ];
    let Some(object) = compile(&dir, "a", source, &flags) else {
        return;
    };
    let text = r#"
ENTRY(start)
SECTIONS {
  .text __image_base__ + __section_alignment__ : { *(.text .text$*) }
  .data ALIGN(__section_alignment__) : {
    KEEP(*(keep keep$*)) *(place) *(.data .data$*) *(.bss)
    LONG(read_by_script - __image_base__)
  }
  .pdata ALIGN(__section_alignment__) : { KEEP(*(.pdata*)) }
  .xdata ALIGN(__section_alignment__) : { KEEP(*(.xdata*)) }
}
"#;
    let gc = ["--gc-sections", "--print-gc-sections"];
    let (path, result) = script_link(&dir, "gc", text, &[&object, gc[0], gc[1]]);
    let messages = result.unwrap_or_else(|error| panic!("{error}"));
    let removed = removed_sections(&messages, "a.o");
    let mut expected = [
        ".data$unused",
        ".pdata$unused_function",
        ".text$unused_function",
        ".xdata$unused_function",
        "place",
    ];
    expected.sort_unstable();
    assert_eq!(removed, expected, "{messages}");
    check_pdata(&path);

    // The built-in layout as a script, which `--section-start` makes of it.
    let output = dir.join("start.exe");
    let argv = [
        &object,
        "-e",
        "start",
        "--section-start",
        ".text=0x140001000",
        gc[0],
        gc[1],
    ]
    .map(str::to_owned);
    let options = options_from(&argv, &output);
    let pe = PeOptions::from_link_options(&options);
    let messages = qld_link(&options, &pe).unwrap_or_else(|error| panic!("{error}"));
    let removed = removed_sections(&messages, "a.o");
    // Nothing reads the variable now, but `place` is a name nobody gave a
    // meaning, and stays.
    let expected = [
        ".data$read_by_script",
        ".data$unused",
        ".pdata$unused_function",
        ".text$unused_function",
        ".xdata$unused_function",
    ];
    assert_eq!(removed, expected, "{messages}");
    check_pdata(&output);

    // An executable with no entry point starts at the first code there is,
    // so all of it stays.
    let argv = [&object, "-e", "missing", gc[0], gc[1]].map(str::to_owned);
    let options = options_from(&argv, &dir.join("missing.exe"));
    let pe = PeOptions::from_link_options(&options);
    let error = qld_link(&options, &pe).unwrap_err();
    assert!(error.contains("undefined symbol: missing"), "{error}");
}

/// DWARF call frame information on i386: one section describes every
/// function of an object. The entries of those that are dropped get a null
/// address, which the unwinder skips, and need nothing else.
#[test]
fn gc_sections_neutralizes_call_frame_information() {
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let dir = scratch("gc-eh-frame");
    let source = r#"
    .section .text$start,"x"
    .globl _start
_start:
    ret
    .section .text$unused,"x"
    .globl _unused
_unused:
    ret
    .section .text$handler,"x"
_personality:
    ret
    .section .rdata$unused_lsda,"dr"
_lsda:
    .long _other
    .section .rdata$other,"dr"
_other:
    .long 0
    .section .eh_frame,"dr"
    .long 20, 0
    .byte 1
    .ascii "zP\0"
    .byte 1, 0x7c, 8, 5, 0
    .long _personality
    .byte 0, 0, 0
    .long 16, 28
    .long _start, 1
    .long 0
    .long 16, 48
    .long _unused, 1
    .long _lsda
"#;
    std::fs::write(dir.join("frames.s"), source).unwrap();
    if run(&gcc, &["-c", "frames.s", "-o", "frames.o"], &dir).is_none() {
        return;
    }
    let object = dir.join("frames.o").to_str().unwrap().to_owned();
    for gc in [false, true] {
        let output = dir.join(if gc { "gc.exe" } else { "whole.exe" });
        let mut argv = vec![object.clone(), "-e".to_owned(), "_start".to_owned()];
        if gc {
            argv.extend(["--gc-sections", "--print-gc-sections"].map(str::to_owned));
        }
        let options = options_for(&argv, &output, i386_target());
        let pe = PeOptions::from_link_options(&options);
        let messages = qld_link(&options, &pe).unwrap_or_else(|error| panic!("{error}"));
        let frames = section_bytes(&output, ".eh_fram");
        let word = |at: usize| u32::from_le_bytes(frames[at..at + 4].try_into().unwrap());
        assert_ne!(word(17), 0, "the personality");
        assert_ne!(word(32), 0, "the function that is used");
        assert_eq!(word(52) == 0, gc, "the function that is not");
        // One base relocation for each address: the personality, and those
        // of the functions, and the other function's data and its data's.
        let relocations = section_bytes(&output, ".reloc");
        let mut blocks = &relocations[..];
        let mut count = 0;
        while let Some((header, _)) = blocks.split_first_chunk::<8>() {
            let size = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
            let (block, rest) = blocks.split_at(size);
            let entries = block[8..].as_chunks::<2>().0;
            count += entries.iter().filter(|entry| entry[1] >> 4 == 3).count();
            blocks = rest;
        }
        assert_eq!(count, if gc { 2 } else { 5 }, "{relocations:x?}");
        let removed = removed_sections(&messages, "frames.o");
        if gc {
            assert_eq!(
                removed,
                [".rdata$other", ".rdata$unused_lsda", ".text$unused"]
            );
        } else {
            assert_eq!(removed, [""; 0]);
        }
    }
}

const SYMBOL_OPTIONS: &str = r#"
#include <stdio.h>
#include <stdlib.h>
int plain(int x) { return x + 1; }
int data[3] = { 7, 8, 9 };
extern int alias(int);
extern int data_alias[];
int calls;
void *__real_malloc(size_t);
void *__wrap_malloc(size_t size) { calls++; return __real_malloc(size); }
int __real_puts(const char *);
int __wrap_puts(const char *text) { printf("[%s] ", text); return __real_puts(text); }
int main(void) {
    int before = calls;
    void *volatile block = malloc(3);
    printf("%d %d %d\n", alias(1), data_alias[0], calls - before);
    puts("wrapped");
    fflush(stdout);
    return block == NULL;
}
"#;

/// `--defsym` and `--wrap`, alone and with `--gc-sections`, as GNU ld does
/// them.
///
/// This runs the images on Windows, or the 64-bit ones with Wine.
#[test]
fn defsym_and_wrap() {
    for (gcc, target, is_64) in [
        (mingw("gcc"), pe_target(), true),
        (mingw32("gcc"), i386_target(), false),
    ] {
        if tool(&gcc).is_none() {
            skip(&format!("{gcc} not found"));
            continue;
        }
        let dir = scratch(if is_64 { "defsym" } else { "defsym-i386" });
        let flags = ["-O1", "-fno-builtin", "-ffunction-sections"];
        let Some(object) = compile_via(&gcc, &dir, "a", SYMBOL_OPTIONS, &flags) else {
            continue;
        };
        let u = if is_64 { "" } else { "_" };
        let symbols = format!(
            "-Wl,--defsym={u}alias={u}plain,--defsym={u}data_alias={u}data,\
             --defsym={u}number=0x1230+4,--wrap=malloc,--wrap=puts"
        );
        for gc in [false, true] {
            let output = if gc { "gc.exe" } else { "qld.exe" };
            let mut words = vec![&*object, "-o", output, "-fno-lto", "-static", &symbols];
            if gc {
                words.push("-Wl,--gc-sections");
            }
            let argv = link_argv_via(&gcc, &dir, &words).expect("the compiler's link line");
            let options = options_for(&argv, &dir.join(output), target);
            let pe = PeOptions::from_link_options(&options);
            qld_link(&options, &pe).unwrap_or_else(|error| panic!("{output}: {error}"));
            check_output(&dir, output, is_64, &["2 7 1", "[wrapped] wrapped"]);
        }
        let words = [&*object, "-o", "gnu.exe", "-fno-lto", "-static", &symbols];
        let gnu = Command::new(&gcc)
            .args(words)
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(gnu.status.success(), "{gnu:?}");
        for image in ["qld.exe", "gc.exe", "gnu.exe"] {
            let Some(nm) = run("llvm-nm", &[image], &dir) else {
                continue;
            };
            let nm = String::from_utf8_lossy(&nm.stdout).into_owned();
            let value = |name: &str| {
                let name = format!("{u}{name}");
                nm.lines()
                    .map(|line| line.split_whitespace().collect::<Vec<_>>())
                    .find(|words| words.len() == 3 && words[2] == name)
                    .map_or_else(
                        || panic!("{image} has no {name}: {nm}"),
                        |words| u64::from_str_radix(words[0], 16).unwrap(),
                    )
            };
            assert_eq!(value("alias"), value("plain"), "{image}");
            assert_eq!(value("data_alias"), value("data"), "{image}");
            assert_eq!(value("number"), 0x1234, "{image}");
        }
    }
}

/// `--wrap` leaves alone what an object defines and uses itself, and
/// explicit imports, as GNU ld does: the same functions are called.
#[test]
fn wrap_is_for_undefined_references() {
    let dir = scratch("wrap-scope");
    let source = r#"
int outside(int);
__declspec(dllimport) int imported(int);
int inside(int x) { return x; }
int __wrap_inside(int x) { return x + 10; }
int __wrap_outside(int x) { return x + 20; }
int __wrap_imported(int x) { return x + 30; }
int start(void) { return inside(1) + outside(2) + imported(3); }
"#;
    let library = "__declspec(dllexport) int imported(int x) { return x; }\n";
    let flags = ["-O1", "-fno-inline", "-fno-ipa-cp", "-fno-ipa-icf"];
    let (Some(object), Some(other), Some(dll)) = (
        compile(&dir, "a", source, &flags),
        compile(&dir, "b", "int outside(int x) { return x; }\n", &flags),
        compile(&dir, "c", library, &flags),
    ) else {
        return;
    };
    let ld = mingw("ld");
    if tool(&ld).is_none() {
        skip(&format!("{ld} not found"));
        return;
    }
    let dll = ["-shared", "-e", "0", &dll, "-o", "c.dll"];
    assert!(run(&ld, &dll, &dir).is_some(), "cannot link the DLL");
    let dll = dir.join("c.dll").to_str().unwrap().to_owned();
    let wraps = ["inside", "outside", "imported"].map(|name| format!("--wrap={name}"));
    let mut words = vec!["-e", "start", &object, &other, &dll];
    words.extend(wraps.iter().map(String::as_str));
    let argv: Vec<String> = words.iter().map(|&word| word.to_owned()).collect();
    let options = options_from(&argv, &dir.join("qld.exe"));
    let pe = PeOptions::from_link_options(&options);
    qld_link(&options, &pe).unwrap_or_else(|error| panic!("{error}"));
    words.extend(["-o", "gnu.exe"]);
    assert!(run(&ld, &words, &dir).is_some(), "GNU ld cannot link it");
    let calls = |image: &str| {
        let options = ["-d", "--no-show-raw-insn", "--disassemble-symbols=start"];
        let text = run("llvm-objdump", &[&options[..], &[image]].concat(), &dir)?;
        let text = String::from_utf8_lossy(&text.stdout).into_owned();
        let calls = text
            .lines()
            .filter(|line| line.contains("call"))
            .map(|line| match line.rsplit_once('<') {
                Some((_, name)) if !line.contains("rip") => name.trim_end().to_owned(),
                _ => "through the import table".to_owned(),
            })
            .collect::<Vec<_>>();
        Some(calls)
    };
    let expected = ["inside>", "__wrap_outside>", "through the import table"];
    for image in ["qld.exe", "gnu.exe"] {
        if let Some(calls) = calls(image) {
            assert_eq!(calls, expected, "{image}");
        }
    }
}

/// `PRIVATE` exports are in the DLL and not in its import library, and a
/// number is an entry point, 0 meaning none.
#[test]
fn private_exports_and_numeric_entry_points() {
    let dir = scratch("private-exports");
    let source = "int first(void) { return 1; }\nint second(void) { return 2; }\n";
    let Some(object) = compile(&dir, "a", source, &["-O1"]) else {
        return;
    };
    let def = dir.join("a.def");
    std::fs::write(&def, "EXPORTS\n  first PRIVATE\n  second\n").unwrap();
    let ld = mingw("ld");
    let gnu = tool(&ld).is_some();
    if !gnu {
        skip(&format!("{ld} not found"));
    }
    let def = def.to_str().unwrap();
    let words = |stem: &str, entry: &str| {
        let implib = format!("lib{stem}.a");
        let implib = dir.join(implib).to_str().unwrap().to_owned();
        [
            "-shared",
            "-e",
            entry,
            def,
            &object,
            "--out-implib",
            &implib,
        ]
        .map(str::to_owned)
    };
    let entry_point = |file: &str| {
        let headers = readobj(&dir, file, &["--file-headers"])?;
        let field = header_field(&headers, "AddressOfEntryPoint");
        Some(field.expect("an entry point").to_owned())
    };
    for entry in ["0", "0x1C0001000"] {
        let mut argv = words("qld", entry).to_vec();
        argv.push("--image-base=0x1C0000000".to_owned());
        let options = options_from(&argv, &dir.join("qld.dll"));
        let pe = PeOptions::from_link_options(&options);
        qld_link(&options, &pe).unwrap_or_else(|error| panic!("{error}"));
        let expected = if entry == "0" { "0x0" } else { "0x1000" };
        if let Some(found) = entry_point("qld.dll") {
            assert_eq!(found, expected, "qld");
        }
        let mut stems = vec!["qld"];
        if gnu {
            let mut argv = words("gnu", entry).to_vec();
            argv.extend(["--image-base=0x1C0000000", "-o", "gnu.dll"].map(str::to_owned));
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            assert!(run(&ld, &argv, &dir).is_some(), "GNU ld cannot link it");
            if let Some(found) = entry_point("gnu.dll") {
                assert_eq!(found, expected, "gnu");
            }
            stems.push("gnu");
        }
        for stem in stems {
            if let Some(exports) = export_names(&dir, &format!("{stem}.dll")) {
                assert_eq!(exports, ["first", "second"], "{stem}");
            }
            if let Some(library) = implib_symbols(&dir, &format!("lib{stem}.a")) {
                assert_eq!(library, ["__imp_second", "second"], "{stem}");
            }
        }
    }
}

/// `--appcontainer`, and the negative forms of what qld does not do.
#[test]
fn appcontainer_and_options_without_effect() {
    let dir = scratch("appcontainer");
    let Some(object) = compile(&dir, "a", "int start(void) { return 0; }\n", &["-O1"]) else {
        return;
    };
    for (option, set) in [
        ("--appcontainer", true),
        ("--no-guard-cf", false),
        ("--no-guard-longjmp", false),
        ("--support-old-code", false),
        ("--enable-extra-pep-debug", false),
    ] {
        let argv = [&object, "-e", "start", option].map(str::to_owned);
        let options = options_from(&argv, &dir.join("a.exe"));
        let pe = PeOptions::from_link_options(&options);
        qld_link(&options, &pe).unwrap_or_else(|error| panic!("{option}: {error}"));
        let Some(headers) = readobj(&dir, "a.exe", &["--file-headers"]) else {
            return;
        };
        let flag = "IMAGE_DLL_CHARACTERISTICS_APPCONTAINER";
        assert_eq!(headers.contains(flag), set, "{option}: {headers}");
    }
}

const OVERRIDING: &str = r#"
#include <stdio.h>
#ifdef __i386__
#define IMPORT(name) __asm__("__imp__" #name)
#else
#define IMPORT(name) __asm__("__imp_" #name)
#endif
#ifdef DEFINES
int f(void) { return 1; }
int data = 2;
#else
int f(void);
extern int data;
#endif
#ifdef EXTRACTS
int other(void);
#else
static int other(void) { return 0; }
#endif
extern int (*import_f)(void) IMPORT(f);
extern int *import_data IMPORT(data);
int main(void) {
    int own = f(), theirs = import_f();
#ifndef FUNCTIONS
    printf("%d %d ", data, *import_data);
#endif
    printf("%d %d %d\n", own, theirs, other());
    fflush(stdout);
    return 0;
}
"#;

/// What a DLL given directly exports is the last choice for a symbol, as
/// with GNU ld: an object or an archive member that defines it wins without
/// an error, whichever comes first, and `__imp_f` stays the DLL's. Of two
/// DLLs, the last one wins. An import library is an archive like any other,
/// and its `f` is a duplicate.
///
/// This runs the images on Windows, or the 64-bit ones with Wine.
#[test]
fn a_dll_given_directly_comes_last() {
    for (gcc, target, is_64) in [
        (mingw("gcc"), pe_target(), true),
        (mingw32("gcc"), i386_target(), false),
    ] {
        if tool(&gcc).is_none() {
            skip(&format!("{gcc} not found"));
            continue;
        }
        let dir = scratch(if is_64 {
            "direct-dll"
        } else {
            "direct-dll-i386"
        });
        let duplicate = if is_64 {
            "duplicate symbol: f"
        } else {
            "duplicate symbol: _f"
        };
        let object = |name: &str, source: &str, flags: &[&str]| {
            let flags = [&["-O1", "-fno-ipa-cp"], flags].concat();
            compile_via(&gcc, &dir, name, source, &flags)
        };
        let library = |f: u32| {
            format!(
                "__declspec(dllexport) int f(void) {{ return {f}; }}\n\
                 __declspec(dllexport) int data = {};\n",
                f + 1
            )
        };
        let member = "int f(void) { return 3; }\nint data = 4;\n";
        let extracted = format!("{member}int other(void) {{ return 5; }}\n");
        let objects = [
            object("defines", OVERRIDING, &["-DDEFINES"]),
            object("refers", OVERRIDING, &[]),
            object("extracts", OVERRIDING, &["-DEXTRACTS"]),
            object("functions", OVERRIDING, &["-DFUNCTIONS"]),
            object("member", member, &[]),
            object("other", &extracted, &[]),
            object("one", &library(100), &[]),
            object("two", &library(200), &[]),
        ];
        if objects.iter().any(Option::is_none) {
            continue;
        }
        for (dll, object, implib) in [
            ("one.dll", "one.o", "-Wl,--out-implib,libone.a"),
            ("two.dll", "two.o", "-Wl,--out-implib,libtwo.a"),
        ] {
            let made = run(&gcc, &["-shared", object, "-o", dll, implib], &dir);
            assert!(made.is_some(), "cannot link {dll}");
        }
        let ar = if is_64 { mingw("ar") } else { mingw32("ar") };
        let ar = if tool(&ar).is_some() { ar } else { mingw("ar") };
        for (archive, member) in [("libmember.a", "member.o"), ("libother.a", "other.o")] {
            if run(&ar, &["rcs", archive, member], &dir).is_none() {
                return;
            }
        }
        let cases: [(&[&str], Option<&str>); 13] = [
            (&["defines.o", "one.dll"], Some("2 101 1 100 0")),
            (&["one.dll", "defines.o"], Some("2 101 1 100 0")),
            (&["refers.o", "one.dll"], Some("101 101 100 100 0")),
            (
                &["extracts.o", "one.dll", "libother.a"],
                Some("4 101 3 100 5"),
            ),
            (
                &["extracts.o", "libother.a", "one.dll"],
                Some("4 101 3 100 5"),
            ),
            (
                &["one.dll", "extracts.o", "libother.a"],
                Some("4 101 3 100 5"),
            ),
            (
                &["refers.o", "one.dll", "libmember.a"],
                Some("4 101 3 100 0"),
            ),
            (&["functions.o", "one.dll", "two.dll"], Some("200 200 0")),
            (&["functions.o", "two.dll", "one.dll"], Some("100 100 0")),
            (&["defines.o", "one.dll", "two.dll"], Some("2 201 1 200 0")),
            (&["functions.o", "one.dll", "libtwo.a"], Some("200 200 0")),
            (&["functions.o", "libtwo.a", "one.dll"], Some("200 200 0")),
            (&["defines.o", "libone.a"], None),
        ];
        for (index, (inputs, expected)) in cases.iter().enumerate() {
            let (ours, theirs) = (format!("qld{index}.exe"), format!("gnu{index}.exe"));
            let paths: Vec<String> = inputs
                .iter()
                .map(|name| dir.join(name).to_str().unwrap().to_owned())
                .collect();
            let words = |output| {
                let paths = paths.iter().map(String::as_str);
                paths.chain(["-o", output, "-fno-lto"]).collect::<Vec<_>>()
            };
            let gnu = Command::new(&gcc)
                .args(words(&theirs))
                .current_dir(&dir)
                .output()
                .unwrap();
            assert_eq!(
                gnu.status.success(),
                expected.is_some(),
                "{inputs:?}: {gnu:?}"
            );
            let argv = link_argv_via(&gcc, &dir, &words(&ours)).expect("the link line");
            let options = options_for(&argv, &dir.join(&ours), target);
            let pe = PeOptions::from_link_options(&options);
            let result = qld_link(&options, &pe);
            let Some(expected) = expected else {
                let error = result.expect_err("a duplicate symbol");
                assert!(error.contains(duplicate), "{error}");
                continue;
            };
            assert!(result.is_ok(), "{inputs:?}: {result:?}");
            check_output(&dir, &theirs, is_64, &[expected]);
            check_output(&dir, &ours, is_64, &[expected]);
        }
        // An import library of short import objects is one like any other.
        if tool("llvm-dlltool").is_none() {
            skip("llvm-dlltool not found");
            continue;
        }
        std::fs::write(
            dir.join("one.def"),
            "LIBRARY one.dll\nEXPORTS\n f\n data DATA\n",
        )
        .unwrap();
        let machine = if is_64 { "i386:x86-64" } else { "i386" };
        let made = ["-m", machine, "-d", "one.def", "-l", "short.lib"];
        if run("llvm-dlltool", &made, &dir).is_none() {
            continue;
        }
        let dll = dir.join("one.dll").to_str().unwrap().to_owned();
        let short = dir.join("short.lib").to_str().unwrap().to_owned();
        for inputs in [vec![&short], vec![&dll, &short]] {
            let mut words = vec![objects[0].as_deref().unwrap()];
            words.extend(inputs.iter().map(|input| input.as_str()));
            words.extend(["-o", "short.exe", "-fno-lto"]);
            let argv = link_argv_via(&gcc, &dir, &words).expect("the link line");
            let options = options_for(&argv, &dir.join("short.exe"), target);
            let pe = PeOptions::from_link_options(&options);
            let error = qld_link(&options, &pe).expect_err("a duplicate symbol");
            assert!(error.contains(duplicate), "{error}");
        }
    }
}
