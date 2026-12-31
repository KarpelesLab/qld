//! `--print-sysroot`, `--print-output-format` and `--verbose`, run through
//! the `qld` binary.
//!
//! What is printed and the exit status are compared with GNU ld where it
//! is installed (`ld.bfd` in `PATH`); the expected values written here are
//! GNU ld 2.46's. The script `--verbose` prints is passed back with `-T`,
//! and must give the layout of the default link. A test prints `SKIPPED:`
//! and passes when a tool it needs is missing.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("args-print", name)
}

fn tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn run(dir: &Path, program: &str, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {program}: {e}"))
}

fn run_ok(dir: &Path, program: &str, args: &[&str]) -> String {
    let output = run(dir, program, args);
    assert!(
        output.status.success(),
        "`{program} {}` failed: {}{}",
        args.join(" "),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn qld(dir: &Path, args: &[&str]) -> Output {
    let mut all = vec!["--no-fork", "--threads=2"];
    all.extend_from_slice(args);
    run(dir, env!("CARGO_BIN_EXE_qld"), &all)
}

/// Standard output and whether the exit status is success.
fn printed(output: &Output) -> (String, bool) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.success(),
    )
}

/// What qld prints for `args`, checked against `expected` and, when GNU ld
/// is installed and `gnu` is set, against what it prints.
fn check(dir: &Path, args: &[&str], expected: &str, gnu: bool) {
    let output = qld(dir, args);
    assert_eq!(
        printed(&output),
        (expected.to_owned(), true),
        "qld {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    if gnu && cfg!(all(target_os = "linux", target_arch = "x86_64")) && tool("ld.bfd").is_some() {
        assert_eq!(
            printed(&run(dir, "ld.bfd", args)),
            (expected.to_owned(), true),
            "ld.bfd {args:?}"
        );
    }
}

#[test]
fn print_sysroot() {
    let dir = scratch("sysroot");
    // A GNU ld configured without a sysroot prints nothing.
    check(&dir, &["--print-sysroot"], "", true);
    check(&dir, &["--sysroot=/x", "--print-sysroot"], "/x\n", true);
    // It exits at the option: nothing after it is looked at, and nothing
    // is linked.
    check(
        &dir,
        &["--sysroot=/x", "--print-sysroot", "--bogus-option"],
        "/x\n",
        true,
    );
    check(
        &dir,
        &["--print-sysroot", "missing.o", "--sysroot=/late"],
        "/late\n",
        true,
    );
    // An error before it is still an error.
    let output = qld(&dir, &["--bogus-option", "--sysroot=/x", "--print-sysroot"]);
    assert_eq!(printed(&output), (String::new(), false));
}

#[test]
fn print_output_format() {
    let dir = scratch("output-format");
    fs::write(dir.join("i386.ld"), "OUTPUT_FORMAT(\"elf32-i386\")\n").unwrap();
    fs::write(
        dir.join("three.ld"),
        "OUTPUT_FORMAT(\"elf64-x86-64\", \"elf64-bigaarch64\", \"elf64-littleaarch64\")\n",
    )
    .unwrap();
    fs::create_dir(dir.join("lib")).unwrap();
    fs::write(dir.join("lib/found.ld"), "OUTPUT_FORMAT(elf32-x86-64)\n").unwrap();

    // The default target's name is the host's; the others do not depend
    // on it.
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        check(&dir, &["--print-output-format"], "elf64-x86-64\n", true);
    }
    for (emulation, name) in [
        ("elf_x86_64", "elf64-x86-64"),
        ("elf_i386", "elf32-i386"),
        ("elf32_x86_64", "elf32-x86-64"),
    ] {
        check(
            &dir,
            &["-m", emulation, "--print-output-format"],
            &format!("{name}\n"),
            true,
        );
    }
    check(
        &dir,
        &["--oformat", "binary", "--print-output-format"],
        "binary\n",
        true,
    );

    // OUTPUT_FORMAT in a -T script, wherever -T is on the command line.
    check(
        &dir,
        &["-T", "i386.ld", "--print-output-format"],
        "elf32-i386\n",
        true,
    );
    check(
        &dir,
        &["--print-output-format", "-T", "i386.ld"],
        "elf32-i386\n",
        true,
    );
    // -m does not override it, --oformat does.
    check(
        &dir,
        &["-T", "i386.ld", "-m", "elf_x86_64", "--print-output-format"],
        "elf32-i386\n",
        true,
    );
    check(
        &dir,
        &[
            "-T",
            "i386.ld",
            "--oformat",
            "binary",
            "--print-output-format",
        ],
        "binary\n",
        true,
    );
    // The first OUTPUT_FORMAT counts.
    check(
        &dir,
        &["--print-output-format", "-T", "i386.ld", "-T", "three.ld"],
        "elf32-i386\n",
        true,
    );
    // -EB and -EL pick from the three names.
    check(
        &dir,
        &["-EL", "-T", "three.ld", "--print-output-format"],
        "elf64-littleaarch64\n",
        true,
    );
    check(
        &dir,
        &["-EB", "-T", "three.ld", "--print-output-format"],
        "elf64-bigaarch64\n",
        true,
    );
    check(
        &dir,
        &["-T", "three.ld", "--print-output-format"],
        "elf64-x86-64\n",
        true,
    );
    // The script is searched for in the -L directories.
    check(
        &dir,
        &["-L", "lib", "-T", "found.ld", "--print-output-format"],
        "elf32-x86-64\n",
        true,
    );

    // A script that does not exist, an unknown option: errors, nothing
    // printed.
    let output = qld(&dir, &["-T", "missing.ld", "--print-output-format"]);
    assert_eq!(printed(&output), (String::new(), false));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot open linker script file missing.ld"),
        "{stderr}"
    );
    let output = qld(&dir, &["--print-output-format", "--bogus-option"]);
    assert_eq!(printed(&output), (String::new(), false));
}

const PROGRAM: &str = r#"
__thread long tl = 5;
__thread long tz;
int data = 3;
char bss[100];
int common;
const char *ro = "hello";
static const int table[] = {1, 2, 3};
extern char etext[], _etext[], __etext[], edata[], _edata[], end[], _end[];
extern char __bss_start[], __executable_start[];
extern void (*__init_array_start[])(void), (*__init_array_end[])(void);
extern void (*__fini_array_start[])(void), (*__fini_array_end[])(void);
extern void (*__preinit_array_start[])(void), (*__preinit_array_end[])(void);
extern int __start_myorphan[], __stop_myorphan[];
static void ctor(void) { data++; }
__attribute__((section(".init_array"), used)) static void (*const init)(void) = ctor;
__attribute__((section(".fini_array"), used)) static void (*const fini)(void) = ctor;
__attribute__((section("myorphan"), used)) static long orphan = 9;
char *bounds[] = {
    etext, _etext, __etext, edata, _edata, end, _end, __bss_start, __executable_start,
    (char *)__init_array_start, (char *)__init_array_end,
    (char *)__fini_array_start, (char *)__fini_array_end,
    (char *)__preinit_array_start, (char *)__preinit_array_end,
    (char *)__start_myorphan, (char *)__stop_myorphan,
};
int helper(int x) { return x + table[x & 1] + (int)tl + (int)tz + common; }
void _start(void) {
    for (void (**f)(void) = __init_array_start; f < __init_array_end; f++) (*f)();
    __asm__("mov %0, %%edi; mov $60, %%eax; syscall" : : "r"(data - 3 + (bounds[0] != etext)));
}
"#;

/// `(name, type, address, size)` of every section, from `readelf -S`.
fn sections(dir: &Path, file: &str) -> Vec<Vec<String>> {
    run_ok(dir, "readelf", &["-SW", file])
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix('['))
        .filter_map(|line| line.split_once(']'))
        .map(|(_, rest)| {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            [0, 1, 2, 4]
                .iter()
                .filter_map(|&i| fields.get(i))
                .map(|field| (*field).to_owned())
                .collect()
        })
        .filter(|fields: &Vec<String>| fields.len() == 4)
        .collect()
}

/// `(type, address, file size, memory size, flags)` of the program
/// headers that say where things are, from `readelf -l`.
fn segments(dir: &Path, file: &str) -> Vec<Vec<String>> {
    run_ok(dir, "readelf", &["-lW", file])
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| {
            matches!(
                fields.first(),
                Some(&"LOAD" | &"TLS" | &"GNU_RELRO" | &"DYNAMIC")
            )
        })
        .map(|fields| {
            fields
                .iter()
                .skip(2)
                .take(5)
                .map(|field| (*field).to_owned())
                .collect::<Vec<_>>()
                .into_iter()
                .chain([fields[0].to_owned()])
                .collect()
        })
        .collect()
}

/// `(name, value)` of every symbol, sorted, from `nm`.
fn symbols(dir: &Path, file: &str) -> Vec<(String, String)> {
    let mut symbols: Vec<(String, String)> = run_ok(dir, "nm", &[file])
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields.as_slice() {
                [value, _, name] => Some(((*name).to_owned(), (*value).to_owned())),
                [_, name] => Some(((*name).to_owned(), String::new())),
                _ => None,
            }
        })
        .collect();
    symbols.sort();
    symbols
}

/// The script between the two lines of `=` in `--verbose` output.
fn script_of(verbose: &str) -> String {
    let rule = format!("{}\n", "=".repeat(50));
    let mut parts = verbose.split(rule.as_str());
    assert!(
        parts
            .next()
            .is_some_and(|head| head.ends_with("using internal linker script:\n")),
        "{verbose}"
    );
    let script = parts.next().expect("a script").to_owned();
    assert_eq!(parts.next(), Some(""), "{verbose}");
    script
}

/// The script `--verbose` prints is the layout: linking with it (`-T`)
/// gives every section the address and size, every segment the bounds and
/// every symbol the value of the default link.
#[test]
fn verbose_script_round_trips() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        println!("SKIPPED: host is not x86-64 Linux");
        return;
    }
    for name in ["cc", "readelf", "nm"] {
        if tool(name).is_none() {
            println!("SKIPPED: {name} not found");
            return;
        }
    }
    let dir = scratch("round-trip");
    fs::write(dir.join("program.c"), PROGRAM).unwrap();
    run_ok(
        &dir,
        "cc",
        &[
            "-c",
            "-O1",
            "-fPIC",
            "-fcommon",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "program.c",
            "-o",
            "program.o",
        ],
    );
    let variants: &[(&str, &[&str])] = &[
        ("static", &["-static"]),
        ("pie", &["-pie"]),
        ("static-pie", &["-static", "-pie", "--no-dynamic-linker"]),
        ("shared", &["-shared"]),
        ("now", &["-pie", "-z", "now"]),
        ("norelro", &["-static", "-z", "norelro"]),
        ("noseparate-code", &["-pie", "-z", "noseparate-code"]),
        ("gc", &["-static", "--gc-sections", "--build-id"]),
        ("image-base", &["-static", "--image-base=0x10000000"]),
    ];
    for (name, options) in variants {
        let default = format!("{name}.default");
        let scripted = format!("{name}.scripted");
        let script = format!("{name}.ld");

        let mut args = options.to_vec();
        args.extend(["program.o", "-o", &default]);
        let output = qld(&dir, &args);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"", "{name}: a link prints nothing");

        // --verbose prints the script and links all the same.
        let verbose = format!("{name}.verbose");
        let mut args = options.to_vec();
        args.extend(["--verbose", "program.o", "-o", &verbose]);
        let output = qld(&dir, &args);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read(dir.join(&verbose)).unwrap(),
            fs::read(dir.join(&default)).unwrap(),
            "{name}: --verbose changed the output"
        );
        fs::write(
            dir.join(&script),
            script_of(&String::from_utf8_lossy(&output.stdout)),
        )
        .unwrap();
        // With `--fork` (the default) the script is printed once, by the
        // parent, and the child links.
        let forked = format!("{name}.forked");
        let mut args = options.to_vec();
        args.extend(["--verbose", "program.o", "-o", &forked]);
        let by_fork = run(&dir, env!("CARGO_BIN_EXE_qld"), &args);
        assert!(by_fork.status.success(), "{name}");
        assert_eq!(by_fork.stdout, output.stdout, "{name}: --fork");
        assert_eq!(
            fs::read(dir.join(&forked)).unwrap(),
            fs::read(dir.join(&default)).unwrap(),
            "{name}: --fork changed the output"
        );
        // Without inputs it prints the same script, and exits.
        let mut args = options.to_vec();
        args.push("--verbose");
        let alone = qld(&dir, &args);
        assert!(alone.status.success(), "{name}");
        assert_eq!(alone.stdout, output.stdout, "{name}");

        let mut args = options.to_vec();
        args.extend(["-T", &script, "program.o", "-o", &scripted]);
        let output = qld(&dir, &args);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let expected = sections(&dir, &default);
        assert!(expected.len() > 8, "{name}: {expected:?}");
        assert_eq!(sections(&dir, &scripted), expected, "{name}: sections");
        assert_eq!(
            segments(&dir, &scripted),
            segments(&dir, &default),
            "{name}: segments"
        );
        let expected = symbols(&dir, &default);
        for symbol in ["_end", "etext", "__bss_start", "__init_array_start"] {
            assert!(
                expected
                    .iter()
                    .any(|(name, value)| name == symbol && !value.is_empty()),
                "{name}: {symbol} is not defined"
            );
        }
        assert_eq!(symbols(&dir, &scripted), expected, "{name}: symbols");

        // GNU ld links with the script too, and lays a static link out
        // the same way up to the end of the RELRO region, where it adds
        // the `.got.plt` it always reserves.
        if *name == "static" && tool("ld.bfd").is_some() {
            let by_gnu = format!("{name}.gnu");
            let output = run(
                &dir,
                "ld.bfd",
                &["-static", "-T", &script, "program.o", "-o", &by_gnu],
            );
            assert!(
                output.status.success(),
                "GNU ld does not link with qld's script: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let through_got = |file: &str| -> Vec<Vec<String>> {
                let mut list = sections(&dir, file);
                let got = list.iter().position(|fields| fields[0] == ".got");
                list.truncate(got.expect("a .got") + 1);
                list
            };
            assert_eq!(
                through_got(&by_gnu),
                through_got(&scripted),
                "{name}: GNU ld"
            );
        }
    }

    // The program runs, linked either way: its constructor ran once (it
    // does not touch its thread-local data, which nothing sets up).
    for file in ["./static.default", "./static.scripted", "./pie.scripted"] {
        if file.contains("pie") && !Path::new("/lib64/ld-linux-x86-64.so.2").exists() {
            continue;
        }
        let status = run(&dir, file, &[]).status;
        assert_eq!(status.code(), Some(1), "{file}");
    }
}

/// The round trip for links the compiler drives, with the C runtime's
/// start files and the C library: `crtbegin.o` brings an empty
/// `.tm_clone_table` with an alignment, which must not move `.bss`, and
/// static links bring thread-local data and no GOT.
#[test]
#[cfg(unix)]
fn verbose_script_round_trips_with_crt_files() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        println!("SKIPPED: host is not x86-64 Linux");
        return;
    }
    for name in ["cc", "readelf", "nm"] {
        if tool(name).is_none() {
            println!("SKIPPED: {name} not found");
            return;
        }
    }
    let dir = scratch("round-trip-crt");
    // The compiler runs the `ld` it finds in a `-B` directory.
    fs::create_dir(dir.join("shim")).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_qld"), dir.join("shim/ld")).unwrap();
    fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\n\
         __thread int tl = 5;\n\
         int counter;\n\
         int lib(void) { return tl + counter; }\n\
         int main(void) { printf(\"hi %d\\n\", lib()); return 0; }\n",
    )
    .unwrap();
    let cc = |extra: &[&str]| {
        let mut args = vec!["-B", "shim", "-fPIC", "main.c"];
        args.extend_from_slice(extra);
        run(&dir, "cc", &args)
    };
    let variants: &[(&str, &[&str], bool)] = &[
        ("pie", &[], true),
        ("no-pie", &["-no-pie"], true),
        ("static", &["-static"], true),
        ("static-pie", &["-static-pie"], true),
        ("shared", &["-shared"], false),
    ];
    let mut linked = 0;
    for (name, options, runs) in variants {
        let default = format!("{name}.default");
        let scripted = format!("{name}.scripted");
        let script = format!("{name}.ld");
        let mut args = options.to_vec();
        args.extend(["-o", &default]);
        if !cc(&args).status.success() {
            // No static C library, for instance.
            println!("SKIPPED: {name}: cc cannot link it");
            continue;
        }
        let mut args = options.to_vec();
        args.extend(["-Wl,--verbose", "-o", &default]);
        let output = cc(&args);
        assert!(output.status.success(), "{name}");
        fs::write(
            dir.join(&script),
            script_of(&String::from_utf8_lossy(&output.stdout)),
        )
        .unwrap();
        let with_script = format!("-Wl,-T,{script}");
        let mut args = options.to_vec();
        args.extend([with_script.as_str(), "-o", &scripted]);
        let output = cc(&args);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        assert_eq!(
            sections(&dir, &scripted),
            sections(&dir, &default),
            "{name}: sections"
        );
        assert_eq!(
            segments(&dir, &scripted),
            segments(&dir, &default),
            "{name}: segments"
        );
        // `__TMC_END__` is a symbol of the empty `.tm_clone_table`: it has
        // the address the section would have, aligned, as in GNU ld.
        let expected = symbols(&dir, &default);
        assert!(expected.len() > 10, "{name}: {expected:?}");
        assert!(
            expected.iter().any(|(name, _)| name == "__TMC_END__"),
            "{name}: {expected:?}"
        );
        assert_eq!(symbols(&dir, &scripted), expected, "{name}: symbols");
        if *runs {
            for file in [&default, &scripted] {
                let output = run(&dir, &format!("./{file}"), &[]);
                assert_eq!(printed(&output), ("hi 5\n".to_owned(), true), "{file}");
            }
        }
        linked += 1;
    }
    assert!(linked > 0, "cc links nothing through the shim");
}

/// The frame of `--verbose` output is GNU ld's: the version line, the
/// emulations, then the script between two lines of 50 `=`; a `-T` script
/// is shown in place of the built-in one.
#[test]
fn verbose_frame_is_gnu_ld_s() {
    let dir = scratch("verbose");
    let rule = "=".repeat(50);
    let output = qld(&dir, &["--verbose", "-m", "elf_x86_64"]);
    let (text, ok) = printed(&output);
    assert!(ok, "{}", String::from_utf8_lossy(&output.stderr));
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].contains("GNU"), "{text}");
    assert_eq!(lines[1], "  Supported emulations:");
    assert_eq!(lines[2], "   elf_x86_64");
    let at = lines
        .iter()
        .position(|line| *line == "using internal linker script:")
        .expect("the script header");
    assert!(lines[3..at].iter().all(|line| line.starts_with("   ")));
    assert_eq!(lines[at + 1], rule);
    assert!(lines[at + 2].starts_with("/* Script for "), "{text}");
    assert_eq!(lines.last(), Some(&rule.as_str()));
    assert_eq!(lines.iter().filter(|line| **line == rule).count(), 2);

    if cfg!(all(target_os = "linux", target_arch = "x86_64")) && tool("ld.bfd").is_some() {
        let gnu = run_ok(&dir, "ld.bfd", &["--verbose", "-m", "elf_x86_64"]);
        let gnu: Vec<&str> = gnu.lines().collect();
        assert_eq!(gnu[1], lines[1]);
        assert_eq!(gnu[2], lines[2]);
        let gnu_at = gnu
            .iter()
            .position(|line| *line == "using internal linker script:")
            .expect("GNU ld's script header");
        assert_eq!(gnu[gnu_at + 1], rule);
        assert!(gnu[gnu_at + 2].starts_with("/* Script for "));
        assert_eq!(gnu.last(), Some(&rule.as_str()));
        // Both name the same output format, and qld can link with GNU
        // ld's script as GNU ld can parse qld's.
        let format = |lines: &[&str]| {
            lines
                .iter()
                .find(|line| line.starts_with("OUTPUT_FORMAT("))
                .map(|line| line.split('"').nth(1).unwrap_or_default().to_owned())
        };
        assert_eq!(format(&gnu), format(&lines));
        fs::write(dir.join("qld.ld"), script_of(&text)).unwrap();
        let output = run(
            &dir,
            "ld.bfd",
            &["-T", "qld.ld", "--print-output-format", "-m", "elf_x86_64"],
        );
        assert_eq!(
            printed(&output),
            ("elf64-x86-64\n".to_owned(), true),
            "GNU ld does not read qld's script: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // An external script, as GNU ld shows it.
    fs::write(dir.join("mine.ld"), "OUTPUT_FORMAT(\"elf32-i386\")\n").unwrap();
    let expected_tail = format!(
        "using external linker script: mine.ld\n{rule}\nOUTPUT_FORMAT(\"elf32-i386\")\n\n{rule}\n"
    );
    let (text, ok) = printed(&qld(&dir, &["-T", "mine.ld", "--verbose"]));
    assert!(ok);
    assert!(text.ends_with(&expected_tail), "{text}");
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) && tool("ld.bfd").is_some() {
        let gnu = run_ok(&dir, "ld.bfd", &["-T", "mine.ld", "--verbose"]);
        // GNU ld before 2.43 does not name the script on that line.
        let unnamed = expected_tail.replacen(" mine.ld", "", 1);
        assert!(
            gnu.ends_with(&expected_tail) || gnu.ends_with(&unnamed),
            "{gnu}"
        );
    }
    // With --print-output-format: the script, then the format.
    let (text, ok) = printed(&qld(
        &dir,
        &["-T", "mine.ld", "--verbose", "--print-output-format"],
    ));
    assert!(ok);
    assert!(
        text.ends_with(&format!("{expected_tail}elf32-i386\n")),
        "{text}"
    );
}

/// Every ELF emulation has a script, which qld reads back.
#[test]
fn every_elf_emulation_prints_a_script_qld_reads() {
    let dir = scratch("emulations");
    // `--verbose` lists every emulation, three spaces in, until the script.
    let (listing, ok) = printed(&qld(&dir, &["--verbose"]));
    assert!(ok, "{listing}");
    let emulations: Vec<&str> = listing
        .lines()
        .skip_while(|line| *line != "  Supported emulations:")
        .skip(1)
        .map_while(|line| line.strip_prefix("   "))
        .collect();
    assert!(emulations.contains(&"elf_x86_64"), "{listing}");
    assert!(emulations.contains(&"i386pep"), "{listing}");
    for emulation in emulations {
        let output = qld(&dir, &["--verbose", "-m", emulation]);
        let (text, ok) = printed(&output);
        assert!(
            ok,
            "{emulation}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        // PE emulations print no script.
        if !text.contains("using internal linker script:") {
            assert!(!text.contains(&"=".repeat(50)), "{emulation}: {text}");
            continue;
        }
        let script = format!("{emulation}.ld");
        fs::write(dir.join(&script), script_of(&text)).unwrap();
        // The script names the emulation's own output format, and parses.
        let output = qld(&dir, &["-T", &script, "--print-output-format"]);
        let (format, ok) = printed(&output);
        assert!(
            ok,
            "{emulation}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let (expected, _) = printed(&qld(&dir, &["-m", emulation, "--print-output-format"]));
        assert_eq!(format, expected, "{emulation}");
        // Actually link through the script as well. Parsing alone does
        // not exercise format validation or the emitted ELF header.
        fs::write(dir.join("blob"), b"test").unwrap();
        let output = qld(
            &dir,
            &[
                "-m", emulation, "-T", &script, "-b", "binary", "blob", "-o", "out",
            ],
        );
        if format.trim() == "elf64-bigaarch64" {
            assert!(!output.status.success(), "{emulation}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("elf64-bigaarch64"));
            continue;
        }
        assert!(output.status.success(), "{emulation}: {output:?}");
        let image = fs::read(dir.join("out")).unwrap();
        let width = if format.starts_with("elf32") { 1 } else { 2 };
        let big = format.contains("big")
            || matches!(format.trim(), "elf64-powerpc" | "elf64-s390" | "elf32-m68k");
        assert_eq!(image[4], width, "{emulation}");
        assert_eq!(image[5], if big { 2 } else { 1 }, "{emulation}");
        if emulation == "elf_iamcu" {
            assert_eq!(image[18..20], 6u16.to_le_bytes());
        }
    }
}
