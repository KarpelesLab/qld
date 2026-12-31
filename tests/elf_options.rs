//! Options that qld used to accept without doing what they ask, compared
//! with GNU ld or lld where one of them is installed.
//!
//! Inputs are assembled with the system `as`; a test prints `SKIPPED:` and
//! passes when a tool it cannot do without is missing. A missing reference
//! linker only leaves out the comparison.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A fresh, empty directory for one test.
fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("elf-options", name)
}

fn has(name: &str) -> bool {
    common::tools::find_program(name).is_some()
}

macro_rules! require {
    ($($name:literal),*) => {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            println!("SKIPPED: host is not x86-64 Linux");
            return;
        }
        $(
            if !has($name) {
                println!("SKIPPED: {} not found", $name);
                return;
            }
        )*
    };
}

fn run(dir: &Path, program: &str, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_RUN_PATH")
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

const QLD: &str = env!("CARGO_BIN_EXE_qld");

/// qld, and `reference` if it is installed.
fn linkers(reference: &'static str) -> Vec<&'static str> {
    let mut linkers = vec![QLD];
    if has(reference) {
        linkers.push(reference);
    } else {
        println!("SKIPPED: no comparison with {reference}, which is not installed");
    }
    linkers
}

fn assemble(dir: &Path, name: &str, source: &str) {
    let source = format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n");
    fs::write(dir.join(format!("{name}.s")), source).unwrap();
    run_ok(
        dir,
        "as",
        &["--64", "-o", &format!("{name}.o"), &format!("{name}.s")],
    );
}

/// A function `name` that calls each of `calls`.
fn function(name: &str, calls: &[&str]) -> String {
    let calls: String = calls
        .iter()
        .map(|callee| format!("    call {callee}@PLT\n"))
        .collect();
    format!(".text\n.globl {name}\n.type {name},@function\n{name}:\n{calls}    ret\n")
}

/// The `DT_NEEDED` names of `file`.
fn needed(dir: &Path, file: &str) -> Vec<String> {
    run_ok(dir, "readelf", &["-Wd", file])
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| Some(line.split_once('[')?.1.split_once(']')?.0.to_owned()))
        .collect()
}

// ---------------------------------------------------------------------------
// --copy-dt-needed-entries
// ---------------------------------------------------------------------------

/// `main.o` calls `deep` and `top`; `libtop.so` needs `sub/libmid.so`, which
/// needs `sub/libdeep.so`.
fn library_chain(dir: &Path) {
    fs::create_dir(dir.join("sub")).unwrap();
    assemble(dir, "main", &function("_start", &["deep", "top"]));
    assemble(dir, "deep", &function("deep", &[]));
    assemble(dir, "mid", &function("mid", &["deep"]));
    assemble(dir, "top", &function("top", &["mid"]));
    let link = |args: &[&str]| run_ok(dir, QLD, &[&["-shared"], args].concat());
    link(&["-soname=libdeep.so", "-osub/libdeep.so", "deep.o"]);
    link(&[
        "-soname=libmid.so",
        "-osub/libmid.so",
        "mid.o",
        "sub/libdeep.so",
    ]);
    link(&["-soname=libtop.so", "-olibtop.so", "top.o", "sub/libmid.so"]);
}

/// A symbol defined two `DT_NEEDED` steps away resolves, and only the
/// library that defines it gets a `DT_NEEDED` entry of its own.
#[test]
fn copied_dependencies_resolve_symbols() {
    require!("as", "readelf");
    let dir = scratch("copy-dt-needed");
    library_chain(&dir);
    for linker in linkers("ld.bfd") {
        let link = |args: &[&str]| {
            let _ = fs::remove_file(dir.join("out"));
            run(&dir, linker, &[&["-oout", "main.o"], args].concat())
        };
        for search in ["-rpath-link=sub", "-rpath=sub"] {
            for as_needed in ["--as-needed", "--no-as-needed"] {
                let output = link(&[as_needed, "--copy-dt-needed-entries", search, "libtop.so"]);
                assert!(output.status.success(), "{linker} {search}: {output:?}");
                assert_eq!(needed(&dir, "out"), ["libtop.so", "libdeep.so"], "{linker}");
            }
        }
        // It applies to the libraries after it, and is off by default.
        for args in [
            &["-rpath-link=sub", "libtop.so"][..],
            &["-rpath-link=sub", "libtop.so", "--copy-dt-needed-entries"][..],
            &["--copy-dt-needed-entries", "libtop.so"][..],
        ] {
            let output = link(args);
            assert!(!output.status.success(), "{linker} {args:?}: {output:?}");
        }
    }
}

/// What the link itself has wins over a dependency, a dependency that no
/// regular object uses is not recorded, and one of a library that is not
/// needed itself does not count.
#[test]
fn copied_dependencies_come_last() {
    require!("as", "ar", "readelf");
    let dir = scratch("copy-dt-needed-last");
    library_chain(&dir);
    run_ok(&dir, "ar", &["rc", "libdeep.a", "deep.o"]);
    assemble(&dir, "only-top", &function("_start", &["top"]));
    assemble(&dir, "only-deep", &function("_start", &["deep"]));
    for linker in linkers("ld.bfd") {
        let link = |args: &[&str]| {
            let _ = fs::remove_file(dir.join("out"));
            let common = &["-oout", "--copy-dt-needed-entries", "-rpath-link=sub"];
            run(&dir, linker, &[common, args].concat())
        };
        for inputs in [
            &["main.o", "libdeep.a", "libtop.so"][..],
            &["only-top.o", "libtop.so"][..],
        ] {
            let output = link(inputs);
            assert!(output.status.success(), "{linker} {inputs:?}: {output:?}");
            assert_eq!(needed(&dir, "out"), ["libtop.so"], "{linker} {inputs:?}");
        }
        let output = link(&["only-deep.o", "--as-needed", "libtop.so"]);
        assert!(!output.status.success(), "{linker}: {output:?}");
        // Named as well, before or after: an ordinary library.
        for inputs in [
            ["only-top.o", "libtop.so", "sub/libdeep.so"],
            ["only-top.o", "sub/libdeep.so", "libtop.so"],
        ] {
            let output = link(&inputs);
            assert!(output.status.success(), "{linker} {inputs:?}: {output:?}");
            let mut names = needed(&dir, "out");
            names.sort();
            assert_eq!(names, ["libdeep.so", "libtop.so"], "{linker} {inputs:?}");
        }
    }
}
