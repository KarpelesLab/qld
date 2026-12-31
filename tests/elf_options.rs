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

/// A linked x86-64 file.
struct Image {
    bytes: Vec<u8>,
    /// Name, address, file offset and size of each section.
    sections: Vec<(String, u64, u64, u64)>,
}

impl Image {
    fn read(dir: &Path, file: &str) -> Self {
        let bytes = fs::read(dir.join(file)).unwrap();
        let at = |offset: u64, size: usize| -> u64 {
            let start = offset as usize;
            let mut word = [0; 8];
            word[..size].copy_from_slice(&bytes[start..start + size]);
            u64::from_le_bytes(word)
        };
        let (table, count, names) = (at(40, 8), at(60, 2), at(62, 2));
        let header = |index: u64| table + index * 64;
        let strings = at(header(names) + 24, 8);
        let name = |index: u64| {
            let start = (strings + at(header(index), 4)) as usize;
            let end = bytes[start..].iter().position(|&b| b == 0).unwrap();
            String::from_utf8(bytes[start..start + end].to_vec()).unwrap()
        };
        let sections = (0..count)
            .map(|index| {
                let field = |offset| at(header(index) + offset, 8);
                (name(index), field(16), field(24), field(32))
            })
            .collect();
        Self { bytes, sections }
    }

    fn section(&self, name: &str) -> Option<&(String, u64, u64, u64)> {
        self.sections.iter().find(|section| section.0 == name)
    }

    /// The contents of a section, as 64-bit words.
    fn words(&self, name: &str) -> Vec<u64> {
        let &(_, _, offset, size) = self.section(name).unwrap_or_else(|| panic!("no {name}"));
        self.bytes[offset as usize..(offset + size) as usize]
            .chunks_exact(8)
            .map(|word| u64::from_le_bytes(word.try_into().unwrap()))
            .collect()
    }

    /// The 64-bit word at `address`.
    fn word(&self, address: u64) -> u64 {
        let &(_, start, offset, _) = self
            .sections
            .iter()
            .find(|&&(_, start, _, size)| start != 0 && (start..start + size).contains(&address))
            .unwrap_or_else(|| panic!("nothing at {address:#x}"));
        let at = (offset + address - start) as usize;
        u64::from_le_bytes(self.bytes[at..at + 8].try_into().unwrap())
    }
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

// ---------------------------------------------------------------------------
// --dependent-libraries
// ---------------------------------------------------------------------------

/// A `.deplibs` section that names `libraries` (`SHT_LLVM_DEPENDENT_LIBRARIES`,
/// which GNU as knows only by number).
fn deplibs(libraries: &[&str]) -> String {
    let names: String = libraries
        .iter()
        .map(|name| format!("    .asciz \"{name}\"\n"))
        .collect();
    format!(".section .deplibs,\"MS\",@0x6fff4c04,1\n{names}")
}

/// Objects name a shared library, an archive (whose member names another
/// library), a file in the search path and a path; all are linked, once.
#[test]
fn dependent_libraries_are_linked() {
    require!("as", "ar", "readelf");
    let dir = scratch("deplibs");
    fs::create_dir(dir.join("sub")).unwrap();
    for name in ["one", "two", "three", "four"] {
        assemble(&dir, name, &function(name, &[]));
        let soname = format!("-soname=lib{name}.so");
        let output = format!("-osub/lib{name}.so");
        let object = format!("{name}.o");
        run_ok(&dir, QLD, &["-shared", &soname, &output, &object]);
    }
    fs::rename(dir.join("sub/libfour.so"), dir.join("libfour.so")).unwrap();
    assemble(
        &dir,
        "member",
        &(function("member", &["two"]) + &deplibs(&["two", "one"])),
    );
    run_ok(&dir, "ar", &["rc", "sub/libmember.a", "member.o"]);
    let main = function("_start", &["one", "member", "three", "four"]);
    let names = ["one", "member", "one", "libthree.so", "./libfour.so"];
    assemble(&dir, "main", &(main + &deplibs(&names)));

    for linker in linkers("ld.lld") {
        let args = ["-oout", "main.o", "-Lsub", "--dependent-libraries"];
        run_ok(&dir, linker, &args);
        let mut names = needed(&dir, "out");
        names.sort();
        assert_eq!(
            names,
            ["libfour.so", "libone.so", "libthree.so", "libtwo.so"],
            "{linker}"
        );
        let sections = run_ok(&dir, "readelf", &["-WS", "out"]);
        assert!(!sections.contains(".deplibs"), "{linker}:\n{sections}");
        let output = run(&dir, linker, &["-oout", "main.o", "--dependent-libraries"]);
        assert!(!output.status.success(), "{linker}");
        let message = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(
            message.contains("unable to find library from dependent library specifier: one"),
            "{linker}: {message}"
        );
    }
    // By default the names are ignored and the section is copied, as by
    // GNU ld; relocatable output always keeps it.
    for linker in linkers("ld.bfd") {
        let output = run(&dir, linker, &["-oout", "main.o", "-Lsub"]);
        assert!(!output.status.success(), "{linker}");
        run_ok(&dir, linker, &["-shared", "-oout", "main.o"]);
        let sections = run_ok(&dir, "readelf", &["-WS", "out"]);
        assert!(sections.contains(".deplibs"), "{linker}:\n{sections}");
    }
    run_ok(
        &dir,
        QLD,
        &["-r", "-oout", "main.o", "--dependent-libraries"],
    );
    assert!(run_ok(&dir, "readelf", &["-WS", "out"]).contains(".deplibs"));
}

// ---------------------------------------------------------------------------
// --apply-dynamic-relocs
// ---------------------------------------------------------------------------

/// The type, addend and contents of the place of every relocation in
/// `.rela.dyn` of the x86-64 `file`, sorted.
fn relocation_places(dir: &Path, file: &str) -> Vec<(u32, i64, u64)> {
    let elf = Image::read(dir, file);
    let mut places: Vec<(u32, i64, u64)> = elf
        .words(".rela.dyn")
        .chunks_exact(3)
        .map(|entry| (entry[1] as u32, entry[2] as i64, elf.word(entry[0])))
        .collect();
    places.sort_unstable();
    places
}

/// `R_X86_64_RELATIVE`.
const RELATIVE: u32 = 8;

/// The places of dynamic relocations hold the addend with the option, zero
/// with its opposite (lld's default), and without either what GNU ld
/// writes: the address in those of relative relocations.
#[test]
fn dynamic_relocation_places() {
    require!("as");
    let dir = scratch("apply-dynamic-relocs");
    assemble(
        &dir,
        "lib",
        "
    .text
f:  movq local@GOTPCREL(%rip), %rax
    movq extern_data@GOTPCREL(%rip), %rax
    movq tls_local@GOTTPOFF(%rip), %rax
    .data
    .quad 1
    .balign 8
local:
    .quad local + 4
    .quad extern_data + 24
    .section .tdata,\"awT\",@progbits
    .quad 1
tls_local:
    .quad 2
",
    );
    let places = |linker: &str, args: &[&str]| {
        let common = ["-shared", "--no-relax", "-olib.so", "lib.o"];
        run_ok(&dir, linker, &[&common, args].concat());
        relocation_places(&dir, "lib.so")
    };
    for linker in linkers("ld.lld") {
        let applied = places(linker, &["--apply-dynamic-relocs"]);
        assert_eq!(applied.len(), 5, "{linker}: {applied:?}");
        for (kind, addend, word) in applied {
            assert_eq!(word, addend as u64, "{linker}: type {kind}");
        }
        for (kind, _, word) in places(linker, &["--no-apply-dynamic-relocs"]) {
            assert_eq!(word, 0, "{linker}: type {kind}");
        }
    }
    for linker in linkers("ld.bfd") {
        for (kind, addend, word) in places(linker, &[]) {
            let expected = if kind == RELATIVE { addend as u64 } else { 0 };
            assert_eq!(word, expected, "{linker}: type {kind}");
        }
    }
    // `.relr.dyn` has no addends: they stay in the places.
    let pack = ["-zpack-relative-relocs", "--no-apply-dynamic-relocs"];
    places(QLD, &pack);
    let packed = fs::read(dir.join("lib.so")).unwrap();
    places(QLD, &pack[..1]);
    assert!(packed == fs::read(dir.join("lib.so")).unwrap());
}

// ---------------------------------------------------------------------------
// -z keep-text-section-prefix
// ---------------------------------------------------------------------------

/// The code sections the compiler sets apart get output sections of their
/// own, in the order they appear.
#[test]
fn text_section_prefixes() {
    require!("as");
    let dir = scratch("text-prefix");
    let sections: String = [
        ".text.unlikely.f",
        ".text.hot.",
        ".text.hotter",
        ".text.split.g",
        ".text.hot.h",
        ".text.unlikely",
        ".text.k",
    ]
    .iter()
    .map(|name| format!(".section {name},\"ax\",@progbits\n.quad 1\n"))
    .collect();
    assemble(&dir, "lib", &format!(".text\n.quad 0\n{sections}"));
    for linker in linkers("ld.lld") {
        let text = |args: &[&str]| -> Vec<(String, u64)> {
            let args = [&["-shared", "-olib.so", "lib.o"], args].concat();
            run_ok(&dir, linker, &args);
            Image::read(&dir, "lib.so")
                .sections
                .into_iter()
                .filter(|(name, ..)| name.starts_with(".text"))
                .map(|(name, .., size)| (name, size))
                .collect()
        };
        let expected = [
            (".text", 24),
            (".text.unlikely", 16),
            (".text.hot", 16),
            (".text.split", 8),
        ];
        let expected = expected.map(|(name, size)| (name.to_owned(), size));
        assert_eq!(text(&["-zkeep-text-section-prefix"]), expected, "{linker}");
        for args in [
            &[][..],
            &["-zkeep-text-section-prefix", "-znokeep-text-section-prefix"],
        ] {
            assert_eq!(text(args), [(".text".to_owned(), 64)], "{linker}");
        }
    }
}
