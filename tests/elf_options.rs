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
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word))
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
        .as_chunks::<3>()
        .0
        .iter()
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

// ---------------------------------------------------------------------------
// -z mark-plt
// ---------------------------------------------------------------------------

/// The dynamic tags and the addends of `JUMP_SLOT` relocations describe the
/// PLT as GNU ld describes it, whichever section the entries are in.
#[test]
fn marked_plt() {
    require!("as", "objdump");
    let dir = scratch("mark-plt");
    assemble(&dir, "lib", &function("f", &["one", "two"]));
    // GNU ld 2.41 added the option.
    let gnu = common::tools::find_program("ld.bfd")
        .and_then(|ld| common::fixture::binutils_version(&ld))
        .is_some_and(|version| version >= (2, 41));
    let linkers = if gnu { linkers("ld.bfd") } else { vec![QLD] };
    for linker in linkers {
        for (args, name, size, first) in [
            (&[][..], ".plt", 48, 16),
            (&["-znow", "-zibtplt"][..], ".plt.sec", 32, 4),
        ] {
            let link = |extra: &[&str]| {
                let common = ["-shared", "-olib.so", "lib.o"];
                run_ok(&dir, linker, &[&common, args, extra].concat());
                Image::read(&dir, "lib.so")
            };
            let image = link(&["-zmark-plt"]);
            let tag = |tag: u64| {
                let entries = image.words(".dynamic");
                entries
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .find(|e| e[0] == tag)
                    .map(|e| e[1])
            };
            let plt = image.section(name).unwrap().1;
            assert_eq!(tag(0x7000_0000), Some(plt), "{linker} {args:?}");
            assert_eq!(tag(0x7000_0001), Some(size), "{linker} {args:?}");
            assert_eq!(tag(0x7000_0003), Some(16), "{linker} {args:?}");
            let addends = |image: &Image| -> Vec<u64> {
                let relocs = image.words(".rela.plt");
                relocs
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .map(|entry| entry[2])
                    .collect()
            };
            assert_eq!(
                addends(&image),
                [plt + first, plt + first + 16],
                "{linker} {args:?}"
            );
            assert_eq!(addends(&link(&[])), [0, 0], "{linker} {args:?}");
        }
    }
}

/// glibc 2.39 and later rewrite a marked PLT into direct jumps when asked;
/// the program still works then (older versions ignore the tunable).
#[test]
#[cfg(unix)]
fn a_rewritten_plt_works() {
    require!("cc");
    let dir = scratch("mark-plt-run");
    let source = "
        #include <stdio.h>
        #include <stdlib.h>
        int f(void) { printf(\"%d\\n\", abs(atoi(\"-42\"))); return puts(\"ok\") < 0; }
    ";
    fs::write(dir.join("lib.c"), source).unwrap();
    let main = "int f(void); int main(void) { return f(); }";
    fs::write(dir.join("main.c"), main).unwrap();
    std::os::unix::fs::symlink(QLD, dir.join("ld")).unwrap();
    let prefix = format!("-B{}", dir.display());
    for extra in ["-Wl,-z,ibtplt", "-Wl,-z,now"] {
        let mark = "-Wl,-z,now,-z,mark-plt";
        let library = ["-shared", "-fPIC", "-fno-builtin", "lib.c", "-olib.so"];
        let options = [&prefix, mark, extra];
        run_ok(&dir, "cc", &[&library[..], &options].concat());
        run_ok(&dir, "cc", &[&prefix, "main.c", "./lib.so", "-omain"]);
        let output = Command::new(dir.join("main"))
            .current_dir(&dir)
            .env("GLIBC_TUNABLES", "glibc.cpu.plt_rewrite=1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{extra}: {output:?}");
        assert_eq!(output.stdout, b"42\nok\n", "{extra}");
    }
}

// ---------------------------------------------------------------------------
// Protected symbols
// ---------------------------------------------------------------------------

/// Data and functions a library protects keep the library's address: what
/// would give them another one in the executable is an error.
#[test]
fn direct_references_to_protected_symbols() {
    require!("as");
    let dir = scratch("protected");
    let library = ".text
        .globl func
        .protected func
        .type func,@function
func:   ret
        .data
        .globl data
        .protected data
        .type data,@object
        .size data,8
data:   .quad 5";
    assemble(&dir, "lib", library);
    // Both accept the keyword, and binding within the library is what it
    // asks for.
    for linker in linkers("ld.bfd") {
        let args = ["-shared", "-olib.so", "lib.o", "-znoextern-protected-data"];
        run_ok(&dir, linker, &args);
    }
    let start = ".globl _start\n_start:\n";
    for (name, code, no_pie, pie) in [
        ("copy", "movl data(%rip), %eax", false, false),
        ("address", "movl $func, %eax", false, false),
        ("lea", "leaq func(%rip), %rax", true, false),
        ("call", "call func", true, true),
        ("got", "movq data@GOTPCREL(%rip), %rax", true, true),
        ("pointer", ".data\n.quad data, func", true, true),
    ] {
        assemble(&dir, name, &format!("{start}{code}"));
        for linker in linkers("ld.bfd") {
            for (mode, accepted) in [("-no-pie", no_pie), ("-pie", pie)] {
                let object = format!("{name}.o");
                let output = run(&dir, linker, &[mode, "-oout", &object, "lib.so"]);
                assert_eq!(
                    output.status.success(),
                    accepted,
                    "{linker} {mode} {name}: {output:?}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// --ignore-data-address-equality, --ignore-function-address-equality
// ---------------------------------------------------------------------------

/// `--icf=safe` keeps the functions and the data whose addresses may be
/// compared, unless the options say that nothing compares them.
#[test]
fn address_equality_in_safe_folding() {
    require!("as");
    let dir = scratch("address-equality");
    let mut source = String::new();
    // Pairs of functions: called only, address taken, exported; and data.
    for (name, value) in [("called", 1), ("taken", 2), ("shown", 3)] {
        for copy in ["1", "2"] {
            let symbol = format!("{name}{copy}");
            source.push_str(&format!(
                ".section .text.{symbol},\"ax\",@progbits
                {symbol}: .cfi_startproc
                movl ${value}, %eax
                ret
                .cfi_endproc\n"
            ));
        }
    }
    source.push_str(".globl shown1, shown2\n");
    for copy in ["1", "2"] {
        source.push_str(&format!(
            ".section .rodata.data{copy},\"a\",@progbits\ndata{copy}: .quad 5\n"
        ));
    }
    source.push_str(
        ".text
        .globl _start
        _start: call called1
        call called2
        lea taken1(%rip), %rax
        lea taken2(%rip), %rax
        mov data1(%rip), %rax
        mov data2(%rip), %rax\n",
    );
    assemble(&dir, "plain", &source);
    let folded = |linker: &str, args: &[&str]| -> Vec<String> {
        let output = run(
            &dir,
            linker,
            &[&["-oout", "--print-icf-sections"], args].concat(),
        );
        assert!(output.status.success(), "{linker} {args:?}: {output:?}");
        let text = [output.stdout, output.stderr].concat();
        let mut names: Vec<String> = String::from_utf8_lossy(&text)
            .lines()
            .filter(|line| line.contains("removing identical section"))
            .filter_map(|line| Some(line.split_once(":(.")?.1.split_once("2)")?.0.to_owned()))
            .collect();
        names.sort();
        names
    };
    for linker in linkers("ld.lld") {
        // Without a table, only lld takes every section as significant.
        let functions = folded(linker, &["--icf=safe", "plain.o"]);
        if linker == QLD {
            assert_eq!(functions, ["text.called", "text.shown"]);
            assert_eq!(
                folded(
                    linker,
                    &["--icf=safe", "--export-dynamic", "-pie", "plain.o"]
                ),
                ["text.called"]
            );
        }
        let args = ["--icf=all", "--ignore-data-address-equality", "plain.o"];
        let all = ["rodata.data", "text.called", "text.shown", "text.taken"];
        assert_eq!(folded(linker, &args), all, "{linker}");
    }
    let (data, code) = (
        "--ignore-data-address-equality",
        "--ignore-function-address-equality",
    );
    for (args, expected) in [
        (
            &[data][..],
            &["rodata.data", "text.called", "text.shown"][..],
        ),
        (&[code], &["text.called", "text.shown", "text.taken"]),
        (
            &[data, code],
            &["rodata.data", "text.called", "text.shown", "text.taken"],
        ),
    ] {
        let args = [&["--icf=safe", "plain.o"], args].concat();
        assert_eq!(folded(QLD, &args), expected, "{args:?}");
    }
    // A table says which addresses matter, of functions and of data.
    if !has("llvm-mc") {
        println!("SKIPPED: llvm-mc not found, no address significance table");
        return;
    }
    let table = "\n.addrsig\n.addrsig_sym taken1\n.addrsig_sym taken2\n";
    fs::write(dir.join("table.s"), source + table).unwrap();
    let args = [
        "-filetype=obj",
        "-triple=x86_64",
        "table.s",
        "-o",
        "table.o",
    ];
    run_ok(&dir, "llvm-mc", &args);
    for linker in linkers("ld.lld") {
        let args = ["--icf=safe", data, "table.o"];
        let expected = ["rodata.data", "text.called", "text.shown"];
        assert_eq!(folded(linker, &args), expected, "{linker}");
    }
    let expected = ["rodata.data", "text.called", "text.shown"];
    assert_eq!(folded(QLD, &["--icf=safe", "table.o"]), expected);
}

// ---------------------------------------------------------------------------
// --warn-backrefs
// ---------------------------------------------------------------------------

/// A member that only later inputs refer to is reported, unless a later
/// input could have provided the symbol.
#[test]
fn backward_references() {
    require!("as", "ar");
    let dir = scratch("backrefs");
    assemble(&dir, "main", &function("_start", &["one"]));
    assemble(&dir, "one", &function("one", &["two"]));
    assemble(&dir, "two", &function("two", &[]));
    assemble(&dir, "again", &function("two", &[]));
    for name in ["one", "two", "again"] {
        let (library, object) = (format!("lib{name}.a"), format!("{name}.o"));
        run_ok(&dir, "ar", &["rcs", &library, &object]);
    }
    let one = "one in main.o refers to libone.a(one.o)";
    let two = "two in libone.a(one.o) refers to libtwo.a(two.o)";
    let cases: &[(&[&str], &[&str])] = &[
        (&["main.o", "libone.a", "libtwo.a"], &[]),
        (&["main.o", "libtwo.a", "libone.a"], &[two]),
        (&["libone.a", "main.o", "libtwo.a"], &[one]),
        (&["libtwo.a", "main.o", "libone.a"], &[two]),
        (
            &[
                "--start-group",
                "libtwo.a",
                "main.o",
                "libone.a",
                "--end-group",
            ],
            &[],
        ),
        (
            &["main.o", "--start-lib", "two.o", "one.o", "--end-lib"],
            &[],
        ),
        (
            &["main.o", "--start-lib", "two.o", "--end-lib", "libone.a"],
            &["two in libone.a(one.o) refers to two.o"],
        ),
        // Two groups in a row are two groups.
        (
            &[
                "main.o",
                "--start-group",
                "libtwo.a",
                "--end-group",
                "--start-group",
                "libone.a",
                "--end-group",
            ],
            &[two],
        ),
        // GNU ld links this, with the later library.
        (&["main.o", "libtwo.a", "libone.a", "libagain.a"], &[]),
        (&["-u", "two", "libtwo.a", "main.o", "libone.a"], &[]),
        (
            &[
                "main.o",
                "libtwo.a",
                "libone.a",
                "--warn-backrefs-exclude=*two.a(*)",
            ],
            &[],
        ),
        (
            &[
                "main.o",
                "libtwo.a",
                "libone.a",
                "--warn-backrefs-exclude=*two.a",
            ],
            &[two],
        ),
    ];
    for linker in linkers("ld.lld") {
        for (args, expected) in cases {
            let args = [&["-oout", "--warn-backrefs"], *args].concat();
            let output = run(&dir, linker, &args);
            assert!(output.status.success(), "{linker} {args:?}: {output:?}");
            let text = String::from_utf8_lossy(&output.stderr);
            let found: Vec<&str> = text
                .lines()
                .filter_map(|line| Some(line.split_once("backward reference detected: ")?.1))
                .collect();
            assert_eq!(found, *expected, "{linker} {args:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Reports: executable stacks, writable code, properties of the inputs
// ---------------------------------------------------------------------------

/// The lines `linker` prints, without its name, and whether it succeeds.
fn messages(dir: &Path, linker: &str, args: &[&str]) -> (bool, Vec<String>) {
    let output = run(dir, linker, args);
    let text = [output.stdout, output.stderr].concat();
    let lines = String::from_utf8_lossy(&text)
        .lines()
        .map(|line| {
            let name = line.split(": ").next().unwrap_or_default();
            let named = name.ends_with("ld.bfd") || name.ends_with("ld.lld") || name == "qld";
            let line = if named { &line[name.len() + 2..] } else { line };
            line.to_owned()
        })
        .collect();
    (output.status.success(), lines)
}

#[test]
fn executable_stacks_and_segments() {
    require!("as");
    let dir = scratch("execstack");
    let start = function("_start", &[]);
    assemble(&dir, "plain", &start);
    // `assemble` adds a note of its own, which does not ask for anything.
    let asks = ".section .note.GNU-stack,\"x\",@progbits\n";
    fs::write(dir.join("asks.s"), format!("{start}{asks}")).unwrap();
    run_ok(&dir, "as", &["asks.s", "-oasks.o"]);
    let option = "enabling an executable stack because of -z execstack command line option";
    let object = "asks.o: requires executable stack \
                  (because the .note.GNU-stack section is executable)";
    let rwx = "out has a LOAD segment with RWX permissions";
    // GNU ld 2.39 has the first of these warnings, 2.42 the errors.
    let gnu = common::tools::find_program("ld.bfd")
        .and_then(|ld| common::fixture::binutils_version(&ld))
        .is_some_and(|version| version >= (2, 42));
    let linkers = if gnu { linkers("ld.bfd") } else { vec![QLD] };
    // What GNU ld says without `--warn-…` depends on its configuration.
    for (args, warnings) in [
        (&["asks.o", "--warn-execstack"][..], &[object][..]),
        (&["asks.o", "--warn-execstack-objects"], &[object]),
        (&["plain.o", "--warn-execstack"], &[]),
        (&["asks.o", "--no-warn-execstack"], &[]),
        (&["asks.o", "--error-execstack", "--no-warn-execstack"], &[]),
        (&["asks.o", "--warn-execstack", "-znoexecstack"], &[]),
        (&["plain.o", "--warn-execstack", "-zexecstack"], &[option]),
        (&["plain.o", "--warn-execstack-objects", "-zexecstack"], &[]),
        (&["asks.o", "--warn-execstack", "-r"], &[object]),
        (&["plain.o", "-N", "--warn-rwx-segments"], &[rwx]),
        (&["plain.o", "--warn-rwx-segments"], &[]),
        (&["plain.o", "-N", "--no-warn-rwx-segments"], &[]),
        (
            &[
                "plain.o",
                "-N",
                "--error-rwx-segments",
                "--no-warn-rwx-segments",
            ],
            &[],
        ),
    ] {
        for linker in &linkers {
            let args = [&["-oout"], args].concat();
            let expected: Vec<String> = warnings.iter().map(|w| format!("warning: {w}")).collect();
            assert_eq!(
                messages(&dir, linker, &args),
                (true, expected),
                "{linker} {args:?}"
            );
        }
    }
    for args in [
        ["asks.o", "--error-execstack", "--warn-execstack"],
        ["plain.o", "-N", "--error-rwx-segments"],
    ] {
        for linker in &linkers {
            let args = [&["-oout"], &args[..]].concat();
            let (success, lines) = messages(&dir, linker, &args);
            assert!(!success, "{linker} {args:?}");
            assert!(lines[0].starts_with("error: "), "{linker}: {lines:?}");
        }
    }
    assert_eq!(
        messages(&dir, QLD, &["-oout", "asks.o", "-N"]),
        (true, vec![])
    );
}

#[test]
fn indirect_external_access_controls_properties_and_copy_relocations() {
    use qld::elf::read::{Elf64Le, ElfFile, Source};
    require!("as", "readelf");
    let dir = scratch("indirect-access");
    assemble(
        &dir,
        "lib",
        ".data\n.globl var\n.type var,@object\n.size var,4\nvar: .long 1",
    );
    assemble(&dir, "direct", ".globl _start\n_start: mov var(%rip), %eax");
    assemble(
        &dir,
        "got",
        ".globl _start\n_start: mov var@GOTPCREL(%rip), %rax",
    );
    assemble(
        &dir,
        "pointer",
        ".globl _start\n_start: ret\n.section .rodata\n.quad var+2",
    );
    let needed = |file: &str| {
        let data = fs::read(dir.join(file)).unwrap();
        ElfFile::<Elf64Le>::parse(&data, Source::new(Path::new(file)))
            .unwrap()
            .gnu_properties()
            .unwrap()
            .needed_1
            .unwrap_or(0)
    };
    let enable = "-zindirect-extern-access";
    let disable = "-znoindirect-extern-access";
    for linker in linkers("ld.bfd") {
        if linker != QLD && !run_ok(&dir, linker, &["--help"]).contains("indirect-extern-access") {
            continue;
        }
        let link = |args: &[&str]| run_ok(&dir, linker, args);
        link(&["-shared", "lib.o", enable, "-olib.so"]);
        assert_eq!(needed("lib.so") & 1, 1);
        // Only regular objects propagate the requirement.
        link(&["direct.o", "lib.so", "-oout"]);
        assert_eq!(needed("out") & 1, 0);
        assert!(run_ok(&dir, "readelf", &["-r", "out"]).contains("R_X86_64_COPY"));
        link(&["-r", "direct.o", disable, enable, "-opart.o"]);
        assert_eq!(needed("part.o") & 1, 1);
        assert!(
            !run(&dir, linker, &["part.o", "lib.so", "-oout"])
                .status
                .success()
        );
        link(&["part.o", "lib.so", enable, disable, "-oout"]);
        assert_eq!(needed("out") & 1, 0);
        assert!(run_ok(&dir, "readelf", &["-r", "out"]).contains("R_X86_64_COPY"));
        link(&["got.o", "lib.so", enable, "-oout"]);
        assert_eq!(needed("out") & 1, 1);
        assert!(run_ok(&dir, "readelf", &["-r", "out"]).contains("R_X86_64_GLOB_DAT"));
        for flag in [enable, "-znocopyreloc"] {
            link(&["pointer.o", "lib.so", flag, "-oout"]);
            assert_eq!(relocation_places(&dir, "out"), [(1, 2, 0)]);
            assert!(run_ok(&dir, "readelf", &["-d", "out"]).contains("TEXTREL"));
            assert!(
                !run(
                    &dir,
                    linker,
                    &["pointer.o", "lib.so", flag, "-ztext", "-oout"]
                )
                .status
                .success()
            );
        }
    }
}

#[test]
fn forced_x86_features_mark_output_and_report_missing_inputs() {
    use qld::elf::read::{Elf64Le, ElfFile, Source};
    require!("as");
    let dir = scratch("forced-x86-features");
    assemble(&dir, "plain", ".globl api\napi: call external@PLT\nret");
    let features = || {
        let data = fs::read(dir.join("out")).unwrap();
        ElfFile::<Elf64Le>::parse(&data, Source::new(Path::new("out")))
            .unwrap()
            .gnu_properties()
            .unwrap()
            .x86_feature_1_and
            .unwrap_or(0)
    };
    for kind in ["-r", "-shared"] {
        let args = |option| [kind, "-oout", "plain.o", "-z", option];
        for (option, bits) in [("lam-u48", 12), ("lam-u57", 8)] {
            run_ok(&dir, QLD, &args(option));
            assert_eq!(features() & 12, bits);
        }
        let (ok, warnings) = messages(&dir, QLD, &args("force-ibt"));
        assert!(
            ok && warnings.iter().any(|w| w.contains("plain.o: -z force-ibt")),
            "{warnings:?}"
        );
        assert_eq!(features() & 1, 1);
        if kind == "-shared" {
            let image = Image::read(&dir, "out");
            let &(_, _, offset, _) = image.section(".plt.sec").unwrap();
            assert_eq!(
                &image.bytes[offset as usize..][..4],
                &[0xf3, 0x0f, 0x1e, 0xfa]
            );
        }
        let report = |force, level| {
            let opts = args(force);
            messages(&dir, QLD, &[&opts[..], &["-z", level]].concat())
        };
        let (ok, lines) = report("force-ibt", "cet-report=error");
        assert!(
            !ok && lines.iter().any(|l| l.contains("missing IBT")),
            "{lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("force-ibt")));
        let (ok, lines) = report("lam-u48", "lam-report=error");
        assert!(ok && !lines.iter().any(|l| l.contains("LAM_")), "{lines:?}");
        let (ok, lines) = report("lam-u57", "lam-report=error");
        assert!(
            !ok && lines.iter().any(|l| l.contains("LAM_U48")),
            "{lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("LAM_U57")));
    }
}

/// x86 properties, in GNU ld's words.
#[test]
fn relocation_sections_can_precede_their_targets() {
    require!("as");
    let dir = scratch("forward-relocations");
    assemble(
        &dir,
        "input",
        r#"
        .globl _start
        _start: ret
        .section .first,"aw"
        .quad _start
        .section .later,"aw"
        .quad 0
        .section .tail,"aw"
        .quad _start + 4
    "#,
    );
    let image = Image::read(&dir, "input.o");
    let index = |name| image.sections.iter().position(|s| s.0 == name).unwrap();
    let table = u64::from_le_bytes(image.bytes[40..48].try_into().unwrap()) as usize;
    let reloc = index(".rela.first");
    let first = index(".first") as u32;
    let later = index(".later") as u32;
    assert!(reloc < later as usize);
    let redirect = |target: u32| {
        // Only sh_info determines the target, even when the section name
        // suggests otherwise. The tail has ordinary backward relocations.
        let mut bytes = image.bytes.clone();
        let start = table + reloc * 64 + 44;
        bytes[start..start + 4].copy_from_slice(&target.to_le_bytes());
        fs::write(dir.join("changed.o"), bytes).unwrap();
    };
    for target in [first, later] {
        redirect(target);
        run_ok(&dir, QLD, &["changed.o", "-o", "out"]);
        let out = Image::read(&dir, "out");
        let start = out.section(".text").unwrap().1;
        assert_eq!(
            out.words(".first"),
            [if target == first { start } else { 0 }]
        );
        assert_eq!(
            out.words(".later"),
            [if target == later { start } else { 0 }]
        );
        assert_eq!(out.words(".tail"), [start + 4]);
    }
    for target in [0, u32::MAX, index(".tail") as u32] {
        redirect(target);
        let result = run(&dir, QLD, &["changed.o", "-o", "bad"]);
        assert!(!result.status.success(), "target {target}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains("relocation section target"), "{stderr}");
        if target == index(".tail") as u32 {
            assert!(stderr.contains("duplicate"), "{stderr}");
        }
    }
}

#[test]
fn multiple_property_sections_are_merged_in_the_section_walk() {
    require!("as", "readelf");
    let dir = scratch("multiple-properties");
    assemble(
        &dir,
        "input",
        r#"
        .globl _start
        _start: ret
        .section .note.gnu.property,"a",@note
        .balign 8
        .long 4,16,5
        .asciz "GNU"
        .long 0xc0000002,4,3,0
        .section .note.second,"a",@note
        .balign 8
        .long 4,16,5
        .asciz "GNU"
        .long 0xc0000002,4,2,0
    "#,
    );
    let image = Image::read(&dir, "input.o");
    let table = u64::from_le_bytes(image.bytes[40..48].try_into().unwrap()) as usize;
    let header = |name| table + image.sections.iter().position(|s| s.0 == name).unwrap() * 64;
    let first = header(".note.gnu.property");
    let second = header(".note.second");
    let mut bytes = image.bytes;
    bytes.copy_within(first..first + 4, second);
    fs::write(dir.join("two.o"), bytes).unwrap();
    for flags in [&["-r"][..], &["-static"]] {
        let mut args = flags.to_vec();
        args.extend(["two.o", "-o", "out"]);
        run_ok(&dir, QLD, &args);
        let notes = run_ok(&dir, "readelf", &["-nW", "out"]);
        assert_eq!(notes.matches("SHSTK").count(), 1, "{notes}");
        assert!(!notes.contains("IBT"), "{notes}");
    }
}

#[test]
fn x86_property_reports() {
    require!("as");
    let dir = scratch("x86-reports");
    let property = |number: u32, value: u32| format!(".long {number:#x}, 4, {value}, 0\n");
    let note = |properties: &str| {
        format!(
            ".section .note.gnu.property,\"a\"\n.p2align 3\n.long 4, 2f-1f, 5\n\
             .asciz \"GNU\"\n1: {properties}2:\n"
        )
    };
    let code = function("_start", &[]);
    let some = [
        property(0xc000_0002, 0b0111),
        property(0xc000_8002, 0b0011),
        property(0xc001_0002, 0b1000),
    ];
    for (name, source) in [
        ("some", format!("{code}{}", note(&some.concat()))),
        ("none", ".globl other\nother: ret\n".to_owned()),
    ] {
        fs::write(dir.join(format!("{name}.s")), source).unwrap();
        let object = format!("-o{name}.o");
        let source = format!("{name}.s");
        run_ok(&dir, "as", &["-mx86-used-note=no", &source, &object]);
    }
    let needed = "some.o: x86 ISA needed: x86-64-baseline, x86-64-v2";
    let used = "some.o: x86 ISA used: x86-64-v4";
    let u48 = "none.o: missing LAM_U48 property";
    let u57 = [
        "some.o: missing LAM_U57 property",
        "none.o: missing LAM_U57 property",
    ];
    for linker in linkers("ld.bfd") {
        for (option, expected) in [
            ("isa-level-report=all", &[needed, used][..]),
            ("isa-level-report=needed", &[needed]),
            ("isa-level-report=used", &[used]),
            ("isa-level-report=none", &[]),
            ("lam-u48-report=warning", &[u48]),
            ("lam-u57-report=error", &u57),
            ("lam-report=warning", &[u57[0], u48, u57[1]]),
            ("lam-report=none", &[]),
        ] {
            let args = ["-oout", "some.o", "none.o", "-z", option];
            let (success, lines) = messages(&dir, linker, &args);
            if linker != QLD && lines.iter().any(|line| line.ends_with(" ignored")) {
                println!("SKIPPED: this {linker} has no -z {option}");
                continue;
            }
            assert_eq!(success, !option.ends_with("error"), "{linker} {option}");
            // GNU ld puts the severity after the file's name.
            let lines: Vec<String> = lines
                .iter()
                .filter(|line| line.contains(".o: "))
                .map(|line| {
                    ["warning: ", "error: ", "note: "]
                        .iter()
                        .fold(line.clone(), |line, word| line.replace(word, ""))
                })
                .collect();
            assert_eq!(lines, expected, "{linker} {option}");
        }
    }
    let args = ["-oout", "some.o", "-z", "isa-level-report=sometimes"];
    assert!(!run(&dir, QLD, &args).status.success());
}

/// AArch64 and RISC-V properties, in lld's words. lld 20 has the first two.
#[test]
fn aarch64_pauth_metadata_and_reports() {
    require!("llvm-mc");
    let dir = scratch("aarch64-pauth");
    let make = |name: &str, source: &str| {
        fs::write(dir.join("in.s"), format!(".text\nnop\n{source}\n")).unwrap();
        run_ok(
            &dir,
            "llvm-mc",
            &["-filetype=obj", "-triple=aarch64", "in.s", "-o", name],
        );
    };
    let note = |platform: u64, version: u64| {
        format!(
            r#"
        .section .note.gnu.property,"a",%note
        .p2align 3
        .long 4,24,5
        .asciz "GNU"
        .long 0xc0000001,16
        .quad {platform},{version}
    "#
        )
    };
    let attributes = |platform: u64, schema: u64| {
        format!(
            r#"
        .section .ARM.attributes,"",%0x70000003
        .byte 65
        1: .long 2f-1b
        .asciz "aeabi_pauthabi"
        .byte 0,0,1
        .uleb128 {platform}
        .byte 2
        .uleb128 {schema}
        2:
    "#
        )
    };
    make("plain.o", "");
    make("note.o", &note(49, 19));
    make("attr.o", &attributes(49, 19));
    make("other.o", &note(49, 20));
    make("conflict.o", &(note(49, 20) + &attributes(49, 19)));
    make(
        "double.o",
        &note(49, 19).replace("4,24,5", "4,48,5").replace(
            ".quad 49,19",
            ".quad 49,19\n.long 0xc0000001,16\n.quad 49,19",
        ),
    );
    make(
        "short.o",
        &note(49, 19)
            .replace("4,24,5", "4,16,5")
            .replace("0001,16", "0001,8")
            .replace(".quad 49,19", ".quad 49"),
    );
    make("invalid.o", &attributes(0, 1));
    make("wide.o", &attributes(0x123456789, 0x1000000001));
    let info = |file: &str| {
        let words = Image::read(&dir, file).words(".note.gnu.property");
        assert_eq!(words.len(), 5, "{file}");
        assert_eq!(words[2], (16u64 << 32) | 0xc0000001, "{file}");
        (words[3], words[4])
    };
    run_ok(&dir, QLD, &["-r", "attr.o", "note.o", "-o", "partial.o"]);
    assert_eq!(info("partial.o"), (49, 19));
    run_ok(&dir, QLD, &["-shared", "partial.o", "-o", "final.so"]);
    assert_eq!(info("final.so"), (49, 19));
    for (file, expected) in [
        ("invalid.o", (0, 0)),
        ("wide.o", (0x123456789, 0x1000000001)),
    ] {
        run_ok(&dir, QLD, &["-r", file, "-o", "again.o"]);
        assert_eq!(info("again.o"), expected);
        run_ok(&dir, QLD, &["-shared", "again.o", "-o", "final.so"]);
        assert_eq!(info("final.so"), expected);
    }
    for (file, why) in [
        ("other.o", "incompatible values of AArch64 PAuth core info"),
        ("conflict.o", "conflicting AArch64 PAuth data"),
        ("short.o", "must be 16 bytes"),
        ("double.o", "multiple GNU_PROPERTY_AARCH64_FEATURE_PAUTH"),
    ] {
        let result = run(
            &dir,
            QLD,
            &["-r", "note.o", file, "-z", "pauth-report=none", "-o", "bad"],
        );
        let msg = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && msg.contains(why),
            "{file}: {msg}"
        );
    }
    for linker in linkers("ld.lld") {
        let args = [
            "-r",
            "plain.o",
            "note.o",
            "-o",
            "mixed.o",
            "-z",
            "pauth-report=warning",
        ];
        let (ok, warning) = messages(&dir, linker, &args);
        if linker != QLD && warning.iter().any(|m| m.contains("unknown -z value")) {
            continue;
        }
        assert!(ok, "{linker}: {warning:?}");
        assert_eq!(
            warning,
            [
                "warning: plain.o: -z pauth-report: file does not have AArch64 PAuth core info while 'note.o' has one"
            ],
            "{linker}"
        );
        assert_eq!(info("mixed.o"), (49, 19));
        let mut args = args.to_vec();
        args.extend(["-z", "pauth-report=error"]);
        assert!(!run(&dir, linker, &args).status.success());
        args.extend(["-z", "pauth-report=none"]);
        assert_eq!(messages(&dir, linker, &args), (true, Vec::new()));
    }
    run_ok(
        &dir,
        QLD,
        &[
            "-r",
            "plain.o",
            "-z",
            "pauth-report=error",
            "-o",
            "plain-out.o",
        ],
    );
    run_ok(
        &dir,
        QLD,
        &[
            "-r",
            "note.o",
            "--start-lib",
            "plain.o",
            "other.o",
            "--end-lib",
            "-z",
            "pauth-report=error",
            "-o",
            "lazy.o",
        ],
    );
    assert_eq!(info("lazy.o"), (49, 19));
}

#[test]
fn other_property_reports() {
    require!("llvm-mc");
    let dir = scratch("other-reports");
    fs::write(dir.join("a.s"), ".globl _start\n_start: ret\n").unwrap();
    for (triple, reports) in [
        (
            "aarch64",
            &[
                (
                    "bti-report",
                    "file does not have GNU_PROPERTY_AARCH64_FEATURE_1_BTI property",
                ),
                (
                    "gcs-report",
                    "file does not have GNU_PROPERTY_AARCH64_FEATURE_1_GCS property",
                ),
                (
                    "execute-only-report",
                    "a.o:(.text) does not have SHF_AARCH64_PURECODE flag set",
                ),
            ][..],
        ),
        (
            "riscv64",
            &[
                (
                    "zicfilp-unlabeled-report",
                    "file does not have GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_UNLABELED property",
                ),
                (
                    "zicfilp-func-sig-report",
                    "file does not have GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_FUNC_SIG property",
                ),
                (
                    "zicfiss-report",
                    "file does not have GNU_PROPERTY_RISCV_FEATURE_1_CFI_SS property",
                ),
            ],
        ),
    ] {
        let triple = format!("-triple={triple}");
        run_ok(
            &dir,
            "llvm-mc",
            &["-filetype=obj", &triple, "a.s", "-o", "a.o"],
        );
        for (index, &(option, message)) in reports.iter().enumerate() {
            let known_by_lld = triple.ends_with("aarch64") && index < 2;
            for linker in if known_by_lld {
                linkers("ld.lld")
            } else {
                vec![QLD]
            } {
                for (level, success) in [("warning", true), ("error", false)] {
                    let option_value = format!("{option}={level}");
                    let found = messages(&dir, linker, &["-oout", "a.o", "-z", &option_value]);
                    let file = if option.starts_with("execute") {
                        ""
                    } else {
                        "a.o: "
                    };
                    let line = format!("{level}: {file}-z {option}: {message}");
                    if linker != QLD && found.1[0].contains("unknown -z value") {
                        println!("SKIPPED: this {linker} has no -z {option}");
                        continue;
                    }
                    assert_eq!(found.0, success, "{linker} {option_value}");
                    assert_eq!(found.1[0], line, "{linker} {option_value}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// -O0, --sort-common, --stats, --time-trace, --print-map-*
// ---------------------------------------------------------------------------

/// A partial link validates the original records before copying them.
/// The final link still sees the merge flags and the duplicate pieces.
#[test]
fn partial_merge_records() {
    require!("as");
    let dir = scratch("partial-merge");
    for (flags, width) in [("aMS", 1), ("aMS", 2), ("aMS", 4), ("aM", 4)] {
        let section = format!(".section .records,\"{flags}\",@progbits,{width}");
        let record = format!(".byte 1\n.zero {}", width * 2 - 1);
        assemble(&dir, "records", &format!("{section}\n{record}\n{record}"));
        run_ok(&dir, QLD, &["-r", "records.o", "-o", "partial.o"]);
        let partial = Image::read(&dir, "partial.o");
        let &(_, _, pos, len) = partial.section(".records").unwrap();
        assert_eq!(len, 4 * width);
        let contents = &partial.bytes[pos as usize..(pos + len) as usize];
        let mut expected = vec![0; len as usize];
        expected[0] = 1;
        expected[2 * width as usize] = 1;
        assert_eq!(contents, expected);
        run_ok(&dir, QLD, &["-shared", "partial.o", "-o", "final"]);
        let image = Image::read(&dir, "final");
        assert_eq!(image.section(".records").unwrap().3, 2 * width);

        // Change the final character, or make the last fixed record
        // incomplete. An assembler can otherwise pad them to full width.
        let mut original = Image::read(&dir, "records.o");
        let &(_, _, offset, _) = original.section(".records").unwrap();
        let (problem, at) = if flags == "aMS" {
            original.bytes[(offset + len - width) as usize] = 1;
            ("string is not null terminated", offset + 2 * width)
        } else {
            let shoff = u64::from_le_bytes(original.bytes[40..48].try_into().unwrap());
            let index = original
                .sections
                .iter()
                .position(|s| s.0 == ".records")
                .unwrap();
            let size = shoff as usize + index * 64 + 32;
            original.bytes[size..size + 8].copy_from_slice(&(len - 1).to_le_bytes());
            ("size is not a multiple", offset + len - width)
        };
        fs::write(dir.join("bad.o"), original.bytes).unwrap();
        for mode in [&["-r"][..], &["-r", "-O0"], &["-shared"]] {
            let failed = run(&dir, QLD, &[mode, &["bad.o", "-o", "bad"]].concat());
            let err = String::from_utf8_lossy(&failed.stderr);
            assert!(
                !failed.status.success() && err.contains(problem),
                "{mode:?}: {err}"
            );
            assert!(err.contains(&format!("offset {at:#x}")), "{err}");
        }
    }
}

/// `-O0` copies mergeable sections as they are, as in lld and GNU ld 2.47;
/// references still find their strings.
#[test]
fn unmerged_sections() {
    require!("as");
    let dir = scratch("no-merge");
    let strings = "
        .section .rodata.str1.1,\"aMS\",@progbits,1
        one: .string \"abc\"
        two: .string \"abc\"
        .data
        .quad one, two, .rodata.str1.1 + 4\n";
    assemble(&dir, "a", &format!("{}{strings}", function("_start", &[])));
    assemble(&dir, "b", strings);
    let gnu = common::tools::find_program("ld.bfd")
        .and_then(|ld| common::fixture::binutils_version(&ld))
        .is_some_and(|version| version >= (2, 47));
    let mut all = linkers("ld.lld");
    all.extend(gnu.then_some("ld.bfd"));
    let link = |linker: &str, args: &[&str]| {
        run_ok(&dir, linker, &[&["-oout", "a.o", "b.o"], args].concat());
        let image = Image::read(&dir, "out");
        let &(_, address, offset, size) = image.section(".rodata").unwrap();
        let contents = &image.bytes[offset as usize..(offset + size) as usize];
        let offsets: Vec<u64> = image.words(".data").iter().map(|a| a - address).collect();
        (contents.to_vec(), offsets)
    };
    for linker in all {
        assert_eq!(
            link(linker, &["-O0"]),
            (b"abc\0abc\0abc\0abc\0".to_vec(), vec![0, 4, 4, 8, 12, 12]),
            "{linker}"
        );
        // The last level given counts.
        for args in [&["-O0", "-O1"][..], &["-O1"], &[]] {
            assert_eq!(
                link(linker, args),
                (b"abc\0".to_vec(), vec![0; 6]),
                "{linker}"
            );
        }
    }
}

#[test]
fn common_symbols_in_order_of_alignment() {
    require!("as", "nm");
    let dir = scratch("sort-common");
    let common = [
        ("a", 1),
        ("b", 8),
        ("c", 2),
        ("d", 32),
        ("e", 4),
        ("f", 64),
        ("g", 8),
    ];
    let mut source = function("_start", &[]);
    for (name, align) in common {
        source.push_str(&format!(".comm {name},{align},{align}\n"));
    }
    assemble(&dir, "a", &source);
    let order = |linker: &str, option: &[&str]| -> Vec<u32> {
        run_ok(&dir, linker, &[&["-oout", "a.o"], option].concat());
        let symbols = run(&dir, "nm", &["-n", "out"]).stdout;
        String::from_utf8(symbols)
            .unwrap()
            .lines()
            .filter_map(|line| line.split(' ').next_back())
            .filter_map(|name| common.iter().find(|(n, _)| *n == name))
            // GNU ld does not tell alignments above 8 apart.
            .map(|(_, align)| 16.min(*align))
            .collect()
    };
    for linker in linkers("ld.bfd") {
        let descending = [16, 16, 8, 8, 4, 2, 1];
        assert_eq!(order(linker, &["--sort-common"]), descending, "{linker}");
        let option = ["--sort-common=descending"];
        assert_eq!(order(linker, &option), descending, "{linker}");
        let ascending = [1, 2, 4, 8, 8, 16, 16];
        let option = ["--sort-common=ascending"];
        assert_eq!(order(linker, &option), ascending, "{linker}");
    }
    assert_eq!(order(QLD, &[]), [1, 8, 2, 16, 4, 16, 8]);
    let args = ["-oout", "a.o", "--sort-common=sideways"];
    assert!(!run(&dir, QLD, &args).status.success());
}

#[test]
fn times() {
    require!("as");
    let dir = scratch("times");
    assemble(&dir, "a", &function("_start", &[]));
    for linker in linkers("ld.bfd") {
        let output = run(&dir, linker, &["-oout", "a.o", "--stats"]);
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.contains(": total time in link: "), "{linker}: {text}");
        // GNU ld 2.42 does not know the opposite.
        if linker == QLD {
            let output = run(&dir, linker, &["-oout", "a.o", "--stats", "--no-stats"]);
            assert!(output.stderr.is_empty(), "{linker}");
        }
    }
    let trace = run_ok(&dir, QLD, &["-oout", "a.o", "--time-trace=-"]);
    assert!(trace.starts_with(r#"{"traceEvents":["#), "{trace}");
    for linker in linkers("ld.lld") {
        for (option, file) in [
            ("--time-trace", "out.time-trace"),
            ("--time-trace=trace.json", "trace.json"),
        ] {
            let args = ["-oout", "a.o", option, "--time-trace-granularity=0"];
            run_ok(&dir, linker, &args);
            let trace = fs::read_to_string(dir.join(file)).unwrap();
            fs::remove_file(dir.join(file)).unwrap();
            assert!(trace.starts_with("{\"traceEvents\":["), "{linker}");
            assert!(trace.matches("\"ph\":\"X\"").count() > 5, "{linker}");
            assert_eq!(trace.matches('{').count(), trace.matches('}').count());
        }
        run_ok(
            &dir,
            linker,
            &["-oout", "a.o", "--time-trace-granularity=0"],
        );
        assert!(!dir.join("out.time-trace").exists(), "{linker}");
    }
}

#[test]
fn map_contents() {
    require!("as");
    let dir = scratch("map-contents");
    let source = "
        local: ret
        .section .text.kept,\"axG\",@progbits,group,comdat
        inner: ret
        .section .text.unused,\"ax\",@progbits
        gone: ret\n";
    assemble(
        &dir,
        "a",
        &format!("{}{source}", function("_start", &["inner"])),
    );
    assemble(&dir, "b", source);
    let map = |args: &[&str]| {
        let common = ["-oout", "a.o", "b.o", "--gc-sections", "-Map=map"];
        run_ok(&dir, QLD, &[&common, args].concat());
        fs::read_to_string(dir.join("map")).unwrap()
    };
    let plain = map(&[]);
    assert!(
        plain.contains("_start") && !plain.contains("inner"),
        "{plain}"
    );
    assert!(!plain.contains("Discarded"), "{plain}");
    let locals = map(&["--print-map-locals"]);
    assert_eq!(locals.matches("(local) inner").count(), 1, "{locals}");
    assert_eq!(locals.matches("(local) local").count(), 1, "{locals}");
    assert!(!locals.contains("gone"), "{locals}");
    let discarded = map(&["--print-map-discarded"]);
    let (sections, discarded) = discarded.split_once("Discarded input sections").unwrap();
    assert_eq!(sections.trim_end(), plain.trim_end());
    for section in [
        "a.o:(.text.unused)",
        "b.o:(.text.kept)",
        "b.o:(.text.unused)",
    ] {
        assert!(discarded.contains(section), "{discarded}");
    }
    assert!(!discarded.contains("a.o:(.text.kept)"), "{discarded}");
}

// ---------------------------------------------------------------------------
// Options of one target
// ---------------------------------------------------------------------------

/// Assembles `source` for another target, with GNU as (`prefix-as`) or
/// `llvm-mc`. `false` if there is neither.
fn cross_assemble(dir: &Path, prefix: &str, name: &str, source: &str) -> bool {
    let (input, object) = (format!("{name}.s"), format!("{name}.o"));
    fs::write(dir.join(&input), source).unwrap();
    let gnu = format!("{prefix}-as");
    if has(&gnu) {
        run_ok(dir, &gnu, &[&input, "-o", &object]);
    } else if has("llvm-mc") {
        let triple = format!("-triple={prefix}");
        let args = ["-filetype=obj", &triple, &input, "-o", &object];
        run_ok(dir, "llvm-mc", &args);
    } else {
        println!("SKIPPED: neither {gnu} nor llvm-mc found");
        return false;
    }
    true
}

/// With `--no-tls-optimize`, an executable keeps the calls of
/// `__tls_get_addr` and the loads of offsets, and its GOT has what they
/// need. Runs the program where `qemu-ppc64le-static` is.
#[test]
fn ppc64_no_tls_optimize() {
    let dir = scratch("no-tls-optimize");
    // The thread pointer is set up by hand; `__tls_get_addr` here takes a
    // module and an offset, as the real one does, for the first module.
    let source = "
        .abiversion 2
        .text
        .globl _start
_start: addis 2,12,.TOC.-_start@ha
        addi 2,2,.TOC.-_start@l
        addis 13,2,block@toc@ha
        addi 13,13,block@toc@l
        addi 13,13,0x7000
        stdu 1,-64(1)
        addis 3,2,one@got@tlsgd@ha
        addi 3,3,one@got@tlsgd@l
        bl __tls_get_addr(one@tlsgd)
        nop
        lwz 30,0(3)
        addis 3,2,two@got@tlsld@ha
        addi 3,3,two@got@tlsld@l
        bl __tls_get_addr(two@tlsld)
        nop
        addis 3,3,two@dtprel@ha
        lwz 3,two@dtprel@l(3)
        add 30,30,3
        addis 4,2,three@got@tprel@ha
        ld 4,three@got@tprel@l(4)
        add 4,4,three@tls
        lwz 4,0(4)
        add 3,30,4
        addis 4,13,one@tprel@ha
        lwz 4,one@tprel@l(4)
        add 3,3,4
        li 0,1
        sc
        .globl __tls_get_addr
        .type __tls_get_addr,@function
__tls_get_addr:
        ld 4,0(3)
        cmpdi 4,1
        bne 1f
        ld 3,8(3)
        add 3,3,13
        addi 3,3,0x1000
        blr
1:      li 3,99
        li 0,1
        sc
        .section .tdata,\"awT\",@progbits
        .globl one, two, three
one:    .long 1
two:    .long 20
three:  .long 11
        .data
        .p2align 4
block:  .long 1, 20, 11, 0
";
    if !cross_assemble(&dir, "powerpc64le-linux-gnu", "a", source) {
        return;
    }
    let opcodes = |linker: &str, args: &[&str]| -> Vec<u64> {
        run_ok(&dir, linker, &[&["-oout", "a.o"], args].concat());
        if has("qemu-ppc64le-static") {
            let status = run(&dir, "qemu-ppc64le-static", &["./out"]).status;
            assert_eq!(status.code(), Some(33), "{linker} {args:?}");
        } else {
            println!("SKIPPED: running the program needs qemu-ppc64le-static");
        }
        let text = Image::read(&dir, "out").words(".text");
        text.iter()
            .flat_map(|pair| [pair & 0xffff_ffff, pair >> 32])
            .map(|word| word >> 26)
            .collect()
    };
    // 18 is a call; the relaxed code has none.
    let calls = |opcodes: &[u64]| opcodes.iter().filter(|&&op| op == 18).count();
    let ours = opcodes(QLD, &["--no-tls-optimize"]);
    assert_eq!(calls(&ours), 2);
    assert_eq!(calls(&opcodes(QLD, &[])), 0);
    let gnu = "powerpc64le-linux-gnu-ld";
    if has(gnu) {
        let mut theirs = opcodes(gnu, &["--no-tls-optimize"]);
        // GNU ld replaces an `addis` of 0 (15) with a `nop` (24).
        for (theirs, &ours) in theirs.iter_mut().zip(&ours) {
            if (*theirs, ours) == (24, 15) {
                *theirs = ours;
            }
        }
        assert_eq!(ours, theirs);
    } else {
        println!("SKIPPED: {gnu} not found");
    }
}

/// `--save-restore-funcs` provides the routines in relocatable output, and
/// `--no-save-restore-funcs` nowhere.
#[test]
fn ppc64_save_restore_funcs() {
    let dir = scratch("save-restore-funcs");
    let source = ".abiversion 2\n.globl _start\n_start: bl _savegpr0_30\nnop\n";
    if !cross_assemble(&dir, "powerpc64le-linux-gnu", "a", source) {
        return;
    }
    for linker in linkers("powerpc64le-linux-gnu-ld") {
        for (args, provided) in [
            (&[][..], true),
            (&["--save-restore-funcs"], true),
            (&["--no-save-restore-funcs"], false),
        ] {
            let output = run(&dir, linker, &[&["-oout", "a.o"], args].concat());
            assert_eq!(output.status.success(), provided, "{linker} {args:?}");
        }
        let size = |args: &[&str]| {
            run_ok(&dir, linker, &[&["-r", "-oout", "a.o"], args].concat());
            let image = Image::read(&dir, "out");
            // GNU ld has the routines in a section of their own.
            let size = |name| image.section(name).map_or(0, |section| section.3);
            size(".text") + size(".sfpr")
        };
        assert_eq!(size(&[]), 8, "{linker}");
        assert_eq!(size(&["--no-save-restore-funcs"]), 8, "{linker}");
        assert!(size(&["--save-restore-funcs"]) > 8, "{linker}");
    }
}

/// The addend of `R_RISCV_SUB_ULEB128` does not count, as in GNU ld, and
/// `--check-uleb128` warns about it.
#[test]
fn riscv_check_uleb128() {
    let dir = scratch("uleb128");
    let source = "
        .globl _start
_start: nop
        .data
a:      .quad 0
b:      .quad 0
v:      .byte 0x80, 0
        .reloc v, R_RISCV_SET_ULEB128, b+4
        .reloc v, R_RISCV_SUB_ULEB128, a+4
        .p2align 3\n";
    if !cross_assemble(&dir, "riscv64-linux-gnu", "a", source) {
        return;
    }
    let mut all = vec![QLD];
    let gnu = "riscv64-linux-gnu-ld";
    // GNU ld 2.42 ignores the addend and has the option.
    let version =
        common::tools::find_program(gnu).and_then(|ld| common::fixture::binutils_version(&ld));
    if version.is_some_and(|version| version >= (2, 42)) {
        all.push(gnu);
    } else {
        println!("SKIPPED: {gnu} 2.42 not found");
    }
    for linker in all {
        for (args, warns) in [
            (&[][..], false),
            (&["--check-uleb128"], true),
            (&["--check-uleb128", "--no-check-uleb128"], false),
        ] {
            let output = run(&dir, linker, &[&["-oout", "a.o"], args].concat());
            assert!(output.status.success(), "{linker} {args:?}: {output:?}");
            let text = String::from_utf8_lossy(&output.stderr);
            let warned = text.contains("R_RISCV_SUB_ULEB128 with non-zero addend");
            assert_eq!(warned, warns, "{linker} {args:?}: {text}");
            let bytes = Image::read(&dir, "out").words(".data")[2].to_le_bytes();
            assert_eq!(bytes[..2], [0x8c, 0], "{linker} {args:?}");
        }
    }
}

#[test]
fn an_unconditional_mention_keeps_a_repeated_soname() {
    require!("as", "readelf");
    let dir = scratch("repeated-soname");
    assemble(&dir, "start", &function("_start", &[]));
    assemble(&dir, "init", &function("init", &[]));
    run_ok(
        &dir,
        QLD,
        &[
            "-shared",
            "-soname",
            "libinit.so",
            "-o",
            "init.so",
            "init.o",
        ],
    );
    fs::copy(dir.join("init.so"), dir.join("other.so")).unwrap();
    for linker in linkers("ld.bfd") {
        for (first, second, keep) in [
            ("--as-needed", "--no-as-needed", true),
            ("--no-as-needed", "--as-needed", true),
            ("--as-needed", "--as-needed", false),
        ] {
            run_ok(
                &dir,
                linker,
                &["-o", "out", "start.o", first, "init.so", second, "other.so"],
            );
            let libraries = needed(&dir, "out");
            let expected: &[&str] = if keep { &["libinit.so"] } else { &[] };
            assert_eq!(libraries, expected, "{linker} {first} {second}");
        }
    }
}

#[test]
fn dynamic_export_files_use_dynamic_list_syntax() {
    require!("as", "readelf");
    let dir = scratch("dynamic-export-files");
    assemble(
        &dir,
        "start",
        &["_start", "foo", "bar", "baz"]
            .map(|n| function(n, &[]))
            .join(""),
    );
    for linker in linkers("ld.bfd") {
        let args = [
            "-pie",
            "-o",
            "out",
            "start.o",
            "--export-dynamic-symbol-list=exports",
        ];
        fs::write(dir.join("exports"), "{ foo; ba[r]; };\n").unwrap();
        run_ok(&dir, linker, &args);
        let dynsym = run_ok(&dir, "readelf", &["--dyn-syms", "-W", "out"]);
        for (name, exported) in [("foo", true), ("bar", true), ("baz", false)] {
            assert_eq!(
                dynsym
                    .lines()
                    .any(|l| l.split_whitespace().last() == Some(name)),
                exported,
                "{linker} {name}: {dynsym}"
            );
        }
        fs::write(dir.join("exports"), "foo\n").unwrap();
        assert!(!run(&dir, linker, &args).status.success(), "{linker}");
    }
}

#[test]
fn dynamic_export_lists_respect_quoted_wildcards() {
    require!("as", "readelf");
    let dir = scratch("quoted-dynamic-exports");
    assemble(
        &dir,
        "start",
        r#".globl _start, NameA, "Name*", "Name?", also
_start: ret
NameA: ret
"Name*": ret
"Name?": ret
also: ret"#,
    );
    fs::write(dir.join("exports"), r#"{ "Name*"; also; also; };"#).unwrap();
    for option in [
        "--dynamic-list=exports",
        "--export-dynamic-symbol-list=exports",
    ] {
        for linker in linkers("ld.bfd") {
            run_ok(&dir, linker, &["-pie", "-oout", "start.o", option]);
            let names = run_ok(&dir, "readelf", &["--dyn-syms", "-W", "out"]);
            for (symbol, expected) in [
                ("NameA", false),
                ("Name*", true),
                ("Name?", false),
                ("also", true),
            ] {
                assert_eq!(
                    names
                        .lines()
                        .any(|line| line.split_whitespace().last() == Some(symbol)),
                    expected,
                    "{linker} {option} {symbol}: {names}"
                );
            }
        }
    }
}

#[test]
fn output_backings_agree_on_build_ids_and_file_contents() {
    require!("as");
    let dir = scratch("backing");
    assemble(&dir, "start", &function("_start", &[]));
    for (flag, name) in [
        ("--mmap-output-file", "mapped"),
        ("--no-mmap-output-file", "written"),
    ] {
        run_ok(&dir, QLD, &["--build-id=sha1", "start.o", flag, "-o", name]);
    }
    let read = |name: &str| fs::read(dir.join(name)).unwrap();
    assert_eq!(read("mapped"), read("written"));
}

#[test]
fn linker_version_flags_preserve_input_comments_and_script_data() {
    require!("as");
    let dir = scratch("linker-version");
    let asm = function("_start", &[]) + "\n.ident \"Compiler comment\"\n";
    assemble(&dir, "start", &asm);
    fs::write(
        dir.join("version.ld"),
        "SECTIONS { .text : { *(.text) } .tag (INFO) : { BYTE(0x41) LINKER_VERSION; BYTE(0x42) } \
         .comment (INFO) : { *(.comment) } }\n",
    )
    .unwrap();
    let on = "--enable-linker-version";
    let off = "--disable-linker-version";
    let marker = format!("Linker: {}\0", qld::version_line());
    for partial in [false, true] {
        for script in [false, true] {
            for flags in [&[][..], &[off, on], &[on, off]] {
                let enabled = flags.last().map_or(script || !partial, |flag| *flag == on);
                let mut args = vec!["-o", "out", "start.o"];
                if partial {
                    args.push("-r");
                }
                if script {
                    args.extend(["-T", "version.ld"]);
                }
                args.extend(flags);
                run_ok(&dir, QLD, &args);
                let bytes = fs::read(dir.join("out")).unwrap();
                let has = |s: &[u8]| bytes.windows(s.len()).any(|w| w == s);
                assert!(has(b"Compiler comment\0"), "{args:?}");
                assert_eq!(has(marker.as_bytes()), enabled, "{args:?}");
                if script {
                    let text = if enabled { marker.as_str() } else { "" };
                    assert!(has(format!("A{text}B").as_bytes()), "{args:?}");
                }
            }
        }
    }
}

#[test]
fn failed_side_outputs_do_not_publish_the_executable() {
    require!("as");
    let dir = scratch("late-errors");
    assemble(&dir, "start", &function("_start", &[]));
    let out = dir.join("out");
    for flag in [
        "-Map=missing/out.map",
        "--dependency-file=missing/out.d",
        "--time-trace=missing/trace",
        "--separate-debug-file=missing/out.dbg",
    ] {
        for atomic in ["--atomic-output", "--no-atomic-output"] {
            let args = ["-o", "out", "start.o", flag, atomic];
            let output = run(&dir, QLD, &args);
            assert!(!output.status.success(), "{args:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("missing/"),
                "{output:?}"
            );
            assert!(!out.exists(), "{args:?}");
            fs::write(&out, b"previous").unwrap();
            assert!(!run(&dir, QLD, &args).status.success());
            assert_eq!(fs::read(&out).unwrap(), b"previous");
            fs::remove_file(&out).unwrap();
        }
    }
    assert!(
        !fs::read_dir(&dir).unwrap().any(|f| f
            .unwrap()
            .path()
            .extension()
            .is_some_and(|s| s == "tmp"))
    );
    let output = run(
        &dir,
        QLD,
        &[
            "-o",
            "out",
            "start.o",
            "-e",
            "absent",
            "--fatal-warnings",
            "--noinhibit-exec",
            "--atomic-output",
        ],
    );
    assert!(!output.status.success());
    assert!(fs::read(out).unwrap().starts_with(b"\x7fELF"));
}

#[test]
fn common_size_and_alignment_are_independent() {
    require!("as", "readelf", "ar");
    let dir = scratch("common-alignment");
    assemble(&dir, "lo", ".bss\n.space 1\n.comm x,12,4\n.comm y,4,4");
    assemble(&dir, "hi", ".comm x,4,64\n.comm y,4,64");
    assemble(&dir, "lazy", ".comm x,4,256\n.comm y,4,256");
    run_ok(&dir, "ar", &["rcs", "lazy.a", "lazy.o"]);
    for linker in linkers("ld.bfd") {
        for order in [["lo.o", "hi.o"], ["hi.o", "lo.o"]] {
            for mode in [&["-r"][..], &["-r", "-d"], &["-e", "x"]] {
                run_ok(
                    &dir,
                    linker,
                    &[mode, &order, &["lazy.a", "-o", "out"]].concat(),
                );
                let table = run_ok(&dir, "readelf", &["-Ws", "out"]);
                let rows: Vec<_> = table
                    .lines()
                    .map(|s| s.split_whitespace().collect::<Vec<_>>())
                    .collect();
                for (name, size) in [("x", "12"), ("y", "4")] {
                    let row = rows.iter().find(|s| s.last() == Some(&name)).unwrap();
                    let value = u64::from_str_radix(row[1], 16).unwrap();
                    assert_eq!(row[2], size, "{linker} {table}");
                    if mode == ["-r"] {
                        assert_eq!(row[6], "COM");
                        assert_eq!(value, 64, "{linker} {table}");
                    } else {
                        assert_ne!(row[6], "COM");
                        assert_eq!(value % 64, 0, "{linker} {table}");
                    }
                }
            }
        }
    }
}

#[test]
fn common_symbols_follow_gc_roots_and_references() {
    require!("as", "nm");
    let dir = scratch("common-gc");
    assemble(
        &dir,
        "main",
        r#"
        .globl _start
        _start: lea used(%rip), %rax; ret
        .section .text.dead,"ax"
        lea gone(%rip), %rax
        .comm used,4,4
        .comm forced,4,16
        .comm gone,4,64
        .comm hidden,4,32
        .hidden hidden
    "#,
    );
    fs::write(
        dir.join("keep.ld"),
        "SECTIONS { . = 0x400000; .text : { *(.text*) } .bss : { KEEP(*(COMMON)) } }",
    )
    .unwrap();
    let check = |linker: &str, extra: &[&str], expected: &[&str]| {
        run_ok(
            &dir,
            linker,
            &[&["--gc-sections", "-o", "out", "main.o"][..], extra].concat(),
        );
        let table = run_ok(&dir, "nm", &["out"]);
        for name in ["used", "gone", "forced", "hidden"] {
            let found = table
                .lines()
                .any(|l| l.split_whitespace().last() == Some(name));
            assert_eq!(
                found,
                expected.contains(&name),
                "{linker} {extra:?} {table}"
            );
        }
    };
    for linker in linkers("ld.lld") {
        check(linker, &[], &["used"]);
        check(linker, &["-u", "forced"], &["used", "forced"]);
        check(
            linker,
            &["-T", "keep.ld"],
            &["used", "forced", "gone", "hidden"],
        );
    }
    check(QLD, &["--require-defined=forced"], &["used", "forced"]);
    check(QLD, &["--undefined-glob=for*"], &["used", "forced"]);
    check(QLD, &["--gc-keep-exported"], &["used", "forced", "gone"]);
    check(
        QLD,
        &["-pie", "--export-dynamic-symbol=forced"],
        &["used", "forced"],
    );
}

#[test]
fn required_symbols_and_relocatable_gc_need_real_definitions() {
    require!("as", "nm");
    let dir = scratch("required-and-gc");
    assemble(
        &dir,
        "start",
        ".globl _start,foo\n_start: ret\n.section .text.foo,\"ax\"\nfoo: ret\n.comm x,4,4",
    );
    fs::write(
        dir.join("roots.ld"),
        "SECTIONS { .text : { *(.text*) } script_root = .; }",
    )
    .unwrap();
    for linker in linkers("ld.bfd") {
        let invoke = |args: &[&str], expected: bool| {
            let result = run(&dir, linker, &[args, &["-o", "out", "start.o"]].concat());
            assert_eq!(
                result.status.success(),
                expected,
                "{linker} {args:?}: {result:?}"
            );
        };
        for mode in ["-r", "-shared"] {
            invoke(&[mode, "--require-defined=missing"], false);
            invoke(&[mode, "--require-defined=foo"], true);
        }
        invoke(&["-r", "--require-defined=x"], false);
        invoke(&["-r", "-d", "--require-defined=x"], true);
        invoke(
            &["-r", "-T", "roots.ld", "--require-defined=script_root"],
            true,
        );
        // Some Ubuntu builds of BFD reject a root defined only by the
        // script. Always check qld's result, including the emitted symbol.
        let result = run(
            &dir,
            linker,
            &[
                "-r",
                "--gc-sections",
                "-T",
                "roots.ld",
                "--require-defined=script_root",
                "-o",
                "script.o",
                "start.o",
            ],
        );
        if result.status.success() {
            let names = run_ok(&dir, "nm", &["--defined-only", "script.o"]);
            assert!(
                names.lines().any(|l| l.ends_with(" script_root")),
                "{names}"
            );
        } else {
            assert!(
                linker == "ld.bfd"
                    && String::from_utf8_lossy(&result.stderr)
                        .contains("--gc-sections requires a defined symbol root"),
                "{linker}: {result:?}"
            );
        }
        for root in [&["-e", "missing"], &["-u", "missing"], &["-u", "x"]] {
            invoke(&["-r", "--gc-sections", root[0], root[1]], false);
        }
        invoke(&["-r", "--gc-sections", "-u", "missing", "-u", "foo"], true);
        invoke(&["-r", "--gc-sections", "--require-defined=foo"], true);
        let names = run_ok(&dir, "nm", &["out"]);
        assert!(names.contains(" T foo"), "{linker} {names}");
        assert!(!names.contains("_start"), "{linker} {names}");
    }
}

#[test]
fn dependencies_include_late_libraries_thin_members_and_control_files() {
    require!("as", "ar");
    let dir = scratch("complete-deps");
    assemble(&dir, "extra", &function("extra", &[]));
    assemble(&dir, "third", &function("third", &[]));
    assemble(
        &dir,
        "main",
        &(function("_start", &["extra", "third"]) + &deplibs(&["extra"])),
    );
    run_ok(&dir, "ar", &["rcs", "libextra.a", "extra.o"]);
    run_ok(&dir, "ar", &["rcsT", "libthird.a", "third.o"]);
    fs::write(dir.join("retained"), "_start\n").unwrap();
    fs::write(dir.join("exports"), "{ extra; };\n").unwrap();
    fs::write(dir.join("order"), "_start\n").unwrap();
    let trace = run_ok(
        &dir,
        QLD,
        &[
            "--dependent-libraries",
            "-L.",
            "-t",
            "--dependency-file=out.d",
            "-o",
            "out",
            "main.o",
            "libthird.a",
            "--export-dynamic-symbol-list=exports",
            "--retain-symbols-file=retained",
            "--symbol-ordering-file=order",
        ],
    );
    assert!(
        trace.lines().any(|line| line.ends_with("libextra.a")),
        "{trace}"
    );
    let deps = fs::read_to_string(dir.join("out.d")).unwrap();
    let rule = deps.split_once("\n\n").unwrap().0;
    for name in [
        "libextra.a",
        "libthird.a",
        "main.o",
        "third.o",
        "retained",
        "exports",
        "order",
    ] {
        assert_eq!(
            rule.lines()
                .filter(|line| line.trim_end_matches([' ', '\\']).ends_with(name))
                .count(),
            1,
            "{name}: {deps}"
        );
    }
    assert!(!rule.contains("extra.o"), "{deps}");
}

#[test]
fn partial_map_includes_input_offsets_locals_and_cross_references() {
    require!("as");
    let dir = scratch("partial-map");
    assemble(&dir, "first", ".globl start\nstart: .long second\n");
    assemble(
        &dir,
        "next",
        ".p2align 4\n.globl second\nsecond: nop\ninner: ret\n.section .text.dead,\"ax\"\ndead: ret\n",
    );
    let stdout = run_ok(
        &dir,
        QLD,
        &[
            "-r",
            "-M",
            "-Map=map",
            "--print-map-locals",
            "--print-map-discarded",
            "--cref",
            "--gc-sections",
            "-u",
            "start",
            "first.o",
            "next.o",
            "-o",
            "both.o",
        ],
    );
    let text = fs::read_to_string(dir.join("map")).unwrap();
    assert_eq!(text, stdout);
    let (map, cref) = text.split_once("Cross Reference Table").unwrap();
    assert!(cref.contains("second") && cref.contains("next.o"), "{cref}");
    let (map, discarded) = map.split_once("Discarded input sections").unwrap();
    assert!(discarded.contains("next.o:(.text.dead)"), "{discarded}");
    for (name, value) in [
        ("first.o:(.text)", "0"),
        ("next.o:(.text)", "10"),
        ("second", "10"),
        ("(local) inner", "11"),
    ] {
        let line = map
            .lines()
            .find(|l| l.ends_with(name))
            .unwrap_or_else(|| panic!("missing {name}: {map}"));
        assert_eq!(line.split_whitespace().next(), Some(value), "{line}");
    }
}

#[test]
fn spare_program_headers_cover_the_whole_table() {
    require!("as");
    let dir = scratch("spare-headers");
    assemble(
        &dir,
        "main",
        ".globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall",
    );
    fs::write(
        dir.join("explicit.ld"),
        "PHDRS {
        ph PT_PHDR PHDRS;
        text PT_LOAD FILEHDR PHDRS FLAGS(5);
    }
    SECTIONS {
        . = 0x400000 + SIZEOF_HEADERS;
        .text : { *(.text) } :text
    }",
    )
    .unwrap();
    fs::write(dir.join("implicit.ld"), "extra = 1;").unwrap();
    for flags in [
        &["-pie", "--dynamic-linker=/lib/ld.so"][..],
        &["-pie", "--dynamic-linker=/lib/ld.so", "implicit.ld"][..],
        &["-T", "explicit.ld"][..],
        &[
            "--section-order=EHDR PHDR RODATA TEXT DATA BSS",
            "--physical-image-base=0x100000",
        ][..],
    ] {
        let link = |extra: &[&str]| {
            run_ok(
                &dir,
                QLD,
                &[flags, extra, &["main.o", "-o", "out"]].concat(),
            );
            fs::read(dir.join("out")).unwrap()
        };
        let count = |data: &[u8]| usize::from(u16::from_le_bytes(data[56..58].try_into().unwrap()));
        let word =
            |data: &[u8], at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
        let normal = link(&[]);
        assert!(normal == link(&["--spare-program-headers=0"]));
        let data = link(&["--spare-program-headers=1", "--spare-program-headers", "3"]);
        let total = count(&data);
        assert_eq!(total, count(&normal) + 3, "{flags:?}");
        let phoff = word(&data, 32) as usize;
        let table = &data[phoff..phoff + total * 56];
        assert!(table[(total - 3) * 56..].iter().all(|&b| b == 0));
        let phdr = table
            .as_chunks::<56>()
            .0
            .iter()
            .find(|p| p[..4] == 6u32.to_le_bytes())
            .unwrap();
        assert_eq!(word(phdr, 32), table.len() as u64, "{flags:?}");
        assert_eq!(word(phdr, 40), table.len() as u64, "{flags:?}");
        if flags.contains(&"explicit.ld") {
            assert_eq!(word(&data, 24), 0x400000 + 64 + total as u64 * 56);
            run_ok(&dir, "./out", &[]);
        }
    }
    run_ok(&dir, QLD, &["-r", "main.o", "-o", "partial"]);
    run_ok(
        &dir,
        QLD,
        &["-r", "--spare-program-headers=2", "main.o", "-o", "spare"],
    );
    assert!(fs::read(dir.join("partial")).unwrap() == fs::read(dir.join("spare")).unwrap());
    let raw = run(
        &dir,
        QLD,
        &["--oformat=binary", "--spare-program-headers=2", "main.o"],
    );
    assert!(!raw.status.success());
    assert!(String::from_utf8_lossy(&raw.stderr).contains("--spare-program-headers"));
    for count in ["-1", "65534", "65535", "65536", "4294967297", "invalid"] {
        let result = run(&dir, QLD, &["--spare-program-headers", count, "main.o"]);
        assert!(!result.status.success(), "{count}");
        let err = String::from_utf8_lossy(&result.stderr);
        assert!(
            err.contains("too many program headers") || err.contains("spare-program-headers"),
            "{count}: {err}"
        );
    }
}

#[test]
fn just_symbols_imports_addresses_without_contents() {
    require!("as", "ld.bfd", "readelf");
    let dir = scratch("just-symbols");
    assemble(
        &dir,
        "rom",
        r#"
        .section .firmware,"ax",@progbits
        .local local_only
        local_only: nop
        .globl hook
        .type hook,@function
        hook: ret
        .size hook,.-hook
        .weak weak_api
        weak_api: ret
        .hidden state
        .globl state
        .type state,@object
        state: .long 99
        .size state,4
        .globl revision
        revision = 0x3579
    "#,
    );
    assemble(
        &dir,
        "main",
        r#"
        .globl _start
        _start: ret
        .data
        .quad hook,weak_api,state,revision
    "#,
    );
    for (source, mode) in [("image", "-e"), ("part.o", "-r")] {
        let mut params = vec![mode];
        if mode == "-e" {
            params.push("hook");
        }
        params.extend(["--section-start=.firmware=0x8a0000", "rom.o", "-o", source]);
        run_ok(&dir, "ld.bfd", &params);
        for linker in ["ld.bfd", QLD] {
            for spelling in [format!("--just-symbols={source}"), format!("-R{source}")] {
                run_ok(&dir, linker, &[&spelling, "main.o", "-o", "out"]);
                let image = Image::read(&dir, "out");
                assert!(image.section(".firmware").is_none());
                assert_eq!(
                    image.words(".data"),
                    [0x8a0001, 0x8a0002, 0x8a0003, 0x3579],
                    "{linker} {source}"
                );
                let symbols = run_ok(&dir, "readelf", &["-Ws", "out"]);
                assert!(!symbols.contains("local_only"));
                for (name, props) in [
                    ("hook", "1 FUNC GLOBAL DEFAULT ABS"),
                    ("weak_api", "0 NOTYPE WEAK DEFAULT ABS"),
                    ("state", "4 OBJECT GLOBAL HIDDEN ABS"),
                ] {
                    let line = symbols.lines().find(|l| l.ends_with(name)).unwrap();
                    assert!(
                        line.split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                            .contains(props),
                        "{line}"
                    );
                }
                let boundary = symbols.lines().find(|l| l.ends_with(" _end")).unwrap();
                assert!(!boundary.contains(" ABS "), "{boundary}");
            }
        }
    }
    run_ok(
        &dir,
        QLD,
        &["-r", "-R", "rom.o", "main.o", "-o", "combined.o"],
    );
    run_ok(&dir, QLD, &["combined.o", "-o", "final"]);
    assert_eq!(Image::read(&dir, "final").words(".data"), [1, 2, 3, 0x3579]);
    run_ok(
        &dir,
        QLD,
        &[
            "--dependency-file=deps",
            "--remap-inputs=alias=image",
            "-Ralias",
            "main.o",
            "-o",
            "mapped",
        ],
    );
    let deps = fs::read_to_string(dir.join("deps")).unwrap();
    assert!(deps.contains("image") && !deps.contains("alias"), "{deps}");
    assert_eq!(Image::read(&dir, "mapped").words(".data")[0], 0x8a0001);
}

#[test]
fn duplicates_distinguish_imported_sections_and_absolute_values() {
    require!("as", "readelf");
    let dir = scratch("absolute-duplicates");
    assemble(
        &dir,
        "rom",
        ".extern absent\n.quad absent\n.globl api\napi: .quad 1\n.globl version\nversion = 42",
    );
    assemble(&dir, "obj", ".globl api\napi: .quad 2");
    assemble(&dir, "equal", ".globl version\nversion = 42");
    assemble(&dir, "different", ".globl version\nversion = 43");
    assemble(&dir, "value", ".globl api\napi = 8");
    let strict = "--disable-multiple-abs-defs";
    for linker in linkers("ld.bfd") {
        let supports_strict = linker == QLD || run_ok(&dir, linker, &["--help"]).contains(strict);
        for mode in ["-r", "-static"] {
            for (inputs, success, imported) in [
                (&["-Rrom.o", "obj.o"][..], true, Some(true)),
                (&["obj.o", "--just-symbols=rom.o"], true, Some(false)),
                (&["-Rrom.o", "value.o"], true, Some(true)),
                (&["-Rrom.o", "equal.o"], true, None),
                (&["-Rrom.o", "different.o"], false, None),
                (&["equal.o", "equal.o"], true, None),
                (&["equal.o", "different.o"], false, None),
                (&["obj.o", "obj.o"], false, None),
                (&[strict, "-Rrom.o", "obj.o"], false, None),
                (&["obj.o", "-Rrom.o", strict], false, None),
                (&[strict, "-Rrom.o", "value.o"], false, None),
                (&[strict, "-Rrom.o", "equal.o"], true, None),
                (
                    &[strict, "-Rrom.o", "obj.o", "--allow-multiple-definition"],
                    true,
                    Some(true),
                ),
            ] {
                if !supports_strict && inputs.contains(&strict) {
                    continue;
                }
                let mut args = vec![mode, "-o", "out"];
                args.extend_from_slice(inputs);
                let output = run(&dir, linker, &args);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(
                    output.status.success(),
                    success,
                    "{linker} {args:?}: {stderr}"
                );
                if !success {
                    assert!(
                        stderr.contains("duplicate symbol")
                            || stderr.contains("multiple definition"),
                        "{linker} {args:?}: {stderr}"
                    );
                }
                if let Some(imported) = imported {
                    let syms = run_ok(&dir, "readelf", &["-Ws", "out"]);
                    let api = syms.lines().find(|l| l.ends_with(" api")).unwrap();
                    assert_eq!(api.contains(" ABS "), imported, "{linker} {args:?}: {api}");
                    if imported {
                        assert!(api.contains("0000000000000008"), "{linker} {args:?}: {api}");
                    }
                }
            }
        }
    }
}

#[test]
fn imported_commons_keep_their_precedence_until_the_final_link() {
    require!("as", "readelf");
    let dir = scratch("imported-common");
    assemble(&dir, "small", ".comm var,8,8");
    assemble(&dir, "large", ".comm var,16,16");
    assemble(
        &dir,
        "strong",
        ".globl var\n.type var,@object\nvar = 77\n.size var,4",
    );
    assemble(&dir, "weak", ".weak var\nvar = 22");
    assemble(&dir, "use", ".globl _start\n_start: ret\n.data\n.quad var");
    for linker in linkers("ld.bfd") {
        for (a, b, size, absolute) in [
            ("-Rsmall.o", "large.o", 16, None),
            ("-Rlarge.o", "small.o", 16, Some(0)),
            ("-Rsmall.o", "-Rlarge.o", 16, Some(0)),
            ("-Rsmall.o", "strong.o", 4, Some(77)),
            ("-Rsmall.o", "weak.o", 8, Some(0)),
        ] {
            for pair in [[a, b], [b, a]] {
                run_ok(&dir, linker, &[pair[0], pair[1], "use.o", "-o", "out"]);
                let symbols = run_ok(&dir, "readelf", &["-Ws", "out"]);
                let var = symbols.lines().find(|l| l.ends_with(" var")).unwrap();
                let fields: Vec<_> = var.split_whitespace().collect();
                let value = u64::from_str_radix(fields[1], 16).unwrap();
                assert_eq!(fields[2], size.to_string(), "{linker} {pair:?}: {var}");
                assert_eq!(fields[4], "GLOBAL", "{linker} {pair:?}: {var}");
                assert_eq!(
                    (fields[6] == "ABS").then_some(value),
                    absolute,
                    "{linker} {pair:?}: {var}"
                );
                if absolute.is_none() {
                    assert_ne!(value, 0);
                }
                assert_eq!(
                    Image::read(&dir, "out").words(".data"),
                    [value],
                    "{linker} {pair:?}"
                );
            }
        }
        run_ok(
            &dir,
            linker,
            &["-r", "-Rsmall.o", "use.o", "-o", "partial.o"],
        );
        let syms = run_ok(&dir, "readelf", &["-Ws", "partial.o"]);
        assert!(
            syms.lines()
                .any(|l| l.contains(" COM ") && l.ends_with(" var")),
            "{linker}: {syms}"
        );
    }
}

#[test]
fn just_symbols_distinguishes_runtime_paths_and_rejects_dsos() {
    require!("as", "readelf");
    let dir = scratch("just-symbols-paths");
    assemble(&dir, "main", ".globl entry\nentry: ret");
    fs::create_dir(dir.join("libs")).unwrap();
    run_ok(
        &dir,
        QLD,
        &[
            "-shared", "-rpath", "first", "-Rlibs", "-rpath", "between", "-R", "future", "-rpath",
            "last", "main.o", "-o", "lib.so",
        ],
    );
    let dynamic = run_ok(&dir, "readelf", &["-dW", "lib.so"]);
    assert!(
        dynamic.contains("[first:libs:between:future:last]"),
        "{dynamic}"
    );
    for (file, message) in [
        ("lib.so", "may not be used on DSO"),
        ("main.s", "requires an ELF"),
    ] {
        let result = run(&dir, QLD, &["-R", file, "main.o"]);
        assert!(!result.status.success());
        let err = String::from_utf8_lossy(&result.stderr);
        assert!(err.contains(file) && err.contains(message), "{err}");
    }
}

#[test]
fn read_only_dynamic_table_has_no_loader_write_slot() {
    use qld::elf::read::consts::{DT_DEBUG, PF_W, PT_DYNAMIC, PT_LOAD, SHF_WRITE};
    use qld::elf::read::{Elf64Le, ElfFile, Source};
    require!("as");
    let dir = scratch("read-only-dynamic");
    assemble(
        &dir,
        "start",
        ".globl _start\n_start: ret\n.data\n.quad _start",
    );
    fs::write(dir.join("implicit.ld"), "extra = 1;").unwrap();
    fs::write(
        dir.join("explicit.ld"),
        r#"
        PHDRS {
          text PT_LOAD FILEHDR PHDRS FLAGS(5);
          info PT_DYNAMIC;
          data PT_LOAD FLAGS(6);
        }
        SECTIONS {
          . = SIZEOF_HEADERS;
          .text : { *(.text) } :text
          .dynamic : { *(.dynamic) } :text :info
          . = ALIGN(0x1000);
          .data : { *(.data) } :data
        }
    "#,
    )
    .unwrap();
    for args in [
        &["-pie"][..],
        &["-shared", "-z", "now"],
        &["-pie", "implicit.ld"],
        &["-pie", "-T", "explicit.ld"],
        &["-pie", "--section-order=EHDR PHDR RODATA TEXT DATA BSS"],
    ] {
        for read_only in [false, true] {
            let extra = if read_only {
                &["-z", "rodynamic"][..]
            } else {
                &[]
            };
            run_ok(
                &dir,
                QLD,
                &[args, extra, &["start.o", "-o", "out"]].concat(),
            );
            let image = Image::read(&dir, "out");
            let file =
                ElfFile::<Elf64Le>::parse(&image.bytes, Source::new(Path::new("out"))).unwrap();
            let (_, dynamic) = file.section_by_name(b".dynamic").unwrap();
            assert_eq!(dynamic.sh_flags & SHF_WRITE == 0, read_only, "{args:?}");
            let tags = image.words(".dynamic");
            let debug = tags
                .as_chunks::<2>()
                .0
                .iter()
                .any(|pair| pair[0] == DT_DEBUG as u64);
            assert_eq!(debug, !read_only && args.contains(&"-pie"), "{args:?}");
            let segments = file.segments();
            let header = segments.iter().find(|s| s.p_type == PT_DYNAMIC).unwrap();
            assert_eq!(header.p_flags & PF_W == 0, read_only, "{args:?}");
            if read_only {
                let load = segments
                    .iter()
                    .find(|s| {
                        s.p_type == PT_LOAD
                            && s.file_offset_of(dynamic.sh_addr) == Some(dynamic.sh_offset)
                    })
                    .unwrap();
                assert_eq!(load.p_flags & PF_W, 0, "{args:?}");
            }
        }
    }
}

#[test]
fn number_kept_local_names_in_input_order() {
    require!("as", "readelf");
    let dir = scratch("unique-symbol");
    assemble(
        &dir,
        "locals",
        ".file \"foo\"\n.text\n.type foo,@function\nfoo: ret\nbar.7: ret\n.set fixed, 42",
    );
    assemble(
        &dir,
        "main",
        ".text\n.globl _start, foo.0\n_start: ret\nfoo.0: ret\nonly: ret\n.globl hid\n.hidden hid\nhid: ret",
    );
    for linker in linkers("ld.bfd") {
        if linker != QLD && !run_ok(&dir, linker, &["--help"]).contains("unique-symbol") {
            continue;
        }
        for mode in [&["-r"][..], &["-shared"], &["--emit-relocs"], &[]] {
            let mut args = vec!["-o", "out", "-z", "unique-symbol"];
            args.extend_from_slice(mode);
            args.extend(["locals.o"; 18]);
            args.push("main.o");
            for numbered in [true, false] {
                if !numbered {
                    args.extend(["-z", "nounique-symbol"]);
                }
                run_ok(&dir, linker, &args);
                let table = run_ok(&dir, "readelf", &["-Ws", "out"]);
                let locals: Vec<_> = table
                    .lines()
                    .filter(|line| line.contains(" LOCAL "))
                    .filter(|line| !line.contains(" FILE "))
                    .filter_map(|line| line.split_whitespace().nth(7))
                    .collect();
                for base in ["foo", "bar.7", "fixed", "only"] {
                    let names: Vec<_> = locals
                        .iter()
                        .copied()
                        .filter(|name| {
                            *name == base
                                || name.strip_prefix(base).is_some_and(|s| s.starts_with('.'))
                        })
                        .collect();
                    let expected: Vec<_> = (0..if base == "only" { 1 } else { 18 })
                        .map(|i| {
                            if numbered {
                                format!("{base}.{i:x}")
                            } else {
                                base.to_owned()
                            }
                        })
                        .collect();
                    assert_eq!(names, expected, "{linker} {args:?}\n{table}");
                }
                assert_eq!(
                    table
                        .lines()
                        .filter(|line| line.contains(" FILE ") && line.ends_with(" foo"))
                        .count(),
                    18
                );
                assert!(
                    table
                        .lines()
                        .any(|line| line.contains(" GLOBAL ") && line.ends_with(" foo.0"))
                );
                assert!(table.lines().any(|line| line.ends_with(" hid")));
            }
        }
    }
    for threads in ["1", "8"] {
        let option = format!("--threads={threads}");
        let mut args = vec!["-r", "-o", threads, &option, "-z", "unique-symbol"];
        args.extend(["locals.o"; 18]);
        run_ok(&dir, QLD, &args);
    }
    assert_eq!(
        fs::read(dir.join("1")).unwrap(),
        fs::read(dir.join("8")).unwrap()
    );
}

#[test]
fn choose_common_symbol_type_for_partial_links() {
    require!("as", "readelf");
    let dir = scratch("common-type");
    assemble(&dir, "in", ".comm var,8,32\n.tls_common per_thread,4,4");
    for linker in linkers("ld.bfd") {
        if linker != QLD && !run_ok(&dir, linker, &["--help"]).contains("-z nocommon") {
            continue;
        }
        for (file, args, kind) in [
            ("common.o", &["-z", "common", "in.o"][..], "COMMON"),
            ("same.o", &["common.o"], "COMMON"),
            (
                "object.o",
                &["-z", "common", "-z", "nocommon", "common.o"],
                "OBJECT",
            ),
        ] {
            run_ok(&dir, linker, &[&["-r", "-o", file][..], args].concat());
            let table = run_ok(&dir, "readelf", &["-Ws", file]);
            for (name, ty) in [("var", kind), ("per_thread", "TLS")] {
                let row: Vec<_> = table
                    .lines()
                    .find(|line| line.ends_with(name))
                    .unwrap()
                    .split_whitespace()
                    .collect();
                assert_eq!(row[3], ty, "{linker} {table}");
                assert_eq!(row[6], "COM");
            }
        }
    }
}

#[test]
fn allocate_tls_commons_separately_and_honor_script_keep() {
    require!("as", "readelf");
    let dir = scratch("common-tls");
    assemble(
        &dir,
        "start",
        ".globl _start\n_start: ret\n.tls_common private,8,32\n.comm ordinary,4,8",
    );
    assemble(
        &dir,
        "more",
        ".section .tbss,\"awT\",@nobits\n.space 3\n.tls_common private,4,64",
    );
    run_ok(
        &dir,
        QLD,
        &["-r", "-d", "start.o", "more.o", "-o", "part.o"],
    );
    for file in ["part.o", "out"] {
        if file == "out" {
            run_ok(&dir, QLD, &["part.o", "-o", file]);
        }
        let info = run_ok(&dir, "readelf", &["-WSl", file]);
        let tls = info
            .lines()
            .find(|line| line.contains(".tbss ") && line.contains("NOBITS"))
            .unwrap();
        assert!(tls.contains("WAT") && tls.ends_with(" 64"), "{info}");
        let table = run_ok(&dir, "readelf", &["-Ws", file]);
        let row: Vec<_> = table
            .lines()
            .find(|l| l.ends_with(" private"))
            .unwrap()
            .split_whitespace()
            .collect();
        assert_eq!(
            &row[1..4],
            &["0000000000000040", "8", "TLS"],
            "{file} {table}"
        );
        assert!(
            table
                .lines()
                .any(|l| l.ends_with(" ordinary") && l.contains("OBJECT"))
        );
    }

    for (keep, drop) in [(".tcommon", "COMMON"), ("COMMON", ".tcommon")] {
        let script = format!(
            "SECTIONS {{ . = 0x401000; .text : {{ *(.text) }}
            .kept : {{ KEEP(*({keep})) }} .unused : {{ *({drop}) }} }}"
        );
        fs::write(dir.join("keep.ld"), script).unwrap();
        run_ok(
            &dir,
            QLD,
            &["--gc-sections", "-T", "keep.ld", "start.o", "-o", "out"],
        );
        let table = run_ok(&dir, "readelf", &["-Ws", "out"]);
        let has_tls = keep == ".tcommon";
        assert_eq!(table.contains(" private"), has_tls, "{table}");
        assert_eq!(table.contains(" ordinary"), !has_tls, "{table}");
        let segments = run_ok(&dir, "readelf", &["-Wl", "out"]);
        assert_eq!(segments.contains(" TLS "), has_tls, "{segments}");
    }
}

#[test]
fn x86_call_padding_moves_the_emitted_displacement() {
    require!("as", "objcopy", "readelf");
    let dir = scratch("call-nop");
    for (mode, emulation, operand, kind) in [
        (
            "--64",
            "elf_x86_64",
            "target@GOTPCREL(%rip)",
            "R_X86_64_PC32",
        ),
        (
            "--x32",
            "elf32_x86_64",
            "target@GOTPCREL(%rip)",
            "R_X86_64_PC32",
        ),
        ("--32", "elf_i386", "target@GOT(%ebx)", "R_386_PC32"),
    ] {
        fs::write(dir.join("in.s"), format!(
            ".text\n.globl _start, target\n_start: call *{operand}\n jmp *{operand}\ntarget: ret\n"
        )).unwrap();
        run_ok(&dir, "as", &[mode, "in.s", "-o", "in.o"]);
        for linker in linkers("ld.bfd") {
            if linker != QLD {
                let help = run_ok(&dir, linker, &["--help"]);
                if !help.contains("call-nop=") || !help.contains(emulation) {
                    continue;
                }
            }
            for (option, first, offset) in [
                ("prefix-addr", [0x67u8, 0xe8, 6, 0, 0, 0], 2u64),
                ("prefix-0x2e", [0x2e, 0xe8, 6, 0, 0, 0], 2),
                ("suffix-nop", [0xe8, 7, 0, 0, 0, 0x90], 1),
                ("suffix-204", [0xe8, 7, 0, 0, 0, 0xcc], 1),
            ] {
                run_ok(
                    &dir,
                    linker,
                    &[
                        "-m",
                        emulation,
                        "--emit-relocs",
                        "-z",
                        &format!("call-nop={option}"),
                        "in.o",
                        "-o",
                        "out",
                    ],
                );
                run_ok(
                    &dir,
                    "objcopy",
                    &["-O", "binary", "-j", ".text", "out", "text"],
                );
                let bytes = fs::read(dir.join("text")).unwrap();
                assert_eq!(&bytes[..6], &first, "{linker} {mode} {option}");
                assert_eq!(&bytes[6..], &[0xe9, 1, 0, 0, 0, 0x90, 0xc3]);
                let rels = run_ok(&dir, "readelf", &["-Wr", "out"]);
                let places: Vec<_> = rels
                    .lines()
                    .filter(|line| line.contains(kind))
                    .map(|l| u64::from_str_radix(l.split_whitespace().next().unwrap(), 16).unwrap())
                    .collect();
                let syms = run_ok(&dir, "readelf", &["-Ws", "out"]);
                let start = syms.lines().find(|l| l.ends_with(" _start")).unwrap();
                let base =
                    u64::from_str_radix(start.split_whitespace().nth(1).unwrap(), 16).unwrap();
                assert_eq!(places, [base + offset, base + 7], "{linker} {mode} {rels}");
            }
        }
    }
    for bad in ["prefix-bad", "nop", "before-0x90", "suffix-"] {
        let output = run(&dir, QLD, &["-z", &format!("call-nop={bad}"), "in.o"]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("call-nop"));
    }
}

#[test]
fn emitted_immediate_relocations_lose_the_pc_relative_bias() {
    require!("as", "readelf");
    let dir = scratch("got-immediate");
    assemble(
        &dir,
        "in",
        ".text\n.globl _start, target\n_start: add target@GOTPCREL(%rip), %rax\n test %rax, target@GOTPCREL(%rip)\ntarget: ret",
    );
    for linker in linkers("ld.bfd") {
        run_ok(&dir, linker, &["-q", "in.o", "-o", "out"]);
        let rels = run_ok(&dir, "readelf", &["-Wr", "out"]);
        assert_eq!(
            rels.lines()
                .filter(|l| l.contains("R_X86_64_32S") && l.ends_with("target + 0"))
                .count(),
            2,
            "{linker} {rels}"
        );
    }
}

#[test]
fn weaken_only_after_library_resolution() {
    require!("as", "ar", "readelf");
    let dir = scratch("weak-unresolved");
    assemble(
        &dir,
        "caller",
        r"
        .text
        .global _start
        _start:
            mov hook@GOTPCREL(%rip),%rax
            xor %edi,%edi
            test %rax,%rax
            jz 1f
            call *%rax
            mov %eax,%edi
        1:  mov $60,%eax
            syscall
        .data
        .quad missing
    ",
    );
    assemble(
        &dir,
        "provider",
        ".globl hook\n.type hook,@function\nhook: mov $42,%eax\n ret",
    );
    run_ok(&dir, "ar", &["rcs", "libhook.a", "provider.o"]);
    let option = "--weak-unresolved-symbols";
    for ld in linkers("ld.gold") {
        let link = |args: &[&str]| {
            let mut command = vec!["-o", "out", option, "-u", "requested", "caller.o"];
            command.extend_from_slice(args);
            run_ok(&dir, ld, &command);
            run_ok(&dir, "readelf", &["-Ws", "out"])
        };
        let check = |table: &str, name: &str, binding: &str, n: usize| {
            let entries: Vec<_> = table
                .lines()
                .filter(|line| line.split_whitespace().last() == Some(name))
                .collect();
            assert_eq!(entries.len(), n, "{ld} {name}: {table}");
            for entry in entries {
                assert_eq!(
                    entry.split_whitespace().nth(4),
                    Some(binding),
                    "{ld}: {entry}"
                );
                if binding == "WEAK" {
                    assert_eq!(
                        entry.split_whitespace().nth(6),
                        Some("UND"),
                        "{ld}: {entry}"
                    );
                }
            }
        };
        for kind in ["-r", "-static", "-pie", "-shared"] {
            let table = link(&[kind, "-z", "defs"]);
            let count = if matches!(kind, "-r" | "-static") {
                1
            } else {
                2
            };
            check(&table, "hook", "WEAK", count);
            check(
                &table,
                "missing",
                "WEAK",
                if kind == "-shared" { 2 } else { 1 },
            );
            check(&table, "requested", "WEAK", 1);
            if kind == "-static" {
                run_ok(&dir, "./out", &[]);
            }
        }
        let table = link(&["-static", "libhook.a"]);
        check(&table, "hook", "GLOBAL", 1);
        assert_eq!(run(&dir, "./out", &[]).status.code(), Some(42), "{ld}");
        run_ok(&dir, ld, &["-shared", "provider.o", "-o", "libhook.so"]);
        let table = link(&["-pie", "--as-needed", "libhook.so"]);
        check(&table, "hook", "GLOBAL", 2);
        assert_eq!(needed(&dir, "out"), ["libhook.so"]);
    }
    for kind in ["-r", "-static", "-shared"] {
        let output = run(
            &dir,
            QLD,
            &[kind, option, "--require-defined=hook", "caller.o"],
        );
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("required symbol 'hook'"));
    }
}

#[test]
fn archive_root_alone_is_not_a_dynamic_reference() {
    require!("as", "readelf");
    let dir = scratch("forced-undefined");
    assemble(&dir, "main", &function("_start", &[]));
    assemble(&dir, "call", &function("_start", &["api"]));
    assemble(&dir, "provider", &function("api", &[]));
    for ld in linkers("ld.bfd") {
        run_ok(&dir, ld, &["-shared", "-o", "libapi.so", "provider.o"]);
        for mode in ["-shared", "-pie", "-static"] {
            let mut args = vec![mode, "--gc-sections", "-u", "api", "main.o", "-o", "out"];
            if mode != "-static" {
                args.extend(["--as-needed", "libapi.so"]);
            }
            run_ok(&dir, ld, &args);
            assert!(needed(&dir, "out").is_empty(), "{ld} {mode}");
            let table = run_ok(&dir, "readelf", &["-Ws", "out"]);
            let api: Vec<_> = table.lines().filter(|l| l.ends_with(" api")).collect();
            assert_eq!(api.len(), 1, "{ld} {mode}: {table}");
            assert!(
                api[0].contains("GLOBAL") && api[0].contains("UND"),
                "{table}"
            );
            let dynamic = run_ok(&dir, "readelf", &["--dyn-syms", "-W", "out"]);
            assert!(
                !dynamic.lines().any(|l| l.ends_with(" api")),
                "{ld} {mode}: {dynamic}"
            );
        }
        run_ok(
            &dir,
            ld,
            &[
                "-shared",
                "-u",
                "api",
                "call.o",
                "--as-needed",
                "libapi.so",
                "-o",
                "out",
            ],
        );
        assert_eq!(needed(&dir, "out"), ["libapi.so"]);
    }
}

#[test]
fn relative_relocation_notes_match_the_emitted_records() {
    use qld::elf::read::{Elf64Le, SharedObject, Source};
    require!("as");
    let dir = scratch("report-relative-reloc");
    assemble(
        &dir,
        "records",
        r"
        .globl localfn
        .hidden localfn
        localfn:
            mov localfn@GOTPCREL(%rip),%rax
            ret
        .data
        .p2align 3
        .quad localfn+4
        .quad .text
        .quad imported
        .byte 0
        .quad localfn
    ",
    );
    for linker in linkers("ld.bfd") {
        for packed in [false, true] {
            let mut args = vec!["-shared", "--no-relax", "-o", "out", "records.o"];
            if packed {
                args.push("-zpack-relative-relocs");
            }
            run_ok(&dir, linker, &args);
            let image = Image::read(&dir, "out");
            args.extend(["-z", "report-relative-reloc"]);
            let output = run(&dir, linker, &args);
            let notes = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{linker}: {notes}");
            if linker != QLD && !notes.contains("R_X86_64_RELATIVE") {
                println!("SKIPPED: {linker} has no relative relocation report");
                break;
            }
            assert!(image.bytes == fs::read(dir.join("out")).unwrap());
            let mut locations = image
                .words(".rela.dyn")
                .as_chunks::<3>()
                .0
                .iter()
                .filter(|r| r[1] == u64::from(RELATIVE))
                .map(|r| (r[0], r[2]))
                .collect::<Vec<_>>();
            if packed && image.section(".relr.dyn").is_some() {
                let shared =
                    SharedObject::<Elf64Le>::parse(&image.bytes, Source::new(Path::new("out")))
                        .unwrap();
                let elf = shared.elf();
                let (_, header) = elf.section_by_name(b".relr.dyn").unwrap();
                let words = elf.relr_section(&header).unwrap().unwrap();
                assert_eq!(locations.len(), 1, "odd offset must stay in .rela.dyn");
                locations.extend(words.iter().map(|at| (at, image.word(at))));
            } else if packed && linker == QLD {
                panic!("missing .relr.dyn");
            }
            assert_eq!(locations.len(), 4);
            assert_eq!(
                notes.matches("R_X86_64_RELATIVE").count(),
                4,
                "{linker}: {notes}"
            );
            for (offset, addend) in locations {
                let record = format!(
                    "out: R_X86_64_RELATIVE (offset: {offset:#x}, info: 0x8, addend: {addend:#x})"
                );
                assert!(
                    notes.contains(&record),
                    "{linker} missing {record}: {notes}"
                );
            }
            assert!(
                notes.contains("against '.text' for section '.data' in records.o"),
                "{linker}: {notes}"
            );
            assert_eq!(
                notes.matches("against 'localfn'").count(),
                3,
                "{linker}: {notes}"
            );
            assert!(!notes.contains("imported"));
        }
    }
}

#[test]
fn implicit_addends_stay_implicit_in_relative_relocation_notes() {
    require!("as");
    let dir = scratch("report-rel");
    fs::write(dir.join("i.s"), ".text\nlabel: ret\n.data\n.long label+1\n").unwrap();
    run_ok(&dir, "as", &["--32", "-o", "i.o", "i.s"]);
    let output = run(
        &dir,
        QLD,
        &["-melf_i386", "-shared", "-zreport-relative-reloc", "i.o"],
    );
    let notes = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{notes}");
    assert!(
        notes.contains("R_386_RELATIVE (offset: ") && notes.contains("info: 0x8) against '.text'"),
        "{notes}"
    );
    assert!(!notes.contains("addend:"));
}

#[test]
fn section_alignment_warnings_use_final_addresses_once() {
    require!("as");
    let dir = scratch("alignment-warnings");
    assemble(
        &dir,
        "align",
        r#"
        .globl _start
        _start: ret
        .section .one,"a"
        .byte 1
        .section .two,"a"
        .balign 32
        .byte 2
        .section .three,"a"
        .balign 2
        .byte 3
    "#,
    );
    fs::write(
        dir.join("layout.ld"),
        r"
        SECTIONS {
            . = 0x500000;
            .one : { *(.one) }
            .two : { *(.two) }
            .three : { *(.three) }
            .text : { *(.text) }
            /DISCARD/ : { *(.note*) *(.comment) }
        }
    ",
    )
    .unwrap();
    for ld in linkers("ld.bfd") {
        for extra in [&[][..], &["-T", "layout.ld"], &["-r", "-T", "layout.ld"]] {
            let mut args = vec!["-o", "out", "align.o"];
            args.extend_from_slice(extra);
            let quiet = run(&dir, ld, &args);
            assert!(quiet.status.success());
            assert!(!String::from_utf8_lossy(&quiet.stderr).contains("start of section"));
            let original = fs::read(dir.join("out")).unwrap();
            args.push("--warn-section-align");
            let warned = run(&dir, ld, &args);
            let messages = String::from_utf8_lossy(&warned.stderr);
            assert!(warned.status.success(), "{ld} {extra:?}: {messages}");
            assert!(original == fs::read(dir.join("out")).unwrap());
            for expected in [
                "start of section .two changed by 31",
                "start of section .three changed by 1",
            ] {
                assert_eq!(
                    messages.lines().filter(|s| s.ends_with(expected)).count(),
                    1,
                    "{ld} {extra:?}: {messages}"
                );
            }
            if ld == QLD {
                args.push("--no-warnings");
                let suppressed = run(&dir, ld, &args);
                assert!(suppressed.status.success() && suppressed.stderr.is_empty());
            }
        }
    }
}

#[test]
fn openbsd_wxneeded_is_an_independent_empty_header() {
    require!("as");
    let dir = scratch("openbsd-wxneeded");
    assemble(&dir, "main", ".globl _start\n_start: ret");
    fs::write(dir.join("implicit.ld"), "extra = 1;").unwrap();
    for (name, header) in [
        ("explicit.ld", ""),
        ("marker.ld", "wx PT_OPENBSD_WXNEEDED FLAGS(1);"),
    ] {
        fs::write(
            dir.join(name),
            format!(
                "PHDRS {{ text PT_LOAD FILEHDR PHDRS FLAGS(5); {header} }}
             SECTIONS {{ . = 0x400000 + SIZEOF_HEADERS; .text : {{ *(.text) }} :text }}"
            ),
        )
        .unwrap();
    }
    for linker in linkers("ld.lld") {
        let check = |flags: &[&str], expected: usize| {
            run_ok(&dir, linker, &[flags, &["main.o", "-o", "out"]].concat());
            let bytes = fs::read(dir.join("out")).unwrap();
            let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
            let count = usize::from(u16::from_le_bytes(bytes[56..58].try_into().unwrap()));
            let headers = bytes[phoff..phoff + count * 56].as_chunks::<56>().0;
            let of_type = |kind: u32| {
                headers
                    .iter()
                    .filter(move |ph| ph[..4] == kind.to_le_bytes())
            };
            let mut markers = of_type(0x65a3_dbe7);
            assert_eq!(markers.clone().count(), expected, "{linker} {flags:?}");
            if let Some(header) = markers.next() {
                assert_eq!(header[4..8], 1u32.to_le_bytes());
                assert!(
                    header[8..].iter().all(|&b| b == 0),
                    "{linker} {flags:?}: {header:?}"
                );
            }
            for stack in of_type(0x6474_e551) {
                assert_eq!(stack[4..8], 6u32.to_le_bytes());
            }
        };
        check(&[], 0);
        check(&["-z", "wxneeded", "-zwxneeded"], 1);
        check(&["-shared", "-z", "wxneeded"], 1);
        check(&["-r", "-z", "wxneeded"], 0);
        check(&["-T", "explicit.ld", "-zwxneeded"], 0);
        if linker == QLD {
            check(&["-T", "marker.ld"], 1);
            check(
                &["-zwxneeded", "implicit.ld", "--spare-program-headers=2"],
                1,
            );
            check(
                &[
                    "-zwxneeded",
                    "-znognustack",
                    "--section-order=EHDR PHDR RODATA TEXT DATA BSS",
                ],
                1,
            );
        }
    }
}
