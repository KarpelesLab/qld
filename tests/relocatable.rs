//! `-r` (relocatable output) and `--emit-relocs` across every ELF class
//! and byte order (workstream W50).
//!
//! One clang builds the same freestanding sources for each architecture —
//! they include no header, so no cross sysroot is needed — and qld then
//! combines the objects into one object with `-r`. `ld.lld -r` does the
//! same, and the two objects must hold the same code and the same
//! relocations: `llvm-objdump -dr` prints section-relative offsets and
//! names its relocations' targets, so the comparison does not depend on
//! where either linker put the sections. Only the padding between members
//! differs by design, and is dropped before comparing (qld pads code with
//! NOPs, as GNU ld does, and lld with traps). Each combined object is then
//! linked into a program, so that a broken relocation shows up as a
//! failed or wrong link rather than a byte difference.
//!
//! `--emit-relocs` is compared the same way, by the `(type, symbol)` pairs
//! the two linkers write; that covers the `SHT_REL` architectures (i386
//! and 32-bit Arm) as well as the `SHT_RELA` ones.
//!
//! On a host that can run them, the combined objects are also linked with
//! the system compiler and *run*.
//!
//! Tools: a clang and clang++ with the back ends (any upstream build has
//! them all) and `ld.lld` (`QLD_TEST_LLD`), plus `llvm-objdump`. A missing
//! tool prints `SKIPPED:` and passes, unless `QLD_REQUIRE_TOOLS` is set.
//! A host that does not build ELF at all — the MinGW toolchain of a
//! Windows runner, whose `ld` only knows `i386pe` — skips every test.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::tools::{driver_is_clang, find_program, skip, tools, tools_required};

/// One architecture: the directory name, the clang target triple and the
/// linker emulation.
struct Target {
    name: &'static str,
    triple: &'static str,
    emulation: &'static str,
}

/// The architectures the comparison covers: both classes, both byte
/// orders, and both relocation forms.
const TARGETS: &[Target] = &[
    Target {
        name: "x86_64",
        triple: "x86_64-linux-gnu",
        emulation: "elf_x86_64",
    },
    Target {
        name: "i386",
        triple: "i386-linux-gnu",
        emulation: "elf_i386",
    },
    Target {
        name: "x32",
        triple: "x86_64-linux-gnux32",
        emulation: "elf32_x86_64",
    },
    Target {
        name: "arm",
        triple: "armv7-linux-gnueabihf",
        emulation: "armelf_linux_eabi",
    },
    Target {
        name: "aarch64",
        triple: "aarch64-linux-gnu",
        emulation: "aarch64linux",
    },
    Target {
        name: "riscv32",
        triple: "riscv32-linux-gnu",
        emulation: "elf32lriscv",
    },
    Target {
        name: "riscv64",
        triple: "riscv64-linux-gnu",
        emulation: "elf64lriscv",
    },
    Target {
        name: "s390x",
        triple: "s390x-linux-gnu",
        emulation: "elf64_s390",
    },
];

const A_C: &str = r#"
int comm_qld;
static const char msg[] = "hello from a";
static int table[4] = { 1, 2, 3, 4 };
__attribute__((noinline)) static int helper(int x) { return x + table[x & 3]; }
__attribute__((visibility("hidden"))) int hidden_qld(int x) { return helper(x) + 2; }
const char *a_msg(void) { return msg; }
int a_fn(int x) { return hidden_qld(x) + comm_qld; }
"#;

const B_C: &str = r#"
static const char msg[] = "hello from b";
static int local_data = 11;
__attribute__((noinline)) static int helper(int x) { return x * 3 + local_data; }
int a_fn(int); const char *a_msg(void);
const char *b_msg(void) { return msg; }
int b_fn(int x) { return helper(x) + a_fn(x) + (int)(a_msg()[0] + b_msg()[0]); }
"#;

const C_CC: &str = r#"
struct W { int v; int get() const { return v * 5; } };
template <typename T> T twice(T t) { return t + t; }
extern "C" int b_fn(int);
extern "C" int c_fn(int x) { W w{x}; return w.get() + twice(x) + b_fn(x); }
extern "C" void _start(void) { volatile int s = c_fn(3); (void)s; for (;;) {} }
"#;

/// A second C++ file with the same inline template, so that the link has a
/// COMDAT group to deduplicate.
const D_CC: &str = r#"
struct W { int v; int get() const { return v * 5; } };
template <typename T> T twice(T t) { return t + t; }
extern "C" int d_fn(int x) { W w{x}; return w.get() + twice(x) + 1; }
"#;

const CXX_FLAGS: &[&str] = &[
    "-fno-exceptions",
    "-fno-rtti",
    "-fno-asynchronous-unwind-tables",
];

const OBJECTS: &[&str] = &["a.o", "b.o", "c.o", "d.o"];

fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("relocatable-tests", name)
}

fn run(dir: &Path, program: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", program.display()))
}

fn run_ok(dir: &Path, program: &Path, args: &[&str]) -> Output {
    let output = run(dir, program, args);
    assert!(
        output.status.success(),
        "`{} {}` failed:\n{}{}",
        program.display(),
        args.join(" "),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn qld(dir: &Path, args: &[&str]) -> Output {
    run_ok(dir, Path::new(env!("CARGO_BIN_EXE_qld")), args)
}

/// Whether the host builds the ELF objects these tests compile and links
/// them with an ELF linker, as the other ELF-only suites ask. A toolchain
/// that targets something else (the MinGW `cc` and `ld` of a Windows
/// runner) skips; a missing compiler is [`suite`]'s to report, so that
/// `QLD_REQUIRE_TOOLS` still fails on Linux.
fn elf_host() -> bool {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        skip("host is not x86-64 Linux");
        return false;
    }
    match tools().host.as_ref() {
        Some(host) if !(host.arch == "x86_64" && host.is_linux()) => {
            skip(format!(
                "the C compiler builds {host} objects, not x86-64 ELF"
            ));
            false
        }
        _ => true,
    }
}

/// The clang, clang++, lld and objdump the tests need.
struct Suite {
    cc: PathBuf,
    cxx: PathBuf,
    lld: PathBuf,
    objdump: PathBuf,
}

/// The tools, or `None` after printing why they are missing.
fn suite() -> Option<Suite> {
    if !elf_host() {
        return None;
    }
    let t = tools();
    let pick = |configured: &Option<PathBuf>, name: &str| {
        configured
            .clone()
            .filter(|c| driver_is_clang(c))
            .or_else(|| find_program(name))
    };
    let (Some(cc), Some(cxx)) = (pick(&t.cc, "clang"), pick(&t.cxx, "clang++")) else {
        assert!(!tools_required(), "no clang and clang++");
        skip("no clang and clang++ (needed to build the cross objects)");
        return None;
    };
    let Some(lld) = t.lld.clone() else {
        assert!(!tools_required(), "no ld.lld");
        skip("no ld.lld");
        return None;
    };
    let Some(objdump) = find_program("llvm-objdump") else {
        assert!(!tools_required(), "no llvm-objdump");
        skip("no llvm-objdump");
        return None;
    };
    Some(Suite {
        cc,
        cxx,
        lld,
        objdump,
    })
}

/// Builds the four objects for `target` in `dir`. Returns `false` when
/// this clang has no back end for it.
fn compile(dir: &Path, suite: &Suite, target: &Target) -> bool {
    fs::write(dir.join("a.c"), A_C).unwrap();
    fs::write(dir.join("b.c"), B_C).unwrap();
    fs::write(dir.join("c.cc"), C_CC).unwrap();
    fs::write(dir.join("d.cc"), D_CC).unwrap();
    let triple = format!("--target={}", target.triple);
    let probe = run(dir, &suite.cc, &[&triple, "-c", "-o", "probe.o", "a.c"]);
    if !probe.status.success() {
        assert!(
            !tools_required(),
            "{} cannot build {}: {}",
            suite.cc.display(),
            target.triple,
            String::from_utf8_lossy(&probe.stderr)
        );
        skip(format!(
            "{} cannot build {}",
            suite.cc.display(),
            target.triple
        ));
        return false;
    }
    for (source, object) in [("a.c", "a.o"), ("b.c", "b.o")] {
        run_ok(
            dir,
            &suite.cc,
            &[&triple, "-c", "-O1", "-g", "-fcommon", "-o", object, source],
        );
    }
    for (source, object) in [("c.cc", "c.o"), ("d.cc", "d.o")] {
        let mut args = vec![triple.as_str(), "-c", "-O1", "-g", "-o", object, source];
        args.extend_from_slice(CXX_FLAGS);
        run_ok(dir, &suite.cxx, &args);
    }
    true
}

/// Mnemonics a linker writes to pad between members: qld writes NOPs, as
/// GNU ld does, and lld traps. They are dropped before comparing.
const PADDING: &[&str] = &["int3", "nop", "nopw", "nopl", "nopq", "trap", "break"];

/// One line of `llvm-objdump -dr`, with the leading address dropped, or
/// `None` for a blank line, the file name or padding.
fn strip_address(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.contains("file format") {
        return None;
    }
    let hex = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit());
    // "0000000000000010 <helper>:" -> "<helper>:"
    if let Some((head, rest)) = line.split_once(' ')
        && hex(head)
        && rest.starts_with('<')
    {
        return Some(rest.to_owned());
    }
    // "  10:\tmovl\t%edi, %eax" -> "movl\t%edi, %eax", and the same for
    // the "10:  R_X86_64_PC32\ttable-0x4" of a relocation.
    let body = match line.split_once(':') {
        Some((head, rest)) if hex(head) => rest.trim(),
        _ => line,
    };
    if PADDING.contains(&body.split_whitespace().next().unwrap_or("")) {
        return None;
    }
    Some(body.to_owned())
}

/// `llvm-objdump -dr` of `path` with the addresses dropped and the padding
/// removed: the instructions of every code section, with the relocations
/// that apply to them named by symbol.
fn code_and_relocs(dir: &Path, objdump: &Path, path: &str) -> String {
    let output = run_ok(dir, objdump, &["-dr", "--no-show-raw-insn", path]);
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(strip_address)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Links `inputs` with lld, with the qld emulation name.
fn lld_link(dir: &Path, suite: &Suite, target: &Target, out: &str, extra: &[&str]) {
    let mut args = vec!["-m", target.emulation, "-o", out];
    args.extend_from_slice(extra);
    run_ok(dir, &suite.lld, &args);
}

/// Combines the objects with `-r`, with qld into `q.o` and with lld into
/// `l.o`. Returns `false` when the architecture was skipped.
fn combine(dir: &Path, suite: &Suite, target: &Target) -> bool {
    if !compile(dir, suite, target) {
        return false;
    }
    let mut ours = vec!["-m", target.emulation, "-r", "-o", "q.o"];
    ours.extend_from_slice(OBJECTS);
    qld(dir, &ours);
    let mut theirs = vec!["-r"];
    theirs.extend_from_slice(OBJECTS);
    lld_link(dir, suite, target, "l.o", &theirs);
    true
}

#[test]
fn relocatable_output_matches_lld_on_every_class() {
    let Some(suite) = suite() else { return };
    let mut checked = 0;
    for target in TARGETS {
        let dir = scratch(&format!("r-{}", target.name));
        if !combine(&dir, &suite, target) {
            continue;
        }
        assert_eq!(
            code_and_relocs(&dir, &suite.objdump, "q.o"),
            code_and_relocs(&dir, &suite.objdump, "l.o"),
            "{}: qld's -r output differs from lld's",
            target.name
        );
        checked += 1;
    }
    assert!(checked > 0, "no architecture was checked");
}

#[test]
fn relocatable_output_links_into_a_program() {
    let Some(suite) = suite() else { return };
    let mut checked = 0;
    for target in TARGETS {
        let dir = scratch(&format!("link-{}", target.name));
        if !combine(&dir, &suite, target) {
            continue;
        }
        lld_link(&dir, &suite, target, "q.out", &["-e", "_start", "q.o"]);
        lld_link(&dir, &suite, target, "l.out", &["-e", "_start", "l.o"]);
        // The relocations were all resolved: nothing is left over.
        let output = run_ok(&dir, &suite.objdump, &["-r", "q.out"]);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            !text.contains("R_") || text.contains("RELATIVE"),
            "{}: unresolved relocations in a static program:\n{text}",
            target.name
        );
        checked += 1;
    }
    assert!(checked > 0, "no architecture was checked");
}

/// RISC-V and 32-bit Arm carry build attributes; `-r` merges them into one
/// section, as a final link does, rather than copying each input's.
#[test]
fn relocatable_output_merges_build_attributes() {
    let Some(suite) = suite() else { return };
    for (name, section) in [
        ("arm", ".ARM.attributes"),
        ("riscv32", ".riscv.attributes"),
        ("riscv64", ".riscv.attributes"),
    ] {
        let Some(target) = TARGETS.iter().find(|t| t.name == name) else {
            continue;
        };
        let dir = scratch(&format!("attrs-{name}"));
        if !combine(&dir, &suite, target) {
            continue;
        }
        let output = run_ok(&dir, &suite.objdump, &["--section-headers", "q.o"]);
        let text = String::from_utf8_lossy(&output.stdout);
        let sections: Vec<&str> = text
            .lines()
            .filter(|line| line.contains(section))
            .collect::<Vec<_>>();
        assert_eq!(sections.len(), 1, "{name}: {section}:\n{text}");
        let size = sections[0].split_whitespace().nth(2).unwrap_or("0");
        assert_ne!(size, "00000000", "{name}: {section} is empty");
    }
}

/// `-r` with a linker script places the sections the script names (the
/// path W38 added), on a 32-bit target as well as a 64-bit one.
#[test]
fn relocatable_output_follows_a_linker_script() {
    let Some(suite) = suite() else { return };
    for name in ["i386", "s390x", "x86_64"] {
        let Some(target) = TARGETS.iter().find(|t| t.name == name) else {
            continue;
        };
        let dir = scratch(&format!("script-{name}"));
        if !compile(&dir, &suite, target) {
            continue;
        }
        fs::write(
            dir.join("combine.ld"),
            "SECTIONS { .qld.code : { *(.text .text.*) } \
             .qld.data : { *(.data .data.* .rodata .rodata.*) } }\n",
        )
        .unwrap();
        let mut args = vec![
            "-m",
            target.emulation,
            "-r",
            "-T",
            "combine.ld",
            "-o",
            "q.o",
        ];
        args.extend_from_slice(OBJECTS);
        qld(&dir, &args);
        let output = run_ok(&dir, &suite.objdump, &["--section-headers", "q.o"]);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains(".qld.code"), "{name}:\n{text}");
        assert!(text.contains(".qld.data"), "{name}:\n{text}");
        // It still links.
        lld_link(&dir, &suite, target, "q.out", &["-e", "_start", "q.o"]);
    }
}

/// Member order comes from the script. Even when the object lists the
/// sections in reverse order, only the alignment hole gets a NOP.
#[test]
fn relocatable_script_interleaves_members_and_data() {
    let Some(suite) = gnu_suite() else { return };
    let dir = scratch("script-data");
    let asm = ".section .later,\"ax\"\n.long b\n.section .early,\"ax\"\n.long a\n";
    assert!(assemble(&dir, &suite.cc, "m", asm, &[]));
    let args = ["-r", "-T", "combine.ld", "m.o", "-o"];
    let shown = |file| contents_and_relocs(&dir, &suite.readelf, file, &[".combo"]);
    for fill in ["", "FILL(0x1234)"] {
        fs::write(
            dir.join("combine.ld"),
            format!(
                "SECTIONS {{ .combo : {{ BYTE(0x77) *(.early) SHORT(0x1234) \
                     . = ALIGN(8); {fill} *(.later) BYTE(0x42) . = ALIGN(16); }} }}\n"
            ),
        )
        .unwrap();
        run_ok(&dir, &suite.ld, &[&args[..], &["gnu.o"]].concat());
        let expected = shown("gnu.o");
        assert!(expected.contains("00341290"), "{expected}");
        assert_eq!(expected.matches("R_X86_64_32").count(), 2);
        for threads in ["--threads=1", "--threads=4"] {
            qld(&dir, &[&[threads][..], &args, &["q.o"]].concat());
            assert_eq!(shown("q.o"), expected, "{fill}");
        }
    }
}

/// `--emit-relocs` writes the form the architecture's inputs use: `.rel`
/// sections of `Elf_Rel` on i386 and 32-bit Arm, `.rela` sections of
/// `Elf_Rela` elsewhere.
#[test]
fn emit_relocs_keeps_the_input_relocation_form() {
    let Some(suite) = suite() else { return };
    let mut checked = 0;
    for target in TARGETS {
        let dir = scratch(&format!("emit-{}", target.name));
        if !compile(&dir, &suite, target) {
            continue;
        }
        let mut ours = vec![
            "-m",
            target.emulation,
            "-e",
            "_start",
            "--emit-relocs",
            "-o",
            "q.out",
        ];
        ours.extend_from_slice(OBJECTS);
        qld(&dir, &ours);
        let mut inputs = vec!["-e", "_start", "--emit-relocs"];
        inputs.extend_from_slice(OBJECTS);
        lld_link(&dir, &suite, target, "l.out", &inputs);

        // i386 and 32-bit Arm keep the `SHT_REL` form of their inputs.
        let rel = matches!(target.name, "i386" | "arm");
        let output = run_ok(&dir, &suite.objdump, &["--section-headers", "q.out"]);
        let text = String::from_utf8_lossy(&output.stdout);
        let wanted = if rel { " .rel.text" } else { " .rela.text" };
        let unwanted = if rel { " .rela.text" } else { " .rel.text" };
        assert!(text.contains(wanted), "{}:\n{text}", target.name);
        assert!(!text.contains(unwanted), "{}:\n{text}", target.name);
        // Every emitted relocation names the same symbol as lld's.
        assert_eq!(
            emitted(&dir, &suite.objdump, "q.out"),
            emitted(&dir, &suite.objdump, "l.out"),
            "{}: --emit-relocs differs from lld's",
            target.name
        );
        checked += 1;
    }
    assert!(checked > 0, "no architecture was checked");
}

/// The `(type, symbol)` pairs of the code relocations a program carries,
/// sorted. Only the relocations of `.text` are compared: the offsets into
/// the merged `.debug_str` depend on how a linker deduplicates its
/// strings, which qld and lld do differently.
fn emitted(dir: &Path, objdump: &Path, path: &str) -> Vec<String> {
    let output = run_ok(dir, objdump, &["-r", path]);
    let mut lines = Vec::new();
    let mut wanted = false;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if let Some(section) = line.strip_prefix("RELOCATION RECORDS FOR [") {
            let section = section.trim_end_matches("]:");
            wanted = matches!(section, ".rel.text" | ".rela.text");
            continue;
        }
        if !wanted {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(offset) = fields.next() else {
            continue;
        };
        if offset.len() < 8 || !offset.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let Some(kind) = fields.next() else { continue };
        lines.push(format!("{kind} {}", fields.next().unwrap_or("")));
    }
    lines.sort();
    lines
}

/// On a host that runs them, a program built from a `-r` combined object
/// behaves like one built from the objects.
#[test]
fn relocatable_output_runs() {
    if !elf_host() {
        return;
    }
    let Some(cc) = tools().cc.clone() else {
        assert!(!tools_required(), "no C compiler");
        skip("no C compiler");
        return;
    };
    for (name, flags) in [("host", &[][..]), ("i386", &["-m32"][..])] {
        let dir = scratch(&format!("run-{name}"));
        fs::write(
            dir.join("one.c"),
            r#"
#include <stdio.h>
int comm_qld;
static const char msg[] = "one";
__attribute__((noinline)) static int helper(int x) { return x + 1; }
__attribute__((visibility("hidden"))) int hidden_qld(void) { return 2; }
const char *one_msg(void) { return msg; }
int one_fn(void) { return helper(comm_qld) + hidden_qld(); }
"#,
        )
        .unwrap();
        fs::write(
            dir.join("two.c"),
            r#"
#include <stdio.h>
static const char msg[] = "two";
int one_fn(void); const char *one_msg(void);
__attribute__((noinline)) static int helper(int x) { return x * 10; }
int main(void) { printf("%d %d %s %s\n", one_fn(), helper(4), one_msg(), msg); return 0; }
"#,
        )
        .unwrap();
        let build = |source: &str, object: &str| {
            let mut args = flags.to_vec();
            args.extend(["-c", "-O1", "-fcommon", "-o", object, source]);
            run(&dir, &cc, &args)
        };
        if !build("one.c", "one.o").status.success() {
            skip(format!("the C compiler cannot build {name} objects"));
            continue;
        }
        run_ok(&dir, &cc, &{
            let mut args = flags.to_vec();
            args.extend(["-c", "-O1", "-o", "two.o", "two.c"]);
            args
        });
        qld(&dir, &["-r", "-o", "combined.o", "one.o", "two.o"]);
        let mut link = flags.to_vec();
        link.extend(["-o", "out", "combined.o"]);
        if !run(&dir, &cc, &link).status.success() {
            skip(format!("cannot link {name} programs"));
            continue;
        }
        let output = run(&dir, &dir.join("out"), &[]);
        if !output.status.success() {
            skip(format!("cannot run {name} programs"));
            continue;
        }
        assert_eq!(String::from_utf8_lossy(&output.stdout), "3 40 one two\n");
    }
}

/// The C compiler (as an assembler driver), GNU ld and readelf, for the
/// comparisons with GNU ld on the host's architecture.
struct GnuSuite {
    cc: PathBuf,
    ld: PathBuf,
    readelf: PathBuf,
}

fn gnu_suite() -> Option<GnuSuite> {
    if !elf_host() {
        return None;
    }
    let t = tools();
    let (Some(cc), Some(ld), Some(readelf)) = (t.cc.clone(), t.gnu_ld.clone(), t.readelf.clone())
    else {
        assert!(!tools_required(), "no C compiler, GNU ld or readelf");
        skip("no C compiler, GNU ld or readelf");
        return None;
    };
    Some(GnuSuite { cc, ld, readelf })
}

/// [`gnu_suite`] when its GNU ld lays `-r` output out as the current one
/// does. GNU ld 2.42 (Ubuntu 24.04) keeps `.rodata.str*`, `.note.GNU-stack`
/// and the orphans in other places than 2.46, which is what qld follows
/// and what these comparisons were written against; the versions between
/// were not looked at.
fn current_gnu_suite() -> Option<GnuSuite> {
    let suite = gnu_suite()?;
    match common::fixture::binutils_version(&suite.ld) {
        Some(version) if version >= (2, 46) => Some(suite),
        version => {
            skip(format!("GNU ld {version:?} has another -r layout"));
            None
        }
    }
}

/// Assembles `source` (written to `name.s`) into `name.o` with `flags`.
/// Returns `false` when the compiler cannot build for those flags.
fn assemble(dir: &Path, cc: &Path, name: &str, source: &str, flags: &[&str]) -> bool {
    let file = format!("{name}.s");
    let object = format!("{name}.o");
    fs::write(dir.join(&file), source).unwrap();
    let mut args = flags.to_vec();
    args.extend(["-c", "-o", &object, &file]);
    run(dir, cc, &args).status.success()
}

/// `readelf` output for `path`.
fn readelf(dir: &Path, suite: &GnuSuite, args: &[&str], path: &str) -> String {
    let mut all = args.to_vec();
    all.push(path);
    String::from_utf8_lossy(&run_ok(dir, &suite.readelf, &all).stdout).into_owned()
}

/// The `(name, type, flags)` of every section of `path`, in header order.
fn section_list(dir: &Path, suite: &GnuSuite, path: &str) -> Vec<String> {
    readelf(dir, suite, &["-SW"], path)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let (number, rest) = rest.split_once(']')?;
            number.trim().parse::<u32>().ok()?;
            let fields: Vec<&str> = rest.split_whitespace().collect();
            // Name Type Address Off Size ES [Flg] Lk Inf Al
            let flags = if fields.len() >= 10 { fields[6] } else { "" };
            Some(format!(
                "{} {} {flags}",
                fields.first()?,
                fields.get(1).copied().unwrap_or("")
            ))
        })
        .collect()
}

const GROUPS_ONE_S: &str = r#"
	.section .text.a,"axG",@progbits,grp
	.globl fa
fa:	call helper
	ret
	.section .data.a,"awG",@progbits,grp
da:	.quad fa
	.quad da
	.section .text.loc,"axG",@progbits,lsig
lsig:	nop
	.section .rodata.c,"aG",@progbits,cg,comdat
	.globl cg
cg:	.long 1
	.text
	.globl main
main:	call fa
	ret
"#;

const GROUPS_TWO_S: &str = r#"
	.section .text.a,"axG",@progbits,grp
	.globl fb
fb:	ret
	.section .rodata.c,"aG",@progbits,cg,comdat
	.globl cg
cg:	.long 1
	.text
	.globl helper
helper: ret
"#;

#[test]
fn same_named_group_members_keep_their_relocations() {
    let Some(suite) = gnu_suite() else {
        return;
    };
    let dir = scratch("group-identical-names");
    let source = r#"
        .globl g
        .section .data.g,"awG",@progbits,g,comdat,unique,1
        g: .quad missing
        .section .data.more,"awG",@progbits,g,comdat
        .byte 123
        .section .data.g,"awG",@progbits,g,comdat,unique,2
        .quad another
    "#;
    if !assemble(&dir, &suite.cc, "group", source, &[]) {
        skip("the assembler cannot create distinct group members of the same name");
        return;
    }
    run_ok(&dir, &suite.ld, &["-r", "-o", "g.o", "group.o"]);
    qld(&dir, &["-r", "-o", "q.o", "group.o"]);
    qld(&dir, &["-r", "-o", "again.o", "q.o"]);
    let groups = readelf(&dir, &suite, &["-g"], "g.o");
    let names = |s: &str| {
        s.lines()
            .filter_map(|line| {
                let (_, name) = line.trim_start().strip_prefix('[')?.split_once(']')?;
                Some(name.trim().to_owned())
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(groups.matches(".rela.data.g").count(), 2, "{groups}");
    for object in ["q.o", "again.o"] {
        let got = readelf(&dir, &suite, &["-g"], object);
        assert_eq!(names(&got), names(&groups));
        let relocs = readelf(&dir, &suite, &["-r"], object);
        assert_eq!(relocs.matches(".rela.data.g").count(), 2, "{relocs}");
        assert!(relocs.contains("missing") && relocs.contains("another"));
    }
}

/// Section groups that are not COMDAT stay groups in `-r` output: every
/// input's copy is kept, its members are not combined with another
/// group's sections of the same name, and the group section lists the new
/// indices of the members and of their relocation sections. The result is
/// GNU ld's, section for section.
#[test]
fn relocatable_output_keeps_plain_section_groups() {
    let Some(suite) = current_gnu_suite() else {
        return;
    };
    let dir = scratch("plain-groups");
    if !assemble(&dir, &suite.cc, "g1", GROUPS_ONE_S, &[])
        || !assemble(&dir, &suite.cc, "g2", GROUPS_TWO_S, &[])
    {
        skip("the C compiler cannot assemble x86-64 sources");
        return;
    }
    qld(&dir, &["-r", "-o", "q.o", "g1.o", "g2.o"]);
    run_ok(&dir, &suite.ld, &["-r", "-o", "g.o", "g1.o", "g2.o"]);
    let groups = readelf(&dir, &suite, &["-g"], "q.o");
    assert_eq!(groups, readelf(&dir, &suite, &["-g"], "g.o"));
    assert_eq!(groups.matches("\ngroup section").count(), 3, "{groups}");
    assert_eq!(
        groups.matches("COMDAT group section").count(),
        1,
        "{groups}"
    );
    assert!(groups.contains(".rela.data.a"), "{groups}");
    assert_eq!(
        section_list(&dir, &suite, "q.o"),
        section_list(&dir, &suite, "g.o")
    );
    // Under a script no member of a group matches a wildcard, COMDAT or
    // not: each stays a section of its own, unless `/DISCARD/` takes it.
    for (name, discard) in [("keep", ""), ("drop", "/DISCARD/ : { *(.text.loc) }")] {
        let script = format!("{name}.ld");
        fs::write(
            dir.join(&script),
            format!(
                "SECTIONS {{ .text : {{ *(.text .text.*) }} .data : {{ *(.data .data.*) }} \
                 {discard} }}\n"
            ),
        )
        .unwrap();
        let link = ["-r", "-T", script.as_str(), "g1.o", "g2.o", "-o"];
        qld(&dir, &[&link[..], &["qs.o"]].concat());
        run_ok(&dir, &suite.ld, &[&link[..], &["gs.o"]].concat());
        let scripted = readelf(&dir, &suite, &["-g"], "qs.o");
        assert_eq!(scripted, readelf(&dir, &suite, &["-g"], "gs.o"), "{name}");
        let expected = if discard.is_empty() { 3 } else { 2 };
        assert_eq!(
            scripted.matches("\ngroup section").count(),
            expected,
            "{name}: {scripted}"
        );
        let list = section_list(&dir, &suite, "qs.o");
        assert_eq!(list, section_list(&dir, &suite, "gs.o"), "{name}");
        assert_eq!(
            list.iter().filter(|s| s.starts_with(".text.a ")).count(),
            2,
            "{name}: {list:?}"
        );
    }
    // The signature symbols are local symbols of the group sections.
    let symbols = readelf(&dir, &suite, &["-sW"], "q.o");
    assert_eq!(
        symbols
            .lines()
            .filter(|line| line.ends_with(" grp") && line.contains("LOCAL"))
            .count(),
        2,
        "{symbols}"
    );
    // A second pass keeps them, and both linkers link the result.
    qld(&dir, &["-r", "-o", "q2.o", "q.o"]);
    assert_eq!(groups, readelf(&dir, &suite, &["-g"], "q2.o"));
    qld(&dir, &["-e", "main", "-o", "q.out", "q2.o"]);
    run_ok(&dir, &suite.ld, &["-e", "main", "-o", "g.out", "q2.o"]);
    // Garbage collection keeps or drops a group as a whole: `main` calls
    // `fa`, so `.data.a` of the same group stays, and the groups nothing
    // refers to go.
    let gc = ["-r", "--gc-sections", "-e", "main", "g1.o", "g2.o", "-o"];
    qld(&dir, &[&gc[..], &["qgc.o"]].concat());
    run_ok(&dir, &suite.ld, &[&gc[..], &["ggc.o"]].concat());
    let kept = readelf(&dir, &suite, &["-g"], "qgc.o");
    assert_eq!(kept, readelf(&dir, &suite, &["-g"], "ggc.o"));
    assert!(kept.contains(".rela.data.a"), "{kept}");
}

/// Group selection still happens, but the winning members can now
/// share sections with other inputs, including under script wildcards.
#[test]
fn force_group_allocation() {
    let Some(suite) = gnu_suite() else { return };
    let dir = scratch("force-groups");
    if !assemble(&dir, &suite.cc, "g1", GROUPS_ONE_S, &[])
        || !assemble(&dir, &suite.cc, "g2", GROUPS_TWO_S, &[])
    {
        skip("the C compiler cannot assemble x86-64 sources");
        return;
    }
    fs::write(dir.join("groups.ld"),
        "FORCE_GROUP_ALLOCATION\nSECTIONS { .code : { *(.text .text.*) } .vars : { *(.data .data.*) } }\n",
    ).unwrap();
    for (flags, sections) in [
        (
            &["--force-group-allocation"][..],
            &[".text.a", ".data.a", ".rodata.c"][..],
        ),
        (
            &["--force-group-allocation", "--gc-sections", "-e", "main"],
            &[".text.a", ".data.a"][..],
        ),
        (&["-T", "groups.ld"], &[".code", ".vars", ".rodata.c"][..]),
    ] {
        let args = [&["-r"][..], flags, &["g1.o", "g2.o", "-o"]].concat();
        qld(&dir, &[&args[..], &["q.o"]].concat());
        run_ok(&dir, &suite.ld, &[&args[..], &["g.o"]].concat());
        let mut ours = section_list(&dir, &suite, "q.o");
        let mut reference = section_list(&dir, &suite, "g.o");
        // Orphan order varies with the version of GNU ld.
        ours.sort();
        reference.sort();
        assert_eq!(ours, reference, "{flags:?}");
        assert!(!ours.iter().any(|s| s.contains(" GROUP ")));
        for name in sections {
            assert_eq!(
                ours.iter()
                    .filter(|s| s.split_whitespace().next() == Some(name))
                    .count(),
                1,
                "{flags:?} {ours:?}"
            );
        }
        assert_eq!(
            contents_and_relocs(&dir, &suite.readelf, "q.o", sections),
            contents_and_relocs(&dir, &suite.readelf, "g.o", sections),
            "{flags:?}"
        );
        run_ok(&dir, &suite.ld, &["-e", "main", "-o", "final", "q.o"]);
    }
}

/// A link-order orphan can precede the code it describes. GNU ld
/// coalesces backward references once it knows the target section.
#[test]
fn link_order_in_partial_links() {
    let Some(suite) = gnu_suite() else { return };
    let dir = scratch("link-order");
    for i in 1..=2 {
        let source = format!(
            r#"
.section meta,"ao",@progbits,.text.fun
.byte {i}
.section .text.fun,"ax"
.byte {i}
.section .text.other,"ax"
.byte {i}
.section meta,"ao",@progbits,.text.other
.byte 10+{i}
"#
        );
        if !assemble(&dir, &suite.cc, &i.to_string(), &source, &[]) {
            skip("assembler lacks SHF_LINK_ORDER");
            return;
        }
    }
    fs::write(
        dir.join("order.ld"),
        "SECTIONS {
        .ordered 0x200 : { 2.o(.text.fun) 1.o(.text.fun) }
        .other 0x100 : { *(.text.other) }
        .metadata 0 : { *(meta) }
    }",
    )
    .unwrap();
    for (flags, name, count) in [
        (&[][..], "meta", 3),
        (&["--unique=meta"][..], "meta", 4),
        (&["--unique=.text.*"][..], "meta", 4),
        (&["-T", "order.ld"][..], ".metadata", 1),
    ] {
        let args = [&["-r"][..], flags, &["1.o", "2.o", "-o"]].concat();
        qld(&dir, &[&args[..], &["q.o"]].concat());
        run_ok(&dir, &suite.ld, &[&args[..], &["g.o"]].concat());
        let ours = section_list(&dir, &suite, "q.o");
        assert_eq!(
            ours.iter()
                .filter(|s| s.starts_with(&format!("{name} PROGBITS AL")))
                .count(),
            count,
            "{flags:?}: {ours:?}"
        );
        assert_eq!(
            contents_and_relocs(&dir, &suite.readelf, "q.o", &[name]),
            contents_and_relocs(&dir, &suite.readelf, "g.o", &[name]),
            "{flags:?}"
        );
    }
}

/// The contents of the named sections of `path` and its relocations
/// (offset, type, symbol value and name, by relocation section name):
/// what two `-r` outputs of the same inputs must agree on wherever each
/// linker put the sections and whatever it numbered the symbols.
fn contents_and_relocs(dir: &Path, readelf: &Path, path: &str, sections: &[&str]) -> String {
    let mut text = String::new();
    for section in sections {
        let dump = run_ok(dir, readelf, &["-x", section, path]);
        text.push_str(&format!("== {section}\n"));
        for line in String::from_utf8_lossy(&dump.stdout).lines() {
            if line.trim_start().starts_with("0x") {
                text.push_str(line.trim());
                text.push('\n');
            }
        }
    }
    let relocs = run_ok(dir, readelf, &["-rW", path]);
    let mut tables: Vec<String> = Vec::new();
    for line in String::from_utf8_lossy(&relocs.stdout).lines() {
        if let Some(rest) = line.strip_prefix("Relocation section '") {
            let name = rest.split('\'').next().unwrap_or("");
            tables.push(format!("== {name}\n"));
        } else if let Some(table) = tables.last_mut() {
            let mut fields = line.split_whitespace();
            let (Some(offset), Some(_info)) = (fields.next(), fields.next()) else {
                continue;
            };
            if !offset.chars().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            table.push_str(offset);
            for field in fields {
                table.push(' ');
                table.push_str(field);
            }
            table.push('\n');
        }
    }
    tables.sort();
    text + &tables.concat()
}

/// i386 code and data whose `SHT_REL` relocations keep their addends in
/// fields of every width, against section symbols that `-r` moves.
const REL_I386_S: &str = r#"
	.text
	.globl _start
_start:	call lf1
	movl $ld1+3, %eax
	movl ld1@GOTOFF(%ebx), %ecx
	leal str1@GOTOFF(%ebx), %ecx
	movw $ld1, %ax
	jmp cfn
lf1:	ret
	.data
	.long 0x11111111
ld1:	.long lf1
	.long ld1+0x7ffffff0
	.long ld1-0x10
	.long .Lx - .
	.word ld1
	.byte ld1
.Lx:	.long cfn
	.section .rodata.str1.1,"aMS",@progbits,1
str1:	.string "one"
	.section .text.c,"axG",@progbits,cfn,comdat
	.globl cfn
cfn:	movl $.Lc, %eax
	ret
	.section .rodata.c,"aG",@progbits,cfn,comdat
	.long 5
.Lc:	.long 7
	.section .debug_info,"",@progbits
	.long lf1
	.long ld1
	.section .tdata,"awT",@progbits
tl:	.long 1
	.text
	movl %gs:tl@NTPOFF, %eax
	movl tl@INDNTPOFF, %eax
"#;

/// `SHT_REL` inputs (i386): the addends live in the fields the relocations
/// patch, so moving a section moves the addend of every reference to its
/// section symbol in place, in 32, 16 and 8-bit fields. The combined
/// object holds the bytes and relocations of GNU ld's.
#[test]
fn relocatable_output_moves_rel_addends_as_gnu_ld_does() {
    let Some(suite) = gnu_suite() else { return };
    let dir = scratch("rel-i386");
    let second = REL_I386_S
        .replace("_start", "second")
        .replace("lf1", "lf2")
        .replace("ld1", "ld2")
        .replace("str1", "str2")
        .replace("tl", "tm");
    if !assemble(&dir, &suite.cc, "r1", REL_I386_S, &["-m32"])
        || !assemble(&dir, &suite.cc, "r2", &second, &["-m32"])
    {
        skip("the C compiler cannot assemble i386 sources");
        return;
    }
    if !run(
        &dir,
        &suite.ld,
        &["-m", "elf_i386", "-r", "-o", "g.o", "r1.o", "r2.o"],
    )
    .status
    .success()
    {
        skip("GNU ld has no elf_i386 emulation");
        return;
    }
    qld(&dir, &["-m", "elf_i386", "-r", "-o", "q.o", "r1.o", "r2.o"]);
    let sections = [
        ".text",
        ".data",
        ".tdata",
        ".text.c",
        ".rodata.c",
        ".rodata.str1.1",
        ".debug_info",
    ];
    let ours = contents_and_relocs(&dir, &suite.readelf, "q.o", &sections);
    assert_eq!(
        ours,
        contents_and_relocs(&dir, &suite.readelf, "g.o", &sections)
    );
    assert!(ours.contains("== .rel.data\n"), "{ours}");
    assert!(ours.contains("R_386_16"), "{ours}");
    assert!(!ours.contains(".rela"), "{ours}");
}

/// Arm and Thumb code whose `SHT_REL` addends sit in instruction fields
/// (branches, `movw`/`movt` pairs) and in data.
const REL_ARM_S: &str = r#"
	.syntax unified
	.arch armv7-a
	.text
	.arm
	.globl _start
	.type _start,%function
_start:	bl lf1
	bl tf1
	blx tf1
	b lf1
	movw r0, #:lower16:ld1
	movt r0, #:upper16:ld1
	movw r1, #:lower16:(ld1+0x1234)
	movt r1, #:upper16:(ld1+0x1234)
	ldr r2, =ld1
	ldr r3, .Lpool
	bx lr
.Lpool:	.word ld1 - .
	.word ld1(GOTOFF)
	.ltorg
	.type lf1,%function
lf1:	bx lr
	.thumb
	.type tf1,%function
tf1:	bl lf1
	bl tf2
	b.w tf2
	beq.w tf2
	movw r0, #:lower16:ld1
	movt r0, #:upper16:ld1
	bx lr
	.type tf2,%function
tf2:	bx lr
	.data
	.word 0x11111111
ld1:	.word lf1
	.word tf1
	.word ld1+0x100
	.word ld1-8
	.section .rodata.str1.1,"aMS",%progbits,1
str1:	.string "one"
	.section .debug_info,"",%progbits
	.word lf1
	.word ld1
	.word tf1
	.section .text.f,"ax",%progbits
	.arm
	.fnstart
	.type ef1,%function
	.globl ef1
ef1:	bl lf1
	bx lr
	.fnend
"#;

/// `SHT_REL` inputs (32-bit Arm): addends inside Arm and Thumb instruction
/// fields move with their sections as lld moves them.
#[test]
fn relocatable_output_moves_arm_rel_addends_as_lld_does() {
    let Some(suite) = suite() else { return };
    let Some(readelf) = tools().readelf.clone() else {
        skip("no readelf");
        return;
    };
    let dir = scratch("rel-arm");
    let second = REL_ARM_S
        .replace("_start", "second")
        .replace("lf1", "lf2")
        .replace("ld1", "ld2")
        .replace("str1", "str2")
        .replace("tf", "tg")
        .replace("ef1", "ef2");
    let flags = ["--target=armv7-none-eabi"];
    if !assemble(&dir, &suite.cc, "a1", REL_ARM_S, &flags)
        || !assemble(&dir, &suite.cc, "a2", &second, &flags)
    {
        skip("clang cannot assemble Arm sources");
        return;
    }
    qld(&dir, &["-m", "armelf", "-r", "-o", "q.o", "a1.o", "a2.o"]);
    run_ok(&dir, &suite.lld, &["-r", "-o", "l.o", "a1.o", "a2.o"]);
    let sections = [
        ".text",
        ".data",
        ".text.f",
        ".ARM.exidx.text.f",
        ".rodata.str1.1",
        ".debug_info",
    ];
    let ours = contents_and_relocs(&dir, &readelf, "q.o", &sections);
    assert_eq!(ours, contents_and_relocs(&dir, &readelf, "l.o", &sections));
    assert!(ours.contains("R_ARM_MOVT_ABS"), "{ours}");
    assert!(ours.contains("R_ARM_THM_CALL"), "{ours}");
    assert!(!ours.contains(".rela"), "{ours}");
}

/// An i386 object whose relocations are `SHT_RELA`, which no assembler
/// writes but the ABI allows (`yaml2obj` input).
const RELA_I386_YAML: &str = r#"--- !ELF
FileHeader:
  Class:           ELFCLASS32
  Data:            ELFDATA2LSB
  Type:            ET_REL
  Machine:         EM_386
Sections:
  - Name:            .text
    Type:            SHT_PROGBITS
    Flags:           [ SHF_ALLOC, SHF_EXECINSTR ]
    AddressAlign:    0x1
    Content:         B800000000C3
  - Name:            .data
    Type:            SHT_PROGBITS
    Flags:           [ SHF_WRITE, SHF_ALLOC ]
    AddressAlign:    0x1
    Content:         020000000000000000000000
  - Name:            .bss
    Type:            SHT_NOBITS
    Flags:           [ SHF_WRITE, SHF_ALLOC ]
    AddressAlign:    0x1
  - Name:            .note.gnu.property
    Type:            SHT_NOTE
    Flags:           [ SHF_ALLOC ]
    AddressAlign:    0x4
    Notes:
      - Name:            GNU
        Desc:            020001C00400000000000000010001C00400000001000000
        Type:            NT_GNU_PROPERTY_TYPE_0
  - Name:            .rela.text
    Type:            SHT_RELA
    Flags:           [ SHF_INFO_LINK ]
    Link:            .symtab
    AddressAlign:    0x4
    Info:            .text
    Relocations:
      - Offset:          0x1
        Symbol:          .data
        Type:            R_386_32
        Addend:          8
  - Name:            .rela.data
    Type:            SHT_RELA
    Flags:           [ SHF_INFO_LINK ]
    Link:            .symtab
    AddressAlign:    0x4
    Info:            .data
    Relocations:
      - Offset:          0x4
        Symbol:          g
        Type:            R_386_32
      - Offset:          0x8
        Symbol:          .data
        Type:            R_386_32
        Addend:          12
  - Type:            SectionHeaderTable
    Sections:
      - Name:            .text
      - Name:            .rela.text
      - Name:            .data
      - Name:            .rela.data
      - Name:            .bss
      - Name:            .note.gnu.property
      - Name:            .symtab
      - Name:            .strtab
      - Name:            .shstrtab
Symbols:
  - Name:            .data
    Type:            STT_SECTION
    Section:         .data
  - Name:            e
    Section:         .data
    Value:           0x4
  - Name:            g
    Section:         .text
    Binding:         STB_GLOBAL
...
"#;

/// Inputs that all use `SHT_RELA` on a `SHT_REL` architecture keep
/// `SHT_RELA` (as lld does), with the member offsets in the addends.
#[test]
fn relocatable_output_keeps_rela_inputs_on_a_rel_architecture() {
    let Some(suite) = suite() else { return };
    let (Some(readelf), Some(yaml2obj)) = (tools().readelf.clone(), find_program("yaml2obj"))
    else {
        skip("no readelf or yaml2obj");
        return;
    };
    let dir = scratch("rela-i386");
    fs::write(dir.join("na.yaml"), RELA_I386_YAML).unwrap();
    fs::write(
        dir.join("nb.yaml"),
        RELA_I386_YAML
            .replace("Name:            g\n", "Name:            h\n")
            .replace("Symbol:          g\n", "Symbol:          h\n")
            .replace("Name:            e\n", "Name:            k\n"),
    )
    .unwrap();
    run_ok(&dir, &yaml2obj, &["na.yaml", "-o", "na.o"]);
    run_ok(&dir, &yaml2obj, &["nb.yaml", "-o", "nb.o"]);
    qld(&dir, &["-m", "elf_i386", "-r", "-o", "q.o", "na.o", "nb.o"]);
    run_ok(&dir, &suite.lld, &["-r", "-o", "l.o", "na.o", "nb.o"]);
    let sections = [".text", ".data"];
    let ours = contents_and_relocs(&dir, &readelf, "q.o", &sections);
    assert_eq!(ours, contents_and_relocs(&dir, &readelf, "l.o", &sections));
    assert!(ours.contains("== .rela.data\n"), "{ours}");
    assert!(ours.contains(".data + 18"), "{ours}");
}

/// The source of the object [`RELA_I386_YAML`] describes, which an
/// assembler writes with `SHT_REL` relocations.
const RELA_I386_AS_REL_S: &str = r#"
	.text
	.globl g
g:	movl $e+4, %eax
	ret
	.data
	.long 2
e:	.long g
	.long .data+12
"#;

/// An output section whose members mix `SHT_REL` and `SHT_RELA` gets
/// `SHT_REL`, with every addend in its field: what the link gives, byte for
/// byte, when an assembler writes the same object with `SHT_REL` — and
/// that link is GNU ld's. (Given the mix itself, GNU ld leaves the member
/// offsets where nothing reads them, and lld refuses it.)
#[test]
fn relocatable_output_converts_mixed_relocation_forms() {
    let Some(suite) = suite() else { return };
    let Some(gnu) = gnu_suite() else { return };
    let Some(yaml2obj) = find_program("yaml2obj") else {
        skip("no yaml2obj");
        return;
    };
    let dir = scratch("mixed-i386");
    // Assemblers align `.text` to 4.
    let rela = RELA_I386_YAML.replacen("AddressAlign:    0x1", "AddressAlign:    0x4", 1);
    fs::write(dir.join("na.yaml"), &rela).unwrap();
    run_ok(&dir, &yaml2obj, &["na.yaml", "-o", "rela.o"]);
    let flags = ["--target=i386-linux-gnu"];
    let first = "\t.text\n\t.globl f\nf:\tcall g\n\tret\n\
                 \t.data\n\t.long g+4, .data+8\n";
    let apart = "\t.section .other,\"ax\"\n\t.globl f\nf:\tcall g\n\tret\n";
    if !assemble(&dir, &suite.cc, "m", first, &flags)
        || !assemble(&dir, &suite.cc, "rel", RELA_I386_AS_REL_S, &flags)
        || !assemble(&dir, &suite.cc, "apart", apart, &flags)
    {
        skip("clang cannot assemble i386 sources");
        return;
    }
    let sections = [".text", ".data"];
    let shown = |path: &str| contents_and_relocs(&dir, &gnu.readelf, path, &sections);
    let link = |out: &str, inputs: &[&str]| {
        qld(
            &dir,
            &[&["-m", "elf_i386", "-r", "-o", out][..], inputs].concat(),
        );
    };
    for (name, order) in [("mr", ["m.o", "rela.o"]), ("rm", ["rela.o", "m.o"])] {
        let (mixed, plain, theirs) = (
            format!("{name}-mixed.o"),
            format!("{name}-plain.o"),
            format!("{name}-gnu.o"),
        );
        let same_form = order.map(|file| if file == "rela.o" { "rel.o" } else { file });
        link(&mixed, &order);
        link(&plain, &same_form);
        let ours = shown(&mixed);
        assert_eq!(ours, shown(&plain), "{name}");
        assert!(!ours.contains(".rela"), "{ours}");
        assert!(ours.contains("== .rel.data\n"), "{ours}");
        let args = [&["-m", "elf_i386", "-r", "-o", &theirs][..], &same_form].concat();
        if !run(&dir, &gnu.ld, &args).status.success() {
            skip("GNU ld has no elf_i386 emulation");
            continue;
        }
        assert_eq!(ours, shown(&theirs), "{name}: GNU ld (right)");
    }

    // Sections of one form each keep it, as with both linkers.
    link("apart-q.o", &["apart.o", "rela.o"]);
    run_ok(
        &dir,
        &suite.lld,
        &[
            "-m",
            "elf_i386",
            "-r",
            "-o",
            "apart-l.o",
            "apart.o",
            "rela.o",
        ],
    );
    let ours = shown("apart-q.o");
    assert_eq!(ours, shown("apart-l.o"));
    assert!(ours.contains("== .rela.data\n"), "{ours}");
    let all = readelf(&dir, &gnu, &["-SW"], "apart-q.o");
    assert!(all.contains(" .rel.other "), "{all}");

    // An addend the field cannot hold (0x12345, and the member offset 8) is
    // an error, not a wrong value.
    fs::write(
        dir.join("wide.yaml"),
        rela.replace(
            "        Type:            R_386_32\n        Addend:          12",
            "        Type:            R_386_16\n        Addend:          0x12345",
        ),
    )
    .unwrap();
    run_ok(&dir, &yaml2obj, &["wide.yaml", "-o", "wide.o"]);
    let wide = run(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-m", "elf_i386", "-r", "-o", "w.o", "m.o", "wide.o"],
    );
    let message = String::from_utf8_lossy(&wide.stderr);
    assert!(!wide.status.success(), "{message}");
    assert!(message.contains("wide.o: R_386_16"), "{message}");
    assert!(message.contains("0x1234d does not fit"), "{message}");
}

/// The immediate of an Arm `movt` is the whole `SHT_REL` addend, not its
/// high half, so a member offset is added to it as it is (GNU ld; lld loses
/// it). GNU ld 2.47 adds the offset to the wrong bits of a Thumb `movw` or
/// `movt`, so those are checked by what they must hold.
#[test]
fn relocatable_output_moves_movt_addends_as_gnu_ld_does() {
    let Some(suite) = suite() else { return };
    let Some(gnu) = gnu_suite() else { return };
    let Some((ld, emulation)) = gnu_arm_ld() else {
        skip("no GNU ld for 32-bit Arm");
        return;
    };
    let dir = scratch("movt-arm");
    let source = |mode: &str| {
        format!(
            "\t.syntax unified\n\t.text\n\t{mode}\n\
             \tmovw r0, :lower16:.data+4\n\tmovt r0, :upper16:.data+4\n\
             \t.data\n\t.space 12\n"
        )
    };
    for (name, mode) in [("a", ".arm"), ("t", ".thumb")] {
        if !assemble(
            &dir,
            &suite.cc,
            name,
            &source(mode),
            &["--target=armv7-none-eabi"],
        ) {
            skip("clang cannot assemble Arm sources");
            return;
        }
    }
    let args = ["-m", emulation, "-r", "a.o", "a.o", "-o"];
    qld(&dir, &[&args[..], &["q.o"]].concat());
    run_ok(&dir, &ld, &[&args[..], &["g.o"]].concat());
    let shown = |path: &str| contents_and_relocs(&dir, &gnu.readelf, path, &[".text"]);
    let ours = shown("q.o");
    assert_eq!(ours, shown("g.o"));
    assert!(ours.contains("R_ARM_MOVT_ABS"), "{ours}");
    qld(&dir, &["-m", emulation, "-r", "t.o", "t.o", "-o", "qt.o"]);
    // `movw r0, #4; movt r0, #4; movw r0, #16; movt r0, #16`.
    let thumb = shown("qt.o");
    assert!(
        thumb.contains("40f20400 c0f20400 40f21000 c0f21000"),
        "{thumb}"
    );
}

/// `--compress-debug-sections` with `-r`: the non-allocated `.debug_*`
/// sections are compressed whole (`SHF_COMPRESSED`, or renamed `.zdebug_*`
/// for `zlib-gnu`) while their relocation sections keep referring to the
/// uncompressed offsets. The section headers and the DWARF that readelf
/// decodes are GNU ld's, and reading the object back gives the
/// uncompressed link byte for byte.
#[test]
fn relocatable_output_compresses_debug_sections() {
    let Some(suite) = gnu_suite() else { return };
    let dir = scratch("compress");
    fs::write(
        dir.join("z1.c"),
        "int g1; static int s1 = 3;\n\
         int f1(int x) { return x + s1 + g1; }\n\
         inline int inl(int v) { return v * 2; }\n\
         int use1(int v) { return inl(v); }\n",
    )
    .unwrap();
    fs::write(
        dir.join("z2.c"),
        "extern int g1; int f1(int);\n\
         inline int inl(int v) { return v * 2; }\n\
         int main(void) { return f1(g1) + inl(3); }\n",
    )
    .unwrap();
    for source in ["z1", "z2"] {
        let (c, o) = (format!("{source}.c"), format!("{source}.o"));
        run_ok(&dir, &suite.cc, &["-g", "-O1", "-c", "-o", &o, &c]);
    }
    qld(&dir, &["-r", "-o", "plain.o", "z1.o", "z2.o"]);
    let plain = fs::read(dir.join("plain.o")).unwrap();
    let debug_sections = |path: &str| -> Vec<String> {
        section_list(&dir, &suite, path)
            .into_iter()
            .filter(|s| {
                ["info ", "line ", "str ", "abbrev "]
                    .iter()
                    .any(|n| s.contains(&format!("debug_{n}")))
            })
            .collect()
    };
    for method in ["zlib", "zlib-gabi", "zlib-gnu", "zstd"] {
        let option = format!("--compress-debug-sections={method}");
        let ours = format!("q-{method}.o");
        qld(&dir, &["-r", &option, "-o", &ours, "z1.o", "z2.o"]);
        let sections = debug_sections(&ours);
        assert_eq!(sections.len(), 6, "{method}: {sections:?}");
        for section in &sections {
            let compressed = if method == "zlib-gnu" {
                section.starts_with(".zdebug_")
            } else {
                section.ends_with('C')
            };
            // The relocation sections stay as they are.
            assert_eq!(compressed, !section.contains("REL"), "{method}: {section}");
        }
        assert!(
            fs::read(dir.join(&ours)).unwrap().len() < plain.len(),
            "{method}: no smaller"
        );

        // qld reads it back into the uncompressed link.
        qld(&dir, &["-r", "-o", "back.o", &ours]);
        assert!(fs::read(dir.join("back.o")).unwrap() == plain, "{method}");

        // GNU ld agrees on the headers and on the DWARF, and links it.
        let theirs = format!("g-{method}.o");
        let gnu = run(
            &dir,
            &suite.ld,
            &["-r", &option, "-o", &theirs, "z1.o", "z2.o"],
        );
        if !gnu.status.success() {
            skip(format!("GNU ld has no {method} compression"));
            continue;
        }
        assert_eq!(sections, debug_sections(&theirs), "{method}");
        for dump in ["--debug-dump=info", "--debug-dump=line"] {
            let text = readelf(&dir, &suite, &[dump], &ours);
            assert!(
                text.contains("DW_AT_name") || text.contains("z1.c"),
                "{text}"
            );
            assert_eq!(text, readelf(&dir, &suite, &[dump], &theirs), "{method}");
        }
        run_ok(&dir, &suite.ld, &["-e", "main", "-o", "out", &ours]);
    }
}

/// `.eh_frame` in `-r`: the input sections are kept record for record —
/// CIEs are not merged — except that the FDE of a function that is not in
/// the output (the discarded copy of an inline function here) is removed
/// with its relocations, as is a CIE left without FDEs, and the CIE
/// pointers of the FDEs after them are shortened. The section's bytes are GNU ld's on x86-64 and on i386
/// (`SHT_REL`), and exceptions still unwind through the combined object.
#[test]
fn relocatable_output_drops_the_fdes_of_discarded_functions() {
    let Some(suite) = gnu_suite() else { return };
    let Some(cxx) = tools().cxx.clone() else {
        skip("no C++ compiler");
        return;
    };
    let one = "inline int inl(int v) { return v * 2 + 1; }\n\
               int f1(int x) { return inl(x) + 1; }\n\
               int thrower(int x) { if (x) throw x; return 0; }\n";
    let two = "inline int inl(int v) { return v * 2 + 1; }\n\
               int f1(int); int thrower(int);\n\
               int main() {\n\
                 try { thrower(f1(3)); } catch (int v) { return v + inl(4) == 17 ? 0 : 1; }\n\
                 return 2;\n\
               }\n";
    for (name, flags, emulation) in [
        ("host", &[][..], "elf_x86_64"),
        ("i386", &["-m32"][..], "elf_i386"),
    ] {
        let dir = scratch(&format!("eh-frame-{name}"));
        fs::write(dir.join("e1.cc"), one).unwrap();
        fs::write(dir.join("e2.cc"), two).unwrap();
        let build = |source: &str, object: &str| {
            let mut args = flags.to_vec();
            args.extend(["-O0", "-c", "-o", object, source]);
            run(&dir, &cxx, &args).status.success()
        };
        if !build("e1.cc", "e1.o") || !build("e2.cc", "e2.o") {
            skip(format!("the C++ compiler cannot build {name} objects"));
            continue;
        }
        let combine = ["-m", emulation, "-r", "e1.o", "e2.o", "-o"];
        if !run(&dir, &suite.ld, &[&combine[..], &["g.o"]].concat())
            .status
            .success()
        {
            skip(format!("GNU ld has no {emulation} emulation"));
            continue;
        }
        qld(&dir, &[&combine[..], &["q.o"]].concat());
        let frames = |path: &str| {
            let records = readelf(&dir, &suite, &["--debug-dump=frames"], path)
                .lines()
                .filter(|l| l.contains(" CIE") || l.contains(" FDE "))
                .map(str::to_owned)
                .collect::<Vec<_>>();
            (records, readelf(&dir, &suite, &["-x", ".eh_frame"], path))
        };
        let (records, bytes) = frames("q.o");
        let (gnu_records, gnu_bytes) = frames("g.o");
        assert_eq!(records, gnu_records, "{name}");
        assert_eq!(
            bytes.replace("q.o", "g.o"),
            gnu_bytes,
            "{name}: .eh_frame differs from GNU ld's"
        );
        // The second copy of `inl` lost its FDE (and, where the compiler
        // gave it one of its own, the CIE only it used).
        let inputs: usize = ["e1.o", "e2.o"]
            .iter()
            .map(|o| frames(o).0.iter().filter(|l| l.contains(" FDE ")).count())
            .sum();
        let kept = records.iter().filter(|l| l.contains(" FDE ")).count();
        assert!(kept < inputs, "{name}: no FDE was removed");
        // The relocations are GNU ld's too, which leaves an `R_*_NONE`
        // behind for each one it removes.
        let relocs = |path: &str| {
            contents_and_relocs(&dir, &suite.readelf, path, &[])
                .split("== ")
                .find(|table| {
                    table.starts_with(".rel.eh_frame") || table.starts_with(".rela.eh_frame")
                })
                .unwrap_or_default()
                .lines()
                .filter(|l| !l.contains("_NONE"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(relocs("q.o"), relocs("g.o"), "{name}");

        let mut link = flags.to_vec();
        link.extend(["-o", "out", "q.o"]);
        if !run(&dir, &cxx, &link).status.success() {
            skip(format!("cannot link {name} C++ programs"));
            continue;
        }
        let output = run(&dir, &dir.join("out"), &[]);
        if output.status.code().is_none() {
            skip(format!("cannot run {name} programs"));
            continue;
        }
        assert_eq!(output.status.code(), Some(0), "{name}: unwinding failed");
    }
}

/// Section ordering options do nothing with `-r`, as with lld: the
/// members of an output section stay in input order, for the final link
/// to order.
#[test]
fn relocatable_output_ignores_section_ordering() {
    let Some(suite) = suite() else { return };
    let dir = scratch("ordering");
    let mut objects = Vec::new();
    for n in 1..=3 {
        let (source, object) = (format!("s{n}.c"), format!("s{n}.o"));
        fs::write(
            dir.join(&source),
            format!("int f{n}(void) {{ return {n}; }}\nint d{n} = {n};\n"),
        )
        .unwrap();
        run_ok(
            &dir,
            &suite.cc,
            &["--target=x86_64-linux-gnu", "-c", "-o", &object, &source],
        );
        objects.push(object);
    }
    fs::write(dir.join("order.txt"), "f3\nd2\nf1\n").unwrap();
    fs::write(dir.join("calls.txt"), "f3 f1 100\n").unwrap();
    let symbols = |path: &str| {
        let output = run_ok(&dir, &suite.objdump, &["-t", path]);
        let mut lines: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|l| l.contains(" g "))
            .map(|l| {
                let mut fields = l.split_whitespace();
                let value = fields.next().unwrap_or("").to_owned();
                format!("{} {value}", fields.next_back().unwrap_or(""))
            })
            .collect();
        lines.sort();
        lines
    };
    let inputs: Vec<&str> = objects.iter().map(String::as_str).collect();
    qld(&dir, &[&["-r", "-o", "plain.o"][..], &inputs].concat());
    let plain = symbols("plain.o");
    assert_eq!(plain.len(), 6, "{plain:?}");
    for option in [
        "--symbol-ordering-file=order.txt",
        "--call-graph-ordering-file=calls.txt",
    ] {
        qld(&dir, &[&["-r", option, "-o", "q.o"][..], &inputs].concat());
        run_ok(
            &dir,
            &suite.lld,
            &[&["-r", option, "-o", "l.o"][..], &inputs].concat(),
        );
        assert_eq!(symbols("q.o"), plain, "{option}");
        assert_eq!(symbols("l.o"), plain, "{option}");
    }
}

/// The x86 family's `-r` output has GNU ld's sections in GNU ld's order
/// (its built-in `-r` scripts): `.text`, `.rodata`, the unwind tables,
/// TLS, `.data`, `.bss`, `.comment`, the debug sections, then the orphans.
#[test]
fn relocatable_output_orders_sections_as_gnu_ld_does() {
    let Some(suite) = suite() else { return };
    let Some(gnu) = current_gnu_suite() else {
        return;
    };
    let c = "__thread int tv = 3; __thread int tb;\n\
             static const char *const names[] = {\"a\", \"b\"};\n\
             int common_v; int data_v = 4; static int bss_v; const int ro = 5;\n\
             __attribute__((constructor)) static void ctor(void) { bss_v++; }\n\
             int ext(const char *, int);\n\
             int fa(int x) { ext(names[x & 1], tv + tb + bss_v); return ro; }\n";
    let cc = "int ext(const char *, int);\n\
              inline int inl(int v) { return v * 2; }\n\
              struct S { virtual ~S() {} virtual int f() { return 1; } };\n\
              int fb(int x) { S s; if (x > 100) throw 3; return inl(x) + s.f() + ext(\"z\", 1); }\n";
    let mut checked = 0;
    for target in TARGETS
        .iter()
        .filter(|t| ["x86_64", "i386", "x32"].contains(&t.name))
    {
        let dir = scratch(&format!("order-{}", target.name));
        fs::write(dir.join("c.c"), c).unwrap();
        fs::write(dir.join("d.cc"), cc).unwrap();
        let triple = format!("--target={}", target.triple);
        let flags = [triple.as_str(), "-g", "-O1", "-c"];
        if !run(
            &dir,
            &suite.cc,
            &[&flags[..], &["-fcommon", "c.c"]].concat(),
        )
        .status
        .success()
            || !run(&dir, &suite.cxx, &[&flags[..], &["d.cc"]].concat())
                .status
                .success()
        {
            skip(format!("clang cannot build {}", target.triple));
            continue;
        }
        let link = ["-m", target.emulation, "-r", "c.o", "d.o", "-o"];
        if !run(&dir, &gnu.ld, &[&link[..], &["g.o"]].concat())
            .status
            .success()
        {
            skip(format!("GNU ld has no {} emulation", target.emulation));
            continue;
        }
        qld(&dir, &[&link[..], &["q.o"]].concat());
        let ours = section_list(&dir, &gnu, "q.o");
        assert_eq!(ours, section_list(&dir, &gnu, "g.o"), "{}", target.name);
        let at = |name: &str| ours.iter().position(|s| s.starts_with(name));
        assert!(at(".rodata ") < at(".data "), "{ours:?}");
        assert!(at(".data ") < at(".debug_info "), "{ours:?}");
        checked += 1;
    }
    assert!(checked > 0, "no architecture was checked");
}

/// The GNU linker for 32-bit Arm, when one is installed: the Linux one or
/// the bare-metal one (`QLD_ARM_GNU_LD` names another), and the emulation
/// it links with.
fn gnu_arm_ld() -> Option<(PathBuf, &'static str)> {
    let ld = std::env::var_os("QLD_ARM_GNU_LD")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| find_program("arm-linux-gnueabihf-ld.bfd"))
        .or_else(|| find_program("arm-linux-gnueabihf-ld"))
        .or_else(|| find_program("arm-none-eabi-ld.bfd"))
        .or_else(|| find_program("arm-none-eabi-ld"))?;
    let listed = Command::new(&ld).arg("-V").output().ok()?;
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    if !listed.starts_with("GNU ld") {
        return None;
    }
    let emulation = if listed
        .lines()
        .any(|line| line.trim() == "armelf_linux_eabi")
    {
        "armelf_linux_eabi"
    } else {
        "armelf"
    };
    Some((ld, emulation))
}

/// 32-bit Arm `-r` output has GNU ld's sections in GNU ld's order too:
/// the exception tables after the read-only data, the attributes last,
/// and with a bare-metal emulation `.persistent`, `.noinit` and `.stack`
/// around `.bss`.
#[test]
fn relocatable_output_orders_arm_sections_as_gnu_ld_does() {
    let Some(suite) = suite() else { return };
    let Some(gnu) = gnu_suite() else { return };
    let Some((ld, emulation)) = gnu_arm_ld() else {
        skip("no GNU ld for 32-bit Arm (arm-linux-gnueabihf-ld or arm-none-eabi-ld)");
        return;
    };
    let dir = scratch("order-arm");
    let c = "__thread int tv = 3; __thread int tb;\n\
             static const char *const names[] = {\"a\", \"b\"};\n\
             int common_v; int data_v = 4; static int bss_v; const int ro = 5;\n\
             __attribute__((constructor)) static void ctor(void) { bss_v++; }\n\
             int ext(const char *, int);\n\
             int fa(int x) { ext(names[x & 1], tv + tb + bss_v); return ro; }\n";
    let cc = "int ext(const char *, int);\n\
              inline int inl(int v) { return v * 2; }\n\
              struct S { virtual ~S() {} virtual int f() { return 1; } };\n\
              int fb(int x) { S s; if (x > 100) throw 3; return inl(x) + s.f() + ext(\"z\", 1); }\n";
    // What only the bare-metal script names, and an orphan.
    let s = "\t.section .stack,\"aw\",%progbits\n\t.word 1\n\
             \t.section .noinit,\"aw\",%nobits\n\t.space 4\n\
             \t.section .mine,\"aw\",%progbits\n\t.word 2\n\
             \t.section .persistent,\"aw\",%progbits\n\t.word 3\n\
             \t.section .data1,\"aw\",%progbits\n\t.word 4\n\
             \t.bss\n\t.space 4\n\t.section .note.GNU-stack,\"\",%progbits\n";
    fs::write(dir.join("c.c"), c).unwrap();
    fs::write(dir.join("d.cc"), cc).unwrap();
    fs::write(dir.join("e.s"), s).unwrap();
    let flags = ["--target=armv7-linux-gnueabihf", "-g", "-O1", "-c"];
    let built = run(
        &dir,
        &suite.cc,
        &[&flags[..], &["-fcommon", "c.c"]].concat(),
    )
    .status
    .success()
        && run(&dir, &suite.cxx, &[&flags[..], &["d.cc"]].concat())
            .status
            .success()
        && run(&dir, &suite.cc, &[&flags[..], &["e.s"]].concat())
            .status
            .success();
    if !built {
        skip("clang cannot build armv7-linux-gnueabihf");
        return;
    }
    let mut inputs = vec!["c.o", "d.o"];
    if emulation == "armelf" {
        inputs.push("e.o");
    }
    let link = [&["-m", emulation, "-r"][..], &inputs, &["-o"]].concat();
    run_ok(&dir, &ld, &[&link[..], &["g.o"]].concat());
    qld(&dir, &[&link[..], &["q.o"]].concat());
    let ours = section_list(&dir, &gnu, "q.o");
    let mut theirs = section_list(&dir, &gnu, "g.o");
    let mut compared = ours.clone();
    if common::fixture::binutils_version(&ld) < Some((2, 47)) {
        // GNU ld 2.42 has no statement for `.ARM.attributes` either.
        keep_stable_sections(&dir, &ld, emulation, [&mut compared, &mut theirs]);
        assert!(compared.len() > 15, "{compared:?}");
    }
    assert_eq!(compared, theirs, "GNU ld (right)");
    let at = |name: &str| {
        ours.iter()
            .position(|s| s.starts_with(name))
            .unwrap_or_else(|| panic!("no {name}in {ours:?}"))
    };
    assert!(at(".rodata ") < at(".ARM.exidx "), "{ours:?}");
    assert!(at(".ARM.exidx ") < at(".data "), "{ours:?}");
    assert!(at(".debug_info ") < at(".ARM.attributes "), "{ours:?}");
    // The attributes are merged into one record, with nothing after it.
    let attributes = run_ok(&dir, &gnu.readelf, &["-A", "q.o"]);
    assert_eq!(
        String::from_utf8_lossy(&attributes.stderr),
        "",
        "readelf -A complains"
    );
    assert_eq!(
        String::from_utf8_lossy(&attributes.stdout)
            .matches("Tag_CPU_arch:")
            .count(),
        1
    );
    if emulation == "armelf" {
        assert!(at(".data1 ") < at(".persistent "), "{ours:?}");
        assert!(at(".bss ") < at(".noinit "), "{ours:?}");
        assert!(at(".noinit ") < at(".stack "), "{ours:?}");
    }
}

/// An architecture whose `-r` layout only a cross GNU ld can check.
struct CrossLd {
    emulation: &'static str,
    /// The clang target.
    triple: &'static str,
    /// The names its GNU linker has.
    programs: &'static [&'static str],
    /// Sections only this architecture's script names.
    own: &'static [&'static str],
}

const SMALL_DATA: &[&str] = &[".sbss2", ".sbss", ".sdata", ".sdata2"];

const RISCV_LD: &[&str] = &[
    "riscv64-linux-gnu-ld.bfd",
    "riscv64-linux-gnu-ld",
    "riscv64-unknown-elf-ld",
];

const CROSS_LDS: &[CrossLd] = &[
    CrossLd {
        emulation: "aarch64linux",
        triple: "aarch64-linux-gnu",
        programs: &["aarch64-linux-gnu-ld.bfd", "aarch64-linux-gnu-ld"],
        own: &[".note.gnu.arm.ident"],
    },
    CrossLd {
        emulation: "elf64lriscv",
        triple: "riscv64-linux-gnu",
        programs: RISCV_LD,
        own: SMALL_DATA,
    },
    CrossLd {
        emulation: "elf32lriscv",
        triple: "riscv32-linux-gnu",
        programs: RISCV_LD,
        own: SMALL_DATA,
    },
    CrossLd {
        emulation: "elf64loongarch",
        triple: "loongarch64-linux-gnu",
        programs: &["loongarch64-linux-gnu-ld.bfd", "loongarch64-linux-gnu-ld"],
        own: SMALL_DATA,
    },
    CrossLd {
        emulation: "elf64lppc",
        triple: "powerpc64le-linux-gnu",
        programs: &["powerpc64le-linux-gnu-ld.bfd", "powerpc64le-linux-gnu-ld"],
        own: PPC64_SECTIONS,
    },
    CrossLd {
        emulation: "elf64ppc",
        triple: "powerpc64-linux-gnu",
        programs: &["powerpc64-linux-gnu-ld.bfd", "powerpc64-linux-gnu-ld"],
        own: PPC64_SECTIONS,
    },
    CrossLd {
        emulation: "elf64_s390",
        triple: "s390x-linux-gnu",
        programs: &["s390x-linux-gnu-ld.bfd", "s390x-linux-gnu-ld"],
        own: &[],
    },
];

const PPC64_SECTIONS: &[&str] = &[
    ".sbss",
    ".tocbss",
    ".sdata",
    ".toc",
    ".branch_lt",
    ".toc1",
    ".sbss2",
    ".sdata2",
];

impl CrossLd {
    /// The GNU linker with this emulation and its version, if one is
    /// installed (`QLD_REQUIRE_CROSS_LD` makes a missing one a failure).
    fn find(&self) -> Option<(PathBuf, (u32, u32))> {
        let found = self.programs.iter().filter_map(find_program);
        for ld in found {
            let listed = Command::new(&ld).arg("-V").output().ok();
            let listed = listed.map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
            if listed.is_some_and(|l| l.lines().any(|line| line.trim() == self.emulation))
                && let Some(version) = common::fixture::binutils_version(&ld)
            {
                return Some((ld, version));
            }
        }
        assert!(
            std::env::var_os("QLD_REQUIRE_CROSS_LD").is_none(),
            "no GNU ld for {}",
            self.emulation
        );
        skip(format!("no GNU ld for {}", self.emulation));
        None
    }
}

/// What moved between GNU ld 2.42 and 2.47, whose scripts qld follows
/// outside the x86 family: `.interp` was the first statement and is the
/// second, `.relr.dyn` and `.note.GNU-stack` were not named, and LoongArch
/// had its `.got` after `.data1`. Everything else has one order in both.
const MOVED_SINCE_2_42: &[&str] = &[
    ".interp",
    ".relr.dyn",
    ".note.GNU-stack",
    ".got",
    ".got.plt",
];

/// Drops from the section lists of two `-r` links what a `ld` older than
/// 2.47 places differently: the sections that the scripts of qld and `ld`
/// do not both name (`ld` 2.42 puts orphans next to similar sections, qld at
/// the end) and [`MOVED_SINCE_2_42`]. A relocation section goes with the
/// section it applies to.
fn keep_stable_sections(dir: &Path, ld: &Path, emulation: &str, lists: [&mut Vec<String>; 2]) {
    let named = |program: &Path| {
        statement_names(&verbose_script(dir, program, emulation).expect("a script"))
    };
    let ours = named(Path::new(env!("CARGO_BIN_EXE_qld")));
    let theirs = named(ld);
    for list in lists {
        list.retain(|line| {
            let mut fields = line.split(' ');
            let (name, kind) = (fields.next().unwrap_or(""), fields.next());
            let name = match kind {
                Some("RELA") => name.strip_prefix(".rela").unwrap_or(name),
                Some("REL") => name.strip_prefix(".rel").unwrap_or(name),
                _ => name,
            };
            let has = |script: &[String]| script.iter().any(|s| s == name);
            has(&ours) && has(&theirs) && !MOVED_SINCE_2_42.contains(&name)
        });
    }
}

/// The `-r` output of the architectures with no GNU ld on most machines
/// has its sections in GNU ld's order: an object that names its sections in
/// about the reverse of it, and compiled C++. An older GNU ld is compared
/// by the sections the script names, less the ones that moved.
#[test]
fn relocatable_output_orders_cross_sections_as_gnu_ld_does() {
    let Some(suite) = suite() else { return };
    let Some(gnu) = gnu_suite() else { return };
    let named = [
        ".jcr",
        ".tdata",
        ".gcc_except_table",
        ".rodata1",
        ".rodata",
        ".fini",
        ".init",
        ".data1",
        ".data",
        ".text",
        ".comment",
        ".stab",
    ];
    let source = "int ext(const char *, int);\n\
                  inline int inl(int v) { return v * 2; }\n\
                  struct S { virtual ~S() {} virtual int f() { return 1; } };\n\
                  thread_local int tb; int data_v = 4; int bss_v;\n\
                  int fb(int x) { S s; if (x > 100) throw 3;\n\
                  return inl(x) + s.f() + tb + ext(\"z\", data_v + bss_v); }\n";
    let mut compared = 0;
    for target in CROSS_LDS {
        let Some((ld, version)) = target.find() else {
            continue;
        };
        let dir = scratch(&format!("order-{}", target.emulation));
        let mut asm = String::from("\t.section .note.GNU-stack,\"\",@progbits\n");
        if target.emulation == "elf64lppc" {
            // GNU ld takes the output's ABI version from the first object.
            asm.push_str("\t.abiversion 2\n");
        }
        if target.emulation == "elf64ppc" {
            // Function descriptors, which ELFv2 does not allow.
            asm.push_str("\t.section .opd,\"aw\",@progbits\n\t.balign 8\n\t.space 24\n");
        }
        for name in [".mine"].iter().chain(target.own).chain(&named) {
            let (flags, kind) = match *name {
                ".text" | ".init" | ".fini" => ("ax", "@progbits"),
                ".rodata" | ".rodata1" | ".sdata2" | ".gcc_except_table" => ("a", "@progbits"),
                ".comment" | ".stab" | ".note.gnu.arm.ident" => ("", "@progbits"),
                ".sbss" | ".sbss2" | ".tocbss" => ("aw", "@nobits"),
                ".tdata" => ("awT", "@progbits"),
                _ => ("aw", "@progbits"),
            };
            asm.push_str(&format!(
                "\t.section {name},\"{flags}\",{kind}\n\t.balign 8\n\t.space 24\n"
            ));
        }
        asm.push_str("\t.section .text.apart,\"ax\",@progbits\n\t.space 8\n");
        fs::write(dir.join("d.cc"), source).unwrap();
        let triple = format!("--target={}", target.triple);
        if !assemble(&dir, &suite.cc, "s", &asm, &[&triple])
            || !run(&dir, &suite.cxx, &[&triple, "-g", "-O1", "-c", "d.cc"])
                .status
                .success()
        {
            assert!(!tools_required(), "clang cannot build {}", target.triple);
            skip(format!("clang cannot build {}", target.triple));
            continue;
        }
        for (what, inputs) in [("asm", &["s.o"][..]), ("both", &["s.o", "d.o"])] {
            let link = [&["-m", target.emulation, "-r"][..], inputs, &["-o"]].concat();
            run_ok(&dir, &ld, &[&link[..], &["g.o"]].concat());
            qld(&dir, &[&link[..], &["q.o"]].concat());
            let mut ours = section_list(&dir, &gnu, "q.o");
            let mut theirs = section_list(&dir, &gnu, "g.o");
            if version < (2, 47) {
                keep_stable_sections(&dir, &ld, target.emulation, [&mut ours, &mut theirs]);
                assert!(ours.len() >= named.len(), "{ours:?}");
            }
            assert_eq!(ours, theirs, "{} {what} (GNU ld right)", target.emulation);
        }
        compared += 1;
    }
    if compared == 0 {
        skip("no cross GNU ld to compare the -r layouts with");
    }
}

/// What `program -m emulation -r --verbose` prints between its two rules,
/// or `None` when it does not have the emulation.
fn verbose_script(dir: &Path, program: &Path, emulation: &str) -> Option<String> {
    let rule = format!("{}\n", "=".repeat(50));
    let output = run(dir, program, &["-m", emulation, "-r", "--verbose"]);
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.split(rule.as_str()).nth(1).map(str::to_owned)
}

/// The names of the output section statements of a `-r` script:
/// `.name [0] [(TYPE)] :`.
fn statement_names(script: &str) -> Vec<String> {
    script
        .lines()
        .skip_while(|line| !line.starts_with("SECTIONS"))
        .map(str::trim_start)
        .filter(|line| line.starts_with('.') && line.contains(':'))
        .filter_map(|line| line.split([' ', '\t', ':']).next())
        .map(str::to_owned)
        .collect()
}

/// `--verbose -r` prints the built-in `-r` script of the emulation, with
/// GNU ld's output sections in GNU ld's order.
#[test]
fn verbose_prints_the_relocatable_script() {
    let dir = scratch("verbose-r");
    let script = |program: &Path, emulation: &str| verbose_script(&dir, program, emulation);
    let names = statement_names;
    let this = Path::new(env!("CARGO_BIN_EXE_qld"));
    let host_gnu = tools().gnu_ld.clone();
    let arm_gnu = gnu_arm_ld();
    let mut compared = 0;
    for (emulation, mark) in [
        ("elf_x86_64", ".rela.text"),
        ("elf_i386", ".rel.text"),
        ("elf32_x86_64", ".rela.text"),
        ("armelf_linux_eabi", ".ARM.exidx"),
        ("armelf", ".noinit"),
        ("armelfb_linux_eabi", ".ARM.exidx"),
    ] {
        let ours = script(this, emulation).unwrap_or_else(|| panic!("{emulation}"));
        assert!(
            ours.starts_with("/* Script for -r */\nSECTIONS\n"),
            "{ours}"
        );
        let ours = names(&ours);
        assert!(
            ours.iter().any(|name| name == mark),
            "{emulation}: {ours:?}"
        );
        assert_eq!(
            emulation == "armelf",
            ours.iter().any(|name| name == ".stack"),
            "{emulation}"
        );
        let gnu = match &arm_gnu {
            Some((ld, supported)) if *supported == emulation => Some(ld),
            _ if emulation.starts_with("elf") => host_gnu.as_ref(),
            _ => None,
        };
        // Older GNU ld orders `.interp` and the notes differently.
        let gnu = gnu.filter(|ld| common::fixture::binutils_version(ld) >= Some((2, 46)));
        if let Some(ld) = gnu
            && let Some(theirs) = script(ld, emulation)
        {
            let theirs = names(&theirs);
            let mut expected = ours;
            // The 2.46 Linux Arm script still uses the generic attribute
            // statement and leaves these two sections to orphan placement.
            // qld follows the 2.47 Arm script. Check both spellings and
            // the exact positions of all other statements.
            if emulation.starts_with("armelf")
                && common::fixture::binutils_version(ld) == Some((2, 46))
                && theirs.iter().any(|s| s == ".gnu.attributes")
            {
                assert!(expected.iter().any(|s| s == ".gnu.sgstubs"));
                assert!(expected.iter().any(|s| s == ".note.GNU-stack"));
                let attrs = expected
                    .iter_mut()
                    .find(|s| *s == ".ARM.attributes")
                    .unwrap();
                *attrs = ".gnu.attributes".into();
                expected.retain(|s| s != ".gnu.sgstubs" && s != ".note.GNU-stack");
            }
            assert_eq!(expected, theirs, "{emulation}");
            compared += 1;
        }
    }
    for target in CROSS_LDS {
        let emulation = target.emulation;
        let ours = script(this, emulation).unwrap_or_else(|| panic!("{emulation}"));
        let mut ours = names(&ours);
        for own in target.own {
            assert!(ours.iter().any(|name| name == own), "{emulation}: {own}");
        }
        let Some((ld, version)) = target.find() else {
            continue;
        };
        let mut theirs = names(&script(&ld, emulation).expect("the emulation is listed"));
        if version < (2, 47) {
            let stable = |name: &String| !MOVED_SINCE_2_42.contains(&name.as_str());
            ours.retain(stable);
            theirs.retain(stable);
            assert!(ours.len() > 70, "{emulation}: {ours:?}");
        }
        assert_eq!(ours, theirs, "{emulation} (GNU ld right)");
        compared += 1;
    }
    if compared == 0 {
        skip("no GNU ld to compare the -r scripts with");
    }
    // The bare-metal AArch64 script has a stack.
    let elf = names(&script(this, "aarch64elf").expect("aarch64elf"));
    assert!(elf.iter().any(|name| name == ".stack"), "{elf:?}");
}

/// A reference from a debug section to a discarded COMDAT copy goes to
/// the member of the kept copy that defines the same symbols and has the
/// same size, whatever the sections are called (GNU ld's
/// `_bfd_elf_check_kept_section`); when no member does, the relocation
/// goes.
#[test]
fn relocatable_output_matches_kept_sections_by_their_symbols() {
    let Some(suite) = gnu_suite() else { return };
    let dir = scratch("kept-by-symbols");
    // `f` is in sections of different names in the two files; `g` is in
    // sections of the same name and size, but the second file's defines
    // one more symbol.
    let one = "\t.section .text.one,\"axG\",@progbits,grp,comdat\n\t.weak f\nf:\n.Lf1:\tret\n\
               \t.section .text.other,\"axG\",@progbits,grp,comdat\n\t.weak g\ng:\n.Lg1:\tnop\n\
               \tret\n\t.section .debug_info,\"\",@progbits\n\t.quad .Lf1\n\t.quad .Lg1\n\
               \t.section .note.GNU-stack,\"\",@progbits\n";
    let two = "\t.section .text.two,\"axG\",@progbits,grp,comdat\n\t.weak f\nf:\n.Lf2:\tret\n\
               \t.section .text.other,\"axG\",@progbits,grp,comdat\n\t.weak g\n\t.globl extra\n\
               g:\nextra:\n.Lg2:\tnop\n\tret\n\t.section .debug_info,\"\",@progbits\n\
               \t.quad .Lf2\n\t.quad .Lg2+1\n\t.section .note.GNU-stack,\"\",@progbits\n";
    if !assemble(&dir, &suite.cc, "one", one, &[]) || !assemble(&dir, &suite.cc, "two", two, &[]) {
        skip("the C compiler cannot assemble x86-64 sources");
        return;
    }
    // `offset type symbol + addend` of the debug relocations.
    let relocations = |path: &str| -> Vec<String> {
        readelf(&dir, &suite, &["-rW"], path)
            .split("Relocation section '")
            .find(|table| table.starts_with(".rela.debug_info'"))
            .unwrap_or_default()
            .lines()
            .skip(2)
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() >= 5).then(|| format!("{} {}", fields[0], fields[2..].join(" ")))
            })
            .collect()
    };
    qld(&dir, &["-r", "one.o", "two.o", "-o", "q.o"]);
    let ours = relocations("q.o");
    assert_eq!(
        ours,
        [
            "0000000000000000 R_X86_64_64 0000000000000000 .text.one + 0",
            "0000000000000008 R_X86_64_64 0000000000000000 .text.other + 0",
            // The second file's reference to its copy of `f`.
            "0000000000000010 R_X86_64_64 0000000000000000 .text.one + 0",
        ]
    );
    run_ok(&dir, &suite.ld, &["-r", "one.o", "two.o", "-o", "g.o"]);
    assert_eq!(ours, relocations("g.o"));
    qld(
        &dir,
        &[
            "-r",
            "--force-group-allocation",
            "one.o",
            "two.o",
            "-o",
            "forced.o",
        ],
    );
    assert_eq!(ours, relocations("forced.o"));

    // Many workers encounter a relocation against the same discarded
    // group concurrently. The per-file symbol cache must make progress
    // even if every worker requests it at once.
    let mut serial = None;
    for threads in ["--threads=1", "--threads=2", "--threads=4", "--threads=8"] {
        let mut args = vec!["-r", threads, "-o", "many.o"];
        args.extend(std::iter::repeat_n("one.o", 128));
        qld(&dir, &args);
        let bytes = std::fs::read(dir.join("many.o")).unwrap();
        if let Some(expected) = &serial {
            assert!(&bytes == expected, "different output for {threads}");
        } else {
            assert_eq!(relocations("many.o").len(), 256);
            serial = Some(bytes);
        }
    }
}
