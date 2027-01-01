//! Focused integration tests for the ELF link driver.
//!
//! Inputs are assembled with the system `as` or compiled with `cc -c`, linked
//! with the `qld` binary under test, run, and inspected with `readelf`. A
//! test prints `SKIPPED:` and passes when a tool it needs is missing.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use qld::args::{InputAttrs, InputKind, LinkOptions, OutputKind};
use qld::diag::Collect;

/// A fresh, empty directory for one test.
fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("elf-link-tests", name)
}

/// Finds `name` in `PATH`.
fn tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// Whether the host can run x86-64 Linux executables.
fn host_ok() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

macro_rules! require {
    ($($name:literal),*) => {
        if !host_ok() {
            println!("SKIPPED: host is not x86-64 Linux");
            return;
        }
        $(
            if tool($name).is_none() {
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
    run(dir, env!("CARGO_BIN_EXE_qld"), args)
}

fn qld_ok(dir: &Path, args: &[&str]) -> String {
    let output = qld(dir, args);
    assert!(
        output.status.success(),
        "qld {} failed:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assemble(dir: &Path, name: &str, source: &str) {
    let path = dir.join(format!("{name}.s"));
    fs::write(&path, source).unwrap();
    run_ok(
        dir,
        "as",
        &["--64", "-o", &format!("{name}.o"), &format!("{name}.s")],
    );
}

fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) {
    fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let mut args = vec!["-c", "-O2", "-fno-pie"];
    args.extend_from_slice(flags);
    let src = format!("{name}.c");
    let obj = format!("{name}.o");
    args.extend_from_slice(&[src.as_str(), "-o", obj.as_str()]);
    run_ok(dir, "cc", &args);
}

fn readelf(dir: &Path, args: &[&str]) -> String {
    let mut all = vec!["-W"];
    all.extend_from_slice(args);
    run_ok(dir, "readelf", &all)
}

/// Exit code of running `./out` in `dir`.
fn exit_code(dir: &Path, binary: &str) -> i32 {
    Command::new(dir.join(binary))
        .current_dir(dir)
        .status()
        .unwrap()
        .code()
        .unwrap_or(-1)
}

const EXIT_42: &str = "
    .globl _start
    .text
_start:
    mov $60, %eax
    mov $42, %edi
    syscall
";

#[test]
fn minimal_executable_runs_and_is_well_formed() {
    require!("as", "readelf");
    let dir = scratch("minimal");
    assemble(&dir, "start", EXIT_42);
    qld_ok(&dir, &["-o", "out", "start.o"]);
    assert_eq!(exit_code(&dir, "out"), 42);
    let headers = readelf(&dir, &["-h", "-l", "-s", "out"]);
    assert!(headers.contains("EXEC (Executable file)"), "{headers}");
    assert!(headers.contains("GNU_STACK"), "{headers}");
    assert!(!headers.contains("INTERP"), "{headers}");
    let entry = headers
        .lines()
        .find(|l| l.contains("Entry point address:"))
        .and_then(|l| l.split_whitespace().last())
        .map(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).unwrap())
        .unwrap();
    let start = headers
        .lines()
        .find(|l| l.ends_with(" _start"))
        .and_then(|l| l.split_whitespace().nth(1))
        .map(|v| u64::from_str_radix(v, 16).unwrap())
        .unwrap();
    assert_eq!(entry, start);
    assert!(entry >= 0x401000, "text starts on its own page: {entry:#x}");
}

#[test]
fn undefined_symbols_are_reported_with_locations() {
    require!("as");
    let dir = scratch("undefined");
    assemble(
        &dir,
        "main",
        "
    .globl _start
    .text
_start:
    nop
    call missing_function_qld
    call missing_function_qld
    ret
",
    );
    let output = qld(&dir, &["-o", "out", "main.o"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error: undefined symbol: missing_function_qld"),
        "{stderr}"
    );
    assert!(
        stderr.contains(">>> referenced by main.o:(.text+0x2)"),
        "{stderr}"
    );
    assert!(
        stderr.contains(">>> referenced by main.o:(.text+0x7)"),
        "{stderr}"
    );
    assert!(!dir.join("out").exists(), "no output after errors");
}

#[test]
fn weak_undefined_symbols_resolve_to_zero() {
    require!("as");
    let dir = scratch("weak-undefined");
    assemble(
        &dir,
        "main",
        "
    .weak optional_qld
    .globl _start
    .text
_start:
    lea optional_qld(%rip), %rdi
    xor %eax, %eax
    test %rdi, %rdi
    setne %al
    mov %eax, %edi
    mov $60, %eax
    syscall
",
    );
    qld_ok(&dir, &["-o", "out", "main.o"]);
    assert_eq!(exit_code(&dir, "out"), 0);
}

/// `-z dynamic-undefined-weak` and `-z nodynamic-undefined-weak` decide
/// which undefined weak symbols the dynamic linker gets to see, as in GNU
/// ld's x86 emulations.
#[test]
fn undefined_weak_options_choose_the_dynamic_symbols() {
    require!("as", "readelf");
    let dir = scratch("undefined-weak-options");
    // A reference of every kind; `pc` cannot be used in a shared object.
    let source = "
    .weak word, got, plt, pc
    .globl _start
    .text
_start:
    call plt@PLT
    mov got@GOTPCREL(%rip), %rax
    .ifdef DIRECT
    lea pc(%rip), %rax
    .endif
    .data
    .quad word
";
    assemble(&dir, "shared", source);
    assemble(&dir, "program", &format!("    .set DIRECT, 1\n{source}"));
    assemble(&dir, "lib", "    .globl defined\ndefined:\n    ret\n");
    qld_ok(&dir, &["-shared", "-o", "lib.so", "lib.o"]);

    // The names in `.dynsym`, and the type and name of every relocation
    // against one (GNU ld leaves `R_X86_64_NONE` slots behind).
    let weak = |file: &str| -> (Vec<String>, Vec<String>) {
        let mut names: Vec<String> = readelf(&dir, &["--dyn-syms", file])
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|words| words.get(4) == Some(&"WEAK"))
            .map(|words| words[7].to_owned())
            .collect();
        names.sort_unstable();
        let mut relocs: Vec<String> = readelf(&dir, &["-r", file])
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|words| words.len() > 4 && words[2].starts_with("R_X86_64_"))
            .map(|words| format!("{} {}", words[2], words[4]))
            .collect();
        relocs.sort_unstable();
        (names, relocs)
    };
    let shared: &[&str] = &["-shared", "shared.o"];
    let program: &[&str] = &["-dynamic-linker", "/ld.so", "program.o", "lib.so"];
    let isolated: &[&str] = &["--no-dynamic-linker", "program.o", "lib.so"];
    let pie: &[&str] = &["-pie", "-dynamic-linker", "/ld.so", "shared.o", "lib.so"];
    let slots: &[&str] = &["R_X86_64_GLOB_DAT got", "R_X86_64_JUMP_SLOT plt"];
    let all: &[&str] = &[
        "R_X86_64_64 word",
        "R_X86_64_GLOB_DAT got",
        "R_X86_64_JUMP_SLOT plt",
    ];
    let no: &[&str] = &["-z", "nodynamic-undefined-weak"];
    let yes: &[&str] = &["-z", "dynamic-undefined-weak"];
    type Case<'a> = (&'a [&'a str], &'a [&'a str], &'a [&'a str], &'a [&'a str]);
    let cases: [Case<'_>; 12] = [
        (shared, &[], &["got", "plt", "word"], all),
        (shared, no, &[], &[]),
        (shared, yes, &["got", "plt", "word"], all),
        (program, &[], &["got", "plt"], slots),
        (program, no, &[], &[]),
        (program, yes, &["got", "pc", "plt", "word"], slots),
        (pie, &[], &["got", "plt"], slots),
        (pie, no, &[], &[]),
        (pie, yes, &["got", "plt", "word"], slots),
        // Without a dynamic linker there is nobody to bind them.
        (isolated, &[], &[], &[]),
        (isolated, no, &[], &[]),
        (isolated, yes, &[], &[]),
    ];
    let gnu = tool("ld.bfd");
    for (link, option, names, relocs) in cases {
        let args = [link, option, &["-o", "out"]].concat();
        let warning = qld_ok(&dir, &args);
        let ignored = link == isolated && option == yes;
        assert_eq!(
            warning.contains("warning: -z dynamic-undefined-weak ignored"),
            ignored,
            "{args:?}: {warning}"
        );
        let expected = (
            names.iter().map(|&s| s.to_owned()).collect::<Vec<_>>(),
            relocs.iter().map(|&s| s.to_owned()).collect::<Vec<_>>(),
        );
        assert_eq!(weak("out"), expected, "qld {args:?}");
        if gnu.is_some() {
            let args = [link, option, &["-o", "gnu"]].concat();
            run_ok(&dir, "ld.bfd", &args);
            assert_eq!(weak("gnu"), expected, "ld.bfd {args:?}");
        }
    }
}

/// Which targets have `-z nodynamic-undefined-weak`: GNU ld's x86 and
/// PowerPC emulations. The others warn and keep the relocation.
#[test]
fn undefined_weak_options_depend_on_the_target() {
    let (Some(clang), Some(_)) = (tool("clang"), tool("readelf")) else {
        println!("SKIPPED: clang or readelf not found");
        return;
    };
    let dir = scratch("undefined-weak-targets");
    fs::write(
        dir.join("w.s"),
        "    .weak optional\n    .data\n    .balign 8\n    .dc.a optional\n",
    )
    .unwrap();
    let mut linked = 0;
    for (target, emulation, honored) in [
        ("x86_64-linux-gnu", "elf_x86_64", true),
        ("i386-linux-gnu", "elf_i386", true),
        ("powerpc64le-linux-gnu", "elf64lppc", true),
        ("powerpc64-linux-gnu", "elf64ppc", true),
        ("aarch64-linux-gnu", "aarch64linux", false),
        ("arm-linux-gnueabihf", "armelf_linux_eabi", false),
        ("riscv64-linux-gnu", "elf64lriscv", false),
        ("s390x-linux-gnu", "elf64_s390", false),
        ("loongarch64-linux-gnu", "elf64loongarch", false),
        ("m68k-linux-gnu", "m68kelf", false),
    ] {
        let compiled = Command::new(&clang)
            .args([&format!("--target={target}"), "-c", "w.s", "-o", "w.o"])
            .current_dir(&dir)
            .output()
            .unwrap();
        if !compiled.status.success() {
            println!("SKIPPED: clang cannot assemble for {target}");
            continue;
        }
        linked += 1;
        let args = [
            "-m",
            emulation,
            "-shared",
            "-z",
            "nodynamic-undefined-weak",
            "w.o",
            "-o",
            "out",
        ];
        let check = |linker: &str| {
            let output = run(&dir, linker, &args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{linker} {target}: {stderr}");
            let relocs = readelf(&dir, &["-r", "out"]);
            assert_eq!(!relocs.contains("optional"), honored, "{linker} {target}");
            assert_eq!(
                !stderr.contains("-z nodynamic-undefined-weak ignored"),
                honored,
                "{linker} {target}: {stderr}"
            );
        };
        check(env!("CARGO_BIN_EXE_qld"));
        let gnu = format!("{target}-ld.bfd");
        if tool(&gnu).is_some() {
            check(&gnu);
        }
    }
    assert!(linked > 0);
}

/// `extern int errno;` against the C library's thread-local `errno`, and the
/// other ways a reference and a definition can disagree on `STT_TLS`: errors
/// in GNU ld, which configure scripts (ncurses's, for one) probe for.
#[test]
fn thread_local_mismatches_are_errors() {
    require!("as", "ar");
    let dir = scratch("tls-mismatch");
    let tls = "
    .globl var
    .section .tbss,\"awT\",@nobits
    .type var, @object
    .size var, 4
var:
    .zero 4
";
    assemble(&dir, "tls", tls);
    assemble(&dir, "data", &tls.replace(".tbss,\"awT\"", ".bss,\"aw\""));
    let start = "
    .globl _start
    .text
_start:
";
    assemble(
        &dir,
        "plain",
        &format!("{start}    mov var@GOTPCREL(%rip), %rax\n"),
    );
    assemble(
        &dir,
        "weak",
        &format!("{start}    .weak var\n    mov var@GOTPCREL(%rip), %rax\n"),
    );
    assemble(
        &dir,
        "threaded",
        &format!("{start}    mov var@gottpoff(%rip), %rax\n"),
    );
    qld_ok(&dir, &["-shared", "-o", "libtls.so", "tls.o"]);
    qld_ok(&dir, &["-shared", "-o", "libdata.so", "data.o"]);
    fs::remove_file(dir.join("libtls.a")).ok();
    run_ok(&dir, "ar", &["rcs", "libtls.a", "tls.o"]);

    let non_tls = |site: &str, object: &str| {
        format!("var: TLS definition in {site} mismatches non-TLS reference in {object}")
    };
    let to_tls = |site: &str| {
        format!("var: non-TLS definition in {site} mismatches TLS reference in threaded.o")
    };
    let cases: [(&[&str], Option<String>); 12] = [
        (
            &["plain.o", "tls.o"],
            Some(non_tls("tls.o:(.tbss+0x0)", "plain.o")),
        ),
        (
            &["tls.o", "plain.o"],
            Some(non_tls("tls.o:(.tbss+0x0)", "plain.o")),
        ),
        (
            &["weak.o", "tls.o"],
            Some(non_tls("tls.o:(.tbss+0x0)", "weak.o")),
        ),
        (
            &["plain.o", "libtls.so"],
            Some(non_tls("libtls.so", "plain.o")),
        ),
        (
            &["plain.o", "libtls.a"],
            Some(non_tls("libtls.a(tls.o):(.tbss+0x0)", "plain.o")),
        ),
        (&["threaded.o", "data.o"], Some(to_tls("data.o:(.bss+0x0)"))),
        (&["threaded.o", "libdata.so"], Some(to_tls("libdata.so"))),
        (&["threaded.o", "tls.o"], None),
        (&["threaded.o", "libtls.so"], None),
        (&["plain.o", "data.o"], None),
        (&["plain.o", "libdata.so"], None),
        // No definition: the undefined weak symbol is 0.
        (&["weak.o"], None),
    ];
    for (inputs, error) in cases {
        let mut args = vec!["-o", "out"];
        args.extend_from_slice(inputs);
        let output = qld(&dir, &args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.success(),
            error.is_none(),
            "{inputs:?}: {stderr}"
        );
        if let Some(error) = &error {
            assert!(stderr.contains(error), "{inputs:?}: {stderr}");
        }
        if tool("ld.bfd").is_some() {
            let gnu = run(&dir, "ld.bfd", &args);
            assert_eq!(gnu.status.success(), error.is_none(), "GNU ld: {inputs:?}");
        }
    }
}

/// An IR archive member that replaces a C library member stays whole when
/// the library names one of its symbols only after LTO, for a function that
/// the IR's symbols do not mention (`strftime` is a builtin). Static bash
/// built with its own `mktime.o` is such a link.
#[test]
fn lto_keeps_archive_definitions_a_later_member_may_need() {
    require!("cc", "gcc-ar");
    let dir = scratch("lto-late-member");
    let replaced = "
int shared_qld = 5;
int inner_qld(void) { return 37; }
";
    let lto = ["-flto", "-ffat-lto-objects"];
    compile(&dir, "replacement", replaced, &lto);
    compile(
        &dir,
        "main",
        "
typedef __SIZE_TYPE__ size_t;
struct tm;
size_t strftime(char *, size_t, const char *, const struct tm *);
int first_qld(void);
void _start(void) {
    char buffer[4];
    long code = first_qld() + (int)strftime(buffer, 4, \"\", 0);
    __asm__ volatile(\"syscall\" : : \"a\"(60), \"D\"(code));
    __builtin_unreachable();
}
",
        &["-flto", "-ffat-lto-objects", "-fno-stack-protector"],
    );
    if !String::from_utf8_lossy(&fs::read(dir.join("main.o")).unwrap()).contains(".gnu.lto_") {
        println!("SKIPPED: cc is not gcc with LTO");
        return;
    }
    let library = replaced.replace("37", "1000");
    compile(&dir, "original", &library, &[]);
    compile(
        &dir,
        "first",
        "extern int shared_qld; int first_qld(void) { return shared_qld; }",
        &[],
    );
    compile(
        &dir,
        "strftime",
        "int inner_qld(void); unsigned long strftime(void) { return inner_qld(); }",
        &["-fno-builtin"],
    );
    run_ok(&dir, "gcc-ar", &["rcs", "libown.a", "replacement.o"]);
    run_ok(
        &dir,
        "gcc-ar",
        &["rcs", "liblibrary.a", "original.o", "first.o", "strftime.o"],
    );
    cc_link_ok(
        &dir,
        &[
            "-O2",
            "-flto",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-o",
            "out",
            "-Wl,--why-extract=why,--print-archive-stats=stats",
            "main.o",
            "libown.a",
            "liblibrary.a",
        ],
    );
    let why = fs::read_to_string(dir.join("why")).unwrap();
    assert!(why.contains("libown.a(replacement.o)"), "{why}");
    assert!(why.contains("liblibrary.a(first.o)"), "{why}");
    assert!(why.contains("liblibrary.a(strftime.o)"), "{why}");
    let stats = fs::read_to_string(dir.join("stats")).unwrap();
    assert!(stats.contains("1\t1\tlibown.a\n"), "{stats}");
    assert!(stats.contains("3\t2\tliblibrary.a\n"), "{stats}");
    assert_eq!(exit_code(&dir, "out"), 42);
}

/// A shared object's undefined thread-local symbols have type `STT_TLS` in
/// both symbol tables, as in perl's extension modules.
#[test]
fn undefined_thread_local_symbols_keep_their_type() {
    require!("as", "readelf");
    let dir = scratch("tls-undefined-type");
    assemble(
        &dir,
        "use",
        "
    .globl use_qld
    .text
use_qld:
    mov ie_qld@gottpoff(%rip), %rax
    data16 lea gd_qld@tlsgd(%rip), %rdi
    .value 0x6666
    rex64 call __tls_get_addr@PLT
    mov plain_qld@GOTPCREL(%rip), %rax
",
    );
    let args = ["-shared", "-o", "out.so", "use.o"];
    let check = |linker: &str| {
        let symbols = readelf(&dir, &["-s", "out.so"]);
        for (name, kind) in [
            ("ie_qld", "TLS"),
            ("gd_qld", "TLS"),
            ("plain_qld", "NOTYPE"),
        ] {
            let kinds: Vec<&str> = symbols
                .lines()
                .filter(|line| line.split_whitespace().last() == Some(name))
                .filter_map(|line| line.split_whitespace().nth(3))
                .collect();
            assert_eq!(kinds, [kind; 2], "{linker} {name}: {symbols}");
        }
    };
    qld_ok(&dir, &args);
    check("qld");
    if tool("ld.bfd").is_some() {
        run_ok(&dir, "ld.bfd", &args);
        check("GNU ld");
    }
}

/// A weak symbol the link resolves to zero is in `.symtab` only when the
/// dynamic linker or a kept relocation needs it, as with GNU ld.
#[test]
fn resolved_weak_symbols_leave_the_symbol_table() {
    require!("as", "readelf");
    let dir = scratch("weak-symtab");
    assemble(
        &dir,
        "main",
        "
    .globl _start
    .weak nope_qld
    .text
_start:
    mov nope_qld@GOTPCREL(%rip), %rax
",
    );
    let cases: [(&[&str], bool); 6] = [
        (&["-static"], false),
        (&["-static", "-pie", "--no-dynamic-linker"], false),
        (&["-static", "--emit-relocs"], true),
        (&["-pie", "--dynamic-linker", "/lib/ld.so"], true),
        (&["-shared"], true),
        (&["-r"], true),
    ];
    for (flags, kept) in cases {
        let mut args = vec!["-o", "out", "main.o"];
        args.extend_from_slice(flags);
        qld_ok(&dir, &args);
        let symbols = readelf(&dir, &["-s", "out"]);
        assert_eq!(symbols.contains("nope_qld"), kept, "{flags:?}: {symbols}");
        if tool("ld.bfd").is_some() {
            run_ok(&dir, "ld.bfd", &args);
            let symbols = readelf(&dir, &["-s", "out"]);
            assert_eq!(symbols.contains("nope_qld"), kept, "GNU ld {flags:?}");
        }
    }
}

#[test]
fn duplicate_symbols_are_reported() {
    require!("as");
    let dir = scratch("duplicate");
    let source = "
    .globl dup_qld, _start
    .text
_start:
dup_qld:
    ret
";
    assemble(&dir, "a", source);
    assemble(
        &dir,
        "b",
        &source.replace("_start, ", "").replace("_start:\n", ""),
    );
    let output = qld(&dir, &["-o", "out", "a.o", "b.o"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("duplicate symbol: dup_qld"), "{stderr}");
    assert!(stderr.contains("defined at a.o"), "{stderr}");
    assert!(stderr.contains("defined at b.o"), "{stderr}");
    qld_ok(
        &dir,
        &["--allow-multiple-definition", "-o", "out", "a.o", "b.o"],
    );
}

#[test]
fn linker_defined_symbols_mark_the_image() {
    require!("as", "readelf");
    let dir = scratch("defined");
    assemble(
        &dir,
        "main",
        "
    .globl _start
    .text
_start:
    lea __ehdr_start(%rip), %rdi
    cmpl $0x464c457f, (%rdi)
    jne fail
    lea __executable_start(%rip), %rsi
    cmp %rdi, %rsi
    jne fail
    lea _end(%rip), %rax
    lea __bss_start(%rip), %rcx
    cmp %rcx, %rax
    jb fail
    lea buffer(%rip), %rdx
    cmp %rcx, %rdx
    jb fail
    cmp %rax, %rdx
    jae fail
    mov $60, %eax
    xor %edi, %edi
    syscall
fail:
    mov $60, %eax
    mov $1, %edi
    syscall
    .bss
buffer:
    .zero 4096
",
    );
    qld_ok(&dir, &["-o", "out", "main.o"]);
    assert_eq!(exit_code(&dir, "out"), 0);
}

#[test]
fn gotpcrelx_is_relaxed_and_gotpcrel_uses_the_got() {
    require!("as", "readelf");
    let dir = scratch("gotpcrel");
    assemble(
        &dir,
        "main",
        "
    .globl _start
    .text
_start:
    movq value_qld@GOTPCREL(%rip), %rax
    movl (%rax), %edi
    mov $60, %eax
    syscall
    .data
value_qld:
    .long 17
",
    );
    qld_ok(&dir, &["-o", "out", "main.o"]);
    assert_eq!(exit_code(&dir, "out"), 17);
    let sections = readelf(&dir, &["-S", "out"]);
    assert!(!sections.contains(".got"), "relaxed away: {sections}");

    // With --no-relax the GOT entry stays.
    qld_ok(&dir, &["--no-relax", "-o", "out2", "main.o"]);
    assert_eq!(exit_code(&dir, "out2"), 17);
    let sections = readelf(&dir, &["-S", "out2"]);
    assert!(sections.contains(".got"), "{sections}");
}

#[test]
fn tls_local_exec_uses_the_thread_pointer_layout() {
    require!("as", "readelf");
    let dir = scratch("tls");
    // No libc: the TLS block is never set up, so only check the offsets
    // qld computes, through the addresses readelf reports.
    assemble(
        &dir,
        "main",
        "
    .globl _start
    .text
_start:
    movq %fs:x_qld@tpoff, %rax
    mov $60, %eax
    xor %edi, %edi
    syscall
    .section .tdata,\"awT\",@progbits
    .p2align 3
x_qld:
    .quad 1
    .section .tbss,\"awT\",@nobits
    .p2align 3
y_qld:
    .zero 16
",
    );
    qld_ok(&dir, &["-o", "out", "main.o"]);
    let all = readelf(&dir, &["-l", "-S", "out"]);
    assert!(all.contains("TLS "), "{all}");
    // mov %fs:0xffffffffffffffe8,%rax: x is 24 bytes below the end of the
    // 24-byte TLS block (8 bytes of .tdata, 16 of .tbss).
    let text = readelf(&dir, &["-x", ".text", "out"]);
    let bytes: String = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("0x"))
        .flat_map(|line| line.split_whitespace().skip(1).take(4))
        .collect();
    assert!(bytes.starts_with("64488b0425e8ffffff"), "{text}");
}

#[test]
fn gc_sections_reports_and_explains() {
    require!("cc");
    let dir = scratch("gc");
    compile(
        &dir,
        "main",
        "
volatile int sink_qld;
__attribute__((noipa)) int used_function_qld(void) { return 3; }
int unused_function_qld(void) { return 4; }
void _start(void) {
    sink_qld = used_function_qld();
    for (;;) {
        __builtin_trap();
    }
}
",
        &[
            "-ffunction-sections",
            "-fno-asynchronous-unwind-tables",
            "-fno-stack-protector",
        ],
    );
    let stderr = qld_ok(
        &dir,
        &[
            "--gc-sections",
            "--print-gc-sections",
            "--why-live=used_function_qld",
            "--why-live=unused_function_qld",
            "-o",
            "out",
            "main.o",
        ],
    );
    assert!(
        stderr.contains("removing unused section '.text.unused_function_qld' in file 'main.o'"),
        "{stderr}"
    );
    assert!(
        stderr.contains("symbol unused_function_qld is removed by --gc-sections"),
        "{stderr}"
    );
    assert!(
        stderr.contains("live symbol: used_function_qld"),
        "{stderr}"
    );
    let wildcard = qld_ok(
        &dir,
        &[
            "--gc-sections",
            "--print-gc-sections",
            "--why-live=*_function_qld",
            "--why-live=used_function_qld",
            "-o",
            "out",
            "main.o",
        ],
    );
    assert_eq!(
        stderr, wildcard,
        "overlapping selectors must report each chain once"
    );
    let single = qld_ok(
        &dir,
        &[
            "--gc-sections",
            "--why-live=used_function_qld",
            "-o",
            "out",
            "main.o",
        ],
    );
    assert!(single.contains("kept alive by"), "{single}");
    assert!(wildcard.contains(single.trim()), "{wildcard} vs {single}");
}

#[test]
fn identical_code_folding() {
    require!("cc", "readelf");
    let dir = scratch("icf");
    compile(
        &dir,
        "a",
        "int fold_a_qld(int x) { return x * 13 + 5; }",
        &["-ffunction-sections"],
    );
    compile(
        &dir,
        "b",
        "int fold_b_qld(int x) { return x * 13 + 5; }",
        &["-ffunction-sections"],
    );
    assemble(
        &dir,
        "start",
        "
    .globl _start
    .text
_start:
    lea fold_a_qld(%rip), %rax
    lea fold_b_qld(%rip), %rcx
    xor %edi, %edi
    cmp %rax, %rcx
    sete %dil
    mov $60, %eax
    syscall
",
    );
    qld_ok(&dir, &["-o", "none", "start.o", "a.o", "b.o"]);
    assert_eq!(exit_code(&dir, "none"), 0, "not folded by default");
    // The addresses are compared, so safe mode must not fold.
    qld_ok(&dir, &["--icf=safe", "-o", "safe", "start.o", "a.o", "b.o"]);
    assert_eq!(exit_code(&dir, "safe"), 0);
    let stderr = qld_ok(
        &dir,
        &[
            "--icf=all",
            "--print-icf-sections",
            "-o",
            "all",
            "start.o",
            "a.o",
            "b.o",
        ],
    );
    assert_eq!(exit_code(&dir, "all"), 1, "folded: {stderr}");
    assert!(
        stderr.contains("selected section a.o:(.text.fold_a_qld)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("removing identical section b.o:(.text.fold_b_qld)"),
        "{stderr}"
    );
    let symbols = readelf(&dir, &["-s", "all"]);
    let address = |name: &str| {
        symbols
            .lines()
            .find(|l| l.ends_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .map(str::to_owned)
    };
    assert_eq!(address(" fold_a_qld"), address(" fold_b_qld"), "{symbols}");
}

#[test]
fn map_file_lists_sections_and_symbols() {
    require!("as");
    let dir = scratch("map");
    assemble(&dir, "start", EXIT_42);
    qld_ok(&dir, &["-Map", "out.map", "-o", "out", "start.o"]);
    let map = fs::read_to_string(dir.join("out.map")).unwrap();
    assert!(map.contains("VMA"), "{map}");
    assert!(map.contains(" .text"), "{map}");
    assert!(map.contains("start.o:(.text)"), "{map}");
    assert!(map.contains(" _start"), "{map}");
}

#[test]
fn input_scripts_expand_groups() {
    require!("as");
    let dir = scratch("script");
    assemble(
        &dir,
        "a",
        "
    .globl _start
    .text
_start:
    call exit_with_42_qld
",
    );
    assemble(
        &dir,
        "b",
        "
    .globl exit_with_42_qld
    .text
exit_with_42_qld:
    mov $60, %eax
    mov $42, %edi
    syscall
",
    );
    run_ok(&dir, "ar", &["rcs", "libb.a", "b.o"]);
    fs::write(
        dir.join("libgroup.so"),
        "/* script */ GROUP ( a.o libb.a )\n",
    )
    .unwrap();
    qld_ok(&dir, &["-o", "out", "libgroup.so"]);
    assert_eq!(exit_code(&dir, "out"), 42);
}

#[test]
fn position_independent_outputs_link() {
    require!("as", "readelf");
    let dir = scratch("pic-outputs");
    assemble(&dir, "start", EXIT_42);
    qld_ok(
        &dir,
        &["-pie", "--no-dynamic-linker", "-o", "pie", "start.o"],
    );
    assert_eq!(exit_code(&dir, "pie"), 42);
    let headers = readelf(&dir, &["-h", "-l", "-d", "pie"]);
    assert!(headers.contains("DYN (Position-Independent"), "{headers}");
    assert!(headers.contains("(FLAGS_1)"), "{headers}");
    assert!(!headers.contains("INTERP"), "{headers}");

    qld_ok(
        &dir,
        &[
            "-shared",
            "-soname",
            "libstart.so",
            "-o",
            "lib.so",
            "start.o",
        ],
    );
    let dynamic = readelf(&dir, &["-h", "-d", "--dyn-syms", "lib.so"]);
    assert!(dynamic.contains("DYN (Shared object file)"), "{dynamic}");
    assert!(
        dynamic.contains("Library soname: [libstart.so]"),
        "{dynamic}"
    );
    assert!(dynamic.contains(" _start"), "{dynamic}");
}

#[test]
fn output_is_identical_across_thread_counts() {
    require!("cc");
    let dir = scratch("threads");
    compile(
        &dir,
        "main",
        "
static const char text[] = \"determinism\";
int _start(void) { return text[3]; }
",
        &["-ffunction-sections", "-fdata-sections"],
    );
    let mut images = Vec::new();
    for threads in ["1", "2", "8"] {
        let out = format!("out{threads}");
        qld_ok(
            &dir,
            &[
                &format!("--threads={threads}"),
                "--build-id=sha1",
                "-o",
                &out,
                "main.o",
            ],
        );
        images.push(fs::read(dir.join(&out)).unwrap());
    }
    assert_eq!(images[0], images[1]);
    assert_eq!(images[0], images[2]);
}

/// Corrupting an object in many ways must give errors (or a link), never a
/// panic. Uses the library API with in-memory inputs, so each attempt is
/// cheap.
#[test]
fn corrupted_objects_never_panic() {
    require!("cc");
    let dir = scratch("corrupt");
    compile(
        &dir,
        "main",
        "
#include <stddef.h>
static const char *const table[] = {\"alpha\", \"beta\"};
__thread int counter_qld = 3;
int helper(int x) { return x + counter_qld; }
int _start(void) { return helper((int)(size_t)table[1][0]); }
",
        &[
            "-ffunction-sections",
            "-fdata-sections",
            "-fno-stack-protector",
        ],
    );
    let original = fs::read(dir.join("main.o")).unwrap();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap();
    for round in 0..1000 {
        let mut data = original.clone();
        match round % 3 {
            0 => data.truncate((next() as usize) % original.len()),
            1 => {
                for _ in 0..4 {
                    let at = (next() as usize) % data.len();
                    data[at] ^= (next() as u8) | 1;
                }
            }
            _ => {
                // Corrupt within the headers and tables, where damage matters.
                let at = (next() as usize) % data.len().clamp(1, 512);
                let len = data.len();
                data[at % len] = next() as u8;
                let table = (next() as usize) % len;
                data[table] = 0xff;
            }
        }
        let mut options = LinkOptions::new();
        options.kind = if round % 5 == 4 {
            OutputKind::Relocatable
        } else {
            OutputKind::StaticExecutable
        };
        options.output = Some(dir.join("out"));
        options.gc_sections = round % 2 == 0;
        if options.kind == OutputKind::Relocatable {
            options.undefined.push("_start".into());
        }
        options.push_input(
            InputKind::Bytes {
                name: format!("corrupt{round}.o").into(),
                data: Arc::from(data),
            },
            InputAttrs::default(),
        );
        let sink = Collect::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.install(|| qld::link(&options, &sink))
        }));
        assert!(result.is_ok(), "panic on corruption round {round}");
    }
}

// ---------------------------------------------------------------------------
// Dynamic linking (workstream W11).
// ---------------------------------------------------------------------------

/// A `-B` directory whose `ld` is the qld under test, for `cc`.
fn shim(dir: &Path) -> String {
    let shim = dir.join("shim");
    fs::create_dir_all(&shim).unwrap();
    let ld = shim.join("ld");
    if !ld.exists() {
        #[cfg(unix)]
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_qld"), &ld).unwrap();
        #[cfg(not(unix))]
        fs::copy(env!("CARGO_BIN_EXE_qld"), &ld).unwrap();
    }
    format!("-B{}/", shim.display())
}

/// Runs `cc` with the qld shim first; returns stderr.
fn cc_link(dir: &Path, args: &[&str]) -> Output {
    let shim = shim(dir);
    let mut all = vec![shim.as_str()];
    all.extend_from_slice(args);
    run(dir, "cc", &all)
}

fn cc_link_ok(dir: &Path, args: &[&str]) -> String {
    let output = cc_link(dir, args);
    assert!(
        output.status.success(),
        "cc {} failed:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Compiles `source` into `name.o` with exactly `flags`.
fn compile_with(dir: &Path, name: &str, source: &str, flags: &[&str]) {
    fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let src = format!("{name}.c");
    let obj = format!("{name}.o");
    let mut args = vec!["-c", "-O2"];
    args.extend_from_slice(flags);
    args.extend_from_slice(&[src.as_str(), "-o", obj.as_str()]);
    run_ok(dir, "cc", &args);
}

fn stdout_of(dir: &Path, binary: &str) -> String {
    let output = Command::new(dir.join(binary))
        .current_dir(dir)
        .env("LD_LIBRARY_PATH", dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{binary} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn undefined_symbols_get_hints_and_demangled_names() {
    require!("cc", "c++");
    let dir = scratch("undefined-hints");
    fs::write(
        dir.join("m.cc"),
        "namespace ns { int helper_qld(int); }\nint main() { return ns::helper_qld(1); }\n",
    )
    .unwrap();
    fs::write(
        dir.join("h.cc"),
        "namespace ns { int helper_qld(long x) { return (int)x; } }\n",
    )
    .unwrap();
    run_ok(&dir, "c++", &["-c", "m.cc", "h.cc"]);
    let shim = shim(&dir);
    let output = run(&dir, "c++", &[&shim, "-o", "out", "m.o", "h.o"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("undefined symbol: ns::helper_qld(int)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("did you mean: ns::helper_qld(long)?"),
        "{stderr}"
    );
    let output = run(
        &dir,
        "c++",
        &[&shim, "-o", "out", "m.o", "h.o", "-Wl,--no-demangle"],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("undefined symbol: _ZN2ns10helper_qldEi"),
        "{stderr}"
    );

    // A library in the search path that defines the symbol.
    compile_with(
        &dir,
        "lib",
        "int in_library_qld(void) { return 3; }\n",
        &["-fPIC"],
    );
    cc_link_ok(&dir, &["-shared", "-o", "libhintqld.so", "lib.o"]);
    compile_with(
        &dir,
        "main",
        "int in_library_qld(void);\nint main(void) { return in_library_qld(); }\n",
        &["-fPIE"],
    );
    let output = cc_link(&dir, &["-o", "out", "main.o", "-L."]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("-lhintqld"), "{stderr}");
}

#[test]
fn compressed_debug_sections_hold_the_same_dwarf() {
    require!("cc", "readelf");
    let dir = scratch("compress-debug");
    compile_with(
        &dir,
        "main",
        "#include <stdio.h>\nstruct point_qld { int x, y; };\n\
         static int add_qld(struct point_qld p) { return p.x + p.y; }\n\
         int main(void) { struct point_qld p = {1, 2}; printf(\"%d\\n\", add_qld(p)); return 0; }\n",
        &["-g", "-O1", "-fPIE"],
    );
    cc_link_ok(&dir, &["-o", "plain", "main.o"]);
    let plain = readelf(&dir, &["--debug-dump=info", "plain"]);
    for (format, flag) in [("zlib", "C"), ("zstd", "C"), ("zlib-gnu", "")] {
        let out = format!("out-{format}");
        cc_link_ok(
            &dir,
            &[
                "-o",
                &out,
                "main.o",
                &format!("-Wl,--compress-debug-sections={format}"),
                "-Wl,--threads=3",
            ],
        );
        assert_eq!(stdout_of(&dir, &out), "3\n");
        let headers = readelf(&dir, &["-S", &out]);
        let info = headers
            .lines()
            .find(|l| l.contains("debug_info"))
            .unwrap_or_else(|| panic!("{headers}"));
        if format == "zlib-gnu" {
            assert!(info.contains(".zdebug_info"), "{headers}");
        } else {
            assert!(
                info.split_whitespace().any(|f| f.contains(flag)),
                "{headers}"
            );
        }
        if format != "zstd" || readelf(&dir, &["--help"]).contains("zstd") {
            let dump = readelf(&dir, &["--debug-dump=info", &out]);
            let strip = |text: &str| -> Vec<String> {
                text.lines()
                    .filter(|l| l.contains("DW_AT_name") || l.contains("DW_TAG"))
                    .map(|l| l.split_whitespace().skip(1).collect::<Vec<_>>().join(" "))
                    .collect()
            };
            assert_eq!(strip(&dump), strip(&plain), "{format}");
        }
        // The output does not depend on the thread count.
        let again = format!("again-{format}");
        cc_link_ok(
            &dir,
            &[
                "-o",
                &again,
                "main.o",
                &format!("-Wl,--compress-debug-sections={format}"),
                "-Wl,--threads=1",
            ],
        );
        assert_eq!(
            fs::read(dir.join(&out)).unwrap(),
            fs::read(dir.join(&again)).unwrap(),
            "{format}"
        );
    }
}

#[test]
fn gc_sections_drops_imports_only_dead_code_uses() {
    require!("cc", "readelf");
    let dir = scratch("gc-imports");
    compile_with(
        &dir,
        "main",
        "#include <stdio.h>\n#include <unistd.h>\n\
         int dead_qld(void) { return chdir(\"/\"); }\n\
         int main(void) { puts(\"live\"); return 0; }\n",
        &["-fPIE", "-ffunction-sections"],
    );
    cc_link_ok(&dir, &["-o", "out", "main.o", "-Wl,--gc-sections"]);
    assert_eq!(stdout_of(&dir, "out"), "live\n");
    let symbols = readelf(&dir, &["--dyn-syms", "-s", "out"]);
    assert!(symbols.contains("puts@GLIBC"), "{symbols}");
    assert!(!symbols.contains("chdir"), "{symbols}");
    cc_link_ok(&dir, &["-o", "all", "main.o"]);
    let symbols = readelf(&dir, &["--dyn-syms", "all"]);
    assert!(symbols.contains("chdir"), "{symbols}");

    // In a shared object, an undefined symbol only dead code refers to is
    // left out too (LLVM's plugins and DisableABIBreakingChecks).
    compile_with(
        &dir,
        "plugin",
        "extern int missing_live_qld, missing_dead_qld;\n\
         int live_qld(void) { return missing_live_qld; }\n\
         static int dead_qld(void) { return missing_dead_qld; }\n\
         int (*unused_qld)(void) __attribute__((weak, visibility(\"hidden\"))) = dead_qld;\n",
        &["-fPIC", "-ffunction-sections", "-fdata-sections"],
    );
    cc_link_ok(
        &dir,
        &[
            "-shared",
            "-o",
            "libplugin.so",
            "plugin.o",
            "-Wl,--gc-sections",
        ],
    );
    let symbols = readelf(&dir, &["--dyn-syms", "libplugin.so"]);
    assert!(symbols.contains("missing_live_qld"), "{symbols}");
    assert!(!symbols.contains("missing_dead_qld"), "{symbols}");
}

#[test]
fn lazy_binding_without_ibt() {
    require!("cc", "readelf");
    let dir = scratch("lazy-binding");
    compile_with(
        &dir,
        "main",
        "#include <stdio.h>\nint main(void) { puts(\"lazy\"); return 0; }\n",
        &["-fPIE", "-fcf-protection=none"],
    );
    cc_link_ok(&dir, &["-pie", "-Wl,-z,lazy", "-o", "out", "main.o"]);
    assert_eq!(stdout_of(&dir, "out"), "lazy\n");
    let info = readelf(&dir, &["-S", "-d", "out"]);
    assert!(info.contains(".got.plt"), "{info}");
    assert!(!info.contains(".plt.sec"), "{info}");
    assert!(!info.contains("BIND_NOW"), "{info}");
    assert!(info.contains("(JMPREL)"), "{info}");
    // Resolved at load time instead, the program behaves the same.
    let output = Command::new(dir.join("out"))
        .env("LD_BIND_NOW", "1")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout), "lazy\n");
}

#[test]
fn copy_relocation_defines_library_aliases() {
    require!("cc", "readelf");
    let dir = scratch("copy-aliases");
    compile_with(
        &dir,
        "main",
        "
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern char **environ;
int main(void) {
    setenv(\"QLD_ALIAS_TEST\", \"1\", 1);
    for (char **e = environ; *e; e++)
        if (strncmp(*e, \"QLD_ALIAS_TEST=\", 15) == 0) {
            puts(\"found\");
            return 0;
        }
    puts(\"missing\");
    return 0;
}
",
        &["-fno-pie"],
    );
    cc_link_ok(&dir, &["-no-pie", "-o", "out", "main.o"]);
    assert_eq!(stdout_of(&dir, "out"), "found\n");
    let symbols = readelf(&dir, &["--dyn-syms", "-r", "out"]);
    assert!(symbols.contains("R_X86_64_COPY"), "{symbols}");
    assert!(symbols.contains(" __environ@"), "{symbols}");
    assert_eq!(symbols.matches("R_X86_64_COPY").count(), 1, "{symbols}");
}

#[test]
fn pack_relative_relocations() {
    require!("cc", "readelf");
    let dir = scratch("relr");
    compile_with(
        &dir,
        "main",
        "
#include <stdio.h>
static int a = 1, b = 2, c = 3;
static int *const table[] = {&a, &b, &c, &a, &b, &c};
int main(void) {
    int sum = 0;
    for (unsigned i = 0; i < sizeof table / sizeof table[0]; i++)
        sum += *table[i];
    printf(\"%d\\n\", sum);
    return 0;
}
",
        &["-fPIE"],
    );
    cc_link_ok(
        &dir,
        &["-pie", "-Wl,-z,pack-relative-relocs", "-o", "out", "main.o"],
    );
    assert_eq!(stdout_of(&dir, "out"), "12\n");
    let info = readelf(&dir, &["-S", "-d", "-V", "-r", "out"]);
    assert!(info.contains(".relr.dyn"), "{info}");
    assert!(info.contains("(RELR)"), "{info}");
    assert!(info.contains("GLIBC_ABI_DT_RELR"), "{info}");
    assert!(!info.contains("R_X86_64_RELATIVE"), "{info}");
}

#[test]
fn shared_library_undefined_symbols() {
    require!("cc");
    let dir = scratch("shlib-undefined");
    compile_with(
        &dir,
        "lib",
        "int missing_qld(void); int call_missing(void) { return missing_qld(); }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "main",
        "int call_missing(void); int main(void) { return call_missing(); }\n",
        &["-fPIE"],
    );
    // A shared object may leave symbols undefined...
    cc_link_ok(&dir, &["-shared", "-o", "libmissing.so", "lib.o"]);
    // ...unless -z defs or --no-undefined.
    for flag in ["-Wl,-z,defs", "-Wl,--no-undefined"] {
        let output = cc_link(&dir, &["-shared", flag, "-o", "libstrict.so", "lib.o"]);
        assert!(!output.status.success(), "{flag}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("undefined symbol: missing_qld"), "{stderr}");
    }
    // An executable must not use a library with undefined symbols...
    let output = cc_link(&dir, &["-o", "out", "main.o", "-L.", "-lmissing"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("undefined reference: missing_qld"),
        "{stderr}"
    );
    assert!(stderr.contains("libmissing.so"), "{stderr}");
    // ...unless allowed.
    cc_link_ok(
        &dir,
        &[
            "-Wl,--allow-shlib-undefined",
            "-o",
            "out",
            "main.o",
            "-L.",
            "-lmissing",
        ],
    );
}

#[test]
fn transitive_dependencies_are_found_through_rpath_link() {
    require!("cc");
    let dir = scratch("rpath-link");
    fs::create_dir_all(dir.join("deps")).unwrap();
    compile_with(
        &dir,
        "base",
        "int base_value(void) { return 7; }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "middle",
        "int base_value(void); int middle_value(void) { return base_value() * 6; }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "main",
        "#include <stdio.h>\nint middle_value(void);\nint main(void) { printf(\"%d\\n\", middle_value()); return 0; }\n",
        &["-fPIE"],
    );
    cc_link_ok(
        &dir,
        &[
            "-shared",
            "-Wl,-soname,libbase.so",
            "-o",
            "deps/libbase.so",
            "base.o",
        ],
    );
    cc_link_ok(
        &dir,
        &[
            "-shared",
            "-o",
            "libmiddle.so",
            "middle.o",
            "-Ldeps",
            "-lbase",
        ],
    );
    // Without -rpath-link, the dependency cannot be found to check
    // libmiddle.so's undefined symbols: a warning, not an error.
    let stderr = cc_link_ok(&dir, &["-o", "out", "main.o", "-L.", "-lmiddle"]);
    assert!(stderr.contains("libbase.so, needed by"), "{stderr}");
    let stderr = cc_link_ok(
        &dir,
        &[
            "-o",
            "out",
            "main.o",
            "-L.",
            "-lmiddle",
            "-Wl,-rpath-link,deps",
        ],
    );
    assert!(!stderr.contains("needed by"), "{stderr}");
    let output = Command::new(dir.join("out"))
        .env(
            "LD_LIBRARY_PATH",
            format!("{}:{}", dir.display(), dir.join("deps").display()),
        )
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout), "42\n");

    // A program that calls the dependency itself must name it.
    compile_with(
        &dir,
        "direct",
        "int base_value(void); int middle_value(void);\nint main(void) { return base_value() + middle_value(); }\n",
        &["-fPIE"],
    );
    let output = cc_link(
        &dir,
        &[
            "-o",
            "direct",
            "direct.o",
            "-L.",
            "-lmiddle",
            "-Wl,-rpath-link,deps",
        ],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("undefined symbol: base_value"), "{stderr}");
    assert!(stderr.contains("DSO missing from command line"), "{stderr}");
    assert!(stderr.contains("libbase.so, which"), "{stderr}");
}

#[test]
fn trace_symbols_common_warnings_and_cross_references() {
    require!("cc");
    let dir = scratch("xref");
    compile_with(
        &dir,
        "main",
        "int comm_qld;\nint lib_qld(void);\nint main(void) { return lib_qld() + comm_qld; }\n",
        &["-fcommon", "-fPIE"],
    );
    compile_with(
        &dir,
        "lib",
        "int comm_qld;\nint lib_qld(void) { return 0; }\n",
        &["-fcommon", "-fPIE"],
    );
    compile_with(&dir, "big", "long comm_qld;\n", &["-fcommon", "-fPIE"]);
    run_ok(&dir, "ar", &["rcs", "liblib.a", "lib.o"]);
    let stderr = cc_link_ok(
        &dir,
        &[
            "-o",
            "out",
            "main.o",
            "-L.",
            "-llib",
            "-Wl,-y,lib_qld",
            "-Wl,--trace-symbol=comm_qld",
        ],
    );
    let main_ref = stderr
        .find("main.o: reference to lib_qld")
        .unwrap_or(usize::MAX);
    let lib_def = stderr
        .find("liblib.a(lib.o): definition of lib_qld")
        .unwrap_or(usize::MAX);
    assert!(main_ref < lib_def && lib_def != usize::MAX, "{stderr}");
    assert!(
        stderr.contains("main.o: definition of comm_qld"),
        "{stderr}"
    );

    let stderr = cc_link_ok(
        &dir,
        &["-o", "out", "main.o", "lib.o", "big.o", "-Wl,--warn-common"],
    );
    assert!(
        stderr.contains("lib.o and main.o: multiple common of `comm_qld'"),
        "{stderr}"
    );
    assert!(
        stderr.contains("big.o: common of `comm_qld' overriding smaller common from main.o"),
        "{stderr}"
    );

    let output = cc_link(&dir, &["-o", "out", "main.o", "-L.", "-llib", "-Wl,--cref"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Cross Reference Table"), "{stdout}");
    let row = stdout
        .lines()
        .position(|l| l.starts_with("lib_qld "))
        .unwrap_or_else(|| panic!("{stdout}"));
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines[row].ends_with("liblib.a(lib.o)"), "{stdout}");
    assert!(lines[row + 1].trim() == "main.o", "{stdout}");
    cc_link_ok(
        &dir,
        &[
            "-o",
            "out",
            "main.o",
            "lib.o",
            "-Wl,--cref",
            "-Wl,-Map,out.map",
        ],
    );
    let map = fs::read_to_string(dir.join("out.map")).unwrap();
    assert!(map.contains("Cross Reference Table"), "{map}");
    assert!(map.contains(".text"), "{map}");
}

#[test]
fn symbolic_binding_and_hash_styles() {
    require!("cc", "readelf");
    let dir = scratch("symbolic");
    compile_with(
        &dir,
        "lib",
        "int inner_qld(void) { return 5; }\nint outer_qld(void) { return inner_qld() + 1; }\n",
        &[
            "-fPIC",
            "-fno-inline",
            "-fno-ipa-icf",
            "-fsemantic-interposition",
        ],
    );
    cc_link_ok(&dir, &["-shared", "-o", "libplain.so", "lib.o"]);
    let plain = readelf(&dir, &["-r", "-d", "libplain.so"]);
    assert!(
        plain.contains("inner_qld"),
        "calls go through the PLT: {plain}"
    );
    cc_link_ok(
        &dir,
        &[
            "-shared",
            "-Wl,-Bsymbolic",
            "-Wl,--hash-style=both",
            "-o",
            "libsym.so",
            "lib.o",
        ],
    );
    let symbolic = readelf(&dir, &["-r", "-d", "-S", "--dyn-syms", "libsym.so"]);
    assert!(!symbolic.contains("R_X86_64_JUMP_SLOT"), "{symbolic}");
    assert!(symbolic.contains("SYMBOLIC"), "{symbolic}");
    assert!(symbolic.contains(".gnu.hash"), "{symbolic}");
    assert!(symbolic.contains(" .hash"), "{symbolic}");
    assert!(symbolic.contains("outer_qld"), "{symbolic}");
}

#[test]
fn text_relocations_are_reported() {
    require!("as", "readelf");
    let dir = scratch("textrel");
    assemble(
        &dir,
        "lib",
        "
    .globl data_qld, _start
    .data
data_qld:
    .quad 1
    .text
_start:
    .quad data_qld
",
    );
    let stderr = qld_ok(&dir, &["-shared", "-o", "lib.so", "lib.o"]);
    assert!(stderr.contains("DT_TEXTREL"), "{stderr}");
    let info = readelf(&dir, &["-d", "lib.so"]);
    assert!(info.contains("TEXTREL"), "{info}");
    let output = qld(&dir, &["-shared", "-z", "text", "-o", "lib2.so", "lib.o"]);
    assert!(!output.status.success());
}

#[test]
fn absolute_addresses_in_pie_need_pic() {
    require!("as");
    let dir = scratch("needs-pic");
    assemble(
        &dir,
        "main",
        "
    .globl _start
    .text
_start:
    movl $_start, %eax
    ret
",
    );
    let output = qld(&dir, &["-pie", "-o", "out", "main.o"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("recompile with -fPIC"), "{stderr}");
}

#[test]
fn exported_symbols_follow_lists_and_excluded_libraries() {
    require!("cc", "ar", "readelf");
    let dir = scratch("exports");
    compile_with(
        &dir,
        "helper",
        "int archived_qld(void) { return 3; }\n",
        &["-fPIC"],
    );
    run_ok(&dir, "ar", &["rcs", "libhelper.a", "helper.o"]);
    compile_with(
        &dir,
        "lib",
        "int archived_qld(void);\nint api_qld(void) { return archived_qld(); }\n",
        &["-fPIC"],
    );
    cc_link_ok(
        &dir,
        &["-shared", "-o", "libwith.so", "lib.o", "libhelper.a"],
    );
    let with = readelf(&dir, &["--dyn-syms", "libwith.so"]);
    assert!(with.contains("archived_qld"), "{with}");
    cc_link_ok(
        &dir,
        &[
            "-shared",
            "-Wl,--exclude-libs,libhelper.a",
            "-o",
            "libwithout.so",
            "lib.o",
            "libhelper.a",
        ],
    );
    let without = readelf(&dir, &["--dyn-syms", "libwithout.so"]);
    assert!(!without.contains("archived_qld"), "{without}");
    assert!(without.contains("api_qld"), "{without}");

    compile_with(
        &dir,
        "main",
        "int listed_qld(void) { return 1; }\nint unlisted_qld(void) { return 2; }\nint main(void) { return listed_qld() + unlisted_qld() - 3; }\n",
        &["-fPIE"],
    );
    fs::write(dir.join("list"), "{ global: listed_qld; };\n").unwrap();
    cc_link_ok(&dir, &["-Wl,--dynamic-list=list", "-o", "out", "main.o"]);
    let exe = readelf(&dir, &["--dyn-syms", "out"]);
    assert!(exe.contains("listed_qld"), "{exe}");
    assert!(!exe.contains("unlisted_qld"), "{exe}");
}

#[test]
fn canonical_plt_entries_keep_function_pointers_equal() {
    require!("cc", "readelf");
    let dir = scratch("canonical-plt");
    compile_with(
        &dir,
        "lib",
        "int target_qld(void) { return 9; }\nint (*library_pointer(void))(void) { return target_qld; }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "main",
        "
#include <stdio.h>
int target_qld(void);
int (*library_pointer(void))(void);
int (*const exe_pointer)(void) = target_qld;
int main(void) {
    printf(\"%s %d\\n\", exe_pointer == library_pointer() ? \"equal\" : \"different\", exe_pointer());
    return 0;
}
",
        &["-fno-pie"],
    );
    cc_link_ok(&dir, &["-shared", "-o", "libtarget.so", "lib.o"]);
    cc_link_ok(
        &dir,
        &[
            "-no-pie",
            "-o",
            "out",
            "main.o",
            "-L.",
            "-ltarget",
            "-Wl,-rpath,$ORIGIN",
        ],
    );
    assert_eq!(stdout_of(&dir, "out"), "equal 9\n");
    let symbols = readelf(&dir, &["--dyn-syms", "out"]);
    let line = symbols
        .lines()
        .find(|l| l.contains("target_qld"))
        .unwrap_or_default();
    assert!(line.contains("UND"), "{symbols}");
    assert!(
        !line.contains(" 0000000000000000 "),
        "canonical address: {symbols}"
    );
}

#[test]
fn tls_models_in_shared_objects() {
    require!("cc", "readelf");
    let dir = scratch("tls-models");
    compile_with(
        &dir,
        "lib",
        "
static __thread int local_counter = 40;
__thread int exported_counter = 1;
int bump_local(void) { return ++local_counter; }
int bump_exported(void) { return ++exported_counter; }
",
        &["-fPIC", "-ftls-model=local-dynamic"],
    );
    compile_with(
        &dir,
        "ie",
        "__thread int ie_counter = 5; int read_ie(void) { return ie_counter; }\n",
        &["-fPIC", "-ftls-model=initial-exec"],
    );
    compile_with(
        &dir,
        "main",
        "
#include <stdio.h>
extern __thread int exported_counter;
int bump_local(void);
int bump_exported(void);
int read_ie(void);
int main(void) {
    bump_exported();
    int local = bump_local();
    int seen = exported_counter;
    int ie = read_ie();
    int again = bump_exported();
    printf(\"%d %d %d %d\\n\", local, seen, ie, again);
    return 0;
}
",
        &["-fPIE"],
    );
    cc_link_ok(&dir, &["-shared", "-o", "libtls.so", "lib.o", "ie.o"]);
    let info = readelf(&dir, &["-r", "-d", "libtls.so"]);
    assert!(info.contains("R_X86_64_DTPMOD64"), "{info}");
    assert!(info.contains("R_X86_64_TPOFF64"), "{info}");
    assert!(info.contains("STATIC_TLS"), "{info}");
    cc_link_ok(
        &dir,
        &["-o", "out", "main.o", "-L.", "-ltls", "-Wl,-rpath,$ORIGIN"],
    );
    assert_eq!(stdout_of(&dir, "out"), "41 2 5 3\n");
}

#[test]
fn ifuncs_in_position_independent_outputs() {
    require!("cc");
    let dir = scratch("ifunc-pic");
    let source = "
#include <stdio.h>
static int impl_one(void) { return 1; }
static int (*resolve_pick(void))(void) { return impl_one; }
int pick(void) __attribute__((ifunc(\"resolve_pick\")));
int (*const pick_pointer)(void) = pick;
int use_pick(void) { return pick() + pick_pointer(); }
";
    compile_with(&dir, "lib", source, &["-fPIC"]);
    compile_with(
        &dir,
        "main",
        "#include <stdio.h>\nint use_pick(void);\nint main(void) { printf(\"%d\\n\", use_pick()); return 0; }\n",
        &["-fPIE"],
    );
    cc_link_ok(&dir, &["-shared", "-o", "libifunc.so", "lib.o"]);
    cc_link_ok(
        &dir,
        &[
            "-o",
            "shared",
            "main.o",
            "-L.",
            "-lifunc",
            "-Wl,-rpath,$ORIGIN",
        ],
    );
    assert_eq!(stdout_of(&dir, "shared"), "2\n");
    cc_link_ok(&dir, &["-pie", "-o", "pie", "main.o", "lib.o"]);
    assert_eq!(stdout_of(&dir, "pie"), "2\n");
}

/// Corrupting a shared object input must give errors (or a link), never a
/// panic.
#[test]
fn corrupted_shared_objects_never_panic() {
    require!("cc");
    let dir = scratch("corrupt-shared");
    compile_with(
        &dir,
        "lib",
        "__thread int t_qld; int f_qld(void) { return t_qld; }\nint v_qld = 3;\n",
        &["-fPIC"],
    );
    cc_link_ok(
        &dir,
        &[
            "-shared",
            "-Wl,-soname,libc_qld.so",
            "-o",
            "lib.so",
            "lib.o",
        ],
    );
    compile_with(
        &dir,
        "main",
        "int f_qld(void); extern int v_qld; int _start(void) { return f_qld() + v_qld; }\n",
        &["-fPIE", "-fno-stack-protector"],
    );
    let original = fs::read(dir.join("lib.so")).unwrap();
    let object = fs::read(dir.join("main.o")).unwrap();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap();
    for round in 0..400 {
        let mut data = original.clone();
        match round % 3 {
            0 => data.truncate((next() as usize) % original.len()),
            1 => {
                for _ in 0..8 {
                    let at = (next() as usize) % data.len();
                    data[at] ^= (next() as u8) | 1;
                }
            }
            _ => {
                let at = (next() as usize) % data.len().clamp(1, 4096);
                data[at] = next() as u8;
            }
        }
        let mut options = LinkOptions::new();
        options.kind = OutputKind::Pie;
        options.output = Some(dir.join("out"));
        options.no_dynamic_linker = round % 2 == 0;
        options.push_input(
            InputKind::Bytes {
                name: "main.o".into(),
                data: Arc::from(object.clone()),
            },
            InputAttrs::default(),
        );
        options.push_input(
            InputKind::Bytes {
                name: format!("corrupt{round}.so").into(),
                data: Arc::from(data),
            },
            InputAttrs::default(),
        );
        let sink = Collect::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.install(|| qld::link(&options, &sink))
        }));
        assert!(result.is_ok(), "panic on corruption round {round}");
    }
}

// ---------------------------------------------------------------------------
// Relocatable output.
// ---------------------------------------------------------------------------

#[test]
fn partial_link_stably_orders_relocations_in_each_member() {
    require!("as", "readelf");
    let dir = scratch("relocation-order");
    assemble(&dir, "prefix", ".data\n.quad prefix_symbol\n");
    assemble(&dir, "words", ".data\n.quad first,second,third,fourth\n");
    // Assemblers may sort .reloc directives. Set r_offset directly to
    // exercise both the streaming and sorting paths, including ties.
    let mut input = fs::read(dir.join("words.o")).unwrap();
    let elf = qld::elf::read::ElfFile::<qld::elf::read::Elf64Le>::parse(
        &input,
        qld::elf::read::Source::new(Path::new("words.o")),
    )
    .unwrap();
    let (_, rela) = elf.section_by_name(b".rela.data").unwrap();
    assert_eq!(rela.sh_entsize, 24);
    for (offsets, expected) in [
        ([0u64, 8, 8, 16], ["first", "second", "third", "fourth"]),
        ([16, 8, 8, 0], ["fourth", "second", "third", "first"]),
    ] {
        for (i, offset) in offsets.into_iter().enumerate() {
            let at = rela.sh_offset as usize + 24 * i;
            input[at..at + 8].copy_from_slice(&offset.to_le_bytes());
        }
        fs::write(dir.join("edit.o"), &input).unwrap();
        qld_ok(&dir, &["-r", "prefix.o", "edit.o", "-o", "combined.o"]);
        let relocs = readelf(&dir, &["-r", "combined.o"]);
        let pairs: Vec<_> = relocs
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let offset = u64::from_str_radix(fields.next()?, 16).ok()?;
                Some((offset, fields.nth(3)?))
            })
            .collect();
        assert_eq!(
            pairs,
            [
                (0, "prefix_symbol"),
                (8, expected[0]),
                (16, expected[1]),
                (16, expected[2]),
                (24, expected[3])
            ],
            "{relocs}"
        );
    }
}

#[test]
fn relocatable_output_combines_objects() {
    require!("cc", "readelf");
    let dir = scratch("relocatable");
    compile_with(
        &dir,
        "one",
        "
int comm_qld;
extern int weak_missing_qld(void) __attribute__((weak));
__attribute__((noinline)) static int helper(int x) { return x + 1; }
__attribute__((visibility(\"hidden\"))) int hidden_qld(void) { return 2; }
int one_qld(void) { return helper(comm_qld) + hidden_qld() + (weak_missing_qld ? 100 : 0); }
",
        &["-fcommon", "-ffunction-sections", "-fPIE"],
    );
    compile_with(
        &dir,
        "two",
        "
#include <stdio.h>
__attribute__((noinline)) static int helper(int x) { return x * 10; }
int one_qld(void);
int main(void) { printf(\"%d %d\\n\", one_qld(), helper(4)); return 0; }
",
        &["-fPIE"],
    );
    qld_ok(
        &dir,
        &[
            "-r",
            "-o",
            "combined.o",
            "--defsym",
            "abs_qld=0x1234",
            "one.o",
            "two.o",
        ],
    );
    let header = readelf(&dir, &["-h", "-S", "-s", "-r", "combined.o"]);
    assert!(header.contains("REL (Relocatable file)"), "{header}");
    assert!(header.contains("There are no program headers") || !header.contains("LOAD"));
    assert!(header.contains("COM comm_qld"), "{header}");
    assert!(
        header.contains("WEAK   DEFAULT  UND weak_missing_qld"),
        "{header}"
    );
    assert!(header.contains("HIDDEN     "), "{header}");
    assert!(header.contains("ABS abs_qld"), "{header}");
    assert_eq!(header.matches(" helper").count(), 2, "{header}");
    assert!(header.contains(".rela.text.one_qld"), "{header}");
    cc_link_ok(&dir, &["-o", "out", "combined.o"]);
    assert_eq!(stdout_of(&dir, "out"), "3 40\n");

    // -d allocates the common symbol; -x drops the unreferenced locals.
    qld_ok(
        &dir,
        &["-r", "-d", "-x", "-o", "defined.o", "one.o", "two.o"],
    );
    let symbols = readelf(&dir, &["-s", "defined.o"]);
    assert!(!symbols.contains("COM comm_qld"), "{symbols}");
    assert!(symbols.contains("OBJECT  GLOBAL DEFAULT    "), "{symbols}");
    assert!(!symbols.contains("FILE"), "{symbols}");
    cc_link_ok(&dir, &["-o", "out2", "defined.o"]);
    assert_eq!(stdout_of(&dir, "out2"), "3 40\n");

    // --gc-sections needs roots with -r, as in GNU ld.
    let output = qld(&dir, &["-r", "--gc-sections", "-o", "gc.o", "one.o"]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("requires a defined symbol root"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    qld_ok(
        &dir,
        &[
            "-r",
            "--gc-sections",
            "-u",
            "hidden_qld",
            "-o",
            "gc.o",
            "one.o",
        ],
    );
    let kept = readelf(&dir, &["-S", "gc.o"]);
    assert!(kept.contains(".text.hidden_qld"), "{kept}");
    assert!(!kept.contains(".text.one_qld"), "{kept}");
}

#[test]
fn relocatable_output_uses_extended_section_numbering() {
    require!("as", "readelf");
    let dir = scratch("relocatable-many-sections");
    let mut source = String::from(
        ".globl _start\n.text\n_start:\n call f65999\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
    );
    for i in 0..66000 {
        source.push_str(&format!(
            ".section .text.f{i},\"ax\",@progbits\n.globl f{i}\nf{i}:\n mov ${}, %eax\n ret\n",
            i % 100
        ));
    }
    assemble(&dir, "many", &source);
    qld_ok(&dir, &["-r", "-o", "combined.o", "many.o"]);
    let header = readelf(&dir, &["-h", "combined.o"]);
    assert!(
        header.contains("Number of section headers:         0 ("),
        "{header}"
    );
    let symbols = readelf(&dir, &["-s", "combined.o"]);
    assert!(symbols.contains("GLOBAL DEFAULT 66004 f65999"), "{symbols}");
    qld_ok(&dir, &["-o", "out", "combined.o"]);
    assert_eq!(exit_code(&dir, "out"), 99);
}

#[test]
fn gnu_property_notes_merge_used_and_needed_bits() {
    require!("as", "readelf");
    let dir = scratch("property-notes");
    fs::write(dir.join("start.s"), EXIT_42).unwrap();
    fs::write(dir.join("other.s"), ".globl other\n.text\nother:\n ret\n").unwrap();
    for (object, source, used) in [
        ("start.o", "start.s", "yes"),
        ("used.o", "other.s", "yes"),
        ("unused.o", "other.s", "no"),
    ] {
        run_ok(
            &dir,
            "as",
            &[
                "--64",
                &format!("-mx86-used-note={used}"),
                "-o",
                object,
                source,
            ],
        );
    }
    qld_ok(
        &dir,
        &["-o", "both", "start.o", "used.o", "-z", "x86-64-v2"],
    );
    let notes = readelf(&dir, &["-n", "both"]);
    assert!(notes.contains("x86 ISA used"), "{notes}");
    assert!(notes.contains("x86 feature used"), "{notes}");
    assert!(notes.contains("x86 ISA needed: x86-64-v2"), "{notes}");
    assert_eq!(exit_code(&dir, "both"), 42);

    // "Used" bits survive only when every input has them.
    qld_ok(&dir, &["-o", "mixed", "start.o", "unused.o"]);
    let notes = readelf(&dir, &["-n", "mixed"]);
    assert!(!notes.contains("x86 ISA used"), "{notes}");
    qld_ok(&dir, &["-r", "-o", "combined.o", "start.o", "used.o"]);
    let notes = readelf(&dir, &["-n", "combined.o"]);
    assert!(notes.contains("x86 ISA used"), "{notes}");
}

// ---------------------------------------------------------------------------
// Real-project regressions (workstream W16).
// ---------------------------------------------------------------------------

/// An archive member beats a shared library that comes after its archive,
/// as in GNU ld (gcc's `-lgcc --as-needed -lgcc_s` relies on it for
/// `__popcountdi2`); weak references still bind to the shared library.
#[test]
fn archive_before_shared_library_is_extracted() {
    require!("cc", "ar", "readelf");
    let dir = scratch("archive-before-shared");
    compile_with(
        &dir,
        "shared",
        "int dup_qld(void) { return 1; }\nint weakonly_qld(void) { return 5; }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "helper",
        "int dup_qld(void) { return 1; }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "member_a",
        "int dup_qld(void) { return 2; }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "member_b",
        "int weakonly_qld(void) { return 6; }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "main",
        "#include <stdio.h>\nint dup_qld(void);\nint weakonly_qld(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", dup_qld(), weakonly_qld ? weakonly_qld() : 0); return 0; }\n",
        &["-fPIE"],
    );
    compile_with(
        &dir,
        "main2",
        "#include <stdio.h>\nint dup_qld(void);\nint main(void) { printf(\"%d\\n\", dup_qld()); return 0; }\n",
        &["-fPIE"],
    );
    run_ok(&dir, "ar", &["rcs", "libdup.a", "member_a.o", "member_b.o"]);
    cc_link_ok(&dir, &["-shared", "-o", "libdup.so", "shared.o"]);
    cc_link_ok(&dir, &["-shared", "-o", "libhelper.so", "helper.o"]);

    // Archive first: the member defining dup_qld is extracted; the weak
    // reference does not extract the other one and binds to the library.
    // --no-as-needed: some compilers (Ubuntu's gcc) default to --as-needed,
    // which drops a library referenced only weakly, in GNU ld too.
    cc_link_ok(
        &dir,
        &[
            "-o",
            "first",
            "main.o",
            "libdup.a",
            "-L.",
            "-Wl,--no-as-needed",
            "-ldup",
        ],
    );
    assert_eq!(stdout_of(&dir, "first"), "2 5\n");
    let dynsym = readelf(&dir, &["--dyn-syms", "first"]);
    assert!(!dynsym.contains("UND dup_qld"), "{dynsym}");
    assert!(dynsym.contains("UND weakonly_qld"), "{dynsym}");

    // Library first: it wins.
    cc_link_ok(
        &dir,
        &[
            "-o",
            "second",
            "main.o",
            "-L.",
            "-Wl,--no-as-needed",
            "-ldup",
            "libdup.a",
        ],
    );
    assert_eq!(stdout_of(&dir, "second"), "1 5\n");

    // An --as-needed library that only duplicates the archive is not needed.
    cc_link_ok(
        &dir,
        &[
            "-o",
            "third",
            "main2.o",
            "libdup.a",
            "-L.",
            "-Wl,--as-needed",
            "-lhelper",
        ],
    );
    assert_eq!(stdout_of(&dir, "third"), "2\n");
    let dynamic = readelf(&dir, &["-d", "third"]);
    assert!(!dynamic.contains("libhelper.so"), "{dynamic}");
}

/// `PT_TLS` starts on its alignment even when `.tdata` is less aligned than
/// `.tbss`: glibc places the block by `p_vaddr % p_align`, so local-exec
/// offsets were 4 bytes off (LLVM's unit tests crashed in
/// `timeTraceProfilerBegin`).
#[test]
fn tls_segment_starts_aligned() {
    require!("cc", "readelf");
    let dir = scratch("tls-segment-aligned");
    compile_with(
        &dir,
        "main",
        "#include <stdio.h>\n__thread int small_qld = 7;\n__thread void *ptr_qld;\n\
         __attribute__((noinline)) static int *addr(void) { return &small_qld; }\n\
         __attribute__((noinline)) static void **paddr(void) { return &ptr_qld; }\n\
         int main(void) { *paddr() = addr(); printf(\"%d %d\\n\", *addr(), *(int *)*paddr()); return 0; }\n",
        &["-fPIE"],
    );
    cc_link_ok(&dir, &["-pie", "-o", "out", "main.o"]);
    assert_eq!(stdout_of(&dir, "out"), "7 7\n");
    let segments = readelf(&dir, &["-l", "out"]);
    let tls = segments
        .lines()
        .find(|l| l.trim_start().starts_with("TLS"))
        .unwrap_or_else(|| panic!("no PT_TLS: {segments}"));
    let fields: Vec<&str> = tls.split_whitespace().collect();
    let vaddr = u64::from_str_radix(fields[2].trim_start_matches("0x"), 16).unwrap();
    let align = u64::from_str_radix(fields[7].trim_start_matches("0x"), 16).unwrap();
    assert_eq!(vaddr % align, 0, "{tls}");
}

/// Importing a weak data symbol also imports the strong symbol its library
/// defines at the same address, as GNU ld does (glibc's `environ` brings
/// `__environ`, `timezone` brings `__timezone`).
#[test]
fn weak_data_imports_bring_their_strong_alias() {
    require!("cc", "readelf");
    let dir = scratch("weak-data-alias");
    compile_with(
        &dir,
        "lib",
        "int strong_qld = 3;\nextern int weak_qld __attribute__((weak, alias(\"strong_qld\")));\n\
         int func_qld(void) { return 1; }\n\
         extern int weakfunc_qld(void) __attribute__((weak, alias(\"func_qld\")));\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "main",
        "#include <stdio.h>\nextern int weak_qld;\nint weakfunc_qld(void);\n\
         int main(void) { printf(\"%d %d\\n\", weak_qld, weakfunc_qld()); return 0; }\n",
        &["-fPIC"],
    );
    cc_link_ok(&dir, &["-shared", "-o", "libalias.so", "lib.o"]);
    for (output, kind) in [("out", "-pie"), ("libuser.so", "-shared")] {
        cc_link_ok(&dir, &[kind, "-o", output, "main.o", "-L.", "-lalias"]);
        let dynsym = readelf(&dir, &["--dyn-syms", output]);
        assert!(
            dynsym.contains("GLOBAL DEFAULT  UND strong_qld"),
            "{dynsym}"
        );
        // Functions have no such aliases.
        assert!(
            !dynsym.lines().any(|l| l.ends_with(" func_qld")),
            "{dynsym}"
        );
    }
    assert_eq!(stdout_of(&dir, "out"), "3 1\n");
}

/// An exported symbol in a non-allocated section keeps that section's index
/// in `.dynsym` (rustc's `rust_metadata_*` symbols in `.rustc`), as with GNU
/// ld, instead of becoming absolute.
#[test]
fn dynamic_symbols_in_non_allocated_sections_keep_their_section() {
    require!("as", "readelf");
    let dir = scratch("dynsym-nonalloc");
    assemble(
        &dir,
        "meta",
        "
    .section .meta_qld,\"\",@progbits
    .globl metadata_qld
    .type metadata_qld, @object
    .size metadata_qld, 4
metadata_qld:
    .long 1
    .text
    .globl code_qld
code_qld:
    ret
",
    );
    qld_ok(&dir, &["-shared", "-o", "libmeta.so", "meta.o"]);
    let sections = readelf(&dir, &["-S", "libmeta.so"]);
    let index = sections
        .lines()
        .find(|l| l.contains(" .meta_qld "))
        .and_then(|l| l.split('[').nth(1))
        .and_then(|l| l.split(']').next())
        .map(|n| n.trim().to_string())
        .unwrap_or_else(|| panic!("no .meta_qld: {sections}"));
    let dynsym = readelf(&dir, &["--dyn-syms", "libmeta.so"]);
    let line = dynsym
        .lines()
        .find(|l| l.ends_with(" metadata_qld"))
        .unwrap_or_else(|| panic!("metadata_qld not exported: {dynsym}"));
    let ndx = line.split_whitespace().nth(6).unwrap_or_default();
    assert_eq!(ndx, index, "{line}\n{sections}");
}

/// An executable exports the definitions that a dependency of its libraries
/// (not itself on the command line) defines or references, as GNU ld does:
/// LLVM's BUILD_SHARED_LIBS tools left template instances unexported, and a
/// callback looked up by an indirect dependency was not found at run time.
#[test]
fn transitive_dependencies_see_executable_definitions() {
    require!("cc", "readelf");
    let dir = scratch("transitive-exports");
    compile_with(
        &dir,
        "base",
        "int callback_qld(void);\nint tmpl_qld(void) __attribute__((weak));\n\
         int tmpl_qld(void) { return 1; }\n\
         int base_call(void) { return callback_qld() + tmpl_qld(); }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "mid",
        "int base_call(void);\nint mid_call(void) { return base_call(); }\n",
        &["-fPIC"],
    );
    compile_with(
        &dir,
        "main",
        "#include <stdio.h>\nint mid_call(void);\nint callback_qld(void) { return 40; }\n\
         int tmpl_qld(void) __attribute__((weak));\nint tmpl_qld(void) { return 2; }\n\
         int main(void) { printf(\"%d\\n\", mid_call() + tmpl_qld() - 2); return 0; }\n",
        &["-fPIE"],
    );
    cc_link_ok(&dir, &["-shared", "-o", "libbase.so", "base.o"]);
    cc_link_ok(
        &dir,
        &["-shared", "-o", "libmid.so", "mid.o", "-L.", "-lbase"],
    );
    cc_link_ok(
        &dir,
        &[
            "-pie",
            "-o",
            "out",
            "main.o",
            "-L.",
            "-lmid",
            "-Wl,-rpath-link,.",
        ],
    );
    let dynsym = readelf(&dir, &["--dyn-syms", "out"]);
    let exported = |name: &str| {
        dynsym
            .lines()
            .any(|l| l.ends_with(&format!(" {name}")) && !l.contains(" UND "))
    };
    assert!(exported("callback_qld"), "{dynsym}");
    assert!(exported("tmpl_qld"), "{dynsym}");
    // libbase's own references bind to the executable's definitions.
    assert_eq!(stdout_of(&dir, "out"), "42\n");
}

/// A shared object for the `.dynamic`/`.dynstr`/`.symtab` comparisons with
/// GNU ld: names that are tails of other names, and two versions.
const TAILS_S: &str = "
    .text
    .globl puts_all_qld, all_qld, uts_all_qld, other_qld
    .type puts_all_qld, @function
puts_all_qld: ret
    .type all_qld, @function
all_qld: ret
    .type uts_all_qld, @function
uts_all_qld: ret
    .type other_qld, @function
other_qld: call undefined_all_qld@PLT
    ret
    .data
    .p2align 3
    .quad puts_all_qld
    .byte 0
    .quad .data
";

const TAILS_MAP: &str = "QLD_1 { global: all_qld; puts_all_qld; };\n\
                         QLD_1_1 { global: uts_all_qld; other_qld; } QLD_1;\n";

/// The `(tag name)` column of `readelf -d`.
fn dynamic_tags(dir: &Path, file: &str) -> Vec<String> {
    readelf(dir, &["-d", file])
        .lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once('(')?;
            let (tag, _) = rest.split_once(')')?;
            Some(tag.to_owned())
        })
        .collect()
}

/// The type of every dynamic relocation of `file`, in order.
fn relocation_types(dir: &Path, file: &str) -> Vec<String> {
    readelf(dir, &["-rW", file])
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields
                .get(2)
                .filter(|kind| kind.starts_with("R_"))
                .map(|kind| (*kind).to_owned())
        })
        .collect()
}

/// The size of section `name` of `file`.
fn section_size(dir: &Path, file: &str, name: &str) -> u64 {
    let headers = readelf(dir, &["-S", file]);
    let line = headers
        .lines()
        .find(|line| line.split_whitespace().any(|word| word == name))
        .unwrap_or_else(|| panic!("no {name} in {file}: {headers}"));
    let after = line.split_once(name).unwrap().1;
    let size = after.split_whitespace().nth(3).unwrap();
    u64::from_str_radix(size, 16).unwrap()
}

/// `.dynstr` shares the bytes of a name that is the tail of another one,
/// as GNU ld does: the table has GNU ld's size, and every name still reads
/// back.
#[test]
fn dynstr_is_tail_merged() {
    require!("as", "readelf");
    let dir = scratch("dynstr-tails");
    assemble(&dir, "tails", TAILS_S);
    fs::write(dir.join("tails.map"), TAILS_MAP).unwrap();
    let args = [
        "-shared",
        "tails.o",
        "--version-script=tails.map",
        "-soname",
        "libtails_qld.so",
        "-rpath",
        "qld.so",
    ];
    let mut qld_args = args.to_vec();
    qld_args.extend_from_slice(&["-o", "libtails.so"]);
    qld_ok(&dir, &qld_args);
    let strings = readelf(&dir, &["-p", ".dynstr", "libtails.so"]);
    let listed: Vec<&str> = strings
        .lines()
        .filter_map(|line| line.split_once("]  ").map(|(_, text)| text))
        .collect();
    // `all_qld` and `uts_all_qld` are inside `puts_all_qld`, the run path
    // is inside the soname and `QLD_1` has no bytes of its own beside
    // `QLD_1_1`... which it is a head of, not a tail: it stays.
    for merged in ["all_qld", "uts_all_qld", "qld.so"] {
        assert!(!listed.contains(&merged), "{merged} is merged: {strings}");
    }
    for kept in [
        "puts_all_qld",
        "undefined_all_qld",
        "libtails_qld.so",
        "QLD_1",
        "QLD_1_1",
    ] {
        assert!(listed.contains(&kept), "{kept}: {strings}");
    }
    let info = readelf(&dir, &["--dyn-syms", "-d", "-V", "libtails.so"]);
    for name in [
        " all_qld@@QLD_1",
        " puts_all_qld@@QLD_1",
        " uts_all_qld@@QLD_1_1",
        " other_qld@@QLD_1_1",
        " undefined_all_qld",
        "Library soname: [libtails_qld.so]",
        "Library runpath: [qld.so]",
        "Name: QLD_1_1",
        "Parent 1: QLD_1",
    ] {
        assert!(info.contains(name), "{name}: {info}");
    }
    if tool("ld.bfd").is_none() {
        println!("SKIPPED: the comparison with GNU ld (ld.bfd not found)");
        return;
    }
    let mut gnu_args = args.to_vec();
    gnu_args.extend_from_slice(&["-o", "libtails-gnu.so"]);
    run_ok(&dir, "ld.bfd", &gnu_args);
    assert_eq!(
        section_size(&dir, "libtails.so", ".dynstr"),
        section_size(&dir, "libtails-gnu.so", ".dynstr"),
        "{strings}\n{}",
        readelf(&dir, &["-p", ".dynstr", "libtails-gnu.so"])
    );
}

/// `.dynamic` lists its tags in GNU ld's order, which `readelf -d` shows,
/// and has GNU ld's size: room for the tags, a null tag and five spare
/// entries by default (`--spare-dynamic-tags`), of which `DT_RELACOUNT`
/// takes the first.
#[test]
fn dynamic_tags_follow_gnu_ld_order() {
    require!("as", "readelf", "ld.bfd");
    let dir = scratch("dynamic-order");
    assemble(&dir, "tails", TAILS_S);
    fs::write(dir.join("tails.map"), TAILS_MAP).unwrap();
    assemble(
        &dir,
        "arrays",
        "
    .section .init_array,\"aw\",@init_array
    .quad 0
    .section .fini_array,\"aw\",@fini_array
    .quad 0
    .section .preinit_array,\"aw\",@preinit_array
    .quad 0
    .text
    .globl _start, _init, _fini
_start: ret
_init: ret
_fini: ret
",
    );
    qld_ok(
        &dir,
        &[
            "-shared",
            "-o",
            "libdep.so",
            "arrays.o",
            "-soname",
            "libdep.so",
        ],
    );
    let cases: &[&[&str]] = &[
        &[
            "-shared",
            "tails.o",
            "--version-script=tails.map",
            "-soname",
            "libtails_qld.so",
            "-rpath",
            "/qld",
            "-Bsymbolic",
            "-f",
            "aux1",
            "-f",
            "aux2",
            "-F",
            "filter",
            "--hash-style=both",
            "-z",
            "now",
            "-z",
            "nodelete",
            "libdep.so",
        ],
        // GNU ld refuses `.preinit_array` in a shared object.
        &[
            "-shared",
            "tails.o",
            "-z",
            "pack-relative-relocs",
            "--disable-new-dtags",
            "-rpath",
            "/qld",
            "--hash-style=sysv",
        ],
        // A call to a symbol left undefined gets a PLT entry nothing
        // binds, with an `R_X86_64_NONE` in `.rela.plt` (GNU ld's x86
        // backends).
        &[
            "-pie",
            "tails.o",
            "arrays.o",
            "libdep.so",
            "-z",
            "origin",
            "--unresolved-symbols=ignore-all",
        ],
        &[
            "tails.o",
            "arrays.o",
            "libdep.so",
            "--unresolved-symbols=ignore-all",
        ],
    ];
    // The `DT_RELR` entries reserved for relocations none of which could
    // be packed were seen with GNU ld 2.46.
    let gnu_version = common::fixture::binutils_version(Path::new("ld.bfd"));
    for case in cases {
        let compare_size = gnu_version >= Some((2, 46)) || !case.contains(&"pack-relative-relocs");
        // Distributions build GNU ld with other default hash styles
        // (Ubuntu's writes both).
        let mut case = case.to_vec();
        if !case.iter().any(|arg| arg.starts_with("--hash-style")) {
            case.push("--hash-style=gnu");
        }
        let mut args = case.clone();
        args.extend_from_slice(&["-o", "out-qld"]);
        qld_ok(&dir, &args);
        let mut args = case.to_vec();
        args.extend_from_slice(&["-o", "out-gnu"]);
        run_ok(&dir, "ld.bfd", &args);
        let ours = dynamic_tags(&dir, "out-qld");
        assert!(ours.len() > 8, "{ours:?}");
        assert_eq!(ours, dynamic_tags(&dir, "out-gnu"), "{case:?}");
        let size = section_size(&dir, "out-qld", ".dynamic");
        if compare_size {
            assert_eq!(size, section_size(&dir, "out-gnu", ".dynamic"), "{case:?}");
        }
        assert_eq!(
            relocation_types(&dir, "out-qld"),
            relocation_types(&dir, "out-gnu"),
            "{case:?}"
        );
        for spare in [1, 5, 7] {
            let option = format!("--spare-dynamic-tags={spare}");
            let mut args = case.to_vec();
            args.extend_from_slice(&[option.as_str(), "-o", "out-spare"]);
            qld_ok(&dir, &args);
            args.truncate(args.len() - 2);
            args.extend_from_slice(&["-o", "out-spare-gnu"]);
            run_ok(&dir, "ld.bfd", &args);
            assert_eq!(dynamic_tags(&dir, "out-spare"), ours);
            if compare_size {
                assert_eq!(
                    section_size(&dir, "out-spare", ".dynamic"),
                    section_size(&dir, "out-spare-gnu", ".dynamic"),
                    "{case:?} {option}"
                );
            }
        }
        // With no spare entries, a null tag still ends the table, where
        // GNU ld leaves it out when `DT_RELACOUNT` takes its place.
        let mut args = case.to_vec();
        args.extend_from_slice(&["--spare-dynamic-tags=0", "-o", "out-spare"]);
        qld_ok(&dir, &args);
        let entries = u64::try_from(ours.len()).unwrap();
        let size = section_size(&dir, "out-spare", ".dynamic");
        assert!(size >= entries * 16, "{case:?}: {size}");
    }
}

#[test]
fn version_scripts_govern_executable_exports() {
    require!("as", "readelf");
    let dir = scratch("executable-versions");
    assemble(
        &dir,
        "app",
        ".globl _start, exported, private\n_start: ret\nexported: ret\nprivate: ret\n",
    );
    for (script, name) in [
        ("APP_1 { global: exported; local: *; };", "exported@@APP_1"),
        ("{ global: exported; local: *; };", "exported"),
    ] {
        fs::write(dir.join("app.map"), script).unwrap();
        qld_ok(
            &dir,
            &[
                "-pie",
                "-E",
                "--version-script=app.map",
                "app.o",
                "-o",
                "app",
            ],
        );
        let dynsyms = readelf(&dir, &["--dyn-syms", "app"]);
        assert!(
            dynsyms
                .lines()
                .any(|l| l.split_whitespace().last() == Some(name)),
            "{dynsyms}"
        );
        assert!(
            !dynsyms.contains("private") && !dynsyms.contains("_start"),
            "{dynsyms}"
        );
    }
}

/// Each version a version script defines gets an absolute `STT_OBJECT`
/// symbol in `.symtab` as well as in `.dynsym`, as with GNU ld.
#[test]
fn version_definitions_get_symtab_symbols() {
    require!("as", "readelf");
    let dir = scratch("version-symbols");
    assemble(&dir, "tails", TAILS_S);
    fs::write(dir.join("tails.map"), TAILS_MAP).unwrap();
    let rows = |file: &str| -> Vec<String> {
        let mut rows: Vec<String> = readelf(&dir, &["-s", file])
            .lines()
            .filter(|line| line.contains(" ABS QLD_1"))
            .map(|line| {
                line.split_whitespace()
                    .skip(1)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        rows.sort();
        rows
    };
    let args = ["-shared", "tails.o", "--version-script=tails.map"];
    let mut qld_args = args.to_vec();
    qld_args.extend_from_slice(&["-o", "libver.so"]);
    qld_ok(&dir, &qld_args);
    let ours = rows("libver.so");
    // Two tables, two versions.
    assert_eq!(
        ours,
        [
            "0000000000000000 0 OBJECT GLOBAL DEFAULT ABS QLD_1",
            "0000000000000000 0 OBJECT GLOBAL DEFAULT ABS QLD_1",
            "0000000000000000 0 OBJECT GLOBAL DEFAULT ABS QLD_1_1",
            "0000000000000000 0 OBJECT GLOBAL DEFAULT ABS QLD_1_1",
        ]
    );
    // The other names of the table are intact after the added block.
    let table = readelf(&dir, &["-s", "libver.so"]);
    for name in ["puts_all_qld", "other_qld", "undefined_all_qld"] {
        assert!(
            table.lines().filter(|l| l.contains(name)).count() >= 2,
            "{table}"
        );
    }
    // `-s` drops them with the table, `--strip-debug` keeps them.
    qld_ok(
        &dir,
        &[
            "-shared",
            "-s",
            "tails.o",
            "--version-script=tails.map",
            "-o",
            "s.so",
        ],
    );
    assert_eq!(rows("s.so").len(), 2);
    if tool("ld.bfd").is_none() {
        println!("SKIPPED: the comparison with GNU ld (ld.bfd not found)");
        return;
    }
    let mut gnu_args = args.to_vec();
    gnu_args.extend_from_slice(&["-o", "libver-gnu.so"]);
    run_ok(&dir, "ld.bfd", &gnu_args);
    assert_eq!(ours, rows("libver-gnu.so"));
}

/// The output sections of `file` as `name flags size`, in order. qld's own
/// `.comment` and the tables GNU ld lays out elsewhere are left out.
fn section_list(dir: &Path, file: &str) -> Vec<String> {
    readelf(dir, &["-S", file])
        .lines()
        .filter_map(|line| line.split_once("] ").map(|(_, rest)| rest))
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (name, size) = (*fields.first()?, *fields.get(4)?);
            let ignored = [
                "Name",
                "NULL",
                ".comment",
                ".symtab",
                ".strtab",
                ".shstrtab",
                ".note.gnu.property",
            ];
            (!ignored.contains(&name)).then(|| {
                let size = size.trim_start_matches('0');
                format!("{name} {size}")
            })
        })
        .collect()
}

/// Links with qld and, where it is installed, with GNU ld, which has to
/// agree on what `look` finds. Returns that.
fn agree_with_gnu(dir: &Path, args: &[&str], look: impl Fn(&str) -> Vec<String>) -> Vec<String> {
    let mut all = args.to_vec();
    all.extend_from_slice(&["-o", "ours"]);
    qld_ok(dir, &all);
    let ours = look("ours");
    if tool("ld.bfd").is_none() {
        println!("SKIPPED: the comparison with GNU ld (ld.bfd not found)");
        return ours;
    }
    let mut all = args.to_vec();
    all.extend_from_slice(&["-o", "theirs"]);
    run_ok(dir, "ld.bfd", &all);
    assert_eq!(ours, look("theirs"), "GNU ld differs for {args:?}");
    ours
}

const UNIQUE: &str = "
    .globl _start
    .text
_start:
    ret
    .section .text.a,\"ax\"
    .byte 1
    .section foo,\"aw\"
    .long 1
    .section .odd,\"a\"
    .long 9
    .section .data.x,\"aw\"
    .long 7
    .section .other.x,\"\"
    .long 7
";

/// `--unique` keeps orphan sections of one name apart; `--unique=PATTERN`
/// does so for the named input sections, whatever the script says of them.
#[test]
fn unique_sections() {
    require!("as", "readelf");
    let dir = scratch("unique");
    assemble(&dir, "a", UNIQUE);
    assemble(&dir, "b", &UNIQUE.replace("_start", "other"));
    fs::write(
        dir.join("u.ld"),
        "SECTIONS { . = 0x10000; .text : { *(.text .text.*) } .data : { *(.data .data.*) }\n\
         /DISCARD/ : { *(.other.x) } }\n",
    )
    .unwrap();
    let list = |args: &[&str]| {
        let mut all = vec!["a.o", "b.o"];
        all.extend_from_slice(args);
        agree_with_gnu(&dir, &all, |file| {
            let mut sections = section_list(&dir, file);
            // Where `-r` puts orphans changed between GNU ld 2.42 and 2.46.
            if args.contains(&"-r") {
                sections.sort();
            }
            sections
        })
    };
    let count = |list: &[String], name: &str| {
        list.iter()
            .filter(|s| s.split(' ').next() == Some(name))
            .count()
    };
    let plain = list(&[]);
    assert_eq!((count(&plain, "foo"), count(&plain, ".odd")), (1, 1));
    // Orphans only: `.data.x` and `.text.a` have a place of their own.
    let orphans = list(&["--unique"]);
    assert_eq!((count(&orphans, "foo"), count(&orphans, ".odd")), (2, 2));
    assert_eq!(
        (count(&orphans, ".data.x"), count(&orphans, ".text")),
        (0, 1)
    );
    let named = list(&["--unique=.text.a", "--unique=f*"]);
    assert_eq!((count(&named, ".text.a"), count(&named, "foo")), (2, 2));
    assert_eq!(count(&named, ".odd"), 1);

    let script = list(&["-T", "u.ld", "--unique"]);
    assert_eq!((count(&script, "foo"), count(&script, ".other.x")), (2, 0));
    // Even `/DISCARD/` does not match a section named by the option.
    let script = list(&["-T", "u.ld", "--unique=.data.x", "--unique=.other.x"]);
    assert_eq!(count(&script, ".data.x"), 2);
    assert_eq!((count(&script, ".other.x"), count(&script, "foo")), (2, 1));

    let relocatable = list(&["-r", "--unique"]);
    assert_eq!(count(&relocatable, "foo"), 2);
    let relocatable = list(&["-r", "--unique=.data.x"]);
    assert_eq!(count(&relocatable, ".data.x"), 2);
}

/// A common symbol extracts an archive member that defines it for real, as
/// in GNU ld, and does not under lld's `--no-fortran-common`.
#[test]
fn commons_extract_archive_definitions() {
    require!("as", "ar", "nm");
    let dir = scratch("fortran-common");
    assemble(
        &dir,
        "main",
        ".globl _start\n_start: mov blk(%rip), %eax\n ret\n.comm blk,4,4\n",
    );
    assemble(&dir, "data", ".data\n.globl blk\nblk: .long 42\n");
    assemble(&dir, "weak", ".data\n.weak blk\nblk: .long 42\n");
    assemble(&dir, "func", ".globl blk\n.type blk,@function\nblk: ret\n");
    assemble(&dir, "common", ".comm blk,64,4\n");
    for member in ["data", "weak", "func", "common"] {
        run_ok(
            &dir,
            "ar",
            &["rc", &format!("lib{member}.a"), &format!("{member}.o")],
        );
    }
    let kind = |file: &str| -> Vec<String> {
        run_ok(&dir, "nm", &[file])
            .lines()
            .filter(|line| line.ends_with(" blk"))
            .filter_map(|line| line.split_whitespace().nth(1).map(str::to_string))
            .collect()
    };
    let link = |args: &[&str]| agree_with_gnu(&dir, args, kind);
    assert_eq!(link(&["main.o", "libdata.a"]), ["D"]);
    qld_ok(
        &dir,
        &["--why-extract=why", "main.o", "libdata.a", "-o", "common"],
    );
    let why = fs::read_to_string(dir.join("why")).unwrap();
    assert!(why.contains("main.o\tlibdata.a(data.o)\tblk\n"), "{why}");
    // An archive before the common symbol, and members that hold no data
    // definition, do not count.
    assert_eq!(link(&["libdata.a", "main.o"]), ["B"]);
    assert_eq!(link(&["main.o", "libweak.a"]), ["B"]);
    assert_eq!(link(&["main.o", "libfunc.a"]), ["B"]);
    assert_eq!(link(&["main.o", "libcommon.a"]), ["B"]);

    qld_ok(
        &dir,
        &["--no-fortran-common", "main.o", "libdata.a", "-o", "ours"],
    );
    assert_eq!(kind("ours"), ["B"]);
    if tool("ld.lld").is_some() {
        let args = ["--no-fortran-common", "main.o", "libdata.a", "-o", "theirs"];
        run_ok(&dir, "ld.lld", &args);
        assert_eq!(kind("theirs"), ["B"]);
    }
}

/// `--no-define-common` leaves the common symbols of a shared library to
/// the program that loads it.
#[test]
fn no_define_common() {
    require!("as", "nm");
    let dir = scratch("no-define-common");
    assemble(
        &dir,
        "a",
        ".globl f\nf: mov blk@GOTPCREL(%rip), %rax\n ret\n.data\n.quad blk\n.comm blk,64,32\n",
    );
    fs::write(dir.join("inhibit.ld"), "INHIBIT_COMMON_ALLOCATION\n").unwrap();
    let dynamic = |file: &str| -> Vec<String> {
        run_ok(&dir, "nm", &["-D", file])
            .lines()
            .filter(|line| line.ends_with(" blk"))
            .map(|line| line.trim().to_string())
            .collect()
    };
    assert_eq!(
        agree_with_gnu(&dir, &["-shared", "--no-define-common", "a.o"], dynamic),
        ["U blk"]
    );
    // The script command is the same thing (GNU ld 2.46 aborts on it here).
    qld_ok(&dir, &["-shared", "inhibit.ld", "a.o", "-o", "ours"]);
    assert_eq!(dynamic("ours"), ["U blk"]);

    let refused = "--no-define-common may not be used without -shared";
    let gnu = tool("ld.bfd").is_some();
    for (args, message) in [
        (&["--no-define-common", "a.o", "-o", "x"][..], refused),
        (
            &[
                "-shared",
                "--no-define-common",
                "-z",
                "defs",
                "a.o",
                "-o",
                "x",
            ][..],
            "blk",
        ),
    ] {
        let mut linkers = vec![env!("CARGO_BIN_EXE_qld")];
        if gnu {
            linkers.push("ld.bfd");
        }
        for linker in linkers {
            let output = run(&dir, linker, args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{linker} {args:?}");
            assert!(stderr.contains(message), "{linker}: {stderr}");
        }
    }
}

/// `--execute-only` drops the read permission of AArch64 code segments, and
/// refuses data that would land in one, with lld's messages.
#[test]
fn execute_only() {
    require!("clang", "readelf", "as");
    let dir = scratch("execute-only");
    let build = |name: &str, source: &str| {
        fs::write(dir.join(format!("{name}.s")), source).unwrap();
        run(
            &dir,
            "clang",
            &[
                "--target=aarch64-linux-gnu",
                "-c",
                &format!("{name}.s"),
                "-o",
                &format!("{name}.o"),
            ],
        )
        .status
        .success()
    };
    if !build(
        "a",
        ".globl _start\n_start: ret\n.section .rodata,\"a\"\n.word 1\n.data\n.word 2\n",
    ) || !build("d", ".section .code.x,\"a\"\n.word 6\n")
    {
        println!("SKIPPED: clang has no AArch64 target");
        return;
    }
    assemble(&dir, "x86", EXIT_42);
    fs::write(
        dir.join("mix.ld"),
        "SECTIONS { . = 0x10000; .rodata : { *(.rodata) } . = 0x20000;\n\
         .text : { *(.text*) *(.code.x) } . = 0x30000; .data : { *(.data) } }\n",
    )
    .unwrap();
    let flags = |file: &str| -> Vec<String> {
        readelf(&dir, &["-l", file])
            .lines()
            .filter(|line| line.trim_start().starts_with("LOAD"))
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields[6..fields.len() - 1].concat()
            })
            .collect()
    };
    let lld = tool("ld.lld").is_some();
    if !lld {
        println!("SKIPPED: the comparison with lld (ld.lld not found)");
    }
    qld_ok(&dir, &["--execute-only", "a.o", "-o", "ours"]);
    assert_eq!(flags("ours"), ["R", "E", "R", "RW"]);
    qld_ok(
        &dir,
        &["--execute-only", "--no-execute-only", "a.o", "-o", "ours"],
    );
    assert!(flags("ours").contains(&"RE".to_string()));
    qld_ok(
        &dir,
        &["--execute-only", "-T", "mix.ld", "a.o", "-o", "ours"],
    );
    assert_eq!(flags("ours"), ["R", "E", "RW"]);
    if lld {
        let args = ["--execute-only", "-T", "mix.ld", "a.o", "-o", "theirs"];
        run_ok(&dir, "ld.lld", &args);
        assert_eq!(flags("theirs"), ["R", "E", "RW"]);
    }
    for (args, message) in [
        (
            &["-T", "mix.ld", "a.o", "d.o"][..],
            "error: cannot place d.o:(.code.x) into .text: --execute-only does not support \
             intermingling data and code",
        ),
        (
            &["--no-rosegment", "a.o"][..],
            "error: --execute-only and --no-rosegment cannot be used together",
        ),
        (
            &["x86.o"][..],
            "error: --execute-only is only supported on AArch64 targets",
        ),
    ] {
        let mut all = vec!["--execute-only", "-o", "x"];
        all.extend_from_slice(args);
        let mut linkers = vec![env!("CARGO_BIN_EXE_qld")];
        if lld {
            linkers.push("ld.lld");
        }
        for linker in linkers {
            let output = run(&dir, linker, &all);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{linker}: {stderr}");
            assert!(stderr.contains(message), "{linker}: {stderr}");
        }
    }
}

/// The major version of `ld.lld`, if there is one.
fn lld_version(dir: &Path) -> Option<u32> {
    tool("ld.lld")?;
    let text = run(dir, "ld.lld", &["--version"]);
    let text = String::from_utf8_lossy(&text.stdout).into_owned();
    let version = text.split_once("LLD ")?.1;
    version.split('.').next()?.parse().ok()
}

/// `--compress-sections` compresses the sections a glob names, in linked
/// and relocatable output, and leaves the others alone; allocated ones
/// cannot be compressed.
#[test]
fn compress_sections_by_name() {
    require!("as", "readelf", "objcopy");
    let dir = scratch("compress-sections");
    assemble(
        &dir,
        "a",
        "\t.globl _start\n_start:\n\tret\n\
         \t.section notes_a,\"\",@progbits\nna:\n\t.fill 4000,1,65\n\t.quad na\n\
         \t.section notes_b,\"\",@progbits\n\t.fill 4000,1,66\n\
         \t.section .debug_str,\"MS\",@progbits,1\n\t.fill 4000,1,67\n\t.byte 0\n\
         \t.section loaded,\"a\",@progbits\n\t.fill 4000,1,68\n",
    );
    let compressed = |file: &str| -> Vec<String> {
        readelf(&dir, &["-SW", file])
            .lines()
            .filter_map(|line| line.split_once(']'))
            .map(|(_, rest)| rest.split_whitespace().collect::<Vec<_>>())
            .filter(|fields| fields.len() == 10 && fields[6].contains('C'))
            .map(|fields| fields[0].to_owned())
            .collect()
    };
    let mut linkers = vec![env!("CARGO_BIN_EXE_qld")];
    // lld takes `--compress-sections` since version 19, and with `-r` since
    // version 20.
    if lld_version(&dir).is_some_and(|version| version >= 20) {
        linkers.push("ld.lld");
    }
    for linker in linkers {
        for relocatable in [false, true] {
            let link = |extra: &[&str]| {
                let mut args = vec!["a.o", "-o", "out"];
                if relocatable {
                    args.push("-r");
                }
                args.extend_from_slice(extra);
                run(&dir, linker, &args)
            };
            for (extra, expected) in [
                (&["--compress-sections=notes_a=zlib"][..], &["notes_a"][..]),
                (
                    &["--compress-sections", "notes_*=zlib:9"],
                    &["notes_a", "notes_b"],
                ),
                // The last rule that matches counts.
                (
                    &[
                        "--compress-sections=notes_*=zlib",
                        "--compress-sections=notes_a=none",
                    ],
                    &["notes_b"],
                ),
                (
                    &[
                        "--compress-debug-sections=zlib",
                        "--compress-sections=.debug_*=none",
                    ],
                    &[],
                ),
                (&["--compress-sections=.debug_s*=zlib"], &[".debug_str"]),
            ] {
                let output = link(extra);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(output.status.success(), "{linker} {extra:?}: {stderr}");
                assert_eq!(compressed("out"), expected, "{linker} {extra:?}");
                // The contents survive, relocations included.
                link(&["-o", "plain"]);
                for section in ["notes_a", "notes_b", ".debug_str"] {
                    let contents = |file: &str| {
                        let dump = format!("{section}=dump");
                        run_ok(&dir, "objcopy", &["--dump-section", &dump, file, "copy"]);
                        let data = fs::read(dir.join("dump")).unwrap();
                        // `Elf64_Chdr`: ELFCOMPRESS_ZLIB, and the size.
                        if data[..8] != [1, 0, 0, 0, 0, 0, 0, 0] {
                            return data;
                        }
                        let size = u64::from_le_bytes(data[8..16].try_into().unwrap());
                        let mut out = vec![0; usize::try_from(size).unwrap()];
                        qld::debug::compress::Codec::Zlib
                            .decompress_into(&data[24..], &mut out)
                            .unwrap();
                        out
                    };
                    assert!(contents("out") == contents("plain"), "{section} {extra:?}");
                }
            }
            for bad in ["loaded=zlib", "notes_a", "notes_a=lz4", "notes_a=zlib:x"] {
                let output = link(&["--compress-sections", bad]);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!output.status.success(), "{linker} accepts {bad}");
                assert!(!stderr.contains("panicked"), "{stderr}");
            }
        }
    }
    let output = qld(
        &dir,
        &["a.o", "-o", "out", "--compress-sections=loaded=zlib"],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("loaded") && stderr.contains("SHF_ALLOC"),
        "{stderr}"
    );
}

/// `-z rewrite-endbr`, as in mold: an `endbr64` at the start of a function
/// whose address nothing takes becomes a nop.
#[test]
fn rewrite_endbr_removes_unused_landing_pads() {
    require!("as", "readelf", "objcopy");
    let dir = scratch("rewrite-endbr");
    let mut source = String::from(
        "\t.text\n\t.globl _start\n\t.type _start,@function\n_start:\n\tendbr64\n\
         \tcall called\n\tcall padded\n\tleaq taken(%rip), %rbx\n\tcall *%rbx\n\
         \tcall *pointer(%rip)\n\tcall *got@GOTPCREL(%rip)\n\
         \tmovl $60, %eax\n\txorl %edi, %edi\n\tsyscall\n",
    );
    // Each function ends in bytes that show where it is.
    for (name, id) in [
        ("called", 1),
        ("taken", 2),
        ("stored", 3),
        ("got", 4),
        ("hidden_unused", 5),
        ("inside", 6),
    ] {
        source += &format!(
            "\t.balign 16\n\t.globl {name}\n\t.type {name},@function\n{name}:\n\tendbr64\n\tret\n\t.byte 0xaa, {id}\n"
        );
    }
    // Not at the start of a function: kept.
    source += "\tnop\n\tendbr64\n\t.byte 0xaa, 7\n\t.hidden hidden_unused\n\
               \t.section .text.padded,\"ax\"\n\t.balign 16\n\t.globl padded\n\
               \t.type padded,@function\npadded:\n\tendbr64\n\tret\n\t.byte 0xaa, 8\n\
               \t.data\npointer:\n\t.quad stored\n";
    assemble(&dir, "a", &source);
    // Nothing in a shared object may address `taken` directly.
    assemble(
        &dir,
        "s",
        &source.replace("leaq taken(%rip)", "leaq pointer(%rip)"),
    );
    // A second object, so that the padding of the first gets merged.
    assemble(
        &dir,
        "b",
        "\t.text\n\t.balign 64\n\t.globl other\n\t.type other,@function\nother:\n\tendbr64\n\tret\n\t.byte 0xaa, 9\n",
    );
    let pads = |file: &str| -> Vec<(u8, bool)> {
        run_ok(
            &dir,
            "objcopy",
            &["--dump-section", ".text=text", file, "copy"],
        );
        let text = fs::read(dir.join("text")).unwrap();
        let mut found: Vec<(u8, bool)> = text
            .windows(7)
            .filter(|w| w[5] == 0xaa && w[4] == 0xc3 || w[4] == 0xaa && w[5] == 7)
            .map(|w| {
                let id = if w[4] == 0xaa { w[5] } else { w[6] };
                let kept = w[..4] == [0xf3, 0x0f, 0x1e, 0xfa];
                assert!(kept || w[..4] == [0x0f, 0x1f, 0x40, 0x00], "{w:x?}");
                (id, kept)
            })
            .collect();
        found.sort_unstable();
        found
    };
    let kept = |ids: &[u8]| {
        (1..=9)
            .map(|id| (id, ids.contains(&id)))
            .collect::<Vec<_>>()
    };
    for (args, expected) in [
        (&["a.o", "b.o"][..], &[1, 2, 3, 4, 5, 6, 7, 8, 9][..]),
        (&["a.o", "b.o", "-z", "rewrite-endbr"], &[2, 3, 7]),
        (&["-pie", "a.o", "b.o", "-z", "rewrite-endbr"], &[2, 3, 7]),
        (
            &[
                "--gc-sections",
                "a.o",
                "b.o",
                "-z",
                "rewrite-endbr",
                "-u",
                "other",
            ],
            &[2, 3, 7],
        ),
        // Other modules may take the address of what is exported.
        (
            &["-shared", "s.o", "b.o", "-z", "rewrite-endbr"],
            &[1, 2, 3, 4, 6, 7, 8, 9],
        ),
    ] {
        let mut line = vec!["-o", "out"];
        line.extend_from_slice(args);
        let output = qld(&dir, &line);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        let mut pads = pads("out");
        // The address a relaxed GOT load forms counts, whether or not the
        // linker relaxed it.
        let got = pads.iter().position(|(id, _)| *id == 4).unwrap();
        assert!(pads[got].1, "{args:?}: {pads:?}");
        pads[got].1 = expected.contains(&4);
        assert_eq!(pads, kept(expected), "{args:?}");
        if args[0] != "-shared" {
            assert_eq!(exit_code(&dir, "out"), 0);
        }
    }
}

/// `-z gcs=` (AArch64), `-z zicfilp=` and `-z zicfiss=` (RISC-V) mark the
/// output with control-flow protection features, or take the mark away, as
/// lld does.
#[test]
fn protection_features_by_option() {
    require!("clang", "llvm-readelf");
    let dir = scratch("protection-features");
    let object = |name: &str, target: &str, kind: u32, features: Option<u32>, body: &str| {
        let note = features.map_or(String::new(), |features| {
            format!(
                "\t.section .note.gnu.property,\"a\"\n\t.balign 8\n\t.long 4, 16, 5\n\
                 \t.asciz \"GNU\"\n\t.long {kind:#x}, 4, {features}, 0\n"
            )
        });
        fs::write(dir.join(format!("{name}.s")), format!("{body}{note}")).unwrap();
        let output = run(
            &dir,
            "clang",
            &[
                &format!("--target={target}-linux-gnu"),
                "-c",
                &format!("{name}.s"),
                "-o",
                &format!("{name}.o"),
            ],
        );
        output.status.success()
    };
    let start = "\t.text\n\t.globl _start\n_start:\n\tnop\n";
    let call = "\t.text\n\t.globl _start\n_start:\n\tcall imported\n";
    let library = "\t.text\n\t.globl imported\n\t.type imported,@function\nimported:\n\tnop\n";
    const AARCH64: u32 = 0xc000_0000;
    const RISCV: u32 = 0xc000_0000;
    let mut assembled = true;
    for (name, features) in [("arm", None), ("arm-gcs", Some(4)), ("arm-all", Some(7))] {
        assembled &= object(name, "aarch64", AARCH64, features, start);
    }
    for (name, features, body) in [
        ("rv", None, start),
        ("rv-unlabeled", Some(1), start),
        ("rv-ss", Some(2), start),
        ("rv-func-sig", Some(4), start),
        ("rv-call", Some(1), call),
        ("rv-lib", None, library),
    ] {
        assembled &= object(name, "riscv64", RISCV, features, body);
    }
    if !assembled {
        println!("SKIPPED: clang without the AArch64 or RISC-V target");
        return;
    }
    // The feature word of the output, and the linker's warnings.
    let features = |linker: &str, args: &[&str]| -> (Option<u32>, String) {
        let mut line = vec!["-o", "out"];
        line.extend_from_slice(args);
        let output = run(&dir, linker, &line);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{linker} {args:?}: {stderr}");
        let data = fs::read(dir.join("out")).unwrap();
        let note = [4u32, 16, 5, 0x0055_4e47, 0xc000_0000, 4];
        let note: Vec<u8> = note.iter().flat_map(|w| w.to_le_bytes()).collect();
        let at = data.windows(note.len()).position(|w| w == note);
        let word = at.map(|at| {
            let at = at + note.len();
            u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
        });
        (word, stderr)
    };
    // lld has `-z gcs=` since version 20, warns about unmarked objects
    // since version 21 and has the RISC-V options still later; it skips
    // what it does not know with a warning.
    let lld = lld_version(&dir);
    // One without the options does not merge the RISC-V properties either.
    let lld_riscv = lld.is_some()
        && !features("ld.lld", &["rv.o", "-z", "zicfilp=never"])
            .1
            .contains("unknown -z value");
    let conflict = "file has conflicting property: GNU_PROPERTY_RISCV_FEATURE_1_CFI_LP_";
    let unmarked = "file does not have GNU_PROPERTY_AARCH64_FEATURE_1_GCS property";
    for (args, expected, warning) in [
        (&["arm-gcs.o"][..], Some(4), None),
        (&["arm-gcs.o", "-z", "gcs=implicit"], Some(4), None),
        (&["arm-gcs.o", "-z", "gcs=never"], None, None),
        (&["arm-all.o", "-z", "gcs=never"], Some(3), None),
        (&["arm.o", "-z", "gcs=always"], Some(4), Some(unmarked)),
        (&["arm-gcs.o", "-z", "gcs=always"], Some(4), None),
        (&["rv-unlabeled.o"], Some(1), None),
        (&["rv.o", "-z", "zicfiss=always"], Some(2), None),
        (&["rv-ss.o", "-z", "zicfiss=never"], None, None),
        (&["rv-ss.o", "-z", "zicfilp=unlabeled"], Some(3), None),
        (&["rv-ss.o", "-z", "zicfilp=func-sig"], Some(6), None),
        (&["rv-unlabeled.o", "-z", "zicfilp=never"], None, None),
        (
            &["rv-unlabeled.o", "-z", "zicfilp=func-sig"],
            Some(4),
            Some(conflict),
        ),
        (
            &["rv-func-sig.o", "-z", "zicfilp=unlabeled"],
            Some(1),
            Some(conflict),
        ),
    ] {
        let (word, stderr) = features(env!("CARGO_BIN_EXE_qld"), args);
        assert_eq!(word, expected, "{args:?}");
        match warning {
            Some(text) => assert!(stderr.contains(text), "{args:?}: {stderr}"),
            None => assert!(stderr.is_empty(), "{args:?}: {stderr}"),
        }
        if let Some(version) = lld
            && (lld_riscv || args[0].starts_with("arm"))
        {
            let (word, theirs) = features("ld.lld", args);
            if !theirs.contains("unknown -z value") {
                assert_eq!(word, expected, "ld.lld {args:?}: {theirs}");
                if version >= 21 {
                    assert_eq!(
                        theirs.contains("warning"),
                        warning.is_some(),
                        "ld.lld {args:?}: {theirs}"
                    );
                }
            }
        }
    }
    // PLT entries carry a landing pad when the output says so.
    qld_ok(&dir, &["-shared", "-o", "lib.so", "rv-lib.o"]);
    let plt = |args: &[&str]| -> Vec<u32> {
        let mut line = vec!["-o", "out", "rv-call.o", "lib.so"];
        line.extend_from_slice(args);
        qld_ok(&dir, &line);
        let sections = readelf_section(&fs::read(dir.join("out")).unwrap(), ".plt");
        sections
            .chunks(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect()
    };
    const LPAD: u32 = 0x17;
    let with = plt(&[]);
    let without = plt(&["-z", "zicfilp=never"]);
    assert_eq!(with.iter().filter(|w| **w == LPAD).count(), 1, "{with:x?}");
    assert!(!without.contains(&LPAD), "{without:x?}");
    // A shared library without the mark keeps GCS off.
    assert!(object("arm-lib", "aarch64", AARCH64, None, library));
    qld_ok(&dir, &["-shared", "-o", "arm-lib.so", "arm-lib.o"]);
    let output = qld(
        &dir,
        &["-o", "out", "arm-gcs.o", "arm-lib.so", "-z", "gcs=always"],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stderr.contains("arm-lib.so: GCS is required by -z gcs"),
        "{stderr}"
    );
    // The options of another architecture, and unknown values.
    for (args, message) in [
        (
            &["rv.o", "-z", "gcs=always"][..],
            "-z gcs only supported on AArch64",
        ),
        (
            &["arm.o", "-z", "zicfilp=never"],
            "-z zicfilp is only supported on RISC-V targets",
        ),
        (
            &["arm.o", "-z", "zicfiss=always"],
            "-z zicfiss is only supported on RISC-V targets",
        ),
        (&["arm.o", "-z", "gcs=maybe"], "gcs"),
    ] {
        let mut line = vec!["-o", "out"];
        line.extend_from_slice(args);
        let output = qld(&dir, &line);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    }
}

#[test]
fn standalone_eh_frame_terminator_survives_once_without_an_index() {
    require!("as", "readelf");
    let dir = scratch("eh-frame-end");
    assemble(&dir, "start", EXIT_42);
    assemble(&dir, "end", ".section .eh_frame,\"a\",@progbits\n.long 0\n");
    for extra in [&[][..], &["--gc-sections", "end.o"]] {
        let mut args = vec!["start.o", "end.o", "--eh-frame-hdr", "-o", "app"];
        args.extend_from_slice(extra);
        qld_ok(&dir, &args);
        assert_eq!(
            readelf_section(&fs::read(dir.join("app")).unwrap(), ".eh_frame"),
            [0; 4]
        );
        assert!(!readelf(&dir, &["-S", "app"]).contains(".eh_frame_hdr"));
    }
    fs::write(
        dir.join("script.ld"),
        "SECTIONS { . = 0x401000; .text : { *(.text) } /DISCARD/ : { *(.eh_frame) } }",
    )
    .unwrap();
    qld_ok(&dir, &["-Tscript.ld", "start.o", "end.o", "-o", "app"]);
    assert!(!readelf(&dir, &["-S", "app"]).contains(".eh_frame"));
}

/// The contents of section `name` of a little-endian ELF64 file.
fn readelf_section(data: &[u8], name: &str) -> Vec<u8> {
    let elf = qld::elf::read::ElfFile::<qld::elf::read::Elf64Le>::parse(
        data,
        qld::elf::read::Source::new(Path::new("out")),
    )
    .unwrap();
    let (_, header) = elf.section_by_name(name.as_bytes()).unwrap();
    elf.section_data(&header).unwrap().to_vec()
}

/// The program headers of `file`: type, offset, address, physical address.
fn segments(dir: &Path, file: &str) -> Vec<(String, u64, u64, u64)> {
    let hex = |field: &str| u64::from_str_radix(field.trim_start_matches("0x"), 16).ok();
    readelf(dir, &["-lW", file])
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?.to_owned();
            let mut next = || hex(fields.next()?);
            Some((name, next()?, next()?, next()?))
        })
        .collect()
}

/// The address of symbol `name` of `file`.
fn symbol_address(dir: &Path, file: &str, name: &str) -> Option<u64> {
    readelf(dir, &["-sW", file]).lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.last() == Some(&name)).then(|| u64::from_str_radix(fields[1], 16).unwrap())
    })
}

/// The address of output section `name` of `file`.
fn section_address(dir: &Path, file: &str, name: &str) -> u64 {
    let sections = readelf(dir, &["-SW", file]);
    let row = sections
        .lines()
        .find_map(|l| l.split_once(&format!("] {name} ")))
        .unwrap_or_else(|| panic!("no {name} in {sections}"));
    u64::from_str_radix(row.1.split_whitespace().nth(1).unwrap(), 16).unwrap()
}

const ORDERED: &str = r#"
#include <stdio.h>
__attribute__((section(".fn1"))) void fn1(void) { printf(" fn1"); }
__attribute__((section(".fn2"))) void fn2(void) { printf(" fn2"); }
__thread int t1 = 5;
__thread int t2;
int zero[1000], data = 3;
extern const char __ehdr_start[], etext[], edata[], end[], __bss_start[];
int main(void) {
    fn1();
    fn2();
    int marks = (const char *)main < etext && (const char *)&data < edata &&
                __bss_start <= (const char *)zero && (const char *)(zero + 1000) <= end;
    printf(" %d %d %d %.3s\n", t1, t2, marks, __ehdr_start + 1);
    return zero[999];
}
"#;

/// `--section-order` puts sections where mold's own tests for it want them,
/// and the programs run, with the headers in front, apart or at the end.
#[test]
fn section_order_places_sections_and_headers() {
    require!("cc", "readelf");
    let dir = scratch("section-order");
    let shim = shim(&dir);
    compile_with(&dir, "a", ORDERED, &["-fno-pic"]);
    compile_with(&dir, "pic", ORDERED, &["-fPIC"]);
    let link = |mode: &str, object: &str, order: &str, output: &str| {
        let order = format!("-Wl,--section-order={order}");
        cc_link_ok(&dir, &[&shim, mode, object, &order, "-o", output]);
        assert_eq!(stdout_of(&dir, output), " fn1 fn2 5 0 1 ELF\n", "{order}");
    };

    let order = "=0x100000 EHDR PHDR =0x200000 .fn2 TEXT =0x300000 .fn1 DATA BSS RODATA";
    link("-no-pie", "a.o", order, "exe1");
    assert_eq!(section_address(&dir, "exe1", ".fn2"), 0x20_0000);
    assert_eq!(section_address(&dir, "exe1", ".fn1"), 0x30_0000);

    let order = "=0x200000 EHDR RODATA =0x300000 PHDR =0x400000 .fn2 TEXT DATA BSS";
    link("-no-pie", "a.o", order, "exe2");
    assert_eq!(section_address(&dir, "exe2", ".fn2"), 0x40_0000);
    assert_eq!(
        symbol_address(&dir, "exe2", "__ehdr_start"),
        Some(0x20_0000)
    );
    let table = segments(&dir, "exe2");
    assert!(
        table.iter().any(|s| s.0 == "PHDR" && s.2 == 0x30_0000),
        "{table:?}"
    );

    // The debug file has its program headers behind the ELF header.
    let debug = format!("-Wl,--separate-debug-file,--section-order={order}");
    cc_link_ok(&dir, &[&shim, "-no-pie", "a.o", &debug, "-o", "split"]);
    assert_eq!(stdout_of(&dir, "split"), " fn1 fn2 5 0 1 ELF\n");
    let output = run(&dir, "readelf", &["-lW", "split.dbg"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("larger than its memory size"), "{stderr}");

    let order = "=0x200000 !ehdr_start EHDR %0x20 !rodata_start RODATA =0x300000 !phdr_start \
                 PHDR %4096 !phdr_end =0x400000 !text_start TEXT DATA BSS";
    link("-no-pie", "a.o", order, "exe3");
    for (name, address) in [
        ("ehdr_start", 0x20_0000),
        ("rodata_start", 0x20_0040),
        ("phdr_start", 0x30_0000),
        ("phdr_end", 0x30_1000),
        ("text_start", 0x40_0000),
    ] {
        assert_eq!(symbol_address(&dir, "exe3", name), Some(address), "{name}");
    }

    let order = "=0x200000 EHDR text data BSS RODATA PHDR";
    link("-no-pie", "a.o", order, "last");
    link("-pie", "pic.o", "EHDR PHDR RODATA TEXT DATA BSS", "pie");
    let threads = "-Wl,--threads=1,--section-order=EHDR PHDR RODATA TEXT DATA BSS";
    cc_link_ok(&dir, &[&shim, "-pie", "pic.o", threads, "-o", "one"]);
    assert_eq!(
        fs::read(dir.join("pie")).unwrap(),
        fs::read(dir.join("one")).unwrap(),
        "the output depends on the thread count"
    );
}

/// What a `--section-order` list can get wrong.
#[test]
fn section_order_errors() {
    require!("as");
    let dir = scratch("section-order-errors");
    assemble(
        &dir,
        "a",
        ".globl _start\n_start: ret\n.section .rodata\n.long 1\n",
    );
    for (args, expected) in [
        (
            &["--section-order==0x200000 TEXT =0x100000 RODATA"][..],
            "address goes backward: requested 0x100000 < current 0x200001",
        ),
        (
            &["--section-order=TEXT"],
            "missing section specification for .rodata",
        ),
        (
            &["--section-order=TEXT EHDR"],
            "EHDR must be the first section",
        ),
        (&["--section-order=@x"], "parse error: @x"),
        (&["--section-order=%3 TEXT"], "not a power of two"),
        (&["--section-order=TEXT =zz"], "has no valid number"),
        (&["--section-order="], "the list is empty"),
        (
            &["--section-order=TEXT RODATA", "-Ttext=0x1000"],
            "may not be used with --section-start",
        ),
        (
            &["--section-order=EHDR TEXT RODATA", "--image-base=0x1010"],
            "EHDR is at 0x1010",
        ),
        (
            &["--section-order=TEXT", "-m", "i386pep"],
            "for ELF output only",
        ),
    ] {
        let mut full = vec!["a.o", "-o", "out"];
        full.extend(args);
        let output = qld(&dir, &full);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains(expected),
            "{args:?}: {stderr}"
        );
    }
}

/// `--physical-image-base` sets `p_paddr`, with and without a section
/// order, as mold's own test has it.
#[test]
fn physical_image_base_sets_load_addresses() {
    require!("cc", "readelf");
    let dir = scratch("physical-image-base");
    let shim = shim(&dir);
    let source = "#include <stdio.h>\n__attribute__((section(\"foo\"))) int bar;\n\
                  extern char __phys_start_foo[], __phys_stop_foo[], __start_foo[];\n\
                  int main(void) { printf(\"%d %lx\\n\", (int)(__phys_stop_foo - \
                  __phys_start_foo), (long)__phys_start_foo); return 0; }\n";
    compile_with(&dir, "a", source, &["-fno-pic"]);
    let base = "-Wl,--physical-image-base=0x800000";
    cc_link_ok(
        &dir,
        &[
            &shim,
            "-no-pie",
            "a.o",
            "-Wl,--image-base=0x200000",
            base,
            "-o",
            "exe1",
        ],
    );
    let loads = |file: &str| -> Vec<(String, u64, u64, u64)> {
        let mut table = segments(&dir, file);
        table.retain(|s| s.0 == "LOAD");
        table
    };
    let table = loads("exe1");
    assert_eq!(table[0], ("LOAD".into(), 0, 0x20_0000, 0x80_0000));
    let foo = section_address(&dir, "exe1", "foo");
    let data = table.iter().rfind(|s| s.2 <= foo).unwrap();
    assert_eq!(
        stdout_of(&dir, "exe1"),
        format!("4 {:x}\n", foo - data.2 + data.3)
    );

    let order = "-Wl,--section-order==0x800000 TEXT RODATA =0x900000 DATA BSS";
    cc_link_ok(&dir, &[&shim, "-no-pie", "a.o", base, order, "-o", "exe2"]);
    let table = loads("exe2");
    assert_eq!(table[0].2, 0x80_0000);
    assert_eq!(table[0].3, table[0].2, "{table:?}");
    assert_eq!(table[1].3, table[1].2, "{table:?}");
    // Read-only data ends long before the writable segment: packed.
    assert_eq!(table[2].2, 0x90_0000);
    assert!(table[2].3 < 0x80_3000, "{table:?}");
}

#[test]
fn archive_report_files_and_lazy_members() {
    require!("as", "ar");
    let dir = scratch("archive-reports");
    assemble(&dir, "user", ".globl _start\n_start: call first\n");
    assemble(&dir, "first", ".globl first\nfirst: call second\n");
    assemble(&dir, "second", ".globl second\nsecond: ret\n");
    assemble(&dir, "unused", ".globl unused\nunused: ret\n");
    run_ok(
        &dir,
        "ar",
        &["crsT", "thin.a", "second.o", "first.o", "unused.o"],
    );
    run_ok(&dir, "ar", &["crs", "empty.a"]);
    let invoke = |args: &[&str]| {
        let mut cmd = vec![
            "--why-extract=why",
            "--print-archive-stats=stats",
            "--print-symbol-counts",
            "counts",
            "-o",
            "image",
            "user.o",
        ];
        cmd.extend_from_slice(args);
        qld_ok(&dir, &cmd);
        (
            fs::read_to_string(dir.join("why")).unwrap(),
            fs::read_to_string(dir.join("stats")).unwrap(),
        )
    };
    let (why, stats) = invoke(&["thin.a", "empty.a"]);
    assert_eq!(
        why,
        "reference\textracted\tsymbol\nthin.a(first.o)\tthin.a(second.o)\tsecond\nuser.o\tthin.a(first.o)\tfirst\n"
    );
    assert_eq!(
        stats,
        "members\textracted\tarchive\n3\t2\tthin.a\n0\t0\tempty.a\n"
    );
    let counts = || fs::read_to_string(dir.join("counts")).unwrap();
    assert_eq!(
        counts(),
        concat!(
            "symbols user.o 1 1\narchive thin.a 3 2\n",
            "symbols thin.a(second.o) 1 1\nsymbols thin.a(first.o) 1 1\n",
            "archive empty.a 0 0\n"
        )
    );
    let (why, stats) = invoke(&["--start-lib", "second.o", "first.o", "--end-lib"]);
    assert!(why.contains("first.o\tsecond.o\tsecond\n"), "{why}");
    assert_eq!(stats, "members\textracted\tarchive\n");
    assert_eq!(
        counts(),
        "symbols user.o 1 1\nsymbols second.o 1 1\nsymbols first.o 1 1\n"
    );
    let (why, stats) = invoke(&["--whole-archive", "thin.a"]);
    assert_eq!(why, "reference\textracted\tsymbol\n");
    assert_eq!(stats, "members\textracted\tarchive\n");
    assert!(counts().contains("archive thin.a 3 3\n"));
    assert!(counts().ends_with("symbols thin.a(unused.o) 1 1\n"));
    for path in [
        "--print-symbol-counts=absent/symbols",
        "--why-extract=absent/why",
        "--print-archive-stats=absent/stats",
    ] {
        fs::write(dir.join("image"), "previous").unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_qld"))
            .current_dir(&dir)
            .args([path, "user.o", "thin.a", "-o", "image"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert_eq!(fs::read(dir.join("image")).unwrap(), b"previous");
    }
}

#[test]
fn symbol_counts_distinguish_overridden_weak_and_common_definitions() {
    require!("as");
    let dir = scratch("symbol-counts");
    assemble(
        &dir,
        "a",
        ".weak foo\nfoo: ret\n.weak bar\nbar: ret\n.comm common,8,8\n",
    );
    assemble(&dir, "b", ".globl foo\nfoo: ret\n");
    for args in [&["-r"][..], &["-e", "foo", "--gc-sections"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_qld"))
            .current_dir(&dir)
            .args(args)
            .args(["a.o", "b.o", "--print-symbol-counts=-", "-o", "out"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"symbols a.o 3 1\nsymbols b.o 1 1\n");
    }
}

#[test]
fn print_dependencies_lists_cross_file_relocations_before_gc() {
    require!("as", "ar");
    let dir = scratch("print-dependencies");
    assemble(
        &dir,
        "user",
        ".globl _start, here\n.weak optional, missing\n_start: call foo\ncall foo\ncall here\nret\nhere: ret\n\
         .section .text.dead,\"ax\"\ncall foo\ncall optional\ncall missing\n.quad common\n",
    );
    assemble(&dir, "foo", ".globl foo\nfoo: ret\n");
    assemble(
        &dir,
        "extra",
        ".globl optional\noptional: ret\n.comm common,8,8\n",
    );
    run_ok(&dir, "ar", &["crs", "members.a", "foo.o"]);
    for args in [&["-r"][..], &["--gc-sections"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_qld"))
            .current_dir(&dir)
            .args(args)
            .args([
                "user.o",
                "members.a",
                "extra.o",
                "--print-dependencies",
                "-o",
                "out",
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            concat!(
                "# source\ttarget\ttype\tsymbol\n",
                "user.o:(.text)\tmembers.a(foo.o):(.text)\tu\tfoo\n",
                "user.o:(.text.dead)\tmembers.a(foo.o):(.text)\tu\tfoo\n",
                "user.o:(.text.dead)\textra.o:(.text)\tw\toptional\n",
                "user.o:(.text.dead)\textra.o:(.common)\tu\tcommon\n",
            )
        );
    }
}

#[test]
fn print_dependencies_uses_file_names_for_shared_libraries() {
    require!("as");
    let dir = scratch("print-dependencies-shared");
    assemble(&dir, "user", ".globl start\nstart: call foo@PLT\nret\n");
    assemble(&dir, "foo", ".globl foo\nfoo: ret\n");
    qld_ok(&dir, &["-shared", "user.o", "-o", "user.so"]);
    qld_ok(&dir, &["-shared", "foo.o", "-o", "foo.so"]);
    for (input, source) in [("user.o", "user.o:(.text)"), ("user.so", "user.so")] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_qld"))
            .current_dir(&dir)
            .args([
                "-shared",
                input,
                "foo.so",
                "--print-dependencies",
                "-o",
                "out",
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("# source\ttarget\ttype\tsymbol\n{source}\tfoo.so\tu\tfoo\n"),
        );
    }
}

#[test]
fn copy_relocations_share_addresses_only_within_one_library() {
    require!("as", "readelf");
    let dir = scratch("copy-addresses");
    let mut main = String::from(".text\n.globl _start\n_start:\n");
    // Libraries have the same layout. Each address has two referenced
    // names and one unreferenced alias that must bind to the copy too.
    for lib in ["a", "b"] {
        let mut data = String::from(".data\n");
        for i in 0..64 {
            for prefix in ["first", "second", "unused"] {
                let name = format!("{prefix}_{lib}_{i}");
                data.push_str(&format!(
                    ".globl {name}\n.type {name},@object\n.size {name},4\n{name}:\n"
                ));
                if prefix != "unused" {
                    main.push_str(&format!("mov {name}(%rip),%eax\n"));
                }
            }
            data.push_str(".long 42\n");
        }
        assemble(&dir, lib, &data);
        qld_ok(
            &dir,
            &["-shared", &format!("{lib}.o"), "-o", &format!("{lib}.so")],
        );
    }
    assemble(&dir, "main", &main);
    let mut images = Vec::new();
    for threads in ["--threads=1", "--threads=4"] {
        qld_ok(&dir, &[threads, "main.o", "a.so", "b.so", "-o", "out"]);
        images.push(fs::read(dir.join("out")).unwrap());
    }
    assert_eq!(images[0], images[1]);
    let relocs = readelf(&dir, &["-r", "out"]);
    assert_eq!(relocs.matches("R_X86_64_COPY").count(), 128);
    let table = readelf(&dir, &["--dyn-syms", "out"]);
    let symbols: std::collections::BTreeMap<_, _> = table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let value = fields.nth(1)?;
            Some((fields.next_back()?, value))
        })
        .collect();
    let mut addresses = std::collections::BTreeSet::new();
    for lib in ["a", "b"] {
        for i in 0..64 {
            let get = |prefix: &str| symbols[format!("{prefix}_{lib}_{i}").as_str()];
            assert_eq!(get("first"), get("second"));
            assert_eq!(get("first"), get("unused"));
            assert!(addresses.insert(get("first")));
        }
    }
}

#[test]
fn remapped_inputs_follow_precedence_and_track_dependencies() {
    require!("as");
    let dir = scratch("remap");
    assemble(&dir, "original", &EXIT_42.replace("$42", "$17"));
    assemble(&dir, "first", &EXIT_42.replace("$42", "$23"));
    assemble(&dir, "last", EXIT_42);
    fs::write(
        dir.join("paths.map"),
        "\r\n # comment\r\noriginal.o=last.o\r\n",
    )
    .unwrap();
    qld_ok(
        &dir,
        &[
            "--remap-inputs=*.o=first.o",
            "--remap-inputs=original.o=missing",
            "--remap-inputs-file=paths.map",
            "--dependency-file=out.d",
            "original.o",
            "-o",
            "out",
        ],
    );
    assert_eq!(exit_code(&dir, "out"), 42);
    let deps = fs::read_to_string(dir.join("out.d")).unwrap();
    assert!(
        deps.contains("last.o") && deps.contains("paths.map") && !deps.contains("original.o"),
        "{deps}"
    );
    qld_ok(
        &dir,
        &[
            "--remap-inputs=*.o=first.o",
            "--remap-inputs=orig*=original.o",
            "original.o",
            "-o",
            "out",
        ],
    );
    assert_eq!(exit_code(&dir, "out"), 23);
    let bad = qld(
        &dir,
        &[
            "--remap-inputs=original.o=missing",
            "original.o",
            "-o",
            "bad",
        ],
    );
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("missing"));
    fs::write(dir.join("paths.map"), "#first\nbroken\n").unwrap();
    let bad = qld(&dir, &["--remap-inputs-file=paths.map", "original.o"]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("paths.map:2"));
}

#[test]
fn rooted_scripts_and_remapped_library_search() {
    require!("as", "ar");
    let dir = scratch("rooted-inputs");
    assemble(&dir, "start", EXIT_42);
    run_ok(&dir, "ar", &["rcs", "alternative.a", "start.o"]);
    fs::create_dir_all(dir.join("root/scripts")).unwrap();
    fs::write(
        dir.join("root/scripts/start.ld"),
        "INCLUDE /scripts/entry.ld\nEXTERN(_start)\n",
    )
    .unwrap();
    fs::write(
        dir.join("entry"),
        "ENTRY(_start)\nSECTIONS { . = 0x400000; .text : { *(.text) } }\n",
    )
    .unwrap();
    qld_ok(
        &dir,
        &[
            "--chroot=root",
            "--remap-inputs=root/scripts/entry.ld=entry",
            "--remap-inputs=root/libs/libdemo.a=alternative.a",
            "-T",
            "/scripts/start.ld",
            "-L/libs",
            "-ldemo",
            "-o",
            "out",
            "--dependency-file=out.d",
        ],
    );
    assert_eq!(exit_code(&dir, "out"), 42);
    let deps = fs::read_to_string(dir.join("out.d")).unwrap();
    for path in ["alternative.a", "root/scripts/start.ld", "entry"] {
        assert!(deps.contains(path), "{deps}");
    }
}

#[test]
fn reproduce_replays_nested_responses_scripts_and_thin_members() {
    require!("as", "ar", "tar");
    let dir = scratch("reproduce");
    let src = dir.join("inputs here");
    fs::create_dir_all(&src).unwrap();
    let object = "client's [42]";
    assemble(&src, object, ".globl _start\n_start: jmp finish\n");
    assemble(&src, "exit", &EXIT_42.replace("_start", "finish"));
    run_ok(&src, "ar", &["rcsT", "libexit.a", "exit.o"]);
    fs::write(
        src.join("layout"),
        "INCLUDE entry.ld\nSECTIONS { . = 0x400000; .text : { *(.text) } }\n",
    )
    .unwrap();
    fs::write(src.join("entry.ld"), "ENTRY(_start)\n").unwrap();
    fs::write(
        src.join("objects.rsp"),
        format!("\"inputs here/{object}.o\" -lexit\n"),
    )
    .unwrap();
    fs::write(
        src.join("link.rsp"),
        "'-Linputs here' -T layout @'inputs here/objects.rsp'\n",
    )
    .unwrap();
    let args = [
        "--reproduce=one.tar",
        "@inputs here/link.rsp",
        "--dependency-file=orig.d",
        "-o",
        "app",
    ];
    qld_ok(&dir, &args);
    let mut again = args;
    again[0] = "--reproduce=two.tar";
    qld_ok(&dir, &again);
    assert_eq!(
        fs::read(dir.join("one.tar")).unwrap(),
        fs::read(dir.join("two.tar")).unwrap()
    );
    again[0] = "--repro";
    qld_ok(&dir, &again);
    assert_eq!(
        fs::read(dir.join("one.tar")).unwrap(),
        fs::read(dir.join("app.repro.tar")).unwrap()
    );
    fs::rename(&src, dir.join("old")).unwrap();
    let listing = run_ok(&dir, "tar", &["tf", "one.tar"]);
    assert!(
        listing
            .lines()
            .all(|line| line.starts_with("repro/") && !line.contains("..")),
        "{listing}"
    );
    for name in [
        "version.txt",
        "response.txt",
        "layout",
        "entry.ld",
        "libexit.a",
        "exit.o",
    ] {
        assert!(listing.contains(name), "missing {name}: {listing}");
    }
    run_ok(&dir, "tar", &["xf", "one.tar"]);
    let replay = dir.join("repro");
    qld_ok(&replay, &["@response.txt"]);
    assert_eq!(exit_code(&replay, "app"), 42);
    assert_eq!(
        fs::read(dir.join("app")).unwrap(),
        fs::read(replay.join("app")).unwrap()
    );
    assert!(!replay.join("one.tar").exists());
    assert!(!replay.join("orig.d").exists());
}

#[test]
fn reproduce_records_failed_links_and_rejects_path_conflicts() {
    require!("as", "tar");
    let dir = scratch("reproduce-errors");
    assemble(
        &dir,
        "broken",
        ".globl _start\n_start: jmp missing_symbol\n",
    );
    let input = dir.join("broken.o");
    let path = input.to_str().unwrap();
    let result = qld(&dir, &["--reproduce", "missing.tar", path, "-o", "out"]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("missing_symbol"));
    run_ok(&dir, "tar", &["xf", "missing.tar"]);
    fs::remove_file(input).unwrap();
    let retry = qld(&dir.join("repro"), &["@response.txt"]);
    assert!(!retry.status.success());
    let error = String::from_utf8_lossy(&retry.stderr);
    assert!(error.contains("missing_symbol"), "{error}");
    assemble(&dir, "valid", EXIT_42);
    let before = fs::read(dir.join("valid.o")).unwrap();
    for conflict in ["./out", "stats", "out.dbg"] {
        let result = qld(
            &dir,
            &[
                "--reproduce",
                conflict,
                "--print-symbol-counts=stats",
                "--separate-debug-file",
                "valid.o",
                "-o",
                "out",
            ],
        );
        assert!(!result.status.success(), "{conflict}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("conflicts"));
        assert!(!dir.join(conflict).exists());
    }
    fs::write(dir.join("out"), b"existing").unwrap();
    for conflict in ["valid.o", "out", "missing-dir/missing.tar"] {
        let result = qld(&dir, &["--reproduce", conflict, "valid.o", "-o", "out"]);
        assert!(!result.status.success(), "{conflict}");
        assert_eq!(fs::read(dir.join("valid.o")).unwrap(), before);
        assert_eq!(fs::read(dir.join("out")).unwrap(), b"existing");
    }
}

#[test]
fn unseeded_shuffle_records_the_chosen_seed_for_replay() {
    require!("as", "tar");
    let dir = scratch("shuffle-replay");
    let mut source = EXIT_42.to_owned();
    for i in 0..128 {
        source.push_str(&format!(
            ".section .text.x{i},\"ax\",@progbits\n.byte {i}\n"
        ));
    }
    assemble(&dir, "words", &source);
    qld_ok(
        &dir,
        &[
            "--shuffle-sections=.text.x*=0",
            "--shuffle-sections=.text.x1*=-1",
            "words.o",
            "--reproduce=case.tar",
            "-o",
            "app",
        ],
    );
    run_ok(&dir, "tar", &["xf", "case.tar"]);
    fs::remove_file(dir.join("words.o")).unwrap();
    let replay = dir.join("repro");
    let command = fs::read_to_string(replay.join("response.txt")).unwrap();
    assert_eq!(command.matches("--shuffle-sections=").count(), 2);
    assert!(!command.contains(".text.x*=0\""));
    assert!(command.contains(".text.x1*=-1\""));
    qld_ok(&replay, &["@response.txt"]);
    assert_eq!(
        fs::read(dir.join("app")).unwrap(),
        fs::read(replay.join("app")).unwrap()
    );
}

#[test]
fn audit_libraries_propagate_from_named_dsos() {
    require!("as", "readelf");
    let dir = scratch("audit-tags");
    assemble(&dir, "start", EXIT_42);
    assemble(&dir, "dep", ".globl unused\nunused: ret\n");
    qld_ok(
        &dir,
        &[
            "-shared",
            "--audit=libhook.so",
            "--audit",
            "hook.so",
            "--audit=libhook.so",
            "-Pprivate.so",
            "-z",
            "globalaudit",
            "-soname",
            "dep.so",
            "-o",
            "dep.so",
            "dep.o",
        ],
    );
    let dep = readelf(&dir, &["-d", "dep.so"]);
    for text in [
        "(AUDIT)",
        "[libhook.so:hook.so]",
        "(DEPAUDIT)",
        "[private.so]",
        "GLOBAUDIT",
    ] {
        assert!(dep.contains(text), "{text}: {dep}");
    }
    for mode in ["--no-as-needed", "--as-needed"] {
        qld_ok(
            &dir,
            &[
                "-pie",
                "start.o",
                mode,
                "dep.so",
                "--audit=own.so",
                "-P",
                "first.so",
                "--depaudit=second.so",
                "--depaudit=first.so",
                "-o",
                "app",
            ],
        );
        let tags = readelf(&dir, &["-d", "app"]);
        assert_eq!(
            tags.contains("(NEEDED)"),
            mode == "--no-as-needed",
            "{tags}"
        );
        assert!(tags.contains("[own.so]"), "{tags}");
        assert!(
            tags.contains("[first.so:second.so:libhook.so:hook.so]"),
            "{tags}"
        );
        assert!(
            !tags.contains("private.so") && !tags.contains("GLOBAUDIT"),
            "{tags}"
        );
    }
    qld_ok(
        &dir,
        &["-static", "--audit=unused.so", "start.o", "-o", "static"],
    );
    assert!(!readelf(&dir, &["-S", "static"]).contains(".dynamic"));
}

#[test]
fn android_relr_tags_change_the_container_only() {
    use qld::elf::read::{Elf64Le, SharedObject, Source};
    require!("as");
    let dir = scratch("android-relr");
    assemble(
        &dir,
        "pointers",
        ".data\n.balign 8\n.rept 80\n.quad .data\n.endr\n",
    );
    let mut results = Vec::new();
    for (name, flags, kind, tags) in [
        (
            "android",
            &["--use-android-relr-tags"][..],
            0x6fff_ff00,
            [0x6fff_e000, 0x6fff_e001, 0x6fff_e003],
        ),
        (
            "standard",
            &["--use-android-relr-tags", "--no-use-android-relr-tags"],
            19,
            [36, 35, 37],
        ),
    ] {
        let mut args = vec![
            "-shared",
            "--pack-dyn-relocs=relr",
            "pointers.o",
            "-o",
            name,
        ];
        args.extend_from_slice(flags);
        qld_ok(&dir, &args);
        let bytes = fs::read(dir.join(name)).unwrap();
        let shared = SharedObject::<Elf64Le>::parse(&bytes, Source::new(Path::new(name))).unwrap();
        let elf = shared.elf();
        let (_, header) = elf.section_by_name(b".relr.dyn").unwrap();
        assert_eq!(header.sh_type, kind);
        let entries: Vec<_> = shared
            .dynamic_entries()
            .filter(|e| matches!(e.tag, 35..=37 | 0x6fff_e000..=0x6fff_e003))
            .map(|e| (e.tag, e.value))
            .collect();
        assert_eq!(
            entries,
            [
                (tags[0], header.sh_addr),
                (tags[1], header.sh_size),
                (tags[2], 8)
            ]
        );
        let words = elf.relr_section(&header).unwrap().unwrap();
        let addresses = words.iter().collect::<Vec<_>>();
        let (_, data) = elf.section_by_name(b".data").unwrap();
        assert_eq!(
            addresses,
            (0..80).map(|n| data.sh_addr + n * 8).collect::<Vec<_>>()
        );
        results.push(elf.section_data(&header).unwrap().to_vec());
    }
    assert_eq!(results[0], results[1]);
    qld_ok(
        &dir,
        &[
            "-shared",
            "--use-android-relr-tags",
            "pointers.o",
            "-o",
            "plain",
        ],
    );
    let bytes = fs::read(dir.join("plain")).unwrap();
    let shared = SharedObject::<Elf64Le>::parse(&bytes, Source::new(Path::new("plain"))).unwrap();
    assert!(shared.elf().section_by_name(b".relr.dyn").is_none());
}

#[test]
fn gnu_unique_conversion_applies_only_to_final_symbol_tables() {
    require!("as", "readelf");
    let dir = scratch("unique-binding");
    assemble(
        &dir,
        "one",
        r#"
        .data
        .globl unique_object, ordinary_object
        .type unique_object,@gnu_unique_object
        .type ordinary_object,@object
        unique_object: .long 1
        ordinary_object: .long 2
    "#,
    );
    let check = |file: &str, binding: &str, count: usize| {
        let symbols = readelf(&dir, &["-s", file]);
        for (name, expected) in [("unique_object", binding), ("ordinary_object", "GLOBAL")] {
            let bindings = symbols
                .lines()
                .filter(|line| line.ends_with(name))
                .map(|line| line.split_whitespace().nth(4).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(bindings, vec![expected; count], "{symbols}");
        }
    };
    qld_ok(&dir, &["--no-gnu-unique", "-r", "one.o", "-o", "partial.o"]);
    check("partial.o", "UNIQUE", 1);
    for (args, binding) in [
        (&[][..], "UNIQUE"),
        (&["--no-gnu-unique"], "GLOBAL"),
        (&["--no-gnu-unique", "--gnu-unique"], "UNIQUE"),
    ] {
        let mut link = vec!["-shared", "partial.o", "-o", "lib.so"];
        link.extend_from_slice(args);
        qld_ok(&dir, &link);
        check("lib.so", binding, 2);
    }
}

#[test]
fn missing_version_diagnostics_are_stable_across_thread_counts() {
    require!("as");
    let dir = scratch("missing-version-order");
    fs::write(dir.join("versions"), "API { global: func*; };").unwrap();
    let mut source = String::from(".text\n");
    for i in 0..1024 {
        source.push_str(&format!(
            ".globl f{i}\nf{i}: ret\n.symver f{i},func{i}@@ABSENT{i}\n"
        ));
    }
    assemble(&dir, "many", &source);
    let mut expected = None;
    for threads in [1, 2, 4, 8] {
        let result = qld(
            &dir,
            &[
                "--no-fork",
                &format!("--threads={threads}"),
                "-shared",
                "--version-script=versions",
                "many.o",
                "-o",
                "out.so",
            ],
        );
        assert!(!result.status.success());
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(
            stderr.contains("version node not found for symbol func"),
            "{stderr}"
        );
        assert_eq!(&stderr, expected.get_or_insert_with(|| stderr.clone()));
    }
}

#[test]
fn ifunc_textrel_warning_tracks_resolvers_in_the_output() {
    require!("as");
    let dir = scratch("ifunc-textrel");
    assemble(
        &dir,
        "textrel",
        ".text\n.globl pointer\npointer: .quad pointer\n",
    );
    assemble(
        &dir,
        "export",
        ".text\n.globl indirect\n.type indirect,@gnu_indirect_function\nindirect: ret\n",
    );
    assemble(
        &dir,
        "local",
        ".text\n.type private,@gnu_indirect_function\nprivate: ret\n.globl caller\ncaller: call private\nret\n",
    );
    assemble(
        &dir,
        "import",
        ".text\n.globl client\nclient: call indirect@PLT\nret\n",
    );
    let on = "--warn-ifunc-textrel";
    let off = "--no-warn-ifunc-textrel";
    let warn = |inputs: &[&str]| {
        let mut args = vec!["-shared", "-o", "out.so"];
        args.extend_from_slice(inputs);
        qld_ok(&dir, &args).matches("IFUNC resolvers").count()
    };
    assert_eq!(warn(&["textrel.o", "export.o"]), 0);
    assert_eq!(warn(&[on, "textrel.o"]), 0);
    assert_eq!(warn(&[on, "local.o"]), 0);
    assert_eq!(warn(&[on, "textrel.o", "local.o"]), 1);
    assert_eq!(warn(&[off, on, "textrel.o", "export.o"]), 1);
    assert_eq!(warn(&[on, "textrel.o", "export.o", "local.o"]), 1);
    assert_eq!(warn(&[on, off, "textrel.o", "local.o"]), 0);
    qld_ok(&dir, &["-shared", "-o", "lib.so", "export.o"]);
    assert_eq!(warn(&[on, "textrel.o", "import.o", "lib.so"]), 0);
}

#[test]
fn last_partial_link_keeps_elf_constructors_relocatable() {
    require!("cc");
    let dir = scratch("last-partial");
    compile_with(
        &dir,
        "init",
        "
        static int state;
        __attribute__((constructor)) static void init(void) { state = 42; }
        int main(void) { return state; }
    ",
        &["-ffunction-sections"],
    );
    qld_ok(&dir, &["-r", "init.o", "-o", "plain.o"]);
    qld_ok(&dir, &["-Ur", "init.o", "-o", "last.o"]);
    assert_eq!(
        fs::read(dir.join("plain.o")).unwrap(),
        fs::read(dir.join("last.o")).unwrap()
    );
    cc_link_ok(&dir, &["last.o", "-o", "out"]);
    assert_eq!(exit_code(&dir, "out"), 42);
}
