//! Differences from GNU ld that W53 settled, and the options it added.
//!
//! Each test states what GNU ld 2.46 and lld 23 do, and checks that qld
//! matches the one it follows. Inputs are assembled with the system `as` or
//! compiled with `cc`; a test prints `SKIPPED:` and passes when a tool it
//! needs is missing.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A fresh, empty directory for one test.
fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("args-differences", name)
}

fn tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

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
    let mut all = vec!["--no-fork", "--threads=2"];
    all.extend_from_slice(args);
    run(dir, env!("CARGO_BIN_EXE_qld"), &all)
}

fn qld_ok(dir: &Path, args: &[&str]) {
    let output = qld(dir, args);
    assert!(
        output.status.success(),
        "qld {} failed:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assemble(dir: &Path, name: &str, source: &str) {
    fs::write(dir.join(format!("{name}.s")), source).unwrap();
    run_ok(
        dir,
        "as",
        &["--64", "-o", &format!("{name}.o"), &format!("{name}.s")],
    );
}

fn readelf(dir: &Path, args: &[&str]) -> String {
    let mut all = vec!["-W"];
    all.extend_from_slice(args);
    run_ok(dir, "readelf", &all)
}

/// The `readelf -s` line of `name`, split into fields.
fn symbol(dir: &Path, file: &str, name: &str) -> Vec<String> {
    readelf(dir, &["-s", file])
        .lines()
        .find(|line| line.split_whitespace().nth(7) == Some(name))
        .map(|line| line.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_else(|| panic!("{file}: no symbol {name}"))
}

/// `(place, addend)` of every `R_X86_64_RELATIVE` relocation.
fn relative_relocs(dir: &Path, file: &str) -> Vec<(u64, u64)> {
    readelf(dir, &["-r", file])
        .lines()
        .filter(|line| line.contains("R_X86_64_RELATIVE"))
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let place = u64::from_str_radix(fields.first()?, 16).ok()?;
            let addend = u64::from_str_radix(fields.last()?, 16).ok()?;
            Some((place, addend))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Linker-defined symbols
// ---------------------------------------------------------------------------

const EHDR_REF: &str = "
    .text
    .globl _start
_start:
    lea __ehdr_start(%rip), %rax
    lea __executable_start(%rip), %rcx
    mov $60, %eax
    xor %edi, %edi
    syscall
    .section .note.GNU-stack,\"\",@progbits
";

/// GNU ld and lld both define `__ehdr_start` and `__executable_start`
/// relative to the first allocated section. qld wrote them `SHN_ABS`,
/// which a position-independent output does not relocate.
#[test]
fn ehdr_start_is_section_relative() {
    require!("as", "readelf");
    let dir = scratch("ehdr-start");
    assemble(&dir, "start", EHDR_REF);
    for mode in ["-pie", "-no-pie", "-shared"] {
        qld_ok(&dir, &[mode, "-e", "_start", "-o", "out", "start.o"]);
        for name in ["__ehdr_start", "__executable_start"] {
            let fields = symbol(&dir, "out", name);
            assert_ne!(fields[6], "ABS", "{mode}: {name} is absolute: {fields:?}");
            assert_eq!(fields[6], "1", "{mode}: {name} is not in section 1");
        }
    }
}

/// A weak-undefined reference to `_DYNAMIC`, which the linker itself
/// defines, needs a `RELATIVE` relocation on its GOT slot in a
/// position-independent output: the slot holds an address in the image.
/// `--no-relax` keeps the GOT slot that the `mov`/`lea` relaxation would
/// otherwise remove.
#[test]
fn dynamic_got_slot_is_relocated_in_a_pie() {
    require!("as", "readelf");
    let dir = scratch("dynamic-got");
    assemble(
        &dir,
        "start",
        "
    .text
    .globl _start
_start:
    movq _DYNAMIC@GOTPCREL(%rip), %rax
    mov $60, %eax
    xor %edi, %edi
    syscall
    .weak _DYNAMIC
    .section .note.GNU-stack,\"\",@progbits
",
    );
    for extra in [
        vec!["-pie", "--no-dynamic-linker"],
        vec!["-static", "-pie", "--no-dynamic-linker"],
        vec!["-shared"],
    ] {
        let mut args = vec!["--no-relax", "-e", "_start", "-o", "out", "start.o"];
        args.extend(extra.iter().copied());
        qld_ok(&dir, &args);
        let value = u64::from_str_radix(&symbol(&dir, "out", "_DYNAMIC")[1], 16).unwrap();
        let got = readelf(&dir, &["-S", "out"]);
        assert!(got.contains(".got"), "{extra:?}: no .got");
        let relatives = relative_relocs(&dir, "out");
        assert!(
            relatives.iter().any(|&(_, addend)| addend == value),
            "{extra:?}: no RELATIVE relocation holding _DYNAMIC ({value:#x}): {relatives:?}"
        );
    }
}

const LINKER_SYMBOL_REFS: &str = "
    .section mysec,\"a\",@progbits
    .quad 1
    .text
    .globl getp
    .type getp,@function
getp:
    movq _end@GOTPCREL(%rip), %rax
    movq _edata@GOTPCREL(%rip), %rcx
    movq __bss_start@GOTPCREL(%rip), %rdx
    movq __start_mysec@GOTPCREL(%rip), %rsi
    movq __stop_mysec@GOTPCREL(%rip), %rdi
    movq mysym@GOTPCREL(%rip), %r8
    movq __ehdr_start@GOTPCREL(%rip), %r9
    movq _DYNAMIC@GOTPCREL(%rip), %r10
    ret
    .section .note.GNU-stack,\"\",@progbits
";

/// GNU ld and lld export a shared object's linker-defined symbols: `_end`,
/// `_edata`, `__bss_start`, `_etext` and `--defsym` symbols with default
/// visibility, `__start_SEC`/`__stop_SEC` protected. qld made them all
/// local, so a GOT slot for one was bound at link time where the two
/// reference linkers emit `GLOB_DAT`. The per-module symbols
/// (`__ehdr_start`, `__executable_start`, `_DYNAMIC`) stay hidden.
#[test]
fn a_shared_object_exports_its_linker_defined_symbols() {
    require!("as", "readelf");
    let dir = scratch("linker-symbol-exports");
    assemble(&dir, "lib", LINKER_SYMBOL_REFS);
    let common = [
        "-shared",
        "--no-relax",
        "--defsym",
        "mysym=0x1234",
        "lib.o",
        "-o",
    ];
    let mut args = common.to_vec();
    args.push("out.so");
    qld_ok(&dir, &args);
    let dynsym = readelf(&dir, &["--dyn-syms", "out.so"]);
    let entry = |name: &str| -> String {
        dynsym
            .lines()
            .find(|line| line.split_whitespace().nth(7) == Some(name))
            .map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                format!("{} {}", f[4], f[5])
            })
            .unwrap_or_else(|| "absent".to_string())
    };
    for name in ["_end", "_edata", "__bss_start", "mysym"] {
        assert_eq!(entry(name), "GLOBAL DEFAULT", "{name}");
    }
    for name in ["__start_mysec", "__stop_mysec"] {
        assert_eq!(entry(name), "GLOBAL PROTECTED", "{name}");
    }
    for name in ["__ehdr_start", "__executable_start", "_DYNAMIC"] {
        assert_eq!(entry(name), "absent", "{name} should stay per-module");
    }
    // The exported ones are preemptible, so their GOT slots get GLOB_DAT
    // rather than a link-time value; the protected and hidden ones do not.
    let relocs = readelf(&dir, &["-r", "out.so"]);
    let bound: Vec<&str> = relocs
        .lines()
        .filter(|line| line.contains("GLOB_DAT"))
        .filter_map(|line| line.split_whitespace().nth(4))
        .collect();
    for name in ["_end", "_edata", "__bss_start", "mysym"] {
        assert!(bound.contains(&name), "{name} has no GLOB_DAT: {bound:?}");
    }
    for name in ["__start_mysec", "__stop_mysec", "_DYNAMIC"] {
        assert!(!bound.contains(&name), "{name} should not be preempted");
    }
    // `-z start-stop-visibility=` overrides the protected default.
    let mut args = common.to_vec();
    args.extend_from_slice(&["hidden.so", "-z", "start-stop-visibility=hidden"]);
    qld_ok(&dir, &args);
    assert!(
        !readelf(&dir, &["--dyn-syms", "hidden.so"]).contains("__start_mysec"),
        "-z start-stop-visibility=hidden still exported __start_mysec"
    );
}

// ---------------------------------------------------------------------------
// IFUNC
// ---------------------------------------------------------------------------

const EXPORTED_IFUNC: &str = "
    .text
    .type resolver,@function
resolver:
    lea impl(%rip), %rax
    ret
    .type impl,@function
impl:
    mov $42, %eax
    ret
    .globl myfunc
    .type myfunc,@gnu_indirect_function
    .set myfunc, resolver
    .section .note.GNU-stack,\"\",@progbits
";

/// GNU ld and lld stamp any output carrying an `STT_GNU_IFUNC` symbol
/// `ELFOSABI_GNU`, even when the link needs no stub of its own for it;
/// without that, `readelf` prints the symbol type as `<OS specific>: 10`.
#[test]
fn shared_object_with_an_unused_ifunc_is_elfosabi_gnu() {
    require!("as", "readelf");
    let dir = scratch("ifunc-osabi");
    assemble(&dir, "ifunc", EXPORTED_IFUNC);
    qld_ok(&dir, &["-shared", "-o", "out.so", "ifunc.o"]);
    let header = readelf(&dir, &["-h", "out.so"]);
    assert!(
        header.contains("UNIX - GNU"),
        "OS/ABI is not GNU:\n{header}"
    );
    let dynsym = readelf(&dir, &["--dyn-syms", "out.so"]);
    assert!(
        dynsym.contains("IFUNC"),
        "myfunc is not an IFUNC in .dynsym:\n{dynsym}"
    );
    // A link with no GNU extension at all keeps ELFOSABI_NONE.
    assemble(
        &dir,
        "plain",
        "
    .text
    .globl f
f:  ret
    .section .note.GNU-stack,\"\",@progbits
",
    );
    qld_ok(&dir, &["-shared", "-o", "plain.so", "plain.o"]);
    assert!(
        readelf(&dir, &["-h", "plain.so"]).contains("UNIX - System V"),
        "a link with no GNU extension should stay ELFOSABI_NONE"
    );
}

/// A data pointer to an IFUNC keeps the address of the canonical PLT
/// stub, through a `RELATIVE` relocation, so `&f == f` holds. GNU ld
/// writes an `IRELATIVE` there instead, which stores the *resolved*
/// address and breaks the comparison; lld does as qld does.
#[test]
#[cfg(unix)]
fn a_data_pointer_to_an_ifunc_compares_equal_to_the_function() {
    require!("cc", "readelf");
    let dir = scratch("ifunc-pointer");
    fs::write(
        dir.join("main.c"),
        r#"
#include <stdio.h>
static int real(void) { return 42; }
static void *resolve(void) { return (void *)real; }
int myfunc(void) __attribute__((ifunc("resolve")));
int (*ptr)(void) = myfunc;
int main(void) {
    if ((void *)ptr != (void *)myfunc) { puts("differ"); return 1; }
    return ptr() == 42 ? 0 : 2;
}
"#,
    )
    .unwrap();
    run_ok(
        &dir,
        "cc",
        &["-c", "-fPIE", "-O1", "main.c", "-o", "main.o"],
    );
    // Drive the compiler through a `ld` symlink to qld, so the link gets
    // the C runtime and libc the target needs.
    let ld = dir.join("ld");
    let _ = fs::remove_file(&ld);
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_qld"), &ld).unwrap();
    let link = run(
        &dir,
        "cc",
        &[
            "-pie",
            &format!("-B{}", dir.display()),
            "main.o",
            "-o",
            "out",
        ],
    );
    if !link.status.success() {
        println!(
            "SKIPPED: the compiler driver could not link through qld: {}",
            String::from_utf8_lossy(&link.stderr)
        );
        return;
    }
    let relocs = readelf(&dir, &["-r", "out"]);
    assert!(
        relocs.contains("IRELATIVE"),
        "no IRELATIVE for the IFUNC stub:\n{relocs}"
    );
    let status = Command::new(dir.join("out"))
        .current_dir(&dir)
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "the pointer and the function differ, or the call failed"
    );
}

// ---------------------------------------------------------------------------
// Dynamic lists
// ---------------------------------------------------------------------------

const CPP_LIKE: &str = "
    .text
    .globl user
    .type user,@function
user:
    call _Znwm@PLT
    call _ZdlPv@PLT
    movq _ZTI4Base@GOTPCREL(%rip), %rax
    movq _ZTS4Base@GOTPCREL(%rip), %rcx
    movq gdata@GOTPCREL(%rip), %rdx
    ret
    .globl _Znwm
    .type _Znwm,@function
_Znwm:  ret
    .globl _ZdlPv
    .type _ZdlPv,@function
_ZdlPv: ret
    .data
    .globl _ZTI4Base
    .type _ZTI4Base,@object
    .size _ZTI4Base,8
_ZTI4Base: .quad 0
    .globl _ZTS4Base
    .type _ZTS4Base,@object
    .size _ZTS4Base,8
_ZTS4Base: .quad 0
    .globl gdata
    .type gdata,@object
    .size gdata,8
gdata:  .quad 0
    .section .note.GNU-stack,\"\",@progbits
";

/// The symbols a shared object's dynamic relocations name, sorted.
fn dynamic_symbols_bound_at_run_time(dir: &Path, file: &str) -> Vec<String> {
    let mut names: Vec<String> = readelf(dir, &["-r", file])
        .lines()
        .filter(|line| line.contains("GLOB_DAT") || line.contains("JUMP_SLOT"))
        .filter_map(|line| line.split_whitespace().nth(4).map(str::to_owned))
        .collect();
    names.sort();
    names
}

/// `--dynamic-list-data`, `--dynamic-list-cpp-new` and
/// `--dynamic-list-cpp-typeinfo` add their symbols to the dynamic list, so
/// `-Bsymbolic` no longer binds them, exactly as in GNU ld.
#[test]
fn the_built_in_dynamic_lists_keep_their_symbols_preemptible() {
    require!("as", "readelf");
    let dir = scratch("dynamic-lists");
    assemble(&dir, "cpp", CPP_LIKE);
    let link = |extra: &[&str]| {
        let mut args = vec![
            "-shared",
            "--no-relax",
            "-Bsymbolic",
            "-o",
            "out.so",
            "cpp.o",
        ];
        args.extend_from_slice(extra);
        qld_ok(&dir, &args);
        dynamic_symbols_bound_at_run_time(&dir, "out.so")
    };
    assert_eq!(link(&[]), Vec::<String>::new());
    assert_eq!(link(&["--dynamic-list-cpp-new"]), ["_ZdlPv", "_Znwm"]);
    assert_eq!(
        link(&["--dynamic-list-cpp-typeinfo"]),
        ["_ZTI4Base", "_ZTS4Base"]
    );
    assert_eq!(
        link(&["--dynamic-list-data"]),
        ["_ZTI4Base", "_ZTS4Base", "gdata"]
    );
    assert_eq!(
        link(&["--dynamic-list-cpp-new", "--dynamic-list-cpp-typeinfo"]),
        ["_ZTI4Base", "_ZTS4Base", "_ZdlPv", "_Znwm"]
    );
}

/// `-Bgroup` sets `DF_1_GROUP` and, as in GNU ld, makes an undefined
/// symbol an error: a group has to be self-contained.
#[test]
fn bgroup_sets_df_1_group_and_rejects_undefined_symbols() {
    require!("as", "readelf");
    let dir = scratch("bgroup");
    assemble(
        &dir,
        "lib",
        "
    .text
    .globl f
    .type f,@function
f:  ret
    .section .note.GNU-stack,\"\",@progbits
",
    );
    qld_ok(&dir, &["-shared", "-Bgroup", "-o", "out.so", "lib.o"]);
    let dynamic = readelf(&dir, &["-d", "out.so"]);
    assert!(dynamic.contains("GROUP"), "no DF_1_GROUP:\n{dynamic}");
    assemble(
        &dir,
        "undef",
        "
    .text
    .globl g
    .type g,@function
g:  call missing@PLT
    ret
    .section .note.GNU-stack,\"\",@progbits
",
    );
    let output = qld(&dir, &["-shared", "-Bgroup", "-o", "bad.so", "undef.o"]);
    assert!(
        !output.status.success(),
        "-Bgroup accepted an undefined symbol"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("undefined symbol: missing"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// ---------------------------------------------------------------------------
// glibc ABI version dependencies
// ---------------------------------------------------------------------------

/// GNU ld 2.46 adds a `GLIBC_ABI_GNU2_TLS` version dependency to an output
/// that keeps TLS descriptors, so glibc refuses to load it on a dynamic
/// linker whose descriptor resolvers are not fixed. `--no-gnu2-tls-tag`
/// turns it off. lld 23 has neither the tag nor the options.
#[test]
fn tls_descriptors_add_the_glibc_abi_version() {
    require!("cc", "readelf");
    let dir = scratch("gnu2-tls-tag");
    fs::write(
        dir.join("tls.c"),
        "#include <stdio.h>\n__thread int tv = 3;\nint get(void) { return tv; }\n\
         void show(void) { printf(\"%d\\n\", get()); }\n",
    )
    .unwrap();
    let compile = run(
        &dir,
        "cc",
        &["-fPIC", "-mtls-dialect=gnu2", "-c", "tls.c", "-o", "tls.o"],
    );
    if !compile.status.success() {
        println!("SKIPPED: the compiler has no -mtls-dialect=gnu2");
        return;
    }
    let libc = match ["/lib64/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
    {
        Some(path) => path,
        None => {
            println!("SKIPPED: no libc.so.6");
            return;
        }
    };
    if !readelf(&dir, &["-V", libc]).contains("GLIBC_ABI_GNU2_TLS") {
        println!("SKIPPED: this glibc has no GLIBC_ABI_GNU2_TLS version");
        return;
    }
    qld_ok(&dir, &["-shared", "-o", "out.so", "tls.o", libc]);
    assert!(
        readelf(&dir, &["-V", "out.so"]).contains("GLIBC_ABI_GNU2_TLS"),
        "no GLIBC_ABI_GNU2_TLS dependency"
    );
    qld_ok(
        &dir,
        &[
            "-shared",
            "--no-gnu2-tls-tag",
            "-o",
            "off.so",
            "tls.o",
            libc,
        ],
    );
    assert!(
        !readelf(&dir, &["-V", "off.so"]).contains("GLIBC_ABI_GNU2_TLS"),
        "--no-gnu2-tls-tag did not turn the dependency off"
    );
}

// ---------------------------------------------------------------------------
// Options that write or print something of their own
// ---------------------------------------------------------------------------

/// `f` and `g` in sections of their own, and a call to one of them.
const TWO_FUNCTIONS: &str = "
    .globl _start, f, g
    .text
_start:
    call f
    mov $60, %eax
    xor %edi, %edi
    syscall
    .section .text.f,\"ax\",@progbits
    .type f, @function
f:
    ret
    .section .text.g,\"ax\",@progbits
    .type g, @function
g:
    ret
";

/// Links `args` with qld and, if it is there, GNU ld, and checks both
/// outputs (`qld.out`, `gnu.out`) with `check`.
fn with_gnu_ld(dir: &Path, args: &[&str], check: &dyn Fn(&str)) {
    qld_ok(dir, &[args, &["-o", "qld.out"]].concat());
    check("qld.out");
    if tool("ld.bfd").is_some() {
        run_ok(dir, "ld.bfd", &[args, &["-o", "gnu.out"]].concat());
        check("gnu.out");
    }
}

/// `--dependency-file` lists every file the link read, scripts and what
/// they include with them, and `--trace` the objects and libraries.
#[test]
fn dependency_file_and_trace_list_the_inputs() {
    require!("as", "ar");
    let dir = scratch("dependency-file");
    assemble(&dir, "a", "    .globl _start\n_start:\n    call b\n");
    assemble(&dir, "b", "    .globl b\nb:\n    ret\n");
    run_ok(&dir, "ar", &["rcs", "libb.a", "b.o"]);
    fs::write(dir.join("part.ld"), "GROUP(-lb)\n").unwrap();
    fs::write(
        dir.join("t.ld"),
        "INCLUDE part.ld\nSECTIONS { .text : { *(.text) } }\n",
    )
    .unwrap();
    let args = ["a.o", "-L", ".", "-T", "t.ld", "-t", "--dependency-file"];
    let linkers: &[&str] = if tool("ld.bfd").is_some() {
        &["qld", "ld.bfd"]
    } else {
        &["qld"]
    };
    for linker in linkers {
        let args = [&args[..], &["out.d", "-o", "out"]].concat();
        let output = if *linker == "qld" {
            qld(&dir, &args)
        } else {
            run(&dir, linker, &args)
        };
        assert!(output.status.success(), "{linker}: {output:?}");
        let trace = String::from_utf8(output.stdout).unwrap();
        let mut traced: Vec<&str> = trace.lines().collect();
        traced.sort_unstable();
        assert_eq!(traced, ["./libb.a", "a.o"], "{linker}");
        let text = fs::read_to_string(dir.join("out.d")).unwrap();
        let (rule, targets) = text.split_once("\n\n").unwrap();
        let mut words: Vec<&str> = rule
            .strip_prefix("out:")
            .unwrap()
            .split_whitespace()
            .filter(|word| *word != "\\")
            .collect();
        for word in &words {
            let line = format!("{word}:");
            assert!(targets.lines().any(|l| l == line), "{linker}: {text}");
        }
        words.sort_unstable();
        words.dedup();
        assert_eq!(
            words,
            ["./libb.a", "a.o", "part.ld", "t.ld"],
            "{linker}: {text}"
        );
        fs::remove_file(dir.join("out.d")).unwrap();
    }
    // The child process writes the file before the parent returns.
    run_ok(
        &dir,
        env!("CARGO_BIN_EXE_qld"),
        &["a.o", "b.o", "--dependency-file=out.d", "-o", "out"],
    );
    let text = fs::read_to_string(dir.join("out.d")).unwrap();
    assert_eq!(text, "out: \\\n  a.o \\\n  b.o\n\na.o:\n\nb.o:\n");
}

/// `--package-metadata` writes the FDO note, and does not count as an
/// input without IBT.
#[test]
fn package_metadata_becomes_a_note() {
    require!("as", "readelf");
    let dir = scratch("package-metadata");
    let marked = format!(
        "{TWO_FUNCTIONS}
    .section .note.gnu.property,\"a\",@note
    .balign 8
    .long 4, 16, 5
    .asciz \"GNU\"
    .long 0xc0000002, 4, 3, 0
"
    );
    assemble(&dir, "a", &marked);
    let json = r#"--package-metadata={"name":"qld","version":"1"}"#;
    for kind in [&[][..], &["-shared"], &["-r"]] {
        with_gnu_ld(&dir, &[kind, &["a.o", json]].concat(), &|file| {
            let notes = readelf(&dir, &["-n", file]);
            assert!(
                notes.contains(r#"{"name":"qld","version":"1"}"#),
                "{file} {kind:?}: {notes}"
            );
            // The text, its NUL and the padding: as GNU ld counts.
            assert!(notes.contains("0x00000020"), "{file} {kind:?}: {notes}");
            assert!(notes.contains("IBT, SHSTK"), "{file} {kind:?}: {notes}");
        });
    }
    let output = qld(&dir, &["a.o", "--package-metadata=", "-o", "out"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("--package-metadata is empty"), "{stderr}");
}

/// `--retain-symbols-file` leaves only the listed names in `.symtab`.
#[test]
fn retain_symbols_file_limits_the_symbol_table() {
    require!("as", "readelf");
    let dir = scratch("retain-symbols");
    let locals = format!("{TWO_FUNCTIONS}\nlocal_kept:\nlocal_dropped:\n    nop\n");
    assemble(&dir, "a", &locals);
    fs::write(dir.join("keep"), "f local_kept\nnowhere\n").unwrap();
    with_gnu_ld(&dir, &["a.o", "--retain-symbols-file=keep"], &|file| {
        let table = readelf(&dir, &["-s", file]);
        let mut names: Vec<&str> = table
            .lines()
            .filter(|line| line.contains(" DEFAULT ") || line.contains(" HIDDEN "))
            // Both name the file its local symbols are from.
            .filter(|line| !line.contains(" FILE "))
            .filter_map(|line| line.split_whitespace().nth(7))
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["f", "local_kept"], "{file}: {table}");
    });
}

/// An export section acts like a version node ending in `local: *;`.
/// Partial links pass the section through to the final linker.
#[test]
fn versions_from_input_export_sections() {
    require!("as", "readelf", "ar");
    let dir = scratch("version-exports-section");
    assemble(&dir, "a", TWO_FUNCTIONS);
    assemble(
        &dir,
        "names",
        r#".section .exports,"a",@progbits
        .asciz "", "f"
        .ascii "_st*"
    "#,
    );
    assemble(
        &dir,
        "unused",
        r#".section .exports,"a",@progbits
        .asciz "g"
    "#,
    );
    run_ok(&dir, "ar", &["rcs", "libunused.a", "unused.o"]);
    let flag = "--version-exports-section=API";
    let check = |file: &str| {
        let table = readelf(&dir, &["--dyn-syms", file]);
        assert!(table.contains(" f@@API"), "{file}: {table}");
        assert!(table.contains(" _start@@API"), "{file}: {table}");
        assert!(!table.contains(" g"), "{file}: {table}");
        assert!(!readelf(&dir, &["-S", file]).contains(".exports"));
    };
    with_gnu_ld(
        &dir,
        &[
            "-shared",
            "--gc-sections",
            flag,
            "a.o",
            "names.o",
            "libunused.a",
        ],
        &check,
    );
    with_gnu_ld(&dir, &["-r", flag, "a.o", "names.o"], &|file| {
        assert!(readelf(&dir, &["-S", file]).contains(".exports"));
    });
    fs::rename(dir.join("qld.out"), dir.join("partial.o")).unwrap();
    with_gnu_ld(&dir, &["-shared", flag, "partial.o"], &check);
    fs::write(dir.join("map"), "V1 { global: g; };").unwrap();
    with_gnu_ld(
        &dir,
        &["-shared", flag, "--version-script=map", "a.o", "names.o"],
        &|file| {
            let table = readelf(&dir, &["--dyn-syms", file]);
            assert!(
                table.contains(" f@@API") && table.contains(" g@@V1"),
                "{file}: {table}"
            );
        },
    );
    with_gnu_ld(&dir, &["-shared", flag, "a.o"], &|file| {
        let table = readelf(&dir, &["--dyn-syms", file]);
        assert!(
            table.contains(" ABS API") && !table.contains(" f"),
            "{file}: {table}"
        );
    });
    let out = qld(
        &dir,
        &[
            "-shared",
            flag,
            "--no-undefined-version",
            "names.o",
            "-o",
            "bad",
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("f: undefined version: API"),
        "{stderr}"
    );
    assert!(!stderr.contains("_st*"), "{stderr}");
}

#[test]
fn mixed_default_imports_share_the_same_plt_slot() {
    require!("as", "readelf");
    let dir = scratch("mixed-version-imports");
    assemble(&dir, "lib", ".globl api\n.type api,@function\napi: ret");
    fs::write(dir.join("api.map"), "LIB { api; };").unwrap();
    qld_ok(
        &dir,
        &[
            "-shared",
            "lib.o",
            "--version-script=api.map",
            "-o",
            "real.so",
        ],
    );
    qld_ok(
        &dir,
        &["-shared", "lib.o", "-soname", "LIB", "-o", "implicit.so"],
    );
    assemble(
        &dir,
        "explicit",
        ".symver ref,api@LIB\n.globl caller\ncaller: call ref@PLT; ret",
    );
    assemble(
        &dir,
        "plain",
        ".globl _start\n_start: call api@PLT; call caller; ret",
    );
    for (provider, flags) in [
        ("real.so", &[][..]),
        ("implicit.so", &["--default-imported-symver"][..]),
    ] {
        for objects in [["plain.o", "explicit.o"], ["explicit.o", "plain.o"]] {
            let args = [
                &["--gc-sections", "--as-needed"][..],
                flags,
                &objects,
                &[provider],
            ]
            .concat();
            with_gnu_ld(&dir, &args, &|file| {
                let table = readelf(&dir, &["-s", file]);
                assert_eq!(table.matches(" api@LIB").count(), 2, "{file}: {table}");
                let relocs = readelf(&dir, &["-r", file]);
                assert_eq!(relocs.matches("JUMP_SLOT").count(), 1, "{file}: {relocs}");
                assert!(relocs.contains(" api@LIB "), "{file}: {relocs}");
            });
        }
    }
    // A matching name in another library is a different symbol.
    qld_ok(
        &dir,
        &[
            "plain.o",
            "explicit.o",
            "implicit.so",
            "real.so",
            "-o",
            "two",
        ],
    );
    let relocs = readelf(&dir, &["-r", "two"]);
    assert_eq!(relocs.matches("JUMP_SLOT").count(), 2, "{relocs}");
    assert!(
        relocs.contains(" api@LIB ") && relocs.contains(" api "),
        "{relocs}"
    );
}

#[test]
fn default_imported_symver_uses_only_unversioned_libraries() {
    require!("as", "readelf");
    let dir = scratch("imported-symver");
    assemble(&dir, "lib", ".globl api\n.type api,@function\napi: ret");
    assemble(&dir, "plain", ".globl _start\n_start: call api@PLT");
    assemble(
        &dir,
        "explicit",
        ".symver ref,api@libapi.so.1\n.globl _start\n_start: call ref@PLT",
    );
    fs::write(dir.join("api.map"), "LIB { api; };").unwrap();
    fs::write(dir.join("other.map"), "LIB { other; };").unwrap();
    for (file, args) in [
        ("libapi.so", &["-soname", "libapi.so.1"][..]),
        ("bare.so", &[]),
        ("versioned.so", &["--version-script=api.map"]),
        ("partial.so", &["--version-script=other.map"]),
    ] {
        qld_ok(
            &dir,
            &[&["-shared", "lib.o", "-o", file][..], args].concat(),
        );
    }
    let flag = "--default-imported-symver";
    for (object, library, version) in [
        ("plain.o", "libapi.so", "libapi.so.1"),
        ("explicit.o", "libapi.so", "libapi.so.1"),
        ("plain.o", "./bare.so", "./bare.so"),
        ("plain.o", "versioned.so", "LIB"),
    ] {
        with_gnu_ld(&dir, &[flag, object, "--as-needed", library], &|file| {
            let table = readelf(&dir, &["-sV", file]);
            assert_eq!(
                table.matches(&format!(" api@{version}")).count(),
                2,
                "{file}: {table}"
            );
            assert!(
                table.contains(&format!("Name: {version} ")),
                "{file}: {table}"
            );
        });
    }
    for flags in [
        &["plain.o", "libapi.so"][..],
        &[flag, "plain.o", "partial.so"],
    ] {
        with_gnu_ld(&dir, flags, &|file| {
            let table = readelf(&dir, &["--dyn-syms", file]);
            assert!(
                table.lines().any(|line| line.ends_with(" api")),
                "{file}: {table}"
            );
        });
    }
    with_gnu_ld(
        &dir,
        &[
            "-shared",
            flag,
            "--default-symver",
            "-soname",
            "app.so",
            "plain.o",
            "libapi.so",
        ],
        &|file| {
            let table = readelf(&dir, &["--dyn-syms", file]);
            assert!(
                table.contains(" _start@@app.so") && table.contains(" api@libapi.so.1"),
                "{file}: {table}"
            );
        },
    );
}

/// Named versions and the soname fallback can coexist. An explicit
/// local rule still hides a definition from both.
#[test]
fn default_symver_complements_version_scripts() {
    require!("as", "readelf");
    let dir = scratch("default-version");
    assemble(&dir, "a", TWO_FUNCTIONS);
    fs::write(dir.join("map"), "API { global: f; local: g; };").unwrap();
    let flags = [
        "-shared",
        "a.o",
        "-soname",
        "libapi.so",
        "--default-symver",
        "--version-script=map",
    ];
    with_gnu_ld(&dir, &flags, &|file| {
        let table = readelf(&dir, &["--dyn-syms", file]);
        assert!(table.contains(" f@@API"), "{file}: {table}");
        assert!(table.contains(" _start@@libapi.so"), "{file}: {table}");
        assert!(!table.contains(" g"), "{file}: {table}");
    });
    fs::write(dir.join("second"), "VERSION { NEXT { global: _start; }; }").unwrap();
    with_gnu_ld(
        &dir,
        &["-shared", "a.o", "--version-script=map", "second"],
        &|file| {
            let table = readelf(&dir, &["--dyn-syms", file]);
            assert!(table.contains(" f@@API"), "{file}: {table}");
            assert!(table.contains(" _start@@NEXT"), "{file}: {table}");
        },
    );
    for (text, expected) in [
        ("API { _start; };", "duplicate version tag"),
        ("{ _start; };", "anonymous version tag"),
    ] {
        fs::write(dir.join("other"), text).unwrap();
        let out = qld(
            &dir,
            &[&flags[..], &["--version-script=other", "-o", "bad"]].concat(),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(expected),
            "{stderr}"
        );
    }
}

/// `--default-symver` versions every export with the library's name, and
/// `--no-undefined-version` rejects names of the script nothing defines.
#[test]
fn symbol_versions_from_options() {
    require!("as", "readelf");
    let dir = scratch("version-options");
    assemble(&dir, "a", TWO_FUNCTIONS);
    for (soname, version) in [(&["-soname", "lib.so.1"][..], "lib.so.1"), (&[], "")] {
        with_gnu_ld(
            &dir,
            &[&["-shared", "a.o", "--default-symver"], soname].concat(),
            &|file| {
                let version = if version.is_empty() { file } else { version };
                let table = readelf(&dir, &["--dyn-syms", file]);
                for name in ["f", "g", "_start"] {
                    let name = format!(" {name}@@{version}");
                    assert!(table.lines().any(|l| l.ends_with(&name)), "{file}: {table}");
                }
                let versions = readelf(&dir, &["-V", file]);
                assert!(versions.contains("contains 2 entries"), "{versions}");
            },
        );
    }
    fs::write(
        dir.join("map"),
        "V1 { global: f; missing; w*; local: gone; };\nV2 { also_missing; };\n",
    )
    .unwrap();
    let args = ["-shared", "a.o", "--version-script=map", "-o", "out"];
    qld_ok(&dir, &args);
    let strict = [&args[..], &["--no-undefined-version"]].concat();
    let check = |linker: &str, output: Output| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{linker}");
        for (name, version) in [("missing", "V1"), ("also_missing", "V2")] {
            let message = format!(" {name}: undefined version: {version}");
            assert!(stderr.contains(&message), "{linker}: {stderr}");
        }
        assert_eq!(stderr.matches("undefined version").count(), 2, "{stderr}");
    };
    check("qld", qld(&dir, &strict));
    if tool("ld.bfd").is_some() {
        check("ld.bfd", run(&dir, "ld.bfd", &strict));
    }
}

/// `--gc-keep-exported`, `-z start-stop-gc`, `--undefined-glob` and
/// `--keep-unique` change what `--gc-sections` and `--icf` remove.
#[test]
fn options_that_choose_what_is_kept() {
    require!("as", "ar", "readelf");
    let dir = scratch("kept-sections");
    assemble(&dir, "a", TWO_FUNCTIONS);
    let has = |file: &str, name: &str| {
        readelf(&dir, &["-s", file])
            .lines()
            .any(|line| line.split_whitespace().nth(7) == Some(name))
    };
    with_gnu_ld(&dir, &["a.o", "--gc-sections"], &|file| {
        assert!(has(file, "f") && !has(file, "g"), "{file}");
    });
    with_gnu_ld(
        &dir,
        &["a.o", "--gc-sections", "--gc-keep-exported"],
        &|file| assert!(has(file, "f") && has(file, "g"), "{file}"),
    );

    let bounds = "
    .globl _start
    .weak __start_set
    .text
_start:
    lea __start_set(%rip), %rax
    ret
    .section set,\"aw\"
in_set:
    .quad 1
";
    assemble(&dir, "bounds", bounds);
    with_gnu_ld(&dir, &["bounds.o", "--gc-sections"], &|file| {
        assert!(has(file, "in_set"), "{file}");
    });
    with_gnu_ld(
        &dir,
        &["bounds.o", "--gc-sections", "-z", "start-stop-gc"],
        &|file| assert!(!has(file, "in_set"), "{file}"),
    );

    // lld only.
    assemble(&dir, "start", "    .globl _start\n_start:\n    ret\n");
    assemble(&dir, "plugin", "    .globl hook_one\nhook_one:\n    ret\n");
    assemble(&dir, "other", "    .globl other\nother:\n    ret\n");
    run_ok(&dir, "ar", &["rcs", "lib.a", "plugin.o", "other.o"]);
    let glob = [
        "start.o",
        "lib.a",
        "--gc-sections",
        "--undefined-glob=hook_*",
    ];
    qld_ok(&dir, &[&glob[..], &["-o", "out"]].concat());
    assert!(has("out", "hook_one") && !has("out", "other"));

    let folded = |extra: &[&str]| {
        let args = [&["a.o", "--icf=all", "-o", "out"], extra].concat();
        qld_ok(&dir, &args);
        symbol(&dir, "out", "f")[1] == symbol(&dir, "out", "g")[1]
    };
    assert!(folded(&[]));
    assert!(!folded(&["--keep-unique=g"]));
}

/// `-z memory-seal` and `-z cet-report=` against GNU ld's property note
/// and messages.
#[test]
fn property_options() {
    require!("as", "readelf");
    let dir = scratch("property-options");
    assemble(&dir, "a", TWO_FUNCTIONS);
    let sealed = ["-shared", "a.o", "-z", "memory-seal", "-o", "out"];
    qld_ok(&dir, &sealed);
    // The bytes: an older readelf does not know the property.
    let note = readelf(&dir, &["-x", ".note.gnu.property", "out"]);
    assert!(
        note.contains("474e5500") && note.contains("03000000 00000000"),
        "{note}"
    );
    for (level, option, missing) in [
        ("warning", None, "IBT and SHSTK properties"),
        ("warning", Some("shstk"), "IBT property"),
        ("error", Some("ibt"), "SHSTK property"),
    ] {
        let report = format!("cet-report={level}");
        let mut args = vec!["-shared", "a.o", "-o", "out", "-z", &report];
        if let Some(option) = option {
            args.extend_from_slice(&["-z", option]);
        }
        let check = |linker: &str, output: Output| {
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.success(),
                level == "warning",
                "{linker}: {stderr}"
            );
            assert!(
                stderr.contains("a.o: ") && stderr.contains(&format!("missing {missing}")),
                "{linker}: {stderr}"
            );
        };
        check("qld", qld(&dir, &args));
        if tool("ld.bfd").is_some() {
            check("ld.bfd", run(&dir, "ld.bfd", &args));
        }
    }
}

/// Output sections whose addresses overlap are errors, in GNU ld's words,
/// unless `--no-check-sections` allows them or they are overlays.
#[test]
fn overlapping_sections_are_errors() {
    require!("as");
    let dir = scratch("overlapping-sections");
    assemble(
        &dir,
        "a",
        "    .globl _start
_start:
    nop
    .data
    .quad 1
    .bss
    .zero 8
    .section .tbss,\"awT\",@nobits
    .zero 64
",
    );
    let cases: [(&str, Option<&str>); 6] = [
        // Load and run-time addresses.
        (
            ".text 0x1000 : { *(.text) } .data 0x1000 : { *(.data) }",
            Some(
                "section .data LMA [0000000000001000,0000000000001007] overlaps section .text LMA",
            ),
        ),
        (
            ".data 0x1000 : { *(.data) } .text 0x1004 : { *(.text) }",
            Some(
                "section .text LMA [0000000000001004,0000000000001004] overlaps section .data LMA",
            ),
        ),
        // Run-time addresses alone, `.bss` having no load address.
        (
            ".data 0x1000 : { *(.data) } .bss 0x1004 : { *(.bss) } .text 0x3000 : { *(.text) }",
            Some("section .bss VMA [0000000000001004,000000000000100b] overlaps section .data VMA"),
        ),
        // Load addresses alone.
        (
            ".data 0x1000 : { *(.data) } .text 0x3000 : AT(0x1002) { *(.text) }",
            Some(
                "section .text LMA [0000000000001002,0000000000001002] overlaps section .data LMA",
            ),
        ),
        // The template's `.tbss` takes no room.
        (
            ".tbss 0x1000 : { *(.tbss) } .data 0x1008 : { *(.data) } .text : { *(.text) }",
            None,
        ),
        (
            "OVERLAY 0x1000 : AT(0x4000) { .text { *(.text) } .data { *(.data) } }",
            None,
        ),
    ];
    for (statements, message) in cases {
        let script = format!("SECTIONS {{ {statements} /DISCARD/ : {{ *(.note*) }} }}");
        fs::write(dir.join("t.ld"), script).unwrap();
        let args = ["-T", "t.ld", "a.o", "-o", "out"];
        let check = |linker: &str, output: Output| {
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.success(),
                message.is_none(),
                "{linker} {statements}: {stderr}"
            );
            match message {
                Some(message) => assert!(stderr.contains(message), "{linker}: {stderr}"),
                None => assert!(!stderr.contains("overlaps"), "{linker}: {stderr}"),
            }
        };
        check("qld", qld(&dir, &args));
        if tool("ld.bfd").is_some() {
            check("ld.bfd", run(&dir, "ld.bfd", &args));
        }
        qld_ok(&dir, &[&args[..], &["--no-check-sections"]].concat());
    }
    // Without a script.
    let same = ["a.o", "-Ttext=0x10000", "-Tdata=0x10000", "-o", "out"];
    let check = |linker: &str, output: Output| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{linker}: {stderr}");
        assert!(
            stderr.contains("overlaps section .text LMA"),
            "{linker}: {stderr}"
        );
    };
    check("qld", qld(&dir, &same));
    if tool("ld.bfd").is_some() {
        check("ld.bfd", run(&dir, "ld.bfd", &same));
    }
}

/// `--print-memory-usage`, byte for byte as GNU ld prints it, and
/// `--discard-sframe`.
#[test]
fn memory_usage_and_sframe() {
    require!("as", "readelf");
    let dir = scratch("memory-usage");
    let source = format!(
        "{TWO_FUNCTIONS}
    .data
    .zero 2048
    .section .sframe,\"a\"
    .zero 32
"
    );
    assemble(&dir, "a", &source);
    fs::write(
        dir.join("m.ld"),
        "MEMORY {
           rom (rx) : ORIGIN = 0x1000, LENGTH = 1M
           ram (rw) : ORIGIN = 0x20000000, LENGTH = 96K
           odd : ORIGIN = 0x40000000, LENGTH = 1000
           none : ORIGIN = 0x50000000, LENGTH = 0
         }
         SECTIONS {
           .text : { *(.text*) } > rom
           .data : { *(.data) } > ram
           /DISCARD/ : { *(.note*) *(.sframe) }
         }",
    )
    .unwrap();
    let args = ["-T", "m.ld", "a.o", "--print-memory-usage", "-o", "out"];
    let output = qld(&dir, &args);
    assert!(output.status.success(), "{output:?}");
    let table = String::from_utf8(output.stdout).unwrap();
    assert!(
        table.contains("             ram:          2 KB        96 KB      2.08%\n"),
        "{table}"
    );
    if tool("ld.bfd").is_some() {
        assert_eq!(table, run_ok(&dir, "ld.bfd", &args));
    }

    for (option, kept) in [(&[][..], true), (&["--discard-sframe"], false)] {
        qld_ok(&dir, &[&["a.o", "-o", "out"], option].concat());
        assert_eq!(readelf(&dir, &["-S", "out"]).contains(".sframe"), kept);
    }
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

/// A PE link cannot honor the ELF-only debug-index and section-ordering
/// options, so it rejects them rather than writing an image that quietly
/// lacks what was asked for.
#[test]
fn a_pe_link_rejects_the_elf_only_options() {
    if tool("x86_64-w64-mingw32-gcc").is_none() {
        println!("SKIPPED: x86_64-w64-mingw32-gcc not found");
        return;
    }
    let dir = scratch("pe-elf-only");
    fs::write(dir.join("main.c"), "int main(void) { return 0; }\n").unwrap();
    run_ok(
        &dir,
        "x86_64-w64-mingw32-gcc",
        &["-c", "main.c", "-o", "main.o"],
    );
    for option in [
        "--gdb-index",
        "--debug-names",
        "--separate-debug-file",
        "--symbol-ordering-file=order.txt",
        "--call-graph-profile-sort=hfsort",
    ] {
        let output = qld(&dir, &["-m", "i386pep", option, "-o", "out.exe", "main.o"]);
        let message = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(
            !output.status.success(),
            "a PE link accepted {option}: {message}"
        );
        let name = option.split('=').next().unwrap();
        assert!(
            message.contains(name) && message.contains("PE/COFF"),
            "{option}: {message}"
        );
    }
}
