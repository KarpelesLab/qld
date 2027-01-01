//! Linker-script-driven layout.
//!
//! Each test assembles inputs with the system `as`, links them with GNU ld
//! and with the `qld` binary under test using the same script and options,
//! and compares what `readelf` and `nm` report: section names, types,
//! flags, addresses, file offsets, sizes and alignments; program headers;
//! and symbol addresses. Raw outputs (`--oformat binary`, `ihex`, `srec`)
//! are compared byte for byte. Symbol *types* as `nm` prints them are not
//! compared: they follow the symbol table's section indexes, which the
//! symbol table writer chooses.
//!
//! A test prints `SKIPPED:` and passes when a tool it needs is missing.
//! Error tests check messages and that malformed scripts never panic.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use qld::args::{InputAttrs, InputKind, LinkOptions, OutputKind};
use qld::diag::Collect;

fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("script-link-tests", name)
}

fn tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// The GNU ld whose layout qld is compared against, when it is recent
/// enough. Layout details changed between binutils releases (2.42 orders
/// some orphan sections differently from 2.46, gives an empty `PT_LOAD` a
/// different file offset, and evaluates `NEXT` against another page size),
/// so comparisons only run against 2.44 or newer. qld's own assertions run
/// either way.
fn comparable_gnu_ld() -> Option<PathBuf> {
    let ld = gnu_ld()?;
    let out = Command::new(&ld).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text.lines().next()?.split_whitespace().last()?;
    let mut parts = version.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts
        .next()?
        .trim_end_matches(|c: char| !c.is_ascii_digit())
        .parse()
        .ok()?;
    ((major, minor) >= (2, 44)).then_some(ld)
}

/// GNU ld, when installed: `ld.bfd`, or `ld` if it says it is GNU ld.
fn gnu_ld() -> Option<PathBuf> {
    if let Some(bfd) = tool("ld.bfd") {
        return Some(bfd);
    }
    let ld = tool("ld")?;
    let out = Command::new(&ld).arg("--version").output().ok()?;
    String::from_utf8_lossy(&out.stdout)
        .starts_with("GNU ld")
        .then_some(ld)
}

fn host_ok() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

macro_rules! require_tools {
    () => {
        if !host_ok() {
            println!("SKIPPED: host is not x86-64 Linux");
            return;
        }
        for name in ["as", "readelf", "nm"] {
            if tool(name).is_none() {
                println!("SKIPPED: {name} not found");
                return;
            }
        }
    };
}

fn run(dir: &Path, program: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", program.display()))
}

fn stdout_ok(dir: &Path, program: &str, args: &[&str]) -> String {
    let output = run(dir, Path::new(program), args);
    assert!(
        output.status.success(),
        "`{program} {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn qld_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_qld"))
}

fn assemble(dir: &Path, name: &str, source: &str) {
    fs::write(dir.join(format!("{name}.s")), source).unwrap();
    stdout_ok(
        dir,
        "as",
        &["--64", "-o", &format!("{name}.o"), &format!("{name}.s")],
    );
}

/// What the comparison looks at.
#[derive(Debug, PartialEq)]
struct Summary {
    sections: Vec<String>,
    segments: Vec<String>,
    symbols: Vec<String>,
}

/// Sections whose contents are the linkers' own (version strings, symbol
/// tables) and differ by design.
const IGNORED_SECTIONS: &[&str] = &[".comment", ".symtab", ".strtab", ".shstrtab"];

fn summarize(dir: &Path, file: &str) -> Summary {
    let sections_text = stdout_ok(dir, "readelf", &["-SW", file]);
    let mut sections = Vec::new();
    for line in sections_text.lines() {
        let Some(rest) = line.trim_start().strip_prefix('[') else {
            continue;
        };
        let Some((_, rest)) = rest.split_once(']') else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields
            .first()
            .is_none_or(|n| *n == "Nr" || IGNORED_SECTIONS.contains(n))
        {
            continue;
        }
        if fields.len() < 9 {
            continue;
        }
        // name type addr off size es [flags] lk inf al
        let align = fields.last().copied().unwrap_or_default();
        let flags = if fields.len() >= 10 { fields[6] } else { "" };
        sections.push(format!(
            "{} {} addr={} off={} size={} flags={flags} align={align}",
            fields[0], fields[1], fields[2], fields[3], fields[4]
        ));
    }
    let segments_text = stdout_ok(dir, "readelf", &["-lW", file]);
    let segments = segments_text
        .lines()
        .map(str::trim)
        .filter(|l| {
            [
                "LOAD", "NOTE", "TLS", "GNU_", "PHDR", "INTERP", "DYNAMIC", "NULL",
            ]
            .iter()
            .any(|p| l.starts_with(p))
        })
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    let nm = stdout_ok(dir, "nm", &["-n", file]);
    let symbols = nm
        .lines()
        .filter_map(|l| {
            let fields: Vec<&str> = l.split_whitespace().collect();
            (fields.len() == 3).then(|| format!("{} {}", fields[0], fields[2]))
        })
        .collect();
    Summary {
        sections,
        segments,
        symbols,
    }
}

/// Links `args` with GNU ld and qld into `gnu.out`/`qld.out` and asserts
/// the layouts are the same. Returns false (after printing `SKIPPED`) when
/// GNU ld is not installed.
fn compare(dir: &Path, args: &[&str]) -> bool {
    let Some(ld) = comparable_gnu_ld() else {
        println!("SKIPPED: no GNU ld 2.44 or newer to compare against");
        return false;
    };
    let mut gnu_args = args.to_vec();
    gnu_args.extend(["-o", "gnu.out"]);
    let gnu = run(dir, &ld, &gnu_args);
    assert!(
        gnu.status.success(),
        "GNU ld failed: {}",
        String::from_utf8_lossy(&gnu.stderr)
    );
    let mut qld_args = args.to_vec();
    qld_args.extend(["-o", "qld.out"]);
    let qld = run(dir, &qld_path(), &qld_args);
    assert!(
        qld.status.success(),
        "qld {} failed: {}",
        qld_args.join(" "),
        String::from_utf8_lossy(&qld.stderr)
    );
    let expected = summarize(dir, "gnu.out");
    let actual = summarize(dir, "qld.out");
    assert_eq!(
        expected.sections,
        actual.sections,
        "sections differ in {}",
        dir.display()
    );
    assert_eq!(
        expected.segments,
        actual.segments,
        "segments differ in {}",
        dir.display()
    );
    assert_eq!(
        expected.symbols,
        actual.symbols,
        "symbols differ in {}",
        dir.display()
    );
    true
}

/// Links with both linkers in each raw format and compares the bytes.
fn compare_raw(dir: &Path, args: &[&str]) {
    let Some(ld) = gnu_ld() else {
        println!("SKIPPED: GNU ld not found");
        return;
    };
    for format in ["binary", "ihex", "srec"] {
        // Same output name for both: srec records it.
        let name = format!("image.{format}");
        let mut full = args.to_vec();
        full.extend(["--oformat", format, "-o", &name]);
        let gnu = run(dir, &ld, &full);
        assert!(gnu.status.success(), "GNU ld --oformat {format} failed");
        let expected = fs::read(dir.join(&name)).unwrap();
        let qld = run(dir, &qld_path(), &full);
        assert!(
            qld.status.success(),
            "qld --oformat {format} failed: {}",
            String::from_utf8_lossy(&qld.stderr)
        );
        let actual = fs::read(dir.join(&name)).unwrap();
        assert!(
            expected == actual,
            "{format} output differs ({} vs {} bytes) in {}",
            expected.len(),
            actual.len(),
            dir.display()
        );
    }
}

/// Runs qld alone; returns (success, stderr).
fn qld_only(dir: &Path, args: &[&str]) -> (bool, String) {
    let out = run(dir, &qld_path(), args);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!stderr.contains("panicked"), "qld panicked: {stderr}");
    (out.status.success(), stderr)
}

// ---------------------------------------------------------------------------
// Inputs.
// ---------------------------------------------------------------------------

const START: &str = r#"
.section .vectors,"a"
.globl vectors
vectors:
.quad reset_handler
.quad nmi_handler
.quad 0

.text
.globl reset_handler
reset_handler:
  mov $_sidata, %rsi
  mov $_sdata, %rdi
  mov $_edata, %rcx
  sub %rdi, %rcx
  rep movsb
  mov $_sbss, %rdi
  mov $_ebss, %rcx
  sub %rdi, %rcx
  xor %eax, %eax
  rep stosb
  call main
  hlt

.section .text.nmi,"ax"
.p2align 4
.globl nmi_handler
nmi_handler:
  iretq

.section .rodata
.globl message
message:
.asciz "hello, bare metal"

.data
.globl counter
.p2align 3
counter:
.quad 42

.bss
.globl buffer
buffer:
.zero 100
"#;

const MAIN: &str = r#"
.section .text.main,"ax"
.globl main
main:
  mov counter(%rip), %rax
  lea message(%rip), %rdx
  ret

.section .data.table,"aw"
.p2align 4
table:
.quad main, counter

.section .init_array.100,"aw"
.quad main
.section .init_array.5,"aw"
.quad main

.section .bss.big,"aw",@nobits
.p2align 6
big:
.zero 256
"#;

/// A Cortex-M style layout on x86-64: a vector table at the start of flash,
/// code and read-only data in flash, `.data` running in RAM but loaded from
/// flash, and `.bss` in RAM.
const FLASH_SCRIPT: &str = r#"
ENTRY(reset_handler)
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 64K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 16K
}
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS
{
  .isr_vector :
  {
    . = ALIGN(8);
    KEEP(*(.vectors))
    . = ALIGN(8);
  } >FLASH
  .text :
  {
    *(.text)
    *(.text*)
    . = ALIGN(8);
    _etext = .;
  } >FLASH =0x90909090
  .rodata : { *(.rodata) *(.rodata*) BYTE(0x11) SHORT(0x2233) LONG(0x44556677) QUAD(0x8899aabbccddeeff) . = ALIGN(8); } >FLASH
  .init_array :
  {
    PROVIDE_HIDDEN (__init_array_start = .);
    KEEP (*(SORT_BY_INIT_PRIORITY(.init_array.*)))
    PROVIDE_HIDDEN (__init_array_end = .);
  } >FLASH
  _sidata = LOADADDR(.data);
  .data :
  {
    . = ALIGN(8);
    _sdata = .;
    *(.data)
    *(.data*)
    . = ALIGN(8);
    _edata = .;
  } >RAM AT> FLASH
  .bss (NOLOAD) :
  {
    _sbss = .;
    *(.bss)
    *(.bss*)
    *(COMMON)
    . = ALIGN(8);
    _ebss = .;
  } >RAM
  ASSERT(SIZEOF(.data) + SIZEOF(.bss) <= LENGTH(RAM), "RAM overflow")
  /DISCARD/ : { *(.note.gnu.property) }
}
"#;

fn bare_metal(dir: &Path) {
    assemble(dir, "start", START);
    assemble(dir, "main", MAIN);
}

// ---------------------------------------------------------------------------
// Layout tests against GNU ld.
// ---------------------------------------------------------------------------

#[test]
fn memory_regions_load_addresses_and_data_commands() {
    require_tools!();
    let dir = scratch("flash");
    bare_metal(&dir);
    fs::write(dir.join("flash.ld"), FLASH_SCRIPT).unwrap();
    if compare(&dir, &["-T", "flash.ld", "start.o", "main.o"]) {
        compare_raw(&dir, &["-T", "flash.ld", "start.o", "main.o"]);
    }
}

#[test]
fn program_headers_from_phdrs() {
    require_tools!();
    let dir = scratch("phdrs");
    bare_metal(&dir);
    fs::write(
        dir.join("phdrs.ld"),
        r#"
ENTRY(reset_handler)
PHDRS
{
  headers PT_PHDR PHDRS;
  text PT_LOAD FILEHDR PHDRS FLAGS(5);
  data PT_LOAD AT(0x800000) FLAGS(6);
  note PT_NOTE;
}
SECTIONS
{
  . = 0x400000 + SIZEOF_HEADERS;
  .text : { *(.vectors) *(.text*) } :text
  .rodata : { *(.rodata*) } :text
  .note.gnu.property : { *(.note.gnu.property) } :text :note
  . = ALIGN(0x1000);
  .data : { *(.data*) *(.init_array*) } :data
  .bss : { *(.bss*) } :data
  _sidata = LOADADDR(.data); _sdata = ADDR(.data); _edata = _sdata + SIZEOF(.data);
  _sbss = ADDR(.bss); _ebss = _sbss + SIZEOF(.bss);
}
"#,
    )
    .unwrap();
    compare(&dir, &["-T", "phdrs.ld", "start.o", "main.o"]);
}

#[test]
fn orphans_follow_sections_with_similar_flags() {
    require_tools!();
    let dir = scratch("orphans");
    bare_metal(&dir);
    assemble(
        &dir,
        "extra",
        r#"
.section .fast_code,"ax"
.globl fast
fast: ret
.section .config,"a"
.quad 1
.section .state,"aw"
.quad 2
.section .scratch,"aw",@nobits
.zero 32
.section .info_only,""
.asciz "not allocated"
.section .note.custom,"a",@note
.long 4, 4, 1
.asciz "abc"
"#,
    );
    fs::write(
        dir.join("orphans.ld"),
        r#"
ENTRY(reset_handler)
SECTIONS
{
  . = 0x100000;
  .text : { *(.text*) }
  _etext = .;
  . = ALIGN(0x1000);
  .rodata : { *(.rodata*) *(.vectors) }
  .data : { *(.data*) *(.init_array*) }
  .bss : { *(.bss*) }
  _sidata = .; _sdata = .; _edata = .; _sbss = ADDR(.bss); _ebss = .;
}
"#,
    )
    .unwrap();
    compare(&dir, &["-T", "orphans.ld", "start.o", "main.o", "extra.o"]);
    // Without SECTIONS every section is an orphan.
    fs::write(
        dir.join("none.ld"),
        "_sidata = 0; _sdata = 0; _edata = 0; _sbss = 0; _ebss = 0;\n",
    )
    .unwrap();
    compare(&dir, &["-T", "none.ld", "start.o", "main.o", "extra.o"]);
}

#[test]
fn overlays_and_expressions() {
    require_tools!();
    let dir = scratch("overlay");
    bare_metal(&dir);
    assemble(
        &dir,
        "ovl",
        r#"
.section .ov1,"ax"
.globl in_ov1
in_ov1: .fill 20, 1, 0xc3
.section .ov2,"ax"
.globl in_ov2
in_ov2: .fill 40, 1, 0xc3
"#,
    );
    fs::write(
        dir.join("ovl.ld"),
        r#"
ENTRY(reset_handler)
SECTIONS
{
  . = 0x10000;
  .text ALIGN(0x100) : SUBALIGN(32) { *(.vectors) *(.text*) }
  text_end = .;
  OVERLAY 0x20000 : AT (0x30000)
  {
    .ov1 { *(.ov1) }
    .ov2 { *(.ov2) }
  }
  after_overlay = .;
  .rodata MAX(., 0x28000) : { *(.rodata*) }
  sizes = SIZEOF(.ov1) + SIZEOF(.ov2) + ALIGNOF(.text);
  next_align = ALIGNOF(NEXT_SECTION);
  .data : ALIGN(0x40) { *(.data*) *(.init_array*) LONG(DEFINED(text_end) ? 1 : 2) LONG(DEFINED(nosuch) ? 3 : 4) }
  .bss : { *(.bss*) }
  _sidata = ABSOLUTE(LOADADDR(.data)); _sdata = ADDR(.data); _edata = . ;
  _sbss = ADDR(.bss); _ebss = _sbss + SIZEOF(.bss);
  page = CONSTANT(MAXPAGESIZE);
  log = LOG2CEIL(sizes);
}
"#,
    )
    .unwrap();
    if compare(&dir, &["-T", "ovl.ld", "start.o", "main.o", "ovl.o"]) {
        compare_raw(&dir, &["-T", "ovl.ld", "start.o", "main.o", "ovl.o"]);
    }
}

#[test]
fn input_section_selection_and_sorting() {
    require_tools!();
    let dir = scratch("select");
    bare_metal(&dir);
    assemble(
        &dir,
        "sorted",
        r#"
.section .table.zeta,"a"
.byte 1
.section .table.alpha,"a"
.p2align 3
.quad 2
.section .table.mid,"a"
.p2align 1
.short 3
.section .ctors.65000,"aw"
.quad 4
.section .ctors.10,"aw"
.quad 5
"#,
    );
    stdout_ok(&dir, "ar", &["rcs", "libsorted.a", "sorted.o"]);
    fs::write(
        dir.join("select.ld"),
        r#"
ENTRY(reset_handler)
SECTIONS
{
  . = 0x200000;
  .text : { *(EXCLUDE_FILE(*main.o) .text*) main.o(.text*) *(.vectors) }
  .by_name : { KEEP(*(SORT_BY_NAME(.table.*))) }
  .by_align : { libsorted.a:sorted.o(SORT_BY_ALIGNMENT(.table.*)) }
  .ctors : { KEEP(*(SORT_BY_INIT_PRIORITY(.ctors.*))) }
  .rodata : { INPUT_SECTION_FLAGS (!SHF_WRITE) *(.rodata*) }
  .data : { *(.data*) *(.init_array*) }
  .bss : { *(.bss*) *(COMMON) }
  _sidata = 0; _sdata = ADDR(.data); _edata = .; _sbss = ADDR(.bss); _ebss = .;
  /DISCARD/ : { *(.note.*) }
}
"#,
    )
    .unwrap();
    compare(
        &dir,
        &[
            "-T",
            "select.ld",
            "start.o",
            "main.o",
            "--whole-archive",
            "libsorted.a",
        ],
    );
}

#[test]
fn region_aliases_and_attribute_placement() {
    require_tools!();
    let dir = scratch("regions");
    bare_metal(&dir);
    fs::write(
        dir.join("regions.ld"),
        r#"
ENTRY(reset_handler)
MEMORY
{
  rom (rx) : ORIGIN = 0x1000, LENGTH = 0x4000
  ram (rw!x) : ORIGIN = 0x80000, LENGTH = 0x8000
}
REGION_ALIAS("REGION_TEXT", rom);
SECTIONS
{
  .text : { *(.vectors) *(.text*) } > REGION_TEXT
  .rodata : { *(.rodata*) }
  .data : { *(.data*) *(.init_array*) }
  .bss : { *(.bss*) }
  _sidata = LOADADDR(.data); _sdata = ADDR(.data); _edata = _sdata + SIZEOF(.data);
  _sbss = ADDR(.bss); _ebss = _sbss + SIZEOF(.bss);
  /DISCARD/ : { *(.note.*) }
}
"#,
    )
    .unwrap();
    compare(&dir, &["-T", "regions.ld", "start.o", "main.o"]);
}

#[test]
fn insert_into_the_default_layout() {
    require_tools!();
    let dir = scratch("insert");
    assemble(
        &dir,
        "prog",
        r#"
.globl _start
.text
_start:
  mov $60, %eax
  xor %edi, %edi
  syscall
.section .mydata,"aw"
.globl mydata_item
mydata_item: .quad 7
.data
.quad 1
"#,
    );
    fs::write(
        dir.join("insert.ld"),
        r#"
SECTIONS
{
  .mydata : { __mydata_start = .; KEEP(*(.mydata)) __mydata_end = .; }
}
INSERT AFTER .data;
"#,
    )
    .unwrap();
    compare(&dir, &["-static", "-T", "insert.ld", "prog.o"]);
}

#[test]
fn command_line_section_addresses() {
    require_tools!();
    let dir = scratch("ttext");
    assemble(
        &dir,
        "prog",
        r#"
.globl _start
.text
_start:
  mov $60, %eax
  xor %edi, %edi
  syscall
.data
.globl value
value: .quad 1
.bss
.zero 16
"#,
    );
    compare(
        &dir,
        &["-static", "-Ttext=0x500000", "-Tdata=0x600000", "prog.o"],
    );
    compare(
        &dir,
        &["-static", "--section-start=.bss=0x700000", "prog.o"],
    );
    compare(&dir, &["-static", "-N", "prog.o"]);
    compare(&dir, &["-static", "-n", "prog.o"]);
    compare(
        &dir,
        &["-static", "-Ttext-segment=0x800000", "-N", "prog.o"],
    );
}

/// Where a section given an address on the command line goes in the
/// section header table and among the script's statements: first in the
/// table under the built-in script (with the orphans that follow it), in
/// its statement's place under a `-T` script, and an orphan with an
/// address after the script's sections, which it does not move.
#[test]
fn command_line_addresses_and_scripts() {
    require_tools!();
    let dir = scratch("section-start");
    assemble(
        &dir,
        "prog",
        ".globl _start\n.text\n_start: ret\n.section .rodata\n.byte 1\n.data\n.byte 2\n\
         .bss\n.balign 8\n.zero 8\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    assemble(
        &dir,
        "orphans",
        ".section .mine,\"aw\"\n.byte 3\n.section .mine2,\"aw\"\n.byte 4\n\
         .section .myro,\"a\"\n.byte 5\n.section .mybss,\"aw\",@nobits\n.zero 8\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    fs::write(
        dir.join("plain.ld"),
        "SECTIONS {\n  . = 0x10000;\n  .text : { *(.text) }\n  .rodata : { *(.rodata) }\n  \
         .data : { *(.data) }\n  .bss : { *(.bss) }\n  /DISCARD/ : { *(.note*) }\n}\n",
    )
    .unwrap();
    let cases: &[&[&str]] = &[
        // The script's order.
        &["-T", "plain.ld", "-Tdata=0x30000", "prog.o"],
        &["-T", "plain.ld", "-Tdata=0x8000", "-Tbss=0x4000", "prog.o"],
        &["-T", "plain.ld", "-Tdata=0x30000", "prog.o", "orphans.o"],
        // An orphan with an address is last and moves nothing.
        &[
            "-T",
            "plain.ld",
            "--section-start=.mine=0x700000",
            "prog.o",
            "orphans.o",
        ],
        &["--section-start=.mine=0x700000", "prog.o", "orphans.o"],
        // The built-in script: the sections named come first, each with
        // the orphans placed after it.
        &["-Tdata=0x500000", "prog.o", "orphans.o"],
        &["-Tbss=0x600000", "-Ttext=0x200000", "prog.o", "orphans.o"],
    ];
    let mut compared = true;
    for args in cases {
        compared &= compare(&dir, args);
    }
    if compared {
        return;
    }
    // Without GNU ld: the order of the section headers.
    let names = |args: &[&str]| -> Vec<String> {
        let (ok, stderr) = qld_only(&dir, &[args, &["-o", "qld.out"]].concat());
        assert!(ok, "{args:?}: {stderr}");
        summarize(&dir, "qld.out")
            .sections
            .iter()
            .skip(1)
            .map(|line| line.split(' ').next().unwrap_or_default().to_owned())
            .collect()
    };
    assert_eq!(
        names(&["-T", "plain.ld", "-Tdata=0x30000", "prog.o"]),
        [".text", ".rodata", ".data", ".bss"]
    );
    assert_eq!(
        names(&[
            "-T",
            "plain.ld",
            "--section-start=.mine=0x700000",
            "prog.o",
            "orphans.o"
        ])
        .last()
        .map(String::as_str),
        Some(".mine")
    );
}

#[test]
fn binary_inputs_define_start_end_and_size() {
    require_tools!();
    let dir = scratch("binary-input");
    bare_metal(&dir);
    fs::write(dir.join("blob-1.bin"), b"payload bytes\0\x01\x02").unwrap();
    fs::write(dir.join("flash.ld"), FLASH_SCRIPT).unwrap();
    let args = [
        "-T",
        "flash.ld",
        "start.o",
        "main.o",
        "-b",
        "binary",
        "blob-1.bin",
        "-b",
        "default",
    ];
    if compare(&dir, &args) {
        let nm = stdout_ok(&dir, "nm", &["qld.out"]);
        assert!(nm.contains("_binary_blob_1_bin_start"), "{nm}");
        assert!(nm.contains("A _binary_blob_1_bin_size"), "{nm}");
        compare_raw(&dir, &args);
    }
}

// ---------------------------------------------------------------------------
// Errors.
// ---------------------------------------------------------------------------

#[test]
fn region_overflow_is_reported_like_gnu() {
    require_tools!();
    let dir = scratch("overflow");
    bare_metal(&dir);
    fs::write(
        dir.join("small.ld"),
        FLASH_SCRIPT.replace("LENGTH = 64K", "LENGTH = 16"),
    )
    .unwrap();
    let (ok, stderr) = qld_only(&dir, &["-T", "small.ld", "start.o", "main.o", "-o", "out"]);
    assert!(!ok);
    assert!(
        stderr.contains("will not fit in region `FLASH'"),
        "{stderr}"
    );
    assert!(stderr.contains("region `FLASH' overflowed by"), "{stderr}");
    if let Some(ld) = gnu_ld() {
        let gnu = run(
            &dir,
            &ld,
            &["-T", "small.ld", "start.o", "main.o", "-o", "gnu"],
        );
        let gnu_err = String::from_utf8_lossy(&gnu.stderr);
        let wanted = gnu_err
            .lines()
            .find(|l| l.contains("overflowed by"))
            .and_then(|l| l.split_once("region"))
            .map(|(_, rest)| rest.to_string())
            .unwrap_or_default();
        assert!(stderr.contains(&wanted), "GNU: {gnu_err}\nqld: {stderr}");
    }
}

#[test]
fn failed_assertions_fail_the_link() {
    require_tools!();
    let dir = scratch("assert");
    bare_metal(&dir);
    fs::write(
        dir.join("assert.ld"),
        FLASH_SCRIPT.replace(
            "<= LENGTH(RAM), \"RAM overflow\"",
            "<= 8, \"RAM too small for this image\"",
        ),
    )
    .unwrap();
    let (ok, stderr) = qld_only(&dir, &["-T", "assert.ld", "start.o", "main.o", "-o", "out"]);
    assert!(!ok);
    assert!(stderr.contains("RAM too small for this image"), "{stderr}");
}

#[test]
fn diverging_scripts_are_errors() {
    require_tools!();
    let dir = scratch("diverge");
    bare_metal(&dir);
    // Each pass moves `.text` past where the previous pass put `.data`.
    fs::write(
        dir.join("diverge.ld"),
        r#"
SECTIONS
{
  .text : { *(.text*) *(.vectors) }
  .gap ADDR(.data) + SIZEOF(.data) + 0x1000 : { LONG(0) }
  .data : { *(.data*) *(.init_array*) }
  _sidata = 0; _sdata = 0; _edata = 0; _sbss = 0; _ebss = 0;
}
"#,
    )
    .unwrap();
    let (ok, stderr) = qld_only(
        &dir,
        &["-T", "diverge.ld", "start.o", "main.o", "-o", "out"],
    );
    assert!(!ok, "{stderr}");
    assert!(stderr.contains("did not converge"), "{stderr}");
}

#[test]
fn undefined_symbols_in_expressions_are_errors() {
    require_tools!();
    let dir = scratch("undefined-expr");
    bare_metal(&dir);
    fs::write(
        dir.join("undef.ld"),
        FLASH_SCRIPT.replace(
            "_estack = ORIGIN(RAM) + LENGTH(RAM);",
            "_estack = no_such_symbol + 1;",
        ),
    )
    .unwrap();
    let (ok, stderr) = qld_only(&dir, &["-T", "undef.ld", "start.o", "main.o", "-o", "out"]);
    assert!(!ok);
    assert!(
        stderr.contains("undefined symbol `no_such_symbol' referenced in expression"),
        "{stderr}"
    );
}

#[test]
fn orphan_handling_error_names_the_section() {
    require_tools!();
    let dir = scratch("orphan-error");
    bare_metal(&dir);
    fs::write(
        dir.join("strict.ld"),
        FLASH_SCRIPT.replace("*(.text*)", "*(.text)"),
    )
    .unwrap();
    let (ok, stderr) = qld_only(
        &dir,
        &[
            "--orphan-handling=error",
            "-T",
            "strict.ld",
            "start.o",
            "main.o",
            "-o",
            "out",
        ],
    );
    assert!(!ok);
    assert!(
        stderr.contains("unplaced orphan section `.text.nmi' from `start.o'"),
        "{stderr}"
    );
}

#[test]
fn nocrossrefs_prohibits_references_between_sections() {
    require_tools!();
    let dir = scratch("nocrossrefs");
    assemble(&dir, "start", START);
    assemble(&dir, "main", MAIN);
    // `main` (in .text) reads `counter` (in .data), and .data holds a
    // pointer to `main`.
    let script = FLASH_SCRIPT.replace(
        "ENTRY(reset_handler)",
        "ENTRY(reset_handler)\nNOCROSSREFS(.text .data)\n",
    );
    fs::write(dir.join("ncr.ld"), &script).unwrap();
    let args = ["-T", "ncr.ld", "start.o", "main.o", "-o", "out"];
    let (ok, stderr) = qld_only(&dir, &args);
    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains("prohibited cross reference from .text to `counter' in .data"),
        "{stderr}"
    );
    assert!(
        stderr.contains("prohibited cross reference from .data to `main' in .text"),
        "{stderr}"
    );
    if let Some(ld) = gnu_ld() {
        let gnu = run(
            &dir,
            &ld,
            &["-T", "ncr.ld", "start.o", "main.o", "-o", "gnu"],
        );
        let gnu_err = String::from_utf8_lossy(&gnu.stderr);
        assert!(!gnu.status.success(), "{gnu_err}");
        for line in gnu_err.lines().filter(|l| l.contains("prohibited")) {
            let (_, message) = line.split_once("prohibited").unwrap_or(("", line));
            assert!(
                stderr.contains(message.trim()),
                "GNU: {line}\nqld: {stderr}"
            );
        }
    }

    // NOCROSSREFS_TO only checks references to the first section, so
    // .data -> .text stays legal while .text -> .data does not.
    let script = script.replace("NOCROSSREFS(.text .data)", "NOCROSSREFS_TO(.data .text)");
    fs::write(dir.join("ncr.ld"), &script).unwrap();
    let (ok, stderr) = qld_only(&dir, &args);
    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains("prohibited cross reference from .text to `counter' in .data"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("from .data to `main'"),
        "references to the first section only: {stderr}"
    );
}

/// Truncated and corrupted scripts must give errors, never panics.
#[test]
fn corrupted_scripts_never_panic() {
    require_tools!();
    let dir = scratch("corrupt-script");
    bare_metal(&dir);
    let objects: Vec<(String, Arc<[u8]>)> = ["start.o", "main.o"]
        .iter()
        .map(|n| (n.to_string(), Arc::from(fs::read(dir.join(n)).unwrap())))
        .collect();
    let original = FLASH_SCRIPT.as_bytes();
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
    let script = dir.join("broken.ld");
    for round in 0..400 {
        let mut data = original.to_vec();
        match round % 3 {
            0 => data.truncate((next() as usize) % original.len()),
            1 => {
                for _ in 0..3 {
                    let at = (next() as usize) % data.len();
                    data[at] = b"(){};=.*+-<>ABCDEFGHILMNOPRSTXYZ0123456789,:!/\"x"
                        [(next() as usize) % 47];
                }
            }
            _ => {
                let at = (next() as usize) % data.len();
                data.insert(at, b"0123456789+-*/()"[(next() as usize) % 16]);
            }
        }
        fs::write(&script, &data).unwrap();
        let mut options = LinkOptions::new();
        options.kind = OutputKind::StaticExecutable;
        options.output = Some(dir.join("out"));
        options.push_input(InputKind::Script(script.clone()), InputAttrs::default());
        for (name, bytes) in &objects {
            options.push_input(
                InputKind::Bytes {
                    name: name.into(),
                    data: Arc::clone(bytes),
                },
                InputAttrs::default(),
            );
        }
        let sink = Collect::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.install(|| qld::link(&options, &sink))
        }));
        assert!(
            result.is_ok(),
            "panic on script corruption round {round}:\n{}",
            String::from_utf8_lossy(&data)
        );
    }
}

// ---------------------------------------------------------------------------
// Relocatable output with a script (`-r -T`), as the kernel links modules.
// ---------------------------------------------------------------------------

/// One section of a relocatable file: name, type, flags, address, size, alignment,
/// entry size and contents.
type RelSection = (String, u32, u64, u64, u64, u64, u64, Vec<u8>);

/// The sections of a relocatable ELF file in header order. Contents are
/// left empty for `SHT_NOBITS`, groups, relocations (compared through
/// readelf) and the linkers' own symbol and string tables.
fn relocatable_sections(path: &Path) -> Vec<RelSection> {
    let data = fs::read(path).unwrap();
    let word = |at: usize, n: usize| -> u64 {
        let mut bytes = [0u8; 8];
        bytes[..n].copy_from_slice(&data[at..at + n]);
        u64::from_le_bytes(bytes)
    };
    let shoff = word(0x28, 8) as usize;
    let shnum = word(0x3c, 2) as usize;
    let shstrndx = word(0x3e, 2) as usize;
    let header = |i: usize| shoff + i * 64;
    let names = word(header(shstrndx) + 24, 8) as usize;
    let mut out = Vec::new();
    for i in 1..shnum {
        let h = header(i);
        let name_at = names + word(h, 4) as usize;
        let end = data[name_at..].iter().position(|&b| b == 0).unwrap();
        let name = String::from_utf8_lossy(&data[name_at..name_at + end]).into_owned();
        let sh_type = word(h + 4, 4) as u32;
        let (offset, size) = (word(h + 24, 8) as usize, word(h + 32, 8));
        let contents = if matches!(sh_type, 2 | 3 | 4 | 8 | 17) {
            Vec::new()
        } else if name == ".note.gnu.build-id" {
            // The note header; the hash is of different outputs.
            data[offset..offset + 16].to_vec()
        } else {
            data[offset..offset + size as usize].to_vec()
        };
        let size = if matches!(sh_type, 2 | 3) { 0 } else { size };
        out.push((
            name,
            sh_type,
            word(h + 8, 8),
            word(h + 16, 8),
            size,
            word(h + 48, 8),
            word(h + 56, 8),
            contents,
        ));
    }
    out
}

/// Symbols as `name value section binding type visibility`, sorted, without
/// section symbols and file symbols.
fn relocatable_symbols(dir: &Path, file: &str) -> Vec<String> {
    let text = stdout_ok(dir, "readelf", &["-sW", file]);
    let sections = stdout_ok(dir, "readelf", &["-SW", file]);
    let section_name = |index: &str| -> String {
        let Ok(index) = index.parse::<usize>() else {
            return index.to_string();
        };
        sections
            .lines()
            .find_map(|l| {
                let rest = l.trim_start().strip_prefix('[')?;
                let (number, rest) = rest.split_once(']')?;
                (number.trim().parse::<usize>().ok()? == index)
                    .then(|| rest.split_whitespace().next().unwrap_or("").to_string())
            })
            .unwrap_or_default()
    };
    let mut symbols: Vec<String> = text
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 || !f[0].ends_with(':') || f[3] == "SECTION" || f[3] == "FILE" {
                return None;
            }
            Some(format!(
                "{} {} {} {} {} {}",
                f[7],
                f[1],
                section_name(f[6]),
                f[4],
                f[3],
                f[5]
            ))
        })
        .collect();
    symbols.sort();
    symbols
}

/// Relocations as `section: offset type symbol+addend`.
fn relocatable_relocations(dir: &Path, file: &str) -> Vec<String> {
    let text = stdout_ok(dir, "readelf", &["-rW", file]);
    let mut section = String::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Relocation section '") {
            section = rest.split('\'').next().unwrap_or("").to_string();
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && f[0].chars().all(|c| c.is_ascii_hexdigit()) {
            let target = f.get(4..).map(|r| r.join(" ")).unwrap_or_default();
            out.push(format!("{section}: {} {} {target}", f[0], f[2]));
        }
    }
    out
}

/// Links `-r` with both linkers and compares sections (in order, with
/// contents and script addresses), section-relative symbols and relocations.
fn compare_relocatable(dir: &Path, args: &[&str]) {
    let Some(ld) = comparable_gnu_ld() else {
        println!("SKIPPED: no GNU ld 2.44 or newer to compare against");
        return;
    };
    for (linker, out) in [(ld, "gnu.o"), (qld_path(), "qld.o")] {
        let mut full = vec!["-r"];
        full.extend_from_slice(args);
        full.extend(["-o", out]);
        let result = run(dir, &linker, &full);
        assert!(
            result.status.success(),
            "{} {} failed: {}",
            linker.display(),
            full.join(" "),
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let expected = relocatable_sections(&dir.join("gnu.o"));
    let actual = relocatable_sections(&dir.join("qld.o"));
    let names = |s: &[RelSection]| s.iter().map(|x| x.0.clone()).collect::<Vec<_>>();
    assert_eq!(
        names(&expected),
        names(&actual),
        "section order differs in {}",
        dir.display()
    );
    for (e, a) in expected.iter().zip(&actual) {
        assert_eq!(e, a, "section {} differs in {}", e.0, dir.display());
    }
    assert_eq!(
        relocatable_symbols(dir, "gnu.o"),
        relocatable_symbols(dir, "qld.o"),
        "symbols differ in {}",
        dir.display()
    );
    assert_eq!(
        relocatable_relocations(dir, "gnu.o"),
        relocatable_relocations(dir, "qld.o"),
        "relocations differ in {}",
        dir.display()
    );
}

/// A module-style link: sorted tables, `/DISCARD/`, sections with explicit
/// addresses and `ALIGN`, data commands, `. = ALIGN(8)` (which pads by the
/// addresses GNU ld gives sections while running the script), symbols
/// inside and outside output sections, `PROVIDE`, orphans (same-named ones
/// join the script's section), a COMDAT group (never matched by wildcards
/// in `-r`) and a link-order section.
#[test]
fn relocatable_link_with_a_script() {
    require_tools!();
    let dir = scratch("relocatable-script");
    assemble(
        &dir,
        "a",
        r#"
	.section .rodata,"a"
ra:	.byte 1
	.section .data.bar,"aw"
	.globl bar
bar:	.long 3
	.section .text.a,"ax"
	.globl fa
fa:	ret
	.section .init.text,"ax"
	.globl init_a
init_a:	nop
	ret
	.section .empty,"aw"
	.section alloc_tags,"aw"
	.quad 7
	.section .tbl,"a"
	.globl tbl_a
tbl_a:	.quad ra
	.section "__ksymtab+foo","a"
	.quad fa
	.section "__ksymtab+bar","a"
	.quad bar
	.section .discard.x,"a"
	.quad 1
	.section .text.inl,"axG",@progbits,inl,comdat
	.weak inl
inl:	ret
	.section __patchable_function_entries,"awo",@progbits,.text.a
	.quad fa
"#,
    );
    assemble(
        &dir,
        "b",
        r#"
	.section .rodata,"a"
rb:	.byte 2
	.section .text.b,"ax"
	.globl fb
fb:	nop
	ret
	.section alloc_tags,"aw"
	.quad 8
	.section .tbl,"a"
	.quad rb
	.section .text.inl,"axG",@progbits,inl,comdat
	.weak inl
inl:	ret
	.section .bss,"aw",@nobits
	.zero 16
"#,
    );
    fs::write(
        dir.join("module.ld"),
        r#"
abs_sym = 0x1234;
SECTIONS {
 /DISCARD/ : { *(.discard) *(.discard.*) }
 __ksymtab 0 : ALIGN(8) { *(SORT(__ksymtab+*)) }
 .text : { *(.text.b) *(.text .text.*) }
 .rodata : { a.o(.rodata) }
 .onlysyms : { only_start = .; only_end = .; }
 .dataish : { BYTE(1) SHORT(2) }
 .codetag.alloc_tags : { . = ALIGN(8); __start_alloc_tags = .; KEEP(*(alloc_tags)) __stop_alloc_tags = .; }
 .tbl : { tbl_start = .; *(.tbl) tbl_end = .; PROVIDE(tbl_unused = .); tbl_size = tbl_end - tbl_start; }
 .emptyout : { *(.nothing) }
 .aligned : { . = ALIGN(16); *(.data.bar) . = . + 4; after = .; }
}
alias_fa = fa;
alias_off = fa + 1;
"#,
    )
    .unwrap();
    compare_relocatable(&dir, &["-T", "module.ld", "a.o", "b.o"]);
    // Without a script, x86-64 relocatable output follows GNU ld's built-in
    // `-r` layout, with `--build-id` first.
    compare_relocatable(&dir, &["--build-id", "a.o", "b.o"]);
}

/// `-T` scripts and the scripts they `INCLUDE` are read through
/// `LinkOptions::input_provider`, like other inputs, and give the same
/// output as the files on disk.
#[test]
fn scripts_from_the_input_provider() {
    require_tools!();
    let dir = scratch("provider-script");
    bare_metal(&dir);
    fs::write(dir.join("flash.ld"), FLASH_SCRIPT).unwrap();
    let (ok, stderr) = qld_only(
        &dir,
        &["-T", "flash.ld", "start.o", "main.o", "-o", "disk.out"],
    );
    assert!(ok, "{stderr}");
    let memory = qld::input::source::MemoryFiles::new()
        .with("virtual/outer.ld", &b"INCLUDE inner.ld\n"[..])
        .with("virtual/inner.ld", FLASH_SCRIPT.as_bytes().to_vec());
    let mut options = LinkOptions::new();
    options.kind = OutputKind::StaticExecutable;
    options.output = Some(dir.join("memory.out"));
    options.search_paths.push("virtual".into());
    options.input_provider = Some(Arc::new(memory));
    options.push_input(
        InputKind::Script("virtual/outer.ld".into()),
        InputAttrs::default(),
    );
    for name in ["start.o", "main.o"] {
        options.push_input(InputKind::File(dir.join(name)), InputAttrs::default());
    }
    let sink = Collect::new();
    qld::link(&options, &sink).unwrap_or_else(|e| panic!("{e}: {:?}", sink));
    assert_eq!(
        fs::read(dir.join("disk.out")).unwrap(),
        fs::read(dir.join("memory.out")).unwrap(),
        "the scripts from memory give another output"
    );
}

// ---------------------------------------------------------------------------
// `--defsym` with linker script expressions.
// ---------------------------------------------------------------------------

const DEFSYM_INPUT: &str = r#"
	.text
	.globl _start
_start:
	mov $60, %eax
	syscall
	.globl fn
	.type fn,@function
fn:	ret
	.size fn, 1
	.data
	.globl table, table_end
table:	.quad 1,2,3
table_end:
	.quad use_me
"#;

/// `--defsym` options exercising GNU ld's expression rules: arithmetic
/// makes a value absolute, a lone symbol keeps its section, the type of the
/// one symbol an expression reads is copied, built-ins read the final
/// layout, and forward references to later `--defsym`s settle.
const DEFSYMS: &[&str] = &[
    "--defsym=d_off=fn+4",
    "--defsym=d_mul=fn*2",
    "--defsym=d_addr=ADDR(.data)+0x10",
    "--defsym=d_size=SIZEOF(.text)",
    "--defsym=d_diff=table_end-table",
    "--defsym=d_later=table+8",
    "--defsym=d_cond=DEFINED(fn)?fn:0",
    "--defsym=d_align=ALIGN(table,0x100)",
    "--defsym=d_abs=ABSOLUTE(fn)",
    "--defsym=d_page=CONSTANT(MAXPAGESIZE)",
    "--defsym=d_load=LOADADDR(.data)",
    "--defsym=d_max=MAX(fn,table)",
    "--defsym=d_alias=fn",
    "--defsym=use_me=table_end-8",
];

/// `name value type binding absolute` of the symbols starting with `d_`
/// or named `use_me`, sorted.
fn defsym_symbols(dir: &Path, file: &str) -> Vec<String> {
    let text = stdout_ok(dir, "readelf", &["-sW", file]);
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let name = *f.get(7)?;
            (name.starts_with("d_") || name == "use_me" || name == "script_uses").then(|| {
                format!(
                    "{name} {} {} {} {}",
                    f[1],
                    f[3],
                    f[4],
                    if f[6] == "ABS" { "ABS" } else { "section" }
                )
            })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn compare_defsyms(dir: &Path, args: &[&str]) {
    let Some(ld) = comparable_gnu_ld() else {
        println!("SKIPPED: no GNU ld 2.44 or newer to compare against");
        return;
    };
    for (linker, out) in [(ld, "gnu.out"), (qld_path(), "qld.out")] {
        let mut full = args.to_vec();
        full.extend(["-o", out]);
        let result = run(dir, &linker, &full);
        assert!(
            result.status.success(),
            "{} {} failed: {}",
            linker.display(),
            full.join(" "),
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let expected = defsym_symbols(dir, "gnu.out");
    assert!(expected.len() >= 10, "{expected:?}");
    assert_eq!(
        expected,
        defsym_symbols(dir, "qld.out"),
        "--defsym symbols differ in {}",
        dir.display()
    );
}

#[test]
fn defsym_expressions_like_gnu_ld() {
    require_tools!();
    let dir = scratch("defsym-expressions");
    assemble(&dir, "a", DEFSYM_INPUT);
    let mut args = vec!["-static", "a.o"];
    args.extend_from_slice(DEFSYMS);
    compare_defsyms(&dir, &args);
}

/// Under a linker script, `--defsym`s are assignments before the script's
/// own statements, which may read them.
#[test]
fn defsym_expressions_with_a_script() {
    require_tools!();
    let dir = scratch("defsym-script");
    assemble(&dir, "a", DEFSYM_INPUT);
    fs::write(
        dir.join("t.ld"),
        "SECTIONS {
  . = 0x10000;
  .text : { *(.text) }
  . = ALIGN(0x1000);
  .data : { *(.data) data_end = .; }
  script_uses = d_mul + 1;
}
",
    )
    .unwrap();
    let mut args = vec!["-static", "-T", "t.ld", "a.o", "--defsym=d_end=data_end-4"];
    args.extend_from_slice(DEFSYMS);
    compare_defsyms(&dir, &args);
}

/// Symbols with absolute values are numbers in a PIE too, whether the
/// linker script engine or the default layout evaluates them: narrow fields
/// can hold them, and neither data nor the GOT needs a dynamic relocation.
/// (GNU ld's x86 backend rejects the narrow fields here, its Arm backend
/// accepts them; lld accepts them on both.) A number assigned inside an
/// output section is relative to it.
#[test]
fn absolute_symbols_in_a_pie_are_not_relocated() {
    require_tools!();
    let dir = scratch("absolute-pie");
    assemble(
        &dir,
        "a",
        "\t.globl _start\n_start:\tmov d_num@GOTPCREL(%rip), %rax\n\tret\nother: ret\n\
         \t.globl other\n\t.data\n\t.quad d_num\n\t.long d_num\n\t.short d_later\n\
         \t.short d_cond\n\t.quad d_diff\n\t.quad d_rel\n",
    );
    fs::write(
        dir.join("t.ld"),
        "SECTIONS {
  . = SIZEOF_HEADERS;
  .text : { *(.text) }
  . = ALIGN(0x1000);
  .dynamic : { *(.dynamic) }
  .got : { *(.got) }
  d_num = 0x1234;
  d_later = d_after + 1;
  d_cond = SIZEOF(.text) > 4 ? 5 : 6;
  d_diff = other - _start;
  d_after = 0x10;
  .data : { d_rel = 0; *(.data) }
}
",
    )
    .unwrap();
    let options: &[&[&str]] = &[
        &["-T", "t.ld"],
        &[
            "--section-start=.data=0x500000",
            "--defsym=d_num=0x1234",
            "--defsym=d_later=d_after+1",
            "--defsym=d_cond=SIZEOF(.text)>4?5:6",
            "--defsym=d_diff=other-_start",
            "--defsym=d_after=0x10",
            "--defsym=d_rel=ADDR(.data)",
        ],
        &[
            "--defsym=d_num=0x1234",
            "--defsym=d_later=d_after+1",
            "--defsym=d_cond=SIZEOF(.text)>4?5:6",
            "--defsym=d_diff=other-_start",
            "--defsym=d_after=0x10",
            "--defsym=d_rel=ADDR(.data)",
        ],
    ];
    let expected = [
        0x34, 0x12, 0, 0, 0, 0, 0, 0, 0x34, 0x12, 0, 0, 0x11, 0, 5, 0, 8, 0, 0, 0, 0, 0, 0, 0,
    ];
    for extra in options {
        let mut args = vec!["-pie", "--no-dynamic-linker", "a.o", "-o", "out"];
        args.extend_from_slice(extra);
        let (ok, stderr) = qld_only(&dir, &args);
        assert!(ok, "{extra:?}: {stderr}");
        let relocations = stdout_ok(&dir, "readelf", &["-rW", "out"]);
        assert_eq!(
            relocations.matches("R_X86_64_").count(),
            1,
            "{extra:?}: only d_rel is an address\n{relocations}"
        );
        assert!(relocations.contains("R_X86_64_RELATIVE"), "{relocations}");
        stdout_ok(
            &dir,
            "objcopy",
            &["-O", "binary", "-j", ".data", "out", "data.bin"],
        );
        let data = fs::read(dir.join("data.bin")).unwrap();
        assert_eq!(data.get(..24), Some(&expected[..]), "{extra:?}");
        stdout_ok(
            &dir,
            "objcopy",
            &["-O", "binary", "-j", ".got", "out", "got.bin"],
        );
        let got = fs::read(dir.join("got.bin")).unwrap();
        assert!(
            got.chunks(8).any(|w| w == 0x1234u64.to_le_bytes()),
            "{extra:?}: {got:x?}"
        );
    }
}

/// Relocatable output: values relative to sections or absolute, and copied
/// types, as GNU ld writes them.
#[test]
fn defsym_expressions_in_relocatable_output() {
    require_tools!();
    let dir = scratch("defsym-relocatable");
    assemble(&dir, "a", DEFSYM_INPUT);
    compare_relocatable(
        &dir,
        &[
            "a.o",
            "--defsym=r_mul=fn*2",
            "--defsym=r_off=fn+4",
            "--defsym=r_alias=table",
            "--defsym=r_num=0x42",
            "--defsym=r_cond=DEFINED(nothing)?1:table_end",
        ],
    );
}

#[test]
fn defsym_syntax_errors_are_reported() {
    require_tools!();
    let dir = scratch("defsym-syntax");
    assemble(&dir, "a", DEFSYM_INPUT);
    let (ok, stderr) = qld_only(&dir, &["-static", "a.o", "--defsym=bad=fn+*2", "-o", "out"]);
    assert!(!ok, "a malformed --defsym links");
    assert!(stderr.contains("--defsym"), "{stderr}");
    assert!(!stderr.contains("not implemented"), "{stderr}");
}

/// Position-independent executables through the script engine (an
/// implicit script, `-Ttext`): the program headers outgrow GNU ld's first
/// `SIZEOF_HEADERS` estimate, and layout runs again with the real size, as
/// GNU ld's `ldelf_map_segments` does, instead of failing. The text
/// addresses are GNU ld's. (The dynamic sections themselves differ from
/// GNU ld's in size, which is not the script engine's doing.)
#[test]
fn pie_program_headers_outgrowing_the_estimate() {
    require_tools!();
    let dir = scratch("pie-headers");
    assemble(
        &dir,
        "start",
        "\t.text\n\t.globl _start\n_start:\n\tlea x_sym(%rip), %rax\n\tret\n",
    );
    fs::write(dir.join("extra.ld"), "x_sym = 1;\n").unwrap();
    let gnu = comparable_gnu_ld();
    for extra in ["extra.ld", "-Ttext=0x2000"] {
        let mut args = vec!["-pie", "--dynamic-linker=/lib/ld.so", "start.o", extra];
        if extra.starts_with("-T") {
            args.push("--defsym=x_sym=1");
        }
        let mut qld_args = args.clone();
        qld_args.extend(["-o", "qld.out"]);
        let (ok, stderr) = qld_only(&dir, &qld_args);
        assert!(ok, "{extra}: {stderr}");
        let headers = stdout_ok(&dir, "readelf", &["-lW", "qld.out"]);
        let count = headers
            .lines()
            .filter(|l| {
                let l = l.trim_start();
                l.starts_with("LOAD")
                    || l.starts_with("PHDR")
                    || l.starts_with("GNU_")
                    || l.starts_with("INTERP")
                    || l.starts_with("DYNAMIC")
                    || l.starts_with("NOTE")
            })
            .count();
        let phdr = headers
            .lines()
            .find(|l| l.trim_start().starts_with("PHDR"))
            .unwrap_or_else(|| panic!("{extra}: no PT_PHDR:\n{headers}"));
        let size = phdr.split_whitespace().nth(4).unwrap_or_default();
        assert_eq!(
            u64::from_str_radix(size.trim_start_matches("0x"), 16).unwrap(),
            56 * count as u64,
            "{extra}: {headers}"
        );
        if let Some(ld) = &gnu {
            let mut gnu_args = args.clone();
            gnu_args.extend(["-o", "gnu.out"]);
            assert!(run(&dir, ld, &gnu_args).status.success());
            let text = |file: &str| {
                stdout_ok(&dir, "readelf", &["-SW", file])
                    .lines()
                    .find(|l| l.contains(" .text "))
                    .map(|l| {
                        l.split(']')
                            .nth(1)
                            .unwrap_or("")
                            .split_whitespace()
                            .nth(2)
                            .unwrap_or("")
                            .to_string()
                    })
                    .unwrap_or_default()
            };
            assert_eq!(text("gnu.out"), text("qld.out"), "{extra}: .text address");
        }
    }
}

// ---------------------------------------------------------------------------
// Symbol table conventions: bindings, file symbols.
// ---------------------------------------------------------------------------

/// `.symtab` as sorted `name type binding visibility` lines, file symbols
/// included (the unnamed one as `<none>`); values and section indexes
/// differ between the linkers' layouts and are left out.
fn symtab_lines(dir: &Path, file: &str) -> Vec<String> {
    let text = stdout_ok(dir, "readelf", &["-sW", file]);
    let mut out: Vec<String> = text
        .lines()
        .skip_while(|l| !l.contains("'.symtab'"))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 7 || !f[0].ends_with(':') || f[3] == "SECTION" || f[0] == "0:" {
                return None;
            }
            Some(format!(
                "{} {} {} {}",
                f.get(7).copied().unwrap_or("<none>"),
                f[3],
                f[4],
                f[5]
            ))
        })
        .collect();
    out.sort();
    out
}

/// GNU ld keeps hidden symbols of input objects global in executables,
/// makes them local in shared objects, always makes the hidden symbols it
/// and linker scripts define local (without visibility, after an unnamed
/// file symbol), adds a file symbol named after each input without one,
/// and always defines `_edata`, `__bss_start` and `_end` in executables and
/// `_DYNAMIC` in dynamic outputs.
#[test]
fn symbol_table_bindings_like_gnu_ld() {
    require_tools!();
    let Some(ld) = comparable_gnu_ld() else {
        println!("SKIPPED: no GNU ld 2.44 or newer to compare against");
        return;
    };
    let dir = scratch("symtab-bindings");
    fs::create_dir_all(dir.join("sub")).unwrap();
    assemble(
        &dir,
        "sub/x",
        "\t.text\n\t.globl _start\n_start:\n\tlea hidden_fn(%rip), %rax\n\tlea __ehdr_start(%rip), %rax\n\tlea script_hidden(%rip), %rax\n\tcall local_fn\n\tret\nlocal_fn:\n\tret\n",
    );
    assemble(
        &dir,
        "y",
        "\t.file \"y.c\"\n\t.text\n\t.globl hidden_fn\n\t.hidden hidden_fn\n\t.type hidden_fn, @function\nhidden_fn:\n\tret\n\t.size hidden_fn, 1\n\t.globl prot_fn\n\t.protected prot_fn\nprot_fn:\n\tret\n\t.data\n\t.globl hidden_data\n\t.hidden hidden_data\nhidden_data:\n\t.long 1\nylocal:\n\t.long 2\n",
    );
    fs::write(dir.join("hide.ld"), "HIDDEN(script_hidden = 0x10);\n").unwrap();
    let cases: &[&[&str]] = &[
        &["-static", "sub/x.o", "y.o", "hide.ld"],
        &[
            "-pie",
            "--dynamic-linker=/lib/ld.so",
            "sub/x.o",
            "y.o",
            "hide.ld",
        ],
        &["-shared", "sub/x.o", "y.o", "hide.ld"],
        &["-r", "sub/x.o", "y.o"],
    ];
    for args in cases {
        for (linker, out) in [(&ld, "gnu.out"), (&qld_path(), "qld.out")] {
            let mut full = args.to_vec();
            full.extend(["-o", out]);
            let result = run(&dir, linker, &full);
            assert!(
                result.status.success(),
                "{} {}: {}",
                linker.display(),
                full.join(" "),
                String::from_utf8_lossy(&result.stderr)
            );
        }
        assert_eq!(
            symtab_lines(&dir, "gnu.out"),
            symtab_lines(&dir, "qld.out"),
            "symbol tables differ for {}",
            args.join(" ")
        );
    }
}

/// `NEXT_SECTION` is the first output section after the statement that
/// names it, whatever the sections before it are: an empty orphan with an
/// alignment (the `.tm_clone_table` of `crtbegin.o`), which GNU ld inserts
/// before the first assignment to `.` after `.data`, is behind
/// `. = ALIGN(ALIGNOF(NEXT_SECTION))` and does not move `.bss`.
#[test]
fn next_section_skips_what_is_before_the_statement() {
    require_tools!();
    let dir = scratch("next-section");
    assemble(
        &dir,
        "a",
        r#"
.text
.globl _start
_start: lea tmc_end(%rip), %rax
ret
.data
.byte 1, 2, 3
.section .tm_clone_table,"aw",@progbits
.balign 64
.globl tmc_end
.hidden tmc_end
tmc_end:
.bss
.zero 5
"#,
    );
    let script = |middle: &str, before_bss: &str| {
        format!(
            "SECTIONS {{\n  . = 0x10000;\n  .text : {{ *(.text) }}\n  .data : {{ *(.data) }}\n  \
             {middle}\n  x1 = .;\n  . = ALIGN(ALIGNOF(NEXT_SECTION));\n  x2 = .;\n  \
             {before_bss}\n  .bss : {{ *(.bss) }}\n  x3 = SIZEOF(NEXT_SECTION);\n}}\n"
        )
    };
    let explicit = ".tm_clone_table : { *(.tm_clone_table) }";
    let cases = [
        // The orphan goes before `. = ALIGN(…)`.
        ("orphan", script("", "")),
        // An empty section before the statement is not the next one …
        ("before", script(explicit, "")),
        // … and one after it is, even though it is not output.
        ("after", script("", explicit)),
        // A statement nothing is placed in does not count.
        (
            "absent",
            script("", ".nothing : ALIGN(128) { *(.nothing) }"),
        ),
        (
            "symbol",
            script("", ".marked : ALIGN(32) { marked = .; *(.nothing) }"),
        ),
    ];
    for (name, text) in &cases {
        let file = format!("{name}.ld");
        fs::write(dir.join(&file), text).unwrap();
        let args = ["-T", file.as_str(), "a.o"];
        let (ok, stderr) = qld_only(&dir, &[args.as_slice(), &["-o", "qld.out"]].concat());
        assert!(ok, "{name}: {stderr}");
        let symbols = summarize(&dir, "qld.out").symbols;
        let value = |symbol: &str| {
            symbols
                .iter()
                .find_map(|line| line.strip_suffix(&format!(" {symbol}")))
                .and_then(|value| u64::from_str_radix(value, 16).ok())
                .unwrap_or_else(|| panic!("{name}: no {symbol} in {symbols:?}"))
        };
        println!("{name}: x1={:#x} x2={:#x}", value("x1"), value("x2"));
        compare(&dir, &args);
    }
}

/// The first thread-local section takes the largest alignment of the
/// thread-local sections that follow it, so that `PT_TLS` starts aligned
/// (GNU ld's `_bfd_elf_tls_setup`), and a section given an address keeps
/// no more alignment than the address has.
#[test]
fn first_tls_section_takes_the_alignment_of_pt_tls() {
    require_tools!();
    let dir = scratch("tls-align");
    assemble(
        &dir,
        "a",
        r#"
.text
.globl _start
_start: mov %fs:0, %rax
ret
.data
.long 7
.section .tdata,"awT",@progbits
.balign 8
.globl tl
tl: .quad 5
.section .tbss,"awT",@nobits
.balign 64
.globl tz
tz: .zero 8
"#,
    );
    let script = |tls: &str| {
        format!(
            "SECTIONS {{\n  . = 0x10000 + SIZEOF_HEADERS;\n  .text : {{ *(.text) }}\n  {tls}\n  \
             .data : {{ *(.data) }}\n  .bss : {{ *(.bss) }}\n}}\n"
        )
    };
    let cases = [
        ("plain", ".tdata : { *(.tdata) } .tbss : { *(.tbss) }"),
        // A statement with nothing in it is not in the way.
        (
            "absent",
            ".tdata : { *(.tdata) } .none : { *(.none) } .tbss : { *(.tbss) }",
        ),
        // ALIGN of a later section counts, SUBALIGN replaces the inputs'.
        (
            "align",
            ".tdata : { *(.tdata) } .tbss : ALIGN(128) { *(.tbss) }",
        ),
        (
            "subalign",
            ".tdata : { *(.tdata) } .tbss : SUBALIGN(16) { *(.tbss) }",
        ),
        // With SUBALIGN the first section is placed on the boundary and
        // keeps its own alignment.
        (
            "subalign-first",
            ".tdata : SUBALIGN(1) { *(.tdata) } .tbss : SUBALIGN(16) { *(.tbss) }",
        ),
        (
            "subalign-2",
            ".tdata : SUBALIGN(2) { *(.tdata) } .tbss : { *(.tbss) }",
        ),
        // The address decides, and limits the alignment.
        (
            "address",
            ".tdata 0x12344 : { *(.tdata) } .tbss : { *(.tbss) }",
        ),
        (
            "address-128",
            ".tdata 0x12340 : { *(.tdata) } .tbss : ALIGN(128) { *(.tbss) }",
        ),
        // `.tbss` first, and both as orphans.
        ("reversed", ".tbss : { *(.tbss) } .tdata : { *(.tdata) }"),
        ("orphans", ""),
    ];
    for (name, tls) in &cases {
        let file = format!("{name}.ld");
        fs::write(dir.join(&file), script(tls)).unwrap();
        let args = ["-T", file.as_str(), "a.o"];
        let (ok, stderr) = qld_only(&dir, &[args.as_slice(), &["-o", "qld.out"]].concat());
        assert!(ok, "{name}: {stderr}");
        let summary = summarize(&dir, "qld.out");
        let tdata = summary
            .sections
            .iter()
            .find(|line| line.starts_with(".tdata "))
            .unwrap_or_else(|| panic!("{name}: {summary:?}"));
        let expected = match *name {
            "plain" | "absent" | "orphans" => Some("align=64"),
            "align" => Some("align=128"),
            "subalign" => Some("align=16"),
            "subalign-first" => Some("align=1"),
            "address" => Some("addr=0000000000012344"),
            "address-128" => Some("align=64"),
            _ => None,
        };
        if let Some(expected) = expected {
            assert!(tdata.contains(expected), "{name}: {tdata}");
        }
        compare(&dir, &args);
    }
    // The same limit for a section that is not thread-local.
    fs::write(
        dir.join("odd.ld"),
        "SECTIONS { . = 0x10000; .text : { *(.text) } .data 0x12342 : { *(.data) } }\n",
    )
    .unwrap();
    compare(&dir, &["-T", "odd.ld", "a.o"]);
}

/// `_GLOBAL_OFFSET_TABLE_` in an x86 link with no GOT: the assembler adds
/// an undefined `_GLOBAL_OFFSET_TABLE_` for every GOT relocation, and when
/// the linker relaxes them all away the symbol is not in the output at
/// all, as with GNU ld. When code does use the GOT base, the symbol and
/// the code agree on where `.got.plt` would be, also under a script that
/// has no statement for it.
#[test]
fn global_offset_table_symbol_without_a_got() {
    require_tools!();
    let dir = scratch("no-got");
    assemble(
        &dir,
        "relaxed",
        r#"
.text
.globl _start
_start: mov value@GOTPCREL(%rip), %rax
ret
.data
.globl value
.hidden value
value: .quad 1
"#,
    );
    assemble(
        &dir,
        "used",
        r#"
.text
.globl _start
_start: lea _GLOBAL_OFFSET_TABLE_(%rip), %rax
ret
.data
.quad 1
"#,
    );
    fs::write(
        dir.join("got.ld"),
        "SECTIONS {\n  . = 0x10000;\n  .text : { *(.text) }\n  . = ALIGN(0x1000);\n  \
         .got : { *(.got) }\n  . = . + 0x100;\n  got_plt = .;\n  \
         .got.plt : { *(.got.plt) }\n  .data : { *(.data) }\n}\n",
    )
    .unwrap();
    fs::write(
        dir.join("none.ld"),
        "SECTIONS {\n  . = 0x10000;\n  .text : { *(.text) }\n  . = ALIGN(0x1000);\n  \
         .data : { *(.data) }\n  /DISCARD/ : { *(.note*) }\n}\n",
    )
    .unwrap();
    let got_symbol = |summary: &Summary| -> Option<String> {
        summary
            .symbols
            .iter()
            .find_map(|line| line.strip_suffix(" _GLOBAL_OFFSET_TABLE_"))
            .map(str::to_owned)
    };
    let variants: &[&[&str]] = &[
        &[],
        &["-pie"],
        &["-shared"],
        &["-T", "got.ld"],
        &["-T", "none.ld"],
    ];
    for options in variants {
        // Relaxed away: no GOT and no symbol, in either linker.
        let mut args = options.to_vec();
        args.extend(["relaxed.o", "-o", "qld.out"]);
        let (ok, stderr) = qld_only(&dir, &args);
        assert!(ok, "{options:?}: {stderr}");
        let summary = summarize(&dir, "qld.out");
        assert!(
            !summary.sections.iter().any(|line| line.starts_with(".got")),
            "{options:?}: {summary:?}"
        );
        assert_eq!(got_symbol(&summary), None, "{options:?}: {summary:?}");
        let dynamic = stdout_ok(&dir, "readelf", &["--dyn-syms", "-W", "qld.out"]);
        assert!(!dynamic.contains("_GLOBAL_OFFSET_TABLE_"), "{dynamic}");
        if let Some(ld) = comparable_gnu_ld() {
            let mut args = options.to_vec();
            args.extend(["relaxed.o", "-o", "gnu.out"]);
            assert!(run(&dir, &ld, &args).status.success());
            assert_eq!(got_symbol(&summarize(&dir, "gnu.out")), None, "{options:?}");
        }

        // Used: the symbol is where the code finds the base.
        let mut args = options.to_vec();
        args.extend(["used.o", "-o", "qld.out"]);
        let (ok, stderr) = qld_only(&dir, &args);
        assert!(ok, "{options:?}: {stderr}");
        let summary = summarize(&dir, "qld.out");
        let value = got_symbol(&summary).unwrap_or_else(|| panic!("{options:?}: {summary:?}"));
        let value = u64::from_str_radix(&value, 16).unwrap();
        assert_ne!(value, 0, "{options:?}: {summary:?}");
        if *options == ["-T", "got.ld"] {
            assert!(
                summary.symbols.contains(&format!("{value:016x} got_plt")),
                "{summary:?}"
            );
        }
        if tool("objdump").is_some() {
            // lea 0x...(%rip),%rax        # <address> <symbol>
            let code = stdout_ok(&dir, "objdump", &["-d", "qld.out"]);
            let target = code
                .lines()
                .find(|line| line.contains("lea "))
                .and_then(|line| line.split('#').nth(1))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|address| u64::from_str_radix(address, 16).ok());
            assert_eq!(target, Some(value), "{options:?}: {code}");
        }
    }
}

/// The script `--verbose` prints, between its two lines of `=`.
fn built_in_script(dir: &Path, options: &[&str]) -> String {
    let mut args = options.to_vec();
    args.push("--verbose");
    let text = stdout_ok(dir, qld_path().to_str().unwrap(), &args);
    let rule = format!("{}\n", "=".repeat(50));
    let mut parts = text.split(rule.as_str());
    parts.next().expect("the frame");
    parts.next().expect("a script").to_owned()
}

/// Links `name.o` with the built-in layout, with the script `--verbose`
/// prints for it, and with GNU ld (its own built-in script), and asserts
/// that sections, segments and symbol values are the same in all three.
fn built_in_layout_agrees(dir: &Path, name: &str, options: &[&str]) {
    let object = format!("{name}.o");
    let mut args = options.to_vec();
    args.extend([object.as_str(), "-o", "default.out"]);
    let (ok, stderr) = qld_only(dir, &args);
    assert!(ok, "{name}: {stderr}");
    let default = summarize(dir, "default.out");

    let script = format!("{name}.ld");
    fs::write(dir.join(&script), built_in_script(dir, options)).unwrap();
    let mut args = options.to_vec();
    args.extend(["-T", &script, object.as_str(), "-o", "scripted.out"]);
    let (ok, stderr) = qld_only(dir, &args);
    assert!(ok, "{name}: {stderr}");
    let scripted = summarize(dir, "scripted.out");
    assert_eq!(default.sections, scripted.sections, "{name}: sections");
    assert_eq!(default.segments, scripted.segments, "{name}: segments");
    assert_eq!(default.symbols, scripted.symbols, "{name}: symbols");

    let mut args = options.to_vec();
    args.push(object.as_str());
    compare(dir, &args);
}

/// The built-in layout against GNU ld's and against the script engine,
/// where the three used to differ: a symbol of an empty section with an
/// alignment, a `.tbss` more aligned than `.tdata`, empty thread-local
/// sections with an alignment, and the place of the RELRO region.
#[test]
fn built_in_layout_like_gnu_ld() {
    require_tools!();
    let dir = scratch("built-in-layout");
    // Every object has a stack note, so that GNU ld writes PT_GNU_STACK
    // too, and an 8-byte `.bss`, which GNU ld would pad to 8 bytes.
    let tail = ".bss\n.balign 8\n.zero 8\n.section .note.GNU-stack,\"\",@progbits\n";
    let head = ".globl _start\n.text\n_start: ret\n";

    // `__TMC_END__` of crtend.o: the section is not in the output and
    // does not move `.bss`, and its symbol has the aligned address.
    let source = format!(
        "{head}.data\n.byte 1\n.section .tm_clone_table,\"aw\",@progbits\n.balign 8\n\
         .globl __TMC_END__\n__TMC_END__:\n.section .mydata,\"aw\",@progbits\n.byte 2\n{tail}"
    );
    assemble(&dir, "empty", &source);
    built_in_layout_agrees(&dir, "empty", &[]);
    let summary = summarize(&dir, "default.out");
    let symbol = summary
        .symbols
        .iter()
        .find_map(|line| line.strip_suffix(" __TMC_END__"))
        .unwrap_or_else(|| panic!("{summary:?}"));
    assert_eq!(u64::from_str_radix(symbol, 16).unwrap() % 8, 0, "{symbol}");

    // The same without a property note, so with no read-only data at all:
    // with separate code the data segment starts on a page boundary.
    stdout_ok(
        &dir,
        "as",
        &["--64", "-mx86-used-note=no", "-o", "bare.o", "empty.s"],
    );
    for options in [&[][..], &["-z", "noseparate-code"]] {
        built_in_layout_agrees(&dir, "bare", options);
    }

    // Without RELRO (`-z norelro`, or no RELRO section): the data segment
    // starts on the page boundary itself when that saves a page (GNU ld's
    // `lang_size_segment`), else it keeps the page offset.
    let no_relro: [&[&str]; 5] = [
        &[],
        &["-z", "norelro"],
        &["-z", "noseparate-code"],
        &["-z", "norelro", "-z", "noseparate-code"],
        &["-z", "norelro", "-z", "max-page-size=0x10000"],
    ];
    for (name, rodata, data, bss) in [
        ("page-saved", 0x700, 0xc00, 0x10),
        ("page-kept", 0x700, 0x1800, 0x10),
        ("page-shared", 0x10, 0x8, 0x800),
    ] {
        let source = format!(
            "{head}.section .rodata\n.zero {rodata}\n.data\n.zero {data}\n.quad _edata, _end\n\
             .bss\n.zero {bss}\n.section .note.GNU-stack,\"\",@progbits\n"
        );
        assemble(&dir, name, &source);
        for options in no_relro {
            built_in_layout_agrees(&dir, name, options);
        }
    }

    // Nothing writable has contents: `_edata` is where `.bss` starts, and
    // a segment of `.bss` alone has BFD's file offset.
    assemble(
        &dir,
        "bss-only",
        &format!("{head}.section .rodata\n.zero 0x10\n{tail}"),
    );
    for options in no_relro {
        built_in_layout_agrees(&dir, "bss-only", options);
    }

    // A thread-local orphan leads the RELRO region, which starts with it;
    // without RELRO the segment starts at its alignment.
    for (name, section) in [
        ("tls-orphan", ".mytdata,\"awT\",@progbits"),
        ("tbss-orphan", ".mytbss,\"awT\",@nobits"),
    ] {
        let source = format!(
            "{head}.section .rodata\n.zero 0x123\n.section .data.rel.ro,\"aw\"\n.zero 0x700\n\
             .section {section}\n.balign 64\n.zero 0x40\n.data\n.byte 1\n{tail}"
        );
        assemble(&dir, name, &source);
        for options in [&[][..], &["-z", "norelro"]] {
            built_in_layout_agrees(&dir, name, options);
        }
    }

    // Thread-local sections: `.tbss` takes no room but its alignment
    // moves what follows; an empty one counts with its alignment when it
    // is not the first.
    let tls = |tdata: (u32, u32), tbss: (u32, u32)| {
        let zero = |size: u32| {
            if size == 0 {
                String::new()
            } else {
                format!(".zero {size}\n")
            }
        };
        format!(
            "{head}.section .rodata\n.byte 1\n.section .tdata,\"awT\"\n.balign {}\n{}\
             .section .tbss,\"awT\",@nobits\n.balign {}\n{}\
             .section .init_array,\"aw\"\n.quad 0\n.data\n.byte 1\n{tail}",
            tdata.0,
            zero(tdata.1),
            tbss.0,
            zero(tbss.1)
        )
    };
    let cases = [
        ("tbss-aligned", (1, 4), (64, 8)),
        ("tbss-empty", (1, 4), (16, 0)),
        ("tdata-empty", (64, 0), (1, 8)),
        ("tdata-aligned", (64, 4), (8, 8)),
    ];
    for (name, tdata, tbss) in cases {
        assemble(&dir, name, &tls(tdata, tbss));
        for options in [&[][..], &["-z", "noseparate-code"]] {
            built_in_layout_agrees(&dir, name, options);
        }
    }

    // Nothing after the RELRO region: `_edata` and `_end` are on its page
    // boundary, with the bounds of the empty sections.
    let source = format!(
        "{head}.quad __preinit_array_start, __init_array_start, __fini_array_end\n\
         .quad _edata, __bss_start, _end\n.section .tdata,\"awT\"\n.int 1\n\
         .section .tbss,\"awT\",@nobits\n.balign 64\n.zero 8\n\
         .section .note.GNU-stack,\"\",@progbits\n"
    );
    assemble(&dir, "relro-last", &source);
    built_in_layout_agrees(&dir, "relro-last", &[]);

    // The RELRO region ends on a page boundary and starts where GNU ld
    // puts it: laid out from the next page boundary, then moved up.
    for (rodata, align, size) in [
        (1, 8, 8),
        (0x30, 8, 0xfe0),
        (0xff0, 8, 0xfe0),
        (0xff0, 8, 0x1010),
        (0x800, 0x1000, 0x1010),
        (0x30, 32, 0x2ff8),
    ] {
        let name = format!("relro-{rodata:x}-{align:x}-{size:x}");
        let source = format!(
            "{head}.section .rodata\n.zero {rodata}\n.section .tdata,\"awT\"\n.zero 4\n\
             .section .tbss,\"awT\",@nobits\n.balign 16\n.zero 8\n\
             .section .init_array,\"aw\"\n.quad 0\n\
             .section .data.rel.ro,\"aw\"\n.balign {align}\n.zero {size}\n.data\n.byte 1\n{tail}"
        );
        assemble(&dir, &name, &source);
        built_in_layout_agrees(&dir, &name, &[]);
        let summary = summarize(&dir, "default.out");
        let relro = summary
            .segments
            .iter()
            .find(|line| line.starts_with("GNU_RELRO"))
            .unwrap_or_else(|| panic!("{summary:?}"));
        // GNU_RELRO offset vaddr paddr filesz memsz ...
        let fields: Vec<u64> = relro
            .split_whitespace()
            .skip(1)
            .take(5)
            .map(|field| u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap())
            .collect();
        assert_eq!((fields[1] + fields[4]) % 0x1000, 0, "{name}: {relro}");
    }
}

/// Without `PHDRS`, a script that starts at `SIZEOF_HEADERS` gets the
/// headers in the first `PT_LOAD`. Only GNU ld's x86 targets default to
/// `-z separate-code`, which gives the headers a segment of their own (one
/// page below the code in load addresses when both share a page);
/// elsewhere the first segment holds the headers and the code, at the
/// address the script gave.
#[test]
fn headers_share_the_first_segment_without_separate_code() {
    require_tools!();
    let dir = scratch("header-segment");
    let source = "\t.text\n\t.globl _start\n_start:\n\tret\n\t.section .rodata\n\t.long 1\n\
                  \t.data\n\t.long 2\n\t.bss\n\t.zero 4\n";
    assemble(&dir, "x86", source);
    fs::write(
        dir.join("headers.ld"),
        "SECTIONS {\n  . = 0x10000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n  \
         .rodata : { *(.rodata) }\n  .data : { *(.data) }\n  .bss : { *(.bss) }\n  \
         /DISCARD/ : { *(.note*) *(.riscv.attributes) }\n}\n",
    )
    .unwrap();
    // x86-64, against GNU ld: its default, and both settings.
    compare(&dir, &["-T", "headers.ld", "x86.o"]);
    compare(&dir, &["-z", "separate-code", "-T", "headers.ld", "x86.o"]);
    compare(
        &dir,
        &["-z", "noseparate-code", "-T", "headers.ld", "x86.o"],
    );
    let loads = |file: &str| -> Vec<String> {
        summarize(&dir, file)
            .segments
            .into_iter()
            .filter(|line| line.starts_with("LOAD"))
            .collect()
    };
    let (ok, stderr) = qld_only(
        &dir,
        &[
            "-z",
            "noseparate-code",
            "-T",
            "headers.ld",
            "x86.o",
            "-o",
            "x86.out",
        ],
    );
    assert!(ok, "{stderr}");
    let expected = loads("x86.out");
    assert_eq!(expected.len(), 1, "{expected:?}");
    assert!(
        expected[0].starts_with("LOAD 0x000000 0x0000000000010000 0x0000000000010000 "),
        "{expected:?}"
    );

    // Targets whose default is `-z noseparate-code` get that layout with
    // no option (objects from clang, when it has the target).
    let Some(clang) = tool("clang") else {
        println!("SKIPPED: clang not found (RISC-V and AArch64 objects)");
        return;
    };
    fs::write(dir.join("other.s"), source).unwrap();
    for target in ["riscv64-linux-gnu", "aarch64-linux-gnu"] {
        let object = format!("{target}.o");
        let built = run(
            &dir,
            &clang,
            &[
                &format!("--target={target}"),
                "-c",
                "other.s",
                "-o",
                &object,
            ],
        );
        if !built.status.success() {
            println!("SKIPPED: clang has no {target} target");
            continue;
        }
        let output = format!("{target}.out");
        let (ok, stderr) = qld_only(&dir, &["-T", "headers.ld", &object, "-o", &output]);
        assert!(ok, "{target}: {stderr}");
        let loads = loads(&output);
        assert_eq!(loads.len(), 1, "{target}: {loads:?}");
        assert!(
            loads[0].starts_with("LOAD 0x000000 0x0000000000010000 0x0000000000010000 "),
            "{target}: {loads:?}"
        );
        // And `-z separate-code` is still there to ask for.
        let (ok, stderr) = qld_only(
            &dir,
            &[
                "-z",
                "separate-code",
                "-T",
                "headers.ld",
                &object,
                "-o",
                &output,
            ],
        );
        assert!(ok, "{target}: {stderr}");
        assert_eq!(
            load_count(&summarize(&dir, &output).segments),
            2,
            "{target}"
        );
    }
}

/// The number of `PT_LOAD` lines.
fn load_count(segments: &[String]) -> usize {
    segments
        .iter()
        .filter(|line| line.starts_with("LOAD"))
        .count()
}

/// The link takes the first `OUTPUT_FORMAT` of the `-T` scripts, as GNU
/// ld does and as `--print-output-format` reports; a script named as an
/// input comes too late to choose the format, and `--oformat` overrides
/// them all.
#[test]
fn the_first_output_format_of_the_scripts_counts() {
    require_tools!();
    let dir = scratch("output-format");
    assemble(&dir, "a", "\t.text\n\t.globl _start\n_start:\n\tret\n");
    fs::write(dir.join("binary.ld"), "OUTPUT_FORMAT(binary)\n").unwrap();
    fs::write(dir.join("elf.ld"), "OUTPUT_FORMAT(elf64-x86-64)\n").unwrap();
    fs::write(
        dir.join("plain.ld"),
        "SECTIONS { . = 0x10000; .text : { *(.text) } /DISCARD/ : { *(.note*) } }\n",
    )
    .unwrap();
    fs::write(
        dir.join("late.ld"),
        "OUTPUT_FORMAT(binary)\nPROVIDE(late = 1);\n",
    )
    .unwrap();
    let gnu = gnu_ld();
    if gnu.is_none() {
        println!("SKIPPED: GNU ld not found (qld's own results are still checked)");
    }
    let cases: &[(&[&str], bool)] = &[
        (&["-T", "binary.ld", "a.o"], false),
        (&["-T", "elf.ld", "-T", "binary.ld", "a.o"], true),
        (&["-T", "binary.ld", "-T", "elf.ld", "a.o"], false),
        (&["-T", "plain.ld", "-T", "binary.ld", "a.o"], false),
        (&["a.o", "binary.ld"], true),
        (&["-T", "plain.ld", "a.o", "binary.ld"], true),
        (&["-T", "plain.ld", "a.o", "late.ld"], true),
        (&["a.o", "elf.ld", "-T", "binary.ld"], false),
        (
            &["-T", "binary.ld", "--oformat", "elf64-x86-64", "a.o"],
            true,
        ),
    ];
    for (args, elf) in cases {
        let mut linkers = vec![("qld.out", qld_path())];
        if let Some(ld) = &gnu {
            linkers.push(("gnu.out", ld.clone()));
        }
        for (output, linker) in linkers {
            let mut full = args.to_vec();
            full.extend(["-o", output]);
            let result = run(&dir, &linker, &full);
            assert!(
                result.status.success(),
                "{} {}: {}",
                linker.display(),
                full.join(" "),
                String::from_utf8_lossy(&result.stderr)
            );
            let image = fs::read(dir.join(output)).unwrap();
            assert_eq!(
                image.starts_with(b"\x7fELF"),
                *elf,
                "{} {}",
                linker.display(),
                args.join(" ")
            );
            fs::remove_file(dir.join(output)).unwrap();
        }
    }
}

/// Assembles without the property note of GNU as, whose zero values GNU ld
/// keeps and qld leaves out.
fn assemble_bare(dir: &Path, name: &str, source: &str) {
    fs::write(dir.join(format!("{name}.s")), source).unwrap();
    let (object, source) = (format!("{name}.o"), format!("{name}.s"));
    let args = ["--64", "-mx86-used-note=no", "-o", &object, &source];
    stdout_ok(dir, "as", &args);
}

/// Runs GNU ld 2.44 or newer and qld with `args`, and compares success and,
/// for links that work, sections, segments and symbols. Returns qld's
/// diagnostics.
fn compare_outcome(dir: &Path, args: &[&str]) -> (bool, String) {
    let mut full = args.to_vec();
    full.extend(["-o", "qld.out"]);
    let (ok, stderr) = qld_only(dir, &full);
    if ok {
        compare(dir, args);
    } else if let Some(ld) = comparable_gnu_ld() {
        let mut full = args.to_vec();
        full.extend(["-o", "gnu.out"]);
        let gnu = run(dir, &ld, &full);
        assert!(!gnu.status.success(), "GNU ld accepts {}", args.join(" "));
    }
    (ok, stderr)
}

/// `--section-ordering-file` (GNU ld 2.43 and newer): the statements for an
/// output section go before its first input section description, wherever
/// the output section comes from.
#[test]
fn section_ordering_file_like_gnu_ld() {
    require_tools!();
    let dir = scratch("section-ordering");
    let mut source = "\t.text\n\t.globl _start\n_start:\n\t.byte 5\n".to_string();
    for (index, name) in [".text.a", ".text.b", ".text.hot", ".text.z"]
        .iter()
        .enumerate()
    {
        source += &format!("\t.section {name},\"ax\"\ns{index}:\n\t.byte {index}\n");
    }
    source += "\t.section .data.a,\"aw\"\nda:\n\t.byte 1\n\t.section .data.b,\"aw\"\ndb:\n\t.byte 2\n\
               \t.section .foo,\"aw\"\nfoo:\n\t.byte 9\n";
    assemble_bare(&dir, "a", &source);
    fs::write(
        dir.join("t.ld"),
        "SECTIONS {\n  . = 0x10000;\n\
         .text : { first = .; . = . + 8; BYTE(1) *(.text.hot) *(.text .text.*) last = .; }\n\
         . = 0x20000;\n  .data : { *(.data .data.*) }\n\
         .none : { BYTE(3) none = .; }\n  .foo : { *(.foo) }\n}\n",
    )
    .unwrap();
    let link = |order: &str, extra: &[&str]| {
        fs::write(dir.join("order.txt"), order).unwrap();
        let mut args = vec!["a.o", "--section-ordering-file=order.txt"];
        args.extend_from_slice(extra);
        compare_outcome(&dir, &args)
    };
    let script = &["-T", "t.ld"][..];
    for order in [
        ".text : { *(.text.b) *(.text.a) } .data : { *(.data.b) }",
        ".text : { q = .; *(.text.z) BYTE(7) w = .; . = . + 4; *(.text.b) }",
        // Outside output sections: after every output section.
        "x = .; .text : { *(.text.z) } y = 5;",
        // Twice the same output section: in that order.
        ".text : { *(.text.z) } .text : { *(.text.b) }",
        // An output section with no input section description.
        ".none : { *(.foo) }",
        // The first output section to match keeps a section.
        ".data : { *(.text.z) }",
        ".text : { *(.foo) KEEP(*(SORT(.text.*))) }",
        ".text : { *(.nothing) a.o(.text.z) }, .data : { *(.data.b) }",
        "",
    ] {
        let (ok, stderr) = link(order, script);
        assert!(ok, "{order}: {stderr}");
    }
    // The built-in layout, whose other sections differ (GNU ld keeps an
    // empty `.eh_frame`): the order of the input sections counts.
    let symbols_in_order = |file: &str| -> Vec<String> {
        stdout_ok(&dir, "nm", &["-n", file])
            .lines()
            .filter_map(|line| line.split_whitespace().last())
            .filter(|name| ["_start", "s0", "s1", "s2", "s3", "da", "db"].contains(name))
            .map(str::to_owned)
            .collect()
    };
    for extra in [&[][..], &["-shared"], &["-N"]] {
        let order = ".text : { *(.text.z) *(.text.b) } .data : { *(.data.b) }";
        fs::write(dir.join("order.txt"), order).unwrap();
        let mut args = vec!["a.o", "--section-ordering-file=order.txt", "-o", "qld.out"];
        args.extend_from_slice(extra);
        let (ok, stderr) = qld_only(&dir, &args);
        assert!(ok, "{stderr}");
        let symbols = symbols_in_order("qld.out");
        assert_eq!(symbols[..2], ["s3", "s1"], "{extra:?}");
        assert_eq!(symbols[5..], ["db", "da"], "{extra:?}");
        if let Some(ld) = comparable_gnu_ld() {
            args[3] = "gnu.out";
            let gnu = run(&dir, &ld, &args);
            assert!(gnu.status.success(), "{gnu:?}");
            assert_eq!(symbols, symbols_in_order("gnu.out"), "{extra:?}");
        }
    }
    for (order, message) in [
        (
            ".bar : { *(.text.z) }",
            "output section '.bar' must already exist",
        ),
        ("/DISCARD/ : { *(.text.z) }", "must already exist"),
        (".text 0x40000 : { *(.text.z) }", "no attributes"),
        (".text : ALIGN(256) { *(.text.z) }", "no attributes"),
        (".text (NOLOAD) : { *(.text.z) }", "no attributes"),
        (".text : { *(.text.z) } =0x90", "no attributes"),
        ("MEMORY { m : ORIGIN = 0, LENGTH = 1 }", "syntax error"),
        (".text : { *(.text.z)", "syntax error"),
    ] {
        let (ok, stderr) = link(order, script);
        assert!(!ok && stderr.contains(message), "{order}: {stderr}");
    }
    // The last file counts.
    fs::write(dir.join("other.txt"), ".text : { *(.text.a) }").unwrap();
    let (ok, stderr) = link(
        ".text : { *(.text.z) }",
        &["-T", "t.ld", "--section-ordering-file", "other.txt"],
    );
    assert!(
        ok && stderr.contains("Ignoring earlier definition"),
        "{stderr}"
    );
    let (ok, stderr) = qld_only(&dir, &["a.o", "--section-ordering-file=absent"]);
    assert!(!ok && stderr.contains("absent"), "{stderr}");

    // Relocatable output: `.text` takes what the file names, and its own.
    fs::write(dir.join("order.txt"), ".text : { *(.text.z) }").unwrap();
    let (ok, stderr) = qld_only(
        &dir,
        &[
            "-r",
            "a.o",
            "--section-ordering-file=order.txt",
            "-o",
            "r.o",
        ],
    );
    assert!(ok, "{stderr}");
    let symbols = stdout_ok(&dir, "nm", &["r.o"]);
    assert!(symbols.contains("0000000000000001 T _start"), "{symbols}");
}

/// The script and input of the `--enable-non-contiguous-regions` tests:
/// `.data.1` to `.data.4` match three output sections in regions of 0x14,
/// `second` and `third` bytes.
fn non_contiguous(dir: &Path, second: &str, third: &str) {
    let mut source = "\t.text\n\t.globl _start\n_start:\n\t.quad d1, d2, d3, d4\n".to_string();
    for (index, size) in [(1, 8), (2, 0x10), (3, 4), (4, 0x18)] {
        source += &format!(
            "\t.section .data.{index},\"aw\"\n\t.globl d{index}\nd{index}:\n\t.fill {size},1,{index}\n"
        );
    }
    assemble_bare(dir, "a", &source);
    let output = |n: u32| format!("  mem{n} : {{ s{n} = .; *(.data.*) e{n} = .; }} > MEM{n}\n");
    fs::write(
        dir.join("t.ld"),
        format!(
            "MEMORY {{\n  MEM0 (rwx) : ORIGIN = 0x400, LENGTH = 0x100\n\
             MEM1 (rwx) : ORIGIN = 0x1000, LENGTH = 0x14\n\
             MEM2 (rwx) : ORIGIN = 0x2000, LENGTH = {second}\n\
             MEM3 (rwx) : ORIGIN = 0x3000, LENGTH = {third}\n}}\n\
             SECTIONS {{\n  .text : {{ *(.text) }} > MEM0\n{}{}{}}}\n",
            output(1),
            output(2),
            output(3)
        ),
    )
    .unwrap();
}

/// `--enable-non-contiguous-regions`: a section that does not fit its
/// region, and every later one, goes to the next output section it matches.
#[test]
fn non_contiguous_regions_like_gnu_ld() {
    require_tools!();
    const ENABLE: &str = "--enable-non-contiguous-regions";
    const WARN: &str = "--enable-non-contiguous-regions-warnings";
    let dir = scratch("non-contiguous");
    let link = |extra: &[&str]| {
        let mut args = vec!["-T", "t.ld", "a.o"];
        args.extend_from_slice(extra);
        compare_outcome(&dir, &args)
    };
    let sizes = || {
        let sections = stdout_ok(&dir, "readelf", &["-SW", "qld.out"]);
        ["mem1", "mem2", "mem3"].map(|name| {
            let line = sections.lines().find(|l| l.contains(&format!(" {name} ")));
            line.map_or(0, |line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let at = fields.iter().position(|f| *f == "PROGBITS").unwrap();
                u64::from_str_radix(fields[at + 3], 16).unwrap()
            })
        })
    };
    non_contiguous(&dir, "0x40", "0x40");
    let (ok, stderr) = link(&[]);
    assert!(!ok && stderr.contains("overflowed by 32 bytes"), "{stderr}");
    let (ok, stderr) = link(&[WARN]);
    assert!(!ok && stderr.contains("overflowed by 32 bytes"), "{stderr}");
    // `.data.3` would fit after `.data.1`, but GNU ld calls the region full.
    let (ok, stderr) = link(&[ENABLE]);
    assert!(ok && stderr.is_empty(), "{stderr}");
    assert_eq!(sizes(), [8, 0x2c, 0]);
    non_contiguous(&dir, "0x10", "0x40");
    let (ok, stderr) = link(&[ENABLE, WARN]);
    assert!(ok, "{stderr}");
    assert_eq!(sizes(), [8, 0x10, 0x1c]);
    assert_eq!(
        stderr.matches("may change behaviour for section").count(),
        8,
        "each section matches two more output sections, reported once: {stderr}"
    );
    assert!(
        stderr.contains(
            "--enable-non-contiguous-regions may change behaviour for section `.data.1' \
             from `a.o' (assigned to mem1, but additional match: mem2)"
        ),
        "{stderr}"
    );
    // A section no region has room for is discarded, which the reference to
    // it turns into an error.
    non_contiguous(&dir, "0x10", "0x10");
    let (ok, stderr) = link(&[ENABLE]);
    assert!(!ok && stderr.contains("d4"), "{stderr}");
    assert!(!stderr.contains("discards section"), "{stderr}");
    let (ok, stderr) = link(&[ENABLE, WARN]);
    assert!(
        !ok && stderr
            .contains("--enable-non-contiguous-regions discards section `.data.4' from `a.o'"),
        "{stderr}"
    );
}

/// Links through the script engine use the page sizes of the target, both
/// for `CONSTANT(...)` and for the alignment of segments. The expected
/// values are GNU ld's; where its cross linker is installed it is asked
/// too.
#[test]
fn page_sizes_follow_the_target() {
    let (Some(clang), Some(readelf)) = (tool("clang"), tool("readelf")) else {
        println!("SKIPPED: clang or readelf not found");
        return;
    };
    let dir = scratch("page-sizes");
    let text = ".globl _start\n_start:\n\tnop\n\t.data\n\t.long 1\n";
    std::fs::write(dir.join("p.s"), text).unwrap();
    std::fs::write(
        dir.join("p.ld"),
        "SECTIONS { m = CONSTANT(MAXPAGESIZE); c = CONSTANT(COMMONPAGESIZE);
          . = 0x500000; .text : { *(.text) } .data : { *(.data) } }",
    )
    .unwrap();
    let run_ok = |program: &Path, args: &[&str]| {
        let output = Command::new(program)
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap();
        output.status.success().then_some(output)
    };
    // (max, common) as the constants say, and the alignment of every load
    // segment.
    let pages = |file: &str| -> (u64, u64, Vec<u64>) {
        let hex = |text: &str| u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap();
        let symbols = run_ok(&readelf, &["-sW", file]).unwrap();
        let symbols = String::from_utf8_lossy(&symbols.stdout).into_owned();
        let value = |name: &str| {
            symbols
                .lines()
                .map(|line| line.split_whitespace().collect::<Vec<_>>())
                .find(|words| words.last() == Some(&name))
                .map_or(0, |words| hex(words[1]))
        };
        let headers = run_ok(&readelf, &["-lW", file]).unwrap();
        let headers = String::from_utf8_lossy(&headers.stdout).into_owned();
        let aligns = headers
            .lines()
            .filter(|line| line.trim_start().starts_with("LOAD"))
            .map(|line| hex(line.split_whitespace().last().unwrap()))
            .collect();
        (value("m"), value("c"), aligns)
    };
    let mut linked = 0;
    for (target, emulation, max, common) in [
        ("x86_64-linux-gnu", "elf_x86_64", 0x1000, 0x1000),
        ("aarch64-linux-gnu", "aarch64linux", 0x1_0000, 0x1000),
        ("powerpc64le-linux-gnu", "elf64lppc", 0x1_0000, 0x1000),
        ("powerpc64-linux-gnu", "elf64ppc", 0x1_0000, 0x1000),
        ("riscv64-linux-gnu", "elf64lriscv", 0x1000, 0x1000),
        ("s390x-linux-gnu", "elf64_s390", 0x1000, 0x1000),
        ("loongarch64-linux-gnu", "elf64loongarch", 0x1_0000, 0x4000),
        ("m68k-linux-gnu", "m68kelf", 0x2000, 0x2000),
    ] {
        let compile = [&format!("--target={target}"), "-c", "p.s", "-o", "p.o"];
        if run_ok(&clang, &compile).is_none() {
            println!("SKIPPED: clang cannot assemble for {target}");
            continue;
        }
        linked += 1;
        let gnu = tool(&format!("{target}-ld"));
        // GNU ld assumed 16 KiB pages for LoongArch before 2.44: an older
        // one is told the size, and has to agree on everything else.
        let old_loongarch = emulation == "elf64loongarch"
            && gnu
                .as_deref()
                .and_then(common::fixture::binutils_version)
                .is_none_or(|version| version < (2, 44));
        let gnu_pages: &[&str] = if old_loongarch {
            &["-z", "max-page-size=0x10000"]
        } else {
            &[]
        };
        for args in [["-T", "p.ld"], ["-Ttext", "0x500000"]] {
            let scripted = args[0] == "-T";
            let check = |file: &str, linker: &str| {
                let (m, c, aligns) = pages(file);
                let what = format!("{linker} {target} {args:?}");
                if scripted {
                    assert_eq!((m, c), (max, common), "{what}");
                }
                assert!(!aligns.is_empty(), "{what}");
                assert!(aligns.iter().all(|&a| a == max), "{what}: {aligns:x?}");
            };
            let full = ["-m", emulation, args[0], args[1], "p.o", "-o"];
            let output = run_ok(&qld_path(), &[&full[..], &["qld.out"]].concat());
            assert!(output.is_some(), "qld failed: {target} {args:?}");
            check("qld.out", "qld");
            if let Some(gnu) = &gnu
                && run_ok(gnu, &[&full[..], &["gnu.out"], gnu_pages].concat()).is_some()
            {
                check("gnu.out", "GNU ld");
            }
        }
    }
    assert!(linked > 0);
}

/// Linux's x86 setup.ld ends .bss with an alignment, _end and /DISCARD/.
/// An orphan .comment between .bss and the alignment would reset dot to 0.
#[test]
fn trailing_discard_keeps_orphans_after_end_assignment() {
    require_tools!();
    let dir = scratch("discard-end");
    fs::write(
        dir.join("setup.s"),
        ".globl _start\n_start: .long _end\n.bss\n.space 8979\n.ident \"test-it\"\n",
    )
    .unwrap();
    stdout_ok(&dir, "as", &["--32", "-o", "setup.o", "setup.s"]);
    fs::write(
        dir.join("setup.ld"),
        r#"SECTIONS {
            . = 0;
            .text : { *(.text) }
            . = ALIGN(16);
            .bss : { __bss_start = .; *(.bss) __bss_end = .; }
            . = ALIGN(16);
            _end = .;
            /DISCARD/ : { *(.note*) }
            . = ASSERT(_end < 0x8000, "too big");
        }"#,
    )
    .unwrap();
    let args = ["-m", "elf_i386", "-T", "setup.ld", "setup.o"];
    let (ok, stderr) = qld_only(&dir, &args);
    assert!(ok, "{stderr}");
    let symbols = stdout_ok(&dir, "nm", &["a.out"]);
    assert!(
        symbols
            .lines()
            .any(|l| l.starts_with("00002330 ") && l.ends_with(" _end")),
        "{symbols}"
    );
    compare(&dir, &args);
}

/// A name can denote several statements. Ignore the non-allocatable
/// section and append to the first compatible statement, even when the
/// inputs matched by the script appeared in the opposite order.
#[test]
fn orphans_choose_first_compatible_duplicate_output() {
    require_tools!();
    let dir = scratch("duplicate-outputs");
    assemble(
        &dir,
        "same",
        r#"
.section .nonalloc,""
.byte 1
.section .a,"a"
.byte 2
.section .b,"a"
.byte 3
.section .same,"a"
.globl orphan
orphan: .byte 4
"#,
    );
    fs::write(
        dir.join("same.ld"),
        r#"
SECTIONS {
  . = 0x1000;
  .same : { *(.nonalloc) }
  .same : { *(.b) }
  .same : { *(.a) }
}
"#,
    )
    .unwrap();
    let (ok, stderr) = qld_only(
        &dir,
        &["-T", "same.ld", "-e", "orphan", "same.o", "-o", "out"],
    );
    assert!(ok, "{stderr}");
    let nm = stdout_ok(&dir, "nm", &["out"]);
    assert!(nm.contains("0000000000001001 R orphan"), "{nm}");
}
