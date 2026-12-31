//! Motorola 68000 ELF tests (workstream W55).
//!
//! The m68k backend's relocations are checked end to end by `tests/hunk.rs`,
//! which compares qld's AmigaOS load files with vlink's byte for byte: every
//! relocated longword and every PC-relative displacement in those fixtures
//! has to hold what vlink computed. What is left for this suite is the ELF
//! side of the same backend, which needs no external tool:
//!
//! - a static m68k executable is an ELF32 big-endian `EM_68K` `ET_EXEC`
//!   whose entry is `_start`, with the sections in address order;
//! - `-r` combines the objects into one m68k relocatable, and linking that
//!   gives the same load file as linking the objects directly, which is a
//!   strong check on the rewritten relocations;
//! - dynamic output (`-shared`, dynamically linked and position-independent
//!   executables) has GNU ld's 68020 PLT, the reserved `.got.plt` words and
//!   the dynamic relocations of the psABI, and TLS accesses go through the
//!   GOT entries their relocations name, without relaxation.
//!
//! The static and `-r` inputs are the committed objects of the Hunk corpus
//! (`tests/data/hunk/`), which vasm produced; see `tests/hunk.rs` for how
//! they are regenerated. The dynamic and TLS tests build their objects
//! themselves ([`elf::object`]), with hand-assembled code, so they need no
//! m68k assembler; every address the linked code computes is decoded and
//! checked against the section, symbol or dynamic relocation it must name.
//!
//! [`oracle`] holds the tests that need a toolchain: with
//! `m68k-linux-gnu-gcc` (and its GNU ld) installed they link C programs
//! with both linkers, compare the dynamic relocations and, when
//! `qemu-m68k` is there too, run every combination of executable and
//! library. They print `SKIPPED:` and pass without the tools, unless
//! `QLD_REQUIRE_M68K_TOOLS=1`.

mod common;
#[path = "m68k/elf.rs"]
mod elf;
#[path = "m68k/oracle.rs"]
mod oracle;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/hunk");

fn scratch(what: &str) -> PathBuf {
    common::scratch::scratch_dir("qld-tests/m68k", what)
}

fn qld(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qld"))
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run qld: {e}"))
}

fn qld_ok(args: &[&Path]) {
    let output = qld(args);
    assert!(
        output.status.success(),
        "qld failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The two objects of the `basic` case, in link order.
fn basic() -> (PathBuf, PathBuf) {
    let dir = Path::new(DATA).join("basic");
    (dir.join("main.o"), dir.join("helper.o"))
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    let slice = bytes.get(at..at + 2).expect("in range");
    u16::from_be_bytes([slice[0], slice[1]])
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    let slice = bytes.get(at..at + 4).expect("in range");
    u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
}

#[test]
fn static_executable_is_elf32_big_endian_m68k() {
    let dir = scratch("static");
    let out = dir.join("prog.elf");
    let (main, helper) = basic();
    qld_ok(&[
        Path::new("-static"),
        Path::new("--threads=2"),
        Path::new("-o"),
        &out,
        &main,
        &helper,
    ]);
    let image = fs::read(&out).expect("output");
    assert_eq!(image.get(..4), Some(&b"\x7fELF"[..]), "not an ELF file");
    assert_eq!(image.get(4), Some(&1), "not ELFCLASS32");
    assert_eq!(image.get(5), Some(&2), "not ELFDATA2MSB");
    assert_eq!(be16(&image, 16), 2, "not ET_EXEC");
    assert_eq!(be16(&image, 18), 4, "e_machine is not EM_68K");
    let entry = be32(&image, 24);
    assert!(entry != 0, "no entry point");
    // The entry is the start of `.text`, which is where `_start` is: the
    // first program header's virtual address plus the header space.
    let phoff = be32(&image, 28) as usize;
    let phentsize = be16(&image, 42) as usize;
    let phnum = be16(&image, 44) as usize;
    assert!(phnum >= 2, "expected loadable segments, got {phnum}");
    let mut previous = 0u32;
    let mut entry_is_mapped = false;
    for index in 0..phnum {
        let at = phoff + index * phentsize;
        // PT_LOAD.
        if be32(&image, at) != 1 {
            continue;
        }
        let vaddr = be32(&image, at + 8);
        let memsz = be32(&image, at + 20);
        assert!(
            vaddr >= previous,
            "PT_LOAD segments are not in address order"
        );
        previous = vaddr;
        entry_is_mapped |= entry >= vaddr && entry - vaddr < memsz;
    }
    assert!(
        entry_is_mapped,
        "the entry point 0x{entry:x} is in no PT_LOAD"
    );
}

#[test]
fn relocatable_output_relinks_to_the_same_load_file() {
    let dir = scratch("relocatable");
    let combined = dir.join("combined.o");
    let (main, helper) = basic();
    qld_ok(&[
        Path::new("-r"),
        Path::new("--threads=2"),
        Path::new("-o"),
        &combined,
        &main,
        &helper,
    ]);
    let image = fs::read(&combined).expect("combined object");
    assert_eq!(be16(&image, 16), 1, "-r output is not ET_REL");
    assert_eq!(be16(&image, 18), 4, "-r output is not EM_68K");
    let out = dir.join("out.hunk");
    qld_ok(&[
        Path::new("--oformat"),
        Path::new("amigahunk"),
        Path::new("--threads=2"),
        Path::new("-o"),
        &out,
        &combined,
    ]);
    let direct = fs::read(Path::new(DATA).join("basic").join("expected.hunk")).expect("reference");
    let through_r = fs::read(&out).expect("load file");
    assert_eq!(
        through_r, direct,
        "linking the -r output gives a different load file than linking the objects"
    );
}

// ---------------------------------------------------------------------
// Dynamic output and TLS, from objects built here.
// ---------------------------------------------------------------------

use elf::{Image, Rela, STT_FUNC, STT_OBJECT, STT_TLS};

/// Writes object `name` into `dir`.
fn write_object(
    dir: &Path,
    name: &str,
    sections: &[elf::Section],
    symbols: &[elf::Symbol],
) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, elf::object(sections, symbols, 0)).expect("write object");
    path
}

/// Runs qld in `dir` with `args`, which must succeed, and reads `output`.
fn link(dir: &Path, output: &str, args: &[&str]) -> Image {
    let result = link_raw(dir, output, args);
    assert!(
        result.status.success(),
        "qld {args:?} failed:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    Image::parse(fs::read(dir.join(output)).expect("output"))
}

fn link_raw(dir: &Path, output: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qld"))
        .current_dir(dir)
        .args(["--threads=2", "-o", output])
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run qld: {e}"))
}

/// The diagnostic of a link that must fail.
fn link_error(dir: &Path, args: &[&str]) -> String {
    let result = link_raw(dir, "refused", args);
    assert!(!result.status.success(), "qld {args:?} succeeded");
    format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    )
}

/// The library every dynamic test links against, as PIC code:
///
/// ```text
/// foo:  lea   (_GLOBAL_OFFSET_TABLE_@GOTPC,%pc),%a5
///       move.l var@GOT(%a5),%a0
///       move.l (%a0),%d0
///       bsr.l bar@PLTPC
///       rts
/// bar:  rts
/// var:  .long 42
///       .long foo        | a pointer to a preemptible function
///       .long var+0      | through the section symbol: a local address
/// ```
fn library_object(dir: &Path) -> PathBuf {
    write_object(
        dir,
        "lib.o",
        &[
            elf::text(
                "4bfb0170 00000000  206d0000  2010  61ff 00000000  4e75  4e75",
                vec![
                    // The program counter of `(bd,%pc)` is the extension
                    // word, two bytes before the displacement.
                    (4, elf::R_68K_GOT32, "_GLOBAL_OFFSET_TABLE_", 2),
                    (10, elf::R_68K_GOT16O, "var", 0),
                    (16, elf::R_68K_PLT32, "bar", 0),
                ],
            ),
            elf::data(
                ".data",
                "0000002a 00000000 00000000",
                vec![(4, elf::R_68K_32, "foo", 0), (8, elf::R_68K_32, ".data", 0)],
            ),
        ],
        &[
            elf::global("foo", ".text", 0, 20, STT_FUNC),
            elf::global("bar", ".text", 20, 2, STT_FUNC),
            elf::global("var", ".data", 0, 4, STT_OBJECT),
            elf::undefined("_GLOBAL_OFFSET_TABLE_"),
        ],
    )
}

/// A program that uses the library without being position-independent:
///
/// ```text
/// _start: bsr.l foo@PLTPC
///         move.l var,%d0          | absolute: a copy relocation
///         jsr   bar               | absolute: the PLT entry is `bar`
///         lea   (_GLOBAL_OFFSET_TABLE_@GOTPC,%pc),%a5
///         move.l local@GOT(%a5),%a0
///         rts
/// ptr:    .long foo
/// local:  .long 0
/// ```
fn program_object(dir: &Path) -> PathBuf {
    write_object(
        dir,
        "main.o",
        &[
            elf::text(
                "61ff 00000000  2039 00000000  4eb9 00000000  4bfb0170 00000000  206d0000  4e75",
                vec![
                    (2, elf::R_68K_PLT32, "foo", 0),
                    (8, elf::R_68K_32, "var", 0),
                    (14, elf::R_68K_32, "bar", 0),
                    (22, elf::R_68K_GOT32, "_GLOBAL_OFFSET_TABLE_", 2),
                    (28, elf::R_68K_GOT16O, "local", 0),
                ],
            ),
            elf::data(
                ".data",
                "00000000 00000000",
                vec![(0, elf::R_68K_32, "foo", 0)],
            ),
        ],
        &[
            elf::global("_start", ".text", 0, 30, STT_FUNC),
            elf::global("local", ".data", 4, 4, STT_OBJECT),
            elf::undefined("foo"),
            elf::undefined("bar"),
            elf::undefined("var"),
            elf::undefined("_GLOBAL_OFFSET_TABLE_"),
        ],
    )
}

/// One decoded `.plt` entry.
struct PltEntry {
    address: u32,
    /// The `.got.plt` slot the entry jumps through.
    slot: u32,
    /// The byte offset in `.rela.plt` its lazy half pushes.
    pushed: u32,
}

/// Checks `.plt` against GNU ld's 68020 forms (`elf_m68k_plt0_entry` and
/// `elf_m68k_plt_entry` in `elf32-m68k.c`) and returns its entries.
fn decode_plt(image: &Image) -> Vec<PltEntry> {
    let plt = image.section(".plt");
    let got_plt = image.section(".got.plt").addr;
    assert_eq!(plt.entsize, 20, ".plt entry size");
    assert_eq!(plt.align, 4, ".plt alignment");
    assert!(
        plt.size >= 40 && plt.size % 20 == 0,
        ".plt size {}",
        plt.size
    );
    let base = plt.addr;
    // move.l (%pc,.got.plt+4),-(%sp): the operand's program counter is its
    // extension word.
    assert_eq!(
        image.long(base),
        0x2f3b_0170,
        "header: push of the link map"
    );
    assert_eq!(
        (base + 2).wrapping_add(image.long(base + 4)),
        got_plt + 4,
        "header pushes .got.plt[1]"
    );
    // jmp ([%pc,.got.plt+8])
    assert_eq!(
        image.long(base + 8),
        0x4efb_0171,
        "header: jump to the resolver"
    );
    assert_eq!(
        (base + 10).wrapping_add(image.long(base + 12)),
        got_plt + 8,
        "header jumps through .got.plt[2]"
    );
    assert_eq!(image.long(base + 16), 0, "header padding");
    (1..plt.size / 20)
        .map(|index| {
            let entry = base + index * 20;
            assert_eq!(image.long(entry), 0x4efb_0171, "entry: jmp ([%pc,slot])");
            let slot = (entry + 2).wrapping_add(image.long(entry + 4));
            assert_eq!(
                image.word(entry + 8),
                0x2f3c,
                "entry: move.l #offset,-(%sp)"
            );
            let pushed = image.long(entry + 10);
            assert_eq!(image.word(entry + 14), 0x60ff, "entry: bra.l .plt");
            assert_eq!(
                (entry + 16).wrapping_add(image.long(entry + 16)),
                base,
                "entry branches back to the header"
            );
            // Until the symbol is bound, the slot points at the push.
            assert_eq!(image.long(slot), entry + 8, "lazy .got.plt slot");
            PltEntry {
                address: entry,
                slot,
                pushed,
            }
        })
        .collect()
}

/// Checks what every dynamic output has: the reserved `.got.plt` words,
/// `_GLOBAL_OFFSET_TABLE_`, and the `.dynamic` entries that describe the
/// PLT. Returns the GOT pointer.
fn check_dynamic_tables(image: &Image, plt: &[PltEntry]) -> u32 {
    let got_plt = image.section(".got.plt");
    assert_eq!(
        image.symbol("_GLOBAL_OFFSET_TABLE_").value,
        got_plt.addr,
        "_GLOBAL_OFFSET_TABLE_ is the start of .got.plt"
    );
    assert_eq!(
        image.long(got_plt.addr),
        image.section(".dynamic").addr,
        ".got.plt[0] is _DYNAMIC"
    );
    assert_eq!(image.long(got_plt.addr + 4), 0, ".got.plt[1]");
    assert_eq!(image.long(got_plt.addr + 8), 0, ".got.plt[2]");
    assert_eq!(got_plt.size as usize, 12 + 4 * plt.len(), ".got.plt size");
    assert_eq!(image.dynamic_tag(elf::DT_PLTGOT), Some(got_plt.addr));
    // DT_RELA.
    assert_eq!(image.dynamic_tag(elf::DT_PLTREL), Some(7));
    assert_eq!(image.dynamic_tag(elf::DT_RELAENT), Some(12));
    let rela_plt = image.section(".rela.plt");
    assert_eq!(image.dynamic_tag(elf::DT_JMPREL), Some(rela_plt.addr));
    assert_eq!(image.dynamic_tag(elf::DT_PLTRELSZ), Some(rela_plt.size));
    let jump_slots = image.relocs(".rela.plt");
    assert_eq!(jump_slots.len(), plt.len());
    for (index, (entry, reloc)) in plt.iter().zip(&jump_slots).enumerate() {
        assert_eq!(reloc.r_type, elf::R_68K_JMP_SLOT);
        assert_eq!(reloc.offset, entry.slot, "R_68K_JMP_SLOT {index} place");
        assert_eq!(reloc.addend, 0);
        assert_eq!(entry.slot, got_plt.addr + 12 + 4 * index as u32);
        // The resolver gets the relocation's byte offset in `.rela.plt`.
        assert_eq!(entry.pushed, 12 * index as u32, "entry {index} offset");
    }
    got_plt.addr
}

fn rela(offset: u32, r_type: u32, symbol: &str, addend: i32) -> Rela {
    Rela {
        offset,
        r_type,
        symbol: symbol.to_owned(),
        addend,
    }
}

fn sorted(mut relocs: Vec<Rela>) -> Vec<Rela> {
    relocs.sort_by_key(|r| (r.offset, r.r_type));
    relocs
}

#[test]
fn shared_object_has_the_68020_plt_and_got() {
    let dir = scratch("shared");
    library_object(&dir);
    let image = link(&dir, "libfoo.so", &["-shared", "lib.o"]);
    assert_eq!(image.e_type, 3, "not ET_DYN");
    assert_eq!(image.machine, 4, "not EM_68K");
    assert!(image.segment(elf::PT_INTERP).is_none());

    let plt = decode_plt(&image);
    assert_eq!(plt.len(), 1, "one PLT entry, for bar");
    let got = check_dynamic_tables(&image, &plt);
    assert_eq!(image.relocs(".rela.plt")[0].symbol, "bar");

    let text = image.section(".text").addr;
    let data = image.section(".data").addr;
    // lea (_GLOBAL_OFFSET_TABLE_@GOTPC,%pc),%a5 loads the GOT pointer, and
    // the table gets no entry for itself.
    assert_eq!((text + 2).wrapping_add(image.long(text + 4)), got);
    // move.l var@GOT(%a5),%a0 reads the entry R_68K_GLOB_DAT fills.
    let entry = got.wrapping_add(image.word(text + 10) as i16 as u32);
    let got_section = image.section(".got");
    assert_eq!(got_section.size, 4, "one GOT entry: {got_section:?}");
    assert_eq!(entry, got_section.addr);
    assert_eq!(image.long(entry), 0);
    // bsr.l bar@PLTPC calls the PLT entry: bar is preemptible.
    assert_eq!(
        (text + 16).wrapping_add(image.long(text + 16)),
        plt[0].address
    );
    assert_eq!(
        sorted(image.relocs(".rela.dyn")),
        sorted(vec![
            rela(entry, elf::R_68K_GLOB_DAT, "var", 0),
            rela(data + 4, elf::R_68K_32, "foo", 0),
            rela(data + 8, elf::R_68K_RELATIVE, "", data as i32),
        ])
    );
}

#[test]
fn executable_calls_a_library_through_the_plt() {
    let dir = scratch("executable");
    library_object(&dir);
    program_object(&dir);
    link(&dir, "libfoo.so", &["-shared", "lib.o"]);
    let image = link(&dir, "main", &["main.o", "libfoo.so"]);
    assert_eq!(image.e_type, 2, "not ET_EXEC");
    let interp = image.segment(elf::PT_INTERP).expect("PT_INTERP");
    assert_eq!(
        &image.bytes[interp.offset as usize..(interp.offset + interp.filesz) as usize],
        b"/lib/ld.so.1\0",
        "glibc's m68k dynamic linker"
    );
    let needed = image.dynamic_tag(elf::DT_NEEDED).expect("DT_NEEDED");
    assert_eq!(image.dynamic_string(needed), "libfoo.so");

    let plt = decode_plt(&image);
    assert_eq!(plt.len(), 2, "PLT entries for foo and bar");
    let got = check_dynamic_tables(&image, &plt);
    let slots = image.relocs(".rela.plt");
    assert_eq!(
        (slots[0].symbol.as_str(), slots[1].symbol.as_str()),
        ("foo", "bar")
    );

    let text = image.section(".text").addr;
    assert_eq!(image.entry, text);
    // bsr.l foo@PLTPC
    assert_eq!(
        (text + 2).wrapping_add(image.long(text + 2)),
        plt[0].address
    );
    // move.l var,%d0: the library's variable is copied into .bss.
    let bss = image.section(".bss");
    assert_eq!(image.long(text + 8), bss.addr);
    assert_eq!(bss.kind, elf::SHT_NOBITS);
    // jsr bar: an absolute reference from read-only code makes the PLT
    // entry the function's address, in the dynamic symbol table too.
    assert_eq!(image.long(text + 14), plt[1].address);
    let dynsym = image.symbols(".dynsym");
    let symbol = |name: &str| {
        dynsym
            .iter()
            .find(|s| s.name == name)
            .expect("dynamic symbol")
    };
    assert_eq!(
        (symbol("bar").value, symbol("bar").shndx),
        (plt[1].address, 0)
    );
    assert_eq!(symbol("bar").kind, STT_FUNC);
    assert_eq!(symbol("foo").value, 0, "foo is only called");
    assert_eq!((symbol("var").value, symbol("var").size), (bss.addr, 4));
    // The GOT pointer and the entry of a symbol that cannot be preempted:
    // its address is there at link time.
    assert_eq!((text + 20).wrapping_add(image.long(text + 22)), got);
    let entry = got.wrapping_add(image.word(text + 28) as i16 as u32);
    let data = image.section(".data").addr;
    assert_eq!(image.long(entry), data + 4);
    assert!(image.reloc_at(entry).is_none());
    assert_eq!(
        sorted(image.relocs(".rela.dyn")),
        sorted(vec![
            rela(data, elf::R_68K_32, "foo", 0),
            rela(bss.addr, elf::R_68K_COPY, "var", 0),
        ])
    );
}

/// crtbegin.o of an m68k GCC tests `_ITM_deregisterTMCloneTable` with an
/// absolute address in its text. GNU ld makes that 0 in a
/// position-dependent executable; a dynamic relocation there is
/// `DT_TEXTREL`.
#[test]
fn undefined_weak_symbols_are_zero_in_an_executable() {
    let dir = scratch("undefined-weak");
    library_object(&dir);
    // move.l #weak,%d0; bsr.l foo@PLTPC; rts
    write_object(
        &dir,
        "main.o",
        &[
            elf::text(
                "203c 00000000  61ff 00000000  4e75",
                vec![
                    (2, elf::R_68K_32, "weak", 0),
                    (8, elf::R_68K_PLT32, "foo", 0),
                ],
            ),
            elf::data(".data", "00000000", vec![(0, elf::R_68K_32, "weak", 4)]),
        ],
        &[
            elf::global("_start", ".text", 0, 14, STT_FUNC),
            elf::weak_undefined("weak"),
            elf::undefined("foo"),
        ],
    );
    link(&dir, "libfoo.so", &["-shared", "lib.o"]);
    let image = link(&dir, "main", &["main.o", "libfoo.so"]);
    assert_eq!(image.long(image.section(".text").addr + 2), 0);
    assert_eq!(image.long(image.section(".data").addr), 4);
    assert!(image.dynamic_tag(elf::DT_TEXTREL).is_none(), "DT_TEXTREL");
    assert!(image.symbols(".dynsym").iter().all(|s| s.name != "weak"));

    // In a PIE the dynamic linker still looks for it, as with GNU ld.
    let image = link(&dir, "pie", &["-pie", "main.o", "libfoo.so"]);
    let data = image.section(".data").addr;
    let reloc = image.reloc_at(data).expect("dynamic relocation");
    assert_eq!(
        (reloc.r_type, reloc.symbol.as_str()),
        (elf::R_68K_32, "weak")
    );
}

#[test]
fn position_independent_executable_relocates_its_got() {
    let dir = scratch("pie");
    library_object(&dir);
    link(&dir, "libfoo.so", &["-shared", "lib.o"]);
    // PIC code that takes the address of its own variable through the GOT.
    write_object(
        &dir,
        "pie.o",
        &[
            elf::text(
                "4bfb0170 00000000  206d0000  61ff 00000000  4e75",
                vec![
                    (4, elf::R_68K_GOT32, "_GLOBAL_OFFSET_TABLE_", 2),
                    (10, elf::R_68K_GOT16O, "local", 0),
                    (14, elf::R_68K_PLT32, "foo", 0),
                ],
            ),
            elf::data(
                ".data",
                "00000000 00000000",
                vec![(0, elf::R_68K_32, "local", 0)],
            ),
        ],
        &[
            elf::global("_start", ".text", 0, 20, STT_FUNC),
            elf::global("local", ".data", 4, 4, STT_OBJECT),
            elf::undefined("foo"),
            elf::undefined("_GLOBAL_OFFSET_TABLE_"),
        ],
    );
    let image = link(&dir, "pie", &["-pie", "pie.o", "libfoo.so"]);
    assert_eq!(image.e_type, 3, "a PIE is ET_DYN");
    assert!(image.segment(elf::PT_INTERP).is_some());
    let plt = decode_plt(&image);
    let got = check_dynamic_tables(&image, &plt);
    let text = image.section(".text").addr;
    let data = image.section(".data").addr;
    assert_eq!((text + 2).wrapping_add(image.long(text + 4)), got);
    let entry = got.wrapping_add(image.word(text + 10) as i16 as u32);
    assert_eq!(image.long(entry), data + 4);
    assert_eq!(
        (text + 14).wrapping_add(image.long(text + 14)),
        plt[0].address
    );
    assert_eq!(
        sorted(image.relocs(".rela.dyn")),
        sorted(vec![
            rela(entry, elf::R_68K_RELATIVE, "", (data + 4) as i32),
            rela(data, elf::R_68K_RELATIVE, "", (data + 4) as i32),
        ])
    );
}

#[test]
fn bind_now_keeps_the_got_pointer_consistent() {
    // `-z now` puts the PLT's slots with the other GOT entries; the code,
    // the PLT and DT_PLTGOT must still agree on where the GOT pointer is.
    let dir = scratch("now");
    library_object(&dir);
    let image = link(&dir, "libfoo.so", &["-shared", "-z", "now", "lib.o"]);
    let got = image.symbol("_GLOBAL_OFFSET_TABLE_").value;
    assert_eq!(image.dynamic_tag(elf::DT_PLTGOT), Some(got));
    let text = image.section(".text").addr;
    assert_eq!((text + 2).wrapping_add(image.long(text + 4)), got);
    let entry = got.wrapping_add(image.word(text + 10) as i16 as u32);
    assert_eq!(
        image.reloc_at(entry),
        Some(rela(entry, elf::R_68K_GLOB_DAT, "var", 0))
    );
    let plt = image.section(".plt").addr;
    assert_eq!((plt + 2).wrapping_add(image.long(plt + 4)), got + 4);
    assert_eq!((plt + 10).wrapping_add(image.long(plt + 12)), got + 8);
    let slot = (plt + 22).wrapping_add(image.long(plt + 24));
    assert_eq!(
        image.reloc_at(slot),
        Some(rela(slot, elf::R_68K_JMP_SLOT, "bar", 0))
    );
}

/// TLS accesses in every model that position-independent code may use,
/// plus (with `local_exec`) the local-exec one:
///
/// ```text
/// tfn:  lea   (_GLOBAL_OFFSET_TABLE_@GOTPC,%pc),%a5
///       lea   (tvar@TLSGD,%a5),%a0      ; bsr.l __tls_get_addr@PLTPC
///       lea   (tloc@TLSLDM,%a5),%a0     ; bsr.l __tls_get_addr@PLTPC
///       lea   (tloc@TLSLDO,%a0),%a1
///       move.l tvar@TLSIE(%a5),%d0
///       move.l tloc@TLSIE(%a5),%d0
///       lea   (tloc@TLSLE,%a0),%a1      ; local-exec only
///       rts
/// ```
///
/// `tvar` is global, 4 bytes into `.tdata`; `tloc` is local, 4 bytes into
/// `.tbss`, so 12 bytes into the module's TLS block.
fn tls_object(dir: &Path, name: &str, local_exec: bool) -> PathBuf {
    let mut code = "4bfb0170 00000000  41ed0000 61ff00000000  41ed0000 61ff00000000  \
                    43e80000  202d0000  202d0000"
        .to_owned();
    let mut relocs = vec![
        (4, elf::R_68K_GOT32, "_GLOBAL_OFFSET_TABLE_", 2),
        (10, elf::R_68K_TLS_GD16, "tvar", 0),
        (14, elf::R_68K_PLT32, "__tls_get_addr", 0),
        (20, elf::R_68K_TLS_LDM16, "tloc", 0),
        (24, elf::R_68K_PLT32, "__tls_get_addr", 0),
        (30, elf::R_68K_TLS_LDO16, "tloc", 0),
        (34, elf::R_68K_TLS_IE16, "tvar", 0),
        (38, elf::R_68K_TLS_IE16, "tloc", 0),
    ];
    if local_exec {
        code.push_str(" 43e80000");
        relocs.push((42, elf::R_68K_TLS_LE16, "tloc", 0));
    }
    code.push_str(" 4e75");
    write_object(
        dir,
        name,
        &[
            elf::text(&code, relocs),
            elf::tdata("00000001 00000002"),
            elf::tbss(8),
        ],
        &[
            elf::global("tfn", ".text", 0, 46, STT_FUNC),
            elf::global("tvar", ".tdata", 4, 4, STT_TLS),
            elf::local("tloc", ".tbss", 4, 4, STT_TLS),
            elf::undefined("__tls_get_addr"),
            elf::undefined("_GLOBAL_OFFSET_TABLE_"),
        ],
    )
}

/// An object that defines `__tls_get_addr` (as `rts`).
fn tls_get_addr_object(dir: &Path) -> PathBuf {
    write_object(
        dir,
        "tlsget.o",
        &[elf::text("4e75", Vec::new())],
        &[elf::global("__tls_get_addr", ".text", 0, 2, STT_FUNC)],
    )
}

/// The GOT entries the code of [`tls_object`] addresses off `%a5`:
/// `(general-dynamic pair, module-local pair, tvar's offset, tloc's)`.
fn tls_entries(image: &Image, got: u32) -> (u32, u32, u32, u32) {
    let text = image.section(".text").addr;
    let entry = |at: u32| got.wrapping_add(image.word(text + at) as i16 as u32);
    assert_eq!((text + 2).wrapping_add(image.long(text + 4)), got);
    (entry(10), entry(20), entry(34), entry(38))
}

#[test]
fn static_executable_fills_its_tls_got_entries() {
    let dir = scratch("tls-static");
    tls_object(&dir, "tls.o", true);
    tls_get_addr_object(&dir);
    let image = link(&dir, "tls", &["-static", "-e", "tfn", "tls.o", "tlsget.o"]);
    let tls = image.segment(elf::PT_TLS).expect("PT_TLS");
    assert_eq!((tls.filesz, tls.memsz), (8, 16));
    let got = image.symbol("_GLOBAL_OFFSET_TABLE_").value;
    // As in GNU ld, the GOT pointer names three reserved words even
    // without a dynamic linker to use them; `_DYNAMIC` is then 0.
    let got_plt = image.section(".got.plt");
    assert_eq!((got_plt.addr, got_plt.size), (got, 12));
    assert_eq!(image.long(got), 0);
    let (gd, ldm, ie_var, ie_loc) = tls_entries(&image, got);
    // glibc's m68k TLS layout: the thread pointer is 0x7000 past the start
    // of the block, and module-relative offsets are biased by 0x8000.
    let tp = |offset: u32| offset.wrapping_sub(0x7000);
    let dtp = |offset: u32| offset.wrapping_sub(0x8000);
    // No relaxation: the executable is module 1 and the entries hold the
    // offsets, as GNU ld's `elf_m68k_init_got_entry_static` writes them.
    assert_eq!(
        (image.long(gd), image.long(gd + 4)),
        (1, dtp(4)),
        "tvar@TLSGD"
    );
    assert_eq!(
        (image.long(ldm), image.long(ldm + 4)),
        (1, 0),
        "tloc@TLSLDM"
    );
    assert_eq!(image.long(ie_var), tp(4), "tvar@TLSIE");
    assert_eq!(image.long(ie_loc), tp(12), "tloc@TLSIE");
    let text = image.section(".text").addr;
    assert_eq!(image.word(text + 30), dtp(12) as u16, "tloc@TLSLDO");
    assert_eq!(image.word(text + 42), tp(12) as u16, "tloc@TLSLE");
    // The calls reach the function itself: there is no PLT.
    let callee = image.symbol("__tls_get_addr").value;
    assert_eq!((text + 14).wrapping_add(image.long(text + 14)), callee);
    assert!(image.find(".plt").is_none() && image.find(".rela.dyn").is_none());
}

#[test]
fn shared_object_leaves_tls_to_the_dynamic_linker() {
    let dir = scratch("tls-shared");
    tls_object(&dir, "tls.o", false);
    tls_get_addr_object(&dir);
    link(&dir, "libtlsget.so", &["-shared", "tlsget.o"]);
    let image = link(&dir, "libtls.so", &["-shared", "tls.o", "libtlsget.so"]);
    let plt = decode_plt(&image);
    let got = check_dynamic_tables(&image, &plt);
    assert_eq!(image.relocs(".rela.plt")[0].symbol, "__tls_get_addr");
    let (gd, ldm, ie_var, ie_loc) = tls_entries(&image, got);
    assert_eq!(
        sorted(image.relocs(".rela.dyn")),
        sorted(vec![
            rela(gd, elf::R_68K_TLS_DTPMOD32, "tvar", 0),
            rela(gd + 4, elf::R_68K_TLS_DTPREL32, "tvar", 0),
            // The module ID alone: the offset word stays zero.
            rela(ldm, elf::R_68K_TLS_DTPMOD32, "", 0),
            rela(ie_var, elf::R_68K_TLS_TPREL32, "tvar", 0),
            // A local variable: its offset in the module's block is the
            // addend (glibc adds the block's offset and subtracts 0x7000).
            rela(ie_loc, elf::R_68K_TLS_TPREL32, "", 12),
        ])
    );
    for entry in [gd, gd + 4, ldm, ldm + 4, ie_var, ie_loc] {
        assert_eq!(image.long(entry), 0, "GOT word at 0x{entry:x}");
    }
    let text = image.section(".text").addr;
    assert_eq!(
        image.word(text + 30),
        12u32.wrapping_sub(0x8000) as u16,
        "tloc@TLSLDO"
    );
    // Initial-exec accesses mark the library as needing static TLS.
    let flags = image.dynamic_tag(elf::DT_FLAGS).expect("DT_FLAGS");
    assert!(flags & elf::DF_STATIC_TLS != 0, "DF_STATIC_TLS");
    for at in [14, 24] {
        assert_eq!(
            (text + at).wrapping_add(image.long(text + at)),
            plt[0].address,
            "__tls_get_addr is called through the PLT"
        );
    }

    // Local-exec code cannot be in a shared object; GNU ld refuses it too.
    tls_object(&dir, "tlsle.o", true);
    let message = link_error(&dir, &["-shared", "tlsle.o", "libtlsget.so"]);
    assert!(message.contains("R_68K_TLS_LE16"), "{message}");
}

#[test]
fn executable_reads_a_library_tls_variable() {
    let dir = scratch("tls-executable");
    tls_object(&dir, "tls.o", false);
    tls_get_addr_object(&dir);
    link(&dir, "libtlsget.so", &["-shared", "tlsget.o"]);
    link(&dir, "libtls.so", &["-shared", "tls.o", "libtlsget.so"]);
    // lea (_GLOBAL_OFFSET_TABLE_@GOTPC,%pc),%a5; lea (tvar@TLSGD,%a5),%a0;
    // bsr.l __tls_get_addr@PLTPC; move.l tvar@TLSIE(%a5),%d0; rts
    write_object(
        &dir,
        "use.o",
        &[elf::text(
            "4bfb0170 00000000  41ed0000 61ff00000000  202d0000  4e75",
            vec![
                (4, elf::R_68K_GOT32, "_GLOBAL_OFFSET_TABLE_", 2),
                (10, elf::R_68K_TLS_GD16, "tvar", 0),
                (14, elf::R_68K_PLT32, "__tls_get_addr", 0),
                (20, elf::R_68K_TLS_IE16, "tvar", 0),
            ],
        )],
        &[
            elf::global("_start", ".text", 0, 24, STT_FUNC),
            elf::undefined_tls("tvar"),
            elf::undefined("__tls_get_addr"),
            elf::undefined("_GLOBAL_OFFSET_TABLE_"),
        ],
    );
    let image = link(&dir, "use", &["use.o", "libtls.so", "libtlsget.so"]);
    let plt = decode_plt(&image);
    let got = check_dynamic_tables(&image, &plt);
    let text = image.section(".text").addr;
    let entry = |at: u32| got.wrapping_add(image.word(text + at) as i16 as u32);
    // GNU ld's m68k backend has no TLS relaxation: the general-dynamic
    // access keeps its pair and its call even in an executable.
    assert_eq!(
        sorted(image.relocs(".rela.dyn")),
        sorted(vec![
            rela(entry(10), elf::R_68K_TLS_DTPMOD32, "tvar", 0),
            rela(entry(10) + 4, elf::R_68K_TLS_DTPREL32, "tvar", 0),
            rela(entry(20), elf::R_68K_TLS_TPREL32, "tvar", 0),
        ])
    );
    assert_eq!(
        (text + 14).wrapping_add(image.long(text + 14)),
        plt[0].address
    );
}

#[test]
fn position_independent_executable_resolves_its_own_tls() {
    let dir = scratch("tls-pie");
    tls_object(&dir, "tls.o", false);
    tls_get_addr_object(&dir);
    link(&dir, "libtlsget.so", &["-shared", "tlsget.o"]);
    let image = link(&dir, "pie", &["-pie", "-e", "tfn", "tls.o", "libtlsget.so"]);
    let got = image.symbol("_GLOBAL_OFFSET_TABLE_").value;
    let (gd, ldm, ie_var, ie_loc) = tls_entries(&image, got);
    assert_eq!(
        (image.long(gd), image.long(gd + 4)),
        (1, 4u32.wrapping_sub(0x8000))
    );
    assert_eq!((image.long(ldm), image.long(ldm + 4)), (1, 0));
    assert_eq!(image.long(ie_var), 4u32.wrapping_sub(0x7000));
    assert_eq!(image.long(ie_loc), 12u32.wrapping_sub(0x7000));
    // Thread pointer offsets do not depend on where the PIE is loaded.
    assert!(
        image.relocs(".rela.dyn").is_empty(),
        "{:?}",
        image.relocs(".rela.dyn")
    );
}

#[test]
fn a_branch_out_of_range_is_an_error_not_a_stub() {
    // GNU ld's m68k backend has no range-extension stubs: a `bsr.w` whose
    // target is more than 32 KiB away is "relocation truncated to fit".
    let dir = scratch("range");
    let mut code = elf::hex("6100 0000");
    code.resize(4 + 0x9000, 0);
    code.extend_from_slice(&elf::hex("4e75"));
    let section = elf::Section {
        data: code,
        relocs: vec![(2, elf::R_68K_PC16, "target", 0)],
        ..elf::text("", Vec::new())
    };
    write_object(
        &dir,
        "far.o",
        &[section],
        &[
            elf::global("_start", ".text", 0, 4, STT_FUNC),
            elf::global("target", ".text", 0x9004, 2, STT_FUNC),
        ],
    );
    let message = link_error(&dir, &["-static", "far.o"]);
    assert!(
        message.contains("R_68K_PC16") && message.contains("out of range"),
        "{message}"
    );
    assert!(message.contains("target"), "{message}");
}

#[test]
fn a_long_displacement_wraps_at_32_bits() {
    // The image is at 0x80000000 and the callee at 0x10 (as a weak
    // undefined function is at 0 in a static libc): the displacement is
    // below -2^31 as a number, and fits the field modulo 2^32, as in GNU
    // ld's output.
    let dir = scratch("wrap32");
    // bsr.l low; rts
    let section = elf::Section {
        relocs: vec![(2, elf::R_68K_PLT32, "low", 0)],
        ..elf::text("61ff 0000 0000 4e75", Vec::new())
    };
    write_object(
        &dir,
        "wrap.o",
        &[section],
        &[
            elf::global("_start", ".text", 0, 8, STT_FUNC),
            elf::undefined("low"),
        ],
    );
    let image = link(&dir, "wrap", &["-static", "--defsym=low=0x10", "wrap.o"]);
    let start = image.symbol("_start").value;
    assert!(start >= 0x8000_0000, "{start:#x}");
    assert_eq!(image.long(start + 2), 0x10u32.wrapping_sub(start + 2));
}

#[test]
fn ifunc_symbols_are_refused() {
    // There is no R_68K_IRELATIVE: an IFUNC cannot be linked on m68k.
    let dir = scratch("ifunc");
    write_object(
        &dir,
        "ifunc.o",
        &[elf::text(
            "61ff 00000000  4e75  4e75",
            vec![(2, elf::R_68K_PLT32, "resolver", 0)],
        )],
        &[
            elf::global("_start", ".text", 0, 8, STT_FUNC),
            elf::global("resolver", ".text", 8, 2, elf::STT_GNU_IFUNC),
        ],
    );
    for mode in ["-static", "-shared"] {
        let message = link_error(&dir, &[mode, "ifunc.o"]);
        assert!(
            message.contains("STT_GNU_IFUNC") && message.contains("resolver"),
            "{mode}: {message}"
        );
    }
}

/// `e_flags` values, by processor.
const CPU32: u32 = 0x0081_0000;
const FIDO: u32 = 0x0200_0000;
const M68000: u32 = 0x0100_0000;
const CF_ISA_A: u32 = 0x02;
const CF_ISA_A_PLUS: u32 = 0x03;
const CF_ISA_B: u32 = 0x05;
const CF_ISA_C: u32 = 0x06;

/// Writes a library object for the processor of `flags`: a function that
/// calls `bar` and `baz` through the PLT and asks for the offset of their
/// PLT entries in `.plt`, in every width.
///
/// ```text
/// foo:  bsr.l bar@PLTPC
///       bsr.l baz@PLTPC
///       rts
///       .long bar@PLT ; .word baz@PLT ; .byte bar@PLT, 0
/// ```
fn plt_object(dir: &Path, name: &str, flags: u32) {
    let sections = [elf::text(
        "61ff 00000000  61ff 00000000  4e75  00000000 0000 0000",
        vec![
            (2, elf::R_68K_PLT32, "bar", 0),
            (8, elf::R_68K_PLT32, "baz", 0),
            (14, elf::R_68K_PLT32O, "bar", 0),
            (18, elf::R_68K_PLT16O, "baz", 0),
            (20, elf::R_68K_PLT8O, "bar", 0),
        ],
    )];
    let symbols = [
        elf::global("foo", ".text", 0, 22, STT_FUNC),
        elf::undefined("bar"),
        elf::undefined("baz"),
    ];
    fs::write(dir.join(name), elf::object(&sections, &symbols, flags)).expect("object");
}

/// Checks that the code of [`plt_object`] in `image` calls the PLT entry
/// of the function it names, and that the offsets are those of the
/// entries. The PLT has entries of `size` bytes, and `slot_field` and
/// `slot_bias` say where an entry holds the displacement of its slot and
/// how far that place is from what the displacement is counted from.
fn check_plt_object(image: &Image, size: u32, slot_field: u32, slot_bias: u32) {
    let plt = image.section(".plt");
    assert_eq!(plt.entsize, size, ".plt entry size");
    assert_eq!(plt.size, 3 * size, ".plt size");
    let text = image.section(".text").addr;
    let entry_of = |field: u32| field.wrapping_add(image.long(field));
    let (bar, baz) = (entry_of(text + 2), entry_of(text + 8));
    for (entry, symbol) in [(bar, "bar"), (baz, "baz")] {
        assert_eq!((entry - plt.addr) % size, 0);
        let field = entry + slot_field;
        let slot = (field - slot_bias).wrapping_add(image.long(field));
        assert_eq!(
            image.reloc_at(slot),
            Some(rela(slot, elf::R_68K_JMP_SLOT, symbol, 0))
        );
    }
    assert_eq!(image.long(text + 14), bar - plt.addr);
    assert_eq!(u32::from(image.word(text + 18)), baz - plt.addr);
    assert_eq!(u32::from(image.word(text + 20) >> 8), bar - plt.addr);
}

/// Every processor with the PLT it gets: the size of an entry, and the
/// arguments of [`check_plt_object`].
const PLT_FORMS: [(&str, u32, u32, u32, u32); 8] = [
    ("68020", 0, 20, 4, 2),
    ("68000", M68000, 20, 4, 2),
    ("cpu32", CPU32, 24, 4, 2),
    ("isaa", CF_ISA_A, 20, 4, 2),
    ("isaaplus", CF_ISA_A_PLUS, 20, 4, 2),
    ("isab", CF_ISA_B, 24, 2, 0),
    ("isac", CF_ISA_C, 24, 2, 0),
    ("fido", FIDO, 24, 4, 2),
];

#[test]
fn the_processor_chooses_the_plt() {
    let dir = scratch("cpu");
    for (name, flags, size, field, bias) in PLT_FORMS {
        let object = format!("{name}.o");
        plt_object(&dir, &object, flags);
        let result = link_raw(&dir, name, &["-shared", &object]);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{name}: {stderr}");
        // No PLT form is code for these two, GNU ld's included.
        let warned = stderr.contains("cannot execute the PLT");
        assert_eq!(warned, name.starts_with("isaa"), "{name}: {stderr}");
        let image = Image::parse(fs::read(dir.join(name)).expect("output"));
        assert_eq!(image.flags, flags, "{name}: e_flags");
        check_plt_object(&image, size, field, bias);
        // The lazy half of the first entry, which its slot points at,
        // pushes the offset of its relocation and goes to the header.
        let plt = image.section(".plt").addr;
        let lazy = image.long(image.section(".got.plt").addr + 12);
        assert_eq!(image.word(lazy), 0x2f3c, "{name}");
        assert_eq!(image.long(lazy + 2), 0, "{name}");
        let branch = if name == "isac" { 0x61ff } else { 0x60ff };
        assert_eq!(image.word(lazy + 6), branch, "{name}");
        assert_eq!((lazy + 8).wrapping_add(image.long(lazy + 8)), plt, "{name}");
    }
}

#[test]
fn objects_for_different_processors_combine_or_are_refused() {
    let dir = scratch("mixed-cpus");
    let symbols = [elf::local("f", ".text", 0, 2, STT_FUNC)];
    let write = |name: &str, flags: u32| {
        let sections = [elf::text("4e75", Vec::new())];
        fs::write(dir.join(name), elf::object(&sections, &symbols, flags)).expect("object");
    };
    for (name, flags) in [
        ("any.o", 0),
        ("cpu32.o", CPU32),
        ("fido.o", FIDO),
        ("isaa.o", CF_ISA_A),
        ("isab.o", CF_ISA_B),
        ("isac.o", CF_ISA_C),
    ] {
        write(name, flags);
    }
    for (inputs, flags) in [
        (["any.o", "cpu32.o"], CPU32),
        (["cpu32.o", "fido.o"], FIDO),
        (["isab.o", "isaa.o"], CF_ISA_B),
        (["isaa.o", "isac.o"], CF_ISA_C),
    ] {
        for mode in ["-r", "-shared"] {
            let image = link(&dir, "out", &[mode, inputs[0], inputs[1]]);
            assert_eq!(image.flags, flags, "{mode} {inputs:?}");
        }
    }
    for (inputs, names) in [
        (["cpu32.o", "isab.o"], ["CPU32", "ColdFire ISA B"]),
        (["isab.o", "isac.o"], ["ColdFire ISA B", "ColdFire ISA C"]),
    ] {
        for mode in ["-r", "-shared", "-static"] {
            let message = link_error(&dir, &[mode, inputs[0], inputs[1]]);
            assert!(
                message.contains(inputs[1]) && names.iter().all(|n| message.contains(n)),
                "{mode} {inputs:?}: {message}"
            );
        }
    }
}

#[test]
fn plt_offsets_need_a_plt_entry() {
    let dir = scratch("plto");
    write_object(
        &dir,
        "plto.o",
        &[elf::text(
            "4eb5 0000  4e75",
            vec![(2, elf::R_68K_PLT16O, "_start", 0)],
        )],
        &[elf::global("_start", ".text", 0, 6, STT_FUNC)],
    );
    // Nothing binds the symbol at run time in these.
    for mode in ["-static", "-pie"] {
        let message = link_error(&dir, &[mode, "plto.o"]);
        assert!(
            message.contains("R_68K_PLT16O") && message.contains("no PLT entry"),
            "{mode}: {message}"
        );
    }
}

/// The number of variables each [`got_object`] reads.
const GOT_ENTRIES: u32 = 40;

/// Writes object `name` whose code reads [`GOT_ENTRIES`] undefined
/// variables, from number `first` on, through 8-bit GOT offsets, and the
/// variable `far` through a 32-bit one:
///
/// ```text
/// lea   (_GLOBAL_OFFSET_TABLE_@GOTPC,%pc),%a5
/// move.l far@GOT(%a5),%a0          | 32-bit
/// move.l (v<n>@GOT,%a5,%d0),%a0    | 8-bit, repeated
/// rts
/// ```
fn got_object(dir: &Path, name: &str, first: u32) {
    let names: Vec<&'static str> = (first..first + GOT_ENTRIES)
        .map(|n| &*format!("v{n}").leak())
        .collect();
    let mut code = String::from("4bfb0170 00000000  20750170 00000000");
    let mut relocs = vec![
        (4, elf::R_68K_GOT32, "_GLOBAL_OFFSET_TABLE_", 2),
        (12, elf::R_68K_GOT32O, "far", 0),
    ];
    for (index, &name) in (0u32..).zip(&names) {
        code.push_str(" 20750000");
        relocs.push((16 + 4 * index + 3, elf::R_68K_GOT8O, name, 0));
    }
    code.push_str(" 4e75");
    let mut symbols: Vec<elf::Symbol> = names.iter().map(|&n| elf::undefined(n)).collect();
    symbols.push(elf::undefined("far"));
    symbols.push(elf::undefined("_GLOBAL_OFFSET_TABLE_"));
    write_object(dir, name, &[elf::text(&code, relocs)], &symbols);
}

/// Checks the code [`got_object`] made for variables from `first` on,
/// which is at `text` in `image`: every load reads a word that the dynamic
/// linker fills with the variable's address. Returns the GOT pointer.
fn check_got_object(image: &Image, text: u32, first: u32) -> u32 {
    let got = (text + 2).wrapping_add(image.long(text + 4));
    let check = |entry: u32, symbol: &str| {
        assert_eq!(
            image.reloc_at(entry),
            Some(rela(entry, elf::R_68K_GLOB_DAT, symbol, 0)),
            "{symbol}"
        );
    };
    check(got.wrapping_add(image.long(text + 12)), "far");
    for index in 0..GOT_ENTRIES {
        let offset = image.word(text + 16 + 4 * index + 2) as u8 as i8;
        check(
            got.wrapping_add(i32::from(offset) as u32),
            &format!("v{}", first + index),
        );
    }
    got
}

/// The size of [`got_object`]'s code, padded to its alignment.
const GOT_OBJECT_SIZE: u32 = (16 + 4 * GOT_ENTRIES + 2).next_multiple_of(4);

#[test]
fn got_models_reach_short_entries() {
    let dir = scratch("got-models");
    got_object(&dir, "a.o", 0);
    got_object(&dir, "b.o", 20);
    got_object(&dir, "c.o", 100);
    // 40 words are more than a signed byte reaches in one direction.
    let message = link_error(&dir, &["-shared", "a.o"]);
    assert!(
        message.contains("R_68K_GOT8O") && message.contains("out of range"),
        "{message}"
    );
    for now in ["lazy", "now"] {
        let image = link(
            &dir,
            "negative.so",
            &["-shared", "-z", now, "--got=negative", "a.o"],
        );
        let got = check_got_object(&image, image.section(".text").addr, 0);
        // The symbol stays where the dynamic linker expects it.
        let symbol = image.symbol("_GLOBAL_OFFSET_TABLE_").value;
        assert_ne!(got, symbol);
        assert_eq!(image.dynamic_tag(elf::DT_PLTGOT), Some(symbol));
        // 60 different words do not leave room for 40 more.
        let message = link_error(
            &dir,
            &["-shared", "-z", now, "--got=negative", "a.o", "b.o", "c.o"],
        );
        assert!(message.contains("out of range"), "{message}");
        let image = link(
            &dir,
            "multi.so",
            &["-shared", "-z", now, "--got=multigot", "a.o", "b.o", "c.o"],
        );
        let text = image.section(".text").addr;
        let a = check_got_object(&image, text, 0);
        let b = check_got_object(&image, text + GOT_OBJECT_SIZE, 20);
        let c = check_got_object(&image, text + 2 * GOT_OBJECT_SIZE, 100);
        assert_eq!(a, b, "two objects that fit in one GOT");
        assert_ne!(a, c);
        // `far` is in both.
        let relocs = image.relocs(".rela.dyn");
        assert_eq!(relocs.len(), 61 + 41);
        assert_eq!(relocs.iter().filter(|r| r.symbol == "far").count(), 2);
    }
    let message = link_error(&dir, &["-shared", "--got=both", "a.o"]);
    assert!(message.contains("both"), "{message}");
}

#[test]
fn local_dynamic_tls_and_short_entries_share_a_got() {
    // The TLS object reads entries of every kind; each model must keep
    // them all working, and link to the same bytes with any thread count.
    let dir = scratch("got-tls");
    let object = tls_object(&dir, "tls.o", false);
    tls_get_addr_object(&dir);
    link(&dir, "libtlsget.so", &["-shared", "tlsget.o"]);
    let sum = |image: &Image| {
        let mut all: Vec<(u32, String, i32)> = image
            .dynamic_relocs()
            .into_iter()
            .map(|r| (r.r_type, r.symbol, r.addend))
            .collect();
        all.sort();
        all
    };
    let object = object.to_str().expect("a UTF-8 path");
    let single = link(&dir, "single.so", &["-shared", object, "libtlsget.so"]);
    for model in ["--got=negative", "--got=multigot"] {
        let args = ["-shared", model, object, "libtlsget.so"];
        let image = link(&dir, "model.so", &args);
        assert_eq!(sum(&image), sum(&single), "{model}");
        assert_eq!(image.section(".got").size, single.section(".got").size);
        let text = image.section(".text").addr;
        let got = (text + 2).wrapping_add(image.long(text + 4));
        let table = image.section(".got");
        assert!(got > table.addr && got < table.addr + table.size, "{model}");
        tls_entries(&image, got);
        let again = link(
            &dir,
            "model1.so",
            &[&["--threads=1"][..], &args[..]].concat(),
        );
        assert_eq!(image.bytes, again.bytes, "{model}: thread count");
    }
}

#[test]
fn dynamic_output_survives_relocatable_links_and_thread_counts() {
    let dir = scratch("stable");
    library_object(&dir);
    tls_object(&dir, "tls.o", false);
    tls_get_addr_object(&dir);
    link(&dir, "libtlsget.so", &["-shared", "tlsget.o"]);
    let inputs = ["-shared", "lib.o", "tls.o", "libtlsget.so"];
    let reference = link(&dir, "direct.so", &inputs).bytes;
    // Every relocation type survives `-r` unchanged.
    let combined = link(&dir, "combined.o", &["-r", "lib.o", "tls.o"]);
    assert_eq!(combined.e_type, 1, "-r output is not ET_REL");
    let through_r = link(
        &dir,
        "through-r.so",
        &["-shared", "combined.o", "libtlsget.so"],
    );
    let summary = |image: &Image| {
        let mut all: Vec<(u32, String, i32)> = image
            .dynamic_relocs()
            .into_iter()
            .map(|r| (r.r_type, r.symbol, r.addend))
            .collect();
        all.sort();
        all
    };
    assert_eq!(
        summary(&through_r),
        summary(&Image::parse(reference.clone())),
        "linking the -r output gives other dynamic relocations"
    );
    decode_plt(&through_r);
    // The output does not depend on the number of threads.
    for threads in ["--threads=1", "--threads=8"] {
        let mut args = vec![threads];
        args.extend_from_slice(&inputs);
        assert_eq!(
            link(&dir, "again.so", &args).bytes,
            reference,
            "{threads} changes the output"
        );
    }
}

#[test]
fn emulation_name_selects_m68k() {
    // What `m68k-linux-gnu-gcc` passes: `-m m68kelf`.
    let dir = scratch("emulation");
    library_object(&dir);
    let image = link(&dir, "libfoo.so", &["-m", "m68kelf", "-shared", "lib.o"]);
    assert_eq!(image.machine, 4);
}
