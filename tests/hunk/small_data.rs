//! Small data: base-relative relocations, the hunk they reach into, and the
//! symbols startup code finds it by.
//!
//! No assembler with base-relative addressing is available, so the 68000
//! code is spelled out; `vamos` runs it.

use std::path::{Path, PathBuf};
use std::process::Command;

use qld::hunk::format::Kind;

use super::input::{link, load_file, write};
use super::objects::{
    self, CHIP, CODE, DATA, DREL8, DREL16, DREL32, EXT_ABS, EXT_COMMON, EXT_DEF, EXT_DEXT16,
    EXT_REF32, File, RELOC32,
};
use super::{amitool, output_of, scratch};

/// Where `a4` points in the hunk.
const BASE: i64 = 0x7ffe;

/// The 16-bit displacement that reaches `offset`.
fn displacement(offset: i64) -> [u8; 2] {
    i16::try_from(offset - BASE)
        .expect("in reach")
        .to_be_bytes()
}

/// Runs load file `name` in `dir`, when vamos is there; it must exit with
/// 42.
fn run(dir: &Path, name: &str) {
    let Some(vamos) = amitool("vamos", "pip install amitools machine68k greenlet") else {
        return;
    };
    let output = Command::new(&vamos)
        .arg(name)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", vamos.display()));
    assert_eq!(
        output.status.code(),
        Some(42),
        "{name}: vamos:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let hunktool = amitool("hunktool", "pip install amitools").expect("comes with vamos");
    for command in ["validate", "relocate"] {
        let report = output_of(Command::new(&hunktool).arg(command).arg(dir.join(name)));
        assert!(
            !report.contains("RESULT_"),
            "{name}: hunktool {command}:\n{report}"
        );
    }
}

/// The module `objects::small_program` calls: it adds 12 to `count`, and
/// has small data of its own on both sides.
fn helper() -> File {
    let mut file = File::default();
    file.unit("helper.o")
        .hunk(
            "CODE",
            CODE,
            &[
                0x720c, //          moveq #12,d1
                0xd3ac, 0,      // add.l d1,count(a4)
                0x4e75, //          rts
            ],
        )
        .ext(&[(EXT_DEF, "helper", &[0]), (EXT_DEXT16, "count", &[4])])
        .end()
        .bss("__MERGED", 0, 2)
        .end()
        .hunk("__MERGED", DATA, &[0, 0, 0, 20])
        .ext(&[(EXT_DEF, "twenty", &[4])])
        .end();
    file
}

/// Data and bss of both modules are one hunk, data first, and its
/// references are resolved. The program reads and writes it through `a4`.
#[test]
fn programs_run_on_small_data() {
    let dir = scratch("small", "program");
    let main = write(&dir, "main.o", &objects::small_program().0);
    let other = write(&dir, "helper.o", &helper().0);
    let direct = link(&dir.join("direct"), &[], &[&main, &other]).expect("link");

    let file = load_file(&direct);
    let kinds: Vec<Kind> = file.hunks.iter().map(|h| h.kind).collect();
    assert_eq!(kinds, [Kind::Code, Kind::Data]);
    // `ten` (4 bytes), the helper's 8, then 8 and 8 bytes of bss, which are
    // only in the allocation.
    assert_eq!(file.sizes[1].0, 28);
    let data = &file.hunks[1].data;
    assert_eq!(data[..], [0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 20]);
    let code = &file.hunks[0];
    // `_LinkerDB` and `___BSSBAS`: 0x7ffe is far outside the hunk and still
    // relative to it.
    assert_eq!(code.relocs, [(0, vec![42]), (1, vec![4, 10])]);
    assert_eq!(code.data[4..8], [0, 0, 0x7f, 0xfe]);
    assert_eq!(code.data[10..14], 12u32.to_be_bytes());
    // `__BSS_LEN` counts longwords.
    assert_eq!(code.data[16..18], [0, 4]);
    // #ten through DREL32, `twenty` and `count` through DREL16.
    assert_eq!(code.data[28..32], (-0x7ffe_i32).to_be_bytes());
    assert_eq!(code.data[36..40], [0xd0, 0xac, 0x80, 0x0a]);
    let count = displacement(16);
    assert!(code.data.windows(2).filter(|w| *w == count).count() >= 3);
    run(&dir, "direct");

    // The same through a Hunk object written by -r, and from a library,
    // where --gc-sections removes the helper's bss, which nothing uses.
    let merged = dir.join("merged.o");
    link(&merged, &["-r"], &[&main, &other]).expect("-r");
    let bytes = link(&dir.join("relocatable"), &[], &[&merged]).expect("link");
    // The -r output keeps data and bss apart, so nothing is stored twice.
    assert_eq!(load_file(&bytes).hunks[1].data, *data);
    assert_eq!(load_file(&bytes).sizes[1].0, 28);
    run(&dir, "relocatable");
    let library = write(
        &dir,
        "units.lib",
        &[helper().0, objects::tail_unit().0].concat(),
    );
    let bytes = link(&dir.join("library"), &["--gc-sections"], &[&main, &library]).expect("link");
    assert_eq!(load_file(&bytes).sizes[1].0, 20);
    run(&dir, "library");
}

/// ELF objects have no base-relative relocations, but their `.sdata` and
/// `.sbss` are small data, and `_LinkerDB` is there for them.
#[test]
fn elf_sections_are_small_data() {
    let mut file = File::default();
    file.unit("elf.o")
        .hunk(
            "CODE",
            CODE,
            &[
                0x203c, 0, 0, // move.l #ten,d0
                0x90bc, 0, 0,      // sub.l #_LinkerDB,d0
                0x2f0c, //         move.l a4,-(sp)
                0x49f9, 0, 0, // lea _LinkerDB,a4
                0x2034, 0x0800, // move.l 0(a4,d0.l),d0
                0x23c0, 0, 0, // move.l d0,spare
                0xd0b9, 0, 0,      // add.l spare,d0
                0x285f, //         movea.l (sp)+,a4
                0x4e75, //         rts
                0x4e71,
            ],
        )
        .relocs(RELOC32, 1, &[2])
        .relocs(RELOC32, 2, &[26, 32])
        .ext(&[(EXT_REF32, "_LinkerDB", &[8, 16])])
        .end()
        .hunk(".sdata", DATA, &[0, 21])
        .end()
        .bss(".sbss", 0, 2)
        .end();
    let dir = scratch("small", "elf");
    let object = write(&dir, "main.o", &file.0);
    let elf = dir.join("elf.o");
    let status = Command::new(env!("CARGO_BIN_EXE_qld"))
        .args(["-r", "-o"])
        .arg(&elf)
        .arg(&object)
        .status()
        .expect("qld");
    assert!(status.success(), "ELF -r output");
    let bytes = link(&dir.join("program"), &[], &[&elf]).expect("link");
    let hunks = load_file(&bytes);
    assert_eq!(hunks.hunks.len(), 2);
    assert_eq!(hunks.sizes[1].0, 12);
    assert_eq!(hunks.hunks[1].data, [0, 0, 0, 21]);
    run(&dir, "program");

    // A linker script places the sections itself.
    let script = write(
        &dir,
        "script.ld",
        b"SECTIONS { .text : { *(CODE) } .data : { *(.data) *(.sdata) *(.sbss) } }",
    );
    let script = format!("-T{}", script.display());
    let bytes = link(&dir.join("scripted"), &[&script], &[&elf]).expect("link");
    assert_eq!(load_file(&bytes).hunks.len(), 2);
    run(&dir, "scripted");
}

/// GNU as sources, through the ELF route.
#[test]
fn gnu_as_small_data() {
    let Some(assembler) = amitool("m68k-linux-gnu-as", "binutils-m68k-linux-gnu") else {
        return;
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/hunk-run/small.s");
    let dir = scratch("small", "as");
    let object = dir.join("small.o");
    let status = Command::new(&assembler)
        .arg("-m68000")
        .arg("-o")
        .arg(&object)
        .arg(&source)
        .status()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", assembler.display()));
    assert!(status.success(), "small.s does not assemble");
    link(&dir.join("program"), &[], &[&object]).expect("link");
    run(&dir, "program");
}

/// All widths, both kinds of target, and offsets above 32 KiB.
#[test]
fn fields_hold_displacements() {
    let mut file = File::default();
    let mut words = vec![0u16; 0x7ffc];
    words[0x3fff] = 0x55;
    file.unit("wide.o")
        .hunk(
            "CODE",
            CODE,
            // Offsets in the target: 8 bits cannot hold that of a byte near
            // the base, a symbol does. -4 is outside the hunk of 8 bytes;
            // 0xfff0 is an offset, as the target is larger.
            &[0, 0, 0xfff0, 0xfffc, 0x0010, 0],
        )
        .relocs(DREL16, 1, &[4])
        .relocs(DREL16, 2, &[6])
        .relocs(DREL32, 1, &[0])
        .ext(&[
            (objects::EXT_DEXT8, "near", &[8]),
            (objects::EXT_DEXT32, "near", &[]),
        ])
        .end()
        .hunk("__MERGED", DATA, &words)
        .ext(&[(EXT_DEF, "near", &[0x7ffe])])
        .end()
        .hunk("__MERGED", DATA, &[0, 7, 0, 0])
        .end();
    let dir = scratch("small", "fields");
    let object = write(&dir, "wide.o", &file.0);
    for (name, inputs) in [("direct", vec![]), ("through", vec!["-r"])] {
        let out = dir.join(name);
        let mut bytes = link(&out, &inputs, &[&object]).unwrap_or_else(|e| panic!("{name}: {e}"));
        if !inputs.is_empty() {
            bytes = link(&dir.join("final"), &[], &[&out]).expect("link");
        }
        let file = load_file(&bytes);
        assert_eq!(file.hunks.len(), 2);
        let code = &file.hunks[0].data;
        assert_eq!(code[..4], (-0x7ffe_i32).to_be_bytes(), "{name}");
        // 0xfff0 is past the end of the first section (0xfff8 bytes is its
        // size), so it is an offset; -4 from the second one is 0xfff4.
        assert_eq!(code[4..6], displacement(0xfff0 & 0xffff), "{name}");
        assert_eq!(code[6..8], displacement(0xfff8 - 4), "{name}");
        // `near` is at the base, and the field had 0 in its high byte.
        assert_eq!(code[8], 0, "{name}");
    }
}

fn unit_with(code: &[u16], reference: (u32, &str, &[u32])) -> File {
    let mut file = File::default();
    file.unit("main.o")
        .hunk("CODE", CODE, code)
        .ext(&[reference])
        .end();
    file
}

/// Sections with other names follow the references to them, with all of
/// their name, and common symbols do too.
#[test]
fn referenced_sections_are_merged() {
    let dir = scratch("small", "referenced");
    let mut definitions = File::default();
    definitions
        .unit("data.o")
        .hunk("data", DATA, &[0, 1])
        .ext(&[(EXT_DEF, "value", &[0])])
        .end()
        .hunk("far", DATA, &[0, 2])
        .end()
        .bss("bss", 0, 3)
        .ext(&[(EXT_DEF, "space", &[8])])
        .end();
    let definitions = write(&dir, "data.o", &definitions.0);
    let mut code = File::default();
    code.unit("main.o")
        .hunk("CODE", CODE, &[0x202c, 0, 0x202c, 0, 0x202c, 0, 0x4e75, 0])
        .ext(&[
            (EXT_DEXT16, "value", &[2]),
            (EXT_DEXT16, "space", &[6]),
            (EXT_COMMON, "shared", &[8]),
            (EXT_DEXT16, "shared", &[10]),
        ])
        .end();
    let code = write(&dir, "main.o", &code.0);
    let bytes = link(&dir.join("out"), &[], &[&code, &definitions]).expect("link");
    let file = load_file(&bytes);
    let data: Vec<(u64, usize)> = file.hunks.iter().map(|h| (h.alloc, h.data.len())).collect();
    // The small data hunk: 4 bytes, 12 of bss and a common symbol of 8.
    assert_eq!(file.hunks.len(), 3, "{data:?}");
    assert_eq!(file.sizes[1].0, 24);
    let out = &file.hunks[0].data;
    assert_eq!(out[2..4], displacement(0));
    assert_eq!(out[6..8], displacement(4 + 8));
    assert_eq!(out[10..12], displacement(16));
    assert_eq!(file.hunks[2].data, [0, 0, 0, 2]);

    // Chip memory: the merged hunk asks for what its sections do.
    let mut chip = File::default();
    chip.unit("chip.o")
        .hunk("__MERGED", DATA | CHIP, &[0, 3])
        .ext(&[(EXT_DEF, "value", &[0])])
        .end();
    let chip = write(&dir, "chip.o", &chip.0);
    let main = write(
        &dir,
        "one.o",
        &unit_with(&[0x202c, 0], (EXT_DEXT16, "value", &[2])).0,
    );
    let bytes = link(&dir.join("chip"), &[], &[&main, &chip]).expect("link");
    assert_eq!(
        load_file(&bytes).sizes[1].1,
        qld::hunk::format::MemFlags::Chip
    );
}

/// The startup symbols exist only where something wants them, and give way
/// to a definition.
#[test]
fn startup_symbols() {
    let dir = scratch("small", "symbols");
    let names = [
        "_LinkerDB",
        "___BSSBAS",
        "__BSSBAS",
        "___BSSLEN",
        "__BSSLEN",
        "__DATA_BAS",
        "__ABSOLUTE_BAS",
        "__DATA_LEN",
        "__BSS_LEN",
        "__RESIDENT",
    ];
    let mut file = File::default();
    let offsets: Vec<[u32; 1]> = (0u32..).step_by(4).map(|o| [o]).take(names.len()).collect();
    let entries: Vec<(u32, &str, &[u32])> = names
        .iter()
        .zip(&offsets)
        .map(|(name, offset)| (EXT_REF32, *name, offset.as_slice()))
        .collect();
    file.unit("main.o")
        .hunk("CODE", CODE, &vec![0; names.len() * 2])
        .ext(&entries)
        .end();
    let object = write(&dir, "main.o", &file.0);
    let mut data = File::default();
    data.unit("data.o")
        .bss("__MERGED", 0, 5)
        .end()
        .hunk("__MERGED", DATA, &[1, 2, 3, 4, 5, 6])
        .end();
    let data = write(&dir, "data.o", &data.0);
    let bytes = link(&dir.join("out"), &[], &[&object, &data]).expect("link");
    let file = load_file(&bytes);
    let longs = |file: &qld::hunk::format::LoadFile| -> Vec<u32> {
        let longs = file.hunks[0].data.as_chunks::<4>().0;
        longs.iter().map(|w| u32::from_be_bytes(*w)).collect()
    };
    let mut expected = longs(&file);
    expected.resize(names.len(), 0); // `__RESIDENT`: 0, not stored
    assert_eq!(expected, [0x7ffe, 12, 12, 5, 5, 0, 0, 3, 5, 0]);
    assert_eq!(file.hunks[0].relocs, [(1, vec![0, 4, 8, 20, 24])]);
    let names_of = |file: &qld::hunk::format::LoadFile| {
        let all = file.hunks.iter().flat_map(|h| &h.symbols);
        all.map(|(n, _)| n.clone()).collect::<Vec<_>>()
    };
    assert!(names_of(&file).is_empty());

    // Without small data there is nothing to point to, and no error.
    let bytes = link(&dir.join("none"), &["--gc-sections"], &[&object]).expect("link");
    assert_eq!(load_file(&bytes).hunks.len(), 1);
    assert!(load_file(&bytes).hunks[0].relocs.is_empty());

    // The program's own definition wins.
    let mut own = File::default();
    own.unit("own.o")
        .hunk("CODE", CODE, &[])
        .ext(&[(EXT_ABS, "_LinkerDB", &[0x1234])])
        .end();
    let own = write(&dir, "own.o", &own.0);
    let bytes = link(&dir.join("own"), &[], &[&object, &data, &own]).expect("link");
    assert_eq!(longs(&load_file(&bytes))[0], 0x1234);
}

#[test]
fn refuses_what_it_cannot_reach() {
    let dir = scratch("small", "errors");
    let expect = |name: &str, args: &[&str], inputs: &[&PathBuf], what: &[&str]| {
        let inputs: Vec<&Path> = inputs.iter().map(|p| p.as_path()).collect();
        let message = link(&dir.join(name), args, &inputs).expect_err(name);
        for what in what {
            assert!(message.contains(what), "{name}: no {what:?} in\n{message}");
        }
    };
    // 0x10000 is one longword too far: the last that a word reaches is at
    // 0xfffc.
    let mut big = File::default();
    big.unit("big.o")
        .bss("__MERGED", 0, 0x4001)
        .ext(&[
            (EXT_DEF, "last", &[0xfffc]),
            (EXT_DEF, "beyond", &[0x1_0000]),
        ])
        .end();
    let big = write(&dir, "big.o", &big.0);
    let access = |symbol: &str| {
        let data = unit_with(&[0x202c, 0], (EXT_DEXT16, symbol, &[2])).0;
        write(&dir, &format!("{symbol}.o"), &data)
    };
    let last = access("last");
    let bytes = link(&dir.join("last"), &[], &[&last, &big]).expect("in reach");
    assert_eq!(load_file(&bytes).hunks[0].data[2..4], displacement(0xfffc));
    let beyond = access("beyond");
    let overflow = ["R_HUNK_DREL16 out of range", "'beyond'"];
    expect("beyond", &[], &[&beyond, &big], &overflow);
    let mut byte = File::default();
    byte.unit("byte.o")
        .hunk("CODE", CODE, &[0x1034, 0, 0x4e75, 0])
        .relocs(DREL8, 1, &[3])
        .end()
        .hunk("__MERGED", DATA, &[1, 1])
        .end();
    let byte = write(&dir, "byte.o", &byte.0);
    let overflow = ["R_HUNK_DREL8 out of range", "'__MERGED'"];
    expect("byte", &[], &[&byte], &overflow);

    // Code, absolute symbols and numbers are not small data.
    let mut other = File::default();
    other
        .unit("other.o")
        .hunk("CODE", CODE, &[0x4e75, 0])
        .ext(&[(EXT_DEF, "code", &[0]), (EXT_ABS, "number", &[4])])
        .end()
        .hunk("__MERGED", DATA, &[0, 1])
        .end();
    let other = write(&dir, "other.o", &other.0);
    for symbol in ["code", "number", "__BSS_LEN"] {
        let object = access(symbol);
        let what = ["not in the small data hunk", symbol];
        expect("target", &[], &[&object, &other], &what);
    }
    // `_LinkerDB` is not in the code's hunk, and no word holds it.
    let near = unit_with(&[0x4e71, 0, 0, 0], (objects::EXT_REL32, "_LinkerDB", &[2]));
    let near = write(&dir, "near.o", &near.0);
    expect("pc", &[], &[&near, &other], &["reaches hunk 1 from hunk 0"]);
    let word = unit_with(&[0x4e71, 0], (objects::EXT_ABS16, "_LinkerDB", &[2]));
    let word = write(&dir, "word.o", &word.0);
    expect(
        "word",
        &[],
        &[&word, &other],
        &["R_68K_16 out of range", "'_LinkerDB'"],
    );

    // A script that spreads the small data out.
    let script = b"SECTIONS { .text : { *(CODE) } .d : { *(.sdata) } .b : { *(.sbss) } }";
    let script = write(&dir, "script.ld", script);
    let script = format!("-T{}", script.display());
    let mut spread = File::default();
    spread
        .unit("spread.o")
        .hunk("CODE", CODE, &[0x202c, 0])
        .relocs(DREL16, 2, &[2])
        .end()
        .hunk(".sdata", DATA, &[0, 1])
        .end()
        .bss(".sbss", 0, 1)
        .end();
    let spread = write(&dir, "spread.o", &spread.0);
    link(&dir.join("merged"), &[], &[&spread]).expect("without the script");
    let what = [".sbss", "not in the small data hunk"];
    expect("script", &[&script], &[&spread], &what);

    // More than any 68000 has.
    let mut huge = File::default();
    huge.unit("huge.o")
        .hunk("CODE", CODE, &[0x4e75, 0])
        .end()
        .bss("__MERGED", 0, 0x40_0001)
        .end();
    let huge = write(&dir, "huge.o", &huge.0);
    expect("huge", &[], &[&huge], &["small data hunk has"]);

    // Other outputs have no small data.
    let small = write(&dir, "small.o", &objects::small_program().0);
    for args in [&["-r"][..], &["--unresolved-symbols=ignore-all"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_qld"))
            .args(args)
            .arg("-o")
            .arg(dir.join("elf"))
            .arg(&small)
            .output()
            .expect("qld");
        assert!(!output.status.success(), "{args:?}");
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(message.contains("base-relative"), "{args:?}:\n{message}");
    }
}
