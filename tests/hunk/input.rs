//! Hunk object files and libraries as input, `-r` output, and what only
//! shows with sections that have names of their own: hunk placement,
//! memory attributes and short relocations.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use qld::hunk::format::{self, Kind, LoadFile, MemFlags};

use super::objects::{self, CHIP, CODE, DATA, EXT_COMMON, EXT_DEF, EXT_REF32, File, RELOC32};
use super::{Case, amitool, cases, compare, output_of, scratch};

/// Where the committed Hunk fixtures are, which `tests/corrupt.rs` mutates.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/hunk-objects");

fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("main.o", objects::main_unit().0),
        ("units.lib", objects::library().0),
        ("indexed.lib", objects::indexed_library().0),
        ("smalldata.o", objects::small_unit().0),
    ]
}

pub fn write(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, data).unwrap_or_else(|e| panic!("cannot write {}: {e}", path.display()));
    path
}

/// Runs qld with Hunk output; the output file, or the diagnostics.
pub fn link(out: &Path, args: &[&str], inputs: &[&Path]) -> Result<Vec<u8>, String> {
    let output = Command::new(env!("CARGO_BIN_EXE_qld"))
        .args(["--oformat", "amigahunk", "--threads=2", "-o"])
        .arg(out)
        .args(args)
        .args(inputs)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run qld: {e}"));
    let messages = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(messages);
    }
    assert!(messages.is_empty(), "qld {args:?} printed:\n{messages}");
    Ok(fs::read(out).unwrap_or_else(|e| panic!("cannot read {}: {e}", out.display())))
}

pub fn load_file(bytes: &[u8]) -> LoadFile {
    format::read(bytes, Path::new("out.hunk")).unwrap_or_else(|e| panic!("bad load file: {e}"))
}

/// The committed fixtures are what [`objects`] writes. Set
/// `QLD_BLESS=1` to write them.
#[test]
fn fixtures_are_current() {
    for (name, data) in fixtures() {
        let path = Path::new(FIXTURES).join(name);
        if std::env::var_os("QLD_BLESS").is_some() {
            fs::create_dir_all(FIXTURES).expect("fixture directory");
            fs::write(&path, &data).expect("fixture");
        }
        let committed = fs::read(&path).unwrap_or_default();
        assert!(committed == data, "{} is out of date", path.display());
    }
}

#[test]
fn hunktool_reads_the_fixtures() {
    let Some(hunktool) = amitool("hunktool", "pip install amitools") else {
        return;
    };
    let dir = scratch("input", "fixtures");
    for (name, data) in fixtures() {
        let path = write(&dir, name, &data);
        let report = output_of(Command::new(&hunktool).arg("validate").arg(&path));
        let kind = if name == "indexed.lib" {
            "TYPE_LIB"
        } else {
            "TYPE_UNIT"
        };
        assert!(
            report.contains(kind) && !report.contains("RESULT_"),
            "{name}: hunktool validate:\n{report}"
        );
    }
}

/// Checks the program that [`objects`] describes, whatever it was linked
/// from.
fn check_program(bytes: &[u8], what: &str) {
    let file = load_file(bytes);
    let kinds: Vec<Kind> = file.hunks.iter().map(|h| h.kind).collect();
    assert_eq!(kinds, [Kind::Code, Kind::Data, Kind::Bss], "{what}");
    let memory: Vec<MemFlags> = file.sizes.iter().map(|&(_, m)| m).collect();
    assert_eq!(
        memory,
        [MemFlags::Any, MemFlags::Chip, MemFlags::Any],
        "{what}"
    );
    let code = &file.hunks[0];
    assert_eq!(code.relocs, [(1, vec![2]), (2, vec![14, 22])], "{what}");
    assert_eq!(file.hunks[1].relocs, [(1, vec![0])], "{what}");
    assert_eq!(file.hunks[1].data, [0, 0, 0, 4, 0, 0, 0, 30], "{what}");
    let offset = |name: &str| {
        let found = code.symbols.iter().find(|(n, _)| n == name.as_bytes());
        found.unwrap_or_else(|| panic!("{what}: no {name}")).1 as usize
    };
    // main.o comes first and is 28 bytes long; then the modules in
    // library order.
    assert_eq!((offset("start"), offset("back")), (0, 12), "{what}");
    let (add12, tail) = (offset("add12"), offset("tail"));
    assert_eq!(code.data[8..12], [0x61, 0, 0, (add12 - 10) as u8], "{what}");
    assert_eq!(
        code.data[add12..add12 + 2],
        [0x60, (tail as i64 - add12 as i64 - 2) as u8],
        "{what}"
    );
    // The absolute symbol is stored, without a relocation.
    assert_eq!(
        code.data[tail..tail + 8],
        [0xd0, 0xbc, 0, 0, 0, 12, 0x4e, 0x75],
        "{what}"
    );
}

/// Every way of giving qld the same modules makes a program that works.
#[test]
fn links_hunk_objects_and_libraries() {
    let dir = scratch("input", "program");
    let main = write(&dir, "main.o", &objects::main_unit().0);
    let units = write(&dir, "units.lib", &objects::library().0);
    let indexed = write(&dir, "indexed.lib", &objects::indexed_library().0);
    let members = [
        ("add12.o", objects::add_unit().0),
        ("tail.o", objects::tail_unit().0),
        ("twelve.o", objects::twelve_unit().0),
        ("small.o", objects::small_data_unit().0),
    ];
    let ar = write(&dir, "libunits.a", &objects::ar(&members));
    // -r: the library's modules are pulled in through their names.
    let all: Vec<PathBuf> = members[..3]
        .iter()
        .map(|(name, data)| write(&dir, name, data))
        .collect();
    let merged = dir.join("merged.o");
    link(&merged, &["-r"], &[&main, &all[0], &all[1], &all[2]])
        .unwrap_or_else(|e| panic!("-r failed:\n{e}"));
    let elf = dir.join("elf.o");
    let status = Command::new(env!("CARGO_BIN_EXE_qld"))
        .args(["-r", "-o"])
        .arg(&elf)
        .arg(&main)
        .status()
        .expect("qld");
    assert!(status.success(), "ELF -r output from a Hunk object");

    let library = |path: &Path| path.to_path_buf();
    for (name, inputs) in [
        ("units", vec![main.clone(), library(&units)]),
        ("indexed", vec![main.clone(), library(&indexed)]),
        ("ar", vec![main.clone(), library(&ar)]),
        ("relocatable", vec![merged.clone()]),
        ("elf", vec![elf.clone(), library(&units)]),
    ] {
        let inputs: Vec<&Path> = inputs.iter().map(PathBuf::as_path).collect();
        let out = dir.join(name);
        let bytes = link(&out, &[], &inputs).unwrap_or_else(|e| panic!("{name}: qld failed:\n{e}"));
        check_program(&bytes, name);
        let Some(vamos) = amitool("vamos", "pip install amitools machine68k greenlet") else {
            continue;
        };
        let output = Command::new(&vamos)
            .arg(name)
            .current_dir(&dir)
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
    }
}

/// The vlink corpus again, with every ELF object first turned into a Hunk
/// one by `-r`: the load files must still be vlink's.
#[test]
fn corpus_survives_a_trip_through_hunk_objects() {
    for case in cases() {
        // A Hunk object has no place for an alignment above a longword,
        // which is what this one tests.
        if case.error.is_some() || case.name == "align" {
            continue;
        }
        let dir = scratch(&case.name, "objects");
        let mut inputs = Vec::new();
        for object in &case.objects {
            inputs.push(if let Some(members) = archive_members(&case, object) {
                let members: Vec<(&str, Vec<u8>)> = members
                    .iter()
                    .map(|name| (name.as_str(), to_hunk(&case, name, &dir)))
                    .collect();
                write(&dir, object, &objects::ar(&members))
            } else {
                let data = to_hunk(&case, object, &dir);
                write(&dir, object, &data)
            });
        }
        let flags: Vec<&str> = case.flags.iter().map(String::as_str).collect();
        let inputs: Vec<&Path> = inputs.iter().map(PathBuf::as_path).collect();
        let bytes = link(&dir.join("out"), &flags, &inputs)
            .unwrap_or_else(|e| panic!("{}: qld failed:\n{e}", case.name));
        let reference = fs::read(case.dir.join("expected.hunk")).expect("expected.hunk");
        compare(&case.name, &bytes, &reference, "vlink");
        // One Hunk object among ELF ones.
        if case.objects.len() > 1 {
            let mut mixed: Vec<PathBuf> = case.objects.iter().map(|o| case.dir.join(o)).collect();
            mixed[1] = inputs[1].to_path_buf();
            let mixed: Vec<&Path> = mixed.iter().map(PathBuf::as_path).collect();
            let bytes = link(&dir.join("mixed"), &flags, &mixed)
                .unwrap_or_else(|e| panic!("{}: qld failed:\n{e}", case.name));
            compare(&case.name, &bytes, &reference, "vlink");
        }
    }
}

fn archive_members<'a>(case: &'a Case, name: &str) -> Option<&'a Vec<String>> {
    let (_, members) = case.archives.iter().find(|(lib, _)| lib == name)?;
    Some(members)
}

/// Corpus object `name` as a Hunk object file, which hunktool must accept.
fn to_hunk(case: &Case, name: &str, dir: &Path) -> Vec<u8> {
    let out = dir.join(format!("r-{name}"));
    let bytes = link(&out, &["-r"], &[&case.dir.join(name)])
        .unwrap_or_else(|e| panic!("{}: -r {name} failed:\n{e}", case.name));
    // amitools expects no references after the size of a common symbol,
    // where the format has them.
    if case.name != "common"
        && let Some(hunktool) = amitool("hunktool", "pip install amitools")
    {
        let report = output_of(Command::new(hunktool).arg("validate").arg(&out));
        assert!(
            report.contains("TYPE_UNIT") && !report.contains("RESULT_"),
            "{}: hunktool validate {name}:\n{report}",
            case.name
        );
    }
    bytes
}

/// One module with a hunk per entry: name, block type and one longword.
fn named_hunks(hunks: &[(&str, u32)]) -> Vec<u8> {
    let mut file = File::default();
    file.unit("named.o");
    for (index, (name, kind)) in hunks.iter().enumerate() {
        file.hunk(name, *kind, &[0x4e71, index as u16 + 1]).end();
    }
    file.0
}

/// The kind, first longword and memory attribute of every hunk.
fn summary(bytes: &[u8]) -> Vec<(Kind, u8, MemFlags)> {
    let file = load_file(bytes);
    let sizes = file.sizes.iter();
    file.hunks
        .iter()
        .zip(sizes)
        .map(|(hunk, &(_, memory))| (hunk.kind, hunk.data[3], memory))
        .collect()
}

/// vlink's placement: a hunk per section name, in the order the names first
/// appear, code first. A linker script takes over from it.
#[test]
fn every_section_name_gets_a_hunk() {
    let dir = scratch("placement", "names");
    let a = write(
        &dir,
        "a.o",
        &named_hunks(&[
            ("startup", CODE),
            (".text", CODE),
            (".data.table", DATA),
            (".text.late", CODE),
            (".data", DATA),
        ]),
    );
    let b = write(
        &dir,
        "b.o",
        &named_hunks(&[(".text.late", CODE), ("startup", CODE)]),
    );
    let any = MemFlags::Any;
    let bytes = link(&dir.join("out"), &[], &[&a, &b]).expect("link");
    assert_eq!(
        summary(&bytes),
        [
            (Kind::Code, 1, any),
            (Kind::Code, 2, any),
            (Kind::Code, 4, any),
            (Kind::Data, 3, any),
            (Kind::Data, 5, any),
        ]
    );
    // `startup` and `.text.late` hold both files' sections.
    let sizes: Vec<u64> = load_file(&bytes).sizes.iter().map(|&(s, _)| s).collect();
    assert_eq!(sizes, [8, 4, 8, 4, 4]);

    // `-e` cannot move the start; `late` is a hunk of its own.
    let mut late = File::default();
    late.unit("late.o")
        .hunk("late", CODE, &[0x4e75, 0])
        .ext(&[(EXT_DEF, "entry", &[0])])
        .end();
    let late = write(&dir, "late.o", &late.0);
    for (inputs, warns) in [([&late, &a], false), ([&a, &late], true)] {
        let output = Command::new(env!("CARGO_BIN_EXE_qld"))
            .args(["--oformat", "amigahunk", "-e", "entry", "-o"])
            .arg(dir.join("entry"))
            .args(inputs)
            .output()
            .expect("qld");
        assert!(output.status.success());
        let messages = String::from_utf8_lossy(&output.stderr);
        assert_eq!(messages.contains("first hunk"), warns, "{messages}");
    }

    // Nothing refers to the other hunks, and the first one is entered.
    let bytes = link(&dir.join("gc"), &["--gc-sections"], &[&a, &b]).expect("link");
    assert_eq!(summary(&bytes), [(Kind::Code, 1, any)]);

    let script = write(
        &dir,
        "script.ld",
        b"SECTIONS { .text : { *(.text .text.*) *(startup) } .data : { *(.data .data.*) } }",
    );
    let script = format!("-T{}", script.display());
    let bytes = link(&dir.join("scripted"), &[&script], &[&a, &b]).expect("link");
    assert_eq!(
        summary(&bytes),
        [(Kind::Code, 2, any), (Kind::Data, 3, any)]
    );
}

#[test]
fn memory_attributes_reach_the_header() {
    let dir = scratch("memory", "names");
    let object = write(
        &dir,
        "a.o",
        &named_hunks(&[
            ("CODE", CODE),
            ("gfx", DATA | CHIP),
            ("gfx", DATA),
            (".data_f", DATA),
            (".data.MEMF_KICK", DATA),
            ("DATA", DATA),
        ]),
    );
    let bytes = link(&dir.join("names"), &[], &[&object]).expect("link");
    assert_eq!(
        summary(&bytes),
        [
            (Kind::Code, 1, MemFlags::Any),
            (Kind::Data, 2, MemFlags::Chip),
            // The same name without the attribute is another hunk.
            (Kind::Data, 3, MemFlags::Any),
            (Kind::Data, 4, MemFlags::Fast),
            (Kind::Data, 5, MemFlags::Explicit(0x400)),
            (Kind::Data, 6, MemFlags::Any),
        ]
    );
    let options = [
        "--hunkattr",
        "DATA=2",
        "-hunkattr",
        ".data_f=0",
        "--hunkattr=CODE=0x100",
    ];
    let bytes = link(&dir.join("options"), &options, &[&object]).expect("link");
    let memory: Vec<MemFlags> = summary(&bytes).iter().map(|&(.., m)| m).collect();
    assert_eq!(
        memory,
        [
            MemFlags::Explicit(0x100),
            MemFlags::Chip,
            MemFlags::Any,
            MemFlags::Any,
            MemFlags::Explicit(0x400),
            MemFlags::Chip,
        ]
    );
    // -r keeps the attributes, in the hunk types.
    let relocatable = dir.join("r.o");
    link(&relocatable, &["-r"], &[&object]).expect("-r");
    let again = link(&dir.join("again"), &[], &[&relocatable]).expect("link");
    assert_eq!(
        summary(&again),
        summary(&fs::read(dir.join("names")).expect("names"))
    );

    // One hunk cannot be in both kinds of memory.
    let script = write(&dir, "script.ld", b"SECTIONS { .all : { *(*) } }");
    let script = format!("-T{}", script.display());
    let message = link(&dir.join("both"), &[&script], &[&object]).expect_err("chip and fast");
    assert!(
        message.contains("chip memory") && message.contains("fast memory"),
        "{message}"
    );
}

/// `--hunk-short-relocs`: 16-bit entries for what fits, long ones for the
/// rest, and the same relocations in all.
#[test]
fn short_relocations() {
    let mut file = File::default();
    let mut words = vec![0x4e71u16; 0x9000];
    for at in [2, 0x7fff, 0x8000] {
        words[at] = 0;
        words[at + 1] = 0;
    }
    file.unit("far.o")
        .hunk("CODE", CODE, &words)
        .relocs(RELOC32, 1, &[4, 0xfffe, 0x1_0000 + 2])
        .end()
        .hunk("DATA", DATA, &[0, 1])
        .relocs(RELOC32, 0, &[0])
        .end();
    let dir = scratch("short", "relocs");
    let object = write(&dir, "far.o", &file.0);
    let long = link(&dir.join("long"), &[], &[&object]).expect("link");
    let short = link(&dir.join("short"), &["--hunk-short-relocs"], &[&object]).expect("link");
    let blocks = |bytes: &[u8], block: u32| {
        let longs = bytes.as_chunks::<4>().0;
        longs
            .iter()
            .filter(|w| u32::from_be_bytes(**w) == block)
            .count()
    };
    assert_eq!((blocks(&long, 1004), blocks(&long, 1015)), (2, 0));
    assert_eq!((blocks(&short, 1004), blocks(&short, 1015)), (1, 2));
    let relocs = |bytes: &[u8]| {
        let mut all = Vec::new();
        for (index, hunk) in load_file(bytes).hunks.iter().enumerate() {
            for (target, offsets) in &hunk.relocs {
                all.extend(offsets.iter().map(|&offset| (index, *target, offset)));
            }
        }
        all.sort_unstable();
        all
    };
    assert_eq!(relocs(&long), relocs(&short));
    if let Some(hunktool) = amitool("hunktool", "pip install amitools") {
        for name in ["long", "short"] {
            let report = output_of(Command::new(&hunktool).arg("relocate").arg(dir.join(name)));
            assert!(
                report.contains("Total:") && !report.contains("RESULT_"),
                "{name}: hunktool relocate:\n{report}"
            );
        }
    }
}

/// Common symbols survive the format, by size.
#[test]
fn common_symbols() {
    let common = |name: &str, size: u32| {
        let mut file = File::default();
        file.unit(name)
            .hunk("CODE", CODE, &[0x2039, 0, 0, 0x4e75])
            .ext(&[(EXT_COMMON, "shared", &[size, 2])])
            .end();
        file.0
    };
    let dir = scratch("common", "symbols");
    let a = write(&dir, "a.o", &common("a.o", 8));
    let b = write(&dir, "b.o", &common("b.o", 20));
    let merged = dir.join("merged.o");
    link(&merged, &["-r"], &[&a, &b]).expect("-r");
    let direct = link(&dir.join("direct"), &[], &[&a, &b]).expect("link");
    let through = link(&dir.join("through"), &[], &[&merged]).expect("link");
    for bytes in [&direct, &through] {
        let file = load_file(bytes);
        assert_eq!(file.hunks.len(), 2);
        assert_eq!(file.sizes[1].0, 20);
        assert_eq!(file.hunks[0].relocs, [(1, vec![2, 10])]);
    }
}

#[test]
fn refuses_what_it_does_not_link() {
    let dir = scratch("input", "errors");
    let out = dir.join("out");
    let expect = |args: &[&str], inputs: &[&Path], what: &str| {
        let message = link(&out, args, inputs).expect_err(what);
        assert!(message.contains(what), "expected {what:?}:\n{message}");
    };
    // Base-relative data has no place in an ELF object.
    let small = write(&dir, "small.o", &objects::small_data_unit().0);
    let output = Command::new(env!("CARGO_BIN_EXE_qld"))
        .args(["-r", "-o"])
        .arg(&out)
        .arg(&small)
        .output()
        .expect("qld");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("base-relative"));
    // It can be kept in a Hunk object, though.
    link(&out, &["-r"], &[&small]).expect("-r");
    let kept = fs::read(&out).expect("object");
    let longs = kept.as_chunks::<4>().0;
    assert!(
        longs
            .iter()
            .any(|w| u32::from_be_bytes(*w) == objects::DREL16)
    );

    let expected = Path::new(super::DATA).join("basic/expected.hunk");
    expect(&[], &[&expected], "load file");

    let mut unit = File::default();
    unit.unit("bad.o")
        .hunk("CODE", CODE, &[0x4e75, 0])
        .relocs(RELOC32, 3, &[0])
        .end();
    let bad = write(&dir, "target.o", &unit.0);
    expect(&[], &[&bad], "against hunk 3");

    let mut unit = File::default();
    unit.unit("bad.o")
        .hunk("CODE", CODE, &[0x4e75, 0])
        .ext(&[(EXT_REF32, "x", &[2])])
        .end();
    let bad = write(&dir, "offset.o", &unit.0);
    expect(&[], &[&bad], "offset 0x2");

    let mut unit = File::default();
    unit.unit("bad.o")
        .hunk("CODE", CODE, &[0x4e75, 0])
        .ext(&[(EXT_DEF, "x", &[0]), (EXT_DEF, "x", &[2])])
        .end();
    let bad = write(&dir, "twice.o", &unit.0);
    expect(&[], &[&bad], "second definition of `x'");

    // Two modules that define a symbol, and one that nothing does.
    let tail = write(&dir, "tail.o", &objects::tail_unit().0);
    expect(&[], &[&tail, &tail], "tail");
    expect(&[], &[&tail], "twelve");
}
