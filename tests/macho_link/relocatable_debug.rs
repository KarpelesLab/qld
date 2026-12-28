//! `-r` and what describes the code: the debug map, `LC_DATA_IN_CODE` and
//! `LC_LINKER_OPTIMIZATION_HINT`.
//!
//! As with ld64, `-r` leaves the DWARF in the input objects and writes a
//! STABS debug map naming them; the final link passes that map through. So
//! an executable linked from a `-r` output must have the debug map of one
//! linked from the objects themselves, and `dsymutil` must build the same
//! dSYM from both. `ld64.lld` has no `-r` and ignores the STABS of its
//! inputs, so the reference is qld's own link of the original objects
//! (whose debug map `stabs_debug_map` compares with `ld64.lld`'s).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use qld::macho::read::{ObjectFile, Source};

use super::{
    base_args, clang_for, link_bytes, load_commands, os, scratch, section_names, skip, strings,
    symbols, tool, tool_works, u32_le,
};

const A: &str = "\
int printf(const char *, ...);
int shared(int);
static int counter;
int unused_in_a(int x) { return x * 3; }
__attribute__((noinline)) static int bump(int x) { counter += x; return counter; }
int a_fn(int x) { return shared(x) + bump(x); }
int main(void) { printf(\"%d\\n\", a_fn(4)); return 0; }
";

const B: &str = "\
int g = 4;
int other(int);
int unused_in_b(void) { return g * 2; }
int shared(int x) {
    switch (x) {
    case 0: return 5;
    case 1: return other(9);
    case 2: return g;
    case 3: return 77;
    case 4: return other(2);
    default: return x * 3;
    }
}
";

const C: &str = "\
int c_value = 9;
int other(int x) { return x + c_value; }
";

fn compile(arch: &str, name: &str, source: &str) -> PathBuf {
    let dir = scratch("relocatable_debug");
    let path = dir.join(format!("{name}.c"));
    std::fs::write(&path, source).unwrap();
    let object = dir.join(format!("{name}-{arch}.o"));
    assert!(tool_works(
        "clang",
        &[
            &format!("--target={arch}-apple-macos13"),
            "-g",
            "-O1",
            "-c",
            path.to_str().unwrap(),
            "-o",
            object.to_str().unwrap(),
        ]
    ));
    object
}

/// `-r` of `objects` (with `extra` options) into `output`.
fn merge(arch: &str, objects: &[&Path], extra: &[&str], output: &Path) -> Vec<u8> {
    let mut args = os(&[
        "-arch",
        arch,
        "-platform_version",
        "macos",
        "13.0",
        "13.0",
        "-r",
    ]);
    args.extend(objects.iter().map(|o| o.as_os_str().to_owned()));
    args.extend(os(extra));
    args.extend(os(&["-o", output.to_str().unwrap()]));
    let (bytes, messages) = link_bytes(&args).unwrap_or_else(|e| panic!("-r failed: {e}"));
    assert!(messages.is_empty(), "{arch}: {messages:?}");
    std::fs::write(output, &bytes).unwrap();
    bytes
}

fn link(arch: &str, objects: &[&Path], extra: &[&str], output: &Path) -> Vec<u8> {
    let mut args = base_args(arch);
    args.extend(objects.iter().map(|o| o.to_str().unwrap().to_owned()));
    args.extend(strings(extra));
    args.extend(strings(&["-lSystem", "-o", output.to_str().unwrap()]));
    let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let (bytes, _) = link_bytes(&args).unwrap_or_else(|e| panic!("link failed: {e}"));
    std::fs::write(output, &bytes).unwrap();
    bytes
}

/// The STABS entries: type, name and value.
fn stabs(data: &[u8]) -> Vec<(u8, String, u64)> {
    symbols(data)
        .into_iter()
        .filter(|s| s.n_type & 0xe0 != 0)
        .map(|s| (s.n_type, s.name, s.n_value))
        .collect()
}

/// The debug map without the order of the entries inside an object, and
/// without what differs between the entries of a `-r` output (as Apple's
/// `ld -r` writes them) and of an image (as `ld64.lld` writes them):
/// (source, object, timestamp, type, symbol, address, size).
fn debug_map(data: &[u8]) -> BTreeSet<(String, String, u64, u8, String, u64, u64)> {
    let entries = stabs(data);
    let mut out = BTreeSet::new();
    let (mut source, mut object, mut time) = (String::new(), String::new(), 0);
    let mut iter = entries.into_iter().peekable();
    while let Some((kind, name, value)) = iter.next() {
        match kind {
            0x64 => source = name,
            0x66 => (object, time) = (name, value),
            // N_BNSYM and N_ENSYM repeat what the N_FUN pair says.
            0x2e | 0x4e => {}
            // N_GSYM: ld64's form (which `-r` writes) has no address.
            0x20 => {
                out.insert((source.clone(), object.clone(), time, kind, name, 0, 0));
            }
            _ => {
                let size = match iter.peek() {
                    Some((0x24, name, size)) if kind == 0x24 && name.is_empty() => *size,
                    _ => 0,
                };
                if size != 0 {
                    iter.next();
                }
                assert!(
                    !source.is_empty() && !object.is_empty(),
                    "{name} outside a file"
                );
                out.insert((
                    source.clone(),
                    object.clone(),
                    time,
                    kind,
                    name,
                    value,
                    size,
                ));
            }
        }
    }
    out
}

/// The DWARF of the dSYM `dsymutil` builds for `binary`, as text, or `None`
/// without the tools.
fn dsym(binary: &Path) -> Option<String> {
    let bundle = PathBuf::from(format!("{}.dSYM", binary.display()));
    let output = Command::new("dsymutil")
        .arg(binary)
        .arg("-o")
        .arg(&bundle)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let dump = Command::new(tool("dwarfdump"))
        .args(["--debug-info", "--debug-line"])
        .arg(&bundle)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&dump.stdout);
    let name = binary.file_name()?.to_str()?;
    Some(
        text.lines()
            .filter(|l| !l.contains(name))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

#[test]
fn relocatable_debug_map() {
    for arch in ["arm64", "x86_64"] {
        if !clang_for(arch) {
            skip(
                "relocatable_debug_map",
                &format!("clang cannot target {arch}-apple-macos"),
            );
            continue;
        }
        let dir = scratch("relocatable_debug");
        let a = compile(arch, "a", A);
        let b = compile(arch, "b", B);
        let c = compile(arch, "c", C);

        // One level: the DWARF stays behind, the map names both objects.
        let merged = dir.join(format!("merged-{arch}.o"));
        let bytes = merge(arch, &[&a, &b], &[], &merged);
        assert!(
            !section_names(&bytes)
                .iter()
                .any(|n| n.starts_with("__debug")),
            "{arch}: debug sections copied"
        );
        let map = stabs(&bytes);
        for object in [&a, &b] {
            let name = object.file_name().unwrap().to_str().unwrap();
            assert!(
                map.iter().any(|s| s.0 == 0x66 && s.1.ends_with(name)),
                "{arch}: no N_OSO for {name}: {map:?}"
            );
        }
        for (kind, name) in [
            (0x24, "_a_fn"),
            (0x24, "_bump"),
            (0x24, "_shared"),
            (0x20, "_g"),
            (0x26, "_counter"),
        ] {
            assert!(
                map.iter().any(|s| s.0 == kind && s.1 == name),
                "{arch}: no {kind:#x} entry for {name}: {map:?}"
            );
        }
        // Each entry has the address of its symbol in the merged object.
        let table = symbols(&bytes);
        for (_, name, value) in map
            .iter()
            .filter(|s| s.0 == 0x26 || !s.1.is_empty() && s.0 == 0x24)
        {
            let symbol = table
                .iter()
                .find(|s| s.n_type & 0xe0 == 0 && &s.name == name)
                .unwrap_or_else(|| panic!("{arch}: {name} not in the symbol table"));
            assert_eq!(symbol.n_value, *value, "{arch}: {name}");
        }
        // The entries are the ones Apple's `ld -r` writes: N_BNSYM, N_FUN,
        // N_FUN (size), N_ENSYM (size) for a function, and N_GSYM without
        // an address.
        let functions: Vec<&[(u8, String, u64)]> = map
            .windows(4)
            .filter(|w| w[1].0 == 0x24 && !w[1].1.is_empty())
            .collect();
        assert!(functions.len() >= 4, "{arch}: {map:?}");
        for entries in functions {
            let kinds: Vec<u8> = entries.iter().map(|s| s.0).collect();
            assert_eq!(kinds, [0x2e, 0x24, 0x24, 0x4e], "{arch}: {entries:?}");
            assert_eq!(entries[0].2, entries[1].2, "{arch}: {entries:?}");
            assert_eq!(entries[2].2, entries[3].2, "{arch}: {entries:?}");
            assert!(entries[2].1.is_empty() && entries[2].2 > 0, "{arch}");
        }
        assert!(
            map.iter().filter(|s| s.0 == 0x20).all(|s| s.2 == 0),
            "{arch}: {map:?}"
        );
        // `-S` leaves the map out.
        let stripped = merge(arch, &[&a, &b], &["-S"], &dir.join(format!("s-{arch}.o")));
        assert!(stabs(&stripped).is_empty(), "{arch}: stabs with -S");

        // A second level passes the first one's map through.
        let merged2 = dir.join(format!("merged2-{arch}.o"));
        merge(arch, &[&merged, &c], &[], &merged2);

        // Linked, each gives the debug map of the objects themselves.
        for (extra, tag) in [(&[][..], "plain"), (&["-dead_strip"][..], "strip")] {
            let direct = dir.join(format!("direct-{arch}-{tag}"));
            let expected = debug_map(&link(arch, &[&a, &b, &c], extra, &direct));
            assert!(
                expected.iter().any(|s| s.4 == "_shared" && s.6 != 0),
                "{arch}: {expected:?}"
            );
            assert_eq!(
                expected.iter().any(|s| s.4 == "_unused_in_a"),
                tag == "plain",
                "{arch} {tag}: {expected:?}"
            );
            let one = dir.join(format!("one-{arch}-{tag}"));
            assert_eq!(
                debug_map(&link(arch, &[&merged, &c], extra, &one)),
                expected,
                "{arch} {tag}: debug map through one -r"
            );
            let two = dir.join(format!("two-{arch}-{tag}"));
            assert_eq!(
                debug_map(&link(arch, &[&merged2], extra, &two)),
                expected,
                "{arch} {tag}: debug map through two -r"
            );
            // And `dsymutil` finds the same DWARF.
            match (dsym(&direct), dsym(&two)) {
                (Some(theirs), Some(ours)) => {
                    assert!(theirs.contains("DW_AT_low_pc"), "{arch}: {theirs}");
                    assert_eq!(ours, theirs, "{arch} {tag}: dSYM through -r");
                }
                _ => skip(
                    "relocatable_debug_map",
                    "dsymutil or llvm-dwarfdump missing",
                ),
            }
        }
    }
}

/// Addresses of `object` as (symbol, offset), by the closest named symbol
/// below.
fn describe(data: &[u8], address: u64) -> (String, u64) {
    symbols(data)
        .into_iter()
        .filter(|s| s.is_defined() && s.n_value <= address && s.name.starts_with('_'))
        .max_by_key(|s| s.n_value)
        .map(|s| (s.name, address - s.n_value))
        .unwrap_or_else(|| panic!("no symbol below {address:#x}"))
}

type Entries = Vec<(u64, Vec<(String, u64)>, u16)>;

/// The data-in-code entries (kind, place, length) and optimization hints
/// (kind, places) of an object, sorted.
fn annotations(path: &Path) -> (Entries, Entries) {
    let data = std::fs::read(path).unwrap();
    let object = ObjectFile::parse(&data, Source::new(path)).unwrap();
    let mut data_in_code: Entries = object
        .data_in_code()
        .map(|e| {
            (
                u64::from(e.kind),
                vec![describe(&data, u64::from(e.offset))],
                e.length,
            )
        })
        .collect();
    let mut hints: Entries = object
        .optimization_hints()
        .map(|h| {
            let h = h.unwrap();
            (
                h.kind,
                h.addresses().iter().map(|&a| describe(&data, a)).collect(),
                0,
            )
        })
        .collect();
    data_in_code.sort();
    hints.sort();
    (data_in_code, hints)
}

/// The `LC_DATA_IN_CODE` entries of an image.
fn data_in_code_of(image: &[u8]) -> Vec<u8> {
    load_commands(image)
        .into_iter()
        .find(|c| c.0 == qld::macho::read::consts::LC_DATA_IN_CODE)
        .map(|(_, at, _)| {
            let offset = u32_le(image, at + 8) as usize;
            let size = u32_le(image, at + 12) as usize;
            image[offset..offset + size].to_vec()
        })
        .unwrap_or_default()
}

/// `LC_DATA_IN_CODE` (x86_64 jump tables) and
/// `LC_LINKER_OPTIMIZATION_HINT` (arm64) entries follow their code through
/// `-r`: relative to the symbols, the merged object has those of its
/// inputs.
#[test]
fn relocatable_data_in_code_and_hints() {
    for arch in ["arm64", "x86_64"] {
        if !clang_for(arch) {
            skip(
                "relocatable_data_in_code_and_hints",
                &format!("clang cannot target {arch}-apple-macos"),
            );
            continue;
        }
        let dir = scratch("relocatable_debug");
        let a = compile(arch, "a", A);
        let b = compile(arch, "b", B);
        let c = compile(arch, "c", C);
        let merged = dir.join(format!("annotated-{arch}.o"));
        merge(arch, &[&a, &c, &b], &[], &merged);

        let mut expected: (Entries, Entries) = Default::default();
        for object in [&a, &c, &b] {
            let (data_in_code, hints) = annotations(object);
            expected.0.extend(data_in_code);
            expected.1.extend(hints);
        }
        expected.0.sort();
        expected.1.sort();
        if arch == "x86_64" {
            assert!(!expected.0.is_empty(), "no jump table in the fixture");
        } else {
            assert!(
                !expected.1.is_empty(),
                "no optimization hint in the fixture"
            );
            assert!(
                expected
                    .1
                    .iter()
                    .any(|h| h.1.iter().any(|p| p.0 == "_shared")),
                "no hint in the object that moves: {:?}",
                expected.1
            );
        }
        assert_eq!(annotations(&merged), expected, "{arch}");

        // The final link sees the same data-in-code entries either way.
        let direct = link(
            arch,
            &[&a, &c, &b],
            &[],
            &dir.join(format!("dic-direct-{arch}")),
        );
        let through = link(
            arch,
            &[&merged],
            &[],
            &dir.join(format!("dic-merged-{arch}")),
        );
        assert_eq!(
            data_in_code_of(&through),
            data_in_code_of(&direct),
            "{arch}"
        );
        if arch == "x86_64" {
            assert!(!data_in_code_of(&direct).is_empty());
        }
    }
}
