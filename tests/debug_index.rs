//! Debug output tests (workstream W29): `--gdb-index`, `--debug-names` and
//! `--separate-debug-file`.
//!
//! The inputs are small freestanding C and C++ programs compiled with the
//! host compilers, linked without libc. The index is decoded here and
//! checked for its units, address ranges and names. When lld is installed
//! (`QLD_TEST_LLD`), the same objects are linked with `ld.lld --gdb-index`
//! and the two indexes must agree, with addresses compared by the symbol
//! they fall in. When GDB is installed, it must load the index.
//!
//! Tests print `SKIPPED:` on a host whose toolchain does not build
//! x86-64 ELF objects, and when a tool is missing; a missing compiler
//! fails instead when `QLD_REQUIRE_TOOLS` is set.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use common::tools::{driver_is_clang, find_program, skip, tools, tools_required};
use qld::elf::read::{Elf64Be, Elf64Le, ElfFile, ElfFormat, SectionIndex, Source};

fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("debug-index-tests", name)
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

/// The host C and C++ compilers (x86-64), or `None` after printing why.
/// Whether the host builds and runs the x86-64 ELF objects these tests
/// assemble, as the other ELF-only suites ask. A compiler that targets
/// something else (the MinGW `cc` of a Windows runner) skips; a missing
/// compiler is the caller's to report, so that `QLD_REQUIRE_TOOLS` still
/// fails on Linux.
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

fn compilers() -> Option<(PathBuf, PathBuf)> {
    if !elf_host() {
        return None;
    }
    let t = tools();
    match (&t.cc, &t.cxx) {
        (Some(cc), Some(cxx)) => Some((cc.clone(), cxx.clone())),
        _ => {
            assert!(!tools_required(), "no x86-64 C and C++ compilers");
            skip("no x86-64 C and C++ compilers");
            None
        }
    }
}

const C_SOURCE: &str = r"
struct point { int x, y; };
typedef struct point point_t;
enum color { RED, GREEN, BLUE };
static int counter;
int global_var = 3;
__attribute__((noinline)) static int helper(int v) { return v * 2 + counter; }
int add(int a, int b) { return helper(a) + b; }
point_t make_point(int x, int y) { point_t p = { x, y }; return p; }
enum color favorite(void) { return GREEN; }
";

const CXX_SOURCE: &str = r#"
namespace ns {
  struct Widget { int v; int get() const; static int count; };
  int Widget::get() const { return v; }
  int Widget::count = 0;
  template <typename T> T twice(T t) { return t + t; }
  namespace inner { int deep(int x) { return x - 1; } }
  enum class Mode { On, Off };
}
namespace { int anon_fn(int x) { static int calls; return x * 3 + ++calls; } }
extern "C" int add(int, int);
extern "C" int global_var;
extern ns::Mode mode;
ns::Mode mode = ns::Mode::On;
extern "C" void _start() {
  ns::Widget w{global_var};
  volatile int sink = w.get() + ns::twice(2) + (int)ns::twice(1.5) + ns::inner::deep(3)
    + anon_fn(4) + add(1, 2) + (int)mode;
  (void)sink;
  for (;;) {}
}
"#;

/// Compiles the two sources with `flags` into `a.o` and `b.o`.
fn compile(dir: &Path, cc: &Path, cxx: &Path, flags: &[&str]) {
    fs::write(dir.join("a.c"), C_SOURCE).unwrap();
    fs::write(dir.join("b.cc"), CXX_SOURCE).unwrap();
    let mut args: Vec<&str> = vec!["-c", "a.c", "-o", "a.o"];
    args.extend_from_slice(flags);
    run_ok(dir, cc, &args);
    let mut args: Vec<&str> = vec![
        "-c",
        "b.cc",
        "-o",
        "b.o",
        "-fno-exceptions",
        "-fno-rtti",
        "-fno-asynchronous-unwind-tables",
    ];
    args.extend_from_slice(flags);
    run_ok(dir, cxx, &args);
}

/// A decoded `.gdb_index`: version, units (offset, size), address areas
/// (low, high, unit), and names with their CU vectors.
#[derive(Debug, Default)]
struct GdbIndex {
    version: u32,
    units: Vec<(u64, u64)>,
    areas: Vec<(u64, u64, u32)>,
    names: BTreeMap<String, Vec<u32>>,
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

fn section<'a>(elf: &ElfFile<'a, Elf64Le>, name: &[u8]) -> Option<&'a [u8]> {
    let (_, header) = elf.section_by_name(name)?;
    elf.section_data(&header).ok()
}

/// Whether the ELF file at `path` is big-endian (`e_ident[EI_DATA]`).
fn is_big_endian(path: &Path) -> bool {
    fs::read(path).unwrap().get(5) == Some(&2)
}

fn section_in<F: ElfFormat>(data: &[u8], path: &Path, name: &[u8]) -> Option<Vec<u8>> {
    let elf = ElfFile::<F>::parse(data, Source::new(path)).unwrap();
    let (_, header) = elf.section_by_name(name)?;
    Some(elf.section_data(&header).ok()?.to_vec())
}

/// The contents of output section `name`, from either byte order.
fn section_bytes(path: &Path, name: &[u8]) -> Option<Vec<u8>> {
    let data = fs::read(path).unwrap();
    if is_big_endian(path) {
        section_in::<Elf64Be>(&data, path, name)
    } else {
        section_in::<Elf64Le>(&data, path, name)
    }
}

/// Whether the output has a section named `name`.
fn has_section(path: &Path, name: &[u8]) -> bool {
    section_bytes(path, name).is_some()
}

/// `.gdb_index` is little-endian whatever the target's byte order, as GDB
/// defines it and lld writes it.
fn read_gdb_index(path: &Path) -> Option<GdbIndex> {
    let d = &section_bytes(path, b".gdb_index")?[..];
    let word = |i: usize| u32_at(d, i * 4) as usize;
    let (cu_list, types, areas, symtab, pool) = (word(1), word(2), word(3), word(4), word(5));
    let mut index = GdbIndex {
        version: u32_at(d, 0),
        ..GdbIndex::default()
    };
    assert_eq!(types, areas, "qld writes no type unit list");
    for at in (cu_list..types).step_by(16) {
        index.units.push((u64_at(d, at), u64_at(d, at + 8)));
    }
    for at in (areas..symtab).step_by(20) {
        index
            .areas
            .push((u64_at(d, at), u64_at(d, at + 8), u32_at(d, at + 16)));
    }
    for slot in (symtab..pool).step_by(8) {
        let (name, vector) = (u32_at(d, slot) as usize, u32_at(d, slot + 4) as usize);
        if name == 0 && vector == 0 {
            continue;
        }
        let bytes = &d[pool + name..];
        let end = bytes.iter().position(|&b| b == 0).unwrap();
        let count = u32_at(d, pool + vector) as usize;
        let mut cus: Vec<u32> = (0..count)
            .map(|i| u32_at(d, pool + vector + 4 + i * 4))
            .collect();
        cus.sort_unstable();
        index
            .names
            .insert(String::from_utf8_lossy(&bytes[..end]).into_owned(), cus);
    }
    Some(index)
}

fn functions_in<F: ElfFormat>(data: &[u8], path: &Path) -> Vec<(u64, String)> {
    let elf = ElfFile::<F>::parse(data, Source::new(path)).unwrap();
    let (index, _) = elf.section_by_name(b".symtab").unwrap();
    let mut out: Vec<(u64, String)> = elf
        .symbol_table(index)
        .unwrap()
        .iter()
        .filter_map(Result::ok)
        .filter(|s| s.kind() == 2 && matches!(s.section, SectionIndex::Section(_)))
        .map(|s| (s.value, String::from_utf8_lossy(s.name).into_owned()))
        .collect();
    out.sort();
    out
}

/// The function symbols of an output, sorted by address.
fn functions(path: &Path) -> Vec<(u64, String)> {
    let data = fs::read(path).unwrap();
    if is_big_endian(path) {
        functions_in::<Elf64Be>(&data, path)
    } else {
        functions_in::<Elf64Le>(&data, path)
    }
}

/// The index with addresses replaced by `function+offset`, for comparing
/// two linkers' outputs.
fn canonical(path: &Path) -> (Vec<String>, BTreeMap<String, Vec<u32>>, usize) {
    let index = read_gdb_index(path).expect("no .gdb_index");
    let functions = functions(path);
    let name = |address: u64| {
        let at = functions.partition_point(|(a, _)| *a <= address);
        match at.checked_sub(1).and_then(|i| functions.get(i)) {
            Some((start, name)) => format!("{name}+{:#x}", address - start),
            None => format!("{address:#x}"),
        }
    };
    let mut areas: Vec<String> = index
        .areas
        .iter()
        .map(|&(low, high, cu)| format!("{} {} {cu}", name(low), high - low))
        .collect();
    areas.sort();
    (areas, index.names, index.units.len())
}

fn link_args<'a>(objects: &[&'a str]) -> Vec<&'a str> {
    let mut args = objects.to_vec();
    args.extend(["-e", "_start", "--gdb-index"]);
    args
}

#[test]
fn strip_debug_gdb_keeps_source_locations_and_index_inputs() {
    let Some((cc, cxx)) = compilers() else { return };
    let dir = scratch("strip-gdb");
    for version in ["-gdwarf-4", "-gdwarf-5"] {
        compile(&dir, &cc, &cxx, &[version, "-O0", "-ggnu-pubnames"]);
        let flag = "--strip-debug-gdb";
        qld(&dir, &["-r", flag, "a.o", "b.o", "-o", "combined.o"]);
        qld(&dir, &[flag, "a.o", "b.o", "-o", "out"]);
        for file in ["combined.o", "out"] {
            let path = dir.join(file);
            for section in [".debug_info", ".debug_abbrev", ".debug_line"] {
                assert!(has_section(&path, section.as_bytes()), "{file} {section}");
            }
            for section in [
                ".debug_aranges",
                ".debug_gnu_pubtypes",
                ".debug_gnu_pubnames",
            ] {
                assert!(!has_section(&path, section.as_bytes()), "{file} {section}");
            }
        }
        if let Some(addr2line) = find_program("addr2line") {
            let (addr, _) = functions(&dir.join("out"))
                .into_iter()
                .find(|(_, name)| name == "add")
                .unwrap();
            let output = run_ok(&dir, &addr2line, &["-e", "out", &format!("0x{addr:x}")]);
            let line = String::from_utf8_lossy(&output.stdout);
            assert!(line.contains("a.c:") && !line.contains(":?"), "{line}");
        }
        qld(&dir, &[flag, "--gdb-index", "a.o", "b.o", "-o", "indexed"]);
        let index = read_gdb_index(&dir.join("indexed")).unwrap();
        assert!(index.names.contains_key("add"));
        qld(&dir, &["-S", flag, "a.o", "b.o", "-o", "stripped"]);
        assert!(!has_section(&dir.join("stripped"), b".debug_info"));
    }
}

#[test]
fn strip_non_line_rebuilds_units_and_preserves_source_lookup() {
    let Some((cc, cxx)) = compilers() else { return };
    let dir = scratch("strip-lines");
    let flag = "--strip-debug-non-line";
    for version in ["-gdwarf-4", "-gdwarf-5"] {
        compile(&dir, &cc, &cxx, &[version, "-O0", "-ffunction-sections"]);
        qld(&dir, &["a.o", "b.o", "-o", "full"]);
        let full = dir.join("full");
        let out = dir.join("out");
        for compression in ["none", "zlib"] {
            qld(
                &dir,
                &[
                    flag,
                    &format!("--compress-debug-sections={compression}"),
                    "a.o",
                    "b.o",
                    "-o",
                    "out",
                ],
            );
            for section in [".debug_info", ".debug_abbrev"] {
                let reduced = section_bytes(&out, section.as_bytes()).unwrap();
                assert!(reduced.len() < section_bytes(&full, section.as_bytes()).unwrap().len());
            }
            assert!(has_section(&out, b".debug_line"));
            for section in [
                ".debug_aranges",
                ".debug_loc",
                ".debug_loclists",
                ".debug_macro",
            ] {
                assert!(!has_section(&out, section.as_bytes()));
            }
            if let Some(readelf) = find_program("readelf") {
                let dump = run_ok(&dir, &readelf, &["-wi", "out"]);
                let text = String::from_utf8_lossy(&dump.stdout);
                assert_eq!(text.matches("DW_TAG_compile_unit").count(), 2, "{text}");
                for child in [
                    "DW_TAG_variable",
                    "DW_TAG_subprogram",
                    "DW_TAG_structure_type",
                ] {
                    assert!(!text.contains(child), "{text}");
                }
            }
            for tool in ["addr2line", "llvm-addr2line"] {
                let Some(program) = find_program(tool) else {
                    continue;
                };
                let symbols = functions(&out);
                for (name, file) in [("add", "a.c:"), ("_start", "b.cc:")] {
                    let (address, _) = symbols.iter().find(|(_, n)| n == name).unwrap();
                    let addr = format!("0x{address:x}");
                    let expected = run_ok(&dir, &program, &["-e", "full", &addr]);
                    let got = run_ok(&dir, &program, &["-e", "out", &addr]);
                    let line = String::from_utf8_lossy(&got.stdout);
                    assert!(
                        line.contains(file) && !line.contains(":?"),
                        "{tool} {version} {line}"
                    );
                    assert_eq!(got.stdout, expected.stdout, "{tool} {version} {name}");
                }
            }
        }
        qld(&dir, &[flag, "-S", "a.o", "b.o", "-o", "stripped"]);
        assert!(!has_section(&dir.join("stripped"), b".debug_info"));
    }
    for arg in ["-r", "--emit-relocs", "--gdb-index", "--debug-names"] {
        let failed = run(
            &dir,
            Path::new(env!("CARGO_BIN_EXE_qld")),
            &[flag, arg, "a.o", "b.o"],
        );
        assert!(!failed.status.success());
        let msg = String::from_utf8_lossy(&failed.stderr);
        assert!(msg.contains(flag) && msg.contains(arg), "{msg}");
    }
}

#[test]
fn gdb_index_lists_units_ranges_and_names() {
    let Some((cc, cxx)) = compilers() else { return };
    let dir = scratch("pubnames");
    compile(&dir, &cc, &cxx, &["-g", "-O1", "-ggnu-pubnames"]);
    let mut args = link_args(&["a.o", "b.o"]);
    args.extend(["-o", "out"]);
    qld(&dir, &args);
    let index = read_gdb_index(&dir.join("out")).expect("no .gdb_index");
    assert_eq!(index.version, 8);
    assert_eq!(index.units.len(), 2);
    assert_eq!(index.units[0].0, 0, "the first unit starts .debug_info");
    // `add` is in a.c's unit (0), `_start` in b.cc's (1).
    let functions = functions(&dir.join("out"));
    for (function, unit) in [("add", 0), ("_start", 1)] {
        let (address, _) = functions.iter().find(|(_, n)| n == function).unwrap();
        assert!(
            index
                .areas
                .iter()
                .any(|&(low, high, cu)| low <= *address && *address < high && cu == unit),
            "{function} not covered by unit {unit}: {:?}",
            index.areas
        );
    }
    // Kind in bits 28-30 (1 type, 2 variable, 3 function), static in bit 31.
    let kind = |name: &str| index.names.get(name).map(|v| v[0] >> 28);
    assert_eq!(kind("add"), Some(3));
    assert_eq!(kind("helper"), Some(3 | 8));
    assert_eq!(kind("global_var"), Some(2));
    assert!(index.names.contains_key("ns::inner::deep"));
    // The consumed input sections are gone.
    assert!(!has_section(&dir.join("out"), b".debug_gnu_pubnames"));
    assert!(!has_section(&dir.join("out"), b".debug_gnu_pubtypes"));
}

#[test]
fn gdb_index_matches_lld() {
    let Some((cc, cxx)) = compilers() else { return };
    let Some(lld) = &tools().lld else {
        skip("no lld");
        return;
    };
    for (name, flags) in [
        ("dwarf5", &["-g", "-O1", "-ggnu-pubnames"][..]),
        (
            "dwarf4-sections",
            &["-gdwarf-4", "-O2", "-ffunction-sections", "-ggnu-pubnames"][..],
        ),
        (
            "types",
            &["-g", "-O0", "-fdebug-types-section", "-ggnu-pubnames"][..],
        ),
    ] {
        let dir = scratch(&format!("lld-{name}"));
        compile(&dir, &cc, &cxx, flags);
        let mut ours = link_args(&["a.o", "b.o"]);
        ours.extend(["-o", "qld.out"]);
        qld(&dir, &ours);
        let mut theirs = link_args(&["a.o", "b.o"]);
        theirs.extend(["-o", "lld.out"]);
        run_ok(&dir, lld, &theirs);
        assert_eq!(
            canonical(&dir.join("qld.out")),
            canonical(&dir.join("lld.out")),
            "{name}"
        );
    }
}

#[test]
fn gdb_index_scans_dies_without_pubnames() {
    let Some((cc, cxx)) = compilers() else { return };
    let dir = scratch("scan");
    compile(&dir, &cc, &cxx, &["-g", "-O1"]);
    let mut args = link_args(&["a.o", "b.o"]);
    args.extend(["-o", "out"]);
    qld(&dir, &args);
    let index = read_gdb_index(&dir.join("out")).expect("no .gdb_index");
    for name in [
        "add",
        "global_var",
        "ns::Widget",
        "ns::inner::deep",
        "_start",
        "int",
    ] {
        assert!(
            index.names.contains_key(name),
            "{name} missing: {:?}",
            index.names.keys()
        );
    }
    // The names are those Clang would list with -ggnu-pubnames.
    if driver_is_clang(&cxx) && driver_is_clang(&cc) {
        let pub_dir = scratch("scan-pubnames");
        compile(&pub_dir, &cc, &cxx, &["-g", "-O1", "-ggnu-pubnames"]);
        let mut args = link_args(&["a.o", "b.o"]);
        args.extend(["-o", "out"]);
        qld(&pub_dir, &args);
        let mut with = read_gdb_index(&pub_dir.join("out")).unwrap();
        if static_outside_its_function(&pub_dir.join("b.o")) {
            // The DIEs do not say which function `calls` is in.
            let entry = with.names.remove("(anonymous namespace)::anon_fn::calls");
            let name = "(anonymous namespace)::calls".to_owned();
            with.names.insert(name, entry.unwrap());
        }
        assert_eq!(index.names, with.names);
    }
}

/// Whether the compiler put `anon_fn`'s static variable in a subprogram
/// DIE without a name, next to the function's own: Clang 18 to 20 do when
/// the function is only left inlined, though their pubnames still give the
/// variable's full name. Those are in DIE order, so the variable is then
/// before the function rather than after it.
fn static_outside_its_function(object: &Path) -> bool {
    let names = section_bytes(object, b".debug_gnu_pubnames").unwrap();
    let find = |name: &[u8]| names.windows(name.len()).position(|w| w == name).unwrap();
    find(b"(anonymous namespace)::anon_fn::calls\0") < find(b"(anonymous namespace)::anon_fn\0")
}

/// A subprogram with neither a name nor code, as Clang 18 to 20 write to
/// hold a static variable, is not listed; the variable is.
#[test]
fn gdb_index_skips_subprograms_that_only_hold_statics() {
    let Some((cc, _)) = compilers() else { return };
    let dir = scratch("scan-holder");
    let unit =
        asm_unit(".uleb128 6\n.uleb128 4, 8\n.asciz \"sv\"\n.uleb128 9\n.byte 3\n.quad 0\n.byte 0");
    assemble(&dir, &cc, "holder", &unit);
    qld(&dir, &["holder.o", "-e", "0", "--gdb-index", "-o", "out"]);
    let index = read_gdb_index(&dir.join("out")).expect("no .gdb_index");
    let names: Vec<&str> = index.names.keys().map(String::as_str).collect();
    assert_eq!(names, ["sv"]);
}

#[test]
fn gdb_index_is_deterministic_across_threads() {
    let Some((cc, cxx)) = compilers() else { return };
    let dir = scratch("threads");
    compile(&dir, &cc, &cxx, &["-g", "-O1"]);
    let mut first: Option<Vec<u8>> = None;
    for threads in ["1", "2"] {
        let out = format!("t{threads}.out");
        let threads = format!("--threads={threads}");
        let mut args = link_args(&["a.o", "b.o"]);
        args.extend([threads.as_str(), "-o", &out]);
        qld(&dir, &args);
        let bytes = fs::read(dir.join(&out)).unwrap();
        match &first {
            None => first = Some(bytes),
            Some(first) => assert!(*first == bytes, "output differs with {threads}"),
        }
    }
}

#[test]
fn gdb_loads_the_index() {
    let Some((cc, cxx)) = compilers() else { return };
    let Some(gdb) = find_program("gdb") else {
        skip("no gdb");
        return;
    };
    let dir = scratch("gdb");
    compile(&dir, &cc, &cxx, &["-g", "-O1"]);
    let mut args = link_args(&["a.o", "b.o"]);
    args.extend(["-o", "out"]);
    qld(&dir, &args);
    let output = run_ok(
        &dir,
        &gdb,
        &[
            "-nx",
            "-batch",
            "-ex",
            "maint print objfiles",
            "-ex",
            "info address ns::inner::deep",
            "out",
        ],
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains(".gdb_index: version 8"), "{text}");
    assert!(text.contains("is a function at address"), "{text}");
}

#[test]
fn gdb_index_rejects_relocatable_output() {
    let Some((cc, cxx)) = compilers() else { return };
    let dir = scratch("relocatable");
    compile(&dir, &cc, &cxx, &["-g"]);
    let output = run(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-r", "--gdb-index", "a.o", "-o", "out.o"],
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("-r and --gdb-index may not be used together")
    );
}

// ---------------------------------------------------------------------------
// --debug-names
// ---------------------------------------------------------------------------

/// Clang and clang++, which write `.debug_names` with `-gpubnames` (GCC
/// does not), or `None` after printing why.
fn clang() -> Option<(PathBuf, PathBuf)> {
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
    match (pick(&t.cc, "clang"), pick(&t.cxx, "clang++")) {
        (Some(cc), Some(cxx)) => Some((cc, cxx)),
        _ => {
            assert!(!tools_required(), "no x86-64 clang");
            skip("no x86-64 clang");
            None
        }
    }
}

/// One entry of a decoded name index: the abbreviation's tag and its
/// attributes (index, value), with `DW_IDX_parent` replaced by the
/// parent's name.
type NameEntry = (u64, Vec<(u64, String)>);

/// A decoded `.debug_names`: unit, local and foreign type unit counts, and
/// every name with its entries (sorted).
#[derive(Debug, PartialEq, Eq)]
struct NameIndex {
    units: usize,
    local_types: usize,
    foreign_types: usize,
    names: BTreeMap<String, Vec<NameEntry>>,
}

fn uleb(data: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = data[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

/// `.debug_names` is a DWARF section: it is in the output's byte order.
fn read_debug_names(path: &Path) -> Option<NameIndex> {
    let big = is_big_endian(path);
    let u32_at = |d: &[u8], at: usize| {
        let b: [u8; 4] = d[at..at + 4].try_into().unwrap();
        if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let u64_at = |d: &[u8], at: usize| {
        let b: [u8; 8] = d[at..at + 8].try_into().unwrap();
        if big {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        }
    };
    let u16_at = |d: &[u8], at: usize| {
        let b: [u8; 2] = d[at..at + 2].try_into().unwrap();
        if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    };
    let d = &section_bytes(path, b".debug_names")?[..];
    let strings = &section_bytes(path, b".debug_str").unwrap()[..];
    let length = u32_at(d, 0) as usize;
    assert_eq!(length + 4, d.len(), "one name index covers the section");
    let count = |i: usize| u32_at(d, 8 + i * 4) as usize;
    let (units, locals, foreigns, buckets, names, abbrev_size, augmentation) = (
        count(0),
        count(1),
        count(2),
        count(3),
        count(4),
        count(5),
        count(6),
    );
    let mut at = 36 + augmentation + units * 4 + locals * 4 + foreigns * 8 + buckets * 4;
    if buckets > 0 {
        at += names * 4;
    }
    let string_offsets = at;
    let entry_offsets = at + names * 4;
    let abbrevs_at = entry_offsets + names * 4;
    let pool = abbrevs_at + abbrev_size;
    let mut abbrevs: BTreeMap<u64, (u64, Vec<(u64, u64)>)> = BTreeMap::new();
    let mut a = abbrevs_at;
    loop {
        let code = uleb(d, &mut a);
        if code == 0 {
            break;
        }
        let tag = uleb(d, &mut a);
        let mut attrs = Vec::new();
        loop {
            let (idx, form) = (uleb(d, &mut a), uleb(d, &mut a));
            if idx == 0 && form == 0 {
                break;
            }
            attrs.push((idx, form));
        }
        abbrevs.insert(code, (tag, attrs));
    }
    let name_at = |i: usize| {
        let offset = u32_at(d, string_offsets + i * 4) as usize;
        let rest = &strings[offset..];
        String::from_utf8_lossy(&rest[..rest.iter().position(|&b| b == 0).unwrap()]).into_owned()
    };
    // Entry offset (in the pool) -> its values, for parents.
    let mut owner: BTreeMap<usize, Vec<(u64, u64)>> = BTreeMap::new();
    type RawEntries = Vec<(u64, Vec<(u64, u64)>)>;
    let mut raw: Vec<(String, RawEntries)> = Vec::new();
    for i in 0..names {
        let name = name_at(i);
        let mut e = pool + u32_at(d, entry_offsets + i * 4) as usize;
        let mut entries = Vec::new();
        loop {
            let start = e - pool;
            let code = uleb(d, &mut e);
            if code == 0 {
                break;
            }
            let (tag, attrs) = &abbrevs[&code];
            let mut values = Vec::new();
            for &(idx, form) in attrs {
                let value = match form {
                    0x19 => 1,
                    0x0b | 0x11 => u64::from(d[e]),
                    0x05 | 0x12 => u64::from(u16_at(d, e)),
                    0x06 | 0x13 => u64::from(u32_at(d, e)),
                    0x07 | 0x14 => u64_at(d, e),
                    other => panic!("form {other:#x}"),
                };
                e += match form {
                    0x19 => 0,
                    0x0b | 0x11 => 1,
                    0x05 | 0x12 => 2,
                    0x06 | 0x13 => 4,
                    _ => 8,
                };
                values.push((idx, value));
            }
            owner.insert(start, values.clone());
            entries.push((*tag, values));
        }
        raw.push((name, entries));
    }
    // A parent with two entries, by name and by linkage name, may be given
    // by either: show the first name of its DIE.
    let die = |values: &[(u64, u64)]| -> Vec<(u64, u64)> {
        let mut key: Vec<_> = values.iter().copied().filter(|v| v.0 != 4).collect();
        key.sort_unstable();
        key
    };
    let mut first_name: BTreeMap<Vec<(u64, u64)>, String> = BTreeMap::new();
    for (name, entries) in &raw {
        for (_, values) in entries {
            let first = first_name
                .entry(die(values))
                .or_insert_with(|| name.clone());
            if name < first {
                first.clone_from(name);
            }
        }
    }
    let mut index = NameIndex {
        units,
        local_types: locals,
        foreign_types: foreigns,
        names: BTreeMap::new(),
    };
    for (name, entries) in raw {
        let mut decoded: Vec<NameEntry> = entries
            .into_iter()
            .map(|(tag, values)| {
                let values = values
                    .into_iter()
                    .map(|(idx, value)| {
                        let shown = if idx == 4 && value != 1 {
                            let parent = owner.get(&(value as usize)).map(|v| die(v));
                            parent.map_or_else(String::new, |p| first_name[&p].clone())
                        } else {
                            value.to_string()
                        };
                        (idx, shown)
                    })
                    .collect();
                (tag, values)
            })
            .collect();
        decoded.sort();
        index.names.entry(name).or_default().extend(decoded);
    }
    Some(index)
}

#[test]
fn debug_names_merges_the_input_indexes() {
    let Some((cc, cxx)) = clang() else { return };
    let dir = scratch("debug-names");
    compile(&dir, &cc, &cxx, &["-g", "-gdwarf-5", "-gpubnames", "-O1"]);
    let args = ["a.o", "b.o", "-e", "_start", "--debug-names"];
    let mut ours = args.to_vec();
    ours.extend(["-o", "qld.out"]);
    qld(&dir, &ours);
    let index = read_debug_names(&dir.join("qld.out")).expect("no .debug_names");
    assert_eq!(index.units, 2);
    for name in ["add", "global_var", "deep", "Widget", "_start", "int"] {
        assert!(
            index.names.contains_key(name),
            "{name}: {:?}",
            index.names.keys()
        );
    }
    // `deep` has `inner` as its parent.
    let deep = &index.names["deep"];
    assert!(
        deep.iter()
            .any(|(_, values)| values.contains(&(4, "inner".to_string()))),
        "{deep:?}"
    );
    if let Some(lld) = &tools().lld {
        let mut theirs = args.to_vec();
        theirs.extend(["-o", "lld.out"]);
        run_ok(&dir, lld, &theirs);
        assert_eq!(Some(index), read_debug_names(&dir.join("lld.out")));
    }
    if let Some(dwarfdump) = find_program("llvm-dwarfdump") {
        let output = run(&dir, &dwarfdump, &["--verify", "--debug-names", "qld.out"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn debug_names_are_deterministic_across_threads() {
    let Some((cc, cxx)) = clang() else { return };
    let dir = scratch("debug-names-threads");
    compile(&dir, &cc, &cxx, &["-g", "-gdwarf-5", "-gpubnames", "-O1"]);
    let mut first: Option<Vec<u8>> = None;
    for threads in ["1", "2"] {
        let out = format!("t{threads}.out");
        let threads = format!("--threads={threads}");
        qld(
            &dir,
            &[
                "a.o",
                "b.o",
                "-e",
                "_start",
                "--debug-names",
                "--gdb-index",
                &threads,
                "-o",
                &out,
            ],
        );
        let bytes = fs::read(dir.join(&out)).unwrap();
        match &first {
            None => first = Some(bytes),
            Some(first) => assert!(*first == bytes, "output differs with {threads}"),
        }
    }
}

#[test]
fn debug_names_merges_type_units() {
    let Some((cc, cxx)) = clang() else { return };
    let dir = scratch("debug-names-types");
    compile(
        &dir,
        &cc,
        &cxx,
        &[
            "-g",
            "-gdwarf-5",
            "-gpubnames",
            "-fdebug-types-section",
            "-O1",
        ],
    );
    qld(
        &dir,
        &["a.o", "b.o", "-e", "_start", "--debug-names", "-o", "out"],
    );
    let index = read_debug_names(&dir.join("out")).expect("no .debug_names");
    assert_eq!(index.units, 2);
    assert!(index.local_types > 0, "{index:?}");
    // Every type unit index an entry names is in the merged list.
    for entries in index.names.values() {
        for (_, values) in entries {
            for (idx, value) in values {
                if *idx == 2 {
                    let unit: usize = value.parse().unwrap();
                    assert!(unit < index.local_types + index.foreign_types, "{values:?}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Big-endian output (s390x).
// ---------------------------------------------------------------------------

const BIG_ENDIAN_TRIPLE: &str = "s390x-linux-gnu";

/// A clang that can compile the test sources for big-endian s390x, with
/// its C++ driver and the target flags. The sources are freestanding, so
/// no cross sysroot is needed — only a clang with the SystemZ back end.
fn big_endian_compilers() -> Option<(PathBuf, PathBuf, Vec<String>)> {
    // Probed once: two tests want it, and they run in parallel, so each
    // call used to build in the same scratch directory and one could
    // delete the other's while it was being written.
    static PROBE: OnceLock<Option<(PathBuf, PathBuf, Vec<String>)>> = OnceLock::new();
    PROBE.get_or_init(probe_big_endian_compilers).clone()
}

fn probe_big_endian_compilers() -> Option<(PathBuf, PathBuf, Vec<String>)> {
    let t = tools();
    let pick = |configured: &Option<PathBuf>, name: &str| {
        configured
            .clone()
            .filter(|c| driver_is_clang(c))
            .or_else(|| find_program(name))
    };
    let (Some(cc), Some(cxx)) = (pick(&t.cc, "clang"), pick(&t.cxx, "clang++")) else {
        assert!(!tools_required(), "no clang for {BIG_ENDIAN_TRIPLE}");
        skip("no clang (needed for big-endian objects)");
        return None;
    };
    let flags = vec![format!("--target={BIG_ENDIAN_TRIPLE}")];
    let dir = scratch("s390x-probe");
    fs::write(dir.join("t.c"), "int t(void) { return 0; }\n").unwrap();
    let mut args: Vec<&str> = flags.iter().map(String::as_str).collect();
    args.extend(["-c", "t.c", "-o", "t.o"]);
    if !run(&dir, &cc, &args).status.success() {
        assert!(!tools_required(), "clang cannot build {BIG_ENDIAN_TRIPLE}");
        skip(format!("{} cannot build {BIG_ENDIAN_TRIPLE}", cc.display()));
        return None;
    }
    Some((cc, cxx, flags))
}

/// Compiles the sources for s390x into `a.o` and `b.o`.
fn compile_big_endian(dir: &Path, cc: &Path, cxx: &Path, target: &[String], flags: &[&str]) {
    fs::write(dir.join("a.c"), C_SOURCE).unwrap();
    fs::write(dir.join("b.cc"), CXX_SOURCE).unwrap();
    let target: Vec<&str> = target.iter().map(String::as_str).collect();
    let mut args: Vec<&str> = target.clone();
    args.extend(["-c", "a.c", "-o", "a.o"]);
    args.extend_from_slice(flags);
    run_ok(dir, cc, &args);
    let mut args: Vec<&str> = target;
    args.extend([
        "-c",
        "b.cc",
        "-o",
        "b.o",
        "-fno-exceptions",
        "-fno-rtti",
        "-fno-asynchronous-unwind-tables",
    ]);
    args.extend_from_slice(flags);
    run_ok(dir, cxx, &args);
}

/// `.gdb_index` stays little-endian on a big-endian target, and holds the
/// same units, ranges and names as lld's.
#[test]
fn gdb_index_matches_lld_on_big_endian() {
    let Some((cc, cxx, target)) = big_endian_compilers() else {
        return;
    };
    let Some(lld) = &tools().lld else {
        skip("no lld");
        return;
    };
    let dir = scratch("s390x-gdb-index");
    compile_big_endian(&dir, &cc, &cxx, &target, &["-g", "-O1", "-ggnu-pubnames"]);
    let args = [
        "-m",
        "elf64_s390",
        "a.o",
        "b.o",
        "-e",
        "_start",
        "--gdb-index",
    ];
    let mut ours = args.to_vec();
    ours.extend(["-o", "qld.out"]);
    qld(&dir, &ours);
    let mut theirs = args.to_vec();
    theirs.extend(["-o", "lld.out"]);
    run_ok(&dir, lld, &theirs);
    assert!(is_big_endian(&dir.join("qld.out")));
    let index = read_gdb_index(&dir.join("qld.out")).expect("no .gdb_index");
    assert_eq!(index.version, 8);
    assert_eq!(index.units.len(), 2);
    assert!(index.names.contains_key("ns::inner::deep"), "{index:?}");
    assert_eq!(
        canonical(&dir.join("qld.out")),
        canonical(&dir.join("lld.out"))
    );
}

/// `.debug_names` follows the output's byte order, and holds the same
/// index as lld's.
#[test]
fn debug_names_matches_lld_on_big_endian() {
    let Some((cc, cxx, target)) = big_endian_compilers() else {
        return;
    };
    let Some(lld) = &tools().lld else {
        skip("no lld");
        return;
    };
    let dir = scratch("s390x-debug-names");
    compile_big_endian(
        &dir,
        &cc,
        &cxx,
        &target,
        &["-g", "-gdwarf-5", "-gpubnames", "-O1"],
    );
    let args = [
        "-m",
        "elf64_s390",
        "a.o",
        "b.o",
        "-e",
        "_start",
        "--debug-names",
    ];
    let mut ours = args.to_vec();
    ours.extend(["-o", "qld.out"]);
    qld(&dir, &ours);
    let mut theirs = args.to_vec();
    theirs.extend(["-o", "lld.out"]);
    run_ok(&dir, lld, &theirs);
    let index = read_debug_names(&dir.join("qld.out")).expect("no .debug_names");
    assert_eq!(index.units, 2);
    for name in ["add", "global_var", "deep", "Widget", "_start", "int"] {
        assert!(
            index.names.contains_key(name),
            "{name}: {:?}",
            index.names.keys()
        );
    }
    // The section really is big-endian: its first word is the length.
    let bytes = section_bytes(&dir.join("qld.out"), b".debug_names").unwrap();
    assert_eq!(
        u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize + 4,
        bytes.len()
    );
    assert_eq!(Some(index), read_debug_names(&dir.join("lld.out")));
    if let Some(dwarfdump) = find_program("llvm-dwarfdump") {
        let output = run(&dir, &dwarfdump, &["--verify", "--debug-names", "qld.out"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn debug_names_are_compressed_with_debug_sections() {
    let Some((cc, cxx)) = clang() else { return };
    let dir = scratch("debug-names-compressed");
    compile(&dir, &cc, &cxx, &["-g", "-gdwarf-5", "-gpubnames", "-O1"]);
    let base = ["a.o", "b.o", "-e", "_start", "--debug-names"];
    let mut plain = base.to_vec();
    plain.extend(["-o", "plain.out"]);
    qld(&dir, &plain);
    let mut compressed = base.to_vec();
    compressed.extend(["--compress-debug-sections=zlib", "-o", "z.out"]);
    qld(&dir, &compressed);
    let data = fs::read(dir.join("z.out")).unwrap();
    let elf = ElfFile::<Elf64Le>::parse(&data, Source::new(Path::new("z.out"))).unwrap();
    let (_, header) = elf.section_by_name(b".debug_names").unwrap();
    assert_ne!(header.sh_flags & 0x800, 0, "SHF_COMPRESSED");
    if let Some(dwarfdump) = find_program("llvm-dwarfdump") {
        let dump = |file: &str| {
            let text = run_ok(&dir, &dwarfdump, &["--debug-names", file]).stdout;
            String::from_utf8_lossy(&text)
                .lines()
                .skip(1)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(dump("plain.out"), dump("z.out"));
    }
}

// ---------------------------------------------------------------------------
// `.debug_names` built from DIEs
// ---------------------------------------------------------------------------

/// C++ that has every kind of entry: scopes, templates, static members,
/// function statics, a thread-local, a label, inlined calls, aliases,
/// constants, and names short enough for GCC to write into the DIE.
const NAMES_CXX: &str = r#"
struct Shared { int a; enum Kind { K1, K2 } k; static int st; int method(int x) const; };
int Shared::method(int x) const { return a + x; }
int Shared::st = 4;
inline int inl(int v) { static int counter; counter += v; return counter; }
static inline __attribute__((always_inline)) int always(int v) { int two = v * 2; return two + 1; }
template <class T> __attribute__((noinline)) T tw(T a) { return a + a; }
thread_local int tls = 3;
namespace ns {
  namespace { int hid; struct H { int z; }; H hh; }
  inline namespace v1 { int f(int i) { hh.z += i; return i * ++hid + hh.z; } }
  enum class M { On, Off };
  M m;
}
namespace alias = ns;
struct S {
  static int s;
  struct In { int q; } in;
  int me() { static int fs; return ++fs; }
  struct Fwd;
};
int S::s;
struct S::Fwd { int t; };
S::Fwd fw;
static const int cst = 77;
int arr[3];
int g;
extern "C" int c_function(int);
extern "C" void _start() {
  typedef int loc_t;
  enum L { AA, BB };
  S x;
  Shared sh;
  sh.a = g;
  sh.k = Shared::K1;
  loc_t q = alias::f(3);
again:
  volatile int sink = tw(2) + (int)tw(1.5) + tls + x.me() + S::s + AA + q + cst + (int)ns::m
    + sh.method(3) + inl(4) + always(g) + arr[1] + c_function(2) + fw.t;
  if (sink) goto again;
}
"#;

const NAMES_C: &str = r"
struct shr { int i; };
struct shr gs;
static int sx;
union u { int a; } uu;
static inline __attribute__((always_inline)) int helper(int q) { static int cc; cc += q; return cc; }
int c_function(int a) {
  int j = a;
  if (a > 3) goto out;
  j += helper(a) + gs.i + sx + uu.a;
out:
  return j;
}
";

/// Compiles the two sources with `flags` into `PREFIX.1.o` (C++) and
/// `PREFIX.2.o` (C), and returns those names.
fn compile_names(
    dir: &Path,
    (cc, cxx): &(PathBuf, PathBuf),
    prefix: &str,
    flags: &[&str],
) -> [String; 2] {
    fs::write(dir.join("names.cc"), NAMES_CXX).unwrap();
    fs::write(dir.join("names.c"), NAMES_C).unwrap();
    let objects = [format!("{prefix}.1.o"), format!("{prefix}.2.o")];
    let common = ["-ffreestanding", "-fno-stack-protector", "-fno-pic"];
    for (compiler, source, object, extra) in [
        (
            cxx,
            "names.cc",
            &objects[0],
            &[
                "-std=c++17",
                "-fno-exceptions",
                "-fno-rtti",
                "-fno-threadsafe-statics",
                "-fno-asynchronous-unwind-tables",
            ][..],
        ),
        (cc, "names.c", &objects[1], &[]),
    ] {
        let mut args = vec!["-c", source, "-o", object];
        args.extend(common);
        args.extend_from_slice(extra);
        args.extend_from_slice(flags);
        run_ok(dir, compiler, &args);
    }
    objects
}

/// Links `objects` with `--debug-names` and `extra`; returns the index and
/// what qld wrote to standard error.
fn link_names(dir: &Path, objects: &[&str], extra: &[&str], out: &str) -> (NameIndex, String) {
    let mut args = objects.to_vec();
    args.extend(["-e", "_start", "--debug-names", "-o", out]);
    args.extend_from_slice(extra);
    let output = qld(dir, &args);
    let index = read_debug_names(&dir.join(out)).expect("no .debug_names");
    (index, String::from_utf8_lossy(&output.stderr).into_owned())
}

/// `llvm-dwarfdump --verify` finds no error in `file`, if it is installed.
fn verify_names(dir: &Path, file: &str) {
    if let Some(dwarfdump) = find_program("llvm-dwarfdump") {
        let output = run(dir, &dwarfdump, &["--verify", "--debug-names", file]);
        assert!(
            output.status.success(),
            "{file}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// [`verify_names`] for optimized DWARF 4, where compilers describe calls
/// with `DW_TAG_GNU_call_site`. The verifier wants an entry for each, also
/// in Clang's own indexes; the standard asks for none (nor does the
/// verifier for DWARF 5's `DW_TAG_call_site`). Every other complaint about
/// the index counts.
fn verify_names_but_call_sites(dir: &Path, file: &str) {
    if let Some(dwarfdump) = find_program("llvm-dwarfdump") {
        let output = run(dir, &dwarfdump, &["--verify", "--debug-names", file]);
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&text);
        let errors: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("Name Index @") && l.contains("error"))
            .filter(|l| !l.contains("(DW_TAG_GNU_call_site)"))
            .collect();
        assert!(errors.is_empty(), "{file}: {errors:#?}");
        assert!(text.contains("Verifying .debug_names"), "{file}: {text}");
    }
}

/// Whether `clang` indexes type units correctly: Clang 18 lists the
/// declarations that stand for them in the compilation unit as well.
fn indexes_type_units(clang: &Path) -> bool {
    let output = run_ok(Path::new("."), clang, &["--version"]);
    let text = String::from_utf8_lossy(&output.stdout);
    let major = text
        .split_once("clang version ")
        .and_then(|(_, rest)| rest.split('.').next()?.parse::<u32>().ok());
    major.is_some_and(|major| major >= 19)
}

fn assert_same_names(ours: &NameIndex, theirs: &NameIndex, what: &str) {
    for (name, entries) in &theirs.names {
        assert_eq!(ours.names.get(name), Some(entries), "{what}: {name}");
    }
    for name in ours.names.keys() {
        assert!(theirs.names.contains_key(name), "{what}: extra {name}");
    }
    assert_eq!(ours, theirs, "{what}");
}

/// The entries built from DIEs are those Clang writes for the same source
/// with `-gpubnames`, with the same DIEs, units and parents.
#[test]
fn debug_names_from_dies_match_clang() {
    let Some(compilers) = clang() else { return };
    let dir = scratch("debug-names-dies-clang");
    for (level, types) in [
        ("-O0", None),
        ("-O2", None),
        ("-O1", Some("-fdebug-types-section")),
    ] {
        if types.is_some() && !indexes_type_units(&compilers.0) {
            skip("Clang before 19 does not index type units correctly");
            continue;
        }
        let what = format!("clang{level}{}", types.unwrap_or_default());
        let mut flags = vec!["-g", "-gdwarf-5", level];
        flags.extend(types);
        let plain = compile_names(&dir, &compilers, &format!("{what}-plain"), &flags);
        assert!(!has_section(&dir.join(&plain[0]), b".debug_names"));
        flags.push("-gpubnames");
        let indexed = compile_names(&dir, &compilers, &format!("{what}-indexed"), &flags);
        assert!(has_section(&dir.join(&indexed[0]), b".debug_names"));

        let link = |objects: [&str; 2], out: &str| {
            let out = format!("{what}-{out}.out");
            let (index, stderr) = link_names(&dir, &objects, &[], &out);
            assert_eq!(stderr, "", "{out}");
            verify_names(&dir, &out);
            index
        };
        let theirs = link([&indexed[0], &indexed[1]], "indexed");
        let built = link([&plain[0], &plain[1]], "built");
        assert_same_names(&built, &theirs, &what);
        // One object with an index and one without: one table for both.
        let first = link([&indexed[0], &plain[1]], "first");
        assert_same_names(&first, &theirs, &what);
        let second = link([&plain[0], &indexed[1]], "second");
        assert_same_names(&second, &theirs, &what);
        // One object with an index for half of its units.
        let half = format!("{what}-half.o");
        qld(&dir, &["-r", &indexed[0], &plain[1], "-o", &half]);
        let (half, stderr) = link_names(&dir, &[&half], &[], "half.out");
        assert_eq!(stderr, "");
        verify_names(&dir, "half.out");
        assert_same_names(&half, &theirs, &what);
    }
}

/// The host compiler's objects (GCC writes no index): what must be in the
/// table, in DWARF 4 and 5, with and without optimization.
#[test]
fn debug_names_index_the_host_compilers_objects() {
    let Some(compilers) = compilers() else { return };
    let dir = scratch("debug-names-dies-host");
    for flags in [
        ["-gdwarf-4", "-O0"],
        ["-gdwarf-4", "-O2"],
        ["-gdwarf-5", "-O0"],
        ["-gdwarf-5", "-O2"],
    ] {
        let prefix = format!("host{}", flags.concat());
        let objects = compile_names(&dir, &compilers, &prefix, &["-g", flags[0], flags[1]]);
        let out = format!("{prefix}.out");
        let (index, stderr) = link_names(&dir, &[&objects[0], &objects[1]], &[], &out);
        assert_eq!(stderr, "", "{prefix}");
        assert_eq!((index.units, index.local_types), (2, 0));
        if flags == ["-gdwarf-4", "-O2"] {
            verify_names_but_call_sites(&dir, &out);
        } else {
            verify_names(&dir, &out);
        }
        let tags = |name: &str| -> Vec<u64> {
            index
                .names
                .get(name)
                .unwrap_or_else(|| panic!("{prefix}: no {name}: {:?}", index.names.keys()))
                .iter()
                .map(|e| e.0)
                .collect()
        };
        // Subprograms by name and linkage name, one of them a member
        // whose name is on its declaration.
        for name in [
            "_start",
            "c_function",
            "f",
            "_ZN2ns2v11fEi",
            "method",
            "_ZNK6Shared6methodEi",
        ] {
            assert!(tags(name).contains(&0x2e), "{prefix}: {name}");
        }
        // Variables: globals, a static member, function statics, TLS.
        for name in ["g", "arr", "hid", "hh", "st", "s", "fs", "cc", "tls", "gs"] {
            assert!(tags(name).contains(&0x34), "{prefix}: {name}");
        }
        for (name, tag) in [
            ("int", 0x24),
            ("S", 0x13),
            ("In", 0x13),
            ("Fwd", 0x13),
            ("Kind", 0x04),
            ("loc_t", 0x16),
            ("u", 0x17),
            ("ns", 0x39),
            ("v1", 0x39),
            ("(anonymous namespace)", 0x39),
            ("again", 0x0a),
            ("helper", 0x1d),
        ] {
            assert!(
                tags(name).contains(&tag),
                "{prefix}: {name}: {:?}",
                tags(name)
            );
        }
        // Not locals, members, parameters or enumerators.
        for name in ["x", "sh", "z", "two", "K2", "AA", "BB", "On"] {
            assert!(!index.names.contains_key(name), "{prefix}: {name}");
        }
        // The parent of an entry is its parent DIE's entry.
        assert!(
            index.names["In"]
                .iter()
                .any(|(_, v)| v.contains(&(4, "S".into()))),
            "{prefix}: {:?}",
            index.names["In"]
        );
    }
}

/// The table and the strings it adds to `.debug_str` do not depend on the
/// thread count, and work with compressed debug sections, a linker script
/// and a separate debug file.
#[test]
fn debug_names_from_dies_in_every_output() {
    let Some(compilers) = compilers() else { return };
    let dir = scratch("debug-names-dies-outputs");
    let objects = compile_names(&dir, &compilers, "o", &["-g", "-O1"]);
    let objects = [&objects[0][..], &objects[1][..]];
    let (plain, _) = link_names(&dir, &objects, &["--threads=1"], "plain.out");
    // As `llvm-dwarfdump` shows it, compressed or not.
    let dump = |file: &str| -> Option<Vec<String>> {
        let dwarfdump = find_program("llvm-dwarfdump")?;
        let text = run_ok(&dir, &dwarfdump, &["--debug-names", file]).stdout;
        let text = String::from_utf8_lossy(&text);
        Some(text.lines().skip(1).map(str::to_owned).collect())
    };
    for threads in ["2", "7"] {
        let out = format!("t{threads}.out");
        link_names(&dir, &objects, &[&format!("--threads={threads}")], &out);
        assert!(
            fs::read(dir.join("plain.out")).unwrap() == fs::read(dir.join(&out)).unwrap(),
            "output differs with {threads} threads"
        );
    }
    for format in ["zlib", "zstd"] {
        let out = format!("{format}.out");
        let option = format!("--compress-debug-sections={format}");
        let mut args = objects.to_vec();
        args.extend(["-e", "_start", "--debug-names", &option, "-o", &out]);
        qld(&dir, &args);
        assert_eq!(dump("plain.out"), dump(&out), "{format}");
        verify_names(&dir, &out);
    }
    fs::write(
        dir.join("script.ld"),
        "SECTIONS { . = 0x10000; .text : { *(.text*) } .data : { *(.data*) *(.tdata*) *(.bss*) } \
         .debug_str 0 : { *(.debug_str) } }",
    )
    .unwrap();
    let (scripted, _) = link_names(&dir, &objects, &["-T", "script.ld"], "script.out");
    assert_eq!(plain, scripted);
    check_separate_debug_file(&dir, &objects, &plain);
}

fn check_separate_debug_file(dir: &Path, objects: &[&str], plain: &NameIndex) {
    let mut args = objects.to_vec();
    args.extend(["-e", "_start", "--debug-names", "-o", "main.out"]);
    args.push("--separate-debug-file=main.dbg");
    qld(dir, &args);
    assert!(!has_section(&dir.join("main.out"), b".debug_str"));
    assert!(!has_section(&dir.join("main.out"), b".debug_names"));
    assert_eq!(
        Some(plain),
        read_debug_names(&dir.join("main.dbg")).as_ref()
    );
}

/// GDB only uses name indexes it wrote itself; it says that it ignores
/// this one, as it does Clang's, and nothing else.
#[test]
fn gdb_accepts_debug_names_from_dies() {
    let Some(compilers) = compilers() else { return };
    let Some(gdb) = find_program("gdb") else {
        skip("gdb is not installed");
        return;
    };
    let dir = scratch("debug-names-dies-gdb");
    let objects = compile_names(&dir, &compilers, "g", &["-g", "-O0"]);
    link_names(&dir, &[&objects[0], &objects[1]], &[], "g.out");
    let output = run_ok(
        &dir,
        &gdb,
        &[
            "-nx",
            "-batch",
            "-ex",
            "info line c_function",
            "-ex",
            "set language c++",
            "-ex",
            "ptype S::Fwd",
            "g.out",
        ],
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("names.c"), "{text}");
    assert!(text.contains("int t;"), "{text}");
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        assert!(
            line.trim().is_empty() || line.contains(".debug_names not created by gdb"),
            "{line}"
        );
    }
}

/// Two objects with the same type units: the entries refer to the copy
/// that was kept, whichever object has an index.
#[test]
fn debug_names_from_dies_follow_type_unit_groups() {
    let Some(compilers) = clang() else { return };
    let dir = scratch("debug-names-dies-groups");
    let (_, cxx) = &compilers;
    // The second object has a type unit of its own before its copy of the
    // common one.
    let source = "#ifdef OWN\nstruct Own { char own; } own;\n#endif\n\
                  struct Common { int field; }; extern \"C\" Common FN(Common c) { return c; }\n";
    fs::write(dir.join("group.cc"), source).unwrap();
    for (object, function, extra) in [
        ("i1.o", "-DFN=one", Some("-gpubnames")),
        ("i2.o", "-DFN=_start -DOWN", Some("-gpubnames")),
        ("p1.o", "-DFN=one", None),
        ("p2.o", "-DFN=_start -DOWN", None),
    ] {
        let mut args = vec!["-c", "group.cc", "-o", object];
        args.extend(function.split(' '));
        args.extend(["-g", "-gdwarf-5", "-fdebug-types-section"]);
        args.push("-fno-stack-protector");
        args.extend(extra);
        run_ok(&dir, cxx, &args);
    }
    let pairs = [
        ["p1.o", "p2.o"],
        ["i1.o", "i2.o"],
        ["i1.o", "p2.o"],
        ["p1.o", "i2.o"],
    ];
    let count = if indexes_type_units(cxx) { 4 } else { 1 };
    for [first, second] in pairs.into_iter().take(count) {
        for (pair, order) in [([first, second], "a"), ([second, first], "b")] {
            let out = format!("{}{}{order}.out", &first[..2], &second[..2]);
            let (index, stderr) = link_names(&dir, &pair, &[], &out);
            assert_eq!(stderr, "", "{out}");
            assert_eq!((index.units, index.local_types), (2, 2), "{out}");
            for name in ["Common", "Own"] {
                let entries = &index.names[name];
                assert_eq!(entries.len(), 1, "{out}: {name}: {entries:?}");
                assert_eq!(entries[0].0, 0x13, "{out}: {name}");
            }
            verify_names(&dir, &out);
        }
    }
}

/// Skeletons of split DWARF have their DIEs elsewhere: they are left out
/// without a warning, and so is a table with nothing else in it.
#[test]
fn debug_names_skip_split_dwarf_skeletons() {
    let Some(compilers) = compilers() else { return };
    let dir = scratch("debug-names-dies-split");
    for version in ["-gdwarf-4", "-gdwarf-5"] {
        let flags = ["-g", version, "-O1", "-gsplit-dwarf"];
        let split = compile_names(&dir, &compilers, "split", &flags);
        let plain = compile_names(&dir, &compilers, "plain", &["-g", version, "-O1"]);
        let output = qld(
            &dir,
            &[
                &split[0],
                &split[1],
                "-e",
                "_start",
                "--debug-names",
                "-o",
                "s.out",
            ],
        );
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        assert!(!has_section(&dir.join("s.out"), b".debug_names"));
        let (index, stderr) = link_names(&dir, &[&split[0], &plain[1]], &[], "mixed.out");
        assert_eq!(stderr, "");
        assert_eq!(index.units, 1);
        assert!(index.names.contains_key("c_function"));
        assert!(!index.names.contains_key("_start"));
    }
}

/// A unit in assembly: a DWARF 5 header, a compilation unit DIE without
/// attributes, and `dies`. Its abbreviations are [`ASM_ABBREVS`].
fn asm_unit(dies: &str) -> String {
    format!(
        ".section .debug_info,\"\",@progbits\n.Lunit:\n\
         .long .Lend - .Lstart\n.Lstart:\n.short 5\n.byte 1, 8\n.long .debug_abbrev\n\
         .uleb128 1\n{dies}\n.byte 0\n.Lend:\n{ASM_ABBREVS}"
    )
}

/// 1: compile unit; 2: abstract subprogram with an inline name; 3:
/// subprogram with `DW_AT_abstract_origin` (`ref_addr`) and an address; 4:
/// variable with `DW_FORM_string` name through `DW_FORM_indirect` and a
/// location; 5: base type with a `DW_FORM_strp` name; 6: subprogram with
/// children and no attributes.
const ASM_ABBREVS: &str = "
.section .debug_abbrev,\"\",@progbits
.uleb128 1, 0x11
.byte 1, 0, 0
.uleb128 2, 0x2e
.byte 0
.uleb128 0x03, 0x08, 0x6e, 0x08, 0, 0
.uleb128 3, 0x2e
.byte 0
.uleb128 0x31, 0x10, 0x11, 0x01, 0, 0
.uleb128 4, 0x34
.byte 0
.uleb128 0x03, 0x16, 0x02, 0x18, 0, 0
.uleb128 5, 0x24
.byte 0
.uleb128 0x03, 0x0e, 0, 0
.uleb128 6, 0x2e
.byte 1
.uleb128 0, 0
.byte 0
";

fn assemble(dir: &Path, cc: &Path, name: &str, source: &str) {
    fs::write(dir.join(format!("{name}.s")), source).unwrap();
    let (input, output) = (format!("{name}.s"), format!("{name}.o"));
    run_ok(dir, cc, &["-c", &input, "-o", &output]);
}

/// Link-time optimization leaves a function's name in another object's
/// debug information, behind a `DW_FORM_ref_addr` to a global symbol. No
/// input has a `.debug_str` here, so the names get one.
#[test]
fn debug_names_follow_references_to_other_objects() {
    let Some((cc, _)) = compilers() else { return };
    let dir = scratch("debug-names-dies-refs");
    let early = asm_unit(
        ".globl die\ndie:\n.uleb128 2\n.asciz \"far\"\n.asciz \"_Z3farv\"\n\
         .uleb128 4, 8\n.asciz \"sv\"\n.uleb128 9\n.byte 3\n.quad 0",
    );
    assemble(&dir, &cc, "early", &early);
    let late = asm_unit(".uleb128 3\n.long die\n.quad _start");
    assemble(
        &dir,
        &cc,
        "late",
        &format!(".text\n.globl _start\n_start: ret\n{late}"),
    );
    for objects in [["late.o", "early.o"], ["early.o", "late.o"]] {
        let (index, stderr) = link_names(&dir, &objects, &[], "out");
        assert_eq!(stderr, "");
        let names: Vec<&str> = index.names.keys().map(String::as_str).collect();
        assert_eq!(names, ["_Z3farv", "far", "sv"]);
        assert_eq!(index.names["far"][0].0, 0x2e);
        assert_eq!(index.units, 2);
    }
    // The section made for the strings keeps its place when others are
    // compressed.
    qld(
        &dir,
        &[
            "early.o",
            "late.o",
            "-e",
            "_start",
            "--debug-names",
            "--compress-debug-sections=zlib",
            "-o",
            "z.out",
        ],
    );
    assert_eq!(
        section_bytes(&dir.join("z.out"), b".debug_str"),
        section_bytes(&dir.join("out"), b".debug_str")
    );
}

/// An object with several `.debug_info` sections outside groups, and one
/// of each other debug section, has all its units in both indexes. A
/// problem in one of them does not hide the others.
#[test]
fn indexes_read_every_debug_info_section() {
    let Some((cc, _)) = compilers() else { return };
    let dir = scratch("several-infos");
    let unit = |id: u32, name: &str| {
        asm_unit(&format!(
            ".uleb128 4, 8\n.asciz \"{name}\"\n.uleb128 9\n.byte 3\n.quad 0"
        ))
        .replace(
            ".debug_info,\"\",@progbits",
            &format!(".debug_info,\"\",@progbits,unique,{id}"),
        )
        .replace(".L", &format!(".L{id}_"))
    };
    let good = [unit(1, "one"), unit(2, "two"), unit(3, "three")].concat();
    assemble(&dir, &cc, "several", &good);
    let bad = [
        unit(1, "one"),
        unit(2, "two").replace(".uleb128 4, 8", ".uleb128 99"),
        unit(3, "three"),
    ]
    .concat();
    assemble(&dir, &cc, "bad", &bad);
    for (object, expected, units) in [
        ("several.o", &["one", "three", "two"][..], 3),
        ("bad.o", &["one", "three"][..], 2),
    ] {
        let output = qld(&dir, &[object, "-e", "0", "--gdb-index", "-o", "g.out"]);
        let index = read_gdb_index(&dir.join("g.out")).expect("no .gdb_index");
        let gdb_err = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(index.names.keys().collect::<Vec<_>>(), expected, "{object}");
        assert_eq!(index.units.len(), 3, "{object}");
        let info = section_bytes(&dir.join("g.out"), b".debug_info").unwrap();
        let mut end = 0;
        for &(offset, size) in &index.units {
            assert_eq!(offset, end, "{object}");
            assert_eq!(u64::from(u32_at(&info, offset as usize)) + 4, size);
            end = offset + size;
        }
        assert_eq!(end, info.len() as u64, "{object}");
        for (name, unit) in [("one", 0), ("three", 2)] {
            assert_eq!(index.names[name][0] & 0xff_ffff, unit, "{object}: {name}");
        }
        let (index, names_err) = link_names(&dir, &[object], &["-e", "0"], "n.out");
        assert_eq!(index.names.keys().collect::<Vec<_>>(), expected, "{object}");
        assert_eq!(index.units, units, "{object}");
        for stderr in [gdb_err, names_err] {
            assert_eq!(stderr.contains("malformed DWARF"), units == 2, "{stderr}");
        }
    }
}

/// `ld.lld -r --unique` keeps the debug sections of its inputs apart, all
/// of them. Linking its output gives the indexes the inputs give.
#[test]
fn indexes_match_after_a_relocatable_link_that_keeps_sections_apart() {
    let Some(compilers) = compilers() else { return };
    let Some(lld) = &tools().lld else {
        skip("no lld");
        return;
    };
    let mut sets = vec![("host", compilers.clone())];
    if !driver_is_clang(&compilers.0)
        && let Some(clang) = clang()
    {
        sets.push(("clang", clang));
    }
    for (set, compilers) in sets {
        for (name, first, second) in [
            ("dwarf4", &["-gdwarf-4", "-O2"][..], &[][..]),
            ("dwarf5", &["-gdwarf-5", "-O1", "-ffunction-sections"], &[]),
            ("pubnames", &["-gdwarf-5", "-O1"], &["-ggnu-pubnames"]),
            ("types", &["-gdwarf-5", "-fdebug-types-section"], &[]),
        ] {
            let dir = scratch(&format!("unique-{set}-{name}"));
            let flags = |extra: &[&'static str]| [&["-g"], first, extra].concat();
            let plain = compile_names(&dir, &compilers, "plain", &flags(&[]));
            let other = compile_names(&dir, &compilers, "other", &flags(second));
            for (case, objects) in [
                ("both", [&other[0], &other[1]]),
                ("first", [&other[0], &plain[1]]),
                ("second", [&plain[0], &other[1]]),
            ] {
                let what = format!("{set} {name} {case}");
                let args = ["-r", "--unique", objects[0], objects[1], "-o", "all.o"];
                run_ok(&dir, lld, &args);
                let infos = section_list(&dir.join("all.o"));
                let infos = infos.iter().filter(|s| s.0 == ".debug_info");
                assert!(infos.count() >= 2, "{what}: --unique merged .debug_info");

                let link = |objects: &[&str], out: &str| {
                    let mut args = link_args(objects);
                    args.extend(["-o", out]);
                    let stderr = qld(&dir, &args).stderr;
                    assert_eq!(String::from_utf8_lossy(&stderr), "", "{what}");
                    canonical(&dir.join(out))
                };
                let direct = link(&[objects[0], objects[1]], "g1.out");
                assert_eq!(direct.2, 2, "{what}");
                assert_eq!(link(&["all.o"], "g2.out"), direct, "{what}");

                let (direct, _) = link_names(&dir, &[objects[0], objects[1]], &[], "n1.out");
                let (all, stderr) = link_names(&dir, &["all.o"], &[], "n2.out");
                assert_eq!(stderr, "", "{what}");
                assert_same_names(&all, &direct, &what);
            }
        }
    }
}

/// Type units whose group was removed are in `.debug_info` sections outside
/// groups: they give the names they give in a group.
#[test]
fn indexes_read_type_units_without_groups() {
    let Some(compilers) = compilers() else { return };
    let Some(objcopy) = find_program("objcopy") else {
        skip("no objcopy");
        return;
    };
    let dir = scratch("ungrouped-types");
    let flags = ["-g", "-gdwarf-5", "-fdebug-types-section"];
    let objects = compile_names(&dir, &compilers, "g", &flags);
    // One object only: without groups, common units are not shared.
    run_ok(&dir, &objcopy, &["-R", ".group", &objects[0], "u.1.o"]);
    let sections = section_list(&dir.join("u.1.o"));
    assert!(sections.iter().filter(|s| s.0 == ".debug_info").count() > 1);
    let gdb = |first: &str, out: &str| {
        let mut args = link_args(&[first, &objects[1]]);
        args.extend(["-o", out]);
        assert_eq!(String::from_utf8_lossy(&qld(&dir, &args).stderr), "");
        canonical(&dir.join(out))
    };
    assert_eq!(gdb("u.1.o", "u.out"), gdb(&objects[0], "g.out"));
    let (grouped, _) = link_names(&dir, &[&objects[0], &objects[1]], &[], "gn.out");
    let (ungrouped, stderr) = link_names(&dir, &["u.1.o", &objects[1]], &[], "un.out");
    assert_eq!(stderr, "");
    assert!(grouped.local_types > 0);
    assert_same_names(&ungrouped, &grouped, "ungrouped");
}

/// A unit that cannot be read is reported and left out; the others stay.
#[test]
fn debug_names_leave_malformed_units_out() {
    let Some(compilers) = compilers() else { return };
    let dir = scratch("debug-names-dies-bad");
    let good = compile_names(&dir, &compilers, "good", &["-g", "-O1"]);
    for (name, dies, problem) in [
        ("abbrev", ".uleb128 99", "abbreviation code (not found)"),
        ("strp", ".uleb128 5\n.long 0x7fffffff", "string offset"),
        ("form", ".uleb128 4, 0x7e", "attribute form (unknown)"),
        (
            "block",
            ".uleb128 4, 8\n.asciz \"v\"\n.uleb128 0xffffff",
            "truncated",
        ),
        ("string", ".uleb128 4, 8\n.byte 1", "unterminated string"),
    ] {
        // Without the trailing null entry where it would be read as data.
        let source = asm_unit(dies).replace("\n.byte 0\n.Lend", "\n.Lend");
        assemble(&dir, &compilers.0, name, &source);
        let object = format!("{name}.o");
        let (index, stderr) = link_names(&dir, &[&good[0], &object, &good[1]], &[], "bad.out");
        assert_eq!(index.units, 2, "{name}");
        assert!(index.names.contains_key("c_function"), "{name}");
        assert!(
            stderr.contains(&format!(
                "{object}:(.debug_info): malformed DWARF ({problem}"
            )) && stderr.contains("--debug-names leaves the unit out"),
            "{name}: {stderr}"
        );
    }
    // References that go in circles or nowhere give no name.
    let circle = asm_unit("circle:\n.uleb128 3\n.long circle\n.quad 0");
    assemble(&dir, &compilers.0, "circle", &circle);
    let nowhere = asm_unit(".uleb128 3\n.long .debug_info + 0x7ffffff0\n.quad 0");
    assemble(&dir, &compilers.0, "nowhere", &nowhere);
    let objects = [&good[0][..], "circle.o", "nowhere.o", &good[1]];
    let (index, stderr) = link_names(&dir, &objects, &[], "refs.out");
    assert_eq!((index.units, &stderr[..]), (2, ""));
}

// ---------------------------------------------------------------------------
// --separate-debug-file
// ---------------------------------------------------------------------------

/// CRC-32 (the `.gnu_debuglink` checksum), bit by bit.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Section name, type and flags of every section of `path`.
fn section_list(path: &Path) -> Vec<(String, u32, u64)> {
    let data = fs::read(path).unwrap();
    let elf = ElfFile::<Elf64Le>::parse(&data, Source::new(path)).unwrap();
    elf.enumerate_sections()
        .skip(1)
        .map(|(_, h)| {
            let name = elf.section_name(&h).unwrap();
            (
                String::from_utf8_lossy(name).into_owned(),
                h.sh_type,
                h.sh_flags,
            )
        })
        .collect()
}

/// The build ID of `path`.
fn build_id(path: &Path) -> Vec<u8> {
    let data = fs::read(path).unwrap();
    let elf = ElfFile::<Elf64Le>::parse(&data, Source::new(path)).unwrap();
    let note = section(&elf, b".note.gnu.build-id").expect("no build ID");
    note[16..].to_vec()
}

#[test]
fn separate_debug_file_splits_the_output() {
    let Some((cc, cxx)) = compilers() else { return };
    let dir = scratch("separate");
    compile(&dir, &cc, &cxx, &["-g", "-O1"]);
    qld(
        &dir,
        &[
            "a.o",
            "b.o",
            "-e",
            "_start",
            "--build-id",
            "--gdb-index",
            "--separate-debug-file",
            "-o",
            "prog",
        ],
    );
    let main = section_list(&dir.join("prog"));
    let names: Vec<&str> = main.iter().map(|(n, ..)| n.as_str()).collect();
    assert!(names.contains(&".gnu_debuglink"), "{names:?}");
    for (name, ..) in &main {
        assert!(
            !name.starts_with(".debug") && name != ".symtab" && name != ".gdb_index",
            "{name} is in the output"
        );
    }
    // The debug file mirrors the output's sections, empty but for debug
    // information, notes and the symbol table.
    let debug = section_list(&dir.join("prog.dbg"));
    for (name, sh_type, flags) in &debug {
        if flags & 2 != 0 && *sh_type != 7 {
            assert_eq!(*sh_type, 8, "{name} should be SHT_NOBITS");
        }
    }
    let debug_names: Vec<&str> = debug.iter().map(|(n, ..)| n.as_str()).collect();
    for name in [
        ".debug_info",
        ".symtab",
        ".gdb_index",
        ".text",
        ".note.gnu.build-id",
    ] {
        assert!(debug_names.contains(&name), "{name}: {debug_names:?}");
    }
    assert!(!debug_names.contains(&".gnu_debuglink"));
    assert_eq!(build_id(&dir.join("prog")), build_id(&dir.join("prog.dbg")));
    // `.gnu_debuglink` names the file and holds its CRC.
    let data = fs::read(dir.join("prog")).unwrap();
    let elf = ElfFile::<Elf64Le>::parse(&data, Source::new(Path::new("prog"))).unwrap();
    let link = section(&elf, b".gnu_debuglink").unwrap();
    assert_eq!(&link[..9], b"prog.dbg\0");
    let crc = u32::from_le_bytes(link[link.len() - 4..].try_into().unwrap());
    assert_eq!(crc, crc32(&fs::read(dir.join("prog.dbg")).unwrap()));

    if let Some(gdb) = find_program("gdb") {
        let output = run_ok(
            &dir,
            &gdb,
            &["-nx", "-batch", "-ex", "info line add", "prog"],
        );
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("of \"a.c\""), "{text}");
    }
}

#[test]
fn separate_debug_file_takes_a_path_and_is_deterministic() {
    let Some((cc, cxx)) = compilers() else { return };
    let dir = scratch("separate-path");
    compile(&dir, &cc, &cxx, &["-g", "-O1"]);
    fs::create_dir_all(dir.join("sub")).unwrap();
    let mut first: Option<(Vec<u8>, Vec<u8>)> = None;
    for threads in ["1", "2"] {
        let threads = format!("--threads={threads}");
        qld(
            &dir,
            &[
                "a.o",
                "b.o",
                "-e",
                "_start",
                &threads,
                "--separate-debug-file=sub/x.debug",
                "-o",
                "prog",
            ],
        );
        let outputs = (
            fs::read(dir.join("prog")).unwrap(),
            fs::read(dir.join("sub/x.debug")).unwrap(),
        );
        // Without a build ID, the CRC still matches.
        let data = &outputs.0;
        let elf = ElfFile::<Elf64Le>::parse(data, Source::new(Path::new("prog"))).unwrap();
        let link = section(&elf, b".gnu_debuglink").unwrap();
        assert_eq!(&link[..8], b"x.debug\0");
        let crc = u32::from_le_bytes(link[link.len() - 4..].try_into().unwrap());
        assert_eq!(crc, crc32(&outputs.1));
        match &first {
            None => first = Some(outputs),
            Some(first) => assert!(*first == outputs, "outputs differ with {threads}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Malformed debug information
// ---------------------------------------------------------------------------

/// Corrupts the debug sections of an object in many ways (xorshift PRNG,
/// fixed seed) and links it with every debug output: qld may report
/// errors or warnings but must never crash.
#[test]
fn malformed_debug_info_never_crashes() {
    let Some((cc, cxx)) = compilers() else { return };
    let pubnames = if driver_is_clang(&cxx) {
        "-gpubnames"
    } else {
        "-ggnu-pubnames"
    };
    corrupt_and_link(&cc, &cxx, "malformed", &["-g", "-O1", pubnames]);
}

/// The same for objects without any index, whose DIEs are read.
#[test]
fn malformed_dies_never_crash() {
    let Some((cc, cxx)) = compilers() else { return };
    let v4 = ["-g", "-gdwarf-4", "-O2", "-gz=none"];
    corrupt_and_link(&cc, &cxx, "malformed-dies-4", &v4);
    let v5 = [
        "-g",
        "-gdwarf-5",
        "-O2",
        "-fdebug-types-section",
        "-gz=none",
    ];
    corrupt_and_link(&cc, &cxx, "malformed-dies-5", &v5);
}

fn corrupt_and_link(cc: &Path, cxx: &Path, name: &str, flags: &[&str]) {
    let dir = scratch(name);
    compile(&dir, cc, cxx, flags);
    let object = fs::read(dir.join("b.o")).unwrap();
    // The file ranges of the debug sections and their relocations.
    let ranges: Vec<(usize, usize)> = {
        let elf = ElfFile::<Elf64Le>::parse(&object, Source::new(Path::new("b.o")))
            .expect("the C++ compiler did not build an ELF object");
        elf.enumerate_sections()
            .filter(|(_, h)| {
                elf.section_name(h)
                    .is_ok_and(|n| n.starts_with(b".debug") || n.starts_with(b".rela.debug"))
            })
            .map(|(_, h)| (h.sh_offset as usize, h.sh_size as usize))
            .filter(|&(_, size)| size > 0)
            .collect()
    };
    assert!(!ranges.is_empty());
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..120 {
        let mut corrupt = object.clone();
        let (start, size) = ranges[(next() as usize) % ranges.len()];
        for _ in 0..1 + next() % 8 {
            let at = start + (next() as usize) % size;
            corrupt[at] = match next() % 4 {
                0 => 0xff,
                1 => 0,
                _ => next() as u8,
            };
        }
        fs::write(dir.join("bad.o"), &corrupt).unwrap();
        let output = run(
            &dir,
            Path::new(env!("CARGO_BIN_EXE_qld")),
            &[
                "a.o",
                "bad.o",
                "-e",
                "_start",
                "--gdb-index",
                "--debug-names",
                "--threads=2",
                "-o",
                "out",
            ],
        );
        assert!(
            matches!(output.status.code(), Some(0 | 1)),
            "round {round}: qld crashed ({:?}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
