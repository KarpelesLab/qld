//! arm64_32 (watchOS): arm64 instructions with 32-bit pointers and the
//! 32-bit Mach-O structures. Most tests of the suite also link for it (see
//! [`super::ARCHS`]); this module checks what is particular to it.
//!
//! Nothing here can run, so what an execution would show is checked by
//! decoding: the targets of the instructions and pointers are compared with
//! `ld64.lld`'s, by symbol name. `ld64.lld` writes no chained fixups for
//! arm64_32, so `DYLD_CHAINED_PTR_32` chains are walked here instead, and
//! on macOS compared with Xcode's `ld` where it still links this
//! architecture.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use qld::macho::read::consts::{
    CPU_SUBTYPE_ARM64_32_V8, CPU_TYPE_ARM64_32, LC_CODE_SIGNATURE, LC_DYLD_CHAINED_FIXUPS,
    LC_DYLD_INFO_ONLY, LC_DYSYMTAB, LC_SEGMENT, LC_SEGMENT_64, MH_MAGIC, S_CSTRING_LITERALS,
    S_LAZY_SYMBOL_POINTERS, S_NON_LAZY_SYMBOL_POINTERS, S_SYMBOL_STUBS,
};
use qld::macho::read::{Arch, FatFile, MachOFile, ObjectFile, Source, compact_unwind_entries};

use super::{
    base_args, chained_imports, check_signature, clang_for, compile, ld64_lld, link_bytes,
    load_commands, objdump, scratch, skip, strings, summarize, symbol_address, symbols, tool,
    tool_works, u32_le,
};

const ARCH: &str = "arm64_32";

fn supported(test: &str) -> bool {
    let supported = clang_for(ARCH);
    if !supported {
        skip(test, "clang cannot target arm64_32-apple-watchos");
    }
    supported
}

/// Links `inputs` for watchOS 8 with `extra` options.
fn link(inputs: &[&Path], extra: &[&str], output: &Path) -> Result<Vec<u8>, String> {
    let (bytes, _) = link_bytes(&arguments(inputs, extra, output))?;
    std::fs::write(output, &bytes).unwrap();
    Ok(bytes)
}

fn arguments(inputs: &[&Path], extra: &[&str], output: &Path) -> Vec<std::ffi::OsString> {
    let mut args = base_args(ARCH);
    args.extend(inputs.iter().map(|i| i.to_str().unwrap().to_owned()));
    args.extend(strings(extra));
    args.extend(strings(&["-lSystem", "-o", output.to_str().unwrap()]));
    args.iter().map(Into::into).collect()
}

/// Links as [`link`], with `ld64.lld` when there is one.
fn link_lld(inputs: &[&Path], extra: &[&str], output: &Path) -> Option<Vec<u8>> {
    let status = Command::new(ld64_lld()?)
        .args(arguments(inputs, extra, output))
        .status()
        .unwrap();
    assert!(status.success(), "ld64.lld failed on {inputs:?}");
    Some(std::fs::read(output).unwrap())
}

/// Compiles `source` (C) as `name`.c.
fn compile_text(dir: &Path, name: &str, source: &str) -> PathBuf {
    let path = dir.join(format!("{name}.c"));
    std::fs::write(&path, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    assert!(tool_works(
        "clang",
        &[
            &format!("--target={}", super::triple(ARCH)),
            "-O1",
            "-c",
            path.to_str().unwrap(),
            "-o",
            object.to_str().unwrap(),
        ]
    ));
    object
}

/// A section of an image.
#[derive(Clone, Debug)]
struct Sect {
    name: String,
    addr: u64,
    size: u64,
    offset: usize,
    kind: u32,
    reserved1: usize,
}

fn sections(data: &[u8]) -> Vec<Sect> {
    let file = MachOFile::parse(data, Source::new(Path::new("out"))).unwrap();
    let mut out = Vec::new();
    for command in file.load_commands() {
        if let Ok(segment) = command.unwrap().segment() {
            for s in segment.sections.iter() {
                out.push(Sect {
                    name: String::from_utf8_lossy(s.sectname).into_owned(),
                    addr: s.addr,
                    size: s.size,
                    offset: s.offset as usize,
                    kind: s.flags & 0xff,
                    reserved1: s.reserved1 as usize,
                });
            }
        }
    }
    out
}

/// Names what is at an address of an image, for comparing two linkers'
/// outputs whose layouts differ.
struct Names<'a> {
    data: &'a [u8],
    sections: Vec<Sect>,
    /// The defined symbols, by address.
    defined: Vec<(u64, String)>,
    /// All of the symbol table.
    table: Vec<String>,
    /// Offset of the indirect symbol table.
    indirect: usize,
}

impl<'a> Names<'a> {
    fn new(data: &'a [u8]) -> Self {
        let table = symbols(data);
        let mut defined: Vec<(u64, String)> = table
            .iter()
            .filter(|s| s.is_defined() && !s.name.starts_with("ltmp") && !s.name.starts_with("l_"))
            .map(|s| (s.n_value, s.name.clone()))
            .collect();
        defined.sort();
        let indirect = load_commands(data)
            .into_iter()
            .find(|c| c.0 == LC_DYSYMTAB)
            .map_or(0, |c| u32_le(data, c.1 + 56) as usize);
        Self {
            data,
            sections: sections(data),
            defined,
            table: table.into_iter().map(|s| s.name).collect(),
            indirect,
        }
    }

    fn at(&self, address: u64) -> String {
        let Some(section) = self
            .sections
            .iter()
            .find(|s| address >= s.addr && address < s.addr + s.size)
        else {
            return format!("nowhere ({address:#x})");
        };
        let within = (address - section.addr) as usize;
        let slot = match section.kind {
            S_SYMBOL_STUBS => Some(within / 12),
            S_LAZY_SYMBOL_POINTERS | S_NON_LAZY_SYMBOL_POINTERS => Some(within / 4),
            _ => None,
        };
        if let Some(slot) = slot {
            let index = u32_le(self.data, self.indirect + (section.reserved1 + slot) * 4);
            // INDIRECT_SYMBOL_LOCAL: the slot holds the address.
            if index & 0x8000_0000 != 0 {
                let target = u32_le(self.data, section.offset + within);
                return format!("slot of {}", self.at(u64::from(target)));
            }
            let what = if section.kind == S_SYMBOL_STUBS {
                "stub"
            } else {
                "slot"
            };
            return format!("{what} of {}", self.table[index as usize]);
        }
        let bytes = &self.data[section.offset + within..];
        if section.kind == S_CSTRING_LITERALS {
            let end = bytes.iter().position(|&b| b == 0).unwrap();
            return format!("{:?}", String::from_utf8_lossy(&bytes[..end]));
        }
        if section.name.starts_with("__literal") {
            return format!("literal {:02x?}", &bytes[..4]);
        }
        let (start, name) = self
            .defined
            .iter()
            .rfind(|(a, _)| *a <= address && *a >= section.addr)
            .cloned()
            .unwrap_or((section.addr, section.name.clone()));
        format!("{name}+{:#x}", address - start)
    }
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    i64::from((value << (32 - bits)) as i32 >> (32 - bits))
}

/// The instructions of `__text`, each with what it refers to by name: the
/// targets of branches, and of `adrp` with the `add`, load or store that
/// completes the address.
fn instructions(data: &[u8]) -> Vec<String> {
    let names = Names::new(data);
    let text = names
        .sections
        .iter()
        .find(|s| s.name == "__text")
        .unwrap()
        .clone();
    let mut pages: BTreeMap<u32, u64> = BTreeMap::new();
    let mut out = Vec::new();
    for at in (0..text.size as usize).step_by(4) {
        let insn = u32_le(data, text.offset + at);
        let place = text.addr + at as u64;
        let rn = (insn >> 5) & 31;
        if insn & 0x7c00_0000 == 0x1400_0000 {
            let target = place as i64 + sign_extend(insn & 0x03ff_ffff, 26) * 4;
            let kind = if insn >> 31 == 1 { "bl" } else { "b" };
            out.push(format!("{kind} {}", names.at(target as u64)));
            if kind == "bl" {
                // The call leaves nothing in x0 to x17.
                pages.retain(|&register, _| register > 17);
            }
        } else if insn & 0x9f00_0000 == 0x9000_0000 {
            let imm = ((insn >> 29) & 3) | (((insn >> 5) & 0x7ffff) << 2);
            let page = (place & !0xfff) as i64 + (sign_extend(imm, 21) << 12);
            pages.insert(insn & 31, page as u64);
            out.push("adrp".to_owned());
        } else if let Some(&page) = pages.get(&rn)
            && (insn & 0xffc0_0000 == 0x9100_0000 || insn & 0x3b00_0000 == 0x3900_0000)
        {
            // add x, x, #imm; or a load or store with a scaled offset.
            let scale = match insn & 0x3b00_0000 {
                0x3900_0000 if insn & 0x0480_0000 == 0x0480_0000 => 4,
                0x3900_0000 => insn >> 30,
                _ => 0,
            };
            let target = page + (u64::from((insn >> 10) & 0xfff) << scale);
            out.push(format!("{:#x} {}", insn & !(0xfff << 10), names.at(target)));
            // An `add` or load may replace the page.
            if insn & 31 == rn {
                pages.remove(&rn);
            }
        } else {
            out.push(format!("{insn:#x}"));
        }
    }
    out
}

/// The 32-bit words of `name` that point into the image, by name.
fn words(data: &[u8], name: &str) -> Vec<String> {
    let names = Names::new(data);
    let section = names
        .sections
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("no {name}"));
    (0..section.size as usize / 4)
        .map(|i| u32_le(data, section.offset + i * 4))
        .map(|word| {
            if word < 0x4000 {
                format!("{word:#x}")
            } else {
                names.at(u64::from(word))
            }
        })
        .collect()
}

/// Every instruction of the fixtures refers to what it refers to in
/// `ld64.lld`'s output, and so do pointers and thread-local descriptors.
#[test]
fn references_match_lld() {
    if !supported("references_match_lld") {
        return;
    }
    let dir = scratch("arm64_32-refs");
    for (name, sources, extra, pointers) in [
        ("hello", &["hello.c"][..], &[][..], &["__data"][..]),
        ("exceptions", &["exceptions.cpp"], &["-lc++"], &["__const"]),
        ("tlv", &["tlv.c", "tlv_other.c"], &[], &["__thread_vars"]),
        ("statics", &["statics.c"], &[], &[]),
        ("literals", &["literals_a.c", "literals_b.c"], &[], &[]),
        ("local", &["local_rtti.cpp"], &["-lc++"], &["__const"]),
        (
            "cxx",
            &["relocatable_a.cpp", "relocatable_b.cpp"],
            &["-lc++"],
            &[],
        ),
    ] {
        let objects: Vec<PathBuf> = sources
            .iter()
            .map(|s| compile("arm64_32-refs", s, ARCH, &[]))
            .collect();
        let inputs: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
        let mut extra = extra.to_vec();
        extra.push("-no_fixup_chains");
        let ours = link(&inputs, &extra, &dir.join(name)).unwrap();
        let code = instructions(&ours);
        assert!(
            !code.iter().any(|i| i.contains("nowhere")),
            "{name}: {code:#?}"
        );
        let Some(theirs) = link_lld(&inputs, &extra, &dir.join(format!("{name}-lld"))) else {
            continue;
        };
        assert_eq!(code, instructions(&theirs), "{name}: qld vs ld64.lld");
        // The same through one object made by `-r`.
        let merged = dir.join(format!("{name}-merged.o"));
        super::link_relocatable(ARCH, &inputs, &merged);
        let output = dir.join(format!("{name}-merged"));
        let from_merged = link(&[&merged], &extra, &output).unwrap();
        assert_eq!(code, instructions(&from_merged), "{name}: through -r");
        for section in pointers {
            assert_eq!(
                words(&ours, section),
                words(&from_merged, section),
                "{name}: {section} through -r"
            );
            let (mut ours, mut theirs) = (words(&ours, section), words(&theirs, section));
            if *section == "__data" {
                // `ld64.lld` writes 8 bytes for the last lazy pointer, over
                // the first word of `__data`.
                assert_eq!(ours.remove(0), "0x2a", "{name}");
                theirs.remove(0);
            }
            assert_eq!(ours, theirs, "{name}: {section}, qld vs ld64.lld");
        }
    }
}

/// The header, the segments and the size of the pointer sections; no
/// signature unless asked for, as with ld64 and lld.
#[test]
fn structure() {
    if !supported("structure") {
        return;
    }
    let dir = scratch("arm64_32-structure");
    let object = compile("arm64_32-structure", "hello.c", ARCH, &[]);
    let exe = dir.join("hello");
    let bytes = link(&[&object], &[], &exe).unwrap();
    assert_eq!(u32_le(&bytes, 0), MH_MAGIC);
    let file = MachOFile::parse(&bytes, Source::new(&exe)).unwrap();
    assert_eq!(file.header().cpu_type, CPU_TYPE_ARM64_32);
    assert_eq!(file.header().cpu_subtype, CPU_SUBTYPE_ARM64_32_V8);
    let commands = load_commands(&bytes);
    assert_eq!(commands[0].1, 28, "commands follow a 28-byte header");
    for &(cmd, _, size) in &commands {
        assert_eq!(size % 4, 0, "command {cmd:#x} of {size} bytes");
        assert_ne!(cmd, LC_SEGMENT_64);
        assert_ne!(cmd, LC_CODE_SIGNATURE);
    }
    let segments: Vec<(String, u64, u64)> = file
        .load_commands()
        .map(Result::unwrap)
        .filter(|c| c.cmd == LC_SEGMENT)
        .map(|c| c.segment().unwrap())
        .map(|s| {
            let name = String::from_utf8_lossy(s.name).into_owned();
            (name, s.vmaddr, s.vmsize)
        })
        .collect();
    assert_eq!(segments[0], ("__PAGEZERO".to_owned(), 0, 0x4000));
    assert_eq!((segments[1].0.as_str(), segments[1].1), ("__TEXT", 0x4000));
    assert!(segments.iter().all(|s| s.1 % 0x4000 == 0), "{segments:x?}");
    let got = sections(&bytes)
        .into_iter()
        .find(|s| s.name == "__got")
        .unwrap();
    assert_eq!(got.size, 4, "one import");

    let signed = link(&[&object], &["-adhoc_codesign"], &dir.join("signed")).unwrap();
    check_signature(&signed);

    // The architecture, and the platform, of the object without options.
    let args = [&object, Path::new("-o"), &dir.join("inferred")];
    let args: Vec<std::ffi::OsString> = args
        .iter()
        .map(Into::into)
        .chain(["-dylib".into()])
        .collect();
    if let Err(error) = link_bytes(&args) {
        // Only libSystem is missing.
        assert!(error.contains("_printf"), "{error}");
        assert!(!error.contains("-arch"), "{error}");
    } else {
        panic!("linked without libSystem");
    }
}

/// A fixup of a `DYLD_CHAINED_PTR_32` chain.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Pointer {
    Rebase(u64),
    Bind(String, u32),
}

/// Walks the chains of `data` as dyld does: every fixup by address, and the
/// largest number of chains of one page.
fn walk_chains(data: &[u8]) -> (BTreeMap<u64, Pointer>, usize) {
    let u16_le = |at: usize| usize::from(u16::from_le_bytes([data[at], data[at + 1]]));
    let file = MachOFile::parse(data, Source::new(Path::new("out"))).unwrap();
    let blob = file
        .find_command(LC_DYLD_CHAINED_FIXUPS)
        .unwrap()
        .expect("LC_DYLD_CHAINED_FIXUPS")
        .linkedit_data()
        .unwrap();
    let image = blob.dataoff as usize + u32_le(data, blob.dataoff as usize + 4) as usize;
    let segments: Vec<(u64, u64, u64)> = file
        .load_commands()
        .filter_map(|c| c.unwrap().segment().ok())
        .map(|s| (s.vmaddr, s.vmsize, s.fileoff))
        .collect();
    let imports: Vec<String> = chained_imports(data).into_iter().map(|i| i.name).collect();
    assert_eq!(u32_le(data, image) as usize, segments.len());
    let mut out = BTreeMap::new();
    let mut most = 0;
    for (index, &(vmaddr, vmsize, fileoff)) in segments.iter().enumerate() {
        let offset = u32_le(data, image + 4 + index * 4) as usize;
        if offset == 0 {
            continue;
        }
        let starts = image + offset;
        let size = u32_le(data, starts) as usize;
        assert_eq!(u16_le(starts + 4), 0x4000);
        assert_eq!(u16_le(starts + 6), 3, "DYLD_CHAINED_PTR_32");
        // The offset from the mach_header, which __TEXT starts with.
        let offset = u64::from(u32_le(data, starts + 8));
        assert_eq!(vmaddr, segments[1].0 + offset);
        let max_valid = u64::from(u32_le(data, starts + 16));
        assert!(max_valid >= vmaddr + vmsize, "{max_valid:#x}");
        let pages = u16_le(starts + 20);
        let entry = |i: usize| {
            assert!(22 + i * 2 + 2 <= size, "page start {i} outside the record");
            u16_le(starts + 22 + i * 2)
        };
        for page in 0..pages {
            let start = entry(page);
            let chains = match start {
                0xffff => continue,
                s if s & 0x8000 != 0 => {
                    let mut at = s & 0x7fff;
                    assert!(at >= pages);
                    let mut chains = Vec::new();
                    loop {
                        chains.push(entry(at) & 0x7fff);
                        if entry(at) & 0x8000 != 0 {
                            break chains;
                        }
                        at += 1;
                    }
                }
                s => vec![s],
            };
            most = most.max(chains.len());
            for mut within in chains {
                loop {
                    assert!(within + 4 <= 0x4000, "chain leaves its page");
                    let at = page * 0x4000 + within;
                    let raw = u32_le(data, fileoff as usize + at);
                    let pointer = if raw >> 31 == 1 {
                        let name = imports[(raw & 0xf_ffff) as usize].clone();
                        Pointer::Bind(name, (raw >> 20) & 0x3f)
                    } else {
                        Pointer::Rebase(u64::from(raw & 0x03ff_ffff))
                    };
                    let address = vmaddr + at as u64;
                    assert!(out.insert(address, pointer).is_none(), "{address:#x} twice");
                    let next = (raw >> 26) & 0x1f;
                    if next == 0 {
                        break;
                    }
                    within += next as usize * 4;
                }
            }
        }
    }
    (out, most)
}

/// `DYLD_CHAINED_PTR_32` reaches 124 bytes: pointers further apart start
/// new chains, listed after the page starts. Every pointer of the image is
/// in exactly one chain, with its target.
#[test]
fn chained_pointers() {
    if !supported("chained_pointers") {
        return;
    }
    let dir = scratch("arm64_32-chains");
    let source = "\
extern char external[];
int printf(const char *, ...);
int target[64];
struct near { int *p; int pad[30]; };
struct far { int *p; int pad[31]; };
struct near near_[300] = { [0 ... 299] = { &target[3] } };
struct far far_[300] = { [0 ... 299] = { &target[5] } };
int *dense[5000] = { [0 ... 4999] = &target[1] };
long big_gap[12000] = { 7 };
int *last = &target[9];
int (*bound)(const char *, ...) = printf;
char *inline_addend = external + 63;
int main(void) { return 0; }
";
    let object = compile_text(&dir, "chains", source);
    let extra = ["-U", "_external", "-undefined", "dynamic_lookup"];
    let bytes = link(&[&object], &extra, &dir.join("chains")).unwrap();
    let (pointers, most) = walk_chains(&bytes);
    let symbol = |name: &str| symbol_address(&bytes, name).unwrap_or_else(|| panic!("{name}"));
    let target = symbol("_target");
    let mut expected: BTreeMap<u64, Pointer> = BTreeMap::new();
    for (name, count, stride, index) in [
        ("_near_", 300, 124, 3),
        ("_far_", 300, 128, 5),
        ("_dense", 5000, 4, 1),
        ("_last", 1, 4, 9),
    ] {
        for i in 0..count {
            let target = Pointer::Rebase(target + index * 4);
            expected.insert(symbol(name) + i * stride, target);
        }
    }
    let bind = |name: &str, addend| Pointer::Bind(name.to_owned(), addend);
    expected.insert(symbol("_bound"), bind("_printf", 0));
    expected.insert(symbol("_inline_addend"), bind("_external", 63));
    let differ: Vec<_> = expected
        .iter()
        .filter(|&(address, pointer)| pointers.get(address) != Some(pointer))
        .take(3)
        .map(|(address, pointer)| (address, pointer, pointers.get(address)))
        .collect();
    assert!(differ.is_empty(), "{differ:x?}");
    assert_eq!(pointers.len(), expected.len());
    // Every `far_` element of a page needs its own chain.
    assert!(most >= 0x4000 / 128 - 1, "{most} chains in a page");

    // An addend past the 6 inline bits goes to the imports table.
    let object = compile_text(
        &dir,
        "addend",
        "extern char external[];\nchar *large = external + 64;\nint main(void) { return 0; }\n",
    );
    let path = dir.join("addend");
    let bytes = link(&[&object], &extra, &path).unwrap();
    let (pointers, _) = walk_chains(&bytes);
    let all: Vec<&Pointer> = pointers.values().collect();
    assert_eq!(all, [&bind("_external", 0)]);
    let file = MachOFile::parse(&bytes, Source::new(&path)).unwrap();
    let command = file.find_command(LC_DYLD_CHAINED_FIXUPS).unwrap().unwrap();
    let blob = command.linkedit_data().unwrap();
    let start = blob.dataoff as usize;
    let fixups = qld::macho::read::ChainedFixups::parse(
        &bytes[start..start + blob.datasize as usize],
        0,
        file.endian(),
        Source::new(&path),
    )
    .unwrap();
    let addends: Vec<i64> = fixups.imports().map(|i| i.unwrap().addend).collect();
    assert_eq!(addends, [64]);

    // The first object again, with rebase opcodes.
    let object = dir.join("chains.o");
    let mut extra = extra.to_vec();
    extra.push("-no_fixup_chains");
    let legacy = link(&[&object], &extra, &dir.join("legacy")).unwrap();
    assert!(
        load_commands(&legacy)
            .iter()
            .any(|c| c.0 == LC_DYLD_INFO_ONLY)
    );
    if let Some(table) = objdump(&["--macho", "--rebase"], &dir.join("legacy")) {
        let count = table.lines().filter(|l| l.contains("__data")).count();
        assert_eq!(count, 300 + 300 + 5000 + 1);
    }
}

/// A chained rebase has 26 bits: a pointer past 64 MiB is an error that
/// names the way out, which works.
#[test]
fn chained_pointers_reach_64_mib() {
    if !supported("chained_pointers_reach_64_mib") {
        return;
    }
    let dir = scratch("arm64_32-reach");
    let object = compile_text(
        &dir,
        "reach",
        "char big[80 << 20];\nchar *end = big + (70 << 20);\nint main(void) { return 0; }\n",
    );
    let error = link(&[&object], &[], &dir.join("reach")).unwrap_err();
    assert!(error.contains("-no_fixup_chains"), "{error}");
    let bytes = link(&[&object], &["-no_fixup_chains"], &dir.join("reach")).unwrap();
    let big = symbol_address(&bytes, "_big").unwrap();
    let end = symbol_address(&bytes, "_end").unwrap();
    let section = sections(&bytes)
        .into_iter()
        .find(|s| s.name == "__data")
        .unwrap();
    let stored = u32_le(&bytes, section.offset + (end - section.addr) as usize);
    assert_eq!(u64::from(stored), big + (70 << 20));
}

/// The compact unwind encodings of the objects reach `__unwind_info`, with
/// the personality function and the `__eh_frame` fallback. (`ld64.lld`
/// loses arm64_32's, so the objects are the reference.)
#[test]
fn unwind_information() {
    if !supported("unwind_information") {
        return;
    }
    let dir = scratch("arm64_32-unwind");
    let main = compile("arm64_32-unwind", "dwarf_unwind.cpp", ARCH, &[]);
    let asm = compile("arm64_32-unwind", "dwarf-arm64.s", ARCH, &[]);
    let exceptions = compile("arm64_32-unwind", "exceptions.cpp", ARCH, &[]);
    for (name, inputs) in [
        ("dwarf", &[main.as_path(), &asm][..]),
        ("exceptions", &[exceptions.as_path()]),
    ] {
        let exe = dir.join(name);
        let bytes = link(inputs, &["-lc++"], &exe).unwrap();
        // The mode and registers, without personality indexes and
        // `__eh_frame` offsets.
        let encoding = |value: u32| {
            if value & 0x0f00_0000 == 0x0300_0000 {
                "dwarf".to_owned()
            } else {
                format!("{:#x}", value & !0x3000_0000)
            }
        };
        let mut expected = Vec::new();
        for input in inputs {
            let data = std::fs::read(input).unwrap();
            let object = ObjectFile::parse(&data, Source::new(input)).unwrap();
            for entry in compact_unwind_entries(&object).unwrap() {
                expected.push(encoding(entry.encoding));
            }
        }
        // Neighbours with the same encoding share an entry, and functions
        // may change places.
        expected.sort();
        expected.dedup();
        let Some(text) = objdump(&["--macho", "--unwind-info"], &exe) else {
            skip("unwind_information", "llvm-objdump is not installed");
            return;
        };
        let mut found: Vec<String> = text
            .lines()
            .filter_map(|l| l.split_once("encoding[")?.1.split_once('='))
            .map(|(_, v)| u32::from_str_radix(v.trim().trim_start_matches("0x"), 16).unwrap())
            .map(encoding)
            .collect();
        found.sort();
        found.dedup();
        assert_eq!(found, expected, "{name}:\n{text}");
        assert!(
            text.contains("Personality functions: (count = 1)"),
            "{text}"
        );
        assert!(text.contains("LSDA descriptors:"), "{text}");
        if name == "dwarf"
            && let Ok(frames) = Command::new(tool("dwarfdump"))
                .arg("--eh-frame")
                .arg(&exe)
                .output()
            && frames.status.success()
        {
            let frames = String::from_utf8_lossy(&frames.stdout);
            // (llvm-dwarfdump does not wrap the 32-bit sum: it prints
            // `pc=100004500...100004514`.)
            let function = symbol_address(&bytes, "_call_through").unwrap();
            assert!(frames.contains(&format!("{function:08x}...")), "{frames}");
        }
    }
}

/// A universal watchOS binary: 16 KiB-aligned slices, each the thin link.
#[test]
fn universal_with_arm64() {
    if !supported("universal_with_arm64") {
        return;
    }
    let dir = scratch("arm64_32-universal");
    let object = compile("arm64_32-universal", "hello.c", ARCH, &[]);
    let object64 = dir.join("hello-arm64.o");
    assert!(tool_works(
        "clang",
        &[
            "--target=arm64-apple-watchos8",
            "-O1",
            "-c",
            super::data_dir().join("hello.c").to_str().unwrap(),
            "-o",
            object64.to_str().unwrap(),
        ]
    ));
    let common = |archs: &[&str]| {
        let mut args: Vec<std::ffi::OsString> = Vec::new();
        for arch in archs {
            args.extend(["-arch".into(), arch.into()]);
        }
        // The rest of the arguments; the object of the other architecture
        // is ignored with a warning.
        args.extend(base_args(ARCH).iter().skip(2).map(Into::into));
        args.extend([(&object).into(), (&object64).into(), "-lSystem".into()]);
        args
    };
    let (fat, _) = link_bytes(&common(&["arm64_32", "arm64"])).unwrap();
    let path = dir.join("hello");
    std::fs::write(&path, &fat).unwrap();
    let file = FatFile::parse(&fat, Source::new(&path)).unwrap();
    assert_eq!(file.slices().len(), 2);
    for (name, arch) in [("arm64_32", Arch::ARM64_32), ("arm64", Arch::ARM64)] {
        let slice = file.select(arch).unwrap();
        assert_eq!((slice.align, slice.offset % 0x4000), (14, 0), "{name}");
        let (thin, _) = link_bytes(&common(&[name])).unwrap();
        assert!(
            slice.data == thin.as_slice(),
            "{name} differs from a thin link"
        );
    }
    if let Ok(info) = Command::new(tool("lipo")).arg("-info").arg(&path).output() {
        let info = String::from_utf8_lossy(&info.stdout);
        assert!(info.contains("arm64_32"), "{info}");
    }
}

/// Selector stubs load 32-bit pointers from the selector reference and the
/// `_objc_msgSend` slot.
#[test]
fn selector_stub_code() {
    if !supported("selector_stub_code") {
        return;
    }
    let dir = scratch("arm64_32-stubs");
    let object = compile("arm64_32-stubs", "selector_stubs-arm64.s", ARCH, &[]);
    let extra = ["-lobjc", "-no_fixup_chains"];
    let bytes = link(&[&object], &extra, &dir.join("stubs")).unwrap();
    let names = Names::new(&bytes);
    let by_name = |name: &str| {
        let found = names.sections.iter().find(|s| s.name == name);
        found.unwrap_or_else(|| panic!("no {name}")).clone()
    };
    let stubs = by_name("__objc_stubs");
    let selrefs = by_name("__objc_selrefs");
    for (index, selector) in ["description", "initWithCount:"].iter().enumerate() {
        let stub = symbol_address(&bytes, &format!("_objc_msgSend${selector}")).unwrap();
        let at = stubs.offset + (stub - stubs.addr) as usize;
        let word = |i: usize| u32_le(&bytes, at + i * 4);
        let page = |insn: u32| {
            let imm = ((insn >> 29) & 3) | (((insn >> 5) & 0x7ffff) << 2);
            ((stub & !0xfff) as i64 + (sign_extend(imm, 21) << 12)) as u64
        };
        let offset = |insn: u32| u64::from((insn >> 10) & 0xfff) * 4;
        assert_eq!(word(0) & 0x9f00_001f, 0x9000_0001, "adrp x1");
        assert_eq!(word(1) & 0xffc0_03ff, 0xb940_0021, "ldr w1, [x1, #off]");
        assert_eq!(word(2) & 0x9f00_001f, 0x9000_0010, "adrp x16");
        assert_eq!(word(3) & 0xffc0_03ff, 0xb940_0210, "ldr w16, [x16, #off]");
        assert_eq!(word(4), 0xd61f_0200, "br x16");
        let selref = page(word(0)) + offset(word(1));
        assert_eq!(selref, selrefs.addr + index as u64 * 4);
        let name = u32_le(&bytes, selrefs.offset + index * 4);
        assert_eq!(names.at(u64::from(name)), format!("{selector:?}"));
        let slot = page(word(2)) + offset(word(3));
        assert_eq!(names.at(slot), "slot of _objc_msgSend");
    }
}

/// On macOS: Xcode's `ld` links the same objects, for the exports, imports,
/// libraries, unwind encodings and thread-local descriptors; and links
/// qld's `-r` output. Skipped when that `ld` does not link arm64_32.
#[test]
fn matches_apple_ld() {
    if !cfg!(target_os = "macos") {
        eprintln!("skipping matches_apple_ld: not on macOS");
        return;
    }
    if !supported("matches_apple_ld") {
        return;
    }
    let dir = scratch("arm64_32-apple");
    let apple = |inputs: &[&Path], extra: &[&str], output: &Path| {
        let result = Command::new("xcrun")
            .arg("ld")
            .args(arguments(inputs, extra, output))
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&result.stderr).into_owned();
        result.status.success().then_some(()).ok_or(text)
    };
    let probe = compile_text(&dir, "probe", "int main(void) { return 0; }\n");
    if let Err(error) = apple(&[&probe], &[], &dir.join("probe")) {
        eprintln!("skipping matches_apple_ld: xcrun ld -arch arm64_32: {error}");
        return;
    }
    for (name, sources, extra) in [
        ("hello", &["hello.c"][..], &[][..]),
        ("exceptions", &["exceptions.cpp"], &["-lc++"]),
        ("tlv", &["tlv.c", "tlv_other.c"], &[]),
        ("greet", &["greet.c"], &["-dylib"]),
    ] {
        let objects: Vec<PathBuf> = sources
            .iter()
            .map(|s| compile("arm64_32-apple", s, ARCH, &[]))
            .collect();
        let inputs: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
        let output = dir.join(name);
        let mut extra = extra.to_vec();
        if extra == ["-dylib"] {
            extra.extend(["-install_name", "@rpath/libgreet.dylib"]);
        }
        let ours = link(&inputs, &extra, &output).unwrap();
        let reference = dir.join(format!("{name}-apple"));
        apple(&inputs, &extra, &reference).unwrap_or_else(|e| panic!("{name}: xcrun ld: {e}"));
        let theirs = std::fs::read(&reference).unwrap();
        assert_eq!(ours[..12], theirs[..12], "{name}: magic, CPU type, subtype");
        let (left, right) = (summarize(&output).unwrap(), summarize(&reference).unwrap());
        assert_eq!(left.exports, right.exports, "{name}: qld vs ld");
        assert_eq!(left.imports, right.imports, "{name}: qld vs ld");
        // `ld` puts the libraries it adds for re-exports last; qld, as lld,
        // beside the library that re-exports them.
        let sorted = |dylibs: &[_]| {
            let mut dylibs = dylibs.to_vec();
            dylibs.sort();
            dylibs
        };
        assert_eq!(
            sorted(&left.dylibs),
            sorted(&right.dylibs),
            "{name}: qld vs ld"
        );

        let merged = dir.join(format!("{name}-merged.o"));
        let mut args = arguments(&inputs, &["-r"], &merged);
        args.retain(|a| a != "-lSystem");
        let (bytes, _) = link_bytes(&args).unwrap();
        std::fs::write(&merged, bytes).unwrap();
        let relinked = dir.join(format!("{name}-merged"));
        apple(&[&merged], &extra, &relinked)
            .unwrap_or_else(|e| panic!("{name}: xcrun ld of -r output: {e}"));
        let relinked = summarize(&relinked).unwrap();
        assert_eq!(relinked.exports, right.exports, "{name}: from -r");
        assert_eq!(relinked.imports, right.imports, "{name}: from -r");
    }
}
