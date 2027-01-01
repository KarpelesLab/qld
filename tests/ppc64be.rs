//! PowerPC64 big-endian, ELFv1 (`elf64ppc`) tests (workstream W48).
//!
//! These run on any host with a compiler that targets
//! `powerpc64-linux-gnu`, without being able to *run* the binaries: every
//! test links freestanding objects and checks the ELFv1 structure qld
//! produced, and, when `powerpc64-linux-gnu-ld` is installed, that GNU ld
//! resolves the same calls to the same functions.
//!
//! What is ELFv1-specific and checked here:
//!
//! - **Function descriptors.** A function symbol names a three-doubleword
//!   record in `.opd` (entry point, TOC pointer, environment pointer), so
//!   `e_entry` is `_start`'s descriptor and every descriptor's second word
//!   is `.TOC.` (`R_PPC64_TOC`).
//! - **Calls.** A `bl` must reach the *code*, so the linker follows the
//!   descriptor's `R_PPC64_ADDR64`; the tests decode the branch
//!   displacement out of the linked image and compare it with the
//!   descriptor's first word.
//! - **Byte order.** Instruction words are big-endian, and a relocation
//!   whose field is 16 bits names that halfword, two bytes into the
//!   instruction (GNU ld's `d_offset`): the `addis`/`addi` pair of a
//!   TOC-relative access is decoded and its `#ha`/`#lo` checked against
//!   the address the ABI prescribes.
//!
//! Programs that need a C library are fixtures (`tests/fixtures/ppc64-*`),
//! which CI runs under `qemu-ppc64`.
//!
//! Tools come from `QLD_PPC64BE_CC` (default `powerpc64-linux-gnu-gcc`,
//! then `clang --target=powerpc64-linux-gnu`) and `QLD_PPC64BE_LD`
//! (default `powerpc64-linux-gnu-ld`). A test prints `SKIPPED:` and passes
//! when a tool is missing, unless `QLD_REQUIRE_TOOLS` is set.

mod common;

use common::ppc64_cpu::Cpu;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Finds `name` in `PATH` (or checks it when it is a path).
fn find(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let path = PathBuf::from(name);
        return path.is_file().then_some(path);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// A tool from environment variable `var`, or the first of `names` in
/// `PATH`. An empty variable means "not installed".
fn tool(var: &str, names: &[&str]) -> Option<PathBuf> {
    match std::env::var(var) {
        Ok(value) if value.is_empty() => None,
        Ok(value) => find(&value),
        Err(_) => names.iter().find_map(|name| find(name)),
    }
}

struct Tools {
    cc: PathBuf,
    cc_args: Vec<String>,
    /// GNU ld for `powerpc64-linux-gnu`, when it is installed.
    reference: Option<PathBuf>,
}

fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("ppc64be", name)
}

fn run(dir: &Path, program: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", program.display()))
}

fn run_ok(dir: &Path, program: &Path, args: &[&str]) {
    let output = run(dir, program, args);
    assert!(
        output.status.success(),
        "{} {} failed:\n{}",
        program.display(),
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Whether `cc` with `args` compiles for PowerPC64 big-endian.
fn compiles(cc: &Path, args: &[String]) -> bool {
    let dir = scratch("probe");
    fs::write(dir.join("probe.c"), "int probe(void) { return 1; }\n").unwrap();
    let mut all: Vec<&str> = args.iter().map(String::as_str).collect();
    all.extend(["-c", "probe.c", "-o", "probe.o"]);
    if !run(&dir, cc, &all).status.success() {
        return false;
    }
    // ELF64, ELFDATA2MSB, EM_PPC64: the compiler really targets ELFv1.
    let head = fs::read(dir.join("probe.o")).unwrap_or_default();
    head.get(4..6) == Some(&[2, 2]) && head.get(18..20) == Some(&[0, 21])
}

fn discover() -> Result<Tools, String> {
    let mut candidates: Vec<(PathBuf, Vec<String>)> = Vec::new();
    if let Some(cc) = tool("QLD_PPC64BE_CC", &["powerpc64-linux-gnu-gcc"]) {
        let args = if cc.to_string_lossy().contains("clang") {
            vec!["--target=powerpc64-linux-gnu".to_string()]
        } else {
            Vec::new()
        };
        candidates.push((cc, args));
    }
    if std::env::var_os("QLD_PPC64BE_CC").is_none()
        && let Some(clang) = find("clang")
    {
        candidates.push((clang, vec!["--target=powerpc64-linux-gnu".to_string()]));
    }
    let (cc, cc_args) = candidates
        .into_iter()
        .find(|(cc, args)| compiles(cc, args))
        .ok_or("no compiler for powerpc64-linux-gnu")?;
    Ok(Tools {
        cc,
        cc_args,
        reference: tool("QLD_PPC64BE_LD", &["powerpc64-linux-gnu-ld"]),
    })
}

fn tools() -> Result<&'static Tools, &'static str> {
    static TOOLS: std::sync::OnceLock<Result<Tools, String>> = std::sync::OnceLock::new();
    TOOLS.get_or_init(discover).as_ref().map_err(String::as_str)
}

macro_rules! require {
    () => {
        match tools() {
            Ok(tools) => tools,
            Err(reason) => {
                let required = std::env::var_os("QLD_REQUIRE_TOOLS")
                    .is_some_and(|v| !v.is_empty() && v != "0");
                assert!(!required, "QLD_REQUIRE_TOOLS is set but: {reason}");
                println!("SKIPPED: {reason}");
                return;
            }
        }
    };
}

fn compile(tools: &Tools, dir: &Path, name: &str, source: &str, extra: &[&str]) {
    fs::write(dir.join(name), source).unwrap();
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    let object = format!("{stem}.o");
    let mut args: Vec<&str> = tools.cc_args.iter().map(String::as_str).collect();
    args.extend(["-c", name, "-o", &object]);
    args.extend_from_slice(extra);
    run_ok(dir, &tools.cc, &args);
}

fn qld(dir: &Path, args: &[&str]) -> Output {
    run(dir, Path::new(env!("CARGO_BIN_EXE_qld")), args)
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

/// A minimal big-endian ELF64 reader for what these tests check.
mod elf {
    use std::collections::BTreeMap;
    use std::path::Path;

    pub struct Section {
        pub name: String,
        pub kind: u32,
        pub addr: u64,
        pub offset: u64,
        pub size: u64,
        pub link: u32,
    }

    /// One `Elf64_Rela`, with its symbol's name.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Rela {
        pub offset: u64,
        pub kind: u32,
        pub symbol: String,
        pub addend: u64,
    }

    /// One `.dynsym` entry.
    pub struct DynSymbol {
        pub name: String,
        pub value: u64,
        pub shndx: u16,
        pub kind: u8,
    }

    pub struct Symbol {
        pub value: u64,
        pub size: u64,
        pub shndx: u16,
    }

    pub struct Elf {
        pub data: Vec<u8>,
        pub e_entry: u64,
        pub e_flags: u32,
        pub sections: Vec<Section>,
        pub symbols: BTreeMap<String, Symbol>,
    }

    fn u16be(data: &[u8], at: usize) -> u16 {
        u16::from_be_bytes(data[at..at + 2].try_into().unwrap())
    }

    fn u32be(data: &[u8], at: usize) -> u32 {
        u32::from_be_bytes(data[at..at + 4].try_into().unwrap())
    }

    fn u64be(data: &[u8], at: usize) -> u64 {
        u64::from_be_bytes(data[at..at + 8].try_into().unwrap())
    }

    fn name_at(strtab: &[u8], offset: usize) -> String {
        let rest = &strtab[offset.min(strtab.len())..];
        let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
        String::from_utf8_lossy(&rest[..end]).into_owned()
    }

    impl Elf {
        pub fn read(path: &Path) -> Self {
            let data = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert_eq!(&data[..4], b"\x7fELF", "{}: not an ELF", path.display());
            assert_eq!(data[4], 2, "{}: not ELF64", path.display());
            assert_eq!(data[5], 2, "{}: not big-endian", path.display());
            assert_eq!(u16be(&data, 18), 21, "{}: not EM_PPC64", path.display());
            let e_entry = u64be(&data, 24);
            let e_flags = u32be(&data, 48);
            let shoff = u64be(&data, 40) as usize;
            let shentsize = u16be(&data, 58) as usize;
            let shnum = u16be(&data, 60) as usize;
            let shstrndx = u16be(&data, 62) as usize;
            let raw: Vec<&[u8]> = (0..shnum)
                .map(|i| &data[shoff + i * shentsize..shoff + (i + 1) * shentsize])
                .collect();
            let shstr = {
                let s = raw[shstrndx];
                let off = u64be(s, 24) as usize;
                let size = u64be(s, 32) as usize;
                data[off..off + size].to_vec()
            };
            let sections: Vec<Section> = raw
                .iter()
                .map(|s| Section {
                    name: name_at(&shstr, u32be(s, 0) as usize),
                    kind: u32be(s, 4),
                    addr: u64be(s, 16),
                    offset: u64be(s, 24),
                    size: u64be(s, 32),
                    link: u32be(s, 40),
                })
                .collect();
            let mut symbols = BTreeMap::new();
            for (index, s) in raw.iter().enumerate() {
                if u32be(s, 4) != 2 {
                    continue; // not SHT_SYMTAB
                }
                let off = u64be(s, 24) as usize;
                let size = u64be(s, 32) as usize;
                let link = u32be(s, 40) as usize;
                let strtab = {
                    let t = raw[link];
                    let off = u64be(t, 24) as usize;
                    let len = u64be(t, 32) as usize;
                    data[off..off + len].to_vec()
                };
                let _ = index;
                for entry in data[off..off + size].as_chunks::<24>().0 {
                    let name = name_at(&strtab, u32be(entry, 0) as usize);
                    if name.is_empty() {
                        continue;
                    }
                    symbols.insert(
                        name,
                        Symbol {
                            shndx: u16be(entry, 6),
                            value: u64be(entry, 8),
                            size: u64be(entry, 16),
                        },
                    );
                }
            }
            Self {
                data,
                e_entry,
                e_flags,
                sections,
                symbols,
            }
        }

        pub fn section(&self, name: &str) -> &Section {
            self.find_section(name)
                .unwrap_or_else(|| panic!("no section {name}"))
        }

        pub fn find_section(&self, name: &str) -> Option<&Section> {
            self.sections.iter().find(|s| s.name == name)
        }

        fn contents(&self, section: &Section) -> &[u8] {
            &self.data[section.offset as usize..(section.offset + section.size) as usize]
        }

        /// The dynamic symbols, the null one included.
        pub fn dynsym(&self) -> Vec<DynSymbol> {
            let Some(table) = self.sections.iter().find(|s| s.kind == 11) else {
                return Vec::new();
            };
            let strtab = self.contents(&self.sections[table.link as usize]);
            self.contents(table)
                .as_chunks::<24>()
                .0
                .iter()
                .map(|entry| DynSymbol {
                    name: name_at(strtab, u32be(entry, 0) as usize),
                    shndx: u16be(entry, 6),
                    kind: entry[4] & 0xf,
                    value: u64be(entry, 8),
                })
                .collect()
        }

        /// The relocations of section `name` (none when it is absent),
        /// against the dynamic symbols.
        pub fn relocs(&self, name: &str) -> Vec<Rela> {
            let Some(section) = self.find_section(name) else {
                return Vec::new();
            };
            let symbols = self.dynsym();
            self.contents(section)
                .as_chunks::<24>()
                .0
                .iter()
                .map(|entry| {
                    let info = u64be(entry, 8);
                    Rela {
                        offset: u64be(entry, 0),
                        kind: info as u32,
                        symbol: symbols
                            .get((info >> 32) as usize)
                            .map_or_else(String::new, |s| s.name.clone()),
                        addend: u64be(entry, 16),
                    }
                })
                .collect()
        }

        /// The value of the first `.dynamic` entry with `tag`.
        pub fn dynamic(&self, tag: u64) -> Option<u64> {
            let section = self.find_section(".dynamic")?;
            self.contents(section)
                .as_chunks::<16>()
                .0
                .iter()
                .find(|entry| u64be(*entry, 0) == tag)
                .map(|entry| u64be(entry, 8))
        }

        /// The bytes at virtual address `addr`, when some section covers it.
        pub fn at(&self, addr: u64, len: usize) -> &[u8] {
            let section = self
                .sections
                .iter()
                .find(|s| s.addr != 0 && addr >= s.addr && addr + len as u64 <= s.addr + s.size)
                .unwrap_or_else(|| panic!("no section holds {addr:#x}"));
            let start = (section.offset + (addr - section.addr)) as usize;
            &self.data[start..start + len]
        }

        /// [`Self::at`], for an address that no section with contents may
        /// cover.
        fn try_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
            let section = self
                .sections
                .iter()
                .find(|s| s.addr != 0 && addr >= s.addr && addr + len as u64 <= s.addr + s.size)?;
            let start = (section.offset + (addr - section.addr)) as usize;
            (section.kind != 8).then(|| &self.data[start..start + len])
        }

        /// A processor that runs the image.
        pub fn cpu(&self) -> super::Cpu<'_> {
            super::Cpu::new(
                Box::new(|at| self.try_at(at, 4).map(|b| u32be(b, 0))),
                Box::new(|at| self.try_at(at, 8).map(|b| u64be(b, 0))),
            )
        }

        pub fn word(&self, addr: u64) -> u64 {
            u64be(self.at(addr, 8), 0)
        }

        pub fn insn(&self, addr: u64) -> u32 {
            u32be(self.at(addr, 4), 0)
        }

        /// The symbol `addr` is the start of, if any.
        pub fn symbol_at(&self, addr: u64) -> Option<&str> {
            self.symbols
                .iter()
                .find(|(_, s)| s.value == addr && s.shndx != 0)
                .map(|(name, _)| name.as_str())
        }
    }
}

/// `S + A` of the `bl` at `addr`: the sign-extended 24-bit displacement.
fn branch_target(image: &elf::Elf, addr: u64) -> u64 {
    let insn = image.insn(addr);
    assert_eq!(insn >> 26, 18, "{addr:#x}: not a b/bl: {insn:#010x}");
    let field = (insn & 0x03ff_fffc) as i32;
    let displacement = i64::from((field << 6) >> 6);
    addr.wrapping_add_signed(displacement)
}

/// The TOC pointer of the image: `.got` plus the ABI's 0x8000 bias, which
/// is also what `.TOC.` and every descriptor's second word hold.
fn toc_base(image: &elf::Elf) -> u64 {
    image.section(".got").addr + 0x8000
}

const FREESTANDING: &str = r#"
extern int add_qld(int a, int b);
extern int pick_qld(int index);
extern int table_qld[4];
int (*indirect_qld)(int, int) = add_qld;
static const char message_qld[] = "ok\n";

__attribute__((noinline)) int caller_qld(void) {
    return add_qld(pick_qld(2), pick_qld(1)) + (int)message_qld[0];
}

void _start(void) {
    caller_qld();
}
"#;

const LIBRARY: &str = r#"
int table_qld[4] = {1, 2, 3, 4};
int add_qld(int a, int b) { return a + b; }
int pick_qld(int index) { return table_qld[index & 3]; }
"#;

/// Links the two freestanding objects into `out` in `dir` with qld.
fn link_freestanding(tools: &Tools, dir: &Path, out: &str) -> elf::Elf {
    compile(tools, dir, "main.c", FREESTANDING, &["-O2"]);
    compile(tools, dir, "lib.c", LIBRARY, &["-O2"]);
    qld_ok(
        dir,
        &[
            "-m", "elf64ppc", "-o", out, "-e", "_start", "main.o", "lib.o",
        ],
    );
    elf::Elf::read(&dir.join(out))
}

/// The header says ELFv1, and `e_entry` is `_start`'s descriptor.
#[test]
fn the_entry_point_is_a_descriptor() {
    let tools = require!();
    let dir = scratch("entry");
    let image = link_freestanding(tools, &dir, "out");
    assert_eq!(image.e_flags & 3, 1, "e_flags must record ABI version 1");
    let opd = image.section(".opd");
    let start = image.symbols.get("_start").expect("no _start");
    assert_eq!(
        image.e_entry, start.value,
        "e_entry must be _start's symbol"
    );
    assert!(
        image.e_entry >= opd.addr && image.e_entry < opd.addr + opd.size,
        "e_entry {:#x} must be in .opd ({:#x}..{:#x})",
        image.e_entry,
        opd.addr,
        opd.addr + opd.size
    );
}

/// Every descriptor holds the function's code and the TOC pointer, and the
/// first `.got` word holds the TOC pointer too.
#[test]
fn descriptors_hold_the_code_and_the_toc() {
    let tools = require!();
    let dir = scratch("descriptors");
    let image = link_freestanding(tools, &dir, "out");
    let text = image.section(".text");
    let toc = toc_base(&image);
    assert_eq!(
        image.word(image.section(".got").addr),
        toc,
        "the first .got word is the TOC pointer"
    );
    if let Some(symbol) = image.symbols.get(".TOC.") {
        assert_eq!(symbol.value, toc, ".TOC. is .got + 0x8000");
    }
    for name in ["_start", "caller_qld", "add_qld", "pick_qld"] {
        let descriptor = image
            .symbols
            .get(name)
            .unwrap_or_else(|| panic!("no {name}"));
        let entry = image.word(descriptor.value);
        assert!(
            entry >= text.addr && entry < text.addr + text.size,
            "{name}: descriptor entry {entry:#x} must be in .text"
        );
        assert_eq!(
            image.word(descriptor.value + 8),
            toc,
            "{name}: the descriptor's second word is R_PPC64_TOC"
        );
    }
}

/// A `bl` reaches the code the descriptor points at, not the descriptor.
#[test]
fn calls_follow_the_descriptor() {
    let tools = require!();
    let dir = scratch("calls");
    let image = link_freestanding(tools, &dir, "out");
    let caller = image.word(image.symbols["caller_qld"].value);
    let mut called: BTreeMap<String, usize> = BTreeMap::new();
    // The callee entry points, by their descriptors.
    let entries: BTreeMap<u64, &str> = ["add_qld", "pick_qld", "caller_qld"]
        .into_iter()
        .map(|name| (image.word(image.symbols[name].value), name))
        .collect();
    for offset in (0..0x80).step_by(4) {
        let addr = caller + offset;
        let insn = image.insn(addr);
        if insn >> 26 != 18 || insn & 1 == 0 {
            continue; // not a `bl`
        }
        let target = branch_target(&image, addr);
        let name = entries.get(&target).unwrap_or_else(|| {
            panic!("bl at {addr:#x} goes to {target:#x}, which is no function's entry point")
        });
        *called.entry((*name).to_string()).or_default() += 1;
    }
    assert_eq!(
        called.get("pick_qld").copied(),
        Some(2),
        "two pick_qld calls"
    );
    assert_eq!(called.get("add_qld").copied(), Some(1), "one add_qld call");
}

/// A function pointer in data keeps the descriptor's address, unlike a
/// call.
#[test]
fn pointers_keep_the_descriptor() {
    let tools = require!();
    let dir = scratch("pointers");
    let image = link_freestanding(tools, &dir, "out");
    let pointer = image.symbols.get("indirect_qld").expect("no indirect_qld");
    assert_eq!(
        image.word(pointer.value),
        image.symbols["add_qld"].value,
        "a function pointer is the address of the descriptor"
    );
}

/// Assembly whose relocations name exactly the fields being checked: a
/// TOC-relative `addis`/`addi` pair, a DS-form `ld` through `.toc`, and
/// the halves of an absolute address.
const HALVES: &str = r#"
	.section ".opd","aw"
	.align 3
	.globl start_qld
	.type start_qld,@function
start_qld:
	.quad .Lcode_qld, .TOC.@tocbase, 0
	.text
.Lcode_qld:
	addis 3,2,target_qld@toc@ha
	addi  3,3,target_qld@toc@l
	addis 4,2,.Ltoc_qld@toc@ha
	ld    4,.Ltoc_qld@toc@l(4)
	lis   5,target_qld@highest
	ori   5,5,target_qld@higher
	blr
	.section ".toc","aw"
	.align 3
.Ltoc_qld:
	.quad target_qld
	.data
	.globl target_qld
	.align 3
target_qld:
	.quad 0x1234
"#;

/// A relocation whose field is 16 bits names that halfword, which is the
/// second half of a big-endian instruction: qld subtracts GNU ld's
/// `d_offset` before rewriting the instruction, so the `#ha` and `#lo` of
/// a TOC-relative pair land in the right place and compute the symbol's
/// address.
#[test]
fn sixteen_bit_fields_are_the_low_halfword() {
    let tools = require!();
    let dir = scratch("halves");
    compile(tools, &dir, "halves.s", HALVES, &[]);
    qld_ok(
        &dir,
        &["-m", "elf64ppc", "-o", "out", "-e", "start_qld", "halves.o"],
    );
    let image = elf::Elf::read(&dir.join("out"));
    let code = image.word(image.symbols["start_qld"].value);
    let toc = toc_base(&image);
    let target = image.symbols["target_qld"].value;

    let high = |addr: u64| i64::from(image.insn(addr) as u16 as i16) << 16;
    let low = |addr: u64| i64::from(image.insn(addr) as u16 as i16);
    // addis 3,2,target@toc@ha ; addi 3,3,target@toc@l
    assert_eq!(
        toc.wrapping_add_signed(high(code) + low(code + 4)),
        target,
        "the TOC-relative pair must compute target_qld ({target:#x})"
    );
    // addis 4,2,.Ltoc@toc@ha ; ld 4,.Ltoc@toc@l(4). The `.toc` entry holds
    // a non-preemptible address, so qld turns the load into the `addi` of
    // that address, as GNU ld and lld do; either way the value is
    // `target_qld`. The DS form keeps its low two bits, which the
    // relocation must not overwrite.
    let second = image.insn(code + 12);
    let value = toc.wrapping_add_signed(high(code + 8) + (low(code + 12) & !3));
    match second >> 26 {
        14 => assert_eq!(value, target, "the relaxed `addi` must compute target_qld"),
        58 => {
            assert_eq!(second & 3, 0, "`ld` keeps its DS opcode bits");
            assert_eq!(
                image.word(value),
                target,
                "the .toc entry the DS-form load reads must hold target_qld"
            );
        }
        opcode => panic!("unexpected instruction after the addis: opcode {opcode}"),
    }
    // lis 5,target@highest ; ori 5,5,target@higher
    let halves = ((image.insn(code + 16) as u64 & 0xffff) << 48)
        | ((image.insn(code + 20) as u64 & 0xffff) << 32);
    assert_eq!(
        halves,
        target & 0xffff_ffff_0000_0000,
        "the @highest and @higher halves must be the top of {target:#x}"
    );
}

/// GNU ld resolves the same calls to the same functions.
#[test]
fn calls_match_gnu_ld() {
    let tools = require!();
    let Some(reference) = &tools.reference else {
        let required =
            std::env::var_os("QLD_REQUIRE_TOOLS").is_some_and(|v| !v.is_empty() && v != "0");
        assert!(!required, "QLD_REQUIRE_TOOLS is set but GNU ld is missing");
        println!("SKIPPED: no powerpc64-linux-gnu-ld");
        return;
    };
    let dir = scratch("gnu");
    let ours = link_freestanding(tools, &dir, "out");
    run_ok(
        &dir,
        reference,
        &["-o", "out.gnu", "-e", "_start", "main.o", "lib.o"],
    );
    let theirs = elf::Elf::read(&dir.join("out.gnu"));
    assert_eq!(theirs.e_flags & 3, 1);
    let calls = |image: &elf::Elf| -> Vec<String> {
        let caller = image.word(image.symbols["caller_qld"].value);
        let entries: BTreeMap<u64, &str> = ["add_qld", "pick_qld", "caller_qld"]
            .into_iter()
            .map(|name| (image.word(image.symbols[name].value), name))
            .collect();
        (0..0x80)
            .step_by(4)
            .filter_map(|offset| {
                let addr = caller + offset;
                let insn = image.insn(addr);
                (insn >> 26 == 18 && insn & 1 == 1).then(|| {
                    let target = branch_target(image, addr);
                    entries
                        .get(&target)
                        .map_or_else(|| format!("{target:#x}"), |name| (*name).to_string())
                })
            })
            .collect()
    };
    assert_eq!(
        calls(&ours),
        calls(&theirs),
        "qld and GNU ld must call the same functions in the same order"
    );
    for name in ["add_qld", "pick_qld", "caller_qld", "_start"] {
        let ours_entry = ours.symbol_at(ours.word(ours.symbols[name].value));
        let theirs_entry = theirs.symbol_at(theirs.word(theirs.symbols[name].value));
        // Both linkers may or may not name the code address; when GNU ld
        // does, qld must agree.
        if let Some(expected) = theirs_entry {
            assert_eq!(
                ours_entry,
                Some(expected),
                "{name}: the descriptor must point at the same code"
            );
        }
    }
}

const R_PPC64_JMP_SLOT: u32 = 21;
const R_PPC64_RELATIVE: u32 = 22;
const R_PPC64_ADDR64: u32 = 38;
const R_PPC64_DTPMOD64: u32 = 68;
const R_PPC64_JMP_IREL: u32 = 247;
const DT_PLTRELSZ: u64 = 2;
const DT_PLTGOT: u64 = 3;
const DT_JMPREL: u64 = 23;
const DT_PPC64_GLINK: u64 = 0x7000_0000;
const DT_PPC64_OPD: u64 = 0x7000_0001;
const DT_PPC64_OPDSZ: u64 = 0x7000_0002;
/// `ld r2, 40(r1)`: the TOC restore after a call through a PLT stub.
const LD_R2_40_R1: u32 = 0xe841_0028;

/// The PLT entry (a function descriptor in `.got.plt`, the ABI's `.plt`)
/// the PLT call stub at `stub` jumps through: the stub saves the caller's
/// TOC pointer, loads the entry point and the callee's TOC pointer out of
/// the descriptor, and jumps. Both shapes qld writes are decoded.
fn stub_slot(image: &elf::Elf, stub: u64) -> u64 {
    let toc = toc_base(image);
    let word = |index: u64| image.insn(stub + index * 4);
    let low = |insn: u32| i64::from(insn as u16 as i16);
    assert_eq!(word(0), 0xf841_0028, "{stub:#x}: std r2, 40(r1)");
    assert_eq!(word(1) >> 16, 0x3d62, "{stub:#x}: addis r11, r2, ha");
    assert_eq!(word(2) >> 16, 0xe98b, "{stub:#x}: ld r12, lo(r11)");
    let slot = toc
        .wrapping_add_signed(low(word(1)) << 16)
        .wrapping_add_signed(low(word(2)));
    // `ldu` when the second word is out of reach of the same `addis`: the
    // load leaves the descriptor's address in r11.
    let update = word(2) & 3 == 1;
    let slot = if update { slot - 1 } else { slot };
    let second = if update { 8 } else { low(word(2)) + 8 };
    assert_eq!(word(3), 0x7d89_03a6, "{stub:#x}: mtctr r12");
    assert_eq!(word(4), 0x7d82_6278, "{stub:#x}: xor r2, r12, r12");
    assert_eq!(word(5), 0x7d6b_1214, "{stub:#x}: add r11, r11, r2");
    assert_eq!(word(6) >> 16, 0xe84b, "{stub:#x}: ld r2, lo+8(r11)");
    assert_eq!(
        low(word(6)),
        second,
        "{stub:#x}: the TOC pointer is the descriptor's second word"
    );
    assert_eq!(word(7), 0x4e80_0420, "{stub:#x}: bctr");
    slot
}

/// Assembly for a function as compilers before GCC 4 wrote it: descriptor
/// `name`, and code `.name`, both global.
fn dotted(name: &str, body: &str) -> String {
    format!(
        "\t.globl {name}, .{name}\n\t.type .{name}, @function\n\
         \t.section .opd, \"aw\"\n\t.p2align 3\n{name}:\n\
         \t.quad .{name}, .TOC.@tocbase, 0\n\t.size {name}, 24\n\
         \t.text\n\t.p2align 2\n.{name}:\n{body}\tblr\n"
    )
}

#[test]
fn powerpc64_version_patterns_follow_the_dotsyms_setting_at_each_option() {
    let tools = require!();
    let dir = scratch("dot-patterns");
    let source = "\t.abiversion 1\n".to_string()
        + &dotted("alpha", "")
        + &dotted("beta", "")
        + &dotted("gamma", "")
        + "\t.data\n\t.globl datum\ndatum: .quad 1\n";
    compile(tools, &dir, "names.s", &source, &[]);
    fs::write(
        dir.join("exports.map"),
        "API { global: alpha; be*; datum; local: *; };",
    )
    .unwrap();
    fs::write(dir.join("beta.list"), "{ beta; };").unwrap();
    fs::write(dir.join("gamma.list"), "{ gamma; };").unwrap();
    let mut linkers = vec![PathBuf::from(env!("CARGO_BIN_EXE_qld"))];
    linkers.extend(tools.reference.iter().cloned());
    for linker in linkers {
        let defined = |args: &[&str]| {
            run_ok(&dir, &linker, &[args, &["-o", "out", "names.o"]].concat());
            let mut names: Vec<_> = elf::Elf::read(&dir.join("out"))
                .dynsym()
                .into_iter()
                .map(|s| s.name)
                .filter(|s| !s.is_empty() && s != "API")
                .collect();
            names.sort();
            names
        };
        let script = "--version-script=exports.map";
        let on = "--dotsyms";
        let off = "--no-dotsyms";
        // An implicit .datum must not require a second definition.
        for args in [
            &["-shared", "--no-undefined-version", script][..],
            &["-shared", off, on, script],
            &["-shared", script, off],
        ] {
            assert_eq!(
                defined(args),
                [".alpha", ".beta", "alpha", "beta", "datum"],
                "{linker:?} {args:?}"
            );
        }
        assert_eq!(
            defined(&["-shared", off, script, on]),
            ["alpha", "beta", "datum"],
            "{linker:?}"
        );
        assert_eq!(
            defined(&[
                "-pie",
                "-e",
                "alpha",
                "--export-dynamic-symbol=alpha",
                off,
                "--dynamic-list=beta.list",
                on,
                "--export-dynamic-symbol-list=gamma.list",
            ]),
            [".alpha", ".gamma", "alpha", "beta", "gamma"],
            "{linker:?}"
        );
    }
}

/// Calls to `.name`, the code of `name`: a preemptible one binds through
/// the descriptor's symbol, and one nothing defines is the code of a
/// function that has only a descriptor symbol. As GNU ld does, the output
/// neither exports nor imports a code symbol without a descriptor.
#[test]
fn dot_symbols_stand_for_their_descriptors() {
    let tools = require!();
    let dir = scratch("dot-symbols");
    let head = "\t.abiversion 1\n";
    let call = |name: &str| format!("\tbl {name}\n\tnop\n");
    let library = [
        head.to_string(),
        dotted("inner", "\tli 3, 40\n"),
        dotted("outer", &(call(".inner") + &call("inner"))),
        dotted("hid", "\tli 3, 1\n"),
        "\t.hidden hid, .hid\n".to_string(),
        dotted("user", &(call(".hid") + &call(".bare"))),
        "\t.globl .bare\n\t.type .bare, @function\n.bare:\n\tblr\n".to_string(),
    ]
    .concat();
    compile(tools, &dir, "lib.s", &library, &[]);
    // Only the descriptor has a symbol, as current compilers write it.
    compile(
        tools,
        &dir,
        "modern.s",
        "\t.abiversion 1\n\t.globl modern\n\t.type modern, @function\n\
         \t.section .opd, \"aw\"\n\t.p2align 3\nmodern:\n\
         \t.quad .L.modern, .TOC.@tocbase, 0\n\t.size modern, 24\n\
         \t.text\n\tnop\n.L.modern:\n\tblr\n",
        &[],
    );
    let main = head.to_string()
        + &dotted("_start", &(call(".outer") + &call(".modern")))
        + "\t.data\n\t.p2align 3\n\t.globl pointer\npointer:\n\t.quad .modern\n";
    compile(tools, &dir, "main.s", &main, &[]);

    let slots = |image: &elf::Elf| -> Vec<(String, u64)> {
        image
            .relocs(".rela.plt")
            .into_iter()
            .map(|r| (r.symbol, r.offset))
            .collect()
    };
    let names = |image: &elf::Elf| -> Vec<(String, bool, u8)> {
        let mut names: Vec<_> = image
            .dynsym()
            .into_iter()
            .filter(|s| !s.name.is_empty())
            .map(|s| (s.name, s.shndx != 0, s.kind))
            .collect();
        names.sort();
        names
    };
    let mut linkers = vec![(
        PathBuf::from(env!("CARGO_BIN_EXE_qld")),
        vec!["-m", "elf64ppc"],
    )];
    if let Some(ld) = &tools.reference {
        linkers.push((ld.clone(), Vec::new()));
    }
    for (linker, mode) in &linkers {
        let link = |args: &[&str]| run_ok(&dir, linker, &[mode, args].concat());
        link(&["-shared", "-soname", "lib.so", "-o", "lib.so", "lib.o"]);
        link(&["-o", "exe", "main.o", "modern.o", "lib.so"]);
        link(&[
            "-shared",
            "-soname",
            "modern.so",
            "-o",
            "modern.so",
            "modern.o",
        ]);
        let main = ["-o", "exe2", "main.o", "modern.so", "lib.so"];
        link(&main);
        let lib = elf::Elf::read(&dir.join("lib.so"));
        let exe = elf::Elf::read(&dir.join("exe"));
        let exe2 = elf::Elf::read(&dir.join("exe2"));
        let modern = elf::Elf::read(&dir.join("modern.so"));
        let what = linker.display();
        let bound = slots(&lib);
        assert_eq!(bound.len(), 1, "{what}: {bound:?}");
        assert_eq!(bound[0].0, "inner", "{what}");
        let function = |name: &str, defined: bool| (name.to_string(), defined, 2);
        assert_eq!(
            names(&lib),
            [
                function(".inner", true),
                function(".outer", true),
                function(".user", true),
                function("inner", true),
                function("outer", true),
                function("user", true),
            ],
            "{what}"
        );
        assert_eq!(names(&modern), [function("modern", true)], "{what}");
        assert_eq!(names(&exe), [function("outer", false)], "{what}");
        assert_eq!(
            slots(&exe).iter().map(|s| &s.0).collect::<Vec<_>>(),
            ["outer"],
            "{what}"
        );
        let mut both: Vec<String> = slots(&exe2).into_iter().map(|s| s.0).collect();
        both.sort();
        assert_eq!(both, ["modern", "outer"], "{what}");
        // The pointer is to the code, not to the descriptor.
        let code = exe.word(exe.symbols["modern"].value);
        assert_eq!(exe.word(exe.symbols["pointer"].value), code, "{what}");
        assert_eq!(calls_of(&exe, "_start")[1].1, code, "{what}");
        if mode.is_empty() {
            continue; // GNU ld's stubs have other shapes.
        }
        for (_, target) in calls_of(&lib, "outer") {
            assert_eq!(stub_slot(&lib, target), bound[0].1);
        }
        let user = calls_of(&lib, "user");
        let text = lib.section(".text");
        for (at, target) in user {
            let direct = (text.addr..text.addr + text.size).contains(&target);
            assert!(direct, "direct call at {at:#x}");
        }
        assert_eq!(
            stub_slot(&exe, calls_of(&exe, "_start")[0].1),
            slots(&exe)[0].1
        );
    }
}

/// `--plt-align`, `--plt-static-chain` and `--no-plt-thread-safe` change
/// the call stubs. (GNU ld 2.42 writes the same instructions after the
/// first two, which it lays out per stub.)
#[test]
fn plt_options_change_the_stubs() {
    let tools = require!();
    let dir = scratch("plt-options");
    let source =
        "\t.abiversion 1\n".to_string() + &dotted("user", "\tbl one\n\tnop\n\tbl two\n\tnop\n");
    compile(tools, &dir, "user.s", &source, &[]);
    let stubs = |options: &[&str]| {
        let mut args = vec!["-m", "elf64ppc", "-shared", "-o", "user.so", "user.o"];
        args.extend_from_slice(options);
        qld_ok(&dir, &args);
        let image = elf::Elf::read(&dir.join("user.so"));
        let calls: Vec<u64> = calls_of(&image, "user").iter().map(|c| c.1).collect();
        // From `mtctr` to `bctr`: which registers are set, in order.
        let mut words = Vec::new();
        for at in (calls[0] + 12..).step_by(4) {
            let word = image.insn(at);
            words.push(if word >> 26 == 58 { word >> 16 } else { word });
            if word == 0x4e80_0420 {
                break;
            }
        }
        (calls, words)
    };
    const MTCTR: u32 = 0x7d89_03a6;
    const XOR: u32 = 0x7d82_6278;
    const ADD: u32 = 0x7d6b_1214;
    const LD_R2: u32 = 0xe84b;
    const LD_R11: u32 = 0xe96b;
    const BCTR: u32 = 0x4e80_0420;
    let (calls, words) = stubs(&[]);
    assert_eq!(words, [MTCTR, XOR, ADD, LD_R2, BCTR]);
    assert_eq!(calls[1] - calls[0], 32);
    assert_eq!(stubs(&["--plt-thread-safe"]).1, words);
    let (calls, words) = stubs(&["--no-plt-thread-safe"]);
    assert_eq!(words, [MTCTR, LD_R2, BCTR]);
    assert_eq!(calls[1] - calls[0], 24);
    let (calls, words) = stubs(&["--plt-static-chain"]);
    assert_eq!(words, [MTCTR, XOR, ADD, LD_R2, LD_R11, BCTR]);
    assert_eq!(calls[1] - calls[0], 36);
    assert_eq!(
        stubs(&["--plt-static-chain", "--no-plt-static-chain"])
            .1
            .len(),
        5
    );
    let (calls, _) = stubs(&["--plt-align=6", "--plt-static-chain"]);
    assert_eq!((calls[0] % 64, calls[1] - calls[0]), (0, 64));
    // No stub crosses a 32-byte boundary it need not.
    let (calls, _) = stubs(&["--plt-align=-5", "--no-plt-thread-safe"]);
    assert_eq!((calls[0] % 32, calls[1] - calls[0]), (0, 32));
}

/// The `bl`s of the function whose descriptor is `name`, up to its `blr`:
/// `(address, target)`.
fn calls_of(image: &elf::Elf, name: &str) -> Vec<(u64, u64)> {
    let entry = image.word(image.symbols[name].value);
    let mut calls = Vec::new();
    for addr in (entry..entry + 0x200).step_by(4) {
        let insn = image.insn(addr);
        if insn == 0x4e80_0020 {
            break; // blr
        }
        if insn >> 26 == 18 && insn & 1 == 1 {
            calls.push((addr, branch_target(image, addr)));
        }
    }
    calls
}

/// What the dynamic linker needs to bind the PLT lazily, as glibc's
/// `elf_machine_runtime_setup` reads it: `DT_PLTGOT` is the PLT, whose
/// first three doublewords are its own, then one descriptor per
/// `R_PPC64_JMP_SLOT`; `DT_PPC64_GLINK` is 32 bytes before the lazy entry
/// of PLT index 0, and lazy entry `i` loads `i` into `r0` and branches to
/// the resolver stub, which finds the PLT through the doubleword at the
/// start of `.glink`. Returns the PLT slot of each bound symbol.
fn check_lazy_binding(image: &elf::Elf) -> BTreeMap<String, u64> {
    let plt = image.section(".got.plt");
    let glink = image.section(".plt");
    assert_eq!(image.dynamic(DT_PLTGOT), Some(plt.addr), "DT_PLTGOT");
    let slots = image.relocs(".rela.plt");
    assert_eq!(
        image.dynamic(DT_JMPREL),
        Some(image.section(".rela.plt").addr)
    );
    assert_eq!(
        image.dynamic(DT_PLTRELSZ),
        Some(slots.len() as u64 * 24),
        "DT_PLTRELSZ counts the JMP_SLOT relocations"
    );
    // __glink_PLTresolve: the PLT's distance from the label the `bcl`
    // leaves in the link register, then the code.
    assert_eq!(
        image.word(glink.addr),
        plt.addr.wrapping_sub(glink.addr + 16),
        "the first .glink doubleword locates the PLT"
    );
    let resolver = [
        0x7d88_02a6u32, // mflr r12
        0x429f_0005,    // bcl 20, 31, 1f
        0x7d68_02a6,    // 1: mflr r11
        0xe84b_fff0,    // ld r2, -16(r11)
        0x7d88_03a6,    // mtlr r12
        0x7d62_5a14,    // add r11, r2, r11
        0xe98b_0000,    // ld r12, 0(r11)
        0xe84b_0008,    // ld r2, 8(r11)
        0x7d89_03a6,    // mtctr r12
        0xe96b_0010,    // ld r11, 16(r11)
        0x4e80_0420,    // bctr
    ];
    for (index, expected) in resolver.iter().enumerate() {
        assert_eq!(
            image.insn(glink.addr + 8 + index as u64 * 4),
            *expected,
            "__glink_PLTresolve instruction {index}"
        );
    }
    let first = image
        .dynamic(DT_PPC64_GLINK)
        .expect("a lazily bound output has DT_PPC64_GLINK")
        + 32;
    assert_eq!(first, glink.addr + 52, "the lazy entries follow the stub");
    let mut entry = first;
    let mut bound = BTreeMap::new();
    for (index, slot) in slots.iter().enumerate() {
        assert_eq!(slot.kind, R_PPC64_JMP_SLOT, "{}", slot.symbol);
        assert_eq!(
            slot.offset,
            plt.addr + 24 * (index as u64 + 1),
            "{}: PLT entry {index} follows the three reserved doublewords",
            slot.symbol
        );
        assert_eq!(slot.addend, 0);
        // glibc's `GLINK_ENTRY_WORDS`: two instructions, three from
        // index 0x8000 on.
        let branch = if index < 0x8000 {
            assert_eq!(
                image.insn(entry),
                0x3800_0000 | index as u32,
                "li r0, {index}"
            );
            entry + 4
        } else {
            assert_eq!(
                image.insn(entry),
                0x3c00_0000 | (index as u32 >> 16),
                "lis r0"
            );
            assert_eq!(
                image.insn(entry + 4),
                0x6000_0000 | (index as u32 & 0xffff),
                "ori r0, r0"
            );
            entry + 8
        };
        assert_eq!(
            branch_target(image, branch),
            glink.addr + 8,
            "lazy entry {index} branches to __glink_PLTresolve"
        );
        assert_eq!(image.insn(branch) & 1, 0, "b, not bl");
        entry = branch + 4;
        bound.insert(slot.symbol.clone(), slot.offset);
    }
    assert_eq!(entry, glink.addr + glink.size, ".glink holds nothing else");
    assert_eq!(
        plt.size,
        24 * (slots.len() as u64 + 1),
        "the PLT is the reserved descriptor and one per JMP_SLOT"
    );
    assert!(
        image
            .at(plt.addr, plt.size as usize)
            .iter()
            .all(|b| *b == 0),
        "the dynamic linker fills the PLT"
    );
    bound
}

const SHARED: &str = r#"
extern int ext1_qld(int);
extern int ext2_qld(int);
int shared_data_qld = 7;
__attribute__((noinline)) int helper_qld(int x) { return x + shared_data_qld; }
int api_qld(int x) { return helper_qld(ext1_qld(x)) + ext2_qld(x); }
int (*pointer_qld)(int) = helper_qld;
"#;

/// A shared object: calls to preemptible functions, the library's own
/// included, go through PLT call stubs that load a function descriptor the
/// dynamic linker fills, and restore the TOC pointer afterwards.
#[test]
fn shared_objects_call_through_the_plt() {
    let tools = require!();
    let dir = scratch("shared");
    compile(tools, &dir, "lib.c", SHARED, &["-O2", "-fPIC"]);
    qld_ok(
        &dir,
        &["-m", "elf64ppc", "-shared", "-o", "lib.so", "lib.o"],
    );
    let image = elf::Elf::read(&dir.join("lib.so"));
    let bound = check_lazy_binding(&image);
    assert_eq!(
        bound.keys().map(String::as_str).collect::<Vec<_>>(),
        ["ext1_qld", "ext2_qld", "helper_qld"],
        "one PLT entry per called preemptible function"
    );
    let stubs = image.section(".plt.sec");
    let by_slot: BTreeMap<u64, &str> = bound.iter().map(|(n, s)| (*s, n.as_str())).collect();
    let mut called: Vec<&str> = calls_of(&image, "api_qld")
        .into_iter()
        .map(|(addr, target)| {
            assert!(
                target >= stubs.addr && target < stubs.addr + stubs.size,
                "bl at {addr:#x} must reach a PLT call stub, not {target:#x}"
            );
            assert_eq!((target - stubs.addr) % 32, 0, "stubs are 32 bytes");
            assert_eq!(
                image.insn(addr + 4),
                LD_R2_40_R1,
                "the nop after the call at {addr:#x} restores the TOC pointer"
            );
            by_slot[&stub_slot(&image, target)]
        })
        .collect();
    // The compiler chooses the order of the two operands' calls.
    called.sort_unstable();
    assert_eq!(called, ["ext1_qld", "ext2_qld", "helper_qld"]);
}

/// In position-independent output a function descriptor is relocated by
/// the dynamic linker: `R_PPC64_RELATIVE` on the entry point and on the TOC
/// pointer. There is no `DT_PPC64_OPD` or `DT_PPC64_OPDSZ` (GNU ld writes
/// neither), and a pointer to a preemptible function is bound by name.
#[test]
fn descriptors_are_relocated_in_pic_output() {
    let tools = require!();
    let dir = scratch("opd-pic");
    compile(tools, &dir, "lib.c", SHARED, &["-O2", "-fPIC"]);
    qld_ok(
        &dir,
        &["-m", "elf64ppc", "-shared", "-o", "lib.so", "lib.o"],
    );
    let image = elf::Elf::read(&dir.join("lib.so"));
    let opd = image.section(".opd");
    let text = image.section(".text");
    assert_eq!(image.dynamic(DT_PPC64_OPD), None);
    assert_eq!(image.dynamic(DT_PPC64_OPDSZ), None);
    let relocs = image.relocs(".rela.dyn");
    let relative = |at: u64| {
        relocs
            .iter()
            .find(|r| r.offset == at)
            .filter(|r| r.kind == R_PPC64_RELATIVE)
            .map(|r| r.addend)
    };
    let dynsym = image.dynsym();
    for name in ["api_qld", "helper_qld"] {
        let symbol = dynsym
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("{name} is not exported"));
        assert!(
            symbol.value >= opd.addr && symbol.value < opd.addr + opd.size,
            "{name}: a function symbol is its descriptor"
        );
        let entry = relative(symbol.value)
            .unwrap_or_else(|| panic!("{name}: no R_PPC64_RELATIVE on the entry point"));
        assert!(
            entry >= text.addr && entry < text.addr + text.size,
            "{name}: the entry point {entry:#x} must be in .text"
        );
        assert_eq!(
            relative(symbol.value + 8),
            Some(toc_base(&image)),
            "{name}: R_PPC64_RELATIVE on the TOC pointer"
        );
    }
    let pointer = dynsym.iter().find(|s| s.name == "pointer_qld").unwrap();
    let bound = relocs
        .iter()
        .find(|r| r.offset == pointer.value)
        .expect("the function pointer needs a dynamic relocation");
    assert_eq!(
        (bound.kind, bound.symbol.as_str(), bound.addend),
        (R_PPC64_ADDR64, "helper_qld", 0)
    );
}

const CLIENT: &str = r#"
extern int api_qld(int);
extern int helper_qld(int);
int (*client_pointer_qld)(int) = helper_qld;
__attribute__((noinline)) int client_qld(int x) { return api_qld(x) + client_pointer_qld(x); }
void _start(void) { client_qld(1); for (;;) {} }
"#;

/// Executables against a shared library, position-dependent and PIE: the
/// call goes through a PLT stub, and the address of a library function is
/// that of its descriptor in the library, which only the dynamic linker
/// knows, so the pointer gets an `R_PPC64_ADDR64` and the undefined symbol
/// keeps the value 0 (ELFv1 has no canonical PLT entries).
#[test]
fn executables_bind_library_functions() {
    let tools = require!();
    let dir = scratch("client");
    compile(tools, &dir, "lib.c", SHARED, &["-O2", "-fPIC"]);
    qld_ok(
        &dir,
        &[
            "-m",
            "elf64ppc",
            "-shared",
            "-soname",
            "lib.so",
            "-o",
            "lib.so",
            "lib.o",
            "--allow-shlib-undefined",
        ],
    );
    for (pic, out, extra) in [("-fno-pic", "exe", ""), ("-fPIE", "pie", "-pie")] {
        let object = format!("{out}.o");
        compile(tools, &dir, &format!("{out}.c"), CLIENT, &["-O2", pic]);
        let mut args = vec!["-m", "elf64ppc", "-o", out, &object, "lib.so"];
        args.push("--allow-shlib-undefined");
        if !extra.is_empty() {
            args.push(extra);
        }
        qld_ok(&dir, &args);
        let image = elf::Elf::read(&dir.join(out));
        let interp = image.section(".interp");
        assert_eq!(
            image.at(interp.addr, interp.size as usize),
            b"/lib64/ld64.so.1\0"
        );
        let bound = check_lazy_binding(&image);
        assert_eq!(
            bound.keys().map(String::as_str).collect::<Vec<_>>(),
            ["api_qld"],
            "{out}"
        );
        let calls = calls_of(&image, "client_qld");
        assert_eq!(
            calls.len(),
            1,
            "{out}: the other call is through the pointer"
        );
        assert_eq!(
            stub_slot(&image, calls[0].1),
            bound["api_qld"],
            "{out}: the call goes through api_qld's PLT entry"
        );
        assert_eq!(image.insn(calls[0].0 + 4), LD_R2_40_R1);
        let pointer = image.symbols["client_pointer_qld"].value;
        let relocs = image.relocs(".rela.dyn");
        let bound = relocs
            .iter()
            .find(|r| r.offset == pointer)
            .unwrap_or_else(|| panic!("{out}: the function pointer needs a relocation"));
        assert_eq!(
            (bound.kind, bound.symbol.as_str(), bound.addend),
            (R_PPC64_ADDR64, "helper_qld", 0),
            "{out}"
        );
        for symbol in image.dynsym() {
            if symbol.name == "api_qld" || symbol.name == "helper_qld" {
                assert_eq!(
                    (symbol.value, symbol.shndx),
                    (0, 0),
                    "{out}: {} stays undefined, with no canonical PLT address",
                    symbol.name
                );
            }
        }
        // A PIE's own descriptors are relocated; a position-dependent
        // executable's are final.
        let opd = image.section(".opd");
        let relative = relocs
            .iter()
            .filter(|r| r.kind == R_PPC64_RELATIVE)
            .filter(|r| r.offset >= opd.addr && r.offset < opd.addr + opd.size)
            .count();
        assert_eq!(relative, if extra.is_empty() { 0 } else { 4 }, "{out}");
    }
}

/// From PLT index 0x8000 on, a lazy `.glink` entry needs three instructions
/// to load the index, which is how glibc counts them; and a stub whose PLT
/// entry straddles a 64 KiB boundary of the TOC forms the address with an
/// `ldu`.
#[test]
fn large_plts_use_long_lazy_entries() {
    let tools = require!();
    let dir = scratch("large-plt");
    const COUNT: usize = 0x8003;
    let mut source = String::from("\t.abiversion 1\n\t.text\n\t.globl caller_qld\ncaller_qld:\n");
    for index in 0..COUNT {
        source.push_str(&format!("\tbl f{index}_qld\n\tnop\n"));
    }
    source.push_str("\tblr\n");
    compile(tools, &dir, "many.s", &source, &[]);
    qld_ok(
        &dir,
        &["-m", "elf64ppc", "-shared", "-o", "many.so", "many.o"],
    );
    let image = elf::Elf::read(&dir.join("many.so"));
    let bound = check_lazy_binding(&image);
    assert_eq!(bound.len(), COUNT);
    let glink = image.section(".plt");
    assert_eq!(glink.size, 52 + 8 * 0x8000 + 12 * 3);
    let stubs = image.section(".plt.sec");
    assert_eq!(stubs.size, 32 * COUNT as u64);
    let mut slots: Vec<u64> = (0..COUNT as u64)
        .map(|index| stub_slot(&image, stubs.addr + 32 * index))
        .collect();
    let with_update = (0..COUNT as u64)
        .filter(|index| image.insn(stubs.addr + 32 * index + 8) & 3 == 1)
        .count();
    assert!(
        with_update > 0,
        "some PLT entry must straddle a 64 KiB boundary"
    );
    slots.sort_unstable();
    let mut expected: Vec<u64> = bound.values().copied().collect();
    expected.sort_unstable();
    assert_eq!(slots, expected, "every stub loads its own PLT entry");
    // The calls reach the stubs in order, each followed by the restore.
    let caller = image.symbols["caller_qld"].value;
    for index in [0u64, 1, 0x7fff, 0x8000, 0x8002] {
        let call = caller + 8 * index;
        assert_eq!(branch_target(&image, call), stubs.addr + 32 * index);
        assert_eq!(image.insn(call + 4), LD_R2_40_R1);
    }
}

/// An IFUNC, its address taken three ways (a `.toc` entry, a GOT entry and
/// a data word), and called.
const IFUNC: &str = r#"
	.abiversion 1
	.section .opd,"aw",@progbits
	.p2align 3
	.globl pick_qld
	.type pick_qld,@gnu_indirect_function
pick_qld:
	.quad .Lresolve, .TOC.@tocbase, 0
	.type two_qld,@function
two_qld:
	.quad .Ltwo, .TOC.@tocbase, 0
	.globl _start
	.type _start,@function
_start:
	.quad .Lstart, .TOC.@tocbase, 0
	.text
.Lresolve:
	addis 3,2,.LCtwo@toc@ha
	ld 3,.LCtwo@toc@l(3)
	blr
.Ltwo:
	li 3,2
	blr
.Lstart:
	bl pick_qld
	nop
	addis 9,2,.LCpick@toc@ha
	ld 9,.LCpick@toc@l(9)
	addis 10,2,pick_qld@got@ha
	ld 10,pick_qld@got@l(10)
	b .
	.section .toc,"aw",@progbits
.LCtwo:
	.tc two_qld[TC],two_qld
.LCpick:
	.tc pick_qld[TC],pick_qld
	.data
	.globl pointer_qld
pointer_qld:
	.quad pick_qld
"#;

/// The address of an ELFv1 IFUNC is a function descriptor like any other
/// function's: its PLT entry, which `R_PPC64_JMP_IREL` fills at startup
/// with the descriptor the resolver returns (GNU ld's `.iplt`). Calls go
/// through the ordinary PLT call stub for that entry, so a call and a
/// pointer reach the same function.
#[test]
fn an_ifunc_address_is_its_plt_descriptor() {
    let tools = require!();
    let dir = scratch("ifunc");
    compile(tools, &dir, "ifunc.s", IFUNC, &[]);
    for (out, extra) in [("static", "-static"), ("pie", "-pie")] {
        qld_ok(&dir, &["-m", "elf64ppc", extra, "-o", out, "ifunc.o"]);
        let image = elf::Elf::read(&dir.join(out));
        let pie = extra == "-pie";
        let relocs = image.relocs(if pie { ".rela.dyn" } else { ".rela.plt" });
        let fills: Vec<&elf::Rela> = relocs
            .iter()
            .filter(|r| r.kind == R_PPC64_JMP_IREL)
            .collect();
        assert_eq!(fills.len(), 1, "{out}: one R_PPC64_JMP_IREL");
        let descriptor = fills[0].offset;
        assert_eq!(
            fills[0].addend, image.symbols["pick_qld"].value,
            "{out}: the addend is the resolver's descriptor"
        );
        let plt = image.section(".got.plt");
        assert!(
            descriptor >= plt.addr && descriptor + 24 <= plt.addr + plt.size,
            "{out}: the descriptor is a PLT entry"
        );
        // The call.
        let start = image.word(image.symbols["_start"].value);
        let stub = branch_target(&image, start);
        assert_eq!(
            stub_slot(&image, stub),
            descriptor,
            "{out}: the call's stub"
        );
        assert_eq!(image.insn(start + 4), LD_R2_40_R1);
        // The three pointers: `.toc` (the `ld` at +12), the GOT (+20), data.
        let toc = toc_base(&image);
        let loaded = |at: u64| {
            let insn = image.insn(start + at);
            assert_eq!(insn >> 26, 58, "{out}: ld at +{at}");
            toc.wrapping_add_signed(i64::from(insn as u16 as i16 & !3))
        };
        for (what, word) in [
            ("the .toc entry", loaded(12)),
            ("the GOT entry", loaded(20)),
            ("the data word", image.symbols["pointer_qld"].value),
        ] {
            if pie {
                let relative = relocs
                    .iter()
                    .find(|r| r.offset == word)
                    .unwrap_or_else(|| panic!("{out}: {what} needs a relocation"));
                assert_eq!(
                    (relative.kind, relative.addend),
                    (R_PPC64_RELATIVE, descriptor),
                    "{out}: {what}"
                );
            } else {
                assert_eq!(image.word(word), descriptor, "{out}: {what}");
            }
        }
    }
}

const TLS_LIBRARY: &str = r#"
__thread int counter_qld = 5;
int bump_qld(void) { return ++counter_qld; }
"#;

/// General-dynamic TLS in a shared object: the module and offset pair in
/// the GOT, and `__tls_get_addr` called through the PLT.
#[test]
fn shared_objects_keep_general_dynamic_tls() {
    let tools = require!();
    let dir = scratch("tls");
    compile(tools, &dir, "tls.c", TLS_LIBRARY, &["-O2", "-fPIC"]);
    qld_ok(
        &dir,
        &["-m", "elf64ppc", "-shared", "-o", "tls.so", "tls.o"],
    );
    let image = elf::Elf::read(&dir.join("tls.so"));
    let bound = check_lazy_binding(&image);
    assert!(bound.contains_key("__tls_get_addr"), "{bound:?}");
    let got = image.section(".got");
    let module = image
        .relocs(".rela.dyn")
        .into_iter()
        .find(|r| r.kind == R_PPC64_DTPMOD64)
        .expect("the GOT pair needs R_PPC64_DTPMOD64");
    assert_eq!(module.symbol, "counter_qld");
    assert!(module.offset >= got.addr && module.offset < got.addr + got.size);
    let calls = calls_of(&image, "bump_qld");
    assert_eq!(calls.len(), 1);
    assert_eq!(stub_slot(&image, calls[0].1), bound["__tls_get_addr"]);
    assert_eq!(image.insn(calls[0].0 + 4), LD_R2_40_R1);
}

/// What ELFv1 cannot express is diagnosed: the address of a library
/// function in read-only data of a position-dependent executable would
/// have to be a PLT entry's code, which is not a function address in this
/// ABI.
#[test]
fn a_read_only_library_function_address_is_refused() {
    let tools = require!();
    let dir = scratch("canonical");
    compile(tools, &dir, "lib.c", SHARED, &["-O2", "-fPIC"]);
    qld_ok(
        &dir,
        &[
            "-m",
            "elf64ppc",
            "-shared",
            "-o",
            "lib.so",
            "lib.o",
            "--allow-shlib-undefined",
        ],
    );
    let source = "\t.abiversion 1\n\t.section .rodata\n\t.quad helper_qld\n";
    compile(tools, &dir, "ro.s", source, &[]);
    let output = qld(
        &dir,
        &[
            "-m",
            "elf64ppc",
            "-o",
            "out",
            "ro.o",
            "lib.so",
            "--allow-shlib-undefined",
        ],
    );
    assert!(!output.status.success(), "the link must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("helper_qld"), "{stderr}");
}

/// `.toc` is folded into `.got`, as GNU ld's `elf64ppc` script does
/// (`*(.got .toc)`), so every entry is within reach of the TOC pointer.
#[test]
fn the_toc_is_part_of_the_got() {
    let tools = require!();
    let dir = scratch("toc-in-got");
    compile(tools, &dir, "lib.c", SHARED, &["-O2", "-fPIC"]);
    qld_ok(
        &dir,
        &["-m", "elf64ppc", "-shared", "-o", "lib.so", "lib.o"],
    );
    let image = elf::Elf::read(&dir.join("lib.so"));
    assert!(image.find_section(".toc").is_none(), ".toc must be in .got");
    // The compiler's `.toc` entry for `shared_data_qld` is a word of
    // `.got`, after the TOC pointer's own.
    let got = image.section(".got");
    assert!(
        image.relocs(".rela.dyn").iter().any(|r| {
            r.offset > got.addr
                && r.offset < got.addr + got.size
                && r.kind == R_PPC64_ADDR64
                && r.symbol == "shared_data_qld"
        }),
        "the .toc entry for shared_data_qld must be relocated inside .got"
    );
}

const COLLECTED: &str = r#"
int live_data_qld = 42;
int dead_data_qld = 13;
volatile int sink_qld;
__attribute__((noinline)) int live_function_qld(void) { return live_data_qld; }
__attribute__((noinline)) int dead_function_qld(void) { return dead_data_qld; }
__attribute__((noinline)) int pointed_function_qld(void) { return 1; }
int (*pointer_qld)(void) = pointed_function_qld;
void _start(void) {
    sink_qld = live_function_qld() + pointer_qld();
    for (;;) {}
}
"#;

/// `--gc-sections`: `.opd` holds the descriptors of all of an object's
/// functions, so a function is kept by the references to its descriptor (a
/// call, a pointer), not by `.opd`. The dead function goes with the data
/// only it reads, its symbol and its descriptor. With `--no-opd-optimize`
/// the descriptor stays, zeroed and without dynamic relocations.
#[test]
fn gc_sections_follows_descriptors() {
    let tools = require!();
    let dir = scratch("gc");
    let flags = ["-O2", "-ffunction-sections", "-fdata-sections"];
    compile(tools, &dir, "exe.c", COLLECTED, &flags);
    let mut pie_flags = flags.to_vec();
    pie_flags.push("-fPIE");
    compile(tools, &dir, "pie.c", COLLECTED, &pie_flags);
    for (out, object, extra, keep) in [
        ("exe", "exe.o", "-static", false),
        ("pie", "pie.o", "-pie", false),
        ("exe-keep", "exe.o", "-static", true),
        ("pie-keep", "pie.o", "-pie", true),
    ] {
        let mut args = vec!["-m", "elf64ppc", "--gc-sections", extra, "-o", out, object];
        if keep {
            args.push("--no-opd-optimize");
        }
        qld_ok(&dir, &args);
        let image = elf::Elf::read(&dir.join(out));
        for name in [
            "live_function_qld",
            "pointed_function_qld",
            "live_data_qld",
            "_start",
        ] {
            assert!(image.symbols.contains_key(name), "{out}: {name} must stay");
        }
        for name in ["dead_function_qld", "dead_data_qld"] {
            assert!(!image.symbols.contains_key(name), "{out}: {name} must go");
        }
        let opd = image.section(".opd");
        let text = image.section(".text");
        let descriptors = if keep { 4 } else { 3 };
        assert_eq!(opd.size, descriptors * 24, "{out}: the size of .opd");
        let relocs = image.relocs(".rela.dyn");
        let mut dead = 0;
        for descriptor in (opd.addr..opd.addr + opd.size).step_by(24) {
            let relocated = relocs
                .iter()
                .filter(|r| r.offset >= descriptor && r.offset < descriptor + 24)
                .count();
            if image.symbol_at(descriptor).is_none() {
                dead += 1;
                assert_eq!(
                    image.at(descriptor, 24),
                    [0u8; 24],
                    "{out}: the dead descriptor is zero"
                );
                assert_eq!(relocated, 0, "{out}: and is not relocated");
                continue;
            }
            let entry = if extra == "-pie" {
                assert_eq!(relocated, 2, "{out}: entry point and TOC pointer");
                relocs
                    .iter()
                    .find(|r| r.offset == descriptor)
                    .unwrap()
                    .addend
            } else {
                image.word(descriptor)
            };
            assert!(
                entry >= text.addr && entry < text.addr + text.size,
                "{out}: a live descriptor points into .text"
            );
        }
        assert_eq!(
            dead,
            u64::from(keep),
            "{out}: descriptors of collected functions"
        );
        // The live functions' code is all that is left: the dead
        // function's two instructions and the padding are not.
        let live_code: Vec<u64> = ["live_function_qld", "pointed_function_qld", "_start"]
            .iter()
            .map(|name| {
                let descriptor = image.symbols[*name].value;
                if extra == "-pie" {
                    relocs
                        .iter()
                        .find(|r| r.offset == descriptor)
                        .unwrap()
                        .addend
                } else {
                    image.word(descriptor)
                }
            })
            .collect();
        assert_eq!(
            live_code
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3,
            "{out}: three distinct live functions"
        );
    }
    // `--why-live` reports the function, not the `.opd` it is described in.
    let output = qld(
        &dir,
        &[
            "-m",
            "elf64ppc",
            "--gc-sections",
            "-static",
            "-o",
            "why",
            "exe.o",
            "--why-live",
            "dead_function_qld",
            "--why-live",
            "live_function_qld",
        ],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("dead_function_qld is removed"),
        "--why-live must say the function is gone:\n{stderr}"
    );
    assert!(
        stderr.contains("live symbol: live_function_qld"),
        "{stderr}"
    );
}

const COMDAT_FIRST: &str = r#"
extern int other_qld(int);
inline __attribute__((noinline)) int shared_inline_qld(int x) { return x + 7; }
int first_qld(int x) { return shared_inline_qld(x); }
int (*first_pointer_qld)(int) = shared_inline_qld;
extern "C" void _start(void) {
    first_qld(other_qld(1));
    for (;;) {}
}
"#;

/// The discarded copy's descriptor is not the last, so the ones after it
/// move, and local functions (`static`) are referred to through them.
const COMDAT_SECOND: &str = r#"
static __attribute__((noinline)) int before_qld(int x) { return x * 3; }
inline __attribute__((noinline)) int shared_inline_qld(int x) { return x + 7; }
static __attribute__((noinline)) int after_qld(int x) { return x * 5; }
int (*volatile pointers_qld[3])(int) = {before_qld, shared_inline_qld, after_qld};
int other_qld(int x) {
    return pointers_qld[x](x) + before_qld(x) + shared_inline_qld(x) + after_qld(x);
}
"#;

/// The names of the functions `.opd` describes, in order: what each
/// descriptor's entry point is, found through the symbols on descriptors.
fn described(image: &elf::Elf) -> Vec<String> {
    let opd = image.section(".opd");
    assert_eq!(opd.size % 24, 0, ".opd holds whole descriptors");
    (opd.addr..opd.addr + opd.size)
        .step_by(24)
        .map(|at| {
            assert_ne!(image.word(at + 8), 0, "{at:#x}: TOC pointer");
            image
                .symbols
                .iter()
                .filter(|(name, s)| s.value == at && s.shndx != 0 && !name.starts_with("__"))
                .map(|(name, _)| name.clone())
                .next()
                .unwrap_or_else(|| panic!("{at:#x}: no symbol on this descriptor"))
        })
        .collect()
}

/// The descriptor of a function discarded with its COMDAT group goes too,
/// and the symbols, pointers and calls that use the ones after it follow.
/// Everything that is left is what GNU ld leaves, in the same order.
#[test]
fn discarded_comdat_functions_lose_their_descriptors() {
    let tools = require!();
    let dir = scratch("opd-comdat");
    let flags = ["-O1", "-fno-exceptions", "-fno-asynchronous-unwind-tables"];
    compile(tools, &dir, "first.cc", COMDAT_FIRST, &flags);
    compile(tools, &dir, "second.cc", COMDAT_SECOND, &flags);
    let args = ["-m", "elf64ppc", "-static", "first.o", "second.o"];
    let link = |out: &str, extra: &[&str]| {
        let mut all = vec!["-o", out];
        all.extend_from_slice(&args);
        all.extend_from_slice(extra);
        qld_ok(&dir, &all);
        elf::Elf::read(&dir.join(out))
    };
    // The third pointer is to the function after the removed descriptor.
    let check = |image: &elf::Elf, what: &str| {
        let names = described(image);
        let inline: Vec<&String> = names
            .iter()
            .filter(|n| n.contains("shared_inline"))
            .collect();
        assert_eq!(inline.len(), 1, "{what}: {names:?}");
        assert_eq!(names.len(), 6, "{what}: {names:?}");
        let table = image.symbols["pointers_qld"].value;
        for (index, name) in ["before_qld", "shared_inline_qld", "after_qld"]
            .iter()
            .enumerate()
        {
            let descriptor = image.word(table + index as u64 * 8);
            let symbol = image.symbol_at(descriptor).unwrap_or("nothing");
            assert!(symbol.contains(name), "{what}: pointer {index}: {symbol}");
        }
        names
    };
    let ours = link("out", &[]);
    let names = check(&ours, "qld");
    // --emit-relocs: no relocation is left on the removed descriptor.
    let relocs = link("relocs", &["--emit-relocs"]);
    assert_eq!(check(&relocs, "--emit-relocs"), names);
    assert_eq!(
        relocs
            .relocs(".rela.opd")
            .iter()
            .filter(|r| r.kind != 0)
            .count(),
        12
    );
    // --no-opd-optimize keeps it, zeroed.
    let kept = link("kept", &["--no-opd-optimize"]);
    assert_eq!(kept.section(".opd").size, 7 * 24);

    let Some(reference) = &tools.reference else {
        println!("SKIPPED: comparison with powerpc64-linux-gnu-ld");
        return;
    };
    for extra in [None, Some("--gc-sections")] {
        let mut all = vec!["-o", "out.gnu"];
        all.extend_from_slice(&args);
        all.extend(extra);
        run_ok(&dir, reference, &all);
        let theirs = elf::Elf::read(&dir.join("out.gnu"));
        let ours = link("out.qld", extra.as_slice());
        assert_eq!(described(&ours), described(&theirs), "{extra:?}");
    }
}

/// Debug information that refers to a removed descriptor gets the value of
/// a reference to a discarded section, a `.toc` entry for one stays zero,
/// and a reference by `.opd` plus an offset follows the descriptor.
#[test]
fn references_to_removed_descriptors() {
    let tools = require!();
    let dir = scratch("opd-references");
    let function = |name: &str, body: &str| {
        format!(
            "\t.section .opd, \"aw\", @progbits\n\t.globl {name}\n{name}:\n\
             \t.quad .L.{name}, .TOC.@tocbase, 0\n\
             \t.section .text.{name}, \"ax\", @progbits\n.L.{name}:\n{body}\tblr\n"
        )
    };
    let source = [
        "\t.section .opd, \"aw\", @progbits\n.Lopd:\n".to_string(),
        function("dead_qld", "\tli 3, 1\n"),
        function("_start", "\tli 3, 2\n"),
        "\t.section .toc, \"aw\"\n\t.quad dead_qld\n\t.quad .Lopd+24\n".to_string(),
        "\t.section .debug_test, \"\", @progbits\n\t.quad dead_qld\n\t.quad _start\n".to_string(),
    ]
    .concat();
    compile(tools, &dir, "refs.s", &source, &[]);
    // `.toc` keeps every function it names, so the dead one is one whose
    // COMDAT group lost: `earlier.o` has the group first.
    let grouped = source.replace(
        ".section .text.dead_qld, \"ax\", @progbits",
        ".section .text.dead_qld, \"axG\", @progbits, dead_group, comdat",
    );
    let grouped = grouped.replace("\t.globl dead_qld\n", "");
    compile(tools, &dir, "grouped.s", &grouped, &[]);
    compile(
        tools,
        &dir,
        "earlier.s",
        "\t.section .text.dead_qld, \"axG\", @progbits, dead_group, comdat\n\tblr\n",
        &[],
    );
    qld_ok(
        &dir,
        &[
            "-m",
            "elf64ppc",
            "-static",
            "-o",
            "out",
            "earlier.o",
            "grouped.o",
        ],
    );
    let image = elf::Elf::read(&dir.join("out"));
    assert_eq!(image.section(".opd").size, 24);
    let start = image.symbols["_start"].value;
    assert_eq!(start, image.section(".opd").addr);
    let got = image.section(".got");
    let toc = got.addr + got.size - 16;
    assert_eq!(image.word(toc), 0, "the .toc entry of the dead function");
    assert_eq!(image.word(toc + 8), start, ".opd + 24");
    let debug = image.section(".debug_test");
    let words = &image.data[debug.offset as usize..][..16];
    assert_eq!(words[..8], [0; 8], "a debug reference to a dead function");
    assert_eq!(words[8..], start.to_be_bytes());
}

/// Current assemblers write a call to a local function as `.opd` plus the
/// offset of its descriptor. In an object that lost a descriptor (a C++
/// COMDAT function another object has, say) such calls still reach their
/// own function; they all reached the first one, which made Debian's lzip
/// crash.
#[test]
fn calls_by_opd_offset_after_a_removed_descriptor() {
    let tools = require!();
    let dir = scratch("opd-offset-calls");
    let function = |name: &str, section: &str, body: &str| {
        format!(
            "\t.section .opd, \"aw\", @progbits\n\
             \t.quad code_{name}, .TOC.@tocbase, 0\n\
             \t.section .text.{name}, {section}, @progbits{}\n\
             \t.globl code_{name}\ncode_{name}:\n{body}\tblr\n",
            if section.contains('G') {
                ", dead_group, comdat"
            } else {
                ""
            }
        )
    };
    let source = [
        "\t.section .opd, \"aw\", @progbits\n.Lopd:\n".to_string(),
        function("first", "\"ax\"", "\tli 3, 1\n"),
        function("dead", "\"axG\"", "\tli 3, 2\n").replace("code_dead", ".Ldead"),
        function("second", "\"ax\"", "\tli 3, 3\n"),
        "\t.section .opd\n\t.globl _start\n_start:\n".to_string(),
        function(
            "start",
            "\"ax\"",
            "\tbl .Lopd\n\tnop\n\tbl .Lopd+48\n\tnop\n",
        ),
    ]
    .concat()
    .replace("\t.globl .Ldead\n", "");
    compile(tools, &dir, "calls.s", &source, &[]);
    compile(
        tools,
        &dir,
        "earlier.s",
        "\t.section .text.dead, \"axG\", @progbits, dead_group, comdat\n\tblr\n",
        &[],
    );
    // The descriptors are taken out by default.
    for opd in ["--no-gc-sections", "--no-opd-optimize"] {
        qld_ok(
            &dir,
            &[
                "-m",
                "elf64ppc",
                "-static",
                opd,
                "-o",
                "out",
                "earlier.o",
                "calls.o",
            ],
        );
        let image = elf::Elf::read(&dir.join("out"));
        let start = image.symbols["code_start"].value;
        for (offset, callee) in [(0, "code_first"), (8, "code_second")] {
            let place = start + offset;
            let word = (image.word(place) >> 32) as u32;
            assert_eq!(word & 0xfc00_0003, 0x4800_0001, "bl");
            // The 24-bit displacement, sign-extended.
            let displacement = i64::from(((word & 0x03ff_fffc) as i32) << 6 >> 6);
            assert_eq!(
                place.wrapping_add_signed(displacement),
                image.symbols[callee].value,
                "{opd}: the call to {callee}"
            );
        }
    }
}

/// The out-of-line register save and restore routines GCC's `-Os` code
/// calls are provided by the linker in ELFv1 as in ELFv2, and are code
/// symbols there too: the `bl` reaches the routine itself, with no
/// descriptor to follow and no TOC pointer to restore.
#[test]
fn save_and_restore_routines_are_provided() {
    let tools = require!();
    let dir = scratch("savres");
    let source = "\t.abiversion 1\n\t.text\n\t.globl _start\n_start:\n\
                  \tmflr 0\n\tbl _savegpr0_29\n\tnop\n\tbl _savefpr_30\n\tnop\n\
                  \tb _restgpr0_29\n";
    compile(tools, &dir, "savres.s", source, &[]);
    qld_ok(
        &dir,
        &[
            "-m", "elf64ppc", "-static", "-e", "_start", "-o", "out", "savres.o",
        ],
    );
    let image = elf::Elf::read(&dir.join("out"));
    let start = image.symbols["_start"].value;
    let save = image.symbols["_savegpr0_29"].value;
    assert_eq!(branch_target(&image, start + 4), save);
    // std r29, -24(r1); std r30, -16(r1); std r31, -8(r1); std r0, 16(r1); blr
    let expected = [
        0xfba1_ffe8u32,
        0xfbc1_fff0,
        0xfbe1_fff8,
        0xf801_0010,
        0x4e80_0020,
    ];
    for (index, word) in expected.iter().enumerate() {
        assert_eq!(
            image.insn(save + 4 * index as u64),
            *word,
            "_savegpr0_29 + {index}"
        );
    }
    assert_eq!(
        image.insn(start + 8),
        0x6000_0000,
        "no TOC restore after it"
    );
    assert_eq!(
        branch_target(&image, start + 12),
        image.symbols["_savefpr_30"].value
    );
    // stfd f30, -16(r1)
    assert_eq!(image.insn(image.symbols["_savefpr_30"].value), 0xdbc1_fff0);
    assert_eq!(
        branch_target(&image, start + 20),
        image.symbols["_restgpr0_29"].value
    );
    assert!(
        !image.symbols.contains_key("_savevr_20"),
        "a family nothing calls is not linked"
    );
    assert!(
        image.find_section(".opd").is_none(),
        "no descriptor is made"
    );
}

/// `.gnu.attributes` is one structure, not a list: the inputs' are merged
/// into one section (the float ABI of one object, the `long double` format
/// of another), and ABIs that cannot be mixed are GNU ld's error.
#[test]
fn gnu_attributes_are_merged() {
    let tools = require!();
    let dir = scratch("attributes");
    let object = |name: &str, attributes: &str| {
        let source =
            format!("\t.abiversion 1\n{attributes}\t.text\n\t.globl {name}\n{name}:\n\tblr\n");
        compile(tools, &dir, &format!("{name}.s"), &source, &[]);
    };
    object("_start", "\t.gnu_attribute 4, 1\n");
    object("ibm_qld", "\t.gnu_attribute 4, 4\n\t.gnu_attribute 8, 2\n");
    object("same_qld", "\t.gnu_attribute 4, 5\n");
    object("soft_qld", "\t.gnu_attribute 4, 2\n");
    let link = [
        "-m", "elf64ppc", "-static", "-e", "_start", "-o", "out", "_start.o",
    ];
    let mut args = link.to_vec();
    args.extend(["ibm_qld.o", "same_qld.o"]);
    qld_ok(&dir, &args);
    let bytes = fs::read(dir.join("out")).unwrap();
    let image = elf::Elf::read(&dir.join("out"));
    let section = image.section(".gnu.attributes");
    let contents = &bytes[section.offset as usize..][..section.size as usize];
    // 'A', the "gnu" subsection, its file attributes: FP 5, vector 2.
    let mut expected = vec![b'A', 0, 0, 0, 17];
    expected.extend_from_slice(b"gnu\0\x01\0\0\0\x09\x04\x05\x08\x02");
    assert_eq!(contents, expected);
    // `-r` merges them too, for the final link to read.
    qld_ok(
        &dir,
        &[
            "-m",
            "elf64ppc",
            "-r",
            "-o",
            "merged.o",
            "_start.o",
            "ibm_qld.o",
        ],
    );
    let bytes = fs::read(dir.join("merged.o")).unwrap();
    let image = elf::Elf::read(&dir.join("merged.o"));
    let section = image.section(".gnu.attributes");
    assert_eq!(
        &bytes[section.offset as usize..][..section.size as usize],
        expected
    );

    let mut args = link.to_vec();
    args.extend(["ibm_qld.o", "soft_qld.o"]);
    let output = qld(&dir, &args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "a soft-float object must not link"
    );
    assert!(
        stderr.contains("_start.o uses hard float")
            && stderr.contains("soft_qld.o uses soft float"),
        "{stderr}"
    );
}

/// When GNU ld is installed: it binds the same functions through the PLT
/// and records the same ELFv1 dynamic tags.
#[test]
fn dynamic_output_matches_gnu_ld() {
    let tools = require!();
    let Some(reference) = &tools.reference else {
        eprintln!("SKIPPED: powerpc64-linux-gnu-ld is not installed");
        assert!(
            std::env::var_os("QLD_REQUIRE_TOOLS").is_none(),
            "QLD_REQUIRE_TOOLS is set but GNU ld for PowerPC64 is missing"
        );
        return;
    };
    let dir = scratch("dynamic-gnu");
    compile(tools, &dir, "lib.c", SHARED, &["-O2", "-fPIC"]);
    qld_ok(
        &dir,
        &["-m", "elf64ppc", "-shared", "-o", "ours.so", "lib.o"],
    );
    run_ok(
        &dir,
        reference,
        &["-m", "elf64ppc", "-shared", "-o", "theirs.so", "lib.o"],
    );
    let ours = elf::Elf::read(&dir.join("ours.so"));
    let theirs = elf::Elf::read(&dir.join("theirs.so"));
    let slots = |image: &elf::Elf| -> Vec<String> {
        let mut names: Vec<String> = image
            .relocs(".rela.plt")
            .into_iter()
            .filter(|r| r.kind == R_PPC64_JMP_SLOT)
            .map(|r| r.symbol)
            .collect();
        names.sort();
        names
    };
    assert_eq!(slots(&ours), slots(&theirs), "the JMP_SLOT symbols");
    for image in [&ours, &theirs] {
        // Both point DT_PPC64_GLINK 32 bytes before the lazy entry of PLT
        // index 0, `li r0, 0`.
        let glink = image.dynamic(DT_PPC64_GLINK).expect("DT_PPC64_GLINK");
        assert_eq!(image.insn(glink + 32), 0x3800_0000);
        assert_eq!(image.dynamic(DT_PPC64_OPD), None);
        assert_eq!(image.dynamic(DT_PPC64_OPDSZ), None);
    }
    let relative = |image: &elf::Elf| {
        let opd = image.section(".opd");
        image
            .relocs(".rela.dyn")
            .iter()
            .filter(|r| r.kind == R_PPC64_RELATIVE)
            .filter(|r| r.offset >= opd.addr && r.offset < opd.addr + opd.size)
            .count()
    };
    assert_eq!(relative(&ours), relative(&theirs), "RELATIVE on .opd");
}

/// `-m elf64ppc` alone selects the backend, with no input to sniff.
#[test]
fn the_emulation_selects_the_backend() {
    let tools = require!();
    let dir = scratch("emulation");
    compile(tools, &dir, "lib.c", LIBRARY, &["-O2"]);
    qld_ok(
        &dir,
        &[
            "-m",
            "elf64ppc",
            "-o",
            "out",
            "-e",
            "add_qld",
            "--unresolved-symbols=ignore-all",
            "lib.o",
        ],
    );
    let image = elf::Elf::read(&dir.join("out"));
    assert_eq!(image.e_flags & 3, 1);
}

/// Relocatable output keeps the ABI, and linking it again gives the same
/// program as linking the objects directly.
#[test]
fn relocatable_output_keeps_the_abi() {
    let tools = require!();
    let dir = scratch("relocatable");
    compile(tools, &dir, "main.c", FREESTANDING, &["-O2"]);
    compile(tools, &dir, "lib.c", LIBRARY, &["-O2"]);
    qld_ok(&dir, &["-r", "-o", "partial.o", "main.o", "lib.o"]);
    let partial = fs::read(dir.join("partial.o")).unwrap();
    assert_eq!(&partial[4..6], &[2, 2], "ELF64, big-endian");
    assert_eq!(
        u32::from_be_bytes(partial[48..52].try_into().unwrap()) & 3,
        1
    );
    qld_ok(
        &dir,
        &["-m", "elf64ppc", "-o", "out", "-e", "_start", "partial.o"],
    );
    let relinked = elf::Elf::read(&dir.join("out"));
    let direct = link_freestanding(tools, &dir, "direct");
    let entries = |image: &elf::Elf| -> Vec<Option<String>> {
        ["_start", "caller_qld", "add_qld", "pick_qld"]
            .into_iter()
            .map(|name| {
                image
                    .symbol_at(image.word(image.symbols[name].value))
                    .map(str::to_string)
            })
            .collect()
    };
    assert_eq!(
        entries(&relinked),
        entries(&direct),
        "the descriptors must point at the same functions either way"
    );
}

/// Runs the code of `image`, loaded where it was linked, with its dynamic
/// relocations applied. The functions it imports return their argument plus
/// 1000, and leave another module's TOC pointer in `r2`.
struct Machine<'e> {
    image: &'e elf::Elf,
    cpu: Cpu<'e>,
    imports: BTreeMap<u64, String>,
}

impl<'e> Machine<'e> {
    fn new(image: &'e elf::Elf) -> Self {
        let mut machine = Self {
            image,
            cpu: image.cpu(),
            imports: BTreeMap::new(),
        };
        let mut relocs = image.relocs(".rela.dyn");
        relocs.extend(image.relocs(".rela.plt"));
        let dynsym = image.dynsym();
        let mut resolvers = Vec::new();
        for (index, reloc) in relocs.iter().enumerate() {
            let definition = dynsym
                .iter()
                .find(|s| s.name == reloc.symbol && s.shndx != 0);
            let symbol = definition.map(|s| s.value);
            let ifunc = definition.is_some_and(|s| s.kind == 10);
            // An import's descriptor, and its code 8 bytes after.
            let mut import = || {
                let descriptor = 0x6600_0000 + index as u64 * 32;
                let code = descriptor + 24;
                machine.imports.insert(code, reloc.symbol.clone());
                machine.cpu.memory.insert(descriptor, code);
                machine.cpu.memory.insert(descriptor + 8, 0x4444_0000);
                machine.cpu.memory.insert(descriptor + 16, 0);
                descriptor
            };
            match reloc.kind {
                R_PPC64_RELATIVE => {
                    machine.cpu.memory.insert(reloc.offset, reloc.addend);
                }
                // ADDR64, GLOB_DAT.
                R_PPC64_ADDR64 | 20 => {
                    let value = symbol.unwrap_or_else(&mut import) + reloc.addend;
                    machine.cpu.memory.insert(reloc.offset, value);
                }
                R_PPC64_JMP_SLOT => {
                    let descriptor = symbol.unwrap_or_else(&mut import);
                    resolvers.push((reloc.offset, descriptor, ifunc));
                }
                R_PPC64_JMP_IREL => resolvers.push((reloc.offset, reloc.addend, true)),
                other => panic!("relocation {other}"),
            }
        }
        // PLT entries are copies of descriptors, an IFUNC's of the one its
        // resolver returns.
        for (slot, descriptor, resolve) in resolvers {
            let descriptor = if resolve {
                machine.enter(descriptor, 0)
            } else {
                descriptor
            };
            for word in 0..3 {
                let value = machine.cpu.load(descriptor + word * 8);
                machine.cpu.memory.insert(slot + word * 8, value);
            }
        }
        machine
    }

    /// Calls the function `name` with `argument`, and returns its result.
    fn call(&mut self, name: &str, argument: u64) -> u64 {
        self.enter(self.image.symbols[name].value, argument)
    }

    /// Calls the function whose descriptor is at `descriptor`.
    fn enter(&mut self, descriptor: u64, argument: u64) -> u64 {
        const RETURN: u64 = 0x5500_0000;
        const STACK: u64 = 0x7000_0000;
        let mut pc = self.cpu.load(descriptor);
        self.cpu.gpr[1] = STACK;
        self.cpu.gpr[2] = self.cpu.load(descriptor + 8);
        self.cpu.gpr[3] = argument;
        self.cpu.gpr[11] = 0xbad1;
        self.cpu.gpr[12] = 0xbad2;
        self.cpu.lr = RETURN;
        for _ in 0..10_000 {
            if pc == RETURN {
                assert_eq!(self.cpu.gpr[1], STACK, "the stack pointer");
                return self.cpu.gpr[3];
            }
            if self.imports.contains_key(&pc) {
                assert_eq!(self.cpu.gpr[2], 0x4444_0000, "the import's TOC pointer");
                self.cpu.gpr[3] += 1000;
                self.cpu.gpr[2] = 0xbad0_0000;
                pc = self.cpu.lr;
                continue;
            }
            pc = self.cpu.step(pc);
        }
        panic!("{descriptor:#x} does not return");
    }
}

/// An ELFv1 function `name` with a frame around `body`, which keeps its
/// argument and result at 112(1).
fn function(name: &str, body: &str) -> String {
    format!(
        "\t.section .opd, \"aw\"\n\t.p2align 3\n\t.globl {name}\n\t.type {name}, @function\n\
         {name}:\n\t.quad .L.{name}, .TOC.@tocbase, 0\n\
         \t.section .text.{name}, \"ax\", @progbits\n\t.p2align 2\n.L.{name}:\n\
         \tmflr 0\n\tstd 0, 16(1)\n\tstdu 1, -128(1)\n\tstd 3, 112(1)\n{body}\
         \tld 3, 112(1)\n\taddi 1, 1, 128\n\tld 0, 16(1)\n\tmtlr 0\n\tblr\n\
         \t.size {name}, .-.L.{name}\n"
    )
}

/// `call` with the value at 112(1) as its argument and result, and the
/// `nop` after it.
fn call_with(callee: &str) -> String {
    format!("\tld 3, 112(1)\n\tbl {callee}\n\tnop\n\tstd 3, 112(1)\n")
}

/// Adds the doubleword at the address the instruction `load` loads into
/// `r9` to the value at 112(1).
fn add_word(load: &str) -> String {
    format!("\t{load}\n\tld 9, 0(9)\n\tld 3, 112(1)\n\tadd 3, 3, 9\n\tstd 3, 112(1)\n")
}

/// Object `index` of a link of `count` whose small-model TOCs do not fit
/// one 64 KiB window: `step<index>` adds `value<index>`, read through its
/// `.toc` before and after the call of the next one, `shared_value`, read
/// through a linker GOT entry, and does what `extra` says.
fn small_toc_source(index: usize, count: usize, padding: usize, extra: &str) -> String {
    let own = add_word("ld 9, .LC0@toc(2)");
    let next = if index + 1 < count {
        call_with(&format!("step{}", index + 1))
    } else {
        String::new()
    };
    let shared = add_word("ld 9, shared_value@got(2)");
    let shared_definition = if index == 0 {
        "\t.globl shared_value\nshared_value:\n\t.quad 1\n"
    } else {
        ""
    };
    function(
        &format!("step{index}"),
        &format!("{own}{next}{own}{shared}{extra}"),
    ) + &format!(
        "\t.section .toc, \"aw\"\n\t.skip {padding}\n.LC0:\n\t.quad value{index}\n\
         \t.data\n\t.p2align 3\n\t.globl value{index}\nvalue{index}:\n\t.quad {}\n\
         {shared_definition}",
        10 << (4 * index)
    )
}

/// What `step0(0)` returns for `count` objects.
fn small_toc_sum(count: usize) -> u64 {
    (0..count).map(|index| (20 << (4 * index)) + 1).sum()
}

/// The TOC pointers in the descriptors of the `step` functions.
fn step_tocs(image: &elf::Elf, count: usize) -> Vec<u64> {
    let cpu = Machine::new(image).cpu;
    let mut tocs: Vec<u64> = (0..count)
        .map(|index| cpu.load(image.symbols[&format!("step{index}")].value + 8))
        .collect();
    tocs.sort_unstable();
    tocs.dedup();
    tocs
}

/// Small-model objects whose TOC entries do not fit 64 KiB get several TOC
/// pointers. Every function runs with the one its descriptor holds, whoever
/// calls it: the code is executed.
#[test]
fn small_model_objects_get_several_tocs() {
    let tools = require!();
    let dir = scratch("multi-toc");
    let count = 5;
    let mut objects = Vec::new();
    for index in 0..count {
        let name = format!("step{index}");
        let source = small_toc_source(index, count, 25_000, "");
        compile(tools, &dir, &format!("{name}.s"), &source, &[]);
        objects.push(format!("{name}.o"));
    }
    let script = "SECTIONS { . = 0x10000000; .text : { *(.text .text.*) } \
                  . = ALIGN(0x10000); .opd : { *(.opd) } .got : { *(.got .toc) } \
                  .data : { *(.data) } }";
    fs::write(dir.join("t.ld"), script).unwrap();
    for (out, flags) in [
        ("static", &["-static"][..]),
        ("pie", &["-pie", "--no-dynamic-linker"]),
        (
            "options",
            &["-static", "--emit-relocs", "--gc-sections", "--icf=all"],
        ),
        ("scripted", &["-static", "-T", "t.ld"]),
        (
            "far",
            &["-static", "--section-start=.text.step3=0x20000000"],
        ),
    ] {
        let mut args = vec!["-o", out, "-e", "step0"];
        args.extend_from_slice(flags);
        args.extend(objects.iter().map(String::as_str));
        qld_ok(&dir, &args);
        let image = elf::Elf::read(&dir.join(out));
        // Two 25,000-byte `.toc` sections fit a window, three do not.
        let tocs = step_tocs(&image, count);
        assert_eq!(tocs.len(), 3, "{out}: {tocs:x?}");
        assert!(tocs.contains(&toc_base(&image)), "{out}: .TOC. is one");
        let sum = Machine::new(&image).call("step0", 0);
        assert_eq!(sum, small_toc_sum(count), "{out}");
    }
    // The output does not depend on the number of threads.
    let link = |out: &str, threads: &str| {
        let mut args = vec!["-o", out, "-static", "-e", "step0", threads];
        args.extend(objects.iter().map(String::as_str));
        qld_ok(&dir, &args);
        fs::read(dir.join(out)).unwrap()
    };
    assert_eq!(link("one", "--threads=1"), link("four", "--threads=4"));

    // With --no-multi-toc there is one TOC pointer, which has to do.
    let single = |out: &str, objects: &[String]| {
        let mut args = vec!["-o", out, "-static", "-e", "step3", "--no-multi-toc"];
        args.extend(objects.iter().map(String::as_str));
        qld(&dir, &args)
    };
    compile(
        tools,
        &dir,
        "shared.s",
        "\t.data\n\t.globl shared_value\nshared_value:\n\t.quad 1\n",
        &[],
    );
    let mut some = objects[3..].to_vec();
    some.push("shared.o".into());
    let output = single("one-toc", &some);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = single("too-many", &objects);
    let message = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!output.status.success());
    assert!(
        message.contains("--no-multi-toc allows only one TOC pointer")
            && message.contains("-mcmodel=medium"),
        "{message}"
    );

    // A tail call into another group has nowhere to restore `r2`.
    let tail = small_toc_source(0, 1, 60_000, "").replace("\tblr\n", "\tb step1\n");
    compile(tools, &dir, "tail.s", &tail, &[]);
    let mut args = vec!["-o", "tail", "-static", "-e", "step0", "tail.o"];
    args.extend(objects[1..].iter().map(String::as_str));
    let output = qld(&dir, &args);
    let message = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!output.status.success());
    assert!(
        message.contains("no nop to restore the TOC pointer") && message.contains("step1"),
        "{message}"
    );

    let Some(reference) = &tools.reference else {
        println!("SKIPPED: comparison with powerpc64-linux-gnu-ld");
        return;
    };
    // GNU ld's output runs the same way.
    let mut args = vec!["-m", "elf64ppc", "-o", "gnu", "-static", "-e", "step0"];
    args.extend(objects.iter().map(String::as_str));
    run_ok(&dir, reference, &args);
    let theirs = elf::Elf::read(&dir.join("gnu"));
    assert_eq!(step_tocs(&theirs, count).len(), 3);
    assert_eq!(Machine::new(&theirs).call("step0", 0), small_toc_sum(count));
}

/// What a call into another TOC group can reach besides a plain function:
/// the PLT, an IFUNC, a "dot" symbol (whose descriptor another symbol
/// names), a function `--icf` folded into another group's, and a register
/// save routine, which has no `nop` after the call and needs no TOC pointer.
#[test]
fn calls_between_toc_groups_reach_everything() {
    let tools = require!();
    let dir = scratch("multi-toc-calls");
    let count = 3;
    let mut objects = Vec::new();
    for index in 0..count {
        let other = (index + 1) % count;
        let extra = [
            call_with("imported"),
            call_with("pick"),
            call_with(&format!(".dot{other}")),
            call_with(&format!("same{other}")),
            "\taddi 12, 1, 104\n\tbl _savegpr1_31\n".to_string(),
        ]
        .concat();
        let mut source = small_toc_source(index, count, 40_000, &extra);
        // The functions adding `value<index>`, one called by a dot symbol
        // and one that is the same in every object. The dot symbols are
        // hidden: qld does not know that a preemptible one's PLT entry has
        // to name the descriptor's symbol (`ROADMAP.md`).
        let dot = function(&format!("dot{index}"), &add_word("ld 9, .LC0@toc(2)"));
        source += &dot.replace(
            &format!(".L.dot{index}:\n"),
            &format!("\t.globl .dot{index}\n\t.hidden .dot{index}\n.dot{index}:\n.L.dot{index}:\n"),
        );
        source += &function(
            &format!("same{index}"),
            &add_word("ld 9, shared_value@got(2)"),
        );
        if index == 2 {
            source += &function("picked", &add_word("ld 9, .LC0@toc(2)"));
            source += &function("resolve", "\tld 9, .LC1@toc(2)\n\tstd 9, 112(1)\n");
            source += "\t.section .toc, \"aw\"\n.LC1:\n\t.quad picked\n\
                       \t.globl pick\n\t.type pick, @gnu_indirect_function\n\t.set pick, resolve\n";
        }
        let name = format!("step{index}");
        compile(tools, &dir, &format!("{name}.s"), &source, &[]);
        objects.push(format!("{name}.o"));
    }
    compile(tools, &dir, "lib.s", &function("imported", ""), &[]);
    qld_ok(&dir, &["-shared", "-o", "lib.so", "lib.o"]);
    let value = |index: usize| 10u64 << (4 * index);
    let expected = small_toc_sum(count)
        + (0..count)
            .map(|index| 1000 + value(2) + value((index + 1) % count) + 1)
            .sum::<u64>();
    for (out, flags) in [
        ("exe", &["-e", "step0"][..]),
        ("pie", &["-pie", "-e", "step0"]),
        ("folded", &["-e", "step0", "--icf=all"]),
        ("shared", &["-shared", "-Bsymbolic"]),
        ("preemptible", &["-shared"]),
    ] {
        let mut args = vec!["-o", out];
        args.extend_from_slice(flags);
        args.extend(objects.iter().map(String::as_str));
        args.push("lib.so");
        qld_ok(&dir, &args);
        let image = elf::Elf::read(&dir.join(out));
        assert_eq!(step_tocs(&image, count).len(), 3, "{out}");
        let mut machine = Machine::new(&image);
        assert_eq!(machine.call("step0", 0), expected, "{out}");
        for index in 0..count {
            let name = format!("same{index}");
            assert_eq!(machine.call(&name, 5), 6, "{out}: {name}");
        }
        if out == "folded" {
            let code = |index: usize| {
                let descriptor = image.symbols[&format!("same{index}")].value;
                (image.word(descriptor), image.word(descriptor + 8))
            };
            assert_eq!(code(0), code(1), "one copy, with one TOC pointer");
            assert_eq!(code(0), code(2));
        }
    }
}

/// `--non-overlapping-opd` gives descriptors of 16 bytes, whose third word
/// is the next one's first, 24 bytes, also when others are removed; what
/// refers to them follows. `--no-opd-optimize` turns it off, as in GNU ld.
#[test]
fn overlapping_descriptors_are_expanded() {
    let tools = require!();
    let dir = scratch("opd-overlap");
    let names = ["first", "gone", "second", "third", "_start"];
    let mut source = String::from("\t.section .opd, \"aw\"\n\t.p2align 3\n");
    for name in names {
        source += &format!(
            "\t.globl {name}\n\t.type {name}, @function\n{name}:\n\t.quad .L.{name}, .TOC.@tocbase\n"
        );
        if name == "third" {
            source += "\t.quad 0\n"; // One that is full already.
        }
    }
    for (index, name) in names.iter().enumerate() {
        source += &format!(
            "\t.section .text.{name}, \"ax\", @progbits\n.L.{name}:\n{}\taddi 3, 3, {index}\n\
             \tblr\n\t.size {name}, .-.L.{name}\n",
            "\tnop\n".repeat(20)
        );
    }
    source += "\t.section .text._start\n\t.reloc ., R_PPC64_NONE, first\n\
               \t.reloc ., R_PPC64_NONE, second\n\t.reloc ., R_PPC64_NONE, table\n\
               \t.data\n\t.globl table\n\t.p2align 3\ntable:\n\
               \t.quad first, second, third, .opd+32\n";
    compile(tools, &dir, "opd.s", &source, &[]);
    let ours = Path::new(env!("CARGO_BIN_EXE_qld"));
    let check = |linker: &Path, out: &str, flags: &[&str], size: u64, spacing: &[u64]| {
        let mut args = vec!["-m", "elf64ppc", "-static", "-o", out, "opd.o"];
        args.extend_from_slice(flags);
        run_ok(&dir, linker, &args);
        let image = elf::Elf::read(&dir.join(out));
        let opd = image.section(".opd");
        assert_eq!(opd.size, size, "{out}");
        let gone = image.symbols.contains_key("gone");
        let kept: Vec<&str> = names
            .into_iter()
            .filter(|name| *name != "gone" || gone)
            .collect();
        assert_eq!(kept.len(), spacing.len(), "{out}");
        // GNU ld makes no `.got` here, and puts the TOC pointer elsewhere.
        let toc = image.word(opd.addr + 8);
        if linker == ours {
            assert_eq!(toc, toc_base(&image), "{out}");
        }
        let mut at = opd.addr;
        for (name, step) in kept.iter().zip(spacing) {
            let descriptor = image.symbols[*name].value;
            assert_eq!(descriptor, at, "{out}: {name}");
            let index = names.iter().position(|n| n == name).unwrap() as u64;
            let mut machine = Machine::new(&image);
            assert_eq!(machine.call(name, 100), 100 + index, "{out}: {name}");
            assert_eq!(image.word(at + 8), toc, "{out}: {name}");
            if *step == 24 {
                assert_eq!(image.word(at + 16), 0, "{out}: {name}");
            }
            at += step;
        }
        let table = image.symbols["table"].value;
        for (index, name) in ["first", "second", "third", "second"].iter().enumerate() {
            let pointer = image.word(table + index as u64 * 8);
            assert_eq!(pointer, image.symbols[*name].value, "{out}: {name}");
        }
    };
    let expand = "--non-overlapping-opd";
    check(ours, "plain", &[], 88, &[16, 16, 16, 24, 16]);
    check(ours, "expanded", &[expand], 120, &[24; 5]);
    check(ours, "relocs", &[expand, "--emit-relocs"], 120, &[24; 5]);
    check(ours, "collected", &[expand, "--gc-sections"], 96, &[24; 4]);
    check(
        ours,
        "off",
        &[expand, "--no-opd-optimize"],
        88,
        &[16, 16, 16, 24, 16],
    );
    let Some(reference) = &tools.reference else {
        println!("SKIPPED: comparison with powerpc64-linux-gnu-ld");
        return;
    };
    check(reference, "gnu", &[expand], 120, &[24; 5]);
    check(
        reference,
        "gnu-gc",
        &[expand, "--gc-sections"],
        96,
        &[24; 4],
    );
}

/// The size of a function symbol, which is in `.opd`, is that of the code,
/// whatever is removed from `.opd` after its descriptor.
#[test]
fn removed_descriptors_do_not_change_symbol_sizes() {
    let tools = require!();
    let dir = scratch("opd-sizes");
    let source = [
        function("_start", &"\tnop\n".repeat(50)),
        function("gone", ""),
        function("gone_too", ""),
    ]
    .concat();
    compile(tools, &dir, "sizes.s", &source, &[]);
    qld_ok(&dir, &["-static", "--gc-sections", "-o", "out", "sizes.o"]);
    let image = elf::Elf::read(&dir.join("out"));
    assert_eq!(image.section(".opd").size, 24);
    assert_eq!(image.symbols["_start"].size, 59 * 4);
}
