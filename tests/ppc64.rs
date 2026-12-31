//! PowerPC64 little-endian (ELFv2) tests (workstream W31).
//!
//! These run on any host with a compiler that targets `powerpc64le-linux-gnu`
//! (`powerpc64le-linux-gnu-gcc`, or a clang built with the PowerPC target)
//! and `ld.lld` as the reference linker (lld links every architecture),
//! without being able to *run* PowerPC binaries: every test links the same
//! inputs with qld and with each reference linker and compares what they
//! produced, function by function.
//!
//! The linkers lay out their outputs differently (qld follows GNU ld's
//! section order, lld sorts by permissions), put their call stubs in
//! different places, and decide the layout-dependent TOC optimizations
//! differently, so the instruction streams are compared *semantically*
//! ([`canon`]): every TOC-relative, GOT-indirect or PC-relative address is
//! resolved to the symbol it names, a load of an address from a GOT or
//! `.toc` entry counts the same as computing that address, branches are
//! followed through PLT stubs and range-extension thunks to their final
//! destination, and `nop`s are dropped. What is left must match exactly:
//! relocated immediates, TLS relaxations, local entry points, the TOC
//! restores after calls through stubs. The dynamic metadata is compared
//! too: every dynamic relocation by type, target and kind of place, and the
//! `.glink` lazy-binding code and `DT_PPC64_GLINK`.
//!
//! Programs that need a C library are fixtures (`tests/fixtures/ppc64le-*`),
//! which CI runs under `qemu-ppc64le`.
//!
//! Tools come from `QLD_PPC64_CC` (a compiler driver, default
//! `powerpc64le-linux-gnu-gcc`, then `clang`) and `QLD_TEST_LLD` (default
//! `ld.lld`); GNU ld is compared too when `QLD_PPC64_LD` names it. A test
//! prints `SKIPPED:` and passes when a tool is missing, unless
//! `QLD_REQUIRE_TOOLS` is set.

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

/// The toolchain a test needs.
struct Tools {
    /// The compiler driver.
    cc: PathBuf,
    /// Arguments that make it target PowerPC64 LE (`--target=` for clang).
    cc_args: Vec<String>,
    /// Reference linkers: `(name, path)`.
    references: Vec<(&'static str, PathBuf)>,
}

fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("ppc64-tests", name)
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
        "`{} {}` failed:\n{}{}",
        program.display(),
        args.join(" "),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Whether `cc` with `args` compiles for PowerPC64 LE.
fn compiles(cc: &Path, args: &[String]) -> bool {
    let dir = scratch("probe");
    fs::write(dir.join("probe.c"), "int probe(void) { return 1; }\n").unwrap();
    let mut all: Vec<&str> = args.iter().map(String::as_str).collect();
    all.extend(["-c", "probe.c", "-o", "probe.o"]);
    run(&dir, cc, &all).status.success()
}

fn discover() -> Result<Tools, String> {
    let mut candidates: Vec<(PathBuf, Vec<String>)> = Vec::new();
    if let Some(cc) = tool("QLD_PPC64_CC", &["powerpc64le-linux-gnu-gcc"]) {
        let args = if cc.to_string_lossy().contains("clang") {
            vec!["--target=powerpc64le-linux-gnu".to_string()]
        } else {
            Vec::new()
        };
        candidates.push((cc, args));
    }
    if std::env::var_os("QLD_PPC64_CC").is_none()
        && let Some(clang) = find("clang")
    {
        candidates.push((clang, vec!["--target=powerpc64le-linux-gnu".to_string()]));
    }
    let (cc, cc_args) = candidates
        .into_iter()
        .find(|(cc, args)| compiles(cc, args))
        .ok_or("no compiler for powerpc64le-linux-gnu")?;
    let mut references = Vec::new();
    if let Some(lld) = tool("QLD_TEST_LLD", &["ld.lld"]) {
        references.push(("lld", lld));
    }
    // GNU ld only when asked for: its stubs and `.glink` differ in ways the
    // comparison has not been checked against yet.
    if let Some(ld) = tool("QLD_PPC64_LD", &[]) {
        references.push(("GNU ld", ld));
    }
    if references.is_empty() {
        return Err("no reference linker for powerpc64le (ld.lld, or QLD_PPC64_LD)".into());
    }
    Ok(Tools {
        cc,
        cc_args,
        references,
    })
}

/// The tools, discovered once per test binary.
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

/// Compiles `source` (C, or assembly when `name` ends in `.s`) into
/// `<stem>.o`.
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

/// Links `args` into `out` with qld and into `out.<n>` with each reference
/// linker, and compares each reference output with qld's.
fn link_and_compare(tools: &Tools, dir: &Path, out: &str, args: &[&str]) -> elf::Elf {
    let mut ours: Vec<&str> = vec!["-o", out];
    ours.extend_from_slice(args);
    qld_ok(dir, &ours);
    let our_elf = elf::Elf::read(&dir.join(out));
    assert_eq!(our_elf.e_flags, 2, "qld must mark the output ELFv2");
    // libelf, and so `debugedit` in every Debian and rpm build, rejects a
    // file with a section whose size is not a multiple of its entry size.
    for section in &our_elf.sections {
        assert!(
            section.entsize == 0 || section.size % section.entsize == 0,
            "{}: size {:#x}, entry size {:#x}",
            section.name,
            section.size,
            section.entsize
        );
    }
    for (index, (name, linker)) in tools.references.iter().enumerate() {
        let reference = format!("{out}.ref{index}");
        let mut theirs: Vec<&str> = vec!["-o", &reference];
        theirs.extend_from_slice(args);
        run_ok(dir, linker, &theirs);
        let their_elf = elf::Elf::read(&dir.join(&reference));
        canon::assert_equivalent(name, &their_elf, &our_elf);
        // Where the local entry point of each exported function is.
        for theirs in their_elf.dynsyms.iter().filter(|s| s.shndx != 0) {
            let ours = our_elf.dynsyms.iter().find(|s| s.name == theirs.name);
            if let Some(ours) = ours.filter(|s| s.shndx != 0) {
                assert_eq!(
                    ours.other, theirs.other,
                    "{name}: st_other of {}",
                    ours.name
                );
            }
        }
    }
    our_elf
}

/// A minimal ELF64 little-endian reader for the parts the comparison needs.
mod elf {
    use std::path::Path;

    #[derive(Clone, Debug)]
    pub struct Section {
        pub name: String,
        pub sh_type: u32,
        pub flags: u64,
        pub addr: u64,
        pub offset: u64,
        pub size: u64,
        pub link: u32,
        pub entsize: u64,
    }

    #[derive(Clone, Debug)]
    pub struct Symbol {
        pub name: String,
        pub value: u64,
        pub size: u64,
        pub kind: u8,
        pub other: u8,
        pub shndx: u16,
    }

    #[derive(Clone, Debug)]
    pub struct Reloc {
        pub offset: u64,
        pub r_type: u32,
        pub symbol: Option<String>,
        pub addend: i64,
    }

    pub struct Elf {
        pub data: Vec<u8>,
        pub e_flags: u32,
        pub sections: Vec<Section>,
        pub symbols: Vec<Symbol>,
        pub dynsyms: Vec<Symbol>,
        pub relocs: Vec<Reloc>,
        pub dynamic: Vec<(i64, u64)>,
    }

    fn u16_at(data: &[u8], at: usize) -> u16 {
        u16::from_le_bytes(data[at..at + 2].try_into().unwrap())
    }
    fn u32_at(data: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
    }
    fn u64_at(data: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
    }
    fn c_string(data: &[u8], at: usize) -> String {
        let end = data[at..].iter().position(|&b| b == 0).unwrap_or(0) + at;
        String::from_utf8_lossy(&data[at..end]).into_owned()
    }

    fn read_symbols(data: &[u8], sections: &[Section], table: &Section) -> Vec<Symbol> {
        let strings = &sections[table.link as usize];
        (0..table.size / 24)
            .map(|i| {
                let at = (table.offset + i * 24) as usize;
                Symbol {
                    name: c_string(data, strings.offset as usize + u32_at(data, at) as usize),
                    kind: data[at + 4] & 0xf,
                    other: data[at + 5],
                    shndx: u16_at(data, at + 6),
                    value: u64_at(data, at + 8),
                    size: u64_at(data, at + 16),
                }
            })
            .collect()
    }

    impl Elf {
        pub fn read(path: &Path) -> Self {
            let data = std::fs::read(path).unwrap();
            assert_eq!(&data[..4], b"\x7fELF", "{} is not ELF", path.display());
            assert_eq!(u16_at(&data, 18), 21, "{} is not PowerPC64", path.display());
            let e_flags = u32_at(&data, 48);
            let shoff = u64_at(&data, 40) as usize;
            let shnum = u16_at(&data, 60) as usize;
            let shstrndx = u16_at(&data, 62) as usize;
            let mut sections: Vec<Section> = (0..shnum)
                .map(|i| {
                    let at = shoff + i * 64;
                    Section {
                        name: u32_at(&data, at).to_string(),
                        sh_type: u32_at(&data, at + 4),
                        flags: u64_at(&data, at + 8),
                        addr: u64_at(&data, at + 16),
                        offset: u64_at(&data, at + 24),
                        size: u64_at(&data, at + 32),
                        link: u32_at(&data, at + 40),
                        entsize: u64_at(&data, at + 56),
                    }
                })
                .collect();
            let names = sections[shstrndx].offset as usize;
            for section in &mut sections {
                let at = section.name.parse::<usize>().unwrap();
                section.name = c_string(&data, names + at);
            }
            let symbols = sections
                .iter()
                .find(|s| s.sh_type == 2)
                .map(|table| read_symbols(&data, &sections, table))
                .unwrap_or_default();
            let dynsyms = sections
                .iter()
                .find(|s| s.sh_type == 11)
                .map(|table| read_symbols(&data, &sections, table))
                .unwrap_or_default();
            let mut relocs = Vec::new();
            for section in sections
                .iter()
                .filter(|s| s.sh_type == 4 && s.flags & 2 != 0)
            {
                for i in 0..section.size / 24 {
                    let at = (section.offset + i * 24) as usize;
                    let info = u64_at(&data, at + 8);
                    let index = (info >> 32) as usize;
                    relocs.push(Reloc {
                        offset: u64_at(&data, at),
                        r_type: info as u32,
                        symbol: (index != 0).then(|| dynsyms[index].name.clone()),
                        addend: u64_at(&data, at + 16) as i64,
                    });
                }
            }
            let dynamic = sections
                .iter()
                .find(|s| s.sh_type == 6)
                .map(|section| {
                    (0..section.size / 16)
                        .map(|i| {
                            let at = (section.offset + i * 16) as usize;
                            (u64_at(&data, at) as i64, u64_at(&data, at + 8))
                        })
                        .take_while(|&(tag, _)| tag != 0)
                        .collect()
                })
                .unwrap_or_default();
            Self {
                data,
                e_flags,
                sections,
                symbols,
                dynsyms,
                relocs,
                dynamic,
            }
        }

        pub fn section(&self, name: &str) -> Option<&Section> {
            self.sections.iter().find(|s| s.name == name)
        }

        /// The allocated section holding `address`.
        pub fn section_at(&self, address: u64) -> Option<&Section> {
            self.sections
                .iter()
                .find(|s| s.flags & 2 != 0 && s.addr <= address && address < s.addr + s.size)
        }

        /// The file bytes at `address`, if it is in a section with contents.
        pub fn bytes_at(&self, address: u64, len: usize) -> Option<&[u8]> {
            let section = self.section_at(address)?;
            if section.sh_type == 8 {
                return None;
            }
            let at = (section.offset + (address - section.addr)) as usize;
            self.data.get(at..at + len)
        }

        pub fn word(&self, address: u64) -> Option<u32> {
            self.bytes_at(address, 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        }

        pub fn dword(&self, address: u64) -> Option<u64> {
            self.bytes_at(address, 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        }

        pub fn dynamic_value(&self, tag: i64) -> Option<u64> {
            self.dynamic
                .iter()
                .find(|&&(t, _)| t == tag)
                .map(|&(_, v)| v)
        }

        /// The TOC pointer: `.TOC.`, or `.got + 0x8000` without the symbol.
        pub fn toc(&self) -> u64 {
            self.symbols
                .iter()
                .find(|s| s.name == ".TOC." && s.shndx != 0)
                .map(|s| s.value)
                .or_else(|| self.section(".got").map(|s| s.addr + 0x8000))
                .unwrap_or(0)
        }
    }
}

/// The semantic comparison of two PowerPC64 outputs.
mod canon {
    use super::elf::{Elf, Reloc};
    use super::*;

    const R_PPC64_ADDR64: u32 = 38;
    const R_PPC64_GLOB_DAT: u32 = 20;
    const R_PPC64_JMP_SLOT: u32 = 21;
    const R_PPC64_RELATIVE: u32 = 22;
    const R_PPC64_IRELATIVE: u32 = 248;
    const DT_PPC64_GLINK: i64 = 0x7000_0000;
    const DT_PPC64_OPT: i64 = 0x7000_0003;

    fn sext16(v: u32) -> i64 {
        i64::from(v as u16 as i16)
    }

    fn sext34(v: u64) -> i64 {
        ((v << 30) as i64) >> 30
    }

    /// What is known about each register: the address it holds.
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Known {
        /// The address each register holds, if known.
        regs: [Option<u64>; 32],
        /// Known values spilled to the stack frame: `(offset from r1,
        /// value)`, as compilers spill a hoisted `addis`.
        stack: [Option<(i64, u64)>; 16],
    }

    impl Known {
        const NONE: Self = Self {
            regs: [None; 32],
            stack: [None; 16],
        };

        fn spilled(&self, offset: i64) -> Option<u64> {
            self.stack
                .iter()
                .flatten()
                .find(|(o, _)| *o == offset)
                .map(|&(_, v)| v)
        }

        fn spill(&mut self, offset: i64, value: Option<u64>) {
            for slot in &mut self.stack {
                if slot.is_some_and(|(o, _)| o == offset) {
                    *slot = None;
                }
            }
            if let Some(value) = value
                && let Some(slot) = self.stack.iter_mut().find(|s| s.is_none())
            {
                *slot = Some((offset, value));
            }
        }

        /// What both states agree on.
        fn meet(mut self, other: &Self) -> Self {
            for (m, a) in self.regs.iter_mut().zip(other.regs) {
                if *m != a {
                    *m = None;
                }
            }
            for slot in &mut self.stack {
                if let Some((offset, value)) = *slot
                    && other.spilled(offset) != Some(value)
                {
                    *slot = None;
                }
            }
            self
        }
    }

    /// One decoded instruction.
    struct Step {
        /// Its canonical form (`None` for what the comparison drops).
        text: Option<String>,
        /// The register values after it.
        after: Known,
        /// Its size.
        len: u64,
        /// Where it branches, other than a call.
        target: Option<u64>,
        /// Whether execution can continue with the next instruction.
        falls_through: bool,
    }

    /// A GOT, `.toc` or `.branch_lt` word: what it holds.
    enum Entry {
        /// The address of something.
        Address(String),
        /// Something else (a TLS offset, a module ID, a constant).
        Other(String),
    }

    struct Canon<'e> {
        elf: &'e Elf,
        toc: u64,
    }

    impl Canon<'_> {
        fn reloc_at(&self, address: u64) -> Option<&Reloc> {
            self.elf.relocs.iter().find(|r| r.offset == address)
        }

        /// A symbolic name for an address: the symbol holding it, the TOC
        /// pointer, or a section offset.
        fn describe(&self, address: u64) -> String {
            if address == self.toc {
                return ".TOC.".into();
            }
            // GOT entries are ordered differently by each linker: name
            // them by what they hold.
            if self.is_table(address) {
                return match self.entry(address) {
                    Entry::Address(name) | Entry::Other(name) => format!("&[{name}]"),
                };
            }
            let candidates = self.elf.symbols.iter().filter(|s| {
                matches!(s.kind, 0..=2) && s.shndx != 0 && s.shndx < 0xff00 && !s.name.is_empty()
            });
            let best = candidates
                .clone()
                .filter(|s| s.value <= address && address < s.value + s.size)
                .max_by_key(|s| s.value)
                .or_else(|| {
                    candidates
                        .filter(|s| s.value == address)
                        .max_by_key(|s| s.name.clone())
                });
            if let Some(symbol) = best {
                return if symbol.value == address {
                    symbol.name.clone()
                } else {
                    format!("{}+{:#x}", symbol.name, address - symbol.value)
                };
            }
            // Unnamed data: name it by the first relocation that fills it
            // (a table of pointers, say).
            let next = self
                .elf
                .relocs
                .iter()
                .filter(|r| r.offset >= address && r.offset < address + 64)
                .map(|r| r.offset)
                .min();
            match (self.elf.section_at(address), next) {
                (Some(_), Some(next)) => match self.entry(next) {
                    Entry::Address(name) | Entry::Other(name) => {
                        format!("data[{name}]-{:#x}", next - address)
                    }
                },
                // Merged constants land at different offsets in each
                // linker's output: name them by their bytes.
                (Some(section), None) if section.flags & 4 == 0 && section.sh_type != 8 => {
                    let bytes = self.elf.bytes_at(address, 4).unwrap_or_default();
                    format!("const{bytes:02x?}")
                }
                (Some(section), None) => {
                    format!("{}+{:#x}", section.name, address - section.addr)
                }
                // Not an address in the output: a value the analysis
                // mistook for one.
                (None, _) => format!("?{address:#x}"),
            }
        }

        /// What the 8-byte table word at `address` holds.
        fn entry(&self, address: u64) -> Entry {
            if let Some(reloc) = self.reloc_at(address) {
                let target = || {
                    reloc
                        .symbol
                        .clone()
                        .unwrap_or_else(|| self.describe(reloc.addend as u64))
                };
                return match reloc.r_type {
                    R_PPC64_ADDR64 | R_PPC64_GLOB_DAT | R_PPC64_JMP_SLOT => {
                        Entry::Address(match &reloc.symbol {
                            Some(name) if reloc.addend != 0 => {
                                format!("{name}+{:#x}", reloc.addend)
                            }
                            _ => target(),
                        })
                    }
                    R_PPC64_RELATIVE => Entry::Address(self.describe(reloc.addend as u64)),
                    R_PPC64_IRELATIVE => {
                        Entry::Address(format!("ifunc({})", self.describe(reloc.addend as u64)))
                    }
                    other => Entry::Other(format!("dyn{other}({})", target())),
                };
            }
            let value = self.elf.dword(address).unwrap_or(0);
            if value != 0 && self.elf.section_at(value).is_some() {
                Entry::Address(self.describe(value))
            } else {
                Entry::Other(format!("{value:#x}"))
            }
        }

        fn is_table(&self, address: u64) -> bool {
            self.elf.section_at(address).is_some_and(|s| {
                matches!(
                    s.name.as_str(),
                    ".got" | ".toc" | ".got.plt" | ".plt" | ".branch_lt"
                )
            })
        }

        /// Follows a branch through PLT call stubs and range-extension
        /// thunks to where it ends up.
        fn destination(&self, target: u64, depth: u32) -> String {
            let words: Vec<u32> = (0..9)
                .map_while(|i| self.elf.word(target + i * 4))
                .collect();
            let mut i = 0;
            if words.first() == Some(&0xf841_0018) {
                i = 1; // std r2, 24(r1)
            }
            let at = target + 4 * i as u64;
            if depth >= 4 {
                return self.describe(target);
            }
            // b dest (after saving r2)
            if i == 1
                && let Some(&b) = words.get(1)
                && b & 0xfc00_0003 == 0x4800_0000
            {
                return self.destination(at.wrapping_add_signed(sext_branch(b)), depth + 1);
            }
            // pld r12, slot@pcrel / paddi r12, 0, dest@pcrel, 1; mtctr r12; bctr
            if let [prefix, suffix, 0x7d89_03a6, 0x4e80_0420, ..] = words[i..]
                && prefix & 0xfc10_0000 == 0x0410_0000
            {
                let prefixed = (u64::from(prefix) << 32) | u64::from(suffix);
                let d = sext34(((prefixed >> 16) & 0x3_ffff_0000) | (prefixed & 0xffff));
                let ea = at.wrapping_add_signed(d);
                match suffix & 0xffff_0000 {
                    0xe580_0000 => return self.through_slot(ea, depth),
                    0x3980_0000 => return self.destination(ea, depth + 1),
                    _ => {}
                }
            }
            // addis r12, r2, ha; addi r12, r12, lo; mtctr r12; bctr
            if let [addis, addi, 0x7d89_03a6, 0x4e80_0420, ..] = words[i..]
                && addis >> 16 == 0x3d82
                && addi >> 16 == 0x398c
            {
                let dest = self
                    .toc
                    .wrapping_add_signed(sext16(addis) << 16)
                    .wrapping_add_signed(sext16(addi));
                return self.destination(dest, depth + 1);
            }
            // mflr r12; bcl 20,31,.+4; mflr r11; mtlr r12;
            // addis r12, r11, ha; addi r12, r12, lo (or ld r12, lo(r12));
            // mtctr r12; bctr
            if let [
                0x7d88_02a6,
                0x429f_0005,
                0x7d68_02a6,
                0x7d88_03a6,
                addis,
                low,
                0x7d89_03a6,
                0x4e80_0420,
                ..,
            ] = words[i..]
                && addis >> 16 == 0x3d8b
            {
                let ea = (at + 8)
                    .wrapping_add_signed(sext16(addis) << 16)
                    .wrapping_add_signed(sext16(low & !3));
                match low >> 16 {
                    0x398c => {
                        let dest = (at + 8)
                            .wrapping_add_signed(sext16(addis) << 16)
                            .wrapping_add_signed(sext16(low));
                        return self.destination(dest, depth + 1);
                    }
                    0xe98c => return self.through_slot(ea, depth),
                    _ => {}
                }
            }
            // addis rX, r2, ha; ld r12, lo(rX); mtctr r12; bctr
            if let [addis, ld, 0x7d89_03a6, 0x4e80_0420, ..] = words[i..] {
                let base = if addis >> 26 == 15 && (addis >> 16) & 31 == 2 {
                    Some(self.toc.wrapping_add_signed(sext16(addis) << 16))
                } else if addis >> 16 == 0x3d8c {
                    // A global entry stub: r12 is its own address.
                    Some(target.wrapping_add_signed(sext16(addis) << 16))
                } else {
                    None
                };
                if let Some(base) = base
                    && ld >> 26 == 58
                    && (ld >> 16) & 31 == (addis >> 21) & 31
                {
                    let slot = base.wrapping_add_signed(sext16(ld & !3));
                    return self.through_slot(slot, depth);
                }
            }
            // ld r12, lo(r2); mtctr r12; bctr
            if let [ld, 0x7d89_03a6, 0x4e80_0420, ..] = words[i..]
                && ld >> 26 == 58
                && (ld >> 16) & 31 == 2
            {
                let slot = self.toc.wrapping_add_signed(sext16(ld & !3));
                return self.through_slot(slot, depth);
            }
            self.describe(target)
        }

        fn through_slot(&self, slot: u64, depth: u32) -> String {
            if let Some(reloc) = self.reloc_at(slot)
                && reloc.r_type == R_PPC64_JMP_SLOT
            {
                return format!("plt({})", reloc.symbol.clone().unwrap_or_default());
            }
            match self.entry(slot) {
                Entry::Address(name) if name.starts_with("ifunc(") => format!("plt({name})"),
                Entry::Address(_) if depth < 4 => {
                    let value = self
                        .reloc_at(slot)
                        .map_or_else(|| self.elf.dword(slot).unwrap_or(0), |r| r.addend as u64);
                    self.destination(value, depth + 1)
                }
                Entry::Address(name) | Entry::Other(name) => format!("slot({name})"),
            }
        }

        /// Decodes the instruction at `at` with the register values
        /// `known` holds before it.
        fn step(&self, at: u64, known: &Known) -> Option<Step> {
            let insn = self.elf.word(at)?;
            let op = insn >> 26;
            let rt = ((insn >> 21) & 31) as usize;
            let ra = ((insn >> 16) & 31) as usize;
            let base = |r: usize| -> Option<u64> {
                if r == 0 {
                    return None;
                }
                known.regs[r].or_else(|| (r == 2).then_some(self.toc))
            };
            let mut after = *known;
            let mut step = Step {
                text: None,
                after: *known,
                len: 4,
                target: None,
                falls_through: true,
            };
            match op {
                _ if insn == 0x6000_0000 => {}
                // std rS, d(r1): a spill.
                62 if ra == 1 && insn & 3 == 0 => {
                    step.text = Some(format!("{insn:08x}"));
                    after.spill(sext16(insn & !3), known.regs[rt]);
                }
                // ld rT, d(r1): a reload.
                58 if ra == 1 && insn & 3 == 0 => {
                    step.text = Some(format!("{insn:08x}"));
                    after.regs[rt] = known.spilled(sext16(insn & !3));
                }
                // blr, bctr
                _ if insn == 0x4e80_0020 || insn == 0x4e80_0420 => {
                    step.text = Some(format!("{insn:08x}"));
                    step.falls_through = false;
                }
                1 => {
                    let suffix = self.elf.word(at + 4)?;
                    step.len = 8;
                    let prefixed = (u64::from(insn) << 32) | u64::from(suffix);
                    let d = sext34(((prefixed >> 16) & 0x3_ffff_0000) | (prefixed & 0xffff));
                    let srt = ((suffix >> 21) & 31) as usize;
                    after.regs[srt] = None;
                    let ea = at.wrapping_add_signed(d);
                    step.text = Some(if insn & 0x0010_0000 == 0 {
                        format!("{prefixed:016x}")
                    } else {
                        match suffix >> 26 {
                            14 => format!("addr r{srt}, {}", self.describe(ea)),
                            57 if self.is_table(ea) => match self.entry(ea) {
                                Entry::Address(name) => format!("addr r{srt}, {name}"),
                                Entry::Other(name) => format!("pld r{srt}, [{name}]"),
                            },
                            other => format!("p{other} r{srt}, [{}]", self.describe(ea)),
                        }
                    });
                }
                15 if base(ra).is_some() => {
                    after.regs[rt] = base(ra).map(|b| b.wrapping_add_signed(sext16(insn) << 16));
                }
                14 if base(ra).is_some() => {
                    let ea = base(ra)?.wrapping_add_signed(sext16(insn));
                    step.text = Some(format!("addr r{rt}, {}", self.describe(ea)));
                    after.regs[rt] = Some(ea);
                }
                32..=58 | 61 | 62 if base(ra).is_some() => {
                    let mask = form_mask(op, insn);
                    let d = sext16(insn & !mask);
                    let ea = base(ra)?.wrapping_add_signed(d);
                    let form = insn & mask;
                    step.text = Some(if op == 58 && form == 0 && self.is_table(ea) {
                        match self.entry(ea) {
                            Entry::Address(name) => format!("addr r{rt}, {name}"),
                            Entry::Other(name) => format!("ld r{rt}, [{name}]"),
                        }
                    } else {
                        format!("op{op}.{form} r{rt}, [{}]", self.describe(ea))
                    });
                    if !matches!(op, 36..=39 | 44..=55 | 62) {
                        after.regs[rt] = None;
                    }
                    // A link-time address loaded from a table entry.
                    if op == 58 && form == 0 && self.is_table(ea) {
                        after.regs[rt] = match self.reloc_at(ea) {
                            Some(reloc) if reloc.r_type == R_PPC64_RELATIVE => {
                                Some(reloc.addend as u64)
                            }
                            Some(_) => None,
                            None => self
                                .elf
                                .dword(ea)
                                .filter(|&v| self.elf.section_at(v).is_some()),
                        };
                    }
                }
                18 => {
                    let target = if insn & 2 != 0 {
                        sext_branch(insn) as u64
                    } else {
                        at.wrapping_add_signed(sext_branch(insn))
                    };
                    let link = insn & 1 != 0;
                    step.text = Some(format!(
                        "{} {}",
                        if link { "bl" } else { "b" },
                        self.destination(target, 0)
                    ));
                    if link {
                        // A call clobbers the volatile registers.
                        for register in [0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
                            after.regs[register] = None;
                        }
                    } else {
                        step.target = Some(target);
                        step.falls_through = false;
                    }
                }
                16 => {
                    let target = at.wrapping_add_signed(sext16(insn & 0xfffc));
                    step.text = Some(format!(
                        "bc {:#x} {}",
                        insn & 0x03ff_0003,
                        self.describe(target)
                    ));
                    step.target = Some(target);
                }
                _ => {
                    step.text = Some(format!("{insn:08x}"));
                    // A load or store from a base the analysis cannot
                    // follow (a register the other linker's code may have
                    // made TOC-relative).
                    if matches!(op, 14 | 15 | 32..=58 | 61 | 62) && ra != 0 && ra != 1 {
                        let mask = form_mask(op, insn);
                        let form = insn & mask;
                        let d = sext16(insn & !mask);
                        step.text = Some(format!("op{op}.{form} r{rt}, [?r{ra}{d:+}]"));
                    }
                    // Stores and compares write no register there.
                    // Stores, compares, and vector and floating-point
                    // instructions write no general register there.
                    if !matches!(op, 4 | 10 | 11 | 17 | 19 | 36..=39 | 44 | 45 | 48..=55 | 57 | 59..=63)
                    {
                        after.regs[rt] = None;
                    }
                    // Logical and rotate instructions write rA.
                    if matches!(op, 20..=31) {
                        after.regs[ra] = None;
                    }
                    // bctrl, blrl: an indirect call.
                    if op == 19 && insn & 1 != 0 {
                        for register in [0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
                            after.regs[register] = None;
                        }
                    }
                }
            }
            if after.regs[1] != known.regs[1]
                || (op == 62 && ra == 1 && insn & 3 == 1)
                || (op == 14 && rt == 1)
            {
                // The stack pointer moved.
                after.stack = [None; 16];
            }
            step.after = after;
            Some(step)
        }

        /// The canonical instructions of the `size` bytes at `start`. The
        /// register values the TOC-relative addressing builds are tracked
        /// along the function's branches (a value is known at a join only
        /// if every path agrees on it), since compilers hoist an `addis`
        /// out of a loop.
        fn body(&self, start: u64, size: u64) -> Vec<String> {
            let end = start + size;
            let mut entry = Known::NONE;
            entry.regs[12] = Some(start);
            let mut states: BTreeMap<u64, Known> = BTreeMap::new();
            states.insert(start, entry);
            let mut work = vec![start];
            while let Some(pc) = work.pop() {
                let Some(state) = states.get(&pc).copied() else {
                    continue;
                };
                let Some(step) = self.step(pc, &state) else {
                    continue;
                };
                let next = step.falls_through.then_some(pc + step.len);
                for successor in [next, step.target].into_iter().flatten() {
                    if successor < start || successor >= end {
                        continue;
                    }
                    let merged = match states.get(&successor) {
                        None => step.after,
                        Some(old) => old.meet(&step.after),
                    };
                    if states.get(&successor) != Some(&merged) {
                        states.insert(successor, merged);
                        work.push(successor);
                    }
                }
            }
            let mut out = Vec::new();
            let mut pc = start;
            while pc < end {
                let state = states.get(&pc).copied().unwrap_or(Known::NONE);
                let Some(step) = self.step(pc, &state) else {
                    break;
                };
                out.extend(step.text);
                pc += step.len;
            }
            out
        }

        /// Every dynamic relocation, as `type target @ place`.
        fn relocations(&self) -> Vec<String> {
            let mut out: Vec<String> = self
                .elf
                .relocs
                .iter()
                .map(|reloc| {
                    let place = if self.is_table(reloc.offset) {
                        "table".to_string()
                    } else {
                        self.describe(reloc.offset)
                    };
                    let target = match (reloc.r_type, &reloc.symbol) {
                        (_, Some(name)) => format!("{name}+{:#x}", reloc.addend),
                        // A code address may be a stub standing for a
                        // function (an IFUNC's canonical address): name
                        // where it leads.
                        (R_PPC64_RELATIVE, None) => self.destination(reloc.addend as u64, 0),
                        (R_PPC64_IRELATIVE, None) => self.describe(reloc.addend as u64),
                        (_, None) => format!("{:#x}", reloc.addend),
                    };
                    // Unnamed read-only data is compared by kind only (see
                    // `equivalent`).
                    let target = match target.split_once("const[") {
                        Some((head, _)) => format!("{head}const"),
                        None => target,
                    };
                    format!("{} {target} @ {place}", reloc.r_type)
                })
                .collect();
            out.sort();
            out
        }
    }

    /// The low displacement bits a DS- or DQ-form instruction uses for
    /// its opcode extension.
    fn form_mask(op: u32, insn: u32) -> u32 {
        match op {
            56 => 0xf,
            61 if insn & 3 == 1 => 0xf,
            57 | 58 | 61 | 62 => 3,
            _ => 0,
        }
    }

    fn sext_branch(insn: u32) -> i64 {
        i64::from(((insn & 0x03ff_fffc) << 6) as i32 >> 6)
    }

    /// The functions of `elf` with their extent: sized function symbols,
    /// and unsized ones up to the next symbol.
    fn functions(elf: &Elf) -> BTreeMap<String, (u64, u64, u8)> {
        let mut starts: Vec<u64> = elf
            .symbols
            .iter()
            .filter(|s| s.shndx != 0 && s.shndx < 0xff00 && s.kind != 3 && s.kind != 4)
            .map(|s| s.value)
            .collect();
        starts.sort_unstable();
        starts.dedup();
        let mut out = BTreeMap::new();
        for symbol in &elf.symbols {
            if symbol.kind != 2 || symbol.shndx == 0 || symbol.shndx >= 0xff00 {
                continue;
            }
            let size = if symbol.size != 0 {
                symbol.size
            } else {
                let section = &elf.sections[symbol.shndx as usize];
                let next = starts
                    .iter()
                    .copied()
                    .find(|&s| s > symbol.value)
                    .unwrap_or(section.addr + section.size);
                next.min(section.addr + section.size) - symbol.value
            };
            out.insert(symbol.name.clone(), (symbol.value, size, symbol.other));
        }
        out
    }

    /// Whether two canonical instructions agree: equal, or one is an
    /// access through a base register the analysis could not resolve and
    /// the other the same access resolved to a symbol.
    fn equivalent(x: &str, y: &str) -> bool {
        if x == y {
            return true;
        }
        let unresolved = |a: &str, b: &str| {
            a.split_once(", [?").is_some_and(|(head, _)| {
                b.split_once(", [").is_some_and(|(other, _)| head == other)
                    // An `addi` from an unresolved base, and the address
                    // the other linker's code computes there.
                    || head
                        .strip_prefix("op14.0 ")
                        .is_some_and(|register| b.starts_with(&format!("addr {register}, ")))
            })
        };
        let stray = |a: &str| a.split_once("?0x").map(|(head, _)| head.to_string());
        if let (Some(a), Some(b)) = (stray(x), stray(y)) {
            return a == b;
        }
        // Unnamed read-only data (merged constants, jump tables whose
        // entries are link-time offsets) cannot be told apart reliably.
        let unnamed = |a: &str| a.split_once("const[").map(|(head, _)| head.to_string());
        if let (Some(a), Some(b)) = (unnamed(x), unnamed(y)) {
            return a == b;
        }
        unresolved(x, y) || unresolved(y, x)
    }

    /// Checks `.glink`: `DT_PPC64_GLINK + 32` is the first lazy entry, each
    /// entry branches back to the resolver, and the resolver reaches
    /// `DT_PLTGOT`.
    fn check_glink(label: &str, elf: &Elf) {
        let slots = elf
            .relocs
            .iter()
            .filter(|r| r.r_type == R_PPC64_JMP_SLOT)
            .count() as u64;
        if slots == 0 {
            return;
        }
        let glink = elf
            .dynamic_value(DT_PPC64_GLINK)
            .unwrap_or_else(|| panic!("{label}: no DT_PPC64_GLINK"));
        let pltgot = elf
            .dynamic_value(3)
            .unwrap_or_else(|| panic!("{label}: no DT_PLTGOT"));
        let first = glink + 32;
        let header = first - 60;
        assert_eq!(elf.word(header), Some(0x7c08_02a6), "{label}: resolver");
        let offset = elf.dword(header + 52).unwrap();
        assert_eq!(
            header + 8 + offset,
            pltgot,
            "{label}: resolver reaches .plt"
        );
        for index in 0..slots {
            let entry = first + index * 4;
            let insn = elf.word(entry).unwrap();
            assert_eq!(insn >> 26, 18, "{label}: lazy entry {index} is a branch");
            assert_eq!(
                entry.wrapping_add_signed(sext_branch(insn)),
                header,
                "{label}: lazy entry {index} branches to the resolver"
            );
        }
    }

    /// Asserts that `ours` relocated every function it shares with
    /// `theirs` (linked by `label`) the same way, and has the same dynamic
    /// relocations.
    pub fn assert_equivalent(label: &str, theirs: &Elf, ours: &Elf) {
        let (a, b) = (
            Canon {
                elf: theirs,
                toc: theirs.toc(),
            },
            Canon {
                elf: ours,
                toc: ours.toc(),
            },
        );
        let their_functions = functions(theirs);
        let our_functions = functions(ours);
        let mut compared = 0;
        for (name, &(start, size, other)) in &our_functions {
            let Some(&(their_start, their_size, their_other)) = their_functions.get(name) else {
                continue;
            };
            // These address the save area from r12, which the analysis
            // takes for a global entry point's address; the tests compare
            // their words instead (`routine`).
            if name.starts_with("_savegpr1_") || name.starts_with("_restgpr1_") {
                continue;
            }
            // The local entry point; not the visibility, which GNU ld and
            // qld drop from a hidden symbol made local and lld keeps.
            assert_eq!(
                other & 0xe0,
                their_other & 0xe0,
                "{name}: st_other differs from {label}"
            );
            let size = size.min(their_size);
            let (ours_body, theirs_body) = (b.body(start, size), a.body(their_start, size));
            if let Some(at) = (0..ours_body.len().max(theirs_body.len())).find(|&i| {
                match (ours_body.get(i), theirs_body.get(i)) {
                    (Some(x), Some(y)) => !equivalent(x, y),
                    _ => true,
                }
            }) {
                let window = |body: &[String]| {
                    body.get(at.saturating_sub(3)..(at + 4).min(body.len()))
                        .unwrap_or_default()
                        .to_vec()
                };
                panic!(
                    "{name} was relocated differently from {label} at canonical instruction {at}\n{label}: {:#?}\nqld: {:#?}",
                    window(&theirs_body),
                    window(&ours_body)
                );
            }
            compared += 1;
        }
        assert!(compared > 0, "no function compared with {label}");
        assert_eq!(
            a.relocations(),
            b.relocations(),
            "dynamic relocations differ from {label}"
        );
        for tag in [1i64, 14, 2, 20, 23] {
            // NEEDED, SONAME, PLTRELSZ, PLTREL, JMPREL presence.
            assert_eq!(
                theirs.dynamic_value(tag).is_some(),
                ours.dynamic_value(tag).is_some(),
                "dynamic tag {tag} differs from {label}"
            );
        }
        assert_eq!(
            theirs.dynamic_value(2),
            ours.dynamic_value(2),
            "DT_PLTRELSZ differs from {label}"
        );
        if label == "lld" {
            assert_eq!(
                theirs.dynamic_value(DT_PPC64_OPT),
                ours.dynamic_value(DT_PPC64_OPT),
                "DT_PPC64_OPT differs from {label}"
            );
        }
        check_glink(label, ours);
        if label == "lld" {
            check_glink(label, theirs);
        }
    }
}

const TOC_MAIN: &str = r#"
extern int ext_var;
extern int ext_func(int);
static int local_var = 5;
int global_var = 7;
long table[4] = {1, 2, 3, 4};
long *table_pointer = &table[2];

static int helper(int x) { return x * 3 + local_var; }

__attribute__((noinline)) int caller(int x) {
  return ext_func(x) + helper(x) + ext_var + global_var + (int)table[x & 3];
}

__attribute__((noinline)) int *addr_of(void) { return &ext_var; }

__attribute__((noinline)) long through_pointer(void) { return *table_pointer; }

static void sys_exit(long code) {
  register long r0 __asm__("r0") = 1;
  register long r3 __asm__("r3") = code;
  __asm__ volatile("sc" : "+r"(r0), "+r"(r3) : : "memory", "cr0");
  for (;;) {
  }
}

void _start(void) { sys_exit(caller(1) + *addr_of() + through_pointer()); }
"#;

const TOC_OTHER: &str = r#"
int ext_var = 11;
int ext_func(int x) { return x + ext_var; }
"#;

/// Calls between objects enter at the local entry point, and TOC-indirect
/// loads through `.toc` become TOC-relative, in static and
/// position-independent executables.
#[test]
fn toc_accesses_and_calls_match() {
    let tools = require!();
    let dir = scratch("toc");
    for (name, flags) in [("pic", "-fPIC"), ("nopic", "-fno-PIC")] {
        compile(
            tools,
            &dir,
            &format!("main-{name}.c"),
            TOC_MAIN,
            &["-O2", flags],
        );
        compile(
            tools,
            &dir,
            &format!("other-{name}.c"),
            TOC_OTHER,
            &["-O2", flags],
        );
    }
    link_and_compare(
        tools,
        &dir,
        "static",
        &["-static", "-e", "_start", "main-nopic.o", "other-nopic.o"],
    );
    let pie = link_and_compare(
        tools,
        &dir,
        "pie",
        &["-pie", "-e", "_start", "main-pic.o", "other-pic.o"],
    );
    assert!(
        pie.relocs.iter().all(|r| r.r_type == 22),
        "a PIE with everything local needs only relative relocations"
    );
}

/// GNU ld's `elf64lppc` script puts `.toc` inside the output `.got`
/// (`*(.got .toc)`), so both stay within reach of the TOC pointer; lld
/// leaves `.toc` as a separate orphan.
#[test]
fn toc_goes_into_the_got_section() {
    let tools = require!();
    let dir = scratch("toc-placement");
    compile(tools, &dir, "toc.s", TOC_ASM, &[]);
    let ours = link_and_compare(tools, &dir, "exe", &["-static", "-e", "get", "toc.o"]);
    assert!(
        ours.section(".toc").is_none(),
        "`.toc` should have been merged into `.got`"
    );
    let got = ours.section(".got").expect(".got");
    assert!(
        got.size >= 16,
        "`.got` should hold the reserved word and the `.toc` entry, not {}",
        got.size
    );
    // The `.toc` entry stays within reach of the TOC pointer.
    let toc = ours.toc();
    let end = got.addr + got.size;
    assert!(
        end > toc.wrapping_sub(0x8000) && end <= toc.wrapping_add(0x8000),
        "`.toc` is out of reach of the TOC pointer"
    );
}

const TOC_ASM: &str = r#"
	.abiversion 2
	.text
	.globl	get
	.type	get,@function
get:
	addis	3, 2, .LC0@toc@ha
	ld	3, .LC0@toc@l(3)
	lwz	3, 0(3)
	blr
	.size	get, .-get

	.section	.toc,"aw",@progbits
.LC0:
	.tc	counter[TC],counter

	.data
	.globl	counter
counter:
	.long	7
"#;

const LIBRARY: &str = r#"
int lib_var = 42;
int lib_func(int x) { return x + lib_var; }
int lib_other(int x) { return lib_func(x) * 2; }
"#;

const DYNAMIC_MAIN: &str = r#"
extern int lib_var;
extern int lib_func(int);
extern int lib_other(int);
int (*pointer)(int) = lib_other;

__attribute__((noinline)) int use_library(int x) {
  return lib_func(x) + lib_other(x) + lib_var + pointer(x);
}

int main(void) { return use_library(1); }
"#;

/// A shared library and an executable using it: PLT call stubs that save
/// and restore `r2`, `.glink`, `JMP_SLOT` and `GLOB_DAT` relocations.
#[test]
fn dynamic_linking_matches() {
    let tools = require!();
    let dir = scratch("dynamic");
    compile(tools, &dir, "lib.c", LIBRARY, &["-O2", "-fPIC"]);
    compile(tools, &dir, "main.c", DYNAMIC_MAIN, &["-O2", "-fPIC"]);
    link_and_compare(
        tools,
        &dir,
        "libdemo.so",
        &["-shared", "-soname", "libdemo.so", "lib.o"],
    );
    for (name, extra) in [("pie", &["-pie"][..]), ("exe", &[][..])] {
        let mut args: Vec<&str> = extra.to_vec();
        args.extend([
            "-e",
            "main",
            "--dynamic-linker",
            "/lib64/ld64.so.2",
            "main.o",
            "libdemo.so",
        ]);
        link_and_compare(tools, &dir, name, &args);
        args.extend(["-z", "now"]);
        link_and_compare(tools, &dir, &format!("{name}-now"), &args);
    }
}

const IFUNC: &str = r#"
static int impl_one(void) { return 1; }
static int impl_two(void) { return 2; }
volatile int choose_one;
static void *resolve_pick(void) { return choose_one ? (void *)impl_one : (void *)impl_two; }
int pick(void) __attribute__((ifunc("resolve_pick")));
int (*pick_pointer)(void) = pick;
__attribute__((noinline)) int use_pick(void) { return pick() + pick_pointer() + impl_one(); }
"#;

/// An IFUNC in a static executable and in a PIE: calls go through a stub
/// that saves r2, and in the PIE the `IRELATIVE` relocation is in
/// `.rela.dyn`, where PowerPC64's dynamic linker applies it (not in
/// `.rela.plt`, whose slots it sets up for lazy binding).
#[test]
fn ifunc_matches() {
    let tools = require!();
    let dir = scratch("ifunc");
    compile(tools, &dir, "ifunc.c", IFUNC, &["-O2", "-fPIC"]);
    link_and_compare(
        tools,
        &dir,
        "static",
        &["-static", "-e", "use_pick", "ifunc.o"],
    );
    let pie = link_and_compare(tools, &dir, "pie", &["-pie", "-e", "use_pick", "ifunc.o"]);
    let rela_plt = pie.section(".rela.plt").map_or(0, |s| s.size);
    assert_eq!(rela_plt, 0, "IRELATIVE relocations belong in .rela.dyn");
    assert!(pie.relocs.iter().any(|r| r.r_type == 248));
}

const TLS_DEFS: &str = r#"
__thread int tls_gd = 3;
static __thread int tls_ld_a = 4;
static __thread int tls_ld_b = 5;
__thread int tls_ie __attribute__((tls_model("initial-exec"))) = 6;
__thread long tls_big[3] = {1, 2, 3};

__attribute__((noinline)) int *gd_address(void) { return &tls_gd; }
__attribute__((noinline)) int ld_sum(void) { return tls_ld_a + tls_ld_b; }
__attribute__((noinline)) int ie_value(void) { return tls_ie; }
__attribute__((noinline)) long big_value(int i) { return tls_big[i]; }
"#;

const TLS_LOCAL_EXEC: &str = r#"
__thread int tls_le __attribute__((tls_model("local-exec"))) = 7;
__attribute__((noinline)) int le_value(void) { return tls_le; }
"#;

const TLS_USER: &str = r#"
extern __thread int tls_gd;
extern __thread int shared_tls;
__attribute__((noinline)) int from_other(void) { return tls_gd + shared_tls; }
"#;

const TLS_SHARED: &str = r#"
__thread int shared_tls = 8;
int shared_function(int x) { return x + 1; }
"#;

/// The TLS models: relaxed to local-exec in an executable, to
/// initial-exec for a shared library's variable, and kept dynamic in a
/// shared library.
#[test]
fn tls_models_match() {
    let tools = require!();
    let dir = scratch("tls");
    for (name, source) in [
        ("defs", TLS_DEFS),
        ("user", TLS_USER),
        ("shared", TLS_SHARED),
        ("le", TLS_LOCAL_EXEC),
    ] {
        compile(tools, &dir, &format!("{name}.c"), source, &["-O2", "-fPIC"]);
    }
    link_and_compare(
        tools,
        &dir,
        "libshared.so",
        &["-shared", "-soname", "libshared.so", "shared.o"],
    );
    link_and_compare(
        tools,
        &dir,
        "libtls.so",
        &["-shared", "defs.o", "user.o", "libshared.so"],
    );
    link_and_compare(
        tools,
        &dir,
        "exe",
        &[
            "-pie",
            "-e",
            "le_value",
            "defs.o",
            "user.o",
            "le.o",
            "libshared.so",
        ],
    );
}

const PCREL: &str = r#"
extern int ext_var;
extern int ext_func(int);
static int local_var = 5;
__thread int tls_gd = 3;
static __thread int tls_ld = 4;
extern __thread int tls_ie __attribute__((tls_model("initial-exec")));

__attribute__((noinline)) int pcrel_caller(int x) {
  return ext_func(x) + local_var + ext_var;
}
__attribute__((noinline)) int *pcrel_address(void) { return &ext_var; }
__attribute__((noinline)) int pcrel_tls(void) { return tls_gd + tls_ld + tls_ie; }
"#;

const PCREL_OTHER: &str = r#"
int ext_var = 11;
__thread int tls_ie = 9;
int ext_func(int x) { return x + ext_var; }
"#;

const TOC_CALLER: &str = r#"
extern int pcrel_caller(int);
extern int ext_var;
__attribute__((noinline)) int toc_caller(int x) { return pcrel_caller(x) + ext_var; }
"#;

const PCREL_LIBRARY: &str = r#"
extern int outside_function(int);
extern int lib_data;
__attribute__((noinline)) int calls_outside(int x) { return outside_function(x) + lib_data; }
int lib_data = 5;
"#;

/// Power10 PC-relative code: `R_PPC64_GOT_PCREL34` relaxed to
/// `R_PPC64_PCREL34` (with `R_PPC64_PCREL_OPT`), `R_PPC64_REL24_NOTOC`
/// calls into TOC-based code (through a thunk that sets up `r12`) and
/// through the PLT (a stub that loads the PLT word PC-relatively), calls
/// from TOC-based code into PC-relative code, and the PC-relative TLS
/// sequences.
#[test]
fn power10_pcrel_matches() {
    let tools = require!();
    let dir = scratch("pcrel");
    let power10 = ["-O2", "-fPIC", "-mcpu=power10"];
    compile(tools, &dir, "pcrel.c", PCREL, &power10);
    compile(tools, &dir, "library.c", PCREL_LIBRARY, &power10);
    // ext_func is TOC-based code, called from PC-relative code.
    compile(
        tools,
        &dir,
        "other.c",
        PCREL_OTHER,
        &["-O2", "-fPIC", "-mcpu=power8"],
    );
    compile(
        tools,
        &dir,
        "toc.c",
        TOC_CALLER,
        &["-O2", "-fPIC", "-mcpu=power8"],
    );
    link_and_compare(
        tools,
        &dir,
        "exe",
        &["-pie", "-e", "pcrel_caller", "pcrel.o", "other.o", "toc.o"],
    );
    // Preemptible calls in a shared library go through the PLT.
    link_and_compare(tools, &dir, "libpcrel.so", &["-shared", "library.o"]);
}

/// PC-relative general- and local-dynamic sequences whose
/// `__tls_get_addr` call is followed by an ordinary instruction rather
/// than a `nop`, and nothing relocated there hides a rewrite of it.
const PCREL_TLS: &str = r#"
	.abiversion 2
	.section .tdata,"awT",@progbits
	.p2align 2
	.globl	tls_gd
	.type	tls_gd, @object
tls_gd:
	.long	3
	.size	tls_gd, 4
	.type	tls_ld, @object
tls_ld:
	.long	4
	.size	tls_ld, 4

	.text
	.globl	gd_value
	.type	gd_value, @function
	.p2align 6
gd_value:
	.localentry	gd_value, 1
	mflr	0
	std	0, 16(1)
	stdu	1, -32(1)
	paddi	3, 0, tls_gd@got@tlsgd@pcrel, 1
	bl	__tls_get_addr@notoc(tls_gd@tlsgd)
	lwz	3, 0(3)
	addi	1, 1, 32
	ld	0, 16(1)
	mtlr	0
	blr
	.size	gd_value, .-gd_value

	.globl	ld_value
	.type	ld_value, @function
	.p2align 6
ld_value:
	.localentry	ld_value, 1
	mflr	0
	std	0, 16(1)
	stdu	1, -32(1)
	paddi	3, 0, tls_ld@got@tlsld@pcrel, 1
	bl	__tls_get_addr@notoc(tls_ld@tlsld)
	lwz	3, tls_ld@dtprel(3)
	addi	1, 1, 32
	ld	0, 16(1)
	mtlr	0
	blr
	.size	ld_value, .-ld_value

	.globl	__tls_get_addr
	.type	__tls_get_addr, @function
	.p2align 4
__tls_get_addr:
	.localentry	__tls_get_addr, 1
	blr
	.size	__tls_get_addr, .-__tls_get_addr
"#;

/// A PC-relative `__tls_get_addr` call relaxed to local-exec becomes a
/// `nop`, and the instruction after it is left alone: unlike the TOC form,
/// there is no `nop` there to take the low half of the offset. Only the
/// `R_PPC64_REL24_NOTOC` after the `R_PPC64_TLSGD`/`R_PPC64_TLSLD` marker
/// tells the two forms apart, so this needs `Arch::annotates` for
/// PowerPC64.
#[test]
fn pcrel_tls_calls_relax_in_place() {
    let tools = require!();
    let dir = scratch("pcrel-tls");
    compile(tools, &dir, "tls.s", PCREL_TLS, &["-mcpu=power10"]);
    let ours = link_and_compare(tools, &dir, "exe", &["-static", "-e", "gd_value", "tls.o"]);
    let symbol = |name: &str| {
        ours.symbols
            .iter()
            .find(|s| s.name == name && s.shndx != 0)
            .unwrap_or_else(|| panic!("no symbol {name}"))
            .value
    };
    // mflr, std, stdu and the 8-byte paddi come before the call.
    for function in ["gd_value", "ld_value"] {
        let call = symbol(function) + 20;
        assert_eq!(
            ours.word(call),
            Some(0x6000_0000),
            "{function}: the call is not a nop"
        );
        // lwz r3, d(r3), whatever d is.
        let after = ours.word(call + 4).unwrap();
        assert_eq!(
            after >> 16,
            0x8063,
            "{function}: the instruction after the call became {after:#010x}"
        );
    }
}

const FAR_CALLS: &str = r#"
	.abiversion 2
	.text
	.globl	near_caller
	.type	near_caller, @function
near_caller:
0:	addis	2, 12, .TOC.-0b@ha
	addi	2, 2, .TOC.-0b@l
	.localentry	near_caller, .-near_caller
	mflr	0
	std	0, 16(1)
	stdu	1, -32(1)
	bl	far_function
	nop
	bl	far_function
	nop
	addi	1, 1, 32
	ld	0, 16(1)
	mtlr	0
	blr
	.size	near_caller, .-near_caller

	.section .fartext, "ax", @progbits
	.p2align 4
	.skip	0x2100000
	.globl	far_function
	.type	far_function, @function
far_function:
0:	addis	2, 12, .TOC.-0b@ha
	addi	2, 2, .TOC.-0b@l
	.localentry	far_function, .-far_function
	li	3, 7
	blr
	.size	far_function, .-far_function
"#;

/// Calls farther than `bl` reaches go through a range-extension thunk
/// that enters the callee at its global entry point, shared by callers.
#[test]
fn far_calls_get_thunks() {
    let tools = require!();
    let dir = scratch("thunks");
    compile(tools, &dir, "far.s", FAR_CALLS, &[]);
    let ours = link_and_compare(
        tools,
        &dir,
        "exe",
        &["-static", "-e", "near_caller", "far.o"],
    );
    // Both calls go through one thunk, which is in `.text`.
    let text = ours.section(".text").unwrap();
    let mut thunks = 0;
    let mut address = text.addr;
    while address + 32 <= text.addr + text.size {
        if ours.word(address) == Some(0x7d88_02a6) && ours.word(address + 4) == Some(0x429f_0005) {
            thunks += 1;
        }
        address += 4;
    }
    assert_eq!(thunks, 1, "expected one shared thunk");
}

/// Links the link arguments in `QLD_PPC64_LINK` (objects given by absolute
/// path) with qld and the reference linkers and compares the outputs, for
/// checking larger programs by hand:
/// `QLD_PPC64_LINK="-shared /tmp/sqlite.o" cargo test --test ppc64 -- --ignored`.
#[test]
#[ignore = "links objects named by QLD_PPC64_LINK"]
fn external_link_matches() {
    let tools = require!();
    let Ok(line) = std::env::var("QLD_PPC64_LINK") else {
        println!("SKIPPED: QLD_PPC64_LINK is not set");
        return;
    };
    let dir = scratch("external");
    let args: Vec<&str> = line.split_whitespace().collect();
    link_and_compare(tools, &dir, "out", &args);
}

/// `-r` keeps the machine and the ELFv2 flag.
#[test]
fn relocatable_output_keeps_the_abi() {
    let tools = require!();
    let dir = scratch("relocatable");
    compile(tools, &dir, "other.c", TOC_OTHER, &["-O2"]);
    qld_ok(&dir, &["-r", "-o", "combined.o", "other.o"]);
    let data = fs::read(dir.join("combined.o")).unwrap();
    assert_eq!(u16::from_le_bytes([data[18], data[19]]), 21);
    assert_eq!(
        u32::from_le_bytes([data[48], data[49], data[50], data[51]]),
        2
    );
}

/// The emulation name selects PowerPC64, and a big-endian object is
/// rejected rather than linked as little-endian.
#[test]
fn emulation_selects_the_backend() {
    let tools = require!();
    let dir = scratch("emulation");
    compile(tools, &dir, "other.c", TOC_OTHER, &["-O2"]);
    qld_ok(
        &dir,
        &["-m", "elf64lppc", "-shared", "-o", "lib.so", "other.o"],
    );
    let lib = elf::Elf::read(&dir.join("lib.so"));
    assert_eq!(lib.e_flags, 2);
}

const SAVE_RESTORE: &str = r#"
	.abiversion 2
	.text
	.globl	_start
	.type	_start,@function
_start:
	mflr	0
	bl	_savegpr0_20
	stdu	1, -160(1)
	bl	_savegpr1_31
	addi	1, 1, 160
	b	_restgpr0_20
	.size	_start, .-_start

	.globl	other
	.type	other,@function
other:
	bl	_restgpr1_14
	bl	_restgpr0_29
	blr
	.size	other, .-other
"#;

/// The words of the routine at symbol `name`, up to its `blr`.
fn routine(elf: &elf::Elf, name: &str) -> Vec<u32> {
    let start = elf
        .symbols
        .iter()
        .find(|s| s.name == name && s.shndx != 0)
        .unwrap_or_else(|| panic!("{name} is not defined"))
        .value;
    let mut words = Vec::new();
    let mut address = start;
    while let Some(word) = elf.word(address) {
        words.push(word);
        if word == 0x4e80_0020 {
            return words;
        }
        address += 4;
    }
    panic!("{name} has no blr");
}

/// The out-of-line register save and restore routines GCC's `-Os` code
/// calls are linked in when nothing defines them, as lld (and GNU ld)
/// provide them, in executables and shared objects, and enter as the
/// callers expect.
#[test]
fn save_restore_routines_match_lld() {
    let tools = require!();
    let dir = scratch("save-restore");
    compile(tools, &dir, "savres.s", SAVE_RESTORE, &[]);
    let names = [
        "_savegpr0_20",
        "_savegpr1_31",
        "_restgpr0_20",
        "_restgpr1_14",
        "_restgpr0_29",
    ];
    for (out, args) in [
        ("exe", &["-static", "-e", "_start", "savres.o"][..]),
        ("lib.so", &["-shared", "savres.o"][..]),
    ] {
        let ours = link_and_compare(tools, &dir, out, args);
        for (index, (label, _)) in tools.references.iter().enumerate() {
            let theirs = elf::Elf::read(&dir.join(format!("{out}.ref{index}")));
            for name in names {
                assert_eq!(
                    routine(&ours, name),
                    routine(&theirs, name),
                    "{out}: {name} differs from {label}"
                );
            }
        }
        // Hidden: never exported, so each output has its own.
        assert!(ours.relocs.iter().all(|r| r.symbol.is_none()));
    }
}

/// The floating-point and vector register routines, which lld does not
/// provide (GNU ld does), are the ABI's sequences; an input that defines a
/// routine itself keeps it, and a link that calls none gets none.
#[test]
fn save_restore_routines_follow_the_abi() {
    let tools = require!();
    let dir = scratch("save-restore-abi");
    compile(tools, &dir, "fpr.s", SAVE_RESTORE_ABI, &[]);
    qld_ok(&dir, &["-static", "-e", "_start", "-o", "exe", "fpr.o"]);
    let exe = elf::Elf::read(&dir.join("exe"));
    // stfd 30, -16(1); stfd 31, -8(1); std 0, 16(1); blr
    assert_eq!(
        routine(&exe, "_savefpr_30"),
        [0xdbc1_fff0, 0xdbe1_fff8, 0xf801_0010, 0x4e80_0020]
    );
    // lfd 31, -8(1); ld 0, 16(1); mtlr 0; blr
    assert_eq!(
        routine(&exe, "_restfpr_31"),
        [0xcbe1_fff8, 0xe801_0010, 0x7c08_03a6, 0x4e80_0020]
    );
    // li 12, -32; stvx 30, 12, 0; li 12, -16; stvx 31, 12, 0; blr
    assert_eq!(
        routine(&exe, "_savevr_30"),
        [
            0x3980_ffe0,
            0x7fcc_01ce,
            0x3980_fff0,
            0x7fec_01ce,
            0x4e80_0020
        ]
    );
    // li 12, -16; lvx 31, 12, 0; blr
    assert_eq!(
        routine(&exe, "_restvr_31"),
        [0x3980_fff0, 0x7fec_00ce, 0x4e80_0020]
    );
    // stfd 31, -8(1); blr
    assert_eq!(routine(&exe, "._savef31"), [0xdbe1_fff8, 0x4e80_0020]);
    let own: Vec<_> = exe
        .symbols
        .iter()
        .filter(|s| s.name == "_savegpr0_31")
        .collect();
    assert_eq!(own.len(), 1);
    assert_eq!(exe.word(own[0].value), Some(0x7fe0_0008), "the input's own");
    assert!(
        !exe.symbols.iter().any(|s| s.name == "_savegpr1_14"),
        "a family nothing calls is not linked"
    );

    // Relocatable output leaves them to the final link.
    qld_ok(&dir, &["-r", "-o", "partial.o", "fpr.o"]);
    let partial = elf::Elf::read(&dir.join("partial.o"));
    assert!(
        partial
            .symbols
            .iter()
            .any(|s| s.name == "_savefpr_30" && s.shndx == 0)
    );
}

const TOC_BASE: &str = r#"
	.abiversion 2
	.text
	.globl	_start
	.type	_start,@function
_start:
	addis	3, 2, ptr@toc@ha
	ld	3, ptr@toc@l(3)
	blr
	.size	_start, .-_start

	.globl	foo
	.type	foo,@function
foo:
	addis	2, 12, .TOC.-foo@ha
	addi	2, 2, .TOC.-foo@l
	.localentry foo, .-foo
	blr
	.size	foo, .-foo

	.data
	.globl	ptr
	.p2align 3
ptr:
	.quad	.TOC.@tocbase
	.quad	.TOC.@tocbase+16
local:
	.quad	foo
"#;

/// `R_PPC64_TOC` (`.TOC.@tocbase`) is the TOC pointer, relative in
/// position-independent output.
///
/// lld 20 gets the relative relocation's addend 0x8000 too high (it adds
/// the TOC base to the addend while scanning and again when writing), so
/// position-independent output is checked against `.TOC.` itself.
#[test]
fn toc_base_relocations() {
    let tools = require!();
    let dir = scratch("toc-base");
    compile(tools, &dir, "tocbase.s", TOC_BASE, &[]);
    let exe = link_and_compare(
        tools,
        &dir,
        "exe",
        &["-static", "-e", "_start", "tocbase.o"],
    );
    let ptr = exe.symbols.iter().find(|s| s.name == "ptr").unwrap().value;
    let toc = exe.toc();
    assert_eq!(exe.dword(ptr), Some(toc));
    assert_eq!(exe.dword(ptr + 8), Some(toc + 16));
    for kind in ["-pie", "-shared"] {
        qld_ok(&dir, &[kind, "-e", "_start", "-o", "pic", "tocbase.o"]);
        let pic = elf::Elf::read(&dir.join("pic"));
        let ptr = pic.symbols.iter().find(|s| s.name == "ptr").unwrap().value;
        let toc = pic.toc();
        let relative = |offset: u64| {
            pic.relocs
                .iter()
                .find(|r| r.offset == offset)
                .map(|r| (r.r_type, r.addend as u64))
        };
        assert_eq!(relative(ptr), Some((22, toc)), "{kind}");
        assert_eq!(relative(ptr + 8), Some((22, toc + 16)), "{kind}");
    }
}

/// `R_PPC64_ADDR64_LOCAL` is a function's local entry point. No assembler
/// at hand emits it (`foo@localentry` is GNU as only), so the test
/// rewrites an `R_PPC64_ADDR64`; neither reference linker can check it
/// (lld does not support the type), so it is checked against the ABI.
#[test]
fn addr64_local_is_the_local_entry_point() {
    const R_PPC64_ADDR64: u32 = 38;
    const R_PPC64_ADDR64_LOCAL: u32 = 117;
    let tools = require!();
    let dir = scratch("addr64-local");
    compile(tools, &dir, "tocbase.s", TOC_BASE, &[]);
    let object = elf::Elf::read(&dir.join("tocbase.o"));
    let rela = object.section(".rela.data").unwrap().clone();
    let mut data = object.data.clone();
    let mut patched = 0;
    for at in (rela.offset..rela.offset + rela.size).step_by(24) {
        let info = (at + 8) as usize;
        if u32::from_le_bytes(data[info..info + 4].try_into().unwrap()) == R_PPC64_ADDR64 {
            data[info..info + 4].copy_from_slice(&R_PPC64_ADDR64_LOCAL.to_le_bytes());
            patched += 1;
        }
    }
    assert_eq!(patched, 1);
    fs::write(dir.join("local.o"), data).unwrap();

    let foo = |elf: &elf::Elf| elf.symbols.iter().find(|s| s.name == "foo").unwrap().value;
    let local = |elf: &elf::Elf| elf.symbols.iter().find(|s| s.name == "ptr").unwrap().value + 16;
    qld_ok(&dir, &["-static", "-e", "_start", "-o", "exe", "local.o"]);
    let exe = elf::Elf::read(&dir.join("exe"));
    assert_eq!(exe.dword(local(&exe)), Some(foo(&exe) + 8));
    // In position-independent output, a relative relocation, even for the
    // exported (preemptible) `foo` of a shared object.
    for kind in ["-pie", "-shared"] {
        qld_ok(&dir, &[kind, "-e", "_start", "-o", "pic", "local.o"]);
        let pic = elf::Elf::read(&dir.join("pic"));
        let reloc = pic.relocs.iter().find(|r| r.offset == local(&pic)).unwrap();
        assert_eq!(
            (reloc.r_type, reloc.addend as u64),
            (22, foo(&pic) + 8),
            "{kind}"
        );
    }
}

/// Local-dynamic code that reads a variable's offset from a GOT entry
/// (`@got@dtprel`) instead of computing it, as GCC does with
/// `-mtls-size=64`. `GLOBAL` makes the variable preemptible in a shared
/// object.
fn got_dtprel_source(global: bool) -> String {
    format!(
        r#"
	.abiversion 2
	.text
	.p2align 2
	.globl	get
	.type	get,@function
get:
	addis	2, 12, .TOC.-get@ha
	addi	2, 2, .TOC.-get@l
	.localentry get, .-get
	mflr	0
	std	0, 16(1)
	stdu	1, -32(1)
	addis	3, 2, x@got@tlsld@ha
	addi	3, 3, x@got@tlsld@l
	bl	__tls_get_addr(x@tlsld)
	nop
	addis	9, 2, y@got@dtprel@ha
	ld	9, y@got@dtprel@l(9)
	lwzx	3, 3, 9
	addi	1, 1, 32
	ld	0, 16(1)
	mtlr	0
	blr
	.size	get, .-get

	.section .tbss,"awT",@nobits
	.p2align 2
x:
	.long	0
	{}
y:
	.long	0
"#,
        if global { ".globl y" } else { "" }
    )
}

/// `R_PPC64_GOT_DTPREL16_*` read a GOT entry holding the variable's offset
/// in its module's TLS block (biased by 0x8000), which is known at link
/// time: in executables, where the local-dynamic call around it relaxes,
/// and in shared objects.
#[test]
fn got_dtprel_entries_match() {
    let tools = require!();
    let dir = scratch("got-dtprel");
    compile(tools, &dir, "local.s", &got_dtprel_source(false), &[]);
    compile(tools, &dir, "global.s", &got_dtprel_source(true), &[]);
    let check = |elf: &elf::Elf, what: &str| {
        // A TLS symbol's value is its offset in the TLS block, which is
        // only `.tbss` here.
        let offset = elf.symbols.iter().find(|s| s.name == "y").unwrap().value;
        // The entry is the one word in `.got` past the header (and the
        // local-dynamic pair, if kept) that holds the offset.
        let got = elf.section(".got").unwrap();
        let words: Vec<u64> = (got.addr..got.addr + got.size)
            .step_by(8)
            .filter_map(|a| elf.dword(a))
            .collect();
        assert!(
            words.contains(&offset.wrapping_sub(0x8000)),
            "{what}: no GOT entry holds y's offset: {words:x?}"
        );
    };
    let exe = link_and_compare(tools, &dir, "exe", &["-static", "-e", "get", "local.o"]);
    check(&exe, "static");
    let pie = link_and_compare(tools, &dir, "pie", &["-pie", "-e", "get", "local.o"]);
    check(&pie, "PIE");
    let lib = link_and_compare(tools, &dir, "lib.so", &["-shared", "local.o"]);
    check(&lib, "shared object");

    // A preemptible variable gets a dynamic relocation, as GNU ld gives
    // it; lld writes the link-time offset.
    qld_ok(&dir, &["-shared", "-o", "global.so", "global.o"]);
    let global = elf::Elf::read(&dir.join("global.so"));
    assert!(
        global
            .relocs
            .iter()
            .any(|r| r.r_type == 78 && r.symbol.as_deref() == Some("y")),
        "expected an R_PPC64_DTPREL64 against y"
    );
}

const SAVE_RESTORE_ABI: &str = r#"
	.abiversion 2
	.text
	.globl	_start
_start:
	bl	_savefpr_30
	bl	_restfpr_31
	bl	_savevr_30
	bl	_restvr_31
	bl	._savef31
	bl	_savegpr0_31
	blr
	# A definition of its own wins over the linker's.
	.globl	_savegpr0_31
_savegpr0_31:
	trap
"#;

/// Assembly of the inline PLT calls GCC emits for `-fno-plt` and
/// `-mlongcall`. LLVM knows neither the operators nor the relocation
/// names, so the relocations are written as types it does know and no
/// other code here uses, which [`compile_inline_plt`] then replaces.
const INLINE_PLT_TYPES: [(&str, u32, u32); 10] = [
    // (placeholder, its number, type): PLT16_LO, PLT16_HI, PLT16_HA, PLT16_LO_DS,
    ("R_PPC64_ADDR16_HIGHER", 39, 29),
    ("R_PPC64_ADDR16_HIGHERA", 40, 30),
    ("R_PPC64_ADDR16_HIGHEST", 41, 31),
    ("R_PPC64_ADDR16_HIGHESTA", 42, 60),
    // PLTSEQ, PLTCALL, PLTSEQ_NOTOC, PLTCALL_NOTOC,
    ("R_PPC64_TPREL16_HIGHER", 97, 119),
    ("R_PPC64_TPREL16_HIGHERA", 98, 120),
    ("R_PPC64_TPREL16_HIGHEST", 99, 121),
    ("R_PPC64_TPREL16_HIGHESTA", 100, 122),
    // PLT_PCREL34, PLT_PCREL34_NOTOC.
    ("R_PPC64_DTPREL16_HIGHER", 103, 134),
    ("R_PPC64_DTPREL16_HIGHERA", 104, 135),
];

/// The placeholder for relocation type `r_type` ([`INLINE_PLT_TYPES`]).
fn placeholder(r_type: u32) -> &'static str {
    INLINE_PLT_TYPES
        .iter()
        .find(|&&(_, _, t)| t == r_type)
        .unwrap()
        .0
}

/// An inline PLT call of `callee`, with `marker` (a `__tls_get_addr`
/// marker's type and symbol) on each of its instructions.
fn inline_plt_call(callee: &str, marker: Option<(&str, &str)>) -> String {
    let mark = marker.map_or_else(String::new, |(r_type, symbol)| {
        format!("\t.reloc ., {r_type}, {symbol}\n")
    });
    let step = |r_type: u32, insn: &str| {
        format!(
            "{mark}\t.reloc ., {}, {callee}\n\t{insn}\n",
            placeholder(r_type)
        )
    };
    [
        step(119, "std 2, 24(1)"),
        step(31, "addis 12, 2, 0"),
        step(60, "ld 12, 0(12)"),
        step(119, "mtctr 12"),
        step(120, "bctrl"),
        "\tld 2, 24(1)\n".to_string(),
    ]
    .concat()
}

/// The same call from PC-relative code.
fn inline_plt_call_notoc(callee: &str) -> String {
    format!(
        "\t.p2align 3\n\t.reloc ., {}, {callee}\n\t.long 0x04100000, 0xe5800000\n\
         \t.reloc ., {}, {callee}\n\tmtctr 12\n\t.reloc ., {}, {callee}\n\tbctrl\n",
        placeholder(135),
        placeholder(121),
        placeholder(122),
    )
}

/// Assembles `source` into `<stem>.o` and gives its placeholder
/// relocations their real types.
fn compile_inline_plt(tools: &Tools, dir: &Path, name: &str, source: &str) {
    compile(tools, dir, name, source, &[]);
    let path = dir.join(name.replace(".s", ".o"));
    let types: BTreeMap<u32, u32> = INLINE_PLT_TYPES
        .iter()
        .map(|&(_, assembled, real)| (assembled, real))
        .collect();
    let mut data = fs::read(&path).unwrap();
    let object = elf::Elf::read(&path);
    let mut patched = 0;
    for section in object.sections.iter().filter(|s| s.sh_type == 4) {
        for entry in 0..section.size / 24 {
            let at = (section.offset + entry * 24 + 8) as usize;
            let r_type = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
            if let Some(real) = types.get(&r_type) {
                data[at..at + 4].copy_from_slice(&real.to_le_bytes());
                patched += 1;
            }
        }
    }
    assert!(patched > 0, "{name}: no placeholder relocation");
    fs::write(path, data).unwrap();
}

/// A function `name` with a frame and a TOC pointer, around `body`.
fn framed(name: &str, body: &str) -> String {
    format!(
        "\t.globl {name}\n\t.type {name}, @function\n{name}:\n\
         0:\taddis 2, 12, .TOC.-0b@ha\n\taddi 2, 2, .TOC.-0b@l\n\
         \t.localentry {name}, .-{name}\n\tmflr 0\n\tstd 0, 16(1)\n\tstdu 1, -32(1)\n\
         {body}\taddi 1, 1, 32\n\tld 0, 16(1)\n\tmtlr 0\n\tblr\n\t.size {name}, .-{name}\n"
    )
}

/// The words of function `name`.
fn words_of(elf: &elf::Elf, name: &str) -> Vec<u32> {
    let symbol = elf.symbols.iter().find(|s| s.name == name).unwrap();
    (symbol.value..symbol.value + symbol.size)
        .step_by(4)
        .map(|at| elf.word(at).unwrap())
        .collect()
}

/// `R_PPC64_REL24_P9NOTOC`, which GNU as writes for `bl f@notoc` when it
/// assembles for processors before Power10, is `R_PPC64_REL24_NOTOC` with a
/// wish about the stub: no Power10 instructions, which qld's have never.
/// The type is patched in, so this does not depend on the assembler.
#[test]
fn p9_notoc_calls_are_notoc_calls() {
    const NOTOC: u32 = 116;
    const P9NOTOC: u32 = 124;
    let tools = require!();
    let dir = scratch("p9-notoc");
    let source = [
        "\t.abiversion 2\n\t.text\n".to_string(),
        "\t.globl _start\n\t.type _start, @function\n_start:\n\t.localentry _start, 1\n\
         \tbl uses_toc@notoc\n\tbl plain@notoc\n\tbl lib_func@notoc\n\tbl far@notoc\n\tblr\n\
         \t.size _start, .-_start\n"
            .to_string(),
        framed("uses_toc", "\tnop\n"),
        "\t.globl plain\n\t.type plain, @function\nplain:\n\tblr\n\t.size plain, .-plain\n"
            .to_string(),
        "\t.section .far, \"ax\", @progbits\n\t.skip 0x2100000\n".to_string(),
        framed("far", "\tnop\n"),
    ]
    .concat();
    compile(tools, &dir, "calls.s", &source, &[]);
    compile(tools, &dir, "lib.s", &framed("lib_func", "\tnop\n"), &[]);
    qld_ok(&dir, &["-shared", "-o", "lib.so", "lib.o"]);
    let object = elf::Elf::read(&dir.join("calls.o"));
    let original = fs::read(dir.join("calls.o")).unwrap();
    let mut outputs = Vec::new();
    for (name, wanted) in [("notoc", NOTOC), ("p9notoc", P9NOTOC)] {
        let mut data = original.clone();
        let mut patched = 0;
        for section in object.sections.iter().filter(|s| s.sh_type == 4) {
            for entry in 0..section.size / 24 {
                let at = (section.offset + entry * 24 + 8) as usize;
                let r_type = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                if r_type == NOTOC || r_type == P9NOTOC {
                    data[at..at + 4].copy_from_slice(&wanted.to_le_bytes());
                    patched += 1;
                }
            }
        }
        assert_eq!(patched, 4);
        fs::write(dir.join("patched.o"), data).unwrap();
        qld_ok(
            &dir,
            &["-o", name, "--build-id=none", "patched.o", "lib.so"],
        );
        outputs.push(fs::read(dir.join(name)).unwrap());
    }
    assert!(outputs[0] == outputs[1], "the two types link the same");
    let image = elf::Elf::read(&dir.join("p9notoc"));
    let words = words_of(&image, "_start");
    let start = image.symbols.iter().find(|s| s.name == "_start").unwrap();
    let plain = image.symbols.iter().find(|s| s.name == "plain").unwrap();
    let target = |index: usize| {
        let displacement = i64::from((words[index] << 6) as i32 >> 6) & !3;
        (start.value + index as u64 * 4).wrapping_add_signed(displacement)
    };
    // The callee without a TOC pointer is called directly; the others
    // through stubs that find r12 from their own address: no `addis` from
    // r2, and no prefixed instruction (primary opcode 1).
    assert_eq!(target(1), plain.value);
    for index in [0, 2, 3] {
        for word in (0..10).filter_map(|i| image.word(target(index) + i * 4)) {
            assert_ne!(word >> 26, 1, "call {index}: prefixed instruction");
            assert_ne!(word >> 16, 0x3d82, "call {index}: addis r12, r2");
            if word == 0x4e80_0420 {
                break;
            }
        }
    }
}

/// `--plt-localentry`: the stub of a function with one entry point does not
/// save `r2`, `DT_PPC64_OPT` tells the dynamic linker to check, and nothing
/// is bound lazily, as the resolver changes `r2`. `.dynsym` says which
/// functions have two entry points, as GNU ld's does.
#[test]
fn plt_localentry_calls_do_not_save_the_toc_pointer() {
    const DT_PPC64_OPT: i64 = 0x7000_0003;
    const DT_FLAGS: i64 = 30;
    const STD_R2_24_R1: u32 = 0xf841_0018;
    let tools = require!();
    let dir = scratch("plt-localentry");
    let library = [
        "\t.abiversion 2\n\t.text\n\t.globl one\n\t.type one, @function\none:\n\tblr\n\
         \t.size one, .-one\n"
            .to_string(),
        framed("two", "\tnop\n"),
    ]
    .concat();
    compile(tools, &dir, "lib.s", &library, &[]);
    qld_ok(&dir, &["-shared", "-o", "lib.so", "lib.o"]);
    let calls = "\tbl one\n\tnop\n\tbl two\n\tnop\n";
    let source = "\t.abiversion 2\n\t.text\n".to_string() + &framed("_start", calls);
    compile(tools, &dir, "main.s", &source, &[]);
    let link = |options: &[&str]| {
        let mut args = vec!["-o", "main", "main.o", "lib.so"];
        args.extend_from_slice(options);
        qld_ok(&dir, &args);
        let image = elf::Elf::read(&dir.join("main"));
        let start = image.symbols.iter().find(|s| s.name == "_start").unwrap();
        let words = words_of(&image, "_start");
        let stubs: Vec<u64> = words
            .iter()
            .enumerate()
            .filter(|(_, word)| *word >> 26 == 18)
            .map(|(index, word)| {
                let displacement = i64::from((word << 6) as i32 >> 6) & !3;
                (start.value + index as u64 * 4).wrapping_add_signed(displacement)
            })
            .collect();
        let saves: Vec<bool> = stubs
            .iter()
            .map(|&stub| image.word(stub) == Some(STD_R2_24_R1))
            .collect();
        let restores: Vec<bool> = words
            .iter()
            .enumerate()
            .filter(|(_, word)| *word >> 26 == 18)
            .map(|(index, _)| words[index + 1] == 0xe841_0018)
            .collect();
        assert_eq!(saves, restores, "{options:?}");
        (image, stubs, saves)
    };
    let (image, stubs, saves) = link(&[]);
    assert_eq!(saves, [true, true]);
    assert_eq!(image.dynamic_value(DT_PPC64_OPT), Some(0));
    assert_eq!(stubs[1] - stubs[0], 20);
    for symbol in &image.dynsyms {
        let bits = if symbol.name == "two" { 0x60 } else { 0 };
        assert_eq!(symbol.other & 0xe0, bits, "{}", symbol.name);
    }
    let (image, _, saves) = link(&["--plt-localentry"]);
    assert_eq!(saves, [false, true]);
    assert_eq!(image.dynamic_value(DT_PPC64_OPT), Some(4));
    assert_eq!(image.dynamic_value(DT_FLAGS).unwrap_or(0) & 8, 8);
    let (_, _, saves) = link(&["--plt-localentry", "--no-plt-localentry"]);
    assert_eq!(saves, [true, true]);
    let (_, stubs, _) = link(&["--plt-align"]);
    assert_eq!((stubs[0] % 32, stubs[1] - stubs[0]), (0, 32));
    let bad = qld(&dir, &["-o", "main", "main.o", "lib.so", "--plt-align=9"]);
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("invalid --plt-align `9'"), "{stderr}");
}

const PPC_NOP: u32 = 0x6000_0000;
const PPC_BCTRL: u32 = 0x4e80_0421;

/// An inline PLT call to a function of the output becomes the direct call
/// it would have been without `-fno-plt`: what lld makes of the same code
/// with a `bl`. That holds for a function with and without a TOC pointer
/// setup, for an undefined weak one, for one out of reach of a `bl`, and
/// for a `__tls_get_addr` whose access is relaxed.
#[test]
fn inline_plt_calls_to_local_functions_become_direct() {
    let tools = require!();
    let dir = scratch("inline-plt-local");
    // As many no-ops as the sequence has instructions before the call.
    let nops = "\tnop\n".repeat(4);
    let direct = |callee: &str| format!("{nops}\tbl {callee}\n\tnop\n");
    let tls = |call: String| {
        format!("\taddis 3, 2, tls_var@got@tlsgd@ha\n\taddi 3, 3, tls_var@got@tlsgd@l\n{call}")
    };
    let source = |inline: bool| {
        let call = |callee: &str| {
            if inline {
                inline_plt_call(callee, None)
            } else {
                direct(callee)
            }
        };
        let resolver = if inline {
            inline_plt_call("__tls_get_addr", Some(("R_PPC64_TLSGD", "tls_var")))
        } else {
            format!("{nops}\tbl __tls_get_addr(tls_var@tlsgd)\n\tnop\n")
        };
        let notoc = if inline {
            inline_plt_call_notoc("plain")
        } else {
            "\t.p2align 3\n\tnop\n\tnop\n\tnop\n\tbl plain@notoc\n".to_string()
        };
        [
            "\t.abiversion 2\n\t.text\n\t.weak absent\n".to_string(),
            framed("_start", &(call("near") + &call("plain"))),
            framed("calls_far", &call("far")),
            framed("reads_tls", &tls(resolver)),
            framed("calls_notoc", &notoc),
            framed("near", "\tnop\n"),
            "\t.globl plain\n\t.type plain, @function\nplain:\n\tli 3, 1\n\tblr\n\t.size plain, .-plain\n"
                .to_string(),
            "\t.section .far, \"ax\", @progbits\n\t.skip 0x2100000\n".to_string(),
            framed("far", "\tnop\n"),
            "\t.section .tbss, \"awT\", @nobits\n\t.p2align 2\n\t.globl tls_var\n\t.type tls_var, @object\ntls_var:\n\t.long 0\n\t.size tls_var, 4\n".to_string(),
        ]
        .concat()
    };
    compile_inline_plt(tools, &dir, "inline.s", &source(true));
    // Earlier CPUs make GNU as emit R_PPC64_REL24_P9NOTOC, which
    // lld cannot link. The p9_notoc test compares that variant separately.
    compile(tools, &dir, "direct.s", &source(false), &["-mcpu=power10"]);
    // lld branches to the next instruction instead of dropping the call of
    // an undefined weak function, so that one is compared with qld alone.
    let weak = |call: String| {
        "\t.abiversion 2\n\t.text\n\t.weak absent\n".to_string() + &framed("_start", &call)
    };
    compile_inline_plt(
        tools,
        &dir,
        "weak-inline.s",
        &weak(inline_plt_call("absent", None)),
    );
    compile(tools, &dir, "weak-direct.s", &weak(direct("absent")), &[]);
    for prefix in ["", "weak-"] {
        let mut text = Vec::new();
        for kind in ["inline", "direct"] {
            let (out, object) = (format!("{prefix}{kind}"), format!("{prefix}{kind}.o"));
            qld_ok(&dir, &["-o", &out, "-static", &object]);
            text.push(words_of(&elf::Elf::read(&dir.join(&out)), "_start"));
        }
        assert_eq!(text[0], text[1], "{prefix}inline.o and {prefix}direct.o");
    }
    // In a PIE, lld's thunk to `far` loads an address that only a dynamic
    // relocation fills, which the comparison does not follow; there the
    // direct calls qld makes are the reference.
    for flags in ["-static", "-pie"] {
        qld_ok(&dir, &["-o", "inline", flags, "inline.o"]);
        qld_ok(&dir, &["-o", "direct", flags, "direct.o"]);
        let inline = elf::Elf::read(&dir.join("inline"));
        let direct = elf::Elf::read(&dir.join("direct"));
        for name in ["_start", "calls_far", "reads_tls", "calls_notoc"] {
            let words = words_of(&inline, name);
            assert!(
                !words.contains(&PPC_BCTRL),
                "{flags}: {name} stayed indirect"
            );
            assert_eq!(words, words_of(&direct, name), "{flags}: {name}");
        }
        if flags == "-pie" {
            continue;
        }
        for (name, linker) in &tools.references {
            run_ok(&dir, linker, &["-o", "reference", flags, "direct.o"]);
            canon::assert_equivalent(name, &elf::Elf::read(&dir.join("reference")), &inline);
        }
    }
}

/// An inline PLT call to a function of a shared library stays, and loads
/// the word the function's PLT entry jumps through; so does one to an
/// IFUNC.
#[test]
fn inline_plt_calls_load_the_plt_slot() {
    let tools = require!();
    let dir = scratch("inline-plt-dynamic");
    let library = framed("lib_func", "\tnop\n");
    compile(
        tools,
        &dir,
        "lib.s",
        &format!("\t.abiversion 2\n\t.text\n{library}"),
        &[],
    );
    qld_ok(&dir, &["-shared", "-o", "lib.so", "lib.o"]);
    let source = [
        "\t.abiversion 2\n\t.text\n".to_string(),
        framed("_start", &inline_plt_call("lib_func", None)),
        framed("calls_ifunc", &inline_plt_call("chosen", None)),
        framed("calls_notoc", &inline_plt_call_notoc("lib_func")),
        "\t.globl resolver\n\t.type resolver, @function\nresolver:\n\tli 3, 0\n\tblr\n\t.size resolver, .-resolver\n\t.globl chosen\n\t.type chosen, @gnu_indirect_function\n\t.set chosen, resolver\n".to_string(),
    ]
    .concat();
    compile_inline_plt(tools, &dir, "main.s", &source);
    for (out, flags) in [("exe", "-no-pie"), ("pie", "-pie"), ("main.so", "-shared")] {
        qld_ok(&dir, &["-o", out, flags, "main.o", "lib.so"]);
        let elf = elf::Elf::read(&dir.join(out));
        let toc = elf.toc();
        let sequence = |name: &str| -> u64 {
            let words = words_of(&elf, name);
            let at = words
                .windows(2)
                .position(|pair| pair[0] >> 16 == 0x3d82 && pair[1] >> 16 == 0xe98c)
                .unwrap_or_else(|| panic!("{out}: no sequence in {name}: {words:x?}"));
            assert_eq!(words[at - 1], 0xf841_0018, "{out}: std r2, 24(r1)");
            assert_eq!(words[at + 2], 0x7d89_03a6, "{out}: mtctr r12");
            assert_eq!(words[at + 3], PPC_BCTRL, "{out}: bctrl");
            assert_eq!(words[at + 4], 0xe841_0018, "{out}: ld r2, 24(r1)");
            let high = i64::from(words[at] as u16 as i16) << 16;
            let low = i64::from((words[at + 1] & 0xfffc) as u16 as i16);
            toc.wrapping_add_signed(high + low)
        };
        let slot = |r_type: u32, symbol: Option<&str>| {
            elf.relocs
                .iter()
                .find(|r| r.r_type == r_type && r.symbol.as_deref() == symbol)
                .unwrap_or_else(|| panic!("{out}: no relocation {r_type} for {symbol:?}"))
                .offset
        };
        let lib_slot = slot(21, Some("lib_func"));
        assert_eq!(sequence("_start"), lib_slot, "{out}: lib_func");
        let ifunc_slot = if flags == "-shared" {
            slot(21, Some("chosen"))
        } else {
            slot(248, None)
        };
        assert_eq!(sequence("calls_ifunc"), ifunc_slot, "{out}: chosen");
        // The PC-relative form: `pld r12, slot@pcrel`.
        let words = words_of(&elf, "calls_notoc");
        let at = words
            .iter()
            .position(|w| w >> 18 == 0x0410_0000 >> 18)
            .unwrap();
        let start = elf
            .symbols
            .iter()
            .find(|s| s.name == "calls_notoc")
            .unwrap();
        let place = start.value + at as u64 * 4;
        let value = (i64::from(words[at] & 0x3ffff) << 16) | i64::from(words[at + 1] & 0xffff);
        assert_eq!(
            place.wrapping_add_signed((value << 30) >> 30),
            lib_slot,
            "{out}: pld"
        );
        assert_eq!(words[at + 3], PPC_BCTRL, "{out}: NOTOC bctrl");
    }
    // A static executable has a slot for the IFUNC only.
    qld_ok(&dir, &["-static", "-o", "static", "main.o", "lib.o"]);
    let elf = elf::Elf::read(&dir.join("static"));
    assert!(!words_of(&elf, "_start").contains(&PPC_BCTRL));
    assert_eq!(
        words_of(&elf, "_start")
            .iter()
            .filter(|&&w| w == PPC_NOP)
            .count(),
        5,
        "the sequence becomes no-ops around the bl"
    );
    assert!(words_of(&elf, "calls_ifunc").contains(&PPC_BCTRL));
}

/// Runs the little PowerPC code the multi-TOC tests need, without qemu:
/// integer loads and stores, calls and the prologues around them.
struct Machine<'e> {
    elf: &'e elf::Elf,
    cpu: Cpu<'e>,
    /// Functions of other modules, by the address given to them.
    imports: BTreeMap<u64, String>,
    /// Where the thread's TLS block is.
    tls: u64,
}

impl<'e> Machine<'e> {
    /// The module `elf`, loaded where it was linked, with its dynamic
    /// relocations applied.
    fn new(elf: &'e elf::Elf) -> Self {
        let mut machine = Self {
            elf,
            cpu: Cpu::new(Box::new(|at| elf.word(at)), Box::new(|at| elf.dword(at))),
            imports: BTreeMap::new(),
            tls: 0x7f00_0000,
        };
        let value = |name: &str| {
            elf.symbols
                .iter()
                .find(|s| s.name == name && s.shndx != 0)
                .map(|s| s.value)
        };
        let mut resolvers = Vec::new();
        for (index, reloc) in elf.relocs.iter().enumerate() {
            if reloc.r_type == 248 {
                resolvers.push((reloc.offset, reloc.addend as u64));
                continue;
            }
            let name = reloc.symbol.as_deref();
            let symbol = name.map_or(Some(0), value);
            let word = match reloc.r_type {
                // DTPMOD64: the module's number.
                68 => 1,
                // DTPREL64, TPREL64.
                78 => symbol
                    .unwrap()
                    .wrapping_add_signed(reloc.addend)
                    .wrapping_sub(0x8000),
                73 => symbol
                    .unwrap()
                    .wrapping_add_signed(reloc.addend)
                    .wrapping_sub(0x7000),
                // ADDR64, GLOB_DAT, JMP_SLOT, RELATIVE.
                38 | 20 | 21 | 22 => symbol
                    .unwrap_or_else(|| {
                        let address = 0x6600_0000 + index as u64 * 16;
                        machine.imports.insert(address, name.unwrap().to_string());
                        address
                    })
                    .wrapping_add_signed(reloc.addend),
                other => panic!("relocation {other}"),
            };
            machine.cpu.memory.insert(reloc.offset, word);
        }
        // IRELATIVE: what the resolver returns.
        for (offset, resolver) in resolvers {
            let address = machine.enter(resolver, 0xdead_0000, 0);
            machine.cpu.memory.insert(offset, address);
        }
        machine
    }

    /// Calls the function `name` with `argument`, and returns its result.
    fn call(&mut self, name: &str, argument: u64) -> u64 {
        let symbol = self.elf.symbols.iter().find(|s| s.name == name).unwrap();
        self.enter(symbol.value, 0xdead_0000, argument)
    }

    /// Calls the function at `address` as code of a module whose TOC
    /// pointer is `toc` calls a function pointer.
    fn enter(&mut self, address: u64, toc: u64, argument: u64) -> u64 {
        const RETURN: u64 = 0x5500_0000;
        let name = format!("{address:#x}");
        self.cpu.gpr[1] = 0x7000_0000;
        self.cpu.gpr[2] = toc;
        self.cpu.gpr[3] = argument;
        self.cpu.gpr[12] = address;
        self.cpu.gpr[13] = self.tls + 0x7000;
        self.cpu.lr = RETURN;
        let mut pc = address;
        for _ in 0..10_000 {
            if pc == RETURN {
                assert_eq!(self.cpu.gpr[1], 0x7000_0000, "the stack pointer");
                return self.cpu.gpr[3];
            }
            if let Some(name) = self.imports.get(&pc) {
                assert_eq!(self.cpu.gpr[12], pc, "{name}: r12 at a global entry point");
                if name == "__tls_get_addr" {
                    let index = self.cpu.gpr[3];
                    assert_eq!(self.cpu.load(index), 1, "the module");
                    self.cpu.gpr[3] = self.tls + 0x8000;
                    self.cpu.gpr[3] = self.cpu.gpr[3].wrapping_add(self.cpu.load(index + 8));
                } else {
                    self.cpu.gpr[3] += 1000;
                }
                // Another module's TOC pointer.
                self.cpu.gpr[2] = 0xbad0_0000;
                pc = self.cpu.lr;
                continue;
            }
            pc = self.cpu.step(pc);
        }
        panic!("{name} does not return");
    }
}

const ADDRESSES: &str = r#"
	.abiversion 2
	.text
	.p2align 2
chosen:
	addi 3, 3, 7
	blr
	.type resolve, @function
resolve:
0:	addis 2, 12, .TOC.-0b@ha
	addi 2, 2, .TOC.-0b@l
	.localentry resolve, .-resolve
	addis 3, 2, chosen@toc@ha
	addi 3, 3, chosen@toc@l
	blr
	.globl pick
	.type pick, @gnu_indirect_function
	.set pick, resolve
	.localentry pick, 8
	.type local_pick, @gnu_indirect_function
	.set local_pick, resolve
	.globl _start
	.type _start, @function
_start:
	bl pick
	nop
	blr
	.globl prefixed
prefixed:
	paddi 3, 0, pick@pcrel, 1
	blr
	.ifdef IMPORT
	.globl call_import
	.type call_import, @function
call_import:
	bl imported
	nop
	blr
	.section .rodata
	.globl import_address
	.p2align 3
import_address:
	.quad imported
	.endif
	.data
	.globl pointers
	.p2align 3
pointers:
	.quad pick
	.quad local_pick
	.quad pick
"#;

/// The address of a function reached through the PLT, an IFUNC's or in a
/// position-dependent executable a shared library's, can be called from
/// another module, whose TOC pointer is not ours: the code there finds the
/// PLT word from `r12`, as GNU ld's global entry stubs do, and leaves the
/// caller's TOC save slot alone. The call stubs, which use `r2`, are not
/// what a pointer holds. (lld 20 gets the IFUNC case wrong, so its output
/// is not compared.)
#[test]
fn function_addresses_do_not_need_our_toc_pointer() {
    let tools = require!();
    let dir = scratch("addresses");
    let library = "\t.abiversion 2\n\t.text\n\t.globl imported\n\t.type imported, @function\n\
                   imported:\n0:\taddis 2, 12, .TOC.-0b@ha\n\taddi 2, 2, .TOC.-0b@l\n\
                   \t.localentry imported, .-imported\n\tblr\n";
    compile(tools, &dir, "lib.s", library, &[]);
    qld_ok(&dir, &["-shared", "-o", "lib.so", "lib.o"]);
    compile(tools, &dir, "ifunc.s", ADDRESSES, &["-mcpu=power10"]);
    compile(
        tools,
        &dir,
        "import.s",
        ADDRESSES,
        &["-mcpu=power10", "-Wa,-defsym,IMPORT=1"],
    );
    // The third pointer becomes an `R_PPC64_ADDR64_LOCAL`, which clang does
    // not assemble.
    for object in ["ifunc.o", "import.o"] {
        let path = dir.join(object);
        let parsed = elf::Elf::read(&path);
        let rela = parsed.section(".rela.data").unwrap();
        let last = (rela.offset + rela.size - 24) as usize;
        let mut data = parsed.data.clone();
        assert_eq!((data[last], data[last + 8]), (16, 38));
        data[last + 8] = 117;
        fs::write(path, data).unwrap();
    }
    for (out, args) in [
        ("static", &["-static", "ifunc.o"][..]),
        ("pie", &["-pie", "--no-dynamic-linker", "ifunc.o"]),
        ("import", &["import.o", "lib.so"]),
        ("now", &["-z", "now", "import.o", "lib.so"]),
    ] {
        let mut line = vec!["-o", out];
        line.extend_from_slice(args);
        qld_ok(&dir, &line);
        let elf = elf::Elf::read(&dir.join(out));
        let value = |name: &str| elf.symbols.iter().find(|s| s.name == name).unwrap().value;
        let mut machine = Machine::new(&elf);
        let mut foreign = |address: u64| {
            machine
                .cpu
                .memory
                .retain(|&at, _| !(0x7000_0000 - 0x1000..=0x7000_1000).contains(&at));
            let result = machine.enter(address, 0x1234_5678_0000, 1);
            let saved = machine.cpu.memory.get(&(0x7000_0000 + 24));
            assert_eq!(saved, None, "{out}: {address:#x} saves r2");
            result
        };
        let word = |at: u64| {
            let moved = elf.relocs.iter().find(|r| r.offset == at && r.r_type == 22);
            moved.map_or_else(|| elf.dword(at).unwrap(), |r| r.addend as u64)
        };
        let pointers = value("pointers");
        let pick = word(pointers);
        assert_eq!(foreign(pick), 8, "{out}");
        assert_eq!(foreign(word(pointers + 8)), 8, "{out}: a local IFUNC");
        // The stub has one entry point, whatever the resolver's `st_other`.
        assert_eq!(word(pointers + 16), pick, "{out}");
        // A PC-relative address is the same one.
        let at = value("prefixed");
        let (prefix, suffix) = (elf.word(at).unwrap(), elf.word(at + 4).unwrap());
        let offset = u64::from(prefix & 0x3_ffff) << 16 | u64::from(suffix & 0xffff);
        let offset = ((offset << 30) as i64) >> 30;
        assert_eq!(at.wrapping_add_signed(offset), pick, "{out}: paddi");
        // Direct calls use the call stub, which saves `r2`.
        let bl = elf.word(value("_start")).unwrap();
        let distance = i64::from(((bl & 0x03ff_fffc) << 6) as i32 >> 6);
        let stub = value("_start").wrapping_add_signed(distance);
        assert_eq!(elf.word(stub), Some(0xf841_0018), "{out}: std r2, 24(r1)");
        if args.contains(&"lib.so") {
            let address = word(value("import_address"));
            assert_eq!(foreign(address), 1001, "{out}: a library function");
            // It is the function's address in every module, with one entry
            // point.
            for table in [&elf.symbols, &elf.dynsyms] {
                let symbol = table.iter().find(|s| s.name == "imported").unwrap();
                assert_eq!((symbol.value, symbol.other), (address, 0), "{out}");
                assert_eq!(symbol.shndx, 0, "{out}");
            }
        }
    }
}

/// Object `index` of a link of `count` whose small-model TOCs do not fit
/// one 64 KiB window: its `.toc` starts with `padding` bytes. The function
/// `step<index>` adds `value<index>`, read through the `.toc` before and
/// after the call of the next one, `shared_value`, read through a linker
/// GOT entry, and what `extra` does.
fn small_toc_source(index: usize, count: usize, padding: usize, extra: &str) -> String {
    let next = if index + 1 < count {
        format!("\tbl step{}\n\tnop\n", index + 1)
    } else {
        String::new()
    };
    let add =
        |load: &str| format!("{load}\tld 9, 0(9)\n\tld 3, 40(1)\n\tadd 3, 3, 9\n\tstd 3, 40(1)\n");
    let own = add("\tld 9, .LC0@toc(2)\n");
    let shared = add("\tld 9, shared_value@got(2)\n");
    let body =
        format!("\tstd 3, 40(1)\n{own}{next}\tstd 3, 40(1)\n{own}{shared}{extra}\tld 3, 40(1)\n");
    let definition = if index == 0 {
        "\t.globl shared_value\n\t.type shared_value, @object\nshared_value:\n\t.quad 1\n\
         \t.size shared_value, 8\n"
    } else {
        ""
    };
    [
        "\t.abiversion 2\n\t.text\n".to_string(),
        framed(&format!("step{index}"), &body).replace("-32(1)", "-64(1)").replace("addi 1, 1, 32", "addi 1, 1, 64"),
        format!("\t.section .toc, \"aw\", @progbits\n\t.skip {padding}\n.LC0:\n\t.quad value{index}\n"),
        format!(
            "\t.data\n\t.p2align 3\n\t.globl value{index}\n\t.type value{index}, @object\nvalue{index}:\n\t.quad {}\n\t.size value{index}, 8\n{definition}",
            10 << (4 * index)
        ),
    ]
    .concat()
}

/// What `step0(0)` returns for `count` objects.
fn small_toc_sum(count: usize) -> u64 {
    (0..count).map(|index| (20 << (4 * index)) + 1).sum()
}

/// The values each function of `elf` gives `r2` at its global entry point.
fn toc_pointers(elf: &elf::Elf) -> Vec<u64> {
    let mut values: Vec<u64> = elf
        .symbols
        .iter()
        .filter(|s| s.kind == 2 && s.name.starts_with("step"))
        .map(|s| {
            let high = i64::from(elf.word(s.value).unwrap() as u16 as i16) << 16;
            let low = i64::from(elf.word(s.value + 4).unwrap() as u16 as i16);
            s.value.wrapping_add_signed(high + low)
        })
        .collect();
    values.sort_unstable();
    values.dedup();
    values
}

/// Small-model objects whose TOC entries do not fit 64 KiB get several TOC
/// pointers. Every function runs with its own, whoever calls it: the code
/// is executed.
#[test]
fn small_model_objects_get_several_tocs() {
    let tools = require!();
    let dir = scratch("multi-toc");
    let count = 5;
    let mut objects = Vec::new();
    for index in 0..count {
        let name = format!("step{index}");
        compile(
            tools,
            &dir,
            &format!("{name}.s"),
            &small_toc_source(index, count, 25_000, ""),
            &[],
        );
        objects.push(format!("{name}.o"));
    }
    // The built-in layout, and the same as a script.
    let script = "SECTIONS { . = 0x10000000; .text : { *(.text .text.*) } \
                  . = ALIGN(0x10000); .got : { *(.got .toc) } .data : { *(.data) } }";
    fs::write(dir.join("t.ld"), script).unwrap();
    for (out, flags) in [
        ("static", &["-static"][..]),
        ("pie", &["-pie", "--no-dynamic-linker"]),
        (
            "options",
            &["-static", "--emit-relocs", "--gc-sections", "--icf=all"],
        ),
        ("now", &["-pie", "-z", "now", "-z", "pack-relative-relocs"]),
        ("scripted", &["-static", "-T", "t.ld"]),
    ] {
        let mut args = vec!["-o", out, "-e", "step0"];
        args.extend_from_slice(flags);
        args.extend(objects.iter().map(String::as_str));
        qld_ok(&dir, &args);
        let elf = elf::Elf::read(&dir.join(out));
        // Two 25,000-byte `.toc` sections fit a window, three do not.
        let pointers = toc_pointers(&elf);
        assert_eq!(pointers.len(), 3, "{out}: {pointers:x?}");
        assert!(pointers.contains(&elf.toc()), "{out}: .TOC. is one of them");
        if out == "now" {
            // RELR words are not applied: they are in the output already.
            assert!(elf.sections.iter().any(|s| s.name == ".relr.dyn"));
            continue;
        }
        let sum = Machine::new(&elf).call("step0", 0);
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

    // Two objects fit: one TOC pointer, and lld agrees on the code. (It
    // has no multi-TOC support.)
    let two: Vec<&str> = ["-static", "-e", "step0", "--defsym=step2=step1"]
        .into_iter()
        .chain(objects[..2].iter().map(String::as_str))
        .collect();
    let elf = link_and_compare(tools, &dir, "two", &two);
    assert_eq!(toc_pointers(&elf).len(), 1);

    // A tail call into another group has nowhere to restore `r2`.
    let tail = small_toc_source(0, 1, 60_000, "").replace("\tblr\n", "\tb step1\n");
    compile(tools, &dir, "tail.s", &tail, &[]);
    let output = qld(
        &dir,
        &[
            "-o", "tail", "-static", "-e", "step0", "tail.o", "step1.o", "step2.o", "step3.o",
            "step4.o",
        ],
    );
    let message = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!output.status.success());
    assert!(
        message.contains("no nop to restore the TOC pointer") && message.contains("step1"),
        "{message}"
    );

    // One object that needs more than a window cannot be helped.
    let source = small_toc_source(0, 1, 70_000, "") + "\t.section .toc\n\t.skip 16\n";
    let source = source.replace(
        "ld 9, .LC0@toc(2)",
        "ld 9, .LC0@toc(2)\n\tld 10, .Lfirst@toc(2)",
    );
    let source = source.replace("\t.skip 70000\n", ".Lfirst:\n\t.skip 70000\n");
    compile(tools, &dir, "huge.s", &source, &[]);
    let output = qld(&dir, &["-o", "huge", "-static", "-e", "step0", "huge.o"]);
    let message = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!output.status.success());
    assert!(
        message.contains("R_PPC64_TOC16_DS out of range")
            && message.contains("one object file cannot use several TOC pointers")
            && message.contains("recompile with -mcmodel=medium"),
        "{message}"
    );

    // So does a link that is told to use one TOC pointer, unless it is
    // enough.
    let single = |out: &str, objects: &[String]| {
        let mut args = vec!["-o", out, "-static", "-e", "step0", "--no-multi-toc"];
        args.push("--defsym=step2=step1");
        args.extend(objects.iter().map(String::as_str));
        qld(&dir, &args)
    };
    assert!(single("one-toc", &objects[..2]).status.success());
    let mut three = objects[..2].to_vec();
    three.push("tail.o".into());
    let output = single("one-toc", &three[1..]);
    let message = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!output.status.success());
    assert!(
        message.contains("--no-multi-toc allows only one TOC pointer")
            && message.contains("-mcmodel=medium"),
        "{message}"
    );
}

/// In a shared object, each group has its own copies of the GOT entries
/// its small-model code uses (addresses, TLS indexes and offsets), with
/// their dynamic relocations, and calls through the PLT work whatever the
/// caller's TOC pointer is.
#[test]
fn toc_groups_have_their_own_got_entries() {
    let tools = require!();
    let dir = scratch("multi-toc-shared");
    let count = 3;
    let mut objects = Vec::new();
    for index in 0..count {
        let name = format!("step{index}");
        let extra = format!(
            "\tld 3, 40(1)\n\tbl imported\n\tnop\n\tstd 3, 40(1)\n\
             \taddi 3, 2, common_tls@got@tlsgd\n\tbl __tls_get_addr(common_tls@tlsgd)\n\tnop\n\
             \tstd 3, 48(1)\n\
             \tld 9, own_tls{index}@got@tprel(2)\n\tadd 9, 9, own_tls{index}@tls\n\
             \tld 10, 48(1)\n\tadd 10, 10, 9\n\tld 3, 40(1)\n\tadd 3, 3, 10\n\tstd 3, 40(1)\n"
        );
        let shared = if index == 0 {
            "\t.globl common_tls\n\t.type common_tls, @object\ncommon_tls:\n\t.quad 0\n\t.size common_tls, 8\n"
        } else {
            ""
        };
        let source = small_toc_source(index, count, 40_000, &extra)
            + &format!(
                "\t.section .tbss, \"awT\", @nobits\n\t.p2align 3\n{shared}own_tls{index}:\n\t.quad 0\n"
            );
        compile(tools, &dir, &format!("{name}.s"), &source, &[]);
        objects.push(format!("{name}.o"));
    }
    let mut args = vec!["-shared", "-o", "lib.so"];
    args.extend(objects.iter().map(String::as_str));
    qld_ok(&dir, &args);
    let elf = elf::Elf::read(&dir.join("lib.so"));
    assert_eq!(toc_pointers(&elf).len(), 3);
    // DT_PPC64_OPT says that calls may change `r2`.
    assert_eq!(elf.dynamic_value(0x7000_0003), Some(2));
    for (r_type, name) in [(68, "common_tls"), (78, "common_tls"), (20, "shared_value")] {
        let entries = elf
            .relocs
            .iter()
            .filter(|r| r.r_type == r_type && r.symbol.as_deref() == Some(name));
        assert_eq!(entries.count(), 3, "relocations {r_type} for {name}");
    }
    let mut machine = Machine::new(&elf);
    let tp = machine.tls + 0x7000;
    let block = machine.tls;
    let value = |name: &str| elf.symbols.iter().find(|s| s.name == name).unwrap().value;
    let expected = (0..count).fold(small_toc_sum(count), |sum, index| {
        let own = value(&format!("own_tls{index}"));
        // `own_tls` is an address through `r13`, `common_tls` one from
        // `__tls_get_addr`.
        sum + 1000 + block + value("common_tls") + tp - 0x7000 + own
    });
    // Preemptible calls all go through the PLT.
    assert_eq!(machine.call("step0", 0), expected);
}
