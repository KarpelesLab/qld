//! LoongArch64 ELF tests (workstream W32).
//!
//! These run on any host that has a clang with the LoongArch backend and
//! `ld.lld`, without being able to *run* LoongArch binaries: every test
//! links the same objects with qld and with lld and compares what the two
//! produced. Since the two linkers lay out sections differently, the code
//! is compared by meaning rather than by bytes: each function is decoded,
//! PC-relative sequences (`pcalau12i` + `addi.d`/`ld.d`, `pcaddu18i` +
//! `jirl`, branches) are evaluated to the address they reach, and that
//! address is described by what is there (`counter+4`, a GOT slot holding
//! `R_LARCH_64 lib_data`, the PLT entry of `lib_func`, a string). The
//! dynamic metadata (`e_flags`, interpreter, `DT_NEEDED`, dynamic symbols
//! and relocations) is compared the same way.
//!
//! Objects built with `-mno-relax` are compared with `ld.lld --no-relax`
//! instruction for instruction. Objects built with linker relaxation are
//! compared with lld's relaxed output the same way, `nop`s included: qld
//! deletes the bytes its rewrites free and trims `R_LARCH_ALIGN` padding as
//! lld does (see `src/elf/arch/loongarch/relax.rs`). Those comparisons
//! need lld 21 or 22 (`docs/testing.md`), so the last part of this file
//! checks the same things on qld's output alone, and the range-extension
//! thunks, which lld and GNU ld do not have for LoongArch.
//!
//! Tests that need libc and qemu are fixtures (`tests/fixtures/loongarch64-*`).
//!
//! Tools: `QLD_TEST_LOONGARCH_CC` (default `clang`) and `QLD_TEST_LLD`
//! (default `ld.lld`). A test prints `SKIPPED:` and passes when one is
//! missing, unless `QLD_REQUIRE_LOONGARCH` is set.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Finds `name` in `PATH` (or takes it as a path).
fn find(name: &str) -> Option<PathBuf> {
    let candidate = Path::new(name);
    if candidate.components().count() > 1 {
        return candidate.is_file().then(|| candidate.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn tool(var: &str, default: &str) -> Option<PathBuf> {
    match std::env::var(var) {
        Ok(value) if value.is_empty() => None,
        Ok(value) => find(&value),
        Err(_) => find(default),
    }
}

/// The toolchain a test needs.
struct Tools {
    clang: PathBuf,
    lld: PathBuf,
}

fn tools() -> Result<Tools, String> {
    let clang = tool("QLD_TEST_LOONGARCH_CC", "clang").ok_or("no clang")?;
    let lld = tool("QLD_TEST_LLD", "ld.lld").ok_or("no ld.lld")?;
    // The clang must have the LoongArch backend.
    let probe = Command::new(&clang)
        .args([
            "--target=loongarch64-linux-gnu",
            "-x",
            "c",
            "-c",
            "-o",
            "/dev/null",
            "-",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", clang.display()))?;
    if !probe.status.success() {
        return Err(format!("{} has no LoongArch backend", clang.display()));
    }
    Ok(Tools { clang, lld })
}

macro_rules! require {
    () => {
        match tools() {
            Ok(tools) => tools,
            Err(why) => {
                assert!(
                    std::env::var_os("QLD_REQUIRE_LOONGARCH").is_none(),
                    "QLD_REQUIRE_LOONGARCH is set but the tools are missing: {why}"
                );
                println!("SKIPPED: {why} (set QLD_TEST_LOONGARCH_CC and QLD_TEST_LLD)");
                return;
            }
        }
    };
}

/// A fresh, empty directory for one test.
fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("loongarch-tests", name)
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

fn qld(dir: &Path, args: &[&str]) -> Output {
    run(dir, Path::new(env!("CARGO_BIN_EXE_qld")), args)
}

/// Compiles `source` (assembly when it starts with a directive, C
/// otherwise) into `name.o`.
fn compile(tools: &Tools, dir: &Path, name: &str, source: &str, flags: &[&str]) {
    let suffix = if source.trim_start().starts_with('.') {
        "s"
    } else {
        "c"
    };
    let file = format!("{name}.{suffix}");
    fs::write(dir.join(&file), source).unwrap();
    let object = format!("{name}.o");
    let mut args = vec!["--target=loongarch64-linux-gnu", "-c", &file, "-o", &object];
    args.extend_from_slice(flags);
    run_ok(dir, &tools.clang, &args);
}

/// Links with lld (adding `lld_extra`) and with qld, into `name.lld` and
/// `name.qld`.
fn link_both(tools: &Tools, dir: &Path, name: &str, args: &[&str], lld_extra: &[&str]) {
    let lld_out = format!("{name}.lld");
    let our_out = format!("{name}.qld");
    let mut lld_args: Vec<&str> = vec!["-o", &lld_out];
    lld_args.extend_from_slice(lld_extra);
    lld_args.extend_from_slice(args);
    run_ok(dir, &tools.lld, &lld_args);
    let mut our_args: Vec<&str> = vec!["-o", &our_out];
    our_args.extend_from_slice(args);
    let output = qld(dir, &our_args);
    assert!(
        output.status.success(),
        "qld {} failed:\n{}",
        our_args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ---------------------------------------------------------------------------
// A small ELF64 reader: just what the comparison needs.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Section {
    name: String,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
}

#[derive(Clone, Debug)]
struct Symbol {
    name: String,
    value: u64,
    size: u64,
    kind: u8,
    shndx: u16,
}

#[derive(Clone, Debug)]
struct Rela {
    offset: u64,
    kind: u32,
    symbol: String,
    addend: i64,
}

struct Elf {
    data: Vec<u8>,
    e_type: u16,
    e_flags: u32,
    sections: Vec<Section>,
    symbols: Vec<Symbol>,
    dynsyms: Vec<Symbol>,
    relas: Vec<Rela>,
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
    let end = data[at..]
        .iter()
        .position(|&b| b == 0)
        .map_or(data.len(), |p| at + p);
    String::from_utf8_lossy(&data[at..end]).into_owned()
}

const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;
const SHF_ALLOC: u64 = 2;
const SHF_WRITE: u64 = 1;
const SHF_EXECINSTR: u64 = 4;
const SHF_TLS: u64 = 0x400;
const STT_FUNC: u8 = 2;
const STT_SECTION: u8 = 3;
const STT_FILE: u8 = 4;
const STT_TLS: u8 = 6;
const STT_GNU_IFUNC: u8 = 10;
/// `andi $zero, $zero, 0`.
const NOP: u32 = 0x0340_0000;

impl Elf {
    fn read(path: &Path) -> Self {
        let data = fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(&data[..4], b"\x7fELF", "{}", path.display());
        assert_eq!(u16_at(&data, 18), 258, "{}: not LoongArch", path.display());
        let e_type = u16_at(&data, 16);
        let e_flags = u32_at(&data, 48);
        let shoff = u64_at(&data, 40) as usize;
        let shnum = usize::from(u16_at(&data, 60));
        let shstrndx = usize::from(u16_at(&data, 62));
        let mut sections: Vec<Section> = (0..shnum)
            .map(|i| {
                let at = shoff + i * 64;
                Section {
                    name: u32_at(&data, at).to_string(),
                    kind: u32_at(&data, at + 4),
                    flags: u64_at(&data, at + 8),
                    addr: u64_at(&data, at + 16),
                    offset: u64_at(&data, at + 24),
                    size: u64_at(&data, at + 32),
                    link: u32_at(&data, at + 40),
                }
            })
            .collect();
        let names_at = sections[shstrndx].offset as usize;
        for section in &mut sections {
            let offset: usize = section.name.parse().unwrap();
            section.name = c_string(&data, names_at + offset);
        }
        let read_symbols = |kind: u32| -> Vec<Symbol> {
            let Some(table) = sections.iter().find(|s| s.kind == kind) else {
                return Vec::new();
            };
            let strings = sections[table.link as usize].offset as usize;
            (0..table.size as usize / 24)
                .map(|i| {
                    let at = table.offset as usize + i * 24;
                    Symbol {
                        name: c_string(&data, strings + u32_at(&data, at) as usize),
                        kind: data[at + 4] & 0xf,
                        shndx: u16_at(&data, at + 6),
                        value: u64_at(&data, at + 8),
                        size: u64_at(&data, at + 16),
                    }
                })
                .collect()
        };
        let symbols = read_symbols(SHT_SYMTAB);
        let dynsyms = read_symbols(SHT_DYNSYM);
        let mut relas = Vec::new();
        for section in sections
            .iter()
            .filter(|s| s.kind == SHT_RELA && s.flags & SHF_ALLOC != 0)
        {
            for i in 0..section.size as usize / 24 {
                let at = section.offset as usize + i * 24;
                let info = u64_at(&data, at + 8);
                let symbol = (info >> 32) as usize;
                relas.push(Rela {
                    offset: u64_at(&data, at),
                    kind: info as u32,
                    symbol: dynsyms
                        .get(symbol)
                        .map(|s| s.name.clone())
                        .unwrap_or_default(),
                    addend: u64_at(&data, at + 16) as i64,
                });
            }
        }
        Self {
            data,
            e_type,
            e_flags,
            sections,
            symbols,
            dynsyms,
            relas,
        }
    }

    fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// The section at `address`. `.tbss` takes no address space outside
    /// the TLS template, so it never is.
    fn section_at(&self, address: u64) -> Option<&Section> {
        self.sections.iter().find(|s| {
            s.flags & SHF_ALLOC != 0
                && !(s.kind == SHT_NOBITS && s.flags & SHF_TLS != 0)
                && s.addr <= address
                && address < s.addr + s.size.max(1)
        })
    }

    /// The bytes at `address`, up to `len`.
    fn bytes(&self, address: u64, len: u64) -> Option<&[u8]> {
        let section = self.section_at(address)?;
        if section.kind == SHT_NOBITS {
            return None;
        }
        let start = (section.offset + address - section.addr) as usize;
        let end = (section.offset + section.size) as usize;
        self.data.get(start..end.min(start + len as usize))
    }

    fn word(&self, address: u64) -> Option<u64> {
        self.bytes(address, 8)
            .filter(|b| b.len() == 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn interpreter(&self) -> Option<String> {
        let section = self.section(".interp")?;
        Some(c_string(&self.data, section.offset as usize))
    }

    fn dynamic(&self, tag: u64) -> Vec<String> {
        let Some(section) = self.section(".dynamic") else {
            return Vec::new();
        };
        let strings = self.sections[section.link as usize].offset as usize;
        (0..section.size as usize / 16)
            .map(|i| section.offset as usize + i * 16)
            .filter(|&at| u64_at(&self.data, at) == tag)
            .map(|at| c_string(&self.data, strings + u64_at(&self.data, at + 8) as usize))
            .collect()
    }

    /// The value of the first dynamic entry with `tag`.
    fn dynamic_value(&self, tag: u64) -> Option<u64> {
        let section = self.section(".dynamic")?;
        (0..section.size as usize / 16)
            .map(|i| section.offset as usize + i * 16)
            .find(|&at| u64_at(&self.data, at) == tag)
            .map(|at| u64_at(&self.data, at + 8))
    }

    /// The symbols that name code or data (not sections, files or TLS
    /// offsets), by address.
    fn named(&self) -> impl Iterator<Item = &Symbol> {
        self.symbols.iter().filter(|s| {
            !s.name.is_empty()
                && !matches!(s.kind, STT_SECTION | STT_FILE | STT_TLS | STT_GNU_IFUNC)
                && s.shndx != 0
                && s.shndx < 0xff00
                && !s.name.starts_with(".L")
                && !s.name.starts_with('$')
        })
    }

    fn rela_at(&self, address: u64) -> Vec<&Rela> {
        self.relas.iter().filter(|r| r.offset == address).collect()
    }
}

fn reloc_name(kind: u32) -> String {
    match kind {
        0 => "NONE".into(),
        2 => "64".into(),
        3 => "RELATIVE".into(),
        4 => "COPY".into(),
        5 => "JUMP_SLOT".into(),
        7 => "DTPMOD64".into(),
        9 => "DTPREL64".into(),
        11 => "TPREL64".into(),
        12 => "IRELATIVE".into(),
        14 => "DESC64".into(),
        other => format!("type{other}"),
    }
}

/// Describes what is at `address` in `elf`, independently of where the
/// linker put it.
fn describe(elf: &Elf, address: u64) -> String {
    describe_depth(elf, address, 0)
}

fn describe_depth(elf: &Elf, address: u64, depth: u32) -> String {
    let Some(section) = elf.section_at(address) else {
        return format!("{address:#x}");
    };
    let offset = address - section.addr;
    // Linker-generated tables first: lld names a static executable's IFUNC
    // stub after the IFUNC, GNU ld and qld do not.
    match section.name.as_str() {
        // `.got.plt` may be part of `.got` (GNU ld and qld merge them with
        // `-z now`): both are "the GOT", and the words reserved for the
        // dynamic linker are found from `DT_PLTGOT`.
        ".got" | ".got.plt" => {
            if let Some(pltgot) = elf.dynamic_value(3)
                && (pltgot..pltgot + 16).contains(&address)
            {
                return format!("PLTGOT+{}", address - pltgot);
            }
            return format!("GOT[{}]", slot(elf, address, depth));
        }
        // lld calls the IFUNC stubs of a static executable `.iplt`; they
        // have no header.
        ".plt" | ".iplt" => {
            let header = if elf.section(".dynamic").is_some() {
                32
            } else {
                0
            };
            if offset < header {
                return format!("PLT0+{offset}");
            }
            // Evaluate the entry: pcaddu12i $t3, hi; ld.d $t3, $t3, lo.
            let entry = address - (offset - header) % 16;
            let hi = elf
                .bytes(entry, 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()));
            let lo = elf
                .bytes(entry + 4, 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()));
            if let (Some(hi), Some(lo)) = (hi, lo) {
                let slot_address = entry
                    .wrapping_add((sext(hi >> 5, 20) << 12) as u64)
                    .wrapping_add(sext(lo >> 10, 12) as u64);
                return format!(
                    "PLT[{}]+{}",
                    slot(elf, slot_address, depth),
                    address - entry
                );
            }
            return format!(".plt+{offset}");
        }
        _ => {}
    }
    // A named symbol at, or containing, the address.
    let mut exact: Vec<&str> = elf
        .named()
        .filter(|s| s.value == address)
        .map(|s| s.name.as_str())
        .collect();
    exact.sort_unstable();
    if let Some(name) = exact.first() {
        return (*name).to_string();
    }
    if let Some(symbol) = elf
        .named()
        .filter(|s| s.value < address && address < s.value + s.size)
        .min_by_key(|s| (&s.name, s.value))
    {
        return format!("{}+{}", symbol.name, address - symbol.value);
    }
    // Strings and other constants without a symbol: by content.
    if section.flags & (SHF_WRITE | SHF_EXECINSTR) == 0
        && let Some(bytes) = elf.bytes(address, 32)
    {
        let text: Vec<u8> = bytes.iter().copied().take_while(|&b| b != 0).collect();
        if !text.is_empty() && text.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            return format!("{}:{:?}", section.name, String::from_utf8_lossy(&text));
        }
    }
    format!("{}+{offset}", section.name)
}

/// What a GOT (or `.got.plt`) word at `address` holds: its dynamic
/// relocations, or its static value.
fn slot(elf: &Elf, address: u64, depth: u32) -> String {
    let relocs = elf.rela_at(address);
    if !relocs.is_empty() {
        return relocs
            .iter()
            .map(|r| {
                // RELATIVE and IRELATIVE: the addend is an address.
                if matches!(r.kind, 3 | 12) && depth < 2 {
                    format!(
                        "{} &{}",
                        reloc_name(r.kind),
                        describe_depth(elf, r.addend as u64, depth + 1)
                    )
                } else {
                    format!("{} {}{:+}", reloc_name(r.kind), r.symbol, r.addend)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
    }
    // A TLS pair's second word may carry the relocation.
    if let Some(next) = elf.rela_at(address + 8).first()
        && matches!(next.kind, 9 | 14)
    {
        return format!("pair-of {}", next.symbol);
    }
    match elf.word(address) {
        Some(value) if depth < 2 && elf.section_at(value).is_some() && value != 0 => {
            format!("&{}", describe_depth(elf, value, depth + 1))
        }
        Some(value) => format!("{value:#x}"),
        None => "?".into(),
    }
}

fn sext(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(value) << shift) as i64) >> shift
}

// ---------------------------------------------------------------------------
// The instruction evaluator.
// ---------------------------------------------------------------------------

/// A register value the evaluator knows, and the instructions (by token
/// index) that built it.
#[derive(Clone, Debug)]
struct Known {
    value: u64,
    from: Vec<usize>,
}

/// One decoded instruction: its token with immediates, and without them
/// (used when the value it builds ends up described as an address, since
/// the immediates then depend on the layout).
struct Token {
    full: String,
    bare: String,
    resolved: bool,
}

/// Decodes the code of `[start, end)` into tokens: the instruction with its
/// immediates, or, where it uses an address it computed (PC-relatively, or
/// from absolute parts), with the description of that address instead. A
/// branch within the function is described by the index of its target
/// instruction. With `skip_nops`, `nop`s are left out (and not counted).
fn tokens(elf: &Elf, start: u64, end: u64, skip_nops: bool) -> Vec<String> {
    let word_at = |pc: u64| {
        elf.bytes(pc, 4)
            .filter(|b| b.len() == 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    // The token index of every instruction address, for local branches.
    let mut index_of: BTreeMap<u64, usize> = BTreeMap::new();
    let mut count = 0usize;
    let mut pc = start;
    while pc + 4 <= end {
        let Some(w) = word_at(pc) else { break };
        index_of.insert(pc, count);
        if !(skip_nops && w == NOP) {
            count += 1;
        }
        pc += 4;
    }
    let target = |address: u64| match index_of.get(&address) {
        Some(index) => format!("@{index}"),
        None => format!("&{}", describe(elf, address)),
    };

    let mut regs: Vec<Option<Known>> = vec![None; 32];
    let mut out: Vec<Token> = Vec::new();
    let mut pc = start;
    while pc + 4 <= end {
        let Some(w) = word_at(pc) else { break };
        if skip_nops && w == NOP {
            pc += 4;
            continue;
        }
        let me = out.len();
        let rd = (w & 0x1f) as usize;
        let rj = ((w >> 5) & 0x1f) as usize;
        let rk = ((w >> 10) & 0x1f) as usize;
        let reg = |r: usize| -> Option<Known> {
            if r == 0 {
                Some(Known {
                    value: 0,
                    from: Vec::new(),
                })
            } else {
                regs[r].clone()
            }
        };
        let si20 = sext(w >> 5, 20);
        let si12 = sext(w >> 10, 12);
        let ui12 = u64::from((w >> 10) & 0xfff);
        // A value built by this instruction from `inputs`.
        let built = |value: u64, inputs: &[&Known]| -> Known {
            let mut from: Vec<usize> = inputs.iter().flat_map(|k| k.from.clone()).collect();
            from.push(me);
            Known { value, from }
        };
        // What the instruction does to `rd`: `Some(value)` writes it (a
        // known value or not), `None` leaves it.
        let mut write: Option<Option<Known>> = None;
        // Instructions whose values the token describes as an address.
        let mut uses: Vec<Known> = Vec::new();
        let (full, bare) = match w & 0xfe00_0000 {
            0x1800_0000 => {
                let value = pc.wrapping_add((si20 << 2) as u64);
                write = Some(Some(built(value, &[])));
                let text = format!("pcaddi r{rd}, {}", target(value));
                (text.clone(), text)
            }
            op @ (0x1a00_0000 | 0x1c00_0000 | 0x1e00_0000) => {
                let (name, value) = match op {
                    0x1a00_0000 => ("pcalau12i", (pc & !0xfff).wrapping_add((si20 << 12) as u64)),
                    0x1c00_0000 => ("pcaddu12i", pc.wrapping_add((si20 << 12) as u64)),
                    _ => ("pcaddu18i", pc.wrapping_add((si20 << 18) as u64)),
                };
                write = Some(Some(built(value, &[])));
                let text = format!("{name} r{rd}");
                (text.clone(), text)
            }
            0x1400_0000 => {
                write = Some(Some(built((si20 << 12) as u64, &[])));
                (
                    format!("lu12i.w r{rd}, {:#x}", (w >> 5) & 0xfffff),
                    format!("lu12i.w r{rd}"),
                )
            }
            0x1600_0000 => {
                let old = reg(rd);
                write = Some(
                    old.as_ref()
                        .map(|k| built((k.value & 0xffff_ffff) | ((si20 << 32) as u64), &[k])),
                );
                (
                    format!("lu32i.d r{rd}, {:#x}", (w >> 5) & 0xfffff),
                    format!("lu32i.d r{rd}"),
                )
            }
            _ => match w & 0xffc0_0000 {
                // addi.w, addi.d
                0x0280_0000 | 0x02c0_0000 => match reg(rj) {
                    Some(base) if rj != 0 => {
                        let value = base.value.wrapping_add(si12 as u64);
                        uses.push(base.clone());
                        write = Some(Some(built(value, &[&base])));
                        let text = format!("addi r{rd}, r{rj}, {}", target(value));
                        (text.clone(), text)
                    }
                    Some(base) => {
                        write = Some(Some(built(si12 as u64, &[&base])));
                        (format!("addi r{rd}, r0, {si12}"), format!("addi r{rd}, r0"))
                    }
                    None => {
                        write = Some(None);
                        let text = format!("addi r{rd}, r{rj}, {si12}");
                        (text.clone(), text)
                    }
                },
                // lu52i.d
                0x0300_0000 => {
                    let base = reg(rj);
                    write = Some(
                        base.as_ref()
                            .map(|k| built((k.value & ((1 << 52) - 1)) | (ui12 << 52), &[k])),
                    );
                    (
                        format!("lu52i.d r{rd}, r{rj}, {ui12:#x}"),
                        format!("lu52i.d r{rd}, r{rj}"),
                    )
                }
                // ori
                0x0380_0000 => {
                    let base = reg(rj);
                    write = Some(base.as_ref().map(|k| built(k.value | ui12, &[k])));
                    (
                        format!("ori r{rd}, r{rj}, {ui12:#x}"),
                        format!("ori r{rd}, r{rj}"),
                    )
                }
                // Loads and stores.
                op @ (0x2800_0000..=0x2bc0_0000) => {
                    let name = format!("mem{:x}", op >> 22);
                    let is_store = matches!(
                        op,
                        0x2900_0000
                            | 0x2940_0000
                            | 0x2980_0000
                            | 0x29c0_0000
                            | 0x2b40_0000
                            | 0x2bc0_0000
                    );
                    if !is_store {
                        write = Some(None);
                    }
                    let text = match reg(rj) {
                        Some(base) if rj != 0 => {
                            let address = base.value.wrapping_add(si12 as u64);
                            uses.push(base);
                            format!("{name} r{rd}, r{rj}, {}", target(address))
                        }
                        _ => format!("{name} r{rd}, r{rj}, {si12}"),
                    };
                    (text.clone(), text)
                }
                _ => match w & 0xfc00_0000 {
                    // jirl
                    0x4c00_0000 => {
                        let offs = sext((w >> 10) & 0xffff, 16) << 2;
                        let text = match reg(rj) {
                            Some(base) if rj != 0 => {
                                let address = base.value.wrapping_add(offs as u64);
                                uses.push(base);
                                format!("jirl r{rd}, {}", target(address))
                            }
                            _ => format!("jirl r{rd}, r{rj}, {offs}"),
                        };
                        write = Some(None);
                        (text.clone(), text)
                    }
                    // b, bl
                    op @ (0x5000_0000 | 0x5400_0000) => {
                        let offs = sext(((w >> 10) & 0xffff) | ((w & 0x3ff) << 16), 26) << 2;
                        let name = if op == 0x5000_0000 { "b" } else { "bl" };
                        let text = format!("{name} {}", target(pc.wrapping_add(offs as u64)));
                        (text.clone(), text)
                    }
                    // beq … bgeu
                    op @ 0x5800_0000..=0x6c00_0000 => {
                        let offs = sext((w >> 10) & 0xffff, 16) << 2;
                        let text = format!(
                            "b{:x} r{rd}, r{rj}, {}",
                            op >> 26,
                            target(pc.wrapping_add(offs as u64))
                        );
                        (text.clone(), text)
                    }
                    // beqz, bnez, bceqz/bcnez
                    op @ 0x4000_0000..=0x4800_0000 => {
                        let offs = sext(((w >> 10) & 0xffff) | ((w & 0x1f) << 16), 21) << 2;
                        let text = format!(
                            "b{:x} r{rj}, {}",
                            op >> 26,
                            target(pc.wrapping_add(offs as u64))
                        );
                        (text.clone(), text)
                    }
                    _ => match w & 0xffff_8000 {
                        // add.d, and ldx.d: the extreme code model adds
                        // two known halves.
                        op @ (0x0010_8000 | 0x380c_0000) => {
                            let known = match (reg(rj), reg(rk)) {
                                (Some(a), Some(b)) if rj != 0 && rk != 0 => Some((a, b)),
                                _ => None,
                            };
                            let name = if op == 0x0010_8000 { "add.d" } else { "ldx.d" };
                            let text = match known {
                                Some((a, b)) => {
                                    let value = a.value.wrapping_add(b.value);
                                    if op == 0x0010_8000 {
                                        write = Some(Some(built(value, &[&a, &b])));
                                    } else {
                                        write = Some(None);
                                    }
                                    uses.push(a);
                                    uses.push(b);
                                    format!("{name} r{rd}, {}", target(value))
                                }
                                None => {
                                    write = Some(None);
                                    format!("{name} r{rd}, r{rj}, r{rk}")
                                }
                            };
                            (text.clone(), text)
                        }
                        _ => {
                            // Anything else is compared as is and assumed
                            // to write `rd`.
                            write = Some(None);
                            let text = format!("{w:08x}");
                            (text.clone(), text)
                        }
                    },
                },
            },
        };
        for known in &uses {
            for &index in &known.from {
                if let Some(token) = out.get_mut(index) {
                    token.resolved = true;
                }
            }
        }
        out.push(Token {
            full,
            bare,
            resolved: false,
        });
        if let Some(value) = write
            && rd != 0
        {
            regs[rd] = value;
        }
        // A call clobbers the caller-saved registers; assume all.
        if matches!(w & 0xfc00_0000, 0x4c00_0000 | 0x5400_0000) {
            regs = vec![None; 32];
        }
        pc += 4;
    }
    out.into_iter()
        .map(|t| if t.resolved { t.bare } else { t.full })
        .collect()
}

/// The functions of `elf` and their extents.
fn functions(elf: &Elf) -> BTreeMap<String, (u64, u64)> {
    elf.symbols
        .iter()
        .filter(|s| s.kind == STT_FUNC && s.size > 0 && !s.name.is_empty())
        .map(|s| (s.name.clone(), (s.value, s.value + s.size)))
        .collect()
}

/// Asserts that qld and lld relocated every function they both have the
/// same way, and wrote the same PLT. With `skip_nops`, `nop`s are ignored
/// (for comparing with lld's relaxed, shrunk code).
fn assert_same_code(dir: &Path, name: &str, skip_nops: bool) {
    let theirs = Elf::read(&dir.join(format!("{name}.lld")));
    let ours = Elf::read(&dir.join(format!("{name}.qld")));
    let their_functions = functions(&theirs);
    let our_functions = functions(&ours);
    let mut compared = 0usize;
    let mut report = String::new();
    for (function, &(start, end)) in &their_functions {
        let Some(&(our_start, our_end)) = our_functions.get(function) else {
            continue;
        };
        let expected = tokens(&theirs, start, end, skip_nops);
        let actual = tokens(&ours, our_start, our_end, skip_nops);
        if expected != actual {
            let _ = writeln!(
                report,
                "{function} was relocated differently\nlld: {expected:#?}\nqld: {actual:#?}"
            );
        }
        compared += 1;
    }
    // The PLT, entry by entry.
    if let (Some(plt), Some(our_plt)) = (theirs.section(".plt"), ours.section(".plt")) {
        let expected = tokens(&theirs, plt.addr, plt.addr + plt.size, false);
        let actual = tokens(&ours, our_plt.addr, our_plt.addr + our_plt.size, false);
        if expected != actual {
            let _ = writeln!(
                report,
                "the PLT differs\nlld: {expected:#?}\nqld: {actual:#?}"
            );
        }
    }
    assert!(report.is_empty(), "{name}:\n{report}");
    assert!(compared > 0, "{name}: no function was compared");
}

/// The dynamic relocations of `elf`, described by what they apply to and
/// what they compute.
fn dynamic_relocations(elf: &Elf) -> Vec<String> {
    let mut out: Vec<String> = elf
        .relas
        .iter()
        .map(|r| {
            let place = match elf.section_at(r.offset).map(|s| s.name.as_str()) {
                Some(".got" | ".got.plt") => "got".to_string(),
                _ => describe(elf, r.offset),
            };
            let value = if matches!(r.kind, 3 | 12) {
                format!("&{}", describe(elf, r.addend as u64))
            } else {
                format!("{}{:+}", r.symbol, r.addend)
            };
            format!("{place}: {} {value}", reloc_name(r.kind))
        })
        .collect();
    out.sort();
    out
}

/// Asserts that the two outputs agree on everything the dynamic linker
/// sees: type, flags, interpreter, needed libraries, exported symbols and
/// dynamic relocations. lld keeps the GOT entries of relaxed GOT loads,
/// qld drops them, so lld may have more `RELATIVE` relocations in `.got`.
fn assert_same_dynamic(dir: &Path, name: &str) {
    assert_same_dynamic_except(dir, name, &[]);
}

/// [`assert_same_dynamic`], also letting lld have relocations of its own
/// whose description starts with one of `allow_extra` (entries an older
/// lld reserves and a newer one does not). Relocations **qld** has and lld
/// does not are never allowed: that is the side a spurious GOT entry
/// appears on.
fn assert_same_dynamic_except(dir: &Path, name: &str, allow_extra: &[&str]) {
    let theirs = Elf::read(&dir.join(format!("{name}.lld")));
    let ours = Elf::read(&dir.join(format!("{name}.qld")));
    assert_eq!(theirs.e_type, ours.e_type, "{name}: e_type");
    assert_eq!(theirs.e_flags, ours.e_flags, "{name}: e_flags");
    assert_eq!(
        theirs.interpreter(),
        ours.interpreter(),
        "{name}: interpreter"
    );
    for tag in [1u64, 14] {
        assert_eq!(
            theirs.dynamic(tag),
            ours.dynamic(tag),
            "{name}: dynamic tag {tag}"
        );
    }
    let dynsyms = |elf: &Elf| {
        let mut names: Vec<(String, bool)> = elf
            .dynsyms
            .iter()
            .filter(|s| !s.name.is_empty())
            .map(|s| (s.name.clone(), s.shndx != 0))
            .collect();
        names.sort();
        names
    };
    assert_eq!(dynsyms(&theirs), dynsyms(&ours), "{name}: dynamic symbols");
    let their_relocs = dynamic_relocations(&theirs);
    let mut our_relocs = dynamic_relocations(&ours);
    let mut extra: Vec<String> = Vec::new();
    for reloc in their_relocs {
        if let Some(at) = our_relocs.iter().position(|r| *r == reloc) {
            our_relocs.remove(at);
        } else if !reloc.starts_with("got: RELATIVE")
            && !allow_extra.iter().any(|prefix| reloc.starts_with(prefix))
        {
            extra.push(reloc);
        }
    }
    assert!(
        extra.is_empty() && our_relocs.is_empty(),
        "{name}: dynamic relocations differ\nonly lld: {extra:#?}\nonly qld: {our_relocs:#?}"
    );
}

// ---------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------

/// A static program: calls, globals, a string, TLS (local-exec) and a GOT
/// access the linker relaxes.
const STATIC_MAIN: &str = r#"
int counter = 5;
static int table[4] = {1, 2, 3, 4};
extern int other(int);
extern int weak_missing(void) __attribute__((weak));
__thread int tls_a = 7;
__thread int tls_b;
static __thread long tls_c = 3;
const char *msg = "hello";

__attribute__((noinline)) int helper(int x) { return x + counter + table[x & 3]; }
__attribute__((noinline)) int get_tls(void) { return tls_a + tls_b + (int)tls_c; }
__attribute__((noinline)) long *tls_addr(void) { return &tls_c; }

void _start(void) {
    int r = helper(3) + other(2) + get_tls() + (int)*tls_addr();
#ifndef NO_WEAK
    if (weak_missing)
        r += weak_missing();
#endif
    counter = r + msg[0];
    for (;;) {}
}
"#;

const STATIC_OTHER: &str = r#"
extern int counter;
extern const char *msg;
int other(int x) { return x * counter + msg[1]; }
#ifdef DEFINE_TLS_GET_ADDR
/* What static glibc provides for general-dynamic accesses. */
void *__tls_get_addr(void *p) { return p; }
#endif
"#;

#[test]
fn static_executable_matches_lld() {
    let tools = require!();
    if !common::oracle::lld_at_least(&tools.lld, 21, "static_executable_matches_lld") {
        return;
    }
    for (variant, flags) in [
        ("nopic", &["-O2", "-fno-pic", "-mno-relax"][..]),
        ("pie", &["-O2", "-fPIE", "-mno-relax"][..]),
        (
            "medium",
            &["-O2", "-fPIE", "-mno-relax", "-mcmodel=medium"][..],
        ),
        ("O0", &["-O0", "-fPIE", "-mno-relax"][..]),
        // General-dynamic in a static executable: lld (and qld) keep the
        // `__tls_get_addr` calls, with a module/offset pair in the GOT.
        // lld does not relax GOT loads in a section that has
        // general-dynamic sequences (their `GOT_PC_LO12` has no
        // `GOT_PC_HI20` before it) and qld does, so each function gets its
        // own section.
        (
            "gd",
            &[
                "-O2",
                "-fPIC",
                "-mno-relax",
                "-DDEFINE_TLS_GET_ADDR",
                "-ffunction-sections",
            ][..],
        ),
        (
            "desc",
            &["-O2", "-fPIC", "-mno-relax", "-mtls-dialect=desc"][..],
        ),
    ] {
        let dir = scratch(&format!("static-{variant}"));
        compile(&tools, &dir, "main", STATIC_MAIN, flags);
        compile(&tools, &dir, "other", STATIC_OTHER, flags);
        let args = ["-static", "main.o", "other.o"];
        link_both(&tools, &dir, "out", &args, &["--no-relax"]);
        assert_same_code(&dir, "out", false);
        let ours = Elf::read(&dir.join("out.qld"));
        assert!(ours.relas.is_empty(), "{variant}: dynamic relocations left");
        assert_eq!(ours.e_flags, 0x43, "{variant}: e_flags");
    }
}

#[test]
fn static_pie_matches_lld() {
    let tools = require!();
    if !common::oracle::lld_at_least(&tools.lld, 21, "static_pie_matches_lld") {
        return;
    }
    let dir = scratch("static-pie-output");
    let flags = ["-O2", "-fPIE", "-mno-relax"];
    compile(&tools, &dir, "main", STATIC_MAIN, &flags);
    compile(&tools, &dir, "other", STATIC_OTHER, &flags);
    let args = [
        "-static",
        "-pie",
        "--no-dynamic-linker",
        "main.o",
        "other.o",
    ];
    link_both(&tools, &dir, "out", &args, &["--no-relax"]);
    assert_same_code(&dir, "out", false);
    assert_same_dynamic(&dir, "out");
}

/// A shared library with every kind of GOT, PLT and TLS access clang
/// emits for PIC code.
const LIBRARY: &str = r#"
__thread int lib_tls = 11;
__thread int lib_tls2;
static __thread int lib_local_tls = 5;
int lib_data = 42;
int lib_counter;
extern int exe_data;
extern int imported(int);

int lib_func(int x) { return x + lib_data + lib_counter++ + imported(x); }
static int local_helper(int x) { return x * 3; }
int (*lib_fp)(int) = lib_func;
int *lib_data_ptr = &lib_data;
static int *local_ptr = &lib_counter;

int lib_tls_sum(void) { return lib_tls + lib_tls2 + lib_local_tls + *local_ptr; }
int *lib_tls_addr(void) { return &lib_local_tls; }
int lib_calls(int x) { return lib_func(x) + local_helper(x) + lib_fp(x) + exe_data; }
"#;

#[test]
fn shared_library_matches_lld() {
    let tools = require!();
    for (variant, flags) in [
        ("trad", &["-O2", "-fPIC", "-mno-relax"][..]),
        (
            "desc",
            &["-O2", "-fPIC", "-mno-relax", "-mtls-dialect=desc"][..],
        ),
        (
            "ie",
            &["-O2", "-fPIC", "-mno-relax", "-ftls-model=initial-exec"][..],
        ),
        (
            "medium",
            &["-O2", "-fPIC", "-mno-relax", "-mcmodel=medium"][..],
        ),
    ] {
        let dir = scratch(&format!("shared-{variant}"));
        compile(&tools, &dir, "lib", LIBRARY, flags);
        let args = [
            "-shared",
            "-soname",
            "libt.so",
            "--allow-shlib-undefined",
            "lib.o",
        ];
        link_both(&tools, &dir, "libt", &args, &["--no-relax"]);
        assert_same_code(&dir, "libt", false);
        assert_same_dynamic(&dir, "libt");
    }
}

const EXECUTABLE: &str = r#"
extern __thread int lib_tls;
extern int lib_data;
extern int lib_func(int);
extern int lib_calls(int);
extern int (*lib_fp)(int);
__thread int exe_tls = 3;
int exe_data = 9;
int (*volatile fp)(int) = lib_func;
int imported(int x) { return x - 1; }

int main(void) {
    return lib_func(1) + lib_calls(2) + lib_data + lib_tls + exe_tls + fp(3) + lib_fp(4)
        + exe_data;
}
"#;

#[test]
fn executables_against_a_library_match_lld() {
    let tools = require!();
    if !common::oracle::lld_at_least(&tools.lld, 21, "executables_against_a_library_match_lld") {
        return;
    }
    for (variant, flags, link) in [
        ("pie", &["-O2", "-fPIE", "-mno-relax"][..], &["-pie"][..]),
        (
            "nopie",
            &["-O2", "-fno-pic", "-mno-relax"][..],
            &["-no-pie"][..],
        ),
        (
            "desc",
            &["-O2", "-fPIC", "-mno-relax", "-mtls-dialect=desc"][..],
            &["-pie"][..],
        ),
        (
            "now",
            &["-O2", "-fPIE", "-mno-relax"][..],
            &["-pie", "-z", "now"][..],
        ),
    ] {
        let dir = scratch(&format!("exe-{variant}"));
        compile(
            &tools,
            &dir,
            "lib",
            LIBRARY,
            &["-O2", "-fPIC", "-mno-relax"],
        );
        run_ok(
            &dir,
            &tools.lld,
            &[
                "-shared",
                "-soname",
                "libt.so",
                "--allow-shlib-undefined",
                "lib.o",
                "-o",
                "libt.so",
            ],
        );
        compile(&tools, &dir, "main", EXECUTABLE, flags);
        let mut args: Vec<&str> = link.to_vec();
        args.extend_from_slice(&[
            "--dynamic-linker",
            "/lib64/ld-linux-loongarch-lp64d.so.1",
            "-e",
            "main",
            "--export-dynamic-symbol=imported",
            // The library calls `__tls_get_addr`, which libc would define.
            "--allow-shlib-undefined",
            "main.o",
            "libt.so",
        ]);
        link_both(&tools, &dir, "main", &args, &["--no-relax"]);
        assert_same_code(&dir, "main", false);
        assert_same_dynamic(&dir, "main");
    }
}

/// Every TLS model in an executable, which relaxes descriptors and
/// initial-exec accesses to local-exec, or initial-exec for a library's
/// variable.
const TLS_EXECUTABLE: &str = r#"
__thread int tls_here = 1;
static __thread int tls_static = 2;
extern __thread int tls_there;
int read_here(void) { return tls_here; }
int read_static(void) { return tls_static; }
int read_there(void) { return tls_there; }
int *addr_here(void) { return &tls_here; }
int main(void) { return read_here() + read_static() + read_there() + *addr_here(); }
"#;

#[test]
fn tls_relaxation_in_executables_matches_lld() {
    let tools = require!();
    if !common::oracle::lld_at_least(&tools.lld, 21, "tls_relaxation_in_executables_matches_lld") {
        return;
    }
    for (variant, flags) in [
        ("gd", &["-O2", "-fPIC", "-mno-relax"][..]),
        (
            "desc",
            &["-O2", "-fPIC", "-mno-relax", "-mtls-dialect=desc"][..],
        ),
        (
            "ie",
            &["-O2", "-fPIC", "-mno-relax", "-ftls-model=initial-exec"][..],
        ),
        (
            "le",
            &["-O2", "-fPIE", "-mno-relax", "-ftls-model=local-exec"][..],
        ),
    ] {
        let dir = scratch(&format!("tls-exe-{variant}"));
        compile(
            &tools,
            &dir,
            "lib",
            "__thread int tls_there = 3; void *__tls_get_addr(void *p) { return p; }",
            &["-O2", "-fPIC", "-mno-relax"],
        );
        run_ok(
            &dir,
            &tools.lld,
            &[
                "-shared",
                "-soname",
                "libtls.so",
                "lib.o",
                "-o",
                "libtls.so",
            ],
        );
        let source = if variant == "le" {
            // Local-exec cannot reach a library's variable.
            TLS_EXECUTABLE.replace("extern __thread int tls_there;", "__thread int tls_there;")
        } else {
            TLS_EXECUTABLE.to_string()
        };
        compile(&tools, &dir, "main", &source, flags);
        let args = [
            "-pie",
            "--dynamic-linker",
            "/lib64/ld-linux-loongarch-lp64d.so.1",
            "-e",
            "main",
            "main.o",
            "libtls.so",
        ];
        link_both(&tools, &dir, "main", &args, &["--no-relax"]);
        assert_same_code(&dir, "main", false);
        assert_same_dynamic(&dir, "main");
    }
}

/// Assembly for the relocations clang only emits in other code models, or
/// never from C: the extreme code model's 64-bit sequences, absolute
/// addresses, `pcaddi`, the branch forms and data.
const RELOCATIONS: &str = r#"
	.text
	.globl	_start
	.type	_start, @function
_start:
	pcalau12i	$t0, %pc_hi20(data_qld)
	addi.d		$t1, $zero, %pc_lo12(data_qld)
	lu32i.d		$t1, %pc64_lo20(data_qld)
	lu52i.d		$t1, $t1, %pc64_hi12(data_qld)
	add.d		$a0, $t0, $t1
	pcalau12i	$t0, %got_pc_hi20(data_qld)
	addi.d		$t1, $zero, %got_pc_lo12(data_qld)
	lu32i.d		$t1, %got64_pc_lo20(data_qld)
	lu52i.d		$t1, $t1, %got64_pc_hi12(data_qld)
	ldx.d		$a0, $t0, $t1
	lu12i.w		$a1, %abs_hi20(data_qld)
	ori		$a1, $a1, %abs_lo12(data_qld)
	lu32i.d		$a1, %abs64_lo20(data_qld)
	lu52i.d		$a1, $a1, %abs64_hi12(data_qld)
	ld.d		$a2, $a1, 0
	pcaddi		$a3, %pcrel_20(data_qld)
	ld.d		$a3, $a3, 0
	pcalau12i	$a4, %pc_hi20(callee_qld)
	jirl		$ra, $a4, %pc_lo12(callee_qld)
	beq		$a0, $a1, local_qld
	bnez		$a0, local_qld
	b		local_qld
local_qld:
	bl		callee_qld
	pcaddu18i	$ra, %call36(callee_qld)
	jirl		$ra, $ra, 0
	ret
	.size	_start, . - _start

	.globl	callee_qld
	.type	callee_qld, @function
	.p2align 4
callee_qld:
	ret
	.size	callee_qld, . - callee_qld

	.data
	.p2align 3
	.globl	data_qld
data_qld:
	.dword	0x1122334455667788
	.dword	callee_qld
	.word	callee_qld - .
	.dword	data_qld - .
"#;

#[test]
fn every_relocation_form_matches_lld() {
    let tools = require!();
    let dir = scratch("relocations");
    compile(&tools, &dir, "relocs", RELOCATIONS, &["-mno-relax"]);
    link_both(
        &tools,
        &dir,
        "out",
        &["-static", "relocs.o"],
        &["--no-relax"],
    );
    assert_same_code(&dir, "out", false);
    // The data words: an address and two PC-relative differences.
    for name in ["lld", "qld"] {
        let elf = Elf::read(&dir.join(format!("out.{name}")));
        let data = elf.symbols.iter().find(|s| s.name == "data_qld").unwrap();
        let callee = elf.symbols.iter().find(|s| s.name == "callee_qld").unwrap();
        assert_eq!(elf.word(data.value + 8), Some(callee.value), "{name}");
        let rel32 = elf.bytes(data.value + 16, 4).unwrap();
        let rel32 = i32::from_le_bytes(rel32.try_into().unwrap()) as i64;
        assert_eq!(
            rel32,
            callee.value as i64 - (data.value + 16) as i64,
            "{name}"
        );
        assert_eq!(elf.word(data.value + 20), Some((-20i64) as u64), "{name}");
    }
}

/// With linker relaxation (`-mrelax`, clang's default): qld makes the same
/// rewrites as lld and deletes the same bytes, so the code matches
/// instruction for instruction and the sections have the same size.
#[test]
fn relaxation_shrinks_sections_as_lld_does() {
    let tools = require!();
    if !common::oracle::lld_at_least(&tools.lld, 21, "relaxation_shrinks_sections_as_lld_does") {
        return;
    }
    for (variant, flags, link) in [
        ("static", &["-O2", "-fPIE", "-mrelax"][..], &["-static"][..]),
        (
            "medium",
            &["-O2", "-fPIE", "-mrelax", "-mcmodel=medium"][..],
            &["-static"][..],
        ),
        (
            "desc",
            &["-O2", "-fPIC", "-mrelax", "-mtls-dialect=desc"][..],
            &["-static"][..],
        ),
        (
            "le",
            &["-O2", "-fPIE", "-mrelax", "-ftls-model=local-exec"][..],
            &["-static"][..],
        ),
    ] {
        let dir = scratch(&format!("relax-{variant}"));
        // A call to an undefined weak function goes to address 0, which a
        // `bl` reaches from lld's image base (0x20000) but not from GNU
        // ld's and qld's (0x120000000): leave it out.
        let mut flags = flags.to_vec();
        flags.push("-DNO_WEAK");
        compile(&tools, &dir, "main", STATIC_MAIN, &flags);
        compile(&tools, &dir, "other", STATIC_OTHER, &flags);
        let mut args = link.to_vec();
        args.extend_from_slice(&["main.o", "other.o"]);
        link_both(&tools, &dir, "out", &args, &[]);
        assert_same_code(&dir, "out", false);
        assert_same_sizes(&dir, "out", &[".text"]);
    }
}

/// The sizes of `sections` in both outputs, which linker relaxation decides.
fn assert_same_sizes(dir: &Path, name: &str, sections: &[&str]) {
    let theirs = Elf::read(&dir.join(format!("{name}.lld")));
    let ours = Elf::read(&dir.join(format!("{name}.qld")));
    for section in sections {
        let (Some(a), Some(b)) = (theirs.section(section), ours.section(section)) else {
            continue;
        };
        assert_eq!(a.size, b.size, "{name}: {section} size");
    }
}

/// `R_LARCH_ALIGN`: the padding an alignment directive reserves is trimmed
/// to what the final address needs, and dropped altogether when reaching
/// the boundary would cost more than the relocation's maximum.
#[test]
fn alignment_padding_is_trimmed_like_lld() {
    let tools = require!();
    if !common::oracle::lld_at_least(&tools.lld, 21, "alignment_padding_is_trimmed_like_lld") {
        return;
    }
    let dir = scratch("align");
    compile(&tools, &dir, "align", ALIGN_ASM, &["-mrelax"]);
    link_both(
        &tools,
        &dir,
        "out",
        &["-static", "-e", "_start", "align.o"],
        &[],
    );
    assert_same_code(&dir, "out", false);
    assert_same_sizes(&dir, "out", &[".text"]);
    // The aligned labels really are on their boundaries.
    let ours = Elf::read(&dir.join("out.qld"));
    for (name, align) in [("aligned16", 16u64), ("aligned32", 32)] {
        let symbol = ours
            .symbols
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no {name}"));
        assert_eq!(symbol.value % align, 0, "{name} is not {align}-aligned");
    }
}

/// An assembly source whose alignment directives the assembler turns into
/// `R_LARCH_ALIGN`: it only does that when relaxable code comes before
/// them, so each one follows a call that shrinks. The last has a
/// maximum-bytes limit the padding exceeds, so all of it goes.
const ALIGN_ASM: &str = r#"
	.text
	.globl	_start
	.type	_start,@function
_start:
	la.pcrel $a0, data
	la.got	 $a1, data
	pcaddu18i $ra, %call36(far)
	jirl	$ra, $ra, 0
	.p2align 4
aligned16:
	nop
	pcaddu18i $ra, %call36(far)
	jirl	$ra, $ra, 0
	.p2align 5
aligned32:
	nop
	pcaddu18i $ra, %call36(far)
	jirl	$ra, $ra, 0
	.p2align 4, , 4
capped:
	ret
	.size	_start, .-_start

	.globl	far
	.type	far,@function
far:
	ret
	.size	far, .-far

	.data
	.globl	data
data:
	.word	1
"#;

/// A partial link (`-r`) writes the alignment of every input section that
/// carries no relaxation marks of its own as a synthesized `R_LARCH_ALIGN`,
/// as lld does, so a later relaxing link still aligns it.
#[test]
fn relocatable_output_synthesizes_alignment() {
    let tools = require!();
    if !common::oracle::lld_at_least(&tools.lld, 22, "relocatable_output_synthesizes_alignment") {
        return;
    }
    let dir = scratch("relocatable-align");
    compile(&tools, &dir, "align", ALIGN_ASM, &["-mrelax"]);
    compile(&tools, &dir, "wide", WIDE_ASM, &["-mno-relax"]);
    link_both(&tools, &dir, "part.o", &["-r", "align.o", "wide.o"], &[]);
    let theirs = Elf::read(&dir.join("part.o.lld"));
    let ours = Elf::read(&dir.join("part.o.qld"));
    let aligns = |elf: &Elf| -> Vec<(u64, i64)> {
        let mut out: Vec<(u64, i64)> = object_relocations(elf, ".text")
            .into_iter()
            .filter(|r| r.1 == R_LARCH_ALIGN)
            .map(|r| (r.0, r.2))
            .collect();
        out.sort_unstable();
        out
    };
    assert!(!aligns(&ours).is_empty(), "no R_LARCH_ALIGN in -r output");
    assert_eq!(
        aligns(&theirs),
        aligns(&ours),
        "the R_LARCH_ALIGN relocations of -r output differ"
    );
    let offset = |elf: &Elf, name: &str| {
        elf.symbols
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.value)
            .unwrap_or_else(|| panic!("no {name}"))
    };
    assert_eq!(offset(&theirs, "wide"), offset(&ours, "wide"));
    // Linking the partial output puts `wide` back on its boundary.
    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-o", "out.qld", "-static", "-e", "_start", "part.o.qld"],
    );
    let final_elf = Elf::read(&dir.join("out.qld"));
    assert_eq!(
        offset(&final_elf, "wide") % 32,
        0,
        "wide lost its alignment through the partial link"
    );
}

/// An object with no relaxation marks whose section is 32-byte aligned.
const WIDE_ASM: &str = r#"
	.text
	.p2align 5
	.globl	wide
	.type	wide,@function
wide:
	nop
	ret
	.size	wide, .-wide
"#;

/// The extreme code model's general-dynamic sequence reaches the GOT pair
/// through the relocations of an ordinary address, which only the symbol's
/// `STT_TLS` tells apart: qld must not reserve a second entry for it.
#[test]
fn extreme_model_general_dynamic_matches_lld() {
    let tools = require!();
    for (variant, flags) in [
        ("gd", &["-O2", "-fPIC", "-mrelax", "-mcmodel=extreme"][..]),
        (
            "desc",
            &[
                "-O2",
                "-fPIC",
                "-mrelax",
                "-mcmodel=extreme",
                "-mtls-dialect=desc",
            ][..],
        ),
    ] {
        let dir = scratch(&format!("extreme-{variant}"));
        compile(&tools, &dir, "tls", EXTREME_TLS, flags);
        link_both(&tools, &dir, "lib.so", &["-shared", "tls.o"], &[]);
        // The spurious entry this test is about, first: its message names
        // the GOT entry, where a code diff only shows the fallout.
        assert_no_address_entry_for_tls(&dir, "lib.so");
        // lld 22 reserves an unused initial-exec (`TPREL64`) GOT entry per
        // thread-local symbol here — three extra words the code never
        // loads — which lld 23 no longer does; qld matches lld 23. Only
        // lld may have those; anything qld has and lld does not still
        // fails.
        assert_same_dynamic_except(&dir, "lib.so", &["got: TPREL64"]);
        assert_same_code(&dir, "lib.so", false);
    }
}

/// The extreme code model reaches its general-dynamic pair through the GOT
/// relocations of an ordinary address, so a linker that does not look at
/// the symbol reserves a second, address-holding GOT entry for a
/// thread-local variable (`ClassifyContext::tls_symbol`). Such an entry
/// shows up as an address relocation naming a `STT_TLS` dynamic symbol,
/// which nothing else in a correct output produces. Checked on qld's
/// output alone, so no lld version can hide it.
fn assert_no_address_entry_for_tls(dir: &Path, name: &str) {
    let ours = Elf::read(&dir.join(format!("{name}.qld")));
    let tls: Vec<&str> = ours
        .dynsyms
        .iter()
        .filter(|s| s.kind == STT_TLS && !s.name.is_empty())
        .map(|s| s.name.as_str())
        .collect();
    assert!(!tls.is_empty(), "{name}: no thread-local dynamic symbols");
    // R_LARCH_64, R_LARCH_JUMP_SLOT.
    let wrong: Vec<String> = ours
        .relas
        .iter()
        .filter(|r| matches!(r.kind, 2 | 5) && tls.contains(&r.symbol.as_str()))
        .map(|r| format!("{} {}{:+}", reloc_name(r.kind), r.symbol, r.addend))
        .collect();
    assert!(
        wrong.is_empty(),
        "{name}: GOT entries holding the address of a thread-local symbol: {wrong:#?}"
    );
}

const EXTREME_TLS: &str = r#"
__thread int gd_var;
extern __thread int ext_var;
static __thread int ld_var;
int *get_gd(void) { return &gd_var; }
int *get_ext(void) { return &ext_var; }
int *get_ld(void) { return &ld_var; }
int sum(void) { return gd_var + ext_var + ld_var; }
"#;

/// `.eh_frame` and DWARF, whose label differences clang emits as
/// `R_LARCH_ADD*`/`R_LARCH_SUB*` pairs when the code may relax.
#[test]
fn label_differences_are_computed() {
    let tools = require!();
    let dir = scratch("label-differences");
    let flags = [
        "-O2",
        "-g",
        "-fPIE",
        "-mrelax",
        "-funwind-tables",
        "-fasynchronous-unwind-tables",
    ];
    compile(&tools, &dir, "main", STATIC_MAIN, &flags);
    compile(&tools, &dir, "other", STATIC_OTHER, &flags);
    // Without relaxation neither linker moves code, so every difference is
    // the one in the object, and both outputs have the same bytes.
    link_both(
        &tools,
        &dir,
        "out",
        &["-static", "main.o", "other.o"],
        &["--no-relax"],
    );
    let theirs = Elf::read(&dir.join("out.lld"));
    let ours = Elf::read(&dir.join("out.qld"));
    // `.eh_frame`: the call frame programs (after each record's length,
    // CIE pointer and PC range) must match.
    let frames = |elf: &Elf| -> Vec<Vec<u8>> {
        let section = elf.section(".eh_frame").expect(".eh_frame");
        let data = &elf.data[section.offset as usize..(section.offset + section.size) as usize];
        let mut out = Vec::new();
        let mut at = 0usize;
        while at + 8 <= data.len() {
            let length = u32_at(data, at) as usize;
            if length == 0 {
                break;
            }
            let id = u32_at(data, at + 4);
            let body = &data[at + 8..at + 4 + length];
            // An FDE's program starts after its PC begin, range and
            // augmentation length (pcrel sdata4 in both linkers' output).
            out.push(if id == 0 {
                body.to_vec()
            } else {
                body[9..].to_vec()
            });
            at += 4 + length;
        }
        out
    };
    assert_eq!(frames(&theirs), frames(&ours), ".eh_frame programs differ");
    // `.debug_line` and `.debug_info` only hold offsets within the objects
    // (and addresses, which differ): the sizes must match, and so must
    // `.debug_line`, whose addresses are all in `DW_LNE_set_address`
    // operands that both linkers write.
    for name in [".debug_line", ".debug_info", ".debug_frame"] {
        let (Some(a), Some(b)) = (theirs.section(name), ours.section(name)) else {
            continue;
        };
        assert_eq!(a.size, b.size, "{name} size");
    }
}

/// An IFUNC in a static executable: a stub that jumps through a GOT slot
/// the startup code fills from an `R_LARCH_IRELATIVE`.
#[test]
fn static_ifunc_matches_lld() {
    let tools = require!();
    let dir = scratch("ifunc");
    let source = r#"
int pick = 1;
static int first(void) { return 42; }
static int second(void) { return 43; }
static void *resolver(void) {
    return *(volatile int *)&pick ? (void *)first : (void *)second;
}
int chosen(void) __attribute__((ifunc("resolver")));
int (*volatile pointer)(void) = chosen;
void _start(void) {
    int r = chosen() + pointer();
    for (;;) { __asm__ volatile("" :: "r"(r)); }
}
"#;
    compile(
        &tools,
        &dir,
        "ifunc",
        source,
        &["-O2", "-fPIE", "-mno-relax"],
    );
    link_both(
        &tools,
        &dir,
        "out",
        &["-static", "ifunc.o"],
        &["--no-relax"],
    );
    assert_same_code(&dir, "out", false);
    let elf = Elf::read(&dir.join("out.qld"));
    assert!(elf.section(".iplt").is_some());
    let rela = elf.section(".rela.dyn").unwrap();
    assert_eq!(rela.flags, SHF_ALLOC);
    assert_eq!(rela.link, 0);
    let dynamic = |name: &str| dynamic_relocations(&Elf::read(&dir.join(name)));
    assert_eq!(dynamic("out.lld"), dynamic("out.qld"));
    assert!(
        dynamic("out.qld")
            .iter()
            .any(|r| r.contains("IRELATIVE &resolver")),
        "{:#?}",
        dynamic("out.qld")
    );
}

/// `-r` keeps the machine, the ABI flags and every relocation, including
/// `R_LARCH_RELAX` and `R_LARCH_ALIGN`: lld links qld's relocatable output
/// as it links its own.
#[test]
fn relocatable_output_links_like_lld() {
    let tools = require!();
    for (variant, flags, final_link) in [
        (
            "norelax",
            &["-O2", "-fPIE", "-mno-relax"][..],
            &["--no-relax"][..],
        ),
        (
            "relax",
            &["-O2", "-fPIE", "-mrelax", "-DNO_WEAK"][..],
            &[][..],
        ),
    ] {
        let dir = scratch(&format!("relocatable-{variant}"));
        compile(&tools, &dir, "main", STATIC_MAIN, flags);
        compile(&tools, &dir, "other", STATIC_OTHER, flags);
        run_ok(
            &dir,
            &tools.lld,
            &["-r", "main.o", "other.o", "-o", "lld.o"],
        );
        let output = qld(&dir, &["-r", "main.o", "other.o", "-o", "qld.o"]);
        assert!(
            output.status.success(),
            "qld -r failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let flags_of = |name: &str| u32_at(&fs::read(dir.join(name)).unwrap(), 48);
        assert_eq!(flags_of("qld.o"), flags_of("main.o"), "{variant}: e_flags");
        for (input, output) in [("lld.o", "out.lld"), ("qld.o", "out.qld")] {
            let mut args = vec!["-static", input, "-o", output];
            args.extend_from_slice(final_link);
            run_ok(&dir, &tools.lld, &args);
        }
        // From lld 22, `-r` pads each input section after the first to
        // its alignment and marks the padding with a synthesized
        // R_LARCH_ALIGN, as qld does; an older lld does not, so the code
        // is compared without the padding.
        assert_same_code(&dir, "out", variant == "relax");
    }
}

/// A `bl` to an undefined weak function (GCC's calls in the normal code
/// model) in a static executable: address 0 is out of its reach from GNU
/// ld's base, so it becomes a branch to itself rather than an error. A
/// `pcaddu18i` + `jirl` still reaches 0.
#[test]
fn branches_to_undefined_weak_symbols_link() {
    let tools = require!();
    let dir = scratch("undefined-weak");
    let source = "
	.text
	.weak	missing_qld
	.globl	_start
	.type	_start, @function
_start:
	bl	missing_qld
	beqz	$a0, missing_qld
	pcaddu18i	$ra, %call36(missing_qld)
	jirl	$ra, $ra, 0
	.size	_start, . - _start
";
    compile(&tools, &dir, "weak", source, &["-mno-relax"]);
    let output = qld(&dir, &["-static", "weak.o", "-o", "out.qld"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let elf = Elf::read(&dir.join("out.qld"));
    let start = elf.symbols.iter().find(|s| s.name == "_start").unwrap();
    let words: Vec<u32> = elf
        .bytes(start.value, 16)
        .unwrap()
        .chunks(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect();
    assert_eq!(words[0], 0x5400_0000, "bl .");
    assert_eq!(words[1], 0x4000_0080, "beqz $a0, .");
    assert_eq!(
        tokens(&elf, start.value + 8, start.value + 16, false),
        ["pcaddu18i r1", "jirl r1, &0x0"]
    );
}

// ---------------------------------------------------------------------------
// Checks of qld's own output, which need no particular lld release.
// ---------------------------------------------------------------------------

/// The instruction word at `address`.
fn insn(elf: &Elf, address: u64) -> u32 {
    elf.bytes(address, 4)
        .filter(|b| b.len() == 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .unwrap_or_else(|| panic!("no instruction at {address:#x}"))
}

/// The `count` instruction words from `address`.
fn insns(elf: &Elf, address: u64, count: u64) -> Vec<u32> {
    (0..count).map(|i| insn(elf, address + 4 * i)).collect()
}

/// The value of symbol `name`.
fn symbol(elf: &Elf, name: &str) -> u64 {
    elf.symbols
        .iter()
        .find(|s| s.name == name)
        .map(|s| s.value)
        .unwrap_or_else(|| panic!("no symbol {name}"))
}

/// The relocations of `.rela<section>` in a relocatable file, as
/// `(offset, type, addend)`.
fn object_relocations(elf: &Elf, section: &str) -> Vec<(u64, u32, i64)> {
    let Some(table) = elf.section(&format!(".rela{section}")) else {
        return Vec::new();
    };
    (0..table.size as usize / 24)
        .map(|i| {
            let at = table.offset as usize + i * 24;
            (
                u64_at(&elf.data, at),
                u64_at(&elf.data, at + 8) as u32,
                u64_at(&elf.data, at + 16) as i64,
            )
        })
        .collect()
}

const R_LARCH_ALIGN: u32 = 102;
/// `jirl $zero, $ra, 0`.
const RET: u32 = 0x4c00_0020;

/// Whether `word` is a `b` or a `bl`.
fn is_b26(word: u32) -> bool {
    matches!(word >> 26, 0x14 | 0x15)
}

/// Where the `b`/`bl` `word` at `at` jumps.
fn b26_target(at: u64, word: u32) -> u64 {
    assert!(is_b26(word), "{word:#010x} at {at:#x} is not a b/bl");
    let offs = ((word >> 10) & 0xffff) | ((word & 0x3ff) << 16);
    at.wrapping_add((sext(offs, 26) << 2) as u64)
}

/// Where the range-extension thunk at `at` jumps, when there is one:
/// `pcaddu18i $t0, hi20; jirl $zero, $t0, lo16`.
fn thunk_target(elf: &Elf, at: u64) -> Option<u64> {
    let word = |at: u64| {
        elf.bytes(at, 4)
            .filter(|b| b.len() == 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let (hi, lo) = (word(at)?, word(at + 4)?);
    if hi & 0xfe00_001f != 0x1e00_000c || lo & 0xfc00_03ff != 0x4c00_0180 {
        return None;
    }
    let hi20 = sext((hi >> 5) & 0xf_ffff, 20);
    let lo16 = sext((lo >> 10) & 0xffff, 16);
    Some(
        at.wrapping_add((hi20 << 18) as u64)
            .wrapping_add((lo16 << 2) as u64),
    )
}

/// A branch of the linked code: where it ends up, and the thunk it goes
/// through to get there.
#[derive(Debug, PartialEq, Eq)]
struct Reached {
    target: u64,
    thunk: Option<u64>,
}

/// Follows the `b`/`bl` at `at`, through a thunk if it goes to one.
fn reach(elf: &Elf, at: u64) -> Reached {
    let direct = b26_target(at, insn(elf, at));
    let distance = direct.wrapping_sub(at) as i64;
    assert!(
        (-(1 << 27)..(1 << 27)).contains(&distance),
        "the branch at {at:#x} does not reach {direct:#x}"
    );
    match thunk_target(elf, direct) {
        Some(target) => Reached {
            target,
            thunk: Some(direct),
        },
        None => Reached {
            target: direct,
            thunk: None,
        },
    }
}

/// Every `b`/`bl` in `[start, end)`, in order.
fn branches(elf: &Elf, start: u64, end: u64) -> Vec<Reached> {
    (start..end)
        .step_by(4)
        .filter(|&at| is_b26(insn(elf, at)))
        .map(|at| reach(elf, at))
        .collect()
}

/// Linker relaxation with shrinking, checked on qld's output alone (the
/// comparison with lld above needs lld 21): the pairs fold, the calls
/// become `bl`, the freed instructions are deleted and every
/// `R_LARCH_ALIGN` is trimmed to what its final address needs.
#[test]
fn relaxation_deletes_what_it_frees() {
    let tools = require!();
    let dir = scratch("shrink");
    compile(&tools, &dir, "align", ALIGN_ASM, &["-mrelax"]);
    let object = Elf::read(&dir.join("align.o"));
    let input_size = object.section(".text").unwrap().size;
    assert_eq!(input_size, 0x6c, "the assembler's worst-case code");

    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-o", "relaxed", "-static", "-e", "_start", "align.o"],
    );
    let elf = Elf::read(&dir.join("relaxed"));
    let text = elf.section(".text").unwrap();
    let start = symbol(&elf, "_start");
    assert_eq!(start % 32, 0, "the section is 32-byte aligned");
    let far = symbol(&elf, "far");
    // pcaddi $a0, data; pcaddi $a1, data; bl far; (align 16) nop; bl far;
    // (align 32) nop; bl far; (capped: 8 bytes needed, 4 allowed) ret; ret.
    let aligned16 = symbol(&elf, "aligned16");
    let aligned32 = symbol(&elf, "aligned32");
    let capped = symbol(&elf, "capped");
    assert_eq!(aligned16 % 16, 0);
    assert_eq!(aligned32 % 32, 0);
    let data = symbol(&elf, "data");
    let pcaddi = |at: u64, register: u32| {
        let word = insn(&elf, at);
        assert_eq!(
            word & 0xfe00_001f,
            0x1800_0000 | register,
            "pcaddi at {at:#x}"
        );
        at.wrapping_add((sext((word >> 5) & 0xf_ffff, 20) << 2) as u64)
    };
    assert_eq!(pcaddi(start, 4), data);
    assert_eq!(pcaddi(start + 4, 5), data, "the GOT load folds too");
    assert_eq!(insn(&elf, start + 8) >> 26, 0x15, "bl");
    assert_eq!(b26_target(start + 8, insn(&elf, start + 8)), far);
    // Between the call and each aligned label there is only padding.
    for at in (start + 12..aligned16).step_by(4) {
        assert_eq!(insn(&elf, at), NOP);
    }
    assert!(aligned16 - (start + 12) < 16);
    assert_eq!(insn(&elf, aligned16), NOP);
    assert_eq!(b26_target(aligned16 + 4, insn(&elf, aligned16 + 4)), far);
    for at in (aligned16 + 8..aligned32).step_by(4) {
        assert_eq!(insn(&elf, at), NOP);
    }
    assert!(aligned32 - (aligned16 + 8) < 32);
    assert_eq!(insn(&elf, aligned32), NOP);
    assert_eq!(b26_target(aligned32 + 4, insn(&elf, aligned32 + 4)), far);
    // The capped alignment would cost 8 bytes with 4 allowed: none stay.
    assert_eq!(capped, aligned32 + 8);
    assert_eq!(insns(&elf, capped, 2), [RET, RET]);
    assert_eq!(far, capped + 4);
    assert_eq!(text.size, far + 4 - start, "nothing is left after `far`");
    assert!(text.size < input_size);
    // Symbol sizes follow the deleted bytes.
    let size = elf
        .symbols
        .iter()
        .find(|s| s.name == "_start")
        .unwrap()
        .size;
    assert_eq!(size, far - start);
    // The GOT entry the folded load no longer reads is gone.
    assert!(elf.section(".got").is_none_or(|got| got.size == 0));

    // `--no-relax` leaves the sequences alone and still trims the padding
    // to the alignment, as lld does.
    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &[
            "-o",
            "kept",
            "-static",
            "-e",
            "_start",
            "--no-relax",
            "align.o",
        ],
    );
    let elf = Elf::read(&dir.join("kept"));
    let start = symbol(&elf, "_start");
    // pcalau12i, addi.d, pcalau12i, ld.d, pcaddu18i, jirl.
    for (index, (mask, opcode)) in [
        (0xfe00_0000u32, 0x1a00_0000u32),
        (0xffc0_0000, 0x02c0_0000),
        (0xfe00_0000, 0x1a00_0000),
        (0xffc0_0000, 0x28c0_0000),
        (0xfe00_0000, 0x1e00_0000),
        (0xfc00_0000, 0x4c00_0000),
    ]
    .into_iter()
    .enumerate()
    {
        let word = insn(&elf, start + 4 * index as u64);
        assert_eq!(word & mask, opcode, "instruction {index}: {word:#010x}");
    }
    let (aligned16, aligned32) = (symbol(&elf, "aligned16"), symbol(&elf, "aligned32"));
    assert_eq!(aligned16 % 16, 0);
    assert_eq!(aligned32 % 32, 0);
    assert!(aligned16 - (start + 24) < 16, "padding beyond the boundary");
    assert!(
        aligned32 - (aligned16 + 12) < 32,
        "padding beyond the boundary"
    );
    let capped = symbol(&elf, "capped");
    // Here the boundary is 4 bytes away, within the limit.
    assert_eq!(capped, aligned32 + 16);
    assert_eq!(insn(&elf, capped - 4), NOP);
}

/// Thread-local sequences and a tail call marked `R_LARCH_RELAX`: each
/// shrinks to one instruction.
const TLS_SHRINK_ASM: &str = r#"
	.text
	.globl	_start
	.type	_start,@function
_start:
	lu12i.w	$a0, %le_hi20_r(tv)
	add.d	$a0, $a0, $tp, %le_add_r(tv)
	addi.d	$a0, $a0, %le_lo12_r(tv)
	la.tls.ie $a1, tv
	la.tls.desc $a0, tv
	pcaddu18i $t8, %call36(far)
	jr	$t8
	.size	_start, .-_start
	.globl	far
	.type	far,@function
far:
	ret
	.size	far, .-far

	.section .tbss,"awT",@nobits
	.globl	tv
	.p2align 3
	.zero	16
tv:
	.dword	0
"#;

/// GNU as marks the `add.d` of a local-exec access as relaxable in code
/// built with `-mno-relax` too, and only that: all three instructions stay.
#[test]
fn a_lone_relaxable_add_of_a_local_exec_access_stays() {
    let tools = require!();
    let dir = scratch("le-add");
    let source = r#"
	.text
	.globl	_start
_start:
	lu12i.w	$a0, %le_hi20_r(tv)
	add.d	$a0, $a0, $tp, %le_add_r(tv)
	.reloc	.-4, R_LARCH_RELAX
	addi.d	$a0, $a0, %le_lo12_r(tv)
	ret
	.section .tbss,"awT",@nobits
	.globl	tv
tv:
	.dword	0
"#;
    // Older assemblers write the mark themselves; then there are two.
    compile(&tools, &dir, "le", source, &["-mno-relax"]);
    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-static", "-o", "exe", "-e", "_start", "le.o"],
    );
    let elf = Elf::read(&dir.join("exe"));
    assert_eq!(
        insns(&elf, symbol(&elf, "_start"), 3),
        [
            0x1400_0004, // lu12i.w $a0, 0
            0x0010_8884, // add.d $a0, $a0, $tp
            0x02c0_0084, // addi.d $a0, $a0, 0
        ]
    );
}

#[test]
fn tls_sequences_and_tail_calls_shrink() {
    let tools = require!();
    let dir = scratch("shrink-tls");
    compile(&tools, &dir, "tls", TLS_SHRINK_ASM, &["-mrelax"]);
    for (output, extra) in [("exe", &["-static"][..]), ("pie", &["-static", "-pie"][..])] {
        let mut args = vec!["-o", output, "-e", "_start", "tls.o"];
        args.extend_from_slice(extra);
        run_ok(&dir, Path::new(env!("CARGO_BIN_EXE_qld")), &args);
        let elf = Elf::read(&dir.join(output));
        let start = symbol(&elf, "_start");
        let far = symbol(&elf, "far");
        assert_eq!(far, start + 16, "{output}: eleven instructions become four");
        assert_eq!(
            insns(&elf, start, 3),
            [
                0x02c0_4044, // addi.d $a0, $tp, 16
                0x0380_4005, // ori $a1, $zero, 16
                0x0380_4004, // ori $a0, $zero, 16
            ],
            "{output}"
        );
        let tail = insn(&elf, start + 12);
        assert_eq!(tail >> 26, 0x14, "{output}: the tail call is a `b`");
        assert_eq!(b26_target(start + 12, tail), far);
        assert_eq!(elf.section(".text").unwrap().size, 20, "{output}");
    }
    // Without relaxation the TLS rewrites still happen, in place.
    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &[
            "-o",
            "kept",
            "-static",
            "-e",
            "_start",
            "--no-relax",
            "tls.o",
        ],
    );
    let elf = Elf::read(&dir.join("kept"));
    assert_eq!(symbol(&elf, "far"), symbol(&elf, "_start") + 44);
}

/// `-r` on qld's output alone (the comparison with lld needs lld 22): the
/// input's own `R_LARCH_ALIGN`s are kept, a section without relaxation
/// marks that follows relaxable code gets its alignment padding and a
/// synthesized `R_LARCH_ALIGN`, and the final link honours all of them.
#[test]
fn relocatable_output_keeps_and_synthesizes_alignment() {
    let tools = require!();
    let dir = scratch("relocatable-align-own");
    compile(&tools, &dir, "align", ALIGN_ASM, &["-mrelax"]);
    compile(&tools, &dir, "wide", WIDE_ASM, &["-mno-relax"]);
    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-r", "-o", "part.o", "align.o", "wide.o"],
    );
    let part = Elf::read(&dir.join("part.o"));
    let aligns: Vec<(u64, i64)> = object_relocations(&part, ".text")
        .into_iter()
        .filter(|r| r.1 == R_LARCH_ALIGN)
        .map(|r| (r.0, r.2))
        .collect();
    // The three of align.o, then the one qld adds before `wide`: 28 bytes
    // of `nop`s, which is the most a 32-byte alignment can need.
    assert_eq!(
        aligns,
        [(0x18, 0xc), (0x30, 0x1c), (0x58, 0x404), (0x6c, 0x1c)]
    );
    let wide = symbol(&part, "wide");
    assert_eq!(wide, 0x6c + 0x1c);
    let text = part.section(".text").unwrap();
    let padding: Vec<u32> = (0x6c..wide)
        .step_by(4)
        .map(|at| u32_at(&part.data, (text.offset + at) as usize))
        .collect();
    assert_eq!(padding, [NOP; 7]);
    // The other order needs nothing: `wide` starts the output section,
    // whose own alignment covers it.
    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-r", "-o", "first.o", "wide.o", "align.o"],
    );
    let first = Elf::read(&dir.join("first.o"));
    assert_eq!(symbol(&first, "wide"), 0);
    assert_eq!(
        object_relocations(&first, ".text")
            .iter()
            .filter(|r| r.1 == R_LARCH_ALIGN)
            .count(),
        3
    );
    // Linking the partial output shrinks align.o's code and puts `wide`
    // back on its boundary, without the padding it no longer needs.
    for (input, output) in [("part.o", "out"), ("first.o", "out.first")] {
        run_ok(
            &dir,
            Path::new(env!("CARGO_BIN_EXE_qld")),
            &["-o", output, "-static", "-e", "_start", input],
        );
        let elf = Elf::read(&dir.join(output));
        let wide = symbol(&elf, "wide");
        assert_eq!(wide % 32, 0, "{output}: wide lost its alignment");
        assert_eq!(insns(&elf, wide, 2), [NOP, RET], "{output}");
        let (aligned16, aligned32) = (symbol(&elf, "aligned16"), symbol(&elf, "aligned32"));
        assert_eq!((aligned16 % 16, aligned32 % 32), (0, 0), "{output}");
        // The same code as a direct link of the two objects.
        assert_eq!(
            symbol(&elf, "far") - symbol(&elf, "_start"),
            0x2c,
            "{output}"
        );
    }
    let elf = Elf::read(&dir.join("out"));
    let (far, wide) = (symbol(&elf, "far"), symbol(&elf, "wide"));
    assert!(wide - (far + 4) < 32, "padding beyond the boundary");
}

// ---------------------------------------------------------------------------
// Range-extension thunks.
// ---------------------------------------------------------------------------

/// Assembles `<name>.o`, which defines the absolute symbol `symbol`.
fn absolute(tools: &Tools, dir: &Path, name: &str, symbol: &str, value: u64) {
    let source = format!("\t.globl\t{symbol}\n\t.set\t{symbol}, {value:#x}\n");
    compile(tools, dir, name, &source, &[]);
}

/// `bl`s and a `b` to absolute symbols 256 MiB above the image, which no
/// `R_LARCH_B26` reaches, beside a call that needs no help. The code
/// before them relaxes, so the branches move. The assembler resolves the
/// symbol it sees defined (the relocations name no symbol and carry the
/// address); the other one is defined by another object.
const FAR_CALLS: &str = r#"
	.text
	.globl	_start
	.type	_start,@function
_start:
	la.pcrel $a0, near_qld
	bl	far_function_qld
	bl	far_function_qld
	b	far_tail_qld
	bl	near_qld
	ret
	.size	_start, .-_start
	.globl	near_qld
	.type	near_qld,@function
near_qld:
	ret
	.size	near_qld, .-near_qld

	.globl	far_function_qld
	.set	far_function_qld, 0x130000000
"#;

/// Under the default layout, a `b`/`bl` out of reach goes through a thunk
/// at the end of its output section, one per destination. lld (through
/// 23) and GNU ld have no LoongArch thunks and report the relocation as
/// out of range; mold links it the same way.
#[test]
fn out_of_range_branches_get_thunks() {
    let tools = require!();
    for (variant, flag, skipped) in [("relax", "-mrelax", 1u64), ("norelax", "-mno-relax", 2)] {
        let dir = scratch(&format!("thunks-{variant}"));
        compile(&tools, &dir, "far", FAR_CALLS, &[flag]);
        absolute(&tools, &dir, "tail", "far_tail_qld", 0x1_3000_0004);
        let output = qld(
            &dir,
            &["-o", "out", "-static", "-e", "_start", "far.o", "tail.o"],
        );
        assert!(
            output.status.success(),
            "{variant}: qld failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let elf = Elf::read(&dir.join("out"));
        let start = symbol(&elf, "_start");
        let near = symbol(&elf, "near_qld");
        // `la.pcrel` is one instruction when relaxed, two otherwise.
        let first = start + 4 * skipped;
        assert_eq!(near, first + 20, "{variant}");
        let found = branches(&elf, start, near);
        let targets: Vec<u64> = found.iter().map(|b| b.target).collect();
        assert_eq!(
            targets,
            [0x1_3000_0000, 0x1_3000_0000, 0x1_3000_0004, near],
            "{variant}"
        );
        // Two calls to one destination share a thunk; the near call has
        // none.
        let thunk = found[0].thunk.expect("a thunk");
        assert_eq!(found[1].thunk, Some(thunk), "{variant}");
        let tail = found[2].thunk.expect("a thunk");
        assert_eq!(found[3].thunk, None, "{variant}");
        // The pool follows the section's code: two thunks of two
        // instructions.
        let text = elf.section(".text").unwrap();
        assert_eq!(thunk, near + 4, "{variant}");
        assert_eq!(tail, thunk + 8, "{variant}");
        assert_eq!(text.addr + text.size, tail + 8, "{variant}");
        // The link register is the caller's: the first two are still
        // `bl`, the third a `b`.
        assert_eq!(insn(&elf, first) >> 26, 0x15);
        assert_eq!(insn(&elf, first + 8) >> 26, 0x14);

        // What the reference linker makes of it.
        let lld = run(
            &dir,
            &tools.lld,
            &[
                "-o", "out.lld", "-static", "-e", "_start", "far.o", "tail.o",
            ],
        );
        if !lld.status.success() {
            let stderr = String::from_utf8_lossy(&lld.stderr);
            assert!(
                stderr.contains("R_LARCH_B26 out of range"),
                "lld failed for another reason:\n{stderr}"
            );
        }
    }
}

/// A thunk reaches ±128 GiB. A branch to something farther, or to an
/// address that is not a multiple of four, gets none and is reported as
/// any relocation out of range is.
#[test]
fn branches_no_thunk_can_serve_are_errors() {
    let tools = require!();
    let dir = scratch("thunks-too-far");
    let source = "
	.text
	.globl	_start
_start:
	bl	target_qld
	ret
";
    compile(&tools, &dir, "far", source, &["-mno-relax"]);
    for target in [0x2000_0000_0000u64, 0x1_3000_0002] {
        absolute(&tools, &dir, "abs", "target_qld", target);
        let output = qld(
            &dir,
            &["-o", "out", "-static", "-e", "_start", "far.o", "abs.o"],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{target:#x}: the link succeeded");
        assert!(
            stderr.contains("relocation R_LARCH_B26 out of range")
                && stderr.contains("references 'target_qld'"),
            "{target:#x}:\n{stderr}"
        );
    }
}

/// Code in two output sections 256 MiB apart that call each other, with
/// code that relaxes before the branches and before their targets.
const SCRIPT_CALLS: &str = r#"
	.text
	.globl	_start
	.type	_start,@function
_start:
	la.pcrel $a0, data_qld
	pcaddu18i $ra, %call36(near_qld)
	jirl	$ra, $ra, 0
	bl	far_qld
	b	far_tail_qld
	.p2align 4
	.globl	aligned_qld
aligned_qld:
	bl	far_qld
	ret
	.size	_start, .-_start
	.globl	near_qld
	.type	near_qld,@function
near_qld:
	ret
	.size	near_qld, .-near_qld

	.section .text.far,"ax",@progbits
	.globl	far_qld
	.type	far_qld,@function
far_qld:
	la.pcrel $a0, far_qld
	bl	aligned_qld
	bl	near_qld
	.globl	far_tail_qld
far_tail_qld:
	b	_start
	bl	far_qld
	ret
	.size	far_qld, .-far_qld

	.data
	.globl	data_qld
data_qld:
	.word	1
"#;

const SCRIPT_CALLS_LD: &str = "SECTIONS {
  . = 0x10000;
  .text : { *(.text) _etext_qld = .; }
  .data : { *(.data) }
  . = 0x10010000;
  .far : { *(.text.far) _efar_qld = .; }
  _text_size_qld = SIZEOF(.text);
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame) }
}
";

/// The same under a linker script: every pool is part of its output
/// section, so a symbol assigned after it and `SIZEOF` see it, and each
/// branch reaches the symbol it names wherever relaxation moved it.
#[test]
fn thunks_under_a_linker_script() {
    let tools = require!();
    for (variant, flag, extra) in [
        ("relax", "-mrelax", &[][..]),
        ("norelax", "-mno-relax", &[][..]),
        ("kept", "-mrelax", &["--no-relax"][..]),
    ] {
        let dir = scratch(&format!("script-thunks-{variant}"));
        compile(&tools, &dir, "calls", SCRIPT_CALLS, &[flag]);
        fs::write(dir.join("calls.ld"), SCRIPT_CALLS_LD).unwrap();
        let mut args = vec!["-o", "out", "-T", "calls.ld", "-e", "_start", "calls.o"];
        args.extend_from_slice(extra);
        let output = qld(&dir, &args);
        assert!(
            output.status.success(),
            "{variant}: qld failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let elf = Elf::read(&dir.join("out"));
        let address = |name: &str| symbol(&elf, name);
        let (text, far) = (elf.section(".text").unwrap(), elf.section(".far").unwrap());
        assert_eq!((text.addr, far.addr), (0x10000, 0x1001_0000), "{variant}");
        let name = |reached: &Reached| -> String {
            let symbol = [
                "_start",
                "aligned_qld",
                "near_qld",
                "far_qld",
                "far_tail_qld",
            ]
            .into_iter()
            .find(|name| address(name) == reached.target)
            .unwrap_or("?");
            let how = if reached.thunk.is_some() {
                "thunk"
            } else {
                "direct"
            };
            format!("{symbol} {how}")
        };
        let names = |start: u64, end: u64| -> Vec<String> {
            branches(&elf, start, end).iter().map(name).collect()
        };
        // The relaxed call to `near_qld` is a `bl` itself.
        let relaxed = variant == "relax";
        let mut expected = vec!["far_qld thunk", "far_tail_qld thunk", "far_qld thunk"];
        if relaxed {
            expected.insert(0, "near_qld direct");
        }
        assert_eq!(
            names(address("_start"), address("near_qld")),
            expected,
            "{variant}"
        );
        assert_eq!(
            names(
                address("far_qld"),
                address("far_qld") + if relaxed { 24 } else { 28 }
            ),
            [
                "aligned_qld thunk",
                "near_qld thunk",
                "_start thunk",
                "far_qld direct"
            ],
            "{variant}"
        );
        assert_eq!(address("aligned_qld") % 16, 0, "{variant}");
        // `.text` ends with its pool of two thunks, `.far` with three,
        // and the script's symbols come after them.
        let end = address("near_qld") + 4;
        assert_eq!(
            thunk_target(&elf, end),
            Some(address("far_qld")),
            "{variant}"
        );
        assert_eq!(
            thunk_target(&elf, end + 8),
            Some(address("far_tail_qld")),
            "{variant}"
        );
        assert_eq!(text.size, end + 16 - text.addr, "{variant}");
        assert_eq!(address("_etext_qld"), text.addr + text.size, "{variant}");
        assert_eq!(address("_text_size_qld"), text.size, "{variant}");
        assert_eq!(address("_efar_qld"), far.addr + far.size, "{variant}");
        assert_eq!(far.size, if relaxed { 24 } else { 28 } + 3 * 8, "{variant}");
    }
}

/// Branches to symbols the link defines: `--defsym` with a number and
/// with an expression of another symbol, and script assignments. The code
/// before them relaxes, so the symbol `def_rel_qld` is assigned from moves.
const LINKER_CALLS: &str = r#"
	.text
	.globl	_start
	.type	_start,@function
_start:
	la.pcrel $a0, near_qld
	bl	def_abs_qld
	bl	def_rel_qld
	b	script_abs_qld
	bl	script_alias_qld
	ret
	.size	_start, .-_start
	.globl	near_qld
	.type	near_qld,@function
near_qld:
	ret
	.size	near_qld, .-near_qld
	.section .text.far,"ax",@progbits
	.globl	far_qld
	.type	far_qld,@function
far_qld:
	la.pcrel $a0, near_qld
	ret
	.size	far_qld, .-far_qld
"#;

const LINKER_CALLS_LD: &str = "SECTIONS {
  . = 0x10000;
  .text : { *(.text) }
  . = 0x10010000;
  .far : { *(.text.far) }
  script_abs_qld = 0x20000000;
  script_alias_qld = far_qld;
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame) }
}
";

/// A branch to a symbol the link defines (`--defsym`, a script
/// assignment) gets a thunk when it is out of reach, with or without a
/// script and with or without relaxation: thunk planning evaluates the
/// symbols against the layout it plans for.
#[test]
fn thunks_reach_linker_defined_symbols() {
    let tools = require!();
    for (variant, flag) in [("relax", "-mrelax"), ("norelax", "-mno-relax")] {
        let dir = scratch(&format!("thunks-linker-{variant}"));
        compile(&tools, &dir, "calls", LINKER_CALLS, &[flag]);
        fs::write(dir.join("calls.ld"), LINKER_CALLS_LD).unwrap();
        let defsyms = [
            "--defsym=def_abs_qld=0x30000000",
            "--defsym=def_rel_qld=near_qld+0x10000000",
        ];
        for script in [true, false] {
            let mut args = vec!["-o", "out", "-e", "_start", "calls.o"];
            args.extend_from_slice(&defsyms);
            if script {
                args.extend_from_slice(&["-T", "calls.ld"]);
            } else {
                args.extend_from_slice(&[
                    "--defsym=script_abs_qld=0x20000000",
                    "--defsym=script_alias_qld=def_rel_qld+4",
                ]);
            }
            let output = qld(&dir, &args);
            assert!(
                output.status.success(),
                "{variant} {script}: qld failed:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let elf = Elf::read(&dir.join("out"));
            let (start, near) = (symbol(&elf, "_start"), symbol(&elf, "near_qld"));
            let alias = if script {
                symbol(&elf, "far_qld")
            } else {
                near + 0x1000_0004
            };
            let found = branches(&elf, start, near);
            let targets: Vec<u64> = found.iter().map(|b| b.target).collect();
            assert_eq!(
                targets,
                [0x3000_0000, near + 0x1000_0000, 0x2000_0000, alias],
                "{variant} {script}"
            );
            assert!(
                found.iter().all(|b| b.thunk.is_some()),
                "{variant} {script}"
            );
            assert_eq!(symbol(&elf, "def_rel_qld"), near + 0x1000_0000);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

/// A call through the PLT from code the PLT is out of reach of: the thunk
/// goes to the PLT entry.
#[test]
fn thunks_reach_the_plt() {
    let tools = require!();
    let dir = scratch("thunks-plt");
    let source = r#"
	.text
	.globl	near_qld
	.type	near_qld,@function
near_qld:
	bl	imported_qld
	ret
	.section .text.far,"ax",@progbits
	.globl	far_qld
	.type	far_qld,@function
far_qld:
	bl	imported_qld
	ret
"#;
    compile(&tools, &dir, "plt", source, &["-mno-relax"]);
    fs::write(
        dir.join("plt.ld"),
        "SECTIONS {
  . = 0x10000;
  .hash : { *(.hash) } .gnu.hash : { *(.gnu.hash) }
  .dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) }
  .rela.dyn : { *(.rela.dyn) } .rela.plt : { *(.rela.plt) }
  . = ALIGN(0x4000);
  .plt : { *(.plt) }
  .text : { *(.text) }
  . = 0x10010000;
  .far : { *(.text.far) }
  . = ALIGN(0x4000);
  .dynamic : { *(.dynamic) }
  .got : { *(.got) } .got.plt : { *(.got.plt) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame) }
}
",
    )
    .unwrap();
    let output = qld(&dir, &["-o", "out.so", "-shared", "-T", "plt.ld", "plt.o"]);
    assert!(
        output.status.success(),
        "qld failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let elf = Elf::read(&dir.join("out.so"));
    let plt = elf.section(".plt").unwrap();
    let near = reach(&elf, symbol(&elf, "near_qld"));
    let far = reach(&elf, symbol(&elf, "far_qld"));
    // One lazy entry, after the 32-byte header.
    assert_eq!(
        near,
        Reached {
            target: plt.addr + 32,
            thunk: None
        }
    );
    assert_eq!(far.target, plt.addr + 32);
    let thunk = far.thunk.expect("a thunk");
    assert!(elf.section_at(thunk).is_some_and(|s| s.name == ".far"));
}

/// Thunks go between input sections. One longer than the pool spacing
/// gets a pool right before it as well as the one after it, so a branch
/// near either end of 258 MiB of one input section is linked; one in the
/// middle has no pool in reach, and the error says so.
#[test]
fn an_input_section_longer_than_a_branch_reaches() {
    let tools = require!();
    let dir = scratch("thunks-long-section");
    let source = r#"
	.section .text.first,"ax",@progbits
	.globl	first_qld
first_qld:
	ret
	.section .text.long,"ax",@progbits
	.globl	head_qld
head_qld:
	bl	far_function_qld
	ret
	.zero	0x8100000
	.globl	middle_qld
middle_qld:
	.ifdef MIDDLE
	bl	far_function_qld
	.endif
	ret
	.zero	0x8100000
	.globl	_start
_start:
	bl	far_function_qld
	ret
"#;
    absolute(&tools, &dir, "abs", "far_function_qld", 0x2_0000_0000);
    compile(&tools, &dir, "long", source, &["-mno-relax"]);
    let output = qld(
        &dir,
        &["-o", "long", "-static", "-e", "_start", "long.o", "abs.o"],
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let _ = fs::remove_file(dir.join("long.o"));
    assert!(output.status.success(), "qld failed:\n{stderr}");
    let elf = Elf::read(&dir.join("long"));
    let _ = fs::remove_file(dir.join("long"));
    let (head, start) = (symbol(&elf, "head_qld"), symbol(&elf, "_start"));
    let (before, after) = (reach(&elf, head), reach(&elf, start));
    assert_eq!(before.target, 0x2_0000_0000);
    assert_eq!(after.target, 0x2_0000_0000);
    let (before, after) = (before.thunk.unwrap(), after.thunk.unwrap());
    assert!(
        before < head && head - before <= 8,
        "{before:#x} is not right before {head:#x}"
    );
    assert!(
        after > start && after - start <= 8,
        "{after:#x} is not right after {start:#x}"
    );
    drop(elf);

    compile(
        &tools,
        &dir,
        "middle",
        source,
        &["-mno-relax", "-Wa,--defsym,MIDDLE=1"],
    );
    let output = qld(
        &dir,
        &[
            "-o", "middle", "-static", "-e", "_start", "middle.o", "abs.o",
        ],
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let _ = fs::remove_file(dir.join("middle.o"));
    let _ = fs::remove_file(dir.join("middle"));
    assert!(!output.status.success(), "the link succeeded");
    assert_eq!(
        stderr.matches("out of range").count(),
        1,
        "only the branch in the middle is out of reach:\n{stderr}"
    );
    for expected in [
        "relocation R_LARCH_B26 out of range",
        "thunks go between input sections",
        "references 'far_function_qld'",
        "(.text.long+0x8100008)",
    ] {
        assert!(stderr.contains(expected), "no `{expected}` in:\n{stderr}");
    }
}
