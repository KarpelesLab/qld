//! 32-bit Arm ELF tests (workstream W46).
//!
//! Every test links the same objects with qld and with lld and compares
//! what the two produced *symbolically*: every address an instruction
//! computes — a branch, a literal pool word added to the PC, a `movw`/
//! `movt` pair, a GOT load, a thread-pointer offset — is printed as
//! `symbol+offset`, so the comparison holds wherever each linker placed
//! things. A branch through a range-extension or interworking thunk is
//! resolved to what the thunk branches to, and a branch to a PLT entry to
//! the symbol its `.rel.plt` entry names, so the two linkers' different
//! thunk and PLT placement does not matter.
//!
//! The exception index, dynamic relocations and tags, symbol sizes and
//! `.ARM.attributes` are compared the same way.
//!
//! The objects come from `clang --target=armv7a-linux-gnueabihf`, in both
//! A32 and Thumb, and are freestanding: nothing here needs an Arm sysroot
//! or can run the output (the `arm-*` fixtures do, under qemu, in CI).
//!
//! The tests that compare with lld run three times: little-endian, and
//! big-endian (`armeb`) both as BE32, where code and data are big-endian,
//! and as BE8 (`--be8`), where the code is little-endian again
//! ([`ByteOrder`]).
//!
//! Tools: `clang` with the Arm target, `ld.lld`, `llvm-objdump`,
//! `llvm-readelf`, from `PATH` or from `QLD_ARM_CC`, `QLD_LLD`,
//! `QLD_LLVM_OBJDUMP`. A test prints `SKIPPED:` and passes when one is
//! missing, unless `QLD_REQUIRE_ARM_TOOLS=1`.

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

fn in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn tool(env: &str, name: &str) -> Option<PathBuf> {
    match std::env::var_os(env) {
        Some(path) if !path.is_empty() => Some(PathBuf::from(path)),
        _ => in_path(name),
    }
}

/// The tools the tests need.
struct Tools {
    cc: PathBuf,
    lld: PathBuf,
    objdump: PathBuf,
    readelf: PathBuf,
}

fn probe() -> Result<Tools, String> {
    let cc = tool("QLD_ARM_CC", "clang").ok_or("no clang")?;
    let lld = tool("QLD_LLD", "ld.lld").ok_or("no ld.lld")?;
    let objdump = tool("QLD_LLVM_OBJDUMP", "llvm-objdump").ok_or("no llvm-objdump")?;
    let readelf = tool("QLD_LLVM_READELF", "llvm-readelf").ok_or("no llvm-readelf")?;
    let version = Command::new(&objdump)
        .arg("--version")
        .output()
        .map_err(|e| e.to_string())?;
    if !String::from_utf8_lossy(&version.stdout).contains("arm") {
        return Err(format!("{} has no Arm target", objdump.display()));
    }
    let targets = Command::new(&cc)
        .arg("--print-targets")
        .output()
        .map_err(|e| e.to_string())?;
    if !String::from_utf8_lossy(&targets.stdout).contains("arm") {
        return Err(format!("{} has no Arm target", cc.display()));
    }
    Ok(Tools {
        cc,
        lld,
        objdump,
        readelf,
    })
}

fn tools() -> Option<&'static Tools> {
    static TOOLS: OnceLock<Result<Tools, String>> = OnceLock::new();
    match TOOLS.get_or_init(probe) {
        Ok(tools) => Some(tools),
        Err(why) => {
            let required = std::env::var_os("QLD_REQUIRE_ARM_TOOLS")
                .is_some_and(|v| !v.is_empty() && v != "0");
            assert!(!required, "QLD_REQUIRE_ARM_TOOLS is set but {why}");
            println!("SKIPPED: {why}");
            None
        }
    }
}

macro_rules! require {
    () => {
        match tools() {
            Some(tools) => tools,
            None => return,
        }
    };
}

/// The byte order a test compiles and links for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ByteOrder {
    /// `armelf_linux_eabi`.
    Little,
    /// `armelfb_linux_eabi`: big-endian data and code.
    Be32,
    /// `armelfb_linux_eabi` with `--be8`: big-endian data, little-endian
    /// code.
    Be8,
}

thread_local! {
    /// The byte order of the test running on this thread.
    static BYTE_ORDER: Cell<ByteOrder> = const { Cell::new(ByteOrder::Little) };
}

fn byte_order() -> ByteOrder {
    BYTE_ORDER.with(Cell::get)
}

/// Runs `test` for byte order `order`.
fn with_byte_order(order: ByteOrder, test: fn()) {
    BYTE_ORDER.with(|cell| cell.set(order));
    test();
}

/// Declares the tests that run once per byte order: `name` little-endian,
/// `be32::name` and `be8::name` big-endian.
macro_rules! byte_order_tests {
    ($($name:ident => $body:ident,)*) => {
        $(
            #[test]
            fn $name() {
                $body();
            }
        )*
        mod be32 {
            $(
                #[test]
                fn $name() {
                    super::with_byte_order(super::ByteOrder::Be32, super::$body);
                }
            )*
        }
        mod be8 {
            $(
                #[test]
                fn $name() {
                    super::with_byte_order(super::ByteOrder::Be8, super::$body);
                }
            )*
        }
    };
}

fn scratch(name: &str) -> PathBuf {
    let name = match byte_order() {
        ByteOrder::Little => name.to_string(),
        ByteOrder::Be32 => format!("{name}-be32"),
        ByteOrder::Be8 => format!("{name}-be8"),
    };
    common::scratch::scratch_dir("arm32-tests", &name)
}

/// `target`, an `armv7a-*` triple, for the byte order under test.
fn triple(target: &str) -> String {
    match byte_order() {
        ByteOrder::Little => target.to_string(),
        _ => target.replacen("armv7a-", "armebv7a-", 1),
    }
}

fn run(dir: &Path, program: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", program.display()))
}

fn run_ok(dir: &Path, program: &Path, args: &[&str]) -> String {
    let output = run(dir, program, args);
    assert!(
        output.status.success(),
        "`{} {}` failed:\n{}{}",
        program.display(),
        args.join(" "),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Compiles `source` (C, C++ when `name` ends in `.cpp`, or assembly when
/// it ends in `.s`) for ARMv7-A hard float, plus `extra`, into `object`.
fn compile(tools: &Tools, dir: &Path, name: &str, source: &str, object: &str, extra: &[&str]) {
    fs::write(dir.join(name), source).unwrap();
    let cxx = name.ends_with(".cpp");
    let target = triple("--target=armv7a-linux-gnueabihf");
    let mut args = vec![
        target.as_str(),
        "-O1",
        "-ffreestanding",
        "-fno-stack-protector",
        "-c",
        name,
        "-o",
        object,
    ];
    if cxx {
        args.extend_from_slice(&["-x", "c++", "-fno-rtti", "-nostdinc++"]);
    }
    args.extend_from_slice(extra);
    run_ok(dir, &tools.cc, &args);
}

/// Links with lld and qld into `<name>.lld` and `<name>.qld`, as BE8
/// when that is the byte order under test.
fn link_both(tools: &Tools, dir: &Path, name: &str, args: &[&str]) -> (String, String) {
    let lld = format!("{name}.lld");
    let ours = format!("{name}.qld");
    let be8: &[&str] = if byte_order() == ByteOrder::Be8 {
        &["--be8"]
    } else {
        &[]
    };
    let mut lld_args: Vec<&str> = vec!["--threads=2"];
    lld_args.extend_from_slice(be8);
    lld_args.extend_from_slice(args);
    lld_args.extend_from_slice(&["-o", &lld]);
    run_ok(dir, &tools.lld, &lld_args);
    let mut our_args: Vec<&str> = vec!["--threads=2"];
    our_args.extend_from_slice(be8);
    our_args.extend_from_slice(args);
    our_args.extend_from_slice(&["-o", &ours]);
    run_ok(dir, Path::new(env!("CARGO_BIN_EXE_qld")), &our_args);
    (lld, ours)
}

fn hex(text: &str) -> Option<u64> {
    u64::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok()
}

/// An immediate as `llvm-objdump` prints it: `#0x1f`, `#-0x8` or `#12`.
fn imm(text: &str) -> Option<i64> {
    let text = text.trim().trim_start_matches('#');
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let value = match digits.strip_prefix("0x") {
        Some(h) => i64::from_str_radix(h, 16).ok()?,
        None => digits.parse().ok()?,
    };
    Some(if negative { -value } else { value })
}

/// `e_flags`: little-endian code in a big-endian file.
const EF_ARM_BE8: u32 = 0x0080_0000;

struct Section {
    name: String,
    addr: u64,
    offset: u64,
    size: u64,
    nobits: bool,
}

/// What the symbolizer knows about one output.
struct Image {
    data: Vec<u8>,
    /// The file is big-endian (`EI_DATA`), so its data words are.
    big: bool,
    /// Its code is big-endian too: a big-endian file that is not BE8
    /// (`EF_ARM_BE8`).
    big_code: bool,
    sections: Vec<Section>,
    tls: bool,
    /// Defined symbols as `(value, size, name)`, without the Thumb bit.
    symbols: Vec<(u64, u64, String)>,
    /// The addresses of Thumb functions (their symbols' bit 0).
    thumb: std::collections::BTreeSet<u64>,
    tls_symbols: Vec<(u64, u64, String)>,
    /// PLT entry address to the symbol its slot is bound to.
    plt: BTreeMap<u64, String>,
    /// Addresses that hold a thunk: what lld names and what qld leaves
    /// outside any function symbol.
    thunks: std::collections::BTreeSet<u64>,
    /// Dynamic relocation place to `type symbol`.
    dynrel: BTreeMap<u64, String>,
}

/// Dynamic relocations as `(place, type, rest)`.
fn dyn_relocs(tools: &Tools, dir: &Path, file: &str) -> Vec<(u64, String, String)> {
    let mut out = Vec::new();
    let mut dynamic = false;
    for line in run_ok(dir, &tools.readelf, &["-rW", file]).lines() {
        if line.starts_with("Relocation section") {
            dynamic = line.contains("'.rel.dyn'") || line.contains("'.rel.plt'");
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [place, _, kind, rest @ ..] = fields.as_slice() else {
            continue;
        };
        if !dynamic || place.len() != 8 || !kind.starts_with("R_ARM_") {
            continue;
        }
        let Some(place) = hex(place) else { continue };
        // Drop the symbol's value, which the two linkers place differently.
        let rest: Vec<&str> = match rest.first() {
            Some(value) if value.len() == 8 && rest.len() > 1 => rest.get(1..).unwrap().to_vec(),
            _ => rest.to_vec(),
        };
        out.push((place, (*kind).to_string(), rest.join(" ")));
    }
    out
}

impl Image {
    fn load(tools: &Tools, dir: &Path, file: &str) -> Self {
        let data = fs::read(dir.join(file)).unwrap();
        let mut sections = Vec::new();
        for line in run_ok(dir, &tools.readelf, &["-SW", file]).lines() {
            let Some((_, rest)) = line.split_once(']') else {
                continue;
            };
            let fields: Vec<&str> = rest.split_whitespace().collect();
            let [name, kind, addr, offset, size, ..] = fields.as_slice() else {
                continue;
            };
            let (Some(addr), Some(offset), Some(size)) = (hex(addr), hex(offset), hex(size)) else {
                continue;
            };
            sections.push(Section {
                name: (*name).to_string(),
                addr,
                offset,
                size,
                nobits: *kind == "NOBITS",
            });
        }
        let tls = run_ok(dir, &tools.readelf, &["-lW", file])
            .lines()
            .any(|l| l.trim_start().starts_with("TLS "));
        let mut symbols = Vec::new();
        let mut tls_symbols = Vec::new();
        let mut thumb = std::collections::BTreeSet::new();
        let mut thunk_addresses = std::collections::BTreeSet::new();
        for line in run_ok(dir, &tools.readelf, &["-sW", file]).lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [index, value, size, kind, _, _, ndx, name, ..] = fields.as_slice() else {
                continue;
            };
            if !index.ends_with(':') || index.trim_end_matches(':').parse::<u32>().is_err() {
                continue;
            }
            if *ndx == "UND"
                || *kind == "SECTION"
                || *kind == "FILE"
                || name.starts_with(".L")
                // Mapping symbols, and lld's names for its thunks.
                || name.starts_with('$')
            {
                continue;
            }
            // lld names its thunks and gives them a size; qld's are
            // nameless code after the last function of the section.
            if name.contains("Thunk") {
                if let Some(value) = hex(value) {
                    thunk_addresses.insert(value & !1);
                }
                continue;
            }
            let (Some(value), Some(size)) = (hex(value), imm(size)) else {
                continue;
            };
            let entry = (value & !1, size as u64, (*name).to_string());
            if *kind == "TLS" {
                tls_symbols.push(entry);
            } else {
                if value & 1 != 0 {
                    thumb.insert(value & !1);
                }
                symbols.push(entry);
            }
        }
        symbols.sort();
        tls_symbols.sort();
        let mut dynrel = BTreeMap::new();
        let mut plt_slots: BTreeMap<u64, String> = BTreeMap::new();
        for (place, kind, rest) in dyn_relocs(tools, dir, file) {
            if kind == "R_ARM_JUMP_SLOT" {
                plt_slots.insert(place, rest.clone());
            }
            let what = if kind.ends_with("RELATIVE") {
                "addend".to_string()
            } else {
                rest
            };
            dynrel.entry(place).or_insert(format!("{kind} {what}"));
        }
        let big = data.get(5) == Some(&2);
        let flags = data
            .get(36..40)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map_or(0, |b| {
                if big {
                    u32::from_be_bytes(b)
                } else {
                    u32::from_le_bytes(b)
                }
            });
        let mut image = Self {
            data,
            big,
            big_code: big && flags & EF_ARM_BE8 == 0,
            sections,
            tls,
            thumb,
            symbols,
            tls_symbols,
            plt: BTreeMap::new(),
            thunks: thunk_addresses,
            dynrel,
        };
        image.plt = image.plt_entries(&plt_slots);
        image
    }

    /// The `.plt` entries, by the symbol of the `.got.plt` slot each one
    /// jumps through. Both linkers write GNU ld's three-instruction entry
    /// (`add ip, pc; add ip, ip; ldr pc, [ip]!`).
    fn plt_entries(&self, slots: &BTreeMap<u64, String>) -> BTreeMap<u64, String> {
        let mut out = BTreeMap::new();
        let Some(plt) = self.sections.iter().find(|s| s.name == ".plt") else {
            return out;
        };
        let mut at = plt.addr;
        while at < plt.addr + plt.size {
            if let Some(slot) = self.plt_slot(at)
                && let Some(name) = slots.get(&slot)
            {
                out.insert(at, name.clone());
            }
            at += 4;
        }
        out
    }

    /// The `.got.plt` slot the PLT entry at `at` jumps through.
    fn plt_slot(&self, at: u64) -> Option<u64> {
        let (a, b, c) = (
            self.code_word(at)?,
            self.code_word(at + 4)?,
            self.code_word(at + 8)?,
        );
        if a & 0xffff_ff00 != 0xe28f_c600
            || b & 0xffff_ff00 != 0xe28c_ca00
            || c & 0xffff_f000 != 0xe5bc_f000
        {
            return None;
        }
        let offset = u64::from(((a & 0xff) << 20) + ((b & 0xff) << 12) + (c & 0xfff));
        Some(at + 8 + offset)
    }

    /// Where the thunk at `at` branches, if there is one there: both
    /// linkers write `movw ip; movt ip; bx ip`, with an `add ip, pc`
    /// before the `bx` in position-independent output, and lld may write
    /// a plain `b` when the destination is in range of the thunk.
    fn thunk_target(&self, at: u64) -> Option<u64> {
        // A thunk lld named, or code outside any function: qld's pools
        // sit after the last function of their output section.
        if !self.thunks.contains(&at) && self.function_at(at).is_some() {
            return None;
        }
        if let Some(word) = self.code_word(at) {
            // A32 `b <label>`.
            if word & 0xff00_0000 == 0xea00_0000 {
                let offset = ((word & 0x00ff_ffff) << 8) as i32 >> 6;
                return Some(at.wrapping_add(8).wrapping_add(offset as u64) & 0xffff_ffff);
            }
        }
        if let (Some(hi), Some(lo)) = (self.half(at), self.half(at + 2)) {
            // Thumb `b.w <label>`.
            if hi & 0xf800 == 0xf000 && lo & 0xd000 == 0x9000 {
                let s = (hi >> 10) & 1;
                let i1 = !((lo >> 13) ^ s) & 1;
                let i2 = !((lo >> 11) ^ s) & 1;
                let value = (s << 24)
                    | (i1 << 23)
                    | (i2 << 22)
                    | ((hi & 0x3ff) << 12)
                    | ((lo & 0x7ff) << 1);
                let offset = ((value << 7) as i32 >> 7) as i64;
                return Some(at.wrapping_add(4).wrapping_add_signed(offset) & 0xffff_ffff | 1);
            }
        }
        self.long_thunk_target(at)
    }

    /// The destination of a `movw`/`movt`/`bx ip` thunk at `at`.
    fn long_thunk_target(&self, at: u64) -> Option<u64> {
        let arm_imm16 = |word: u32| ((word >> 4) & 0xf000) | (word & 0xfff);
        let thumb_imm16 = |hi: u32, lo: u32| {
            ((hi & 0xf) << 12) | ((hi & 0x400) << 1) | ((lo & 0x7000) >> 4) | (lo & 0xff)
        };
        let (a, b) = (self.code_word(at)?, self.code_word(at + 4)?);
        // A32 `movw ip` / `movt ip`.
        if a & 0xfff0_f000 == 0xe300_c000 && b & 0xfff0_f000 == 0xe340_c000 {
            let value = u64::from(arm_imm16(a) | (arm_imm16(b) << 16));
            return match self.code_word(at + 8)? {
                0xe12f_ff1c => Some(value),
                // `add ip, ip, pc` reads the PC as the thunk plus 16.
                0xe08c_c00f if self.code_word(at + 12) == Some(0xe12f_ff1c) => {
                    Some(value.wrapping_add(at + 16) & 0xffff_ffff)
                }
                _ => None,
            };
        }
        // Thumb `movw ip` / `movt ip`, two halfwords each.
        let (h0, h1) = (self.half(at)?, self.half(at + 2)?);
        let (h2, h3) = (self.half(at + 4)?, self.half(at + 6)?);
        if h0 & 0xfbf0 == 0xf240 && h2 & 0xfbf0 == 0xf2c0 && (h1 & 0x0f00) == 0x0c00 {
            let value = u64::from(thumb_imm16(h0, h1) | (thumb_imm16(h2, h3) << 16));
            let (next, after) = (self.half(at + 8)?, self.half(at + 10).unwrap_or(0));
            return match (next, after) {
                (0x4760, _) => Some(value),
                // `add ip, pc` reads the PC as the thunk plus 12.
                (0x44fc, 0x4760) => Some(value.wrapping_add(at + 12) & 0xffff_ffff),
                _ => None,
            };
        }
        None
    }

    fn section_of(&self, address: u64) -> Option<&Section> {
        self.sections
            .iter()
            .rfind(|s| s.addr != 0 && s.addr <= address && address < s.addr + s.size.max(1))
    }

    fn bytes_at(&self, address: u64, len: usize) -> Option<&[u8]> {
        let s = self.section_of(address)?;
        if s.nobits {
            return None;
        }
        let at = (s.offset + address - s.addr) as usize;
        self.data.get(at..at + len)
    }

    /// The data word at `address`.
    fn word(&self, address: u64) -> Option<u32> {
        let bytes = self.bytes_at(address, 4)?.try_into().ok()?;
        Some(if self.big {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    /// The A32 instruction at `address`.
    fn code_word(&self, address: u64) -> Option<u32> {
        let bytes = self.bytes_at(address, 4)?.try_into().ok()?;
        Some(if self.big_code {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    /// The Thumb halfword at `address`.
    fn half(&self, address: u64) -> Option<u32> {
        let bytes = self.bytes_at(address, 2)?.try_into().ok()?;
        Some(u32::from(if self.big_code {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        }))
    }

    /// The name of the code at `address`: a PLT entry, a thunk resolved to
    /// what it branches to, or a symbol.
    fn symbolize_code(&self, address: u64) -> String {
        let address = address & !1;
        if let Some(name) = self.plt.get(&address) {
            return format!("PLT({name})");
        }
        if let Some(target) = self.thunk_target(address)
            && target != address
        {
            return format!("THUNK({})", self.symbolize_code(target));
        }
        self.symbolize(address, false)
    }

    fn symbolize(&self, address: u64, deref: bool) -> String {
        let lowest = self
            .sections
            .iter()
            .filter(|s| s.addr != 0)
            .map(|s| s.addr)
            .min()
            .unwrap_or(0)
            & !0xffff;
        let highest = self
            .sections
            .iter()
            .map(|s| s.addr + s.size)
            .max()
            .unwrap_or(0);
        if address < lowest || address > highest.saturating_add(0x10_0000) {
            return format!("{address:#x}");
        }
        if let Some(name) = self.plt.get(&address) {
            return format!("PLT({name})");
        }
        let section = self.section_of(address);
        if let Some(s) = section
            && (s.name == ".got" || s.name == ".got.plt")
        {
            if let Some(reloc) = self.dynrel.get(&address) {
                return format!("GOT[{reloc}]");
            }
            if deref {
                return match self.word(address) {
                    Some(0) | None => "GOT[0]".to_string(),
                    Some(word) => format!("GOT[{}]", self.symbolize(u64::from(word), false)),
                };
            }
        }
        let best = self
            .symbols
            .iter()
            .filter(|(value, size, _)| {
                *value <= address && (address < value + size || (*size == 0 && address == *value))
            })
            .max_by_key(|(value, size, _)| (*value, *size));
        if let Some((value, _, name)) = best {
            return if address == *value {
                name.clone()
            } else {
                format!("{name}+{:#x}", address - value)
            };
        }
        if let Some(s) = section {
            return format!("{}+{:#x}", s.name, address - s.addr);
        }
        let end = self
            .sections
            .iter()
            .filter(|s| s.addr != 0 && s.addr + s.size <= address)
            .map(|s| (s.addr + s.size, &s.name))
            .max();
        match end {
            Some((end, name)) if end == address => format!("END({name})"),
            Some((end, name)) => format!("END({name})+{:#x}", address - end),
            None => format!("{address:#x}"),
        }
    }

    fn tls_symbolize(&self, offset: i64) -> String {
        // The thread pointer is eight bytes below the block (variant I).
        let offset = offset.wrapping_sub(8) as u64;
        for (value, size, name) in &self.tls_symbols {
            if *value <= offset && offset < value + (*size).max(1) {
                return if offset == *value {
                    format!("TLS({name})")
                } else {
                    format!("TLS({name}+{:#x})", offset - value)
                };
            }
        }
        format!("TLS({offset:#x})")
    }

    /// The function symbol covering `address` and whether it is Thumb
    /// code, for grouping a listing.
    fn function_at(&self, address: u64) -> Option<(&str, bool)> {
        self.symbols
            .iter()
            .filter(|(value, size, _)| *value <= address && address < value + size.max(&1))
            .max_by_key(|(value, ..)| *value)
            .map(|(value, _, name)| (name.as_str(), self.thumb.contains(value)))
    }
}

/// What one register holds while a function is disassembled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    /// A number (a literal pool word, or a `movw`/`movt` pair).
    Number(u64),
    /// An address the code computed.
    Address(u64),
    /// The thread pointer.
    Tp,
}

/// The disassembly of `file` with every computed address symbolized, one
/// block per function, blocks sorted by name.
fn listing(tools: &Tools, dir: &Path, file: &str) -> String {
    let image = Image::load(tools, dir, file);
    let text = run_ok(dir, &tools.objdump, &["-d", "--no-show-raw-insn", file]);
    let mut blocks: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut regs: BTreeMap<String, Value> = BTreeMap::new();
    let mut current = String::new();
    let mut thumb = false;
    for line in text.lines() {
        let Some((pc, insn)) = line.split_once(':') else {
            continue;
        };
        let Some(pc) = hex(pc.trim()) else { continue };
        let Some((function, is_thumb)) = image.function_at(pc) else {
            continue;
        };
        if function != current {
            current = function.to_string();
            thumb = is_thumb;
            regs.clear();
            blocks.entry(current.clone()).or_default();
        }
        // The disassembler's `<symbol>` is dropped, since the two linkers
        // name things differently; the comment after it holds the address
        // of a literal.
        let mut insn = insn.to_string();
        while let (Some(open), Some(close)) = (insn.find('<'), insn.find('>')) {
            if close < open {
                break;
            }
            insn.replace_range(open..=close, "");
        }
        let (insn, comment) = match insn.split_once('@') {
            Some((insn, comment)) => (insn.trim().to_string(), comment.trim().to_string()),
            None => (insn.trim().to_string(), String::new()),
        };
        let (op, args) = insn.split_once(char::is_whitespace).unwrap_or((&insn, ""));
        // Literal pool data, which objdump prints as raw bytes and a
        // `.word`: the instructions that use it are compared instead.
        if op.starts_with('.')
            || op == "unimp"
            || op.is_empty()
            || (op.len() == 2 && hex(op).is_some())
        {
            continue;
        }
        let ops: Vec<String> = args
            .split(',')
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        let literal = comment
            .split_whitespace()
            .next()
            .and_then(hex)
            .filter(|_| comment.starts_with("0x"));
        let text = render(&image, &mut regs, pc, thumb, op, &ops, literal);
        if let Some(block) = blocks.get_mut(&current) {
            block.push(format!("  {text}"));
        }
    }
    blocks
        .into_iter()
        .map(|(name, lines)| format!("{name}:\n{}", lines.join("\n")))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The PC an instruction at `pc` reads: four bytes ahead in Thumb, eight
/// in A32. Thumb instructions are two-byte aligned, A32 four.
fn pc_value(pc: u64, thumb: bool) -> u64 {
    if thumb { pc + 4 } else { pc + 8 }
}

/// Renders one instruction, symbolizing what it computes and tracking what
/// the registers hold.
fn render(
    image: &Image,
    regs: &mut BTreeMap<String, Value>,
    pc: u64,
    thumb: bool,
    op: &str,
    ops: &[String],
    literal: Option<u64>,
) -> String {
    let all = ops.join(" ");
    let base = op.trim_end_matches(".w").trim_end_matches(".n");
    // Branches: the operand is the target address the disassembler
    // resolved.
    if (base.starts_with('b') || base.starts_with("cb"))
        && !base.starts_with("bic")
        && !base.starts_with("bfi")
        && !base.starts_with("bl.")
        && let Some(target) = ops.last().and_then(|o| o.strip_prefix("0x")).and_then(hex)
    {
        if let Some(first) = ops.first() {
            regs.remove(first);
        }
        let rest = ops.get(..ops.len() - 1).unwrap_or_default().join(" ");
        let target = image.symbolize_code(target);
        let op = if target.starts_with("THUNK(") && (op == "bl" || op == "blx") {
            "bl*"
        } else {
            op
        };
        return format!("{op} {rest} {target}");
    }
    // A literal load: the word is the value, and the address it was loaded
    // from is not compared (the pools differ).
    if op.starts_with("ldr") && ops.len() >= 2 && ops[1].starts_with("[pc") {
        let value = literal.and_then(|at| image.word(at));
        match (ops.first(), value) {
            (Some(reg), Some(value)) => {
                regs.insert(reg.clone(), Value::Number(u64::from(value)));
                return format!("{op} {reg} <literal>");
            }
            _ => return format!("{op} {all}"),
        }
    }
    // `mrc p15, #0, rX, c13, c0, #3` reads the thread pointer.
    if op == "mrc"
        && ops.len() >= 3
        && ops[0] == "p15"
        && ops.get(4).map(String::as_str) == Some("c0")
    {
        regs.insert(ops[2].clone(), Value::Tp);
        return format!("{op} {} TP", ops[2]);
    }
    if op.starts_with("movw") && ops.len() == 2 {
        if let Some(value) = imm(&ops[1]) {
            regs.insert(ops[0].clone(), Value::Number(value as u64 & 0xffff));
        }
        return format!("{op} {}", ops[0]);
    }
    if op.starts_with("movt") && ops.len() == 2 {
        let low = match regs.get(&ops[0]) {
            Some(Value::Number(value)) => *value & 0xffff,
            _ => 0,
        };
        let value = (imm(&ops[1]).unwrap_or(0) as u64) << 16 | low;
        regs.insert(ops[0].clone(), Value::Number(value));
        // The pair is one address: print it here.
        return format!("{op} {} {}", ops[0], image.symbolize_code(value));
    }
    // `adr rD, #imm` (both states) addresses the word-aligned PC.
    if op.starts_with("adr") && ops.len() == 2 {
        let value = imm(&ops[1]).unwrap_or(0);
        let address = (pc_value(pc, thumb) & !3).wrapping_add_signed(value) & 0xffff_ffff;
        regs.insert(ops[0].clone(), Value::Address(address));
        return format!("{op} {} {}", ops[0], image.symbolize(address, false));
    }
    // `add rD, pc, rS` (A32) and `add rD, pc` (Thumb) make an address.
    if op.starts_with("add")
        && (ops.get(1).map(String::as_str) == Some("pc")
            || ops.get(2).map(String::as_str) == Some("pc"))
    {
        let source = if ops.get(1).map(String::as_str) == Some("pc") {
            ops.get(2).or(ops.first())
        } else {
            ops.first()
        };
        // `add rD, pc, #imm` is `adr` in another spelling.
        if let Some(operand) = source
            && operand.starts_with('#')
            && let Some(value) = imm(operand)
        {
            let address = pc_value(pc, thumb).wrapping_add_signed(value) & 0xffff_ffff;
            regs.insert(ops[0].clone(), Value::Address(address));
            return format!("{op} {} {}", ops[0], image.symbolize(address, false));
        }
        let value = match source.and_then(|r| regs.get(r)) {
            Some(Value::Number(value)) => Some(*value),
            _ => None,
        };
        return match value {
            Some(value) => {
                let address = pc_value(pc, thumb).wrapping_add(value) & 0xffff_ffff;
                regs.insert(ops[0].clone(), Value::Address(address));
                format!("{op} {} {}", ops[0], image.symbolize(address, false))
            }
            None => {
                regs.remove(&ops[0]);
                format!("{op} {all}")
            }
        };
    }
    // `ldr rD, [pc, rS]`: a GOT entry addressed from the PC.
    if op.starts_with("ldr")
        && ops.len() == 2
        && ops[1].starts_with("[pc,")
        && let Some(register) = ops[1]
            .trim_start_matches("[pc,")
            .trim_end_matches(']')
            .trim()
            .strip_prefix('r')
    {
        let register = format!("r{register}");
        if let Some(Value::Number(value)) = regs.get(&register) {
            let address = pc_value(pc, thumb).wrapping_add(*value) & 0xffff_ffff;
            regs.insert(ops[0].clone(), Value::Address(address));
            return format!("{op} {} {}", ops[0], image.symbolize(address, true));
        }
    }
    // A load or store through a register whose value is known.
    if (op.starts_with("ldr") || op.starts_with("str")) && ops.len() >= 2 {
        let inside = ops[1].trim_start_matches('[').trim_end_matches(']');
        let offset = ops
            .get(2)
            .and_then(|o| imm(o.trim_end_matches(']')))
            .unwrap_or(0);
        match regs.get(inside) {
            Some(Value::Address(address)) => {
                let address = address.wrapping_add(offset as u64);
                let text = format!("{op} {} [{}]", ops[0], image.symbolize(address, true));
                if op.starts_with("ldr") {
                    regs.remove(&ops[0]);
                }
                return text;
            }
            Some(Value::Tp) if image.tls => {
                let text = format!("{op} {} {}", ops[0], image.tls_symbolize(offset));
                if op.starts_with("ldr") {
                    regs.remove(&ops[0]);
                }
                return text;
            }
            _ => {}
        }
        // `ldr rD, [rTp, rOff]`: local-exec and initial-exec accesses.
        if let (Some(Value::Tp), Some(Value::Number(offset))) = (
            regs.get(inside),
            ops.get(2)
                .map(|o| o.trim_end_matches(']'))
                .and_then(|r| regs.get(r)),
        ) {
            let text = format!("{op} {} {}", ops[0], image.tls_symbolize(*offset as i64));
            if op.starts_with("ldr") {
                regs.remove(&ops[0]);
            }
            return text;
        }
    }
    if let Some(first) = ops.first() {
        regs.remove(first);
    }
    format!("{op} {all}")
}

/// The exception index of `file`, as `function: unwind`.
fn exception_index(image: &Image) -> Vec<String> {
    let mut out = Vec::new();
    let Some(exidx) = image.sections.iter().find(|s| s.name == ".ARM.exidx") else {
        return out;
    };
    let mut at = exidx.addr;
    while at + 8 <= exidx.addr + exidx.size {
        let (Some(first), Some(second)) = (image.word(at), image.word(at + 4)) else {
            break;
        };
        let target = at.wrapping_add(prel31(first)) & 0xffff_ffff;
        let what = match second {
            1 => "EXIDX_CANTUNWIND".to_string(),
            word if word & 0x8000_0000 != 0 => format!("inline {word:#010x}"),
            word => {
                let extab = (at + 4).wrapping_add(prel31(word)) & 0xffff_ffff;
                format!("extab {}", image.symbolize(extab, false))
            }
        };
        // The sentinel covers the end of the last executable section,
        // which each linker follows with a different section.
        let sentinel = at + 8 == exidx.addr + exidx.size;
        let covered = if sentinel {
            "END(code)".to_string()
        } else {
            image.symbolize_code(target)
        };
        out.push(format!("exidx {covered}: {what}"));
        at += 8;
    }
    // The entries are in address order; the order of the code itself is
    // the linker's (GNU ld sorts `.text.unlikely` before `.text`, lld
    // keeps the input order), so the comparison is by content.
    assert!(
        out.len() * 8 == (exidx.size as usize),
        "exception index of {} entries in {} bytes",
        out.len(),
        exidx.size
    );
    out.sort();
    out
}

/// A `PREL31` offset, sign-extended.
fn prel31(word: u32) -> u64 {
    let value = word & 0x7fff_ffff;
    if value & 0x4000_0000 != 0 {
        (value | 0x8000_0000) as u64 | 0xffff_ffff_0000_0000
    } else {
        u64::from(value)
    }
}

/// Dynamic relocations and tags, symbol sizes, the exception index and the
/// build attributes of `file`, symbolized.
fn metadata(tools: &Tools, dir: &Path, file: &str) -> String {
    let image = Image::load(tools, dir, file);
    let mut out = Vec::new();
    out.push(format!(
        "byte order: {} data, {} code",
        if image.big { "big" } else { "little" },
        if image.big_code { "big" } else { "little" }
    ));
    let mut relocs: Vec<String> = dyn_relocs(tools, dir, file)
        .into_iter()
        .map(|(place, kind, rest)| {
            let rest = if kind.ends_with("RELATIVE") {
                hex(&rest).map_or(rest, |a| image.symbolize(a, false))
            } else {
                rest
            };
            format!("reloc {kind} at {}: {rest}", image.symbolize(place, false))
        })
        .collect();
    relocs.sort();
    out.extend(relocs);
    let mut tags = Vec::new();
    for line in run_ok(dir, &tools.readelf, &["-dW", file]).lines() {
        let Some((_, rest)) = line.split_once('(') else {
            continue;
        };
        let Some((tag, value)) = rest.split_once(')') else {
            continue;
        };
        if !line.trim_start().starts_with("0x") || tag == "HASH" {
            continue;
        }
        if matches!(tag, "NEEDED" | "SONAME" | "FLAGS" | "FLAGS_1" | "TEXTREL") {
            tags.push(format!("dyn {tag} {}", value.trim()));
        } else {
            tags.push(format!("dyn {tag}"));
        }
    }
    tags.sort();
    out.extend(tags);
    // `_DYNAMIC` and the symbols GNU ld's default script always defines in
    // an executable are in qld's symbol table whether or not anything
    // refers to them; lld defines them only when something does.
    let always_defined = [
        "_DYNAMIC",
        "_edata",
        "__bss_start",
        "_end",
        "__bss_start__",
        "_bss_end__",
        "__bss_end__",
        "__end__",
        "__exidx_start",
        "__exidx_end",
    ];
    let mut sizes: Vec<String> = image
        .symbols
        .iter()
        .filter(|(_, _, name)| !always_defined.contains(&name.as_str()))
        .map(|(_, size, name)| format!("sym {name} size {size}"))
        .collect();
    sizes.sort();
    out.extend(sizes);
    out.extend(exception_index(&image));
    out.join("\n")
}

/// Asserts that `lld` and `ours` agree symbolically.
fn assert_same(tools: &Tools, dir: &Path, lld: &str, ours: &str) {
    for (what, f) in [
        ("code", listing as fn(&Tools, &Path, &str) -> String),
        ("metadata", metadata),
    ] {
        let expected = f(tools, dir, lld);
        let actual = f(tools, dir, ours);
        if expected != actual {
            let diff: Vec<String> = expected
                .lines()
                .zip(actual.lines())
                .filter(|(a, b)| a != b)
                .take(20)
                .map(|(a, b)| format!("  lld: {a}\n  qld: {b}"))
                .collect();
            panic!(
                "{ours}: {what} differs from lld ({} vs {} lines):\n{}",
                expected.lines().count(),
                actual.lines().count(),
                diff.join("\n")
            );
        }
    }
}

/// Their definitions: absolute addresses, one A32 and one Thumb.
const FARDEF_S: &str = r#"
	.globl far_func
	.type far_func, %function
	.set far_func, 0x4000000
	.globl far_thumb
	.type far_thumb, %function
	.set far_thumb, 0x4000011
"#;

const MAIN_C: &str = r#"
extern int arm_func(int);
extern int thumb_func(int);
extern int far_func(int);
extern int far_caller(void);
int data_var = 5;
int bss_var;
static const char *strs[] = {"a", "bb", "ccc"};
int (*fp)(int) = thumb_func;
int dispatch(int x) {
  switch (x) {
    case 0: return arm_func(1);
    case 1: return thumb_func(2);
    case 2: return far_func(3) + far_caller();
    case 3: return data_var;
    case 4: return bss_var;
    default: return (int)(long)strs[1];
  }
}
int tail(int x) { return arm_func(x + 1); }
void _start(void) {
  int r = dispatch(3) + tail(4) + fp(5);
  for (;;) __asm__ volatile("" :: "r"(r));
}
"#;

const ARM_C: &str = r#"
extern int thumb_func(int);
int arm_func(int x) { return thumb_func(x) * 2; }
"#;

const THUMB_C: &str = r#"
extern int arm_func(int);
int thumb_func(int x) { return x > 1 ? arm_func(x - 1) : 1; }
"#;

/// Destinations no `bl` reaches in either state: absolute addresses far
/// from the image, so that a thunk at the end of the output section is
/// near its callers (as in the AArch64 thunk fixture).
const FAR_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl far_caller
	.type far_caller, %function
far_caller:
	bl far_func
	bl far_thumb
	b far_func
	bx lr
	.size far_caller, .-far_caller
	.thumb
	.globl far_thumb_caller
	.thumb_func
	.type far_thumb_caller, %function
far_thumb_caller:
	bl far_thumb
	bl far_func
	b.w far_thumb
	bx lr
	.size far_thumb_caller, .-far_thumb_caller
"#;

/// Branches of every kind, in both states, to both states.
const BRANCHES_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl arm_caller
	.type arm_caller, %function
arm_caller:
	bl arm_target
	bl thumb_target
	bleq arm_target
	b arm_target
	beq thumb_target
	bx lr
	.size arm_caller, .-arm_caller

	.thumb
	.globl thumb_caller
	.thumb_func
	.type thumb_caller, %function
thumb_caller:
	bl thumb_target
	bl arm_target
	b.w thumb_target
	beq.w arm_target
	bne.n thumb_target
	bx lr
	.size thumb_caller, .-thumb_caller

	.arm
	.globl arm_target
	.type arm_target, %function
arm_target:
	bx lr
	.size arm_target, .-arm_target

	.thumb
	.globl thumb_target
	.thumb_func
	.type thumb_target, %function
thumb_target:
	bx lr
	.size thumb_target, .-thumb_target

	.globl _start
	.thumb_func
	.type _start, %function
_start:
	bl arm_caller
	bl thumb_caller
	bx lr
	.size _start, .-_start
"#;

fn interworking_and_thunks_match_lld_in() {
    let tools = require!();
    let dir = scratch("interworking");
    compile(tools, &dir, "main.c", MAIN_C, "main.o", &["-mthumb"]);
    compile(tools, &dir, "arm.c", ARM_C, "arm.o", &["-marm"]);
    compile(tools, &dir, "thumb.c", THUMB_C, "thumb.o", &["-mthumb"]);
    compile(tools, &dir, "far.s", FAR_S, "far.o", &[]);
    compile(tools, &dir, "fardef.s", FARDEF_S, "fardef.o", &[]);
    compile(tools, &dir, "branches.s", BRANCHES_S, "branches.o", &[]);
    for (name, args) in [
        (
            "static",
            &[
                "-static", "-e", "_start", "main.o", "arm.o", "thumb.o", "far.o", "fardef.o",
            ][..],
        ),
        ("branches", &["-static", "-e", "_start", "branches.o"]),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        assert_same(tools, &dir, &lld, &ours);
    }
    // Segments are aligned to the 4 KiB maximum page size GNU ld's Arm
    // backend uses (lld assumes 64 KiB, which pads every segment).
    let headers = run_ok(&dir, &tools.readelf, &["-lW", "static.qld"]);
    let loads: Vec<&str> = headers
        .lines()
        .filter(|line| line.trim_start().starts_with("LOAD "))
        .collect();
    assert!(!loads.is_empty(), "{headers}");
    assert!(
        loads.iter().all(|line| line.trim_end().ends_with("0x1000")),
        "{headers}"
    );
    // The far calls went through thunks (the destinations are absolute
    // addresses, which have no symbol), and the near ones interwork.
    let code = listing(tools, &dir, "static.qld");
    assert!(code.contains("THUNK(0x4000000)"), "{code}");
    assert!(code.contains("THUNK(0x4000010)"), "{code}");
    assert!(code.contains("blx  arm_func"), "{code}");
}

/// A32 and Thumb callers of destinations no branch reaches, plus a call
/// through the PLT.
const MAPPING_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl _start
	.type _start, %function
_start:
	bl far_func
	bl shared_fn(PLT)
	bx lr
	.size _start, .-_start

	.thumb
	.globl thumb_entry
	.thumb_func
	.type thumb_entry, %function
thumb_entry:
	bl far_thumb
	bx lr
	.size thumb_entry, .-thumb_entry
"#;

/// The definition of the function the PLT call goes through.
const SHARED_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl shared_fn
	.type shared_fn, %function
shared_fn:
	bx lr
	.size shared_fn, .-shared_fn
"#;

/// The mapping symbols in `file`, as `(address, name)`, for the section
/// starting at `section`.
fn marks_in(tools: &Tools, dir: &Path, file: &str, section: u64, end: u64) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for line in run_ok(dir, &tools.readelf, &["-sW", file]).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [index, value, _, _, _, _, _, name, ..] = fields.as_slice() else {
            continue;
        };
        if !index.ends_with(':') || !name.starts_with('$') {
            continue;
        }
        let Some(value) = hex(value) else { continue };
        if value >= section && value < end {
            out.push((value, (*name).to_string()));
        }
    }
    out.sort();
    out
}

/// qld marks the code it writes itself, as GNU ld and lld do: `$a` at the
/// PLT header, `$d` at the word it loads the `.got.plt` offset from and
/// `$a` at the first entry — the marks GNU ld 2.42 puts on the same PLT —
/// and, for every thunk, its instruction set at its start with `$d` for
/// the zeros after its instructions.
fn mapping_symbols_mark_linker_generated_code_in() {
    let tools = require!();
    let dir = scratch("mapping-symbols");
    compile(tools, &dir, "mapping.s", MAPPING_S, "mapping.o", &[]);
    compile(tools, &dir, "fardef.s", FARDEF_S, "fardef.o", &[]);
    compile(tools, &dir, "shared.s", SHARED_S, "shared.o", &["-fPIC"]);
    run_ok(
        dir.as_path(),
        &tools.lld,
        &[
            "-shared",
            "-soname",
            "shared.so",
            "shared.o",
            "-o",
            "shared.so",
        ],
    );
    let (_, ours) = link_both(
        tools,
        &dir,
        "mapping",
        &["-e", "_start", "mapping.o", "fardef.o", "shared.so"],
    );
    let sections = run_ok(dir.as_path(), &tools.readelf, &["-SW", &ours]);
    let find = |name: &str| -> (u64, u64) {
        let row = |line: &str| -> Option<(u64, u64)> {
            let fields: Vec<&str> = line.split_once(']')?.1.split_whitespace().collect();
            let [found, _, addr, _, size, ..] = fields.as_slice() else {
                return None;
            };
            if *found != name {
                return None;
            }
            Some((hex(addr)?, hex(size)?))
        };
        let (addr, size) = sections
            .lines()
            .find_map(row)
            .unwrap_or_else(|| panic!("no {name} in\n{sections}"));
        (addr, addr + size)
    };
    // The PLT: the lazy header, the word it reads and the first entry.
    let (plt, plt_end) = find(".plt");
    assert_eq!(
        marks_in(tools, &dir, &ours, plt, plt_end),
        [
            (plt, "$a".to_string()),
            (plt + 16, "$d".to_string()),
            (plt + 20, "$a".to_string()),
        ]
    );
    // The thunk pool, at the end of `.text`: an A32 thunk for the A32
    // caller and a Thumb one for the Thumb caller, 16 bytes each, sorted
    // by key so the A32 one comes first.
    let (_, text_end) = find(".text");
    let pool = text_end - 32;
    assert_eq!(
        marks_in(tools, &dir, &ours, pool, text_end),
        [
            (pool, "$a".to_string()),
            (pool + 12, "$d".to_string()),
            (pool + 16, "$t".to_string()),
            (pool + 26, "$d".to_string()),
        ]
    );
    // The disassembler follows them: the word in the PLT header is data,
    // not an instruction.
    let listing = run_ok(
        dir.as_path(),
        &tools.objdump,
        &["-d", "--section=.plt", &ours],
    );
    assert!(listing.contains(".word"), "{listing}");
}

/// A `.text` larger than a Thumb `bl` reaches, in one-MiB sections so
/// that layout has somewhere to put a pool: every caller in it branches
/// to a destination no branch reaches.
fn big_text(sections: u32) -> String {
    let mut out = String::from("\t.syntax unified\n");
    for index in 0..sections {
        out.push_str(&format!(
            "\t.section .text.f{index:02},\"ax\",%progbits\n\t.thumb\n\
             \t.globl f{index:02}\n\t.thumb_func\n\t.type f{index:02}, %function\n\
             f{index:02}:\n\tbl far_thumb\n\tbx lr\n\t.size f{index:02}, .-f{index:02}\n\
             \t.space 0x100000\n"
        ));
    }
    out
}

/// The address an instruction's `bl` branches to.
fn branch_target(tools: &Tools, dir: &Path, file: &str, at: u64) -> u64 {
    let code = run_ok(
        dir,
        &tools.objdump,
        &[
            "-d",
            &format!("--start-address=0x{at:x}"),
            &format!("--stop-address=0x{:x}", at + 4),
            file,
        ],
    );
    code.lines()
        .filter(|line| line.contains("bl"))
        .find_map(|line| {
            line.split_whitespace()
                .find_map(|word| word.strip_prefix("0x"))
                .and_then(|digits| u64::from_str_radix(digits, 16).ok())
        })
        .unwrap_or_else(|| panic!("no bl at {at:#x} in\n{code}"))
}

/// One pool at the end of an output section only reaches the callers
/// within a branch of it, so layout spreads pools through a larger one.
/// The Thumb `bl` here reaches ±16 MiB and `.text` is 18 MiB, so before
/// this the link failed with "relocation out of range".
fn thunk_pools_are_spread_through_a_large_text_in() {
    let tools = require!();
    let dir = scratch("thunk-pools");
    compile(tools, &dir, "big.s", &big_text(18), "big.o", &[]);
    compile(tools, &dir, "fardef.s", FARDEF_S, "fardef.o", &[]);
    let entry = "\t.syntax unified\n\t.text\n\t.thumb\n\t.globl _start\n\
                 \t.thumb_func\n_start:\n\tbl far_thumb\n\tbx lr\n";
    compile(tools, &dir, "entry.s", entry, "entry.o", &[]);
    let (_, ours) = link_both(
        tools,
        &dir,
        "big",
        &["-static", "-e", "_start", "big.o", "entry.o", "fardef.o"],
    );
    // Every caller reaches a thunk that loads far_thumb (0x4000011) and
    // `bx`es to it, and the callers at the two ends do not share one.
    let symbols = run_ok(dir.as_path(), &tools.readelf, &["-sW", &ours]);
    let value = |name: &str| -> u64 {
        symbols
            .lines()
            .find(|line| line.split_whitespace().last() == Some(name))
            .and_then(|line| hex(line.split_whitespace().nth(1)?))
            .unwrap_or_else(|| panic!("no {name} in\n{symbols}"))
    };
    let mut thunks = Vec::new();
    for name in ["f00", "f09", "f17"] {
        // The symbol carries the Thumb bit.
        let caller = value(name) & !1;
        let thunk = branch_target(tools, &dir, &ours, caller);
        assert!(
            caller.abs_diff(thunk) < (16 << 20),
            "{name} at {caller:#x} branches {thunk:#x}, out of a Thumb bl's reach"
        );
        let code = run_ok(
            dir.as_path(),
            &tools.objdump,
            &[
                "-d",
                &format!("--start-address=0x{thunk:x}"),
                &format!("--stop-address=0x{:x}", thunk + 10),
                &ours,
            ],
        );
        assert!(code.contains("movw") && code.contains("#0x11"), "{code}");
        assert!(code.contains("movt") && code.contains("#0x400"), "{code}");
        thunks.push(thunk);
    }
    assert!(
        thunks.first() != thunks.last(),
        "one pool served all of {thunks:x?}"
    );
}

/// Group relocations, which build an address one instruction at a time,
/// each taking the most significant eight bits of what is left. Only the
/// GNU assembler writes them (`#:pc_g0_nc:` and friends), and lld does not
/// link them, so GNU ld is the oracle.
const GROUP_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl _start
	.type _start, %function
_start:
	add r0, pc, #:pc_g0_nc:(sym_a)
	add r0, r0, #:pc_g1_nc:(sym_a)
	ldr r1, [r0, #:pc_g2:(sym_a)]
	add r2, pc, #:pc_g0_nc:(sym_b)
	add r2, r2, #:pc_g1_nc:(sym_b)
	add r3, r2, #:pc_g2:(sym_b)
	add r4, pc, #:pc_g0_nc:(sym_c)
	ldrh r5, [r4, #:pc_g1:(sym_c)]
	add r6, pc, #:pc_g0:(sym_d)
	ldr r7, [pc, #:pc_g0:(sym_e)]
	ldrh r8, [pc, #:pc_g0:(sym_f)]
	add r9, pc, #:pc_g0_nc:(sym_g)
	add r9, r9, #:pc_g1:(sym_g)
	bx lr
	.size _start, .-_start
"#;

/// The destinations of [`GROUP_S`], chosen so that each sequence splits
/// exactly: `.text` starts at 0x10000 and the value of a group relocation
/// is `S + A - P`, with no PC bias.
const GROUP_DEFS_S: &str = r#"
	.syntax unified
	.globl sym_a
	.set sym_a, 0xabddef
	.globl sym_b
	.set sym_b, 0xabddfb
	.globl sym_c
	.set sym_c, 0x1abe5
	.globl sym_d
	.set sym_d, 0x1ab20
	.globl sym_e
	.set sym_e, 0x10ae0
	.globl sym_f
	.set sym_f, 0x100d3
	.globl sym_g
	.set sym_g, 0x1abf9
"#;

/// The GNU cross assembler and linker, which write and link what clang's
/// assembler cannot: the Linux ones, or the bare-metal ones, which share
/// their Arm backend. `None` when neither is installed.
fn gnu_arm() -> Option<(PathBuf, PathBuf)> {
    let assembler =
        tool("QLD_ARM_GNU_AS", "arm-linux-gnueabihf-as").or_else(|| in_path("arm-none-eabi-as"))?;
    let linker = tool("QLD_ARM_GNU_LD", "arm-linux-gnueabihf-ld.bfd")
        .or_else(|| in_path("arm-none-eabi-ld.bfd"))
        .or_else(|| in_path("arm-none-eabi-ld"))?;
    Some((assembler, linker))
}

/// [`gnu_arm`], or `None` after printing `SKIPPED:` (a failure when
/// `QLD_REQUIRE_ARM_GNU_TOOLS` is set).
fn require_gnu_arm() -> Option<(PathBuf, PathBuf)> {
    let found = gnu_arm();
    if found.is_none() {
        let required = std::env::var_os("QLD_REQUIRE_ARM_GNU_TOOLS")
            .is_some_and(|v| !v.is_empty() && v != "0");
        assert!(
            !required,
            "QLD_REQUIRE_ARM_GNU_TOOLS is set but no GNU Arm tools"
        );
        println!("SKIPPED: no arm-linux-gnueabihf-as or arm-none-eabi-as");
    }
    found
}

/// The bytes of `section` in `file`, as `llvm-readelf -x` prints them.
fn section_bytes(tools: &Tools, dir: &Path, file: &str, section: &str) -> Vec<u8> {
    let dump = run_ok(dir, &tools.readelf, &["-x", section, file]);
    let mut out = Vec::new();
    for line in dump.lines() {
        let Some(rest) = line.trim_start().strip_prefix("0x") else {
            continue;
        };
        for word in rest.split_whitespace().skip(1).take(4) {
            let Some(bytes) = word.as_bytes().chunks(2).map(std::str::from_utf8).try_fold(
                Vec::new(),
                |mut acc, pair| {
                    acc.push(u8::from_str_radix(pair.ok()?, 16).ok()?);
                    Some(acc)
                },
            ) else {
                continue;
            };
            out.extend_from_slice(&bytes);
        }
    }
    out
}

#[test]
fn group_relocations_match_gnu_ld() {
    let tools = require!();
    let Some((assembler, linker)) = require_gnu_arm() else {
        return;
    };
    let dir = scratch("group-relocations");
    for (name, source, object) in [
        ("group.s", GROUP_S, "group.o"),
        ("groupdefs.s", GROUP_DEFS_S, "groupdefs.o"),
    ] {
        fs::write(dir.join(name), source).unwrap();
        run_ok(
            dir.as_path(),
            &assembler,
            &["-mcpu=cortex-a9", "-o", object, name],
        );
    }
    let args = [
        "-e",
        "_start",
        "--section-start=.text=0x10000",
        "group.o",
        "groupdefs.o",
    ];
    let mut gnu_args = args.to_vec();
    gnu_args.extend_from_slice(&["-o", "group.gnu"]);
    run_ok(dir.as_path(), &linker, &gnu_args);
    let mut our_args = vec!["-m", "armelf_linux_eabi", "--threads=2"];
    our_args.extend_from_slice(&args);
    our_args.extend_from_slice(&["-o", "group.qld"]);
    run_ok(
        dir.as_path(),
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &our_args,
    );
    let gnu = section_bytes(tools, &dir, "group.gnu", ".text");
    let ours = section_bytes(tools, &dir, "group.qld", ".text");
    assert!(!gnu.is_empty());
    assert_eq!(
        ours,
        gnu,
        "\nqld {:02x?}\ngnu {:02x?}",
        &ours[..ours.len().min(64)],
        &gnu[..gnu.len().min(64)]
    );
}

/// Links with `linker`, GNU ld or qld, which needs to be told what for: GNU
/// ld's bare-metal build has another emulation.
fn link_arm(dir: &Path, linker: &Path, args: &[&str]) -> Output {
    let mut args = args.to_vec();
    if linker == Path::new(env!("CARGO_BIN_EXE_qld")) {
        args.extend(["-m", "armelf_linux_eabi"]);
    }
    let output = run(dir, linker, &args);
    assert!(output.status.success(), "{output:?}");
    output
}

/// Links `object` with GNU ld and qld, whose `.text` must start with
/// `size` bytes of input. The result is, for each linker, what every
/// instruction a veneer replaced has become: its offset, the branch's
/// condition and the words of the veneer except the branches in it.
fn moved_instructions(
    tools: &Tools,
    dir: &Path,
    linker: &Path,
    (object, size): (&str, usize),
    input: &[u8],
    option: &str,
) -> [Vec<(usize, Vec<u32>)>; 2] {
    let qld = Path::new(env!("CARGO_BIN_EXE_qld"));
    [(linker, "gnu"), (qld, "qld")].map(|(program, out)| {
        link_arm(
            dir,
            program,
            &["-e", "0", "-Ttext=0x10000", option, object, "-o", out],
        );
        let text = section_bytes(tools, dir, out, ".text");
        let word = |at: usize| u32::from_le_bytes(text[at..at + 4].try_into().unwrap());
        (0..size)
            .step_by(4)
            .filter(|&at| text[at..at + 4] != input[at..at + 4])
            .map(|at| {
                let branch = word(at);
                let offset = ((branch << 8) as i32 >> 6) + 8;
                let veneer = at.checked_add_signed(offset as isize).unwrap();
                let back = ((word(veneer + 4) << 8) as i32 >> 6) + 8;
                assert_eq!((veneer + 4).checked_add_signed(back as isize), Some(at + 4));
                (at, vec![branch >> 24, word(veneer)])
            })
            .collect()
    })
}

/// `--vfp11-denorm-fix=` moves the instructions GNU ld moves, in code made
/// of random VFP instructions.
#[test]
fn vfp11_veneers_match_gnu_ld() {
    let tools = require!();
    let Some((assembler, linker)) = require_gnu_arm() else {
        return;
    };
    let dir = scratch("vfp11");
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as u32
    };
    const WORDS: usize = 20000;
    let mut source = String::from(".syntax unified\n.arch armv6\n.arm\n");
    let mut input = Vec::new();
    for _ in 0..WORDS {
        let bits = random();
        // Data processing twice as often as each kind of transfer; the
        // condition is any, and one or two instructions in ten are not VFP.
        let operands = bits & 0xf0ff_f1ff;
        let word = match random() % 10 {
            0..=3 => (operands & !0x10) | 0x0e00_0a00,
            4 => 0x0e00_0a10 | operands,
            // The transfers name no more registers than there are.
            5 => 0x0c40_0a10 | (operands & 0xf01f_f10f),
            6..=7 => 0x0c10_0a00 | (operands & 0xf0ef_710f) | ((bits & 0x200) << 15),
            8 => 0x0c00_0a00 | (operands & 0xf0ef_710f),
            _ => 0xe1a0_0000,
        };
        // GNU ld aborts on this undefined encoding.
        let undefined = word & 0x0fb0_0e00 == 0x0c10_0a00 && word & 0x0fe0_0ed0 != 0x0c40_0a10;
        let word = if undefined { word | 0x0080_0000 } else { word };
        // It takes the operands of an `fsqrt` to be those of the
        // instruction it looked at before.
        let square_root = word & 0x0fbf_0ed0 == 0x0eb1_0ac0;
        let word = if square_root { 0xe1a0_0000 } else { word };
        source.push_str(&format!(".inst {word:#x}\n"));
        input.extend(word.to_le_bytes());
    }
    fs::write(dir.join("random.s"), source).unwrap();
    run_ok(&dir, &assembler, &["-o", "random.o", "random.s"]);
    for option in ["--vfp11-denorm-fix=scalar", "--vfp11-denorm-fix=vector"] {
        let object = ("random.o", input.len());
        let [gnu, ours] = moved_instructions(tools, &dir, &linker, object, &input, option);
        assert!(gnu.len() > 100, "{}", gnu.len());
        let different = gnu.iter().zip(&ours).find(|(a, b)| a != b);
        assert_eq!(different, None, "{option}");
        assert_eq!(gnu.len(), ours.len(), "{option}");
    }
}

/// The multiple loads `--fix-stm32l4xx-629360` moves; the last ones are
/// too short for `default`.
const LOADS: [&str; 18] = [
    "ldmia.w r0, {r1-r9}",
    "ldmia.w r0!, {r1-r9}",
    "ldmia.w r3, {r0-r12,lr}",
    "ldmia.w r9, {r0-r12}",
    "pop {r0-r10,pc}",
    "ldmdb r0, {r1-r9}",
    "ldmdb r0!, {r1-r9}",
    "ldmdb r0, {r1-r9,pc}",
    "ldmdb r3, {r0-r12,pc}",
    "ldmdb r9, {r0-r12,pc}",
    "ldmdb r9, {r0-r12,lr}",
    "vldmia r0, {s0-s31}",
    "vldmia r0!, {s3-s18}",
    "vpop {s1-s11}",
    "vldmia r0, {d0-d15}",
    "ldmia.w r0, {r1,r2}",
    "vldmia r0, {s0-s3}",
    "vldmdb r0!, {s0-s3}",
];

/// The code of [`LOADS`] in `file`: for each, whether it is still there, or
/// the code of the veneer it branches to.
fn load_veneers(tools: &Tools, dir: &Path, file: &str, input: &[u8]) -> Vec<Option<Vec<u8>>> {
    let text = section_bytes(tools, dir, file, ".text");
    let half = |at: usize| {
        let bytes = text.get(at..at + 2)?.try_into().ok()?;
        Some(u32::from(u16::from_le_bytes(bytes)))
    };
    // The offset of what the `b.w` at `at` goes to.
    let target = |at: usize| {
        let (high, low) = (half(at)?, half(at + 2)?);
        if high & 0xf800 != 0xf000 || low & 0xd000 != 0x9000 {
            return None;
        }
        let sign = high >> 10 & 1;
        let i1 = 1 ^ (low >> 13 & 1) ^ sign;
        let i2 = 1 ^ (low >> 11 & 1) ^ sign;
        let imm = sign << 24 | i1 << 23 | i2 << 22 | (high & 0x3ff) << 12 | (low & 0x7ff) << 1;
        (at + 4).checked_add_signed(((imm << 7) as i32 >> 7) as isize)
    };
    // GNU ld puts veneers before the code that uses them.
    let start = (0..text.len())
        .step_by(4)
        .find(|&at| text[at..].starts_with(&[0xaf, 0xf3, 0x00, 0x80, 0xaf, 0xf3, 0x00, 0x80]))
        .expect("the marker")
        + 8;
    let mut at = start;
    (0..LOADS.len())
        .map(|index| {
            let place = at;
            at += 4;
            if text[place..place + 4] == input[8 + 4 * index..12 + 4 * index] {
                return None;
            }
            let veneer = target(place)?;
            let mut code = Vec::new();
            let size = if LOADS[index].starts_with('v') {
                24
            } else {
                16
            };
            let mut end = veneer;
            while end < veneer + size {
                if target(end).is_some() {
                    code.extend(*b"back");
                    end += 4;
                } else {
                    code.extend_from_slice(&text[end..end + 2]);
                    end += 2;
                }
            }
            Some(code)
        })
        .collect()
}

/// `--fix-stm32l4xx-629360` writes GNU ld's veneers.
#[test]
fn stm32l4xx_veneers_match_gnu_ld() {
    let tools = require!();
    let Some((assembler, linker)) = require_gnu_arm() else {
        return;
    };
    let dir = scratch("stm32l4xx");
    let mut source = String::from(
        ".syntax unified\n.arch armv7e-m\n.fpu fpv5-d16\n.eabi_attribute 7, 'M'\n.thumb\n\
         nop.w\nnop.w\n",
    );
    for load in LOADS {
        source.push_str(load);
        source.push('\n');
    }
    fs::write(dir.join("loads.s"), source).unwrap();
    run_ok(&dir, &assembler, &["-o", "loads.o", "loads.s"]);
    let input = section_bytes(tools, &dir, "loads.o", ".text");
    for (option, moved) in [
        ("--fix-stm32l4xx-629360", LOADS.len() - 3),
        ("--fix-stm32l4xx-629360=default", LOADS.len() - 3),
        ("--fix-stm32l4xx-629360=all", LOADS.len()),
        ("--fix-stm32l4xx-629360=none", 0),
    ] {
        let qld = Path::new(env!("CARGO_BIN_EXE_qld"));
        let [gnu, ours] = [(linker.as_path(), "gnu"), (qld, "qld")].map(|(program, out)| {
            let args = ["-e", "0", option, "loads.o", "-o", out];
            let output = link_arm(&dir, program, &args);
            assert!(output.stderr.is_empty(), "{output:?}");
            load_veneers(tools, &dir, out, &input)
        });
        assert_eq!(ours.iter().flatten().count(), moved, "{option}");
        for ((load, gnu), ours) in LOADS.iter().zip(&gnu).zip(&ours) {
            assert_eq!(ours, gnu, "{option} {load}");
        }
    }
}

/// A load in an `it` block that goes on after it cannot have a veneer. GNU
/// ld says so too, but exits with status 0.
#[test]
fn stm32l4xx_loads_inside_it_blocks_are_an_error() {
    let _ = require!();
    let Some((assembler, _)) = require_gnu_arm() else {
        return;
    };
    let dir = scratch("stm32l4xx-it");
    let source = ".syntax unified\n.arch armv7e-m\n.thumb\nite ne\nldmiane r0, {r1-r9}\n\
                  moveq r1, r2\n";
    fs::write(dir.join("it.s"), source).unwrap();
    run_ok(&dir, &assembler, &["-o", "it.o", "it.s"]);
    let args = ["-m", "armelf", "-e", "0", "it.o", "-o", "out"];
    let qld = Path::new(env!("CARGO_BIN_EXE_qld"));
    run_ok(&dir, qld, &args);
    let mut fixed = args.to_vec();
    fixed.push("--fix-stm32l4xx-629360");
    let output = run(&dir, qld, &fixed);
    assert!(!output.status.success());
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        errors.contains("multiple load detected in non-last IT block instruction"),
        "{errors}"
    );
}

/// `--fix-v4bx` and `--fix-v4bx-interworking` rewrite the `bx` that
/// `R_ARM_V4BX` marks.
#[test]
fn v4bx_is_rewritten_as_by_gnu_ld() {
    let tools = require!();
    let Some((assembler, linker)) = require_gnu_arm() else {
        return;
    };
    let dir = scratch("v4bx");
    let source = ".syntax unified\n.arch armv4t\n.arm\nbx r3\nbxeq lr\nmov r0, r0\nbx r3\n";
    fs::write(dir.join("bx.s"), source).unwrap();
    run_ok(&dir, &assembler, &["--fix-v4bx", "-o", "bx.o", "bx.s"]);
    let qld = Path::new(env!("CARGO_BIN_EXE_qld"));
    for (option, words) in [
        ("--no-undefined", 4),
        ("--fix-v4bx", 4),
        ("--fix-v4bx-interworking", 10),
    ] {
        let [gnu, ours] = [(linker.as_path(), "gnu"), (qld, "qld")].map(|(program, out)| {
            link_arm(&dir, program, &["-e", "0", option, "bx.o", "-o", out]);
            section_bytes(tools, &dir, out, ".text")
        });
        assert_eq!(ours, gnu, "{option}");
        assert_eq!(ours.len(), 4 * words, "{option}");
    }
}

/// The static-base group relocations (`#:sb_g0_nc:` and friends), which
/// build a symbol's offset from the start of its output section — in
/// `.data`, in `.bss`, in a section of its own, and an absolute symbol,
/// whose base is 0, like an undefined weak one's — and the `ldc` forms of
/// the PC-relative ones.
const STATIC_BASE_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl _start
_start:
	add r0, r9, #:sb_g0_nc:(sym_a)
	add r0, r0, #:sb_g1_nc:(sym_a)
	ldr r1, [r0, #:sb_g2:(sym_a)]
	add r2, r0, #:sb_g2:(sym_a)
	add r2, r9, #:sb_g0_nc:(sym_c)
	ldrh r3, [r2, #:sb_g1:(sym_c)]
	add r4, r9, #:sb_g0:(sym_d)
	ldr r5, [r9, #:sb_g0:(sym_e)]
	ldrh r5, [r9, #:sb_g0:(sym_f)]
	ldc p5, c0, [r9, #:sb_g0:(sym_g)]
	add r6, r9, #:sb_g0_nc:(sym_h)
	ldc p5, c0, [r6, #:sb_g1:(sym_h)]
	add r6, r9, #:sb_g0_nc:(bsym)
	add r6, r6, #:sb_g1:(bsym)
	add r7, r9, #:sb_g0_nc:(asym)
	add r7, r7, #:sb_g1:(asym)
	add r8, r9, #:sb_g0:(other)
	ldr r1, [r9, #:sb_g1:(sym_c)]
	ldc p5, c0, [pc, #:pc_g0:(near)]
	add r0, pc, #:pc_g0_nc:(far)
	ldc p5, c0, [r0, #:pc_g1:(far)]
	add r0, r9, #:sb_g0:(nowhere)
	bx lr
	.weak nowhere
	.space 0x100
near:	.word 0
	.space 0x10000
far:	.word 0
"#;

/// The symbols of [`STATIC_BASE_S`], at offsets that split exactly.
const STATIC_BASE_DEFS_S: &str = r#"
	.data
	.space 0xd3
	.globl sym_f
sym_f:	.space 0x3f8 - 0xd3
	.globl sym_g
sym_g:	.space 4
	.globl sym_d
sym_d:	.space 0xabc - 0x3fc
	.globl sym_e
sym_e:	.space 0xabcd - 0xabc
	.globl sym_c
sym_c:	.space 0x103fc - 0xabcd
	.globl sym_h
sym_h:	.space 0x1f3f7 - 0x103fc
	.globl sym_a
sym_a:	.byte 1
	.globl asym
	.set asym, 0x1230
	.section .other,"aw"
	.space 0x340
	.globl other
other:	.word 5
	.bss
	.space 0x1234
	.globl bsym
bsym:	.space 4
"#;

/// GNU ld is the oracle again: lld links none of these.
fn static_base_group_relocations_match_gnu_ld_in() {
    let tools = require!();
    let Some((assembler, linker)) = require_gnu_arm() else {
        return;
    };
    let dir = scratch("static-base");
    let order = byte_order();
    let endian = if order == ByteOrder::Little {
        "-EL"
    } else {
        "-EB"
    };
    for (name, source, object) in [
        ("sb.s", STATIC_BASE_S, "sb.o"),
        ("sbdefs.s", STATIC_BASE_DEFS_S, "sbdefs.o"),
    ] {
        fs::write(dir.join(name), source).unwrap();
        run_ok(
            dir.as_path(),
            &assembler,
            &[endian, "-march=armv7-a", "-mfpu=vfp", "-o", object, name],
        );
    }
    let be8: &[&str] = if order == ByteOrder::Be8 {
        &["--be8"]
    } else {
        &[]
    };
    let args = [
        "-e",
        "_start",
        "-Ttext=0x10000",
        "-Tdata=0x40000",
        "sb.o",
        "sbdefs.o",
    ];
    let mut gnu_args = vec![endian];
    gnu_args.extend_from_slice(be8);
    gnu_args.extend_from_slice(&args);
    gnu_args.extend_from_slice(&["-o", "sb.gnu"]);
    run_ok(dir.as_path(), &linker, &gnu_args);
    let mut our_args = vec!["--threads=2"];
    our_args.extend_from_slice(be8);
    our_args.extend_from_slice(&args);
    our_args.extend_from_slice(&["-o", "sb.qld"]);
    run_ok(
        dir.as_path(),
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &our_args,
    );
    let gnu = section_bytes(tools, &dir, "sb.gnu", ".text");
    let ours = section_bytes(tools, &dir, "sb.qld", ".text");
    assert!(gnu.len() > 0x5c);
    assert_eq!(
        ours,
        gnu,
        "\nqld {:02x?}\ngnu {:02x?}",
        &ours[..ours.len().min(0x5c)],
        &gnu[..gnu.len().min(0x5c)]
    );
}

/// A32 and Thumb code with literal pools and data in between, and data
/// that refers to code: everything BE8 has to tell apart.
const BE8_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl _start
	.type _start, %function
_start:
	bl tfunc
	ldr r0, =value
	ldr r1, lit
	bx lr
lit:	.word value
	.ltorg
	.thumb
	.thumb_func
	.globl tfunc
	.type tfunc, %function
tfunc:
	bl _start
	ldr r0, =0x12345678
	b.w tfunc
	bx lr
	.byte 1, 2, 3
	.ltorg
	.data
value:	.word _start
	.short 0x1234
"#;

/// Big-endian output against GNU ld, byte for byte: BE32, where the
/// instructions stay big-endian as the assembler wrote them, and BE8,
/// where the mapping symbols say which bytes are A32 words and which are
/// Thumb halfwords to turn little-endian, and which are data to leave.
#[test]
fn big_endian_output_matches_gnu_ld() {
    let tools = require!();
    let Some((assembler, linker)) = require_gnu_arm() else {
        return;
    };
    let dir = scratch("be8-gnu");
    fs::write(dir.join("be8.s"), BE8_S).unwrap();
    run_ok(
        dir.as_path(),
        &assembler,
        &["-EB", "-march=armv7-a", "-o", "be8.o", "be8.s"],
    );
    run_ok(
        dir.as_path(),
        &assembler,
        &["-EL", "-march=armv7-a", "-o", "le.o", "be8.s"],
    );
    let qld = Path::new(env!("CARGO_BIN_EXE_qld"));
    let common = ["-e", "_start", "-Ttext=0x10000", "-Tdata=0x20000", "be8.o"];
    for (name, extra, be8) in [("be32", &[][..], false), ("be8", &["--be8"][..], true)] {
        let gnu_out = format!("{name}.gnu");
        let our_out = format!("{name}.qld");
        let mut gnu_args = vec!["-EB"];
        gnu_args.extend_from_slice(extra);
        gnu_args.extend_from_slice(&common);
        gnu_args.extend_from_slice(&["-o", &gnu_out]);
        run_ok(dir.as_path(), &linker, &gnu_args);
        // BE32 as `gcc -mbig-endian` asks for it: `-EB` with the
        // little-endian emulation's name.
        let mut our_args = if be8 {
            vec!["-m", "armelfb_linux_eabi", "--threads=2"]
        } else {
            vec!["-EB", "-m", "armelf_linux_eabi", "--threads=2"]
        };
        our_args.extend_from_slice(extra);
        our_args.extend_from_slice(&common);
        our_args.extend_from_slice(&["-o", &our_out]);
        run_ok(dir.as_path(), qld, &our_args);
        for section in [".text", ".data"] {
            let gnu = section_bytes(tools, &dir, &gnu_out, section);
            let ours = section_bytes(tools, &dir, &our_out, section);
            assert!(!gnu.is_empty());
            assert_eq!(
                ours, gnu,
                "{name} {section}\nqld {ours:02x?}\ngnu {gnu:02x?}"
            );
        }
        for file in [&gnu_out, &our_out] {
            let image = Image::load(tools, &dir, file);
            assert!(image.big, "{file}");
            assert_eq!(image.big_code, !be8, "{file}");
        }
    }
    // BE8 is a big-endian layout: GNU ld reports "BE8 images only valid
    // in big-endian mode" for little-endian objects (and still exits
    // with success); qld refuses the link.
    let args = ["--be8", "-e", "_start", "le.o", "-o", "le.out"];
    let complaint = run(dir.as_path(), &linker, &args);
    let complaint = String::from_utf8_lossy(&complaint.stderr);
    assert!(complaint.contains("big-endian"), "{complaint}");
    let refused = run(dir.as_path(), qld, &args);
    assert!(!refused.status.success());
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(message.contains("big-endian"), "{message}");
}

/// A relocatable link of big-endian objects keeps their byte order, with
/// the addends `-r` adjusts still where a final link reads them: linking
/// qld's `-r` output gives what linking the objects themselves gives.
fn relocatable_output_links_the_same_in() {
    let tools = require!();
    let dir = scratch("relocatable");
    compile(tools, &dir, "main.c", MAIN_C, "main.o", &["-mthumb"]);
    compile(tools, &dir, "arm.c", ARM_C, "arm.o", &["-marm"]);
    compile(tools, &dir, "thumb.c", THUMB_C, "thumb.o", &["-mthumb"]);
    run_ok(
        dir.as_path(),
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-r", "main.o", "arm.o", "thumb.o", "-o", "all.o"],
    );
    let be8: &[&str] = if byte_order() == ByteOrder::Be8 {
        &["--be8"]
    } else {
        &[]
    };
    for (inputs, output) in [
        (&["main.o", "arm.o", "thumb.o"][..], "separate.lld"),
        (&["all.o"][..], "combined.lld"),
    ] {
        let mut args = vec![
            "--threads=2",
            "-static",
            "-e",
            "_start",
            "far.o",
            "fardef.o",
        ];
        args.extend_from_slice(be8);
        args.extend_from_slice(inputs);
        args.extend_from_slice(&["-o", output]);
        if !dir.join("far.o").exists() {
            compile(tools, &dir, "far.s", FAR_S, "far.o", &[]);
            compile(tools, &dir, "fardef.s", FARDEF_S, "fardef.o", &[]);
        }
        run_ok(dir.as_path(), &tools.lld, &args);
    }
    assert_same(tools, &dir, "separate.lld", "combined.lld");
}

/// GNU TLS descriptor accesses (`-mtls-dialect=gnu2`), written out: a
/// `bl var(tlscall)` and the inline sequence, in A32 and in Thumb, of a
/// global and of a local variable. Every instruction that uses a
/// descriptor word and every word has a label, for [`tls_descriptors`].
const TLSDESC_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl _start
	.type _start, %function
_start:
	ldr r0, lit_call_g
	.globl call_g
call_g:	bl gvar(tlscall)
	ldr r0, lit_call_l
	.globl call_l
call_l:	bl lvar(tlscall)
	ldr r0, lit_seq_g
	.globl seq_g
seq_g:
	.tlsdescseq gvar
	add r0, pc, r0
	.tlsdescseq gvar
	ldr r1, [r0, #4]
	.tlsdescseq gvar
	blx r1
	bx lr
	.size _start, .-_start
	.thumb
	.thumb_func
	.globl tfunc
	.type tfunc, %function
tfunc:
	ldr r0, lit_tcall_g
	.globl tcall_g
tcall_g:
	bl gvar(tlscall)
	ldr r0, lit_tseq_l
	.globl tseq_l
tseq_l:
	.tlsdescseq lvar
	add.n r0, pc
	.tlsdescseq lvar
	ldr.n r1, [r0, #4]
	.tlsdescseq lvar
	blx r1
	bx lr
	.p2align 2
	.globl lit_call_g, lit_call_l, lit_seq_g, lit_tcall_g, lit_tseq_l
lit_call_g:	.word gvar(tlsdesc) + (. - call_g)
lit_call_l:	.word lvar(tlsdesc) + (. - call_l)
lit_seq_g:	.word gvar(tlsdesc) + (. - seq_g)
lit_tcall_g:	.word gvar(tlsdesc) + (. - tcall_g + 1)
lit_tseq_l:	.word lvar(tlsdesc) + (. - tseq_l + 1)
	.size tfunc, .-tfunc
	.section .tdata,"awT",%progbits
	.type lvar, %object
	.word 0, 0
lvar:	.word 2
"#;

/// The global variable of [`TLSDESC_S`].
const TLSDESC_DEF_S: &str = r#"
	.section .tdata,"awT",%progbits
	.globl gvar
	.type gvar, %object
	.word 0
gvar:	.word 1
	.size gvar, 4
"#;

/// The accesses of [`TLSDESC_S`]: the label of the instruction that uses
/// the descriptor word, the word's label, whether the code is Thumb, and
/// how many bytes of instructions the access is.
const TLSDESC_ACCESSES: [(&str, &str, bool, u64); 5] = [
    ("call_g", "lit_call_g", false, 4),
    ("call_l", "lit_call_l", false, 4),
    ("seq_g", "lit_seq_g", false, 12),
    ("tcall_g", "lit_tcall_g", true, 4),
    ("tseq_l", "lit_tseq_l", true, 6),
];

/// What the TLS descriptor accesses of `file` do, in terms that do not
/// depend on where the linker put things: the instructions (a call of
/// the TLS trampoline by name), and what each descriptor word locates —
/// the dynamic relocation of the GOT entry it leads to, with the entry's
/// first word, or its value when it is a constant.
fn tls_descriptor_report(tools: &Tools, dir: &Path, file: &str) -> String {
    let image = Image::load(tools, dir, file);
    let address = |name: &str| {
        image
            .symbols
            .iter()
            .find(|(_, _, n)| n == name)
            .map(|&(value, ..)| value)
            .unwrap_or_else(|| panic!("no {name} in {file}"))
    };
    let trampoline = |at: u64| {
        [0xe08e_0000u32, 0xe590_1004, 0xe12f_ff11]
            .iter()
            .zip([0u64, 4, 8])
            .all(|(&word, offset)| image.code_word(at + offset) == Some(word))
    };
    let mut out = Vec::new();
    for (user, literal, thumb, len) in TLSDESC_ACCESSES {
        let at = address(user);
        let mut code = Vec::new();
        // An unrelaxed call goes to the trampoline: `bl` in A32, `blx`
        // in Thumb.
        let word = image.code_word(at).unwrap();
        let (hi, lo) = (image.half(at).unwrap(), image.half(at + 2).unwrap());
        if !thumb && word >> 24 == 0xeb {
            let offset = ((word & 0x00ff_ffff) << 8) as i32 >> 6;
            let target = (at + 8).wrapping_add(offset as u64) & 0xffff_ffff;
            assert!(trampoline(target), "{file}: {user} calls {target:#x}");
            code.push("bl TRAMPOLINE".to_string());
        } else if thumb && hi & 0xf800 == 0xf000 && lo & 0xd001 == 0xc000 {
            let sign = (hi >> 10) & 1;
            let i1 = !((lo >> 13) ^ sign) & 1;
            let i2 = !((lo >> 11) ^ sign) & 1;
            let value =
                (sign << 24) | (i1 << 23) | (i2 << 22) | ((hi & 0x3ff) << 12) | ((lo & 0x7ff) << 1);
            let offset = i64::from((value << 7) as i32 >> 7);
            let target = ((at + 4) & !3).wrapping_add_signed(offset) & 0xffff_ffff;
            assert!(trampoline(target), "{file}: {user} calls {target:#x}");
            code.push("blx TRAMPOLINE".to_string());
        } else if thumb {
            for offset in (0..len).step_by(2) {
                code.push(format!("{:04x}", image.half(at + offset).unwrap()));
            }
        } else {
            for offset in (0..len).step_by(4) {
                code.push(format!("{:08x}", image.code_word(at + offset).unwrap()));
            }
        }
        // The word is relative to what its user adds to it: the return
        // address of a call, or the PC the instruction reads.
        let word = u64::from(image.word(address(literal)).unwrap());
        let located = [4, 5, 8].iter().find_map(|bias| {
            let entry = (word + at + bias) & 0xffff_ffff;
            let reloc = image.dynrel.get(&entry)?;
            Some(format!(
                "{} [{:#x}]",
                reloc.trim_end(),
                image.word(entry).unwrap()
            ))
        });
        let value = located.unwrap_or_else(|| format!("{word:#x}"));
        out.push(format!("{user}: {} -> {value}", code.join(" ")));
    }
    out.join("\n")
}

/// GNU TLS descriptors against GNU ld (lld does not link them): kept in a
/// shared object, where the word locates a descriptor with a
/// `R_ARM_TLS_DESC` relocation and the call goes to the trampoline, and
/// relaxed in an executable, to initial-exec for a shared object's
/// variable and to local-exec for its own.
fn tls_descriptors_match_gnu_ld_in() {
    let tools = require!();
    let Some((assembler, linker)) = require_gnu_arm() else {
        return;
    };
    let dir = scratch("tls-descriptors");
    let order = byte_order();
    let endian = if order == ByteOrder::Little {
        "-EL"
    } else {
        "-EB"
    };
    for (name, source, object) in [
        ("desc.s", TLSDESC_S, "desc.o"),
        ("def.s", TLSDESC_DEF_S, "def.o"),
    ] {
        fs::write(dir.join(name), source).unwrap();
        run_ok(
            dir.as_path(),
            &assembler,
            &[endian, "-march=armv7-a", "-o", object, name],
        );
    }
    let qld = Path::new(env!("CARGO_BIN_EXE_qld"));
    let be8: &[&str] = if order == ByteOrder::Be8 {
        &["--be8"]
    } else {
        &[]
    };
    let link = |name: &str, args: &[&str]| -> (String, String) {
        let gnu_out = format!("{name}.gnu");
        let our_out = format!("{name}.qld");
        let mut gnu_args = vec![endian];
        gnu_args.extend_from_slice(be8);
        gnu_args.extend_from_slice(args);
        gnu_args.extend_from_slice(&["-o", &gnu_out]);
        run_ok(dir.as_path(), &linker, &gnu_args);
        let mut our_args = vec!["--threads=2"];
        our_args.extend_from_slice(be8);
        our_args.extend_from_slice(args);
        our_args.extend_from_slice(&["-o", &our_out]);
        run_ok(dir.as_path(), qld, &our_args);
        (
            tls_descriptor_report(tools, &dir, &gnu_out),
            tls_descriptor_report(tools, &dir, &our_out),
        )
    };
    // A shared object keeps the descriptors. `-z now`, because GNU ld
    // binds descriptors lazily otherwise (from `.rel.plt`, with the
    // symbol's index in the descriptor), and qld always binds them at
    // load time.
    let (gnu, ours) = link("shared", &["-shared", "-z", "now", "desc.o", "def.o"]);
    assert_eq!(ours, gnu, "\nqld:\n{ours}\ngnu:\n{gnu}");
    assert_eq!(
        ours,
        "call_g: bl TRAMPOLINE -> R_ARM_TLS_DESC gvar [0x0]\n\
         call_l: bl TRAMPOLINE -> R_ARM_TLS_DESC [0x8]\n\
         seq_g: e08f0000 e5901004 e12fff31 -> R_ARM_TLS_DESC gvar [0x0]\n\
         tcall_g: blx TRAMPOLINE -> R_ARM_TLS_DESC gvar [0x0]\n\
         tseq_l: 4478 6841 4788 -> R_ARM_TLS_DESC [0x8]"
    );
    // An executable using a shared object's variable: initial-exec for
    // that one, local-exec for its own.
    run_ok(
        dir.as_path(),
        &linker,
        &[
            endian, "-shared", "-soname", "def.so", "def.o", "-o", "def.so",
        ],
    );
    let (gnu, ours) = link("exe", &["-e", "_start", "desc.o", "def.so"]);
    assert_eq!(ours, gnu, "\nqld:\n{ours}\ngnu:\n{gnu}");
    assert_eq!(
        ours,
        "call_g: e79f0000 -> R_ARM_TLS_TPOFF32 gvar [0x0]\n\
         call_l: e1a00000 -> 0x10\n\
         seq_g: e08f0000 e5901000 e1a00001 -> R_ARM_TLS_TPOFF32 gvar [0x0]\n\
         tcall_g: 4478 6800 -> R_ARM_TLS_TPOFF32 gvar [0x0]\n\
         tseq_l: 46c0 46c0 46c0 -> 0x10"
    );
    // A static executable: local-exec throughout. GNU ld relaxes a
    // global variable's access to initial-exec with a constant GOT entry
    // instead, so only qld's output is checked. `gvar` is at offset 4 of
    // the first object's block, after the 8-byte TCB.
    let (_, ours) = link("static", &["-e", "_start", "def.o", "desc.o"]);
    assert_eq!(
        ours,
        "call_g: e1a00000 -> 0xc\n\
         call_l: e1a00000 -> 0x18\n\
         seq_g: e1a00000 e1a00000 e1a00000 -> 0xc\n\
         tcall_g: f3af 8000 -> 0xc\n\
         tseq_l: 46c0 46c0 46c0 -> 0x18"
    );
}

const LIB_C: &str = r#"
__thread int lib_tls = 1;
static __thread int lib_tls_local = 2;
extern __thread int ext_tls;
int lib_data = 42;
extern int exe_func(int);
extern void (*hook)(void);
int lib_func(int x) { return x + lib_data + lib_tls + lib_tls_local + ext_tls + exe_func(x); }
static int helper(int x) { return x * 7; }
int lib_func2(int x) { return helper(x) + lib_func(x); }
int *lib_ptr = &lib_data;
int (*fp2)(int) = lib_func;
void call_hook(void) { if (hook) hook(); }
"#;

const DEP_C: &str = r#"
__thread int ext_tls = 3;
void (*hook)(void);
int exe_func(int x) { return x; }
"#;

const EXE_C: &str = r#"
extern int lib_func(int);
extern int lib_func2(int);
extern int lib_data;
extern __thread int lib_tls;
__thread int exe_tls = 4;
static __thread int exe_tls_local = 5;
int (*ptr)(int) = lib_func;
int main_value;
void _start(void) {
  int r = lib_func(1) + lib_func2(2) + lib_data + lib_tls + exe_tls + exe_tls_local + ptr(3);
  main_value = r;
  for (;;) __asm__ volatile("" :: "r"(r));
}
"#;

fn dynamic_links_match_lld_in() {
    let tools = require!();
    let dir = scratch("dynamic");
    compile(tools, &dir, "lib.c", LIB_C, "lib.o", &["-fPIC", "-mthumb"]);
    compile(
        tools,
        &dir,
        "lib.c",
        LIB_C,
        "lib-arm.o",
        &["-fPIC", "-marm"],
    );
    compile(tools, &dir, "dep.c", DEP_C, "dep.o", &["-fPIC"]);
    compile(tools, &dir, "exe.c", EXE_C, "exe.o", &["-fPIE", "-mthumb"]);
    for (name, args) in [
        (
            "lib",
            &["-shared", "-soname", "lib.so", "lib.o", "dep.o"][..],
        ),
        (
            "lib-arm",
            &["-shared", "-soname", "lib.so", "lib-arm.o", "dep.o"],
        ),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        assert_same(tools, &dir, &lld, &ours);
    }
    // The executable links against lld's copy of the library, so both
    // linkers see the same dynamic symbols.
    let (lld, ours) = link_both(
        tools,
        &dir,
        "exe",
        &[
            "-pie",
            "--allow-shlib-undefined",
            "-e",
            "_start",
            "exe.o",
            "lib.lld",
            "-rpath",
            ".",
        ],
    );
    assert_same(tools, &dir, &lld, &ours);
}

const TLS_C: &str = r#"
__thread int le_var = 1;
__attribute__((tls_model("initial-exec"))) __thread int ie_var = 2;
__attribute__((tls_model("local-dynamic"))) static __thread int ld_var[4];
__attribute__((tls_model("global-dynamic"))) __thread int gd_var = 4;
extern int sink(int);
int use_le(void) { return le_var; }
int use_ie(void) { return ie_var; }
int use_ld(int i) { return ld_var[i] + sink(ld_var[0]); }
int use_gd(void) { return gd_var; }
"#;

fn tls_models_match_lld_in() {
    let tools = require!();
    let dir = scratch("tls");
    compile(tools, &dir, "tls.c", TLS_C, "tls-pic.o", &["-fPIC"]);
    compile(tools, &dir, "tls.c", TLS_C, "tls.o", &[]);
    compile(
        tools,
        &dir,
        "tls.c",
        TLS_C,
        "tls-thumb.o",
        &["-fPIC", "-mthumb"],
    );
    let stub = "int sink(int x) { return x; }\nvoid _start(void) {}\n";
    compile(tools, &dir, "stub.c", stub, "stub.o", &["-fPIC"]);
    for (name, args) in [
        ("tls-shared", &["-shared", "tls-pic.o", "stub.o"][..]),
        ("tls-thumb", &["-shared", "tls-thumb.o", "stub.o"]),
        (
            "tls-static",
            &["-static", "-e", "_start", "tls.o", "stub.o"],
        ),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        assert_same(tools, &dir, &lld, &ours);
    }
}

const THROW_CPP: &str = r#"
struct Boom { int code; };
int risky(int x);
int caller(int x) {
  try {
    return risky(x);
  } catch (const Boom &b) {
    return b.code;
  } catch (int v) {
    return v;
  }
}
int thrower(int x) {
  if (x > 2) throw Boom{x};
  throw x;
}
int noexcept_fn(int x) noexcept { return x + 1; }
"#;

/// Executable sections with and without unwind information, to exercise
/// the `EXIDX_CANTUNWIND` entries the linker adds for the gaps.
const GAPS_S: &str = r#"
	.syntax unified
	.section .text.one, "ax", %progbits
	.globl one
	.type one, %function
one:
	bx lr
	.size one, .-one
	.section .ARM.exidx.text.one, "ao", %unwind, .text.one
	.word one(PREL31)
	.word 0x80b0b0b0

	.section .text.two, "ax", %progbits
	.globl two
	.type two, %function
two:
	bx lr
	.size two, .-two

	.section .text.three, "ax", %progbits
	.globl three
	.type three, %function
three:
	bx lr
	.size three, .-three
	.section .ARM.exidx.text.three, "ao", %unwind, .text.three
	.word three(PREL31)
	.word 1

	.section .text.four, "ax", %progbits
	.globl four
	.globl _start
	.type four, %function
four:
_start:
	bl one
	bl two
	bl three
	bx lr
	.size four, .-four
"#;

fn exception_tables_match_lld_in() {
    let tools = require!();
    let dir = scratch("exceptions");
    compile(tools, &dir, "throw.cpp", THROW_CPP, "throw.o", &["-fPIC"]);
    compile(
        tools,
        &dir,
        "throw.cpp",
        THROW_CPP,
        "throw-thumb.o",
        &["-fPIC", "-mthumb"],
    );
    compile(tools, &dir, "gaps.s", GAPS_S, "gaps.o", &[]);
    for (name, args) in [
        ("throw", &["-shared", "throw.o"][..]),
        ("throw-thumb", &["-shared", "throw-thumb.o"]),
        ("gaps", &["-static", "-e", "_start", "gaps.o"]),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        assert_same(tools, &dir, &lld, &ours);
    }
    // The gaps got their own entries, and the table ends with a sentinel.
    let image = Image::load(tools, &dir, "gaps.qld");
    let index = exception_index(&image);
    assert!(
        index.iter().any(|e| e.contains("two: EXIDX_CANTUNWIND")),
        "{index:?}"
    );
    assert!(
        index.last().is_some_and(|e| e.contains("EXIDX_CANTUNWIND")),
        "{index:?}"
    );
}

const IFUNC_C: &str = r#"
static int impl_one(void) { return 1; }
static int impl_two(void) { return 2; }
// Force a real IFUNC call and address relocation even when clang can
// see the entire resolver at compile time.
static volatile int choice;
static void *resolve_pick(void) { return choice ? (void *)impl_one : (void *)impl_two; }
int pick(void) __attribute__((ifunc("resolve_pick")));
int (*pointer)(void) = pick;
void _start(void) {
  int r = pick() + pointer();
  for (;;) __asm__ volatile("" :: "r"(r));
}
"#;

fn ifunc_links_match_lld_in() {
    let tools = require!();
    let dir = scratch("ifunc");
    compile(tools, &dir, "ifunc.c", IFUNC_C, "ifunc.o", &[]);
    compile(
        tools,
        &dir,
        "ifunc.c",
        IFUNC_C,
        "ifunc-thumb.o",
        &["-mthumb"],
    );
    for (name, args) in [
        ("ifunc", &["-static", "-e", "_start", "ifunc.o"][..]),
        ("ifunc-thumb", &["-static", "-e", "_start", "ifunc-thumb.o"]),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        let image = Image::load(tools, &dir, &ours);
        for name in [".iplt", ".rel.dyn", ".got"] {
            assert!(image.sections.iter().any(|s| s.name == name), "{name}");
        }
        assert!(!image.sections.iter().any(|s| s.name == ".got.plt"));
        let address = |name: &str| image.symbols.iter().find(|(_, _, n)| n == name).unwrap().0;
        let stub = address("pick");
        assert_eq!(image.section_of(stub).unwrap().name, ".iplt");
        assert_eq!(image.word(address("pointer")).map(u64::from), Some(stub));
        let slot = image.plt_slot(stub).unwrap();
        let got = image.section_of(slot).unwrap();
        assert_eq!(got.name, ".got");
        assert_eq!(slot, got.addr + 12);
        let resolver = address("resolve_pick");
        let thumb = u64::from(image.thumb.contains(&resolver));
        assert_eq!(image.word(slot).map(u64::from), Some(resolver | thumb));
        assert_same(tools, &dir, &lld, &ours);
    }
}

/// Absolute addressing: `movw`/`movt` pairs and data relocations, which a
/// position-dependent executable may use.
const ABSOLUTE_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl _start
	.type _start, %function
_start:
	movw r0, :lower16:target
	movt r0, :upper16:target
	movw r1, :lower16:thumb_target
	movt r1, :upper16:thumb_target
	movw r2, :lower16:(data + 8)
	movt r2, :upper16:(data + 8)
	ldr r3, [r0]
	bx lr
	.size _start, .-_start

	.globl target
	.type target, %function
target:
	bx lr
	.size target, .-target

	.thumb
	.globl thumb_target
	.thumb_func
	.type thumb_target, %function
thumb_target:
	movw r0, :lower16:target
	movt r0, :upper16:target
	bx lr
	.size thumb_target, .-thumb_target

	.data
	.globl data
data:
	.word target
	.word thumb_target
	.word data + 4
	.word 0
"#;

fn absolute_addressing_matches_lld_in() {
    let tools = require!();
    let dir = scratch("absolute");
    compile(tools, &dir, "absolute.s", ABSOLUTE_S, "absolute.o", &[]);
    let (lld, ours) = link_both(
        tools,
        &dir,
        "absolute",
        &["-static", "-e", "_start", "absolute.o"],
    );
    assert_same(tools, &dir, &lld, &ours);
}

/// One of every relocation kind the assembler emits for code that
/// addresses another section: `movw`/`movt` pairs (absolute and
/// PC-relative, in both instruction sets), the group-zero `adr` and `ldr`
/// forms, every branch, and data relocations.
const RELOCS_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl arm_relocs
	.type arm_relocs, %function
arm_relocs:
	movw r0, :lower16:target
	movt r0, :upper16:target
	movw r1, :lower16:(target - (1f + 8))
	movt r1, :upper16:(target - (1f + 8))
1:	add r1, pc, r1
	adr r2, other_data
	ldr r3, other_data
	bl target
	b target
	bleq target
	bx lr
	.size arm_relocs, .-arm_relocs

	.thumb
	.globl thumb_relocs
	.thumb_func
	.type thumb_relocs, %function
thumb_relocs:
	movw r0, :lower16:target
	movt r0, :upper16:target
	movw r1, :lower16:(target - (2f + 4))
	movt r1, :upper16:(target - (2f + 4))
2:	add r1, pc
	adr.w r2, other_data
	ldr.w r3, other_data
	bl target
	b.w target
	beq.w target
	b.n 3f
	beq.n 3f
3:	bx lr
	.size thumb_relocs, .-thumb_relocs

	.section .text.other, "ax", %progbits
	.thumb
	.globl target
	.type target, %function
	.thumb_func
target:
	bx lr
	.size target, .-target
	.p2align 2
	.globl other_data
other_data:
	.word 0

	.data
	.globl data_relocs
data_relocs:
	.word target
	.word target - .
	.short small_value
	.byte tiny_value
	.p2align 2
	.word thumb_relocs(PREL31)

	.globl small_value
	.set small_value, 0x1234
	.globl tiny_value
	.set tiny_value, 0x12
"#;

fn every_relocation_kind_matches_lld_in() {
    let tools = require!();
    let dir = scratch("relocs");
    compile(tools, &dir, "relocs.s", RELOCS_S, "relocs.o", &[]);
    let (lld, ours) = link_both(
        tools,
        &dir,
        "relocs",
        &["-static", "-e", "arm_relocs", "relocs.o"],
    );
    assert_same(tools, &dir, &lld, &ours);
}

/// Compiles `source` for `target` with `extra`, for the attribute tests,
/// which need objects built for other architecture versions and float
/// ABIs than the rest.
fn compile_for(tools: &Tools, dir: &Path, target: &str, name: &str, object: &str, extra: &[&str]) {
    let mut args = vec![target, "-O1", "-ffreestanding", "-c", name, "-o", object];
    args.extend_from_slice(extra);
    run_ok(dir, &tools.cc, &args);
}

/// Floating point without libgcc: the attributes say the code uses it
/// (`Tag_ABI_FP_number_model`), which is what the float ABI check looks
/// at, but no helper is called.
const FLOAT_C: &str = "float scale_qld(float x) { return x; }\n";
const FLOAT_MAIN_C: &str = "extern float scale_qld(float);\nfloat value_qld;\nvoid _start(void) { value_qld = scale_qld(value_qld); }\n";

#[test]
fn different_optimization_goals_are_compatible() {
    let tools = require!();
    let dir = scratch("optimization-goals");
    for (name, goal) in [("speed", 1), ("size", 3)] {
        compile(
            tools,
            &dir,
            &format!("{name}.s"),
            &format!(".eabi_attribute 30, {goal}\n.eabi_attribute 31, {goal}\n.text\nnop\n"),
            &format!("{name}.o"),
            &[],
        );
    }
    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &[
            "--fatal-warnings",
            "-e",
            "0",
            "speed.o",
            "size.o",
            "-o",
            "out",
        ],
    );
    // Both tags and their values fit in a single ULEB128 byte each.
    let attributes = section_bytes(tools, &dir, "out", ".ARM.attributes");
    assert!(attributes.windows(4).any(|w| w == [30, 1, 31, 1]));
}

#[test]
fn build_attributes_are_merged() {
    let tools = require!();
    let dir = scratch("attributes");
    fs::write(dir.join("float.c"), FLOAT_C).unwrap();
    fs::write(dir.join("main.c"), FLOAT_MAIN_C).unwrap();
    compile_for(
        tools,
        &dir,
        "--target=armv6-linux-gnueabi",
        "float.c",
        "soft-v6.o",
        &["-mfloat-abi=soft"],
    );
    compile_for(
        tools,
        &dir,
        "--target=armv7a-linux-gnueabi",
        "main.c",
        "soft-v7.o",
        &["-mfloat-abi=soft"],
    );
    compile_for(
        tools,
        &dir,
        "--target=armv7a-linux-gnueabihf",
        "main.c",
        "hard-v7.o",
        &[],
    );
    compile_for(
        tools,
        &dir,
        "--target=armv7a-linux-gnueabihf",
        "float.c",
        "hard-float.o",
        &[],
    );
    // The merged architecture is the highest of the inputs', and the
    // float ABI decides the `EF_ARM_ABI_FLOAT_*` bit of `e_flags`.
    let qld = Path::new(env!("CARGO_BIN_EXE_qld"));
    let link = |output: &str, objects: &[&str]| {
        let mut args = vec!["--threads=2", "-static", "-e", "_start"];
        args.extend_from_slice(objects);
        args.extend_from_slice(&["-o", output]);
        run(&dir, qld, &args)
    };
    assert!(link("soft", &["soft-v7.o", "soft-v6.o"]).status.success());
    let attributes = run_ok(&dir, &tools.readelf, &["-A", "soft"]);
    assert!(attributes.contains("ARM v7"), "{attributes}");
    let header = run_ok(&dir, &tools.readelf, &["-h", "soft"]);
    assert!(header.contains("0x5000200"), "{header}");
    // Objects that pass floating-point arguments differently cannot be
    // linked together, as in GNU ld.
    let output = link("mixed", &["hard-v7.o", "soft-v6.o"]);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{errors}");
    assert!(errors.contains("VFP register arguments"), "{errors}");
    // Hard float on its own gives the hard-float flag.
    assert!(
        link("hard", &["hard-v7.o", "hard-float.o"])
            .status
            .success()
    );
    let header = run_ok(&dir, &tools.readelf, &["-h", "hard"]);
    assert!(header.contains("0x5000400"), "{header}");
}

fn gc_sections_matches_lld_in() {
    let tools = require!();
    let dir = scratch("gc");
    compile(
        tools,
        &dir,
        "main.c",
        MAIN_C,
        "main.o",
        &["-ffunction-sections", "-fdata-sections", "-mthumb"],
    );
    compile(
        tools,
        &dir,
        "arm.c",
        ARM_C,
        "arm.o",
        &["-ffunction-sections", "-marm"],
    );
    compile(
        tools,
        &dir,
        "thumb.c",
        THUMB_C,
        "thumb.o",
        &["-ffunction-sections", "-mthumb"],
    );
    compile(tools, &dir, "far.s", FAR_S, "far.o", &[]);
    compile(tools, &dir, "fardef.s", FARDEF_S, "fardef.o", &[]);
    let (lld, ours) = link_both(
        tools,
        &dir,
        "gc",
        &[
            "-static",
            "--gc-sections",
            "-e",
            "_start",
            "main.o",
            "arm.o",
            "thumb.o",
            "far.o",
            "fardef.o",
        ],
    );
    assert_same(tools, &dir, &lld, &ours);
}

/// The RWPI relocations: `R_ARM_SBREL32` and the `MOVW_BREL` family,
/// which give a symbol's offset from the start of the segment that holds
/// it (`r9` in RWPI code). `data_c` is in an output section of its own,
/// after `.data` in the same segment, and far enough that `movt` has
/// something to hold.
const RWPI_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl _start
	.type _start, %function
_start:
	.reloc ., R_ARM_MOVW_BREL_NC, data_b
	movw r0, #0
	.reloc ., R_ARM_MOVT_BREL, data_b
	movt r0, #0
	.reloc ., R_ARM_MOVW_BREL_NC, data_c
	movw r1, #8
	.reloc ., R_ARM_MOVT_BREL, data_c
	movt r1, #0
	.reloc ., R_ARM_MOVW_BREL_NC, tfunc
	movw r2, #0
	bx lr
	.size _start, .-_start
	.thumb
	.globl tfunc
	.thumb_func
	.type tfunc, %function
tfunc:
	.reloc ., R_ARM_THM_MOVW_BREL_NC, data_c
	movw r0, #4
	.reloc ., R_ARM_THM_MOVT_BREL, data_c
	movt r0, #0
	.reloc ., R_ARM_THM_MOVW_BREL_NC, data_b
	movw r1, #0
	bx lr
	.size tfunc, .-tfunc
	.data
	.word 0
	.space 0x40
	.globl data_b
data_b:	.word 1
	.reloc ., R_ARM_SBREL32, data_b
	.word 8
	.reloc ., R_ARM_SBREL32, tfunc
	.word 0
	.reloc ., R_ARM_SBREL32, data_c
	.word 0
	.section .data.c,"aw"
	.space 0x12340
	.globl data_c
data_c:	.word 0
"#;

const RWPI_LD: &str = "SECTIONS {
  . = 0x8000;
  .text : { *(.text) }
  . = 0x40000;
  .data : { *(.data) }
  .datac : { *(.data.c) }
}
";

/// lld is the oracle: GNU ld refuses `R_ARM_SBREL32` and links the
/// `MOVW_BREL` family with a base of 0 ([`docs/compatibility.md`]). The
/// same script places everything at the same address in both, so the
/// bytes compare. (Where read-only data goes, in the code's segment or a
/// segment of its own, is up to each linker's layout, so nothing here
/// refers to any.)
fn rwpi_relocations_match_lld_in() {
    let tools = require!();
    let dir = scratch("rwpi");
    compile(tools, &dir, "rwpi.s", RWPI_S, "rwpi.o", &[]);
    fs::write(dir.join("rwpi.ld"), RWPI_LD).unwrap();
    let (lld, ours) = link_both(tools, &dir, "rwpi", &["-T", "rwpi.ld", "rwpi.o"]);
    for section in [".text", ".data"] {
        let expected = section_bytes(tools, &dir, &lld, section);
        assert!(!expected.is_empty(), "{section}");
        assert_eq!(
            section_bytes(tools, &dir, &ours, section),
            expected,
            "{section}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

/// The checked forms, which lld does not link: the value must fit the
/// 16 bits of the `movw`, or the link fails.
#[test]
fn checked_movw_brel_fits_or_fails() {
    let tools = require!();
    let dir = scratch("movw-brel");
    let source = r#"
	.syntax unified
	.text
	.arm
	.globl _start
_start:
	.reloc ., R_ARM_MOVW_BREL, data_b
	movw r0, #4
	bx lr
	.thumb
	.globl tfunc
	.thumb_func
	.type tfunc, %function
tfunc:
	.reloc ., R_ARM_THM_MOVW_BREL, data_b
	movw r0, #0
	.ifdef FAR
	.reloc ., R_ARM_THM_MOVW_BREL, data_c
	movw r0, #0
	.endif
	bx lr
	.data
	.space 0x44
	.globl data_b
data_b:	.word 1
	.space 0x12340
	.globl data_c
data_c:	.word 0
"#;
    compile(tools, &dir, "near.s", source, "near.o", &[]);
    compile(
        tools,
        &dir,
        "far.s",
        source,
        "far.o",
        &["-Wa,--defsym,FAR=1"],
    );
    fs::write(dir.join("rwpi.ld"), RWPI_LD).unwrap();
    let qld = Path::new(env!("CARGO_BIN_EXE_qld"));
    run_ok(&dir, qld, &["-T", "rwpi.ld", "near.o", "-o", "near.qld"]);
    let text = section_bytes(tools, &dir, "near.qld", ".text");
    let word = |at: usize| u32::from_le_bytes(text[at..at + 4].try_into().unwrap());
    let half = |at: usize| u32::from(u16::from_le_bytes(text[at..at + 2].try_into().unwrap()));
    // A32 `movw`: imm4 in bits 16-19, imm12 in 0-11.
    let arm = word(0);
    assert_eq!((arm >> 4 & 0xf000) | (arm & 0xfff), 0x48, "{arm:#010x}");
    // Thumb `movw`: imm4:i:imm3:imm8.
    let (h1, h2) = (half(8), half(10));
    let thumb = (h1 & 0xf) << 12 | (h1 >> 10 & 1) << 11 | (h2 >> 12 & 7) << 8 | (h2 & 0xff);
    assert_eq!(thumb, 0x44, "{h1:#06x} {h2:#06x}");
    let output = run(&dir, qld, &["-T", "rwpi.ld", "far.o", "-o", "far.qld"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "the link succeeded");
    assert_eq!(
        stderr.matches("R_ARM_THM_MOVW_BREL").count(),
        1,
        "only `data_c` is out of reach:\n{stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Code and data that refer to each other, for `--emit-relocs`.
const EMIT_RELOCS_S: &str = r#"
	.syntax unified
	.text
	.arm
	.globl _start
	.type _start, %function
_start:
	movw r0, #:lower16:dat
	movt r0, #:upper16:dat
	bl tf
	ldr r1, lit
	bx lr
lit:	.word dat+4
	.size _start, .-_start
	.thumb
	.globl tf
	.thumb_func
	.type tf, %function
tf:
	movw r0, #:lower16:dat
	movt r0, #:upper16:dat
	bl _start
	bx lr
	.size tf, .-tf
	.data
	.globl dat
dat:	.word tf
	.word _start
"#;

/// The relocations of `file` as `llvm-readelf -r` lists them: offset,
/// type and symbol, without the symbol index each linker numbers its own
/// way.
fn relocation_listing(tools: &Tools, dir: &Path, file: &str) -> Vec<String> {
    run_ok(dir, &tools.readelf, &["-r", file])
        .lines()
        .filter(|line| line.contains("R_ARM_"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let mut kept = vec![fields[0]];
            kept.extend_from_slice(&fields[2..]);
            kept.join(" ")
        })
        .collect()
}

/// `--emit-relocs` keeps the input's relocations, against final
/// addresses, beside code and data that are already relocated, whatever
/// the byte order: under `--be8` the code is little-endian and the data
/// and the relocation records big-endian, as lld writes them.
fn emit_relocs_match_lld_in() {
    let tools = require!();
    let dir = scratch("emit-relocs");
    compile(tools, &dir, "emit.s", EMIT_RELOCS_S, "emit.o", &[]);
    fs::write(
        dir.join("emit.ld"),
        "SECTIONS {\n  . = 0x10000;\n  .text : { *(.text) }\n  . = 0x20000;\n  .data : { *(.data) }\n}\n",
    )
    .unwrap();
    let (lld, ours) = link_both(
        tools,
        &dir,
        "emit",
        &["--emit-relocs", "-T", "emit.ld", "-e", "_start", "emit.o"],
    );
    let expected = relocation_listing(tools, &dir, &lld);
    assert_eq!(expected.len(), 9, "{expected:#?}");
    assert_eq!(relocation_listing(tools, &dir, &ours), expected);
    for section in [".text", ".data"] {
        let expected = section_bytes(tools, &dir, &lld, section);
        assert!(!expected.is_empty(), "{section}");
        assert_eq!(
            section_bytes(tools, &dir, &ours, section),
            expected,
            "{section}"
        );
    }
    let flags = |file: &str| {
        run_ok(&dir, &tools.readelf, &["-h", file])
            .lines()
            .find(|line| line.contains("Flags:"))
            .map(str::to_string)
    };
    assert_eq!(flags(&ours), flags(&lld));
    let _ = fs::remove_dir_all(&dir);
}

/// An inline Thumb TLS descriptor sequence whose load of the resolver is
/// a 32-bit `ldr.w` (its destination is above `r7`), which
/// `R_ARM_THM_TLS_DESCSEQ32` marks. `VAR` is the variable.
const THUMB32_DESCSEQ_S: &str = r#"
	.syntax unified
	.text
	.thumb
	.thumb_func
	.globl _start
	.type _start, %function
_start:
	ldr r0, lit
seq:
	.reloc ., R_ARM_THM_TLS_DESCSEQ16, VAR
	add r0, pc
	.reloc ., R_ARM_THM_TLS_DESCSEQ32, VAR
	ldr.w r8, [r0, #4]
	.reloc ., R_ARM_THM_TLS_DESCSEQ16, VAR
	blx r8
	bx lr
	.p2align 2
lit:	.word VAR(tlsdesc) + (. - seq + 1)
	.size _start, .-_start
"#;

/// The variables: `lvar` in the executable, `gvar` in a shared object.
const THUMB32_DESCSEQ_DEFS_S: &str = r#"
	.section .tdata,"awT",%progbits
	.globl VAR
	.type VAR, %object
	.word 0
VAR:	.word 2
	.size VAR, 4
"#;

/// Neither GNU ld nor lld links `R_ARM_THM_TLS_DESCSEQ32` (GNU ld reports
/// it as an unsupported relocation, lld has no Arm TLS descriptors), so
/// this checks the ABI's relaxations on qld's output: the `ldr.w` becomes
/// `nop.w` for local-exec, as the 16-bit instructions become `nop`s, and
/// loads from the GOT entry (`ldr.w r8, [r0]`, then `mov r0, r8`) for
/// initial-exec; a shared object keeps the sequence.
#[test]
fn thumb32_tls_descriptor_sequences_relax() {
    let tools = require!();
    let dir = scratch("thumb32-descseq");
    let source = |var: &str| THUMB32_DESCSEQ_S.replace("VAR", var);
    let defs = |var: &str| THUMB32_DESCSEQ_DEFS_S.replace("VAR", var);
    compile(
        tools,
        &dir,
        "local.s",
        &(source("lvar") + &defs("lvar")),
        "local.o",
        &[],
    );
    compile(tools, &dir, "global.s", &source("gvar"), "global.o", &[]);
    compile(tools, &dir, "lib.s", &defs("gvar"), "lib.o", &[]);
    let qld = Path::new(env!("CARGO_BIN_EXE_qld"));
    run_ok(&dir, qld, &["-shared", "lib.o", "-o", "libt.so"]);
    run_ok(&dir, qld, &["-e", "_start", "local.o", "-o", "local.exe"]);
    run_ok(
        &dir,
        qld,
        &["-e", "_start", "global.o", "libt.so", "-o", "global.exe"],
    );
    run_ok(&dir, qld, &["-shared", "local.o", "-o", "local.so"]);
    // The halfwords of the sequence: `add`, the two of `ldr.w`, `blx`.
    let sequence = |file: &str| -> Vec<u16> {
        let text = section_bytes(tools, &dir, file, ".text");
        (1..5)
            .map(|i| u16::from_le_bytes([text[2 * i], text[2 * i + 1]]))
            .collect()
    };
    assert_eq!(sequence("local.exe"), [0x46c0, 0xf3af, 0x8000, 0x46c0]);
    assert_eq!(sequence("global.exe"), [0x4478, 0xf8d0, 0x8000, 0x4640]);
    assert_eq!(sequence("local.so"), [0x4478, 0xf8d0, 0x8004, 0x47c0]);
    let _ = fs::remove_dir_all(&dir);
}

byte_order_tests! {
    interworking_and_thunks_match_lld => interworking_and_thunks_match_lld_in,
    mapping_symbols_mark_linker_generated_code => mapping_symbols_mark_linker_generated_code_in,
    thunk_pools_are_spread_through_a_large_text => thunk_pools_are_spread_through_a_large_text_in,
    dynamic_links_match_lld => dynamic_links_match_lld_in,
    tls_models_match_lld => tls_models_match_lld_in,
    exception_tables_match_lld => exception_tables_match_lld_in,
    ifunc_links_match_lld => ifunc_links_match_lld_in,
    absolute_addressing_matches_lld => absolute_addressing_matches_lld_in,
    every_relocation_kind_matches_lld => every_relocation_kind_matches_lld_in,
    gc_sections_matches_lld => gc_sections_matches_lld_in,
    relocatable_output_links_the_same => relocatable_output_links_the_same_in,
    tls_descriptors_match_gnu_ld => tls_descriptors_match_gnu_ld_in,
    static_base_group_relocations_match_gnu_ld => static_base_group_relocations_match_gnu_ld_in,
    rwpi_relocations_match_lld => rwpi_relocations_match_lld_in,
    emit_relocs_match_lld => emit_relocs_match_lld_in,
}
