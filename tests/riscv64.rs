//! RISC-V 64 ELF tests (workstream W30).
//!
//! Every test links the same objects with qld and with lld and compares
//! what the two produced *symbolically*: each address an instruction
//! computes — an `auipc`/`lui` pair, a branch, a `tp` offset, a GOT load —
//! is printed as `symbol+offset` (a GOT slot by the dynamic relocation that
//! fills it or the value it holds), so the comparison holds wherever each
//! linker placed things. Dynamic relocations and tags, symbol sizes, line
//! tables, `.eh_frame` ranges and DWARF ranges are compared the same way.
//! qld follows lld's relaxation decisions, so relaxed code must match
//! instruction for instruction, and label-difference tables byte for byte.
//!
//! The objects come from `clang --target=riscv64-linux-gnu` and are
//! freestanding: nothing here needs a RISC-V sysroot or can run the output
//! (the `riscv64-*` fixtures do, under qemu, in CI).
//!
//! Tools: `clang` with the RISC-V target, `ld.lld`, `llvm-objdump` with the
//! RISC-V target, `llvm-readelf` and `llvm-dwarfdump`, from `PATH` or from
//! `QLD_RISCV_CC`, `QLD_LLD`, `QLD_LLVM_OBJDUMP`. A test prints `SKIPPED:`
//! and passes when one is missing, unless `QLD_REQUIRE_RISCV_TOOLS=1`.

mod common;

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
    dwarfdump: PathBuf,
}

fn probe() -> Result<Tools, String> {
    let cc = tool("QLD_RISCV_CC", "clang").ok_or("no clang")?;
    let lld = tool("QLD_LLD", "ld.lld").ok_or("no ld.lld")?;
    let objdump = tool("QLD_LLVM_OBJDUMP", "llvm-objdump").ok_or("no llvm-objdump")?;
    let readelf = in_path("llvm-readelf").ok_or("no llvm-readelf")?;
    let dwarfdump = in_path("llvm-dwarfdump").ok_or("no llvm-dwarfdump")?;
    let version = Command::new(&objdump)
        .arg("--version")
        .output()
        .map_err(|e| e.to_string())?;
    if !String::from_utf8_lossy(&version.stdout).contains("riscv64") {
        return Err(format!("{} has no RISC-V target", objdump.display()));
    }
    let targets = Command::new(&cc)
        .arg("--print-targets")
        .output()
        .map_err(|e| e.to_string())?;
    if !String::from_utf8_lossy(&targets.stdout).contains("riscv64") {
        return Err(format!("{} has no RISC-V target", cc.display()));
    }
    Ok(Tools {
        cc,
        lld,
        objdump,
        readelf,
        dwarfdump,
    })
}

fn tools() -> Option<&'static Tools> {
    static TOOLS: OnceLock<Result<Tools, String>> = OnceLock::new();
    match TOOLS.get_or_init(probe) {
        Ok(tools) => Some(tools),
        Err(why) => {
            let required = std::env::var_os("QLD_REQUIRE_RISCV_TOOLS")
                .is_some_and(|v| !v.is_empty() && v != "0");
            assert!(!required, "QLD_REQUIRE_RISCV_TOOLS is set but {why}");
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

fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("riscv64-tests", name)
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

/// Compiles `source` (C, or assembly when `name` ends in `.s`) with the
/// RV64GC/LP64D defaults plus `extra`, into `object`.
fn compile(tools: &Tools, dir: &Path, name: &str, source: &str, object: &str, extra: &[&str]) {
    fs::write(dir.join(name), source).unwrap();
    let mut args = vec![
        "--target=riscv64-linux-gnu",
        "-mabi=lp64d",
        "-O2",
        "-g",
        "-ffreestanding",
        "-fno-stack-protector",
        "-c",
        name,
        "-o",
        object,
    ];
    // Line tables of relaxed assembly point outside the code in both
    // linkers' outputs, so they cannot be compared symbolically.
    if name.ends_with(".s") {
        args.retain(|a| *a != "-g");
    }
    if !extra.iter().any(|a| a.starts_with("-march=")) {
        args.push("-march=rv64gc");
    }
    args.extend_from_slice(extra);
    run_ok(dir, &tools.cc, &args);
}

/// Links with lld and qld into `<name>.lld` and `<name>.qld`.
fn link_both(tools: &Tools, dir: &Path, name: &str, args: &[&str]) -> (String, String) {
    let lld = format!("{name}.lld");
    let ours = format!("{name}.qld");
    let mut lld_args: Vec<&str> = vec!["--threads=2"];
    lld_args.extend_from_slice(args);
    lld_args.extend_from_slice(&["-o", &lld]);
    run_ok(dir, &tools.lld, &lld_args);
    let mut our_args: Vec<&str> = vec!["--threads=2"];
    our_args.extend_from_slice(args);
    our_args.extend_from_slice(&["-o", &ours]);
    run_ok(dir, Path::new(env!("CARGO_BIN_EXE_qld")), &our_args);
    (lld, ours)
}

fn hex(text: &str) -> Option<u64> {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

/// An immediate as `llvm-objdump` prints it: `0x1f`, `-0x8` or `12`.
fn imm(text: &str) -> Option<i64> {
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
    sections: Vec<Section>,
    tls: bool,
    /// The value of `__global_pointer$`, which `gp` holds.
    gp: Option<u64>,
    symbols: Vec<(u64, u64, String)>,
    tls_symbols: Vec<(u64, u64, String)>,
    plt: BTreeMap<u64, String>,
    dynrel: BTreeMap<u64, String>,
}

/// Dynamic relocations as `(place, type, rest)`.
fn dyn_relocs(tools: &Tools, dir: &Path, file: &str) -> Vec<(u64, String, String)> {
    let mut out = Vec::new();
    let mut dynamic = false;
    for line in run_ok(dir, &tools.readelf, &["-rW", file]).lines() {
        if line.starts_with("Relocation section") {
            dynamic = line.contains("'.rela.dyn'") || line.contains("'.rela.plt'");
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [place, _, kind, rest @ ..] = fields.as_slice() else {
            continue;
        };
        if !dynamic || place.len() != 16 || !kind.starts_with("R_RISCV_") {
            continue;
        }
        let Some(place) = hex(place) else { continue };
        let rest: Vec<&str> = match rest.first() {
            Some(value) if value.len() == 16 && rest.len() > 1 => rest.get(1..).unwrap().to_vec(),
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
                || name.starts_with('$')
            {
                continue;
            }
            let (Some(value), Some(size)) = (hex(value), imm(size)) else {
                continue;
            };
            let entry = (value, size as u64, (*name).to_string());
            if *kind == "TLS" {
                tls_symbols.push(entry);
            } else {
                symbols.push(entry);
            }
        }
        symbols.sort();
        tls_symbols.sort();
        let mut plt = BTreeMap::new();
        if sections.iter().any(|s| s.name == ".plt") {
            for line in run_ok(dir, &tools.objdump, &["-d", "-j", ".plt", file]).lines() {
                if let Some((address, rest)) = line.split_once(" <")
                    && let Some(name) = rest.strip_suffix("@plt>:")
                    && let Some(address) = hex(address)
                {
                    plt.insert(address, name.to_string());
                }
            }
        }
        let mut dynrel = BTreeMap::new();
        for (place, kind, rest) in dyn_relocs(tools, dir, file) {
            let what = if kind.ends_with("RELATIVE") {
                "addend".to_string()
            } else {
                rest
            };
            dynrel.entry(place).or_insert(format!("{kind} {what}"));
        }
        let gp = symbols
            .iter()
            .find(|(_, _, name)| name == "__global_pointer$")
            .map(|(value, _, _)| *value);
        Self {
            data,
            sections,
            tls,
            gp,
            symbols,
            tls_symbols,
            plt,
            dynrel,
        }
    }

    fn section_of(&self, address: u64) -> Option<&Section> {
        self.sections
            .iter()
            .rfind(|s| s.addr != 0 && s.addr <= address && address < s.addr + s.size.max(1))
    }

    fn word(&self, address: u64) -> Option<u64> {
        let s = self.section_of(address)?;
        if s.nobits {
            return None;
        }
        let at = (s.offset + address - s.addr) as usize;
        Some(u64::from_le_bytes(
            self.data.get(at..at + 8)?.try_into().ok()?,
        ))
    }

    fn symbolize(&self, address: u64, deref: bool) -> String {
        // Tombstones of dead code in debug sections (and their ends) are
        // nowhere in the image.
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
                    Some(word) => format!("GOT[{}]", self.symbolize(word, false)),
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

    fn end(&self, address: u64) -> String {
        format!("{}(end)", self.symbolize(address.wrapping_sub(1), false))
    }

    fn tls_symbolize(&self, offset: i64) -> String {
        let offset = offset as u64;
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
}

/// The disassembly of `file` with every computed address symbolized, one
/// block per symbol, blocks sorted by name.
fn listing(tools: &Tools, dir: &Path, file: &str) -> String {
    let image = Image::load(tools, dir, file);
    let text = run_ok(
        dir,
        &tools.objdump,
        &["-d", "--no-show-raw-insn", "-M", "no-aliases", file],
    );
    let mut blocks: Vec<Vec<String>> = Vec::new();
    let mut regs: BTreeMap<String, u64> = BTreeMap::new();
    for line in text.lines() {
        if let Some((address, rest)) = line.split_once(" <")
            && hex(address).is_some()
            && let Some(name) = rest.strip_suffix(">:")
        {
            // The default global pointer can be anywhere in the data window.
            if name.starts_with(".L") || name == "__global_pointer$" {
                continue;
            }
            regs.clear();
            blocks.push(vec![format!("{name}:")]);
            continue;
        }
        let Some((pc, insn)) = line.split_once(':') else {
            continue;
        };
        let Some(pc) = hex(pc.trim()) else { continue };
        let insn = insn.trim();
        let (op, args) = insn.split_once(char::is_whitespace).unwrap_or((insn, ""));
        // Padding (`.short 0x0000` after its raw bytes) depends on layout.
        if op.len() == 2 && hex(op).is_some() || op.starts_with('.') || op == "unimp" {
            continue;
        }
        let args = match args.find('<') {
            Some(at) => &args[..at],
            None => args,
        };
        let ops: Vec<String> = args
            .split(',')
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        let rest = |n: usize| ops.get(..n).unwrap_or_default().join(",");
        let text = if (op == "auipc" || op == "lui") && ops.len() == 2 {
            let mut upper = imm(&ops[1]).unwrap_or(0) & 0xfffff;
            if upper & 0x80000 != 0 {
                upper -= 0x100000;
            }
            let base = if op == "auipc" { pc } else { 0 };
            regs.insert(ops[0].clone(), base.wrapping_add((upper << 12) as u64));
            format!("{op} {}", ops[0])
        } else if matches!(
            op,
            "jal"
                | "c.j"
                | "c.jal"
                | "beq"
                | "bne"
                | "blt"
                | "bge"
                | "bltu"
                | "bgeu"
                | "c.beqz"
                | "c.bnez"
        ) && !ops.is_empty()
        {
            let target = imm(ops.last().unwrap()).unwrap_or(0) as u64;
            format!(
                "{op} {} {}",
                rest(ops.len() - 1),
                image.symbolize(target, true)
            )
        } else if let Some(last) = ops.last()
            && let Some((offset, base)) = last.strip_suffix(')').and_then(|l| l.split_once('('))
            && let Some(offset) = imm(offset)
        {
            let text = if let Some(value) = regs.get(base) {
                let target = value.wrapping_add(offset as u64);
                format!(
                    "{op} {} {}",
                    rest(ops.len() - 1),
                    image.symbolize(target, true)
                )
            } else if base == "tp" && image.tls {
                format!(
                    "{op} {} {}",
                    rest(ops.len() - 1),
                    image.tls_symbolize(offset)
                )
            } else if base == "gp"
                && let Some(gp) = image.gp
            {
                format!(
                    "{op} {} {}",
                    rest(ops.len() - 1),
                    image.symbolize(gp.wrapping_add(offset as u64), true)
                )
            } else {
                format!("{op} {}", ops.join(", "))
            };
            if !op.starts_with('s') && !op.starts_with("fs") && !op.starts_with("c.s") {
                regs.remove(&ops[0]);
            }
            text
        } else if (op == "addi" || op == "addiw") && ops.len() == 3 {
            let offset = imm(&ops[2]).unwrap_or(0);
            let text = if let Some(value) = regs.get(&ops[1]) {
                let target = value.wrapping_add(offset as u64);
                format!("{op} {} {}", ops[0], image.symbolize(target, true))
            } else if ops[1] == "tp" && image.tls {
                format!("{op} {} {}", ops[0], image.tls_symbolize(offset))
            } else if ops[1] == "gp"
                && let Some(gp) = image.gp
            {
                format!(
                    "{op} {} {}",
                    ops[0],
                    image.symbolize(gp.wrapping_add(offset as u64), true)
                )
            } else {
                format!("{op} {}", ops.join(", "))
            };
            regs.remove(&ops[0]);
            text
        } else {
            if let Some(first) = ops.first() {
                regs.remove(first);
            }
            format!("{op} {}", ops.join(", "))
        };
        match blocks.last_mut() {
            Some(block) => block.push(format!("  {text}")),
            None => blocks.push(vec![format!("  {text}")]),
        }
    }
    blocks.sort();
    blocks
        .iter()
        .map(|b| b.join("\n"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Dynamic relocations and tags, symbol sizes, line rows, FDE ranges and
/// DWARF ranges of `file`, symbolized.
fn metadata(tools: &Tools, dir: &Path, file: &str) -> String {
    let image = Image::load(tools, dir, file);
    let mut out = Vec::new();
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
    // an executable can be absent from lld's symbol table. The RISC-V
    // data window and exports are tested against GNU ld's formula.
    let always_defined = [
        "_DYNAMIC",
        "_edata",
        "__bss_start",
        "_end",
        "__DATA_BEGIN__",
        "__SDATA_BEGIN__",
        "__BSS_END__",
        "__global_pointer$",
    ];
    let mut sizes: Vec<String> = image
        .symbols
        .iter()
        .filter(|(_, _, name)| !always_defined.contains(&name.as_str()))
        .map(|(_, size, name)| format!("sym {name} size {size}"))
        .collect();
    sizes.sort();
    out.extend(sizes);
    let lines = run(dir, &tools.dwarfdump, &["--debug-line", file]);
    for line in String::from_utf8_lossy(&lines.stdout).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(address) = fields
            .first()
            .filter(|f| f.len() == 18)
            .and_then(|f| f.strip_prefix("0x"))
            .and_then(hex)
        else {
            continue;
        };
        let flags = fields.get(7..).unwrap_or_default().join(" ");
        let at = if flags.contains("end_sequence") {
            image.end(address)
        } else {
            image.symbolize(address, false)
        };
        out.push(format!(
            "line {at} {}:{} {flags}",
            fields.get(1).unwrap_or(&""),
            fields.get(2).unwrap_or(&"")
        ));
    }
    let frames = run(dir, &tools.dwarfdump, &["--eh-frame", file]);
    for line in String::from_utf8_lossy(&frames.stdout).lines() {
        if let Some((_, range)) = line.split_once(" pc=")
            && let Some((start, end)) = range.trim().split_once("...")
            && let (Some(start), Some(end)) = (hex(start), hex(end))
        {
            out.push(format!(
                "fde {}..{}",
                image.symbolize(start, false),
                image.end(end)
            ));
        }
    }
    let info = run(dir, &tools.dwarfdump, &["--debug-info", file]);
    for line in String::from_utf8_lossy(&info.stdout).lines() {
        for (attr, high) in [("DW_AT_low_pc", false), ("DW_AT_high_pc", true)] {
            if let Some((_, rest)) = line.split_once(attr)
                && let Some(value) = rest
                    .trim()
                    .strip_prefix("(0x")
                    .and_then(|v| v.strip_suffix(')'))
                    .and_then(hex)
            {
                let at = if high {
                    image.end(value)
                } else {
                    image.symbolize(value, false)
                };
                out.push(format!("info {attr} {at}"));
            }
        }
        if let Some((_, rest)) = line.split_once("[0x")
            && let Some((start, rest)) = rest.split_once(", 0x")
            && let Some((end, _)) = rest.split_once(')')
            && let (Some(start), Some(end)) = (hex(start), hex(end))
        {
            out.push(format!(
                "range {}..{}",
                image.symbolize(start, false),
                image.end(end)
            ));
        }
    }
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

/// The bytes of section `name` of `file`.
fn section_bytes(tools: &Tools, dir: &Path, file: &str, name: &str) -> Vec<u8> {
    let image = Image::load(tools, dir, file);
    let s = image
        .sections
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("{file} has no {name}"));
    image.data[s.offset as usize..(s.offset + s.size) as usize].to_vec()
}

/// The section names of `file`, in section header order.
fn section_names(tools: &Tools, dir: &Path, file: &str) -> Vec<String> {
    run_ok(dir, &tools.readelf, &["-SW", file])
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let (index, rest) = rest.split_once(']')?;
            index.trim().parse::<u32>().ok()?;
            rest.split_whitespace().next().map(str::to_string)
        })
        .collect()
}

const MAIN_C: &str = r#"
extern int far_func(int);
extern int near_func(int);
extern __thread int tls_ext;
static __thread int tls_local = 3;
__thread int tls_big[1024] = {1};
int data_var = 5;
int bss_var;
static const char *strs[] = {"a", "bb", "ccc"};
int switchy(int x) {
  switch (x) {
    case 0: return near_func(1);
    case 1: return far_func(2);
    case 2: return 7;
    case 3: return 99;
    case 4: return data_var;
    case 5: return bss_var;
    case 6: return tls_local;
    default: return 0;
  }
}
__attribute__((aligned(64))) int aligned_fn(int x) { return x + tls_big[1000] + tls_ext; }
int tail(int x) { return near_func(x + 1); }
void _start(void) {
  __asm__ volatile(".option push\n.option norelax\nlla gp, __global_pointer$\n.option pop");
  int r = switchy(3) + aligned_fn(2) + tail(4) + (int)strs[1][0];
  for (;;) __asm__ volatile("" :: "r"(r));
}
"#;

const OTHER_C: &str = r#"
__thread int tls_ext = 9;
int near_func(int x) { return x * 2; }
"#;

/// More than jal's 1 MiB away from everything before it.
const FAR_S: &str = r#"
    .text
    .space 0x200000
    .globl far_func
    .type far_func,@function
far_func:
    addi a0, a0, -1
    ret
    .size far_func, .-far_func
"#;

#[test]
fn static_links_match_lld() {
    let tools = require!();
    let dir = scratch("static");
    compile(tools, &dir, "main.c", MAIN_C, "main.o", &[]);
    compile(tools, &dir, "other.c", OTHER_C, "other.o", &[]);
    compile(tools, &dir, "far.s", FAR_S, "far.o", &[]);
    compile(
        tools,
        &dir,
        "main.c",
        MAIN_C,
        "main-norelax.o",
        &["-mno-relax"],
    );
    compile(
        tools,
        &dir,
        "main.c",
        MAIN_C,
        "main-align.o",
        &["-falign-functions=16", "-falign-loops=16"],
    );
    compile(
        tools,
        &dir,
        "main.c",
        MAIN_C,
        "main-norvc.o",
        &["-march=rv64g"],
    );
    for (name, args) in [
        ("relaxed", &["-static", "main.o", "other.o", "far.o"][..]),
        (
            "norelax",
            &["-static", "main-norelax.o", "other.o", "far.o"],
        ),
        (
            "ld-norelax",
            &["-static", "--no-relax", "main.o", "other.o", "far.o"],
        ),
        ("align", &["-static", "main-align.o", "other.o", "far.o"]),
        ("norvc", &["-static", "main-norvc.o", "other.o", "far.o"]),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        assert_same(tools, &dir, &lld, &ours);
    }
    // Relaxation happened: the near tail call is a `c.j`, the far call
    // kept its `auipc`, and a local-exec address fitting 12 bits is `tp`
    // plus an immediate.
    let code = listing(tools, &dir, "relaxed.qld");
    assert!(code.contains("c.j  near_func"), "{code}");
    assert!(code.contains("jal ra near_func"), "{code}");
    assert!(code.contains("addi a0 TLS(tls_big)"), "{code}");
    // The ELF header keeps the objects' ABI flags.
    let header = run_ok(&dir, &tools.readelf, &["-h", "relaxed.qld"]);
    assert!(header.contains("RVC, double-float ABI"), "{header}");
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
int (*fp)(int) = lib_func;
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

const IFUNC_C: &str = r#"
static int impl_one(void) { return 1; }
static int impl_two(void) { return 2; }
static void *resolve_pick(void) { return (void *)impl_two; }
int pick(void) __attribute__((ifunc("resolve_pick")));
int (*pointer)(void) = pick;
static int unused_one(void) { return impl_one(); }
int (*keep)(void) = unused_one;
void _start(void) {
  int r = pick() + pointer();
  for (;;) __asm__ volatile("" :: "r"(r));
}
"#;

#[test]
fn dynamic_links_match_lld() {
    let tools = require!();
    let dir = scratch("dynamic");
    compile(tools, &dir, "lib.c", LIB_C, "lib.o", &["-fPIC"]);
    compile(
        tools,
        &dir,
        "lib.c",
        LIB_C,
        "lib-desc.o",
        &["-fPIC", "-mtls-dialect=desc"],
    );
    compile(tools, &dir, "dep.c", DEP_C, "dep.o", &["-fPIC"]);
    compile(tools, &dir, "exe.c", EXE_C, "exe-pie.o", &["-fPIE"]);
    compile(
        tools,
        &dir,
        "exe.c",
        EXE_C,
        "exe-desc.o",
        &["-fPIE", "-mtls-dialect=desc"],
    );
    compile(tools, &dir, "exe.c", EXE_C, "exe-nopic.o", &["-fno-pic"]);
    compile(tools, &dir, "ifunc.c", IFUNC_C, "ifunc.o", &["-fPIE"]);
    compile(
        tools,
        &dir,
        "tga.c",
        "void *__tls_get_addr(void *p) { return p; }\n",
        "tga.o",
        &[],
    );
    run_ok(
        &dir,
        &tools.lld,
        &[
            "-shared",
            "dep.o",
            "-soname",
            "libdep.so",
            "-o",
            "libdep.so",
        ],
    );
    for (name, args) in [
        (
            "libfoo.so",
            &["-shared", "lib.o", "libdep.so", "-soname", "libfoo.so"][..],
        ),
        (
            "libdesc.so",
            &[
                "-shared",
                "lib-desc.o",
                "libdep.so",
                "-soname",
                "libdesc.so",
            ],
        ),
        (
            "libnow.so",
            &[
                "-shared",
                "-z",
                "now",
                "lib.o",
                "libdep.so",
                "-soname",
                "libnow.so",
            ],
        ),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        assert_same(tools, &dir, &lld, &ours);
    }
    fs::copy(dir.join("libfoo.so.lld"), dir.join("libfoo.so")).unwrap();
    fs::copy(dir.join("libdesc.so.lld"), dir.join("libdesc.so")).unwrap();
    for (name, args) in [
        (
            "pie",
            &[
                "-pie",
                "--allow-shlib-undefined",
                "exe-pie.o",
                "libfoo.so",
                "libdep.so",
            ][..],
        ),
        (
            "piedesc",
            &["-pie", "exe-desc.o", "libdesc.so", "libdep.so"],
        ),
        (
            "nopie",
            &[
                "--allow-shlib-undefined",
                "exe-nopic.o",
                "libfoo.so",
                "libdep.so",
            ],
        ),
        (
            "static-gd",
            &["-static", "exe-pie.o", "dep.o", "lib.o", "tga.o"],
        ),
        (
            "static-desc",
            &["-static", "exe-desc.o", "dep.o", "lib-desc.o"],
        ),
        ("static-ifunc", &["-static", "ifunc.o"]),
        ("pie-ifunc", &["-pie", "ifunc.o"]),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        assert_same(tools, &dir, &lld, &ours);
    }
    // The PLT is the psABI's, and TLS descriptors relax: to initial-exec
    // against a library's variable, to local-exec for the executable's.
    let pie = listing(tools, &dir, "piedesc.qld");
    assert!(pie.contains("GOT[R_RISCV_TLS_TPREL64 lib_tls"), "{pie}");
    assert!(pie.contains("TLS(exe_tls)"), "{pie}");
    let lib = run_ok(&dir, &tools.readelf, &["-rW", "libdesc.so.qld"]);
    assert!(lib.contains("R_RISCV_TLSDESC"), "{lib}");
}

/// A deterministic generator (xorshift) for the stress test.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

/// Assembly with calls and tail calls around the `jal` and `c.j` limits,
/// alignment directives, local-exec TLS accesses, branches over relaxed
/// calls and label differences in data.
fn stress_source(seed: u64, count: usize, rvc: bool) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut out = String::from(".option relax\n.section .tbss,\"awT\",@nobits\n.p2align 3\n");
    for i in 0..8 {
        out += &format!("tv{i}: .zero {}\n", rng.pick(&[4, 8, 1024, 4096]));
    }
    out += ".text\n";
    let names: Vec<String> = (0..count).map(|i| format!("f{i}")).collect();
    for name in &names {
        out += &format!(".globl {name}\n.type {name},@function\n");
        if rng.below(10) < 3 {
            out += &format!(".p2align {}\n", rng.pick(&[2, 3, 4, 5, 6]));
        }
        out += &format!("{name}:\n");
        for _ in 0..=rng.below(6) {
            let target = rng.pick(&names).clone();
            match rng.below(10) {
                0..=3 => out += &format!("  call {target}\n"),
                4 => out += &format!("  tail {target}\n"),
                5 => {
                    let tv = rng.below(8);
                    out += &format!(
                        "  lui a1, %tprel_hi(tv{tv})\n  add a1, a1, tp, %tprel_add(tv{tv})\n  lw a0, %tprel_lo(tv{tv})(a1)\n"
                    );
                }
                6 => {
                    out += &format!(".p2align {}\n  addi a0, a0, 1\n", rng.pick(&[2, 3, 4]));
                }
                7 => out += &format!("  lla a2, {target}\n"),
                8 if rvc => out += "  c.addi a0, 1\n",
                8 => out += "  addi a0, a0, 1\n",
                _ => out += &format!("  beqz a0, 4f\n  call {target}\n4:\n"),
            }
        }
        let gap = *rng.pick(&[0, 0, 0, 16, 2000, 3000, 70000, 300_000]);
        if gap != 0 {
            out += &format!("  .space {gap}\n");
        }
        out += &format!("  ret\n.size {name}, .-{name}\n");
    }
    out += ".section .rodata\ntable:\n";
    for pair in names.chunks(2) {
        if let [a, b] = pair {
            out += &format!("  .word {b} - {a}\n  .uleb128 {b} - {a}\n  .byte 0\n");
        }
    }
    out
}

#[test]
fn relaxation_stress_matches_lld() {
    let tools = require!();
    let dir = scratch("stress");
    compile(
        tools,
        &dir,
        "start.s",
        ".globl _start\n_start: call f0\n j _start\n",
        "start.o",
        &[],
    );
    for seed in 1..=10u64 {
        let march = if seed > 7 {
            "-march=rv64g"
        } else {
            "-march=rv64gc"
        };
        let source = format!("s{seed}.s");
        let object = format!("s{seed}.o");
        compile(
            tools,
            &dir,
            &source,
            &stress_source(seed, 120, seed <= 7),
            &object,
            &[march],
        );
        let (lld, ours) = link_both(
            tools,
            &dir,
            &format!("s{seed}"),
            &["-static", "start.o", &object],
        );
        assert_same(tools, &dir, &lld, &ours);
        // Label differences across relaxed code, byte for byte, and the
        // same amount of code deleted.
        assert_eq!(
            section_bytes(tools, &dir, &lld, ".rodata"),
            section_bytes(tools, &dir, &ours, ".rodata"),
            "seed {seed}: label differences"
        );
        assert_eq!(
            section_bytes(tools, &dir, &lld, ".text").len(),
            section_bytes(tools, &dir, &ours, ".text").len(),
            "seed {seed}: relaxed size"
        );
    }
}

#[test]
fn attributes_are_merged() {
    let tools = require!();
    let dir = scratch("attributes");
    compile(
        tools,
        &dir,
        "a.c",
        "int a(void) { return 1; }\n",
        "a.o",
        &[],
    );
    compile(
        tools,
        &dir,
        "b.c",
        "int b(int x) { return x << 3; }\nvoid _start(void) { for (;;); }\n",
        "b.o",
        &["-march=rv64gc_zba_zbb"],
    );
    let (lld, ours) = link_both(tools, &dir, "attrs", &["-static", "a.o", "b.o"]);
    let arch = |file: &str| {
        run_ok(&dir, &tools.readelf, &["-A", file])
            .lines()
            .find(|l| l.contains("TagName: arch"))
            .map(str::to_string)
            .and_then(|_| {
                run_ok(&dir, &tools.readelf, &["-A", file])
                    .lines()
                    .find(|l| l.trim_start().starts_with("Value: rv64"))
                    .map(|l| l.trim().to_string())
            })
            .unwrap_or_default()
    };
    let expected = arch(&lld);
    assert!(expected.contains("zba"), "{expected}");
    assert_eq!(arch(&ours), expected);
    let segments = run_ok(&dir, &tools.readelf, &["-lW", &ours]);
    assert!(
        segments.contains("RISCV_ATTRIBUTES") || segments.contains("ATTRIBUTES"),
        "{segments}"
    );
}

#[test]
fn incompatible_float_abis_are_rejected() {
    let tools = require!();
    let dir = scratch("abi");
    compile(
        tools,
        &dir,
        "a.c",
        "void _start(void) { for (;;); }\n",
        "a.o",
        &[],
    );
    fs::write(dir.join("b.c"), "int b(void) { return 2; }\n").unwrap();
    run_ok(
        &dir,
        &tools.cc,
        &[
            "--target=riscv64-linux-gnu",
            "-march=rv64gc",
            "-mabi=lp64",
            "-c",
            "b.c",
            "-o",
            "b.o",
        ],
    );
    let output = run(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-static", "a.o", "b.o", "-o", "out"],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("floating-point ABI"), "{stderr}");
}

/// The relocations of `.rela.text` in `file`, each place symbolized.
fn emitted_relocs(tools: &Tools, dir: &Path, file: &str) -> Vec<String> {
    let image = Image::load(tools, dir, file);
    let text = run_ok(dir, &tools.readelf, &["-rW", file]);
    let mut in_text = false;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with("Relocation section") {
            in_text = line.contains("'.rela.text'");
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [place, _, kind, rest @ ..] = fields.as_slice() else {
            continue;
        };
        let Some(place) = hex(place).filter(|_| in_text && place.len() == 16) else {
            continue;
        };
        let symbol = match rest {
            [_, name, ..] => (*name).to_string(),
            _ => String::new(),
        };
        out.push(format!("{} {kind} {symbol}", image.symbolize(place, false)));
    }
    out
}

#[test]
fn other_output_kinds_match_lld() {
    let tools = require!();
    let dir = scratch("kinds");
    compile(
        tools,
        &dir,
        "main.c",
        MAIN_C,
        "main.o",
        &["-ffunction-sections"],
    );
    compile(tools, &dir, "other.c", OTHER_C, "other.o", &[]);
    compile(tools, &dir, "far.s", FAR_S, "far.o", &[]);
    fs::write(
        dir.join("script.ld"),
        "SECTIONS {\n  . = 0x80000000;\n  .text : { *(.text .text.*) }\n  .rodata : { *(.rodata .rodata.*) }\n  .sdata : { __global_pointer$ = . + 0x800; *(.sdata .sdata.*) }\n  .data : { *(.data .data.*) }\n  .tdata : { *(.tdata .tdata.*) }\n  .tbss : { *(.tbss .tbss.*) }\n  .bss : { *(.bss .bss.*) }\n}\n",
    )
    .unwrap();
    for (name, args) in [
        (
            "gc",
            &["-static", "--gc-sections", "main.o", "other.o", "far.o"][..],
        ),
        (
            "script",
            &["-static", "-T", "script.ld", "main.o", "other.o", "far.o"],
        ),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        assert_same(tools, &dir, &lld, &ours);
    }

    // `--emit-relocs` writes the relocations at their relaxed places, with
    // the types of the relaxed instructions.
    let (lld, ours) = link_both(
        tools,
        &dir,
        "emit",
        &["-static", "--emit-relocs", "main.o", "other.o", "far.o"],
    );
    assert_same(tools, &dir, &lld, &ours);
    let expected = emitted_relocs(tools, &dir, &lld);
    assert!(expected.iter().any(|r| r.contains("R_RISCV_RVC_JUMP")));
    assert_eq!(emitted_relocs(tools, &dir, &ours), expected);

    // `-r` keeps the ABI flags and merges the attributes; its output links
    // as the objects did.
    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["-r", "main.o", "other.o", "-o", "partial.o"],
    );
    let header = run_ok(&dir, &tools.readelf, &["-h", "partial.o"]);
    assert!(header.contains("RVC, double-float ABI"), "{header}");
    let attributes = run_ok(&dir, &tools.readelf, &["-A", "partial.o"]);
    assert_eq!(
        attributes.matches("TagName: arch").count(),
        1,
        "{attributes}"
    );
    let (lld, ours) = link_both(tools, &dir, "partial", &["-static", "partial.o", "far.o"]);
    assert_same(tools, &dir, &lld, &ours);
}

const SMALL_DATA_C: &str = r#"
int counter = 1;
short flags = 2;
static int hidden_total;
long big_table[512];
int small_array[2];
int bump(int x) { counter += x; hidden_total += flags; return counter + small_array[1]; }
long peek(int i) { return big_table[i]; }
void _start(void) {
  __asm__ volatile(".option push\n.option norelax\nlla gp, __global_pointer$\n.option pop");
  long r = bump(3) + peek(7) + hidden_total;
  for (;;) __asm__ volatile("" :: "r"(r));
}
"#;

#[test]
fn default_data_window_and_exports() {
    let tools = require!();
    let dir = scratch("data-window");
    // A short block fits from .data, a medium one reaches back from the
    // end of .bss, and a long one needs the full range from .sdata.
    for (name, bss) in [("short", 32), ("middle", 3072), ("long", 8192)] {
        let source = format!(
            r#".text
.globl _start
_start: ret
.data
.zero 2048
.section .sdata,"aw",@progbits
.quad 42
.bss
.zero {bss}
"#
        );
        compile(tools, &dir, "data.s", &source, "data.o", &[]);
        run_ok(
            &dir,
            Path::new(env!("CARGO_BIN_EXE_qld")),
            &["-pie", "-E", "data.o", "-o", name],
        );
        let image = Image::load(tools, &dir, name);
        let start = |n: &str| image.sections.iter().find(|s| s.name == n).unwrap().addr;
        let end = start(".bss") + bss;
        let gp = match name {
            "short" => start(".data") + 2048,
            "middle" => end - 2048,
            _ => start(".sdata") + 2048,
        };
        let table = run_ok(&dir, &tools.readelf, &["-sW", name]);
        for (symbol, expected) in [
            ("__DATA_BEGIN__", start(".data")),
            ("__SDATA_BEGIN__", start(".sdata")),
            ("__BSS_END__", end),
            ("__global_pointer$", gp),
        ] {
            let mut seen = 0;
            for line in table
                .lines()
                .filter(|l| l.split_whitespace().last() == Some(symbol))
            {
                let fields: Vec<_> = line.split_whitespace().collect();
                assert_eq!(hex(fields[1]), Some(expected), "{name}: {line}");
                assert_eq!(fields[6] == "ABS", symbol == "__global_pointer$", "{line}");
                seen += 1;
            }
            assert_eq!(seen, 2, "{symbol} in .dynsym and .symtab: {table}");
        }
    }
}

#[test]
fn global_pointer_relaxation_matches_lld() {
    let tools = require!();
    let dir = scratch("gp");
    compile(
        tools,
        &dir,
        "small.c",
        SMALL_DATA_C,
        "small.o",
        &["-fno-pic", "-mcmodel=medlow", "-msmall-data-limit=8"],
    );
    for (name, args) in [
        ("default", &["-static", "small.o"][..]),
        (
            "no-relax",
            &["-static", "--relax-gp", "--no-relax", "small.o"],
        ),
    ] {
        let (lld, ours) = link_both(tools, &dir, name, args);
        assert_same(tools, &dir, &lld, &ours);
    }
    // With `--relax-gp`, `lui` + `%lo` pairs of data within 2 KiB of
    // `__global_pointer$` become `gp`-relative accesses to the same
    // variables. `.sbss` follows `.sdata` in both linkers (and in GNU
    // ld), ahead of the 4 KiB of `.bss`, so both reach the same variables.
    let (lld, ours) = link_both(
        tools,
        &dir,
        "relax-gp",
        &["-static", "--relax-gp", "small.o"],
    );
    assert_same(tools, &dir, &lld, &ours);
    for file in [&lld, &ours] {
        let names = section_names(tools, &dir, file);
        let at = |name: &str| {
            names
                .iter()
                .position(|n| n == name)
                .unwrap_or_else(|| panic!("{file} has no {name}: {names:?}"))
        };
        assert_eq!(at(".sbss"), at(".sdata") + 1, "{file}: {names:?}");
        assert!(at(".sbss") < at(".bss"), "{file}: {names:?}");
    }
    // The `.sbss` variables are addressed from `gp`: no `lui` is left for
    // them, which was not so with `.bss` between the two.
    let code = listing(tools, &dir, &ours);
    for line in code.lines().filter(|l| l.starts_with("  lui ")) {
        assert!(
            !line.contains("hidden_total") && !line.contains("small_array"),
            "{line}\n{code}"
        );
    }
    let without_lui = |file: &str| {
        listing(tools, &dir, file)
            .lines()
            .filter(|l| !l.starts_with("  lui ") && !l.starts_with("  c.j "))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(without_lui(&ours), without_lui("default.qld"));
    let objdump = run_ok(&dir, &tools.objdump, &["-d", &ours]);
    assert!(objdump.contains("(gp)"), "{objdump}");
    let lui = |file: &str| listing(tools, &dir, file).matches("  lui ").count();
    assert!(lui(&ours) < lui("default.qld"));
}

/// A call that relaxes, then a label; `.data` points at the label once by
/// name and once as `.text` plus its offset (a section symbol, as some
/// assemblers write local references).
const SECTION_SYMBOL_S: &str = r#"
    .option norvc
    .text
    .globl _start
_start:
    call callee
    nop
target:
    j _start
callee:
    ret
    .data
    .globl by_name
by_name:
    .quad target
    .globl by_section
by_section:
    .reloc ., R_RISCV_64, .text+12
    .quad 0
"#;

#[test]
fn section_symbol_offsets_follow_relaxation() {
    let tools = require!();
    let dir = scratch("section-symbol");
    compile(tools, &dir, "s.s", SECTION_SYMBOL_S, "s.o", &[]);
    let ours = "s.qld";
    run_ok(
        &dir,
        Path::new(env!("CARGO_BIN_EXE_qld")),
        &["--threads=2", "-static", "s.o", "-o", ours],
    );
    let image = Image::load(tools, &dir, ours);
    let word = |name: &str| {
        let (value, _, _) = image
            .symbols
            .iter()
            .find(|(_, _, n)| n == name)
            .unwrap_or_else(|| panic!("no {name}"));
        image.word(*value).unwrap()
    };
    // The call shrank to a `jal`, so `target` moved back four bytes, and
    // both references follow it.
    assert_eq!(word("by_section"), word("by_name"));
    let code = listing(tools, &dir, ours);
    assert!(code.contains("jal ra callee"), "{code}");
}

/// A library whose function has a non-standard calling convention.
const VARIANT_LIB_S: &str = r#"
    .text
    .globl vfunc
    .type vfunc,@function
    .variant_cc vfunc
vfunc:
    ret
    .size vfunc, .-vfunc
    .globl plain
    .type plain,@function
plain:
    ret
    .size plain, .-plain
"#;

/// A caller of it: the assembler marks the reference as well.
const VARIANT_CALL_S: &str = r#"
    .text
    .globl _start
    .type _start,@function
    .variant_cc vfunc
_start:
    call vfunc@plt
    call plain@plt
    ret
    .size _start, .-_start
"#;

/// A caller of standard functions only.
const PLAIN_CALL_S: &str = r#"
    .text
    .globl _start
    .type _start,@function
_start:
    call plain@plt
    ret
    .size _start, .-_start
"#;

/// The `.dynsym` line of `name`.
fn dynsym_line(tools: &Tools, dir: &Path, file: &str, name: &str) -> String {
    run_ok(dir, &tools.readelf, &["--dyn-syms", "-W", file])
        .lines()
        .find(|l| l.split_whitespace().last() == Some(name))
        .unwrap_or_else(|| panic!("{file} has no dynamic symbol {name}"))
        .to_string()
}

/// `DT_RISCV_VARIANT_CC` is written when a symbol with a lazy PLT entry is
/// marked `STO_RISCV_VARIANT_CC`, and the mark stays in `.dynsym`, where
/// the dynamic linker reads it: such a function must be bound at load
/// time.
#[test]
fn variant_cc_is_announced() {
    let tools = require!();
    let dir = scratch("variant-cc");
    compile(tools, &dir, "lib.s", VARIANT_LIB_S, "lib.o", &["-fPIC"]);
    compile(tools, &dir, "call.s", VARIANT_CALL_S, "call.o", &["-fPIC"]);
    compile(tools, &dir, "plain.s", PLAIN_CALL_S, "plain.o", &["-fPIC"]);
    let has_tag =
        |file: &str| run_ok(&dir, &tools.readelf, &["-dW", file]).contains("RISCV_VARIANT_CC");
    let marked =
        |file: &str, name: &str| dynsym_line(tools, &dir, file, name).contains("VARIANT_CC");
    let both = |name: &str, args: &[&str]| {
        let (lld, ours) = link_both(tools, &dir, name, args);
        [lld, ours]
    };

    // The library only defines the function: the mark, and no tag.
    let lib = both("libv", &["-shared", "-soname=libv.so", "lib.o"]);
    for file in &lib {
        assert!(marked(file, "vfunc"), "{file}");
        assert!(!marked(file, "plain"), "{file}");
        assert!(!has_tag(file), "{file}");
    }
    let lib = lib[0].as_str();

    // An executable calling it through the PLT; the definition is the
    // library's.
    for file in both("exe", &["-pie", "call.o", lib]) {
        assert!(has_tag(&file), "{file}");
        assert!(marked(&file, "vfunc"), "{file}");
        assert!(!marked(&file, "plain"), "{file}");
    }
    // The same with nothing defining it: the reference alone is marked.
    for file in both("undef", &["-shared", "call.o"]) {
        assert!(has_tag(&file), "{file}");
        assert!(marked(&file, "vfunc"), "{file}");
    }
    // A library calling its own preemptible function.
    for file in both("own", &["-shared", "call.o", "lib.o"]) {
        assert!(has_tag(&file), "{file}");
        assert!(marked(&file, "vfunc"), "{file}");
    }
    // Bound locally, there is no PLT entry and no tag.
    for file in both("symbolic", &["-shared", "-Bsymbolic", "call.o", "lib.o"]) {
        assert!(!has_tag(&file), "{file}");
    }
    // Standard functions only.
    for file in both("plain", &["-pie", "plain.o", lib]) {
        assert!(!has_tag(&file), "{file}");
        assert!(!marked(&file, "plain"), "{file}");
    }
}

/// One program header line of `readelf -lW`: offset, file and memory size.
fn attributes_segment(tools: &Tools, dir: &Path, file: &str) -> Option<(u64, u64, u64)> {
    run_ok(dir, &tools.readelf, &["-lW", file])
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [kind, offset, _vaddr, _paddr, filesz, memsz, ..] = fields.as_slice() else {
                return None;
            };
            // `ATTRIBUTES` (llvm-readelf) or `RISCV_ATTRIBUT` (binutils).
            if !kind.contains("ATTRIBUT") {
                return None;
            }
            Some((hex(offset)?, hex(filesz)?, hex(memsz)?))
        })
}

/// Under a linker script without `PHDRS`, `PT_RISCV_ATTRIBUTES` covers
/// `.riscv.attributes` as it does in the default layout; with `PHDRS`,
/// the script's segments are all there are.
#[test]
fn attributes_segment_under_a_script() {
    let tools = require!();
    let dir = scratch("attributes-script");
    compile(
        tools,
        &dir,
        "a.c",
        "int v = 1;\nint z;\nvoid _start(void) { for (;;) z += v; }\n",
        "a.o",
        &[],
    );
    fs::write(
        dir.join("plain.ld"),
        "SECTIONS {\n  . = 0x10000 + SIZEOF_HEADERS;\n  .text : { *(.text*) }\n  \
         . = ALIGN(0x1000);\n  .data : { *(.data*) *(.sdata*) }\n  \
         .bss : { *(.sbss*) *(.bss*) }\n}\n",
    )
    .unwrap();
    fs::write(
        dir.join("phdrs.ld"),
        "PHDRS { all PT_LOAD FILEHDR PHDRS; }\nSECTIONS {\n  . = 0x10000 + SIZEOF_HEADERS;\n  \
         .text : { *(.text*) } :all\n  .data : { *(.data*) *(.sdata*) }\n  \
         .bss : { *(.sbss*) *(.bss*) }\n}\n",
    )
    .unwrap();
    let section = |file: &str| {
        let image = Image::load(tools, &dir, file);
        let s = image
            .sections
            .iter()
            .find(|s| s.name == ".riscv.attributes")
            .unwrap_or_else(|| panic!("{file} has no .riscv.attributes"));
        (s.offset, s.size)
    };
    let (lld, ours) = link_both(tools, &dir, "plain", &["-static", "-T", "plain.ld", "a.o"]);
    for file in [&lld, &ours] {
        let (offset, size) = section(file);
        assert_ne!(size, 0, "{file}");
        assert_eq!(
            attributes_segment(tools, &dir, file),
            Some((offset, size, size)),
            "{file}"
        );
    }
    // The same segment as without the script.
    let (_, default) = link_both(tools, &dir, "default", &["-static", "a.o"]);
    let (offset, size) = section(&default);
    assert_eq!(
        attributes_segment(tools, &dir, &default),
        Some((offset, size, size))
    );
    // (lld adds the segment to the script's; GNU ld does not.)
    let (_, ours) = link_both(tools, &dir, "phdrs", &["-static", "-T", "phdrs.ld", "a.o"]);
    assert_eq!(attributes_segment(tools, &dir, &ours), None);
    let headers = run_ok(&dir, &tools.readelf, &["-lW", &ours]);
    assert!(headers.contains("There are 1 program headers"), "{headers}");
}

const IPLT_C: &str = r#"
static int one(void) { return 1; }
static int two(void) { return 2; }
volatile int which;
/* Not a constant, or the compiler calls the result directly. */
static void *pick(void) { return which ? two : one; }
int chosen(void) __attribute__((ifunc("pick")));
/* Two, so that the 24-byte relocations end on `.plt`'s 16-byte alignment. */
int other(void) __attribute__((ifunc("pick")));
__attribute__((section(".init_array"), used)) static void *const first = (void *)one;
__attribute__((section(".fini_array"), used)) static void *const last = (void *)one;
extern const char __rela_iplt_start[], __rela_iplt_end[];
extern const char __init_array_start[], __init_array_end[];
long _start(void) {
  return (__rela_iplt_end - __rela_iplt_start) + (__init_array_end - __init_array_start)
      + chosen() + other();
}
"#;

/// A symbol that ends a section belongs to it, not to the section that
/// starts at the same address: `__rela_iplt_end` to `.rela.plt` (or
/// wherever the linker keeps `IRELATIVE` relocations) and
/// `__init_array_end` to `.init_array`, as in GNU ld and lld.
#[test]
fn end_symbols_keep_their_section() {
    let tools = require!();
    let dir = scratch("end-symbols");
    compile(tools, &dir, "iplt.c", IPLT_C, "iplt.o", &["-fno-pic"]);
    let (lld, ours) = link_both(tools, &dir, "iplt", &["-static", "iplt.o"]);
    // `name` → (value, the name of its section).
    let symbol = |file: &str, name: &str| {
        let names = section_names(tools, &dir, file);
        let line = run_ok(&dir, &tools.readelf, &["-sW", file])
            .lines()
            .find(|l| l.split_whitespace().last() == Some(name))
            .unwrap_or_else(|| panic!("{file} has no {name}"))
            .to_string();
        let fields: Vec<&str> = line.split_whitespace().collect();
        let value = hex(fields[1]).unwrap();
        let index: usize = fields[6]
            .parse()
            .unwrap_or_else(|_| panic!("{file}: {name} has no section: {line}"));
        (value, names[index].clone())
    };
    for file in [&lld, &ours] {
        let image = Image::load(tools, &dir, file);
        for (start, end) in [
            ("__rela_iplt_start", "__rela_iplt_end"),
            ("__init_array_start", "__init_array_end"),
        ] {
            let (from, holder) = symbol(file, start);
            let (to, end_holder) = symbol(file, end);
            assert!(to > from, "{file}: {start}..{end} is empty");
            assert_eq!(end_holder, holder, "{file}: {end}");
            let s = image.sections.iter().find(|s| s.name == holder).unwrap();
            assert_eq!((from, to), (s.addr, s.addr + s.size), "{file}: {holder}");
        }
    }
    // In qld's layout another section starts right where each one ends,
    // which is what used to claim the symbol.
    let image = Image::load(tools, &dir, &ours);
    for end in ["__rela_iplt_end", "__init_array_end"] {
        let (to, _) = symbol(&ours, end);
        assert!(
            image.sections.iter().any(|s| s.addr == to && s.size != 0),
            "nothing starts at {end}"
        );
    }
}
