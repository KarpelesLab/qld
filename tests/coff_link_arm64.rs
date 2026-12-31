//! Integration tests for ARM64 PE32+ output (workstream W33).
//!
//! No MinGW toolchain for ARM64 is needed: the inputs are the prebuilt
//! objects in `tests/data/coff_link` (see `generate.sh` there) — a
//! freestanding program that calls kernel32 through an `llvm-dlltool`
//! import library, branches that need range-extension thunks, packed and
//! unpacked unwind data, and TLS reached through `SECREL` relocations —
//! plus a padding object this file writes. The images are checked with
//! `llvm-readobj` and `llvm-objdump`, and compared with lld's (`ld.lld -m
//! arm64pe`, the linker llvm-mingw uses) when it is installed.
//!
//! The `arm64ec_*` tests do the same for ARM64EC images, with fixtures of
//! that machine and `ld.lld -m arm64ecpe`.
//!
//! The fixtures marked `RUN ON WINDOWS` are what the `pe-windows-arm64` CI
//! job executes on a Windows on ARM runner.
//!
//! A test prints `SKIPPED:` and passes when a tool it needs is missing,
//! unless `QLD_REQUIRE_COFF_TOOLS` is set.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use qld::args::{InputAttrs, InputKind, LinkOptions, OutputBuffer, OutputKind, PeHybrid};
use qld::coff::PeOptions;
use qld::diag::Collect;
use qld::target::{Architecture, BinaryFormat, Endianness, OperatingSystem, PointerWidth, Target};

/// Reports a skipped check, or fails when `QLD_REQUIRE_COFF_TOOLS` is set.
fn skip(reason: &str) {
    if std::env::var_os("QLD_REQUIRE_COFF_TOOLS").is_some_and(|v| !v.is_empty() && v != "0") {
        panic!("required tool unavailable: {reason}");
    }
    println!("SKIPPED: {reason}");
}

/// Finds `name` in `PATH`, trying the `.exe` spelling on Windows.
fn tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let names = [name.to_owned(), format!("{name}.exe")];
    std::env::split_paths(&path)
        .flat_map(|dir| names.clone().map(|name| dir.join(name)))
        .find(|candidate| candidate.is_file())
}

/// A fresh, empty directory for one test.
fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("coff-link", name)
}

/// A prebuilt fixture from `tests/data/coff_link`.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/coff_link")
        .join(name)
}

/// Runs an LLVM tool on files in `dir`, or reports it missing.
fn llvm(program: &str, args: &[&str], dir: &Path) -> Option<String> {
    let output = match Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            skip(&format!("{program} unavailable: {error}"));
            return None;
        }
    };
    if !output.status.success() {
        skip(&format!(
            "`{program} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The reference linker, when it is installed: lld's GNU-style driver.
fn lld() -> Option<String> {
    ["ld.lld", "ld.lld-23", "ld.lld-22"]
        .into_iter()
        .find(|name| tool(name).is_some())
        .map(str::to_owned)
}

/// GNU ld's `arm64pe` target.
fn arm64_target() -> Target {
    Target::new(
        BinaryFormat::Pe,
        Architecture::Aarch64,
        Endianness::Little,
        PointerWidth::Bits64,
        OperatingSystem::Windows,
    )
}

/// An ARM64 COFF object whose only content is `size` bytes of zeros in
/// `.text`: it pushes what follows it out of reach of short branches.
fn padding_object(size: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xaa64u16.to_le_bytes()); // Machine
    out.extend_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    out.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    out.extend_from_slice(&(60 + size).to_le_bytes()); // PointerToSymbolTable
    out.extend_from_slice(&0u32.to_le_bytes()); // NumberOfSymbols
    out.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    out.extend_from_slice(&0u16.to_le_bytes()); // Characteristics
    out.extend_from_slice(b".text\0\0\0");
    out.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    out.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    out.extend_from_slice(&size.to_le_bytes()); // SizeOfRawData
    out.extend_from_slice(&60u32.to_le_bytes()); // PointerToRawData
    out.extend_from_slice(&[0u8; 12]); // relocations, line numbers
    // CNT_CODE | ALIGN_4BYTES | MEM_EXECUTE | MEM_READ
    out.extend_from_slice(&0x6030_0020u32.to_le_bytes());
    out.resize(out.len() + size as usize, 0);
    out.extend_from_slice(&4u32.to_le_bytes()); // empty string table
    out
}

/// The program's inputs, in link order: the padding sits between the
/// branches and their destinations.
fn program_inputs(dir: &Path) -> Vec<PathBuf> {
    let padding = dir.join("padding.o");
    std::fs::write(&padding, padding_object(0x11_0000)).unwrap();
    vec![
        fixture("arm64-main.o"),
        fixture("arm64-near.o"),
        padding,
        fixture("arm64-far.o"),
        fixture("arm64-tls.o"),
        fixture("libkernel32-arm64.a"),
    ]
}

/// Link options for `inputs` into `output`.
fn options(inputs: &[PathBuf], output: &Path) -> LinkOptions {
    let mut options = LinkOptions::new();
    options.target = Some(arm64_target());
    options.output = Some(output.to_path_buf());
    for path in inputs {
        options.push_input(InputKind::File(path.clone()), InputAttrs::default());
    }
    options
}

/// Links with qld, returning the diagnostics or the error.
fn qld_link(options: &LinkOptions, pe: &PeOptions) -> Result<String, String> {
    let sink = Collect::new();
    let result = qld::coff::link_with(options, pe, &sink);
    let messages: Vec<String> = sink
        .take_sorted()
        .iter()
        .map(|diagnostic| format!("{}: {}", diagnostic.severity, diagnostic.message))
        .collect();
    match result {
        Ok(()) => Ok(messages.join("\n")),
        Err(error) => Err(format!("{error}\n{}", messages.join("\n"))),
    }
}

/// Links the fixture program into `dir/name` with qld.
fn link_program(dir: &Path, name: &str) -> Vec<PathBuf> {
    let inputs = program_inputs(dir);
    let options = options(&inputs, &dir.join(name));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the ARM64 program:\n{error}");
    }
    inputs
}

/// Links the same inputs with lld into `dir/name`, if lld is installed.
fn lld_link(dir: &Path, inputs: &[PathBuf], name: &str) -> bool {
    let Some(lld) = lld() else {
        skip("ld.lld not found");
        return false;
    };
    let mut args = vec!["-m".to_owned(), "arm64pe".to_owned()];
    args.extend(inputs.iter().map(|path| path.to_str().unwrap().to_owned()));
    args.extend(["-o".to_owned(), name.to_owned()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    llvm(&lld, &args, dir).is_some()
}

/// The value of `field` in `llvm-readobj` output.
fn field<'t>(text: &'t str, name: &str) -> Option<&'t str> {
    text.lines().find_map(|line| {
        line.trim()
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix(": "))
    })
}

/// `llvm-objdump` lines for a symbol or an address range (`which` are the
/// selecting options), with symbolic labels removed, so that
/// images whose symbol tables differ compare equal.
fn disassembly(dir: &Path, file: &str, which: &[&str]) -> Option<Vec<String>> {
    let mut args = vec!["-d"];
    args.extend_from_slice(which);
    args.push(file);
    let text = llvm("llvm-objdump", &args, dir)?;
    let mut lines: Vec<String> = text
        .lines()
        // Instruction lines: `<address>: <bytes> <mnemonic> ...`.
        .filter(|line| {
            line.trim().split_once(':').is_some_and(|(address, rest)| {
                !address.is_empty()
                    && address.chars().all(|c| c.is_ascii_hexdigit())
                    && !rest.trim().is_empty()
            })
        })
        .map(|line| match line.find(" <") {
            Some(at) => line[..at].trim().to_owned(),
            None => line.trim().to_owned(),
        })
        .collect();
    // A symbol ends at its `ret`: lld names no import thunk, so the
    // disassembly of the last function would run on into them.
    if which
        .iter()
        .any(|option| option.starts_with("--disassemble-symbols"))
        && let Some(at) = lines.iter().position(|line| line.ends_with("\tret"))
    {
        lines.truncate(at + 1);
    }
    Some(lines)
}

/// A freestanding ARM64 program: imports through `adrp`/`ldr` thunks,
/// `ADDR64` data with `DIR64` base relocations, `tbnz` and `cbz` branches
/// through range-extension thunks, TLS through `SECREL_HIGH12A` and
/// `SECREL_LOW12L`, and a `.pdata` table with packed and unpacked entries.
///
/// RUN ON WINDOWS (ARM64): the image should print `hello from qld arm64`,
/// then `42 7 5 9 42`, and exit 0.
#[test]
fn arm64_freestanding_program() {
    let dir = scratch("arm64-program");
    let inputs = link_program(&dir, "qld.exe");

    let Some(headers) = llvm("llvm-readobj", &["--file-headers", "qld.exe"], &dir) else {
        return;
    };
    assert!(headers.contains("IMAGE_FILE_MACHINE_ARM64"), "{headers}");
    assert_eq!(field(&headers, "Magic"), Some("0x20B"), "{headers}");
    assert_eq!(field(&headers, "ImageBase"), Some("0x140000000"));
    assert!(headers.contains("IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE"));
    assert!(headers.contains("IMAGE_FILE_LARGE_ADDRESS_AWARE"));
    assert_eq!(field(&headers, "MajorSubsystemVersion"), Some("6"));
    assert_eq!(field(&headers, "TLSTableSize"), Some("0x28"));
    assert_eq!(field(&headers, "ExceptionTableSize"), Some("0x10"));

    let Some(relocs) = llvm("llvm-readobj", &["--coff-basereloc", "qld.exe"], &dir) else {
        return;
    };
    assert!(relocs.contains("DIR64"), "{relocs}");
    assert!(!relocs.contains("HIGHLOW"), "{relocs}");

    // Both conditional branches go through thunks placed right after
    // `near_dispatch`, and the thunks reach the far functions.
    let Some(code) = llvm(
        "llvm-objdump",
        &["-d", "--disassemble-symbols=near_dispatch", "qld.exe"],
        &dir,
    ) else {
        return;
    };
    assert!(
        code.contains("br\tx16"),
        "no thunk after near_dispatch:\n{code}"
    );
    let Some(symbols) = llvm("llvm-nm", &["qld.exe"], &dir) else {
        return;
    };
    let address = |name: &str| -> u64 {
        symbols
            .lines()
            .find_map(|line| {
                let mut parts = line.split_whitespace();
                let value = parts.next()?;
                let _kind = parts.next()?;
                (parts.next()? == name).then(|| u64::from_str_radix(value, 16).ok())?
            })
            .unwrap_or_else(|| panic!("{name} missing:\n{symbols}"))
    };
    for target in ["far_odd", "far_zero"] {
        let low = format!("#0x{:x}", address(target) & 0xfff);
        assert!(
            code.contains(&low),
            "no thunk reaches {target} ({low}):\n{code}"
        );
    }

    // lld, the linker llvm-mingw uses, must lay the code out the same way:
    // the thunks, the branches and the TLS offsets are identical, and the
    // unwind data describes the same functions.
    if !lld_link(&dir, &inputs, "lld.exe") {
        return;
    }
    // `near_dispatch` and the two thunks after it (lld names the thunks,
    // so compare the address range rather than the symbol).
    let start = address("near_dispatch");
    let range = [
        format!("--start-address={start:#x}"),
        format!("--stop-address={:#x}", start + 36),
    ];
    let range: Vec<&str> = range.iter().map(String::as_str).collect();
    assert_eq!(
        disassembly(&dir, "qld.exe", &range),
        disassembly(&dir, "lld.exe", &range),
        "near_dispatch and its thunks differ from lld's"
    );
    assert_eq!(
        disassembly(&dir, "qld.exe", &["--disassemble-symbols=far_function"]),
        disassembly(&dir, "lld.exe", &["--disassemble-symbols=far_function"]),
        "far_function differs from lld's"
    );
    // In `bump_tls`, only the address of `_tls_index` may differ.
    let tls = |file: &str| -> Option<Vec<String>> {
        Some(
            disassembly(&dir, file, &["--disassemble-symbols=bump_tls"])?
                .into_iter()
                .filter(|line| !line.contains("adrp") && !line.contains("ldr\tw8, [x8"))
                .map(|line| line.split('\t').skip(1).collect::<Vec<_>>().join(" "))
                .collect(),
        )
    };
    assert_eq!(
        tls("qld.exe"),
        tls("lld.exe"),
        "TLS access differs from lld's"
    );
    let unwind = |file: &str| -> Option<Vec<String>> {
        Some(
            llvm("llvm-readobj", &["--unwind", file], &dir)?
                .lines()
                .filter(|line| {
                    !line.contains("Function:")
                        && !line.contains("ExceptionRecord:")
                        && !line.starts_with("File:")
                })
                .map(str::to_owned)
                .collect(),
        )
    };
    assert_eq!(unwind("qld.exe"), unwind("lld.exe"), "unwind data differs");
}

/// An ARM64 DLL and its import library, written by qld, used by the same
/// program in place of the far functions.
///
/// RUN ON WINDOWS (ARM64): `client.exe`, next to `far.dll`, should print
/// `hello from qld arm64`, then `42 7 5 9 42`, and exit 0.
#[test]
fn arm64_dll_and_import_library() {
    let dir = scratch("arm64-dll");
    let mut options = options(&[fixture("arm64-far.o")], &dir.join("far.dll"));
    options.kind = OutputKind::Shared;
    let mut pe = PeOptions::from_link_options(&options);
    pe.out_implib = Some(dir.join("libfar.dll.a"));
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link the ARM64 DLL:\n{error}");
    }
    let client = [
        fixture("arm64-main.o"),
        fixture("arm64-near.o"),
        fixture("arm64-tls.o"),
        dir.join("libfar.dll.a"),
        fixture("libkernel32-arm64.a"),
    ];
    let options = self::options(&client, &dir.join("client.exe"));
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link against its ARM64 import library:\n{error}");
    }

    let Some(exports) = llvm("llvm-readobj", &["--coff-exports", "far.dll"], &dir) else {
        return;
    };
    for name in ["far_odd", "far_zero", "far_even", "far_function"] {
        assert!(exports.contains(name), "{name} is not exported:\n{exports}");
    }
    let Some(headers) = llvm("llvm-readobj", &["--file-headers", "far.dll"], &dir) else {
        return;
    };
    assert_eq!(field(&headers, "ImageBase"), Some("0x180000000"));
    let Some(imports) = llvm("llvm-readobj", &["--coff-imports", "client.exe"], &dir) else {
        return;
    };
    assert!(imports.contains("far.dll"), "{imports}");
    assert!(imports.contains("far_function"), "{imports}");
    // The import thunk is `adrp x16; ldr x16, [x16, ...]; br x16`.
    let Some(thunk) = llvm(
        "llvm-objdump",
        &["-d", "--disassemble-symbols=far_function", "client.exe"],
        &dir,
    ) else {
        return;
    };
    assert!(
        thunk.contains("adrp\tx16") && thunk.contains("ldr\tx16") && thunk.contains("br\tx16"),
        "{thunk}"
    );

    // lld must accept qld's import library and bind the same functions.
    if lld_link(&dir, &client, "lld-client.exe") {
        let Some(theirs) = llvm("llvm-readobj", &["--coff-imports", "lld-client.exe"], &dir) else {
            return;
        };
        let symbols = |text: &str| -> Vec<String> {
            let mut names: Vec<String> = text
                .lines()
                .filter_map(|line| line.trim().strip_prefix("Symbol: "))
                .map(str::to_owned)
                .collect();
            names.sort();
            names
        };
        assert_eq!(symbols(&imports), symbols(&theirs));
    }
}

/// The library API's in-memory inputs and output buffer work for PE links
/// too, and give the same bytes as files do.
#[test]
fn arm64_links_from_and_to_memory() {
    let dir = scratch("arm64-memory");
    let inputs = link_program(&dir, "file.exe");
    let mut options = LinkOptions::new();
    options.target = Some(arm64_target());
    options.output = Some(dir.join("unused.exe"));
    for path in &inputs {
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        options.push_input(
            InputKind::bytes(name, std::fs::read(path).unwrap()),
            InputAttrs::default(),
        );
    }
    let buffer = OutputBuffer::new();
    options.output_buffer = Some(buffer.clone());
    let pe = PeOptions::from_link_options(&options);
    if let Err(error) = qld_link(&options, &pe) {
        panic!("qld failed to link from memory:\n{error}");
    }
    let image = buffer.take().expect("the link fills the buffer");
    assert!(
        !dir.join("unused.exe").exists(),
        "the output file was written"
    );
    assert_eq!(
        image,
        std::fs::read(dir.join("file.exe")).unwrap(),
        "linking from memory changed the image"
    );
}

/// An ARM64 COFF object that reserves `size` bytes of `.text` without
/// carrying them: an uninitialized section, so that a test can put
/// hundreds of megabytes between two functions with a 64-byte input.
fn reserving_object(size: u32) -> Vec<u8> {
    let mut out = padding_object(0);
    out[36..40].copy_from_slice(&size.to_le_bytes()); // SizeOfRawData
    out[40..44].copy_from_slice(&0u32.to_le_bytes()); // PointerToRawData
    // CNT_UNINITIALIZED_DATA | ALIGN_4BYTES | MEM_EXECUTE | MEM_READ
    out[56..60].copy_from_slice(&0x6030_0080u32.to_le_bytes());
    out
}

/// A PE image in memory, read just far enough to find a symbol and the
/// instructions at an address.
struct Image {
    bytes: Vec<u8>,
    /// `(rva, virtual size, file offset)` of each section.
    sections: Vec<(u32, u32, u32)>,
    symbols: Vec<(String, u32)>,
}

impl Image {
    fn u16_at(bytes: &[u8], at: usize) -> u32 {
        u32::from(u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()))
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn parse(bytes: Vec<u8>) -> Self {
        let pe = Self::u32_at(&bytes, 0x3c) as usize;
        assert_eq!(&bytes[pe..pe + 4], b"PE\0\0");
        let count = Self::u16_at(&bytes, pe + 6) as usize;
        let symbol_table = Self::u32_at(&bytes, pe + 12) as usize;
        let symbol_count = Self::u32_at(&bytes, pe + 16) as usize;
        let table = pe + 24 + Self::u16_at(&bytes, pe + 20) as usize;
        let sections: Vec<(u32, u32, u32)> = (0..count)
            .map(|index| {
                let at = table + index * 40;
                (
                    Self::u32_at(&bytes, at + 12),
                    Self::u32_at(&bytes, at + 8),
                    Self::u32_at(&bytes, at + 20),
                )
            })
            .collect();
        let strings = symbol_table + symbol_count * 18;
        let mut symbols = Vec::new();
        let mut index = 0;
        while index < symbol_count {
            let at = symbol_table + index * 18;
            let name = if Self::u32_at(&bytes, at) == 0 {
                let start = strings + Self::u32_at(&bytes, at + 4) as usize;
                let end = start + bytes[start..].iter().position(|&b| b == 0).unwrap();
                &bytes[start..end]
            } else {
                let field = &bytes[at..at + 8];
                &field[..field.iter().position(|&b| b == 0).unwrap_or(8)]
            };
            let section = Self::u16_at(&bytes, at + 12) as usize;
            if (1..=count).contains(&section) {
                let rva = sections[section - 1].0 + Self::u32_at(&bytes, at + 8);
                symbols.push((String::from_utf8_lossy(name).into_owned(), rva));
            }
            index += 1 + usize::from(bytes[at + 17]);
        }
        Self {
            bytes,
            sections,
            symbols,
        }
    }

    fn symbol(&self, name: &str) -> u32 {
        self.symbols
            .iter()
            .find(|(candidate, _)| candidate == name)
            .unwrap_or_else(|| panic!("{name} is not in the symbol table"))
            .1
    }

    /// The instruction at `rva`.
    fn insn(&self, rva: u32) -> u32 {
        let &(start, _, offset) = self
            .sections
            .iter()
            .find(|&&(start, size, _)| rva >= start && rva - start < size)
            .unwrap_or_else(|| panic!("{rva:#x} is in no section"));
        Self::u32_at(&self.bytes, (offset + (rva - start)) as usize)
    }

    /// The destination of the range-extension thunk at `rva`: `adrp x16`,
    /// `add x16, x16, #lo12`, `br x16`.
    fn thunk_target(&self, rva: u32) -> u32 {
        let (adrp, add, br) = (self.insn(rva), self.insn(rva + 4), self.insn(rva + 8));
        assert_eq!(adrp & 0x9f00_001f, 0x9000_0010, "adrp x16 at {rva:#x}");
        assert_eq!(add & 0xffc0_03ff, 0x9100_0210, "add x16 at {rva:#x}");
        assert_eq!(br, 0xd61f_0200, "br x16 at {rva:#x}");
        let pages = i64::from(((adrp >> 5) & 0x7_ffff) << 2 | ((adrp >> 29) & 3));
        // Sign-extend the 21-bit page count.
        let pages = (pages << 43) >> 43;
        let page = i64::from(rva & !0xfff) + (pages << 12);
        u32::try_from(page + i64::from((add >> 10) & 0xfff)).unwrap()
    }
}

/// `b` (`BRANCH26`) reaches ±128 MiB. With more than that between
/// `near_dispatch` and the functions it tail-calls — in either direction
/// — all three of its branches, the unconditional one included, go
/// through thunks placed right after it, and each thunk's `adrp`/`add`
/// lands on its function.
///
/// The gap is an uninitialized `.text` contribution and the image goes to
/// a buffer, so the test moves no large file.
#[test]
fn arm64_branch26_thunks_past_128_mib() {
    const GAP: u32 = 0x810_0000; // 129 MiB
    for forward in [true, false] {
        let mut code = vec![
            ("near.o", std::fs::read(fixture("arm64-near.o")).unwrap()),
            ("gap.o", reserving_object(GAP)),
            ("far.o", std::fs::read(fixture("arm64-far.o")).unwrap()),
        ];
        if !forward {
            code.reverse();
        }
        let mut options = LinkOptions::new();
        options.target = Some(arm64_target());
        options.output = Some(PathBuf::from("branch26.exe"));
        options.entry = Some("near_dispatch".to_owned());
        for (name, data) in code {
            options.push_input(InputKind::bytes(name, data), InputAttrs::default());
        }
        let buffer = OutputBuffer::new();
        options.output_buffer = Some(buffer.clone());
        let pe = PeOptions::from_link_options(&options);
        if let Err(error) = qld_link(&options, &pe) {
            panic!("qld failed to link (forward: {forward}):\n{error}");
        }
        let image = Image::parse(buffer.take().expect("the link fills the buffer"));

        let near = image.symbol("near_dispatch");
        let distance = i64::from(image.symbol("far_even")) - i64::from(near);
        assert_eq!(distance > 0, forward);
        assert!(
            distance.abs() > 128 << 20,
            "far_even is only {distance:#x} away"
        );
        // `near_dispatch` is `tbnz`, `cbz`, `b`; its thunks follow it.
        let branch = image.insn(near + 8);
        assert_eq!(branch & 0xfc00_0000, 0x1400_0000, "not a `b`: {branch:#x}");
        let offset = i64::from(branch & 0x03ff_ffff) << 38 >> 36;
        let thunk = u32::try_from(i64::from(near + 8) + offset).unwrap();
        assert!(
            (near + 12..near + 12 + 3 * 12).contains(&thunk),
            "`b far_even` goes to {thunk:#x}, not to a thunk after {near:#x}"
        );
        assert_eq!(image.thunk_target(thunk), image.symbol("far_even"));
        // The block holds one thunk for each of the three destinations.
        let mut reached: Vec<u32> = (0..3)
            .map(|index| image.thunk_target(near + 12 + index * 12))
            .collect();
        reached.sort_unstable();
        let mut expected: Vec<u32> = ["far_odd", "far_zero", "far_even"]
            .iter()
            .map(|name| image.symbol(name))
            .collect();
        expected.sort_unstable();
        assert_eq!(reached, expected, "forward: {forward}");
    }
}

/// Link options for an ARM64EC image, as `-m arm64ecpe` sets them.
fn ec_options(inputs: &[PathBuf], output: &Path) -> (LinkOptions, PeOptions) {
    let mut options = options(inputs, output);
    options.pe.hybrid = Some(PeHybrid::Arm64Ec);
    let pe = PeOptions::from_link_options(&options);
    (options, pe)
}

/// The ARM64EC program: `arm64ec-main.o`, what a C runtime provides, and
/// `others`.
fn ec_program(others: &[PathBuf]) -> Vec<PathBuf> {
    let mut inputs = vec![fixture("arm64ec-main.o"), fixture("arm64ec-crt.o")];
    inputs.extend_from_slice(others);
    inputs.push(fixture("libkernel32-arm64ec.a"));
    inputs
}

fn link_ec(options: &LinkOptions, pe: &PeOptions) {
    if let Err(error) = qld_link(options, pe) {
        panic!("qld failed to link for ARM64EC:\n{error}");
    }
}

/// Links `inputs` with lld's `arm64ecpe` emulation.
fn lld_ec_link(dir: &Path, inputs: &[PathBuf], name: &str) -> bool {
    let Some(lld) = lld() else {
        skip("ld.lld not found");
        return false;
    };
    let mut args = vec!["-m", "arm64ecpe", "-o", name];
    args.extend(inputs.iter().map(|path| path.to_str().unwrap()));
    llvm(&lld, &args, dir).is_some()
}

/// What `llvm-readobj` says about the CHPE metadata of `file`, without the
/// addresses: the kinds of code in the code map, and how many entries the
/// tables have.
fn chpe_metadata(dir: &Path, file: &str) -> Option<Vec<String>> {
    let text = llvm("llvm-readobj", &["--coff-load-config", file], dir)?;
    let start = text
        .find("CHPEMetadata [")
        .unwrap_or_else(|| panic!("no CHPE metadata in {file}:\n{text}"));
    let mut lines = Vec::new();
    for line in text[start..].lines() {
        let line = line.trim();
        let shown = match line.split_once("->") {
            Some(_) => "entry".to_owned(),
            None if line.starts_with("0x") => {
                line.split_whitespace().last().unwrap_or("").to_owned()
            }
            None => match line.split_once(": ") {
                Some((name, "0x0" | "0")) => format!("{name}: none"),
                Some((name, _)) => name.to_owned(),
                None => line.to_owned(),
            },
        };
        lines.push(shown);
        if line.starts_with("HybridImageInfoBitfield") {
            break;
        }
    }
    Some(lines)
}

/// The symbols each DLL in `file`'s import table provides.
fn imports(dir: &Path, file: &str) -> Option<Vec<String>> {
    let text = llvm("llvm-readobj", &["--coff-imports", file], dir)?;
    let mut names: Vec<String> = Vec::new();
    let mut dll = String::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix("Name: ") {
            dll = name.to_owned();
        } else if let Some(symbol) = line.strip_prefix("Symbol: ") {
            let symbol = symbol.split_whitespace().next().unwrap_or("");
            names.push(format!("{dll}: {symbol}"));
        }
    }
    names.sort();
    Some(names)
}

/// The function whose entry thunk offset is just before `function`.
fn entry_thunk(image: &Image, function: &str) -> u32 {
    let function = image.symbol(function);
    let offset = image.insn(function - 4);
    assert_eq!(offset & 3, 1, "no entry thunk before {function:#x}");
    function.wrapping_add(offset & !3)
}

/// The destination of the `jmp` in the export thunk at `rva`.
fn export_thunk_target(image: &Image, rva: u32) -> u32 {
    // mov rax, rsp; mov [rax+0x20], rbx; push rbp; pop rbp; jmp rel32
    assert_eq!(image.insn(rva), 0x48c4_8b48, "export thunk at {rva:#x}");
    assert_eq!(image.insn(rva + 4), 0x5520_5889, "export thunk at {rva:#x}");
    let (first, second) = (image.insn(rva + 8), image.insn(rva + 12));
    assert_eq!(first & 0xffff, 0xe95d, "export thunk at {rva:#x}");
    let offset = first >> 16 | second << 16;
    rva.wrapping_add(14).wrapping_add(offset)
}

/// An ARM64EC program in two halves, ARM64EC and x86-64, that call each
/// other and kernel32: entry, exit and export thunks, both import address
/// tables, and the metadata that tells the loader of them.
///
/// RUN ON WINDOWS (ARM64): the image should print `hello from qld
/// arm64ec`, then `42 7 5 9 42`, and exit 0.
#[test]
fn arm64ec_program() {
    let dir = scratch("arm64ec-program");
    let inputs = ec_program(&[fixture("arm64ec-twice.o"), fixture("arm64ec-x64.o")]);
    let (options, pe) = ec_options(&inputs, &dir.join("qld.exe"));
    link_ec(&options, &pe);

    let bytes = std::fs::read(dir.join("qld.exe")).unwrap();
    let header = Image::u32_at(&bytes, 0x3c) as usize;
    // ARM64EC images say they are x86-64 ones.
    assert_eq!(Image::u16_at(&bytes, header + 4), 0x8664);
    let entry = Image::u32_at(&bytes, header + 24 + 16);
    let image = Image::parse(bytes);

    // The loader starts x86-64 code, which goes on to `mainCRTStartup`.
    assert_eq!(entry, image.symbol("EXP+#mainCRTStartup"));
    assert_eq!(
        export_thunk_target(&image, entry),
        image.symbol("#mainCRTStartup")
    );
    // The thunks x86-64 callers enter the functions through.
    assert_eq!(
        entry_thunk(&image, "#mainCRTStartup"),
        image.symbol("$ientry_thunk$cdecl$v$v")
    );
    assert_eq!(
        entry_thunk(&image, "#ec_twice"),
        image.symbol("$ientry_thunk$cdecl$i8$i8")
    );
    // The two kinds of code are on different pages, ARM64EC first.
    assert!(image.symbol("#ec_twice") >> 12 < image.symbol("x64_add") >> 12);
    // Each function's entry in the auxiliary table goes to its checker,
    // and the tables run in parallel.
    let distance = image.symbol("__imp_GetStdHandle") - image.symbol("__imp_aux_GetStdHandle");
    for name in ["ExitProcess", "GetStdHandle", "WriteFile"] {
        let auxiliary = image.symbol(&format!("__imp_{name}"));
        assert_eq!(
            image.insn(auxiliary),
            0x4000_0000 + image.symbol(&format!("__impchk_{name}")),
            "auxiliary import address of {name}"
        );
        assert_eq!(
            auxiliary - image.symbol(&format!("__imp_aux_{name}")),
            distance
        );
    }

    if !lld_ec_link(&dir, &inputs, "lld.exe") {
        return;
    }
    assert_eq!(
        chpe_metadata(&dir, "qld.exe"),
        chpe_metadata(&dir, "lld.exe")
    );
    assert_eq!(imports(&dir, "qld.exe"), imports(&dir, "lld.exe"));
    // The same unwind entries in both halves of `.pdata`.
    let headers = |file: &str| llvm("llvm-readobj", &["--file-headers", file], &dir);
    let (Some(ours), Some(theirs)) = (headers("qld.exe"), headers("lld.exe")) else {
        return;
    };
    for name in [
        "Machine",
        "MajorSubsystemVersion",
        "ExceptionTableSize",
        "LoadConfigTableSize",
    ] {
        assert_eq!(field(&ours, name), field(&theirs, name), "{name}");
    }
}

/// The program's other half in an ARM64EC DLL qld wrote, with its import
/// library, and with the DLL itself in its place.
///
/// RUN ON WINDOWS (ARM64): `client.exe`, next to `half.dll`, should print
/// `hello from qld arm64ec`, then `42 7 5 9 42`, and exit 0.
#[test]
fn arm64ec_dll_and_import_library() {
    let dir = scratch("arm64ec-dll");
    let inputs = ["arm64ec-twice.o", "arm64ec-x64.o", "arm64ec-crt.o"].map(fixture);
    let (mut options, _) = ec_options(&inputs, &dir.join("half.dll"));
    options.kind = OutputKind::Shared;
    for name in [
        "ec_twice",
        "x64_add",
        "x64_apply",
        "x64_calls_ec",
        "x64_pointer",
    ] {
        options.pe.exports.push(name.to_owned());
    }
    let mut pe = PeOptions::from_link_options(&options);
    pe.out_implib = Some(dir.join("libhalf.dll.a"));
    link_ec(&options, &pe);

    let dll = Image::parse(std::fs::read(dir.join("half.dll")).unwrap());
    assert_eq!(
        export_thunk_target(&dll, dll.symbol("EXP+#ec_twice")),
        dll.symbol("#ec_twice")
    );

    for (library, client) in [("libhalf.dll.a", "client.exe"), ("half.dll", "direct.exe")] {
        let inputs = ec_program(&[dir.join(library)]);
        let (options, pe) = ec_options(&inputs, &dir.join(client));
        link_ec(&options, &pe);
    }
    if let Some(exports) = llvm("llvm-readobj", &["--coff-exports", "half.dll"], &dir) {
        // An ARM64EC function is exported as its export thunk, x86-64
        // code as it is.
        for (name, symbol) in [("ec_twice", "EXP+#ec_twice"), ("x64_add", "x64_add")] {
            let entry = format!("Name: {name}\n  RVA: 0x{:X}\n", dll.symbol(symbol));
            assert!(exports.contains(&entry), "{entry} not in\n{exports}");
        }
        assert!(!exports.contains('#'), "{exports}");
    }
    let Some(expected) = imports(&dir, "client.exe") else {
        return;
    };
    assert!(
        expected.iter().any(|name| name == "half.dll: x64_calls_ec"),
        "{expected:?}"
    );
    assert_eq!(imports(&dir, "direct.exe").as_ref(), Some(&expected));
    // lld must accept qld's import library and bind the same functions.
    let inputs = ec_program(&[dir.join("libhalf.dll.a")]);
    if lld_ec_link(&dir, &inputs, "lld-client.exe") {
        assert_eq!(imports(&dir, "lld-client.exe"), Some(expected));
        assert_eq!(
            chpe_metadata(&dir, "client.exe"),
            chpe_metadata(&dir, "lld-client.exe")
        );
    }
}

/// An ARM64EC image does not depend on how many threads link it.
#[test]
fn arm64ec_output_is_deterministic() {
    let dir = scratch("arm64ec-threads");
    let inputs = ec_program(&[fixture("arm64ec-twice.o"), fixture("arm64ec-x64.o")]);
    let link = |threads: usize| {
        let (mut options, _) = ec_options(&inputs, &dir.join("unused.exe"));
        options.threads = Some(threads);
        let buffer = OutputBuffer::new();
        options.output_buffer = Some(buffer.clone());
        link_ec(&options, &PeOptions::from_link_options(&options));
        buffer.take().expect("the link fills the buffer")
    };
    assert!(link(1) == link(2), "the image depends on the thread count");
}

/// What an ARM64EC link cannot do is refused by name: native ARM64 inputs,
/// linker scripts, undefined ARM64EC functions (by their plain names), and
/// ARM64X images altogether.
#[test]
fn arm64ec_errors_and_refusals() {
    let dir = scratch("arm64ec-errors");
    let fails = |inputs: &[PathBuf], hybrid: PeHybrid, script: Option<PathBuf>| {
        let mut options = options(inputs, &dir.join("no.exe"));
        options.pe.hybrid = Some(hybrid);
        if let Some(script) = script {
            options.push_input(InputKind::Script(script), InputAttrs::default());
        }
        qld_link(&options, &PeOptions::from_link_options(&options)).unwrap_err()
    };
    let whole = ec_program(&[fixture("arm64ec-twice.o"), fixture("arm64ec-x64.o")]);

    let mut native = whole.clone();
    native.push(fixture("arm64-far.o"));
    let error = fails(&native, PeHybrid::Arm64Ec, None);
    assert!(
        error.contains("arm64-far.o") && error.contains("incompatible with arm64ec output"),
        "{error}"
    );

    let error = fails(
        &ec_program(&[fixture("arm64ec-x64.o")]),
        PeHybrid::Arm64Ec,
        None,
    );
    assert!(error.contains("undefined symbol: ec_twice"), "{error}");
    assert_eq!(error.matches("undefined symbol").count(), 1, "{error}");

    let script = dir.join("layout.ld");
    std::fs::write(&script, "SECTIONS { .text : { *(.text*) } }").unwrap();
    let error = fails(&whole, PeHybrid::Arm64Ec, Some(script));
    assert!(error.contains("linker scripts for ARM64EC"), "{error}");

    let error = fails(&whole, PeHybrid::Arm64X, None);
    assert!(
        error.contains("ARM64X") && error.contains("dynamic value relocations"),
        "{error}"
    );

    // An ARM64 link takes no ARM64EC object.
    let options = options(&whole, &dir.join("no.exe"));
    let error = qld_link(&options, &PeOptions::from_link_options(&options)).unwrap_err();
    assert!(error.contains("arm64ec"), "{error}");
}

/// Truncated and damaged ARM64EC inputs give errors, or a link, but no
/// panic.
#[test]
fn arm64ec_corrupt_inputs() {
    let names = ["arm64ec-main.o", "arm64ec-crt.o", "libkernel32-arm64ec.a"];
    let all: Vec<(&str, Vec<u8>)> = ["arm64ec-twice.o", "arm64ec-x64.o"]
        .iter()
        .chain(&names)
        .map(|&name| (name, std::fs::read(fixture(name)).unwrap()))
        .collect();
    let link = |damaged: &str, data: Vec<u8>| {
        let mut options = LinkOptions::new();
        options.target = Some(arm64_target());
        options.pe.hybrid = Some(PeHybrid::Arm64Ec);
        options.output = Some(PathBuf::from("corrupt.exe"));
        options.output_buffer = Some(OutputBuffer::new());
        for (name, bytes) in &all {
            let bytes = if *name == damaged { &data } else { bytes };
            options.push_input(
                InputKind::bytes((*name).to_owned(), bytes.clone()),
                InputAttrs::default(),
            );
        }
        let _ = qld_link(&options, &PeOptions::from_link_options(&options));
    };
    for (name, data) in all.iter().filter(|(name, _)| names.contains(name)) {
        for at in (0..data.len()).step_by(61) {
            link(name, data[..at].to_vec());
            let mut damaged = data.clone();
            damaged[at] ^= 0xff;
            link(name, damaged);
        }
    }
}
