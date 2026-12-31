//! Lazy binding in legacy (`LC_DYLD_INFO_ONLY`) output: stubs load
//! `__la_symbol_ptr` slots that start out pointing into `__stub_helper`,
//! which has `dyld_stub_binder` run the symbol's record of the lazy
//! binding stream, as ld64 and `ld64.lld` write them. The binding tables
//! are compared with `ld64.lld`'s, and the chain from each slot to its
//! record is followed in qld's output. `-bind_at_load` keeps every import
//! in `__got`, bound at load time.

use std::collections::BTreeMap;
use std::path::Path;

use qld::macho::read::consts::{LC_DYLD_INFO_ONLY, LC_SEGMENT, LC_SEGMENT_64};
use qld::macho::read::{MachOFile, Source};

use super::{
    base_args, clang_for, host_can_run, ld64_lld, link_bytes, load_commands, make_executable,
    objdump, os, run, scratch, section_list, skip, strings, symbols, syslibroot, tool_works,
    u32_le,
};

/// Four imports called through stubs, one of them also by address.
const SOURCE: &str = "\
int printf(const char *, ...);
int puts(const char *);
int putchar(int);
char *getenv(const char *);
int (*volatile indirect)(const char *) = puts;
int main(int argc, char **argv) {
    printf(\"lazy %d\\n\", getenv(\"QLD_NO_SUCH_VARIABLE\") == 0);
    puts(\"direct\");
    indirect(\"indirect\");
    return putchar('\\n') == '\\n' ? 0 : 1;
}
";

fn compile(arch: &str, name: &str, source: &str) -> std::path::PathBuf {
    let dir = scratch("legacy_lazy");
    let path = dir.join(format!("{name}.c"));
    std::fs::write(&path, source).unwrap();
    let object = dir.join(format!("{name}-{arch}.o"));
    assert!(tool_works(
        "clang",
        &[
            &if arch == "arm64_32" {
                "--target=arm64_32-apple-watchos7".to_owned()
            } else {
                format!("--target={arch}-apple-macos11")
            },
            "-O1",
            "-c",
            path.to_str().unwrap(),
            "-o",
            object.to_str().unwrap(),
        ]
    ));
    object
}

/// The rows of `llvm-objdump --bind --lazy-bind --weak-bind`, without
/// addresses, sorted: `table: segment section [type addend] dylib symbol`.
fn binding_tables(file: &Path) -> Option<Vec<String>> {
    let text = objdump(&["--macho", "--bind", "--lazy-bind", "--weak-bind"], file)?;
    let mut table = String::new();
    let mut rows = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_suffix(" table:") {
            name.clone_into(&mut table);
        } else if line.starts_with("__") {
            let fields: Vec<&str> = line
                .split_whitespace()
                .filter(|f| !f.starts_with("0x"))
                .collect();
            rows.push(format!("{table}: {}", fields.join(" ")));
        }
    }
    rows.sort();
    Some(rows)
}

fn uleb(data: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = data[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return value;
        }
    }
}

/// Follows every `__la_symbol_ptr` slot to its `__stub_helper` entry and
/// from there to its record in the lazy binding stream, which must bind
/// that slot. Returns the slot address of each symbol.
fn lazy_slots(image: &[u8], arm64: bool, is64: bool) -> BTreeMap<String, u64> {
    let file = MachOFile::parse(image, Source::new(Path::new("out"))).unwrap();
    let mut segments = Vec::new();
    let mut sections = BTreeMap::new();
    for command in file.load_commands() {
        let command = command.unwrap();
        if matches!(command.cmd, LC_SEGMENT | LC_SEGMENT_64) {
            let segment = command.segment().unwrap();
            segments.push(segment.vmaddr);
            for section in segment.sections.iter() {
                sections.insert(
                    String::from_utf8_lossy(section.sectname).into_owned(),
                    (section.addr, section.offset as usize, section.size as usize),
                );
            }
        }
    }
    let (_, at, _) = load_commands(image)
        .into_iter()
        .find(|c| c.0 == LC_DYLD_INFO_ONLY)
        .expect("LC_DYLD_INFO_ONLY");
    // cmd, cmdsize, rebase, bind, weak_bind, lazy_bind (offset and size each).
    let stream_at = u32_le(image, at + 32) as usize;
    let stream = &image[stream_at..stream_at + u32_le(image, at + 36) as usize];
    let (pointers, pointers_at, pointers_size) = sections["__la_symbol_ptr"];
    let (helper, helper_at, helper_size) = sections["__stub_helper"];
    let word = if is64 { 8 } else { 4 };
    let (header, entry) = if arm64 { (24, 12) } else { (16, 10) };
    assert_eq!(helper_size, header + entry * (pointers_size / word));

    let mut out = BTreeMap::new();
    for index in 0..pointers_size / word {
        let slot = pointers + (word * index) as u64;
        let at = pointers_at + word * index;
        let target = super::pointer(image, at, is64);
        assert!(
            target >= helper + header as u64 && target < helper + helper_size as u64,
            "slot {index} points at {target:#x}, outside the __stub_helper entries"
        );
        let code = helper_at + (target - helper) as usize;
        assert_eq!((target - helper) as usize % entry, header % entry);
        let offset = if arm64 {
            // ldr w16, #8; b header; .long offset
            assert_eq!(u32_le(image, code), 0x1800_0050);
            let branch = u32_le(image, code + 4);
            assert_eq!(branch >> 26, 0b000101, "{branch:#x}");
            let words = i64::from((branch << 6) as i32 >> 6);
            assert_eq!(target as i64 + 4 + words * 4, helper as i64);
            u32_le(image, code + 8)
        } else {
            // push offset; jmp header
            assert_eq!((image[code], image[code + 5]), (0x68, 0xe9));
            let back = i64::from(u32_le(image, code + 6) as i32);
            assert_eq!(target as i64 + 10 + back, helper as i64);
            u32_le(image, code + 1)
        } as usize;

        // SET_SEGMENT_AND_OFFSET_ULEB, the dylib ordinal,
        // SET_SYMBOL_TRAILING_FLAGS_IMM with the name, DO_BIND, DONE.
        let mut at = offset;
        assert_eq!(stream[at] & 0xf0, 0x70, "record of slot {index}");
        let segment = usize::from(stream[at] & 0x0f);
        at += 1;
        assert_eq!(segments[segment] + uleb(stream, &mut at), slot);
        match stream[at] & 0xf0 {
            0x10 | 0x30 => at += 1,
            0x20 => {
                at += 1;
                uleb(stream, &mut at);
            }
            other => panic!("opcode {other:#x} where the dylib ordinal should be"),
        }
        assert_eq!(stream[at] & 0xf0, 0x40);
        let end = at + 1 + stream[at + 1..].iter().position(|&b| b == 0).unwrap();
        let name = String::from_utf8_lossy(&stream[at + 1..end]).into_owned();
        assert_eq!(&stream[end + 1..end + 3], [0x90, 0x00], "{name}");
        assert!(out.insert(name, slot).is_none());
    }
    out
}

#[test]
fn legacy_lazy_binding() {
    for arch in super::ARCHS {
        if !clang_for(arch) {
            skip(
                "legacy_lazy_binding",
                &format!("clang cannot target {arch}-apple-macos"),
            );
            continue;
        }
        let dir = scratch("legacy_lazy");
        let object = compile(arch, "lazy", SOURCE);
        let mut args = base_args(arch);
        // macOS 11 predates chained fixups by default.
        // (and watchOS 7 with them)
        let version = if arch == "arm64_32" { "7.0" } else { "11.0" };
        for index in [4, 5] {
            version.clone_into(&mut args[index]);
        }
        args.extend(strings(&[object.to_str().unwrap(), "-lSystem"]));
        let exe = dir.join(format!("lazy-{arch}"));
        let bytes = super::link_and_compare(&args, &exe);

        let slots = lazy_slots(&bytes, arch != "x86_64", arch != "arm64_32");
        let names: Vec<&str> = slots.keys().map(String::as_str).collect();
        assert_eq!(names, ["_getenv", "_printf", "_putchar", "_puts"], "{arch}");
        let sections: Vec<String> = section_list(&bytes).into_iter().map(|s| s.1).collect();
        for wanted in ["__stubs", "__stub_helper", "__la_symbol_ptr", "__got"] {
            assert!(sections.iter().any(|s| s == wanted), "{arch}: {sections:?}");
        }
        let table = symbols(&bytes);
        assert!(
            table
                .iter()
                .any(|s| s.name == "__dyld_private" && s.is_defined()),
            "{arch}: no __dyld_private"
        );
        if let Some(ours) = binding_tables(&exe) {
            for wanted in [
                "Bind: __DATA_CONST __got pointer 0 libSystem dyld_stub_binder",
                "Bind: __DATA __data pointer 0 libSystem _puts",
                "Lazy bind: __DATA __la_symbol_ptr libSystem _printf",
                "Lazy bind: __DATA __la_symbol_ptr libSystem _puts",
            ] {
                assert!(ours.iter().any(|row| row == wanted), "{arch}: {ours:#?}");
            }
            let reference = std::path::PathBuf::from(format!("{}-lld", exe.display()));
            if ld64_lld().is_some()
                && let Some(theirs) = binding_tables(&reference)
            {
                assert_eq!(ours, theirs, "{arch}: binding tables, qld vs ld64.lld");
                let theirs = std::fs::read(&reference).unwrap();
                let names = |image: &[u8]| {
                    section_list(image)
                        .into_iter()
                        .map(|s| s.1)
                        .filter(|name| name != "__unwind_info" && name != "__eh_frame")
                        .collect::<std::collections::BTreeSet<_>>()
                };
                assert_eq!(names(&bytes), names(&theirs), "{arch}: qld vs ld64.lld");
            }
        }
        if host_can_run(arch) {
            assert_eq!(run(&exe).unwrap(), "lazy 1\ndirect\nindirect\n\n");
        }

        // -bind_at_load: no lazy binding at all.
        let mut eager: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
        let eager_exe = dir.join(format!("eager-{arch}"));
        eager.extend(os(&["-bind_at_load", "-o", eager_exe.to_str().unwrap()]));
        let (bytes, _) = link_bytes(&eager).unwrap();
        std::fs::write(&eager_exe, &bytes).unwrap();
        make_executable(&eager_exe);
        let sections: Vec<String> = section_list(&bytes).into_iter().map(|s| s.1).collect();
        assert!(
            !sections
                .iter()
                .any(|s| s == "__la_symbol_ptr" || s == "__stub_helper"),
            "{arch}: {sections:?}"
        );
        assert!(!symbols(&bytes).iter().any(|s| s.name == "dyld_stub_binder"));
        if let Some(tables) = binding_tables(&eager_exe) {
            assert!(
                tables
                    .iter()
                    .any(|row| row == "Bind: __DATA_CONST __got pointer 0 libSystem _printf"),
                "{arch}: {tables:#?}"
            );
            assert!(!tables.iter().any(|row| row.starts_with("Lazy")), "{arch}");
        }
        if host_can_run(arch) {
            assert_eq!(run(&eager_exe).unwrap(), "lazy 1\ndirect\nindirect\n\n");
        }
    }
}

/// Lazily bound stubs need `dyld_stub_binder`; a link without libSystem
/// that has some reports it missing, as ld64 and `ld64.lld` do, and one
/// without stubs does not look for it.
#[test]
fn lazy_binding_needs_the_stub_binder() {
    let arch = "arm64";
    if !clang_for(arch) {
        skip("lazy_binding", "clang cannot target arm64-apple-macos");
        return;
    }
    let dir = scratch("legacy_lazy");
    let library = compile(arch, "provider", "int provided(int x) { return x + 1; }\n");
    let user = compile(
        arch,
        "user",
        "int provided(int);\nint main(void) { return provided(1); }\n",
    );
    let root = syslibroot();
    let common = [
        "-arch",
        arch,
        "-platform_version",
        "macos",
        "11.0",
        "11.0",
        "-syslibroot",
        root.to_str().unwrap(),
    ];
    // No imports, no stubs: nothing asks for the binder.
    let dylib = dir.join("libprovider.dylib");
    let mut args = os(&common);
    args.extend(os(&[
        "-dylib",
        library.to_str().unwrap(),
        "-o",
        dylib.to_str().unwrap(),
    ]));
    let (bytes, messages) = link_bytes(&args).unwrap();
    assert!(messages.is_empty(), "{messages:?}");
    std::fs::write(&dylib, bytes).unwrap();

    let mut args = os(&common);
    args.extend(os(&[
        user.to_str().unwrap(),
        dylib.to_str().unwrap(),
        "-o",
        dir.join("user").to_str().unwrap(),
    ]));
    let error = link_bytes(&args).unwrap_err();
    assert!(
        error.contains("undefined symbol: dyld_stub_binder"),
        "{error}"
    );
    args.push("-bind_at_load".into());
    link_bytes(&args).unwrap();
    args.pop();
    args.push("-lSystem".into());
    link_bytes(&args).unwrap();
}
