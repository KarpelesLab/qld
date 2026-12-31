//! Objective-C relative method lists and category merging, compared with
//! `ld64.lld` (which implements both) and run on macOS.
//!
//! The metadata is compared through `llvm-objdump --objc-meta-data` on
//! outputs with rebase opcodes (`-no_fixup_chains`, so that it can follow
//! the pointers): addresses are dropped, and the entries of each section
//! are compared as sets, since lld puts a merged category's
//! `__objc_catlist` entry first. Relative method lists are also decoded
//! here, following each name offset to its selector reference and string.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use qld::macho::read::{MachOFile, Source};

use super::{
    base_args, clang_for, compile, host_can_run, ld64_lld, link_bytes, objdump, run, scratch, skip,
    strings, symbols,
};

/// Links `args` (plus `-o output`) with qld; returns the bytes.
fn link(args: &[String], output: &Path) -> Vec<u8> {
    let mut all: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
    all.push("-o".into());
    all.push(output.into());
    let (bytes, _) = link_bytes(&all).unwrap_or_else(|e| panic!("link failed: {e}"));
    std::fs::write(output, &bytes).unwrap();
    super::make_executable(output);
    bytes
}

fn link_lld(lld: &Path, args: &[String], output: &Path) {
    let result = Command::new(lld)
        .args(args)
        .arg("-o")
        .arg(output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "ld64.lld: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

/// The Objective-C metadata dump, without addresses, as sorted entries per
/// section.
fn metadata(file: &Path) -> Option<Vec<(String, BTreeSet<String>)>> {
    let text = objdump(&["--macho", "--objc-meta-data"], file)?;
    let mut sections: Vec<(String, BTreeSet<String>)> = Vec::new();
    let mut entry = String::new();
    let flush = |entry: &mut String, sections: &mut Vec<(String, BTreeSet<String>)>| {
        if let Some((_, set)) = sections.last_mut()
            && !entry.is_empty()
        {
            set.insert(std::mem::take(entry));
        }
        entry.clear();
    };
    for line in text.lines().skip(1) {
        let line: String = line
            .split_whitespace()
            .filter(|w| !w.starts_with("0x") && !w.starts_with("(0x"))
            .collect::<Vec<_>>()
            .join(" ");
        if line.starts_with("Contents of") {
            flush(&mut entry, &mut sections);
            sections.push((line, BTreeSet::new()));
        } else if line.split(' ').next().is_some_and(|word| {
            // 16 digits, or 8 for arm64_32.
            matches!(word.len(), 8 | 16) && word.bytes().all(|b| b.is_ascii_hexdigit())
        }) {
            // An entry: its address and the symbol there (lld names merged
            // categories differently), then its fields.
            flush(&mut entry, &mut sections);
            entry.push_str("entry\n");
        } else if sections
            .last()
            .is_some_and(|(name, _)| name.contains("refs)"))
        {
            // Selector and class references: one entry per line, in
            // whatever order the compiler emitted them for this target.
            flush(&mut entry, &mut sections);
            entry.push_str(&line);
            flush(&mut entry, &mut sections);
        } else {
            entry.push_str(&line);
            entry.push('\n');
        }
    }
    flush(&mut entry, &mut sections);
    Some(sections)
}

/// Compares two metadata dumps; on a difference, panics with the first
/// section and the entries only one side has, in full.
fn same_metadata(
    ours: &[(String, BTreeSet<String>)],
    theirs: &[(String, BTreeSet<String>)],
    what: &str,
) {
    let names =
        |m: &[(String, BTreeSet<String>)]| m.iter().map(|s| s.0.clone()).collect::<Vec<_>>();
    assert_eq!(names(ours), names(theirs), "{what}: sections");
    for ((name, left), (_, right)) in ours.iter().zip(theirs) {
        if left != right {
            let only_left: Vec<&String> = left.difference(right).collect();
            let only_right: Vec<&String> = right.difference(left).collect();
            panic!(
                "{what}: {name} differs\n--- only in the first:\n{}\n--- only in the second:\n{}",
                only_left
                    .iter()
                    .map(|e| e.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                only_right
                    .iter()
                    .map(|e| e.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        }
    }
}

/// Reads the pointer (of `word` bytes) at `address` in an image with rebase opcodes.
fn pointer_at(data: &[u8], sections: &[(u64, u64, u64)], address: u64, is64: bool) -> Option<u64> {
    let (addr, _, offset) = sections
        .iter()
        .find(|&&(a, size, _)| address >= a && address < a + size)?;
    let at = (offset + (address - addr)) as usize;
    Some(super::pointer(data, at, is64))
}

fn string_at(data: &[u8], sections: &[(u64, u64, u64)], address: u64) -> Option<String> {
    let (addr, _, offset) = sections
        .iter()
        .find(|&&(a, size, _)| address >= a && address < a + size)?;
    let at = (offset + (address - addr)) as usize;
    let rest = data.get(at..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// The methods of the relative method lists in `__TEXT,__objc_methlist`,
/// as `selector types implementation-symbol`.
fn relative_methods(data: &[u8]) -> BTreeSet<String> {
    let file = MachOFile::parse(data, Source::new(Path::new("out"))).unwrap();
    let mut sections = Vec::new();
    let mut methlist = None;
    for command in file.load_commands() {
        if let Ok(segment) = command.unwrap().segment() {
            for section in segment.sections.iter() {
                sections.push((section.addr, section.size, u64::from(section.offset)));
                if section.sectname == b"__objc_methlist" {
                    assert_eq!(section.segname, b"__TEXT");
                    methlist = Some((section.addr, section.size, u64::from(section.offset)));
                }
            }
        }
    }
    let (addr, size, offset) = methlist.expect("__objc_methlist");
    let functions: Vec<(u64, String)> = symbols(data)
        .into_iter()
        .filter(|s| s.is_defined())
        .map(|s| (s.n_value, s.name))
        .collect();
    let read32 = |at: u64| {
        let at = at as usize;
        u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
    };
    let mut out = BTreeSet::new();
    let mut at = 0u64;
    while at < size {
        // Lists are 4-byte aligned.
        at = at.next_multiple_of(4);
        if at >= size {
            break;
        }
        let header = read32(offset + at);
        let count = read32(offset + at + 4);
        assert_eq!(header & 0x8000_ffff, 0x8000_000c, "relative, entsize 12");
        for index in 0..u64::from(count) {
            let entry = at + 8 + index * 12;
            let field = |n: u64| {
                let place = addr + entry + n * 4;
                place.wrapping_add(read32(offset + entry + n * 4) as i32 as i64 as u64)
            };
            let selref = field(0);
            let name_address =
                pointer_at(data, &sections, selref, file.is64()).expect("selector reference");
            let selector = string_at(data, &sections, name_address).expect("selector");
            let types = string_at(data, &sections, field(1)).expect("types");
            let imp = field(2);
            let function = functions
                .iter()
                .find(|(address, name)| *address == imp && name.contains('['))
                .map_or_else(|| format!("{imp:#x}"), |(_, name)| name.clone());
            out.insert(format!("{selector} {types} {function}"));
        }
        at += 8 + u64::from(count) * 12;
    }
    out
}

/// `ld64.lld` writes 8 bytes for each 4-byte lazy pointer of arm64_32, the
/// last one over the start of the next section: the `isa` of the first
/// class. Puts it back, so that the metadata can be compared.
fn restore_first_isa(file: &Path) {
    let mut data = std::fs::read(file).unwrap();
    let address = |name| super::symbol_address(&data, name).unwrap();
    let class = address("_OBJC_CLASS_$_Base");
    let metaclass = u32::try_from(address("_OBJC_METACLASS_$_Base")).unwrap();
    let parsed = MachOFile::parse(&data, Source::new(file)).unwrap();
    let at = parsed
        .load_commands()
        .filter_map(|c| c.unwrap().segment().ok())
        .flat_map(|s| s.sections.iter().collect::<Vec<_>>())
        .find(|s| s.sectname == b"__objc_data" && s.addr == class)
        .map(|s| s.offset as usize)
        .expect("the class starts __objc_data");
    let stored = super::u32_le(&data, at);
    assert!(stored == 0 || stored == metaclass, "{stored:#x}");
    data[at..at + 4].copy_from_slice(&metaclass.to_le_bytes());
    std::fs::write(file, data).unwrap();
}

#[test]
fn relative_method_lists_and_category_merging() {
    // The arm64 metadata of each variant, which x86_64's must match.
    let mut arm64_metadata = std::collections::HashMap::new();
    for arch in super::ARCHS {
        if !clang_for(arch) {
            skip(
                "relative_method_lists_and_category_merging",
                &format!("clang cannot target {arch}-apple-macos"),
            );
            continue;
        }
        let object = compile("objc_categories", "objc_categories.m", arch, &[]);
        let dir = scratch("objc_categories");
        for (variant, extra) in [
            ("relative", &[][..]),
            ("merged", &["-objc_category_merging"][..]),
            ("absolute", &["-no_objc_relative_method_lists"][..]),
            (
                "absolute-merged",
                &["-no_objc_relative_method_lists", "-objc_category_merging"][..],
            ),
        ] {
            let mut args = base_args(arch);
            args.extend(strings(extra));
            args.extend(strings(&[object.to_str().unwrap(), "-lobjc", "-lSystem"]));
            let exe = dir.join(format!("{variant}-{arch}"));
            link(&args, &exe);
            if host_can_run(arch) {
                assert_eq!(run(&exe).unwrap(), "categories 305\n", "{arch} {variant}");
            }

            // Rebase opcodes, for the metadata comparisons.
            args.push("-no_fixup_chains".into());
            let legacy = dir.join(format!("{variant}-{arch}-legacy"));
            let bytes = link(&args, &legacy);
            let relative = !variant.starts_with("absolute");
            let names = super::section_names(&bytes);
            assert_eq!(
                names.iter().any(|n| n == "__objc_methlist"),
                relative,
                "{arch} {variant}: {names:?}"
            );
            if relative {
                let methods = relative_methods(&bytes);
                for wanted in [
                    "base i16@0:8 -[Base(Doubling) base]",
                    "base i16@0:8 -[Base base]",
                    "factor i16@0:8 +[Base(Doubling) factor]",
                    "second i16@0:8 +[NSObject(Second) second]",
                    "load v16@0:8 +[Base(Loading) load]",
                ] {
                    // Frame offsets count pointers.
                    let wanted = if arch == "arm64_32" {
                        &wanted.replace("16@0:8", "8@0:4")
                    } else {
                        wanted
                    };
                    assert!(
                        methods.contains(wanted),
                        "{arch} {variant}: {wanted} in {methods:#?}"
                    );
                }
            }
            let ours = metadata(&legacy);
            if arch == "arm64" {
                arm64_metadata.insert(variant, ours.clone());
            } else if arch == "x86_64"
                && let (Some(ours), Some(Some(arm64))) = (&ours, arm64_metadata.get(variant))
            {
                same_metadata(ours, arm64, &format!("{variant}: x86_64 vs arm64"));
            }
            if variant.ends_with("merged") {
                // One category is left for NSObject and one for +load.
                let catlist = super::section_contents(&bytes, "__objc_catlist").unwrap();
                let word = if arch == "arm64_32" { 4 } else { 8 };
                assert_eq!(catlist.len(), 2 * word, "{arch} {variant}");
            }

            let Some(lld) = ld64_lld() else {
                continue;
            };
            let reference = dir.join(format!("{variant}-{arch}-lld"));
            link_lld(&lld, &args, &reference);
            if arch == "arm64_32" {
                restore_first_isa(&reference);
            }
            if relative {
                let reference_bytes = std::fs::read(&reference).unwrap();
                assert_eq!(
                    relative_methods(&bytes),
                    relative_methods(&reference_bytes),
                    "{arch} {variant}: qld vs ld64.lld"
                );
            }
            // ld64.lld does not merge x86_64 categories whose lists point
            // into string sections without symbols; x86_64 is compared with
            // arm64 above instead.
            if arch == "x86_64" && variant.ends_with("merged") {
                continue;
            }
            if let (Some(ours), Some(theirs)) = (ours, metadata(&reference)) {
                same_metadata(
                    &ours,
                    &theirs,
                    &format!("{arch} {variant}: qld vs ld64.lld"),
                );
            }
        }
    }
}

/// Counts how often the link reads one input: once per link attempt.
#[derive(Debug)]
struct CountReads {
    path: std::path::PathBuf,
    reads: std::sync::atomic::AtomicUsize,
}

impl qld::input::source::InputProvider for CountReads {
    fn read(&self, path: &Path) -> Option<std::sync::Arc<[u8]>> {
        if path == self.path {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        None
    }

    fn contains(&self, _: &Path) -> bool {
        false
    }
}

/// Links `args` and returns how many times `object` was read.
fn reads_of(object: &Path, args: &[String]) -> usize {
    let mut argv = vec![std::ffi::OsString::from("ld64.qld")];
    argv.extend(args.iter().map(std::ffi::OsString::from));
    let qld::args::ParseOutcome::Link(parsed) = qld::args::parse_darwin(&argv).unwrap() else {
        panic!("not a link");
    };
    let mut options = parsed.into_options();
    let counter = std::sync::Arc::new(CountReads {
        path: object.to_path_buf(),
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    options.input_provider = Some(counter.clone());
    qld::link_to_memory(&options, &qld::diag::Collect::new()).unwrap();
    counter.reads.load(std::sync::atomic::Ordering::Relaxed)
}

/// A link that needs selector stubs and, for its relative method lists,
/// selector references no input has, generates both after one attempt:
/// it reads its inputs twice, not three times.
#[test]
fn selector_stubs_and_references_take_one_more_attempt() {
    let arch = "arm64";
    if !clang_for(arch) {
        skip(
            "selector_stubs_attempts",
            "clang cannot target arm64-apple-macos",
        );
        return;
    }
    let dir = scratch("selector_attempts");
    let objc = compile("selector_attempts", "objc.m", arch, &[]);
    let hello = compile("selector_attempts", "hello.c", arch, &[]);
    // `+initialize` is never sent in `objc.m`, so nothing refers to its
    // selector; this calls a selector stub, which upstream clang does not
    // emit for Objective-C sources.
    let source = dir.join("stub_call.c");
    std::fs::write(
        &source,
        "int answer_stub(void *) __asm__(\"_objc_msgSend$answer\");\n\
         int call_answer(void *receiver) { return answer_stub(receiver); }\n",
    )
    .unwrap();
    let stub_call = dir.join("stub_call.o");
    assert!(super::tool_works(
        "clang",
        &[
            "--target=arm64-apple-macos13",
            "-O1",
            "-c",
            source.to_str().unwrap(),
            "-o",
            stub_call.to_str().unwrap(),
        ]
    ));

    let mut plain = base_args(arch);
    plain.extend(strings(&[
        hello.to_str().unwrap(),
        "-lSystem",
        "-o",
        "unused",
    ]));
    let once = reads_of(&hello, &plain);
    assert!(once > 0, "the provider is not asked for the inputs");

    let mut args = base_args(arch);
    args.extend(strings(&[
        objc.to_str().unwrap(),
        stub_call.to_str().unwrap(),
        "-lobjc",
        "-lSystem",
        "-objc_relative_method_lists",
        // Plain pointers, which `relative_methods` can follow.
        "-no_fixup_chains",
    ]));
    let exe = dir.join("both");
    let bytes = link(&args, &exe);
    let names: BTreeSet<String> = symbols(&bytes).into_iter().map(|s| s.name).collect();
    assert!(names.contains("_objc_msgSend$answer"), "{names:?}");
    let methods = relative_methods(&bytes);
    assert!(
        methods.iter().any(|m| m.contains("initialize")),
        "{methods:?}"
    );
    args.extend(strings(&["-o", "unused"]));
    assert_eq!(
        reads_of(&objc, &args),
        2 * once,
        "link attempts (reads of the object per attempt: {once})"
    );
}
