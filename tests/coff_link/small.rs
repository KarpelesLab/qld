//! The options that change little: `--compat-implib`,
//! `--dll-search-prefix`, `--[no-]leading-underscore`, `--base-file`,
//! `--force-exe-suffix`, `--dependent-load-flag`, `--functionpadmin`, `-t`
//! and `-y`.

use super::*;

use std::sync::{Arc, Mutex};

const EXPORTS: &str = "\
__declspec(dllexport) int f(int x) { return x + 1; }\n\
__declspec(dllexport) int value = 3;\n\
__declspec(dllexport) int *pointer = &value;\n";

fn words(args: &[&str]) -> Vec<String> {
    args.iter().map(|word| (*word).to_owned()).collect()
}

/// The MinGW GCC to make objects with, unless there is none.
fn gcc() -> Option<String> {
    let gcc = mingw("gcc");
    if tool(&gcc).is_none() {
        skip(&format!("{gcc} not found"));
        return None;
    }
    Some(gcc)
}

fn link(args: &[&str], output: &Path, target: Target) -> String {
    let options = options_for(&words(args), output, target);
    let pe = PeOptions::from_link_options(&options);
    qld_link(&options, &pe).unwrap_or_else(|error| panic!("{args:?}: {error}"))
}

/// The symbols of an archive's index whose names have `part`.
fn index(path: &Path, part: &str) -> Vec<String> {
    let bytes = std::fs::read(path).unwrap();
    let archive = qld::input::Archive::parse(path, &bytes).unwrap();
    let mut names: Vec<String> = archive
        .symbol_index()
        .unwrap()
        .iter()
        .map(|symbol| String::from_utf8_lossy(symbol.unwrap().name).into_owned())
        .filter(|name| name.contains(part))
        .collect();
    names.sort();
    names
}

/// `--compat-implib` against GNU ld's, for both machines.
#[test]
fn compat_implib() {
    let Some(gcc) = gcc() else {
        return;
    };
    let dir = scratch("compat-implib");
    let mut kits = vec![(gcc, "i386pep", pe_target())];
    kits.extend(i386_gcc().map(|gcc| (gcc, "i386pe", i386_target())));
    for (gcc, emulation, target) in kits {
        let Some(object) = compile_via(&gcc, &dir, emulation, EXPORTS, &[]) else {
            return;
        };
        let ours = dir.join("ours.dll.a");
        let common = ["-m", emulation, "-shared", "-e", "0", object.as_str()];
        let implib = format!("--out-implib={}", ours.display());
        let args = [&common[..], &["--compat-implib", implib.as_str()]].concat();
        link(&args, &dir.join("compat.dll"), target);
        let names = index(&ours, "imp_");
        assert!(names.contains(&"___imp_f".to_owned()), "{names:?}");
        assert_eq!(names.len(), 6, "{names:?}");
        let args = [
            &common[..],
            &["--compat-implib", "--out-implib=gnu.dll.a"],
            &["-o", "gnu.dll"],
        ]
        .concat();
        if tool(&mingw("ld")).is_none() || run(&mingw("ld"), &args, &dir).is_none() {
            return;
        }
        assert_eq!(names, index(&dir.join("gnu.dll.a"), "imp_"));
        // The other name is one of the same address table entry.
        let user = "extern int (*___imp_f)(int);\n\
                    int start(void) { return ___imp_f(1); }\n";
        let user = if target == i386_target() {
            user.replace("___imp_f", "__imp_f")
        } else {
            user.to_owned()
        };
        let Some(user) = compile_via(&gcc, &dir, "user", &user, &["-O1"]) else {
            return;
        };
        let start = if target == i386_target() {
            "_start"
        } else {
            "start"
        };
        let library = ours.to_str().unwrap();
        let args = ["-m", emulation, "-e", start, user.as_str(), library];
        link(&args, &dir.join("user.exe"), target);
        let Some(imports) = readobj(&dir, "user.exe", &["--coff-imports"]) else {
            continue;
        };
        assert!(imports.contains("Symbol: f ("), "{imports}");
    }
}

/// `-lf` takes `cygf.dll` before `libf.dll`, but after `libf.a`.
#[test]
fn dll_search_prefix() {
    let Some(gcc) = gcc() else {
        return;
    };
    let dir = scratch("dll-search-prefix");
    let Some(library) = compile_via(&gcc, &dir, "library", EXPORTS, &[]) else {
        return;
    };
    let user = "int f(int); int start(void) { return f(1); }";
    let Some(user) = compile_via(&gcc, &dir, "user", user, &[]) else {
        return;
    };
    for name in ["cygf.dll", "libf.dll"] {
        let args = ["-m", "i386pep", "-shared", "-e", "0", library.as_str()];
        link(&args, &dir.join(name), pe_target());
    }
    let search = dir.to_str().unwrap();
    let common = ["-m", "i386pep", "-e", "start", user.as_str(), "-L", search];
    let imported = |more: &[&str], expected: &str| {
        let args = [&common[..], &["-lf"], more].concat();
        link(&args, &dir.join("user.exe"), pe_target());
        if let Some(imports) = readobj(&dir, "user.exe", &["--coff-imports"]) {
            assert!(imports.contains(&format!("Name: {expected}")), "{imports}");
        }
    };
    imported(&[], "libf.dll");
    imported(&["--dll-search-prefix=cyg"], "cygf.dll");
    if run(&mingw("ar"), &["rc", "libf.a", "library.o"], &dir).is_some() {
        let args = [&common[..], &["-lf", "--dll-search-prefix", "cyg"]].concat();
        link(&args, &dir.join("user.exe"), pe_target());
        let imports = readobj(&dir, "user.exe", &["--coff-imports"]).unwrap_or_default();
        assert!(!imports.contains("Name: "), "{imports}");
    }
}

/// i386 objects made with `-fno-leading-underscore`: the entry point, the
/// exports and the names an import library gives.
#[test]
fn no_leading_underscore() {
    let Some(gcc) = i386_gcc() else {
        return;
    };
    let dir = scratch("no-leading-underscore");
    let flags = ["-fno-leading-underscore", "-O1"];
    let Some(library) = compile_via(&gcc, &dir, "library", EXPORTS, &flags) else {
        return;
    };
    let implib = dir.join("libplain.dll.a");
    let out_implib = format!("--out-implib={}", implib.display());
    let common = [
        "-m",
        "i386pe",
        "--no-leading-underscore",
        "-shared",
        "-e",
        "0",
        library.as_str(),
    ];
    let args = [&common[..], &[out_implib.as_str(), "--export-all-symbols"]].concat();
    link(&args, &dir.join("plain.dll"), i386_target());
    assert_eq!(
        index(&implib, "imp_"),
        ["__imp_f", "__imp_pointer", "__imp_value"]
    );
    let user = "int f(int);\n\
                int mainCRTStartup(void) { return f(1); }\n";
    let Some(user) = compile_via(&gcc, &dir, "user", user, &flags) else {
        return;
    };
    let dll = dir.join("plain.dll");
    for library in [implib.to_str().unwrap(), dll.to_str().unwrap()] {
        let args = [
            "-m",
            "i386pe",
            "--no-leading-underscore",
            user.as_str(),
            library,
        ];
        let messages = link(&args, &dir.join("user.exe"), i386_target());
        assert!(messages.is_empty(), "{messages}");
        let headers = readobj(&dir, "user.exe", &["--file-headers"]).unwrap_or_default();
        assert!(!headers.contains("AddressOfEntryPoint: 0x0\n"), "{headers}");
    }
}

/// `--base-file` holds the addresses GNU ld puts in it.
#[test]
fn base_file() {
    let Some(gcc) = gcc() else {
        return;
    };
    let dir = scratch("base-file");
    let mut kits = vec![(gcc, "i386pep", pe_target())];
    kits.extend(i386_gcc().map(|gcc| (gcc, "i386pe", i386_target())));
    let read = |name: &str| {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        let mut sites: Vec<u64> = bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|site| u64::from_le_bytes(*site))
            .collect();
        sites.sort_unstable();
        sites
    };
    let source = "int a; int *p = &a; int *q[2] = {&a, &a + 1}; int f(void) { return *p; }";
    for (gcc, emulation, target) in kits {
        let Some(object) = compile_via(&gcc, &dir, emulation, source, &["-O1"]) else {
            return;
        };
        let common = ["-m", emulation, "-shared", "-e", "0", object.as_str()];
        let ours = format!("--base-file={}", dir.join("ours.base").display());
        let args = [&common[..], &[ours.as_str()]].concat();
        link(&args, &dir.join("base.dll"), target);
        let sites = read("ours.base");
        assert!(sites.len() >= 3, "{sites:x?}");
        let args = [&common[..], &["--base-file=gnu.base", "-o", "gnu.dll"]].concat();
        // A 32-bit ld writes 4 bytes for each.
        if cfg!(windows) || tool(&mingw("ld")).is_none() {
            skip("GNU ld for this host's base file not found");
            return;
        }
        if run(&mingw("ld"), &args, &dir).is_none() {
            return;
        }
        // The data is the same distance apart, wherever each puts it.
        let gnu = read("gnu.base");
        let gaps = |sites: &[u64]| -> Vec<u64> {
            let data = sites.iter().rev().take(3).copied().collect::<Vec<_>>();
            data.windows(2).map(|pair| pair[0] - pair[1]).collect()
        };
        assert_eq!(sites.len(), gnu.len(), "{sites:x?} {gnu:x?}");
        assert_eq!(gaps(&sites), gaps(&gnu), "{sites:x?} {gnu:x?}");
    }
}

/// `--force-exe-suffix` makes a copy, but not of a `.exe` or `.dll` file.
#[test]
fn force_exe_suffix() {
    let Some(gcc) = gcc() else {
        return;
    };
    let dir = scratch("force-exe-suffix");
    let source = "int start(void) { return 0; }";
    let Some(object) = compile_via(&gcc, &dir, "start", source, &[]) else {
        return;
    };
    for (name, copied) in [
        ("a", true),
        ("b.bin", true),
        ("c.EXE", false),
        ("d.dll", false),
    ] {
        let copy = dir.join(format!("{name}.exe"));
        let _ = std::fs::remove_file(&copy);
        let args = [
            "-m",
            "i386pep",
            "-e",
            "start",
            object.as_str(),
            "--force-exe-suffix",
        ];
        link(&args, &dir.join(name), pe_target());
        assert_eq!(copy.is_file(), copied, "{name}");
        if copied {
            assert!(std::fs::read(&copy).unwrap() == std::fs::read(dir.join(name)).unwrap());
        }
    }
}

/// `--dependent-load-flag` is written where the loader looks for it, if
/// there is such a place.
#[test]
fn dependent_load_flag() {
    let Some(gcc) = gcc() else {
        return;
    };
    let dir = scratch("dependent-load-flag");
    let mut kits = vec![(gcc, "i386pep", pe_target(), "start")];
    kits.extend(i386_gcc().map(|gcc| (gcc, "i386pe", i386_target(), "_start")));
    for (gcc, emulation, target, start) in kits {
        for (size, fits) in [("0x70", true), ("0x30", false), ("", false)] {
            let mut source = "int start(void) { return 0; }\n".to_owned();
            if !size.is_empty() {
                source += &format!("const unsigned _load_config_used[0x70 / 4] = {{{size}}};\n");
            }
            let Some(object) = compile_via(&gcc, &dir, "config", &source, &[]) else {
                return;
            };
            let args = [
                "-m",
                emulation,
                "-e",
                start,
                object.as_str(),
                "--dependent-load-flag=0x800",
            ];
            let messages = link(&args, &dir.join("config.exe"), target);
            assert_eq!(messages.is_empty(), fits, "{messages}");
            if !fits {
                assert!(
                    messages.starts_with("warning: --dependent-load-flag has no effect"),
                    "{messages}"
                );
                continue;
            }
            let config = readobj(&dir, "config.exe", &["--coff-load-config"]).unwrap_or_default();
            if !config.is_empty() {
                assert!(config.contains("DependentLoadFlags: 0x800"), "{config}");
            }
        }
    }
}

/// `--functionpadmin` leaves room before the functions of an object that
/// says its code can be patched, where lld does.
#[test]
fn functionpadmin() {
    if tool("clang").is_none() || tool("ld.lld").is_none() {
        skip("clang or ld.lld not found");
        return;
    }
    let dir = scratch("functionpadmin");
    let source = "\
int __attribute__((noinline)) first(void) { return 1; }\n\
int __attribute__((noinline)) second(void) { return 2; }\n\
int start(void) { return first() + second(); }\n";
    std::fs::write(dir.join("pad.c"), source).unwrap();
    let arm64 = Target::new(
        BinaryFormat::Pe,
        Architecture::Aarch64,
        Endianness::Little,
        PointerWidth::Bits64,
        OperatingSystem::Windows,
    );
    for (triple, emulation, target, patchable, option) in [
        ("x86_64", "i386pep", pe_target(), true, "--functionpadmin"),
        (
            "x86_64",
            "i386pep",
            pe_target(),
            true,
            "--functionpadmin=40",
        ),
        (
            "x86_64",
            "i386pep",
            pe_target(),
            false,
            "--functionpadmin=40",
        ),
        ("i686", "i386pe", i386_target(), true, "--functionpadmin"),
        ("aarch64", "arm64pe", arm64, false, "--functionpadmin=16"),
    ] {
        let triple = format!("--target={triple}-w64-windows-gnu");
        let mut args = vec![
            triple.as_str(),
            "-O1",
            "-ffreestanding",
            "-ffunction-sections",
            "-c",
            "pad.c",
            "-o",
            "pad.o",
        ];
        if patchable {
            args.extend(["-fms-hotpatch", "-gcodeview"]);
        }
        if run("clang", &args, &dir).is_none() {
            return;
        }
        let object = dir.join("pad.o");
        let start = if emulation == "i386pe" {
            "_start"
        } else {
            "start"
        };
        let common = ["-m", emulation, "-e", start, option];
        let args = [&common[..], &[object.to_str().unwrap()]].concat();
        link(&args, &dir.join("qld.exe"), target);
        let args = [&common[..], &["pad.o", "-o", "lld.exe"]].concat();
        if run("ld.lld", &args, &dir).is_none() {
            return;
        }
        // The distances between the functions.
        let gaps = |file: &str| -> Option<Vec<u64>> {
            let text = readobj(&dir, file, &["--symbols"])?;
            let value = |name: &str| -> u64 {
                let at = [format!("Name: {name}\n"), format!("Name: _{name}\n")]
                    .iter()
                    .find_map(|line| text.find(line.as_str()))
                    .unwrap_or_else(|| panic!("{name}: {text}"));
                let (_, rest) = text[at..].split_once("Value: ").unwrap();
                rest.lines().next().unwrap().parse().unwrap()
            };
            let places = ["first", "second", "start"].map(value);
            Some(places.windows(2).map(|pair| pair[1] - pair[0]).collect())
        };
        let Some(ours) = gaps("qld.exe") else {
            return;
        };
        assert_eq!(Some(ours), gaps("lld.exe"), "{triple} {option}");
    }
}

/// `-t` names the inputs, `-y` those with a symbol, in GNU ld's words.
#[test]
fn trace() {
    let Some(gcc) = gcc() else {
        return;
    };
    let dir = scratch("trace");
    let user = "int f(int); int start(void) { return f(1); }";
    let Some(user) = compile_via(&gcc, &dir, "user", user, &[]) else {
        return;
    };
    if compile_via(&gcc, &dir, "library", EXPORTS, &[]).is_none()
        || run(&mingw("ar"), &["rc", "libf.a", "library.o"], &dir).is_none()
    {
        return;
    }
    let library = dir.join("libf.a").to_str().unwrap().to_owned();
    let args = ["-m", "i386pep", "-e", "start", &user, &library, "-t", "-yf"];
    let mut options = options_for(&words(&args), &dir.join("trace.exe"), pe_target());
    let text = Arc::new(Mutex::new(String::new()));
    let collected = Arc::clone(&text);
    options.map_output = Some(qld::args::TextOutput::new(move |line| {
        collected.lock().unwrap().push_str(line);
    }));
    let pe = PeOptions::from_link_options(&options);
    let messages = qld_link(&options, &pe).unwrap();
    assert_eq!(*text.lock().unwrap(), format!("{user}\n{library}\n"));
    assert_eq!(
        messages,
        format!("note: {user}: reference to f\nnote: {library}(library.o): definition of f")
    );
    options.trace = false;
    options.cref = true;
    text.lock().unwrap().clear();
    qld_link(&options, &pe).unwrap();
    let text = text.lock().unwrap();
    let mut definition = text.lines().skip_while(|line| !line.starts_with("f "));
    assert_eq!(
        definition.next().unwrap().split_once(' ').unwrap().1.trim(),
        format!("{library}(library.o)")
    );
    assert_eq!(definition.next().unwrap().trim(), user);
}

#[test]
fn optional_archive_requests_and_required_definitions() {
    let dir = scratch("coff-required");
    let Some(compiler) = tool("clang") else {
        skip("clang not found");
        return;
    };
    for (object, body) in [("main", "ret"), ("ref", "call optional; ret")] {
        std::fs::write(
            dir.join(format!("{object}.s")),
            format!(".text\n.globl main\nmain: {body}\n"),
        )
        .unwrap();
        let result = Command::new(&compiler)
            .current_dir(&dir)
            .args([
                "--target=x86_64-windows-gnu",
                "-c",
                &format!("{object}.s"),
                "-o",
                &format!("{object}.o"),
            ])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    }
    for (args, success) in [
        (&["-e", "main", "-u", "optional", "main.o"][..], true),
        (&["-e", "main", "-u", "optional", "ref.o"], false),
        (
            &["-e", "main", "--require-defined=missing", "main.o"],
            false,
        ),
        (&["-r", "--require-defined=missing", "main.o"], false),
        (&["-r", "--require-defined=main", "main.o"], true),
        (
            &[
                "-e",
                "main",
                "-u",
                "optional",
                "--require-defined=optional",
                "main.o",
            ],
            false,
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_qld"))
            .current_dir(&dir)
            .args(["-m", "i386pep", "-o", "out"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), success, "{args:?}: {output:?}");
        if !success {
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("symbol"),
                "{output:?}"
            );
        }
    }
}

fn map_input(dir: &Path) -> Option<PathBuf> {
    let Some(compiler) = tool("clang") else {
        skip("clang not found");
        return None;
    };
    std::fs::write(
        dir.join("simple.s"),
        ".text\n.globl start\nstart: nop\ninner: ret\n",
    )
    .unwrap();
    let result = Command::new(compiler)
        .current_dir(dir)
        .args([
            "--target=x86_64-windows-gnu",
            "-c",
            "simple.s",
            "-o",
            "simple.o",
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    Some(dir.join("simple.o"))
}

#[test]
fn pe_and_coff_maps_and_make_dependencies() {
    let dir = scratch("coff-map");
    let Some(_) = map_input(&dir) else { return };
    for (output, mode) in [("image.exe", &["-e", "start"][..]), ("partial.o", &["-r"])] {
        let invoke = |extra: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_qld"))
                .current_dir(&dir)
                .args(["-m", "i386pep", "-o", output, "simple.o"])
                .args(mode)
                .args(extra)
                .output()
                .unwrap()
        };
        let result = invoke(&[
            "-M",
            "-Map=map",
            "--print-map-locals",
            "--cref",
            "--stats",
            "--time-trace-granularity=0",
            "--time-trace",
            "--dependency-file=deps",
        ]);
        assert!(result.status.success(), "{result:?}");
        let text = std::fs::read_to_string(dir.join("map")).unwrap();
        assert_eq!(result.stdout, text.as_bytes());
        let (_, cref) = text.split_once("Cross Reference Table").unwrap();
        assert!(
            cref.lines()
                .any(|line| line.starts_with("start ") && line.ends_with("simple.o")),
            "{cref}"
        );
        assert!(!cref.contains("inner"), "{cref}");
        let standalone = invoke(&["--cref"]);
        assert!(standalone.status.success(), "{standalone:?}");
        assert!(text.ends_with(std::str::from_utf8(&standalone.stdout).unwrap()));
        assert!(standalone.stdout.starts_with(b"\nCross Reference Table"));
        let stats = String::from_utf8_lossy(&result.stderr);
        assert!(stats.contains("total time in link"), "{stats}");
        let trace = std::fs::read_to_string(dir.join(format!("{output}.time-trace"))).unwrap();
        for name in ["link", "inputs", "resolution", "write"] {
            assert!(trace.contains(&format!("\"name\":\"{name}\"")), "{trace}");
        }
        for expected in ["simple.o:(.text)", " start", "(local) inner"] {
            assert!(text.contains(expected), "missing {expected} in {text}");
        }
        let start = text.lines().find(|l| l.ends_with(" start")).unwrap();
        let value = u64::from_str_radix(start.split_whitespace().next().unwrap(), 16).unwrap();
        assert_eq!(value == 0, mode == ["-r"], "{text}");
        let object = dir.join("simple.o");
        let mut args = words(&["-m", "i386pep", object.to_str().unwrap()]);
        args.extend(words(mode));
        let options = options_from(&args, &dir.join(output));
        let (bytes, report) = options.link_to_memory_with_report(&Collect::new()).unwrap();
        assert_eq!(report.output_size, bytes.len() as u64);
        assert_eq!(report.dependencies, [object]);
        let code = report.sections.iter().find(|s| s.name == b".text").unwrap();
        assert_eq!(code.address, value);
        assert!(code.size >= 2);
        let deps = std::fs::read_to_string(dir.join("deps")).unwrap();
        assert!(
            deps.starts_with(&format!("{output}:")) && deps.ends_with("\n\nsimple.o:\n"),
            "{deps}"
        );
        for broken in [
            "-Map=missing/map",
            "--dependency-file=missing/out.d",
            "--time-trace=missing/trace",
        ] {
            std::fs::write(dir.join(output), b"old").unwrap();
            let result = invoke(&[broken]);
            assert!(!result.status.success(), "{broken}: {result:?}");
            assert_eq!(std::fs::read(dir.join(output)).unwrap(), b"old");
        }
    }
}

#[test]
fn pe_control_and_side_files_can_stay_in_memory() {
    let dir = scratch("coff-memory-output");
    let Some(object) = map_input(&dir) else {
        return;
    };
    let mut options = options_from(
        &words(&[
            "-m",
            "i386pep",
            "-shared",
            "-e",
            "start",
            object.to_str().unwrap(),
        ]),
        &dir.join("test.dll"),
    );
    let def = dir.join("input.def");
    std::fs::write(&def, "invalid file").unwrap();
    options.input_provider = Some(Arc::new(
        qld::MemoryFiles::new().with(def.clone(), &b"EXPORTS\n start\n"[..]),
    ));
    options.pe.def_file = Some(def);
    options.pe.out_implib = Some(dir.join("imports.lib"));
    options.pe.output_def = Some(dir.join("output.def"));
    options.pe.implib_buffer = Some(qld::OutputBuffer::new());
    options.pe.def_buffer = Some(qld::OutputBuffer::new());
    options.dependency_file = Some(dir.join("deps"));
    let bytes = qld::link_to_memory(&options, &Collect::new()).unwrap();
    assert!(bytes.starts_with(b"MZ"));
    assert!(
        options
            .pe
            .implib_buffer
            .unwrap()
            .take()
            .unwrap()
            .starts_with(b"!<arch>\n")
    );
    let def = options.pe.def_buffer.unwrap().take().unwrap();
    assert!(String::from_utf8_lossy(&def).contains("start"));
    let deps = std::fs::read_to_string(dir.join("deps")).unwrap();
    assert!(
        deps.contains("simple.o") && !deps.contains("input.def"),
        "{deps}"
    );
    for file in ["test.dll", "imports.lib", "output.def"] {
        assert!(!dir.join(file).exists(), "{file}");
    }
}

#[test]
fn lazy_coff_archive_reports() {
    let dir = scratch("lazy-coff-report");
    let Some(_) = map_input(&dir) else { return };
    let Some(ar) = tool("llvm-ar").or_else(|| tool("ar")) else {
        skip("no archiver");
        return;
    };
    let status = Command::new(ar)
        .current_dir(&dir)
        .args(["crs", "library.a", "simple.o"])
        .status()
        .unwrap();
    assert!(status.success());
    for mode in [&["-r", "-u", "start"][..], &["-e", "start"]] {
        let result = Command::new(env!("CARGO_BIN_EXE_qld"))
            .current_dir(&dir)
            .args([
                "-m",
                "i386pep",
                "--why-extract=why",
                "--print-archive-stats=stats",
                "--print-symbol-counts=-",
                "-o",
                "out",
            ])
            .args(mode)
            .arg("library.a")
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert_eq!(
            result.stdout,
            b"archive library.a 1 1\nsymbols library.a(simple.o) 1 1\n"
        );
        let why = std::fs::read_to_string(dir.join("why")).unwrap();
        assert!(
            why.contains("<internal>\tlibrary.a(simple.o)\tstart\n"),
            "{why}"
        );
        let stats = std::fs::read_to_string(dir.join("stats")).unwrap();
        assert_eq!(stats, "members\textracted\tarchive\n1\t1\tlibrary.a\n");
    }
}

#[test]
fn thin_coff_archives_and_external_dependencies() {
    let dir = scratch("coff-thin-archive");
    let Some(member) = map_input(&dir) else {
        return;
    };
    let Some(ar) = tool("llvm-ar").or_else(|| tool("ar")) else {
        skip("no archiver");
        return;
    };
    let out = dir.join("out");
    for (kind, flags) in [("indexed", "crsT"), ("unindexed", "crST")] {
        let archive = dir.join(format!("lib{kind}.a"));
        let result = Command::new(&ar)
            .current_dir(&dir)
            .arg(flags)
            .arg(&archive)
            .arg("simple.o")
            .output()
            .unwrap();
        if !result.status.success() {
            skip("ar does not support thin archives");
            return;
        }
        for mode in [&["-r", "-u", "start"][..], &["-e", "start"]] {
            let mut args = words(&["-m", "i386pep", "-L", dir.to_str().unwrap()]);
            args.extend(words(mode));
            args.push(format!("-l{kind}"));
            let options = options_from(&args, &out);
            let (image, report) = options.link_to_memory_with_report(&Collect::new()).unwrap();
            assert_eq!(report.archives.len(), 1);
            assert_eq!(report.archives[0].path, archive);
            assert_eq!(report.extractions.len(), 1);
            assert_eq!(
                report.extractions[0].extracted,
                format!("{}(simple.o)", archive.display())
            );
            assert_eq!(report.extractions[0].symbol, b"start");
            assert!(report.dependencies.contains(&archive));
            assert!(report.dependencies.contains(&member));
            let mut direct = words(&["-m", "i386pep"]);
            direct.extend(words(mode));
            direct.push(archive.to_str().unwrap().to_owned());
            let mut virtual_options = options_from(&direct, &out);
            let files = qld::MemoryFiles::new()
                .with(&archive, std::fs::read(&archive).unwrap())
                .with(&member, std::fs::read(&member).unwrap());
            virtual_options.input_provider = Some(Arc::new(files));
            let (virtual_image, virtual_report) = virtual_options
                .link_to_memory_with_report(&Collect::new())
                .unwrap();
            assert_eq!(image, virtual_image);
            assert!(virtual_report.dependencies.is_empty());
            assert_eq!(virtual_report.extractions, report.extractions);
        }
    }
    std::fs::remove_file(&member).unwrap();
    let opts = options_from(
        &words(&[
            "-m",
            "i386pep",
            "-e",
            "start",
            dir.join("libindexed.a").to_str().unwrap(),
        ]),
        &out,
    );
    let error = qld::link_to_memory(&opts, &Collect::new())
        .unwrap_err()
        .to_string();
    assert!(error.contains("simple.o"), "{error}");
}

#[test]
fn print_dependencies_in_pe_and_coff() {
    let dir = scratch("coff-print-dependencies");
    let Some(_) = map_input(&dir) else { return };
    std::fs::write(
        dir.join("calls.s"),
        ".text\n.globl caller\ncaller: call start\ncall start\nret\n.section .text$dead,\"xr\"\ncall start\n",
    )
    .unwrap();
    let compiled = Command::new(tool("clang").unwrap())
        .current_dir(&dir)
        .args([
            "--target=x86_64-windows-gnu",
            "-c",
            "calls.s",
            "-o",
            "calls.o",
        ])
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{compiled:?}");
    for args in [&["-r"][..], &["-e", "caller", "--gc-sections"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_qld"))
            .current_dir(&dir)
            .args(args)
            .args([
                "-m",
                "i386pep",
                "calls.o",
                "simple.o",
                "--print-dependencies",
                "-o",
                "out",
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            concat!(
                "# source\ttarget\ttype\tsymbol\n",
                "calls.o:(.text)\tsimple.o:(.text)\tu\tstart\n",
                "calls.o:(.text$dead)\tsimple.o:(.text)\tu\tstart\n",
            )
        );
    }
}
