//! `--delayload`, and the delay import libraries of GNU `dlltool`.

use super::*;

/// The DLL. `mix` takes arguments in vector and integer registers, which
/// the code that loads the DLL must not lose; `last` is by ordinal. What it
/// exports is in a `.def` file.
const LIBRARY: &str = r#"
#ifdef _WIN64
#define CALL
#else
#define CALL __stdcall
#endif
double CALL mix(double a, int b, double c, int d) {
    return a + 10 * b + 100 * c + 1000 * d;
}
int add_one(int value) { return value + 1; }
int last(void) { return 99; }
"#;

/// Uses the DLL through a jump thunk and through `__imp_`. The DLL is not
/// loaded until the first call.
const CLIENT: &str = r#"
#include <stdio.h>
#include <windows.h>
#ifdef _WIN64
#define CALL
#else
#define CALL __stdcall
#endif
extern double CALL mix(double a, int b, double c, int d);
__declspec(dllimport) int add_one(int value);
extern int last(void);
int main(void) {
    printf("%s\n", GetModuleHandleA("delayed.dll") ? "loaded" : "not loaded");
    printf("%d\n", (int)mix(1.0, 2, 3.0, 4));
    printf("%s\n", GetModuleHandleA("delayed.dll") ? "loaded" : "not loaded");
    printf("%d %d %d\n", add_one(41), last(), last());
    return 0;
}
"#;

const EXPECTED: &[&str] = &["not loaded", "4321", "loaded", "42 99 99"];

/// A toolchain, the target it is for, and what `dlltool` calls the machine.
struct Kit {
    gcc: String,
    dlltool: String,
    target: Target,
    machine: &'static str,
    is_64: bool,
}

fn x86_64() -> Option<Kit> {
    let gcc = mingw("gcc");
    if tool(&gcc).is_none() {
        skip(&format!("{gcc} not found"));
        return None;
    }
    Some(Kit {
        gcc,
        dlltool: mingw("dlltool"),
        target: pe_target(),
        machine: "i386:x86-64",
        is_64: true,
    })
}

fn i386() -> Option<Kit> {
    Some(Kit {
        gcc: i386_gcc()?,
        dlltool: mingw32("dlltool"),
        target: i386_target(),
        machine: "i386",
        is_64: false,
    })
}

impl Kit {
    /// Links `delayed.dll` and `libdelayed.dll.a` with qld, and compiles the
    /// client; `None` when the toolchain cannot.
    fn prepare(&self, dir: &Path, kill_at: bool) -> Option<String> {
        let library = compile_via(&self.gcc, dir, "delayed", LIBRARY, &[])?;
        std::fs::write(
            dir.join("exports.def"),
            if self.is_64 {
                "LIBRARY delayed.dll\nEXPORTS\nmix\nadd_one\nlast @7 NONAME\n"
            } else {
                "LIBRARY delayed.dll\nEXPORTS\nmix@24\nadd_one\nlast @7 NONAME\n"
            },
        )
        .unwrap();
        let args = ["-shared", library.as_str(), "exports.def", "-o"];
        let args = [&args[..], &["delayed.dll", "-fno-lto"]].concat();
        let argv = link_argv_via(&self.gcc, dir, &args)?;
        let argv = argv.into_iter().filter(|word| word != "exports.def");
        let argv: Vec<String> = argv.collect();
        let mut options = options_for(&argv, &dir.join("delayed.dll"), self.target);
        options.kind = qld::args::OutputKind::Shared;
        let mut pe = PeOptions::from_link_options(&options);
        pe.def_file = Some(dir.join("exports.def"));
        pe.kill_at = kill_at;
        pe.out_implib = Some(dir.join("libdelayed.dll.a"));
        qld_link(&options, &pe).unwrap_or_else(|error| panic!("the DLL: {error}"));
        compile_via(&self.gcc, dir, "client", CLIENT, &[])
    }

    /// Links the client with `libraries` and more options. `None` when the
    /// toolchain has no `libdelayimp.a`.
    fn client(&self, dir: &Path, object: &str, output: &str, more: &[&str]) -> Option<String> {
        let found = run(&self.gcc, &["-print-file-name=libdelayimp.a"], dir)?;
        if !Path::new(String::from_utf8_lossy(&found.stdout).trim()).is_file() {
            skip(&format!("{} has no libdelayimp.a", self.gcc));
            return None;
        }
        let args = [object, "-o", output, "-fno-lto", "-ldelayimp"];
        let mut argv = link_argv_via(&self.gcc, dir, &args)?;
        argv.extend(more.iter().map(|word| (*word).to_owned()));
        let options = options_for(&argv, &dir.join(output), self.target);
        let pe = PeOptions::from_link_options(&options);
        Some(qld_link(&options, &pe).unwrap_or_else(|error| panic!("{output}: {error}")))
    }
}

/// The names under one heading of `llvm-readobj --coff-imports`: for each
/// DLL its imports.
fn tables(text: &str, heading: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.ends_with(" {") && !line.starts_with(' ') {
            inside = line.starts_with(heading);
        } else if !inside {
            continue;
        } else if let Some(name) = line.trim().strip_prefix("Name: ") {
            out.push((name.to_owned(), Vec::new()));
        } else if let (Some(name), Some(last)) =
            (line.trim().strip_prefix("Symbol: "), out.last_mut())
        {
            last.1.push(name.to_owned());
        }
    }
    out
}

/// Checks that `file` delay-loads the DLL's three functions, and nothing
/// imports it the usual way.
fn check_tables(dir: &Path, file: &str, mix: &str) {
    let Some(imports) = readobj(dir, file, &["--coff-imports"]) else {
        return;
    };
    let usual = tables(&imports, "Import");
    assert!(!usual.is_empty(), "{imports}");
    assert!(
        usual.iter().all(|(name, _)| name != "delayed.dll"),
        "{file}: {imports}"
    );
    let delayed = tables(&imports, "DelayImport");
    let [(name, symbols)] = delayed.as_slice() else {
        panic!("{file}: {imports}");
    };
    assert_eq!(name, "delayed.dll");
    let mut symbols: Vec<&str> = symbols
        .iter()
        .map(|symbol| symbol.split(" (").next().unwrap())
        .collect();
    symbols.sort_unstable();
    assert_eq!(symbols, ["", "add_one", mix], "{imports}");
}

/// Every kind of import library, and the DLL itself.
fn check_kinds(kit: &Kit, name: &str) {
    let dir = scratch(name);
    let Some(object) = kit.prepare(&dir, false) else {
        return;
    };
    // Case does not matter.
    let option = "--delayload=Delayed.DLL";
    let mut kinds = vec![("libdelayed.dll.a", "qld")];
    let dlltool = ["-m", kit.machine, "-d", "exports.def", "-l", "gnu.a"];
    if tool(&kit.dlltool).is_some() && run(&kit.dlltool, &dlltool, &dir).is_some() {
        kinds.push(("gnu.a", "gnu"));
    }
    let short = ["-m", kit.machine, "-d", "exports.def", "-l", "short.lib"];
    if tool("llvm-dlltool").is_some() && run("llvm-dlltool", &short, &dir).is_some() {
        kinds.push(("short.lib", "short"));
    }
    // A DLL has nothing that says `mix` is `_mix@24`.
    if kit.is_64 {
        kinds.push(("direct.def", "direct"));
    }
    for (library, kind) in kinds {
        let output = format!("{kind}.exe");
        let library = if kind == "direct" {
            // The function without a name cannot be found in the DLL.
            let mut def = std::fs::read_to_string(dir.join("exports.def")).unwrap();
            def = def.replace(" @7 NONAME", "");
            std::fs::write(dir.join("exports.def"), def).unwrap();
            kit.relink(&dir)
        } else {
            dir.join(library)
        };
        let library = library.to_str().unwrap().to_owned();
        for gc in [false, true] {
            let mut more = vec![library.as_str(), option];
            if gc {
                more.push("--gc-sections");
            }
            let Some(messages) = kit.client(&dir, &object, &output, &more) else {
                return;
            };
            assert!(!messages.contains("delay"), "{messages}");
            if kind != "direct" {
                check_tables(&dir, &output, if kit.is_64 { "mix" } else { "mix@24" });
            }
            check_output(&dir, &output, kit.is_64, EXPECTED);
        }
    }
}

impl Kit {
    /// Links the DLL again, with the names in `exports.def`.
    fn relink(&self, dir: &Path) -> PathBuf {
        let object = dir.join("delayed.o");
        let args = ["-shared", object.to_str().unwrap(), "-o", "delayed.dll"];
        let argv = link_argv_via(&self.gcc, dir, &args).unwrap();
        let mut options = options_for(&argv, &dir.join("delayed.dll"), self.target);
        options.kind = qld::args::OutputKind::Shared;
        let mut pe = PeOptions::from_link_options(&options);
        pe.def_file = Some(dir.join("exports.def"));
        qld_link(&options, &pe).unwrap_or_else(|error| panic!("the DLL: {error}"));
        dir.join("delayed.dll")
    }
}

/// `--delayload` with the import library qld writes, GNU `dlltool`'s,
/// `llvm-dlltool`'s short one, and a DLL given directly.
///
/// RUN ON WINDOWS: each executable prints `EXPECTED`.
#[test]
fn delayload() {
    if let Some(kit) = x86_64() {
        check_kinds(&kit, "delayload");
    }
}

/// The same for i386, whose helper is `___delayLoadHelper2@8`.
///
/// RUN ON WINDOWS: each executable prints `EXPECTED`.
#[test]
fn i386_delayload() {
    if let Some(kit) = i386() {
        check_kinds(&kit, "i386-delayload");
    }
}

/// `dlltool --output-delaylib`: binutils 2.45 and later make `.didat$N`
/// sections, older ones `.idata$N` ones and a descriptor in `.text$2`.
fn check_dlltool(kit: &Kit, name: &str) {
    if tool(&kit.dlltool).is_none() {
        skip(&format!("{} not found", kit.dlltool));
        return;
    }
    let dir = scratch(name);
    // dlltool -y always enables --kill-at. Its i386 thunk resolves
    // _mix@24 at link time and looks up "mix" in the DLL at run time.
    let Some(object) = kit.prepare(&dir, !kit.is_64) else {
        return;
    };
    let args = ["-m", kit.machine, "-d", "exports.def", "-y", "delay.a"];
    if run(&kit.dlltool, &args, &dir).is_none() {
        return;
    }
    let didat = std::fs::read(dir.join("delay.a"))
        .unwrap()
        .windows(7)
        .any(|bytes| bytes == b".didat$");
    let library = dir.join("delay.a");
    for gc in [false, true] {
        let mut more = vec![library.to_str().unwrap()];
        if gc {
            more.push("--gc-sections");
        }
        let Some(messages) = kit.client(&dir, &object, "client.exe", &more) else {
            return;
        };
        assert!(!messages.contains("delay"), "{messages}");
        if didat {
            check_tables(&dir, "client.exe", "mix");
        }
        // An older `dlltool` has the address table there.
        let bytes = std::fs::read(dir.join("client.exe")).unwrap();
        let idata = bytes.windows(8).position(|name| name == b".idata\0\0");
        let flags = &bytes[idata.unwrap() + 36..][..4];
        assert_eq!(flags[3] & 0x80 != 0, !didat, "{flags:?}");
        check_output(&dir, "client.exe", kit.is_64, EXPECTED);
    }
}

/// RUN ON WINDOWS: `client.exe` prints `EXPECTED`.
#[test]
fn dlltool_delay_import_library() {
    if let Some(kit) = x86_64() {
        check_dlltool(&kit, "dlltool-delaylib");
    }
}

/// RUN ON WINDOWS: `client.exe` prints `EXPECTED`.
#[test]
fn i386_dlltool_delay_import_library() {
    if let Some(kit) = i386() {
        check_dlltool(&kit, "i386-dlltool-delaylib");
    }
}

/// A DLL nothing is imported from, and one whose data is.
#[test]
fn delayload_warnings() {
    let Some(kit) = x86_64() else {
        return;
    };
    let dir = scratch("delayload-warnings");
    let library = "__declspec(dllexport) int value = 5;\n\
                   __declspec(dllexport) int get(void) { return value; }";
    let Some(library) = compile_via(&kit.gcc, &dir, "library", library, &[]) else {
        return;
    };
    let args = ["-shared", library.as_str(), "-o", "data.dll", "-fno-lto"];
    let Some(argv) = link_argv_via(&kit.gcc, &dir, &args) else {
        return;
    };
    let mut options = options_for(&argv, &dir.join("data.dll"), kit.target);
    options.kind = qld::args::OutputKind::Shared;
    let mut pe = PeOptions::from_link_options(&options);
    pe.out_implib = Some(dir.join("libdata.dll.a"));
    qld_link(&options, &pe).unwrap();
    let client = "__declspec(dllimport) extern int value;\n\
                  __declspec(dllimport) int get(void);\n\
                  int main(void) { return value + get(); }";
    let Some(client) = compile_via(&kit.gcc, &dir, "client", client, &[]) else {
        return;
    };
    let library = dir.join("libdata.dll.a");
    let more = [
        library.to_str().unwrap(),
        "--delayload=data.dll",
        "--delayload",
        "other.dll",
    ];
    let Some(messages) = kit.client(&dir, &client, "client.exe", &more) else {
        return;
    };
    assert_eq!(
        messages,
        "warning: --delayload=other.dll has no effect: nothing is imported from that DLL\n\
         warning: `value' is data in the import library for data.dll, and data cannot be \
         delay-loaded"
    );
}
