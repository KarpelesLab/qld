//! `--guard-cf`, against lld.

use super::*;

/// Takes the address of a function, of a static one and of an import, and
/// has a `longjmp` target. `direct` is only called.
const INSTRUMENTED: &str = r#"
#define F __attribute__((noinline))
F int taken(int x) { return x + 1; }
static F int local(int x) { return x + 2; }
F int direct(int x) { return x + 3; }
__declspec(dllexport) int exported(int x) { return x + 4; }
int (*volatile first)(int) = taken;
int (*volatile second)(int);
__declspec(dllimport) unsigned long __stdcall GetCurrentProcessId(void);
unsigned long (__stdcall *volatile third)(void);
int _setjmp(void *) __attribute__((returns_twice));
int buffer[100];
int start(void) {
    second = local;
    third = GetCurrentProcessId;
    if (_setjmp(buffer)) return 1;
    return first(1) + second(2) + direct(3) - 12 + (third() == 0);
}
"#;

/// Has no tables: `referred` counts, but `called` does not on i386, where a
/// branch has a relocation type of its own.
const PLAIN: &str = r#"
int referred(int x) { return x; }
int __attribute__((noinline)) called(int x) { return x; }
int data = 5;
int (*volatile pointer)(int) = referred;
int _setjmp(void *buffer) { (void)buffer; return pointer == 0; }
int *not_a_function = &data;
int caller(int x) { return called(x); }
"#;

/// The C runtime's part: the load configuration, and what it is about when
/// Windows does not check.
fn load_config(is_64: bool) -> String {
    let (lead, word) = if is_64 { ("", ".quad") } else { ("_", ".long") };
    let zeros = |word: &str, count: usize| format!("{word} 0\n").repeat(count);
    let words = |names: &[&str]| -> String {
        let lines = names.iter().map(|name| format!("{word} {lead}{name}\n"));
        lines.collect()
    };
    let mut text = String::from(".text\ncheck: ret\n");
    text += if is_64 {
        "dispatch: jmp *%rax\n"
    } else {
        "dispatch: ret\n"
    };
    text += ".data\n.balign 8\n";
    for (name, function) in [("check", "check"), ("dispatch", "dispatch")] {
        let name = format!("{lead}__guard_{name}_icall_fptr");
        text += &format!(".globl {name}\n{name}: {word} {function}\n");
    }
    text += &format!(".section .rdata,\"dr\"\n.balign 8\n.globl {lead}_load_config_used\n");
    text += &format!("{lead}_load_config_used: .long 1f-{lead}_load_config_used\n");
    text += &(zeros(".long", 5) + &zeros(word, 6) + &zeros(".long", 2) + &zeros(word, 4));
    text += &words(&[
        "__guard_check_icall_fptr",
        "__guard_dispatch_icall_fptr",
        "__guard_fids_table",
        "__guard_fids_count",
    ]);
    text += &format!(".long {lead}__guard_flags\n");
    text += &zeros(".long", 3);
    text += &words(&[
        "__guard_iat_table",
        "__guard_iat_count",
        "__guard_longjmp_table",
        "__guard_longjmp_count",
    ]);
    text + "1:\n"
}

/// The lines of `--coff-load-config` about Control Flow Guard, without the
/// addresses of the tables. The addresses in the tables are given as
/// distances from the first.
fn guard(dir: &Path, file: &str) -> Option<Vec<String>> {
    let text = readobj(dir, file, &["--coff-load-config"])?;
    let mut lines = Vec::new();
    let mut base = None;
    for line in text.lines().map(str::trim) {
        if let Some(address) = line.strip_prefix("0x") {
            let address = u64::from_str_radix(address, 16).unwrap();
            lines.push((address - *base.get_or_insert(address)).to_string());
        } else {
            base = None;
            let is_address = line.contains("Table: 0x") && !line.ends_with(": 0x0");
            let is_wanted = line.contains("Guard") || line.starts_with("CF_");
            if is_wanted && !is_address && !line.starts_with("GuardCFCheck") {
                lines.push(line.to_owned());
            }
        }
    }
    Some(lines)
}

/// RUN ON WINDOWS: `guard.exe` ends with status 0, for both machines.
#[test]
fn guard_cf() {
    for program in ["clang", "ld.lld", "llvm-dlltool"] {
        if tool(program).is_none() {
            skip(&format!("{program} not found"));
            return;
        }
    }
    let dir = scratch("guard-cf");
    std::fs::write(dir.join("guard.c"), INSTRUMENTED).unwrap();
    std::fs::write(dir.join("plain.c"), PLAIN).unwrap();
    let def = "LIBRARY kernel32.dll\nEXPORTS\nGetCurrentProcessId";
    std::fs::write(dir.join("x86_64.def"), format!("{def}\n")).unwrap();
    std::fs::write(dir.join("i686.def"), format!("{def}@0\n")).unwrap();
    for (arch, machine, emulation, target, start, is_64) in [
        (
            "x86_64",
            "i386:x86-64",
            "i386pep",
            pe_target(),
            "start",
            true,
        ),
        ("i686", "i386", "i386pe", i386_target(), "_start", false),
    ] {
        std::fs::write(dir.join("config.s"), load_config(is_64)).unwrap();
        let triple = format!("--target={arch}-w64-windows-gnu");
        for (source, more) in [
            ("guard.c", &["-mguard=cf"][..]),
            ("plain.c", &[]),
            ("config.s", &[]),
        ] {
            let object = format!("{}.o", source.split('.').next().unwrap());
            let mut args = vec![triple.as_str(), "-c", source, "-o", &object];
            if source.ends_with(".c") {
                args.extend(["-O1", "-ffreestanding", "-fno-builtin"]);
            }
            args.extend(more);
            if run("clang", &args, &dir).is_none() {
                return;
            }
        }
        let def = format!("{arch}.def");
        let args = [
            "-k",
            "-m",
            machine,
            "-d",
            def.as_str(),
            "-l",
            "kernel32.lib",
        ];
        if run("llvm-dlltool", &args, &dir).is_none() {
            return;
        }
        let inputs = ["guard.o", "plain.o", "config.o", "kernel32.lib"];
        for options in [
            &["--guard-cf"][..],
            &[],
            &["--guard-cf", "--no-guard-longjmp"],
            &["--guard-cf", "--gc-sections"],
        ] {
            let mut args = vec!["-m", emulation, "-e", start];
            args.extend(options);
            let mut argv: Vec<String> = args.iter().map(|word| (*word).to_owned()).collect();
            let paths = inputs.iter().map(|name| dir.join(name));
            argv.extend(paths.map(|path| path.to_str().unwrap().to_owned()));
            let parsed = options_for(&argv, &dir.join("guard.exe"), target);
            let pe = PeOptions::from_link_options(&parsed);
            let messages = qld_link(&parsed, &pe).unwrap_or_else(|error| panic!("{error}"));
            assert!(messages.is_empty(), "{messages}");
            args.extend(inputs);
            args.extend(["-o", "lld.exe"]);
            if run("ld.lld", &args, &dir).is_none() {
                return;
            }
            let Some(ours) = guard(&dir, "guard.exe") else {
                return;
            };
            let on = !options.is_empty();
            let theirs = guard(&dir, "lld.exe").unwrap();
            let flags = |lines: &[String]| lines.contains(&"GuardFlags [ (0x100)".to_owned());
            assert_eq!(flags(&ours), !on, "{ours:?}");
            // lld 18 has no flags without the option.
            if on || flags(&theirs) {
                assert_eq!(ours, theirs, "{arch} {options:?}");
            }
            let headers = readobj(&dir, "guard.exe", &["--file-headers"]).unwrap();
            assert_eq!(headers.contains("DLL_CHARACTERISTICS_GUARD_CF"), on);
            assert_eq!(ours.contains(&"GuardFidTable [".to_owned()), on, "{ours:?}");
            // The tables are in no section of their own.
            let sections = readobj(&dir, "guard.exe", &["--sections"]).unwrap();
            assert!(!sections.contains(".gfids"), "{sections}");
            check_output(&dir, "guard.exe", is_64, &[]);
        }
    }
}

/// Without a load configuration there is nothing for the loader to see.
#[test]
fn guard_cf_needs_a_load_configuration() {
    let gcc = mingw("gcc");
    if tool(&gcc).is_none() {
        skip(&format!("{gcc} not found"));
        return;
    }
    let dir = scratch("guard-cf-none");
    let source = "int start(void) { return 0; }";
    let Some(object) = compile(&dir, "start", source, &[]) else {
        return;
    };
    let argv = ["-m", "i386pep", "-e", "start", "--guard-cf", &object].map(str::to_owned);
    let options = options_from(&argv, &dir.join("start.exe"));
    let messages = qld_link(&options, &PeOptions::from_link_options(&options)).unwrap();
    assert_eq!(
        messages,
        "warning: --guard-cf has no effect: there is no _load_config_used"
    );
}
