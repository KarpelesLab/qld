//! `--icf` for PE.

use super::*;

/// Pairs of equal functions. The addresses of `address_*` are compared;
/// `branch_*` are only called.
const PAIRS: &str = r#"
int printf(const char *, ...);
#define F __attribute__((noinline))
F int branch_a(int x) { __asm__(""); return x * 37 + 11; }
F int branch_b(int x) { __asm__(""); return x * 37 + 11; }
F int address_a(int x) { __asm__(""); return x * 41 + 13; }
F int address_b(int x) { __asm__(""); return x * 41 + 13; }
/* Equal only if what they call is. */
F int calls_a(int x) { return branch_a(x) + 1; }
F int calls_b(int x) { return branch_b(x) + 1; }
F int other(int x) { return address_a(x) + 1; }
/* Equal code with other unwind data: a frame of another size. */
F int differs(int x) { __asm__(""); return x * 43 + 13; }
int (*volatile first)(int) = address_a;
int (*volatile second)(int) = address_b;
int main(void) {
    printf("%s\n", first == second ? "same" : "distinct");
    printf("%d %d %d\n", first(1), second(2), differs(1));
    printf("%d %d %d\n", calls_a(1), calls_b(2), other(1));
    return 0;
}
"#;

/// Functions that are the same but for the type they catch.
const CATCH: &str = r#"
#include <cstdio>
#define F __attribute__((noinline))
F void raise(int kind) {
    if (kind == 0) throw 1;
    throw 2.5;
}
F int int_a(int kind) { try { raise(kind); } catch (int) { return 1; } return 0; }
F int int_b(int kind) { try { raise(kind); } catch (int) { return 1; } return 0; }
F int dbl(int kind) { try { raise(kind); } catch (double) { return 1; } return 0; }
int main() {
    std::printf("%d %d %d\n", int_a(0), int_b(0), dbl(1));
    try { int_b(1); } catch (double value) { std::printf("%.1f\n", value); }
    try { dbl(0); } catch (int value) { std::printf("%d\n", value); }
    return 0;
}
"#;

/// Links and returns what `--print-icf-sections` says: for each fold, the
/// kept section and the others, without the names of the files.
fn link(options: &LinkOptions) -> Vec<(String, Vec<String>)> {
    let pe = PeOptions::from_link_options(options);
    let sink = Collect::new();
    if let Err(error) = qld::coff::link_with(options, &pe, &sink) {
        panic!("{error}: {:?}", sink.take_sorted());
    }
    let section = |text: &str| {
        let (_, name) = text.rsplit_once(":(").unwrap();
        name.trim_end_matches(')').to_owned()
    };
    sink.take_sorted()
        .iter()
        .map(|message| {
            assert!(
                message.message.starts_with("selected section "),
                "{message:?}"
            );
            let folded = message.notes.iter().map(|note| {
                assert!(note.starts_with("removing identical section "), "{note}");
                section(note)
            });
            (section(&message.message), folded.collect())
        })
        .collect()
}

/// Whether a function's section folded into another's.
fn is_folded(folds: &[(String, Vec<String>)], a: &str, b: &str) -> bool {
    folds.iter().any(|(kept, folded)| {
        let all: Vec<&str> = std::iter::once(kept)
            .chain(folded)
            .map(|name| name.rsplit(['$', '.']).next().unwrap())
            .collect();
        kept.starts_with(".text") && all.contains(&a) && all.contains(&b)
    })
}

fn check(gcc: &str, target: Target, is_64: bool, name: &str) {
    let dir = scratch(name);
    let flags = ["-O2", "-ffunction-sections"];
    let Some(object) = compile_via(gcc, &dir, "pairs", PAIRS, &flags) else {
        return;
    };
    let args = [object.as_str(), "-o", "pairs.exe", "-fno-lto"];
    let Some(argv) = link_argv_via(gcc, &dir, &args) else {
        return;
    };
    for mode in ["none", "safe", "all"] {
        for more in [&[][..], &["--gc-sections"], &["-s"]] {
            let mut argv = argv.clone();
            argv.push(format!("--icf={mode}"));
            argv.push("--print-icf-sections".to_owned());
            argv.extend(more.iter().map(|word| (*word).to_owned()));
            let file = format!("{mode}.exe");
            let folds = link(&options_for(&argv, &dir.join(&file), target));
            for (a, b, folded) in [
                ("branch_a", "branch_b", mode != "none"),
                ("calls_a", "calls_b", mode != "none"),
                ("address_a", "address_b", mode == "all"),
                ("calls_a", "other", false),
                ("address_a", "differs", false),
            ] {
                assert_eq!(is_folded(&folds, a, b), folded, "{mode} {a} {b}: {folds:?}");
            }
            if is_64 {
                check_pdata(&dir.join(&file));
            }
            let same = if mode == "all" { "same" } else { "distinct" };
            check_output(&dir, &file, is_64, &[same, "54 95 56", "49 86 55"]);
        }
    }
}

/// RUN ON WINDOWS: `none.exe`, `safe.exe` and `all.exe`.
#[test]
fn icf_folds_functions() {
    let gcc = mingw("gcc");
    if tool(&gcc).is_none() {
        skip(&format!("{gcc} not found"));
        return;
    }
    check(&gcc, pe_target(), true, "icf");
}

/// The same for i386, whose unwind data is one section for all functions.
///
/// RUN ON WINDOWS: `none.exe`, `safe.exe` and `all.exe`.
#[test]
fn i386_icf_folds_functions() {
    if let Some(gcc) = i386_gcc() {
        check(&gcc, i386_target(), false, "i386-icf");
    }
}

fn check_catch(gxx: &str, target: Target, is_64: bool, name: &str) {
    let dir = scratch(name);
    std::fs::write(dir.join("catch.cpp"), CATCH).unwrap();
    let args = [
        "-O2",
        "-ffunction-sections",
        "-fdata-sections",
        "-c",
        "catch.cpp",
        "-o",
        "catch.o",
    ];
    if run(gxx, &args, &dir).is_none() {
        return;
    }
    let object = dir.join("catch.o");
    let args = [
        object.to_str().unwrap(),
        "-static",
        "-o",
        "catch.exe",
        "-fno-lto",
    ];
    let Some(mut argv) = link_argv_via(gxx, &dir, &args) else {
        return;
    };
    argv.push("--icf=all".to_owned());
    argv.push("--print-icf-sections".to_owned());
    let folds = link(&options_for(&argv, &dir.join("catch.exe"), target));
    assert!(is_folded(&folds, "_Z5int_ai", "_Z5int_bi"), "{folds:?}");
    assert!(!is_folded(&folds, "_Z5int_ai", "_Z3dbli"), "{folds:?}");
    if is_64 {
        check_pdata(&dir.join("catch.exe"));
    }
    check_output(&dir, "catch.exe", is_64, &["1 1 1", "2.5", "1"]);
}

/// Functions with exception tables fold only if they catch the same.
///
/// RUN ON WINDOWS: `catch.exe`.
#[test]
fn icf_compares_exception_tables() {
    let gxx = mingw("g++");
    if tool(&gxx).is_none() {
        skip(&format!("{gxx} not found"));
        return;
    }
    check_catch(&gxx, pe_target(), true, "icf-catch");
}

/// RUN ON WINDOWS: `catch.exe`.
#[test]
fn i386_icf_compares_exception_tables() {
    let gxx = mingw32("g++");
    if i386_gcc().is_none() || tool(&gxx).is_none() {
        skip(&format!("{gxx} not found"));
        return;
    }
    check_catch(&gxx, i386_target(), false, "i386-icf-catch");
}

/// Clang's objects, against lld: with `.llvm_addrsig`, `safe` folds what is
/// not in it; the folds are lld's.
#[test]
fn icf_matches_lld() {
    if tool("clang").is_none() || tool("ld.lld").is_none() {
        skip("clang or ld.lld not found");
        return;
    }
    let dir = scratch("icf-lld");
    let source = PAIRS.replace("int main(void)", "int start(void)")
        + "int printf(const char *format, ...) { return format[0]; }\n\
           const char *const name_a[] = {\"x\"};\n";
    std::fs::write(dir.join("pairs.c"), source).unwrap();
    for (triple, emulation, target) in [
        ("x86_64-w64-windows-gnu", "i386pep", pe_target()),
        ("i686-w64-windows-gnu", "i386pe", i386_target()),
    ] {
        let target_flag = format!("--target={triple}");
        let args = [
            target_flag.as_str(),
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-ffunction-sections",
            "-faddrsig",
            "-c",
            "pairs.c",
            "-o",
            "pairs.o",
        ];
        if run("clang", &args, &dir).is_none() {
            return;
        }
        for mode in ["safe", "all"] {
            let icf = format!("--icf={mode}");
            let common = ["-m", emulation, "-e", "start", icf.as_str()];
            let mut argv: Vec<String> = common.iter().map(|word| (*word).to_owned()).collect();
            argv.push("--print-icf-sections".to_owned());
            argv.push(dir.join("pairs.o").to_str().unwrap().to_owned());
            let folds = link(&options_for(&argv, &dir.join("qld.exe"), target));
            assert!(is_folded(&folds, "branch_a", "branch_b"), "{folds:?}");
            assert_eq!(
                is_folded(&folds, "address_a", "address_b"),
                mode == "all",
                "{folds:?}"
            );
            let args = [&common[..], &["--verbose", "pairs.o", "-o", "lld.exe"]].concat();
            let Some(lld) = run("ld.lld", &args, &dir) else {
                return;
            };
            let text = String::from_utf8_lossy(&lld.stdout).into_owned()
                + &String::from_utf8_lossy(&lld.stderr);
            let theirs = text.lines().filter_map(|line| {
                let name = line.trim().strip_prefix("Removed ")?;
                Some(name.trim_start_matches('_').to_owned())
            });
            let mut theirs: Vec<String> = theirs.filter(|name| !name.is_empty()).collect();
            theirs.sort();
            let mut ours: Vec<String> = folds
                .iter()
                .filter(|(kept, _)| kept.starts_with(".text"))
                .flat_map(|(_, folded)| folded)
                .map(|name| name.rsplit(['$', '_']).next().unwrap().to_owned())
                .collect();
            ours.sort();
            assert!(!theirs.is_empty(), "{text}");
            let theirs: Vec<String> = theirs
                .iter()
                .map(|name| name.rsplit('_').next().unwrap().to_owned())
                .collect();
            assert_eq!(ours, theirs, "{mode}: {folds:?}\n{text}");
        }
    }
}
