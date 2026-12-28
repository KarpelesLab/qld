//! m68k Linux programs linked with qld and with GNU ld, compared and run.
//!
//! These tests need `m68k-linux-gnu-gcc` with its C library and GNU ld
//! (Debian/Ubuntu `gcc-m68k-linux-gnu`); the compiler driver links once
//! with its own `ld` and once with qld (`-B` a directory whose `ld` is
//! qld). The dynamic relocations against the test's own symbols must be
//! the same `(type, symbol)` set, and with `qemu-m68k` (`qemu-user` or
//! `qemu-user-static`) every executable runs with every library and must
//! print the expected line.
//!
//! Without the compiler a test prints `SKIPPED:` and passes, unless
//! `QLD_REQUIRE_M68K_TOOLS=1`; without qemu the programs are linked and
//! compared but not run, unless `QLD_REQUIRE_M68K_RUN=1`.
//! `QLD_M68K_CC` names another compiler driver.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use super::elf::Image;

const TRIPLE: &str = "m68k-linux-gnu";

fn find(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let path = PathBuf::from(name);
        return path.is_file().then_some(path);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn required(var: &str) -> bool {
    std::env::var_os(var).is_some_and(|v| !v.is_empty() && v != "0")
}

struct Tools {
    cc: PathBuf,
    /// A directory whose `ld` is qld, for `gcc -B`.
    shim: PathBuf,
    /// `qemu-m68k`, when m68k programs can be run.
    qemu: Option<PathBuf>,
    /// `QEMU_LD_PREFIX`: the cross sysroot, when there is one.
    sysroot: Option<PathBuf>,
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

#[cfg(unix)]
fn link_shim(shim: &Path) -> Result<(), String> {
    let link = shim.join("ld");
    let _ = fs::remove_file(&link);
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_qld"), link).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn link_shim(_: &Path) -> Result<(), String> {
    Err("not a Unix host".into())
}

fn probe() -> Result<Tools, String> {
    let cc = match std::env::var("QLD_M68K_CC") {
        Ok(value) if value.is_empty() => None,
        Ok(value) => find(&value),
        Err(_) => find(&format!("{TRIPLE}-gcc")),
    }
    .ok_or("no m68k C compiler (m68k-linux-gnu-gcc)")?;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("m68k-probe");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fs::write(dir.join("t.c"), "int main(void) { return 0; }\n").map_err(|e| e.to_string())?;
    let compiled = run(&dir, &cc, &["t.c", "-o", "t"]);
    if !compiled.status.success() {
        return Err(format!(
            "{} cannot link: {}",
            cc.display(),
            String::from_utf8_lossy(&compiled.stderr)
                .lines()
                .next()
                .unwrap_or("")
        ));
    }
    let shim = Path::new(env!("CARGO_TARGET_TMPDIR")).join("m68k-ld");
    fs::create_dir_all(&shim).map_err(|e| e.to_string())?;
    link_shim(&shim)?;
    let sysroot = std::env::var_os("QEMU_LD_PREFIX")
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from("/usr").join(TRIPLE)).filter(|p| p.is_dir()));
    Ok(Tools {
        cc,
        shim,
        qemu: find("qemu-m68k").or_else(|| find("qemu-m68k-static")),
        sysroot,
    })
}

fn tools() -> Option<&'static Tools> {
    static TOOLS: OnceLock<Result<Tools, String>> = OnceLock::new();
    match TOOLS.get_or_init(probe) {
        Ok(tools) => Some(tools),
        Err(why) => {
            assert!(
                !required("QLD_REQUIRE_M68K_TOOLS"),
                "QLD_REQUIRE_M68K_TOOLS is set but {why}"
            );
            println!("SKIPPED: {why}");
            None
        }
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = super::common::scratch::scratch_dir("qld-tests/m68k-oracle", name);
    fs::create_dir_all(dir.join("gnu")).unwrap();
    fs::create_dir_all(dir.join("qld")).unwrap();
    dir
}

/// Writes `source` into `dir` and compiles it to `object` with `flags`.
fn compile(tools: &Tools, dir: &Path, source: &str, text: &str, object: &str, flags: &[&str]) {
    fs::write(dir.join(source), text).unwrap();
    let mut args = vec!["-O2", "-c", source, "-o", object];
    args.extend_from_slice(flags);
    run_ok(dir, &tools.cc, &args);
}

/// Links `args` with both linkers through the compiler driver, into
/// `gnu/<output>` and `qld/<output>`; `-L` names each linker's own
/// directory.
fn drive_both(tools: &Tools, dir: &Path, output: &str, args: &[&str]) {
    for linker in ["gnu", "qld"] {
        let shim = format!("-B{}", tools.shim.display());
        let out = format!("{linker}/{output}");
        let library_path = format!("-L{linker}");
        let mut all: Vec<&str> = Vec::new();
        if linker == "qld" {
            all.push(&shim);
        }
        all.push(&library_path);
        all.extend_from_slice(args);
        all.extend_from_slice(&["-o", &out]);
        run_ok(dir, &tools.cc, &all);
    }
}

/// Runs `<program>` under qemu with `LD_LIBRARY_PATH` set to `<libs>/`.
fn execute(tools: &Tools, dir: &Path, program: &str, libs: &str) -> Option<String> {
    let Some(qemu) = &tools.qemu else {
        assert!(
            !required("QLD_REQUIRE_M68K_RUN"),
            "QLD_REQUIRE_M68K_RUN is set but qemu-m68k is not installed"
        );
        println!("SKIPPED: running {program}: no qemu-m68k");
        return None;
    };
    let mut command = Command::new(qemu);
    command
        .arg(dir.join(program))
        .current_dir(dir)
        .env("LD_LIBRARY_PATH", dir.join(libs));
    if let Some(sysroot) = &tools.sysroot {
        command.env("QEMU_LD_PREFIX", sysroot);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{program} (libraries from {libs}/) failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs a program linked by both linkers, each with its own libraries and
/// with the other's, and checks all print `expected`.
fn run_all(tools: &Tools, dir: &Path, program: &str, expected: &str) {
    for (exe, libs) in [
        ("gnu", "gnu"),
        ("qld", "qld"),
        ("qld", "gnu"),
        ("gnu", "qld"),
    ] {
        if let Some(out) = execute(tools, dir, &format!("{exe}/{program}"), libs) {
            assert_eq!(out, expected, "{exe}/{program} with {libs}/ libraries");
        }
    }
}

/// The dynamic relocations against the test's own symbols (`q_*`), as
/// `TYPE symbol`: the C library's start files bring others, which are not
/// what is compared here.
fn own_relocs(dir: &Path, file: &str) -> BTreeSet<String> {
    let image = Image::parse(fs::read(dir.join(file)).unwrap());
    assert_eq!(image.machine, 4, "{file} is not EM_68K");
    image
        .dynamic_relocs()
        .into_iter()
        .filter(|r| r.symbol.starts_with("q_"))
        .map(|r| format!("{} {}", r.r_type, r.symbol))
        .collect()
}

fn compare_relocs(dir: &Path, file: &str) {
    assert_eq!(
        own_relocs(dir, &format!("qld/{file}")),
        own_relocs(dir, &format!("gnu/{file}")),
        "{file}: dynamic relocations (type, symbol) differ from GNU ld's"
    );
}

const LIBRARY: &str = r#"
int q_counter = 5;
__thread int q_tls = 7;
static __thread int q_local_tls = 3;

int q_add(int a, int b) { return a + b + q_counter; }

int q_tls_sum(void) {
    q_local_tls++;
    return q_tls + q_local_tls;
}

int (*q_pointer(void))(int, int) { return q_add; }
"#;

const PROGRAM: &str = r#"
#include <stdio.h>

extern int q_counter;
extern __thread int q_tls;
int q_add(int, int);
int q_tls_sum(void);
int (*q_pointer(void))(int, int);

static __thread int own = 11;
__thread int q_own_global = 13;

int main(void) {
    q_counter += 1;
    q_tls += 2;
    own += 1;
    int sum = q_add(1, 2);
    int tls = q_tls_sum();
    int same = q_pointer() == q_add;
    printf("%d %d %d %d %d %d\n", sum, tls, same, own, q_own_global, q_tls);
    return 0;
}
"#;

/// What [`PROGRAM`] prints.
const EXPECTED: &str = "9 13 1 12 13 9\n";

#[test]
fn programs_link_and_run_like_gnu_ld() {
    let Some(tools) = tools() else {
        return;
    };
    let dir = scratch("programs");
    compile(tools, &dir, "lib.c", LIBRARY, "lib.o", &["-fPIC"]);
    compile(tools, &dir, "lib.c", LIBRARY, "lib-static.o", &["-fno-pic"]);
    compile(
        tools,
        &dir,
        "main.c",
        PROGRAM,
        "main.o",
        &["-fno-pic", "-fno-pie"],
    );
    compile(tools, &dir, "main.c", PROGRAM, "main-pie.o", &["-fPIE"]);

    // A shared library: PLT, GOT, general- and local-dynamic TLS.
    drive_both(tools, &dir, "libq.so", &["-shared", "lib.o"]);
    compare_relocs(&dir, "libq.so");

    // A position-dependent executable: copy relocation, canonical PLT
    // entry, initial-exec and local-exec TLS.
    drive_both(tools, &dir, "main", &["-no-pie", "main.o", "-lq"]);
    compare_relocs(&dir, "main");
    run_all(tools, &dir, "main", EXPECTED);

    // The same as a PIE.
    drive_both(tools, &dir, "main-pie", &["-pie", "main-pie.o", "-lq"]);
    compare_relocs(&dir, "main-pie");
    run_all(tools, &dir, "main-pie", EXPECTED);

    // Lazy binding switched off.
    drive_both(
        tools,
        &dir,
        "main-now",
        &["-no-pie", "-Wl,-z,now", "main.o", "-lq"],
    );
    run_all(tools, &dir, "main-now", EXPECTED);

    // Statically linked: the C library's own TLS through the GOT.
    drive_both(
        tools,
        &dir,
        "main-static",
        &["-static", "main.o", "lib-static.o"],
    );
    run_all(tools, &dir, "main-static", EXPECTED);
}
