//! 32-bit Arm programs, little- and big-endian, linked by qld and GNU ld
//! and run under qemu.
//!
//! No distribution has a big-endian Arm C library, so the programs are
//! freestanding: they make their own system calls, relocate themselves
//! when they are position-independent, set up their own thread-local
//! storage and exit with status 0 only when every check passed. Each is
//! linked three ways ([`ByteOrder`]): little-endian, big-endian as BE32,
//! and big-endian with `--be8`; `qemu-armeb` tells the last two apart by
//! `e_flags`. GNU ld links the same objects, which shows that the program
//! is right and is what qld's Arm options are compared with.
//!
//! Tools: `arm-linux-gnueabihf-gcc`, `-ld` and `-objdump`, and
//! `qemu-arm-static` and `qemu-armeb-static` (or without `-static`). A
//! test prints `SKIPPED:` and passes when one is missing, unless
//! `QLD_REQUIRE_TOOLS=1`.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

const GCC: &str = "arm-linux-gnueabihf-gcc";
const GNU_LD: &str = "arm-linux-gnueabihf-ld";
const OBJDUMP: &str = "arm-linux-gnueabihf-objdump";
const OBJCOPY: &str = "arm-linux-gnueabihf-objcopy";
const READELF: &str = "arm-linux-gnueabihf-readelf";
const QLD: &str = env!("CARGO_BIN_EXE_qld");

/// Where the code no branch reaches goes.
const FAR: &str = "--section-start=.far=0x5000000";

fn in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// `qemu-arm` and `qemu-armeb`.
struct Tools {
    little: PathBuf,
    big: PathBuf,
}

fn probe() -> Result<Tools, String> {
    for name in [GCC, GNU_LD, OBJDUMP, OBJCOPY, READELF] {
        in_path(name).ok_or(format!("no {name}"))?;
    }
    let qemu = |name: &str| {
        in_path(&format!("{name}-static"))
            .or_else(|| in_path(name))
            .ok_or(format!("no {name}"))
    };
    Ok(Tools {
        little: qemu("qemu-arm")?,
        big: qemu("qemu-armeb")?,
    })
}

fn tools() -> Option<&'static Tools> {
    static TOOLS: OnceLock<Result<Tools, String>> = OnceLock::new();
    match TOOLS.get_or_init(probe) {
        Ok(tools) => Some(tools),
        Err(why) => {
            let required =
                std::env::var_os("QLD_REQUIRE_TOOLS").is_some_and(|v| !v.is_empty() && v != "0");
            assert!(!required, "QLD_REQUIRE_TOOLS is set but {why}");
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

/// The byte orders a program is linked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ByteOrder {
    Little,
    /// Big-endian data and code.
    Be32,
    /// Big-endian data and little-endian code.
    Be8,
}

const BYTE_ORDERS: [ByteOrder; 3] = [ByteOrder::Little, ByteOrder::Be32, ByteOrder::Be8];

impl ByteOrder {
    fn compile(self) -> &'static [&'static str] {
        match self {
            Self::Little => &[],
            _ => &["-mbig-endian"],
        }
    }

    fn link(self) -> &'static [&'static str] {
        match self {
            Self::Little => &["-EL"],
            Self::Be32 => &["-EB"],
            Self::Be8 => &["-EB", "--be8"],
        }
    }

    fn word(self, bytes: &[u8]) -> u32 {
        let bytes: [u8; 4] = bytes.try_into().unwrap();
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            _ => u32::from_be_bytes(bytes),
        }
    }
}

fn scratch(name: &str) -> PathBuf {
    common::scratch::scratch_dir("arm32-run", name)
}

fn source(name: &str) -> String {
    format!("{}/tests/data/arm32_run/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn output(dir: &Path, program: &str, args: &[&str]) -> Output {
    Command::new(program)
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{program}: {e}"))
}

fn run_ok(dir: &Path, program: &str, args: &[&str]) -> String {
    let output = output(dir, program, args);
    assert!(
        output.status.success(),
        "{program} {args:?}: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Compiles `input` of `tests/data/arm32_run` to `out`.
fn compile(dir: &Path, order: ByteOrder, input: &str, out: &str, args: &[&str]) {
    let path = source(input);
    let mut all = vec!["-c", "-o", out, path.as_str()];
    all.extend_from_slice(order.compile());
    all.extend_from_slice(args);
    run_ok(dir, GCC, &all);
}

/// Assembles `text` to `out`.
fn assemble(dir: &Path, order: ByteOrder, text: &str, out: &str) {
    let name = format!("{out}.s");
    std::fs::write(dir.join(&name), text).unwrap();
    let mut all = vec!["-c", "-o", out, name.as_str()];
    all.extend_from_slice(order.compile());
    run_ok(dir, GCC, &all);
}

/// Links `args` with `linker` (GNU ld's name or [`QLD`]) into `out`.
fn link(dir: &Path, order: ByteOrder, linker: &str, out: &str, args: &[&str]) {
    let mut all = vec!["-o", out, "-z", "noexecstack"];
    all.extend_from_slice(order.link());
    all.extend_from_slice(args);
    let output = output(dir, linker, &all);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{linker} {all:?}:\n{errors}");
    assert!(errors.is_empty(), "{linker} {all:?}:\n{errors}");
}

/// Runs `program`, which must exit with status 0 and print `expected`.
fn run(tools: &Tools, dir: &Path, order: ByteOrder, qemu: &[&str], program: &str, expected: &str) {
    let emulator = match order {
        ByteOrder::Little => &tools.little,
        _ => &tools.big,
    };
    let path = dir.join(program);
    let output = Command::new(emulator)
        .args(qemu)
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {order:?}: {} (the number of the check that failed)",
        path.display(),
        output.status
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
}

const PASSED: &str = "all checks passed\n";

/// Links `args` with both linkers and runs what they wrote.
fn link_and_run(tools: &Tools, dir: &Path, order: ByteOrder, args: &[&str], expected: &str) {
    for (linker, out) in [(GNU_LD, "gnu"), (QLD, "qld")] {
        link(dir, order, linker, out, args);
        run(tools, dir, order, &[], out, expected);
    }
}

/// The disassembly of section `section` of `program`: address to the
/// instruction's text.
fn listing(dir: &Path, program: &str, section: &str) -> BTreeMap<u64, String> {
    let text = run_ok(
        dir,
        OBJDUMP,
        &["-d", "--no-show-raw-insn", "-j", section, program],
    );
    text.lines()
        .filter_map(|line| {
            let (address, insn) = line.split_once(":\t")?;
            let address = u64::from_str_radix(address.trim(), 16).ok()?;
            Some((address, insn.replace('\t', " ")))
        })
        .collect()
}

/// The address a branch in a [`listing`] goes to.
fn target(insn: &str) -> u64 {
    let address = insn.split_whitespace().nth(1).unwrap_or_default();
    u64::from_str_radix(address, 16).unwrap_or_else(|_| panic!("not a branch: {insn}"))
}

/// Compiles the self-checking program for `isa` (`-marm`, `-mthumb`).
fn compile_program(dir: &Path, order: ByteOrder, isa: &str, pie: bool, args: &[&str]) {
    let mut start = vec!["-march=armv7-a+fp"];
    let mut program = vec![
        isa,
        "-march=armv7-a+fp",
        "-O2",
        "-fno-stack-protector",
        "-ffreestanding",
    ];
    if pie {
        start.push("-DPIE");
        program.extend(["-DPIE", "-fPIE"]);
    } else {
        program.push("-fno-pie");
    }
    program.extend_from_slice(args);
    compile(dir, order, "start.S", "start.o", &start);
    compile(dir, order, "abs.S", "abs.o", &[]);
    compile(dir, order, "prog.c", "prog.o", &program);
}

const PROGRAM: [&str; 5] = ["-static", FAR, "start.o", "prog.o", "abs.o"];

/// Data and code relocations, calls between the instruction sets, far
/// calls, IFUNCs, constructors and thread-local storage.
fn program_runs(name: &str, pie: bool) {
    let tools = require!();
    let dir = scratch(name);
    let tls: [&[&str]; 3] = [
        &[],
        &["-DDYNAMIC_TLS"],
        &["-DDYNAMIC_TLS", "-mtls-dialect=gnu2"],
    ];
    for order in BYTE_ORDERS {
        for isa in ["-marm", "-mthumb"] {
            for tls in tls {
                compile_program(&dir, order, isa, pie, tls);
                let mut args = PROGRAM.to_vec();
                if pie {
                    args.extend(["-pie", "--no-dynamic-linker"]);
                }
                link_and_run(tools, &dir, order, &args, PASSED);
            }
        }
    }
}

#[test]
fn a_static_program_runs_in_every_byte_order() {
    program_runs("static", false);
}

#[test]
fn a_static_pie_relocates_itself_in_every_byte_order() {
    program_runs("static-pie", true);
}

/// The options that choose other thunks and PLT entries.
#[test]
fn thunk_and_plt_options_run() {
    let tools = require!();
    let dir = scratch("options");
    for order in BYTE_ORDERS {
        compile_program(&dir, order, "-mthumb", false, &[]);
        for option in [
            "--pic-veneer",
            "--long-plt",
            "--stub-group-size=1",
            "--stub-group-size=256",
            "--stub-group-size=-256",
            "--fix-cortex-a8",
            "--no-fix-cortex-a8",
        ] {
            let mut args = PROGRAM.to_vec();
            args.push(option);
            link_and_run(tools, &dir, order, &args, PASSED);
        }
        // A `.got.plt` that only the long entries reach.
        let mut args = PROGRAM.to_vec();
        args.extend([
            "--long-plt",
            "--section-start=.got=0x30000000",
            "--section-start=.got.plt=0x30000000",
        ]);
        link_and_run(tools, &dir, order, &args, PASSED);
        let short: Vec<&str> = args
            .iter()
            .copied()
            .filter(|&arg| arg != "--long-plt")
            .chain(["-o", "short"])
            .collect();
        assert!(!output(&dir, QLD, &short).status.success());
        // The veneers of `--pic-veneer` hold no address.
        let mut args = PROGRAM.to_vec();
        args.push("--pic-veneer");
        link(&dir, order, QLD, "qld", &args);
        let code = listing(&dir, "qld", ".text");
        assert!(
            code.values().any(|insn| insn.starts_with("add ip, pc")),
            "{order:?}: {code:?}"
        );
    }
}

/// `R_ARM_TARGET1` and `R_ARM_TARGET2` are what the options say.
#[test]
fn target_relocations_match_gnu_ld() {
    let _ = require!();
    let dir = scratch("targets");
    let text = "\t.data\n\t.word sym(target1)\n\t.word sym(target2)\n\t.word 0, 0\n\
                \t.globl sym\nsym:\t.word 1\n";
    for order in BYTE_ORDERS {
        assemble(&dir, order, text, "targets.o");
        let data = |linker: &str, options: &[&str]| -> (u32, u32) {
            let mut args = vec!["-e", "0", "-Ttext=0x10000", "-Tdata=0x20000", "targets.o"];
            args.extend_from_slice(options);
            link(&dir, order, linker, "out", &args);
            run_ok(
                &dir,
                OBJCOPY,
                &["-O", "binary", "-j", ".data", "out", "out.data"],
            );
            let data = std::fs::read(dir.join("out.data")).unwrap();
            (order.word(&data[..4]), order.word(&data[4..8]))
        };
        let relative = 0x10u32;
        for (options, expected) in [
            (&["--target2=rel"][..], (0x20010, relative - 4)),
            (&["--target2=abs"], (0x20010, 0x20010)),
            (&["--target1-rel", "--target2=abs"], (relative, 0x20010)),
            (
                &["--target1-rel", "--target1-abs", "--target2=rel"],
                (0x20010, relative - 4),
            ),
        ] {
            assert_eq!(data(QLD, options), expected, "{order:?} {options:?}");
            assert_eq!(data(GNU_LD, options), expected, "{order:?} {options:?}");
        }
        // The default is `got-rel`: the offset of a GOT entry.
        for options in [&[][..], &["--target2=got-rel"]] {
            let (_, offset) = data(QLD, options);
            let slot = u64::from(offset.wrapping_add(0x20004));
            let headers = run_ok(&dir, OBJDUMP, &["-h", "out"]);
            let (size, start) = headers
                .lines()
                .map(|line| line.split_whitespace().collect::<Vec<_>>())
                .find(|fields| fields.get(1) == Some(&".got"))
                .map(|fields| (fields[2].to_owned(), fields[3].to_owned()))
                .unwrap_or_else(|| panic!("no .got:\n{headers}"));
            let size = u64::from_str_radix(&size, 16).unwrap();
            let start = u64::from_str_radix(&start, 16).unwrap();
            assert!(
                (start..start + size).contains(&slot),
                "{slot:#x}\n{headers}"
            );
        }
        // Without an operating system it is `rel`.
        if order == ByteOrder::Little {
            assert_eq!(data(QLD, &["-m", "armelf"]), (0x20010, relative - 4));
        }
    }
}

/// Processors before ARMv6T2 have no `movw`, no far Thumb `bl`, and either
/// no `blx` or one that `--fix-arm1176` avoids.
#[test]
fn older_architectures_interwork() {
    let tools = require!();
    let dir = scratch("older");
    for order in BYTE_ORDERS {
        for (arch, cpu, has_blx) in [
            ("armv4t", "ti925t", false),
            ("armv5te", "arm926", true),
            ("armv6k", "arm11mpcore", true),
            ("armv6zk", "arm1176", true),
            ("armv6t2", "arm1136", true),
            ("armv7-a", "cortex-a8", true),
        ] {
            // BE8 came with ARMv6.
            if order == ByteOrder::Be8 && matches!(arch, "armv4t" | "armv5te") {
                continue;
            }
            // The ARM1136 r0 is not ARMv6T2 and qemu has no processor
            // that is, but its `movw`s need one that knows them.
            let cpu = if arch == "armv6t2" { "cortex-a8" } else { cpu };
            let define = format!("-DARCH={arch}");
            compile(&dir, order, "interwork.S", "interwork.o", &[&define]);
            let defaults = matches!(arch, "armv6t2" | "armv7-a");
            for (option, blx) in [
                (None, defaults),
                (Some("--fix-arm1176"), defaults),
                (Some("--no-fix-arm1176"), has_blx),
                (Some("--use-blx"), true),
            ] {
                for pic in [false, true] {
                    let mut args = vec!["-static", FAR, "interwork.o"];
                    args.extend(option);
                    if pic {
                        args.push("--pic-veneer");
                    }
                    for (linker, out) in [(GNU_LD, "gnu"), (QLD, "qld")] {
                        link(&dir, order, linker, out, &args);
                        // `--use-blx` promises a processor that has it.
                        if blx == has_blx || !blx {
                            run(tools, &dir, order, &["-cpu", cpu], out, "");
                        }
                        let code = listing(&dir, out, ".text");
                        let used = code.values().any(|insn| insn.starts_with("blx "));
                        assert_eq!(used, blx, "{linker} {order:?} {arch} {option:?}: {code:?}");
                    }
                }
            }
        }
    }
}

/// ARMv6-M has no A32 either: its thunks are Thumb with a literal.
#[test]
fn thumb_only_thunks_run() {
    let tools = require!();
    let dir = scratch("thumb-only");
    let text = "\t.syntax unified\n\t.arch armv6s-m\n\t.thumb\n\
                \t.globl _start\n\t.type _start, %function\n\t.thumb_func\n_start:\n\
                \tmovs r0, #0\n\tbl far\n\tsubs r0, #7\n\tmovs r7, #1\n\tsvc #0\n\
                \t.section .far,\"ax\",%progbits\n\
                \t.globl far\n\t.type far, %function\n\t.thumb_func\nfar:\n\
                \tadds r0, #7\n\tbx lr\n";
    for order in [ByteOrder::Little, ByteOrder::Be8] {
        assemble(&dir, order, text, "v6m.o");
        for option in [None, Some("--pic-veneer")] {
            let mut args = vec!["-static", FAR, "v6m.o"];
            args.extend(option);
            link(&dir, order, QLD, "qld", &args);
            run(tools, &dir, order, &[], "qld", "");
            let code = listing(&dir, "qld", ".text");
            assert!(
                code.values().any(|insn| insn.starts_with("push {r0}")),
                "{code:?}"
            );
            assert!(!code.values().any(|insn| insn.starts_with("movw")));
        }
    }
}

/// The branches at the end of a page that go to its start are sent
/// through a stub elsewhere, by default and as GNU ld does.
#[test]
fn cortex_a8_branches_leave_their_page() {
    let tools = require!();
    let dir = scratch("cortex-a8");
    for order in BYTE_ORDERS {
        compile(&dir, order, "cortex_a8.S", "a8.o", &[]);
        // For each branch spanning two pages, whether it goes to the first.
        let sites = |linker: &str, options: &[&str]| -> Vec<(String, bool)> {
            let mut args = vec!["-static", "a8.o"];
            args.extend_from_slice(options);
            link(&dir, order, linker, "out", &args);
            run(tools, &dir, order, &[], "out", "");
            listing(&dir, "out", ".text")
                .into_iter()
                .filter(|(address, insn)| address & 0xfff == 0xffe && insn.starts_with('b'))
                .map(|(address, insn)| {
                    let own_page = target(&insn) & !0xfff == address & !0xfff;
                    let name = insn.split_whitespace().next().unwrap_or_default();
                    (name.to_owned(), own_page)
                })
                .collect()
        };
        let named = |list: &[(&str, bool)]| -> Vec<(String, bool)> {
            list.iter().map(|&(n, p)| (n.to_owned(), p)).collect()
        };
        let unpatched = named(&[
            ("b.w", true),
            ("bl", true),
            ("blx", true),
            ("bne.w", true),
            ("b.w", true),
            ("bl", true),
            ("bl", true),
        ]);
        let patched = |after_nothing| {
            named(&[
                ("b.w", false),
                ("bl", false),
                ("blx", false),
                ("b.w", false),
                ("b.w", false),
                ("bl", true),
                ("bl", after_nothing),
            ])
        };
        let off = ["--no-fix-cortex-a8"];
        assert_eq!(sites(QLD, &off), unpatched, "{order:?}");
        assert_eq!(sites(GNU_LD, &off), unpatched, "{order:?}");
        for options in [&[][..], &["--fix-cortex-a8"], &["--stub-group-size=4096"]] {
            assert_eq!(sites(QLD, options), patched(false), "{order:?} {options:?}");
            // GNU ld looks at the instruction before the branch as the
            // input has it, a `bl`, which it then makes a `nop`. It reads
            // the code of big-endian objects little-endian and finds
            // nothing there.
            let gnu = match order {
                ByteOrder::Little => patched(true),
                _ => unpatched.clone(),
            };
            assert_eq!(sites(GNU_LD, options), gnu, "{order:?} {options:?}");
        }
    }
}

/// The veneers of `--fix-stm32l4xx-629360`, `--vfp11-denorm-fix=` and
/// `--fix-v4bx` do what the instructions they replace did.
#[test]
fn erratum_veneers_change_nothing() {
    let tools = require!();
    let dir = scratch("errata");
    for order in BYTE_ORDERS {
        compile(&dir, order, "errata.S", "errata.o", &["-Wa,--fix-v4bx"]);
        let registers = |options: &[&str]| -> Vec<u8> {
            let mut args = vec!["-static", "--section-start=.buffer=0x200000", "errata.o"];
            args.extend_from_slice(options);
            args.extend(["-o", "out", "-z", "noexecstack"]);
            args.extend_from_slice(order.link());
            // Both linkers warn that an ARMv7-A needs no workaround.
            let linked = output(&dir, QLD, &args);
            assert!(linked.status.success(), "{linked:?}");
            let emulator = match order {
                ByteOrder::Little => &tools.little,
                _ => &tools.big,
            };
            let run = Command::new(emulator).arg(dir.join("out")).output();
            let run = run.unwrap();
            assert!(
                run.status.success(),
                "{order:?} {options:?}: {}",
                run.status
            );
            run.stdout
        };
        let plain = registers(&[]);
        assert_eq!(plain.len(), 21 * 180);
        let code = |file: &str| listing(&dir, file, ".text").len();
        let before = code("out");
        for options in [
            &["--fix-stm32l4xx-629360"][..],
            &["--fix-stm32l4xx-629360=all"],
            &["--vfp11-denorm-fix=scalar"],
            &["--vfp11-denorm-fix=vector"],
            &["--fix-v4bx-interworking"],
            &[
                "--fix-stm32l4xx-629360",
                "--vfp11-denorm-fix=vector",
                "--fix-v4bx",
            ],
        ] {
            assert!(registers(options) == plain, "{order:?} {options:?}");
            assert!(code("out") > before, "{order:?} {options:?}");
        }
        assert!(registers(&["--fix-v4bx"]) == plain, "{order:?}");
    }
}

/// `--stub-group-size` bounds how far a call is from its thunk, and a
/// negative one puts the thunk after the call.
#[test]
fn the_stub_group_size_places_the_thunks() {
    let _ = require!();
    let dir = scratch("stub-group");
    let mut text = String::from("\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n");
    for index in 0..32 {
        text.push_str(&format!(
            "\t.section .text.f{index:02},\"ax\",%progbits\n\t.globl f{index}\n\
             \t.type f{index}, %function\n\t.thumb_func\nf{index}:\n\tbl far\n\tbx lr\n\
             \t.space 0x3fa\n"
        ));
    }
    text.push_str(
        "\t.section .far,\"ax\",%progbits\n\t.globl far\n\t.type far, %function\n\
         \t.thumb_func\nfar:\n\tbx lr\n",
    );
    for order in BYTE_ORDERS {
        assemble(&dir, order, &text, "group.o");
        let calls = |option: &str| -> Vec<(u64, u64)> {
            link(
                &dir,
                order,
                QLD,
                "out",
                &["-static", "-e", "0", FAR, "group.o", option],
            );
            let calls: Vec<(u64, u64)> = listing(&dir, "out", ".text")
                .into_iter()
                .filter(|(_, insn)| insn.starts_with("bl "))
                .map(|(address, insn)| (address, target(&insn)))
                .collect();
            assert_eq!(calls.len(), 32, "{order:?} {option}");
            calls
        };
        let distinct = |calls: &[(u64, u64)]| {
            let mut thunks: Vec<u64> = calls.iter().map(|&(_, thunk)| thunk).collect();
            thunks.dedup();
            thunks.len()
        };
        // The default is one pool for 8 MiB of code.
        for option in ["--stub-group-size=1", "--stub-group-size=0x10000000"] {
            assert_eq!(distinct(&calls(option)), 1);
        }
        let near = calls("--stub-group-size=4096");
        assert!(distinct(&near) >= 7, "{near:x?}");
        assert!(near.iter().any(|&(place, thunk)| thunk < place));
        let after = calls("--stub-group-size=-4096");
        assert!(distinct(&after) >= 7, "{after:x?}");
        for (place, thunk) in after {
            // At most a group, and the pool's own page.
            assert!(
                place < thunk && thunk - place < 0x3000,
                "{place:x} {thunk:x}"
            );
        }
    }
}

/// `--thumb-entry` sets the Thumb bit of the entry point.
#[test]
fn the_thumb_entry_point_is_thumb() {
    let tools = require!();
    let dir = scratch("thumb-entry");
    // The symbol has no type, so nothing else says that it is Thumb code.
    let text = "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.globl begin\nbegin:\n\
                \tmovs r0, #0\n\tmovs r7, #1\n\tsvc #0\n";
    for order in BYTE_ORDERS {
        assemble(&dir, order, text, "entry.o");
        let args = [
            "-static",
            "-Ttext=0x10000",
            "--thumb-entry=begin",
            "entry.o",
        ];
        for linker in [GNU_LD, QLD] {
            link(&dir, order, linker, "out", &args);
            let header = run_ok(&dir, OBJDUMP, &["-f", "out"]);
            assert!(header.contains("start address 0x00010001"), "{header}");
            run(tools, &dir, order, &[], "out", "");
        }
        // It wins over `-e`, with a warning.
        for linker in [GNU_LD, QLD] {
            let mut all = vec!["-e", "0x10000", "-o", "both"];
            all.extend_from_slice(order.link());
            all.extend_from_slice(&args);
            let output = output(&dir, linker, &all);
            assert!(output.status.success());
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("'--thumb-entry begin' is overriding '-e 0x10000'"),
                "{linker}"
            );
        }
    }
}

/// `--icf` may keep the one of two functions that is out of its callers' reach:
/// their calls go through a thunk then.
#[test]
fn a_call_to_a_folded_function_out_of_reach_goes_through_a_thunk() {
    let tools = require!();
    let dir = scratch("icf");
    // `twin` is folded into `first`, which the script puts 80 MiB away
    // from the calls although `twin` is right next to them.
    let text = "\t.syntax unified\n\t.arch armv7-a\n\
        \t.section .text.start,\"ax\",%progbits\n\
        \t.globl _start\n\t.type _start, %function\n_start:\n\
        \tmov r0, #0\n\tbl twin\n\tbl thumb_caller\n\tsub r0, r0, #14\n\
        \tmov r7, #1\n\tsvc #0\n\
        \t.thumb\n\t.type thumb_caller, %function\n\t.thumb_func\nthumb_caller:\n\
        \tpush {r4, lr}\n\tbl twin\n\tpop {r4, pc}\n\
        \t.section .text.afar,\"ax\",%progbits\n\t.arm\n\
        \t.globl first\n\t.type first, %function\nfirst:\n\tadd r0, r0, #7\n\tbx lr\n\
        \t.size first, .-first\n\
        \t.section .text.twin,\"ax\",%progbits\n\t.arm\n\
        \t.globl twin\n\t.type twin, %function\ntwin:\n\tadd r0, r0, #7\n\tbx lr\n\
        \t.size twin, .-twin\n\
        \t.section .text.gap,\"ax\",%progbits\n\t.globl gap\ngap:\n\t.space 0x5000000\n";
    let script = "SECTIONS { . = 0x10000; .text : { *(.text.start) *(.text.twin) \
                  *(.text.gap) *(.text.afar) } }";
    std::fs::write(dir.join("icf.ld"), script).unwrap();
    for order in BYTE_ORDERS {
        assemble(&dir, order, text, "icf.o");
        for default_layout in [false, true] {
            let mut args = vec!["-static", "--icf=all", "--print-icf-sections", "icf.o"];
            if !default_layout {
                args.extend(["-T", "icf.ld"]);
            }
            let mut all = vec!["-o", "out"];
            all.extend_from_slice(order.link());
            all.extend_from_slice(&args);
            let output = output(&dir, QLD, &all);
            let printed = [output.stdout, output.stderr].concat();
            let printed = String::from_utf8_lossy(&printed);
            assert!(output.status.success(), "{printed}");
            assert!(printed.contains(".text.twin"), "nothing folded: {printed}");
            run(tools, &dir, order, &[], "out", "");
        }
        let headers = run_ok(&dir, OBJDUMP, &["-t", "out"]);
        let address = |name: &str| {
            let line = headers
                .lines()
                .find(|line| line.split_whitespace().last() == Some(name))
                .unwrap_or_else(|| panic!("no {name}: {headers}"));
            u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
        };
        assert_eq!(address("first"), address("twin"));
    }
}

/// `FUNC` symbols of `file`: name to value, size and binding.
fn functions(dir: &Path, file: &str) -> BTreeMap<String, (u32, u32, String)> {
    run_ok(dir, READELF, &["-sW", file])
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.get(3) != Some(&"FUNC") {
                return None;
            }
            let value = u32::from_str_radix(fields[1], 16).ok()?;
            let size = fields[2].parse().ok()?;
            Some((
                fields.last()?.to_string(),
                (value, size, fields[4].to_owned()),
            ))
        })
        .collect()
}

/// ARMv8-M entry functions get secure gateway veneers, whose addresses the
/// import library of one link gives the next.
#[test]
fn secure_gateway_veneers_match_gnu_ld() {
    let _ = require!();
    let dir = scratch("cmse");
    let first = "int data = 3;\n\
        int __attribute__((cmse_nonsecure_entry)) entry_one(int x) { return x * data; }\n\
        int __attribute__((cmse_nonsecure_entry, weak)) entry_two(int x) { return x + 2; }\n\
        int plain(int x) { return entry_one(x); }\n\
        int (*pointer)(int) = entry_one;\n\
        void _start(void) { for (;;) plain(data); }\n";
    let second = "int __attribute__((cmse_nonsecure_entry)) entry_zero(int x) { return x; }\n";
    let flags = [
        "-mcmse",
        "-march=armv8-m.main",
        "-mthumb",
        "-mfloat-abi=soft",
        "-O1",
        "-ffreestanding",
        "-fno-pie",
    ];
    for (name, text) in [("first", first), ("second", second)] {
        std::fs::write(dir.join(format!("{name}.c")), text).unwrap();
    }
    for order in [ByteOrder::Little, ByteOrder::Be8] {
        for name in ["first", "second"] {
            let (source, object) = (format!("{name}.c"), format!("{name}.o"));
            let mut args = vec!["-c", "-o", object.as_str(), source.as_str()];
            args.extend_from_slice(order.compile());
            args.extend(flags);
            run_ok(&dir, GCC, &args);
        }
        let base = [
            "-static",
            "--section-start=.gnu.sgstubs=0x20000",
            "--cmse-implib",
        ];
        let with = |extra: &[&'static str]| -> Vec<&'static str> {
            base.iter().chain(extra).copied().collect()
        };
        // GNU ld 2.42 leaves the veneers of a BE8 image big-endian.
        let linkers = match order {
            ByteOrder::Little => &[GNU_LD, QLD][..],
            _ => &[QLD],
        };
        for &linker in linkers {
            let link = |args: &[&str]| link(&dir, order, linker, "out", args);
            link(&with(&["--out-implib=one.lib", "first.o"]));
            // The veneers, in either order, and nothing else.
            let one = functions(&dir, "one.lib");
            let mut slots: Vec<u32> = one.values().map(|&(value, ..)| value).collect();
            slots.sort_unstable();
            assert_eq!(slots, [0x20001, 0x20009], "{linker} {one:?}");
            assert_eq!(one["entry_one"].1, 8);
            assert_eq!(one["entry_two"].2, "WEAK");
            let out = functions(&dir, "out");
            for (name, entry) in &one {
                assert_eq!(&out[name], entry, "{linker}");
                let code = listing(&dir, "out", ".gnu.sgstubs");
                let at = u64::from(entry.0 & !1);
                assert_eq!(code[&at].trim(), "sg", "{linker} {code:?}");
                let special = &out[&format!("__acle_se_{name}")];
                assert_eq!(target(&code[&(at + 4)]), u64::from(special.0 & !1));
            }
            // Secure code uses the function, not its veneer.
            run_ok(
                &dir,
                OBJCOPY,
                &["-O", "binary", "-j", ".data", "out", "out.data"],
            );
            let data = std::fs::read(dir.join("out.data")).unwrap();
            assert_eq!(order.word(&data[4..8]), out["__acle_se_entry_one"].0);

            // A new entry function comes after the ones there were.
            link(&with(&[
                "--in-implib=one.lib",
                "--out-implib=two.lib",
                "second.o",
                "first.o",
            ]));
            let two = functions(&dir, "two.lib");
            assert_eq!(two["entry_zero"].0, 0x20011, "{linker}");
            assert!(one.iter().all(|(name, entry)| &two[name] == entry));

            // One that is gone leaves its place empty; the section must be
            // where it was, and must be somewhere.
            let run = |args: &[&str]| {
                let mut all = vec!["-o", "out", "-z", "noexecstack"];
                all.extend_from_slice(order.link());
                all.extend_from_slice(args);
                let output = output(&dir, linker, &all);
                let errors = String::from_utf8_lossy(&output.stderr).into_owned();
                (output.status.success(), errors)
            };
            let (ok, errors) = run(&with(&["--in-implib=two.lib", "first.o"]));
            assert!(ok && errors.contains("disappeared"), "{linker}: {errors}");
            let (ok, errors) = run(&with(&["--in-implib=one.lib", "second.o", "first.o"]));
            assert!(ok && errors.contains("entry_zero"), "{linker}: {errors}");
            let text = "SECTIONS { . = 0x8000; .text : { *(.text*) } }";
            std::fs::write(dir.join("without.ld"), text).unwrap();
            let text = "SECTIONS { . = 0x8000; .text : { *(.text*) } .data : { *(.data) } \
                        . = 0x20000; .gnu.sgstubs : { *(.gnu.sgstubs*) . = ALIGN(32); } }";
            std::fs::write(dir.join("with.ld"), text).unwrap();
            let (ok, errors) = run(&[
                "-T",
                "with.ld",
                "--cmse-implib",
                "--in-implib=one.lib",
                "first.o",
            ]);
            assert!(ok, "{linker}: {errors}");
            for (args, problem) in [
                (
                    &[
                        "--section-start=.gnu.sgstubs=0x30000",
                        "--cmse-implib",
                        "--in-implib=one.lib",
                        "first.o",
                    ][..],
                    "different from previous link",
                ),
                (
                    &[
                        "--section-start=.gnu.sgstubs=0x20000",
                        "--in-implib=one.lib",
                        "first.o",
                    ],
                    "only supported for Secure Gateway import libraries",
                ),
                (&["first.o"], "no address assigned to the veneers"),
                (
                    &["-T", "without.ld", "first.o"],
                    "no address assigned to the veneers",
                ),
            ] {
                let (ok, errors) = run(args);
                assert!(!ok && errors.contains(problem), "{linker}: {errors}");
            }
        }
        // Without `--cmse-implib` every global symbol is in the library.
        let mut all = Vec::new();
        for linker in [GNU_LD, QLD] {
            let args = [
                "-static",
                "--section-start=.gnu.sgstubs=0x20000",
                "--out-implib=all.lib",
                "first.o",
            ];
            link(&dir, order, linker, "out", &args);
            let names: Vec<String> = functions(&dir, "all.lib").into_keys().collect();
            all.push(names);
        }
        assert_eq!(all[0], all[1]);
    }
}
