//! `-v` together with a link: the version line and the search directories
//! on standard error, then the link, as ld64 and `ld64.lld` do. Everything
//! after the version line is compared with `ld64.lld`'s output.

use std::process::Command;

use super::{base_args, clang_for, compile, ld64_lld, scratch, skip};

#[test]
fn verbose_prints_version_and_search_paths() {
    let arch = "arm64";
    if !clang_for(arch) {
        skip("verbose", "clang cannot target arm64-apple-macos");
        return;
    }
    let dir = scratch("verbose");
    let object = compile("verbose", "hello.c", arch, &[]);
    let libraries = dir.join("lib");
    let frameworks = dir.join("Frameworks");
    std::fs::create_dir_all(&libraries).unwrap();
    std::fs::create_dir_all(&frameworks).unwrap();
    let mut args = base_args(arch);
    args.extend(
        [
            "-v",
            &format!("-L{}", libraries.display()),
            &format!("-F{}", frameworks.display()),
            object.to_str().unwrap(),
            "-lSystem",
        ]
        .map(str::to_owned),
    );
    let output = dir.join("hello");
    let ours = Command::new(env!("CARGO_BIN_EXE_qld"))
        .args(["-flavor", "darwin"])
        .args(&args)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(ours.status.success(), "{ours:?}");
    assert!(output.exists(), "-v with inputs did not link");
    assert!(ours.stdout.is_empty(), "{ours:?}");
    let text = String::from_utf8_lossy(&ours.stderr);
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(qld::version_line().as_str()), "{text}");
    let rest: Vec<&str> = lines.collect();
    let sdk = super::syslibroot().join("usr/lib");
    assert_eq!(
        rest,
        [
            "Library search paths:",
            &format!("\t{}", libraries.display()),
            &format!("\t{}", sdk.display()),
            "Framework search paths:",
            &format!("\t{}", frameworks.display()),
        ],
        "{text}"
    );

    let Some(lld) = ld64_lld() else {
        skip("verbose", "ld64.lld missing");
        return;
    };
    let theirs = Command::new(lld)
        .args(&args)
        .arg("-o")
        .arg(dir.join("hello-lld"))
        .output()
        .unwrap();
    assert!(theirs.status.success(), "{theirs:?}");
    assert!(theirs.stdout.is_empty(), "{theirs:?}");
    let theirs = String::from_utf8_lossy(&theirs.stderr);
    let theirs: Vec<&str> = theirs.lines().skip(1).collect();
    assert_eq!(rest, theirs, "after the version line: qld vs ld64.lld");
}
