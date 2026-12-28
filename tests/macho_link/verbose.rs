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
    // The `-L` and `-F` directories, then the SDK's that exist.
    assert_eq!(rest.first(), Some(&"Library search paths:"), "{text}");
    let frameworks_at = rest
        .iter()
        .position(|l| *l == "Framework search paths:")
        .unwrap_or_else(|| panic!("{text}"));
    let sdk = super::syslibroot().join("usr/lib");
    assert_eq!(rest[1], format!("\t{}", libraries.display()), "{text}");
    assert!(
        rest[2..frameworks_at].contains(&format!("\t{}", sdk.display()).as_str()),
        "{text}"
    );
    assert_eq!(
        rest.get(frameworks_at + 1),
        Some(&format!("\t{}", frameworks.display()).as_str()),
        "{text}"
    );
    for line in &rest {
        if let Some(directory) = line.strip_prefix('\t') {
            assert!(std::path::Path::new(directory).is_dir(), "{text}");
        }
    }

    let Some(lld) = ld64_lld() else {
        eprintln!("verbose: no ld64.lld, not compared");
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
