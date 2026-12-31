//! `-r` and what a later link may see: export lists, private externs, and
//! aliases (`-alias`, and `N_INDR` symbols as `.set` of an undefined symbol
//! makes them).
//!
//! `ld64.lld` has no `-r`, so the external symbols are compared with
//! Apple's `ld -r` on macOS only. Everywhere, the merged object is linked
//! again and the image compared with `ld64.lld`'s.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::{
    ARCHS, base_args, check_object, clang_for, link_and_compare, link_bytes, os, scratch, skip,
    strings, symbol_address, symbols, tool, tool_works, triple,
};

const N_EXT: u8 = 0x01;
const N_PEXT: u8 = 0x10;
const UNDEFINED: u8 = N_EXT;
const INDIRECT: u8 = 0x0a | N_EXT;
const SECTION: u8 = 0x0e;

const LIBRARY: &str = "\
int outside(int);
int common_kept;
int common_dropped;
__attribute__((visibility(\"hidden\"), noinline)) int already_hidden(int x) { return x + 1; }
__attribute__((noinline)) int dropped(int x) { return already_hidden(x) * 2; }
__attribute__((weak, noinline)) int weak_dropped(int x) { return x - 1; }
int kept(int x) { return dropped(x) + weak_dropped(x) + outside(x) + common_kept + common_dropped; }
int kept_data = 5;
";

/// Has its own `dropped`: only a merged object that hides its copy links
/// with it.
const CLIENT: &str = "\
int kept(int);
extern int kept_data, common_kept;
int printf(const char *, ...);
int dropped(int x) { return x; }
int weak_dropped(int x) { return x; }
int outside(int x) { return x * 100; }
int main(void) { common_kept = 7; printf(\"%d %d %d\\n\", kept(3), dropped(1), kept_data); return 0; }
";

const INDIRECT_SOURCE: &str = "\
    .text
    .globl _user
    .p2align 2
_user:
    CALL _renamed
    ret
    .globl _renamed
    .set _renamed, _real
    .globl _data_alias
    .set _data_alias, _real_data
    .globl _hidden_alias
    .private_extern _hidden_alias
    .set _hidden_alias, _real
    .subsections_via_symbols
";

const REAL_SOURCE: &str = "\
int real(void) { return 42; }
int real_data = 9;
";

fn compile(arch: &str, dir: &Path, name: &str, source: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, source).unwrap();
    let object = dir.join(format!("{name}-{arch}.o"));
    assert!(
        tool_works(
            "clang",
            &[
                &format!("--target={}", triple(arch)),
                "-O1",
                "-fcommon",
                "-c",
                path.to_str().unwrap(),
                "-o",
                object.to_str().unwrap(),
            ]
        ),
        "compiling {name} for {arch}"
    );
    object
}

fn try_merge(
    arch: &str,
    objects: &[&Path],
    extra: &[&str],
    output: &Path,
) -> Result<Vec<u8>, String> {
    let mut args = os(&["-r"]);
    args.extend(base_args(arch).into_iter().map(Into::into));
    args.extend(objects.iter().map(|o| o.as_os_str().to_owned()));
    args.extend(os(extra));
    args.extend(os(&["-o", output.to_str().unwrap()]));
    let (bytes, messages) = link_bytes(&args)?;
    assert!(messages.is_empty(), "{arch}: {messages:?}");
    std::fs::write(output, &bytes).unwrap();
    Ok(bytes)
}

/// `-r` with `extra` options; on macOS, the external symbols are compared
/// with those of Apple's `ld -r`.
fn merge(arch: &str, objects: &[&Path], extra: &[&str], output: &Path) -> Vec<u8> {
    let bytes = try_merge(arch, objects, extra, output)
        .unwrap_or_else(|e| panic!("{arch}: -r {extra:?} failed: {e}"));
    check_object(&bytes, true);
    compare_with_apple(arch, objects, extra, &bytes, output);
    bytes
}

/// The external symbols: name and `n_type`, and an `N_INDR` symbol's
/// target.
fn externals(data: &[u8]) -> Vec<(String, u8, String)> {
    use qld::macho::read::{ObjectFile, Source};
    let object = ObjectFile::parse(data, Source::new(Path::new("merged.o"))).unwrap();
    let table = object.symbols();
    let text = |name: &[u8]| String::from_utf8_lossy(name).into_owned();
    let mut out: Vec<_> = table
        .iter()
        .map(Result::unwrap)
        .filter(|s| s.is_external())
        .map(|s| {
            let target = table.indirect_name(&s).map_or(String::new(), text);
            (text(s.name), s.n_type, target)
        })
        .collect();
    out.sort();
    out
}

fn compare_with_apple(arch: &str, objects: &[&Path], extra: &[&str], ours: &[u8], merged: &Path) {
    // Apple's current SDKs have no arm64_32 macOS toolchain to ask.
    if !cfg!(target_os = "macos") || arch == "arm64_32" {
        return;
    }
    let apple = PathBuf::from(format!("{}-apple", merged.display()));
    let output = Command::new("xcrun")
        .args(["ld", "-r"])
        .args(base_args(arch))
        .args(objects)
        .args(extra)
        .arg("-o")
        .arg(&apple)
        .output();
    match output {
        Ok(output) if output.status.success() => {
            let theirs = std::fs::read(&apple).unwrap();
            assert_eq!(
                externals(ours),
                externals(&theirs),
                "{arch}: external symbols of -r {extra:?}, qld vs Apple's ld"
            );
        }
        Ok(output) => skip(
            "relocatable_exports",
            &format!(
                "Apple's ld -r {extra:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
        ),
        Err(error) => skip("relocatable_exports", &format!("no xcrun ld: {error}")),
    }
}

/// The type of symbol `name` in `data` (not of its debug map entry).
fn kind(data: &[u8], name: &str) -> u8 {
    let found: Vec<u8> = symbols(data)
        .into_iter()
        .filter(|s| s.name == name && s.n_type & 0xe0 == 0)
        .map(|s| s.n_type)
        .collect();
    assert_eq!(found.len(), 1, "{name}: {found:x?}");
    found[0]
}

/// The line of `llvm-nm -m` for `name`.
fn nm(file: &Path, name: &str) -> Option<String> {
    let output = Command::new(tool("nm")).arg("-m").arg(file).output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    output.status.success().then(|| {
        text.lines()
            .find(|l| l.split_whitespace().any(|w| w == name))
            .unwrap_or_else(|| panic!("no {name}:\n{text}"))
            .to_owned()
    })
}

#[test]
fn relocatable_export_lists() {
    for arch in ARCHS {
        if !clang_for(arch) {
            skip(
                "relocatable_export_lists",
                &format!("clang cannot target {arch}"),
            );
            continue;
        }
        let dir = scratch(&format!("relocatable-exports-{arch}"));
        let library = compile(arch, &dir, "library.c", LIBRARY);
        let client = compile(arch, &dir, "client.c", CLIENT);
        let listed = dir.join("exported.txt");
        std::fs::write(&listed, "# kept\n_kept\n  _kept_data  \n_common_k*\n").unwrap();
        let unlisted = dir.join("unexported.txt");
        std::fs::write(&unlisted, "*dropped\n").unwrap();
        let (listed, unlisted) = (listed.to_str().unwrap(), unlisted.to_str().unwrap());

        // Without a list nothing but the hidden function is hidden.
        let bytes = merge(arch, &[&library], &[], &dir.join("plain.o"));
        assert_eq!(kind(&bytes, "_dropped"), SECTION | N_EXT);
        assert_eq!(kind(&bytes, "_already_hidden"), SECTION);

        for (index, options) in [
            vec!["-exported_symbols_list", listed],
            vec!["-unexported_symbols_list", unlisted],
            vec![
                "-exported_symbol",
                "_kep*",
                "-exported_symbol",
                "_common_kept",
            ],
            vec!["-unexported_symbol", "_*dropped"],
        ]
        .into_iter()
        .enumerate()
        {
            for keep in [false, true] {
                let mut extra = options.clone();
                if keep {
                    extra.push("-keep_private_externs");
                }
                let merged = dir.join(format!("list-{index}-{keep}.o"));
                let bytes = merge(arch, &[&library], &extra, &merged);
                let context = format!("{arch} {extra:?}");
                for name in ["_kept", "_kept_data"] {
                    assert_eq!(kind(&bytes, name), SECTION | N_EXT, "{context}: {name}");
                }
                let hidden = if keep { N_EXT | N_PEXT } else { 0 };
                for name in ["_dropped", "_weak_dropped", "_already_hidden"] {
                    assert_eq!(kind(&bytes, name), SECTION | hidden, "{context}: {name}");
                }
                // Tentative definitions stay tentative, and undefined
                // symbols are not the lists' business.
                assert_eq!(kind(&bytes, "_common_kept"), UNDEFINED, "{context}");
                assert_eq!(
                    kind(&bytes, "_common_dropped"),
                    UNDEFINED | N_PEXT,
                    "{context}"
                );
                assert_eq!(kind(&bytes, "_outside"), UNDEFINED, "{context}");
                if let Some(line) = nm(&merged, "_dropped") {
                    let scope = if keep {
                        " private external "
                    } else {
                        " non-external "
                    };
                    assert!(line.contains(scope), "{context}: {line}");
                }
                if let Some(line) = nm(&merged, "_kept") {
                    assert!(line.contains(") external _kept"), "{context}: {line}");
                }

                // The final link: private externs still collide with the
                // client's `_dropped`, local symbols do not.
                let mut args = base_args(arch);
                args.extend(strings(&[
                    merged.to_str().unwrap(),
                    client.to_str().unwrap(),
                    "-lSystem",
                ]));
                let exe = dir.join(format!("list-{index}-{keep}"));
                if keep {
                    let mut args: Vec<std::ffi::OsString> =
                        args.into_iter().map(Into::into).collect();
                    args.extend(os(&["-o", exe.to_str().unwrap()]));
                    let error = link_bytes(&args).unwrap_err();
                    assert!(error.contains("duplicate symbol: _dropped"), "{error}");
                    continue;
                }
                link_and_compare(&args, &exe);
                if super::host_can_run(arch) {
                    // (3 + 1) * 2 + (3 - 1) + 300 + 7 + 0
                    assert_eq!(super::run(&exe).unwrap(), "317 1 5\n", "{context}");
                }
            }
        }

        let bytes = merge(
            arch,
            &[&library],
            &["-no_exported_symbols"],
            &dir.join("none.o"),
        );
        assert!(
            externals(&bytes)
                .iter()
                .all(|s| s.1 & SECTION == 0 && (s.0 == "_outside" || s.1 & N_PEXT != 0)),
            "{arch}: {:?}",
            externals(&bytes)
        );

        // What is listed by name has to be there, and visible.
        for (name, wanted) in [
            ("_outside", "undefined symbol: _outside"),
            ("_nowhere", "undefined symbol: _nowhere"),
            (
                "_already_hidden",
                "cannot export hidden symbol _already_hidden",
            ),
        ] {
            let extra = ["-exported_symbol", name];
            let error = try_merge(arch, &[&library], &extra, &dir.join("bad.o")).unwrap_err();
            assert!(error.contains(wanted), "{arch}: {error}");
        }
        // Listing a symbol takes its definition out of an archive.
        let archive = dir.join("liblibrary.a");
        if super::make_archive(&archive, &[&library]) {
            let outside = "int outside(int x) { return x; }\n";
            let outside = compile(arch, &dir, "outside.c", outside);
            let bytes = merge(
                arch,
                &[&outside, &archive],
                &["-exported_symbol", "_kept"],
                &dir.join("from-archive.o"),
            );
            assert_eq!(kind(&bytes, "_kept"), SECTION | N_EXT, "{arch}");
        }
    }
}

#[test]
fn relocatable_aliases() {
    for arch in ARCHS {
        if !clang_for(arch) {
            skip(
                "relocatable_aliases",
                &format!("clang cannot target {arch}"),
            );
            continue;
        }
        let dir = scratch(&format!("relocatable-aliases-{arch}"));
        let call = if arch == "x86_64" { "callq" } else { "bl" };
        let source = INDIRECT_SOURCE.replace("CALL", call);
        let user = compile(arch, &dir, "user.s", &source);
        let real = compile(arch, &dir, "real.c", REAL_SOURCE);

        // The aliases are written through, with or without what they stand
        // for, and through a second `-r`.
        let alone = dir.join("alone.o");
        let once = merge(arch, &[&user], &[], &alone);
        let with_target = dir.join("with-target.o");
        let twice = merge(arch, &[&alone, &real], &[], &with_target);
        for (bytes, file) in [(&once, &alone), (&twice, &with_target)] {
            let table = externals(bytes);
            for (name, scope, target) in [
                ("_renamed", INDIRECT, "_real"),
                ("_data_alias", INDIRECT, "_real_data"),
                ("_hidden_alias", INDIRECT | N_PEXT, "_real"),
            ] {
                let wanted = (name.to_owned(), scope, target.to_owned());
                assert!(
                    table.contains(&wanted),
                    "{arch}: no {wanted:?} in {table:x?}"
                );
                if let Some(line) = nm(file, name) {
                    let wanted = format!("external {name} (for {target})");
                    assert!(
                        line.contains("(indirect)") && line.contains(&wanted),
                        "{arch}: {line}"
                    );
                }
            }
        }

        // Linked, they are second names of the definitions, as `ld64.lld`
        // makes them. (It does not support aliases of a dylib's symbols.)
        let link = |objects: &[&Path], extra: &[&str], name: &str| {
            let mut args = base_args(arch);
            args.extend(strings(&["-dylib", "-install_name", "/libalias.dylib"]));
            args.extend(objects.iter().map(|o| o.to_str().unwrap().to_owned()));
            args.extend(strings(extra));
            let output = dir.join(name);
            args.push("-lSystem".to_owned());
            if name != "reexport.dylib" {
                return (link_and_compare(&args, &output), output);
            }
            args.extend(strings(&["-o", output.to_str().unwrap()]));
            let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
            let (bytes, messages) = link_bytes(&args).unwrap_or_else(|e| panic!("{arch}: {e}"));
            assert!(messages.is_empty(), "{arch}: {messages:?}");
            std::fs::write(&output, &bytes).unwrap();
            (bytes, output)
        };
        for (objects, name) in [
            (&[user.as_path(), &real][..], "direct.dylib"),
            (&[alone.as_path(), &real][..], "alone.dylib"),
            (&[with_target.as_path()][..], "merged.dylib"),
        ] {
            for extra in [&[][..], &["-dead_strip"][..]] {
                let (bytes, output) = link(objects, extra, name);
                for (alias, target) in [("_renamed", "_real"), ("_data_alias", "_real_data")] {
                    let address = symbol_address(&bytes, alias);
                    assert!(address.is_some(), "{arch} {name}: no {alias}");
                    assert_eq!(address, symbol_address(&bytes, target), "{arch} {name}");
                    if let Some(trie) = super::objdump(&["--macho", "--exports-trie"], &output) {
                        assert!(trie.contains(alias), "{arch} {name}: {trie}");
                        assert!(!trie.contains("_hidden_alias"), "{arch} {name}: {trie}");
                    }
                }
                if let Some(text) = super::objdump(&["--macho", "-d"], &output) {
                    // `llvm-objdump` names any symbol at the address.
                    let real = ["_real", "_renamed", "_hidden_alias"];
                    assert!(
                        text.lines()
                            .any(|l| l.contains(call) && real.iter().any(|n| l.ends_with(n))),
                        "{arch} {name}: the call does not reach _real:\n{text}"
                    );
                }
            }
        }

        // An alias made to stand for itself is an error, not a hang.
        let mut looped = once.clone();
        let size = if arch == "arm64_32" { 12 } else { 16 };
        let (_, at, _) = super::load_commands(&once)
            .into_iter()
            .find(|c| c.0 == super::LC_SYMTAB)
            .unwrap();
        let symoff = super::u32_le(&once, at + 8) as usize;
        let index = symbols(&once)
            .iter()
            .position(|s| s.name == "_renamed")
            .unwrap();
        let record = symoff + index * size;
        looped.copy_within(record..record + 4, record + 8);
        let path = dir.join("loop.o");
        std::fs::write(&path, looped).unwrap();
        let mut args: Vec<std::ffi::OsString> =
            base_args(arch).into_iter().map(Into::into).collect();
        args.extend(os(&["-dylib", path.to_str().unwrap()]));
        let error = link_bytes(&args).unwrap_err();
        assert!(error.contains("_renamed stands for itself"), "{error}");
        try_merge(arch, &[&path], &[], &dir.join("loop-merged.o")).unwrap();

        // Aliases of a dylib's symbols are re-exports under another name.
        let (_, dylib) = link(&[&real], &[], "libreal.dylib");
        let (_, output) = link(&[&alone], &[dylib.to_str().unwrap()], "reexport.dylib");
        if let Some(trie) = super::objdump(&["--macho", "--exports-trie"], &output) {
            assert!(
                trie.lines()
                    .any(|l| l.contains("[re-export] _renamed") && l.contains("_real")),
                "{arch}: {trie}"
            );
        }

        // An export list hides aliases as it hides definitions, and an
        // alias of what became a local symbol takes its place.
        let hidden = dir.join("hidden-target.o");
        let bytes = merge_only(
            arch,
            &[&user, &real],
            &[
                "-unexported_symbol",
                "_real",
                "-unexported_symbol",
                "_data_alias",
            ],
            &hidden,
        );
        assert_eq!(kind(&bytes, "_real"), SECTION, "{arch}");
        assert_eq!(kind(&bytes, "_renamed"), SECTION | N_EXT, "{arch}");
        assert_eq!(kind(&bytes, "_data_alias"), INDIRECT | N_PEXT, "{arch}");
        let (bytes, _) = link(&[&hidden], &[], "hidden-target.dylib");
        assert_eq!(
            symbol_address(&bytes, "_renamed"),
            symbol_address(&bytes, "_real"),
            "{arch}"
        );

        // `-alias` defines a global of its own at the target, even when the
        // target is hidden.
        let merged = dir.join("alias.o");
        let extra = ["-alias", "_real", "_second", "-unexported_symbol", "_real"];
        let bytes = merge(arch, &[&real], &extra, &merged);
        assert_eq!(kind(&bytes, "_second"), SECTION | N_EXT, "{arch}");
        assert_eq!(kind(&bytes, "_real"), SECTION, "{arch}");
        assert_eq!(
            symbol_address(&bytes, "_second"),
            symbol_address(&bytes, "_real"),
            "{arch}"
        );
        let mut args = base_args(arch);
        args.extend(strings(&["-dylib", "-install_name", "/libalias.dylib"]));
        args.extend(strings(&[merged.to_str().unwrap(), "-lSystem"]));
        link_and_compare(&args, &dir.join("alias.dylib"));
    }
}

/// [`merge`] where qld means to differ from ld64.
fn merge_only(arch: &str, objects: &[&Path], extra: &[&str], output: &Path) -> Vec<u8> {
    let bytes = try_merge(arch, objects, extra, output)
        .unwrap_or_else(|e| panic!("{arch}: -r {extra:?} failed: {e}"));
    check_object(&bytes, true);
    bytes
}
