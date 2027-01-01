//! Mach-O ICF must update incoming references without coalescing the
//! pointer slots themselves. Exercise equal instructions with different
//! destinations as well as a second round of folding through calls.

use std::process::Command;

use super::{clang_for, link_bytes, os, scratch, section_contents, skip, symbol_address, triple};

fn object(arch: &str, test: &str, source: &str) -> std::path::PathBuf {
    let dir = scratch(test);
    let input = dir.join(format!("icf-{arch}.s"));
    let output = input.with_extension("o");
    std::fs::write(&input, source).unwrap();
    assert!(
        Command::new("clang")
            .arg(format!("--target={}", triple(arch)))
            .arg("-c")
            .arg(input)
            .arg("-o")
            .arg(&output)
            .status()
            .unwrap()
            .success()
    );
    output
}

#[test]
fn references_and_folding_modes() {
    for arch in ["arm64", "x86_64"] {
        if !clang_for(arch) {
            skip("references_and_folding_modes", arch);
            continue;
        }
        let branch = if arch == "arm64" { "b" } else { "jmp" };
        let source = format!(
            ".subsections_via_symbols
.text
.globl _a, _b, _c, _call_a, _call_b, _call_c, _slots
_a:
 ret
_b:
 ret
_c:
 nop
 ret
_call_a:
 {branch} _a
_call_b:
 {branch} _b
_call_c:
 {branch} _c
private_a:
 nop
 nop
 ret
private_b:
 nop
 nop
 ret
address_taken:
 nop
 nop
 ret
.data
.p2align 3
_slots:
 .quad _a, _b, _c, address_taken
"
        );
        let obj = object(arch, "icf-modes", &source);
        let mut args = os(&[
            "-arch",
            arch,
            "-dylib",
            "-platform_version",
            "macos",
            "13",
            "13",
            obj.to_str().unwrap(),
        ]);
        let addr = |data: &[u8], name: &str| {
            symbol_address(data, name).unwrap_or_else(|| panic!("{arch}: missing {name}"))
        };
        let (plain, _) = link_bytes(&args).unwrap();
        assert_ne!(addr(&plain, "_a"), addr(&plain, "_b"));
        args.push("--icf=safe".into());
        let (safe, _) = link_bytes(&args).unwrap();
        assert_ne!(addr(&safe, "_a"), addr(&safe, "_b"));
        assert_eq!(addr(&safe, "private_a"), addr(&safe, "private_b"));
        assert_ne!(addr(&safe, "private_a"), addr(&safe, "address_taken"));
        for chains in [true, false] {
            args.extend(os(&[
                "--icf=all",
                if chains {
                    "-fixup_chains"
                } else {
                    "-no_fixup_chains"
                },
            ]));
            let (folded, _) = link_bytes(&args).unwrap();
            let f = |name| addr(&folded, name);
            assert_eq!(f("_a"), f("_b"), "{arch}");
            assert_ne!(f("_a"), f("_c"));
            assert_eq!(f("_call_a"), f("_call_b"), "{arch}");
            assert_ne!(f("_call_a"), f("_call_c"), "{arch}");
            assert_eq!(f("private_a"), f("address_taken"));
            assert!(
                section_contents(&folded, "__text").unwrap().len()
                    < section_contents(&safe, "__text").unwrap().len()
            );
            let slots = section_contents(&folded, "__data").unwrap();
            assert_eq!(slots.len(), 32);
            for (i, name) in ["_a", "_b", "_c", "address_taken"].into_iter().enumerate() {
                let raw = u64::from_le_bytes(slots[i * 8..i * 8 + 8].try_into().unwrap());
                if chains {
                    // DYLD_CHAINED_PTR_64, four-byte stride. The last
                    // pointer terminates the chain and none is a bind.
                    assert_eq!(raw >> 51, if i == 3 { 0 } else { 2 });
                    assert_eq!(raw & ((1 << 36) - 1), f(name));
                } else {
                    assert_eq!(raw, f(name));
                }
            }
        }
        let (partial, _) = link_bytes(&os(&[
            "-arch",
            arch,
            "-r",
            "--icf=all",
            obj.to_str().unwrap(),
        ]))
        .unwrap();
        assert_ne!(addr(&partial, "_a"), addr(&partial, "_b"));
    }
}

#[test]
fn compact_unwind_and_order_file() {
    if !clang_for("arm64") {
        skip("compact_unwind_and_order_file", "clang cannot target arm64");
        return;
    }
    let dir = scratch("icf-order");
    let obj = object(
        "arm64",
        "icf-unwind",
        ".subsections_via_symbols
.text
.globl _first, _one, _two, _other, _weak, _no_record
_first:
 nop
 ret
_one:
 ret
_two:
 ret
_other:
 ret
.weak_definition _weak
_weak:
 ret
_no_record:
 ret
.section __LD,__compact_unwind,regular,debug
.p2align 3
.quad _one
.long 4, 0x02000000
.quad 0,0
.quad _two
.long 4, 0x02000000
.quad 0,0
.quad _other
.long 4, 0x04000000
.quad 0,0
",
    );
    let order = dir.join("order");
    std::fs::write(&order, "_two\n_first\n").unwrap();
    let output = dir.join("folded.dylib");
    let result = Command::new(env!("CARGO_BIN_EXE_qld"))
        .args([
            "-flavor",
            "darwin",
            "-arch",
            "arm64",
            "-dylib",
            "-platform_version",
            "macos",
            "13",
            "13",
            "-deduplicate",
            "-verbose_deduplicate",
            "-order_file",
        ])
        .arg(order)
        .arg(obj)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let text = String::from_utf8_lossy(&result.stdout);
    assert!(
        text.contains("(_two)") && text.contains("4 bytes of duplicate code removed"),
        "{result:?}"
    );
    let data = std::fs::read(&output).unwrap();
    let addr = |name| symbol_address(&data, name).unwrap();
    assert_eq!(addr("_one"), addr("_two"));
    assert!(addr("_two") < addr("_first"));
    assert_ne!(addr("_two"), addr("_other"));
    assert_ne!(addr("_weak"), addr("_no_record"));
    if let Some(text) = super::objdump(&["--macho", "--unwind-info"], &output) {
        let encodings = super::function_encodings(&data, &text, |e| format!("{e:x}"));
        for (name, expected) in [
            ("_one", "2000000"),
            ("_two", "2000000"),
            ("_other", "4000000"),
        ] {
            assert!(
                encodings.contains(&(name.to_owned(), expected.to_owned())),
                "{text}"
            );
        }
    }
}

#[test]
fn narrow_and_authenticated_chains_keep_each_pointer() {
    for (arch, platform, version, fields) in [
        ("arm64_32", "watchos", "8", ".long _a, _b"),
        (
            "arm64e",
            "macos",
            "13",
            ".quad _a@AUTH(ia,42,addr)\n.quad _b@AUTH(ia,7)",
        ),
    ] {
        if !clang_for(arch) {
            skip("narrow_and_authenticated_chains_keep_each_pointer", arch);
            continue;
        }
        let obj = object(
            arch,
            "icf-chain",
            &format!(
                ".subsections_via_symbols
.text
.globl _a, _b, _slots
_a:
 ret
_b:
 ret
.data
.p2align 3
_slots:
 {fields}
"
            ),
        );
        let (data, _) = link_bytes(&os(&[
            "-arch",
            arch,
            "-dylib",
            "-platform_version",
            platform,
            version,
            version,
            "--icf=all",
            "-fixup_chains",
            obj.to_str().unwrap(),
        ]))
        .unwrap();
        let a = symbol_address(&data, "_a").unwrap();
        assert_eq!(Some(a), symbol_address(&data, "_b"));
        let slots = section_contents(&data, "__data").unwrap();
        if arch == "arm64_32" {
            // One four-byte step to the second 26-bit rebase.
            assert_eq!(u64::from(super::u32_le(slots, 0)), a | (1 << 26));
            assert_eq!(u64::from(super::u32_le(slots, 4)), a);
        } else if !super::arm64e::has_authenticated_pointers(&obj) {
            // LLVM 18 and 19 accept @AUTH in assembly but emit UNSIGNED
            // relocations. Both rebases must then remain unauthenticated.
            assert_eq!(
                u64::from_le_bytes(slots[..8].try_into().unwrap()),
                (1 << 51) | a
            );
            assert_eq!(u64::from_le_bytes(slots[8..].try_into().unwrap()), a);
        } else {
            // Authenticated rebases share a target but keep the address
            // diversity flag and discriminator of their own storage slot.
            let first = u64::from_le_bytes(slots[..8].try_into().unwrap());
            let second = u64::from_le_bytes(slots[8..].try_into().unwrap());
            assert_eq!(first, (1 << 63) | (1 << 51) | (1 << 48) | (42 << 32) | a);
            assert_eq!(second, (1 << 63) | (7 << 32) | a);
        }
    }
}
