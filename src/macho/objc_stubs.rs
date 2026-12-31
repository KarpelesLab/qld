//! Objective-C selector stubs (`_objc_msgSend$<selector>`).
//!
//! Apple clang (for macOS 13 and later) calls `_objc_msgSend$foo` instead of
//! loading the `foo` selector and calling `_objc_msgSend`, leaving the
//! linker to define those symbols, as ld64 and lld do. qld generates them
//! as an ordinary relocatable object, so the rest of the link (layout,
//! relocations, dead stripping, fixups) treats them like any input:
//!
//! - `__TEXT,__objc_stubs`: one stub per selector, which loads the selector
//!   reference and jumps to `_objc_msgSend` through `__got`. On arm64,
//!   `adrp x1; ldr x1; adrp x16; ldr x16; br x16` and three `brk #1` (32
//!   bytes); on x86_64, `movq sel(%rip), %rsi; jmp *_objc_msgSend@GOT(%rip)`
//!   (13 bytes). These are ld64's "fast" stubs, aligned as lld aligns them.
//!   arm64_32 loads `w1` and `w16`.
//! - `__DATA,__objc_selrefs`: one selector reference per stub, which the
//!   Objective-C runtime uniques at load time.
//! - `__TEXT,__objc_methname`: the selector names.
//!
//! The stubs are private externs, so they are neither exported nor clash
//! with another image's.
//!
//! The same object carries the selector references that relative method
//! lists need and no input provides ([`super::objc::missing_selrefs`]).

#![deny(clippy::arithmetic_side_effects)]

use crate::macho::read::Arch;
use crate::macho::read::consts::{
    ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21,
    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_UNSIGNED, CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, LC_SEGMENT,
    LC_SEGMENT_64, LC_SYMTAB, MH_MAGIC, MH_MAGIC_64, MH_OBJECT, MH_SUBSECTIONS_VIA_SYMBOLS, N_EXT,
    N_PEXT, N_SECT, N_UNDF, S_ATTR_NO_DEAD_STRIP, S_ATTR_PURE_INSTRUCTIONS,
    S_ATTR_SOME_INSTRUCTIONS, S_CSTRING_LITERALS, S_LITERAL_POINTERS, X86_64_RELOC_GOT,
    X86_64_RELOC_SIGNED, X86_64_RELOC_UNSIGNED,
};

use super::buf::{pad_to, push_name16, push_word, push16, push32, to_u64};

/// The prefix of the symbols a selector stub defines.
pub const PREFIX: &[u8] = b"_objc_msgSend$";

/// A `section_64` (or `section`) header of the generated object.
struct SectionHeader {
    sectname: &'static [u8],
    segname: &'static [u8],
    addr: u64,
    size: u64,
    offset: u32,
    align: u32,
    reloff: u32,
    nreloc: u32,
    flags: u32,
}

fn relocation(
    out: &mut Vec<u8>,
    address: u32,
    symbol: u32,
    pcrel: bool,
    extern_: bool,
    r_type: u8,
) {
    push32(out, address);
    let word = (symbol & 0x00ff_ffff)
        | (u32::from(pcrel) << 24)
        | (2 << 25)
        | (u32::from(extern_) << 27)
        | (u32::from(r_type) << 28);
    push32(out, word);
}

/// A relocation of a pointer to a section.
fn pointer_relocation(out: &mut Vec<u8>, address: u32, section: u32, r_type: u8, is64: bool) {
    push32(out, address);
    let word =
        (section & 0x00ff_ffff) | (if is64 { 3 } else { 2 } << 25) | (u32::from(r_type) << 28);
    push32(out, word);
}

/// Builds the object defining the stubs of `stubs` (names without the
/// prefix, sorted and unique) for `arch`, with a selector reference for
/// each, and the selector references of `selrefs` (names without stubs).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn object(arch: Arch, stubs: &[Vec<u8>], selrefs: &[Vec<u8>]) -> Vec<u8> {
    let arm64 = matches!(arch.cpu_type, CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32);
    let is64 = arch.is_64bit();
    let word = if is64 { 8u64 } else { 4 };
    // `ldr Xt, [Xn, #0]` or `ldr Wt, [Xn, #0]`.
    let ldr = if is64 { 0xf940_0000u32 } else { 0xb940_0000 };
    let selectors: Vec<&Vec<u8>> = stubs.iter().chain(selrefs).collect();
    let count = u32::try_from(stubs.len()).unwrap_or(0);
    let refs = u32::try_from(selectors.len()).unwrap_or(0);
    // Section ordinals: `__objc_stubs` only when there are stubs.
    let with_stubs = count > 0;
    let selrefs_ordinal: u8 = if with_stubs { 2 } else { 1 };
    let names_ordinal = selrefs_ordinal.saturating_add(1);
    let nsects = u32::from(names_ordinal);
    let stub_size: u32 = if arm64 { 32 } else { 13 };

    // Section contents, at object addresses: stubs at 0, then selector
    // references, then names.
    let stubs_size = count.saturating_mul(stub_size);
    let selrefs_addr = u64::from(stubs_size).next_multiple_of(word);
    let selrefs_size = u64::from(refs).saturating_mul(word);
    let names_addr = selrefs_addr.saturating_add(selrefs_size);
    let mut names = Vec::new();
    let mut name_offsets = Vec::new();
    for selector in &selectors {
        name_offsets.push(to_u64(names.len()));
        names.extend_from_slice(selector);
        names.push(0);
    }

    // Symbols: local selector references first (0..refs), then the stubs
    // (refs..refs+count), then _objc_msgSend when there are stubs.
    let mut strings = vec![0u8];
    let mut symtab = Vec::new();
    let add_string = |strings: &mut Vec<u8>, name: &[u8]| {
        let offset = u32::try_from(strings.len()).unwrap_or(0);
        strings.extend_from_slice(name);
        strings.push(0);
        offset
    };
    for (index, _) in selectors.iter().enumerate() {
        let name = format!("lSelectorRef{index}");
        let strx = add_string(&mut strings, name.as_bytes());
        push32(&mut symtab, strx);
        symtab.push(N_SECT);
        symtab.push(selrefs_ordinal);
        push16(&mut symtab, 0);
        push_word(
            &mut symtab,
            selrefs_addr.saturating_add(to_u64(index).saturating_mul(word)),
            is64,
        );
    }
    for (index, selector) in stubs.iter().enumerate() {
        let mut name = PREFIX.to_vec();
        name.extend_from_slice(selector);
        let strx = add_string(&mut strings, &name);
        push32(&mut symtab, strx);
        symtab.push(N_SECT | N_EXT | N_PEXT);
        symtab.push(1);
        push16(&mut symtab, 0);
        push_word(
            &mut symtab,
            to_u64(index).saturating_mul(u64::from(stub_size)),
            is64,
        );
    }
    let msgsend = refs.saturating_add(count);
    if count > 0 {
        let strx = add_string(&mut strings, b"_objc_msgSend");
        push32(&mut symtab, strx);
        symtab.push(N_UNDF | N_EXT);
        symtab.push(0);
        push16(&mut symtab, 0);
        push_word(&mut symtab, 0, is64);
    }
    pad_to(&mut strings, 8);

    let mut code = Vec::new();
    let mut code_relocs = Vec::new();
    for index in 0..count {
        let base = index.saturating_mul(stub_size);
        if arm64 {
            for insn in [
                0x9000_0001u32, // adrp x1, selref@PAGE
                ldr | 0x21,     // ldr x1, [x1, selref@PAGEOFF]
                0x9000_0010,    // adrp x16, _objc_msgSend@GOTPAGE
                ldr | 0x210,    // ldr x16, [x16, _objc_msgSend@GOTPAGEOFF]
                0xd61f_0200,    // br x16
                0xd420_0020,    // brk #1
                0xd420_0020,
                0xd420_0020,
            ] {
                push32(&mut code, insn);
            }
            relocation(
                &mut code_relocs,
                base,
                index,
                true,
                true,
                ARM64_RELOC_PAGE21,
            );
            relocation(
                &mut code_relocs,
                base.saturating_add(4),
                index,
                false,
                true,
                ARM64_RELOC_PAGEOFF12,
            );
            relocation(
                &mut code_relocs,
                base.saturating_add(8),
                msgsend,
                true,
                true,
                ARM64_RELOC_GOT_LOAD_PAGE21,
            );
            relocation(
                &mut code_relocs,
                base.saturating_add(12),
                msgsend,
                false,
                true,
                ARM64_RELOC_GOT_LOAD_PAGEOFF12,
            );
        } else {
            code.extend_from_slice(&[
                0x48, 0x8b, 0x35, 0, 0, 0, 0, // movq selref(%rip), %rsi
                0xff, 0x25, 0, 0, 0, 0, // jmp *_objc_msgSend@GOTPCREL(%rip)
            ]);
            relocation(
                &mut code_relocs,
                base.saturating_add(3),
                index,
                true,
                true,
                X86_64_RELOC_SIGNED,
            );
            relocation(
                &mut code_relocs,
                base.saturating_add(9),
                msgsend,
                true,
                true,
                X86_64_RELOC_GOT,
            );
        }
    }

    let mut selrefs = Vec::new();
    let mut selref_relocs = Vec::new();
    let unsigned = if arm64 {
        ARM64_RELOC_UNSIGNED
    } else {
        X86_64_RELOC_UNSIGNED
    };
    for (index, offset) in name_offsets.iter().enumerate() {
        push_word(&mut selrefs, names_addr.saturating_add(*offset), is64);
        // Section-relative, against the names section.
        pointer_relocation(
            &mut selref_relocs,
            u32::try_from(to_u64(index).saturating_mul(word)).unwrap_or(0),
            u32::from(names_ordinal),
            unsigned,
            is64,
        );
    }

    // Layout of the file: header, commands, contents, relocations, symbols.
    let (header_size, segment_base, section_size) = if is64 {
        (32u32, 72u32, 80)
    } else {
        (28, 56, 68)
    };
    let segment_size = segment_base.saturating_add(nsects.saturating_mul(section_size));
    let commands_size = segment_size.saturating_add(24);
    let contents = header_size.saturating_add(commands_size);
    let stubs_off = contents;
    let selrefs_off = stubs_off.saturating_add(u32::try_from(selrefs_addr).unwrap_or(0));
    let names_off = stubs_off.saturating_add(u32::try_from(names_addr).unwrap_or(0));
    let relocs_off = names_off
        .saturating_add(u32::try_from(names.len()).unwrap_or(0))
        .next_multiple_of(8);
    let code_relocs_off = relocs_off;
    let selref_relocs_off =
        code_relocs_off.saturating_add(u32::try_from(code_relocs.len()).unwrap_or(0));
    let symoff = selref_relocs_off.saturating_add(u32::try_from(selref_relocs.len()).unwrap_or(0));
    let stroff = symoff.saturating_add(u32::try_from(symtab.len()).unwrap_or(0));

    let mut out = Vec::new();
    push32(&mut out, if is64 { MH_MAGIC_64 } else { MH_MAGIC });
    push32(&mut out, arch.cpu_type);
    push32(&mut out, arch.cpu_subtype);
    push32(&mut out, MH_OBJECT);
    push32(&mut out, 2);
    push32(&mut out, commands_size);
    push32(&mut out, MH_SUBSECTIONS_VIA_SYMBOLS);
    if is64 {
        push32(&mut out, 0);
    }

    push32(&mut out, if is64 { LC_SEGMENT_64 } else { LC_SEGMENT });
    push32(&mut out, segment_size);
    push_name16(&mut out, b"");
    push_word(&mut out, 0, is64);
    let vmsize = names_addr.saturating_add(to_u64(names.len()));
    push_word(&mut out, vmsize, is64);
    push_word(&mut out, u64::from(contents), is64);
    push_word(&mut out, vmsize, is64);
    push32(&mut out, 7);
    push32(&mut out, 7);
    push32(&mut out, nsects);
    push32(&mut out, 0);
    let sections = [
        SectionHeader {
            sectname: b"__objc_stubs",
            segname: b"__TEXT",
            addr: 0,
            size: u64::from(stubs_size),
            offset: stubs_off,
            align: if arm64 { 5 } else { 0 },
            reloff: code_relocs_off,
            nreloc: u32::try_from(code_relocs.len() / 8).unwrap_or(0),
            flags: S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
        },
        SectionHeader {
            sectname: b"__objc_selrefs",
            segname: b"__DATA",
            addr: selrefs_addr,
            size: selrefs_size,
            offset: selrefs_off,
            align: if is64 { 3 } else { 2 },
            reloff: selref_relocs_off,
            nreloc: refs,
            flags: S_LITERAL_POINTERS | S_ATTR_NO_DEAD_STRIP,
        },
        SectionHeader {
            sectname: b"__objc_methname",
            segname: b"__TEXT",
            addr: names_addr,
            size: to_u64(names.len()),
            offset: names_off,
            align: 0,
            reloff: 0,
            nreloc: 0,
            flags: S_CSTRING_LITERALS,
        },
    ];
    for section in sections.into_iter().skip(usize::from(!with_stubs)) {
        push_name16(&mut out, section.sectname);
        push_name16(&mut out, section.segname);
        push_word(&mut out, section.addr, is64);
        push_word(&mut out, section.size, is64);
        push32(&mut out, section.offset);
        push32(&mut out, section.align);
        push32(&mut out, section.reloff);
        push32(&mut out, section.nreloc);
        push32(&mut out, section.flags);
        push32(&mut out, 0);
        push32(&mut out, 0);
        if is64 {
            push32(&mut out, 0);
        }
    }
    push32(&mut out, LC_SYMTAB);
    push32(&mut out, 24);
    push32(&mut out, symoff);
    push32(
        &mut out,
        refs.saturating_add(count)
            .saturating_add(u32::from(count > 0)),
    );
    push32(&mut out, stroff);
    push32(&mut out, u32::try_from(strings.len()).unwrap_or(0));

    let place = |out: &mut Vec<u8>, at: u32, bytes: &[u8]| {
        let at = usize::try_from(at).unwrap_or(usize::MAX);
        if out.len() < at {
            out.resize(at, 0);
        }
        out.extend_from_slice(bytes);
    };
    place(&mut out, stubs_off, &code);
    place(&mut out, selrefs_off, &selrefs);
    place(&mut out, names_off, &names);
    place(&mut out, code_relocs_off, &code_relocs);
    place(&mut out, selref_relocs_off, &selref_relocs);
    place(&mut out, symoff, &symtab);
    place(&mut out, stroff, &strings);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::read::{Atomization, ObjectFile, RelocationTarget, Source};
    use std::path::Path;

    #[test]
    fn parses_as_an_object() {
        for arch in [Arch::ARM64, Arch::ARM64_32, Arch::X86_64] {
            let is64 = arch.is_64bit();
            let bytes = object(
                arch,
                &[b"answer".to_vec(), b"initWithCount:".to_vec()],
                &[b"only:".to_vec()],
            );
            let object = ObjectFile::parse(&bytes, Source::new(Path::new("stubs.o"))).unwrap();
            assert_eq!(object.sections().len(), 3);
            let atoms = Atomization::new(&object).unwrap();
            assert_eq!(atoms.section_atoms(0).len(), 2);
            assert_eq!(atoms.section_atoms(1).len(), 3);
            assert_eq!(atoms.section_atoms(2).len(), 3);
            let names: Vec<Vec<u8>> = object
                .symbols()
                .iter()
                .map(|s| s.unwrap().name.to_vec())
                .collect();
            assert!(names.contains(&b"_objc_msgSend$initWithCount:".to_vec()));
            let selref = object.relocations(1).unwrap().get(1).unwrap();
            assert_eq!(selref.target, RelocationTarget::Section(3));
            let data = object.section_data(1).unwrap();
            assert_eq!(
                crate::macho::buf::get_word(data, if is64 { 8 } else { 4 }, is64).unwrap(),
                object.sections()[2].addr + 7
            );
            for (index, _) in object.sections().iter().enumerate() {
                for relocation in object.paired_relocations(index).unwrap() {
                    relocation.unwrap();
                }
            }
        }
    }

    #[test]
    fn selector_references_alone() {
        let bytes = object(Arch::ARM64, &[], &[b"load".to_vec(), b"value".to_vec()]);
        let object = ObjectFile::parse(&bytes, Source::new(Path::new("refs.o"))).unwrap();
        let names: Vec<&[u8]> = object.sections().iter().map(|s| s.sectname).collect();
        assert_eq!(names, [b"__objc_selrefs".as_slice(), b"__objc_methname"]);
        let selref = object.relocations(0).unwrap().get(1).unwrap();
        assert_eq!(selref.target, RelocationTarget::Section(2));
        assert_eq!(object.symbols().len(), 2);
        let atoms = Atomization::new(&object).unwrap();
        assert_eq!(atoms.section_atoms(0).len(), 2);
    }
}
