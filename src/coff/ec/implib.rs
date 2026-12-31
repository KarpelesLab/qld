//! The import library of an ARM64EC image (`--out-implib`).
//!
//! It is what `llvm-lib -machine:arm64ec` writes, which `link.exe`, lld and
//! qld read, rather than the long form [`crate::coff::implib`] writes for
//! the other machines: no object can define both the x86-64 and the ARM64EC
//! name of an import, but a *short import object* stands for both. The
//! members are
//!
//! - three ARM64 objects with the import descriptor, the null descriptor
//!   and the null thunks;
//! - one short import object per export. A function's symbol is its ARM64EC
//!   name `#f`, and the name in the DLL, `f`, follows the DLL's
//!   (`IMPORT_OBJECT_NAME_EXPORTAS`).
//!
//! The ordinary indexes (the two `/` members) name only the symbols of the
//! three objects; `/<ECSYMBOLS>/` names those and what the imports define:
//! `#f`, `f`, `__imp_f` and `__imp_aux_f` for a function, `__imp_v` for a
//! variable.
//!
//! The library of an ARM64X image also has a short import object for ARM64
//! for each export of the native half. The ordinary indexes name what those
//! define, `f` and `__imp_f`.

#![deny(clippy::arithmetic_side_effects)]

use std::path::Path;

use crate::coff::edata::{Export, Exports};
use crate::coff::implib::{Section, Symbol, external, idata, object, push_member};
use crate::coff::read::consts::{
    IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARM64EC, IMAGE_SCN_ALIGN_2BYTES,
    IMAGE_SCN_ALIGN_8BYTES, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE, IMAGE_SYM_CLASS_SECTION, IMAGE_SYM_CLASS_STATIC,
    arm64::IMAGE_REL_ARM64_ADDR32NB,
};
use crate::error::{Error, Result};

use super::mangle;

/// `IMPORT_OBJECT_NAME`: the name in the DLL is the symbol's.
const NAME: u16 = 1;
/// `IMPORT_OBJECT_NAME_EXPORTAS`: a string of its own.
const NAME_EXPORTAS: u16 = 4;

/// An archive member and the names the indexes give it.
struct Member {
    data: Vec<u8>,
    defines: Vec<Vec<u8>>,
    /// Whether only the ordinary indexes name it.
    native: bool,
}

/// Builds the import library for `exports`, and for the exports of the
/// native half of an ARM64X image.
///
/// # Errors
///
/// Returns [`Error::Limit`] if there are more members than the archive's
/// 16-bit indexes can name, or the library is too large, and
/// [`Error::Option`] for a function whose name has no ARM64EC form.
pub fn build(exports: &Exports, native: Option<&Exports>) -> Result<Vec<u8>> {
    let dll = exports.dll_name.as_slice();
    let mut members = Vec::from(descriptors(dll)?);
    for export in native.iter().flat_map(|native| &native.entries) {
        if !export.private {
            members.push(native_import(dll, export)?);
        }
    }
    let natives = members.len();
    for export in exports.entries.iter().filter(|export| !export.private) {
        members.push(import(dll, export)?);
    }
    archive(dll, &members, natives)
}

/// The three objects that make the import directory entry.
fn descriptors(dll: &[u8]) -> Result<[Member; 3]> {
    let library = Path::new(std::str::from_utf8(dll).unwrap_or_default())
        .file_stem()
        .map_or(dll, |stem| stem.as_encoded_bytes());
    let descriptor = [b"__IMPORT_DESCRIPTOR_", library].concat();
    let null_descriptor = b"__NULL_IMPORT_DESCRIPTOR".to_vec();
    let null_thunk = [b"\x7f", library, b"_NULL_THUNK_DATA"].concat();
    let class = |name: &[u8], section, storage_class| Symbol {
        name: name.to_vec(),
        value: 0,
        section,
        storage_class,
    };
    let make = |sections: &[Section], symbols: &[Symbol], name: &[u8]| -> Result<Member> {
        Ok(Member {
            data: object(IMAGE_FILE_MACHINE_ARM64, sections, symbols)?,
            defines: vec![name.to_vec()],
            native: false,
        })
    };

    let mut name = dll.to_vec();
    name.push(0);
    let relocs = [(12, 2), (0, 3), (16, 4)].map(|(at, id)| (at, id, IMAGE_REL_ARM64_ADDR32NB));
    let head = [
        idata(b".idata$2", vec![0; 20], relocs.to_vec()),
        Section {
            characteristics: IMAGE_SCN_ALIGN_2BYTES | DATA,
            ..idata(b".idata$6", name, Vec::new())
        },
    ];
    let head_symbols = [
        external(&descriptor, 1),
        class(b".idata$2", 1, IMAGE_SYM_CLASS_SECTION),
        class(b".idata$6", 2, IMAGE_SYM_CLASS_STATIC),
        class(b".idata$4", 0, IMAGE_SYM_CLASS_SECTION),
        class(b".idata$5", 0, IMAGE_SYM_CLASS_SECTION),
        external(&null_descriptor, 0),
        external(&null_thunk, 0),
    ];
    let end = [idata(b".idata$3", vec![0; 20], Vec::new())];
    let thunks = [b".idata$5", b".idata$4"].map(|name| Section {
        characteristics: IMAGE_SCN_ALIGN_8BYTES | DATA,
        ..idata(name, vec![0; 8], Vec::new())
    });
    Ok([
        make(&head, &head_symbols, &descriptor)?,
        make(&end, &[external(&null_descriptor, 1)], &null_descriptor)?,
        make(&thunks, &[external(&null_thunk, 1)], &null_thunk)?,
    ])
}

const DATA: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

/// The short import object of one export.
fn import(dll: &[u8], export: &Export) -> Result<Member> {
    let name = export.name.as_slice();
    let mangled = mangle::mangle(name).filter(|_| !export.data);
    if mangled.is_none() && !export.data && !export.noname && !export.renamed {
        return Err(Error::Option(format!(
            "invalid ARM64EC function name '{}' in the import library",
            String::from_utf8_lossy(name)
        )));
    }
    let name_type = match (&mangled, export.noname) {
        (_, true) => 0,
        (Some(_), false) => NAME_EXPORTAS,
        (None, false) => NAME,
    };
    let mut strings = Vec::new();
    for string in [mangled.as_deref().unwrap_or(name), dll] {
        strings.extend_from_slice(string);
        strings.push(0);
    }
    if name_type == NAME_EXPORTAS {
        strings.extend_from_slice(name);
        strings.push(0);
    }
    let data = short_import(IMAGE_FILE_MACHINE_ARM64EC, export, name_type, &strings)?;

    // The readers drop the `#` of a variable's name too.
    let name = mangle::plain(name);
    let name = name.as_slice();
    let mut defines = vec![[b"__imp_", name].concat()];
    if !export.data {
        defines.push([b"__imp_aux_", name].concat());
        defines.push(name.to_vec());
        defines.extend(mangled);
    }
    Ok(Member {
        data,
        defines,
        native: false,
    })
}

/// The short import object of one export of the native half.
fn native_import(dll: &[u8], export: &Export) -> Result<Member> {
    let name = export.name.as_slice();
    let strings = [name, b"\0", dll, b"\0"].concat();
    let name_type = if export.noname { 0 } else { NAME };
    let mut defines = vec![[b"__imp_", name].concat()];
    if !export.data {
        defines.push(name.to_vec());
    }
    Ok(Member {
        data: short_import(IMAGE_FILE_MACHINE_ARM64, export, name_type, &strings)?,
        defines,
        native: true,
    })
}

/// A short import object: the header and the strings.
fn short_import(machine: u16, export: &Export, name_type: u16, strings: &[u8]) -> Result<Vec<u8>> {
    let mut data = Vec::with_capacity(strings.len().saturating_add(20));
    let size = u32::try_from(strings.len())
        .map_err(|_| Error::Limit("import library member too large".into()))?;
    data.extend_from_slice(&0u16.to_le_bytes()); // Sig1
    data.extend_from_slice(&0xffffu16.to_le_bytes()); // Sig2
    data.extend_from_slice(&0u16.to_le_bytes()); // Version
    data.extend_from_slice(&machine.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    data.extend_from_slice(&size.to_le_bytes());
    let ordinal = if export.noname { export.ordinal } else { 0 };
    data.extend_from_slice(&ordinal.to_le_bytes());
    data.extend_from_slice(&(name_type << 2 | u16::from(export.data)).to_le_bytes());
    data.extend_from_slice(strings);
    Ok(data)
}

/// The archive: the first `natives` members are ARM64 ones, which the
/// ordinary indexes name.
fn archive(dll: &[u8], members: &[Member], natives: usize) -> Result<Vec<u8>> {
    let too_large = || Error::Limit("import library too large".into());
    if members.len() > 0xfffe {
        return Err(Error::Limit(
            "too many exports for an ARM64EC import library".into(),
        ));
    }
    let symbols = |ec: bool| -> Vec<(Vec<u8>, u16)> {
        let mut symbols: Vec<(Vec<u8>, u16)> = (1u16..)
            .zip(members)
            .enumerate()
            .filter(|&(at, (_, member))| if ec { !member.native } else { at < natives })
            .map(|(_, member)| member)
            .flat_map(|(index, member)| {
                member.defines.iter().map(move |name| (name.clone(), index))
            })
            .collect();
        symbols.sort();
        symbols
    };
    let native = symbols(false);
    let ec = symbols(true);

    // The names of the members: the DLL's, in the `//` member if long.
    let (member_name, long_names) = if dll.len() <= 15 && !dll.contains(&b'/') {
        (format!("{}/", String::from_utf8_lossy(dll)), Vec::new())
    } else {
        ("/0".to_owned(), [dll, b"\0"].concat())
    };

    // The sizes of the indexes do not depend on the offsets in them.
    let mut offsets = vec![0u32; members.len()];
    let mut out = Vec::new();
    for _ in 0..2 {
        out.clear();
        out.extend_from_slice(b"!<arch>\n");
        push_special(&mut out, "/", first_index(&native, &offsets)?);
        push_special(&mut out, "/", second_index(&native, &offsets)?);
        push_special(&mut out, "/<ECSYMBOLS>/", ec_index(&ec)?);
        if !long_names.is_empty() {
            push_special(&mut out, "//", long_names.clone());
        }
        for (member, offset) in members.iter().zip(&mut offsets) {
            *offset = u32::try_from(out.len()).map_err(|_| too_large())?;
            push_member(&mut out, &member_name, "644", &member.data);
        }
    }
    Ok(out)
}

/// Adds an index, padded with a NUL that counts as part of it.
fn push_special(out: &mut Vec<u8>, name: &str, mut data: Vec<u8>) {
    if !data.len().is_multiple_of(2) {
        data.push(0);
    }
    push_member(out, name, "0", &data);
}

fn count(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|_| Error::Limit("too many import library symbols".into()))
}

fn push_names(out: &mut Vec<u8>, symbols: &[(Vec<u8>, u16)]) {
    for (name, _) in symbols {
        out.extend_from_slice(name);
        out.push(0);
    }
}

/// The first linker member: big-endian offsets, one per symbol.
fn first_index(symbols: &[(Vec<u8>, u16)], offsets: &[u32]) -> Result<Vec<u8>> {
    let mut out = count(symbols.len())?.to_be_bytes().to_vec();
    for &(_, member) in symbols {
        let offset = usize::from(member)
            .checked_sub(1)
            .and_then(|at| offsets.get(at));
        out.extend_from_slice(&offset.copied().unwrap_or(0).to_be_bytes());
    }
    push_names(&mut out, symbols);
    Ok(out)
}

/// The second one: the offsets of all members, and an index into them for
/// each symbol.
fn second_index(symbols: &[(Vec<u8>, u16)], offsets: &[u32]) -> Result<Vec<u8>> {
    let mut out = count(offsets.len())?.to_le_bytes().to_vec();
    for offset in offsets {
        out.extend_from_slice(&offset.to_le_bytes());
    }
    out.extend_from_slice(&ec_index(symbols)?);
    Ok(out)
}

/// `/<ECSYMBOLS>/`: an index into the second member's offsets for each
/// symbol.
fn ec_index(symbols: &[(Vec<u8>, u16)]) -> Result<Vec<u8>> {
    let mut out = count(symbols.len())?.to_le_bytes().to_vec();
    for (_, member) in symbols {
        out.extend_from_slice(&member.to_le_bytes());
    }
    push_names(&mut out, symbols);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exports() -> Exports {
        let export = |name: &[u8], data, noname| Export {
            name: name.to_vec(),
            given: name.to_vec(),
            renamed: false,
            symbol: Some(name.to_vec()),
            forwarder: None,
            ordinal: 5,
            noname,
            data,
            private: false,
        };
        Exports {
            entries: vec![
                export(b"func", false, false),
                export(b"func2", true, false),
                export(b"?cxx@@YAHXZ", false, false),
                export(b"ord", false, true),
            ],
            dll_name: b"test.dll".to_vec(),
            ordinal_base: 1,
            native: false,
        }
    }

    /// `lld-link` 20 refuses and accepts the same ones.
    #[test]
    fn functions_need_an_arm64ec_name() {
        let accepts = |name: &[u8], renamed, data, noname| {
            let mut exports = exports();
            exports.entries.truncate(1);
            let export = &mut exports.entries[0];
            export.name = name.to_vec();
            (export.renamed, export.data, export.noname) = (renamed, data, noname);
            match build(&exports, None) {
                Ok(_) => true,
                Err(error) => {
                    let text = error.to_string();
                    assert!(
                        text.contains("invalid ARM64EC function name '?func'"),
                        "{text}"
                    );
                    false
                }
            }
        };
        assert!(!accepts(b"?func", false, false, false));
        assert!(accepts(b"?func", true, false, false));
        assert!(accepts(b"?func", false, true, false));
        assert!(accepts(b"?func", false, false, true));
        assert!(accepts(b"func", false, false, false));
        assert!(accepts(b"?gunc@@YAXXZ", false, false, false));
    }

    /// The names, members and import objects `llvm-lib` 22 writes for the
    /// same exports.
    #[test]
    fn matches_llvm_lib() {
        let library = build(&exports(), None).unwrap();
        let source = crate::coff::read::Source {
            path: Path::new("test.lib"),
            member: None,
        };
        let symbols = crate::coff::read::ecsymbols::ec_symbols(&library, source)
            .unwrap()
            .expect("an ARM64EC index");
        let mut members: Vec<u64> = symbols.iter().map(|&(_, at)| at).collect();
        members.sort_unstable();
        members.dedup();
        let found: Vec<(&[u8], usize)> = symbols
            .iter()
            .map(|(name, at)| (*name, members.binary_search(at).unwrap() + 1))
            .collect();
        let expected: [(&[u8], usize); 16] = [
            (b"#func", 4),
            (b"#ord", 7),
            (b"?cxx@@$$hYAHXZ", 6),
            (b"?cxx@@YAHXZ", 6),
            (b"__IMPORT_DESCRIPTOR_test", 1),
            (b"__NULL_IMPORT_DESCRIPTOR", 2),
            (b"__imp_?cxx@@YAHXZ", 6),
            (b"__imp_aux_?cxx@@YAHXZ", 6),
            (b"__imp_aux_func", 4),
            (b"__imp_aux_ord", 7),
            (b"__imp_func", 4),
            (b"__imp_func2", 5),
            (b"__imp_ord", 7),
            (b"func", 4),
            (b"ord", 7),
            (b"\x7ftest_NULL_THUNK_DATA", 3),
        ];
        assert_eq!(found, expected);

        let import = |at: usize| {
            let start = usize::try_from(members[at]).unwrap();
            let size = std::str::from_utf8(&library[start + 48..start + 58]).unwrap();
            let size: usize = size.trim().parse().unwrap();
            &library[start + 60..start + 60 + size]
        };
        assert_eq!(
            import(3),
            b"\0\0\xff\xff\0\0A\xa6\0\0\0\0\x14\0\0\0\0\0\x10\0#func\0test.dll\0func\0"
        );
        assert_eq!(
            import(4),
            b"\0\0\xff\xff\0\0A\xa6\0\0\0\0\x0f\0\0\0\0\0\x05\0func2\0test.dll\0"
        );
        assert_eq!(
            import(6),
            b"\0\0\xff\xff\0\0A\xa6\0\0\0\0\x0e\0\0\0\x05\0\0\0#ord\0test.dll\0"
        );
    }

    #[test]
    fn long_names_have_a_member() {
        let mut exports = exports();
        exports.dll_name = b"a-rather-long-name.dll".to_vec();
        let library = build(&exports, None).unwrap();
        let archive = crate::input::archive::Archive::parse(Path::new("x.lib"), &library).unwrap();
        for member in archive.members() {
            assert_eq!(member.unwrap().display_name(), "a-rather-long-name.dll");
        }
    }
}
