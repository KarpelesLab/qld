//! GNU `-R` / `--just-symbols`. Before target selection, replace each
//! symbol file by an object with its global definitions and no content.
//! This keeps normal resolution, archive selection, visibility, versioning
//! and diagnostics without retaining any of the source's relocations.

#![deny(clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};

use crate::args::{InputFormat, InputKind, LinkOptions};
use crate::error::{Error, Result};
use crate::ids::FileId;
use crate::input::{FileSystem, FileTable, Source as InputSource};
use crate::symbols::{DefinitionKind, Resolution, SymbolTable};

use super::read::consts::{ET_DYN, ET_EXEC, ET_REL, SHN_ABS, SHT_STRTAB, SHT_SYMTAB, STB_LOCAL};
use super::read::{
    ElfFile, ElfFormat, ElfKind, FileHeader, ObjectFile, RawRecord, RawSymbol, SectionHeader,
    SectionIndex, Source,
};

/// GNU ld treats a directory or a path that does not exist at link time
/// as an rpath. Classify through the link's provider and input mappings.
pub(super) fn prepare(options: &LinkOptions) -> Result<(LinkOptions, Vec<PathBuf>)> {
    let mut out = options.clone();
    let table = FileTable::for_link(options);
    let mut files = Vec::new();
    let mut positions = options.rpaths_before_symbols.iter();
    let mut inserted = 0usize;
    for mut spec in std::mem::take(&mut out.inputs) {
        if let InputKind::JustSymbols(path) = &spec.kind {
            let before = positions.next().copied().unwrap_or(options.rpaths.len());
            if !table.is_file(path) {
                let at = before.saturating_add(inserted).min(out.rpaths.len());
                out.rpaths.insert(at, path.clone());
                inserted = inserted.saturating_add(1);
                continue;
            }
            let id = table.load(&InputSource::Path(path.clone()))?;
            let file = table
                .get(id)
                .ok_or_else(|| Error::Internal("missing -R input".into()))?;
            let data = file.data();
            let kind = ElfKind::identify(data).ok_or_else(|| {
                Error::Option(format!(
                    "{}: --just-symbols requires an ELF object or executable",
                    path.display()
                ))
            })?;
            let mut imported_sections = Vec::new();
            let object = super::read::format::with_format!(kind, |F| {
                convert::<F>(data, path, &mut imported_sections)?
            });
            files.push(path.clone());
            spec.kind = InputKind::Bytes {
                name: path.clone(),
                data: object.into(),
            };
            spec.attrs.format = InputFormat::Auto;
            spec.attrs.imported_sections = Some(imported_sections.into());
        }
        out.inputs.push(spec);
    }
    Ok((out, files))
}

fn too_large() -> Error {
    Error::Limit("--just-symbols input exceeds ELF address space".into())
}

/// The new symbol table shares the original string offsets. Its sole
/// local is STN_UNDEF. Neither undefined references nor local symbols
/// from the source participate in the link.
fn convert<F: ElfFormat>(
    data: &[u8],
    path: &Path,
    imported_sections: &mut Vec<bool>,
) -> Result<Vec<u8>> {
    let source = Source::new(path);
    let elf = ElfFile::<F>::parse(data, source)?;
    let header = *elf.header();
    match header.e_type {
        ET_EXEC | ET_REL => {}
        ET_DYN => {
            return Err(Error::Option(format!(
                "{}: --just-symbols may not be used on DSO",
                path.display()
            )));
        }
        _ => return Err(source.malformed(16, "ELF file type for --just-symbols")),
    }
    let object = ObjectFile::with_symbols(elf)?;
    let symbols = object.symbols();
    let ehsize = F::Ehdr::SIZE;
    let mut out = vec![0; ehsize];
    out.extend_from_slice(F::encode_sym(&RawSymbol::default()).as_bytes());
    for (index, mut raw) in symbols.iter_raw().enumerate().skip(symbols.first_global()) {
        if raw.binding() == STB_LOCAL || symbols.name(index, &raw)?.is_empty() {
            continue;
        }
        let original = symbols.section(index, &raw)?;
        match original {
            SectionIndex::Undefined => continue,
            SectionIndex::Section(section) => {
                let sh = elf.section_header(section)?;
                // Executables already use virtual addresses. In ET_REL
                // the value is relative even under a script with a VMA.
                if header.e_type == ET_REL {
                    raw.st_value = sh
                        .sh_addr
                        .checked_add(raw.st_value)
                        .filter(|&n| !F::KIND.is_32() || u32::try_from(n).is_ok())
                        .ok_or_else(too_large)?;
                }
                raw.st_shndx = SHN_ABS;
            }
            SectionIndex::Common | SectionIndex::Absolute => {}
            SectionIndex::Reserved(_) => continue,
        }
        imported_sections.push(matches!(original, SectionIndex::Section(_)));
        out.extend_from_slice(F::encode_sym(&raw).as_bytes());
    }

    let strings = symbols.strtab().data();
    let sym_size = out.len().checked_sub(ehsize).ok_or_else(too_large)?;
    let str_start = out.len();
    out.extend_from_slice(strings);
    let names = b"\0.symtab\0.strtab\0.shstrtab\0";
    let names_start = out.len();
    out.extend_from_slice(names);
    while !out.len().is_multiple_of(F::WORD_SIZE) {
        out.push(0);
    }
    let shoff = out.len();
    let sections = [
        SectionHeader::default(),
        SectionHeader {
            sh_name: 1,
            sh_type: SHT_SYMTAB,
            sh_offset: ehsize as u64,
            sh_size: sym_size as u64,
            sh_link: 2,
            sh_info: 1,
            sh_addralign: F::WORD_SIZE as u64,
            sh_entsize: F::Sym::SIZE as u64,
            ..SectionHeader::default()
        },
        SectionHeader {
            sh_name: 9,
            sh_type: SHT_STRTAB,
            sh_offset: str_start as u64,
            sh_size: strings.len() as u64,
            sh_addralign: 1,
            ..SectionHeader::default()
        },
        SectionHeader {
            sh_name: 17,
            sh_type: SHT_STRTAB,
            sh_offset: names_start as u64,
            sh_size: names.len() as u64,
            sh_addralign: 1,
            ..SectionHeader::default()
        },
    ];
    for sh in &sections {
        out.extend_from_slice(F::encode_shdr(sh).as_bytes());
    }
    if F::KIND.is_32() && u32::try_from(out.len()).is_err() {
        return Err(too_large());
    }
    let file = FileHeader {
        ident_version: 1,
        e_type: ET_REL,
        e_machine: header.e_machine,
        e_version: 1,
        e_flags: header.e_flags,
        e_shoff: shoff as u64,
        e_shnum: 4,
        e_shstrndx: 3,
        ..FileHeader::default()
    };
    out.get_mut(..ehsize)
        .ok_or_else(too_large)?
        .copy_from_slice(F::encode_ehdr(&file).as_bytes());
    Ok(out)
}

/// Common declarations participate in resolution with their original
/// size and alignment. A winning `-R` common has no storage to allocate:
/// regular references to its SHN_COMMON record resolve to absolute zero
/// (see `refs::local_def`). A partial link leaves the declaration common.
pub(super) fn finalize_commons<F: ElfFormat>(
    files: &[super::inputs::ElfInput<'_, F>],
    symbols: &SymbolTable<'_>,
    resolution: &Resolution<'_>,
) {
    for (index, input) in files.iter().enumerate() {
        if input.imported_sections.is_none() || !input.object.as_ref().is_some_and(|o| o.has_common)
        {
            continue;
        }
        let file = FileId::new(index);
        for &id in resolution.symbol_ids(file) {
            let mut def = symbols.definition(id);
            if def.kind == DefinitionKind::Common && def.file == file {
                def.kind = DefinitionKind::Regular;
                def.aux = 0;
                symbols.replace_definition(id, &def);
            }
        }
    }
}
