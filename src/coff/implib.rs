//! Writing an import library (`--out-implib`) and a module-definition file
//! (`--output-def`).
//!
//! qld writes the *long* form GNU `dlltool` produces, because that is what
//! MinGW's toolchain expects and what qld's own reader handles without a
//! special case: an `ar` archive of ordinary COFF objects whose `.idata$N`
//! sections build the import directory when they are linked.
//!
//! Three kinds of member, named so that they sort head &lt; symbols &lt; tail
//! (the grouped-section order in [`super::layout`] relies on it):
//!
//! - `<id>h.o`: the `IMAGE_IMPORT_DESCRIPTOR` in `.idata$2`, defining
//!   `_head_<id>` and referring to `__<id>_iname`;
//! - `<id>s<NNNNN>.o`, one per export: the lookup and address table entries
//!   (`.idata$4`, `.idata$5`, defining `__imp_<name>`), the hint/name in
//!   `.idata$6`, a back-reference to the head in `.idata$7`, and, for code,
//!   a `jmp *__imp_<name>` thunk in `.text` defining `<name>`. A data
//!   export imported by name also defines `__nm_<name>` at its hint/name
//!   entry, as GNU `ld` does; MinGW's auto-import names the DLL's data
//!   through it. The hint is the export's index in the DLL's name pointer
//!   table;
//! - `<id>t.o`: the null terminators of the two thunk tables and the DLL
//!   name in `.idata$7`, defining `__<id>_iname`.
//!
//! The library of an ARM64EC image has another form: [`super::ec::implib`].

#![deny(clippy::arithmetic_side_effects)]

use std::path::Path;

use crate::error::{Error, Result};
use crate::output::{FileMode, OutputFile, OutputOptions};

use super::edata::Exports;
use super::machine::Machine;
use super::options::PeOptions;
use super::read::consts::{
    IMAGE_SCN_ALIGN_4BYTES, IMAGE_SCN_ALIGN_8BYTES, IMAGE_SCN_ALIGN_16BYTES, IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC,
    amd64::{IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_AMD64_REL32},
    arm64::{
        IMAGE_REL_ARM64_ADDR32NB, IMAGE_REL_ARM64_ADDR64, IMAGE_REL_ARM64_BRANCH26,
        IMAGE_REL_ARM64_PAGEBASE_REL21, IMAGE_REL_ARM64_PAGEOFFSET_12A,
        IMAGE_REL_ARM64_PAGEOFFSET_12L,
    },
    i386::{IMAGE_REL_I386_DIR32, IMAGE_REL_I386_DIR32NB},
};

/// The relocation type of a 32-bit RVA (`ADDR32NB`) on `machine`.
pub(super) fn rva_reloc(machine: u16) -> u16 {
    match Machine::or_default(machine) {
        Machine::Amd64 => IMAGE_REL_AMD64_ADDR32NB,
        Machine::I386 => IMAGE_REL_I386_DIR32NB,
        Machine::Arm64 | Machine::Arm64Ec | Machine::Arm64X => IMAGE_REL_ARM64_ADDR32NB,
    }
}

/// The jump thunk through `__imp_<symbol>` (symbol 2 of an import member)
/// and its relocations, as `dlltool` and lld write them:
///
/// - x86-64: `jmp *__imp_<symbol>(%rip)`;
/// - i386: `jmp *__imp_<symbol>`, an absolute address;
/// - ARM64: `adrp x16, __imp_<symbol>; ldr x16, [x16, :lo12:]; br x16`.
pub(super) fn jump_thunk(machine: u16) -> (Vec<u8>, Vec<(u32, u32, u16)>) {
    match Machine::or_default(machine) {
        Machine::Amd64 => (
            vec![0xff, 0x25, 0, 0, 0, 0, 0x90, 0x90],
            vec![(2, 2, IMAGE_REL_AMD64_REL32)],
        ),
        Machine::I386 => (
            vec![0xff, 0x25, 0, 0, 0, 0, 0x90, 0x90],
            vec![(2, 2, IMAGE_REL_I386_DIR32)],
        ),
        Machine::Arm64 | Machine::Arm64Ec | Machine::Arm64X => {
            let mut code = Vec::with_capacity(12);
            for word in [0x9000_0010u32, 0xf940_0210, 0xd61f_0200] {
                code.extend_from_slice(&word.to_le_bytes());
            }
            (
                code,
                vec![
                    (0, 2, IMAGE_REL_ARM64_PAGEBASE_REL21),
                    (4, 2, IMAGE_REL_ARM64_PAGEOFFSET_12L),
                ],
            )
        }
    }
}

/// Writes the import library for `exports` to `path`, through the output
/// machinery the image itself uses: the file replaces an old one
/// atomically, a cancelled link leaves nothing behind, and
/// [`OutputOptions::capture`] receives the bytes instead of a file.
///
/// # Errors
///
/// Returns [`Error::Io`] if the file cannot be written,
/// [`Error::Limit`] if the library is too large for the `ar` format, and
/// [`Error::Cancelled`] if the link was cancelled.
pub fn write(
    path: &Path,
    exports: &Exports,
    native: Option<&Exports>,
    pe: &PeOptions,
    output: &OutputOptions,
) -> Result<()> {
    let bytes = build(path, exports, native, pe)?;
    write_side_output(path, &bytes, output)
}

/// Writes a side output of the link — an import library or a
/// module-definition file — as a regular, non-executable file.
///
/// # Errors
///
/// Errors writing it.
pub(crate) fn write_side_output(path: &Path, bytes: &[u8], output: &OutputOptions) -> Result<()> {
    let size =
        u64::try_from(bytes.len()).map_err(|_| Error::Limit("side output too large".into()))?;
    let mut file = OutputFile::create(
        path,
        size,
        &OutputOptions {
            mode: FileMode::Regular,
            ..output.clone()
        },
    )?;
    file.write_at(0, bytes)?;
    file.finish()?;
    Ok(())
}

/// Builds the import library's bytes. `native` has the exports of the
/// native half of an ARM64X image.
///
/// # Errors
///
/// Returns [`Error::Limit`] if a member does not fit the `ar` format.
pub fn build(
    path: &Path,
    exports: &Exports,
    native: Option<&Exports>,
    pe: &PeOptions,
) -> Result<Vec<u8>> {
    let machine = pe.machine;
    if Machine::or_default(machine).is_ec() {
        return super::ec::implib::build(exports, native);
    }
    let id = library_id(path);
    let head_symbol = [b"_head_".as_slice(), &id].concat();
    let iname_symbol = [b"__".as_slice(), &id, b"_iname"].concat();

    let mut members: Vec<Member> = Vec::new();
    members.push(Member {
        name: format!("{}h.o", String::from_utf8_lossy(&id)),
        data: head_member(machine, &head_symbol, &iname_symbol)?,
        defines: vec![head_symbol.clone()],
    });
    // An import's hint is the export's place in the DLL's name pointer
    // table, which holds the named exports in this (sorted) order.
    let mut named = 0u16;
    for (index, export) in exports.entries.iter().enumerate() {
        let hint = named;
        if !export.noname {
            named = named.saturating_add(1);
        }
        if export.private {
            continue;
        }
        // The import library knows the exported name only: GNU `ld` makes
        // the member's symbols from it, decorated for the machine.
        let import = Import {
            symbol: pe.names().decorate(&export.name),
            name: if export.noname {
                ImportName::Ordinal(export.ordinal)
            } else {
                ImportName::Name {
                    hint,
                    name: export.name.clone(),
                }
            },
            data: export.data,
            direct: false,
        };
        let mut defines = import.defines();
        defines.extend(import.name_symbol());
        let compat = pe
            .compat_implib
            .then(|| [b"___imp_", export.name.as_slice()].concat());
        defines.extend(compat.clone());
        members.push(Member {
            name: format!("{}s{index:05}.o", String::from_utf8_lossy(&id)),
            data: member(machine, &import, &head_symbol, true, compat.as_deref())?,
            defines,
        });
    }
    members.push(Member {
        name: format!("{}t.o", String::from_utf8_lossy(&id)),
        data: tail_member(machine, &iname_symbol, &exports.dll_name)?,
        defines: vec![iname_symbol],
    });
    archive(&members)
}

/// The identifier `dlltool` derives from the library's file name: every byte
/// that is not alphanumeric becomes `_`.
#[must_use]
pub fn library_id(path: &Path) -> Vec<u8> {
    let name = path
        .file_name()
        .map_or_else(Vec::new, |name| name.as_encoded_bytes().to_vec());
    name.iter()
        .map(|&byte| {
            if byte.is_ascii_alphanumeric() {
                byte
            } else {
                b'_'
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// A minimal COFF object writer
// ---------------------------------------------------------------------------

/// A section of an object under construction.
pub(super) struct Section {
    pub(super) name: &'static [u8],
    pub(super) characteristics: u32,
    pub(super) data: Vec<u8>,
    pub(super) relocs: Vec<(u32, u32, u16)>,
}

/// A symbol of an object under construction.
pub(super) struct Symbol {
    pub(super) name: Vec<u8>,
    pub(super) value: u32,
    pub(super) section: i32,
    pub(super) storage_class: u8,
}

/// Assembles a COFF object from sections and symbols.
pub(super) fn object(machine: u16, sections: &[Section], symbols: &[Symbol]) -> Result<Vec<u8>> {
    let count = u16::try_from(sections.len())
        .map_err(|_| Error::Limit("too many sections in an import library member".into()))?;
    let header_size = 20usize.saturating_add(sections.len().saturating_mul(40));
    // Lay the contents and relocations out after the headers.
    let mut offset = header_size;
    let mut data_offset = Vec::with_capacity(sections.len());
    let mut reloc_offset = Vec::with_capacity(sections.len());
    for section in sections {
        data_offset.push(if section.data.is_empty() { 0 } else { offset });
        offset = offset.saturating_add(section.data.len());
    }
    for section in sections {
        reloc_offset.push(if section.relocs.is_empty() { 0 } else { offset });
        offset = offset.saturating_add(section.relocs.len().saturating_mul(10));
    }
    let symbol_offset = offset;

    let mut out = Vec::with_capacity(offset.saturating_add(symbols.len().saturating_mul(18)));
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    out.extend_from_slice(
        &u32::try_from(symbol_offset)
            .map_err(|_| Error::Limit("import library member too large".into()))?
            .to_le_bytes(),
    );
    out.extend_from_slice(
        &u32::try_from(symbols.len())
            .map_err(|_| Error::Limit("too many symbols".into()))?
            .to_le_bytes(),
    );
    out.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    out.extend_from_slice(&0u16.to_le_bytes()); // Characteristics

    for (index, section) in sections.iter().enumerate() {
        let mut name = [0u8; 8];
        let len = section.name.len().min(8);
        if let (Some(slot), Some(source)) = (name.get_mut(..len), section.name.get(..len)) {
            slot.copy_from_slice(source);
        }
        out.extend_from_slice(&name);
        out.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
        out.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
        out.extend_from_slice(&u32::try_from(section.data.len()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(data_offset.get(index).copied().unwrap_or(0))
                .unwrap_or(0)
                .to_le_bytes(),
        );
        out.extend_from_slice(
            &u32::try_from(reloc_offset.get(index).copied().unwrap_or(0))
                .unwrap_or(0)
                .to_le_bytes(),
        );
        out.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
        out.extend_from_slice(
            &u16::try_from(section.relocs.len())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        out.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
        out.extend_from_slice(&section.characteristics.to_le_bytes());
    }
    for section in sections {
        out.extend_from_slice(&section.data);
    }
    for section in sections {
        for &(address, symbol, r_type) in &section.relocs {
            out.extend_from_slice(&address.to_le_bytes());
            out.extend_from_slice(&symbol.to_le_bytes());
            out.extend_from_slice(&r_type.to_le_bytes());
        }
    }

    // Symbols, with the string table for names longer than eight bytes.
    let mut strings: Vec<u8> = vec![0, 0, 0, 0];
    for symbol in symbols {
        if symbol.name.len() <= 8 {
            let mut name = [0u8; 8];
            if let Some(slot) = name.get_mut(..symbol.name.len()) {
                slot.copy_from_slice(&symbol.name);
            }
            out.extend_from_slice(&name);
        } else {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(
                &u32::try_from(strings.len())
                    .map_err(|_| Error::Limit("string table too large".into()))?
                    .to_le_bytes(),
            );
            strings.extend_from_slice(&symbol.name);
            strings.push(0);
        }
        out.extend_from_slice(&symbol.value.to_le_bytes());
        out.extend_from_slice(&i16::try_from(symbol.section).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // Type
        out.push(symbol.storage_class);
        out.push(0); // NumberOfAuxSymbols
    }
    let size =
        u32::try_from(strings.len()).map_err(|_| Error::Limit("string table too large".into()))?;
    if let Some(slot) = strings.first_chunk_mut::<4>() {
        *slot = size.to_le_bytes();
    }
    out.extend_from_slice(&strings);
    Ok(out)
}

/// The `.text`, `.data` and `.bss` sections every `dlltool` member starts
/// with.
fn boilerplate() -> Vec<Section> {
    let align = IMAGE_SCN_ALIGN_4BYTES;
    vec![
        Section {
            name: b".text",
            characteristics: align
                | IMAGE_SCN_CNT_CODE
                | IMAGE_SCN_MEM_EXECUTE
                | IMAGE_SCN_MEM_READ,
            data: Vec::new(),
            relocs: Vec::new(),
        },
        Section {
            name: b".data",
            characteristics: align
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
            data: Vec::new(),
            relocs: Vec::new(),
        },
        Section {
            name: b".bss",
            characteristics: align
                | IMAGE_SCN_CNT_UNINITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
            data: Vec::new(),
            relocs: Vec::new(),
        },
    ]
}

/// An `.idata$N` section's characteristics.
pub(super) fn idata(name: &'static [u8], data: Vec<u8>, relocs: Vec<(u32, u32, u16)>) -> Section {
    Section {
        name,
        characteristics: IMAGE_SCN_ALIGN_4BYTES
            | IMAGE_SCN_CNT_INITIALIZED_DATA
            | IMAGE_SCN_MEM_READ
            | IMAGE_SCN_MEM_WRITE,
        data,
        relocs,
    }
}

pub(super) fn external(name: &[u8], section: i32) -> Symbol {
    Symbol {
        name: name.to_vec(),
        value: 0,
        section,
        storage_class: IMAGE_SYM_CLASS_EXTERNAL,
    }
}

pub(super) fn static_symbol(name: &[u8], section: i32) -> Symbol {
    Symbol {
        name: name.to_vec(),
        value: 0,
        section,
        storage_class: IMAGE_SYM_CLASS_STATIC,
    }
}

/// The head member: the import directory entry.
fn head_member(machine: u16, head_symbol: &[u8], iname_symbol: &[u8]) -> Result<Vec<u8>> {
    let mut sections = boilerplate();
    // `.idata$2` is section 4, `.idata$5` section 5, `.idata$4` section 6.
    sections.push(idata(
        b".idata$2",
        vec![0u8; 20],
        vec![
            (0, 0, rva_reloc(machine)),
            (12, 3, rva_reloc(machine)),
            (16, 1, rva_reloc(machine)),
        ],
    ));
    sections.push(idata(b".idata$5", Vec::new(), Vec::new()));
    sections.push(idata(b".idata$4", Vec::new(), Vec::new()));
    let symbols = vec![
        static_symbol(b".idata$4", 6),
        static_symbol(b".idata$5", 5),
        external(head_symbol, 4),
        external(iname_symbol, 0),
    ];
    object(machine, &sections, &symbols)
}

/// The tail member: the null terminators and the DLL name.
fn tail_member(machine: u16, iname_symbol: &[u8], dll_name: &[u8]) -> Result<Vec<u8>> {
    let mut sections = boilerplate();
    let entry = Machine::or_default(machine).pointer_size() as usize;
    sections.push(idata(b".idata$4", vec![0u8; entry], Vec::new()));
    sections.push(idata(b".idata$5", vec![0u8; entry], Vec::new()));
    let mut name = dll_name.to_vec();
    name.push(0);
    while !name.len().is_multiple_of(4) {
        name.push(0);
    }
    sections.push(idata(b".idata$7", name, Vec::new()));
    if Machine::or_default(machine).is_ec() {
        // The auxiliary import address table ends where the regular one
        // does.
        for table in [b".idata$9", b".idata$a"] {
            sections.push(Section {
                name: table,
                characteristics: IDATA_POINTERS,
                data: vec![0u8; 8],
                relocs: Vec::new(),
            });
        }
    }
    let symbols = vec![external(iname_symbol, 6)];
    object(machine, &sections, &symbols)
}

/// What an import refers to in the DLL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportName {
    /// Import by ordinal: no name appears in the image.
    Ordinal(u16),
    /// Import by name, with the hint the loader starts its search at.
    Name {
        /// The hint.
        hint: u16,
        /// The name the DLL exports.
        name: Vec<u8>,
    },
}

/// One import to generate a member (or a synthetic object) for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    /// The symbol the image refers to (without `__imp_`).
    pub symbol: Vec<u8>,
    /// What it refers to in the DLL.
    pub name: ImportName,
    /// Data imports define only `__imp_<symbol>`; code imports also define
    /// `<symbol>` as a jump thunk.
    pub data: bool,
    /// Whether it is an export of a DLL that is an input itself, and not an
    /// entry of an import library.
    pub direct: bool,
}

impl Import {
    /// The symbols the member defines, for an archive symbol index or for a
    /// lazy input's name list.
    #[must_use]
    pub fn defines(&self) -> Vec<Vec<u8>> {
        let mut names = vec![[b"__imp_".as_slice(), &self.symbol].concat()];
        if !self.data {
            names.push(self.symbol.clone());
        }
        names
    }

    /// `__nm_<symbol>`, which GNU `ld`'s import libraries define at the
    /// hint/name entry of a data import: only a data import by name has
    /// one.
    #[must_use]
    pub fn name_symbol(&self) -> Option<Vec<u8>> {
        (self.data && matches!(self.name, ImportName::Name { .. }))
            .then(|| [b"__nm_".as_slice(), &self.symbol].concat())
    }
}

/// One import: the thunk, the two table entries and the hint/name.
///
/// The sections are numbered as `dlltool` numbers them — 1 `.text`,
/// 2 `.data`, 3 `.bss`, 4 `.idata$7`, 5 `.idata$5`, 6 `.idata$4`,
/// 7 `.idata$6` — and the symbols 0 `.idata$6`, 1 `<symbol>`,
/// 2 `__imp_<symbol>`, 3 the head symbol, because the relocations refer to
/// those indices.
///
/// # Errors
///
/// Returns [`Error::Limit`] if the member does not fit the COFF format.
pub fn import_member(machine: u16, import: &Import, head_symbol: &[u8]) -> Result<Vec<u8>> {
    member(machine, import, head_symbol, false, None)
}

/// [`import_member`], with the `__nm_<symbol>` symbol of a data import
/// (symbol 4, after the ones relocations refer to) when `name_symbol` is
/// set: an import library member has it, an import synthesized for a DLL
/// or a short import library does not. `compat` is another name for the
/// address table entry (`--compat-implib`).
fn member(
    machine: u16,
    import: &Import,
    head_symbol: &[u8],
    name_symbol: bool,
    compat: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let symbol = &import.symbol;
    let imp = [b"__imp_".as_slice(), symbol].concat();
    let mut sections = boilerplate();
    sections.push(idata(
        b".idata$7",
        vec![0u8; 4],
        vec![(0, 3, rva_reloc(machine))],
    ));
    let width = Machine::or_default(machine).pointer_size() as usize;
    let (entry, entry_relocs) = match &import.name {
        ImportName::Ordinal(ordinal) => {
            // The high bit marks an ordinal import, and the ordinal is
            // stored in the entry itself.
            let bytes = if width == 4 {
                (0x8000_0000u32 | u32::from(*ordinal))
                    .to_le_bytes()
                    .to_vec()
            } else {
                ((1u64 << 63) | u64::from(*ordinal)).to_le_bytes().to_vec()
            };
            (bytes, Vec::new())
        }
        ImportName::Name { .. } => (vec![0u8; width], vec![(0u32, 0u32, rva_reloc(machine))]),
    };
    sections.push(idata(b".idata$5", entry.clone(), entry_relocs.clone()));
    sections.push(idata(b".idata$4", entry, entry_relocs));
    if let ImportName::Name { hint, name } = &import.name {
        sections.push(idata(b".idata$6", hint_name(*hint, name), Vec::new()));
    }
    if !import.data {
        // A jump through the address table entry.
        if let Some(text) = sections.first_mut() {
            (text.data, text.relocs) = jump_thunk(machine);
        }
    }
    let idata6_section = if matches!(import.name, ImportName::Ordinal(_)) {
        0
    } else {
        7
    };
    let mut symbols = vec![static_symbol(b".idata$6", idata6_section)];
    if import.data {
        // A data import defines no thunk, so slot 1 is an unused
        // placeholder rather than an undefined external nobody satisfies.
        symbols.push(static_symbol(b".idata$5", 5));
    } else {
        symbols.push(external(symbol, 1));
    }
    symbols.push(external(&imp, 5));
    symbols.push(external(head_symbol, 0));
    if name_symbol && let Some(name) = import.name_symbol() {
        symbols.push(external(&name, idata6_section));
    }
    symbols.extend(compat.map(|name| external(name, 5)));
    object(machine, &sections, &symbols)
}

/// The head object of an import group: it defines `_head_<id>` and refers to
/// `__<id>_iname`.
///
/// # Errors
///
/// Returns [`Error::Limit`] if the object does not fit the COFF format.
pub fn head(machine: u16, head_symbol: &[u8], iname_symbol: &[u8]) -> Result<Vec<u8>> {
    head_member(machine, head_symbol, iname_symbol)
}

/// The tail object of an import group: it defines `__<id>_iname` and holds
/// the DLL name.
///
/// # Errors
///
/// Returns [`Error::Limit`] if the object does not fit the COFF format.
pub fn tail(machine: u16, iname_symbol: &[u8], dll_name: &[u8]) -> Result<Vec<u8>> {
    tail_member(machine, iname_symbol, dll_name)
}

// ---------------------------------------------------------------------------
// ARM64EC
// ---------------------------------------------------------------------------

/// The four objects an import gives an ARM64EC image; see
/// [`super::imports`].
#[derive(Debug)]
pub struct EcImport {
    /// The entries in the import tables and, for a function, the checker
    /// the auxiliary import address table points at.
    pub tables: Vec<u8>,
    /// For a function, x86-64 code that jumps to the import, defining its
    /// plain name.
    pub x64_thunk: Option<Vec<u8>>,
    /// For a function, ARM64EC code that does, defining its ARM64EC name.
    pub ec_thunk: Option<Vec<u8>>,
}

impl EcImport {
    /// The symbols [`tables`](Self::tables) defines for `import`. The entry
    /// may serve `native`, an import of the native half of an ARM64X image,
    /// too.
    #[must_use]
    pub fn defines(import: &Import, native: Option<&Import>) -> Vec<Vec<u8>> {
        let mut prefixes = vec![&b"__imp_"[..], b"__imp_aux_", b"__auximpcopy_"];
        if !import.data {
            prefixes.push(super::ec::CHECK_PREFIX);
        }
        prefixes
            .iter()
            .map(|prefix| [prefix, import.symbol.as_slice()].concat())
            .chain(native.map(native_pointer))
            .collect()
    }

    /// Makes the objects for `import`, whose symbol is the plain name. See
    /// [`defines`](Self::defines) for `native`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] if an object does not fit the COFF format.
    pub fn new(import: &Import, native: Option<&Import>, head_symbol: &[u8]) -> Result<Self> {
        use super::read::consts::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64EC};
        let symbol = import.symbol.as_slice();
        let named = |prefix: &[u8]| [prefix, symbol].concat();
        let rva = IMAGE_REL_ARM64_ADDR32NB;
        let (entry, entry_relocs, name) = ec_entry(&import.name);
        // Symbols 0 to 3 are the hint/name, the head, the checker and the
        // regular table's entry.
        let auxiliary = if import.data {
            Vec::new()
        } else {
            vec![(0, 2, IMAGE_REL_ARM64_ADDR64)]
        };
        let auxiliary = |name| Section {
            name,
            characteristics: IDATA_POINTERS,
            data: vec![0u8; 8],
            relocs: auxiliary.clone(),
        };
        let mut sections = vec![
            idata(b".idata$7", vec![0u8; 4], vec![(0, 1, rva)]),
            idata(b".idata$5", entry.clone(), entry_relocs.clone()),
            idata(b".idata$4", entry, entry_relocs),
            idata(b".idata$6", name, Vec::new()),
            auxiliary(b".idata$9"),
            auxiliary(b".idata$a"),
        ];
        let mut symbols = vec![static_symbol(b".idata$6", 4), external(head_symbol, 0)];
        if import.data {
            symbols.push(static_symbol(b".idata$5", 2));
            symbols.push(external(&named(b"__imp_"), 2));
            symbols.push(external(&named(b"__imp_aux_"), 5));
        } else {
            // The dispatcher in the C runtime goes to the address in x11
            // if that is ARM64EC code, and otherwise calls it through the
            // exit thunk in x10:
            //     adrp x11, __imp_aux_f; ldr x11, [x11, :lo12:]
            //     adrp x10, <exit thunk>; add x10, x10, :lo12:
            //     b __icall_helper_arm64ec
            let code = [
                0x9000_000bu32,
                0xf940_016b,
                0x9000_000a,
                0x9100_014a,
                0x1400_0000,
            ];
            sections.push(Section {
                name: b".text",
                characteristics: IMAGE_SCN_ALIGN_4BYTES | CODE,
                data: code.iter().flat_map(|word| word.to_le_bytes()).collect(),
                relocs: vec![
                    (0, 3, IMAGE_REL_ARM64_PAGEBASE_REL21),
                    (4, 3, IMAGE_REL_ARM64_PAGEOFFSET_12L),
                    (8, 5, IMAGE_REL_ARM64_PAGEBASE_REL21),
                    (12, 5, IMAGE_REL_ARM64_PAGEOFFSET_12A),
                    (16, 6, IMAGE_REL_ARM64_BRANCH26),
                ],
            });
            symbols.push(external(&named(super::ec::CHECK_PREFIX), 7));
            symbols.push(external(&named(b"__imp_aux_"), 2));
            symbols.push(external(&named(b"__imp_"), 5));
            symbols.push(external(&named(super::ec::EXIT_PREFIX), 0));
            symbols.push(external(b"__icall_helper_arm64ec", 0));
        }
        symbols.push(external(&named(b"__auximpcopy_"), 6));
        if let Some(native) = native {
            symbols.push(external(&native_pointer(native), 2));
        }
        let mangled = super::ec::mangle::mangle(symbol).filter(|_| !import.data);
        Ok(Self {
            tables: object(IMAGE_FILE_MACHINE_ARM64EC, &sections, &symbols)?,
            x64_thunk: if import.data {
                None
            } else {
                Some(thunk(
                    IMAGE_FILE_MACHINE_AMD64,
                    symbol,
                    &named(b"__imp_aux_"),
                )?)
            },
            ec_thunk: mangled
                .map(|name| thunk(IMAGE_FILE_MACHINE_ARM64EC, &name, &named(b"__imp_")))
                .transpose()?,
        })
    }
}

/// The `__imp_` symbol of an import of the native half of an ARM64X image,
/// for an object that is not native itself.
fn native_pointer(import: &Import) -> Vec<u8> {
    [super::ec::hybrid::MARK, b"__imp_", &import.symbol].concat()
}

/// The table entry of an import, its relocations (to symbol 0) and the
/// hint/name.
#[allow(clippy::type_complexity)]
fn ec_entry(name: &ImportName) -> (Vec<u8>, Vec<(u32, u32, u16)>, Vec<u8>) {
    match name {
        ImportName::Ordinal(ordinal) => {
            let entry = (1u64 << 63) | u64::from(*ordinal);
            (entry.to_le_bytes().to_vec(), Vec::new(), Vec::new())
        }
        ImportName::Name { hint, name } => (
            vec![0u8; 8],
            vec![(0, 0, IMAGE_REL_ARM64_ADDR32NB)],
            hint_name(*hint, name),
        ),
    }
}

/// The jump thunk of the function `import`, in an object of its own.
///
/// # Errors
///
/// Returns [`Error::Limit`] if it does not fit the COFF format.
pub(super) fn import_thunk(machine: u16, import: &Import) -> Result<Vec<u8>> {
    let pointer = [&b"__imp_"[..], &import.symbol].concat();
    thunk(machine, &import.symbol, &pointer)
}

/// Code for `machine` named `name` that jumps to the address in `pointer`.
fn thunk(machine: u16, name: &[u8], pointer: &[u8]) -> Result<Vec<u8>> {
    let (data, relocs) = jump_thunk(machine);
    let symbols = [
        static_symbol(b".text", 1),
        external(name, 1),
        external(pointer, 0),
    ];
    let section = Section {
        name: b".text",
        characteristics: IMAGE_SCN_ALIGN_4BYTES | CODE,
        data,
        relocs,
    };
    object(machine, &[section], &symbols)
}

/// The objects an import only the native half of an ARM64X image has gives
/// it.
#[derive(Debug)]
pub struct NativeImport {
    /// The entries in the import tables. The auxiliary import address
    /// table, which runs beside the regular one, gets empty ones.
    pub tables: Vec<u8>,
    /// For a function, ARM64 code that jumps to the import.
    pub thunk: Option<Vec<u8>>,
}

impl NativeImport {
    /// The symbols [`tables`](Self::tables) defines for `import`.
    #[must_use]
    pub fn defines(import: &Import) -> Vec<Vec<u8>> {
        vec![native_pointer(import)]
    }

    /// Makes the objects for `import`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] if an object does not fit the COFF format.
    pub fn new(import: &Import, head_symbol: &[u8]) -> Result<Self> {
        let (entry, entry_relocs, name) = ec_entry(&import.name);
        let empty = |name| Section {
            name,
            characteristics: IDATA_POINTERS,
            data: vec![0u8; 8],
            relocs: Vec::new(),
        };
        let sections = [
            idata(
                b".idata$7",
                vec![0; 4],
                vec![(0, 1, IMAGE_REL_ARM64_ADDR32NB)],
            ),
            idata(b".idata$5", entry.clone(), entry_relocs.clone()),
            idata(b".idata$4", entry, entry_relocs),
            idata(b".idata$6", name, Vec::new()),
            empty(b".idata$9"),
            empty(b".idata$a"),
        ];
        let symbols = [
            static_symbol(b".idata$6", 4),
            external(head_symbol, 0),
            external(&native_pointer(import), 2),
        ];
        Ok(Self {
            // The object has no code: with an ARM64EC one the head it
            // refers to is the ARM64EC half's.
            tables: object(
                super::read::consts::IMAGE_FILE_MACHINE_ARM64EC,
                &sections,
                &symbols,
            )?,
            thunk: Self::thunk(import)?,
        })
    }

    /// The code that jumps to `import`, if it is a function.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Limit`] if it does not fit the COFF format.
    pub fn thunk(import: &Import) -> Result<Option<Vec<u8>>> {
        let machine = super::read::consts::IMAGE_FILE_MACHINE_ARM64;
        (!import.data)
            .then(|| import_thunk(machine, import))
            .transpose()
    }
}

/// `Characteristics` of a code section, without its alignment.
const CODE: u32 = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
/// `Characteristics` of a section of pointers in the import tables.
const IDATA_POINTERS: u32 = IMAGE_SCN_ALIGN_8BYTES
    | IMAGE_SCN_CNT_INITIALIZED_DATA
    | IMAGE_SCN_MEM_READ
    | IMAGE_SCN_MEM_WRITE;

/// The export thunk `name` of the ARM64EC function `target`: x86-64 code
/// that hands over to it after instructions a hook may overwrite, byte for
/// byte what `link.exe` writes.
pub(super) fn export_thunk(name: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    let section = Section {
        name: b".hexpthk",
        characteristics: IMAGE_SCN_ALIGN_16BYTES | CODE,
        data: vec![
            0x48, 0x8b, 0xc4, // mov rax, rsp
            0x48, 0x89, 0x58, 0x20, // mov [rax+0x20], rbx
            0x55, // push rbp
            0x5d, // pop rbp
            0xe9, 0, 0, 0, 0, // jmp target
            0xcc, 0xcc,
        ],
        relocs: vec![(10, 1, IMAGE_REL_AMD64_REL32)],
    };
    let symbols = [external(name, 1), external(target, 0)];
    object(
        super::read::consts::IMAGE_FILE_MACHINE_AMD64,
        &[section],
        &symbols,
    )
}

/// The pointer `name` (`__imp_f`) to the function or variable `target` of
/// the image itself, in an object for `machine`.
pub(super) fn import_pointer(machine: u16, name: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    let section = Section {
        name: b".rdata",
        characteristics: IMAGE_SCN_ALIGN_8BYTES
            | IMAGE_SCN_CNT_INITIALIZED_DATA
            | IMAGE_SCN_MEM_READ,
        data: vec![0; 8],
        relocs: vec![(0, 1, IMAGE_REL_ARM64_ADDR64)],
    };
    let symbols = [external(name, 1), external(target, 0)];
    object(machine, &[section], &symbols)
}

/// An entry of the hint/name table, padded to an even size.
pub(super) fn hint_name(hint: u16, name: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(name.len().saturating_add(4));
    bytes.extend_from_slice(&hint.to_le_bytes());
    bytes.extend_from_slice(name);
    bytes.push(0);
    if !bytes.len().is_multiple_of(2) {
        bytes.push(0);
    }
    bytes
}

// ---------------------------------------------------------------------------
// The `ar` archive
// ---------------------------------------------------------------------------

/// One archive member: its name, its bytes, and the symbols it defines.
struct Member {
    name: String,
    data: Vec<u8>,
    defines: Vec<Vec<u8>>,
}

/// Builds a GNU `ar` archive with a SysV symbol index.
fn archive(members: &[Member]) -> Result<Vec<u8>> {
    // Names longer than 15 bytes go in the `//` long-name member.
    let mut long_names: Vec<u8> = Vec::new();
    let mut name_field: Vec<String> = Vec::with_capacity(members.len());
    for member in members {
        let name = &member.name;
        if name.len() <= 15 {
            name_field.push(format!("{name}/"));
        } else {
            name_field.push(format!("/{}", long_names.len()));
            long_names.extend_from_slice(name.as_bytes());
            long_names.extend_from_slice(b"/\n");
        }
    }

    let symbols: Vec<(&[u8], usize)> = members
        .iter()
        .enumerate()
        .flat_map(|(index, member)| {
            member
                .defines
                .iter()
                .map(move |name| (name.as_slice(), index))
        })
        .collect();
    let index_size = 4usize
        .saturating_add(symbols.len().saturating_mul(4))
        .saturating_add(
            symbols
                .iter()
                .map(|(name, _)| name.len().saturating_add(1))
                .sum::<usize>(),
        );

    // Member offsets depend on the index size, which is now known.
    let mut offset = 8usize.saturating_add(60).saturating_add(pad(index_size));
    if !long_names.is_empty() {
        offset = offset
            .saturating_add(60)
            .saturating_add(pad(long_names.len()));
    }
    let mut offsets = Vec::with_capacity(members.len());
    for member in members {
        offsets.push(offset);
        offset = offset
            .saturating_add(60)
            .saturating_add(pad(member.data.len()));
    }

    let mut out = Vec::with_capacity(offset);
    out.extend_from_slice(b"!<arch>\n");
    let mut index = Vec::with_capacity(index_size);
    index.extend_from_slice(
        &u32::try_from(symbols.len())
            .map_err(|_| Error::Limit("too many import library symbols".into()))?
            .to_be_bytes(),
    );
    for &(_, member) in &symbols {
        let at = offsets.get(member).copied().unwrap_or(0);
        index.extend_from_slice(
            &u32::try_from(at)
                .map_err(|_| Error::Limit("import library too large".into()))?
                .to_be_bytes(),
        );
    }
    for &(name, _) in &symbols {
        index.extend_from_slice(name);
        index.push(0);
    }
    push_member(&mut out, "/", "644", &index);
    if !long_names.is_empty() {
        push_member(&mut out, "//", "644", &long_names);
    }
    for (member, name) in members.iter().zip(&name_field) {
        push_member(&mut out, name, "644", &member.data);
    }
    Ok(out)
}

/// The stored size of a member's data: padded to an even length.
fn pad(size: usize) -> usize {
    size.saturating_add(size % 2)
}

/// Appends one `ar` member with a deterministic header; `mode` is the
/// file mode it gives.
pub(super) fn push_member(out: &mut Vec<u8>, name: &str, mode: &str, data: &[u8]) {
    let mut header = [b' '; 60];
    let put = |header: &mut [u8; 60], at: usize, text: &str| {
        let end = at.saturating_add(text.len());
        if let Some(slot) = header.get_mut(at..end) {
            slot.copy_from_slice(text.as_bytes());
        }
    };
    put(&mut header, 0, name);
    // A fixed timestamp, uid, gid and mode keep the output deterministic.
    put(&mut header, 16, "0");
    put(&mut header, 28, "0");
    put(&mut header, 34, "0");
    put(&mut header, 40, mode);
    put(&mut header, 48, &data.len().to_string());
    put(&mut header, 58, "`\n");
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    if !data.len().is_multiple_of(2) {
        out.push(b'\n');
    }
}

/// Writes a module-definition file describing `exports` (`--output-def`),
/// as [`write`] writes the import library.
///
/// # Errors
///
/// Returns [`Error::Io`] if the file cannot be written, and
/// [`Error::Cancelled`] if the link was cancelled.
pub fn write_def(path: &Path, exports: &Exports, output: &OutputOptions) -> Result<()> {
    write_side_output(path, &build_def(exports), output)
}

/// The text of the module-definition file for `exports`.
#[must_use]
pub fn build_def(exports: &Exports) -> Vec<u8> {
    let mut text = Vec::new();
    text.extend_from_slice(b"EXPORTS\n");
    for export in &exports.entries {
        text.extend_from_slice(&export.name);
        text.extend_from_slice(format!(" @{}", export.ordinal).as_bytes());
        if export.noname {
            text.extend_from_slice(b" NONAME");
        }
        if export.private {
            text.extend_from_slice(b" PRIVATE");
        }
        if export.data {
            text.extend_from_slice(b" DATA");
        }
        text.push(b'\n');
    }
    text
}

/// Whether qld writes import libraries for `machine`: x86-64, i386, ARM64,
/// ARM64EC and ARM64X.
#[must_use]
pub fn supported_machine(machine: u16) -> bool {
    Machine::from_coff(machine).is_ok()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::coff::edata::Export;
    use crate::coff::read::consts::IMAGE_FILE_MACHINE_AMD64;
    use crate::coff::read::{CoffFile, Source};
    use crate::input::Archive;

    fn sample() -> Exports {
        Exports {
            entries: vec![
                Export {
                    given: Vec::new(),
                    renamed: false,
                    name: b"exported_function".to_vec(),
                    symbol: Some(b"exported_function".to_vec()),
                    forwarder: None,
                    ordinal: 1,
                    noname: false,
                    data: false,
                    private: false,
                },
                Export {
                    given: Vec::new(),
                    renamed: false,
                    name: b"exported_data".to_vec(),
                    symbol: Some(b"exported_data".to_vec()),
                    forwarder: None,
                    ordinal: 2,
                    noname: false,
                    data: true,
                    private: false,
                },
            ],
            dll_name: b"sample.dll".to_vec(),
            ordinal_base: 1,
            native: false,
        }
    }

    #[test]
    fn library_ids_follow_dlltool() {
        assert_eq!(library_id(Path::new("libfoo.dll.a")), b"libfoo_dll_a");
        assert_eq!(library_id(Path::new("/x/y/libbar.a")), b"libbar_a");
    }

    #[test]
    fn the_archive_parses_and_its_members_are_import_objects() {
        let bytes = build(
            Path::new("libsample.dll.a"),
            &sample(),
            None,
            &PeOptions::for_machine(IMAGE_FILE_MACHINE_AMD64),
        )
        .unwrap();
        let path = Path::new("libsample.dll.a");
        let archive = Archive::parse(path, &bytes).unwrap();
        let index = archive.symbol_index().expect("a symbol index");
        let names: Vec<Vec<u8>> = index
            .iter()
            .map(|symbol| symbol.unwrap().name.to_vec())
            .collect();
        assert!(
            names.contains(&b"__imp_exported_function".to_vec()),
            "{names:?}"
        );
        assert!(names.contains(&b"exported_function".to_vec()), "{names:?}");
        assert!(
            names.contains(&b"__imp_exported_data".to_vec()),
            "{names:?}"
        );
        // A data export defines no thunk, and has GNU ld's `__nm_` symbol.
        assert!(!names.contains(&b"exported_data".to_vec()), "{names:?}");
        assert!(names.contains(&b"__nm_exported_data".to_vec()), "{names:?}");
        assert!(
            !names.contains(&b"__nm_exported_function".to_vec()),
            "{names:?}"
        );
        assert!(
            names.contains(&b"_head_libsample_dll_a".to_vec()),
            "{names:?}"
        );
        assert!(
            names.contains(&b"__libsample_dll_a_iname".to_vec()),
            "{names:?}"
        );

        let members: Vec<_> = archive.members().map(Result::unwrap).collect();
        assert_eq!(members.len(), 4, "head, two symbols and the tail");
        for member in &members {
            let data = member.bytes().expect("a regular member");
            let file = CoffFile::parse(data, Source::new(path)).unwrap();
            assert!(matches!(file, CoffFile::Object(_)));
        }
    }

    /// Hints count the named exports in name order, as the DLL's name
    /// pointer table does; a private export keeps its slot.
    #[test]
    fn hints_are_name_table_indices() {
        let mut exports = sample();
        let entry = |name: &[u8], noname: bool, private: bool| Export {
            given: Vec::new(),
            renamed: false,
            name: name.to_vec(),
            symbol: Some(name.to_vec()),
            forwarder: None,
            ordinal: 0,
            noname,
            data: false,
            private,
        };
        exports.entries = vec![
            entry(b"a_private", false, true),
            entry(b"b_by_ordinal", true, false),
            entry(b"c_named", false, false),
            entry(b"d_named", false, false),
        ];
        for (index, export) in exports.entries.iter_mut().enumerate() {
            export.ordinal = u16::try_from(index + 1).unwrap();
        }
        let path = Path::new("libh.a");
        let bytes = build(path, &exports, None, &PeOptions::default()).unwrap();
        let archive = Archive::parse(path, &bytes).unwrap();
        let mut hints = Vec::new();
        for member in archive.members().map(Result::unwrap) {
            let data = member.bytes().unwrap();
            for name in [b"c_named".as_slice(), b"d_named"] {
                let entry = [name, b"\0"].concat();
                if let Some(at) = data.windows(entry.len()).position(|w| w == entry)
                    && member.display_name().contains("s0000")
                    && at >= 2
                {
                    hints.push((name, u16::from_le_bytes([data[at - 2], data[at - 1]])));
                    break;
                }
            }
        }
        assert_eq!(hints, [(b"c_named".as_slice(), 1), (b"d_named", 2)]);
    }

    /// A captured side output goes to the buffer, byte for byte.
    #[test]
    fn side_outputs_can_be_captured() {
        let path = Path::new("/nonexistent-directory/libsample.dll.a");
        let buffer = crate::args::OutputBuffer::new();
        let output = OutputOptions {
            capture: Some(buffer.clone()),
            ..OutputOptions::default()
        };
        write(path, &sample(), None, &PeOptions::default(), &output).unwrap();
        assert_eq!(
            buffer.take(),
            Some(build(path, &sample(), None, &PeOptions::default()).unwrap())
        );
        write_def(
            Path::new("/nonexistent-directory/s.def"),
            &sample(),
            &output,
        )
        .unwrap();
        assert_eq!(buffer.take(), Some(build_def(&sample())));

        // A cancelled link writes nothing.
        let cancel = crate::args::CancelToken::new();
        cancel.cancel();
        let cancelled = OutputOptions {
            cancel: Some(cancel),
            ..output
        };
        let error = write_def(Path::new("s.def"), &sample(), &cancelled).unwrap_err();
        assert!(matches!(error, Error::Cancelled), "{error:?}");
        assert!(!buffer.is_filled());
    }

    #[test]
    fn members_sort_head_then_symbols_then_tail() {
        let bytes = build(
            Path::new("libs.a"),
            &sample(),
            None,
            &PeOptions::for_machine(IMAGE_FILE_MACHINE_AMD64),
        )
        .unwrap();
        let archive = Archive::parse(Path::new("libs.a"), &bytes).unwrap();
        let names: Vec<String> = archive
            .members()
            .map(|member| member.unwrap().display_name())
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "{names:?}");
        assert!(names[0].ends_with("h.o"), "{names:?}");
        assert!(names[names.len() - 1].ends_with("t.o"), "{names:?}");
    }
}
