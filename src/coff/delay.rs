//! Delay-loaded DLLs (`--delayload=DLL`).
//!
//! An import of a delay-loaded DLL gets objects of its own in place of the
//! ones [`super::imports`] makes, shaped like the members of a delay import
//! library of GNU `dlltool --output-delaylib`, so that both kinds go through
//! the same layout rules (`.didat$N`, see [`super::layout`]):
//!
//! - `<id>h.o`: the `ImgDelayDescr` in `.didat$2`, the slot for the module
//!   handle in `.data`, and `__tailMerge_<id>`, which saves the argument
//!   registers, calls `__delayLoadHelper2(descriptor, slot)` and jumps to
//!   the address it returns;
//! - `<id>s<NNNNN>.o`, one per import: the entries in the name table
//!   (`.didat$4`) and in the address table (`.didat$5`, `__imp_f`), the
//!   hint/name in `.didat$6`, and the load thunk the address table entry
//!   points at until the first call. `f` itself is the usual jump through
//!   `__imp_f`;
//! - `<id>t.o`: the terminators of the tables and the DLL name.
//!
//! `__delayLoadHelper2` comes from MinGW-w64's `libdelayimp.a`, which the
//! link has to name (`-ldelayimp`), as with lld.
//!
//! [`library_imports`] is what makes the option work with the libraries
//! `dlltool` and GNU `ld` write: their members are ordinary objects whose
//! `.idata$N` sections would import the DLL at load time, so for a
//! delay-loaded DLL they are read back into imports. lld only delays
//! what short import objects name.

#![deny(clippy::arithmetic_side_effects)]

use crate::error::Result;
use crate::ids::FileId;
use crate::symbols::Resolution;

use super::implib::{
    Import, ImportName, Section, Symbol, external, hint_name, jump_thunk, object, rva_reloc,
    static_symbol,
};
use super::inputs::CoffInput;
use super::machine::Machine;
use super::object::GlobalKind;
use super::read::consts::{
    IMAGE_SCN_ALIGN_2BYTES, IMAGE_SCN_ALIGN_4BYTES, IMAGE_SCN_ALIGN_8BYTES,
    IMAGE_SCN_ALIGN_16BYTES, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    amd64::{IMAGE_REL_AMD64_ADDR64, IMAGE_REL_AMD64_REL32},
    arm64::{
        IMAGE_REL_ARM64_ADDR64, IMAGE_REL_ARM64_BRANCH26, IMAGE_REL_ARM64_PAGEBASE_REL21,
        IMAGE_REL_ARM64_PAGEOFFSET_12A,
    },
    i386::{IMAGE_REL_I386_DIR32, IMAGE_REL_I386_REL32},
};

use super::read::{
    self, CoffObject, IMP_PREFIX, LongImportDlls, LongImportMember, LongImportSymbol,
    classify_long_import,
};

/// Size of an `ImgDelayDescr`.
pub const DESCRIPTOR_SIZE: u32 = 32;

const READ: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
const WRITE: u32 = READ | IMAGE_SCN_MEM_WRITE;
const CODE: u32 = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

/// A relocation of an object under construction: offset, symbol and type.
type Reloc = (u32, u32, u16);

/// The function that loads a DLL and finds a function in it, as the C
/// runtime for `machine` decorates it.
#[must_use]
pub fn helper(machine: Machine) -> &'static [u8] {
    if machine.is_pe32() {
        b"___delayLoadHelper2@8"
    } else {
        b"__delayLoadHelper2"
    }
}

/// The type of a relocation that holds a pointer.
fn pointer_reloc(machine: Machine) -> u16 {
    match machine {
        Machine::Amd64 => IMAGE_REL_AMD64_ADDR64,
        Machine::I386 => IMAGE_REL_I386_DIR32,
        Machine::Arm64 | Machine::Arm64Ec | Machine::Arm64X => IMAGE_REL_ARM64_ADDR64,
    }
}

fn section(
    name: &'static [u8],
    characteristics: u32,
    data: Vec<u8>,
    relocs: Vec<Reloc>,
) -> Section {
    Section {
        name,
        characteristics,
        data,
        relocs,
    }
}

fn words(code: &[u32]) -> Vec<u8> {
    code.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// The name of the code every load thunk of a DLL ends in. The names of the
/// objects of a DLL are made from its [`id`](super::imports::DllGroup::id).
#[must_use]
pub fn tail_merge_symbol(id: &[u8]) -> Vec<u8> {
    [b"__tailMerge_".as_slice(), id].concat()
}

/// The symbol of a DLL's delay import descriptor.
#[must_use]
pub fn descriptor_symbol(id: &[u8]) -> Vec<u8> {
    [b"__DELAY_IMPORT_DESCRIPTOR_".as_slice(), id].concat()
}

/// The code that calls the helper, with the descriptor (symbol 0), the
/// helper (symbol 1), and its unwind data.
struct TailMerge {
    code: Vec<u8>,
    relocs: Vec<Reloc>,
    /// `.xdata`, for the machines that unwind with it.
    unwind: Vec<u8>,
}

fn tail_merge(machine: Machine) -> TailMerge {
    match machine {
        // The registers arguments may be in are saved around the call, the
        // integer ones in the caller's home area; `rax` has the address of
        // the import address table's slot.
        Machine::Amd64 => {
            let mut code = vec![
                0x48, 0x81, 0xec, 0x88, 0, 0, 0, // sub $0x88,%rsp
            ];
            // mov %rcx,0x90(%rsp) and so on.
            let integers: [[u8; 4]; 4] = [
                [0x48, 0x89, 0x8c, 0x90],
                [0x48, 0x89, 0x94, 0x98],
                [0x4c, 0x89, 0x84, 0xa0],
                [0x4c, 0x89, 0x8c, 0xa8],
            ];
            // movaps %xmm0,0x20(%rsp) and so on.
            let vectors: [[u8; 2]; 6] = [
                [0x44, 0x20],
                [0x4c, 0x30],
                [0x54, 0x40],
                [0x5c, 0x50],
                [0x64, 0x60],
                [0x6c, 0x70],
            ];
            for [rex, op, modrm, at] in integers {
                code.extend([rex, op, modrm, 0x24, at, 0, 0, 0]);
            }
            for [modrm, at] in vectors {
                code.extend([0x0f, 0x29, modrm, 0x24, at]);
            }
            code.extend([0x48, 0x89, 0xc2]); // mov %rax,%rdx
            code.extend([0x48, 0x8d, 0x0d, 0, 0, 0, 0]); // lea descriptor(%rip),%rcx
            code.extend([0xe8, 0, 0, 0, 0]); // call __delayLoadHelper2
            for [rex, _, modrm, at] in integers {
                code.extend([rex, 0x8b, modrm, 0x24, at, 0, 0, 0]);
            }
            for [modrm, at] in vectors {
                code.extend([0x0f, 0x28, modrm, 0x24, at]);
            }
            code.extend([0x48, 0x81, 0xc4, 0x88, 0, 0, 0]); // add $0x88,%rsp
            code.extend([0xff, 0xe0]); // jmp *%rax
            TailMerge {
                code,
                relocs: vec![
                    (0x4b, 0, IMAGE_REL_AMD64_REL32),
                    (0x50, 1, IMAGE_REL_AMD64_REL32),
                ],
                // Version 1, a prologue of 7 bytes, 2 code slots:
                // UWOP_ALLOC_LARGE at 7, of 0x11 * 8 bytes.
                unwind: vec![1, 7, 2, 0, 7, 1, 0x11, 0],
            }
        }
        Machine::I386 => TailMerge {
            code: vec![
                0x51, // push %ecx
                0x52, // push %edx
                0x50, // push %eax, the slot
                0x68, 0, 0, 0, 0, // push $descriptor
                0xe8, 0, 0, 0, 0,    // call ___delayLoadHelper2@8
                0x5a, // pop %edx
                0x59, // pop %ecx
                0xff, 0xe0, // jmp *%eax
            ],
            relocs: vec![(4, 0, IMAGE_REL_I386_DIR32), (9, 1, IMAGE_REL_I386_REL32)],
            unwind: Vec::new(),
        },
        // x17 has the address of the slot.
        Machine::Arm64 | Machine::Arm64Ec | Machine::Arm64X => TailMerge {
            code: words(&[
                0xa9b3_7bfd, // stp x29, x30, [sp, #-208]!
                0x9100_03fd, // mov x29, sp
                0xa901_07e0, // stp x0, x1, [sp, #16]
                0xa902_0fe2, // stp x2, x3, [sp, #32]
                0xa903_17e4, // stp x4, x5, [sp, #48]
                0xa904_1fe6, // stp x6, x7, [sp, #64]
                0xad02_87e0, // stp q0, q1, [sp, #80]
                0xad03_8fe2, // stp q2, q3, [sp, #112]
                0xad04_97e4, // stp q4, q5, [sp, #144]
                0xad05_9fe6, // stp q6, q7, [sp, #176]
                0xaa11_03e1, // mov x1, x17
                0x9000_0000, // adrp x0, descriptor
                0x9100_0000, // add x0, x0, :lo12:descriptor
                0x9400_0000, // bl __delayLoadHelper2
                0xaa00_03f0, // mov x16, x0
                0xad45_9fe6, // ldp q6, q7, [sp, #176]
                0xad44_97e4, // ldp q4, q5, [sp, #144]
                0xad43_8fe2, // ldp q2, q3, [sp, #112]
                0xad42_87e0, // ldp q0, q1, [sp, #80]
                0xa944_1fe6, // ldp x6, x7, [sp, #64]
                0xa943_17e4, // ldp x4, x5, [sp, #48]
                0xa942_0fe2, // ldp x2, x3, [sp, #32]
                0xa941_07e0, // ldp x0, x1, [sp, #16]
                0xa8cd_7bfd, // ldp x29, x30, [sp], #208
                0xd61f_0200, // br x16
            ]),
            relocs: vec![
                (44, 0, IMAGE_REL_ARM64_PAGEBASE_REL21),
                (48, 0, IMAGE_REL_ARM64_PAGEOFFSET_12A),
                (52, 1, IMAGE_REL_ARM64_BRANCH26),
            ],
            unwind: {
                // 25 instructions, one epilogue, 3 words of codes; the
                // epilogue starts at instruction 23 and has the codes from
                // the tenth on, `save_fplr_x` and `end`.
                let mut data = words(&[25 | 1 << 22 | 3 << 27, 23 | 9 << 22]);
                data.extend([0xe3; 8]); // nop, for the saved arguments
                data.extend([0xe1, 0x99, 0xe4, 0xe4]); // set_fp, save_fplr_x, end
                data
            },
        },
    }
}

/// The head object of a delay-loaded DLL: its descriptor and the code its
/// load thunks share. It refers to `iname_symbol`, which the
/// [tail](self::tail) defines.
///
/// # Errors
///
/// Returns [`Error::Limit`](crate::Error::Limit) if the object does not fit
/// the COFF format.
pub fn head(machine: u16, id: &[u8], iname_symbol: &[u8]) -> Result<Vec<u8>> {
    let target = Machine::or_default(machine);
    let rva = rva_reloc(machine);
    let TailMerge {
        code,
        relocs,
        unwind,
    } = tail_merge(target);
    let size = u32::try_from(code.len()).unwrap_or(0);
    // `grAttrs`: the fields are RVAs.
    let mut descriptor = vec![0u8; DESCRIPTOR_SIZE as usize];
    if let Some(first) = descriptor.first_mut() {
        *first = 1;
    }
    let align = if target.is_pe32() {
        IMAGE_SCN_ALIGN_4BYTES
    } else {
        IMAGE_SCN_ALIGN_8BYTES
    };
    let pointer = target.pointer_size() as usize;
    let mut sections = vec![
        section(
            b".didat$2",
            READ | IMAGE_SCN_ALIGN_4BYTES,
            descriptor,
            vec![(4, 3, rva), (8, 4, rva), (12, 5, rva), (16, 6, rva)],
        ),
        section(b".text", CODE | IMAGE_SCN_ALIGN_16BYTES, code, relocs),
        section(b".data", WRITE | align, vec![0u8; pointer], Vec::new()),
        section(b".didat$5", WRITE | align, Vec::new(), Vec::new()),
        section(b".didat$4", READ | align, Vec::new(), Vec::new()),
    ];
    let mut symbols = vec![
        external(&descriptor_symbol(id), 1),
        external(helper(target), 0),
        external(&tail_merge_symbol(id), 2),
        external(iname_symbol, 0),
        static_symbol(b".data", 3),
        static_symbol(b".didat$5", 4),
        static_symbol(b".didat$4", 5),
    ];
    if !unwind.is_empty() {
        let (entry, relocs) = if target.pdata_entry_size() == 12 {
            let entry = words(&[0, size, 0]);
            (entry, vec![(0, 2, rva), (4, 2, rva), (8, 7, rva)])
        } else {
            (words(&[0, 0]), vec![(0, 2, rva), (4, 7, rva)])
        };
        let flags = READ | IMAGE_SCN_ALIGN_4BYTES;
        sections.push(section(b".xdata", flags, unwind, Vec::new()));
        sections.push(section(b".pdata", flags, entry, relocs));
        symbols.push(static_symbol(b".xdata", 6));
    }
    object(machine, &sections, &symbols)
}

/// The object of one import of a delay-loaded DLL. It defines what
/// [`Import::defines`] says and refers to the [head](self::head)'s
/// `__tailMerge_<id>`.
///
/// # Errors
///
/// Returns [`Error::Limit`](crate::Error::Limit) if the object does not fit
/// the COFF format.
pub fn member(machine: u16, id: &[u8], import: &Import) -> Result<Vec<u8>> {
    let target = Machine::or_default(machine);
    let rva = rva_reloc(machine);
    // Symbols: 0 the load thunk, 1 the hint/name, 2 `__imp_f`, 3 the code
    // the load thunk ends in.
    let (mut code, mut relocs): (Vec<u8>, Vec<Reloc>) = match target {
        Machine::Amd64 => (
            // lea __imp_f(%rip),%rax; jmp __tailMerge
            vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0],
            vec![(3, 2, IMAGE_REL_AMD64_REL32), (8, 3, IMAGE_REL_AMD64_REL32)],
        ),
        Machine::I386 => (
            // mov $__imp_f,%eax; jmp __tailMerge
            vec![0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0, 0x90, 0x90],
            vec![(1, 2, IMAGE_REL_I386_DIR32), (6, 3, IMAGE_REL_I386_REL32)],
        ),
        Machine::Arm64 | Machine::Arm64Ec | Machine::Arm64X => (
            // adrp x17, __imp_f; add x17, x17, :lo12:__imp_f; b __tailMerge
            words(&[0x9000_0011, 0x9100_0231, 0x1400_0000]),
            vec![
                (0, 2, IMAGE_REL_ARM64_PAGEBASE_REL21),
                (4, 2, IMAGE_REL_ARM64_PAGEOFFSET_12A),
                (8, 3, IMAGE_REL_ARM64_BRANCH26),
            ],
        ),
    };
    let jump_at = u32::try_from(code.len()).unwrap_or(0);
    if !import.data {
        // Its relocations are to symbol 2 as well.
        let (jump, jump_relocs) = jump_thunk(machine);
        code.extend(jump);
        relocs.extend(
            jump_relocs
                .into_iter()
                .map(|(at, symbol, kind)| (at.saturating_add(jump_at), symbol, kind)),
        );
    }
    let align = if target.is_pe32() {
        IMAGE_SCN_ALIGN_4BYTES
    } else {
        IMAGE_SCN_ALIGN_8BYTES
    };
    let pointer = target.pointer_size() as usize;
    let (name_entry, name_relocs, hint) = match &import.name {
        ImportName::Ordinal(ordinal) => {
            let entry = if pointer == 4 {
                words(&[0x8000_0000 | u32::from(*ordinal)])
            } else {
                words(&[u32::from(*ordinal), 0x8000_0000])
            };
            (entry, Vec::new(), Vec::new())
        }
        ImportName::Name { hint, name } => (
            vec![0u8; pointer],
            vec![(0, 1, rva)],
            hint_name(*hint, name),
        ),
    };
    let sections = [
        section(b".text", CODE | IMAGE_SCN_ALIGN_4BYTES, code, relocs),
        section(
            b".didat$5",
            WRITE | align,
            vec![0u8; pointer],
            vec![(0, 0, pointer_reloc(target))],
        ),
        section(b".didat$4", READ | align, name_entry, name_relocs),
        section(b".didat$6", READ | IMAGE_SCN_ALIGN_2BYTES, hint, Vec::new()),
    ];
    let mut symbols = vec![
        static_symbol(b".text", 1),
        static_symbol(b".didat$6", 4),
        external(&[b"__imp_".as_slice(), &import.symbol].concat(), 2),
        external(&tail_merge_symbol(id), 0),
    ];
    if !import.data {
        symbols.push(Symbol {
            value: jump_at,
            ..external(&import.symbol, 1)
        });
    }
    object(machine, &sections, &symbols)
}

/// The tail object of a delay-loaded DLL: the terminators of its two tables
/// and its name.
///
/// # Errors
///
/// Returns [`Error::Limit`](crate::Error::Limit) if the object does not fit
/// the COFF format.
pub fn tail(machine: u16, iname_symbol: &[u8], dll_name: &[u8]) -> Result<Vec<u8>> {
    let target = Machine::or_default(machine);
    let align = if target.is_pe32() {
        IMAGE_SCN_ALIGN_4BYTES
    } else {
        IMAGE_SCN_ALIGN_8BYTES
    };
    let pointer = target.pointer_size() as usize;
    let mut name = dll_name.to_vec();
    name.push(0);
    let sections = [
        section(b".didat$4", READ | align, vec![0u8; pointer], Vec::new()),
        section(b".didat$5", WRITE | align, vec![0u8; pointer], Vec::new()),
        section(b".didat$7", READ | IMAGE_SCN_ALIGN_4BYTES, name, Vec::new()),
    ];
    object(machine, &sections, &[external(iname_symbol, 3)])
}

/// Whether a delay import library of `dlltool` before 2.45 is linked in.
///
/// It has its address table in `.idata$5`, which `__delayLoadHelper2` writes
/// to; the section is read-only otherwise.
#[must_use]
pub fn writes_to_idata(files: &[CoffInput<'_>], resolution: &Resolution<'_>) -> bool {
    files.iter().enumerate().any(|(index, file)| {
        let Some(parsed) = file.object() else {
            return false;
        };
        let mut sections = parsed.sections.iter();
        resolution.is_live(FileId::new(index))
            && sections.any(|section| *section.name == *b".idata$5")
            && parsed.globals.iter().any(|global| {
                let name = global.name.bytes();
                let start = name.iter().position(|&byte| byte != b'_').unwrap_or(0);
                matches!(global.kind, GlobalKind::Defined { .. })
                    && name
                        .get(start..)
                        .is_some_and(|name| name.starts_with(b"DELAY_IMPORT_DESCRIPTOR_"))
            })
    })
}

/// A delay import library's DLL: the file, the name of the DLL, and the imports.
type OldLibrary<'a> = (usize, &'a [u8], Vec<Import>);

/// Reads the members of an archive that import a delay-loaded DLL the way
/// GNU's import libraries do.
///
/// `members` are the archive's COFF objects. The result has one entry for
/// each member of an import library for a DLL in `list`: its index in
/// `members`, the DLL and the imports the member makes, none for the ones
/// that hold the directory entry and the terminators.
///
/// # Errors
///
/// Returns [`Error::Malformed`](crate::Error::Malformed) for a member that
/// cannot be read.
pub fn library_imports<'a>(
    members: &[CoffObject<'a>],
    list: &[Vec<u8>],
) -> Result<Vec<OldLibrary<'a>>> {
    let mut dlls = LongImportDlls::new();
    let mut found = Vec::new();
    for (index, member) in members.iter().enumerate() {
        if let Some(member) = classify_long_import(member)? {
            dlls.add(&member);
            found.push((index, member));
        }
    }
    let mut out = Vec::new();
    for (index, member) in found {
        let (dll, imports) = match member {
            LongImportMember::Head { head_symbol, .. } => (dlls.dll_name(head_symbol), Vec::new()),
            LongImportMember::Tail { dll_name, .. } => (Some(dll_name), Vec::new()),
            LongImportMember::Symbol(symbol) => {
                (dlls.dll_name(symbol.head_symbol), symbol_imports(&symbol))
            }
        };
        if let Some(dll) = dll.filter(|dll| is_delayed(list, dll)) {
            out.push((index, dll, imports));
        }
    }
    Ok(out)
}

/// The import a member makes, once for each of its two symbols if these are
/// not named alike.
fn symbol_imports(symbol: &LongImportSymbol<'_>) -> Vec<Import> {
    let slot = symbol
        .imp_symbol
        .strip_prefix(IMP_PREFIX)
        .unwrap_or(symbol.imp_symbol);
    let import = |name: &[u8], data| Import {
        symbol: name.to_vec(),
        name: match symbol.import {
            read::ImportName::Ordinal(ordinal) => ImportName::Ordinal(ordinal),
            read::ImportName::Name { hint, name } => ImportName::Name {
                hint,
                name: name.to_vec(),
            },
        },
        data,
        direct: false,
    };
    match symbol.thunk_symbol {
        Some(thunk) if thunk != slot => vec![import(slot, true), import(thunk, false)],
        thunk => vec![import(slot, thunk.is_none())],
    }
}

/// Whether `list`, the names `--delayload` gives, has `dll`; case does not
/// matter, as on Windows.
#[must_use]
pub fn is_delayed(list: &[Vec<u8>], dll: &[u8]) -> bool {
    list.iter().any(|name| name.eq_ignore_ascii_case(dll))
}

/// What an input made for a delay-loaded DLL holds of its tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// The DLL, in lowercase.
    pub dll: Vec<u8>,
    /// The symbol of an import the import library calls data.
    pub data: Option<Vec<u8>>,
}
