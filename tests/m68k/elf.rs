//! A minimal ELF32 big-endian writer and reader for `tests/m68k.rs`.
//!
//! No m68k assembler is needed to run the suite: the tests describe their
//! relocatable objects as sections, symbols and relocations
//! ([`object`]), with hand-assembled code, and read what qld linked with
//! [`Image`], which knows only what the tests check (sections, dynamic
//! relocations, symbols, `.dynamic`, program headers).

use std::collections::BTreeMap;

pub const SHT_PROGBITS: u32 = 1;
pub const SHT_NOBITS: u32 = 8;
pub const SHF_WRITE: u32 = 1;
pub const SHF_ALLOC: u32 = 2;
pub const SHF_EXECINSTR: u32 = 4;
pub const SHF_TLS: u32 = 0x400;

pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_TLS: u8 = 6;
pub const STT_GNU_IFUNC: u8 = 10;

pub const R_68K_32: u32 = 1;
pub const R_68K_PC16: u32 = 5;
pub const R_68K_GOT32: u32 = 7;
pub const R_68K_GOT32O: u32 = 10;
pub const R_68K_GOT16O: u32 = 11;
pub const R_68K_GOT8O: u32 = 12;
pub const R_68K_PLT32: u32 = 13;
pub const R_68K_PLT32O: u32 = 16;
pub const R_68K_PLT16O: u32 = 17;
pub const R_68K_PLT8O: u32 = 18;
pub const R_68K_COPY: u32 = 19;
pub const R_68K_GLOB_DAT: u32 = 20;
pub const R_68K_JMP_SLOT: u32 = 21;
pub const R_68K_RELATIVE: u32 = 22;
pub const R_68K_TLS_GD16: u32 = 26;
pub const R_68K_TLS_LDM16: u32 = 29;
pub const R_68K_TLS_LDO16: u32 = 32;
pub const R_68K_TLS_IE16: u32 = 35;
pub const R_68K_TLS_LE16: u32 = 38;
pub const R_68K_TLS_DTPMOD32: u32 = 40;
pub const R_68K_TLS_DTPREL32: u32 = 41;
pub const R_68K_TLS_TPREL32: u32 = 42;

pub const DT_NEEDED: u32 = 1;
pub const DT_PLTRELSZ: u32 = 2;
pub const DT_PLTGOT: u32 = 3;
pub const DT_RELAENT: u32 = 9;
pub const DT_PLTREL: u32 = 20;
pub const DT_TEXTREL: u32 = 22;
pub const DT_JMPREL: u32 = 23;
pub const DT_FLAGS: u32 = 30;
pub const DF_STATIC_TLS: u32 = 0x10;

pub const PT_LOAD: u32 = 1;
pub const PT_INTERP: u32 = 3;
pub const PT_TLS: u32 = 7;

/// A relocation of a section being built: `(offset, type, symbol, addend)`.
/// The symbol is one of the object's symbols, or the name of a section for
/// that section's symbol.
pub type Reloc = (u32, u32, &'static str, i32);

/// A section of an object being built.
pub struct Section {
    pub name: &'static str,
    pub flags: u32,
    /// The contents; for `nobits`, only their length counts.
    pub data: Vec<u8>,
    pub nobits: bool,
    pub relocs: Vec<Reloc>,
}

/// Code: `SHF_ALLOC | SHF_EXECINSTR`, contents given in hexadecimal.
pub fn text(code: &str, relocs: Vec<Reloc>) -> Section {
    Section {
        name: ".text",
        flags: SHF_ALLOC | SHF_EXECINSTR,
        data: hex(code),
        nobits: false,
        relocs,
    }
}

/// A writable data section.
pub fn data(name: &'static str, contents: &str, relocs: Vec<Reloc>) -> Section {
    Section {
        name,
        flags: SHF_ALLOC | SHF_WRITE,
        data: hex(contents),
        nobits: false,
        relocs,
    }
}

/// `.tdata` with the given contents.
pub fn tdata(contents: &str) -> Section {
    Section {
        name: ".tdata",
        flags: SHF_ALLOC | SHF_WRITE | SHF_TLS,
        data: hex(contents),
        nobits: false,
        relocs: Vec::new(),
    }
}

/// `.tbss` of `size` bytes.
pub fn tbss(size: usize) -> Section {
    Section {
        name: ".tbss",
        flags: SHF_ALLOC | SHF_WRITE | SHF_TLS,
        data: vec![0; size],
        nobits: true,
        relocs: Vec::new(),
    }
}

/// A symbol of an object being built.
pub struct Symbol {
    pub name: &'static str,
    /// The defining section, or `None` for an undefined symbol.
    pub section: Option<&'static str>,
    pub value: u32,
    pub size: u32,
    pub global: bool,
    pub weak: bool,
    pub kind: u8,
}

/// A global symbol defined at `value` in `section`.
pub fn global(
    name: &'static str,
    section: &'static str,
    value: u32,
    size: u32,
    kind: u8,
) -> Symbol {
    Symbol {
        name,
        section: Some(section),
        value,
        size,
        global: true,
        weak: false,
        kind,
    }
}

/// A local symbol defined at `value` in `section`.
pub fn local(name: &'static str, section: &'static str, value: u32, size: u32, kind: u8) -> Symbol {
    Symbol {
        global: false,
        ..global(name, section, value, size, kind)
    }
}

/// An undefined global symbol.
pub fn undefined(name: &'static str) -> Symbol {
    Symbol {
        name,
        section: None,
        value: 0,
        size: 0,
        global: true,
        weak: false,
        kind: STT_NOTYPE,
    }
}

/// An undefined weak symbol.
pub fn weak_undefined(name: &'static str) -> Symbol {
    Symbol {
        weak: true,
        ..undefined(name)
    }
}

/// An undefined thread-local symbol: `as` gives the symbols of TLS
/// relocations this type.
pub fn undefined_tls(name: &'static str) -> Symbol {
    Symbol {
        kind: STT_TLS,
        ..undefined(name)
    }
}

/// Bytes from hexadecimal digits; spaces are ignored.
pub fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| (b as char).to_digit(16).expect("a hexadecimal digit") as u8)
        .collect();
    assert!(digits.len() % 2 == 0, "odd number of digits in {text:?}");
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

struct Header {
    name: u32,
    kind: u32,
    flags: u32,
    offset: u32,
    size: u32,
    link: u32,
    info: u32,
    align: u32,
    entsize: u32,
}

fn add_name(table: &mut Vec<u8>, name: &str) -> u32 {
    let at = table.len() as u32;
    table.extend_from_slice(name.as_bytes());
    table.push(0);
    at
}

/// An `ET_REL` `EM_68K` object with the given sections and symbols and
/// ELF header flags `e_flags`.
pub fn object(sections: &[Section], symbols: &[Symbol], e_flags: u32) -> Vec<u8> {
    let mut out = vec![0u8; 52];
    let mut shstrtab = vec![0u8];
    let mut strtab = vec![0u8];
    let mut headers: Vec<Header> = Vec::new();
    // Section indices: 1.. for the sections, then `.symtab`, `.strtab`,
    // the `.rela` sections and `.shstrtab`.
    let index_of = |name: &str| {
        sections
            .iter()
            .position(|s| s.name == name)
            .map(|i| i as u32 + 1)
    };
    for section in sections {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let offset = out.len() as u32;
        if !section.nobits {
            out.extend_from_slice(&section.data);
        }
        headers.push(Header {
            name: add_name(&mut shstrtab, section.name),
            kind: if section.nobits {
                SHT_NOBITS
            } else {
                SHT_PROGBITS
            },
            flags: section.flags,
            offset,
            size: section.data.len() as u32,
            link: 0,
            info: 0,
            align: 4,
            entsize: 0,
        });
    }
    // The symbol table: the null symbol, one symbol per section, the
    // locals, then the globals.
    let mut symtab = vec![0u8; 16];
    let mut symbol_index: BTreeMap<&str, u32> = BTreeMap::new();
    let mut count = 1u32;
    for (i, section) in sections.iter().enumerate() {
        symtab.extend_from_slice(&[0; 12]);
        symtab.extend_from_slice(&[3, 0]);
        symtab.extend_from_slice(&(i as u16 + 1).to_be_bytes());
        symbol_index.insert(section.name, count);
        count += 1;
    }
    let mut first_global = count;
    for pass_global in [false, true] {
        for symbol in symbols.iter().filter(|s| s.global == pass_global) {
            let shndx = match symbol.section {
                Some(name) => index_of(name).expect("the symbol's section") as u16,
                None => 0,
            };
            symtab.extend_from_slice(&add_name(&mut strtab, symbol.name).to_be_bytes());
            symtab.extend_from_slice(&symbol.value.to_be_bytes());
            symtab.extend_from_slice(&symbol.size.to_be_bytes());
            symtab.push((u8::from(symbol.global) + u8::from(symbol.weak)) << 4 | symbol.kind);
            symtab.push(0);
            symtab.extend_from_slice(&shndx.to_be_bytes());
            symbol_index.insert(symbol.name, count);
            count += 1;
        }
        if !pass_global {
            first_global = count;
        }
    }
    let symtab_index = sections.len() as u32 + 1;
    let mut tables: Vec<(Header, Vec<u8>)> = vec![
        (
            Header {
                name: add_name(&mut shstrtab, ".symtab"),
                kind: 2,
                flags: 0,
                offset: 0,
                size: 0,
                link: symtab_index + 1,
                info: first_global,
                align: 4,
                entsize: 16,
            },
            symtab,
        ),
        (
            Header {
                name: add_name(&mut shstrtab, ".strtab"),
                kind: 3,
                flags: 0,
                offset: 0,
                size: 0,
                link: 0,
                info: 0,
                align: 1,
                entsize: 0,
            },
            strtab,
        ),
    ];
    for (i, section) in sections.iter().enumerate() {
        if section.relocs.is_empty() {
            continue;
        }
        let mut rela = Vec::new();
        for &(offset, r_type, symbol, addend) in &section.relocs {
            let symbol = *symbol_index
                .get(symbol)
                .unwrap_or_else(|| panic!("no symbol {symbol}"));
            rela.extend_from_slice(&offset.to_be_bytes());
            rela.extend_from_slice(&(symbol << 8 | r_type).to_be_bytes());
            rela.extend_from_slice(&addend.to_be_bytes());
        }
        tables.push((
            Header {
                name: add_name(&mut shstrtab, &format!(".rela{}", section.name)),
                kind: 4,
                // SHF_INFO_LINK
                flags: 0x40,
                offset: 0,
                size: 0,
                link: symtab_index,
                info: i as u32 + 1,
                align: 4,
                entsize: 12,
            },
            rela,
        ));
    }
    let shstrtab_name = add_name(&mut shstrtab, ".shstrtab");
    tables.push((
        Header {
            name: shstrtab_name,
            kind: 3,
            flags: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
        },
        shstrtab,
    ));
    for (mut header, contents) in tables {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        header.offset = out.len() as u32;
        header.size = contents.len() as u32;
        out.extend_from_slice(&contents);
        headers.push(header);
    }
    while out.len() % 4 != 0 {
        out.push(0);
    }
    let shoff = out.len() as u32;
    out.extend_from_slice(&[0; 40]);
    for header in &headers {
        for word in [
            header.name,
            header.kind,
            header.flags,
            0,
            header.offset,
            header.size,
            header.link,
            header.info,
            header.align,
            header.entsize,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
    }
    let shnum = headers.len() as u16 + 1;
    let mut ehdr = Vec::with_capacity(52);
    // ELFCLASS32, ELFDATA2MSB, EV_CURRENT.
    ehdr.extend_from_slice(b"\x7fELF\x01\x02\x01");
    ehdr.extend_from_slice(&[0; 9]);
    // ET_REL, EM_68K.
    ehdr.extend_from_slice(&1u16.to_be_bytes());
    ehdr.extend_from_slice(&4u16.to_be_bytes());
    for word in [1, 0, 0, shoff, e_flags] {
        ehdr.extend_from_slice(&word.to_be_bytes());
    }
    for half in [52, 0, 0, 40, shnum, shnum - 1] {
        ehdr.extend_from_slice(&half.to_be_bytes());
    }
    out[..52].copy_from_slice(&ehdr);
    out
}

/// A section header of a linked image.
#[derive(Clone, Debug)]
pub struct SectionHeader {
    pub name: String,
    pub kind: u32,
    pub addr: u32,
    pub offset: u32,
    pub size: u32,
    pub link: u32,
    pub align: u32,
    pub entsize: u32,
}

/// A dynamic relocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rela {
    pub offset: u32,
    pub r_type: u32,
    /// The symbol's name; empty for symbol 0.
    pub symbol: String,
    pub addend: i32,
}

/// A symbol of `.dynsym` or `.symtab`.
#[derive(Clone, Debug)]
pub struct ImageSymbol {
    pub name: String,
    pub value: u32,
    pub size: u32,
    pub kind: u8,
    pub shndx: u16,
}

/// A program header.
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub kind: u32,
    pub offset: u32,
    pub vaddr: u32,
    pub filesz: u32,
    pub memsz: u32,
}

/// A linked ELF32 big-endian image.
pub struct Image {
    pub bytes: Vec<u8>,
    pub e_type: u16,
    pub machine: u16,
    pub flags: u32,
    pub entry: u32,
    pub sections: Vec<SectionHeader>,
    pub segments: Vec<Segment>,
}

impl Image {
    pub fn parse(bytes: Vec<u8>) -> Self {
        assert_eq!(
            bytes.get(..7),
            Some(&b"\x7fELF\x01\x02\x01"[..]),
            "not ELF32 BE"
        );
        let half = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        let word = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let phoff = word(28) as usize;
        let shoff = word(32) as usize;
        let (phentsize, phnum) = (half(42) as usize, half(44) as usize);
        let (shentsize, shnum, shstrndx) =
            (half(46) as usize, half(48) as usize, half(50) as usize);
        let segments = (0..phnum)
            .map(|i| {
                let at = phoff + i * phentsize;
                Segment {
                    kind: word(at),
                    offset: word(at + 4),
                    vaddr: word(at + 8),
                    filesz: word(at + 16),
                    memsz: word(at + 20),
                }
            })
            .collect();
        let raw: Vec<(u32, SectionHeader)> = (0..shnum)
            .map(|i| {
                let at = shoff + i * shentsize;
                (
                    word(at),
                    SectionHeader {
                        name: String::new(),
                        kind: word(at + 4),
                        addr: word(at + 12),
                        offset: word(at + 16),
                        size: word(at + 20),
                        link: word(at + 24),
                        align: word(at + 32),
                        entsize: word(at + 36),
                    },
                )
            })
            .collect();
        let names = raw[shstrndx].1.offset as usize;
        let sections = raw
            .iter()
            .map(|(name, header)| SectionHeader {
                name: string_at(&bytes, names + *name as usize),
                ..header.clone()
            })
            .collect();
        Self {
            e_type: half(16),
            machine: half(18),
            flags: word(36),
            entry: word(24),
            sections,
            segments,
            bytes,
        }
    }

    pub fn find(&self, name: &str) -> Option<&SectionHeader> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn section(&self, name: &str) -> &SectionHeader {
        self.find(name)
            .unwrap_or_else(|| panic!("no section {name}"))
    }

    /// The file contents of a section.
    pub fn contents(&self, name: &str) -> &[u8] {
        let section = self.section(name);
        &self.bytes[section.offset as usize..(section.offset + section.size) as usize]
    }

    /// The file offset of the byte loaded at `address`.
    fn offset_of(&self, address: u32) -> usize {
        let segment = self
            .segments
            .iter()
            .find(|s| s.kind == PT_LOAD && address >= s.vaddr && address - s.vaddr < s.filesz)
            .unwrap_or_else(|| panic!("0x{address:x} is not in the file"));
        (segment.offset + (address - segment.vaddr)) as usize
    }

    /// The big-endian longword at `address`.
    pub fn long(&self, address: u32) -> u32 {
        let at = self.offset_of(address);
        u32::from_be_bytes(self.bytes[at..at + 4].try_into().unwrap())
    }

    /// The big-endian word at `address`.
    pub fn word(&self, address: u32) -> u16 {
        let at = self.offset_of(address);
        u16::from_be_bytes(self.bytes[at..at + 2].try_into().unwrap())
    }

    /// The symbols of table `name` (`.dynsym` or `.symtab`).
    pub fn symbols(&self, name: &str) -> Vec<ImageSymbol> {
        let Some(table) = self.find(name) else {
            return Vec::new();
        };
        let strings = self.sections[table.link as usize].offset as usize;
        self.contents(name)
            .as_chunks::<16>()
            .0
            .iter()
            .map(|entry| ImageSymbol {
                name: string_at(
                    &self.bytes,
                    strings + u32::from_be_bytes(entry[..4].try_into().unwrap()) as usize,
                ),
                value: u32::from_be_bytes(entry[4..8].try_into().unwrap()),
                size: u32::from_be_bytes(entry[8..12].try_into().unwrap()),
                kind: entry[12] & 0xf,
                shndx: u16::from_be_bytes(entry[14..16].try_into().unwrap()),
            })
            .collect()
    }

    /// The symbol `name` of `.symtab`.
    pub fn symbol(&self, name: &str) -> ImageSymbol {
        self.symbols(".symtab")
            .into_iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no symbol {name}"))
    }

    /// The relocations of dynamic relocation section `name`; none when the
    /// section does not exist.
    pub fn relocs(&self, name: &str) -> Vec<Rela> {
        if self.find(name).is_none() {
            return Vec::new();
        }
        let dynsym = self.symbols(".dynsym");
        self.contents(name)
            .as_chunks::<12>()
            .0
            .iter()
            .map(|entry| {
                let info = u32::from_be_bytes(entry[4..8].try_into().unwrap());
                Rela {
                    offset: u32::from_be_bytes(entry[..4].try_into().unwrap()),
                    r_type: info & 0xff,
                    symbol: dynsym[(info >> 8) as usize].name.clone(),
                    addend: i32::from_be_bytes(entry[8..12].try_into().unwrap()),
                }
            })
            .collect()
    }

    /// `.rela.dyn` and `.rela.plt` together.
    pub fn dynamic_relocs(&self) -> Vec<Rela> {
        let mut all = self.relocs(".rela.dyn");
        all.extend(self.relocs(".rela.plt"));
        all
    }

    /// The dynamic relocation that applies at `address`.
    pub fn reloc_at(&self, address: u32) -> Option<Rela> {
        self.dynamic_relocs()
            .into_iter()
            .find(|r| r.offset == address)
    }

    /// The `(tag, value)` entries of `.dynamic`, up to `DT_NULL`.
    pub fn dynamic(&self) -> Vec<(u32, u32)> {
        self.contents(".dynamic")
            .as_chunks::<8>()
            .0
            .iter()
            .map(|entry| {
                (
                    u32::from_be_bytes(entry[..4].try_into().unwrap()),
                    u32::from_be_bytes(entry[4..].try_into().unwrap()),
                )
            })
            .take_while(|(tag, _)| *tag != 0)
            .collect()
    }

    /// The value of the first `.dynamic` entry with `tag`.
    pub fn dynamic_tag(&self, tag: u32) -> Option<u32> {
        self.dynamic()
            .into_iter()
            .find(|(t, _)| *t == tag)
            .map(|(_, v)| v)
    }

    /// The string a `.dynamic` entry's value names in `.dynstr`.
    pub fn dynamic_string(&self, value: u32) -> String {
        string_at(
            &self.bytes,
            (self.section(".dynstr").offset + value) as usize,
        )
    }

    pub fn segment(&self, kind: u32) -> Option<Segment> {
        self.segments.iter().copied().find(|s| s.kind == kind)
    }
}

fn string_at(bytes: &[u8], at: usize) -> String {
    let end = bytes[at..].iter().position(|b| *b == 0).unwrap_or(0);
    String::from_utf8_lossy(&bytes[at..at + end]).into_owned()
}
