//! Hunk object files, written longword by longword.
//!
//! No assembler or librarian that writes them is available (vasm and vlink
//! have no public download), so the tests spell the files out, and check
//! that `hunktool` reads them the way they are meant.

pub const CODE: u32 = 1001;
pub const DATA: u32 = 1002;
pub const BSS: u32 = 1003;
pub const RELOC32: u32 = 1004;
pub const DREL32: u32 = 1015;
pub const DREL16: u32 = 1016;
pub const DREL8: u32 = 1017;
pub const CHIP: u32 = 1 << 30;

pub const EXT_DEF: u32 = 1;
pub const EXT_ABS: u32 = 2;
pub const EXT_REF32: u32 = 129;
pub const EXT_COMMON: u32 = 130;
pub const EXT_REF16: u32 = 131;
pub const EXT_REF8: u32 = 132;
pub const EXT_REL32: u32 = 136;
pub const EXT_DEXT32: u32 = 133;
pub const EXT_DEXT16: u32 = 134;
pub const EXT_DEXT8: u32 = 135;
pub const EXT_ABS16: u32 = 138;

/// A file being built.
#[derive(Clone, Default)]
pub struct File(pub Vec<u8>);

impl File {
    pub fn long(&mut self, value: u32) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub fn word(&mut self, value: u16) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// A name with `kind` in the high byte of its length longword.
    pub fn name(&mut self, kind: u32, name: &str) -> &mut Self {
        self.long(kind << 24 | name.len().div_ceil(4) as u32);
        self.0.extend_from_slice(name.as_bytes());
        self.pad()
    }

    pub fn pad(&mut self) -> &mut Self {
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    /// `HUNK_UNIT`.
    pub fn unit(&mut self, name: &str) -> &mut Self {
        self.long(999).name(0, name)
    }

    /// `HUNK_NAME`, then a hunk with contents, up to its first block.
    pub fn hunk(&mut self, name: &str, kind: u32, words: &[u16]) -> &mut Self {
        self.long(1000).name(0, name);
        self.long(kind).long(words.len().div_ceil(2) as u32);
        for word in words {
            self.word(*word);
        }
        self.pad()
    }

    /// The same for `HUNK_BSS`.
    pub fn bss(&mut self, name: &str, kind: u32, longs: u32) -> &mut Self {
        self.long(1000).name(0, name);
        self.long(BSS | kind).long(longs)
    }

    /// One relocation block with longword offsets into one hunk.
    pub fn relocs(&mut self, block: u32, target: u32, offsets: &[u32]) -> &mut Self {
        self.long(block).long(offsets.len() as u32).long(target);
        for offset in offsets {
            self.long(*offset);
        }
        self.long(0)
    }

    /// `HUNK_EXT`: definitions (their value) and references (offsets).
    pub fn ext(&mut self, entries: &[(u32, &str, &[u32])]) -> &mut Self {
        self.long(1007);
        for (kind, name, values) in entries {
            self.name(*kind, name);
            match *kind {
                EXT_DEF | EXT_ABS => {
                    self.long(values[0]);
                }
                EXT_COMMON => {
                    self.long(values[0]).long(values.len() as u32 - 1);
                    for offset in &values[1..] {
                        self.long(*offset);
                    }
                }
                _ => {
                    self.long(values.len() as u32);
                    for offset in *values {
                        self.long(*offset);
                    }
                }
            }
        }
        self.long(0)
    }

    /// `HUNK_END`.
    pub fn end(&mut self) -> &mut Self {
        self.long(1010)
    }
}

/// The main module of a program that exits with 42: it loads 30 through a
/// pointer in its chip data hunk, calls `add12` in another module, and
/// passes the sum through a bss hunk. It exports `start` and refers to
/// itself, to `add12` and to `result` in every way a program does.
pub fn main_unit() -> File {
    let mut file = File::default();
    file.unit("main.o")
        .hunk(
            "CODE",
            CODE,
            &[
                0x2079, 0, 0,      // movea.l pointer,a0      (hunk 1)
                0x2010, //       move.l (a0),d0
                0x6100, 0, //    bsr.w add12             (another module)
                0x23c0, 0, 0,      // move.l d0,result        (hunk 2)
                0x7000, //       moveq #0,d0
                0x2039, 0, 0,      // move.l result,d0
                0x4e75, //       rts
            ],
        )
        .relocs(RELOC32, 1, &[2])
        .relocs(RELOC32, 2, &[14, 22])
        .ext(&[(EXT_DEF, "start", &[0]), (EXT_REF16, "add12", &[10])])
        // HUNK_SYMBOL: the export again, and a local label.
        .long(1008)
        .name(0, "start")
        .long(0)
        .name(0, "back")
        .long(12)
        .long(0)
        .end()
        .hunk("DATA", DATA | CHIP, &[0, 4, 0, 30])
        .relocs(RELOC32, 1, &[0])
        // HUNK_DEBUG: skipped.
        .long(1009)
        .long(3)
        .long(0)
        .long(u32::from_be_bytes(*b"TEST"))
        .long(0xdead_beef)
        .end()
        .bss("BSS", 0, 1)
        .end();
    file
}

/// `add12`, with an 8-bit branch to `tail`, whose hunk adds an absolute
/// symbol of the module `twelve`.
pub fn add_unit() -> File {
    let mut file = File::default();
    file.unit("add12.o")
        // bra.b tail: the field holds the addend, -1 because the branch
        // counts from the word after the opcode.
        .hunk("CODE", CODE, &[0x60ff, 0x4e71])
        .ext(&[(EXT_DEF, "add12", &[0]), (EXT_REF8, "tail", &[1])])
        .end();
    file
}

/// `tail`: adds the absolute symbol `twelve` and returns.
pub fn tail_unit() -> File {
    let mut file = File::default();
    file.unit("tail.o")
        .hunk("CODE", CODE, &[0xd0bc, 0, 0, 0x4e75]) // add.l #twelve,d0; rts
        .ext(&[(EXT_DEF, "tail", &[0]), (EXT_REF32, "twelve", &[2])])
        .end();
    file
}

/// Defines `twelve`, and has a base-relative relocation of its own only in
/// the unused module after it.
pub fn twelve_unit() -> File {
    let mut file = File::default();
    file.unit("twelve.o")
        .hunk("CODE", CODE, &[])
        .ext(&[(EXT_ABS, "twelve", &[12])])
        .end();
    file
}

/// A program that exits with 42 through small data: startup code that
/// points `a4` at it and clears its uninitialized part, 10 of its own data,
/// `twenty` of another module and the 12 that `helper` there adds to
/// `count`, which is in its bss.
pub fn small_program() -> File {
    let mut file = File::default();
    file.unit("main.o")
        .hunk(
            "CODE",
            CODE,
            &[
                0x2f0c, //          move.l a4,-(sp)
                0x49f9, 0, 0, // lea _LinkerDB,a4
                0x41f9, 0, 0, // lea ___BSSBAS,a0
                0x303c, 0,      // move.w #__BSS_LEN,d0
                0x5340, //          subq.w #1,d0
                0x4298, //          clr.l (a0)+
                0x51c8, 0xfffc, // dbf d0,.-2
                0x203c, 0, 0, // move.l #ten-_LinkerDB,d0
                0x2034, 0x0800, // move.l 0(a4,d0.l),d0
                0xd0ac, 0, // add.l twenty(a4),d0
                0x4eb9, 0, 0, // jsr helper
                0xd1ac, 4, // add.l d0,count(a4)
                0x202c, 4,      // move.l count(a4),d0
                0x285f, //          movea.l (sp)+,a4
                0x4e75, //          rts
            ],
        )
        .relocs(DREL32, 1, &[28])
        .relocs(DREL16, 2, &[48, 52])
        .ext(&[
            (EXT_REF32, "_LinkerDB", &[4]),
            (EXT_REF32, "___BSSBAS", &[10]),
            (EXT_ABS16, "__BSS_LEN", &[16]),
            (EXT_DEXT16, "twenty", &[38]),
            (EXT_REF32, "helper", &[42]),
        ])
        .end()
        .hunk("__MERGED", DATA, &[0, 10])
        .end()
        .bss("__MERGED", 0, 2)
        .ext(&[(EXT_DEF, "count", &[4])])
        .end();
    file
}

/// Everything about small data in one module that links on its own, for
/// `tests/corrupt.rs`.
pub fn small_unit() -> File {
    let mut file = File::default();
    file.unit("smalldata.o")
        .hunk(
            "CODE",
            CODE,
            &[0x49f9, 0, 0, 0x202c, 0, 0x202c, 0, 0x202c, 0, 0, 0, 0x4e75],
        )
        .relocs(DREL16, 1, &[8])
        .relocs(DREL32, 2, &[18])
        .ext(&[
            (EXT_DEF, "small", &[0]),
            (EXT_REF32, "_LinkerDB", &[2]),
            (EXT_DEXT16, "space", &[12]),
            (EXT_DEXT16, "named", &[16]),
        ])
        .end()
        .hunk("__MERGED", DATA, &[0, 1])
        .end()
        .bss("__MERGED", 0, 2)
        .ext(&[(EXT_DEF, "space", &[4])])
        .end()
        .hunk("data", DATA, &[0, 2])
        .ext(&[(EXT_DEF, "named", &[0])])
        .end();
    file
}

/// A module no program here uses, with base-relative data.
pub fn small_data_unit() -> File {
    let mut file = File::default();
    file.unit("small.o")
        .hunk("CODE", CODE, &[0x202c, 0, 0x4e75, 0])
        .relocs(DREL16, 1, &[2])
        .ext(&[(EXT_DEF, "small", &[0])])
        .end()
        .hunk("__MERGED", DATA, &[0, 1])
        .end();
    file
}

/// A library of concatenated modules.
pub fn library() -> File {
    let mut file = File::default();
    for unit in [small_data_unit(), twelve_unit(), tail_unit(), add_unit()] {
        file.0.extend(unit.0);
    }
    file
}

/// The same modules, without the small data one, as `HUNK_LIB` and
/// `HUNK_INDEX`: definitions are only in the index.
pub fn indexed_library() -> File {
    let mut strings: Vec<u8> = vec![0, 0];
    let mut string = |name: &str| {
        let at = strings.len() as u16;
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        // A 16-bit reference names the zero byte before the string.
        strings.push(0);
        at
    };
    let mut hunks = File::default();
    let mut index = File::default();
    let code = string("CODE");
    // (unit, code, reference, its type, offset, definition, its type, value)
    type Module<'a> = (
        &'a str,
        &'a [u16],
        Option<(&'a str, u32, u32)>,
        &'a str,
        u32,
        u16,
    );
    let modules: [Module<'_>; 3] = [
        ("twelve.o", &[], None, "twelve", EXT_ABS, 12),
        (
            "tail.o",
            &[0xd0bc, 0, 0, 0x4e75],
            Some(("twelve", EXT_REF32, 2)),
            "tail",
            EXT_DEF,
            0,
        ),
        (
            "add12.o",
            &[0x60ff, 0x4e71],
            Some(("tail", EXT_REF8, 1)),
            "add12",
            EXT_DEF,
            0,
        ),
    ];
    for (unit, words, reference, definition, kind, value) in modules {
        let begin = (hunks.0.len() / 4) as u16;
        hunks.long(CODE).long(words.len().div_ceil(2) as u32);
        for word in words {
            hunks.word(*word);
        }
        if let Some((name, kind, offset)) = reference {
            hunks.ext(&[(kind, name, &[offset])]);
        }
        hunks.end();
        index.word(string(unit)).word(begin).word(1);
        index
            .word(code)
            .word(words.len().div_ceil(2) as u16)
            .word(CODE as u16);
        match reference {
            Some((name, kind, _)) => {
                let name = string(name) - u16::from(kind != EXT_REF32);
                index.word(1).word(name);
            }
            None => {
                index.word(0);
            }
        }
        index
            .word(1)
            .word(string(definition))
            .word(value)
            .word(kind as u16);
    }
    let mut file = File::default();
    file.long(1018).long((hunks.0.len() / 4) as u32);
    file.0.extend(&hunks.0);
    let mut body = File::default();
    body.word(strings.len() as u16);
    body.0.extend(&strings);
    body.0.extend(&index.0);
    body.pad();
    file.long(1019).long((body.0.len() / 4) as u32);
    file.0.extend(&body.0);
    file
}

/// A regular `ar` archive with short member names and no index.
pub fn ar(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        let name = format!("{name}/");
        out.extend_from_slice(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                0,
                0,
                0,
                644,
                data.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(data);
        if out.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}
