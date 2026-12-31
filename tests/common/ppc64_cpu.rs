//! An interpreter for the little PowerPC64 code qld's PowerPC64 tests need
//! to run without qemu: integer loads and stores, calls, and the prologues,
//! stubs and thunks around them. The byte order is that of the reader the
//! test gives it.

use std::collections::BTreeMap;

/// A processor running an image that `word` and `dword` read.
pub struct Cpu<'e> {
    word: Box<dyn Fn(u64) -> Option<u32> + 'e>,
    dword: Box<dyn Fn(u64) -> Option<u64> + 'e>,
    /// The doublewords written, or relocated, over the image.
    pub memory: BTreeMap<u64, u64>,
    pub gpr: [u64; 32],
    pub lr: u64,
    pub ctr: u64,
}

impl<'e> Cpu<'e> {
    pub fn new(
        word: Box<dyn Fn(u64) -> Option<u32> + 'e>,
        dword: Box<dyn Fn(u64) -> Option<u64> + 'e>,
    ) -> Self {
        Self {
            word,
            dword,
            memory: BTreeMap::new(),
            gpr: [0; 32],
            lr: 0,
            ctr: 0,
        }
    }

    fn word_at(&self, address: u64) -> Option<u32> {
        (self.word)(address)
    }

    /// The doubleword at `address`.
    pub fn load(&self, address: u64) -> u64 {
        assert_eq!(address % 8, 0, "unaligned load at {address:#x}");
        let stored = self.memory.get(&address).copied();
        stored
            .or_else(|| (self.dword)(address))
            .unwrap_or_else(|| panic!("load of unmapped {address:#x}"))
    }

    /// Executes the instruction at `pc` and returns the next one's address.
    pub fn step(&mut self, pc: u64) -> u64 {
        let insn = self
            .word_at(pc)
            .unwrap_or_else(|| panic!("jump to {pc:#x}"));
        let field = |shift: u32| (insn >> shift & 31) as usize;
        let (rt, ra, rb) = (field(21), field(16), field(11));
        let signed = i64::from(insn as u16 as i16);
        let base = if ra == 0 { 0 } else { self.gpr[ra] };
        let mut next = pc + 4;
        match insn >> 26 {
            14 => self.gpr[rt] = base.wrapping_add_signed(signed),
            15 => self.gpr[rt] = base.wrapping_add_signed(signed << 16),
            16 if insn == 0x429f_0005 => self.lr = next,
            18 => {
                let distance = i64::from((insn & 0x03ff_fffc) << 6 >> 6);
                let distance = (distance << 38) >> 38;
                if insn & 1 != 0 {
                    self.lr = next;
                }
                next = pc.wrapping_add_signed(distance);
            }
            19 => {
                let target = match insn {
                    0x4e80_0020 => self.lr,
                    0x4e80_0420 | 0x4e80_0421 => self.ctr,
                    _ => panic!("{pc:#x}: {insn:#010x}"),
                };
                if insn & 1 != 0 {
                    self.lr = next;
                }
                next = target;
            }
            24 if insn == 0x6000_0000 => {}
            31 => match insn & 0x7fe {
                0x214 => self.gpr[rt] = self.gpr[ra].wrapping_add(self.gpr[rb]),
                0x278 => self.gpr[ra] = self.gpr[rt] ^ self.gpr[rb],
                0x378 => self.gpr[ra] = self.gpr[rt] | self.gpr[rb],
                0x2a6 if insn & 0x001f_f800 == 0x0008_0000 => self.gpr[rt] = self.lr,
                0x3a6 if insn & 0x001f_f800 == 0x0008_0000 => self.lr = self.gpr[rt],
                0x3a6 if insn & 0x001f_f800 == 0x0009_0000 => self.ctr = self.gpr[rt],
                _ => panic!("{pc:#x}: {insn:#010x}"),
            },
            58 if insn & 3 == 0 => {
                self.gpr[rt] = self.load(base.wrapping_add_signed(signed));
            }
            58 if insn & 3 == 1 => {
                let address = base.wrapping_add_signed(signed & !3);
                self.gpr[rt] = self.load(address);
                self.gpr[ra] = address;
            }
            62 => {
                let address = base.wrapping_add_signed(signed & !3);
                self.memory.insert(address, self.gpr[rt]);
                if insn & 3 == 1 {
                    self.gpr[ra] = address;
                }
            }
            _ => panic!("{pc:#x}: {insn:#010x}"),
        }
        next
    }
}
