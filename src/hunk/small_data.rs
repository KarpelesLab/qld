//! Small data: the one hunk that code addresses relative to `a4`.
//!
//! Amiga compilers keep a pointer into their data in `a4`, so that a
//! 16-bit displacement reaches a variable (`move.l value(a4),d0`). The
//! object files say so with base-relative relocations (`HUNK_DREL32`,
//! `16` and `8`, and the `EXT_DEXT*` references), whose value is the
//! distance from that pointer: `S + A - (start of the small data + `
//! [`BASE_OFFSET`]`)`. Nothing of it is left in the load file. The rules are
//! those of the vlink, SAS/C (slink) and DICE (dlink) manuals:
//!
//! - **One hunk.** All sections named `__MERGED`, `.sdata` or `.sbss`, and
//!   all that a base-relative relocation refers to together with the others
//!   of their name, are merged into one hunk, whatever their type
//!   ([`place`]). The uninitialized ones come last, so that they are the
//!   part of the hunk's allocation that its block does not store. Common
//!   symbols join them when a base-relative reference names one. With a
//!   linker script the hunk is the first output section that holds any of
//!   these, and nothing is moved.
//! - **`_LinkerDB`** is the value for `a4` (`lea _LinkerDB,a4`).
//! - **Startup code** clears the uninitialized part, which it finds through
//!   the symbols in [`SYMBOLS`]. They are defined only where an input
//!   refers to them and none defines them.

#![deny(clippy::arithmetic_side_effects)]

use crate::elf::arch::m68k::{R_HUNK_DREL8, R_HUNK_DREL16, R_HUNK_DREL32};
use crate::elf::defined::{LinkerSymbols, Value};
use crate::elf::layout::{Layout, Member};
use crate::elf::place::{OutputSection, Placement};
use crate::elf::read::ElfFormat;
use crate::elf::read::consts::{SHF_ALLOC, SHF_EXECINSTR, SHT_NOBITS};
use crate::elf::refs::{Def, Refs, Target};
use crate::elf::rules::Synthetic;
use crate::elf::sections::NONE;
use crate::elf::values::Addresses;
use crate::error::{Error, Result};

use super::memory;

/// Where the base pointer is in the small data hunk: 32766 bytes in, so
/// that signed 16-bit displacements reach nearly 64 KiB of it, and an even
/// address.
pub const BASE_OFFSET: u64 = 0x7ffe;

/// The largest small data hunk: the whole address space of a 68000.
const MAX_SIZE: u64 = 1 << 24;

/// What a linker-defined small data symbol stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Symbol {
    /// The base pointer.
    Base,
    /// The start of the hunk, and of its initialized part.
    Start,
    /// Longwords of initialized data.
    DataLength,
    /// The start of the uninitialized part.
    Bss,
    /// Longwords of uninitialized data.
    BssLength,
    /// Whether the program is linked as a resident one, which qld does not
    /// do.
    Resident,
}

impl Symbol {
    /// Whether it is an address in the hunk, and not a number.
    #[must_use]
    pub fn is_address(self) -> bool {
        matches!(self, Self::Base | Self::Start | Self::Bss)
    }

    /// Its value in a link whose small data is at `range`.
    #[must_use]
    pub fn value(self, range: Option<Range>) -> u64 {
        let Some(range) = range else { return 0 };
        match self {
            Self::Base => range.base(),
            Self::Start => range.start,
            Self::DataLength => range.bss.saturating_sub(range.start).div_ceil(4),
            Self::Bss => range.bss,
            Self::BssLength => range.end.saturating_sub(range.bss).div_ceil(4),
            Self::Resident => 0,
        }
    }
}

/// The symbols, as assembler names.
///
/// The vlink manual writes `__BSSBAS` and `__BSSLEN` with two underscores,
/// C code that uses those names has three.
pub const SYMBOLS: &[(&str, Symbol)] = &[
    ("_LinkerDB", Symbol::Base),
    // SAS/C and StormC.
    ("__BSSBAS", Symbol::Bss),
    ("___BSSBAS", Symbol::Bss),
    ("__BSSLEN", Symbol::BssLength),
    ("___BSSLEN", Symbol::BssLength),
    // DICE.
    ("__ABSOLUTE_BAS", Symbol::Start),
    ("__DATA_BAS", Symbol::Start),
    ("__DATA_LEN", Symbol::DataLength),
    ("__BSS_LEN", Symbol::BssLength),
    ("__RESIDENT", Symbol::Resident),
];

/// Where the small data hunk is in the laid-out image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    /// Its start.
    pub start: u64,
    /// The start of the uninitialized part, on a longword.
    pub bss: u64,
    /// Its end.
    pub end: u64,
    /// The output section, as [`Placement::small_data`].
    pub output: u32,
}

impl Range {
    /// The range of the output section [`place`] chose. Its uninitialized
    /// part is what follows the last initialized section.
    #[must_use]
    pub fn of<F: ElfFormat>(
        refs: &Refs<'_, '_, F>,
        layout: &Layout<'_>,
        placement: &Placement<'_>,
    ) -> Option<Self> {
        let output = placement.small_data?;
        let section = layout.sections.iter().find(|s| s.output == output)?;
        let end = section.addr.wrapping_add(section.size);
        let initialized = |member: Member| match member {
            Member::Input(id) => refs
                .sections
                .locate(id)
                .and_then(|(file, index)| refs.files.get(file)?.object.as_ref()?.section(index))
                .is_some_and(|s| s.header.sh_type != SHT_NOBITS),
            Member::Synthetic(kind) => !matches!(kind, Synthetic::Common | Synthetic::DynBss),
            Member::Merge(_) | Member::TocGot(_) => true,
        };
        let data = section
            .members
            .iter()
            .rev()
            .find(|placed| initialized(placed.member))
            .map_or(0, |placed| placed.offset.saturating_add(placed.size));
        // An odd end of the data belongs to its last longword.
        let bss = data.checked_next_multiple_of(4).unwrap_or(data);
        Some(Self {
            start: section.addr,
            bss: section.addr.wrapping_add(bss).min(end),
            end,
            output,
        })
    }

    /// The base pointer.
    #[must_use]
    pub fn base(self) -> u64 {
        self.start.wrapping_add(BASE_OFFSET)
    }

    /// Whether `address` is in the hunk.
    #[must_use]
    pub fn contains(self, address: u64) -> bool {
        (self.start..self.end).contains(&address)
    }

    /// Refuses a hunk that would make the image unreasonably large: the
    /// uninitialized part takes memory while linking.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`].
    pub fn check(self) -> Result<()> {
        let size = self.end.saturating_sub(self.start);
        if size > MAX_SIZE {
            return Err(Error::Limit(format!(
                "the small data hunk has {size} bytes, more than a 68000 can address"
            )));
        }
        Ok(())
    }
}

/// Whether relocation type `r_type` is relative to the small data base.
#[must_use]
pub fn is_base_relative(r_type: u32) -> bool {
    matches!(r_type, R_HUNK_DREL32 | R_HUNK_DREL16 | R_HUNK_DREL8)
}

/// The base pointer for a base-relative reference to `target`, or why there
/// can be none.
pub(crate) fn base_for<F: ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    linker: &LinkerSymbols,
    target: &Target,
) -> core::result::Result<u64, &'static str> {
    const ELSEWHERE: &str = "is base-relative, but its target is not in the small data hunk";
    let Some(range) = addresses.small_data else {
        return Err("is base-relative, but this output has no small data hunk");
    };
    let inside = match target.def {
        Def::Section { file, section, .. } => {
            // By section and not by address: hunks are adjacent in the
            // image, and an empty section can be at the end of one.
            let sections = &addresses.refs.sections;
            let layout = addresses.layout;
            return sections
                .id(file, section)
                .and_then(|id| sections.resolve(id))
                .and_then(|id| layout.section_shndx.get(id.index()))
                .and_then(|&shndx| layout.output_of_shndx(shndx))
                .filter(|&output| output == range.output)
                .map(|_| range.base())
                .ok_or(ELSEWHERE);
        }
        Def::Linker(id) => match linker.value_of(id) {
            Some(Value::SmallData(symbol)) if symbol.is_address() => return Ok(range.base()),
            Some(Value::SmallData(_)) => None,
            _ => addresses.globals.get(id.index()).copied(),
        },
        Def::Common(id) => addresses.globals.get(id.index()).copied(),
        Def::Absolute(_) | Def::Undefined { .. } | Def::Shared(_) => None,
    };
    if inside.is_some_and(|address| range.contains(address)) {
        Ok(range.base())
    } else {
        Err(ELSEWHERE)
    }
}

/// The name of a relocation's target for messages: that of the section for
/// a reference to a hunk.
pub(crate) fn target_name<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    file: usize,
    symbol: u32,
    target: &Target,
) -> String {
    if let Some(name) = refs.symbol_name(file, symbol).filter(|n| !n.is_empty()) {
        return name;
    }
    if let Def::Section { file, section, .. } = target.def
        && let Some(section) = refs
            .files
            .get(file)
            .and_then(|f| f.object.as_ref()?.section(section))
    {
        return String::from_utf8_lossy(section.name).into_owned();
    }
    format!("symbol {symbol}")
}

/// Whether section `name` is small data by its name.
fn is_small_name(name: &[u8]) -> bool {
    let (bare, _) = memory::split_suffix(name);
    matches!(bare, b"__MERGED" | b".sdata" | b".sbss")
        || bare.starts_with(b".sdata.")
        || bare.starts_with(b".sbss.")
}

/// Finds the output section for small data and records it in `placement`.
/// With `merge`, which is without a linker script, that is a new one all
/// small data moves to.
///
/// # Errors
///
/// [`Error::Malformed`] when a relocation section cannot be read.
pub(crate) fn place<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    placement: &mut Placement<'_>,
    merge: bool,
) -> Result<()> {
    let mut small = vec![false; placement.outputs.len()];
    let mut mark = |output: Option<u32>| {
        if let Some(slot) = output.and_then(|o| small.get_mut(o as usize)) {
            *slot = true;
        }
    };
    let commons = placement
        .outputs
        .iter()
        .position(|o| matches!(o.synthetic, Synthetic::Common | Synthetic::DynBss));
    let mut small_commons = false;
    let is_data = |flags: u64| flags & (SHF_ALLOC | SHF_EXECINSTR) == SHF_ALLOC;
    for (file, input) in refs.files.iter().enumerate() {
        let (Some(object), Some(targets)) = (&input.object, refs.for_file(file)) else {
            continue;
        };
        for (index, section) in (0u32..).zip(&object.sections) {
            let Some(id) = refs.sections.id(file, index) else {
                continue;
            };
            if !refs.sections.is_live(id) || !section.is_alloc() {
                continue;
            }
            if is_data(section.header.sh_flags) && is_small_name(section.name) {
                mark(placement.output_of(id));
            }
            if section.relocs == 0 {
                continue;
            }
            let Some(header) = object.section(section.relocs) else {
                continue;
            };
            let Some(relocs) = object
                .elf
                .relocation_section(section.relocs, &header.header)?
            else {
                continue;
            };
            for i in 0..relocs.relocations.len() {
                let Some(rel) = relocs
                    .relocations
                    .get(i)
                    .filter(|rel| is_base_relative(rel.r_type))
                else {
                    continue;
                };
                match targets.target(rel.symbol as usize).map(|t| t.def) {
                    Some(Def::Section { file, section, .. }) => {
                        // A reference to code is an error where it is
                        // written.
                        let data = refs
                            .files
                            .get(file)
                            .and_then(|f| f.object.as_ref()?.section(section))
                            .is_some_and(|s| is_data(s.header.sh_flags));
                        if data {
                            let id = refs.sections.id(file, section);
                            mark(id.and_then(|id| placement.output_of(id)));
                        }
                    }
                    Some(Def::Common(_)) => small_commons = true,
                    _ => {}
                }
            }
        }
    }
    if small_commons && !merge {
        mark(commons.and_then(|o| u32::try_from(o).ok()));
    }
    let first = placement
        .outputs
        .iter()
        .enumerate()
        .filter(|(index, _)| small.get(*index).copied().unwrap_or(false))
        .min_by_key(|(_, output)| output.rank)
        .map(|(index, output)| (index, output.rank));
    if !merge {
        placement.small_data = first.and_then(|(index, _)| u32::try_from(index).ok());
        return Ok(());
    }
    let commons = commons.filter(|_| small_commons);
    let rank = first.map(|(_, rank)| rank).or_else(|| {
        let output = placement.outputs.get(commons?)?;
        Some(output.rank)
    });
    let Some(rank) = rank else { return Ok(()) };
    let merged = u32::try_from(placement.outputs.len()).unwrap_or(NONE);
    let mut synthetic = Synthetic::None;
    if let Some(output) = commons.and_then(|o| placement.outputs.get_mut(o)) {
        output.synthetic = Synthetic::None;
        synthetic = Synthetic::Common;
    }
    placement.outputs.push(OutputSection {
        name: b"__MERGED",
        rule: u16::MAX,
        rank,
        // `compute_flags` replaces both.
        sh_type: SHT_NOBITS,
        flags: 0,
        synthetic,
        keep: false,
        stmt: NONE,
    });
    for (slot, sub) in placement.out.iter_mut().zip(&mut placement.sub) {
        if small.get(*slot as usize).copied().unwrap_or(false) {
            *slot = merged;
            *sub = DATA;
        }
    }
    for (file, input) in refs.files.iter().enumerate() {
        let Some(object) = &input.object else {
            continue;
        };
        for (index, section) in (0u32..).zip(&object.sections) {
            if section.header.sh_type == SHT_NOBITS
                && let Some(id) = refs.sections.id(file, index)
                && placement.output_of(id) == Some(merged)
                && let Some(sub) = placement.sub.get_mut(id.index())
            {
                *sub = BSS;
            }
        }
    }
    placement.small_data = Some(merged);
    placement.compute_flags(refs.files, refs.sections);
    Ok(())
}

/// [`Placement::sub`] of initialized and uninitialized sections in the
/// merged hunk, which orders them.
const DATA: u16 = 0;
const BSS: u16 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for name in [
            "__MERGED",
            "__MERGED.MEMF_CHIP",
            ".sdata",
            ".sbss.x",
            ".sdata.x",
        ] {
            assert!(is_small_name(name.as_bytes()), "{name}");
        }
        for name in ["__MERGED2", ".sdata2", ".data", "MERGED", ""] {
            assert!(!is_small_name(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn symbol_values() {
        let range = Range {
            start: 0x1000,
            bss: 0x100c,
            end: 0x1016,
            output: 0,
        };
        let value = |symbol: Symbol| symbol.value(Some(range));
        assert_eq!(value(Symbol::Base), 0x8ffe);
        assert_eq!(value(Symbol::Start), 0x1000);
        assert_eq!(value(Symbol::DataLength), 3);
        assert_eq!(value(Symbol::Bss), 0x100c);
        assert_eq!(value(Symbol::BssLength), 3);
        assert_eq!(value(Symbol::Resident), 0);
        assert_eq!(Symbol::Base.value(None), 0);
        assert!(range.contains(0x1015) && !range.contains(0x1016));
    }
}
