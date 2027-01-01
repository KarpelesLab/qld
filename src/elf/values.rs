//! Symbol values after layout.
//!
//! [`Addresses`] answers "where did offset `x` of input section `s` end up?"
//! for every kind of input section (regular, merged, `.eh_frame`), and holds
//! the address of every global symbol, computed once in parallel.

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::args::LinkOptions;
use crate::ids::{SectionId, SymbolId};

use super::common::Commons;
use super::defined::{LinkerSymbols, Value};
use super::ehframe::EhFrames;
use super::layout::Layout;
use super::merge::Merged;
use super::object::SectionKind;
use super::place::Placement;
use super::refs::{Def, Refs, Target};
use super::rules::Synthetic;
use super::synth::{GotKind, Owner, Synth};

/// Everything needed to compute addresses.
pub struct Addresses<'x, 'a, F: crate::elf::read::ElfFormat = crate::elf::read::Elf64Le> {
    /// Relocation target resolution.
    pub refs: Refs<'x, 'a, F>,
    /// The layout.
    pub layout: &'x Layout<'a>,
    /// Merged sections.
    pub merged: &'x Merged<'x, 'a>,
    /// `.eh_frame` sections.
    pub eh_frames: &'x EhFrames<'a, F>,
    /// Synthetic sections.
    pub synth: &'x Synth,
    /// Common symbols.
    pub commons: &'x Commons,
    /// The address of every global symbol, by ID.
    pub globals: Vec<u64>,
    /// The small data hunk of AmigaOS Hunk output.
    pub small_data: Option<crate::hunk::small_data::Range>,
}

impl<'x, 'a, F: crate::elf::read::ElfFormat> Addresses<'x, 'a, F> {
    /// Computes global symbol addresses.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        refs: Refs<'x, 'a, F>,
        layout: &'x Layout<'a>,
        merged: &'x Merged<'x, 'a>,
        eh_frames: &'x EhFrames<'a, F>,
        synth: &'x Synth,
        commons: &'x Commons,
        placement: &Placement<'_>,
        linker: &LinkerSymbols,
        options: &LinkOptions,
    ) -> Self {
        let mut this = Self {
            refs,
            layout,
            merged,
            eh_frames,
            synth,
            commons,
            globals: Vec::new(),
            small_data: crate::hunk::small_data::Range::of(&refs, layout, placement),
        };
        let values: Vec<u64> = (0..refs.symbols.len())
            .into_par_iter()
            .map(|index| {
                let target = refs.global_target(SymbolId::new(index), true);
                match target.def {
                    Def::Section {
                        file,
                        section,
                        value,
                    } => this
                        .section_offset_address(file, section, value)
                        .unwrap_or(0),
                    Def::Absolute(value) => value,
                    Def::Common(id) => this.common_address(id),
                    Def::Shared(id) => this.shared_address(id),
                    Def::Linker(_) | Def::Undefined { .. } => 0,
                }
            })
            .collect();
        this.globals = values;

        // Linker-defined symbols, defsyms last (they may refer to others).
        let mut defsyms = Vec::new();
        for &(id, value) in &linker.entries {
            let address = match value {
                Value::Defsym(index) => {
                    defsyms.push((id, index));
                    continue;
                }
                Value::GlobalPointer => {
                    refs.symbols.set_flags(id, super::defined::ABSOLUTE);
                    this.linker_value(value, placement)
                }
                Value::Script { slot, .. } => {
                    // Absolute script symbols are SHN_ABS in the symbol
                    // table and are not relocated in PIC output.
                    if layout
                        .script_symbols
                        .get(slot as usize)
                        .is_some_and(|s| s.absolute)
                    {
                        refs.symbols.set_flags(id, super::defined::ABSOLUTE);
                    } else {
                        refs.symbols.clear_flags(id, super::defined::ABSOLUTE);
                    }
                    this.linker_value(value, placement)
                }
                other => this.linker_value(other, placement),
            };
            if let Some(slot) = this.globals.get_mut(id.index()) {
                *slot = address;
            }
        }
        super::defined::evaluate_defsyms(&mut this.globals, &refs, layout, options, &defsyms);
        this
    }

    /// The address a symbol defined by a shared library has in this
    /// output: its copy relocation, or its canonical PLT entry, or 0.
    fn shared_address(&self, id: SymbolId) -> u64 {
        if let Some(copy) = self.synth.copy_of(id) {
            let kind = if copy.relro {
                Synthetic::DynRelro
            } else {
                Synthetic::DynBss
            };
            return self
                .layout
                .synthetic(kind)
                .map_or(0, |(addr, ..)| addr.wrapping_add(copy.offset));
        }
        if self
            .refs
            .symbols
            .flags(id)
            .contains(crate::symbols::SymbolFlags::NEEDS_CANONICAL_PLT)
        {
            let owner = Owner::Global(id);
            return self
                .global_entry_address(owner)
                .or_else(|| self.plt_address(owner))
                .unwrap_or(0);
        }
        0
    }

    fn common_address(&self, id: SymbolId) -> u64 {
        let kind = if self.commons.is_tls(id) {
            Synthetic::TlsCommon
        } else {
            Synthetic::Common
        };
        let base = self.layout.synthetic(kind).map_or(0, |(addr, ..)| addr);
        self.commons
            .offset(id)
            .map_or(0, |offset| base.wrapping_add(offset))
    }

    fn linker_value(&self, value: Value, placement: &Placement<'_>) -> u64 {
        let layout = self.layout;
        let named = |name: &str| {
            placement
                .outputs
                .iter()
                .position(|o| o.name == name.as_bytes())
                .and_then(|i| layout.output_places.get(i))
                .copied()
                .unwrap_or((0, 0, 0))
        };
        match value {
            Value::EhdrStart | Value::ExecutableStart => layout.base,
            Value::Etext => layout.etext,
            Value::Edata => layout.edata,
            Value::BssStart => layout.bss_start,
            Value::End => layout.end,
            Value::SectionStart(name) => named(name).0,
            Value::SectionEnd(name) => named(name).1,
            Value::OutputStart(output) => {
                layout.output_places.get(output as usize).map_or(0, |p| p.0)
            }
            Value::OutputEnd(output) => {
                layout.output_places.get(output as usize).map_or(0, |p| p.1)
            }
            Value::PhysicalStart(output) | Value::PhysicalEnd(output) => {
                let place = layout.output_places.get(output as usize);
                let (start, end) = place.map_or((0, 0), |p| (p.0, p.1));
                let physical = crate::elf::script_layout::order::physical(&layout.segments, start);
                if matches!(value, Value::PhysicalEnd(_)) {
                    physical.wrapping_add(end.wrapping_sub(start))
                } else {
                    physical
                }
            }
            Value::GotBase => self.got_base(),
            Value::RelaIpltStart => layout
                .synthetic(Synthetic::RelaPlt)
                .map_or(named(".rela.plt").0, |(addr, ..)| addr),
            Value::RelaIpltEnd => layout
                .synthetic(Synthetic::RelaPlt)
                .map_or(named(".rela.plt").0, |(addr, _, size)| {
                    addr.wrapping_add(size)
                }),
            Value::Dynamic => layout
                .synthetic(Synthetic::Dynamic)
                .map_or(0, |(addr, ..)| addr),
            Value::TlsModuleBase => layout.tls.map_or(0, |tls| tls.start),
            Value::DataBegin => super::arch::riscv::relax::data_window(layout).0,
            Value::SmallDataBegin => super::arch::riscv::relax::data_window(layout).1,
            Value::GlobalPointer => super::arch::riscv::relax::data_window(layout).2,
            Value::SmallData(symbol) => symbol.value(self.small_data),
            Value::Defsym(_) => 0,
            Value::Script { slot, .. } => layout
                .script_symbols
                .get(slot as usize)
                .map_or(0, |s| s.value),
        }
    }

    /// The address of offset `offset` of section `section` of `file`, or
    /// `None` if the section is not in the output.
    #[must_use]
    pub fn section_offset_address(&self, file: usize, section: u32, offset: u64) -> Option<u64> {
        let id = self.refs.sections.id(file, section)?;
        self.offset_address(id, file, section, offset)
    }

    /// [`section_offset_address`](Self::section_offset_address) for a
    /// section whose ID the caller already has; `file` and `section` are
    /// that ID's, and are only needed for a merge section's size.
    fn offset_address(&self, id: SectionId, file: usize, section: u32, offset: u64) -> Option<u64> {
        let refs = &self.refs;
        if !refs.sections.is_live(id) {
            // Folded by ICF: the kept section has the same contents.
            let kept = refs.sections.resolve(id)?;
            let offset = if self.layout.relax.is_empty() {
                offset
            } else {
                self.relaxed_offset(kept, offset)
            };
            return Some(self.section_address(kept)?.wrapping_add(offset));
        }
        let kind = *refs.sections.kind.get(id.index())?;
        match kind {
            SectionKind::Merge => {
                if let Some(group) = self.merged.group_of(id) {
                    let (base, _) = *self.layout.merge_place.get(group as usize)?;
                    let size = refs
                        .files
                        .get(file)?
                        .object
                        .as_ref()?
                        .section(section)?
                        .header
                        .sh_size;
                    // A symbol at the very end of the section points past its
                    // last piece.
                    if offset == size && size != 0 {
                        let last = self.merged.offset_in_group(id, offset.checked_sub(1)?)?;
                        return base.checked_add(last)?.checked_add(1);
                    }
                    return base.checked_add(self.merged.offset_in_group(id, offset)?);
                }
                Some(self.section_address(id)?.wrapping_add(offset))
            }
            SectionKind::EhFrame => {
                let start = self.section_address(id)?;
                let eh = self.eh_frames.sections.get(self.eh_frames.find(id)?)?;
                let offset32 = u32::try_from(offset).ok()?;
                for record in &eh.records {
                    if record.live && offset32 >= record.offset {
                        let delta = offset32.checked_sub(record.offset)?;
                        if delta < record.size {
                            return start
                                .checked_add(u64::from(record.out_offset.checked_add(delta)?));
                        }
                    }
                }
                // Anywhere else (usually offset 0 of an empty section): the
                // start of the section's contribution.
                Some(start)
            }
            // Linker relaxation (RISC-V) moves offsets in code sections.
            _ if !self.layout.relax.is_empty() => Some(
                self.section_address(id)?
                    .wrapping_add(self.relaxed_offset(id, offset)),
            ),
            _ => Some(self.section_address(id)?.wrapping_add(offset)),
        }
    }

    /// Offset `offset` of section `id` after linker relaxation: out of line,
    /// so that links without relaxation pay only the emptiness check.
    #[cold]
    #[inline(never)]
    fn relaxed_offset(&self, id: SectionId, offset: u64) -> u64 {
        self.layout.relax.map(id, offset)
    }

    /// `S` of a section symbol plus `addend` pointing into code that linker
    /// relaxation shrank (RISC-V), or a `.opd` (PowerPC64 ELFv1): the offset moves with the code, as it
    /// does for a label. `None` when that is not the case, and
    /// [`Self::symbol_address`] applies. (lld leaves such offsets alone;
    /// assemblers reference local labels instead.)
    #[must_use]
    pub fn relaxed_section_symbol(&self, target: &Target, addend: i64) -> Option<(u64, i64)> {
        let Def::Section {
            file,
            section,
            value,
        } = target.def
        else {
            return None;
        };
        if self.layout.relax.is_empty() || !target.is_section_symbol() {
            return None;
        }
        let id = self.refs.sections.id(file, section)?;
        let relax = self.layout.relax.section(id)?;
        let offset = value.checked_add_signed(addend)?;
        Some((self.section_address(id)?.wrapping_add(relax.map(offset)), 0))
    }

    /// The size of a symbol at `value` with size `size` in section
    /// `section` of `file`: smaller than `size` when linker relaxation
    /// deleted bytes inside it.
    #[must_use]
    #[inline]
    pub fn symbol_size(&self, file: usize, section: u32, value: u64, size: u64) -> u64 {
        // The size of a PowerPC64 ELFv1 function symbol, which is in `.opd`,
        // is that of its code, not of the descriptor.
        if self.layout.relax.is_empty() || self.synth.arch == super::arch::Arch::Ppc64Be {
            return size;
        }
        match self.refs.sections.id(file, section) {
            Some(id) => self.layout.relax.symbol_size(id, value, size),
            None => size,
        }
    }

    /// The address of input section `id` in the output.
    #[must_use]
    pub fn section_address(&self, id: SectionId) -> Option<u64> {
        let address = *self.layout.section_addr.get(id.index())?;
        (self
            .layout
            .section_shndx
            .get(id.index())
            .copied()
            .unwrap_or(0)
            != 0)
            .then_some(address)
    }

    /// The address `S` of a relocation target with addend `addend`, and the
    /// addend still to add. Section symbols in merge sections consume the
    /// addend (the piece is chosen by symbol value plus addend). `None` if
    /// the target lies in a section that is not in the output.
    #[must_use]
    pub fn symbol_address(&self, target: &Target, addend: i64) -> Option<(u64, i64)> {
        match target.def {
            Def::Section {
                file,
                section,
                value,
            } => {
                // Only numbered sections (of live objects) are in the output;
                // for others every path below gives `None`. The ID is what
                // each of those paths starts from, so it is looked up once.
                let sections = &self.refs.sections;
                let id = sections.id(file, section)?;
                let merge = sections.kind.get(id.index()).copied() == Some(SectionKind::Merge);
                if merge && target.is_section_symbol() {
                    let offset = value.checked_add_signed(addend)?;
                    return Some((self.offset_address(id, file, section, offset)?, 0));
                }
                // PowerPC64 ELFv1: an offset into a `.opd` that lost
                // descriptors names the one it selects.
                if self.synth.arch == super::arch::Arch::Ppc64Be
                    && let Some(moved) = self.relaxed_section_symbol(target, addend)
                {
                    return Some(moved);
                }
                if let Some(global) = target.global {
                    // Live, or folded by ICF into a section that is.
                    sections.resolve(id)?;
                    return Some((*self.globals.get(global.index())?, addend));
                }
                Some((self.offset_address(id, file, section, value)?, addend))
            }
            Def::Absolute(value) => Some((value, addend)),
            Def::Common(id) | Def::Linker(id) | Def::Shared(id) => {
                Some((*self.globals.get(id.index())?, addend))
            }
            Def::Undefined { .. } => Some((0, addend)),
        }
    }

    /// The canonical address of an IFUNC: its PLT stub (in a dynamic
    /// output, its PLT entry).
    #[must_use]
    pub fn iplt_address(&self, owner: Owner) -> Option<u64> {
        iplt_address(self.synth, self.layout, owner)
    }

    /// The address of an IFUNC as data sees it: its PLT stub
    /// ([`Addresses::iplt_address`]), except on PowerPC64. In the ELFv1 ABI
    /// a function's address is that of a function descriptor, which the
    /// IFUNC's PLT entry is once `R_PPC64_JMP_IREL` has filled it; in the
    /// ELFv2 ABI it is that of a global entry stub
    /// ([`Self::global_entry_address`]).
    #[must_use]
    pub fn ifunc_address(&self, owner: Owner) -> Option<u64> {
        let stub = self.iplt_address(owner)?;
        if self.synth.arch == super::arch::Arch::Ppc64Be {
            return plt_slot_address(self.synth, self.layout, owner);
        }
        Some(self.global_entry_address(owner).unwrap_or(stub))
    }

    /// The address of `owner`'s global entry stub, if it has one
    /// ([`Synth::global_entries`]).
    #[must_use]
    pub fn global_entry_address(&self, owner: Owner) -> Option<u64> {
        let index = u64::try_from(self.synth.global_entries.index(owner)?).ok()?;
        self.global_entries_start()?
            .checked_add(index.checked_mul(self.synth.arch.global_entry_size())?)
    }

    /// The address of the first global entry stub.
    #[must_use]
    pub fn global_entries_start(&self) -> Option<u64> {
        let part = if self.synth.dynamic() {
            Synthetic::PltSec
        } else {
            Synthetic::Plt
        };
        let (base, ..) = self.layout.synthetic(part)?;
        base.checked_add(self.synth.global_entries_offset())
    }

    /// The address code jumps to for `owner`'s PLT entry: `.plt.sec` with
    /// IBT, `.plt` without, or `.plt.got`.
    #[must_use]
    pub fn plt_address(&self, owner: Owner) -> Option<u64> {
        plt_address(self.synth, self.layout, owner)
    }

    /// The address of lazy `.plt` entry `index` (after the header).
    #[must_use]
    pub fn lazy_plt_address(&self, index: u64) -> Option<u64> {
        lazy_plt_address(self.synth, self.layout, index)
    }

    /// The address of the address GOT entry for `owner`.
    #[must_use]
    pub fn got_address(&self, owner: Owner) -> Option<u64> {
        self.got_entry_address(owner, GotKind::Address)
    }

    /// The address of `owner`'s GOT entry of `kind`.
    #[must_use]
    pub fn got_entry_address(&self, owner: Owner, kind: GotKind) -> Option<u64> {
        let word = self.synth.got_word(owner, kind)?;
        let (base, ..) = self.layout.synthetic(Synthetic::Got)?;
        base.checked_add(word.checked_mul(self.synth.arch.got_entry_size())?)
    }

    /// The address of `owner`'s GOT entry of `kind` for the code of `file`:
    /// as [`Addresses::got_entry_address`], but an m68k output can have an
    /// entry in several GOTs ([`super::arch::m68k_got`]).
    #[must_use]
    pub fn got_entry_address_in(&self, file: usize, owner: Owner, kind: GotKind) -> Option<u64> {
        let Some(plan) = &self.synth.m68k_got else {
            return self.got_entry_address(owner, kind);
        };
        let (base, ..) = self.layout.synthetic(Synthetic::Got)?;
        let word = plan.word(Some(file), owner, kind)?;
        base.checked_add(word.checked_mul(self.synth.arch.got_entry_size())?)
    }

    /// The GOT pointer the code of `file` uses: [`Addresses::got_base`],
    /// or on m68k with `--got=negative` or `--got=multigot` the middle of
    /// the file's own GOT.
    #[must_use]
    pub fn got_base_in(&self, file: usize) -> u64 {
        self.synth
            .m68k_got
            .as_ref()
            .and_then(|plan| plan.pointer(file))
            .and_then(|word| {
                let (base, ..) = self.layout.synthetic(Synthetic::Got)?;
                base.checked_add(word.checked_mul(self.synth.arch.got_entry_size())?)
            })
            .unwrap_or_else(|| self.got_base())
    }

    /// The address of the `.got.plt` slot of PLT entry `index` (for a
    /// static executable, IFUNC entry `index`).
    #[must_use]
    pub fn igot_address(&self, index: usize) -> Option<u64> {
        got_plt_slot(self.synth, self.layout, u64::try_from(index).ok()?)
    }

    /// The GOT base (`_GLOBAL_OFFSET_TABLE_`; on PowerPC64 the TOC pointer
    /// `.TOC.`, 0x8000 bytes into `.got`).
    #[must_use]
    pub fn got_base(&self) -> u64 {
        if let Some(bias) = self.synth.arch.toc_bias() {
            return self
                .layout
                .synthetic(Synthetic::Got)
                .map_or(0, |(addr, ..)| addr.wrapping_add(bias));
        }
        // AArch64 and s390x with the header in .got use the address of
        // its first word, where the linker places _DYNAMIC.
        if self.synth.got_header > 0 {
            return self
                .layout
                .synthetic(Synthetic::Got)
                .map_or(0, |(addr, ..)| addr);
        }
        // Without a GOT, where it would be: the symbol and the
        // relocations that use the base agree on it.
        self.layout
            .synthetic(Synthetic::GotPlt)
            .or_else(|| self.layout.synthetic(Synthetic::Got))
            .map_or(self.layout.got_place, |(addr, ..)| addr)
    }

    /// The TOC pointer the code of `file` runs with: `.TOC.` in that file.
    /// This is [`Addresses::got_base_in`] unless a PowerPC64 link has several
    /// TOC groups ([`super::arch::ppc64_toc`]).
    #[inline]
    #[must_use]
    pub fn toc_base(&self, file: usize) -> u64 {
        let toc = &self.synth.toc;
        if toc.is_empty() {
            return self.got_base_in(file);
        }
        let number = toc.group_of(file);
        let Some(group) = toc.group(number) else {
            return self.got_base();
        };
        let start = if group.got_size() != 0 {
            self.toc_got_address(number)
        } else {
            group.anchor.and_then(|id| self.section_address(id))
        };
        let bias = self.synth.arch.toc_bias().unwrap_or(0);
        start.unwrap_or(0).wrapping_add(bias)
    }

    /// The address of the GOT entries of TOC group `number`.
    #[must_use]
    pub fn toc_got_address(&self, number: u32) -> Option<u64> {
        let index = (number as usize).checked_sub(1)?;
        self.layout.toc_got.get(index).copied()
    }

    /// The address of the GOT entry of `kind` that the code of `file` uses
    /// for `owner`: its TOC group's own, or [`Self::got_entry_address`].
    #[must_use]
    pub fn got_entry_of_file(&self, file: usize, owner: Owner, kind: GotKind) -> Option<u64> {
        let toc = &self.synth.toc;
        if !toc.is_empty()
            && let Some((number, offset)) = toc.entry(file, owner, kind)
        {
            return self.toc_got_address(number)?.checked_add(offset);
        }
        self.got_entry_address_in(file, owner, kind)
    }

    /// The owner key of a relocation target in `file`.
    #[must_use]
    pub fn owner(target: &Target, file: usize, symbol: u32) -> Owner {
        match target.global {
            Some(id) => Owner::Global(id),
            None => Owner::Local {
                file: u32::try_from(file).unwrap_or(u32::MAX),
                symbol,
            },
        }
    }
}

/// The canonical address of an IFUNC: its PLT stub, or its PLT entry in a
/// dynamic output.
///
/// Free functions because layout needs PLT addresses to plan
/// range-extension thunks, before [`Addresses`] exists.
#[must_use]
pub fn iplt_address(synth: &Synth, layout: &Layout<'_>, owner: Owner) -> Option<u64> {
    synth.iplt.index(owner)?;
    if synth.dynamic() {
        return plt_address(synth, layout, owner);
    }
    let index = u64::try_from(synth.iplt.index(owner)?).ok()?;
    let (base, ..) = layout.synthetic(Synthetic::Plt)?;
    base.checked_add(index.checked_mul(synth.arch.iplt_entry_size(synth.plt_flags()))?)
}

/// The address code jumps to for `owner`'s PLT entry: `.plt.sec` with IBT,
/// `.plt` without, or `.plt.got`.
#[must_use]
pub fn plt_address(synth: &Synth, layout: &Layout<'_>, owner: Owner) -> Option<u64> {
    let arch = synth.arch;
    let flags = synth.plt_flags();
    if let Some(index) = synth.plt_got.index(owner) {
        let entry = arch.plt_got_entry_size(flags);
        let (base, ..) = layout.synthetic(Synthetic::PltGot)?;
        return base.checked_add(u64::try_from(index).ok()?.checked_mul(entry)?);
    }
    if !synth.dynamic() {
        return iplt_address(synth, layout, owner);
    }
    let index = synth.plt_index(owner)?;
    if let Some((base, ..)) = layout.synthetic(Synthetic::PltSec) {
        return base.checked_add(index.checked_mul(arch.plt_sec_entry_size(flags))?);
    }
    lazy_plt_address(synth, layout, index)
}

/// The address of the GOT word `owner`'s PLT entry (or IFUNC stub) jumps
/// through: its `.got.plt` slot, or its GOT entry for `.plt.got`.
#[must_use]
pub fn plt_slot_address(synth: &Synth, layout: &Layout<'_>, owner: Owner) -> Option<u64> {
    if synth.plt_got.index(owner).is_some() {
        let (base, ..) = layout.synthetic(Synthetic::Got)?;
        return base.checked_add(
            synth
                .got_word(owner, GotKind::Address)?
                .checked_mul(synth.arch.got_entry_size())?,
        );
    }
    let index = if synth.dynamic() {
        synth.plt_index(owner)?
    } else {
        u64::try_from(synth.iplt.index(owner)?).ok()?
    };
    got_plt_slot(synth, layout, index)
}

/// The address of `.got.plt` slot `index`, after the reserved words. A
/// slot is one word, or the three of a function descriptor in the
/// PowerPC64 ELFv1 ABI ([`super::arch::Arch::got_plt_slot_words`]).
fn got_plt_slot(synth: &Synth, layout: &Layout<'_>, index: u64) -> Option<u64> {
    let (base, ..) = layout.synthetic(Synthetic::GotPlt)?;
    let word = index
        .checked_mul(synth.arch.got_plt_slot_words())?
        .checked_add(synth.got_plt_reserved)?;
    base.checked_add(word.checked_mul(synth.arch.got_entry_size())?)
}

/// The address of lazy `.plt` entry `index`, after the header.
#[must_use]
pub fn lazy_plt_address(synth: &Synth, layout: &Layout<'_>, index: u64) -> Option<u64> {
    let arch = synth.arch;
    let flags = synth.plt_flags();
    let (base, ..) = layout.synthetic(Synthetic::Plt)?;
    base.checked_add(
        arch.plt_header_size(flags)
            .checked_add(arch.plt_entries_size(index, flags))?,
    )
}
