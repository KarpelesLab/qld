//! PowerPC64 multi-TOC: several TOC pointers in one output.
//!
//! Code compiled for the small code model (`-mcmodel=small`) reads its TOC
//! entries with one 16-bit offset from `r2`, so an object's entries must be
//! within 32 KiB of the TOC pointer it runs with. The entries of a large
//! link do not all fit the 64 KiB around one pointer. As with GNU ld, the
//! objects are then split into groups, each with a TOC pointer of its own:
//!
//! - **group 0** is what every link has: `.TOC.` is `.got + 0x8000`, and it
//!   serves every object whose 16-bit offsets reach from there. Medium-model
//!   code (the default of every compiler), whose offsets are 32-bit, is
//!   always in it;
//! - every other group ([`TocGroup`]) is a run of the remaining objects,
//!   in link order, whose `.toc` and `.got` input sections span at most
//!   64 KiB. Its TOC pointer is 0x8000 bytes past the first of them, or
//!   past the GOT entries of its own that are placed in front of it: a copy
//!   of each entry the group's code addresses with 16 bits
//!   ([`crate::elf::layout::Member::TocGot`]).
//!
//! An object's `.TOC.` is its group's ([`Addresses::toc_base`]): ELFv2
//! functions compute `r2` from `r12` at their global entry point, so they get
//! the right one. A call between groups cannot use the local entry point, which
//! expects the caller's `r2`: it goes through a thunk that saves `r2` and
//! enters the callee at its global entry point, and the `nop` after the
//! call restores `r2` ([`switches_toc`], [`super::Branch::toc_switch`]). PLT
//! call stubs address their slot PC-relatively, since callers disagree
//! about `r2` ([`super::PltFlags::pc_relative`]).
//!
//! In the ELFv1 ABI the callee's TOC pointer comes from its descriptor
//! instead, whose second word holds the one of its group, and the thunk
//! loads it from there ([`super::ppc64_elfv1`]).
//!
//! [`plan`] makes groups only when some offset does not reach under a
//! single TOC pointer; a link without groups is not affected by any of this.
//!
//! [`Addresses::toc_base`]: crate::elf::values::Addresses::toc_base

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::elf::place::Placement;
use crate::elf::read::consts::ppc64::*;
use crate::elf::refs::{Def, Refs, Target};
use crate::elf::reloc::{self, Context};
use crate::elf::rules::Synthetic;
use crate::elf::synth::{Owner, Synth};
use crate::elf::values::Addresses;
use crate::ids::{SectionId, SymbolId};
use crate::symbols::SymbolFlags;

use super::ppc64::base_type;
use super::{Arch, GotKind, Kind};

/// The bytes a 16-bit offset from one TOC pointer reaches.
const WINDOW: u64 = 0x1_0000;

/// Room a group's GOT entries leave for the alignment of what follows.
const PADDING: u64 = 64;

/// A TOC pointer besides the output's first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TocGroup {
    /// The first `.toc` (or `.got`) input section of the group's objects.
    pub anchor: Option<SectionId>,
    /// The group's own GOT entries, sorted, with the word each starts at.
    entries: Vec<(GotKind, Owner, u64)>,
    /// How many words they take.
    words: u64,
}

impl TocGroup {
    fn new(anchor: Option<SectionId>, mut keys: Vec<(GotKind, Owner)>) -> Self {
        keys.sort_unstable();
        keys.dedup();
        let mut words = 0u64;
        let entries = keys
            .into_iter()
            .map(|(kind, owner)| {
                let word = words;
                words = words.saturating_add(entry_words(kind));
                (kind, owner, word)
            })
            .collect();
        Self {
            anchor,
            entries,
            words,
        }
    }

    /// The group's GOT entries and the byte offset of each.
    pub fn entries(&self) -> impl Iterator<Item = (GotKind, Owner, u64)> + '_ {
        self.entries
            .iter()
            .map(|&(kind, owner, word)| (kind, owner, word.saturating_mul(8)))
    }

    /// The bytes the group's GOT entries take.
    #[must_use]
    pub fn got_size(&self) -> u64 {
        self.words.saturating_mul(8)
    }
}

/// The TOC groups of a link; empty when one TOC pointer serves it.
#[derive(Debug, Default)]
pub struct TocGroups {
    /// Each file's group.
    group_of_file: Vec<u32>,
    /// The groups from 1 on.
    groups: Vec<TocGroup>,
    /// The groups with GOT entries by anchor, sorted.
    anchors: Vec<(SectionId, u32)>,
    /// The symbol `.TOC.`, whose value depends on the file referring to it.
    symbol: Option<SymbolId>,
}

impl TocGroups {
    /// Whether the link has a single TOC pointer.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// The group of `file`.
    #[must_use]
    pub fn group_of(&self, file: usize) -> u32 {
        self.group_of_file.get(file).copied().unwrap_or(0)
    }

    /// Group `number`, unless it is group 0.
    #[must_use]
    pub fn group(&self, number: u32) -> Option<&TocGroup> {
        self.groups.get((number as usize).checked_sub(1)?)
    }

    /// The groups besides group 0, with their numbers.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &TocGroup)> {
        (1u32..).zip(&self.groups)
    }

    /// Whether `target` is `.TOC.` in a link where its value depends on the
    /// file that refers to it.
    #[inline]
    #[must_use]
    pub fn is_toc_symbol(&self, target: &Target) -> bool {
        self.symbol.is_some() && target.global == self.symbol
    }

    /// The byte offset, in the GOT entries of `file`'s group, of the
    /// group's own entry of `kind` for `owner`. `None` when the group has
    /// none, and the file uses the output's.
    #[must_use]
    pub fn entry(&self, file: usize, owner: Owner, kind: GotKind) -> Option<(u32, u64)> {
        let number = self.group_of(file);
        let group = self.group(number)?;
        let owner = shared_owner(kind, owner);
        let at = group
            .entries
            .binary_search_by_key(&(kind, owner), |&(kind, owner, _)| (kind, owner))
            .ok()?;
        let &(_, _, word) = group.entries.get(at)?;
        Some((number, word.checked_mul(8)?))
    }

    /// Adds the GOT entries of the groups to `list`, the contents of the
    /// output `.got`: before each group's first section, or at the end for
    /// a group without one. `section` tells which input section an element
    /// is, and `entries` makes the element for a group from the one it is
    /// next to.
    #[must_use]
    pub fn place<T>(
        &self,
        list: Vec<T>,
        section: impl Fn(&T) -> Option<SectionId>,
        entries: impl Fn(&T, u32, u64) -> T,
    ) -> Vec<T> {
        let mut placed = Vec::with_capacity(list.len().saturating_add(self.groups.len()));
        for element in list {
            if let Some(id) = section(&element)
                && let Ok(at) = self.anchors.binary_search_by_key(&id, |&(id, _)| id)
                && let Some(&(_, number)) = self.anchors.get(at)
            {
                let size = self.group(number).map_or(0, TocGroup::got_size);
                placed.push(entries(&element, number, size));
            }
            placed.push(element);
        }
        for (number, group) in self.iter() {
            if group.anchor.is_none()
                && let Some(last) = placed.last()
            {
                placed.push(entries(last, number, group.got_size()));
            }
        }
        placed
    }
}

/// Whether a call from `caller`'s code to `target + addend` enters code of
/// another TOC group, which needs another `r2`.
#[must_use]
pub fn switches_toc<F: crate::elf::read::ElfFormat>(
    toc: &TocGroups,
    refs: &Refs<'_, '_, F>,
    caller: usize,
    target: &Target,
    addend: i64,
) -> bool {
    !toc.is_empty()
        && super::ppc64_elfv1::toc_file(refs, target, addend)
            .is_some_and(|callee| toc.group_of(caller) != toc.group_of(callee))
}

/// Whether `r_type` packs a TOC offset into 16 bits, as small-model code
/// does, which limits what it reaches to 64 KiB around its TOC pointer.
#[must_use]
pub fn is_small_offset(r_type: u32) -> bool {
    matches!(base_type(r_type), R_PPC64_TOC16 | R_PPC64_TOC16_DS) || is_small_got_offset(r_type)
}

/// [`is_small_offset`] of a GOT entry the linker makes.
fn is_small_got_offset(r_type: u32) -> bool {
    matches!(
        base_type(r_type),
        R_PPC64_GOT16
            | R_PPC64_GOT16_DS
            | R_PPC64_GOT_TLSGD16
            | R_PPC64_GOT_TLSLD16
            | R_PPC64_GOT_TPREL16_DS
            | R_PPC64_GOT_DTPREL16_DS
    )
}

/// What the message about a 16-bit TOC offset that does not reach says
/// besides: why several TOC pointers did not help. One object has one TOC
/// pointer, since its functions call each other without changing `r2`; GNU
/// ld cannot split it either.
#[must_use]
pub fn out_of_reach_advice(multi_toc: bool) -> &'static str {
    if multi_toc {
        "; 16-bit TOC offsets (-mcmodel=small) reach 64 KiB, and one object file cannot use \
         several TOC pointers; recompile with -mcmodel=medium"
    } else {
        "; 16-bit TOC offsets (-mcmodel=small) reach 64 KiB, and --no-multi-toc allows only \
         one TOC pointer; recompile with -mcmodel=medium"
    }
}

/// How many words a GOT entry takes.
fn entry_words(kind: GotKind) -> u64 {
    match kind {
        GotKind::Address | GotKind::TpOff | GotKind::DtpOff => 1,
        GotKind::TlsGd | GotKind::TlsDesc | GotKind::TlsLd => 2,
    }
}

/// The key of an entry: the module's own TLS pair belongs to no symbol.
fn shared_owner(kind: GotKind, owner: Owner) -> Owner {
    if kind == GotKind::TlsLd {
        Owner::Local { file: 0, symbol: 0 }
    } else {
        owner
    }
}

/// What an object's 16-bit TOC offsets refer to.
#[derive(Debug, Default)]
struct Needs {
    file: usize,
    /// The first input section of the output `.got` they address, and
    /// where it is.
    first: Option<(u64, SectionId)>,
    /// The end of the last entry they address.
    end: u64,
    /// The linker's GOT entries they address.
    got: Vec<(GotKind, Owner)>,
}

/// Splits the objects of the link into TOC groups. The result is empty when
/// every 16-bit TOC offset reaches from a single TOC pointer (or would not
/// reach from any: those are reported when they are written).
#[must_use]
pub fn plan<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    context: &Context,
    placement: &Placement<'_>,
    synth: &Synth,
) -> TocGroups {
    if !matches!(synth.arch, Arch::Ppc64 | Arch::Ppc64Be) {
        return TocGroups::default();
    }
    let Some(sections) = got_sections(refs, placement, synth) else {
        return TocGroups::default();
    };
    // Every object with offsets that do not reach from group 0's pointer.
    let mut rest: Vec<Needs> = (0..refs.files.len())
        .into_par_iter()
        .filter_map(|file| {
            let needs = needs_of(refs, context, &sections, file)?;
            let got_end = needs
                .got
                .iter()
                .filter_map(|&(kind, owner)| {
                    let word = synth.got_word(owner, kind)?;
                    word.checked_add(entry_words(kind))?.checked_mul(8)
                })
                .max()
                .unwrap_or(0);
            (needs.end.max(got_end) > WINDOW).then_some(needs)
        })
        .collect();
    if rest.is_empty() {
        return TocGroups::default();
    }
    // In the order of their sections; objects that only use the linker's
    // GOT entries come last and fill the last group up first.
    rest.sort_by_key(|n| (n.first.map_or(u64::MAX, |(at, _)| at), n.file));

    let mut groups: Vec<TocGroup> = Vec::new();
    let mut group_of_file = vec![0u32; refs.files.len()];
    let mut start: Option<(u64, SectionId)> = None;
    let mut end = 0u64;
    let mut keys: Vec<(GotKind, Owner)> = Vec::new();
    let mut open = false;
    for needs in rest {
        let mut joined = keys.clone();
        joined.extend_from_slice(&needs.got);
        joined.sort_unstable();
        joined.dedup();
        let words = joined.iter().fold(0u64, |sum, &(kind, _)| {
            sum.saturating_add(entry_words(kind))
        });
        let joined_end = end.max(needs.end);
        let from = start.or(needs.first);
        let span = joined_end.saturating_sub(from.map_or(joined_end, |(at, _)| at));
        let mut size = span.saturating_add(words.saturating_mul(8));
        if words != 0 {
            size = size.saturating_add(PADDING);
        }
        if open && size <= WINDOW {
            keys = joined;
            end = joined_end;
        } else {
            if open {
                groups.push(TocGroup::new(
                    start.map(|(_, id)| id),
                    std::mem::take(&mut keys),
                ));
            }
            open = true;
            start = needs.first;
            end = needs.end;
            keys = needs.got;
        }
        // The group being filled is the one after those that are done.
        if let Some(slot) = group_of_file.get_mut(needs.file) {
            *slot = u32::try_from(groups.len().saturating_add(1)).unwrap_or(u32::MAX);
        }
    }
    groups.push(TocGroup::new(start.map(|(_, id)| id), keys));

    let mut anchors: Vec<(SectionId, u32)> = (1u32..)
        .zip(&groups)
        .filter(|(_, group)| group.words != 0)
        .filter_map(|(number, group)| Some((group.anchor?, number)))
        .collect();
    anchors.sort_unstable();
    TocGroups {
        group_of_file,
        groups,
        anchors,
        symbol: refs
            .symbols
            .lookup(&crate::symbols::SymbolName::new(b".TOC.")),
    }
}

/// The input sections of the output section that holds the linker's GOT
/// entries, in ID order, with the offset of each from those entries as
/// layout will place them. `None` when all of it is within reach of one TOC
/// pointer.
fn got_sections<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    placement: &Placement<'_>,
    synth: &Synth,
) -> Option<Vec<(SectionId, u64)>> {
    let got = match placement.script.as_deref() {
        Some(script) => {
            let place = script.synthetic.iter().find(|p| p.kind == Synthetic::Got)?;
            place.output
        }
        None => {
            let outputs = &placement.outputs;
            let index = outputs.iter().position(|o| o.synthetic == Synthetic::Got);
            u32::try_from(index?).ok()?
        }
    };
    let mut at = synth.got_words().saturating_mul(8);
    let mut found: Vec<(u16, SectionId, u64, u64)> = Vec::new();
    for (file, input) in refs.files.iter().enumerate() {
        let Some(object) = &input.object else {
            continue;
        };
        for (index, section) in object.sections.iter().enumerate() {
            let Some(id) = u32::try_from(index)
                .ok()
                .and_then(|index| refs.sections.id(file, index))
            else {
                continue;
            };
            if placement.output_of(id) == Some(got) && refs.sections.is_live(id) {
                let sub = placement.sub.get(id.index()).copied().unwrap_or(0);
                let header = &section.header;
                found.push((sub, id, header.sh_size, header.sh_addralign.max(1)));
            }
        }
    }
    found.sort_unstable_by_key(|&(sub, id, ..)| (sub, id));
    let mut sections = Vec::with_capacity(found.len());
    for (_, id, size, align) in found {
        at = at.checked_next_multiple_of(align)?;
        sections.push((id, at));
        at = at.checked_add(size)?;
    }
    if at <= WINDOW {
        return None;
    }
    sections.sort_unstable();
    Some(sections)
}

/// What the 16-bit TOC offsets in the live sections of `file` refer to.
fn needs_of<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    context: &Context,
    sections: &[(SectionId, u64)],
    file: usize,
) -> Option<Needs> {
    let object = refs.files.get(file)?.object.as_ref()?;
    let targets = refs.for_file(file)?;
    let mut needs = Needs {
        file,
        ..Needs::default()
    };
    for (index, section) in object.sections.iter().enumerate() {
        let index = u32::try_from(index).ok()?;
        if section.relocs == 0
            || section.header.sh_flags & crate::elf::read::consts::SHF_ALLOC == 0
            || !refs.sections.is_live_in(file, index)
        {
            continue;
        }
        let Some(Ok(Some(relocations))) = object
            .section(section.relocs)
            .map(|r| object.elf.relocation_section(section.relocs, &r.header))
        else {
            continue;
        };
        let data = object.section_data(section).unwrap_or_default();
        let mut skip = false;
        super::for_each_relocation!(context.arch, relocations.relocations, data, |rel| {
            if std::mem::take(&mut skip) {
                continue;
            }
            let Some(target) = targets.target(rel.symbol as usize) else {
                continue;
            };
            let flags = target
                .global
                .map_or(SymbolFlags::EMPTY, |id| refs.symbols.flags(id));
            let Ok(decision) =
                reloc::decide::<F>(context, &rel, data, &target, flags, section.header.sh_flags)
            else {
                continue;
            };
            let class = decision.class;
            skip = class.skip_next;
            match base_type(rel.r_type) {
                R_PPC64_TOC16 | R_PPC64_TOC16_DS => {
                    if let Some((id, start, offset)) = place_of(refs, sections, &target, rel.addend)
                    {
                        if needs.first.is_none_or(|(first, _)| start < first) {
                            needs.first = Some((start, id));
                        }
                        needs.end = needs.end.max(offset.saturating_add(1));
                    }
                }
                r_type if is_small_got_offset(r_type) => {
                    let kind = if class.kind == Kind::GdToIe {
                        GotKind::TpOff
                    } else if class.needs_got() {
                        class.slot
                    } else {
                        continue;
                    };
                    let owner = Addresses::<F>::owner(&target, file, rel.symbol);
                    needs.got.push((kind, shared_owner(kind, owner)));
                }
                _ => {}
            }
        });
    }
    needs.got.sort_unstable();
    needs.got.dedup();
    (needs.first.is_some() || !needs.got.is_empty()).then_some(needs)
}

/// The section of the output `.got` that `target + addend` is in, where
/// it starts and where the address is.
fn place_of<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    sections: &[(SectionId, u64)],
    target: &Target,
    addend: i64,
) -> Option<(SectionId, u64, u64)> {
    let Def::Section {
        file,
        section,
        value,
    } = target.def
    else {
        return None;
    };
    let id = refs.sections.id(file, section)?;
    let at = sections.binary_search_by_key(&id, |&(id, _)| id).ok()?;
    let &(_, start) = sections.get(at)?;
    let offset = start.checked_add(value.checked_add_signed(addend)?)?;
    Some((id, start, offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_entries_are_packed_and_found() {
        let global = |n| Owner::Global(SymbolId::new(n));
        let anchor = SectionId::new(7);
        let group = TocGroup::new(
            Some(anchor),
            vec![
                (GotKind::TpOff, global(3)),
                (GotKind::Address, global(9)),
                (GotKind::TlsGd, global(1)),
                (GotKind::Address, global(9)),
            ],
        );
        assert_eq!(group.got_size(), 32, "one, two and one words");
        let groups = TocGroups {
            group_of_file: vec![0, 1],
            groups: vec![group],
            anchors: vec![(anchor, 1)],
            symbol: None,
        };
        assert_eq!(groups.entry(0, global(9), GotKind::Address), None);
        assert_eq!(groups.entry(1, global(9), GotKind::Address), Some((1, 0)));
        assert_eq!(groups.entry(1, global(3), GotKind::TpOff), Some((1, 24)));
        assert_eq!(groups.entry(1, global(3), GotKind::Address), None);
        let placed = groups.place(
            vec![5usize, 7, 8],
            |&n| Some(SectionId::new(n)),
            |_, _, size| size as usize,
        );
        assert_eq!(placed, [5, 32, 7, 8]);
    }
}
