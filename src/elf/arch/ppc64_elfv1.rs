//! PowerPC64 big-endian, the ELFv1 ABI (`elf64ppc`).
//!
//! The relocations, the TOC and the instruction encodings are those of
//! [`super::ppc64`], read and written big-endian (`crate::arch::ppc64` is
//! generic over the byte order). What ELFv1 adds is **function
//! descriptors**: a global function symbol does not name its code but a
//! three-doubleword record in `.opd` holding the entry point, the TOC
//! pointer and the environment pointer. So:
//!
//! - `e_entry` is the address of `_start`'s descriptor, which falls out of
//!   resolving the symbol; a call through a pointer loads the first two
//!   doublewords and branches;
//! - a `bl` to a function, on the other hand, must reach the code, so the
//!   linker follows the descriptor: [`descriptor`] finds the
//!   `R_PPC64_ADDR64` that fills the first doubleword and the caller
//!   resolves it. Old compilers emitted a second, "dot" symbol (`.main`)
//!   for the code and relocated calls against it; then the symbol is an
//!   ordinary one in `.text` and nothing has to be followed.
//! - `R_PPC64_TOC`, which fills a descriptor's second doubleword, is the
//!   value of `.TOC.` ([`super::Kind::GotBase`]).
//!
//! **Dynamic linking.** The ABI's PLT is not code but an array of
//! function descriptors that the dynamic linker fills: `DT_PLTGOT` names
//! it, its first descriptor is the dynamic linker's own (the resolver's
//! entry point and TOC pointer, and the link map), and each
//! `R_PPC64_JMP_SLOT` names one of the others. In qld's model that array
//! is the `.got.plt` part, with three-word slots
//! ([`super::Arch::got_plt_slot_words`]); the `.plt` part is what the ABI
//! calls `.glink`, the resolver stub and one lazy entry per PLT index
//! ([`write_glink_header`], [`write_glink_entry`]); and the `.plt.sec`
//! part holds the call stubs ([`write_call_stub`]) that `bl`s to
//! preemptible functions reach. `DT_PPC64_GLINK` points 32 bytes before
//! the first lazy entry; `DT_PPC64_OPD`/`DT_PPC64_OPDSZ` are not written,
//! as GNU ld does not. In position-independent output a descriptor's two words get
//! `R_PPC64_RELATIVE` relocations like any other address.
//!
//! The address of a function of a shared library is the address of its
//! descriptor there, so a pointer to one is always a dynamic relocation
//! (`R_PPC64_ADDR64` against the symbol, in writable data): there are no
//! canonical PLT entries, and a reference that would need one is an
//! error.
//!
//! **IFUNC.** An IFUNC's PLT entry is filled at startup by
//! `R_PPC64_JMP_IREL`, which copies the descriptor the resolver returns
//! into it, as GNU ld's `.iplt` entries are; in a static executable the
//! `.got.plt` part holds only those. Calls go through the ordinary call
//! stub for that entry, and the address of the IFUNC is the address of the
//! entry, a descriptor like any other function's.
//!
//! **Several TOC pointers** serve small-model code as in ELFv2
//! ([`super::ppc64_toc`]). A function does not compute its TOC pointer here:
//! its callers load it from the descriptor. So a call into another TOC group
//! goes through a thunk that does what a call through a pointer does
//! ([`write_thunk`]), finding the descriptor from its own address, and so do
//! the PLT call stubs of such a link ([`write_pcrel_stub`]). Descriptors hold
//! the TOC pointer of their function's group ([`descriptor_toc_file`]).
//!
//! The ABI also keeps the caller's TOC pointer at 40(r1) rather than the
//! 24(r1) of ELFv2 ([`LD_R2_40_R1`]), and `e_flags` records ABI version 1.
//!
//! Relocation offsets differ too: a relocation whose field is 16 bits names
//! that halfword, which is the second half of a big-endian instruction
//! (GNU ld's `d_offset`, `crate::arch::ppc64::d_offset`).

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::arch::ppc64 as insn;
use crate::elf::read::consts::ppc64::*;
use crate::elf::read::consts::{STT_FUNC, STT_GNU_IFUNC};
use crate::elf::read::{Big, ElfFormat, Relocation, Relocations};
use crate::elf::refs::{Def, Refs};
use crate::ids::SectionId;

use super::shrink::{Edit, Relaxation, Rewrite, SectionRelax};
use super::{ApplyError, Branch, Class, ClassifyContext, ClassifyError, Kind, Width};

/// The ABI version the output's `e_flags` records: ELFv1.
pub const ABI_VERSION: u32 = 1;

/// The size of one `.opd` function descriptor: the entry point, the TOC
/// pointer and the environment pointer.
pub const OPD_ENTRY_SIZE: u64 = 24;

/// `ld r2, 40(r1)`: ELFv1 restores the TOC pointer from 40(r1), where
/// ELFv2 uses 24(r1).
pub const LD_R2_40_R1: u32 = 0xe841_0028;

/// `std r2, 40(r1)`: saves it there.
pub const STD_R2_40_R1: u32 = 0xf841_0028;

/// Size of a PLT call stub ([`write_call_stub`]): eight instructions.
pub const CALL_STUB_SIZE: u64 = 32;

/// Doublewords in one PLT entry, which is a function descriptor the
/// dynamic linker fills (entry point, TOC pointer, environment pointer).
/// The dynamic linker's own three doublewords at the start of the PLT
/// (the resolver's entry point and TOC pointer, and the link map) have the
/// same shape.
pub const PLT_SLOT_WORDS: u64 = 3;

/// Size of `__glink_PLTresolve`, the lazy-binding resolver stub at the
/// start of `.glink`: the doubleword that locates the PLT, then eleven
/// instructions. glibc expects the first lazy entry 32 bytes past
/// `DT_PPC64_GLINK`, which is therefore this size less 32.
pub const GLINK_HEADER_SIZE: u64 = 52;

/// Size of a lazy `.glink` entry whose PLT index fits `li r0, index`.
pub const GLINK_ENTRY_SIZE: u64 = 8;

/// The first PLT index that needs the three-instruction lazy entry
/// (`lis r0; ori r0; b`), which is how glibc's `GLINK_ENTRY_WORDS` counts
/// them too.
pub const GLINK_SHORT_ENTRIES: u64 = 0x8000;

/// The size of the first `count` lazy `.glink` entries: two instructions
/// each, three from index [`GLINK_SHORT_ENTRIES`] on.
#[must_use]
pub const fn glink_entries_size(count: u64) -> u64 {
    count
        .saturating_mul(GLINK_ENTRY_SIZE)
        .saturating_add(count.saturating_sub(GLINK_SHORT_ENTRIES).saturating_mul(4))
}

/// The name of the section that holds function descriptors.
pub const OPD_SECTION: &[u8] = b".opd";

/// Classifies ELFv1 relocation `r_type` at `offset` in section `data`.
///
/// Everything but `R_PPC64_TOC` is classified as for ELFv2
/// ([`super::ppc64::classify`]), in big-endian instruction words.
///
/// # Errors
///
/// As [`super::ppc64::classify`].
pub fn classify(
    r_type: u32,
    data: &[u8],
    offset: u64,
    context: ClassifyContext,
) -> Result<Class, ClassifyError> {
    // The second doubleword of a descriptor: the TOC pointer, with no
    // symbol and a zero addend.
    if super::ppc64::base_type(r_type) == R_PPC64_TOC {
        return Ok(Class::new(Kind::GotBase, Width::W64));
    }
    super::ppc64::classify::<Big>(r_type, data, offset, context)
}

/// The `R_PPC64_ADDR64` that fills the first doubleword of the function
/// descriptor at `target + addend`, with the index of the file that defines
/// it, when `target` is defined in a `.opd` section. The caller resolves
/// that relocation to get the code a `bl` must reach; the call's addend is
/// consumed here, as GNU ld's `opd_entry_value` does, because it selects
/// the descriptor rather than offsetting the code.
///
/// Returns `None` for a symbol that is not a descriptor (a "dot" symbol in
/// `.text`, a data symbol, an undefined one), which the caller then uses
/// as it is.
#[must_use]
pub fn descriptor<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    target: &crate::elf::refs::Target,
    addend: i64,
) -> Option<(usize, Relocation)> {
    let Def::Section {
        file,
        section,
        value,
    } = target.def
    else {
        return None;
    };
    entry_at(refs, file, section, value.checked_add_signed(addend)?).map(|entry| (file, entry))
}

/// The relocation that fills the first doubleword of the descriptor at
/// offset `value` of section `section` of `file`, when that is a `.opd`.
fn entry_at<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    file: usize,
    section: u32,
    value: u64,
) -> Option<Relocation> {
    let object = refs.files.get(file)?.object.as_ref()?;
    let opd = object.section(section)?;
    if opd.name != OPD_SECTION {
        return None;
    }
    let Relocations::Rela(relas) = object
        .elf
        .relocation_section(opd.relocs, &object.section(opd.relocs)?.header)
        .ok()??
        .relocations
    else {
        return None;
    };
    // `.rela.opd` holds two relocations per descriptor (`ADDR64` then
    // `TOC`), sorted by offset, so a binary search finds the entry point's.
    let (mut low, mut high) = (0usize, relas.len());
    while low < high {
        let middle = low.wrapping_add(high.wrapping_sub(low) / 2);
        let candidate = relas.get(middle)?;
        match candidate.offset.cmp(&value) {
            std::cmp::Ordering::Equal => {
                return (candidate.r_type == R_PPC64_ADDR64).then_some(candidate);
            }
            std::cmp::Ordering::Less => low = middle.checked_add(1)?,
            std::cmp::Ordering::Greater => high = middle,
        }
    }
    None
}

/// The file whose TOC pointer the code at `target + addend` runs with: the
/// one that defines the code a descriptor is for, or, when `--icf` folded
/// that code, the one whose copy was kept. `None` when it needs none that
/// can be told: a symbol that is not in a section, or code without
/// relocations (the register save and restore routines), which cannot use
/// `r2` or call what does.
#[must_use]
pub fn toc_file<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    target: &crate::elf::refs::Target,
    addend: i64,
) -> Option<usize> {
    let code = match descriptor(refs, target, addend) {
        Some((file, entry)) => refs.target(file, entry.symbol as usize)?,
        None => *target,
    };
    let Def::Section { file, section, .. } = code.def else {
        return None;
    };
    let input = refs.files.get(file)?.object.as_ref()?.section(section)?;
    if input.relocs == 0 {
        return None;
    }
    Some(
        refs.sections
            .id(file, section)
            .and_then(|id| refs.sections.resolve(id))
            .and_then(|id| refs.sections.locate(id))
            .map_or(file, |(file, _)| file),
    )
}

/// The file whose TOC pointer `rel` stands for: `file`, except in the
/// second doubleword of a descriptor, which holds that of the function's
/// code ([`toc_file`]).
#[must_use]
pub fn descriptor_toc_file<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    file: usize,
    section: u32,
    rel: &Relocation,
) -> usize {
    rel.offset
        .checked_sub(8)
        .and_then(|value| entry_at(refs, file, section, value))
        .and_then(|entry| {
            toc_file(
                refs,
                &refs.target(file, entry.symbol as usize)?,
                entry.addend,
            )
        })
        .unwrap_or(file)
}

/// The address of the descriptor of the function a call to `target +
/// addend` reaches, through which a call from another TOC group gets the
/// function's TOC pointer: the one `target` names, or, for a symbol of the
/// code itself (an old compiler's "dot" symbol), the one in the same file
/// that is for that code. `section_address` and `relax` are the layout's.
#[must_use]
pub fn callee_descriptor<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    section_address: &dyn Fn(SectionId) -> Option<u64>,
    relax: Option<&Relaxation>,
    target: &crate::elf::refs::Target,
    addend: i64,
) -> Option<u64> {
    let Def::Section {
        file,
        section,
        value,
    } = target.def
    else {
        return None;
    };
    let value = value.checked_add_signed(addend)?;
    let (opd, offset) = if in_opd(refs, target) {
        (section, value)
    } else {
        descriptor_of_code(refs, file, section, value)?
    };
    let id = refs.sections.id(file, opd)?;
    let offset = relax.map_or(offset, |relax| relax.map(id, offset));
    section_address(id)?.checked_add(offset)
}

/// The descriptor in `file` for the code at offset `value` of its section
/// `section`: the index of its `.opd` section, and the offset there.
fn descriptor_of_code<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    file: usize,
    section: u32,
    value: u64,
) -> Option<(u32, u64)> {
    let object = refs.files.get(file)?.object.as_ref()?;
    for (index, opd) in object.sections.iter().enumerate() {
        if opd.name != OPD_SECTION {
            continue;
        }
        let Some(Ok(Some(relocations))) = object
            .section(opd.relocs)
            .map(|r| object.elf.relocation_section(opd.relocs, &r.header))
        else {
            continue;
        };
        let Relocations::Rela(relas) = relocations.relocations else {
            continue;
        };
        for rel in relas.iter().filter(|rel| rel.r_type == R_PPC64_ADDR64) {
            let code = refs.target(file, rel.symbol as usize).map(|t| t.def);
            if let Some(Def::Section {
                file: owner,
                section: of,
                value: at,
            }) = code
                && (owner, of) == (file, section)
                && at.checked_add_signed(rel.addend) == Some(value)
            {
                return Some((u32::try_from(index).ok()?, rel.offset));
            }
        }
    }
    None
}

/// Whether `target` is defined in a `.opd` section.
#[must_use]
pub fn in_opd<F: ElfFormat>(refs: &Refs<'_, '_, F>, target: &crate::elf::refs::Target) -> bool {
    let Def::Section { file, section, .. } = target.def else {
        return false;
    };
    refs.files
        .get(file)
        .and_then(|f| f.object.as_ref())
        .and_then(|object| object.section(section))
        .is_some_and(|opd| opd.name == OPD_SECTION)
}

/// The type of global symbol `target`, whose definition has type `kind`, in
/// the output's symbol tables: as with GNU ld, every global symbol in `.opd`
/// is a function, whatever its object says.
#[must_use]
pub fn symbol_type<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    target: &crate::elf::refs::Target,
    kind: u8,
) -> u8 {
    let elfv1 = F::WORD_SIZE == 8
        && matches!(
            <F::Endian as crate::elf::read::Endian>::ENDIANNESS,
            crate::target::Endianness::Big
        );
    if elfv1 && !matches!(kind, STT_FUNC | STT_GNU_IFUNC) && in_opd(refs, target) {
        STT_FUNC
    } else {
        kind
    }
}

/// Whether the function whose descriptor's entry point `entry` fills (a
/// relocation of `file`) is not in the output: its section was garbage
/// collected, or discarded with its COMDAT group.
fn code_discarded<F: ElfFormat>(refs: &Refs<'_, '_, F>, file: usize, entry: &Relocation) -> bool {
    match refs.target(file, entry.symbol as usize).map(|t| t.def) {
        Some(Def::Section { file, section, .. }) => !refs.sections.is_present_in(file, section),
        _ => false,
    }
}

/// `--gc-sections`: calls `push` with what a reference to `target + addend`
/// keeps alive besides the section that defines `target`, when that is a
/// `.opd` section: the section of the function the descriptor is for.
///
/// `.opd` is one section per object, holding the descriptors of all its
/// functions, so its own relocations are not GC edges (or every function
/// of a live object would be kept); a function is kept by the references
/// to its descriptor instead, which is what GNU ld's `.opd` editing
/// amounts to. A reference that names no descriptor (into the middle of
/// one, or to a `.opd` without relocations where expected) keeps
/// everything the section refers to.
pub fn descriptor_edges<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    target: &crate::elf::refs::Target,
    addend: i64,
    push: &mut dyn FnMut(SectionId),
) {
    if !in_opd(refs, target) {
        return;
    }
    if let Some((owner, entry)) = descriptor(refs, target, addend) {
        if let Some(code) = refs
            .target(owner, entry.symbol as usize)
            .and_then(|code| refs.target_section(&code))
        {
            push(code);
        }
        return;
    }
    if let Def::Section { file, section, .. } = target.def {
        opd_edges(refs, file, section, push);
    }
}

/// Calls `push` with the section of every function `.opd` section
/// `section` of `file` holds a descriptor of (nothing when the section is
/// not a `.opd`).
///
/// This is what a reference to the section as a whole keeps alive, and,
/// read the other way, the functions that keep the section alive: a live
/// function's descriptor must be in the output even when nothing in the
/// link refers to it (`DT_INIT` names `_init`'s).
pub fn opd_edges<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    file: usize,
    section: u32,
    push: &mut dyn FnMut(SectionId),
) {
    let Some(object) = refs.files.get(file).and_then(|f| f.object.as_ref()) else {
        return;
    };
    let Some(Ok(Some(relocations))) = object
        .section(section)
        .filter(|opd| opd.name == OPD_SECTION)
        .and_then(|opd| {
            Some(
                object
                    .elf
                    .relocation_section(opd.relocs, &object.section(opd.relocs)?.header),
            )
        })
    else {
        return;
    };
    if let Relocations::Rela(relas) = relocations.relocations {
        for rel in relas.iter() {
            if let Some(to) = refs
                .target(file, rel.symbol as usize)
                .and_then(|to| refs.target_section(&to))
            {
                push(to);
            }
        }
    }
}

/// The edits that take the descriptors of functions that are not in the
/// output (collected, or discarded with a COMDAT group) out of every `.opd`
/// of the link, as GNU ld's `ppc64_elf_edit_opd` does.
///
/// A section is only edited when it is what compilers write: an
/// `R_PPC64_ADDR64` and an `R_PPC64_TOC` per descriptor, in order, and
/// descriptors of 24 bytes, or of 16 where one overlaps the unused third
/// word of the one before. Dead descriptors of other sections stay, zeroed
/// ([`DeadDescriptors`]). With `expand` (`--non-overlapping-opd`),
/// descriptors of 16 bytes get a third word of their own.
#[must_use]
pub fn opd_edits<F: ElfFormat>(refs: &Refs<'_, '_, F>, expand: bool) -> Relaxation {
    let sections: Vec<Vec<SectionRelax>> = refs
        .files
        .par_iter()
        .enumerate()
        .map(|(file, input)| {
            let Some(object) = &input.object else {
                return Vec::new();
            };
            object
                .sections
                .iter()
                .enumerate()
                .filter(|(_, section)| section.name == OPD_SECTION)
                .filter_map(|(index, _)| {
                    section_edits(refs, file, u32::try_from(index).ok()?, expand)
                })
                .collect()
        })
        .collect();
    let sections = sections.into_iter().flatten().collect();
    Relaxation::new(refs.sections.len(), sections, R_PPC64_NONE)
}

/// [`opd_edits`] for `.opd` section `index` of `file`: `None` when all its
/// descriptors stay, or it does not look as expected.
fn section_edits<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    file: usize,
    index: u32,
    expand: bool,
) -> Option<SectionRelax> {
    let id = refs.sections.id(file, index)?;
    if !refs.sections.is_live(id) {
        return None;
    }
    let object = refs.files.get(file)?.object.as_ref()?;
    let opd = object.section(index)?;
    let Relocations::Rela(relas) = object
        .elf
        .relocation_section(opd.relocs, &object.section(opd.relocs)?.header)
        .ok()??
        .relocations
    else {
        return None;
    };
    let mut edits = Vec::new();
    let mut delta = 0u64;
    let mut expected = 0u64;
    let mut entries = relas.iter().enumerate().peekable();
    while let Some((position, entry)) = entries.next() {
        let (_, toc) = entries.next()?;
        if entry.offset != expected
            || entry.r_type != R_PPC64_ADDR64
            || toc.r_type != R_PPC64_TOC
            || toc.offset != entry.offset.checked_add(8)?
        {
            return None;
        }
        let end = entries
            .peek()
            .map_or(opd.header.sh_size, |(_, next)| next.offset);
        let size = end.checked_sub(entry.offset)?;
        if size != OPD_ENTRY_SIZE && size != OPD_ENTRY_SIZE.wrapping_sub(8) {
            return None;
        }
        expected = end;
        let seq = u32::try_from(position).ok()?;
        if !code_discarded(refs, file, &entry) {
            let missing = OPD_ENTRY_SIZE.saturating_sub(size);
            if expand && missing != 0 {
                // After the last byte of the descriptor, so that what is
                // after it moves and its own relocations do not.
                delta = delta.wrapping_sub(missing);
                let seq = seq.checked_add(1)?;
                edits.push(Edit {
                    seq,
                    index: seq,
                    offset: end.checked_sub(1)?,
                    remove: 0,
                    delta,
                    rewrite: Rewrite::Insert(u32::try_from(missing).ok()?),
                });
            }
            continue;
        }
        delta = delta.wrapping_add(size);
        // One edit per relocation, so that both count as deleted; the
        // first removes the bytes.
        for (seq, rel, remove) in [(seq, entry, size), (seq.checked_add(1)?, toc, 0)] {
            edits.push(Edit {
                seq,
                index: seq,
                offset: rel.offset,
                remove: u32::try_from(remove).ok()?,
                delta,
                rewrite: Rewrite::Delete,
            });
        }
    }
    (!edits.is_empty()).then_some(SectionRelax {
        id,
        edits,
        sorted: true,
    })
}

/// Whether `target` is the descriptor of a function that is not in the
/// output, so the symbol is left out of the symbol table.
#[must_use]
pub fn is_dead_descriptor<F: ElfFormat>(
    refs: &Refs<'_, '_, F>,
    target: &crate::elf::refs::Target,
) -> bool {
    descriptor(refs, target, 0).is_some_and(|(file, entry)| code_discarded(refs, file, &entry))
}

/// Finds the relocations of dead descriptors while the relocations of a
/// section are walked in order: a descriptor whose function is not in the
/// output is deleted ([`opd_edits`]) or keeps its three words zero, with no
/// dynamic relocation, rather than being a reference to a discarded
/// section. A `.toc` entry for such a function, which only the function's
/// discarded callers used, is left zero too, as with GNU ld.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeadDescriptors {
    /// This is an ELFv1 link.
    elfv1: bool,
    /// The section is a `.opd` of one.
    opd: bool,
    /// The section is a `.toc` of one.
    toc: bool,
    /// The end of the dead descriptor's relocated words.
    until: u64,
}

impl DeadDescriptors {
    /// For the relocations of a section named `name`, in a link for `arch`.
    #[must_use]
    pub fn new(arch: super::Arch, name: &[u8]) -> Self {
        let elfv1 = arch == super::Arch::Ppc64Be;
        Self {
            elfv1,
            opd: elfv1 && name == OPD_SECTION,
            toc: elfv1 && name == b".toc",
            until: 0,
        }
    }

    /// Whether `rel`, a relocation of `file` against `target`, belongs to
    /// a dead descriptor: the `R_PPC64_ADDR64` of an entry point whose
    /// section is not in the output, or the `R_PPC64_TOC` after it; or
    /// whether it fills a `.toc` entry with the address of one.
    ///
    /// Always inlined: it is asked for every relocation, and answers with
    /// two flags for every other architecture.
    #[inline(always)]
    pub fn skips<F: ElfFormat>(
        &mut self,
        refs: &Refs<'_, '_, F>,
        target: &crate::elf::refs::Target,
        rel: &Relocation,
    ) -> bool {
        (self.opd && self.check(refs, target, rel))
            || (self.toc && self.names_dead(refs, target, rel))
    }

    /// Whether `rel`, a relocation of a file of the link against `target`,
    /// refers to the descriptor of a function that is not in the output.
    #[inline]
    pub fn names_dead<F: ElfFormat>(
        &self,
        refs: &Refs<'_, '_, F>,
        target: &crate::elf::refs::Target,
        rel: &Relocation,
    ) -> bool {
        self.elfv1
            && in_opd(refs, target)
            && descriptor(refs, target, rel.addend)
                .is_some_and(|(file, entry)| code_discarded(refs, file, &entry))
    }

    #[cold]
    #[inline(never)]
    fn check<F: ElfFormat>(
        &mut self,
        refs: &Refs<'_, '_, F>,
        target: &crate::elf::refs::Target,
        rel: &Relocation,
    ) -> bool {
        if rel.offset < self.until {
            return true;
        }
        if super::ppc64::base_type(rel.r_type) == R_PPC64_ADDR64
            && let Def::Section { file, section, .. } = target.def
            && !refs.sections.is_present_in(file, section)
        {
            // The entry point and the TOC pointer; the third word has no
            // relocation.
            self.until = rel.offset.saturating_add(16);
            return true;
        }
        false
    }
}

fn encode_error(error: insn::EncodeError) -> ApplyError {
    match error {
        insn::EncodeError::Overflow => ApplyError::Overflow,
        insn::EncodeError::BadInstruction => ApplyError::BadInstruction,
    }
}

/// The instructions of a call stub from where `r12` holds the entry point:
/// jump there with the callee's TOC pointer, read `toc` bytes from `r11`,
/// and with `--plt-static-chain` the static chain, 8 bytes further.
///
/// Unless `--no-plt-thread-safe` is given, an `xor`/`add` pair makes the
/// load of the TOC pointer depend on the load of the entry point, so a
/// thread racing the dynamic linker's lazy update of the descriptor (TOC
/// pointer first, entry point last) never pairs a new entry point with an
/// old TOC pointer.
fn enter_function(toc: u32, options: crate::args::Ppc64PltOptions) -> impl Iterator<Item = u32> {
    let order: &[u32] = if options.thread_unsafe {
        &[]
    } else {
        &[XOR_R2_R12_R12, ADD_R11_R11_R2]
    };
    let chain = options
        .static_chain
        .then_some(LD_R11_0_R11 | (toc.wrapping_add(8) & 0xffff));
    std::iter::once(insn::MTCTR_R12)
        .chain(order.iter().copied())
        .chain([LD_R2_0_R11 | toc])
        .chain(chain)
        .chain([insn::BCTR])
}

/// Writes `words` from the start of `out`, and `nop`s after them.
fn write_code(out: &mut [u8], words: impl Iterator<Item = u32>) -> Result<(), ApplyError> {
    super::ppc64::write_nops::<Big>(out);
    let words: Vec<u32> = words.collect();
    insn::write_words::<Big>(out, 0, &words).map_err(encode_error)
}

/// The size of a PLT call stub, padding included.
#[must_use]
pub fn call_stub_size(flags: super::PltFlags) -> u64 {
    let base = if flags.pc_relative {
        PCREL_STUB_SIZE
    } else {
        CALL_STUB_SIZE
    };
    let chain = if flags.ppc64.static_chain { 4 } else { 0 };
    let order = if flags.ppc64.thread_unsafe { 8 } else { 0 };
    let size = base.saturating_add(chain).saturating_sub(order);
    super::ppc64::stub_pitch(size, flags)
}

/// Writes the PLT call stub at `address` for the PLT entry (a function
/// descriptor) at `slot`, in the form `flags` ask for; `toc` is the TOC
/// pointer.
///
/// # Errors
///
/// [`ApplyError`] when the entry is more than 2 GiB from the TOC pointer
/// (or the stub, when that finds it from its own address), misaligned, or
/// `out` is too short.
pub fn write_stub(
    out: &mut [u8],
    address: u64,
    slot: u64,
    toc: u64,
    flags: super::PltFlags,
) -> Result<(), ApplyError> {
    if flags.pc_relative {
        write_pcrel_stub(out, address, slot, flags.ppc64)
    } else {
        write_call_stub(out, slot, toc, flags.ppc64)
    }
}

/// Writes the PLT call stub for the PLT entry (a function descriptor) at
/// `slot`, addressed from the TOC pointer `toc`: save the caller's TOC
/// pointer, load the entry point and the callee's TOC pointer out of the
/// descriptor, and jump (`enter_function`). The caller's `nop` after the
/// `bl` reloads its own TOC pointer ([`finish_call`]).
///
/// GNU ld's stub with `--plt-thread-safe` compares the TOC pointer with
/// zero instead when the lazy entry is in reach. Unlike GNU ld, the `addis`
/// is kept when its operand is zero, so every stub has the same size.
///
/// When the words straddle a 64 KiB boundary of the TOC (the displacement
/// of a later one would be 0x8000 or more), the first load leaves the
/// descriptor's address in `r11` (GNU ld adds an `addi`).
///
/// An IFUNC's PLT entry is filled at startup by `R_PPC64_JMP_IREL`, so its
/// stub is the same.
///
/// # Errors
///
/// [`ApplyError`] when the entry is more than 2 GiB from the TOC pointer,
/// misaligned, or `out` is too short.
pub fn write_call_stub(
    out: &mut [u8],
    slot: u64,
    toc: u64,
    options: crate::args::Ppc64PltOptions,
) -> Result<(), ApplyError> {
    let offset = slot.wrapping_sub(toc) as i64;
    if !insn::fits_signed(offset.wrapping_add(0x8000), 32) || offset & 3 != 0 {
        return Err(ApplyError::Overflow);
    }
    let value = offset as u64;
    let lo = insn::lo(value);
    let last = if options.static_chain { 16 } else { 8 };
    let (load, next) = if lo < 0x8000 && lo.wrapping_add(last) >= 0x8000 {
        (LDU_R12_0_R11 | lo, 8)
    } else {
        (LD_R12_0_R11 | lo, lo.wrapping_add(8) & 0xffff)
    };
    let start = [STD_R2_40_R1, ADDIS_R11_R2 | insn::ha(value), load];
    write_code(out, start.into_iter().chain(enter_function(next, options)))
}

/// Size of a thunk ([`write_thunk`]).
pub const THUNK_SIZE: u64 = 40;

/// Size of a call stub that finds the PLT entry from its own address
/// ([`write_pcrel_stub`]).
pub const PCREL_STUB_SIZE: u64 = 48;

/// The start of a stub at `address` that enters a function through the
/// descriptor at `descriptor`, whatever the caller's TOC pointer is: save
/// that, and leave the descriptor's address in `r11` and the entry point in
/// `r12`.
fn load_descriptor(address: u64, descriptor: u64) -> Result<[u32; 7], ApplyError> {
    // From the label the `bcl` leaves in the link register.
    let offset = descriptor.wrapping_sub(address.wrapping_add(12)) as i64;
    if !insn::fits_signed(offset.wrapping_add(0x8000), 32) || offset & 3 != 0 {
        return Err(ApplyError::Overflow);
    }
    let value = offset as u64;
    Ok([
        STD_R2_40_R1,
        0x7d88_02a6,                   // mflr r12
        0x429f_0005,                   // bcl 20, 31, 1f
        0x7d68_02a6,                   // 1: mflr r11
        0x7d88_03a6,                   // mtlr r12
        0x3d6b_0000 | insn::ha(value), // addis r11, r11, ha
        LDU_R12_0_R11 | insn::lo(value),
    ])
}

/// Writes the call stub at `address` for the PLT entry at `slot` in a link
/// with several TOC pointers ([`super::ppc64_toc`]): [`write_call_stub`]'s
/// work, but the PLT entry is found from the stub's own address.
///
/// # Errors
///
/// [`ApplyError`] when the entry is out of reach, or `out` is too short.
pub fn write_pcrel_stub(
    out: &mut [u8],
    address: u64,
    slot: u64,
    options: crate::args::Ppc64PltOptions,
) -> Result<(), ApplyError> {
    let start = load_descriptor(address, slot)?;
    write_code(out, start.into_iter().chain(enter_function(8, options)))
}

/// The bits of a thunk key that make it a descriptor's address: the thunk
/// saves `r2` and enters the function with the TOC pointer the descriptor
/// holds.
const VIA_DESCRIPTOR: u64 = insn::THUNK_VIA_SLOT | insn::THUNK_SAVE_TOC;

/// The key of the thunk `branch` needs: as [`super::ppc64::branch_thunk`],
/// and for a call into another TOC group the descriptor of the callee
/// ([`callee_descriptor`]), which [`Branch::slot`] holds.
#[must_use]
pub fn branch_thunk(branch: Branch) -> Option<u64> {
    if switches_toc(branch) {
        return branch.slot.map(|slot| slot | VIA_DESCRIPTOR);
    }
    super::ppc64::branch_thunk(branch)
}

/// Writes the thunk at address `address` for `key` into `out` at `at`: a
/// range-extension thunk (`crate::arch::ppc64::thunk`), or one that enters
/// a function of another TOC group through its descriptor.
///
/// # Errors
///
/// [`ApplyError`] when the destination is out of reach, or `out` is too
/// short.
pub fn write_thunk(out: &mut [u8], at: u64, address: u64, key: u64) -> Result<(), ApplyError> {
    let after = |bytes: u64| at.checked_add(bytes).ok_or(ApplyError::OutOfBounds);
    if key & VIA_DESCRIPTOR == VIA_DESCRIPTOR {
        let start = load_descriptor(address, key & !VIA_DESCRIPTOR)?;
        insn::write_words::<Big>(out, at, &start).map_err(encode_error)?;
        let rest = [insn::MTCTR_R12, LD_R2_0_R11 | 8, insn::BCTR];
        return insn::write_words::<Big>(out, after(28)?, &rest).map_err(encode_error);
    }
    insn::write_thunk::<Big>(out, at, address, key).map_err(encode_error)?;
    insn::write_words::<Big>(out, after(insn::THUNK_SIZE)?, &[insn::TRAP]).map_err(encode_error)
}

/// Whether `branch` is a call into another TOC group.
fn switches_toc(branch: Branch) -> bool {
    branch.toc_switch && !branch.via_stub && branch.r_type == R_PPC64_REL24
}

/// `ldu r12, 0(r11)`: loads the word, and leaves its address in `r11`.
const LDU_R12_0_R11: u32 = 0xe98b_0001;
/// `addis r11, r2, 0`.
const ADDIS_R11_R2: u32 = 0x3d62_0000;
/// `ld r12, 0(r11)`.
const LD_R12_0_R11: u32 = 0xe98b_0000;
/// `ld r2, 0(r11)`.
const LD_R2_0_R11: u32 = 0xe84b_0000;
/// `ld r11, 0(r11)`.
const LD_R11_0_R11: u32 = 0xe96b_0000;
/// `xor r2, r12, r12`: zero, but depending on `r12`.
const XOR_R2_R12_R12: u32 = 0x7d82_6278;
/// `add r11, r11, r2`.
const ADD_R11_R11_R2: u32 = 0x7d6b_1214;

/// Writes `__glink_PLTresolve` at address `glink` (the start of `.glink`),
/// for the PLT at `plt`: a doubleword holding the PLT's distance, then the
/// code every lazy entry branches to, which loads the resolver's entry
/// point and TOC pointer and the link map from the PLT's first three
/// doublewords (where the dynamic linker put them) and jumps, with the
/// PLT index the lazy entry left in `r0`. The same code as GNU ld's.
///
/// # Errors
///
/// [`ApplyError`] when `out` is too short.
pub fn write_glink_header(out: &mut [u8], glink: u64, plt: u64) -> Result<(), ApplyError> {
    // Relative to the label the `bcl` leaves in the link register.
    let delta = plt.wrapping_sub(glink.wrapping_add(16));
    out.get_mut(..8)
        .ok_or(ApplyError::OutOfBounds)?
        .copy_from_slice(&delta.to_be_bytes());
    let words = [
        0x7d88_02a6,          // mflr r12
        0x429f_0005,          // bcl 20, 31, 1f
        0x7d68_02a6,          // 1: mflr r11
        LD_R2_0_R11 | 0xfff0, // ld r2, -16(r11)
        0x7d88_03a6,          // mtlr r12
        0x7d62_5a14,          // add r11, r2, r11
        LD_R12_0_R11,         // ld r12, 0(r11)
        LD_R2_0_R11 | 8,      // ld r2, 8(r11)
        insn::MTCTR_R12,
        LD_R11_0_R11 | 16, // ld r11, 16(r11)
        insn::BCTR,
    ];
    insn::write_words::<Big>(out, 8, &words).map_err(encode_error)
}

/// Writes the lazy `.glink` entry of PLT entry `index` at address `entry`:
/// the index into `r0`, then a branch to `__glink_PLTresolve`, 8 bytes
/// into the `.glink` at `glink`. `out` is
/// [`glink_entries_size`]`(index + 1) - glink_entries_size(index)` bytes.
///
/// # Errors
///
/// [`ApplyError`] when the resolver is out of reach or the index does not
/// fit 32 bits.
pub fn write_glink_entry(
    out: &mut [u8],
    entry: u64,
    glink: u64,
    index: u64,
) -> Result<(), ApplyError> {
    let resolve = glink.wrapping_add(8);
    let branch = |from: u64| -> Result<u32, ApplyError> {
        let delta = resolve.wrapping_sub(from) as i64;
        if !insn::fits_signed(delta, 26) || delta & 3 != 0 {
            return Err(ApplyError::Overflow);
        }
        Ok(insn::B | (delta as u32 & 0x03ff_fffc))
    };
    if index < GLINK_SHORT_ENTRIES {
        // li r0, index
        let words = [0x3800_0000 | index as u32, branch(entry.wrapping_add(4))?];
        return insn::write_words::<Big>(out, 0, &words).map_err(encode_error);
    }
    let index = u32::try_from(index).map_err(|_| ApplyError::Overflow)?;
    let words = [
        0x3c00_0000 | (index >> 16),    // lis r0, index@h
        0x6000_0000 | (index & 0xffff), // ori r0, r0, index@l
        branch(entry.wrapping_add(8))?,
    ];
    insn::write_words::<Big>(out, 0, &words).map_err(encode_error)
}

/// Finishes a direct call as [`super::ppc64::finish_call`] does, with the
/// ELFv1 TOC save slot: the `nop` after a `bl` through a stub becomes
/// `ld r2, 40(r1)`.
///
/// # Errors
///
/// As [`super::ppc64::finish_call`]; [`ApplyError::BadInstruction`] also
/// for a call into another TOC group whose callee has no descriptor.
pub fn finish_call(out: &mut [u8], offset: u64, branch: Branch) -> Result<(), ApplyError> {
    let next = offset.wrapping_add(4);
    let at = usize::try_from(next).map_err(|_| ApplyError::OutOfBounds)?;
    if switches_toc(branch) {
        // As in [`super::ppc64::finish_call`], the call has to restore
        // `r2`. Without a descriptor the callee's own is unknown.
        let call = usize::try_from(offset)
            .ok()
            .and_then(|at| insn::read_insn::<Big>(out, at))
            .is_some_and(|insn| insn & 1 != 0);
        let restores = matches!(
            insn::read_insn::<Big>(out, at),
            Some(insn::NOP | LD_R2_40_R1)
        );
        if !call || !restores || branch.slot.is_none() {
            return Err(ApplyError::BadInstruction);
        }
        return insn::write_insn::<Big>(out, at, LD_R2_40_R1).ok_or(ApplyError::OutOfBounds);
    }
    if !(branch.r_type == R_PPC64_REL24 && branch.via_stub) {
        return super::ppc64::finish_call::<Big>(out, offset, branch);
    }
    if insn::read_insn::<Big>(out, at) == Some(insn::NOP) {
        insn::write_insn::<Big>(out, at, LD_R2_40_R1).ok_or(ApplyError::OutOfBounds)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::arch::{GotKind, TlsMode};

    fn exec() -> ClassifyContext {
        ClassifyContext::static_exec(true)
    }

    #[test]
    fn toc_is_the_toc_base() {
        let toc = classify(R_PPC64_TOC, &[], 0, exec()).unwrap();
        assert_eq!(toc.kind, Kind::GotBase);
        assert_eq!(toc.width, Width::W64);
        assert!(toc.uses_got_base());
    }

    #[test]
    fn the_rest_is_classified_as_for_elfv2() {
        let call = classify(R_PPC64_REL24, &[], 0, exec()).unwrap();
        assert_eq!(call.kind, Kind::Pc);
        assert_eq!(
            call.width,
            Width::Ppc(crate::arch::ppc64::Field::Rel24),
            "the branch field is the ELFv2 one"
        );
        let entry = classify(R_PPC64_ADDR64, &[], 0, exec()).unwrap();
        assert_eq!(entry.kind, Kind::Abs);
        assert_eq!(entry.width, Width::W64);
        let got = classify(R_PPC64_GOT16_LO_DS, &[], 0, exec()).unwrap();
        assert_eq!(got.slot, GotKind::Address);
        let tls = ClassifyContext {
            tls: TlsMode::LocalExec,
            ..exec()
        };
        assert_eq!(
            classify(R_PPC64_GOT_TPREL16_HA, &[], 0, tls).unwrap().kind,
            Kind::IeToLe
        );
    }

    fn words(code: &[u8]) -> Vec<u32> {
        code.as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_be_bytes(*w))
            .collect()
    }

    /// The thread-safe stub, and its `ldu` form when the two words of the
    /// PLT entry straddle a 64 KiB boundary of the TOC.
    #[test]
    fn call_stubs_load_the_descriptor() {
        let default = crate::args::Ppc64PltOptions::default();
        let mut stub = [0u8; 32];
        write_call_stub(&mut stub, 0x1_0018, 0x2_8000, default).unwrap();
        assert_eq!(
            words(&stub),
            [
                0xf841_0028, // std r2, 40(r1)
                0x3d62_ffff, // addis r11, r2, -1
                0xe98b_8018, // ld r12, -32744(r11)
                0x7d89_03a6, // mtctr r12
                0x7d82_6278, // xor r2, r12, r12
                0x7d6b_1214, // add r11, r11, r2
                0xe84b_8020, // ld r2, -32736(r11)
                0x4e80_0420, // bctr
            ]
        );
        // The second word 8 bytes below the TOC pointer: lo is -8, lo + 8
        // is 0 with the same `addis`.
        write_call_stub(&mut stub, 0x2_7ff8, 0x2_8000, default).unwrap();
        assert_eq!(words(&stub)[1..3], [0x3d62_0000, 0xe98b_fff8]);
        assert_eq!(words(&stub)[6], 0xe84b_0000);
        // lo is 0x7ff8: lo + 8 does not fit, the address is formed first.
        write_call_stub(&mut stub, 0x2_fff8, 0x2_8000, default).unwrap();
        assert_eq!(
            words(&stub),
            [
                0xf841_0028,
                0x3d62_0000, // addis r11, r2, 0
                0xe98b_7ff9, // ldu r12, 32760(r11)
                0x7d89_03a6,
                0x7d82_6278,
                0x7d6b_1214,
                0xe84b_0008, // ld r2, 8(r11)
                0x4e80_0420,
            ]
        );
        assert_eq!(
            write_call_stub(&mut stub, 0x1_0000_0000_0000, 0, default),
            Err(ApplyError::Overflow)
        );
        assert_eq!(
            write_call_stub(&mut stub[..28], 0x1_0018, 0x2_8000, default),
            Err(ApplyError::Overflow)
        );
    }

    /// `--plt-static-chain`, `--no-plt-thread-safe` and `--plt-align`.
    #[test]
    fn call_stubs_follow_the_options() {
        let mut flags = super::super::PltFlags::default();
        flags.ppc64.static_chain = true;
        assert_eq!(call_stub_size(flags), 36);
        flags.ppc64.thread_unsafe = true;
        assert_eq!(call_stub_size(flags), 28);
        flags.ppc64.align = 5;
        assert_eq!(call_stub_size(flags), 32);
        let mut stub = [0u8; 32];
        write_stub(&mut stub, 0, 0x1_0018, 0x2_8000, flags).unwrap();
        assert_eq!(
            words(&stub),
            [
                0xf841_0028, // std r2, 40(r1)
                0x3d62_ffff, // addis r11, r2, -1
                0xe98b_8018, // ld r12, -32744(r11)
                0x7d89_03a6, // mtctr r12
                0xe84b_8020, // ld r2, -32736(r11)
                0xe96b_8028, // ld r11, -32728(r11)
                0x4e80_0420, // bctr
                0x6000_0000,
            ]
        );
        // The third word is past the boundary: the address is formed first.
        write_stub(&mut stub, 0, 0x2_fff0, 0x2_8000, flags).unwrap();
        assert_eq!(
            words(&stub)[2..6],
            [0xe98b_7ff1, 0x7d89_03a6, 0xe84b_0008, 0xe96b_0010]
        );
        flags.ppc64.static_chain = false;
        flags.ppc64.align = -5;
        assert_eq!(call_stub_size(flags), 32);
        flags.ppc64.align = -4;
        flags.ppc64.thread_unsafe = false;
        assert_eq!(call_stub_size(flags), 32);
        flags.pc_relative = true;
        flags.ppc64.align = 6;
        assert_eq!(call_stub_size(flags), 64);
    }

    /// `.glink` as glibc's `elf_machine_runtime_setup` walks it: the first
    /// lazy entry 32 bytes past `DT_PPC64_GLINK`, two instructions each,
    /// three from index 0x8000 on.
    #[test]
    fn glink_matches_the_dynamic_linker() {
        assert_eq!(GLINK_HEADER_SIZE - 32, 20);
        assert_eq!(glink_entries_size(0), 0);
        assert_eq!(glink_entries_size(3), 24);
        assert_eq!(glink_entries_size(0x8000), 0x4_0000);
        assert_eq!(glink_entries_size(0x8002), 0x4_0000 + 24);
        let mut header = [0u8; GLINK_HEADER_SIZE as usize];
        write_glink_header(&mut header, 0x300, 0x2_0000).unwrap();
        assert_eq!(
            u64::from_be_bytes(header[..8].try_into().unwrap()),
            0x1_fcf0
        );
        assert_eq!(
            words(&header[8..]),
            [
                0x7d88_02a6,
                0x429f_0005,
                0x7d68_02a6,
                0xe84b_fff0,
                0x7d88_03a6,
                0x7d62_5a14,
                0xe98b_0000,
                0xe84b_0008,
                0x7d89_03a6,
                0xe96b_0010,
                0x4e80_0420,
            ]
        );
        assert_eq!(
            write_glink_header(&mut header[..48], 0x300, 0x2_0000),
            Err(ApplyError::Overflow)
        );
        let mut entry = [0u8; 8];
        write_glink_entry(&mut entry, 0x334, 0x300, 0).unwrap();
        // li r0, 0; b __glink_PLTresolve (0x308)
        assert_eq!(words(&entry), [0x3800_0000, 0x4bff_ffd0]);
        write_glink_entry(&mut entry, 0x33c, 0x300, 0x7fff).unwrap();
        assert_eq!(words(&entry), [0x3800_7fff, 0x4bff_ffc8]);
        let mut long = [0u8; 12];
        write_glink_entry(&mut long, 0x1000, 0x300, 0x1_8001).unwrap();
        // lis r0, 1; ori r0, r0, 0x8001; b 0x308
        assert_eq!(words(&long), [0x3c00_0001, 0x6000_8001, 0x4bff_f300]);
    }

    /// A 16-bit field is the second halfword of a big-endian instruction,
    /// so a field that rewrites the whole instruction starts two bytes
    /// before the relocation's place.
    #[test]
    fn half_fields_name_the_halfword() {
        use crate::arch::ppc64::{Field, d_offset};
        assert_eq!(d_offset::<Big>(), 2);
        assert_eq!(d_offset::<crate::elf::read::Little>(), 0);
        assert!(Field::LoDsToc.rewrites_from_half());
        assert!(Field::HaToc.rewrites_from_half());
        assert!(!Field::Rel24.rewrites_from_half());
        assert!(!Field::Ha.rewrites_from_half());
    }

    /// A call into another TOC group goes through a thunk that enters the
    /// callee by its descriptor, and restores `r2` after it.
    #[test]
    fn calls_that_switch_tocs() {
        let call = Branch {
            r_type: R_PPC64_REL24,
            place: 0,
            target: 0x100,
            st_other: 0,
            via_stub: false,
            slot: Some(0x2_0010),
            toc_switch: true,
            keeps_toc: false,
        };
        assert_eq!(branch_thunk(call), Some(0x2_0010 | VIA_DESCRIPTOR));
        let code = |insns: [u32; 2]| {
            let [a, b] = insns.map(u32::to_be_bytes);
            [a, b].concat()
        };
        let mut out = code([0x4800_0001, insn::NOP]);
        assert_eq!(finish_call(&mut out, 0, call), Ok(()));
        assert_eq!(words(&out), [0x4800_0001, LD_R2_40_R1]);
        // A tail call, a call without a nop, and no descriptor.
        for (insns, slot) in [
            ([0x4800_0000, insn::NOP], call.slot),
            ([0x4800_0001, insn::BCTR], call.slot),
            ([0x4800_0001, insn::NOP], None),
        ] {
            assert_eq!(
                finish_call(&mut code(insns), 0, Branch { slot, ..call }),
                Err(ApplyError::BadInstruction)
            );
        }
        assert_eq!(
            finish_call(&mut code([0x4800_0001, 0])[..4], 0, call),
            Err(ApplyError::BadInstruction)
        );

        let mut thunk = [0u8; THUNK_SIZE as usize];
        write_thunk(&mut thunk, 0, 0x1_0000, 0x2_0010 | VIA_DESCRIPTOR).unwrap();
        assert_eq!(
            words(&thunk),
            [
                0xf841_0028, // std r2, 40(r1)
                0x7d88_02a6, // mflr r12
                0x429f_0005, // bcl 20, 31, .+4
                0x7d68_02a6, // mflr r11
                0x7d88_03a6, // mtlr r12
                0x3d6b_0001, // addis r11, r11, 1
                0xe98b_0005, // ldu r12, 4(r11)
                0x7d89_03a6, // mtctr r12
                0xe84b_0008, // ld r2, 8(r11)
                0x4e80_0420, // bctr
            ]
        );
        assert_eq!(
            write_thunk(&mut thunk[..36], 0, 0x1_0000, 0x2_0010 | VIA_DESCRIPTOR),
            Err(ApplyError::Overflow)
        );
    }
}
