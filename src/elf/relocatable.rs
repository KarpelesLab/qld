//! Relocatable output (`-r`).
//!
//! A relocatable link combines objects into one object. Section headers
//! retain script addresses, while symbols and relocation offsets stay
//! section-relative. Relocations are rewritten for the next link. The
//! pipeline shares input collection, resolution, COMDAT
//! deduplication and (only when asked) `--gc-sections` with final links; this
//! module then plans and writes the output.
//!
//! # Sections
//!
//! A linker script (`-T`, or else the built-in `-r` layout of
//! [`crate::elf::script_layout::defaults::relocatable_script`]) decides the
//! output sections it names, in its order
//! ([`crate::elf::script_layout::relocatable`]); the rules below place the
//! rest after them.
//!
//! Input sections with the same name, type class (`SHT_NOBITS` joins
//! `SHT_PROGBITS`) and allocation are concatenated into one output section,
//! in order of first appearance. Members of a section group — a COMDAT
//! group that was kept, or any other group — stay in sections of their
//! own, listed by an output `SHT_GROUP` section (all group sections come
//! first, as with GNU ld). With `--force-group-allocation` only selection
//! and garbage collection use the groups. The surviving members follow
//! ordinary placement rules. `SHF_LINK_ORDER` sections outside
//! groups are combined when the sections they link to share an output
//! section (GNU ld's `elf_orphan_compatible`), ordered by where those
//! sections ended up; one whose linked-to section is gone is dropped.
//! Sections a final link consumes are kept: `SHF_EXCLUDE` sections,
//! `.note.GNU-stack` and `.gnu.warning*`. `.note.gnu.property` is merged as
//! in final links. Merged (`SHF_MERGE`) sections are concatenated, not
//! deduplicated, and keep their merge flags only when all inputs agree.
//! Alignment gaps in executable sections are filled with NOPs, as GNU ld
//! does, so that disassemblers (objtool) stay in step. `-d` allocates common
//! symbols at the end of `.bss`; otherwise they stay common.
//!
//! `.eh_frame` sections are copied record for record, without the FDEs of
//! functions that are not in the output and the CIEs those leave unused
//! (`EhEdit`), as GNU ld edits them. `--compress-debug-sections`
//! compresses each non-allocated `.debug_*` output section as a whole;
//! its relocations keep referring to the uncompressed offsets.
//!
//! # Symbols
//!
//! The table holds a section symbol for every output section, then each
//! file's local symbols (`-x` and `-X` apply, but a local that a relocation
//! or a group names is always kept), then the global symbols by symbol ID:
//! definitions in kept sections, absolute and common symbols, `--defsym`
//! symbols, and undefined symbols something refers to (weak when every
//! reference is). Visibility is the most constraining one seen.
//!
//! # Relocations
//!
//! Each output section gets one relocation section holding its members'
//! relocations with offsets moved by the member's position. References to
//! section symbols become references to the output section's symbol with
//! the member offset added to the addend. As GNU ld does, a relocation whose
//! target lies in a discarded section becomes a `R_*_NONE` against symbol
//! 0, and is removed altogether from non-allocated (debug) sections.
//!
//! The records are the output class's and byte order's, and the relocations
//! keep the form the architecture's inputs use: `.rela` sections of
//! `Elf_Rela` everywhere except i386 and 32-bit Arm, which get `.rel`
//! sections of `Elf_Rel`. A `SHT_REL` relocation has no addend field, so
//! the member offset a redirected section reference needs goes into the
//! field the relocation patches instead, as GNU ld's
//! `_bfd_relocate_contents` does. On those two architectures an output
//! section whose members all use `SHT_RELA` keeps that form; one whose
//! members mix the two forms gets `SHT_REL`, with the `SHT_RELA` addends
//! stored in the fields (`convert_addend`).

#![deny(clippy::arithmetic_side_effects)]

mod map;

use hashbrown::HashMap;
use rayon::prelude::*;

use crate::args::{DiscardMode, LinkOptions, StripMode};
use crate::debug::section::{CompressionRules, compress_section};
use crate::elf::read::consts::STT_FILE;
use crate::elf::read::consts::{
    ELFOSABI_GNU, ET_REL, SHF_ALLOC, SHF_COMPRESSED, SHF_EXECINSTR, SHF_GROUP, SHF_INFO_LINK,
    SHF_LINK_ORDER, SHF_MERGE, SHF_STRINGS, SHF_TLS, SHF_WRITE, SHN_ABS, SHN_COMMON, SHN_LORESERVE,
    SHN_UNDEF, SHN_XINDEX, SHT_GROUP, SHT_LLVM_ADDRSIG, SHT_NOBITS, SHT_NOTE, SHT_NULL,
    SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX, STB_GLOBAL,
    STB_LOCAL, STB_WEAK, STT_COMMON, STT_NOTYPE, STT_OBJECT, STT_SECTION, STT_TLS, STV_DEFAULT,
    STV_HIDDEN, STV_INTERNAL, STV_PROTECTED,
};
use crate::elf::read::{
    ElfFormat, Endian, RawRecord, RawSymbol, Relocation, Relocations, SectionHeader, SectionIndex,
};
use crate::error::{Error, Result};
use crate::ids::{SectionId, SymbolId};
use crate::output::{ChunkRange, FileMode, OutputFile, OutputOptions};
use crate::symbols::{DefinitionKind, SymbolFlags, SymbolName};

use super::common::Commons;
use super::inputs::{DefsymExpr, ElfInput, parse_defsym};
use super::object::{InputSection, ObjectInput, SectionKind, is_debug_name};
use super::refs::{Def, Refs};
use super::resolve::AUX_COMDAT;
use super::script_layout::relocatable::{RelocatableScript, ScriptDefinition, ScriptValue};
use super::sections::{NONE, Sections};
use super::synth::plan_property_note;

/// Kept COMDAT group copies by signature: `(file, group index)`.
type KeptGroups<'a> = HashMap<&'a [u8], (u32, u32), foldhash::fast::FixedState>;

/// Largest alignment a section's file offset is padded to.
///
/// A relocatable output has no addresses, so `sh_addralign` constrains
/// nothing in the file; GNU ld pads no further than this, and records the
/// real alignment in the section header for the final link to honour.
/// Without the cap, one input section with an absurd `sh_addralign` — a
/// corrupt object's 2 GiB, say — would inflate the output by that much.
const MAX_FILE_ALIGN: u64 = 1 << 16;

/// Size of a symbol table entry of the output class.
fn sym_size<F: ElfFormat>() -> u64 {
    <F::Sym as RawRecord>::SIZE as u64
}

/// Size of a section header of the output class.
fn shdr_size<F: ElfFormat>() -> u64 {
    <F::Shdr as RawRecord>::SIZE as u64
}

/// Size of the ELF header of the output class.
fn ehdr_size<F: ElfFormat>() -> u64 {
    <F::Ehdr as RawRecord>::SIZE as u64
}

/// Size of one output relocation, `Elf_Rel` when the architecture's
/// relocations are `SHT_REL` and `Elf_Rela` otherwise.
fn reloc_size<F: ElfFormat>(use_rel: bool) -> u64 {
    if use_rel {
        <F::Rel as RawRecord>::SIZE as u64
    } else {
        <F::Rela as RawRecord>::SIZE as u64
    }
}

/// Whether relocatable output keeps a section that final links consume
/// ([`SectionKind::Ignored`] sections other than the tables a relocatable
/// link rebuilds).
fn kept_when_ignored(section: &InputSection<'_>, strip: StripMode) -> bool {
    !matches!(
        section.header.sh_type,
        SHT_NULL
            | SHT_SYMTAB
            | SHT_STRTAB
            | SHT_REL
            | SHT_RELA
            | SHT_GROUP
            | SHT_SYMTAB_SHNDX
            | SHT_LLVM_ADDRSIG
    ) && section.name != b".note.gnu.property"
        && (section.is_alloc()
            || match strip {
                StripMode::None => true,
                StripMode::Lines => !crate::debug::lines::discard(section.name),
                StripMode::Gdb => !crate::debug::section::legacy_lookup_table(section.name),
                StripMode::Debug | StripMode::All => !is_debug_name(section.name),
            })
}

/// Marks live the sections only relocatable output copies: `SHF_EXCLUDE`
/// sections, `.note.GNU-stack` and `.gnu.warning*`. Call it before COMDAT
/// deduplication, which may kill some of them again.
pub fn revive_sections<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    sections: &mut Sections,
    options: &LinkOptions,
) {
    for (file_index, file) in files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        for (index, section) in object.sections.iter().enumerate() {
            if section.kind != SectionKind::Ignored
                || !kept_when_ignored(section, options.strip)
                || (object.aarch64_attributes.is_some() && section.name == b".ARM.attributes")
            {
                continue;
            }
            let Ok(index) = u32::try_from(index) else {
                break;
            };
            if let Some(id) = sections.id(file_index, index)
                && let Some(live) = sections.live.get_mut(id.index())
            {
                *live = true;
            }
        }
    }
}

/// Marks live the ignored sections named `name` (for `--emit-relocs`,
/// which keeps `.note.GNU-stack` as GNU ld does).
pub fn revive_named<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    sections: &mut Sections,
    name: &[u8],
) {
    for (file_index, file) in files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        for (index, section) in object.sections.iter().enumerate() {
            if section.kind != SectionKind::Ignored || section.name != name {
                continue;
            }
            let Ok(index) = u32::try_from(index) else {
                break;
            };
            if let Some(id) = sections.id(file_index, index)
                && let Some(live) = sections.live.get_mut(id.index())
            {
                *live = true;
            }
        }
    }
}

/// What a relocatable link writes.
pub struct RelocatableInput<'r, 'a, F: crate::elf::read::ElfFormat = crate::elf::read::Elf64Le> {
    /// Options.
    pub options: &'r LinkOptions,
    /// Inputs, symbols and section liveness.
    pub refs: Refs<'r, 'a, F>,
    /// A requested cross-reference table to append to the link map.
    pub cref: Option<&'r str>,
    /// The common block, when `-d` allocates common symbols.
    pub commons: Option<&'r Commons>,
    /// The layout of a linker script's output sections (`-r -T`).
    pub script: Option<&'r RelocatableScript<'a>>,
}

/// What an output section is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutKind {
    /// Input sections (and, for `.bss` with `-d`, the common block).
    Content,
    /// A section group of `file`: its signature symbol index and its flag
    /// word (`GRP_COMDAT` or 0). The input members are in
    /// [`OutSection::group_members`].
    Group { file: u32, symbol: u32, flags: u32 },
    /// The merged `.note.gnu.property`.
    Property,
    /// The AArch64 build attributes.
    Aarch64Attributes,
    /// `.note.gnu.build-id` (`--build-id`).
    BuildId,
}

/// How input sections map to output sections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Key<'a> {
    Named {
        name: &'a [u8],
        sh_type: u32,
        flags: u64,
    },
    /// `SHF_LINK_ORDER` sections outside groups, merged when the sections
    /// they link to share an output section (numbered by [`content_key`]).
    LinkOrder {
        name: &'a [u8],
        sh_type: u32,
        flags: u64,
        linked: u32,
    },
    Unique(u32),
    /// A linker script's output section.
    Script(u32),
}

/// The output section key of a copied section that is not
/// `SHF_LINK_ORDER` or in a group: its name, type class and
/// allocation. `bss_apart` keeps uninitialized sections out of the others
/// of their name, as in a Hunk object, whose hunks have a type.
fn content_key<'a>(section: &InputSection<'a>, bss_apart: bool) -> Key<'a> {
    let header = &section.header;
    let type_class = if header.sh_type == SHT_NOBITS && !bss_apart {
        SHT_PROGBITS
    } else {
        header.sh_type
    };
    Key::Named {
        name: section.name,
        sh_type: type_class,
        flags: header.sh_flags & (SHF_ALLOC | SHF_TLS),
    }
}

/// One input section of an output section.
#[derive(Clone, Copy, Debug)]
struct Member {
    file: u32,
    section: u32,
    offset: u64,
    /// Relocations written for it.
    relocs: u64,
    /// Offset of its relocations in the output `.rela` section.
    rela_offset: u64,
    /// Bytes of `nop` padding before it that a synthesized
    /// `R_LARCH_ALIGN` covers (LoongArch; 0 otherwise).
    align_pad: u64,
}

#[derive(Debug)]
struct OutSection<'a> {
    name: &'a [u8],
    kind: OutKind,
    sh_type: u32,
    flags: u64,
    entsize: u64,
    align: u64,
    /// Merge flags and entry size of the first member, and whether a later
    /// member disagreed.
    merge: (u64, u64, bool),
    /// For `SHF_LINK_ORDER`, the linked-to input section `(file, section)`.
    link_source: Option<(u32, u32)>,
    members: Vec<Member>,
    /// Offset of the common block, for `.bss` or `.tbss` with `-d`.
    commons: Option<u64>,
    /// Index (in the output section list) of the group this section is in.
    group: u32,
    size: u64,
    relocs: u64,
    index: u32,
    rela_index: u32,
    offset: u64,
    rela_offset: u64,
    name_offset: u32,
    rela_name_offset: u32,
    /// For groups, input member indices until the output headers are
    /// numbered, then output header indices including relocation sections.
    group_members: Vec<u32>,
    /// What goes before `name` in the section name: `.z` for a section
    /// compressed in the `zlib-gnu` form (`name` then lacks its dot).
    name_prefix: &'static [u8],
    /// The section's file contents when `--compress-debug-sections`
    /// compressed it; `size` stays the uncompressed size, which the member
    /// offsets and relocations refer to.
    compressed: Option<Vec<u8>>,
    /// The linker script output this section is, by index in
    /// [`RelocatableScript::outputs`].
    script: Option<u32>,
    /// Whether its relocation section is `SHT_REL` ([`section_uses_rel`]).
    use_rel: bool,
}

impl<'a> OutSection<'a> {
    fn new(name: &'a [u8], kind: OutKind, sh_type: u32) -> Self {
        Self {
            name,
            kind,
            sh_type,
            flags: 0,
            entsize: 0,
            align: 1,
            merge: (0, 0, false),
            link_source: None,
            members: Vec::new(),
            commons: None,
            group: NONE,
            size: 0,
            relocs: 0,
            index: 0,
            rela_index: 0,
            offset: 0,
            rela_offset: 0,
            name_offset: 0,
            rela_name_offset: 0,
            group_members: Vec::new(),
            name_prefix: b"",
            compressed: None,
            script: None,
            use_rel: false,
        }
    }

    /// Takes the flags, merge settings, type and alignment of a new member.
    fn absorb(&mut self, section: &InputSection<'_>, entsize: u64) {
        let header = &section.header;
        self.flags |= header.sh_flags & !(SHF_MERGE | SHF_STRINGS | SHF_GROUP);
        if (header.sh_flags & (SHF_MERGE | SHF_STRINGS), entsize) != (self.merge.0, self.merge.1) {
            self.merge.2 = true;
        }
        if self.sh_type == SHT_NOBITS && header.sh_type != SHT_NOBITS {
            self.sh_type = SHT_PROGBITS;
        }
        self.align = self.align.max(section.alignment().max(1));
    }

    fn address(&self, script: Option<&RelocatableScript<'_>>) -> u64 {
        self.script
            .and_then(|i| script?.outputs.get(i as usize))
            .map_or(0, |o| o.vma)
    }

    fn has_file_bytes(&self) -> bool {
        self.sh_type != SHT_NOBITS
    }

    /// The bytes the section takes in the file (`sh_size`).
    fn stored_size(&self) -> u64 {
        match &self.compressed {
            Some(bytes) => bytes.len() as u64,
            None => self.size,
        }
    }

    /// `arch`, when the relocations keep their addends in the fields they
    /// patch (`SHT_REL`).
    fn addend_arch(&self, arch: crate::elf::arch::Arch) -> Option<crate::elf::arch::Arch> {
        self.use_rel.then_some(arch)
    }
}

/// Where a symbol of the output table is defined.
#[derive(Clone, Copy, Debug)]
enum Place {
    /// In the output section with this list index.
    Out(u32),
    Absolute,
    Common,
    Undefined,
}

/// A planned global symbol.
#[derive(Clone, Copy, Debug)]
struct Global {
    id: SymbolId,
    place: Place,
    value: u64,
    size: u64,
    info: u8,
    other: u8,
    /// The `@@VERSION` of a default-versioned definition.
    default_version: bool,
}

/// A rewritten relocation's symbol.
#[derive(Clone, Copy, Debug)]
enum SymRef {
    Null,
    Local(u32),
    Section(u32),
    Global(SymbolId),
}

/// The `R_*_NONE` relocation type, 0 on every architecture.
const R_NONE: u32 = 0;

/// What happens to one input relocation.
#[derive(Clone, Copy, Debug)]
enum Rewritten {
    Drop,
    Keep {
        symbol: SymRef,
        r_type: u32,
        addend: i64,
    },
}

/// Per-file plan of local symbols and relocation counts.
#[derive(Debug, Default)]
struct FilePlan {
    /// Kept local symbol indices, ascending.
    locals: Vec<u32>,
    /// The name of the `STT_FILE` symbol written before the locals of an
    /// input that has none, as GNU ld does.
    file_name: Option<Vec<u8>>,
    /// Output symbol index of the first local (the file symbol, if any).
    base: u32,
    /// String table offset of the first kept local's name.
    names: u64,
    /// Total name bytes, terminators included.
    names_size: u64,
    /// Input section index and relocation count of each copied section
    /// with relocations.
    counts: Vec<(u32, u64)>,
    /// Input group section index to output group section list index.
    groups: Vec<(u32, u32)>,
}

/// The whole output plan.
struct Plan<'a> {
    outs: Vec<OutSection<'a>>,
    kept: KeptGroups<'a>,
    /// Output section list index of each input section ([`NONE`] if not
    /// copied), by section ID.
    assign: Vec<u32>,
    /// Offset of each input section in its output section, by section ID.
    offsets: Vec<u64>,
    files: Vec<FilePlan>,
    suffixes: super::local_names::Suffixes,
    globals: Vec<Global>,
    /// Output symbol index of each global symbol, 0 if not written.
    global_index: Vec<u32>,
    first_global: u32,
    symbol_count: u64,
    strtab_size: u64,
    global_names: u64,
    property: Option<Vec<u8>>,
    aarch64_attributes: Option<Vec<u8>>,
    shstrtab: Vec<u8>,
    /// Name offsets of `.symtab`, `.symtab_shndx`, `.strtab`, `.shstrtab`.
    trailer_names: [u32; 4],
    symtab_index: u32,
    shndx_index: u32,
    strtab_index: u32,
    shstrtab_index: u32,
    section_count: u32,
    symtab_offset: u64,
    shndx_offset: u64,
    strtab_offset: u64,
    shstrtab_offset: u64,
    shoff: u64,
    file_size: u64,
    os_abi: u8,
    /// `e_machine` of the output, taken from the inputs.
    machine: u16,
    /// The architecture, for code padding.
    arch: crate::elf::arch::Arch,
    /// The output section list index of each linker script output.
    script_outs: Vec<u32>,
    /// `e_flags` of the output, taken from the inputs (RISC-V: the merged
    /// ABI flags).
    flags: u32,
    /// The merged `.riscv.attributes` or `.ARM.attributes`, written in
    /// place of the first input section (the others become empty).
    attributes: Option<MergedAttributes>,
    /// The `.eh_frame` sections that lose records, by section ID.
    eh_edits: Vec<EhEdit>,
    /// The symbols COMDAT group members define ([`member_symbols`]), once
    /// a relocation to a discarded member asked for them.
    member_symbols: std::sync::OnceLock<MemberSymbols>,
}

impl<'a> Plan<'a> {
    /// What relocation rewriting needs, once the plan is made.
    fn context<'c, 'r, F: ElfFormat>(
        &'c self,
        refs: &'c Refs<'r, 'a, F>,
    ) -> Context<'c, 'r, 'a, F> {
        Context {
            refs,
            assign: &self.assign,
            offsets: &self.offsets,
            kept: &self.kept,
            script_outs: &self.script_outs,
            arch: self.arch,
            eh_edits: &self.eh_edits,
            member_symbols: &self.member_symbols,
        }
    }
}

/// The merged build attributes of a link: the section type they live in,
/// the input section whose place holds them, and the merged bytes.
struct MergedAttributes {
    sh_type: u32,
    first: crate::ids::SectionId,
    bytes: Vec<u8>,
}

/// The bytes input section `section` (`id`) contributes: its size, except
/// for build attributes, merged into the first section, and for an
/// `.eh_frame` section that loses records.
fn member_size(
    attributes: Option<&MergedAttributes>,
    eh_edits: &[EhEdit],
    id: Option<crate::ids::SectionId>,
    section: &crate::elf::object::InputSection<'_>,
) -> u64 {
    if let Some(edit) = eh_edit(eh_edits, id) {
        return section.header.sh_size.saturating_sub(edit.total());
    }
    match attributes {
        Some(merged) if section.header.sh_type == merged.sh_type => {
            if id == Some(merged.first) {
                u64::try_from(merged.bytes.len()).unwrap_or(u64::MAX)
            } else {
                0
            }
        }
        _ => section.header.sh_size,
    }
}

/// Merges the build attribute sections the architecture carries:
/// `.riscv.attributes` (RISC-V), `.ARM.attributes` (32-bit Arm) and
/// `.gnu.attributes` (PowerPC64). All
/// are concatenated by a final link too, so `-r` must merge them rather
/// than copy each input's copy.
fn merged_attributes<F: ElfFormat>(
    arch: crate::elf::arch::Arch,
    refs: &Refs<'_, '_, F>,
) -> Option<MergedAttributes> {
    if arch.is_riscv() {
        let merged = crate::elf::arch::riscv::attributes::collect(refs)?;
        return Some(MergedAttributes {
            sh_type: crate::elf::read::consts::SHT_RISCV_ATTRIBUTES,
            first: merged.first,
            bytes: merged.bytes,
        });
    }
    if arch.is_arm() {
        let merged = crate::elf::arch::arm::attributes::collect(refs)?;
        return Some(MergedAttributes {
            sh_type: crate::elf::arch::arm::SHT_ARM_ATTRIBUTES,
            first: merged.first,
            bytes: merged.bytes,
        });
    }
    // PowerPC64's `.gnu.attributes`; the final link reports the ABIs that
    // do not mix.
    if arch.one_gnu_attributes() {
        let output = crate::elf::arch::ppc64_attributes::collect(refs)?;
        return Some(MergedAttributes {
            sh_type: crate::elf::read::consts::SHT_GNU_ATTRIBUTES,
            first: output.first,
            bytes: output.merged.bytes,
        });
    }
    None
}

/// Adds `delta` to the field `SHT_REL` relocation `r_type` patches at
/// `offset` of `data` — the implicit addend, which is where a relocation
/// with no addend field keeps it (GNU ld's `_bfd_relocate_contents` in a
/// relocatable link).
///
/// Nothing happens when the relocation patches no field, when the field is
/// out of range, or when the new value does not fit it; GNU ld reports the
/// last as an overflow, and a copy that keeps the old value is a better
/// answer here than a panic.
///
/// Data fields are written little-endian on i386 and little-endian Arm,
/// and big-endian on big-endian Arm, whose instructions are big-endian in
/// an object too;
/// [`Arch::implicit_addend`](crate::elf::arch::Arch::implicit_addend) reads
/// them the same way.
fn adjust_in_place(arch: crate::elf::arch::Arch, rel: &Relocation, delta: i64, data: &mut [u8]) {
    if delta != 0 {
        let old = arch.implicit_addend(rel.r_type, data, rel.offset);
        store_addend(arch, rel, old.wrapping_add(delta), data);
    }
}

/// Stores `addend`, that of `SHT_RELA` relocation `rel`, in the field `rel`
/// patches at its offset of `data`, for `SHT_REL` output. What the field
/// held before is replaced: a `SHT_RELA` relocation does not read it.
///
/// Returns `false` when the field cannot hold the addend, or when the
/// relocation has no field to keep a nonzero one in.
#[must_use]
fn convert_addend(
    arch: crate::elf::arch::Arch,
    rel: &Relocation,
    addend: i64,
    data: &mut [u8],
) -> bool {
    use crate::arch::arm::Field;
    use crate::elf::arch::{Arch, arm, i386};
    // How many low bits of the addend the result depends on: a field that
    // holds that many needs no more of it. 64 asks for the exact value.
    let bits = match arch {
        Arch::I386 => i386::field_size(rel.r_type).saturating_mul(8),
        _ => match arm::patch_of(rel.r_type) {
            arm::Patch::Data(size) => usize::from(size).saturating_mul(8),
            arm::Patch::Insn(Field::Movw | Field::ThumbMovw) => 16,
            arm::Patch::Insn(_) | arm::Patch::None => 64,
        },
    };
    // An addend wider than a data field, signed or unsigned, overflows it.
    // (`movw` takes the low half of whatever the sum is.)
    let data_field = arch == Arch::I386 || matches!(arm::patch_of(rel.r_type), arm::Patch::Data(_));
    let limit = 1i64.checked_shl(bits as u32).unwrap_or(0);
    if data_field && bits < 64 && !(limit.wrapping_neg() / 2..limit).contains(&addend) {
        return false;
    }
    store_addend(arch, rel, addend, data);
    let stored = arch.implicit_addend(rel.r_type, data, rel.offset);
    let unused = 64usize.saturating_sub(bits) as u32;
    (stored ^ addend).checked_shl(unused).unwrap_or(0) == 0
}

/// Stores `new` as the implicit addend of `rel` in the field it patches, as
/// [`Arch::implicit_addend`](crate::elf::arch::Arch::implicit_addend) reads
/// it. A value that does not fit an instruction's field changes nothing.
fn store_addend(arch: crate::elf::arch::Arch, rel: &Relocation, new: i64, data: &mut [u8]) {
    use crate::elf::arch::Arch;
    let Ok(at) = usize::try_from(rel.offset) else {
        return;
    };
    let order = crate::arch::arm::Order::new(arch == Arch::ArmBe);
    let put = |data: &mut [u8], size: usize| {
        let bytes = new.to_le_bytes();
        if let Some(dest) = at
            .checked_add(size)
            .and_then(|end| data.get_mut(at..end))
            .filter(|_| size <= 8)
        {
            dest.copy_from_slice(bytes.get(..size).unwrap_or_default());
            if order == crate::arch::arm::Order::Big {
                dest.reverse();
            }
        }
    };
    match arch {
        Arch::I386 => put(data, crate::elf::arch::i386::field_size(rel.r_type)),
        Arch::Arm | Arch::ArmBe => match crate::elf::arch::arm::patch_of(rel.r_type) {
            crate::elf::arch::arm::Patch::None => {}
            crate::elf::arch::arm::Patch::Data(size) => put(data, usize::from(size)),
            crate::elf::arch::arm::Patch::Insn(field) => {
                // The immediate of a `movt` is the addend itself, not its
                // high half, which is what `encode` stores.
                use crate::arch::arm::Field;
                let value = match field {
                    Field::Movt | Field::ThumbMovt => new.wrapping_shl(16),
                    _ => new,
                };
                if let Some(insn) = field.read_as(data, at, order)
                    && let Ok(patched) = field.encode(insn, value)
                {
                    let _ = field.write_as(data, at, patched, order);
                }
            }
        },
        _ => {}
    }
}

/// The records an input `.eh_frame` section loses in relocatable output.
///
/// As GNU ld does, the FDE of a function that is not in the output — a
/// discarded COMDAT copy, a garbage-collected section — is removed, so
/// that a later link does not find a record without a function, and so is
/// a CIE that no remaining FDE of the section uses. Duplicate CIEs are
/// not merged.
#[derive(Debug)]
struct EhEdit {
    /// The section.
    section: SectionId,
    /// The removed ranges of the input section, ascending: start, end, and
    /// the bytes removed up to and including the range.
    removed: Vec<(u64, u64, u64)>,
    /// The CIE pointers of FDEs that moved closer to their CIE: offset in
    /// the output member, new value, and whether the field is 8 bytes wide
    /// (64-bit DWARF).
    fixups: Vec<(u64, u64, bool)>,
}

impl EhEdit {
    /// The bytes removed.
    fn total(&self) -> u64 {
        self.removed.last().map_or(0, |r| r.2)
    }

    /// Where `offset` of the input section lands in the output member, or
    /// `None` inside a removed record.
    fn map(&self, offset: u64) -> Option<u64> {
        let after = self.removed.partition_point(|r| r.0 <= offset);
        let Some(before) = after.checked_sub(1).and_then(|i| self.removed.get(i)) else {
            return Some(offset);
        };
        (offset >= before.1).then(|| offset.saturating_sub(before.2))
    }

    /// As [`map`](Self::map), with the start of the removed record for an
    /// offset inside one (symbol values).
    fn map_value(&self, offset: u64) -> u64 {
        let after = self.removed.partition_point(|r| r.0 <= offset);
        match after.checked_sub(1).and_then(|i| self.removed.get(i)) {
            Some(before) if offset >= before.1 => offset.saturating_sub(before.2),
            Some(before) => before.1.saturating_sub(before.2),
            None => offset,
        }
    }
}

/// The edit of section `id`, if it has one.
fn eh_edit(edits: &[EhEdit], id: Option<SectionId>) -> Option<&EhEdit> {
    if edits.is_empty() {
        return None;
    }
    let id = id?;
    let at = edits.binary_search_by_key(&id, |e| e.section).ok()?;
    edits.get(at)
}

/// Finds the FDEs to remove from the `.eh_frame` sections in the output.
///
/// A section is left alone when it cannot be split into records (it is
/// then copied as it is, as GNU ld copies it after a warning), when a
/// removed record's size is not a multiple of the output section's
/// alignment (the members after it could not simply move up), and in a
/// linker script output with data commands or symbols inside it, whose
/// offsets the script fixed.
fn plan_eh_edits<F: ElfFormat>(
    input: &RelocatableInput<'_, '_, F>,
    assign: &[u32],
    outs: &[OutSection<'_>],
) -> Vec<EhEdit> {
    let refs = &input.refs;
    let Ok(frames) = super::ehframe::split(refs.files, refs.sections) else {
        return Vec::new();
    };
    let in_output = |file: usize, section: u32| {
        refs.sections
            .id(file, section)
            .is_some_and(|id| slot(assign, id.index()) != NONE)
    };
    let mut edits: Vec<EhEdit> = frames
        .sections
        .par_iter()
        .filter_map(|eh| {
            let out = outs.get(slot(assign, eh.id.index()) as usize)?;
            if out.kind != OutKind::Content {
                return None;
            }
            if let Some(index) = out.script {
                let script = input.script?;
                let output = script.outputs.get(index as usize)?;
                let pinned = script.symbols.iter().any(|d| {
                    matches!(d.value, ScriptValue::Output(o, offset) if o == index && offset != 0)
                });
                if pinned || !output.data.is_empty() {
                    return None;
                }
            }
            let object = refs.files.get(eh.file)?.object.as_ref()?;
            // Whether the function an FDE describes is not in the output.
            let dead = |record: &super::ehframe::Record| {
                let Some(rel) = record.pc_begin.and_then(|i| eh.reloc(i as usize)) else {
                    return false;
                };
                let index = rel.symbol as usize;
                if index == 0 {
                    return false;
                }
                if index >= object.first_global {
                    // GNU ld's `bfd_elf_reloc_symbol_deleted_p`: a global
                    // symbol another file defines is not this function.
                    return match refs
                        .global_id(eh.file, index)
                        .map(|id| refs.global_target(id, false).def)
                    {
                        Some(Def::Section { file, section, .. }) => {
                            file != eh.file || !in_output(file, section)
                        }
                        _ => false,
                    };
                }
                let symbols = object.elf.symbols();
                let Some(raw) = symbols.get_raw(index) else {
                    return false;
                };
                match symbols.section(index, &raw) {
                    Ok(SectionIndex::Section(section)) => !in_output(eh.file, section),
                    _ => false,
                }
            };
            // A CIE stays while an FDE that stays uses it. A record with
            // no CIE that is longer than its length field is a CIE; the
            // zero terminator is not.
            let mut used = vec![false; eh.records.len()];
            let gone: Vec<bool> = eh
                .records
                .iter()
                .map(|record| record.cie.is_some() && dead(record))
                .collect();
            for (record, gone) in eh.records.iter().zip(&gone) {
                if !gone && let Some(slot) = record.cie.and_then(|c| used.get_mut(c as usize)) {
                    *slot = true;
                }
            }
            let mut removed: Vec<(u64, u64, u64)> = Vec::new();
            for (position, record) in eh.records.iter().enumerate() {
                let unused_cie = record.cie.is_none() && record.size > 4 && !slot(&used, position);
                if !slot(&gone, position) && !unused_cie {
                    continue;
                }
                let size = u64::from(record.size);
                if size.checked_rem(out.align.max(1)) != Some(0) {
                    return None;
                }
                let start = u64::from(record.offset);
                removed.push((start, start.saturating_add(size), 0));
            }
            if removed.is_empty() {
                return None;
            }
            removed.sort_unstable();
            let mut total = 0u64;
            for range in &mut removed {
                total = total.saturating_add(range.1.saturating_sub(range.0));
                range.2 = total;
            }
            let mut edit = EhEdit {
                section: eh.id,
                removed,
                fixups: Vec::new(),
            };
            for record in &eh.records {
                let Some(cie) = record.cie.and_then(|c| eh.records.get(c as usize)) else {
                    continue;
                };
                let start = u64::from(record.offset);
                let wide = usize::try_from(record.offset)
                    .ok()
                    .and_then(|at| eh.data.get(at..at.checked_add(4)?))
                    == Some(&[0xff; 4]);
                let field = start.saturating_add(if wide { 12 } else { 4 });
                let cie_start = u64::from(cie.offset);
                let (Some(new_field), Some(new_cie)) = (edit.map(field), edit.map(cie_start))
                else {
                    continue;
                };
                let new = new_field.wrapping_sub(new_cie);
                if new != field.wrapping_sub(cie_start) {
                    edit.fixups.push((new_field, new, wide));
                }
            }
            Some(edit)
        })
        .collect();
    edits.sort_by_key(|e| e.section);
    edits
}

fn align_to(value: u64, align: u64) -> Result<u64> {
    let align = align.max(1);
    value
        .checked_next_multiple_of(align)
        .ok_or_else(|| Error::Limit("relocatable output larger than 2^64 bytes".into()))
}

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| Error::Limit("relocatable output larger than 2^64 bytes".into()))
}

fn mul(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b)
        .ok_or_else(|| Error::Limit("relocatable output larger than 2^64 bytes".into()))
}

fn index_u32(value: usize) -> Result<u32> {
    u32::try_from(value).map_err(|_| Error::Limit("too many sections or symbols".into()))
}

fn slot<T: Copy + Default>(table: &[T], index: usize) -> T {
    table.get(index).copied().unwrap_or_default()
}

/// Writes the relocatable output file.
///
/// # Errors
///
/// Returns I/O errors, [`Error::Malformed`] for broken relocations,
/// [`Error::Unimplemented`] for an input whose relocations are not in the
/// form the architecture writes, and [`Error::Limit`] when the output does
/// not fit the ELF format.
pub fn write<F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, '_, F>,
) -> Result<OutputFile> {
    let plan = plan(input)?;
    let output = write_file(input, &plan)?;
    if let Some(report) = &input.options.report {
        report.sections(plan.outs.iter().map(|s| {
            crate::args::LinkSection::new(
                [s.name_prefix, s.name].concat(),
                s.address(input.script),
                s.size,
                s.align,
            )
        }));
    }
    crate::output::map::write(input.options, input.cref, || map::render(input, &plan))?;
    Ok(output)
}

#[allow(clippy::too_many_lines)]
fn plan<'a, F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
) -> Result<Plan<'a>> {
    let refs = &input.refs;
    let files = refs.files;
    let sections = refs.sections;
    let discarded = |kind| {
        input
            .script
            .is_some_and(|s| s.discarded_synthetic.contains(&kind))
    };
    let property = if discarded(super::rules::Synthetic::GnuProperty) {
        None
    } else {
        plan_property_note(files, input.options)
    };

    // Group sections first.
    let mut outs: Vec<OutSection<'a>> = Vec::new();
    let mut file_groups: Vec<Vec<u32>> = vec![Vec::new(); files.len()];
    // For each file with groups that are not COMDAT, the output section
    // list index plus one of the group each input section is in.
    let mut file_plain_groups: Vec<Vec<u32>> = vec![Vec::new(); files.len()];
    let script_output = |id| input.script.and_then(|s| s.output_index(id));
    let mut file_plans: Vec<FilePlan> = (0..files.len()).map(|_| FilePlan::default()).collect();
    let mut os_abi = 0u8;
    // `-m`, else the first object's, else the default (`-b binary` inputs
    // alone name no machine).
    let arch = crate::elf::arch::Arch::of(input.options, files);
    let machine = arch.output_machine(input.options);
    let flags = arch.output_flags(files);
    let attributes = merged_attributes(arch, refs);
    let mut kept: KeptGroups<'a> =
        HashMap::with_hasher(foldhash::fast::FixedState::with_seed(0x6b65_7074));
    for (file_index, file) in files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        if slot(&sections.base, file_index) == NONE {
            continue;
        }
        if object.elf.elf().header().os_abi == ELFOSABI_GNU {
            os_abi = ELFOSABI_GNU;
        }
        let file_u32 = index_u32(file_index)?;
        if input.options.force_group_allocation {
            // Debug relocations can still need a discarded COMDAT's
            // counterpart. No output group or membership index is needed.
            for (index, group) in object.groups.iter().enumerate() {
                if group
                    .members
                    .iter()
                    .any(|&m| sections.is_live_in(file_index, m))
                {
                    kept.entry(group.signature)
                        .or_insert((file_u32, index_u32(index)?));
                }
            }
            continue;
        }
        // Every group keeps a group section: COMDAT groups that won
        // deduplication, and the others always (their members are never
        // combined with another file's, as with GNU ld and lld).
        let mut outs_of_file = Vec::with_capacity(object.groups.len());
        let mut plain_of_file: Vec<u32> = Vec::new();
        let mut comdat_number = 0usize;
        for header in object.elf.groups() {
            let header = header?;
            let comdat = header.is_comdat();
            let members: Vec<u32> = if comdat {
                let group_index = comdat_number;
                comdat_number = comdat_number.saturating_add(1);
                let group = object
                    .groups
                    .get(group_index)
                    .ok_or_else(|| Error::Internal("COMDAT group list mismatch".into()))?;
                let live = group
                    .members
                    .iter()
                    .any(|&m| sections.is_live_in(file_index, m));
                if !live {
                    outs_of_file.push(NONE);
                    continue;
                }
                kept.entry(group.signature)
                    .or_insert((file_u32, index_u32(group_index)?));
                group.members.clone()
            } else {
                // A section belongs to one group: the first that lists it.
                // What a linker script placed has left its group.
                let members: Vec<u32> = header
                    .members()
                    .filter(|&m| {
                        object.section(m).is_some_and(|s| s.group == 0)
                            && slot(&plain_of_file, m as usize).checked_sub(1).is_none()
                            && sections.is_live_in(file_index, m)
                            && sections
                                .id(file_index, m)
                                .is_some_and(|id| script_output(id).is_none())
                    })
                    .collect();
                if members.is_empty() {
                    continue;
                }
                members
            };
            let name = object.elf.section_name(&header.header).unwrap_or(b".group");
            let out = index_u32(outs.len())?;
            let mut section = OutSection::new(
                name,
                OutKind::Group {
                    file: file_u32,
                    symbol: header.signature_symbol,
                    flags: header.flags,
                },
                SHT_GROUP,
            );
            section.align = 4;
            section.entsize = 4;
            if comdat {
                outs_of_file.push(out);
            } else {
                if plain_of_file.is_empty() {
                    plain_of_file = vec![0; object.sections.len()];
                }
                for &member in &members {
                    if let Some(slot) = plain_of_file.get_mut(member as usize) {
                        *slot = out.saturating_add(1);
                    }
                }
            }
            section.group_members = members;
            outs.push(section);
            if let Some(plan) = file_plans.get_mut(file_index) {
                plan.groups.push((header.index, out));
            }
        }
        if let Some(plan) = file_plans.get_mut(file_index) {
            plan.groups.sort_unstable();
        }
        if let Some(slot) = file_groups.get_mut(file_index) {
            *slot = outs_of_file;
        }
        if let Some(slot) = file_plain_groups.get_mut(file_index) {
            *slot = plain_of_file;
        }
    }

    let group_count = outs.len();

    // `--build-id`: GNU ld creates the note in the first input object, so
    // under a script it follows that object's orphans; its default `-r`
    // script puts it first.
    let build_id = crate::elf::synth::plan_build_id(input.options);
    let make_build_id = |size: u64| {
        let mut note = OutSection::new(b".note.gnu.build-id", OutKind::BuildId, SHT_NOTE);
        note.flags = SHF_ALLOC;
        note.align = 4;
        note.size = size.saturating_add(16);
        note
    };
    let mut build_id_pending = build_id;
    if input.script.is_none_or(|s| s.build_id_first)
        && let Some(size) = build_id_pending.take()
    {
        outs.push(make_build_id(size));
    }

    // A linker script's output sections come next, in statement order.
    let mut assign = vec![NONE; sections.len()];
    let mut script_outs: Vec<u32> = Vec::new();
    if let Some(script) = input.script {
        for (script_index, output) in script.outputs.iter().enumerate() {
            let out_index = index_u32(outs.len())?;
            let sh_type = if output.nobits {
                SHT_NOBITS
            } else {
                SHT_PROGBITS
            };
            let mut new = OutSection::new(output.name, OutKind::Content, sh_type);
            if F::WORD_SIZE == 4 && output.vma > u64::from(u32::MAX) {
                return Err(Error::Limit(format!(
                    "address of section {} exceeds ELF32",
                    String::from_utf8_lossy(output.name)
                )));
            }
            new.script = Some(index_u32(script_index)?);
            new.flags = output.flags;
            new.align = output.align.max(1);
            new.size = output.size;
            for (position, member) in output.members.iter().enumerate() {
                let Some((object, section)) = files
                    .get(member.file as usize)
                    .and_then(|f| f.object.as_ref())
                    .and_then(|o| Some((o, o.section(member.section)?)))
                else {
                    continue;
                };
                let entsize = object.entsize(member.section);
                let header = &section.header;
                if position == 0 {
                    if !output.nobits && output.data.is_empty() {
                        new.sh_type = header.sh_type;
                    }
                    new.merge = (header.sh_flags & (SHF_MERGE | SHF_STRINGS), entsize, false);
                    if header.sh_flags & SHF_LINK_ORDER != 0 {
                        new.link_source = Some((member.file, object.link(member.section)));
                    }
                }
                new.absorb(section, entsize);
                if output.nobits {
                    new.sh_type = SHT_NOBITS;
                }
                new.members.push(Member {
                    file: member.file,
                    section: member.section,
                    offset: member.offset,
                    relocs: 0,
                    rela_offset: 0,
                    align_pad: member.align_pad,
                });
                if let Some(id) = sections.id(member.file as usize, member.section)
                    && let Some(slot) = assign.get_mut(id.index())
                {
                    *slot = out_index;
                }
            }
            outs.push(new);
            script_outs.push(out_index);
        }
    }

    let group_of = |file_index: usize, index: usize, section: &InputSection<'_>| match section
        .group
        .checked_sub(1)
    {
        Some(g) => file_groups
            .get(file_index)
            .and_then(|groups| groups.get(g as usize))
            .copied()
            .unwrap_or(NONE),
        None => file_plain_groups
            .get(file_index)
            .and_then(|groups| groups.get(index))
            .and_then(|out| out.checked_sub(1))
            .unwrap_or(NONE),
    };

    // `--unique`: sections that share their output section with no other.
    let unique = crate::elf::place::UniqueSections::new(input.options);
    let bss_apart = crate::hunk::wanted(input.options);
    // The keys link-order sections may link to, numbered in order of first
    // appearance: as GNU ld does (`elf_orphan_compatible`), link-order
    // sections of one name are merged when the sections they link to share
    // an output section.
    let mut base_keys: HashMap<Key<'a>, u32, foldhash::fast::FixedState> =
        HashMap::with_hasher(foldhash::fast::FixedState::with_seed(0x6c69_6e6b));
    // Content sections, in order of first appearance.
    let mut keys: HashMap<Key<'a>, u32, foldhash::fast::FixedState> =
        HashMap::with_hasher(foldhash::fast::FixedState::with_seed(0x0072_656c_6f63));
    let mut property_out = None;
    let mut first_object = true;
    for (file_index, file) in files.iter().enumerate() {
        let Some(object) = &file.object else {
            continue;
        };
        if slot(&sections.base, file_index) == NONE {
            continue;
        }
        if !first_object && let Some(size) = build_id_pending.take() {
            outs.push(make_build_id(size));
        }
        first_object = false;
        let file_u32 = index_u32(file_index)?;
        for (index, section) in object.sections.iter().enumerate() {
            let index = index_u32(index)?;
            if property.is_some() && property_out.is_none() && section.name == b".note.gnu.property"
            {
                let mut note = OutSection::new(b".note.gnu.property", OutKind::Property, SHT_NOTE);
                note.flags = SHF_ALLOC;
                note.align = 8;
                property_out = Some(index_u32(outs.len())?);
                outs.push(note);
            }
            let Some(id) = sections.id(file_index, index) else {
                continue;
            };
            if !sections.is_live(id) || slot(&assign, id.index()) != NONE {
                continue;
            }
            let header = &section.header;
            let entsize = object.entsize(index);
            let link = if header.sh_flags & SHF_LINK_ORDER != 0 {
                object.link(index)
            } else {
                0
            };
            if header.sh_flags & SHF_LINK_ORDER != 0 && !sections.is_live_in(file_index, link) {
                continue;
            }
            let group = group_of(file_index, index as usize, section);
            let key = if group != NONE || unique.orphan(section) {
                Key::Unique(id.as_u32())
            } else if header.sh_flags & SHF_LINK_ORDER != 0 {
                // Intern only keys that are actually referenced. A target
                // may follow its link-order metadata, so use the script's
                // original assignment, independent of traversal order.
                if let Some(target) = object.section(link)
                    && target.header.sh_flags & SHF_LINK_ORDER == 0
                    && let Some(target_id) = sections.id(file_index, link)
                {
                    let key = match script_output(target_id) {
                        Some(out) => Key::Script(out),
                        None if group_of(file_index, link as usize, target) != NONE
                            || unique.orphan(target) =>
                        {
                            Key::Unique(target_id.as_u32())
                        }
                        None => content_key(target, bss_apart),
                    };
                    let next = index_u32(base_keys.len())?;
                    let key = Key::LinkOrder {
                        name: section.name,
                        sh_type: header.sh_type,
                        flags: header.sh_flags & (SHF_ALLOC | SHF_TLS),
                        linked: *base_keys.entry(key).or_insert(next),
                    };
                    // GNU ld cannot attach this orphan to an earlier
                    // output until its target has an output section.
                    // The first copy remains available to later inputs.
                    if slot(&assign, target_id.index()) == NONE && keys.contains_key(&key) {
                        Key::Unique(id.as_u32())
                    } else {
                        key
                    }
                } else {
                    Key::Unique(id.as_u32())
                }
            } else {
                content_key(section, bss_apart)
            };
            // A retained group gives even same-named members distinct
            // headers. Unique outputs never need an orphan lookup entry.
            let next = index_u32(outs.len())?;
            let out_index = match key {
                Key::Unique(_) => next,
                _ => *keys.entry(key).or_insert(next),
            };
            if out_index == next {
                let mut new = OutSection::new(section.name, OutKind::Content, header.sh_type);
                new.merge = (header.sh_flags & (SHF_MERGE | SHF_STRINGS), entsize, false);
                new.group = group;
                if header.sh_flags & SHF_LINK_ORDER != 0 {
                    new.link_source = Some((file_u32, link));
                }
                outs.push(new);
            }
            let Some(out) = outs.get_mut(out_index as usize) else {
                continue;
            };
            out.absorb(section, entsize);
            out.members.push(Member {
                file: file_u32,
                section: index,
                offset: 0,
                relocs: 0,
                rela_offset: 0,
                align_pad: 0,
            });
            if let Some(slot) = assign.get_mut(id.index()) {
                *slot = out_index;
            }
        }
    }
    if let Some(size) = build_id_pending.take() {
        outs.push(make_build_id(size));
    }
    let aarch64_attributes = if discarded(super::rules::Synthetic::Aarch64Attributes) {
        None
    } else {
        super::arch::aarch64_attributes::plan(files, input.options)?
    };
    if let Some(data) = &aarch64_attributes {
        let mut section = OutSection::new(
            b".ARM.attributes",
            OutKind::Aarch64Attributes,
            crate::elf::read::consts::SHT_AARCH64_ATTRIBUTES,
        );
        section.size = data.len() as u64;
        outs.push(section);
    }
    let mut property = property;
    if property.is_some() && property_out.is_none() {
        let mut note = OutSection::new(b".note.gnu.property", OutKind::Property, SHT_NOTE);
        note.flags = SHF_ALLOC;
        note.align = 8;
        outs.push(note);
    }
    if let Some(note) = outs.iter_mut().find(|o| o.kind == OutKind::Property) {
        note.size = property.as_ref().map_or(0, |p| p.len() as u64);
    } else {
        property = None;
    }

    // With -d allocate in two blocks, preserving TLS for the next link.
    let mut commons_place = [None; 2];
    if let Some(commons) = input.commons {
        for (slot, (name, flags, align, present)) in commons_place.iter_mut().zip([
            (
                b".bss".as_slice(),
                SHF_ALLOC,
                commons.align,
                commons.entries.len() > commons.tls.len(),
            ),
            (
                b".tbss".as_slice(),
                SHF_ALLOC | SHF_TLS,
                commons.tls_align,
                !commons.tls.is_empty(),
            ),
        ]) {
            if !present {
                continue;
            }
            let key = Key::Named {
                name,
                sh_type: if bss_apart { SHT_NOBITS } else { SHT_PROGBITS },
                flags,
            };
            let scripted = outs
                .iter()
                .position(|o| o.script.is_some() && o.name == name && o.kind == OutKind::Content)
                .and_then(|o| u32::try_from(o).ok());
            let out_index = match scripted.or_else(|| keys.get(&key).copied()) {
                Some(out) => out,
                None => {
                    let out = index_u32(outs.len())?;
                    outs.push(OutSection::new(name, OutKind::Content, SHT_NOBITS));
                    out
                }
            };
            if let Some(out) = outs.get_mut(out_index as usize) {
                out.flags |= flags | SHF_WRITE;
                out.commons = Some(0);
                out.align = out.align.max(align.max(1));
            }
            *slot = Some(out_index);
        }
    }

    // `.eh_frame` records of sections that are not in the output go.
    let eh_edits = plan_eh_edits(input, &assign, &outs);

    // Member offsets and section sizes.
    // Sections with SHF_LINK_ORDER go last, ordered by where the sections
    // they link to ended up (GNU ld's `elf_fixup_link_order`).
    let mut offsets = vec![0u64; sections.len()];
    // Only a script can mix ordinary and link-order inputs. A section
    // whose first member lacks SHF_LINK_ORDER cannot be wholly ordered.
    let (ordinary, ordered): (Vec<_>, Vec<_>) = outs
        .iter_mut()
        .filter(|out| out.kind == OutKind::Content)
        .partition(|out| {
            out.link_source.is_none()
                || (out.script.is_some()
                    && !out.members.iter().all(|m| {
                        files
                            .get(m.file as usize)
                            .and_then(|f| f.object.as_ref())
                            .and_then(|o| o.section(m.section))
                            .is_some_and(|s| s.header.sh_flags & SHF_LINK_ORDER != 0)
                    }))
        });
    for (out, link_order) in ordinary
        .into_iter()
        .map(|out| (out, false))
        .chain(ordered.into_iter().map(|out| (out, true)))
    {
        let keep_offsets = out.script.is_some() && !link_order;
        if link_order {
            sort_link_order(files, sections, &offsets, input.script, &mut out.members);
        }
        let (merge_flags, merge_entsize, mixed) = out.merge;
        if !mixed {
            out.flags |= merge_flags;
            out.entsize = merge_entsize;
        }
        if out.group != NONE {
            out.flags |= SHF_GROUP;
        }
        let mut size = 0u64;
        // LoongArch: the assembler writes `R_LARCH_ALIGN` only for a
        // section it marked relaxable, so a later relaxing link would not
        // know that the sections after one have to stay aligned. As lld
        // does, reserve `2^n - 4` bytes of `nop` padding before each of
        // them and synthesize the relocation that covers it.
        let synthesize_align =
            arch == crate::elf::arch::Arch::LoongArch64 && out.flags & SHF_EXECINSTR != 0;
        let mut relaxable_seen = false;
        let mut shift = 0u64;
        let mut grown = 0u64;
        for member in &mut out.members {
            let Some(object) = files
                .get(member.file as usize)
                .and_then(|f| f.object.as_ref())
            else {
                continue;
            };
            let Some(section) = object.section(member.section) else {
                continue;
            };
            let mut pad = member.align_pad;
            if synthesize_align && !keep_offsets {
                let align = section.alignment();
                let need = match relocations_of(object, section, arch)? {
                    Some(crate::elf::read::Relocations::Rela(relocs)) => {
                        crate::elf::arch::loongarch::relax::section_align(&relocs, align)
                    }
                    _ => crate::elf::arch::loongarch::relax::SectionAlign::default(),
                };
                if !relaxable_seen {
                    relaxable_seen = need.relaxes;
                } else if align > 4 && !need.covered {
                    pad = align.saturating_sub(4);
                }
            }
            member.align_pad = pad;
            let offset = if keep_offsets {
                // What earlier members lost (`.eh_frame` records, build
                // attributes merged into the first section) moves this
                // one up, and what the first gained moves it down.
                let moved = add(member.offset.saturating_sub(shift), grown)?;
                if grown == 0 {
                    moved
                } else {
                    align_to(moved, section.alignment())?
                }
            } else if pad != 0 {
                add(size, pad)?
            } else {
                align_to(size, section.alignment())?
            };
            member.offset = offset;
            let id = sections.id(member.file as usize, member.section);
            let member_size = member_size(attributes.as_ref(), &eh_edits, id, section);
            size = add(offset, member_size)?;
            if keep_offsets {
                let input_size = section.header.sh_size;
                shift = add(shift, input_size.saturating_sub(member_size))?;
                grown = add(grown, member_size.saturating_sub(input_size))?;
            }
            if let Some(id) = id
                && let Some(slot) = offsets.get_mut(id.index())
            {
                *slot = offset;
            }
        }
        if out.commons.is_some()
            && let Some(commons) = input.commons
        {
            let (bytes, align) = if out.flags & SHF_TLS != 0 {
                (commons.tls_size, commons.tls_align)
            } else {
                (commons.size, commons.align)
            };
            let offset = align_to(size, align)?;
            out.commons = Some(offset);
            size = add(offset, bytes)?;
        }
        out.size = if keep_offsets {
            out.size.saturating_sub(shift).max(size)
        } else {
            size
        };
    }
    let commons = commons_place.map(|place| match place {
        Some(out) => outs
            .get(out as usize)
            .and_then(|o| o.commons)
            .map(|offset| (out, offset)),
        None => None,
    });

    // Relocations and referenced locals, per file.
    let member_symbols = std::sync::OnceLock::new();
    let context = Context {
        refs,
        assign: &assign,
        offsets: &offsets,
        kept: &kept,
        script_outs: &script_outs,
        arch,
        eh_edits: &eh_edits,
        member_symbols: &member_symbols,
    };
    let scanned: Vec<Result<ScanOutput>> = files
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| scan_file(&context, file_index, file, &file_plans))
        .collect();
    for (plan, result) in file_plans.iter_mut().zip(scanned) {
        let (referenced, counts) = result?;
        plan.locals = referenced;
        plan.counts = counts;
    }
    for out in &mut outs {
        // i386 and Arm inputs carry their addends in the fields they patch,
        // and GNU ld writes them back the same way.
        out.use_rel = section_uses_rel(arch, files, out);
        let reloc_size = reloc_size::<F>(out.use_rel);
        let mut total = 0u64;
        for member in &mut out.members {
            let count = file_plans
                .get(member.file as usize)
                .and_then(|p| {
                    p.counts
                        .binary_search_by_key(&member.section, |(s, _)| *s)
                        .ok()
                        .and_then(|at| p.counts.get(at))
                })
                .map_or(0, |(_, c)| *c);
            // A LoongArch `-r` member that needs `nop` padding also carries
            // the synthesized `R_LARCH_ALIGN` covering it.
            member.relocs = add(count, u64::from(member.align_pad != 0))?;
            member.rela_offset = mul(total, reloc_size)?;
            total = add(total, member.relocs)?;
        }
        out.relocs = total;
    }

    // `--compress-debug-sections` and `--compress-sections`: the sections
    // are rendered and compressed now, since the file offsets depend on their sizes. As in
    // final links (and GNU ld), a section stays as it is when compression
    // does not make it smaller.
    let compression = CompressionRules::new(input.options);
    if !compression.is_empty() {
        // The compressed bytes, and whether they have an `Elf_Chdr`.
        type Packed = Option<(Vec<u8>, bool)>;
        let compressed: Vec<Result<Packed>> = outs
            .par_iter()
            .map(|out| {
                if out.kind != OutKind::Content || !out.has_file_bytes() || out.size == 0 {
                    return Ok(None);
                }
                let alloc = out.flags & SHF_ALLOC != 0;
                let Some(compression) = compression.of(out.name, alloc)? else {
                    return Ok(None);
                };
                let bytes = render_content(input, &context, attributes.as_ref(), out)?;
                let packed = compress_section::<F>(&bytes, compression, out.align);
                Ok((packed.len() < bytes.len()).then_some((packed, compression.is_gabi())))
            })
            .collect();
        for (out, compressed) in outs.iter_mut().zip(compressed) {
            let Some((bytes, gabi)) = compressed? else {
                continue;
            };
            out.compressed = Some(bytes);
            if gabi {
                out.flags |= SHF_COMPRESSED;
                // The alignment of the compression header; the section's
                // own is in the header.
                out.align = F::WORD_SIZE as u64;
            } else {
                out.name_prefix = b".z";
                out.name = out.name.get(1..).unwrap_or(out.name);
                out.align = 1;
            }
        }
    }

    // Local symbols.
    let discard = if input.options.strip == StripMode::All {
        DiscardMode::All
    } else {
        input.options.discard
    };
    let kept_locals: Vec<Result<(Vec<u32>, u64)>> = files
        .par_iter()
        .enumerate()
        .zip(&file_plans)
        .map(|((file_index, file), plan)| keep_locals(&context, file_index, file, plan, discard))
        .collect();
    let suffixes = super::local_names::Suffixes::plan(
        input.options.unique_symbol,
        files,
        kept_locals
            .iter()
            .map(|r| r.as_ref().map_or(&[][..], |(kept, _)| kept.as_slice())),
    );
    let mut next_symbol = add(1, outs.len() as u64)?;
    let mut names = 1u64;
    for (i, ((plan, result), file)) in file_plans
        .iter_mut()
        .zip(kept_locals)
        .zip(files)
        .enumerate()
    {
        let (locals, mut names_size) = result?;
        names_size = add(names_size, suffixes.size(i) as u64)?;
        plan.file_name = file
            .object
            .as_ref()
            .filter(|o| !locals.is_empty() && !super::symtab::has_file_symbol(o))
            .and_then(|_| super::symtab::file_symbol_name(file));
        if let Some(name) = &plan.file_name {
            names_size = add(names_size, add(name.len() as u64, 1)?)?;
            next_symbol = add(next_symbol, 1)?;
        }
        plan.base = u32::try_from(next_symbol)
            .map_err(|_| Error::Limit("more than 2^32 symbols".into()))?;
        if plan.file_name.is_some() {
            plan.base = plan.base.saturating_sub(1);
        }
        plan.names = names;
        plan.names_size = names_size;
        next_symbol = add(next_symbol, locals.len() as u64)?;
        names = add(names, names_size)?;
        plan.locals = locals;
    }
    let first_global =
        u32::try_from(next_symbol).map_err(|_| Error::Limit("more than 2^32 symbols".into()))?;

    // Global symbols.
    let globals = plan_globals(input, &context, commons)?;
    let mut global_index = vec![0u32; refs.symbols.len()];
    let global_names = names;
    for global in &globals {
        let index = u32::try_from(next_symbol)
            .map_err(|_| Error::Limit("more than 2^32 symbols".into()))?;
        if let Some(slot) = global_index.get_mut(global.id.index()) {
            *slot = index;
        }
        next_symbol = add(next_symbol, 1)?;
        names = add(names, global_name_len(refs, global))?;
    }

    // Section header indices.
    let mut next = 1u64;
    for out in &mut outs {
        out.index = index_u32(next as usize)?;
        next = add(next, 1)?;
        if out.relocs > 0 {
            out.rela_index = index_u32(next as usize)?;
            next = add(next, 1)?;
        }
    }
    let symtab_index = index_u32(next as usize)?;
    // symtab, strtab, shstrtab, and maybe symtab_shndx.
    let extended = add(next, 3)? >= u64::from(SHN_LORESERVE);
    let shndx_index = if extended {
        next = add(next, 1)?;
        index_u32(next as usize)?
    } else {
        0
    };
    let strtab_index = index_u32(add(next, 1)? as usize)?;
    let shstrtab_index = index_u32(add(next, 2)? as usize)?;
    let section_count = index_u32(add(next, 3)? as usize)?;

    // Groups precede their content, so read the numbered headers directly.
    // A plain group can list the same index twice. Stamp each target with
    // the current group's (nonzero) index to emit it once, in input order,
    // without searching a growing member list or clearing a set per group.
    if group_count != 0 {
        let (groups, contents) = outs.split_at_mut(group_count);
        let mut seen = vec![0u32; contents.len()];
        for out in groups {
            let OutKind::Group { file, .. } = out.kind else {
                return Err(Error::Internal("misplaced group section".into()));
            };
            let members = std::mem::take(&mut out.group_members);
            out.group_members.reserve_exact(members.len());
            for member in members {
                let Some(id) = sections.id(file as usize, member) else {
                    continue;
                };
                let target = slot(&assign, id.index());
                if target == NONE {
                    continue;
                }
                let pos = (target as usize)
                    .checked_sub(group_count)
                    .ok_or_else(|| Error::Internal("group contains a group".into()))?;
                let (Some(header), Some(stamp)) = (contents.get(pos), seen.get_mut(pos)) else {
                    return Err(Error::Internal("missing group member".into()));
                };
                if *stamp != out.index {
                    *stamp = out.index;
                    out.group_members.push(header.index);
                    if header.rela_index != 0 {
                        out.group_members.push(header.rela_index);
                    }
                }
            }
            out.size = mul(add(out.group_members.len() as u64, 1)?, 4)?;
        }
    }

    // Section names.
    let mut shstrtab = vec![0u8];
    let mut put_name = |parts: &[&[u8]]| -> Result<u32> {
        let offset = index_u32(shstrtab.len())?;
        for part in parts {
            shstrtab.extend_from_slice(part);
        }
        shstrtab.push(0);
        Ok(offset)
    };
    for out in &mut outs {
        out.name_offset = put_name(&[out.name_prefix, out.name])?;
        if out.relocs > 0 {
            let prefix: &[u8] = if out.use_rel { b".rel" } else { b".rela" };
            out.rela_name_offset = put_name(&[prefix, out.name_prefix, out.name])?;
        }
    }
    let symtab_name = put_name(&[b".symtab"])?;
    let shndx_name = if extended {
        put_name(&[b".symtab_shndx"])?
    } else {
        0
    };
    let strtab_name = put_name(&[b".strtab"])?;
    let shstrtab_name = put_name(&[b".shstrtab"])?;
    let trailer_names = [symtab_name, shndx_name, strtab_name, shstrtab_name];

    // File offsets. The tables are aligned to the class's word size, as
    // GNU ld aligns them.
    let word = F::WORD_SIZE as u64;
    let mut offset = ehdr_size::<F>();
    for out in &mut outs {
        if out.has_file_bytes() {
            offset = align_to(offset, out.align.min(MAX_FILE_ALIGN))?;
            out.offset = offset;
            offset = add(offset, out.stored_size())?;
        } else {
            out.offset = offset;
        }
        if out.relocs > 0 {
            offset = align_to(offset, word)?;
            out.rela_offset = offset;
            offset = add(offset, mul(out.relocs, reloc_size::<F>(out.use_rel))?)?;
        }
    }
    let symtab_offset = align_to(offset, word)?;
    offset = add(symtab_offset, mul(next_symbol, sym_size::<F>())?)?;
    let shndx_offset = align_to(offset, 4)?;
    if extended {
        offset = add(shndx_offset, mul(next_symbol, 4)?)?;
    }
    let strtab_offset = offset;
    offset = add(offset, names)?;
    let shstrtab_offset = offset;
    offset = add(offset, shstrtab.len() as u64)?;
    let shoff = align_to(offset, word)?;
    let file_size = add(shoff, mul(u64::from(section_count), shdr_size::<F>())?)?;

    Ok(Plan {
        outs,
        kept,
        assign,
        offsets,
        files: file_plans,
        suffixes,
        globals,
        global_index,
        first_global,
        symbol_count: next_symbol,
        strtab_size: names,
        global_names,
        property,
        aarch64_attributes,
        shstrtab,
        trailer_names,
        symtab_index,
        shndx_index,
        strtab_index,
        shstrtab_index,
        section_count,
        symtab_offset,
        shndx_offset,
        strtab_offset,
        shstrtab_offset,
        shoff,
        file_size,
        os_abi,
        machine,
        arch,
        script_outs,
        flags,
        attributes,
        eh_edits,
        member_symbols,
    })
}

/// Orders the members of a link-order output section as GNU ld's
/// `compare_link_order` does in relocatable links: by the address of the
/// sections they link to (their output section's address while GNU ld runs
/// the script, 0 for others, plus their offset), then in input order.
fn sort_link_order<F: crate::elf::read::ElfFormat>(
    files: &[ElfInput<'_, F>],
    sections: &Sections,
    offsets: &[u64],
    script: Option<&RelocatableScript<'_>>,
    members: &mut [Member],
) {
    members.sort_by_cached_key(|member| {
        let linked = files
            .get(member.file as usize)
            .and_then(|f| f.object.as_ref())
            .and_then(|o| {
                let link = o.link(member.section);
                let id = sections.id(member.file as usize, link)?;
                let address = script
                    .and_then(|s| s.outputs.get(s.output_index(id)? as usize))
                    .map_or(0, |out| out.vma);
                Some(address.wrapping_add(slot(offsets, id.index())))
            });
        let id = sections
            .id(member.file as usize, member.section)
            .map_or(u32::MAX, |id| id.as_u32());
        (linked.unwrap_or(u64::MAX), id)
    });
}

/// What relocation rewriting needs.
struct Context<'c, 'r, 'a, F: crate::elf::read::ElfFormat = crate::elf::read::Elf64Le> {
    refs: &'c Refs<'r, 'a, F>,
    assign: &'c [u32],
    offsets: &'c [u64],
    kept: &'c KeptGroups<'a>,
    /// The output section list index of each linker script output.
    script_outs: &'c [u32],
    /// The output's architecture.
    arch: crate::elf::arch::Arch,
    /// The `.eh_frame` sections that lose records, by section ID.
    eh_edits: &'c [EhEdit],
    /// The symbols COMDAT group members define ([`member_symbols`]).
    member_symbols: &'c std::sync::OnceLock<MemberSymbols>,
}

impl<F: crate::elf::read::ElfFormat> Context<'_, '_, '_, F> {
    /// The output section list index and member offset of an input section.
    fn placed(&self, file: usize, section: u32) -> Option<(u32, u64)> {
        let id = self.refs.sections.id(file, section)?;
        let out = slot(self.assign, id.index());
        (out != NONE).then(|| (out, slot(self.offsets, id.index())))
    }

    /// Where offset `value` of an input section is in its output member:
    /// the same offset, except in an `.eh_frame` section that lost records.
    fn moved(&self, file: usize, section: u32, value: u64) -> u64 {
        match eh_edit(self.eh_edits, self.refs.sections.id(file, section)) {
            Some(edit) => edit.map_value(value),
            None => value,
        }
    }

    /// For a section of a discarded COMDAT group copy, the placement of the
    /// member of the kept copy that stands for it (GNU ld's
    /// `_bfd_elf_check_kept_section`): the first member of the same type
    /// that defines the same symbols ([`member_symbols`]), if it also has
    /// the same size. Section names are not compared.
    fn kept_copy(&self, file: usize, section: u32) -> Option<(u32, u64)> {
        let object = self.refs.files.get(file)?.object.as_ref()?;
        let input = object.section(section)?;
        let group = object.groups.get(input.group.checked_sub(1)? as usize)?;
        let &(kept_file, kept_group) = self.kept.get(group.signature)?;
        let kept_object = self.refs.files.get(kept_file as usize)?.object.as_ref()?;
        let kept_group = kept_object.groups.get(kept_group as usize)?;
        // A worker initializing a OnceLock must not wait for Rayon work
        // that may be on another worker waiting for that same lock. The
        // outer initializer only allocates slots. Each file's initializer
        // reads that object alone, without spawning work or taking another
        // file's lock. Unrelated files need no symbol scan.
        let symbols = self.member_symbols.get_or_init(|| {
            (0..self.refs.files.len())
                .map(|_| std::sync::OnceLock::new())
                .collect()
        });
        let defined = |file: usize, section: u32| -> Option<(u32, u64)> {
            let object = self.refs.files.get(file)?.object.as_ref()?;
            let list = symbols.get(file)?.get_or_init(|| member_symbols(object));
            let at = list.binary_search_by_key(&section, |entry| entry.0).ok()?;
            list.get(at).map(|entry| (entry.1, entry.2))
        };
        let own = defined(file, section)?;
        let member = kept_group.members.iter().copied().find(|&member| {
            kept_object
                .section(member)
                .is_some_and(|candidate| candidate.header.sh_type == input.header.sh_type)
                && defined(kept_file as usize, member) == Some(own)
        })?;
        let candidate = kept_object.section(member)?;
        (candidate.header.sh_size == input.header.sh_size)
            .then(|| self.placed(kept_file as usize, member))
            .flatten()
    }
}

/// For each file, `(section, count, hash)` of the COMDAT group members that
/// define symbols, sorted by section: how many symbol table entries are in
/// the section, and a hash of their names, `st_info` and `st_other`,
/// sorted by name.
type MemberSymbols = Vec<std::sync::OnceLock<Vec<(u32, u32, u64)>>>;

/// What GNU ld's `bfd_elf_match_symbols_in_sections` compares to tell
/// which member of a kept COMDAT group stands for a member of a discarded
/// copy: two sections match when they define the same number of symbols
/// (at least one; locals and section symbols count) with the same names,
/// bindings, types and visibilities. Computed once per referenced file.
fn member_symbols<F: ElfFormat>(object: &ObjectInput<'_, F>) -> Vec<(u32, u32, u64)> {
    let symbols = object.elf.symbols();
    let mut defined: Vec<(u32, &[u8], u8, u8)> = Vec::new();
    for index in 1..symbols.len() {
        let Some(raw) = symbols.get_raw(index) else {
            break;
        };
        let Ok(SectionIndex::Section(section)) = symbols.section(index, &raw) else {
            continue;
        };
        if object.section(section).is_none_or(|s| s.group == 0) {
            continue;
        }
        let name = symbols.name(index, &raw).unwrap_or_default();
        defined.push((section, name, raw.st_info, raw.st_other));
    }
    defined.sort_unstable();
    defined
        .chunk_by(|a, b| a.0 == b.0)
        .filter_map(|run| {
            let section = run.first()?.0;
            let hash = run.iter().fold(0u64, |hash, (_, name, info, other)| {
                let hash = crate::output::hash::xxh64(name, hash);
                crate::output::hash::xxh64(&[*info, *other], hash)
            });
            Some((section, u32::try_from(run.len()).unwrap_or(u32::MAX), hash))
        })
        .collect()
}

/// Rewrites one relocation of a copied section of `file`.
/// The common global and null cases need only the file’s cached symbol IDs.
/// Keep the full local-symbol lookup out of that path.
#[inline]
fn rewrite<F: crate::elf::read::ElfFormat>(
    context: &Context<'_, '_, '_, F>,
    file: usize,
    object: &ObjectInput<'_, F>,
    globals: &[SymbolId],
    rel: &Relocation,
    relocated: &InputSection<'_>,
) -> Result<Rewritten> {
    let index = rel.symbol as usize;
    if index == 0 {
        return Ok(Rewritten::Keep {
            symbol: SymRef::Null,
            r_type: rel.r_type,
            addend: rel.addend,
        });
    }
    if index >= object.first_global {
        let Some(id) = globals
            .get(index.wrapping_sub(object.first_global))
            .copied()
        else {
            return Err(object.malformed(0, format!("relocation symbol index {index}")));
        };
        return Ok(Rewritten::Keep {
            symbol: SymRef::Global(id),
            r_type: rel.r_type,
            addend: rel.addend,
        });
    }
    rewrite_local(context, file, object, rel, relocated)
}

fn rewrite_local<F: crate::elf::read::ElfFormat>(
    context: &Context<'_, '_, '_, F>,
    file: usize,
    object: &ObjectInput<'_, F>,
    rel: &Relocation,
    relocated: &InputSection<'_>,
) -> Result<Rewritten> {
    // `R_*_NONE` is 0 on every architecture.
    let discarded = if !relocated.is_alloc() {
        Rewritten::Drop
    } else {
        Rewritten::Keep {
            symbol: SymRef::Null,
            r_type: R_NONE,
            addend: 0,
        }
    };
    let index = rel.symbol as usize;
    let symbols = object.elf.symbols();
    let raw = symbols
        .get_raw(index)
        .ok_or_else(|| object.malformed(0, format!("relocation symbol index {index}")))?;
    let (symbol, addend) = match symbols.section(index, &raw)? {
        SectionIndex::Section(section) => match context.placed(file, section) {
            Some((out, offset)) if raw.kind() == STT_SECTION => {
                (SymRef::Section(out), rel.addend.wrapping_add(offset as i64))
            }
            Some(_) => (SymRef::Local(rel.symbol), rel.addend),
            None => {
                // GNU ld points references to a discarded COMDAT copy at the
                // kept copy, except from the unwind tables.
                if matches!(relocated.name, b".eh_frame" | b".gcc_except_table") {
                    return Ok(discarded);
                }
                match context.kept_copy(file, section) {
                    Some((out, offset)) => {
                        let value = if raw.kind() == STT_SECTION {
                            0
                        } else {
                            raw.st_value
                        };
                        (
                            SymRef::Section(out),
                            rel.addend
                                .wrapping_add(offset as i64)
                                .wrapping_add(value as i64),
                        )
                    }
                    None => return Ok(discarded),
                }
            }
        },
        SectionIndex::Absolute => (SymRef::Local(rel.symbol), rel.addend),
        _ => (SymRef::Null, rel.addend),
    };
    Ok(Rewritten::Keep {
        symbol,
        r_type: rel.r_type,
        addend,
    })
}

/// Whether the relocation section of `out` is `SHT_REL`: on the
/// architectures whose objects use it (i386 and Arm; GNU ld's
/// `default_use_rela_p`), unless every member with relocations uses
/// `SHT_RELA`, which GNU ld and lld keep too.
///
/// For members that mix the two forms GNU ld writes a relocation section of
/// each, but on these architectures it leaves the member offsets of the
/// `SHT_RELA` ones in the fields, where nothing reads them; lld refuses the
/// mix. qld writes `SHT_REL` for all of them ([`convert_addend`]).
fn section_uses_rel<F: ElfFormat>(
    arch: crate::elf::arch::Arch,
    files: &[ElfInput<'_, F>],
    out: &OutSection<'_>,
) -> bool {
    if !arch.uses_rel() {
        return false;
    }
    let mut rela = false;
    for member in &out.members {
        let form = files
            .get(member.file as usize)
            .and_then(|file| file.object.as_ref())
            .and_then(|object| {
                let relocs = object.section(member.section)?.relocs;
                object.section(relocs).filter(|_| relocs != 0)
            })
            .filter(|relocs| relocs.header.sh_size != 0)
            .map(|relocs| relocs.header.sh_type);
        match form {
            Some(SHT_REL) => return true,
            Some(SHT_RELA) => rela = true,
            _ => {}
        }
    }
    !rela
}

/// The relocations of a copied section.
///
/// # Errors
///
/// `SHT_REL` on an architecture that has no in-place addends, which final
/// links refuse as well.
fn relocations_of<'a, F: ElfFormat>(
    object: &ObjectInput<'a, F>,
    section: &InputSection<'a>,
    arch: crate::elf::arch::Arch,
) -> Result<Option<Relocations<'a, F>>> {
    if section.relocs == 0 {
        return Ok(None);
    }
    let Some(header) = object.section(section.relocs).map(|r| r.header) else {
        return Ok(None);
    };
    match object.elf.relocation_section(section.relocs, &header)? {
        Some(r) if r.relocations.is_rela() || arch.uses_rel() => Ok(Some(r.relocations)),
        Some(_) => Err(Error::Unimplemented(format!(
            "SHT_REL relocations in relocatable output from {} (the output uses SHT_RELA)",
            object.source().path.display(),
        ))),
        None => Ok(None),
    }
}

type ScanOutput = (Vec<u32>, Vec<(u32, u64)>);

/// Counts the relocations each copied section of `file` keeps, and lists
/// the local symbols relocations and groups refer to.
fn scan_file<F: crate::elf::read::ElfFormat>(
    context: &Context<'_, '_, '_, F>,
    file_index: usize,
    file: &ElfInput<'_, F>,
    plans: &[FilePlan],
) -> Result<ScanOutput> {
    let mut referenced = Vec::new();
    let mut counts = Vec::new();
    let Some(object) = &file.object else {
        return Ok((referenced, counts));
    };
    let globals = context
        .refs
        .resolution
        .symbol_ids(crate::ids::FileId::new(file_index));
    let symbols = object.elf.symbols();
    for (index, section) in object.sections.iter().enumerate() {
        if section.relocs == 0 {
            continue;
        }
        let index = index_u32(index)?;
        if context.placed(file_index, index).is_none() {
            continue;
        }
        let Some(relas) = relocations_of(object, section, context.arch)? else {
            continue;
        };
        let edit = eh_edit(
            context.eh_edits,
            context.refs.sections.id(file_index, index),
        );
        let mut count = 0u64;
        for rel in (0..relas.len()).filter_map(|i| relas.get(i)) {
            // The relocations of a removed `.eh_frame` record go with it.
            if edit.is_some_and(|e| e.map(rel.offset).is_none()) {
                continue;
            }
            // Null and global references always keep one record and
            // cannot keep a local symbol. An allocated section also keeps
            // references to discarded sections (as R_NONE). Section
            // symbols are synthesized, never kept as referenced locals.
            // Defer resolving these targets to the writer.
            let index = rel.symbol as usize;
            if index == 0
                || (index >= object.first_global && index < symbols.len())
                || (section.is_alloc()
                    && symbols
                        .get_raw(index)
                        .is_some_and(|raw| raw.kind() == STT_SECTION))
            {
                count = count.saturating_add(1);
                continue;
            }
            match rewrite(context, file_index, object, globals, &rel, section)? {
                Rewritten::Drop => {}
                Rewritten::Keep { symbol, .. } => {
                    count = count.saturating_add(1);
                    if let SymRef::Local(local) = symbol {
                        referenced.push(local);
                    }
                }
            }
        }
        counts.push((index, count));
    }
    // Local group signatures.
    if let Some(plan) = plans.get(file_index) {
        for &(group_section, _) in &plan.groups {
            let Ok(header) = object.elf.section_header(group_section) else {
                continue;
            };
            if (header.sh_info as usize) < object.first_global && header.sh_info != 0 {
                referenced.push(header.sh_info);
            }
        }
    }
    referenced.sort_unstable();
    referenced.dedup();
    Ok((referenced, counts))
}

/// Where a local symbol of `file` goes, or `None` if its section is not in
/// the output: `(section list index or special, value)`.
fn local_place<F: crate::elf::read::ElfFormat>(
    context: &Context<'_, '_, '_, F>,
    plan: &FilePlan,
    file_index: usize,
    object: &ObjectInput<'_, F>,
    index: usize,
    raw: &RawSymbol,
) -> Option<(Place, u64)> {
    match object.elf.symbols().section(index, raw).ok()? {
        SectionIndex::Section(section) => {
            if let Some((out, offset)) = context.placed(file_index, section) {
                let value = context.moved(file_index, section, raw.st_value);
                return Some((Place::Out(out), value.wrapping_add(offset)));
            }
            let at = plan
                .groups
                .binary_search_by_key(&section, |(s, _)| *s)
                .ok()?;
            let (_, out) = plan.groups.get(at)?;
            Some((Place::Out(*out), 0))
        }
        SectionIndex::Absolute => Some((Place::Absolute, raw.st_value)),
        _ => None,
    }
}

/// Picks the local symbols of `file` to write. Returns them with the size
/// of their names.
fn keep_locals<F: crate::elf::read::ElfFormat>(
    context: &Context<'_, '_, '_, F>,
    file_index: usize,
    file: &ElfInput<'_, F>,
    plan: &FilePlan,
    discard: DiscardMode,
) -> Result<(Vec<u32>, u64)> {
    let mut kept = Vec::new();
    let mut names = 0u64;
    let Some(object) = &file.object else {
        return Ok((kept, names));
    };
    if slot(&context.refs.sections.base, file_index) == NONE {
        return Ok((kept, names));
    }
    let symbols = object.elf.symbols();
    for index in 1..object.first_global {
        let Some(raw) = symbols.get_raw(index) else {
            break;
        };
        if raw.kind() == STT_SECTION {
            continue;
        }
        let index_u = index_u32(index)?;
        let name = symbols.name(index, &raw)?;
        let referenced = plan.locals.binary_search(&index_u).is_ok();
        let wanted = referenced
            || match discard {
                DiscardMode::All => false,
                DiscardMode::None => true,
                DiscardMode::Default | DiscardMode::Locals => !name.starts_with(b".L"),
            };
        if !wanted || local_place(context, plan, file_index, object, index, &raw).is_none() {
            continue;
        }
        kept.push(index_u);
        names = names.saturating_add(name.len() as u64).saturating_add(1);
    }
    Ok((kept, names))
}

const fn visibility_rank(visibility: u8) -> u8 {
    match visibility {
        STV_INTERNAL => 3,
        STV_HIDDEN => 2,
        STV_PROTECTED => 1,
        _ => 0,
    }
}

/// Plans the global symbols, by symbol ID.
#[allow(clippy::too_many_lines)]
fn plan_globals<F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, '_, F>,
    context: &Context<'_, '_, '_, F>,
    commons: [Option<(u32, u64)>; 2],
) -> Result<Vec<Global>> {
    let refs = context.refs;
    let symbols = refs.symbols;

    // The most constraining visibility, and the type of undefined
    // references (the first non-NOTYPE one, by file).
    let per_file: Vec<Vec<(u32, u8, u8)>> = refs
        .files
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| {
            let mut out = Vec::new();
            let Some(object) = &file.object else {
                return out;
            };
            if slot(&refs.sections.base, file_index) == NONE {
                return out;
            }
            let ids = refs
                .resolution
                .symbol_ids(crate::ids::FileId::new(file_index));
            let table = object.elf.symbols();
            for (local, &id) in ids.iter().enumerate() {
                let Some(raw) = local
                    .checked_add(object.first_global)
                    .and_then(|i| table.get_raw(i))
                else {
                    break;
                };
                let undefined_kind = if raw.st_shndx == SHN_UNDEF {
                    raw.kind()
                } else {
                    STT_NOTYPE
                };
                if raw.visibility() != STV_DEFAULT || undefined_kind != STT_NOTYPE {
                    out.push((id.as_u32(), raw.visibility(), undefined_kind));
                }
            }
            out
        })
        .collect();
    let mut visibility = vec![0u8; symbols.len()];
    let mut undefined_kind = vec![STT_NOTYPE; symbols.len()];
    for (id, vis, kind) in per_file.into_iter().flatten() {
        if let Some(slot) = visibility.get_mut(id as usize)
            && visibility_rank(vis) > visibility_rank(*slot)
        {
            *slot = vis;
        }
        if let Some(slot) = undefined_kind.get_mut(id as usize)
            && *slot == STT_NOTYPE
        {
            *slot = kind;
        }
    }

    let defsyms: Vec<(SymbolId, DefsymExpr)> = input
        .options
        .defsym
        .iter()
        .filter_map(|(name, expr)| {
            let id = symbols.lookup(&SymbolName::new(name.as_bytes()))?;
            Some((id, parse_defsym(expr)?))
        })
        .collect();

    let alignments = input
        .commons
        .is_none()
        .then(|| super::common::alignments(refs));
    let globals: Vec<Option<Global>> = (0..symbols.len())
        .into_par_iter()
        .map(|index| {
            let id = SymbolId::new(index);
            let flags = symbols.flags(id);
            let referenced = flags.contains(SymbolFlags::REFERENCED)
                || flags.contains(SymbolFlags::WEAK_REFERENCED);
            let vis = slot(&visibility, index);
            let undefined = Global {
                id,
                place: Place::Undefined,
                value: 0,
                size: 0,
                info: (if flags.contains(SymbolFlags::REFERENCED)
                    && !input.options.weak_unresolved_symbols
                {
                    STB_GLOBAL
                } else {
                    STB_WEAK
                } << 4)
                    | slot(&undefined_kind, index),
                other: vis,
                default_version: false,
            };
            let def = symbols.definition(id);
            match def.kind {
                DefinitionKind::Undefined | DefinitionKind::Lazy => referenced.then_some(undefined),
                DefinitionKind::Shared => None,
                DefinitionKind::Common => {
                    let object = refs.files.get(def.file.index())?.object.as_ref()?;
                    let raw = object
                        .elf
                        .symbols()
                        .get_raw((def.index as usize).checked_add(object.first_global)?)?;
                    let size = def.aux & !AUX_COMDAT;
                    let tls = raw.kind() == STT_TLS;
                    let block = commons.get(usize::from(tls)).copied().flatten();
                    let (place, value, info) = match (block, input.commons) {
                        (Some((out, base)), Some(block)) => (
                            Place::Out(out),
                            base.wrapping_add(block.offset(id).unwrap_or(0)),
                            (STB_GLOBAL << 4) | if tls { STT_TLS } else { STT_OBJECT },
                        ),
                        _ => (
                            Place::Common,
                            alignments
                                .as_ref()
                                .and_then(|map| map.get(&id))
                                .copied()
                                .unwrap_or(raw.st_value),
                            match (input.options.common_type, raw.kind()) {
                                (Some(true), STT_OBJECT) => (raw.st_info & 0xf0) | STT_COMMON,
                                (Some(false), STT_COMMON) => (raw.st_info & 0xf0) | STT_OBJECT,
                                _ => raw.st_info,
                            },
                        ),
                    };
                    Some(Global {
                        id,
                        place,
                        value,
                        size,
                        info,
                        other: (raw.st_other & !3) | vis,
                        default_version: false,
                    })
                }
                DefinitionKind::Regular | DefinitionKind::Weak => {
                    let target = refs.global_target(id, false);
                    let default_version = refs
                        .files
                        .get(def.file.index())
                        .and_then(|f| f.object.as_ref())
                        .is_some_and(|o| o.default_version(def.index as usize).is_some());
                    let raw = target.raw.unwrap_or_default();
                    let defined = |place: Place, value: u64| Global {
                        id,
                        place,
                        value,
                        size: raw.st_size,
                        info: raw.st_info,
                        other: (raw.st_other & !3) | vis,
                        default_version,
                    };
                    match target.def {
                        Def::Section {
                            file,
                            section,
                            value,
                        } => {
                            let (out, offset) = context.placed(file, section)?;
                            let value = context.moved(file, section, value);
                            Some(defined(Place::Out(out), value.wrapping_add(offset)))
                        }
                        Def::Absolute(value) => Some(defined(Place::Absolute, value)),
                        Def::Linker(_) if input.script.and_then(|s| s.symbol(id)).is_some() => {
                            let definition = input.script.and_then(|s| s.symbol(id))?;
                            script_global(context, input.script, definition, vis)
                        }
                        Def::Linker(_) => {
                            let (_, expr) = defsyms.iter().find(|(d, _)| *d == id)?;
                            let (place, value, kind) = defsym_value(context, expr);
                            Some(Global {
                                id,
                                place,
                                value,
                                size: 0,
                                info: (STB_GLOBAL << 4) | kind,
                                other: vis,
                                default_version: false,
                            })
                        }
                        Def::Undefined { .. } => referenced.then_some(undefined),
                        Def::Common(_) | Def::Shared(_) => None,
                    }
                }
            }
        })
        .collect();
    Ok(globals.into_iter().flatten().collect())
}

/// The global symbol a linker script defines.
fn script_global<F: crate::elf::read::ElfFormat>(
    context: &Context<'_, '_, '_, F>,
    script: Option<&RelocatableScript<'_>>,
    definition: &ScriptDefinition,
    visibility: u8,
) -> Option<Global> {
    let refs = context.refs;
    let (place, value) = match definition.value {
        ScriptValue::Absolute(value) => (Place::Absolute, value),
        ScriptValue::Output(output, offset) => (
            Place::Out(context.script_outs.get(output as usize).copied()?),
            offset,
        ),
        ScriptValue::Input(section, offset) => {
            let (file, index) = refs.sections.locate(section)?;
            let (out, base) = context.placed(file, index)?;
            (Place::Out(out), base.wrapping_add(offset))
        }
    };
    // The type of the symbol the assignment copies, through other script
    // symbols.
    let mut kind = STT_NOTYPE;
    let mut from = definition.type_from;
    for _ in 0..8 {
        let Some(other) = from else {
            break;
        };
        if let Some(raw) = refs.global_target(other, false).raw {
            kind = raw.kind();
            break;
        }
        from = script
            .and_then(|s| s.symbol(other))
            .and_then(|d| d.type_from);
    }
    Some(Global {
        id: definition.id,
        place,
        value,
        size: 0,
        info: (STB_GLOBAL << 4) | kind,
        other: if definition.hidden {
            STV_HIDDEN
        } else {
            visibility
        },
        default_version: false,
    })
}

/// The place, value and type of a `--defsym` symbol: absolute for a
/// number, next to its target (and of its type) for `symbol+offset`.
fn defsym_value<F: crate::elf::read::ElfFormat>(
    context: &Context<'_, '_, '_, F>,
    expr: &DefsymExpr,
) -> (Place, u64, u8) {
    let refs = context.refs;
    match expr {
        DefsymExpr::Absolute(value) => (Place::Absolute, *value, STT_NOTYPE),
        DefsymExpr::Symbol(name, offset) => {
            let Some(other) = refs.symbols.lookup(&SymbolName::new(name.as_bytes())) else {
                return (Place::Absolute, 0, STT_NOTYPE);
            };
            let target = refs.global_target(other, false);
            let kind = target.raw.map_or(STT_NOTYPE, |raw| raw.kind());
            match target.def {
                Def::Section {
                    file,
                    section,
                    value,
                } => match context.placed(file, section) {
                    Some((out, base)) => (
                        Place::Out(out),
                        value.wrapping_add(base).wrapping_add_signed(*offset),
                        kind,
                    ),
                    None => (Place::Absolute, 0, kind),
                },
                Def::Absolute(value) => (Place::Absolute, value.wrapping_add_signed(*offset), kind),
                _ => (Place::Absolute, 0, STT_NOTYPE),
            }
        }
    }
}

fn global_name_len<F: crate::elf::read::ElfFormat>(refs: &Refs<'_, '_, F>, global: &Global) -> u64 {
    let name = refs.symbols.name(global.id);
    let mut len = name.bytes().len();
    if let Some(version) = name.version() {
        len = len.saturating_add(1).saturating_add(version.len());
    } else if global.default_version
        && let Some(version) = default_version(refs, global.id)
    {
        len = len.saturating_add(2).saturating_add(version.len());
    }
    (len as u64).saturating_add(1)
}

fn default_version<'a, F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, 'a, F>,
    id: SymbolId,
) -> Option<&'a [u8]> {
    let def = refs.symbols.definition(id);
    refs.files
        .get(def.file.index())?
        .object
        .as_ref()?
        .default_version(def.index as usize)
}

/// One chunk of the output file.
#[derive(Clone, Copy, Debug)]
enum Chunk {
    Header,
    Group(u32),
    Property,
    Aarch64Attributes,
    Member(u32, u32),
    /// The compressed contents of an output section.
    Compressed(u32),
    /// Padding between the members of an executable section: NOPs, as
    /// GNU ld pads code (disassemblers such as objtool decode through it).
    Nops,
    /// The `.note.gnu.build-id` header; the hash is written last.
    BuildId,
    /// Bytes a linker script's data commands put into an output section:
    /// the output section list index and the index of the data.
    ScriptData(u32, u32),
    Rela(u32, u32),
    Symtab,
    Shndx,
    Strtab,
    Shstrtab,
    SectionHeaders,
}

fn write_file<'a, F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    plan: &Plan<'a>,
) -> Result<OutputFile> {
    // File layout already puts each section immediately before its own
    // relocations. Emit the two lists in that order, avoiding a file-wide
    // sort and a second copy of every range.
    let mut ranges = Vec::with_capacity(plan.outs.len());
    let mut chunks = Vec::with_capacity(plan.outs.len());
    let mut push = |range, chunk| {
        ranges.push(range);
        chunks.push(chunk);
    };
    push(ChunkRange::new(0, ehdr_size::<F>()), Chunk::Header);
    for (out_index, out) in plan.outs.iter().enumerate() {
        let out_u32 = index_u32(out_index)?;
        let range = ChunkRange::new(out.offset, out.stored_size());
        match out.kind {
            OutKind::Group { .. } => push(range, Chunk::Group(out_u32)),
            OutKind::Aarch64Attributes => push(range, Chunk::Aarch64Attributes),
            OutKind::Property => push(range, Chunk::Property),
            OutKind::BuildId => push(range, Chunk::BuildId),
            OutKind::Content if out.compressed.is_some() => push(range, Chunk::Compressed(out_u32)),
            OutKind::Content if out.has_file_bytes() => {
                let script = out
                    .script
                    .and_then(|i| input.script?.outputs.get(i as usize));
                // Both lists follow the script's location counter. Merge
                // them as we go, including data after the last member.
                let mut data = script
                    .map_or(&[][..], |s| s.data.as_slice())
                    .iter()
                    .enumerate()
                    .peekable();
                // Explicit fills are already data chunks. FILL only applies
                // from its position onward, so earlier gaps still need NOPs.
                let pad = out.flags & SHF_EXECINSTR != 0;
                let mut cursor = out.offset;
                let mut emit = |range: ChunkRange, chunk| -> Result<()> {
                    if pad {
                        if range.offset > cursor {
                            push(
                                ChunkRange::new(cursor, range.offset.saturating_sub(cursor)),
                                Chunk::Nops,
                            );
                        }
                        cursor = cursor.max(add(range.offset, range.size)?);
                    }
                    push(range, chunk);
                    Ok(())
                };
                let mut members = out.members.iter().enumerate();
                loop {
                    let next = members.next();
                    let limit = next.map_or(u64::MAX, |(_, member)| member.offset);
                    while let Some((index, (offset, bytes))) =
                        data.next_if(|(_, (offset, _))| *offset <= limit)
                    {
                        if !bytes.is_empty() {
                            emit(
                                ChunkRange::new(add(out.offset, *offset)?, bytes.len() as u64),
                                Chunk::ScriptData(out_u32, index_u32(index)?),
                            )?;
                        }
                    }
                    let Some((index, member)) = next else { break };
                    let file = member.file as usize;
                    let Some(section) = input
                        .refs
                        .files
                        .get(file)
                        .and_then(|f| f.object.as_ref())
                        .and_then(|o| o.section(member.section))
                        .filter(|s| !s.is_nobits())
                    else {
                        continue;
                    };
                    let id = input.refs.sections.id(file, member.section);
                    let size = member_size(plan.attributes.as_ref(), &plan.eh_edits, id, section);
                    if size != 0 {
                        let range = ChunkRange::new(add(out.offset, member.offset)?, size);
                        emit(range, Chunk::Member(out_u32, index_u32(index)?))?;
                    }
                }
                if pad && script.is_some() {
                    let end = add(out.offset, out.size)?;
                    if cursor < end {
                        push(
                            ChunkRange::new(cursor, end.saturating_sub(cursor)),
                            Chunk::Nops,
                        );
                    }
                }
            }
            OutKind::Content => {}
        }
        if out.relocs != 0 {
            let entry_size = reloc_size::<F>(out.use_rel);
            for (index, member) in out.members.iter().enumerate() {
                if member.relocs != 0 {
                    push(
                        ChunkRange::new(
                            add(out.rela_offset, member.rela_offset)?,
                            mul(member.relocs, entry_size)?,
                        ),
                        Chunk::Rela(out_u32, index_u32(index)?),
                    );
                }
            }
        }
    }
    push(
        ChunkRange::new(plan.symtab_offset, mul(plan.symbol_count, sym_size::<F>())?),
        Chunk::Symtab,
    );
    if plan.shndx_index != 0 {
        push(
            ChunkRange::new(plan.shndx_offset, mul(plan.symbol_count, 4)?),
            Chunk::Shndx,
        );
    }
    push(
        ChunkRange::new(plan.strtab_offset, plan.strtab_size),
        Chunk::Strtab,
    );
    push(
        ChunkRange::new(plan.shstrtab_offset, plan.shstrtab.len() as u64),
        Chunk::Shstrtab,
    );
    push(
        ChunkRange::new(
            plan.shoff,
            mul(u64::from(plan.section_count), shdr_size::<F>())?,
        ),
        Chunk::SectionHeaders,
    );

    let path = input.options.output_path();
    let options = OutputOptions {
        mode: FileMode::Regular,
        ..OutputOptions::for_link(input.options)
    };
    let mut file = OutputFile::create(&path, plan.file_size, &options)?;
    let build_id = plan
        .outs
        .iter()
        .find(|o| o.kind == OutKind::BuildId)
        .map(|o| o.offset.saturating_add(16));
    if let Some(offset) = build_id {
        file.reserve_build_id(&input.options.build_id, offset);
    }
    file.write_chunks(&ranges, |index, out| {
        let Some(&chunk) = chunks.get(index) else {
            return Err(Error::Internal("chunk index out of range".into()));
        };
        write_chunk(input, plan, chunk, out)
    })?;
    if let Some(offset) = build_id {
        file.apply_build_id(&input.options.build_id, offset)?;
    }
    Ok(file)
}

fn write_chunk<'a, F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    plan: &Plan<'a>,
    chunk: Chunk,
    out: &mut [u8],
) -> Result<()> {
    match chunk {
        Chunk::Header => {
            write_header::<F>(plan, out);
            Ok(())
        }
        Chunk::Group(index) => {
            let Some(section) = plan.outs.get(index as usize) else {
                return Ok(());
            };
            let OutKind::Group { flags, .. } = section.kind else {
                return Ok(());
            };
            let words = std::iter::once(flags).chain(section.group_members.iter().copied());
            for (word, dest) in words.zip(out.as_chunks_mut::<4>().0.iter_mut()) {
                *dest = F::Endian::put_u32(word);
            }
            Ok(())
        }
        Chunk::Aarch64Attributes | Chunk::Property => {
            let data = if matches!(chunk, Chunk::Property) {
                &plan.property
            } else {
                &plan.aarch64_attributes
            };
            if let Some(note) = data
                && let Some(dest) = out.get_mut(..note.len())
            {
                dest.copy_from_slice(note);
            }
            Ok(())
        }
        Chunk::Member(out_index, member) => {
            let Some((section, member)) = plan
                .outs
                .get(out_index as usize)
                .and_then(|o| Some((o, o.members.get(member as usize)?)))
            else {
                return Ok(());
            };
            let Some(object) = input
                .refs
                .files
                .get(member.file as usize)
                .and_then(|f| f.object.as_ref())
            else {
                return Ok(());
            };
            let context = plan.context(&input.refs);
            write_member(
                &context,
                plan.attributes.as_ref(),
                section.addend_arch(plan.arch),
                object,
                member,
                out,
            )
        }
        Chunk::Compressed(out_index) => {
            if let Some(bytes) = plan
                .outs
                .get(out_index as usize)
                .and_then(|o| o.compressed.as_ref())
                && let Some(dest) = out.get_mut(..bytes.len())
            {
                dest.copy_from_slice(bytes);
            }
            Ok(())
        }
        Chunk::Nops => {
            plan.arch.write_nops(out);
            Ok(())
        }
        Chunk::BuildId => {
            crate::elf::synth::write_build_id_header::<F::Endian>(
                out,
                u64::try_from(out.len()).unwrap_or(0).saturating_sub(16),
            );
            Ok(())
        }
        Chunk::ScriptData(out_index, data) => {
            let bytes = plan
                .outs
                .get(out_index as usize)
                .and_then(|o| o.script)
                .and_then(|i| input.script?.outputs.get(i as usize))
                .and_then(|s| s.data.get(data as usize))
                .map(|(_, bytes)| bytes);
            if let Some(bytes) = bytes
                && let Some(dest) = out.get_mut(..bytes.len())
            {
                dest.copy_from_slice(bytes);
            }
            Ok(())
        }
        Chunk::Rela(out_index, member) => write_rela(input, plan, out_index, member, out),
        Chunk::Symtab => write_symtab(input, plan, out),
        Chunk::Shndx => {
            write_shndx(input, plan, out);
            Ok(())
        }
        Chunk::Strtab => {
            write_strtab(input, plan, out);
            Ok(())
        }
        Chunk::Shstrtab => {
            if let Some(dest) = out.get_mut(..plan.shstrtab.len()) {
                dest.copy_from_slice(&plan.shstrtab);
            }
            Ok(())
        }
        Chunk::SectionHeaders => {
            write_section_headers(input, plan, out);
            Ok(())
        }
    }
}

/// Writes the contents of `member` (a section of `object`) to `out`,
/// which starts at the member's place in its output section.
fn write_member<'a, F: ElfFormat>(
    context: &Context<'_, '_, 'a, F>,
    attributes: Option<&MergedAttributes>,
    addend_arch: Option<crate::elf::arch::Arch>,
    object: &ObjectInput<'a, F>,
    member: &Member,
    out: &mut [u8],
) -> Result<()> {
    let Some(section) = object.section(member.section) else {
        return Ok(());
    };
    if section.is_nobits() {
        return Ok(());
    }
    let mut data = object.section_data(section)?;
    if let Some(merged) = attributes
        && section.header.sh_type == merged.sh_type
    {
        let id = context
            .refs
            .sections
            .id(member.file as usize, member.section);
        data = if id == Some(merged.first) {
            &merged.bytes
        } else {
            &[]
        };
    }
    let id = context
        .refs
        .sections
        .id(member.file as usize, member.section);
    if let Some(edit) = eh_edit(context.eh_edits, id) {
        // An `.eh_frame` section that loses records: the in-place addends
        // are moved in a copy of the whole section, which is then written
        // without the removed records, and the CIE pointers that span one
        // are shortened.
        let mut whole = data.to_vec();
        if let Some(arch) = addend_arch {
            adjust_member(context, member, object, section, &mut whole, arch)?;
        }
        let mut at = 0usize;
        let mut from = 0usize;
        let mut copy = |range: std::ops::Range<usize>| {
            let Some(source) = whole.get(range) else {
                return;
            };
            if let Some(dest) = at
                .checked_add(source.len())
                .and_then(|end| out.get_mut(at..end))
            {
                dest.copy_from_slice(source);
            }
            at = at.saturating_add(source.len());
        };
        for &(start, end, _) in &edit.removed {
            let (Ok(start), Ok(end)) = (usize::try_from(start), usize::try_from(end)) else {
                break;
            };
            copy(from..start.min(whole.len()));
            from = end.min(whole.len());
        }
        copy(from..whole.len());
        for &(offset, value, wide) in &edit.fixups {
            let Ok(at) = usize::try_from(offset) else {
                continue;
            };
            if wide {
                if let Some(dest) = out.get_mut(at..).and_then(|d| d.first_chunk_mut::<8>()) {
                    *dest = F::Endian::put_u64(value);
                }
            } else if let Some(dest) = out.get_mut(at..).and_then(|d| d.first_chunk_mut::<4>()) {
                *dest = F::Endian::put_u32(value as u32);
            }
        }
        return Ok(());
    }
    let Some(dest) = out.get_mut(..data.len()) else {
        return Ok(());
    };
    dest.copy_from_slice(data);
    // `SHT_REL` output: the addend lives in the field, so a redirected
    // section reference moves it there.
    if let Some(arch) = addend_arch {
        adjust_member(context, member, object, section, dest, arch)?;
    }
    Ok(())
}

/// The whole contents of a content output section, as the file would hold
/// them uncompressed: members at their offsets and a linker script's data,
/// with zeros between them.
fn render_content<'a, F: ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    context: &Context<'_, '_, 'a, F>,
    attributes: Option<&MergedAttributes>,
    out: &OutSection<'a>,
) -> Result<Vec<u8>> {
    let size = usize::try_from(out.size)
        .map_err(|_| Error::Limit("debug section larger than memory".into()))?;
    let mut bytes = vec![0u8; size];
    if let Some(script) = out
        .script
        .and_then(|i| input.script?.outputs.get(i as usize))
    {
        for (offset, data) in &script.data {
            if let Some(dest) = usize::try_from(*offset)
                .ok()
                .and_then(|at| bytes.get_mut(at..at.checked_add(data.len())?))
            {
                dest.copy_from_slice(data);
            }
        }
    }
    let addend_arch = out.addend_arch(context.arch);
    for member in &out.members {
        let Some(object) = context
            .refs
            .files
            .get(member.file as usize)
            .and_then(|f| f.object.as_ref())
        else {
            continue;
        };
        let Some(dest) = usize::try_from(member.offset)
            .ok()
            .and_then(|at| bytes.get_mut(at..))
        else {
            continue;
        };
        write_member(context, attributes, addend_arch, object, member, dest)?;
    }
    Ok(bytes)
}

/// Puts the addends of one member's relocations into the fields they patch,
/// for `SHT_REL` output: the offset of the references [`rewrite`] redirects
/// to an output section's symbol, and the whole addend of the `SHT_RELA`
/// relocations of a mixed output section. `data` is the member's copy in
/// the output.
fn adjust_member<'a, F: ElfFormat>(
    context: &Context<'_, '_, 'a, F>,
    member: &Member,
    object: &ObjectInput<'a, F>,
    section: &InputSection<'a>,
    data: &mut [u8],
    arch: crate::elf::arch::Arch,
) -> Result<()> {
    let file = member.file as usize;
    let Some(relocations) = relocations_of(object, section, context.arch)? else {
        return Ok(());
    };
    let globals = context
        .refs
        .resolution
        .symbol_ids(crate::ids::FileId::new(file));
    for rel in (0..relocations.len()).filter_map(|i| relocations.get(i)) {
        let Rewritten::Keep { r_type, addend, .. } =
            rewrite(context, file, object, globals, &rel, section)?
        else {
            continue;
        };
        if !relocations.is_rela() {
            adjust_in_place(arch, &rel, addend, data);
        } else if r_type != R_NONE && !convert_addend(arch, &rel, addend, data) {
            return Err(Error::Unimplemented(format!(
                "SHT_REL form of a SHT_RELA relocation: {}: {} at offset {:#x} of section {}: the addend {addend:#x} does not fit the \
                 relocated field, where SHT_REL output keeps it",
                object.source().path.display(),
                arch.reloc_label(rel.r_type),
                rel.offset,
                String::from_utf8_lossy(section.name),
            )));
        }
    }
    Ok(())
}

fn write_header<F: ElfFormat>(plan: &Plan<'_>, out: &mut [u8]) {
    let (shnum, shstrndx) = if plan.section_count >= u32::from(SHN_LORESERVE) {
        (0, SHN_XINDEX)
    } else {
        (
            u16::try_from(plan.section_count).unwrap_or(0),
            u16::try_from(plan.shstrtab_index).unwrap_or(SHN_XINDEX),
        )
    };
    let header = crate::elf::read::FileHeader {
        class: F::CLASS,
        data: <F::Endian as Endian>::ELF_DATA,
        ident_version: 1,
        os_abi: plan.os_abi,
        abi_version: 0,
        e_type: ET_REL,
        e_machine: plan.machine,
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: plan.shoff,
        e_flags: plan.flags,
        e_ehsize: 0,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: 0,
        e_shnum: shnum,
        e_shstrndx: shstrndx,
    };
    let raw = F::encode_ehdr(&header);
    if let Some(dest) = out.get_mut(..<F::Ehdr as RawRecord>::SIZE) {
        dest.copy_from_slice(raw.as_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
fn put_shdr<F: ElfFormat>(
    out: &mut [u8],
    name: u32,
    sh_type: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
) {
    let header = SectionHeader {
        sh_name: name,
        sh_type,
        sh_flags: flags,
        sh_addr: address,
        sh_offset: offset,
        sh_size: size,
        sh_link: link,
        sh_info: info,
        sh_addralign: align,
        sh_entsize: entsize,
    };
    let raw = F::encode_shdr(&header);
    if let Some(dest) = out.get_mut(..<F::Shdr as RawRecord>::SIZE) {
        dest.copy_from_slice(raw.as_bytes());
    }
}

/// The output symbol index of a group's signature.
fn group_signature_index<'a, F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    plan: &Plan<'a>,
    file: u32,
    symbol: u32,
) -> u32 {
    let refs = &input.refs;
    let Some(object) = refs
        .files
        .get(file as usize)
        .and_then(|f| f.object.as_ref())
    else {
        return 0;
    };
    if symbol as usize >= object.first_global {
        return refs
            .global_id(file as usize, symbol as usize)
            .map_or(0, |id| slot(&plan.global_index, id.index()));
    }
    let symbols = object.elf.symbols();
    let Some(raw) = symbols.get_raw(symbol as usize) else {
        return 0;
    };
    if raw.kind() == STT_SECTION {
        if let Ok(SectionIndex::Section(section)) = symbols.section(symbol as usize, &raw)
            && let Some(id) = refs.sections.id(file as usize, section)
        {
            let out = slot(&plan.assign, id.index());
            if out != NONE {
                return out.saturating_add(1);
            }
        }
        return 0;
    }
    local_index(plan, file as usize, symbol)
}

fn local_index(plan: &Plan<'_>, file: usize, symbol: u32) -> u32 {
    let Some(file_plan) = plan.files.get(file) else {
        return 0;
    };
    match file_plan.locals.binary_search(&symbol) {
        Ok(at) => u32::try_from(at)
            .ok()
            .and_then(|at| file_plan.base.checked_add(at))
            .and_then(|at| at.checked_add(u32::from(file_plan.file_name.is_some())))
            .unwrap_or(0),
        Err(_) => 0,
    }
}

fn write_section_headers<'a, F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    plan: &Plan<'a>,
    out: &mut [u8],
) {
    out.fill(0);
    let mut entries = out.chunks_mut(<F::Shdr as RawRecord>::SIZE);
    if let Some(first) = entries.next()
        && plan.section_count >= u32::from(SHN_LORESERVE)
    {
        // The null header carries the real section count and `.shstrtab`
        // index (`SHN_XINDEX`).
        put_shdr::<F>(
            first,
            0,
            SHT_NULL,
            0,
            0,
            0,
            u64::from(plan.section_count),
            plan.shstrtab_index,
            0,
            0,
            0,
        );
    }
    for out_section in &plan.outs {
        let Some(entry) = entries.next() else {
            return;
        };
        let (link, info) = match out_section.kind {
            OutKind::Group { file, symbol, .. } => (
                plan.symtab_index,
                group_signature_index(input, plan, file, symbol),
            ),
            _ => {
                let link = out_section
                    .link_source
                    .and_then(|(file, section)| input.refs.sections.id(file as usize, section))
                    .map(|id| slot(&plan.assign, id.index()))
                    .filter(|&o| o != NONE)
                    .and_then(|o| plan.outs.get(o as usize))
                    .map_or(0, |o| o.index);
                (link, 0)
            }
        };
        put_shdr::<F>(
            entry,
            out_section.name_offset,
            out_section.sh_type,
            out_section.flags,
            out_section.address(input.script),
            out_section.offset,
            out_section.stored_size(),
            link,
            info,
            out_section.align,
            out_section.entsize,
        );
        if out_section.relocs > 0 {
            let Some(entry) = entries.next() else {
                return;
            };
            let group = if out_section.group == NONE {
                0
            } else {
                SHF_GROUP
            };
            put_shdr::<F>(
                entry,
                out_section.rela_name_offset,
                if out_section.use_rel {
                    SHT_REL
                } else {
                    SHT_RELA
                },
                SHF_INFO_LINK | group,
                0,
                out_section.rela_offset,
                out_section
                    .relocs
                    .saturating_mul(reloc_size::<F>(out_section.use_rel)),
                plan.symtab_index,
                out_section.index,
                F::WORD_SIZE as u64,
                reloc_size::<F>(out_section.use_rel),
            );
        }
    }
    let [symtab_name, shndx_name, strtab_name, shstrtab_name] = plan.trailer_names;
    if let Some(entry) = entries.next() {
        put_shdr::<F>(
            entry,
            symtab_name,
            SHT_SYMTAB,
            0,
            0,
            plan.symtab_offset,
            plan.symbol_count.saturating_mul(sym_size::<F>()),
            plan.strtab_index,
            plan.first_global,
            F::WORD_SIZE as u64,
            sym_size::<F>(),
        );
    }
    if plan.shndx_index != 0
        && let Some(entry) = entries.next()
    {
        put_shdr::<F>(
            entry,
            shndx_name,
            SHT_SYMTAB_SHNDX,
            0,
            0,
            plan.shndx_offset,
            plan.symbol_count.saturating_mul(4),
            plan.symtab_index,
            0,
            4,
            4,
        );
    }
    if let Some(entry) = entries.next() {
        put_shdr::<F>(
            entry,
            strtab_name,
            SHT_STRTAB,
            0,
            0,
            plan.strtab_offset,
            plan.strtab_size,
            0,
            0,
            1,
            0,
        );
    }
    if let Some(entry) = entries.next() {
        put_shdr::<F>(
            entry,
            shstrtab_name,
            SHT_STRTAB,
            0,
            0,
            plan.shstrtab_offset,
            plan.shstrtab.len() as u64,
            0,
            0,
            1,
            0,
        );
    }
}

fn write_rela<'a, F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    plan: &Plan<'a>,
    out_index: u32,
    member_index: u32,
    out: &mut [u8],
) -> Result<()> {
    let Some((use_rel, member)) = plan
        .outs
        .get(out_index as usize)
        .and_then(|o| Some((o.use_rel, o.members.get(member_index as usize)?)))
    else {
        return Ok(());
    };
    let refs = &input.refs;
    let file = member.file as usize;
    let Some(object) = refs.files.get(file).and_then(|f| f.object.as_ref()) else {
        return Ok(());
    };
    let Some(section) = object.section(member.section) else {
        return Ok(());
    };
    // The synthesized `R_LARCH_ALIGN` of the `nop` padding before this
    // member (LoongArch `-r`): no symbol, and the padding as its addend.
    // A section with no relocations of its own has only this one.
    let synthesized = (member.align_pad != 0).then(|| Relocation {
        offset: member.offset.wrapping_sub(member.align_pad),
        symbol: 0,
        r_type: crate::elf::arch::loongarch::R_LARCH_ALIGN,
        addend: member.align_pad as i64,
    });
    let Some(relas) = relocations_of(object, section, plan.arch)? else {
        if let Some(rel) = synthesized {
            write_one_reloc::<F>(out, use_rel, &rel);
        }
        return Ok(());
    };
    let context = plan.context(refs);
    // GNU ld sorts each output relocation section by offset, keeping the
    // order of equal offsets (`elf_link_adjust_relocs`); members do not
    // overlap, so sorting each member's relocations is enough.
    let edit = eh_edit(context.eh_edits, refs.sections.id(file, member.section));
    // Most input sections already have relocations in ascending order.
    // Check just the offsets, then write straight into the assigned chunk
    // in that case. Edits that remove unwind records and synthetic
    // alignment relocations use the general path.
    let input_relocs = || (0..relas.len()).filter_map(|i| relas.get(i));
    let ordered = synthesized.is_none()
        && edit.is_none()
        && (relas.len() <= 1
            || input_relocs()
                .map(|r| r.offset.wrapping_add(member.offset))
                .is_sorted());
    let size = usize::try_from(reloc_size::<F>(use_rel)).unwrap_or(usize::MAX);
    let mut entries = out.chunks_exact_mut(size.max(1));
    let count_error =
        || Error::Internal("relocatable output: relocation count changed after planning".into());
    if entries.len() as u64 != member.relocs {
        return Err(count_error());
    }
    let globals = refs.resolution.symbol_ids(crate::ids::FileId::new(file));
    let mut sorted = (!ordered).then(|| Vec::with_capacity(relas.len()));
    for rel in input_relocs() {
        let offset = match edit {
            Some(edit) => match edit.map(rel.offset) {
                Some(offset) => offset,
                None => continue,
            },
            None => rel.offset,
        };
        let Rewritten::Keep {
            symbol,
            r_type,
            addend,
        } = rewrite(&context, file, object, globals, &rel, section)?
        else {
            continue;
        };
        let index = match symbol {
            SymRef::Null => Some(0),
            SymRef::Local(local) => Some(local_index(plan, file, local)).filter(|&i| i != 0),
            SymRef::Section(out) => Some(out.saturating_add(1)),
            SymRef::Global(id) => Some(slot(&plan.global_index, id.index())).filter(|&i| i != 0),
        };
        let (index, r_type, addend) = match index {
            Some(index) => (index, r_type, addend),
            None => (0, R_NONE, 0),
        };
        let rewritten = Relocation {
            offset: offset.wrapping_add(member.offset),
            symbol: index,
            r_type,
            // `SHT_REL` keeps the addend in the field the relocation
            // patches; `adjust_member` put it there.
            addend: if use_rel { 0 } else { addend },
        };
        if let Some(sorted) = &mut sorted {
            sorted.push(rewritten);
        } else {
            write_one_reloc::<F>(entries.next().ok_or_else(count_error)?, use_rel, &rewritten);
        }
    }
    if let Some(mut sorted) = sorted {
        sorted.extend(synthesized);
        sorted.sort_by_key(|rel| rel.offset);
        if sorted.len() != entries.len() {
            return Err(count_error());
        }
        for (entry, rel) in entries.zip(sorted) {
            write_one_reloc::<F>(entry, use_rel, &rel);
        }
    } else if entries.len() != 0 {
        return Err(count_error());
    }
    Ok(())
}

/// Writes one relocation entry in the output's class, byte order and
/// relocation form.
fn write_one_reloc<F: crate::elf::read::ElfFormat>(
    entry: &mut [u8],
    use_rel: bool,
    rel: &Relocation,
) {
    if use_rel {
        let encoded = F::encode_rel(rel);
        if let Some(dest) = entry.get_mut(..<F::Rel as RawRecord>::SIZE) {
            dest.copy_from_slice(encoded.as_bytes());
        }
    } else {
        let encoded = F::encode_rela(rel);
        if let Some(dest) = entry.get_mut(..<F::Rela as RawRecord>::SIZE) {
            dest.copy_from_slice(encoded.as_bytes());
        }
    }
}

/// The 16-bit section index field for output section list index `out`.
fn shndx_of(plan: &Plan<'_>, place: Place) -> (u16, u32) {
    match place {
        Place::Out(out) => {
            let index = plan.outs.get(out as usize).map_or(0, |o| o.index);
            match u16::try_from(index) {
                Ok(i) if i < SHN_LORESERVE => (i, 0),
                _ => (SHN_XINDEX, index),
            }
        }
        Place::Absolute => (SHN_ABS, 0),
        Place::Common => (SHN_COMMON, 0),
        Place::Undefined => (SHN_UNDEF, 0),
    }
}

fn put_sym<F: ElfFormat>(
    out: &mut [u8],
    name: u64,
    info: u8,
    other: u8,
    shndx: u16,
    value: u64,
    size: u64,
) {
    let symbol = RawSymbol {
        st_name: u32::try_from(name).unwrap_or(0),
        st_info: info,
        st_other: other,
        st_shndx: shndx,
        st_value: value,
        st_size: size,
    };
    let raw = F::encode_sym(&symbol);
    if let Some(dest) = out.get_mut(..<F::Sym as RawRecord>::SIZE) {
        dest.copy_from_slice(raw.as_bytes());
    }
}

/// Splits `out` into the null symbol and section symbols, one slice per
/// file's locals, and the globals.
fn split_symbols<'o>(
    plan: &Plan<'_>,
    out: &'o mut [u8],
    width: usize,
) -> (&'o mut [u8], Vec<&'o mut [u8]>, &'o mut [u8]) {
    let head = plan.outs.len().saturating_add(1).saturating_mul(width);
    let (first, mut rest) = out.split_at_mut(head.min(out.len()));
    let mut files = Vec::with_capacity(plan.files.len());
    for file in &plan.files {
        let len = file
            .locals
            .len()
            .saturating_add(usize::from(file.file_name.is_some()))
            .saturating_mul(width)
            .min(rest.len());
        let (this, tail) = std::mem::take(&mut rest).split_at_mut(len);
        files.push(this);
        rest = tail;
    }
    (first, files, rest)
}

fn write_symtab<'a, F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    plan: &Plan<'a>,
    out: &mut [u8],
) -> Result<()> {
    let context = plan.context(&input.refs);
    let width = <F::Sym as RawRecord>::SIZE;
    let (head, files, globals) = split_symbols(plan, out, width);
    let mut entries = head.chunks_mut(width);
    if let Some(null) = entries.next() {
        null.fill(0);
    }
    for (out_section, entry) in plan.outs.iter().zip(entries) {
        let shndx = u16::try_from(out_section.index)
            .ok()
            .filter(|&i| i < SHN_LORESERVE)
            .unwrap_or(SHN_XINDEX);
        put_sym::<F>(entry, 0, (STB_LOCAL << 4) | STT_SECTION, 0, shndx, 0, 0);
    }
    files.into_par_iter().enumerate().zip(&plan.files).for_each(
        |((file_index, out), file_plan)| {
            let Some(object) = input
                .refs
                .files
                .get(file_index)
                .and_then(|f| f.object.as_ref())
            else {
                return;
            };
            let symbols = object.elf.symbols();
            let mut name = file_plan.names;
            let mut entries = out.chunks_mut(width);
            if let Some(file_name) = &file_plan.file_name
                && let Some(entry) = entries.next()
            {
                put_sym::<F>(entry, name, (STB_LOCAL << 4) | STT_FILE, 0, SHN_ABS, 0, 0);
                name = name
                    .saturating_add(file_name.len() as u64)
                    .saturating_add(1);
            }
            for ((&index, entry), suffix) in file_plan
                .locals
                .iter()
                .zip(entries)
                .zip(plan.suffixes.file(file_index))
            {
                let Some(raw) = symbols.get_raw(index as usize) else {
                    continue;
                };
                let len = symbols.name(index as usize, &raw).map_or(0, <[u8]>::len);
                let (place, value) = local_place(
                    &context,
                    file_plan,
                    file_index,
                    object,
                    index as usize,
                    &raw,
                )
                .unwrap_or((Place::Absolute, 0));
                let (shndx, _) = shndx_of(plan, place);
                put_sym::<F>(
                    entry,
                    name,
                    raw.st_info,
                    raw.st_other,
                    shndx,
                    value,
                    raw.st_size,
                );
                name = name
                    .saturating_add(len as u64)
                    .saturating_add(suffix.len() as u64)
                    .saturating_add(1);
            }
        },
    );
    let mut name = plan.global_names;
    for (global, entry) in plan.globals.iter().zip(globals.chunks_mut(width)) {
        let (shndx, _) = shndx_of(plan, global.place);
        put_sym::<F>(
            entry,
            name,
            global.info,
            global.other,
            shndx,
            global.value,
            global.size,
        );
        name = name.saturating_add(global_name_len(&input.refs, global));
    }
    Ok(())
}

fn write_shndx<'a, F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    plan: &Plan<'a>,
    out: &mut [u8],
) {
    out.fill(0);
    let context = plan.context(&input.refs);
    let (head, files, globals) = split_symbols(plan, out, 4);
    for (out_section, entry) in plan
        .outs
        .iter()
        .zip(head.as_chunks_mut::<4>().0.iter_mut().skip(1))
    {
        if out_section.index >= u32::from(SHN_LORESERVE) {
            *entry = F::Endian::put_u32(out_section.index);
        }
    }
    files.into_par_iter().enumerate().zip(&plan.files).for_each(
        |((file_index, out), file_plan)| {
            let Some(object) = input
                .refs
                .files
                .get(file_index)
                .and_then(|f| f.object.as_ref())
            else {
                return;
            };
            let symbols = object.elf.symbols();
            let skip = usize::from(file_plan.file_name.is_some());
            for (&index, entry) in file_plan
                .locals
                .iter()
                .zip(out.as_chunks_mut::<4>().0.iter_mut().skip(skip))
            {
                let Some(raw) = symbols.get_raw(index as usize) else {
                    continue;
                };
                if let Some((place, _)) = local_place(
                    &context,
                    file_plan,
                    file_index,
                    object,
                    index as usize,
                    &raw,
                ) {
                    let (_, extended) = shndx_of(plan, place);
                    *entry = F::Endian::put_u32(extended);
                }
            }
        },
    );
    for (global, entry) in plan.globals.iter().zip(globals.as_chunks_mut::<4>().0) {
        let (_, extended) = shndx_of(plan, global.place);
        *entry = F::Endian::put_u32(extended);
    }
}

fn put_bytes(out: &mut [u8], at: usize, bytes: &[u8]) -> usize {
    let end = at.saturating_add(bytes.len());
    if let Some(dest) = out.get_mut(at..end) {
        dest.copy_from_slice(bytes);
    }
    end
}

fn write_strtab<'a, F: crate::elf::read::ElfFormat>(
    input: &RelocatableInput<'_, 'a, F>,
    plan: &Plan<'a>,
    out: &mut [u8],
) {
    out.fill(0);
    let refs = &input.refs;
    // Per-file slices of the local names, then the globals.
    let first = usize::try_from(plan.files.first().map_or(1, |f| f.names)).unwrap_or(1);
    let (_, mut rest) = out.split_at_mut(first.min(out.len()));
    let mut slices = Vec::with_capacity(plan.files.len());
    for file in &plan.files {
        let len = usize::try_from(file.names_size)
            .unwrap_or(usize::MAX)
            .min(rest.len());
        let (this, tail) = std::mem::take(&mut rest).split_at_mut(len);
        slices.push(this);
        rest = tail;
    }
    slices
        .into_par_iter()
        .enumerate()
        .zip(&plan.files)
        .for_each(|((file_index, out), file_plan)| {
            let Some(object) = refs.files.get(file_index).and_then(|f| f.object.as_ref()) else {
                return;
            };
            let symbols = object.elf.symbols();
            let mut at = 0usize;
            if let Some(file_name) = &file_plan.file_name {
                at = put_bytes(out, at, file_name).saturating_add(1);
            }
            for (&index, suffix) in file_plan.locals.iter().zip(plan.suffixes.file(file_index)) {
                let name = symbols
                    .get_raw(index as usize)
                    .and_then(|raw| symbols.name(index as usize, &raw).ok())
                    .unwrap_or_default();
                at = suffix.write(out, at, name);
            }
        });
    let mut at = 0usize;
    for global in &plan.globals {
        let name = refs.symbols.name(global.id);
        at = put_bytes(rest, at, name.bytes());
        if let Some(version) = name.version() {
            at = put_bytes(rest, at, b"@");
            at = put_bytes(rest, at, version);
        } else if global.default_version
            && let Some(version) = default_version(refs, global.id)
        {
            at = put_bytes(rest, at, b"@@");
            at = put_bytes(rest, at, version);
        }
        at = at.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eh_edit_maps_offsets_past_removed_records() {
        let edit = EhEdit {
            section: SectionId::new(7),
            removed: vec![(0x18, 0x38, 0x20), (0x58, 0x70, 0x38)],
            fixups: Vec::new(),
        };
        assert_eq!(edit.total(), 0x38);
        assert_eq!(edit.map(0), Some(0));
        assert_eq!(edit.map(0x17), Some(0x17));
        assert_eq!(edit.map(0x18), None);
        assert_eq!(edit.map(0x37), None);
        assert_eq!(edit.map(0x38), Some(0x18));
        assert_eq!(edit.map(0x57), Some(0x37));
        assert_eq!(edit.map(0x60), None);
        assert_eq!(edit.map(0x70), Some(0x38));
        // A symbol inside a removed record lands where the record was.
        assert_eq!(edit.map_value(0x20), 0x18);
        assert_eq!(edit.map_value(0x60), 0x38);
        assert_eq!(edit.map_value(0x80), 0x48);

        let edits = [edit];
        assert!(eh_edit(&edits, Some(SectionId::new(7))).is_some());
        assert!(eh_edit(&edits, Some(SectionId::new(8))).is_none());
        assert!(eh_edit(&edits, None).is_none());
        assert!(eh_edit(&[], Some(SectionId::new(7))).is_none());
    }
}
