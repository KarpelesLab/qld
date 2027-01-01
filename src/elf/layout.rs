//! Layout (pipeline stage 10): output section contents, sizes, addresses,
//! file offsets and program headers.
//!
//! 1. **Members.** Each output section's live input sections are ordered by
//!    the input description that matched them (then `SORT_BY_NAME` or
//!    `SORT_BY_INIT_PRIORITY` where the rule asks, then input order). A merge
//!    group takes the place of its first input section; synthetic content
//!    goes first, except the common block, the `.comment` string and the
//!    `.eh_frame` terminator, which go last.
//! 2. **Sizes**, per output section in parallel.
//! 3. **Segments.** Allocated sections are split into `PT_LOAD`s by
//!    permissions (read-only, executable, writable; `-z separate-code` keeps
//!    code apart from read-only data). The ELF and program headers share the
//!    first, read-only, segment. `PT_TLS`, `PT_NOTE`, `PT_GNU_PROPERTY`,
//!    `PT_GNU_EH_FRAME` and `PT_GNU_STACK` follow.
//! 4. **Addresses.** From the base address (0x400000), each new `PT_LOAD`
//!    starts on a page boundary; file offsets equal address minus base, so
//!    they are congruent modulo the page size. `.tbss` takes no address
//!    space, but its alignment moves the location counter. The RELRO
//!    sections that lead the writable segment are placed where they end on
//!    a page boundary, by GNU ld's algorithm (`relro_start`); without them
//!    the writable segment keeps the page offset of what precedes it,
//!    unless starting on the boundary saves a page (`data_segment_start`).
//!    Non-allocated sections follow in the file, then the section header
//!    table.
//!
//! Empty output sections are dropped from the output but keep an address
//! (the location counter where they would have been, aligned as the
//! section would have been, without moving it), which linker-defined
//! symbols such as `__init_array_start` and symbols of their empty input
//! sections (`__TMC_END__`) use.

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::args::{DiscardMode, ExecStack, LinkOptions, SeparateCode};
use crate::elf::read::ElfKind;
use crate::elf::read::consts::{
    PF_R, PF_W, PF_X, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_GNU_PROPERTY, PT_GNU_RELRO, PT_GNU_STACK,
    PT_INTERP, PT_LOAD, PT_NOTE, PT_PHDR, PT_TLS, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE,
    SHT_NOBITS, SHT_NOTE, SHT_PROGBITS, SHT_RISCV_ATTRIBUTES, SHT_STRTAB, SHT_SYMTAB,
};
use crate::error::{Error, Result};
use crate::ids::SectionId;

use super::arch::Arch;
use super::arch::shrink::Relaxation;
use super::arch::thunk::{self, Thunks};
use super::ehframe::EhFrames;
use super::export::Mode;
use super::inputs::ElfInput;
use super::merge::Merged;
use super::object::SectionKind;
use super::place::Placement;
use super::refs::Refs;
use super::rules::{RuleSet, SortMode, Synthetic, priority};
use super::sections::{NONE, Sections};
use super::synth::Synth;

/// Default base address of an x86-64 executable.
pub const DEFAULT_BASE: u64 = 0x40_0000;
/// Default maximum page size on x86-64.
pub const DEFAULT_PAGE: u64 = 0x1000;
/// [`Layout::section_shndx`] value of a live input section whose output
/// section was dropped because it is empty: it has an address but no
/// section header.
pub const EMPTY_SHNDX: u32 = u32::MAX;

/// Something placed in an output section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Member {
    /// An input section.
    Input(SectionId),
    /// A merge group.
    Merge(u32),
    /// Synthetic content.
    Synthetic(Synthetic),
    /// The GOT entries of a PowerPC64 TOC group's own, by its number
    /// ([`super::arch::ppc64_toc`]).
    TocGot(u32),
}

/// A member with its position.
#[derive(Clone, Copy, Debug)]
pub struct Placed {
    /// What it is.
    pub member: Member,
    /// Offset in the output section.
    pub offset: u64,
    /// Size.
    pub size: u64,
}

/// What a trailing, linker-generated, non-allocated section holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trailer {
    /// Not a trailer: a regular output section.
    None,
    /// `.symtab`.
    Symtab,
    /// `.strtab`.
    Strtab,
    /// `.shstrtab`.
    Shstrtab,
    /// `--emit-relocs`: the input relocations of the output section at this
    /// position in [`Layout::sections`].
    Rela(u32),
    /// A section whose contents the driver renders after layout and hands
    /// to the writer as [`Prerendered`](super::write::Prerendered)
    /// (`.debug_names`, `.gdb_index`).
    Generated,
}

/// An output section after layout.
#[derive(Clone, Debug)]
pub struct OutSection<'a> {
    /// Name.
    pub name: &'a [u8],
    /// Index in [`Placement::outputs`], or [`NONE`] for trailers.
    pub output: u32,
    /// Trailer kind.
    pub trailer: Trailer,
    /// Type.
    pub sh_type: u32,
    /// Flags.
    pub flags: u64,
    /// Address (0 if not allocated).
    pub addr: u64,
    /// File offset.
    pub offset: u64,
    /// Size.
    pub size: u64,
    /// Alignment.
    pub align: u64,
    /// Entry size.
    pub entsize: u64,
    /// `sh_link`.
    pub link: u32,
    /// `sh_info`.
    pub info: u32,
    /// Contents.
    pub members: Vec<Placed>,
    /// Offset of the name in `.shstrtab`.
    pub name_offset: u32,
    /// Written before the name in `.shstrtab` (`.rela` for
    /// [`Trailer::Rela`]).
    pub name_prefix: &'static [u8],
    /// Load address (LMA); equal to `addr` unless a script says otherwise.
    pub lma: u64,
    /// Padding written with a fill pattern: `(offset, size, pattern)`, the
    /// pattern indexing [`Layout::fill_patterns`]. Other gaps are zero.
    pub fills: Vec<(u64, u64, u32)>,
    /// Bytes from script data commands: `(offset, bytes)`.
    pub data: Vec<(u64, Vec<u8>)>,
}

impl OutSection<'_> {
    /// Whether the section is allocated.
    #[must_use]
    pub fn is_alloc(&self) -> bool {
        self.flags & SHF_ALLOC != 0
    }

    /// Whether the section occupies file space.
    #[must_use]
    pub fn has_file_bytes(&self) -> bool {
        self.sh_type != SHT_NOBITS
    }
}

/// Reserve PT_NULL slots before laying out the first load. PN_XNUM
/// signals an extended count, which the ELF writer does not emit.
pub(crate) fn program_header_count(options: &LinkOptions, used: usize) -> Result<usize> {
    let count = used.saturating_add(usize::from(options.spare_program_headers));
    if count >= usize::from(crate::elf::read::consts::PN_XNUM) {
        return Err(Error::Limit(
            "too many program headers (maximum 65534 including spare slots)".into(),
        ));
    }
    Ok(count)
}

/// A program header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    /// `p_type`.
    pub p_type: u32,
    /// `p_flags`.
    pub flags: u32,
    /// `p_offset`.
    pub offset: u64,
    /// `p_vaddr`.
    pub vaddr: u64,
    /// `p_paddr` when it differs from `p_vaddr`.
    pub paddr: Option<u64>,
    /// `p_filesz`.
    pub filesz: u64,
    /// `p_memsz`.
    pub memsz: u64,
    /// `p_align`.
    pub align: u64,
}

/// The thread-local storage template.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tls {
    /// Address of the TLS segment.
    pub start: u64,
    /// Its memory size.
    pub memsz: u64,
    /// Its alignment.
    pub align: u64,
}

impl Tls {
    /// The thread pointer's address for local-exec offsets.
    ///
    /// x86-64 uses variant II: the TLS block ends at the thread pointer.
    /// AArch64 uses variant I: the thread pointer is below the block, with
    /// a thread control block between them, rounded up to the block's
    /// alignment ([`Arch::tcb_size`]).
    #[must_use]
    pub fn tp(&self, arch: Arch) -> u64 {
        if let Some(offset) = arch.tp_past_tls_start() {
            return self.start.wrapping_add(offset);
        }
        let align = self.align.max(1);
        if arch.tls_variant1() {
            let tcb = arch
                .tcb_size()
                .checked_add(align.wrapping_sub(1))
                .map_or(arch.tcb_size(), |v| v & !align.wrapping_sub(1));
            return self.start.wrapping_sub(tcb);
        }
        let size = self
            .memsz
            .checked_add(align.wrapping_sub(1))
            .map_or(self.memsz, |v| v & !align.wrapping_sub(1));
        self.start.wrapping_add(size)
    }
}

/// Sizes of the trailing tables, known before layout.
#[derive(Clone, Copy, Debug, Default)]
pub struct TrailerSizes {
    /// `.symtab` size (0 when stripped).
    pub symtab: u64,
    /// `.strtab` size.
    pub strtab: u64,
    /// Index of the first global symbol.
    pub first_global: u32,
    /// `--debug-names`: the merged `.debug_names` size (0: none).
    pub debug_names: u64,
    /// `--gdb-index`: the `.gdb_index` size (0: none).
    pub gdb_index: u64,
    /// Whether `.debug_names` is compressed: `Some(true)` for the gABI
    /// formats (`SHF_COMPRESSED`), `Some(false)` for `zlib-gnu`.
    pub debug_names_compressed: Option<bool>,
    /// `--separate-debug-file`: the `.gnu_debuglink` size (0: none).
    pub debuglink: u64,
}

/// The finished layout.
#[derive(Debug)]
pub struct Layout<'a> {
    /// The ELF class and byte order the output is written in.
    pub kind: ElfKind,
    /// Output sections in section header order (index 0 is the null section,
    /// which is not stored: header index = position + 1).
    pub sections: Vec<OutSection<'a>>,
    /// Address and output section index (position in `sections`) of the
    /// place each placement output would occupy; `(address, end, NONE)` for
    /// dropped outputs.
    pub output_places: Vec<(u64, u64, u32)>,
    /// Where `.got.plt` is or would be (`got_place`): the GOT base when
    /// the output has no GOT.
    pub got_place: u64,
    /// Address of every input section (0 when not in the output).
    pub section_addr: Vec<u64>,
    /// Header index (position + 1 in `sections`) of every input section's
    /// output section, or 0.
    pub section_shndx: Vec<u32>,
    /// Address and header index of every merge group.
    pub merge_place: Vec<(u64, u32)>,
    /// Address of the GOT entries of each PowerPC64 TOC group from 1 on.
    pub toc_got: Vec<u64>,
    /// Name, bytes used and length of each `MEMORY` region of the script.
    pub memory_usage: Vec<(Vec<u8>, u64, u64)>,
    /// Output sections whose addresses overlap, as messages.
    pub overlaps: Vec<String>,
    /// Address, file offset and size of each synthetic part that exists.
    pub synthetic: Vec<(Synthetic, u64, u64, u64)>,
    /// Program headers.
    pub segments: Vec<Segment>,
    /// The TLS template, if any.
    pub tls: Option<Tls>,
    /// Base address.
    pub base: u64,
    /// Section header table offset.
    pub shoff: u64,
    /// Total file size.
    pub file_size: u64,
    /// `.shstrtab` contents.
    pub shstrtab: Vec<u8>,
    /// End of the text segment (`_etext`).
    pub etext: u64,
    /// End of initialized data (`_edata`).
    pub edata: u64,
    /// Start of `.bss`.
    pub bss_start: u64,
    /// End of the image (`_end`).
    pub end: u64,
    /// Number of section symbols at the start of `.symtab`
    /// (`--emit-relocs`).
    pub section_symbols: u32,
    /// Fill patterns used by [`OutSection::fills`].
    pub fill_patterns: Vec<Vec<u8>>,
    /// Whether every input section name got its own output section
    /// ([`super::rules::RuleSet::by_name`]).
    pub by_name: bool,
    /// Values of linker script symbols, by slot.
    pub script_symbols: Vec<crate::elf::script_layout::ScriptSymbol>,
    /// Warnings from layout, emitted once by the writer.
    pub warnings: Vec<crate::diag::Diagnostic>,
    /// File offset of the program header table.
    pub phoff: u64,
    /// Header space (ELF header and program headers) addresses were
    /// computed with.
    pub headers_reserved: u64,
    /// `NOCROSSREFS` lists: output section names, and whether the list is
    /// `NOCROSSREFS_TO` (only references to the first section are checked).
    pub nocrossrefs: Vec<(bool, Vec<Vec<u8>>)>,
    /// Range-extension thunks and Cortex-A53 erratum patches with their
    /// addresses, sorted by output section and destination (for a patch,
    /// the instruction it replaces).
    pub thunks: Vec<thunk::Placed>,
    /// Where each output section's thunk pools are, sorted; empty when the
    /// architecture needs no thunks.
    pub pools: Vec<thunk::Pool>,
    /// Symbols for the code qld generates: Arm mapping symbols for the
    /// PLT and the thunk pools ([`super::arch::arm::mapping`]), AArch64
    /// ones for the thunks and the erratum patches, with the patches'
    /// names ([`super::arch::aarch64_mapping`]). Sorted; empty elsewhere.
    pub mapping_symbols: Vec<super::arch::arm::mapping::Mapping>,
    /// The block of names `mapping_symbols` point into, which goes at the
    /// end of `.strtab`.
    pub mapping_names: Vec<u8>,
    /// Linker relaxation edits ([`super::arch::shrink`]): the bytes deleted
    /// from each code section, which symbol addresses and the writer follow.
    pub relax: Relaxation,
}

impl Layout<'_> {
    /// Address, file offset and size of a synthetic part.
    #[must_use]
    pub fn synthetic(&self, kind: Synthetic) -> Option<(u64, u64, u64)> {
        self.synthetic
            .iter()
            .find(|(k, ..)| *k == kind)
            .map(|&(_, addr, offset, size)| (addr, offset, size))
    }

    /// The output section named `name`, by placement name.
    #[must_use]
    pub fn by_name(&self, name: &[u8]) -> Option<&OutSection<'_>> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// The address of the range-extension thunk that the caller at `place`
    /// in output section `output` uses to reach `target`: the nearest of
    /// them, since a section too large for one pool has several
    /// ([`thunk::Pool`]).
    #[must_use]
    pub fn thunk_for(&self, output: u32, target: u64, place: u64) -> Option<u64> {
        self.thunks_to(output, target)
            .min_by_key(|t| t.address.abs_diff(place))
            .map(|t| t.address)
    }

    /// The same, but the first of them after `place`, or the last one when
    /// none is ([`thunk::Pool::after`]).
    #[must_use]
    pub fn thunk_after(&self, output: u32, target: u64, place: u64) -> Option<u64> {
        self.thunks_to(output, target)
            .map(|t| t.address)
            .min_by_key(|&address| (address <= place, address.abs_diff(place)))
    }

    /// The range-extension thunks of output section `output` that reach
    /// `target`.
    fn thunks_to(&self, output: u32, target: u64) -> impl Iterator<Item = &thunk::Placed> {
        let at = self
            .thunks
            .partition_point(|t| (t.output, t.target) < (output, target));
        self.thunks
            .get(at..)
            .unwrap_or_default()
            .iter()
            .take_while(move |t| (t.output, t.target) == (output, target))
            .filter(|t| t.patch.is_none())
    }

    /// The output section (its index in `Placement::outputs`) that holds
    /// section header index `shndx`.
    #[must_use]
    pub fn output_of_shndx(&self, shndx: u32) -> Option<u32> {
        let position = usize::try_from(shndx.checked_sub(1)?).ok()?;
        self.sections.get(position).map(|s| s.output)
    }
}

/// Everything layout reads.
pub struct LayoutInput<'l, 'a, F: crate::elf::read::ElfFormat = crate::elf::read::Elf64Le> {
    /// Options.
    pub options: &'l LinkOptions,
    /// Relocation target resolution, for range-extension thunks.
    pub refs: Refs<'l, 'a, F>,
    /// Rules.
    pub rules: &'l RuleSet<'l>,
    /// Inputs.
    pub files: &'l [ElfInput<'a, F>],
    /// Input sections.
    pub sections: &'l Sections,
    /// Placement.
    pub placement: &'l Placement<'a>,
    /// Merge groups.
    pub merged: &'l Merged<'l, 'a>,
    /// `.eh_frame` sections.
    pub eh_frames: &'l EhFrames<'a, F>,
    /// Synthetic sections.
    pub synth: &'l Synth,
    /// Trailing table sizes.
    pub trailers: TrailerSizes,
    /// Whether any input requested an executable stack.
    pub exec_stack: bool,
    /// The output mode.
    pub mode: Mode,
    /// Output sections written compressed (`--compress-debug-sections`).
    pub compressed: &'l [CompressedOutput],
    /// Section priorities from `--symbol-ordering-file` or
    /// `--call-graph-profile-sort` ([`super::ordering`]).
    pub order: Option<&'l super::ordering::SectionOrder>,
    /// The linker relaxation edits to lay out with; set by
    /// [`crate::elf::arch::shrink::layout`] while it iterates.
    pub relax: Option<&'l Relaxation>,
}

impl<F: crate::elf::read::ElfFormat> LayoutInput<'_, '_, F> {
    /// The ELF class and byte order of the output.
    #[must_use]
    pub fn kind(&self) -> ElfKind {
        self.synth.arch.kind()
    }
}

/// The compressed size of an output section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressedOutput {
    /// The output section, by index in [`Placement::outputs`].
    pub output: u32,
    /// Its size with the compression header.
    pub size: u64,
    /// The legacy `zlib-gnu` format: renamed `.zdebug_*`, no
    /// `SHF_COMPRESSED`.
    pub gnu: bool,
}

/// `--warn-section-align` reports the extra bytes before the section,
/// excluding any preceding page or segment alignment.
pub(crate) fn alignment_warning(name: &[u8], delta: u64) -> String {
    format!(
        "start of section {} changed by {delta}",
        String::from_utf8_lossy(name)
    )
}

pub(crate) fn align_up(value: u64, align: u64) -> Result<u64> {
    let align = align.max(1);
    if !align.is_power_of_two() {
        return Err(Error::Internal(format!(
            "alignment {align:#x} is not a power of two"
        )));
    }
    value
        .checked_add(align.wrapping_sub(1))
        .map(|v| v & !align.wrapping_sub(1))
        .ok_or_else(|| Error::Limit("output larger than the address space".into()))
}

pub(crate) fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| Error::Limit("output larger than the address space".into()))
}

/// Whether `section` is the output's `.debug_str` (or `.zdebug_str`).
pub(crate) fn is_debug_str(section: &OutSection<'_>) -> bool {
    !section.is_alloc()
        && section.has_file_bytes()
        && (section.name == b".debug_str"
            || (section.name_prefix == b".z" && section.name == b"debug_str"))
}

/// Puts the strings `--debug-names` adds at the end of `.debug_str`, if
/// there is one, before its compressed size is set.
pub(crate) fn add_debug_strings<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    out_sections: &mut [OutSection<'_>],
) {
    let strings = &input.merged.debug_strings;
    if strings.is_empty() || input.trailers.debug_names == 0 {
        return;
    }
    if let Some(section) = out_sections.iter_mut().find(|s| is_debug_str(s)) {
        section.data.push((section.size, strings.clone()));
        section.size = section
            .size
            .saturating_add(u64::try_from(strings.len()).unwrap_or(u64::MAX));
    }
}

/// Sort key of an input member within its output section.
/// Members whose sizes one parallel task looks up, in [`layout_once`].
const MIN_SIZES_PER_TASK: usize = 4096;

#[derive(Clone, Copy, Debug)]
struct Key {
    sub: u16,
    priority: u32,
    id: SectionId,
    member: Member,
}

fn synthetic_goes_last(kind: Synthetic) -> bool {
    matches!(
        kind,
        Synthetic::Common | Synthetic::TlsCommon | Synthetic::Comment | Synthetic::EhFrameEnd
    )
}

/// `--check-sections`: what GNU ld says of allocated output sections that
/// overlap: load addresses always, run-time addresses unless two sections
/// start at the same one, which is what overlays do. To be asked before
/// the segments are made, which moves load addresses out of each other's
/// way.
pub(crate) fn overlaps(sections: &[OutSection<'_>]) -> Vec<String> {
    let sections: Vec<&OutSection<'_>> = sections
        .iter()
        .filter(|s| {
            s.flags & SHF_ALLOC != 0
                && s.size > 0
                && (s.flags & SHF_TLS == 0 || s.sh_type != SHT_NOBITS)
        })
        .collect();
    let mut messages = Vec::new();
    // Indices into `sections` of those reported already.
    let mut reported: Vec<usize> = Vec::new();
    let mut check = |what: &str, mut list: Vec<(u64, usize)>| {
        list.sort_unstable();
        for pair in list.windows(2) {
            let &[(before, a), (start, b)] = pair else {
                continue;
            };
            let (Some(&a), Some(&section)) = (sections.get(a), sections.get(b)) else {
                continue;
            };
            let end = |start: u64, s: &OutSection<'_>| start.wrapping_add(s.size).wrapping_sub(1);
            let last = end(before, a);
            if start > last && last >= before || reported.contains(&b) {
                continue;
            }
            let name = |s: &OutSection<'_>| {
                String::from_utf8_lossy(&[s.name_prefix, s.name].concat()).into_owned()
            };
            messages.push(format!(
                "section {} {what} [{start:016x},{:016x}] overlaps section {} {what} \
                 [{before:016x},{last:016x}]",
                name(section),
                end(start, section),
                name(a),
            ));
            reported.push(b);
        }
    };
    let indexed = || sections.iter().enumerate();
    let loaded = indexed().filter(|(_, s)| s.sh_type != SHT_NOBITS);
    check("LMA", loaded.map(|(index, s)| (s.lma, index)).collect());
    let mut starts: Vec<u64> = sections.iter().map(|s| s.addr).collect();
    starts.sort_unstable();
    if starts.windows(2).all(|pair| pair[0] != pair[1]) {
        check("VMA", indexed().map(|(index, s)| (s.addr, index)).collect());
    }
    messages
}

/// Apply sizes from already relocated debug sections in either layout.
pub(crate) fn adjust_debug_sizes(
    out_sections: &mut [OutSection<'_>],
    compressed: &[CompressedOutput],
    resized: &[(u32, u64)],
) {
    for &(output, size) in resized {
        if let Some(section) = out_sections.iter_mut().find(|s| s.output == output) {
            section.size = size;
        }
    }
    // Compressed debug sections: their input sections keep their offsets in
    // the uncompressed data, only the section shrinks.
    for compressed in compressed {
        let Some(section) = out_sections
            .iter_mut()
            .find(|s| s.output == compressed.output)
        else {
            continue;
        };
        section.size = compressed.size;
        if compressed.gnu {
            section.name_prefix = b".z";
            section.name = section.name.get(1..).unwrap_or(section.name);
            section.align = 1;
        } else {
            section.flags |= crate::elf::read::consts::SHF_COMPRESSED;
            section.align = 8;
        }
    }
}

/// Runs layout.
///
/// # Errors
///
/// Returns [`Error::Limit`] when the image does not fit the address space.
pub fn layout<'a, F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, 'a, F>,
) -> Result<Layout<'a>> {
    layout_resized(input, &[])
}

/// A further layout after reducing uncompressed non-allocated sections.
/// Only the output sizes change. Every relocation has already been applied.
pub(crate) fn layout_resized<'a, F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, 'a, F>,
    resized: &[(u32, u64)],
) -> Result<Layout<'a>> {
    let mut layout = layout_virtual(input, resized)?;
    if let Some(base) = input.options.physical_image_base {
        let page = input
            .options
            .max_page_size
            .filter(|p| p.is_power_of_two())
            .unwrap_or_else(|| input.synth.arch.default_max_page());
        crate::elf::script_layout::order::physical_addresses(&mut layout.segments, base, page);
        // The raw output formats go by the sections' load addresses.
        for section in &mut layout.sections {
            if section.flags & SHF_ALLOC != 0 {
                section.lma =
                    crate::elf::script_layout::order::physical(&layout.segments, section.addr);
            }
        }
    }
    Ok(layout)
}

/// [`layout`] without `--physical-image-base`.
fn layout_virtual<'a, F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, 'a, F>,
    resized: &[(u32, u64)],
) -> Result<Layout<'a>> {
    input.synth.arch.check_options(input.options)?;
    if input.relax.is_none() && input.synth.arch.relaxes() {
        return super::arch::shrink::layout(input, &|input| layout_resized(input, resized));
    }
    // PowerPC64 ELFv1: `.opd` loses the descriptors of dead functions.
    if input.relax.is_none() && input.synth.arch == Arch::Ppc64Be && input.options.opd_optimize {
        let expand = input.options.non_overlapping_opd;
        let edits = super::arch::ppc64_elfv1::opd_edits(&input.refs, expand);
        if !edits.is_empty() {
            let mut edited = layout_resized(
                &LayoutInput {
                    relax: Some(&edits),
                    ..*input
                },
                resized,
            )?;
            edited.relax = edits;
            return Ok(edited);
        }
    }
    if let (Some(script), Some(placed)) = (input.rules.script, input.placement.script.as_deref()) {
        return crate::elf::script_layout::engine::layout_resized(input, script, placed, resized);
    }
    if !input.synth.arch.needs_thunks() {
        return layout_once(input, resized, &Thunks::default());
    }
    // Reserving thunk space moves everything after it, which can put more
    // branches out of range: repeat until the set of thunks stops changing.
    let mut thunks = Thunks::default();
    for _ in 0..thunk::MAX_ROUNDS {
        let layout = layout_once(input, resized, &thunks)?;
        let next = thunk::plan(input, &layout);
        if next == thunks {
            return Ok(layout);
        }
        thunks = next;
    }
    Err(Error::Internal(
        "range-extension thunks did not converge".into(),
    ))
}

/// One round of layout, reserving space for `thunks`.
fn layout_once<'a, F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, 'a, F>,
    resized: &[(u32, u64)],
    thunks: &Thunks,
) -> Result<Layout<'a>> {
    let kind = input.kind();
    let placement = input.placement;
    let sections = input.sections;
    let files = input.files;
    let output_count = placement.outputs.len();

    // 1. Members, grouped by output section in section ID order: found per
    // file in parallel, then gathered in file order.
    let per_file: Vec<Vec<(u32, Key)>> = files
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| {
            let mut found = Vec::new();
            let Some(object) = &file.object else {
                return found;
            };
            for (index, section) in object.sections.iter().enumerate() {
                let Some(id) = sections.id(file_index, u32::try_from(index).unwrap_or(NONE)) else {
                    continue;
                };
                if !sections.is_live(id) {
                    continue;
                }
                let Some(output) = placement.output_of(id) else {
                    continue;
                };
                let member = if section.kind == SectionKind::Merge {
                    match input.merged.group_of(id) {
                        Some(group)
                            if input.merged.group_first.get(group as usize) == Some(&id) =>
                        {
                            Member::Merge(group)
                        }
                        Some(_) => continue,
                        None => Member::Input(id),
                    }
                } else {
                    Member::Input(id)
                };
                let sub = placement.sub.get(id.index()).copied().unwrap_or(0);
                let sort = placement
                    .outputs
                    .get(output as usize)
                    .and_then(|o| input.rules.outputs.get(usize::from(o.rule)))
                    .and_then(|r| r.inputs.get(usize::from(sub)))
                    .map_or(SortMode::None, |i| i.sort);
                let priority = match sort {
                    SortMode::InitPriority => priority(section.name),
                    _ => 0,
                };
                found.push((
                    output,
                    Key {
                        sub,
                        priority,
                        id,
                        member,
                    },
                ));
            }
            found
        })
        .collect();
    let mut counts = vec![0usize; output_count];
    for &(output, _) in per_file.iter().flatten() {
        if let Some(count) = counts.get_mut(output as usize) {
            *count = count.saturating_add(1);
        }
    }
    let mut members: Vec<Vec<Key>> = counts.iter().map(|&n| Vec::with_capacity(n)).collect();
    for (output, key) in per_file.into_iter().flatten() {
        if let Some(list) = members.get_mut(output as usize) {
            list.push(key);
        }
    }

    // Order outputs.
    let mut order: Vec<usize> = (0..output_count).collect();
    order.sort_by_key(|&i| placement.outputs.get(i).map(|o| o.rank));

    let padding = super::ordering::padding(
        input.options,
        input.synth.arch,
        placement,
        order.iter().filter_map(|&index| {
            let list = members.get(index)?;
            // Empty assembler stubs must not create output sections just
            // to carry padding.
            list.iter()
                .any(|k| member_size(input, k.member).is_ok_and(|(size, _)| size != 0))
                .then_some((index, list.len(), None))
        }),
    );

    // 2. Sort and size each output section, in parallel.
    let name_of = |id: SectionId| -> &[u8] {
        sections
            .locate(id)
            .and_then(|(file, index)| {
                files
                    .get(file)?
                    .object
                    .as_ref()?
                    .section(index)
                    .map(|s| s.name)
            })
            .unwrap_or_default()
    };
    // Thunk pools: one at the end of every output section, plus one every
    // `spacing` bytes of content in a section too large for a branch to
    // reach the end ([`thunk::Pool`]).
    let pooled = input.synth.arch.needs_thunks();
    let spacing = thunk::spacing(input.synth.arch, input.synth.arm.as_deref(), input.options);
    let sized: Vec<Result<Sized<'_>>> = members
        .into_par_iter()
        .enumerate()
        .map(|(output_index, mut keys)| {
            let output = placement.outputs.get(output_index);
            let rule = output.and_then(|o| input.rules.outputs.get(usize::from(o.rule)));
            let by_name = rule.is_some_and(|r| r.inputs.iter().any(|i| i.sort == SortMode::Name));
            // The order is (sub, name for subs sorted by name, priority, id).
            // Sorting by (sub, priority, id) first, then each name-sorted
            // sub's run on its own, gives the same order, and the keys
            // usually come sorted by that tuple already: checking is much
            // cheaper than the general comparison. IDs are unique, so
            // unstable sorts give the same order as stable ones.
            if !keys.is_sorted_by_key(|k| (k.sub, k.priority, k.id)) {
                // Keys arrive by section ID, with few distinct subs: a stable
                // bucketing by sub, then sorting each run by (priority, id)
                // where it is not already, is linear in the common case.
                let subs = keys.iter().map(|k| usize::from(k.sub)).max().unwrap_or(0);
                let mut buckets: Vec<Vec<Key>> = vec![Vec::new(); subs.saturating_add(1)];
                for key in keys.drain(..) {
                    if let Some(bucket) = buckets.get_mut(usize::from(key.sub)) {
                        bucket.push(key);
                    }
                }
                for mut bucket in buckets {
                    if !bucket.is_sorted_by_key(|k| (k.priority, k.id)) {
                        bucket.sort_unstable_by_key(|k| (k.priority, k.id));
                    }
                    keys.append(&mut bucket);
                }
            }
            let shuffled = input.order.filter(|o| o.shuffled());
            if let Some(order) = shuffled {
                // Preserve placement groups, constructor priorities and
                // explicit name ordering. Only their ties use the new rank.
                for run in keys.chunk_by_mut(|a, b| a.sub == b.sub && a.priority == b.priority) {
                    run.sort_unstable_by_key(|k| order.rank(k.id));
                }
            }
            if by_name {
                let named = |sub: u16| {
                    rule.and_then(|r| r.inputs.get(usize::from(sub)))
                        .is_some_and(|i| i.sort == SortMode::Name)
                };
                for run in keys.chunk_by_mut(|a, b| a.sub == b.sub) {
                    if run.first().is_some_and(|k| named(k.sub)) {
                        run.sort_unstable_by(|a, b| {
                            name_of(a.id)
                                .cmp(name_of(b.id))
                                .then(a.priority.cmp(&b.priority))
                                .then_with(|| match shuffled {
                                    Some(order) => order.rank(a.id).cmp(&order.rank(b.id)),
                                    None => a.id.cmp(&b.id),
                                })
                        });
                    }
                }
            }
            if let Some(order) = input.order.filter(|o| !o.is_empty())
                && let Some(output) = output.filter(|o| super::ordering::reorders(o.name))
            {
                let spacing = if output.flags & SHF_EXECINSTR != 0 {
                    super::ordering::thunk_spacing(input.synth.arch)
                } else {
                    0
                };
                let id = |k: &Key| match k.member {
                    Member::Input(id) => Some(id),
                    _ => None,
                };
                let size = |k: &Key| member_size(input, k.member).map_or(0, |(size, _)| size);
                // Sections sorted by init priority keep that order first.
                if rule.is_some_and(|r| r.inputs.iter().any(|i| i.sort == SortMode::InitPriority)) {
                    for run in keys.chunk_by_mut(|a, b| a.sub == b.sub && a.priority == b.priority)
                    {
                        order.arrange(run, id, spacing, size);
                    }
                } else {
                    order.arrange(&mut keys, id, spacing, size);
                }
            }
            let synthetic = output.map_or(Synthetic::None, |o| o.synthetic);
            let mut list: Vec<Member> = Vec::with_capacity(keys.len().saturating_add(2));
            // With `-z now` there is no lazy binding, and GNU ld puts
            // `.got.plt` at the start of `.got`, inside the RELRO region.
            // A static Arm link also has one GOT, with the IFUNC slots
            // following its three reserved words. Lazy dynamic slots must
            // remain writable after the loader has protected the GOT.
            let single_got =
                input.options.bind_now || (input.synth.arch.is_arm() && !input.synth.dynamic());
            match synthetic {
                Synthetic::GotPlt if single_got => {}
                Synthetic::Got if single_got => {
                    list.push(Member::Synthetic(Synthetic::GotPlt));
                    list.push(Member::Synthetic(Synthetic::Got));
                }
                Synthetic::None => {}
                kind if !synthetic_goes_last(kind) => list.push(Member::Synthetic(kind)),
                _ => {}
            }
            list.extend(keys.iter().map(|k| k.member));
            if synthetic_goes_last(synthetic)
                && (synthetic != Synthetic::Comment || input.options.linker_version != Some(false))
            {
                list.push(Member::Synthetic(synthetic));
            }
            if synthetic == Synthetic::Got && !input.synth.toc.is_empty() {
                list = input.synth.toc.place(
                    list,
                    |member| match member {
                        Member::Input(id) => Some(*id),
                        _ => None,
                    },
                    |_, group, _| Member::TocGot(group),
                );
            }
            if synthetic == Synthetic::DynBss {
                list.push(Member::Synthetic(Synthetic::Common));
            }
            let mut offset = 0u64;
            let mut align = 1u64;
            let mut placed = Vec::with_capacity(list.len());
            // Sizes in parallel (they read section headers all over the
            // inputs); offsets in order.
            // (An error is looked up again, so that the sizes stay small.)
            let sizes: Vec<Option<(u64, u64)>> = list
                .par_iter()
                .with_min_len(MIN_SIZES_PER_TASK)
                .map(|&member| member_size(input, member).ok())
                .collect();
            let output_id = u32::try_from(output_index).unwrap_or(NONE);
            // `(index, content offset, offset)` of each thunk pool; the
            // content offset ignores what the pools themselves take, so it
            // is the same in every round ([`thunk::Pool`]).
            let mut pools: Vec<(u32, u64, u64)> = Vec::new();
            let mut taken = 0u64;
            let mut pool_spacing = if pooled {
                spacing
            } else {
                thunk::Spacing::new(0)
            };
            let padding = padding.get(output_index);
            for (i, (member, size)) in list.into_iter().zip(sizes).enumerate() {
                let (size, member_align) = match size {
                    Some(size) => size,
                    None => member_size(input, member)?,
                };
                if size == 0 && matches!(member, Member::Synthetic(_)) {
                    continue;
                }
                if let Some(padding) = padding {
                    offset = add(offset, padding.before(i, member_align.max(1)))?;
                }
                // A pool before the member that would put more than
                // `spacing` bytes of content after the last one, and
                // before one too long to reach across.
                if pool_spacing.pool_before(offset.saturating_sub(taken), size) {
                    let index = u32::try_from(pools.len()).unwrap_or(u32::MAX);
                    let bytes = thunks.size_of(output_id, index);
                    let start = if bytes == 0 {
                        offset
                    } else {
                        align = align.max(4);
                        align_up(offset, 4)?
                    };
                    pools.push((index, offset.saturating_sub(taken), start));
                    let end = add(start, bytes)?;
                    taken = add(taken, end.saturating_sub(offset))?;
                    offset = end;
                }
                let member_align = member_align.max(1);
                offset = align_up(offset, member_align)?;
                align = align.max(member_align);
                placed.push(Placed {
                    member,
                    offset,
                    size,
                });
                offset = add(offset, size)?;
            }
            if pooled {
                // The pool at the end of the section, the only one until a
                // section grows past `spacing`.
                let index = u32::try_from(pools.len()).unwrap_or(u32::MAX);
                let bytes = thunks.size_of(output_id, index);
                let start = if bytes == 0 {
                    offset
                } else {
                    align = align.max(4);
                    align_up(offset, 4)?
                };
                pools.push((index, offset.saturating_sub(taken), start));
                offset = add(start, bytes)?;
            }
            Ok((placed, offset, align, pools))
        })
        .collect();

    let mut out_sections: Vec<OutSection<'a>> = Vec::new();
    let mut index_of_output = vec![NONE; output_count];
    let mut dropped: Vec<(usize, Vec<Placed>)> = Vec::new();
    // The alignment of each dropped output, by output index: its symbols
    // get the address the section would have had, aligned (GNU ld).
    let mut dropped_align = vec![1u64; output_count];
    let sized = sized.into_iter().collect::<Result<Vec<_>>>()?;
    let mut pools_of: Vec<Vec<(u32, u64, u64)>> = Vec::with_capacity(sized.len());
    let mut sized: Vec<Option<(Vec<Placed>, u64, u64)>> = sized
        .into_iter()
        .map(|(placed, size, align, pools)| {
            pools_of.push(pools);
            Some((placed, size, align))
        })
        .collect();
    for &output_index in &order {
        let (Some(output), Some(slot)) = (
            placement.outputs.get(output_index),
            sized.get_mut(output_index),
        ) else {
            continue;
        };
        let Some((placed, size, align)) = slot.take() else {
            continue;
        };
        if placed.is_empty() {
            continue;
        }
        // GNU ld keeps empty output sections with input sections when
        // relocations are emitted: they may name the section's symbol.
        let keep_empty = input.options.emit_relocs
            && placed.iter().any(|p| matches!(p.member, Member::Input(_)));
        if size == 0 && !keep_empty {
            // Dropped, but symbols in its (empty) input sections still need
            // an address: the location counter where it would have been.
            if let Some(slot) = dropped_align.get_mut(output_index) {
                *slot = align.max(1);
            }
            dropped.push((output_index, placed));
            continue;
        }
        let mut name = output.name;
        let mut flags = output.flags;
        let mut sh_type = output.sh_type;
        // Zero flags alone don't make an output synthetic: non-allocated
        // input sections such as `.note.stapsdt` (SHT_NOTE) have no flags and
        // must keep their input type.
        if placed
            .iter()
            .all(|p| matches!(p.member, Member::Synthetic(_)))
        {
            // Purely synthetic: take flags from the kind.
            (flags, sh_type) = synthetic_flags(output.synthetic, input.options.read_only_dynamic);
            // The Arm and LoongArch default scripts put static IFUNC
            // stubs and their startup relocations in separate sections.
            // The relocations have no dynamic symbols or sh_info target.
            let arch = input.synth.arch;
            if !input.synth.dynamic() && (arch.is_arm() || arch == Arch::LoongArch64) {
                match output.synthetic {
                    Synthetic::Plt => name = b".iplt",
                    Synthetic::RelaPlt => {
                        name = if arch.uses_rel() {
                            b".rel.dyn"
                        } else {
                            b".rela.dyn"
                        };
                        flags = SHF_ALLOC;
                    }
                    _ => {}
                }
            }
        } else if output.synthetic != Synthetic::None
            && placed
                .iter()
                .any(|p| matches!(p.member, Member::Synthetic(_)))
        {
            let (extra, synth_type) =
                synthetic_flags(output.synthetic, input.options.read_only_dynamic);
            flags |= extra;
            if synth_type != SHT_NOBITS && sh_type == SHT_NOBITS {
                sh_type = synth_type;
            }
        }
        let entsize = entsize_of(input, output_index, &placed);
        if let Some(slot) = index_of_output.get_mut(output_index) {
            *slot = u32::try_from(out_sections.len()).unwrap_or(NONE);
        }
        out_sections.push(OutSection {
            name,
            output: u32::try_from(output_index).unwrap_or(NONE),
            trailer: Trailer::None,
            sh_type,
            flags,
            addr: 0,
            offset: 0,
            size,
            align,
            entsize,
            link: 0,
            info: 0,
            members: placed,
            name_offset: 0,
            name_prefix: b"",
            lma: 0,
            fills: Vec::new(),
            data: Vec::new(),
        });
    }

    add_debug_strings(input, &mut out_sections);

    adjust_debug_sizes(&mut out_sections, input.compressed, resized);

    let (section_symbols, shstrtab) = add_trailers(input, &mut out_sections)?;

    // Arm and AArch64 mark the code qld generates itself with mapping
    // symbols, which are locals of `.symtab` and share one block of
    // `.strtab`. Only how many there are matters here; their addresses
    // come with step 4.
    let mapping_count = arm_mapping_symbols(input, thunks, &out_sections, false).len();
    if mapping_count != 0 {
        let names = mapping_names(input, thunks).len();
        reserve_mapping_symbols(&mut out_sections, kind, mapping_count, names);
    }

    // 3. Segment plan (before addresses: the header size depends on it).
    let mode = input.mode;
    // Execute-only code shares its segment with nothing, whatever
    // `-z noseparate-code` says (as in lld).
    let execute_only = input.options.execute_only;
    let separate = input.options.separate_code.unwrap_or({
        if input.synth.arch.separate_code_by_default() {
            SeparateCode::Code
        } else {
            SeparateCode::None
        }
    });
    let separate = if execute_only && separate == SeparateCode::None {
        SeparateCode::Code
    } else {
        separate
    };
    let perm = |section: &OutSection<'_>| -> u32 {
        let mut flags = PF_R;
        if section.flags & SHF_EXECINSTR != 0 {
            flags |= PF_X;
        }
        if section.flags & SHF_WRITE != 0 {
            flags |= PF_W;
        }
        if separate == SeparateCode::None && flags == PF_R {
            flags |= PF_X;
        }
        if execute_only && flags & PF_X != 0 {
            flags &= !PF_R;
        }
        flags
    };
    let rule_relro = |section: &OutSection<'_>| -> bool {
        input.options.relro
            && section.flags & SHF_WRITE != 0
            && placement
                .outputs
                .get(section.output as usize)
                .and_then(|o| input.rules.outputs.get(usize::from(o.rule)))
                .is_some_and(|rule| rule.relro)
    };
    let alloc: Vec<usize> = out_sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.is_alloc())
        .map(|(i, _)| i)
        .collect();
    // The RELRO sections, by index: those of RELRO rules, and every
    // writable section from the start of the first writable segment to the
    // last of them (GNU ld's region from DATA_SEGMENT_ALIGN to
    // DATA_SEGMENT_RELRO_END, which holds orphans placed there too, such
    // as thread-local ones).
    let mut relro_flags: Vec<bool> = out_sections.iter().map(rule_relro).collect();
    let writable: Vec<usize> = alloc
        .iter()
        .copied()
        .skip_while(|&i| out_sections.get(i).is_none_or(|s| perm(s) & PF_W == 0))
        .take_while(|&i| out_sections.get(i).is_some_and(|s| perm(s) & PF_W != 0))
        .collect();
    if let Some(last) = writable
        .iter()
        .rposition(|&i| relro_flags.get(i).copied().unwrap_or(false))
    {
        for &i in writable.get(..=last).unwrap_or_default() {
            if let Some(flag) = relro_flags.get_mut(i) {
                *flag = true;
            }
        }
    }
    let is_relro = |i: usize| relro_flags.get(i).copied().unwrap_or(false);
    let mut load_count = 1usize;
    let mut previous = if separate == SeparateCode::None {
        PF_R | PF_X
    } else {
        PF_R
    };
    for &i in &alloc {
        if let Some(section) = out_sections.get(i) {
            let p = perm(section);
            if p != previous {
                load_count = load_count.saturating_add(1);
                previous = p;
            }
        }
    }
    let mut note_groups = 0usize;
    let mut last_note_align: Option<u64> = None;
    let mut has_tls = false;
    let mut has_relro = false;
    for &i in &alloc {
        let Some(section) = out_sections.get(i) else {
            continue;
        };
        if section.sh_type == SHT_NOTE {
            if last_note_align != Some(section.align) {
                note_groups = note_groups.saturating_add(1);
            }
            last_note_align = Some(section.align);
        } else {
            last_note_align = None;
        }
        has_tls |= section.flags & SHF_TLS != 0;
        has_relro |= is_relro(i);
    }
    if has_tls {
        // An empty TLS section counts with its alignment, and when it is
        // the first one it takes the alignment of them all with it, as in
        // GNU ld (`_bfd_elf_tls_setup` runs before empty sections go).
        let is_tls = |output: usize| {
            placement
                .outputs
                .get(output)
                .is_some_and(|o| o.flags & SHF_TLS != 0)
        };
        let dropped_tls = dropped
            .iter()
            .filter(|(output, _)| is_tls(*output))
            .filter_map(|(output, _)| dropped_align.get(*output).copied())
            .max()
            .unwrap_or(1);
        let first = order.iter().copied().find(|&output| {
            is_tls(output)
                && (index_of_output.get(output).is_some_and(|&i| i != NONE)
                    || dropped.iter().any(|(o, _)| *o == output))
        });
        match first.filter(|output| index_of_output.get(*output) == Some(&NONE)) {
            Some(output) => {
                let kept = out_sections
                    .iter()
                    .filter(|s| s.flags & SHF_TLS != 0)
                    .map(|s| s.align)
                    .max()
                    .unwrap_or(1);
                if let Some(slot) = dropped_align.get_mut(output) {
                    *slot = kept.max(dropped_tls);
                }
            }
            None => align_tls_start(&mut out_sections, &alloc, dropped_tls),
        }
    }
    let has_synthetic = |kind: Synthetic| {
        out_sections.iter().any(|s| {
            s.members
                .iter()
                .any(|p| p.member == Member::Synthetic(kind))
        })
    };
    let has_interp = has_synthetic(Synthetic::Interp);
    let has_dynamic = has_synthetic(Synthetic::Dynamic);
    let has_property = input.synth.property_note.is_some();
    let has_eh_hdr = input.synth.eh_frame_hdr && input.synth.fde_count > 0;
    let gnu_stack = input.options.gnu_stack;
    // RISC-V: `PT_RISCV_ATTRIBUTES` covers `.riscv.attributes`; Arm:
    // `PT_ARM_EXIDX` covers `.ARM.exidx`.
    let has_attributes = input.synth.arch.is_riscv()
        && out_sections
            .iter()
            .any(|s| s.sh_type == SHT_RISCV_ATTRIBUTES);
    // s390x `--s390-pgste`: an empty `PT_S390_PGSTE` segment.
    let has_pgste = input.synth.arch == Arch::S390x && input.options.s390_pgste;
    let has_exidx = input.synth.arch.is_arm()
        && out_sections
            .iter()
            .any(|s| s.sh_type == super::arch::arm::SHT_ARM_EXIDX);
    let phnum = load_count
        .saturating_add(usize::from(has_interp).saturating_mul(2))
        .saturating_add(usize::from(has_dynamic))
        .saturating_add(note_groups)
        .saturating_add(usize::from(has_tls))
        .saturating_add(usize::from(has_property))
        .saturating_add(usize::from(has_eh_hdr))
        .saturating_add(usize::from(gnu_stack))
        .saturating_add(usize::from(input.options.wxneeded))
        .saturating_add(usize::from(has_relro))
        .saturating_add(usize::from(has_attributes))
        .saturating_add(usize::from(has_pgste))
        .saturating_add(usize::from(has_exidx));
    let used_headers = phnum;
    let phnum = program_header_count(input.options, used_headers)?;
    let phnum_u64 = u64::try_from(phnum).unwrap_or(u64::MAX);

    // 4. Addresses. Each new PT_LOAD starts on a page boundary; a writable
    // one starts at the next page plus the current page offset (GNU ld's
    // DATA_SEGMENT_ALIGN) or on the boundary itself when that saves a page
    // (`data_segment_start`), or, when RELRO sections lead it, where they
    // end on a page boundary (`relro_start`). File offsets are congruent
    // to addresses modulo the page size.
    let page = input
        .options
        .max_page_size
        .filter(|p| p.is_power_of_two())
        .unwrap_or_else(|| input.synth.arch.default_max_page());
    let default_base = if mode.pic {
        0
    } else {
        input.synth.arch.default_base()
    };
    let base = input
        .options
        .text_segment
        .or(input.options.image_base)
        .unwrap_or(default_base);
    let base = align_up(base, 1)?;
    let headers = add(kind.ehdr_size(), kind.phdr_size().saturating_mul(phnum_u64))?;
    let mut dot = add(base, headers)?;
    let mut file_end = headers;
    // Address minus file offset in the current segment.
    let mut delta = base;
    let mut previous = if separate == SeparateCode::None {
        PF_R | PF_X
    } else {
        PF_R
    };
    let mut loads: Vec<Segment> = vec![Segment {
        p_type: PT_LOAD,
        flags: previous,
        offset: 0,
        vaddr: base,
        paddr: None,
        filesz: headers,
        memsz: headers,
        align: page,
    }];
    // Per load segment: whether all its sections are without contents.
    let mut nobits_only = vec![false];
    // No section of the last segment placed yet.
    let mut fresh_segment = false;
    // The file position after the last section of the current segment.
    let mut file_position: Option<u64> = None;
    let mut tls: Option<Tls> = None;
    let mut relro: Option<(u64, u64)> = None;
    let mut relro_end: Option<u64> = None;
    let mut etext = dot;
    let mut edata = dot;
    let mut bss_start: Option<u64> = None;
    let mut output_places = vec![(0u64, 0u64, NONE); output_count];
    // GNU ld's `-z common-page-size`, which decides whether starting the
    // data segment on a page boundary saves a page.
    let common_page = input
        .options
        .common_page_size
        .filter(|p| p.is_power_of_two())
        .unwrap_or_else(|| input.synth.arch.default_common_page())
        .min(page);
    // Whether the first writable segment (GNU ld's DATA_SEGMENT_ALIGN) has
    // started.
    let mut data_segment_seen = false;
    let mut warnings = Vec::new();
    let mut out_iter = order.iter().peekable();
    let mut place_empty_until = |rank_output: u32, dot: u64, places: &mut Vec<(u64, u64, u32)>| {
        // Give dropped outputs ranked before `rank_output` the current
        // dot, aligned as the section would have been; dot does not move.
        while let Some(&&next) = out_iter.peek() {
            if u32::try_from(next).ok() == Some(rank_output) {
                out_iter.next();
                break;
            }
            if let Some(slot) = places.get_mut(next)
                && slot.2 == NONE
            {
                let align = dropped_align.get(next).copied().unwrap_or(1);
                let address = align_up(dot, align).unwrap_or(dot);
                *slot = (address, address, NONE);
            }
            out_iter.next();
        }
    };
    for (position, &i) in alloc.iter().enumerate() {
        let p = out_sections.get(i).map_or(PF_R, perm);
        let starts_relro = is_relro(i);
        if p != previous {
            let mut vaddr = align_up(dot, page)?;
            if p & PF_W != 0 {
                if starts_relro {
                    let (start, end) = relro_start(
                        &out_sections,
                        alloc.get(position..).unwrap_or_default(),
                        dot,
                        page,
                        &is_relro,
                    )?;
                    vaddr = start;
                    relro_end = Some(end);
                } else if previous & PF_X != 0 && separate != SeparateCode::None {
                    // With separate code, GNU ld's script aligns the
                    // location counter to a page after the code, so the
                    // data segment starts on the boundary itself.
                } else if !data_segment_seen {
                    vaddr = data_segment_start(
                        &out_sections,
                        alloc.get(position..).unwrap_or_default(),
                        &perm,
                        dot,
                        page,
                        common_page,
                        kind.word_size(),
                    )?;
                } else {
                    vaddr = add(vaddr, dot & page.wrapping_sub(1))?;
                }
                data_segment_seen = true;
            }
            // The smallest offset at or after the file end that is
            // congruent to the address.
            let mask = page.wrapping_sub(1);
            let gap = (vaddr & mask).wrapping_sub(file_end & mask) & mask;
            let offset = add(file_end, gap)?;
            dot = vaddr;
            delta = vaddr.wrapping_sub(offset);
            previous = p;
            file_position = None;
            nobits_only.push(true);
            fresh_segment = true;
            loads.push(Segment {
                p_type: PT_LOAD,
                flags: p,
                offset,
                vaddr,
                paddr: None,
                filesz: 0,
                memsz: 0,
                align: page,
            });
        }
        let Some(section) = out_sections.get_mut(i) else {
            continue;
        };
        if !starts_relro && let Some(end) = relro_end.take() {
            // The RELRO region ends on its page boundary.
            dot = dot.max(end);
            edata = edata.max(end);
            if let Some(region) = &mut relro {
                region.1 = end;
            }
        }
        place_empty_until(section.output, dot, &mut output_places);
        let address = align_up(dot, section.align)?;
        if input.options.warn_section_align && address > dot && section.size != 0 {
            warnings.push(crate::diag::Diagnostic::warning(alignment_warning(
                section.name,
                address.saturating_sub(dot),
            )));
        }
        section.addr = address;
        section.offset = address.wrapping_sub(delta);
        if fresh_segment {
            // A segment starts at its first section, aligned.
            fresh_segment = false;
            if let Some(segment) = loads.last_mut() {
                segment.offset = section.offset;
                segment.vaddr = address;
            }
        }
        let end = add(address, section.size)?;
        let tbss = section.flags & SHF_TLS != 0 && section.sh_type == SHT_NOBITS;
        // A section without file contents that is not the first of its
        // segment has the file position as its offset, which its
        // alignment does not move (BFD; `.tbss` is placed as if it had
        // contents).
        if section.sh_type == SHT_NOBITS
            && !tbss
            && let Some(position) = file_position
        {
            section.offset = position;
        } else if section.has_file_bytes() {
            file_position = Some(add(section.offset, section.size)?);
        } else {
            file_position.get_or_insert(section.offset);
        }
        if section.flags & SHF_TLS != 0 {
            let t = tls.get_or_insert(Tls {
                start: address,
                memsz: 0,
                align: 1,
            });
            t.memsz = end.saturating_sub(t.start);
            t.align = t.align.max(section.align);
        }
        if starts_relro && p & PF_W != 0 {
            let region = relro.get_or_insert((address, address));
            region.1 = if tbss { region.1.max(address) } else { end };
        }
        if section.sh_type != SHT_NOBITS
            && let Some(last) = nobits_only.last_mut()
        {
            *last = false;
        }
        if let Some(segment) = loads.last_mut() {
            if section.has_file_bytes() {
                segment.filesz = end.saturating_sub(segment.vaddr);
                file_end = file_end.max(section.offset.saturating_add(section.size));
            }
            if !tbss {
                segment.memsz = end.saturating_sub(segment.vaddr);
            }
        }
        if p & PF_X != 0 {
            etext = end;
        }
        if section.sh_type == SHT_NOBITS && !tbss && section.flags & SHF_WRITE != 0 {
            if bss_start.is_none() {
                // GNU ld's `_edata = .` precedes `.bss`: where the
                // initialized data would end, even with none.
                edata = edata.max(dot);
            }
            bss_start.get_or_insert(address);
        } else if section.flags & SHF_WRITE != 0 && !tbss {
            edata = end;
        }
        if let Some(slot) = output_places.get_mut(section.output as usize) {
            *slot = (address, end, u32::try_from(i).unwrap_or(NONE));
        }
        // `.tbss` takes no address space, but its alignment moves the
        // location counter, as in GNU ld.
        dot = if tbss { address } else { end };
    }
    if let Some(end) = relro_end.take() {
        // Nothing follows the RELRO region: the location counter is on its
        // page boundary all the same (`_edata`, `_end`).
        dot = dot.max(end);
        edata = edata.max(end);
        if let Some(region) = &mut relro {
            region.1 = end;
        }
    }
    if !data_segment_seen {
        // Nothing writable: GNU ld's DATA_SEGMENT_ALIGN moves the location
        // counter all the same (`_edata`, `__bss_start`, `_end`).
        dot = add(align_up(dot, page)?, dot & page.wrapping_sub(1))?;
        edata = edata.max(dot);
    }
    // A segment of sections without contents gets BFD's file offset
    // (`assign_file_positions_for_load_sections`): congruent to its address,
    // in the first page of the file.
    for (segment, _) in loads
        .iter_mut()
        .zip(&nobits_only)
        .filter(|(_, only)| **only)
    {
        let align = page.max(segment.align).max(1);
        segment.offset = segment
            .offset
            .saturating_add(align.wrapping_sub(1))
            .checked_rem(align)
            .unwrap_or(0)
            .saturating_add(1);
    }
    // Where every thunk pool ended up, so that planning can put the next
    // round's thunks in the pool nearest their callers.
    let (pools, placed_thunks) = if pooled {
        thunk::finish(thunks, &mut out_sections, &|output| {
            pools_of.get(output as usize).map(Vec::as_slice)
        })
    } else {
        (Vec::new(), Vec::new())
    };
    let (mapping_symbols, mapping_names) = if mapping_count == 0 {
        (Vec::new(), Vec::new())
    } else {
        (
            arm_mapping_symbols(input, thunks, &out_sections, true),
            mapping_names(input, thunks),
        )
    };
    let end = align_up(dot, kind.word_size())?;
    place_empty_until(NONE, dot, &mut output_places);

    // Non-allocated sections.
    let mut file_end = loads
        .iter()
        .map(|s| s.offset.saturating_add(s.filesz))
        .max()
        .unwrap_or(headers)
        .max(file_end);
    for (i, section) in out_sections.iter_mut().enumerate() {
        if section.is_alloc() {
            continue;
        }
        section.offset = align_up(file_end, section.align)?;
        file_end = add(section.offset, section.size)?;
        if let Some(slot) = output_places.get_mut(section.output as usize) {
            *slot = (0, 0, u32::try_from(i).unwrap_or(NONE));
        }
    }
    for section in &mut out_sections {
        section.lma = section.addr;
    }
    let shnum = u64::try_from(out_sections.len().saturating_add(1)).unwrap_or(u64::MAX);
    let shoff = align_up(file_end, kind.word_size())?;
    let file_size = add(shoff, shnum.saturating_mul(kind.shdr_size()))?;

    // Program headers, in GNU ld's order.
    let mut synthetic_places = Vec::new();
    for section in &out_sections {
        for placed in &section.members {
            if let Member::Synthetic(kind) = placed.member {
                synthetic_places.push((
                    kind,
                    section.addr.saturating_add(placed.offset),
                    section.offset.saturating_add(placed.offset),
                    placed.size,
                ));
            }
        }
    }
    let synthetic_segment = |kind: Synthetic, p_type: u32, flags: u32, align: u64| {
        synthetic_places
            .iter()
            .find(|(k, ..)| *k == kind)
            .map(|&(_, vaddr, offset, size)| Segment {
                p_type,
                flags,
                offset,
                vaddr,
                paddr: None,
                filesz: size,
                memsz: size,
                align,
            })
    };
    let mut segments: Vec<Segment> = Vec::with_capacity(phnum);
    if has_interp {
        let size = kind.phdr_size().saturating_mul(phnum_u64);
        segments.push(Segment {
            p_type: PT_PHDR,
            flags: PF_R,
            offset: kind.ehdr_size(),
            vaddr: base.saturating_add(kind.ehdr_size()),
            paddr: None,
            filesz: size,
            memsz: size,
            align: 8,
        });
        segments.extend(synthetic_segment(Synthetic::Interp, PT_INTERP, PF_R, 1));
    }
    segments.extend(loads);
    if has_dynamic {
        segments.extend(synthetic_segment(
            Synthetic::Dynamic,
            PT_DYNAMIC,
            if input.options.read_only_dynamic {
                PF_R
            } else {
                PF_R | PF_W
            },
            8,
        ));
    }
    let mut group: Option<Segment> = None;
    for &i in &alloc {
        let Some(section) = out_sections.get(i) else {
            continue;
        };
        if section.sh_type == SHT_NOTE {
            match &mut group {
                Some(g) if g.align == section.align => {
                    let end = section.addr.saturating_add(section.size);
                    g.filesz = end.saturating_sub(g.vaddr);
                    g.memsz = g.filesz;
                }
                _ => {
                    if let Some(done) = group.take() {
                        segments.push(done);
                    }
                    group = Some(Segment {
                        p_type: PT_NOTE,
                        flags: PF_R,
                        offset: section.offset,
                        vaddr: section.addr,
                        paddr: None,
                        filesz: section.size,
                        memsz: section.size,
                        align: section.align,
                    });
                }
            }
        } else if let Some(done) = group.take() {
            segments.push(done);
        }
    }
    if let Some(done) = group.take() {
        segments.push(done);
    }
    if let Some(t) = tls {
        let first = alloc
            .iter()
            .filter_map(|&i| out_sections.get(i))
            .find(|s| s.flags & SHF_TLS != 0);
        let filesz = alloc
            .iter()
            .filter_map(|&i| out_sections.get(i))
            .filter(|s| s.flags & SHF_TLS != 0 && s.sh_type != SHT_NOBITS)
            .map(|s| s.addr.saturating_add(s.size).saturating_sub(t.start))
            .max()
            .unwrap_or(0);
        segments.push(Segment {
            p_type: PT_TLS,
            flags: PF_R,
            offset: first.map_or(0, |s| s.offset),
            vaddr: t.start,
            paddr: None,
            filesz,
            memsz: t.memsz,
            align: t.align,
        });
    }
    if has_property {
        segments.extend(synthetic_segment(
            Synthetic::GnuProperty,
            PT_GNU_PROPERTY,
            PF_R,
            8,
        ));
    }
    if has_eh_hdr {
        segments.extend(synthetic_segment(
            Synthetic::EhFrameHdr,
            PT_GNU_EH_FRAME,
            PF_R,
            4,
        ));
    }
    if gnu_stack {
        let exec = match input.options.exec_stack {
            ExecStack::Executable => true,
            ExecStack::NonExecutable => false,
            ExecStack::FromInputs => input.exec_stack,
        };
        segments.push(Segment {
            p_type: PT_GNU_STACK,
            flags: PF_R | PF_W | if exec { PF_X } else { 0 },
            offset: 0,
            vaddr: 0,
            paddr: None,
            filesz: 0,
            memsz: input.options.stack_size.unwrap_or(0),
            align: 16,
        });
    }
    if input.options.wxneeded {
        segments.push(Segment {
            p_type: crate::elf::read::consts::PT_OPENBSD_WXNEEDED,
            flags: PF_X,
            ..Segment::default()
        });
    }
    if has_relro {
        let (start, stop) = relro.unwrap_or((0, 0));
        let load = segments.iter().find(|s| {
            s.p_type == PT_LOAD && s.vaddr <= start && start <= s.vaddr.saturating_add(s.memsz)
        });
        let offset = load.map_or(0, |s| start.wrapping_sub(s.vaddr).wrapping_add(s.offset));
        let memsz = stop.saturating_sub(start);
        // No more file bytes than its `PT_LOAD` has (BFD).
        let filesz = load.map_or(memsz, |s| {
            memsz.min(s.vaddr.saturating_add(s.filesz).saturating_sub(start))
        });
        segments.push(Segment {
            p_type: PT_GNU_RELRO,
            flags: PF_R,
            offset,
            vaddr: start,
            paddr: None,
            filesz,
            memsz,
            align: 1,
        });
    }
    if has_exidx
        && let Some(section) = out_sections
            .iter()
            .find(|s| s.sh_type == super::arch::arm::SHT_ARM_EXIDX)
    {
        segments.push(Segment {
            p_type: super::arch::arm::PT_ARM_EXIDX,
            flags: PF_R,
            offset: section.offset,
            vaddr: section.addr,
            paddr: None,
            filesz: section.size,
            memsz: section.size,
            align: 4,
        });
    }
    if has_attributes
        && let Some(section) = out_sections
            .iter()
            .find(|s| s.sh_type == SHT_RISCV_ATTRIBUTES)
    {
        segments.push(Segment {
            p_type: super::arch::riscv::PT_RISCV_ATTRIBUTES,
            flags: PF_R,
            offset: section.offset,
            vaddr: 0,
            paddr: None,
            filesz: section.size,
            memsz: section.size,
            align: 1,
        });
    }
    if has_pgste {
        segments.push(Segment {
            p_type: super::arch::s390x::PT_S390_PGSTE,
            flags: 0,
            offset: 0,
            vaddr: 0,
            paddr: None,
            filesz: 0,
            memsz: 0,
            align: 8,
        });
    }
    if segments.len() != used_headers {
        return Err(Error::Internal(format!(
            "program header count changed during layout ({used_headers} planned, {} made)",
            segments.len()
        )));
    }
    segments.resize(phnum, Segment::default());
    set_links(&mut out_sections, input.synth);

    // Per input section addresses.
    let mut section_addr = vec![0u64; sections.len()];
    let mut section_shndx = vec![0u32; sections.len()];
    let mut merge_place = vec![(0u64, 0u32); input.merged.groups.len()];
    let mut toc_got = vec![0u64; input.synth.toc.iter().count()];
    for (position, section) in out_sections.iter().enumerate() {
        let shndx = u32::try_from(position.saturating_add(1)).unwrap_or(0);
        for placed in &section.members {
            let address = section.addr.saturating_add(placed.offset);
            match placed.member {
                Member::Input(id) => {
                    if let Some(slot) = section_addr.get_mut(id.index()) {
                        *slot = address;
                    }
                    if let Some(slot) = section_shndx.get_mut(id.index()) {
                        *slot = shndx;
                    }
                }
                Member::Merge(group) => {
                    if let Some(slot) = merge_place.get_mut(group as usize) {
                        *slot = (address, shndx);
                    }
                }
                Member::Synthetic(_) => {}
                Member::TocGot(group) => {
                    if let Some(slot) = toc_got.get_mut((group as usize).wrapping_sub(1)) {
                        *slot = address;
                    }
                }
            }
        }
    }
    for (output_index, placed) in &dropped {
        let address = output_places.get(*output_index).map_or(0, |p| p.0);
        for p in placed {
            if let Member::Input(id) = p.member {
                if let Some(slot) = section_addr.get_mut(id.index()) {
                    *slot = address;
                }
                if let Some(slot) = section_shndx.get_mut(id.index()) {
                    *slot = EMPTY_SHNDX;
                }
            }
        }
    }
    // Merged input sections point at their group, for symbols.
    for (id_index, shndx) in section_shndx.iter_mut().enumerate() {
        if *shndx != 0 {
            continue;
        }
        let id = SectionId::new(id_index);
        if let Some(group) = input.merged.group_of(id)
            && let Some(&(_, group_shndx)) = merge_place.get(group as usize)
        {
            *shndx = group_shndx;
        }
    }

    let bss_start = bss_start.unwrap_or(edata);
    let got_place = got_place(placement, &output_places, &out_sections);
    Ok(Layout {
        memory_usage: Vec::new(),
        overlaps: overlaps(&out_sections),
        kind,
        got_place,
        sections: out_sections,
        thunks: placed_thunks,
        pools,
        mapping_symbols,
        mapping_names,
        relax: Relaxation::default(),
        output_places,
        section_addr,
        section_shndx,
        merge_place,
        toc_got,
        synthetic: synthetic_places,
        segments,
        tls,
        base,
        shoff,
        file_size,
        shstrtab,
        etext,
        edata,
        bss_start,
        end,
        section_symbols,
        fill_patterns: Vec::new(),
        by_name: input.rules.by_name,
        script_symbols: Vec::new(),
        warnings,
        phoff: kind.ehdr_size(),
        headers_reserved: 0,
        nocrossrefs: Vec::new(),
    })
}

/// One sized output section: its members, its size, its alignment, and
/// `(index, content offset, offset)` for each of its thunk pools.
type Sized<'a> = (Vec<Placed>, u64, u64, Vec<(u32, u64, u64)>);

/// The symbols for the code qld generates: the Arm mapping symbols for the
/// PLT and the thunk pools ([`super::arch::arm::mapping`]) and the AArch64
/// symbols for the thunks and the erratum patches
/// ([`super::arch::aarch64_mapping`]), with their addresses when
/// `addressed` and zeros while layout is only counting them. Empty on
/// every other architecture, when no `.symtab` is written, and under `-x`,
/// which drops every local symbol.
pub(crate) fn arm_mapping_symbols<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    thunks: &Thunks,
    out_sections: &[OutSection<'_>],
    addressed: bool,
) -> Vec<super::arch::arm::mapping::Mapping> {
    let arch = input.synth.arch;
    if !(arch.is_arm() || matches!(arch, Arch::AArch64))
        || input.trailers.symtab == 0
        || input.options.discard == DiscardMode::All
    {
        return Vec::new();
    }
    let at = |address: u64, position: usize| -> Option<(u64, u16)> {
        let shndx = u16::try_from(position.saturating_add(1)).ok()?;
        Some(if addressed { (address, shndx) } else { (0, 0) })
    };
    let plt_at = out_sections.iter().enumerate().find_map(|(position, s)| {
        let placed = s
            .members
            .iter()
            .find(|p| matches!(p.member, Member::Synthetic(Synthetic::Plt)))?;
        at(s.addr.saturating_add(placed.offset), position)
    });
    let pool = |output: u32| -> Option<(u64, u16)> {
        let position = out_sections.iter().position(|s| s.output == output)?;
        at(out_sections.get(position)?.addr, position)
    };
    if arch == Arch::AArch64 {
        return super::arch::aarch64_mapping::symbols(thunks, &pool);
    }
    super::arch::arm::mapping::symbols(plt_at, input.synth.dynamic(), thunks, &pool)
}

/// The block of names the symbols of [`arm_mapping_symbols`] point into.
/// Its length does not depend on addresses.
pub(crate) fn mapping_names<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    thunks: &Thunks,
) -> Vec<u8> {
    if input.synth.arch == Arch::AArch64 {
        super::arch::aarch64_mapping::names(thunks)
    } else {
        super::arch::arm::mapping::NAMES.to_vec()
    }
}

/// Makes room in `.symtab` and `.strtab` for `count` mapping symbols and
/// the one block of `names` bytes their names share. They are locals, so
/// `sh_info`, the index of the first global, moves with them.
pub(crate) fn reserve_mapping_symbols(
    out_sections: &mut [OutSection<'_>],
    kind: ElfKind,
    count: usize,
    names: usize,
) {
    let entries = u64::try_from(count).unwrap_or(0);
    let names = u64::try_from(names).unwrap_or(0);
    for section in out_sections.iter_mut() {
        match section.trailer {
            Trailer::Symtab => {
                section.size = section
                    .size
                    .saturating_add(entries.saturating_mul(kind.sym_size()));
                section.info = section.info.saturating_add(count.try_into().unwrap_or(0));
            }
            Trailer::Strtab => section.size = section.size.saturating_add(names),
            _ => {}
        }
    }
}

/// Appends the trailing sections (`--emit-relocs` relocation sections,
/// `.symtab`, `.strtab`, `.shstrtab`) to `out_sections`, names every
/// section, and links the trailers. Returns the number of section symbols
/// and the `.shstrtab` contents.
pub(crate) fn add_trailers<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    out_sections: &mut Vec<OutSection<'_>>,
) -> Result<(u32, Vec<u8>)> {
    let kind = input.kind();
    // Trailers. With `--emit-relocs`, the symbol table starts with a section
    // symbol for every output section (whose header index is its position
    // plus one, as trailers come last), and every output section with input
    // relocations gets a `.rel` or `.rela` section.
    let mut section_symbols = 0u32;
    if input.options.emit_relocs && input.trailers.symtab > 0 {
        // The entries keep the form the architecture's inputs use.
        let use_rel = super::emit::uses_rel(input.synth.arch);
        let entry_size = if use_rel {
            kind.rel_size()
        } else {
            kind.rela_size()
        };
        let regular = out_sections.len();
        section_symbols =
            u32::try_from(regular).map_err(|_| Error::Limit("too many output sections".into()))?;
        for position in 0..regular {
            let Some(target) = out_sections.get(position) else {
                break;
            };
            let count = super::emit::count(
                input.files,
                input.sections,
                input.eh_frames,
                &target.members,
                use_rel,
            )?;
            if count == 0 {
                continue;
            }
            let mut rela = trailer(
                target.name,
                Trailer::Rela(u32::try_from(position).unwrap_or(NONE)),
                if use_rel {
                    crate::elf::read::consts::SHT_REL
                } else {
                    crate::elf::read::consts::SHT_RELA
                },
                count.saturating_mul(entry_size),
                kind.word_size(),
            );
            rela.name_prefix = if use_rel { b".rel" } else { b".rela" };
            rela.flags = crate::elf::read::consts::SHF_INFO_LINK;
            rela.entsize = entry_size;
            rela.info = u32::try_from(position.saturating_add(1)).unwrap_or(0);
            out_sections.push(rela);
        }
    }
    // The strings `.debug_names` adds, when there is no `.debug_str` they
    // could follow.
    let strings = &input.merged.debug_strings;
    if !strings.is_empty()
        && input.trailers.debug_names != 0
        && !out_sections.iter().any(is_debug_str)
    {
        let mut section = trailer(
            b".debug_str",
            Trailer::Generated,
            crate::elf::read::consts::SHT_PROGBITS,
            u64::try_from(strings.len()).unwrap_or(u64::MAX),
            1,
        );
        section.flags |=
            crate::elf::read::consts::SHF_MERGE | crate::elf::read::consts::SHF_STRINGS;
        section.entsize = 1;
        out_sections.push(section);
    }
    // Linker-generated debug indexes follow the other non-allocated
    // sections, as lld's synthetic sections do.
    for (name, size, align) in [
        (&b".debug_names"[..], input.trailers.debug_names, 4),
        (&b".gdb_index"[..], input.trailers.gdb_index, 1),
        (&b".gnu_debuglink"[..], input.trailers.debuglink, 4),
    ] {
        if size == 0 {
            continue;
        }
        let mut section = trailer(
            name,
            Trailer::Generated,
            crate::elf::read::consts::SHT_PROGBITS,
            size,
            align,
        );
        if name == b".debug_names" {
            match input.trailers.debug_names_compressed {
                Some(true) => {
                    section.flags |= crate::elf::read::consts::SHF_COMPRESSED;
                    section.align = 8;
                }
                Some(false) => {
                    section.name_prefix = b".z";
                    section.name = b"debug_names";
                    section.align = 1;
                }
                None => {}
            }
        }
        out_sections.push(section);
    }
    if input.trailers.symtab > 0 {
        out_sections.push(trailer(
            b".symtab",
            Trailer::Symtab,
            SHT_SYMTAB,
            input
                .trailers
                .symtab
                .saturating_add(u64::from(section_symbols).saturating_mul(kind.sym_size())),
            kind.word_size(),
        ));
        out_sections.push(trailer(
            b".strtab",
            Trailer::Strtab,
            SHT_STRTAB,
            input.trailers.strtab,
            1,
        ));
    }
    out_sections.push(trailer(b".shstrtab", Trailer::Shstrtab, SHT_STRTAB, 0, 1));

    // Section names.
    let mut shstrtab = vec![0u8];
    for section in out_sections.iter_mut() {
        section.name_offset = u32::try_from(shstrtab.len())
            .map_err(|_| Error::Limit("section name table larger than 4 GiB".into()))?;
        shstrtab.extend_from_slice(section.name_prefix);
        shstrtab.extend_from_slice(section.name);
        shstrtab.push(0);
    }
    let shstrtab_len = u64::try_from(shstrtab.len()).unwrap_or(u64::MAX);
    let header_of = |kind: Trailer| {
        out_sections
            .iter()
            .position(|s| s.trailer == kind)
            .and_then(|p| u32::try_from(p.saturating_add(1)).ok())
            .unwrap_or(0)
    };
    let strtab_index = header_of(Trailer::Strtab);
    let symtab_index = header_of(Trailer::Symtab);
    for section in out_sections.iter_mut() {
        match section.trailer {
            Trailer::Shstrtab => section.size = shstrtab_len,
            Trailer::Symtab => {
                section.link = strtab_index;
                section.info = input.trailers.first_global.saturating_add(section_symbols);
                section.entsize = kind.sym_size();
            }
            Trailer::Rela(_) => section.link = symtab_index,
            _ => {}
        }
    }
    Ok((section_symbols, shstrtab))
}

/// Gives the first TLS section the alignment of the whole TLS segment, so
/// that `PT_TLS` starts on a `p_align` boundary, as GNU ld and lld do.
///
/// The dynamic linker places the block by `p_vaddr % p_align` and rounds its
/// size up to `p_align`; the thread pointer offsets the linker computes
/// ([`Tls::tp`]) only agree with that when the segment starts aligned. A
/// 4-byte `.tdata` followed by an 8-aligned `.tbss` otherwise put every
/// `@tpoff` 4 bytes off (LLVM's `TimeTraceProfilerInstance`).
///
/// `dropped` is the alignment of the TLS sections that are not in the
/// output because they are empty.
fn align_tls_start(sections: &mut [OutSection<'_>], alloc: &[usize], dropped: u64) {
    fn is_tls(section: &OutSection<'_>) -> bool {
        section.flags & SHF_TLS != 0
    }
    let align = alloc
        .iter()
        .filter_map(|&i| sections.get(i))
        .filter(|s| is_tls(s))
        .map(|s| s.align)
        .max()
        .unwrap_or(1)
        .max(dropped);
    let first = alloc
        .iter()
        .copied()
        .find(|&i| sections.get(i).is_some_and(is_tls));
    if let Some(section) = first.and_then(|i| sections.get_mut(i)) {
        section.align = section.align.max(align);
    }
}

/// Where a writable segment that follows `dot` begins, and where its
/// leading RELRO sections (`alloc`, in order) end, so that the end is on a
/// page boundary. This is GNU ld's algorithm for `DATA_SEGMENT_ALIGN` and
/// `DATA_SEGMENT_RELRO_END` (`lang_size_relro_segment`), which the script
/// engine follows too: the sections are laid out from the next page
/// boundary, then placed backwards from the first page boundary after
/// that layout, and the following sections start at that boundary.
fn relro_start<F: Fn(usize) -> bool>(
    sections: &[OutSection<'_>],
    alloc: &[usize],
    dot: u64,
    page: u64,
    is_relro: &F,
) -> Result<(u64, u64)> {
    let relro: Vec<&OutSection<'_>> = alloc
        .iter()
        .map_while(|&i| sections.get(i).filter(|_| is_relro(i)))
        .collect();
    let tbss = |s: &OutSection<'_>| s.flags & SHF_TLS != 0 && s.sh_type == SHT_NOBITS;
    // The sections' addresses and the location counter after them, laid
    // out from `base`. `.tbss` takes no address space, but its alignment
    // moves the location counter.
    let forward = |base: u64| -> Result<(Vec<u64>, u64)> {
        let mut dot = base;
        let mut addresses = Vec::with_capacity(relro.len());
        for section in &relro {
            let address = align_up(dot, section.align)?;
            addresses.push(address);
            dot = if tbss(section) {
                address
            } else {
                add(address, section.size)?
            };
        }
        Ok((addresses, dot))
    };
    // DATA_SEGMENT_ALIGN: with RELRO, the next page boundary.
    let base = align_up(dot, page)?;
    let (addresses, first_end) = forward(base)?;
    let end = align_up(first_end, page)?;
    // lang_size_relro_segment_1: backwards from the page boundary, each
    // section as far up as its alignment allows. A section at the end of
    // the region (an empty one, or `.tbss`) is not in it.
    let mut desired = end;
    for (section, &address) in relro.iter().zip(&addresses).rev() {
        if address >= first_end {
            continue;
        }
        let section_end = if tbss(section) {
            address
        } else {
            address.wrapping_add(section.size)
        };
        let bump = desired.wrapping_sub(section_end);
        desired = address.wrapping_add(bump) & !section.align.max(1).wrapping_sub(1);
    }
    if desired <= base {
        return Ok((base, end));
    }
    // Laid out again from there, alignment may push the end past the
    // boundary; GNU ld then goes back to the first base.
    let (_, moved_end) = forward(desired)?;
    if moved_end > end {
        return Ok((base, end));
    }
    Ok((desired, end))
}

/// Where the first writable segment begins when no RELRO sections lead it:
/// GNU ld's DATA_SEGMENT_ALIGN, the next page boundary plus the page offset
/// of `dot`, unless starting on the boundary itself (with a common page
/// size below the maximum, at the common page offset that follows) saves a
/// common page (`lang_size_segment`). The segment is the run of sections
/// of `alloc` with the permissions of the first, laid out from that start
/// up to DATA_SEGMENT_END (the end aligned to a word).
fn data_segment_start<P: Fn(&OutSection<'_>) -> u32>(
    sections: &[OutSection<'_>],
    alloc: &[usize],
    perm: &P,
    dot: u64,
    page: u64,
    common: u64,
    word: u64,
) -> Result<u64> {
    let mask = page.wrapping_sub(1);
    let boundary = align_up(dot, page)?;
    let base = add(boundary, dot & mask)?;
    let mut flags = None;
    let mut end = base;
    for section in alloc.iter().filter_map(|&i| sections.get(i)) {
        let p = perm(section);
        if *flags.get_or_insert(p) != p {
            break;
        }
        let address = align_up(end, section.align)?;
        end = if section.flags & SHF_TLS != 0 && section.sh_type == SHT_NOBITS {
            address
        } else {
            add(address, section.size)?
        };
    }
    let end = align_up(end, word)?;
    let common_mask = common.max(1).wrapping_sub(1);
    let first = base.wrapping_neg() & common_mask;
    let last = end & common_mask;
    if first != 0
        && last != 0
        && base & !common_mask != end & !common_mask
        && first.saturating_add(last) <= common
    {
        let offset = if common < page {
            dot.wrapping_add(common_mask) & page.wrapping_sub(common)
        } else {
            0
        };
        return add(boundary, offset);
    }
    Ok(base)
}

/// The GOT base of an output without a GOT, which `_GLOBAL_OFFSET_TABLE_`
/// and the GOT-relative relocations still need: where `.got.plt` would be,
/// else `.got`, and under a linker script that names neither, the end of
/// the last writable section with contents (about where GNU ld would put
/// the `.got.plt` it keeps for such a reference).
pub(crate) fn got_place(
    placement: &Placement<'_>,
    output_places: &[(u64, u64, u32)],
    sections: &[OutSection<'_>],
) -> u64 {
    for name in [b".got.plt".as_slice(), b".got"] {
        if let Some(place) = placement
            .outputs
            .iter()
            .position(|o| o.name == name)
            .and_then(|i| output_places.get(i))
        {
            return place.0;
        }
    }
    sections
        .iter()
        .rev()
        .find(|s| s.is_alloc() && s.flags & SHF_WRITE != 0 && s.sh_type != SHT_NOBITS)
        .map_or(0, |s| s.addr.saturating_add(s.size))
}

/// Sets `sh_link`, `sh_info` and `sh_entsize` of the dynamic linking
/// sections, which refer to each other by section header index.
pub(crate) fn set_links(sections: &mut [OutSection<'_>], synth: &Synth) {
    let class = synth.arch.kind();
    let index_of = |sections: &[OutSection<'_>], kind: Synthetic| -> u32 {
        sections
            .iter()
            .position(|s| {
                s.members
                    .iter()
                    .any(|p| p.member == Member::Synthetic(kind))
            })
            .and_then(|p| u32::try_from(p.saturating_add(1)).ok())
            .unwrap_or(0)
    };
    let dynsym = index_of(sections, Synthetic::DynSym);
    let dynstr = index_of(sections, Synthetic::DynStr);
    let got_plt = index_of(sections, Synthetic::GotPlt);
    for section in sections.iter_mut() {
        let kinds: Vec<Synthetic> = section
            .members
            .iter()
            .filter_map(|p| match p.member {
                Member::Synthetic(kind) => Some(kind),
                _ => None,
            })
            .collect();
        for &kind in &kinds {
            match kind {
                Synthetic::GnuHash => {
                    section.link = dynsym;
                    // Every word of the ELF32 table is 32 bits; the ELF64
                    // bloom filter mixes sizes, so it has no entry size.
                    if class.is_32() {
                        section.entsize = 4;
                    }
                }
                Synthetic::Hash => {
                    section.link = dynsym;
                    section.entsize = if synth.arch.wide_sysv_hash() { 8 } else { 4 };
                }
                Synthetic::DynSym => {
                    section.link = dynstr;
                    section.info = 1;
                    section.entsize = class.sym_size();
                }
                Synthetic::VerSym => {
                    section.link = dynsym;
                    section.entsize = 2;
                }
                Synthetic::VerNeed => {
                    section.link = dynstr;
                    section.info = u32::try_from(synth.verneed_count).unwrap_or(0);
                }
                Synthetic::VerDef => {
                    section.link = dynstr;
                    section.info = u32::try_from(synth.verdef_count).unwrap_or(0);
                }
                Synthetic::RelaDyn => {
                    section.link = dynsym;
                    section.entsize = synth.arch.dyn_reloc_size();
                    if synth.arch.uses_rel() {
                        section.sh_type = crate::elf::read::consts::SHT_REL;
                    }
                }
                Synthetic::RelaPlt => {
                    section.link = dynsym;
                    if section.flags & crate::elf::read::consts::SHF_INFO_LINK != 0 {
                        section.info = got_plt;
                    }
                    section.entsize = synth.arch.dyn_reloc_size();
                    if synth.arch.uses_rel() {
                        section.sh_type = crate::elf::read::consts::SHT_REL;
                    }
                }
                Synthetic::RelrDyn => {
                    section.entsize = class.word_size();
                    if synth.android_relr_tags {
                        section.sh_type = crate::elf::read::consts::SHT_ANDROID_RELR;
                    }
                }
                Synthetic::Dynamic => {
                    section.link = dynstr;
                    section.entsize = class.dyn_size();
                }
                // GNU ld gives the i386 `.plt` an entry size of 4, and
                // the s390x one its 32-byte entries.
                Synthetic::Plt if synth.arch == super::arch::Arch::I386 => section.entsize = 4,
                Synthetic::Plt | Synthetic::PltSec if synth.arch == super::arch::Arch::S390x => {
                    section.entsize = super::arch::s390x::PLT_ENTRY_SIZE;
                }
                // GNU ld gives the m68k `.plt` the size of its entries.
                Synthetic::Plt if synth.arch == super::arch::Arch::M68k => {
                    section.entsize = synth.plt_flags().m68k.entry_size();
                }
                // Arm PLT entries are 12 bytes, which is not the 16 the
                // other architectures use; lld leaves the entry size out.
                Synthetic::Plt if synth.arch.is_arm() || section.name == b".iplt" => {
                    section.entsize = 0;
                }
                // PowerPC64 ELFv1: `.plt` is the ABI's `.glink`, whose lazy
                // entries are not of one size; the call stubs are, and
                // `.got.plt` is the ABI's `.plt` of function descriptors.
                // ELFv2 is the same, but for the descriptors.
                Synthetic::Plt
                    if matches!(
                        synth.arch,
                        super::arch::Arch::Ppc64 | super::arch::Arch::Ppc64Be
                    ) =>
                {
                    section.entsize = 0;
                }
                Synthetic::PltSec
                    if matches!(
                        synth.arch,
                        super::arch::Arch::Ppc64 | super::arch::Arch::Ppc64Be
                    ) =>
                {
                    section.entsize = synth.arch.plt_sec_entry_size(synth.plt_flags());
                }
                Synthetic::GotPlt
                    if synth.arch == super::arch::Arch::Ppc64Be
                        && !kinds.contains(&Synthetic::Got) =>
                {
                    section.entsize = super::arch::ppc64_elfv1::PLT_SLOT_WORDS
                        .saturating_mul(synth.arch.got_entry_size());
                }
                Synthetic::Plt | Synthetic::PltSec => section.entsize = 16,
                Synthetic::PltGot => section.entsize = if synth.ibt { 16 } else { 8 },
                _ => {}
            }
        }
    }
    // Arm: `.ARM.exidx` keeps `SHF_LINK_ORDER` and points at the code it
    // describes, as GNU ld writes it.
    if synth.arch.is_arm() {
        let text = sections
            .iter()
            .position(|s| s.flags & SHF_EXECINSTR != 0)
            .and_then(|p| u32::try_from(p.saturating_add(1)).ok())
            .unwrap_or(0);
        for section in sections.iter_mut() {
            if section.sh_type == super::arch::arm::SHT_ARM_EXIDX {
                section.flags |= crate::elf::read::consts::SHF_LINK_ORDER;
                section.link = text;
            }
        }
    }
}

pub(crate) fn trailer(
    name: &[u8],
    kind: Trailer,
    sh_type: u32,
    size: u64,
    align: u64,
) -> OutSection<'_> {
    OutSection {
        name,
        output: NONE,
        trailer: kind,
        sh_type,
        flags: 0,
        addr: 0,
        offset: 0,
        size,
        align,
        entsize: 0,
        link: 0,
        info: 0,
        members: Vec::new(),
        name_offset: 0,
        name_prefix: b"",
        lma: 0,
        fills: Vec::new(),
        data: Vec::new(),
    }
}

pub(crate) fn synthetic_flags(kind: Synthetic, read_only_dynamic: bool) -> (u64, u32) {
    use crate::elf::read::consts::{
        SHF_INFO_LINK, SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH, SHT_GNU_VERDEF, SHT_GNU_VERNEED,
        SHT_GNU_VERSYM, SHT_HASH, SHT_RELA, SHT_RELR,
    };
    match kind {
        Synthetic::None => (0, SHT_PROGBITS),
        Synthetic::BuildId | Synthetic::GnuProperty | Synthetic::AndroidMemtag => {
            (SHF_ALLOC, SHT_NOTE)
        }
        Synthetic::Aarch64Attributes => (0, crate::elf::read::consts::SHT_AARCH64_ATTRIBUTES),
        Synthetic::Interp => (SHF_ALLOC, SHT_PROGBITS),
        Synthetic::Hash => (SHF_ALLOC, SHT_HASH),
        Synthetic::GnuHash => (SHF_ALLOC, SHT_GNU_HASH),
        Synthetic::DynSym => (SHF_ALLOC, SHT_DYNSYM),
        Synthetic::DynStr => (SHF_ALLOC, SHT_STRTAB),
        Synthetic::VerSym => (SHF_ALLOC, SHT_GNU_VERSYM),
        Synthetic::VerDef => (SHF_ALLOC, SHT_GNU_VERDEF),
        Synthetic::VerNeed => (SHF_ALLOC, SHT_GNU_VERNEED),
        Synthetic::RelaDyn => (SHF_ALLOC, SHT_RELA),
        Synthetic::RelrDyn => (SHF_ALLOC, SHT_RELR),
        Synthetic::RelaPlt => (SHF_ALLOC | SHF_INFO_LINK, SHT_RELA),
        Synthetic::Plt | Synthetic::PltGot | Synthetic::PltSec => {
            (SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS)
        }
        Synthetic::EhFrameHdr | Synthetic::EhFrameEnd => (SHF_ALLOC, SHT_PROGBITS),
        Synthetic::Got | Synthetic::GotPlt | Synthetic::DynRelro => {
            (SHF_ALLOC | SHF_WRITE, SHT_PROGBITS)
        }
        Synthetic::Dynamic if read_only_dynamic => (SHF_ALLOC, SHT_DYNAMIC),
        Synthetic::Dynamic => (SHF_ALLOC | SHF_WRITE, SHT_DYNAMIC),
        Synthetic::TlsCommon => (SHF_ALLOC | SHF_WRITE | SHF_TLS, SHT_NOBITS),
        Synthetic::Common | Synthetic::DynBss => (SHF_ALLOC | SHF_WRITE, SHT_NOBITS),
        Synthetic::Comment => (
            crate::elf::read::consts::SHF_MERGE | crate::elf::read::consts::SHF_STRINGS,
            SHT_PROGBITS,
        ),
    }
}

pub(crate) fn member_size<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    member: Member,
) -> Result<(u64, u64)> {
    Ok(match member {
        Member::Input(id) => {
            let (file, index) = input
                .sections
                .locate(id)
                .ok_or_else(|| Error::Internal("unknown input section".into()))?;
            let section = input
                .files
                .get(file)
                .and_then(|f| f.object.as_ref())
                .and_then(|o| o.section(index))
                .ok_or_else(|| Error::Internal("unknown input section".into()))?;
            if section.kind == SectionKind::EhFrame {
                // Records are concatenated with no padding: unwinders that
                // walk `.eh_frame` from `__EH_FRAME_BEGIN__` (static binaries
                // without `.eh_frame_hdr`) stop at the first zero word.
                let size = input
                    .eh_frames
                    .find(id)
                    .and_then(|i| input.eh_frames.sections.get(i))
                    .map_or(0, |s| s.size);
                return Ok((size, 1));
            }
            // RISC-V: relaxation shrinks code, and the merged
            // `.riscv.attributes` takes the place of the input sections.
            if input.synth.arch.is_riscv() {
                return Ok(riscv_member_size(input, id, section));
            }
            // LoongArch: relaxation shrinks code the same way.
            if input.synth.arch == Arch::LoongArch64 {
                let removed = input.relax.map_or(0, |relax| relax.removed(id));
                return Ok((
                    section.header.sh_size.saturating_sub(removed),
                    section.alignment(),
                ));
            }
            if input.synth.arch.is_arm() {
                return Ok(super::arch::arm::apply::member_size(
                    input.synth.arm.as_deref(),
                    id,
                    section.header.sh_type,
                    section.header.sh_size,
                    section.alignment(),
                ));
            }
            // PowerPC64: `.gnu.attributes` is one vendor section, not a
            // list, so the merged one takes the place of the first.
            if section.header.sh_type == crate::elf::read::consts::SHT_GNU_ATTRIBUTES
                && let Some(output) = &input.synth.gnu_attributes
            {
                let size = if output.first == id {
                    u64::try_from(output.merged.bytes.len()).unwrap_or(u64::MAX)
                } else {
                    0
                };
                return Ok((size, 1));
            }
            // PowerPC64 ELFv1: `.opd` loses the descriptors of dead functions.
            let removed = input.relax.map_or(0, |relax| relax.removed(id));
            // `--non-overlapping-opd` makes it longer instead, by a
            // negative number.
            let size = section.header.sh_size.wrapping_sub(removed);
            (size, section.alignment())
        }
        Member::Merge(group) => {
            let merged = input
                .merged
                .merged
                .group(group as usize)
                .ok_or_else(|| Error::Internal("unknown merge group".into()))?;
            (merged.size(), merged.alignment())
        }
        Member::Synthetic(kind) => input.synth.size_align(kind),
        Member::TocGot(group) => (
            input.synth.toc.group(group).map_or(0, |g| g.got_size()),
            input.synth.arch.got_entry_size(),
        ),
    })
}

/// [`member_size`] of RISC-V input section `id`: shrunk by linker
/// relaxation, or the merged `.riscv.attributes` for the first attributes
/// section (the others are empty).
#[cold]
#[inline(never)]
fn riscv_member_size<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    id: SectionId,
    section: &super::object::InputSection<'_>,
) -> (u64, u64) {
    if section.header.sh_type == SHT_RISCV_ATTRIBUTES
        && let Some(merged) = &input.synth.riscv_attributes
    {
        let size = if merged.first == id {
            u64::try_from(merged.bytes.len()).unwrap_or(u64::MAX)
        } else {
            0
        };
        return (size, 1);
    }
    let removed = input.relax.map_or(0, |relax| relax.removed(id));
    (
        section.header.sh_size.saturating_sub(removed),
        section.alignment(),
    )
}

pub(crate) fn entsize_of<F: crate::elf::read::ElfFormat>(
    input: &LayoutInput<'_, '_, F>,
    _output: usize,
    placed: &[Placed],
) -> u64 {
    let mut entsize: Option<u64> = None;
    for p in placed {
        let size = match p.member {
            Member::Input(id) => input
                .sections
                .locate(id)
                .and_then(|(f, i)| Some(input.files.get(f)?.object.as_ref()?.entsize(i)))
                .unwrap_or(0),
            Member::Merge(group) => input
                .merged
                .groups
                .get(group as usize)
                .map_or(0, |g| match g.kind {
                    crate::passes::merge::MergeKind::Strings { char_size } => u64::from(char_size),
                    crate::passes::merge::MergeKind::Fixed { entry_size } => entry_size,
                }),
            Member::Synthetic(Synthetic::RelaPlt | Synthetic::RelaDyn) => {
                input.synth.arch.dyn_reloc_size()
            }
            Member::Synthetic(Synthetic::DynSym) => input.kind().sym_size(),
            Member::Synthetic(Synthetic::Got | Synthetic::GotPlt) | Member::TocGot(_) => {
                input.synth.arch.got_entry_size()
            }
            Member::Synthetic(Synthetic::RelrDyn) => input.kind().word_size(),
            Member::Synthetic(Synthetic::Dynamic) => input.kind().dyn_size(),
            Member::Synthetic(Synthetic::Plt | Synthetic::PltSec) => {
                if input.synth.arch == super::arch::Arch::S390x {
                    super::arch::s390x::PLT_ENTRY_SIZE
                } else {
                    16
                }
            }
            Member::Synthetic(Synthetic::VerSym) => 2,
            Member::Synthetic(Synthetic::Comment) => 1,
            Member::Synthetic(_) => 0,
        };
        match entsize {
            // A zero size gives 0 whatever follows (all zero, or a mismatch).
            None if size == 0 => return 0,
            None => entsize = Some(size),
            Some(e) if e != size => return 0,
            Some(_) => {}
        }
    }
    entsize.unwrap_or(0)
}
