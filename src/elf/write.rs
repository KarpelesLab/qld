//! Output writing (pipeline stage 11).
//!
//! The image is cut into disjoint chunks: the ELF and program headers, every
//! input section, merge group and synthetic part, the symbol and string
//! tables, and the section header table. [`OutputFile::write_chunks`] fills
//! them in parallel. Input sections are copied from the input mapping and
//! relocated in place; relocation problems are reported to the diagnostic
//! sink (every one, not just the first) and fail the link afterwards.
//!
//! Dynamic relocations of input sections are written by the `.rela.dyn`
//! chunk, which runs the same per-relocation decisions
//! ([`reloc::decide`]) over the sections the scan found to need them, then
//! sorts the table: relative relocations first, by offset (`-z combreloc`),
//! then the others by symbol and offset.

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::args::LinkOptions;
use crate::debug::tombstone::{DeadTarget, SectionTombstone, Tombstones};
use crate::diag::{Collect, Diagnostic, DiagnosticSink, Severity};
use crate::elf::read::consts::{
    ET_DYN, ET_EXEC, SHF_ALLOC, SHF_EXECINSTR, SHF_MERGE, SHT_GNU_ATTRIBUTES,
};
use crate::elf::read::{
    ElfFormat, ElfKind, Endian, FileHeader, ProgramHeader, RawRecord, Relocations, SectionHeader,
};
use crate::error::{Error, Result};
use crate::ids::SectionId;
use crate::output::{ChunkRange, OutputFile};
use crate::symbols::SymbolFlags;

use super::arch::{
    self, ApplyError, Arch, DynKind, GotKind, Kind, RelaxValues, Width, width_bytes,
};
use super::defined::LinkerSymbols;
use super::dynsym::{self, DynamicPlan};
use super::ehframe::EhSection;
use super::export::PREEMPTIBLE;
use super::layout::{Layout, Member, Trailer};
use super::object::SectionKind;
use super::refs::Refs;
use super::reloc::{self, Context, Dynamic};
use super::rules::Synthetic;
use super::scan::{ScanResult, location};
use super::symtab::{SymtabPlan, write_strtab, write_symtab};
use super::synth::{Owner, SlotReloc, got_slot_relocs, write_build_id_header};
use super::values::Addresses;

/// What one output chunk holds.
#[derive(Clone, Copy, Debug)]
enum Chunk {
    FileHeader,
    ProgramHeaders,
    Input(SectionId),
    /// An input section followed by this many bytes of no-op padding, the
    /// gap before the next member of a code section.
    PaddedInput(SectionId, u32),
    Merge(u32),
    /// What of a large merge group starts at this offset in it.
    MergePart(u32, u64),
    Synthetic(Synthetic),
    /// The GOT entries of a PowerPC64 TOC group's own.
    TocGot(u32),
    Symtab,
    Strtab,
    Shstrtab,
    EmitRelocs(u32),
    Prerendered(usize),
    SectionHeaders,
    /// Script padding: section position, index in its fills.
    Fill(u32, u32),
    /// Script data: section position, index in its data.
    Data(u32, u32),
    /// Padding between the contents of a code section: no-op instructions.
    Nop,
    /// The Cortex-A53 erratum patches of a section: section position,
    /// index of their block in its data.
    Patches(u32, u32),
}

/// Adds the chunks of a merge group of `size` bytes at file offset `start`:
/// one per block of the file, so that the merged strings of a debug build,
/// hundreds of megabytes, are not one buffer written by one thread.
fn push_merge(group: u32, start: u64, size: u64, chunks: &mut Vec<(ChunkRange, Chunk)>) {
    const BLOCK: u64 = crate::output::build_id::BLOCK_SIZE as u64;
    if size <= BLOCK {
        chunks.push((ChunkRange::new(start, size), Chunk::Merge(group)));
        return;
    }
    let mut offset = 0u64;
    while offset < size {
        let at = start.saturating_add(offset);
        let to_block = BLOCK.saturating_sub(at.checked_rem(BLOCK).unwrap_or(0));
        let len = to_block.max(1).min(size.saturating_sub(offset));
        chunks.push((ChunkRange::new(at, len), Chunk::MergePart(group, offset)));
        offset = offset.saturating_add(len);
    }
}

/// Adds no-op padding for the gaps of an executable section that nothing
/// else fills, as BFD's x86 default fill does. `members` is where the
/// section's member chunks start in `chunks`: a gap right after an input
/// section extends its chunk ([`Chunk::PaddedInput`]) rather than adding
/// one, which halves the chunks of a large code section (clang: 147,000 of
/// 323,000 chunks were padding).
fn push_code_padding(
    section: &super::layout::OutSection<'_>,
    members: usize,
    chunks: &mut Vec<(ChunkRange, Chunk)>,
) {
    let mut covered: Vec<(u64, u64)> = section
        .members
        .iter()
        .filter(|p| p.size > 0)
        .map(|p| (p.offset, p.size))
        .chain(section.fills.iter().map(|&(o, size, _)| (o, size)))
        .chain(
            section
                .data
                .iter()
                .map(|(o, b)| (*o, u64::try_from(b.len()).unwrap_or(0))),
        )
        .collect();
    covered.sort_unstable();
    let end_of = |range: &ChunkRange| range.offset.saturating_add(range.size);
    // The member chunks, in offset order; gaps come in offset order too, so
    // the member that ends where a gap starts is found by walking forward.
    let member_end = chunks.len();
    let mut next = members;
    let mut nops = Vec::new();
    let mut cursor = 0u64;
    for (offset, size) in covered.into_iter().chain([(section.size, 0)]) {
        if offset > cursor && cursor < section.size {
            let end = offset.min(section.size);
            let start = section.offset.saturating_add(cursor);
            let gap = end.saturating_sub(cursor);
            while next < member_end && chunks.get(next).is_some_and(|(r, _)| end_of(r) < start) {
                next = next.saturating_add(1);
            }
            match (chunks.get_mut(next), u32::try_from(gap)) {
                (Some((range, chunk)), Ok(pad)) if next < member_end && end_of(range) == start => {
                    match *chunk {
                        Chunk::Input(id) => {
                            *chunk = Chunk::PaddedInput(id, pad);
                            range.size = range.size.saturating_add(gap);
                        }
                        _ => nops.push((ChunkRange::new(start, gap), Chunk::Nop)),
                    }
                }
                _ => nops.push((ChunkRange::new(start, gap), Chunk::Nop)),
            }
        }
        cursor = cursor.max(offset.saturating_add(size));
    }
    chunks.extend(nops);
}

/// Inputs to the writer.
pub struct WriteInput<'w, 'x, 'a, F: crate::elf::read::ElfFormat = crate::elf::read::Elf64Le> {
    /// Options.
    pub options: &'w LinkOptions,
    /// Addresses (and through it, layout, merge, eh_frame, synthetic).
    pub addresses: &'w Addresses<'x, 'a, F>,
    /// The symbol table plan.
    pub symtab: &'w SymtabPlan,
    /// Linker-defined symbols.
    pub linker: &'w LinkerSymbols,
    /// The dynamic symbol table plan.
    pub dynamic: &'w DynamicPlan,
    /// The relocation scan (for sections with dynamic relocations).
    pub scan: &'w ScanResult,
    /// Relocation decision context.
    pub context: Context,
    /// Tombstone values for debug relocations to discarded code.
    pub tombstones: &'w Tombstones,
    /// The encoded `.relr.dyn` words ([`encode_relr`]).
    pub relr: &'w [u64],
    /// The entry address.
    pub entry: u64,
    /// Output sections rendered ahead of the write (compressed debug
    /// sections, and those compression did not shrink).
    pub prerendered: &'w [Prerendered],
    /// Diagnostics.
    pub diagnostics: &'w dyn DiagnosticSink,
}

/// An output section whose final bytes were produced before the write.
#[derive(Clone, Debug)]
pub struct Prerendered {
    /// Its position in [`Layout::sections`].
    pub position: u32,
    /// The bytes written for it.
    pub bytes: Vec<u8>,
    /// Whether `bytes` is the compressed form (the section's layout size
    /// then is the compressed size).
    pub compressed: bool,
    /// Whether that form is the legacy one, `zlib-gnu`.
    pub gnu: bool,
}

/// Fills the pending output and applies the build-id. The driver commits it.
///
/// # Errors
///
/// Returns I/O errors, [`Error::Reported`] when relocations failed, and
/// [`Error::Internal`] for layout bugs.
pub fn write<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
) -> Result<OutputFile> {
    let layout = input.addresses.layout;
    if !input.options.no_warnings {
        for warning in &layout.warnings {
            input.diagnostics.emit(warning.clone());
        }
    }
    let raw = input
        .options
        .output_format
        .as_ref()
        .and_then(|format| super::rawout::Format::from_name(format.name()));
    // AmigaOS Hunk output is rendered from the finished image, as the raw
    // formats are: the image is built in memory and cut into hunks.
    let hunk = crate::hunk::wanted(input.options);
    let mut chunks: Vec<(ChunkRange, Chunk)> = Vec::new();
    let ehdr_size = layout.kind.ehdr_size();
    chunks.push((ChunkRange::new(0, ehdr_size), Chunk::FileHeader));
    let table_size = layout
        .kind
        .phdr_size()
        .saturating_mul(u64::try_from(layout.segments.len()).unwrap_or(0));
    if table_size != 0 {
        // Behind the ELF header, unless `--section-order` moved it.
        chunks.push((
            ChunkRange::new(layout.phoff.max(ehdr_size), table_size),
            Chunk::ProgramHeaders,
        ));
    }
    for (position, section) in layout.sections.iter().enumerate() {
        if !section.has_file_bytes() || section.size == 0 {
            continue;
        }
        if let Some(index) = input
            .prerendered
            .iter()
            .position(|p| p.position as usize == position)
        {
            chunks.push((
                ChunkRange::new(section.offset, section.size),
                Chunk::Prerendered(index),
            ));
            continue;
        }
        match section.trailer {
            Trailer::Symtab => {
                chunks.push((ChunkRange::new(section.offset, section.size), Chunk::Symtab))
            }
            Trailer::Strtab => {
                chunks.push((ChunkRange::new(section.offset, section.size), Chunk::Strtab))
            }
            Trailer::Shstrtab => {
                chunks.push((
                    ChunkRange::new(section.offset, section.size),
                    Chunk::Shstrtab,
                ));
            }
            Trailer::Rela(target) => {
                chunks.push((
                    ChunkRange::new(section.offset, section.size),
                    Chunk::EmitRelocs(target),
                ));
            }
            Trailer::Generated => {
                return Err(Error::Internal(format!(
                    "{} was not rendered before the write",
                    String::from_utf8_lossy(section.name)
                )));
            }
            Trailer::None => {
                let position32 = u32::try_from(position).unwrap_or(u32::MAX);
                // Each pool holding erratum patches has one block of them,
                // which starts at its first patch.
                let patches: Vec<u64> = if section.flags & SHF_EXECINSTR != 0
                    && arch::aarch64_errata::enabled(input.options)
                {
                    arch::thunk::patches_in(&layout.thunks, section.output, 0, u64::MAX)
                        .map(|p| p.address)
                        .collect()
                } else {
                    Vec::new()
                };
                for (index, &(offset, size, _)) in section.fills.iter().enumerate() {
                    if size > 0 {
                        chunks.push((
                            ChunkRange::new(section.offset.saturating_add(offset), size),
                            Chunk::Fill(position32, u32::try_from(index).unwrap_or(u32::MAX)),
                        ));
                    }
                }
                for (index, (offset, bytes)) in section.data.iter().enumerate() {
                    let size = u64::try_from(bytes.len()).unwrap_or(0);
                    if size > 0 {
                        let index = u32::try_from(index).unwrap_or(u32::MAX);
                        let chunk = if patches.contains(&section.addr.wrapping_add(*offset)) {
                            Chunk::Patches(position32, index)
                        } else {
                            Chunk::Data(position32, index)
                        };
                        chunks.push((
                            ChunkRange::new(section.offset.saturating_add(*offset), size),
                            chunk,
                        ));
                    }
                }
                let members = chunks.len();
                for placed in &section.members {
                    if placed.size == 0 {
                        continue;
                    }
                    let chunk = match placed.member {
                        Member::Input(id) => Chunk::Input(id),
                        Member::Merge(group) => {
                            let start = section.offset.saturating_add(placed.offset);
                            push_merge(group, start, placed.size, &mut chunks);
                            continue;
                        }
                        Member::Synthetic(
                            Synthetic::DynBss | Synthetic::Common | Synthetic::TlsCommon,
                        ) => continue,
                        Member::Synthetic(kind) => Chunk::Synthetic(kind),
                        Member::TocGot(group) => Chunk::TocGot(group),
                    };
                    let range =
                        ChunkRange::new(section.offset.saturating_add(placed.offset), placed.size);
                    chunks.push((range, chunk));
                }
                if section.flags & SHF_EXECINSTR != 0 {
                    push_code_padding(section, members, &mut chunks);
                }
            }
        }
    }
    let shnum = u64::try_from(layout.sections.len().saturating_add(1)).unwrap_or(0);
    chunks.push((
        ChunkRange::new(layout.shoff, shnum.saturating_mul(layout.kind.shdr_size())),
        Chunk::SectionHeaders,
    ));
    chunks.sort_by_key(|(range, _)| range.offset);
    let ranges: Vec<ChunkRange> = chunks.iter().map(|(range, _)| *range).collect();

    let path = input.options.output_path();
    let mut file = if raw.is_some() || hunk {
        OutputFile::in_memory(layout.file_size)?
    } else {
        OutputFile::create(
            &path,
            layout.file_size,
            &crate::output::OutputOptions::for_link(input.options),
        )?
    };
    // Chunks report into a collector; problems are emitted afterwards in
    // input order, so the diagnostics do not depend on scheduling.
    let collected = Collect::new();
    let build_id = layout
        .synthetic(Synthetic::BuildId)
        .map(|(_, offset, _)| offset.saturating_add(16));
    if let Some(offset) = build_id {
        // Lets the write backing hash chunks as it writes them.
        file.reserve_build_id(&input.options.build_id, offset);
    }
    let local = WriteInput {
        options: input.options,
        addresses: input.addresses,
        symtab: input.symtab,
        linker: input.linker,
        dynamic: input.dynamic,
        scan: input.scan,
        context: input.context,
        tombstones: input.tombstones,
        relr: input.relr,
        entry: input.entry,
        prerendered: input.prerendered,
        diagnostics: &collected,
    };
    let landing_pads = super::landing_pads::unneeded(&local);
    let place_values = super::addends::PlaceValues::new(&local);
    file.write_chunks(&ranges, |index, out| {
        let Some(&(range, chunk)) = chunks.get(index) else {
            return Err(Error::Internal("chunk index out of range".into()));
        };
        write_chunk(&local, chunk, out)?;
        if let Chunk::Input(id) | Chunk::PaddedInput(id, _) = chunk {
            landing_pads.apply(id, out);
        }
        if let Some(place_values) = &place_values {
            place_values.apply::<F>(range, out);
        }
        Ok(())
    })?;
    emit_collected(collected, input)?;
    if let Some(offset) = build_id {
        file.apply_build_id(&input.options.build_id, offset)?;
    }
    if hunk {
        let bytes = crate::hunk::write::render(input, file.as_slice()?)?;
        drop(file);
        let options = crate::output::OutputOptions::for_link(input.options);
        let size = u64::try_from(bytes.len())
            .map_err(|_| Error::Limit("Hunk output larger than the address space".into()))?;
        let mut out = OutputFile::create(&path, size, &options)?;
        out.write_at(0, &bytes)?;
        return Ok(out);
    }
    if let Some(format) = raw {
        let name = path.as_os_str().as_encoded_bytes().to_vec();
        let bytes = super::rawout::render(format, layout, file.as_slice()?, input.entry, &name)?;
        drop(file);
        let mut options = crate::output::OutputOptions::for_link(input.options);
        if format != super::rawout::Format::Binary {
            options.mode = crate::output::FileMode::Regular;
        }
        let size = u64::try_from(bytes.len())
            .map_err(|_| Error::Limit("raw output larger than the address space".into()))?;
        let mut out = OutputFile::create(&path, size, &options)?;
        out.write_at(0, &bytes)?;
        return Ok(out);
    }
    Ok(file)
}

/// Emits the problems chunks reported, in input order; fails the link on
/// errors (unless `--noinhibit-exec`).
fn emit_collected<F: crate::elf::read::ElfFormat>(
    collected: Collect,
    input: &WriteInput<'_, '_, '_, F>,
) -> Result<()> {
    let mut problems = collected.take_sorted();
    problems.sort_by(|a, b| {
        let key = |d: &Diagnostic| {
            let location = d.locations.first();
            (
                d.order,
                location.map(|l| l.section.clone()),
                location.and_then(|l| l.offset),
            )
        };
        key(a).cmp(&key(b)).then_with(|| a.message.cmp(&b.message))
    });
    let errors = problems
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    for problem in problems {
        input.diagnostics.emit(problem);
    }
    if errors > 0 && !input.options.noinhibit_exec {
        return Err(Error::Reported { errors });
    }
    Ok(())
}

/// Renders the non-allocated output sections that line-only DWARF needs
/// to reduce or that `rules` compress
/// (`--compress-debug-sections` and `--compress-sections`) and compresses
/// them. A section keeps its uncompressed bytes
/// when compression does not make it smaller, as with GNU ld; either way
/// its bytes are returned, so the write does not relocate it again.
///
/// # Errors
///
/// Returns [`Error::Reported`] when relocations in the sections failed, and
/// [`Error::Internal`] for layout bugs.
pub fn prerender_debug_sections<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    rules: &crate::debug::section::CompressionRules,
) -> Result<Vec<Prerendered>> {
    let layout = input.addresses.layout;
    let collected = Collect::new();
    let local = WriteInput {
        diagnostics: &collected,
        ..*input
    };
    let mut out = Vec::new();
    let lines = input.options.strip == crate::args::StripMode::Lines;
    let mut info = None;
    let mut abbrev = None;
    for (position, section) in layout.sections.iter().enumerate() {
        if section.trailer != Trailer::None || section.size == 0 {
            continue;
        }
        let compression = rules.of(section.name, section.is_alloc())?;
        let reduce = lines
            && !section.is_alloc()
            && matches!(section.name, b".debug_info" | b".debug_abbrev");
        if (compression.is_none() && !reduce) || !section.has_file_bytes() {
            continue;
        }
        let size = usize::try_from(section.size)
            .map_err(|_| Error::Limit("debug section larger than memory".into()))?;
        let mut bytes = vec![0u8; size];
        let mut chunks: Vec<(ChunkRange, Chunk)> = Vec::new();
        for placed in &section.members {
            if placed.size == 0 {
                continue;
            }
            let chunk = match placed.member {
                Member::Input(id) => Chunk::Input(id),
                Member::Merge(group) => Chunk::Merge(group),
                Member::Synthetic(kind) => Chunk::Synthetic(kind),
                Member::TocGot(group) => Chunk::TocGot(group),
            };
            chunks.push((ChunkRange::new(placed.offset, placed.size), chunk));
        }
        chunks.sort_by_key(|(range, _)| range.offset);
        let ranges: Vec<ChunkRange> = chunks.iter().map(|(range, _)| *range).collect();
        let slices = crate::output::split_chunks(&mut bytes, &ranges)
            .map_err(|e| Error::Internal(format!("debug section layout: {e}")))?;
        let results: Vec<Result<()>> = slices
            .into_par_iter()
            .zip(chunks.par_iter())
            .map(|(slice, &(_, chunk))| write_chunk(&local, chunk, slice))
            .collect();
        results.into_iter().collect::<Result<()>>()?;
        for (offset, data) in &section.data {
            if let Ok(start) = usize::try_from(*offset)
                && let Some(end) = start.checked_add(data.len())
                && let Some(dest) = bytes.get_mut(start..end)
            {
                dest.copy_from_slice(data);
            }
        }
        let position =
            u32::try_from(position).map_err(|_| Error::Limit("too many output sections".into()))?;
        if reduce {
            let pending = if section.name == b".debug_info" {
                &mut info
            } else {
                &mut abbrev
            };
            if pending
                .replace((position, bytes, compression, section.align))
                .is_some()
            {
                return Err(Error::Option(
                    "--strip-debug-non-line requires one .debug_info and .debug_abbrev output"
                        .into(),
                ));
            }
        } else {
            out.push(pack_debug::<F>(position, bytes, compression, section.align));
        }
    }
    emit_collected(collected, input)?;
    if let Some((position, bytes, compression, align)) = info {
        let Some((ap, ab, ac, aa)) = abbrev else {
            return Err(Error::Option(
                "--strip-debug-non-line needs .debug_abbrev for .debug_info".into(),
            ));
        };
        let big = <F::Endian as Endian>::ENDIANNESS == crate::target::Endianness::Big;
        let (units, tables) = crate::debug::lines::reduce(&bytes, &ab, big)?;
        out.push(pack_debug::<F>(position, units, compression, align));
        out.push(pack_debug::<F>(ap, tables, ac, aa));
    } else if let Some((position, bytes, compression, align)) = abbrev {
        out.push(pack_debug::<F>(position, bytes, compression, align));
    }
    Ok(out)
}

fn pack_debug<F: ElfFormat>(
    position: u32,
    bytes: Vec<u8>,
    compression: Option<crate::debug::section::OutputCompression>,
    align: u64,
) -> Prerendered {
    if let Some(compression) = compression {
        let compressed = crate::debug::section::compress_section::<F>(&bytes, compression, align);
        if compressed.len() < bytes.len() {
            return Prerendered {
                position,
                bytes: compressed,
                compressed: true,
                gnu: !compression.is_gabi(),
            };
        }
    }
    Prerendered {
        position,
        bytes,
        compressed: false,
        gnu: false,
    }
}

fn write_chunk<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    chunk: Chunk,
    out: &mut [u8],
) -> Result<()> {
    let addresses = input.addresses;
    let layout = addresses.layout;
    match chunk {
        Chunk::FileHeader => write_file_header(input, out),
        Chunk::ProgramHeaders => write_program_headers::<F>(layout, out),
        Chunk::SectionHeaders => write_section_headers_as::<F>(layout, out),
        Chunk::Shstrtab => {
            if let Some(dest) = out.get_mut(..layout.shstrtab.len()) {
                dest.copy_from_slice(&layout.shstrtab);
            }
            Ok(())
        }
        Chunk::Symtab => {
            write_symtab(input.symtab, addresses, input.linker, input.options, out);
            Ok(())
        }
        Chunk::Strtab => {
            write_strtab(input.symtab, &addresses.refs, out);
            Ok(())
        }
        Chunk::Merge(group) => addresses
            .merged
            .merged
            .write_group(group as usize, out)
            .map_err(Error::from),
        Chunk::MergePart(group, offset) => addresses
            .merged
            .merged
            .write_group_part(group as usize, offset, out)
            .map_err(Error::from),
        Chunk::Synthetic(kind) => write_synthetic(input, kind, out),
        Chunk::TocGot(group) => {
            write_toc_got(input, group, out);
            Ok(())
        }
        Chunk::EmitRelocs(target) => super::emit::write(input, target, out),
        Chunk::Prerendered(index) => {
            if let Some(prerendered) = input.prerendered.get(index) {
                copy_into(out, &prerendered.bytes);
            }
            Ok(())
        }
        Chunk::Input(id) => write_input(input, id, out),
        Chunk::PaddedInput(id, pad) => {
            let content = out.len().saturating_sub(pad as usize);
            let (section, padding) = out.split_at_mut(content);
            input.context.arch.write_nops(padding);
            write_input(input, id, section)
        }
        Chunk::Fill(position, index) => {
            let pattern = layout
                .sections
                .get(position as usize)
                .and_then(|s| s.fills.get(index as usize))
                .and_then(|&(_, _, pattern)| layout.fill_patterns.get(pattern as usize));
            if let Some(pattern) = pattern
                && !pattern.is_empty()
            {
                for (slot, byte) in out.iter_mut().zip(pattern.iter().cycle()) {
                    *slot = *byte;
                }
            }
            Ok(())
        }
        Chunk::Nop => {
            input.context.arch.write_nops(out);
            Ok(())
        }
        Chunk::Patches(position, index) => write_patches(input, position, index, out),
        Chunk::Data(position, index) => {
            if let Some((_, bytes)) = layout
                .sections
                .get(position as usize)
                .and_then(|s| s.data.get(index as usize))
            {
                copy_into(out, bytes);
            }
            Ok(())
        }
    }
}

fn write_file_header<F: ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    out: &mut [u8],
) -> Result<()> {
    let layout = input.addresses.layout;
    let too_small = || Error::Internal("header chunk too small".into());
    let ehdr_size = usize::try_from(layout.kind.ehdr_size()).unwrap_or(64);
    let header = out.get_mut(..ehdr_size).ok_or_else(too_small)?;
    let pic = input.addresses.synth.mode.is_some_and(|m| m.pic);
    let phoff = if layout.segments.is_empty() {
        0
    } else {
        layout.phoff
    };
    let phnum = u16::try_from(layout.segments.len())
        .map_err(|_| Error::Limit("too many program headers".into()))?;
    let shnum = layout.sections.len().saturating_add(1);
    let (shnum_field, shstrndx) = match u16::try_from(shnum) {
        Ok(n) if n < 0xff00 => (n, u16::try_from(layout.sections.len()).unwrap_or(0)),
        _ => (0, 0xffff),
    };
    let file_header = FileHeader {
        class: F::CLASS,
        data: <F::Endian as Endian>::ELF_DATA,
        ident_version: 1, // EV_CURRENT
        os_abi: if super::synth::gnu_osabi(input.addresses.refs.files, input.addresses.synth) {
            crate::elf::read::consts::ELFOSABI_GNU
        } else {
            crate::elf::read::consts::ELFOSABI_NONE
        },
        abi_version: 0,
        e_type: if pic { ET_DYN } else { ET_EXEC },
        e_machine: input.context.arch.output_machine(input.options),
        e_version: 1,
        e_entry: input.entry,
        e_phoff: phoff,
        e_shoff: layout.shoff,
        e_flags: input.context.arch.output_flags(input.addresses.refs.files)
            | if input.context.arch.is_arm() {
                arch::arm::be8::output_flags::<F>(input.options)
            } else {
                0
            },
        e_ehsize: 0,
        e_phentsize: 0,
        e_shentsize: 0,
        e_phnum: phnum,
        e_shnum: shnum_field,
        e_shstrndx: shstrndx,
    };
    header.copy_from_slice(F::encode_ehdr(&file_header).as_bytes());
    Ok(())
}

fn write_program_headers<F: ElfFormat>(layout: &Layout<'_>, out: &mut [u8]) -> Result<()> {
    let size = <F::Phdr as RawRecord>::SIZE;
    for (segment, entry) in layout
        .segments
        .iter()
        .zip(out.chunks_exact_mut(size.max(1)))
    {
        let header = ProgramHeader {
            p_type: segment.p_type,
            p_flags: segment.flags,
            p_offset: segment.offset,
            p_vaddr: segment.vaddr,
            p_paddr: segment.paddr.unwrap_or(segment.vaddr),
            p_filesz: segment.filesz,
            p_memsz: segment.memsz,
            p_align: segment.align,
        };
        entry.copy_from_slice(F::encode_phdr(&header).as_bytes());
    }
    Ok(())
}

fn write_section_headers_as<F: ElfFormat>(layout: &Layout<'_>, out: &mut [u8]) -> Result<()> {
    out.fill(0);
    let size = <F::Shdr as RawRecord>::SIZE;
    let shnum = layout.sections.len().saturating_add(1);
    if u16::try_from(shnum).map_or(true, |n| n >= 0xff00)
        && let Some(first) = out.get_mut(..size)
    {
        // Extended numbering: section 0 holds the count and the index.
        let header = SectionHeader {
            sh_size: u64::try_from(shnum).unwrap_or(0),
            sh_link: u32::try_from(layout.sections.len()).unwrap_or(0),
            ..SectionHeader::default()
        };
        first.copy_from_slice(F::encode_shdr(&header).as_bytes());
    }
    let entries = out.get_mut(size..).unwrap_or_default();
    for (section, entry) in layout
        .sections
        .iter()
        .zip(entries.chunks_exact_mut(size.max(1)))
    {
        // libelf refuses to update a file with a section whose size is not a
        // multiple of its entry size, and with it `debugedit`, which rpm and
        // debhelper run on every binary. Sections of fixed-size entries after
        // a header of another size (`.plt`) have no entry size then.
        let entsize = match section.size.checked_rem(section.entsize) {
            Some(rest) if rest != 0 && section.flags & SHF_MERGE == 0 => 0,
            _ => section.entsize,
        };
        let header = SectionHeader {
            sh_name: section.name_offset,
            sh_type: section.sh_type,
            sh_flags: section.flags,
            sh_addr: section.addr,
            sh_offset: section.offset,
            sh_size: section.size,
            sh_link: section.link,
            sh_info: section.info,
            sh_addralign: section.align,
            sh_entsize: entsize,
        };
        entry.copy_from_slice(F::encode_shdr(&header).as_bytes());
    }
    Ok(())
}

fn copy_into(out: &mut [u8], bytes: &[u8]) {
    if let Some(dest) = out.get_mut(..bytes.len()) {
        dest.copy_from_slice(bytes);
    }
}

fn write_synthetic<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    kind: Synthetic,
    out: &mut [u8],
) -> Result<()> {
    write_synthetic_as::<F>(input, kind, out)
}

fn write_synthetic_as<F: ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    kind: Synthetic,
    out: &mut [u8],
) -> Result<()> {
    let addresses = input.addresses;
    let synth = addresses.synth;
    let plan = input.dynamic;
    match kind {
        Synthetic::None
        | Synthetic::EhFrameEnd
        | Synthetic::Common
        | Synthetic::TlsCommon
        | Synthetic::DynBss => {}
        Synthetic::DynRelro => out.fill(0),
        Synthetic::AndroidMemtag => {
            if let Some(request) = synth.memtag {
                request.write_note::<F::Endian>(out);
            }
        }
        Synthetic::BuildId => {
            write_build_id_header::<F::Endian>(out, synth.build_id.unwrap_or(0));
        }
        Synthetic::Aarch64Attributes => {
            if let Some(data) = &synth.aarch64_attributes {
                copy_into(out, data);
            }
        }
        Synthetic::GnuProperty => {
            if let Some(note) = &synth.property_note {
                copy_into(out, note);
            }
        }
        Synthetic::Interp => {
            if let Some(interp) = &synth.interp {
                copy_into(out, interp);
            }
        }
        Synthetic::Comment => copy_into(out, &super::synth::comment()),
        Synthetic::DynStr => copy_into(out, &plan.dynstr),
        Synthetic::GnuHash => copy_into(out, &plan.gnu_hash),
        Synthetic::Hash => copy_into(out, &plan.sysv_hash),
        Synthetic::VerNeed => copy_into(out, &plan.verneed),
        Synthetic::VerDef => copy_into(out, &plan.verdef),
        Synthetic::VerSym => {
            for (value, slot) in plan
                .versym
                .iter()
                .zip(out.as_chunks_mut::<2>().0.iter_mut())
            {
                *slot = <F::Endian as Endian>::put_u16(*value);
            }
        }
        Synthetic::DynSym => dynsym::write_dynsym::<F>(plan, addresses, out),
        Synthetic::Dynamic => dynsym::write_dynamic::<F>(plan, addresses, out),
        Synthetic::RelaDyn => write_rela_dyn::<F>(input, out)?,
        Synthetic::RelrDyn => {
            // Words past the encoding (the section keeps the size layout
            // planned) are empty bitmaps, which the dynamic linker skips.
            let mut words = input.relr.iter().copied();
            #[allow(
                clippy::chunks_exact_to_as_chunks,
                reason = "the size is an associated constant, not a literal"
            )]
            for slot in out.chunks_exact_mut(<F::Word as RawRecord>::SIZE.max(1)) {
                slot.copy_from_slice(F::encode_word(words.next().unwrap_or(1)).as_bytes());
            }
        }
        Synthetic::Got => write_got::<F>(input, out),
        Synthetic::GotPlt => write_got_plt::<F>(input, out),
        Synthetic::Plt => {
            write_plt(input, out)?;
            // Arm's PLT is written little-endian; a big-endian output
            // needs its data, and without `--be8` its code, turned.
            if input.context.arch.is_arm() {
                arch::arm::be8::finish_plt::<F>(
                    out,
                    input.addresses.synth.dynamic(),
                    input.options,
                );
            }
        }
        Synthetic::PltSec => {
            let arch = synth.arch;
            let (base, ..) = addresses
                .layout
                .synthetic(Synthetic::PltSec)
                .unwrap_or_default();
            let size = arch.plt_sec_entry_size(synth.plt_flags());
            let step = usize::try_from(size).unwrap_or(16);
            let count = usize::try_from(synth.plt_entries()).unwrap_or(0);
            let mut owners = synth.plt.iter();
            for (index, entry) in out.chunks_exact_mut(step).enumerate().take(count) {
                let index64 = u64::try_from(index).unwrap_or(u64::MAX);
                let address = base.saturating_add(index64.saturating_mul(size));
                let slot = addresses.igot_address(index).unwrap_or(0);
                let mut flags = synth.plt_flags();
                let owner = owners.next();
                if flags.ppc64.localentry && arch == Arch::Ppc64 {
                    flags.keeps_toc = matches!(owner, Some(super::synth::Owner::Global(id))
                        if arch::ppc64::keeps_toc(&addresses.refs.global_target(id, false)));
                }
                arch.write_plt_jump(entry, address, slot, flags, addresses.got_base())
                    .map_err(|_| Error::Internal("PLT slot out of range".into()))?;
            }
            write_global_entries(addresses, out)?;
        }
        Synthetic::PltGot => {
            let arch = synth.arch;
            let (base, ..) = addresses
                .layout
                .synthetic(Synthetic::PltGot)
                .unwrap_or_default();
            let size = usize::try_from(arch.plt_got_entry_size(synth.plt_flags())).unwrap_or(8);
            for (index, owner) in synth.plt_got.iter().enumerate() {
                let start = index.saturating_mul(size);
                let Some(entry) = out.get_mut(start..start.saturating_add(size)) else {
                    break;
                };
                let address = base.saturating_add(u64::try_from(start).unwrap_or(0));
                let slot = addresses.got_address(owner).unwrap_or(0);
                arch.write_plt_jump(
                    entry,
                    address,
                    slot,
                    synth.plt_flags(),
                    addresses.got_base(),
                )
                .map_err(|_| Error::Internal("PLT GOT slot out of range".into()))?;
            }
        }
        Synthetic::RelaPlt => write_rela_plt::<F>(input, out),
        Synthetic::EhFrameHdr => {
            write_eh_frame_hdr::<F>(addresses, out);
        }
    }
    Ok(())
}

/// The value a GOT entry holds for `owner`, before dynamic relocation.
fn owner_value<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    owner: Owner,
) -> u64 {
    if let Some(address) = addresses.ifunc_address(owner) {
        return address;
    }
    symbol_value(addresses, owner)
}

/// Whether `owner`'s PLT entry is one nothing binds
/// ([`reloc::UNBOUND_PLT`]), left zero with its slot and relocation.
fn unbound_plt<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    owner: Option<Owner>,
) -> bool {
    matches!(owner, Some(Owner::Global(id))
        if addresses.refs.symbols.flags(id).contains(reloc::UNBOUND_PLT))
}

/// The address of `owner`'s symbol.
fn symbol_value<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    owner: Owner,
) -> u64 {
    match owner {
        Owner::Global(id) => addresses.globals.get(id.index()).copied().unwrap_or(0),
        Owner::Local { file, symbol } => addresses
            .refs
            .target(file as usize, symbol as usize)
            .and_then(|t| addresses.symbol_address(&t, 0))
            .map_or(0, |(s, _)| s),
    }
}

/// Encodes GOT entry `value` into `slot`, which is
/// [`Arch::got_entry_size`] bytes: the class's word, or 64 bits in an
/// ELF32 output (x32), where a thread pointer offset is sign-extended.
fn put_got_word<F: ElfFormat>(slot: &mut [u8], value: u64) {
    if F::WORD_SIZE == 4 && slot.len() == 8 {
        slot.copy_from_slice(&<F::Endian as crate::elf::read::Endian>::put_u64(value));
    } else {
        slot.copy_from_slice(F::encode_word(value).as_bytes());
    }
}

/// The words of `owner`'s GOT entry of `kind`: two, or one and `None`.
fn got_words<F: ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    owner: Owner,
    kind: GotKind,
) -> [Option<u64>; 2] {
    let synth = addresses.synth;
    let tls = addresses.layout.tls.unwrap_or_default();
    let mode = synth.mode;
    let rel = synth.arch.uses_rel();
    let dtv_offset = synth.arch.dtv_offset();
    let relocs = match mode {
        Some(mode) => got_slot_relocs(&addresses.refs, mode, owner, kind),
        None => [SlotReloc::None; 2],
    };
    let value = owner_value(addresses, owner);
    match kind {
        GotKind::Address => {
            let word = match relocs[0] {
                SlotReloc::Symbolic(_) => 0,
                _ => value,
            };
            [Some(word), None]
        }
        GotKind::TpOff => {
            let word = match relocs[0] {
                SlotReloc::None => value.wrapping_sub(tls.tp(synth.arch)),
                // `SHT_REL`: the offset in the module's block is the
                // addend, so it is in the word.
                SlotReloc::Module(_) if rel => value.wrapping_sub(tls.start),
                _ => 0,
            };
            [Some(word), None]
        }
        GotKind::TlsGd => {
            let dtpoff = value.wrapping_sub(tls.start).wrapping_sub(dtv_offset);
            let (module, offset) = match relocs {
                [SlotReloc::None, SlotReloc::None] => (1, dtpoff),
                [_, SlotReloc::None] => (0, dtpoff),
                [_, SlotReloc::Module(_)] if rel => (0, dtpoff),
                _ => (0, 0),
            };
            [Some(module), Some(offset)]
        }
        GotKind::TlsDesc => {
            // `SHT_REL`: the descriptor's argument word holds the
            // addend, the offset of a local variable in its block.
            let argument = match relocs[0] {
                SlotReloc::Module(_) if rel => value.wrapping_sub(tls.start),
                _ => 0,
            };
            let (first, second) = if synth.arch.tlsdesc_argument_first() {
                (argument, 0)
            } else {
                (0, argument)
            };
            [Some(first), Some(second)]
        }
        GotKind::DtpOff => {
            let word = match relocs[0] {
                SlotReloc::None => value.wrapping_sub(tls.start).wrapping_sub(dtv_offset),
                _ => 0,
            };
            [Some(word), None]
        }
        // The module-local pair (`R_ARM_TLS_LDM32` and the other
        // architectures' local-dynamic accesses): the module ID and a zero
        // offset. An executable is module 1, so only a shared object needs a
        // relocation to fill the first word, as in GNU ld and lld; qld does not
        // relax local-dynamic accesses on Arm, so an executable really reaches
        // this.
        GotKind::TlsLd => [
            Some(u64::from(!mode.is_some_and(|mode| mode.shared))),
            Some(0),
        ],
    }
}

/// Writes the GOT entries that PowerPC64 TOC group `number` has of its own.
fn write_toc_got<F: ElfFormat>(input: &WriteInput<'_, '_, '_, F>, number: u32, out: &mut [u8]) {
    let addresses = input.addresses;
    let Some(group) = addresses.synth.toc.group(number) else {
        return;
    };
    let size = F::WORD_SIZE;
    for (kind, owner, offset) in group.entries() {
        let Some(slots) = usize::try_from(offset)
            .ok()
            .and_then(|at| out.get_mut(at..))
        else {
            break;
        };
        for (slot, value) in slots
            .chunks_exact_mut(size)
            .zip(got_words(addresses, owner, kind).into_iter().flatten())
        {
            put_got_word::<F>(slot, value);
        }
    }
}

fn write_got<F: ElfFormat>(input: &WriteInput<'_, '_, '_, F>, out: &mut [u8]) {
    let addresses = input.addresses;
    let synth = addresses.synth;
    let Some((base, ..)) = addresses.layout.synthetic(Synthetic::Got) else {
        return;
    };
    let size64 = synth.arch.got_entry_size().max(1);
    let size = usize::try_from(size64).unwrap_or(8);
    let mut put = |address: u64, value: u64| {
        let start = address.wrapping_sub(base);
        if let Some(word) = usize::try_from(start)
            .ok()
            .and_then(|s| out.get_mut(s..s.checked_add(size)?))
        {
            put_got_word::<F>(word, value);
        }
    };
    // PowerPC64 keeps the TOC pointer's link-time value in the first
    // reserved word; s390x's three hold `_DYNAMIC` and the dynamic
    // linker's own words, which it fills in itself.
    if synth.got_header > 0 {
        let first = if matches!(synth.arch, Arch::S390x | Arch::AArch64) {
            addresses
                .layout
                .synthetic(Synthetic::Dynamic)
                .map_or(0, |(addr, ..)| addr)
        } else {
            addresses.got_base()
        };
        put(base, first);
    }
    synth.for_each_got_entry(&mut |word, owner, kind| {
        let address = base.wrapping_add(word.wrapping_mul(size64));
        for (address, value) in [address, address.wrapping_add(size64)]
            .into_iter()
            .zip(got_words(addresses, owner, kind))
        {
            if let Some(value) = value {
                put(address, value);
            }
        }
    });
}

fn write_got_plt<F: ElfFormat>(input: &WriteInput<'_, '_, '_, F>, out: &mut [u8]) {
    let addresses = input.addresses;
    let synth = addresses.synth;
    let size = usize::try_from(synth.arch.got_entry_size())
        .unwrap_or(8)
        .max(1);
    let reserved = usize::try_from(synth.got_plt_reserved).unwrap_or(0);
    if synth.arch.got_plt_slot_words() != 1 {
        // PowerPC64 ELFv1: function descriptors, which the dynamic linker
        // fills (`JMP_SLOT`, or `JMP_IREL` for an IFUNC), as it does its
        // own three words. GNU ld's `.plt` has no contents at all.
        out.fill(0);
        return;
    }
    if synth.dynamic() {
        if synth.arch.got_plt_holds_dynamic()
            && let Some(first) = out.get_mut(..size)
        {
            let dynamic = addresses
                .layout
                .synthetic(Synthetic::Dynamic)
                .map_or(0, |(addr, ..)| addr);
            put_got_word::<F>(first, dynamic);
        }
        let slots = out.chunks_exact_mut(size).skip(reserved);
        for (index, (owner, slot)) in synth
            .plt
            .iter()
            .chain(synth.iplt.iter())
            .zip(slots)
            .enumerate()
        {
            let index64 = u64::try_from(index).unwrap_or(u64::MAX);
            let value = if synth.iplt.index(owner).is_some() {
                symbol_value(addresses, owner)
            } else if unbound_plt(addresses, Some(owner)) {
                0
            } else {
                let lazy = addresses.lazy_plt_address(index64).unwrap_or(0);
                let plt = addresses
                    .layout
                    .synthetic(Synthetic::Plt)
                    .map_or(0, |(addr, ..)| addr);
                synth.arch.lazy_slot_value(plt, lazy, synth.plt_flags())
            };
            put_got_word::<F>(slot, value);
        }
        return;
    }
    let slots = out.chunks_exact_mut(size).skip(reserved);
    for (owner, entry) in synth.iplt.iter().zip(slots) {
        // Filled by IRELATIVE at startup; hold the resolver address
        // meanwhile, as GNU ld does.
        let value = symbol_value(addresses, owner);
        put_got_word::<F>(entry, value);
    }
}

/// Writes the global entry stubs ([`Synth::global_entries`]) into `out`, the
/// part they are in after the call stubs.
///
/// [`Synth::global_entries`]: crate::elf::synth::Synth::global_entries
fn write_global_entries<F: ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    out: &mut [u8],
) -> Result<()> {
    let synth = addresses.synth;
    if synth.global_entries.is_empty() {
        return Ok(());
    }
    let range = || Error::Internal("PLT slot out of range of its global entry stub".into());
    let size = usize::try_from(synth.arch.global_entry_size())
        .unwrap_or(16)
        .max(1);
    let start = usize::try_from(synth.global_entries_offset()).map_err(|_| range())?;
    let stubs = out.get_mut(start..).ok_or_else(range)?;
    for (owner, stub) in synth
        .global_entries
        .iter()
        .zip(stubs.chunks_exact_mut(size))
    {
        let address = addresses.global_entry_address(owner).ok_or_else(range)?;
        let slot =
            super::values::plt_slot_address(synth, addresses.layout, owner).ok_or_else(range)?;
        synth
            .arch
            .write_global_entry(stub, address, slot)
            .map_err(|_| range())?;
    }
    Ok(())
}

fn write_plt<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    out: &mut [u8],
) -> Result<()> {
    let addresses = input.addresses;
    let synth = addresses.synth;
    let arch = synth.arch;
    let flags = synth.plt_flags();
    let (base, ..) = addresses
        .layout
        .synthetic(Synthetic::Plt)
        .unwrap_or_default();
    let range = || Error::Internal("PLT slot out of range".into());
    if !synth.dynamic() {
        let size = arch.iplt_entry_size(flags);
        let step = usize::try_from(size).unwrap_or(16);
        for (index, entry) in out
            .chunks_exact_mut(step)
            .enumerate()
            .take(synth.iplt.len())
        {
            let stub = base.saturating_add(u64::try_from(index).unwrap_or(0).saturating_mul(size));
            let slot = addresses.igot_address(index).unwrap_or(0);
            arch.write_iplt(entry, stub, slot, flags, addresses.got_base())
                .map_err(|_| range())?;
        }
        write_global_entries(addresses, out)?;
        return Ok(());
    }
    // s390x's header reaches the dynamic linker's words from the GOT
    // pointer, which is not `.got.plt` when `.got` comes first.
    let got_plt = if arch == Arch::S390x {
        addresses.got_base()
    } else {
        addresses
            .layout
            .synthetic(Synthetic::GotPlt)
            .map_or(0, |(addr, ..)| addr)
    };
    let header_size = usize::try_from(arch.plt_header_size(flags)).unwrap_or(16);
    let Some((header, rest)) = out.split_at_mut_checked(header_size) else {
        return Ok(());
    };
    arch.write_plt_header(header, base, got_plt, flags)
        .map_err(|_| range())?;
    // Entries are of one size, except PowerPC64 ELFv1's
    // ([`Arch::plt_entries_size`]).
    let offset = |index: u64| usize::try_from(arch.plt_entries_size(index, flags)).ok();
    let mut owners = synth.plt.iter();
    for index in 0..usize::try_from(synth.plt_entries()).unwrap_or(0) {
        let owner = owners.next();
        let index64 = u64::try_from(index).unwrap_or(u64::MAX);
        let Some(entry) = offset(index64)
            .zip(offset(index64.saturating_add(1)))
            .and_then(|(start, end)| rest.get_mut(start..end))
        else {
            break;
        };
        if unbound_plt(addresses, owner) {
            entry.fill(0);
            continue;
        }
        let address = addresses.lazy_plt_address(index64).unwrap_or(0);
        let slot = addresses.igot_address(index).unwrap_or(0);
        let reloc_index = u32::try_from(index).map_err(|_| range())?;
        arch.write_plt_entry(entry, address, slot, reloc_index, base, flags)
            .map_err(|_| range())?;
    }
    Ok(())
}

/// The size of one dynamic relocation entry: `Elf_Rel` where the
/// architecture uses `SHT_REL`, else `Elf_Rela`.
fn dyn_entry_size<F: ElfFormat>(arch: Arch) -> usize {
    if arch.uses_rel() {
        <F::Rel as RawRecord>::SIZE
    } else {
        <F::Rela as RawRecord>::SIZE
    }
}

/// Encodes a dynamic relocation into `out`, an entry of
/// [`dyn_entry_size`]: an `Elf_Rel` (its addend is in the word it
/// relocates) or an `Elf_Rela`.
fn put_rela<F: ElfFormat>(out: &mut [u8], offset: u64, symbol: u32, r_type: u32, addend: i64) {
    let rel = crate::elf::read::Relocation {
        offset,
        symbol,
        r_type,
        addend,
    };
    if out.len() == <F::Rel as RawRecord>::SIZE {
        out.copy_from_slice(F::encode_rel(&rel).as_bytes());
    } else if let Some(entry) = out.get_mut(..<F::Rela as RawRecord>::SIZE) {
        entry.copy_from_slice(F::encode_rela(&rel).as_bytes());
    }
}

fn write_rela_plt<F: ElfFormat>(input: &WriteInput<'_, '_, '_, F>, out: &mut [u8]) {
    let addresses = input.addresses;
    let synth = addresses.synth;
    let irelative = synth.arch.dyn_reloc(DynKind::Irelative);
    let entry_size = dyn_entry_size::<F>(synth.arch).max(1);
    if !synth.dynamic() {
        for (index, (owner, entry)) in synth
            .iplt
            .iter()
            .zip(out.chunks_exact_mut(entry_size))
            .enumerate()
        {
            let slot = addresses.igot_address(index).unwrap_or(0);
            let resolver = symbol_value(addresses, owner);
            put_rela::<F>(entry, slot, 0, irelative, resolver as i64);
        }
        return;
    }
    let mark_plt = input.options.mark_plt && synth.arch.has_mark_plt();
    for (index, (owner, entry)) in synth
        .plt
        .iter()
        .chain(synth.iplt.iter())
        .zip(out.chunks_exact_mut(entry_size))
        .enumerate()
    {
        let slot = addresses.igot_address(index).unwrap_or(0);
        match owner {
            _ if unbound_plt(addresses, Some(owner)) => entry.fill(0),
            Owner::Global(id) if synth.iplt.index(owner).is_none() => {
                put_rela::<F>(
                    entry,
                    slot,
                    input.dynamic.index_of(id),
                    synth.arch.dyn_reloc(DynKind::JumpSlot),
                    if mark_plt {
                        marked_jump(addresses, owner)
                    } else {
                        0
                    },
                );
            }
            _ => {
                let resolver = symbol_value(addresses, owner);
                put_rela::<F>(entry, slot, 0, irelative, resolver as i64);
            }
        }
    }
}

/// `-z mark-plt`: the address of the indirect jump in `owner`'s PLT entry,
/// which the dynamic linker may turn into a direct one. It follows the
/// landing pad (`endbr64`) of a `.plt.sec` entry.
fn marked_jump<F: ElfFormat>(addresses: &Addresses<'_, '_, F>, owner: Owner) -> i64 {
    let pad = match addresses.layout.synthetic(Synthetic::PltSec) {
        Some(_) => 4,
        None => 0,
    };
    let entry = addresses.plt_address(owner).unwrap_or(0);
    entry.wrapping_add(pad) as i64
}

/// One dynamic relocation before it is encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DynReloc {
    /// Sort class: relative relocations first, `IRELATIVE` last.
    class: u8,
    symbol: u32,
    pub(super) offset: u64,
    pub(super) r_type: u32,
    pub(super) addend: i64,
}

fn dyn_reloc(arch: Arch, offset: u64, symbol: u32, kind: DynKind, addend: i64) -> DynReloc {
    let class = match kind {
        DynKind::Relative => 0,
        DynKind::Irelative => 2,
        _ => 1,
    };
    DynReloc {
        class,
        symbol,
        offset,
        r_type: arch.dyn_reloc(kind),
        addend,
    }
}

/// Which records the caller needs. RELR layout may run several times.
/// It needs offsets alone, before addends and symbol indices are final.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Selection {
    Unpacked,
    PackedPlaces,
    Report,
}

impl Selection {
    fn includes(self, packable: bool, relr: bool) -> bool {
        match self {
            Self::Unpacked => !(relr && packable),
            Self::PackedPlaces => packable,
            Self::Report => true,
        }
    }

    fn sections(self, scan: &ScanResult, relr: bool) -> Vec<(usize, u32)> {
        scan.files
            .iter()
            .enumerate()
            .flat_map(|(file, scan)| {
                scan.dyn_sections.iter().filter_map(move |d| {
                    let wanted = match self {
                        Self::Unpacked => !relr || d.symbolic != 0 || d.relative != d.packable,
                        Self::PackedPlaces => d.packable != 0,
                        Self::Report => d.relative != 0,
                    };
                    wanted.then_some((file, d.section))
                })
            })
            .collect()
    }
}

/// Visit GOT relocations, including the per-TOC copies on PowerPC64.
fn visit_got_relocs<F: ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    plan: &DynamicPlan,
    selection: Selection,
    mut visit: impl FnMut(DynReloc, Owner),
) {
    let synth = addresses.synth;
    let refs = &addresses.refs;
    let Some(mode) = synth.mode else { return };
    let arch = synth.arch;
    let tls = addresses.layout.tls.unwrap_or_default();
    let mut entry = |owner: Owner, kind: GotKind, address: u64| {
        for (word, reloc) in got_slot_relocs(refs, mode, owner, kind)
            .into_iter()
            .enumerate()
        {
            if !selection.includes(reloc == SlotReloc::Relative, synth.relr) {
                continue;
            }
            let at = address.wrapping_add(if word == 0 { 0 } else { arch.got_entry_size() });
            let record = match reloc {
                SlotReloc::None => continue,
                SlotReloc::Relative => {
                    let value = if selection == Selection::PackedPlaces {
                        0
                    } else {
                        owner_value(addresses, owner)
                    };
                    dyn_reloc(arch, at, 0, DynKind::Relative, value as i64)
                }
                SlotReloc::Symbolic(dyn_kind) => {
                    let symbol = match owner {
                        Owner::Global(id) => plan.index_of(id),
                        Owner::Local { .. } => 0,
                    };
                    dyn_reloc(arch, at, symbol, dyn_kind, 0)
                }
                SlotReloc::Module(dyn_kind) => {
                    let addend = if dyn_kind == DynKind::DtpMod {
                        0
                    } else {
                        owner_value(addresses, owner).wrapping_sub(tls.start) as i64
                    };
                    dyn_reloc(arch, at, 0, dyn_kind, addend)
                }
            };
            visit(record, owner);
        }
    };
    let got = addresses
        .layout
        .synthetic(Synthetic::Got)
        .map_or(0, |(addr, ..)| addr);
    synth.for_each_got_entry(&mut |word, owner, kind| {
        let address = got.wrapping_add(word.wrapping_mul(arch.got_entry_size()));
        entry(owner, kind, address);
    });
    // The copies a PowerPC64 TOC group has of its own.
    for (number, group) in synth.toc.iter() {
        let start = addresses.toc_got_address(number).unwrap_or(0);
        for (kind, owner, offset) in group.entries() {
            entry(owner, kind, start.wrapping_add(offset));
        }
    }
}

/// `-z report-relative-reloc` after layout has converged. Visit each
/// source once in input order, including packed records and GOT slots.
/// Keep names and source locations out of the writer's sort buffers.
pub(super) fn report_relative<F: ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    context: &Context,
    plan: &DynamicPlan,
    scan: &ScanResult,
    options: &LinkOptions,
    diagnostics: &dyn DiagnosticSink,
) {
    let refs = &addresses.refs;
    let arch = context.arch;
    let output = options.output_path();
    let output = output.to_string_lossy();
    let relative = arch.dyn_reloc(DynKind::Relative);
    let kind = arch.reloc_name(relative).unwrap_or("RELATIVE");
    let report = |record: DynReloc, owner: Owner, section: &str, source: &str| {
        if record.r_type != relative {
            return;
        }
        let name = match owner {
            Owner::Global(id) => refs.symbols.name(id).display().to_string(),
            Owner::Local { file, symbol } => {
                let file = file as usize;
                refs.target(file, symbol as usize).map_or_else(
                    || symbol_name(refs, file, symbol),
                    |target| cross_reference_name(refs, file, symbol, &target),
                )
            }
        };
        let addend = if arch.uses_rel() {
            String::new()
        } else {
            format!(", addend: {:#x}", record.addend as u64)
        };
        diagnostics.emit(Diagnostic::new(Severity::Note, format!(
            "{output}: {kind} (offset: {:#x}, info: {relative:#x}{addend}) against '{name}' for section '{section}' in {source}",
            record.offset
        )).order(record.offset));
    };
    for (file, section) in Selection::Report.sections(scan, addresses.synth.relr) {
        let Some(input) = refs.files.get(file) else {
            continue;
        };
        let Some(header) = input.object.as_ref().and_then(|o| o.section(section)) else {
            continue;
        };
        let source = input.display();
        let name = String::from_utf8_lossy(header.name);
        visit_section_relocs(
            addresses,
            context,
            plan,
            file,
            section,
            Selection::Report,
            |r, owner| report(r, owner, &name, &source),
        );
    }
    visit_got_relocs(addresses, plan, Selection::Report, |r, owner| {
        report(r, owner, ".got", &output)
    });
}

/// Dynamic relocations outside the PLT and RELR tables, unsorted.
pub(super) fn collect_dyn_relocs<F: ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    context: &Context,
    plan: &DynamicPlan,
    scan: &ScanResult,
) -> Vec<DynReloc> {
    let synth = addresses.synth;
    if synth.mode.is_none() {
        return Vec::new();
    }
    let arch = context.arch;
    let mut relocs = Vec::with_capacity(usize::try_from(synth.rela_dyn_count()).unwrap_or(0));
    visit_got_relocs(addresses, plan, Selection::Unpacked, |r, _| relocs.push(r));
    if !arch.irelative_in_rela_plt() {
        let first = synth.plt.len();
        for (index, owner) in synth.iplt.iter().enumerate() {
            let slot = addresses
                .igot_address(first.saturating_add(index))
                .unwrap_or(0);
            let resolver = symbol_value(addresses, owner);
            relocs.push(dyn_reloc(
                arch,
                slot,
                0,
                DynKind::Irelative,
                resolver as i64,
            ));
        }
    }
    for copy in &synth.copies {
        let address = addresses
            .globals
            .get(copy.symbol.index())
            .copied()
            .unwrap_or(0);
        relocs.push(dyn_reloc(
            arch,
            address,
            plan.index_of(copy.symbol),
            DynKind::Copy,
            0,
        ));
    }
    collect_sections(
        addresses,
        context,
        plan,
        scan,
        Selection::Unpacked,
        &mut relocs,
        |r| r,
    );
    relocs
}

fn write_rela_dyn<F: ElfFormat>(input: &WriteInput<'_, '_, '_, F>, out: &mut [u8]) -> Result<()> {
    let synth = input.addresses.synth;
    let mut relocs = collect_dyn_relocs(input.addresses, &input.context, input.dynamic, input.scan);
    let expected = usize::try_from(synth.rela_dyn_count()).unwrap_or(usize::MAX);
    if relocs.len() != expected {
        return Err(Error::Internal(format!(
            "dynamic relocation count changed after planning ({expected} planned, {} made)",
            relocs.len()
        )));
    }
    relocs.par_sort_unstable();
    let entry_size = dyn_entry_size::<F>(synth.arch).max(1);
    for (reloc, entry) in relocs.iter().zip(out.chunks_exact_mut(entry_size)) {
        put_rela::<F>(
            entry,
            reloc.offset,
            reloc.symbol,
            reloc.r_type,
            reloc.addend,
        );
    }
    Ok(())
}

/// The addresses of the relative relocations `.relr.dyn` holds, sorted.
#[must_use]
pub fn relr_addresses<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    context: &Context,
    plan: &DynamicPlan,
    scan: &ScanResult,
) -> Vec<u64> {
    let synth = addresses.synth;
    if synth.mode.is_none() {
        return Vec::new();
    }
    let mut places = Vec::with_capacity(usize::try_from(synth.relr_count()).unwrap_or(0));
    let selection = Selection::PackedPlaces;
    visit_got_relocs(addresses, plan, selection, |r, _| places.push(r.offset));
    collect_sections(
        addresses,
        context,
        plan,
        scan,
        selection,
        &mut places,
        |r| r.offset,
    );
    places.par_sort_unstable();
    places.dedup();
    places
}

/// Encodes sorted, even relocation addresses as `SHT_RELR` words: an
/// address entry, then bitmaps of the following 63 words, repeatedly.
#[must_use]
pub fn encode_relr(places: &[u64], kind: ElfKind) -> Vec<u64> {
    let word = kind.word_size();
    // One address bit, then one bitmap bit per following word.
    let bits = word.saturating_mul(8).saturating_sub(1);
    let span = bits.saturating_mul(word);
    let mut words = Vec::new();
    let mut i = 0usize;
    while let Some(&start) = places.get(i) {
        words.push(start);
        let mut base = start.wrapping_add(word);
        i = i.saturating_add(1);
        loop {
            let mut bitmap = 0u64;
            while let Some(&place) = places.get(i) {
                let delta = place.wrapping_sub(base);
                if place < base || delta >= span || delta.checked_rem(word) != Some(0) {
                    break;
                }
                bitmap |= 1u64 << delta.checked_div(word).unwrap_or(0);
                i = i.saturating_add(1);
            }
            if bitmap == 0 {
                break;
            }
            words.push((bitmap << 1) | 1);
            base = base.wrapping_add(span);
        }
    }
    words
}

/// Share one buffer across a batch of sections. Many contain just one
/// relocated pointer. With only one section, or on one thread, append
/// directly to the result to avoid a second large allocation and copy.
fn collect_sections<F: ElfFormat, T: Send>(
    addresses: &Addresses<'_, '_, F>,
    context: &Context,
    plan: &DynamicPlan,
    scan: &ScanResult,
    selection: Selection,
    result: &mut Vec<T>,
    project: impl Fn(DynReloc) -> T + Sync,
) {
    let sections = selection.sections(scan, addresses.synth.relr);
    let append = |out: &mut Vec<T>, batch: &[(usize, u32)]| {
        for &(file, section) in batch {
            visit_section_relocs(
                addresses,
                context,
                plan,
                file,
                section,
                selection,
                |r, _| out.push(project(r)),
            );
        }
    };
    let threads = rayon::current_num_threads();
    if sections.len() <= 1 || threads == 1 {
        append(result, &sections);
        return;
    }
    let size = sections
        .len()
        .div_ceil(threads.saturating_mul(4).max(1))
        .clamp(1, 64);
    let batches: Vec<Vec<T>> = sections
        .par_chunks(size)
        .map(|batch| {
            let mut out = Vec::new();
            append(&mut out, batch);
            out
        })
        .collect();
    for batch in batches {
        result.extend(batch);
    }
}

/// The dynamic relocations of section `section` of `file`, by re-running
/// the scan's decisions.
fn visit_section_relocs<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    context: &Context,
    plan: &DynamicPlan,
    file_index: usize,
    section_index: u32,
    selection: Selection,
    mut visit: impl FnMut(DynReloc, Owner),
) {
    let refs = &addresses.refs;
    let Some(object) = refs.files.get(file_index).and_then(|f| f.object.as_ref()) else {
        return;
    };
    let Some(section) = object.section(section_index) else {
        return;
    };
    let Some(id) = refs.sections.id(file_index, section_index) else {
        return;
    };
    // Merged pieces and code linker relaxation shrank (RISC-V) move
    // offsets; other sections keep them.
    let moved = refs.sections.kind_in(file_index, section_index) == Some(SectionKind::Merge)
        || !addresses.layout.relax.is_empty();
    let data = if section.kind == SectionKind::Merge || section.is_nobits() {
        &[][..]
    } else {
        object.section_data(section).unwrap_or_default()
    };
    let Some(Ok(Some(relocations))) = object
        .section(section.relocs)
        .map(|r| object.elf.relocation_section(section.relocs, &r.header))
    else {
        return;
    };
    let arch = context.arch;
    let base = addresses.section_address(id).unwrap_or(0);
    let Some(targets) = refs.for_file(file_index) else {
        return;
    };
    let mut skip = false;
    let mut dead_descriptors = arch::ppc64_elfv1::DeadDescriptors::new(arch, section.name);
    arch::for_each_relocation!(arch, relocations.relocations, data, |rel| {
        if skip {
            skip = false;
            continue;
        }
        let Some(target) = targets.target(rel.symbol as usize) else {
            continue;
        };
        if dead_descriptors.skips(refs, &target, &rel) {
            continue;
        }
        let flags = target
            .global
            .map_or(SymbolFlags::EMPTY, |id| refs.symbols.flags(id));
        let Ok(decision) =
            reloc::decide::<F>(context, &rel, data, &target, flags, section.header.sh_flags)
        else {
            continue;
        };
        skip = decision.class.skip_next;
        if decision.problem.is_some() {
            continue;
        }
        if decision.dynamic == Dynamic::None {
            continue;
        }
        let packable = decision.dynamic == Dynamic::Relative
            && reloc::packable(section.alignment(), rel.offset);
        if !selection.includes(packable, addresses.synth.relr) {
            continue;
        }
        let owner = Addresses::<F>::owner(&target, file_index, rel.symbol);
        let place = if moved {
            addresses
                .section_offset_address(file_index, section_index, rel.offset)
                .unwrap_or(0)
        } else {
            base.wrapping_add(rel.offset)
        };
        match decision.dynamic {
            Dynamic::None => {}
            Dynamic::Relative => {
                let value = if selection == Selection::PackedPlaces {
                    0
                } else if decision.class.kind == Kind::GotBase
                    || addresses.synth.toc.is_toc_symbol(&target)
                {
                    let owner = toc_owner(addresses, file_index, section_index, &rel);
                    addresses.toc_base(owner).wrapping_add_signed(rel.addend)
                } else {
                    let (s, a) = target_value(addresses, &target, owner, rel.addend);
                    let st_other = || entry_st_other(&target);
                    s.wrapping_add_signed(a)
                        .wrapping_add(context.arch.entry_offset(rel.r_type, st_other))
                };
                visit(
                    dyn_reloc(arch, place, 0, DynKind::Relative, value as i64),
                    owner,
                );
            }
            Dynamic::Symbolic(dyn_kind) => {
                let symbol = target.global.map_or(0, |id| plan.index_of(id));
                visit(dyn_reloc(arch, place, symbol, dyn_kind, rel.addend), owner);
            }
        }
    });
}

/// The file whose TOC pointer relocation `rel` of section `section` of
/// `file` stands for: that file, or in the PowerPC64 ELFv1 ABI the one of a
/// descriptor's function, which `--icf` can have folded into another's.
fn toc_owner<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    file: usize,
    section: u32,
    rel: &crate::elf::read::Relocation,
) -> usize {
    if addresses.synth.toc.is_empty() || addresses.synth.arch != Arch::Ppc64Be {
        return file;
    }
    arch::ppc64_elfv1::descriptor_toc_file(&addresses.refs, file, section, rel)
}

/// The `st_other` that tells where the local entry point is from the
/// address of `target`: 0 for an IFUNC, whose address is a stub's, with one
/// entry point, while the symbol's `st_other` is about its resolver.
fn entry_st_other(target: &super::refs::Target) -> u8 {
    if target.is_ifunc() {
        return 0;
    }
    target.raw.map_or(0, |raw| raw.st_other)
}

/// `(S, A)` for a relocation: IFUNCs resolve to their PLT stub, calls to
/// preemptible symbols to their PLT entry.
fn target_value<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    target: &super::refs::Target,
    owner: Owner,
    addend: i64,
) -> (u64, i64) {
    let (mut s, a) = addresses
        .symbol_address(target, addend)
        .unwrap_or((0, addend));
    if target.is_ifunc()
        && let Some(address) = addresses.ifunc_address(owner)
    {
        s = address;
    }
    (s, a)
}

fn write_eh_frame_hdr<F: ElfFormat>(addresses: &Addresses<'_, '_, F>, out: &mut [u8]) {
    let layout = addresses.layout;
    let Some((hdr, ..)) = layout.synthetic(Synthetic::EhFrameHdr) else {
        return;
    };
    let eh_frame = layout.by_name(b".eh_frame").map_or(0, |s| s.addr);
    let mut table: Vec<(u64, u64)> = Vec::new();
    for section in &addresses.eh_frames.sections {
        let Some(start) = addresses.section_address(section.id) else {
            continue;
        };
        for record in &section.records {
            let (true, Some(_), Some(pc_begin)) = (record.live, record.cie, record.pc_begin) else {
                continue;
            };
            let Some(rel) = section.reloc(pc_begin as usize) else {
                continue;
            };
            let Some(target) = addresses.refs.target(section.file, rel.symbol as usize) else {
                continue;
            };
            let Some((s, a)) = addresses.symbol_address(&target, rel.addend) else {
                continue;
            };
            let location = s.wrapping_add_signed(a);
            table.push((location, start.wrapping_add(u64::from(record.out_offset))));
        }
    }
    table.sort_unstable();
    let rel32 = |value: u64, base: u64| -> [u8; 4] {
        <F::Endian as Endian>::put_u32(value.wrapping_sub(base) as u32)
    };
    let Some(head) = out.get_mut(..12) else {
        return;
    };
    head[0] = 1;
    head[1] = 0x1b; // DW_EH_PE_pcrel | DW_EH_PE_sdata4
    head[2] = 0x03; // DW_EH_PE_udata4
    head[3] = 0x3b; // DW_EH_PE_datarel | DW_EH_PE_sdata4
    head[4..8].copy_from_slice(&rel32(eh_frame, hdr.wrapping_add(4)));
    head[8..12].copy_from_slice(&<F::Endian as Endian>::put_u32(
        u32::try_from(table.len()).unwrap_or(0),
    ));
    let entries = out.get_mut(12..).unwrap_or_default();
    for ((location, fde), entry) in table.iter().zip(entries.as_chunks_mut::<8>().0.iter_mut()) {
        entry[0..4].copy_from_slice(&rel32(*location, hdr));
        entry[4..8].copy_from_slice(&rel32(*fde, hdr));
    }
}

/// Why a relocation's target section is not in the output, if it is not.
pub(crate) fn dead_target<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    target: &super::refs::Target,
) -> Option<DeadTarget> {
    let id = refs.target_section(target)?;
    if refs.sections.is_live(id) {
        return None;
    }
    Some(if refs.sections.resolve(id).is_some() {
        DeadTarget::Folded
    } else {
        DeadTarget::Discarded
    })
}

/// The Cortex-A53 erratum patches of input section `id`, which starts at
/// `base` and is `len` bytes long, as `(offset of the site, patch address)`.
fn erratum_patches<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    id: SectionId,
    base: u64,
    len: usize,
) -> Vec<(u64, u64)> {
    if !arch::aarch64_errata::enabled(input.options) {
        return Vec::new();
    }
    let layout = input.addresses.layout;
    let Some(output) = layout
        .section_shndx
        .get(id.index())
        .and_then(|&shndx| layout.output_of_shndx(shndx))
    else {
        return Vec::new();
    };
    let end = base.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
    arch::thunk::patches_in(&layout.thunks, output, base, end)
        .filter_map(|p| match p.patch {
            Some((section, offset)) if section == id => Some((offset, p.address)),
            _ => None,
        })
        .collect()
}

/// Writes input section `id`: its relocated contents, then the branches to
/// its Cortex-A53 erratum patches.
fn write_input<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    id: SectionId,
    out: &mut [u8],
) -> Result<()> {
    relocate_input(input, id, out)?;
    let base = input.addresses.section_address(id).unwrap_or(0);
    for (offset, patch) in erratum_patches(input, id, base, out.len()) {
        let site = base.wrapping_add(offset);
        let written = crate::arch::aarch64::erratum_branch(site, patch)
            .ok()
            .and_then(|branch| {
                crate::arch::aarch64::write_insn(out, usize::try_from(offset).ok()?, branch)
            });
        if written.is_none() {
            input.diagnostics.emit(Diagnostic::error(format!(
                "Cortex-A53 erratum patch at {patch:#x} is out of range of {site:#x}"
            )));
        }
    }
    Ok(())
}

/// Writes the Cortex-A53 erratum patches in the block that is data entry
/// `index` of the output section at `position` (one block per thunk pool
/// holding patches): each one is the relocated instruction it replaces,
/// and a branch back after it.
fn write_patches<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    position: u32,
    index: u32,
    out: &mut [u8],
) -> Result<()> {
    let addresses = input.addresses;
    let layout = addresses.layout;
    let Some(section) = layout.sections.get(position as usize) else {
        return Ok(());
    };
    let Some(&(offset, _)) = section.data.get(index as usize) else {
        return Ok(());
    };
    let start = section.addr.wrapping_add(offset);
    // The relocated sections are rebuilt here, since their own chunks may
    // not be written yet; relocation problems are reported by those.
    let quiet = Collect::new();
    let scratch_input = WriteInput {
        diagnostics: &quiet,
        ..*input
    };
    let mut scratch: Option<(SectionId, Vec<u8>)> = None;
    let end = start.saturating_add(u64::try_from(out.len()).unwrap_or(u64::MAX));
    let patches = arch::thunk::patches_in(&layout.thunks, section.output, 0, u64::MAX)
        .filter(|p| (start..end).contains(&p.address));
    for placed in patches {
        let Some((id, site_offset)) = placed.patch else {
            continue;
        };
        if scratch.as_ref().is_none_or(|(current, _)| *current != id) {
            let size = addresses
                .refs
                .sections
                .locate(id)
                .and_then(|(file, index)| {
                    let object = addresses.refs.files.get(file)?.object.as_ref()?;
                    object.section(index).map(|s| s.header.sh_size)
                })
                .and_then(|size| usize::try_from(size).ok())
                .unwrap_or(0);
            let mut bytes = vec![0u8; size];
            relocate_input(&scratch_input, id, &mut bytes)?;
            scratch = Some((id, bytes));
        }
        let moved = scratch.as_ref().and_then(|(_, bytes)| {
            crate::arch::aarch64::read_insn(bytes, usize::try_from(site_offset).ok()?)
        });
        let words = moved.and_then(|moved| {
            crate::arch::aarch64::erratum_patch(placed.address, placed.target, moved).ok()
        });
        let at = placed
            .address
            .checked_sub(start)
            .and_then(|at| usize::try_from(at).ok());
        match (words, at) {
            (Some([first, second]), Some(at)) => {
                crate::arch::aarch64::write_insn(out, at, first);
                crate::arch::aarch64::write_insn(out, at.saturating_add(4), second);
            }
            _ => input.diagnostics.emit(Diagnostic::error(format!(
                "Cortex-A53 erratum patch at {:#x} is out of range of {:#x}",
                placed.address, placed.target
            ))),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn relocate_input<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    id: SectionId,
    out: &mut [u8],
) -> Result<()> {
    let addresses = input.addresses;
    let refs = &addresses.refs;
    let (file_index, section_index) = refs
        .sections
        .locate(id)
        .ok_or_else(|| Error::Internal("unknown section in output".into()))?;
    let file = refs
        .files
        .get(file_index)
        .ok_or_else(|| Error::Internal("unknown file in output".into()))?;
    let object = file
        .object
        .as_ref()
        .ok_or_else(|| Error::Internal("unparsed file in output".into()))?;
    let section = object
        .section(section_index)
        .ok_or_else(|| Error::Internal("unknown section in output".into()))?;
    let data = object.section_data(section)?;
    let base = addresses.section_address(id).unwrap_or(0);

    if section.kind == SectionKind::EhFrame {
        let Some(eh) = addresses
            .eh_frames
            .find(id)
            .and_then(|i| addresses.eh_frames.sections.get(i))
        else {
            return Ok(());
        };
        return write_eh_frame(input, eh, base, out);
    }
    // PowerPC64: the merged `.gnu.attributes`, in the place of the first.
    if section.header.sh_type == SHT_GNU_ATTRIBUTES
        && let Some(output) = &addresses.synth.gnu_attributes
    {
        if output.first == id {
            let bytes = &output.merged.bytes;
            if let Some(dest) = out.get_mut(..bytes.len()) {
                dest.copy_from_slice(bytes);
            }
            for problem in &output.merged.warnings {
                input.diagnostics.emit(Diagnostic::warning(problem.clone()));
            }
            for problem in &output.merged.errors {
                input.diagnostics.emit(Diagnostic::error(problem.clone()));
            }
        }
        return Ok(());
    }
    // Arm branches interwork and go through thunks, and its exception
    // index and attributes are rebuilt.
    if input.context.arch.is_arm() {
        let section = super::arch::arm::apply::SectionWrite {
            id,
            file: file_index,
            index: section_index,
            section,
            data,
            base,
        };
        return super::arch::arm::apply::write_section(input, section, out);
    }
    // RISC-V relocations depend on each other and on linker relaxation.
    if input.context.arch.is_riscv() {
        let section = super::arch::riscv::apply::SectionWrite {
            id,
            file: file_index,
            index: section_index,
            section,
            data,
            base,
        };
        return super::arch::riscv::apply::write_section(input, section, out);
    }

    // LoongArch linker relaxation deletes and replaces instructions: the
    // section is copied with those edits applied, and each relocation then
    // writes where its instruction ended up ([`super::arch::shrink`]). So is
    // a PowerPC64 `.opd` that loses the descriptors of dead functions.
    let relax = if matches!(input.context.arch, Arch::LoongArch64 | Arch::Ppc64Be) {
        addresses.layout.relax.section(id)
    } else {
        None
    };
    match relax {
        Some(edits) => {
            super::arch::shrink::copy(data, edits, out, super::arch::loongarch::write_nops)
        }
        None => {
            if let Some(dest) = out.get_mut(..data.len()) {
                dest.copy_from_slice(data);
            }
        }
    }
    if section.relocs == 0 {
        return Ok(());
    }
    let relocations = object
        .section(section.relocs)
        .map(|r| object.elf.relocation_section(section.relocs, &r.header))
        .transpose()?
        .flatten();
    let Some(relocations) = relocations.map(|r| r.relocations) else {
        return Ok(());
    };
    let alloc = section.header.sh_flags & SHF_ALLOC != 0;
    let tombstone = if alloc {
        SectionTombstone::default()
    } else {
        input.tombstones.for_section(section.name)
    };
    let executable = input.context.mode.executable() || !input.context.mode.dynamic;
    let arch = input.context.arch;
    let order = file.position.raw();
    let tls = addresses.layout.tls.unwrap_or_default();
    let tp = tls.tp(arch);
    // PowerPC64: `.toc` entries this section takes the address of, whose
    // accesses keep going through the entry; found on first use.
    let pinned_toc: std::cell::OnceCell<Vec<(u32, u64)>> = std::cell::OnceCell::new();
    // Only a `NOCROSSREFS` list in a script prohibits references, so the
    // check is hoisted out of the loop: the call alone cost 0.7% of the
    // link's instructions on every relocation of every link.
    let nocrossrefs = !addresses.layout.nocrossrefs.is_empty();
    let Some(targets) = refs.for_file(file_index) else {
        return Ok(());
    };
    // The GOT base; in a PowerPC64 link with several TOC pointers or an
    // m68k link with several GOTs, this file's.
    let got_base = || addresses.toc_base(file_index);
    let many_tocs = !addresses.synth.toc.is_empty();
    let mut skip = false;
    let mut index = 0u32;
    // Only an architecture whose loop is the annotating one has edits, so
    // the other loops are compiled without them (`annotated` is a constant
    // in each).
    debug_assert!(relax.is_none() || arch.annotates());
    let mut dead_descriptors = arch::ppc64_elfv1::DeadDescriptors::new(arch, section.name);
    arch::for_each_relocation!(arch, relocations, data, |rel, annotated| {
        if skip {
            skip = false;
            continue;
        }
        // Where the relocation's instruction is in the output, and the
        // relocation a relaxed one takes: its place in the input, which the
        // classification reads, does not move.
        let mut at = rel.offset;
        let mut rel = rel;
        if annotated && let Some(edits) = relax {
            at = edits.map(at);
            let edit = edits.edit_of_index(index);
            index = index.wrapping_add(1);
            match edit.map(|e| e.rewrite) {
                Some(super::arch::shrink::Rewrite::Delete) => continue,
                Some(super::arch::shrink::Rewrite::Replace { r_type, .. }) => rel.r_type = r_type,
                _ => {}
            }
        }
        let report = |message: String| {
            input.diagnostics.emit(
                Diagnostic::error(message)
                    .at(location(refs, file_index, section_index, rel.offset))
                    .order(order),
            );
        };
        let Some(mut target) = targets.target(rel.symbol as usize) else {
            continue;
        };
        if arch == Arch::Ppc64Be && arch.is_branch(rel.r_type) {
            target = arch::ppc64_dot::called(refs, target);
        }
        // PowerPC64 ELFv1: the descriptor of a function that is not in
        // the output is not either, or stays zero; nor can it be referred
        // to, except from debug information.
        if dead_descriptors.skips(refs, &target, &rel) {
            continue;
        }
        let dead_function = dead_descriptors.names_dead(refs, &target, &rel);
        if nocrossrefs && let Some((from, to)) = prohibited_cross_reference(input, id, &target) {
            let name = cross_reference_name(refs, file_index, rel.symbol, &target);
            report(format!(
                "prohibited cross reference from {from} to `{name}' in {to}"
            ));
        }
        // DWARF has many absolute references to live sections. On
        // x86-64 these encodings always write S + A, and a non-allocated
        // section never gets a dynamic relocation. Preserve the general
        // path for tombstones, discarded code and overflow diagnostics.
        if !alloc && arch == Arch::X86_64 {
            use crate::elf::read::consts::x86_64::{R_X86_64_32, R_X86_64_32S, R_X86_64_64};
            let width = match rel.r_type {
                R_X86_64_64 => Some(Width::W64),
                R_X86_64_32 => Some(Width::U32),
                R_X86_64_32S => Some(Width::I32),
                _ => None,
            };
            if let Some(width) = width
                && dead_target(refs, &target).is_none()
                && let Some((s, a)) = addresses.symbol_address(&target, rel.addend)
                && arch::write_value_as::<F::Endian>(out, at, width, s.wrapping_add_signed(a))
                    .is_ok()
            {
                continue;
            }
        }
        let flags = target
            .global
            .map_or(SymbolFlags::EMPTY, |id| refs.symbols.flags(id));
        if reloc::is_plain_pc32(arch, &rel, &target, flags)
            && let Some((s, a)) = addresses.symbol_address(&target, rel.addend)
        {
            let value = s.wrapping_add_signed(a).wrapping_sub(base.wrapping_add(at));
            if arch::x86_64::write_i32(out, at, value as i64).is_ok() {
                continue;
            }
            // The rest of the loop reports what is wrong.
        }
        let Ok(decision) = reloc::decide::<F>(
            &input.context,
            &rel,
            data,
            &target,
            flags,
            section.header.sh_flags,
        ) else {
            continue; // Reported by the scan.
        };
        let class = decision.class;
        skip = class.skip_next;
        if class.kind == Kind::None || (alloc && decision.problem.is_some()) {
            continue;
        }
        let place = base.wrapping_add(at);
        let owner = Addresses::<F>::owner(&target, file_index, rel.symbol);
        if !alloc
            && matches!(class.kind, Kind::Abs | Kind::DtpOff)
            && let Some(dead) = dead_target(refs, &target)
                .or_else(|| dead_function.then_some(DeadTarget::Discarded))
            && let Some(value) = tombstone.get(dead)
        {
            let value = crate::debug::tombstone::truncate(value, width_bytes(class.width));
            let _ = arch::write_value_as::<F::Endian>(out, at, class.width, value);
            continue;
        }
        let resolved = if dead_function {
            None
        } else {
            addresses.symbol_address(&target, rel.addend)
        };
        let (mut s, a) = match resolved {
            Some(value) => value,
            None => {
                if alloc {
                    let name = symbol_name(refs, file_index, rel.symbol);
                    report(format!(
                        "relocation refers to a symbol in a discarded section: {name}"
                    ));
                    continue;
                }
                // Both labels of a difference in a discarded section count
                // from zero, which keeps the difference (lld does the same).
                if let Some(delta) = add_delta(class.kind, rel.addend as u64) {
                    let _ = arch::add_value_as::<F::Endian>(out, at, class.width, delta);
                    continue;
                }
                let value = tombstone.get(DeadTarget::Discarded).unwrap_or(0);
                let value = crate::debug::tombstone::truncate(value, width_bytes(class.width));
                let _ = arch::write_value_as::<F::Endian>(out, at, class.width, value);
                continue;
            }
        };
        if many_tocs && addresses.synth.toc.is_toc_symbol(&target) {
            s = got_base();
        }
        if alloc {
            if target.is_ifunc()
                && let Some(stub) = addresses.iplt_address(owner)
            {
                // On PowerPC64 the address of a function is not the one a
                // call reaches (`ifunc_address`).
                s = if class.kind == Kind::Pc && !arch.takes_address(class) {
                    stub
                } else {
                    addresses.ifunc_address(owner).unwrap_or(stub)
                };
            }
            if flags.contains(SymbolFlags::NEEDS_PLT)
                && flags.intersects(PREEMPTIBLE | reloc::UNBOUND_PLT)
                && matches!(class.kind, Kind::Pc | Kind::GotRel)
                && arch.is_branch(rel.r_type)
                && let Some(plt) = addresses.plt_address(owner)
            {
                s = plt;
            }
        }
        let sa = s.wrapping_add_signed(a);
        let slot_address = || -> Result<u64, ApplyError> {
            addresses
                .got_entry_of_file(file_index, owner, class.slot)
                .ok_or(ApplyError::BadInstruction)
        };
        // What did not fit, for the message.
        let overflow = std::cell::Cell::new(None);
        let put = |out: &mut [u8], value: u64| {
            // m68k's address space is 32 bits and its images sit at
            // 0x80000000: a 32-bit field holds any difference of two
            // addresses, modulo 2^32 (a weak undefined callee, at 0, is
            // more than 2^31 below its caller).
            let value = match class.width {
                arch::Width::Any32 if arch == arch::Arch::M68k => u64::from(value as u32),
                _ => value,
            };
            let written = arch::write_value_as::<F::Endian>(out, at, class.width, value);
            if written == Err(ApplyError::Overflow) {
                overflow.set(Some(Refused::Field(value)));
            }
            written
        };
        let relax_tls = |out: &mut [u8], values: RelaxValues| {
            let written = arch.relax_tls(out, at, class.kind, rel.r_type, values);
            if written == Err(ApplyError::Overflow) {
                overflow.set(Some(Refused::Relaxed(values)));
            }
            written
        };
        let relax_got = |out: &mut [u8], value: i64| {
            let written =
                arch.relax_got_with_padding(out, at, class.kind, value, input.options.x86.call_nop);
            if written == Err(ApplyError::Overflow) {
                overflow.set(Some(Refused::Field(value as u64)));
            }
            written
        };
        let page = crate::arch::aarch64::page;
        let page_delta = |target: u64| arch.page_delta(target, place, rel.r_type);
        let result = match class.kind {
            Kind::None => Ok(()),
            Kind::Abs => match decision.dynamic {
                Dynamic::Symbolic(_) => Ok(()),
                _ => put(
                    out,
                    sa.wrapping_add(arch.entry_offset(rel.r_type, || entry_st_other(&target))),
                ),
            },
            Kind::Pc
                if matches!(target.def, super::refs::Def::Undefined { .. })
                    && sa == 0
                    && arch
                        .nop_undefined_branch(out, at, rel.r_type)
                        .unwrap_or(false) =>
            {
                Ok(())
            }
            Kind::Pc => match class.width {
                // A branch that cannot reach its target goes through the
                // range-extension thunk layout placed for this output
                // section (`elf::arch::thunk`). LoongArch `b`/`bl` have the
                // reach of the AArch64 ones.
                Width::Field(crate::arch::aarch64::Field::Branch26)
                | Width::LoongArch(crate::arch::loongarch::Field::B26) => {
                    let mut sa = sa;
                    if !crate::arch::aarch64::branch_in_range(place, sa)
                        && let Some(output) = addresses
                            .layout
                            .section_shndx
                            .get(id.index())
                            .copied()
                            .and_then(|shndx| addresses.layout.output_of_shndx(shndx))
                        && let Some(thunk) = addresses.layout.thunk_for(output, sa, place)
                    {
                        // Thunks go between input sections, so one longer
                        // than a branch reaches can have branches no thunk
                        // is near enough to.
                        if !crate::arch::aarch64::branch_in_range(place, thunk) {
                            report(arch::aarch64::thunk_out_of_reach(
                                &arch.reloc_label(rel.r_type),
                                &symbol_name(refs, file_index, rel.symbol),
                                place.abs_diff(thunk),
                                out.len(),
                            ));
                            continue;
                        }
                        sa = thunk;
                    }
                    put(out, sa.wrapping_sub(place))
                }
                // PowerPC64 calls: local entry points, stubs and TOC
                // restores.
                Width::Ppc(crate::arch::ppc64::Field::Rel24) => {
                    let via_stub = alloc
                        && ((target.is_ifunc() && addresses.iplt_address(owner).is_some())
                            || (flags.contains(SymbolFlags::NEEDS_PLT | PREEMPTIBLE)
                                && arch.is_branch(rel.r_type)
                                && addresses.plt_address(owner).is_some()));
                    // ELFv1: the symbol names a function descriptor, the
                    // call has to reach the code it points at.
                    let call_target = if arch == super::arch::Arch::Ppc64Be && !via_stub {
                        ppc64_opd_target(addresses, &target, rel.addend).unwrap_or(sa)
                    } else {
                        sa
                    };
                    ppc64_branch(
                        out,
                        addresses,
                        id,
                        &rel,
                        PpcBranch {
                            place,
                            target: call_target,
                            st_other: target.raw.map_or(0, |raw| raw.st_other),
                            via_stub,
                            toc_switch: many_tocs
                                && arch::ppc64_toc::switches_toc(
                                    &addresses.synth.toc,
                                    refs,
                                    file_index,
                                    &target,
                                    rel.addend,
                                ),
                            callee: &target,
                            owner,
                            width: class.width,
                        },
                    )
                }
                _ => put(out, sa.wrapping_sub(place)),
            },
            Kind::Page => put(out, page_delta(sa)),
            Kind::Got => {
                slot_address().and_then(|g| put(out, g.wrapping_add_signed(a).wrapping_sub(place)))
            }
            Kind::GotPage => {
                slot_address().and_then(|g| put(out, page_delta(g.wrapping_add_signed(a))))
            }
            Kind::PageOff => put(out, sa),
            Kind::Add | Kind::Sub => {
                let delta = add_delta(class.kind, sa).unwrap_or_default();
                arch::add_value_as::<F::Endian>(out, at, class.width, delta)
            }
            Kind::Relax => arch.relax(out, at, rel.r_type, sa, place),
            Kind::GotRelax => slot_address().and_then(|g| {
                arch.relax_got_load(
                    out,
                    at,
                    rel.r_type,
                    s,
                    RelaxValues {
                        got: g.wrapping_add_signed(a),
                        place,
                        got_base: got_base(),
                        ..RelaxValues::default()
                    },
                )
            }),
            Kind::GotAbs => slot_address().and_then(|g| put(out, g.wrapping_add_signed(a))),
            Kind::GotPageOff => slot_address()
                .and_then(|g| put(out, g.wrapping_add_signed(a).wrapping_sub(page(got_base())))),
            Kind::GotSlotRel => slot_address()
                .and_then(|g| put(out, g.wrapping_sub(got_base()).wrapping_add_signed(a))),
            // The relaxed sequence loads the thread pointer offset, so it
            // reads the TpOff entry the scan reserved (see reloc.rs), not the
            // slot the classification names for its unrelaxed form.
            Kind::GdToIe | Kind::DescToIe => addresses
                .got_entry_of_file(file_index, owner, GotKind::TpOff)
                .ok_or(ApplyError::BadInstruction)
                .and_then(|g| {
                    relax_tls(
                        out,
                        RelaxValues {
                            tpoff: sa.wrapping_sub(tp) as i64,
                            got: g,
                            got_pc: g.wrapping_add_signed(a).wrapping_sub(place) as i64,
                            place,
                            got_base: got_base(),
                        },
                    )
                }),
            Kind::RelaxGotPc => relax_got(out, sa.wrapping_sub(place) as i64),
            Kind::RelaxGotPcNoPic => relax_got(out, sa as i64),
            Kind::RelaxGotOff => relax_got(out, sa.wrapping_sub(got_base()) as i64),
            // PowerPC64: a load through a `.toc` entry becomes the
            // TOC-relative address of the symbol the entry holds.
            Kind::GotRel
                if alloc
                    && matches!(
                        class.width,
                        Width::Ppc(
                            crate::arch::ppc64::Field::HaToc | crate::arch::ppc64::Field::LoDsToc
                        )
                    ) =>
            {
                ppc64_toc_access(
                    out,
                    addresses,
                    file_index,
                    &rel,
                    relocations,
                    &pinned_toc,
                    input.context.mode.pic,
                    sa,
                    class.width,
                )
            }
            Kind::GotRel => put(out, sa.wrapping_sub(got_base())),
            Kind::GotBasePc => put(out, got_base().wrapping_add_signed(a).wrapping_sub(place)),
            Kind::GotBase => {
                let owner = if many_tocs {
                    toc_owner(addresses, file_index, section_index, &rel)
                } else {
                    file_index
                };
                put(out, addresses.toc_base(owner).wrapping_add_signed(a))
            }
            Kind::Size => {
                let size = target.raw.map_or(0, |r| r.st_size);
                put(out, size.wrapping_add_signed(a))
            }
            Kind::PltOff => addresses
                .plt_address(owner)
                .zip(addresses.layout.synthetic(Synthetic::Plt))
                .ok_or(ApplyError::BadInstruction)
                .and_then(|(entry, (plt, ..))| put(out, entry.wrapping_sub(plt))),
            Kind::SmallData => {
                match crate::hunk::small_data::base_for(addresses, input.linker, &target) {
                    Ok(base) => put(out, sa.wrapping_sub(base)),
                    Err(why) => {
                        report(format!(
                            "relocation {} against {} {why}",
                            arch.reloc_label(rel.r_type),
                            crate::hunk::small_data::target_name(
                                refs, file_index, rel.symbol, &target
                            ),
                        ));
                        continue;
                    }
                }
            }
            Kind::Addend => put(out, rel.addend as u64),
            Kind::PltSlotRel | Kind::PltSlot => {
                super::values::plt_slot_address(addresses.synth, addresses.layout, owner)
                    .ok_or(ApplyError::BadInstruction)
                    .and_then(|slot| {
                        let base = if class.kind == Kind::PltSlot {
                            place
                        } else {
                            got_base()
                        };
                        put(out, slot.wrapping_add_signed(a).wrapping_sub(base))
                    })
            }
            Kind::PltNop => arch.nop_inline_plt(out, at, rel.r_type),
            // An undefined (weak) TLS symbol has no thread pointer offset;
            // GNU ld and lld write the addend, as for an absolute value.
            Kind::TpOff if matches!(target.def, super::refs::Def::Undefined { .. }) => {
                put(out, a as u64)
            }
            Kind::TpOff => put(out, sa.wrapping_sub(tp)),
            Kind::DtpOff if matches!(target.def, super::refs::Def::Undefined { .. }) => {
                put(out, a as u64)
            }
            Kind::DtpOff => {
                // Where the dynamic thread vector is biased (PowerPC64),
                // relaxed local-dynamic code computes the biased block
                // start too, so the offset is the same either way.
                let dtv_offset = arch.dtv_offset();
                let value = if alloc && executable && dtv_offset == 0 {
                    sa.wrapping_sub(tp)
                } else {
                    sa.wrapping_sub(tls.start).wrapping_sub(dtv_offset)
                };
                put(out, value)
            }
            Kind::GdToLe | Kind::LdToLe | Kind::IeToLe | Kind::DescToLe | Kind::DescCallToLe => {
                // Local-dynamic code takes the start of the module's TLS
                // block as its base, so that is what the relaxed sequence
                // must compute.
                // An undefined (weak) variable has no offset: like lld,
                // relax to the addend (glibc's static `setlocale.o` reaches
                // `_nl_current_LC_*` this way, behind a `_used` check).
                let tpoff = if class.kind == Kind::LdToLe {
                    tls.start.wrapping_sub(tp) as i64
                } else if matches!(target.def, super::refs::Def::Undefined { .. }) {
                    a
                } else {
                    sa.wrapping_sub(tp) as i64
                };
                relax_tls(
                    out,
                    RelaxValues {
                        tpoff,
                        got: 0,
                        got_pc: 0,
                        place,
                        got_base: 0,
                    },
                )
            }
        };
        if let Err(error) = result {
            let type_name = arch.reloc_label(rel.r_type);
            let name = if class.kind == Kind::SmallData {
                crate::hunk::small_data::target_name(refs, file_index, rel.symbol, &target)
            } else {
                symbol_name(refs, file_index, rel.symbol)
            };
            let message = match error {
                ApplyError::Overflow => {
                    let field =
                        |value| arch::overflow::detail::<F::Endian>(out, at, class.width, value);
                    let detail = match (overflow.take(), class.kind) {
                        (Some(Refused::Field(value)), _) => field(value),
                        (Some(Refused::Relaxed(values)), kind) => {
                            arch::overflow::relaxed(arch, kind, &values)
                        }
                        // Written out of line, for PowerPC64.
                        (None, Kind::Pc) => field(sa.wrapping_sub(place)),
                        (None, Kind::GotRel) => field(sa.wrapping_sub(got_base())),
                        (None, _) => String::new(),
                    };
                    let advice = if arch.toc_bias().is_some()
                        && arch::ppc64_toc::is_small_offset(rel.r_type)
                    {
                        arch::ppc64_toc::out_of_reach_advice(input.options.multi_toc)
                    } else {
                        ""
                    };
                    format!(
                        "relocation {type_name} out of range{detail}; references '{name}'{advice}"
                    )
                }
                ApplyError::OutOfBounds => {
                    format!("relocation {type_name} is outside its section; references '{name}'")
                }
                ApplyError::BadInstruction
                    if many_tocs
                        && arch.is_thunk_branch(rel.r_type)
                        && arch::ppc64_toc::switches_toc(
                            &addresses.synth.toc,
                            refs,
                            file_index,
                            &target,
                            rel.addend,
                        ) =>
                {
                    let descriptor = arch != Arch::Ppc64Be
                        || arch::ppc64_elfv1::callee_descriptor(
                            refs,
                            &|id| addresses.section_address(id),
                            Some(&addresses.layout.relax),
                            &target,
                            rel.addend,
                        )
                        .is_some();
                    if !descriptor {
                        report(format!(
                            "call to '{name}', which uses another TOC pointer and has no function descriptor to get it from; recompile with -mcmodel=medium"
                        ));
                        continue;
                    }
                    format!(
                        "call to '{name}', which uses another TOC pointer, has no nop to restore the TOC pointer after it; recompile with -mcmodel=medium"
                    )
                }
                ApplyError::BadInstruction => format!(
                    "relocation {type_name} cannot be applied to this instruction; references '{name}'"
                ),
            };
            report(message);
        }
    });
    if alloc && arch == Arch::AArch64 && input.context.relax {
        // AArch64 ADRP relaxations: they look at pairs of relocations, so
        // they run over the relocated section rather than in the loop.
        let got_target = |symbol: u32| -> Option<u64> {
            let target = refs.target(file_index, symbol as usize)?;
            let flags = target
                .global
                .map_or(SymbolFlags::EMPTY, |id| refs.symbols.flags(id));
            if target.is_tls() || !reloc::classify_context(&input.context, &target, flags).relax_got
            {
                return None;
            }
            let (s, a) = addresses.symbol_address(&target, 0)?;
            Some(s.wrapping_add_signed(a))
        };
        // An instruction moved into an erratum patch is no longer half of a
        // pair.
        let patched: Vec<u64> = erratum_patches(input, id, base, out.len())
            .into_iter()
            .map(|(offset, _)| offset)
            .collect();
        if let Relocations::Rela(relas) = relocations {
            arch::aarch64::relax_adrp_pairs(out, relas.iter(), base, &patched, &got_target);
        }
    }
    Ok(())
}

/// A value that did not fit its field.
#[derive(Clone, Copy)]
enum Refused {
    /// The relocation's own value.
    Field(u64),
    /// What a relaxed TLS sequence was computed from.
    Relaxed(RelaxValues),
}

/// The amount a label-difference relocation ([`Kind::Add`] or
/// [`Kind::Sub`]) adds to its field, for the value `value`.
fn add_delta(kind: Kind, value: u64) -> Option<u64> {
    match kind {
        Kind::Add => Some(value),
        Kind::Sub => Some(value.wrapping_neg()),
        _ => None,
    }
}

/// The code a PowerPC64 ELFv1 call reaches: the symbol names a function
/// descriptor in `.opd`, whose first doubleword holds the entry point, so
/// the descriptor's `R_PPC64_ADDR64` is resolved in its place. `addend` is
/// the call's own, from its relocation: current assemblers name a local
/// function by `.opd` plus an offset, so it selects the descriptor
/// ([`Addresses::symbol_address`] returns it folded into the address when
/// `.opd` lost descriptors). `None` when the symbol is not a descriptor (an
/// old compiler's "dot" symbol, say), and the caller keeps the symbol's own
/// address.
#[inline(never)]
fn ppc64_opd_target<F: crate::elf::read::ElfFormat>(
    addresses: &Addresses<'_, '_, F>,
    target: &super::refs::Target,
    addend: i64,
) -> Option<u64> {
    let (file, entry) = super::arch::ppc64_elfv1::descriptor(&addresses.refs, target, addend)?;
    let code = addresses.refs.target(file, entry.symbol as usize)?;
    let (s, addend) = addresses.symbol_address(&code, entry.addend)?;
    Some(s.wrapping_add_signed(addend))
}

/// What [`ppc64_branch`] needs to know about a call besides the relocation.
struct PpcBranch<'a> {
    callee: &'a super::refs::Target,
    place: u64,
    /// `S + A`, or the stub's address.
    target: u64,
    st_other: u8,
    via_stub: bool,
    /// The callee is in another TOC group ([`arch::ppc64_toc`]).
    toc_switch: bool,
    owner: Owner,
    width: Width,
}

/// Writes a PowerPC64 branch: the callee's local entry point, the thunk
/// the call goes through if it needs one, and the TOC restore after a call
/// through a stub. Out of line, so the other architectures' relocation loop
/// does not carry it.
#[inline(never)]
fn ppc64_branch<F: crate::elf::read::ElfFormat>(
    out: &mut [u8],
    addresses: &Addresses<'_, '_, F>,
    id: SectionId,
    rel: &crate::elf::read::Relocation,
    call: PpcBranch<'_>,
) -> std::result::Result<(), ApplyError> {
    let arch = addresses.synth.arch;
    let slot = if call.via_stub {
        super::values::plt_slot_address(addresses.synth, addresses.layout, call.owner)
    } else if call.toc_switch && arch == Arch::Ppc64Be {
        super::arch::ppc64_elfv1::callee_descriptor(
            &addresses.refs,
            &|id| addresses.section_address(id),
            Some(&addresses.layout.relax),
            call.callee,
            rel.addend,
        )
    } else {
        None
    };
    let branch = super::arch::Branch {
        r_type: rel.r_type,
        place: call.place,
        target: call.target,
        st_other: call.st_other,
        via_stub: call.via_stub,
        slot,
        toc_switch: call.toc_switch,
        keeps_toc: call.via_stub
            && arch == Arch::Ppc64
            && addresses.synth.ppc64_plt.localentry
            && arch::ppc64::keeps_toc(call.callee),
    };
    let mut sa = arch.branch_destination(branch);
    if let Some(destination) = arch.branch_thunk(branch)
        && let Some(output) = addresses
            .layout
            .section_shndx
            .get(id.index())
            .copied()
            .and_then(|shndx| addresses.layout.output_of_shndx(shndx))
        && let Some(thunk) = addresses.layout.thunk_for(output, destination, call.place)
    {
        sa = thunk;
    }
    arch.finish_call(out, rel.offset, branch)?;
    arch::write_value_as::<F::Endian>(out, rel.offset, call.width, sa.wrapping_sub(call.place))
}

/// Writes a PowerPC64 TOC-relative access, relaxing it to address the
/// symbol a `.toc` entry holds when it loads that entry. `pinned` holds the
/// `.toc` entries the section (whose relocations are `relas`) takes the
/// address of, found on first use.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn ppc64_toc_access<F: crate::elf::read::ElfFormat>(
    out: &mut [u8],
    addresses: &Addresses<'_, '_, F>,
    file_index: usize,
    rel: &crate::elf::read::Relocation,
    relocations: Relocations<'_, F>,
    pinned: &std::cell::OnceCell<Vec<(u32, u64)>>,
    pic: bool,
    sa: u64,
    width: Width,
) -> std::result::Result<(), ApplyError> {
    let toc_base = addresses.toc_base(file_index);
    let pinned = pinned.get_or_init(|| {
        super::arch::ppc64::pinned_toc_entries(&addresses.refs, file_index, relocations)
    });
    let (sa, width) = match super::arch::ppc64::toc_indirection(
        addresses, file_index, rel, pinned, pic, toc_base,
    ) {
        Some((address, field)) => (address, Width::Ppc(field)),
        None => (sa, width),
    };
    arch::write_value_as::<F::Endian>(out, rel.offset, width, sa.wrapping_sub(toc_base))
}

/// The output section names of a reference from input section `from` to
/// `target` when a `NOCROSSREFS` list prohibits it, as GNU ld checks: both
/// output sections are in one list and differ, and for `NOCROSSREFS_TO`
/// the target is in the list's first section.
pub(crate) fn prohibited_cross_reference<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    from: SectionId,
    target: &super::refs::Target,
) -> Option<(String, String)> {
    let addresses = input.addresses;
    let layout = addresses.layout;
    if layout.nocrossrefs.is_empty() {
        return None;
    }
    let name_of = |shndx: u32| -> Option<&[u8]> {
        let position = usize::try_from(shndx.checked_sub(1)?).ok()?;
        layout.sections.get(position).map(|s| s.name)
    };
    let shndx_of = |id: SectionId| layout.section_shndx.get(id.index()).copied();
    let from_name = name_of(shndx_of(from)?)?;
    let to_shndx = match target.def {
        super::refs::Def::Section { file, section, .. } => {
            shndx_of(addresses.refs.sections.id(file, section)?)?
        }
        super::refs::Def::Linker(id) => {
            u32::from(super::defined::linker_shndx(addresses, input.linker, id)?)
        }
        _ => return None,
    };
    let to_name = name_of(to_shndx)?;
    if from_name == to_name {
        return None;
    }
    let listed = |names: &[Vec<u8>], name: &[u8]| names.iter().any(|n| n.as_slice() == name);
    layout
        .nocrossrefs
        .iter()
        .any(|(first_only, names)| {
            let target_listed = if *first_only {
                names.first().is_some_and(|n| n.as_slice() == to_name)
            } else {
                listed(names, to_name)
            };
            target_listed && listed(names, from_name)
        })
        .then(|| {
            (
                String::from_utf8_lossy(from_name).into_owned(),
                String::from_utf8_lossy(to_name).into_owned(),
            )
        })
}

/// The name a cross-reference error uses for a symbol: GNU ld names a
/// section symbol after its input section, which has no symbol name.
pub(crate) fn cross_reference_name<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    file: usize,
    symbol: u32,
    target: &super::refs::Target,
) -> String {
    if target.is_section_symbol()
        && let super::refs::Def::Section { section, .. } = target.def
        && let Some(name) = refs
            .files
            .get(file)
            .and_then(|f| f.object.as_ref())
            .and_then(|o| o.section(section))
            .map(|s| String::from_utf8_lossy(s.name).into_owned())
    {
        return name;
    }
    symbol_name(refs, file, symbol)
}

pub(crate) fn symbol_name<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    file: usize,
    symbol: u32,
) -> String {
    refs.symbol_name(file, symbol)
        .unwrap_or_else(|| format!("symbol {symbol}"))
}

fn write_eh_frame<F: crate::elf::read::ElfFormat>(
    input: &WriteInput<'_, '_, '_, F>,
    eh: &EhSection<'_, F>,
    base: u64,
    out: &mut [u8],
) -> Result<()> {
    let addresses = input.addresses;
    let refs = &addresses.refs;
    let eh_index = addresses.eh_frames.find(eh.id).unwrap_or(usize::MAX);
    for (record_index, record) in eh.records.iter().enumerate() {
        if !record.live {
            continue;
        }
        let start = record.offset as usize;
        let size = record.size as usize;
        let out_start = record.out_offset as usize;
        let (Some(bytes), Some(dest)) = (
            eh.data.get(start..start.saturating_add(size)),
            out.get_mut(out_start..out_start.saturating_add(size)),
        ) else {
            return Err(Error::Internal(
                ".eh_frame record outside its section".into(),
            ));
        };
        dest.copy_from_slice(bytes);
        let record_address = base.wrapping_add(u64::from(record.out_offset));
        if record.cie.is_some() {
            // The CIE pointer: distance from this field to the kept CIE.
            if let Some((cie_section, cie_record)) =
                addresses.eh_frames.cie_of(eh_index, record_index)
                && let Some(cie_eh) = addresses.eh_frames.sections.get(cie_section)
                && let Some(cie) = cie_eh.records.get(cie_record)
                && let Some(cie_base) = addresses.section_address(cie_eh.id)
            {
                let length_size = if bytes.get(..4) == Some(&[0xff; 4]) {
                    12u64
                } else {
                    4
                };
                let field = record_address.wrapping_add(length_size);
                let cie_address = cie_base.wrapping_add(u64::from(cie.out_offset));
                let pointer = u32::try_from(field.wrapping_sub(cie_address)).unwrap_or(0);
                let at = out_start.saturating_add(length_size as usize);
                if let Some(slot) = out.get_mut(at..at.saturating_add(4)) {
                    slot.copy_from_slice(&<F::Endian as Endian>::put_u32(pointer));
                }
            }
        }
        for index in record.relocs.0..record.relocs.1 {
            let Some(rel) = eh.reloc(index as usize) else {
                continue;
            };
            let Some(target) = refs.target(eh.file, rel.symbol as usize) else {
                continue;
            };
            let Ok(class) = input.context.arch.classify(
                rel.r_type,
                rel.addend,
                eh.data,
                rel.offset,
                super::arch::ClassifyContext::static_exec(false),
            ) else {
                continue;
            };
            let local = rel
                .offset
                .wrapping_sub(u64::from(record.offset))
                .wrapping_add(u64::from(record.out_offset));
            let place = base.wrapping_add(local);
            let Some((s, a)) = addresses.symbol_address(&target, rel.addend) else {
                continue;
            };
            let sa = s.wrapping_add_signed(a);
            let mut refused = 0;
            // LoongArch assembles the advances of the call frame
            // instructions as label differences when the code may relax.
            let written = if let Some(delta) = add_delta(class.kind, sa) {
                arch::add_value_as::<F::Endian>(out, local, class.width, delta)
            } else {
                let value = match class.kind {
                    Kind::Abs => sa,
                    Kind::Pc => sa.wrapping_sub(place),
                    _ => continue,
                };
                refused = value;
                arch::write_value_as::<F::Endian>(out, local, class.width, value)
            };
            if let Err(error) = written {
                let detail = match error {
                    ApplyError::Overflow => {
                        arch::overflow::detail::<F::Endian>(out, local, class.width, refused)
                    }
                    _ => String::new(),
                };
                input.diagnostics.emit(
                    Diagnostic::error(format!("relocation in .eh_frame out of range{detail}"))
                        .at(location(refs, eh.file, eh.index, rel.offset)),
                );
            }
        }
    }
    Ok(())
}
