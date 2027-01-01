//! `--section-order`: output sections in the order, and at the addresses,
//! the command line lists. This is mold's option; its semantics are mold's.
//!
//! The list holds section names and the groups `TEXT`, `DATA`, `RODATA` and
//! `BSS`, which stand for every other section of a kind, with addresses
//! (`=0x1000`), alignments (`%4096`) and symbols (`!name`) between them.
//! `EHDR` and `PHDR` name the ELF header and the program headers, which are
//! loaded only if the list has them.
//!
//! [`arrange`] rewrites the statements of the built-in script, once input
//! sections have their outputs, and the engine runs the result like any
//! other script: an address is an assignment to `.`, a symbol one from it.
//! Between sections of different permissions the engine starts a new page
//! ([`OrderStep`] is what a script has no statement for). [`assign`] then makes the program headers and the file
//! offsets, since the rules of GNU ld in [`super::segments`] want the
//! headers in front of the first section.

#![deny(clippy::arithmetic_side_effects)]

use crate::args::{MagicMode, SectionGroup, SectionOrder};
use crate::elf::layout::{OutSection, Segment, Trailer, align_up, synthetic_flags};
use crate::elf::place::{OutputSection, Placement};
use crate::elf::read::consts::{
    PF_R, PF_W, PF_X, PT_GNU_STACK, PT_LOAD, PT_PHDR, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE,
    SHT_NOBITS,
};
use crate::error::{Error, Result};
use crate::script::{AssignKind, AssignOp, Assignment, Expr, Span};

use super::matching::SyntheticPlace;
use super::plan::{LayoutScript, Statement};
use super::segments::{SegmentInput, SegmentResult, default_maps, is_tbss, too_large};

/// A step of the layout that is not a script statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderStep {
    /// `=ADDRESS`: `. = ADDRESS`, which may not go back.
    Address(u64),
    /// `EHDR`: the ELF header.
    ElfHeader,
    /// `PHDR`: the program header table.
    ProgramHeaders,
}

/// The kind of an allocated output section; `None` for one that is not
/// allocated, or has nothing in it.
fn group_of(
    output: &OutputSection<'_>,
    synthetic: &[SyntheticPlace],
    index: u32,
    read_only_dynamic: bool,
) -> Option<Kind> {
    let mut flags = output.flags;
    let mut contents = flags != 0 && output.sh_type != SHT_NOBITS;
    for place in synthetic.iter().filter(|p| p.output == index) {
        let (extra, sh_type) = synthetic_flags(place.kind, read_only_dynamic);
        flags |= extra | SHF_ALLOC;
        contents |= sh_type != SHT_NOBITS;
    }
    if flags & SHF_ALLOC == 0 {
        return None;
    }
    let tls = flags & SHF_TLS != 0;
    // `.tbss` belongs with `.tdata`: `PT_TLS` covers both.
    let group = if !contents && !tls {
        SectionGroup::Bss
    } else if flags & SHF_EXECINSTR != 0 {
        SectionGroup::Text
    } else if flags & SHF_WRITE != 0 {
        SectionGroup::Data
    } else {
        SectionGroup::Rodata
    };
    Some(Kind { group, tls })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Kind {
    group: SectionGroup,
    tls: bool,
}

/// `target = expr` as a statement.
fn assign_to(target: &[u8], expr: Expr) -> Statement {
    Statement::Assign {
        assignment: Assignment {
            target: target.to_vec(),
            op: AssignOp::Assign,
            expr,
            kind: AssignKind::Normal,
        },
        span: Span::default(),
    }
}

/// The symbols a script assigns outside output sections, by where
/// [`arrange`] puts them.
#[derive(Default)]
struct Symbols {
    /// Before everything: `--defsym`.
    head: Vec<Statement>,
    /// `__executable_start`.
    start: Vec<Statement>,
    /// `etext`: after the code.
    etext: Vec<Statement>,
    /// `edata`: after the initialized data.
    edata: Vec<Statement>,
    /// `__bss_start`: before `.bss`.
    bss_start: Vec<Statement>,
    /// `end`: after everything.
    end: Vec<Statement>,
    /// Those that stay in front of an output section, and after one.
    beside: Vec<(u32, bool, Statement)>,
}

impl Symbols {
    fn of(script: &LayoutScript, statements: Vec<Statement>) -> Self {
        let mut found = Self::default();
        let mut previous = None;
        let mut pending: Vec<Statement> = Vec::new();
        for statement in statements {
            let target = match &statement {
                Statement::Output(index) => {
                    for symbol in pending.drain(..) {
                        found.beside.push((*index, false, symbol));
                    }
                    previous = Some(*index);
                    continue;
                }
                Statement::Assign { assignment, .. } => assignment.target.clone(),
                Statement::Assert { .. } => {
                    found.end.push(statement);
                    continue;
                }
            };
            let listed = |entry: &SectionOrder| matches!(entry, SectionOrder::Symbol(name) if name.as_bytes() == target);
            if target == b"." || script.order.iter().any(listed) {
                continue;
            }
            let name = String::from_utf8_lossy(&target).into_owned();
            match name.trim_matches('_') {
                "executable_start" => found.start.push(statement),
                "etext" => found.etext.push(statement),
                "edata" => found.edata.push(statement),
                "bss_start" => found.bss_start.push(statement),
                "end" | "bss_end" | "BSS_END" => found.end.push(statement),
                _ => match previous {
                    None => found.head.push(statement),
                    Some(index) if name.to_ascii_lowercase().contains("end") => {
                        found.beside.push((index, true, statement));
                    }
                    Some(_) => pending.push(statement),
                },
            }
        }
        found.end.extend(pending);
        found
    }
}

/// What [`arrange`] makes of the statements of a script.
#[derive(Debug, Default)]
pub struct Arranged {
    /// The statements.
    pub statements: Vec<Statement>,
    /// The other steps, each before the statement at an index.
    pub steps: Vec<(usize, OrderStep)>,
    /// The allocated outputs the list has no place for, which are an error
    /// if they turn out to have contents.
    pub missing: Vec<u32>,
}

/// Puts the statements of `placement` in the order of
/// [`LayoutScript::order`].
pub fn arrange(
    script: &LayoutScript,
    outputs: &[OutputSection<'_>],
    synthetic: &[SyntheticPlace],
    statements: Vec<Statement>,
) -> Arranged {
    arrange_with(script, outputs, synthetic, statements, false)
}

fn arrange_with(
    script: &LayoutScript,
    outputs: &[OutputSection<'_>],
    synthetic: &[SyntheticPlace],
    statements: Vec<Statement>,
    read_only_dynamic: bool,
) -> Arranged {
    let order = &script.order;
    let list: Vec<(u32, &OutputSection<'_>)> = statements
        .iter()
        .filter_map(|s| match s {
            Statement::Output(i) => Some((*i, outputs.get(*i as usize)?)),
            _ => None,
        })
        .collect();
    let base = statements
        .iter()
        .find_map(|s| match s {
            Statement::Assign { assignment, .. } if assignment.target == b"__executable_start" => {
                Some(assignment.expr.clone())
            }
            _ => None,
        })
        .unwrap_or(Expr::Number(0));
    // The output sections of each entry; a name goes before a group.
    let mut members: Vec<Vec<(u32, Option<Kind>)>> = vec![Vec::new(); order.len()];
    let mut rest: Vec<u32> = Vec::new();
    let mut missing: Vec<u32> = Vec::new();
    for &(index, output) in &list {
        let kind = group_of(output, synthetic, index, read_only_dynamic);
        let named = order
            .iter()
            .position(|e| matches!(e, SectionOrder::Section(n) if n.as_bytes() == output.name));
        let position = named.or_else(|| {
            let group = kind?.group;
            order
                .iter()
                .position(|e| matches!(e, SectionOrder::Group(g) if *g == group))
        });
        match position.and_then(|p| members.get_mut(p)) {
            Some(slot) => slot.push((index, kind)),
            None => {
                rest.push(index);
                if kind.is_some() {
                    missing.push(index);
                }
            }
        }
    }
    let placed: Vec<(u32, Kind)> = members
        .iter()
        .flatten()
        .filter_map(|&(index, kind)| Some((index, kind?)))
        .collect();
    let last = |wanted: &dyn Fn(Kind) -> bool| {
        placed
            .iter()
            .rev()
            .find(|&&(_, kind)| wanted(kind))
            .map(|&(index, _)| index)
    };
    let last_text = last(&|k| k.group == SectionGroup::Text);
    let last_data = last(&|k| k.group == SectionGroup::Data && !k.tls)
        .or_else(|| last(&|k| k.group != SectionGroup::Bss));
    let first_bss = placed
        .iter()
        .find(|(_, k)| k.group == SectionGroup::Bss)
        .map(|&(index, _)| index);

    let mut symbols = Symbols::of(script, statements);
    let mut out = Vec::with_capacity(list.len().saturating_mul(2));
    let mut steps = Vec::new();
    out.append(&mut symbols.head);
    out.push(assign_to(b".", base));
    let at_dot = |statement: &mut Statement| {
        if let Statement::Assign { assignment, .. } = statement {
            assignment.expr = Expr::Dot;
        }
    };
    symbols.start.iter_mut().for_each(at_dot);
    let beside = |out: &mut Vec<Statement>, index: u32, after: bool| {
        let here = symbols
            .beside
            .iter()
            .filter(|&&(i, a, _)| i == index && a == after);
        out.extend(here.map(|(_, _, s)| s.clone()));
    };
    for (entry, members) in order.iter().zip(&members) {
        match entry {
            SectionOrder::Address(address) => {
                steps.push((out.len(), OrderStep::Address(*address)));
            }
            SectionOrder::Align(align) => {
                let expr = Expr::Align(Box::new(Expr::Number(*align)));
                out.push(assign_to(b".", expr));
            }
            SectionOrder::Symbol(name) => out.push(assign_to(name.as_bytes(), Expr::Dot)),
            SectionOrder::Section(_) | SectionOrder::Group(_) => {
                out.append(&mut symbols.start);
            }
        }
        match entry {
            SectionOrder::Section(name) if name == "EHDR" => {
                steps.push((out.len(), OrderStep::ElfHeader));
            }
            SectionOrder::Section(name) if name == "PHDR" => {
                steps.push((out.len(), OrderStep::ProgramHeaders));
            }
            _ => {}
        }
        for &(index, _) in members {
            if first_bss == Some(index) {
                out.append(&mut symbols.bss_start);
            }
            beside(&mut out, index, false);
            out.push(Statement::Output(index));
            beside(&mut out, index, true);
            if last_text == Some(index) {
                out.append(&mut symbols.etext);
            }
            if last_data == Some(index) {
                out.append(&mut symbols.edata);
            }
        }
    }
    for left in [
        &mut symbols.start,
        &mut symbols.etext,
        &mut symbols.edata,
        &mut symbols.bss_start,
        &mut symbols.end,
    ] {
        out.append(left);
    }
    for index in rest {
        beside(&mut out, index, false);
        out.push(Statement::Output(index));
        beside(&mut out, index, true);
    }
    Arranged {
        statements: out,
        steps,
        missing,
    }
}

/// [`arrange`]s `placement`, whose output flags are known.
pub fn apply(script: &LayoutScript, placement: &mut Placement<'_>) {
    apply_with(script, placement, false);
}

pub(super) fn apply_with(
    script: &LayoutScript,
    placement: &mut Placement<'_>,
    read_only_dynamic: bool,
) {
    let Some(placed) = placement.script.as_deref_mut() else {
        return;
    };
    let statements = std::mem::take(&mut placed.statements);
    let arranged = arrange_with(
        script,
        &placement.outputs,
        &placed.synthetic,
        statements,
        read_only_dynamic,
    );
    placed.statements = arranged.statements;
    placed.order_steps = arranged.steps;
    placed.unordered = arranged.missing;
}

/// The permissions of a segment for a section with `flags`.
#[must_use]
pub fn segment_flags(options: &crate::args::LinkOptions, flags: u64) -> u32 {
    if options.magic == MagicMode::Omagic {
        return PF_R | PF_W | PF_X;
    }
    let exec = flags & SHF_EXECINSTR != 0;
    let read = !(exec && options.execute_only);
    let write = flags & SHF_WRITE != 0;
    let mut segment = 0;
    for (wanted, flag) in [(read, PF_R), (write, PF_W), (exec, PF_X)] {
        if wanted {
            segment |= flag;
        }
    }
    segment
}

/// What a load segment is made of, in address order.
struct Part {
    address: u64,
    size: u64,
    align: u64,
    flags: u32,
    nobits: bool,
    /// The position of the section; `None` for a header.
    section: Option<usize>,
}

/// Makes the program headers and the file offsets as mold does: sections
/// follow each other in the file as in memory unless there is a page or
/// more between them, and share a load segment while their permissions are
/// the same and none has contents after one that has not. `headers` are the
/// addresses of the ELF header and the program headers that are loaded.
///
/// # Errors
///
/// [`Error::Limit`] when offsets overflow; [`Error::Option`] when the ELF
/// header is not at the start of a page.
pub fn assign(
    input: &SegmentInput<'_>,
    sections: &mut [OutSection<'_>],
    headers: [Option<u64>; 2],
    page: u64,
) -> Result<SegmentResult> {
    let options = input.options;
    let ehdr_size = input.kind.ehdr_size();
    let table = input.reserved_headers.saturating_sub(ehdr_size);
    let word = input.kind.word_size();
    let [ehdr, phdr] = headers;
    if let Some(address) = ehdr
        && address & page.wrapping_sub(1) != 0
    {
        return Err(Error::Option(format!(
            "--section-order: EHDR is at {address:#x}, which is not a multiple of the page size \
             {page:#x}"
        )));
    }

    let header = |address: Option<u64>, size: u64| {
        address.map(|address| Part {
            address,
            size,
            align: word,
            flags: segment_flags(options, 0),
            nobits: false,
            section: None,
        })
    };
    let mut parts: Vec<Part> = Vec::with_capacity(sections.len().saturating_add(2));
    parts.extend(header(ehdr, ehdr_size));
    parts.extend(header(phdr, table));
    for (index, s) in sections.iter().enumerate() {
        if s.trailer == Trailer::None && s.flags & SHF_ALLOC != 0 && !is_tbss(s) {
            parts.push(Part {
                address: s.addr,
                size: s.size,
                align: s.align.max(1),
                flags: segment_flags(options, s.flags),
                nobits: s.sh_type == SHT_NOBITS,
                section: Some(index),
            });
        }
    }
    parts.sort_by_key(|p| p.address);

    // The headers that are not loaded are at the start of the file still.
    let mut off = if ehdr.is_some() { 0 } else { ehdr_size };
    let mut phoff = ehdr_size;
    let mut table_offset = None;
    if phdr.is_none() && ehdr.is_none() {
        off = off.checked_add(table).ok_or_else(too_large)?;
    }
    let mut loads: Vec<Segment> = Vec::new();
    // The end of the previous part in memory, whether it had contents, and
    // its offset less its address.
    let mut previous: Option<(u64, bool, u64)> = None;
    for part in &parts {
        let end = part.address.checked_add(part.size).ok_or_else(too_large)?;
        let near = previous.is_some_and(|(before, ..)| {
            part.address
                .checked_sub(before)
                .is_some_and(|gap| gap < page)
        });
        let offset = if part.nobits {
            off
        } else {
            let align = page.max(part.align);
            let skew = part.address.wrapping_sub(off) & align.wrapping_sub(1);
            off.checked_add(skew).ok_or_else(too_large)?
        };
        let delta = offset.wrapping_sub(part.address);
        let joins = near
            && loads.last().is_some_and(|l| l.flags == part.flags)
            && previous
                .is_some_and(|(_, contents, before)| part.nobits || (contents && before == delta));
        if !joins {
            loads.push(Segment {
                p_type: PT_LOAD,
                flags: part.flags,
                // Congruent to the address, though nothing is read there.
                offset: if part.nobits {
                    part.address & page.wrapping_sub(1)
                } else {
                    offset
                },
                vaddr: part.address,
                align: page,
                ..Segment::default()
            });
        }
        if let Some(load) = loads.last_mut() {
            load.align = load.align.max(part.align);
            load.memsz = end.wrapping_sub(load.vaddr);
            if !part.nobits {
                load.filesz = load.memsz;
            }
        }
        if !part.nobits {
            off = offset.checked_add(part.size).ok_or_else(too_large)?;
        }
        previous = Some((end, !part.nobits, delta));
        match part.section.and_then(|i| sections.get_mut(i)) {
            Some(section) => section.offset = offset,
            None if phdr == Some(part.address) => {
                phoff = offset;
                table_offset = Some(offset);
            }
            None if phdr.is_none() => {
                // Right after the ELF header, but not part of its segment.
                off = off.checked_add(table).ok_or_else(too_large)?;
                previous = None;
            }
            None => {}
        }
    }

    // The thread-local sections without contents take no space at all.
    for index in 0..sections.len() {
        let before = index.checked_sub(1).and_then(|i| sections.get(i));
        let after = before.map_or(off, |s| {
            let size = if s.sh_type == SHT_NOBITS { 0 } else { s.size };
            s.offset.wrapping_add(size)
        });
        if let Some(section) = sections.get_mut(index)
            && section.trailer == Trailer::None
        {
            if is_tbss(section) {
                section.offset = after;
            } else if section.flags & SHF_ALLOC == 0 {
                section.offset = align_up(off, section.align.max(1))?;
                off = section
                    .offset
                    .checked_add(section.size)
                    .ok_or_else(too_large)?;
            }
        }
    }

    let mut segments = Vec::with_capacity(loads.len().saturating_add(8));
    if let (Some(address), Some(offset)) = (phdr, table_offset) {
        segments.push(Segment {
            p_type: PT_PHDR,
            flags: PF_R,
            offset,
            vaddr: address,
            filesz: table,
            memsz: table,
            align: word,
            ..Segment::default()
        });
    }
    // The others are GNU ld's, each made of whole sections.
    let mut others = Vec::new();
    for map in default_maps(input, sections, input.reserved_headers) {
        if matches!(map.p_type, PT_LOAD | PT_PHDR) {
            continue;
        }
        let mut segment = Segment {
            p_type: map.p_type,
            flags: map.flags.unwrap_or(0),
            align: map.align.unwrap_or(1),
            ..Segment::default()
        };
        if map.p_type == PT_GNU_STACK {
            segment.memsz = map.size.unwrap_or(0);
        }
        for (position, section) in map
            .sections
            .iter()
            .filter_map(|&i| sections.get(i))
            .enumerate()
        {
            if position == 0 {
                segment.vaddr = section.addr;
                segment.offset = section.offset;
            }
            if map.flags.is_none() {
                segment.flags |= segment_flags(options, section.flags);
            }
            segment.align = segment.align.max(section.align);
            let end = section
                .addr
                .wrapping_add(section.size)
                .wrapping_sub(segment.vaddr);
            segment.memsz = segment.memsz.max(end);
            if section.sh_type != SHT_NOBITS {
                segment.filesz = section
                    .offset
                    .wrapping_add(section.size)
                    .wrapping_sub(segment.offset);
            }
        }
        if map.p_type == crate::elf::read::consts::PT_INTERP {
            segments.push(segment);
        } else {
            others.push(segment);
        }
    }
    segments.append(&mut loads);
    segments.append(&mut others);
    let phnum = crate::elf::layout::program_header_count(options, segments.len())?;
    segments.resize(phnum, Segment::default());
    let count = u64::try_from(segments.len()).map_err(|_| too_large())?;
    if count.saturating_mul(input.kind.phdr_size()) > table && !input.defer_room_error {
        return Err(Error::Internal(
            "the program headers do not fit the space reserved for them".into(),
        ));
    }
    Ok(SegmentResult {
        segments,
        phoff,
        file_end: off.max(ehdr_size.saturating_add(table)),
    })
}

/// Sets the physical addresses `--physical-image-base` asks for, as mold
/// does. The first load segment is at `base`. While the segments' virtual
/// addresses are physical ones too, with less than two pages between them,
/// each keeps its own; from the first that is not so on, they follow each
/// other without gaps, which is how an image goes into a ROM.
pub fn physical_addresses(segments: &mut [Segment], base: u64, page: u64) {
    let mut next = base;
    let mut in_place: Option<bool> = None;
    for segment in segments.iter_mut().filter(|s| s.p_type == PT_LOAD) {
        let close = |next: u64| {
            segment
                .vaddr
                .checked_sub(next)
                .is_some_and(|gap| gap < page.saturating_mul(2))
        };
        let keeps = match in_place {
            None => segment.vaddr == base,
            Some(before) => before && close(next),
        };
        in_place = Some(keeps);
        let address = if keeps { segment.vaddr } else { next };
        segment.paddr = (address != segment.vaddr).then_some(address);
        next = address.wrapping_add(segment.memsz);
    }
}

/// The physical address of `address`, by the load segment that holds it.
#[must_use]
pub fn physical(segments: &[Segment], address: u64) -> u64 {
    segments
        .iter()
        .filter(|s| s.p_type == PT_LOAD)
        .find_map(|s| {
            let offset = address.checked_sub(s.vaddr)?;
            (offset < s.memsz).then(|| s.paddr.unwrap_or(s.vaddr).wrapping_add(offset))
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(vaddr: u64, memsz: u64) -> Segment {
        Segment {
            p_type: PT_LOAD,
            vaddr,
            memsz,
            ..Segment::default()
        }
    }

    #[test]
    fn physical_addresses_are_packed_after_the_first_gap() {
        let physical_of = |segments: &[Segment]| -> Vec<u64> {
            segments
                .iter()
                .map(|s| s.paddr.unwrap_or(s.vaddr))
                .collect()
        };
        let mut segments = [load(0x20_0000, 0x500), load(0x20_1000, 0x10)];
        physical_addresses(&mut segments, 0x80_0000, 0x1000);
        assert_eq!(physical_of(&segments), [0x80_0000, 0x80_0500]);
        assert_eq!(physical(&segments, 0x20_1008), 0x80_0508);
        let mut segments = [
            load(0x80_0000, 0x1234),
            load(0x80_2000, 0x100),
            load(0x90_0000, 0x40),
            load(0x90_1000, 0x40),
        ];
        physical_addresses(&mut segments, 0x80_0000, 0x1000);
        assert_eq!(
            physical_of(&segments),
            [0x80_0000, 0x80_2000, 0x80_2100, 0x80_2140]
        );
    }
}
