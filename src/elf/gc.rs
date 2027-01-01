//! `--gc-sections` (pipeline stage 7): builds the section graph and runs
//! [`crate::passes::gc`].
//!
//! **Edges** come from the relocations of allocated sections and of note
//! sections, allocated or not (to the section
//! defining each target), from `SHF_LINK_ORDER` (the linked-to section keeps
//! its dependent), from COMDAT groups (members live together), and from
//! `.eh_frame`: a live function keeps its LSDA and personality routine, but
//! FDEs themselves do not keep functions alive ([`EhFrames::gc_edges`]).
//! On PowerPC64 ELFv1 a reference to a function descriptor is an edge to the
//! function as well, and `.opd` itself adds none
//! ([`super::arch::ppc64_elfv1::descriptor_edges`]).
//! Other non-allocated sections (debug info) are roots but add no edges, or
//! they would keep every function they describe alive. Notes do add edges,
//! as in GNU ld and lld: SystemTap's `.note.stapsdt` keeps `.stapsdt.base`.
//!
//! **Roots** are the entry point, `-u`/`--require-defined` symbols and
//! `--defsym` targets, `KEEP` sections of the layout rules (init/fini
//! arrays, `.init`, `.fini`, `.ctors`, `.dtors`, `.eh_frame`),
//! `SHF_GNU_RETAIN` and note sections, non-allocated sections, and every
//! section of an output section named by a referenced `__start_`/`__stop_`
//! symbol (GNU ld's `-z nostart-stop-gc`).

#![deny(clippy::arithmetic_side_effects)]

use rayon::prelude::*;

use crate::args::LinkOptions;
use crate::diag::{Diagnostic, DiagnosticSink};
use crate::elf::read::Relocations;
use crate::elf::read::consts::{
    SHF_ALLOC, SHF_LINK_ORDER, SHT_GROUP, SHT_NOTE, STV_DEFAULT, STV_PROTECTED,
};
use crate::error::{Error, Result};
use crate::ids::{SectionId, SymbolId};
use crate::passes::{ReferenceTree, SectionGraph, collect_garbage, mark_reachable};
use crate::symbols::SymbolName;

use super::defined::LinkerSymbols;
use super::ehframe::EhFrames;
use super::export::merged_visibility;
use super::inputs::InternalNames;
use super::object::SectionKind;
use super::place::Placement;
use super::refs::{Def, Refs};

/// Sorted group, link-order and unwind edges. A mark can visit hundreds
/// of thousands of sections. Restrict the search to one block of source
/// IDs, including for sections that have no extra edges at all.
struct ExtraEdges {
    pairs: Vec<(SectionId, SectionId)>,
    starts: Vec<u32>,
    shift: u32,
}

impl ExtraEdges {
    fn new(mut pairs: Vec<(SectionId, SectionId)>, total: usize) -> Self {
        pairs.par_sort_unstable();
        pairs.dedup();
        // Dense: one offset per source. Sparse: grow the block until the
        // index costs at most one u32 per pair. Tiny lists can be searched
        // directly, as can lists too long for u32 offsets.
        let mut starts = Vec::new();
        let mut shift = 0;
        if pairs.len() >= 32
            && let Ok(len) = u32::try_from(pairs.len())
        {
            let width = total.div_ceil(pairs.len()).next_power_of_two();
            shift = width.trailing_zeros();
            starts.reserve_exact(total.div_ceil(width).saturating_add(1));
            for (index, &(from, _)) in pairs.iter().enumerate() {
                let block = from.index() >> shift;
                if starts.len() <= block {
                    starts.resize(block.saturating_add(1), index as u32);
                }
            }
            starts.push(len);
        }
        Self {
            pairs,
            starts,
            shift,
        }
    }

    #[inline]
    fn from(&self, section: SectionId) -> &[(SectionId, SectionId)] {
        let pairs = if self.starts.is_empty() {
            &self.pairs[..]
        } else {
            let block = section.index() >> self.shift;
            let Some(&[start, end]) = self.starts.get(block..=block.saturating_add(1)) else {
                return &[];
            };
            let slice = self
                .pairs
                .get(start as usize..end as usize)
                .unwrap_or_default();
            if self.shift == 0 || slice.is_empty() {
                return slice;
            }
            slice
        };
        let start = pairs.partition_point(|(from, _)| *from < section);
        let rest = pairs.get(start..).unwrap_or_default();
        if rest.first().is_none_or(|&(from, _)| from != section) {
            return &[];
        }
        let len = rest.partition_point(|(from, _)| *from == section);
        rest.get(..len).unwrap_or_default()
    }
}

/// Runs garbage collection. Returns the sections it removes, in input
/// order (the caller clears their live bits), and, when `want_graph` (for
/// `--why-live`), the section graph.
///
/// Without the graph, the mark enumerates the edges of the sections it
/// reaches as it goes, so the relocations of unreachable sections are never
/// read, and nothing is counted or stored twice. Both ways mark the same
/// sections.
///
/// # Errors
///
/// Returns [`Error::Internal`] if the graph is inconsistent.
pub fn collect<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    placement: &Placement<'_>,
    eh_frames: &EhFrames<'_, F>,
    linker: &LinkerSymbols,
    internal: &InternalNames,
    options: &LinkOptions,
) -> Result<(Vec<SectionId>, Option<SectionGraph>)> {
    let want_graph = !options.why_live.is_empty();
    let total = refs.sections.len();
    // PowerPC64 ELFv1: a function is kept by the references to its
    // descriptor, not by the `.opd` section the descriptor is in.
    let descriptors = super::arch::Arch::of_files(refs.files) == Some(super::arch::Arch::Ppc64Be);

    // Extra edges: eh_frame, link order, groups.
    let mut extra: Vec<(SectionId, SectionId)> = eh_frames.gc_edges(refs);
    let per_file: Vec<Vec<(SectionId, SectionId)>> = refs
        .files
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| {
            let mut edges = Vec::new();
            let Some(object) = &file.object else {
                return edges;
            };
            let mut group_sections = 0usize;
            for (index, section) in object.sections.iter().enumerate() {
                if section.header.sh_type == SHT_GROUP {
                    group_sections = group_sections.saturating_add(1);
                }
                if section.header.sh_flags & SHF_LINK_ORDER == 0 {
                    continue;
                }
                let index = u32::try_from(index).unwrap_or(u32::MAX);
                let (Some(from), Some(to)) = (
                    refs.sections.id(file_index, object.link(index)),
                    refs.sections.id(file_index, index),
                ) else {
                    continue;
                };
                edges.push((from, to));
            }
            // Members of a group live together: a cycle through them.
            let mut together = |members: &mut dyn Iterator<Item = u32>| {
                let mut ids = members
                    .filter_map(|m| refs.sections.id(file_index, m))
                    .filter(|&id| refs.sections.is_live(id));
                let (Some(first), Some(second)) = (ids.next(), ids.next()) else {
                    return;
                };
                edges.push((first, second));
                let mut last = second;
                for next in ids {
                    edges.push((last, next));
                    last = next;
                }
                edges.push((last, first));
            };
            for group in &object.groups {
                together(&mut group.members.iter().copied());
            }
            // Groups that are not COMDAT are not in `object.groups`; they
            // are rare, so the group sections are read again only when
            // the object has more of them than COMDAT groups.
            if group_sections > object.groups.len() {
                for group in object.elf.groups().filter_map(std::result::Result::ok) {
                    if !group.is_comdat() {
                        together(&mut group.members());
                    }
                }
            }
            edges
        })
        .collect();
    for edges in per_file {
        extra.extend(edges);
    }
    let extra = ExtraEdges::new(extra, total);
    // PowerPC64 ELFv1: `(function's section, the `.opd` with its
    // descriptor)`. A live function keeps its descriptor in the output.
    let mut described: Vec<(SectionId, SectionId)> = Vec::new();
    if descriptors {
        for (file_index, file) in refs.files.iter().enumerate() {
            let Some(object) = &file.object else {
                continue;
            };
            for (index, section) in object.sections.iter().enumerate() {
                if section.name != super::arch::ppc64_elfv1::OPD_SECTION {
                    continue;
                }
                let index = u32::try_from(index).unwrap_or(u32::MAX);
                let Some(opd) = refs.sections.id(file_index, index) else {
                    continue;
                };
                super::arch::ppc64_elfv1::opd_edges(refs, file_index, index, &mut |code| {
                    if code != opd {
                        described.push((code, opd));
                    }
                });
            }
        }
        described.sort_unstable();
        described.dedup();
    }

    // Roots.
    let mut roots: Vec<SectionId> = (0..total)
        .into_par_iter()
        .filter(|&index| {
            refs.sections.live.get(index).copied().unwrap_or(false)
                && placement.keep.get(index).copied().unwrap_or(false)
        })
        .map(SectionId::new)
        .collect();
    // Symbols the dynamic symbol table exports, and those shared libraries
    // refer to; with `--gc-keep-exported` also those an executable would
    // export with `--export-dynamic`; and the matches of
    // `--undefined-glob`.
    let exported = crate::symbols::SymbolFlags::EXPORTED;
    let keep_visible = |flags: crate::symbols::SymbolFlags| {
        options.gc_keep_exported && matches!(merged_visibility(flags), STV_DEFAULT | STV_PROTECTED)
    };
    let globs = crate::script::PatternSet::files(&options.undefined_glob);
    // COMMON has no input section to mark. Record its explicit roots in
    // the same flag the scan sets for references from live sections.
    let keep_common = placement.script.as_ref().is_some_and(|p| p.keep_common);
    let keep_tls_common = placement.script.as_ref().is_some_and(|p| p.keep_tls_common);
    let kept_common = |id| {
        if !keep_common && !keep_tls_common {
            return false;
        }
        let def = refs.symbols.definition(id);
        def.kind == crate::symbols::DefinitionKind::Common
            && if super::common::is_tls(refs, &def) {
                keep_tls_common
            } else {
                keep_common
            }
    };
    let root_section = |target: &super::refs::Target| {
        if let Def::Common(id) = target.def {
            refs.symbols.set_flags(id, super::scan::REF_LIVE);
        }
        refs.target_section(target)
    };
    roots.par_extend(
        (0..refs.symbols.len())
            .into_par_iter()
            .map(SymbolId::new)
            .filter(|&id| {
                let flags = refs.symbols.flags(id);
                flags.contains(exported)
                    || flags.contains(super::dso::REF_DYNAMIC)
                    || keep_visible(flags)
                    || kept_common(id)
                    || (!options.undefined_glob.is_empty()
                        && globs.matches(refs.symbols.name(id).bytes()))
            })
            .filter_map(|id| root_section(&refs.global_target(id, true))),
    );
    for (name, _) in &internal.names {
        if let Some(id) = refs.symbols.lookup(&SymbolName::new(name)) {
            let target = refs.global_target(id, false);
            if let Some(section) = root_section(&target) {
                roots.push(section);
            }
        }
    }
    if descriptors {
        let mut code = Vec::new();
        let mut root = |target: &super::refs::Target| {
            super::arch::ppc64_elfv1::descriptor_edges(refs, target, 0, &mut |section| {
                code.push(section);
            });
        };
        for id in refs.symbols.ids() {
            let flags = refs.symbols.flags(id);
            if flags.contains(exported) || flags.contains(super::dso::REF_DYNAMIC) {
                root(&refs.global_target(id, true));
            }
        }
        for (name, _) in &internal.names {
            if let Some(id) = refs.symbols.lookup(&SymbolName::new(name)) {
                root(&refs.global_target(id, false));
            }
        }
        roots.extend(code);
    }
    if !linker.start_stop_outputs.is_empty() && options.start_stop_gc != Some(true) {
        roots.par_extend((0..total).into_par_iter().filter_map(|index| {
            let output = placement.out.get(index)?;
            linker
                .start_stop_outputs
                .binary_search(output)
                .ok()
                .map(|_| SectionId::new(index))
        }));
    }

    // Calls `push` with every edge target of `section`.
    let for_each_edge = |section: SectionId, push: &mut dyn FnMut(SectionId)| {
        if let Some((file_index, index)) = refs.sections.locate(section)
            && let Some(object) = refs.files.get(file_index).and_then(|f| f.object.as_ref())
            && let Some(input) = object.section(index)
            && input.relocs != 0
            && input.kind != SectionKind::EhFrame
            && contributes_edges(input.header.sh_flags, input.header.sh_type)
            && !(descriptors && input.name == super::arch::ppc64_elfv1::OPD_SECTION)
            && let Some(Ok(Some(relocations))) = object
                .section(input.relocs)
                .map(|r| object.elf.relocation_section(input.relocs, &r.header))
            && let Some(targets) = refs.for_file(file_index)
        {
            let mut edge = |symbol: u32, addend: i64| {
                if descriptors {
                    if let Some(target) = targets.target(symbol as usize)
                        && let Some(to) = refs.target_section(&target)
                    {
                        push(to);
                        super::arch::ppc64_elfv1::descriptor_edges(
                            refs, &target, addend, &mut *push,
                        );
                    }
                } else if let Some(to) = targets.gc_section(symbol as usize) {
                    push(to);
                }
            };
            // The addends are not needed here (but to choose a PowerPC64
            // ELFv1 descriptor, which is `SHT_RELA`), so `SHT_REL`
            // relocations (i386, Arm) are read as they are.
            match relocations.relocations {
                Relocations::Rela(relas) => {
                    for rel in relas.iter() {
                        edge(rel.symbol, rel.addend);
                    }
                }
                Relocations::Rel(rels) => {
                    for rel in rels.iter() {
                        edge(rel.symbol, 0);
                    }
                }
            }
        }
        for &(_, target) in extra.from(section) {
            push(target);
            // No symbol says which descriptor of a `.opd` is meant (a
            // personality routine named by a CIE): keep them all.
            if descriptors && let Some((file, index)) = refs.sections.locate(target) {
                super::arch::ppc64_elfv1::opd_edges(refs, file, index, push);
            }
        }
        if descriptors {
            let from = described.partition_point(|(f, _)| *f < section);
            for &(source, opd) in described.get(from..).unwrap_or_default() {
                if source != section {
                    break;
                }
                push(opd);
            }
        }
    };

    let (live, graph) = if want_graph {
        let edge_count = |section: SectionId| -> usize {
            if descriptors {
                // A reference to a descriptor is more than one edge: count
                // what the fill below will write.
                let mut count = 0usize;
                for_each_edge(section, &mut |_| count = count.saturating_add(1));
                return count;
            }
            let base = relocation_count(refs, section);
            base.saturating_add(extra.from(section).len())
        };
        let fill = |section: SectionId, slot: &mut [SectionId]| -> usize {
            let mut written = 0usize;
            for_each_edge(section, &mut |target| {
                if let Some(entry) = slot.get_mut(written) {
                    *entry = target;
                    written = written.saturating_add(1);
                }
            });
            written
        };
        let graph = SectionGraph::build_parallel(total, edge_count, fill, roots)
            .map_err(|e| Error::Internal(format!("section graph: {e}")))?;
        (collect_garbage(&graph), Some(graph))
    } else {
        let edges = |section: SectionId, targets: &mut Vec<SectionId>| {
            for_each_edge(section, &mut |target| targets.push(target));
        };
        (mark_reachable(total, &roots, &edges), None)
    };

    let removed: Vec<SectionId> = refs
        .sections
        .live
        .par_iter()
        .enumerate()
        .filter_map(|(index, &was_live)| {
            let id = SectionId::new(index);
            (was_live && !live.is_live(id)).then_some(id)
        })
        .collect();
    Ok((removed, graph))
}

/// Reports `--why-live`: for every defined global symbol matching one of
/// `patterns` (with `*` and `?` wildcards), the reference chain from a GC
/// root to its section, or that it was removed.
pub fn report_why_live<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    graph: &SectionGraph,
    patterns: &[String],
    diagnostics: &dyn DiagnosticSink,
) {
    let patterns = crate::script::PatternSet::sections(patterns);
    let descriptors = super::arch::Arch::of_files(refs.files) == Some(super::arch::Arch::Ppc64Be);
    let matches: Vec<(crate::ids::SymbolId, SectionId)> = refs
        .symbols
        .ids()
        .filter_map(|id| {
            let name = refs.symbols.name(id);
            if !patterns.matches(name.bytes()) {
                return None;
            }
            let target = refs.global_target(id, true);
            let mut section = refs.target_section(&target)?;
            if descriptors {
                // A function is live when its code is, not when the
                // `.opd` holding its descriptor is.
                let mut code = None;
                super::arch::ppc64_elfv1::descriptor_edges(refs, &target, 0, &mut |to| {
                    code.get_or_insert(to);
                });
                section = code.unwrap_or(section);
            }
            Some((id, section))
        })
        .collect();
    // A single query can stop as soon as it reaches the symbol.
    // For wildcard or repeated queries, visit the graph only once.
    let tree = (matches.len() > 1).then(|| ReferenceTree::new(graph));
    for (id, section) in matches {
        let name = refs.symbols.name(id);
        let chain = match &tree {
            Some(tree) => tree.chain(section),
            None => crate::passes::why_live(graph, section),
        };
        let message = match chain {
            Some(chain) => {
                let mut diagnostic = Diagnostic::new(
                    crate::diag::Severity::Note,
                    format!("live symbol: {}", name.display()),
                );
                for &link in chain.iter().rev().skip(1) {
                    diagnostic = diagnostic.note(format!("kept alive by {}", describe(refs, link)));
                }
                if chain.len() == 1 {
                    diagnostic = diagnostic.note("is a GC root".to_string());
                }
                diagnostic
            }
            None => Diagnostic::new(
                crate::diag::Severity::Note,
                format!("symbol {} is removed by --gc-sections", name.display()),
            ),
        };
        diagnostics.emit(message.order(u64::from(id.as_u32())));
    }
}

fn describe<F: crate::elf::read::ElfFormat>(refs: &Refs<'_, '_, F>, id: SectionId) -> String {
    let Some((file, index)) = refs.sections.locate(id) else {
        return String::new();
    };
    let Some(input) = refs.files.get(file) else {
        return String::new();
    };
    let name = input
        .object
        .as_ref()
        .and_then(|o| o.section(index))
        .map_or_else(String::new, |s| {
            String::from_utf8_lossy(s.name).into_owned()
        });
    format!("{}:({name})", input.display())
}

fn relocation_count<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    section: SectionId,
) -> usize {
    let Some((file_index, index)) = refs.sections.locate(section) else {
        return 0;
    };
    let Some(object) = refs.files.get(file_index).and_then(|f| f.object.as_ref()) else {
        return 0;
    };
    let Some(input) = object.section(index) else {
        return 0;
    };
    if input.relocs == 0
        || input.kind == SectionKind::EhFrame
        || !contributes_edges(input.header.sh_flags, input.header.sh_type)
    {
        return 0;
    }
    // Through the reader, which checks the table lies inside the file: the
    // count sizes an allocation.
    match object
        .section(input.relocs)
        .map(|r| object.elf.relocation_section(input.relocs, &r.header))
    {
        Some(Ok(Some(relocations))) => relocations.relocations.len(),
        _ => 0,
    }
}

/// Whether a live section's relocations are GC edges: allocated sections and
/// notes. Debug and other non-allocated sections only reference code; they
/// must not keep it alive.
fn contributes_edges(flags: u64, sh_type: u32) -> bool {
    flags & SHF_ALLOC != 0 || sh_type == SHT_NOTE
}

/// Prints `--print-gc-sections` lines for removed allocated sections.
pub fn print_removed<F: crate::elf::read::ElfFormat>(
    refs: &Refs<'_, '_, F>,
    removed: &[SectionId],
    diagnostics: &dyn DiagnosticSink,
) {
    for &id in removed {
        let Some((file_index, index)) = refs.sections.locate(id) else {
            continue;
        };
        let Some(file) = refs.files.get(file_index) else {
            continue;
        };
        let Some(section) = file.object.as_ref().and_then(|o| o.section(index)) else {
            continue;
        };
        if section.header.sh_flags & SHF_ALLOC == 0 || section.header.sh_size == 0 {
            continue;
        }
        diagnostics.emit(
            Diagnostic::new(
                crate::diag::Severity::Note,
                format!(
                    "removing unused section '{}' in file '{}'",
                    String::from_utf8_lossy(section.name),
                    file.display()
                ),
            )
            .order(file.position.raw()),
        );
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn extra_edges_match_a_linear_search_for_dense_and_sparse_inputs() {
        let id = SectionId::new;
        for (sections, count) in [(0, 0), (63, 0), (128, 31), (64, 32), (64, 256), (8193, 96)] {
            let mut pairs = Vec::new();
            // Leave gaps at the front and back and include repeated
            // targets, several edges per source and nonconsecutive blocks.
            for i in (0..count).rev() {
                let edge = (id(3 + (i * 73) % (sections - 8)), id(i % sections));
                pairs.extend([edge, edge]);
            }
            let edges = ExtraEdges::new(pairs.clone(), sections);
            pairs.sort_unstable();
            pairs.dedup();
            for index in 0..=sections {
                let expected = pairs
                    .iter()
                    .copied()
                    .filter(|&(from, _)| from == id(index))
                    .collect::<Vec<_>>();
                assert_eq!(
                    edges.from(id(index)),
                    expected,
                    "source {index} of {sections}"
                );
            }
        }
    }
}
