//! lld archive reports and GNU gold symbol counts.
//!
//! Resolver file IDs last for one pass. Record each pass before LTO
//! replaces IR or a dependent library triggers another resolution. Count
//! by file table ID, which lasts for the link, including thin archives.

#![deny(clippy::arithmetic_side_effects)]

use std::fmt::Write as _;
use std::path::Path;

use hashbrown::HashMap;

use crate::args::{Arch, ArchiveExtraction, ArchiveStats, LinkOptions, SymbolCount};
use crate::error::{Error, Result};
use crate::ids::{FileId, SymbolId};
use crate::input::{FileTable, InputFile};
use crate::symbols::{
    DefinitionKind, InputPosition, Resolution, ResolveFile, SymbolTable, SymbolUse,
};

// Prefer an explicit, strong reference to a common. Break ties by input
// order, even if the references were seen on different workers.
type Cause = (bool, InputPosition, FileId);

fn references<'a, F: ResolveFile<'a>>(
    causes: &mut HashMap<SymbolId, Option<Cause>>,
    resolution: &Resolution<'a>,
    file: FileId,
    input: &F,
) {
    for (slot, id) in resolution.symbol_ids(file).iter().enumerate() {
        let Some(cause) = causes.get_mut(id) else {
            continue;
        };
        let common = match input.symbol_use(slot) {
            SymbolUse::Reference { weak: false } => false,
            SymbolUse::Definition {
                kind: DefinitionKind::Common,
                ..
            } => true,
            _ => continue,
        };
        let candidate = (common, input.position(), file);
        if cause.is_none_or(|current| candidate < current) {
            *cause = Some(candidate);
        }
    }
}

fn display(file: Option<&InputFile>) -> String {
    let Some(file) = file else {
        return "<internal>".into();
    };
    if let Some(name) = file.member() {
        format!("{}({name})", file.container_path().display())
    } else {
        file.path().display().to_string()
    }
}

/// Count definitions offered to the resolver, including coalesced
/// commons, and the records it selected. A common is allocated by the
/// linker and does not count as a selected input definition in gold.
fn symbol_counts<'a, F: ResolveFile<'a>>(
    table: &FileTable,
    archives: &[crate::input::table::ArchiveMembers],
    files: &[F],
    symbols: &SymbolTable<'a>,
    resolution: &Resolution<'a>,
    source: &impl Fn(&F) -> Option<&'a InputFile>,
) -> Vec<SymbolCount> {
    let mut rows = Vec::new();
    let mut grouped: HashMap<FileId, Vec<SymbolCount>> = HashMap::default();
    for file in resolution.live_files() {
        let Some(input) = files.get(file.index()) else {
            continue;
        };
        let Some(origin) = source(input) else {
            continue;
        };
        let mut defined = 0usize;
        let mut selected = 0usize;
        for (index, &id) in resolution.symbol_ids(file).iter().enumerate() {
            let SymbolUse::Definition { kind, .. } = input.symbol_use(index) else {
                continue;
            };
            defined = defined.saturating_add(1);
            let winner = symbols.definition(id);
            if kind != DefinitionKind::Common
                && winner.file == file
                && winner.index as usize == index
            {
                selected = selected.saturating_add(1);
            }
        }
        let row = SymbolCount::File {
            arch: None,
            name: display(Some(origin)),
            defined,
            selected,
        };
        if let Some(parent) = origin.parent() {
            grouped.entry(parent).or_default().push(row);
        } else {
            rows.push(row);
        }
    }
    // A group includes an archive header even for zero extractions.
    for archive in archives {
        let Some(file) = table.get(archive.file) else {
            continue;
        };
        let members = grouped.remove(&archive.file).unwrap_or_default();
        rows.push(SymbolCount::Archive {
            arch: None,
            path: file.path().to_owned(),
            members: archive.total,
            loaded: members.len(),
        });
        rows.extend(members);
    }
    rows
}

/// Visit each reference at most once. An input activated in one round
/// can only be responsible for a later round's extractions.
pub(crate) fn record<'a, F: ResolveFile<'a>>(
    options: &LinkOptions,
    table: &FileTable,
    files: &[F],
    symbols: &SymbolTable<'a>,
    resolution: &Resolution<'a>,
    source: impl Fn(&F) -> Option<&'a InputFile>,
) {
    let Some(records) = &table.archives else {
        return;
    };
    let mut records = records.lock().unwrap_or_else(|e| e.into_inner());
    if options.print_symbol_counts.is_some() || options.report.is_some() {
        // Each pass supersedes its predecessor's winners. Archive
        // extractions, by contrast, accumulate over all passes.
        records.symbol_counts =
            symbol_counts(table, &records.members, files, symbols, resolution, &source);
    }
    if resolution.extracted().is_empty() {
        return;
    }
    let why = options.why_extract.is_some() || options.report.is_some();
    let mut causes = HashMap::default();
    if why {
        causes.extend(resolution.extractions().flatten().map(|(_, id)| (id, None)));
        for file in resolution.live_files() {
            if let Some(input) = files.get(file.index())
                && input.is_live_at_start()
            {
                references(&mut causes, resolution, file, input);
            }
        }
    }
    let mut entries = Vec::new();
    for (round, extracted) in resolution.extractions().enumerate() {
        for (member, symbol) in extracted {
            let file = files.get(member.index()).and_then(&source);
            if let Some(archive) = file.and_then(InputFile::parent) {
                let count = records.counts.entry(archive).or_default();
                *count = count.saturating_add(1);
            }
            if !why {
                continue;
            }
            let reference = causes
                .get(&symbol)
                .copied()
                .flatten()
                .and_then(|(_, _, id)| files.get(id.index()))
                .and_then(&source);
            let name = symbols.name(symbol);
            let mut spelling = name.bytes().to_vec();
            if let Some(version) = name.version() {
                spelling.push(b'@');
                spelling.extend_from_slice(version);
            }
            entries.push((
                member,
                ArchiveExtraction {
                    arch: None,
                    reference: display(reference),
                    extracted: display(file),
                    symbol: spelling,
                },
            ));
        }
        if why
            && round.saturating_add(1) < resolution.extracted().len()
            && let Some(members) = resolution.extracted().get(round)
        {
            for &member in members {
                if let Some(input) = files.get(member.index()) {
                    references(&mut causes, resolution, member, input);
                }
            }
        }
    }
    entries.sort_unstable_by_key(|entry| entry.0);
    records.reasons.extend(entries.into_iter().map(|(_, e)| e));
}

fn emit(options: &LinkOptions, path: &Path, text: &str) -> Result<()> {
    if path.as_os_str() == "-" {
        options.print_text(text);
        Ok(())
    } else {
        std::fs::write(path, text).map_err(|e| Error::io(path, e))
    }
}

/// Keep results local to one architecture until the workers have
/// completed. Universal links append slices in command-line order.
#[derive(Default)]
pub(crate) struct Summary {
    archives: Vec<ArchiveStats>,
    reasons: Vec<ArchiveExtraction>,
    symbol_counts: Vec<SymbolCount>,
}

impl Summary {
    pub(crate) fn collect(&mut self, table: &FileTable, arch: Option<Arch>) {
        let Some(records) = &table.archives else {
            return;
        };
        let records = std::mem::take(&mut *records.lock().unwrap_or_else(|e| e.into_inner()));
        self.archives
            .extend(records.members.into_iter().filter_map(|archive| {
                Some(ArchiveStats {
                    arch,
                    path: table.get(archive.file)?.path().to_owned(),
                    members: archive.lazy?,
                    extracted: records
                        .counts
                        .get(&archive.file)
                        .copied()
                        .unwrap_or_default(),
                })
            }));
        self.symbol_counts
            .extend(records.symbol_counts.into_iter().map(|mut row| {
                match &mut row {
                    SymbolCount::File { arch: slice, .. }
                    | SymbolCount::Archive { arch: slice, .. } => *slice = arch,
                }
                row
            }));
        self.reasons
            .extend(records.reasons.into_iter().map(|mut reason| {
                reason.arch = arch;
                reason
            }));
    }

    pub(crate) fn append(&mut self, other: Self) {
        self.archives.extend(other.archives);
        self.reasons.extend(other.reasons);
        self.symbol_counts.extend(other.symbol_counts);
    }

    pub(crate) fn write(self, options: &LinkOptions) -> Result<()> {
        if let Some(path) = &options.print_archive_stats {
            let mut text = String::from("members\textracted\tarchive\n");
            for archive in &self.archives {
                let _ = writeln!(
                    text,
                    "{}\t{}\t{}",
                    archive.members,
                    archive.extracted,
                    archive.path.display()
                );
            }
            emit(options, path, &text)?;
        }
        if let Some(path) = &options.why_extract {
            let mut text = String::from("reference\textracted\tsymbol\n");
            for reason in &self.reasons {
                let _ = writeln!(
                    text,
                    "{}\t{}\t{}",
                    reason.reference,
                    reason.extracted,
                    String::from_utf8_lossy(&reason.symbol)
                );
            }
            emit(options, path, &text)?;
        }
        if let Some(path) = &options.print_symbol_counts {
            let mut text = String::new();
            for row in &self.symbol_counts {
                match row {
                    SymbolCount::File {
                        name,
                        defined,
                        selected,
                        ..
                    } => {
                        let _ = writeln!(text, "symbols {name} {defined} {selected}");
                    }
                    SymbolCount::Archive {
                        path,
                        members,
                        loaded,
                        ..
                    } => {
                        let _ = writeln!(text, "archive {} {members} {loaded}", path.display());
                    }
                }
            }
            emit(options, path, &text)?;
        }
        if let Some(report) = &options.report {
            report.archives(self.archives, self.reasons, self.symbol_counts);
        }
        Ok(())
    }
}

/// Flush side files before committing the main output. Do not hold the
/// table lock when calling a caller-provided writer.
pub(crate) fn write(options: &LinkOptions, table: &FileTable) -> Result<()> {
    let mut summary = Summary::default();
    summary.collect(table, None);
    summary.write(options)
}
