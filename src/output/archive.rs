//! lld-style archive reports.
//!
//! Resolver file IDs last for one pass. Record each pass before LTO
//! replaces IR or a dependent library triggers another resolution. Count
//! by file table ID, which lasts for the link, including thin archives.

#![deny(clippy::arithmetic_side_effects)]

use std::fmt::Write as _;
use std::path::Path;

use hashbrown::HashMap;

use crate::args::{Arch, ArchiveExtraction, ArchiveStats, LinkOptions};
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

fn display(table: &FileTable, file: Option<&InputFile>) -> String {
    let Some(file) = file else {
        return "<internal>".into();
    };
    if let Some(parent) = file.parent().and_then(|id| table.get(id))
        && let Some(name) = file.member()
    {
        format!("{}({name})", parent.path().display())
    } else {
        file.path().display().to_string()
    }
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
    if resolution.extracted().is_empty() {
        return;
    }
    let mut records = records.lock().unwrap_or_else(|e| e.into_inner());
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
                    reference: display(table, reference),
                    extracted: display(table, file),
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
}

impl Summary {
    pub(crate) fn collect(&mut self, table: &FileTable, arch: Option<Arch>) {
        let Some(records) = &table.archives else {
            return;
        };
        let records = std::mem::take(&mut *records.lock().unwrap_or_else(|e| e.into_inner()));
        self.archives
            .extend(records.members.into_iter().filter_map(|(id, members)| {
                Some(ArchiveStats {
                    arch,
                    path: table.get(id)?.path().to_owned(),
                    members,
                    extracted: records.counts.get(&id).copied().unwrap_or_default(),
                })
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
        if let Some(report) = &options.report {
            report.archives(self.archives, self.reasons);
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
