//! Structured data collected only by the reporting entry points.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::{Arch, LinkOptions, OutputBuffer};
use crate::{DiagnosticSink, Error, Result};

/// The result of one successful [link](LinkOptions::link_with_report).
/// No text map or timing output is needed to collect these values.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkReport {
    /// Main output name, even if the image went to a buffer.
    pub output: PathBuf,
    /// Main output bytes, excluding companion files.
    pub output_size: u64,
    /// Wall time of the link, including setup and finalization.
    pub elapsed: Duration,
    /// Consecutive intervals of the link, in execution order.
    pub stages: Vec<StageTiming>,
    /// Files tracked by the backend's dependency writer, without escaping.
    /// This excludes byte inputs and files supplied by an input provider.
    pub dependencies: Vec<PathBuf>,
    /// Missing search candidates tracked by Darwin dependency info.
    pub missing: Vec<PathBuf>,
    /// Output sections in layout order, grouped by requested architecture
    /// for a universal Mach-O image. Includes zero-fill sections.
    pub sections: Vec<LinkSection>,
    /// Lazy archives, in input order within each architecture.
    pub archives: Vec<ArchiveStats>,
    /// Why lazy inputs became live, including `--start-lib`.
    pub extractions: Vec<ArchiveExtraction>,
    /// Per-input definition counts in the order of `--print-symbol-counts`.
    pub symbol_counts: Vec<SymbolCount>,
}

/// How many global definitions or archive members took part in the last
/// resolution pass. These counts precede section GC and output stripping.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolCount {
    /// A live input, including an extracted member.
    File {
        /// Mach-O slice, absent for other formats.
        arch: Option<Arch>,
        /// Display name, including the archive name for members.
        name: String,
        /// Global definitions offered, including common symbols.
        defined: usize,
        /// Definitions selected from this file, excluding common symbols.
        selected: usize,
    },
    /// An archive occurrence, followed by its loaded members.
    Archive {
        /// Mach-O slice, absent for other formats.
        arch: Option<Arch>,
        /// Archive name.
        path: PathBuf,
        /// Number of members eligible for the target.
        members: usize,
        /// Live members, including those loaded eagerly.
        loaded: usize,
    },
}

/// Member counts for one occurrence of a lazy archive on the link line.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveStats {
    /// Mach-O slice, absent for other formats.
    pub arch: Option<Arch>,
    /// Archive path or supplied name.
    pub path: PathBuf,
    /// Number of members, excluding archive metadata.
    pub members: usize,
    /// Number of members activated by symbol resolution.
    pub extracted: usize,
}

/// A lazy input brought into the link by symbol resolution.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveExtraction {
    /// Mach-O slice, absent for other formats.
    pub arch: Option<Arch>,
    /// Display name of the referring input, or `<internal>` for linker roots.
    pub reference: String,
    /// Display name of the member, e.g. `lib.a(member.o)`.
    pub extracted: String,
    /// Symbol name as seen by the resolver, including any version suffix.
    pub symbol: Vec<u8>,
}

/// One wall-clock interval within a link.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageTiming {
    /// Human-readable name. Stages can vary by backend, options and release.
    pub name: String,
    /// Time since the preceding stage ended or the link started.
    pub elapsed: Duration,
}

/// One section of the linker's layout. Raw and Hunk output report the
/// underlying ELF layout. File headers and padding are not sections.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkSection {
    /// Section name, preserving non-UTF-8 bytes.
    pub name: Vec<u8>,
    /// Virtual address from the map, including any ELF script address.
    /// Zero for COFF partial links.
    pub address: u64,
    /// Size in memory, in bytes.
    pub size: u64,
    /// Alignment in bytes.
    pub alignment: u64,
    /// Mach-O segment, absent for other formats.
    pub segment: Option<Vec<u8>>,
    /// Mach-O slice, absent for other formats.
    pub arch: Option<Arch>,
}

impl LinkSection {
    pub(crate) fn new(name: Vec<u8>, address: u64, size: u64, alignment: u64) -> Self {
        Self {
            name,
            address,
            size,
            alignment,
            segment: None,
            arch: None,
        }
    }
}

// Cloned options share the current invocation's recorder. No locks are
// taken by ordinary links. Only Mach-O slice workers add data concurrently.
#[derive(Clone, Debug)]
pub(crate) struct Recorder(Arc<Mutex<Progress>>);

#[derive(Debug)]
struct Progress {
    last: Instant,
    output: Option<(PathBuf, u64)>,
    stages: Vec<StageTiming>,
    dependencies: Vec<PathBuf>,
    missing: Vec<PathBuf>,
    sections: Vec<LinkSection>,
    archives: Vec<ArchiveStats>,
    extractions: Vec<ArchiveExtraction>,
    symbol_counts: Vec<SymbolCount>,
}

impl Recorder {
    fn new(start: Instant) -> Self {
        Self(Arc::new(Mutex::new(Progress {
            last: start,
            output: None,
            stages: Vec::new(),
            dependencies: Vec::new(),
            missing: Vec::new(),
            sections: Vec::new(),
            archives: Vec::new(),
            extractions: Vec::new(),
            symbol_counts: Vec::new(),
        })))
    }

    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn sections(&self, sections: impl IntoIterator<Item = LinkSection>) {
        self.lock().sections.extend(sections);
    }

    pub(crate) fn dependencies(&self, files: Vec<PathBuf>, missing: Vec<PathBuf>) {
        let mut state = self.lock();
        state.dependencies = files;
        state.missing = missing;
    }

    pub(crate) fn archives(
        &self,
        archives: Vec<ArchiveStats>,
        extractions: Vec<ArchiveExtraction>,
        symbol_counts: Vec<SymbolCount>,
    ) {
        let mut state = self.lock();
        state.archives = archives;
        state.extractions = extractions;
        state.symbol_counts = symbol_counts;
    }

    fn finish(&self, options: &LinkOptions, start: Instant) -> Result<LinkReport> {
        let mut state = self.lock();
        let (output, output_size) = state
            .output
            .take()
            .ok_or_else(|| Error::Internal("the link driver reported no output".into()))?;
        let elapsed = state.last.saturating_duration_since(start);
        // Each worker appends a whole slice. A stable sort preserves the
        // section order within each slice regardless of scheduling.
        let archs = &options.darwin.archs;
        if archs.len() > 1 {
            state
                .sections
                .sort_by_key(|s| archs.iter().position(|&arch| Some(arch) == s.arch));
        }
        Ok(LinkReport {
            output,
            output_size,
            elapsed,
            stages: std::mem::take(&mut state.stages),
            sections: std::mem::take(&mut state.sections),
            archives: std::mem::take(&mut state.archives),
            extractions: std::mem::take(&mut state.extractions),
            symbol_counts: std::mem::take(&mut state.symbol_counts),
            dependencies: std::mem::take(&mut state.dependencies),
            missing: std::mem::take(&mut state.missing),
        })
    }
}

impl LinkOptions {
    pub(crate) fn report_stage(&self, name: &str) {
        if let Some(report) = &self.report {
            let mut state = report.lock();
            let now = Instant::now();
            let elapsed = now.saturating_duration_since(state.last);
            state.stages.push(StageTiming {
                name: name.to_owned(),
                elapsed,
            });
            state.last = now;
        }
    }

    pub(crate) fn report_output(&self, size: u64) {
        if let Some(report) = &self.report {
            report.lock().output = Some((self.output_path(), size));
        }
    }

    fn run_with_report(mut self, diagnostics: &dyn DiagnosticSink) -> Result<LinkReport> {
        let start = Instant::now();
        let recorder = Recorder::new(start);
        self.report = Some(recorder.clone());
        crate::link(&self, diagnostics)?;
        self.report_stage("finish");
        recorder.finish(&self, start)
    }

    /// Runs [`crate::link`] and returns timings, dependencies and a section map.
    /// Each call records its own report, even with shared options.
    ///
    /// # Errors
    ///
    /// As [`crate::link`]. A failed link has no report.
    pub fn link_with_report(&self, diagnostics: &dyn DiagnosticSink) -> Result<LinkReport> {
        self.clone().run_with_report(diagnostics)
    }

    /// Runs [`crate::link_to_memory`] and also returns a [`LinkReport`].
    /// Explicitly requested side outputs are still written.
    ///
    /// # Errors
    ///
    /// As [`crate::link_to_memory`].
    pub fn link_to_memory_with_report(
        &self,
        diagnostics: &dyn DiagnosticSink,
    ) -> Result<(Vec<u8>, LinkReport)> {
        let mut options = self.clone();
        let buffer = OutputBuffer::new();
        options.output_buffer = Some(buffer.clone());
        let report = options.run_with_report(diagnostics)?;
        let bytes = buffer
            .take()
            .ok_or_else(|| Error::Internal("the link driver wrote no in-memory output".into()))?;
        Ok((bytes, report))
    }
}
