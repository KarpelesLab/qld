//! The files a link read: `--dependency-file` and `--trace`.
//!
//! The dependency file is a make rule, as GNU ld writes it: the output
//! depends on every input file, and each input is a target of its own, so
//! that `make` does not fail when one is deleted.
//!
//! ```text
//! out: \
//!   script.ld \
//!   main.o
//!
//! script.ld:
//!
//! main.o:
//! ```
//!
//! A file is listed once, however often it is named (GNU ld repeats it),
//! and a space, `#` or `$` in a name is escaped, as lld does.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::args::LinkOptions;
use crate::error::{Error, Result};
use crate::input::{FileFormat, FileTable};

/// Option files, then disk-backed inputs, in first-read order.
fn read_files<'a>(named: impl Iterator<Item = &'a PathBuf>, table: &FileTable) -> Vec<PathBuf> {
    let physical =
        |path: &Path| crate::input::remap::resolve(table.paths.as_deref(), path).into_owned();
    let named = named
        .map(|p| physical(p))
        .filter(|path| !table.provider().is_some_and(|p| p.contains(path)) && path.exists());
    let inputs = table
        .iter()
        .filter(|(_, file)| file.is_dependency())
        .map(|(_, file)| physical(file.path()));
    let mut seen = HashSet::new();
    named
        .chain(inputs)
        .filter(|path| seen.insert(path.clone()))
        .collect()
}

/// `path` as a make rule spells it.
fn escaped(path: &Path) -> Vec<u8> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    for (index, &byte) in bytes.iter().enumerate() {
        match byte {
            b'#' => out.push(b'\\'),
            b' ' => {
                // Backslashes before a space are read as escapes too.
                let before = bytes.get(..index).unwrap_or_default();
                let slashes = before.iter().rev().take_while(|&&b| b == b'\\').count();
                out.resize(out.len().saturating_add(slashes).saturating_add(1), b'\\');
            }
            b'$' => out.push(b'$'),
            _ => {}
        }
        out.push(byte);
    }
    out
}

/// A dependency file, ready to be written when the link succeeded.
#[derive(Debug)]
pub struct DependencyFile {
    path: PathBuf,
    text: Vec<u8>,
}

impl DependencyFile {
    /// The `--dependency-file` of the link, if one was asked for.
    #[must_use]
    pub fn new(options: &LinkOptions, scripts: &[PathBuf], table: &FileTable) -> Option<Self> {
        let named = options
            .version_scripts
            .iter()
            .chain(&options.dynamic_lists)
            .chain(&options.export_dynamic_symbol_lists)
            .chain(&options.retain_symbols_file)
            .chain(&options.symbol_ordering_file)
            .chain(&options.call_graph_ordering_file)
            .chain(scripts);
        Self::from_paths(options, named, table)
    }

    /// Backend-specific auxiliary files followed by the main input table.
    pub(crate) fn from_paths<'a>(
        options: &LinkOptions,
        named: impl Iterator<Item = &'a PathBuf>,
        table: &FileTable,
    ) -> Option<Self> {
        if options.dependency_file.is_none() && options.report.is_none() {
            return None;
        }
        let mut paths = read_files(named, table);
        for path in &options.remap_inputs_files {
            if path.exists()
                && !table.provider().is_some_and(|p| p.contains(path))
                && !paths.contains(path)
            {
                paths.push(path.clone());
            }
        }
        let rendered = options
            .dependency_file
            .as_ref()
            .map(|path| Self::render(options, path, &paths));
        if let Some(report) = &options.report {
            report.dependencies(paths, Vec::new());
        }
        rendered
    }

    fn render(options: &LinkOptions, path: &Path, paths: &[PathBuf]) -> Self {
        let files: Vec<Vec<u8>> = paths.iter().map(|file| escaped(file)).collect();
        let mut text = escaped(&options.output_path());
        text.push(b':');
        for file in &files {
            text.extend_from_slice(b" \\\n  ");
            text.extend_from_slice(file);
        }
        text.push(b'\n');
        for file in &files {
            text.push(b'\n');
            text.extend_from_slice(file);
            text.extend_from_slice(b":\n");
        }
        Self {
            path: path.to_owned(),
            text,
        }
    }

    /// Writes the file.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if it cannot be written.
    pub fn write(&self) -> Result<()> {
        std::fs::write(&self.path, &self.text).map_err(|e| Error::io(&self.path, e))
    }
}

/// `--trace`: prints the name of every object, archive and shared library
/// the link opened, one a line and in order, as GNU ld does.
pub fn trace(options: &LinkOptions, table: &FileTable) {
    if !options.trace {
        return;
    }
    let mut text = String::new();
    for (_, file) in table.iter() {
        if file.is_dependency() && !matches!(file.format(), FileFormat::Text(_)) {
            text.push_str(&file.path().display().to_string());
            text.push('\n');
        }
    }
    options.print_text(&text);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_escaped_for_make() {
        let text = |path: &str| String::from_utf8(escaped(Path::new(path))).unwrap();
        assert_eq!(text("dir/a.o"), "dir/a.o");
        assert_eq!(text("a b.o"), "a\\ b.o");
        assert_eq!(text("a\\ b.o"), "a\\\\\\ b.o");
        assert_eq!(text("$x#1.o"), "$$x\\#1.o");
    }
}
