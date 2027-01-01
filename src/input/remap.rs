//! Input path substitution for GNU-flavor links.
//!
//! Resolve names at the file boundary. Scripts, search paths, diagnostics,
//! archive member names and binary input symbols keep the original spelling.
//! A substitution is applied exactly once, even if its target matches a rule.

#![deny(clippy::arithmetic_side_effects)]

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::args::LinkOptions;
use crate::args::response::bytes_to_path;
use crate::error::{Error, Result};
use crate::script::Pattern;

#[derive(Debug, Default)]
pub(crate) struct Paths {
    pub(crate) capture: Option<crate::output::reproduce::Capture>,
    root: Option<PathBuf>,
    exact: std::collections::HashMap<PathBuf, PathBuf>,
    patterns: Vec<(Pattern, PathBuf)>,
}

pub(crate) fn rule(value: &[u8], location: &str) -> Result<(PathBuf, PathBuf)> {
    let mut parts = value.split(|&b| b == b'=');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(from), Some(to), None) if !from.is_empty() && !to.is_empty() => {
            Ok((bytes_to_path(from), bytes_to_path(to)))
        }
        _ => Err(Error::Option(format!("{location}: expected FROM=TO"))),
    }
}

impl Paths {
    fn insert(&mut self, from: PathBuf, to: PathBuf) {
        let bytes = from.as_os_str().as_encoded_bytes();
        if bytes.iter().any(|b| matches!(b, b'*' | b'?' | b'[')) {
            self.patterns.push((Pattern::file(bytes), to));
        } else {
            self.exact.insert(from, to);
        }
    }

    fn load(options: &LinkOptions) -> Result<Self> {
        if let Some(path) = &options.reproduce {
            crate::output::reproduce::check_outputs(options, path)?;
        }
        let mut paths = Self {
            capture: options
                .reproduce
                .as_ref()
                .map(|_| crate::output::reproduce::Capture::new()),
            root: options.chroot.clone(),
            ..Self::default()
        };
        for (from, to) in &options.remap_inputs {
            paths.insert(from.clone(), to.clone());
        }
        for path in &options.remap_inputs_files {
            let data = options.read_input(path)?;
            for (i, line) in data.split(|&b| b == b'\n').enumerate() {
                let line = line.trim_ascii();
                if line.is_empty() || line.starts_with(b"#") {
                    continue;
                }
                let location = format!("{}:{}", path.display(), i.saturating_add(1));
                let (from, to) = rule(line, &location)?;
                paths.insert(from, to);
            }
        }
        Ok(paths)
    }

    pub(crate) fn record(&self, path: &Path, data: &[u8]) {
        if let Some(capture) = &self.capture {
            capture.record(path, data);
        }
    }

    fn lookup(&self, path: &Path) -> Option<&PathBuf> {
        self.exact.get(path).or_else(|| {
            let bytes = path.as_os_str().as_encoded_bytes();
            self.patterns
                .iter()
                .find_map(|(p, dest)| p.matches(bytes).then_some(dest))
        })
    }
}

/// Paths in a script or archive are logical paths. Only callers about to
/// test for existence or actually open the file need the physical name.
pub(crate) fn resolve<'a>(paths: Option<&'a Paths>, path: &'a Path) -> Cow<'a, Path> {
    let Some(paths) = paths else {
        return Cow::Borrowed(path);
    };
    let rooted = match &paths.root {
        Some(root) if path.is_absolute() => {
            let tail: PathBuf = path
                .components()
                .skip_while(|c| {
                    matches!(
                        c,
                        std::path::Component::Prefix(_) | std::path::Component::RootDir
                    )
                })
                .collect();
            Cow::Owned(root.join(tail))
        }
        _ => Cow::Borrowed(path),
    };
    match paths.lookup(&rooted) {
        Some(to) => Cow::Borrowed(to),
        None => rooted,
    }
}

impl LinkOptions {
    /// Build the search index once per link, before reading scripts. A
    /// library client can reuse its options with new mapping file contents.
    pub(crate) fn prepare_paths(&self) -> Result<Cow<'_, Self>> {
        if self.input_paths.is_some()
            || (self.remap_inputs.is_empty()
                && self.remap_inputs_files.is_empty()
                && self.chroot.is_none()
                && self.reproduce.is_none())
        {
            return Ok(Cow::Borrowed(self));
        }
        let mut prepared = self.clone();
        if prepared.reproduce.is_some() {
            // Freeze fresh seeds for this link only. The reproducer and
            // the final layout must use exactly the same permutation.
            for (_, seed) in &mut prepared.shuffle_sections {
                *seed = crate::output::random::shuffle_seed(*seed);
            }
        }
        prepared.input_paths = Some(Arc::new(Paths::load(self)?));
        Ok(Cow::Owned(prepared))
    }

    /// Emit an archive on failures too. Successful links normally finish
    /// the reproducer before publishing the output. Keep the first error
    /// if both the link and the subsequent capture fail.
    pub(crate) fn with_inputs(&self, run: impl FnOnce(&Self) -> Result<()>) -> Result<()> {
        let options = self.prepare_paths()?;
        let result = run(&options);
        result.and(crate::output::reproduce::write(&options))
    }

    pub(crate) fn input_path<'a>(&'a self, path: &'a Path) -> Cow<'a, Path> {
        resolve(self.input_paths.as_deref(), path)
    }
}
